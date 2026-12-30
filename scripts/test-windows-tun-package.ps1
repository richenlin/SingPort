# Optional second build of the same version (with a different MSI ProductCode).
param(
    [string] $RebuiltMsi,
    [switch] $VerifyOnly
)

$ErrorActionPreference = 'Stop'
$dist = Join-Path $PSScriptRoot '..\dist'
$msi = @(Get-ChildItem -LiteralPath $dist -Filter '*.msi')
# dist also contains the desktop, CLI and core executables.
$nsis = @(Get-ChildItem -LiteralPath $dist -File -Filter '*-setup.exe')
if ($msi.Count -ne 1 -or $nsis.Count -ne 1) {
    throw 'Expected one MSI and one NSIS setup executable'
}

$root = Join-Path $env:ProgramFiles 'Singport'
$helper = Join-Path $root 'windows-tun\singport-helper.exe'
$dll = Join-Path $root 'windows-tun\wintun.dll'

function Invoke-Installer([string] $File, [string] $Arguments) {
    $process = Start-Process -FilePath $File -ArgumentList $Arguments -WindowStyle Hidden -Wait -PassThru
    if ($process.ExitCode -ne 0) {
        throw "$File exited with code $($process.ExitCode)"
    }
}

function Assert-Bundle {
    $cronet = Get-FileHash -LiteralPath (Join-Path $root 'libcronet.dll')
    if ($cronet.Hash -ne (Get-FileHash -LiteralPath (Join-Path $dist 'libcronet.dll')).Hash) {
        throw 'Installed Cronet does not match the staged sing-box dependency'
    }
    # A stale helper paired with its own stale manifest passes self-validation.
    # Compare with the actual staged payload before running the installed copy.
    foreach ($name in 'singport-helper.exe','sing-box.exe','wintun.dll','bundle-v2.sha256','Wintun-LICENSE.txt') {
        $expected = Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $dist "windows-tun\$name")
        $installed = Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $root "windows-tun\$name")
        if ($expected.Hash -ne $installed.Hash) {
            throw "Installed Windows TUN file differs from the release bundle: $name"
        }
    }
    & $helper tun-verify-install-v2
    if ($LASTEXITCODE -ne 0) {
        throw 'Installed TUN bundle did not pass path, ACL and hash validation'
    }
}

function Test-RunningCoreUpgrade {
    # Reproduce an orphan from a pre-job guardian. No listeners or OS takeover.
    # The second process has the same basename but belongs to another directory.
    $config = New-TemporaryFile
    $installed = $control = $null
    try {
        '{"log":{"disabled":true},"outbounds":[{"type":"direct"}]}' |
            Set-Content -LiteralPath $config.FullName -Encoding ascii
        $arguments = 'run -c "' + $config.FullName + '"'
        $installed = Start-Process -FilePath (Join-Path $root 'singport-core-sing-box.exe') -ArgumentList $arguments -WindowStyle Hidden -PassThru
        $control = Start-Process -FilePath (Join-Path $dist 'singport-core-sing-box.exe') -ArgumentList $arguments -WindowStyle Hidden -PassThru
        if ($installed.WaitForExit(1000) -or $control.HasExited) {
            throw 'Could not start the upgrade test cores'
        }
        Invoke-Installer $nsis[0].FullName '/S /UPDATE'
        if (!$installed.WaitForExit(5000)) { throw 'NSIS left the installed core running' }
        if ($control.HasExited) { throw 'NSIS stopped an unrelated core' }
    } finally {
        foreach ($child in $installed, $control) {
            if ($child -and !$child.HasExited) {
                $child.Kill()
                $child.WaitForExit()
            }
        }
        Remove-Item -LiteralPath $config.FullName
    }
}

function Assert-SingleInstallation {
    $entries = @(
        foreach ($view in @('Registry64', 'Registry32')) {
            $hive = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', $view)
            try {
                $uninstall = $hive.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall')
                if ($uninstall) {
                    try {
                        foreach ($name in $uninstall.GetSubKeyNames()) {
                            $entry = $uninstall.OpenSubKey($name)
                            if (!$entry) { continue }
                            try {
                                if ($entry.GetValue('DisplayName') -eq 'Singport') { "$view/$name" }
                            } finally { $entry.Dispose() }
                        }
                    } finally { $uninstall.Dispose() }
                }
            } finally { $hive.Dispose() }
        }
    )
    if ($entries.Count -ne 1) {
        throw "Expected exactly one installed Singport, found $($entries.Count): $entries"
    }
    return $entries[0]
}

if ($VerifyOnly) {
    Assert-Bundle
    $null = Assert-SingleInstallation
    return
}

$package = '"' + $msi[0].FullName + '"'
$msiexec = Join-Path $env:SystemRoot 'System32\msiexec.exe'
Invoke-Installer $msiexec "/i $package /qn /norestart"
Assert-Bundle
$originalRegistration = Assert-SingleInstallation
# Repeat the same package, then optionally a fresh build of the same version.
Invoke-Installer $msiexec "/i $package /qn /norestart"
Assert-Bundle
if ((Assert-SingleInstallation) -ne $originalRegistration) {
    throw 'Repeated MSI installation changed the product registration'
}
if ($RebuiltMsi) {
    $package = '"' + (Resolve-Path -LiteralPath $RebuiltMsi).Path + '"'
    Invoke-Installer $msiexec "/i $package /qn /norestart"
    Assert-Bundle
    if ((Assert-SingleInstallation) -eq $originalRegistration) {
        throw 'Rebuilt MSI did not replace the original ProductCode'
    }
}
# Verify the runtime rejects a damaged bundle, then exercise Windows Installer repair.
[IO.File]::WriteAllBytes($dll, [byte[]]@(0))
try {
    & $helper tun-verify-install-v2 2>$null
    if ($LASTEXITCODE -eq 0) { throw 'Damaged Wintun DLL passed validation' }
} finally {
    Invoke-Installer $msiexec "/fa $package /qn /norestart"
}
Assert-Bundle
Invoke-Installer $msiexec "/x $package /qn /norestart"
Invoke-Installer $nsis[0].FullName '/S'
Assert-Bundle
$nsisRegistration = Assert-SingleInstallation
Test-RunningCoreUpgrade
Assert-Bundle
if ((Assert-SingleInstallation) -ne $nsisRegistration) {
    throw 'Repeated NSIS installation changed the product registration'
}
Invoke-Installer (Join-Path $root 'uninstall.exe') '/S'
