# Tauri signs unsigned EXE/DLL resources during bundling. Finalize their bytes
# before staging the manifest and compiling the embedded repair payload.
param([Parameter(Mandatory)][string] $Stage)
$ErrorActionPreference = 'Stop'
$thumbprint = $env:V2RAYR_WINDOWS_THUMBPRINT
if (!$thumbprint) { throw 'Missing Windows signing identity' }
$kits = Get-ItemPropertyValue 'HKLM:\SOFTWARE\Microsoft\Windows Kits\Installed Roots' KitsRoot10
$tool = Get-ChildItem "$kits\bin\*\x64\signtool.exe" |
    Sort-Object { [version]$_.Directory.Parent.Name } -Descending | Select-Object -First 1
if (!$tool) { throw 'Windows SDK signtool.exe missing' }
foreach ($name in 'windows-tun\singport-helper.exe','windows-tun\sing-box.exe','libcronet.dll','windows-tun\wintun.dll') {
    $file = Join-Path $Stage $name
    $signature = Get-AuthenticodeSignature -LiteralPath $file
    if ($signature.Status -eq 'NotSigned') {
        if ($name -like '*wintun.dll') { throw 'Expected vendor-signed Wintun' }
        & $tool.FullName sign /sha1 $thumbprint /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 $file
        if ($LASTEXITCODE) { throw "Could not sign $name" }
    }
    & $tool.FullName verify /pa $file
    if ($LASTEXITCODE) { throw "Invalid signature on $name" }
}
