//! One elevated Windows bridge per session. The GUI retains a private pipe and
//! checks the PID returned by UAC; the helper checks the pipe server PID.
use std::ffi::c_void;
use std::io;

mod install;
mod recovery;
pub(super) mod tailscale;
pub use install::validate_install;
pub use recovery::{capture_network, recovery_pending, restore_network};
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::windows::named_pipe::{
    ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
};
use windows_sys::Win32::{
    Foundation::{LocalFree, WAIT_OBJECT_0},
    Security::{
        Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW, CreateWellKnownSid,
        SECURITY_ATTRIBUTES, SECURITY_MAX_SID_SIZE, SetTokenInformation, TOKEN_ADJUST_DEFAULT,
        TOKEN_OWNER, TokenOwner, WinBuiltinAdministratorsSid,
    },
    Storage::FileSystem::SECURITY_IDENTIFICATION,
    System::{
        Com::{COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoUninitialize},
        Console::{AllocConsole, CTRL_BREAK_EVENT, GenerateConsoleCtrlEvent, GetConsoleCP},
        JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
            SetInformationJobObject,
        },
        Pipes::{GetNamedPipeClientProcessId, GetNamedPipeServerProcessId},
        Threading::{
            CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW, GetCurrentProcess, GetExitCodeProcess,
            GetProcessId, OpenProcessToken, WaitForSingleObject,
        },
    },
    UI::{
        Shell::{
            IsUserAnAdmin, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
            ShellExecuteExW,
        },
        WindowsAndMessaging::SW_HIDE,
    },
};

use super::{BRIDGE_CORE, HELPER, TunRequest};
use crate::PlatformError;

const ROOT: &str = r"C:\Program Files\Singport\windows-tun";
pub const RUNTIME: &str = r"C:\Program Files\Singport\windows-tun\run";
const MANIFEST: &str = r"C:\Program Files\Singport\windows-tun\bundle-v2.sha256";
const DLL: &str = r"C:\Program Files\Singport\windows-tun\wintun.dll";
const POWERSHELL: &str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}
fn pipe_name(nonce: &str) -> String {
    format!(r"\\.\pipe\singport-tun-{nonce}")
}
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

fn regular(path: &str, directory: bool) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|metadata| {
        metadata.file_attributes() & 0x400 == 0
            && if directory {
                metadata.is_dir()
            } else {
                metadata.is_file()
            }
    })
}

pub fn provisioned() -> bool {
    [r"C:\Program Files", r"C:\Program Files\Singport", ROOT]
        .iter()
        .all(|path| regular(path, true))
        && [HELPER, BRIDGE_CORE, DLL, MANIFEST]
            .iter()
            .all(|path| regular(path, false))
}

fn manifest_hashes(manifest: &str) -> io::Result<Vec<(String, String)>> {
    let mut lines = manifest.lines();
    if lines.next() != Some(concat!("singport-helper ", env!("CARGO_PKG_VERSION"))) {
        return Err(invalid("TUN 组件版本与当前程序不一致"));
    }
    let mut result = Vec::new();
    for line in lines.filter(|line| !line.trim().is_empty()) {
        let Some((hash, name)) = line.split_once(' ') else {
            return Err(invalid("TUN 组件清单格式无效"));
        };
        let name = name.strip_prefix([' ', '*']).unwrap_or(name);
        if hash.len() != 64
            || !hash
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        {
            return Err(invalid("TUN 组件清单的哈希无效"));
        }
        result.push((name.to_owned(), hash.to_owned()));
    }
    const EXPECTED: [&str; 3] = ["singport-helper.exe", "sing-box.exe", "wintun.dll"];
    if result.len() != EXPECTED.len()
        || EXPECTED.iter().any(|name| {
            !result
                .iter()
                .any(|(found, _)| found.eq_ignore_ascii_case(name))
        })
    {
        return Err(invalid("TUN 组件清单不完整"));
    }
    Ok(result)
}

fn file_sha256(path: &std::path::Path) -> io::Result<String> {
    use sha2::{Digest, Sha256};
    let mut file = std::fs::File::open(path)?;
    let mut hash = Sha256::new();
    io::copy(&mut file, &mut hash)?;
    Ok(format!("{:x}", hash.finalize()))
}

/// Check that a portable `windows-tun` folder is byte-for-byte the bundle this
/// program was built with. Returns the manifest payload hashes.
fn verify_portable_bundle(
    bundle: &std::path::Path,
    expected_manifest: &str,
) -> io::Result<Vec<(String, String)>> {
    if expected_manifest.trim().is_empty() {
        return Err(invalid("此构建未包含 TUN 组件，请使用完整安装包"));
    }
    let manifest = std::fs::read_to_string(bundle.join("bundle-v2.sha256"))?;
    if manifest.trim_end() != expected_manifest.trim_end() {
        return Err(invalid("免安装包里的 TUN 组件与当前程序版本不匹配"));
    }
    let hashes = manifest_hashes(&manifest)?;
    for (name, expected) in &hashes {
        let path = bundle.join(name);
        if !path.is_file() || &file_sha256(&path)? != expected {
            return Err(invalid(&format!("TUN 组件校验失败：{name}")));
        }
    }
    for name in ["Wintun-LICENSE.txt", "bundle-v2.sha256"] {
        if !bundle.join(name).is_file() {
            return Err(invalid(&format!("TUN 组件缺少文件：{name}")));
        }
    }
    Ok(hashes)
}

fn deploy_script(bundle: &std::path::Path, hashes: &[(String, String)]) -> String {
    let quote = |path: &std::path::Path| path.display().to_string().replace('\'', "''");
    let source = quote(bundle);
    let mut script = String::from(
        "$ErrorActionPreference='Stop'\n         $dest='C:\\Program Files\\Singport'\n         $tun=Join-Path $dest 'windows-tun'\n         New-Item -ItemType Directory -Force -Path $tun | Out-Null\n",
    );
    for name in [
        "singport-helper.exe",
        "sing-box.exe",
        "wintun.dll",
        "bundle-v2.sha256",
        "Wintun-LICENSE.txt",
    ] {
        script.push_str(&format!(
            "Copy-Item -LiteralPath '{source}\\{name}' -Destination (Join-Path $tun '{name}') -Force\n"
        ));
    }
    for (name, hash) in hashes {
        script.push_str(&format!(
            "if ((Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $tun '{name}')).Hash -ne '{hash}') {{ Remove-Item -LiteralPath (Join-Path $tun '{name}') -Force -ErrorAction SilentlyContinue; exit 2 }}\n"
        ));
    }
    script.push_str(
        "$ic = Join-Path $env:SystemRoot 'System32\\icacls.exe'\n         & $ic $dest /setowner '*S-1-5-32-544' | Out-Null; if ($LASTEXITCODE -ne 0) {{ exit 3 }}\n         & $ic $dest /inheritance:r '/grant:r' '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null; if ($LASTEXITCODE -ne 0) {{ exit 3 }}\n         & $ic $tun /reset /T | Out-Null; if ($LASTEXITCODE -ne 0) {{ exit 3 }}\n         & $ic $tun /setowner '*S-1-5-32-544' /T | Out-Null; if ($LASTEXITCODE -ne 0) {{ exit 3 }}\n         & (Join-Path $tun 'singport-helper.exe') tun-verify-install-v2 | Out-Null\n         if ($LASTEXITCODE -ne 0) {{ exit 4 }}\n         exit 0\n",
    );
    script
}

/// Install the TUN helper bundle shipped next to a portable executable into the
/// protected default directory. The user approves one UAC prompt; the elevated
/// script re-checks every payload hash before continuing.
pub fn deploy_portable_bundle(
    bundle: &std::path::Path,
    expected_manifest: &str,
) -> Result<(), PlatformError> {
    let result = (|| -> io::Result<()> {
        let hashes = verify_portable_bundle(bundle, expected_manifest)?;
        let script = deploy_script(bundle, &hashes);
        let encoded = {
            use base64::Engine;
            use base64::engine::general_purpose::STANDARD;
            let utf16: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
            STANDARD.encode(utf16)
        };
        let arguments = format!(
            "-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {encoded}"
        );
        let process = shell_execute(
            std::path::Path::new(POWERSHELL),
            &arguments,
            std::path::Path::new(r"C:\Windows\System32"),
        )
        .map_err(|error| {
            if error.raw_os_error() == Some(1223) {
                invalid("已取消 TUN 组件的管理员授权")
            } else {
                error
            }
        })?;
        if unsafe { WaitForSingleObject(process.as_raw_handle(), 120_000) } != WAIT_OBJECT_0 {
            return Err(io::Error::other("部署 TUN 组件超时"));
        }
        let mut exit = 1;
        if unsafe { GetExitCodeProcess(process.as_raw_handle(), &mut exit) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if exit != 0 {
            return Err(io::Error::other(format!(
                "部署 TUN 组件失败（管理员脚本退出码 {exit}）"
            )));
        }
        validate_install()?;
        Ok(())
    })();
    result.map_err(|error| PlatformError::InvalidState(error.to_string()))
}

fn ps(script: &str) -> bool {
    use base64::Engine;
    let script = script
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect::<Vec<_>>();
    let encoded = base64::engine::general_purpose::STANDARD.encode(script);
    let child = Command::new(POWERSHELL)
        .env_clear()
        .env("SystemRoot", r"C:\Windows")
        .env("WINDIR", r"C:\Windows")
        .env("PATH", r"C:\Windows\System32")
        .env(
            "PSModulePath",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\Modules",
        )
        .current_dir(r"C:\Windows\System32")
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-EncodedCommand",
            &encoded,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    let Ok(mut child) = child else { return false };
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(25));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
}

pub fn lock_runtime() -> io::Result<crate::InstanceGuard> {
    if !is_admin()
        || std::fs::canonicalize(std::env::current_exe()?)? != std::fs::canonicalize(HELPER)?
    {
        return Err(invalid(
            "Windows TUN requires the installed elevated helper",
        ));
    }
    validate_install()?;
    set_runtime_owner()?;
    let lock = std::path::Path::new(RUNTIME).join("singport-tun-bridge.lock");
    match std::fs::symlink_metadata(&lock) {
        Ok(metadata) if !metadata.is_file() || metadata.file_attributes() & 0x400 != 0 => {
            return Err(invalid("Windows TUN lock is not a regular file"));
        }
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    match crate::acquire_single_instance(&lock).map_err(io::Error::other)? {
        crate::InstanceOutcome::Primary(guard) => Ok(guard),
        crate::InstanceOutcome::AlreadyRunning(_) => {
            Err(invalid("Windows TUN bridge already in use"))
        }
    }
}

fn set_runtime_owner() -> io::Result<()> {
    // The medium-integrity user also has the user's SID. If that SID owns the
    // files created by the helper, it can change their DACL despite inheritance.
    let mut sid = [0u32; SECURITY_MAX_SID_SIZE as usize / size_of::<u32>()];
    let mut size = SECURITY_MAX_SID_SIZE;
    let sid = sid.as_mut_ptr().cast();
    let mut token = null_mut();
    // SAFETY: aligned storage holds the full well-known SID and token out handle.
    if unsafe { CreateWellKnownSid(WinBuiltinAdministratorsSid, null_mut(), sid, &mut size) } == 0
        || unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_DEFAULT, &mut token) } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let owner = TOKEN_OWNER { Owner: sid };
    if unsafe {
        SetTokenInformation(
            token.as_raw_handle(),
            TokenOwner,
            (&owner as *const TOKEN_OWNER).cast(),
            size_of::<TOKEN_OWNER>() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn interface_ready() -> bool {
    ps(r#"
$ErrorActionPreference = 'Stop'
foreach ($pair in @(@('172.30.254.1','198.51.100.20'), @('fd5b:67f3:2a9c::1','2001:db8::20'))) {
  $i = Get-NetIPAddress -InterfaceAlias 'singport-tun0' -IPAddress $pair[0]
  $r = Find-NetRoute -RemoteIPAddress $pair[1] | Where-Object { $_.CimClass.CimClassName -eq 'MSFT_NetRoute' }
  if (!$r -or $r.InterfaceIndex -ne $i.InterfaceIndex) { exit 1 }
}
exit 0
"#)
}

pub fn network_cleared() -> bool {
    ps(r#"
$ErrorActionPreference = 'Stop'
$i = @(Get-NetIPAddress | Where-Object { $_.IPAddress -in @('172.30.254.1','fd5b:67f3:2a9c::1') })
if ($i.Count) { exit 1 }
$a = @(Get-NetIPInterface | Where-Object { $_.InterfaceAlias -eq 'singport-tun0' })
if ($a.Count) {
  $r = @(Get-NetRoute | Where-Object { $_.InterfaceIndex -in $a.InterfaceIndex })
  if ($r.Count) { exit 1 }
}
exit 0
"#)
}

fn clear_owned_adapter() -> bool {
    // sing-tun derives the adapter GUID from MD5("wintun" + interface name).
    // An unrelated device reusing the alias must never be modified.
    ps(r#"
$ErrorActionPreference = 'Stop'
$a = @(Get-NetAdapter -IncludeHidden | Where-Object {
  $_.Name -eq 'singport-tun0' -and [guid]$_.InterfaceGuid -eq [guid]'86384023-0cb4-0b76-aec1-6829986218d7'
})
if ($a.Count -ne 1) { exit 1 }
$idx = $a[0].ifIndex
Get-NetRoute -PolicyStore ActiveStore | Where-Object { $_.InterfaceIndex -eq $idx } |
  Remove-NetRoute -Confirm:$false
Get-NetIPAddress -PolicyStore ActiveStore | Where-Object {
  $_.InterfaceIndex -eq $idx -and $_.IPAddress -in @('172.30.254.1','fd5b:67f3:2a9c::1')
} | Remove-NetIPAddress -Confirm:$false
Set-DnsClientServerAddress -InterfaceIndex $idx -ResetServerAddresses
exit 0
"#) && network_cleared()
}

pub fn is_admin() -> bool {
    // SAFETY: queries the current process token.
    unsafe { IsUserAnAdmin() != 0 }
}

pub fn open_for_helper(nonce: &str, caller: u32) -> io::Result<NamedPipeClient> {
    if !is_admin() || nonce.len() != 32 || !nonce.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(invalid("invalid elevated pipe invocation"));
    }
    let pipe = open_client(nonce)?;
    let mut pid = 0;
    // SAFETY: pipe owns the connected handle and pid points to writable storage.
    if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut pid) } == 0 || pid != caller
    {
        return Err(invalid("pipe server is not the requesting app process"));
    }
    Ok(pipe)
}

fn open_client(nonce: &str) -> io::Result<NamedPipeClient> {
    // Tokio opens an overlapped handle. Limit the unelevated server to token
    // identification even though the client is elevated.
    ClientOptions::new()
        .security_qos_flags(SECURITY_IDENTIFICATION)
        .open(pipe_name(nonce))
}

fn server(nonce: &str) -> io::Result<NamedPipeServer> {
    // Limit access to the creating token's owner and LocalSystem. A different
    // admin account used in the UAC prompt is deliberately not supported.
    let descriptor = wide("D:P(A;;GA;;;OW)(A;;GA;;;SY)");
    let mut sd: *mut c_void = null_mut();
    // SAFETY: descriptor is null-terminated; Windows allocates sd on success.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            descriptor.as_ptr(),
            1,
            &mut sd,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let mut attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    // SAFETY: attributes and its descriptor live until CreateNamedPipe returns.
    let pipe = unsafe {
        ServerOptions::new()
            .first_pipe_instance(true)
            .reject_remote_clients(true)
            .max_instances(1)
            .create_with_security_attributes_raw(
                pipe_name(nonce),
                (&mut attributes as *mut SECURITY_ATTRIBUTES).cast(),
            )
    };
    unsafe { LocalFree(sd) };
    pipe
}

fn elevate(nonce: &str) -> io::Result<OwnedHandle> {
    validate_install()?;
    shell_execute(
        std::path::Path::new(HELPER),
        &format!("tun-pipe-v2 {nonce} {}", std::process::id()),
        std::path::Path::new(ROOT),
    )
}

pub async fn recover_pending() -> Result<(), PlatformError> {
    if !recovery_pending()? {
        return Ok(());
    }
    tokio::task::spawn_blocking(|| {
        validate_install()?;
        let process = shell_execute(
            std::path::Path::new(HELPER),
            "tun-recover-v2",
            std::path::Path::new(ROOT),
        )?;
        if unsafe { WaitForSingleObject(process.as_raw_handle(), 15_000) } != WAIT_OBJECT_0 {
            return Err(io::Error::other("Windows TUN 恢复尚未完成"));
        }
        let mut exit = 1;
        if unsafe { GetExitCodeProcess(process.as_raw_handle(), &mut exit) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if exit != 0 || recovery_pending()? {
            return Err(io::Error::other("Windows TUN 网络恢复失败，请重试恢复"));
        }
        Ok(())
    })
    .await
    .map_err(io::Error::other)?
    .map_err(|error| elevation_error(error, true))?;
    Ok(())
}

fn elevation_error(error: io::Error, recovering: bool) -> PlatformError {
    if error.raw_os_error() == Some(windows_sys::Win32::Foundation::ERROR_CANCELLED as i32) {
        let message = if recovering {
            "已取消 Windows TUN 恢复授权，请重试恢复网络"
        } else {
            "已取消 Windows TUN 管理员授权"
        };
        PlatformError::PermissionDenied(message.into())
    } else if recovering {
        PlatformError::Io(error)
    } else {
        PlatformError::PermissionDenied(format!("无法启动 Windows TUN helper：{error}"))
    }
}

fn shell_execute(
    exe: &std::path::Path,
    parameters: &str,
    directory: &std::path::Path,
) -> io::Result<OwnedHandle> {
    use std::os::windows::ffi::OsStrExt;
    let wide_os = |value: &std::ffi::OsStr| value.encode_wide().chain([0]).collect::<Vec<_>>();
    let verb = wide("runas");
    let exe = wide_os(exe.as_os_str());
    let args = wide(parameters);
    let directory = wide_os(directory.as_os_str());
    // SAFETY: initialized for this blocking worker only; all strings and the
    // structure are live until the synchronous ShellExecuteEx call returns.
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = std::mem::size_of_val(&info) as u32;
    info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    info.lpVerb = verb.as_ptr();
    info.lpFile = exe.as_ptr();
    info.lpParameters = args.as_ptr();
    info.lpDirectory = directory.as_ptr();
    info.nShow = SW_HIDE;
    let init = unsafe {
        CoInitializeEx(
            null(),
            (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
        )
    };
    if init < 0 {
        return Err(io::Error::other("cannot initialize Windows UAC launcher"));
    }
    let result = unsafe { ShellExecuteExW(&mut info) };
    let failure = io::Error::last_os_error();
    unsafe { CoUninitialize() };
    if result == 0 || info.hProcess.is_null() {
        return Err(failure);
    }
    Ok(unsafe { OwnedHandle::from_raw_handle(info.hProcess) })
}

#[derive(Debug)]
pub struct Lease {
    pipe: Option<NamedPipeServer>,
    process: OwnedHandle,
}

impl Lease {
    pub async fn launch() -> Result<Self, PlatformError> {
        let nonce = uuid::Uuid::new_v4().simple().to_string();
        let pipe = server(&nonce)?;
        let process = tokio::task::spawn_blocking(move || elevate(&nonce))
            .await
            .map_err(io::Error::other)?
            .map_err(|error| elevation_error(error, false))?;
        Ok(Self {
            pipe: Some(pipe),
            process,
        })
    }

    pub async fn wait_ready(&mut self, request: &TunRequest) -> Result<(), PlatformError> {
        let pipe = self.pipe.as_mut().expect("lease has not been stopped");
        tokio::time::timeout(Duration::from_secs(10), pipe.connect())
            .await
            .map_err(|_| invalid("Windows TUN helper did not connect"))??;
        let mut pid = 0;
        // SAFETY: both handles remain owned for the duration of the checks.
        if unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle(), &mut pid) } == 0
            || pid == 0
            || pid != unsafe { GetProcessId(self.process.as_raw_handle()) }
        {
            return Err(invalid("pipe peer does not match the elevated TUN helper").into());
        }
        let mut frame = serde_json::to_vec(request).map_err(io::Error::other)?;
        frame.push(b'\n');
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (read_half, mut write_half) = tokio::io::split(pipe);
        let mut reader = BufReader::new(read_half);
        let mut ready = String::new();
        let written =
            tokio::time::timeout(Duration::from_secs(5), write_half.write_all(&frame)).await;
        match written {
            Err(_) => return Err(invalid("Windows TUN request timed out").into()),
            Ok(Err(error)) => {
                // The helper may have closed the pipe after reporting a startup
                // failure; read whatever it wrote before reporting the error.
                let _ = tokio::time::timeout(
                    Duration::from_secs(1),
                    (&mut reader).take(2048).read_line(&mut ready),
                )
                .await;
                let detail = ready.trim();
                if !detail.is_empty() {
                    return Err(invalid(detail).into());
                }
                let exit = if self.exited() {
                    let mut code = 0u32;
                    if unsafe { GetExitCodeProcess(self.process.as_raw_handle(), &mut code) } != 0 {
                        format!("（退出码 {code}）")
                    } else {
                        String::new()
                    }
                } else {
                    String::new()
                };
                return Err(invalid(&format!(
                    "Windows TUN helper 在就绪前关闭了管道{exit}：{error}"
                ))
                .into());
            }
            Ok(Ok(())) => {}
        }
        tokio::time::timeout(
            Duration::from_secs(30),
            (&mut reader).take(2048).read_line(&mut ready),
        )
        .await
        .map_err(|_| invalid("Windows TUN helper readiness timed out"))??;
        if ready != "ready\n" {
            let detail = ready.trim();
            let detail = if detail.is_empty() {
                "Windows TUN helper 没有确认网卡和路由"
            } else {
                detail
            };
            return Err(invalid(detail).into());
        }
        Ok(())
    }

    pub fn exited(&self) -> bool {
        // SAFETY: this is a nonblocking query on an owned process handle.
        unsafe { WaitForSingleObject(self.process.as_raw_handle(), 0) == WAIT_OBJECT_0 }
    }

    pub async fn stop(&mut self) -> Result<(), PlatformError> {
        drop(self.pipe.take());
        let deadline = Instant::now() + Duration::from_secs(12);
        while !self.exited() {
            if Instant::now() >= deadline {
                return Err(PlatformError::InvalidState(
                    "Windows TUN helper 尚未退出".into(),
                ));
            }
            tokio::time::sleep(Duration::from_millis(60)).await;
        }
        recover_pending().await?;
        if !tokio::task::spawn_blocking(network_cleared)
            .await
            .map_err(io::Error::other)?
        {
            return Err(PlatformError::InvalidState(
                "Windows TUN 路由尚未恢复".into(),
            ));
        }
        Ok(())
    }
}

pub fn guard_core_lifetime() -> io::Result<()> {
    // Join the job before spawning any core. Descendants inherit membership
    // from the helper even if the helper is killed during process creation.
    // The helper holds the only job handle for its entire process lifetime.
    static JOB: std::sync::OnceLock<OwnedHandle> = std::sync::OnceLock::new();
    let handle = unsafe { CreateJobObjectW(null(), null()) };
    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
    let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    // SAFETY: the information buffer matches the Windows job info class.
    if unsafe {
        SetInformationJobObject(
            handle.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            std::mem::size_of_val(&info) as u32,
        )
    } == 0
        || unsafe { AssignProcessToJobObject(handle.as_raw_handle(), GetCurrentProcess()) } == 0
    {
        return Err(io::Error::last_os_error());
    }
    JOB.set(handle)
        .map_err(|_| io::Error::other("TUN helper job is already initialized"))
}

pub fn prepare_core(command: &mut Command) -> io::Result<()> {
    // CTRL_BREAK targets the child's process group in the helper's console.
    // The helper itself must not share the child's process group.
    if unsafe { GetConsoleCP() == 0 && AllocConsole() == 0 } {
        return Err(io::Error::last_os_error());
    }
    command.creation_flags(CREATE_NEW_PROCESS_GROUP);
    Ok(())
}

pub fn request_core_stop(child: &Child) {
    // SAFETY: caller owns the child started in its own process group.
    unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, child.id()) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancelled_uac_is_distinct_from_a_failed_recovery() {
        for recovering in [false, true] {
            let error = elevation_error(io::Error::from_raw_os_error(1223), recovering);
            assert!(
                matches!(&error, PlatformError::PermissionDenied(s) if s.contains("已取消") && s.contains("恢复") == recovering)
            );
        }
        assert!(matches!(
            elevation_error(io::Error::from_raw_os_error(2), true),
            PlatformError::Io(_)
        ));
    }

    #[test]
    fn portable_bundle_is_verified_against_the_compiled_manifest() {
        use sha2::{Digest, Sha256};
        let dir = tempfile::tempdir().unwrap();
        let mut manifest = format!("singport-helper {}\n", env!("CARGO_PKG_VERSION"));
        for name in ["singport-helper.exe", "sing-box.exe", "wintun.dll"] {
            let bytes = name.as_bytes();
            std::fs::write(dir.path().join(name), bytes).unwrap();
            let hash = format!("{:x}", Sha256::digest(bytes));
            manifest.push_str(&format!("{hash} *{name}\n"));
        }
        std::fs::write(dir.path().join("bundle-v2.sha256"), &manifest).unwrap();
        std::fs::write(dir.path().join("Wintun-LICENSE.txt"), b"license").unwrap();
        let hashes = verify_portable_bundle(dir.path(), &manifest).expect("valid bundle");
        assert_eq!(hashes.len(), 3);
        assert!(verify_portable_bundle(dir.path(), "other manifest").is_err());
        std::fs::write(dir.path().join("wintun.dll"), b"tampered").unwrap();
        assert!(verify_portable_bundle(dir.path(), &manifest).is_err());
        std::fs::write(dir.path().join("wintun.dll"), b"wintun.dll").unwrap();
        let wrong_version = manifest.replace(env!("CARGO_PKG_VERSION"), "0.0.1");
        std::fs::write(dir.path().join("bundle-v2.sha256"), &wrong_version).unwrap();
        assert!(verify_portable_bundle(dir.path(), &wrong_version).is_err());
    }

    #[tokio::test]
    async fn pipe_replies_while_lease_read_is_pending() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let nonce = uuid::Uuid::new_v4().simple().to_string();
        let mut server = server(&nonce).unwrap();
        let client = open_client(&nonce).unwrap();
        server.connect().await.unwrap();
        let (mut read, mut write) = tokio::io::split(client);
        let mut buffer = [0];
        let mut eof = std::pin::pin!(read.read(&mut buffer));
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut eof)
                .await
                .is_err()
        );
        write.write_all(b"ready\n").await.unwrap();
        let mut ready = [0; 6];
        tokio::time::timeout(Duration::from_secs(2), server.read_exact(&mut ready))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&ready, b"ready\n");
        drop(server);
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), eof)
                .await
                .unwrap()
                .unwrap(),
            0
        );
    }
}
