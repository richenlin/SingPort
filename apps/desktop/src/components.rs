//! Offline repair payload, bound to this executable at build time.
use sha2::{Digest, Sha256};
use singport_platform::{AppPaths, tun};
use std::{
    fs, io,
    path::{Path, PathBuf},
};

struct Component {
    name: &'static str,
    hash: &'static str,
    bytes: &'static [u8],
}
include!(concat!(env!("OUT_DIR"), "/components.rs"));

fn component(name: &str) -> &'static Component {
    PAYLOAD
        .iter()
        .find(|item| item.name == name)
        .expect("build-time component")
}

impl Component {
    fn matches(&self, path: &Path) -> bool {
        let check = || -> io::Result<bool> {
            let meta = fs::symlink_metadata(path)?;
            if !meta.is_file() {
                return Ok(false);
            }
            let mut hash = Sha256::new();
            io::copy(&mut fs::File::open(path)?, &mut hash)?;
            Ok(format!("{:x}", hash.finalize()) == self.hash)
        };
        check().unwrap_or(false)
    }

    fn extract(&self, path: &Path) -> io::Result<()> {
        let mut file = tempfile::NamedTempFile::new_in(path.parent().unwrap())?;
        io::copy(&mut flate2::read::GzDecoder::new(self.bytes), &mut file)?;
        if !self.matches(file.path()) {
            return Err(io::Error::other("内置组件校验失败"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.as_file()
                .set_permissions(fs::Permissions::from_mode(0o755))?;
        }
        file.persist(path)?;
        Ok(())
    }
}

fn recovery_dir(paths: &AppPaths) -> PathBuf {
    paths
        .core_bin_dir()
        .join("recovery")
        .join(component("sing-box").hash)
}

fn core_path(dir: &Path) -> PathBuf {
    dir.join(format!(
        "singport-core-sing-box{}",
        std::env::consts::EXE_SUFFIX
    ))
}

pub fn recovered(paths: &AppPaths) -> Option<PathBuf> {
    let dir = recovery_dir(paths);
    let path = core_path(&dir);
    if !component("sing-box").matches(&path) {
        return None;
    }
    #[cfg(windows)]
    if !component("libcronet.dll").matches(&dir.join("libcronet.dll")) {
        return None;
    }
    Some(path)
}

pub fn restore_core(paths: &AppPaths) -> io::Result<PathBuf> {
    let dir = recovery_dir(paths);
    fs::create_dir_all(&dir)?;
    #[cfg(windows)]
    component("libcronet.dll").extract(&dir.join("libcronet.dll"))?;
    let path = core_path(&dir);
    component("sing-box").extract(&path)?;
    Ok(path)
}

pub fn tun_ready() -> bool {
    if !tun::provisioned() {
        return false;
    }
    #[cfg(windows)]
    {
        let dir = Path::new(tun::HELPER).parent().unwrap();
        tun::windows::validate_install().is_ok()
            && component("bundle-v2.sha256").matches(&dir.join("bundle-v2.sha256"))
    }
    #[cfg(unix)]
    {
        #[cfg(target_os = "macos")]
        if tun::validate_apple_install().is_err() {
            return false;
        }
        component("singport-helper").matches(Path::new(tun::HELPER))
            && component("sing-box").matches(Path::new(tun::BRIDGE_CORE))
            && std::process::Command::new("/usr/bin/sudo")
                .args(["-n", "-l", "--", tun::HELPER, "tun-stdio"])
                .output()
                .is_ok_and(|o| o.status.success())
    }
}

pub fn deploy() -> io::Result<()> {
    let stage = tempfile::tempdir()?;
    let dir = stage.path();
    #[cfg(windows)]
    {
        for name in [
            "singport-helper.exe",
            "wintun.dll",
            "Wintun-LICENSE.txt",
            "bundle-v2.sha256",
        ] {
            component(name).extract(&dir.join(name))?;
        }
        component("sing-box").extract(&dir.join("sing-box.exe"))?;
        let manifest = fs::read_to_string(dir.join("bundle-v2.sha256"))?;
        singport_platform::tun::windows::deploy_portable_bundle(dir, &manifest)
            .map_err(io::Error::other)?;
    }
    #[cfg(unix)]
    {
        for name in ["singport-helper", "sing-box"] {
            component(name).extract(&dir.join(name))?;
        }
        authorize(dir)?;
    }
    Ok(())
}

#[cfg(unix)]
fn authorize(dir: &Path) -> io::Result<()> {
    use std::process::Command;
    let uid = Command::new("/usr/bin/id").arg("-u").output()?;
    let uid = String::from_utf8_lossy(&uid.stdout)
        .trim()
        .parse::<u32>()
        .map_err(io::Error::other)?;
    if uid == 0 {
        return Err(io::Error::other("请以普通用户启动桌面应用"));
    }
    let script = include_str!("install-tun.sh");
    let args = [
        dir.as_os_str(),
        component("singport-helper").hash.as_ref(),
        component("sing-box").hash.as_ref(),
        uid.to_string().as_ref(),
    ]
    .map(|s| s.to_owned());
    #[cfg(target_os = "macos")]
    let output = Command::new("/usr/bin/osascript")
        .args([
            "-e",
            r#"on run argv
        set cmd to "/bin/sh -c " & quoted form of (item 1 of argv) & " singport"
        repeat with i from 2 to count of argv
            set cmd to cmd & " " & quoted form of (item i of argv)
        end repeat
        do shell script cmd with administrator privileges
    end run"#,
            script,
        ])
        .args(args)
        .output()?;
    #[cfg(target_os = "linux")]
    let output = Command::new("/usr/bin/pkexec")
        .args(["/bin/sh", "-c", script, "singport"])
        .args(args)
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "TUN 安装未完成 ({}) {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_repair_survives_restart_and_detects_damage() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = AppPaths::new(tmp.path());
        assert!(recovered(&paths).is_none());
        let path = restore_core(&paths).unwrap();
        assert_eq!(recovered(&AppPaths::new(tmp.path())), Some(path.clone()));
        fs::write(&path, b"broken").unwrap();
        assert!(recovered(&paths).is_none());
        assert_eq!(restore_core(&paths).unwrap(), path);
        let output = std::process::Command::new(&path)
            .arg("version")
            .output()
            .unwrap();
        assert!(output.status.success());
        assert!(output.stdout.starts_with(b"sing-box version "));
    }

    #[test]
    fn helper_payload_is_executable_and_tamper_is_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let name = if cfg!(windows) {
            "singport-helper.exe"
        } else {
            "singport-helper"
        };
        let item = component(name);
        let path = tmp.path().join(name);
        item.extract(&path).unwrap();
        let result = std::process::Command::new(&path)
            .arg("tun-capabilities")
            .output()
            .unwrap();
        assert!(result.status.success());
        assert_eq!(
            String::from_utf8(result.stdout).unwrap().trim(),
            if tun::RULE_ROUTING_SUPPORTED {
                tun::RULE_CAPABILITY
            } else {
                tun::GLOBAL_CAPABILITY
            }
        );
        let bad = Component {
            name: item.name,
            hash: "wrong",
            bytes: item.bytes,
        };
        assert!(bad.extract(&path).is_err());
        assert!(item.matches(&path));
    }
}
