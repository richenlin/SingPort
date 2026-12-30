//! The elevated helper records physical interface state before the core can
//! change it. A fresh helper can recover this record after forced termination.
use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};
use windows_sys::Win32::{
    NetworkManagement::{
        IpHelper::{
            ConvertInterfaceGuidToLuid, ConvertInterfaceLuidToGuid, FreeMibTable,
            GetIpInterfaceEntry, GetIpInterfaceTable, InitializeIpInterfaceEntry,
            MIB_IPINTERFACE_ROW, MIB_IPINTERFACE_TABLE, SetIpInterfaceEntry,
        },
        Ndis::NET_LUID_LH,
    },
    Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC},
};
use windows_sys::core::GUID;

const JOURNAL: &str = r"C:\Program Files\Singport\windows-tun\run\network-v2.json";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Interface {
    guid: (u32, u16, u16, [u8; 8]),
    family: u16,
}

fn status(code: u32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

pub fn recovery_pending() -> io::Result<bool> {
    match std::fs::symlink_metadata(JOURNAL) {
        Ok(_) if super::regular(JOURNAL, false) => Ok(true),
        Ok(_) => Err(super::invalid("Windows TUN 恢复记录不是普通文件")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

pub fn capture_network() -> io::Result<()> {
    let mut table = std::ptr::null_mut();
    // SAFETY: the OS populates the pointer and owns the table allocation.
    status(unsafe { GetIpInterfaceTable(AF_UNSPEC, &mut table) })?;
    struct Table(*mut MIB_IPINTERFACE_TABLE);
    impl Drop for Table {
        fn drop(&mut self) {
            unsafe { FreeMibTable(self.0.cast()) };
        }
    }
    let table = Table(table);
    let mut interfaces = Vec::new();
    // SAFETY: GetIpInterfaceTable returns NumEntries contiguous rows at Table.
    let rows = unsafe {
        std::slice::from_raw_parts(
            std::ptr::addr_of!((*table.0).Table).cast::<MIB_IPINTERFACE_ROW>(),
            (*table.0).NumEntries as usize,
        )
    };
    for row in rows.iter().filter(|row| row.WeakHostSend) {
        let mut guid = GUID::default();
        status(unsafe { ConvertInterfaceLuidToGuid(&row.InterfaceLuid, &mut guid) })?;
        interfaces.push(Interface {
            guid: (guid.data1, guid.data2, guid.data3, guid.data4),
            family: row.Family,
        });
    }

    let mut file = tempfile::NamedTempFile::new_in(super::RUNTIME)?;
    serde_json::to_writer(&mut file, &interfaces).map_err(io::Error::other)?;
    file.as_file().sync_all()?;
    file.persist_noclobber(JOURNAL)
        .map_err(|error| error.error)?;
    Ok(())
}

pub fn restore_network() -> io::Result<()> {
    restore_interfaces()?;
    // The elevated caller holds the validated runtime lock. A killed helper
    // cannot drop its TempDir. Cleanup must not undo successful recovery or
    // leave a network journal pending on account of a locked log file.
    if let Err(error) = cleanup_sessions(Path::new(super::RUNTIME), super::install::check_acl) {
        eprintln!("Windows TUN session cleanup deferred: {error}");
    }
    Ok(())
}

fn restore_interfaces() -> io::Result<()> {
    if !recovery_pending()? {
        return Ok(());
    }
    if !super::network_cleared() && !super::clear_owned_adapter() {
        return Err(super::invalid("Windows TUN 网卡或路由仍在使用"));
    }
    let entries: Vec<Interface> =
        serde_json::from_reader(std::fs::File::open(JOURNAL)?).map_err(io::Error::other)?;
    let mut result = Ok(());
    for entry in entries {
        // Try all interfaces even when one has been detached. Keep the record
        // until every change can be verified, including on a subsequent retry.
        if let Err(error) = restore_interface(entry) {
            result = Err(error);
        }
    }
    result?;
    std::fs::remove_file(Path::new(JOURNAL))
}

fn cleanup_sessions(root: &Path, trusted: impl Fn(&str) -> io::Result<()>) -> io::Result<()> {
    use std::fs;
    // Never recurse. Only remove the exact six-character tempfile layout
    // and known regular files. Skip unknown entries and all reparse points.
    'directory: for entry in fs::read_dir(root)? {
        let entry = entry?;
        let name = entry.file_name();
        if !name
            .to_str()
            .and_then(|s| s.strip_prefix("singport-tun-"))
            .is_some_and(|s| s.len() == 6 && s.bytes().all(|b| b.is_ascii_alphanumeric()))
        {
            continue;
        }
        let dir = entry.path();
        let Some(path) = dir.to_str() else { continue };
        if !super::regular(path, true) || trusted(path).is_err() {
            continue;
        }
        let mut config = None;
        let mut logs = Vec::new();
        for item in fs::read_dir(&dir)? {
            let item = item?;
            if !matches!(
                item.file_name().to_str(),
                Some("config.json" | "check.log" | "run.log")
            ) || !item
                .path()
                .to_str()
                .is_some_and(|p| super::regular(p, false) && trusted(p).is_ok())
            {
                continue 'directory;
            }
            if item.file_name() == "config.json" {
                config = Some(item.path());
            } else {
                logs.push(item.path());
            }
        }
        // A matching name alone is insufficient (e.g. singport-tun-backup).
        // Keep the config until last so a locked log is retryable.
        let Some(config) = config else { continue };
        let input = io::Read::take(fs::File::open(&config)?, 64 * 1024);
        let Ok(value) = serde_json::from_reader::<_, serde_json::Value>(input) else {
            continue;
        };
        let inbound = &value["inbounds"][0];
        if inbound["type"] != "tun"
            || inbound["interface_name"] != crate::tun::INTERFACE
            || value["outbounds"][0]["tag"] != "bridge"
        {
            continue;
        }
        for log in logs {
            fs::remove_file(log)?;
        }
        fs::remove_file(config)?;
        fs::remove_dir(dir)?;
    }
    Ok(())
}

fn restore_interface(entry: Interface) -> io::Result<()> {
    if !matches!(entry.family, AF_INET | AF_INET6) {
        return Err(super::invalid("无效的 Windows TUN 接口地址族"));
    }
    let (data1, data2, data3, data4) = entry.guid;
    let guid = GUID {
        data1,
        data2,
        data3,
        data4,
    };
    let mut luid = NET_LUID_LH::default();
    status(unsafe { ConvertInterfaceGuidToLuid(&guid, &mut luid) })?;
    let mut row = MIB_IPINTERFACE_ROW {
        Family: entry.family,
        InterfaceLuid: luid,
        ..Default::default()
    };
    status(unsafe { GetIpInterfaceEntry(&mut row) })?;
    if !row.WeakHostSend {
        // Use the same single-field update as sing-tun. The initializer sets
        // the sentinel values for fields that SetIpInterfaceEntry must ignore.
        unsafe { InitializeIpInterfaceEntry(&mut row) };
        row.Family = entry.family;
        row.InterfaceLuid = luid;
        row.WeakHostSend = true;
        status(unsafe { SetIpInterfaceEntry(&mut row) })?;
        status(unsafe { GetIpInterfaceEntry(&mut row) })?;
    }
    if row.WeakHostSend {
        Ok(())
    } else {
        Err(super::invalid(
            "Windows TUN WeakHostSend 恢复未通过读回检查",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn orphan_cleanup_only_removes_known_trusted_session_files() {
        let root = tempfile::tempdir().unwrap();
        let make = |suffix: &str| {
            let dir = root.path().join(format!("singport-tun-{suffix}"));
            fs::create_dir(&dir).unwrap();
            fs::write(dir.join("config.json"), br#"{"inbounds":[{"type":"tun","interface_name":"singport-tun0"}],"outbounds":[{"tag":"bridge"}]}"#).unwrap();
            for file in ["check.log", "run.log"] {
                fs::write(dir.join(file), b"fixture").unwrap();
            }
            dir
        };
        let orphan = make("A7bcD0");
        let backup = make("backup");
        fs::write(backup.join("config.json"), b"{}").unwrap();
        let other = make("backup-1");
        let unexpected = make("Extra1");
        fs::write(unexpected.join("keep"), b"keep").unwrap();
        let denied = make("Denied");
        let nested = make("Nested");
        fs::remove_file(nested.join("run.log")).unwrap();
        fs::create_dir(nested.join("run.log")).unwrap();
        let lock = root.path().join("singport-tun-bridge.lock");
        fs::write(&lock, b"").unwrap();
        for _ in 0..2 {
            cleanup_sessions(root.path(), |p| {
                if Path::new(p) == denied {
                    Err(io::ErrorKind::PermissionDenied.into())
                } else {
                    Ok(())
                }
            })
            .unwrap();
        }
        assert!(!orphan.exists());
        assert!(lock.exists());
        for dir in [other, unexpected, denied, nested, backup] {
            assert!(dir.join("config.json").exists());
        }
    }
}
