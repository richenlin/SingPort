use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use windows_sys::Win32::{
    NetworkManagement::{
        IpHelper::{
            ConvertInterfaceAliasToLuid, FreeMibTable, GetIpForwardTable2, MIB_IPFORWARD_ROW2,
            MIB_IPFORWARD_TABLE2,
        },
        Ndis::NET_LUID_LH,
    },
    Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC},
};

// Never turn an exit node, an advertised subnet or the entire shared
// address space into a proxy exception. Windows installs v4 host routes
// and normally one v6 aggregate for the tailnet.
fn peer_prefix(ip: IpAddr, bits: u8) -> Option<String> {
    match ip {
        IpAddr::V4(v4) if bits == 32 && matches!(v4.octets(), [100, 64..=127, _, _]) => {}
        IpAddr::V6(v6)
            if matches!(bits, 48 | 128) && v6.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0] => {}
        _ => return None,
    }
    Some(format!("{ip}/{bits}"))
}

struct Table(*mut MIB_IPFORWARD_TABLE2);
impl Drop for Table {
    fn drop(&mut self) {
        // SAFETY: only constructed on successful GetIpForwardTable2.
        unsafe { FreeMibTable(self.0.cast()) };
    }
}

pub(crate) fn routes() -> Vec<String> {
    let mut luid = NET_LUID_LH::default();
    let alias = super::wide(singport_domain::TAILSCALE_INTERFACE);
    // SAFETY: alias is NUL terminated and both output pointers are writable.
    if unsafe { ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut luid) } != 0 {
        return Vec::new();
    }
    let mut raw = std::ptr::null_mut();
    if unsafe { GetIpForwardTable2(AF_UNSPEC, &mut raw) } != 0 {
        return Vec::new();
    }
    let table = Table(raw);
    // SAFETY: the OS owns NumEntries rows starting at Table until FreeMibTable.
    let rows = unsafe {
        std::slice::from_raw_parts(
            std::ptr::addr_of!((*table.0).Table).cast::<MIB_IPFORWARD_ROW2>(),
            (*table.0).NumEntries as usize,
        )
    };
    let mut routes = Vec::new();
    for row in rows {
        let dest = &row.DestinationPrefix;
        // SAFETY: compare the full LUID and read only the family-selected
        // sockaddr member. Address bytes are in network order in memory.
        let ip = unsafe {
            if row.InterfaceLuid.Value != luid.Value {
                continue;
            }
            match dest.Prefix.si_family {
                AF_INET => IpAddr::V4(Ipv4Addr::from(
                    dest.Prefix.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(),
                )),
                AF_INET6 => IpAddr::V6(Ipv6Addr::from(dest.Prefix.Ipv6.sin6_addr.u.Byte)),
                _ => continue,
            }
        };
        if let Some(prefix) = peer_prefix(ip, dest.PrefixLength) {
            routes.push(prefix);
        }
    }
    routes.sort_unstable();
    routes.dedup();
    routes
}

#[test]
fn only_tailnet_destinations_can_be_excluded() {
    for (addr, bits, allowed) in [
        ("100.64.0.1", 32, true),
        ("100.127.127.77", 32, true),
        ("100.64.0.0", 10, false),
        ("100.128.0.1", 32, false),
        ("0.0.0.0", 0, false),
        ("192.168.1.0", 24, false),
        ("fd7a:115c:a1e0::", 48, true),
        ("fd7a:115c:a1e0::53", 128, true),
        ("fd7a:115c:a1e1::", 48, false),
        ("::", 0, false),
    ] {
        assert_eq!(
            peer_prefix(addr.parse().unwrap(), bits).is_some(),
            allowed,
            "{addr}/{bits}"
        );
    }
}
