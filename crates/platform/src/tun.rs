//! Narrow unprivileged client for the platform TUN bridge. The administrator
//! provisions the helper and its core separately from the user's core store.
use serde::{Deserialize, Serialize};

use crate::PlatformError;

#[cfg(target_os = "linux")]
pub const HELPER: &str = "/usr/local/libexec/singport/singport-helper";
#[cfg(target_os = "linux")]
pub const BRIDGE_CORE: &str = "/usr/local/libexec/singport/sing-box";
#[cfg(target_os = "macos")]
pub const HELPER: &str = "/Library/PrivilegedHelperTools/singport/singport-helper";
#[cfg(target_os = "macos")]
pub const BRIDGE_CORE: &str = "/Library/PrivilegedHelperTools/singport/sing-box";
#[cfg(windows)]
pub const HELPER: &str = r"C:\Program Files\Singport\windows-tun\singport-helper.exe";
#[cfg(windows)]
pub const BRIDGE_CORE: &str = r"C:\Program Files\Singport\windows-tun\sing-box.exe";
pub const ADDRESS: &str = "172.30.254.1/30";
pub const ADDRESS_V4: &str = "172.30.254.1";
pub const ADDRESS_V6: &str = "fd5b:67f3:2a9c::1";
#[cfg(target_os = "macos")]
pub const MAC_DNS_ADDRESS: &str = "198.18.0.53";
#[cfg(windows)]
pub mod windows;
/// Snapshot at connect time. The elevated helper reads its own table, never
/// accepting arbitrary route exclusions or interface names over IPC.
pub fn tailscale_routes() -> Vec<String> {
    #[cfg(windows)]
    {
        windows::tailscale::routes()
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

pub const INTERFACE: &str = "singport-tun0";
pub const ROUTE_TABLE: u32 = 18622;
pub const RULE_INDEX: u32 = 18622;

#[cfg(target_os = "linux")]
pub fn ip_query(args: &[&str]) -> Option<String> {
    let ip = ["/usr/sbin/ip", "/usr/bin/ip"]
        .into_iter()
        .find(|path| trusted_executable(path.as_ref()).is_ok())?;
    let output = std::process::Command::new(ip)
        .args(args)
        .env_clear()
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).into_owned())
}

#[cfg(target_os = "linux")]
pub fn network_cleared() -> bool {
    if std::path::Path::new("/sys/class/net")
        .join(INTERFACE)
        .exists()
    {
        return false;
    }
    ["-4", "-6"].into_iter().all(|family| {
        ip_query(&[family, "-N", "rule", "show"]).is_some_and(|text| {
            !text.lines().any(|line| {
                line.split_ascii_whitespace()
                    .collect::<Vec<_>>()
                    .windows(2)
                    .any(|pair| pair == ["lookup", &ROUTE_TABLE.to_string()])
            })
        }) && ip_query(&[family, "-N", "route", "show", "table", "all"]).is_some_and(|text| {
            !text.lines().any(|line| {
                line.split_ascii_whitespace()
                    .collect::<Vec<_>>()
                    .windows(2)
                    .any(|pair| pair == ["table", &ROUTE_TABLE.to_string()])
            })
        })
    })
}

#[cfg(windows)]
pub fn network_cleared() -> bool {
    windows::network_cleared()
}

#[cfg(any(target_os = "macos", test))]
fn mac_tun_interfaces(output: &str) -> Vec<String> {
    let mut name = "";
    let mut matches = Vec::new();
    for line in output.lines() {
        if !line.starts_with(char::is_whitespace) {
            name = line.split_once(':').map_or("", |(name, _)| name);
            continue;
        }
        let mut parts = line.split_ascii_whitespace();
        let kind = parts.next();
        let ip = parts.next().unwrap_or("").split('%').next().unwrap_or("");
        if name.starts_with("utun")
            && ((kind == Some("inet") && ip == ADDRESS_V4)
                || (kind == Some("inet6") && ip == ADDRESS_V6))
            && !matches.iter().any(|known| known == name)
        {
            matches.push(name.to_owned());
        }
    }
    matches
}

#[cfg(target_os = "macos")]
pub fn mac_interface() -> Option<String> {
    let interfaces = mac_interfaces()?;
    if interfaces.len() == 1 {
        interfaces.into_iter().next()
    } else {
        None
    }
}

#[cfg(target_os = "macos")]
fn mac_interfaces() -> Option<Vec<String>> {
    let output = std::process::Command::new("/sbin/ifconfig")
        .arg("-a")
        .env_clear()
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| mac_tun_interfaces(&String::from_utf8_lossy(&output.stdout)))
}

#[cfg(target_os = "macos")]
fn mac_route_interface(destination: &str) -> std::io::Result<Option<String>> {
    let mut command = std::process::Command::new("/sbin/route");
    command.args(["-n", "get"]);
    if destination.contains(':') {
        command.arg("-inet6");
    }
    let output = command
        .arg(destination)
        .env_clear()
        .env("LC_ALL", "C")
        .output()?;
    parse_mac_route(
        output.status.success(),
        &String::from_utf8_lossy(&output.stdout),
        &String::from_utf8_lossy(&output.stderr),
    )
}

#[cfg(any(target_os = "macos", test))]
fn parse_mac_route(success: bool, stdout: &str, stderr: &str) -> std::io::Result<Option<String>> {
    // Darwin route(8) can report a missing route on stderr and still exit 0.
    if stdout.trim().is_empty()
        && matches!(
            stderr.trim(),
            "route: writing to routing socket: not in table"
                | "route: writing to routing socket: Network is unreachable"
        )
    {
        return Ok(None);
    }
    if !success || !stderr.trim().is_empty() {
        return Err(std::io::Error::other("macOS route readback failed"));
    }
    stdout
        .lines()
        .find_map(|line| {
            line.trim()
                .strip_prefix("interface:")
                .map(str::trim)
                .filter(|name| !name.is_empty())
                .map(str::to_owned)
        })
        .map(Some)
        .ok_or_else(|| std::io::Error::other("macOS route readback is missing an interface"))
}

#[cfg(target_os = "macos")]
pub fn mac_has_capture_routes(name: &str) -> bool {
    ["198.51.100.20", "2001:db8::20", MAC_DNS_ADDRESS]
        .into_iter()
        .all(|destination| {
            mac_route_interface(destination)
                .is_ok_and(|interface| interface.as_deref() == Some(name))
        })
}

#[cfg(target_os = "macos")]
pub fn mac_has_residual_routes(name: &str) -> bool {
    ["198.51.100.20", "2001:db8::20", MAC_DNS_ADDRESS]
        .into_iter()
        .any(|destination| {
            match mac_route_interface(destination) {
                Ok(interface) => interface.as_deref() == Some(name),
                Err(_) => true, // Unknown is not evidence of successful cleanup.
            }
        })
}

#[cfg(target_os = "macos")]
pub fn validate_apple_install() -> std::io::Result<()> {
    for path in [HELPER, BRIDGE_CORE] {
        trusted_executable(path.as_ref())?;
        for entry in std::path::Path::new(path).ancestors() {
            let output = std::process::Command::new("/bin/ls")
                .arg("-lde")
                .arg(entry)
                .env_clear()
                .env("LC_ALL", "C")
                .output()?;
            // POSIX mode alone does not exclude inherited ACL writes.
            if !output.status.success()
                || String::from_utf8_lossy(&output.stdout)
                    .lines()
                    .skip(1)
                    .any(|line| line.split_ascii_whitespace().any(|token| token == "allow"))
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "unexpected ACL on administrator-installed TUN path",
                ));
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub fn network_cleared() -> bool {
    mac_interfaces().is_some_and(|interfaces| interfaces.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_without_lan_direct_default_to_true() {
        let parsed: TunRequest =
            serde_json::from_str(r#"{"socks_port":10808,"upstream":"192.0.2.1"}"#).unwrap();
        assert!(parsed.lan_direct);
        assert!(
            serde_json::to_value(&parsed)
                .unwrap()
                .get("lan_direct")
                .is_none()
        );
        let parsed: TunRequest = serde_json::from_str(
            r#"{"socks_port":10808,"upstream":"192.0.2.1","lan_direct":false}"#,
        )
        .unwrap();
        assert!(!parsed.lan_direct);
        assert_eq!(serde_json::to_value(&parsed).unwrap()["lan_direct"], false);
    }

    #[test]
    fn compact_table_is_bounded_and_never_application_scoped() {
        let mut req: TunRequest = serde_json::from_value(serde_json::json!({
            "socks_port":10808,"upstream":"192.0.2.1","bridge_password":"a".repeat(32),
            "rules":[{"target":{"domain-suffix-list":vec!["x.test";8192]},"action":"proxy"}]
        }))
        .unwrap();
        assert!(req.validate_for(true).is_ok());
        let r = &mut req.rules.as_mut().unwrap()[0];
        r.applications.push("/app".into());
        assert!(!r.valid());
        r.applications.clear();
        r.target = TunRuleTarget::DomainSuffixList(vec!["".into()]);
        assert!(!r.valid());
        r.target = TunRuleTarget::DomainSuffixList(vec!["foo..bar".into()]);
        assert!(!r.valid());
        r.target = TunRuleTarget::DomainSuffixList(vec!["x.test".into(); 8193]);
        assert!(req.validate_for(true).is_err());
        req.rules = Some(vec![]);
        req.doh = Some("127.0.0.1".parse().unwrap());
        assert!(req.validate_for(true).is_err());
    }

    #[test]
    fn rule_bounds_accept_windows_paths_and_the_exact_limit_and_reject_overflow() {
        let rule = |count: usize| -> Vec<TunRule> {
            (0..count)
                .map(|_| TunRule {
                    applications: vec![r"C:\Apps\client.exe".into()],
                    process_names: Vec::new(),
                    target: TunRuleTarget::Any,
                    action: TunRuleAction::Proxy,
                })
                .collect()
        };
        let request = |rules: Vec<TunRule>| TunRequest {
            doh: None,
            socks_port: 10808,
            bridge_password: Some("a".repeat(32)),
            upstream: "192.0.2.1".parse().unwrap(),
            rules: Some(rules),
            lan_direct: true,
        };
        assert!(request(rule(256)).validate_for(true).is_ok());
        assert!(request(rule(257)).validate_for(true).is_err());
        assert!(
            request(rule(1)).validate_for(true).is_ok(),
            "windows paths are accepted"
        );
        let mut invalid = request(rule(1));
        assert!(invalid.validate_for(false).is_err());
        invalid.bridge_password = None;
        assert!(invalid.validate_for(true).is_err());
        invalid.bridge_password = Some("a".repeat(32));
        invalid.rules = None;
        assert!(invalid.validate_for(true).is_err());
        let huge = TunRule {
            applications: (0..32)
                .map(|index| format!("/{}{index}", "a".repeat(4092)))
                .collect(),
            process_names: Vec::new(),
            target: TunRuleTarget::Any,
            action: TunRuleAction::Proxy,
        };
        let mut boundary = request(vec![huge]);
        let excess = serde_json::to_vec(&boundary).unwrap().len() - MAX_REQUEST_BYTES as usize;
        assert!(excess > 0);
        assert!(boundary.validate_for(true).is_err());
        let path = &mut boundary.rules.as_mut().unwrap()[0].applications[0];
        path.truncate(path.len() - excess);
        assert_eq!(
            serde_json::to_vec(&boundary).unwrap().len() as u64,
            MAX_REQUEST_BYTES
        );
        assert!(boundary.validate_for(true).is_ok());
        boundary.rules.as_mut().unwrap()[0].applications[0].push('x');
        assert!(boundary.validate_for(true).is_err());
    }

    #[test]
    fn darwin_missing_ipv6_route_can_exit_successfully() {
        assert_eq!(
            parse_mac_route(true, "", "route: writing to routing socket: not in table\n").unwrap(),
            None
        );
        assert_eq!(
            parse_mac_route(true, "  interface: utun5\n", "")
                .unwrap()
                .as_deref(),
            Some("utun5")
        );
        assert!(parse_mac_route(true, "", "route: unexpected error").is_err());
        assert!(parse_mac_route(true, "", "").is_err());
    }
    #[test]
    fn identifies_only_utun_interfaces_with_the_session_addresses() {
        let output = "utun0: flags=8051
	inet6 fe80::1%utun0 prefixlen 64
utun8: flags=8051
	inet 172.30.254.1 --> 172.30.254.1 netmask 0xfffffffc
	inet6 fd5b:67f3:2a9c::1%utun8 prefixlen 126
en0: flags=8863
	inet 172.30.254.1
";
        assert_eq!(mac_tun_interfaces(output), ["utun8"]);
    }
}

// Unverified platforms must opt in at build time on BOTH sides of the lease.
pub const RULE_ROUTING_SUPPORTED: bool = cfg!(target_os = "macos")
    || (cfg!(any(windows, target_os = "linux"))
        && matches!(option_env!("SINGPORT_TEST_TUN_RULES_BUILD"),Some(v) if matches!(v.as_bytes(),b"1")));
pub const MAX_SUFFIXES: usize = 8192;
pub const LIST_CAPABILITY: &str = "tun-rules-v4";

pub fn supports_lists() -> bool {
    if !RULE_ROUTING_SUPPORTED || !provisioned() {
        return false;
    }
    #[cfg(windows)]
    if windows::validate_install().is_err() {
        return false;
    }
    let mut command = std::process::Command::new(HELPER);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000);
    }
    #[cfg(unix)]
    command.env_clear();
    command.arg("tun-features").output().is_ok_and(|out| {
        out.status.success() && String::from_utf8_lossy(&out.stdout).trim() == LIST_CAPABILITY
    })
}
pub const RULE_CAPABILITY: &str = "tun-rules-v3";
pub const GLOBAL_CAPABILITY: &str = "tun-global-v3";
pub const MAX_RULES: usize = 256;
pub const MAX_REQUEST_BYTES: u64 = 128 * 1024;

/// Whether a TUN rule request can actually run on this machine: on macOS the
/// installed helper must also understand the structured rule protocol.
pub fn rule_routing_ready() -> bool {
    #[cfg(target_os = "macos")]
    {
        RULE_ROUTING_SUPPORTED && provisioned() && helper_compatible(true)
    }
    #[cfg(not(target_os = "macos"))]
    {
        supports_lists()
    }
}

/// Why rule routing is not available here, for the preflight message.
pub fn rule_routing_unavailable_reason() -> &'static str {
    if RULE_ROUTING_SUPPORTED {
        "已部署的 TUN helper 版本过旧，请更新以启用规则分流"
    } else {
        "当前平台尚未开放 TUN 规则分流"
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunRule {
    #[serde(default)]
    pub applications: Vec<String>,
    /// Executable file names matched regardless of install path.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub process_names: Vec<String>,
    pub target: TunRuleTarget,
    pub action: TunRuleAction,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum TunRuleTarget {
    Any,
    Domain(String),
    DomainSuffix(String),
    DomainSuffixList(Vec<String>),
    IpCidr(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TunRuleAction {
    Proxy,
    Direct,
    Block,
}

impl TunRule {
    fn valid(&self) -> bool {
        let target = match &self.target {
            TunRuleTarget::Any => !self.applications.is_empty() || !self.process_names.is_empty(),
            TunRuleTarget::Domain(value) | TunRuleTarget::DomainSuffix(value) => {
                !value.is_empty()
                    && value.len() <= 253
                    && value.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_')
                    })
            }
            TunRuleTarget::DomainSuffixList(values) => {
                self.applications.is_empty()
                    && self.process_names.is_empty()
                    && !values.is_empty()
                    && values.len() <= MAX_SUFFIXES
                    && values.iter().all(|value| {
                        !value.is_empty()
                            && value.len() <= 253
                            && value.split('.').all(|label| {
                                !label.is_empty()
                                    && label.len() <= 63
                                    && label.bytes().all(|b| {
                                        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')
                                    })
                            })
                    })
            }
            TunRuleTarget::IpCidr(value) => {
                value.split_once('/').is_some_and(|(ip, bits)| {
                    match (ip.parse::<std::net::IpAddr>(), bits.parse::<u8>()) {
                        (Ok(std::net::IpAddr::V4(_)), Ok(bits)) => bits <= 32,
                        (Ok(std::net::IpAddr::V6(_)), Ok(bits)) => bits <= 128,
                        _ => false,
                    }
                })
            }
        };
        target
            && self.applications.len() + self.process_names.len() <= 32
            && self.applications.iter().all(|path| {
                (path.starts_with('/')
                    || path.starts_with(r"\\")
                    || path.as_bytes().get(..3).is_some_and(|prefix| {
                        prefix[0].is_ascii_alphabetic()
                            && prefix[1] == b':'
                            && matches!(prefix[2], b'/' | b'\\')
                    }))
                    && path.len() <= 4096
                    && !path.chars().any(char::is_control)
            })
            && self.process_names.iter().all(|name| {
                !name.is_empty()
                    && name.len() <= 255
                    && !name.contains(['/', '\\'])
                    && !name.chars().any(char::is_control)
            })
    }
}

fn is_default_lan_direct(value: &bool) -> bool {
    *value
}

fn default_lan_direct() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunRequest {
    /// Only numeric, public DoH endpoints via the unprivileged bridge.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doh: Option<std::net::Ipv4Addr>,
    pub socks_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bridge_password: Option<String>,
    pub upstream: std::net::Ipv4Addr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules: Option<Vec<TunRule>>,
    /// The "LAN direct" switch: when off, private networks are captured by
    /// TUN and handled by the rules/policy instead of being excluded.
    // v1 helpers always exclude LAN and reject unknown fields.
    #[serde(
        default = "default_lan_direct",
        skip_serializing_if = "is_default_lan_direct"
    )]
    pub lan_direct: bool,
}

impl TunRequest {
    /// Read-only checks for the calling app. Repeat them at lease creation.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub fn check_installation(&self) -> Result<(), PlatformError> {
        if (self.doh.is_some()
            || self
                .rules
                .iter()
                .flatten()
                .any(|r| matches!(r.target, TunRuleTarget::DomainSuffixList(_))))
            && !supports_lists()
        {
            return Err(PlatformError::Unsupported("请在设置 → 内核更新 TUN 助手"));
        }
        if !provisioned() {
            return Err(PlatformError::PermissionDenied(
                "请由管理员部署 TUN helper 与专用内核".into(),
            ));
        }
        #[cfg(target_os = "macos")]
        validate_apple_install()?;
        if (self.rules.is_some() || !self.lan_direct) && !helper_compatible(self.rules.is_some()) {
            return Err(PlatformError::Unsupported(
                "请更新 TUN helper 以使用规则分流或关闭局域网直连",
            ));
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), PlatformError> {
        self.validate_for(RULE_ROUTING_SUPPORTED)
    }

    fn validate_for(&self, supports_rules: bool) -> Result<(), PlatformError> {
        if self.doh.is_some_and(|ip| {
            ip.is_loopback()
                || ip.is_private()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_broadcast()
                || ip.is_documentation()
                || ip.octets()[0] == 0
                || ip.octets()[0] >= 240
                || ip == self.upstream
                || matches!(
                    ip.octets(),
                    [100, 64..=127, _, _] | [198, 18..=19, _, _] | [192, 0, 0, _]
                )
        }) {
            return Err(PlatformError::InvalidState("TUN DoH 地址无效".into()));
        }
        if self.socks_port < 1024
            || self.upstream.is_unspecified()
            || self.upstream.is_multicast()
            || self.upstream.is_broadcast()
            || self.upstream.is_loopback()
        {
            return Err(PlatformError::InvalidState(
                "TUN 需要有效的 IPv4 节点和本机 SOCKS 端口".into(),
            ));
        }
        match (&self.rules, &self.bridge_password) {
            (None, None) => {}
            (Some(_), Some(password))
                if password.len() == 32 && password.bytes().all(|b| b.is_ascii_hexdigit()) => {}
            _ => return Err(PlatformError::InvalidState("TUN 规则入口凭据无效".into())),
        }
        if let Some(rules) = &self.rules {
            if !supports_rules {
                return Err(PlatformError::Unsupported("此平台的 TUN 暂只支持全局代理"));
            }
            let suffixes: usize = rules
                .iter()
                .map(|r| match &r.target {
                    TunRuleTarget::DomainSuffixList(v) => v.len(),
                    TunRuleTarget::DomainSuffix(_) => 1,
                    _ => 0,
                })
                .sum();
            if suffixes > MAX_SUFFIXES
                || rules.len() > MAX_RULES
                || rules.iter().any(|rule| !rule.valid())
                || serde_json::to_vec(self)
                    .map_err(std::io::Error::other)?
                    .len() as u64
                    > MAX_REQUEST_BYTES
            {
                return Err(PlatformError::InvalidState(
                    "TUN 规则无效或超出大小限制".into(),
                ));
            }
        }
        Ok(())
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn trusted_executable(path: &std::path::Path) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    for (index, entry) in path.ancestors().enumerate() {
        let metadata = std::fs::symlink_metadata(entry)?;
        if metadata.uid() != 0
            || metadata.mode() & 0o022 != 0
            || metadata.is_symlink()
            || (index == 0
                && (!metadata.is_file()
                    || metadata.mode() & 0o111 == 0
                    || metadata.mode() & 0o6000 != 0))
            || (index > 0 && !metadata.is_dir())
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "untrusted TUN executable path",
            ));
        }
    }
    Ok(())
}

/// Whether this platform has a TUN implementation that can ever be provisioned.
/// Even when false for `provisioned()`, the desktop may offer the mode as
/// unavailable with an explanation instead of hiding it entirely.
pub fn supported() -> bool {
    cfg!(any(windows, target_os = "macos", target_os = "linux"))
}

pub fn provisioned() -> bool {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    return trusted_executable(HELPER.as_ref()).is_ok()
        && trusted_executable(BRIDGE_CORE.as_ref()).is_ok();
    #[cfg(windows)]
    return windows::provisioned();
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    false
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn helper_compatible(rules: bool) -> bool {
    std::process::Command::new(HELPER)
        .arg("tun-capabilities")
        .env_clear()
        .output()
        .is_ok_and(|output| {
            output.status.success()
                && (output.stdout == format!("{RULE_CAPABILITY}\n").as_bytes()
                    || (!rules
                        && (output.stdout == b"tun-rules-v2\n"
                            || output.stdout == format!("{GLOBAL_CAPABILITY}\n").as_bytes())))
        })
}

#[derive(Debug)]
pub struct TunLease {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    child: Option<std::process::Child>,
    #[cfg(target_os = "macos")]
    interface: Option<String>,
    #[cfg(windows)]
    windows: windows::Lease,
}

impl TunLease {
    #[cfg(windows)]
    pub async fn launch_windows(request: &TunRequest) -> Result<Self, PlatformError> {
        request.validate()?;
        Ok(Self {
            windows: windows::Lease::launch().await?,
        })
    }

    #[cfg(windows)]
    pub async fn wait_windows_ready(&mut self, request: &TunRequest) -> Result<(), PlatformError> {
        self.windows.wait_ready(request).await
    }

    #[cfg(not(windows))]
    pub async fn start(request: &TunRequest) -> Result<Self, PlatformError> {
        request.validate()?;
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        return Err(PlatformError::Unsupported("此平台尚未提供 TUN 特权服务"));
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            use std::io::{BufRead, BufReader, Read, Write};
            use std::process::{Command, Stdio};
            use std::time::Duration;
            request.check_installation()?;
            let mut child = Command::new("/usr/bin/sudo")
                .args(["-n", "--", HELPER, "tun-stdio"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()?;
            let stdout = child.stdout.take().expect("piped stdout");
            let mut lease = Self {
                child: Some(child),
                #[cfg(target_os = "macos")]
                interface: None,
            };
            let input = lease
                .child
                .as_mut()
                .unwrap()
                .stdin
                .as_mut()
                .expect("piped stdin");
            serde_json::to_writer(&mut *input, request).map_err(std::io::Error::other)?;
            input.write_all(b"\n")?;
            input.flush()?;
            let (sender, mut receiver) = tokio::sync::oneshot::channel();
            std::thread::spawn(move || {
                let mut line = String::new();
                let read = BufReader::new(stdout).take(256).read_line(&mut line);
                let _ = sender.send(read.map(|_| line));
            });
            let answer = tokio::time::timeout(Duration::from_secs(30), &mut receiver)
                .await
                .ok()
                .and_then(Result::ok)
                .and_then(Result::ok);
            if answer.as_deref() != Some("ready\n") || lease.exited() {
                return Err(PlatformError::PermissionDenied(
                    "TUN 未就绪：检查管理员授权、虚拟网卡、路由冲突和专用内核".into(),
                ));
            }
            #[cfg(target_os = "macos")]
            {
                lease.interface = mac_interface();
                if !lease
                    .interface
                    .as_deref()
                    .is_some_and(mac_has_capture_routes)
                {
                    lease.stop().await?;
                    return Err(PlatformError::InvalidState(
                        "macOS utun 接口或路由读回失败".into(),
                    ));
                }
            }
            Ok(lease)
        }
    }

    pub fn exited(&mut self) -> bool {
        #[cfg(windows)]
        return self.windows.exited();
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        return self
            .child
            .as_mut()
            .is_none_or(|child| !matches!(child.try_wait(), Ok(None)));
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        true
    }

    pub async fn stop(&mut self) -> Result<(), PlatformError> {
        #[cfg(windows)]
        self.windows.stop().await?;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if let Some(child) = self.child.as_mut() {
            drop(child.stdin.take());
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(8);
            while child.try_wait()?.is_none() {
                if std::time::Instant::now() >= deadline {
                    return Err(PlatformError::InvalidState(
                        "TUN helper 未退出，请重试恢复网络".into(),
                    ));
                }
                tokio::time::sleep(std::time::Duration::from_millis(40)).await;
            }
            loop {
                #[cfg(target_os = "macos")]
                let residual = self
                    .interface
                    .as_deref()
                    .is_some_and(mac_has_residual_routes);
                #[cfg(target_os = "linux")]
                let residual = false;
                if network_cleared() && !residual {
                    break;
                }
                if std::time::Instant::now() >= deadline {
                    return Err(PlatformError::InvalidState(
                        "TUN 接口或路由尚未清理，请由管理员检查".into(),
                    ));
                }
                tokio::time::sleep(std::time::Duration::from_millis(40)).await;
            }
        }
        Ok(())
    }
}

impl Drop for TunLease {
    fn drop(&mut self) {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if let Some(mut child) = self.child.take() {
            drop(child.stdin.take());
            if matches!(child.try_wait(), Ok(None)) {
                std::thread::spawn(move || {
                    let _ = child.wait();
                });
            }
        }
    }
}
