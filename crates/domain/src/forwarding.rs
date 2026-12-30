//! Loopback listeners with a fixed destination and an optional route override.
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ForwardPolicy {
    #[default]
    Follow,
    Direct,
    Proxy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ForwardRule {
    pub listen_port: u16,
    pub address: String,
    pub target_port: u16,
    #[serde(default)]
    pub policy: ForwardPolicy,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PortForwarding {
    pub enabled: bool,
    pub rules: Vec<ForwardRule>,
}

impl PortForwarding {
    pub fn active(&self) -> &[ForwardRule] {
        if self.enabled { &self.rules } else { &[] }
    }
}

pub fn validate_rules(
    rules: &[ForwardRule],
    reserved: impl IntoIterator<Item = u16>,
) -> Result<(), String> {
    let mut ports: HashSet<_> = reserved.into_iter().collect();
    let mut local = HashMap::new();
    for (index, rule) in rules.iter().enumerate() {
        let host = rule.address.trim();
        let ip = host.parse::<IpAddr>().ok();
        let valid = ip.is_some()
            || (host.len() <= 253
                && host.split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || c == b'-')
                }));
        if rule.listen_port < 1024 || rule.target_port == 0 || !valid {
            return Err(format!(
                "第 {} 条转发规则需要本地端口 1024–65535、有效的目标域名或 IP 和目标端口 1–65535",
                index + 1
            ));
        }
        if !ports.insert(rule.listen_port) {
            return Err(format!(
                "本地端口 {} 重复或与其他监听端口冲突",
                rule.listen_port
            ));
        }
        if rule.policy != ForwardPolicy::Proxy
            && (host.eq_ignore_ascii_case("localhost")
                || ip.is_some_and(|addr| addr.is_loopback() || addr.is_unspecified()))
        {
            local.insert(rule.listen_port, rule.target_port);
        }
    }
    while let Some(&start) = local.keys().next() {
        let mut seen = HashSet::new();
        let mut current = start;
        while let Some(next) = local.remove(&current) {
            seen.insert(current);
            if seen.contains(&next) {
                return Err(format!("端口 {next} 的本地转发形成循环"));
            }
            current = next;
        }
    }
    Ok(())
}
