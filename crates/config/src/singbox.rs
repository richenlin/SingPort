//! sing-box emitter (1.11+ schema).
//!
//! Only what we actually configure is emitted; anything the user did not ask for
//! (`fakeip`, extra inbounds) stays absent so the kernel uses its own defaults.

use serde_json::{Map, Value, json};
use singport_domain::{CoreKind, Hysteria2Obfs, Protocol, TlsOptions, Transport, VmessSecurity};

use crate::capability::choose_core;
use crate::plan::{RoutingMode, RuleAction, RuleSetKind, SessionPlan};
use crate::{ConfigError, EmittedConfig, Format};

pub const PROXY_TAG: &str = "proxy";

fn probe_inbound(port: u16, password: &str) -> Value {
    json!({"type":"mixed","tag":"probe-in","users":[{"username":"probe","password":password}],"listen":"127.0.0.1","listen_port":port})
}

/// Fetch the initial PAC via the selected outbound before opening user
/// listeners. No LAN, forwarding, API, shared cache or OS takeover here.
pub fn pac_bootstrap(plan: &SessionPlan, port: u16, password: &str) -> Result<String, ConfigError> {
    choose_core(&plan.profile)?;
    let mut root = json!({
        "log": {"level":"error"},
        "inbounds": [probe_inbound(port, password)],
        "dns": {"servers": [{"tag": "dns-local", "type": "local"}]},
        "route": {"default_domain_resolver": "dns-local", "final": PROXY_TAG}
    });
    if let Some(endpoints) = wireguard_endpoints(plan)? {
        root["endpoints"] = endpoints;
    } else {
        root["outbounds"] = json!([proxy_outbound(plan)?]);
    }
    Ok(root.to_string())
}

fn wireguard_endpoints(plan: &SessionPlan) -> Result<Option<Value>, ConfigError> {
    if let Protocol::WireGuard(wg) = &plan.profile.protocol {
        if wg.local_address.is_empty() {
            return Err(ConfigError::Inconsistent(
                "WireGuard 节点缺少本地地址前缀".into(),
            ));
        }
        let mut peer = json!({
            "address": plan.profile.address, "port": plan.profile.port, "public_key": wg.public_key,
            "allowed_ips": ["0.0.0.0/0", "::/0"]
        });
        if let Some(key) = &wg.preshared_key {
            peer["pre_shared_key"] = json!(key.expose());
        }
        if let Some(reserved) = plan.profile.extra.get("reserved").and_then(Value::as_str) {
            let bytes: Result<Vec<u8>, _> = reserved
                .split(',')
                .map(|part| part.trim().parse())
                .collect();
            let bytes = bytes.ok().filter(|bytes| bytes.len() == 3).ok_or_else(|| {
                ConfigError::Inconsistent("WireGuard reserved 须为三个 0–255 的字节".into())
            })?;
            peer["reserved"] = json!(bytes);
        }
        return Ok(Some(json!([{
            "type": "wireguard", "tag": PROXY_TAG, "system": false, "address": wg.local_address,
            "private_key": wg.private_key.expose(), "mtu": wg.mtu, "peers": [peer]
        }])));
    }
    Ok(None)
}

pub fn emit(plan: &SessionPlan) -> Result<EmittedConfig, ConfigError> {
    choose_core(&plan.profile)?;

    let mut root = Map::new();
    root.insert(
        "log".into(),
        json!({"level": log_level(&plan.log_level), "timestamp": true}),
    );
    root.insert("dns".into(), dns(plan)?);

    let mut inbounds = vec![mixed_inbound(plan)];
    if let Some(lan) = &plan.inbound.lan {
        inbounds.push(
            json!({"type":"mixed","tag":"lan-in","listen":lan.address,"listen_port":lan.http_port,
            "users":[{"username":crate::LAN_USERNAME,"password":lan.password}]}),
        );
    }
    for rule in &plan.inbound.forwards {
        inbounds.push(json!({
            "type": "direct", "tag": format!("forward-{}", rule.listen_port),
            "listen": "127.0.0.1", "listen_port": rule.listen_port,
            "override_address": rule.address.trim(), "override_port": rule.target_port,
        }));
    }
    if let Some((port, password)) = &plan.inbound.bridge {
        inbounds.push(json!({
            "type":"socks", "tag":"tun-bridge-in", "listen":"127.0.0.1", "listen_port":port,
            "users":[{"username":"tun","password":password}]
        }));
    }
    // Loopback only, and unreachable by user traffic: the route below sends
    // everything that enters here to the node, which is what makes the
    // post-connect probe an honest measurement of the node.
    if let Some((port, password)) = &plan.inbound.probe {
        inbounds.push(probe_inbound(*port, password));
    }
    if let Some(tun) = &plan.tun {
        inbounds.push(tun_inbound(tun));
    }
    root.insert("inbounds".into(), Value::Array(inbounds));
    if let Some(endpoints) = wireguard_endpoints(plan)? {
        root.insert("endpoints".into(), endpoints);
        root.insert(
            "outbounds".into(),
            json!([{"type":"direct","tag":"direct","domain_resolver":"dns-local"}]),
        );
    } else {
        root.insert("outbounds".into(), outbounds(plan)?);
    }
    if use_tailscale(plan) {
        root.get_mut("outbounds").unwrap().as_array_mut().unwrap().push(json!({
            "type":"direct","tag":"tailscale-direct","bind_interface":singport_domain::TAILSCALE_INTERFACE
        }));
    }
    root.insert("route".into(), route(plan));
    root.insert(
        "experimental".into(),
        json!({
            "clash_api": {
                "external_controller": format!("127.0.0.1:{}", plan.api.port),
                "secret": plan.api.secret,
            },
            "cache_file": {"enabled": true, "path": format!("{}/cache.db", plan.data_dir)},
        }),
    );

    let body = serde_json::to_string_pretty(&Value::Object(root))?;
    let mut emitted = EmittedConfig::new(CoreKind::SingBox, Format::Json, body);
    if plan.dns.fake_ip {
        emitted = emitted.with_note("FakeIP 需要 TUN，本版本未启用，已忽略该设置");
    }
    if plan.rule_sets.is_empty() && plan.policy == RoutingMode::Rule {
        emitted = emitted.with_note("规则模式按有序路由计划匹配，未命中直连");
    }
    Ok(emitted)
}

fn log_level(level: &str) -> &str {
    match level {
        "trace" | "debug" | "info" | "warn" | "error" => level,
        _ => "info",
    }
}

fn mixed_inbound(plan: &SessionPlan) -> Value {
    let mut inbound = Map::new();
    inbound.insert("type".into(), json!("mixed"));
    inbound.insert("tag".into(), json!("mixed-in"));
    inbound.insert("listen".into(), json!(plan.inbound.listen));
    inbound.insert("listen_port".into(), json!(plan.inbound.port));
    Value::Object(inbound)
}

fn tun_inbound(tun: &crate::plan::TunPlan) -> Value {
    let interface = if tun.interface.is_empty() {
        "utun9".to_owned()
    } else {
        tun.interface.clone()
    };
    let mut inbound = Map::new();
    inbound.insert("type".into(), json!("tun"));
    inbound.insert("tag".into(), json!("tun-in"));
    inbound.insert("interface_name".into(), json!(interface));
    inbound.insert(
        "address".into(),
        json!(["172.19.0.1/30", "fdfe:dcba:9876::1/126"]),
    );
    inbound.insert("mtu".into(), json!(tun.mtu));
    inbound.insert("auto_route".into(), json!(true));
    inbound.insert("strict_route".into(), json!(true));
    inbound.insert("stack".into(), json!("mixed"));
    Value::Object(inbound)
}

fn dns(plan: &SessionPlan) -> Result<Value, ConfigError> {
    // Windows ships no active `localhost` entry in its hosts file, so the
    // system resolver answers NXDOMAIN and a direct `localhost` connection
    // through the proxy fails. `dns-hosts` answers that one name; the route
    // resolves it before anything else, because outbounds name `dns-local`
    // as their resolver directly and DNS rules are never consulted.
    let mut servers = vec![
        json!({"tag": "dns-hosts", "type": "hosts", "predefined": {"localhost": ["127.0.0.1", "::1"]}}),
        json!({"tag": "dns-local", "type": "local"}),
    ];
    let addresses: Vec<&str> = if plan.dns.servers.is_empty() {
        vec!["https://1.1.1.1/dns-query"]
    } else {
        plan.dns.servers.iter().map(String::as_str).collect()
    };
    if plan.policy != RoutingMode::Direct {
        for (index, address) in addresses.into_iter().enumerate() {
            servers.push(dns_server(address, index)?);
        }
    }
    Ok(json!({
        "servers": servers,
        "final": if plan.policy == RoutingMode::Direct { "dns-local" } else { "dns-remote-0" },
        "strategy": dns_strategy(&plan.dns.strategy),
    }))
}

fn dns_server(address: &str, index: usize) -> Result<Value, ConfigError> {
    let invalid = || ConfigError::InvalidPlan(format!("第 {} 个 DNS 地址不受支持", index + 1));
    let address = if let Ok(ip) = address.parse::<std::net::Ipv6Addr>() {
        format!("udp://[{ip}]")
    } else if !address.contains("://") {
        format!("udp://{address}")
    } else {
        address.to_owned()
    };
    let url = url::Url::parse(&address).map_err(|_| invalid())?;
    let kind = url.scheme();
    if !matches!(kind, "https" | "tls" | "tcp" | "udp" | "quic" | "h3")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(invalid());
    }
    let host = url.host().ok_or_else(invalid)?;
    let server = match &host {
        url::Host::Domain(domain) => domain.to_string(),
        url::Host::Ipv4(ip) => ip.to_string(),
        url::Host::Ipv6(ip) => ip.to_string(),
    };
    let mut value = json!({"type": kind, "tag": format!("dns-remote-{index}"), "server": server, "detour": PROXY_TAG});
    if matches!(host, url::Host::Domain(_)) {
        value["domain_resolver"] = json!("dns-local");
    }
    if let Some(port) = url.port() {
        value["server_port"] = json!(port);
    }
    if matches!(kind, "https" | "h3") && !matches!(url.path(), "" | "/") {
        value["path"] = json!(url.path());
    }
    Ok(value)
}

fn dns_strategy(value: &str) -> &str {
    match value {
        "prefer_ipv4" | "prefer_ipv6" | "ipv4_only" | "ipv6_only" => value,
        _ => "prefer_ipv4",
    }
}

fn outbounds(plan: &SessionPlan) -> Result<Value, ConfigError> {
    let mut outbounds = vec![proxy_outbound(plan)?];
    outbounds.push(json!({"type": "direct", "tag": "direct", "domain_resolver":"dns-local"}));
    Ok(Value::Array(outbounds))
}

fn proxy_outbound(plan: &SessionPlan) -> Result<Value, ConfigError> {
    let profile = &plan.profile;
    let mut outbound = Map::new();
    outbound.insert("tag".into(), json!(PROXY_TAG));
    // Bootstrap the node independently of the remote resolver that uses it.
    if profile.address.parse::<std::net::IpAddr>().is_err() {
        outbound.insert("domain_resolver".into(), json!("dns-local"));
    }
    outbound.insert("server".into(), json!(profile.address));
    outbound.insert("server_port".into(), json!(profile.port));

    match &profile.protocol {
        Protocol::Vmess {
            id,
            alter_id,
            security,
        } => {
            outbound.insert("type".into(), json!("vmess"));
            outbound.insert("uuid".into(), json!(id.to_string()));
            outbound.insert("alter_id".into(), json!(alter_id));
            outbound.insert("security".into(), json!(vmess_security(*security)));
        }
        Protocol::Vless {
            id,
            flow,
            encryption,
        } => {
            outbound.insert("type".into(), json!("vless"));
            outbound.insert("uuid".into(), json!(id.to_string()));
            if let Some(flow) = flow {
                outbound.insert("flow".into(), json!(flow.as_str()));
            }
            if let Some(encryption) = encryption {
                outbound.insert("encryption".into(), json!(encryption));
            }
        }
        Protocol::Trojan { password } => {
            outbound.insert("type".into(), json!("trojan"));
            outbound.insert("password".into(), json!(password.expose()));
        }
        Protocol::Shadowsocks { method, password } => {
            outbound.insert("type".into(), json!("shadowsocks"));
            outbound.insert("method".into(), json!(method.as_str()));
            outbound.insert("password".into(), json!(password.expose()));
        }
        Protocol::Socks { username, password } => {
            outbound.insert("type".into(), json!("socks"));
            let version = profile.extra["socks_version"].as_str().unwrap_or("5");
            outbound.insert("version".into(), json!(version));
            if matches!(version, "4" | "4a") {
                if let Some(user) = username {
                    outbound.insert("username".into(), json!(user));
                }
            } else if let (Some(username), Some(password)) = (username, password) {
                outbound.insert("username".into(), json!(username));
                outbound.insert("password".into(), json!(password.expose()));
            }
        }
        Protocol::Http { username, password } => {
            outbound.insert("type".into(), json!("http"));
            if let (Some(username), Some(password)) = (username, password) {
                outbound.insert("username".into(), json!(username));
                outbound.insert("password".into(), json!(password.expose()));
            }
        }
        Protocol::Hysteria2 {
            password,
            obfs,
            up_mbps,
            down_mbps,
            ports,
        } => {
            if profile.extra.get("pinned_cert_sha256").is_some() {
                return Err(ConfigError::Unsupported {
                    core: "sing-box",
                    reason: "Hysteria2 的 pinSHA256 是证书指纹，不能作为 sing-box 的公钥指纹；请使用可验证的 TLS 证书".into(),
                });
            }
            outbound.insert("type".into(), json!("hysteria2"));
            outbound.insert("password".into(), json!(password.expose()));
            if let Some(obfs) = obfs {
                let mut value = Map::new();
                value.insert("type".into(), json!(obfs.kind.as_str()));
                value.insert("password".into(), json!(obfs.password.expose()));
                outbound.insert("obfs".into(), Value::Object(value));
            }
            if let Some(up) = up_mbps {
                outbound.insert("up_mbps".into(), json!(up));
            }
            if let Some(down) = down_mbps {
                outbound.insert("down_mbps".into(), json!(down));
            }
            if let Some(ports) = ports {
                outbound.remove("server_port");
                outbound.insert("server_ports".into(), json!(hopping_ports(ports)?));
            }
        }
        Protocol::Tuic(tuic) => {
            outbound.insert("type".into(), json!("tuic"));
            outbound.insert("uuid".into(), json!(tuic.uuid.to_string()));
            outbound.insert("password".into(), json!(tuic.password.expose()));
            outbound.insert(
                "congestion_control".into(),
                json!(
                    tuic.congestion
                        .map(|congestion| congestion.as_str())
                        .unwrap_or("cubic")
                ),
            );
            outbound.insert("udp_relay_mode".into(), json!(tuic.udp_relay_mode));
        }
        Protocol::WireGuard(_) => {
            return Err(ConfigError::Inconsistent(
                "WireGuard requires an endpoint".into(),
            ));
        }
        Protocol::AnyTls(anytls) => {
            outbound.insert("type".into(), json!("anytls"));
            outbound.insert("password".into(), json!(anytls.password.expose()));
        }
        Protocol::Naive(auth) => {
            outbound.insert("type".into(), json!("naive"));
            outbound.insert("username".into(), json!(auth.username));
            outbound.insert("password".into(), json!(auth.password.expose()));
            outbound.insert("quic".into(), json!(auth.quic));
        }
        Protocol::Chain(_) | Protocol::Custom { .. } => {}
    }

    if let Some(tls_options) = profile.tls.as_ref() {
        let mut options = tls(tls_options, &profile.address);
        // Older VMess imports used the QUIC security placeholder as the TLS host.
        if matches!(profile.protocol, Protocol::Vmess { .. })
            && matches!(profile.transport, Transport::Quic { .. })
            && tls_options
                .sni
                .as_deref()
                .is_some_and(|name| name.eq_ignore_ascii_case("none"))
        {
            options["server_name"] = json!(profile.address);
        }
        outbound.insert("tls".into(), options);
    }
    if let Some(transport) = transport(&profile.transport) {
        outbound.insert("transport".into(), transport);
    }
    if let Some(mux) = plan.mux.as_ref().filter(|mux| mux.enabled)
        && matches!(
            profile.protocol,
            Protocol::Vless { flow: None, .. }
                | Protocol::Vmess { .. }
                | Protocol::Trojan { .. }
                | Protocol::Shadowsocks { .. }
        )
    {
        let mut multiplex = Map::new();
        multiplex.insert("enabled".into(), json!(true));
        multiplex.insert(
            "protocol".into(),
            json!(
                mux.protocol
                    .map(|protocol| protocol.as_str())
                    .unwrap_or("smux")
            ),
        );
        if let Some(concurrency) = mux.concurrency {
            multiplex.insert("max_streams".into(), json!(concurrency));
        }
        outbound.insert("multiplex".into(), Value::Object(multiplex));
    }
    if plan.tcp_fast_open && !matches!(profile.protocol, Protocol::AnyTls(_) | Protocol::Naive(_)) {
        outbound.insert("tcp_fast_open".into(), json!(true));
    }
    Ok(Value::Object(outbound))
}

fn hopping_ports(raw: &str) -> Result<Vec<String>, ConfigError> {
    let port = |value: &str| value.trim().parse::<u16>().ok().filter(|&port| port > 0);
    raw.split(',')
        .map(|item| {
            let range = item.split_once(['-', ':']).unwrap_or((item, item));
            match (port(range.0), port(range.1)) {
                (Some(start), Some(end)) if start <= end => Ok(format!("{start}:{end}")),
                _ => Err(ConfigError::Inconsistent(
                    "Hysteria2 端口跳跃须使用 1–65535 的端口或升序范围".into(),
                )),
            }
        })
        .collect()
}

fn vmess_security(security: VmessSecurity) -> &'static str {
    match security {
        VmessSecurity::Auto => "auto",
        VmessSecurity::None => "none",
        VmessSecurity::Aes128Gcm => "aes-128-gcm",
        VmessSecurity::Chacha20Poly1305 => "chacha20-poly1305",
        VmessSecurity::Zero => "zero",
    }
}

fn tls(options: &TlsOptions, address: &str) -> Value {
    let mut tls = Map::new();
    tls.insert("enabled".into(), json!(true));
    tls.insert("server_name".into(), json!(options.server_name(address)));
    if options.insecure {
        tls.insert("insecure".into(), json!(true));
    }
    if !options.alpn.is_empty() {
        tls.insert("alpn".into(), json!(options.alpn));
    }
    if let Some(fingerprint) = &options.fingerprint {
        tls.insert(
            "utls".into(),
            json!({"enabled": true, "fingerprint": fingerprint}),
        );
    }
    if let Some(reality) = &options.reality {
        let mut value = Map::new();
        value.insert("enabled".into(), json!(true));
        value.insert("public_key".into(), json!(reality.public_key));
        if !reality.short_id.is_empty() {
            value.insert("short_id".into(), json!(reality.short_id));
        }
        tls.insert("reality".into(), Value::Object(value));
    }
    if let Some(ech) = &options.ech {
        tls.insert("ech".into(), json!({"enabled": true, "config": ech}));
    }
    Value::Object(tls)
}

fn transport(transport: &Transport) -> Option<Value> {
    let value = match transport {
        Transport::Raw => return None,
        Transport::Ws {
            path,
            host,
            early_data,
        } => {
            let mut value = Map::new();
            value.insert("type".into(), json!("ws"));
            value.insert("path".into(), json!(path));
            if let Some(host) = host {
                value.insert("headers".into(), json!({"Host": host}));
            }
            if let Some(early) = early_data {
                value.insert("max_early_data".into(), json!(early));
            }
            Value::Object(value)
        }
        Transport::Grpc {
            service_name,
            multi_mode: _,
        } => json!({"type": "grpc", "service_name": service_name}),
        Transport::HttpUpgrade { path, host } => {
            let mut value = Map::new();
            value.insert("type".into(), json!("httpupgrade"));
            value.insert("path".into(), json!(path));
            if let Some(host) = host {
                value.insert("host".into(), json!(host));
            }
            Value::Object(value)
        }
        Transport::Http { path, hosts } => {
            let mut value = Map::new();
            value.insert("type".into(), json!("http"));
            value.insert("path".into(), json!(path));
            if !hosts.is_empty() {
                value.insert("host".into(), json!(hosts));
            }
            Value::Object(value)
        }
        Transport::Quic { .. } => json!({"type":"quic"}),
        Transport::Xhttp { .. } | Transport::Mkcp { .. } => return None,
    };
    Some(value)
}

fn use_tailscale(plan: &SessionPlan) -> bool {
    plan.external_tun && plan.lan_direct && !plan.tailscale_routes.is_empty()
}

fn route(plan: &SessionPlan) -> Value {
    let final_tag = match plan.policy {
        RoutingMode::Global => PROXY_TAG,
        _ => "direct",
    };

    let mut rules = Vec::new();
    // The gateway has already applied exclusions and business rules. Never
    // reclassify this traffic using the helper's process identity.
    if plan.inbound.bridge.is_some() {
        rules.push(json!({"inbound":["tun-bridge-in"], "outbound":PROXY_TAG}));
    }
    // Match only the dedicated listener. Explicit overrides must work even
    // for private destinations or when the session uses a different policy.
    for rule in &plan.inbound.forwards {
        use singport_domain::forwarding::ForwardPolicy;
        let outbound = match rule.policy {
            ForwardPolicy::Follow => continue,
            ForwardPolicy::Proxy => PROXY_TAG,
            ForwardPolicy::Direct => "direct",
        };
        if outbound == "direct" && use_tailscale(plan) {
            rules.push(json!({"inbound":[format!("forward-{}", rule.listen_port)],
                "ip_cidr":plan.tailscale_routes,"outbound":"tailscale-direct"}));
        }
        rules
            .push(json!({"inbound":[format!("forward-{}", rule.listen_port)],"outbound":outbound}));
    }
    if plan.sniffing {
        rules.push(json!({"action": "sniff"}));
    }
    // Only authenticated health checks use this route, even for a private probe URL.
    if plan.inbound.probe.is_some() {
        rules.push(json!({"inbound": ["probe-in"], "outbound": PROXY_TAG}));
    }
    // Answer `localhost` from the kernel's own table, in every policy, so the
    // result is an IP the exceptions below can act on. Verified against
    // sing-box 1.14: a DNS rule alone is skipped when the outbound resolves
    // through `dns-local` directly.
    rules.push(json!({"domain_suffix": ["localhost"], "action": "resolve", "server": "dns-hosts"}));
    // Infrastructure exceptions come first in every policy that can send
    // traffic to the node. Ahead of custom rules on purpose: a user rule
    // cannot send these ranges through the node unless "LAN direct" is off.
    // Before generic LAN direct (which includes IPv6 ULA): auto-detection
    // pins ordinary direct sockets to the physical adapter during TUN.
    if use_tailscale(plan) {
        rules.push(json!({"ip_cidr":plan.tailscale_routes, "outbound":"tailscale-direct"}));
    }
    for (cidrs, outbound) in plan.infrastructure_rules() {
        rules.push(json!({"ip_cidr": cidrs, "outbound": outbound}));
    }
    if plan.policy == RoutingMode::Rule {
        let custom = crate::routing::batches(&plan.rules)
            .into_iter()
            .flat_map(|batch| {
                let mut values = custom_rule_values(&batch[0]);
                if batch.len() > 1
                    && let Some(value) = values.first_mut()
                {
                    let key = if batch[0].kind == crate::RuleKind::Domain {
                        "domain"
                    } else {
                        "domain_suffix"
                    };
                    value[key] = json!(batch.iter().map(|r| &r.value).collect::<Vec<_>>());
                }
                values
            })
            .collect::<Vec<_>>();
        let custom_start = rules.len();
        for rule_set in &plan.rule_sets {
            match rule_set.kind {
                RuleSetKind::CnSites | RuleSetKind::CnIp => rules.push(json!({
                    "rule_set": [rule_set.tag],
                    "outbound": "direct",
                })),
                RuleSetKind::ReferenceOnly => {}
                RuleSetKind::Ads => {
                    if plan.block_ads {
                        rules.push(json!({"rule_set": [rule_set.tag], "action": "reject"}));
                    }
                }
            }
        }
        if plan.custom_rules_first {
            rules.splice(custom_start..custom_start, custom);
        } else {
            rules.extend(custom);
        }
    }

    let mut route = Map::new();
    route.insert("rules".into(), Value::Array(rules));
    if !plan.rule_sets.is_empty() {
        let sets: Vec<Value> = plan
            .rule_sets
            .iter()
            .map(|set| {
                json!({
                    "tag": set.tag,
                    "type": "local",
                    "format": "binary",
                    "path": set.path,
                })
            })
            .collect();
        route.insert("rule_set".into(), Value::Array(sets));
    }
    route.insert("final".into(), json!(final_tag));
    // Direct dials and node bootstrap explicitly use local DNS. Other lookups
    // use the remote path; protocols that accept hostnames retain the name.
    let local = plan.policy == RoutingMode::Direct
        || matches!(plan.profile.protocol, Protocol::WireGuard(_))
            && plan.profile.address.parse::<std::net::IpAddr>().is_err();
    route.insert(
        "default_domain_resolver".into(),
        json!(if local { "dns-local" } else { "dns-remote-0" }),
    );
    // On Windows and macOS, pinning WireGuard UDP to the default physical adapter
    // prevents the handshake from reaching peers on the loopback adapter.
    let host = &plan.profile.address;
    let loopback_peer = cfg!(any(windows, target_os = "macos"))
        && matches!(plan.profile.protocol, Protocol::WireGuard(_))
        && (host.eq_ignore_ascii_case("localhost")
            || host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback()));
    // Windows binds direct connections to the default physical adapter when
    // auto-detection is enabled. Leave interface selection to the OS outside
    // TUN so more-specific routes (e.g. Tailscale /32s) remain reachable.
    let protect_tun = plan.tun.is_some() || plan.external_tun;
    let auto_detect = !loopback_peer && (!cfg!(windows) || protect_tun);
    route.insert("auto_detect_interface".into(), json!(auto_detect));
    Value::Object(route)
}

/// One stored rule becomes one or two kernel route rules. Path matchers and
/// name matchers are different fields in sing-box, and fields of one rule are
/// AND-ed, so an "or" across both kinds needs one rule per field with the same
/// target and action. Names come first when both are present.
pub(crate) fn custom_rule_values(rule: &crate::plan::CustomRule) -> Vec<Value> {
    let outbound = match rule.action {
        RuleAction::Proxy => PROXY_TAG,
        RuleAction::Direct => "direct",
        RuleAction::Block => "block",
    };
    let mut base = Map::new();
    // `*` with an application limit is "any destination": the application
    // condition is the whole condition, and a bare domain of `*` would match
    // nothing.
    if !rule.matches_any_destination() {
        match rule.kind {
            crate::plan::RuleKind::Domain => {
                base.insert("domain".into(), json!([rule.value]));
            }
            crate::plan::RuleKind::DomainSuffix => {
                base.insert("domain_suffix".into(), json!([rule.value]));
            }
            crate::plan::RuleKind::IpCidr => {
                base.insert("ip_cidr".into(), json!([rule.value]));
            }
            // The retired process rule kind is never emitted; name matching is
            // expressed through application matchers now.
            crate::plan::RuleKind::Process => return Vec::new(),
            crate::plan::RuleKind::GeoIp | crate::plan::RuleKind::GeoSite => {
                // Geo databases are rule sets in sing-box 1.11+; the value is the
                // rule set tag shipped next to the app.
                base.insert("rule_set".into(), json!([rule.value]));
            }
        }
    }
    if outbound == "block" {
        base.insert("action".into(), json!("reject"));
    } else {
        base.insert("outbound".into(), json!(outbound));
    }
    let with = |field: &str, values: &[String]| {
        let mut value = base.clone();
        value.insert(field.into(), json!(values));
        Value::Object(value)
    };
    match (rule.applications.is_empty(), rule.process_names.is_empty()) {
        (true, true) => vec![Value::Object(base)],
        (false, true) => vec![with("process_path", &rule.applications)],
        (true, false) => vec![with("process_name", &rule.process_names)],
        (false, false) => vec![
            with("process_name", &rule.process_names),
            with("process_path", &rule.applications),
        ],
    }
}

#[allow(dead_code)]
fn obfs_name(obfs: &Hysteria2Obfs) -> &'static str {
    obfs.kind.as_str()
}

#[cfg(test)]
mod tests {
    mod real_forwarding;
    use super::*;
    use crate::plan::{ApiPlan, InboundPlan, RuleKind, RuleSetRef, TunPlan};
    use singport_domain::model::MuxProtocol;
    use singport_domain::{MuxOptions, Profile, Secret};

    fn plan(profile: Profile) -> SessionPlan {
        SessionPlan {
            profile,
            inbound: InboundPlan {
                listen: "127.0.0.1".into(),
                port: 10808,
                forwards: Vec::new(),
                lan: None,
                bridge: None,
                probe: None,
            },
            api: ApiPlan {
                port: 10812,
                secret: "s3cret".into(),
            },
            tun: None,
            external_tun: false,
            tailscale_routes: vec![],
            policy: RoutingMode::Rule,
            dns: Default::default(),
            rules: Vec::new(),
            custom_rules_first: false,
            rule_sets: Vec::new(),
            sniffing: true,
            tcp_fast_open: true,
            mux: None,
            log_level: "info".into(),
            block_ads: false,
            lan_direct: true,
            data_dir: "/tmp/singport".into(),
        }
    }

    fn vless_ws() -> Profile {
        Profile::new(
            "node",
            "example.com",
            443,
            Protocol::Vless {
                id: uuid::Uuid::nil(),
                flow: None,
                encryption: None,
            },
        )
        .with_transport(Transport::Ws {
            path: "/ws".into(),
            host: Some("cdn.example.com".into()),
            early_data: None,
        })
        .with_tls(singport_domain::TlsOptions {
            sni: Some("cdn.example.com".into()),
            alpn: vec!["h2".into()],
            ..Default::default()
        })
    }

    fn emitted(plan: &SessionPlan) -> Value {
        let config = emit(plan).expect("emit");
        serde_json::from_str(&config.body).expect("json")
    }

    #[test]
    #[ignore = "requires the release sing-box binary in SINGPORT_TEST_SING_BOX"]
    fn imported_profiles_pass_release_kernel_checks() {
        use std::process::Command;
        let sing_box = std::env::var_os("SINGPORT_TEST_SING_BOX").unwrap();
        let output = |args: &[&str]| {
            let result = Command::new(&sing_box).args(args).output().unwrap();
            assert!(result.status.success(), "key generation failed");
            String::from_utf8(result.stdout).unwrap()
        };
        let keys = output(&["generate", "wg-keypair"]);
        let key = |prefix| {
            let value = keys
                .lines()
                .find_map(|line| line.strip_prefix(prefix))
                .unwrap();
            url::form_urlencoded::byte_serialize(value.as_bytes()).collect::<String>()
        };
        let id = "11111111-1111-4111-8111-111111111111";
        // A syntactically valid REALITY public key (43-char URL-safe base64);
        // `check` validates the shape, not reachability.
        let public = "Qe5Xcu7SOnbv4h5vM4TRN5kL7U8LiT-JN7F-tsuxIC4";
        let fixtures = [
            ("VMess", format!("vmess://{id}@example.com:443?security=tls")),
            ("Trojan", "trojan://pw@example.com:443".into()),
            ("Trojan-Go compatible WS", "trojan-go://pw@example.com:443?type=ws&path=%2Fws".into()),
            ("Shadowsocks", "ss://YWVzLTI1Ni1nY206cHc=@example.com:8388".into()),
            ("Hysteria2 basic", "hysteria2://pw@example.com:443".into()),
            ("TUIC", format!("tuic://{id}:pw@example.com:443")),
            ("AnyTLS", "anytls://pw@example.com:443".into()),
            ("SOCKS", "socks://example.com:1080".into()),
            ("SOCKS4", "socks4://user@example.com:1080".into()),
            ("SOCKS5", "socks5://user:pw@example.com:1080".into()),
            ("VMess/QUIC", format!("vmess://{id}@example.com:443?type=quic&security=tls")),
            ("VLESS/QUIC", format!("vless://{id}@example.com:443?type=quic&security=tls")),
            ("Trojan/QUIC", "trojan://password@example.com:443?type=quic&security=tls".into()),
            ("Vision/TLS", format!("vless://{id}@example.com:8443?type=tcp&security=tls&sni=example.com&flow=xtls-rprx-vision")),
            ("Vision/REALITY", format!("vless://{id}@example.com:3389?type=tcp&security=reality&sni=example.com&fp=chrome&flow=xtls-rprx-vision&sid=04&pbk={public}")),
            ("Hysteria2", "hy2://test@example.com:3389?sni=example.com&obfs=gecko&obfs-password=test&mport=3389,3390-3392".into()),
            ("WireGuard", format!("wg://{}@192.0.2.1:51820?publickey={}&address=10.0.0.2%2F32&reserved=0,1,2", key("PrivateKey: "), key("PublicKey: "))),
        ];
        let directory =
            std::env::temp_dir().join(format!("singport-config-check-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&directory).unwrap();
        let config = directory.join("fixture.json");
        for (name, link) in fixtures {
            let profile = singport_domain::parse_share_link(&link)
                .unwrap_or_else(|_| panic!("{name} import failed"));
            let mut plan = plan(profile);
            plan.mux = Some(MuxOptions {
                enabled: true,
                concurrency: Some(8),
                protocol: Some(MuxProtocol::Smux),
            });
            plan.data_dir = directory.display().to_string();
            let emitted = crate::emit(&plan).unwrap_or_else(|error| panic!("{name}: {error}"));
            assert_eq!(emitted.core, CoreKind::SingBox, "{name}");
            if name == "SOCKS4" {
                let value: Value = serde_json::from_str(&emitted.body).unwrap();
                assert_eq!(value["outbounds"][0]["version"], "4");
                assert_eq!(value["outbounds"][0]["username"], "user");
            }
            if name == "Trojan-Go compatible WS" {
                let value: Value = serde_json::from_str(&emitted.body).unwrap();
                assert_eq!(value["outbounds"][0]["type"], "trojan");
                assert_eq!(value["outbounds"][0]["transport"]["type"], "ws");
            }
            for body in [emitted.body, pac_bootstrap(&plan, 12345, "test").unwrap()] {
                std::fs::write(&config, body).unwrap();
                let output = Command::new(&sing_box)
                    .arg("check")
                    .arg("-c")
                    .arg(&config)
                    .arg("-D")
                    .arg(&directory)
                    .output()
                    .unwrap();
                assert!(
                    output.status.success(),
                    "{name}: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        }
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    #[ignore = "requires the release sing-box binary in SINGPORT_TEST_SING_BOX"]
    fn socks_http_and_local_forwarding_pass_sing_box_check() {
        use std::process::Command;
        let sing_box = std::env::var_os("SINGPORT_TEST_SING_BOX").unwrap();
        let directory =
            std::env::temp_dir().join(format!("singport-config-check-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&directory).unwrap();
        let config = directory.join("fixture.json");
        let profiles = [
            (
                "socks",
                Protocol::Socks {
                    username: Some("user".into()),
                    password: Some(Secret::new("pw")),
                },
            ),
            (
                "http",
                Protocol::Http {
                    username: None,
                    password: None,
                },
            ),
        ];
        for (name, protocol) in profiles {
            let profile = Profile::new(name, "203.0.113.1", 1080, protocol);
            let mut plan = plan(profile);
            plan.data_dir = directory.display().to_string();
            // Exercise the new local-forwarding inbound on every fixture.
            plan.inbound.forwards = vec![singport_domain::forwarding::ForwardRule {
                listen_port: 18443,
                address: "internal.lan".into(),
                target_port: 8443,
                policy: Default::default(),
            }];
            let emitted = crate::emit(&plan).unwrap_or_else(|error| panic!("{name}: {error}"));
            assert_eq!(emitted.core, CoreKind::SingBox, "{name}");
            std::fs::write(&config, emitted.body).unwrap();
            let output = Command::new(&sing_box)
                .arg("check")
                .arg("-c")
                .arg(&config)
                .arg("-D")
                .arg(&directory)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{name}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn mixed_inbound_uses_the_configured_port() {
        let value = emitted(&plan(vless_ws()));
        assert_eq!(value["inbounds"][0]["type"], "mixed");
        assert_eq!(value["inbounds"][0]["listen_port"], 10808);
        assert!(value["inbounds"][0].get("sniff").is_none());
        assert_eq!(value["route"]["rules"][0]["action"], "sniff");
    }

    #[test]
    fn quic_requires_tls_and_no_extra_security_in_sessions_and_bootstrap() {
        let link = "vmess://11111111-1111-4111-8111-111111111111@example.com:443?type=quic";
        let parse = |suffix: &str| {
            plan(singport_domain::parse_share_link(&format!("{link}{suffix}")).unwrap())
        };
        let good = parse("&security=tls&quicSecurity=none&headerType=none");
        let old = parse("&security=tls&sni=none");
        assert_eq!(
            emitted(&old)["outbounds"][0]["tls"]["server_name"],
            "example.com"
        );
        assert!(emit(&parse("&security=tls&sni=aes-128-gcm")).is_err());
        let bootstrap: Value =
            serde_json::from_str(&pac_bootstrap(&good, 12345, "test").unwrap()).unwrap();
        for config in [emitted(&good), bootstrap] {
            let proxy = &config["outbounds"][0];
            assert_eq!(proxy["transport"], json!({"type":"quic"}));
            assert_eq!(proxy["tls"]["server_name"], "example.com");
            assert_eq!(proxy["tls"]["enabled"], true);
        }
        for suffix in [
            "",
            "&security=tls&key=secret",
            "&security=tls&quicSecurity=aes-128-gcm",
            "&security=tls&headerType=srtp",
        ] {
            let bad = parse(suffix);
            for result in [
                emit(&bad).map(|_| ()),
                pac_bootstrap(&bad, 12345, "test").map(|_| ()),
            ] {
                let err = result.unwrap_err().to_string();
                assert!(err.contains("QUIC") && !err.contains("secret"), "{err}");
            }
        }
    }

    #[test]
    fn vless_ws_keeps_transport_and_tls() {
        let value = emitted(&plan(vless_ws()));
        let outbound = &value["outbounds"][0];
        assert_eq!(outbound["type"], "vless");
        assert_eq!(outbound["transport"]["type"], "ws");
        assert_eq!(outbound["transport"]["path"], "/ws");
        assert_eq!(outbound["transport"]["headers"]["Host"], "cdn.example.com");
        assert_eq!(outbound["tls"]["server_name"], "cdn.example.com");
        assert_eq!(outbound["tls"]["alpn"][0], "h2");
    }

    #[test]
    fn clash_api_is_always_present() {
        let value = emitted(&plan(vless_ws()));
        assert_eq!(
            value["experimental"]["clash_api"]["external_controller"],
            "127.0.0.1:10812"
        );
        assert_eq!(value["experimental"]["clash_api"]["secret"], "s3cret");
    }

    #[cfg(windows)]
    #[test]
    fn windows_uses_os_routes_except_when_tun_can_capture_the_core() {
        let mut p = plan(vless_ws());
        for policy in [RoutingMode::Rule, RoutingMode::Global, RoutingMode::Direct] {
            p.policy = policy;
            let config = emitted(&p);
            assert_eq!(config["route"]["auto_detect_interface"], false);
            assert_eq!(
                config["route"]["final"],
                if policy == RoutingMode::Global {
                    PROXY_TAG
                } else {
                    "direct"
                }
            );
        }
        // A global helper has no bridge listener; it still needs loop protection.
        p.external_tun = true;
        for policy in [RoutingMode::Global, RoutingMode::Rule] {
            p.policy = policy;
            assert_eq!(emitted(&p)["route"]["auto_detect_interface"], true);
        }
    }

    #[test]
    fn tailnet_binding_precedes_lan_but_never_reclassifies_bridge_or_probe() {
        let mut p = plan(vless_ws());
        p.inbound.bridge = Some((10814, "a".repeat(32)));
        p.inbound.probe = Some((10815, "b".repeat(32)));
        p.tailscale_routes = vec!["100.127.127.77/32".into(), "fd7a:115c:a1e0::/48".into()];
        for policy in [RoutingMode::Global, RoutingMode::Rule] {
            p.policy = policy;
            for (external, lan) in [(true, true), (true, false), (false, true)] {
                p.external_tun = external;
                p.lan_direct = lan;
                let value = emitted(&p);
                let rules = value["route"]["rules"].as_array().unwrap();
                let bound = value["outbounds"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|o| o["tag"] == "tailscale-direct");
                let index = rules
                    .iter()
                    .position(|r| r["outbound"] == "tailscale-direct");
                assert_eq!(bound.is_some(), external && lan);
                assert_eq!(index.is_some(), external && lan);
                if let Some(index) = index {
                    assert_eq!(value["route"]["auto_detect_interface"], true);
                    assert_eq!(bound.unwrap()["bind_interface"], "Tailscale");
                    assert_eq!(rules[index]["ip_cidr"], json!(p.tailscale_routes));
                    for tag in ["probe-in", "tun-bridge-in"] {
                        assert!(rules[..index].iter().any(|r| r["inbound"] == json!([tag]) && r["outbound"] == PROXY_TAG));
                    }
                    assert!(
                        rules[index + 1..]
                            .iter()
                            .any(|r| r["ip_cidr"] == json!(singport_domain::LAN_DIRECT_CIDRS))
                    );
                }
            }
        }
    }

    #[test]
    fn tun_adds_a_tun_inbound() {
        let mut plan = plan(vless_ws());
        plan.tun = Some(TunPlan {
            mtu: 1500,
            interface: "utun9".into(),
        });
        let value = emitted(&plan);
        assert_eq!(value["route"]["auto_detect_interface"], true);
        assert_eq!(value["inbounds"][1]["type"], "tun");
        assert_eq!(value["inbounds"][1]["mtu"], 1500);
        assert_eq!(value["inbounds"].as_array().expect("array").len(), 2);
    }

    #[test]
    fn rule_mode_defaults_direct_without_preempting_custom_private_rules() {
        let value = emitted(&plan(vless_ws()));
        assert!(
            value["route"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .all(|r| r["ip_is_private"].is_null())
        );
        assert_eq!(value["route"]["final"], "direct");
    }

    #[test]
    fn direct_policy_ends_on_direct_and_skips_proxy_rules() {
        let mut plan = plan(vless_ws());
        plan.policy = RoutingMode::Direct;
        let value = emitted(&plan);
        assert_eq!(value["route"]["final"], "direct");
        assert_eq!(value["dns"]["final"], "dns-local");
        // Only the fixed rules remain: sniffing and the localhost answer.
        assert_eq!(
            value["route"]["rules"],
            json!([
                {"action": "sniff"},
                {"domain_suffix": ["localhost"], "action": "resolve", "server": "dns-hosts"}
            ])
        );
    }

    #[test]
    fn custom_rules_are_emitted_in_order() {
        let mut plan = plan(vless_ws());
        plan.rules = vec![
            crate::plan::CustomRule {
                applications: Vec::new(),
                process_names: Vec::new(),
                kind: RuleKind::DomainSuffix,
                value: "corp.example".into(),
                action: RuleAction::Direct,
            },
            crate::plan::CustomRule {
                applications: Vec::new(),
                process_names: Vec::new(),
                kind: RuleKind::Domain,
                value: "ads.example".into(),
                action: RuleAction::Block,
            },
        ];
        let value = emitted(&plan);
        let rules = value["route"]["rules"].as_array().expect("rules");
        assert_eq!(
            rules.last().expect("last")["domain"],
            json!(["ads.example"])
        );
        assert_eq!(rules.last().expect("last")["action"], "reject");
    }

    fn scoped(
        application: &str,
        kind: RuleKind,
        value: &str,
        action: RuleAction,
    ) -> crate::plan::CustomRule {
        crate::plan::CustomRule {
            applications: vec![format!("C:\\Apps\\{application}.exe")],
            process_names: Vec::new(),
            kind,
            value: value.into(),
            action,
        }
    }

    fn route_rules(plan: &SessionPlan) -> Vec<Value> {
        emitted(plan)["route"]["rules"]
            .as_array()
            .expect("rules")
            .clone()
    }

    fn is_infra(rule: &Value) -> bool {
        rule.get("ip_cidr").is_some()
            && rule["outbound"] == "direct"
            && rule.as_object().is_some_and(|fields| fields.len() == 2)
    }

    /// The shared infrastructure exceptions, without sniffing or custom rules.
    fn infra_rules(plan: &SessionPlan) -> Vec<Value> {
        route_rules(plan).into_iter().filter(is_infra).collect()
    }

    fn is_fixed(rule: &Value) -> bool {
        rule["action"] == "sniff"
            || rule["action"] == "resolve"
            || rule.get("inbound").is_some()
            || is_infra(rule)
    }

    /// Everything after sniffing, the localhost answer and the exceptions.
    fn custom_route(plan: &SessionPlan) -> Vec<Value> {
        route_rules(plan).into_iter().skip_while(is_fixed).collect()
    }

    #[test]
    fn application_rules_carry_their_process_path_and_never_batch() {
        let mut plan = plan(vless_ws());
        plan.rules = vec![
            scoped(
                "cursor",
                RuleKind::DomainSuffix,
                "example.com",
                RuleAction::Proxy,
            ),
            crate::plan::CustomRule {
                applications: Vec::new(),
                process_names: Vec::new(),
                kind: RuleKind::DomainSuffix,
                value: "other.com".into(),
                action: RuleAction::Proxy,
            },
            scoped(
                "cursor",
                RuleKind::DomainSuffix,
                "third.com",
                RuleAction::Proxy,
            ),
        ];
        let rules = custom_route(&plan);
        assert_eq!(
            rules.len(),
            3,
            "a scoped rule never merges with its neighbours"
        );
        assert_eq!(
            rules[0],
            json!({"process_path": ["C:\\Apps\\cursor.exe"], "domain_suffix": ["example.com"], "outbound": "proxy"})
        );
        assert_eq!(
            rules[1],
            json!({"domain_suffix": ["other.com"], "outbound": "proxy"})
        );
        assert_eq!(rules[2]["process_path"], json!(["C:\\Apps\\cursor.exe"]));
    }

    #[test]
    fn any_destination_application_rule_matches_on_the_process_alone() {
        let mut plan = plan(vless_ws());
        plan.rules = vec![scoped("cursor", RuleKind::Domain, "*", RuleAction::Proxy)];
        assert_eq!(
            custom_route(&plan)[0],
            json!({"process_path": ["C:\\Apps\\cursor.exe"], "outbound": "proxy"})
        );
        // Without an application limit `*` stays an ordinary domain value; it
        // must never turn into a catch-all.
        let mut bare = plan.clone();
        bare.rules = vec![crate::plan::CustomRule {
            applications: Vec::new(),
            process_names: Vec::new(),
            kind: RuleKind::Domain,
            value: "*".into(),
            action: RuleAction::Proxy,
        }];
        assert_eq!(custom_route(&bare)[0]["domain"], json!(["*"]));
        assert!(custom_route(&bare)[0].get("process_path").is_none());
    }

    #[test]
    fn infrastructure_exceptions_precede_custom_rules_in_every_policy() {
        let mut plan = plan(vless_ws());
        plan.rules = vec![crate::plan::CustomRule {
            applications: Vec::new(),
            process_names: Vec::new(),
            kind: RuleKind::IpCidr,
            value: "192.168.1.0/24".into(),
            action: RuleAction::Proxy,
        }];
        for policy in [RoutingMode::Rule, RoutingMode::Global] {
            plan.policy = policy;
            let rules = infra_rules(&plan);
            assert_eq!(rules[0]["ip_cidr"][0], "127.0.0.0/8");
            assert_eq!(rules[0]["outbound"], "direct");
            assert_eq!(rules[1]["ip_cidr"][0], "10.0.0.0/8");
            assert_eq!(rules[1]["outbound"], "direct");
        }
        // Rule mode keeps the user's rule after the exceptions; Global drops it.
        plan.policy = RoutingMode::Rule;
        assert_eq!(
            route_rules(&plan).len(),
            5,
            "sniff, localhost, two exceptions, one rule"
        );
        plan.policy = RoutingMode::Global;
        assert_eq!(
            route_rules(&plan).len(),
            4,
            "sniff, localhost and two exceptions"
        );
        // Turning "LAN direct" off hands private ranges back to the rules.
        plan.policy = RoutingMode::Rule;
        plan.lan_direct = false;
        assert_eq!(infra_rules(&plan).len(), 1);
        assert_eq!(custom_route(&plan)[0]["ip_cidr"], json!(["192.168.1.0/24"]));
        // Direct sends nothing through the node, so it needs no exception.
        plan.policy = RoutingMode::Direct;
        assert_eq!(
            route_rules(&plan),
            vec![
                json!({"action": "sniff"}),
                json!({"domain_suffix": ["localhost"], "action": "resolve", "server": "dns-hosts"})
            ]
        );
    }

    #[test]
    fn only_the_authenticated_handoff_skips_the_mixed_and_lan_rule_table() {
        let mut plan = plan(vless_ws());
        plan.inbound.bridge = Some((10816, "b".repeat(32)));
        plan.inbound.lan = Some(crate::LanInboundPlan {
            address: "192.168.1.10".parse().unwrap(),
            socks_port: 10817,
            http_port: 10817,
            password: "l".repeat(32),
        });
        plan.rules.push(scoped(
            "client",
            RuleKind::Domain,
            "blocked.test",
            RuleAction::Block,
        ));
        let config = emitted(&plan);
        let inbound = config["inbounds"].as_array().unwrap();
        let handoff = inbound
            .iter()
            .find(|item| item["tag"] == "tun-bridge-in")
            .unwrap();
        assert_eq!(handoff["listen"], "127.0.0.1");
        assert_eq!(handoff["users"][0]["username"], "tun");
        assert_eq!(handoff["users"][0]["password"], "b".repeat(32));
        let rules = config["route"]["rules"].as_array().unwrap();
        assert_eq!(
            rules[0],
            json!({"inbound":["tun-bridge-in"],"outbound":"proxy"})
        );
        assert!(rules[1..].iter().all(|r| r.get("inbound").is_none()));
        assert_eq!(rules.last().unwrap()["action"], "reject");
        assert_eq!(config["route"]["final"], "direct");
        plan.inbound.bridge = Some((10817, "b".repeat(32)));
        assert!(plan.check().is_err());
        plan.inbound.bridge = Some((10816, String::new()));
        assert!(plan.check().is_err());
    }

    #[test]
    fn the_probe_inbound_exists_only_when_asked_for_and_always_reaches_the_node() {
        let mut plan = plan(vless_ws());
        assert!(
            emitted(&plan)["inbounds"]
                .as_array()
                .unwrap()
                .iter()
                .all(|inbound| inbound["tag"] != "probe-in"),
            "no probe inbound by default"
        );
        plan.inbound.probe = Some((18443, "p".repeat(32)));
        for policy in [RoutingMode::Rule, RoutingMode::Global, RoutingMode::Direct] {
            plan.policy = policy;
            let value = emitted(&plan);
            let inbound = value["inbounds"]
                .as_array()
                .unwrap()
                .iter()
                .find(|inbound| inbound["tag"] == "probe-in")
                .expect("probe inbound");
            assert_eq!(inbound["listen"], "127.0.0.1");
            assert_eq!(inbound["listen_port"], 18443);
            let rules = value["route"]["rules"].as_array().unwrap();
            let probe = rules
                .iter()
                .position(|rule| rule["inbound"][0] == "probe-in")
                .expect("probe rule");
            assert_eq!(rules[probe]["outbound"], "proxy");
            assert_eq!(inbound["users"][0]["password"], "p".repeat(32));
            assert!(!rules[..probe].iter().any(is_infra));
            assert!(rules[..probe].iter().all(is_fixed));
            assert!(
                rules[probe + 1..]
                    .iter()
                    .all(|rule| rule.get("inbound").is_none())
            );
        }
        assert!(custom_route(&plan).is_empty());
        plan.inbound.probe = Some((plan.inbound.port, "p".repeat(32)));
        assert!(plan.check().is_err());
    }

    #[test]
    fn the_node_address_is_an_infrastructure_exception_when_it_is_an_ip() {
        let mut plan = plan(vless_ws());
        plan.profile.address = "203.0.113.9".into();
        let cidrs = infra_rules(&plan)[0]["ip_cidr"].as_array().unwrap().clone();
        assert!(cidrs.contains(&json!("203.0.113.9/32")));
        plan.profile.address = "node.example.com".into();
        let cidrs = infra_rules(&plan)[0]["ip_cidr"].as_array().unwrap().clone();
        assert_eq!(cidrs.len(), 4, "a domain node address adds no IP exception");
    }

    #[test]
    fn localhost_is_resolved_by_the_kernel_before_the_exceptions() {
        let mut plan = plan(vless_ws());
        for policy in [RoutingMode::Rule, RoutingMode::Global, RoutingMode::Direct] {
            plan.policy = policy;
            let value = emitted(&plan);
            assert_eq!(value["dns"]["servers"][0]["type"], "hosts");
            assert_eq!(
                value["dns"]["servers"][0]["predefined"]["localhost"],
                json!(["127.0.0.1", "::1"])
            );
            // DNS rules are never consulted: outbounds resolve via dns-local.
            assert!(value["dns"].get("rules").is_none());
            let rules = value["route"]["rules"].as_array().expect("rules");
            let resolve = rules
                .iter()
                .position(|rule| rule["action"] == "resolve")
                .expect("localhost is resolved in every policy");
            assert_eq!(
                rules[resolve],
                json!({"domain_suffix": ["localhost"], "action": "resolve", "server": "dns-hosts"})
            );
            // Right after sniffing: ahead of every exception and custom rule.
            assert!(
                rules[..resolve]
                    .iter()
                    .all(|rule| rule["action"] == "sniff")
            );
            assert_eq!(
                value["route"]["default_domain_resolver"],
                if policy == RoutingMode::Direct {
                    "dns-local"
                } else {
                    "dns-remote-0"
                }
            );
            assert_eq!(value["outbounds"][1]["domain_resolver"], "dns-local");
        }
    }

    #[test]
    fn rule_sets_are_declared_and_referenced() {
        let mut plan = plan(vless_ws());
        plan.rule_sets = vec![RuleSetRef {
            tag: "geosite-cn".into(),
            path: "/data/geosite-cn.srs".into(),
            kind: RuleSetKind::CnSites,
        }];
        let value = emitted(&plan);
        assert_eq!(
            value["route"]["rule_set"][0]["path"],
            "/data/geosite-cn.srs"
        );
        let rules = value["route"]["rules"].as_array().expect("rules");
        assert!(
            rules
                .iter()
                .any(|rule| rule["rule_set"][0] == "geosite-cn" && rule["outbound"] == "direct")
        );
    }

    #[test]
    fn incompatible_global_options_are_omitted_per_protocol() {
        let mut test_plan = plan(vless_ws());
        test_plan.mux = Some(MuxOptions {
            enabled: true,
            concurrency: Some(8),
            protocol: Some(MuxProtocol::Smux),
        });
        for link in [
            "anytls://pw@example.com:443",
            "hy2://pw@example.com:443",
            "tuic://11111111-1111-4111-8111-111111111111:pw@example.com:443",
            "socks4://userid@example.com:1080",
            "socks5://example.com:1080",
            "http-proxy://example.com:3128",
        ] {
            test_plan.profile = singport_domain::parse_share_link(link).unwrap();
            let config = emitted(&test_plan);
            let proxy = &config["outbounds"][0];
            assert!(proxy.get("multiplex").is_none());
            if link.starts_with("anytls:") {
                assert!(proxy.get("tcp_fast_open").is_none());
            } else if link.starts_with("socks4:") {
                assert_eq!(proxy["version"], "4");
                assert_eq!(proxy["username"], "userid");
            } else if link.starts_with("socks5:") {
                assert_eq!(proxy["version"], "5");
            }
        }
        test_plan.profile =
            singport_domain::parse_share_link("socks4://user:pw@example.com:1080").unwrap();
        assert!(emit(&test_plan).is_err());
    }

    #[test]
    fn wireguard_bootstrap_uses_the_same_endpoint_without_user_listeners() {
        let node = singport_domain::parse_share_link(
            "wg://cHJpdmF0ZQ==@example.com:51820?publickey=cHVibGlj&address=10.0.0.2/32",
        )
        .unwrap();
        let plan = plan(node);
        let bootstrap: Value =
            serde_json::from_str(&pac_bootstrap(&plan, 12345, "test").unwrap()).unwrap();
        assert_eq!(bootstrap["endpoints"][0]["type"], "wireguard");
        assert_eq!(bootstrap["endpoints"], emitted(&plan)["endpoints"]);
        assert_eq!(bootstrap["inbounds"].as_array().unwrap().len(), 1);
        assert_eq!(bootstrap["inbounds"][0]["listen"], "127.0.0.1");
        assert_eq!(bootstrap["inbounds"][0]["listen_port"], 12345);
    }

    #[test]
    fn mux_is_emitted_only_when_enabled() {
        let mut plan = plan(vless_ws());
        plan.mux = Some(MuxOptions {
            enabled: true,
            concurrency: Some(8),
            protocol: Some(MuxProtocol::Smux),
        });
        let value = emitted(&plan);
        assert_eq!(value["outbounds"][0]["multiplex"]["enabled"], true);
        assert_eq!(value["outbounds"][0]["multiplex"]["max_streams"], 8);
    }

    #[test]
    fn hysteria2_obfs_and_ports_are_kept() {
        let profile = Profile::new(
            "hy2",
            "hy.example.com",
            8443,
            Protocol::Hysteria2 {
                password: Secret::new("pw"),
                obfs: Some(Hysteria2Obfs {
                    kind: singport_domain::ObfsKind::Salamander,
                    password: Secret::new("obfs"),
                }),
                up_mbps: Some(50),
                down_mbps: Some(200),
                ports: Some("20000-30000".into()),
            },
        );
        let value = emitted(&plan(profile));
        let outbound = &value["outbounds"][0];
        assert_eq!(outbound["type"], "hysteria2");
        assert_eq!(outbound["obfs"]["type"], "salamander");
        assert_eq!(outbound["obfs"]["password"], "obfs");
        assert_eq!(outbound["server_ports"], json!(["20000:30000"]));
        assert!(outbound.get("server_port").is_none());
    }

    #[test]
    fn socks_nodes_emit_socks5_with_optional_credentials() {
        let authed = Profile::new(
            "socks",
            "203.0.113.10",
            1080,
            Protocol::Socks {
                username: Some("user".into()),
                password: Some(Secret::new("pw")),
            },
        );
        let value = emitted(&plan(authed));
        let outbound = &value["outbounds"][0];
        assert_eq!(outbound["type"], "socks");
        assert_eq!(outbound["tag"], "proxy");
        assert_eq!(outbound["server"], "203.0.113.10");
        assert_eq!(outbound["server_port"], 1080);
        assert_eq!(outbound["version"], "5");
        assert_eq!(outbound["username"], "user");
        assert_eq!(outbound["password"], "pw");

        let open = Profile::new(
            "socks",
            "203.0.113.10",
            1080,
            Protocol::Socks {
                username: None,
                password: None,
            },
        );
        let outbound = &emitted(&plan(open))["outbounds"][0];
        assert_eq!(outbound["type"], "socks");
        assert_eq!(outbound["version"], "5");
        assert!(outbound.get("username").is_none());
        assert!(outbound.get("password").is_none());
    }

    #[test]
    fn http_nodes_emit_optional_credentials() {
        let authed = Profile::new(
            "http",
            "203.0.113.20",
            8080,
            Protocol::Http {
                username: Some("user".into()),
                password: Some(Secret::new("pw")),
            },
        );
        let value = emitted(&plan(authed));
        let outbound = &value["outbounds"][0];
        assert_eq!(outbound["type"], "http");
        assert_eq!(outbound["tag"], "proxy");
        assert_eq!(outbound["server"], "203.0.113.20");
        assert_eq!(outbound["server_port"], 8080);
        assert_eq!(outbound["username"], "user");
        assert_eq!(outbound["password"], "pw");

        let open = Profile::new(
            "http",
            "203.0.113.20",
            8080,
            Protocol::Http {
                username: None,
                password: None,
            },
        );
        let outbound = &emitted(&plan(open))["outbounds"][0];
        assert_eq!(outbound["type"], "http");
        assert!(outbound.get("username").is_none());
        assert!(outbound.get("password").is_none());
    }

    #[test]
    fn forward_overrides_are_listener_scoped_in_every_routing_mode() {
        use singport_domain::forwarding::{ForwardPolicy::*, ForwardRule};
        let mut p = plan(vless_ws());
        p.inbound.forwards = [Follow, Direct, Proxy]
            .into_iter()
            .enumerate()
            .map(|(index, policy)| ForwardRule {
                listen_port: 16000 + index as u16,
                address: "example.org".into(),
                target_port: 443,
                policy,
            })
            .collect();
        for mode in [RoutingMode::Rule, RoutingMode::Global, RoutingMode::Direct] {
            p.policy = mode;
            let rules = route_rules(&p);
            assert_eq!(
                rules[0],
                json!({"inbound":["forward-16001"],"outbound":"direct"})
            );
            assert_eq!(
                rules[1],
                json!({"inbound":["forward-16002"],"outbound":"proxy"})
            );
            assert!(
                !rules
                    .iter()
                    .any(|r| r["inbound"] == json!(["forward-16000"]))
            );
        }
        p.inbound.forwards[0].listen_port = p.api.port;
        assert!(crate::emit(&p).is_err());
    }

    #[test]
    fn port_forwarding_emits_a_direct_inbound() {
        let mut plan = plan(vless_ws());
        plan.inbound.forwards = vec![singport_domain::forwarding::ForwardRule {
            listen_port: 18443,
            address: "internal.lan".into(),
            target_port: 8443,
            policy: Default::default(),
        }];
        let value = emitted(&plan);
        let inbounds = value["inbounds"].as_array().expect("inbounds");
        let forward = inbounds
            .iter()
            .find(|inbound| inbound["tag"] == "forward-18443")
            .expect("forward inbound");
        assert_eq!(forward["type"], "direct");
        assert_eq!(forward["listen"], "127.0.0.1");
        assert_eq!(forward["listen_port"], 18443);
        assert_eq!(forward["override_address"], "internal.lan");
        assert_eq!(forward["override_port"], 8443);
    }

    #[test]
    fn a_bad_log_level_falls_back_to_info() {
        let mut plan = plan(vless_ws());
        plan.log_level = "verbose".into();
        assert_eq!(emitted(&plan)["log"]["level"], "info");
    }

    #[test]
    fn a_rule_with_path_and_name_matchers_splits_into_two_or_rules() {
        let mut plan = plan(vless_ws());
        plan.policy = RoutingMode::Rule;
        plan.rules = vec![crate::plan::CustomRule {
            applications: vec![r"C:\Apps\Cursor.exe".into()],
            process_names: vec!["Cursor.exe".into()],
            kind: RuleKind::DomainSuffix,
            value: "example.com".into(),
            action: RuleAction::Proxy,
        }];
        let rules = custom_route(&plan);
        assert_eq!(rules.len(), 2, "{rules:?}");
        assert_eq!(rules[0]["process_name"], json!(["Cursor.exe"]));
        assert_eq!(rules[0]["domain_suffix"], json!(["example.com"]));
        assert!(rules[0].get("process_path").is_none());
        assert_eq!(rules[0]["outbound"], "proxy");
        assert_eq!(rules[1]["process_path"], json!([r"C:\Apps\Cursor.exe"]));
        assert_eq!(rules[1]["domain_suffix"], json!(["example.com"]));
        assert!(rules[1].get("process_name").is_none());
        assert_eq!(rules[1]["outbound"], "proxy");
    }

    #[test]
    fn process_rules_are_never_emitted() {
        let mut plan = plan(vless_ws());
        plan.policy = RoutingMode::Rule;
        plan.rules = vec![crate::plan::CustomRule {
            applications: Vec::new(),
            process_names: Vec::new(),
            kind: RuleKind::Process,
            value: "curl".into(),
            action: RuleAction::Proxy,
        }];
        let route = emitted(&plan);
        let rules = route["route"]["rules"].as_array().unwrap();
        assert!(rules.iter().all(|rule| rule.get("process_name").is_none()));
        assert!(rules.iter().all(|rule| !rule.to_string().contains("curl")));
    }

    #[test]
    fn naive_uses_native_quic_and_preserves_credentials_in_both_configs() {
        for (scheme, quic) in [
            ("naive", false),
            ("naive+https", false),
            ("naive+quic", true),
        ] {
            let link =
                format!("{scheme}://u%40ser:p%3A%2F%23%40@127.0.0.1:8443?sni=edge.example.com");
            let node = singport_domain::parse_share_link(&link).unwrap();
            let mut session = plan(node);
            session.mux = Some(MuxOptions {
                enabled: true,
                protocol: Some(MuxProtocol::Smux),
                concurrency: Some(8),
            });
            let boot =
                serde_json::from_str(&pac_bootstrap(&session, 12345, "probe").unwrap()).unwrap();
            for config in [emitted(&session), boot] {
                let proxy = &config["outbounds"][0];
                assert_eq!(proxy["type"], "naive");
                assert_eq!(proxy["quic"], quic);
                assert_eq!(proxy["username"], "u@ser");
                assert_eq!(proxy["password"], "p:/#@");
                assert_eq!(proxy["tls"]["server_name"], "edge.example.com");
                assert_eq!(proxy["tls"]["enabled"], true);
                for option in ["transport", "multiplex", "tcp_fast_open"] {
                    assert!(proxy.get(option).is_none());
                }
            }
        }
    }

    #[test]
    fn naive_without_tls_is_rejected_before_emission() {
        let node = Profile::new(
            "x",
            "a.com",
            443,
            Protocol::Naive(singport_domain::Naive {
                username: "u".into(),
                password: Secret::new("p"),
                quic: false,
            }),
        );
        assert!(emit(&plan(node)).is_err());
    }
}
