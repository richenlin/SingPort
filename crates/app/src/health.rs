//! One monitor per desktop. Monotonic deadlines drive scheduling. A different
//! session credential, network generation or settings revision invalidates work.
use crate::{
    App,
    journal::{Event, ResultCode as Code},
};
use chrono::Utc;
use serde_json::{Value, json};
use singport_ipc::{
    ConnectionPhase, HealthView, NodeProbe, NodeProbeStatus, RoutingPolicy, TakeoverMode,
};
use std::{
    collections::VecDeque,
    hash::{Hash, Hasher},
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};
use tokio::time::{sleep, timeout};

#[cfg(target_os = "macos")]
mod sockets;

const BUDGET: Duration = Duration::from_secs(5);
const BACKUP: &str = "https://cp.cloudflare.com/generate_204";

impl Code {
    fn label(self) -> String {
        match self {
            Code::Ok(ms) => format!("{ms} ms"),
            Code::Timeout => "超时".into(),
            Code::Transport => "连接未完成".into(),
            Code::Local => "本地入口异常".into(),
            Code::Auth => "入口认证失败".into(),
            Code::Http(status) => format!("HTTP {status}"),
            Code::Tls => "TLS 错误".into(),
            Code::Dns => "解析失败".into(),
        }
    }
    fn path_failure(self) -> bool {
        matches!(self, Self::Timeout | Self::Transport)
    }
}

// Only the built-in targets are reachable here. Never follow a redirect or
// inherit the system proxy. Preserve HTTP responses as distinct evidence.
async fn test_route(port: u16, password: Option<&str>, url: &str) -> Code {
    let start = Instant::now();
    let Ok(proxy) = reqwest::Proxy::all(format!("http://127.0.0.1:{port}")) else {
        return Code::Local;
    };
    let proxy = if let Some(pass) = password {
        proxy.basic_auth("probe", pass)
    } else {
        proxy
    };
    let Ok(client) = reqwest::Client::builder()
        .no_proxy()
        .proxy(proxy)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(BUDGET)
        .build()
    else {
        return Code::Local;
    };
    match timeout(BUDGET, client.get(url).send()).await {
        Err(_) => Code::Timeout,
        Ok(Ok(r)) if r.status().is_success() => Code::Ok(start.elapsed().as_millis() as u32),
        Ok(Ok(r)) if r.status().as_u16() == 407 => Code::Auth,
        Ok(Ok(r)) => Code::Http(r.status().as_u16()),
        Ok(Err(e)) if e.is_timeout() => Code::Timeout,
        Ok(Err(e)) => {
            use std::error::Error;
            let mut err = e.source();
            while let Some(cause) = err {
                let s = cause.to_string().to_lowercase();
                if s.contains("authentication") || s.contains("407") {
                    return Code::Auth;
                }
                if s.contains("certificate") || s.contains("tls") {
                    return Code::Tls;
                }
                if s.contains("dns") {
                    return Code::Dns;
                }
                if cause
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == std::io::ErrorKind::ConnectionRefused)
                {
                    return Code::Local;
                }
                err = cause.source();
            }
            Code::Transport
        }
    }
}
async fn local_port(port: u16) -> bool {
    matches!(
        timeout(
            Duration::from_secs(1),
            tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port))
        )
        .await,
        Ok(Ok(_))
    )
}

#[derive(Default)]
struct Series {
    view: HealthView,
    good: u32,
    timeouts: u32,
    affected: bool,
}
impl Series {
    fn observe(&mut self, a: Code, b: Option<Code>, ingress: bool, active: bool) {
        let v = &mut self.view;
        v.checked = Some(Utc::now());
        v.ingress = Some(ingress);
        v.action.clear();
        v.reason = a.label();
        if let Some(other) = b {
            v.reason.push_str(&format!(" · 备用 {}", other.label()));
        }
        if matches!(a, Code::Ok(_)) || matches!(b, Some(Code::Ok(_))) {
            v.last_success = v.checked;
        }
        if matches!(a, Code::Ok(_)) && ingress {
            self.good = self.good.saturating_add(1);
            self.timeouts = 0;
            v.failures = 0;
            if self.good >= 2 {
                self.affected = false;
            }
            v.state = if self.affected {
                "recovering"
            } else {
                "healthy"
            }
            .into();
        } else {
            self.good = 0;
            self.affected = true;
            if !ingress {
                v.reason = "本地混合端口不可达".into();
            }
            let failed = ingress && a.path_failure() && b.is_none_or(Code::path_failure);
            v.failures = if failed {
                v.failures.saturating_add(1)
            } else {
                0
            };
            self.timeouts = if ingress
                && a == Code::Timeout
                && (b == Some(Code::Timeout) || (b.is_none() && self.timeouts == 0))
            {
                self.timeouts.saturating_add(1)
            } else {
                0
            };
            v.state = if v.failures >= 3 {
                "unavailable"
            } else {
                "degraded"
            }
            .into();
        }
        let base = if active { 30 } else { 120 };
        v.next_secs = match (v.state.as_str(), v.failures, b) {
            ("recovering", _, _) | ("degraded", 0, None) | (_, 1, _) => 5,
            (_, 2, _) => 15,
            _ => base - base / 10 + Utc::now().timestamp_subsec_nanos() % (base / 5 + 1),
        };
    }
}

#[derive(PartialEq, Eq, Clone, Copy)]
struct Network {
    fingerprint: u64,
    online: bool,
}
fn network() -> Network {
    let mut digest = std::collections::hash_map::DefaultHasher::new();
    let mut online = false;
    for (bind, target) in [
        ("0.0.0.0:0", "192.0.2.1:53"),
        ("[::]:0", "[2001:db8::1]:53"),
    ] {
        // UDP connect selects an interface without sending any packets.
        if let Ok(ip) = std::net::UdpSocket::bind(bind).and_then(|s| {
            s.connect(target)?;
            s.local_addr()
        }) {
            ip.ip().hash(&mut digest);
            online = true;
        }
    }
    #[cfg(target_os = "macos")]
    for arg in ["--dns", "--nwi"] {
        if let Ok(output) = std::process::Command::new("/usr/sbin/scutil")
            .arg(arg)
            .output()
        {
            output.stdout.hash(&mut digest);
        }
    }
    #[cfg(target_os = "linux")]
    for file in ["/etc/resolv.conf", "/proc/net/route"] {
        if let Ok(data) = std::fs::read(file) {
            data.hash(&mut digest);
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        if let Ok(output) = std::process::Command::new("ipconfig.exe")
            .creation_flags(0x08000000)
            .output()
        {
            output.stdout.hash(&mut digest);
        }
    }
    Network {
        fingerprint: digest.finish(),
        online,
    }
}
async fn read_network() -> Option<Network> {
    tokio::task::spawn_blocking(network).await.ok()
}
struct Key {
    secret: String,
    revision: u64,
    probe: u16,
    password: String,
    mixed: u16,
}
impl Key {
    async fn cancelled(&self, app: &App) {
        while self.current(app) {
            sleep(Duration::from_millis(200)).await;
        }
    }
    fn current(&self, app: &App) -> bool {
        let s = app.session.lock().expect("session");
        s.phase() == ConnectionPhase::Connected
            && s.api_secret() == self.secret
            && app.settings_revision.load(Ordering::Acquire) == self.revision
    }
}

#[derive(Default)]
struct Budget(VecDeque<Instant>);
impl Budget {
    fn backoff(&mut self, now: Instant) -> Option<u32> {
        self.0
            .retain(|i| now.duration_since(*i) < Duration::from_secs(600));
        [5, 15, 45].get(self.0.len()).copied()
    }
}

impl App {
    fn health_key(&self) -> Option<Key> {
        let s = self.session.lock().expect("session");
        if s.phase() != ConnectionPhase::Connected {
            return None;
        }
        let (probe, password) = s.probe.clone()?;
        Some(Key {
            secret: s.api_secret().to_owned(),
            revision: self.settings_revision.load(Ordering::Acquire),
            probe,
            password,
            mixed: s.connection_state().inbound_port?,
        })
    }
    fn publish_health(&self, k: &Key, view: &HealthView, result: Option<Code>) {
        let Ok(_guard) = self.op_lock.try_lock() else {
            return;
        };
        if !k.current(self) {
            return;
        }
        let mut s = self.session.lock().expect("session");
        if let Some(code) = result {
            let ms = if let Code::Ok(ms) = code {
                Some(ms)
            } else {
                None
            };
            s.probe_pending = false;
            s.node_probe = Some(NodeProbe {
                at: Utc::now(),
                latency_ms: ms,
                status: if ms.is_some() {
                    NodeProbeStatus::Ok
                } else {
                    NodeProbeStatus::Unavailable
                },
                detail: ms.is_none().then(|| code.label()),
            });
        }
        s.health = Some(view.clone());
        drop(s);
        self.emit_session();
    }

    pub async fn run_monitor(self: Arc<Self>) {
        let mut budget = Budget::default();
        loop {
            sleep(Duration::from_secs(1)).await;
            if let Some(key) = self.health_key() {
                self.monitor_session(key, &mut budget).await;
            }
        }
    }

    async fn monitor_session(&self, k: Key, budget: &mut Budget) {
        let settings = self.settings();
        let enabled = settings.advanced.continuous_probe;
        let mut seq = Series::default();
        seq.view.last_success = self
            .session
            .lock()
            .expect("session")
            .health
            .as_ref()
            .and_then(|v| v.last_success);
        if !enabled {
            let (pending, last) = {
                let s = self.session.lock().expect("session");
                (s.probe_pending, s.node_probe.as_ref().map(|p| p.at))
            };
            seq.view.checked = last;
            let first = if pending {
                Some(test_route(k.probe, Some(&k.password), &self.probe_url).await)
            } else {
                None
            };
            if let Some(code) = first {
                seq.view.checked = Some(Utc::now());
                if matches!(code, Code::Ok(_)) {
                    seq.view.last_success = seq.view.checked;
                }
            }
            seq.view.state = "disabled".into();
            self.publish_health(&k, &seq.view, first);
            while k.current(self) {
                sleep(Duration::from_secs(1)).await;
            }
            return;
        }
        let mut net = read_network().await;
        let mut next = Instant::now();
        let mut last_scan = next;
        let mut wall = Utc::now();
        let mut restart = false;
        let mut was_active = false;
        while k.current(self) {
            let now = Instant::now();
            let wake = Utc::now().signed_duration_since(wall).num_seconds().abs() > 8;
            wall = Utc::now();
            if wake || last_scan.elapsed() >= Duration::from_secs(3) {
                let seen = read_network().await;
                last_scan = Instant::now();
                if wake || net != seen {
                    self.journal.note(Event::NetworkChange);
                    net = seen;
                    restart = false;
                    seq = Series {
                        view: HealthView {
                            last_success: seq.view.last_success,
                            checked: seq.view.checked,
                            state: "stale".into(),
                            next_secs: 3,
                            ..Default::default()
                        },
                        ..Default::default()
                    };
                    self.publish_health(&k, &seq.view, None);
                    next = last_scan + Duration::from_secs(3);
                    continue;
                }
            }
            if !net.is_some_and(|n| n.online) {
                if seq.view.state != "offline" {
                    seq.view.state = "offline".into();
                    seq.view.next_secs = 0;
                    seq.view.action.clear();
                    self.journal.note(Event::Offline);
                    self.publish_health(&k, &seq.view, None);
                }
                sleep(Duration::from_secs(1)).await;
                continue;
            }
            let traffic = self.session.lock().expect("session").traffic_view();
            let active = traffic.connections > 0 || traffic.down_bps > 0 || traffic.up_bps > 0;
            if active && !was_active {
                next = next.min(now + Duration::from_secs(30));
            }
            was_active = active;
            if now < next {
                sleep(Duration::from_secs(1)).await;
                continue;
            }
            if !k.current(self) {
                break;
            }
            let secondary = seq.affected;
            let log = crate::diagnostics::ProbeLog::begin(
                &self.paths().core_log("sing-box"),
                &self.probe_url,
            );
            let round = async {
                tokio::join!(
                    test_route(k.probe, Some(&k.password), &self.probe_url),
                    async {
                        if secondary {
                            Some(test_route(k.probe, Some(&k.password), BACKUP).await)
                        } else {
                            None
                        }
                    },
                    local_port(k.mixed)
                )
            };
            let (mut primary, backup, ingress) = tokio::select! {
                () = k.cancelled(self) => break,
                result = round => result,
            };
            if primary.path_failure() {
                let udp = self.session.lock().expect("session").probe_udp;
                if let Some(reason) = log.read_reason(udp) {
                    if reason.contains("认证") {
                        primary = Code::Auth;
                    } else if reason.contains("证书") || reason.contains("握手") {
                        primary = Code::Tls;
                    } else if reason.contains("解析") {
                        primary = Code::Dns;
                    }
                }
            }
            let observed = read_network().await;
            if !k.current(self) {
                break;
            }
            if observed != net || (Utc::now() - wall).num_seconds().abs() > 7 {
                // Force a fresh stability window, even if the interface flaps
                // back to its old address before the next polling tick.
                wall = Utc::now() - chrono::Duration::seconds(10);
                restart = false;
                continue;
            }
            last_scan = Instant::now();
            self.journal.note(Event::Probe {
                primary,
                secondary: backup,
                ingress,
            });
            seq.observe(primary, backup, ingress, active);
            let eligible = seq.timeouts >= 3
                && enabled
                && settings.advanced.auto_recover
                && settings.inbound.mixed_port == k.mixed
                && !settings.inbound.allow_lan
                && settings.advanced.port_forwarding.active().is_empty()
                && self.active_request().is_some_and(|r| {
                    r.mode == TakeoverMode::Manual
                        && r.policy != RoutingPolicy::Direct
                        && !r.allow_tun_global_fallback
                });
            if eligible && restart {
                if self.recover_manual(&k, net, budget).await {
                    return;
                }
                seq.view.action = "manual".into();
                seq.timeouts = 0;
                restart = false;
            } else if eligible && let Some(delay) = budget.backoff(Instant::now()) {
                restart = true;
                seq.view.action = "retry".into();
                seq.view.next_secs = delay;
            } else {
                restart = false;
                if seq.view.state == "unavailable" {
                    seq.view.action = "manual".into();
                }
            }
            self.publish_health(&k, &seq.view, Some(primary));
            next = Instant::now() + Duration::from_secs(seq.view.next_secs.into());
        }
    }

    async fn recover_manual(&self, k: &Key, net: Option<Network>, budget: &mut Budget) -> bool {
        if !k.current(self) {
            return false;
        }
        let Some(request) = self.active_request() else {
            return false;
        };
        if request.mode != TakeoverMode::Manual
            || request.policy == RoutingPolicy::Direct
            || request.allow_tun_global_fallback
        {
            return false;
        }
        let Some(node) = self.node(request.profile_id) else {
            return false;
        };
        // Only TCP nodes whose own listener is demonstrably reachable qualify.
        // No unrelated direct Internet test, no third-party fallback or DNS leak.
        let Ok(ip) = node.profile.address.parse::<std::net::IpAddr>() else {
            return false;
        };
        if !self
            .session
            .lock()
            .expect("session")
            .same_node(&node.profile)
            || crate::diagnostics::uses_udp(&node.profile)
            || ip.is_loopback()
            || !matches!(
                timeout(
                    Duration::from_secs(2),
                    tokio::net::TcpStream::connect((ip, node.profile.port))
                )
                .await,
                Ok(Ok(_))
            )
            || read_network().await != net
        {
            return false;
        }
        // Revalidate the complete candidate before taking the operation lock.
        // An edited rule, updated subscription or refreshed PAC cancels recovery.
        let Ok(candidate) = self.prepare_session(&request, &self.settings()).await else {
            return false;
        };
        if read_network().await != net {
            return false;
        }
        let Ok(_guard) = self.op_lock.try_lock() else {
            return false;
        };
        #[cfg(windows)]
        if !matches!(
            singport_platform::tun::windows::recovery_pending(),
            Ok(false)
        ) {
            return false;
        }
        if !k.current(self)
            || !self
                .session
                .lock()
                .expect("session")
                .safe_manual_candidate(&candidate)
            || budget.backoff(Instant::now()).is_none()
        {
            return false;
        }
        budget.0.push_back(Instant::now());
        self.journal.note(Event::Recovering);
        let result = match self.disconnect_locked().await {
            Ok(_) => self.connect_prepared(&request, Some(candidate)).await,
            Err(e) => Err(e),
        };
        self.journal.note(if result.is_ok() {
            Event::Restarted
        } else {
            Event::RecoveryFailed
        });
        result.is_ok() || !k.current(self)
    }
}

// This view is never persisted. It is a domain/application explanation, not a
// second routing engine: resolver, sniffing, IP and geo conditions may be opaque.
fn expected(
    policy: RoutingPolicy,
    rules: &[singport_config::CustomRule],
    host: &str,
    path: &str,
) -> &'static str {
    use singport_config::{RuleAction, RuleKind};
    match policy {
        RoutingPolicy::Global => return "proxy",
        RoutingPolicy::Direct => return "direct",
        _ => {}
    }
    for rule in rules {
        let target = rule.value.as_str();
        let matches = match rule.kind {
            RuleKind::Domain => rule.matches_any_destination() || host == target,
            RuleKind::DomainSuffix => {
                host == target || host.strip_suffix(target).is_some_and(|s| s.ends_with('.'))
            }
            _ => return "unknown",
        };
        if !matches {
            continue;
        }
        if rule.has_application_limit() {
            if path.is_empty() {
                return "unknown";
            }
            let name = path.rsplit(['/', '\\']).next().unwrap_or_default();
            if !rule.applications.iter().any(|a| a == path)
                && !rule.process_names.iter().any(|n| n == name)
            {
                continue;
            }
        }
        return match rule.action {
            RuleAction::Proxy => "proxy",
            RuleAction::Direct => "direct",
            RuleAction::Block => "block",
        };
    }
    if host.is_empty() { "unknown" } else { "direct" }
}

fn route_rows(
    body: &Value,
    mode: TakeoverMode,
    policy: RoutingPolicy,
    rules: &[singport_config::CustomRule],
) -> Vec<Value> {
    let mut rows = Vec::new();
    for row in body["connections"]
        .as_array()
        .into_iter()
        .flatten()
        .take(100)
    {
        let m = &row["metadata"];
        let field = |key: &str| m[key].as_str().unwrap_or("");
        let host = field("host").trim_end_matches('.').to_ascii_lowercase();
        let host = if host.len() <= 253
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
        {
            host
        } else {
            String::new()
        };
        let raw = field("processPath");
        let path = raw
            .rsplit_once(" (")
            .filter(|(_, s)| s.ends_with(')') && !matches!(*s, "GPU)" | "Renderer)" | "Plugin)"))
            .map_or(raw, |(p, _)| p);
        let process = path
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or("")
            .chars()
            .take(80)
            .collect::<String>();
        let outbound = row["chains"][0]
            .as_str()
            .filter(|tag| matches!(*tag, "proxy" | "direct" | "block"))
            .unwrap_or("unknown");
        let raw_rule = row["rule"].as_str().unwrap_or_default();
        let rule = match raw_rule.split(['=', ':', ' ']).next() {
            Some(
                k @ ("domain" | "domain_suffix" | "process_path" | "process_name" | "ip_cidr"
                | "rule_set" | "final" | "inbound"),
            ) => k,
            Some("") if row["rule"].as_str() == Some("") => "final",
            _ => "unknown",
        };
        let estimate = if mode == TakeoverMode::Tun {
            "unknown"
        } else {
            expected(policy, rules, &host, path)
        };
        rows.push(json!({
            "host":host,"process":process,"network":field("network").chars().take(8).collect::<String>(),
            "expected":estimate,"rule":rule,"outbound":outbound
        }));
    }
    rows
}
async fn connections(port: u16, secret: &str) -> Option<Value> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(3))
        .build()
        .ok()?;
    let mut response = client
        .get(format!("http://127.0.0.1:{port}/connections"))
        .bearer_auth(secret)
        .send()
        .await
        .ok()?;
    if !response.status().is_success() {
        return None;
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if bytes.len() + chunk.len() > 4 * 1024 * 1024 {
            return None;
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).ok()
}

impl App {
    async fn read_takeover(&self, mixed: u16) -> Option<bool> {
        let adapter = self.proxy.clone();
        timeout(
            Duration::from_secs(5),
            tokio::task::spawn_blocking(move || {
                let current = adapter.capture().ok()?;
                let endpoint = singport_platform::proxy::ProxyEndpoint::new("127.0.0.1", mixed);
                let mut services = current.services.iter().filter(|s| s.enabled).peekable();
                services.peek()?;
                Some(services.all(|s| {
                    [&s.http, &s.https, &s.socks]
                        .into_iter()
                        .all(|p| p.as_ref() == Some(&endpoint))
                        && !s.auto_enabled
                }))
            }),
        )
        .await
        .ok()?
        .ok()?
    }
    pub async fn network_diagnostics(&self, check: bool) -> Value {
        let history = self.journal.preview().await;
        let empty = json!({"history":history,"routes":[]});
        let Some(k) = self.health_key() else {
            return empty;
        };
        let (state, rules) = {
            let s = self.session.lock().expect("session");
            (s.connection_state(), s.active_rules.clone())
        };
        let Some(port) = state.api_port else {
            return empty;
        };
        if !k.current(self) {
            return empty;
        }
        let (body, takeover, policy_test, listener, pending) = tokio::join!(
            connections(port, &k.secret),
            async {
                if state.mode == TakeoverMode::SystemProxy {
                    self.read_takeover(k.mixed).await
                } else {
                    None
                }
            },
            async {
                if check {
                    Some(test_route(k.mixed, None, &self.probe_url).await.label())
                } else {
                    None
                }
            },
            local_port(k.mixed),
            async {
                #[cfg(target_os = "macos")]
                if state.mode == TakeoverMode::SystemProxy {
                    return sockets::observe(k.mixed).await;
                }
                None::<Vec<Value>>
            }
        );
        if !k.current(self) {
            return empty;
        }
        if takeover == Some(false) {
            self.journal.note(Event::ProxyDrift);
        }
        let rows = body
            .as_ref()
            .map(|b| route_rows(b, state.mode, state.policy, &rules))
            .unwrap_or_default();
        json!({
            "history": history, "routes": rows, "available": body.is_some(),
            "listener": listener, "takeover": takeover, "policyTest": policy_test,
            "mode": state.mode, "policy":state.policy, "health":state.health, "pending":pending
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stale_results_cannot_change_a_replaced_session() {
        let dir = tempfile::tempdir().unwrap();
        let app = App::open(
            singport_platform::AppPaths::new(dir.path().to_path_buf()),
            crate::AppOptions::new("test"),
        )
        .unwrap();
        let mut s = app.session.lock().unwrap();
        s.set_download_proxy_for_test(Some(10810), RoutingPolicy::Rule);
        let mut key = Key {
            secret: s.api_secret().to_owned(),
            revision: app.settings_revision.load(Ordering::Acquire),
            probe: 10810,
            password: String::new(),
            mixed: 10809,
        };
        drop(s);
        assert!(key.current(&app));
        key.revision += 1;
        app.publish_health(&key, &HealthView::default(), Some(Code::Timeout));
        key.revision -= 1;
        key.secret = "previous".into();
        app.publish_health(&key, &HealthView::default(), Some(Code::Timeout));
        assert!(app.session.lock().unwrap().health.is_none());
    }
    #[test]
    fn failure_threshold_and_recovery_hysteresis() {
        let mut seq = Series::default();
        for (n, delay) in [(1, 5), (2, 15), (3, 0)] {
            seq.observe(Code::Timeout, (n > 1).then_some(Code::Timeout), true, true);
            assert_eq!(seq.view.failures, n);
            assert_eq!(seq.timeouts, n);
            if n < 3 {
                assert_eq!(seq.view.next_secs, delay);
                assert_eq!(seq.view.state, "degraded");
            }
        }
        assert_eq!(seq.view.state, "unavailable");
        seq.observe(Code::Ok(50), Some(Code::Timeout), true, true);
        assert_eq!(seq.view.state, "recovering");
        seq.observe(Code::Ok(51), None, true, true);
        assert_eq!(seq.view.state, "healthy");
        assert!((27..=33).contains(&seq.view.next_secs));
    }
    #[test]
    fn site_errors_and_local_failures_never_authorize_restart() {
        for code in [
            Code::Auth,
            Code::Http(403),
            Code::Http(429),
            Code::Http(503),
            Code::Local,
            Code::Tls,
            Code::Dns,
            Code::Ok(1800),
        ] {
            let mut s = Series::default();
            for _ in 0..6 {
                s.observe(Code::Timeout, Some(code), true, false);
            }
            assert_eq!(s.view.state, "degraded");
            assert_eq!(s.timeouts, 0);
            for _ in 0..6 {
                s.observe(code, Some(Code::Timeout), false, false);
            }
            assert_eq!(s.timeouts, 0);
        }
    }
    #[test]
    fn restart_limit_survives_session_replacements() {
        let mut budget = Budget::default();
        let now = Instant::now();
        for wait in [5, 15, 45] {
            assert_eq!(budget.backoff(now), Some(wait));
            budget.0.push_back(now);
        }
        assert_eq!(budget.backoff(now), None);
        assert_eq!(budget.backoff(now + Duration::from_secs(600)), Some(5));
    }
    #[test]
    fn route_projection_drops_raw_rule_and_user_path() {
        let b = json!({"connections":[{"metadata":{"host":"example.org","processPath":"/secret/App Helper (secret)"},"chains":["direct"],"rule":"domain_suffix=secret","id":"secret"}]});
        let rows = route_rows(&b, TakeoverMode::SystemProxy, RoutingPolicy::Rule, &[]);
        assert_eq!(rows[0]["process"], "App Helper");
        assert_eq!(rows[0]["expected"], "direct");
        assert_eq!(rows[0]["rule"], "domain_suffix");
        assert!(!serde_json::to_string(&rows).unwrap().contains("secret"));
    }
}
