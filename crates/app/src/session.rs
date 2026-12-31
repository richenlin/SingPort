//! Session orchestration.
//!
//! One connection at a time, and every state change is serialised: the design
//! document requires that a rapid connect/connect/switch sequence can never
//! leave two kernels running or the system proxy pointing at a dead port.
//!
//! The failure rules implemented here:
//! * the config is written atomically and checked by the kernel *before* `run`;
//! * a port that is already taken is reported, never silently replaced;
//! * if the system proxy cannot be applied, the kernel is stopped again and the
//!   state becomes `Failed` — "已连接" without routing would be a lie;
//! * disconnect restores only the proxy state we captured, never a hardcoded one.

use std::collections::VecDeque;
use std::sync::atomic::Ordering;

use chrono::Utc;
use singport_config::{ApiPlan, DnsPlan, InboundPlan, RoutingMode, SessionPlan, emit};
use singport_domain::{CoreKind, ErrorCode, MuxOptions, MuxProtocol, Profile};
use singport_engine::{KernelProcess, LaunchSpec, check::rejection, cores::launch_arguments};
use singport_ipc::{
    AppSnapshot, ConnectionPhase, ConnectionState, NodeProbe, Problem, RoutingPolicy, TakeoverMode,
    TrafficPoint, TrafficView,
};
use singport_platform::ports::Ports;
use singport_platform::proxy::{ProxyTarget, TakeoverSnapshot};
use uuid::Uuid;

use crate::App;
use crate::error;
use crate::settings::Settings;
use std::io::Write;

/// Fully checked candidate. Dropping it leaves the live config untouched.
pub(crate) struct PreparedSession {
    plan: SessionPlan,
    program: std::path::PathBuf,
    checked_config: tempfile::NamedTempFile,
    needs_pac: bool,
    tun_request: Option<singport_platform::tun::TunRequest>,
    actual_policy: RoutingPolicy,
    routing_warnings: Vec<String>,
    notes: Vec<String>,
    ports: Vec<u16>,
}

struct RemoveLanConfig(std::path::PathBuf);

impl Drop for RemoveLanConfig {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

const READY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);
const SAMPLE_CAPACITY: usize = 60;
/// Upper bound of the post-connect node probe, which must never hold back a
/// traffic tick for long.
pub(crate) const NODE_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(8);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionRequest {
    pub profile_id: Uuid,
    pub mode: TakeoverMode,
    pub policy: RoutingPolicy,
    /// Consent to run TUN as Global when its rule preflight fails. Without it
    /// the request is refused with `tun_rules_unsupported`.
    pub allow_tun_global_fallback: bool,
}

#[derive(Debug)]
pub(crate) struct SessionRuntime {
    phase: ConnectionPhase,
    /// Last node that reached the Connected phase; survives a disconnect so the
    /// tray can reconnect to it.
    last_profile: Option<Uuid>,
    mode: TakeoverMode,
    policy: RoutingPolicy,
    tun_policy: RoutingPolicy,
    profile_id: Option<Uuid>,
    profile_remark: Option<String>,
    core: Option<CoreKind>,
    inbound_port: Option<u16>,
    owned_ports: Vec<u16>,
    api_port: Option<u16>,
    api_secret: String,
    pub(crate) traffic_probe: Option<singport_engine::traffic::TrafficProbe>,
    pub(crate) traffic_warned: bool,
    pub(crate) traffic_pruned_at: Option<std::time::Instant>,
    traffic_baseline: Option<(std::time::Instant, singport_engine::traffic::Counters)>,
    traffic_connections: u32,
    started_at: Option<chrono::DateTime<Utc>>,
    takeover_applied: bool,
    takeover_error: Option<Problem>,
    error: Option<Problem>,
    process: Option<KernelProcess>,
    snapshot: Option<TakeoverSnapshot>,
    actual_policy: Option<RoutingPolicy>,
    attempted_policy: Option<RoutingPolicy>,
    routing_warnings: Vec<String>,
    pub(crate) node_probe: Option<NodeProbe>,
    active_node: String,
    pub(crate) active_rules: std::sync::Arc<[singport_config::CustomRule]>,
    pub(crate) health: Option<singport_ipc::HealthView>,
    /// A Rule or Direct connection owes the user one node probe; the next
    /// traffic tick pays it.
    pub(crate) probe_pending: bool,
    pub(crate) probe_udp: bool,
    /// Loopback port of the kernel's probe inbound, `None` while disconnected
    /// or on a kernel without one.
    pub(crate) probe: Option<(u16, String)>,
    /// Consent carried by the running request, kept so a node switch does not
    /// turn an accepted Global fallback into a refused connection.
    allow_global_fallback: bool,
    tun: Option<singport_platform::tun::TunLease>,
    lan: Option<singport_config::LanInboundPlan>,
    pub total_down: u64,
    pub total_up: u64,
    samples: VecDeque<TrafficPoint>,
}

impl SessionRuntime {
    pub(crate) fn new() -> Self {
        Self {
            phase: ConnectionPhase::Disconnected,
            last_profile: None,
            mode: TakeoverMode::SystemProxy,
            policy: RoutingPolicy::Rule,
            tun_policy: RoutingPolicy::Global,
            profile_id: None,
            profile_remark: None,
            core: None,
            inbound_port: None,
            owned_ports: Vec::new(),
            api_port: None,
            api_secret: new_secret(),
            traffic_probe: None,
            traffic_warned: false,
            traffic_pruned_at: None,
            traffic_baseline: None,
            traffic_connections: 0,
            started_at: None,
            takeover_applied: false,
            takeover_error: None,
            error: None,
            process: None,
            snapshot: None,
            actual_policy: None,
            attempted_policy: None,
            routing_warnings: Vec::new(),
            node_probe: None,
            health: None,
            active_node: String::new(),
            active_rules: Default::default(),
            probe_pending: false,
            probe_udp: false,
            probe: None,
            allow_global_fallback: false,
            tun: None,
            lan: None,
            total_down: 0,
            total_up: 0,
            samples: VecDeque::with_capacity(SAMPLE_CAPACITY),
        }
    }

    pub(crate) fn phase(&self) -> ConnectionPhase {
        self.phase
    }

    /// Only the authenticated probe listener unconditionally uses the node.
    pub(crate) fn pac_endpoint(&self) -> Result<(u16, String), Problem> {
        if self.phase != ConnectionPhase::Connected {
            return Err(Problem::network(
                "请先连接节点。PAC 规则需要经过本地代理下载",
            ));
        }
        if self
            .actual_policy
            .unwrap_or_else(|| self.policy_for(self.mode))
            == RoutingPolicy::Direct
        {
            return Err(Problem::network(
                "当前是直连分流，请改用规则或全局模式后再更新 PAC 规则",
            ));
        }
        self.probe
            .clone()
            .ok_or_else(|| Problem::network("本地代理端口不可用，无法下载 PAC 规则"))
    }

    #[cfg(test)]
    pub(crate) fn set_download_proxy_for_test(
        &mut self,
        inbound_port: Option<u16>,
        policy: RoutingPolicy,
    ) {
        self.phase = ConnectionPhase::Connected;
        self.probe = inbound_port.map(|port| (port, new_secret()));
        self.policy = policy;
    }

    pub(crate) fn same_node(&self, profile: &Profile) -> bool {
        self.profile_id == Some(profile.id)
            && self.active_node
                == singport_domain::fingerprint::fingerprint(profile, self.api_secret.as_bytes())
    }
    pub(crate) fn safe_manual_candidate(&self, candidate: &PreparedSession) -> bool {
        self.phase == ConnectionPhase::Connected
            && self.mode == TakeoverMode::Manual
            && self.snapshot.is_none()
            && self.tun.is_none()
            && self.lan.is_none()
            && self.same_node(&candidate.plan.profile)
            && self.actual_policy == Some(candidate.actual_policy)
            && self.inbound_port == Some(candidate.plan.inbound.port)
            && !candidate.needs_pac
            && candidate.tun_request.is_none()
            && self.active_rules.as_ref() == candidate.plan.rules.as_slice()
    }

    pub(crate) fn api_port(&self) -> Option<u16> {
        self.api_port
    }

    pub(crate) fn api_secret(&self) -> &str {
        &self.api_secret
    }

    fn policy_for(&self, mode: TakeoverMode) -> RoutingPolicy {
        if mode == TakeoverMode::Tun {
            self.tun_policy
        } else {
            self.policy
        }
    }

    fn requested_policy(&self) -> RoutingPolicy {
        self.attempted_policy
            .unwrap_or_else(|| self.policy_for(self.mode))
    }

    fn select_policy(&mut self, policy: RoutingPolicy) {
        if self.mode == TakeoverMode::Tun {
            self.tun_policy = policy;
        } else {
            self.policy = policy;
        }
    }

    pub(crate) fn connection_state(&self) -> ConnectionState {
        let requested = self.requested_policy();
        ConnectionState {
            phase: self.phase,
            mode: self.mode,
            // What the kernel is doing once connected; what was asked for
            // before that.
            policy: self.actual_policy.unwrap_or(requested),
            requested_policy: Some(requested),
            routing_warnings: self.routing_warnings.clone(),
            profile_id: self.profile_id,
            profile_remark: self.profile_remark.clone(),
            core: self.core,
            inbound_port: self.inbound_port,
            api_port: self.api_port,
            node_probe: self.node_probe.clone(),
            health: self.health.clone().map(|mut v| {
                if v.next_secs > 0
                    && v.checked.is_some_and(|at| {
                        (Utc::now() - at).num_seconds() > i64::from(v.next_secs) * 2
                    })
                {
                    v.state = "stale".into();
                    v.action.clear();
                }
                v
            }),
            started_at: self.started_at,
            takeover_applied: self.takeover_applied,
            lan: self.lan.as_ref().map(|lan| singport_ipc::LanEndpoint {
                address: lan.address,
                socks_port: lan.socks_port,
                http_port: lan.http_port,
            }),
            takeover_error: self.takeover_error.clone(),
            error: self.error.clone(),
        }
    }

    pub(crate) fn traffic_view(&self) -> TrafficView {
        TrafficView {
            down_bps: self.samples.back().map(|point| point.down_bps).unwrap_or(0),
            up_bps: self.samples.back().map(|point| point.up_bps).unwrap_or(0),
            total_down_bytes: self.total_down,
            total_up_bytes: self.total_up,
            connections: self.traffic_connections,
            samples: self.samples(),
        }
    }

    pub(crate) fn samples(&self) -> Vec<TrafficPoint> {
        self.samples.iter().cloned().collect()
    }

    pub(crate) fn push_sample(&mut self, point: TrafficPoint) {
        if self.samples.len() == SAMPLE_CAPACITY {
            self.samples.pop_front();
        }
        self.samples.push_back(point);
    }

    pub(crate) fn record_counters(
        &mut self,
        at: std::time::Instant,
        ts: i64,
        counters: singport_engine::traffic::Counters,
    ) -> Option<(u64, u64)> {
        let (previous_at, previous) = self.traffic_baseline?;
        let elapsed = at.checked_duration_since(previous_at)?.as_secs_f64();
        if elapsed <= 0.0 {
            return None;
        }
        self.traffic_baseline = Some((at, counters));
        let down = counters.down.saturating_sub(previous.down);
        let up = counters.up.saturating_sub(previous.up);
        self.total_down = self.total_down.saturating_add(down);
        self.total_up = self.total_up.saturating_add(up);
        self.traffic_connections = u32::try_from(counters.connections).unwrap_or(u32::MAX);
        self.push_sample(TrafficPoint {
            ts,
            down_bps: (down as f64 / elapsed).round() as u64,
            up_bps: (up as f64 / elapsed).round() as u64,
        });
        Some((down, up))
    }
}

pub(crate) fn new_secret() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

impl App {
    fn set_phase(&self, phase: ConnectionPhase, error: Option<Problem>) {
        let mut session = self.session.lock().expect("session");
        session.phase = phase;
        session.error = error;
    }

    pub(crate) fn keep_recovery(&self, snapshot: TakeoverSnapshot, problem: Problem) {
        let mut session = self.session.lock().expect("session");
        session.phase = ConnectionPhase::Failed;
        session.snapshot = Some(snapshot);
        session.error = Some(problem);
    }

    fn fail(&self, problem: Problem) {
        {
            let mut session = self.session.lock().expect("session");
            session.phase = ConnectionPhase::Failed;
            session.error = Some(problem.clone());
            session.takeover_applied = false;
        }
        self.logs.error("session", format!("连接失败: {problem:?}"));
        self.emit_session();
    }

    /// A rejected live switch leaves the running state untouched. A failed
    /// initial connection publishes the failed state for retry.
    pub async fn connect(&self, request: ConnectionRequest) -> Result<AppSnapshot, Problem> {
        let _guard = self.op_lock.lock().await;
        self.replace_session(request).await
    }

    // All callers hold op_lock. Capture the active request before changing it.
    async fn replace_session(&self, request: ConnectionRequest) -> Result<AppSnapshot, Problem> {
        let previous = self.active_request();
        let prepared = if previous.is_some() {
            Some(self.prepare_session(&request, &self.settings()).await?)
        } else {
            None
        };
        let cleanup_pending = {
            let session = self.session.lock().expect("session");
            session.snapshot.is_some() || session.tun.is_some()
        };
        if previous.is_some() || cleanup_pending {
            self.disconnect_locked().await?;
        }
        match self.connect_prepared(&request, prepared).await {
            Ok(snapshot) => Ok(snapshot),
            Err(problem) => {
                let can_restore = {
                    let session = self.session.lock().expect("session");
                    session.snapshot.is_none() && session.tun.is_none()
                };
                if let Some(previous) = previous
                    && can_restore
                    && self.connect_locked(&previous).await.is_ok()
                {
                    self.logs.warn("session", "切换失败，已恢复上一个连接");
                }
                Err(problem)
            }
        }
    }

    pub(crate) fn active_request(&self) -> Option<ConnectionRequest> {
        let session = self.session.lock().expect("session");
        if session.phase != ConnectionPhase::Connected {
            return None;
        }
        Some(ConnectionRequest {
            profile_id: session.profile_id?,
            mode: session.mode,
            policy: session.requested_policy(),
            allow_tun_global_fallback: session.allow_global_fallback,
        })
    }

    pub(crate) async fn connect_locked(
        &self,
        request: &ConnectionRequest,
    ) -> Result<AppSnapshot, Problem> {
        self.connect_prepared(request, None).await
    }

    pub(crate) async fn connect_prepared(
        &self,
        request: &ConnectionRequest,
        prepared: Option<PreparedSession>,
    ) -> Result<AppSnapshot, Problem> {
        {
            let mut session = self.session.lock().expect("session");
            session.phase = ConnectionPhase::Connecting;
            session.profile_id = Some(request.profile_id);
            session.profile_remark = None;
            session.mode = normalize_mode(request.mode);
            // Keep a failed request retryable without changing either preference.
            session.attempted_policy = Some(request.policy);
            session.actual_policy = None;
            session.routing_warnings.clear();
            session.node_probe = None;
            session.health = None;
            session.active_node.clear();
            session.active_rules = Default::default();
            session.probe_pending = false;
            session.probe = None;
            session.allow_global_fallback = false;
            session.error = None;
            session.takeover_error = None;
            session.takeover_applied = false;
        }
        self.emit_session();

        match self.start_session(request, prepared).await {
            Ok(()) => {
                self.logs.info("session", "已连接");
                self.emit_session();
                self.snapshot()
            }
            Err(problem) => {
                self.fail(problem.clone());
                Err(problem)
            }
        }
    }

    /// Build and check a candidate without installing a lease or replacing the current session.
    pub async fn preview_tun(&self, profile_id: Uuid) -> Result<serde_json::Value, Problem> {
        let request = ConnectionRequest {
            profile_id,
            mode: TakeoverMode::Tun,
            policy: RoutingPolicy::Rule,
            allow_tun_global_fallback: false,
        };
        let prepared = self.prepare_session(&request, &self.settings()).await?;
        let tun = prepared
            .tun_request
            .ok_or_else(|| Problem::config("缺少 TUN 配置"))?;
        let groups = tun.rules.as_ref().map_or(0, Vec::len);
        let bytes = serde_json::to_vec(&tun).map_err(error::internal)?.len();
        Ok(
            serde_json::json!({"protocol":if singport_platform::tun::supports_lists(){"v4"}else{"v3"},"rules":prepared.plan.rules.len(),"groups":groups,"bytes":bytes,"fallback":prepared.needs_pac,"warnings":prepared.routing_warnings}),
        )
    }

    pub(crate) async fn prepare_session(
        &self,
        request: &ConnectionRequest,
        settings: &Settings,
    ) -> Result<PreparedSession, Problem> {
        self.prepare_with_pac(request, settings, None).await
    }

    async fn prepare_with_pac(
        &self,
        request: &ConnectionRequest,
        settings: &Settings,
        downloaded: Option<&crate::pac_rules::Rules>,
    ) -> Result<PreparedSession, Problem> {
        let mode = normalize_mode(request.mode);
        // Reject before a live switch disconnects the old proxy. A real
        // transition holds op_lock through activation. Read-only previews
        // also reserve the files while validating the candidate.
        let _bridge = if mode == TakeoverMode::Tun {
            Some(
                self.tun_install
                    .try_lock()
                    .map_err(|_| Problem::config("正在安装 TUN 助手，请安装完成后再连接"))?,
            )
        } else {
            None
        };
        if matches!(mode, TakeoverMode::Pac | TakeoverMode::SystemProxy)
            && !singport_platform::proxy::system_proxy_supported()
        {
            return Err(Problem::config(
                "当前桌面环境不支持系统代理，请改用本地端口（手动模式）",
            ));
        }
        if mode == TakeoverMode::Tun && request.policy == RoutingPolicy::Direct {
            return Err(crate::routing::tun_direct_problem());
        }
        let stored = self.node(request.profile_id).ok_or_else(|| {
            Problem::new(ErrorCode::NotFound.as_str(), false).with_detail("节点不存在".to_owned())
        })?;
        let profile: Profile = stored.profile.clone();
        // VLESS Encryption only ever ran on the removed Xray kernel; sing-box
        // rejects the field at startup. Refuse here so the stored node stays
        // visible and importable while the failure names the actual problem.
        if matches!(
            &profile.protocol,
            singport_domain::Protocol::Vless {
                encryption: Some(_),
                ..
            }
        ) {
            return Err(Problem::config(
                "该节点使用了 VLESS Encryption，此前仅 Xray 内核支持；本应用现已仅使用 sing-box 内核，无法运行该节点。请切换其它节点或更换协议。",
            ));
        }
        let forwards = settings.advanced.port_forwarding.active();
        if !forwards.is_empty() && mode == TakeoverMode::Tun {
            return Err(Problem::config("本地端口转发与 TUN 不能同时使用"));
        }
        let core = singport_config::choose_core(&profile).map_err(error::from_config)?;
        // The kernel has to be known before the rules are resolved: only
        // sing-box can honour an application limit.
        let mut enabled_rules = if request.policy == RoutingPolicy::Rule {
            self.db().enabled_rules().map_err(error::from_store)?
        } else {
            Vec::new()
        };
        if enabled_rules
            .iter()
            .any(|r| r.applications.iter().any(|a| a.bundle.is_some()))
        {
            enabled_rules = tokio::task::spawn_blocking(move || {
                crate::rules::expand_bundles(&mut enabled_rules)?;
                singport_store::RuleRow::prioritize_app_targets(&mut enabled_rules);
                Ok::<_, Problem>(enabled_rules)
            })
            .await
            .map_err(error::internal)??;
        }
        // Global and Direct do not read the PAC file. A corrupt cache is an
        // error, not an empty list.
        let cached = if request.policy == RoutingPolicy::Rule && downloaded.is_none() {
            self.pac_rules()?
        } else {
            None
        };
        let pac = downloaded.or(cached.as_ref());
        let needs_pac = request.policy == RoutingPolicy::Rule && pac.is_none();
        let fallback = needs_pac.then(crate::pac_rules::fallback_rules);
        let compiled = crate::routing::compile(crate::routing::CompileInput {
            mode,
            requested: request.policy,
            rows: &enabled_rules,
            pac: pac.or(fallback.as_ref()),
            allow_global_fallback: request.allow_tun_global_fallback,
            lan_direct: settings.inbound.bypass_local,
        })?;
        let mut rules = compiled.rules;
        let tun_rules = compiled.tun_rules;
        let mut actual_policy = compiled.policy;
        let mut routing_warnings = compiled.warnings;
        let tun_upstream = if mode == TakeoverMode::Tun {
            let address = profile.address.parse::<std::net::Ipv4Addr>().map_err(|_| {
                Problem::config(
                    "TUN 当前仅接受使用固定 IPv4 的节点，避免节点域名变更后形成路由回环",
                )
            })?;
            if !singport_platform::tun::provisioned() {
                return Err(Problem::new(ErrorCode::PermissionDenied.as_str(), false)
                    .with_detail(if cfg!(windows) {
                        "请使用受信任的 Windows 安装包在默认 Program Files 目录安装或修复 TUN 组件"
                    } else {
                        "当前平台尚未部署 TUN helper；请改用系统代理或本地端口"
                    }));
            }
            Some(address)
        } else {
            None
        };
        // A running kernel releases its own listeners when the prepared
        // session is committed. Never treat another process's ports as free.
        let owned = self.session.lock().expect("session").owned_ports.clone();
        let available = |port: u16| owned.contains(&port) || Ports::is_free(port);
        let desired = settings.desired_inbound_port();
        let automatic = settings.inbound.mixed_port == 0;
        let mut reserved = Vec::with_capacity(forwards.len() + 4);
        for rule in forwards {
            let port = rule.listen_port;
            if reserved.contains(&port) || !available(port) {
                return Err(port_problem(port));
            }
            reserved.push(port);
        }
        let inbound_port = if automatic {
            (desired..desired.saturating_add(200))
                .find(|port| !reserved.contains(port) && available(*port))
                .ok_or_else(|| port_problem(desired))?
        } else if !reserved.contains(&desired) && available(desired) {
            desired
        } else {
            return Err(port_problem(desired));
        };
        reserved.push(inbound_port);
        let mut bridge = if tun_rules.is_some() {
            let port = auxiliary_port(10812, &reserved, &owned)?;
            reserved.push(port);
            Some((port, new_secret()))
        } else {
            None
        };
        let mut doh = None;
        if mode == TakeoverMode::Tun
            && let Some(server) = settings.dns_servers().first()
        {
            let ip = server
                .strip_prefix("https://")
                .and_then(|s| {
                    s.strip_suffix("/dns-query")
                        .or_else(|| (!s.contains('/')).then_some(s))
                })
                .and_then(|s| s.parse::<std::net::Ipv4Addr>().ok());
            if singport_platform::tun::supports_lists() && ip.is_some() {
                doh = ip;
            } else if ip != Some(std::net::Ipv4Addr::new(1, 1, 1, 1)) {
                routing_warnings.push("当前 TUN 助手仅支持公网 IPv4 的 HTTPS /dns-query；网关仍使用经节点的 1.1.1.1 DoH。".to_owned());
            }
        }
        let mut tun_request = tun_upstream.map(|upstream| singport_platform::tun::TunRequest {
            doh,
            socks_port: bridge.as_ref().map_or(inbound_port, |(port, _)| *port),
            bridge_password: bridge.as_ref().map(|(_, password)| password.clone()),
            upstream,
            rules: tun_rules,
            lan_direct: settings.inbound.bypass_local,
        });
        // Only the rule table can be dropped with explicit consent. Invalid
        // endpoints must never be presented as a recoverable rules failure.
        if let Some(tun) = &tun_request {
            singport_platform::tun::TunRequest {
                rules: None,
                bridge_password: None,
                ..*tun
            }
            .validate()
            .map_err(|error| Problem::config(error.to_string()))?;
        }
        if let Some(validate_error) = tun_request.as_ref().and_then(|tun| tun.validate().err()) {
            let detail = format!(
                "TUN 规则超出助手可执行的范围（{} 条 / 128 KiB）：{validate_error}；可精简 PAC",
                singport_platform::tun::MAX_RULES
            );
            if !request.allow_tun_global_fallback {
                return Err(crate::routing::tun_rules_unsupported(detail));
            }
            actual_policy = RoutingPolicy::Global;
            rules.clear();
            routing_warnings.push(format!(
                "TUN 规则分流不可用，已按你的选择改用全局代理：{detail}。可改用 TUN + 全局代理，或系统代理 + 规则"
            ));
            if let Some(tun) = tun_request.as_mut() {
                tun.rules = None;
                tun.socks_port = inbound_port;
                tun.bridge_password = None;
                bridge = None;
                reserved.truncate(1);
                tun.validate()
                    .map_err(|error| Problem::config(error.to_string()))?;
            }
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if let Some(tun) = &tun_request {
            tun.check_installation().map_err(error::from_platform)?;
        }
        #[cfg(windows)]
        if tun_request.is_some() {
            // File presence alone misses broken manifests, hashes and ACLs.
            // Check while the old session is still usable. The UAC launcher
            // repeats the check immediately before starting the helper.
            tokio::task::spawn_blocking(singport_platform::tun::windows::validate_install)
                .await
                .map_err(error::internal)?
                .map_err(|cause| {
                    Problem::new(ErrorCode::PermissionDenied.as_str(), false)
                        .with_detail(format!("Windows TUN 组件校验失败，请修复安装。{cause}"))
                })?;
        }
        if let Some(tun) = &tun_request
            && let Some(table) = &tun.rules
        {
            self.logs.info(
                "routing",
                format!(
                    "TUN 规则预检：{} 组，{} / 131072 字节",
                    table.len(),
                    serde_json::to_vec(tun).map_err(error::internal)?.len()
                ),
            );
        }
        let api_port = auxiliary_port(10812, &reserved, &owned)?;
        reserved.push(api_port);
        // The probe inbound exists on the only kernel we run; the post-connect
        // probe is therefore owed by every Rule/Direct connection.
        let probe_port = auxiliary_port(10812, &reserved, &owned)?;
        let probe_password = new_secret();
        reserved.push(probe_port);

        let lan = if settings.inbound.allow_lan {
            let address = settings
                .inbound
                .lan_bind
                .trim()
                .parse::<std::net::Ipv4Addr>()
                .ok()
                .filter(std::net::Ipv4Addr::is_private)
                .ok_or_else(|| Problem::config("请先填写本机可信网络接口的私有 IPv4 地址"))?;
            let socks_port = lan_port(address, &reserved)?;

            Some(singport_config::LanInboundPlan {
                address,
                socks_port,
                http_port: socks_port,
                password: new_secret(),
            })
        } else {
            None
        };

        // TCP Fast Open on Darwin loopback can break concurrent browser dials.
        let loopback_node = profile.address.eq_ignore_ascii_case("localhost")
            || profile
                .address
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback());
        let rule_sets = crate::routing::rule_set_refs(&mut rules, &self.paths().rule_sets_dir())?;
        let binaries = self.cores.read().expect("cores").clone();
        let program = binaries
            .require(core)
            .map_err(|error| {
                let mut problem = error::from_engine(error);
                problem.required_core = Some(core);
                problem
            })?
            .to_path_buf();

        let plan = SessionPlan {
            profile,
            inbound: InboundPlan {
                listen: "127.0.0.1".to_owned(),
                port: inbound_port,
                forwards: forwards.to_vec(),
                lan,
                bridge,
                probe: Some((probe_port, probe_password)),
            },
            api: ApiPlan {
                port: api_port,
                secret: new_secret(),
            },
            tun: None,
            external_tun: tun_request.is_some(),
            tailscale_routes: if tun_request.as_ref().is_some_and(|r| r.lan_direct) {
                singport_platform::tun::tailscale_routes()
            } else {
                Vec::new()
            },
            policy: match actual_policy {
                RoutingPolicy::Rule => RoutingMode::Rule,
                RoutingPolicy::Global => RoutingMode::Global,
                RoutingPolicy::Direct => RoutingMode::Direct,
            },
            dns: DnsPlan {
                servers: settings.dns_servers(),
                strategy: settings.routing.dns_strategy.clone(),
                fake_ip: settings.routing.fake_ip,
            },
            rules,
            custom_rules_first: false,
            rule_sets,
            sniffing: settings.advanced.sniffing,
            tcp_fast_open: settings.advanced.tcp_fast_open
                && !(cfg!(target_os = "macos") && loopback_node),
            mux: settings.advanced.mux_enabled.then_some(MuxOptions {
                enabled: true,
                concurrency: Some(settings.advanced.mux_concurrency),
                protocol: Some(MuxProtocol::Smux),
            }),
            log_level: settings.log_level().as_str().to_owned(),
            block_ads: false,
            lan_direct: settings.inbound.bypass_local,
            data_dir: self.paths().data_dir().display().to_string(),
        };

        if !plan.tailscale_routes.is_empty() {
            routing_warnings.push(
                "局域网直连已开启，TUN 将绕过 Tailscale 节点。Tailscale 路由变化后请重新连接。"
                    .into(),
            );
        }
        let emitted = emit(&plan).map_err(error::from_config)?;
        let checked_config = self.check_candidate(core, &program, &emitted.body).await?;
        Ok(PreparedSession {
            plan,
            program,
            checked_config,
            needs_pac,
            tun_request,
            actual_policy,
            routing_warnings,
            notes: emitted.notes,
            ports: reserved,
        })
    }

    async fn check_candidate(
        &self,
        core: CoreKind,
        program: &std::path::Path,
        body: &str,
    ) -> Result<tempfile::NamedTempFile, Problem> {
        std::fs::create_dir_all(self.paths().runtime_dir()).map_err(error::internal)?;
        let mut checked_config = tempfile::Builder::new()
            .prefix("candidate-")
            .suffix(".json")
            .tempfile_in(self.paths().runtime_dir())
            .map_err(error::internal)?;
        checked_config
            .write_all(body.as_bytes())
            .map_err(error::internal)?;
        checked_config
            .as_file()
            .sync_all()
            .map_err(error::internal)?;
        let checked = singport_engine::check::check_config(
            core,
            program,
            checked_config.path(),
            &self.paths().data_dir(),
        )
        .await
        .map_err(error::from_engine)?;
        if !checked.ok {
            return Err(error::from_engine(rejection(core, &checked.output)));
        }
        Ok(checked_config)
    }

    // Called under op_lock, after offline preflight and before OS takeover.
    // The short-lived kernel exposes only an authenticated loopback listener.
    async fn bootstrap_pac(
        &self,
        candidate: &PreparedSession,
        source: &str,
        node_reason: &mut Option<&'static str>,
    ) -> Result<crate::pac_rules::Rules, Problem> {
        let (port, password) = candidate
            .plan
            .inbound
            .probe
            .as_ref()
            .expect("prepared probe");
        let body = singport_config::singbox::pac_bootstrap(&candidate.plan, *port, password)
            .map_err(error::from_config)?;
        let core = CoreKind::SingBox;
        let scratch = tempfile::tempdir_in(self.paths().runtime_dir()).map_err(error::internal)?;
        let config = self
            .check_candidate(core, &candidate.program, &body)
            .await?;
        let mut spec = LaunchSpec::new(
            core,
            candidate.program.clone(),
            launch_arguments(core, config.path(), &self.paths().data_dir()),
            scratch.path().join("bootstrap.log"),
        );
        if self.core_guardian {
            spec.recovery_journal = Some(self.paths().takeover_snapshot());
        }
        let mut process = KernelProcess::launch(&spec)
            .await
            .map_err(error::from_engine)?;
        let result = match process.wait_ready(*port, READY_TIMEOUT).await {
            Ok(()) => {
                let window = crate::diagnostics::ProbeLog::begin(process.log_path(), source);
                let result = Self::download_pac(source, *port, password, 8).await;
                if result.is_err() {
                    *node_reason = window
                        .reason(crate::diagnostics::uses_udp(&candidate.plan.profile))
                        .await;
                }
                result
            }
            Err(err) => Err(error::from_engine(err)),
        };
        process
            .stop(std::time::Duration::from_secs(2))
            .await
            .map_err(error::from_engine)?;
        result
    }

    async fn start_session(
        &self,
        request: &ConnectionRequest,
        prepared: Option<PreparedSession>,
    ) -> Result<(), Problem> {
        #[cfg(windows)]
        singport_platform::tun::windows::recover_pending()
            .await
            .map_err(recovery_problem)?;
        let mut candidate = match prepared {
            Some(prepared) => prepared,
            None => self.prepare_session(request, &self.settings()).await?,
        };
        if candidate.actual_policy == RoutingPolicy::Rule
            && (candidate.needs_pac || self.pac_refresh_due())
        {
            let settings = self.settings();
            let source = &settings.subscription.pac_url;
            let mut node_reason = None;
            match self
                .bootstrap_pac(&candidate, source, &mut node_reason)
                .await
            {
                Ok(rules) => {
                    // Recheck the full table, including TUN limits, before caching or taking over.
                    candidate = self
                        .prepare_with_pac(request, &settings, Some(&rules))
                        .await?;
                    if self.store_pac_rules(source, &rules).is_err() {
                        candidate.routing_warnings.push(
                            "PAC 规则已加载，但缓存写入失败。下次连接代理节点时将重新下载。".into(),
                        );
                    } else {
                        self.logs
                            .info("routing", "已自动下载 PAC 规则，本次连接生效");
                    }
                }
                Err(_) if node_reason.is_some() => {
                    let fallback = if candidate.needs_pac {
                        "暂用内置 Google 基础规则。"
                    } else {
                        "继续使用缓存规则。"
                    };
                    candidate.routing_warnings.push(format!(
                        "PAC 下载失败，{fallback}{}",
                        node_reason.unwrap_or_default()
                    ));
                }
                Err(_) if !candidate.needs_pac => candidate
                    .routing_warnings
                    .push("PAC 自动更新失败，继续使用已缓存的规则，稍后重试。".into()),
                Err(_) => candidate.routing_warnings.push(
                    "PAC 自动下载失败，暂用内置 Google 基础规则。下次连接代理节点时将自动重试。"
                        .into(),
                ),
            }
        }
        let PreparedSession {
            plan,
            program,
            checked_config,
            tun_request,
            actual_policy,
            mut routing_warnings,
            notes,
            ports,
            ..
        } = candidate;
        let core = CoreKind::SingBox;
        let mode = normalize_mode(request.mode);
        let inbound_port = plan.inbound.port;
        let api_port = plan.api.port;
        let (probe_port, probe_password) = plan.inbound.probe.expect("prepared probe");
        let lan = plan.inbound.lan;
        let data_dir = self.paths().data_dir();
        let config_path = self.paths().core_config(core.as_str());
        checked_config
            .persist(&config_path)
            .map_err(|failure| error::internal(failure.error))?;
        let _remove_lan_config = (lan.is_some() || plan.inbound.bridge.is_some())
            .then(|| RemoveLanConfig(config_path.clone()));
        for note in notes {
            self.logs.info("config", note);
        }
        let mut spec = LaunchSpec::new(
            core,
            program,
            launch_arguments(core, &config_path, &data_dir),
            self.paths().core_log(core.as_str()),
        );
        if self.core_guardian {
            // The guardian holds the kernel's lease. If this process dies it
            // stops the kernel and restores the takeover recorded here, which
            // is also what keeps the system proxy from pointing at nothing.
            spec.recovery_journal = Some(self.paths().takeover_snapshot());
        }
        let traffic_started = std::time::Instant::now();
        let mut process = KernelProcess::launch(&spec)
            .await
            .map_err(error::from_engine)?;
        process
            .wait_ready(inbound_port, READY_TIMEOUT)
            .await
            .map_err(error::from_engine)?;

        if actual_policy == RoutingPolicy::Global {
            crate::diagnostics::probe(
                process.log_path(),
                probe_port,
                &self.probe_url,
                &probe_password,
                crate::diagnostics::uses_udp(&plan.profile),
            )
            .await?;
            if request.policy == RoutingPolicy::Global && self.pac_refresh_due() {
                let source = self.settings().subscription.pac_url;
                match Self::download_pac(&source, probe_port, &probe_password, 8)
                    .await
                    .and_then(|rules| self.store_pac_rules(&source, &rules))
                {
                    Ok(()) => self
                        .logs
                        .info("routing", "已自动下载 PAC 规则，切换到规则模式后生效"),
                    Err(_) => routing_warnings.push(
                        "PAC 规则未能缓存，不影响全局代理。下次连接代理节点时将自动重试。".into(),
                    ),
                }
            }
        }
        if let Some(error) = process.exit_error() {
            return Err(error::from_engine(error));
        }

        // The kernel is up. Take over the OS only now, so a failed takeover can
        // still stop a kernel that would otherwise proxy nothing.
        let mut takeover_applied = mode != TakeoverMode::Manual;
        let mut takeover_error = None;
        let mut snapshot = None;
        let mut pending = None;
        let mut journal = |prepared: &TakeoverSnapshot| {
            self.write_takeover_journal(prepared)?;
            pending = Some(prepared.clone());
            Ok(())
        };
        let mut tun = None;
        match mode {
            TakeoverMode::Manual => {}
            TakeoverMode::SystemProxy | TakeoverMode::Pac => {
                let mut target = ProxyTarget::all_through("127.0.0.1", inbound_port);
                target.bypass.clear();
                match self.proxy.apply_journaled(&target, &mut journal) {
                    Ok(applied) => {
                        snapshot = Some(applied);
                    }
                    Err(error) => {
                        takeover_applied = false;
                        takeover_error = Some(error::from_platform(error));
                    }
                }
            }
            TakeoverMode::Tun => {
                let request = tun_request.expect("TUN validated above");
                #[cfg(windows)]
                let mut lease = singport_platform::tun::TunLease::launch_windows(&request)
                    .await
                    .map_err(error::from_platform)?;
                #[cfg(windows)]
                if let Err(error) = lease.wait_windows_ready(&request).await {
                    if let Err(cleanup_error) = lease.stop().await {
                        let mut session = self.session.lock().expect("session");
                        session.tun = Some(lease);
                        session.process = Some(process);
                        return Err(recovery_problem(cleanup_error));
                    }
                    return Err(error::from_platform(error));
                }
                #[cfg(not(windows))]
                let mut lease = singport_platform::tun::TunLease::start(&request)
                    .await
                    .map_err(error::from_platform)?;
                // Rule mode can intentionally send the probe direct or block it.
                // A separate node probe follows connection. The lease reads back
                // the macOS capture routes before reporting readiness.
                let result = if request.rules.is_none() {
                    singport_engine::latency::verify_tun_route(&self.probe_url).await
                } else {
                    Ok(())
                };
                if result.is_err() || lease.exited() {
                    if let Err(error) = lease.stop().await {
                        let mut session = self.session.lock().expect("session");
                        session.tun = Some(lease);
                        session.process = Some(process);
                        return Err(recovery_problem(error));
                    }
                    result.map_err(error::from_engine)?;
                    return Err(Problem::network("TUN helper 在探测期间退出"));
                }
                tun = Some(lease);
            }
        }

        if mode != TakeoverMode::Manual && !takeover_applied {
            if let Some(pending) = pending {
                if let Err(error) = self.proxy.restore(&pending) {
                    let problem = recovery_problem(error);
                    self.keep_recovery(pending, problem.clone());
                    self.session.lock().expect("session").process = Some(process);
                    return Err(problem);
                }
                self.clear_takeover_journal();
            }
            return Err(takeover_error.unwrap_or_else(|| {
                Problem::new(ErrorCode::TakeoverFailed.as_str(), true)
                    .with_detail("系统代理接管失败".to_owned())
            }));
        }

        let (total_down, total_up) = self.traffic_totals();
        for warning in &routing_warnings {
            self.logs.warn("routing", warning.clone());
        }
        {
            let mut session = self.session.lock().expect("session");
            session.phase = ConnectionPhase::Connected;
            session.mode = mode;
            session.profile_id = Some(request.profile_id);
            session.profile_remark = Some(plan.profile.remark.clone());
            session.core = Some(core);
            session.inbound_port = Some(inbound_port);
            session.api_port = Some(api_port);
            session.api_secret = plan.api.secret;
            session.owned_ports = ports;
            session.started_at = Some(Utc::now());
            self.journal.start(
                mode,
                actual_policy,
                crate::diagnostics::uses_udp(&plan.profile),
            );
            session.takeover_applied = takeover_applied;
            session.takeover_error = takeover_error;
            session.error = None;
            session.process = Some(process);
            session.snapshot = snapshot;
            if actual_policy == request.policy {
                session.select_policy(request.policy);
            }
            session.actual_policy = Some(actual_policy);
            session.routing_warnings = routing_warnings;
            session.last_profile = Some(request.profile_id);
            // Rule and Direct do not verify the node before "connected";
            // they owe one non-blocking probe instead.
            session.node_probe = None;
            session.health = None;
            session.active_node = singport_domain::fingerprint::fingerprint(
                &plan.profile,
                session.api_secret.as_bytes(),
            );
            session.active_rules = plan.rules.into();
            session.probe = Some((probe_port, probe_password));
            session.probe_udp = crate::diagnostics::uses_udp(&plan.profile);
            session.probe_pending = actual_policy != RoutingPolicy::Global;
            session.allow_global_fallback = mode == TakeoverMode::Tun
                && request.policy == RoutingPolicy::Rule
                && actual_policy == RoutingPolicy::Global;
            session.tun = tun;
            session.lan = lan;
            session.total_down = total_down;
            session.total_up = total_up;
            session.samples.clear();
            session.traffic_probe = Some(singport_engine::traffic::TrafficProbe::clash(
                api_port,
                session.api_secret.clone(),
            ));
            session.traffic_warned = false;
            session.traffic_pruned_at = None;
            session.traffic_baseline = Some((traffic_started, Default::default()));
            session.traffic_connections = 0;
        }
        {
            let db = self.db();
            let _ = db.set_active_profile(Some(request.profile_id));
            let _ = db.set_last_mode(mode_str(mode));
            let _ = db.mark_used(request.profile_id);
        }
        if actual_policy == request.policy
            && let Err(problem) = self.remember_policy(mode, request.policy)
        {
            self.logs
                .warn("session", format!("策略未能保存: {problem:?}"));
        }
        self.logs.info(
            "session",
            format!(
                "{} 已启动：{}，入站端口 {}，控制端口 {}",
                core.as_str(),
                plan.profile.remark,
                inbound_port,
                api_port
            ),
        );
        Ok(())
    }

    /// The privileged bridge has its own binary and its own sing-box. Only
    /// reserve that pair while the user responds to the authorization prompt.
    /// Serialize the initial check with session replacement, then release
    /// op_lock so a normal proxy can still disconnect, exit or report failure.
    pub async fn tun_install_guard(&self) -> Result<tokio::sync::OwnedMutexGuard<()>, Problem> {
        let _operation = self.op_lock.lock().await;
        let session = self.session.lock().expect("session");
        if session.tun.is_some()
            || (session.phase == ConnectionPhase::Connected && session.mode == TakeoverMode::Tun)
        {
            return Err(Problem::config(
                "TUN 助手仍在使用，请先断开 TUN 或完成网络恢复",
            ));
        }
        if matches!(
            session.phase,
            ConnectionPhase::Connecting | ConnectionPhase::Disconnecting
        ) {
            return Err(Problem::config("正在切换连接，请稍后再安装 TUN 助手"));
        }
        self.tun_install
            .clone()
            .try_lock_owned()
            .map_err(|_| Problem::config("正在安装 TUN 助手，请稍候"))
    }

    /// Keep session operations serialized until a verified maintenance
    /// action has finished replacing the installed application.
    pub async fn with_network_stopped<T>(
        &self,
        action: impl FnOnce() -> Result<T, Problem>,
    ) -> Result<T, Problem> {
        let _guard = self.op_lock.lock().await;
        self.disconnect_locked().await?;
        action()
    }

    pub async fn disconnect(&self) -> Result<AppSnapshot, Problem> {
        let _guard = self.op_lock.lock().await;
        self.disconnect_locked().await
    }

    pub(crate) async fn disconnect_locked(&self) -> Result<AppSnapshot, Problem> {
        self.set_phase(ConnectionPhase::Disconnecting, None);
        self.emit_session();

        let snapshot = self.session.lock().expect("session").snapshot.clone();
        if let Some(snapshot) = &snapshot {
            if let Err(error) = self.proxy.restore(snapshot) {
                let problem = recovery_problem(error);
                self.fail(problem.clone());
                return Err(problem);
            }
        }
        let mut tun = self.session.lock().expect("session").tun.take();
        if let Some(lease) = tun.as_mut() {
            if let Err(error) = lease.stop().await {
                self.session.lock().expect("session").tun = tun;
                let problem = recovery_problem(error);
                self.fail(problem.clone());
                return Err(problem);
            }
        }
        #[cfg(windows)]
        if tun.is_none()
            && let Err(error) = singport_platform::tun::windows::recover_pending().await
        {
            let problem = recovery_problem(error);
            self.fail(problem.clone());
            return Err(problem);
        }
        self.clear_takeover_journal();
        let process = {
            let mut session = self.session.lock().expect("session");
            session.snapshot = None;
            session.attempted_policy = None;
            session.takeover_applied = false;
            session.inbound_port = None;
            if session.api_port.take().is_some() {
                self.journal.note(crate::journal::Event::Stopped);
            }
            session.owned_ports.clear();
            session.samples.clear();
            session.traffic_probe = None;
            session.traffic_warned = false;
            session.traffic_pruned_at = None;
            session.traffic_baseline = None;
            session.traffic_connections = 0;
            session.lan = None;
            session.actual_policy = None;
            session.routing_warnings.clear();
            session.node_probe = None;
            session.health = None;
            session.active_node.clear();
            session.active_rules = Default::default();
            session.probe_pending = false;
            session.probe = None;
            session.allow_global_fallback = false;
            session.process.take()
        };
        if let Some(mut process) = process {
            if let Err(error) = process.stop(std::time::Duration::from_secs(5)).await {
                self.logs.warn("session", format!("停止内核失败: {error}"));
            }
        }
        {
            let mut session = self.session.lock().expect("session");
            session.phase = ConnectionPhase::Disconnected;
            session.profile_id = None;
            session.profile_remark = None;
            session.core = None;
            session.started_at = None;
            session.error = None;
            session.takeover_error = None;
            session.snapshot = None;
        }
        self.logs.info("session", "已断开");
        self.emit_session();
        self.snapshot()
    }

    pub async fn switch(&self, profile_id: Uuid) -> Result<AppSnapshot, Problem> {
        let _guard = self.op_lock.lock().await;
        if self.node(profile_id).is_none() {
            return Err(Problem::new(ErrorCode::NotFound.as_str(), false)
                .with_detail("节点不存在".to_owned()));
        }
        let request = {
            let session = self.session.lock().expect("session");
            ConnectionRequest {
                profile_id,
                mode: session.mode,
                policy: session.requested_policy(),
                allow_tun_global_fallback: session.allow_global_fallback,
            }
        };
        self.replace_session(request).await
    }

    pub async fn retry(&self) -> Result<AppSnapshot, Problem> {
        let _guard = self.op_lock.lock().await;
        let (profile_id, mode, policy, recovery_pending, allow_global_fallback) = {
            let session = self.session.lock().expect("session");
            (
                session.profile_id,
                session.mode,
                session.requested_policy(),
                session.phase == ConnectionPhase::Failed
                    && (session.snapshot.is_some() || session.tun.is_some()),
                session.allow_global_fallback,
            )
        };
        if recovery_pending {
            return self.disconnect_locked().await;
        }
        let profile_id = profile_id
            .or_else(|| self.db().active_profile())
            .ok_or_else(|| {
                Problem::new(ErrorCode::NotConnected.as_str(), false)
                    .with_detail("没有可重试的节点".to_owned())
            })?;
        self.replace_session(ConnectionRequest {
            profile_id,
            mode,
            policy,
            allow_tun_global_fallback: allow_global_fallback,
        })
        .await
    }

    pub async fn set_mode(&self, mode: TakeoverMode) -> Result<AppSnapshot, Problem> {
        let _guard = self.op_lock.lock().await;
        let mode = normalize_mode(mode);
        if let Some(mut request) = self.active_request() {
            if request.mode != mode {
                request.mode = mode;
                request.allow_tun_global_fallback = false;
                request.policy = self.session.lock().expect("session").policy_for(mode);
                return self.replace_session(request).await;
            }
        } else {
            {
                let mut session = self.session.lock().expect("session");
                session.mode = mode;
                session.attempted_policy = None;
            }
            self.emit_session();
        }
        self.snapshot()
    }

    pub async fn set_policy(&self, policy: RoutingPolicy) -> Result<AppSnapshot, Problem> {
        let _guard = self.op_lock.lock().await;
        // Refuse an unrunnable combination before touching a live session: a
        // TUN + Direct or unsupported TUN + Rule switch would otherwise tear
        // the connection down first and only then report the error.
        let mode = normalize_mode(self.session.lock().expect("session").mode);
        if mode == TakeoverMode::Tun && policy == RoutingPolicy::Direct {
            return Err(crate::routing::tun_direct_problem());
        }
        if mode == TakeoverMode::Tun
            && policy == RoutingPolicy::Rule
            && !singport_platform::tun::rule_routing_ready()
        {
            return Err(crate::routing::tun_rules_unsupported(
                singport_platform::tun::rule_routing_unavailable_reason(),
            ));
        }
        if let Some(mut request) = self.active_request() {
            if request.policy != policy || request.allow_tun_global_fallback {
                request.policy = policy;
                request.allow_tun_global_fallback = false;
                return self.replace_session(request).await;
            }
        } else {
            self.remember_policy(mode, policy)?;
            {
                let mut session = self.session.lock().expect("session");
                session.select_policy(policy);
                session.attempted_policy = None;
            }
            self.emit_session();
        }
        self.snapshot()
    }

    pub(crate) async fn check_kernel_exit(&self) -> bool {
        let Ok(_guard) = self.op_lock.try_lock() else {
            return false;
        };
        let exited = {
            let mut session = self.session.lock().expect("session");
            if session.phase != ConnectionPhase::Connected {
                return false;
            }
            if session
                .tun
                .as_mut()
                .is_some_and(singport_platform::tun::TunLease::exited)
            {
                self.journal.note(crate::journal::Event::GatewayExit);
                Some(Problem::network("TUN helper 已退出"))
            } else {
                session
                    .process
                    .as_mut()
                    .and_then(KernelProcess::exit_error)
                    .inspect(|_| self.journal.note(crate::journal::Event::KernelExit))
                    .map(error::from_engine)
            }
        };
        let Some(exited) = exited else { return false };
        let profile_id = self.active_request().map(|r| r.profile_id);
        if self.disconnect_locked().await.is_ok() {
            self.session.lock().expect("session").profile_id = profile_id;
            self.fail(exited);
        }
        true
    }

    /// Last node that was connected; lets the tray reconnect after a normal
    /// disconnect has cleared the active profile.
    pub fn last_profile_id(&self) -> Option<Uuid> {
        self.session.lock().expect("session").last_profile
    }

    pub(crate) fn restore_selection(&self) {
        let mode = match self.remembered_mode().as_deref() {
            Some("tun") => TakeoverMode::Tun,
            Some("manual") => TakeoverMode::Manual,
            _ if singport_platform::proxy::system_proxy_supported() => TakeoverMode::SystemProxy,
            _ => TakeoverMode::Manual,
        };
        let rule = self
            .db()
            .get_state("session.tun_policy")
            .ok()
            .flatten()
            .as_deref()
            == Some("rule");
        let policy = self.settings().policy();
        let mut session = self.session.lock().expect("session");
        session.mode = mode;
        session.policy = policy;
        session.tun_policy = if rule {
            RoutingPolicy::Rule
        } else {
            RoutingPolicy::Global
        };
    }

    pub fn selected_policy(&self, mode: TakeoverMode) -> RoutingPolicy {
        self.session.lock().expect("session").policy_for(mode)
    }

    fn remember_policy(&self, mode: TakeoverMode, policy: RoutingPolicy) -> Result<(), Problem> {
        if mode == TakeoverMode::Tun {
            let value = if policy == RoutingPolicy::Rule {
                "rule"
            } else {
                "global"
            };
            self.db()
                .set_state("session.tun_policy", value)
                .map_err(error::from_store)?;
        } else {
            let mut settings = self.settings();
            if settings.routing.policy != policy {
                settings.routing.policy = policy;
                self.commit_settings(settings)?;
            }
        }
        Ok(())
    }

    pub(crate) fn set_idle_policy(&self, policy: RoutingPolicy) {
        let mut session = self.session.lock().expect("session");
        if session.phase == ConnectionPhase::Disconnected || session.mode == TakeoverMode::Tun {
            session.policy = policy;
        }
    }

    pub fn reveal_lan_credentials(&self) -> Result<serde_json::Value, Problem> {
        let session = self.session.lock().expect("session");
        let lan = session
            .lan
            .as_ref()
            .filter(|_| session.phase == ConnectionPhase::Connected)
            .ok_or_else(|| Problem::new(ErrorCode::NotConnected.as_str(), false))?;
        Ok(serde_json::json!({"username":singport_config::LAN_USERNAME,"password":lan.password}))
    }

    /// Emit a session event after external mutations (e.g. import).
    pub fn touch_session(&self) {
        let _ = self.settings_revision.fetch_add(0, Ordering::Relaxed);
        self.emit_session();
    }
}

pub(crate) fn recovery_problem(error: singport_platform::PlatformError) -> Problem {
    Problem::new("proxy_recovery_pending", true)
        .with_detail(format!("系统网络尚未恢复，请重试恢复网络。{error}"))
}

fn lan_port(address: std::net::Ipv4Addr, reserved: &[u16]) -> Result<u16, Problem> {
    let mut listeners = Vec::new();
    for _ in 0..8 {
        let listener = std::net::TcpListener::bind((address, 0)).map_err(|_| {
            Problem::config(format!("无法在 {address} 监听 LAN，请核对本机网卡地址"))
        })?;
        let port = listener.local_addr().map_err(error::internal)?.port();
        if !reserved.contains(&port) {
            return Ok(port);
        }
        listeners.push(listener);
    }
    Err(Problem::config("无法分配独立的 LAN 端口"))
}

fn port_problem(port: u16) -> Problem {
    Problem::new(ErrorCode::PortInUse.as_str(), false)
        .with_detail(format!("本地端口 {port} 不可用，请释放端口或修改端口设置"))
}

fn auxiliary_port(start: u16, reserved: &[u16], owned: &[u16]) -> Result<u16, Problem> {
    (start..start.saturating_add(200))
        .find(|port| !reserved.contains(port) && (owned.contains(port) || Ports::is_free(*port)))
        .ok_or_else(|| port_problem(start))
}

fn mode_str(mode: TakeoverMode) -> &'static str {
    match mode {
        TakeoverMode::SystemProxy => "system-proxy",
        TakeoverMode::Pac => "pac",
        TakeoverMode::Tun => "tun",
        TakeoverMode::Manual => "manual",
    }
}

fn normalize_mode(mode: TakeoverMode) -> TakeoverMode {
    if mode == TakeoverMode::Pac {
        TakeoverMode::SystemProxy
    } else {
        mode
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn tun_install_is_independent_of_the_user_core_and_never_replaces_a_live_bridge() {
        let app = crate::test_support::temp_app();
        for mode in [TakeoverMode::Manual, TakeoverMode::SystemProxy] {
            {
                let mut s = app.session.lock().unwrap();
                s.phase = ConnectionPhase::Connected;
                s.profile_id = Some(Uuid::new_v4());
                s.mode = mode;
                s.inbound_port = Some(10810);
            }
            assert!(app.component_guard(true).await.is_err());
            let install = app.tun_install_guard().await.unwrap();
            assert!(app.op_lock.try_lock().is_ok());
            assert!(app.tun_install_guard().await.is_err());
            let mut switch = app.active_request().unwrap();
            switch.mode = TakeoverMode::Tun;
            let error = app.connect(switch).await.unwrap_err();
            assert!(error.detail.unwrap().contains("正在安装 TUN"));
            let current = app.session.lock().unwrap().connection_state();
            assert_eq!(current.phase, ConnectionPhase::Connected);
            assert_eq!(current.mode, mode);
            assert_eq!(current.inbound_port, Some(10810));
            drop(install);
            assert!(app.tun_install_guard().await.is_ok());
        }
        app.session.lock().unwrap().mode = TakeoverMode::Tun;
        for phase in [
            ConnectionPhase::Connected,
            ConnectionPhase::Connecting,
            ConnectionPhase::Disconnecting,
        ] {
            app.session.lock().unwrap().phase = phase;
            assert!(app.tun_install_guard().await.is_err());
        }
        for phase in [ConnectionPhase::Disconnected, ConnectionPhase::Failed] {
            app.session.lock().unwrap().phase = phase;
            assert!(app.tun_install_guard().await.is_ok());
        }
    }

    #[tokio::test]
    async fn rejected_candidates_do_not_touch_the_live_session_or_persist_settings() {
        let app = crate::test_support::temp_app();
        let profile_id = app
            .import_text(&crate::importer::ImportRequest {
                text: "socks://example.com:1080#preflight".into(),
                subscription_id: None,
            })
            .unwrap()
            .report
            .added[0]
            .id;
        let started = Utc::now();
        {
            let mut session = app.session.lock().unwrap();
            session.phase = ConnectionPhase::Connected;
            session.mode = TakeoverMode::Manual;
            session.profile_id = Some(profile_id);
            session.started_at = Some(started);
            session.actual_policy = Some(RoutingPolicy::Global);
            session.policy = RoutingPolicy::Global;
            session.api_secret = "live".into();
        }
        let before = std::fs::read(app.paths().settings()).unwrap();
        let error = app.set_mode(TakeoverMode::Tun).await.unwrap_err();
        assert!(error.detail.unwrap().contains("IPv4"));
        let mut next = app.settings();
        next.advanced.port_forwarding.enabled = true;
        next.advanced
            .port_forwarding
            .rules
            .push(singport_domain::forwarding::ForwardRule {
                listen_port: 10899,
                address: "example.org".into(),
                target_port: 443,
                policy: Default::default(),
            });
        let request = ConnectionRequest {
            profile_id,
            mode: TakeoverMode::Tun,
            policy: RoutingPolicy::Global,
            allow_tun_global_fallback: false,
        };
        assert!(
            app.prepare_session(&request, &next)
                .await
                .err()
                .unwrap()
                .detail
                .unwrap()
                .contains("转发")
        );
        let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut inbound = app.settings().inbound;
        inbound.mixed_port = occupied.local_addr().unwrap().port();
        let problem = app
            .save_settings_and_apply(&[singport_ipc::SettingsPatch {
                group: singport_ipc::SettingsGroupId::Inbound,
                values: serde_json::to_value(inbound).unwrap(),
            }])
            .await
            .unwrap_err();
        assert_eq!(problem.code, ErrorCode::PortInUse.as_str());
        assert_eq!(std::fs::read(app.paths().settings()).unwrap(), before);
        app.add_rule("geo-ip", "missing", "proxy").unwrap();
        assert!(
            app.set_policy(RoutingPolicy::Rule)
                .await
                .unwrap_err()
                .detail
                .unwrap()
                .contains(".srs")
        );
        std::fs::write(app.paths().config_dir().join("pac-rules.json"), "{").unwrap();
        assert!(
            app.set_policy(RoutingPolicy::Rule)
                .await
                .unwrap_err()
                .detail
                .unwrap()
                .contains("PAC")
        );
        let session = app.session.lock().unwrap();
        assert_eq!(session.started_at, Some(started));
        assert_eq!(session.phase, ConnectionPhase::Connected);
        assert_eq!(session.mode, TakeoverMode::Manual);
        assert_eq!(session.requested_policy(), RoutingPolicy::Global);
        assert_eq!(session.api_secret, "live");
    }

    #[test]
    fn the_actual_policy_is_reported_without_overwriting_the_selection() {
        let mut runtime = SessionRuntime::new();
        runtime.policy = RoutingPolicy::Direct;
        runtime.mode = TakeoverMode::Tun;
        // Before a connection the card shows what was asked for, per inlet.
        assert_eq!(runtime.connection_state().policy, RoutingPolicy::Global);
        runtime.select_policy(RoutingPolicy::Rule);
        assert_eq!(runtime.connection_state().policy, RoutingPolicy::Rule);
        // A Global fallback the user consented to is reported as what runs,
        // while the request stays Rule for the next connect.
        runtime.actual_policy = Some(RoutingPolicy::Global);
        let state = runtime.connection_state();
        assert_eq!(state.policy, RoutingPolicy::Global);
        assert_eq!(state.requested_policy, Some(RoutingPolicy::Rule));
        assert!(state.node_probe.is_none());
        runtime.mode = TakeoverMode::SystemProxy;
        assert_eq!(runtime.policy_for(runtime.mode), RoutingPolicy::Direct);
    }

    #[tokio::test]
    async fn vless_encryption_nodes_get_guidance_and_stay_visible() {
        let app = crate::test_support::temp_app();
        // A VLESS Encryption node (only the removed Xray ran it) imports fine…
        let imported = app
            .import_text(&crate::importer::ImportRequest {
                text: "vless://11111111-1111-4111-8111-111111111111@example.com:443?type=tcp&security=reality&pbk=Qe5Xcu7SOnbv4h5vM4TRN5kL7U8LiT-JN7F-tsuxIC4&sid=04&sni=git.example.org&encryption=mlkem768x25519plus.native.0rtt.abc_def-1#pq".into(),
                subscription_id: None,
            })
            .unwrap();
        let id = imported.report.added[0].id;
        // …but connecting refuses with guidance instead of a raw kernel error.
        let error = app
            .connect(ConnectionRequest {
                profile_id: id,
                mode: TakeoverMode::Manual,
                policy: RoutingPolicy::Rule,
                allow_tun_global_fallback: false,
            })
            .await
            .expect_err("VLESS Encryption cannot run without Xray");
        assert_eq!(error.code, "config_invalid");
        let detail = error.detail.expect("detail");
        assert!(detail.contains("VLESS Encryption"), "{detail}");
        assert!(detail.contains("Xray"), "{detail}");
        assert!(detail.contains("sing-box"), "{detail}");
        // The stored node stays importable and visible; no data is deleted.
        assert!(app.node(id).is_some());
        assert!(
            app.snapshot()
                .unwrap()
                .nodes
                .iter()
                .any(|node| node.id == id),
            "the node must stay listed"
        );
    }

    #[tokio::test]
    async fn restore_keeps_inlets_separate_and_disconnect_revokes_consent() {
        let app = crate::test_support::temp_app();
        app.set_mode(TakeoverMode::Manual).await.unwrap();
        app.set_policy(RoutingPolicy::Direct).await.unwrap();
        app.db().set_last_mode("tun").unwrap();
        app.remember_policy(TakeoverMode::Tun, RoutingPolicy::Rule)
            .unwrap();
        app.restore_selection();
        assert_eq!(app.snapshot().unwrap().connection.mode, TakeoverMode::Tun);
        assert_eq!(app.selected_policy(TakeoverMode::Tun), RoutingPolicy::Rule);
        assert_eq!(
            app.selected_policy(TakeoverMode::SystemProxy),
            RoutingPolicy::Direct
        );
        {
            let mut session = app.session.lock().unwrap();
            session.allow_global_fallback = true;
            session.attempted_policy = Some(RoutingPolicy::Global);
        }
        app.disconnect().await.unwrap();
        let session = app.session.lock().unwrap();
        assert!(!session.allow_global_fallback);
        assert_eq!(session.requested_policy(), RoutingPolicy::Rule);
    }

    #[tokio::test]
    async fn tun_refuses_direct_before_anything_starts() {
        let app = crate::test_support::temp_app();
        app.set_mode(TakeoverMode::Tun).await.unwrap();
        let error = app
            .set_policy(RoutingPolicy::Direct)
            .await
            .expect_err("TUN has no direct exit");
        assert_eq!(error.code, "config_invalid");
        assert!(error.detail.expect("detail").contains("全部直连"));
        // The remembered TUN policy is untouched.
        assert_eq!(
            app.snapshot().unwrap().connection.requested_policy,
            Some(RoutingPolicy::Global)
        );
        let error = app
            .connect(ConnectionRequest {
                profile_id: Uuid::new_v4(),
                mode: TakeoverMode::Tun,
                policy: RoutingPolicy::Direct,
                allow_tun_global_fallback: true,
            })
            .await
            .expect_err("consent does not make direct possible");
        assert!(error.detail.expect("detail").contains("全部直连"));
        assert_eq!(
            app.snapshot().unwrap().connection.phase,
            ConnectionPhase::Failed
        );
        // A refused direct request must not overwrite the remembered TUN policy.
        assert_eq!(
            app.selected_policy(TakeoverMode::Tun),
            RoutingPolicy::Global
        );
    }

    #[cfg(not(target_os = "macos"))]
    #[tokio::test]
    async fn a_refused_tun_rule_request_does_not_replace_the_remembered_policy() {
        let app = crate::test_support::temp_app();
        let imported = app
            .import_text(&crate::importer::ImportRequest {
                text: "vless://11111111-1111-4111-8111-111111111111@example.com:443?type=tcp&security=none#n".into(),
                subscription_id: None,
            })
            .unwrap();
        let profile_id = imported.report.added[0].id;
        app.set_mode(TakeoverMode::Tun).await.unwrap();
        let error = app
            .connect(ConnectionRequest {
                profile_id,
                mode: TakeoverMode::Tun,
                policy: RoutingPolicy::Rule,
                allow_tun_global_fallback: false,
            })
            .await
            .expect_err("rule routing is not open here");
        // The preflight combination is refused and no remembered policy changed.
        assert_eq!(error.code, "tun_rules_unsupported");
        let snapshot = app.snapshot().unwrap();
        assert_eq!(snapshot.connection.mode, TakeoverMode::Tun);
        assert_eq!(
            snapshot.connection.requested_policy,
            Some(RoutingPolicy::Rule)
        );
        assert_eq!(app.retry().await.unwrap_err().code, "tun_rules_unsupported");
        // A live or idle set_policy refuses the same way.
        let error = app
            .set_policy(RoutingPolicy::Rule)
            .await
            .expect_err("not available");
        assert_eq!(error.code, "tun_rules_unsupported");
        assert_eq!(
            app.selected_policy(TakeoverMode::Tun),
            RoutingPolicy::Global
        );
        // A rejected TUN + Direct request also leaves the remembered policy alone.
        let _ = app
            .connect(ConnectionRequest {
                profile_id,
                mode: TakeoverMode::Tun,
                policy: RoutingPolicy::Direct,
                allow_tun_global_fallback: false,
            })
            .await
            .expect_err("TUN has no direct exit");
        assert_eq!(
            app.selected_policy(TakeoverMode::Tun),
            RoutingPolicy::Global
        );
    }

    #[tokio::test]
    async fn each_inlet_remembers_its_own_policy() {
        let app = crate::test_support::temp_app();
        app.set_policy(RoutingPolicy::Direct).await.unwrap();
        let snapshot = app.set_mode(TakeoverMode::Tun).await.unwrap();
        assert_eq!(snapshot.connection.policy, RoutingPolicy::Global);
        let snapshot = app.set_mode(TakeoverMode::Manual).await.unwrap();
        assert_eq!(snapshot.connection.policy, RoutingPolicy::Direct);
        let snapshot = app.set_mode(TakeoverMode::Tun).await.unwrap();
        assert_eq!(snapshot.connection.policy, RoutingPolicy::Global);
        let snapshot = app.set_mode(TakeoverMode::SystemProxy).await.unwrap();
        assert_eq!(snapshot.connection.policy, RoutingPolicy::Direct);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn macos_remembers_tun_rules_independently_of_non_tun_policy() {
        let app = crate::test_support::temp_app();
        app.set_policy(RoutingPolicy::Direct).await.unwrap();
        app.set_mode(TakeoverMode::Tun).await.unwrap();
        if !singport_platform::tun::rule_routing_ready() {
            assert_eq!(
                app.set_policy(RoutingPolicy::Rule).await.unwrap_err().code,
                "tun_rules_unsupported"
            );
            return;
        }
        let snapshot = app.set_policy(RoutingPolicy::Rule).await.unwrap();
        assert_eq!(snapshot.connection.policy, RoutingPolicy::Rule);
        let snapshot = app.set_mode(TakeoverMode::Manual).await.unwrap();
        assert_eq!(snapshot.connection.policy, RoutingPolicy::Direct);
        let snapshot = app.set_mode(TakeoverMode::Tun).await.unwrap();
        assert_eq!(snapshot.connection.policy, RoutingPolicy::Rule);
    }

    #[tokio::test]
    async fn unavailable_app_capture_cannot_apply_a_scoped_rule_to_all_apps() {
        let app = crate::test_support::temp_app();
        let rules = app
            .add_rule_for_applications(
                "domain",
                "example.com",
                "block",
                &[singport_domain::RuleApplication::from_path(
                    "/Applications/Example.app/Contents/MacOS/Example",
                )],
            )
            .unwrap();
        let mut request = ConnectionRequest {
            profile_id: Uuid::new_v4(),
            mode: TakeoverMode::Manual,
            policy: RoutingPolicy::Rule,
            allow_tun_global_fallback: false,
        };
        assert_eq!(
            app.start_session(&request, None).await.unwrap_err().code,
            "not_found"
        );
        request.mode = TakeoverMode::Tun;
        request.policy = RoutingPolicy::Global;
        assert_eq!(
            app.start_session(&request, None).await.unwrap_err().code,
            "not_found"
        );
        request.mode = TakeoverMode::Manual;
        request.policy = RoutingPolicy::Rule;
        app.set_rule_enabled(rules[0].id, false).unwrap();
        assert_eq!(
            app.start_session(&request, None).await.unwrap_err().code,
            "not_found"
        );
    }

    #[test]
    fn a_fresh_runtime_is_disconnected() {
        let runtime = SessionRuntime::new();
        assert_eq!(runtime.phase(), ConnectionPhase::Disconnected);
        assert!(runtime.api_port().is_none());
        assert_eq!(runtime.traffic_view().samples.len(), 0);
    }

    #[test]
    fn samples_are_capped_without_treating_rates_as_bytes() {
        let mut runtime = SessionRuntime::new();
        for index in 0..(SAMPLE_CAPACITY + 5) {
            runtime.push_sample(TrafficPoint {
                ts: index as i64,
                down_bps: 10,
                up_bps: 1,
            });
        }
        assert_eq!(runtime.samples().len(), SAMPLE_CAPACITY);
        assert_eq!(runtime.total_down, 0);
    }

    #[test]
    fn counters_use_elapsed_time_for_rate_and_byte_deltas_for_totals() {
        let mut runtime = SessionRuntime::new();
        let start = std::time::Instant::now();
        runtime.traffic_baseline = Some((start, Default::default()));
        assert_eq!(
            runtime.record_counters(
                start + std::time::Duration::from_secs(2),
                2000,
                singport_engine::traffic::Counters {
                    down: 600,
                    up: 200,
                    connections: 1
                },
            ),
            Some((600, 200))
        );
        let view = runtime.traffic_view();
        assert_eq!((view.down_bps, view.up_bps), (300, 100));
        assert_eq!((view.total_down_bytes, view.total_up_bytes), (600, 200));
        assert_eq!(view.connections, 1);
    }
}
