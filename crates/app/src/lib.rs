//! Application layer.
//!
//! Everything the UI can ask for lives here, independent of Tauri: snapshots,
//! session orchestration, imports, subscription refreshes, latency tests and
//! settings. The desktop shell is a thin adapter over this crate, and the CLI is
//! a second, thinner adapter — which is how the "same engine, two front ends"
//! promise stays honest.

pub mod backup;
mod diagnostics;
pub mod error;
mod health;
pub mod importer;
mod journal;
pub mod latency;
pub mod logging;
mod pac_rules;
mod routing;
mod rules;
pub use rules::inspect_rule_applications;
pub mod session;
pub mod settings;
pub mod subscriptions;
pub mod text;

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use singport_config::{RuleKind as ConfigRuleKind, choose_core};
use singport_domain::{CoreKind, Profile};
use singport_ipc::{
    API_VERSION, AppSnapshot, ConnectionPhase, CoreStatus, EventName, LogEntry, NodeProbe,
    NodeProbeStatus, NodeView, Problem, QuotaView, SettingsPatch, SettingsView, SubscriptionView,
    TrafficView, VersionInfo,
};
use singport_platform::{AppPaths, SystemProxy};
use singport_store::{
    Database, LatencySample, Sealer, StoredProfile, StoredSubscription, open_sealer,
};
use uuid::Uuid;

use crate::logging::LogBus;
use crate::session::{NODE_PROBE_TIMEOUT, SessionRuntime};

/// Process entry for the detached core guardian. Returns immediately unless
/// this process was started with `--internal-core-guardian`.
pub fn dispatch_core_guardian() {
    singport_engine::guardian::dispatch();
}

use crate::settings::{CURRENT_SCHEMA, LoadedSettings, write_atomic};

/// How a UI receives state changes. The desktop shell forwards these to Tauri
/// events; the CLI ignores them; tests record them.
pub trait EventSink: Send + Sync {
    fn emit(&self, name: &str, payload: Value);
}

#[derive(Default)]
pub struct NullEvents;

impl EventSink for NullEvents {
    fn emit(&self, _name: &str, _payload: Value) {}
}

/// Records events for assertions in tests.
#[derive(Default)]
pub struct RecordingEvents {
    events: Mutex<Vec<(String, Value)>>,
}

impl RecordingEvents {
    pub fn names(&self) -> Vec<String> {
        self.events
            .lock()
            .expect("events")
            .iter()
            .map(|(name, _)| name.clone())
            .collect()
    }

    pub fn last(&self, name: &str) -> Option<Value> {
        self.events
            .lock()
            .expect("events")
            .iter()
            .rev()
            .find(|(event, _)| event == name)
            .map(|(_, payload)| payload.clone())
    }
}

impl EventSink for RecordingEvents {
    fn emit(&self, name: &str, payload: Value) {
        self.events
            .lock()
            .expect("events")
            .push((name.to_owned(), payload));
    }
}

/// Quota embedded in a subscription row (serialised as JSON in SQLite so the
/// store does not need the wire types).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SubscriptionQuota {
    #[serde(default)]
    pub upload: u64,
    #[serde(default)]
    pub download: u64,
    #[serde(default)]
    pub total: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expire: Option<i64>,
}

#[derive(Clone)]
pub struct AppOptions {
    pub version: String,
    pub events: Arc<dyn EventSink>,
    pub proxy: Arc<dyn SystemProxy>,
    pub cores: Option<singport_engine::CoreBinaries>,
    /// Directory holding the signed sidecar binaries bundled with desktop
    /// builds; they win over anything in the data directory.
    bundled_cores: Option<std::path::PathBuf>,
    probe_url: String,
    core_guardian: bool,
}

impl AppOptions {
    pub fn new(version: impl Into<String>) -> Self {
        Self {
            version: version.into(),
            events: Arc::new(NullEvents),
            proxy: singport_platform::proxy::system_proxy(),
            cores: None,
            bundled_cores: None,
            probe_url: "https://www.gstatic.com/generate_204".to_owned(),
            core_guardian: false,
        }
    }

    /// Run the kernel under this executable's core guardian. When the process
    /// dies, the guardian stops the kernel and restores a pending system-proxy
    /// takeover from its journal, instead of leaving a port nothing manages.
    /// Only front ends that call [`dispatch_core_guardian`] before anything
    /// else may opt in; tests run without one.
    pub fn with_core_guardian(mut self) -> Self {
        self.core_guardian = true;
        self
    }

    pub fn with_probe_url(mut self, url: impl Into<String>) -> Self {
        self.probe_url = url.into();
        self
    }

    pub fn with_events(mut self, events: Arc<dyn EventSink>) -> Self {
        self.events = events;
        self
    }

    pub fn with_proxy(mut self, proxy: Arc<dyn SystemProxy>) -> Self {
        self.proxy = proxy;
        self
    }

    pub fn with_cores(mut self, cores: singport_engine::CoreBinaries) -> Self {
        self.cores = Some(cores);
        self
    }

    pub fn with_bundled_cores(mut self, binaries: std::path::PathBuf) -> Self {
        self.bundled_cores = Some(binaries);
        self
    }
}

pub struct App {
    paths: AppPaths,
    db: Mutex<Database>,
    sealer: Box<dyn Sealer>,
    settings: RwLock<Settings>,
    settings_revision: AtomicU64,
    pac_startup_pending: AtomicBool,
    pub(crate) session: Mutex<SessionRuntime>,
    pub(crate) op_lock: tokio::sync::Mutex<()>,
    tun_install: Arc<tokio::sync::Mutex<()>>,
    subscription_refresh_lock: tokio::sync::Mutex<()>,
    pub(crate) events: Arc<dyn EventSink>,
    pub(crate) logs: Arc<LogBus>,
    pub(crate) proxy: Arc<dyn SystemProxy>,
    pub(crate) cores: RwLock<singport_engine::CoreBinaries>,
    pub(crate) bundled_cores: Option<std::path::PathBuf>,
    journal: journal::Journal,
    component_probe: Mutex<(Option<Vec<CoreStatus>>, Option<bool>)>,
    warnings: Mutex<Vec<String>>,
    version: String,
    probe_url: String,
    core_guardian: bool,
}

impl App {
    pub fn open(paths: AppPaths, options: AppOptions) -> Result<Arc<Self>, Problem> {
        paths.ensure().map_err(error::from_platform)?;
        let db = Database::open(paths.database()).map_err(error::from_store)?;
        let sealer = open_sealer(&paths.secrets_dir()).map_err(error::from_store)?;
        let LoadedSettings {
            settings,
            warnings,
            migrated,
            legacy_bypass,
        } = Settings::load(&paths.settings());
        let cores = options.cores.unwrap_or_else(|| {
            singport_engine::CoreBinaries::discover_with_bundle(
                &paths,
                options.bundled_cores.as_deref(),
            )
        });
        let logs = LogBus::new();
        for warning in &warnings {
            logs.warn("settings", warning.clone());
        }
        let app = Arc::new(Self {
            journal: journal::Journal::new(paths.logs_dir()),
            paths: paths.clone(),
            db: Mutex::new(db),
            sealer,
            pac_startup_pending: AtomicBool::new(settings.subscription.update_on_start),
            settings: RwLock::new(settings),
            settings_revision: AtomicU64::new(1),
            session: Mutex::new(SessionRuntime::new()),
            op_lock: tokio::sync::Mutex::new(()),
            tun_install: Arc::new(tokio::sync::Mutex::new(())),
            subscription_refresh_lock: tokio::sync::Mutex::new(()),
            events: options.events,
            logs,
            proxy: options.proxy,
            cores: RwLock::new(cores),
            bundled_cores: options.bundled_cores,
            component_probe: Mutex::new((None, None)),
            warnings: Mutex::new(warnings),
            version: options.version,
            probe_url: options.probe_url,
            core_guardian: options.core_guardian,
        });
        app.repair_renamed_fingerprints();
        app.recover_takeover();
        if app.migrate_bypass(&legacy_bypass)? && migrated {
            // Rewrite in the current schema so retired keys do not linger.
            if let Err(error) = app.settings().save(&paths.settings()) {
                app.warn(format!("迁移后的设置未能写回，下次启动将重试：{error}"));
            }
        }
        app.restore_selection();
        Ok(app)
    }

    /// Nodes imported while 0.2.0 briefly used the renamed default salt carry
    /// the wrong fingerprint. Put them back on the canonical one so dedupe
    /// recognises them again.
    fn repair_renamed_fingerprints(&self) {
        const TRANSIENT_SALT: &[u8] = b"singport-default-salt";
        let db = self.db.lock().expect("db");
        let Ok(profiles) = db.list_profiles(self.sealer.as_ref(), None) else {
            return;
        };
        for stored in profiles {
            let canonical = singport_domain::fingerprint::fingerprint(
                &stored.profile,
                singport_domain::fingerprint::DEFAULT_SALT,
            );
            if stored.fingerprint != canonical
                && stored.fingerprint
                    == singport_domain::fingerprint::fingerprint(&stored.profile, TRANSIENT_SALT)
            {
                let _ = db.set_fingerprint(stored.id, &canonical);
            }
        }
    }

    /// Re-assert the login-start registration for the executable that is
    /// running now. The desktop shell calls this at startup: a portable build
    /// or a moved folder repairs its own entry instead of leaving a stale path
    /// (or no entry at all) behind the remembered preference.
    pub fn sync_autostart(&self) -> Result<(), Problem> {
        apply_autostart(&self.settings())
    }

    pub fn paths(&self) -> &AppPaths {
        &self.paths
    }

    pub fn logs(&self) -> Arc<LogBus> {
        Arc::clone(&self.logs)
    }

    pub fn version(&self) -> &str {
        &self.version
    }

    pub fn settings(&self) -> Settings {
        self.settings.read().expect("settings").clone()
    }

    pub fn settings_view(&self) -> SettingsView {
        self.settings()
            .view(self.settings_revision.load(Ordering::Relaxed))
    }

    pub fn settings_patch(&self, patch: &SettingsPatch) -> Result<AppSnapshot, Problem> {
        let mut next = self.settings();
        next.apply(patch)?;
        if patch.group == singport_ipc::SettingsGroupId::Startup {
            apply_autostart(&next)?;
        }
        next.save(&self.paths.settings())
            .map_err(|error| error::internal(format!("无法保存设置: {error}")))?;
        *self.settings.write().expect("settings") = next;
        self.settings_revision.fetch_add(1, Ordering::Relaxed);
        self.set_idle_policy(self.settings().policy());
        self.logs.info("settings", "设置已保存");
        self.emit_session();
        self.snapshot()
    }

    /// Save patches and, if a session is running, reconnect so the change is real
    /// instead of "saved but not applied".
    pub async fn save_settings_and_apply(
        &self,
        patches: &[SettingsPatch],
    ) -> Result<AppSnapshot, Problem> {
        let _guard = self.op_lock.lock().await;
        let previous = self.settings();
        let mut next = previous.clone();
        next.apply_all(patches)?;
        self.apply_settings_locked(previous, next).await
    }

    async fn apply_settings_locked(
        &self,
        previous: Settings,
        next: Settings,
    ) -> Result<AppSnapshot, Problem> {
        if next == previous {
            return self.snapshot();
        }
        let previous_request = self.active_request().filter(|_| {
            next.inbound != previous.inbound
                || next.routing != previous.routing
                || next.advanced
                    != singport_ipc::AdvancedSettings {
                        continuous_probe: next.advanced.continuous_probe,
                        auto_recover: next.advanced.auto_recover,
                        ..previous.advanced.clone()
                    }
        });
        let policy = next.policy();
        let policy_changed = previous.policy() != policy;
        let replacement = if let Some(previous_request) = previous_request {
            let mut request = previous_request.clone();
            if policy_changed && request.mode != singport_ipc::TakeoverMode::Tun {
                request.policy = policy;
            }
            let prepared = self.prepare_session(&request, &next).await?;
            Some((previous_request, request, prepared))
        } else {
            None
        };
        let autostart_changed = next.startup.launch_at_login != previous.startup.launch_at_login;
        if autostart_changed {
            apply_autostart(&next)?;
        }
        if let Err(problem) = self.commit_settings(next) {
            if autostart_changed {
                let _ = apply_autostart(&previous);
            }
            return Err(problem);
        }
        if let Some((previous_request, request, prepared)) = replacement {
            if let Err(problem) = self.disconnect_locked().await {
                self.restore_settings(previous)?;
                return Err(problem);
            }
            if let Err(problem) = self.connect_prepared(&request, Some(prepared)).await {
                self.restore_settings(previous)?;
                // A failed takeover can leave a recovery journal. Repair it
                // before starting the previous configuration.
                if self.disconnect_locked().await.is_ok() {
                    let _ = self.connect_locked(&previous_request).await;
                }
                self.emit_session();
                return Err(problem);
            }
        }
        self.set_idle_policy(self.settings().policy());
        self.logs.info("settings", "设置已保存");
        self.emit_session();
        self.snapshot()
    }

    fn commit_settings(&self, next: Settings) -> Result<(), Problem> {
        next.save(&self.paths.settings())
            .map_err(|error| Problem::storage(format!("无法保存设置: {error}")))?;
        *self.settings.write().expect("settings") = next;
        self.settings_revision.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn restore_settings(&self, previous: Settings) -> Result<(), Problem> {
        let startup = self.settings().startup.launch_at_login != previous.startup.launch_at_login;
        self.commit_settings(previous.clone())?;
        if startup {
            apply_autostart(&previous)?;
        }
        Ok(())
    }

    pub async fn settings_reset(&self) -> Result<AppSnapshot, Problem> {
        let _guard = self.op_lock.lock().await;
        self.apply_settings_locked(self.settings(), Settings::default())
            .await
    }

    /// Kernel status for the settings page. Versions are probed lazily by
    /// `refresh_core_versions`; this only reports presence.
    pub fn cores_status(&self) -> Vec<CoreStatus> {
        if let Some(status) = self.component_probe.lock().expect("components").0.clone() {
            return status;
        }
        let cores = self.cores.read().expect("cores").clone();
        [CoreKind::SingBox]
            .into_iter()
            .map(|kind| {
                let path = cores.path(kind).map(|path| path.display().to_string());
                CoreStatus {
                    kind,
                    installed: path.is_some(),
                    version: None,
                    path,
                    protocols: protocol_ids(kind),
                    last_error: None,
                }
            })
            .collect()
    }

    pub async fn refresh_core_versions(&self) -> Vec<CoreStatus> {
        let cores = self.cores.read().expect("cores").clone();
        let mut statuses = Vec::new();
        for kind in [CoreKind::SingBox] {
            let mut status = CoreStatus {
                kind,
                installed: false,
                version: None,
                path: None,
                protocols: protocol_ids(kind),
                last_error: None,
            };
            if let Some(path) = cores.path(kind) {
                status.path = Some(path.display().to_string());
                match singport_engine::cores::probe(kind, path).await {
                    Ok(probe) if probe.version.is_some() => {
                        status.version = probe.version;
                        status.installed = true;
                    }
                    Ok(_) => status.last_error = Some(Problem::config("无法识别 sing-box 版本")),
                    Err(error) => status.last_error = Some(error::from_engine(error)),
                }
            }
            statuses.push(status);
        }
        self.component_probe.lock().expect("components").0 = Some(statuses.clone());
        statuses
    }

    pub fn record_tun_probe(&self, ready: bool) {
        self.component_probe.lock().expect("components").1 = Some(ready);
    }

    /// Serialize component replacement with connection startup and shutdown.
    pub async fn component_guard(
        &self,
        replacing: bool,
    ) -> Result<tokio::sync::MutexGuard<'_, ()>, Problem> {
        let guard = self.op_lock.lock().await;
        if replacing
            && !matches!(
                self.session.lock().expect("session").phase(),
                ConnectionPhase::Disconnected | ConnectionPhase::Failed
            )
        {
            return Err(Problem::config("请先断开连接再安装组件"));
        }
        Ok(guard)
    }

    /// Download and install a kernel, then re-probe it.
    ///
    /// `url` and `sha256` are optional overrides; without them the pinned
    /// release in `singport_engine::default_release` is used. When a digest is
    /// known it is always verified before anything is replaced.
    pub async fn install_core(
        &self,
        kind: CoreKind,
        url: Option<String>,
        sha256: Option<String>,
    ) -> Result<CoreStatus, Problem> {
        let dir = self.paths.core_bin_dir();
        let path = singport_engine::download_core(kind, &dir, url.as_deref(), sha256.as_deref())
            .await
            .map_err(error::from_engine)?;
        self.logs.info(
            "cores",
            format!("{} 已安装到 {}", kind.as_str(), path.display()),
        );
        self.rescan_cores();
        // Probe the fresh binary so the caller gets a version instead of `None`;
        // otherwise the UI shows a blank version until the next rescan.
        self.refresh_core_versions()
            .await
            .into_iter()
            .find(|status| status.kind == kind)
            .ok_or_else(|| {
                Problem::new(singport_domain::ErrorCode::CoreMissing.as_str(), false)
                    .with_detail(format!("{} 安装后仍不可用", kind.as_str()))
            })
    }

    /// Point the app at a user-chosen kernel binary.
    pub fn set_core_path(&self, kind: CoreKind, path: Option<std::path::PathBuf>) {
        let mut cores = self.cores.write().expect("cores");
        let _ = kind; // sing-box is the only kernel; the id keeps the API stable.
        *cores = cores.clone().with_overrides(path);
        self.component_probe.lock().expect("components").0 = None;
    }

    pub fn rescan_cores(&self) {
        let discovered = singport_engine::CoreBinaries::discover_with_bundle(
            &self.paths,
            self.bundled_cores.as_deref(),
        );
        *self.cores.write().expect("cores") = discovered;
        self.component_probe.lock().expect("components").0 = None;
    }

    pub fn version_info(&self) -> VersionInfo {
        let db_schema = self
            .db
            .lock()
            .expect("db")
            .schema_version()
            .unwrap_or_default();
        VersionInfo {
            app_version: self.version.clone(),
            api_version: API_VERSION,
            settings_schema: CURRENT_SCHEMA,
            db_schema,
            commit: option_env!("SINGPORT_COMMIT").map(str::to_owned),
        }
    }

    pub fn nodes(&self) -> Vec<NodeView> {
        let db = self.db.lock().expect("db");
        let profiles = match db.list_profiles(self.sealer.as_ref(), None) {
            Ok(profiles) => profiles,
            Err(error) => {
                tracing::warn!(?error, "stored nodes could not be read");
                Vec::new()
            }
        };
        let names = self.subscription_names(&db);
        profiles
            .into_iter()
            .map(|stored| self.node_view(stored, &names))
            .collect()
    }

    pub fn node(&self, id: Uuid) -> Option<StoredProfile> {
        let db = self.db.lock().expect("db");
        db.profile(id, self.sealer.as_ref()).ok().flatten()
    }

    pub fn remove_node(&self, id: Uuid) -> Result<(), Problem> {
        let removed = self.db().delete_profile(id).map_err(error::from_store)?;
        if !removed {
            return Err(
                Problem::new(singport_domain::ErrorCode::NotFound.as_str(), false)
                    .with_detail("节点不存在".to_owned()),
            );
        }
        self.logs.info("nodes", "已删除节点");
        self.emit_session();
        Ok(())
    }

    pub fn set_favorite(&self, id: Uuid, favorite: bool) -> Result<(), Problem> {
        self.db()
            .set_favorite(id, favorite)
            .map_err(error::from_store)?;
        self.emit_session();
        Ok(())
    }

    pub fn set_tags(&self, id: Uuid, tags: &[String]) -> Result<(), Problem> {
        self.db().set_tags(id, tags).map_err(error::from_store)?;
        self.emit_session();
        Ok(())
    }

    /// Share link for a stored node, for the "copy link" action. Some protocols
    /// (chains, raw custom JSON) have no stable URI form and are refused.
    pub fn share_link(&self, id: Uuid) -> Result<String, Problem> {
        let stored = self.node(id).ok_or_else(|| {
            Problem::new(singport_domain::ErrorCode::NotFound.as_str(), false)
                .with_detail("节点不存在".to_owned())
        })?;
        singport_domain::export_share_link(&stored.profile).ok_or_else(|| {
            Problem::new(
                singport_domain::ErrorCode::UnsupportedProtocol.as_str(),
                false,
            )
            .with_detail("该节点没有可分享的链接形式".to_owned())
        })
    }

    pub fn subscriptions(&self) -> Vec<SubscriptionView> {
        let db = self.db.lock().expect("db");
        let stored = db.list_subscriptions().unwrap_or_default();
        stored
            .into_iter()
            .map(|subscription| self.subscription_view(&db, subscription))
            .collect()
    }

    pub fn snapshot(&self) -> Result<AppSnapshot, Problem> {
        let settings = self.settings();
        let (connection, traffic) = {
            let session = self.session.lock().expect("session");
            (session.connection_state(), session.traffic_view())
        };
        let active_node = connection
            .profile_id
            .and_then(|id| self.node(id))
            .map(|stored| self.node_view_with(&self.nodes(), stored));
        let nodes = self.nodes();
        let subscriptions = self.subscriptions();
        let mut warnings: Vec<Problem> = self
            .warnings
            .lock()
            .expect("warnings")
            .iter()
            .map(|warning| Problem::internal(warning.clone()))
            .collect();
        if self.cores.read().expect("cores").installed().is_empty() {
            warnings.push(
                Problem::new(singport_domain::ErrorCode::CoreMissing.as_str(), false)
                    .with_detail("未找到 sing-box 内核".to_owned()),
            );
        }
        let tun_available = self
            .component_probe
            .lock()
            .expect("components")
            .1
            .unwrap_or(true)
            && singport_platform::tun::provisioned();
        Ok(AppSnapshot {
            version: self.version_info(),
            connection,
            tun_available,
            tun_supported: singport_platform::tun::supported(),
            tun_deployable: self.bundled_cores.is_some() && singport_platform::tun::supported(),
            tun_rule_routing: tun_available && singport_platform::tun::rule_routing_ready(),
            system_proxy_available: singport_platform::proxy::system_proxy_supported(),
            settings: settings.view(self.settings_revision.load(Ordering::Relaxed)),
            active_node,
            nodes,
            subscriptions,
            traffic,
            cores: self.cores_status(),
            warnings,
        })
    }

    /// One traffic tick: read the control API, persist totals, emit. The
    /// first tick after a Rule or Direct connection also runs the node probe.
    pub async fn poll_traffic(&self) -> Option<TrafficView> {
        let value = self.poll_counters().await;
        let key = {
            let s = self.session.lock().expect("session");
            s.api_port().map(|p| (p, s.api_secret().to_owned()))
        };
        if let Some((port, secret)) = key {
            self.probe_node(port, &secret).await;
        }
        value
    }

    /// Desktop pump; the independent monitor owns all of its network probes.
    pub async fn poll_counters(&self) -> Option<TrafficView> {
        if self.check_kernel_exit().await {
            return None;
        }
        let (port, secret, probe) = {
            let mut session = self.session.lock().expect("session");
            if session.phase() != singport_ipc::ConnectionPhase::Connected {
                return None;
            }
            (
                session.api_port()?,
                session.api_secret().to_owned(),
                session.traffic_probe.take()?,
            )
        };
        let counters = probe.totals().await;
        let at = std::time::Instant::now();
        let now = Utc::now();
        let recorded = {
            let guard = self.op_lock.try_lock();
            let mut session = self.session.lock().expect("session");
            let current = session.phase() == singport_ipc::ConnectionPhase::Connected
                && session.api_port() == Some(port)
                && session.api_secret() == secret;
            if current {
                session.traffic_probe = Some(probe);
            }
            if guard.is_err() || !current {
                None
            } else {
                match counters {
                    Ok(counters) => session
                        .record_counters(at, now.timestamp_millis(), counters)
                        .map(|delta| {
                            let prune = session.traffic_pruned_at.is_none_or(|seen| {
                                seen.elapsed() >= std::time::Duration::from_secs(60)
                            });
                            if prune {
                                session.traffic_pruned_at = Some(at);
                            }
                            (session.traffic_view(), delta, prune)
                        }),
                    Err(error) => {
                        if !session.traffic_warned {
                            session.traffic_warned = true;
                            self.logs.warn("traffic", format!("读取流量失败: {error}"));
                        }
                        None
                    }
                }
            }
        };
        // Emit this tick before waiting on the node probe, so the probe can
        // never hold back the traffic update or the next tick.
        match recorded {
            Some((view, (down, up), prune)) => {
                {
                    let db = self.db.lock().expect("db");
                    let _ = db.record_tick(
                        now,
                        down,
                        up,
                        prune.then_some(now - chrono::Duration::hours(1)),
                    );
                }
                self.events.emit(EventName::TRAFFIC, json!(view));
                Some(view)
            }
            None => None,
        }
    }

    /// The node probe a Rule or Direct connection owes: one request through
    /// the kernel's probe inbound, which is routed to the node by
    /// construction, so the route rules cannot send it direct. The result only
    /// feeds the status badge; the connection phase is never changed by it.
    async fn probe_node(&self, port: u16, secret: &str) {
        let probe_port = {
            let mut session = self.session.lock().expect("session");
            // Only the session that asked for this poll may consume its probe;
            // a late tick from a replaced session must not clear the new one's.
            if session.phase() != ConnectionPhase::Connected
                || session.api_port() != Some(port)
                || session.api_secret() != secret
            {
                None
            } else {
                let probe_port = session
                    .probe_pending
                    .then(|| session.probe.clone())
                    .flatten()
                    .map(|(port, password)| (port, password, session.probe_udp));
                session.probe_pending = false;
                probe_port
            }
        };
        let Some((probe_port, password, udp)) = probe_port else {
            return;
        };
        let at = Utc::now();
        let attempt = tokio::time::timeout(
            NODE_PROBE_TIMEOUT,
            diagnostics::probe(
                &self.paths().core_log("sing-box"),
                probe_port,
                &self.probe_url,
                &password,
                udp,
            ),
        )
        .await;
        let unavailable = |detail: String| NodeProbe {
            status: NodeProbeStatus::Unavailable,
            latency_ms: None,
            detail: Some(detail.chars().take(200).collect()),
            at,
        };
        let probe_result = match attempt {
            Ok(Ok(delay)) => NodeProbe {
                status: NodeProbeStatus::Ok,
                latency_ms: Some(delay),
                detail: None,
                at,
            },
            Ok(Err(error)) => unavailable(error.detail.unwrap_or_else(|| "节点探测失败".into())),
            Err(_) => unavailable("节点探测超时".into()),
        };
        if probe_result.status == NodeProbeStatus::Ok {
            let delay = probe_result.latency_ms.unwrap_or_default();
            self.logs
                .info("session", format!("节点探测：可用，{delay} ms"));
        } else {
            let detail = probe_result.detail.clone().unwrap_or_default();
            self.logs
                .warn("session", format!("节点探测：不可用（{detail}）"));
        }
        {
            let mut session = self.session.lock().expect("session");
            // The session may have been replaced while the probe was in flight.
            if session.phase() != ConnectionPhase::Connected
                || session.api_port() != Some(port)
                || session.api_secret() != secret
            {
                return;
            }
            session.node_probe = Some(probe_result);
        }
        self.emit_session();
    }

    /// Total traffic counters from the store, used to seed a fresh session.
    pub fn traffic_totals(&self) -> (u64, u64) {
        self.db.lock().expect("db").totals()
    }

    pub fn tail_logs(&self, limit: usize) -> Vec<LogEntry> {
        self.logs.tail(limit)
    }

    pub fn emit_session(&self) {
        match self.snapshot() {
            Ok(snapshot) => self.events.emit(EventName::SESSION, json!(snapshot)),
            Err(error) => self
                .logs
                .error("session", format!("构建快照失败: {error:?}")),
        }
    }

    pub fn emit(&self, name: &str, payload: Value) {
        self.events.emit(name, payload);
    }

    pub fn warn(&self, warning: impl Into<String>) {
        let warning = warning.into();
        self.logs.warn("app", warning.clone());
        self.warnings.lock().expect("warnings").push(warning);
    }

    fn subscription_names(&self, db: &Database) -> Vec<(Uuid, String)> {
        db.list_subscriptions()
            .unwrap_or_default()
            .into_iter()
            .map(|subscription| (subscription.id, subscription.name))
            .collect()
    }

    fn node_view(&self, stored: StoredProfile, names: &[(Uuid, String)]) -> NodeView {
        let core = capability_core(&stored.profile);
        node_view_of(stored, names, core)
    }

    fn node_view_with(&self, _nodes: &[NodeView], stored: StoredProfile) -> NodeView {
        let db = self.db.lock().expect("db");
        let names = self.subscription_names(&db);
        let core = capability_core(&stored.profile);
        node_view_of(stored, &names, core)
    }

    fn subscription_view(
        &self,
        db: &Database,
        subscription: StoredSubscription,
    ) -> SubscriptionView {
        let node_count = db
            .subscription_profile_count(subscription.id)
            .unwrap_or_default();
        let quota = subscription
            .quota
            .as_deref()
            .and_then(|quota| serde_json::from_str::<SubscriptionQuota>(quota).ok())
            .map(|quota| QuotaView {
                upload_bytes: quota.upload,
                download_bytes: quota.download,
                total_bytes: quota.total,
                expire_at: quota
                    .expire
                    .and_then(|stamp| DateTime::<Utc>::from_timestamp(stamp, 0)),
            });
        let last_error = subscription.last_error.as_deref().and_then(|raw| {
            serde_json::from_str::<Problem>(raw)
                .ok()
                .or_else(|| Some(Problem::internal(raw.to_owned())))
        });
        SubscriptionView {
            id: subscription.id,
            name: subscription.name,
            url: subscription.url.clone(),
            url_host: url_host(&subscription.url),
            enabled: subscription.enabled,
            auto_update: subscription.auto_update,
            interval_hours: subscription.interval_hours,
            node_count,
            last_updated_at: subscription.last_updated_at,
            next_update_at: subscription.next_update_at,
            last_error,
            quota,
            format: subscription.format,
        }
    }

    fn recover_takeover(&self) {
        let path = self.paths.takeover_snapshot();
        let Ok(raw) = std::fs::read_to_string(&path) else {
            return;
        };
        match serde_json::from_str::<singport_platform::TakeoverSnapshot>(&raw) {
            Ok(snapshot) => {
                let result = if snapshot.target.is_some() {
                    self.proxy.restore(&snapshot)
                } else {
                    self.proxy.capture().and_then(|current| {
                        if snapshot.still_applied(&current.services) {
                            self.proxy.restore(&snapshot)
                        } else {
                            Ok(())
                        }
                    })
                };
                match result {
                    Ok(()) => {
                        self.clear_takeover_journal();
                        self.logs
                            .info("takeover", "已检查并恢复上次会话持有的系统代理");
                    }
                    Err(error) => {
                        self.logs
                            .warn("takeover", format!("上次会话的系统代理未能恢复: {error}"));
                        self.keep_recovery(snapshot, session::recovery_problem(error));
                    }
                }
            }
            Err(error) => {
                self.logs
                    .warn("takeover", format!("接管快照损坏，已忽略: {error}"));
                let _ = std::fs::remove_file(&path);
            }
        }
    }

    pub(crate) fn write_takeover_journal(
        &self,
        snapshot: &singport_platform::TakeoverSnapshot,
    ) -> Result<(), singport_platform::PlatformError> {
        let body = serde_json::to_vec_pretty(snapshot)
            .map_err(|error| singport_platform::PlatformError::InvalidState(error.to_string()))?;
        write_atomic(&self.paths.takeover_snapshot(), &body)?;
        Ok(())
    }

    pub(crate) fn clear_takeover_journal(&self) {
        let _ = std::fs::remove_file(self.paths.takeover_snapshot());
    }

    /// The profile the last session used, for "connect on launch".
    pub fn remembered_profile(&self) -> Option<Uuid> {
        self.db.lock().ok().and_then(|db| db.active_profile())
    }

    /// The takeover mode the last session used, as its stored string.
    pub fn remembered_mode(&self) -> Option<String> {
        self.db.lock().ok().and_then(|db| db.last_mode())
    }

    pub(crate) fn db(&self) -> std::sync::MutexGuard<'_, Database> {
        self.db.lock().expect("db")
    }

    pub(crate) fn sealer(&self) -> &dyn Sealer {
        self.sealer.as_ref()
    }
}

/// Which kernel a node will run on. sing-box is the only kernel; nodes it
/// cannot serve still list it so the UI can explain why they fail to connect.
pub fn capability_core(profile: &Profile) -> CoreKind {
    choose_core(profile).unwrap_or(CoreKind::SingBox)
}

pub fn node_view_of(stored: StoredProfile, names: &[(Uuid, String)], core: CoreKind) -> NodeView {
    let profile = &stored.profile;
    NodeView {
        id: stored.id,
        remark: profile.remark.clone(),
        protocol: profile.protocol_kind().to_owned(),
        transport: profile.transport_kind().to_owned(),
        address: profile.address.clone(),
        port: profile.port,
        tls: profile.tls.is_some(),
        subscription_id: stored.sub_id,
        subscription_name: stored.sub_id.and_then(|id| {
            names
                .iter()
                .find(|(key, _)| *key == id)
                .map(|(_, name)| name.clone())
        }),
        tags: stored.tags.clone(),
        favorite: stored.favorite,
        core,
        latency: stored.latency.as_ref().map(latency_view),
        last_used_at: stored.last_used_at,
    }
}

pub fn latency_view(sample: &LatencySample) -> singport_ipc::LatencyView {
    singport_ipc::LatencyView {
        ms: sample.ms,
        method: match sample.method.as_str() {
            "http" => singport_ipc::LatencyMethod::Http,
            "through-kernel" => singport_ipc::LatencyMethod::ThroughKernel,
            _ => singport_ipc::LatencyMethod::Tcp,
        },
        tested_at: sample.tested_at,
    }
}

pub fn url_host(url: &str) -> String {
    url.split("://")
        .nth(1)
        .and_then(|rest| rest.split('/').next())
        .unwrap_or(url)
        .to_owned()
}

fn protocol_ids(kind: CoreKind) -> Vec<String> {
    match kind {
        CoreKind::SingBox => [
            "vless",
            "vmess",
            "trojan",
            "shadowsocks",
            "socks",
            "http",
            "hysteria2",
            "tuic",
            "anytls",
            "naive",
            "wireguard",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect(),
    }
}

/// Translate a user rule row into the emitter's rule kind.
pub fn config_rule_kind(kind: singport_store::RuleKind) -> ConfigRuleKind {
    match kind {
        singport_store::RuleKind::Domain => ConfigRuleKind::Domain,
        singport_store::RuleKind::DomainSuffix => ConfigRuleKind::DomainSuffix,
        singport_store::RuleKind::IpCidr => ConfigRuleKind::IpCidr,
        singport_store::RuleKind::Process => ConfigRuleKind::Process,
        singport_store::RuleKind::GeoIp => ConfigRuleKind::GeoIp,
        singport_store::RuleKind::GeoSite => ConfigRuleKind::GeoSite,
    }
}

/// Apply the launch-at-login preference through the platform layer.
///
/// Failures are reported instead of silently flipping the switch back: the user
/// asked for a system change, and "saved but not applied" is a lie.
#[cfg_attr(test, allow(unused_variables))]
fn apply_autostart(settings: &Settings) -> Result<(), Problem> {
    #[cfg(not(test))]
    {
        let program = std::env::current_exe()
            .map_err(|error| error::internal(format!("无法定位可执行文件: {error}")))?;
        singport_platform::autostart::set_login_start(settings.startup.launch_at_login, &program)
            .map_err(error::from_platform)?;
    }
    Ok(())
}

pub use importer::{ImportRequest, ImportSummary};
pub use session::ConnectionRequest;
pub use settings::Settings;
pub use subscriptions::RefreshReport;

pub(crate) fn fingerprint_for(profile: &Profile) -> String {
    singport_domain::fingerprint::fingerprint(profile, singport_domain::fingerprint::DEFAULT_SALT)
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    /// A proxy implementation that records nothing and changes nothing — headless
    /// tests must never touch the developer's real network settings.
    pub struct NoopProxy;

    impl SystemProxy for NoopProxy {
        fn capture(
            &self,
        ) -> Result<singport_platform::SystemProxyState, singport_platform::PlatformError> {
            Ok(singport_platform::SystemProxyState::default())
        }

        fn apply(
            &self,
            target: &singport_platform::proxy::ProxyTarget,
        ) -> Result<singport_platform::TakeoverSnapshot, singport_platform::PlatformError> {
            Ok(singport_platform::TakeoverSnapshot {
                services: Vec::new(),
                applied_endpoint: target.http.clone(),
                applied_pac: target.pac.clone(),
                applied_at_ms: 0,
                target: None,
                native: None,
            })
        }

        fn restore(
            &self,
            _snapshot: &singport_platform::TakeoverSnapshot,
        ) -> Result<(), singport_platform::PlatformError> {
            Ok(())
        }

        fn clear(
            &self,
            _endpoint: &singport_platform::ProxyEndpoint,
        ) -> Result<(), singport_platform::PlatformError> {
            Ok(())
        }
    }

    pub fn temp_app() -> Arc<App> {
        let root = std::env::temp_dir().join(format!(
            "singport-test-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let paths = AppPaths::new(root);
        let options = AppOptions::new("0.0.0-test").with_proxy(Arc::new(NoopProxy));
        App::open(paths, options).expect("open test app")
    }
}
