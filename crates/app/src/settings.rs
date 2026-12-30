//! `settings.json`: schema, migration, atomic writes, validation.
//!
//! Invariants from the design document:
//! * the file is written atomically (temp + fsync + rename), so a crash never
//!   leaves a half-written config;
//! * a file from a *newer* app is never overwritten silently — it is copied
//!   aside and defaults are used, because guessing at unknown fields is how
//!   settings get destroyed;
//! * a corrupt file is preserved next to the original before defaults replace it;
//! * every group is `deny_unknown_fields`, so a typo in a patch is an error the
//!   UI can show instead of a silent no-op.

use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use singport_ipc::{
    AdvancedSettings, AppearanceSettings, InboundSettings, LogLevel, Problem, RoutingPolicy,
    RoutingSettings, SettingsGroupId, SettingsPatch, SettingsView, StartupSettings,
    SubscriptionSettings,
};

pub const CURRENT_SCHEMA: u32 = 5;

pub(crate) fn pac_source(value: &str) -> Result<reqwest::Url, Problem> {
    let error = || {
        Problem::config("PAC 规则订阅地址必须是有效的 HTTP 或 HTTPS 地址，不能包含账号、密码或片段")
    };
    let (scheme, rest) = value.split_once("://").ok_or_else(error)?;
    if !matches!(scheme.to_ascii_lowercase().as_str(), "http" | "https")
        || rest.starts_with(['/', '?', '#'])
        || value
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
    {
        return Err(error());
    }
    let url = reqwest::Url::parse(value).map_err(|_| error())?;
    if !url.has_host()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(error());
    }
    Ok(url)
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Settings {
    pub schema: u32,
    #[serde(default)]
    pub startup: StartupSettings,
    #[serde(default)]
    pub inbound: InboundSettings,
    #[serde(default)]
    pub routing: RoutingSettings,
    #[serde(default)]
    pub subscription: SubscriptionSettings,
    #[serde(default)]
    pub appearance: AppearanceSettings,
    #[serde(default)]
    pub advanced: AdvancedSettings,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            schema: CURRENT_SCHEMA,
            startup: StartupSettings::default(),
            inbound: InboundSettings::default(),
            routing: RoutingSettings::default(),
            subscription: SubscriptionSettings::default(),
            appearance: AppearanceSettings::default(),
            advanced: AdvancedSettings::default(),
        }
    }
}

/// Outcome of loading: warnings are surfaced in `AppSnapshot.warnings` so the UI
/// can say "your settings file was corrupt, defaults were used".
#[derive(Debug, Clone, PartialEq)]
pub struct LoadedSettings {
    pub settings: Settings,
    pub warnings: Vec<String>,
    /// The file was written by an older schema. The application rewrites it
    /// once the entries below have been dealt with.
    pub migrated: bool,
    /// Entries of the retired `inbound.bypassExtra` list, read from a file
    /// older than schema 3 so they can become direct rules exactly once.
    pub legacy_bypass: Vec<String>,
}

/// Entries of the retired `inbound.bypassExtra` list.
fn legacy_bypass(value: &Value) -> Vec<String> {
    value["inbound"]["bypassExtra"]
        .as_str()
        .map(split_lines)
        .unwrap_or_default()
}

impl Settings {
    pub fn load(path: &Path) -> LoadedSettings {
        let mut warnings = Vec::new();
        let raw = match std::fs::read_to_string(path) {
            Ok(raw) => raw,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let settings = Settings::default();
                if let Err(error) = settings.save(path) {
                    warnings.push(format!("无法写入默认设置: {error}"));
                }
                return LoadedSettings {
                    settings,
                    warnings,
                    migrated: false,
                    legacy_bypass: Vec::new(),
                };
            }
            Err(error) => {
                warnings.push(format!("无法读取设置文件，已使用默认值: {error}"));
                return LoadedSettings {
                    settings: Settings::default(),
                    warnings,
                    migrated: false,
                    legacy_bypass: Vec::new(),
                };
            }
        };

        let value: Value = match serde_json::from_str(&raw) {
            Ok(value) => value,
            Err(error) => {
                let backup = backup_path(path);
                if std::fs::copy(path, &backup).is_ok() {
                    warnings.push(format!(
                        "设置文件损坏（{error}），已备份到 {} 并使用默认值",
                        backup.display()
                    ));
                } else {
                    warnings.push(format!("设置文件损坏（{error}），已使用默认值"));
                }
                return LoadedSettings {
                    settings: Settings::default(),
                    warnings,
                    migrated: false,
                    legacy_bypass: Vec::new(),
                };
            }
        };

        // A newer app wrote this file: keep it and its meaning, do not downgrade.
        let schema = value.get("schema").and_then(Value::as_u64).unwrap_or(0) as u32;
        if schema > CURRENT_SCHEMA {
            let backup = backup_path(path);
            let _ = std::fs::copy(path, &backup);
            warnings.push(format!(
                "设置来自更新版本的 Singport（schema {schema}），已备份到 {}",
                backup.display()
            ));
            return LoadedSettings {
                settings: Settings::default(),
                warnings,
                migrated: false,
                legacy_bypass: Vec::new(),
            };
        }

        // Read retired keys before the migration removes them.
        let legacy_bypass = if schema < 3 {
            legacy_bypass(&value)
        } else {
            Vec::new()
        };
        let migrated = migrate(value, schema).and_then(|value| {
            serde_json::from_value::<Settings>(value).map_err(|error| error.to_string())
        });
        match migrated {
            Ok(settings) => {
                let mut settings = settings;
                settings.schema = CURRENT_SCHEMA;
                if pac_source(&settings.subscription.pac_url).is_err() {
                    warnings.push("PAC 规则订阅地址无效，已恢复默认地址".to_owned());
                    settings.subscription.pac_url = SubscriptionSettings::default().pac_url;
                }
                LoadedSettings {
                    settings,
                    warnings,
                    migrated: schema < CURRENT_SCHEMA,
                    legacy_bypass,
                }
            }
            Err(error) => {
                warnings.push(format!("设置字段无效（{error}），已使用默认值"));
                LoadedSettings {
                    settings: Settings::default(),
                    warnings,
                    migrated: false,
                    legacy_bypass: Vec::new(),
                }
            }
        }
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        let body = serde_json::to_vec_pretty(self)
            .map_err(|error| std::io::Error::other(error.to_string()))?;
        write_atomic(path, &body)
    }

    pub fn view(&self, revision: u64) -> SettingsView {
        SettingsView {
            revision,
            startup: self.startup.clone(),
            inbound: self.inbound.clone(),
            routing: self.routing.clone(),
            subscription: self.subscription.clone(),
            appearance: self.appearance.clone(),
            advanced: self.advanced.clone(),
        }
    }

    /// Apply one group patch, validating before it is accepted. The caller only
    /// persists after this returns `Ok`.
    pub fn apply(&mut self, patch: &SettingsPatch) -> Result<(), Problem> {
        self.apply_all(std::slice::from_ref(patch))
    }

    /// Validate the final combination, e.g. moving a mixed port and a forward
    /// in one save must not reject a temporary collision between groups.
    pub(crate) fn apply_all(&mut self, patches: &[SettingsPatch]) -> Result<(), Problem> {
        let mut next = self.clone();
        for patch in patches {
            next.replace_group(patch)?;
        }
        next.validate()?;
        *self = next;
        Ok(())
    }

    fn replace_group(&mut self, patch: &SettingsPatch) -> Result<(), Problem> {
        let values = patch.values.clone();
        match patch.group {
            SettingsGroupId::Startup => {
                self.startup = serde_json::from_value(values)
                    .map_err(|error| invalid("startup", error.to_string()))?;
            }
            SettingsGroupId::Inbound => {
                self.inbound = serde_json::from_value(values)
                    .map_err(|error| invalid("inbound", error.to_string()))?;
            }
            SettingsGroupId::Routing => {
                self.routing = serde_json::from_value(values)
                    .map_err(|error| invalid("routing", error.to_string()))?;
            }
            SettingsGroupId::Subscription => {
                // Older clients send the entire group without the new field.
                let mut values = values;
                if let Some(fields) = values.as_object_mut() {
                    fields
                        .entry("pacUrl")
                        .or_insert_with(|| json!(self.subscription.pac_url));
                }
                self.subscription = serde_json::from_value(values)
                    .map_err(|error| invalid("subscription", error.to_string()))?;
            }
            SettingsGroupId::Appearance => {
                self.appearance = serde_json::from_value(values)
                    .map_err(|error| invalid("appearance", error.to_string()))?;
            }
            SettingsGroupId::Advanced => {
                self.advanced = serde_json::from_value(values)
                    .map_err(|error| invalid("advanced", error.to_string()))?;
            }
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), Problem> {
        if self.inbound.allow_lan
            && !self
                .inbound
                .lan_bind
                .trim()
                .parse::<std::net::Ipv4Addr>()
                .is_ok_and(|address| address.is_private())
        {
            return Err(invalid(
                "inbound.lanBind",
                "请填写本机可信网络接口的私有 IPv4 地址".into(),
            ));
        }
        let port = self.inbound.mixed_port;
        let forwarding = &self.advanced.port_forwarding;
        if forwarding.enabled && forwarding.rules.is_empty() {
            return Err(invalid(
                "advanced.portForwarding",
                "请至少添加一条转发规则".into(),
            ));
        }
        singport_domain::forwarding::validate_rules(forwarding.active(), [port])
            .map_err(|detail| invalid("advanced.portForwarding", detail))?;
        if port != 0 && port < 1024 {
            return Err(invalid(
                "inbound.mixedPort",
                "端口需为 0（自动）或 1024–65535".to_owned(),
            ));
        }
        pac_source(&self.subscription.pac_url)?;
        if !(1..=168).contains(&self.subscription.interval_hours) {
            return Err(invalid(
                "subscription.intervalHours",
                "PAC 规则自动更新间隔需在 1–168 小时之间".to_owned(),
            ));
        }
        if !(1..=16).contains(&self.subscription.concurrency) {
            return Err(invalid(
                "subscription.concurrency",
                "并发数需在 1–16 之间".to_owned(),
            ));
        }
        if !(1..=120).contains(&self.subscription.timeout_secs) {
            return Err(invalid(
                "subscription.timeoutSecs",
                "超时需在 1–120 秒之间".to_owned(),
            ));
        }
        if !(1280..=9000).contains(&self.advanced.tun_mtu) {
            return Err(invalid(
                "advanced.tunMtu",
                "MTU 需在 1280–9000 之间".to_owned(),
            ));
        }
        if !(1..=256).contains(&self.advanced.mux_concurrency) {
            return Err(invalid(
                "advanced.muxConcurrency",
                "多路复用并发需在 1–256 之间".to_owned(),
            ));
        }
        const DNS_STRATEGIES: [&str; 4] = ["prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only"];
        if !DNS_STRATEGIES.contains(&self.routing.dns_strategy.as_str()) {
            return Err(invalid("routing.dnsStrategy", "未知的 DNS 策略".to_owned()));
        }
        if self.dns_servers().len() > 8 {
            return Err(invalid(
                "routing.dnsServers",
                "最多 8 个 DNS 服务器".to_owned(),
            ));
        }
        Ok(())
    }

    pub fn dns_servers(&self) -> Vec<String> {
        split_lines(&self.routing.dns_servers)
    }

    pub fn subscription_user_agent(&self, version: &str) -> String {
        self.subscription.user_agent.replace("<ver>", version)
    }

    /// The inbound port to aim for: explicit, or the documented 10808 default.
    pub fn desired_inbound_port(&self) -> u16 {
        if self.inbound.mixed_port == 0 {
            10808
        } else {
            self.inbound.mixed_port
        }
    }

    pub fn policy(&self) -> RoutingPolicy {
        self.routing.policy
    }

    pub fn log_level(&self) -> LogLevel {
        self.advanced.log_level
    }

    pub fn default_value() -> Value {
        json!(Settings::default())
    }
}

fn invalid(field: &str, detail: String) -> Problem {
    Problem::new(singport_domain::ErrorCode::InvalidValue.as_str(), false)
        .with_detail(format!("{field}: {detail}"))
}

fn split_lines(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_owned)
        .collect()
}

fn backup_path(path: &Path) -> PathBuf {
    let stamp = chrono::Utc::now().format("%Y%m%dT%H%M%S");
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "settings.json".to_owned());
    path.with_file_name(format!("{name}.{stamp}.bak"))
}

/// Migrations are idempotent: running `migrate` on an already-migrated value must
/// not change it.
pub fn migrate(mut value: Value, from: u32) -> Result<Value, String> {
    if !value.is_object() {
        return Err("settings root is not an object".to_owned());
    }
    // schema 0 -> 1: the pre-release key was `port`, the released one is
    // `mixedPort`, and 0 now means "automatic".
    if from < 1
        && let Some(inbound) = value.get_mut("inbound").and_then(Value::as_object_mut)
    {
        if let Some(port) = inbound.remove("port") {
            inbound.entry("mixedPort").or_insert(port);
            inbound.entry("allowLan").or_insert(Value::Bool(false));
        }
    }
    // schema 1 -> 2: the mihomo kernel was removed; the override falls back to
    // the capability matrix instead of failing `deny_unknown_fields` parsing.
    if from < 2
        && let Some(advanced) = value.get_mut("advanced").and_then(Value::as_object_mut)
        && advanced.get("coreOverride").and_then(Value::as_str) == Some("mihomo")
    {
        advanced.insert("coreOverride".into(), json!("auto"));
    }
    // schema 2 -> 3: the session never read `bypassExtra`; routing now has
    // explicit rules and a "LAN direct" switch instead. The caller has already
    // copied the entries out to turn them into direct rules.
    if from < 3
        && let Some(inbound) = value.get_mut("inbound").and_then(Value::as_object_mut)
    {
        inbound.remove("bypassExtra");
    }
    // schema 3 -> 4: the Xray kernel was removed, so the kernel override has
    // nothing left to select; `AdvancedSettings` no longer knows the field and
    // `deny_unknown_fields` would refuse the whole group.
    if from < 4
        && let Some(advanced) = value.get_mut("advanced").and_then(Value::as_object_mut)
    {
        advanced.remove("coreOverride");
    }
    // Schema 4 stored one listener under inbound. A zero port disabled it,
    // but users could still have entered a destination worth retaining.
    if from < 5
        && let Some(inbound) = value.get_mut("inbound").and_then(Value::as_object_mut)
    {
        let listen = inbound.remove("dokodemoListenPort").unwrap_or(json!(0));
        let address = inbound.remove("dokodemoAddress").unwrap_or(json!(""));
        let target = inbound.remove("dokodemoTargetPort").unwrap_or(json!(0));
        if listen != json!(0) || address != json!("") || target != json!(0) {
            let advanced = value
                .as_object_mut()
                .unwrap()
                .entry("advanced")
                .or_insert_with(|| json!(AdvancedSettings::default()));
            advanced.as_object_mut().ok_or("advanced is not an object")?
                .entry("portForwarding").or_insert_with(|| json!({
                    "enabled": listen != json!(0),
                    "rules": [{"listenPort":listen, "address":address, "targetPort":target, "policy":"follow"}]
                }));
        }
    }
    value["schema"] = json!(CURRENT_SCHEMA);
    Ok(value)
}

pub fn write_atomic(path: &Path, body: &[u8]) -> std::io::Result<()> {
    let parent = path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    // NamedTempFile creates an exclusive private file instead of truncating a
    // predictable path. Kernel configs can contain passwords and private keys.
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    temp.write_all(body)?;
    temp.as_file().sync_all()?;
    temp.persist(path).map_err(|failure| failure.error)?;
    if let Ok(dir) = std::fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(dir: &tempfile::TempDir) -> PathBuf {
        dir.path().join("settings.json")
    }

    #[test]
    fn all_preferences_survive_a_grouped_desktop_save_and_reload() {
        // Exercise the wire keys and disk format without modifying OS login settings.
        let mut settings = Settings::default();
        let mut view = json!(settings.view(0));
        let changes = json!({
            "startup": {"launchAtLogin":true,"connectOnLaunch":true,"closeToTray":false,"startMinimized":true},
            "appearance": {"theme":"dark","language":"zh-cn","compact":true,"reduceMotion":true},
            "inbound": {"mixedPort":11081,"allowLan":true,"lanBind":"192.168.1.20","bypassLocal":false},
            "routing": {"dnsStrategy":"prefer_ipv6","dnsServers":"1.1.1.1\n8.8.8.8"},
            "subscription": {"pacUrl":"https://pac.example/rules","intervalHours":36,"updateOnStart":true,
                "concurrency":6,"timeoutSecs":18,"keepRemovedNodes":true,"userAgent":"Demo/<ver>"},
            "advanced": {"logLevel":"debug","sniffing":false,"tcpFastOpen":false,"muxEnabled":true,
                "muxConcurrency":12,"portForwarding":{"enabled":true,"rules":[
                    {"listenPort":13306,"address":"db.example","targetPort":3306,"policy":"proxy"},
                    {"listenPort":18080,"address":"192.168.1.30","targetPort":8080,"policy":"direct"}
                ]}}
        });
        let mut patches = Vec::new();
        for (group, fields) in changes.as_object().unwrap() {
            for (key, value) in fields.as_object().unwrap() {
                assert!(view[group].get(key).is_some(), "{group}.{key}");
                view[group][key] = value.clone();
            }
            patches
                .push(serde_json::from_value(json!({"group":group,"values":view[group]})).unwrap());
        }
        settings.apply_all(&patches).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = temp_path(&dir);
        settings.save(&path).unwrap();
        let loaded = Settings::load(&path);
        assert!(loaded.warnings.is_empty());
        assert_eq!(json!(loaded.settings.view(0)), view);
        assert_eq!(loaded.settings.desired_inbound_port(), 11081);
        assert_eq!(loaded.settings.dns_servers(), ["1.1.1.1", "8.8.8.8"]);
        assert_eq!(loaded.settings.subscription_user_agent("2"), "Demo/2");
        assert_eq!(loaded.settings.log_level(), LogLevel::Debug);
    }

    #[test]
    fn defaults_round_trip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = temp_path(&dir);
        let settings = Settings::default();
        settings.save(&path).expect("save");
        let loaded = Settings::load(&path);
        assert_eq!(loaded.settings, settings);
        assert!(loaded.warnings.is_empty());
        assert_eq!(loaded.settings.desired_inbound_port(), 10808);
        assert!(!loaded.settings.advanced.port_forwarding.enabled);
        assert!(loaded.settings.advanced.port_forwarding.rules.is_empty());
    }

    #[test]
    fn upgrades_single_forward_once_preserving_disabled_targets() {
        let dir = tempfile::tempdir().unwrap();
        let path = temp_path(&dir);
        for port in [0, 15432] {
            let mut old = json!(Settings::default());
            old["schema"] = json!(4);
            old["advanced"]
                .as_object_mut()
                .unwrap()
                .remove("portForwarding");
            old["advanced"]["tunMtu"] = json!(1420);
            old["inbound"]["dokodemoListenPort"] = json!(port);
            old["inbound"]["dokodemoAddress"] = json!("db.test");
            old["inbound"]["dokodemoTargetPort"] = json!(5432);
            std::fs::write(&path, old.to_string()).unwrap();
            let loaded = Settings::load(&path);
            assert!(loaded.migrated && loaded.warnings.is_empty());
            assert_eq!(loaded.settings.advanced.tun_mtu, 1420);
            let config = &loaded.settings.advanced.port_forwarding;
            assert_eq!(config.enabled, port != 0);
            assert_eq!(
                json!(config.rules),
                json!([{"listenPort":port,"address":"db.test","targetPort":5432,"policy":"follow"}])
            );
            loaded.settings.save(&path).unwrap();
            let again = Settings::load(&path);
            assert!(!again.migrated);
            assert_eq!(again.settings, loaded.settings);
            assert!(!std::fs::read_to_string(&path).unwrap().contains("dokodemo"));
        }
    }

    #[test]
    fn saving_both_categories_checks_final_ports_and_is_atomic() {
        let mut settings = Settings::default();
        settings.inbound.mixed_port = 1080;
        let mut advanced = json!(settings.advanced);
        advanced["portForwarding"] = json!({"enabled":true,"rules":[
            {"listenPort":1080, "address":"example.org", "targetPort":443}
        ]});
        let forward = SettingsPatch {
            group: SettingsGroupId::Advanced,
            values: advanced,
        };
        let mut inbound = json!(settings.inbound);
        inbound["mixedPort"] = json!(1081);
        let moved = SettingsPatch {
            group: SettingsGroupId::Inbound,
            values: inbound,
        };
        assert!(settings.apply(&forward).is_err());
        settings
            .apply_all(&[forward.clone(), moved.clone()])
            .unwrap();
        assert_eq!(settings.inbound.mixed_port, 1081);
        assert_eq!(
            settings.advanced.port_forwarding.active()[0].listen_port,
            1080
        );
        let saved = settings.clone();
        let mut invalid = moved;
        invalid.values["mixedPort"] = json!(1080);
        let mut changed = forward;
        changed.values["portForwarding"]["rules"][0]["targetPort"] = json!(8443);
        assert!(settings.apply_all(&[changed, invalid]).is_err());
        assert_eq!(settings, saved);
    }

    #[test]
    fn active_forwarding_rejects_conflicts_and_cycles_only_when_enabled() {
        let mut settings = Settings::default();
        settings.inbound.mixed_port = 12000;
        let mut values = json!(settings.advanced);
        values["portForwarding"] = json!({"enabled":true,"rules":[
            {"listenPort":12001,"address":"localhost","targetPort":12002,"policy":"direct"},
            {"listenPort":12002,"address":"127.0.0.1","targetPort":12001,"policy":"follow"}
        ]});
        let mut patch = SettingsPatch {
            group: SettingsGroupId::Advanced,
            values,
        };
        assert!(settings.apply(&patch).is_err());
        patch.values["portForwarding"]["rules"][1]["policy"] = json!("proxy");
        settings.apply(&patch).unwrap();
        let saved = settings.clone();
        for port in [0, 1023, 12000, 12001] {
            patch.values["portForwarding"]["rules"][1]["listenPort"] = json!(port);
            assert!(settings.apply(&patch).is_err());
            assert_eq!(settings, saved);
        }
        patch.values["portForwarding"]["enabled"] = json!(false);
        settings.apply(&patch).unwrap();
        assert!(settings.advanced.port_forwarding.active().is_empty());
        assert_eq!(settings.advanced.port_forwarding.rules.len(), 2);
    }

    #[test]
    fn a_missing_file_is_created_with_defaults() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = temp_path(&dir);
        let loaded = Settings::load(&path);
        assert!(path.is_file());
        assert_eq!(loaded.settings, Settings::default());
    }

    #[test]
    fn a_corrupt_file_is_backed_up_not_lost() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = temp_path(&dir);
        std::fs::write(&path, "{ this is not json").expect("write");
        let loaded = Settings::load(&path);
        assert_eq!(loaded.settings, Settings::default());
        assert!(
            loaded
                .warnings
                .iter()
                .any(|warning| warning.contains("损坏"))
        );
        let backups: Vec<_> = std::fs::read_dir(dir.path())
            .expect("read dir")
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().contains(".bak"))
            .collect();
        assert_eq!(backups.len(), 1);
    }

    #[test]
    fn a_newer_schema_is_not_downgraded_in_place() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = temp_path(&dir);
        std::fs::write(&path, r#"{"schema":99,"inbound":{"mixedPort":1234}}"#).expect("write");
        let loaded = Settings::load(&path);
        assert_eq!(loaded.settings, Settings::default());
        assert!(
            loaded
                .warnings
                .iter()
                .any(|warning| warning.contains("更新版本"))
        );
        assert!(
            dir.path()
                .read_dir()
                .expect("read")
                .filter_map(Result::ok)
                .any(|entry| entry
                    .file_name()
                    .to_string_lossy()
                    .contains("settings.json."))
        );
    }

    #[test]
    fn migration_renames_the_legacy_port_key_and_is_idempotent() {
        let legacy = json!({"inbound": {"port": 10888}});
        let migrated = migrate(legacy, 0).expect("migrate");
        assert_eq!(migrated["inbound"]["mixedPort"], 10888);
        assert_eq!(migrated["schema"], CURRENT_SCHEMA);
        let again = migrate(migrated.clone(), CURRENT_SCHEMA).expect("migrate");
        assert_eq!(again, migrated);
    }

    #[test]
    fn migration_rewrites_the_removed_mihomo_override_then_drops_the_key() {
        // The retired mihomo kernel first normalises to `auto` (1 -> 2); the
        // kernel override as a whole is then removed (3 -> 4) together with
        // Xray.
        let legacy = json!({"advanced": {"coreOverride": "mihomo"}});
        let migrated = migrate(legacy, 1).expect("migrate");
        assert!(migrated["advanced"].get("coreOverride").is_none());
        assert_eq!(migrated["schema"], CURRENT_SCHEMA);
        let again = migrate(migrated.clone(), CURRENT_SCHEMA).expect("migrate");
        assert_eq!(again, migrated);
    }

    #[test]
    fn migration_drops_the_core_override_key_once() {
        let legacy = json!({"schema": 3, "advanced": {"coreOverride": "xray"}});
        let migrated_value = migrate(legacy, 3).expect("migrate");
        assert!(migrated_value["advanced"].get("coreOverride").is_none());
        assert_eq!(migrated_value["schema"], CURRENT_SCHEMA);

        let dir = tempfile::tempdir().expect("tempdir");
        let path = temp_path(&dir);
        let mut old_file = serde_json::to_value(Settings::default()).expect("serialize");
        old_file["schema"] = json!(3);
        old_file["advanced"]["coreOverride"] = json!("xray");
        std::fs::write(&path, old_file.to_string()).expect("write");
        let loaded = Settings::load(&path);
        assert!(loaded.migrated);
        assert_eq!(loaded.settings.schema, CURRENT_SCHEMA);
        // Once rewritten in the current schema the key is gone for good.
        loaded.settings.save(&path).expect("save");
        let again = Settings::load(&path);
        assert!(!again.migrated);
        assert!(
            again.warnings.is_empty(),
            "reloads cleanly: {:?}",
            again.warnings
        );
        let json = serde_json::to_value(&again.settings.advanced).expect("serialize");
        assert!(json.get("coreOverride").is_none());
    }

    #[test]
    fn migration_drops_the_bypass_list_and_hands_it_to_the_caller_once() {
        let legacy =
            json!({"schema": 2, "inbound": {"bypassExtra": "corp.example\n# note\n10.0.0.0/8"}});
        let migrated_value = migrate(legacy, 2).expect("migrate");
        assert!(migrated_value["inbound"].get("bypassExtra").is_none());
        assert_eq!(migrated_value["schema"], CURRENT_SCHEMA);

        let dir = tempfile::tempdir().expect("tempdir");
        let path = temp_path(&dir);
        let mut old_file = serde_json::to_value(Settings::default()).expect("serialize");
        old_file["schema"] = json!(2);
        old_file["inbound"]["bypassExtra"] = json!("corp.example\n10.0.0.0/8");
        std::fs::write(&path, old_file.to_string()).expect("write");
        let loaded = Settings::load(&path);
        assert!(loaded.migrated);
        assert_eq!(loaded.legacy_bypass, ["corp.example", "10.0.0.0/8"]);
        assert_eq!(loaded.settings.schema, CURRENT_SCHEMA);
        // Once rewritten in the current schema the list is gone for good.
        loaded.settings.save(&path).expect("save");
        let again = Settings::load(&path);
        assert!(!again.migrated);
        assert!(again.legacy_bypass.is_empty());
    }

    #[test]
    fn patches_are_type_checked_and_validated() {
        let mut settings = Settings::default();
        settings
            .apply(&SettingsPatch {
                group: SettingsGroupId::Inbound,
                values: json!({"mixedPort": 10888, "allowLan": false, "bypassLocal": true, "tunEnabled": false}),
            })
            .expect("patch");
        assert_eq!(settings.desired_inbound_port(), 10888);

        let error = settings
            .apply(&SettingsPatch {
                group: SettingsGroupId::Inbound,
                values: json!({"mixedPort": 80}),
            })
            .expect_err("privileged port");
        assert_eq!(error.key, "error.invalid_value");

        let error = settings
            .apply(&SettingsPatch {
                group: SettingsGroupId::Inbound,
                values: json!({"mixedPort": 10888, "typo": true}),
            })
            .expect_err("unknown field");
        assert_eq!(error.key, "error.invalid_value");
    }

    #[test]
    fn validation_rejects_out_of_range_values() {
        let mut settings = Settings::default();
        settings.subscription.interval_hours = 0;
        assert!(settings.validate().is_err());
        settings.subscription.interval_hours = 12;
        settings.routing.dns_strategy = "whatever".into();
        assert!(settings.validate().is_err());
        settings.routing.dns_strategy = "prefer_ipv4".into();
        settings.advanced.tun_mtu = 100;
        assert!(settings.validate().is_err());
        settings.advanced.tun_mtu = 1500;
        assert!(settings.validate().is_ok());
    }

    #[test]
    fn multiline_lists_ignore_comments_and_blanks() {
        let mut settings = Settings::default();
        settings.routing.dns_servers = "1.1.1.1\n# comment\n\n8.8.8.8\n".into();
        assert_eq!(settings.dns_servers(), vec!["1.1.1.1", "8.8.8.8"]);
        settings.routing.dns_servers = "# comment\n\n1.1.1.1\n".repeat(8);
        settings.validate().unwrap();
        settings.routing.dns_servers.push_str("8.8.8.8");
        assert!(settings.validate().is_err());
    }

    #[test]
    fn the_user_agent_template_is_substituted() {
        let mut settings = Settings::default();
        settings.subscription.user_agent = "Singport/<ver>".to_owned();
        assert_eq!(settings.subscription_user_agent("1.0.0"), "Singport/1.0.0");
        // A concrete agent is passed through unchanged.
        settings.subscription.user_agent = "Singport/0.9.0".to_owned();
        assert_eq!(settings.subscription_user_agent("1.0.0"), "Singport/0.9.0");
    }
}
