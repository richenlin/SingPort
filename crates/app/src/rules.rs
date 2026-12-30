//! Custom routing rules.
//!
//! Rules are stored in SQLite and read when a session plan is built, so an edit
//! takes effect on the next connect. The UI says so instead of pretending the
//! running session changed.

use singport_domain::{ErrorCode, RuleApplication};
use singport_ipc::Problem;
use singport_ipc::RuleView;

use crate::App;
use crate::error;

// Application conditions are matchers, not identities: a stored entry names an
// executable by full path or by file name. Path matching keeps working when the
// file is updated in place; name matching also survives a move or reinstall.

impl App {
    pub fn rules(&self) -> Result<Vec<RuleView>, Problem> {
        let rows = self.db().list_rules().map_err(error::from_store)?;
        let lan_direct = self.settings().inbound.bypass_local;
        Ok(rows
            .into_iter()
            .map(|row| {
                let reason = rule_inactive_reason(&row, lan_direct);
                rule_view(row, reason)
            })
            .collect())
    }

    pub fn add_rule(
        &self,
        kind: &str,
        value: &str,
        action: &str,
    ) -> Result<Vec<RuleView>, Problem> {
        self.add_rule_for_applications(kind, value, action, &[])
    }

    pub fn add_rule_for_applications(
        &self,
        kind: &str,
        value: &str,
        action: &str,
        applications: &[RuleApplication],
    ) -> Result<Vec<RuleView>, Problem> {
        let (kind, value, action, applications) = rule_fields(kind, value, action, applications)?;
        self.db()
            .add_rule_for_applications(kind, &value, action, &applications)
            .map_err(error::from_store)?;
        self.logs
            .info("rules", format!("新增规则 {} {}", kind.as_str(), value));
        self.rules()
    }

    pub fn save_rule_targets(
        &self,
        id: Option<uuid::Uuid>,
        kind: &str,
        values: &[String],
        action: &str,
        applications: &[RuleApplication],
    ) -> Result<Vec<RuleView>, Problem> {
        let first = values
            .first()
            .ok_or_else(|| Problem::config("规则内容不能为空"))?;
        let (kind, first, action, applications) = rule_fields(kind, first, action, applications)?;
        if values.len() > 1
            && (!matches!(
                kind,
                singport_store::RuleKind::Domain | singport_store::RuleKind::DomainSuffix
            ) || values.iter().any(|v| v.trim() == "*"))
        {
            return Err(Problem::config("仅指定域名支持批量保存"));
        }
        let mut targets = vec![first.clone()];
        let mut seen = std::collections::HashSet::from([first]);
        for value in &values[1..] {
            let normalized = normalize_typed_rule_value(kind, value, !applications.is_empty())?;
            if seen.insert(normalized.clone()) {
                targets.push(normalized);
            }
        }
        if !self
            .db()
            .save_rule_targets(id, kind, &targets, action, &applications)
            .map_err(error::from_store)?
        {
            return Err(Problem::new(ErrorCode::NotFound.as_str(), false).with_detail("规则不存在"));
        }
        self.rules()
    }

    pub fn update_rule(
        &self,
        id: uuid::Uuid,
        kind: &str,
        value: &str,
        action: &str,
        applications: &[RuleApplication],
    ) -> Result<Vec<RuleView>, Problem> {
        let (kind, value, action, applications) = rule_fields(kind, value, action, applications)?;
        if !self
            .db()
            .update_rule(id, kind, &value, action, &applications)
            .map_err(error::from_store)?
        {
            return Err(Problem::new(ErrorCode::NotFound.as_str(), false).with_detail("规则不存在"));
        }
        self.rules()
    }

    pub fn set_rule_enabled(
        &self,
        id: uuid::Uuid,
        enabled: bool,
    ) -> Result<Vec<RuleView>, Problem> {
        if !self
            .db()
            .list_rules()
            .map_err(error::from_store)?
            .iter()
            .any(|rule| rule.id == id)
        {
            return Err(Problem::new(ErrorCode::NotFound.as_str(), false)
                .with_detail("规则不存在".to_owned()));
        }
        self.db()
            .set_rule_enabled(id, enabled)
            .map_err(error::from_store)?;
        self.rules()
    }

    pub fn remove_rule(&self, id: uuid::Uuid) -> Result<Vec<RuleView>, Problem> {
        let removed = self.db().delete_rule(id).map_err(error::from_store)?;
        if !removed {
            return Err(Problem::new(ErrorCode::NotFound.as_str(), false)
                .with_detail("规则不存在".to_owned()));
        }
        self.rules()
    }
}

fn rule_fields(
    kind: &str,
    value: &str,
    action: &str,
    applications: &[RuleApplication],
) -> Result<
    (
        singport_store::RuleKind,
        String,
        singport_store::RuleAction,
        Vec<RuleApplication>,
    ),
    Problem,
> {
    let applications = normalize_applications(applications)?;
    let kind = singport_store::RuleKind::parse(kind).ok_or_else(|| {
        Problem::new(ErrorCode::InvalidValue.as_str(), false)
            .with_detail(format!("未知的规则类型：{kind}"))
    })?;
    let action = singport_store::RuleAction::parse(action).ok_or_else(|| {
        Problem::new(ErrorCode::InvalidValue.as_str(), false)
            .with_detail(format!("未知的规则动作：{action}"))
    })?;
    let value = normalize_typed_rule_value(kind, value, !applications.is_empty())?;
    Ok((kind, value, action, applications))
}

impl App {
    /// A previous attempt may have failed before a later settings save.
    /// Keep that retry list independent of settings.json until SQLite commits.
    pub(crate) fn migrate_bypass(&self, legacy: &[String]) -> Result<bool, Problem> {
        let pending = self.paths().config_dir().join("legacy-bypass-pending.json");
        let mut entries = match read_entries(&pending) {
            Ok(entries) => entries,
            Err(problem) if legacy.is_empty() => {
                // Keep a damaged retry file for inspection. With no new
                // entries to stage it is safe to continue using the app.
                self.warn(
                    problem
                        .detail
                        .unwrap_or_else(|| "无法加载旧绕过地址记录".into()),
                );
                return Ok(false);
            }
            Err(problem) => return Err(problem),
        };
        let retrying = !entries.is_empty();
        entries.extend_from_slice(legacy);
        if entries.is_empty() {
            return Ok(true);
        }
        let mut seen = std::collections::HashSet::new();
        entries.retain(|entry| seen.insert(entry.clone()));
        match self.import_legacy_bypass(&entries) {
            Ok(()) => {
                if retrying && let Err(error) = std::fs::remove_file(&pending) {
                    self.warn(format!("已迁移直连规则，未能清理重试文件：{error}"));
                }
                Ok(true)
            }
            Err(problem) => {
                // If storage cannot even keep the retry list, refuse to
                // overwrite the only copy of the settings.
                if !legacy.is_empty() {
                    save_entries(&pending, &entries)?;
                }
                self.warn(format!(
                    "旧绕过地址迁移失败（{}），已保留原始条目，下次启动重试",
                    problem.code
                ));
                Ok(false)
            }
        }
    }

    fn import_legacy_bypass(&self, entries: &[String]) -> Result<(), Problem> {
        use singport_store::{RuleAction, RuleKind};
        let mut rules = Vec::new();
        let mut rejected = Vec::new();
        for entry in entries {
            let normalized = bypass_entry_rule(entry).and_then(|(kind, value)| {
                let kind = RuleKind::parse(kind)?;
                Some((kind, normalize_typed_rule_value(kind, &value, false).ok()?))
            });
            if let Some(rule) = normalized {
                rules.push(rule);
            } else {
                rejected.push(entry.clone());
            }
        }
        if !rejected.is_empty() {
            let path = self
                .paths()
                .config_dir()
                .join("legacy-bypass-unconverted.json");
            let mut archive = read_entries(&path)?;
            archive.extend(rejected.iter().cloned());
            archive.sort();
            archive.dedup();
            save_entries(&path, &archive)?;
            self.warn(format!(
                "{} 条旧绕过地址无法转换，已保存在 {}",
                rejected.len(),
                path.display()
            ));
        }
        let db = self.db();
        let mut existing: std::collections::HashSet<_> = db
            .list_rules()
            .map_err(error::from_store)?
            .into_iter()
            .filter(|row| row.applications.is_empty())
            .map(|row| (row.kind.as_str(), row.value.to_ascii_lowercase()))
            .collect();
        let batch = rules
            .into_iter()
            .filter(|(kind, value)| existing.insert((kind.as_str(), value.clone())))
            .map(|(kind, value)| (kind, value, RuleAction::Direct, true, Vec::new()))
            .collect::<Vec<_>>();
        let added = db
            .merge_backup_rules(&batch, || Ok(()))
            .map_err(error::from_store)?;
        drop(db);
        self.logs.info(
            "settings",
            format!("旧“额外绕过地址”已迁移为 {added} 条直连规则"),
        );
        Ok(())
    }
}

fn read_entries(path: &std::path::Path) -> Result<Vec<String>, Problem> {
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|_| {
            Problem::storage(format!("旧绕过地址记录损坏，请检查 {}", path.display()))
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(Problem::storage(format!("无法读取旧绕过地址记录：{e}"))),
    }
}

fn save_entries(path: &std::path::Path, entries: &[String]) -> Result<(), Problem> {
    let bytes = serde_json::to_vec_pretty(entries).map_err(error::internal)?;
    crate::settings::write_atomic(path, &bytes)
        .map_err(|e| Problem::storage(format!("无法保存旧绕过地址记录：{e}")))
}

/// The direct rule one `bypassExtra` entry stands for, or `None` when the
/// entry cannot be expressed (and the LAN switch already covers it).
fn bypass_entry_rule(entry: &str) -> Option<(&'static str, String)> {
    use singport_store::RuleKind;
    if entry.split_once('/').is_some() {
        let (ip, bits) = entry.rsplit_once('/')?;
        let valid = match ip.parse::<std::net::IpAddr>() {
            Ok(std::net::IpAddr::V4(_)) => bits.parse::<u8>().is_ok_and(|b| b <= 32),
            Ok(std::net::IpAddr::V6(_)) => bits.parse::<u8>().is_ok_and(|b| b <= 128),
            Err(_) => false,
        };
        return valid.then_some((RuleKind::IpCidr.as_str(), entry.to_owned()));
    }
    if let Ok(ip) = entry.parse::<std::net::IpAddr>() {
        let bits = if ip.is_ipv4() { 32 } else { 128 };
        return Some((RuleKind::IpCidr.as_str(), format!("{ip}/{bits}")));
    }
    let domain = entry.strip_prefix("*.").unwrap_or(entry).trim_matches('.');
    if normalize_typed_rule_value(RuleKind::DomainSuffix, domain, false).is_ok() {
        return Some((RuleKind::DomainSuffix.as_str(), domain.to_owned()));
    }
    None
}

pub(crate) fn tun_rule(
    row: &singport_store::RuleRow,
) -> Result<singport_platform::tun::TunRule, Problem> {
    use singport_platform::tun::{TunRule, TunRuleAction, TunRuleTarget};
    use singport_store::{RuleAction, RuleKind};

    let target = match row.kind {
        RuleKind::Domain if row.value == "*" && !row.applications.is_empty() => TunRuleTarget::Any,
        RuleKind::Domain => {
            TunRuleTarget::Domain(row.value.trim_end_matches('.').to_ascii_lowercase())
        }
        RuleKind::DomainSuffix => {
            TunRuleTarget::DomainSuffix(row.value.trim_matches('.').to_ascii_lowercase())
        }
        RuleKind::IpCidr => TunRuleTarget::IpCidr(row.value.clone()),
        _ => {
            return Err(Problem::config(format!(
                "TUN 规则分流暂不支持 {}，请停用该规则：{}",
                row.kind.as_str(),
                row.value,
            )));
        }
    };
    let applications = row
        .applications
        .iter()
        .filter_map(|application| application.path.as_deref())
        .map(kernel_process_path)
        .collect::<Vec<_>>();
    let process_names = row
        .applications
        .iter()
        .filter_map(|application| application.name.clone())
        .collect::<Vec<_>>();
    let action = match row.action {
        RuleAction::Proxy => TunRuleAction::Proxy,
        RuleAction::Direct => TunRuleAction::Direct,
        RuleAction::Block => TunRuleAction::Block,
    };
    Ok(TunRule {
        applications,
        process_names,
        target,
        action,
    })
}

pub(crate) fn into_config_rule(row: singport_store::RuleRow) -> singport_config::CustomRule {
    use singport_config::{CustomRule, RuleAction};
    let mut applications = Vec::new();
    let mut process_names = Vec::new();
    for application in &row.applications {
        if let Some(path) = &application.path {
            applications.push(kernel_process_path(path));
        }
        if let Some(name) = &application.name {
            process_names.push(name.clone());
        }
    }
    CustomRule {
        applications,
        process_names,
        kind: crate::config_rule_kind(row.kind),
        value: match row.kind {
            singport_store::RuleKind::Domain => {
                row.value.trim_end_matches('.').to_ascii_lowercase()
            }
            singport_store::RuleKind::DomainSuffix => {
                row.value.trim_matches('.').to_ascii_lowercase()
            }
            _ => row.value,
        },
        action: match row.action {
            singport_store::RuleAction::Proxy => RuleAction::Proxy,
            singport_store::RuleAction::Direct => RuleAction::Direct,
            singport_store::RuleAction::Block => RuleAction::Block,
        },
    }
}

pub(crate) fn normalize_typed_rule_value(
    kind: singport_store::RuleKind,
    value: &str,
    scoped: bool,
) -> Result<String, Problem> {
    use singport_store::RuleKind;
    let value = normalize_rule_value(value)?;
    match kind {
        RuleKind::Domain | RuleKind::DomainSuffix => {
            if kind == RuleKind::Domain && value == "*" && scoped {
                return Ok(value);
            }
            let domain = if kind == RuleKind::DomainSuffix {
                value.trim_matches('.')
            } else {
                value.trim_end_matches('.')
            };
            if domain.is_empty()
                || domain.len() > 253
                || !domain.split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                })
            {
                return Err(Problem::config(
                    "域名规则格式无效，请填写域名（国际域名使用 Punycode）",
                ));
            }
            Ok(domain.to_ascii_lowercase())
        }
        RuleKind::IpCidr => {
            let parsed = value.split_once('/').and_then(|(ip, bits)| {
                let bits: u8 = bits.parse().ok()?;
                let ip: std::net::IpAddr = ip.parse().ok()?;
                let limit = if ip.is_ipv4() { 32 } else { 128 };
                (bits <= limit).then_some((ip, bits))
            });
            let Some((ip, bits)) = parsed else {
                return Err(Problem::config("IP 网段规则格式无效"));
            };
            // `2001:0DB8::/32` and `2001:db8::/32` are the same network.
            Ok(format!("{ip}/{bits}"))
        }
        _ => Ok(value),
    }
}

pub(crate) fn normalize_rule_value(value: &str) -> Result<String, Problem> {
    let value = value.trim();
    if value.is_empty() {
        return Err(Problem::new(ErrorCode::InvalidValue.as_str(), false)
            .with_detail("规则内容不能为空".to_owned()));
    }
    if value.len() > 256 || value.contains(',') || value.chars().any(char::is_control) {
        return Err(Problem::new(ErrorCode::InvalidValue.as_str(), false)
            .with_detail("规则内容过长或包含逗号/控制字符".to_owned()));
    }
    Ok(value.to_owned())
}

/// Every entry is either a full path matcher or a file-name matcher; anything
/// else (both fields, neither, malformed names or paths) is rejected.
pub(crate) fn normalize_applications(
    items: &[RuleApplication],
) -> Result<Vec<RuleApplication>, Problem> {
    if items.len() > 32 {
        return Err(Problem::config("规则包含无效的应用条件"));
    }
    let mut normalized = Vec::with_capacity(items.len());
    for item in items {
        if let Some(bundle) = &item.bundle {
            let root = std::path::Path::new(bundle);
            if !bundle.starts_with('/')
                || !bundle.ends_with(".app")
                || bundle.len() > 4096
                || bundle.chars().any(char::is_control)
                || root
                    .components()
                    .any(|c| c == std::path::Component::ParentDir)
                || !item.path.as_ref().is_some_and(|path| {
                    std::path::Path::new(path)
                        .parent()
                        .is_some_and(|parent| parent == root.join("Contents/MacOS"))
                })
            {
                return Err(Problem::config("无效的应用包来源"));
            }
        }
        match (item.path.as_deref(), item.name.as_deref()) {
            (Some(path), None) => {
                let valid_path = (path.starts_with('/')
                    || path.starts_with(r"\\")
                    || path.as_bytes().get(..3).is_some_and(|prefix| {
                        prefix[0].is_ascii_alphabetic()
                            && prefix[1] == b':'
                            && matches!(prefix[2], b'/' | b'\\')
                    }))
                    && path.len() <= 4096
                    && !path.chars().any(char::is_control);
                if !valid_path {
                    return Err(Problem::config("规则包含无效的应用路径"));
                }
                normalized.push(item.clone());
            }
            (None, Some(name)) => {
                let trimmed = name.trim();
                if trimmed.is_empty()
                    || trimmed.len() > 255
                    || trimmed.contains(['/', '\\'])
                    || trimmed == "."
                    || trimmed == ".."
                    || trimmed.chars().any(char::is_control)
                {
                    return Err(Problem::config(
                        "进程名无效，请填写可执行文件名，例如 Cursor.exe",
                    ));
                }
                normalized.push(RuleApplication::from_name(trimmed));
            }
            _ => return Err(Problem::config("规则包含无效的应用条件")),
        }
    }
    normalized.sort_unstable();
    normalized.dedup();
    Ok(normalized)
}

/// The path form the kernel sees for a running process: a plain Win32 path,
/// without the verbatim (`\\?\`) prefix `canonicalize` returns on Windows.
pub(crate) fn kernel_process_path(canonical: &str) -> String {
    #[cfg(windows)]
    {
        const VERBATIM: &str = r"\\?\";
        if let Some(rest) = canonical.strip_prefix(VERBATIM) {
            if let Some(unc) = rest.strip_prefix(r"UNC\") {
                return format!(r"\\{unc}");
            }
            return rest.to_owned();
        }
    }
    #[cfg(not(windows))]
    let _ = canonical;
    canonical.to_owned()
}

/// Re-expand only explicit bundle selectors. Never drop a failed predicate.
pub(crate) fn expand_bundles(rows: &mut [singport_store::RuleRow]) -> Result<(), Problem> {
    for row in rows {
        if !row.applications.iter().any(|a| a.bundle.is_some()) {
            continue;
        }
        let mut expanded = std::collections::BTreeSet::new();
        for item in normalize_applications(&row.applications)? {
            if let Some(source) = &item.bundle {
                let path = std::path::Path::new(source);
                if !cfg!(target_os = "macos")
                    || !path.is_dir()
                    || path.canonicalize().ok().as_deref() != Some(path)
                {
                    return Err(Problem::config(
                        "应用包已移动或不可用，请重新选择应用或停用该规则",
                    ));
                }
                expanded.extend(inspect_rule_applications(path)?);
            } else {
                expanded.insert(item);
            }
            if expanded.len() > 32 {
                return Err(Problem::config(
                    "应用包展开后超过 32 个条件，请改选具体进程",
                ));
            }
        }
        row.applications = expanded.into_iter().collect();
    }
    Ok(())
}

/// Resolve native picker selections into path matchers. A bundle offers its
/// main executable and nested app helpers; the user may add name matchers for
/// the same rule in the editor.
pub fn inspect_rule_applications(path: &std::path::Path) -> Result<Vec<RuleApplication>, Problem> {
    #[cfg(target_os = "macos")]
    if path.is_dir() && path.extension().is_some_and(|ext| ext == "app") {
        let bundle = path.canonicalize().map_err(error::internal)?;
        let contents = bundle.join("Contents");
        if contents.canonicalize().ok().as_ref() != Some(&contents) {
            return Err(Problem::config("应用包目录已移动或包含外部链接"));
        }
        let main = bundle_executable(&bundle)?;
        let mut applications = vec![executable_application(&main)?];
        collect_bundle_helpers(&bundle, &bundle.join("Contents"), 10, &mut applications);
        if applications.len() > 32 {
            return Err(Problem::config(
                "应用包内程序超过 32 个，请选择具体可执行文件",
            ));
        }
        return Ok(applications);
    }

    Ok(vec![executable_application(path)?])
}

/// Canonical full path of an executable the picker accepted, as a path matcher.
fn executable_application(path: &std::path::Path) -> Result<RuleApplication, Problem> {
    let path = path.canonicalize().map_err(error::internal)?;
    let metadata = path.metadata().map_err(error::internal)?;
    if !metadata.is_file() {
        return Err(Problem::config("请选择应用或可执行文件"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o111 == 0 {
            return Err(Problem::config("请选择可执行文件"));
        }
    }
    #[cfg(windows)]
    if !path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
    {
        return Err(Problem::config("请选择 .exe 文件"));
    }
    let path_text = path
        .to_str()
        .ok_or_else(|| Problem::config("应用路径无法读取"))?
        .to_owned();
    let application = RuleApplication::from_path(path_text);
    normalize_applications(std::slice::from_ref(&application))?;
    Ok(application)
}

#[cfg(target_os = "macos")]
fn bundle_executable(bundle: &std::path::Path) -> Result<std::path::PathBuf, Problem> {
    let output = std::process::Command::new("/usr/bin/plutil")
        .args(["-extract", "CFBundleExecutable", "raw", "-o", "-"])
        .arg(bundle.join("Contents/Info.plist"))
        .output()
        .map_err(error::internal)?;
    let name = std::str::from_utf8(&output.stdout)
        .unwrap_or_default()
        .trim_end();
    // Some Electron helpers omit CFBundleExecutable. Only accept a
    // same-stem file in Contents/MacOS, with a valid manifest. Do not pick
    // an arbitrary first executable, and never follow a fallback symlink.
    let executable = if output.status.success() {
        std::path::Path::new(name)
    } else {
        let stem = bundle
            .file_stem()
            .ok_or_else(|| Problem::config("应用包名称无效"))?;
        let file = bundle.join("Contents/MacOS").join(stem);
        if !file.symlink_metadata().is_ok_and(|m| m.is_file())
            || !std::process::Command::new("/usr/bin/plutil")
                .arg("-lint")
                .arg(bundle.join("Contents/Info.plist"))
                .output()
                .is_ok_and(|o| o.status.success())
        {
            return Err(Problem::config("应用包未声明有效的主程序"));
        }
        std::path::Path::new(stem)
    };
    if !matches!(
        executable.components().next(),
        Some(std::path::Component::Normal(_))
    ) || executable.components().count() != 1
    {
        return Err(Problem::config("应用包未声明有效的主程序"));
    }
    let path = bundle
        .join("Contents/MacOS")
        .join(executable)
        .canonicalize()
        .map_err(error::internal)?;
    if !path.starts_with(bundle) {
        return Err(Problem::config("应用包的可执行文件指向包外"));
    }
    Ok(path)
}

#[cfg(target_os = "macos")]
fn collect_bundle_helpers(
    bundle: &std::path::Path,
    directory: &std::path::Path,
    depth: usize,
    applications: &mut Vec<RuleApplication>,
) {
    if depth == 0 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    let mut entries: Vec<_> = entries.flatten().collect();
    entries.sort_unstable_by_key(|entry| entry.file_name());
    for entry in entries {
        if applications.len() > 32 {
            break;
        }
        // Include bundled command-line runtimes but never a system-wide name
        // matcher. Ignore aliases, scripts and links outside this bundle.
        if matches!(
            entry.file_name().to_str(),
            Some("node" | "nodejs" | "codex" | "cursor" | "bun" | "deno")
        ) && entry.file_type().is_ok_and(|kind| kind.is_file())
            && let Ok(app) = executable_application(&entry.path())
            && app
                .path
                .as_ref()
                .is_some_and(|s| std::path::Path::new(s).starts_with(bundle))
            && !applications.contains(&app)
        {
            applications.push(app);
        }
        if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            continue;
        }
        let path = entry.path();
        if path
            .extension()
            .is_some_and(|ext| ext == "app" || ext == "xpc")
            && let Ok(executable) = bundle_executable(&path)
            && executable.starts_with(bundle)
            && let Ok(application) = executable_application(&executable)
            && !applications.contains(&application)
        {
            applications.push(application);
        }
        if !matches!(
            entry.file_name().to_str(),
            Some(".git" | "_CodeSignature" | "locales")
        ) {
            collect_bundle_helpers(bundle, &path, depth - 1, applications);
        }
    }
}

fn rule_view(row: singport_store::RuleRow, inactive_reason: Option<String>) -> RuleView {
    RuleView {
        id: row.id,
        kind: row.kind.as_str().to_owned(),
        value: row.value,
        applications: row.applications,
        action: row.action.as_str().to_owned(),
        enabled: row.enabled,
        position: row.position,
        inactive_reason,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Shadowed {
    Fixed,
    Lan,
}

/// Only a fully contained network is inactive. A broader rule still matches other IPs.
pub(crate) fn shadowed_by_infrastructure(value: &str) -> Option<Shadowed> {
    let network = parse_cidr(value)?;
    let overlaps = |list: &[&str]| {
        list.iter()
            .filter_map(|cidr| parse_cidr(cidr))
            .any(|other| network.2 >= other.2 && cidrs_overlap(network, other))
    };
    if overlaps(singport_domain::FIXED_DIRECT_CIDRS) {
        Some(Shadowed::Fixed)
    } else if overlaps(singport_domain::LAN_DIRECT_CIDRS) {
        Some(Shadowed::Lan)
    } else {
        None
    }
}

fn parse_cidr(text: &str) -> Option<(bool, u128, u8)> {
    let (ip, bits) = text.split_once('/')?;
    let bits: u8 = bits.parse().ok()?;
    match ip.parse::<std::net::IpAddr>().ok()? {
        std::net::IpAddr::V4(v4) => (bits <= 32).then_some((false, u32::from(v4) as u128, bits)),
        std::net::IpAddr::V6(v6) => (bits <= 128).then_some((true, u128::from(v6), bits)),
    }
}

fn cidrs_overlap(a: (bool, u128, u8), b: (bool, u128, u8)) -> bool {
    if a.0 != b.0 {
        return false;
    }
    let total = if a.0 { 128u32 } else { 32u32 };
    let prefix = a.2.min(b.2) as u32;
    let mask = if prefix == 0 {
        0
    } else {
        (!0u128) << (total - prefix)
    };
    (a.1 & mask) == (b.1 & mask)
}

/// Why a saved rule cannot take effect right now, shown next to it in the list.
pub(crate) fn rule_inactive_reason(
    row: &singport_store::RuleRow,
    lan_direct: bool,
) -> Option<String> {
    use singport_store::{RuleAction, RuleKind};
    if !row.applications.is_empty()
        && row.applications.iter().all(|a| {
            a.name.is_none()
                && a.bundle
                    .as_ref()
                    .or(a.path.as_ref())
                    .is_some_and(|path| !std::path::Path::new(path).exists())
        })
    {
        return Some("已选应用路径不可用，请重新选择应用".into());
    }
    match row.kind {
        RuleKind::Process => {
            Some("旧 process 规则不再下发，请在应用条件里用「进程名」或「路径」匹配".into())
        }
        RuleKind::IpCidr if row.action != RuleAction::Direct => {
            match shadowed_by_infrastructure(&row.value) {
                Some(Shadowed::Fixed) => {
                    Some("固定直连例外（回环、链路本地）优先于此规则，规则分流下不生效".into())
                }
                Some(Shadowed::Lan) if lan_direct => {
                    Some("「局域网直连」开启时私网目标直连优先于此规则；关闭该开关后可生效".into())
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// A routing warning for proxy/block rules hidden behind infrastructure
/// exceptions: they are saved, but the earlier direct exception wins.
pub(crate) fn infrastructure_overlap_warning(
    rows: &[singport_store::RuleRow],
    lan_direct: bool,
) -> Option<String> {
    use singport_store::{RuleAction, RuleKind};
    let mut shadowed = Vec::new();
    for row in rows {
        if row.kind == RuleKind::IpCidr && row.action != RuleAction::Direct {
            let hit = match shadowed_by_infrastructure(&row.value) {
                Some(Shadowed::Fixed) => true,
                Some(Shadowed::Lan) => lan_direct,
                None => false,
            };
            if hit {
                shadowed.push(row.value.clone());
            }
        }
    }
    (!shadowed.is_empty()).then(|| {
        format!(
            "{} 条代理/阻断规则与基础设施直连例外网段重叠，不会生效：{}（关闭「局域网直连」可解除私网例外）",
            shadowed.len(),
            shadowed.join("、")
        )
    })
}

#[cfg(test)]
mod tests {
    use crate::test_support::temp_app;

    #[test]
    fn saved_rules_reject_delimiter_injection_and_invalid_targets() {
        let app = temp_app();
        for (kind, value) in [
            ("domain", "x.com,REJECT"),
            ("domain", "https://x.com"),
            ("domain-suffix", "a..com"),
            ("ip-cidr", "10.0.0.1/99"),
            ("process", "x\tbad"),
        ] {
            assert!(
                app.add_rule(kind, value, "proxy").is_err(),
                "{kind} {value}"
            );
        }
        assert!(
            app.add_rule("domain-suffix", ".Example.COM", "direct")
                .is_ok()
        );
        assert!(app.add_rule("ip-cidr", "2001:db8::/32", "direct").is_ok());
    }
    #[cfg(target_os = "macos")]
    #[test]
    fn macos_same_name_bundles_and_helpers_have_distinct_paths() {
        use super::inspect_rule_applications;
        use std::{fs, path::Path};

        fn bundle(path: &Path, executable: &str) {
            fs::create_dir_all(path.join("Contents/MacOS")).unwrap();
            fs::write(
                path.join("Contents/Info.plist"),
                format!("<plist version=\"1.0\"><dict><key>CFBundleExecutable</key><string>{executable}</string></dict></plist>"),
            ).unwrap();
            fs::copy(
                "/usr/bin/true",
                path.join("Contents/MacOS").join(executable),
            )
            .unwrap();
        }

        let temp = tempfile::tempdir().unwrap();
        let first = temp.path().join("one/Client.app");
        let second = temp.path().join("two/Client.app");
        let helper = first.join("Contents/Frameworks/Client Helper.app");
        bundle(&first, "Client");
        bundle(&second, "Client");
        bundle(&helper, "Client Helper");

        fs::write(
            helper.join("Contents/Info.plist"),
            r#"<plist version="1.0"><dict/></plist>"#,
        )
        .unwrap();
        let first_items = inspect_rule_applications(&first).unwrap();
        let second_items = inspect_rule_applications(&second).unwrap();
        let helper_items = inspect_rule_applications(&helper).unwrap();
        assert_eq!(first_items.len(), 2);
        let root = first.canonicalize().unwrap();
        let mut selection = first_items[0].clone();
        selection.bundle = Some(root.to_str().unwrap().to_owned());
        let app = crate::test_support::temp_app();
        app.add_rule_for_applications("domain", "*", "proxy", &[selection])
            .unwrap();
        let mut rows = app.db().enabled_rules().unwrap();
        fs::create_dir_all(root.join("Contents/Resources")).unwrap();
        fs::copy("/usr/bin/true", root.join("Contents/Resources/node")).unwrap();
        std::os::unix::fs::symlink("/usr/bin/true", root.join("Contents/Resources/bun")).unwrap();
        super::expand_bundles(&mut rows).unwrap();
        assert_eq!(rows[0].applications.len(), 3);
        assert!(
            rows[0]
                .applications
                .iter()
                .all(|a| Path::new(a.path.as_ref().unwrap()).starts_with(&root))
        );
        assert_eq!(second_items.len(), 1);
        assert_eq!(first_items[1], helper_items[0]);
        assert_ne!(first_items[0], second_items[0]);
        assert_ne!(first_items[0], helper_items[0]);
        assert!(
            first_items
                .iter()
                .all(|item| item.path.is_some() && item.name.is_none())
        );
    }

    /// A small executable the picker accepts on this platform.
    fn temp_executable(dir: &std::path::Path, name: &str, body: &[u8]) -> std::path::PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, body).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        path
    }

    #[test]
    fn path_matchers_survive_file_updates_and_removal() {
        use super::{inspect_rule_applications, kernel_process_path};

        let dir = tempfile::tempdir().unwrap();
        let path = temp_executable(dir.path(), "app.exe", b"version one");
        let application = inspect_rule_applications(&path).unwrap().remove(0);
        assert!(application.name.is_none());
        let stored = application.path.clone().expect("path matcher");
        assert!(stored.ends_with("app.exe"), "{stored}");
        #[cfg(windows)]
        assert!(
            stored.starts_with(r"\\?\"),
            "the picker stores the canonical path"
        );
        let kernel_path = kernel_process_path(&stored);
        assert!(!kernel_path.contains(r"\\?\"), "{kernel_path}");
        assert!(kernel_path.ends_with("app.exe"), "{kernel_path}");

        let app = temp_app();
        app.add_rule_for_applications("domain", "*", "proxy", std::slice::from_ref(&application))
            .unwrap();
        let compile_now = || {
            let rows = app.db().enabled_rules().unwrap();
            crate::routing::compile(crate::routing::CompileInput {
                mode: singport_ipc::TakeoverMode::Manual,
                requested: singport_ipc::RoutingPolicy::Rule,
                rows: &rows,
                pac: None,
                allow_global_fallback: false,
                lan_direct: true,
            })
        };
        let plan = compile_now().expect("the path matcher compiles");
        assert_eq!(plan.rules[0].applications, [kernel_process_path(&stored)]);

        // The application updates in place: same path, new bytes. The rule is
        // unchanged and still compiles; nothing is hashed at connect time.
        std::fs::write(&path, b"version two, rebuilt").unwrap();
        compile_now().expect("an updated file keeps matching by path");
        // Even an uninstalled file does not block the connection.
        std::fs::remove_file(&path).unwrap();
        compile_now().expect("a missing file is simply no match at runtime");
    }

    #[test]
    fn legacy_identity_rows_parse_as_path_matchers() {
        use super::RuleApplication;
        // A stored 0.2.0 rule carried path + sha256; the fingerprint is ignored.
        let legacy: RuleApplication = serde_json::from_str(
            r#"{"path":"\\\\?\\C:\\Apps\\Cursor.exe","sha256":"ac8f92a83940b6bfdf4b265fa4d25bfd7b14a0111f57ffd66b1d366e0c4aa404"}"#,
        )
        .expect("legacy row parses");
        assert_eq!(legacy.path.as_deref(), Some(r"\\?\C:\Apps\Cursor.exe"));
        assert!(legacy.name.is_none());
        let text = serde_json::to_string(&legacy).unwrap();
        assert!(!text.contains("sha256"), "{text}");
        let error = serde_json::from_str::<RuleApplication>(r#"{"name":"Cursor.exe"}"#).unwrap();
        assert!(error.is_name());
    }

    #[test]
    fn name_matchers_validate_as_file_names() {
        use super::RuleApplication;
        use super::normalize_applications;
        let ok = normalize_applications(&[
            RuleApplication::from_name(" Cursor.exe "),
            RuleApplication::from_name("Cursor.exe"),
            RuleApplication::from_path("/opt/app/Cursor"),
        ])
        .unwrap();
        assert_eq!(ok.len(), 2, "duplicates collapse");
        for bad in ["", "  ", "a/b.exe", "a\\b.exe", "..", "x\ny"] {
            assert!(
                normalize_applications(&[RuleApplication::from_name(bad)]).is_err(),
                "{bad:?}"
            );
        }
        assert!(
            normalize_applications(&[RuleApplication {
                bundle: None,
                path: Some("/opt/app".into()),
                name: Some("app".into())
            }])
            .is_err()
        );
    }

    #[test]
    fn legacy_bypass_entries_become_direct_rules_once() {
        use super::bypass_entry_rule;
        let app = temp_app();
        app.add_rule("domain-suffix", "kept.example", "proxy")
            .unwrap();
        app.import_legacy_bypass(&[
            "corp.example".into(),
            "*.CORP.example".into(),
            "*.wild.example".into(),
            "10.0.0.0/8".into(),
            "192.168.5.9".into(),
            "2001:db8::1".into(),
            "kept.example".into(),
            "<local>".into(),
            "not a domain".into(),
        ])
        .unwrap();
        let rules: Vec<(String, String, String)> = app
            .rules()
            .unwrap()
            .into_iter()
            .map(|rule| (rule.kind, rule.value, rule.action))
            .collect();
        assert_eq!(
            rules,
            [
                (
                    "domain-suffix".into(),
                    "kept.example".into(),
                    "proxy".into()
                ),
                (
                    "domain-suffix".into(),
                    "corp.example".into(),
                    "direct".into()
                ),
                (
                    "domain-suffix".into(),
                    "wild.example".into(),
                    "direct".into()
                ),
                ("ip-cidr".into(), "10.0.0.0/8".into(), "direct".into()),
                ("ip-cidr".into(), "192.168.5.9/32".into(), "direct".into()),
                ("ip-cidr".into(), "2001:db8::1/128".into(), "direct".into()),
            ]
        );
        // Reading the same old file again adds nothing.
        app.import_legacy_bypass(&["corp.example".into(), "10.0.0.0/8".into()])
            .unwrap();
        assert_eq!(app.rules().unwrap().len(), 6);
        assert_eq!(
            bypass_entry_rule("10.0.0.0/99"),
            None,
            "an impossible prefix length is reported, not imported"
        );
    }

    #[test]
    fn migration_does_not_expand_invalid_wildcards_or_erase_scoped_rules() {
        let app = temp_app();
        app.add_rule_for_applications(
            "domain-suffix",
            "example.org",
            "block",
            &[singport_domain::RuleApplication::from_name("client")],
        )
        .unwrap();
        app.import_legacy_bypass(&[
            "*.Example.org".into(),
            "*broad.example".into(),
            "2001:0DB8::/32".into(),
            "2001:db8::/32".into(),
        ])
        .unwrap();
        let rows = app.rules().unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].action, "block");
        assert_eq!(rows[1].action, "direct");
        assert!(rows[1].applications.is_empty());
        assert_eq!(rows[2].value, "2001:db8::/32");
        let pending = app.paths().config_dir().join("legacy-bypass-pending.json");
        std::fs::write(&pending, b"broken").unwrap();
        assert!(!app.migrate_bypass(&[]).unwrap());
        assert!(app.migrate_bypass(&["new.example".into()]).is_err());
        assert_eq!(std::fs::read(&pending).unwrap(), b"broken");
    }

    #[test]
    fn migration_survives_sqlite_failure_settings_save_and_restart() {
        use crate::{App, AppOptions, Settings, test_support::NoopProxy};
        use singport_platform::AppPaths;
        let dir = tempfile::tempdir().unwrap();
        let paths = AppPaths::new(dir.path().to_path_buf());
        paths.ensure().unwrap();
        let open = || {
            App::open(
                paths.clone(),
                AppOptions::new("test").with_proxy(std::sync::Arc::new(NoopProxy)),
            )
            .unwrap()
        };
        drop(open());
        let sql = rusqlite::Connection::open(paths.database()).unwrap();
        sql.execute_batch(
            "CREATE TRIGGER stop_second BEFORE INSERT ON rules
          WHEN NEW.value = 'second.example' BEGIN SELECT RAISE(ABORT, 'fixture'); END;",
        )
        .unwrap();
        let mut old = serde_json::to_value(Settings::default()).unwrap();
        old["schema"] = serde_json::json!(2);
        old["inbound"]["bypassExtra"] = serde_json::json!("first.example\nsecond.example\n<local>");
        std::fs::write(paths.settings(), old.to_string()).unwrap();
        let app = open();
        assert!(app.rules().unwrap().is_empty());
        assert!(Settings::load(&paths.settings()).migrated);
        let pending = paths.config_dir().join("legacy-bypass-pending.json");
        let bytes = std::fs::read(&pending).unwrap();
        assert!(
            app.snapshot()
                .unwrap()
                .warnings
                .iter()
                .any(|w| w.detail.as_deref().is_some_and(|s| s.contains("重试")))
        );
        let mut settings = app.settings();
        settings.inbound.bypass_local = false;
        settings.save(&paths.settings()).unwrap();
        drop(app);
        sql.execute_batch("DROP TRIGGER stop_second").unwrap();
        drop(sql);
        let app = open();
        assert!(!pending.exists());
        assert!(!app.settings().inbound.bypass_local);
        assert_eq!(app.rules().unwrap().len(), 2);
        assert_eq!(
            super::read_entries(&paths.config_dir().join("legacy-bypass-unconverted.json"))
                .unwrap(),
            ["<local>"]
        );
        drop(app);
        // Crash after commit but before removal of the retry file.
        std::fs::write(&pending, bytes).unwrap();
        let app = open();
        assert_eq!(app.rules().unwrap().len(), 2);
        assert!(!pending.exists());
    }

    #[test]
    fn editor_batch_is_atomic_scoped_and_preserves_disabled_edits() {
        let app = temp_app();
        let apps = [singport_domain::RuleApplication::from_name("Cursor")];
        let save = |id, values: &[&str]| {
            app.save_rule_targets(
                id,
                "domain",
                &values.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
                "proxy",
                &apps,
            )
        };
        let any = save(None, &["*"]).unwrap()[0].id;
        assert!(save(None, &["ok.test", "bad/url"]).is_err());
        assert!(save(None, &["ok.test", "*"]).is_err());
        assert!(save(Some(uuid::Uuid::new_v4()), &["a.test", "b.test"]).is_err());
        assert!(
            app.save_rule_targets(None, "domain", &["*".into()], "proxy", &[])
                .is_err()
        );
        assert_eq!(app.rules().unwrap().len(), 1);
        let rows = save(None, &["A.TEST.", "a.test", "b.test"]).unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[2].id, any);
        let id = rows[0].id;
        app.set_rule_enabled(id, false).unwrap();
        let rows = save(Some(id), &["c.test", "d.test"]).unwrap();
        assert_eq!(rows[0].id, id);
        assert!(!rows[0].enabled && !rows[1].enabled);
        assert_eq!(rows[2].value, "b.test");
        assert_eq!(rows[3].id, any);
        assert!(rows.iter().all(|r| r.applications == apps));
        let rows = save(Some(id), &["*"]).unwrap();
        assert_eq!(rows[1].value, "b.test");
        assert_eq!(rows[2].id, id);
    }

    #[test]
    fn editing_keeps_rule_order_and_enabled_state() {
        let app = temp_app();
        let first = app.add_rule("domain", "first.example", "proxy").unwrap()[0].clone();
        app.add_rule("domain", "second.example", "direct").unwrap();
        app.set_rule_enabled(first.id, false).unwrap();
        let rules = app
            .update_rule(first.id, "domain-suffix", "edited.example", "block", &[])
            .unwrap();
        assert_eq!(rules[0].id, first.id);
        assert_eq!(rules[0].position, first.position);
        assert!(!rules[0].enabled);
        assert_eq!(rules[0].kind, "domain-suffix");
        assert_eq!(rules[0].value, "edited.example");
        assert_eq!(rules[0].action, "block");
        assert_eq!(rules[1].value, "second.example");
    }

    #[test]
    fn rules_round_trip_and_reject_bad_input() {
        let app = temp_app();
        assert!(app.rules().expect("list").is_empty());

        let rules = app
            .add_rule("domain-suffix", "example.com", "direct")
            .expect("add");
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].kind, "domain-suffix");
        assert_eq!(rules[0].action, "direct");
        assert!(rules[0].enabled);

        let id = rules[0].id;
        let rules = app.set_rule_enabled(id, false).expect("disable");
        assert!(!rules[0].enabled);

        let error = app.add_rule("nope", "x", "direct").expect_err("kind");
        assert_eq!(error.code, "invalid_value");
        let error = app.add_rule("domain", "   ", "direct").expect_err("empty");
        assert_eq!(error.code, "invalid_value");
        let error = app
            .add_rule("domain", "a.com\nb.com", "direct")
            .expect_err("newline");
        assert_eq!(error.code, "invalid_value");

        let rules = app.remove_rule(id).expect("remove");
        assert!(rules.is_empty());
        assert_eq!(
            app.remove_rule(id).expect_err("gone").code,
            "not_found".to_owned()
        );
    }

    #[test]
    fn ipv6_rules_are_canonicalised_and_geo_kinds_accept_both_spellings() {
        let app = temp_app();
        let rules = app
            .add_rule("ip-cidr", "2001:0DB8::/32", "proxy")
            .expect("ipv6");
        assert_eq!(rules[0].value, "2001:db8::/32");
        let rules = app.add_rule("geoip", "cn", "direct").expect("geoip alias");
        assert_eq!(rules.last().unwrap().kind, "geo-ip");
        let rules = app.add_rule("geo-site", "cn", "direct").expect("geosite");
        assert_eq!(rules.last().unwrap().kind, "geo-site");
        let rules = app
            .add_rule("geosite", "category-ads-all", "block")
            .expect("alias");
        assert_eq!(rules.last().unwrap().kind, "geo-site");
    }

    #[test]
    fn name_matchers_round_trip_through_the_store() {
        use super::RuleApplication;
        let app = temp_app();
        let rules = app
            .add_rule_for_applications(
                "domain-suffix",
                "example.com",
                "proxy",
                &[
                    RuleApplication::from_name("Cursor.exe"),
                    RuleApplication::from_path(r"C:\Apps\Cursor.exe"),
                ],
            )
            .unwrap();
        assert_eq!(rules.len(), 1);
        let stored = &rules[0].applications;
        assert_eq!(stored.len(), 2);
        assert!(
            stored
                .iter()
                .any(|item| item.name.as_deref() == Some("Cursor.exe"))
        );
        assert!(stored.iter().any(|item| item.path.is_some()));
        // A name-only scope works for any destination too.
        let rules = app
            .add_rule_for_applications(
                "domain",
                "*",
                "proxy",
                &[RuleApplication::from_name("cursor.exe")],
            )
            .unwrap();
        assert_eq!(rules[1].value, "*");
        assert_eq!(rules[1].applications[0].name.as_deref(), Some("cursor.exe"));
    }

    #[tokio::test]
    async fn inactive_rules_are_marked_in_the_list_and_follow_the_lan_switch() {
        let app = temp_app();
        app.add_rule("ip-cidr", "192.168.1.0/24", "proxy").unwrap();
        app.add_rule("ip-cidr", "127.0.0.1/32", "block").unwrap();
        app.add_rule("ip-cidr", "192.168.2.0/24", "direct").unwrap();
        app.add_rule("process", "curl", "proxy").unwrap();
        app.add_rule("ip-cidr", "0.0.0.0/0", "proxy").unwrap();
        app.add_rule("ip-cidr", "::/0", "block").unwrap();
        let rules = app.rules().unwrap();
        let reason = |value: &str| {
            rules
                .iter()
                .find(|rule| rule.value == value)
                .unwrap_or_else(|| panic!("missing {value}"))
                .inactive_reason
                .clone()
        };
        assert!(reason("192.168.1.0/24").unwrap().contains("局域网直连"));
        assert!(reason("127.0.0.1/32").unwrap().contains("固定直连例外"));
        assert_eq!(
            reason("192.168.2.0/24"),
            None,
            "direct rules agree with the exception"
        );
        assert!(reason("curl").unwrap().contains("进程名"));
        assert_eq!(reason("0.0.0.0/0"), None);
        assert_eq!(reason("::/0"), None);

        // Turning LAN-direct off makes the private-range rule effective.
        let mut inbound = app.settings().inbound;
        inbound.bypass_local = false;
        app.save_settings_and_apply(&[singport_ipc::SettingsPatch {
            group: singport_ipc::SettingsGroupId::Inbound,
            values: serde_json::to_value(&inbound).unwrap(),
        }])
        .await
        .unwrap();
        let rules = app.rules().unwrap();
        let reason = |value: &str| {
            rules
                .iter()
                .find(|rule| rule.value == value)
                .unwrap_or_else(|| panic!("missing {value}"))
                .inactive_reason
                .clone()
        };
        assert_eq!(reason("192.168.1.0/24"), None);
        assert!(reason("127.0.0.1/32").is_some(), "fixed exceptions stay");
    }
}
