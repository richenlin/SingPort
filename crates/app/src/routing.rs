//! Build a bounded, ordered routing snapshot outside the connection hot path.
use singport_config::{CustomRule, RuleAction, RuleKind};
use singport_ipc::{Problem, RoutingPolicy, TakeoverMode};
use singport_platform::tun::{TunRule, TunRuleAction, TunRuleTarget};

#[derive(Debug)]
pub(crate) struct CompiledRouting {
    pub policy: RoutingPolicy,
    pub rules: Vec<CustomRule>,
    pub tun_rules: Option<Vec<TunRule>>,
    pub warnings: Vec<String>,
}

pub(crate) struct CompileInput<'a> {
    pub mode: TakeoverMode,
    pub requested: RoutingPolicy,
    pub rows: &'a [singport_store::RuleRow],
    pub pac: Option<&'a crate::pac_rules::Rules>,
    /// The user's explicit, per-request consent to run TUN as Global when its
    /// rule preflight fails. Without it such a request is refused.
    pub allow_global_fallback: bool,
    /// The "LAN direct" switch; decides whether private ranges are exceptions.
    pub lan_direct: bool,
}

/// Error code of every refused TUN rule preflight. The UI offers "connect as
/// Global anyway" for this code and nothing else.
pub(crate) const TUN_RULES_UNSUPPORTED: &str = "tun_rules_unsupported";

/// `detail` names the reason; the ways out are the same in every case.
pub(crate) fn tun_rules_unsupported(detail: impl std::fmt::Display) -> Problem {
    Problem::new(TUN_RULES_UNSUPPORTED, false).with_detail(format!(
        "{detail}。可改用 TUN + 全局代理，或系统代理 + 规则"
    ))
}

/// TUN captures traffic and hands it to the node; "everything direct" is not
/// an outcome it can produce, so the request is refused before anything starts.
pub(crate) fn tun_direct_problem() -> Problem {
    Problem::config(
        "TUN 不支持全部直连：接管后的流量只有“经节点”一种出口，其余目标不接管。需要全部直连请改用系统代理或手动端口。",
    )
}

/// Resolve the routing for one connection. Nothing here silently widens a
/// rule: what cannot be executed as written is either a warning the user sees
/// or an error that names the rule.
pub(crate) fn compile(input: CompileInput<'_>) -> Result<CompiledRouting, Problem> {
    let ready = input.mode == TakeoverMode::Tun
        && input.requested == RoutingPolicy::Rule
        && singport_platform::tun::rule_routing_ready();
    compile_for_helper(
        input,
        ready,
        ready && singport_platform::tun::supports_lists(),
    )
}

#[cfg(test)]
fn compile_with_capability(
    input: CompileInput<'_>,
    ready: bool,
) -> Result<CompiledRouting, Problem> {
    compile_for_helper(input, ready, false)
}

fn compile_for_helper(
    input: CompileInput<'_>,
    tun_ready: bool,
    lists: bool,
) -> Result<CompiledRouting, Problem> {
    let CompileInput {
        mode,
        requested,
        rows,
        pac,
        allow_global_fallback,
        lan_direct,
    } = input;
    let mut result = CompiledRouting {
        policy: requested,
        rules: Vec::new(),
        tun_rules: None,
        warnings: Vec::new(),
    };
    if mode == TakeoverMode::Tun {
        let mut excluded: Vec<String> = singport_domain::FIXED_DIRECT_CIDRS
            .iter()
            .map(|cidr| (*cidr).to_owned())
            .collect();
        if lan_direct {
            excluded.extend(
                singport_domain::LAN_DIRECT_CIDRS
                    .iter()
                    .map(|cidr| (*cidr).to_owned()),
            );
        }
        result.warnings.push(format!(
            "TUN 不接管{}（{}）；这些目标无法执行代理/阻断规则，全局代理也不覆盖。节点地址同样绕过。{}",
            if lan_direct {
                "回环、链路本地与私网网段"
            } else {
                "回环与链路本地网段"
            },
            excluded.join("、"),
            if lan_direct {
                ""
            } else {
                "私网网段已纳入接管，由规则与策略处理。"
            }
        ));
        if requested == RoutingPolicy::Direct {
            return Err(tun_direct_problem());
        }
    }
    if result.policy != RoutingPolicy::Rule {
        return Ok(result);
    }
    let pac_rules = pac
        .into_iter()
        .flatten()
        .flat_map(|group| {
            group.iter().enumerate().flat_map(|(index, domains)| {
                domains.iter().map(move |domain| CustomRule {
                    applications: Vec::new(),
                    process_names: Vec::new(),
                    kind: RuleKind::DomainSuffix,
                    value: domain.clone(),
                    action: if index % 2 == 0 {
                        RuleAction::Direct
                    } else {
                        RuleAction::Proxy
                    },
                })
            })
        })
        .collect::<Vec<_>>();
    // Optimize only the lowest-priority PAC tail. Explicit user rules retain
    // their order and remain visible even when their action is direct.
    let pac_rules =
        singport_config::routing::simplify_pac(singport_config::routing::deduplicate(pac_rules));
    if mode == TakeoverMode::Tun {
        match tun_rules(rows, &pac_rules, tun_ready, lists) {
            Ok(rules) => result.tun_rules = Some(rules),
            Err(problem) => {
                if !allow_global_fallback {
                    return Err(problem);
                }
                result.policy = RoutingPolicy::Global;
                let reason = problem.detail.unwrap_or_default();
                result.warnings.push(format!(
                    "TUN 规则分流不可用，已按你的选择改用全局代理：{reason}"
                ));
            }
        }
    }
    // The authenticated handoff bypasses these rules. Mixed/LAN clients
    // and application downloads enter the node directly, so they need them.
    if result.policy == RoutingPolicy::Rule {
        let uses_process_name = rows
            .iter()
            .filter(|row| row.kind == singport_store::RuleKind::Process)
            .count();
        if uses_process_name > 0 {
            result.warnings.push(format!("{uses_process_name} 条旧 process 规则未下发：请在应用条件里用「进程名」或「路径」匹配应用。"));
        }
        if let Some(warning) = crate::rules::infrastructure_overlap_warning(rows, lan_direct) {
            result.warnings.push(warning);
        }
        let rules = rows
            .iter()
            .filter(|row| row.kind != singport_store::RuleKind::Process)
            .map(|row| crate::rules::into_config_rule(row.clone()))
            .collect::<Vec<_>>();
        result.rules = singport_config::routing::deduplicate(rules.into_iter().chain(pac_rules));
    }
    Ok(result)
}

/// The helper's rule table: every custom rule the helper can express, then
/// the PAC tail. Any rule it cannot express refuses the whole table, because
/// dropping it would change where traffic goes.
fn tun_rules(
    rows: &[singport_store::RuleRow],
    pac_rules: &[CustomRule],
    tun_ready: bool,
    lists: bool,
) -> Result<Vec<TunRule>, Problem> {
    if !tun_ready {
        return Err(tun_rules_unsupported(
            singport_platform::tun::rule_routing_unavailable_reason(),
        ));
    }
    let mut rules = rows
        .iter()
        .map(crate::rules::tun_rule)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|problem| tun_rules_unsupported(problem.detail.unwrap_or_default()))?;
    let custom_len = dedupe_tun_rules(rules.clone()).len();
    rules.extend(pac_rules.iter().map(|r| TunRule {
        applications: Vec::new(),
        process_names: Vec::new(),
        target: TunRuleTarget::DomainSuffix(r.value.clone()),
        action: match r.action {
            RuleAction::Direct => TunRuleAction::Direct,
            RuleAction::Proxy => TunRuleAction::Proxy,
            RuleAction::Block => TunRuleAction::Block,
        },
    }));
    let mut rules = dedupe_tun_rules(rules);
    if lists {
        let tail = rules.split_off(custom_len);
        for rule in tail {
            if let Some(last) = rules.last_mut()
                && last.action == rule.action
                && let TunRuleTarget::DomainSuffixList(values) = &mut last.target
                && let TunRuleTarget::DomainSuffix(value) = &rule.target
            {
                values.push(value.clone());
                continue;
            }
            let TunRuleTarget::DomainSuffix(value) = rule.target else {
                unreachable!()
            };
            rules.push(TunRule {
                target: TunRuleTarget::DomainSuffixList(vec![value]),
                ..rule
            });
        }
    }
    if rules.len() > singport_platform::tun::MAX_RULES {
        return Err(tun_rules_unsupported(format!(
            "TUN 规则超出助手可执行的范围（{} 条 / 128 KiB）：共 {} 条；请升级助手或精简 PAC",
            singport_platform::tun::MAX_RULES,
            rules.len()
        )));
    }
    // The full size check runs on the real request (actual port and upstream)
    // once the session has them, so it can never disagree with the helper.
    Ok(rules)
}

/// Same dedupe as the kernel path: the first rule for a (target, applications)
/// pair wins and later duplicates are dropped. Custom rules precede PAC.
fn dedupe_tun_rules(rules: Vec<TunRule>) -> Vec<TunRule> {
    let mut seen = std::collections::HashSet::new();
    rules
        .into_iter()
        .filter(|rule| {
            let key =
                serde_json::to_string(&(&rule.target, &rule.applications, &rule.process_names))
                    .unwrap_or_default();
            seen.insert(key)
        })
        .collect()
}

/// Load only resources explicitly referenced by custom rules. A resource never
/// introduces a route of its own, and its tag cannot escape the resource dir.
pub(crate) fn rule_set_refs(
    rules: &mut [CustomRule],
    dir: &std::path::Path,
) -> Result<Vec<singport_config::RuleSetRef>, singport_ipc::Problem> {
    let mut seen = std::collections::HashSet::new();
    let mut result = Vec::new();
    for rule in rules
        .iter_mut()
        .filter(|r| matches!(r.kind, RuleKind::GeoIp | RuleKind::GeoSite))
    {
        let prefix = if rule.kind == RuleKind::GeoIp {
            "geoip-"
        } else {
            "geosite-"
        };
        if !rule.value.starts_with(prefix) {
            rule.value = format!("{prefix}{}", rule.value);
        }
        let tag = &rule.value;
        if tag.is_empty()
            || !tag
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(singport_ipc::Problem::config(
                "sing-box Geo 规则需填写本地规则集标签，例如 geosite-cn",
            ));
        }
        let path = dir.join(format!("{tag}.srs"));
        if !path.is_file() {
            return Err(singport_ipc::Problem::config(format!(
                "规则引用的本地规则集不存在：{tag}.srs"
            )));
        }
        if seen.insert(tag.clone()) {
            result.push(singport_config::RuleSetRef {
                tag: tag.clone(),
                path: path.display().to_string(),
                kind: singport_config::RuleSetKind::ReferenceOnly,
            });
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compile_rules(
        mode: TakeoverMode,
        requested: RoutingPolicy,
        rows: &[singport_store::RuleRow],
        pac: Option<&crate::pac_rules::Rules>,
        allow_global_fallback: bool,
    ) -> Result<CompiledRouting, Problem> {
        compile_with_capability(
            CompileInput {
                mode,
                requested,
                rows,
                pac,
                allow_global_fallback,
                lan_direct: true,
            },
            true,
        )
    }

    fn manual(
        rows: &[singport_store::RuleRow],
        pac: Option<&crate::pac_rules::Rules>,
    ) -> CompiledRouting {
        compile_rules(TakeoverMode::Manual, RoutingPolicy::Rule, rows, pac, false).expect("compile")
    }

    #[test]
    fn system_proxy_uses_cached_pac_without_custom_rules() {
        let app = crate::test_support::temp_app();
        std::fs::write(
            app.paths().config_dir().join("pac-rules.json"),
            r#"[[[],["google.com","google.com.hk","gstatic.com"]]]"#,
        )
        .unwrap();
        let rows = app.db().enabled_rules().unwrap();
        assert!(rows.is_empty());
        let cache = app.pac_rules().unwrap();
        let plan = compile_rules(
            TakeoverMode::SystemProxy,
            RoutingPolicy::Rule,
            &rows,
            cache.as_ref(),
            false,
        )
        .unwrap();
        assert_eq!(plan.policy, RoutingPolicy::Rule);
        for suffix in ["google.com", "google.com.hk", "gstatic.com"] {
            assert!(
                plan.rules.iter().any(|rule| {
                    rule.kind == RuleKind::DomainSuffix
                        && rule.value == suffix
                        && rule.action == RuleAction::Proxy
                        && rule.process_names.is_empty()
                }),
                "missing unrestricted PAC proxy rule for {suffix}"
            );
        }
    }

    #[test]
    fn pac_order_and_empty_default_are_explicit() {
        let pac = vec![vec![
            vec!["example.com".into()],
            vec!["example.com".into(), "proxy.net".into()],
        ]];
        let plan = manual(&[], Some(&pac));
        // The direct example.com hides its duplicate proxy entry; after
        // deduplication neither needs an explicit route with default direct.
        assert_eq!(plan.rules.len(), 1);
        assert_eq!(plan.rules[0].value, "proxy.net");
        assert_eq!(plan.rules[0].action, RuleAction::Proxy);
        assert!(manual(&[], None).rules.is_empty());
        assert!(
            compile_rules(
                TakeoverMode::Manual,
                RoutingPolicy::Global,
                &[],
                Some(&pac),
                false
            )
            .unwrap()
            .rules
            .is_empty()
        );
    }

    #[test]
    fn pac_direct_exceptions_remain_after_custom_rules() {
        let app = crate::test_support::temp_app();
        app.add_rule("domain", "explicit.cn", "direct").unwrap();
        let pac = vec![vec![
            vec!["unrelated.cn".into(), "safe.example.com".into()],
            vec!["example.com".into()],
        ]];
        let plan = manual(&app.db().enabled_rules().unwrap(), Some(&pac));
        assert_eq!(
            plan.rules
                .iter()
                .map(|r| r.value.as_str())
                .collect::<Vec<_>>(),
            ["explicit.cn", "safe.example.com", "example.com"]
        );
    }

    #[test]
    fn removable_pac_direct_rules_do_not_refuse_tun_rules() {
        let pac = vec![vec![
            (0..300).map(|n| format!("direct{n}.cn")).collect(),
            vec!["proxy.net".into()],
        ]];
        let plan = compile_rules(
            TakeoverMode::Tun,
            RoutingPolicy::Rule,
            &[],
            Some(&pac),
            false,
        )
        .expect("rules fit after simplification");
        assert_eq!(plan.policy, RoutingPolicy::Rule);
        assert_eq!(plan.tun_rules.unwrap().len(), 1);
    }

    #[test]
    fn custom_rules_precede_pac_and_process_names_are_not_sent() {
        let app = crate::test_support::temp_app();
        app.add_rule("domain-suffix", "EXAMPLE.COM.", "block")
            .unwrap();
        app.add_rule("process", "Example", "proxy").unwrap();
        let rows = app.db().enabled_rules().unwrap();
        let pac = vec![vec![vec![], vec!["example.com".into(), "other.net".into()]]];
        for mode in [TakeoverMode::SystemProxy, TakeoverMode::Manual] {
            let plan = compile_rules(mode, RoutingPolicy::Rule, &rows, Some(&pac), false)
                .expect("compile");
            assert_eq!(plan.rules.len(), 2);
            assert_eq!(plan.rules[0].value, "example.com");
            assert_eq!(plan.rules[0].action, RuleAction::Block);
            assert_eq!(plan.rules[1].value, "other.net");
            assert!(plan.warnings[0].contains("1 条"), "{}", plan.warnings[0]);
        }
    }

    #[test]
    fn application_matchers_compile_without_touching_files() {
        use singport_domain::RuleApplication;
        let app = crate::test_support::temp_app();
        // A path that does not exist is still a valid matcher: the rule matches
        // by path at runtime and an updated or moved file never blocks connect.
        let gone = RuleApplication::from_path("/Applications/Gone.app/Contents/MacOS/Gone");
        app.add_rule_for_applications("domain", "example.com", "proxy", &[gone])
            .unwrap();
        let rows = app.db().enabled_rules().unwrap();
        for mode in [TakeoverMode::SystemProxy, TakeoverMode::Manual] {
            let plan = compile_rules(mode, RoutingPolicy::Rule, &rows, None, false)
                .expect("path matchers need no file check");
            assert_eq!(plan.rules.len(), 1);
            assert_eq!(plan.rules[0].applications.len(), 1);
            assert!(plan.rules[0].process_names.is_empty());
            assert!(plan.rules[0].applications[0].ends_with("Gone"));
        }
        // Global and Direct never run application rules.
        for policy in [RoutingPolicy::Global, RoutingPolicy::Direct] {
            assert!(
                compile_rules(TakeoverMode::Manual, policy, &rows, None, false)
                    .unwrap()
                    .rules
                    .is_empty()
            );
        }
        // Name matchers travel separately and with the same rule order.
        let app = crate::test_support::temp_app();
        let cursor = RuleApplication::from_name(" Cursor.exe ");
        let helper = RuleApplication::from_path("/opt/app/Helper");
        app.add_rule_for_applications("domain-suffix", "example.com", "proxy", &[cursor, helper])
            .unwrap();
        let rows = app.db().enabled_rules().unwrap();
        assert_eq!(rows[0].applications.len(), 2);
        let plan = compile_rules(
            TakeoverMode::Manual,
            RoutingPolicy::Rule,
            &rows,
            None,
            false,
        )
        .expect("compile");
        assert_eq!(plan.rules[0].process_names, ["Cursor.exe"]);
        assert_eq!(plan.rules[0].applications, ["/opt/app/Helper"]);
    }

    #[test]
    fn bad_application_matchers_are_rejected() {
        use singport_domain::RuleApplication;
        let app = crate::test_support::temp_app();
        for bad in [
            RuleApplication::from_name(""),
            RuleApplication::from_name("  "),
            RuleApplication::from_name("dir/Cursor.exe"),
            RuleApplication::from_name(r"dir\Cursor.exe"),
            RuleApplication::from_name(".."),
            RuleApplication {
                bundle: None,
                path: Some("/opt/app".into()),
                name: Some("app".into()),
            },
            RuleApplication {
                bundle: None,
                path: None,
                name: None,
            },
        ] {
            let error = app
                .add_rule_for_applications("domain", "example.com", "proxy", &[bad])
                .expect_err("invalid matcher");
            assert_eq!(error.code, "config_invalid");
        }
    }

    #[cfg(any(windows, target_os = "macos"))]
    #[test]
    fn scoped_rules_reach_the_kernel_with_their_verified_path() {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(windows)]
        let executable = {
            let path = dir.path().join("client.exe");
            std::fs::write(&path, b"fixture").unwrap();
            path
        };
        #[cfg(unix)]
        let executable = {
            use std::os::unix::fs::PermissionsExt;
            let path = dir.path().join("client");
            std::fs::write(&path, b"#!/bin/sh\nexit 0\n").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            path
        };
        let app = crate::test_support::temp_app();
        let identity = crate::rules::inspect_rule_applications(&executable)
            .unwrap()
            .remove(0);
        app.add_rule_for_applications("domain", "example.com", "proxy", &[identity])
            .unwrap();
        // The same destination for everyone else: order and scope must both
        // survive, or the scoped rule either vanishes or widens.
        app.add_rule("domain", "example.com", "direct").unwrap();
        let plan = manual(&app.db().enabled_rules().unwrap(), None);
        assert_eq!(plan.rules.len(), 2, "scopes are part of the identity");
        assert_eq!(plan.rules[0].action, RuleAction::Proxy);
        assert_eq!(plan.rules[0].applications.len(), 1);
        let kernel = &plan.rules[0].applications[0];
        let name = executable.file_name().unwrap().to_str().unwrap();
        assert!(kernel.ends_with(name), "{kernel}");
        #[cfg(windows)]
        assert!(!kernel.starts_with(r"\\?\"), "{kernel}");
        assert!(plan.rules[1].applications.is_empty());
        assert_eq!(plan.rules[1].action, RuleAction::Direct);
    }

    #[test]
    fn explicit_geo_resources_do_not_inject_routes_or_escape_the_directory() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("geosite-cn.srs"), b"fixture").unwrap();
        let mut rules = vec![CustomRule {
            applications: Vec::new(),
            process_names: Vec::new(),
            kind: RuleKind::GeoSite,
            value: "cn".into(),
            action: RuleAction::Proxy,
        }];
        let refs = rule_set_refs(&mut rules, dir.path()).unwrap();
        assert_eq!(refs[0].kind, singport_config::RuleSetKind::ReferenceOnly);
        assert_eq!(rules[0].value, "geosite-cn");
        rules[0].value = "../escape".into();
        assert!(rule_set_refs(&mut rules, dir.path()).is_err());
        rules[0].value = "missing".into();
        assert!(rule_set_refs(&mut rules, dir.path()).is_err());
    }

    #[test]
    fn tun_rules_dedupe_keeps_the_first_action_for_a_target() {
        let rule = |value: &str, action| TunRule {
            applications: Vec::new(),
            process_names: Vec::new(),
            target: TunRuleTarget::DomainSuffix(value.into()),
            action,
        };
        let rules = dedupe_tun_rules(vec![
            rule("example.com", TunRuleAction::Block),
            rule("example.com", TunRuleAction::Proxy),
            rule("other.com", TunRuleAction::Proxy),
        ]);
        assert_eq!(rules.len(), 2);
        assert!(matches!(rules[0].action, TunRuleAction::Block));
        assert!(
            matches!(&rules[1].target, TunRuleTarget::DomainSuffix(value) if value == "other.com")
        );
    }

    #[test]
    fn shadowed_proxy_rules_produce_a_warning_naming_them() {
        let app = crate::test_support::temp_app();
        app.add_rule("ip-cidr", "192.168.1.0/24", "proxy").unwrap();
        app.add_rule("ip-cidr", "127.0.0.0/8", "block").unwrap();
        app.add_rule("ip-cidr", "192.168.2.0/24", "direct").unwrap();
        app.add_rule("ip-cidr", "203.0.113.0/24", "proxy").unwrap();
        let rows = app.db().enabled_rules().unwrap();
        let plan = compile_rules(
            TakeoverMode::Manual,
            RoutingPolicy::Rule,
            &rows,
            None,
            false,
        )
        .expect("compile");
        let warning = plan
            .warnings
            .iter()
            .find(|warning| warning.contains("基础设施直连例外"))
            .unwrap_or_else(|| panic!("missing shadow warning: {:?}", plan.warnings));
        assert!(warning.contains("2 条"), "{warning}");
        assert!(warning.contains("192.168.1.0/24"), "{warning}");
        assert!(warning.contains("127.0.0.0/8"), "{warning}");
        assert!(!warning.contains("203.0.113.0/24"), "{warning}");
        assert!(!warning.contains("192.168.2.0/24"), "{warning}");
    }

    #[test]
    fn tun_direct_is_refused_instead_of_becoming_global() {
        let error = compile_rules(TakeoverMode::Tun, RoutingPolicy::Direct, &[], None, false)
            .expect_err("TUN has no direct exit");
        assert_eq!(error.code, "config_invalid");
        assert!(error.detail.unwrap().contains("全部直连"));
    }

    #[test]
    fn a_rule_tun_cannot_run_is_refused_unless_the_user_consents_to_global() {
        let app = crate::test_support::temp_app();
        app.add_rule("geo-ip", "cn", "direct").unwrap();
        let rows = app.db().enabled_rules().unwrap();
        let error = compile_rules(TakeoverMode::Tun, RoutingPolicy::Rule, &rows, None, false)
            .expect_err("the helper cannot express a Geo rule on any platform");
        assert_eq!(error.code, TUN_RULES_UNSUPPORTED);
        let detail = error.detail.unwrap();
        assert!(detail.contains("geo-ip"), "the rule is named: {detail}");
        assert!(detail.contains("系统代理"), "{detail}");

        let plan = compile_rules(TakeoverMode::Tun, RoutingPolicy::Rule, &rows, None, true)
            .expect("explicit consent connects as Global");
        assert_eq!(plan.policy, RoutingPolicy::Global);
        assert!(plan.tun_rules.is_none());
        assert!(
            plan.warnings.iter().any(|w| w.contains("全局代理")),
            "{:?}",
            plan.warnings
        );
    }

    #[test]
    fn access_matrix_routes_each_ingress_at_its_own_decision_point() {
        use RoutingPolicy::*;
        use TakeoverMode::*;
        let app = crate::test_support::temp_app();
        app.add_rule("domain", "example.com", "proxy").unwrap();
        let rows = app.db().enabled_rules().unwrap();
        for mode in [SystemProxy, Manual, Tun] {
            for requested in [Rule, Global, Direct] {
                let result = compile_rules(mode, requested, &rows, None, false);
                if mode == Tun && requested == Direct {
                    assert_eq!(result.unwrap_err().code, "config_invalid");
                    continue;
                }
                let plan = result.unwrap();
                assert_eq!(plan.policy, requested);
                assert_eq!(plan.rules.len(), usize::from(requested == Rule));
                assert_eq!(
                    plan.tun_rules.as_ref().map(Vec::len),
                    (mode == Tun && requested == Rule).then_some(1)
                );
            }
        }
    }

    #[test]
    fn tun_and_additional_inlets_preserve_predicates_order_and_fallback() {
        let app = crate::test_support::temp_app();
        app.add_rule_for_applications(
            "domain",
            "*",
            "block",
            &[singport_domain::RuleApplication::from_name("client")],
        )
        .unwrap();
        app.add_rule("domain-suffix", "safe.example.com", "direct")
            .unwrap();
        let rows = app.db().enabled_rules().unwrap();
        let pac = vec![vec![vec![], vec!["example.com".into()]]];
        let plan = compile_rules(
            TakeoverMode::Tun,
            RoutingPolicy::Rule,
            &rows,
            Some(&pac),
            false,
        )
        .unwrap();
        let tun = plan.tun_rules.unwrap();
        assert_eq!(plan.rules.len(), 3);
        assert_eq!(tun.len(), 3);
        assert_eq!(plan.rules[0].process_names, tun[0].process_names);
        assert!(plan.rules[0].matches_any_destination());
        assert!(matches!(tun[0].target, TunRuleTarget::Any));
        assert_eq!(plan.rules[0].action, RuleAction::Block);
        assert!(matches!(tun[0].action, TunRuleAction::Block));
        for index in [1, 2] {
            assert!(
                matches!(&tun[index].target, TunRuleTarget::DomainSuffix(d) if *d == plan.rules[index].value)
            );
        }
        assert!(matches!(tun[1].action, TunRuleAction::Direct));
        assert!(matches!(tun[2].action, TunRuleAction::Proxy));
        app.add_rule("geo-ip", "cn", "direct").unwrap();
        let rows = app.db().enabled_rules().unwrap();
        let global = compile_rules(
            TakeoverMode::Tun,
            RoutingPolicy::Rule,
            &rows,
            Some(&pac),
            true,
        )
        .unwrap();
        assert!(global.rules.is_empty() && global.tun_rules.is_none());
    }

    #[test]
    fn a_platform_without_tun_rules_is_refused_by_default() {
        let error = compile_with_capability(
            CompileInput {
                mode: TakeoverMode::Tun,
                requested: RoutingPolicy::Rule,
                rows: &[],
                pac: None,
                allow_global_fallback: false,
                lan_direct: true,
            },
            false,
        )
        .expect_err("rule routing is not open here");
        assert_eq!(error.code, TUN_RULES_UNSUPPORTED);
    }

    // Read only the explicitly supplied cache and bundles. Report counts and
    // frame length only; never print the selected paths, domains or IPC frame.
    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "set SINGPORT_TEST_PAC_FILE and SINGPORT_TEST_APP_BUNDLES"]
    fn local_pac_and_bundle_preflight() {
        let app = crate::test_support::temp_app();
        std::fs::copy(
            std::env::var_os("SINGPORT_TEST_PAC_FILE").unwrap(),
            app.paths().config_dir().join("pac-rules.json"),
        )
        .unwrap();
        let pac = app.pac_rules().unwrap().unwrap();
        let bundles = std::env::var_os("SINGPORT_TEST_APP_BUNDLES").unwrap();
        for bundle in std::env::split_paths(&bundles) {
            let bundle = bundle.canonicalize().unwrap();
            let matches = crate::inspect_rule_applications(&bundle).unwrap();
            assert!(matches.iter().all(|item| {
                std::path::Path::new(item.path.as_ref().unwrap()).starts_with(&bundle)
            }));
            let mut selected = matches[0].clone();
            selected.bundle = Some(bundle.display().to_string());
            app.add_rule_for_applications("domain", "*", "proxy", &[selected])
                .unwrap();
            println!(
                "bundle matches={} helper={} codex={}",
                matches.len(),
                matches
                    .iter()
                    .filter(|item| item.path.as_deref().unwrap().contains("Helper"))
                    .count(),
                matches
                    .iter()
                    .any(|item| item.path.as_deref().unwrap().ends_with("/codex"))
            );
        }
        let mut rows = app.db().enabled_rules().unwrap();
        assert!(!rows.is_empty());
        crate::rules::expand_bundles(&mut rows).unwrap();
        let compile = |lists| {
            compile_for_helper(
                CompileInput {
                    mode: TakeoverMode::Tun,
                    requested: RoutingPolicy::Rule,
                    rows: &rows,
                    pac: Some(&pac),
                    allow_global_fallback: false,
                    lan_direct: true,
                },
                true,
                lists,
            )
        };
        let plan = compile(true).unwrap();
        let groups = plan.tun_rules.as_ref().unwrap().len();
        if plan.rules.len() > 256 {
            assert!(compile(false).is_err());
        }
        let request = singport_platform::tun::TunRequest {
            doh: Some("1.1.1.1".parse().unwrap()),
            socks_port: 10810,
            upstream: "192.0.2.5".parse().unwrap(),
            bridge_password: Some("a".repeat(32)),
            lan_direct: true,
            rules: plan.tun_rules,
        };
        request.validate().unwrap();
        println!(
            "rules={} groups={groups} bytes={}",
            plan.rules.len(),
            serde_json::to_vec(&request).unwrap().len()
        );
    }

    #[test]
    fn compact_pac_preserves_order_and_fits_full_frame() {
        let domains: Vec<_> = (0..6788).map(|i| format!("s{i}.test")).collect();
        let pac = vec![vec![vec![], domains.clone()]];
        let plan = compile_for_helper(
            CompileInput {
                mode: TakeoverMode::Tun,
                requested: RoutingPolicy::Rule,
                rows: &[],
                pac: Some(&pac),
                allow_global_fallback: false,
                lan_direct: true,
            },
            true,
            true,
        )
        .unwrap();
        let rules = plan.tun_rules.unwrap();
        assert_eq!(rules.len(), 1);
        let TunRuleTarget::DomainSuffixList(group) = &rules[0].target else {
            panic!()
        };
        assert_eq!(
            *group,
            plan.rules
                .iter()
                .map(|r| r.value.clone())
                .collect::<Vec<_>>()
        );
        assert_eq!(group.len(), 6788);
        let req = singport_platform::tun::TunRequest {
            doh: None,
            socks_port: 10810,
            upstream: "192.0.2.5".parse().unwrap(),
            bridge_password: Some("a".repeat(32)),
            lan_direct: true,
            rules: Some(rules),
        };
        assert!(serde_json::to_vec(&req).unwrap().len() <= 131072);
        let mut mixed = plan.rules[..3].to_vec();
        mixed[1].action = RuleAction::Direct;
        let groups = tun_rules(&[], &mixed, true, true).unwrap();
        assert_eq!(groups.len(), 3);
        assert_eq!(groups[1].action, TunRuleAction::Direct);
    }

    #[test]
    fn oversized_tun_pac_is_refused_or_run_as_global_with_consent() {
        let pac = vec![vec![
            vec![],
            (0..257).map(|n| format!("d{n}.com")).collect(),
        ]];
        let error = compile_rules(
            TakeoverMode::Tun,
            RoutingPolicy::Rule,
            &[],
            Some(&pac),
            false,
        )
        .expect_err("never truncate");
        assert_eq!(error.code, TUN_RULES_UNSUPPORTED);
        let plan = compile_rules(
            TakeoverMode::Tun,
            RoutingPolicy::Rule,
            &[],
            Some(&pac),
            true,
        )
        .unwrap();
        assert_eq!(plan.policy, RoutingPolicy::Global);
        assert!(plan.tun_rules.is_none());
        assert!(!plan.warnings.is_empty());
    }
}
