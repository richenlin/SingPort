use serde_json::Value;
use singport_config::*;
use singport_domain::{Profile, Protocol};
fn plan(policy: RoutingMode) -> SessionPlan {
    SessionPlan {
        profile: Profile::new(
            "routing",
            "127.0.0.1",
            19999,
            Protocol::Vless {
                id: uuid::Uuid::nil(),
                flow: None,
                encryption: None,
            },
        ),
        inbound: InboundPlan {
            listen: "127.0.0.1".into(),
            port: 19880,
            forwards: Vec::new(),
            lan: None,
            bridge: None,
            probe: None,
        },
        api: ApiPlan {
            port: 19882,
            secret: "test".into(),
        },
        tun: None,
        external_tun: false,
        tailscale_routes: vec![],
        policy,
        dns: DnsPlan::default(),
        rules: vec![
            rule("example.com", RuleAction::Direct),
            rule("proxy.net", RuleAction::Proxy),
            rule("other.net", RuleAction::Proxy),
            rule("blocked.net", RuleAction::Block),
        ],
        custom_rules_first: true,
        rule_sets: Vec::new(),
        sniffing: false,
        tcp_fast_open: false,
        mux: None,
        log_level: "warn".into(),
        block_ads: false,
        lan_direct: true,
        data_dir: ".".into(),
    }
}
fn rule(value: &str, action: RuleAction) -> CustomRule {
    CustomRule {
        applications: Vec::new(),
        process_names: Vec::new(),
        kind: RuleKind::DomainSuffix,
        value: value.into(),
        action,
    }
}
#[test]
fn json_emitter_batches_adjacent_domains_without_reordering_actions() {
    let config = emit(&plan(RoutingMode::Rule)).unwrap();
    let json: Value = serde_json::from_str(&config.body).unwrap();
    let rules = json["route"]["rules"].as_array().unwrap();
    // Fixed rules precede the custom rules: the localhost answer and two
    // infrastructure exceptions (this plan does not sniff). The four custom
    // rules batch into three objects.
    let fixed = 3;
    assert_eq!(rules.len(), fixed + 3);
    let rules = &rules[fixed..];
    assert_eq!(rules[1]["domain_suffix"].as_array().unwrap().len(), 2);
    assert_eq!(rules[0]["outbound"], "direct");
    assert_eq!(rules[1]["outbound"], "proxy");
    assert_eq!(rules[2]["action"], "reject");
}
#[test]
fn the_emitter_uses_only_the_selected_policy_and_rule_defaults_direct() {
    for policy in [RoutingMode::Rule, RoutingMode::Global, RoutingMode::Direct] {
        let config = emit(&plan(policy)).unwrap();
        let json: Value = serde_json::from_str(&config.body).unwrap();
        let expected = if policy == RoutingMode::Global {
            "proxy"
        } else {
            "direct"
        };
        let route = &json["route"];
        assert_eq!(route["final"], expected);
        // Custom rules run only in Rule mode; the infrastructure exceptions
        // run wherever traffic can reach the node; the emitter answers
        // localhost in every policy. Rule mode: localhost + 2 exceptions +
        // 3 custom batches; Global: localhost + 2 exceptions; Direct: just
        // the localhost answer.
        let rule_count = 1
            + usize::from(policy != RoutingMode::Direct) * 2
            + usize::from(policy == RoutingMode::Rule) * 3;
        assert_eq!(route["rules"].as_array().unwrap().len(), rule_count);
    }
}

#[test]
fn explicit_rule_set_resources_have_no_implicit_action() {
    let mut plan = plan(RoutingMode::Rule);
    plan.rule_sets = vec![RuleSetRef {
        tag: "geosite-cn".into(),
        path: "/tmp/geosite-cn.srs".into(),
        kind: RuleSetKind::ReferenceOnly,
    }];
    let config = emit(&plan).unwrap();
    let json: Value = serde_json::from_str(&config.body).unwrap();
    assert_eq!(json["route"]["rule_set"][0]["tag"], "geosite-cn");
    assert!(
        json["route"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .all(|rule| rule["rule_set"].is_null())
    );
}
