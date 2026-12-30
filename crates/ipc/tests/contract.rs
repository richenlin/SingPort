//! Pins the JSON the UI consumes.
//!
//! `ui/src/lib/contract.ts` is hand written; this test is the tripwire that
//! keeps it honest. When a field is renamed deliberately, update both files and
//! bump `API_VERSION` if the old name disappears.

use serde_json::Value;
use singport_domain::CoreKind;
use singport_ipc::{
    AppSnapshot, ConnectionPhase, ConnectionState, NodeProbe, NodeProbeStatus, NodeView, Problem,
    RoutingPolicy, SessionRequest, SettingsView, TrafficView, VersionInfo,
};
use uuid::Uuid;

#[test]
fn connection_state_field_names() {
    let state = ConnectionState {
        phase: ConnectionPhase::Connected,
        policy: RoutingPolicy::Global,
        takeover_applied: true,
        lan: None,
        ..ConnectionState::default()
    };
    let json: Value = serde_json::to_value(&state).expect("serialize");
    for key in ["phase", "mode", "policy", "takeoverApplied"] {
        assert!(json.get(key).is_some(), "missing {key}");
    }
    assert_eq!(json["phase"], "connected");
    assert_eq!(json["policy"], "global");
    assert_eq!(json["mode"], "system-proxy");
}

#[test]
fn snapshot_is_camel_case_and_carries_the_pages_data() {
    let snapshot = AppSnapshot {
        version: VersionInfo {
            app_version: "0.1.0".into(),
            api_version: singport_ipc::API_VERSION,
            settings_schema: 5,
            db_schema: 1,
            commit: None,
        },
        connection: ConnectionState::default(),
        tun_available: false,
        tun_supported: true,
        tun_deployable: true,
        tun_rule_routing: false,
        system_proxy_available: true,
        settings: SettingsView::default(),
        active_node: None,
        nodes: vec![NodeView {
            id: Uuid::nil(),
            remark: "n".into(),
            protocol: "vless".into(),
            transport: "ws".into(),
            address: "a.com".into(),
            port: 443,
            tls: true,
            subscription_id: None,
            subscription_name: None,
            tags: vec!["stream".into()],
            favorite: true,
            core: CoreKind::SingBox,
            latency: None,
            last_used_at: None,
        }],
        subscriptions: vec![],
        traffic: TrafficView::default(),
        cores: vec![],
        warnings: vec![Problem::internal("no core")],
    };
    let json: Value = serde_json::to_value(&snapshot).expect("serialize");
    assert_eq!(singport_ipc::API_VERSION, 4);
    assert_eq!(json["version"]["appVersion"], "0.1.0");
    assert_eq!(json["version"]["apiVersion"], 4);
    assert_eq!(json["version"]["settingsSchema"], 5);
    assert_eq!(
        json["settings"]["advanced"]["portForwarding"],
        serde_json::json!({"enabled":false,"rules":[]})
    );
    assert!(
        json["settings"]["inbound"]
            .get("dokodemoListenPort")
            .is_none()
    );
    assert_eq!(json["systemProxyAvailable"], true);
    assert_eq!(json["tunAvailable"], false);
    assert_eq!(json["tunSupported"], true);
    assert_eq!(json["tunDeployable"], true);
    assert_eq!(json["tunRuleRouting"], false);
    assert_eq!(json["nodes"][0]["core"], "sing-box");
    assert!(
        json["settings"]["advanced"].get("coreOverride").is_none(),
        "the kernel override was removed with the Xray core (api 3 / schema 4)"
    );
    assert_eq!(
        json["nodes"][0]["subscriptionId"],
        Value::Null as Value,
        "omitted, not null"
    );
    assert!(
        json.get("activeNode").is_none(),
        "None is skipped, not null"
    );
}

#[test]
fn node_probe_and_fallback_flag_are_camel_case() {
    let state = ConnectionState {
        node_probe: Some(NodeProbe {
            status: NodeProbeStatus::Ok,
            latency_ms: Some(42),
            detail: None,
            at: chrono::Utc::now(),
        }),
        ..ConnectionState::default()
    };
    let json: Value = serde_json::to_value(&state).expect("serialize");
    assert_eq!(json["nodeProbe"]["status"], "ok");
    assert_eq!(json["nodeProbe"]["latencyMs"], 42);
    assert!(json["nodeProbe"].get("detail").is_none());
    assert!(json.get("pacUrl").is_none(), "the PAC takeover is gone");

    let request: SessionRequest =
        serde_json::from_str(r#"{"allowTunGlobalFallback": true}"#).expect("deserialize");
    assert_eq!(request.allow_tun_global_fallback, Some(true));
    let request: SessionRequest = serde_json::from_str("{}").expect("deserialize");
    assert_eq!(request.allow_tun_global_fallback, None);
}

#[test]
fn requested_and_actual_policy_and_warnings_are_camel_case() {
    let state = ConnectionState {
        policy: RoutingPolicy::Global,
        requested_policy: Some(RoutingPolicy::Rule),
        routing_warnings: vec!["TUN rule fallback".into()],
        node_probe: Some(NodeProbe {
            status: NodeProbeStatus::Unavailable,
            latency_ms: None,
            detail: Some("节点探测超时".into()),
            at: chrono::Utc::now(),
        }),
        ..ConnectionState::default()
    };
    let json: Value = serde_json::to_value(&state).expect("serialize");
    assert_eq!(json["policy"], "global");
    assert_eq!(json["requestedPolicy"], "rule");
    assert_eq!(json["routingWarnings"][0], "TUN rule fallback");
    assert_eq!(json["nodeProbe"]["status"], "unavailable");
    assert_eq!(json["nodeProbe"]["detail"], "节点探测超时");
    assert!(json["nodeProbe"].get("latencyMs").is_none());

    let mut snapshot = AppSnapshot {
        version: VersionInfo {
            app_version: "0.2.0".into(),
            api_version: singport_ipc::API_VERSION,
            settings_schema: 5,
            db_schema: 1,
            commit: None,
        },
        connection: ConnectionState::default(),
        tun_available: false,
        tun_supported: true,
        tun_deployable: true,
        tun_rule_routing: false,
        system_proxy_available: false,
        settings: SettingsView::default(),
        active_node: None,
        nodes: vec![],
        subscriptions: vec![],
        traffic: TrafficView::default(),
        cores: vec![],
        warnings: vec![],
    };
    let json: Value = serde_json::to_value(&snapshot).expect("serialize");
    assert_eq!(json["systemProxyAvailable"], false);
    snapshot.system_proxy_available = true;
    let json: Value = serde_json::to_value(&snapshot).expect("serialize");
    assert_eq!(json["systemProxyAvailable"], true);
}
