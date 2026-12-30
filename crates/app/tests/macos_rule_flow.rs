//! Opt-in native test driven by scripts/verify-macos-rule-flow.py.
//! Requires an idle network and the installed helper. Never use the user's DB.
#![cfg(target_os = "macos")]
use singport_app::{App, AppOptions, ConnectionRequest, ImportRequest};
use singport_domain::RuleApplication;
use singport_engine::CoreBinaries;
use singport_ipc::{RoutingPolicy, SettingsGroupId, SettingsPatch, TakeoverMode};
use singport_platform::{AppPaths, proxy, tun};
use std::{env, path::PathBuf, time::Duration};

#[tokio::test]
#[ignore = "takes over real macOS networking; run via verify-macos-rule-flow.py"]
async fn macos_rule_flow() {
    let root = PathBuf::from(env::var_os("SINGPORT_MATRIX_DIR").unwrap())
        .canonicalize()
        .unwrap();
    let mode = match env::var("SINGPORT_MATRIX_MODE").unwrap().as_str() {
        "manual" => TakeoverMode::Manual,
        "system" => TakeoverMode::SystemProxy,
        "tun" => TakeoverMode::Tun,
        _ => panic!("unknown mode"),
    };
    let proxy = proxy::system_proxy();
    let before = proxy.capture().unwrap();
    let tun_idle = tun::network_cleared();
    if mode == TakeoverMode::Tun
        || (mode == TakeoverMode::SystemProxy
            && env::var("SINGPORT_MATRIX_ALLOW_ACTIVE_TUN").as_deref() != Ok("1"))
    {
        assert!(tun_idle);
    }
    if mode == TakeoverMode::SystemProxy {
        if before.is_enabled() {
            let prior = env::var("SINGPORT_MATRIX_EXISTING_LOCAL_PORT")
                .unwrap()
                .parse()
                .unwrap();
            let local = Some(singport_platform::ProxyEndpoint::new("127.0.0.1", prior));
            assert!(before.services.iter().all(|s| !s.auto_enabled
                && s.http == local
                && s.https == local
                && s.socks == local));
        }
    }
    let temp = tempfile::tempdir().unwrap();
    let app = App::open(
        AppPaths::new(temp.path()),
        AppOptions::new("matrix")
            .with_cores(CoreBinaries::default().with_overrides(Some(tun::BRIDGE_CORE.into())))
            .with_probe_url("http://198.51.100.20/health"),
    )
    .unwrap();
    if mode == TakeoverMode::SystemProxy {
        let mut inbound = app.settings().inbound;
        inbound.mixed_port = env::var("SINGPORT_MATRIX_PORT").unwrap().parse().unwrap();
        app.save_settings_and_apply(&[SettingsPatch {
            group: SettingsGroupId::Inbound,
            values: serde_json::to_value(inbound).unwrap(),
        }])
        .await
        .unwrap();
    }
    if mode == TakeoverMode::Tun {
        let mut routing = app.settings().routing;
        routing.dns_servers = format!(
            "https://{}/dns-query",
            env::var("SINGPORT_MATRIX_DOH").unwrap()
        );
        app.save_settings_and_apply(&[SettingsPatch {
            group: SettingsGroupId::Routing,
            values: serde_json::to_value(routing).unwrap(),
        }])
        .await
        .unwrap();
    }
    std::fs::write(
        app.paths().config_dir().join("pac-rules.json"),
        r#"[[["www.example.org"],["example.com","example.net"]]]"#,
    )
    .unwrap();
    let profile_id = app
        .import_text(&ImportRequest {
            text: format!(
                "socks://{}#matrix",
                env::var("SINGPORT_MATRIX_NODE").unwrap()
            ),
            subscription_id: None,
        })
        .unwrap()
        .report
        .added[0]
        .id;
    let name = RuleApplication::from_name;
    let path =
        |file: &str| RuleApplication::from_path(root.join(file).to_str().unwrap().to_owned());
    let save = |target: &str, action: &str, apps: &[RuleApplication]| {
        app.save_rule_targets(None, "domain", &[target.into()], action, apps)
            .unwrap()
    };
    app.save_rule_targets(
        None,
        "domain-suffix",
        &["example.org".into()],
        "direct",
        &[name("SpSuffix")],
    )
    .unwrap();
    let bundle_dir = root.join("Sp.app");
    let mut bundle = singport_app::inspect_rule_applications(&bundle_dir).unwrap()[0].clone();
    bundle.bundle = Some(bundle_dir.to_string_lossy().into_owned());
    save("*", "proxy", std::slice::from_ref(&bundle));
    save(
        "example.com",
        "direct",
        &[path("Sp.app/Contents/MacOS/SpMain")],
    );
    save(
        "example.org",
        "direct",
        &[path(
            "Sp.app/Contents/Helpers/Child.app/Contents/MacOS/SpChild",
        )],
    );
    save("*", "direct", &[name("SpMixed")]);
    let editing = save("old.test", "direct", &[path("SpMixed")]);
    app.save_rule_targets(
        Some(editing.last().unwrap().id),
        "domain",
        &["example.org".into()],
        "proxy",
        &[path("SpMixed")],
    )
    .unwrap();
    save("*", "proxy", &[path("SpReverse")]);
    save("example.com", "direct", &[name("SpReverse")]);
    save("www.example.org", "proxy", &[]);
    save("www.example.com", "direct", &[]);
    save("www.example.net", "direct", &[]);
    save("www.example.net", "proxy", &[]);
    save("*", "proxy", &[name("SpWildP")]);
    save("*", "direct", &[name("SpWildD")]);
    save("example.com", "direct", &[name("SpWildP")]);
    save("example.org", "proxy", &[name("SpWildD")]);
    save("example.org", "proxy", &[path("SpPath"), name("SpOther")]);
    save("example.com", "direct", &[name("SpName")]);
    save("example.net", "proxy", &[name("SpName")]);
    save("example.net", "direct", &[name("SpName")]);
    let disabled = save("example.org", "proxy", &[name("SpBase")]);
    app.set_rule_enabled(disabled.last().unwrap().id, false)
        .unwrap();
    let snapshot = app
        .connect(ConnectionRequest {
            profile_id,
            mode,
            policy: RoutingPolicy::Rule,
            allow_tun_global_fallback: false,
        })
        .await
        .unwrap();
    let conn = snapshot.connection;
    let port = conn.inbound_port.unwrap();
    let active = conn.policy == RoutingPolicy::Rule
        && match mode {
            TakeoverMode::Tun => conn.takeover_applied && !tun::network_cleared(),
            TakeoverMode::SystemProxy => {
                conn.takeover_applied
                    && proxy.capture().is_ok_and(|s| {
                        s.pointing_at(&singport_platform::ProxyEndpoint::new("127.0.0.1", port))
                    })
            }
            _ => true,
        };
    if active {
        std::fs::write(root.join("ready"), port.to_string()).unwrap();
        for _ in 0..600 {
            if root.join("stop").exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    app.disconnect().await.unwrap();
    assert_eq!(before, proxy.capture().unwrap());
    assert_eq!(tun_idle, tun::network_cleared());
    assert!(active && root.join("stop").exists());
}
