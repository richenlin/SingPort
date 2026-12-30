//! Local-only end-to-end fixture. No Internet or OS proxy writes.
#![cfg(unix)]

use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use singport_app::{App, AppOptions, ConnectionRequest, ImportRequest};
use singport_domain::CoreKind;
use singport_engine::{CoreBinaries, KernelProcess, LaunchSpec};
use singport_ipc::{ConnectionPhase, RoutingPolicy, TakeoverMode};
use singport_platform::{
    AppPaths, PlatformError, ProxyEndpoint, SystemProxy, SystemProxyState, TakeoverSnapshot,
    proxy::ProxyTarget,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Default)]
struct FixtureProxy {
    applies: AtomicUsize,
    restore_fails: AtomicBool,
}
impl SystemProxy for FixtureProxy {
    fn capture(&self) -> Result<SystemProxyState, PlatformError> {
        Ok(SystemProxyState::default())
    }
    fn apply(&self, target: &ProxyTarget) -> Result<TakeoverSnapshot, PlatformError> {
        assert_eq!(target.http, target.https);
        self.applies.fetch_add(1, Ordering::SeqCst);
        Ok(TakeoverSnapshot {
            services: Vec::new(),
            applied_endpoint: target.http.clone(),
            applied_pac: target.pac.clone(),
            applied_at_ms: 0,
            target: Some(target.clone()),
            native: None,
        })
    }
    fn restore(&self, _: &TakeoverSnapshot) -> Result<(), PlatformError> {
        if self.restore_fails.load(Ordering::SeqCst) {
            return Err(PlatformError::InvalidState("fixture restore failed".into()));
        }
        Ok(())
    }
    fn clear(&self, _: &ProxyEndpoint) -> Result<(), PlatformError> {
        Ok(())
    }
}

/// 本机受控“远端”：sing-box VLESS 入站（单用户、无 flow），路由规则用
/// `override_address`/`override_port` 把每条经节点的连接都重定向到 `redirect_port`。
async fn start_vless_remote(
    sing_box: &PathBuf,
    redirect_port: u16,
    wss_port: Option<u16>,
) -> (tempfile::TempDir, u16, uuid::Uuid, KernelProcess) {
    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let server_port = free.local_addr().unwrap().port();
    drop(free);
    let temp = tempfile::tempdir().unwrap();
    let id = uuid::Uuid::new_v4();
    let config = temp.path().join("server.json");
    std::fs::write(
        &config,
        serde_json::json!({
            "log": {"level": "debug", "timestamp": true},
            "inbounds":[{"type":"vless","tag":"vless-in","listen":"127.0.0.1",
                "listen_port":server_port,
                "users":[{"name":"u","uuid":id}]}],
            "outbounds":[{"type":"direct","tag":"direct"}],
            "route":{"rules":[{"inbound":["vless-in"],"port":4443,
                "override_address":"127.0.0.1","override_port":wss_port.unwrap_or(redirect_port),"outbound":"direct"},
                {"inbound":["vless-in"],
                "override_address":"127.0.0.1","override_port":redirect_port,
                "outbound":"direct"}],
                "final":"direct"}
        })
        .to_string(),
    )
    .unwrap();
    let mut server = KernelProcess::launch(&LaunchSpec::new(
        CoreKind::SingBox,
        sing_box,
        vec![
            "run".into(),
            "-c".into(),
            config.display().to_string(),
            "-D".into(),
            temp.path().display().to_string(),
        ],
        temp.path().join("server.log"),
    ))
    .await
    .unwrap();
    server
        .wait_ready(server_port, Duration::from_secs(8))
        .await
        .unwrap();
    (temp, server_port, id, server)
}

#[tokio::test]
#[ignore = "requires SINGPORT_TEST_SING_BOX pointing to a real binary"]
async fn verifies_vless_and_restores_previous_session_and_journal() {
    let binary = |name| PathBuf::from(std::env::var_os(name).expect(name));
    let sing_box = binary("SINGPORT_TEST_SING_BOX");
    let server_sing_box = std::env::var_os("SINGPORT_TEST_SERVER_SING_BOX")
        .map(PathBuf::from)
        .unwrap_or_else(|| sing_box.clone());
    let temp = tempfile::tempdir().unwrap();
    let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_port = backend.local_addr().unwrap().port();
    let wss_port = std::env::var("SINGPORT_TEST_WSS")
        .is_ok_and(|s| s == "1")
        .then(|| {
            std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port()
        });
    let hits = Arc::new(AtomicUsize::new(0));
    let backend_task = {
        let hits = hits.clone();
        tokio::spawn(async move {
            loop {
                let (mut socket, _) = backend.accept().await.unwrap();
                let hits = hits.clone();
                tokio::spawn(async move {
                    let mut buf = [0; 2048];
                    if socket.read(&mut buf).await.unwrap_or(0) > 0 {
                        hits.fetch_add(1, Ordering::SeqCst);
                        let _ = socket
                            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                });
            }
        })
    };
    let (_remote_dir, server_port, id, mut server) =
        start_vless_remote(&server_sing_box, backend_port, wss_port).await;

    let proxy = Arc::new(FixtureProxy::default());
    let paths = AppPaths::new(temp.path().join("client"));
    let options = AppOptions::new("test")
        .with_cores(CoreBinaries::default().with_overrides(Some(sing_box.clone())))
        .with_proxy(proxy.clone())
        .with_probe_url("http://198.51.100.20/health");
    let app = App::open(
        paths.clone(),
        options.clone().with_cores(CoreBinaries::default()),
    )
    .unwrap();
    let import = |link| {
        app.import_text(&ImportRequest {
            text: link,
            subscription_id: None,
        })
        .unwrap()
        .report
        .added[0]
            .id
    };
    let working = import(format!(
        "vless://{id}@127.0.0.1:{server_port}?encryption=none#working"
    ));
    let bad = import(format!(
        "vless://{}@127.0.0.1:{server_port}?encryption=none#bad",
        uuid::Uuid::new_v4()
    ));
    let request = ConnectionRequest {
        profile_id: working,
        allow_tun_global_fallback: false,
        mode: TakeoverMode::SystemProxy,
        policy: RoutingPolicy::Global,
    };
    let missing = app.connect(request.clone()).await.unwrap_err();
    assert_eq!(missing.code, "core_missing");
    assert_eq!(missing.required_core, Some(CoreKind::SingBox));
    assert_eq!(proxy.applies.load(Ordering::SeqCst), 0);
    std::fs::create_dir_all(paths.core_bin_dir()).unwrap();
    std::fs::copy(&sing_box, paths.core_bin_dir().join("sing-box")).unwrap();
    app.rescan_cores();
    let snapshot = app.retry().await.unwrap_or_else(|error| {
        panic!(
            "retry failed: {error:?}\napp logs: {:?}\nserver log: {}",
            app.tail_logs(20),
            std::fs::read_to_string(_remote_dir.path().join("server.log")).unwrap_or_default()
        );
    });
    assert_eq!(snapshot.connection.phase, ConnectionPhase::Connected);
    assert!(snapshot.connection.takeover_applied);
    assert!(hits.load(Ordering::SeqCst) > 0);
    assert!(paths.takeover_snapshot().exists());
    // Simulate an outstanding OS approval without invoking a privileged
    // installer. A switch must fail before stopping the working system proxy.
    let installing = app.tun_install_guard().await.unwrap();
    assert!(app.component_guard(true).await.is_err());
    let switching = app.connect(ConnectionRequest {
        mode: TakeoverMode::Tun,
        ..request.clone()
    });
    let err = tokio::time::timeout(Duration::from_secs(2), switching)
        .await
        .unwrap()
        .unwrap_err();
    assert!(err.detail.unwrap().contains("正在安装 TUN"));
    verify_traffic(&app, snapshot.connection.inbound_port.unwrap()).await;
    let current = app.snapshot().unwrap().connection;
    assert_eq!(current.mode, TakeoverMode::SystemProxy);
    assert_eq!(current.started_at, snapshot.connection.started_at);
    assert_eq!(current.inbound_port, snapshot.connection.inbound_port);
    assert_eq!(proxy.applies.load(Ordering::SeqCst), 1);
    drop(installing);

    assert!(app.switch(bad).await.is_err());
    assert_eq!(app.snapshot().unwrap().connection.profile_id, Some(working));
    assert_eq!(
        app.snapshot().unwrap().connection.phase,
        ConnectionPhase::Connected
    );
    assert_eq!(
        proxy.applies.load(Ordering::SeqCst),
        2,
        "unverified connection cannot take over"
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
    assert_eq!(problem.code, "port_in_use");
    assert_eq!(app.settings().inbound.mixed_port, 0);
    assert_eq!(
        app.snapshot().unwrap().connection.phase,
        ConnectionPhase::Connected
    );

    proxy.restore_fails.store(true, Ordering::SeqCst);
    assert!(app.disconnect().await.is_err());
    assert!(paths.takeover_snapshot().exists());
    drop(app);

    let app = App::open(paths.clone(), options).unwrap();
    assert_eq!(
        app.snapshot().unwrap().connection.phase,
        ConnectionPhase::Failed
    );
    assert!(paths.takeover_snapshot().exists());
    proxy.restore_fails.store(false, Ordering::SeqCst);
    assert_eq!(
        app.retry().await.unwrap().connection.phase,
        ConnectionPhase::Disconnected
    );
    assert!(!paths.takeover_snapshot().exists());

    let snapshot = app.connect(request.clone()).await.unwrap();
    assert_eq!(snapshot.connection.core, Some(CoreKind::SingBox));
    let journal: TakeoverSnapshot =
        serde_json::from_slice(&std::fs::read(paths.takeover_snapshot()).unwrap()).unwrap();
    let target = journal.target.unwrap();
    assert_eq!(
        target.http, target.socks,
        "sing-box serves HTTP and SOCKS on one mixed inbound"
    );
    assert_eq!(
        target.socks.unwrap().port,
        snapshot.connection.inbound_port.unwrap()
    );
    verify_traffic(&app, snapshot.connection.inbound_port.unwrap()).await;
    app.disconnect().await.unwrap();

    let manual = app
        .connect(ConnectionRequest {
            mode: TakeoverMode::Manual,
            ..request.clone()
        })
        .await
        .unwrap();
    assert!(!manual.connection.takeover_applied);
    let monitor = tokio::spawn(app.clone().run_monitor());
    tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            if let Some(health) = app.snapshot().unwrap().connection.health {
                assert_eq!(health.state, "healthy");
                assert_eq!(health.ingress, Some(true));
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap();
    if let Some(port) = wss_port {
        let mixed = manual.connection.inbound_port.unwrap();
        let wss = tokio::task::spawn_blocking(move || {
            std::process::Command::new("python3")
                .arg(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/tests/wss_loopback.py"
                ))
                .args([mixed.to_string(), port.to_string()])
                .status()
                .unwrap()
        });
        let mut observed = false;
        for _ in 0..60 {
            if wss.is_finished() {
                break;
            }
            let live = app.network_diagnostics(false).await;
            if live["routes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["outbound"] == "proxy")
            {
                observed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(wss.await.unwrap().success());
        assert!(observed, "the running kernel must report a proxy chain");
        assert_eq!(
            manual.connection.started_at,
            app.snapshot().unwrap().connection.started_at
        );
    }
    let report = app.network_diagnostics(true).await;
    assert_eq!(report["available"], true);
    assert_eq!(report["listener"], true);
    assert!(report["policyTest"].as_str().unwrap().ends_with(" ms"));
    assert!(!report["history"].to_string().contains("198.51.100"));
    assert!(!report["history"].to_string().contains(&id.to_string()));
    let mut advanced = app.settings().advanced;
    advanced.continuous_probe = false;
    let updated = app
        .save_settings_and_apply(&[singport_ipc::SettingsPatch {
            group: singport_ipc::SettingsGroupId::Advanced,
            values: serde_json::to_value(&advanced).unwrap(),
        }])
        .await
        .unwrap();
    assert_eq!(manual.connection.started_at, updated.connection.started_at);
    tokio::time::sleep(Duration::from_millis(2300)).await;
    assert_eq!(
        app.snapshot().unwrap().connection.health.unwrap().state,
        "disabled"
    );
    monitor.abort();
    let _ = monitor.await;
    advanced.continuous_probe = true;
    app.save_settings_and_apply(&[singport_ipc::SettingsPatch {
        group: singport_ipc::SettingsGroupId::Advanced,
        values: serde_json::to_value(advanced).unwrap(),
    }])
    .await
    .unwrap();
    app.disconnect().await.unwrap();
    if let Ok(address) = std::env::var("SINGPORT_TEST_LAN_BIND") {
        let mut inbound = app.settings().inbound;
        inbound.allow_lan = true;
        inbound.lan_bind = address;
        app.save_settings_and_apply(&[singport_ipc::SettingsPatch {
            group: singport_ipc::SettingsGroupId::Inbound,
            values: serde_json::to_value(&inbound).unwrap(),
        }])
        .await
        .unwrap();
        let snapshot = app
            .connect(ConnectionRequest {
                mode: TakeoverMode::Manual,
                ..request.clone()
            })
            .await
            .unwrap();
        let lan = snapshot.connection.lan.as_ref().unwrap();
        assert_ne!(snapshot.connection.inbound_port, Some(lan.socks_port));
        let credentials = app.reveal_lan_credentials().unwrap();
        let user = credentials["username"].as_str().unwrap();
        let password = credentials["password"].as_str().unwrap();
        assert!(!serde_json::to_string(&snapshot).unwrap().contains(password));
        assert!(
            !paths
                .core_config(snapshot.connection.core.unwrap().as_str())
                .exists()
        );
        let addr = (lan.address, lan.http_port);
        assert_eq!(lan_http(addr, None).await, 407);
        assert_eq!(lan_http(addr, Some((user, "wrong"))).await, 407);
        assert_eq!(lan_http(addr, Some((user, password))).await, 204);
        let mut socks = tokio::net::TcpStream::connect((lan.address, lan.socks_port))
            .await
            .unwrap();
        socks.write_all(&[5, 1, 0]).await.unwrap();
        let mut selection = [0; 2];
        socks.read_exact(&mut selection).await.unwrap();
        assert_eq!(
            selection,
            [5, 255],
            "unauthenticated SOCKS must be rejected"
        );
        let mut socks = tokio::net::TcpStream::connect((lan.address, lan.socks_port))
            .await
            .unwrap();
        socks.write_all(&[5, 1, 2]).await.unwrap();
        socks.read_exact(&mut selection).await.unwrap();
        assert_eq!(selection, [5, 2]);
        let mut auth = vec![1, user.len() as u8];
        auth.extend(user.as_bytes());
        auth.push(password.len() as u8);
        auth.extend(password.as_bytes());
        socks.write_all(&auth).await.unwrap();
        socks.read_exact(&mut selection).await.unwrap();
        assert_eq!(selection, [1, 0]);
        drop(socks);
        app.disconnect().await.unwrap();
        assert!(app.reveal_lan_credentials().is_err());
        assert!(tokio::net::TcpStream::connect(addr).await.is_err());
    }
    // Exercise the owning session path with legacy flags enabled: PAC
    // simplification must never be followed by hidden ads/Geo routes.
    app.save_settings_and_apply(&[singport_ipc::SettingsPatch {
        group: singport_ipc::SettingsGroupId::Routing,
        values: {
            let mut v = serde_json::to_value(app.settings().routing).unwrap();
            v["ruleSetEnabled"] = true.into();
            v["blockAds"] = true.into();
            v
        },
    }])
    .await
    .unwrap();
    app.add_rule("ip-cidr", "198.51.100.20/32", "proxy")
        .unwrap();
    std::fs::write(
        paths.config_dir().join("pac-rules.json"),
        r#"[[["example.com"],[]]]"#,
    )
    .unwrap();
    {
        let snapshot = app
            .connect(ConnectionRequest {
                mode: TakeoverMode::Pac,
                policy: RoutingPolicy::Rule,
                ..request.clone()
            })
            .await
            .unwrap();
        assert_eq!(snapshot.connection.mode, TakeoverMode::SystemProxy);
        let journal: TakeoverSnapshot =
            serde_json::from_slice(&std::fs::read(paths.takeover_snapshot()).unwrap()).unwrap();
        let target = journal.target.unwrap();
        assert!(target.bypass.is_empty());
        assert!(target.pac.is_none());
        let config: serde_json::Value = serde_json::from_slice(
            &std::fs::read(paths.core_config(snapshot.connection.core.unwrap().as_str())).unwrap(),
        )
        .unwrap();
        let route = &config["route"];
        assert!(route["rule_set"].is_null());
        let rules = route["rules"].as_array().unwrap();
        assert!(rules.iter().all(|r| r.get("domain").is_none()
            && r.get("rule_set").is_none()
            && r.get("action").and_then(|a| a.as_str()) != Some("reject")));
        assert!(
            rules
                .iter()
                .any(|r| r.get("ip").or_else(|| r.get("ip_cidr")).is_some())
        );
        // Rule mode owes one non-blocking node probe; it reports the node,
        // not where the rules would send a request.
        let snapshot = loop {
            let snapshot = app.snapshot().unwrap();
            if snapshot.connection.node_probe.is_some() {
                break snapshot;
            }
            app.poll_traffic().await.expect("kernel traffic API");
            tokio::time::sleep(Duration::from_millis(200)).await;
        };
        let probe = snapshot.connection.node_probe.unwrap();
        assert_eq!(probe.status, singport_ipc::NodeProbeStatus::Ok, "{probe:?}");
        assert!(probe.latency_ms.is_some());
        app.disconnect().await.unwrap();
    }
    server.stop(Duration::from_secs(5)).await.unwrap();
    backend_task.abort();
}

async fn verify_traffic(app: &App, http_port: u16) {
    let before = app.poll_traffic().await.expect("kernel traffic API");
    let request_target = (std::net::Ipv4Addr::LOCALHOST, http_port);
    assert_eq!(lan_http(request_target, None).await, 204);
    let after = app
        .poll_traffic()
        .await
        .expect("traffic after closed request");
    assert!(after.down_bps > 0 && after.up_bps > 0, "{after:?}");
    assert!(
        after.total_down_bytes > before.total_down_bytes,
        "{after:?}"
    );
    assert!(after.total_up_bytes > before.total_up_bytes, "{after:?}");
    assert_eq!(
        app.traffic_totals(),
        (after.total_down_bytes, after.total_up_bytes)
    );
    let snapshot = app.snapshot().unwrap().traffic;
    assert_eq!(snapshot.total_down_bytes, after.total_down_bytes);
    assert_eq!(snapshot.total_up_bytes, after.total_up_bytes);
    assert!(snapshot.samples.last().unwrap().down_bps > 0);
}

async fn lan_http(address: (std::net::Ipv4Addr, u16), auth: Option<(&str, &str)>) -> u16 {
    use tokio::io::AsyncBufReadExt;
    let mut socket = tokio::net::TcpStream::connect(address).await.unwrap();
    let auth = auth
        .map(|(user, password)| {
            let data = format!("{user}:{password}");
            format!(
                "Proxy-Authorization: Basic {}\r\n",
                singport_domain::base64::encode(data.as_bytes())
            )
        })
        .unwrap_or_default();
    socket.write_all(format!("GET http://198.51.100.20/health HTTP/1.1\r\nHost: 198.51.100.20\r\n{auth}Connection: close\r\n\r\n").as_bytes()).await.unwrap();
    let mut line = String::new();
    tokio::time::timeout(
        Duration::from_secs(5),
        tokio::io::BufReader::new(socket).read_line(&mut line),
    )
    .await
    .unwrap()
    .unwrap();
    line.split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("missing proxy HTTP status: {line:?}"))
}
