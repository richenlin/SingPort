//! Windows 本机验收夹具：真实原生内核 + 本地隔离服务，验证 CONFIG 与 FLOW。
//!
//! 与 `real_connection.rs`（Unix 专用）的区别：这里只在上海 Windows 上跑，使用真实
//! `sing-box-*.exe`，不写系统代理（用 `FixtureProxy` 记录接管调用），也不访问外网：
//! 探测 URL 与业务请求都经 sing-box 的 `override_address`/`override_port` 落到本机后端。
//! 本机“远端”也是 sing-box：一个 VLESS 入站加一条路由规则把所有流量重定向到后端。
//!
//! 运行（普通用户即可，无需管理员）：
//! ```powershell
//! $env:SINGPORT_TEST_SING_BOX = 'C:\Users\<u>\AppData\Local\Singport\singport-core-sing-box.exe'
//! cargo test -p singport-app --locked --test windows_loopback_flow -- --ignored --skip windows_system_proxy
//! ```
//! The windows_system_proxy case requires SINGPORT_TEST_WININET=1 and changes
//! the current account's proxy. Run it separately on an isolated account.
#![cfg(windows)]

use std::{
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use singport_app::{App, AppOptions, ConnectionRequest, ImportRequest};
use singport_domain::CoreKind;
use singport_engine::{CoreBinaries, KernelProcess, LaunchSpec};
use singport_ipc::{
    ConnectionPhase, LogLevel, RoutingPolicy, SettingsGroupId, SettingsPatch, TakeoverMode,
};
use singport_platform::{
    AppPaths, PlatformError, ProxyEndpoint, SystemProxy, SystemProxyState, TakeoverSnapshot,
    proxy::ProxyTarget,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

// Two independent app instances may preflight the same automatic port.
static SESSION: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
/// 只记录接管调用，绝不写真实系统代理。
#[derive(Default)]
struct FixtureProxy {
    applies: AtomicUsize,
}

impl SystemProxy for FixtureProxy {
    fn capture(&self) -> Result<SystemProxyState, PlatformError> {
        Ok(SystemProxyState::default())
    }
    fn apply(&self, target: &ProxyTarget) -> Result<TakeoverSnapshot, PlatformError> {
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
        Ok(())
    }
    fn clear(&self, _: &ProxyEndpoint) -> Result<(), PlatformError> {
        Ok(())
    }
}

fn core_path(name: &str) -> PathBuf {
    let value = std::env::var_os(name).unwrap_or_else(|| panic!("缺少环境变量 {name}"));
    let path = PathBuf::from(value);
    assert!(
        path.is_file(),
        "{name} 指向的文件不存在: {}",
        path.display()
    );
    path
}

/// 通过本机 HTTP 代理入口请求受控目标，返回状态码。
async fn http_via_proxy(port: u16) -> u16 {
    use tokio::io::AsyncBufReadExt;
    let mut socket = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    socket
        .write_all(
            b"GET http://198.51.100.20/health HTTP/1.1\r\nHost: 198.51.100.20\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    let mut line = String::new();
    tokio::time::timeout(
        Duration::from_secs(10),
        tokio::io::BufReader::new(socket).read_line(&mut line),
    )
    .await
    .unwrap_or_else(|_| panic!("代理入口 {port} 10 秒内无响应"))
    .unwrap();
    line.split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or_else(|| panic!("缺少代理 HTTP 状态行: {line:?}"))
}

async fn verify_flow(app: &App, http_port: u16) -> (u64, u64) {
    let before = app.poll_traffic().await.expect("内核流量统计接口");
    assert_eq!(http_via_proxy(http_port).await, 204, "经代理的真实请求");
    let after = app.poll_traffic().await.expect("请求后流量");
    assert!(
        after.total_down_bytes > before.total_down_bytes
            && after.total_up_bytes > before.total_up_bytes,
        "流经内核的字节未累计: before={before:?} after={after:?}"
    );
    (after.total_down_bytes, after.total_up_bytes)
}

/// 本机受控“远端”：sing-box VLESS 入站（单用户、无 flow），路由规则用
/// `override_address`/`override_port` 把每条经节点的连接都重定向到 `redirect_port`，
/// 所以经节点的请求必然落在指定服务上。
async fn start_vless_remote(
    sing_box: &Path,
    redirect_port: u16,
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
            "route":{"rules":[{"inbound":["vless-in"],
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
        .wait_ready(server_port, Duration::from_secs(15))
        .await
        .unwrap();
    (temp, server_port, id, server)
}

/// 本机后端：固定返回 204，用于证明请求确实穿过了代理链路。
#[tokio::test]
#[ignore = "requires SINGPORT_TEST_SING_BOX pointing to a real binary"]
async fn first_rule_connection_retries_then_applies_and_reuses_pac_without_user_rules() {
    let _session = SESSION.lock().await;
    let sing_box = core_path("SINGPORT_TEST_SING_BOX");
    let temp = tempfile::tempdir().unwrap();
    let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (_remote, port, id, mut server) =
        start_vless_remote(&sing_box, backend.local_addr().unwrap().port()).await;
    let downloads = Arc::new(AtomicUsize::new(0));
    let attempts = downloads.clone();
    let task = tokio::spawn(async move {
        loop {
            let (mut socket, _) = backend.accept().await.unwrap();
            let attempts = attempts.clone();
            tokio::spawn(async move {
                let mut buf = [0; 4096];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let response = if buf[..n].starts_with(b"GET /pac ") {
                    if attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                        "HTTP/1.1 503 Unavailable\r\nConnection: close\r\n\r\n"
                    } else {
                        "HTTP/1.1 200 OK\r\nContent-Length: 74\r\nConnection: close\r\n\r\nvar rules = [[[],[\"google.com\",\"google.com.hk\",\"download-only.invalid\"]]];"
                    }
                } else {
                    "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"
                };
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    let paths = AppPaths::new(temp.path().join("client"));
    let cache = paths.config_dir().join("pac-rules.json");
    let app = App::open(
        paths.clone(),
        AppOptions::new("test")
            .with_cores(CoreBinaries::default().with_overrides(Some(sing_box.clone())))
            .with_proxy(Arc::new(FixtureProxy::default()))
            .with_probe_url("http://198.51.100.20/health"),
    )
    .unwrap();
    let mut source = app.settings().subscription;
    source.update_on_start = true;
    source.interval_hours = 2;
    source.pac_url = "http://fixture.invalid/pac".into();
    app.save_settings_and_apply(&[SettingsPatch {
        group: SettingsGroupId::Subscription,
        values: serde_json::to_value(source).unwrap(),
    }])
    .await
    .unwrap();
    let profile_id = app
        .import_text(&ImportRequest {
            text: format!("vless://{id}@127.0.0.1:{port}?encryption=none#working"),
            subscription_id: None,
        })
        .unwrap()
        .report
        .added[0]
        .id;
    assert!(app.rules().unwrap().is_empty());
    for (index, expected) in [1, 2, 2].into_iter().enumerate() {
        let state = app
            .connect(ConnectionRequest {
                profile_id,
                mode: TakeoverMode::SystemProxy,
                policy: RoutingPolicy::Rule,
                allow_tun_global_fallback: false,
            })
            .await
            .unwrap()
            .connection;
        assert_eq!(
            downloads.load(Ordering::SeqCst),
            expected,
            "{:?}",
            state.routing_warnings
        );
        assert_eq!(cache.exists(), index > 0, "{:?}", state.routing_warnings);
        assert_eq!(
            state.routing_warnings.iter().any(|w| w.contains("Google")),
            index == 0
        );
        let client = reqwest::Client::builder()
            .proxy(
                reqwest::Proxy::all(format!("http://127.0.0.1:{}", state.inbound_port.unwrap()))
                    .unwrap(),
            )
            .timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let config: serde_json::Value =
            serde_json::from_slice(&std::fs::read(paths.core_config("sing-box")).unwrap()).unwrap();
        assert_eq!(config["route"]["auto_detect_interface"], false);
        // Optional live check through the same listener. A real Tailscale
        // HTTP endpoint must return 200, unlike the mock proxy's 204.
        if let Ok(peer) = std::env::var("SINGPORT_TEST_TAILSCALE_HTTP") {
            let addr: std::net::SocketAddrV4 = peer.parse().unwrap();
            assert_eq!(
                u32::from(*addr.ip()) >> 22,
                u32::from(std::net::Ipv4Addr::new(100, 64, 0, 0)) >> 22
            );
            let response = client.get(format!("http://{addr}/")).send().await.unwrap();
            assert_eq!(response.status(), 200, "Tailscale direct route");
        }
        let mut hosts = vec!["www.google.com", "www.google.com.hk"];
        if index > 0 {
            hosts.push("download-only.invalid");
        }
        for host in hosts {
            let response = client.get(format!("http://{host}/")).send().await.unwrap();
            assert_eq!(response.status(), 204, "{host}");
        }
        app.disconnect().await.unwrap();
    }
    // A first global connection primes the cache too. Direct never downloads.
    std::fs::remove_file(&cache).unwrap();
    for (policy, expected) in [
        (RoutingPolicy::Direct, 2),
        (RoutingPolicy::Global, 3),
        (RoutingPolicy::Rule, 3),
    ] {
        app.connect(ConnectionRequest {
            profile_id,
            mode: TakeoverMode::SystemProxy,
            policy,
            allow_tun_global_fallback: false,
        })
        .await
        .unwrap();
        assert_eq!(downloads.load(Ordering::SeqCst), expected);
        assert_eq!(cache.exists(), policy != RoutingPolicy::Direct);
        assert!(!app.refresh_due_pac().await.unwrap());
        app.disconnect().await.unwrap();
    }
    // Restart with a fresh cache and startup refresh enabled. No download
    // until the first proxy connection, then only once per launch.
    drop(app);
    let app = App::open(
        paths,
        AppOptions::new("test")
            .with_cores(CoreBinaries::default().with_overrides(Some(sing_box)))
            .with_proxy(Arc::new(FixtureProxy::default()))
            .with_probe_url("http://198.51.100.20/health"),
    )
    .unwrap();
    assert!(!app.refresh_due_pac().await.unwrap());
    assert_eq!(downloads.load(Ordering::SeqCst), 3);
    for (policy, expected) in [
        (RoutingPolicy::Direct, 3),
        (RoutingPolicy::Rule, 4),
        (RoutingPolicy::Global, 5),
    ] {
        app.connect(ConnectionRequest {
            profile_id,
            mode: TakeoverMode::SystemProxy,
            policy,
            allow_tun_global_fallback: false,
        })
        .await
        .unwrap();
        assert_eq!(downloads.load(Ordering::SeqCst), expected);
        assert!(!app.refresh_due_pac().await.unwrap());
        if policy != RoutingPolicy::Direct {
            let age = |seconds| {
                std::fs::File::options()
                    .write(true)
                    .open(&cache)
                    .unwrap()
                    .set_modified(std::time::SystemTime::now() - Duration::from_secs(seconds))
                    .unwrap()
            };
            age(3600);
            assert!(!app.refresh_due_pac().await.unwrap());
            age(7201);
            assert!(app.refresh_due_pac().await.unwrap());
            assert!(!app.refresh_due_pac().await.unwrap());
            assert_eq!(downloads.load(Ordering::SeqCst), expected + 1);
        }
        app.disconnect().await.unwrap();
    }
    server.stop(Duration::from_secs(5)).await.unwrap();
    task.abort();
}

#[tokio::test]
#[ignore = "requires the release sing-box binary in SINGPORT_TEST_SING_BOX"]
async fn windows_loopback_vmess_quic_tls_forwards_real_http() {
    let _session = SESSION.lock().await;
    let sing_box = core_path("SINGPORT_TEST_SING_BOX");
    let temp = tempfile::tempdir().unwrap();
    let (backend, hits) = counting_backend().await;
    let keys = std::process::Command::new(&sing_box)
        .args(["generate", "tls-keypair", "localhost"])
        .output()
        .unwrap();
    assert!(keys.status.success());
    let pem = String::from_utf8(keys.stdout).unwrap();
    let (key, cert) = pem.split_once("-----BEGIN CERTIFICATE-----").unwrap();
    let id = uuid::Uuid::new_v4();
    let port = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let config = temp.path().join("server.json");
    std::fs::write(&config, serde_json::json!({
        "inbounds":[{"type":"vmess","listen":"127.0.0.1","listen_port":port,
            "users":[{"uuid":id}], "transport":{"type":"quic"},
            "tls":{"enabled":true,"key":key,"certificate":format!("-----BEGIN CERTIFICATE-----{cert}")}}],
        "outbounds":[{"type":"direct","tag":"direct"}],
        "route":{"rules":[{"network":"tcp","override_address":"127.0.0.1",
            "override_port":backend,"outbound":"direct"}]}
    }).to_string()).unwrap();
    let mut server = KernelProcess::launch(&LaunchSpec::new(
        CoreKind::SingBox,
        &sing_box,
        vec!["run".into(), "-c".into(), config.display().to_string()],
        temp.path().join("server.log"),
    ))
    .await
    .unwrap();
    let app = App::open(
        AppPaths::new(temp.path().join("client")),
        AppOptions::new("test")
            .with_cores(CoreBinaries::default().with_overrides(Some(sing_box)))
            .with_proxy(Arc::new(FixtureProxy::default()))
            .with_probe_url("http://198.51.100.20/health"),
    )
    .unwrap();
    // The disposable loopback certificate is self-signed.
    let profile_id = app
        .import_text(&ImportRequest {
            text: format!(
                "vmess://{id}@127.0.0.1:{port}?type=quic&security=tls&sni=localhost&allowInsecure=1"
            ),
            subscription_id: None,
        })
        .unwrap()
        .report
        .added[0]
        .id;
    let connected = app
        .connect(ConnectionRequest {
            allow_tun_global_fallback: false,
            profile_id,
            mode: TakeoverMode::Manual,
            policy: RoutingPolicy::Global,
        })
        .await
        .unwrap();
    let before = hits.load(Ordering::SeqCst);
    verify_flow(&app, connected.connection.inbound_port.unwrap()).await;
    assert!(hits.load(Ordering::SeqCst) > before);
    app.disconnect().await.unwrap();
    server.stop(Duration::from_secs(5)).await.unwrap();
}

#[tokio::test]
#[ignore = "requires the release sing-box binary in SINGPORT_TEST_SING_BOX"]
async fn hysteria2_connection_failures_report_the_actual_cause() {
    let _session = SESSION.lock().await;
    let core = core_path("SINGPORT_TEST_SING_BOX");
    let temp = tempfile::tempdir().unwrap();
    let keys = std::process::Command::new(&core)
        .args(["generate", "tls-keypair", "fixture.invalid"])
        .output()
        .unwrap();
    let pem = String::from_utf8(keys.stdout).unwrap();
    let (key, cert) = pem.split_once("-----BEGIN CERTIFICATE-----").unwrap();
    let blackhole = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let silent = blackhole.local_addr().unwrap().port();
    let port = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let file = temp.path().join("remote.json");
    std::fs::write(&file,serde_json::json!({
        "inbounds":[{"type":"hysteria2","listen":"127.0.0.1","listen_port":port,
            "users":[{"password":"fixture-only"}],
            "tls":{"enabled":true,"key":key,"certificate":format!("-----BEGIN CERTIFICATE-----{cert}")}}],
        "outbounds":[{"type":"block"}]
    }).to_string()).unwrap();
    let mut server = KernelProcess::launch(&LaunchSpec::new(
        CoreKind::SingBox,
        &core,
        vec!["run".into(), "-c".into(), file.display().to_string()],
        temp.path().join("remote.log"),
    ))
    .await
    .unwrap();
    let app = App::open(
        AppPaths::new(temp.path().join("client")),
        AppOptions::new("test")
            .with_cores(CoreBinaries::default().with_overrides(Some(core)))
            .with_proxy(Arc::new(FixtureProxy::default()))
            .with_probe_url("https://fixture.invalid/health"),
    )
    .unwrap();
    let mut source = app.settings().subscription;
    source.pac_url = "https://fixture.invalid/pac".into();
    app.save_settings_and_apply(&[SettingsPatch {
        group: SettingsGroupId::Subscription,
        values: serde_json::to_value(source).unwrap(),
    }])
    .await
    .unwrap();
    // Deliberately wrong credentials. Only the isolated auth case trusts the test peer.
    for (remote, insecure, reason) in [
        (port, 0, "证书不受信任"),
        (port, 1, "节点认证失败"),
        (silent, 0, "UDP 节点探测超时"),
    ] {
        let id=app.import_text(&ImportRequest{text:format!("hysteria2://wrong-secret@127.0.0.1:{remote}/?insecure={insecure}&sni=fixture.invalid#sample"),subscription_id:None}).unwrap().report.added[0].id;
        let request = |policy| ConnectionRequest {
            profile_id: id,
            mode: TakeoverMode::Manual,
            policy,
            allow_tun_global_fallback: false,
        };
        let error = app
            .connect(request(RoutingPolicy::Global))
            .await
            .unwrap_err();
        let detail = error.detail.unwrap();
        assert!(detail.contains(reason), "{detail}");
        assert!(!detail.contains("wrong-secret"));
        if remote == port && insecure == 0 {
            let connected = app
                .connect(request(RoutingPolicy::Rule))
                .await
                .unwrap()
                .connection;
            assert!(
                connected
                    .routing_warnings
                    .iter()
                    .any(|w| w.contains(reason)),
                "{:?}",
                connected.routing_warnings
            );
            app.poll_traffic().await.unwrap();
            let state = app.snapshot().unwrap().connection;
            assert_eq!(state.phase, ConnectionPhase::Connected);
            assert!(state.node_probe.unwrap().detail.unwrap().contains(reason));
            app.disconnect().await.unwrap();
        }
    }
    server.stop(Duration::from_secs(5)).await.unwrap();
}

async fn counting_backend() -> (u16, Arc<AtomicUsize>) {
    let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_port = backend.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let backend_hits = hits.clone();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = backend.accept().await.unwrap();
            let hits = backend_hits.clone();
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
    });
    (backend_port, hits)
}

#[tokio::test]
#[ignore = "使用本机真实内核起本地服务；设置 SINGPORT_TEST_SING_BOX 后显式运行"]
async fn windows_loopback_vless_flows_through_sing_box() {
    let _session = SESSION.lock().await;
    let sing_box = core_path("SINGPORT_TEST_SING_BOX");
    let temp = tempfile::tempdir().unwrap();
    let (backend_port, hits) = counting_backend().await;

    // 受控"远端"：本机 sing-box 提供 VLESS 入站，重定向到后端。
    let (_remote_dir, server_port, id, mut server) =
        start_vless_remote(&sing_box, backend_port).await;
    let server_log = _remote_dir.path().join("server.log");

    let proxy = Arc::new(FixtureProxy::default());
    let paths = AppPaths::new(temp.path().join("client"));
    let options = AppOptions::new("0.1.0")
        .with_cores(CoreBinaries::default())
        .with_proxy(proxy.clone())
        .with_probe_url("http://198.51.100.20/health");
    let app = App::open(paths.clone(), options.clone()).unwrap();
    let import = |link: String| {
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
        "vless://{id}@127.0.0.1:{server_port}?type=tcp&security=none#loopback-vless"
    ));
    let bad = import(format!(
        "vless://{}@127.0.0.1:{server_port}?type=tcp&security=none#loopback-bad-uuid",
        uuid::Uuid::new_v4()
    ));

    let request = ConnectionRequest {
        allow_tun_global_fallback: false,
        profile_id: working,
        mode: TakeoverMode::Manual,
        policy: RoutingPolicy::Global,
    };

    // 1) 没有内核时必须明确失败，且不声称接管。
    let missing = app.connect(request.clone()).await.unwrap_err();
    assert_eq!(missing.code, "core_missing");
    assert_eq!(missing.required_core, Some(CoreKind::SingBox));
    assert_eq!(proxy.applies.load(Ordering::SeqCst), 0);
    let after_missing = app.snapshot().unwrap().connection;
    // 产品语义：失败连接进入 Failed 阶段（不是 Disconnected），且未接管、无入站端口。
    assert_eq!(after_missing.phase, ConnectionPhase::Failed);
    assert!(!after_missing.takeover_applied);
    assert_eq!(after_missing.inbound_port, None);

    // 2) sing-box 真实转发。
    // 先放入数据目录的内核目录再重扫描，最后显式指定路径（rescan 会重置路径覆盖）。
    std::fs::create_dir_all(paths.core_bin_dir()).unwrap();
    std::fs::copy(&sing_box, paths.core_bin_dir().join("sing-box.exe")).unwrap();
    app.rescan_cores();
    app.set_core_path(CoreKind::SingBox, Some(sing_box.clone()));
    let connected = app.retry().await.unwrap_or_else(|error| {
        panic!(
            "sing-box 连接失败: {error:?}\n应用日志: {:?}\n服务端日志: {}",
            app.tail_logs(30),
            std::fs::read_to_string(&server_log).unwrap_or_default()
        );
    });
    assert_eq!(connected.connection.phase, ConnectionPhase::Connected);
    assert_eq!(connected.connection.core, Some(CoreKind::SingBox));
    assert!(hits.load(Ordering::SeqCst) > 0, "连接探测必须真实到达后端");
    let inbound = connected.connection.inbound_port.expect("入站端口");
    let _totals = verify_flow(&app, inbound).await;

    // A failed native check must leave the process, ports and config intact.
    let config = paths.core_config("sing-box");
    let before = std::fs::read(&config).unwrap();
    let manual: serde_json::Value = serde_json::from_slice(&before).unwrap();
    assert_eq!(manual["route"]["auto_detect_interface"], false);
    std::fs::create_dir_all(paths.rule_sets_dir()).unwrap();
    std::fs::write(paths.rule_sets_dir().join("geoip-invalid.srs"), b"invalid").unwrap();
    let invalid = app.add_rule("geo-ip", "invalid", "block").unwrap()[0].id;
    let error = app
        .set_policy(RoutingPolicy::Rule)
        .await
        .expect_err("invalid srs");
    assert_eq!(error.code, "config_invalid", "{error:?}");
    let retained = app.snapshot().unwrap().connection;
    assert_eq!(retained.started_at, connected.connection.started_at);
    assert_eq!(retained.inbound_port, Some(inbound));
    assert_eq!(retained.policy, RoutingPolicy::Global);
    assert_eq!(std::fs::read(&config).unwrap(), before);
    assert_eq!(http_via_proxy(inbound).await, 204);
    assert!(
        !std::fs::read_dir(paths.runtime_dir())
            .unwrap()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().starts_with("candidate-"))
    );
    app.remove_rule(invalid).unwrap();

    // 3) 切换到一个不可用节点必须失败并保留原会话。
    assert!(app.switch(bad).await.is_err(), "坏节点不应切换成功");
    let after_bad = app.snapshot().unwrap().connection;
    assert_eq!(after_bad.phase, ConnectionPhase::Connected);
    assert_eq!(after_bad.profile_id, Some(working));
    assert_eq!(http_via_proxy(inbound).await, 204);
    check_policy_matrix(&app, working, TakeoverMode::Manual, None).await;
    assert_eq!(proxy.applies.load(Ordering::SeqCst), 0);
    // Exercise cross-mode rollback without writing WinINet.
    app.set_mode(TakeoverMode::SystemProxy).await.unwrap();
    check_policy_matrix(&app, working, TakeoverMode::SystemProxy, None).await;
    assert!(app.switch(bad).await.is_err());
    let restored = app.snapshot().unwrap().connection;
    assert_eq!(restored.mode, TakeoverMode::SystemProxy);
    assert_eq!(restored.profile_id, Some(working));
    assert!(restored.takeover_applied && paths.takeover_snapshot().exists());
    assert_eq!(http_via_proxy(restored.inbound_port.unwrap()).await, 204);
    let manual = app.set_mode(TakeoverMode::Manual).await.unwrap().connection;
    assert!(!manual.takeover_applied && !paths.takeover_snapshot().exists());
    let inbound = manual.inbound_port.unwrap();
    let applies = proxy.applies.load(Ordering::SeqCst);
    assert!(applies > 0);

    // 4) 断开后端口释放。
    app.disconnect().await.unwrap();
    assert_eq!(
        app.snapshot().unwrap().connection.phase,
        ConnectionPhase::Disconnected
    );
    assert!(
        tokio::net::TcpStream::connect(("127.0.0.1", inbound))
            .await
            .is_err(),
        "断开后入站端口应释放"
    );

    // 手动模式从不调用系统代理接管。
    assert_eq!(
        proxy.applies.load(Ordering::SeqCst),
        applies,
        "manual 模式不得写系统代理"
    );
    server.stop(Duration::from_secs(5)).await.unwrap();
}

/// Simulate the gateway SOCKS handoff without changing routes or loading Wintun.
#[tokio::test]
#[ignore = "requires the local release sing-box and Windows curl"]
async fn authenticated_gateway_and_user_inbound_make_one_decision_each() {
    use singport_config::{
        ApiPlan, CustomRule, InboundPlan, RoutingMode, RuleAction, RuleKind, SessionPlan,
    };
    let sing_box = core_path("SINGPORT_TEST_SING_BOX");
    let proxy = marker_backend(PROXY).await;
    let direct = marker_backend(DIRECT).await;
    let (temp, server_port, id, mut server) = start_vless_remote(&sing_box, proxy).await;
    let listeners = [(); 4].map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
    let [mixed, bridge, api, lan] = listeners.each_ref().map(|l| l.local_addr().unwrap().port());
    let password = uuid::Uuid::new_v4().simple().to_string();
    let plan = SessionPlan {
        profile: singport_domain::Profile::new(
            "local",
            "127.0.0.1",
            server_port,
            singport_domain::Protocol::Vless {
                id,
                flow: None,
                encryption: None,
            },
        ),
        inbound: InboundPlan {
            listen: "127.0.0.1".into(),
            port: mixed,
            lan: Some(singport_config::LanInboundPlan {
                address: "192.168.1.10".parse().unwrap(),
                http_port: lan,
                socks_port: lan,
                password: "l".repeat(32),
            }),
            probe: None,
            forwards: Vec::new(),
            bridge: Some((bridge, password.clone())),
        },
        api: ApiPlan {
            port: api,
            secret: uuid::Uuid::new_v4().to_string(),
        },
        policy: RoutingMode::Rule,
        tun: None,
        external_tun: true,
        tailscale_routes: singport_platform::tun::tailscale_routes(),
        dns: Default::default(),
        rules: vec![
            CustomRule {
                kind: RuleKind::Domain,
                value: "proxied.test".into(),
                action: RuleAction::Proxy,
                applications: vec![],
                process_names: vec![],
            },
            CustomRule {
                kind: RuleKind::Domain,
                value: "blocked.test".into(),
                action: RuleAction::Block,
                applications: vec![],
                process_names: vec![],
            },
        ],
        custom_rules_first: true,
        rule_sets: vec![],
        sniffing: true,
        tcp_fast_open: false,
        mux: None,
        log_level: "warn".into(),
        block_ads: false,
        lan_direct: true,
        data_dir: temp.path().display().to_string(),
    };
    let config = temp.path().join("node.json");
    // Test the authenticated LAN listener without exposing it to the LAN.
    let mut emitted: serde_json::Value =
        serde_json::from_str(&singport_config::emit(&plan).unwrap().body).unwrap();
    let lan_in = emitted["inbounds"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|i| i["tag"] == "lan-in")
        .unwrap();
    assert_eq!(lan_in["listen"], "192.168.1.10");
    lan_in["listen"] = serde_json::json!("127.0.0.1");
    std::fs::write(&config, emitted.to_string()).unwrap();
    drop(listeners);
    let mut client = KernelProcess::launch(&LaunchSpec::new(
        CoreKind::SingBox,
        &sing_box,
        vec!["run".into(), "-c".into(), config.display().to_string()],
        temp.path().join("node.log"),
    ))
    .await
    .unwrap();
    client
        .wait_ready(mixed, Duration::from_secs(10))
        .await
        .unwrap();
    if let Ok(peer) = std::env::var("SINGPORT_TEST_TAILSCALE_HTTP") {
        let addr: std::net::SocketAddrV4 = peer.parse().unwrap();
        assert!(plan.tailscale_routes.contains(&format!("{}/32", addr.ip())));
        let client = reqwest::Client::builder()
            .proxy(reqwest::Proxy::http(format!("http://127.0.0.1:{mixed}")).unwrap())
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(8))
            .build()
            .unwrap();
        assert_eq!(
            client
                .get(format!("http://{addr}/"))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
    }
    let url = "http://blocked.test/marker";
    assert!(from_test_process(mixed, url).await.starts_with("NEITHER"));
    assert!(
        from_test_process(mixed, &format!("http://127.0.0.1:{direct}/marker"))
            .await
            .starts_with("DIRECT")
    );
    let local = format!("http://127.0.0.1:{direct}/marker");
    let lan_user = format!("{}:{}", singport_config::LAN_USERNAME, "l".repeat(32));
    for (port, user, target, expected) in [
        (bridge, "tun:incorrect".to_owned(), url, "NEITHER"),
        (bridge, format!("tun:{password}"), url, "PROXY"),
        (lan, lan_user.clone(), url, "NEITHER"),
        (lan, lan_user.clone(), "http://proxied.test/marker", "PROXY"),
        (lan, lan_user, local.as_str(), "DIRECT"),
    ] {
        let target = target.to_owned();
        let output = tokio::task::spawn_blocking(move || {
            std::process::Command::new("curl.exe")
                .args([
                    "-q",
                    "--silent",
                    "--max-time",
                    "5",
                    "--noproxy",
                    "",
                    "--socks5-hostname",
                    &format!("127.0.0.1:{port}"),
                    "--proxy-user",
                    &user,
                    &target,
                ])
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        assert_eq!(
            output.status.success(),
            expected != "NEITHER",
            "{port} {expected}"
        );
        assert_eq!(classify(&output.stdout), expected);
    }
    client.stop(Duration::from_secs(5)).await.unwrap();
    server.stop(Duration::from_secs(5)).await.unwrap();
}

/// 读取应用写下的恢复日志（接管失败或断言中断时靠它还原）。
fn load_journal(paths: &AppPaths) -> Option<TakeoverSnapshot> {
    let body = std::fs::read_to_string(paths.takeover_snapshot()).ok()?;
    serde_json::from_str(&body).ok()
}

/// 断言失败（panic）时也要把系统代理还原回基线。
///
/// 断言中断时手上的 `TakeoverSnapshot` 可能还没拿到，所以回落到磁盘上的恢复日志；
/// 这条路径和应用自己的崩溃恢复走的是同一份数据。
struct RestoreOnDrop {
    proxy: Arc<dyn SystemProxy>,
    journal: PathBuf,
    snapshot: Option<TakeoverSnapshot>,
}

impl Drop for RestoreOnDrop {
    fn drop(&mut self) {
        let snapshot = self.snapshot.take().or_else(|| {
            let body = std::fs::read_to_string(&self.journal).ok()?;
            serde_json::from_str(&body).ok()
        });
        let Some(snapshot) = snapshot else { return };
        if let Err(error) = self.proxy.restore(&snapshot) {
            eprintln!("系统代理还原失败，需要手工恢复: {error}");
        }
    }
}

/// 用真正读取 WinINet 默认代理的客户端请求受控目标。
///
/// `Invoke-WebRequest` 走 .NET 的 `DefaultWebProxy`（Windows PowerShell 5.1 上是
/// IE/WinINet 设置）；返回 (状态码, 诊断信息)，诊断里带上 .NET 解析到的代理地址。
fn system_proxy_client() -> (Option<u16>, String) {
    // `-DisableKeepAlive`：内核的 HTTP 入站会把 204 转回来却保留代理跳的
    // keep-alive，.NET 于是等一个永远不来的响应体（实测 12s 超时，加这个参数 97ms）。
    // `$ProgressPreference`：stderr 被父进程接成管道时，Invoke-WebRequest 的进度条
    // 渲染会一直卡住到超时（同一脚本在交互终端里 100ms 就能返回）。
    let script = "$ProgressPreference='SilentlyContinue'; $ErrorActionPreference='Stop';         $uri=[Uri]'http://198.51.100.20/health';         \"proxy=$([System.Net.WebRequest]::GetSystemWebProxy().GetProxy($uri))\";         try { $r=Invoke-WebRequest -Uri $uri -TimeoutSec 15 -UseBasicParsing -DisableKeepAlive; \"status=$([int]$r.StatusCode)\" }         catch { \"error=$($_.Exception.GetType().Name): $($_.Exception.Message)\" }";
    let output = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
        .expect("run powershell");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let diagnostic = format!(
        "stdout={} stderr={}",
        stdout.trim(),
        String::from_utf8_lossy(&output.stderr).trim()
    );
    let code = stdout.lines().find_map(|line| {
        line.trim()
            .strip_prefix("status=")
            .and_then(|value| value.parse().ok())
    });
    (code, diagnostic)
}

async fn check_policy_matrix(
    app: &App,
    profile_id: uuid::Uuid,
    mode: TakeoverMode,
    native: Option<&dyn SystemProxy>,
) {
    let direct = marker_backend(DIRECT).await;
    app.add_rule("ip-cidr", "198.51.100.20/32", "proxy")
        .unwrap();
    for policy in [
        RoutingPolicy::Rule,
        RoutingPolicy::Direct,
        RoutingPolicy::Global,
    ] {
        let live = app.set_policy(policy).await.unwrap().connection;
        assert_eq!(live.phase, ConnectionPhase::Connected);
        assert_eq!((live.mode, live.policy), (mode, policy));
        assert_eq!(live.takeover_applied, mode == TakeoverMode::SystemProxy);
        // Loopback is an exception for all policies, so also verify the
        // running configuration's default route and DNS selection.
        let config: serde_json::Value =
            serde_json::from_slice(&std::fs::read(app.paths().core_config("sing-box")).unwrap())
                .unwrap();
        assert_eq!(
            config["route"]["final"],
            if policy == RoutingPolicy::Global {
                "proxy"
            } else {
                "direct"
            }
        );
        assert_eq!(
            config["dns"]["final"] == "dns-local",
            policy == RoutingPolicy::Direct
        );
        let port = live.inbound_port.unwrap();
        if let Some(proxy) = native {
            assert!(
                proxy
                    .capture()
                    .unwrap()
                    .pointing_at(&ProxyEndpoint::new("127.0.0.1", port))
            );
        }
        if policy == RoutingPolicy::Direct {
            let url = format!("http://127.0.0.1:{direct}/probe");
            let reply = from_test_process(port, &url).await;
            assert!(reply.starts_with("DIRECT"), "{reply}");
        } else {
            assert_eq!(http_via_proxy(port).await, 204);
        }
        // The fixture node is loopback, which also makes Global invalid for TUN.
        for rejected in [
            RoutingPolicy::Direct,
            RoutingPolicy::Rule,
            RoutingPolicy::Global,
        ] {
            let error = app
                .connect(ConnectionRequest {
                    mode: TakeoverMode::Tun,
                    policy: rejected,
                    profile_id,
                    allow_tun_global_fallback: false,
                })
                .await
                .unwrap_err();
            if rejected == RoutingPolicy::Rule {
                assert_eq!(error.code, "tun_rules_unsupported");
            }
            let retained = app.snapshot().unwrap().connection;
            assert_eq!(retained.started_at, live.started_at);
            assert_eq!(retained.inbound_port, Some(port));
            assert_eq!((retained.mode, retained.policy), (mode, policy));
            if let Some(proxy) = native {
                assert!(
                    proxy
                        .capture()
                        .unwrap()
                        .pointing_at(&ProxyEndpoint::new("127.0.0.1", port))
                );
            }
        }
    }
}

/// 接管系统代理的完整往返：写入 → 读回 → 真实客户端访问 → 断开逐字段还原。
#[tokio::test]
#[ignore = "写真实系统代理；需要在独占的本机账户上显式运行"]
async fn windows_system_proxy_takeover_writes_reads_back_and_restores() {
    let _session = SESSION.lock().await;
    assert_eq!(std::env::var("SINGPORT_TEST_WININET").as_deref(), Ok("1"));
    let sing_box = core_path("SINGPORT_TEST_SING_BOX");
    let temp = tempfile::tempdir().unwrap();
    let (backend_port, hits) = counting_backend().await;
    let (_remote_dir, server_port, id, mut server) =
        start_vless_remote(&sing_box, backend_port).await;
    let proxy = singport_platform::proxy::system_proxy();
    // 基线：接管前原样记下，断开后要逐字段回到这里。
    let before = proxy.capture().expect("capture baseline");

    let paths = AppPaths::new(temp.path().join("client"));
    let options = AppOptions::new("0.1.0")
        .with_cores(CoreBinaries::default())
        .with_proxy(proxy.clone())
        .with_probe_url("http://198.51.100.20/health");
    let app = App::open(paths.clone(), options.clone()).unwrap();
    // 断言中途 panic 也要还原：先挂上守护，拿到快照后再填进去。
    let mut guard = RestoreOnDrop {
        proxy: proxy.clone(),
        journal: paths.takeover_snapshot(),
        snapshot: None,
    };
    let profile = app
        .import_text(&ImportRequest {
            text: format!(
                "vless://{id}@127.0.0.1:{server_port}?type=tcp&security=none#system-proxy"
            ),
            subscription_id: None,
        })
        .unwrap()
        .report
        .added[0]
        .id;
    std::fs::create_dir_all(paths.core_bin_dir()).unwrap();
    std::fs::copy(&sing_box, paths.core_bin_dir().join("sing-box.exe")).unwrap();
    app.rescan_cores();
    app.set_core_path(CoreKind::SingBox, Some(sing_box.clone()));

    // 1) 系统代理模式下连接：会写真实代理并留下恢复日志。
    let connected = app
        .connect(ConnectionRequest {
            allow_tun_global_fallback: false,
            profile_id: profile,
            mode: TakeoverMode::SystemProxy,
            policy: RoutingPolicy::Global,
        })
        .await
        .unwrap_or_else(|error| {
            panic!(
                "系统代理模式连接失败: {error:?}
应用日志: {:?}",
                app.tail_logs(30)
            );
        });
    guard.snapshot = load_journal(&paths);
    assert_eq!(connected.connection.phase, ConnectionPhase::Connected);
    assert_eq!(connected.connection.core, Some(CoreKind::SingBox));
    assert!(connected.connection.takeover_applied, "必须声称接管成功");
    let inbound = connected.connection.inbound_port.expect("入站端口");
    assert!(paths.takeover_snapshot().exists(), "接管后必须留下恢复日志");

    // 2) 读回：系统代理必须真的指向本应用入站，且与基线不同。
    let live = proxy.capture().expect("capture during takeover");
    assert_ne!(live, before, "接管后系统代理必须发生变化");
    let endpoint = ProxyEndpoint::new("127.0.0.1", inbound);
    assert!(live.is_enabled(), "接管后系统代理必须启用: {live:?}");
    assert!(
        live.pointing_at(&endpoint),
        "系统代理必须指向本应用入站 {endpoint:?}: {live:?}"
    );

    // 调试用：接管窗口内留出时间，供外部手工验证其它客户端（不影响 normal 断言）。
    if let Some(secs) = std::env::var("SINGPORT_TEST_HOLD_SECS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
    {
        tokio::time::sleep(Duration::from_secs(secs)).await;
    }

    // 3) 真正使用系统代理的客户端请求成功（不是 curl 的显式代理）。
    // 必须放到阻塞线程池里跑：`#[tokio::test]` 是单线程运行时，同步等待子进程会
    // 把服务本机后端的任务一起卡住，客户端只能等到超时。
    let (code, diagnostic) = tokio::task::spawn_blocking(system_proxy_client)
        .await
        .expect("join client task");
    assert_eq!(
        code,
        Some(204),
        "读取 WinINet 默认代理的客户端必须经本应用访问到受控目标: {diagnostic}"
    );

    check_policy_matrix(
        &app,
        profile,
        TakeoverMode::SystemProxy,
        Some(proxy.as_ref()),
    )
    .await;
    let bad = app
        .import_text(&ImportRequest {
            text: format!(
                "vless://{}@127.0.0.1:{server_port}?type=tcp&security=none#wrong",
                uuid::Uuid::new_v4()
            ),
            subscription_id: None,
        })
        .unwrap()
        .report
        .added[0]
        .id;
    assert!(app.switch(bad).await.is_err());
    let restored = app.snapshot().unwrap().connection;
    assert_eq!(restored.phase, ConnectionPhase::Connected);
    assert_eq!(restored.profile_id, Some(profile));
    assert!(restored.takeover_applied);
    let inbound = restored.inbound_port.unwrap();
    assert!(
        proxy
            .capture()
            .unwrap()
            .pointing_at(&ProxyEndpoint::new("127.0.0.1", inbound))
    );
    assert_eq!(http_via_proxy(inbound).await, 204);
    assert!(paths.takeover_snapshot().exists());

    // 4) 断开：字段恢复、journal 删除、端口释放。
    app.disconnect().await.expect("disconnect");
    guard.snapshot = None;
    let after = proxy.capture().expect("capture after");
    assert_eq!(after, before, "断开后必须逐字段恢复到基线");
    assert!(
        !paths.takeover_snapshot().exists(),
        "成功恢复后必须删除 journal"
    );
    assert!(
        tokio::net::TcpStream::connect(("127.0.0.1", inbound))
            .await
            .is_err(),
        "断开后入站端口必须释放"
    );
    assert!(hits.load(Ordering::SeqCst) > 0, "连接探测必须真实到达后端");
    server.stop(Duration::from_secs(5)).await.unwrap();
}

// ---------------------------------------------------------------------------
// 指定应用规则 × 基础设施例外 × 节点探测：真实 sing-box，普通入口（手动端口），
// 不写系统代理，不访问外网。
// ---------------------------------------------------------------------------

const DIRECT: &[u8] = b"DIRECT_PATH";
const PROXY: &[u8] = b"PROXY_PATH";

/// 本机回环上的应答服务：`/health` 返回 204（连接探测与节点探测），其余路径返回标记，
/// 用来区分请求是经节点（PROXY）还是直连（DIRECT）到达的。
async fn marker_backend(marker: &'static [u8]) -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = tokio::time::timeout(Duration::from_secs(5), socket.read(&mut buf)).await;
                let health = String::from_utf8_lossy(&buf).contains("/health");
                let body = if health { Vec::new() } else { marker.to_vec() };
                let status = if health { "204 No Content" } else { "200 OK" };
                let _ = socket
                    .write_all(
                        format!(
                            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await;
                if !body.is_empty() {
                    let _ = socket.write_all(&body).await;
                }
            });
        }
    });
    port
}

#[tokio::test]
#[ignore = "requires the release sing-box binary in SINGPORT_TEST_SING_BOX"]
async fn multiple_forwarding_policies_and_live_rollback() {
    let _session = SESSION.lock().await;
    let binary = core_path("SINGPORT_TEST_SING_BOX");
    let direct = marker_backend(DIRECT).await;
    let proxy = marker_backend(PROXY).await;
    let (temp, server_port, id, mut server) = start_vless_remote(&binary, proxy).await;
    let app = App::open(
        AppPaths::new(temp.path().join("client")),
        AppOptions::new("test")
            .with_proxy(Arc::new(FixtureProxy::default()))
            .with_probe_url("http://198.51.100.20/health"),
    )
    .unwrap();
    app.set_core_path(CoreKind::SingBox, Some(binary));
    let profile_id = app
        .import_text(&ImportRequest {
            text: format!("vless://{id}@127.0.0.1:{server_port}?type=tcp&security=none#loopback"),
            subscription_id: None,
        })
        .unwrap()
        .report
        .added[0]
        .id;
    let listeners = [(); 3].map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
    let ports = listeners.each_ref().map(|l| l.local_addr().unwrap().port());
    let mut patch = SettingsPatch {
        group: SettingsGroupId::Advanced,
        values: serde_json::to_value(app.settings().advanced).unwrap(),
    };
    patch.values["portForwarding"] = serde_json::json!({
        "enabled":true,
        "rules": (["follow","direct","proxy"]).iter().enumerate().map(|(i,policy)| serde_json::json!({
            "listenPort": ports[i], "address":"127.0.0.1","targetPort":direct,"policy":policy
        })).collect::<Vec<_>>()
    });
    drop(listeners);
    app.save_settings_and_apply(&[patch.clone()]).await.unwrap();
    app.connect(ConnectionRequest {
        profile_id,
        mode: TakeoverMode::Manual,
        policy: RoutingPolicy::Direct,
        allow_tun_global_fallback: false,
    })
    .await
    .unwrap();
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut conflict = patch.clone();
    conflict.values["portForwarding"]["rules"][2]["listenPort"] =
        serde_json::json!(occupied.local_addr().unwrap().port());
    assert!(app.save_settings_and_apply(&[conflict]).await.is_err());
    assert_eq!(
        serde_json::to_value(app.settings().advanced).unwrap(),
        patch.values
    );
    for (port, expected) in ports.into_iter().zip(["DIRECT", "DIRECT", "PROXY"]) {
        let mut socket = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        socket
            .write_all(b"GET /marker HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut bytes = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), socket.read_to_end(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(classify(&bytes), expected);
    }
    patch.values["portForwarding"]["enabled"] = serde_json::json!(false);
    app.save_settings_and_apply(&[patch]).await.unwrap();
    assert!(
        ports
            .iter()
            .all(|port| std::net::TcpStream::connect(("127.0.0.1", *port)).is_err())
    );
    app.disconnect().await.unwrap();
    server.stop(Duration::from_secs(2)).await.unwrap();
}

fn classify(body: &[u8]) -> &'static str {
    if body.windows(PROXY.len()).any(|w| w == PROXY) {
        "PROXY"
    } else if body.windows(DIRECT.len()).any(|w| w == DIRECT) {
        "DIRECT"
    } else {
        "NEITHER"
    }
}

/// 经本地入口的 HTTP 请求，由本测试进程自己的映像发出。
async fn from_test_process(inbound: u16, url: &str) -> String {
    let host = url
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("");
    let mut socket = match tokio::net::TcpStream::connect(("127.0.0.1", inbound)).await {
        Ok(socket) => socket,
        Err(error) => return format!("connect error: {error}"),
    };
    let request = format!("GET {url} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    if let Err(error) = socket.write_all(request.as_bytes()).await {
        return format!("write error: {error}");
    }
    let mut buf = Vec::new();
    match tokio::time::timeout(Duration::from_secs(10), socket.read_to_end(&mut buf)).await {
        Ok(Ok(_)) => {}
        // A rejected connection is reset instead of answered.
        Ok(Err(error)) if error.kind() == std::io::ErrorKind::ConnectionReset => {
            return "NEITHER [connection reset]".to_string();
        }
        Ok(Err(error)) => return format!("read error: {error}"),
        Err(_) => return "TIMEOUT(10s)".to_string(),
    }
    let status = String::from_utf8_lossy(&buf)
        .lines()
        .next()
        .unwrap_or("")
        .to_string();
    format!("{} [{status}]", classify(&buf))
}

/// 同样的请求，由映像为 `image` 的另一个进程发出（curl 以本地入口为显式代理）。
async fn from_image(image: &Path, inbound: u16, url: &str) -> String {
    let image = image.to_path_buf();
    let url = url.to_owned();
    tokio::task::spawn_blocking(move || {
        let output = std::process::Command::new(&image)
            .args([
                "-s",
                "-m",
                "10",
                "-x",
                &format!("http://127.0.0.1:{inbound}"),
                // curl 不加 -f 时把 4xx 当成功，所以把状态码单独打出来。
                "-w",
                "\n%{http_code}",
                &url,
            ])
            .output();
        match output {
            Ok(output) => {
                // curl writes the body first and the status code last.
                let text = String::from_utf8_lossy(&output.stdout);
                let status = text
                    .trim()
                    .lines()
                    .last()
                    .and_then(|line| line.trim().parse::<u16>().ok());
                format!(
                    "{} [exit {}, http {}]",
                    classify(&output.stdout),
                    output.status.code().unwrap_or(-1),
                    status
                        .map(|code| code.to_string())
                        .unwrap_or_else(|| "-".to_owned())
                )
            }
            Err(error) => format!("spawn error: {error}"),
        }
    })
    .await
    .unwrap()
}

/// 本机在专用网段内的地址：只做路由查询，不发送任何数据包。向它发起的连接不会离开本机。
fn own_private_ipv4() -> Option<std::net::Ipv4Addr> {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("10.255.255.254:9").ok()?;
    match socket.local_addr().ok()? {
        std::net::SocketAddr::V4(address) => Some(*address.ip()).filter(|ip| ip.is_private()),
        std::net::SocketAddr::V6(_) => None,
    }
}

fn inbound_patch(settings: &singport_ipc::InboundSettings) -> SettingsPatch {
    SettingsPatch {
        group: SettingsGroupId::Inbound,
        values: serde_json::to_value(settings).unwrap(),
    }
}

async fn wait_for_node_probe(app: &App) -> singport_ipc::NodeProbe {
    for _ in 0..60 {
        app.poll_traffic().await.expect("kernel traffic API");
        if let Some(probe) = app.snapshot().unwrap().connection.node_probe {
            return probe;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    panic!("节点探测在 15 秒内没有结果");
}

#[tokio::test]
#[ignore = "使用本机真实内核起本地服务；设置 SINGPORT_TEST_SING_BOX 后显式运行"]
async fn windows_application_rules_follow_the_origin_process() {
    let _session = SESSION.lock().await;
    let sing_box = core_path("SINGPORT_TEST_SING_BOX");
    let temp = tempfile::tempdir().unwrap();

    let direct_port = marker_backend(DIRECT).await;
    let proxy_port = marker_backend(PROXY).await;
    let (_remote_dir, server_port, id, mut remote) =
        start_vless_remote(&sing_box, proxy_port).await;
    let server_log = _remote_dir.path().join("server.log");

    // cursor.exe 的替身：规则按映像路径匹配，curl 的副本足以代表“另一个应用”。
    let system_curl = PathBuf::from(r"C:\Windows\System32\curl.exe");
    assert!(system_curl.is_file(), "缺少 {}", system_curl.display());
    let cursor = temp.path().join("cursor").join("cursor.exe");
    std::fs::create_dir_all(cursor.parent().unwrap()).unwrap();
    std::fs::copy(&system_curl, &cursor).unwrap();
    let cursor_identity = singport_app::inspect_rule_applications(&cursor).unwrap();
    let this_process =
        singport_app::inspect_rule_applications(&std::env::current_exe().unwrap()).unwrap();
    // Same executable name at a different location: only a name matcher may
    // match it.
    let cursor_elsewhere = temp.path().join("elsewhere").join("cursor.exe");
    std::fs::create_dir_all(cursor_elsewhere.parent().unwrap()).unwrap();
    std::fs::copy(&system_curl, &cursor_elsewhere).unwrap();

    let proxy = Arc::new(FixtureProxy::default());
    let paths = AppPaths::new(temp.path().join("client"));
    let options = AppOptions::new("0.1.0")
        .with_cores(CoreBinaries::default())
        .with_proxy(proxy.clone())
        .with_probe_url("http://198.51.100.20/health");
    let app = App::open(paths.clone(), options.clone()).unwrap();
    let profile = app
        .import_text(&ImportRequest {
            text: format!("vless://{id}@127.0.0.1:{server_port}?type=tcp&security=none#loopback"),
            subscription_id: None,
        })
        .unwrap()
        .report
        .added[0]
        .id;
    std::fs::create_dir_all(paths.core_bin_dir()).unwrap();
    std::fs::copy(&sing_box, paths.core_bin_dir().join("sing-box.exe")).unwrap();
    app.rescan_cores();
    app.set_core_path(CoreKind::SingBox, Some(sing_box.clone()));
    // Debug 级别会把每条连接命中的规则写进内核日志，供下面的断言核对。
    let mut advanced = app.settings().advanced;
    advanced.log_level = LogLevel::Debug;
    app.save_settings_and_apply(&[SettingsPatch {
        group: SettingsGroupId::Advanced,
        values: serde_json::to_value(advanced).unwrap(),
    }])
    .await
    .unwrap();

    let scoped_test = format!("http://scoped.test:{proxy_port}/probe");
    let shared_test = format!("http://shared.test:{proxy_port}/probe");
    let open_test = format!("http://open.test:{proxy_port}/probe");
    let other_test = format!("http://other.test:{proxy_port}/probe");
    let named_test = format!("http://named.test:{proxy_port}/probe");
    let loopback = format!("http://127.0.0.1:{direct_port}/probe");
    let localhost = format!("http://localhost:{direct_port}/probe");

    let request = ConnectionRequest {
        allow_tun_global_fallback: false,
        profile_id: profile,
        mode: TakeoverMode::Manual,
        policy: RoutingPolicy::Rule,
    };

    // 1) 规则库：应用条件与目标条件“且”，多个应用“或”，`domain` + `*` 表示任意目标；
    //    旧进程名规则必须被丢弃并给出警告。
    app.add_rule_for_applications("domain-suffix", "scoped.test", "proxy", &cursor_identity)
        .unwrap();
    app.add_rule("domain-suffix", "scoped.test", "block")
        .unwrap();
    app.add_rule_for_applications(
        "domain-suffix",
        "shared.test",
        "proxy",
        &[cursor_identity[0].clone(), this_process[0].clone()],
    )
    .unwrap();
    app.add_rule("domain-suffix", "open.test", "proxy").unwrap();
    // Name matcher: any executable called cursor.exe, wherever it is installed.
    // It comes before the any-target block below, which would otherwise win.
    app.add_rule_for_applications(
        "domain-suffix",
        "named.test",
        "proxy",
        &[singport_domain::RuleApplication::from_name("cursor.exe")],
    )
    .unwrap();
    app.add_rule("domain-suffix", "named.test", "block")
        .unwrap();
    app.add_rule_for_applications("domain", "*", "block", &cursor_identity)
        .unwrap();
    app.add_rule("process", "curl", "proxy").unwrap();

    let connected = app.connect(request.clone()).await.unwrap_or_else(|error| {
        panic!(
            "sing-box 规则模式连接失败: {error:?}\n应用日志: {:?}\n服务端日志: {}",
            app.tail_logs(30),
            std::fs::read_to_string(&server_log).unwrap_or_default()
        );
    });
    assert_eq!(connected.connection.core, Some(CoreKind::SingBox));
    assert_eq!(connected.connection.policy, RoutingPolicy::Rule);
    assert!(
        connected
            .connection
            .routing_warnings
            .iter()
            .any(|w| w.contains("进程名")),
        "{:?}",
        connected.connection.routing_warnings
    );
    assert!(
        !connected
            .connection
            .routing_warnings
            .iter()
            .any(|w| w.contains("来源应用")),
        "应用规则在普通入口生效，不得再被报告为未生效: {:?}",
        connected.connection.routing_warnings
    );
    let inbound = connected.connection.inbound_port.expect("入站端口");

    // 下发的内核配置：应用规则带着普通 Win32 路径进入 sing-box，顺序与规则库一致。
    let config: serde_json::Value =
        serde_json::from_slice(&std::fs::read(paths.core_config("sing-box")).unwrap()).unwrap();
    let canonical_cursor = cursor_identity[0]
        .path
        .clone()
        .expect("path matcher stores the canonical path");
    let stored_cursor = canonical_cursor
        .strip_prefix(r"\\?\")
        .unwrap_or(&canonical_cursor)
        .to_owned();
    let rules = config["route"]["rules"].as_array().unwrap();
    let positions: Vec<bool> = rules
        .iter()
        .map(|rule| {
            rule["process_path"]
                .as_array()
                .map(|paths| {
                    paths
                        .iter()
                        .any(|p| p.as_str() == Some(stored_cursor.as_str()))
                })
                .unwrap_or(false)
        })
        .collect();
    assert_eq!(positions.iter().filter(|hit| **hit).count(), 3, "{rules:?}");
    assert!(
        rules.iter().all(
            |rule| rule["process_path"].as_array().is_none_or(|paths| paths
                .iter()
                .all(|p| !p.as_str().unwrap_or("").contains(r"\\?\")))
        ),
        "{rules:?}"
    );
    assert!(
        rules.iter().any(|rule| {
            rule["process_name"]
                .as_array()
                .is_some_and(|names| names.iter().any(|name| name.as_str() == Some("cursor.exe")))
                && rule.get("process_path").is_none()
        }),
        "名称条件以 process_name 单独下发: {rules:?}"
    );
    assert!(
        rules
            .iter()
            .all(|rule| rule.get("process_name").is_none_or(|names| names
                .as_array()
                .is_some_and(|names| names.iter().all(|name| name != "curl")))),
        "旧的 process 规则不得下发: {rules:?}"
    );

    // 2) 行为矩阵。每个结果都写进断言信息，失败时一眼能看出请求去了哪里。
    let results: Vec<(&str, String)> = vec![
        (
            "cursor -> scoped.test",
            from_image(&cursor, inbound, &scoped_test).await,
        ),
        (
            "test  -> scoped.test",
            from_test_process(inbound, &scoped_test).await,
        ),
        (
            "cursor -> shared.test",
            from_image(&cursor, inbound, &shared_test).await,
        ),
        (
            "test  -> shared.test",
            from_test_process(inbound, &shared_test).await,
        ),
        (
            "test  -> open.test",
            from_test_process(inbound, &open_test).await,
        ),
        (
            "cursor -> other.test",
            from_image(&cursor, inbound, &other_test).await,
        ),
        (
            "test  -> loopback",
            from_test_process(inbound, &loopback).await,
        ),
        (
            "cursor -> loopback",
            from_image(&cursor, inbound, &loopback).await,
        ),
        (
            "test  -> localhost",
            from_test_process(inbound, &localhost).await,
        ),
        (
            "cursor -> named.test",
            from_image(&cursor, inbound, &named_test).await,
        ),
        (
            "cursor elsewhere -> named.test",
            from_image(&cursor_elsewhere, inbound, &named_test).await,
        ),
        (
            "test  -> named.test",
            from_test_process(inbound, &named_test).await,
        ),
    ];
    eprintln!("routing results: {results:#?}");
    let result = |name: &str| -> &'static str {
        Box::leak(
            results
                .iter()
                .find(|(label, _)| *label == name)
                .unwrap_or_else(|| panic!("missing {name}"))
                .1
                .clone()
                .into_boxed_str(),
        )
    };
    assert_eq!(
        result("cursor -> scoped.test"),
        "PROXY [exit 0, http 200]",
        "应用 × 目标：命中应用规则走节点"
    );
    assert!(
        result("test  -> scoped.test").starts_with("NEITHER"),
        "作用域不得扩大到其他进程: {}",
        result("test  -> scoped.test")
    );
    assert_eq!(
        result("cursor -> shared.test"),
        "PROXY [exit 0, http 200]",
        "多应用“或”"
    );
    assert_eq!(
        result("test  -> shared.test"),
        "PROXY [HTTP/1.1 200 OK]",
        "多应用“或”"
    );
    assert_eq!(
        result("test  -> open.test"),
        "PROXY [HTTP/1.1 200 OK]",
        "普通代理规则对所有人生效"
    );
    assert!(
        result("cursor -> other.test").starts_with("NEITHER"),
        "`domain` + `*`：该应用的任意目标被阻断: {}",
        result("cursor -> other.test")
    );
    // 基础设施例外在自定义规则之前：回环对谁都不进节点，也不受该应用的阻断规则影响。
    assert_eq!(
        result("test  -> loopback"),
        "DIRECT [HTTP/1.1 200 OK]",
        "回环固定直连"
    );
    assert_eq!(
        result("cursor -> loopback"),
        "DIRECT [exit 0, http 200]",
        "例外先于应用规则"
    );
    assert_eq!(
        result("test  -> localhost"),
        "DIRECT [HTTP/1.1 200 OK]",
        "localhost 由内核内置解析"
    );
    assert_eq!(
        result("cursor -> named.test"),
        "PROXY [exit 0, http 200]",
        "进程名条件按可执行文件名匹配"
    );
    assert_eq!(
        result("cursor elsewhere -> named.test"),
        "PROXY [exit 0, http 200]",
        "进程名条件不依赖安装位置"
    );
    assert!(
        result("test  -> named.test").starts_with("NEITHER"),
        "进程名条件不得扩大到其他进程: {}",
        result("test  -> named.test")
    );

    // 3) 内核日志里的命中记录（Debug 级别）：每条连接命中的规则与动作。
    let kernel_log = std::fs::read_to_string(paths.core_log("sing-box")).unwrap_or_default();
    let matches: Vec<String> = kernel_log
        .lines()
        .filter(|line| line.contains("match["))
        .map(|line| line.chars().take(200).collect())
        .collect();
    let show = || matches.join("\n");
    assert!(
        kernel_log.lines().any(|line| {
            line.contains("domain_suffix=scoped.test")
                && line.contains("process_path")
                && line.contains(&stored_cursor)
                && line.ends_with("=> route(proxy)")
        }),
        "应用规则命中: {}",
        show()
    );
    assert!(
        kernel_log.lines().any(|line| {
            line.contains("domain_suffix=named.test")
                && line.contains("process_name")
                && line.ends_with("=> route(proxy)")
        }),
        "进程名条件命中: {}",
        show()
    );
    assert!(
        kernel_log
            .lines()
            .any(|line| line.contains("domain_suffix=scoped.test => reject")),
        "未命中应用条件时落到后续规则: {}",
        show()
    );
    assert!(
        kernel_log.lines().any(|line| {
            line.contains("process_path")
                && line.contains(&stored_cursor)
                && line.ends_with("=> reject")
        }),
        "该应用的任意目标阻断规则: {}",
        show()
    );
    assert!(
        kernel_log
            .lines()
            .any(|line| line.contains("ip_cidr=[127.0.0.0/8") && line.ends_with("=> route(direct)")),
        "回环例外: {}",
        show()
    );
    assert!(
        kernel_log
            .lines()
            .any(|line| line.contains("domain_suffix=localhost => resolve(dns-hosts)")),
        "localhost 由内核内置解析: {}",
        show()
    );

    // 4) 规则与直连策略在连接后追加一次不阻塞的节点探测。
    let probe = wait_for_node_probe(&app).await;
    assert_eq!(probe.status, singport_ipc::NodeProbeStatus::Ok, "{probe:?}");
    assert!(probe.latency_ms.is_some(), "{probe:?}");
    app.disconnect().await.unwrap();

    // 5) 应用原地更新不再需要改规则：文件内容变了，路径匹配照常连接。
    std::fs::write(&cursor, b"replaced").unwrap();
    let updated = app.connect(request.clone()).await.unwrap_or_else(|error| {
        panic!(
            "应用更新后不应拒绝连接: {error:?}
应用日志: {:?}",
            app.tail_logs(12)
        )
    });
    assert_eq!(updated.connection.phase, ConnectionPhase::Connected);
    app.disconnect().await.unwrap();
    std::fs::copy(&system_curl, &cursor).unwrap();
    let restored = app.connect(request.clone()).await.unwrap_or_else(|error| {
        panic!(
            "恢复原文件后可以连接: {error:?}
应用日志: {:?}",
            app.tail_logs(12)
        )
    });
    assert_eq!(restored.connection.phase, ConnectionPhase::Connected);
    app.disconnect().await.unwrap();

    // 6) TUN 的组合在连接前就给出结论，不需要 helper。
    let error = app
        .connect(ConnectionRequest {
            mode: TakeoverMode::Tun,
            policy: RoutingPolicy::Direct,
            ..request.clone()
        })
        .await
        .expect_err("TUN 没有全部直连");
    assert_eq!(error.code, "config_invalid");
    assert!(error.detail.expect("detail").contains("全部直连"));
    let error = app
        .connect(ConnectionRequest {
            mode: TakeoverMode::Tun,
            policy: RoutingPolicy::Rule,
            ..request.clone()
        })
        .await
        .expect_err("本平台尚未开放 TUN 规则分流");
    assert_eq!(error.code, "tun_rules_unsupported");
    assert!(error.detail.expect("detail").contains("系统代理"));

    // 7) “局域网直连”开关：默认私网直连；关闭后私网目标经节点。
    let mut inbound_settings = app.settings().inbound;
    inbound_settings.bypass_local = true;
    app.save_settings_and_apply(&[inbound_patch(&inbound_settings)])
        .await
        .unwrap();
    let global = ConnectionRequest {
        policy: RoutingPolicy::Global,
        ..request.clone()
    };
    let snapshot = app.connect(global.clone()).await.unwrap();
    assert!(
        snapshot.connection.node_probe.is_none(),
        "全局代理在连接时已验证节点"
    );
    let port = snapshot.connection.inbound_port.unwrap();
    let private = format!("http://198.51.100.20:{direct_port}/probe");
    assert_eq!(
        from_test_process(port, &format!("http://127.0.0.1:{direct_port}/probe")).await,
        "DIRECT [HTTP/1.1 200 OK]",
        "全局代理下回环仍然直连"
    );
    assert_eq!(
        from_test_process(port, &private).await,
        "PROXY [HTTP/1.1 200 OK]",
        "非私网目标经节点"
    );
    if let Some(own) = own_private_ipv4() {
        // A port nothing listens on: a direct dial to this machine's own
        // address is refused on the spot and never leaves the host.
        let closed = {
            let listener = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
            listener.local_addr().unwrap().port()
        };
        let own_url = format!("http://{own}:{closed}/health");
        let result = from_test_process(port, &own_url).await;
        assert!(
            result.starts_with("NEITHER") && !result.contains("204"),
            "开关开启时私网目标直连，不得经节点: {result}"
        );
        inbound_settings.bypass_local = false;
        app.save_settings_and_apply(&[inbound_patch(&inbound_settings)])
            .await
            .unwrap();
        let port = app.snapshot().unwrap().connection.inbound_port.unwrap();
        assert_eq!(
            app.snapshot().unwrap().connection.policy,
            RoutingPolicy::Global
        );
        let result = from_test_process(port, &own_url).await;
        assert!(result.contains("204"), "关闭开关后私网目标经节点: {result}");
    } else {
        eprintln!("本机没有专用网段地址，跳过局域网直连开关的实测");
    }
    app.disconnect().await.unwrap();
    assert_eq!(
        proxy.applies.load(Ordering::SeqCst),
        0,
        "手动模式不得写系统代理"
    );
    remote.stop(Duration::from_secs(5)).await.unwrap();
}
