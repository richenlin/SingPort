#![cfg(any(target_os = "linux", target_os = "macos", windows))]

use singport_app::{App, AppOptions, ConnectionRequest, ImportRequest};
use singport_engine::CoreBinaries;
use singport_ipc::{ConnectionPhase, RoutingPolicy, TakeoverMode};
use singport_platform::{AppPaths, tun};
use std::net::Ipv4Addr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[cfg(windows)]
static NETWORK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(windows)]
#[path = "support/windows_tun.rs"]
mod windows_tun;

#[cfg(windows)]
#[test]
#[ignore = "read-only check of installed Windows TUN components and idle network"]
fn windows_tun_install_and_idle_network() {
    let _guard = NETWORK.blocking_lock();
    check_idle();
}

#[cfg(windows)]
fn check_idle() {
    tun::windows::validate_install().unwrap();
    assert!(!tun::windows::recovery_pending().unwrap());
    assert!(tun::network_cleared());
}

/// Use an existing local sing-box listener so the installed gateway has a
/// working upstream throughout the test. Never use the system proxy for the
/// peer probe: it would mask a broken native route.
#[cfg(windows)]
#[tokio::test]
#[ignore = "takes over Windows routes via UAC; requires live SOCKS, upstream IP and Tailscale peer"]
async fn windows_tailscale_peer_stays_reachable_during_tun() {
    let _guard = NETWORK.lock().await;
    check_idle();
    let addr: std::net::SocketAddrV4 = std::env::var("SINGPORT_TEST_TAILSCALE_HTTP")
        .unwrap()
        .parse()
        .unwrap();
    let prefix = format!("{}/32", addr.ip());
    assert!(tun::tailscale_routes().contains(&prefix));
    let request = tun::TunRequest {
        doh: None,
        socks_port: std::env::var("SINGPORT_TEST_SOCKS_PORT")
            .unwrap()
            .parse()
            .unwrap(),
        bridge_password: None,
        upstream: std::env::var("SINGPORT_TEST_UPSTREAM")
            .unwrap()
            .parse()
            .unwrap(),
        rules: None,
        lan_direct: true,
    };
    assert_ne!(request.upstream, *addr.ip());
    tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, request.socks_port))
        .await
        .unwrap();
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .pool_max_idle_per_host(0)
        .timeout(std::time::Duration::from_secs(6))
        .build()
        .unwrap();
    let probe = || async {
        let response = client.get(format!("http://{addr}/")).send().await?;
        Ok::<_, reqwest::Error>((response.status().as_u16(), response.remote_addr()))
    };
    let expected = (200, Some(std::net::SocketAddr::V4(addr)));
    assert_eq!(probe().await.unwrap(), expected);
    let proxy = singport_platform::proxy::system_proxy();
    let before = proxy.capture().unwrap();
    let mut lease = tun::TunLease::launch_windows(&request).await.unwrap();
    if let Err(error) = lease.wait_windows_ready(&request).await {
        let stopped = lease.stop().await;
        panic!("TUN startup failed: {error}; cleanup: {stopped:?}");
    }
    let ready = tun::windows::interface_ready();
    let peer_route = tun::tailscale_routes().contains(&prefix);
    let first = probe().await;
    let second = probe().await;
    let alive = !lease.exited();
    lease.stop().await.unwrap();
    check_idle();
    assert_eq!(proxy.capture().unwrap(), before);
    assert_eq!(probe().await.unwrap(), expected);
    assert!(ready && peer_route && alive);
    assert_eq!(first.unwrap(), expected);
    assert_eq!(second.unwrap(), expected);
}

// Run the lease owner in its own process. Terminating that process must close
// the authenticated pipe even though neither disconnect nor Drop can run.
#[cfg(windows)]
#[tokio::test]
#[ignore = "changes Windows routes and requires an isolated machine and UAC"]
async fn windows_tun_lease_recovers_after_client_kill() {
    use std::time::{Duration, Instant};
    assert_eq!(
        std::env::var("SINGPORT_TUN_ISOLATED_TEST").as_deref(),
        Ok("1")
    );
    let upstream: Ipv4Addr = std::env::var("SINGPORT_TEST_TUN_ADDRESS")
        .unwrap()
        .parse()
        .unwrap();
    const CHILD: &str = "SINGPORT_TEST_TUN_LEASE_CHILD";
    if let Some(ready) = std::env::var_os(CHILD) {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let request = tun::TunRequest {
            doh: None,
            socks_port: listener.local_addr().unwrap().port(),
            bridge_password: None,
            upstream,
            rules: None,
            lan_direct: true,
        };
        let mut lease = tun::TunLease::launch_windows(&request).await.unwrap();
        lease.wait_windows_ready(&request).await.unwrap();
        assert!(tun::windows::interface_ready());
        std::fs::File::create_new(ready).unwrap();
        tokio::time::sleep(Duration::from_secs(20)).await;
        lease.stop().await.unwrap();
        panic!("parent did not terminate the lease owner");
    }
    let _guard = NETWORK.lock().await;
    check_idle();
    let dir = tempfile::tempdir().unwrap();
    let ready = dir.path().join("ready");
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "windows_tun_lease_recovers_after_client_kill",
        ])
        .env(CHILD, &ready)
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(100);
    while !ready.exists() {
        if child.try_wait().unwrap().is_some() || Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let started = ready.exists();
    let killed = child.kill().is_ok();
    let status = child.wait().unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while tun::windows::recovery_pending().unwrap() || !tun::network_cleared() {
        if Instant::now() >= deadline {
            tun::windows::recover_pending().await.unwrap();
            panic!("helper did not release the network without intervention");
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert!(
        started && killed && !status.success(),
        "lease owner failed to start or exit as expected"
    );
}

#[cfg(target_os = "macos")]
fn mac_tun_dns_advertised() -> bool {
    let output = std::process::Command::new("/usr/sbin/scutil")
        .arg("--dns")
        .output()
        .unwrap();
    assert!(output.status.success());
    String::from_utf8_lossy(&output.stdout).contains(tun::MAC_DNS_ADDRESS)
}

#[tokio::test]
#[ignore = "requires the provisioned TUN helper and a disposable native test environment"]
async fn app_tun_captures_traffic_and_releases_the_network() {
    exercise_tun(None).await;
}

#[cfg(windows)]
fn session_dirs() -> std::io::Result<Vec<std::path::PathBuf>> {
    let mut dirs = Vec::new();
    for entry in std::fs::read_dir(tun::windows::RUNTIME)? {
        let entry = entry?;
        if entry.file_type()?.is_dir()
            && entry
                .file_name()
                .to_string_lossy()
                .starts_with("singport-tun-")
        {
            dirs.push(entry.path());
        }
    }
    Ok(dirs)
}

#[cfg(windows)]
#[tokio::test]
#[ignore = "requires isolated Windows TUN and external termination of this test's elevated helper"]
async fn windows_recovers_after_elevated_helper_exit() {
    assert_eq!(
        std::env::var("SINGPORT_TEST_HELPER_EXIT").as_deref(),
        Ok("1")
    );
    exercise_tun(Some("helper-exit")).await;
}

#[cfg(windows)]
#[tokio::test]
#[ignore = "writes WinINet and switches to TUN, requires explicit UAC test selection"]
async fn windows_system_proxy_tun_switch() {
    assert_eq!(std::env::var("SINGPORT_TEST_WININET").as_deref(), Ok("1"));
    let scenario = std::env::var("SINGPORT_TEST_TUN_SWITCH").unwrap();
    assert!(matches!(
        scenario.as_str(),
        "cancel" | "probe" | "roundtrip"
    ));
    exercise_tun(Some(scenario.as_str())).await;
}

async fn serve_probe(
    mut socket: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    fail_probe: bool,
) -> std::io::Result<()> {
    let mut header = [0; 2];
    socket.read_exact(&mut header).await?;
    if header[0] != 5 {
        return Ok(());
    }
    let mut methods = vec![0; header[1] as usize];
    socket.read_exact(&mut methods).await?;
    if !methods.contains(&0) {
        return socket.write_all(&[5, 255]).await;
    }
    socket.write_all(&[5, 0]).await?;
    let mut target = [0; 10];
    socket.read_exact(&mut target).await?;
    if target != [5, 1, 0, 1, 198, 51, 100, 20, 0, 80] {
        return socket.write_all(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0]).await;
    }
    serve_health(socket, fail_probe).await
}

async fn serve_health(
    mut socket: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    fail_probe: bool,
) -> std::io::Result<()> {
    socket.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        if request.len() >= 8192 {
            return Ok(());
        }
        request.push(socket.read_u8().await?);
    }
    if !request.starts_with(b"GET /health ") {
        return Ok(());
    }
    // Only fail when the elevated helper has captured the network. The
    // initial and restored node probes must both receive 204.
    #[cfg(windows)]
    if fail_probe && tun::windows::recovery_pending()? {
        return socket.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
    }
    #[cfg(not(windows))]
    let _ = fail_probe;
    socket
        .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
        .await
}

#[tokio::test]
async fn abandoned_socks_handshake_returns_io_error_without_panicking() {
    let (mut client, server) = tokio::io::duplex(64);
    client.write_all(&[5, 1, 0, 5, 1]).await.unwrap();
    client.shutdown().await.unwrap();
    let error = serve_probe(server, false).await.unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
}

async fn exercise_tun(scenario: Option<&str>) {
    #[cfg(not(windows))]
    assert!(scenario.is_none());
    #[cfg(windows)]
    let _guard = NETWORK.lock().await;
    assert_eq!(
        std::env::var("SINGPORT_TUN_ISOLATED_TEST").as_deref(),
        Ok("1")
    );
    let address: Ipv4Addr = std::env::var("SINGPORT_TEST_TUN_ADDRESS")
        .expect("isolated fixture IP")
        .parse()
        .unwrap();
    assert!(tun::provisioned());
    assert!(tun::network_cleared());
    let listener = tokio::net::TcpListener::bind((address, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let fail_probe = scenario == Some("probe");
    let fixture = tokio::spawn(async move {
        loop {
            let (socket, peer) = listener.accept().await.unwrap();
            if peer.ip() != address {
                continue;
            }
            tokio::spawn(async move {
                // Background clients can abandon an in-flight SOCKS handshake.
                // Bound each connection, and let the app verify the actual response.
                let _ = tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    serve_probe(socket, fail_probe),
                )
                .await;
            });
        }
    });
    let temp = tempfile::tempdir().unwrap();
    let cores = CoreBinaries::default().with_overrides(Some(tun::BRIDGE_CORE.into()));
    let app = App::open(
        AppPaths::new(temp.path()),
        AppOptions::new("fixture")
            .with_cores(cores)
            .with_probe_url("http://198.51.100.20/health"),
    )
    .unwrap();
    let import = app
        .import_text(&ImportRequest {
            text: format!("socks://{address}:{port}#TUN-fixture"),
            subscription_id: None,
        })
        .unwrap();
    #[cfg(windows)]
    if let Some(scenario) = scenario.filter(|s| *s != "helper-exit") {
        let proxy = singport_platform::proxy::system_proxy();
        let before = proxy.capture().unwrap();
        let profile_id = import.report.added[0].id;
        let initial = app
            .connect(ConnectionRequest {
                allow_tun_global_fallback: false,
                profile_id,
                mode: TakeoverMode::SystemProxy,
                policy: RoutingPolicy::Global,
            })
            .await
            .unwrap()
            .connection;
        let result = app.set_mode(TakeoverMode::Tun).await;
        let switched = if scenario == "roundtrip" && result.is_ok() {
            let released = proxy.capture().is_ok_and(|state| state == before)
                && !app.paths().takeover_snapshot().exists();
            let back = app.set_mode(TakeoverMode::SystemProxy).await;
            Some((released, back))
        } else {
            None
        };
        // Always disconnect before assertions, even if the UAC choice was
        // different from the selected scenario.
        let restored = app.snapshot().map(|snapshot| snapshot.connection);
        let live = proxy.capture();
        let journal = app.paths().takeover_snapshot().exists();
        let mut forwarded = false;
        if let Ok(state) = &restored
            && let Some(port) = state.inbound_port
        {
            forwarded =
                singport_engine::latency::verify_inbound(port, "http://198.51.100.20/health")
                    .await
                    .is_ok();
        }
        app.disconnect().await.unwrap();
        fixture.abort();
        assert_eq!(proxy.capture().unwrap(), before);
        assert!(!app.paths().takeover_snapshot().exists());
        check_idle();
        if scenario == "roundtrip" {
            let active = result.unwrap().connection;
            assert_eq!(active.mode, TakeoverMode::Tun);
            assert!(active.takeover_applied);
            let (released, back) = switched.unwrap();
            assert!(released);
            back.unwrap();
        } else if scenario == "cancel" {
            let error = result
                .map(|_| ())
                .expect_err("UAC was approved. The cancel scenario requires interactive denial.");
            assert_eq!(error.code, "permission_denied", "{error:?}");
            assert!(
                error
                    .detail
                    .as_deref()
                    .is_some_and(|s| s.contains("已取消")),
                "{error:?}"
            );
        } else {
            let error = result
                .map(|_| ())
                .expect_err("the TUN probe should have returned HTTP 503");
            assert_eq!(error.code, "network_error", "{error:?}");
            assert!(
                error.detail.as_deref().is_some_and(|s| s.contains("503")),
                "{error:?}"
            );
        }
        let restored = restored.unwrap();
        assert!(initial.takeover_applied && restored.takeover_applied && journal && forwarded);
        assert_eq!(restored.phase, ConnectionPhase::Connected);
        assert_eq!(restored.mode, TakeoverMode::SystemProxy);
        assert_eq!(restored.policy, RoutingPolicy::Global);
        assert_eq!(restored.profile_id, Some(profile_id));
        assert!(
            live.unwrap()
                .pointing_at(&singport_platform::ProxyEndpoint::new(
                    "127.0.0.1",
                    restored.inbound_port.unwrap()
                ))
        );
        return;
    }
    let rules_mode = std::env::var("SINGPORT_TEST_TUN_RULES");
    let block_probe = rules_mode.as_deref() == Ok("block");
    let policy = if rules_mode.as_deref() == Ok("1") || block_probe {
        assert!(
            std::hint::black_box(tun::RULE_ROUTING_SUPPORTED),
            "the rule routing fixture requires macOS TUN"
        );
        let applications =
            singport_app::inspect_rule_applications(&std::env::current_exe().unwrap()).unwrap();
        let action = if block_probe { "block" } else { "proxy" };
        app.add_rule_for_applications("ip-cidr", "198.51.100.20/32", action, &applications)
            .unwrap();
        RoutingPolicy::Rule
    } else {
        RoutingPolicy::Global
    };
    #[cfg(windows)]
    let prior = if scenario == Some("helper-exit") {
        session_dirs().unwrap()
    } else {
        Vec::new()
    };
    let snapshot = app
        .connect(ConnectionRequest {
            allow_tun_global_fallback: false,
            profile_id: import.report.added[0].id,
            mode: TakeoverMode::Tun,
            policy,
        })
        .await
        .unwrap();
    assert_eq!(snapshot.connection.phase, ConnectionPhase::Connected);
    assert!(snapshot.connection.takeover_applied);
    assert_eq!(snapshot.connection.policy, policy);
    #[cfg(windows)]
    if scenario == Some("helper-exit") {
        use std::time::{Duration, Instant};
        // The observer may only stop the installed helper whose pipe
        // command names this caller. Never select a process by name alone.
        let armed = tun::windows::recovery_pending().unwrap_or(false);
        let active_dir = session_dirs().map(|mut dirs| {
            dirs.retain(|path| !prior.contains(path));
            dirs
        });
        let files_present = active_dir.as_ref().is_ok_and(|dirs| {
            dirs.len() == 1
                && ["config.json", "check.log", "run.log"]
                    .iter()
                    .all(|name| dirs[0].join(name).is_file())
        });
        eprintln!(
            "before helper termination: session={active_dir:?} files_present={files_present}"
        );
        eprintln!("LEASE_READY caller={}", std::process::id());
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            app.poll_traffic().await;
            if app.snapshot().unwrap().connection.phase != ConnectionPhase::Connected {
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let after = app.snapshot().unwrap().connection;
        let cleared = tun::windows::recovery_pending().is_ok_and(|pending| !pending);
        // Check before explicit disconnect, which could otherwise hide
        // cleanup failures in automatic recovery.
        let removed = active_dir
            .as_ref()
            .is_ok_and(|dirs| dirs.len() == 1 && matches!(dirs[0].try_exists(), Ok(false)));
        let released = tokio::net::TcpStream::connect((
            "127.0.0.1",
            snapshot.connection.inbound_port.unwrap(),
        ))
        .await
        .is_err();
        app.disconnect().await.unwrap();
        fixture.abort();
        check_idle();
        eprintln!(
            "automatic recovery: journal_cleared={cleared} session_removed={removed} port_released={released}"
        );
        assert!(
            files_present && removed,
            "expected cleanup of the live session {active_dir:?}"
        );
        assert!(
            armed && cleared && released,
            "armed={armed} cleared={cleared} released={released}"
        );
        assert_eq!(after.phase, ConnectionPhase::Failed);
        assert_eq!(after.profile_id, snapshot.connection.profile_id);
        assert!(!after.takeover_applied && after.inbound_port.is_none());
        assert!(
            after
                .error
                .as_ref()
                .and_then(|e| e.detail.as_deref())
                .is_some_and(|s| s.contains("TUN helper"))
        );
        return;
    }
    #[cfg(windows)]
    {
        assert!(tun::windows::interface_ready());
        for rejected in [RoutingPolicy::Rule, RoutingPolicy::Direct] {
            let problem = app.set_policy(rejected).await.unwrap_err();
            if rejected == RoutingPolicy::Rule {
                assert_eq!(problem.code, "tun_rules_unsupported");
            }
            let active = app.snapshot().unwrap().connection;
            assert_eq!(active.started_at, snapshot.connection.started_at);
            assert_eq!(active.policy, RoutingPolicy::Global);
            assert_eq!(active.phase, ConnectionPhase::Connected);
            assert!(active.takeover_applied);
            singport_engine::latency::verify_tun_route("http://198.51.100.20/health")
                .await
                .unwrap();
        }
    }
    if policy == RoutingPolicy::Rule {
        let result =
            singport_engine::latency::verify_tun_route("http://198.51.100.20/health").await;
        assert_eq!(result.is_err(), block_probe, "{result:?}");
    }
    assert!(!tun::network_cleared());
    #[cfg(target_os = "macos")]
    assert!(mac_tun_dns_advertised());
    assert_eq!(
        app.disconnect().await.unwrap().connection.phase,
        ConnectionPhase::Disconnected
    );
    assert!(tun::network_cleared());
    #[cfg(windows)]
    assert!(!tun::windows::recovery_pending().unwrap());
    #[cfg(target_os = "macos")]
    assert!(!mac_tun_dns_advertised());
    fixture.abort();
}
