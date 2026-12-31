//! Privileged platform bridge. It never reads a user config or executes a path
//! supplied by the client. The user kernel remains unprivileged.
use std::io::{BufRead, BufReader, Read, Write};
#[cfg(target_os = "linux")]
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use singport_platform::tun::{ADDRESS, ADDRESS_V6, BRIDGE_CORE, TunRequest};
#[cfg(target_os = "linux")]
use singport_platform::tun::{INTERFACE, ROUTE_TABLE, RULE_INDEX, ip_query};
#[cfg(unix)]
use singport_platform::tun::{network_cleared, trusted_executable};

#[cfg(target_os = "macos")]
#[path = "tun_macos_dns.rs"]
mod macos_dns;

/// Destinations the OS route layer keeps out of TUN: the node itself and the
/// fixed infrastructure exceptions, plus the private ranges while the LAN
/// switch is on. The tables come from the domain crate so the kernel emitter
/// and the TUN bridge cannot drift apart.
fn route_exclude_address(request: &TunRequest, peers: &[String]) -> Vec<String> {
    let mut exclude = vec![format!("{}/32", request.upstream)];
    exclude.extend(
        singport_domain::FIXED_DIRECT_CIDRS
            .iter()
            .map(|cidr| (*cidr).to_owned()),
    );
    if request.lan_direct {
        exclude.extend(
            singport_domain::LAN_DIRECT_CIDRS
                .iter()
                .map(|cidr| (*cidr).to_owned()),
        );
        // LAN_DIRECT_CIDRS already includes the Tailscale IPv6 ULA.
        for peer in peers {
            if !peer.contains(':') && peer != &exclude[0] {
                exclude.push(peer.clone());
            }
        }
    }
    exclude
}

pub fn bridge_config(request: &TunRequest) -> serde_json::Value {
    let peers = if request.lan_direct {
        singport_platform::tun::tailscale_routes()
    } else {
        Vec::new()
    };
    bridge_with_routes(request, &peers)
}

fn bridge_with_routes(request: &TunRequest, peers: &[String]) -> serde_json::Value {
    let config = serde_json::json!({
        "log": {"disabled": true},
        "dns": {"servers": [{"type":"https","tag":"remote","server":"1.1.1.1","detour":"bridge"}],"final":"remote"},
        "inbounds": [{
            "type": "tun", "tag":"tun",
            "address": [ADDRESS, format!("{ADDRESS_V6}/126")],
            "mtu": 1500, "auto_route": true,
            "stack": "system",
            "route_exclude_address": route_exclude_address(request, peers)
        }],
        "outbounds": [{"type":"socks","tag":"bridge","server":"127.0.0.1","server_port":request.socks_port}],
        "route": {"rules":[
            {"ip_cidr": [format!("{}/32", singport_platform::tun::ADDRESS_V4), format!("{ADDRESS_V6}/128")], "action":"reject","method":"drop"},
            {"action":"sniff"},{"protocol":"dns","action":"hijack-dns"}],
            "final":"bridge"}
    });
    let mut config = config;
    if let Some(ip) = request.doh {
        config["dns"]["servers"][0]["server"] = serde_json::json!(ip);
    }
    if let Some(password) = &request.bridge_password {
        config["outbounds"][0]["username"] = serde_json::json!("tun");
        config["outbounds"][0]["password"] = serde_json::json!(password);
    }
    #[cfg(target_os = "macos")]
    {
        config["inbounds"][0]["stack"] = serde_json::json!("gvisor");
        config["route"]["rules"]
            .as_array_mut()
            .expect("fixed route rules")
            .insert(
                0,
                serde_json::json!({
                    "ip_cidr": [format!("{}/32", singport_platform::tun::MAC_DNS_ADDRESS)],
                    "port": 53,
                    "action": "hijack-dns"
                }),
            );
    }
    #[cfg(target_os = "linux")]
    {
        let inbound = &mut config["inbounds"][0];
        inbound["interface_name"] = serde_json::json!(INTERFACE);
        inbound["strict_route"] = serde_json::json!(true);
        inbound["iproute2_table_index"] = serde_json::json!(ROUTE_TABLE);
        inbound["iproute2_rule_index"] = serde_json::json!(RULE_INDEX);
    }
    #[cfg(windows)]
    {
        let inbound = &mut config["inbounds"][0];
        inbound["interface_name"] = serde_json::json!(singport_platform::tun::INTERFACE);
        inbound["strict_route"] = serde_json::json!(true);
    }
    if let Some(rules) = &request.rules {
        use singport_platform::tun::{TunRuleAction, TunRuleTarget};

        // Re-evaluate rules per UDP destination, even on a shared source socket.
        config["inbounds"][0]["udp_mapping"] = serde_json::json!("address_and_port_dependent");
        #[cfg(target_os = "macos")]
        {
            config["outbounds"][0]["bind_interface"] = serde_json::json!("lo0");
        }
        #[cfg(target_os = "linux")]
        {
            config["outbounds"][0]["bind_interface"] = serde_json::json!("lo");
        }
        config["outbounds"]
            .as_array_mut()
            .expect("fixed outbounds")
            .push(serde_json::json!({"type":"direct","tag":"direct"}));
        config["route"]["auto_detect_interface"] = serde_json::json!(true);
        config["route"]["default_domain_resolver"] = serde_json::json!("remote");
        config["route"]["final"] = serde_json::json!("direct");
        // Defensive fallback if a packet still reaches the rule gateway.
        // The global gateway passes such traffic to the user core instead.
        if request.lan_direct && !peers.is_empty() {
            config["outbounds"].as_array_mut().unwrap().push(serde_json::json!({
                "type":"direct","tag":"tailscale-direct","bind_interface":singport_domain::TAILSCALE_INTERFACE
            }));
            config["route"]["rules"]
                .as_array_mut()
                .unwrap()
                .push(serde_json::json!({
                    "ip_cidr":peers,"outbound":"tailscale-direct"
                }));
        }
        let route = config["route"]["rules"]
            .as_array_mut()
            .expect("fixed route rules");
        for rule in rules {
            let mut value = match rule.action {
                TunRuleAction::Proxy => serde_json::json!({"action":"route","outbound":"bridge"}),
                TunRuleAction::Direct => serde_json::json!({"action":"route","outbound":"direct"}),
                TunRuleAction::Block => serde_json::json!({"action":"reject"}),
            };
            match &rule.target {
                TunRuleTarget::Any => {}
                TunRuleTarget::Domain(target) => value["domain"] = serde_json::json!([target]),
                TunRuleTarget::DomainSuffix(target) => {
                    value["domain_suffix"] = serde_json::json!([target])
                }
                TunRuleTarget::DomainSuffixList(values) => {
                    value["domain_suffix"] = serde_json::json!(values)
                }
                TunRuleTarget::IpCidr(target) => value["ip_cidr"] = serde_json::json!([target]),
            }
            // Different fields in one sing-box rule are AND-ed; path and name
            // matchers are alternatives ("or"), so each field needs its own rule.
            for (field, values) in [
                ("process_name", &rule.process_names),
                ("process_path", &rule.applications),
            ] {
                if values.is_empty() {
                    continue;
                }
                let mut variant = value.clone();
                variant[field] = serde_json::json!(values);
                route.push(variant);
            }
            if rule.applications.is_empty() && rule.process_names.is_empty() {
                route.push(value);
            }
        }
    }
    config
}

struct Bridge(Child);

impl Bridge {
    fn spawn(mut command: Command) -> anyhow::Result<Self> {
        #[cfg(windows)]
        singport_platform::tun::windows::prepare_core(&mut command)?;
        Ok(Self(command.spawn()?))
    }
}

impl Bridge {
    fn stop(&mut self) -> anyhow::Result<()> {
        if self.0.try_wait()?.is_none() {
            #[cfg(unix)]
            {
                // SAFETY: the child is owned and unreaped, so the PID cannot be reused.
                unsafe { libc::kill(self.0.id() as libc::pid_t, libc::SIGTERM) };
            }
            #[cfg(windows)]
            singport_platform::tun::windows::request_core_stop(&self.0);
            let deadline = Instant::now() + Duration::from_secs(4);
            while self.0.try_wait()?.is_none() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(30));
            }
            if self.0.try_wait()?.is_none() {
                self.0.kill()?;
            }
        }
        self.0.wait()?;
        Ok(())
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

#[cfg(unix)]
pub fn serve() -> anyhow::Result<()> {
    // SAFETY: querying process identity has no side effects.
    if unsafe { libc::geteuid() } != 0 {
        bail!("TUN helper must be invoked by the administrator's sudo policy");
    }
    #[cfg(target_os = "macos")]
    singport_platform::tun::validate_apple_install()?;
    serve_io(std::io::stdin(), &mut std::io::stdout())
}

#[cfg(windows)]
struct BlockingPipe<T>(tokio::runtime::Handle, T);

#[cfg(windows)]
impl<T: tokio::io::AsyncRead + Unpin> Read for BlockingPipe<T> {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        use tokio::io::AsyncReadExt;
        self.0.block_on(self.1.read(bytes))
    }
}

#[cfg(windows)]
impl<T: tokio::io::AsyncWrite + Unpin> Write for BlockingPipe<T> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        use tokio::io::AsyncWriteExt;
        self.0.block_on(self.1.write(bytes))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        use tokio::io::AsyncWriteExt;
        self.0.block_on(self.1.flush())
    }
}

#[cfg(windows)]
pub fn serve_windows(nonce: &str, caller: u32) -> anyhow::Result<()> {
    use singport_platform::tun::windows;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_io()
        .build()?;
    let pipe = {
        let _entered = runtime.enter();
        windows::open_for_helper(nonce, caller)?
    };
    let (reader, writer) = tokio::io::split(pipe);
    let reader = BlockingPipe(runtime.handle().clone(), reader);
    let mut writer = BlockingPipe(runtime.handle().clone(), writer);
    let mut stage = "lock";
    let result = (|| {
        let _lock = windows::lock_runtime()?;
        stage = "restore";
        windows::restore_network()?;
        stage = "guard";
        windows::guard_core_lifetime()?;
        stage = "bridge";
        let bridge = serve_io(reader, &mut writer);
        // serve_io drops the core before returning, including startup errors.
        if bridge.is_ok() {
            stage = "recovery";
        }
        let recovery = windows::restore_network();
        if let Err(error) = recovery {
            bail!("Windows TUN network recovery failed: {error}; bridge result: {bridge:?}");
        }
        bridge
    })();
    if let Err(error) = &result {
        let detail: String = format!("error: {error:#}")
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .take(480)
            .collect();
        // Keep a copy where the administrator can read it after the helper exits;
        // the pipe message can race with the application's request write.
        let log_path = std::path::Path::new(windows::RUNTIME).join("helper.log");
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
        {
            use std::io::Write;
            let _ = writeln!(file, "stage={stage} {detail}");
        }
        let _ = writeln!(writer, "{detail}");
        let _ = writer.flush();
    }
    result
}

#[cfg(windows)]
pub fn recover_windows() -> anyhow::Result<()> {
    use singport_platform::tun::windows;
    let _lock = windows::lock_runtime()?;
    windows::restore_network()?;
    Ok(())
}

// The wire delimiter is outside the JSON payload budget.
fn read_request(input: impl BufRead) -> Option<TunRequest> {
    let mut frame = Vec::new();
    input
        .take(singport_platform::tun::MAX_REQUEST_BYTES + 1)
        .read_until(b'\n', &mut frame)
        .ok()?;
    serde_json::from_slice(frame.strip_suffix(b"\n")?).ok()
}

fn serve_io(reader: impl Read + Send + 'static, writer: &mut dyn Write) -> anyhow::Result<()> {
    #[cfg(unix)]
    trusted_executable(BRIDGE_CORE.as_ref())
        .context("validating administrator-installed TUN core")?;
    #[cfg(windows)]
    use singport_platform::tun::windows::network_cleared;
    #[cfg(target_os = "linux")]
    let runtime = "/run";
    #[cfg(target_os = "macos")]
    let runtime = "/private/var/run";
    #[cfg(windows)]
    let runtime = singport_platform::tun::windows::RUNTIME;
    #[cfg(unix)]
    let lock = singport_platform::acquire_single_instance(
        &std::path::Path::new(runtime).join("singport-tun-bridge.lock"),
    )?;
    #[cfg(unix)]
    let singport_platform::InstanceOutcome::Primary(_lock) = lock else {
        bail!("TUN bridge already in use")
    };
    if !network_cleared() {
        bail!("TUN device or routes already present, or network state unavailable");
    }
    #[cfg(target_os = "linux")]
    if !std::path::Path::new("/dev/net/tun").exists() {
        bail!("TUN device unavailable");
    }
    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    let (eof_sender, eof) = std::sync::mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut input = BufReader::new(reader);
        let Some(request) = read_request(&mut input) else {
            return;
        };
        if sender.send(request).is_err() {
            return;
        }
        // EOF is the lease; any extra data terminates it, never a new command.
        let mut byte = [0];
        let _ = input.read(&mut byte);
        let _ = eof_sender.send(());
    });
    let request = receiver.recv_timeout(Duration::from_secs(5))?;
    request.validate()?;
    let directory = tempfile::Builder::new()
        .prefix("singport-tun-")
        .tempdir_in(runtime)?;
    let config = directory.path().join("config.json");
    std::fs::write(&config, serde_json::to_vec(&bridge_config(&request))?)?;
    let build = |action: &str| {
        let mut command = Command::new(BRIDGE_CORE);
        command
            .arg(action)
            .arg("-c")
            .arg(&config)
            .arg("-D")
            .arg(directory.path())
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null());
        #[cfg(windows)]
        {
            // A cleared environment without SystemRoot prevents the Windows
            // loader and Wintun from initializing.
            command
                .env("SystemRoot", r"C:\Windows")
                .env("WINDIR", r"C:\Windows")
                .env("PATH", r"C:\Windows\System32")
                .current_dir(
                    std::path::Path::new(BRIDGE_CORE)
                        .parent()
                        .expect("core directory"),
                );
        }
        #[cfg(not(windows))]
        command.current_dir(directory.path());
        if let Ok(log) = std::fs::File::create(directory.path().join(format!("{action}.log"))) {
            command.stderr(Stdio::from(log));
        } else {
            command.stderr(Stdio::null());
        }
        #[cfg(target_os = "linux")]
        {
            // SAFETY: getpid/prctl/getppid are async-signal-safe in the pre-exec
            // child. The parent identity check closes the fork-to-prctl race.
            let parent = unsafe { libc::getpid() };
            unsafe {
                command.pre_exec(move || {
                    if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) != 0
                        || libc::getppid() != parent
                    {
                        return Err(std::io::Error::from_raw_os_error(libc::EIO));
                    }
                    Ok(())
                });
            }
        }
        command
    };
    let mut check = Bridge::spawn(build("check"))?;
    let check_deadline = Instant::now() + Duration::from_secs(8);
    loop {
        if let Some(status) = check.0.try_wait()? {
            if !status.success() {
                bail!(
                    "bridge core rejected configuration: {}",
                    log_tail(&directory.path().join("check.log"))
                )
            }
            break;
        }
        if Instant::now() >= check_deadline || lease_ended(&eof) {
            bail!("bridge check interrupted")
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    #[cfg(windows)]
    singport_platform::tun::windows::capture_network()
        .context("saving Windows interface state before TUN takeover")?;
    let mut bridge = Bridge::spawn(build("run"))?;
    let deadline = Instant::now() + Duration::from_secs(10);
    let owned_interface = loop {
        if bridge.0.try_wait()?.is_some() {
            bail!(
                "bridge core exited before TUN was ready: {}",
                log_tail(&directory.path().join("run.log"))
            )
        }
        if lease_ended(&eof) || Instant::now() >= deadline {
            bail!("TUN startup interrupted")
        }
        if let Some(interface) = interface_ready() {
            break interface;
        }
        std::thread::sleep(Duration::from_millis(80));
    };
    #[cfg(target_os = "macos")]
    let dns = macos_dns::Lease::start()?;
    writer.write_all(b"ready\n")?;
    writer.flush()?;
    loop {
        if bridge.0.try_wait()?.is_some() || lease_ended(&eof) {
            break;
        }
        std::thread::sleep(Duration::from_millis(80));
    }
    #[cfg(target_os = "macos")]
    dns.stop()?;
    bridge.stop()?;
    let deadline = Instant::now() + Duration::from_secs(2);
    while !network_cleared() || route_still_owned(&owned_interface) {
        if Instant::now() >= deadline {
            bail!("TUN interface or route still exists")
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    Ok(())
}

fn log_tail(path: &std::path::Path) -> String {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let mut lines: Vec<&str> = text.lines().rev().take(4).collect();
    lines.reverse();
    let joined = lines.join(" | ");
    if joined.is_empty() {
        "no core output".to_owned()
    } else {
        joined
    }
}

fn lease_ended(eof: &std::sync::mpsc::Receiver<()>) -> bool {
    !matches!(eof.try_recv(), Err(std::sync::mpsc::TryRecvError::Empty))
}

#[cfg(target_os = "linux")]
fn interface_ready() -> Option<String> {
    let table = ROUTE_TABLE.to_string();
    let ready = ip_query(&["-o", "addr", "show", "dev", INTERFACE])
        .is_some_and(|text| text.contains(ADDRESS))
        && ["-4", "-6"].into_iter().all(|family| {
            ip_query(&[family, "route", "show", "table", &table])
                .is_some_and(|text| text.contains(INTERFACE))
                && ip_query(&[family, "-N", "rule", "show"]).is_some_and(|text| {
                    text.lines().any(|line| {
                        line.split_ascii_whitespace()
                            .collect::<Vec<_>>()
                            .windows(2)
                            .any(|pair| pair == ["lookup", &table])
                    })
                })
        });
    ready.then(|| INTERFACE.to_owned())
}

#[cfg(target_os = "macos")]
fn interface_ready() -> Option<String> {
    let interface = singport_platform::tun::mac_interface()?;
    singport_platform::tun::mac_has_capture_routes(&interface).then_some(interface)
}

#[cfg(windows)]
fn interface_ready() -> Option<String> {
    singport_platform::tun::windows::interface_ready()
        .then(|| singport_platform::tun::INTERFACE.to_owned())
}

fn route_still_owned(interface: &str) -> bool {
    #[cfg(target_os = "macos")]
    return singport_platform::tun::mac_has_residual_routes(interface);
    #[cfg(not(target_os = "macos"))]
    {
        let _ = interface;
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_limit_excludes_the_newline() {
        let mut payload = br#"{"socks_port":10808,"upstream":"192.0.2.99","rules":null}"#.to_vec();
        payload.resize(singport_platform::tun::MAX_REQUEST_BYTES as usize, b' ');
        assert!(read_request(payload.as_slice()).is_none());
        payload.push(b'\n');
        assert!(read_request(payload.as_slice()).is_some());
        payload.insert(0, b' ');
        assert!(read_request(payload.as_slice()).is_none());
    }

    #[test]
    fn platform_configuration_keeps_the_privileged_bridge_narrow() {
        let request = TunRequest {
            doh: None,
            socks_port: 10808,
            bridge_password: None,
            upstream: "192.0.2.99".parse().unwrap(),
            rules: None,
            lan_direct: true,
        };
        let config = bridge_config(&request);
        let inbound = &config["inbounds"][0];
        assert_eq!(config["outbounds"][0]["server"], "127.0.0.1");
        assert_eq!(config["outbounds"][0]["server_port"], 10808);
        assert!(
            inbound["route_exclude_address"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v == "192.0.2.99/32")
        );
        let rules = config["route"]["rules"].as_array().unwrap();
        assert!(rules.iter().any(|rule| rule["action"] == "reject"
            && rule["method"] == "drop"
            && rule["ip_cidr"][0] == format!("{}/32", singport_platform::tun::ADDRESS_V4)));
        #[cfg(target_os = "macos")]
        {
            assert!(inbound.get("interface_name").is_none());
            assert!(inbound.get("iproute2_table_index").is_none());
            assert_eq!(rules[0]["action"], "hijack-dns");
            assert_eq!(rules[0]["port"], 53);
            assert_eq!(
                rules[0]["ip_cidr"][0],
                format!("{}/32", singport_platform::tun::MAC_DNS_ADDRESS)
            );
        }
        #[cfg(windows)]
        {
            assert_eq!(inbound["interface_name"], singport_platform::tun::INTERFACE);
            assert_eq!(inbound["strict_route"], true);
            assert!(inbound.get("iproute2_table_index").is_none());
        }
    }

    #[test]
    fn authenticated_handoff_only_sets_credentials_on_the_socks_outbound() {
        let request = TunRequest {
            doh: None,
            socks_port: 10814,
            upstream: "192.0.2.99".parse().unwrap(),
            bridge_password: Some("a".repeat(32)),
            rules: Some(Vec::new()),
            lan_direct: true,
        };
        let config = bridge_config(&request);
        assert_eq!(config["outbounds"][0]["server_port"], 10814);
        assert_eq!(config["outbounds"][0]["username"], "tun");
        assert_eq!(config["outbounds"][0]["password"], "a".repeat(32));
        assert!(config["inbounds"][0].get("users").is_none());
    }

    #[test]
    fn tailnet_exclusions_follow_lan_policy_in_both_gateway_modes() {
        let peers = [
            "100.127.127.77/32".to_owned(),
            "fd7a:115c:a1e0::/48".to_owned(),
        ];
        for rules in [None, Some(vec![])] {
            for lan_direct in [true, false] {
                let request = TunRequest {
                    doh: None,
                    socks_port: 10808,
                    bridge_password: None,
                    upstream: "192.0.2.99".parse().unwrap(),
                    rules: rules.clone(),
                    lan_direct,
                };
                let config = bridge_with_routes(&request, &peers);
                let excluded = config["inbounds"][0]["route_exclude_address"]
                    .as_array()
                    .unwrap();
                assert_eq!(excluded.iter().any(|p| p == &peers[0]), lan_direct);
                assert!(!excluded.iter().any(|p| p == "100.64.0.0/10"));
                let bound = config["outbounds"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|o| o["bind_interface"] == "Tailscale");
                assert_eq!(bound, lan_direct && rules.is_some());
                if bound {
                    assert_eq!(config["route"]["auto_detect_interface"], true);
                    assert_eq!(
                        config["route"]["rules"].as_array().unwrap().last().unwrap()["ip_cidr"],
                        serde_json::json!(peers)
                    );
                }
            }
        }
    }

    #[test]
    fn lan_direct_switch_controls_the_private_route_exclusions() {
        let mut request = TunRequest {
            doh: None,
            socks_port: 10808,
            bridge_password: None,
            upstream: "192.0.2.99".parse().unwrap(),
            rules: None,
            lan_direct: true,
        };
        let excluded = |request: &TunRequest| -> Vec<String> {
            bridge_config(request)["inbounds"][0]["route_exclude_address"]
                .as_array()
                .unwrap()
                .iter()
                .map(|value| value.as_str().unwrap().to_owned())
                .collect()
        };
        let with_lan = excluded(&request);
        for cidr in singport_domain::FIXED_DIRECT_CIDRS
            .iter()
            .chain(singport_domain::LAN_DIRECT_CIDRS)
        {
            assert!(
                with_lan.iter().any(|value| value == cidr),
                "{cidr} in {with_lan:?}"
            );
        }
        request.lan_direct = false;
        let without_lan = excluded(&request);
        for cidr in singport_domain::FIXED_DIRECT_CIDRS {
            assert!(
                without_lan.iter().any(|value| value == cidr),
                "{cidr} in {without_lan:?}"
            );
        }
        for cidr in singport_domain::LAN_DIRECT_CIDRS {
            assert!(
                !without_lan.iter().any(|value| value == cidr),
                "{cidr} in {without_lan:?}"
            );
        }
        assert!(without_lan.iter().any(|value| value == "192.0.2.99/32"));
    }

    #[cfg(target_os = "macos")]
    fn scoped_rules() -> Vec<singport_platform::tun::TunRule> {
        use singport_platform::tun::{TunRule, TunRuleAction, TunRuleTarget};
        vec![
            TunRule {
                applications: vec!["/Applications/Client.app/Contents/MacOS/Client".into()],
                process_names: Vec::new(),
                target: TunRuleTarget::Domain("example.com".into()),
                action: TunRuleAction::Proxy,
            },
            TunRule {
                applications: vec!["/Applications/Client.app/Contents/MacOS/Client Helper".into()],
                process_names: Vec::new(),
                target: TunRuleTarget::Any,
                action: TunRuleAction::Block,
            },
        ]
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn rule_mode_routes_before_the_socks_bridge_and_defaults_to_direct() {
        let mut request = TunRequest {
            doh: None,
            socks_port: 10808,
            bridge_password: Some("a".repeat(32)),
            upstream: "192.0.2.99".parse().unwrap(),
            rules: Some(scoped_rules()),
            lan_direct: true,
        };
        request.validate().unwrap();
        let config = bridge_config(&request);
        let route = &config["route"];
        assert_eq!(route["final"], "direct");
        assert_eq!(
            config["inbounds"][0]["udp_mapping"],
            "address_and_port_dependent"
        );
        assert_eq!(route["auto_detect_interface"], true);
        assert_eq!(config["outbounds"][0]["bind_interface"], "lo0");
        assert_eq!(config["dns"]["servers"][0]["detour"], "bridge");
        let rules = route["rules"].as_array().unwrap();
        assert_eq!(rules[0]["action"], "hijack-dns");
        assert_eq!(rules[4]["domain"][0], "example.com");
        assert_eq!(
            rules[4]["process_path"][0],
            "/Applications/Client.app/Contents/MacOS/Client"
        );
        assert_eq!(rules[4]["outbound"], "bridge");
        assert_eq!(rules[5]["action"], "reject");
        assert_ne!(rules[4]["process_path"], rules[5]["process_path"]);
        request.rules.as_mut().unwrap()[1].applications.clear();
        assert!(request.validate().is_err());
    }

    #[cfg(windows)]
    #[tokio::test]
    #[ignore = "requires SINGPORT_TEST_SING_BOX and SINGPORT_TEST_TAILSCALE_HTTP (ip:port)"]
    async fn tailnet_gateway_forwards_without_installing_tun_routes() {
        use singport_engine::{KernelProcess, LaunchSpec};
        use singport_platform::tun::{TunRule, TunRuleAction, TunRuleTarget};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
        let addr: std::net::SocketAddrV4 = std::env::var("SINGPORT_TEST_TAILSCALE_HTTP")
            .unwrap()
            .parse()
            .unwrap();
        let core = std::path::PathBuf::from(std::env::var_os("SINGPORT_TEST_SING_BOX").unwrap());
        let mut config = bridge_config(&TunRequest {
            doh: None,
            socks_port: 10808,
            bridge_password: Some("a".repeat(32)),
            upstream: "192.0.2.99".parse().unwrap(),
            lan_direct: true,
            rules: Some(vec![TunRule {
                applications: vec![],
                process_names: vec![],
                target: TunRuleTarget::Any,
                action: TunRuleAction::Block,
            }]),
        });
        assert!(
            config["inbounds"][0]["route_exclude_address"]
                .as_array()
                .unwrap()
                .contains(&serde_json::json!(format!("{}/32", addr.ip())))
        );
        // Exercise the real gateway rules and sockets without changing OS routes.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        config["inbounds"] = serde_json::json!([{
            "type":"mixed","tag":"tun","listen":"127.0.0.1","listen_port":port
        }]);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        std::fs::write(&path, config.to_string()).unwrap();
        drop(listener);
        let mut child = KernelProcess::launch(&LaunchSpec::new(
            singport_domain::CoreKind::SingBox,
            &core,
            vec!["run".into(), "-c".into(), path.display().to_string()],
            dir.path().join("gateway.log"),
        ))
        .await
        .unwrap();
        child
            .wait_ready(port, Duration::from_secs(10))
            .await
            .unwrap();
        let response = tokio::time::timeout(Duration::from_secs(10), async {
            let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
            stream
                .write_all(
                    format!(
                        "GET http://{addr}/ HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await?;
            tokio::io::BufReader::new(stream).lines().next_line().await
        })
        .await;
        child.stop(Duration::from_secs(5)).await.unwrap();
        let status = response.unwrap().unwrap().unwrap();
        assert_eq!(status.split_whitespace().nth(1), Some("200"));
    }

    #[test]
    #[ignore = "set SINGPORT_TEST_SING_BOX to a real local sing-box executable"]
    fn installed_sing_box_accepts_the_generated_bridge_config() {
        let core = std::env::var_os("SINGPORT_TEST_SING_BOX").expect("core executable");
        let request = TunRequest {
            doh: None,
            socks_port: 10808,
            bridge_password: None,
            upstream: "192.0.2.99".parse().unwrap(),
            rules: None,
            lan_direct: true,
        };
        #[cfg(windows)]
        let requests = vec![
            request.clone(),
            TunRequest {
                rules: Some(vec![]),
                bridge_password: Some("a".repeat(32)),
                ..request
            },
        ];
        #[cfg(not(windows))]
        let requests = vec![request];
        #[cfg(target_os = "macos")]
        let requests = {
            let mut rule_request = requests[0].clone();
            let mut table = scoped_rules();
            table.push(singport_platform::tun::TunRule {
                applications: vec![],
                process_names: vec![],
                action: singport_platform::tun::TunRuleAction::Proxy,
                target: singport_platform::tun::TunRuleTarget::DomainSuffixList(
                    (0..6788).map(|i| format!("s{i}.test")).collect(),
                ),
            });
            rule_request.doh = Some("1.0.0.1".parse().unwrap());
            rule_request.rules = Some(table);
            rule_request.bridge_password = Some("a".repeat(32));
            rule_request.validate().unwrap();
            assert_eq!(
                bridge_config(&rule_request)["dns"]["servers"][0]["server"],
                "1.0.0.1"
            );
            [requests, vec![rule_request]].concat()
        };
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.json");
        for request in requests {
            std::fs::write(
                &config,
                serde_json::to_vec(&bridge_config(&request)).unwrap(),
            )
            .unwrap();
            let output = Command::new(&core)
                .args(["check", "-c"])
                .arg(&config)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
}
