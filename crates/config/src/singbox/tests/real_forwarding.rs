//! Opt-in integration tests against the packaged sing-box. No OS proxy or TUN.
use super::*;
use std::{
    io::{BufRead, BufReader, Write},
    net::{TcpListener, TcpStream, UdpSocket},
    path::PathBuf,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

struct Fixture {
    core: PathBuf,
    dir: PathBuf,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}
struct Kernel(Child);
impl Drop for Kernel {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
impl Fixture {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("singport-forward-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let core =
            std::fs::canonicalize(std::env::var_os("SINGPORT_TEST_SING_BOX").unwrap()).unwrap();
        Self { core, dir }
    }

    fn generate(&self, args: &[&str]) -> String {
        let result = Command::new(&self.core)
            .arg("generate")
            .args(args)
            .output()
            .unwrap();
        assert!(result.status.success());
        String::from_utf8(result.stdout).unwrap()
    }

    fn start(&self, name: &str, config: &Value) -> Kernel {
        let file = self.dir.join(name);
        std::fs::write(&file, config.to_string()).unwrap();
        Kernel(
            Command::new(&self.core)
                .current_dir(&self.dir)
                .args(["run", "-c"])
                .arg(file)
                .stdout(Stdio::null())
                .spawn()
                .unwrap(),
        )
    }

    fn keys(&self) -> (String, String) {
        let keys = self.generate(&["wg-keypair"]);
        let read = |label: &str| {
            keys.lines()
                .find_map(|line| line.strip_prefix(label))
                .unwrap()
                .trim()
                .to_owned()
        };
        (read("PrivateKey:"), read("PublicKey:"))
    }
}

fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").unwrap()
}
fn port(sock: &TcpListener) -> u16 {
    sock.local_addr().unwrap().port()
}

fn request(client: &mut Kernel, port: u16, backend: &TcpListener, bootstrap: bool) {
    let deadline = Instant::now() + Duration::from_secs(12);
    let mut socket = loop {
        if let Ok(s) = TcpStream::connect(("127.0.0.1", port)) {
            break s;
        }
        assert!(
            client.0.try_wait().unwrap().is_none() && Instant::now() < deadline,
            "client failed to start"
        );
        thread::sleep(Duration::from_millis(50));
    };
    socket
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let auth = if bootstrap {
        "Proxy-Authorization: Basic cHJvYmU6dGVzdA==\r\n"
    } else {
        ""
    };
    let id = uuid::Uuid::new_v4();
    write!(socket,"GET http://10.22.0.1:8080/{id} HTTP/1.1\r\nHost: 10.22.0.1:8080\r\n{auth}Connection: close\r\n\r\n").unwrap();
    // The target differs from the local backend. Only the remote routing rule
    // can deliver this request, so a direct connection cannot pass.
    backend.set_nonblocking(true).unwrap();
    let mut target = loop {
        match backend.accept() {
            Ok((s, _)) => break s,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(30))
            }
            _ => panic!("no request arrived at the backend (bootstrap={bootstrap})"),
        }
    };
    target
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut incoming = BufReader::new(&target).lines();
    assert!(incoming.next().unwrap().unwrap().contains(&id.to_string()));
    for line in incoming {
        if line.unwrap().is_empty() {
            break;
        }
    }
    write!(
        target,
        "HTTP/1.1 200 OK\r\nContent-Length: 36\r\nConnection: close\r\n\r\n{id}"
    )
    .unwrap();
    let mut response = BufReader::new(socket);
    let mut status = String::new();
    response.read_line(&mut status).unwrap();
    assert!(status.contains(" 200 "), "{status}");
    for line in (&mut response).lines() {
        if line.unwrap().is_empty() {
            break;
        }
    }
    let mut body = [0; 36];
    std::io::Read::read_exact(&mut response, &mut body).unwrap();
    assert_eq!(body.as_slice(), id.to_string().as_bytes());
}

fn verify(scheme: &str) {
    let f = Fixture::new();
    let backend = listener();
    let server_port = if scheme == "naive+https" {
        port(&listener())
    } else {
        UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    };
    let mut remote = json!({
        "log":{"level":"warn"},
        "outbounds":[{"type":"direct","tag":"direct"}],
        "route":{"rules":[{"network":"tcp","override_address":"127.0.0.1","override_port":port(&backend),"outbound":"direct"}]}
    });
    let mut trust = None;
    let link = if scheme == "wg" {
        let (sk, sp) = f.keys();
        let (ck, cp) = f.keys();
        remote["endpoints"] = json!([{"type":"wireguard","tag":"server","system":false,
            "address":["10.22.0.1/32"],"listen_port":server_port,"private_key":sk,
            "peers":[{"public_key":cp,"allowed_ips":["10.22.0.2/32"]}]}]);
        let encode =
            |s: &str| url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
        format!(
            "wg://{}@127.0.0.1:{server_port}?publickey={}&address=10.22.0.2%2F32",
            encode(&ck),
            encode(&sp)
        )
    } else {
        let pem = f.generate(&["tls-keypair", "naive.example.com"]);
        let (key, cert) = pem.split_once("-----BEGIN CERTIFICATE-----").unwrap();
        let cert = format!("-----BEGIN CERTIFICATE-----{cert}");
        let quic = scheme == "naive+quic";
        let (network, alpn) = if quic { ("udp", "h3") } else { ("tcp", "h2") };
        remote["inbounds"] = json!([{"type":"naive","listen":"127.0.0.1","listen_port":server_port,"network":network,
            "users":[{"username":"fixture","password":"p@ss:word"}],
            "tls":{"enabled":true,"certificate":cert,"key":key,"alpn":[alpn]}}]);
        trust = Some(cert);
        format!("{scheme}://fixture:p%40ss%3Aword@127.0.0.1:{server_port}?sni=naive.example.com")
    };
    let mut server = f.start("remote.json", &remote);
    let mut session = plan(singport_domain::parse_share_link(&link).unwrap());
    session.data_dir = f.dir.display().to_string();
    // The fixture destination is a private address inside the test tunnel.
    session.lan_direct = false;
    session.policy = RoutingMode::Global;
    let inbound = listener();
    session.inbound.port = port(&inbound);
    session.api.port = port(&listener());
    drop(inbound);
    for bootstrap in [false, true] {
        let listen = if bootstrap {
            port(&listener())
        } else {
            session.inbound.port
        };
        let body = if bootstrap {
            pac_bootstrap(&session, listen, "test").unwrap()
        } else {
            crate::emit(&session).unwrap().body
        };
        let mut config: Value = serde_json::from_str(&body).unwrap();
        if let Some(cert) = &trust {
            // Only trust this fixture certificate, without touching system trust.
            config["outbounds"][0]["tls"]["certificate"] = json!(cert);
        }
        let mut client = f.start("client.json", &config);
        assert!(server.0.try_wait().unwrap().is_none());
        request(&mut client, listen, &backend, bootstrap);
    }
}

#[test]
#[ignore = "requires the Windows release sing-box and adjacent libcronet.dll"]
fn naive_https_and_quic_forward_real_requests() {
    verify("naive+https");
    verify("naive+quic");
}

#[test]
#[ignore = "requires SINGPORT_TEST_SING_BOX"]
fn wireguard_forwards_real_requests() {
    verify("wg");
}
