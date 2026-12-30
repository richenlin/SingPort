//! End-to-end Windows probes. The SOCKS peer never forwards unrelated traffic.
use super::*;
use std::{
    io,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::SeqCst},
    },
    time::Duration,
};
use tokio::{
    net::{TcpStream, UdpSocket},
    time::timeout,
};

const HEALTH: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 20);
const V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x20);
const ECHO_PORT: u16 = 49371;
const DNS_PEER: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
#[derive(Default)]
struct Observed {
    transport: std::sync::Mutex<Vec<TcpStream>>,
    tls: AtomicUsize,
    plain: AtomicUsize,
}

fn destination(frame: &[u8]) -> Option<(SocketAddr, usize)> {
    let (ip, n) = match *frame.get(3)? {
        1 => (
            IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(frame.get(4..8)?).ok()?)),
            8,
        ),
        4 => (
            IpAddr::V6(Ipv6Addr::from(
                <[u8; 16]>::try_from(frame.get(4..20)?).ok()?,
            )),
            20,
        ),
        _ => return None,
    };
    let port = u16::from_be_bytes(frame.get(n..n + 2)?.try_into().ok()?);
    Some((SocketAddr::new(ip, port), n + 2))
}

fn echo_frame(frame: &[u8], seen: &Observed) -> bool {
    if !frame.starts_with(&[0, 0, 0]) {
        return false;
    }
    let Some((target, offset)) = destination(frame) else {
        return false;
    };
    if target.port() == 53 {
        seen.plain.fetch_add(1, SeqCst);
    }
    target.port() == ECHO_PORT
        && (target.ip() == HEALTH || target.ip() == V6)
        && frame[offset..].starts_with(b"singport-udp-")
}

async fn association(mut stream: TcpStream, seen: Arc<Observed>) -> io::Result<()> {
    let local = stream.local_addr()?;
    let IpAddr::V4(ip) = local.ip() else {
        return Ok(());
    };
    let socket = UdpSocket::bind((ip, 0)).await?;
    let mut reply = vec![5, 0, 0, 1];
    reply.extend(ip.octets());
    reply.extend(socket.local_addr()?.port().to_be_bytes());
    stream.write_all(&reply).await?;
    let mut packet = [0u8; 2048];
    loop {
        tokio::select! {
            _ = stream.read_u8() => return Ok(()),
            incoming = socket.recv_from(&mut packet) => {
                let (len, peer) = incoming?;
                if peer.ip() == ip && echo_frame(&packet[..len], &seen) {
                    socket.send_to(&packet[..len], peer).await?;
                }
            }
        }
    }
}

async fn serve(mut stream: TcpStream, seen: Arc<Observed>) -> io::Result<()> {
    let mut greeting = [0; 2];
    stream.read_exact(&mut greeting).await?;
    if greeting[0] != 5 {
        return Ok(());
    }
    let mut methods = vec![0; greeting[1] as usize];
    stream.read_exact(&mut methods).await?;
    if !methods.contains(&0) {
        return Ok(());
    }
    stream.write_all(&[5, 0]).await?;
    let mut request = [0; 22];
    stream.read_exact(&mut request[..4]).await?;
    let end = match request[3] {
        1 => 10,
        4 => 22,
        _ => return Ok(()),
    };
    stream.read_exact(&mut request[4..end]).await?;
    if request[1] == 3 {
        return association(stream, seen).await;
    }
    let Some((addr, _)) = destination(&request) else {
        return Ok(());
    };
    if request[1] != 1 {
        return Ok(());
    }
    if addr.port() == 80 && (addr.ip() == HEALTH || addr.ip() == V6) {
        return serve_health(stream, false).await;
    }
    if addr.ip() == DNS_PEER && addr.port() == 443 {
        stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        let mut hello = [0; 6];
        stream.read_exact(&mut hello).await?;
        if hello[0] == 22 && hello[1] == 3 && hello[5] == 1 {
            seen.tls.fetch_add(1, SeqCst);
            let upstream = seen.transport.lock().unwrap().pop();
            if let Some(mut relay) = upstream {
                relay.write_all(&hello).await?;
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut relay).await?;
            }
        }
        return Ok(());
    }
    if addr.port() == 53 {
        seen.plain.fetch_add(1, SeqCst);
    }
    stream.write_all(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0]).await
}

async fn echo(ip: IpAddr) -> io::Result<()> {
    let socket = UdpSocket::bind(if ip.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).await?;
    socket.connect((ip, ECHO_PORT)).await?;
    for size in [64, 1200] {
        let mut body = format!("singport-udp-{}", uuid::Uuid::new_v4()).into_bytes();
        body.resize(size, 0xa5);
        socket.send(&body).await?;
        let mut reply = [0u8; 1500];
        let n = timeout(Duration::from_secs(3), socket.recv(&mut reply)).await??;
        if reply[..n] != body {
            return Err(io::Error::other("UDP payload mismatch"));
        }
    }
    Ok(())
}

#[test]
fn echo_only_accepts_complete_unfragmented_test_packets() {
    let seen = Observed::default();
    let mut frame = vec![0, 0, 0, 4];
    frame.extend(V6.octets());
    frame.extend(ECHO_PORT.to_be_bytes());
    frame.extend(b"singport-udp-hello");
    for n in 0..22 {
        assert!(!echo_frame(&frame[..n], &seen));
    }
    assert!(echo_frame(&frame, &seen));
    frame[2] = 1;
    assert!(!echo_frame(&frame, &seen));
    frame[2] = 0;
    frame[20..22].copy_from_slice(&53u16.to_be_bytes());
    assert!(!echo_frame(&frame, &seen));
    assert_eq!(seen.plain.load(SeqCst), 1);
}

// Open the fixture's external leg before TUN takes ownership. Relay only
// the gateway's encrypted connection to Cloudflare. The gateway retains
// the original TLS identity and performs certificate validation itself.
async fn open_transport(port: u16) -> io::Result<TcpStream> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await?;
    stream
        .write_all(
            b"CONNECT cloudflare-dns.com:443 HTTP/1.1\r\nHost: cloudflare-dns.com:443\r\n\r\n",
        )
        .await?;
    let mut reply = Vec::new();
    while !reply.ends_with(b"\r\n\r\n") && reply.len() < 8192 {
        reply.push(stream.read_u8().await?);
    }
    if !reply.starts_with(b"HTTP/1.1 200 ") || !reply.ends_with(b"\r\n\r\n") {
        return Err(io::Error::other("fixture proxy rejected CONNECT"));
    }
    Ok(stream)
}

fn validate_answer(query: &[u8], response: &[u8]) -> bool {
    response.len() >= query.len() + 12
        && query.len() >= 12
        && response[..2] == query[..2]
        && response[2] & 0x82 == 0x80
        && response[3] & 15 == 0
        && response[4..6] == [0, 1]
        && response[6..8] != [0, 0]
        && response[12..query.len()] == query[12..]
}

#[test]
fn dns_answer_must_correspond_to_the_probe_and_contain_answers() {
    let query =
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
    let mut reply = query.to_vec();
    reply[2] = 0x81;
    reply[7] = 1;
    reply.extend_from_slice(b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x20\x00\x04\xc0\x00\x02\x01");
    assert!(validate_answer(query, &reply));
    assert!(!validate_answer(query, &reply[..query.len()]));
    for (at, mask) in [(0, 1), (2, 2), (3, 2), (7, 1), (13, 1)] {
        let mut wrong = reply.clone();
        wrong[at] ^= mask;
        assert!(!validate_answer(query, &wrong));
    }
}

async fn dns_datagram() -> io::Result<()> {
    let socket = UdpSocket::bind("0.0.0.0:0").await?;
    socket.connect("198.51.100.53:53").await?;
    let mut query = uuid::Uuid::new_v4().as_bytes()[..2].to_vec();
    query.extend_from_slice(
        b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01",
    );
    let mut response = [0u8; 512];
    socket.send(&query).await?;
    let n = timeout(Duration::from_secs(6), socket.recv(&mut response)).await??;
    if !validate_answer(&query, &response[..n]) {
        return Err(io::Error::other(format!(
            "unexpected DNS response: length={n} rcode={}",
            response[3] & 15
        )));
    }
    Ok(())
}

async fn dns_path(seen: &Observed) -> bool {
    let (packet, system) = tokio::join!(
        dns_datagram(),
        timeout(
            Duration::from_secs(6),
            tokio::net::lookup_host(("example.org.", 80))
        )
    );
    let resolved = system.is_ok_and(|v| v.is_ok_and(|mut items| items.next().is_some()));
    eprintln!("correlated DNS answer: {packet:?}, Windows resolver: {resolved}");
    packet.is_ok() && resolved && seen.tls.load(SeqCst) > 0 && seen.plain.load(SeqCst) == 0
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "real Windows TUN, requires isolated fixture and elevation"]
async fn windows_dual_stack_and_dns() {
    let _guard = NETWORK.lock().await;
    assert_eq!(
        std::env::var("SINGPORT_TUN_ISOLATED_TEST").as_deref(),
        Ok("1")
    );
    check_idle();
    let ip: Ipv4Addr = std::env::var("SINGPORT_TEST_TUN_ADDRESS")
        .unwrap()
        .parse()
        .unwrap();
    let server = tokio::net::TcpListener::bind((ip, 0)).await.unwrap();
    let address = server.local_addr().unwrap();
    let seen = Arc::new(Observed::default());
    let proxy: u16 = std::env::var("SINGPORT_TEST_DOH_PROXY_PORT")
        .expect("local HTTP proxy for the DoH leg")
        .parse()
        .unwrap();
    for _ in 0..3 {
        let tunnel = timeout(Duration::from_secs(5), open_transport(proxy))
            .await
            .unwrap()
            .unwrap();
        seen.transport.lock().unwrap().push(tunnel);
    }
    let observations = seen.clone();
    let peer = tokio::spawn(async move {
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            let (stream, source) = server.accept().await.unwrap();
            if source.ip() != ip {
                continue;
            }
            while tasks.try_join_next().is_some() {}
            tasks.spawn(timeout(
                Duration::from_secs(20),
                serve(stream, observations.clone()),
            ));
        }
    });
    let dir = tempfile::tempdir().unwrap();
    let app = App::open(
        AppPaths::new(dir.path()),
        AppOptions::new("special")
            .with_cores(CoreBinaries::default().with_overrides(Some(tun::BRIDGE_CORE.into())))
            .with_probe_url("http://198.51.100.20/health"),
    )
    .unwrap();
    let profile_id = app
        .import_text(&ImportRequest {
            text: format!("socks://{address}#dual-stack"),
            subscription_id: None,
        })
        .unwrap()
        .report
        .added[0]
        .id;
    let result = app
        .connect(ConnectionRequest {
            profile_id,
            mode: TakeoverMode::Tun,
            policy: RoutingPolicy::Global,
            allow_tun_global_fallback: false,
        })
        .await;
    if let Err(error) = result {
        app.disconnect().await.unwrap();
        panic!("TUN startup failed: {error:?}");
    }
    let (tcp6, udp4, udp6, dns) = tokio::join!(
        singport_engine::latency::verify_tun_route("http://[2001:db8::20]/health"),
        echo(HEALTH.into()),
        echo(V6.into()),
        dns_path(&seen)
    );
    eprintln!(
        "TCP6={tcp6:?} UDP4={udp4:?} UDP6={udp6:?} DNS={dns} TLS attempts={} plain53={}",
        seen.tls.load(SeqCst),
        seen.plain.load(SeqCst)
    );
    app.disconnect().await.unwrap();
    peer.abort();
    check_idle();
    tcp6.unwrap();
    udp4.unwrap();
    udp6.unwrap();
    assert!(dns);
}
