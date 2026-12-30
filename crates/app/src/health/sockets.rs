//! Short-lived macOS observations for the explicit diagnostics window.
//! lsof groups its records by PID. Never merge identically named processes
//! or publish PIDs, remote addresses, file descriptors, or socket tuples.
use serde_json::{Value, json};
use std::{
    net::{IpAddr, SocketAddr},
    process::Command,
    time::Duration,
};

fn external(ip: IpAddr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    match ip {
        IpAddr::V4(v) => {
            !v.is_private()
                && !v.is_link_local()
                && !v.is_broadcast()
                && !matches!(v.octets(), [100, 64..=127, _, _])
        }
        IpAddr::V6(v) => !v.is_unique_local() && !v.is_unicast_link_local(),
    }
}

#[derive(Default)]
struct Process<'a> {
    name: &'a str,
    mixed: u32,
    pending: u32,
}
fn project(text: &str, port: u16) -> Vec<Value> {
    let mut rows = Vec::new();
    let mut process = Process::default();
    let mut peer = None;
    for line in text.lines().chain(["p"]) {
        if line.starts_with('p') {
            if process.pending > 0 && !process.name.is_empty() {
                rows.push(
                    json!({"process":process.name.chars().take(80).collect::<String>(),
                    "mixed":process.mixed,"pending":process.pending}),
                );
            }
            process = Process::default();
            peer = None;
        } else if let Some(name) = line.strip_prefix('c') {
            process.name = name.rsplit('/').next().unwrap_or("");
        } else if line.starts_with('f') {
            peer = None;
        } else if let Some(name) = line.strip_prefix('n') {
            peer = name
                .split_once("->")
                .and_then(|(_, v)| v.parse::<SocketAddr>().ok());
        } else if let Some(state) = line.strip_prefix("TST=")
            && let Some(addr) = peer.take()
        {
            let ip = addr.ip().to_canonical();
            match state {
                "SYN_SENT" if external(ip) => process.pending += 1,
                "ESTABLISHED" if ip.is_loopback() && addr.port() == port => process.mixed += 1,
                _ => {}
            }
        }
    }
    rows.sort_by_key(|r| std::cmp::Reverse(r["mixed"].as_u64()));
    rows.truncate(30);
    rows
}
pub(super) async fn observe(port: u16) -> Option<Vec<Value>> {
    tokio::time::timeout(
        Duration::from_secs(3),
        tokio::task::spawn_blocking(move || {
            let id = Command::new("/usr/bin/id").arg("-u").output().ok()?;
            let uid = std::str::from_utf8(&id.stdout)
                .ok()?
                .trim()
                .parse::<u32>()
                .ok()?;
            if !id.status.success() || uid == 0 {
                return None;
            }
            let out = Command::new("/usr/sbin/lsof")
                .args([
                    "-nP",
                    "+c",
                    "0",
                    "-a",
                    "-u",
                    &uid.to_string(),
                    "-iTCP",
                    "-sTCP:SYN_SENT,ESTABLISHED",
                    "-FpcnT",
                ])
                .output()
                .ok()?;
            if !out.status.success() || out.stdout.len() > 4 * 1024 * 1024 {
                return None;
            }
            Some(project(&String::from_utf8_lossy(&out.stdout), port))
        }),
    )
    .await
    .ok()?
    .ok()?
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn correlation_uses_process_boundaries_and_never_emits_addresses() {
        let rows = project(
            "p11\ncApp\nf1\nnx->127.0.0.1:10810\nTST=ESTABLISHED\nf2\nnx->192.0.2.1:443\nTST=SYN_SENT\np12\ncApp\nf4\nnx->[2001:db8::1]:443\nTST=SYN_SENT\nf5\nnx->10.0.0.1:80\nTST=SYN_SENT",
            10810,
        );
        assert_eq!(
            rows,
            vec![
                json!({"process":"App","mixed":1,"pending":1}),
                json!({"process":"App","mixed":0,"pending":1})
            ]
        );
    }
    #[tokio::test]
    #[ignore = "opt-in macOS user socket readback"]
    async fn local_socket_readback() {
        let rows = observe(10810).await.unwrap();
        println!(
            "pending processes={}, with local proxy={}",
            rows.len(),
            rows.iter()
                .filter(|r| r["mixed"].as_u64().unwrap() > 0)
                .count()
        );
    }
}
