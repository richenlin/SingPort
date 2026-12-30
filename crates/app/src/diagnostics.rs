//! Translate only errors for the current probe. Raw kernel messages can
//! contain credentials, destination URLs and unrelated user traffic.
use singport_domain::{Profile, Protocol, Transport};
use singport_engine::EngineError;
use singport_ipc::Problem;
use std::{
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    time::Duration,
};

pub(crate) fn uses_udp(profile: &Profile) -> bool {
    matches!(
        profile.protocol,
        Protocol::Hysteria2 { .. } | Protocol::Tuic(_) | Protocol::WireGuard(_)
    ) || matches!(&profile.protocol, Protocol::Naive(n) if n.quic)
        || matches!(profile.transport, Transport::Quic { .. })
}

pub(crate) struct ProbeLog {
    file: PathBuf,
    start: u64,
    destination: String,
}

impl ProbeLog {
    pub(crate) fn begin(file: &Path, url: &str) -> Self {
        let destination = reqwest::Url::parse(url)
            .ok()
            .and_then(|u| Some(format!("{}:{}", u.host_str()?, u.port_or_known_default()?)))
            .unwrap_or_default();
        Self {
            file: file.into(),
            start: file.metadata().map(|m| m.len()).unwrap_or(0),
            destination,
        }
    }

    pub(crate) fn read_reason(&self, udp: bool) -> Option<&'static str> {
        let mut f = std::fs::File::open(&self.file).ok()?;
        let end = f.metadata().ok()?.len();
        if end <= self.start || self.destination.is_empty() {
            return None;
        }
        let start = self.start.max(end.saturating_sub(65536));
        f.seek(SeekFrom::Start(start)).ok()?;
        let mut data = Vec::new();
        f.take(end - start).read_to_end(&mut data).ok()?;
        let prefix = format!("connection: open connection to {} using ", self.destination);
        for line in String::from_utf8_lossy(&data).lines().rev() {
            let Some((_, rest)) = line.split_once(&prefix) else {
                continue;
            };
            if !rest.starts_with("outbound/") && !rest.starts_with("endpoint/") {
                continue;
            }
            let Some((_, cause)) = rest.split_once("[proxy]: ") else {
                continue;
            };
            if let Some(reason) = classify(cause, udp) {
                return Some(reason);
            }
        }
        None
    }

    pub(crate) async fn reason(&self, udp: bool) -> Option<&'static str> {
        // sing-box closes CONNECT before writing its error. Keep the child
        // alive until the line arrives, with a bounded wait on failure only.
        for delay in [0, 20, 50, 100, 100] {
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            if let Some(reason) = self.read_reason(udp) {
                return Some(reason);
            }
        }
        None
    }
}

fn timeout(udp: bool) -> &'static str {
    if udp {
        "UDP 节点探测超时。请检查服务器 UDP 端口、网络连通性和探测目标。"
    } else {
        "节点探测超时。请检查服务器端口、网络连通性和探测目标。"
    }
}

fn classify(cause: &str, udp: bool) -> Option<&'static str> {
    let text = cause.to_ascii_lowercase();
    let has = |patterns: &[&str]| patterns.iter().any(|s| text.contains(s));
    Some(
        if has(&[
            "certificate signed by unknown authority",
            "self-signed certificate",
            "unknown ca",
        ]) {
            "节点证书不受信任。请联系提供方检查证书链，或核对自签名证书。"
        } else if has(&[
            "certificate has expired",
            "not yet valid",
            "certificate expired",
        ]) {
            "节点证书已过期或尚未生效。请检查系统时间和证书有效期。"
        } else if has(&[
            "certificate is valid for",
            "doesn't contain any ip sans",
            "cannot validate certificate for",
            "not valid for any names",
            "hostname mismatch",
        ]) {
            "节点证书与服务器名称不匹配。请核对 SNI 和证书中的域名或 IP。"
        } else if has(&[
            "authentication failed",
            "authentication error",
            "auth failed",
            "invalid credentials",
            "invalid password",
            "incorrect password",
            "bad authentication",
            "unauthorized",
            "proxy authentication required",
        ]) {
            "节点认证失败。请检查用户名、密码或令牌，确认订阅仍有效。"
        } else if has(&[
            "failed to verify certificate",
            "certificate verify failed",
            "x509:",
        ]) {
            "节点证书校验失败。请检查证书链、服务器名称和系统时间。"
        } else if has(&["no such host", "name resolution", "dns:", "lookup "]) {
            "节点域名解析失败。请检查服务器地址和 DNS 设置。"
        } else if has(&["connection refused", "actively refused"]) {
            "连接被拒绝。请检查节点端口和目标服务是否正常运行。"
        } else if has(&["timeout", "timed out", "context deadline exceeded"]) {
            timeout(udp)
        } else if has(&[
            "network is unreachable",
            "no route to host",
            "network is down",
        ]) {
            "无法到达节点。请检查网络连接和路由。"
        } else if has(&["tls handshake", "tls:", "quic protocol error"]) {
            "节点握手失败。请核对协议、TLS 和 SNI 设置。"
        } else {
            return None;
        },
    )
}

pub(crate) async fn probe(
    log: &Path,
    port: u16,
    url: &str,
    password: &str,
    udp: bool,
) -> Result<u32, Problem> {
    let window = ProbeLog::begin(log, url);
    let error = match singport_engine::latency::probe_inbound(port, url, password).await {
        Ok(ms) => return Ok(ms),
        Err(e) => e,
    };
    if let Some(reason) = window.reason(udp).await {
        return Err(Problem::network(reason));
    }
    match error {
        EngineError::Timeout(_) => Err(Problem::network(timeout(udp))),
        EngineError::Network(text) => Err(Problem::network(text)),
        other => Err(crate::error::from_engine(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn distinguish_causes_without_echoing_server_text() {
        for (text, hint) in [
            (
                "x509: certificate signed by unknown authority",
                "证书不受信任",
            ),
            (
                "x509: certificate has expired or is not yet valid",
                "有效期",
            ),
            (
                "x509: certificate is valid for example.org, not example.net",
                "SNI",
            ),
            ("tls: failed to verify certificate", "证书校验失败"),
            ("authentication failed, status code: 404", "认证失败"),
            ("dial tcp: lookup server: no such host", "DNS"),
            (
                "connectex: No connection could be made because the target machine actively refused it",
                "连接被拒绝",
            ),
            ("context deadline exceeded", "UDP 节点探测超时"),
            ("timeout: no recent network activity", "UDP 节点探测超时"),
        ] {
            let reason = classify(&format!("{text} password=DO_NOT_LOG"), true).unwrap();
            assert!(reason.contains(hint), "{text}: {reason}");
            assert!(!reason.contains("DO_NOT_LOG"));
        }
        assert!(!classify("i/o timeout", false).unwrap().contains("UDP"));
        assert_eq!(classify("unexpected HTTP status 404", true), None);
        assert_eq!(classify("connection reset by peer", true), None);
    }

    #[tokio::test]
    async fn only_recent_proxy_failures_for_the_current_target_are_used() {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        let line =
            "connection: open connection to example.com:443 using outbound/hysteria2[proxy]: ";
        writeln!(file, "{line}authentication failed").unwrap();
        let probe = ProbeLog::begin(file.path(), "https://example.com/private?token=secret");
        writeln!(
            file,
            "{}authentication failed",
            line.replace("example.com", "other.com")
        )
        .unwrap();
        writeln!(
            file,
            "{}authentication failed",
            line.replace("[proxy]", "[direct]")
        )
        .unwrap();
        assert!(probe.read_reason(true).is_none());
        let writer = async {
            tokio::time::sleep(Duration::from_millis(10)).await;
            writeln!(
                file,
                "ERROR [123] {line}tls: x509: certificate signed by unknown authority"
            )
            .unwrap();
        };
        let (reason, ()) = tokio::join!(probe.reason(true), writer);
        assert!(reason.unwrap().contains("证书不受信任"));
    }
}
