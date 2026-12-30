//! Which kernel can run which node.
//!
//! sing-box is the only kernel, so "choosing" is really validation: a node the
//! kernel cannot run is rejected with an explanation instead of producing a
//! config the kernel will refuse at startup.

use singport_domain::{CoreKind, Profile, Protocol, Transport};

use crate::ConfigError;

/// Pick the kernel for a node. Every supported node runs on sing-box; the
/// error names the reason a node cannot be run at all.
pub fn choose_core(profile: &Profile) -> Result<CoreKind, ConfigError> {
    match &profile.protocol {
        Protocol::Chain(_) => Err(ConfigError::NoCapableKernel(
            "proxy chains are not implemented".to_owned(),
        )),
        Protocol::Custom { .. } => Err(ConfigError::NoCapableKernel(
            "custom protocol payloads need an explicit kernel".to_owned(),
        )),
        _ => singbox_supports(profile).map(|_| CoreKind::SingBox),
    }
}

fn singbox_supports(profile: &Profile) -> Result<(), ConfigError> {
    let fail = |reason: String| {
        Err(ConfigError::Unsupported {
            core: "sing-box",
            reason,
        })
    };
    if let Protocol::Vless {
        encryption: Some(_),
        ..
    } = &profile.protocol
    {
        // VLESS Encryption (a 25.x-era extension) is a field sing-box does not
        // understand; it would fail at startup.
        return fail("VLESS Encryption 只有已移除的 Xray 内核支持".to_owned());
    }
    match &profile.protocol {
        Protocol::Socks {
            password: Some(password),
            ..
        } if !password.is_empty()
            && matches!(profile.extra["socks_version"].as_str(), Some("4" | "4a")) =>
        {
            return fail("SOCKS4 只支持用户 ID，不支持密码认证。请检查链接或使用 SOCKS5。".into());
        }
        Protocol::Vmess { .. }
        | Protocol::Vless { .. }
        | Protocol::Trojan { .. }
        | Protocol::Shadowsocks { .. }
        | Protocol::Socks { .. }
        | Protocol::Http { .. }
        | Protocol::Hysteria2 { .. }
        | Protocol::Tuic(_)
        | Protocol::AnyTls(_)
        | Protocol::WireGuard(_) => {}
        Protocol::Naive(auth) => {
            let Some(tls) = &profile.tls else {
                return fail("Naive 需要 TLS。".into());
            };
            if auth.username.is_empty() || auth.password.is_empty() {
                return fail("Naive 需要用户名和密码。".into());
            }
            if !matches!(profile.transport, Transport::Raw)
                || tls.insecure
                || !tls.alpn.is_empty()
                || tls.fingerprint.is_some()
                || tls.reality.is_some()
            {
                return fail("Naive 使用内置 HTTPS 或 QUIC，不能跳过证书校验或指定额外传输、ALPN、uTLS、REALITY。".into());
            }
        }
        Protocol::Chain(_) => return fail("chains are not supported".to_owned()),
        Protocol::Custom { .. } => return fail("custom JSON is not supported".to_owned()),
    }
    match &profile.transport {
        Transport::Raw
        | Transport::Ws { .. }
        | Transport::Grpc { .. }
        | Transport::HttpUpgrade { .. } => {}
        Transport::Http { .. } => {}
        Transport::Quic {
            security,
            key,
            header,
        } => {
            if !matches!(
                profile.protocol,
                Protocol::Vmess { .. } | Protocol::Vless { .. } | Protocol::Trojan { .. }
            ) {
                return fail("QUIC 传输仅适用于 VMess、VLESS 和 Trojan 节点。".into());
            }
            if *security != singport_domain::QuicSecurity::None
                || !key.is_empty()
                || !(header.is_empty() || header.eq_ignore_ascii_case("none"))
            {
                return fail("该 QUIC 节点配置了额外加密、密钥或伪装头。请选择不带这些参数的标准 QUIC + TLS 节点。".into());
            }
            let Some(tls) = &profile.tls else {
                return fail("QUIC 传输需要 TLS。请更新订阅或选择服务端已启用 TLS 的节点。".into());
            };
            // Old VMess JSON imports sometimes stored QUIC security as SNI and lost the key.
            if matches!(profile.protocol, Protocol::Vmess { .. })
                && tls.sni.as_deref().is_some_and(|name| {
                    singport_domain::QuicSecurity::parse(name)
                        != singport_domain::QuicSecurity::None
                })
            {
                return fail(
                    "旧版导入的 VMess 节点可能缺少 QUIC 参数。请更新订阅或重新导入原始链接。"
                        .into(),
                );
            }
            if tls.reality.is_some() {
                return fail("QUIC 传输不支持 REALITY，请选择标准 TLS 节点。".into());
            }
        }
        Transport::Xhttp { .. } | Transport::Mkcp { .. } => {
            return fail(format!(
                "sing-box has no {} transport",
                profile.transport.kind()
            ));
        }
    }
    if let Protocol::Shadowsocks { method, .. } = &profile.protocol
        && !method.is_known()
    {
        return fail(format!("unknown shadowsocks method {}", method.as_str()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use singport_domain::{Protocol, RealityOptions, Secret, TlsOptions};

    fn profile(protocol: Protocol, transport: Transport) -> Profile {
        Profile::new("node", "example.com", 443, protocol).with_transport(transport)
    }

    fn vless() -> Protocol {
        Protocol::Vless {
            id: uuid::Uuid::nil(),
            flow: None,
            encryption: None,
        }
    }

    #[test]
    fn vless_encryption_cannot_be_run_any_more() {
        let node = profile(
            Protocol::Vless {
                id: uuid::Uuid::nil(),
                flow: None,
                encryption: Some("mlkem768x25519plus.native.0rtt.key".to_owned()),
            },
            Transport::Raw,
        );
        let error = choose_core(&node).expect_err("no kernel runs this node");
        assert!(matches!(error, ConfigError::Unsupported { .. }));
        assert!(error.to_string().contains("VLESS Encryption"));
    }

    #[test]
    fn vless_mkcp_is_rejected_with_a_named_transport() {
        let node = profile(
            vless(),
            Transport::Mkcp {
                header: singport_domain::MkcpHeader::None,
                seed: None,
            },
        );
        let error = choose_core(&node).expect_err("sing-box has no mkcp");
        assert!(error.to_string().contains("mkcp"), "{error}");
    }

    #[test]
    fn vless_xhttp_is_rejected_with_a_named_transport() {
        let node = profile(
            vless(),
            Transport::Xhttp {
                path: "/".into(),
                host: None,
                mode: "auto".into(),
                extra: serde_json::Value::Null,
            },
        );
        let error = choose_core(&node).expect_err("sing-box has no xhttp");
        assert!(error.to_string().contains("xhttp"), "{error}");
    }

    #[test]
    fn vless_ws_is_supported() {
        let node = profile(
            vless(),
            Transport::Ws {
                path: "/".into(),
                host: None,
                early_data: None,
            },
        );
        assert_eq!(choose_core(&node).expect("core"), CoreKind::SingBox);
    }

    #[test]
    fn hysteria2_is_supported() {
        let hy2 = profile(
            Protocol::Hysteria2 {
                password: Secret::new("pw"),
                obfs: None,
                up_mbps: None,
                down_mbps: None,
                ports: None,
            },
            Transport::Raw,
        );
        assert_eq!(choose_core(&hy2).expect("core"), CoreKind::SingBox);
    }

    #[test]
    fn naive_requires_verified_tls() {
        let node = profile(
            Protocol::Naive(singport_domain::Naive {
                username: "u".into(),
                password: Secret::new("p"),
                quic: false,
            }),
            Transport::Raw,
        );
        assert!(choose_core(&node).is_err());
        let mut node = node.with_tls(TlsOptions::default());
        assert_eq!(choose_core(&node).unwrap(), CoreKind::SingBox);
        node.tls.as_mut().unwrap().insecure = true;
        assert!(choose_core(&node).is_err());
    }

    #[test]
    fn reality_is_preserved_for_singbox() {
        let mut node = profile(vless(), Transport::Raw);
        node.tls = Some(TlsOptions {
            reality: Some(RealityOptions {
                public_key: "pbk".into(),
                short_id: "ab".into(),
                spider_x: None,
            }),
            ..TlsOptions::default()
        });
        assert_eq!(choose_core(&node).expect("core"), CoreKind::SingBox);
    }
}
