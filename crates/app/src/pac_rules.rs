use crate::{App, settings::write_atomic};
use singport_ipc::Problem;
use std::io::Read;
use std::sync::atomic::Ordering;
use std::time::Duration;

const MAX_BYTES: usize = 2 * 1024 * 1024;
pub(crate) type Rules = Vec<Vec<Vec<String>>>;

fn parse_rules(json: &str) -> Result<Rules, Problem> {
    let mut rules: Rules =
        serde_json::from_str(json).map_err(|_| Problem::config("PAC 规则格式无效"))?;
    let mut count = 0;
    for group in &mut rules {
        if group.len() != 2 {
            return Err(Problem::config("PAC 规则分组格式无效"));
        }
        for domain in group.iter_mut().flatten() {
            *domain = domain.trim_end_matches('.').to_ascii_lowercase();
            if domain.is_empty()
                || domain.len() > 253
                || !domain.split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && label.bytes().all(|byte| {
                            byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'
                        })
                })
            {
                return Err(Problem::config("PAC 包含无法识别的域名"));
            }
            count += 1;
        }
    }
    if count == 0 || count > 50_000 {
        return Err(Problem::config("PAC 域名数量超出范围"));
    }
    Ok(rules)
}

fn read_cached_rules(reader: impl Read) -> Result<Rules, Problem> {
    let mut bytes = Vec::new();
    reader
        .take((MAX_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(crate::error::internal)?;
    if bytes.len() > MAX_BYTES {
        return Err(Problem::config("PAC 缓存超过大小限制"));
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| Problem::config("PAC 缓存不是 UTF-8"))?;
    parse_rules(text)
}

// Never persist the fallback. An absent cache triggers another attempt next time.
pub(crate) fn fallback_rules() -> Rules {
    let proxy = [
        "google.com",
        "google.com.hk",
        "googleapis.com",
        "gstatic.com",
        "googleusercontent.com",
        "ggpht.com",
        "recaptcha.net",
        "raw.githubusercontent.com",
    ];
    vec![vec![vec![], proxy.into_iter().map(String::from).collect()]]
}

impl App {
    // The file is atomically replaced only on successful updates (including
    // manual ones). Its mtime also covers caches created by older versions.
    pub(crate) fn pac_refresh_due(&self) -> bool {
        let prefs = self.settings().subscription;
        if prefs.update_on_start && self.pac_startup_pending.load(Ordering::Relaxed) {
            return true;
        }
        let path = self.paths().config_dir().join("pac-rules.json");
        match path.metadata().and_then(|m| m.modified()) {
            Ok(saved) => saved.elapsed().map_or(true, |age| {
                age >= Duration::from_secs(u64::from(prefs.interval_hours) * 3600)
            }),
            Err(err) => err.kind() == std::io::ErrorKind::NotFound,
        }
    }

    /// A timer tick never switches the live session. Download via the node's
    /// authenticated listener even if the PAC URL itself would route direct.
    pub async fn refresh_due_pac(&self) -> Result<bool, Problem> {
        let endpoint = || self.session.lock().expect("session").pac_endpoint().ok();
        let Some((port, password)) = endpoint() else {
            return Ok(false);
        };
        if !self.pac_refresh_due() {
            return Ok(false);
        }
        let source = self.settings().subscription.pac_url;
        let result = Self::download_pac(&source, port, &password, 20).await;
        let _guard = self.op_lock.lock().await;
        if endpoint() != Some((port, password))
            || !self.pac_refresh_due()
            || self.settings().subscription.pac_url != source
        {
            return Ok(false);
        }
        match result.and_then(|rules| self.store_pac_rules(&source, &rules)) {
            Ok(()) => {
                self.logs
                    .info("routing", "PAC 规则已自动更新，下次连接生效");
                Ok(true)
            }
            Err(err) => {
                self.logs
                    .warn("routing", "PAC 规则自动更新失败，保留当前规则，稍后重试");
                Err(err)
            }
        }
    }

    pub(crate) fn pac_rules(&self) -> Result<Option<Rules>, Problem> {
        let path = self.paths().config_dir().join("pac-rules.json");
        let file = match std::fs::File::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(crate::error::internal(error)),
        };
        read_cached_rules(file).map(Some)
    }

    pub async fn update_pac_rules(&self) -> Result<usize, Problem> {
        let source = self.settings().subscription.pac_url;
        let endpoint = || self.session.lock().expect("session").pac_endpoint();
        let (port, password) = endpoint()?;
        let rules = Self::download_pac(&source, port, &password, 20).await?;
        let _guard = self.op_lock.lock().await;
        if endpoint()? != (port, password) {
            return Err(Problem::network("代理节点已切换，请重新更新 PAC 规则"));
        }
        self.store_pac_rules(&source, &rules)?;
        self.logs.info("routing", "PAC 规则已保存，下次连接生效");
        Ok(rules.iter().flatten().map(Vec::len).sum())
    }

    pub(crate) async fn download_pac(
        source: &str,
        port: u16,
        password: &str,
        timeout_secs: u64,
    ) -> Result<Rules, Problem> {
        let url = crate::settings::pac_source(source)?;
        // Explicit proxy, not the system PAC/WinINet setting. reqwest does not
        // evaluate a PAC script, and without the system-proxy feature it also
        // ignores the proxy this app writes into the OS.
        let proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{port}"))
            .map_err(|_| Problem::network("无法创建 PAC 更新请求"))?;
        let proxy = proxy.basic_auth("probe", password);
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(timeout_secs))
            .connect_timeout(std::time::Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .proxy(proxy)
            .build()
            .map_err(|_| Problem::network("无法创建 PAC 更新请求"))?;
        let mut response = client
            .get(url)
            .header(reqwest::header::ACCEPT_ENCODING, "identity")
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(|error| {
                Problem::network(format!(
                    "无法经本地代理下载 PAC 规则：{}",
                    error.without_url()
                ))
            })?;
        if !response.status().is_success() {
            return Err(Problem::network("PAC 来源返回意外状态"));
        }
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| Problem::network("PAC 下载中断"))?
        {
            if body.len() + chunk.len() > MAX_BYTES {
                return Err(Problem::config("PAC 文件超出大小限制"));
            }
            body.extend_from_slice(&chunk);
        }
        let text = std::str::from_utf8(&body).map_err(|_| Problem::config("PAC 文件不是 UTF-8"))?;
        let json = text
            .split_once("var rules =")
            .and_then(|(_, tail)| tail.split_once(';'))
            .map(|(json, _)| json)
            .ok_or_else(|| Problem::config("PAC 来源未提供域名规则表"))?;
        parse_rules(json)
    }

    pub(crate) fn store_pac_rules(&self, source: &str, rules: &Rules) -> Result<(), Problem> {
        let encoded = serde_json::to_vec(rules).map_err(crate::error::internal)?;
        if self.settings.read().expect("settings").subscription.pac_url != source {
            return Err(Problem::config("PAC 规则订阅地址已更改，请重新更新"));
        }
        write_atomic(&self.paths().config_dir().join("pac-rules.json"), &encoded)
            .map_err(crate::error::internal)?;
        self.pac_startup_pending.store(false, Ordering::Relaxed);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use singport_ipc::RoutingPolicy;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use crate::test_support::temp_app;

    async fn change_source(app: &crate::App, url: &str) -> Result<(), singport_ipc::Problem> {
        let mut values = serde_json::to_value(app.settings().subscription).unwrap();
        values["pacUrl"] = serde_json::json!(url);
        app.save_settings_and_apply(&[singport_ipc::SettingsPatch {
            group: singport_ipc::SettingsGroupId::Subscription,
            values,
        }])
        .await
        .map(|_| ())
    }

    #[tokio::test]
    async fn pac_source_migrates_validates_and_round_trips() {
        let app = temp_app();
        let path = app.paths().settings();
        let mut old = serde_json::to_value(app.settings()).unwrap();
        let group = old["subscription"].as_object_mut().unwrap();
        group.remove("pacUrl");
        group.insert("intervalHours".into(), 29.into());
        std::fs::write(&path, old.to_string()).unwrap();
        let loaded = crate::Settings::load(&path);
        assert_eq!(loaded.settings.subscription.interval_hours, 29);
        assert_eq!(
            loaded.settings.subscription.pac_url,
            app.settings().subscription.pac_url
        );
        let url = "https://rules.example:8443/file?token=demo";
        change_source(&app, url).await.unwrap();
        for bad in [
            "",
            "file:///rules",
            "ftp://example",
            "http:///rules",
            "https://a b",
            "https://user:secret@host",
            "https://host/#fragment",
        ] {
            assert!(change_source(&app, bad).await.is_err());
        }
        app.save_settings_and_apply(&[singport_ipc::SettingsPatch {
            group: singport_ipc::SettingsGroupId::Subscription,
            values: old["subscription"].clone(),
        }])
        .await
        .unwrap();
        let saved = crate::Settings::load(&path).settings;
        assert_eq!(saved.subscription.pac_url, url);
        assert_eq!(saved.subscription.interval_hours, 29);
        assert_eq!(app.settings(), saved);
        old["subscription"]["pacUrl"] = serde_json::json!("file:///bad");
        std::fs::write(&path, old.to_string()).unwrap();
        let repaired = crate::Settings::load(&path);
        assert_eq!(repaired.settings.subscription, loaded.settings.subscription);
        assert!(!repaired.warnings.is_empty());
    }

    #[tokio::test]
    async fn custom_source_reaches_proxy_and_failed_or_stale_updates_preserve_cache() {
        let app = temp_app();
        let url = "http://pac.example:8080/sub/list?token=private";
        change_source(&app, url).await.unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        app.session.lock().unwrap().set_download_proxy_for_test(
            Some(listener.local_addr().unwrap().port()),
            RoutingPolicy::Rule,
        );
        for (i, body) in [
            r#"var rules = [[["One.example."],["two.example"]]];"#,
            "not a PAC",
            r#"var rules = [[["stale.example"],[]]];"#,
            "unavailable",
        ]
        .iter()
        .enumerate()
        {
            let serve = async {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    request.push(socket.read_u8().await.unwrap());
                }
                let expected = if i == 3 {
                    "http://other.example/?token=private"
                } else {
                    url
                };
                assert!(
                    String::from_utf8(request)
                        .unwrap()
                        .starts_with(&format!("GET {expected} HTTP/"))
                );
                if i == 2 {
                    change_source(&app, "http://other.example/?token=private")
                        .await
                        .unwrap();
                }
                let status = if i == 3 { "502 Bad Gateway" } else { "200 OK" };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                socket.write_all(response.as_bytes()).await.unwrap();
            };
            let result = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                tokio::join!(app.update_pac_rules(), serve).0
            })
            .await
            .unwrap();
            if i == 0 {
                assert_eq!(result.unwrap(), 2);
            } else {
                let error = result.unwrap_err();
                assert!(!format!("{error:?}").contains("private"));
            }
            assert_eq!(app.pac_rules().unwrap().unwrap()[0][0][0], "one.example");
        }
    }

    #[tokio::test]
    async fn manual_response_from_replaced_session_is_discarded() {
        let app = temp_app();
        change_source(&app, "http://pac.invalid/list")
            .await
            .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let replace = || {
            app.session
                .lock()
                .unwrap()
                .set_download_proxy_for_test(Some(port), RoutingPolicy::Rule)
        };
        replace();
        let serve = async {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(socket.read_u8().await.unwrap());
            }
            replace();
            let body = r#"var rules = [[[],["stale.example"]]];"#;
            socket
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
        };
        let error = tokio::join!(app.update_pac_rules(), serve).0.unwrap_err();
        assert!(
            error
                .detail
                .as_deref()
                .unwrap_or_default()
                .contains("已切换"),
            "{error:?}"
        );
        assert!(app.pac_rules().unwrap().is_none());
    }

    #[test]
    fn pac_timer_uses_the_saved_interval_and_only_success_resets_it() {
        let app = temp_app();
        let source = app.settings().subscription.pac_url;
        let rules = super::fallback_rules();
        assert!(app.pac_refresh_due());
        app.store_pac_rules(&source, &rules).unwrap();
        assert!(!app.pac_refresh_due());
        let path = app.paths().config_dir().join("pac-rules.json");
        std::fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(7201))
            .unwrap();
        assert!(!app.pac_refresh_due());
        app.settings.write().unwrap().subscription.interval_hours = 2;
        assert!(app.pac_refresh_due());
        assert!(
            app.store_pac_rules("https://stale.invalid/", &rules)
                .is_err()
        );
        assert!(app.pac_refresh_due());
        app.store_pac_rules(&source, &rules).unwrap();
        assert!(!app.pac_refresh_due());
    }

    #[test]
    fn cache_reader_is_bounded_even_without_file_metadata() {
        let mut reader = std::io::repeat(b' ');
        assert!(
            super::read_cached_rules(&mut reader)
                .unwrap_err()
                .detail
                .unwrap()
                .contains("大小限制")
        );
        assert!(
            super::read_cached_rules(&b"\xff"[..])
                .unwrap_err()
                .detail
                .unwrap()
                .contains("UTF-8")
        );
    }
    #[test]
    fn cache_missing_corrupt_and_oversized_are_distinct() {
        let app = temp_app();
        assert!(app.pac_rules().unwrap().is_none());
        let path = app.paths().config_dir().join("pac-rules.json");
        std::fs::write(&path, "broken").unwrap();
        assert!(app.pac_rules().is_err());
        std::fs::write(&path, " ".repeat(super::MAX_BYTES + 1)).unwrap();
        assert!(
            app.pac_rules()
                .unwrap_err()
                .detail
                .unwrap()
                .contains("大小限制")
        );
        std::fs::write(&path, r#"[[["Example.COM."],["proxy.net"]]]"#).unwrap();
        assert_eq!(app.pac_rules().unwrap().unwrap()[0][0][0], "example.com");
    }
    #[tokio::test]
    async fn download_is_refused_until_a_node_is_connected() {
        let error = temp_app()
            .update_pac_rules()
            .await
            .expect_err("not connected");
        assert!(
            error.detail.as_deref().unwrap_or("").contains("请先连接"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn direct_policy_does_not_pretend_the_download_is_proxied() {
        let app = temp_app();
        app.session
            .lock()
            .expect("session")
            .set_download_proxy_for_test(Some(9), RoutingPolicy::Direct);
        let error = app.update_pac_rules().await.expect_err("direct");
        assert!(
            error.detail.as_deref().unwrap_or("").contains("直连"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn manual_download_uses_the_authenticated_node_listener() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let http_port = listener.local_addr().expect("addr").port();
        let seen = Arc::new(Mutex::new(String::new()));
        let captured = Arc::clone(&seen);
        tokio::spawn(async move {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let mut buffer = [0u8; 2048];
            let size = socket.read(&mut buffer).await.expect("read proxy request");
            *captured.lock().expect("seen") = String::from_utf8_lossy(&buffer[..size]).into_owned();
            let _ = socket
                .write_all(
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
        });

        let app = temp_app();
        app.session
            .lock()
            .expect("session")
            .set_download_proxy_for_test(Some(http_port), RoutingPolicy::Rule);
        let error = app.update_pac_rules().await.expect_err("upstream rejected");
        let request = seen.lock().expect("seen").clone();
        assert!(
            request
                .to_ascii_lowercase()
                .contains("proxy-authorization: basic ")
        );
        assert!(
            request.starts_with("CONNECT raw.githubusercontent.com:443 "),
            "request did not enter the local HTTP proxy: {request:?} ({error})"
        );
        assert!(
            error.detail.as_deref().unwrap_or("").contains("本地代理"),
            "{error}"
        );
    }
}
