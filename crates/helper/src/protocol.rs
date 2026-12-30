//! The JSON contract between the app and the helper.

use serde::{Deserialize, Serialize};

use crate::authorize::Token;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "kebab-case")]
pub enum HelperRequest {
    /// Apply the system proxy. The helper captures the previous state itself and
    /// returns it, so a crash between the two processes cannot lose it.
    ProxyApply {
        proxy: ProxySpec,
    },
    /// Restore a captured snapshot (handed back as JSON from a previous apply).
    ProxyRestore {
        snapshot: serde_json::Value,
    },
    /// Turn the proxy off entirely, but only if it still points at `endpoint`.
    ProxyClear {
        host: String,
        port: u16,
    },
    AutostartEnable {
        program: String,
    },
    AutostartDisable,
    /// Report what the helper can do; used by the UI's diagnostics.
    Status,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxySpec {
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub bypass: Vec<String>,
    /// Include a SOCKS entry pointing at the same endpoint.
    #[serde(default)]
    pub socks: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "kebab-case")]
pub enum HelperResponse {
    Ok {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        snapshot: Option<serde_json::Value>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        message: Option<String>,
    },
    Error {
        code: String,
        message: String,
    },
}

/// Parse one request line and check the per-request token it must carry.
/// A request without a matching token is refused with `permission_denied`;
/// malformed JSON is reported as `invalid_value`.
pub fn authorize_request_line(token: &Token, line: &str) -> Result<HelperRequest, HelperResponse> {
    let value: serde_json::Value = match serde_json::from_str(line) {
        Ok(value) => value,
        Err(error) => return Err(HelperResponse::error("invalid_value", error.to_string())),
    };
    let authorized = value
        .get("token")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|candidate| token.matches(candidate));
    if !authorized {
        return Err(HelperResponse::error(
            "permission_denied",
            "helper token mismatch",
        ));
    }
    serde_json::from_value(value)
        .map_err(|error| HelperResponse::error("invalid_value", error.to_string()))
}

impl HelperResponse {
    pub fn ok() -> Self {
        Self::Ok {
            snapshot: None,
            message: None,
        }
    }

    pub fn with_snapshot(snapshot: serde_json::Value) -> Self {
        Self::Ok {
            snapshot: Some(snapshot),
            message: None,
        }
    }

    pub fn message(message: impl Into<String>) -> Self {
        Self::Ok {
            snapshot: None,
            message: Some(message.into()),
        }
    }

    pub fn error(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Error {
            code: code.into(),
            message: message.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_round_trip_through_json() {
        let request = HelperRequest::ProxyApply {
            proxy: ProxySpec {
                host: "127.0.0.1".into(),
                port: 10808,
                bypass: vec!["localhost".into()],
                socks: true,
            },
        };
        let text = serde_json::to_string(&request).expect("serialise");
        assert!(text.contains("\"action\":\"proxy-apply\""));
        let parsed: HelperRequest = serde_json::from_str(&text).expect("parse");
        assert_eq!(parsed, request);
    }

    #[test]
    fn responses_are_tagged_and_omit_empty_fields() {
        let text = serde_json::to_string(&HelperResponse::ok()).expect("serialise");
        assert_eq!(text, r#"{"status":"ok"}"#);
    }

    #[test]
    fn unknown_actions_are_rejected() {
        assert!(serde_json::from_str::<HelperRequest>(r#"{"action":"format-disk"}"#).is_err());
    }

    #[test]
    fn every_request_must_carry_the_token() {
        let dir = tempfile::tempdir().expect("tempdir");
        let token = Token::create(&dir.path().join("helper.token")).expect("token");
        let ok = format!(r#"{{"action":"status","token":"{}"}}"#, token.expose());
        assert_eq!(
            authorize_request_line(&token, &ok).expect("authorised"),
            HelperRequest::Status
        );
        for refused in [
            r#"{"action":"status"}"#.to_owned(),
            r#"{"action":"status","token":"wrong"}"#.to_owned(),
        ] {
            let response = authorize_request_line(&token, &refused).expect_err("refused");
            assert!(
                matches!(response, HelperResponse::Error { ref code, .. } if code == "permission_denied"),
                "{response:?}"
            );
        }
        let response = authorize_request_line(&token, "not json").expect_err("malformed");
        assert!(
            matches!(response, HelperResponse::Error { ref code, .. } if code == "invalid_value")
        );
    }
}
