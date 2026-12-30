//! Cumulative counters from the running node kernel.
//!
//! One probe lives for the whole session and is polled every second, so it
//! keeps a single loopback HTTP client (one kept-alive connection) and decodes
//! only the fields it needs instead of materialising the whole JSON document.
use std::{fmt, time::Duration};

use serde::{Deserialize, Deserializer, de};

use crate::EngineError;

#[derive(Debug, Default, Clone, Copy)]
pub struct Counters {
    pub down: u64,
    pub up: u64,
    pub connections: u64,
}

#[derive(Debug)]
pub struct TrafficProbe {
    http: reqwest::Client,
    url: String,
    secret: String,
}

impl TrafficProbe {
    pub fn clash(port: u16, secret: impl Into<String>) -> Self {
        Self {
            http: reqwest::Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(3))
                .pool_max_idle_per_host(1)
                .build()
                .expect("valid loopback HTTP client"),
            url: format!("http://127.0.0.1:{port}/connections"),
            secret: secret.into(),
        }
    }

    pub async fn totals(&self) -> Result<Counters, EngineError> {
        let mut request = self.http.get(&self.url);
        if !self.secret.is_empty() {
            request = request.bearer_auth(&self.secret);
        }
        let body = request
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(|error| EngineError::ControlApi(error.to_string()))?
            .bytes()
            .await
            .map_err(|error| EngineError::ControlApi(error.to_string()))?;
        parse_clash(&body)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClashConnections {
    download_total: u64,
    upload_total: u64,
    #[serde(default)]
    connections: SeqLen,
}

/// Length of a JSON array (or `null`) without allocating its elements.
#[derive(Default)]
struct SeqLen(u64);

impl<'de> Deserialize<'de> for SeqLen {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> de::Visitor<'de> for Visitor {
            type Value = SeqLen;
            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("an array or null")
            }
            fn visit_unit<E: de::Error>(self) -> Result<SeqLen, E> {
                Ok(SeqLen(0))
            }
            fn visit_none<E: de::Error>(self) -> Result<SeqLen, E> {
                Ok(SeqLen(0))
            }
            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<SeqLen, A::Error> {
                let mut len = 0;
                while seq.next_element::<de::IgnoredAny>()?.is_some() {
                    len += 1;
                }
                Ok(SeqLen(len))
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

fn parse_clash(body: &[u8]) -> Result<Counters, EngineError> {
    let parsed: ClashConnections = serde_json::from_slice(body)
        .map_err(|error| EngineError::ControlApi(format!("traffic counters: {error}")))?;
    Ok(Counters {
        down: parsed.download_total,
        up: parsed.upload_total,
        connections: parsed.connections.0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clash_counts_connections_without_reading_them() {
        let body = br#"{"downloadTotal":10,"uploadTotal":4,"connections":[{"id":"a","metadata":{}},{"id":"b"}],"memory":1}"#;
        let counters = parse_clash(body).expect("parse");
        assert_eq!(
            (counters.down, counters.up, counters.connections),
            (10, 4, 2)
        );
    }

    #[test]
    fn clash_accepts_null_connections() {
        let counters = parse_clash(br#"{"downloadTotal":1,"uploadTotal":2,"connections":null}"#)
            .expect("parse");
        assert_eq!(counters.connections, 0);
    }

    #[test]
    fn clash_requires_totals() {
        assert!(parse_clash(br#"{"connections":[]}"#).is_err());
    }
}
