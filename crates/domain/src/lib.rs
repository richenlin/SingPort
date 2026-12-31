//! Domain model for Singport: pure data and parsing, no IO.
//!
//! The layout follows the design document (§5.1): protocol specific fields live
//! in an enum, while everything shared between protocols (address, port,
//! transport, TLS) sits on `Profile` itself. Config emitters can therefore match
//! on the enum instead of probing dozens of optional string columns.

pub mod base64;
pub mod clash;
pub mod error;
pub mod filter;
pub mod fingerprint;
pub mod forwarding;
pub mod merge;
pub mod model;
pub mod sharelink;
pub mod singbox_import;
pub mod subscription;

pub use error::{DomainError, ErrorCode};
pub use filter::NodeFilter;
pub use merge::{ExistingNode, MergePlan, plan_merge};
pub use model::{
    AnyTls, Congestion, CoreKind, Hysteria2Obfs, MkcpHeader, MuxOptions, MuxProtocol, Naive,
    ObfsKind, Profile, Protocol, QuicSecurity, RealityOptions, Secret, SsMethod, TlsOptions,
    Transport, Tuic, VlessFlow, VmessSecurity, WireGuard,
};
pub use sharelink::{
    ImportOutcome, ImportPreview, LinkFailure, export_share_link, parse_share_link,
    parse_share_links,
};
pub use subscription::{
    Payload, SniffedSubscription, SubscriptionFormat, SubscriptionUserInfo, sniff_subscription,
};

/// Crate level version of the *payload* format stored in SQLite. Bumping this
/// requires a migration in `singport-store`; it is intentionally independent from
/// the application version and from the config-emitter version.
pub const PROFILE_PAYLOAD_VERSION: u32 = 1;

/// Destinations that stay direct in every policy: loopback and link-local
/// ranges (the node's own address is added per session). Shared by the
/// kernel route exceptions and the TUN bridge so the set cannot drift.
pub const FIXED_DIRECT_CIDRS: &[&str] = &["127.0.0.0/8", "::1/128", "169.254.0.0/16", "fe80::/10"];

/// Windows interface used for peer routes and explicitly bound direct dials.
pub const TAILSCALE_INTERFACE: &str = "Tailscale";

/// Private networks kept direct by the "LAN direct" switch.
pub const LAN_DIRECT_CIDRS: &[&str] =
    &["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"];

/// How a rule recognises an application: the executable's full path or its
/// file name. Each entry carries exactly one of `path` / `name`, and several
/// entries in one rule are combined with "or" (any of them matches).
///
/// Older data carried a `sha256` field: it still parses (unknown fields are
/// ignored through a custom visitor below) but is no longer checked, so an
/// application update at the same path keeps matching the rule.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleApplication {
    /// Opt-in bundle source. Older clients only see the main executable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

impl RuleApplication {
    pub fn from_path(path: impl Into<String>) -> Self {
        Self {
            bundle: None,
            path: Some(path.into()),
            name: None,
        }
    }

    pub fn from_name(name: impl Into<String>) -> Self {
        Self {
            bundle: None,
            path: None,
            name: Some(name.into()),
        }
    }

    /// A name matcher ignores where the executable lives.
    pub fn is_name(&self) -> bool {
        self.name.is_some()
    }
}
