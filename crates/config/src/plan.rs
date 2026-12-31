//! The intermediate representation every emitter consumes.
//!
//! `SessionPlan` is intentionally kernel-agnostic: ports, DNS, routing policy,
//! custom rules and the (already resolved) proxy node. Emitters translate; they
//! never invent policy.

use singport_domain::{MuxOptions, Profile};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoutingMode {
    Rule,
    Global,
    Direct,
}

impl RoutingMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rule => "rule",
            Self::Global => "global",
            Self::Direct => "direct",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RuleKind {
    Domain,
    DomainSuffix,
    IpCidr,
    Process,
    GeoIp,
    GeoSite,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleAction {
    Proxy,
    Direct,
    Block,
}

/// A user rule, already ordered by priority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomRule {
    pub kind: RuleKind,
    pub value: String,
    pub action: RuleAction,
    /// Executable paths this rule is limited to, in the form the kernel
    /// compares against. Empty with `process_names` empty means every
    /// application. Emitters must keep the limit: dropping it would apply the
    /// rule to all traffic.
    pub applications: Vec<String>,
    /// Executable file names this rule is limited to (`Cursor.exe`). Paths and
    /// names combine with "or": any listed application matches.
    pub process_names: Vec<String>,
}

impl CustomRule {
    /// A domain rule with value `*` means any destination, but only together
    /// with an application limit. A bare `*` must not become a match-all rule.
    pub fn matches_any_destination(&self) -> bool {
        (!self.applications.is_empty() || !self.process_names.is_empty())
            && matches!(self.kind, RuleKind::Domain)
            && matches!(self.value.as_str(), "*" | "*.")
    }

    pub fn has_application_limit(&self) -> bool {
        !self.applications.is_empty() || !self.process_names.is_empty()
    }
}

/// A binary rule set shipped with the app or downloaded on first use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSetRef {
    /// Tag used in route rules (`geosite-cn`).
    pub tag: String,
    /// Absolute path to the `.srs` file.
    pub path: String,
    /// Which traffic class it belongs to; emitters use it to decide the action.
    pub kind: RuleSetKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleSetKind {
    /// Resource referenced explicitly by a custom rule; no implicit route.
    ReferenceOnly,
    /// Domestic sites: go direct.
    CnSites,
    /// Domestic IP ranges: go direct.
    CnIp,
    /// Ads and trackers: block.
    Ads,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboundPlan {
    pub listen: String,
    /// sing-box serves HTTP and SOCKS on this one mixed inbound; the separate
    /// HTTP listener of the removed Xray core is gone.
    pub port: u16,
    pub forwards: Vec<singport_domain::forwarding::ForwardRule>,
    pub lan: Option<LanInboundPlan>,
    /// Private SOCKS handoff for traffic already routed by the TUN gateway.
    pub bridge: Option<(u16, String)>,
    /// Loopback port of an inbound whose every connection goes to the node.
    /// It exists so a probe measures the node rather than the route rules.
    /// `None` on kernels without one.
    pub probe: Option<(u16, String)>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct LanInboundPlan {
    pub address: std::net::Ipv4Addr,
    pub socks_port: u16,
    pub http_port: u16,
    pub password: String,
}

impl std::fmt::Debug for LanInboundPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LanInboundPlan")
            .field("address", &self.address)
            .field("socks_port", &self.socks_port)
            .field("http_port", &self.http_port)
            .finish_non_exhaustive()
    }
}

pub const LAN_USERNAME: &str = "singport";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiPlan {
    pub port: u16,
    pub secret: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunPlan {
    pub mtu: u16,
    /// Interface name; emitters fall back to a default when empty.
    pub interface: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsPlan {
    /// Empty means "use the system resolver".
    pub servers: Vec<String>,
    /// `prefer_ipv4`, `prefer_ipv6`, `ipv4_only`, `ipv6_only`.
    pub strategy: String,
    pub fake_ip: bool,
}

impl Default for DnsPlan {
    fn default() -> Self {
        Self {
            servers: Vec::new(),
            strategy: "prefer_ipv4".to_owned(),
            fake_ip: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct SessionPlan {
    pub profile: Profile,
    pub inbound: InboundPlan,
    pub api: ApiPlan,
    pub tun: Option<TunPlan>,
    /// A separate helper can own the TUN routes even when this core has no TUN inbound.
    pub external_tun: bool,
    /// Windows Tailscale routes observed before the external gateway starts.
    pub tailscale_routes: Vec<String>,
    pub policy: RoutingMode,
    pub dns: DnsPlan,
    pub rules: Vec<CustomRule>,
    pub custom_rules_first: bool,
    pub rule_sets: Vec<RuleSetRef>,
    pub sniffing: bool,
    pub tcp_fast_open: bool,
    pub mux: Option<MuxOptions>,
    pub log_level: String,
    pub block_ads: bool,
    /// Keep private networks (10/8, 172.16/12, 192.168/16, fc00::/7) direct in
    /// every policy. Loopback and link-local ranges are always direct.
    pub lan_direct: bool,
    /// Working directory the kernel runs in; relative `rule_set` paths resolve
    /// against it.
    pub data_dir: String,
}

impl SessionPlan {
    /// Destinations that can never be reached through the node: this machine's
    /// loopback and link-local addresses, plus the node itself when it is an
    /// IP literal. They bypass the node in every policy, including Global.
    pub(crate) fn loopback_cidrs(&self) -> Vec<String> {
        let mut cidrs: Vec<String> = singport_domain::FIXED_DIRECT_CIDRS
            .iter()
            .map(|cidr| (*cidr).to_owned())
            .collect();
        if let Ok(ip) = self.profile.address.parse::<std::net::IpAddr>() {
            cidrs.push(match ip {
                std::net::IpAddr::V4(ip) => format!("{ip}/32"),
                std::net::IpAddr::V6(ip) => format!("{ip}/128"),
            });
        }
        cidrs
    }

    /// The route rules that keep infrastructure destinations direct, shared by
    /// every emitter so the exception set cannot drift between cores. Empty in
    /// the Direct policy, where nothing can reach the node anyway.
    pub(crate) fn infrastructure_rules(&self) -> Vec<(Vec<String>, &'static str)> {
        let mut rules = Vec::new();
        if self.policy != RoutingMode::Direct {
            rules.push((self.loopback_cidrs(), "direct"));
            if self.lan_direct {
                rules.push((
                    singport_domain::LAN_DIRECT_CIDRS
                        .iter()
                        .map(|cidr| (*cidr).to_owned())
                        .collect(),
                    "direct",
                ));
            }
        }
        rules
    }
    pub fn check(&self) -> Result<(), super::ConfigError> {
        if self.inbound.port == 0 {
            return Err(super::ConfigError::InvalidPlan("inbound port is 0".into()));
        }
        if self.inbound.port == self.api.port {
            return Err(super::ConfigError::InvalidPlan(
                "inbound and control API share a port".into(),
            ));
        }
        if self.inbound.listen != "127.0.0.1" {
            return Err(super::ConfigError::InvalidPlan(
                "the unauthenticated listener must use IPv4 loopback".into(),
            ));
        }
        if let Some((port, password)) = &self.inbound.probe
            && (*port == 0
                || password.len() < 24
                || [self.inbound.port, self.api.port].contains(port))
        {
            return Err(super::ConfigError::InvalidPlan(
                "invalid authenticated probe listener".into(),
            ));
        }
        if let Some((port, password)) = &self.inbound.bridge
            && (self.policy != RoutingMode::Rule
                || *port < 1024
                || password.len() != 32
                || !password.bytes().all(|b| b.is_ascii_hexdigit())
                || [self.inbound.port, self.api.port].contains(port)
                || self
                    .inbound
                    .probe
                    .as_ref()
                    .is_some_and(|(other, _)| other == port)
                || !self.inbound.forwards.is_empty())
        {
            return Err(super::ConfigError::InvalidPlan(
                "invalid authenticated TUN handoff".into(),
            ));
        }
        let reserved = [
            Some(self.inbound.port),
            Some(self.api.port),
            self.inbound.probe.as_ref().map(|(port, _)| *port),
            self.inbound.lan.as_ref().map(|lan| lan.socks_port),
        ];
        singport_domain::forwarding::validate_rules(
            &self.inbound.forwards,
            reserved.into_iter().flatten(),
        )
        .map_err(super::ConfigError::InvalidPlan)?;
        if let Some(lan) = &self.inbound.lan {
            let reserved = [
                Some(self.inbound.port),
                Some(self.api.port),
                self.inbound.probe.as_ref().map(|(port, _)| *port),
                self.inbound.bridge.as_ref().map(|(port, _)| *port),
            ];
            if !lan.address.is_private()
                || lan.password.len() < 24
                || [lan.socks_port, lan.http_port]
                    .iter()
                    .any(|port| *port < 1024 || reserved.contains(&Some(*port)))
                // The LAN listener is mixed: one port serves both protocols.
                || lan.socks_port != lan.http_port
            {
                return Err(super::ConfigError::InvalidPlan(
                    "invalid authenticated LAN listener".into(),
                ));
            }
        }
        self.profile.validate().map_err(|error| {
            super::ConfigError::InvalidPlan(format!(
                "{}: {:?}",
                error.code().as_str(),
                error.detail()
            ))
        })?;
        Ok(())
    }

    /// The tag every emitter uses for the proxy outbound.
    pub fn proxy_tag(&self) -> String {
        self.profile.outbound_tag()
    }
}

impl RuleKind {
    pub fn id(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::DomainSuffix => "domain-suffix",
            Self::IpCidr => "ip-cidr",
            Self::Process => "process",
            Self::GeoIp => "geo-ip",
            Self::GeoSite => "geo-site",
        }
    }
}

impl RuleAction {
    pub fn id(self) -> &'static str {
        match self {
            Self::Proxy => "proxy",
            Self::Direct => "direct",
            Self::Block => "block",
        }
    }
}
