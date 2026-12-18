//! Platform-granted internal allowlists (`InternalAllow`), port ranges (`PortRange`),
//! and ordered L4 TCP network rules (`NetworkRule`).

use std::fmt;
use std::net::IpAddr;

use crate::host::{
    is_valid_hostname, match_domain_pattern, match_wildcard_suffix_ci, normalize_host, normalize_host_cow,
    trim_host_raw,
};
use crate::ip::{IpCidr, canonical_addresses_of, embeds_ipv4_space, grantable_internal_networks};
use crate::policy::PolicyError;

/// Supported L4 rule protocols (UDP is excluded: `SO_ORIGINAL_DST` is TCP-only).
pub const NETWORK_PROTOCOLS: &[&str] = &["tcp"];

/// Supported L4 rule actions.
pub const NETWORK_ACTIONS: &[&str] = &["allow", "deny"];

/// Environment variable supplying platform-granted internal destinations.
/// Unset falls back to [`DEFAULT_INTERNAL_ALLOW`]; explicitly empty means no grants.
pub const INTERNAL_ALLOW_ENV: &str = "AGENT_INTERNAL_ALLOW";

/// Default platform grants matching the Compose service layout.
pub const DEFAULT_INTERNAL_ALLOW: &str = "memory-broker:8765@172.16.0.0/12;agent-bus:8780@172.16.0.0/12\
;browser-broker:8790@172.16.0.0/12;records-broker:8800@172.16.0.0/12\
;model-gateway:8810@172.16.0.0/12";

/// One platform-granted internal destination: exact host, exact port, bounded CIDRs.
///
/// Never sourced from an operator profile or `EgressPolicy::from_json`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct InternalAllow {
    pub host: String,
    pub port: u16,
    pub cidrs: Vec<String>,
}

impl InternalAllow {
    /// Constructs and validates an `InternalAllow` grant.
    ///
    /// Rejects empty/invalid/wildcard hosts, port 0, empty CIDR lists, invalid CIDRs,
    /// and any CIDR outside [`crate::INTERNAL_GRANTABLE_CIDRS`].
    pub fn new<I, S>(host: &str, port: u16, cidrs: I) -> Result<Self, PolicyError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let norm_host = normalize_host(host);
        if norm_host.is_empty() || !is_valid_hostname(&norm_host) {
            return Err(PolicyError::new(format!("internal_allow: invalid host {host:?}")));
        }
        if port == 0 {
            return Err(PolicyError::new("internal_allow: port out of range 0"));
        }
        let grantable = grantable_internal_networks();
        let mut normalized = Vec::new();
        for raw in cidrs {
            let s = raw.as_ref();
            let Some(net) = IpCidr::parse(s) else {
                return Err(PolicyError::new(format!("internal_allow: invalid CIDR {s:?}")));
            };
            if !grantable.iter().any(|&g| net.subnet_of(g)) {
                return Err(PolicyError::new(format!("internal_allow: {s:?} is outside grantable private space")));
            }
            normalized.push(net.to_string());
        }
        if normalized.is_empty() {
            return Err(PolicyError::new("internal_allow: at least one CIDR bound is required"));
        }
        Ok(Self { host: norm_host, port, cidrs: normalized })
    }
}

/// Parses `host:port@cidr[,cidr][;host:port@cidr]`, silently dropping invalid entries (fail-closed).
#[must_use]
pub fn parse_internal_allow(spec: &str) -> Vec<InternalAllow> {
    let mut entries = Vec::new();
    for raw_chunk in spec.split(';') {
        let chunk = raw_chunk.trim();
        if chunk.is_empty() {
            continue;
        }
        let Some((target, cidr_text)) = chunk.split_once('@') else {
            continue;
        };
        let Some((host, port_text)) = target.rsplit_once(':') else {
            continue;
        };
        let Ok(port) = port_text.trim().parse::<u16>() else {
            continue;
        };
        let cidrs: Vec<&str> = cidr_text.split(',').map(str::trim).filter(|c| !c.is_empty()).collect();
        if let Ok(entry) = InternalAllow::new(host, port, cidrs) {
            entries.push(entry);
        }
    }
    entries
}

/// Reads platform grants from `AGENT_INTERNAL_ALLOW`.
///
/// An *unset* variable defaults to [`DEFAULT_INTERNAL_ALLOW`]; an explicitly empty value
/// (`""`) means no internal grants.
#[must_use]
pub fn internal_allow_from_env() -> Vec<InternalAllow> {
    match std::env::var(INTERNAL_ALLOW_ENV) {
        Ok(raw) => parse_internal_allow(&raw),
        Err(_) => parse_internal_allow(DEFAULT_INTERNAL_ALLOW),
    }
}

/// An inclusive TCP port range (`1..=65535`). A single port is a range where `start == end`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl PortRange {
    pub fn new(start: u16, end: u16) -> Result<Self, PolicyError> {
        if start == 0 {
            return Err(PolicyError::new("port out of range: 0"));
        }
        if end == 0 {
            return Err(PolicyError::new("port out of range: 0"));
        }
        if start > end {
            return Err(PolicyError::new(format!("port range {start}-{end} is inverted")));
        }
        Ok(Self { start, end })
    }

    pub fn single(port: u16) -> Result<Self, PolicyError> {
        Self::new(port, port)
    }

    #[must_use]
    pub const fn contains(self, port: u16) -> bool {
        port >= self.start && port <= self.end
    }

    #[must_use]
    pub const fn width(self) -> u32 {
        (self.end as u32).saturating_sub(self.start as u32).saturating_add(1)
    }
}

/// Action taken when an L4 network rule matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NetworkAction {
    Allow,
    Deny,
}

impl NetworkAction {
    pub fn parse(raw: &str) -> Result<Self, PolicyError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "allow" => Ok(Self::Allow),
            "deny" => Ok(Self::Deny),
            other => Err(PolicyError::new(format!("rule action must be one of ('allow', 'deny'), got {other:?}"))),
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
        }
    }
}

impl fmt::Display for NetworkAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Transport protocol for an L4 network rule. UDP is intentionally excluded because
/// `SO_ORIGINAL_DST` only supports TCP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum NetworkProtocol {
    #[default]
    Tcp,
}

impl NetworkProtocol {
    pub fn parse(raw: &str) -> Result<Self, PolicyError> {
        let norm = raw.trim().to_ascii_lowercase();
        if norm.is_empty() || norm == "tcp" {
            Ok(Self::Tcp)
        } else {
            Err(PolicyError::new(format!("rule protocol must be one of ('tcp',), got {norm:?}")))
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
        }
    }
}

impl fmt::Display for NetworkProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One row of the ordered L4 firewall table (first-match-wins, implicit final deny).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NetworkRule {
    pub action: NetworkAction,
    pub protocol: NetworkProtocol,
    pub destination: String,
    pub ports: Vec<PortRange>,
    pub resolves_to: Vec<String>,
    pub comment: String,
}

impl NetworkRule {
    /// Constructs and validates an L4 network rule.
    ///
    /// Normalizes CIDR destinations (host bits masked off) and hostname destinations
    /// (IDNA-normalized, preserving a leading `*.` wildcard). Rejects `resolves_to`
    /// CIDRs that embed IPv4 space in IPv6 notation. Truncates `comment` to 200 chars.
    pub fn new<I, S>(
        action: NetworkAction,
        protocol: NetworkProtocol,
        destination: &str,
        ports: Vec<PortRange>,
        resolves_to: I,
        comment: &str,
    ) -> Result<Self, PolicyError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let raw_dest = destination.trim();
        if raw_dest.is_empty() {
            return Err(PolicyError::new("a network rule needs a destination"));
        }
        let norm_dest = if let Some(net) = IpCidr::parse(raw_dest) {
            net.to_string()
        } else {
            let is_wild = raw_dest.starts_with("*.");
            let base = raw_dest.trim_start_matches(['*', '.']);
            let normalized = normalize_host(base);
            if normalized.is_empty() || !is_valid_hostname(&normalized) {
                return Err(PolicyError::new(format!("invalid rule destination: {raw_dest:?}")));
            }
            if is_wild { format!("*.{normalized}") } else { normalized }
        };

        let mut bounds = Vec::new();
        for raw_bound in resolves_to {
            let s = raw_bound.as_ref();
            let Some(bound) = IpCidr::parse(s) else {
                return Err(PolicyError::new(format!("invalid resolves_to CIDR {s:?}")));
            };
            if embeds_ipv4_space(bound) {
                return Err(PolicyError::new(format!(
                    "resolves_to CIDR {s:?} is IPv4 space in IPv6 notation; \
                     write the IPv4 CIDR itself so the address rules apply to it"
                )));
            }
            bounds.push(bound.to_string());
        }

        let truncated_comment: String = comment.chars().take(200).collect();

        Ok(Self { action, protocol, destination: norm_dest, ports, resolves_to: bounds, comment: truncated_comment })
    }

    #[must_use]
    pub fn is_cidr(&self) -> bool {
        IpCidr::parse(&self.destination).is_some()
    }

    #[must_use]
    pub fn is_wildcard(&self) -> bool {
        self.destination.starts_with("*.")
    }

    /// Returns the destination hostname when it is neither a CIDR nor a wildcard.
    #[must_use]
    pub fn exact_hostname(&self) -> Option<&str> {
        if self.is_cidr() || self.is_wildcard() { None } else { Some(&self.destination) }
    }

    /// Returns `true` if `port` is inside one of `self.ports`.
    /// Deliberately NOT "empty means any".
    #[must_use]
    pub fn matches_port(&self, port: u16) -> bool {
        self.ports.iter().any(|r| r.contains(port))
    }

    /// Returns `true` if `host` matches this rule's destination (zero-allocation for ASCII).
    ///
    /// - A CIDR rule matches IP literals (in any canonical embedded form) and never a hostname.
    /// - A hostname/wildcard rule matches normalized hostnames and never an IP literal.
    #[must_use]
    pub fn matches_host(&self, host: &str) -> bool {
        if let Some(net) = IpCidr::parse(&self.destination) {
            let Ok(ip) = host.trim().parse::<IpAddr>() else {
                return false;
            };
            return canonical_addresses_of(ip).as_slice().iter().any(|&c| net.contains(c));
        }
        let raw = trim_host_raw(host);
        if raw.is_empty() {
            return false;
        }
        if raw.is_ascii() && self.destination.is_ascii() {
            if raw.parse::<IpAddr>().is_ok() {
                return false;
            }
            if let Some(suffix) = self.destination.strip_prefix("*.") {
                return match_wildcard_suffix_ci(suffix, raw);
            }
            return raw.eq_ignore_ascii_case(&self.destination);
        }
        let norm = normalize_host_cow(host);
        if norm.is_empty() || norm.parse::<IpAddr>().is_ok() {
            return false;
        }
        match_domain_pattern(&self.destination, &norm)
    }

    #[must_use]
    pub fn matches(&self, host: &str, port: u16) -> bool {
        self.matches_port(port) && self.matches_host(host)
    }
}
