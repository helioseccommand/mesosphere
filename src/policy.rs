//! Core `EgressPolicy` model, URL/IP/L4/DNS evaluation, and `resolve_and_check`.

use std::fmt;
use std::net::IpAddr;

use crate::host::{
    hosts_equal_normalized, match_domain_ascii_ci, match_domain_pattern, match_wildcard_suffix_ci, normalize_host_cow,
    platform_reserved_host, trim_host_raw,
};
use crate::ip::{
    IpCidr, canonical_addresses_of, hard_denied_ip, is_global_ip, platform_deny_networks, platform_reserved_ip_with,
};
use crate::onion::{
    OnionAccess, OnionClass, ends_with_onion_suffix, normalize_onion_hosts, onion_class, onion_identity_bytes,
    onion_permitted_with, refuse_onion_resolution, tor_build_enabled,
};
use crate::rules::{InternalAllow, NetworkAction, NetworkRule};

pub const MODE_DENY_ALL: &str = "deny_all";
pub const MODE_ALLOWLIST: &str = "allowlist";
pub const MODE_PUBLIC_ONLY: &str = "public_only";

pub const DNS_INHERIT: &str = "inherit";
pub const DNS_ALLOWLIST: &str = "allowlist";
pub const DNS_OFF: &str = "off";

/// Supported DNS resolver policy modes.
pub const DNS_MODES: &[&str] = &[DNS_INHERIT, DNS_ALLOWLIST, DNS_OFF];

/// Validation or deserialization error for policy types.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyError {
    pub message: String,
}

impl PolicyError {
    pub fn new(message: impl Into<String>) -> Self {
        Self { message: message.into() }
    }
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for PolicyError {}

/// Error returned when an outbound request is denied by policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressDenied {
    pub reason: String,
    pub host: String,
    pub port: Option<u16>,
}

impl EgressDenied {
    pub fn new(reason: impl Into<String>, host: impl Into<String>, port: Option<u16>) -> Self {
        Self { reason: reason.into(), host: host.into(), port }
    }
}

impl fmt::Display for EgressDenied {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.reason)
    }
}

impl std::error::Error for EgressDenied {}

/// Parsed and policy-approved target returned by [`check_url`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTarget {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub is_ip_literal: bool,
}

/// Top-level egress mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum PolicyMode {
    DenyAll,
    #[default]
    Allowlist,
    PublicOnly,
}

impl PolicyMode {
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "deny_all" => Self::DenyAll,
            "public_only" => Self::PublicOnly,
            _ => Self::Allowlist,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DenyAll => MODE_DENY_ALL,
            Self::Allowlist => MODE_ALLOWLIST,
            Self::PublicOnly => MODE_PUBLIC_ONLY,
        }
    }
}

impl fmt::Display for PolicyMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// DNS resolver policy mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum DnsMode {
    #[default]
    Inherit,
    Allowlist,
    Off,
}

impl DnsMode {
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "allowlist" => Self::Allowlist,
            "off" => Self::Off,
            _ => Self::Inherit,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Inherit => DNS_INHERIT,
            Self::Allowlist => DNS_ALLOWLIST,
            Self::Off => DNS_OFF,
        }
    }
}

impl fmt::Display for DnsMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Shared egress policy matching `backend/aegiscommand/core/egress_policy.py`.
///
/// Decision order: `internal_allow -> allowed_cidrs -> denied_cidrs ->
/// block_private_ips -> domain allowlist -> public_only -> deny`.
/// The hard-deny floor and platform-reserved floor run before all operator rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressPolicy {
    pub mode: PolicyMode,
    pub allowed_domains: Vec<String>,
    pub allowed_cidrs: Vec<String>,
    pub denied_cidrs: Vec<String>,
    pub allowed_schemes: Vec<String>,
    pub allowed_ports: Vec<u16>,
    pub block_private_ips: bool,
    /// Platform-injected only. Never populated by [`EgressPolicy::from_json`].
    pub internal_allow: Vec<InternalAllow>,
    pub network_rules: Vec<NetworkRule>,
    pub dns_mode: DnsMode,
    pub dns_allowed_domains: Vec<String>,
    pub dns_pin_ttl_seconds: u32,
    pub onion_access: OnionAccess,
    pub onion_hosts: Vec<String>,
    pub onion_follow_links: bool,
    pub tor_clearnet_hosts: Vec<String>,
}

impl Default for EgressPolicy {
    fn default() -> Self {
        Self {
            mode: PolicyMode::Allowlist,
            allowed_domains: Vec::new(),
            allowed_cidrs: Vec::new(),
            denied_cidrs: Vec::new(),
            allowed_schemes: vec!["https".to_owned()],
            allowed_ports: vec![443],
            block_private_ips: true,
            internal_allow: Vec::new(),
            network_rules: Vec::new(),
            dns_mode: DnsMode::Inherit,
            dns_allowed_domains: Vec::new(),
            dns_pin_ttl_seconds: 30,
            onion_access: OnionAccess::None,
            onion_hosts: Vec::new(),
            onion_follow_links: false,
            tor_clearnet_hosts: Vec::new(),
        }
    }
}

impl EgressPolicy {
    /// Default connector egress policy: any public host, private blocked, `https`/`http`, any port.
    #[must_use]
    pub fn for_connectors() -> Self {
        Self {
            mode: PolicyMode::PublicOnly,
            allowed_schemes: vec!["https".to_owned(), "http".to_owned()],
            allowed_ports: Vec::new(),
            block_private_ips: true,
            ..Self::default()
        }
    }

    /// Returns a cloned copy carrying `entries` as `internal_allow`; `self` is untouched.
    #[must_use]
    pub fn with_internal_allow(&self, entries: Vec<InternalAllow>) -> Self {
        let mut copy = self.clone();
        copy.internal_allow = entries;
        copy
    }

    /// Returns a cloned copy carrying normalized valid v3 `onion_hosts`; `self` is untouched.
    #[must_use]
    pub fn with_onion_hosts<I, S>(&self, hosts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut copy = self.clone();
        copy.onion_hosts = normalize_onion_hosts(hosts);
        copy
    }

    /// Evaluates whether `host` matches this policy's HTTP domain policy.
    #[must_use]
    pub fn match_domain(&self, host: &str) -> bool {
        match_policy_domain(self, host)
    }

    /// Pre-parses all CIDRs, domains, L4 rules, and onion identities into a [`CompiledPolicy`]
    /// for repeated zero-allocation evaluation.
    #[must_use]
    pub fn compile(&self) -> CompiledPolicy {
        CompiledPolicy::from_policy(self)
    }
}

/// Pre-parsed destination for a compiled L4 rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompiledDest {
    Cidr(IpCidr),
    Exact(String),
    Wildcard(String),
}

/// Pre-parsed L4 rule with binary CIDRs and normalized destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledNetworkRule {
    pub action: NetworkAction,
    pub destination: CompiledDest,
    pub ports: Vec<crate::rules::PortRange>,
    pub resolves_to: Vec<IpCidr>,
}

impl CompiledNetworkRule {
    #[must_use]
    pub fn matches_port(&self, port: u16) -> bool {
        self.ports.iter().any(|r| r.contains(port))
    }

    #[must_use]
    pub fn matches_host(&self, host: &str) -> bool {
        match &self.destination {
            CompiledDest::Cidr(net) => host.trim().parse::<IpAddr>().is_ok_and(|ip| net.contains_canonical(ip)),
            CompiledDest::Exact(dest) => {
                let raw = trim_host_raw(host);
                if raw.is_empty() {
                    return false;
                }
                if raw.is_ascii() && dest.is_ascii() {
                    return raw.parse::<IpAddr>().is_err() && raw.eq_ignore_ascii_case(dest);
                }
                let norm = normalize_host_cow(host);
                !norm.is_empty() && norm.parse::<IpAddr>().is_err() && norm.as_ref() == dest.as_str()
            }
            CompiledDest::Wildcard(suffix) => {
                let raw = trim_host_raw(host);
                if raw.is_empty() {
                    return false;
                }
                if raw.is_ascii() && suffix.is_ascii() {
                    return raw.parse::<IpAddr>().is_err() && match_wildcard_suffix_ci(suffix, raw);
                }
                let norm = normalize_host_cow(host);
                !norm.is_empty() && norm.parse::<IpAddr>().is_err() && match_wildcard_suffix_ci(suffix, &norm)
            }
        }
    }

    #[must_use]
    pub fn matches(&self, host: &str, port: u16) -> bool {
        self.matches_port(port) && self.matches_host(host)
    }
}

/// Pre-compiled, immutable form of [`EgressPolicy`] for high-throughput evaluation
/// (zero heap allocations and zero CIDR/onion re-parsing per query on ASCII inputs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledPolicy {
    pub mode: PolicyMode,
    allowed_domains: Vec<String>,
    allowed_cidrs: Vec<IpCidr>,
    denied_cidrs: Vec<IpCidr>,
    allowed_schemes: Vec<String>,
    allowed_ports: Vec<u16>,
    pub block_private_ips: bool,
    internal_allow: Vec<InternalAllow>,
    network_rules: Vec<CompiledNetworkRule>,
    pub dns_mode: DnsMode,
    dns_allowed_domains: Vec<String>,
    pub dns_pin_ttl_seconds: u32,
    pub onion_access: OnionAccess,
    onion_ids: Vec<[u8; 56]>,
    pub onion_follow_links: bool,
    tor_clearnet_hosts: Vec<String>,
}

impl CompiledPolicy {
    #[must_use]
    pub fn from_policy(policy: &EgressPolicy) -> Self {
        let allowed_domains = policy
            .allowed_domains
            .iter()
            .map(|d| normalize_host_cow(d).into_owned())
            .filter(|d| !d.is_empty())
            .collect();
        let allowed_cidrs = policy.allowed_cidrs.iter().filter_map(|c| IpCidr::parse(c)).collect();
        let denied_cidrs = policy.denied_cidrs.iter().filter_map(|c| IpCidr::parse(c)).collect();
        let allowed_schemes = policy.allowed_schemes.iter().map(|s| s.to_ascii_lowercase()).collect();
        let network_rules = policy
            .network_rules
            .iter()
            .map(|r| {
                let destination = if let Some(net) = IpCidr::parse(&r.destination) {
                    CompiledDest::Cidr(net)
                } else {
                    let norm = normalize_host_cow(&r.destination).into_owned();
                    if let Some(suffix) = norm.strip_prefix("*.") {
                        CompiledDest::Wildcard(suffix.to_owned())
                    } else {
                        CompiledDest::Exact(norm)
                    }
                };
                let resolves_to = r.resolves_to.iter().filter_map(|c| IpCidr::parse(c)).collect();
                CompiledNetworkRule { action: r.action, destination, ports: r.ports.clone(), resolves_to }
            })
            .collect();
        let dns_allowed_domains = policy
            .dns_allowed_domains
            .iter()
            .map(|d| normalize_host_cow(d).into_owned())
            .filter(|d| !d.is_empty())
            .collect();
        let onion_ids = policy.onion_hosts.iter().filter_map(|h| onion_identity_bytes(h)).collect();
        let tor_clearnet_hosts = policy
            .tor_clearnet_hosts
            .iter()
            .map(|h| normalize_host_cow(h).into_owned())
            .filter(|h| !h.is_empty())
            .collect();

        Self {
            mode: policy.mode,
            allowed_domains,
            allowed_cidrs,
            denied_cidrs,
            allowed_schemes,
            allowed_ports: policy.allowed_ports.clone(),
            block_private_ips: policy.block_private_ips,
            internal_allow: policy.internal_allow.clone(),
            network_rules,
            dns_mode: policy.dns_mode,
            dns_allowed_domains,
            dns_pin_ttl_seconds: policy.dns_pin_ttl_seconds,
            onion_access: policy.onion_access,
            onion_ids,
            onion_follow_links: policy.onion_follow_links,
            tor_clearnet_hosts,
        }
    }

    #[must_use]
    pub fn rules(&self) -> &[CompiledNetworkRule] {
        &self.network_rules
    }

    #[must_use]
    pub fn match_domain(&self, host: &str) -> bool {
        match self.mode {
            PolicyMode::PublicOnly => true,
            PolicyMode::DenyAll => false,
            PolicyMode::Allowlist => match_any_normalized(&self.allowed_domains, host),
        }
    }

    #[must_use]
    pub fn match_internal_allow(&self, host: &str, port: u16) -> Option<&InternalAllow> {
        if trim_host_raw(host).is_empty() {
            return None;
        }
        self.internal_allow.iter().find(|entry| entry.port == port && hosts_equal_normalized(&entry.host, host))
    }

    #[must_use]
    pub fn check_ip_addr(&self, addr: IpAddr, domain_matched: bool, platform_deny: &[IpCidr]) -> bool {
        if hard_denied_ip(addr) || platform_reserved_ip_with(addr, platform_deny) {
            return false;
        }
        self.check_ip_after_floor(addr, domain_matched)
    }

    #[must_use]
    fn check_ip_after_floor(&self, addr: IpAddr, domain_matched: bool) -> bool {
        let canonical = canonical_addresses_of(addr);
        let candidates = canonical.as_slice();
        if self.allowed_cidrs.iter().any(|&net| candidates.iter().any(|&c| net.contains(c))) {
            return true;
        }
        if self.denied_cidrs.iter().any(|&net| candidates.iter().any(|&c| net.contains(c))) {
            return false;
        }
        if self.block_private_ips && candidates.iter().any(|&c| !is_global_ip(c)) {
            return false;
        }
        domain_matched || self.mode == PolicyMode::PublicOnly
    }

    #[must_use]
    pub fn check_ip(&self, ip: &str, domain_matched: bool, platform_deny: &[IpCidr]) -> bool {
        ip.trim().parse::<IpAddr>().is_ok_and(|addr| self.check_ip_addr(addr, domain_matched, platform_deny))
    }

    #[must_use]
    pub fn match_network_rule(&self, host: &str, port: u16) -> Option<(usize, &CompiledNetworkRule)> {
        self.network_rules.iter().enumerate().find(|(_, r)| r.matches(host, port))
    }

    #[must_use]
    pub fn check_l4_allowed(&self, host: &str, port: u16) -> bool {
        if platform_reserved_host(host) {
            return false;
        }
        self.match_network_rule(host, port).is_some_and(|(_, r)| r.action == NetworkAction::Allow)
    }

    #[must_use]
    pub fn check_l4_address_addr(
        &self,
        rule: &CompiledNetworkRule,
        addr: IpAddr,
        port: u16,
        platform_deny: &[IpCidr],
    ) -> bool {
        if hard_denied_ip(addr) || platform_reserved_ip_with(addr, platform_deny) {
            return false;
        }
        let canonical = canonical_addresses_of(addr);
        let candidates = canonical.as_slice();
        if !rule.resolves_to.is_empty() {
            return rule.resolves_to.iter().any(|&net| candidates.iter().any(|&c| net.contains(c)));
        }
        for other in &self.network_rules {
            if other.action == NetworkAction::Deny
                && let CompiledDest::Cidr(net) = other.destination
                && other.matches_port(port)
                && candidates.iter().any(|&c| net.contains(c))
            {
                return false;
            }
        }
        self.check_ip_after_floor(addr, true)
    }

    #[must_use]
    pub fn dns_allowed(&self, host: &str) -> bool {
        let raw = trim_host_raw(host);
        if raw.is_empty() || ends_with_onion_suffix(host) {
            return false;
        }
        match self.dns_mode {
            DnsMode::Off => false,
            DnsMode::Allowlist => match_any_normalized(&self.dns_allowed_domains, host),
            DnsMode::Inherit => {
                if self.match_domain(host) {
                    return true;
                }
                self.network_rules.iter().any(|r| {
                    r.action == NetworkAction::Allow
                        && !matches!(r.destination, CompiledDest::Cidr(_))
                        && r.matches_host(host)
                })
            }
        }
    }

    #[must_use]
    pub fn onion_permitted(&self, host: &str, tor_enabled: bool) -> bool {
        if !tor_enabled || self.onion_access == OnionAccess::None {
            return false;
        }
        let Some(id) = onion_identity_bytes(host) else {
            return false;
        };
        self.onion_follow_links || self.onion_ids.contains(&id)
    }

    #[must_use]
    pub fn tor_clearnet_permitted(&self, host: &str, port: u16, tor_enabled: bool) -> bool {
        if !tor_enabled || port != 443 || trim_host_raw(host).is_empty() {
            return false;
        }
        self.tor_clearnet_hosts.iter().any(|entry| hosts_equal_normalized(entry, host))
    }

    #[must_use]
    pub fn routes_over_tor(&self, host: &str, port: u16, tor_enabled: bool) -> bool {
        self.onion_permitted(host, tor_enabled) || self.tor_clearnet_permitted(host, port, tor_enabled)
    }

    pub fn check_url(
        &self,
        url: &str,
        platform_deny: &[IpCidr],
        tor_enabled: bool,
    ) -> Result<ParsedTarget, EgressDenied> {
        let parts = split_url(url).map_err(|msg| EgressDenied::new(format!("unparseable URL: {msg}"), "", None))?;
        let host = normalize_host_cow(parts.hostname);
        let onion = onion_class(&host);
        if onion == OnionClass::Invalid {
            let owned = host.into_owned();
            return Err(EgressDenied::new(
                format!(
                    "'{owned}' is not a valid v3 onion address (v2 addresses are unsupported); it will never be routed or resolved"
                ),
                owned,
                None,
            ));
        }
        if !self.allowed_schemes.is_empty()
            && !self.allowed_schemes.iter().any(|s| s.eq_ignore_ascii_case(parts.scheme))
        {
            let onion_ok = onion == OnionClass::V3
                && (parts.scheme.eq_ignore_ascii_case("http") || parts.scheme.eq_ignore_ascii_case("https"));
            if !onion_ok {
                let s = parts.scheme.to_ascii_lowercase();
                return Err(EgressDenied::new(format!("scheme '{s}' not allowed"), host.into_owned(), None));
            }
        }
        if host.is_empty() {
            return Err(EgressDenied::new("URL has no host", "", None));
        }
        if platform_reserved_host(&host) {
            let owned = host.into_owned();
            return Err(EgressDenied::new(
                format!("'{owned}' is platform infrastructure and is never reachable from a run"),
                owned,
                None,
            ));
        }
        let port = resolve_url_port(parts.port, parts.scheme)
            .map_err(|msg| EgressDenied::new(format!("invalid port: {msg}"), host.as_ref(), None))?;
        if !self.allowed_ports.is_empty() && !self.allowed_ports.contains(&port) {
            let onion_ok = onion == OnionClass::V3 && (port == 80 || port == 443);
            if !onion_ok {
                return Err(EgressDenied::new(format!("port {port} not allowed"), host.into_owned(), Some(port)));
            }
        }
        if self.mode == PolicyMode::DenyAll {
            return Err(EgressDenied::new("egress denied by policy (deny_all)", host.into_owned(), Some(port)));
        }
        if onion == OnionClass::V3 {
            if !self.onion_permitted(&host, tor_enabled) {
                let owned = host.into_owned();
                return Err(EgressDenied::new(
                    format!("onion service '{owned}' is not in this run's approved resources"),
                    owned,
                    Some(port),
                ));
            }
            return Ok(ParsedTarget {
                scheme: parts.scheme.to_ascii_lowercase(),
                host: host.into_owned(),
                port,
                is_ip_literal: false,
            });
        }
        let parsed_ip = host.parse::<IpAddr>().ok();
        if let Some(addr) = parsed_ip {
            if !self.check_ip_addr(addr, false, platform_deny) {
                let owned = host.into_owned();
                return Err(EgressDenied::new(format!("IP address {owned} denied by policy"), owned, Some(port)));
            }
        } else if !self.match_domain(&host) {
            let owned = host.into_owned();
            return Err(EgressDenied::new(format!("domain '{owned}' not in allowlist"), owned, Some(port)));
        }
        Ok(ParsedTarget {
            scheme: parts.scheme.to_ascii_lowercase(),
            host: host.into_owned(),
            port,
            is_ip_literal: parsed_ip.is_some(),
        })
    }
}

fn match_any_normalized(patterns: &[String], host: &str) -> bool {
    let th = trim_host_raw(host);
    if th.is_empty() {
        return false;
    }
    if th.is_ascii() {
        return patterns
            .iter()
            .any(|p| if p.is_ascii() { match_domain_ascii_ci(p, th) } else { match_domain_pattern(p, host) });
    }
    let norm = normalize_host_cow(host);
    if norm.is_empty() {
        return false;
    }
    patterns.iter().any(|p| match_domain_pattern(p, &norm))
}

fn match_any_raw(patterns: &[String], host: &str) -> bool {
    let th = trim_host_raw(host);
    if th.is_empty() {
        return false;
    }
    if th.is_ascii() {
        return patterns.iter().any(|p| {
            let tp = trim_host_raw(p);
            if tp.is_ascii() { match_domain_ascii_ci(tp, th) } else { match_domain_pattern(p, host) }
        });
    }
    let norm = normalize_host_cow(host);
    if norm.is_empty() {
        return false;
    }
    patterns.iter().any(|p| match_domain_pattern(p, &norm))
}

/// Evaluates whether `host` is allowed by `policy.mode` and `policy.allowed_domains`
/// (zero-allocation for ASCII inputs).
#[must_use]
pub fn match_policy_domain(policy: &EgressPolicy, host: &str) -> bool {
    match policy.mode {
        PolicyMode::PublicOnly => true,
        PolicyMode::DenyAll => false,
        PolicyMode::Allowlist => match_any_raw(&policy.allowed_domains, host),
    }
}

/// Exact host + exact port match against `policy.internal_allow` (zero-allocation for ASCII).
/// Ignores `policy.mode` — platform grants cannot be revoked by operator mode.
#[must_use]
pub fn match_internal_allow<'a>(policy: &'a EgressPolicy, host: &str, port: u16) -> Option<&'a InternalAllow> {
    if trim_host_raw(host).is_empty() {
        return None;
    }
    policy.internal_allow.iter().find(|entry| entry.port == port && hosts_equal_normalized(&entry.host, host))
}

fn check_ip_after_floor(policy: &EgressPolicy, addr: IpAddr, domain_matched: bool) -> bool {
    let canonical = canonical_addresses_of(addr);
    let candidates = canonical.as_slice();

    for raw in &policy.allowed_cidrs {
        if let Some(net) = IpCidr::parse(raw)
            && candidates.iter().any(|&c| net.contains(c))
        {
            return true;
        }
    }

    for raw in &policy.denied_cidrs {
        if let Some(net) = IpCidr::parse(raw)
            && candidates.iter().any(|&c| net.contains(c))
        {
            return false;
        }
    }

    if policy.block_private_ips && candidates.iter().any(|&c| !is_global_ip(c)) {
        return false;
    }

    domain_matched || policy.mode == PolicyMode::PublicOnly
}

/// Applies the floor and CIDR/private-address rules to a parsed IP address.
#[must_use]
pub fn check_ip_addr_with(policy: &EgressPolicy, addr: IpAddr, domain_matched: bool, platform_deny: &[IpCidr]) -> bool {
    if hard_denied_ip(addr) || platform_reserved_ip_with(addr, platform_deny) {
        return false;
    }
    check_ip_after_floor(policy, addr, domain_matched)
}

/// Applies the floor and CIDR/private-address rules to a single IP literal,
/// checking every canonical embedded form.
#[must_use]
pub fn check_ip_with(policy: &EgressPolicy, ip: &str, domain_matched: bool, platform_deny: &[IpCidr]) -> bool {
    ip.trim().parse::<IpAddr>().is_ok_and(|addr| check_ip_addr_with(policy, addr, domain_matched, platform_deny))
}

/// Applies [`check_ip_with`] using `AGENT_PLATFORM_DENY_CIDRS` from the environment.
#[must_use]
pub fn check_ip(policy: &EgressPolicy, ip: &str, domain_matched: bool) -> bool {
    check_ip_with(policy, ip, domain_matched, &platform_deny_networks())
}

/// Returns the first matching L4 rule and its 0-based index, or `None`.
#[must_use]
pub fn match_network_rule<'a>(policy: &'a EgressPolicy, host: &str, port: u16) -> Option<(usize, &'a NetworkRule)> {
    policy.network_rules.iter().enumerate().find(|(_, rule)| rule.matches(host, port))
}

/// Evaluates whether a run may open a TCP connection to `host:port`.
///
/// Default deny. HTTP allowlists are never consulted. Reason strings use 1-based rule indices.
#[must_use]
pub fn check_l4(policy: &EgressPolicy, host: &str, port: u16) -> (bool, String) {
    if platform_reserved_host(host) {
        return (false, format!("'{host}' is platform infrastructure and is never reachable from a run"));
    }
    let Some((index, rule)) = match_network_rule(policy, host, port) else {
        return (false, format!("no rule permits tcp/{port} to '{host}'"));
    };
    let row = index.saturating_add(1);
    match rule.action {
        NetworkAction::Deny => (false, format!("denied by rule {row}")),
        NetworkAction::Allow => (true, format!("allowed by rule {row}")),
    }
}

/// Validates one resolved IP address for an allowed L4 `rule`.
#[must_use]
pub fn check_l4_address_with(
    policy: &EgressPolicy,
    rule: &NetworkRule,
    ip: &str,
    port: u16,
    platform_deny: &[IpCidr],
) -> (bool, String) {
    let Ok(addr) = ip.trim().parse::<IpAddr>() else {
        return (false, format!("{ip} is hard-denied (loopback/link-local/metadata)"));
    };
    if hard_denied_ip(addr) {
        return (false, format!("{ip} is hard-denied (loopback/link-local/metadata)"));
    }
    if platform_reserved_ip_with(addr, platform_deny) {
        return (
            false,
            format!(
                "{ip} is platform infrastructure and is never grantable to a run \
                 (see {})",
                crate::ip::PLATFORM_DENY_CIDRS_ENV
            ),
        );
    }

    let canonical = canonical_addresses_of(addr);
    let candidates = canonical.as_slice();

    if !rule.resolves_to.is_empty() {
        for raw_cidr in &rule.resolves_to {
            if let Some(net) = IpCidr::parse(raw_cidr)
                && candidates.iter().any(|&c| net.contains(c))
            {
                return (true, "within the rule's resolves_to bound".to_owned());
            }
        }
        return (false, format!("{ip} is outside the rule's resolves_to bound"));
    }

    for (index, other) in policy.network_rules.iter().enumerate() {
        if other.action == NetworkAction::Deny
            && other.matches_port(port)
            && let Some(net) = IpCidr::parse(&other.destination)
            && candidates.iter().any(|&c| net.contains(c))
        {
            let row = index.saturating_add(1);
            return (false, format!("denied by rule {row}"));
        }
    }

    if !check_ip_after_floor(policy, addr, true) {
        return (false, format!("{ip} denied by the address policy"));
    }
    (true, "allowed".to_owned())
}

/// Validates one resolved IP address for an allowed L4 `rule` using `AGENT_PLATFORM_DENY_CIDRS`.
#[must_use]
pub fn check_l4_address(policy: &EgressPolicy, rule: &NetworkRule, ip: &str, port: u16) -> (bool, String) {
    check_l4_address_with(policy, rule, ip, port, &platform_deny_networks())
}

/// Returns `true` if `host` may be resolved via DNS under `policy`.
///
/// Unconditionally returns `false` for any `.onion` name (RFC 7686).
#[must_use]
pub fn dns_allowed(policy: &EgressPolicy, host: &str) -> bool {
    let raw = trim_host_raw(host);
    if raw.is_empty() || ends_with_onion_suffix(host) {
        return false;
    }
    match policy.dns_mode {
        DnsMode::Off => false,
        DnsMode::Allowlist => match_any_raw(&policy.dns_allowed_domains, host),
        DnsMode::Inherit => {
            if match_policy_domain(policy, host) {
                return true;
            }
            policy
                .network_rules
                .iter()
                .any(|rule| rule.action == NetworkAction::Allow && !rule.is_cidr() && rule.matches_host(host))
        }
    }
}

/// Returns exact (non-CIDR, non-wildcard) `allow` rule hostnames in rule order, deduplicated.
#[must_use]
pub fn l4_exact_hostnames(policy: &EgressPolicy) -> Vec<String> {
    let mut seen = Vec::new();
    for rule in &policy.network_rules {
        if rule.action != NetworkAction::Allow {
            continue;
        }
        if let Some(host) = rule.exact_hostname()
            && !seen.iter().any(|existing| existing == host)
        {
            seen.push(host.to_owned());
        }
    }
    seen
}

/// Synchronous pre-flight URL validation with explicit platform deny list and Tor gate.
pub fn check_url_with(
    policy: &EgressPolicy,
    url: &str,
    platform_deny: &[IpCidr],
    tor_enabled: bool,
) -> Result<ParsedTarget, EgressDenied> {
    let parts = split_url(url).map_err(|msg| EgressDenied::new(format!("unparseable URL: {msg}"), "", None))?;
    let host = normalize_host_cow(parts.hostname);

    let onion = onion_class(&host);
    if onion == OnionClass::Invalid {
        let owned = host.into_owned();
        return Err(EgressDenied::new(
            format!(
                "'{owned}' is not a valid v3 onion address (v2 addresses are \
                 unsupported); it will never be routed or resolved"
            ),
            owned,
            None,
        ));
    }

    if !policy.allowed_schemes.is_empty()
        && !policy.allowed_schemes.iter().any(|s| s.eq_ignore_ascii_case(parts.scheme))
    {
        let onion_scheme_ok = onion == OnionClass::V3
            && (parts.scheme.eq_ignore_ascii_case("http") || parts.scheme.eq_ignore_ascii_case("https"));
        if !onion_scheme_ok {
            let s = parts.scheme.to_ascii_lowercase();
            return Err(EgressDenied::new(format!("scheme '{s}' not allowed"), host.into_owned(), None));
        }
    }

    if host.is_empty() {
        return Err(EgressDenied::new("URL has no host", "", None));
    }

    if platform_reserved_host(&host) {
        let owned = host.into_owned();
        return Err(EgressDenied::new(
            format!("'{owned}' is platform infrastructure and is never reachable from a run"),
            owned,
            None,
        ));
    }

    let port = resolve_url_port(parts.port, parts.scheme)
        .map_err(|msg| EgressDenied::new(format!("invalid port: {msg}"), host.as_ref(), None))?;

    if !policy.allowed_ports.is_empty() && !policy.allowed_ports.contains(&port) {
        let onion_port_ok = onion == OnionClass::V3 && (port == 80 || port == 443);
        if !onion_port_ok {
            return Err(EgressDenied::new(format!("port {port} not allowed"), host.into_owned(), Some(port)));
        }
    }

    if policy.mode == PolicyMode::DenyAll {
        return Err(EgressDenied::new("egress denied by policy (deny_all)", host.into_owned(), Some(port)));
    }

    if onion == OnionClass::V3 {
        if !onion_permitted_with(policy, &host, tor_enabled) {
            let owned = host.into_owned();
            return Err(EgressDenied::new(
                format!("onion service '{owned}' is not in this run's approved resources"),
                owned,
                Some(port),
            ));
        }
        return Ok(ParsedTarget {
            scheme: parts.scheme.to_ascii_lowercase(),
            host: host.into_owned(),
            port,
            is_ip_literal: false,
        });
    }

    let parsed_ip = host.parse::<IpAddr>().ok();
    if let Some(addr) = parsed_ip {
        if !check_ip_addr_with(policy, addr, false, platform_deny) {
            let owned = host.into_owned();
            return Err(EgressDenied::new(format!("IP address {owned} denied by policy"), owned, Some(port)));
        }
    } else if !match_policy_domain(policy, &host) {
        let owned = host.into_owned();
        return Err(EgressDenied::new(format!("domain '{owned}' not in allowlist"), owned, Some(port)));
    }

    Ok(ParsedTarget {
        scheme: parts.scheme.to_ascii_lowercase(),
        host: host.into_owned(),
        port,
        is_ip_literal: parsed_ip.is_some(),
    })
}

/// Synchronous pre-flight URL validation reading `AGENT_PLATFORM_DENY_CIDRS` and Tor flag from env.
pub fn check_url(policy: &EgressPolicy, url: &str) -> Result<ParsedTarget, EgressDenied> {
    check_url_with(policy, url, &platform_deny_networks(), tor_build_enabled())
}

fn validate_resolved_for_checked_host(
    policy: &EgressPolicy,
    norm: &str,
    port: u16,
    collected: Vec<String>,
    platform_deny: &[IpCidr],
) -> Result<Vec<String>, EgressDenied> {
    if collected.is_empty() {
        return Err(EgressDenied::new(format!("could not resolve host '{norm}'"), norm, Some(port)));
    }
    let domain_matched = match_policy_domain(policy, norm);
    for ip in &collected {
        if !check_ip_with(policy, ip, domain_matched, platform_deny) {
            return Err(EgressDenied::new(format!("host '{norm}' resolved to denied address {ip}"), norm, Some(port)));
        }
    }
    Ok(collected)
}

/// Validates a pre-resolved list of IP strings for `host:port` (all-or-nothing).
///
/// Refuses `.onion` names and platform-reserved hosts before checking addresses.
pub fn check_resolved_ips_with<I, S>(
    policy: &EgressPolicy,
    host: &str,
    port: u16,
    ips: I,
    platform_deny: &[IpCidr],
) -> Result<Vec<String>, EgressDenied>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let norm = normalize_host_cow(host);
    refuse_onion_resolution(&norm)?;
    if platform_reserved_host(&norm) {
        return Err(EgressDenied::new(
            format!("'{norm}' is platform infrastructure and is never reachable from a run"),
            norm.as_ref(),
            Some(port),
        ));
    }
    let collected: Vec<String> = ips.into_iter().map(|s| s.as_ref().to_owned()).collect();
    validate_resolved_for_checked_host(policy, &norm, port, collected, platform_deny)
}

/// Resolves `host` via `resolver` and validates EVERY returned IP (all-or-nothing).
///
/// The resolver callback is NEVER invoked for `.onion` names or platform-reserved hosts.
pub fn resolve_and_check_with<F>(
    policy: &EgressPolicy,
    host: &str,
    port: u16,
    platform_deny: &[IpCidr],
    resolver: F,
) -> Result<Vec<String>, EgressDenied>
where
    F: FnOnce(&str) -> Vec<String>,
{
    let norm = normalize_host_cow(host);
    refuse_onion_resolution(&norm)?;
    if platform_reserved_host(&norm) {
        return Err(EgressDenied::new(
            format!("'{norm}' is platform infrastructure and is never reachable from a run"),
            norm.as_ref(),
            Some(port),
        ));
    }
    let ips = resolver(&norm);
    validate_resolved_for_checked_host(policy, &norm, port, ips, platform_deny)
}

/// Resolves `host` via `resolver` and validates EVERY returned IP using `AGENT_PLATFORM_DENY_CIDRS`.
pub fn resolve_and_check<F>(
    policy: &EgressPolicy,
    host: &str,
    port: u16,
    resolver: F,
) -> Result<Vec<String>, EgressDenied>
where
    F: FnOnce(&str) -> Vec<String>,
{
    resolve_and_check_with(policy, host, port, &platform_deny_networks(), resolver)
}

#[derive(Clone, Copy)]
enum UrlPort<'a> {
    Explicit(u16),
    Absent,
    InvalidNotInt(&'a str),
    InvalidRange(&'a str),
}

struct SplitUrl<'a> {
    scheme: &'a str,
    hostname: &'a str,
    port: UrlPort<'a>,
}

fn resolve_url_port(port: UrlPort<'_>, scheme: &str) -> Result<u16, String> {
    match port {
        UrlPort::Explicit(p) => Ok(p),
        UrlPort::Absent => {
            if scheme.eq_ignore_ascii_case("https") {
                Ok(443)
            } else if scheme.eq_ignore_ascii_case("http") {
                Ok(80)
            } else {
                Ok(0)
            }
        }
        UrlPort::InvalidNotInt(raw) => Err(format!("Port could not be cast to integer value as {raw:?}")),
        UrlPort::InvalidRange(raw) => Err(format!("Port out of range 0-65535: {raw}")),
    }
}

fn split_url(url: &str) -> Result<SplitUrl<'_>, &'static str> {
    if url.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("URL contains control characters");
    }
    let (scheme, rest) = if let Some((s, after)) = url.split_once(':') {
        let mut chars = s.chars();
        let valid_scheme = chars.next().is_some_and(|c| c.is_ascii_alphabetic())
            && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
        if valid_scheme { (s, after) } else { ("", url) }
    } else {
        ("", url)
    };

    let Some(after_slashes) = rest.strip_prefix("//") else {
        return Ok(SplitUrl { scheme, hostname: "", port: UrlPort::Absent });
    };

    let authority_end = after_slashes.find(['/', '?', '#']).unwrap_or(after_slashes.len());
    let authority = after_slashes.get(0..authority_end).unwrap_or("");
    if authority.contains('\\') {
        return Err("URL authority contains backslash");
    }
    if authority.contains('[') != authority.contains(']') {
        return Err("Invalid IPv6 URL");
    }

    let hostport = match authority.rsplit_once('@') {
        Some((_, hp)) => hp,
        None => authority,
    };

    if let Some(after_open) = hostport.strip_prefix('[') {
        let Some((ipv6_host, after_close)) = after_open.split_once(']') else {
            return Err("Invalid IPv6 URL");
        };
        if ipv6_host.contains('[') || ipv6_host.contains(']') {
            return Err("Invalid IPv6 URL");
        }
        let port = if after_close.is_empty() {
            UrlPort::Absent
        } else if let Some(port_str) = after_close.strip_prefix(':') {
            parse_url_port(port_str)
        } else {
            return Err("Invalid IPv6 URL");
        };
        return Ok(SplitUrl { scheme, hostname: ipv6_host, port });
    }

    if hostport.contains('[') || hostport.contains(']') {
        return Err("Invalid IPv6 URL");
    }

    let (hostname, port) = match hostport.rsplit_once(':') {
        Some((h, p)) => (h, parse_url_port(p)),
        None => (hostport, UrlPort::Absent),
    };
    if hostname.contains(':') {
        return Err("Invalid IPv6 URL");
    }

    Ok(SplitUrl { scheme, hostname, port })
}

fn parse_url_port(raw: &str) -> UrlPort<'_> {
    if raw.is_empty() {
        return UrlPort::Absent;
    }
    if !raw.bytes().all(|b| b.is_ascii_digit()) {
        return UrlPort::InvalidNotInt(raw);
    }
    match raw.parse::<u16>() {
        Ok(p) => UrlPort::Explicit(p),
        Err(_) => UrlPort::InvalidRange(raw),
    }
}
