//! Shared egress policy, CIDR, IPv4-in-IPv6 canonicalisation, onion v3 validation,
//! and L4 network rule engine for Heliosphere (`gravitywell` and `ionosphere`).

pub mod host;
pub mod ip;
pub mod json;
pub mod onion;
pub mod policy;
pub mod rules;

pub use host::{
    PLATFORM_NETWORK_NAMES, PLATFORM_RESERVED_HOSTS, is_valid_hostname, match_domain, match_domain_pattern,
    normalize_host, normalize_host_cow, platform_reserved_host,
};
pub use ip::{
    CanonicalAddrs, EMBEDDED_V4_NETWORKS, INTERNAL_GRANTABLE_CIDRS, INTERNAL_HARD_DENY_CIDRS, IpCidr,
    PLATFORM_DENY_CIDRS_ENV, ParseCidrError, canonical_addresses, canonical_addresses_of, embedded_ipv4,
    embedded_v4_range, embeds_ipv4_space, grantable_internal_networks, hard_denied, hard_denied_cidr,
    hard_denied_cidr_net, hard_denied_ip, hard_denied_v4, hard_denied_v6, is_global_ip, is_global_v4, is_global_v6,
    parse_cidr_list, platform_deny_networks, platform_reserved_address, platform_reserved_address_with,
    platform_reserved_cidr, platform_reserved_cidr_with, platform_reserved_ip_with,
};
pub use json::{JsonValue, PolicyBlob, parse_network_rules};
pub use onion::{
    LEGACY_TOR_BUILD_FLAG_ENV, ONION_ACCESS_AUTHENTICATED, ONION_ACCESS_LEVELS, ONION_ACCESS_NONE, ONION_ACCESS_READ,
    ONION_INVALID, ONION_NOT, ONION_SUFFIX, ONION_V3, OnionAccess, OnionClass, TOR_BUILD_FLAG_ENV,
    normalize_onion_access, normalize_onion_hosts, onion_class, onion_identity, onion_permitted, onion_permitted_with,
    refuse_onion_resolution, routes_over_tor, routes_over_tor_with, sha3_256, tor_build_enabled,
    tor_clearnet_permitted, tor_clearnet_permitted_with, tor_routing_enabled, tor_routing_enabled_with,
};
pub use policy::{
    CompiledDest, CompiledNetworkRule, CompiledPolicy, DNS_ALLOWLIST, DNS_INHERIT, DNS_MODES, DNS_OFF, DnsMode,
    EgressDenied, EgressPolicy, MODE_ALLOWLIST, MODE_DENY_ALL, MODE_PUBLIC_ONLY, ParsedTarget, PolicyError, PolicyMode,
    check_ip, check_ip_addr_with, check_ip_with, check_l4, check_l4_address, check_l4_address_with,
    check_resolved_ips_with, check_url, check_url_with, dns_allowed, l4_exact_hostnames, match_internal_allow,
    match_network_rule, match_policy_domain, resolve_and_check, resolve_and_check_with,
};
pub use rules::{
    DEFAULT_INTERNAL_ALLOW, INTERNAL_ALLOW_ENV, InternalAllow, NETWORK_ACTIONS, NETWORK_PROTOCOLS, NetworkAction,
    NetworkProtocol, NetworkRule, PortRange, internal_allow_from_env, parse_internal_allow,
};
