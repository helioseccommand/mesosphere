#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::borrow::Cow;

use mesosphere::{
    DNS_MODES, DnsMode, EgressPolicy, InternalAllow, IpCidr, JsonValue, NETWORK_ACTIONS, NETWORK_PROTOCOLS,
    NetworkAction, NetworkProtocol, NetworkRule, ONION_ACCESS_LEVELS, OnionAccess, OnionClass, PLATFORM_RESERVED_HOSTS,
    PolicyBlob, PolicyMode, PortRange, canonical_addresses, check_ip_with, check_l4, check_l4_address_with,
    check_url_with, dns_allowed, embedded_v4_range, hard_denied_cidr, l4_exact_hostnames, match_internal_allow,
    match_network_rule, match_policy_domain, normalize_host, normalize_host_cow, onion_class, onion_identity,
    onion_permitted_with, parse_cidr_list, parse_internal_allow, parse_network_rules, platform_reserved_address_with,
    platform_reserved_cidr_with, platform_reserved_host, refuse_onion_resolution, resolve_and_check_with,
    routes_over_tor_with, sha3_256, tor_clearnet_permitted_with, tor_routing_enabled_with,
};

const TORPROJECT: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";
const DUCKDUCKGO: &str = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion";
const V2_ADDRESS: &str = "expyuzz4wqqyqhjn.onion";

fn make_policy() -> EgressPolicy {
    EgressPolicy {
        mode: PolicyMode::Allowlist,
        allowed_domains: vec!["api.anthropic.com".into(), "*.example.com".into()],
        denied_cidrs: vec![
            "10.0.0.0/8".into(),
            "172.16.0.0/12".into(),
            "192.168.0.0/16".into(),
            "127.0.0.0/8".into(),
            "169.254.0.0/16".into(),
            "::1/128".into(),
            "fc00::/7".into(),
            "fe80::/10".into(),
        ],
        allowed_schemes: vec!["https".into()],
        allowed_ports: vec![443],
        block_private_ips: true,
        ..EgressPolicy::default()
    }
}

fn rule(dest: &str, ports: Vec<PortRange>) -> NetworkRule {
    NetworkRule::new(NetworkAction::Allow, NetworkProtocol::Tcp, dest, ports, Vec::<&str>::new(), "").unwrap()
}

fn p(port: u16) -> PortRange {
    PortRange::single(port).unwrap()
}

#[test]
fn ip_cidr_arithmetic_and_display() {
    let net = IpCidr::parse("10.20.30.40/16").unwrap();
    assert_eq!(net.to_string(), "10.20.0.0/16");
    assert!(net.contains("10.20.255.255".parse().unwrap()));
    assert!(!net.contains("10.21.0.1".parse().unwrap()));

    let bare = IpCidr::parse("192.168.1.5").unwrap();
    assert_eq!(bare.to_string(), "192.168.1.5/32");
    assert!(bare.subnet_of(IpCidr::parse("192.168.0.0/16").unwrap()));
    assert!(bare.overlaps(IpCidr::parse("192.168.0.0/16").unwrap()));

    let v6 = IpCidr::parse("::ffff:172.28.0.0/112").unwrap();
    assert_eq!(embedded_v4_range(v6), IpCidr::parse("172.28.0.0/16"));

    assert_eq!(parse_cidr_list("10.0.0.0/8; invalid, 172.16.0.0/12 ").len(), 2);
}

#[test]
fn canonical_addresses_and_floors() {
    assert_eq!(canonical_addresses("8.8.8.8").len(), 1);
    assert_eq!(canonical_addresses("not-an-address").len(), 0);
    let mapped = canonical_addresses("::ffff:169.254.169.254");
    assert_eq!(mapped.len(), 2);
    assert_eq!(mapped[1].to_string(), "169.254.169.254");

    for cidr in ["169.254.0.0/16", "169.254.169.254/32", "127.0.0.0/8", "0.0.0.0/0", "::/0"] {
        assert!(hard_denied_cidr(cidr), "expected hard_denied_cidr({cidr})");
    }
    assert!(!hard_denied_cidr("10.0.0.0/8"));
    assert!(!hard_denied_cidr("not-a-cidr"));

    let deny = parse_cidr_list("172.28.0.0/16");
    assert!(platform_reserved_address_with("172.28.0.5", &deny));
    assert!(platform_reserved_address_with("::ffff:172.28.0.5", &deny));
    assert!(!platform_reserved_address_with("10.9.9.9", &deny));
    assert!(platform_reserved_cidr_with("::ffff:172.28.0.0/112", &deny));
    assert!(platform_reserved_cidr_with("172.16.0.0/12", &deny));
}

#[test]
fn check_ip_precedence_and_floor() {
    let mut pol = make_policy();
    assert!(!check_ip_with(&pol, "10.1.2.3", false, &[]));
    assert!(!check_ip_with(&pol, "169.254.169.254", true, &[]));
    assert!(!check_ip_with(&pol, "127.0.0.1", true, &[]));
    assert!(!check_ip_with(&pol, "::1", true, &[]));
    assert!(check_ip_with(&pol, "160.79.104.10", true, &[]));
    assert!(!check_ip_with(&pol, "160.79.104.10", false, &[]));

    // Explicit allowed_cidrs beats denied_cidrs, but NOT hard-deny floor.
    pol.allowed_cidrs = vec!["10.5.0.0/16".into(), "0.0.0.0/0".into(), "::/0".into()];
    assert!(check_ip_with(&pol, "10.5.1.2", false, &[]));
    assert!(check_ip_with(&pol, "::ffff:10.5.1.2", false, &[]));
    for ip in ["169.254.169.254", "127.0.0.1", "::1", "fe80::1", "::ffff:169.254.169.254"] {
        assert!(!check_ip_with(&pol, ip, true, &[]), "floor must hold for {ip}");
    }

    // Platform floor beats allowed_cidrs and block_private_ips=false.
    pol.block_private_ips = false;
    let platform = parse_cidr_list("172.28.0.0/16");
    assert!(!check_ip_with(&pol, "172.28.0.5", true, &platform));
    assert!(!check_ip_with(&pol, "::ffff:172.28.0.5", true, &platform));

    // Mapped public vs mapped private under block_private_ips=true.
    let strict = EgressPolicy { block_private_ips: true, ..EgressPolicy::default() };
    assert!(check_ip_with(&strict, "::ffff:8.8.8.8", true, &[]));
    assert!(!check_ip_with(&strict, "::ffff:10.1.2.3", true, &[]));

    // Public-only allows private when block_private_ips=false.
    let pub_pol = EgressPolicy { mode: PolicyMode::PublicOnly, block_private_ips: false, ..EgressPolicy::default() };
    assert!(check_ip_with(&pub_pol, "192.168.1.10", false, &[]));
}

#[test]
fn check_url_validation_and_smuggling() {
    let pol = make_policy();
    let target = check_url_with(&pol, "https://api.anthropic.com/v1/messages", &[], false).unwrap();
    assert_eq!(target.scheme, "https");
    assert_eq!(target.host, "api.anthropic.com");
    assert_eq!(target.port, 443);
    assert!(!target.is_ip_literal);

    assert!(check_url_with(&pol, "http://api.anthropic.com/", &[], false).unwrap_err().reason.contains("scheme"));
    assert!(check_url_with(&pol, "https://api.anthropic.com:8443/", &[], false).is_err());
    assert!(check_url_with(&pol, "https://evil.com/", &[], false).is_err());
    assert!(check_url_with(&pol, "https://169.254.169.254/latest/meta-data", &[], false).is_err());
    assert!(check_url_with(&pol, "https://api.anthropic.com@evil.com/", &[], false).is_err());
    assert!(check_url_with(&pol, "https://api.anthropic.com\\@evil.com/", &[], false).is_err());
    assert!(check_url_with(&pol, "https:///path-only", &[], false).is_err());
    assert!(check_url_with(&pol, "https://api.anthropic.com:99999/", &[], false).is_err());
    assert!(check_url_with(&pol, "https://api.anthropic.com:abc/", &[], false).is_err());
    assert!(check_url_with(&pol, "https://[::1]/", &[], false).is_err());

    let mut any_port = pol.clone();
    any_port.allowed_ports.clear();
    assert_eq!(check_url_with(&any_port, "https://api.anthropic.com:8443/", &[], false).unwrap().port, 8443);

    let mut deny_all = pol.clone();
    deny_all.mode = PolicyMode::DenyAll;
    assert!(check_url_with(&deny_all, "https://api.anthropic.com/", &[], false).is_err());

    let mut ip_pol = pol;
    ip_pol.allowed_cidrs.push("203.0.113.0/24".into());
    let ip_target = check_url_with(&ip_pol, "https://203.0.113.7/", &[], false).unwrap();
    assert!(ip_target.is_ip_literal);
    assert_eq!(ip_target.host, "203.0.113.7");
}

#[test]
fn resolve_and_check_all_or_nothing_and_onion_guard() {
    let pol = make_policy();
    let ok = resolve_and_check_with(&pol, "api.anthropic.com", 443, &[], |_| {
        vec!["160.79.104.10".into(), "160.79.104.11".into()]
    })
    .unwrap();
    assert_eq!(ok.len(), 2);

    assert!(
        resolve_and_check_with(&pol, "api.anthropic.com", 443, &[], |_| {
            vec!["160.79.104.10".into(), "10.0.0.5".into()]
        })
        .is_err()
    );

    assert!(resolve_and_check_with(&pol, "api.anthropic.com", 443, &[], |_| vec![]).is_err());

    // Resolver is NEVER called for .onion (valid or invalid).
    let mut called = false;
    let err = resolve_and_check_with(&pol, TORPROJECT, 80, &[], |_| {
        called = true;
        vec!["1.2.3.4".into()]
    })
    .unwrap_err();
    assert!(!called);
    assert!(err.reason.contains("never resolved"));

    assert!(refuse_onion_resolution(V2_ADDRESS).is_err());
    assert!(refuse_onion_resolution("api.anthropic.com").is_ok());

    // Resolver is NEVER called for platform-reserved hosts.
    let err = resolve_and_check_with(&pol, "redis", 6379, &[], |_| {
        called = true;
        vec!["1.2.3.4".into()]
    })
    .unwrap_err();
    assert!(!called);
    assert!(err.reason.contains("platform"));
}

#[test]
fn internal_allow_parsing_and_matching() {
    assert!(InternalAllow::new("*.memory-broker", 8765, ["172.16.0.0/12"]).is_err());
    assert!(InternalAllow::new("memory-broker", 0, ["172.16.0.0/12"]).is_err());
    assert!(InternalAllow::new("memory-broker", 8765, Vec::<&str>::new()).is_err());
    assert!(InternalAllow::new("memory-broker", 8765, ["169.254.0.0/16"]).is_err());
    assert!(InternalAllow::new("memory-broker", 8765, ["127.0.0.0/8"]).is_err());
    assert!(InternalAllow::new("memory-broker", 8765, ["0.0.0.0/0"]).is_err());
    assert!(InternalAllow::new("memory-broker", 8765, ["8.8.8.0/24"]).is_err());

    let parsed = parse_internal_allow("memory-broker:8765@172.16.0.0/12,10.0.0.0/8; evil:22@169.254.0.0/16");
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].cidrs, vec!["172.16.0.0/12", "10.0.0.0/8"]);

    let base = make_policy();
    let granted = base.with_internal_allow(parsed);
    assert!(base.internal_allow.is_empty());
    assert!(match_internal_allow(&granted, "Memory-Broker.", 8765).is_some());
    assert!(match_internal_allow(&granted, "memory-broker", 8766).is_none());
    assert!(match_internal_allow(&granted, "evil.memory-broker", 8765).is_none());
}

#[test]
fn network_rules_and_l4() {
    let r = rule("db.corp.example.com", vec![p(22), PortRange::new(5432, 5434).unwrap()]);
    assert!(r.matches("db.corp.example.com", 22));
    assert!(r.matches("db.corp.example.com", 5433));
    assert!(!r.matches("db.corp.example.com", 5435));
    assert_eq!(r.ports[1].width(), 3);

    // Empty ports matches nothing.
    let empty_ports = rule("db.corp.example.com", vec![]);
    assert!(!empty_ports.matches("db.corp.example.com", 5432));

    // Reject inverted port range and embedded IPv4 resolves_to.
    assert!(PortRange::new(10, 5).is_err());
    for bad in ["::ffff:0:0/96", "::ffff:10.0.0.0/104", "2002::/16", "64:ff9b::/96", "::/96", "2001::/32"] {
        assert!(
            NetworkRule::new(NetworkAction::Allow, NetworkProtocol::Tcp, "x.example.com", vec![p(443)], [bad], "")
                .unwrap_err()
                .message
                .contains("IPv4 space in IPv6 notation")
        );
    }

    // Honest v4 and v6 resolves_to accepted.
    let bounded = NetworkRule::new(
        NetworkAction::Allow,
        NetworkProtocol::Tcp,
        "db.corp.example.com",
        vec![p(5432)],
        ["10.20.0.0/16", "fc00::/7"],
        "",
    )
    .unwrap();

    // First-match-wins with 1-based reason.
    let deny_wild = NetworkRule::new(
        NetworkAction::Deny,
        NetworkProtocol::Tcp,
        "*.corp.example.com",
        vec![p(5432)],
        Vec::<&str>::new(),
        "",
    )
    .unwrap();
    let pol = EgressPolicy { network_rules: vec![deny_wild, bounded.clone()], ..make_policy() };
    let (ok, why) = check_l4(&pol, "db.corp.example.com", 5432);
    assert!(!ok);
    assert!(why.contains("denied by rule 1"));

    assert_eq!(match_network_rule(&pol, "db.corp.example.com", 5432).map(|(i, _)| i), Some(0));

    // Platform floor beats allow rule.
    let redis_rule = rule("redis", vec![p(6379)]);
    let pol_redis = EgressPolicy { network_rules: vec![redis_rule], ..EgressPolicy::default() };
    assert!(!check_l4(&pol_redis, "redis", 6379).0);

    // resolves_to replaces standard chain, but floor still holds.
    let platform = parse_cidr_list("10.20.0.0/24");
    assert!(check_l4_address_with(&pol, &bounded, "10.20.30.40", 5432, &platform).0);
    assert!(check_l4_address_with(&pol, &bounded, "::ffff:10.20.30.40", 5432, &platform).0);
    assert!(!check_l4_address_with(&pol, &bounded, "10.20.0.5", 5432, &platform).0);
    assert!(!check_l4_address_with(&pol, &bounded, "169.254.169.254", 5432, &platform).0);
    assert!(!check_l4_address_with(&pol, &bounded, "::ffff:169.254.169.254", 5432, &platform).0);
    assert!(check_l4_address_with(&pol, &bounded, "10.99.0.1", 5432, &platform).1.contains("outside"));

    // CIDR deny rule catches resolved IP (including mapped form).
    let cidr_deny = NetworkRule::new(
        NetworkAction::Deny,
        NetworkProtocol::Tcp,
        "93.184.216.0/24",
        vec![p(5432)],
        Vec::<&str>::new(),
        "",
    )
    .unwrap();
    let allow_plain = rule("target.example.com", vec![p(5432)]);
    let pol_deny = EgressPolicy {
        network_rules: vec![allow_plain.clone(), cidr_deny],
        block_private_ips: false,
        ..EgressPolicy::default()
    };
    let (ok, why) = check_l4_address_with(&pol_deny, &allow_plain, "::ffff:93.184.216.34", 5432, &[]);
    assert!(!ok);
    assert!(why.contains("denied by rule 2"));
}

#[test]
fn dns_policy_and_exact_hostnames() {
    // DNS policy.
    let mut dns_pol = EgressPolicy {
        mode: PolicyMode::DenyAll,
        dns_mode: DnsMode::Inherit,
        network_rules: vec![rule("db.corp.example.com", vec![p(5432)])],
        allowed_domains: vec!["api.anthropic.com".into()],
        ..EgressPolicy::default()
    };
    assert!(dns_allowed(&dns_pol, "db.corp.example.com"));
    assert!(!dns_allowed(&dns_pol, "api.anthropic.com"));
    assert!(!dns_allowed(&dns_pol, TORPROJECT));

    dns_pol.dns_mode = DnsMode::Off;
    assert!(!dns_allowed(&dns_pol, "db.corp.example.com"));

    dns_pol.dns_mode = DnsMode::Allowlist;
    dns_pol.dns_allowed_domains = vec!["only.example.com".into(), TORPROJECT.into()];
    assert!(dns_allowed(&dns_pol, "only.example.com"));
    assert!(!dns_allowed(&dns_pol, TORPROJECT));

    // Exact hostnames deduplicated in order, excluding wildcards/CIDRs/denies.
    let plan_pol = EgressPolicy {
        network_rules: vec![
            rule("db.corp.example.com", vec![p(5432)]),
            rule("cache.corp.example.com", vec![p(6379)]),
            rule("db.corp.example.com", vec![p(5433)]),
            rule("*.wild.example.com", vec![p(443)]),
            rule("10.20.0.0/16", vec![p(443)]),
            NetworkRule::new(
                NetworkAction::Deny,
                NetworkProtocol::Tcp,
                "never.example.com",
                vec![p(80)],
                Vec::<&str>::new(),
                "",
            )
            .unwrap(),
        ],
        ..EgressPolicy::default()
    };
    assert_eq!(l4_exact_hostnames(&plan_pol), vec!["db.corp.example.com", "cache.corp.example.com"]);
}

#[test]
fn onion_sha3_and_tor_routing() {
    // FIPS 202 SHA3-256("") = a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a
    let empty_hash = sha3_256(b"");
    assert_eq!(empty_hash[0], 0xa7);
    assert_eq!(empty_hash[1], 0xff);
    assert_eq!(empty_hash[31], 0x4a);

    assert_eq!(onion_class(TORPROJECT), OnionClass::V3);
    assert_eq!(onion_class(DUCKDUCKGO), OnionClass::V3);
    assert_eq!(onion_identity(&format!("www.{TORPROJECT}")), onion_identity(TORPROJECT));

    let pol = EgressPolicy {
        mode: PolicyMode::Allowlist,
        allowed_schemes: vec!["https".into()],
        allowed_ports: vec![443],
        onion_access: OnionAccess::Read,
        onion_hosts: vec![TORPROJECT.into()],
        tor_clearnet_hosts: vec!["leaks.example.com".into()],
        ..EgressPolicy::default()
    };

    // Tor disabled -> nothing routes.
    assert!(!onion_permitted_with(&pol, TORPROJECT, false));
    assert!(!tor_clearnet_permitted_with(&pol, "leaks.example.com", 443, false));
    assert!(!routes_over_tor_with(&pol, TORPROJECT, 80, false));

    // Tor enabled.
    assert!(onion_permitted_with(&pol, TORPROJECT, true));
    assert!(onion_permitted_with(&pol, &format!("www.{TORPROJECT}"), true));
    assert!(!onion_permitted_with(&pol, DUCKDUCKGO, true));
    assert!(tor_clearnet_permitted_with(&pol, "leaks.example.com", 443, true));
    assert!(!tor_clearnet_permitted_with(&pol, "leaks.example.com", 80, true));
    assert!(!tor_clearnet_permitted_with(&pol, "sub.leaks.example.com", 443, true));

    // Scoped http/80 relaxation for valid v3 onions only.
    let t = check_url_with(&pol, &format!("http://{TORPROJECT}/"), &[], true).unwrap();
    assert_eq!(t.port, 80);
    assert!(check_url_with(&pol, &format!("https://{TORPROJECT}/"), &[], true).is_ok());
    assert!(check_url_with(&pol, &format!("http://{DUCKDUCKGO}/"), &[], true).is_err());
    assert!(check_url_with(&pol, &format!("http://{V2_ADDRESS}/"), &[], true).is_err());

    let mut follow = pol.clone();
    follow.onion_follow_links = true;
    assert!(onion_permitted_with(&follow, DUCKDUCKGO, true));
    assert!(!onion_permitted_with(&follow, V2_ADDRESS, true));

    let mut deny_all = pol;
    deny_all.mode = PolicyMode::DenyAll;
    assert!(check_url_with(&deny_all, &format!("http://{TORPROJECT}/"), &[], true).is_err());
}

#[test]
fn json_round_trip_and_internal_allow_isolation() {
    let pol = EgressPolicy {
        network_rules: vec![
            NetworkRule::new(
                NetworkAction::Allow,
                NetworkProtocol::Tcp,
                "db.corp.example.com",
                vec![p(22), PortRange::new(5432, 5434).unwrap()],
                ["10.20.0.0/16"],
                "primary db",
            )
            .unwrap(),
        ],
        dns_mode: DnsMode::Allowlist,
        dns_allowed_domains: vec!["only.example.com".into()],
        dns_pin_ttl_seconds: 45,
        onion_access: OnionAccess::Authenticated,
        onion_hosts: vec![TORPROJECT.into()],
        onion_follow_links: true,
        tor_clearnet_hosts: vec!["leaks.example.com".into()],
        ..make_policy()
    }
    .with_internal_allow(vec![InternalAllow::new("memory-broker", 8765, ["172.16.0.0/12"]).unwrap()]);

    let blob_json = pol.to_redis_blob("abc123", Some(1024));
    let parsed_val = JsonValue::parse(&blob_json).unwrap();
    assert_eq!(parsed_val.get("token_hash").and_then(JsonValue::as_str), Some("abc123"));
    assert_eq!(parsed_val.get("max_egress_bytes").and_then(JsonValue::as_u64), Some(1024));

    // EgressPolicy::from_json MUST drop internal_allow (anti-smuggling).
    let restored = EgressPolicy::from_json(&pol.to_json()).unwrap();
    assert!(restored.internal_allow.is_empty());
    let mut expected = pol.clone();
    expected.internal_allow.clear();
    assert_eq!(restored, expected);

    // PolicyBlob::from_json parses and validates internal_allow for trusted sidecars.
    let blob = PolicyBlob::from_json(&blob_json).unwrap();
    assert_eq!(blob.policy.internal_allow.len(), 1);
    assert_eq!(blob.policy.internal_allow[0].host, "memory-broker");

    // Malformed network_rules, invalid onion_hosts, and invalid internal_allow are dropped fail-closed.
    let messy = EgressPolicy::from_json(
        r#"{
            "onion_access": "superuser",
            "onion_hosts": ["2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion", "expyuzz4wqqyqhjn.onion", "nope"],
            "network_rules": [{"action": "allow", "destination": "x.example.com", "ports": ["nope"]}],
            "internal_allow": [{"host": "evil", "port": 22, "cidrs": ["0.0.0.0/0"]}]
        }"#,
    )
    .unwrap();
    assert_eq!(messy.onion_access, OnionAccess::None);
    assert_eq!(messy.onion_hosts, vec![TORPROJECT]);
    assert!(messy.network_rules.is_empty());
    assert!(messy.internal_allow.is_empty());

    // Invalid non-empty allowed_ports and allowed_schemes fail closed.
    assert!(EgressPolicy::from_json(r#"{"allowed_ports": ["not-a-port"]}"#).is_err());
    assert!(EgressPolicy::from_json(r#"{"allowed_ports": [true]}"#).is_err());
    assert!(EgressPolicy::from_json(r#"{"allowed_ports": [70000]}"#).is_err());
    assert!(EgressPolicy::from_json(r#"{"allowed_schemes": [null]}"#).is_err());
    assert!(EgressPolicy::from_json(r#"{"allowed_schemes": "https"}"#).is_err());

    // Negative max_egress_bytes clamps to 0.
    let neg_blob = PolicyBlob::from_json(r#"{"token_hash":"t","max_egress_bytes":-5,"policy":{}}"#).unwrap();
    assert_eq!(neg_blob.max_egress_bytes, Some(0));

    // Connector policy never populates internal_allow.
    let conn = EgressPolicy::for_connectors_from_json(
        r#"{"internal_allow":[{"host":"evil","port":22,"cidrs":["10.0.0.0/8"]}]}"#,
    )
    .unwrap();
    assert_eq!(conn.mode, PolicyMode::PublicOnly);
    assert!(conn.internal_allow.is_empty());
    assert!(match_policy_domain(&conn, "anything.example.net"));
    assert_eq!(normalize_host("  MÜNCHEN.EXAMPLE. "), "xn--mnchen-3ya.example");
}

#[test]
fn sorted_reserved_hosts_cow_and_constants() {
    // Binary search requires strict ASCII sorted order.
    for pair in PLATFORM_RESERVED_HOSTS.windows(2) {
        assert!(pair[0] < pair[1], "PLATFORM_RESERVED_HOSTS out of order: {} >= {}", pair[0], pair[1]);
    }
    for &svc in PLATFORM_RESERVED_HOSTS {
        assert!(platform_reserved_host(svc), "bare {svc}");
        assert!(platform_reserved_host(&svc.to_ascii_uppercase()), "upper {svc}");
        assert!(platform_reserved_host(&format!("{svc}.agent-internal")), "net {svc}");
        assert!(platform_reserved_host(&format!("heliosphere-{svc}-1")), "compose {svc}");
    }

    assert!(matches!(normalize_host_cow("api.anthropic.com"), Cow::Borrowed("api.anthropic.com")));
    assert!(matches!(normalize_host_cow("  api.anthropic.com. "), Cow::Borrowed("api.anthropic.com")));
    assert!(matches!(normalize_host_cow("API.Anthropic.COM"), Cow::Owned(_)));

    assert_eq!(DNS_MODES, &["inherit", "allowlist", "off"]);
    assert_eq!(NETWORK_ACTIONS, &["allow", "deny"]);
    assert_eq!(NETWORK_PROTOCOLS, &["tcp"]);
    assert_eq!(ONION_ACCESS_LEVELS, &["none", "read", "authenticated"]);
    assert!(!tor_routing_enabled_with(false));

    // Oversized .onion name still fails closed as Invalid, never NotOnion.
    let huge_onion = format!("{}.onion", "a".repeat(600));
    assert_eq!(onion_class(&huge_onion), OnionClass::Invalid);
    assert!(refuse_onion_resolution(&huge_onion).is_err());
}

#[test]
#[allow(clippy::too_many_lines)]
fn compiled_policy_matches_uncompiled_across_all_paths() {
    let bounded = NetworkRule::new(
        NetworkAction::Allow,
        NetworkProtocol::Tcp,
        "db.corp.example.com",
        vec![p(5432)],
        ["10.20.0.0/16"],
        "",
    )
    .unwrap();
    let deny_cidr = NetworkRule::new(
        NetworkAction::Deny,
        NetworkProtocol::Tcp,
        "93.184.216.0/24",
        vec![p(443)],
        Vec::<&str>::new(),
        "",
    )
    .unwrap();
    let allow_wild = NetworkRule::new(
        NetworkAction::Allow,
        NetworkProtocol::Tcp,
        "*.svc.example.com",
        vec![p(443)],
        Vec::<&str>::new(),
        "",
    )
    .unwrap();
    let pol = EgressPolicy {
        allowed_domains: vec!["api.anthropic.com".into(), "*.example.com".into(), "münchen.example".into()],
        allowed_cidrs: vec!["10.5.0.0/16".into(), "2001:db8::/32".into()],
        denied_cidrs: vec!["10.0.0.0/8".into()],
        network_rules: vec![bounded.clone(), deny_cidr, allow_wild],
        dns_mode: DnsMode::Inherit,
        onion_access: OnionAccess::Read,
        onion_hosts: vec![TORPROJECT.into()],
        tor_clearnet_hosts: vec!["leaks.example.com".into()],
        ..make_policy()
    }
    .with_internal_allow(vec![InternalAllow::new("memory-broker", 8765, ["172.16.0.0/12"]).unwrap()]);

    let compiled = pol.compile();
    let plat = parse_cidr_list("10.20.0.0/24");

    for host in ["api.anthropic.com", "API.Anthropic.COM.", "sub.example.com", "xn--mnchen-3ya.example", "evil.net", ""]
    {
        assert_eq!(compiled.match_domain(host), match_policy_domain(&pol, host), "domain {host}");
    }
    for (host, port) in [("memory-broker", 8765), ("Memory-Broker.", 8765), ("memory-broker", 8766)] {
        assert_eq!(compiled.match_internal_allow(host, port), match_internal_allow(&pol, host, port));
    }
    for (ip, dm) in [
        ("10.5.1.2", false),
        ("::ffff:10.5.1.2", false),
        ("10.6.1.2", true),
        ("169.254.169.254", true),
        ("10.20.0.9", true),
        ("93.184.216.34", true),
        ("93.184.216.34", false),
        ("::ffff:8.8.8.8", true),
    ] {
        assert_eq!(compiled.check_ip(ip, dm, &plat), check_ip_with(&pol, ip, dm, &plat), "ip {ip} dm={dm}");
    }
    for (host, port) in
        [("db.corp.example.com", 5432), ("a.svc.example.com", 443), ("redis", 5432), ("api.anthropic.com", 443)]
    {
        assert_eq!(compiled.check_l4_allowed(host, port), check_l4(&pol, host, port).0, "l4 {host}:{port}");
    }
    for ip in ["10.20.1.9", "::ffff:10.20.1.9", "10.20.0.9", "169.254.169.254", "10.99.0.1"] {
        let addr = ip.parse().unwrap();
        assert_eq!(
            compiled.check_l4_address_addr(&compiled.rules()[0], addr, 5432, &plat),
            check_l4_address_with(&pol, &bounded, ip, 5432, &plat).0,
            "l4_addr bound {ip}"
        );
    }
    for ip in ["93.184.216.34", "::ffff:93.184.216.34", "1.1.1.1"] {
        let addr = ip.parse().unwrap();
        assert_eq!(
            compiled.check_l4_address_addr(&compiled.rules()[2], addr, 443, &plat),
            check_l4_address_with(&pol, &pol.network_rules[2], ip, 443, &plat).0,
            "l4_addr wild {ip}"
        );
    }
    for host in ["api.anthropic.com", "db.corp.example.com", "a.svc.example.com", TORPROJECT, "evil.net"] {
        assert_eq!(compiled.dns_allowed(host), dns_allowed(&pol, host), "dns {host}");
    }
    for tor in [false, true] {
        for (host, port) in [(TORPROJECT, 80), (DUCKDUCKGO, 80), ("leaks.example.com", 443), ("leaks.example.com", 80)]
        {
            assert_eq!(
                compiled.routes_over_tor(host, port, tor),
                routes_over_tor_with(&pol, host, port, tor),
                "tor {host}:{port} {tor}"
            );
        }
    }
    for url in [
        "HTTPS://API.ANTHROPIC.COM/",
        "https://api.anthropic.com:/",
        "https://[2001:db8::1]/",
        "https://user:pass@[2001:db8::1]:443/",
        "https://[user@::1]/",
        "https://api.anthropic.com:+443/",
        "https://api.anthropic.com/\r\n",
        &format!("http://{TORPROJECT}/"),
        &format!("http://{V2_ADDRESS}/"),
    ] {
        assert_eq!(
            compiled.check_url(url, &plat, true).is_ok(),
            check_url_with(&pol, url, &plat, true).is_ok(),
            "url {url:?}"
        );
    }
}

#[test]
fn json_parser_hardening_and_parse_network_rules() {
    // Escapes, surrogate pair, duplicate key (last wins).
    let val = JsonValue::parse(r#"{"a":1,"a":2,"s":"hi\n\"\\/\uD83D\uDE00"}"#).unwrap();
    assert_eq!(val.get("a").and_then(JsonValue::as_u64), Some(2));
    assert_eq!(val.get("s").and_then(JsonValue::as_str), Some("hi\n\"\\/\u{1F600}"));

    // Nesting depth > 64 fails cleanly.
    let deep = format!("{}{}", "[".repeat(80), "]".repeat(80));
    assert!(JsonValue::parse(&deep).is_err());
    assert!(JsonValue::parse(r#"{"a":1} trailing"#).is_err());

    // Public parse_network_rules drops invalid rows fail-closed.
    let arr = JsonValue::parse(
        r#"[
            {"action": "allow", "destination": "db.corp.example.com", "ports": [5432]},
            {"action": "allow", "destination": "bad.example.com", "ports": ["nope"]},
            {"action": "deny", "destination": "10.0.0.0/8", "ports": [{"from": 1, "to": 1024}]}
        ]"#,
    )
    .unwrap();
    let rules = parse_network_rules(Some(&arr));
    assert_eq!(rules.len(), 2);
}
