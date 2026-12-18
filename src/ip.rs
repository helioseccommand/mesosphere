//! IPv4/IPv6 CIDR arithmetic, IPv4-in-IPv6 canonicalisation, global-reachability checks,
//! hard-deny floor, and platform-reserved address/CIDR checks.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// Docker service networks grantable via [`crate::InternalAllow`].
/// Link-local `169.254.0.0/16` (cloud metadata) can never be granted.
pub const INTERNAL_GRANTABLE_CIDRS: &[&str] = &["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"];

/// Addresses no operator rule and no platform grant may ever reach.
pub const INTERNAL_HARD_DENY_CIDRS: &[&str] = &[
    "169.254.0.0/16",
    "127.0.0.0/8",
    "0.0.0.0/32",
    "::1/128",
    "::/128",
    "fe80::/10",
    "::ffff:127.0.0.0/104",
    "::ffff:169.254.0.0/112",
];

/// IPv6 prefixes that embed IPv4 address space.
pub const EMBEDDED_V4_NETWORKS: &[&str] = &[
    "::ffff:0:0/96",  // IPv4-mapped (RFC 4291)
    "::/96",          // IPv4-compatible, deprecated
    "2002::/16",      // 6to4 (RFC 3056)
    "2001::/32",      // Teredo (RFC 4380)
    "64:ff9b::/96",   // NAT64 well-known prefix (RFC 6052)
    "64:ff9b:1::/48", // NAT64 local-use prefix (RFC 8215)
];

/// Environment variable holding comma/semicolon-separated CIDRs for platform infrastructure.
pub const PLATFORM_DENY_CIDRS_ENV: &str = "AGENT_PLATFORM_DENY_CIDRS";

/// An IPv4 or IPv6 CIDR block with host bits normalized to zero (`strict=false`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpCidr {
    V4 { net: u32, prefix: u8 },
    V6 { net: u128, prefix: u8 },
}

impl IpCidr {
    /// Parses a CIDR or bare IP literal (treated as `/32` or `/128`), masking off host bits.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim();
        let (addr_str, prefix_opt) = match s.split_once('/') {
            Some((a, p)) => (a.trim(), Some(p.trim())),
            None => (s, None),
        };
        let ip: IpAddr = addr_str.parse().ok()?;
        match ip {
            IpAddr::V4(v4) => {
                let prefix = match prefix_opt {
                    Some(p) => parse_prefix_len(p, 32)?,
                    None => 32,
                };
                Some(Self::V4 { net: u32::from(v4) & v4_mask(prefix), prefix })
            }
            IpAddr::V6(v6) => {
                let prefix = match prefix_opt {
                    Some(p) => parse_prefix_len(p, 128)?,
                    None => 128,
                };
                Some(Self::V6 { net: u128::from(v6) & v6_mask(prefix), prefix })
            }
        }
    }

    #[must_use]
    pub const fn is_v4(self) -> bool {
        matches!(self, Self::V4 { .. })
    }

    #[must_use]
    pub const fn is_v6(self) -> bool {
        matches!(self, Self::V6 { .. })
    }

    #[must_use]
    pub const fn prefix_len(self) -> u8 {
        match self {
            Self::V4 { prefix, .. } | Self::V6 { prefix, .. } => prefix,
        }
    }

    #[must_use]
    pub const fn network_address(self) -> IpAddr {
        match self {
            Self::V4 { net, .. } => IpAddr::V4(Ipv4Addr::from_bits(net)),
            Self::V6 { net, .. } => IpAddr::V6(Ipv6Addr::from_bits(net)),
        }
    }

    #[must_use]
    pub const fn broadcast_address(self) -> IpAddr {
        match self {
            Self::V4 { net, prefix } => IpAddr::V4(Ipv4Addr::from_bits(net | !v4_mask(prefix))),
            Self::V6 { net, prefix } => IpAddr::V6(Ipv6Addr::from_bits(net | !v6_mask(prefix))),
        }
    }

    /// Returns `true` if `ip` is a same-family member of this CIDR.
    #[must_use]
    pub const fn contains(self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4 { net, prefix }, IpAddr::V4(v4)) => (v4.to_bits() & v4_mask(prefix)) == net,
            (Self::V6 { net, prefix }, IpAddr::V6(v6)) => (v6.to_bits() & v6_mask(prefix)) == net,
            _ => false,
        }
    }

    /// Returns `true` if `self` contains `ip` or any canonical embedded IPv4 form of `ip`.
    #[must_use]
    pub fn contains_canonical(self, ip: IpAddr) -> bool {
        canonical_addresses_of(ip).as_slice().iter().any(|&c| self.contains(c))
    }

    /// Returns `true` if `self` and `other` share the same address family and at least one address.
    #[must_use]
    pub const fn overlaps(self, other: Self) -> bool {
        match (self, other) {
            (Self::V4 { net: a, prefix: pa }, Self::V4 { net: b, prefix: pb }) => {
                let min_p = if pa < pb { pa } else { pb };
                let mask = v4_mask(min_p);
                (a & mask) == (b & mask)
            }
            (Self::V6 { net: a, prefix: pa }, Self::V6 { net: b, prefix: pb }) => {
                let min_p = if pa < pb { pa } else { pb };
                let mask = v6_mask(min_p);
                (a & mask) == (b & mask)
            }
            _ => false,
        }
    }

    /// Returns `true` if `self` is wholly contained within `other` (same address family).
    #[must_use]
    pub const fn subnet_of(self, other: Self) -> bool {
        match (self, other) {
            (Self::V4 { net: a, prefix: pa }, Self::V4 { net: b, prefix: pb }) => pa >= pb && (a & v4_mask(pb)) == b,
            (Self::V6 { net: a, prefix: pa }, Self::V6 { net: b, prefix: pb }) => pa >= pb && (a & v6_mask(pb)) == b,
            _ => false,
        }
    }
}

impl fmt::Display for IpCidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network_address(), self.prefix_len())
    }
}

/// Error returned when parsing an invalid CIDR string via [`FromStr`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseCidrError;

impl fmt::Display for ParseCidrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid CIDR notation")
    }
}

impl std::error::Error for ParseCidrError {}

impl FromStr for IpCidr {
    type Err = ParseCidrError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or(ParseCidrError)
    }
}

fn parse_prefix_len(raw: &str, max: u8) -> Option<u8> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let val = raw.parse::<u8>().ok()?;
    (val <= max).then_some(val)
}

const fn v4_mask(prefix: u8) -> u32 {
    if prefix == 0 { 0 } else { u32::MAX.wrapping_shl(32u32.wrapping_sub(prefix as u32)) }
}

const fn v6_mask(prefix: u8) -> u128 {
    if prefix == 0 { 0 } else { u128::MAX.wrapping_shl(128u32.wrapping_sub(prefix as u32)) }
}

/// Stack-allocated canonical address set (literal address, plus optional embedded IPv4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanonicalAddrs {
    items: [IpAddr; 2],
    len: usize,
}

impl CanonicalAddrs {
    #[must_use]
    pub fn as_slice(&self) -> &[IpAddr] {
        self.items.get(0..self.len).unwrap_or(&[])
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// Extract embedded IPv4 from IPv4-mapped, IPv4-compatible, 6to4, Teredo (client IPv4),
/// or NAT64 addresses.
///
/// Note: for `64:ff9b:1::/48` (RFC 8215 local-use NAT64), the low 32 bits are returned
/// to preserve canonicalisation parity with Python's `egress_policy._unwrap_v4`, while
/// [`hard_denied_v6`] and [`hard_denied`] unconditionally deny the entire `64:ff9b:1::/48`
/// prefix so alternative RFC 6052 prefix lengths (`/48`, `/56`, `/64`) cannot bypass the floor.
#[must_use]
pub const fn embedded_ipv4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    let [s0, s1, s2, s3, s4, s5, s6, s7] = v6.segments();

    // IPv4-mapped ::ffff:a.b.c.d
    if s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0xffff {
        return Some(ipv4_from_pair(s6, s7));
    }
    // IPv4-compatible ::a.b.c.d (excluding :: and ::1)
    if s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0 && !(s6 == 0 && s7 <= 1) {
        return Some(ipv4_from_pair(s6, s7));
    }
    // 6to4 2002:aabb:ccdd::/48
    if s0 == 0x2002 {
        return Some(ipv4_from_pair(s1, s2));
    }
    // Teredo 2001::/32 (RFC 4380): client IPv4 is bitwise inverse of last 32 bits
    if s0 == 0x2001 && s1 == 0x0000 {
        return Some(ipv4_from_pair(!s6, !s7));
    }
    // NAT64 well-known 64:ff9b::/96
    if s0 == 0x0064 && s1 == 0xff9b && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0 {
        return Some(ipv4_from_pair(s6, s7));
    }
    // NAT64 local-use 64:ff9b:1::/48 (RFC 8215, low 32 bits)
    if s0 == 0x0064 && s1 == 0xff9b && s2 == 0x0001 {
        return Some(ipv4_from_pair(s6, s7));
    }
    None
}

const fn ipv4_from_pair(hi: u16, lo: u16) -> Ipv4Addr {
    let [a, b] = hi.to_be_bytes();
    let [c, d] = lo.to_be_bytes();
    Ipv4Addr::new(a, b, c, d)
}

/// Returns the literal IP address and, for IPv4-in-IPv6 embeddings, the unwrapped IPv4 address.
#[must_use]
pub const fn canonical_addresses_of(ip: IpAddr) -> CanonicalAddrs {
    match ip {
        IpAddr::V4(_) => CanonicalAddrs { items: [ip, ip], len: 1 },
        IpAddr::V6(v6) => match embedded_ipv4(v6) {
            Some(v4) => CanonicalAddrs { items: [ip, IpAddr::V4(v4)], len: 2 },
            None => CanonicalAddrs { items: [ip, ip], len: 1 },
        },
    }
}

/// Parses `raw` as an IP literal and returns every canonical address it reaches,
/// most literal first. Returns an empty `Vec` for invalid strings.
#[must_use]
pub fn canonical_addresses(raw: &str) -> Vec<IpAddr> {
    let Ok(ip) = raw.trim().parse::<IpAddr>() else {
        return Vec::new();
    };
    canonical_addresses_of(ip).as_slice().to_vec()
}

const fn is_nat64_local_use(v6: Ipv6Addr) -> bool {
    let [s0, s1, s2, ..] = v6.segments();
    s0 == 0x0064 && s1 == 0xff9b && s2 == 0x0001
}

/// Returns `true` if `v4` is on the immutable hard-deny floor (loopback, link-local, unspecified).
#[must_use]
pub const fn hard_denied_v4(v4: Ipv4Addr) -> bool {
    v4.is_loopback() || v4.is_link_local() || v4.is_unspecified()
}

/// Returns `true` if `v6` is on the immutable hard-deny floor, including `64:ff9b:1::/48`
/// and any IPv6 address embedding a hard-denied IPv4 address.
#[must_use]
pub const fn hard_denied_v6(v6: Ipv6Addr) -> bool {
    if v6.is_loopback() || v6.is_unspecified() {
        return true;
    }
    // fe80::/10 link-local
    if (v6.segments()[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    // 64:ff9b:1::/48 (RFC 8215 local-use NAT64): deny the entire prefix because
    // RFC 6052 allows /48, /56, /64, and /96 layouts inside it.
    if is_nat64_local_use(v6) {
        return true;
    }
    if let Some(v4) = embedded_ipv4(v6) {
        return hard_denied_v4(v4);
    }
    false
}

/// Returns `true` if `ip` is on the immutable hard-deny floor.
#[must_use]
pub const fn hard_denied_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => hard_denied_v4(v4),
        IpAddr::V6(v6) => hard_denied_v6(v6),
    }
}

/// Rejects loopback, link-local, unspecified, `64:ff9b:1::/48`, IPv4-in-IPv6 equivalents,
/// and invalid strings.
#[must_use]
pub fn hard_denied(raw: &str) -> bool {
    let Ok(addr) = raw.trim().parse::<IpAddr>() else {
        return true;
    };
    hard_denied_ip(addr)
}

const HARD_DENY_NETWORKS: [IpCidr; 9] = [
    IpCidr::V4 { net: Ipv4Addr::new(169, 254, 0, 0).to_bits(), prefix: 16 },
    IpCidr::V4 { net: Ipv4Addr::new(127, 0, 0, 0).to_bits(), prefix: 8 },
    IpCidr::V4 { net: Ipv4Addr::UNSPECIFIED.to_bits(), prefix: 32 },
    IpCidr::V6 { net: Ipv6Addr::LOCALHOST.to_bits(), prefix: 128 },
    IpCidr::V6 { net: Ipv6Addr::UNSPECIFIED.to_bits(), prefix: 128 },
    IpCidr::V6 { net: Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0).to_bits(), prefix: 10 },
    IpCidr::V6 { net: Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x7f00, 0).to_bits(), prefix: 104 },
    IpCidr::V6 { net: Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xa9fe, 0).to_bits(), prefix: 112 },
    IpCidr::V6 { net: Ipv6Addr::new(0x0064, 0xff9b, 0x0001, 0, 0, 0, 0, 0).to_bits(), prefix: 48 },
];

const EMBEDDED_V4_PREFIX_NETS: [IpCidr; 6] = [
    IpCidr::V6 { net: Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0).to_bits(), prefix: 96 },
    IpCidr::V6 { net: Ipv6Addr::UNSPECIFIED.to_bits(), prefix: 96 },
    IpCidr::V6 { net: Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0).to_bits(), prefix: 16 },
    IpCidr::V6 { net: Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0).to_bits(), prefix: 32 },
    IpCidr::V6 { net: Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0, 0).to_bits(), prefix: 96 },
    IpCidr::V6 { net: Ipv6Addr::new(0x0064, 0xff9b, 0x0001, 0, 0, 0, 0, 0).to_bits(), prefix: 48 },
];

const GRANTABLE_INTERNAL_NETWORKS: [IpCidr; 4] = [
    IpCidr::V4 { net: Ipv4Addr::new(10, 0, 0, 0).to_bits(), prefix: 8 },
    IpCidr::V4 { net: Ipv4Addr::new(172, 16, 0, 0).to_bits(), prefix: 12 },
    IpCidr::V4 { net: Ipv4Addr::new(192, 168, 0, 0).to_bits(), prefix: 16 },
    IpCidr::V6 { net: Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0).to_bits(), prefix: 7 },
];

/// Returns `true` if `net` overlaps any hard-denied CIDR (or embeds one via IPv4-in-IPv6).
#[must_use]
pub fn hard_denied_cidr_net(net: IpCidr) -> bool {
    if HARD_DENY_NETWORKS.iter().any(|&d| net.overlaps(d)) {
        return true;
    }
    if let Some(emb) = embedded_v4_range(net)
        && HARD_DENY_NETWORKS.iter().take(3).any(|&d| emb.overlaps(d))
    {
        return true;
    }
    false
}

/// Returns `true` if `raw` parses to a CIDR overlapping the hard-deny floor.
/// Returns `false` for unparseable strings (matching `platform_reserved_cidr`).
#[must_use]
pub fn hard_denied_cidr(raw: &str) -> bool {
    IpCidr::parse(raw).is_some_and(hard_denied_cidr_net)
}

/// Returns `true` if `net` is an IPv6 CIDR overlapping any IPv4-embedding prefix.
#[must_use]
pub fn embeds_ipv4_space(net: IpCidr) -> bool {
    net.is_v6() && EMBEDDED_V4_PREFIX_NETS.iter().any(|&emb| net.overlaps(emb))
}

/// Returns the IPv4 CIDR embedded by `net` when `net` is wholly inside one embedding prefix,
/// or `None` otherwise. Unaligned ranges conservatively widen to `0.0.0.0/0`.
#[must_use]
pub fn embedded_v4_range(net: IpCidr) -> Option<IpCidr> {
    if !net.is_v6() {
        return None;
    }
    let IpAddr::V6(first_v6) = net.network_address() else {
        return None;
    };
    let IpAddr::V6(last_v6) = net.broadcast_address() else {
        return None;
    };
    for emb in EMBEDDED_V4_PREFIX_NETS {
        if !net.subnet_of(emb) {
            continue;
        }
        // RFC 8215 64:ff9b:1::/48 can encode IPv4 in multiple bit positions; widen conservatively.
        if emb.prefix_len() == 48 {
            return Some(IpCidr::V4 { net: 0, prefix: 0 });
        }
        let first_v4 = unwrap_v4_for_range(first_v6)?;
        let last_v4 = unwrap_v4_for_range(last_v6)?;
        let a = first_v4.to_bits();
        let b = last_v4.to_bits();
        let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
        if let Some(prefix) = single_v4_cidr_prefix(lo, hi) {
            return Some(IpCidr::V4 { net: lo, prefix });
        }
        return Some(IpCidr::V4 { net: 0, prefix: 0 });
    }
    None
}

fn unwrap_v4_for_range(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(v4) = embedded_ipv4(v6) {
        return Some(v4);
    }
    let [s0, s1, s2, s3, s4, s5, s6, s7] = v6.segments();
    // `::` and `::1` sit inside `::/96` as `0.0.0.0` and `0.0.0.1` for range summarisation.
    if s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0 {
        return Some(ipv4_from_pair(s6, s7));
    }
    None
}

fn single_v4_cidr_prefix(lo: u32, hi: u32) -> Option<u8> {
    if lo == hi {
        return Some(32);
    }
    let diff = lo ^ hi;
    let host_bits = 32u32.saturating_sub(diff.leading_zeros());
    if host_bits == 32 {
        return (lo == 0 && hi == u32::MAX).then_some(0);
    }
    let prefix = u8::try_from(32u32.saturating_sub(host_bits)).ok()?;
    let mask = v4_mask(prefix);
    ((lo & mask) == lo && (hi == (lo | !mask))).then_some(prefix)
}

/// Returns `true` if `v4` is globally reachable (matching Python 3.14 `ipaddress.is_global`,
/// additionally rejecting multicast `224.0.0.0/4` and reserved/broadcast `240.0.0.0/4`).
#[must_use]
pub const fn is_global_v4(v4: Ipv4Addr) -> bool {
    let [a, b, c, d] = v4.octets();
    // 0.0.0.0/8, 10.0.0.0/8, 127.0.0.0/8
    if a == 0 || a == 10 || a == 127 {
        return false;
    }
    // 100.64.0.0/10 (CGNAT / shared address space)
    if a == 100 && (b & 0xc0) == 64 {
        return false;
    }
    // 169.254.0.0/16 (link-local)
    if a == 169 && b == 254 {
        return false;
    }
    // 172.16.0.0/12 (private)
    if a == 172 && (b & 0xf0) == 16 {
        return false;
    }
    // 192.0.0.0/24 (IETF protocol assignments; 192.0.0.9 and .10 are globally reachable)
    if a == 192 && b == 0 && c == 0 {
        return d == 9 || d == 10;
    }
    // 192.0.2.0/24 (TEST-NET-1), 192.168.0.0/16 (private)
    if (a == 192 && b == 0 && c == 2) || (a == 192 && b == 168) {
        return false;
    }
    // 198.18.0.0/15 (benchmarking), 198.51.100.0/24 (TEST-NET-2)
    if (a == 198 && (b == 18 || b == 19)) || (a == 198 && b == 51 && c == 100) {
        return false;
    }
    // 203.0.113.0/24 (TEST-NET-3)
    if a == 203 && b == 0 && c == 113 {
        return false;
    }
    // 224.0.0.0/4 (multicast) and 240.0.0.0/4 (reserved + broadcast)
    a < 224
}

/// Returns `true` if `v6` is globally reachable (matching Python 3.14 `ipaddress.is_global`,
/// delegating IPv4-mapped `::ffff:0:0/96` to [`is_global_v4`], and additionally rejecting
/// multicast `ff00::/8`, site-local `fec0::/10`, and `SRv6` `5f00::/16`).
#[must_use]
pub const fn is_global_v6(v6: Ipv6Addr) -> bool {
    let [s0, s1, s2, s3, s4, s5, s6, s7] = v6.segments();
    if v6.is_unspecified() || v6.is_loopback() {
        return false;
    }
    // IPv4-mapped ::ffff:0:0/96 delegates to underlying IPv4 (Python 3.14 semantics).
    if s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0xffff {
        return is_global_v4(ipv4_from_pair(s6, s7));
    }
    // 64:ff9b:1::/48 (NAT64 local-use)
    if s0 == 0x0064 && s1 == 0xff9b && s2 == 0x0001 {
        return false;
    }
    // 100::/64 (discard-only)
    if s0 == 0x0100 && s1 == 0 && s2 == 0 && s3 == 0 {
        return false;
    }
    // 2001::/23 (IETF protocol assignments) with globally-reachable exceptions
    if s0 == 0x2001 && s1 < 0x0200 {
        if s1 == 1 && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0 && s6 == 0 && (s7 == 1 || s7 == 2) {
            return true;
        }
        if s1 == 3 || (s1 == 4 && s2 == 0x0112) {
            return true;
        }
        if (s1 & 0xfff0) == 0x0020 || (s1 & 0xfff0) == 0x0030 {
            return true;
        }
        return false;
    }
    // 2001:db8::/32 (documentation), 2002::/16 (6to4), 3fff::/20 (RFC 9637 doc), 5f00::/16 (SRv6)
    if (s0 == 0x2001 && s1 == 0x0db8) || s0 == 0x2002 || (s0 == 0x3fff && s1 < 0x1000) || s0 == 0x5f00 {
        return false;
    }
    // fc00::/7 (ULA), fe80::/10 (link-local), fec0::/10 (site-local), ff00::/8 (multicast)
    if (s0 & 0xfe00) == 0xfc00 || (s0 & 0xffc0) == 0xfe80 || (s0 & 0xffc0) == 0xfec0 || (s0 & 0xff00) == 0xff00 {
        return false;
    }
    true
}

/// Returns `true` if `ip` is globally reachable.
#[must_use]
pub const fn is_global_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_global_v4(v4),
        IpAddr::V6(v6) => is_global_v6(v6),
    }
}

/// Parses a comma- or semicolon-separated list of CIDRs, ignoring empty or invalid entries.
#[must_use]
pub fn parse_cidr_list(spec: &str) -> Vec<IpCidr> {
    spec.split([',', ';']).map(str::trim).filter(|entry| !entry.is_empty()).filter_map(IpCidr::parse).collect()
}

/// Reads and parses `AGENT_PLATFORM_DENY_CIDRS` from the environment at call time.
#[must_use]
pub fn platform_deny_networks() -> Vec<IpCidr> {
    let raw = std::env::var(PLATFORM_DENY_CIDRS_ENV).unwrap_or_default();
    parse_cidr_list(&raw)
}

/// Returns `true` if `ip` (or any embedded IPv4 form) falls inside `deny_cidrs`.
#[must_use]
pub fn platform_reserved_ip_with(ip: IpAddr, deny_cidrs: &[IpCidr]) -> bool {
    if deny_cidrs.is_empty() {
        return false;
    }
    let canonical = canonical_addresses_of(ip);
    canonical.as_slice().iter().any(|&candidate| deny_cidrs.iter().any(|&net| net.contains(candidate)))
}

/// Returns `true` if `ip` (or any embedded IPv4 form) falls inside `deny_cidrs`.
#[must_use]
pub fn platform_reserved_address_with(ip: &str, deny_cidrs: &[IpCidr]) -> bool {
    if deny_cidrs.is_empty() {
        return false;
    }
    let Ok(addr) = ip.trim().parse::<IpAddr>() else {
        return false;
    };
    platform_reserved_ip_with(addr, deny_cidrs)
}

/// Returns `true` if `ip` falls inside the CIDRs declared by `AGENT_PLATFORM_DENY_CIDRS`.
#[must_use]
pub fn platform_reserved_address(ip: &str) -> bool {
    platform_reserved_address_with(ip, &platform_deny_networks())
}

/// Returns `true` if `cidr` (or its embedded IPv4 range) overlaps any CIDR in `deny_cidrs`.
#[must_use]
pub fn platform_reserved_cidr_with(cidr: &str, deny_cidrs: &[IpCidr]) -> bool {
    let Some(network) = IpCidr::parse(cidr) else {
        return false;
    };
    if deny_cidrs.iter().any(|&denied| network.overlaps(denied)) {
        return true;
    }
    if let Some(embedded) = embedded_v4_range(network)
        && deny_cidrs.iter().any(|&denied| embedded.overlaps(denied))
    {
        return true;
    }
    false
}

/// Returns `true` if `cidr` overlaps any CIDR declared by `AGENT_PLATFORM_DENY_CIDRS`.
#[must_use]
pub fn platform_reserved_cidr(cidr: &str) -> bool {
    platform_reserved_cidr_with(cidr, &platform_deny_networks())
}

/// Returns the parsed list of grantable private CIDRs for `InternalAllow`.
#[must_use]
pub const fn grantable_internal_networks() -> [IpCidr; 4] {
    GRANTABLE_INTERNAL_NETWORKS
}
