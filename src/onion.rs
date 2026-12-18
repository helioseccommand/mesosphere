//! Tor v3 `.onion` classification, checksum verification (rend-spec-v3, FIPS 202 SHA3-256),
//! RFC 7686 DNS-resolution refusal, and Tor routing predicates.

use std::fmt;
use std::hint::black_box;

use crate::host::{hosts_equal_normalized, normalize_host_cow, trim_host_raw};
use crate::policy::{EgressDenied, EgressPolicy};

/// Suffix identifying Tor onion service names (RFC 7686).
pub const ONION_SUFFIX: &str = ".onion";

/// Primary build-time environment flag gating Tor routing.
pub const TOR_BUILD_FLAG_ENV: &str = "HELIOSPHERE_TOR_ENABLED";

/// Legacy environment flag accepted as fallback when [`TOR_BUILD_FLAG_ENV`] is unset or empty.
pub const LEGACY_TOR_BUILD_FLAG_ENV: &str = "AEGIS_TOR_ENABLED";

pub const ONION_ACCESS_NONE: &str = "none";
pub const ONION_ACCESS_READ: &str = "read";
pub const ONION_ACCESS_AUTHENTICATED: &str = "authenticated";

/// Ordered onion access levels (`authenticated` includes `read`).
pub const ONION_ACCESS_LEVELS: &[&str] = &[ONION_ACCESS_NONE, ONION_ACCESS_READ, ONION_ACCESS_AUTHENTICATED];

pub const ONION_NOT: &str = "not_onion";
pub const ONION_V3: &str = "v3";
pub const ONION_INVALID: &str = "invalid";

const ONION_V3_VERSION: u8 = 3;
const ONION_CHECKSUM_SALT: &[u8] = b".onion checksum";
const MAX_SUBDOMAIN_LABEL_LEN: usize = 63;

/// Classification of a host with respect to onion addressing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OnionClass {
    NotOnion,
    V3,
    Invalid,
}

impl OnionClass {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotOnion => ONION_NOT,
            Self::V3 => ONION_V3,
            Self::Invalid => ONION_INVALID,
        }
    }
}

impl fmt::Display for OnionClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Ordered onion access ladder (`Authenticated` includes `Read`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum OnionAccess {
    #[default]
    None,
    Read,
    Authenticated,
}

impl OnionAccess {
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "read" => Self::Read,
            "authenticated" => Self::Authenticated,
            _ => Self::None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => ONION_ACCESS_NONE,
            Self::Read => ONION_ACCESS_READ,
            Self::Authenticated => ONION_ACCESS_AUTHENTICATED,
        }
    }
}

impl fmt::Display for OnionAccess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Coerces an optional access level string to a known [`OnionAccess`], defaulting to `None`.
#[must_use]
pub fn normalize_onion_access(value: Option<&str>) -> OnionAccess {
    value.map_or(OnionAccess::None, OnionAccess::parse)
}

/// Extracts the 56-character lowercase base32 identity label if syntactically valid
/// (without running SHA3-256). Uses a zero-allocation ASCII fast path.
pub(crate) fn extract_onion_id_bytes_unchecked(host: &str) -> Option<[u8; 56]> {
    let raw = trim_host_raw(host);
    if raw.len() < 62 {
        return None;
    }
    if raw.is_ascii() {
        return extract_onion_id_ascii_slice(raw);
    }
    let norm = normalize_host_cow(host);
    extract_onion_id_ascii_slice(&norm)
}

fn extract_onion_id_ascii_slice(s: &str) -> Option<[u8; 56]> {
    let suffix_start = s.len().checked_sub(6)?;
    let tail = s.get(suffix_start..)?;
    if !tail.eq_ignore_ascii_case(ONION_SUFFIX) {
        return None;
    }
    let prefix = s.get(0..suffix_start)?;
    let (id_str, subdomains) = match prefix.rsplit_once('.') {
        Some((subs, last)) => (last, Some(subs)),
        None => (prefix, None),
    };
    if id_str.len() != 56 {
        return None;
    }
    if let Some(subs) = subdomains {
        for label in subs.split('.') {
            if label.is_empty()
                || label.len() > MAX_SUBDOMAIN_LABEL_LEN
                || !label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return None;
            }
        }
    }
    let mut out = [0u8; 56];
    for (slot, &b) in out.iter_mut().zip(id_str.as_bytes().iter()) {
        let lo = b.to_ascii_lowercase();
        if !matches!(lo, b'a'..=b'z' | b'2'..=b'7') {
            return None;
        }
        *slot = lo;
    }
    Some(out)
}

/// Returns the verified 56-byte lowercase ASCII v3 service identity on the stack (zero-allocation).
pub(crate) fn onion_identity_bytes(host: &str) -> Option<[u8; 56]> {
    let id = extract_onion_id_bytes_unchecked(host)?;
    v3_checksum_ok_bytes(&id).then_some(id)
}

pub(crate) fn ends_with_onion_suffix(host: &str) -> bool {
    let raw = trim_host_raw(host);
    if raw.is_ascii() {
        let Some(start) = raw.len().checked_sub(6) else {
            return false;
        };
        return raw.get(start..).is_some_and(|t| t.eq_ignore_ascii_case(ONION_SUFFIX));
    }
    normalize_host_cow(host).ends_with(ONION_SUFFIX)
}

/// Classifies `host` as [`OnionClass::V3`], [`OnionClass::Invalid`], or [`OnionClass::NotOnion`].
/// Zero-allocation for all ASCII inputs.
#[must_use]
pub fn onion_class(host: &str) -> OnionClass {
    if !ends_with_onion_suffix(host) {
        return OnionClass::NotOnion;
    }
    if onion_identity_bytes(host).is_some() { OnionClass::V3 } else { OnionClass::Invalid }
}

/// Returns the 56-character lowercase v3 service identity when `host` is a valid v3 onion,
/// or `None` otherwise.
#[must_use]
pub fn onion_identity(host: &str) -> Option<String> {
    let id = onion_identity_bytes(host)?;
    String::from_utf8(id.to_vec()).ok()
}

/// Normalizes an onion allowlist, dropping anything that is not a valid v3 address
/// and deduplicating while preserving insertion order.
#[must_use]
pub fn normalize_onion_hosts<I, S>(raw: I) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut hosts = Vec::new();
    for entry in raw {
        let host = normalize_host_cow(entry.as_ref());
        if onion_class(&host) != OnionClass::V3 {
            continue;
        }
        if !hosts.iter().any(|existing: &String| existing.as_str() == host.as_ref()) {
            hosts.push(host.into_owned());
        }
    }
    hosts
}

/// Returns whether this process's build-time flag enables Tor routing.
///
/// Checks `HELIOSPHERE_TOR_ENABLED` first; when unset or empty, falls back to the
/// legacy `AEGIS_TOR_ENABLED` variable. Only `"1"`, `"true"`, `"yes"`, and `"on"`
/// (case-insensitive, trimmed) are affirmative.
#[must_use]
pub fn tor_build_enabled() -> bool {
    if let Ok(primary) = std::env::var(TOR_BUILD_FLAG_ENV) {
        let trimmed = primary.trim();
        if !trimmed.is_empty() {
            return is_affirmative(trimmed);
        }
    }
    std::env::var(LEGACY_TOR_BUILD_FLAG_ENV).is_ok_and(|raw| is_affirmative(&raw))
}

/// Returns whether Tor routing is enabled given the runtime `threat_intel.dark_web`
/// feature flag AND the build-time environment gate.
#[must_use]
pub fn tor_routing_enabled_with(feature_flag: bool) -> bool {
    feature_flag && tor_build_enabled()
}

/// Sidecar-mode Tor routing gate: defers to [`tor_build_enabled`].
#[must_use]
pub fn tor_routing_enabled() -> bool {
    tor_build_enabled()
}

pub(crate) fn is_affirmative(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed == "1"
        || trimmed.eq_ignore_ascii_case("true")
        || trimmed.eq_ignore_ascii_case("yes")
        || trimmed.eq_ignore_ascii_case("on")
}

/// Returns `Err(EgressDenied)` if `host` is an onion name (valid or invalid).
/// Unconditional — no grant lifts RFC 7686 resolution refusal.
pub fn refuse_onion_resolution(host: &str) -> Result<(), EgressDenied> {
    if ends_with_onion_suffix(host) {
        let norm = normalize_host_cow(host).into_owned();
        return Err(EgressDenied::new(
            format!(
                "'{norm}' is an onion name and is never resolved locally; \
                 it is reached through the Tor upstream or not at all"
            ),
            norm,
            None,
        ));
    }
    Ok(())
}

/// Returns `true` if `policy` permits reaching the v3 hidden service `host`, given `tor_enabled`.
/// Zero-allocation for ASCII inputs; verifies the v3 SHA3-256 checksum once for `host`.
#[must_use]
pub fn onion_permitted_with(policy: &EgressPolicy, host: &str, tor_enabled: bool) -> bool {
    if !tor_enabled || policy.onion_access == OnionAccess::None {
        return false;
    }
    let Some(identity) = onion_identity_bytes(host) else {
        return false;
    };
    if policy.onion_follow_links {
        return true;
    }
    policy.onion_hosts.iter().any(|entry| extract_onion_id_bytes_unchecked(entry) == Some(identity))
}

/// Returns `true` if `policy` permits reaching `host`, reading [`tor_build_enabled()`].
#[must_use]
pub fn onion_permitted(policy: &EgressPolicy, host: &str) -> bool {
    onion_permitted_with(policy, host, tor_build_enabled())
}

/// Returns `true` if `policy` permits routing the clearnet target `host:port` over a Tor exit.
///
/// HTTPS/443 and exact hostnames only (no wildcards).
#[must_use]
pub fn tor_clearnet_permitted_with(policy: &EgressPolicy, host: &str, port: u16, tor_enabled: bool) -> bool {
    if !tor_enabled || port != 443 || trim_host_raw(host).is_empty() {
        return false;
    }
    policy.tor_clearnet_hosts.iter().any(|entry| hosts_equal_normalized(entry, host))
}

/// Returns `true` if `policy` permits routing `host:port` over a Tor exit, reading [`tor_build_enabled()`].
#[must_use]
pub fn tor_clearnet_permitted(policy: &EgressPolicy, host: &str, port: u16) -> bool {
    tor_clearnet_permitted_with(policy, host, port, tor_build_enabled())
}

/// Returns `true` if `host:port` routes via the Tor SOCKS upstream instead of a direct dial.
#[must_use]
pub fn routes_over_tor_with(policy: &EgressPolicy, host: &str, port: u16, tor_enabled: bool) -> bool {
    onion_permitted_with(policy, host, tor_enabled) || tor_clearnet_permitted_with(policy, host, port, tor_enabled)
}

/// Returns `true` if `host:port` routes via Tor, reading [`tor_build_enabled()`].
#[must_use]
pub fn routes_over_tor(policy: &EgressPolicy, host: &str, port: u16) -> bool {
    routes_over_tor_with(policy, host, port, tor_build_enabled())
}

fn v3_checksum_ok_bytes(label: &[u8; 56]) -> bool {
    let Some(raw) = base32_decode_56_bytes(label) else {
        return false;
    };
    let Some(&version) = raw.get(34) else {
        return false;
    };
    if version != ONION_V3_VERSION {
        return false;
    }
    let Some(pubkey) = raw.get(0..32) else {
        return false;
    };
    let Some(checksum) = raw.get(32..34) else {
        return false;
    };

    let mut payload = [0u8; 48];
    if let Some(dst) = payload.get_mut(0..15) {
        dst.copy_from_slice(ONION_CHECKSUM_SALT);
    }
    if let Some(dst) = payload.get_mut(15..47) {
        dst.copy_from_slice(pubkey);
    }
    if let Some(slot) = payload.get_mut(47) {
        *slot = version;
    }
    let digest = sha3_256(&payload);
    let Some(expected) = digest.get(0..2) else {
        return false;
    };
    ct_eq_bytes(checksum, expected)
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    black_box(diff) == 0
}

fn base32_decode_56_bytes(bytes: &[u8; 56]) -> Option<[u8; 35]> {
    let mut out = [0u8; 35];
    let mut out_idx = 0usize;
    for chunk in bytes.chunks_exact(8) {
        let mut vals = [0u8; 8];
        for (slot, &b) in vals.iter_mut().zip(chunk.iter()) {
            *slot = match b {
                b'a'..=b'z' => b.wrapping_sub(b'a'),
                b'A'..=b'Z' => b.wrapping_sub(b'A'),
                b'2'..=b'7' => b.wrapping_sub(b'2').wrapping_add(26),
                _ => return None,
            };
        }
        let [v0, v1, v2, v3, v4, v5, v6, v7] = vals;
        let b0 = (v0 << 3) | (v1 >> 2);
        let b1 = (v1 << 6) | (v2 << 1) | (v3 >> 4);
        let b2 = (v3 << 4) | (v4 >> 1);
        let b3 = (v4 << 7) | (v5 << 2) | (v6 >> 3);
        let b4 = (v6 << 5) | v7;
        for byte in [b0, b1, b2, b3, b4] {
            let slot = out.get_mut(out_idx)?;
            *slot = byte;
            out_idx = out_idx.wrapping_add(1);
        }
    }
    Some(out)
}

/// Pure-Rust FIPS 202 SHA3-256 (rate = 136 bytes, capacity = 64 bytes).
#[must_use]
pub fn sha3_256(input: &[u8]) -> [u8; 32] {
    const RATE: usize = 136;
    let mut state = [0u64; 25];

    let mut offset = 0usize;
    while input.len().saturating_sub(offset) >= RATE {
        if let Some(block) = input.get(offset..offset.wrapping_add(RATE)) {
            absorb_block(&mut state, block);
            keccak_f1600(&mut state);
        }
        offset = offset.wrapping_add(RATE);
    }

    let mut pad = [0u8; RATE];
    let rem = input.len().saturating_sub(offset);
    if let (Some(dst), Some(src)) = (pad.get_mut(0..rem), input.get(offset..)) {
        dst.copy_from_slice(src);
    }
    if let Some(slot) = pad.get_mut(rem) {
        *slot ^= 0x06;
    }
    if let Some(slot) = pad.get_mut(RATE.wrapping_sub(1)) {
        *slot ^= 0x80;
    }
    absorb_block(&mut state, &pad);
    keccak_f1600(&mut state);

    let mut out = [0u8; 32];
    for (i, lane) in state.iter().take(4).enumerate() {
        let start = i.wrapping_mul(8);
        if let Some(dst) = out.get_mut(start..start.wrapping_add(8)) {
            dst.copy_from_slice(&lane.to_le_bytes());
        }
    }
    out
}

fn absorb_block(state: &mut [u64; 25], block: &[u8]) {
    for (lane, chunk) in state.iter_mut().zip(block.chunks_exact(8)) {
        if let Ok(arr) = <[u8; 8]>::try_from(chunk) {
            *lane ^= u64::from_le_bytes(arr);
        }
    }
}

fn keccak_f1600(a: &mut [u64; 25]) {
    const RC: [u64; 24] = [
        0x0000_0000_0000_0001,
        0x0000_0000_0000_8082,
        0x8000_0000_0000_808A,
        0x8000_0000_8000_8000,
        0x0000_0000_0000_808B,
        0x0000_0000_8000_0001,
        0x8000_0000_8000_8081,
        0x8000_0000_0000_8009,
        0x0000_0000_0000_008A,
        0x0000_0000_0000_0088,
        0x0000_0000_8000_8009,
        0x0000_0000_8000_000A,
        0x0000_0000_8000_808B,
        0x8000_0000_0000_008B,
        0x8000_0000_0000_8089,
        0x8000_0000_0000_8003,
        0x8000_0000_0000_8002,
        0x8000_0000_0000_0080,
        0x0000_0000_0000_800A,
        0x8000_0000_8000_000A,
        0x8000_0000_8000_8081,
        0x8000_0000_0000_8080,
        0x0000_0000_8000_0001,
        0x8000_0000_8000_8008,
    ];
    const RHO: [u32; 24] = [1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44];
    const PI: [usize; 24] = [10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1];

    for rc in RC {
        let mut c = [0u64; 5];
        for (x, cx) in c.iter_mut().enumerate() {
            let mut v = 0u64;
            for y in 0..5usize {
                v ^= get_u64(a, x.wrapping_add(y.wrapping_mul(5)));
            }
            *cx = v;
        }
        let mut d = [0u64; 5];
        for (x, dx) in d.iter_mut().enumerate() {
            let prev = get_u64(&c, x.wrapping_add(4) % 5);
            let next = get_u64(&c, x.wrapping_add(1) % 5);
            *dx = prev ^ next.rotate_left(1);
        }
        for (i, lane) in a.iter_mut().enumerate() {
            *lane ^= get_u64(&d, i % 5);
        }

        let mut current = get_u64(a, 1);
        for (&idx, &rot) in PI.iter().zip(RHO.iter()) {
            let next = get_u64(a, idx);
            set_u64(a, idx, current.rotate_left(rot));
            current = next;
        }

        for row in 0..5usize {
            let base = row.wrapping_mul(5);
            let t = [
                get_u64(a, base),
                get_u64(a, base.wrapping_add(1)),
                get_u64(a, base.wrapping_add(2)),
                get_u64(a, base.wrapping_add(3)),
                get_u64(a, base.wrapping_add(4)),
            ];
            for x in 0..5usize {
                let a0 = get_u64(&t, x);
                let a1 = get_u64(&t, x.wrapping_add(1) % 5);
                let a2 = get_u64(&t, x.wrapping_add(2) % 5);
                set_u64(a, base.wrapping_add(x), a0 ^ (!a1 & a2));
            }
        }

        let lane0 = get_u64(a, 0) ^ rc;
        set_u64(a, 0, lane0);
    }
}

fn get_u64(slice: &[u64], idx: usize) -> u64 {
    slice.get(idx).copied().unwrap_or(0)
}

fn set_u64(slice: &mut [u64], idx: usize, val: u64) {
    if let Some(slot) = slice.get_mut(idx) {
        *slot = val;
    }
}
