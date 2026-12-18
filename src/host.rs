//! Hostname normalization (including RFC 3492 Punycode IDNA), domain pattern matching,
//! and platform-reserved hostname detection.

use std::borrow::Cow;
use std::cmp::Ordering;

/// Sorted platform service names that no operator-authored rule or allowlist may target.
///
/// Mirrors `PLATFORM_RESERVED_HOSTS` from the original policy engine plus the
/// Heliosphere component names (`gravitywell`, `ionosphere`).
/// Kept sorted in ASCII lexicographical order for binary search.
pub const PLATFORM_RESERVED_HOSTS: &[&str] = &[
    "agent-bus",
    "backend",
    "beat",
    "browser-broker",
    "egress-proxy",
    "frontend",
    "grafana",
    "gravitywell",
    "ionosphere",
    "memory-broker",
    "mempalace",
    "migrations",
    "model-gateway",
    "net-guard",
    "postgres",
    "postgres-exporter",
    "prometheus",
    "records-broker",
    "redis",
    "redis-exporter",
    "sandbox-broker",
    "tor-gateway",
    "worker-agents",
    "worker-critical",
    "worker-default",
    "worker-imports",
    "worker-low",
];

const MIN_RESERVED_HOST_LEN: usize = 4; // "beat"
const MAX_RESERVED_HOST_LEN: usize = 17; // "postgres-exporter"

/// Docker Compose network names recognized in `<service>.<network>` spellings.
pub const PLATFORM_NETWORK_NAMES: &[&str] =
    &["default", "agent-internal", "egress-dmz", "memory-internal", "browser-internal"];

const MAX_DNS_LABEL_LEN: usize = 63;

// RFC 3492 Punycode parameters.
const PUNY_BASE: u32 = 36;
const PUNY_TMIN: u32 = 1;
const PUNY_TMAX: u32 = 26;
const PUNY_SKEW: u32 = 38;
const PUNY_DAMP: u32 = 700;
const PUNY_INITIAL_BIAS: u32 = 72;
const PUNY_INITIAL_N: u32 = 128;

#[inline]
pub(crate) fn trim_host_raw(host: &str) -> &str {
    host.trim().trim_end_matches('.')
}

/// Like [`normalize_host`], but avoids allocating when `host` is already trimmed,
/// has no trailing dots, and contains only lowercase ASCII characters.
#[must_use]
pub fn normalize_host_cow(host: &str) -> Cow<'_, str> {
    let stripped = trim_host_raw(host);
    if stripped.is_empty() {
        return Cow::Borrowed("");
    }
    if stripped.is_ascii() {
        if stripped.bytes().any(|b| b.is_ascii_uppercase()) {
            return Cow::Owned(stripped.to_ascii_lowercase());
        }
        return Cow::Borrowed(stripped);
    }

    let lowered = stripped.to_lowercase();
    let lowered_stripped = lowered.trim_end_matches('.');
    if lowered_stripped.is_empty() {
        return Cow::Borrowed("");
    }
    match idna_encode(lowered_stripped) {
        Some(encoded) => Cow::Owned(encoded),
        None => {
            if lowered_stripped.len() == lowered.len() {
                Cow::Owned(lowered)
            } else {
                Cow::Owned(lowered_stripped.to_owned())
            }
        }
    }
}

/// Trims whitespace, strips trailing dots, lowercases, and IDNA-encodes non-ASCII labels
/// using RFC 3490 label separators and RFC 3492 Punycode (`xn--`).
///
/// If a non-ASCII label cannot be IDNA-encoded (e.g. empty label, control character,
/// or encoded length exceeding 63 octets), the lowercased trimmed string is returned
/// unchanged so downstream matching fails closed — matching Python's
/// `host.encode("idna").decode("ascii")` fallback.
#[must_use]
pub fn normalize_host(host: &str) -> String {
    normalize_host_cow(host).into_owned()
}

fn is_idna_dot(ch: char) -> bool {
    matches!(ch, '.' | '\u{3002}' | '\u{ff0e}' | '\u{ff61}')
}

fn idna_encode(input: &str) -> Option<String> {
    let trimmed = input.trim_end_matches(is_idna_dot);
    if trimmed.is_empty() {
        return None;
    }
    let mut out = String::with_capacity(trimmed.len().saturating_add(8));
    for (idx, label) in trimmed.split(is_idna_dot).enumerate() {
        if label.is_empty() {
            return None;
        }
        if idx > 0 {
            out.push('.');
        }
        if label.is_ascii() {
            if label.len() > MAX_DNS_LABEL_LEN {
                return None;
            }
            out.push_str(label);
        } else {
            let encoded = encode_idna_label(label)?;
            if encoded.len() > MAX_DNS_LABEL_LEN {
                return None;
            }
            out.push_str(&encoded);
        }
    }
    Some(out)
}

#[allow(clippy::many_single_char_names)]
fn encode_idna_label(label: &str) -> Option<String> {
    if label.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    if label.starts_with("xn--") {
        return None;
    }
    let mut out = String::with_capacity(label.len().saturating_add(12));
    out.push_str("xn--");
    let mut chars = [0u32; MAX_DNS_LABEL_LEN];
    let mut char_len = 0usize;
    let mut basic_count: u32 = 0;
    for ch in label.chars() {
        let slot = chars.get_mut(char_len)?;
        let cp = u32::from(ch);
        *slot = cp;
        char_len = char_len.checked_add(1)?;
        if ch.is_ascii() {
            out.push(ch);
            basic_count = basic_count.checked_add(1)?;
        }
    }
    let cps = chars.get(0..char_len)?;
    let mut handled = basic_count;
    if basic_count > 0 {
        out.push('-');
    }

    let total = u32::try_from(char_len).ok()?;
    let mut n = PUNY_INITIAL_N;
    let mut delta: u32 = 0;
    let mut bias = PUNY_INITIAL_BIAS;

    while handled < total {
        let mut m = u32::MAX;
        for &cp in cps {
            if cp >= n && cp < m {
                m = cp;
            }
        }
        let handled_plus_one = handled.checked_add(1)?;
        delta = delta.checked_add(m.checked_sub(n)?.checked_mul(handled_plus_one)?)?;
        n = m;

        for &cp in cps {
            if cp < n {
                delta = delta.checked_add(1)?;
            } else if cp == n {
                let mut q = delta;
                let mut k = PUNY_BASE;
                loop {
                    let t = if k <= bias {
                        PUNY_TMIN
                    } else if k >= bias.saturating_add(PUNY_TMAX) {
                        PUNY_TMAX
                    } else {
                        k.saturating_sub(bias)
                    };
                    if q < t {
                        break;
                    }
                    let base_minus_t = PUNY_BASE.checked_sub(t)?;
                    let q_minus_t = q.checked_sub(t)?;
                    let digit = t.checked_add(q_minus_t.checked_rem(base_minus_t)?)?;
                    out.push(puny_encode_digit(digit)?);
                    q = q_minus_t.checked_div(base_minus_t)?;
                    k = k.checked_add(PUNY_BASE)?;
                }
                out.push(puny_encode_digit(q)?);
                bias = puny_adapt(delta, handled_plus_one, handled == basic_count)?;
                delta = 0;
                handled = handled.checked_add(1)?;
            }
        }
        delta = delta.checked_add(1)?;
        n = n.checked_add(1)?;
    }

    Some(out)
}

fn puny_encode_digit(d: u32) -> Option<char> {
    if d < 26 {
        let b = u8::try_from(d.checked_add(u32::from(b'a'))?).ok()?;
        Some(char::from(b))
    } else if d < 36 {
        let b = u8::try_from(d.checked_sub(26)?.checked_add(u32::from(b'0'))?).ok()?;
        Some(char::from(b))
    } else {
        None
    }
}

fn puny_adapt(mut delta: u32, num_points: u32, first_time: bool) -> Option<u32> {
    delta = if first_time { delta.checked_div(PUNY_DAMP)? } else { delta.checked_div(2)? };
    delta = delta.checked_add(delta.checked_div(num_points)?)?;
    let mut k: u32 = 0;
    let base_minus_tmin = PUNY_BASE.checked_sub(PUNY_TMIN)?;
    let threshold = base_minus_tmin.checked_mul(PUNY_TMAX)?.checked_div(2)?;
    while delta > threshold {
        delta = delta.checked_div(base_minus_tmin)?;
        k = k.checked_add(PUNY_BASE)?;
    }
    let num = base_minus_tmin.checked_add(1)?.checked_mul(delta)?;
    let den = delta.checked_add(PUNY_SKEW)?;
    k.checked_add(num.checked_div(den)?)
}

/// Validates a normalized RFC 1123 hostname (lowercase ASCII alphanumeric and hyphens,
/// dot-separated labels of 1..=63 characters, no leading/trailing hyphen per label).
#[must_use]
pub fn is_valid_hostname(host: &str) -> bool {
    if host.is_empty() {
        return false;
    }
    host.split('.').all(|label| {
        let bytes = label.as_bytes();
        let (Some(&first), Some(&last)) = (bytes.first(), bytes.last()) else {
            return false;
        };
        if bytes.len() > MAX_DNS_LABEL_LEN {
            return false;
        }
        let edge_ok = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        edge_ok(first) && edge_ok(last) && bytes.iter().all(|&b| edge_ok(b) || b == b'-')
    })
}

#[inline]
pub(crate) fn match_domain_ascii_ci(pat: &str, host: &str) -> bool {
    if pat.is_empty() || host.is_empty() {
        return false;
    }
    if let Some(suffix) = pat.strip_prefix("*.") {
        if suffix.is_empty() || host.len() <= suffix.len().saturating_add(1) {
            return false;
        }
        let dot_pos = host.len().saturating_sub(suffix.len()).saturating_sub(1);
        let hbytes = host.as_bytes();
        if hbytes.get(dot_pos).copied() != Some(b'.') {
            return false;
        }
        let Some(tail) = host.get(dot_pos.saturating_add(1)..) else {
            return false;
        };
        return tail.eq_ignore_ascii_case(suffix);
    }
    host.eq_ignore_ascii_case(pat)
}

#[inline]
pub(crate) fn match_wildcard_suffix_ci(suffix: &str, host: &str) -> bool {
    if suffix.is_empty() || host.len() <= suffix.len().saturating_add(1) {
        return false;
    }
    let dot_pos = host.len().saturating_sub(suffix.len()).saturating_sub(1);
    if host.as_bytes().get(dot_pos).copied() != Some(b'.') {
        return false;
    }
    host.get(dot_pos.saturating_add(1)..).is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
}

#[inline]
pub(crate) fn hosts_equal_normalized(a: &str, b: &str) -> bool {
    let ta = trim_host_raw(a);
    let tb = trim_host_raw(b);
    if ta.is_ascii() && tb.is_ascii() {
        return !ta.is_empty() && ta.eq_ignore_ascii_case(tb);
    }
    let na = normalize_host_cow(a);
    let nb = normalize_host_cow(b);
    !na.is_empty() && na.as_ref() == nb.as_ref()
}

/// Matches `host` against a single exact or any-depth `*.suffix` wildcard pattern,
/// with IDNA normalization. Uses a zero-allocation ASCII fast path when both inputs are ASCII.
///
/// `*.example.com` matches `sub.example.com` and `a.b.example.com`, but not `example.com`.
#[must_use]
pub fn match_domain_pattern(pattern: &str, host: &str) -> bool {
    let tp = trim_host_raw(pattern);
    let th = trim_host_raw(host);
    if tp.is_ascii() && th.is_ascii() {
        return match_domain_ascii_ci(tp, th);
    }
    let norm_pat = normalize_host_cow(pattern);
    let norm_host = normalize_host_cow(host);
    if norm_host.is_empty() || norm_pat.is_empty() {
        return false;
    }
    if let Some(suffix) = norm_pat.strip_prefix("*.") {
        if suffix.is_empty() || norm_host.len() <= suffix.len() {
            return false;
        }
        if let Some(prefix) = norm_host.strip_suffix(suffix) {
            return prefix.ends_with('.') && prefix.len() > 1;
        }
        return false;
    }
    norm_host.as_ref() == norm_pat.as_ref()
}

/// Returns `true` if `host` matches any pattern in `patterns`.
#[must_use]
pub fn match_domain(patterns: &[&str], host: &str) -> bool {
    let th = trim_host_raw(host);
    if th.is_empty() {
        return false;
    }
    if th.is_ascii() {
        return patterns.iter().any(|&p| {
            let tp = trim_host_raw(p);
            if tp.is_ascii() { match_domain_ascii_ci(tp, th) } else { match_domain_pattern(p, host) }
        });
    }
    let norm_host = normalize_host_cow(host);
    if norm_host.is_empty() {
        return false;
    }
    patterns.iter().any(|&p| match_domain_pattern(p, &norm_host))
}

/// Matches platform service names on the three spellings Docker answers to (zero-allocation):
/// - bare compose service name (`redis`)
/// - network-qualified form (`redis.agent-internal`, only for `PLATFORM_NETWORK_NAMES`)
/// - compose container name (`<project>-<service>-<n>`, any non-empty project and decimal ordinal)
///
/// Does NOT match customer FQDNs such as `postgres.corp.example.com` or `redis.example.com`,
/// nor hyphenated names like `my-redis-cluster`.
#[must_use]
pub fn platform_reserved_host(host: &str) -> bool {
    let raw = trim_host_raw(host);
    if raw.len() < MIN_RESERVED_HOST_LEN {
        return false;
    }
    if is_reserved_service_ci(raw) {
        return true;
    }
    if let Some((first, second)) = raw.split_once('.') {
        // `<service>.<platform-network>` — must be exactly 2 labels.
        return !second.contains('.')
            && is_reserved_service_ci(first)
            && PLATFORM_NETWORK_NAMES.iter().any(|&n| n.eq_ignore_ascii_case(second));
    }
    // Single label: `<project>-<service>-<n>` where `<project>` is non-empty and `<n>` is digits.
    let Some((without_ordinal, ordinal)) = raw.rsplit_once('-') else {
        return false;
    };
    if ordinal.is_empty() || !ordinal.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Some((project, service)) = without_ordinal.split_once('-') else {
        return false;
    };
    !project.is_empty() && is_reserved_service_ci(service)
}

#[inline]
fn cmp_ascii_ci(candidate: &str, target: &str) -> Ordering {
    for (a, b) in candidate.bytes().zip(target.bytes()) {
        let ord = a.to_ascii_lowercase().cmp(&b.to_ascii_lowercase());
        if ord != Ordering::Equal {
            return ord;
        }
    }
    candidate.len().cmp(&target.len())
}

#[inline]
fn is_reserved_service_ci(name: &str) -> bool {
    let len = name.len();
    if !(MIN_RESERVED_HOST_LEN..=MAX_RESERVED_HOST_LEN).contains(&len) {
        return false;
    }
    PLATFORM_RESERVED_HOSTS.binary_search_by(|&entry| cmp_ascii_ci(entry, name)).is_ok()
}
