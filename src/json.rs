//! Minimal, strict RFC 8259 JSON parser and serializer (zero dependencies, recursion-bounded)
//! supporting `EgressPolicy::from_json`, `EgressPolicy::to_json`, `EgressPolicy::to_redis_blob`,
//! `PolicyBlob::from_json`, and golden-corpus test parsing.

use std::fmt::Write as _;

use crate::onion::{normalize_onion_access, normalize_onion_hosts};
use crate::policy::{DnsMode, EgressPolicy, PolicyError, PolicyMode};
use crate::rules::{InternalAllow, NetworkAction, NetworkProtocol, NetworkRule, PortRange};

const MAX_JSON_DEPTH: usize = 64;

/// A parsed RFC 8259 JSON value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    /// Non-integer JSON number preserved verbatim.
    Float(String),
    String(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

impl JsonValue {
    /// Parses a JSON document string (bounded to 64 levels of nesting).
    pub fn parse(input: &str) -> Result<Self, PolicyError> {
        let mut parser = Parser::new(input);
        let val = parser.parse_value(0)?;
        parser.skip_ws();
        if parser.pos < parser.bytes.len() {
            return Err(PolicyError::new("trailing characters after JSON value"));
        }
        Ok(val)
    }

    #[must_use]
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
            Self::Uint(n) => i64::try_from(*n).ok(),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Uint(n) => Some(*n),
            Self::Int(n) => u64::try_from(*n).ok(),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(arr) => Some(arr),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_object(&self) -> Option<&[(String, JsonValue)]> {
        match self {
            Self::Object(obj) => Some(obj),
            _ => None,
        }
    }

    /// Returns the last value matching `key` in a JSON object (matching Python `json.loads`
    /// and `serde_json` last-key-wins semantics).
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        let obj = self.as_object()?;
        obj.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    #[must_use]
    pub const fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }
}

struct Parser<'a> {
    input: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(input: &'a str) -> Self {
        Self { input, bytes: input.as_bytes(), pos: 0 }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next_byte(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos = self.pos.saturating_add(1);
        Some(b)
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos = self.pos.saturating_add(1);
            } else {
                break;
            }
        }
    }

    fn expect_literal(&mut self, lit: &[u8]) -> Result<(), PolicyError> {
        for &expected in lit {
            if self.next_byte() != Some(expected) {
                return Err(PolicyError::new("unexpected token in JSON"));
            }
        }
        Ok(())
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, PolicyError> {
        if depth > MAX_JSON_DEPTH {
            return Err(PolicyError::new("JSON nesting depth exceeded"));
        }
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(PolicyError::new("unexpected end of JSON"));
        };
        match b {
            b'n' => {
                self.expect_literal(b"null")?;
                Ok(JsonValue::Null)
            }
            b't' => {
                self.expect_literal(b"true")?;
                Ok(JsonValue::Bool(true))
            }
            b'f' => {
                self.expect_literal(b"false")?;
                Ok(JsonValue::Bool(false))
            }
            b'"' => self.parse_string().map(JsonValue::String),
            b'[' => self.parse_array(depth.saturating_add(1)),
            b'{' => self.parse_object(depth.saturating_add(1)),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(PolicyError::new("unexpected character in JSON")),
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, PolicyError> {
        let _ = self.next_byte(); // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            let _ = self.next_byte();
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.next_byte() {
                Some(b',') => {}
                Some(b']') => return Ok(JsonValue::Array(items)),
                _ => return Err(PolicyError::new("expected ',' or ']' in JSON array")),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, PolicyError> {
        let _ = self.next_byte(); // '{'
        let mut pairs = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            let _ = self.next_byte();
            return Ok(JsonValue::Object(pairs));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(PolicyError::new("expected string key in JSON object"));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.next_byte() != Some(b':') {
                return Err(PolicyError::new("expected ':' after JSON object key"));
            }
            let val = self.parse_value(depth)?;
            pairs.push((key, val));
            self.skip_ws();
            match self.next_byte() {
                Some(b',') => {}
                Some(b'}') => return Ok(JsonValue::Object(pairs)),
                _ => return Err(PolicyError::new("expected ',' or '}' in JSON object")),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, PolicyError> {
        let _ = self.next_byte(); // '"'
        let mut out = String::new();
        loop {
            let Some(b) = self.peek() else {
                return Err(PolicyError::new("unterminated JSON string"));
            };
            if b == b'"' {
                let _ = self.next_byte();
                return Ok(out);
            }
            if b < 0x20 {
                return Err(PolicyError::new("unescaped control character in JSON string"));
            }
            if b == b'\\' {
                let _ = self.next_byte();
                let Some(esc) = self.next_byte() else {
                    return Err(PolicyError::new("unterminated JSON escape"));
                };
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if self.next_byte() != Some(b'\\') || self.next_byte() != Some(b'u') {
                                return Err(PolicyError::new("unpaired high surrogate in JSON string"));
                            }
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(PolicyError::new("invalid low surrogate in JSON string"));
                            }
                            let hi_part = u32::from(code).saturating_sub(0xD800) << 10;
                            let lo_part = u32::from(low).saturating_sub(0xDC00);
                            let cp = 0x1_0000u32.saturating_add(hi_part).saturating_add(lo_part);
                            let Some(ch) = char::from_u32(cp) else {
                                return Err(PolicyError::new("invalid Unicode scalar in JSON string"));
                            };
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err(PolicyError::new("unpaired low surrogate in JSON string"));
                        } else if let Some(ch) = char::from_u32(u32::from(code)) {
                            out.push(ch);
                        } else {
                            return Err(PolicyError::new("invalid Unicode scalar in JSON string"));
                        }
                    }
                    _ => return Err(PolicyError::new("invalid escape sequence in JSON string")),
                }
            } else {
                // Copy a valid UTF-8 slice up to the next '"' or '\\' or control char.
                let start = self.pos;
                while let Some(c) = self.peek() {
                    if c == b'"' || c == b'\\' || c < 0x20 {
                        break;
                    }
                    self.pos = self.pos.saturating_add(1);
                }
                let Some(slice) = self.input.get(start..self.pos) else {
                    return Err(PolicyError::new("invalid UTF-8 boundary in JSON string"));
                };
                if out.is_empty() && self.peek() == Some(b'"') {
                    let _ = self.next_byte();
                    return Ok(slice.to_owned());
                }
                out.push_str(slice);
            }
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, PolicyError> {
        let mut val: u16 = 0;
        for _ in 0..4 {
            let Some(b) = self.next_byte() else {
                return Err(PolicyError::new("incomplete \\u escape in JSON string"));
            };
            let digit = match b {
                b'0'..=b'9' => u16::from(b.wrapping_sub(b'0')),
                b'a'..=b'f' => u16::from(b.wrapping_sub(b'a')).saturating_add(10),
                b'A'..=b'F' => u16::from(b.wrapping_sub(b'A')).saturating_add(10),
                _ => return Err(PolicyError::new("invalid hex digit in \\u escape")),
            };
            val = (val << 4) | digit;
        }
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<JsonValue, PolicyError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            let _ = self.next_byte();
        }
        match self.peek() {
            Some(b'0') => {
                let _ = self.next_byte();
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(PolicyError::new("leading zero in JSON number"));
                }
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    let _ = self.next_byte();
                }
            }
            _ => return Err(PolicyError::new("invalid JSON number")),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            let _ = self.next_byte();
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(PolicyError::new("invalid fractional part in JSON number"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                let _ = self.next_byte();
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            let _ = self.next_byte();
            if matches!(self.peek(), Some(b'+' | b'-')) {
                let _ = self.next_byte();
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(PolicyError::new("invalid exponent in JSON number"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                let _ = self.next_byte();
            }
        }
        let Some(text) = self.input.get(start..self.pos) else {
            return Err(PolicyError::new("invalid JSON number slice"));
        };
        if is_float {
            return Ok(JsonValue::Float(text.to_owned()));
        }
        if text.starts_with('-') {
            text.parse::<i64>().map(JsonValue::Int).map_err(|_| PolicyError::new("JSON integer out of range"))
        } else {
            text.parse::<u64>().map(JsonValue::Uint).map_err(|_| PolicyError::new("JSON integer out of range"))
        }
    }
}

fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn push_str_array(out: &mut String, items: &[String]) {
    out.push('[');
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(out, item);
    }
    out.push(']');
}

fn push_u16_array(out: &mut String, items: &[u16]) {
    out.push('[');
    for (i, &item) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(out, "{item}");
    }
    out.push(']');
}

fn push_internal_allow(out: &mut String, entry: &InternalAllow) {
    out.push_str("{\"host\":");
    push_json_str(out, &entry.host);
    let _ = write!(out, ",\"port\":{},\"cidrs\":", entry.port);
    push_str_array(out, &entry.cidrs);
    out.push('}');
}

fn push_port_range(out: &mut String, range: PortRange) {
    if range.start == range.end {
        let _ = write!(out, "{}", range.start);
    } else {
        let _ = write!(out, "{{\"from\":{},\"to\":{}}}", range.start, range.end);
    }
}

fn push_network_rule(out: &mut String, rule: &NetworkRule) {
    out.push_str("{\"action\":");
    push_json_str(out, rule.action.as_str());
    out.push_str(",\"protocol\":");
    push_json_str(out, rule.protocol.as_str());
    out.push_str(",\"destination\":");
    push_json_str(out, &rule.destination);
    out.push_str(",\"ports\":[");
    for (i, &p) in rule.ports.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_port_range(out, p);
    }
    out.push(']');
    if !rule.resolves_to.is_empty() {
        out.push_str(",\"resolves_to\":");
        push_str_array(out, &rule.resolves_to);
    }
    if !rule.comment.is_empty() {
        out.push_str(",\"comment\":");
        push_json_str(out, &rule.comment);
    }
    out.push('}');
}

fn extract_string_vec(value: Option<&JsonValue>) -> Vec<String> {
    let Some(arr) = value.and_then(JsonValue::as_array) else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|v| match v {
            JsonValue::String(s) => Some(s.clone()),
            JsonValue::Int(n) => Some(n.to_string()),
            JsonValue::Uint(n) => Some(n.to_string()),
            _ => None,
        })
        .collect()
}

fn extract_string_vec_strict(value: Option<&JsonValue>, field: &str) -> Result<Vec<String>, PolicyError> {
    let Some(val) = value else {
        return Ok(Vec::new());
    };
    if val.is_null() {
        return Ok(Vec::new());
    }
    let Some(arr) = val.as_array() else {
        return Err(PolicyError::new(format!("{field} must be a list")));
    };
    let mut out = Vec::with_capacity(arr.len());
    for entry in arr {
        let Some(s) = entry.as_str() else {
            return Err(PolicyError::new(format!("invalid entry in {field}")));
        };
        out.push(s.to_owned());
    }
    Ok(out)
}

fn extract_u16_vec_strict(value: Option<&JsonValue>) -> Result<Vec<u16>, PolicyError> {
    let Some(val) = value else {
        return Ok(Vec::new());
    };
    if val.is_null() {
        return Ok(Vec::new());
    }
    let Some(arr) = val.as_array() else {
        return Err(PolicyError::new("allowed_ports must be a list"));
    };
    let mut out = Vec::with_capacity(arr.len());
    for entry in arr {
        if entry.as_bool().is_some() {
            return Err(PolicyError::new("invalid port in allowed_ports: boolean"));
        }
        let port = if let Some(n) = entry.as_u64() {
            u16::try_from(n).ok()
        } else {
            entry.as_str().and_then(|s| s.trim().parse::<u16>().ok())
        };
        let Some(p) = port else {
            return Err(PolicyError::new("invalid port in allowed_ports"));
        };
        out.push(p);
    }
    Ok(out)
}

fn parse_port_range_value(value: &JsonValue) -> Result<PortRange, PolicyError> {
    if value.as_object().is_some() {
        let start = value
            .get("from")
            .and_then(JsonValue::as_u64)
            .and_then(|n| u16::try_from(n).ok())
            .ok_or_else(|| PolicyError::new("invalid port range 'from'"))?;
        let end = value
            .get("to")
            .and_then(JsonValue::as_u64)
            .and_then(|n| u16::try_from(n).ok())
            .ok_or_else(|| PolicyError::new("invalid port range 'to'"))?;
        return PortRange::new(start, end);
    }
    if value.as_bool().is_some() {
        return Err(PolicyError::new("invalid port entry: boolean"));
    }
    let port =
        value.as_u64().and_then(|n| u16::try_from(n).ok()).ok_or_else(|| PolicyError::new("invalid port entry"))?;
    PortRange::single(port)
}

impl NetworkRule {
    /// Parses a single `NetworkRule` from a [`JsonValue`].
    pub fn from_json_value(value: &JsonValue) -> Result<Self, PolicyError> {
        if value.as_object().is_none() {
            return Err(PolicyError::new("a network rule must be an object"));
        }
        let action_str = value.get("action").and_then(JsonValue::as_str).unwrap_or("");
        let action = NetworkAction::parse(action_str)?;

        let proto_str = value.get("protocol").and_then(JsonValue::as_str).unwrap_or("tcp");
        let protocol = NetworkProtocol::parse(proto_str)?;

        let dest_str = value.get("destination").and_then(JsonValue::as_str).unwrap_or("");

        let ports = match value.get("ports") {
            None | Some(JsonValue::Null) => Vec::new(),
            Some(JsonValue::Array(arr)) => {
                let mut out = Vec::with_capacity(arr.len());
                for entry in arr {
                    out.push(parse_port_range_value(entry)?);
                }
                out
            }
            Some(_) => return Err(PolicyError::new("rule ports must be a list")),
        };

        let resolves_to = match value.get("resolves_to") {
            None | Some(JsonValue::Null) => Vec::new(),
            Some(JsonValue::Array(arr)) => {
                let mut out = Vec::with_capacity(arr.len());
                for entry in arr {
                    let s = entry.as_str().ok_or_else(|| PolicyError::new("resolves_to entries must be strings"))?;
                    out.push(s.to_owned());
                }
                out
            }
            Some(_) => return Err(PolicyError::new("resolves_to must be a list of CIDRs")),
        };

        let comment = value.get("comment").and_then(JsonValue::as_str).unwrap_or("");
        Self::new(action, protocol, dest_str, ports, resolves_to, comment)
    }

    /// Serializes this rule to JSON matching `NetworkRule.to_dict()`.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        push_network_rule(&mut out, self);
        out
    }
}

/// Parses a JSON array of network rules, silently dropping rows that fail validation
/// (fail-closed, matching Python's `parse_network_rules`).
#[must_use]
pub fn parse_network_rules(value: Option<&JsonValue>) -> Vec<NetworkRule> {
    let Some(arr) = value.and_then(JsonValue::as_array) else {
        return Vec::new();
    };
    arr.iter().filter_map(|entry| NetworkRule::from_json_value(entry).ok()).collect()
}

fn parse_internal_allow_value(value: Option<&JsonValue>) -> Vec<InternalAllow> {
    let Some(arr) = value.and_then(JsonValue::as_array) else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|entry| {
            let host = entry.get("host").and_then(JsonValue::as_str)?;
            let port = entry.get("port").and_then(JsonValue::as_u64).and_then(|n| u16::try_from(n).ok())?;
            let cidrs = extract_string_vec(entry.get("cidrs"));
            InternalAllow::new(host, port, cidrs).ok()
        })
        .collect()
}

impl EgressPolicy {
    /// Deserializes an `EgressPolicy` from a [`JsonValue`] (matching `EgressPolicy.from_dict`).
    ///
    /// Deliberately ignores `internal_allow` so operator-shaped data can never smuggle a grant.
    /// Drops unparseable `network_rules` and invalid `onion_hosts` (fail-closed).
    pub fn from_json_value(value: &JsonValue) -> Result<Self, PolicyError> {
        if value.as_object().is_none() {
            return Err(PolicyError::new("policy must be a JSON object"));
        }
        let mode = value.get("mode").and_then(JsonValue::as_str).map_or(PolicyMode::Allowlist, PolicyMode::parse);
        let allowed_domains = extract_string_vec(value.get("allowed_domains"));
        let allowed_cidrs = extract_string_vec(value.get("allowed_cidrs"));
        let denied_cidrs = extract_string_vec(value.get("denied_cidrs"));
        let allowed_schemes = extract_string_vec_strict(value.get("allowed_schemes"), "allowed_schemes")?;
        let allowed_ports = extract_u16_vec_strict(value.get("allowed_ports"))?;
        let block_private_ips = value.get("block_private_ips").and_then(JsonValue::as_bool).unwrap_or(true);
        let network_rules = parse_network_rules(value.get("network_rules"));
        let dns_mode = value.get("dns_mode").and_then(JsonValue::as_str).map_or(DnsMode::Inherit, DnsMode::parse);
        let dns_allowed_domains = extract_string_vec(value.get("dns_allowed_domains"));
        let dns_pin_ttl_seconds = value
            .get("dns_pin_ttl_seconds")
            .and_then(JsonValue::as_u64)
            .filter(|&n| n > 0)
            .and_then(|n| u32::try_from(n).ok())
            .unwrap_or(30);
        let onion_access = normalize_onion_access(value.get("onion_access").and_then(JsonValue::as_str));
        let onion_hosts = normalize_onion_hosts(extract_string_vec(value.get("onion_hosts")));
        let onion_follow_links = value.get("onion_follow_links").and_then(JsonValue::as_bool).unwrap_or(false);
        let tor_clearnet_hosts = extract_string_vec(value.get("tor_clearnet_hosts"));

        Ok(Self {
            mode,
            allowed_domains,
            allowed_cidrs,
            denied_cidrs,
            allowed_schemes,
            allowed_ports,
            block_private_ips,
            internal_allow: Vec::new(),
            network_rules,
            dns_mode,
            dns_allowed_domains,
            dns_pin_ttl_seconds,
            onion_access,
            onion_hosts,
            onion_follow_links,
            tor_clearnet_hosts,
        })
    }

    /// Deserializes an `EgressPolicy` from a JSON string (drops `internal_allow`).
    pub fn from_json(raw: &str) -> Result<Self, PolicyError> {
        let val = JsonValue::parse(raw)?;
        Self::from_json_value(&val)
    }

    /// Deserializes a connector egress policy from a JSON object (matching
    /// `EgressPolicy.for_connectors(settings)`). Never populates `internal_allow`.
    pub fn for_connectors_from_json(raw: &str) -> Result<Self, PolicyError> {
        let val = JsonValue::parse(raw)?;
        if val.as_object().is_none() {
            return Err(PolicyError::new("connector settings must be a JSON object"));
        }
        let mut pol = Self::for_connectors();
        if let Some(mode) = val.get("mode").and_then(JsonValue::as_str) {
            pol.mode = PolicyMode::parse(mode);
        }
        if let Some(v) = val.get("allowed_domains") {
            pol.allowed_domains = extract_string_vec(Some(v));
        }
        if let Some(v) = val.get("allowed_cidrs") {
            pol.allowed_cidrs = extract_string_vec(Some(v));
        }
        if let Some(v) = val.get("denied_cidrs") {
            pol.denied_cidrs = extract_string_vec(Some(v));
        }
        if let Some(v) = val.get("allowed_schemes") {
            pol.allowed_schemes = extract_string_vec_strict(Some(v), "allowed_schemes")?;
        }
        if let Some(v) = val.get("allowed_ports") {
            pol.allowed_ports = extract_u16_vec_strict(Some(v))?;
        }
        if let Some(b) = val.get("block_private_ips").and_then(JsonValue::as_bool) {
            pol.block_private_ips = b;
        }
        Ok(pol)
    }

    /// Serializes this policy to JSON matching `EgressPolicy.to_dict()` (includes `internal_allow`).
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(256);
        self.write_json(&mut out);
        out
    }

    fn write_json(&self, out: &mut String) {
        out.push_str("{\"mode\":");
        push_json_str(out, self.mode.as_str());
        out.push_str(",\"allowed_domains\":");
        push_str_array(out, &self.allowed_domains);
        out.push_str(",\"allowed_cidrs\":");
        push_str_array(out, &self.allowed_cidrs);
        out.push_str(",\"denied_cidrs\":");
        push_str_array(out, &self.denied_cidrs);
        out.push_str(",\"allowed_schemes\":");
        push_str_array(out, &self.allowed_schemes);
        out.push_str(",\"allowed_ports\":");
        push_u16_array(out, &self.allowed_ports);
        let _ = write!(out, ",\"block_private_ips\":{},\"internal_allow\":[", self.block_private_ips);
        for (i, entry) in self.internal_allow.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_internal_allow(out, entry);
        }
        out.push_str("],\"network_rules\":[");
        for (i, rule) in self.network_rules.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_network_rule(out, rule);
        }
        out.push_str("],\"dns_mode\":");
        push_json_str(out, self.dns_mode.as_str());
        out.push_str(",\"dns_allowed_domains\":");
        push_str_array(out, &self.dns_allowed_domains);
        let _ = write!(out, ",\"dns_pin_ttl_seconds\":{},\"onion_access\":", self.dns_pin_ttl_seconds);
        push_json_str(out, self.onion_access.as_str());
        out.push_str(",\"onion_hosts\":");
        push_str_array(out, &self.onion_hosts);
        let _ = write!(out, ",\"onion_follow_links\":{},\"tor_clearnet_hosts\":", self.onion_follow_links);
        push_str_array(out, &self.tor_clearnet_hosts);
        out.push('}');
    }

    /// Serializes the Redis envelope (`token_hash`, `max_egress_bytes`, `policy`)
    /// matching `EgressPolicy.to_redis_blob()`.
    #[must_use]
    pub fn to_redis_blob(&self, token_hash: &str, max_egress_bytes: Option<u64>) -> String {
        let mut out = String::with_capacity(320);
        out.push_str("{\"token_hash\":");
        push_json_str(&mut out, token_hash);
        out.push_str(",\"max_egress_bytes\":");
        match max_egress_bytes {
            Some(n) => {
                let _ = write!(out, "{n}");
            }
            None => out.push_str("null"),
        }
        out.push_str(",\"policy\":");
        self.write_json(&mut out);
        out.push('}');
        out
    }
}

/// Per-run authenticated policy envelope read by trusted sidecars (`gravitywell`, `ionosphere`).
///
/// Unlike [`EgressPolicy::from_json`], [`PolicyBlob::from_json`] parses and validates
/// `policy.internal_allow` via [`InternalAllow::new`] (dropping invalid entries fail-closed),
/// because the Redis blob is written exclusively by the trusted platform control plane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyBlob {
    pub token_hash: String,
    pub max_egress_bytes: Option<u64>,
    pub policy: EgressPolicy,
}

impl PolicyBlob {
    pub fn from_json(raw: &str) -> Result<Self, PolicyError> {
        let val = JsonValue::parse(raw)?;
        if val.as_object().is_none() {
            return Err(PolicyError::new("policy blob is not a JSON object"));
        }
        let token_hash = val.get("token_hash").and_then(JsonValue::as_str).unwrap_or("").to_owned();
        let max_egress_bytes = val.get("max_egress_bytes").and_then(|v| {
            if let Some(n) = v.as_u64() {
                Some(n)
            } else if v.as_i64().is_some_and(|n| n < 0) {
                Some(0)
            } else {
                None
            }
        });
        let policy = match val.get("policy") {
            Some(pol_val) => {
                let mut pol = EgressPolicy::from_json_value(pol_val)?;
                pol.internal_allow = parse_internal_allow_value(pol_val.get("internal_allow"));
                pol
            }
            None => EgressPolicy::default(),
        };
        Ok(Self { token_hash, max_egress_bytes, policy })
    }
}
