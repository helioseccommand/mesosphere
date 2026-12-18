#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::Ipv6Addr;

use mesosphere::{
    IpCidr, JsonValue, embedded_ipv4, embeds_ipv4_space, hard_denied, is_global_ip, match_domain, onion_class,
    onion_identity, platform_reserved_cidr_with, platform_reserved_host,
};

fn load_corpus() -> JsonValue {
    let raw = std::fs::read_to_string("corpus/mesosphere_corpus.json").expect("read corpus");
    JsonValue::parse(&raw).expect("parse corpus JSON")
}

#[test]
fn corpus_metadata_and_match_domain() {
    let corpus = load_corpus();
    assert_eq!(corpus.get("component").and_then(JsonValue::as_str), Some("mesosphere"));

    let cases = corpus.get("match_domain_cases").and_then(JsonValue::as_array).unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let id = case.get("id").and_then(JsonValue::as_str).unwrap();
        let patterns: Vec<&str> =
            case.get("patterns").and_then(JsonValue::as_array).unwrap().iter().map(|v| v.as_str().unwrap()).collect();
        let host = case.get("host").and_then(JsonValue::as_str).unwrap();
        let expect = case.get("expect").and_then(JsonValue::as_bool).unwrap();
        assert_eq!(match_domain(&patterns, host), expect, "match_domain case {id}");
    }
}

#[test]
fn corpus_canonical_ipv4_embedded() {
    let corpus = load_corpus();
    let cases = corpus.get("canonical_ipv4_embedded_cases").and_then(JsonValue::as_array).unwrap();
    for case in cases {
        let id = case.get("id").and_then(JsonValue::as_str).unwrap();
        let input = case.get("input").and_then(JsonValue::as_str).unwrap();
        let expect = case.get("expect_ipv4").and_then(JsonValue::as_str);
        let v6: Ipv6Addr = input.parse().unwrap();
        let got = embedded_ipv4(v6).map(|a| a.to_string());
        assert_eq!(got.as_deref(), expect, "embedded_ipv4 case {id}");
    }
}

#[test]
fn corpus_hard_denied_and_is_global() {
    let corpus = load_corpus();
    for case in corpus.get("hard_denied_cases").and_then(JsonValue::as_array).unwrap() {
        let id = case.get("id").and_then(JsonValue::as_str).unwrap();
        let ip = case.get("ip").and_then(JsonValue::as_str).unwrap();
        let expect = case.get("expect").and_then(JsonValue::as_bool).unwrap();
        assert_eq!(hard_denied(ip), expect, "hard_denied case {id} ({ip})");
    }
    for case in corpus.get("is_global_cases").and_then(JsonValue::as_array).unwrap() {
        let id = case.get("id").and_then(JsonValue::as_str).unwrap();
        let ip_str = case.get("ip").and_then(JsonValue::as_str).unwrap();
        let expect = case.get("expect").and_then(JsonValue::as_bool).unwrap();
        let ip = ip_str.parse().unwrap();
        assert_eq!(is_global_ip(ip), expect, "is_global case {id} ({ip_str})");
    }
}

#[test]
fn corpus_embeds_ipv4_space_and_platform_floor() {
    let corpus = load_corpus();
    for case in corpus.get("embeds_ipv4_space_cases").and_then(JsonValue::as_array).unwrap() {
        let id = case.get("id").and_then(JsonValue::as_str).unwrap();
        let cidr = IpCidr::parse(case.get("cidr").and_then(JsonValue::as_str).unwrap()).unwrap();
        let expect = case.get("expect").and_then(JsonValue::as_bool).unwrap();
        assert_eq!(embeds_ipv4_space(cidr), expect, "embeds_ipv4_space case {id}");
    }
    for case in corpus.get("platform_reserved_host_cases").and_then(JsonValue::as_array).unwrap() {
        let id = case.get("id").and_then(JsonValue::as_str).unwrap();
        let host = case.get("host").and_then(JsonValue::as_str).unwrap();
        let expect = case.get("expect").and_then(JsonValue::as_bool).unwrap();
        assert_eq!(platform_reserved_host(host), expect, "platform_reserved_host case {id}");
    }
    for case in corpus.get("platform_reserved_cidr_cases").and_then(JsonValue::as_array).unwrap() {
        let id = case.get("id").and_then(JsonValue::as_str).unwrap();
        let cidr = case.get("cidr").and_then(JsonValue::as_str).unwrap();
        let deny: Vec<IpCidr> = case
            .get("deny")
            .and_then(JsonValue::as_array)
            .unwrap()
            .iter()
            .map(|v| IpCidr::parse(v.as_str().unwrap()).unwrap())
            .collect();
        let expect = case.get("expect").and_then(JsonValue::as_bool).unwrap();
        assert_eq!(platform_reserved_cidr_with(cidr, &deny), expect, "platform_reserved_cidr case {id}");
    }
}

#[test]
fn corpus_onion_classification() {
    let corpus = load_corpus();
    for case in corpus.get("onion_cases").and_then(JsonValue::as_array).unwrap() {
        let id = case.get("id").and_then(JsonValue::as_str).unwrap();
        let host = case.get("host").and_then(JsonValue::as_str).unwrap();
        let expect_class = case.get("expect_class").and_then(JsonValue::as_str).unwrap();
        let expect_id = case.get("expect_id").and_then(JsonValue::as_str);
        assert_eq!(onion_class(host).as_str(), expect_class, "onion_class case {id}");
        assert_eq!(onion_identity(host).as_deref(), expect_id, "onion_identity case {id}");
    }
}
