#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::process::Command;

use mesosphere::{
    INTERNAL_ALLOW_ENV, LEGACY_TOR_BUILD_FLAG_ENV, PLATFORM_DENY_CIDRS_ENV, TOR_BUILD_FLAG_ENV,
    internal_allow_from_env, platform_reserved_address, platform_reserved_cidr, tor_build_enabled,
};

fn run_helper(case: &str, envs: &[(&str, &str)], remove: &[&str]) -> bool {
    let exe = std::env::current_exe().expect("current_exe");
    let mut cmd = Command::new(exe);
    cmd.arg("--exact").arg("env_helper").arg("--nocapture").env("MESOSPHERE_ENV_HELPER_CASE", case);
    for &k in remove {
        cmd.env_remove(k);
    }
    for &(k, v) in envs {
        cmd.env(k, v);
    }
    cmd.output().expect("spawn helper").status.success()
}

#[test]
fn env_helper() {
    let Ok(case) = std::env::var("MESOSPHERE_ENV_HELPER_CASE") else {
        return;
    };
    match case.as_str() {
        "tor_unset" | "tor_primary_off_overrides_legacy_on" | "tor_invalid_value" => {
            assert!(!tor_build_enabled());
        }
        "tor_primary_on" | "tor_legacy_fallback_on" | "tor_legacy_fallback_when_primary_empty" => {
            assert!(tor_build_enabled());
        }
        "internal_allow_unset_uses_default" => {
            let entries = internal_allow_from_env();
            assert_eq!(entries.len(), 5);
            assert!(entries.iter().any(|e| e.host == "memory-broker" && e.port == 8765));
        }
        "internal_allow_empty_means_none" => {
            assert!(internal_allow_from_env().is_empty());
        }
        "platform_deny_env" => {
            assert!(platform_reserved_address("172.20.0.5"));
            assert!(platform_reserved_address("::ffff:172.20.0.5"));
            assert!(!platform_reserved_address("10.1.2.3"));
            assert!(platform_reserved_cidr("172.16.0.0/12"));
            assert!(platform_reserved_cidr("::ffff:172.20.0.0/112"));
        }
        other => panic!("unknown helper case: {other}"),
    }
}

#[test]
fn tor_build_flag_precedence_and_fallback() {
    let both = [TOR_BUILD_FLAG_ENV, LEGACY_TOR_BUILD_FLAG_ENV];
    assert!(run_helper("tor_unset", &[], &both));
    assert!(run_helper("tor_primary_on", &[(TOR_BUILD_FLAG_ENV, "true")], &both));
    assert!(run_helper(
        "tor_primary_off_overrides_legacy_on",
        &[(TOR_BUILD_FLAG_ENV, "0"), (LEGACY_TOR_BUILD_FLAG_ENV, "1")],
        &both,
    ));
    assert!(run_helper("tor_legacy_fallback_on", &[(LEGACY_TOR_BUILD_FLAG_ENV, "yes")], &both,));
    assert!(run_helper(
        "tor_legacy_fallback_when_primary_empty",
        &[(TOR_BUILD_FLAG_ENV, "  "), (LEGACY_TOR_BUILD_FLAG_ENV, "on")],
        &both,
    ));
    assert!(run_helper("tor_invalid_value", &[(TOR_BUILD_FLAG_ENV, "maybe")], &both));
}

#[test]
fn internal_allow_and_platform_deny_env_vars() {
    assert!(run_helper("internal_allow_unset_uses_default", &[], &[INTERNAL_ALLOW_ENV]));
    assert!(run_helper("internal_allow_empty_means_none", &[(INTERNAL_ALLOW_ENV, "")], &[]));
    assert!(run_helper("platform_deny_env", &[(PLATFORM_DENY_CIDRS_ENV, "172.20.0.0/16; 198.51.100.0/24")], &[],));
}
