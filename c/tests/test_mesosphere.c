#include "mesosphere.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;

#define CHECK(cond, msg)                                                                \
    do {                                                                                \
        if (!(cond)) {                                                                  \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));           \
            failures++;                                                                 \
        }                                                                               \
    } while (0)

static void test_host_and_domain(void) {
    char buf[MESOSPHERE_MAX_HOST_LEN];
    size_t len = 0U;

    CHECK(mesosphere_normalize_host("  API.Example.COM. ", buf, sizeof(buf), &len), "norm ascii");
    CHECK(strcmp(buf, "api.example.com") == 0 && len == 15U, "norm ascii value");
    CHECK(!mesosphere_normalize_host(NULL, buf, sizeof(buf), &len), "norm null host");
    CHECK(!mesosphere_normalize_host("abc", NULL, sizeof(buf), &len), "norm null out");
    CHECK(!mesosphere_normalize_host("abc", buf, 3U, &len), "norm small buf");
    CHECK(mesosphere_normalize_host("   ...  ", buf, sizeof(buf), &len) && len == 0U && buf[0] == '\0', "norm dots");

    CHECK(mesosphere_normalize_host("m\xc3\xbc" "nchen.example", buf, sizeof(buf), &len), "norm idna");
    CHECK(strcmp(buf, "xn--mnchen-3ya.example") == 0, "norm idna muenchen");

    CHECK(mesosphere_normalize_host("M\xc3\x9c" "NCHEN.DE.", buf, sizeof(buf), &len), "norm idna upper");
    CHECK(strcmp(buf, "xn--mnchen-3ya.de") == 0, "norm idna upper muenchen");

    CHECK(mesosphere_normalize_host("b\xc3\xbc" "cher.example", buf, sizeof(buf), &len), "norm buecher");
    CHECK(strcmp(buf, "xn--bcher-kva.example") == 0, "norm buecher value");

    /* Fullwidth dot U+3002 = E3 80 82 */
    CHECK(mesosphere_normalize_host("m\xc3\xbc" "nchen\xe3\x80\x82" "example", buf, sizeof(buf), &len), "norm fw dot");
    CHECK(strcmp(buf, "xn--mnchen-3ya.example") == 0, "norm fw dot value");

    CHECK(mesosphere_is_valid_hostname("db.corp.example.com"), "valid hostname");
    CHECK(mesosphere_is_valid_hostname("a"), "valid single label");
    CHECK(!mesosphere_is_valid_hostname("*.example.com"), "wildcard not hostname");
    CHECK(!mesosphere_is_valid_hostname("-bad.example.com"), "leading dash invalid");
    CHECK(!mesosphere_is_valid_hostname("bad-.example.com"), "trailing dash invalid");
    CHECK(!mesosphere_is_valid_hostname(""), "empty invalid");

    CHECK(mesosphere_match_domain_pattern("api.example.com", "API.Example.COM."), "exact ci");
    CHECK(mesosphere_match_domain_pattern("*.example.com", "sub.example.com"), "wild 1");
    CHECK(mesosphere_match_domain_pattern("*.example.com", "a.b.example.com"), "wild 2");
    CHECK(!mesosphere_match_domain_pattern("*.example.com", "example.com"), "wild apex");
    CHECK(!mesosphere_match_domain_pattern("*.example.com", ".example.com"), "wild dot");
    CHECK(mesosphere_match_domain_pattern("m\xc3\xbc" "nchen.example", "xn--mnchen-3ya.example"), "idna match");
    CHECK(mesosphere_match_domain_pattern("  api.example.com ", "\tapi.example.com."), "ws match");

    CHECK(mesosphere_platform_reserved_host("redis"), "reserved redis");
    CHECK(mesosphere_platform_reserved_host("REDIS."), "reserved REDIS.");
    CHECK(mesosphere_platform_reserved_host("infra-redis-1"), "reserved compose");
    CHECK(mesosphere_platform_reserved_host("heliosphere-tor-gateway-2"), "reserved custom proj");
    CHECK(mesosphere_platform_reserved_host("redis.agent-internal"), "reserved net");
    CHECK(mesosphere_platform_reserved_host("gravitywell"), "reserved gravitywell");
    CHECK(mesosphere_platform_reserved_host("ionosphere"), "reserved ionosphere");
    CHECK(mesosphere_platform_reserved_host("worker-agents"), "reserved worker-agents");
    CHECK(!mesosphere_platform_reserved_host("redis.example"), "not reserved unknown net");
    CHECK(!mesosphere_platform_reserved_host("postgres.corp.example.com"), "not reserved fqdn");
    CHECK(!mesosphere_platform_reserved_host("my-redis-cluster"), "not reserved cluster");
    CHECK(!mesosphere_platform_reserved_host("-redis-1"), "not reserved leading dash");

    /* Verify every reserved service is reachable via binary search. */
    static const char *const all_reserved[] = {
        "agent-bus",       "backend",          "beat",           "browser-broker",  "egress-proxy",
        "frontend",        "grafana",          "gravitywell",    "ionosphere",      "mempalace",
        "memory-broker",   "migrations",       "model-gateway",  "net-guard",       "postgres",
        "postgres-exporter", "prometheus",     "records-broker", "redis",           "redis-exporter",
        "sandbox-broker",  "tor-gateway",      "worker-agents",  "worker-critical", "worker-default",
        "worker-imports",  "worker-low",
    };
    for (size_t i = 0U; i < sizeof(all_reserved) / sizeof(all_reserved[0]); i++) {
        CHECK(mesosphere_platform_reserved_host(all_reserved[i]), all_reserved[i]);
    }

    /* Oversized (>512 byte) ASCII domain matching and .onion fail-closed classification. */
    char long_host[620];
    memset(long_host, 'a', 600U);
    memcpy(long_host + 600U, ".example.com", 13U);
    CHECK(mesosphere_match_domain_pattern("*.example.com", long_host), "long ascii wildcard match");

    char long_onion[620];
    memset(long_onion, 'a', 600U);
    memcpy(long_onion + 600U, ".onion", 7U);
    CHECK(mesosphere_onion_class(long_onion) == MESOSPHERE_ONION_INVALID, "long onion fails closed as invalid");
}

static void test_ip_cidr_and_floors(void) {
    mesosphere_ip_t ip;
    mesosphere_cidr_t net;
    mesosphere_cidr_t sup;
    uint8_t v4[4];

    CHECK(mesosphere_ip_parse("10.20.30.40", &ip) && ip.family == MESOSPHERE_AF_INET, "parse v4");
    CHECK(!mesosphere_ip_parse("010.0.0.1", &ip), "reject octal v4");
    CHECK(!mesosphere_ip_parse("256.0.0.1", &ip), "reject overflow v4");
    CHECK(!mesosphere_ip_parse("fe80::1%eth0", &ip), "reject zone id");
    CHECK(!mesosphere_ip_parse("1:2:3:4:5:6:7:8::", &ip), "reject extra v6 dc");
    CHECK(!mesosphere_ip_parse("1::2::3", &ip), "reject double v6 dc");
    CHECK(!mesosphere_ip_parse("1:2:3:4:5:6:7:", &ip), "reject trailing colon");
    CHECK(!mesosphere_ip_parse(":1:2:3:4:5:6:7", &ip), "reject leading colon");
    CHECK(!mesosphere_ip_parse("::ffff:169.254.169.254:1", &ip), "reject trailing port on v6");
    CHECK(mesosphere_ip_parse("::ffff:169.254.169.254", &ip) && ip.family == MESOSPHERE_AF_INET6, "parse mapped");
    CHECK(mesosphere_embedded_ipv4(ip.bytes, v4) && v4[0] == 169U && v4[3] == 254U, "embed mapped");

    /* Teredo RFC 4380 -> 192.0.2.45 */
    CHECK(mesosphere_ip_parse("2001:0000:4136:e378:8000:63bf:3fff:fdd2", &ip), "parse teredo");
    CHECK(mesosphere_embedded_ipv4(ip.bytes, v4) &&
              v4[0] == 192U && v4[1] == 0U && v4[2] == 2U && v4[3] == 45U,
          "embed teredo");

    /* Teredo metadata -> hard denied */
    CHECK(mesosphere_hard_denied_str("2001:0000:4136:e378:8000:63bf:5601:5601"), "hard deny teredo meta");
    CHECK(mesosphere_hard_denied_str("2001::80ff:fffe"), "hard deny teredo loopback");

    /* NAT64 well-known vs local-use (F22) */
    CHECK(mesosphere_hard_denied_str("64:ff9b::7f00:1"), "hard deny nat64 wk loopback");
    CHECK(!mesosphere_hard_denied_str("64:ff9b::808:808"), "allow nat64 wk public");
    CHECK(mesosphere_hard_denied_str("64:ff9b:1::808:808"), "hard deny nat64 local public tail");
    CHECK(mesosphere_hard_denied_str("64:ff9b:1:a9fe:a9:fe00:808:808"), "hard deny nat64 local /48 bypass");

    /* :: and ::1 do not embed IPv4 */
    CHECK(mesosphere_ip_parse("::1", &ip) && !mesosphere_embedded_ipv4(ip.bytes, v4), "::1 no embed");
    CHECK(mesosphere_ip_parse("::", &ip) && !mesosphere_embedded_ipv4(ip.bytes, v4), ":: no embed");
    CHECK(mesosphere_hard_denied_str("::1"), "hard deny ::1");
    CHECK(mesosphere_hard_denied_str("::"), "hard deny ::");
    CHECK(mesosphere_hard_denied_str("0.0.0.0"), "hard deny 0.0.0.0");
    CHECK(mesosphere_hard_denied_str("fe80::1"), "hard deny fe80::1");
    CHECK(mesosphere_hard_denied_str("nonsense"), "hard deny invalid");
    CHECK(mesosphere_hard_denied_str(""), "hard deny empty");

    /* CIDR ops */
    CHECK(mesosphere_cidr_parse("10.20.30.40/16", &net) && net.bytes[2] == 0U && net.prefix == 16U, "cidr mask");
    CHECK(mesosphere_cidr_parse("10.0.0.0/8", &sup) && mesosphere_cidr_subnet_of(&net, &sup), "subnet_of");
    CHECK(mesosphere_is_grantable_internal_cidr(&net), "grantable 10/16");
    CHECK(mesosphere_cidr_parse("169.254.0.0/16", &net) && !mesosphere_is_grantable_internal_cidr(&net), "not grantable link-local");
    CHECK(mesosphere_hard_denied_cidr(&net), "hard denied cidr");

    CHECK(mesosphere_cidr_parse("::ffff:172.28.0.0/112", &net), "parse mapped cidr");
    CHECK(mesosphere_embeds_ipv4_space(&net), "embeds v4 space");
    mesosphere_cidr_t emb;
    CHECK(mesosphere_embedded_v4_range(&net, &emb) && emb.family == MESOSPHERE_AF_INET &&
              emb.prefix == 16U && emb.bytes[0] == 172U && emb.bytes[1] == 28U,
          "embedded v4 range");

    mesosphere_cidr_t deny;
    CHECK(mesosphere_cidr_parse("172.28.0.0/16", &deny), "parse deny cidr");
    CHECK(mesosphere_platform_reserved_cidr(&net, &deny, 1U), "platform reserved mapped cidr");
    CHECK(mesosphere_ip_parse("::ffff:172.28.0.5", &ip), "parse mapped platform ip");
    CHECK(mesosphere_platform_reserved_address(&ip, &deny, 1U), "platform reserved mapped ip");

    /* is_global */
    CHECK(mesosphere_ip_parse("::ffff:8.8.8.8", &ip) && mesosphere_is_global_ip(&ip), "global mapped 8.8.8.8");
    CHECK(mesosphere_ip_parse("::ffff:10.1.2.3", &ip) && !mesosphere_is_global_ip(&ip), "non-global mapped 10");
    CHECK(mesosphere_ip_parse("192.0.0.9", &ip) && mesosphere_is_global_ip(&ip), "global 192.0.0.9");
    CHECK(mesosphere_ip_parse("192.0.0.1", &ip) && !mesosphere_is_global_ip(&ip), "non-global 192.0.0.1");
    CHECK(mesosphere_ip_parse("100.64.0.1", &ip) && !mesosphere_is_global_ip(&ip), "non-global cgnat");
    CHECK(mesosphere_ip_parse("3fff::1", &ip) && !mesosphere_is_global_ip(&ip), "non-global rfc9637");
    CHECK(mesosphere_ip_parse("2001:3::1", &ip) && mesosphere_is_global_ip(&ip), "global amt");
    CHECK(mesosphere_ip_parse("224.0.0.1", &ip) && !mesosphere_is_global_ip(&ip), "non-global mcast v4");
    CHECK(mesosphere_ip_parse("ff02::1", &ip) && !mesosphere_is_global_ip(&ip), "non-global mcast v6");
    CHECK(mesosphere_ip_parse("fec0::1", &ip) && !mesosphere_is_global_ip(&ip), "non-global site-local v6");
}

static void test_onion_and_policy(void) {
    uint8_t digest[32];
    mesosphere_sha3_256((const uint8_t *)"", 0U, digest);
    CHECK(digest[0] == 0xa7U && digest[1] == 0xffU && digest[31] == 0x4aU, "sha3-256 empty");

    const char *tor = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";
    const char *ddg = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion";
    const char *v2 = "expyuzz4wqqyqhjn.onion";
    char id[MESOSPHERE_ONION_ID_BUF];

    CHECK(mesosphere_onion_class(tor) == MESOSPHERE_ONION_V3, "tor v3");
    CHECK(mesosphere_onion_class(ddg) == MESOSPHERE_ONION_V3, "ddg v3");
    CHECK(mesosphere_onion_class(v2) == MESOSPHERE_ONION_INVALID, "v2 invalid");
    CHECK(mesosphere_onion_class("2gzyxa6ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion") ==
              MESOSPHERE_ONION_INVALID,
          "bad checksum");
    CHECK(mesosphere_onion_class("foo.onion.evil.com") == MESOSPHERE_ONION_NOT, "onion middle");
    CHECK(mesosphere_onion_identity("www.2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion", id),
          "sub id");
    CHECK(strcmp(id, "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid") == 0, "sub id value");

    mesosphere_cidr_t allow_cidr;
    mesosphere_cidr_t bound_cidr;
    mesosphere_cidr_t plat_cidr;
    mesosphere_cidr_parse("10.5.0.0/16", &allow_cidr);
    mesosphere_cidr_parse("10.20.0.0/16", &bound_cidr);
    mesosphere_cidr_parse("10.20.0.0/24", &plat_cidr);

    const char *domains[] = {"api.anthropic.com", "*.example.com"};
    const char *onions[] = {tor};
    const char *tor_clear[] = {"leaks.example.com"};
    mesosphere_port_range_t ports[] = {{5432U, 5434U}};
    mesosphere_network_rule_t rules[] = {
        {MESOSPHERE_ACTION_DENY, "*.blocked.example.com", ports, 1U, NULL, 0U},
        {MESOSPHERE_ACTION_ALLOW, "db.corp.example.com", ports, 1U, &bound_cidr, 1U},
        {MESOSPHERE_ACTION_ALLOW, "redis", ports, 1U, NULL, 0U},
    };
    mesosphere_internal_allow_t internal[] = {
        {"memory-broker", 8765U, &allow_cidr, 1U},
    };

    mesosphere_policy_t pol;
    memset(&pol, 0, sizeof(pol));
    pol.mode = MESOSPHERE_MODE_ALLOWLIST;
    pol.allowed_domains = domains;
    pol.allowed_domain_count = 2U;
    pol.allowed_cidrs = &allow_cidr;
    pol.allowed_cidr_count = 1U;
    pol.block_private_ips = true;
    pol.internal_allow = internal;
    pol.internal_allow_count = 1U;
    pol.network_rules = rules;
    pol.network_rule_count = 3U;
    pol.dns_mode = MESOSPHERE_DNS_INHERIT;
    pol.onion_access = MESOSPHERE_ONION_ACCESS_READ;
    pol.onion_hosts = onions;
    pol.onion_host_count = 1U;
    pol.tor_clearnet_hosts = tor_clear;
    pol.tor_clearnet_host_count = 1U;

    CHECK(mesosphere_match_internal_allow(&pol, "Memory-Broker.", 8765U) != NULL, "internal allow match");
    CHECK(mesosphere_match_internal_allow(&pol, "memory-broker", 8766U) == NULL, "internal allow port");

    mesosphere_ip_t ip;
    mesosphere_ip_parse("::ffff:10.5.1.2", &ip);
    CHECK(mesosphere_check_ip(&pol, &ip, false, &plat_cidr, 1U), "check_ip allowed mapped");
    mesosphere_ip_parse("::ffff:169.254.169.254", &ip);
    CHECK(!mesosphere_check_ip(&pol, &ip, true, &plat_cidr, 1U), "check_ip floor");

    CHECK(mesosphere_check_l4(&pol, "db.corp.example.com", 5433U), "l4 allow");
    CHECK(!mesosphere_check_l4(&pol, "x.blocked.example.com", 5432U), "l4 deny");
    CHECK(!mesosphere_check_l4(&pol, "redis", 5432U), "l4 platform floor");
    CHECK(!mesosphere_check_l4(&pol, "api.anthropic.com", 443U), "l4 no leak from http");

    mesosphere_ip_parse("::ffff:10.20.1.9", &ip);
    CHECK(mesosphere_check_l4_address(&pol, &rules[1], &ip, 5432U, &plat_cidr, 1U), "l4 addr in bound");
    mesosphere_ip_parse("10.20.0.9", &ip);
    CHECK(!mesosphere_check_l4_address(&pol, &rules[1], &ip, 5432U, &plat_cidr, 1U), "l4 addr platform floor");

    CHECK(mesosphere_dns_allowed(&pol, "api.anthropic.com"), "dns inherit http");
    CHECK(mesosphere_dns_allowed(&pol, "db.corp.example.com"), "dns inherit l4");
    CHECK(!mesosphere_dns_allowed(&pol, tor), "dns refuses onion");

    CHECK(!mesosphere_onion_permitted(&pol, tor, false), "onion off");
    CHECK(mesosphere_onion_permitted(&pol, tor, true), "onion on");
    CHECK(!mesosphere_onion_permitted(&pol, ddg, true), "onion unlisted");
    CHECK(mesosphere_routes_over_tor(&pol, "leaks.example.com", 443U, true), "tor clearnet 443");
    CHECK(!mesosphere_routes_over_tor(&pol, "leaks.example.com", 80U, true), "tor clearnet 80 denied");
}

int main(void) {
    test_host_and_domain();
    test_ip_cidr_and_floors();
    test_onion_and_policy();
    if (failures != 0) {
        fprintf(stderr, "c/tests/test_mesosphere: %d failure(s)\n", failures);
        return EXIT_FAILURE;
    }
    printf("c/tests/test_mesosphere: all checks OK\n");
    return EXIT_SUCCESS;
}
