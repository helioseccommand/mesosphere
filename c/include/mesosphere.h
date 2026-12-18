#ifndef MESOSPHERE_H
#define MESOSPHERE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Address family tags (header-independent, safe for freestanding/Fil-C builds). */
#define MESOSPHERE_AF_NONE  ((uint8_t)0U)
#define MESOSPHERE_AF_INET  ((uint8_t)4U)
#define MESOSPHERE_AF_INET6 ((uint8_t)6U)

/* Recommended stack buffer size for normalized hostnames (DNS max 253 + NUL). */
#define MESOSPHERE_MAX_HOST_LEN ((size_t)255U)

/* Maximum length of a v3 onion service identity (56 base32 chars + NUL). */
#define MESOSPHERE_ONION_ID_BUF ((size_t)57U)

typedef struct {
    uint8_t family;    /* MESOSPHERE_AF_INET or MESOSPHERE_AF_INET6 */
    uint8_t bytes[16]; /* network byte order; IPv4 uses bytes[0..3] */
} mesosphere_ip_t;

typedef struct {
    uint8_t family;    /* MESOSPHERE_AF_INET or MESOSPHERE_AF_INET6 */
    uint8_t prefix;    /* 0..32 (IPv4) or 0..128 (IPv6) */
    uint8_t bytes[16]; /* network byte order, host bits masked to zero */
} mesosphere_cidr_t;

typedef enum {
    MESOSPHERE_MODE_ALLOWLIST = 0,
    MESOSPHERE_MODE_PUBLIC_ONLY = 1,
    MESOSPHERE_MODE_DENY_ALL = 2
} mesosphere_mode_t;

typedef enum {
    MESOSPHERE_DNS_INHERIT = 0,
    MESOSPHERE_DNS_ALLOWLIST = 1,
    MESOSPHERE_DNS_OFF = 2
} mesosphere_dns_mode_t;

typedef enum {
    MESOSPHERE_ONION_ACCESS_NONE = 0,
    MESOSPHERE_ONION_ACCESS_READ = 1,
    MESOSPHERE_ONION_ACCESS_AUTHENTICATED = 2
} mesosphere_onion_access_t;

typedef enum {
    MESOSPHERE_ONION_NOT = 0,
    MESOSPHERE_ONION_V3 = 1,
    MESOSPHERE_ONION_INVALID = 2
} mesosphere_onion_class_t;

typedef enum {
    MESOSPHERE_ACTION_ALLOW = 0,
    MESOSPHERE_ACTION_DENY = 1
} mesosphere_action_t;

typedef struct {
    uint16_t start; /* inclusive, 1..65535 */
    uint16_t end;   /* inclusive, start..65535 */
} mesosphere_port_range_t;

typedef struct {
    mesosphere_action_t action;
    const char *destination; /* normalized hostname, "*.suffix", or CIDR string */
    const mesosphere_port_range_t *ports;
    size_t port_count;
    const mesosphere_cidr_t *resolves_to;
    size_t resolves_to_count;
} mesosphere_network_rule_t;

typedef struct {
    const char *host;
    uint16_t port;
    const mesosphere_cidr_t *cidrs;
    size_t cidr_count;
} mesosphere_internal_allow_t;

typedef struct {
    mesosphere_mode_t mode;
    const char *const *allowed_domains;
    size_t allowed_domain_count;
    const mesosphere_cidr_t *allowed_cidrs;
    size_t allowed_cidr_count;
    const mesosphere_cidr_t *denied_cidrs;
    size_t denied_cidr_count;
    bool block_private_ips;

    const mesosphere_internal_allow_t *internal_allow;
    size_t internal_allow_count;

    const mesosphere_network_rule_t *network_rules;
    size_t network_rule_count;

    mesosphere_dns_mode_t dns_mode;
    const char *const *dns_allowed_domains;
    size_t dns_allowed_domain_count;

    mesosphere_onion_access_t onion_access;
    const char *const *onion_hosts;
    size_t onion_host_count;
    bool onion_follow_links;
    const char *const *tor_clearnet_hosts;
    size_t tor_clearnet_host_count;
} mesosphere_policy_t;

/* --- Hostname normalization & domain matching --- */

/* Trims ASCII whitespace, strips trailing dots, lowercases (ASCII + Latin-1),
 * and IDNA-encodes non-ASCII labels (RFC 3490 separators + RFC 3492 Punycode).
 * Returns false on NULL input or if the output buffer is too small. */
bool mesosphere_normalize_host(const char *host, char *out, size_t out_cap, size_t *out_len);

/* Validates a normalized RFC 1123 lowercase ASCII hostname. */
bool mesosphere_is_valid_hostname(const char *host);

/* Exact or any-depth "*.suffix" wildcard match, IDNA- and case-normalized. */
bool mesosphere_match_domain_pattern(const char *pattern, const char *host);

/* Matches bare, "<service>.<platform-network>", and "<project>-<service>-<n>"
 * platform hostnames. */
bool mesosphere_platform_reserved_host(const char *host);

/* --- IP & CIDR primitives --- */

bool mesosphere_ip_parse(const char *str, mesosphere_ip_t *out);
bool mesosphere_cidr_parse(const char *str, mesosphere_cidr_t *out);
bool mesosphere_cidr_contains(const mesosphere_cidr_t *cidr, const mesosphere_ip_t *ip);
bool mesosphere_cidr_contains_canonical(const mesosphere_cidr_t *cidr, const mesosphere_ip_t *ip);
bool mesosphere_cidr_overlaps(const mesosphere_cidr_t *a, const mesosphere_cidr_t *b);
bool mesosphere_cidr_subnet_of(const mesosphere_cidr_t *sub, const mesosphere_cidr_t *sup);

/* Extracts embedded IPv4 from IPv4-mapped, IPv4-compatible (excluding :: and ::1),
 * 6to4, Teredo (client IPv4), NAT64 well-known (64:ff9b::/96), or NAT64 local-use
 * (64:ff9b:1::/48, low 32 bits). */
bool mesosphere_embedded_ipv4(const uint8_t ip6[16], uint8_t out_ip4[4]);

/* True if cidr is IPv6 and overlaps any IPv4-embedding prefix. */
bool mesosphere_embeds_ipv4_space(const mesosphere_cidr_t *cidr);

/* Computes the embedded IPv4 CIDR when cidr is a subnet of one embedding prefix.
 * Unaligned ranges (and all subnets of 64:ff9b:1::/48) widen to 0.0.0.0/0. */
bool mesosphere_embedded_v4_range(const mesosphere_cidr_t *cidr, mesosphere_cidr_t *out);

bool mesosphere_is_global_ipv4(const uint8_t ip4[4]);
bool mesosphere_is_global_ipv6(const uint8_t ip6[16]);
bool mesosphere_is_global_ip(const mesosphere_ip_t *ip);

/* Hard-deny floor: loopback, link-local, unspecified, 64:ff9b:1::/48,
 * IPv4-in-IPv6 equivalents, and invalid/NULL inputs. */
bool mesosphere_hard_denied_ipv4(const uint8_t ip4[4]);
bool mesosphere_hard_denied_ipv6(const uint8_t ip6[16]);
bool mesosphere_hard_denied_ip(const mesosphere_ip_t *ip);
bool mesosphere_hard_denied_str(const char *ip_str);
bool mesosphere_hard_denied_cidr(const mesosphere_cidr_t *cidr);

bool mesosphere_is_grantable_internal_cidr(const mesosphere_cidr_t *cidr);

bool mesosphere_platform_reserved_address(const mesosphere_ip_t *ip,
                                          const mesosphere_cidr_t *deny_cidrs,
                                          size_t deny_count);
bool mesosphere_platform_reserved_cidr(const mesosphere_cidr_t *cidr,
                                       const mesosphere_cidr_t *deny_cidrs,
                                       size_t deny_count);

/* --- Onion v3 & SHA3-256 --- */

void mesosphere_sha3_256(const uint8_t *input, size_t len, uint8_t out[32]);
mesosphere_onion_class_t mesosphere_onion_class(const char *host);
bool mesosphere_onion_identity(const char *host, char out_id[MESOSPHERE_ONION_ID_BUF]);

/* --- Policy evaluation (zero-allocation) --- */

bool mesosphere_match_domain(const mesosphere_policy_t *policy, const char *host);
const mesosphere_internal_allow_t *mesosphere_match_internal_allow(
    const mesosphere_policy_t *policy, const char *host, uint16_t port);

bool mesosphere_check_ip(const mesosphere_policy_t *policy,
                         const mesosphere_ip_t *ip,
                         bool domain_matched,
                         const mesosphere_cidr_t *platform_deny,
                         size_t platform_deny_count);

bool mesosphere_rule_matches_port(const mesosphere_network_rule_t *rule, uint16_t port);
bool mesosphere_rule_matches_host(const mesosphere_network_rule_t *rule, const char *host);
bool mesosphere_rule_matches(const mesosphere_network_rule_t *rule, const char *host, uint16_t port);

/* Writes the 0-based index of the first matching rule to *out_index (if non-NULL). */
bool mesosphere_match_network_rule(const mesosphere_policy_t *policy,
                                   const char *host,
                                   uint16_t port,
                                   size_t *out_index);

/* Evaluates L4 TCP rule table (default deny, platform floor first). */
bool mesosphere_check_l4(const mesosphere_policy_t *policy, const char *host, uint16_t port);

/* Validates one resolved IP against an allowed L4 rule. */
bool mesosphere_check_l4_address(const mesosphere_policy_t *policy,
                                 const mesosphere_network_rule_t *rule,
                                 const mesosphere_ip_t *ip,
                                 uint16_t port,
                                 const mesosphere_cidr_t *platform_deny,
                                 size_t platform_deny_count);

bool mesosphere_dns_allowed(const mesosphere_policy_t *policy, const char *host);

bool mesosphere_onion_permitted(const mesosphere_policy_t *policy, const char *host, bool tor_enabled);
bool mesosphere_tor_clearnet_permitted(const mesosphere_policy_t *policy,
                                       const char *host,
                                       uint16_t port,
                                       bool tor_enabled);
bool mesosphere_routes_over_tor(const mesosphere_policy_t *policy,
                                const char *host,
                                uint16_t port,
                                bool tor_enabled);

#ifdef __cplusplus
}
#endif

#endif /* MESOSPHERE_H */
