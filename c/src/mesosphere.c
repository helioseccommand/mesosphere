#include "mesosphere.h"

#include <string.h>

#define MAX_DNS_LABEL_LEN ((size_t)63U)
#define HOST_WORK_BUF     ((size_t)512U)

/* RFC 3492 Punycode constants. */
#define PUNY_BASE         36U
#define PUNY_TMIN         1U
#define PUNY_TMAX         26U
#define PUNY_SKEW         38U
#define PUNY_DAMP         700U
#define PUNY_INITIAL_BIAS 72U
#define PUNY_INITIAL_N    128U

/* Sorted in ASCII lexicographical order for binary search. */
static const char *const PLATFORM_RESERVED_HOSTS[] = {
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
};

#define MIN_RESERVED_HOST_LEN ((size_t)4U)
#define MAX_RESERVED_HOST_LEN ((size_t)17U)

static const char *const PLATFORM_NETWORK_NAMES[] = {
    "default",
    "agent-internal",
    "egress-dmz",
    "memory-internal",
    "browser-internal",
};

static bool is_ascii_space(uint8_t c) {
    return c == (uint8_t)' ' || c == (uint8_t)'\t' || c == (uint8_t)'\n' ||
           c == (uint8_t)'\r' || c == (uint8_t)'\v' || c == (uint8_t)'\f';
}

static uint8_t ascii_lower(uint8_t c) {
    if (c >= (uint8_t)'A' && c <= (uint8_t)'Z') {
        return (uint8_t)(c + ((uint8_t)'a' - (uint8_t)'A'));
    }
    return c;
}

static bool is_ascii_digit(uint8_t c) {
    return c >= (uint8_t)'0' && c <= (uint8_t)'9';
}

static bool is_ascii_lower_alnum(uint8_t c) {
    return (c >= (uint8_t)'a' && c <= (uint8_t)'z') || is_ascii_digit(c);
}

static uint32_t read_u32_be(const uint8_t b[4]) {
    return ((uint32_t)b[0] << 24U) | ((uint32_t)b[1] << 16U) |
           ((uint32_t)b[2] << 8U) | (uint32_t)b[3];
}

static uint16_t read_u16_be(const uint8_t *b) {
    return (uint16_t)(((uint16_t)b[0] << 8U) | (uint16_t)b[1]);
}

static uint64_t read_u64_le(const uint8_t *b) {
    return ((uint64_t)b[0]) | ((uint64_t)b[1] << 8U) | ((uint64_t)b[2] << 16U) |
           ((uint64_t)b[3] << 24U) | ((uint64_t)b[4] << 32U) | ((uint64_t)b[5] << 40U) |
           ((uint64_t)b[6] << 48U) | ((uint64_t)b[7] << 56U);
}

static void write_u64_le(uint8_t *b, uint64_t v) {
    b[0] = (uint8_t)(v & 0xffU);
    b[1] = (uint8_t)((v >> 8U) & 0xffU);
    b[2] = (uint8_t)((v >> 16U) & 0xffU);
    b[3] = (uint8_t)((v >> 24U) & 0xffU);
    b[4] = (uint8_t)((v >> 32U) & 0xffU);
    b[5] = (uint8_t)((v >> 40U) & 0xffU);
    b[6] = (uint8_t)((v >> 48U) & 0xffU);
    b[7] = (uint8_t)((v >> 56U) & 0xffU);
}

static bool is_ascii_alnum(uint8_t c) {
    return (c >= (uint8_t)'a' && c <= (uint8_t)'z') ||
           (c >= (uint8_t)'A' && c <= (uint8_t)'Z') || is_ascii_digit(c);
}

static bool is_all_ascii_slice(const char *s, size_t len) {
    for (size_t i = 0U; i < len; i++) {
        if ((uint8_t)s[i] >= 0x80U) {
            return false;
        }
    }
    return true;
}

static void trim_host_slice(const char *s, const char **out_ptr, size_t *out_len) {
    size_t raw_len = strlen(s);
    size_t start = 0U;
    while (start < raw_len && is_ascii_space((uint8_t)s[start])) {
        start++;
    }
    size_t end = raw_len;
    while (end > start && is_ascii_space((uint8_t)s[end - 1U])) {
        end--;
    }
    while (end > start && s[end - 1U] == '.') {
        end--;
    }
    *out_ptr = s + start;
    *out_len = end - start;
}

static bool memeq_ascii_ci(const char *a, const char *b, size_t len) {
    for (size_t i = 0U; i < len; i++) {
        if (ascii_lower((uint8_t)a[i]) != ascii_lower((uint8_t)b[i])) {
            return false;
        }
    }
    return true;
}

static int cmp_lit_vs_slice_ci(const char *lit, const char *s, size_t slen) {
    size_t i = 0U;
    while (lit[i] != '\0' && i < slen) {
        uint8_t ca = (uint8_t)lit[i];
        uint8_t cb = ascii_lower((uint8_t)s[i]);
        if (ca != cb) {
            return ca < cb ? -1 : 1;
        }
        i++;
    }
    if (lit[i] == '\0' && i == slen) {
        return 0;
    }
    return lit[i] == '\0' ? -1 : 1;
}

static bool streq_slice_ci(const char *s, size_t len, const char *lit) {
    size_t llen = strlen(lit);
    return len == llen && memeq_ascii_ci(s, lit, len);
}

static bool match_domain_ascii_ci_slices(const char *pat, size_t plen, const char *host, size_t hlen) {
    if (plen == 0U || hlen == 0U) {
        return false;
    }
    if (plen > 2U && pat[0] == '*' && pat[1] == '.') {
        const char *suffix = pat + 2U;
        size_t slen = plen - 2U;
        if (hlen <= slen + 1U) {
            return false;
        }
        size_t dot_pos = hlen - slen - 1U;
        if (host[dot_pos] != '.') {
            return false;
        }
        return memeq_ascii_ci(&host[dot_pos + 1U], suffix, slen);
    }
    return plen == hlen && memeq_ascii_ci(pat, host, plen);
}

static bool hosts_equal_normalized(const char *a, const char *b) {
    if (a == NULL || b == NULL) {
        return false;
    }
    const char *ap = NULL;
    const char *bp = NULL;
    size_t alen = 0U;
    size_t blen = 0U;
    trim_host_slice(a, &ap, &alen);
    trim_host_slice(b, &bp, &blen);
    if (alen == 0U || blen == 0U) {
        return false;
    }
    if (is_all_ascii_slice(ap, alen) && is_all_ascii_slice(bp, blen)) {
        return alen == blen && memeq_ascii_ci(ap, bp, alen);
    }
    char na[HOST_WORK_BUF];
    char nb[HOST_WORK_BUF];
    size_t nalen = 0U;
    size_t nblen = 0U;
    if (!mesosphere_normalize_host(a, na, sizeof(na), &nalen) ||
        !mesosphere_normalize_host(b, nb, sizeof(nb), &nblen)) {
        return false;
    }
    return nalen > 0U && nalen == nblen && memcmp(na, nb, nalen) == 0;
}

/* --- UTF-8 + RFC 3492 Punycode helpers --- */

static bool decode_utf8_cp(const uint8_t *buf, size_t len, size_t *pos, uint32_t *out_cp) {
    if (*pos >= len) {
        return false;
    }
    uint8_t b0 = buf[*pos];
    if (b0 < 0x80U) {
        *out_cp = (uint32_t)b0;
        *pos += 1U;
        return true;
    }
    if ((b0 & 0xe0U) == 0xc0U) {
        if (len - *pos < 2U) {
            return false;
        }
        uint8_t b1 = buf[*pos + 1U];
        if ((b1 & 0xc0U) != 0x80U) {
            return false;
        }
        uint32_t cp = ((uint32_t)(b0 & 0x1fU) << 6U) | (uint32_t)(b1 & 0x3fU);
        if (cp < 0x80U) {
            return false;
        }
        *out_cp = cp;
        *pos += 2U;
        return true;
    }
    if ((b0 & 0xf0U) == 0xe0U) {
        if (len - *pos < 3U) {
            return false;
        }
        uint8_t b1 = buf[*pos + 1U];
        uint8_t b2 = buf[*pos + 2U];
        if ((b1 & 0xc0U) != 0x80U || (b2 & 0xc0U) != 0x80U) {
            return false;
        }
        uint32_t cp = ((uint32_t)(b0 & 0x0fU) << 12U) |
                      ((uint32_t)(b1 & 0x3fU) << 6U) |
                      (uint32_t)(b2 & 0x3fU);
        if (cp < 0x800U || (cp >= 0xd800U && cp <= 0xdfffU)) {
            return false;
        }
        *out_cp = cp;
        *pos += 3U;
        return true;
    }
    if ((b0 & 0xf8U) == 0xf0U) {
        if (len - *pos < 4U) {
            return false;
        }
        uint8_t b1 = buf[*pos + 1U];
        uint8_t b2 = buf[*pos + 2U];
        uint8_t b3 = buf[*pos + 3U];
        if ((b1 & 0xc0U) != 0x80U || (b2 & 0xc0U) != 0x80U || (b3 & 0xc0U) != 0x80U) {
            return false;
        }
        uint32_t cp = ((uint32_t)(b0 & 0x07U) << 18U) |
                      ((uint32_t)(b1 & 0x3fU) << 12U) |
                      ((uint32_t)(b2 & 0x3fU) << 6U) |
                      (uint32_t)(b3 & 0x3fU);
        if (cp < 0x10000U || cp > 0x10ffffU) {
            return false;
        }
        *out_cp = cp;
        *pos += 4U;
        return true;
    }
    return false;
}

static uint32_t lower_cp(uint32_t cp) {
    if (cp >= (uint32_t)'A' && cp <= (uint32_t)'Z') {
        return cp + 32U;
    }
    /* Latin-1 Supplement uppercase letters (excluding U+00D7 multiplication sign). */
    if ((cp >= 0x00c0U && cp <= 0x00d6U) || (cp >= 0x00d8U && cp <= 0x00deU)) {
        return cp + 32U;
    }
    return cp;
}

static bool is_idna_dot(uint32_t cp) {
    return cp == (uint32_t)'.' || cp == 0x3002U || cp == 0xff0eU || cp == 0xff61U;
}

static bool puny_encode_digit(uint32_t d, char *out_ch) {
    if (d < 26U) {
        *out_ch = (char)((uint8_t)'a' + (uint8_t)d);
        return true;
    }
    if (d < 36U) {
        *out_ch = (char)((uint8_t)'0' + (uint8_t)(d - 26U));
        return true;
    }
    return false;
}

static uint32_t puny_adapt(uint32_t delta, uint32_t num_points, bool first_time) {
    delta = first_time ? (delta / PUNY_DAMP) : (delta / 2U);
    delta += delta / num_points;
    uint32_t k = 0U;
    uint32_t base_minus_tmin = PUNY_BASE - PUNY_TMIN;
    uint32_t threshold = (base_minus_tmin * PUNY_TMAX) / 2U;
    while (delta > threshold) {
        delta /= base_minus_tmin;
        k += PUNY_BASE;
    }
    return k + ((base_minus_tmin + 1U) * delta) / (delta + PUNY_SKEW);
}

static bool puny_encode_label(const uint32_t *cps, size_t cp_len, char *out, size_t out_cap, size_t *out_len) {
    if (cp_len == 0U || cp_len > MAX_DNS_LABEL_LEN) {
        return false;
    }
    /* Reject ASCII controls/whitespace inside non-ASCII label. */
    for (size_t i = 0U; i < cp_len; i++) {
        if (cps[i] <= 0x20U || cps[i] == 0x7fU) {
            return false;
        }
    }
    /* Reject labels already beginning with "xn--" that contain non-ASCII. */
    if (cp_len >= 4U && cps[0] == (uint32_t)'x' && cps[1] == (uint32_t)'n' &&
        cps[2] == (uint32_t)'-' && cps[3] == (uint32_t)'-') {
        return false;
    }
    size_t pos = 0U;
    if (out_cap < 4U) {
        return false;
    }
    out[pos++] = 'x';
    out[pos++] = 'n';
    out[pos++] = '-';
    out[pos++] = '-';

    uint32_t basic = 0U;
    for (size_t i = 0U; i < cp_len; i++) {
        if (cps[i] < 0x80U) {
            if (pos >= out_cap) {
                return false;
            }
            out[pos++] = (char)(uint8_t)cps[i];
            basic++;
        }
    }
    uint32_t handled = basic;
    if (basic > 0U) {
        if (pos >= out_cap) {
            return false;
        }
        out[pos++] = '-';
    }

    uint32_t total = (uint32_t)cp_len;
    uint32_t n = PUNY_INITIAL_N;
    uint32_t delta = 0U;
    uint32_t bias = PUNY_INITIAL_BIAS;

    while (handled < total) {
        uint32_t m = 0xffffffffU;
        for (size_t i = 0U; i < cp_len; i++) {
            if (cps[i] >= n && cps[i] < m) {
                m = cps[i];
            }
        }
        uint32_t step = m - n;
        uint32_t hp1 = handled + 1U;
        if (step > (0xffffffffU - delta) / hp1) {
            return false;
        }
        delta += step * hp1;
        n = m;

        for (size_t i = 0U; i < cp_len; i++) {
            if (cps[i] < n) {
                if (delta == 0xffffffffU) {
                    return false;
                }
                delta++;
            } else if (cps[i] == n) {
                uint32_t q = delta;
                for (uint32_t k = PUNY_BASE;; k += PUNY_BASE) {
                    uint32_t t;
                    if (k <= bias) {
                        t = PUNY_TMIN;
                    } else if (k >= bias + PUNY_TMAX) {
                        t = PUNY_TMAX;
                    } else {
                        t = k - bias;
                    }
                    if (q < t) {
                        break;
                    }
                    char ch = '\0';
                    if (!puny_encode_digit(t + ((q - t) % (PUNY_BASE - t)), &ch)) {
                        return false;
                    }
                    if (pos >= out_cap) {
                        return false;
                    }
                    out[pos++] = ch;
                    q = (q - t) / (PUNY_BASE - t);
                }
                char last_ch = '\0';
                if (!puny_encode_digit(q, &last_ch)) {
                    return false;
                }
                if (pos >= out_cap) {
                    return false;
                }
                out[pos++] = last_ch;
                bias = puny_adapt(delta, hp1, handled == basic);
                delta = 0U;
                handled++;
            }
        }
        if (delta == 0xffffffffU || n == 0xffffffffU) {
            return false;
        }
        delta++;
        n++;
    }
    if (pos > MAX_DNS_LABEL_LEN) {
        return false;
    }
    *out_len = pos;
    return true;
}

static bool try_idna_encode(const uint8_t *src, size_t src_len, char *out, size_t out_cap, size_t *out_len) {
    uint32_t cps[256];
    size_t cp_count = 0U;
    size_t pos = 0U;
    while (pos < src_len) {
        uint32_t cp = 0U;
        if (!decode_utf8_cp(src, src_len, &pos, &cp)) {
            return false;
        }
        if (cp_count >= 256U) {
            return false;
        }
        cps[cp_count++] = lower_cp(cp);
    }
    while (cp_count > 0U && is_idna_dot(cps[cp_count - 1U])) {
        cp_count--;
    }
    if (cp_count == 0U) {
        return false;
    }

    size_t wpos = 0U;
    size_t lstart = 0U;
    bool first_label = true;
    for (size_t i = 0U; i <= cp_count; i++) {
        if (i < cp_count && !is_idna_dot(cps[i])) {
            continue;
        }
        size_t llen = i - lstart;
        if (llen == 0U) {
            return false;
        }
        if (!first_label) {
            if (wpos >= out_cap) {
                return false;
            }
            out[wpos++] = '.';
        }
        first_label = false;

        bool label_ascii = true;
        for (size_t j = 0U; j < llen; j++) {
            if (cps[lstart + j] >= 0x80U) {
                label_ascii = false;
                break;
            }
        }
        if (label_ascii) {
            if (llen > MAX_DNS_LABEL_LEN || wpos + llen > out_cap) {
                return false;
            }
            for (size_t j = 0U; j < llen; j++) {
                out[wpos++] = (char)(uint8_t)cps[lstart + j];
            }
        } else {
            char encoded[MAX_DNS_LABEL_LEN];
            size_t enc_len = 0U;
            if (!puny_encode_label(&cps[lstart], llen, encoded, sizeof(encoded), &enc_len)) {
                return false;
            }
            if (wpos + enc_len > out_cap) {
                return false;
            }
            memcpy(&out[wpos], encoded, enc_len);
            wpos += enc_len;
        }
        lstart = i + 1U;
    }
    *out_len = wpos;
    return true;
}

bool mesosphere_normalize_host(const char *host, char *out, size_t out_cap, size_t *out_len) {
    if (host == NULL || out == NULL || out_cap == 0U) {
        return false;
    }
    size_t raw_len = strlen(host);
    size_t start = 0U;
    while (start < raw_len && is_ascii_space((uint8_t)host[start])) {
        start++;
    }
    size_t end = raw_len;
    while (end > start && is_ascii_space((uint8_t)host[end - 1U])) {
        end--;
    }
    while (end > start && host[end - 1U] == '.') {
        end--;
    }
    size_t len = end - start;
    if (len == 0U) {
        out[0] = '\0';
        if (out_len != NULL) {
            *out_len = 0U;
        }
        return true;
    }

    const uint8_t *bytes = (const uint8_t *)(host + start);
    bool all_ascii = true;
    for (size_t i = 0U; i < len; i++) {
        if (bytes[i] >= 0x80U) {
            all_ascii = false;
            break;
        }
    }
    if (all_ascii) {
        if (len >= out_cap) {
            return false;
        }
        for (size_t i = 0U; i < len; i++) {
            out[i] = (char)ascii_lower(bytes[i]);
        }
        out[len] = '\0';
        if (out_len != NULL) {
            *out_len = len;
        }
        return true;
    }

    size_t enc_len = 0U;
    if (try_idna_encode(bytes, len, out, out_cap - 1U, &enc_len)) {
        out[enc_len] = '\0';
        if (out_len != NULL) {
            *out_len = enc_len;
        }
        return true;
    }

    /* Fallback: copy ASCII-lowercased bytes verbatim so matching fails closed. */
    if (len >= out_cap) {
        return false;
    }
    for (size_t i = 0U; i < len; i++) {
        out[i] = (char)ascii_lower(bytes[i]);
    }
    out[len] = '\0';
    if (out_len != NULL) {
        *out_len = len;
    }
    return true;
}

bool mesosphere_is_valid_hostname(const char *host) {
    if (host == NULL || host[0] == '\0') {
        return false;
    }
    size_t len = strlen(host);
    size_t lstart = 0U;
    for (size_t i = 0U; i <= len; i++) {
        if (i < len && host[i] != '.') {
            continue;
        }
        size_t llen = i - lstart;
        if (llen == 0U || llen > MAX_DNS_LABEL_LEN) {
            return false;
        }
        uint8_t first = (uint8_t)host[lstart];
        uint8_t last = (uint8_t)host[i - 1U];
        if (!is_ascii_lower_alnum(first) || !is_ascii_lower_alnum(last)) {
            return false;
        }
        for (size_t j = lstart; j < i; j++) {
            uint8_t c = (uint8_t)host[j];
            if (!is_ascii_lower_alnum(c) && c != (uint8_t)'-') {
                return false;
            }
        }
        lstart = i + 1U;
    }
    return true;
}

bool mesosphere_match_domain_pattern(const char *pattern, const char *host) {
    if (pattern == NULL || host == NULL) {
        return false;
    }
    const char *pp = NULL;
    const char *hp = NULL;
    size_t plen = 0U;
    size_t hlen = 0U;
    trim_host_slice(pattern, &pp, &plen);
    trim_host_slice(host, &hp, &hlen);
    if (plen == 0U || hlen == 0U) {
        return false;
    }
    if (is_all_ascii_slice(pp, plen) && is_all_ascii_slice(hp, hlen)) {
        return match_domain_ascii_ci_slices(pp, plen, hp, hlen);
    }
    char npat[HOST_WORK_BUF];
    char nhost[HOST_WORK_BUF];
    size_t nplen = 0U;
    size_t nhlen = 0U;
    if (!mesosphere_normalize_host(pattern, npat, sizeof(npat), &nplen) ||
        !mesosphere_normalize_host(host, nhost, sizeof(nhost), &nhlen)) {
        return false;
    }
    return match_domain_ascii_ci_slices(npat, nplen, nhost, nhlen);
}

static bool is_reserved_service_slice_ci(const char *s, size_t len) {
    if (len < MIN_RESERVED_HOST_LEN || len > MAX_RESERVED_HOST_LEN) {
        return false;
    }
    size_t lo = 0U;
    size_t hi = sizeof(PLATFORM_RESERVED_HOSTS) / sizeof(PLATFORM_RESERVED_HOSTS[0]);
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2U;
        int cmp = cmp_lit_vs_slice_ci(PLATFORM_RESERVED_HOSTS[mid], s, len);
        if (cmp == 0) {
            return true;
        }
        if (cmp < 0) {
            lo = mid + 1U;
        } else {
            hi = mid;
        }
    }
    return false;
}

static bool is_platform_network_slice_ci(const char *s, size_t len) {
    size_t count = sizeof(PLATFORM_NETWORK_NAMES) / sizeof(PLATFORM_NETWORK_NAMES[0]);
    for (size_t i = 0U; i < count; i++) {
        if (streq_slice_ci(s, len, PLATFORM_NETWORK_NAMES[i])) {
            return true;
        }
    }
    return false;
}

bool mesosphere_platform_reserved_host(const char *host) {
    if (host == NULL) {
        return false;
    }
    const char *raw = NULL;
    size_t len = 0U;
    trim_host_slice(host, &raw, &len);
    if (len < MIN_RESERVED_HOST_LEN) {
        return false;
    }
    if (is_reserved_service_slice_ci(raw, len)) {
        return true;
    }

    const char *first_dot = (const char *)memchr(raw, '.', len);
    if (first_dot != NULL) {
        size_t first_len = (size_t)(first_dot - raw);
        const char *second = first_dot + 1U;
        size_t second_len = len - first_len - 1U;
        if (memchr(second, '.', second_len) != NULL) {
            return false;
        }
        return is_reserved_service_slice_ci(raw, first_len) &&
               is_platform_network_slice_ci(second, second_len);
    }

    /* Single label: <project>-<service>-<digits> */
    const char *first_dash = (const char *)memchr(raw, '-', len);
    if (first_dash == NULL || first_dash == raw) {
        return false;
    }
    const char *last_dash = NULL;
    for (size_t i = len; i > 0U; i--) {
        if (raw[i - 1U] == '-') {
            last_dash = &raw[i - 1U];
            break;
        }
    }
    if (last_dash == NULL || last_dash <= first_dash) {
        return false;
    }
    const char *ordinal = last_dash + 1U;
    size_t ord_len = (size_t)((raw + len) - ordinal);
    if (ord_len == 0U) {
        return false;
    }
    for (size_t i = 0U; i < ord_len; i++) {
        if (!is_ascii_digit((uint8_t)ordinal[i])) {
            return false;
        }
    }
    const char *svc = first_dash + 1U;
    size_t svc_len = (size_t)(last_dash - svc);
    return is_reserved_service_slice_ci(svc, svc_len);
}

/* --- Strict IPv4 & IPv6 parsing (no octal, no hex IPv4, no zone index) --- */

static bool parse_ipv4_slice(const char *s, size_t len, uint8_t out[4]) {
    if (len == 0U || len > 15U) {
        return false;
    }
    size_t pos = 0U;
    for (size_t oct = 0U; oct < 4U; oct++) {
        if (pos >= len) {
            return false;
        }
        size_t dstart = pos;
        uint32_t val = 0U;
        while (pos < len && is_ascii_digit((uint8_t)s[pos])) {
            val = val * 10U + (uint32_t)((uint8_t)s[pos] - (uint8_t)'0');
            if (val > 255U) {
                return false;
            }
            pos++;
        }
        size_t dlen = pos - dstart;
        if (dlen == 0U || (dlen > 1U && s[dstart] == '0')) {
            return false;
        }
        out[oct] = (uint8_t)val;
        if (oct < 3U) {
            if (pos >= len || s[pos] != '.') {
                return false;
            }
            pos++;
        }
    }
    return pos == len;
}

static bool hex_val(uint8_t c, uint16_t *out) {
    if (c >= (uint8_t)'0' && c <= (uint8_t)'9') {
        *out = (uint16_t)(c - (uint8_t)'0');
        return true;
    }
    if (c >= (uint8_t)'a' && c <= (uint8_t)'f') {
        *out = (uint16_t)(c - (uint8_t)'a' + 10U);
        return true;
    }
    if (c >= (uint8_t)'A' && c <= (uint8_t)'F') {
        *out = (uint16_t)(c - (uint8_t)'A' + 10U);
        return true;
    }
    return false;
}

static bool parse_ipv6_slice(const char *s, size_t len, uint8_t out[16]) {
    if (len < 2U || len > 45U) {
        return false;
    }
    uint16_t head[8];
    uint16_t tail[8];
    size_t head_len = 0U;
    size_t tail_len = 0U;
    bool seen_dc = false;
    size_t pos = 0U;

    if (s[0] == ':') {
        if (s[1] != ':') {
            return false;
        }
        seen_dc = true;
        pos = 2U;
        if (pos == len) {
            memset(out, 0, 16U);
            return true;
        }
    }

    while (pos < len) {
        size_t gstart = pos;
        uint16_t val = 0U;
        size_t digits = 0U;
        while (pos < len) {
            uint16_t d = 0U;
            if (!hex_val((uint8_t)s[pos], &d)) {
                break;
            }
            if (digits >= 4U) {
                return false;
            }
            val = (uint16_t)((val << 4U) | d);
            digits++;
            pos++;
        }

        if (pos < len && s[pos] == '.') {
            /* Dotted IPv4 tail. */
            uint8_t v4[4];
            if (!parse_ipv4_slice(s + gstart, len - gstart, v4)) {
                return false;
            }
            uint16_t hi = (uint16_t)(((uint16_t)v4[0] << 8U) | (uint16_t)v4[1]);
            uint16_t lo = (uint16_t)(((uint16_t)v4[2] << 8U) | (uint16_t)v4[3]);
            if (seen_dc) {
                if (head_len + tail_len + 2U > 7U) {
                    return false;
                }
                tail[tail_len++] = hi;
                tail[tail_len++] = lo;
            } else {
                if (head_len + 2U > 8U) {
                    return false;
                }
                head[head_len++] = hi;
                head[head_len++] = lo;
            }
            pos = len;
            break;
        }

        if (digits == 0U) {
            return false;
        }
        if (seen_dc) {
            if (head_len + tail_len >= 7U) {
                return false;
            }
            tail[tail_len++] = val;
        } else {
            if (head_len >= 8U) {
                return false;
            }
            head[head_len++] = val;
        }

        if (pos == len) {
            break;
        }
        if (s[pos] != ':') {
            return false;
        }
        pos++;
        if (pos == len) {
            return false;
        }
        if (s[pos] == ':') {
            if (seen_dc) {
                return false;
            }
            seen_dc = true;
            pos++;
            if (pos == len) {
                break;
            }
        }
    }

    if (!seen_dc && head_len != 8U) {
        return false;
    }
    if (seen_dc && head_len + tail_len >= 8U) {
        return false;
    }

    memset(out, 0, 16U);
    for (size_t i = 0U; i < head_len; i++) {
        out[i * 2U] = (uint8_t)(head[i] >> 8U);
        out[i * 2U + 1U] = (uint8_t)(head[i] & 0xffU);
    }
    size_t tail_start = 8U - tail_len;
    for (size_t i = 0U; i < tail_len; i++) {
        size_t idx = (tail_start + i) * 2U;
        out[idx] = (uint8_t)(tail[i] >> 8U);
        out[idx + 1U] = (uint8_t)(tail[i] & 0xffU);
    }
    return true;
}

static bool parse_ip_slice(const char *s, size_t len, mesosphere_ip_t *out) {
    memset(out, 0, sizeof(*out));
    if (memchr(s, ':', len) != NULL) {
        if (!parse_ipv6_slice(s, len, out->bytes)) {
            return false;
        }
        out->family = MESOSPHERE_AF_INET6;
        return true;
    }
    if (parse_ipv4_slice(s, len, out->bytes)) {
        out->family = MESOSPHERE_AF_INET;
        return true;
    }
    return false;
}

bool mesosphere_ip_parse(const char *str, mesosphere_ip_t *out) {
    if (str == NULL || out == NULL) {
        return false;
    }
    size_t len = strlen(str);
    size_t start = 0U;
    while (start < len && is_ascii_space((uint8_t)str[start])) {
        start++;
    }
    size_t end = len;
    while (end > start && is_ascii_space((uint8_t)str[end - 1U])) {
        end--;
    }
    return parse_ip_slice(str + start, end - start, out);
}

static void mask_bytes(uint8_t *bytes, size_t byte_len, uint8_t prefix) {
    size_t full = (size_t)(prefix / 8U);
    uint8_t rem = (uint8_t)(prefix % 8U);
    if (full < byte_len && rem > 0U) {
        uint8_t mask = (uint8_t)(0xffU << (8U - rem));
        bytes[full] = (uint8_t)(bytes[full] & mask);
        full++;
    }
    for (size_t i = full; i < byte_len; i++) {
        bytes[i] = 0U;
    }
}

static bool prefix_match(const uint8_t *a, const uint8_t *b, uint8_t prefix) {
    size_t full = (size_t)(prefix / 8U);
    uint8_t rem = (uint8_t)(prefix % 8U);
    if (full > 0U && memcmp(a, b, full) != 0) {
        return false;
    }
    if (rem > 0U) {
        uint8_t mask = (uint8_t)(0xffU << (8U - rem));
        return (a[full] & mask) == (b[full] & mask);
    }
    return true;
}

bool mesosphere_cidr_parse(const char *str, mesosphere_cidr_t *out) {
    if (str == NULL || out == NULL) {
        return false;
    }
    size_t len = strlen(str);
    size_t start = 0U;
    while (start < len && is_ascii_space((uint8_t)str[start])) {
        start++;
    }
    size_t end = len;
    while (end > start && is_ascii_space((uint8_t)str[end - 1U])) {
        end--;
    }
    if (end <= start) {
        return false;
    }
    const char *s = str + start;
    size_t slen = end - start;
    const char *slash = (const char *)memchr(s, '/', slen);

    size_t ip_len = slash != NULL ? (size_t)(slash - s) : slen;
    while (ip_len > 0U && is_ascii_space((uint8_t)s[ip_len - 1U])) {
        ip_len--;
    }
    mesosphere_ip_t ip;
    if (!parse_ip_slice(s, ip_len, &ip)) {
        return false;
    }
    uint8_t max_prefix = ip.family == MESOSPHERE_AF_INET ? 32U : 128U;
    uint8_t prefix = max_prefix;
    if (slash != NULL) {
        const char *p = slash + 1U;
        size_t plen = (size_t)((s + slen) - p);
        while (plen > 0U && is_ascii_space((uint8_t)*p)) {
            p++;
            plen--;
        }
        if (plen == 0U || plen > 3U) {
            return false;
        }
        uint32_t val = 0U;
        for (size_t i = 0U; i < plen; i++) {
            if (!is_ascii_digit((uint8_t)p[i])) {
                return false;
            }
            val = val * 10U + (uint32_t)((uint8_t)p[i] - (uint8_t)'0');
        }
        if (val > (uint32_t)max_prefix) {
            return false;
        }
        prefix = (uint8_t)val;
    }
    memset(out, 0, sizeof(*out));
    out->family = ip.family;
    out->prefix = prefix;
    size_t blen = ip.family == MESOSPHERE_AF_INET ? 4U : 16U;
    memcpy(out->bytes, ip.bytes, blen);
    mask_bytes(out->bytes, blen, prefix);
    return true;
}

bool mesosphere_cidr_contains(const mesosphere_cidr_t *cidr, const mesosphere_ip_t *ip) {
    if (cidr == NULL || ip == NULL || cidr->family != ip->family) {
        return false;
    }
    if (cidr->family != MESOSPHERE_AF_INET && cidr->family != MESOSPHERE_AF_INET6) {
        return false;
    }
    uint8_t max_p = cidr->family == MESOSPHERE_AF_INET ? 32U : 128U;
    if (cidr->prefix > max_p) {
        return false;
    }
    return prefix_match(cidr->bytes, ip->bytes, cidr->prefix);
}

bool mesosphere_embedded_ipv4(const uint8_t ip6[16], uint8_t out_ip4[4]) {
    if (ip6 == NULL || out_ip4 == NULL) {
        return false;
    }
    bool first10_zero = true;
    for (size_t i = 0U; i < 10U; i++) {
        if (ip6[i] != 0U) {
            first10_zero = false;
            break;
        }
    }
    /* ::ffff:0:0/96 IPv4-mapped */
    if (first10_zero && ip6[10] == 0xffU && ip6[11] == 0xffU) {
        memcpy(out_ip4, &ip6[12], 4U);
        return true;
    }
    /* ::/96 IPv4-compatible (excluding :: and ::1) */
    if (first10_zero && ip6[10] == 0U && ip6[11] == 0U) {
        if (!(ip6[12] == 0U && ip6[13] == 0U && ip6[14] == 0U && ip6[15] <= 1U)) {
            memcpy(out_ip4, &ip6[12], 4U);
            return true;
        }
        return false;
    }
    /* 2002::/16 6to4 */
    if (ip6[0] == 0x20U && ip6[1] == 0x02U) {
        memcpy(out_ip4, &ip6[2], 4U);
        return true;
    }
    /* 2001::/32 Teredo (RFC 4380): client IPv4 is bitwise inverse of last 4 bytes */
    if (ip6[0] == 0x20U && ip6[1] == 0x01U && ip6[2] == 0x00U && ip6[3] == 0x00U) {
        out_ip4[0] = (uint8_t)(~ip6[12]);
        out_ip4[1] = (uint8_t)(~ip6[13]);
        out_ip4[2] = (uint8_t)(~ip6[14]);
        out_ip4[3] = (uint8_t)(~ip6[15]);
        return true;
    }
    /* 64:ff9b::/96 NAT64 well-known */
    if (ip6[0] == 0x00U && ip6[1] == 0x64U && ip6[2] == 0xffU && ip6[3] == 0x9bU) {
        bool mid_zero = true;
        for (size_t i = 4U; i < 12U; i++) {
            if (ip6[i] != 0U) {
                mid_zero = false;
                break;
            }
        }
        if (mid_zero) {
            memcpy(out_ip4, &ip6[12], 4U);
            return true;
        }
        /* 64:ff9b:1::/48 NAT64 local-use (low 32 bits; whole prefix is hard-denied) */
        if (ip6[4] == 0x00U && ip6[5] == 0x01U) {
            memcpy(out_ip4, &ip6[12], 4U);
            return true;
        }
    }
    return false;
}

bool mesosphere_cidr_contains_canonical(const mesosphere_cidr_t *cidr, const mesosphere_ip_t *ip) {
    if (mesosphere_cidr_contains(cidr, ip)) {
        return true;
    }
    if (cidr != NULL && ip != NULL &&
        cidr->family == MESOSPHERE_AF_INET && ip->family == MESOSPHERE_AF_INET6) {
        mesosphere_ip_t emb;
        memset(&emb, 0, sizeof(emb));
        emb.family = MESOSPHERE_AF_INET;
        if (mesosphere_embedded_ipv4(ip->bytes, emb.bytes)) {
            return mesosphere_cidr_contains(cidr, &emb);
        }
    }
    return false;
}

bool mesosphere_cidr_overlaps(const mesosphere_cidr_t *a, const mesosphere_cidr_t *b) {
    if (a == NULL || b == NULL || a->family != b->family) {
        return false;
    }
    if (a->family != MESOSPHERE_AF_INET && a->family != MESOSPHERE_AF_INET6) {
        return false;
    }
    uint8_t max_p = a->family == MESOSPHERE_AF_INET ? 32U : 128U;
    if (a->prefix > max_p || b->prefix > max_p) {
        return false;
    }
    uint8_t min_p = a->prefix < b->prefix ? a->prefix : b->prefix;
    return prefix_match(a->bytes, b->bytes, min_p);
}

bool mesosphere_cidr_subnet_of(const mesosphere_cidr_t *sub, const mesosphere_cidr_t *sup) {
    if (sub == NULL || sup == NULL || sub->family != sup->family) {
        return false;
    }
    if (sub->family != MESOSPHERE_AF_INET && sub->family != MESOSPHERE_AF_INET6) {
        return false;
    }
    uint8_t max_p = sub->family == MESOSPHERE_AF_INET ? 32U : 128U;
    if (sub->prefix > max_p || sup->prefix > max_p) {
        return false;
    }
    return sub->prefix >= sup->prefix && prefix_match(sub->bytes, sup->bytes, sup->prefix);
}

static const mesosphere_cidr_t EMBEDDED_PREFIXES[6] = {
    {MESOSPHERE_AF_INET6, 96U, {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xffU, 0xffU, 0, 0, 0, 0}},
    {MESOSPHERE_AF_INET6, 96U, {0}},
    {MESOSPHERE_AF_INET6, 16U, {0x20U, 0x02U, 0}},
    {MESOSPHERE_AF_INET6, 32U, {0x20U, 0x01U, 0x00U, 0x00U, 0}},
    {MESOSPHERE_AF_INET6, 96U, {0x00U, 0x64U, 0xffU, 0x9bU, 0}},
    {MESOSPHERE_AF_INET6, 48U, {0x00U, 0x64U, 0xffU, 0x9bU, 0x00U, 0x01U, 0}},
};

bool mesosphere_embeds_ipv4_space(const mesosphere_cidr_t *cidr) {
    if (cidr == NULL || cidr->family != MESOSPHERE_AF_INET6) {
        return false;
    }
    for (size_t i = 0U; i < 6U; i++) {
        if (mesosphere_cidr_overlaps(cidr, &EMBEDDED_PREFIXES[i])) {
            return true;
        }
    }
    return false;
}

static bool unwrap_v4_for_range(const uint8_t ip6[16], uint8_t out[4]) {
    if (mesosphere_embedded_ipv4(ip6, out)) {
        return true;
    }
    bool first12_zero = true;
    for (size_t i = 0U; i < 12U; i++) {
        if (ip6[i] != 0U) {
            first12_zero = false;
            break;
        }
    }
    if (first12_zero) {
        memcpy(out, &ip6[12], 4U);
        return true;
    }
    return false;
}

bool mesosphere_embedded_v4_range(const mesosphere_cidr_t *cidr, mesosphere_cidr_t *out) {
    if (cidr == NULL || out == NULL || cidr->family != MESOSPHERE_AF_INET6) {
        return false;
    }
    for (size_t i = 0U; i < 6U; i++) {
        if (!mesosphere_cidr_subnet_of(cidr, &EMBEDDED_PREFIXES[i])) {
            continue;
        }
        memset(out, 0, sizeof(*out));
        out->family = MESOSPHERE_AF_INET;
        if (EMBEDDED_PREFIXES[i].prefix == 48U) {
            out->prefix = 0U;
            return true;
        }
        uint8_t first_v6[16];
        uint8_t last_v6[16];
        memcpy(first_v6, cidr->bytes, 16U);
        mask_bytes(first_v6, 16U, cidr->prefix);
        memcpy(last_v6, first_v6, 16U);
        size_t full = (size_t)(cidr->prefix / 8U);
        uint8_t rem = (uint8_t)(cidr->prefix % 8U);
        if (full < 16U && rem > 0U) {
            uint8_t host_mask = (uint8_t)(0xffU >> rem);
            last_v6[full] = (uint8_t)(last_v6[full] | host_mask);
            full++;
        }
        for (size_t j = full; j < 16U; j++) {
            last_v6[j] = 0xffU;
        }

        uint8_t f4[4];
        uint8_t l4[4];
        if (!unwrap_v4_for_range(first_v6, f4) || !unwrap_v4_for_range(last_v6, l4)) {
            return false;
        }
        uint32_t a = read_u32_be(f4);
        uint32_t b = read_u32_be(l4);
        uint32_t lo = a <= b ? a : b;
        uint32_t hi = a <= b ? b : a;
        if (lo == hi) {
            out->prefix = 32U;
            out->bytes[0] = (uint8_t)(lo >> 24U);
            out->bytes[1] = (uint8_t)((lo >> 16U) & 0xffU);
            out->bytes[2] = (uint8_t)((lo >> 8U) & 0xffU);
            out->bytes[3] = (uint8_t)(lo & 0xffU);
            return true;
        }
        uint32_t diff = lo ^ hi;
        uint32_t host_bits = 0U;
        while (diff != 0U) {
            diff >>= 1U;
            host_bits++;
        }
        if (host_bits == 32U) {
            out->prefix = 0U;
            return true;
        }
        uint8_t prefix = (uint8_t)(32U - host_bits);
        uint32_t mask = 0xffffffffU << host_bits;
        if ((lo & mask) == lo && hi == (lo | ~mask)) {
            out->prefix = prefix;
            out->bytes[0] = (uint8_t)(lo >> 24U);
            out->bytes[1] = (uint8_t)((lo >> 16U) & 0xffU);
            out->bytes[2] = (uint8_t)((lo >> 8U) & 0xffU);
            out->bytes[3] = (uint8_t)(lo & 0xffU);
            return true;
        }
        out->prefix = 0U;
        return true;
    }
    return false;
}

bool mesosphere_is_global_ipv4(const uint8_t ip4[4]) {
    if (ip4 == NULL) {
        return false;
    }
    uint8_t a = ip4[0];
    uint8_t b = ip4[1];
    uint8_t c = ip4[2];
    uint8_t d = ip4[3];
    if (a == 0U || a == 10U || a == 127U) {
        return false;
    }
    if (a == 100U && (b & 0xc0U) == 64U) {
        return false;
    }
    if (a == 169U && b == 254U) {
        return false;
    }
    if (a == 172U && (b & 0xf0U) == 16U) {
        return false;
    }
    if (a == 192U && b == 0U && c == 0U) {
        return d == 9U || d == 10U;
    }
    if ((a == 192U && b == 0U && c == 2U) || (a == 192U && b == 168U)) {
        return false;
    }
    if ((a == 198U && (b == 18U || b == 19U)) || (a == 198U && b == 51U && c == 100U)) {
        return false;
    }
    if (a == 203U && b == 0U && c == 113U) {
        return false;
    }
    return a < 224U;
}

bool mesosphere_is_global_ipv6(const uint8_t ip6[16]) {
    if (ip6 == NULL) {
        return false;
    }
    uint16_t s0 = read_u16_be(&ip6[0]);
    uint16_t s1 = read_u16_be(&ip6[2]);
    uint16_t s2 = read_u16_be(&ip6[4]);
    uint16_t s3 = read_u16_be(&ip6[6]);
    uint16_t s4 = read_u16_be(&ip6[8]);
    uint16_t s5 = read_u16_be(&ip6[10]);
    uint16_t s6 = read_u16_be(&ip6[12]);
    uint16_t s7 = read_u16_be(&ip6[14]);

    if (s0 == 0U && s1 == 0U && s2 == 0U && s3 == 0U && s4 == 0U && s5 == 0U && s6 == 0U && s7 <= 1U) {
        return false;
    }
    if (s0 == 0U && s1 == 0U && s2 == 0U && s3 == 0U && s4 == 0U && s5 == 0xffffU) {
        return mesosphere_is_global_ipv4(&ip6[12]);
    }
    if (s0 == 0x0064U && s1 == 0xff9bU && s2 == 0x0001U) {
        return false;
    }
    if (s0 == 0x0100U && s1 == 0U && s2 == 0U && s3 == 0U) {
        return false;
    }
    if (s0 == 0x2001U && s1 < 0x0200U) {
        if (s1 == 1U && s2 == 0U && s3 == 0U && s4 == 0U && s5 == 0U && s6 == 0U && (s7 == 1U || s7 == 2U)) {
            return true;
        }
        if (s1 == 3U || (s1 == 4U && s2 == 0x0112U)) {
            return true;
        }
        if ((s1 & 0xfff0U) == 0x0020U || (s1 & 0xfff0U) == 0x0030U) {
            return true;
        }
        return false;
    }
    if ((s0 == 0x2001U && s1 == 0x0db8U) || s0 == 0x2002U ||
        (s0 == 0x3fffU && s1 < 0x1000U) || s0 == 0x5f00U) {
        return false;
    }
    if ((s0 & 0xfe00U) == 0xfc00U || (s0 & 0xffc0U) == 0xfe80U ||
        (s0 & 0xffc0U) == 0xfec0U || (s0 & 0xff00U) == 0xff00U) {
        return false;
    }
    return true;
}

bool mesosphere_is_global_ip(const mesosphere_ip_t *ip) {
    if (ip == NULL) {
        return false;
    }
    if (ip->family == MESOSPHERE_AF_INET) {
        return mesosphere_is_global_ipv4(ip->bytes);
    }
    if (ip->family == MESOSPHERE_AF_INET6) {
        return mesosphere_is_global_ipv6(ip->bytes);
    }
    return false;
}

bool mesosphere_hard_denied_ipv4(const uint8_t ip4[4]) {
    if (ip4 == NULL) {
        return true;
    }
    /* 127.0.0.0/8 loopback */
    if (ip4[0] == 127U) {
        return true;
    }
    /* 169.254.0.0/16 link-local (includes 169.254.169.254 metadata) */
    if (ip4[0] == 169U && ip4[1] == 254U) {
        return true;
    }
    /* 0.0.0.0/32 unspecified */
    if (ip4[0] == 0U && ip4[1] == 0U && ip4[2] == 0U && ip4[3] == 0U) {
        return true;
    }
    return false;
}

bool mesosphere_hard_denied_ipv6(const uint8_t ip6[16]) {
    if (ip6 == NULL) {
        return true;
    }
    bool first12_zero = true;
    for (size_t i = 0U; i < 12U; i++) {
        if (ip6[i] != 0U) {
            first12_zero = false;
            break;
        }
    }
    /* :: and ::1 */
    if (first12_zero && ip6[12] == 0U && ip6[13] == 0U && ip6[14] == 0U && ip6[15] <= 1U) {
        return true;
    }
    /* fe80::/10 link-local */
    if (ip6[0] == 0xfeU && (ip6[1] & 0xc0U) == 0x80U) {
        return true;
    }
    /* 64:ff9b:1::/48 (RFC 8215 local-use NAT64): deny entire prefix */
    if (ip6[0] == 0x00U && ip6[1] == 0x64U && ip6[2] == 0xffU && ip6[3] == 0x9bU &&
        ip6[4] == 0x00U && ip6[5] == 0x01U) {
        return true;
    }
    uint8_t v4[4];
    if (mesosphere_embedded_ipv4(ip6, v4)) {
        return mesosphere_hard_denied_ipv4(v4);
    }
    return false;
}

bool mesosphere_hard_denied_ip(const mesosphere_ip_t *ip) {
    if (ip == NULL) {
        return true;
    }
    if (ip->family == MESOSPHERE_AF_INET) {
        return mesosphere_hard_denied_ipv4(ip->bytes);
    }
    if (ip->family == MESOSPHERE_AF_INET6) {
        return mesosphere_hard_denied_ipv6(ip->bytes);
    }
    return true;
}

bool mesosphere_hard_denied_str(const char *ip_str) {
    mesosphere_ip_t ip;
    if (!mesosphere_ip_parse(ip_str, &ip)) {
        return true;
    }
    return mesosphere_hard_denied_ip(&ip);
}

static const mesosphere_cidr_t HARD_DENY_CIDRS[9] = {
    {MESOSPHERE_AF_INET, 16U, {169U, 254U, 0U, 0U}},
    {MESOSPHERE_AF_INET, 8U, {127U, 0U, 0U, 0U}},
    {MESOSPHERE_AF_INET, 32U, {0U, 0U, 0U, 0U}},
    {MESOSPHERE_AF_INET6, 128U, {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1U}},
    {MESOSPHERE_AF_INET6, 128U, {0}},
    {MESOSPHERE_AF_INET6, 10U, {0xfeU, 0x80U, 0}},
    {MESOSPHERE_AF_INET6, 104U, {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xffU, 0xffU, 127U, 0, 0, 0}},
    {MESOSPHERE_AF_INET6, 112U, {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xffU, 0xffU, 169U, 254U, 0, 0}},
    {MESOSPHERE_AF_INET6, 48U, {0x00U, 0x64U, 0xffU, 0x9bU, 0x00U, 0x01U, 0}},
};

bool mesosphere_hard_denied_cidr(const mesosphere_cidr_t *cidr) {
    if (cidr == NULL) {
        return false;
    }
    for (size_t i = 0U; i < 9U; i++) {
        if (mesosphere_cidr_overlaps(cidr, &HARD_DENY_CIDRS[i])) {
            return true;
        }
    }
    mesosphere_cidr_t emb;
    if (mesosphere_embedded_v4_range(cidr, &emb)) {
        for (size_t i = 0U; i < 3U; i++) {
            if (mesosphere_cidr_overlaps(&emb, &HARD_DENY_CIDRS[i])) {
                return true;
            }
        }
    }
    return false;
}

static const mesosphere_cidr_t GRANTABLE_INTERNAL_CIDRS[4] = {
    {MESOSPHERE_AF_INET, 8U, {10U, 0U, 0U, 0U}},
    {MESOSPHERE_AF_INET, 12U, {172U, 16U, 0U, 0U}},
    {MESOSPHERE_AF_INET, 16U, {192U, 168U, 0U, 0U}},
    {MESOSPHERE_AF_INET6, 7U, {0xfcU, 0U, 0}},
};

bool mesosphere_is_grantable_internal_cidr(const mesosphere_cidr_t *cidr) {
    if (cidr == NULL) {
        return false;
    }
    for (size_t i = 0U; i < 4U; i++) {
        if (mesosphere_cidr_subnet_of(cidr, &GRANTABLE_INTERNAL_CIDRS[i])) {
            return true;
        }
    }
    return false;
}

bool mesosphere_platform_reserved_address(const mesosphere_ip_t *ip,
                                          const mesosphere_cidr_t *deny_cidrs,
                                          size_t deny_count) {
    if (ip == NULL || deny_cidrs == NULL || deny_count == 0U) {
        return false;
    }
    for (size_t i = 0U; i < deny_count; i++) {
        if (mesosphere_cidr_contains_canonical(&deny_cidrs[i], ip)) {
            return true;
        }
    }
    return false;
}

bool mesosphere_platform_reserved_cidr(const mesosphere_cidr_t *cidr,
                                       const mesosphere_cidr_t *deny_cidrs,
                                       size_t deny_count) {
    if (cidr == NULL || deny_cidrs == NULL || deny_count == 0U) {
        return false;
    }
    for (size_t i = 0U; i < deny_count; i++) {
        if (mesosphere_cidr_overlaps(cidr, &deny_cidrs[i])) {
            return true;
        }
    }
    mesosphere_cidr_t emb;
    if (mesosphere_embedded_v4_range(cidr, &emb)) {
        for (size_t i = 0U; i < deny_count; i++) {
            if (mesosphere_cidr_overlaps(&emb, &deny_cidrs[i])) {
                return true;
            }
        }
    }
    return false;
}

/* --- Pure C11 FIPS 202 SHA3-256 & Tor v3 onion validation --- */

static uint64_t rotl64(uint64_t x, uint32_t n) {
    return (x << n) | (x >> (64U - n));
}

static void keccak_f1600(uint64_t a[25]) {
    static const uint64_t rc[24] = {
        0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
        0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
        0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
        0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
        0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
        0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
        0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
        0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
    };
    static const uint32_t rho[24] = {
        1U,  3U,  6U,  10U, 15U, 21U, 28U, 36U, 45U, 55U, 2U,  14U,
        27U, 41U, 56U, 8U,  25U, 43U, 62U, 18U, 39U, 61U, 20U, 44U,
    };
    static const size_t pi[24] = {
        10U, 7U,  11U, 17U, 18U, 3U, 5U,  16U, 8U,  21U, 24U, 4U,
        15U, 23U, 19U, 13U, 12U, 2U, 20U, 14U, 22U, 9U,  6U,  1U,
    };

    for (size_t round = 0U; round < 24U; round++) {
        uint64_t c[5];
        uint64_t d[5];
        for (size_t x = 0U; x < 5U; x++) {
            c[x] = a[x] ^ a[x + 5U] ^ a[x + 10U] ^ a[x + 15U] ^ a[x + 20U];
        }
        for (size_t x = 0U; x < 5U; x++) {
            d[x] = c[(x + 4U) % 5U] ^ rotl64(c[(x + 1U) % 5U], 1U);
        }
        for (size_t i = 0U; i < 25U; i++) {
            a[i] ^= d[i % 5U];
        }
        uint64_t current = a[1];
        for (size_t i = 0U; i < 24U; i++) {
            size_t idx = pi[i];
            uint64_t next = a[idx];
            a[idx] = rotl64(current, rho[i]);
            current = next;
        }
        for (size_t row = 0U; row < 25U; row += 5U) {
            uint64_t t[5];
            for (size_t x = 0U; x < 5U; x++) {
                t[x] = a[row + x];
            }
            for (size_t x = 0U; x < 5U; x++) {
                a[row + x] = t[x] ^ ((~t[(x + 1U) % 5U]) & t[(x + 2U) % 5U]);
            }
        }
        a[0] ^= rc[round];
    }
}

void mesosphere_sha3_256(const uint8_t *input, size_t len, uint8_t out[32]) {
    if (out == NULL) {
        return;
    }
    uint64_t state[25];
    memset(state, 0, sizeof(state));
    const size_t rate = 136U;
    size_t offset = 0U;
    if (input != NULL) {
        while (len - offset >= rate) {
            for (size_t i = 0U; i < 17U; i++) {
                state[i] ^= read_u64_le(input + offset + i * 8U);
            }
            keccak_f1600(state);
            offset += rate;
        }
    }
    uint8_t pad[136];
    memset(pad, 0, sizeof(pad));
    size_t rem = input != NULL ? (len - offset) : 0U;
    if (rem > 0U) {
        memcpy(pad, input + offset, rem);
    }
    pad[rem] ^= 0x06U;
    pad[rate - 1U] ^= 0x80U;
    for (size_t i = 0U; i < 17U; i++) {
        state[i] ^= read_u64_le(pad + i * 8U);
    }
    keccak_f1600(state);
    for (size_t i = 0U; i < 4U; i++) {
        write_u64_le(out + i * 8U, state[i]);
    }
}

static bool base32_decode_56(const char id[56], uint8_t out[35]) {
    size_t out_idx = 0U;
    for (size_t off = 0U; off < 56U; off += 8U) {
        uint8_t v[8];
        for (size_t j = 0U; j < 8U; j++) {
            uint8_t c = (uint8_t)id[off + j];
            if (c >= (uint8_t)'a' && c <= (uint8_t)'z') {
                v[j] = (uint8_t)(c - (uint8_t)'a');
            } else if (c >= (uint8_t)'2' && c <= (uint8_t)'7') {
                v[j] = (uint8_t)(c - (uint8_t)'2' + 26U);
            } else {
                return false;
            }
        }
        out[out_idx++] = (uint8_t)((v[0] << 3U) | (v[1] >> 2U));
        out[out_idx++] = (uint8_t)((v[1] << 6U) | (v[2] << 1U) | (v[3] >> 4U));
        out[out_idx++] = (uint8_t)((v[3] << 4U) | (v[4] >> 1U));
        out[out_idx++] = (uint8_t)((v[4] << 7U) | (v[5] << 2U) | (v[6] >> 3U));
        out[out_idx++] = (uint8_t)((v[6] << 5U) | v[7]);
    }
    return true;
}

static bool v3_checksum_ok(const char id[56]) {
    uint8_t raw[35];
    if (!base32_decode_56(id, raw)) {
        return false;
    }
    if (raw[34] != 3U) {
        return false;
    }
    static const char salt[16] = ".onion checksum";
    uint8_t payload[48];
    memcpy(payload, salt, 15U);
    memcpy(payload + 15U, raw, 32U);
    payload[47] = raw[34];

    uint8_t digest[32];
    mesosphere_sha3_256(payload, sizeof(payload), digest);
    volatile uint8_t diff = (uint8_t)((raw[32] ^ digest[0]) | (raw[33] ^ digest[1]));
    return diff == 0U;
}

static bool ends_with_onion_suffix_raw(const char *host) {
    if (host == NULL) {
        return false;
    }
    const char *raw = NULL;
    size_t len = 0U;
    trim_host_slice(host, &raw, &len);
    if (is_all_ascii_slice(raw, len)) {
        return len >= 6U && memeq_ascii_ci(raw + len - 6U, ".onion", 6U);
    }
    char norm[HOST_WORK_BUF];
    size_t nlen = 0U;
    if (mesosphere_normalize_host(host, norm, sizeof(norm), &nlen)) {
        return nlen >= 6U && memeq_ascii_ci(norm + nlen - 6U, ".onion", 6U);
    }
    /* Oversized non-ASCII input: still fail closed as onion if raw suffix is ".onion". */
    return len >= 6U && memeq_ascii_ci(raw + len - 6U, ".onion", 6U);
}

static bool extract_onion_id_from_slice(const char *s, size_t len, char out_id[56]) {
    if (len < 62U || !memeq_ascii_ci(s + len - 6U, ".onion", 6U)) {
        return false;
    }
    size_t prefix_len = len - 6U;
    const char *id = s;
    size_t id_len = prefix_len;
    const char *last_dot = NULL;
    for (size_t i = prefix_len; i > 0U; i--) {
        if (s[i - 1U] == '.') {
            last_dot = &s[i - 1U];
            break;
        }
    }
    if (last_dot != NULL) {
        size_t subs_len = (size_t)(last_dot - s);
        size_t lstart = 0U;
        for (size_t i = 0U; i <= subs_len; i++) {
            if (i < subs_len && s[i] != '.') {
                continue;
            }
            size_t llen = i - lstart;
            if (llen == 0U || llen > MAX_DNS_LABEL_LEN) {
                return false;
            }
            for (size_t j = lstart; j < i; j++) {
                uint8_t c = (uint8_t)s[j];
                if (!is_ascii_alnum(c) && c != (uint8_t)'-') {
                    return false;
                }
            }
            lstart = i + 1U;
        }
        id = last_dot + 1U;
        id_len = (size_t)((s + prefix_len) - id);
    }
    if (id_len != 56U) {
        return false;
    }
    for (size_t i = 0U; i < 56U; i++) {
        uint8_t lo = ascii_lower((uint8_t)id[i]);
        if (!((lo >= (uint8_t)'a' && lo <= (uint8_t)'z') || (lo >= (uint8_t)'2' && lo <= (uint8_t)'7'))) {
            return false;
        }
        out_id[i] = (char)lo;
    }
    return true;
}

static bool extract_onion_id_unchecked(const char *host, char out_id[56]) {
    if (host == NULL) {
        return false;
    }
    const char *raw = NULL;
    size_t len = 0U;
    trim_host_slice(host, &raw, &len);
    if (len < 62U) {
        return false;
    }
    if (is_all_ascii_slice(raw, len)) {
        return extract_onion_id_from_slice(raw, len, out_id);
    }
    char norm[HOST_WORK_BUF];
    size_t nlen = 0U;
    if (!mesosphere_normalize_host(host, norm, sizeof(norm), &nlen)) {
        return false;
    }
    return extract_onion_id_from_slice(norm, nlen, out_id);
}

bool mesosphere_onion_identity(const char *host, char out_id[MESOSPHERE_ONION_ID_BUF]) {
    char id[56];
    if (!extract_onion_id_unchecked(host, id)) {
        return false;
    }
    if (!v3_checksum_ok(id)) {
        return false;
    }
    if (out_id != NULL) {
        memcpy(out_id, id, 56U);
        out_id[56] = '\0';
    }
    return true;
}

mesosphere_onion_class_t mesosphere_onion_class(const char *host) {
    if (!ends_with_onion_suffix_raw(host)) {
        return MESOSPHERE_ONION_NOT;
    }
    return mesosphere_onion_identity(host, NULL) ? MESOSPHERE_ONION_V3 : MESOSPHERE_ONION_INVALID;
}

/* --- Policy evaluation --- */

bool mesosphere_match_domain(const mesosphere_policy_t *policy, const char *host) {
    if (policy == NULL || host == NULL) {
        return false;
    }
    if (policy->mode == MESOSPHERE_MODE_PUBLIC_ONLY) {
        return true;
    }
    if (policy->mode == MESOSPHERE_MODE_DENY_ALL) {
        return false;
    }
    for (size_t i = 0U; i < policy->allowed_domain_count; i++) {
        if (policy->allowed_domains != NULL &&
            mesosphere_match_domain_pattern(policy->allowed_domains[i], host)) {
            return true;
        }
    }
    return false;
}

const mesosphere_internal_allow_t *mesosphere_match_internal_allow(
    const mesosphere_policy_t *policy, const char *host, uint16_t port) {
    if (policy == NULL || host == NULL || policy->internal_allow == NULL) {
        return NULL;
    }
    const char *hp = NULL;
    size_t hlen = 0U;
    trim_host_slice(host, &hp, &hlen);
    if (hlen == 0U) {
        return NULL;
    }
    for (size_t i = 0U; i < policy->internal_allow_count; i++) {
        const mesosphere_internal_allow_t *entry = &policy->internal_allow[i];
        if (entry->port == port && hosts_equal_normalized(entry->host, host)) {
            return entry;
        }
    }
    return NULL;
}

static bool check_ip_after_floor(const mesosphere_policy_t *policy,
                                 const mesosphere_ip_t *ip,
                                 bool domain_matched) {
    if (policy->allowed_cidrs != NULL) {
        for (size_t i = 0U; i < policy->allowed_cidr_count; i++) {
            if (mesosphere_cidr_contains_canonical(&policy->allowed_cidrs[i], ip)) {
                return true;
            }
        }
    }
    if (policy->denied_cidrs != NULL) {
        for (size_t i = 0U; i < policy->denied_cidr_count; i++) {
            if (mesosphere_cidr_contains_canonical(&policy->denied_cidrs[i], ip)) {
                return false;
            }
        }
    }
    if (policy->block_private_ips) {
        if (!mesosphere_is_global_ip(ip)) {
            return false;
        }
        if (ip->family == MESOSPHERE_AF_INET6) {
            uint8_t v4[4];
            if (mesosphere_embedded_ipv4(ip->bytes, v4) && !mesosphere_is_global_ipv4(v4)) {
                return false;
            }
        }
    }
    return domain_matched || policy->mode == MESOSPHERE_MODE_PUBLIC_ONLY;
}

bool mesosphere_check_ip(const mesosphere_policy_t *policy,
                         const mesosphere_ip_t *ip,
                         bool domain_matched,
                         const mesosphere_cidr_t *platform_deny,
                         size_t platform_deny_count) {
    if (policy == NULL || ip == NULL) {
        return false;
    }
    if (mesosphere_hard_denied_ip(ip)) {
        return false;
    }
    if (mesosphere_platform_reserved_address(ip, platform_deny, platform_deny_count)) {
        return false;
    }
    return check_ip_after_floor(policy, ip, domain_matched);
}

bool mesosphere_rule_matches_port(const mesosphere_network_rule_t *rule, uint16_t port) {
    if (rule == NULL || rule->ports == NULL) {
        return false;
    }
    for (size_t i = 0U; i < rule->port_count; i++) {
        if (port >= rule->ports[i].start && port <= rule->ports[i].end) {
            return true;
        }
    }
    return false;
}

bool mesosphere_rule_matches_host(const mesosphere_network_rule_t *rule, const char *host) {
    if (rule == NULL || rule->destination == NULL || host == NULL) {
        return false;
    }
    mesosphere_cidr_t net;
    if (mesosphere_cidr_parse(rule->destination, &net)) {
        mesosphere_ip_t ip;
        if (!mesosphere_ip_parse(host, &ip)) {
            return false;
        }
        return mesosphere_cidr_contains_canonical(&net, &ip);
    }
    const char *hp = NULL;
    size_t hlen = 0U;
    trim_host_slice(host, &hp, &hlen);
    if (hlen == 0U) {
        return false;
    }
    mesosphere_ip_t maybe_ip;
    if (parse_ip_slice(hp, hlen, &maybe_ip)) {
        return false;
    }
    return mesosphere_match_domain_pattern(rule->destination, host);
}

bool mesosphere_rule_matches(const mesosphere_network_rule_t *rule, const char *host, uint16_t port) {
    return mesosphere_rule_matches_port(rule, port) && mesosphere_rule_matches_host(rule, host);
}

bool mesosphere_match_network_rule(const mesosphere_policy_t *policy,
                                   const char *host,
                                   uint16_t port,
                                   size_t *out_index) {
    if (policy == NULL || policy->network_rules == NULL) {
        return false;
    }
    for (size_t i = 0U; i < policy->network_rule_count; i++) {
        if (mesosphere_rule_matches(&policy->network_rules[i], host, port)) {
            if (out_index != NULL) {
                *out_index = i;
            }
            return true;
        }
    }
    return false;
}

bool mesosphere_check_l4(const mesosphere_policy_t *policy, const char *host, uint16_t port) {
    if (policy == NULL || host == NULL) {
        return false;
    }
    if (mesosphere_platform_reserved_host(host)) {
        return false;
    }
    size_t idx = 0U;
    if (!mesosphere_match_network_rule(policy, host, port, &idx)) {
        return false;
    }
    return policy->network_rules[idx].action == MESOSPHERE_ACTION_ALLOW;
}

bool mesosphere_check_l4_address(const mesosphere_policy_t *policy,
                                 const mesosphere_network_rule_t *rule,
                                 const mesosphere_ip_t *ip,
                                 uint16_t port,
                                 const mesosphere_cidr_t *platform_deny,
                                 size_t platform_deny_count) {
    if (policy == NULL || rule == NULL || ip == NULL) {
        return false;
    }
    if (mesosphere_hard_denied_ip(ip)) {
        return false;
    }
    if (mesosphere_platform_reserved_address(ip, platform_deny, platform_deny_count)) {
        return false;
    }
    if (rule->resolves_to != NULL && rule->resolves_to_count > 0U) {
        for (size_t i = 0U; i < rule->resolves_to_count; i++) {
            if (mesosphere_cidr_contains_canonical(&rule->resolves_to[i], ip)) {
                return true;
            }
        }
        return false;
    }
    if (policy->network_rules != NULL) {
        for (size_t i = 0U; i < policy->network_rule_count; i++) {
            const mesosphere_network_rule_t *other = &policy->network_rules[i];
            if (other->action != MESOSPHERE_ACTION_DENY || other->destination == NULL) {
                continue;
            }
            mesosphere_cidr_t net;
            if (mesosphere_rule_matches_port(other, port) &&
                mesosphere_cidr_parse(other->destination, &net) &&
                mesosphere_cidr_contains_canonical(&net, ip)) {
                return false;
            }
        }
    }
    return check_ip_after_floor(policy, ip, true);
}

bool mesosphere_dns_allowed(const mesosphere_policy_t *policy, const char *host) {
    if (policy == NULL || host == NULL) {
        return false;
    }
    const char *hp = NULL;
    size_t hlen = 0U;
    trim_host_slice(host, &hp, &hlen);
    if (hlen == 0U || ends_with_onion_suffix_raw(host)) {
        return false;
    }
    if (policy->dns_mode == MESOSPHERE_DNS_OFF) {
        return false;
    }
    if (policy->dns_mode == MESOSPHERE_DNS_ALLOWLIST) {
        if (policy->dns_allowed_domains == NULL) {
            return false;
        }
        for (size_t i = 0U; i < policy->dns_allowed_domain_count; i++) {
            if (mesosphere_match_domain_pattern(policy->dns_allowed_domains[i], host)) {
                return true;
            }
        }
        return false;
    }
    if (mesosphere_match_domain(policy, host)) {
        return true;
    }
    if (policy->network_rules != NULL) {
        for (size_t i = 0U; i < policy->network_rule_count; i++) {
            const mesosphere_network_rule_t *r = &policy->network_rules[i];
            if (r->action != MESOSPHERE_ACTION_ALLOW || r->destination == NULL) {
                continue;
            }
            mesosphere_cidr_t net;
            if (mesosphere_cidr_parse(r->destination, &net)) {
                continue;
            }
            if (mesosphere_rule_matches_host(r, host)) {
                return true;
            }
        }
    }
    return false;
}

bool mesosphere_onion_permitted(const mesosphere_policy_t *policy, const char *host, bool tor_enabled) {
    if (policy == NULL || !tor_enabled || policy->onion_access == MESOSPHERE_ONION_ACCESS_NONE) {
        return false;
    }
    char id[MESOSPHERE_ONION_ID_BUF];
    if (!mesosphere_onion_identity(host, id)) {
        return false;
    }
    if (policy->onion_follow_links) {
        return true;
    }
    if (policy->onion_hosts == NULL) {
        return false;
    }
    for (size_t i = 0U; i < policy->onion_host_count; i++) {
        char entry_id[56];
        if (extract_onion_id_unchecked(policy->onion_hosts[i], entry_id) &&
            memcmp(id, entry_id, 56U) == 0) {
            return true;
        }
    }
    return false;
}

bool mesosphere_tor_clearnet_permitted(const mesosphere_policy_t *policy,
                                       const char *host,
                                       uint16_t port,
                                       bool tor_enabled) {
    if (policy == NULL || !tor_enabled || port != 443U || host == NULL ||
        policy->tor_clearnet_hosts == NULL) {
        return false;
    }
    const char *hp = NULL;
    size_t hlen = 0U;
    trim_host_slice(host, &hp, &hlen);
    if (hlen == 0U) {
        return false;
    }
    for (size_t i = 0U; i < policy->tor_clearnet_host_count; i++) {
        if (hosts_equal_normalized(policy->tor_clearnet_hosts[i], host)) {
            return true;
        }
    }
    return false;
}

bool mesosphere_routes_over_tor(const mesosphere_policy_t *policy,
                                const char *host,
                                uint16_t port,
                                bool tor_enabled) {
    return mesosphere_onion_permitted(policy, host, tor_enabled) ||
           mesosphere_tor_clearnet_permitted(policy, host, port, tor_enabled);
}
