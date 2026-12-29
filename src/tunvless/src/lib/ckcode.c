#include <stdio.h>
#include <string.h>

#include "ckcode.h"

static const char *const NAMES[CK_N] = {
    [CK_OTHER] = "other",
    [CK_DNS] = "dns",
    [CK_TCP_REFUSED] = "tcp_refused",
    [CK_TCP_UNREACHABLE] = "tcp_unreachable",
    [CK_TCP_TIMEOUT] = "tcp_timeout",
    [CK_TLS_TIMEOUT] = "tls_timeout",
    [CK_TLS_CLOSED] = "tls_closed",
    [CK_CERT_CHAIN] = "cert_chain",
    [CK_CERT_PIN] = "cert_pin",
    [CK_DECOY] = "decoy",
    [CK_UPGRADE_STATUS] = "upgrade_status",
    [CK_UPGRADE_TIMEOUT] = "upgrade_timeout",
    [CK_UPGRADE] = "upgrade",
    [CK_H2_REFUSED] = "h2_refused",
    [CK_H2_STATUS] = "h2_status",
    [CK_VENC_KEYS] = "venc_keys",
    [CK_VLESS_NO_DATA] = "vless_no_data",
    [CK_HY2_NO_ANSWER] = "hy2_no_answer",
    [CK_HY2_AUTH] = "hy2_auth",
    [CK_HY2_AUTH_TIMEOUT] = "hy2_auth_timeout",
    [CK_QUIC_CLOSED] = "quic_closed",
    [CK_TT_AUTH] = "tt_auth",
    [CK_TT_CONNECT_TIMEOUT] = "tt_connect_timeout",
    [CK_TARGET_UNREACHABLE] = "target_unreachable",
    [CK_TARGET_NO_DATA] = "target_no_data",
    [CK_CHECK_URL] = "check_url",
    [CK_CHECK_URL_NOT_HTTP] = "check_url_not_http",
    [CK_CHECK_URL_NO_TLS] = "check_url_no_tls",
    [CK_CLOSED] = "closed",
    [CK_BAD_LINK] = "bad_link",
    [CK_UNPROVEN] = "unproven",
    [CK_TLS] = "tls",
    [CK_H2] = "h2",
    [CK_FINALMASK] = "finalmask",
    [CK_VENC] = "venc",
    [CK_QUIC] = "quic",
    [CK_LOCAL] = "local",
    [CK_BW_STATUS] = "bw_status",
    [CK_BW_LIMITED] = "bw_limited",
    [CK_BW_NO_ANSWER] = "bw_no_answer",
    [CK_BW_INCOMPLETE] = "bw_incomplete",
    [CK_BW_FAILED] = "bw_failed",
    [CK_BW_TLS] = "bw_tls",
    [CK_SERVICE] = "service",
};

static __thread struct ck g_slot;

const char *ck_name(int code) {
    return code > 0 && code < CK_N ? NAMES[code] : NAMES[CK_OTHER];
}

static size_t seq_len(const unsigned char *p) {
    size_t l = p[0] < 0x80 ? 1 : p[0] >= 0xc2 && p[0] <= 0xdf ? 2 : p[0] >= 0xe0 && p[0] <= 0xef ? 3
             : p[0] >= 0xf0 && p[0] <= 0xf4 ? 4 : 0;
    for (size_t i = 1; i < l; i++)
        if ((p[i] & 0xc0) != 0x80) return 0;
    return l;
}

void ck_fill(struct ck *k, enum ck_code code, const char *arg) {
    k->code = code;
    const unsigned char *p = (const unsigned char *)(arg ? arg : "");
    size_t o = 0;
    while (*p && o < sizeof k->arg - 1) {
        size_t l = seq_len(p);
        if (!l) {
            k->arg[o++] = '?';
            p++;
            continue;
        }
        if (o + l > sizeof k->arg - 1) break;
        memcpy(k->arg + o, p, l);
        o += l;
        p += l;
    }
    k->arg[o] = 0;
}

void ck_fill_int(struct ck *k, enum ck_code code, int arg) {
    char b[16] = "";
    if (arg > 0) snprintf(b, sizeof b, "%d", arg);
    ck_fill(k, code, b);
}

void ck_clear(void) { ck_fill(&g_slot, CK_OTHER, NULL); }

void ck_set(enum ck_code code, const char *arg) { ck_fill(&g_slot, code, arg); }

void ck_get(struct ck *out) { *out = g_slot; }

int ck_probe(probe_fn fn, const void *node, int timeout_s, char *why, size_t n, int *hs, int *ttfb, struct ck *out) {
    ck_clear();
    int rc = fn(node, timeout_s, why, n, hs, ttfb);
    if (rc) ck_get(out);
    else ck_fill(out, CK_OTHER, NULL);
    return rc;
}
