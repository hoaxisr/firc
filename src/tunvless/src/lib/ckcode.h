#ifndef TUNVLESS_CKCODE_H
#define TUNVLESS_CKCODE_H
#include <stddef.h>

enum ck_code {
    CK_OTHER = 0,
    CK_DNS,
    CK_TCP_REFUSED,
    CK_TCP_UNREACHABLE,
    CK_TCP_TIMEOUT,
    CK_TLS_TIMEOUT,
    CK_TLS_CLOSED,
    CK_CERT_CHAIN,
    CK_CERT_PIN,
    CK_DECOY,
    CK_UPGRADE_STATUS,
    CK_UPGRADE_TIMEOUT,
    CK_UPGRADE,
    CK_H2_REFUSED,
    CK_H2_STATUS,
    CK_VENC_KEYS,
    CK_VLESS_NO_DATA,
    CK_HY2_NO_ANSWER,
    CK_HY2_AUTH,
    CK_HY2_AUTH_TIMEOUT,
    CK_QUIC_CLOSED,
    CK_TT_AUTH,
    CK_TT_CONNECT_TIMEOUT,
    CK_TARGET_UNREACHABLE,
    CK_TARGET_NO_DATA,
    CK_CHECK_URL,
    CK_CHECK_URL_NOT_HTTP,
    CK_CHECK_URL_NO_TLS,
    CK_CLOSED,
    CK_BAD_LINK,
    CK_UNPROVEN,
    CK_TLS,
    CK_H2,
    CK_FINALMASK,
    CK_VENC,
    CK_QUIC,
    CK_LOCAL,
    CK_BW_STATUS,
    CK_BW_LIMITED,
    CK_BW_NO_ANSWER,
    CK_BW_INCOMPLETE,
    CK_BW_FAILED,
    CK_BW_TLS,
    CK_SERVICE,
    CK_N
};

struct ck {
    enum ck_code code;
    char arg[64];
};

typedef int (*probe_fn)(const void *node, int timeout_s, char *why, size_t why_n, int *hs, int *ttfb);

const char *ck_name(int code);
void ck_fill(struct ck *k, enum ck_code code, const char *arg);
void ck_fill_int(struct ck *k, enum ck_code code, int arg);
void ck_clear(void);
void ck_set(enum ck_code code, const char *arg);
void ck_get(struct ck *out);
int ck_probe(probe_fn fn, const void *node, int timeout_s, char *why, size_t n, int *hs, int *ttfb, struct ck *out);

#endif
