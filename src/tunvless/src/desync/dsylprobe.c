#include "dsylprobe.h"

#include <stdlib.h>
#include <string.h>

#include "../lib/scrypto.h"
#include "dsyhello.h"
#include "reality.h"

int dsyl_tls_hello(const char *sni, uint8_t *out, size_t cap, size_t *out_len) {
    struct reality_state *st = calloc(1, sizeof *st);
    if (!st) return -1;
    struct reality_cfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.sni = sni;
    cfg.sid = "";
    cfg.fp = "chrome";
    cfg.plain = 1;
    cfg.pq = 1;
    *out_len = 0;
    int rc = reality_build_hello_carry(&cfg, st, NULL, out, cap, out_len);
    sc_wipe(st, sizeof *st);
    free(st);
    return rc == 0 ? 0 : -1;
}

int dsyl_tls_verdict(const uint8_t *hello, size_t hn, const uint8_t *p, size_t n, const char **reason) {
    if (n < 6) return 0;
    if (p[0] == 0x16 && p[1] == 0x03 && p[5] == 0x02) {
        *reason = "decoy";
        return dsy_hello_answered(hello, hn, p, n);
    }
    *reason = p[0] == 0x15 ? "alert" : "bad";
    return -1;
}

static size_t tp_put(uint8_t *b, size_t p, uint8_t id, uint32_t v) {
    size_t len = v < 64 ? 1 : v < 16384 ? 2 : 4;
    b[p++] = id;
    b[p++] = (uint8_t)len;
    for (size_t i = 0; i < len; i++) b[p + i] = (uint8_t)(v >> (8 * (len - 1 - i)));
    b[p] |= (uint8_t)(len == 1 ? 0x00 : len == 2 ? 0x40 : 0x80);
    return p + len;
}

static size_t crypto_frame(uint8_t *f, size_t off, const uint8_t *data, size_t len) {
    size_t i = 0;
    f[i++] = 0x06;
    if (off < 64) f[i++] = (uint8_t)off;
    else {
        f[i++] = (uint8_t)(0x40 | off >> 8);
        f[i++] = (uint8_t)off;
    }
    f[i++] = (uint8_t)(0x40 | len >> 8);
    f[i++] = (uint8_t)len;
    memcpy(f + i, data, len);
    return i + len;
}

int dsyl_quic_initials(const char *sni, struct dsy_qinit *qi, uint8_t out[2][1200], size_t out_n[2]) {
    enum { HELLO_CAP = 4096, FIRST = 1150 };
    struct reality_state *st = calloc(1, sizeof *st);
    uint8_t *hello = malloc(HELLO_CAP);
    uint8_t *plain = malloc(1200);
    int rc = -1;
    if (!st || !hello || !plain) goto out;
    uint8_t cid[16];
    if (xc_random(cid, sizeof cid) != 0) goto out;
    if (dsyq_client_keys(qi, DSYQ_V1, cid, 8, cid + 8, 8) != 0) goto out;
    uint8_t tp[64];
    size_t tn = 0;
    tn = tp_put(tp, tn, 0x01, 30000);
    tn = tp_put(tp, tn, 0x03, 1472);
    tn = tp_put(tp, tn, 0x04, 15728640);
    tn = tp_put(tp, tn, 0x05, 6291456);
    tn = tp_put(tp, tn, 0x06, 6291456);
    tn = tp_put(tp, tn, 0x07, 6291456);
    tn = tp_put(tp, tn, 0x08, 100);
    tn = tp_put(tp, tn, 0x09, 103);
    tp[tn++] = 0x0f;
    tp[tn++] = qi->scid_len;
    memcpy(tp + tn, qi->scid, qi->scid_len);
    tn += qi->scid_len;
    struct reality_cfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.sni = sni;
    cfg.sid = "";
    cfg.fp = "chrome";
    cfg.plain = 1;
    cfg.pq = 1;
    struct reality_carrier car;
    memset(&car, 0, sizeof car);
    car.alpn_h3 = 1;
    car.empty_session_id = 1;
    car.quic_tp = tp;
    car.quic_tp_n = tn;
    size_t rec_n = 0;
    if (reality_build_hello_carry(&cfg, st, &car, hello, HELLO_CAP, &rec_n) != 0 || rec_n < 5 + FIRST + 1) goto out;
    const uint8_t *hs = hello + 5;
    size_t hs_n = rec_n - 5;
    size_t cut[3] = {0, FIRST, hs_n};
    for (int i = 0; i < 2; i++) {
        if (cut[i + 1] - cut[i] + (cut[i] < 64 ? 4 : 5) > 1154) goto out;
        size_t pl = crypto_frame(plain, cut[i], hs + cut[i], cut[i + 1] - cut[i]);
        if (dsyq_seal(qi, (uint64_t)i, plain, pl, 1200, out[i], 1200, &out_n[i]) != 0 || out_n[i] != 1200) goto out;
    }
    rc = 0;
out:
    if (st) sc_wipe(st, sizeof *st);
    free(st);
    free(hello);
    free(plain);
    return rc;
}
