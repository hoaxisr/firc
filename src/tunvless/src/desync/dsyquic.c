#include "dsyquic.h"

#include <stdlib.h>
#include <string.h>

#include "../lib/scrypto.h"

static const uint8_t salt_v1[20] = {0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
                                    0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a};
static const uint8_t salt_v2[20] = {0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93,
                                    0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9};
static const uint8_t salt_d29[20] = {0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97,
                                     0x86, 0xf1, 0x9c, 0x61, 0x11, 0xe0, 0x43, 0x90, 0xa8, 0x99};

static uint32_t rd32(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | (uint32_t)p[3];
}

static void wr32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static int varint(const uint8_t *d, size_t n, size_t *pos, uint64_t *v) {
    if (*pos >= n) return -1;
    size_t len = (size_t)1 << (d[*pos] >> 6);
    if (n - *pos < len) return -1;
    uint64_t x = d[*pos] & 0x3f;
    for (size_t i = 1; i < len; i++) x = x << 8 | d[*pos + i];
    *pos += len;
    *v = x;
    return 0;
}

static int initial_type(uint32_t version) { return version == DSYQ_V2 ? 1 : 0; }

static int expand_label(const uint8_t *secret, const char *label, uint8_t *out, size_t out_n) {
    uint8_t info[64];
    size_t i = 0, llen = strlen(label);
    if (4 + 6 + llen > sizeof info) return -1;
    info[i++] = (uint8_t)(out_n >> 8);
    info[i++] = (uint8_t)out_n;
    info[i++] = (uint8_t)(6 + llen);
    memcpy(info + i, "tls13 ", 6);
    i += 6;
    memcpy(info + i, label, llen);
    i += llen;
    info[i++] = 0;
    return sc_hkdf_expand(SC_SHA256, secret, 32, info, i, out, out_n);
}

static int derive(struct dsy_qinit *q, int server) {
    const uint8_t *salt = q->version == DSYQ_V2 ? salt_v2 : q->version == DSYQ_D29 ? salt_d29 : salt_v1;
    int v2 = q->version == DSYQ_V2;
    uint8_t initial[32], client[32];
    int r = -1;
    if (sc_hkdf_extract(SC_SHA256, salt, sizeof salt_v1, q->dcid, q->dcid_len, initial) == 0 &&
        expand_label(initial, server ? "server in" : "client in", client, 32) == 0 &&
        expand_label(client, v2 ? "quicv2 key" : "quic key", q->key, 16) == 0 &&
        expand_label(client, v2 ? "quicv2 iv" : "quic iv", q->iv, 12) == 0 &&
        expand_label(client, v2 ? "quicv2 hp" : "quic hp", q->hp, 16) == 0)
        r = 0;
    sc_wipe(initial, sizeof initial);
    sc_wipe(client, sizeof client);
    return r;
}

static int parse_hdr(const uint8_t *d, size_t n, struct dsy_qinit *out) {
    memset(out, 0, sizeof *out);
    if (n < 7 || !(d[0] & 0x80)) return -1;
    uint32_t version = rd32(d + 1);
    if (version != DSYQ_V1 && version != DSYQ_V2 && version != DSYQ_D29) return -1;
    if (((d[0] >> 4) & 3) != initial_type(version)) return -1;
    size_t p = 5;
    size_t dl = d[p++];
    if (dl > 20 || n - p < dl + 1) return -1;
    memcpy(out->dcid, d + p, dl);
    p += dl;
    size_t sl = d[p++];
    if (sl > 20 || n - p < sl) return -1;
    memcpy(out->scid, d + p, sl);
    p += sl;
    uint64_t tok, len;
    if (varint(d, n, &p, &tok) != 0 || tok > n - p) return -1;
    const uint8_t *token = d + p;
    p += (size_t)tok;
    if (varint(d, n, &p, &len) != 0 || len > n - p || len < 20) return -1;
    out->version = version;
    out->dcid_len = (uint8_t)dl;
    out->scid_len = (uint8_t)sl;
    out->pn_off = p;
    out->token = tok ? token : NULL;
    out->token_len = (size_t)tok;
    out->pkt_len = p + (size_t)len;
    return 0;
}

int dsyq_parse(const uint8_t *d, size_t n, struct dsy_qinit *out) {
    if (parse_hdr(d, n, out) != 0) return -1;
    if (derive(out, 0) != 0) {
        memset(out, 0, sizeof *out);
        return -1;
    }
    return 0;
}

static int hp_mask(const struct dsy_qinit *q, const uint8_t *sample, uint8_t mask[16]) {
    uint8_t s[16];
    memcpy(s, sample, sizeof s);
    return sc_aes_block(q->hp, 16, 0, s, mask);
}

static void make_nonce(const struct dsy_qinit *q, uint64_t pn, uint8_t nonce[12]) {
    memcpy(nonce, q->iv, 12);
    for (int i = 0; i < 8; i++) nonce[11 - i] ^= (uint8_t)(pn >> (8 * i));
}

static int aead(const struct dsy_qinit *q, int seal, uint64_t pn, const uint8_t *aad, size_t aad_n,
                uint8_t *buf, size_t n, uint8_t tag[16]) {
    struct sc_aead k;
    uint8_t nonce[12];
    make_nonce(q, pn, nonce);
    if (sc_aead_setkey(&k, SC_AES128_GCM, q->key) != 0) return -1;
    int r = seal ? sc_aead_seal(&k, nonce, aad, aad_n, buf, n, tag) : sc_aead_open(&k, nonce, aad, aad_n, buf, n, tag);
    sc_aead_free(&k);
    return r == 0 ? 0 : -1;
}

int dsyq_open(const struct dsy_qinit *q, const uint8_t *d, size_t n, uint8_t *plain, size_t cap, size_t *plain_len, uint64_t *pn) {
    if (q->pkt_len > n || q->pn_off + 20 > q->pkt_len) return -1;
    uint8_t mask[16];
    if (hp_mask(q, d + q->pn_off + 4, mask) != 0) return -1;
    uint8_t first = (uint8_t)(d[0] ^ (mask[0] & 0x0f));
    size_t pnl = (size_t)(first & 3) + 1;
    size_t hl = q->pn_off + pnl;
    size_t ct = q->pkt_len - hl - 16;
    if (ct > cap) return -1;
    uint8_t *hdr = malloc(hl);
    if (hdr == NULL) return -1;
    memcpy(hdr, d, q->pn_off);
    hdr[0] = first;
    uint64_t v = 0;
    for (size_t i = 0; i < pnl; i++) {
        hdr[q->pn_off + i] = (uint8_t)(d[q->pn_off + i] ^ mask[1 + i]);
        v = v << 8 | hdr[q->pn_off + i];
    }
    uint8_t tag[16];
    memcpy(tag, d + hl + ct, 16);
    memcpy(plain, d + hl, ct);
    int r = aead(q, 0, v, hdr, hl, plain, ct, tag);
    free(hdr);
    if (r != 0) {
        memset(plain, 0, ct);
        return -1;
    }
    *plain_len = ct;
    *pn = v;
    return 0;
}

int dsyq_seal(const struct dsy_qinit *q, uint64_t pn, const uint8_t *plain, size_t plain_len, size_t pad_to,
              uint8_t *out, size_t cap, size_t *out_len) {
    if (plain_len > 0x3fff) return -1;
    if (q->token_len >= 16384) return -1;
    size_t tvl = q->token_len < 64 ? 1 : 2;
    size_t hl = 1 + 4 + 1 + q->dcid_len + 1 + q->scid_len + tvl + q->token_len + 2;
    size_t total = hl + 4 + plain_len + 16;
    size_t pad = pad_to > total ? pad_to - total : 0;
    total += pad;
    size_t len = total - hl;
    if (len > 0x3fff || total > cap || pn > 0xffffffffu) return -1;
    size_t p = 0;
    out[p++] = (uint8_t)(0xc0 | initial_type(q->version) << 4 | 3);
    wr32(out + p, q->version);
    p += 4;
    out[p++] = q->dcid_len;
    memcpy(out + p, q->dcid, q->dcid_len);
    p += q->dcid_len;
    out[p++] = q->scid_len;
    memcpy(out + p, q->scid, q->scid_len);
    p += q->scid_len;
    if (tvl == 1) out[p++] = (uint8_t)q->token_len;
    else {
        out[p++] = (uint8_t)(0x40 | q->token_len >> 8);
        out[p++] = (uint8_t)q->token_len;
    }
    if (q->token_len) memcpy(out + p, q->token, q->token_len);
    p += q->token_len;
    out[p++] = (uint8_t)(0x40 | len >> 8);
    out[p++] = (uint8_t)len;
    wr32(out + p, (uint32_t)pn);
    p += 4;
    memmove(out + p, plain, plain_len);
    memset(out + p + plain_len, 0, pad);
    if (aead(q, 1, pn, out, p, out + p, plain_len + pad, out + p + plain_len + pad) != 0) return -1;
    uint8_t mask[16];
    if (hp_mask(q, out + hl + 4, mask) != 0) return -1;
    out[0] ^= mask[0] & 0x0f;
    for (size_t i = 0; i < 4; i++) out[hl + i] ^= mask[1 + i];
    *out_len = total;
    return 0;
}

static int skip_ack(const uint8_t *d, size_t n, size_t *p, int ecn) {
    uint64_t v, count;
    if (varint(d, n, p, &v) || varint(d, n, p, &v) || varint(d, n, p, &count) || varint(d, n, p, &v)) return -1;
    if (count > n) return -1;
    for (uint64_t i = 0; i < count; i++)
        if (varint(d, n, p, &v) || varint(d, n, p, &v)) return -1;
    if (ecn)
        for (int i = 0; i < 3; i++)
            if (varint(d, n, p, &v)) return -1;
    return 0;
}

static int crypto_pass(struct dsy_qcrypto *c, const uint8_t *d, size_t n) {
    size_t p = 0;
    while (p < n) {
        uint8_t t = d[p++];
        if (t == 0x00 || t == 0x01) continue;
        if (t == 0x02 || t == 0x03) {
            if (skip_ack(d, n, &p, t == 0x03) != 0) return -1;
            continue;
        }
        if (t != 0x06) break;
        uint64_t off, len;
        if (varint(d, n, &p, &off) || varint(d, n, &p, &len)) return -1;
        if (len > n - p) return -1;
        if (off > sizeof c->buf || len > sizeof c->buf - off) return -1;
        memcpy(c->buf + off, d + p, (size_t)len);
        p += (size_t)len;
        for (size_t i = (size_t)off; i < off + len; i++) c->got[i >> 3] |= (uint8_t)(1u << (i & 7));
    }
    while (c->have < sizeof c->buf && (c->got[c->have >> 3] >> (c->have & 7) & 1)) c->have++;
    return 0;
}

int dsyq_crypto_add(struct dsy_qcrypto *c, const uint8_t *plain, size_t n) {
    if (crypto_pass(c, plain, n) != 0) return -1;
    if (c->have < 4) return 0;
    if (c->buf[0] != 0x01) return -1;
    c->ch_len = (uint32_t)c->buf[1] << 16 | (uint32_t)c->buf[2] << 8 | c->buf[3];
    if (4 + (size_t)c->ch_len > sizeof c->buf) return -1;
    return c->have >= 4 + (size_t)c->ch_len ? 1 : 0;
}

int dsyq_client_keys(struct dsy_qinit *q, uint32_t version, const uint8_t *dcid, uint8_t dcid_len, const uint8_t *scid,
                     uint8_t scid_len) {
    memset(q, 0, sizeof *q);
    if (dcid_len > 20 || scid_len > 20) return -1;
    q->version = version;
    if (dcid_len) memcpy(q->dcid, dcid, dcid_len);
    q->dcid_len = dcid_len;
    if (scid_len) memcpy(q->scid, scid, scid_len);
    q->scid_len = scid_len;
    if (derive(q, 0) != 0) {
        memset(q, 0, sizeof *q);
        return -1;
    }
    return 0;
}

static int to_probe(const struct dsy_qinit *probe, const uint8_t *d, size_t n) {
    size_t dl = d[5];
    return dl == probe->scid_len && n - 6 >= dl && memcmp(d + 6, probe->scid, dl) == 0;
}

static int vn_answer(const struct dsy_qinit *probe, const uint8_t *d, size_t n) {
    if (!to_probe(probe, d, n)) return 0;
    size_t p = 6 + (size_t)d[5];
    if (p >= n) return 0;
    size_t sl = d[p++];
    if (sl != probe->dcid_len || n - p < sl || memcmp(d + p, probe->dcid, sl) != 0) return 0;
    p += sl;
    if (p == n || (n - p) % 4 != 0) return 0;
    for (; p < n; p += 4)
        if (rd32(d + p) == probe->version) return 0;
    return 1;
}

static const uint8_t retry_key_v1[16] = {0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a,
                                         0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e};
static const uint8_t retry_nonce_v1[12] = {0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb};
static const uint8_t retry_key_v2[16] = {0x8f, 0xb4, 0xb0, 0x1b, 0x56, 0xac, 0x48, 0xe2,
                                         0x60, 0xfb, 0xcb, 0xce, 0xad, 0x7c, 0xcc, 0x92};
static const uint8_t retry_nonce_v2[12] = {0xd8, 0x69, 0x69, 0xbc, 0x2d, 0x7c, 0x6d, 0x99, 0x90, 0xef, 0xb0, 0x4a};

static int retry_answer(const struct dsy_qinit *probe, const uint8_t *d, size_t n) {
    size_t p = 6 + (size_t)d[5];
    if (p >= n) return 0;
    p += 1 + (size_t)d[p];
    if (p > n || n - p <= 16) return 0;
    size_t aad_n = 1 + probe->dcid_len + n - 16;
    uint8_t *aad = malloc(aad_n);
    if (aad == NULL) return 0;
    aad[0] = probe->dcid_len;
    memcpy(aad + 1, probe->dcid, probe->dcid_len);
    memcpy(aad + 1 + probe->dcid_len, d, n - 16);
    int v2 = probe->version == DSYQ_V2;
    struct sc_aead k;
    uint8_t tag[16], none[1];
    memcpy(tag, d + n - 16, 16);
    int r = 0;
    if (sc_aead_setkey(&k, SC_AES128_GCM, v2 ? retry_key_v2 : retry_key_v1) == 0) {
        r = sc_aead_open(&k, v2 ? retry_nonce_v2 : retry_nonce_v1, aad, aad_n, none, 0, tag) == 0;
        sc_aead_free(&k);
    }
    free(aad);
    return r;
}

static int serverhello_at_zero(const uint8_t *d, size_t n) {
    size_t p = 0;
    while (p < n) {
        uint8_t t = d[p++];
        if (t == 0x00 || t == 0x01) continue;
        if (t == 0x02 || t == 0x03) {
            if (skip_ack(d, n, &p, t == 0x03) != 0) return 0;
            continue;
        }
        if (t != 0x06) return 0;
        uint64_t off, len;
        if (varint(d, n, &p, &off) || varint(d, n, &p, &len) || len > n - p) return 0;
        if (off == 0) return len > 0 && d[p] == 0x02;
        p += (size_t)len;
    }
    return 0;
}

int dsyq_server_answer(const struct dsy_qinit *probe, const uint8_t *d, size_t n) {
    if (n < 7 || !(d[0] & 0x80)) return 0;
    uint32_t version = rd32(d + 1);
    if (version == 0) return vn_answer(probe, d, n);
    if (version != probe->version || !to_probe(probe, d, n)) return 0;
    unsigned type = (d[0] >> 4) & 3;
    if (type == (version == DSYQ_V2 ? 0u : 3u)) return retry_answer(probe, d, n);
    struct dsy_qinit k;
    memset(&k, 0, sizeof k);
    k.version = probe->version;
    if (probe->dcid_len) memcpy(k.dcid, probe->dcid, probe->dcid_len);
    k.dcid_len = probe->dcid_len;
    if (derive(&k, 1) != 0) return 0;
    int r = 0;
    size_t off = 0;
    while (!r && n - off >= 7 && (d[off] & 0x80) && rd32(d + off + 1) == version &&
           ((d[off] >> 4) & 3) == (unsigned)initial_type(version) && to_probe(probe, d + off, n - off)) {
        struct dsy_qinit s;
        if (parse_hdr(d + off, n - off, &s) != 0) break;
        memcpy(s.key, k.key, sizeof s.key);
        memcpy(s.iv, k.iv, sizeof s.iv);
        memcpy(s.hp, k.hp, sizeof s.hp);
        uint8_t *plain = malloc(s.pkt_len);
        if (plain == NULL) break;
        size_t pl = 0;
        uint64_t pn = 0;
        r = dsyq_open(&s, d + off, n - off, plain, s.pkt_len, &pl, &pn) == 0 && serverhello_at_zero(plain, pl);
        free(plain);
        off += s.pkt_len;
        sc_wipe(&s, sizeof s);
    }
    sc_wipe(&k, sizeof k);
    return r;
}
