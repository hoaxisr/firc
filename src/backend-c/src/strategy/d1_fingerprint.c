#include "d1_fingerprint.h"

#include <string.h>

#include "firc/hash.h"

static void u8(firc_sha256_ctx_t *c, uint8_t v) {
    firc_sha256_update(c, &v, 1);
}

static void u16be(firc_sha256_ctx_t *c, uint16_t v) {
    uint8_t d[2] = {(uint8_t)(v >> 8), (uint8_t)v};
    firc_sha256_update(c, d, sizeof d);
}

static void u32be(firc_sha256_ctx_t *c, uint32_t v) {
    uint8_t d[4] = {(uint8_t)(v >> 24), (uint8_t)(v >> 16), (uint8_t)(v >> 8), (uint8_t)v};
    firc_sha256_update(c, d, sizeof d);
}

static void i32be(firc_sha256_ctx_t *c, int32_t v) {
    uint32_t u;
    if (v >= 0) {
        u = (uint32_t)v;
    } else {
        uint32_t mag = (uint32_t)(-(v + 1)) + 1u;
        u = 0u - mag;
    }
    u32be(c, u);
}

static void str(firc_sha256_ctx_t *c, const char *s) {
    size_t n = s != NULL ? strlen(s) : 0;
    u32be(c, (uint32_t)n);
    if (n > 0) { firc_sha256_update(c, (const uint8_t *)s, n); }
}

void firc_d1_fp_tcp(const struct firc_d1_fp_tcp *model, uint8_t out[32]) {
    firc_sha256_ctx_t c;
    firc_sha256_init(&c);
    str(&c, "firc.desync1/v1/tcp");
    u8(&c, model->nstages);
    for (unsigned i = 0; i < model->nstages && i < 2; i++) {
        const struct firc_d1_fp_tcp_stage *s = &model->stage[i];
        u8(&c, s->kind);
        u8(&c, s->blob_kind);
        u32be(&c, s->blob_len);
        firc_sha256_update(&c, s->blob_digest, 32);
        str(&c, s->sni);
        str(&c, s->pos);
        str(&c, s->host);
        i32be(&c, s->tcp_seq);
        i32be(&c, s->tcp_ts);
        u8(&c, s->tcp_md5);
        u8(&c, s->nodrop);
        u8(&c, s->seqovl);
        u8(&c, s->repeats);
    }
    firc_sha256_final(&c, out);
}

void firc_d1_fp_quic(const struct firc_d1_fp_quic *model, uint8_t out[32]) {
    firc_sha256_ctx_t c;
    firc_sha256_init(&c);
    str(&c, "firc.desync1/v1/quic");
    u8(&c, model->fake);
    u8(&c, model->fake_ttl);
    u8(&c, model->repeats);
    u8(&c, model->out_range);
    u16be(&c, model->resize);
    str(&c, model->split);
    u8(&c, model->order);
    firc_sha256_final(&c, out);
}

void firc_d1_fp_noop(uint8_t protocol_bit, uint8_t out[32]) {
    firc_sha256_ctx_t c;
    firc_sha256_init(&c);
    str(&c, "firc.desync1/v1/noop");
    u8(&c, protocol_bit);
    firc_sha256_final(&c, out);
}
