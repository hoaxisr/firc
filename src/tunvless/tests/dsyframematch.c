#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "unit.h"
#include "../src/desync/dsyplan.h"
#include "../src/desync/dsyframe.h"

static struct dsy_tuple tuple(void) {
    struct dsy_tuple t;
    memset(&t, 0, sizeof t);
    t.saddr = htonl(0x0a000001);
    t.daddr = htonl(0x0a000002);
    t.sport = htons(40000);
    t.dport = htons(443);
    t.snd_nxt = 0x01020304;
    t.rcv_nxt = 0x0a0b0c0d;
    t.tsval = 1000;
    t.ts_ok = 1;
    t.ttl = 64;
    t.window = 0x0201;
    t.id = 0x1234;
    return t;
}

static uint32_t rd32(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static uint32_t sum16(const uint8_t *b, size_t n, uint32_t s) {
    for (size_t i = 0; i + 1 < n; i += 2) s += (uint32_t)b[i] << 8 | b[i + 1];
    if (n & 1) s += (uint32_t)b[n - 1] << 8;
    return s;
}

static uint16_t fold(uint32_t s) {
    while (s >> 16) s = (s & 0xffff) + (s >> 16);
    return (uint16_t)s;
}

static void verify(const char *tag, const uint8_t *f, size_t n) {
    char w[96];
    snprintf(w, sizeof w, "%s ip checksum sums to ffff", tag);
    check(w, 0xffff, fold(sum16(f, 20, 0)));
    uint32_t ph = sum16(f + 12, 8, 0) + 6 + (uint32_t)(n - 20);
    snprintf(w, sizeof w, "%s tcp checksum sums to ffff", tag);
    check(w, 0xffff, fold(sum16(f + 20, n - 20, ph)));
}

static void plain_frame_hex(void) {
    struct dsy_tuple t = tuple();
    struct dsy_pkt p;
    memset(&p, 0, sizeof p);
    p.off = 1;
    p.len = 3;
    uint8_t out[128];
    size_t n = dsy_frame(&t, &p, (const uint8_t *)"abc", 3, 0, out, sizeof out);
    check("plain_frame_hex length", 55, (long)n);
    check_hex("plain_frame_hex",
        "45000037123440004006148b0a0000010a0000029c4001bb010203050a0b0c0d80180201e04900000101080a000003e800000000616263",
        out, n);
}

static void ts_delta_and_seq_delta_apply(void) {
    struct dsy_tuple t = tuple();
    struct dsy_pkt p;
    memset(&p, 0, sizeof p);
    p.off = 1;
    p.len = 3;
    p.ts_delta = -1000;
    p.seq_delta = 1000000;
    uint8_t out[128];
    size_t n = dsy_frame(&t, &p, (const uint8_t *)"abc", 3, 0, out, sizeof out);
    check("ts_delta_and_seq_delta length", 55, (long)n);
    check("seq applies seq_delta", (long)(0x01020304u + 1 + 1000000), (long)rd32(out + 24));
    check("tsval applies ts_delta", 0, (long)rd32(out + 44));
    check("tsecr is zero", 0, (long)rd32(out + 48));
    verify("ts_delta", out, n);
}

static void ts_delta_positive(void) {
    struct dsy_tuple t = tuple();
    struct dsy_pkt p;
    memset(&p, 0, sizeof p);
    p.len = 3;
    p.ts_delta = 5;
    uint8_t out[128];
    dsy_frame(&t, &p, (const uint8_t *)"abc", 3, 0, out, sizeof out);
    check("positive ts_delta adds", 1005, (long)rd32(out + 44));
}

static void seq_wraps_below_zero(void) {
    struct dsy_tuple t = tuple();
    t.snd_nxt = 5;
    struct dsy_pkt p;
    memset(&p, 0, sizeof p);
    p.off = 0xffffffffu;
    p.len = 3;
    uint8_t out[128];
    dsy_frame(&t, &p, (const uint8_t *)"abc", 3, 0, out, sizeof out);
    check("seq wraps modulo 2^32", 4, (long)rd32(out + 24));
    t.snd_nxt = 0xfffffff0u;
    p.off = 0x20;
    dsy_frame(&t, &p, (const uint8_t *)"abc", 3, 0, out, sizeof out);
    check("seq wraps above 2^32", 0x10, (long)rd32(out + 24));
}

static void rel_offsets_seq(void) {
    struct dsy_tuple t = tuple();
    struct dsy_pkt p;
    memset(&p, 0, sizeof p);
    p.off = 10;
    p.len = 6;
    uint8_t out[128];
    size_t n = dsy_frame(&t, &p, (const uint8_t *)"def", 3, 3, out, sizeof out);
    check("rel frame length", 55, (long)n);
    check("seq includes rel", (long)(0x01020304u + 13), (long)rd32(out + 24));
    check_mem("payload copied", "def", out + 52, 3);
}

static void md5_option_present(void) {
    struct dsy_tuple t = tuple();
    struct dsy_pkt p;
    memset(&p, 0, sizeof p);
    p.len = 3;
    p.md5 = 1;
    uint8_t a[128], b[128];
    size_t n = dsy_frame(&t, &p, (const uint8_t *)"abc", 3, 0, a, sizeof a);
    check("md5 frame length", 20 + 20 + 12 + 20 + 3, (long)n);
    check("md5 data offset words", 13, a[32] >> 4);
    check("ts option kind", 8, a[42]);
    check("md5 kind", 19, a[52]);
    check("md5 length", 18, a[53]);
    check("md5 tail", 0, a[70]);
    check("md5 tail end", 0, a[71]);
    check_mem("payload after options", "abc", a + 72, 3);
    verify("md5", a, n);
    dsy_frame(&t, &p, (const uint8_t *)"abc", 3, 0, b, sizeof b);
    check("md5 digest random", 1, memcmp(a + 54, b + 54, 16) != 0);
}

static void md5_without_ts(void) {
    struct dsy_tuple t = tuple();
    t.ts_ok = 0;
    struct dsy_pkt p;
    memset(&p, 0, sizeof p);
    p.len = 3;
    p.md5 = 1;
    uint8_t a[128];
    size_t n = dsy_frame(&t, &p, (const uint8_t *)"abc", 3, 0, a, sizeof a);
    check("md5-only frame length", 20 + 20 + 20 + 3, (long)n);
    check("md5-only data offset", 10, a[32] >> 4);
    check("md5-only kind", 19, a[40]);
    check("md5-only length", 18, a[41]);
    check("md5-only tail", 0, a[58]);
    verify("md5-only", a, n);
}

static void no_ts_no_option(void) {
    struct dsy_tuple t = tuple();
    t.ts_ok = 0;
    struct dsy_pkt p;
    memset(&p, 0, sizeof p);
    p.len = 3;
    uint8_t out[128];
    size_t n = dsy_frame(&t, &p, (const uint8_t *)"abc", 3, 0, out, sizeof out);
    check("no option length", 43, (long)n);
    check("no option data offset", 5, out[32] >> 4);
    verify("no_ts", out, n);
}

static void header_fields(void) {
    struct dsy_tuple t = tuple();
    t.ttl = 7;
    struct dsy_pkt p;
    memset(&p, 0, sizeof p);
    p.len = 3;
    uint8_t out[128];
    dsy_frame(&t, &p, (const uint8_t *)"abc", 3, 0, out, sizeof out);
    check("ip version ihl", 0x45, out[0]);
    check("df set, no offset", 0x4000, out[6] << 8 | out[7]);
    check("id", 0x1234, out[4] << 8 | out[5]);
    check("ttl", 7, out[8]);
    check("protocol", 6, out[9]);
    check("flags psh ack", 0x18, out[33]);
    check("window", 0x0201, out[34] << 8 | out[35]);
    check("ack", 0x0a0b0c0d, (long)rd32(out + 28));
}

static void cap_too_small(void) {
    struct dsy_tuple t = tuple();
    struct dsy_pkt p;
    memset(&p, 0, sizeof p);
    p.len = 3;
    uint8_t out[128];
    check("cap one short", 0, (long)dsy_frame(&t, &p, (const uint8_t *)"abc", 3, 0, out, 54));
    check("cap exact", 55, (long)dsy_frame(&t, &p, (const uint8_t *)"abc", 3, 0, out, 55));
}

static void checksum_verifies(void) {
    struct dsy_tuple t = tuple();
    struct dsy_pkt p;
    memset(&p, 0, sizeof p);
    p.off = 3;
    p.len = 5;
    p.ts_delta = -7;
    uint8_t out[128];
    size_t n = dsy_frame(&t, &p, (const uint8_t *)"hello", 5, 0, out, sizeof out);
    verify("odd payload", out, n);
    uint8_t big[1500], fr[1600];
    memset(big, 0xff, sizeof big);
    p.len = 1120;
    n = dsy_frame(&t, &p, big, 1120, 0, fr, sizeof fr);
    verify("ff payload", fr, n);
}

struct ids {
    int n;
    uint16_t v[16];
};

static int keep_id(void *ctx, const uint8_t *b, size_t n) {
    struct ids *s = ctx;
    (void)n;
    if (s->n < 16) s->v[s->n] = (uint16_t)(b[4] << 8 | b[5]);
    s->n++;
    return 0;
}

static int no_hello(void *ctx) {
    (void)ctx;
    return -1;
}

static void ids_count_segments_past_zero(void) {
    static struct dsy_plan pl;
    static const uint16_t want[8] = {0xfffe, 0xfffe, 0xffff, 0xffff, 1, 1, 2, 3};
    struct dsy_tuple t = tuple();
    struct dsy_hello h = {0};
    struct ids got = {0};
    struct dsy_sink to = {keep_id, no_hello, &got};
    memset(&pl, 0, sizeof pl);
    pl.n = 2;
    pl.pkt[0] = (struct dsy_pkt){.len = 250, .rep = 2};
    pl.pkt[1] = (struct dsy_pkt){.len = 101, .rep = 1};
    t.snd_mss = 100;
    t.id = 0xfffe;
    check("ids_count_segments_past_zero", 0, dsy_emit(&t, &pl, &h, &to));
    check("ids_count_segments_past_zero: frames", 8, got.n);
    for (int i = 0; i < 8; i++) check("ids_count_segments_past_zero: id", want[i], got.v[i]);
    check("ids_count_segments_past_zero: the caller's tuple stays", 0xfffe, t.id);
}

static int emit_after_zeros(uint16_t end, uint8_t fake, uint32_t mss, int zeros_last) {
    static struct dsy_plan pl;
    struct dsy_tuple t = tuple();
    struct dsy_hello h = {0};
    struct ids got = {0};
    struct dsy_sink to = {keep_id, no_hello, &got};
    memset(&pl, 0, sizeof pl);
    pl.n = 2;
    pl.pkt[zeros_last] = (struct dsy_pkt){.off = 100, .len = 50, .ovl = 10, .rep = 1};
    pl.pkt[!zeros_last] = (struct dsy_pkt){.len = end, .fake = fake, .rep = 1};
    t.snd_mss = mss;
    int rc = dsy_emit(&t, &pl, &h, &to);
    return rc && got.n ? 99 : rc;
}

static void zeros_a_segment_ends_in_are_taken(void) {
    check("zeros_a_segment_ends_in_are_taken: ends before them", 0, emit_after_zeros(99, 0, 1000, 0));
    check("zeros_a_segment_ends_in_are_taken: ends where they start", DSY_ENOHOST, emit_after_zeros(100, 0, 1000, 0));
    check("zeros_a_segment_ends_in_are_taken: one short of their end", DSY_ENOHOST, emit_after_zeros(109, 0, 1000, 0));
    check("zeros_a_segment_ends_in_are_taken: covers them", 0, emit_after_zeros(110, 0, 1000, 0));
    check("zeros_a_segment_ends_in_are_taken: its first segment ends there", DSY_ENOHOST, emit_after_zeros(200, 0, 105, 0));
    check("zeros_a_segment_ends_in_are_taken: a decoy does not count", 0, emit_after_zeros(105, 1, 1000, 0));
    check("zeros_a_segment_ends_in_are_taken: nor a piece before them", 0, emit_after_zeros(105, 0, 1000, 1));
}

int main(void) {
    zeros_a_segment_ends_in_are_taken();
    ids_count_segments_past_zero();
    plain_frame_hex();
    ts_delta_and_seq_delta_apply();
    ts_delta_positive();
    seq_wraps_below_zero();
    rel_offsets_seq();
    md5_option_present();
    md5_without_ts();
    no_ts_no_option();
    header_fields();
    cap_too_small();
    checksum_verifies();
    return unit_done("dsyframematch");
}
