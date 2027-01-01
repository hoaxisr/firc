#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "unit.h"
#include "hpackread.h"
#include "hpack.h"

static unsigned char g_out[8192];
static unsigned char g_want[8192];
static struct hr_block g_blk;
static struct hr_ctx g_ctx;
static struct hpe g_e, g_e2;

static size_t unhex(const char *s, unsigned char *out) {
    size_t n = 0;
    while (*s) {
        if (*s == ' ') { s++; continue; }
        unsigned v;
        sscanf(s, "%2x", &v);
        out[n++] = (unsigned char)v;
        s += 2;
    }
    return n;
}

static void check_bytes(const char *what, const char *hex, const unsigned char *got, size_t got_n) {
    size_t n = unhex(hex, g_want);
    check(what, (long)n, (long)got_n);
    if (n == got_n) check_mem(what, g_want, got, n);
}

static void check_prefix(const char *what, const char *hex, const unsigned char *got, size_t got_n) {
    size_t n = unhex(hex, g_want);
    if (got_n < n) { check(what, (long)n, (long)got_n); return; }
    check_mem(what, g_want, got, n);
}

static size_t enc(struct hpe *e, const struct h2_field *f, size_t n) {
    return hpe_block(e, f, n, g_out, sizeof g_out);
}

static int decoded_as(struct hr_ctx *c, const unsigned char *d, size_t len, const struct h2_field *f, size_t n) {
    if (hr_decode_ctx(c, d, len, &g_blk)) return 0;
    if (g_blk.n != n) return 0;
    for (size_t i = 0; i < n; i++)
        if (strcmp(g_blk.f[i].name, f[i].name) || strcmp(g_blk.f[i].value, f[i].value)) return 0;
    return 1;
}

static const struct h2_field c41[] = {
    { ":method", "GET" }, { ":scheme", "http" }, { ":path", "/" }, { ":authority", "www.example.com" },
};
static const struct h2_field c42[] = {
    { ":method", "GET" }, { ":scheme", "http" }, { ":path", "/" }, { ":authority", "www.example.com" },
    { "cache-control", "no-cache" },
};
static const struct h2_field c43[] = {
    { ":method", "GET" }, { ":scheme", "https" }, { ":path", "/index.html" },
    { ":authority", "www.example.com" }, { "custom-key", "custom-value" },
};

static void t_rfc_c4(void) {
    /* catches: a wrong static index, a dynamic index counted from the oldest, or Huffman not applied */
    hpe_init(&g_e);
    hr_ctx_init(&g_ctx, 4096);
    size_t n = enc(&g_e, c41, 4);
    check_bytes("c4: C.4.1", "82 86 84 41 8c f1 e3 c2 e5 f2 3a 6b a0 ab 90 f4 ff", g_out, n);
    check("c4: C.4.1 decodes", 1, decoded_as(&g_ctx, g_out, n, c41, 4));
    n = enc(&g_e, c42, 5);
    check_bytes("c4: C.4.2", "82 86 84 be 58 86 a8 eb 10 64 9c bf", g_out, n);
    check("c4: C.4.2 decodes", 1, decoded_as(&g_ctx, g_out, n, c42, 5));
    n = enc(&g_e, c43, 5);
    check_bytes("c4: C.4.3",
                "82 87 85 bf 40 88 25 a8 49 e9 5b a9 7d 7f 89 25 a8 49 e9 5b b8 e8 b4 bf", g_out, n);
    check("c4: C.4.3 decodes", 1, decoded_as(&g_ctx, g_out, n, c43, 5));
    check("c4: decoder table 164", 164, (long)g_ctx.size);
}

static void huff_case(const char *s, size_t want_len, const char *hex) {
    char what[80];
    snprintf(what, sizeof what, "huffman: \"%s\" length", s);
    check(what, (long)want_len, (long)hpe_huff_len(s, strlen(s)));
    if (!hex) return;
    memset(g_out, 0, sizeof g_out);
    size_t n = hpe_huff(g_out, s, strlen(s));
    snprintf(what, sizeof what, "huffman: \"%s\" bytes", s);
    check_bytes(what, hex, g_out, n);
}

static void t_huffman(void) {
    /* catches: wrong code table, padding with zeros, or Huffman when merely equal */
    huff_case("gzip", 3, "9b d9 ab");
    huff_case("a.example", 7, "1a e5 f2 3a 6b a0 bf");
    huff_case("/xp/abc", 6, "63 cd 6c 0e 32 7f");
    huff_case("PUT", 3, NULL);
    huff_case("XXXX", 4, NULL);
    huff_case("1000000", 5, "08 00 00 00 1f");
    static const struct h2_field put[] = { { "x-a", "PUT" } };
    hpe_init(&g_e);
    size_t n = enc(&g_e, put, 1);
    check_bytes("huffman: equal length goes raw", "40 03 78 2d 61 03 50 55 54", g_out, n);
}

static void t_newest_static_name(void) {
    /* catches: the first static index of a name used instead of the newest, or Huffman when not shorter */
    static const struct h2_field m[] = { { ":method", "PUT" } };
    static const struct h2_field cl[] = { { "content-length", "0" } };
    static const struct h2_field pa[] = { { ":path", "/x" } };
    static const struct h2_field sc[] = { { ":scheme", "ftp" } };
    hpe_init(&g_e);
    hr_ctx_init(&g_ctx, 4096);
    size_t n = enc(&g_e, m, 1);
    check_bytes("static name: :method PUT", "43 03 50 55 54", g_out, n);
    check("static name: :method PUT decodes", 1, decoded_as(&g_ctx, g_out, n, m, 1));
    n = enc(&g_e, cl, 1);
    check_bytes("static name: content-length 0", "5c 01 30", g_out, n);
    n = enc(&g_e, pa, 1);
    check_prefix("static name: :path by 5", "45", g_out, n);
    n = enc(&g_e, sc, 1);
    check_prefix("static name: :scheme by 7", "47", g_out, n);
    static const struct h2_field mp[] = { { ":method", "PATCH" } };
    n = enc(&g_e, mp, 1);
    check_bytes("static name: over a dynamic one", "43 05 50 41 54 43 48", g_out, n);
    static const struct h2_field xb[] = { { "x-a", "b" } }, xc[] = { { "x-a", "c" } }, xd[] = { { "x-a", "d" } };
    hpe_init(&g_e);
    hr_ctx_init(&g_ctx, 4096);
    n = enc(&g_e, xb, 1);
    check_bytes("dynamic name: first", "40 03 78 2d 61 01 62", g_out, n);
    check("dynamic name: first decodes", 1, decoded_as(&g_ctx, g_out, n, xb, 1));
    n = enc(&g_e, xc, 1);
    check_bytes("dynamic name: second", "7e 01 63", g_out, n);
    check("dynamic name: second decodes", 1, decoded_as(&g_ctx, g_out, n, xc, 1));
    n = enc(&g_e, xd, 1);
    check_bytes("dynamic name: the newest", "7e 01 64", g_out, n);
    check("dynamic name: the newest decodes", 1, decoded_as(&g_ctx, g_out, n, xd, 1));
}

static char g_ref[5000];
static const struct h2_field b1[] = {
    { ":authority", "a.example" }, { ":method", "GET" }, { "user-agent", "ua1" },
};

static void t_eviction_go(void) {
    /* catches: eviction of the newest, size counted without 32, or a full table not exactly filled */
    memset(g_ref, 'X', 3961);
    g_ref[3961] = '\0';
    const struct h2_field b2[] = { { "referer", g_ref } };
    static const struct h2_field b3[] = { { "x-a", "b" } };
    hpe_init(&g_e);
    hr_ctx_init(&g_ctx, 4096);
    size_t n = enc(&g_e, b1, 3);
    check_bytes("evict: block 1", "41 87 1a e5 f2 3a 6b a0 bf 82 7a 82 b4 61", g_out, n);
    check("evict: block 1 decodes", 1, decoded_as(&g_ctx, g_out, n, b1, 3));
    n = enc(&g_e, b2, 1);
    check("evict: block 2 length", 3965, (long)n);
    check_prefix("evict: block 2 starts", "73 7f fa 1d", g_out, n);
    check("evict: block 2 decodes", 1, decoded_as(&g_ctx, g_out, n, b2, 1));
    check("evict: decoder table full", 4096, (long)g_ctx.size);
    static const struct h2_field au[] = { { ":authority", "a.example" } };
    n = enc(&g_e, au, 1);
    check_bytes("evict: a full table keeps the oldest", "c0", g_out, n);
    n = enc(&g_e, b3, 1);
    check_bytes("evict: block 3", "40 03 78 2d 61 01 62", g_out, n);
    check("evict: block 3 decodes", 1, decoded_as(&g_ctx, g_out, n, b3, 1));
    n = enc(&g_e, b1, 3);
    check_bytes("evict: block 4", "41 87 1a e5 f2 3a 6b a0 bf 82 7a 82 b4 61", g_out, n);
    check("evict: block 4 decodes", 1, decoded_as(&g_ctx, g_out, n, b1, 3));
    n = enc(&g_e, b1, 3);
    check_bytes("evict: block 5", "bf 82 be", g_out, n);
    check("evict: block 5 decodes", 1, decoded_as(&g_ctx, g_out, n, b1, 3));
    check("evict: decoder table 132", 132, (long)g_ctx.size);
    memset(g_ref, 'X', 2000);
    g_ref[2000] = '\0';
    const struct h2_field ca[] = { { "x-a", g_ref } }, cb[] = { { "x-b", g_ref } }, cc[] = { { "x-c", g_ref } };
    hpe_init(&g_e);
    hr_ctx_init(&g_ctx, 4096);
    n = enc(&g_e, ca, 1);
    check("churn: a length", 2008, (long)n);
    check_prefix("churn: a", "40 03 78 2d 61 7f d1 0e 58", g_out, n);
    check("churn: a decodes", 1, decoded_as(&g_ctx, g_out, n, ca, 1));
    n = enc(&g_e, cb, 1);
    check("churn: b decodes", 1, decoded_as(&g_ctx, g_out, n, cb, 1));
    n = enc(&g_e, cc, 1);
    check("churn: c length", 2008, (long)n);
    check("churn: c decodes", 1, decoded_as(&g_ctx, g_out, n, cc, 1));
    n = enc(&g_e, cb, 1);
    check_bytes("churn: b indexed", "bf", g_out, n);
    n = enc(&g_e, ca, 1);
    check("churn: a again length", 2008, (long)n);
    check("churn: a again decodes", 1, decoded_as(&g_ctx, g_out, n, ca, 1));
    n = enc(&g_e, cc, 1);
    check_bytes("churn: c indexed", "bf", g_out, n);
    n = enc(&g_e, ca, 1);
    check_bytes("churn: a indexed", "be", g_out, n);
}

static void t_too_big_not_indexed(void) {
    /* catches: an entry larger than the table added, or the table cleared by it */
    memset(g_ref, 'X', 4132);
    g_ref[4132] = '\0';
    const struct h2_field big[] = { { "referer", g_ref } };
    hpe_init(&g_e);
    hr_ctx_init(&g_ctx, 4096);
    size_t n = enc(&g_e, b1, 3);
    check("too big: block 1 decodes", 1, decoded_as(&g_ctx, g_out, n, b1, 3));
    memset(g_ref, 'X', 4057);
    g_ref[4057] = '\0';
    const struct h2_field full[] = { { "referer", g_ref } };
    hpe_init(&g_e2);
    n = hpe_block(&g_e2, full, 1, g_out, sizeof g_out);
    check("too big: exactly 4096 length", 4061, (long)n);
    check_prefix("too big: exactly 4096 indexed", "73 7f da 1e", g_out, n);
    n = hpe_block(&g_e2, full, 1, g_out, sizeof g_out);
    check_bytes("too big: exactly 4096 then by index", "be", g_out, n);
    memset(g_ref, 'X', 4132);
    g_ref[4132] = '\0';
    n = enc(&g_e, big, 1);
    check("too big: length", 4137, (long)n);
    check_prefix("too big: starts", "0f 24 7f a5 1f", g_out, n);
    check("too big: decodes", 1, decoded_as(&g_ctx, g_out, n, big, 1));
    n = enc(&g_e, b1, 3);
    check_bytes("too big: block 1 again", "bf 82 be", g_out, n);
    check("too big: block 1 again decodes", 1, decoded_as(&g_ctx, g_out, n, b1, 3));
}

static void t_size_update_go(void) {
    /* catches: the minimum dropped, the update repeated or placed after a field, or no clamp */
    hpe_init(&g_e);
    hr_ctx_init(&g_ctx, 4096);
    size_t n = enc(&g_e, b1, 3);
    decoded_as(&g_ctx, g_out, n, b1, 3);
    hpe_set_max(&g_e, 0);
    hpe_set_max(&g_e, 4096);
    n = enc(&g_e, b1, 3);
    check_bytes("update: min then max",
                "20 3f e1 1f 41 87 1a e5 f2 3a 6b a0 bf 82 7a 82 b4 61", g_out, n);
    check("update: min then max decodes", 1, decoded_as(&g_ctx, g_out, n, b1, 3));
    check("update: two updates seen", 2, (long)g_blk.nupd);
    n = enc(&g_e, b1, 3);
    check_bytes("update: none after", "bf 82 be", g_out, n);
    hpe_set_max(&g_e, 4096);
    hpe_set_max(&g_e, 4096);
    n = enc(&g_e, b1, 3);
    check_bytes("update: equal sent once", "3f e1 1f bf 82 be", g_out, n);
    check("update: equal decodes", 1, decoded_as(&g_ctx, g_out, n, b1, 3));
    n = enc(&g_e, b1, 3);
    check_bytes("update: none after equal", "bf 82 be", g_out, n);
    hpe_set_max(&g_e, 8192);
    n = enc(&g_e, b1, 3);
    check_bytes("update: clamped to 4096", "3f e1 1f bf 82 be", g_out, n);
    check("update: clamped decodes", 1, decoded_as(&g_ctx, g_out, n, b1, 3));
    n = enc(&g_e, b1, 3);
    check_bytes("update: none after clamp", "bf 82 be", g_out, n);
    hpe_set_max(&g_e, 100);
    n = enc(&g_e, b1, 3);
    check_bytes("update: shrink to 100", "3f 45 bf 82 be", g_out, n);
    check("update: shrink decodes", 1, decoded_as(&g_ctx, g_out, n, b1, 3));
    n = enc(&g_e, b1, 3);
    check_bytes("update: none after shrink", "bf 82 be", g_out, n);
    hpe_set_max(&g_e, 50);
    n = enc(&g_e, b1, 3);
    check_bytes("update: shrink to 50 evicts",
                "3f 13 01 87 1a e5 f2 3a 6b a0 bf 82 be", g_out, n);
    check("update: shrink to 50 decodes", 1, decoded_as(&g_ctx, g_out, n, b1, 3));
    hpe_set_max(&g_e, 31);
    n = enc(&g_e, b1, 3);
    check_bytes("update: 31 on two bytes", "3f 00 01 87 1a e5 f2 3a 6b a0 bf 82 0f 2b 82 b4 61", g_out, n);
    check("update: 31 decodes", 1, decoded_as(&g_ctx, g_out, n, b1, 3));
}

static void t_bound_refuses_untouched(void) {
    /* catches: a refused block that still changed the table */
    static const struct h2_field f[] = { { "x-a", "b" }, { ":authority", "a.example" } };
    check("bound: by hand", 61, (long)hpe_bound(f, 2));
    hpe_init(&g_e);
    hpe_init(&g_e2);
    enc(&g_e, b1, 3);
    enc(&g_e2, b1, 3);
    hpe_set_max(&g_e, 100);
    hpe_set_max(&g_e2, 100);
    check("bound: one short refused", 0, (long)hpe_block(&g_e, f, 2, g_out, hpe_bound(f, 2) - 1));
    size_t n = enc(&g_e, f, 2);
    unsigned char a[64];
    memcpy(a, g_out, n);
    size_t m = enc(&g_e2, f, 2);
    check("bound: same length as fresh", (long)m, (long)n);
    check_mem("bound: same bytes as fresh", g_out, a, m < n ? m : n);
    check_bytes("bound: update kept", "3f 45 40 03 78 2d 61 01 62 41 87 1a e5 f2 3a 6b a0 bf", a, n);
    n = enc(&g_e, b1, 3);
    m = hpe_block(&g_e2, b1, 3, g_out + 4096, 4096);
    check_bytes("bound: next block", "be 82 7a 82 b4 61", g_out, n);
    check("bound: next block same length", (long)m, (long)n);
    check_mem("bound: next block same bytes", g_out + 4096, g_out, m < n ? m : n);
    check("bound: exact cap accepted", 1, hpe_block(&g_e, b1, 3, g_out, hpe_bound(b1, 3)) > 0);
}

static void t_decoder_rfc(void) {
    /* catches: a test decoder that would agree with a broken encoder */
    static const struct h2_field c31[] = {
        { ":method", "GET" }, { ":scheme", "http" }, { ":path", "/" }, { ":authority", "www.example.com" },
    };
    unsigned char d[256];
    size_t n;
    hr_ctx_init(&g_ctx, 4096);
    n = unhex("8286 8441 0f77 7777 2e65 7861 6d70 6c65 2e63 6f6d", d);
    check("decoder: C.3.1", 1, decoded_as(&g_ctx, d, n, c31, 4));
    check("decoder: C.3.1 kind", 'a', g_blk.f[3].kind);
    check("decoder: C.3.1 size", 57, (long)g_ctx.size);
    n = unhex("8286 84be 5808 6e6f 2d63 6163 6865", d);
    check("decoder: C.3.2", 1, decoded_as(&g_ctx, d, n, c42, 5));
    check("decoder: C.3.2 size", 110, (long)g_ctx.size);
    n = unhex("8287 85bf 400a 6375 7374 6f6d 2d6b 6579 0c63 7573 746f 6d2d 7661 6c75 65", d);
    check("decoder: C.3.3", 1, decoded_as(&g_ctx, d, n, c43, 5));
    check("decoder: C.3.3 size", 164, (long)g_ctx.size);
    check("decoder: C.3.3 entries", 3, (long)g_ctx.n);
    n = unhex("20 3f e1 1f 82", d);
    check("decoder: update to 0", 0, hr_decode_ctx(&g_ctx, d, n, &g_blk));
    check("decoder: update to 0 empties", 0, (long)g_ctx.size);

    static const struct h2_field c61[] = {
        { ":status", "302" }, { "cache-control", "private" },
        { "date", "Mon, 21 Oct 2013 20:13:21 GMT" }, { "location", "https://www.example.com" },
    };
    static const struct h2_field c62[] = {
        { ":status", "307" }, { "cache-control", "private" },
        { "date", "Mon, 21 Oct 2013 20:13:21 GMT" }, { "location", "https://www.example.com" },
    };
    static const struct h2_field c63[] = {
        { ":status", "200" }, { "cache-control", "private" },
        { "date", "Mon, 21 Oct 2013 20:13:22 GMT" }, { "location", "https://www.example.com" },
        { "content-encoding", "gzip" },
        { "set-cookie", "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1" },
    };
    hr_ctx_init(&g_ctx, 256);
    n = unhex("4882 6402 5885 aec3 771a 4b61 96d0 7abe 9410 54d4 44a8 2005 9504 0b81 66e0 82a6"
              "2d1b ff6e 919d 29ad 1718 63c7 8f0b 97c8 e9ae 82ae 43d3", d);
    check("decoder: C.6.1", 1, decoded_as(&g_ctx, d, n, c61, 4));
    check("decoder: C.6.1 huffman value", 1, g_blk.f[1].hvalue);
    check("decoder: C.6.1 size", 222, (long)g_ctx.size);
    n = unhex("4883 640e ffc1 c0bf", d);
    check("decoder: C.6.2", 1, decoded_as(&g_ctx, d, n, c62, 4));
    check("decoder: C.6.2 size", 222, (long)g_ctx.size);
    n = unhex("88c1 6196 d07a be94 1054 d444 a820 0595 040b 8166 e084 a62d 1bff c05a 839b d9ab"
              "77ad 94e7 821d d7f2 e6c7 b335 dfdf cd5b 3960 d5af 2708 7f36 72c1 ab27 0fb5 291f"
              "9587 3160 65c0 03ed 4ee5 b106 3d50 07", d);
    check("decoder: C.6.3", 1, decoded_as(&g_ctx, d, n, c63, 6));
    check("decoder: C.6.3 size", 215, (long)g_ctx.size);
    check("decoder: C.6.3 entries", 3, (long)g_ctx.n);

    hr_ctx_init(&g_ctx, 4096);
    n = unhex("00 01 61 81 1f", d);
    check("decoder: 3 bits of padding", 0, hr_decode_ctx(&g_ctx, d, n, &g_blk));
    check_str("decoder: padded value", "a", g_blk.f[0].value);
    n = unhex("00 01 61 82 1f ff", d);
    check("decoder: 11 bits of padding refused", -1, hr_decode_ctx(&g_ctx, d, n, &g_blk));
    n = unhex("00 01 61 81 18", d);
    check("decoder: zero padding refused", -1, hr_decode_ctx(&g_ctx, d, n, &g_blk));
    n = unhex("3f e1 1f 82", d);
    check("decoder: update first", 0, hr_decode_ctx(&g_ctx, d, n, &g_blk));
    check("decoder: update counted", 1, (long)g_blk.nupd);
    check("decoder: update value", 4096, (long)g_blk.upd[0]);
    n = unhex("82 3f e1 1f", d);
    check("decoder: update after a field refused", -1, hr_decode_ctx(&g_ctx, d, n, &g_blk));
    hr_ctx_init(&g_ctx, 256);
    n = unhex("3f e1 1f 82", d);
    check("decoder: update above settings refused", -1, hr_decode_ctx(&g_ctx, d, n, &g_blk));
    n = unhex("1001 6101 62", d);
    check("decoder: never indexed", 0, hr_decode_ctx(&g_ctx, d, n, &g_blk));
    check("decoder: never indexed kind", 'v', g_blk.f[0].kind);
    check("decoder: never indexed not added", 0, (long)g_ctx.n);
}

static void t_empty_refused(void) {
    /* catches: an empty field list encoded, or its refusal consuming the pending size update */
    hpe_init(&g_e);
    hpe_set_max(&g_e, 100);
    check("empty: refused with -1", -1, (long)hpe_block(&g_e, b1, 0, g_out, sizeof g_out));
    check_prefix("empty: the update still leads the next block", "3f 45", g_out, enc(&g_e, b1, 3));
}

static uint8_t *hdup(const unsigned char *p, size_t n) {
    uint8_t *m = malloc(n ? n : 1);
    if (n) memcpy(m, p, n);
    return m;
}

static void t_huffman_decode(void) {
    static const unsigned char rfc[] = { 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff };
    uint8_t out[64];
    uint8_t *in = hdup(rfc, sizeof rfc);
    check("huffman decode: RFC 7541 C.4.1 length", 15, hpack_huff_decode(in, sizeof rfc, out, sizeof out));
    check_mem("huffman decode: RFC 7541 C.4.1 bytes", "www.example.com", out, 15);
    check("huffman decode: output exactly cap", 15, hpack_huff_decode(in, sizeof rfc, out, 15));
    check("huffman decode: output over cap", -1, hpack_huff_decode(in, sizeof rfc, out, 14));
    check("huffman decode: cap 0", -1, hpack_huff_decode(in, sizeof rfc, out, 0));
    free(in);

    unsigned char bad[13];
    memcpy(bad, rfc, sizeof rfc);
    bad[12] = 0xff;
    in = hdup(bad, 13);
    check("huffman decode: padding of 13 bits", -1, hpack_huff_decode(in, 13, out, sizeof out));
    free(in);
    memcpy(bad, rfc, sizeof rfc);
    bad[11] = 0xfe;
    in = hdup(bad, 12);
    check("huffman decode: padding not all ones", -1, hpack_huff_decode(in, 12, out, sizeof out));
    free(in);

    in = hdup((const unsigned char *)"\xff\xff\xff\xff", 4);
    check("huffman decode: EOS inside", -1, hpack_huff_decode(in, 4, out, sizeof out));
    free(in);
    in = hdup((const unsigned char *)"\xff", 1);
    check("huffman decode: 8 bits of padding", -1, hpack_huff_decode(in, 1, out, sizeof out));
    free(in);
    in = hdup((const unsigned char *)"", 0);
    check("huffman decode: empty", 0, hpack_huff_decode(in, 0, out, sizeof out));
    free(in);

    unsigned char all[256], enc[1024], back[256];
    for (int i = 0; i < 256; i++) all[i] = (unsigned char)i;
    size_t n = hpe_huff(enc, (const char *)all, 256);
    in = hdup(enc, n);
    check("huffman decode: every byte round trips, length", 256, hpack_huff_decode(in, n, back, sizeof back));
    check_mem("huffman decode: every byte round trips", all, back, 256);
    free(in);
    for (size_t k = 0; k < n; k++) {
        in = hdup(enc, k);
        int rc = hpack_huff_decode(in, k, back, sizeof back);
        check("huffman decode: a cut stream is never read past", 1, rc >= -1 && rc <= 256);
        free(in);
    }
}


struct hd_got { char f[16][2][128]; size_t n; };
static struct hpd g_hd;
static struct hpd_scratch g_hs;

static void hd_take(void *arg, const unsigned char *name, size_t nl, const unsigned char *value, size_t vl) {
    struct hd_got *g = arg;
    if (g->n >= 16 || nl >= 128 || vl >= 128) return;
    memcpy(g->f[g->n][0], name, nl);
    g->f[g->n][0][nl] = 0;
    memcpy(g->f[g->n][1], value, vl);
    g->f[g->n][1][vl] = 0;
    g->n++;
}

static int hd_run(const char *hex, struct hd_got *g) {
    static unsigned char in[1024];
    size_t n = unhex(hex, in);
    memset(g, 0, sizeof *g);
    return hpd_block(&g_hd, &g_hs, in, n, hd_take, g);
}

static int hd_fields(const struct hd_got *g, const char *const *want, size_t n) {
    if (g->n != n) return 0;
    for (size_t i = 0; i < n; i++)
        if (strcmp(g->f[i][0], want[2 * i]) || strcmp(g->f[i][1], want[2 * i + 1])) return 0;
    return 1;
}

static int hd_table(const char *const *want, size_t n, uint32_t size) {
    if (g_hd.n != n || g_hd.size != size) return 0;
    for (size_t i = 0; i < n; i++) {
        const struct hpe_ent *e = &g_hd.ent[g_hd.n - 1 - i];
        size_t nl = strlen(want[2 * i]), vl = strlen(want[2 * i + 1]);
        if (e->nl != nl || e->vl != vl || memcmp(g_hd.data + e->off, want[2 * i], nl) ||
            memcmp(g_hd.data + e->off + nl, want[2 * i + 1], vl))
            return 0;
    }
    return 1;
}

static void hd_series(const char *what, uint32_t max, const char *const *hex, const char *const *const *fields,
                      const size_t *fn, const char *const *const *table, const size_t *tn, const uint32_t *size) {
    hpd_init(&g_hd, max);
    for (int i = 0; i < 3; i++) {
        struct hd_got g;
        char w[96];
        snprintf(w, sizeof w, "%s.%d: decodes", what, i + 1);
        check(w, 0, hd_run(hex[i], &g));
        snprintf(w, sizeof w, "%s.%d: fields", what, i + 1);
        check(w, 1, hd_fields(&g, fields[i], fn[i]));
        snprintf(w, sizeof w, "%s.%d: table", what, i + 1);
        check(w, 1, hd_table(table[i], tn[i], size[i]));
    }
}

static const char *const g_req1[] = { ":method", "GET", ":scheme", "http", ":path", "/", ":authority",
                                      "www.example.com" };
static const char *const g_req2[] = { ":method", "GET", ":scheme", "http", ":path", "/", ":authority",
                                      "www.example.com", "cache-control", "no-cache" };
static const char *const g_req3[] = { ":method", "GET", ":scheme", "https", ":path", "/index.html", ":authority",
                                      "www.example.com", "custom-key", "custom-value" };
static const char *const g_reqt1[] = { ":authority", "www.example.com" };
static const char *const g_reqt2[] = { "cache-control", "no-cache", ":authority", "www.example.com" };
static const char *const g_reqt3[] = { "custom-key", "custom-value", "cache-control", "no-cache", ":authority",
                                       "www.example.com" };
static const char *const g_rsp1[] = { ":status", "302", "cache-control", "private", "date",
                                      "Mon, 21 Oct 2013 20:13:21 GMT", "location", "https://www.example.com" };
static const char *const g_rsp2[] = { ":status", "307", "cache-control", "private", "date",
                                      "Mon, 21 Oct 2013 20:13:21 GMT", "location", "https://www.example.com" };
static const char *const g_rsp3[] = { ":status", "200", "cache-control", "private", "date",
                                      "Mon, 21 Oct 2013 20:13:22 GMT", "location", "https://www.example.com",
                                      "content-encoding", "gzip", "set-cookie",
                                      "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1" };
static const char *const g_rspt1[] = { "location", "https://www.example.com", "date", "Mon, 21 Oct 2013 20:13:21 GMT",
                                       "cache-control", "private", ":status", "302" };
static const char *const g_rspt2[] = { ":status", "307", "location", "https://www.example.com", "date",
                                       "Mon, 21 Oct 2013 20:13:21 GMT", "cache-control", "private" };
static const char *const g_rspt3[] = { "set-cookie", "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1",
                                       "content-encoding", "gzip", "date", "Mon, 21 Oct 2013 20:13:22 GMT" };

static void t_hpd_rfc(void) {
    static const char *const *const req[3] = { g_req1, g_req2, g_req3 };
    static const char *const *const reqt[3] = { g_reqt1, g_reqt2, g_reqt3 };
    static const size_t reqn[3] = { 4, 5, 5 }, reqtn[3] = { 1, 2, 3 };
    static const uint32_t reqs[3] = { 57, 110, 164 };
    static const char *const c3[3] = { "8286 8441 0f77 7777 2e65 7861 6d70 6c65 2e63 6f6d",
                                       "8286 84be 5808 6e6f 2d63 6163 6865",
                                       "8287 85bf 400a 6375 7374 6f6d 2d6b 6579 0c63 7573 746f 6d2d 7661 6c75 65" };
    static const char *const c4[3] = { "8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff", "8286 84be 5886 a8eb 1064 9cbf",
                                       "8287 85bf 4088 25a8 49e9 5ba9 7d7f 8925 a849 e95b b8e8 b4bf" };
    hd_series("hpd C.3", 4096, c3, req, reqn, reqt, reqtn, reqs);
    hd_series("hpd C.4", 4096, c4, req, reqn, reqt, reqtn, reqs);
    static const char *const *const rsp[3] = { g_rsp1, g_rsp2, g_rsp3 };
    static const char *const *const rspt[3] = { g_rspt1, g_rspt2, g_rspt3 };
    static const size_t rspn[3] = { 4, 4, 6 }, rsptn[3] = { 4, 4, 3 };
    static const uint32_t rsps[3] = { 222, 222, 215 };
    static const char *const c5[3] = {
        "4803 3330 3258 0770 7269 7661 7465 611d 4d6f 6e2c 2032 3120 4f63 7420 3230 3133 2032 303a 3133 3a32 3120 "
        "474d 546e 1768 7474 7073 3a2f 2f77 7777 2e65 7861 6d70 6c65 2e63 6f6d",
        "4803 3330 37c1 c0bf",
        "88c1 611d 4d6f 6e2c 2032 3120 4f63 7420 3230 3133 2032 303a 3133 3a32 3220 474d 54c0 5a04 677a 6970 7738 "
        "666f 6f3d 4153 444a 4b48 514b 425a 584f 5157 454f 5049 5541 5851 5745 4f49 553b 206d 6178 2d61 6765 3d33 "
        "3630 303b 2076 6572 7369 6f6e 3d31" };
    static const char *const c6[3] = {
        "4882 6402 5885 aec3 771a 4b61 96d0 7abe 9410 54d4 44a8 2005 9504 0b81 66e0 82a6 2d1b ff6e 919d 29ad 1718 "
        "63c7 8f0b 97c8 e9ae 82ae 43d3",
        "4883 640e ffc1 c0bf",
        "88c1 6196 d07a be94 1054 d444 a820 0595 040b 8166 e084 a62d 1bff c05a 839b d9ab 77ad 94e7 821d d7f2 e6c7 "
        "b335 dfdf cd5b 3960 d5af 2708 7f36 72c1 ab27 0fb5 291f 9587 3160 65c0 03ed 4ee5 b106 3d50 07" };
    hd_series("hpd C.5", 256, c5, rsp, rspn, rspt, rsptn, rsps);
    hd_series("hpd C.6", 256, c6, rsp, rspn, rspt, rsptn, rsps);
}

static void t_hpd_refusals(void) {
    struct hd_got g;
    hpd_init(&g_hd, 4096);
    check("hpd: index 0 refused", -1, hd_run("80", &g));
    hpd_init(&g_hd, 4096);
    check("hpd: an index past the table refused", -1, hd_run("be", &g));
    hpd_init(&g_hd, 4096);
    check("hpd: a literal name index past the table refused", -1, hd_run("7f00 0161", &g));
    hpd_init(&g_hd, 4096);
    check("hpd: a size update above the limit refused", -1, hd_run("3fe2 1f", &g));
    hpd_init(&g_hd, 4096);
    check("hpd: a size update at the limit taken", 0, hd_run("3fe1 1f82", &g));
    hpd_init(&g_hd, 4096);
    check("hpd: a size update after a field refused", -1, hd_run("8220", &g));
    hpd_init(&g_hd, 4096);
    check("hpd: an integer past 32 bits refused", -1, hd_run("ffff ffff ffff 7f", &g));
    hpd_init(&g_hd, 4096);
    check("hpd: an integer cut short refused", -1, hd_run("ff80", &g));
    hpd_init(&g_hd, 4096);
    check("hpd: a string longer than the block refused", -1, hd_run("4005 6162", &g));
    hpd_init(&g_hd, 4096);
    check("hpd: a Huffman string with bad padding refused", -1, hd_run("0081 0081 00", &g));
    hpd_init(&g_hd, 4096);
    check("hpd: an empty block decodes to nothing", 0, hd_run("", &g));
    check("hpd: an empty block, no field", 0, (long)g.n);
}

static void t_hpd_table(void) {
    struct hd_got g;
    hpd_init(&g_hd, 4096);
    check("hpd: an entry into the table", 0, hd_run("4001 6101 62", &g));
    check("hpd: a size update to 0 empties the table", 0, hd_run("2082", &g));
    check("hpd: the table is empty after it", 1, g_hd.n == 0 && g_hd.size == 0);
    check("hpd: the old entry is gone", -1, hd_run("be", &g));
    hpd_init(&g_hd, 64);
    check("hpd: an entry larger than the table", 0,
          hd_run("4001 6120 6262 6262 6262 6262 6262 6262 6262 6262 6262 6262 6262 6262 6262 6262 6262 6262", &g));
    check("hpd: it empties the table and is not kept, but it is a field", 1,
          g_hd.n == 0 && g_hd.size == 0 && g.n == 1 && strlen(g.f[0][1]) == 32);
    hpd_init(&g_hd, 60);
    check("hpd: one entry of 34 bytes", 0, hd_run("4001 6101 62", &g));
    check("hpd: a new entry named by the old one, which it evicts", 0, hd_run("7e01 63", &g));
    check("hpd: the name survives its own eviction", 1,
          g.n == 1 && !strcmp(g.f[0][0], "a") && !strcmp(g.f[0][1], "c") && g_hd.n == 1 && g_hd.size == 34);
    hpd_init(&g_hd, 4096);
    static unsigned char big[HPD_STR + 8];
    big[0] = 0x00;
    big[1] = 0x01;
    big[2] = 'a';
    big[3] = 0x7f;
    size_t len = HPD_STR + 1 - 127, at = 4;
    while (len >= 128) {
        big[at++] = (unsigned char)(0x80 | (len & 0x7f));
        len >>= 7;
    }
    big[at++] = (unsigned char)len;
    unsigned char *in = malloc(at + HPD_STR + 1);
    if (!in) return;
    memcpy(in, big, at);
    memset(in + at, 'x', HPD_STR + 1);
    check("hpd: a string past HPD_STR refused", -1, hpd_block(&g_hd, &g_hs, in, at + HPD_STR + 1, hd_take, &g));
    free(in);
}

static void t_firefox_style(void) {
    static const struct { const char *name, *value, *first, *again; } F[] = {
        { ":path", "/", "84", "84" },
        { ":path", "/index.html", "05 88 60 d5 48 5f 2b ce 9a 68", "05 88 60 d5 48 5f 2b ce 9a 68" },
        { ":path", "/<<<<", "05 89 63 ff e7 ff cf ff 9f ff 3f", "05 89 63 ff e7 ff cf ff 9f ff 3f" },
        { "authorization", "Bearer x", "1f 08 86 ba 51 d8 5b 14 f3", "1f 08 86 ba 51 d8 5b 14 f3" },
        { "cookie", "aaaaaaaaaaaaaaaaaaa", "1f 11 8c 18 c6 31 8c 63 18 c6 31 8c 63 18 c7",
          "1f 11 8c 18 c6 31 8c 63 18 c6 31 8c 63 18 c7" },
        { "cookie", "aaaaaaaaaaaaaaaaaaaa", "60 8d 18 c6 31 8c 63 18 c6 31 8c 63 18 c6 3f", "be" },
        { "x-a", "b", "40 03 78 2d 61 01 62", "be" },
    };
    char what[96];
    hpe_init(&g_e);
    g_e.style = (struct hpe_style){ .path = 5, .all_paths = 1, .secrets = 1 };
    for (size_t i = 0; i < sizeof F / sizeof *F; i++) {
        const struct h2_field f = { F[i].name, F[i].value };
        for (int k = 0; k < 2; k++) {
            snprintf(what, sizeof what, "firefox: %s %s%s", F[i].name, F[i].value, k ? ", again" : "");
            size_t n = enc(&g_e, &f, 1);
            check_bytes(what, k ? F[i].again : F[i].first, g_out, n);
        }
    }
    static const struct h2_field lt = { ":path", "/<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<" };
    check("firefox: the bound covers a path longer in Huffman", 0, (long)hpe_block(&g_e, &lt, 1, g_out, 80));
    hpe_init(&g_e);
    static const struct h2_field auth = { "authorization", "Bearer x" };
    size_t n = enc(&g_e, &auth, 1);
    check_prefix("no style: authorization goes to the table", "57", g_out, n);
}

int main(void) {
    t_huffman_decode();
    t_rfc_c4();
    t_huffman();
    t_newest_static_name();
    t_firefox_style();
    t_eviction_go();
    t_too_big_not_indexed();
    t_size_update_go();
    t_bound_refuses_untouched();
    t_decoder_rfc();
    t_empty_refused();
    t_hpd_rfc();
    t_hpd_refusals();
    t_hpd_table();
    return unit_done("hpackmatch");
}
