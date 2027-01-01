#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "unit.h"
#include "../src/lib/scrypto.h"
#include "../src/proto/transport/fmts.h"
#include "../src/proto/transport/transport.h"

#define PT 100000
#define N(a) (sizeof(a) / sizeof *(a))

static unsigned g_seed;
static int g_seed_fail, g_malloc_fail;

int __real_os_rand_seed(unsigned char *out, unsigned int n);
int __wrap_os_rand_seed(unsigned char *out, unsigned int n);
int __wrap_os_rand_seed(unsigned char *out, unsigned int n) {
    if (g_seed_fail) return -1;
    memset(out, (int)++g_seed, n);
    return 0;
}

void *__real_malloc(size_t n);
void *__wrap_malloc(size_t n);
void *__wrap_malloc(size_t n) {
    return g_malloc_fail ? NULL : __real_malloc(n);
}

struct wire { unsigned char *b; size_t n, w[16], k; int64_t gap; };

static int put(void *arg, const unsigned char *d, size_t n, int64_t gap) {
    struct wire *w = arg;
    w->b = realloc(w->b, w->n + n + 1);
    if (!w->b) abort();
    memcpy(w->b + w->n, d, n);
    w->n += n;
    if (w->k < N(w->w)) w->w[w->k] = n;
    w->k++;
    w->gap += gap;
    return 0;
}

static struct fm_ts cfg_of(double rate, int low) {
    struct fm_ts c = { .rate = (uint32_t)(rate * 65536 + 0.5), .low = (uint8_t)low };
    for (int i = 0; i < 16; i++) c.key[i] = (uint8_t)i;
    return c;
}

static unsigned char *plain(void) {
    static unsigned char p[PT];
    uint32_t x = 1;
    for (size_t i = 0; i < PT; i++) {
        x = x * 1103515245u + 12345u;
        p[i] = (unsigned char)(x >> 16);
    }
    return p;
}

static void check_sha(const char *what, const char *want, const void *b, size_t n) {
    unsigned char h[32];
    sc_hash(SC_SHA256, b, n, h);
    check_hex(what, want, h, 32);
}

static void check_perm(const char *what, const char *want, const uint16_t p[TS_GRIDS]) {
    unsigned char b[2 * TS_GRIDS];
    for (int i = 0; i < TS_GRIDS; i++) {
        b[2 * i] = (unsigned char)(p[i] >> 8);
        b[2 * i + 1] = (unsigned char)p[i];
    }
    check_sha(what, want, b, sizeof b);
}

static void t_base(void) {
    const struct ts_base *b = ts_base();
    static const uint8_t g0[16] = {0, 1, 2, 3, 2, 3, 0, 1, 1, 0, 3, 2, 3, 2, 1, 0};
    static const uint8_t g287[16] = {3, 2, 1, 0, 1, 0, 3, 2, 2, 3, 0, 1, 0, 1, 2, 3};
    static uint8_t g[TS_GRIDS][16];
    for (int i = 0; i < TS_GRIDS; i++)
        for (int c = 0; c < 16; c++) g[i][c] = b->grid[i] >> 2 * c & 3;
    check_mem("grids: grid 0", g0, g[0], 16);
    check_mem("grids: grid 287", g287, g[287], 16);
    check_sha("grids: all 288", "4ce0c22767d1725c5e17d2a291e364c262221344ade541e85ceab552f39d8d96", g, sizeof g);
    long all = 0;
    for (int i = 0; i < TS_GRIDS; i++) all += b->off[b->cls[i] + 1] - b->off[b->cls[i]];
    check("hints: quadruples over all grids", 25728, all);
}

static void t_keys(void) {
    static const struct { const char *label, *ascii, *session, *packed; uint8_t t[16]; } v[2] = {
        { "tsudoku ascii up", "f3ba36f020093d32924f8abc1c6ab7f7900c41ebbd8bd789eaed1c8fba6902ec",
          "67b7bb463778291c5ec1c3835aa4e6f572e1a1d7b348f70ef18688221f709ab9",
          "307fdda5483e247ae2ace01d14b82805b6eafe92b964eb9ef8b159b84b7f055a",
          {8, 16, 4, 8, 11, 11, 3, 21, 18, 6, 15, 17, 12, 7, 12, 15} },
        { "tsudoku ascii down", "623de0a4f7ae036f4cb88105f820670afb030184c3cc40b60a9dd8b8b61e5cf3",
          "57c2bc81687750fecb189459c2b8c5743e7f6366e2b0e5df779611449184032c",
          "080af0a61562c33b1b5e35ed7fb883a652b9ed1a2eb834f93b35834016cb98c6",
          {13, 21, 13, 22, 29, 21, 25, 0, 26, 14, 21, 16, 7, 25, 8, 24} },
    };
    struct fm_ts c = cfg_of(0, 0);
    for (int d = 0; d < 2; d++) {
        struct ts_stream s;
        uint16_t p[TS_GRIDS];
        uint8_t k[32], t[16];
        ts_stream_init(&s, c.key, sizeof c.key, v[d].label);
        ts_perm(&s, p);
        check_perm(v[d].label, v[d].ascii, p);
        for (int i = 0; i < 32; i++) {
            unsigned x;
            sscanf(v[d].session + 2 * i, "%2x", &x);
            k[i] = (uint8_t)x;
        }
        ts_stream_init(&s, k, sizeof k, "tsudoku packed grid");
        ts_perm(&s, p);
        check_perm(d ? "packed grid down" : "packed grid up", v[d].packed, p);
        ts_stream_init(&s, k, sizeof k, "tsudoku packed templates");
        for (int i = 0; i < 16; i++) t[i] = (uint8_t)ts_draw(&s, 32);
        check_mem(d ? "templates down" : "templates up", v[d].t, t, 16);
    }
}

static const struct vec { int low; double rate; int dir; size_t n, w[8]; const char *head, *packed, *sha; } V[] = {
    { 0, 0, TS_UP, 126211, {40, 216, 245, 1535, 40960, 9040, 41230, 32945},
      "7e5847515b7c466151776a4c6658457b6b7c5542677d4e584e60725d6158674e", "ddf8c2063979ee6dbdfeeaa9a8ba2937f1559a59",
      "d9dbfa3d702535af1d14a036c5e50a5fbba21dca8d6f6bdc314b075db183571c" },
    { 0, 0, TS_DOWN, 126211, {40, 216, 245, 1535, 40960, 9040, 41230, 32945},
      "4e7867714b5c666171467a6b777a564d794e5562776b4d784a706359714a776c", "16b273c69ceeed6dbdfeeaa9a8ba29c9f2559a59",
      "6dc82f801b03686b3f19aec4d11b76b07cc18b9fb43663de21c5cd73a0ac11c8" },
    { 0, 0.5, TS_UP, 188704, {59, 325, 245, 2155, 61440, 13560, 61575, 49345},
      "7e2858472b51462068755b2a452f586a28775133724c376f664f2c7c5522617b", "ddeced0b1bd69393a7feeaa9a8ba2937f1559a59",
      "cfd10bce6d31525b3daf9cee96bfb2845477da735fd0804f0055bcc0a7baaff7" },
    { 0, 0.5, TS_DOWN, 188704, {59, 325, 245, 2155, 61440, 13560, 61575, 49345},
      "4e2878672b7168205a774d2a462f7a6d287771334268374b766b2c485522716b", "16eecdce19d6cfe99efeeaa9a8ba29c9f2559a59",
      "ae8b2a6f9c28daecd0c65b8a3b33ecd97fe9d891be4d06e14b027b0b05e63e5c" },
    { 1, 0, TS_UP, 126211, {40, 216, 245, 1535, 40960, 9040, 41230, 32945},
      "6e2807212b6c064121674a0c4628056b4b6c2502476d0e280e40622d4128470e", "124027400c47022f822d80276f230b6e8121460f",
      "6f0791a401b35a14c10b0a24cfc0c3da07bf75c49fdc11959dc641e0ce6efc9a" },
    { 1, 0, TS_DOWN, 126211, {40, 216, 245, 1535, 40960, 9040, 41230, 32945},
      "0e6847610b2c464161066a4b676a260d690e2542674b0d680a604329610a674c", "3727303649354d3739443c6a860545406f0e310a",
      "a0689dcfaa5cd9582c052f8bae931df6945ee380b1795c428da04ba1b792844e" },
    { 1, 0.5, TS_UP, 188704, {59, 325, 245, 2155, 61440, 13560, 61575, 49345},
      "6e8028078321061048652b820587284a80672113620c174f460f846c2512416b", "12682b240f0a8123636d80276f230b6e8121460f",
      "024f37433f380c954807c1cdb084d14ff08aa4081972389c2f85e7ab0b070d3f" },
    { 1, 0.5, TS_DOWN, 188704, {59, 325, 245, 2155, 61440, 13560, 61575, 49345},
      "0e806847836148102a670d8206876a4d806761130248170b664b84082512614b", "37248632052e126e010c3c6a860545406f0e310a",
      "f6cd4d03538c64bca84ea685ef6b764627fe2f45bf4f6cd754ac0cd72375be93" },
};
static const size_t CUTS[] = {10, 54, 5, 1000, 40000, 32768, 26163};

static struct wire encode(const struct fm_ts *c, int dir, const size_t *cuts, size_t k) {
    static struct ts_enc e;
    struct wire w = {0};
    const unsigned char *p = plain();
    g_seed = 0;
    if (ts_enc_init(&e, c, dir)) abort();
    for (size_t i = 0; i < k; i++) {
        if (ts_send(&e, p, cuts[i], put, &w)) abort();
        p += cuts[i];
    }
    return w;
}

static size_t decode(const struct fm_ts *c, int dir, const struct wire *w, size_t step, size_t cap, unsigned char *out) {
    static struct ts_dec d;
    static unsigned char b[2 * PT];
    size_t got = 0;
    long r = 0;
    uint32_t x = 7;
    if (ts_dec_init(&d, c, dir)) abort();
    for (size_t i = 0; i < w->n && r >= 0;) {
        x = x * 1103515245u + 12345u;
        size_t c1 = cap ? cap : 1 + (x >> 16) % 19;
        size_t k = step ? step : 1 + (x >> 24) % c1;
        if (k > w->n - i) k = w->n - i;
        if (k > c1) k = c1;
        memcpy(b, w->b + i, k);
        r = ts_recv(&d, b, k, c1);
        i += k;
        if (r > (long)c1) return 0;
        if (r > 0 && got + (size_t)r <= PT) memcpy(out + got, b, (size_t)r);
        if (r > 0) got += (size_t)r;
    }
    while (r >= 0 && d.held_n) {
        r = ts_recv(&d, b, 0, 1);
        if (r != 1) return 0;
        if (got < PT) out[got] = b[0];
        got++;
    }
    return r < 0 ? 0 : got;
}

static void t_vectors(void) {
    static unsigned char out[PT];
    static const struct { const char *what; size_t step, cap; } how[] = {
        {"whole", 2 * PT, 2 * PT}, {"a byte a read", 1, 4096}, {"a byte a read into one byte", 1, 1}, {"odd cuts", 0, 0},
    };
    char name[96];
    for (size_t i = 0; i < N(V); i++) {
        const struct vec *v = &V[i];
        struct fm_ts c = cfg_of(v->rate, v->low);
        struct wire w = encode(&c, v->dir, CUTS, N(CUTS));
        const char *l = v->low ? "low" : "dense", *d = v->dir ? "down" : "up";
#define NAME(s) (snprintf(name, sizeof name, "%s %.1f %s: %s", l, v->rate, d, s), name)
        check(NAME("bytes"), (long)v->n, (long)w.n);
        check(NAME("writes"), 8, (long)w.k);
        check(NAME("write sizes"), 0, memcmp(v->w, w.w, sizeof v->w));
        check_hex(NAME("first bytes"), v->head, w.b, 32);
        check_hex(NAME("first packed bytes"), v->packed, w.b + v->w[0] + v->w[1], 20);
        check_sha(NAME("the reference's stream"), v->sha, w.b, w.n);
        for (size_t h = 0; h < N(how); h++) {
            memset(out, 0, sizeof out);
            check(NAME(how[h].what), PT, (long)decode(&c, v->dir, &w, how[h].step, how[h].cap, out));
            check(NAME("the same text"), 0, memcmp(out, plain(), PT));
        }
#undef NAME
        free(w.b);
    }
}

static void t_short_hello(void) {
    static const size_t cut[] = {10, 30, 24, 1};
    for (int dir = 0; dir < 2; dir++) {
        struct fm_ts c = cfg_of(0.5, 0);
        struct ts_dec d;
        unsigned char b[2048], out[65];
        size_t at = 0, got = 0;
        struct wire w = encode(&c, dir, cut, N(cut));
        check("short hello: decoder", 0, ts_dec_init(&d, &c, dir));
        for (size_t i = 0; i < N(cut); i++) {
            memcpy(b, w.b + at, w.w[i]);
            long r = ts_recv(&d, b, w.w[i], sizeof b);
            check("short hello: each write reads at once", (long)cut[i], r);
            if (r > 0 && got + (size_t)r <= sizeof out) memcpy(out + got, b, (size_t)r);
            if (r > 0) got += (size_t)r;
            at += w.w[i];
        }
        check("short hello: the text", 0, got == 65 ? memcmp(out, plain(), 65) : 1);
        free(w.b);
    }
}

static void bad(const char *what, const char *why, const struct fm_ts *c, const unsigned char *b, size_t n) {
    struct ts_dec d;
    unsigned char t[4096];
    if (ts_dec_init(&d, c, TS_UP) || n > sizeof t) abort();
    memcpy(t, b, n);
    check(what, -1, ts_recv(&d, t, n, sizeof t));
    check_str("  why", why, d.bad ? d.bad : "");
    memcpy(t, b, n);
    check("  and stays so", -1, ts_recv(&d, t, n, sizeof t));
}

static void t_malformed(void) {
    static const char A[] = "tsudoku: malformed ASCII stream", G[] = "tsudoku: malformed group";
    static const size_t cut[] = {64, 100};
    struct fm_ts c = cfg_of(0, 0), low = cfg_of(0, 1), other = cfg_of(0, 0);
    struct wire w = encode(&c, TS_UP, cut, 2), l = encode(&low, TS_UP, cut, 2);
    other.key[15] ^= 1;
    bad("wrong key", A, &other, w.b, w.n);
    struct wire down = encode(&c, TS_DOWN, cut, 1);
    bad("wrong direction's bytes", A, &c, down.b, down.n);
    free(down.b);
    bad("dense: a byte of no hint", A, &c, (const unsigned char *)"\x80", 1);
    bad("low: a byte of no hint", A, &low, (const unsigned char *)"\x90", 1);
    bad("hints that contradict", A, &c, (const unsigned char *)"\x40\x50\x41\x42", 4);
    bad("hints of many grids", A, &c, (const unsigned char *)"\x40\x40\x40\x40", 4);

    struct ts_stream s;
    uint16_t p[TS_GRIDS];
    const struct ts_base *b = ts_base();
    ts_stream_init(&s, c.key, 16, "tsudoku ascii up");
    ts_perm(&s, p);
    for (int spare = 0; spare < 2; spare++) {
        unsigned g = p[spare ? 256 : 255];
        unsigned char h[4];
        for (int i = 0; i < 4; i++) {
            unsigned cell = b->quad[b->off[b->cls[g]]] >> 4 * i & 15;
            h[i] = (unsigned char)(0x40 | (b->grid[g] >> 2 * cell & 3) << 4 | cell);
            if (h[i] == 0x7f) h[i] = '\n';
        }
        if (spare) {
            bad("a grid of no byte", A, &c, h, 4);
        } else {
            struct ts_dec d;
            check("the last byte's grid: decoder", 0, ts_dec_init(&d, &c, TS_UP));
            check("the last byte's grid", 1, ts_recv(&d, h, 4, 4));
            check("the last byte's grid: 255", 255, h[0]);
        }
    }

    size_t at = l.w[0];
    unsigned char keep = l.b[at + 3];
    l.b[at + 3] = 0xff;
    bad("low: a byte off the alphabet", G, &low, l.b, l.n);
    l.b[at + 3] = keep;
    memset(l.b + at, 0x87, 5);
    bad("low: a number past the ranks", G, &low, l.b, l.n);
    free(w.b);
    free(l.b);
}

static void t_newline(void) {
    static const size_t cut[] = {64};
    struct fm_ts c = cfg_of(0, 0);
    struct wire w = encode(&c, TS_UP, cut, 1);
    static unsigned char out[PT];
    int n = 0;
    for (size_t i = 0; i < w.n; i++)
        if (w.b[i] == '\n') { w.b[i] = 0x7f; n++; }
    check("0x7f: there were newlines", 1, n > 0);
    check("0x7f: reads as a newline", 64, (long)decode(&c, TS_UP, &w, 2 * PT, 2 * PT, out));
    check("0x7f: the text", 0, memcmp(out, plain(), 64));
    free(w.b);
}

static void t_ops(void) {
    static const struct { double rate; unsigned g; } r[] = {{0, 2}, {0.5, 2}, {0.59, 2}, {0.61, 3}, {1, 3}};
    for (size_t i = 0; i < N(r); i++) {
        struct fm_mask m = { .kind = FM_TSUDOKU, .u.ts = cfg_of(r[i].rate, 0) };
        static const size_t cut[] = {64, 40000};
        struct wire w = encode(&m.u.ts, TS_UP, cut, 2);
        check("grow", r[i].g, fm_ts_ops.grow(&m));
        check("grow: covers a long write", 1, w.w[1] <= r[i].g * 32768 && w.w[1] >= (r[i].g - 1) * 32768);
        free(w.b);
    }
    check("splice: stays in the path", 0, fm_ts_ops.splice);
    check("state under 8 KiB", 1, fm_ts_ops.st_size < 8192);

    struct fm_mask m = { .kind = FM_TSUDOKU, .u.ts = cfg_of(0, 0) };
    void *st = calloc(1, fm_ts_ops.st_size);
    struct fm_layer me = { .ops = &fm_ts_ops, .m = &m, .st = st };
    struct wire w = {0};
    if (!st) abort();
    g_seed_fail = 1;
    check("no randomness: no layer", 1, fm_ts_ops.init(st, &m) < 0);
    g_seed_fail = 0;
    check("init", 0, fm_ts_ops.init(st, &m));
    check("why: nothing", 1, fm_ts_ops.why(&me) == NULL);
    check("an empty write", 0, fm_ts_ops.wr(&me, plain(), 0, put, &w));
    check("an empty write sends nothing", 0, (long)w.k);
    g_malloc_fail = 1;
    int rc = fm_ts_ops.wr(&me, plain(), 10, put, &w);
    g_malloc_fail = 0;
    check("no memory", TR_EIO, rc);
    check_str("no memory: why", "tsudoku: out of memory", fm_ts_ops.why(&me) ? fm_ts_ops.why(&me) : "");
    free(st);
    free(w.b);
}

static double now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec * 1e3 + (double)t.tv_nsec / 1e6;
}

static int drop(void *arg, const unsigned char *d, size_t n, int64_t gap) {
    (void)d;
    (void)gap;
    *(size_t *)arg += n;
    return 0;
}

static int bench(void) {
    static struct ts_enc e;
    static struct ts_dec d;
    static unsigned char b[3 * PT];
    const size_t n = 16384, rounds = 2048, cut[] = {64, PT - 64};
    size_t sent = 0;
    double t = now_ms();
    ts_base();
    printf("base %.2f ms, %zu bytes; a connection %zu bytes\n", now_ms() - t, sizeof(struct ts_base),
           sizeof(struct ts_enc) + sizeof(struct ts_dec));
    for (int low = 0; low < 2; low++)
        for (int k = 0; k < 3; k++) {
            struct fm_ts c = cfg_of(k * 0.5, low);
            t = now_ms();
            for (int i = 0; i < 200; i++)
                if (ts_enc_init(&e, &c, TS_UP) || ts_send(&e, plain(), 64, drop, &sent)) return 1;
            double hello = (now_ms() - t) / 200;
            t = now_ms();
            for (size_t i = 0; i < rounds; i++) ts_send(&e, plain(), n, drop, &sent);
            double enc = now_ms() - t;
            struct wire w = encode(&c, TS_UP, cut, 2);
            size_t in = 0;
            double dec = 0;
            for (int i = 0; i < 300; i++) {
                memcpy(b, w.b, w.n);
                if (ts_dec_init(&d, &c, TS_UP) || ts_recv(&d, b, w.w[0], sizeof b) != 64) return 1;
                t = now_ms();
                if (ts_recv(&d, b + w.w[0], w.n - w.w[0], sizeof b) != PT - 64) return 1;
                dec += now_ms() - t;
                in += PT - 64;
            }
            printf("low %d rate %.1f: hello %.3f ms, encode %.1f MB/s, decode %.1f MB/s of text\n", low, k * 0.5, hello,
                   (double)(n * rounds) / 1e3 / enc, (double)in / 1e3 / dec);
            free(w.b);
        }
    return 0;
}

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "--bench")) return bench();
    check_sha("the text", "1ef37abda5dc5ec15556f061d1a8fc9a547458583918dcca8d89c17b38f54fcd", plain(), PT);
    t_base();
    t_keys();
    t_vectors();
    t_short_hello();
    t_malformed();
    t_newline();
    t_ops();
    return unit_done("fmtsmatch");
}
