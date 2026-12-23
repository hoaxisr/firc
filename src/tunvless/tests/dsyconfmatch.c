#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "dsy-files.h"
#include "unit.h"
#include "../src/desync/dsyblob.h"
#include "../src/desync/dsyframe.h"
#include "../src/desync/dsyhello.h"
#include "../src/desync/dsyplan.h"
#include "../src/desync/dsyuser.h"
#include "../src/lib/osrand.h"

#define FRAME_MAX 1600
#define RUN_MAX 1100
#define HELLO_MAX 4096
#define FIRST_ID 0x1234
#define VARIED (-1)

enum kind { FIXED, RANDOM, NAMED };

struct spec {
    uint16_t n;
    int bad_sum;
    uint8_t v[FRAME_MAX], kind[FRAME_MAX];
};

struct hello {
    char name[40];
    uint32_t mss;
    int ts;
    unsigned window;
    uint8_t b[HELLO_MAX];
    size_t n;
};

struct run {
    int n, queued, queued_at;
    uint16_t len[RUN_MAX];
    uint8_t b[RUN_MAX][FRAME_MAX];
};

static int fill, two_bytes = -1;
static struct hello hellos[16];
static int nhello;
static uint8_t blob[8192];
static size_t blob_n;
static char **frames;
static int nframe;
static struct run ra, rb;

int os_rand_seed(unsigned char *out, unsigned int n) {
    static uint32_t x = 1;
    if (two_bytes >= 0 && n == 2) {
        out[0] = (unsigned char)(two_bytes >> 8);
        out[1] = (unsigned char)two_bytes;
        return 0;
    }
    for (unsigned i = 0; i < n; i++) {
        x = x * 1103515245u + 12345u;
        out[i] = (unsigned char)(fill == VARIED ? x >> 16 : (uint32_t)fill);
    }
    return 0;
}

static int nib(char c) { return c <= '9' ? c - '0' : c - 'a' + 10; }

static size_t unhex(const char *s, uint8_t *out, size_t cap) {
    size_t n = 0;
    for (; s[0] > ' ' && n < cap; s += 2) out[n++] = (uint8_t)(nib(s[0]) << 4 | nib(s[1]));
    return n;
}

static int expand(const char *s, const struct hello *h, struct spec *f) {
    f->n = 0;
    f->bad_sum = *s == '!';
    s += 2 * f->bad_sum;
    while (*s > ' ') {
        if (*s == 'h' || *s == 't') {
            const uint8_t *src = *s == 'h' ? h->b : blob;
            size_t cap = *s == 'h' ? h->n : blob_n;
            char *e;
            unsigned long at = strtoul(s + 1, &e, 10), n = strtoul(e + 1, &e, 10);
            if (at + n > cap || f->n + n > FRAME_MAX) return -1;
            memcpy(f->v + f->n, src + at, n);
            memset(f->kind + f->n, FIXED, n);
            f->n = (uint16_t)(f->n + n);
            s = e;
        } else if (*s == 'r') {
            char *e;
            unsigned long back = strtoul(s + 1, &e, 10), n = strtoul(e + 1, &e, 10);
            if (!back || back > f->n || f->n + n > FRAME_MAX) return -1;
            for (; n; n--, f->n++) {
                f->v[f->n] = f->v[f->n - back];
                f->kind[f->n] = FIXED;
            }
            s = e;
        } else {
            if (f->n == FRAME_MAX) return -1;
            f->kind[f->n] = *s == '.' ? RANDOM : *s == '-' ? NAMED : FIXED;
            f->v[f->n] = f->kind[f->n] == FIXED ? (uint8_t)(nib(s[0]) << 4 | nib(s[1])) : 0;
            f->n++;
            s += 2;
        }
        if (*s == ' ') s++;
    }
    return 0;
}

static int keep_frame(void *ctx, const uint8_t *b, size_t n) {
    struct run *r = ctx;
    if (r->n == RUN_MAX) return -1;
    r->len[r->n] = (uint16_t)n;
    memcpy(r->b[r->n++], b, n);
    return 0;
}

static int keep_hello(void *ctx) {
    struct run *r = ctx;
    r->queued++;
    r->queued_at = r->n;
    return 0;
}

static int play(const struct dsy_profile *p, const struct hello *hi, uint32_t snd_mss, int with, struct run *r) {
    static struct dsy_plan pl;
    struct dsy_hello h;
    struct dsy_tuple t;
    struct dsy_sink to = {keep_frame, keep_hello, r};
    r->n = r->queued = r->queued_at = 0;
    fill = with;
    if (dsy_hello_parse(hi->b, hi->n, &h) != 1) return -1;
    memset(&t, 0, sizeof t);
    t.saddr = htonl(0x0a000001);
    t.daddr = htonl(0x0a000002);
    t.sport = htons(40000);
    t.dport = htons(443);
    t.snd_nxt = 1000000;
    t.rcv_nxt = 2000000;
    t.tsval = 3000000;
    t.ts_ok = (uint8_t)hi->ts;
    t.ttl = 64;
    t.window = (uint16_t)hi->window;
    t.id = FIRST_ID;
    t.snd_mss = snd_mss;
    t.snd_cwnd = 10;
    int rc = dsy_plan_build(&h, p, &pl);
    return rc ? rc : dsy_emit(&t, &pl, &h, &to);
}

static int play_text(const char *text, const struct hello *hi, uint32_t snd_mss, struct run *r) {
    struct dsy_user u;
    if (dsy_user_parse(text, &u)) return -100;
    return play(&u.prof, hi, snd_mss, 0x41, r);
}

static uint32_t sum16(const uint8_t *b, size_t n, uint32_t s) {
    for (size_t i = 0; i < n; i++) s += i & 1 ? b[i] : (uint32_t)b[i] << 8;
    return s;
}

static int sums_to_ffff(uint32_t s) {
    while (s >> 16) s = (s & 0xffff) + (s >> 16);
    return s == 0xffff;
}

static int option_at(const uint8_t *f, int kind) {
    int end = 20 + (f[32] >> 4) * 4;
    for (int o = 40; o < end && f[o] != 0; o += f[o] == 1 ? 1 : f[o + 1]) {
        if (f[o] == kind) return o;
        if (f[o] != 1 && f[o + 1] < 2) return 0;
    }
    return 0;
}

static int named_at(const uint8_t *f, int i) {
    int ts = option_at(f, 8);
    return i == 4 || i == 5 || i == 10 || i == 11 || i == 36 || i == 37 || (ts && i >= ts + 6 && i < ts + 10);
}

static uint32_t be32(const uint8_t *b) { return (uint32_t)b[0] << 24 | (uint32_t)b[1] << 16 | (uint32_t)b[2] << 8 | b[3]; }

static uint16_t id_of(const uint8_t *f) { return (uint16_t)(f[4] << 8 | f[5]); }

static int tcp_sum_holds(const uint8_t *f, size_t n) {
    return sums_to_ffff(sum16(f + 12, 8, 0) + 6 + (uint32_t)(n - 20) + sum16(f + 20, n - 20, 0));
}

static const char *differs(const struct spec *want, const uint8_t *a, const uint8_t *b, size_t n) {
    static char why[80];
    if (want->n != n) {
        snprintf(why, sizeof why, "%zu bytes, zapret2 sends %u", n, (unsigned)want->n);
        return why;
    }
    for (size_t i = 0; i < n; i++) {
        int kind = named_at(a, (int)i) ? NAMED : a[i] == b[i] ? FIXED : RANDOM;
        if (kind == want->kind[i] && (kind != FIXED || a[i] == want->v[i])) continue;
        snprintf(why, sizeof why, "byte %zu: kind %d value %02x, zapret2 has kind %d value %02x", i, kind, a[i],
                 want->kind[i], want->v[i]);
        return why;
    }
    if (option_at(a, 8) && be32(a + option_at(a, 8) + 6)) return "TSecr is not zero";
    if (!sums_to_ffff(sum16(a, 20, 0))) return "IP checksum is wrong";
    if (tcp_sum_holds(a, n) == want->bad_sum) return want->bad_sum ? "TCP checksum is right" : "TCP checksum is wrong";
    return NULL;
}

static const char *vector_differs(const struct dsy_profile *p, const struct hello *h, char *want) {
    static char why[160];
    static struct spec f;
    uint32_t mss = h->mss - (h->ts ? 12 : 0);
    uint16_t id = FIRST_ID - 1, now;
    int i = 0, plain = 0, queued_at = -1;
    int rc = play(p, h, mss, 0x41, &ra);
    if (!rc) rc = play(p, h, mss, 0x7a, &rb);
    if (rc) {
        snprintf(why, sizeof why, "no packets, rc %d", rc);
        return why;
    }
    for (char *t = strtok(want, " "); t; t = strtok(NULL, " ")) {
        const char *d;
        if (*t == 'K') {
            plain = 1;
            continue;
        }
        if (*t == 'Q') {
            queued_at = i;
            continue;
        }
        if (plain) return "a packet after the plain hello in the fixture";
        if (i == ra.n || i == rb.n) return "fewer packets than zapret2";
        if (expand(frames[atoi(t)], h, &f)) return "fixture frame does not expand";
        d = ra.len[i] == rb.len[i] ? differs(&f, ra.b[i], rb.b[i], ra.len[i]) : "length depends on the random bytes";
        t += strspn(t, "0123456789");
        now = *t == 'z' ? 0 : *t == '~' ? id_of(rb.b[i]) - 0x3939 : *t == '@' ? FIRST_ID + atoi(t + 1) : *t == '=' ? id : id + 1;
        if (*t != 'z' && *t != '~') id = now;
        if (!d && id_of(ra.b[i]) != now) d = "the IP id does not follow the packets";
        if (d) {
            snprintf(why, sizeof why, "packet %d: %s", i, d);
            return why;
        }
        i++;
    }
    if (i != ra.n || i != rb.n) return "more packets than zapret2";
    if (plain == (queued_at >= 0)) return "the fixture does not say how the plain hello goes out";
    if (ra.queued != !plain) return plain ? "the plain hello goes out as well" : "the plain hello is not queued once";
    if (!plain && ra.queued_at != queued_at) return "the plain hello is queued at another packet";
    return NULL;
}

static char *slurp(const char *path) {
    FILE *f = fopen(path, "rb");
    char *b = NULL;
    long n;
    if (!f || fseek(f, 0, SEEK_END) || (n = ftell(f)) < 0 || !(b = malloc((size_t)n + 1))) {
        fprintf(stderr, "%s: cannot read\n", path);
        exit(1);
    }
    rewind(f);
    b[fread(b, 1, (size_t)n, f)] = 0;
    fclose(f);
    return b;
}

static char *line_of(char **at) {
    char *l = *at, *e = strchr(l, '\n');
    if (!*l) return NULL;
    if (e) *e = 0;
    *at = e ? e + 1 : l + strlen(l);
    return l;
}

struct server {
    uint8_t got[1 << 17];
    uint32_t n, ts;
    int nq;
    struct {
        uint32_t at, end;
        const uint8_t *b;
    } q[RUN_MAX];
};

static void server_takes(struct server *v, uint32_t at, const uint8_t *b, uint32_t len) {
    uint32_t end = at + len, old = at > 0x80000000u ? 0u - at : 0;
    int i = 0;
    if (old) {
        if (old >= len) return;
        at = 0;
        b += old;
        len -= old;
    }
    if (!len || end < at || end > sizeof v->got) return;
    if (at > v->n) {
        for (int k = 0; k < v->nq; k++)
            if (v->q[k].at <= at && end <= v->q[k].end) return;
        for (int k = 0; k < v->nq; k++)
            if (v->q[k].at < at || v->q[k].end > end) v->q[i++] = v->q[k];
        for (v->nq = i; i > 0 && v->q[i - 1].at > at; i--) v->q[i] = v->q[i - 1];
        v->q[i].at = at;
        v->q[i].end = end;
        v->q[i].b = b;
        v->nq++;
        return;
    }
    if (end > v->n) {
        memcpy(v->got + v->n, b + (v->n - at), end - v->n);
        v->n = end;
    }
    for (; i < v->nq && v->q[i].at <= v->n; i++)
        if (v->q[i].end > v->n) {
            memcpy(v->got + v->n, v->q[i].b + (v->n - v->q[i].at), v->q[i].end - v->n);
            v->n = v->q[i].end;
        }
    memmove(v->q, v->q + i, (size_t)(v->nq - i) * sizeof *v->q);
    v->nq -= i;
}

static int is_dropped(const uint8_t *b, size_t n, uint32_t at, uint32_t next) {
    enum { SYN = 2, ACK = 16 };
    int32_t ack = (int32_t)(be32(b + 28) - 2000000u);
    int fast = at == next && next && (option_at(b, 8) == 42 || !option_at(b, 8));
    return option_at(b, 19) || b[33] & SYN || !(b[33] & ACK) || b[8] < 64 || ack > 0 || (ack < -65536 && !fast) || !tcp_sum_holds(b, n);
}

static int server_reads_the_hello(const struct run *r, const struct hello *h) {
    static struct server v;
    v.n = 0;
    v.nq = 0;
    v.ts = 3000000;
    for (int i = 0; i < r->n; i++) {
        const uint8_t *b = r->b[i];
        int ts = option_at(b, 8), off = 20 + (b[32] >> 4) * 4;
        uint32_t seq = be32(b + 24) - 1000000u, len = (uint32_t)(r->len[i] - off);
        if (is_dropped(b, r->len[i], seq, v.n) || (ts && (int32_t)(be32(b + ts + 2) - v.ts) < -1)) continue;
        if ((int32_t)(seq + len) < 0 || (int32_t)seq >= 1000000) continue;
        if (ts && (int32_t)(seq - v.n) <= 0) v.ts = be32(b + ts + 2);
        server_takes(&v, seq, b + off, len);
    }
    if (!r->queued) server_takes(&v, 0, h->b, (uint32_t)h->n);
    return v.n == h->n && !v.nq && v.ts <= 3000001 && !memcmp(v.got, h->b, h->n);
}

static int spoiled, plays, overlaps;

static void server_model(const struct dsy_profile *p, const char *text) {
    static const uint32_t mss[] = {1460, 1448, 1440, 1400, 1300, 1220, 536, 88};
    int older = 0;
    for (int i = 0; i < p->nstages; i++) older |= p->stage[i].tcp_ts != 0;
    for (int i = 0; i < nhello; i++)
        for (size_t k = 0; k < sizeof mss / sizeof *mss; k++) {
            int rc = older && !hellos[i].ts ? DSY_ESKIP : play(p, &hellos[i], mss[k], 0x41, &ra);
            if (rc < -1) {
                overlaps += rc == DSY_ESPOILED;
                continue;
            }
            plays++;
            if ((rc || !server_reads_the_hello(&ra, &hellos[i])) && ++spoiled <= 10)
                printf("     rc %d, spoiled at MSS %u on %s\n     %s\n", rc, (unsigned)mss[k], hellos[i].name, text);
        }
}

static struct hello *hello_named(const char *s, size_t n) {
    for (int i = 0; i < nhello; i++)
        if (strlen(hellos[i].name) == n && !memcmp(hellos[i].name, s, n)) return &hellos[i];
    return NULL;
}

static void vectors(char *text) {
    struct {
        char name[32];
        int want, got;
    } floors[16];
    struct dsy_profile p;
    size_t files_n;
    int nfile, nfloor = 0, nvec = 0, wrong = 0, refused = 0, random_bytes = 0, accepted = 0, row = 0, rows_equal = 1;
    int used[16] = {0}, windows = 0, kept = 0, nreason = 0, stated = -1;
    char reasons[8][24];
    char *l, *strategy = NULL, dir[32];
    files_make(dir);
    files_n = files_of_vectors(dir, text, &nfile);
    dsy_files_from(dir);
    while ((l = line_of(&text))) {
        if (*l == '#') continue;
        if (!strncmp(l, "hello ", 6)) {
            struct hello *h = &hellos[nhello++];
            int at = 0;
            sscanf(l, "hello %39s %u %d %u %n", h->name, &h->mss, &h->ts, &h->window, &at);
            windows += h->window != hellos[0].window;
            h->n = unhex(l + at, h->b, sizeof h->b);
        } else if (!strncmp(l, "blob ", 5)) {
            blob_n = unhex(l + 5, blob, sizeof blob);
        } else if (!strncmp(l, "frame ", 6)) {
            if (nframe % 256 == 0) frames = realloc(frames, (size_t)(nframe + 256) * sizeof *frames);
            frames[nframe++] = l + 6;
            random_bytes += strstr(l, "..") != NULL;
        } else if (!strncmp(l, "floor ", 6)) {
            sscanf(l, "floor %31s %d", floors[nfloor].name, &floors[nfloor].want);
            floors[nfloor++].got = 0;
        } else if (!strncmp(l, "vectors ", 8)) {
            stated = atoi(l + 8);
        } else if (!strncmp(l, "reason ", 7)) {
            sscanf(l, "reason %23s", reasons[nreason++]);
        } else if (!strncmp(l, "strategy ", 9)) {
            char *tags = l + 9, *num = strchr(tags, ' ');
            struct dsy_user u;
            *num++ = 0;
            strategy = strchr(num, ' ');
            *strategy++ = 0;
            row = atoi(num);
            accepted = !dsy_user_parse(strategy, &u);
            if (!accepted) {
                refused++;
                printf("     refused: %s\n     %s\n", u.why, strategy);
                continue;
            }
            p = u.prof;
            server_model(&p, strategy);
            if (row && (dsy_golden(row, &p) || dsy_profile_ident(&p) != u.ident)) rows_equal = 0;
            for (char *t = strtok(tags, ","); t; t = strtok(NULL, ","))
                for (int i = 0; i < nfloor; i++) floors[i].got += !strcmp(floors[i].name, t);
        } else if (accepted) {
            char *sp = strchr(l, ' ');
            struct hello *h = hello_named(l, (size_t)(sp - l));
            char *want = sp + 1;
            int differ = *want == '!', known = 0;
            if (differ) {
                char *key = strtok(want + 1, " ");
                want = key + strlen(key) + 1;
                for (int i = 0; i < nreason; i++) known += !strcmp(reasons[i], key);
            }
            const char *d = h ? vector_differs(&p, h, want) : "unknown hello";
            if (differ) {
                kept++;
                d = !known ? "a difference without a reason" : d ? NULL : "equal to zapret2, but listed as different";
            }
            nvec++;
            if (h) used[h - hellos]++;
            if (d && ++wrong <= 20) printf("     %.*s: %s\n     %s\n", (int)(sp - l), l, d, strategy);
        }
    }
    check("accepted_strategies_match_zapret2", 0, wrong);
    check("accepted_strategies_match_zapret2: vectors compared", stated, nvec);
    check("accepted_strategies_match_zapret2: every reason is stated", 3, nreason);
    check("accepted_strategies_match_zapret2: differences kept", 1, kept > 0);
    check("accepted_strategies_match_zapret2: windows vary", 1, windows > 0);
    check("the_server_reads_the_hello: spoiled", 0, spoiled);
    check("the_server_reads_the_hello: plays", 1, plays > 20000);
    check("the_server_reads_the_hello: skipped where it would break", 1, overlaps > 0);
    for (int i = 0; i < nhello; i++) check(hellos[i].name, 1, used[i] > 0);
    check("masked_bytes_are_our_random_bytes: the fixture has them", 1, random_bytes > 0);
    check("built_in_rows_are_their_fixture_text", 1, rows_equal);
    check("floor_does_not_fall: refused strategies", 0, refused);
    check("floor_does_not_fall: sources", 9, nfloor);
    for (int i = 0; i < nfloor; i++) check(floors[i].name, floors[i].want, floors[i].got);
    check("the blob of the fixture is ours", (long)sizeof dsy_fake_default_tls, (long)(blob_n - files_n));
    check("strategies_play_uploaded_files", 6, nfile);
    dsy_files_from(NULL);
    files_drop(dir);
}

static uint32_t seq_of(const struct run *r, int i) { return ntohl(*(const uint32_t *)(const void *)(r->b[i] + 24)) - 1000000u; }

static int payload_at(const struct run *r, int i) { return 20 + (r->b[i][32] >> 4) * 4; }

static void segment_is(const char *what, int i, long seq, long len) {
    char w[96];
    snprintf(w, sizeof w, "%s: segment %d seq", what, i);
    check(w, seq, (long)seq_of(&ra, i));
    snprintf(w, sizeof w, "%s: segment %d length", what, i);
    check(w, len, ra.len[i] - payload_at(&ra, i));
}

static void repeats_repeat_each_segment(void) {
    const char *w = "repeats_repeat_each_segment";
    static const long seq[7] = {0, 0, 600, 600, 0, 1}, len[7] = {600, 600, 80, 80, 1, 254};
    check(w, 0, play_text("--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000:repeats=2 --lua-desync=multisplit:pos=1", &hellos[0], 600, &ra));
    check("repeats_repeat_each_segment: packets", 6, ra.n);
    for (int i = 0; i < 6 && i < ra.n; i++) segment_is(w, i, seq[i], len[i]);
}

static void segment_follows_mss(void) {
    const char *w = "segment_follows_mss";
    struct dsy_pkt plain = {0}, md5 = {.md5 = 1};
    check("segment_follows_mss: 1460", 1460, dsy_seg(1460, &plain));
    check("segment_follows_mss: 1460 less MD5", 1440, dsy_seg(1460, &md5));
    check("segment_follows_mss: 536", 536, dsy_seg(536, &plain));
    check("segment_follows_mss: loopback stays in the frame buffer", 1460, dsy_seg(65483, &plain));
    check("segment_follows_mss: loopback less MD5", 1440, dsy_seg(65483, &md5));
    check("segment_follows_mss: no room", 0, dsy_seg(20, &md5));
    check("segment_follows_mss: one byte of room", 1, dsy_seg(21, &md5));
    check(w, 0, play_text("--lua-desync=multisplit:pos=1", &hellos[1], 1448, &ra));
    check("segment_follows_mss: packets", 3, ra.n);
    segment_is(w, 0, 0, 1);
    segment_is(w, 1, 1, 1448);
    segment_is(w, 2, 1449, 338);
}

static void md5_tail_is_end(void) {
    struct hello h = hellos[0];
    uint8_t want[20];
    memset(want, 0x41, sizeof want);
    want[0] = 19;
    want[1] = 18;
    want[18] = want[19] = 0;
    play_text("--lua-desync=hostfakesplit:tcp_md5", &h, 1448, &ra);
    check_mem("md5_tail_is_end: after the timestamp", want, ra.b[1] + 52, 20);
    h.ts = 0;
    play_text("--lua-desync=hostfakesplit:tcp_md5", &h, 1460, &ra);
    check_mem("md5_tail_is_end: alone", want, ra.b[1] + 40, 20);
}

static int holds(const struct run *r, const char *s) {
    size_t n = strlen(s);
    for (int i = 0; i < r->n; i++)
        for (size_t at = 40; at + n <= r->len[i]; at++)
            if (!memcmp(r->b[i] + at, s, n)) return 1;
    return 0;
}

static void tls_mod_outside_fake_is_ignored(void) {
    static const char *const text[] = {
        "--lua-desync=multisplit:blob=fake_default_tls:tls_mod=sni=aa.example:tcp_md5:pos=2:nodrop --lua-desync=multisplit:pos=2",
        "--lua-desync=multidisorder:blob=fake_default_tls:tls_mod=sni=aa.example:tcp_md5:pos=2:nodrop --lua-desync=multisplit:pos=2",
        "--lua-desync=fake:blob=fake_default_tls:tls_mod=sni=aa.example:tcp_md5 --lua-desync=multisplit:pos=2",
    };
    for (int i = 0; i < 3; i++) {
        check("tls_mod_outside_fake_is_ignored", 0, play_text(text[i], &hellos[0], 1448, &ra));
        check("tls_mod_outside_fake_is_ignored: the new name", i == 2, holds(&ra, "aa.example"));
        check("tls_mod_outside_fake_is_ignored: the blob's own name", i != 2, holds(&ra, "www.microsoft.com"));
    }
}

static void golden_rows_keep_their_init_name(void) {
    static const struct {
        int row;
        const char *name;
    } rows[] = {{17, "dl.google.com"}, {18, "open.spotify.com"}, {19, "open.spotify.com"}, {20, "dl.google.com"},
                {47, "dl.google.com"}, {51, "dl.google.com"},    {55, "max.ru"},           {59, "max.ru"}};
    for (int i = 0; i < 8; i++) {
        struct dsy_profile p;
        char w[80];
        dsy_golden(rows[i].row, &p);
        play(&p, &hellos[0], 1448, 0x41, &ra);
        snprintf(w, sizeof w, "golden_rows_keep_their_init_name: %d", rows[i].row);
        check(w, 1, holds(&ra, rows[i].name) && !holds(&ra, "www.microsoft.com"));
    }
}

static void a_stage_on_our_flow_is_never_left_out(void) {
    struct dsy_user u;
    int rc = dsy_user_parse("--payload=empty --out-range=<s1 --lua-desync=send:tcp_md5 --payload=tls_client_hello "
                            "--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000 --lua-desync=multisplit:pos=2", &u);
    check("a_stage_on_our_flow_is_never_left_out", -1, rc);
    check_str("a_stage_on_our_flow_is_never_left_out: why", "stage 1: --payload=empty is not supported", u.why);
    rc = dsy_user_parse("--payload=http_req --lua-desync=send:tcp_md5 --payload=tls_client_hello --lua-desync=multisplit:pos=2", &u);
    check("a stage on another protocol is left out", 0, rc);
}

static void badsum_is_never_valid(void) {
    static const uint32_t good[] = {0x0000, 0x0001, 0xfffe, 0x8000};
    const struct dsy_tuple t = {.ttl = 64, .flags = 0x18, .window = 502, .snd_nxt = 7, .rcv_nxt = 9};
    struct dsy_pkt p = {.len = 2};
    for (size_t i = 0; i < sizeof good / sizeof *good; i++) {
        uint8_t payload[2] = {0}, f[64];
        uint32_t sum;
        int valid = 0, seen = 0, kinds = 0;
        static uint8_t used[65536];
        size_t n;
        memset(used, 0, sizeof used);
        p.odd.badsum = 0;
        dsy_frame(&t, &p, payload, 2, 0, f, sizeof f);
        sum = (uint32_t)(f[36] << 8 | f[37]) + (0xffff ^ good[i]);
        sum = (sum & 0xffff) + (sum >> 16);
        payload[0] = (uint8_t)(sum >> 8);
        payload[1] = (uint8_t)sum;
        n = dsy_frame(&t, &p, payload, 2, 0, f, sizeof f);
        check("badsum_is_never_valid: the good sum", good[i], (long)(f[36] << 8 | f[37]));
        check("badsum_is_never_valid: it holds", 1, tcp_sum_holds(f, n));
        p.odd.badsum = 1;
        for (two_bytes = 0; two_bytes < 65536; two_bytes++) {
            dsy_frame(&t, &p, payload, 2, 0, f, sizeof f);
            valid += tcp_sum_holds(f, n);
            seen += sums_to_ffff(sum16(f, 20, 0));
            kinds += !used[f[36] << 8 | f[37]]++;
        }
        two_bytes = -1;
        check("badsum_is_never_valid", 0, valid);
        check("badsum_is_never_valid: every wrong sum is drawn", 65534, kinds);
        check("badsum_leaves_the_ip_header_valid", 65536, seen);
    }
}

static struct hello *hello_of(const char *name) { return hello_named(name, strlen(name)); }

static void late_unfooled_fake_needs_the_split(void) {
    static const char text[] = "--lua-desync=multisplit:pos=midsld --lua-desync=fake:blob=fake_default_tls";
    check("late_unfooled_fake_is_skipped_when_the_split_does_not_resolve", DSY_ESPOILED,
          play_text(text, hello_of("one-label"), 1448, &ra));
    check("late_unfooled_fake_plays_when_the_split_resolves", 0, play_text(text, hello_of("two-segments"), 1448, &ra));
    check("late_unfooled_fake_plays_when_the_split_resolves: packets", 4, ra.n);
    segment_is("late_unfooled_fake_plays_when_the_split_resolves", 3, 0, 680);
    check("late_unfooled_fake_plays_when_the_split_resolves: the hello is the split's", 1, ra.queued);
    check("a split that does not resolve leaves the plain hello", 0,
          play_text("--lua-desync=multisplit:pos=midsld", hello_of("one-label"), 1448, &ra));
    check("a split that does not resolve leaves the plain hello: packets", 0, ra.n);
    check("a split that does not resolve leaves the plain hello: the kernel's write", 0, ra.queued);
}

static void the_server_gets_the_hello_and_nothing_else(void) {
    static const struct {
        const char *text, *want;
    } rows[] = {
        {"multisplit:pos=1 fake:blob=fake_default_tls", "--+"},
        {"multisplit:pos=1 fake:blob=fake_default_quic:repeats=6", "--+"},
        {"fake:blob=fake_default_http:tcp_md5 multisplit:pos=method+2 fake:blob=fake_default_tls:tcp_md5 multisplit:pos=1,midsld "
         "fake:blob=fake_default_quic:repeats=6", "--+"},
        {"fake:blob=fake_default_http:tcp_md5 multidisorder:pos=method+2 fake:blob=fake_default_tls:tcp_md5:tcp_seq=-10000 "
         "multidisorder:pos=1,midsld fake:blob=fake_default_quic:repeats=6", "--+"},
        {"fake:blob=fake_default_tls:tcp_seq=10000 multisplit:pos=1", "refused"},
        {"fake:blob=fake_default_tls:tcp_seq=1 multisplit:pos=1", "refused"},
        {"fake:blob=fake_default_tls:tcp_seq=-10 multisplit:pos=1", "refused"},
        {"fake:blob=fake_default_tls:tcp_seq=-100 multisplit:pos=1", "refused"},
        {"fake:blob=fake_default_tls:tcp_seq=1000 multisplit:pos=1", "refused"},
        {"fake:blob=tls_clienthello_www_google_com:tcp_seq=-500 multisplit:pos=1", "refused"},
        {"fakedsplit:pos=10:tcp_seq=5", "refused"},
        {"hostfakesplit:tcp_seq=3", "refused"},
        {"fake:blob=fake_default_tls:tcp_ts=1000:tcp_seq=1 multisplit:pos=1", "refused"},
        {"multisplit:pos=1 fake:blob=stun:tcp_ts=1000:tcp_seq=-10", "refused"},
        {"fake:blob=fake_default_tls:tcp_seq=999999 multisplit:pos=1", "refused"},
        {"fake:blob=fake_default_tls:tcp_seq=1000000 multisplit:pos=1", "+++"},
        {"fake:blob=fake_default_tls:tcp_seq=10000:tcp_md5 multisplit:pos=1", "+++"},
        {"fake:blob=fake_default_tls:tcp_seq=10000:tcp_ts=-1000 multisplit:pos=1", "+++"},
        {"fake:blob=fake_default_tls:tcp_seq=-680 multisplit:pos=1", "+++"},
        {"fake:blob=fake_default_tls:tcp_seq=-679 multisplit:pos=1", "refused"},
        {"tcpseg:pos=100,-1:seqovl=150", "refused"},
        {"tcpseg:pos=1,-1:seqovl=1 tcpseg:pos=0,0 drop", "refused"},
        {"fakeddisorder:pos=-300:seqovl=200:nofake1:nofake2:nofake3:nofake4", "++-"},
        {"fake:blob=reasm_data multisplit:pos=1", "+++"},
        {"multisplit:pos=1 fake:blob=stun:tcp_ts=1000:tcp_seq=-100", "refused"},
        {"multisplit:pos=1 fake:blob=stun:tcp_ts=1000:tcp_seq=-101", "+++"},
        {"fake:blob=fake_default_tls:tcp_seq=-680:tcp_ts=100000 multisplit:pos=1", "refused"},
        {"tcpseg:pos=3,host-1 fakeddisorder:pos=host:tcp_md5:seqovl=100:nofake3:nofake4", "+++"},
        {"tcpseg:pos=-5,-1:seqovl=100 multidisorder:pos=100,5", "+++"},
        {"tcpseg:pos=0,-1:blob=reasm_data drop", "+++"},
        {"tcpseg:pos=0,-1:blob=fake_default_tls:tcp_md5 drop", "refused"},
        {"tcpseg:pos=0,-1:blob=fake_default_tls drop", "refused"},
        {"fakedsplit:pos=2:blob=fake_default_tls:nofake1:nofake2:nofake3:nofake4", "refused"},
        {"fakeddisorder:pos=2:blob=fake_default_tls:nofake1:nofake2:nofake3:nofake4", "refused"},
        {"tcpseg:pos=0,0 tcpseg:pos=1,-1 drop", "+++"},
        {"tcpseg:pos=1,-1 drop", "refused"},
        {"drop", "refused"},
    };
    static const char *const on[] = {"plain", "name-last", "two-segments"};
    for (size_t i = 0; i < sizeof rows / sizeof *rows; i++) {
        char text[512], got[8] = "refused";
        struct dsy_user u;
        size_t n = 0;
        for (const char *p = rows[i].text; *p; p++) {
            if (p == rows[i].text || *p == ' ') n += (size_t)snprintf(text + n, sizeof text - n, "%s--lua-desync=", *p == ' ' ? " " : "");
            if (*p != ' ') text[n++] = *p;
        }
        text[n] = 0;
        if (!dsy_user_parse(text, &u))
            for (int k = 0; k < 3; k++) {
                const struct hello *h = hello_of(on[k]);
                int rc = play(&u.prof, h, 1448, 0x41, &ra);
                got[k] = rc < -1 ? '-' : rc || !server_reads_the_hello(&ra, h) ? '!' : '+';
                got[k + 1] = 0;
            }
        check_str(rows[i].text, rows[i].want, got);
    }
}

static void one_frame(struct spec *f, const char *want) {
    play_text("--lua-desync=hostfakesplit:tcp_md5", &hellos[0], 1448, &ra);
    struct dsy_user u;
    dsy_user_parse("--lua-desync=hostfakesplit:tcp_md5", &u);
    play(&u.prof, &hellos[0], 1448, 0x7a, &rb);
    f->n = ra.len[1];
    for (int i = 0; i < f->n; i++) {
        f->kind[i] = (uint8_t)(named_at(ra.b[1], i) ? NAMED : (i >= 54 && i < 70) || (i >= 72 && i != 81) ? RANDOM : FIXED);
        f->v[i] = f->kind[i] == FIXED ? ra.b[1][i] : 0;
    }
    check(want, 1, differs(f, ra.b[1], rb.b[1], f->n) == NULL);
}

static void masked_bytes_are_our_random_bytes(void) {
    static struct spec f;
    const char *w = "masked_bytes_are_our_random_bytes";
    one_frame(&f, "masked_bytes_are_our_random_bytes: a true mask passes");
    f.kind[54] = FIXED;
    f.v[54] = 0x41;
    check(w, 1, differs(&f, ra.b[1], rb.b[1], f.n) != NULL);
    f.kind[54] = RANDOM;
    f.kind[33] = RANDOM;
    check(w, 1, differs(&f, ra.b[1], rb.b[1], f.n) != NULL);
    f.kind[33] = NAMED;
    check(w, 1, differs(&f, ra.b[1], rb.b[1], f.n) != NULL);
}

static void masked_checksum_is_checked(void) {
    static struct spec f;
    one_frame(&f, "masked_checksum_is_checked: a good one passes");
    ra.b[1][37] ^= 1;
    check("masked_checksum_is_checked: TCP", 1, differs(&f, ra.b[1], rb.b[1], f.n) != NULL);
    ra.b[1][37] ^= 1;
    ra.b[1][11] ^= 1;
    check("masked_checksum_is_checked: IP", 1, differs(&f, ra.b[1], rb.b[1], f.n) != NULL);
}

static void the_server_takes_zeros_at_a_boundary(void) {
    static uint8_t b[3000], zeros[255];
    static struct server v;
    memset(b, 0x41, sizeof b);
    memset(&v, 0, sizeof v);
    server_takes(&v, 1446, zeros, 255);
    server_takes(&v, 0, b, 1448);
    check("the_server_takes_zeros_at_a_boundary: read to the end of them", 1701, v.n);
    check("the_server_takes_zeros_at_a_boundary: they are read", 1, v.got[1447] == 0x41 && v.got[1448] == 0 && v.got[1700] == 0);
    memset(&v, 0, sizeof v);
    server_takes(&v, 1446, zeros, 255);
    server_takes(&v, 0, b, 1701);
    check("the_server_takes_zeros_at_a_boundary: covered in one segment", 1, v.n == 1701 && v.got[1700] == 0x41);
}

static void random_fields_are_random(void) {
    static const char *const tlds[] = {".com", ".org", ".net", ".edu", ".gov", ".biz"};
    struct dsy_user u;
    struct hello *h = hello_named("seven-characters", 16);
    uint8_t first[16];
    char name[14], before[14] = "";
    int digests = 0, names = 0, prefixes = 0, other = 0, seen = 0, letters = 1;
    dsy_user_parse("--lua-desync=hostfakesplit:tcp_md5", &u);
    for (int i = 0; i < 200; i++) {
        const uint8_t *o;
        play(&u.prof, &hellos[0], 1448, VARIED, &ra);
        o = ra.b[1] + 54;
        for (int k = 1; k < 16; k++)
            if (o[k] != o[0]) {
                digests++;
                break;
            }
        if (i == 0) memcpy(first, o, 16);
        else other += memcmp(first, o, 16) != 0;
        o = ra.b[1] + payload_at(&ra, 1);
        memcpy(name, o, 13);
        name[13] = 0;
        for (int k = 0; k < 6; k++)
            if (!strcmp(name + 9, tlds[k])) seen |= 1 << k, names++;
        prefixes += strncmp(before, name, 9) != 0;
        if (strspn(name, "abcdefghijklmnopqrstuvwxyz0123456789") != 9 || (name[0] >= '0' && name[0] <= '9')) letters = 0;
        for (int k = 1; k < 9; k++)
            if (name[k] != name[0]) break;
            else if (k == 8) letters = 0;
        memcpy(before, name, sizeof name);
    }
    check("random_fields_are_random: digests of more than one byte", 200, digests);
    check("random_fields_are_random: digests unlike the first", 199, other);
    check("random_fields_are_random: names under the six domains", 200, names);
    check("random_fields_are_random: every domain is used", 63, seen);
    check("random_fields_are_random: prefixes unlike the one before", 200, prefixes);
    check("random_fields_are_random: prefixes of letters and digits", 1, letters);
    play(&u.prof, h, 1448, VARIED, &ra);
    memcpy(name, ra.b[1] + payload_at(&ra, 1), 7);
    name[7] = 0;
    seen = 0;
    for (int k = 0; k < 6; k++) seen += !strcmp(name + 3, tlds[k]);
    check("random_fields_are_random: seven characters keep a domain", 1, seen);
    check("random_fields_are_random: seven characters", 7, ra.len[1] - payload_at(&ra, 1));
}

int main(int argc, char **argv) {
    char *text = slurp(argc > 1 ? argv[1] : "tests/dsy-vectors.txt");
    vectors(text);
    repeats_repeat_each_segment();
    segment_follows_mss();
    md5_tail_is_end();
    tls_mod_outside_fake_is_ignored();
    golden_rows_keep_their_init_name();
    a_stage_on_our_flow_is_never_left_out();
    badsum_is_never_valid();
    late_unfooled_fake_needs_the_split();
    the_server_gets_the_hello_and_nothing_else();
    masked_bytes_are_our_random_bytes();
    masked_checksum_is_checked();
    the_server_takes_zeros_at_a_boundary();
    random_fields_are_random();
    free(frames);
    free(text);
    return unit_done("dsyconfmatch");
}
