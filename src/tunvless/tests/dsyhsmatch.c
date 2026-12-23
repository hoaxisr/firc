#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "dsy-hello.h"
#include "unit.h"
#include "../src/desync/dsyhs.h"
#include "../src/desync/dsyuser.h"
#include "../src/lib/osrand.h"

int os_rand_seed(unsigned char *out, unsigned int n) {
    memset(out, 0, n);
    return 0;
}

ssize_t os_getrandom(void *buf, size_t n, unsigned int flags) {
    (void)flags;
    memset(buf, 0, n);
    return (ssize_t)n;
}

struct cell {
    char text[4000];
    size_t used;
    int kernel, fail;
};

static uint32_t sum16(const uint8_t *b, size_t n, uint32_t s) {
    for (size_t i = 0; i + 1 < n; i += 2) s += (uint32_t)b[i] << 8 | b[i + 1];
    if (n & 1) s += (uint32_t)b[n - 1] << 8;
    while (s >> 16) s = (s & 0xffff) + (s >> 16);
    return s;
}

static int see(void *ctx, const uint8_t *b, size_t n) {
    struct cell *c = ctx;
    uint8_t f[1600];
    if (c->fail) {
        errno = EPERM;
        return -1;
    }
    memcpy(f, b, n);
    if (sum16(f, 20, 0) != 0xffff) c->used += (size_t)sprintf(c->text + c->used, "[bad ip sum]");
    c->used += (size_t)sprintf(c->text + c->used, "%s%s", c->used ? " " : "",
                               sum16(f + 20, n - 20, sum16(f + 12, 8, 0) + 6 + (uint32_t)(n - 20)) == 0xffff ? "" : "!");
    f[10] = f[11] = f[36] = f[37] = 0;
    for (size_t i = 0; i < n; i++) c->used += (size_t)sprintf(c->text + c->used, "%02x", f[i]);
    return 0;
}

static int own(void *ctx) {
    struct cell *c = ctx;
    c->kernel++;
    return 0;
}

static struct dsy_tuple syn(void) {
    return (struct dsy_tuple){.saddr = inet_addr("10.0.0.1"), .daddr = inet_addr("10.0.0.2"), .sport = htons(40000), .dport = htons(443),
                              .snd_nxt = 999999, .tsval = 3000000, .ts_ok = 1, .ttl = 64, .flags = DSY_SYN, .window = 29200, .id = 101,
                              .syn_mss = 1460, .sack = 1, .scaled = 1, .scale = 7};
}

static struct dsy_tuple data(const struct dsy_dialed *at) {
    struct dsy_tuple t = {.saddr = inet_addr("10.0.0.1"), .daddr = inet_addr("10.0.0.2"), .sport = htons(40000), .dport = htons(443),
                          .snd_nxt = 1000000, .rcv_nxt = 2000000, .tsval = 3000000, .tsecr = 5000000, .ts_ok = 1, .ttl = 64,
                          .snd_mss = 1448, .snd_cwnd = 10, .window = 502, .id = 101};
    if (at->window) t.window = at->window;
    return t;
}

static struct dsy_profile parsed(const char *text) {
    struct dsy_user u;
    memset(&u, 0, sizeof u);
    if (dsy_user_parse(text, &u)) {
        check(text, 0, -1);
        printf("     %s\n", u.why);
    }
    return u.prof;
}

static void kernel_one(struct cell *c) { c->used += (size_t)sprintf(c->text + c->used, "%sP", c->used ? " " : ""); }

static int replaces_the_syn(const struct dsy_profile *p) {
    for (int i = 0; i < p->nstages; i++)
        if (p->stage[i].kind == DSY_SYNDATA || p->stage[i].kind == DSY_WSSIZE) return 1;
    return 0;
}

static int first_ack(const struct dsy_dialed *at, int hide, const struct dsy_tuple *d, struct cell *got) {
    static const struct dsy_pkt bare = {.rep = 1};
    struct dsy_tuple t = *d;
    uint8_t frame[80];
    t.flags = DSY_ACK;
    if (!hide) {
        kernel_one(got);
        return 0;
    }
    t.ttl = at->ack_ttl ? at->ack_ttl : (uint8_t)hide;
    size_t n = dsy_frame(&t, &bare, NULL, 0, 0, frame, sizeof frame);
    return n ? see(got, frame, n) : -1;
}

static void handshake_strategies_match_zapret2(void) {
    static struct cell got;
    static struct dsy_plan plan;
    static char line[8000];
    FILE *f = fopen("tests/dsy-hs-vectors.txt", "r");
    int n = 0, wrong = 0;
    if (!f) {
        check("the vectors open", 0, -1);
        return;
    }
    while (fgets(line, sizeof line, f)) {
        char *want[4] = {line};
        struct dsy_hello h;
        if (line[0] == '#') continue;
        line[strcspn(line, "\n")] = 0;
        for (int i = 1; i < 4; i++) {
            want[i] = strchr(want[i - 1], '\t');
            if (!want[i]) abort();
            *want[i]++ = 0;
        }
        const struct dsy_profile p = parsed(line);
        const struct dsy_sink to = {see, own, &got};
        struct dsy_dialed at = {0};
        const int hide = dsyhs_first_ack(&p, 64, &at);
        const struct dsy_tuple s = syn(), d = data(&at);
        for (int i = 1; i < 4; i++) {
            memset(&got, 0, sizeof got);
            int rc = i == 1 ? dsyhs_syns(&p, &s, &to)
                     : i == 2 ? first_ack(&at, hide, &d, &got)
                            : dsy_hello_parse(dsy_hello_rutracker, sizeof dsy_hello_rutracker, &h) < 0 || dsy_plan_build(&h, &p, &plan) ||
                                  dsy_emit(&d, &plan, &h, &to);
            if (i == 1 ? !replaces_the_syn(&p) : i == 3 && !plan.dropped) kernel_one(&got);
            if ((rc || strcmp(want[i], got.text)) && wrong++ < 6)
                printf("     %s\n     %s: %d\n     want %s\n     got  %s\n", line, i == 1 ? "syn" : i == 2 ? "ack" : "hello", rc, want[i], got.text);
        }
        n++;
    }
    fclose(f);
    check("handshake_strategies_match_zapret2: vectors", 24, n);
    check("handshake_strategies_match_zapret2", 0, wrong);
}

static const char *options(struct dsy_tuple t, const char *strategy) {
    static struct cell got;
    const struct dsy_profile p = parsed(strategy);
    const struct dsy_sink to = {see, own, &got};
    memset(&got, 0, sizeof got);
    if (dsyhs_syns(&p, &t, &to)) return "failed";
    return got.text + 80;
}

static void a_syn_offers_only_what_the_kernel_offers(void) {
    struct dsy_tuple t = syn();
    t.ts_ok = 0;
    check_str("no timestamps", "020405b40101040201030307", options(t, "--lua-desync=wssize:wsize=5"));
    t.sack = 0;
    check_str("no timestamps and no sack", "020405b401030307", options(t, "--lua-desync=wssize:wsize=5"));
    t.scaled = 0;
    check_str("a kernel without scaling stays without it", "020405b4", options(t, "--lua-desync=wssize:wsize=5:scale=2"));
    t = syn();
    t.sack = 0;
    check_str("no sack", "020405b40101080a002dc6c00000000001030307", options(t, "--lua-desync=wssize:wsize=5"));
}

static void a_syn_that_was_not_sent_is_a_failure(void) {
    static struct cell got;
    const struct dsy_sink to = {see, own, &got};
    static const char *const each[] = {"--lua-desync=syndata", "--lua-desync=wssize:wsize=1",
                                       "--payload=empty '--out-range=<s1' --lua-desync=send:tcp_md5 --payload=all --out-range=a --lua-desync=multisplit:pos=1"};
    const struct dsy_tuple t = syn();
    for (size_t i = 0; i < sizeof each / sizeof *each; i++) {
        const struct dsy_profile p = parsed(each[i]);
        got.fail = 1;
        errno = 0;
        check(each[i], -1, dsyhs_syns(&p, &t, &to));
        check("with the reason", EPERM, errno);
    }
}

static void plain_strategies_want_nothing(void) {
    struct dsy_profile p = parsed("--lua-desync=fake:blob=fake_default_tls:tcp_md5 --lua-desync=multisplit:pos=1,midsld");
    check("a cut wants a plain connection", 0, dsy_own_handshake(&p));
    p = parsed("--lua-desync=oob");
    check("oob wants a plain connection", 0, dsy_own_handshake(&p));
    p = parsed("--lua-desync=syndata");
    check("syndata wants its own", 1, dsy_own_handshake(&p));
}

static int each_frame(void *ctx, const uint8_t *b, size_t n) {
    struct cell *c = ctx;
    (void)n;
    c->used += (size_t)sprintf(c->text + c->used, "%s%u:%s%u", c->used ? " " : "", (unsigned)(b[26] << 8 | b[27]) - 16960u, b[33] & 32 ? "u" : "", (unsigned)(b[38] << 8 | b[39]));
    return 0;
}

static void the_urgent_byte_is_marked_in_its_own_segment(void) {
    static const struct { const char *urp, *frames; } each[] = {{"b", "0:u0 100:0 200:0"}, {"2", "0:u3 100:0 200:0"}, {"150", "0:0 100:u51 200:0"}, {"100", "0:0 100:u1 200:0"}, {"e", "0:0 100:0 200:u56"}};
    static struct cell got;
    static struct dsy_plan plan;
    struct dsy_hello h;
    dsy_hello_parse(dsy_hello_rutracker, sizeof dsy_hello_rutracker, &h);
    for (size_t i = 0; i < sizeof each / sizeof *each; i++) {
        char text[80];
        snprintf(text, sizeof text, "--in-range=-s1 --lua-desync=oob:urp=%s", each[i].urp);
        const struct dsy_profile p = parsed(text);
        const struct dsy_dialed at = {0};
        const struct dsy_sink to = {each_frame, own, &got};
        struct dsy_tuple t = data(&at);
        t.snd_mss = 100;
        memset(&got, 0, sizeof got);
        check(text, 0, dsy_plan_build(&h, &p, &plan) || dsy_emit(&t, &plan, &h, &to));
        check_str("start:urgent pointer of each segment", each[i].frames, got.text);
    }
}

int main(void) {
    handshake_strategies_match_zapret2();
    a_syn_offers_only_what_the_kernel_offers();
    a_syn_that_was_not_sent_is_a_failure();
    plain_strategies_want_nothing();
    the_urgent_byte_is_marked_in_its_own_segment();
    return unit_done("dsyhsmatch");
}
