#define _GNU_SOURCE
#include "unit.h"
#include "../src/ctlmap.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdlib.h>
#include <unistd.h>

#define POOL 0xc6120000u

static struct cm_addr *slot_of(void) {
    static __thread struct cm_addr ring[16];
    static __thread unsigned at;
    struct cm_addr *a = &ring[at++ % 16];
    memset(a, 0, sizeof *a);
    return a;
}

static const struct cm_addr *v4(uint32_t host) {
    struct cm_addr *a = slot_of();
    a->b[10] = a->b[11] = 0xff;
    a->b[12] = (uint8_t)(host >> 24);
    a->b[13] = (uint8_t)(host >> 16);
    a->b[14] = (uint8_t)(host >> 8);
    a->b[15] = (uint8_t)host;
    return a;
}

static const struct cm_addr *ip(const char *s) {
    struct in_addr four;
    if (inet_pton(AF_INET, s, &four) == 1) return v4(ntohl(four.s_addr));
    struct cm_addr *a = slot_of();
    if (inet_pton(AF_INET6, s, a->b) != 1) abort();
    return a;
}

static int same(const struct cm_addr *a, const struct cm_addr *b) { return !memcmp(a->b, b->b, 16); }

static int pools_are(const char *p4, int l4, const char *p6, int l6) { return ctlmap_init(ip(p4), l4, ip(p6), l6); }
static void pools(void) { pools_are("198.18.0.0", 15, "fd12:3456:789a::", 48); }

static size_t g_allocs, g_alloc_bytes;
static int g_no_memory;
void *__real_calloc(size_t n, size_t size);
void *__wrap_calloc(size_t n, size_t size);
void *__wrap_calloc(size_t n, size_t size) {
    if (g_no_memory) return NULL;
    g_allocs++;
    g_alloc_bytes = n * size;
    return __real_calloc(n, size);
}

static char g_err[4096];

static int feed(const char *body, int all, int close_cmd) {
    char path[] = "/tmp/ctlmapmatch-XXXXXX";
    int efd = mkstemp(path);
    unlink(path);
    int saved = dup(2);
    dup2(efd, 2);
    FILE *f = fmemopen((void *)body, strlen(body), "r");
    char *line = NULL;
    size_t cap = 0;
    int n = close_cmd ? ctlmap_read_close(f, &line, &cap) : ctlmap_read_cmd(f, &line, &cap, all);
    free(line);
    fclose(f);
    fflush(stderr);
    dup2(saved, 2);
    close(saved);
    ssize_t k = pread(efd, g_err, sizeof g_err - 1, 0);
    g_err[k > 0 ? k : 0] = 0;
    close(efd);
    return n;
}

static int map(const char *body) { return feed(body, 0, 0); }
static int mapall(const char *body) { return feed(body, 1, 0); }
static int closes(const char *body) { return feed(body, 0, 1); }

static int lines_of(const char *s) {
    int n = 0;
    for (; *s; s++) n += *s == '\n';
    return n;
}

struct body { char *s; size_t n; };

static void put_line(struct body *b, uint32_t fake_h, uint32_t real_h) {
    char l[40];
    int k = real_h
        ? snprintf(l, sizeof l, "%u.%u.%u.%u %u.%u.%u.%u\n", fake_h >> 24, (fake_h >> 16) & 255,
                   (fake_h >> 8) & 255, fake_h & 255, real_h >> 24, (real_h >> 16) & 255,
                   (real_h >> 8) & 255, real_h & 255)
        : snprintf(l, sizeof l, "%u.%u.%u.%u -\n", fake_h >> 24, (fake_h >> 16) & 255,
                   (fake_h >> 8) & 255, fake_h & 255);
    memcpy(b->s + b->n, l, (size_t)k);
    b->n += (size_t)k;
    b->s[b->n] = 0;
}

static struct body body_new(size_t lines) {
    struct body b = { malloc(lines * 100 + 2), 0 };
    b.s[0] = 0;
    return b;
}

static const char *body_end(struct body *b) {
    b->s[b->n++] = '\n';
    b->s[b->n] = 0;
    return b->s;
}

static uint32_t v4_of(const struct cm_real *r) {
    return (uint32_t)r->b[0] << 24 | (uint32_t)r->b[1] << 16 | (uint32_t)r->b[2] << 8 | r->b[3];
}

static uint32_t real_of(uint32_t fake_h) {
    struct cm_real r;
    return ctlmap_lookup(v4(fake_h), &r) == CM_REAL && !r.v6 ? v4_of(&r) : 0;
}

static int is_v6(const struct cm_addr *fake, const char *want) {
    struct cm_real r;
    return ctlmap_lookup(fake, &r) == CM_REAL && r.v6 == 1 && !memcmp(r.b, ip(want)->b, 16);
}

static int answered_v6(const struct cm_addr *fake, const char *want) {
    struct cm_real r;
    return ctlmap_answer(fake, &r) == CM_REAL && r.v6 == 1 && !memcmp(r.b, ip(want)->b, 16);
}

static int unmapped(const struct cm_addr *fake) { return ctlmap_lookup(fake, &(struct cm_real){ { 0 }, 0 }) == CM_NONE; }

struct pair { struct cm_addr fake, real; };

static struct pair pair_of(uint32_t k) {
    struct pair p = { *v4(POOL + k), *v4(0x0b000000u + k) };
    if (k % 3 == 2) {
        char t[INET6_ADDRSTRLEN];
        snprintf(t, sizeof t, "fd12:3456:789a:%x::%x", k & 7, k);
        p.fake = *ip(t);
    }
    if (k % 3) {
        char t[INET6_ADDRSTRLEN];
        snprintf(t, sizeof t, "2001:db8::%x:%x", k >> 12, k & 0xfff);
        p.real = *ip(t);
    }
    return p;
}

static const char *text_of(const struct cm_addr *a) {
    static char t[2][INET6_ADDRSTRLEN];
    static int at;
    at ^= 1;
    int four = a->b[10] == 0xff && a->b[11] == 0xff && a->b[0] == 0;
    return inet_ntop(four ? AF_INET : AF_INET6, a->b + (four ? 12 : 0), t[at], sizeof t[at]);
}

static void put_pair(struct body *b, uint32_t k, int dash) {
    struct pair p = pair_of(k);
    b->n += (size_t)sprintf(b->s + b->n, "%s %s\n", text_of(&p.fake), dash ? "-" : text_of(&p.real));
}

static int has_pair(uint32_t k) {
    struct pair p = pair_of(k);
    struct cm_real r;
    if (ctlmap_lookup(&p.fake, &r) != CM_REAL || r.v6 != (k % 3 != 0)) return 0;
    return r.v6 ? !memcmp(r.b, p.real.b, 16) : v4_of(&r) == 0x0b000000u + k;
}

static int fill_to(uint32_t *n, uint32_t want) {
    int taken = 0;
    while (*n < want) {
        uint32_t end = want - *n > 4096 ? *n + 4096 : want;
        struct body b = body_new(4096);
        for (; *n < end; ++*n) put_pair(&b, *n, 0);
        taken += map(body_end(&b));
        free(b.s);
    }
    return taken;
}

static uint64_t drain(void) {
    uint64_t v = 0, sum = 0;
    while (read(ctlmap_wake_fd(), &v, sizeof v) == (ssize_t)sizeof v) sum += v;
    return sum;
}

static uint32_t g_rng = 2463534242u;
static uint32_t rnd(void) {
    g_rng ^= g_rng << 13;
    g_rng ^= g_rng >> 17;
    g_rng ^= g_rng << 5;
    return g_rng;
}

static void a_line_maps_and_dash_forgets(void) {
    enum { N = 40000 };
    static uint32_t fake[N];
    static uint8_t seen[1u << 17];
    for (int i = 0; i < N;) {
        uint32_t off = rnd() & 0x1ffffu;
        if (seen[off]) continue;
        seen[off] = 1;
        fake[i++] = POOL + off;
    }
    int taken = 0, sent = 0;
    for (int i = 0; i < N; i += 4000) {
        struct body b = body_new(4000);
        for (int k = i; k < i + 4000; k++) put_line(&b, fake[k], 0x0b000000u + (uint32_t)k);
        taken += i ? map(body_end(&b)) : mapall(body_end(&b));
        sent += 4000;
        free(b.s);
    }
    check("every line of the fill is taken", sent, taken);
    taken = 0;
    for (int i = 0; i < N; i += 8000) {
        struct body b = body_new(4000);
        for (int k = i; k < i + 8000; k += 2) put_line(&b, fake[k], 0);
        taken += map(body_end(&b));
        free(b.s);
    }
    check("every dash line is taken", N / 2, taken);
    int kept = 0, gone = 0;
    for (int i = 0; i < N; i++) {
        uint32_t r = real_of(fake[i]);
        if (i % 2 == 0) gone += r == 0;
        else kept += r == 0x0b000000u + (uint32_t)i;
    }
    check("every entry left keeps its real address", N / 2, kept);
    check("every dashed entry reads none", N / 2, gone);
    check("a fake never sent reads none", CM_NONE, ctlmap_lookup(v4(POOL + 0x1ffffu), &(struct cm_real){ { 0 }, 0 }));
}

static void mapall_clears_stale_entries(void) {
    check("map takes two lines", 2, map("198.18.0.1 1.1.1.1\n198.18.0.2 2.2.2.2\n\n"));
    check("mapall takes its one line", 1, mapall("198.18.0.3 3.3.3.3\n\n"));
    check("an entry the mapall lacks is gone", 0, real_of(0xc6120001u) | real_of(0xc6120002u));
    check("the mapall's own entry is there", 0x03030303, real_of(0xc6120003u));
}

static void a_command_takes_4096_lines(void) {
    struct body b = body_new(4097);
    for (uint32_t k = 0; k < 4097; k++) put_line(&b, POOL + k, 0x0d000000u + k);
    check("4096 of 4097 lines taken", 4096, mapall(body_end(&b)));
    free(b.s);
    check("the 4096th line is applied", 0x0d000fffu, real_of(POOL + 4095));
    check("the 4097th line is not", 0, real_of(POOL + 4096));
    check("one warning for the long command", 1, lines_of(g_err));
}

static void an_asked_fake_records_real_and_dash(void) {
    struct cm_addr f = *ip("198.18.7.1"), g = *ip("198.18.7.2");
    struct cm_real r;
    mapall("\n");
    check("the first ask is the asker", 1, ctlmap_ask(&f));
    check("a second ask is not", 0, ctlmap_ask(&f));
    check("asked, not answered: pending", CM_PENDING, ctlmap_answer(&f, &r));
    check("an unasked fake has no answer", CM_NONE, ctlmap_answer(&g, &r));
    mapall("198.18.7.3 3.3.3.3\n\n");
    check("a mapall without the fake keeps it pending", CM_PENDING, ctlmap_answer(&f, &r));
    check("and does not make it a new asker", 0, ctlmap_ask(&f));
    map("198.18.7.1 5.6.7.8\n\n");
    check("the answer is recorded", CM_REAL, ctlmap_answer(&f, &r));
    check("with its real address", 0x05060708, v4_of(&r));
    check("and the table has it", 0x05060708, real_of(0xc6120701u));
    check("a second fake is asked", 1, ctlmap_ask(&g));
    map("198.18.7.2 -\n\n");
    check("a dash answers denied", CM_DENIED, ctlmap_answer(&g, &r));
    check("and the table has no entry", 0, real_of(0xc6120702u));
    struct cm_addr h = *ip("198.18.7.4");
    map("198.18.7.4 4.4.4.4\n\n");
    check("an ask for a mapped fake sends no miss", 0, ctlmap_ask(&h));
    check("and reads its real address", CM_REAL, ctlmap_answer(&h, &r));
    check("the mapped real", 0x04040404, v4_of(&r));
    ctlmap_unask(&h);
    ctlmap_unask(&f);
    ctlmap_unask(&g);
    check("unasked: no answer", CM_NONE, ctlmap_answer(&f, &r));
    check("unasked: the next ask is the asker", 1, ctlmap_ask(&g));
    ctlmap_unask(&g);
}

static void the_257th_ask_is_refused(void) {
    int first = 0;
    for (uint32_t i = 0; i < 256; i++) first += ctlmap_ask(v4(POOL + 0x100u + i)) == 1;
    check("256 asks are taken", 256, first);
    check("the 257th is refused", -1, ctlmap_ask(v4(POOL + 0x200u)));
    check("a fake already asked is still known", 0, ctlmap_ask(v4(POOL + 0x100u)));
    ctlmap_unask(v4(POOL + 0x100u));
    check("the unasked fake is gone", CM_NONE, ctlmap_answer(v4(POOL + 0x100u), &(struct cm_real){ { 0 }, 0 }));
    check("the last asked is kept", 0, ctlmap_ask(v4(POOL + 0x1ffu)));
    check("an unask makes room", 1, ctlmap_ask(v4(POOL + 0x200u)));
    for (uint32_t i = 1; i < 256; i++) ctlmap_unask(v4(POOL + 0x100u + i));
    ctlmap_unask(v4(POOL + 0x200u));
    check("all unasked: a new ask is taken", 1, ctlmap_ask(v4(POOL + 0x300u)));
    ctlmap_unask(v4(POOL + 0x300u));
}

static void a_line_outside_the_pool_is_not_taken(void) {
    mapall("\n");
    check("only the good line is taken", 1,
          map("10.0.0.1 1.2.3.4\n198.18.0.9 1.2.3.4\nbad\n198.18.0.10 x\n198.18.0.11 1.2.3\n"
              "198.18.0.12  1.2.3.4\n198.17.255.255 1.2.3.4\n198.20.0.0 1.2.3.4\n\n"));
    check("the good line is applied", 0x01020304, real_of(0xc6120009u));
    check("the malformed ones are not", 0, real_of(0xc612000au) | real_of(0xc612000bu) | real_of(0xc612000cu));
    check("pool: last address in", 1, ctlmap_in_pool(ip("198.19.255.255")));
    check("pool: one past it out", 0, ctlmap_in_pool(ip("198.20.0.0")));
    check("pool: one before it out", 0, ctlmap_in_pool(ip("198.17.255.255")));
    pools_are("198.18.200.1", 15, "fd12:3456:789a:77::1", 48);
    check("host bits of the pools are ignored", 1,
          ctlmap_in_pool(ip("198.19.0.7")) && ctlmap_in_pool(ip("fd12:3456:789a:1::9")));
    pools_are("0.0.0.0", 0, "::", 0);
    check("no pool: nothing is in it", 0, ctlmap_in_pool(ip("198.18.0.1")) | ctlmap_in_pool(ip("fd12:3456:789a::1")));
    check("no pool: no line is taken", 0, map("198.18.0.1 1.2.3.4\nfd12:3456:789a::1 2001:db8::7\n\n"));
    check("a pool length past 32 is refused", -1, pools_are("198.18.0.0", 33, "::", 0));
    check("a v6 pool length past 128 is refused", -1, pools_are("198.18.0.0", 15, "fd12:3456:789a::", 129));
    pools();
}

static void a_real_of_zero_is_taken_as_a_dash(void) {
    struct cm_addr f = *ip("198.18.0.15");
    struct cm_real r;
    mapall("198.18.0.13 1.2.3.4\n\n");
    check("real 0.0.0.0 lines are counted", 2, map("198.18.0.13 0.0.0.0\n198.18.0.14 0.0.0.0\n\n"));
    check("and forget the entry", 0, real_of(0xc612000du) | real_of(0xc612000eu));
    ctlmap_ask(&f);
    check("an asked fake answered 0.0.0.0 is counted", 1, map("198.18.0.15 0.0.0.0\n\n"));
    check("and reads denied", CM_DENIED, ctlmap_answer(&f, &r));
    ctlmap_unask(&f);
    map("fd12:3456:789a::d 2001:db8::7\n\n");
    check("a real :: is counted", 1, map("fd12:3456:789a::d ::\n\n"));
    check("and forgets the entry", 1, unmapped(ip("fd12:3456:789a::d")));
}

static void a_command_cut_by_eof_is_dropped(void) {
    mapall("\n");
    check("cut map: -1", -1, map("198.18.0.1 1.2.3.4\n"));
    check("cut map: nothing applied", 0, real_of(POOL + 1));
    map("198.18.0.2 1.2.3.4\n\n");
    check("cut mapall: -1", -1, mapall("198.18.0.3 1.2.3.4\n"));
    check("cut mapall: nothing cleared", 0x01020304, real_of(POOL + 2));
    drain();
    check("cut close: -1", -1, closes("198.18.4.0/24\n"));
    struct cm_addr b[4];
    uint8_t l[4];
    int e = -1;
    check("cut close: nothing queued", 0, (long)ctlmap_take_closes(b, l, 4, &e) + e);
}

static void close_prefixes_are_queued_and_woken(void) {
    check("a wake fd exists", 1, ctlmap_wake_fd() >= 0);
    drain();
    check("close takes the two good lines", 2,
          closes("198.18.4.0/24\n10.0.0.0/8\nbad\n1.2.3.4/33\n1.2.3.4\n\n"));
    check("the loop is woken", 1, drain() > 0);
    struct cm_addr b[4];
    uint8_t l[4] = { 0 };
    int e = -1;
    check("one taken when one fits", 1, (long)ctlmap_take_closes(b, l, 1, &e));
    check("  its command not ended yet", 0, e);
    check("first prefix, its length over the 16 bytes", 1, same(&b[0], ip("198.18.4.0")) && l[0] == 120);
    check("then the second", 1, (long)ctlmap_take_closes(b, l, 4, &e));
    check("  and the command ends with it", 1, e);
    check("second prefix", 1, same(&b[0], ip("10.0.0.0")) && l[0] == 104);
    check("then none", 0, (long)ctlmap_take_closes(b, l, 4, &e) + e);
    closes("10.1.0.0/16\n\n");
    closes("10.2.0.0/16\n\n");
    closes("\n");
    check("two commands: the first alone", 1, (long)ctlmap_take_closes(b, l, 4, &e) == 1 && e == 1 && same(&b[0], ip("10.1.0.0")));
    check("  then the second with the empty one after it", 1,
          (long)ctlmap_take_closes(b, l, 4, &e) == 1 && e == 2 && same(&b[0], ip("10.2.0.0")));
    closes("\n");
    check("an empty command alone ends with no prefix", 1, (long)ctlmap_take_closes(b, l, 4, &e) == 0 && e == 1);
    drain();
    char *big = malloc(4096 * 20 + 2);
    int posted = 0;
    for (int c = 0; c < 4; c++) {
        size_t o = 0;
        for (int k = 0; k < 4096; k++) o += (size_t)sprintf(big + o, "10.%d.%d.0/24\n", c, k & 255);
        strcpy(big + o, "\n");
        posted += closes(big);
    }
    free(big);
    check("16384 prefixes wait", 16384, posted);
    closes("192.0.2.0/24\n\n");
    check("past the cap: no prefix, everything is closed", 0, (long)ctlmap_take_closes(b, l, 4, &e));
    check("  ending the four commands it replaced", -4, e);
    check("then the new one", 1, (long)ctlmap_take_closes(b, l, 4, &e));
    check("  ending its own command", 1, same(&b[0], ip("192.0.2.0")) && l[0] == 120 && e == 1);
    drain();
    map("198.18.0.1 1.2.3.4\n\n");
    check("a map wakes the loop", 1, drain() > 0);
    mapall("\n");
    check("a mapall wakes the loop", 1, drain() > 0);
    check("nothing else wakes it", 0, (long)drain());
    check("the wake fd does not block", 1, (fcntl(ctlmap_wake_fd(), F_GETFL) & O_NONBLOCK) != 0);
    check("the wake fd is close-on-exec", 1, (fcntl(ctlmap_wake_fd(), F_GETFD) & FD_CLOEXEC) != 0);
}

static int g_stop;

static void *loop_side(void *arg) {
    (void)arg;
    struct cm_real r;
    struct cm_addr b[8];
    uint8_t l[8];
    while (!__atomic_load_n(&g_stop, __ATOMIC_ACQUIRE)) {
        ctlmap_lookup(v4(POOL + 5), &r);
        if (ctlmap_ask(v4(POOL + 6)) >= 0 && ctlmap_answer(v4(POOL + 6), &r) != CM_PENDING) ctlmap_unask(v4(POOL + 6));
        ctlmap_take_closes(b, l, 8, NULL);
        ctlmap_in_pool(v4(POOL + 7));
    }
    return NULL;
}

static void the_loop_reads_while_stdin_writes(void) {
    pthread_t t;
    g_stop = 0;
    pthread_create(&t, NULL, loop_side, NULL);
    for (int i = 0; i < 2000; i++) {
        mapall("198.18.0.5 1.1.1.1\n198.18.0.6 2.2.2.2\n\n");
        map("198.18.0.5 -\n198.18.0.6 -\n\n");
        closes("198.18.0.0/24\n\n");
    }
    __atomic_store_n(&g_stop, 1, __ATOMIC_RELEASE);
    pthread_join(t, NULL);
    ctlmap_unask(v4(POOL + 6));
    while (ctlmap_take_closes((struct cm_addr[8]){ { { 0 } } }, (uint8_t[8]){ 0 }, 8, &(int){ 0 }) > 0) {}
    drain();
    check("after the race the last command stands", 0, real_of(POOL + 5) | real_of(POOL + 6));
}

static void a_line_maps_a_v6_real(void) {
    mapall("\n");
    check("two v6 lines and a v4 one are taken", 3,
          map("198.18.9.1 2001:db8::7\n198.18.9.2 2001:db8:1234:5678:9abc:def0:1234:5678\n198.18.9.3 1.2.3.4\n\n"));
    check("the short form reads its 16 bytes, family v6", 1, is_v6(ip("198.18.9.1"), "2001:db8::7"));
    check("the longest form fits", 1, is_v6(ip("198.18.9.2"), "2001:db8:1234:5678:9abc:def0:1234:5678"));
    check("the v4 line beside them reads v4", 0x01020304, real_of(0xc6120903u));
    check_str("no warning", "", g_err);
    check("a mapped v6 fake sends no miss", 0, ctlmap_ask(ip("198.18.9.1")));
    check("and the ask reads the v6 real", 1, answered_v6(ip("198.18.9.1"), "2001:db8::7"));
    ctlmap_unask(ip("198.18.9.1"));
    check("an unmapped fake is asked", 1, ctlmap_ask(ip("198.18.9.4")));
    map("198.18.9.4 2001:db8::8\n\n");
    check("its v6 answer is recorded", 1, answered_v6(ip("198.18.9.4"), "2001:db8::8"));
    check("and the table has it", 1, is_v6(ip("198.18.9.4"), "2001:db8::8"));
    ctlmap_unask(ip("198.18.9.4"));
}

static void a_bad_v6_real_is_not_taken(void) {
    mapall("\n");
    check("only the good line is taken", 1,
          map("198.18.9.5 2001:db8::zz\n198.18.9.6 2001:db8:::1\n198.18.9.7 1:2:3:4:5:6:7:8:9\n"
              "198.18.9.8 2001:db8:0000:0000:0000:0000:0000:0000:1\n198.18.9.9 2001:db8::7\n\n"));
    check_str("the four are malformed", "tunvless[warn]: map: 4 malformed lines left out\n", g_err);
    check("none of them is there", CM_NONE, ctlmap_lookup(ip("198.18.9.5"), &(struct cm_real){ { 0 }, 0 }) |
          ctlmap_lookup(ip("198.18.9.6"), &(struct cm_real){ { 0 }, 0 }) |
          ctlmap_lookup(ip("198.18.9.7"), &(struct cm_real){ { 0 }, 0 }) |
          ctlmap_lookup(ip("198.18.9.8"), &(struct cm_real){ { 0 }, 0 }));
    check("the good one is", 1, is_v6(ip("198.18.9.9"), "2001:db8::7"));
}

static void a_v4_line_replaces_a_v6_real_and_back(void) {
    mapall("\n");
    struct cm_addr f = *ip("198.18.9.10");
    map("198.18.9.10 2001:db8::7\n\n");
    check("first the v6 real", 1, is_v6(&f, "2001:db8::7"));
    check("a v4 line is taken", 1, map("198.18.9.10 5.5.5.5\n\n"));
    check("and the fake reads v4", 0x05050505, real_of(0xc612090au));
    check("a v6 line is taken", 1, map("198.18.9.10 2001:db8::7\n\n"));
    check("and the fake reads v6 again", 1, is_v6(&f, "2001:db8::7"));
    check("asked while mapped, it reads the v6 real", 1, ctlmap_ask(&f) == 0 && answered_v6(&f, "2001:db8::7"));
    map("198.18.9.10 6.6.6.6\n\n");
    struct cm_real r;
    check("a v4 answer replaces the v6 one in the asked set", 1,
          ctlmap_answer(&f, &r) == CM_REAL && !r.v6 && v4_of(&r) == 0x06060606 && !memcmp(r.b + 4, (uint8_t[12]){ 0 }, 12));
    ctlmap_unask(&f);
}

static void a_dash_forgets_a_v6_real(void) {
    mapall("\n");
    struct cm_addr f = *ip("198.18.9.11");
    map("198.18.9.11 2001:db8::7\n\n");
    check("a dash for a v6 fake is counted", 1, map("198.18.9.11 -\n\n"));
    check("and forgets it", CM_NONE, ctlmap_lookup(&f, &(struct cm_real){ { 0 }, 0 }));
    map("198.18.9.11 2001:db8::7\n\n");
    check("asked while mapped", 0, ctlmap_ask(&f));
    map("198.18.9.11 -\n\n");
    check("a dash answers denied", CM_DENIED, ctlmap_answer(&f, &(struct cm_real){ { 0 }, 0 }));
    ctlmap_unask(&f);
    map("198.18.9.11 2001:db8::7\n\n");
    mapall("198.18.9.12 1.1.1.1\n\n");
    check("a mapall without it forgets it", CM_NONE, ctlmap_lookup(&f, &(struct cm_real){ { 0 }, 0 }));
    mapall("\n");
}

static void a_close_leaves_a_v6_real(void) {
    mapall("198.18.10.2 1.1.1.1\n\n");
    map("198.18.10.1 2001:db8::7\n\n");
    closes("198.18.10.0/24\n\n");
    while (ctlmap_take_closes((struct cm_addr[8]){ { { 0 } } }, (uint8_t[8]){ 0 }, 8, &(int){ 0 }) > 0) {}
    drain();
    check("a close leaves a v6 real inside its prefix", 1, is_v6(ip("198.18.10.1"), "2001:db8::7"));
    check("as it leaves a v4 real", 0x01010101, real_of(0xc6120a02u));
    mapall("\n");
}

static void an_ipv4_address_is_v4_mapped(void) {
    static const uint8_t want[16] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 1, 2, 3, 4 };
    struct in_addr four;
    inet_pton(AF_INET, "1.2.3.4", &four);
    struct cm_addr a = cm_v4(four.s_addr);
    check_mem("1.2.3.4 is ::ffff:1.2.3.4", want, a.b, 16);
    check("and is v4", 1, cm_is_v4(&a));
    check("a v6 address is not", 0, cm_is_v4(ip("2001:db8::7")) | cm_is_v4(ip("::")) | cm_is_v4(ip("::fffe:102:304")) |
          cm_is_v4(ip("1::ffff:102:304")));
}

static void a_v6_fake_is_taken_replaced_and_dropped(void) {
    mapall("\n");
    const struct cm_addr f = *ip("fd12:3456:789a:1::5");
    check("a v6 fake is taken", 1, map("fd12:3456:789a:1::5 2001:db8::7\n\n"));
    check_str("no warning", "", g_err);
    check("and found", 1, is_v6(&f, "2001:db8::7"));
    check("its neighbours are not", 1, unmapped(ip("fd12:3456:789a:1::4")) && unmapped(ip("fd12:3456:789a:2::5")));
    check("a new real is taken", 1, map("fd12:3456:789a:1::5 2001:db8::8\n\n"));
    check("and replaces the old", 1, is_v6(&f, "2001:db8::8"));
    check("a dash is taken", 1, map("fd12:3456:789a:1::5 -\n\n"));
    check("and drops it", 1, unmapped(&f));
    check("unmapped, it is asked", 1, ctlmap_ask(&f));
    map("fd12:3456:789a:1::5 2001:db8::9\n\n");
    check("its answer is recorded", 1, answered_v6(&f, "2001:db8::9"));
    ctlmap_unask(&f);
}

static void both_families_live_side_by_side(void) {
    mapall("\n");
    check("three kinds of pair are taken", 3,
          map("198.18.0.5 2001:db8::7\nfd12:3456:789a::5 2001:db8::8\n198.18.0.6 1.2.3.4\n\n"));
    check("a v4 fake with a v6 real", 1, is_v6(ip("198.18.0.5"), "2001:db8::7"));
    check("a v6 fake", 1, is_v6(ip("fd12:3456:789a::5"), "2001:db8::8"));
    check("a v4 fake with a v4 real", 0x01020304, real_of(POOL + 6));
    check("a dash drops the v4 fake alone", 1, map("198.18.0.5 -\n\n") == 1 && unmapped(ip("198.18.0.5")) &&
          is_v6(ip("fd12:3456:789a::5"), "2001:db8::8"));
    check("mapall takes its own two", 2, mapall("198.18.0.9 9.9.9.9\nfd12:3456:789a::9 2001:db8::9\n\n"));
    check("and clears both families", 1, unmapped(ip("198.18.0.6")) && unmapped(ip("fd12:3456:789a::5")));
    check("its own are there", 1, real_of(POOL + 9) == 0x09090909 && is_v6(ip("fd12:3456:789a::9"), "2001:db8::9"));
}

static void a_v6_fake_that_cannot_be_is_malformed(void) {
    mapall("\n");
    check("outside the v6 pool: not taken", 0,
          map("fd12:3456:789b::1 2001:db8::7\nfd12:3456:7899:ffff:ffff:ffff:ffff:ffff 2001:db8::7\n\n"));
    check_str("and malformed", "tunvless[warn]: map: 2 malformed lines left out\n", g_err);
    check("a v6 fake with a v4 real: not taken", 0, map("fd12:3456:789a::1 1.2.3.4\nfd12:3456:789a::1 0.0.0.0\n\n"));
    check_str("and malformed too", "tunvless[warn]: map: 2 malformed lines left out\n", g_err);
    check("nor is it there", 1, unmapped(ip("fd12:3456:789a::1")));
    check("a fake spelled as mapped IPv4 is malformed", 0, map("::ffff:198.18.0.7 1.2.3.4\n::ffff:198.18.0.7 -\n\n"));
    check("and maps nothing", 1, unmapped(ip("198.18.0.7")));
    check("the ends of the v6 pool", 1, ctlmap_in_pool(ip("fd12:3456:789a::")) &&
          ctlmap_in_pool(ip("fd12:3456:789a:ffff:ffff:ffff:ffff:ffff")) && !ctlmap_in_pool(ip("fd12:3456:789b::")) &&
          !ctlmap_in_pool(ip("fd12:3456:7899:ffff:ffff:ffff:ffff:ffff")));
    pools_are("198.18.0.0", 15, "::", 0);
    check("without a v6 pool only the v4 fake is taken", 1, map("fd12:3456:789a::1 2001:db8::7\n198.18.0.8 1.1.1.1\n\n"));
    check("  and it is the v4 one", 1, real_of(POOL + 8) == 0x01010101 && unmapped(ip("fd12:3456:789a::1")));
    pools_are("0.0.0.0", 0, "fd12:3456:789a::", 48);
    check("without a v4 pool only the v6 fake is taken", 1, map("fd12:3456:789a::2 2001:db8::7\n198.18.0.9 1.1.1.1\n\n"));
    check("  and it is the v6 one", 1, is_v6(ip("fd12:3456:789a::2"), "2001:db8::7") && !real_of(POOL + 9));
    pools();
}

static int is_v4(const struct cm_addr *fake, uint32_t want) {
    struct cm_real r;
    return ctlmap_lookup(fake, &r) == CM_REAL && !r.v6 && v4_of(&r) == want && !memcmp(r.b + 4, (uint8_t[12]){ 0 }, 12);
}

static void a_mapped_ipv4_real_is_the_ipv4_address(void) {
    const struct cm_addr f4 = *ip("198.18.0.7"), f6 = *ip("fd12:3456:789a::7"), asked = *ip("fd12:3456:789a::8");
    mapall("198.18.0.7 2001:db8::7\nfd12:3456:789a::7 2001:db8::7\n\n");
    check("a mapped real is taken for either family", 2,
          map("198.18.0.7 ::ffff:93.184.216.34\nfd12:3456:789a::7 ::ffff:93.184.216.35\n\n"));
    check_str("no warning", "", g_err);
    check("it replaces the real of a v4 fake", 1, is_v4(&f4, 0x5db8d822u));
    check("and of a v6 one", 1, is_v4(&f6, 0x5db8d823u));
    check("the hex spelling is the same address", 1, map("198.18.0.7 ::ffff:102:304\n\n") == 1 && is_v4(&f4, 0x01020304));
    ctlmap_ask(&asked);
    map("fd12:3456:789a::8 ::ffff:5.6.7.8\n\n");
    struct cm_real r;
    check("it answers an asked fake", 1, ctlmap_answer(&asked, &r) == CM_REAL && !r.v6 && v4_of(&r) == 0x05060708);
    ctlmap_unask(&asked);
    check("a plain v4 real behind a v6 fake stays malformed", 0, map("fd12:3456:789a::7 1.2.3.4\n\n"));
    check("and leaves its real alone", 1, is_v4(&f6, 0x5db8d823u));
    check("a mapped 0.0.0.0 is a dash", 1, map("fd12:3456:789a::7 ::ffff:0.0.0.0\n\n") == 1 && unmapped(&f6));
}

static void closes_name_either_family(void) {
    struct cm_addr b[8];
    uint8_t l[8];
    int e = 0;
    check("five prefixes are taken", 5, closes("fd00::/64\n10.0.0.0/8\n::/0\n0.0.0.0/0\n2001:db8::7/128\n\n"));
    check("and come out in one command", 1, ctlmap_take_closes(b, l, 8, &e) == 5 && e == 1);
    check("fd00::/64", 1, same(&b[0], ip("fd00::")) && l[0] == 64);
    check("10.0.0.0/8 is /104", 1, same(&b[1], ip("10.0.0.0")) && l[1] == 104);
    check("::/0", 1, same(&b[2], ip("::")) && l[2] == 0);
    check("0.0.0.0/0 is /96", 1, same(&b[3], ip("0.0.0.0")) && l[3] == 96);
    check("2001:db8::7/128", 1, same(&b[4], ip("2001:db8::7")) && l[4] == 128);
    check("malformed prefixes are not taken", 0,
          closes("fd00::/129\nfd00::\nfd00::/\nfd00::/-1\nfd00::/0064\n10.0.0.0/33\n10.0.0.0/015\n::ffff:10.0.0.0/104\n/8\n\n"));
    check_str("all nine are told", "tunvless[warn]: close: 9 malformed lines left out\n", g_err);
    ctlmap_take_closes(b, l, 8, &e);
}

static int inside(const char *a, const char *base, uint8_t len) { return cm_in_prefixes(ip(a), ip(base), &len, 1); }

static void a_prefix_takes_its_own_family_only(void) {
    check("::/0 takes any v6", 1, inside("2001:db8::7", "::", 0) && inside("::1", "::", 0));
    check("::/0 takes no v4", 0, inside("10.0.0.1", "::", 0));
    check("0.0.0.0/0 takes any v4", 1, inside("203.0.113.9", "0.0.0.0", 96) && inside("0.0.0.0", "0.0.0.0", 96));
    check("0.0.0.0/0 takes no v6", 0, inside("2001:db8::7", "0.0.0.0", 96) | inside("::", "0.0.0.0", 96));
    check("/24 takes its block", 1, inside("192.168.1.255", "192.168.1.0", 120));
    check("/24 takes nothing past it", 0, inside("192.168.2.0", "192.168.1.0", 120) | inside("192.168.0.255", "192.168.1.0", 120));
    check("/15 ends inside a byte", 1, inside("198.19.255.255", "198.18.0.0", 111));
    check("/15 takes nothing past it", 0, inside("198.20.0.0", "198.18.0.0", 111) | inside("198.17.255.255", "198.18.0.0", 111));
    check("/32 takes one address", 1, inside("10.0.0.7", "10.0.0.7", 128) && !inside("10.0.0.6", "10.0.0.7", 128));
    check("a v6 /64 takes its block", 1, inside("fd00::ffff:ffff:ffff:ffff", "fd00::", 64) && !inside("fd00:0:0:1::", "fd00::", 64));
    check("a v6 /61 ends inside a byte", 1, inside("fd00:0:0:7::1", "fd00::", 61) && !inside("fd00:0:0:8::1", "fd00::", 61));
    check("host bits of a prefix are ignored", 1, inside("198.18.4.200", "198.18.4.7", 120));
    struct cm_addr b[2] = { *ip("10.0.0.0"), *ip("fd00::") };
    uint8_t l[2] = { 104, 64 };
    check("any of several will do", 1, cm_in_prefixes(ip("10.9.9.9"), b, l, 2) && cm_in_prefixes(ip("fd00::9"), b, l, 2) &&
          !cm_in_prefixes(ip("11.0.0.0"), b, l, 2) && !cm_in_prefixes(ip("10.9.9.9"), b, l, 0));
}

static void a_table_at_three_quarters_survives_deletes_in_any_order(void) {
    enum { N = 768 };
    static uint8_t used[65536];
    static uint32_t left[N];
    size_t before = g_allocs;
    int taken = 0, lost = 0, stayed = 0;
    for (int round = 0; round < 8; round++) {
        memset(used, 0, sizeof used);
        struct body all = body_new(N);
        for (int m = 0; m < N;) {
            uint32_t k = rnd() & 0xffffu;
            if (used[k]) continue;
            used[k] = 1;
            left[m++] = k;
            put_pair(&all, k, 0);
        }
        taken += map(body_end(&all));
        free(all.s);
        for (int m = N; m > 0;) {
            struct body b = body_new(4);
            uint32_t gone[4];
            for (int i = 0; i < 4; i++) {
                int at = (int)(rnd() % (uint32_t)m);
                gone[i] = left[at];
                left[at] = left[--m];
                put_pair(&b, gone[i], 1);
            }
            map(body_end(&b));
            free(b.s);
            for (int i = 0; i < 4; i++) stayed += has_pair(gone[i]);
            for (int i = 0; i < m; i++) lost += !has_pair(left[i]);
        }
    }
    check("768 pairs are taken, eight times over", 8 * N, taken);
    check("without a bigger table", 0, (long)(g_allocs - before));
    check("no delete loses another pair", 0, lost);
    check("every deleted pair is gone", 0, stayed);
}

static void the_table_doubles_at_three_quarters(void) {
    uint32_t n = 0;
    size_t first = g_allocs;
    for (uint32_t slots = 1024; slots < 131072; slots *= 2) {
        fill_to(&n, slots / 4 * 3);
        size_t before = g_allocs;
        fill_to(&n, slots / 4 * 3 + 1);
        int found = 0;
        for (uint32_t k = 0; k < n; k++) found += has_pair(k);
        char what[64];
        snprintf(what, sizeof what, "pair %u doubles the table and loses none", n);
        check(what, 1, found == (int)n && g_allocs == before + 1 && g_alloc_bytes == slots * 2 * 32);
    }
    fill_to(&n, 65536);
    int found = 0;
    for (uint32_t k = 0; k < n; k++) found += has_pair(k);
    check("65536 pairs fit", 65536, found);
    check("in 4 MiB, seven doublings later", 1, g_allocs - first == 7 && g_alloc_bytes == 4194304);
}

static void the_65537th_pair_is_refused(void) {
    const struct cm_addr f = *ip("fd12:3456:789a:f::2");
    check("a fake past the cap is asked", 1, ctlmap_ask(&f));
    check("its answer is counted", 1, map("fd12:3456:789a:f::2 2001:db8::8\n\n"));
    check_str("without a warning", "", g_err);
    check("and recorded for the waiting connection", 1, answered_v6(&f, "2001:db8::8"));
    check("but not put in the full table", 1, unmapped(&f));
    ctlmap_unask(&f);
    check("a v6 pair past the cap is not counted", 0, map("fd12:3456:789a:f::1 2001:db8::7\n\n"));
    check("nor is it there", 1, unmapped(ip("fd12:3456:789a:f::1")));
    check_str("one warning for the drop",
              "tunvless[warn]: the address map is full (65536), later lines are dropped\n", g_err);
    check("a v4 pair past the cap is not counted either", 0, map("198.19.255.1 9.9.9.7\n\n"));
    check_str("the warning is once per run", "", g_err);
    check("an update at the cap is taken", 1, map("198.18.0.0 9.9.9.9\n\n"));
    check("the update is applied", 0x09090909, real_of(POOL));
    check("a dash frees room for a new pair", 2, map("198.18.0.1 -\nfd12:3456:789a:f::1 2001:db8::7\n\n"));
    check("the new pair is there", 1, is_v6(ip("fd12:3456:789a:f::1"), "2001:db8::7"));
}

static void deletes_after_the_doublings_leave_the_rest(void) {
    int taken = 0, kept = 0, gone = 0;
    for (uint32_t i = 2; i < 65536; i += 8192) {
        struct body b = body_new(4096);
        for (uint32_t k = i; k < i + 8192 && k < 65536; k += 2) put_pair(&b, k, 1);
        taken += map(body_end(&b));
        free(b.s);
    }
    check("every dash is taken", 32767, taken);
    for (uint32_t k = 2; k < 65536; k++) {
        if (k & 1) kept += has_pair(k);
        else gone += !has_pair(k);
    }
    check("the odd pairs are kept", 32767, kept);
    check("the even ones are gone", 32767, gone);
}

static void without_memory_to_grow_the_line_is_left_out(void) {
    g_no_memory = 1;
    check("the first line of all is not counted", 0, map("198.18.0.1 1.1.1.1\n\n"));
    check_str("and told", "tunvless[warn]: no memory for the address map — map lines left out\n", g_err);
    check("nor is it there", 0, real_of(POOL + 1));
    g_no_memory = 0;
    uint32_t n = 0;
    size_t before = g_allocs;
    fill_to(&n, 768);
    check("768 pairs fit the first table of 1024", 1, g_allocs - before == 1 && g_alloc_bytes == 32768);
    g_no_memory = 1;
    check("the 769th is not counted", 0, fill_to(&n, 769));
    check("nor is it there", 0, has_pair(768));
    check("an update still is", 1, map("198.18.0.0 9.9.9.9\n\n"));
    g_no_memory = 0;
    int found = real_of(POOL) == 0x09090909;
    for (uint32_t k = 1; k < 768; k++) found += has_pair(k);
    check("the 768 are intact", 768, found);
    mapall("\n");
}

int main(void) {
    check("init", 0, pools_are("198.18.0.0", 15, "fd12:3456:789a::", 48));
    without_memory_to_grow_the_line_is_left_out();
    a_table_at_three_quarters_survives_deletes_in_any_order();
    the_table_doubles_at_three_quarters();
    the_65537th_pair_is_refused();
    deletes_after_the_doublings_leave_the_rest();
    mapall_clears_stale_entries();
    a_line_maps_and_dash_forgets();
    a_command_takes_4096_lines();
    an_asked_fake_records_real_and_dash();
    the_257th_ask_is_refused();
    a_line_outside_the_pool_is_not_taken();
    a_real_of_zero_is_taken_as_a_dash();
    a_command_cut_by_eof_is_dropped();
    close_prefixes_are_queued_and_woken();
    the_loop_reads_while_stdin_writes();
    a_line_maps_a_v6_real();
    a_bad_v6_real_is_not_taken();
    a_v4_line_replaces_a_v6_real_and_back();
    a_dash_forgets_a_v6_real();
    a_close_leaves_a_v6_real();
    an_ipv4_address_is_v4_mapped();
    a_v6_fake_is_taken_replaced_and_dropped();
    both_families_live_side_by_side();
    a_v6_fake_that_cannot_be_is_malformed();
    a_mapped_ipv4_real_is_the_ipv4_address();
    closes_name_either_family();
    a_prefix_takes_its_own_family_only();
    return unit_done("ctlmapmatch");
}
