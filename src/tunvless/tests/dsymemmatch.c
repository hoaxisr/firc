#include <math.h>
#include <pthread.h>
#include <fcntl.h>
#include <time.h>
#include <sys/syscall.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "unit.h"

#define TCP_SLOTS 66
#define WARM 63
#define OOB 62
#define ZEROS 64
#define CUT 65
#define QUIC_SLOTS 26
#define GOOGLE 25
#include "../src/desync/dsymem.h"
#include "../src/desync/dsyqgold.h"
#include "../src/desync/dsystrat.h"
#include "dsymem-stage3.h"

static void checkf(const char *what, double want, double got) {
    check(what, 1, fabs(want - got) < 1e-9);
    if (fabs(want - got) >= 1e-9) printf("     want %.9f got %.9f\n", want, got);
}

static void feed(struct dsy_mem *m, const char *sni, int id, int ok, uint32_t lat, uint64_t t) {
    dsymem_record(m, DSY_TCP, sni, (uint8_t)id, ok, lat, ok ? "ok" : "reset", t);
}

static void qfeed(struct dsy_mem *m, const char *sni, int id, int ok, uint64_t t) {
    dsymem_record(m, DSY_QUIC, sni, (uint8_t)id, ok, 0, ok ? "ok" : "silent", t);
}

static void first_qualifying_level_wins(void) {
    struct dsy_mem *m = dsymem_new(0);
    char sni[64];
    for (int i = 0; i < 40; i++) {
        snprintf(sni, sizeof sni, "www.h%d.com", i);
        feed(m, sni, 23, 1, 0, 100 + i);
    }
    feed(m, "rutracker.org", 23, 0, 0, 200);
    feed(m, "rutracker.org", 23, 0, 0, 201);
    double sc = 0;
    check("peek rutracker id 23 ok", 0, dsymem_peek(m, DSY_TCP, "rutracker.org", 23, &sc, 0));
    checkf("host level wins: 1/4", 0.25, sc);
    uint8_t order[TCP_SLOTS];
    int n = dsymem_rank(m, DSY_TCP, "rutracker.org", order, TCP_SLOTS, 0);
    check("rank count", TCP_SLOTS, n);
    check("id 23 ranked last", 23, order[n - 1]);
    check("id 0 first", 0, order[0]);
    check("the urgent byte second", OOB, order[1]);
    check("id 1 third", 1, order[2]);
    check("id 22 before 24", 22, order[23]);
    check("id 24 after 22", 24, order[24]);
    n = dsymem_rank(m, DSY_TCP, "other.example", order, TCP_SLOTS, 0);
    check("other sni sees global winner first", 23, order[0]);
    dsymem_free(m);
}

static int in_built_in_order(const uint8_t *order, int n) {
    if (n != TCP_SLOTS || order[0] != 0 || order[1] != OOB) return 0;
    for (int i = 2; i < 63; i++)
        if (order[i] != i - 1) return 0;
    return order[63] == ZEROS && order[64] == CUT && order[65] == WARM;
}

static double gate_case(int hosts, int succ) {
    struct dsy_mem *m = dsymem_new(0);
    char sni[64];
    for (int i = 0; i < succ; i++) {
        snprintf(sni, sizeof sni, "h%d.example.com", i % hosts);
        feed(m, sni, 6, 1, 0, 10 + i);
    }
    double sc = -1;
    dsymem_peek(m, DSY_TCP, "b.example.com", 6, &sc, 0);
    dsymem_free(m);
    return sc;
}

static void host_gate_level_via_peek(void) {
    checkf("3 hosts 8 ok: parent open", 0.87, gate_case(3, 8));
    checkf("3 hosts 7 ok: parent gated", 8.0 / 9 - 0.06, gate_case(3, 7));
    checkf("2 hosts 8 ok: parent gated", 0.84, gate_case(2, 8));
    checkf("2 hosts 5 ok: parent gated", 6.0 / 7 - 0.06, gate_case(2, 5));
}

static void unknown_half_in_id_order(void) {
    struct dsy_mem *m = dsymem_new(0);
    uint8_t order[TCP_SLOTS];
    int n = dsymem_rank(m, DSY_TCP, "fresh.com", order, TCP_SLOTS, 0);
    check("fresh count", TCP_SLOTS, n);
    check("fresh order is the plain hello, the urgent byte, 1..61, the two cuts, the warm-up", 1, in_built_in_order(order, n));
    double sc = 0;
    check("peek unknown ok", 0, dsymem_peek(m, DSY_TCP, "fresh.com", 9, &sc, 0));
    checkf("unknown is 0.5", 0.5, sc);
    check("peek null sni", -1, dsymem_peek(m, DSY_TCP, NULL, 9, &sc, 0));
    check("peek id out of range", -1, dsymem_peek(m, DSY_TCP, "fresh.com", DSY_MEM_MAX, &sc, 0));
    n = dsymem_rank(m, DSY_TCP, "fresh.com", order, 5, 0);
    check("cap respected", 5, n);
    dsymem_free(m);
}

static void ewma_latency(void) {
    struct dsy_mem *m = dsymem_new(0);
    feed(m, "x.com", 1, 1, 100, 1);
    double sc = 0;
    dsymem_peek(m, DSY_TCP, "x.com", 1, &sc, 0);
    checkf("first latency taken as is", 2.0 / 3 - 100.0 / 1e7, sc);
    feed(m, "x.com", 1, 1, 600, 2);
    dsymem_peek(m, DSY_TCP, "x.com", 1, &sc, 0);
    checkf("ewma 0.8/0.2 gives 200", 0.75 - 200.0 / 1e7, sc);
    dsymem_free(m);
}

static void epoch_hides_old(void) {
    struct dsy_mem *m = dsymem_new(0);
    struct dsy_mem *f = dsymem_new(0);
    for (int i = 0; i < 3; i++) feed(m, "x.com", 1, 1, 0, 1 + i);
    uint8_t a[TCP_SLOTS], b[TCP_SLOTS];
    dsymem_rank(m, DSY_TCP, "x.com", a, TCP_SLOTS, 0);
    check("winner first before bump", 1, a[0]);
    dsymem_epoch_token(m, "wan1");
    dsymem_rank(m, DSY_TCP, "x.com", a, TCP_SLOTS, 0);
    dsymem_rank(f, DSY_TCP, "x.com", b, TCP_SLOTS, 0);
    check_mem("after bump equals fresh", b, a, TCP_SLOTS);
    feed(m, "x.com", 1, 1, 0, 9);
    dsymem_rank(m, DSY_TCP, "x.com", a, TCP_SLOTS, 0);
    check("one new win puts id 1 first", 1, a[0]);
    dsymem_free(m);
    dsymem_free(f);
}

static void bounded_by_max_entries(void) {
    struct dsy_mem *m = dsymem_new(5);
    feed(m, "a.s1.com", 3, 1, 0, 10);
    feed(m, "a.s2.com", 3, 1, 0, 20);
    check("five entries held", 5, (long)dsymem_count(m));
    feed(m, "a.s3.com", 3, 1, 0, 30);
    check("still bounded", 5, (long)dsymem_count(m));
    double sc = 0;
    dsymem_peek(m, DSY_TCP, "a.s1.com", 3, &sc, 0);
    checkf("oldest host and parent evicted, global left", 4.0 / 5 - 0.06, sc);
    dsymem_peek(m, DSY_TCP, "a.s2.com", 3, &sc, 0);
    checkf("middle host kept", 2.0 / 3, sc);
    dsymem_peek(m, DSY_TCP, "a.s3.com", 3, &sc, 0);
    checkf("newest host kept", 2.0 / 3, sc);
    dsymem_free(m);
}

static void eviction_keeps_the_global_entries(void) {
    struct dsy_mem *m = dsymem_new(6);
    feed(m, "w.org", 3, 1, 0, 10);
    qfeed(m, "w.org", 4, 1, 10);
    char sni[64];
    for (int i = 0; i < 10; i++) {
        snprintf(sni, sizeof sni, "lose%d.org", i);
        feed(m, sni, 5, 0, 0, 20 + i);
    }
    check("still bounded", 6, (long)dsymem_count(m));
    double sc = 0;
    dsymem_peek(m, DSY_TCP, "fresh.org", 3, &sc, 30);
    checkf("tcp global kept", 2.0 / 3 - 0.03, sc);
    dsymem_peek(m, DSY_QUIC, "fresh.org", 4, &sc, 30);
    checkf("quic global kept", 2.0 / 3 - 0.03, sc);
    dsymem_peek(m, DSY_TCP, "w.org", 3, &sc, 30);
    checkf("the old winner host was evicted", 2.0 / 3 - 0.03, sc);
    dsymem_peek(m, DSY_TCP, "lose9.org", 5, &sc, 30);
    checkf("the newest loser kept", 1.0 / 3, sc);
    dsymem_free(m);
}

static void eviction_takes_an_old_routes_global(void) {
    struct dsy_mem *m = dsymem_new(4);
    dsymem_epoch_token(m, "a");
    feed(m, "w.org", 3, 1, 0, 10);
    dsymem_epoch_token(m, "b");
    char sni[64];
    for (int i = 0; i < 6; i++) {
        snprintf(sni, sizeof sni, "lose%d.org", i);
        feed(m, sni, 5, 0, 0, 20 + i);
    }
    dsymem_epoch_token(m, "a");
    double sc = 0;
    dsymem_peek(m, DSY_TCP, "fresh.org", 3, &sc, 30);
    checkf("an old route's global is evictable", 0.5, sc);
    dsymem_free(m);
}

static void eviction_takes_a_one_letter_host(void) {
    struct dsy_mem *m = dsymem_new(4);
    feed(m, "x", 5, 0, 0, 10);
    char sni[64];
    for (int i = 0; i < 4; i++) {
        snprintf(sni, sizeof sni, "lose%d.org", i);
        feed(m, sni, 5, 0, 0, 20 + i);
    }
    double sc = 0;
    dsymem_peek(m, DSY_TCP, "x", 5, &sc, 30);
    checkf("the oldest one-letter host was evicted", 0.5, sc);
    dsymem_peek(m, DSY_TCP, "lose0.org", 5, &sc, 30);
    checkf("the next oldest kept", 1.0 / 3, sc);
    dsymem_free(m);
}

static void apex_has_no_parent_key(void) {
    struct dsy_mem *m = dsymem_new(0);
    char sni[64];
    for (int i = 0; i < 5; i++) {
        snprintf(sni, sizeof sni, "www.o%d.com", i);
        feed(m, sni, 7, 1, 0, 10 + i);
    }
    double sc = 0;
    dsymem_peek(m, DSY_TCP, "newsite.com", 7, &sc, 0);
    checkf("apex global at index 1", 6.0 / 7 - 0.03, sc);
    dsymem_peek(m, DSY_TCP, "www.newsite.com", 7, &sc, 0);
    checkf("non-apex global at index 2", 6.0 / 7 - 0.06, sc);
    dsymem_free(m);
}

static void first_latency_zero_reseeds(void) {
    struct dsy_mem *m = dsymem_new(0);
    feed(m, "x.com", 1, 1, 0, 1);
    feed(m, "x.com", 1, 1, 600, 2);
    double sc = 0;
    dsymem_peek(m, DSY_TCP, "x.com", 1, &sc, 0);
    checkf("zero ewma reseeds to 600", 0.75 - 600.0 / 1e7, sc);
    dsymem_free(m);
}

static char tpath[64];

static void tmp_path(void) {
    snprintf(tpath, sizeof tpath, "/tmp/dsymemtest.%d.bin", (int)getpid());
    unlink(tpath);
}

static uint32_t tcrc(const uint8_t *p, size_t n) {
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; i++) {
        c ^= p[i];
        for (int k = 0; k < 8; k++) c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1u)));
    }
    return ~c;
}

static void put_crc(uint8_t *b, size_t n) {
    uint32_t c = tcrc(b, n - 4);
    for (int i = 0; i < 4; i++) b[n - 4 + i] = (uint8_t)(c >> (8 * i));
}

static uint8_t *slurp_file(size_t *n) {
    FILE *f = fopen(tpath, "rb");
    if (!f) return NULL;
    uint8_t *b = malloc(1 << 20);
    *n = fread(b, 1, 1 << 20, f);
    fclose(f);
    return b;
}

static void spew(const uint8_t *b, size_t n) {
    FILE *f = fopen(tpath, "wb");
    fwrite(b, 1, n, f);
    fclose(f);
}

static int file_exists(void) {
    return access(tpath, F_OK) == 0;
}

static void ranks_all_half(const char *what, struct dsy_mem *m) {
    uint8_t o[TCP_SLOTS];
    int n = dsymem_rank(m, DSY_TCP, "x.com", o, TCP_SLOTS, 0);
    check(what, 1, in_built_in_order(o, n));
    check("store empty", 0, (long)dsymem_count(m));
}

static size_t one_record_file(uint8_t *b) {
    struct dsy_mem *m = dsymem_new(0);
    feed(m, "a.com", 3, 1, 0, 50);
    dsymem_save_due(m, tpath, 0, 0, 1);
    dsymem_free(m);
    size_t n = 0;
    uint8_t *f = slurp_file(&n);
    memcpy(b, f, n);
    free(f);
    return n;
}

static void roundtrip_preserves_rank_ewma_epoch_hosts(void) {
    tmp_path();
    struct dsy_mem *a = dsymem_new(0);
    dsymem_epoch_token(a, "wan1");
    feed(a, "x.com", 1, 1, 100, 1000);
    feed(a, "x.com", 1, 1, 600, 1001);
    feed(a, "x.com", 5, 0, 0, 1002);
    char sni[64];
    for (int i = 0; i < 8; i++) {
        snprintf(sni, sizeof sni, "h%d.example.com", i % 3);
        feed(a, sni, 6, 1, 0, 1010 + i);
    }
    check("save", 0, dsymem_save_due(a, tpath, 5, 0, 1));
    struct dsy_mem *b = dsymem_new(0);
    check("load", 0, dsymem_load(b, tpath, 2000));
    check("count equal", (long)dsymem_count(a), (long)dsymem_count(b));
    double sc = 0;
    dsymem_peek(b, DSY_TCP, "x.com", 1, &sc, 0);
    checkf("ewma and gen restored", 0.75 - 200.0 / 1e7, sc);
    dsymem_peek(b, DSY_TCP, "x.com", 5, &sc, 0);
    checkf("failure restored", 1.0 / 3, sc);
    dsymem_peek(b, DSY_TCP, "b.example.com", 6, &sc, 0);
    checkf("parent gate still open after reload", 0.87, sc);
    const char *snis[] = {"x.com", "b.example.com", "h1.example.com", "zzz.org"};
    for (int i = 0; i < 4; i++) {
        uint8_t oa[TCP_SLOTS], ob[TCP_SLOTS];
        dsymem_rank(a, DSY_TCP, snis[i], oa, TCP_SLOTS, 0);
        dsymem_rank(b, DSY_TCP, snis[i], ob, TCP_SLOTS, 0);
        check_mem("rank order equal", oa, ob, TCP_SLOTS);
    }
    dsymem_free(a);
    dsymem_free(b);
    unlink(tpath);
}

static void truncated_loads_empty(void) {
    tmp_path();
    uint8_t b[512];
    size_t n = one_record_file(b);
    for (size_t cut = 0; cut < n; cut += 17) {
        spew(b, cut);
        struct dsy_mem *m = dsymem_new(0);
        check("truncated load rc", 0, dsymem_load(m, tpath, 100));
        ranks_all_half("truncated empty", m);
        dsymem_free(m);
    }
    unlink(tpath);
    struct dsy_mem *m = dsymem_new(0);
    check("missing load rc", 0, dsymem_load(m, tpath, 100));
    ranks_all_half("missing empty", m);
    check("null path", -1, dsymem_load(m, NULL, 100));
    dsymem_free(m);
}

static void garbage_loads_empty(void) {
    tmp_path();
    uint8_t g[300];
    for (size_t i = 0; i < sizeof g; i++) g[i] = (uint8_t)(i * 37 + 11);
    spew(g, sizeof g);
    struct dsy_mem *m = dsymem_new(0);
    check("garbage rc", 0, dsymem_load(m, tpath, 100));
    ranks_all_half("garbage empty", m);
    dsymem_free(m);
    unlink(tpath);
}

static void bad_magic_loads_empty(void) {
    tmp_path();
    uint8_t b[512];
    size_t n = one_record_file(b);
    b[0] = 'X';
    put_crc(b, n);
    spew(b, n);
    struct dsy_mem *m = dsymem_new(0);
    check("bad magic rc", 0, dsymem_load(m, tpath, 100));
    ranks_all_half("bad magic empty", m);
    dsymem_free(m);
    unlink(tpath);
}

static void good_file_loads_control(void) {
    tmp_path();
    uint8_t b[512];
    size_t n = one_record_file(b);
    spew(b, n);
    struct dsy_mem *m = dsymem_new(0);
    check("good rc", 0, dsymem_load(m, tpath, 100));
    double sc = 0;
    dsymem_peek(m, DSY_TCP, "a.com", 3, &sc, 0);
    checkf("good file visible", 2.0 / 3, sc);
    dsymem_free(m);
    unlink(tpath);
}

static void stale_crc_rejected(void) {
    tmp_path();
    uint8_t b[512];
    size_t n = one_record_file(b);
    b[30] ^= 0x01;
    spew(b, n);
    struct dsy_mem *m = dsymem_new(0);
    check("crc rc", 0, dsymem_load(m, tpath, 100));
    ranks_all_half("crc empty", m);
    dsymem_free(m);
    unlink(tpath);
}

static void put32(uint8_t *p, uint32_t v) {
    for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i));
}

static size_t craft(uint8_t *b, uint32_t id, uint32_t s, uint32_t nn) {
    const char *key = "global|route:";
    size_t o = 0;
    memcpy(b + o, "DSYM", 4); o += 4;
    b[o++] = 5; b[o++] = 0;
    b[o++] = 0;
    b[o++] = 0;
    put32(b + o, 1); o += 4;
    b[o++] = (uint8_t)strlen(key); b[o++] = 0;
    memcpy(b + o, key, strlen(key)); o += strlen(key);
    put32(b + o, 50); put32(b + o + 4, 0); o += 8;
    put32(b + o, 40); put32(b + o + 4, 0); o += 8;
    b[o++] = 0;
    b[o++] = 1;
    b[o++] = (uint8_t)id;
    put32(b + o, s); o += 4;
    put32(b + o, nn); o += 4;
    put32(b + o, 0); o += 4;
    put32(b + o, 0); o += 4;
    b[o++] = 0;
    o += 4;
    put_crc(b, o);
    return o;
}

static void bad_field_rejected(void) {
    uint32_t cases[3][3] = {{3, 1, 2}, {94, 1, 2}, {3, 3, 2}};
    double want[3] = {2.0 / 4 - 0.03, 0.5, 0.5};
    for (int c = 0; c < 3; c++) {
        tmp_path();
        uint8_t b[256];
        size_t n = craft(b, cases[c][0], cases[c][1], cases[c][2]);
        spew(b, n);
        struct dsy_mem *m = dsymem_new(0);
        check("crafted rc", 0, dsymem_load(m, tpath, 100));
        double sc = 0;
        dsymem_peek(m, DSY_TCP, "a.com", 3, &sc, 0);
        checkf("crafted outcome", want[c], sc);
        check("crafted count", c == 0 ? 1 : 0, (long)dsymem_count(m));
        dsymem_free(m);
        unlink(tpath);
    }
}

struct tent {
    const char *key;
    uint64_t updated;
    int nh;
    const char *hosts[9];
    int ns;
    uint8_t sid[4];
    uint32_t ss[4];
    uint32_t sn[4];
};

struct tids {
    int n;
    uint8_t slot[4];
    uint64_t id[4];
};

static size_t build_ids(uint8_t *b, uint16_t ver, uint32_t gen, uint32_t cnt,
                        const struct tent *es, int ne, size_t trailing, const struct tids *ids) {
    size_t o = 0;
    memcpy(b + o, "DSYM", 4);
    o += 4;
    b[o++] = (uint8_t)ver;
    b[o++] = (uint8_t)(ver >> 8);
    if (ver < 3) {
        put32(b + o, gen);
        o += 4;
    }
    if (ver >= 2) b[o++] = 0;
    if (ver >= 4) {
        b[o++] = (uint8_t)(ids ? ids->n : 0);
        for (int i = 0; ids && i < ids->n; i++) {
            b[o++] = ids->slot[i];
            put32(b + o, (uint32_t)ids->id[i]);
            put32(b + o + 4, (uint32_t)(ids->id[i] >> 32));
            o += 8;
        }
    }
    put32(b + o, cnt);
    o += 4;
    for (int i = 0; i < ne; i++) {
        const struct tent *e = &es[i];
        size_t kl = strlen(e->key);
        b[o++] = (uint8_t)kl;
        b[o++] = (uint8_t)(kl >> 8);
        memcpy(b + o, e->key, kl);
        o += kl;
        put32(b + o, (uint32_t)e->updated);
        put32(b + o + 4, (uint32_t)(e->updated >> 32));
        o += 8;
        if (ver >= 2) {
            put32(b + o, (uint32_t)e->updated);
            put32(b + o + 4, (uint32_t)(e->updated >> 32));
            o += 8;
        }
        b[o++] = (uint8_t)e->nh;
        for (int h = 0; h < e->nh; h++) {
            size_t hl = strlen(e->hosts[h]);
            b[o++] = (uint8_t)hl;
            memcpy(b + o, e->hosts[h], hl);
            o += hl;
        }
        b[o++] = (uint8_t)e->ns;
        for (int k = 0; k < e->ns; k++) {
            b[o++] = e->sid[k];
            put32(b + o, e->ss[k]);
            o += 4;
            put32(b + o, e->sn[k]);
            o += 4;
            put32(b + o, 0);
            o += 4;
            if (ver >= 5) {
                put32(b + o, 0);
                o += 4;
            }
            b[o++] = 0;
        }
    }
    for (size_t t = 0; t < trailing; t++) b[o++] = 0xAB;
    o += 4;
    put_crc(b, o);
    return o;
}

static size_t build_file(uint8_t *b, uint16_t ver, uint32_t gen, uint32_t cnt,
                         const struct tent *es, int ne, size_t trailing) {
    return build_ids(b, ver, gen, cnt, es, ne, trailing, NULL);
}

static long load_count_now(uint8_t *b, size_t n, size_t cap, uint64_t now) {
    spew(b, n);
    struct dsy_mem *m = dsymem_new(cap);
    dsymem_load(m, tpath, now);
    long c = (long)dsymem_count(m);
    dsymem_free(m);
    return c;
}

static void loader_rejections(void) {
    uint8_t b[2048];
    struct tent ok1 = {"global|route:0", 50, 0, {0}, 1, {3}, {1}, {2}};

    tmp_path();
    size_t n = build_file(b, 6, 0, 1, &ok1, 1, 0);
    check("version mismatch rejected", 0, load_count_now(b, n, 0, 100));

    tmp_path();
    n = build_file(b, 5, 0, 1, &ok1, 1, 0);
    check("current version control loads", 1, load_count_now(b, n, 0, 100));

    tmp_path();
    n = build_file(b, 5, 0, 1, &ok1, 1, 3);
    check("trailing bytes rejected", 0, load_count_now(b, n, 0, 100));

    tmp_path();
    struct tent dup2[2] = {ok1, ok1};
    n = build_file(b, 5, 0, 2, dup2, 2, 0);
    check("duplicate key rejected", 0, load_count_now(b, n, 0, 100));

    tmp_path();
    struct tent dupid = {"global|route:0", 50, 0, {0}, 2, {3, 3}, {1, 1}, {2, 2}};
    n = build_file(b, 5, 0, 1, &dupid, 1, 0);
    check("duplicate id rejected", 0, load_count_now(b, n, 0, 100));

    tmp_path();
    struct tent nzero = {"global|route:0", 50, 0, {0}, 1, {3}, {0}, {0}};
    n = build_file(b, 5, 0, 1, &nzero, 1, 0);
    check("slot n==0 rejected", 0, load_count_now(b, n, 0, 100));

    tmp_path();
    struct tent three[3] = {
        {"global|route:0", 50, 0, {0}, 1, {3}, {1}, {2}},
        {"host:a.com|route:0", 50, 0, {0}, 1, {3}, {1}, {2}},
        {"host:b.com|route:0", 50, 0, {0}, 1, {3}, {1}, {2}},
    };
    n = build_file(b, 5, 0, 3, three, 3, 0);
    check("cnt over max rejected", 0, load_count_now(b, n, 2, 100));

    tmp_path();
    struct tent nh9 = {"global|route:0", 50, 9,
                       {"h:0", "h:1", "h:2", "h:3", "h:4", "h:5", "h:6", "h:7", "h:8"},
                       1, {3}, {1}, {2}};
    n = build_file(b, 5, 0, 1, &nh9, 1, 0);
    check("nhosts over max rejected", 0, load_count_now(b, n, 0, 100));

    uint64_t now = 1000 + DSYMEM_TTL_S + 10;
    tmp_path();
    struct tent twostale[2] = {
        {"host:fresh.com|route:0", now, 0, {0}, 1, {3}, {1}, {2}},
        {"host:stale.com|route:0", 1, 0, {0}, 1, {3}, {1}, {2}},
    };
    n = build_file(b, 5, 0, 2, twostale, 2, 0);
    check("stale entry skipped on load", 1, load_count_now(b, n, 0, now));

    tmp_path();
    struct tids id46 = {1, {46}, {7}};
    n = build_ids(b, 5, 0, 1, &ok1, 1, 0, &id46);
    check("an ident of slot 46 loads", 1, load_count_now(b, n, 0, 100));

    tmp_path();
    struct tids id45 = {1, {45}, {7}};
    n = build_ids(b, 5, 0, 1, &ok1, 1, 0, &id45);
    check("an ident of a golden slot rejected", 0, load_count_now(b, n, 0, 100));

    tmp_path();
    struct tids id129 = {1, {129}, {7}};
    n = build_ids(b, 5, 0, 1, &ok1, 1, 0, &id129);
    check("an ident of the last slot loads", 1, load_count_now(b, n, 0, 100));

    tmp_path();
    struct tids id130 = {1, {130}, {7}};
    n = build_ids(b, 5, 0, 1, &ok1, 1, 0, &id130);
    check("an ident past the last slot rejected", 0, load_count_now(b, n, 0, 100));

    tmp_path();
    struct tids iddup = {2, {50, 50}, {7, 8}};
    n = build_ids(b, 5, 0, 1, &ok1, 1, 0, &iddup);
    check("a slot named twice rejected", 0, load_count_now(b, n, 0, 100));

    tmp_path();
    n = build_ids(b, 5, 0, 1, &ok1, 1, 0, &id46);
    b[7] = 2;
    put_crc(b, 8 + 9 + 4);
    check("an ident table cut short rejected", 0, load_count_now(b, 8 + 9 + 4, 0, 100));
    unlink(tpath);
}

static void failed_write_preserves_file(void) {
    if (geteuid() == 0) return;
    char dir[96], p[160];
    snprintf(dir, sizeof dir, "/tmp/dsymemdir.%d", (int)getpid());
    mkdir(dir, 0700);
    snprintf(p, sizeof p, "%s/mem.bin", dir);
    struct dsy_mem *m = dsymem_new(0);
    feed(m, "a.com", 3, 1, 0, 50);
    check("good save for preserve test", 0, dsymem_save_due(m, p, 0, 0, 1));
    feed(m, "a.com", 4, 1, 0, 60);
    chmod(dir, 0500);
    check("forced save into read-only dir fails", -1, dsymem_save_due(m, p, 1, 0, 1));
    chmod(dir, 0700);
    struct dsy_mem *r = dsymem_new(0);
    check("old file still loads after failed write", 0, dsymem_load(r, p, 100));
    double sc = 0;
    dsymem_peek(r, DSY_TCP, "a.com", 3, &sc, 0);
    checkf("old record preserved", 2.0 / 3, sc);
    dsymem_peek(r, DSY_TCP, "a.com", 4, &sc, 0);
    checkf("failed write did not land", 0.5, sc);
    dsymem_free(r);
    dsymem_free(m);
    unlink(p);
    rmdir(dir);
}

static void ttl_drops_stale(void) {
    tmp_path();
    struct dsy_mem *a = dsymem_new(0);
    feed(a, "a.com", 4, 1, 0, 1000);
    feed(a, "b.com", 4, 1, 0, 1000 + DSYMEM_TTL_S);
    dsymem_save_due(a, tpath, 0, 0, 1);
    dsymem_free(a);
    struct dsy_mem *m = dsymem_new(0);
    check("ttl rc", 0, dsymem_load(m, tpath, 1000 + DSYMEM_TTL_S + 10));
    check("stale host dropped", 2, (long)dsymem_count(m));
    double sc = 0;
    dsymem_peek(m, DSY_TCP, "a.com", 4, &sc, 0);
    checkf("a falls to global", 3.0 / 4 - 0.03, sc);
    dsymem_peek(m, DSY_TCP, "b.com", 4, &sc, 0);
    checkf("b host kept", 2.0 / 3, sc);
    check("boot clock rc", 0, dsymem_load(m, tpath, 500));
    check("a clock behind the stamps keeps every entry", 3, (long)dsymem_count(m));
    dsymem_free(m);
    unlink(tpath);
}

static void throttle_and_force(void) {
    tmp_path();
    struct dsy_mem *m = dsymem_new(0);
    check("clean store writes nothing", 0, dsymem_save_due(m, tpath, 1000, 0, 0));
    check("no file for clean", 0, file_exists());
    feed(m, "a.com", 3, 1, 0, 50);
    check("first save", 0, dsymem_save_due(m, tpath, 1000, 0, 0));
    check("written", 1, file_exists());
    struct stat st;
    stat(tpath, &st);
    check("mode 0600", 0600, (int)(st.st_mode & 0777));
    check("size by hand 148", 148, (int)st.st_size);
    unlink(tpath);
    feed(m, "a.com", 3, 1, 0, 51);
    check("throttled", 0, dsymem_save_due(m, tpath, 1300, 0, 0));
    check("not written within 600s", 0, file_exists());
    check("due after 600s", 0, dsymem_save_due(m, tpath, 1600, 0, 0));
    check("written after 600s", 1, file_exists());
    unlink(tpath);
    check("unchanged not rewritten", 0, dsymem_save_due(m, tpath, 9000, 0, 0));
    check("no rewrite", 0, file_exists());
    check("force", 0, dsymem_save_due(m, tpath, 9001, 0, 1));
    check("forced write", 1, file_exists());
    dsymem_free(m);
    unlink(tpath);
}

static void clear_empties_and_saves(void) {
    tmp_path();
    struct dsy_mem *m = dsymem_new(0);
    dsymem_epoch_token(m, "wan1");
    feed(m, "x.com", 3, 1, 0, 50);
    feed(m, "y.com", 4, 1, 0, 51);
    check("saved before clear", 0, dsymem_save_due(m, tpath, 0, 0, 1));
    dsymem_clear(m);
    ranks_all_half("cleared ranks 0.5", m);
    double sc = 0;
    dsymem_peek(m, DSY_TCP, "x.com", 3, &sc, 0);
    checkf("cleared peek 0.5", 0.5, sc);
    unlink(tpath);
    check("cleared store saves unforced past the throttle", 0, dsymem_save_due(m, tpath, 600, 0, 0));
    check("the unforced save wrote", 1, file_exists());
    struct stat st;
    stat(tpath, &st);
    check("file rewritten empty: header with token wan1", 4 + 2 + 1 + 4 + 1 + 4 + 4, (int)st.st_size);
    struct dsy_mem *r = dsymem_new(0);
    check("cleared file loads", 0, dsymem_load(r, tpath, 100));
    check("cleared file has no entries", 0, (long)dsymem_count(r));
    check("cleared file keeps the token", 0, dsymem_epoch_token(r, "wan1"));
    check("clear keeps the token", 0, dsymem_epoch_token(m, "wan1"));
    struct dsy_top t[4];
    check("cleared lists nothing", 0, (long)dsymem_recent(m, t, 4, 0));
    check("cleared has no pending change", 0, (long)dsymem_take_changed(m, t, 4, 0));
    dsymem_free(r);
    dsymem_free(m);
    unlink(tpath);
}

static void clear_keeps_probe_slots(void) {
    struct dsy_mem *m = dsymem_new(0);
    check("first probe slot", 1, dsymem_acquire(m, DSY_TCP, "a.com"));
    check("second probe slot", 1, dsymem_acquire(m, DSY_TCP, "a.com"));
    check("third refused", 0, dsymem_acquire(m, DSY_TCP, "a.com"));
    dsymem_clear(m);
    check("clear does not free a held slot", 0, dsymem_acquire(m, DSY_TCP, "a.com"));
    dsymem_release(m, DSY_TCP, "a.com");
    check("a release after clear frees exactly one slot", 1, dsymem_acquire(m, DSY_TCP, "a.com"));
    check("then the host is full again", 0, dsymem_acquire(m, DSY_TCP, "a.com"));
    dsymem_release(m, DSY_TCP, "a.com");
    dsymem_release(m, DSY_TCP, "a.com");
    check("both released: a new flow probes", 1, dsymem_acquire(m, DSY_TCP, "a.com"));
    dsymem_free(m);
}

static void epoch_same_token_keeps_memory(void) {
    struct dsy_mem *m = dsymem_new(0);
    check("first token differs from none", 1, dsymem_epoch_token(m, "eth3"));
    feed(m, "x.com", 1, 1, 0, 10);
    check("same token does not bump", 0, dsymem_epoch_token(m, "eth3"));
    double sc = 0;
    dsymem_peek(m, DSY_TCP, "x.com", 1, &sc, 0);
    checkf("learned score kept", 2.0 / 3, sc);
    struct dsy_top t[4];
    check("learned host still listed", 1, (long)dsymem_recent(m, t, 4, 0));
    check("empty token refused", 0, dsymem_epoch_token(m, ""));
    check("16-byte token refused", 0, dsymem_epoch_token(m, "abcdefghijklmnop"));
    check("null token refused", 0, dsymem_epoch_token(m, NULL));
    dsymem_peek(m, DSY_TCP, "x.com", 1, &sc, 0);
    checkf("refused tokens keep memory", 2.0 / 3, sc);
    dsymem_free(m);
}

static void epoch_new_token_bumps(void) {
    struct dsy_mem *m = dsymem_new(0);
    dsymem_epoch_token(m, "eth3");
    feed(m, "x.com", 1, 1, 0, 10);
    check("new token bumps", 1, dsymem_epoch_token(m, "ppp0"));
    double sc = 0;
    dsymem_peek(m, DSY_TCP, "x.com", 1, &sc, 0);
    checkf("old epoch no longer counts", 0.5, sc);
    struct dsy_top t[4];
    check("old epoch not listed", 0, (long)dsymem_recent(m, t, 4, 0));
    check("old epoch has no pending change", 0, (long)dsymem_take_changed(m, t, 4, 0));
    check("15-byte token accepted", 1, dsymem_epoch_token(m, "abcdefghijklmno"));
    check("back to the first token bumps again", 1, dsymem_epoch_token(m, "eth3"));
    dsymem_peek(m, DSY_TCP, "x.com", 1, &sc, 0);
    checkf("returning to a token revives its memory", 2.0 / 3, sc);
    dsymem_free(m);
}

static void token_persisted_across_load(void) {
    tmp_path();
    struct dsy_mem *a = dsymem_new(0);
    dsymem_epoch_token(a, "eth3");
    feed(a, "x.com", 1, 1, 0, 10);
    dsymem_save_due(a, tpath, 0, 0, 1);
    dsymem_free(a);
    struct dsy_mem *b = dsymem_new(0);
    dsymem_load(b, tpath, 100);
    check("reloaded same token does not bump", 0, dsymem_epoch_token(b, "eth3"));
    double sc = 0;
    dsymem_peek(b, DSY_TCP, "x.com", 1, &sc, 0);
    checkf("reloaded memory kept on same token", 2.0 / 3, sc);
    check("reloaded new token bumps", 1, dsymem_epoch_token(b, "eth4"));
    dsymem_peek(b, DSY_TCP, "x.com", 1, &sc, 0);
    checkf("reloaded memory hidden on new token", 0.5, sc);
    dsymem_free(b);
    unlink(tpath);
}

static void switched_persisted(void) {
    tmp_path();
    struct dsy_mem *a = dsymem_new(0);
    feed(a, "x.com", 5, 1, 0, 100);
    feed(a, "x.com", 5, 1, 0, 160);
    dsymem_save_due(a, tpath, 0, 0, 1);
    dsymem_free(a);
    struct dsy_mem *b = dsymem_new(0);
    dsymem_load(b, tpath, 200);
    struct dsy_top t[4];
    check("one host listed after reload", 1, (long)dsymem_recent(b, t, 4, 0));
    check_str("host", "x.com", t[0].host);
    check("id", 5, t[0].id);
    check("wins", 2, (long)t[0].wins);
    check("losses", 0, (long)t[0].losses);
    check("at is the switch, not the last update", 100, (long)t[0].at);
    dsymem_free(b);
    unlink(tpath);
}

static void old_version_file_loads_empty(void) {
    uint8_t b[2048];
    struct tent ok1 = {"host:a.com|route:0", 50, 0, {0}, 1, {3}, {1}, {2}};
    tmp_path();
    size_t n = build_file(b, 1, 0, 1, &ok1, 1, 0);
    check("version 1 file loads empty", 0, load_count_now(b, n, 0, 100));
    tmp_path();
    n = build_file(b, 2, 0, 1, &ok1, 1, 0);
    check("version 2 file loads empty", 0, load_count_now(b, n, 0, 100));
    tmp_path();
    n = build_file(b, 3, 0, 1, &ok1, 1, 0);
    check("version 3 file loads empty", 0, load_count_now(b, n, 0, 100));
    tmp_path();
    n = build_file(b, 4, 0, 1, &ok1, 1, 0);
    check("version 4 file loads empty", 0, load_count_now(b, n, 0, 100));
    unlink(tpath);
}

#define U1 0x0000000100000007ull
#define U2 0x0000000200000007ull
#define SV 0x0123456789ABCDEFull
#define S18 0x0FEDCBA987654321ull

static void set_ids(struct dsy_mem *m, int n, uint64_t s46, uint64_t s64, uint64_t s65) {
    uint64_t v[DSY_MEM_MAX] = {0};
    v[46] = s46;
    v[63] = S18;
    v[66] = s64;
    v[67] = s65;
    dsymem_set_idents(m, v, n);
}

static void save_user_rows(void) {
    tmp_path();
    struct dsy_mem *m = dsymem_new(0);
    set_ids(m, 68, SV, U1, U2);
    feed(m, "a.com", 3, 1, 0, 10);
    feed(m, "a.com", 46, 1, 0, 11);
    feed(m, "a.com", 46, 1, 0, 12);
    feed(m, "a.com", 67, 1, 0, 13);
    feed(m, "a.com", 66, 0, 0, 14);
    feed(m, "b.com", 66, 0, 0, 15);
    check("three entries saved", 3, (long)dsymem_count(m));
    check("saved", 0, dsymem_save_due(m, tpath, 0, 20, 1));
    dsymem_free(m);
}

static struct dsy_mem *load_as(int n, uint64_t s46, uint64_t s64, uint64_t s65) {
    struct dsy_mem *r = dsymem_new(0);
    set_ids(r, n, s46, s64, s65);
    check("loaded", 0, dsymem_load(r, tpath, 20));
    return r;
}

static double score(struct dsy_mem *m, const char *sni, int id) {
    double sc = -1;
    dsymem_peek(m, DSY_TCP, sni, (uint8_t)id, &sc, 20);
    return sc;
}

static void header_lists_every_silver_and_user_ident(void) {
    save_user_rows();
    size_t n = 0;
    uint8_t *f = slurp_file(&n);
    check("version 5", 5, f[4] | f[5] << 8);
    check("empty token", 0, f[6]);
    check("slots 46 to 67 named", 22, f[7]);
    check("first named slot", 46, f[8]);
    uint8_t sv[8] = {0xEF, 0xCD, 0xAB, 0x89, 0x67, 0x45, 0x23, 0x01};
    check_mem("silver ident little-endian", sv, f + 9, 8);
    check("slot 47", 47, f[17]);
    check("slot 62", OOB, f[8 + 16 * 9]);
    check("slot 63", 63, f[8 + 17 * 9]);
    uint8_t s18[8] = {0x21, 0x43, 0x65, 0x87, 0xA9, 0xCB, 0xED, 0x0F};
    check_mem("slot 63 ident little-endian", s18, f + 9 + 17 * 9, 8);
    check("slot 66", 66, f[8 + 20 * 9]);
    uint8_t u1[8] = {7, 0, 0, 0, 1, 0, 0, 0};
    check_mem("user ident little-endian", u1, f + 9 + 20 * 9, 8);
    check("slot 67", 67, f[8 + 21 * 9]);
    uint8_t cnt[4] = {3, 0, 0, 0};
    check_mem("entry count after the idents", cnt, f + 8 + 22 * 9, 4);
    free(f);
    unlink(tpath);
}

static void same_idents_keep_every_row(void) {
    save_user_rows();
    struct dsy_mem *r = load_as(68, SV, U1, U2);
    check("three entries", 3, (long)dsymem_count(r));
    checkf("golden row", 2.0 / 3, score(r, "a.com", 3));
    checkf("silver row", 3.0 / 4, score(r, "a.com", 46));
    checkf("first user row", 1.0 / 3, score(r, "a.com", 66));
    checkf("second user row", 2.0 / 3, score(r, "a.com", 67));
    dsymem_free(r);
    unlink(tpath);
}

static void swapped_user_rows_follow_their_ident(void) {
    save_user_rows();
    struct dsy_mem *r = load_as(68, SV, U2, U1);
    check("three entries", 3, (long)dsymem_count(r));
    checkf("golden row stays", 2.0 / 3, score(r, "a.com", 3));
    checkf("silver row stays", 3.0 / 4, score(r, "a.com", 46));
    checkf("the win moved to 66", 2.0 / 3, score(r, "a.com", 66));
    checkf("the loss moved to 67", 1.0 / 3, score(r, "a.com", 67));
    checkf("b's loss moved to 67", 1.0 / 3, score(r, "b.com", 67));
    dsymem_free(r);
    unlink(tpath);
}

static void a_vanished_ident_drops_its_rows(void) {
    save_user_rows();
    struct dsy_mem *r = load_as(67, SV, U2, 0);
    check("b's only row gone with its entry", 2, (long)dsymem_count(r));
    checkf("golden row kept", 2.0 / 3, score(r, "a.com", 3));
    checkf("silver row kept", 3.0 / 4, score(r, "a.com", 46));
    checkf("the surviving user row moved to 66", 2.0 / 3, score(r, "a.com", 66));
    checkf("no row left at 67", 0.5, score(r, "a.com", 67));
    dsymem_free(r);
    unlink(tpath);
}

static void a_changed_silver_ident_drops_its_row(void) {
    save_user_rows();
    struct dsy_mem *r = load_as(68, SV + 1, U1, U2);
    checkf("silver row dropped", 0.5, score(r, "a.com", 46));
    checkf("golden row kept", 2.0 / 3, score(r, "a.com", 3));
    checkf("user row kept", 2.0 / 3, score(r, "a.com", 67));
    dsymem_free(r);
    unlink(tpath);
}

static void a_row_of_an_unnamed_slot_is_dropped(void) {
    tmp_path();
    uint8_t b[512];
    struct tent two = {"host:a.com|route:", 20, 0, {0}, 2, {3, 50}, {1, 1}, {1, 1}};
    struct tids none = {0, {0}, {0}};
    size_t n = build_ids(b, 5, 0, 1, &two, 1, 0, &none);
    spew(b, n);
    struct dsy_mem *r = dsymem_new(0);
    uint64_t v[DSY_MEM_MAX] = {0};
    dsymem_set_idents(r, v, 66);
    check("loaded", 0, dsymem_load(r, tpath, 20));
    check("entry kept", 1, (long)dsymem_count(r));
    checkf("golden row kept", 2.0 / 3, score(r, "a.com", 3));
    checkf("unnamed row dropped", 0.5, score(r, "a.com", 50));
    for (int k = 46; k < 66; k++) checkf("no slot took it", 0.5, score(r, "a.com", k));
    dsymem_free(r);
    unlink(tpath);
}

static void a_file_of_sixty_two_built_ins_moves_its_user_row_past_silver_18(void) {
    tmp_path();
    uint8_t b[512];
    struct tent old = {"host:a.com|route:", 20, 0, {0}, 3, {3, 62, 63}, {1, 1, 1}, {1, 1, 1}};
    struct tids ids = {3, {46, 62, 63}, {SV, 0x00000000000000AAull, U1}};
    size_t n = build_ids(b, 5, 0, 1, &old, 1, 0, &ids);
    spew(b, n);
    struct dsy_mem *r = dsymem_new(0);
    uint64_t v[DSY_MEM_MAX] = {0};
    v[46] = SV;
    v[62] = 0xAA;
    v[63] = S18;
    v[66] = U1;
    dsymem_set_idents(r, v, 67);
    check("loaded", 0, dsymem_load(r, tpath, 20));
    check("entry kept", 1, (long)dsymem_count(r));
    checkf("golden row kept", 2.0 / 3, score(r, "a.com", 3));
    checkf("silver:17 row kept", 2.0 / 3, score(r, "a.com", 62));
    checkf("nothing on silver:18", 0.5, score(r, "a.com", 63));
    checkf("the user row is at 66", 2.0 / 3, score(r, "a.com", 66));
    dsymem_free(r);
    unlink(tpath);
}

static void two_rows_of_one_ident_rejected(void) {
    tmp_path();
    uint8_t b[512];
    struct tent two = {"host:a.com|route:", 20, 0, {0}, 3, {3, 50, 51}, {1, 1, 1}, {1, 1, 1}};
    struct tids same = {2, {50, 51}, {7, 7}};
    size_t n = build_ids(b, 5, 0, 1, &two, 1, 0, &same);
    spew(b, n);
    struct dsy_mem *r = dsymem_new(0);
    uint64_t v[DSY_MEM_MAX] = {0};
    v[50] = 7;
    dsymem_set_idents(r, v, 66);
    check("loaded", 0, dsymem_load(r, tpath, 20));
    check("file rejected", 0, (long)dsymem_count(r));
    dsymem_free(r);
    unlink(tpath);
}

static void quic_rows_follow_their_ident(void) {
    tmp_path();
    struct dsy_mem *m = dsymem_new(0);
    set_ids(m, 68, SV, U1, U2);
    qfeed(m, "q.com", 3, 0, 10);
    qfeed(m, "q.com", 66, 1, 10);
    check("saved", 0, dsymem_save_due(m, tpath, 0, 20, 1));
    dsymem_free(m);
    struct dsy_mem *r = load_as(68, SV, U2, U1);
    double sc = -1;
    dsymem_peek(r, DSY_QUIC, "q.com", 3, &sc, 20);
    checkf("the built-in quic row stays", 1.0 / 3, sc);
    dsymem_peek(r, DSY_QUIC, "q.com", 67, &sc, 20);
    checkf("the own quic row moved with its file", 2.0 / 3, sc);
    dsymem_peek(r, DSY_QUIC, "q.com", 66, &sc, 20);
    checkf("and left its old slot", 0.5, sc);
    dsymem_free(r);
    r = load_as(68, SV, U1 + 100, U2);
    dsymem_peek(r, DSY_QUIC, "q.com", 66, &sc, 20);
    checkf("a changed file starts anew", 0.5, sc);
    dsymem_free(r);
    unlink(tpath);
}

static void the_row_of_the_64th_file_follows_it(void) {
    tmp_path();
    uint64_t v[130] = {0};
    v[66] = U1;
    v[129] = U2;
    struct dsy_mem *m = dsymem_new(0);
    dsymem_set_idents(m, v, 130);
    feed(m, "a.com", 129, 1, 0, 10);
    check("saved", 0, dsymem_save_due(m, tpath, 0, 20, 1));
    dsymem_free(m);
    struct dsy_mem *r = dsymem_new(0);
    dsymem_set_idents(r, v, 130);
    check("loaded", 0, dsymem_load(r, tpath, 20));
    checkf("the last slot keeps its row", 2.0 / 3, score(r, "a.com", 129));
    dsymem_free(r);
    r = load_as(68, 0, U1, U2);
    checkf("with fewer files the row moved", 2.0 / 3, score(r, "a.com", 67));
    dsymem_free(r);
    r = load_as(67, 0, U1, 0);
    check("with the file gone the entry goes", 0, (long)dsymem_count(r));
    dsymem_free(r);
    unlink(tpath);
}

static void a_v3_file_loads_empty_and_is_rewritten_as_v5(void) {
    tmp_path();
    spew(dsymem_stage3, dsymem_stage3_len);
    struct dsy_mem *m = dsymem_new(0);
    check("load rc", 0, dsymem_load(m, tpath, 1700000010));
    check("nothing loaded", 0, (long)dsymem_count(m));
    check("rewritten unforced", 0, dsymem_save_due(m, tpath, 0, 1700000010, 0));
    size_t n = 0;
    uint8_t *f = slurp_file(&n);
    check("as version 5", 5, n > 6 ? f[4] | f[5] << 8 : -1);
    free(f);
    dsymem_free(m);
    unlink(tpath);
}

static void every_record_marks_pending(void) {
    struct dsy_mem *m = dsymem_new(0);
    struct dsy_top t[8];
    feed(m, "x.com", 5, 1, 0, 10);
    check("first win is pending", 1, (long)dsymem_take_changed(m, t, 8, 0));
    check_str("changed host", "x.com", t[0].host);
    check("changed id", 5, t[0].id);
    check("changed at", 10, (long)t[0].at);
    check("taken once", 0, (long)dsymem_take_changed(m, t, 8, 0));
    feed(m, "x.com", 5, 1, 0, 11);
    check("a reuse of the same top is pending", 1, (long)dsymem_take_changed(m, t, 8, 0));
    check("its wins counted", 2, (long)t[0].wins);
    check("at stays the switch", 10, (long)t[0].at);
    feed(m, "x.com", 9, 1, 0, 12);
    feed(m, "x.com", 9, 1, 0, 13);
    check("records of another id give one line", 1, (long)dsymem_take_changed(m, t, 8, 0));
    check("a tie keeps the lower id", 5, t[0].id);
    feed(m, "x.com", 9, 1, 0, 14);
    feed(m, "x.com", 9, 0, 0, 15);
    check("two switches before a take give one line", 1, (long)dsymem_take_changed(m, t, 8, 0));
    check("the last state wins", 5, t[0].id);
    check("its wins", 2, (long)t[0].wins);
    check("at the last switch", 15, (long)t[0].at);
    feed(m, "y.com", 4, 0, 0, 20);
    check("a host with no win is pending too", 1, (long)dsymem_take_changed(m, t, 8, 0));
    check_str("the loser", "y.com", t[0].host);
    check("listed with no wins", 0, (long)t[0].wins);
    check("both are listed", 2, (long)dsymem_recent(m, t, 8, 0));
    feed(m, "y.com", 6, 1, 0, 21);
    feed(m, "z.com", 7, 1, 0, 22);
    check("cap leaves the rest pending", 1, (long)dsymem_take_changed(m, t, 1, 0));
    check("the rest come next", 1, (long)dsymem_take_changed(m, t, 8, 0));
    feed(m, "w.com", 3, 1, 0, 30);
    dsymem_take_changed(m, t, 8, 0);
    feed(m, "w.com", 3, 0, 0, 31);
    check("a loss is pending too", 1, (long)dsymem_take_changed(m, t, 8, 0));
    check_str("the loss host", "w.com", t[0].host);
    check("its losses", 1, (long)t[0].losses);
    dsymem_free(m);
}

static void recent_lists_newest_oldest_first(void) {
    struct dsy_mem *m = dsymem_new(0);
    char sni[64];
    for (int i = 0; i < 40; i++) {
        snprintf(sni, sizeof sni, "h%d.com", i);
        feed(m, sni, 2, 1, 0, 1000 + (uint64_t)((i * 7) % 40));
    }
    struct dsy_top t[40];
    check("capped at 32", 32, (long)dsymem_recent(m, t, 32, 0));
    int ok = 1;
    for (int i = 0; i < 32; i++)
        if (t[i].at != 1008 + (uint64_t)i) ok = 0;
    check("the 32 newest, oldest first", 1, ok);
    snprintf(sni, sizeof sni, "h%d.com", 24);
    check_str("1008 is h24", sni, t[0].host);
    dsymem_free(m);
}

static void non_hostname_not_listed(void) {
    struct dsy_mem *m = dsymem_new(0);
    struct dsy_top t[8];
    feed(m, "a\"b.com", 3, 1, 0, 10);
    feed(m, "a\x01" "b.com", 3, 1, 0, 11);
    feed(m, "\xc3\xa9t\xc3\xa9.com", 3, 1, 0, 12);
    feed(m, "a_b.com", 3, 1, 0, 13);
    check("no change for non-hostname names", 0, (long)dsymem_take_changed(m, t, 8, 0));
    check("none listed", 0, (long)dsymem_recent(m, t, 8, 0));
    feed(m, "Ok-1.Example.com", 3, 1, 0, 14);
    check("a hostname is listed", 1, (long)dsymem_recent(m, t, 8, 0));
    check_str("lowercased", "ok-1.example.com", t[0].host);
    check("and changed", 1, (long)dsymem_take_changed(m, t, 8, 0));
    dsymem_free(m);
}

static void boot_clock_load_is_not_rewritten(void) {
    tmp_path();
    struct dsy_mem *a = dsymem_new(0);
    dsymem_epoch_token(a, "eth3");
    feed(a, "x.com", 4, 1, 0, 1700000000);
    dsymem_save_due(a, tpath, 0, 0, 1);
    dsymem_free(a);
    struct dsy_mem *m = dsymem_new(0);
    check("boot clock load rc", 0, dsymem_load(m, tpath, 30));
    check("host and global survive a clock at 30", 2, (long)dsymem_count(m));
    double sc = 0;
    dsymem_peek(m, DSY_TCP, "x.com", 4, &sc, 0);
    checkf("learned score survives", 2.0 / 3, sc);
    unlink(tpath);
    check("unforced save after an unchanged load", 0, dsymem_save_due(m, tpath, 0, 0, 0));
    check("an unchanged load is not rewritten", 0, file_exists());
    feed(m, "x.com", 4, 1, 0, 40);
    dsymem_save_due(m, tpath, 0, 0, 1);
    dsymem_free(m);
    struct dsy_mem *r = dsymem_new(0);
    dsymem_load(r, tpath, 1700000000 + DSYMEM_TTL_S - 5);
    dsymem_peek(r, DSY_TCP, "x.com", 4, &sc, 0);
    checkf("a use on a boot clock keeps the later stamp", 3.0 / 4, sc);
    dsymem_free(r);
    unlink(tpath);
}

static void load_that_drops_or_misses_is_saved(void) {
    tmp_path();
    struct dsy_mem *a = dsymem_new(0);
    feed(a, "a.com", 4, 1, 0, 1000);
    feed(a, "b.com", 4, 1, 0, 1000 + DSYMEM_TTL_S);
    dsymem_save_due(a, tpath, 0, 0, 1);
    dsymem_free(a);
    struct dsy_mem *m = dsymem_new(0);
    dsymem_load(m, tpath, 1000 + DSYMEM_TTL_S + 10);
    unlink(tpath);
    check("unforced save after a dropping load", 0, dsymem_save_due(m, tpath, 0, 0, 0));
    check("a load that dropped an entry is saved", 1, file_exists());
    dsymem_free(m);
    unlink(tpath);
    struct dsy_mem *z = dsymem_new(0);
    dsymem_load(z, tpath, 100);
    check("unforced save after a missing file", 0, dsymem_save_due(z, tpath, 0, 0, 0));
    check("a missing file is written", 1, file_exists());
    dsymem_free(z);
    unlink(tpath);
    uint8_t b[16] = "DSYMgarbage....";
    spew(b, sizeof b);
    struct dsy_mem *g = dsymem_new(0);
    dsymem_load(g, tpath, 100);
    unlink(tpath);
    dsymem_save_due(g, tpath, 0, 0, 0);
    check("a bad file is rewritten", 1, file_exists());
    dsymem_free(g);
    unlink(tpath);
}

static void token_return_revives_and_persists(void) {
    tmp_path();
    struct dsy_mem *m = dsymem_new(0);
    double sc = 0;
    dsymem_epoch_token(m, "eth3");
    feed(m, "x.com", 1, 1, 0, 10);
    dsymem_epoch_token(m, "ppp0");
    dsymem_peek(m, DSY_TCP, "x.com", 1, &sc, 0);
    checkf("B starts empty", 0.5, sc);
    feed(m, "x.com", 2, 1, 0, 11);
    feed(m, "x.com", 2, 1, 0, 12);
    struct dsy_top t[4];
    check("B lists its own learn", 1, (long)dsymem_recent(m, t, 4, 0));
    check("B's top", 2, t[0].id);
    check("back to A", 1, dsymem_epoch_token(m, "eth3"));
    dsymem_peek(m, DSY_TCP, "x.com", 1, &sc, 0);
    checkf("A's strategy back", 2.0 / 3, sc);
    dsymem_peek(m, DSY_TCP, "x.com", 2, &sc, 0);
    checkf("B's learn not in A", 0.5, sc);
    check("A lists its own top", 1, (long)dsymem_recent(m, t, 4, 0));
    check("A's top", 1, t[0].id);
    dsymem_save_due(m, tpath, 0, 0, 1);
    dsymem_free(m);
    struct dsy_mem *r = dsymem_new(0);
    dsymem_load(r, tpath, 100);
    check("both routes persisted", 4, (long)dsymem_count(r));
    dsymem_peek(r, DSY_TCP, "x.com", 1, &sc, 0);
    checkf("A after load", 2.0 / 3, sc);
    check("B after load", 1, dsymem_epoch_token(r, "ppp0"));
    dsymem_peek(r, DSY_TCP, "x.com", 2, &sc, 0);
    checkf("B's strategy after load", 3.0 / 4, sc);
    dsymem_peek(r, DSY_TCP, "x.com", 1, &sc, 0);
    checkf("A's strategy hidden in B", 0.5, sc);
    dsymem_free(r);
    unlink(tpath);
}

static void keys_counts_current_names(void) {
    struct dsy_mem *m = dsymem_new(0);
    dsymem_epoch_token(m, "eth3");
    check("empty has no keys", 0, (long)dsymem_keys(m, 0));
    feed(m, "a.com", 3, 1, 0, 10);
    feed(m, "b.a.com", 3, 1, 0, 11);
    feed(m, "c.com", 3, 0, 0, 12);
    feed(m, "a_b.com", 3, 1, 0, 13);
    check("three names, losers too", 3, (long)dsymem_keys(m, 0));
    dsymem_epoch_token(m, "ppp0");
    check("another route has none", 0, (long)dsymem_keys(m, 0));
    feed(m, "d.com", 3, 1, 0, 14);
    check("one on the new route", 1, (long)dsymem_keys(m, 0));
    dsymem_epoch_token(m, "eth3");
    check("the old route counts again", 3, (long)dsymem_keys(m, 0));
    dsymem_free(m);
}

static void token_bar_does_not_fake_a_host(void) {
    struct dsy_mem *m = dsymem_new(0);
    dsymem_epoch_token(m, "a|b");
    feed(m, "x.com", 3, 1, 0, 10);
    feed(m, "evil.com|route:a", 3, 1, 0, 11);
    struct dsy_top t[4];
    check("only the real host is listed", 1, (long)dsymem_recent(m, t, 4, 0));
    check_str("its name", "x.com", t[0].host);
    dsymem_free(m);
}

static void record_keeps_the_host_it_just_added(void) {
    struct dsy_mem *m = dsymem_new(2);
    feed(m, "a.example.com", 3, 1, 0, 100);
    check("the host survives its own parent and global keys", 1, (long)dsymem_keys(m, 0));
    struct dsy_top t[4];
    check("it is listed", 1, (long)dsymem_recent(m, t, 4, 0));
    check_str("its name", "a.example.com", t[0].host);
    check("the table stays at its bound", 2, (long)dsymem_count(m));
    dsymem_free(m);
}

static void save_drops_expired_entries(void) {
    tmp_path();
    struct dsy_mem *m = dsymem_new(0);
    feed(m, "old.com", 3, 1, 0, 100);
    feed(m, "new.com", 3, 1, 0, 100 + DSYMEM_TTL_S + 1);
    check("three entries before the save", 3, (long)dsymem_count(m));
    dsymem_save_due(m, tpath, 0, 100 + DSYMEM_TTL_S + 1, 1);
    check("the expired host is gone from memory", 2, (long)dsymem_count(m));
    struct dsy_top t[4];
    check("one name listed", 1, (long)dsymem_recent(m, t, 4, 0));
    check_str("the fresh one", "new.com", t[0].host);
    dsymem_free(m);
    struct dsy_mem *r = dsymem_new(0);
    dsymem_load(r, tpath, 1);
    check("the file lacks the expired host", 2, (long)dsymem_count(r));
    feed(r, "z.com", 3, 1, 0, 2);
    dsymem_save_due(r, tpath, 0, 2, 1);
    check("stamps ahead of the clock are not expired", 3, (long)dsymem_count(r));
    dsymem_free(r);
    unlink(tpath);
}

struct slow_save {
    struct dsy_mem *m;
    char fifo[128];
    atomic_int armed;
    atomic_int done;
};

static void *slow_saver(void *arg) {
    struct slow_save *s = arg;
    snprintf(s->fifo, sizeof s->fifo, "%s.tmp.%ld.%ld", tpath, (long)getpid(), (long)syscall(SYS_gettid));
    mkfifo(s->fifo, 0600);
    atomic_store(&s->armed, 1);
    dsymem_save_due(s->m, tpath, 0, 0, 1);
    atomic_store(&s->done, 1);
    return NULL;
}

static void *idle_tick(void *arg) {
    struct slow_save *s = arg;
    dsymem_save_due(s->m, tpath, 1, 0, 0);
    atomic_store(&s->done, 1);
    return NULL;
}

static int wait_flag(atomic_int *f, int ms) {
    for (int i = 0; i < ms && !atomic_load(f); i++) {
        struct timespec ts = {0, 1000000};
        nanosleep(&ts, NULL);
    }
    return atomic_load(f);
}

static void clean_tick_not_blocked_by_a_save(void) {
    tmp_path();
    struct dsy_mem *m = dsymem_new(0);
    feed(m, "a.com", 3, 1, 0, 50);
    dsymem_save_due(m, tpath, 0, 0, 1);
    struct slow_save a = {.m = m}, b = {.m = m};
    pthread_t ta, tb;
    pthread_create(&ta, NULL, slow_saver, &a);
    wait_flag(&a.armed, 2000);
    struct timespec ts = {0, 200000000};
    nanosleep(&ts, NULL);
    check("the forced save is held in its write", 0, atomic_load(&a.done));
    pthread_create(&tb, NULL, idle_tick, &b);
    check("a clean tick returns while a save is held", 1, wait_flag(&b.done, 500));
    int rd = open(a.fifo, O_RDONLY | O_NONBLOCK);
    check("the held save finishes once read", 1, wait_flag(&a.done, 5000));
    if (rd >= 0) close(rd);
    pthread_join(ta, NULL);
    pthread_join(tb, NULL);
    unlink(a.fifo);
    dsymem_free(m);
    unlink(tpath);
}

static void expired_entries_do_not_rank(void) {
    struct dsy_mem *m = dsymem_new(0);
    feed(m, "x.com", 5, 1, 0, 100);
    double sc = 0;
    dsymem_peek(m, DSY_TCP, "x.com", 5, &sc, 100 + DSYMEM_TTL_S);
    checkf("at the TTL the win still counts", 2.0 / 3, sc);
    dsymem_peek(m, DSY_TCP, "x.com", 5, &sc, 101 + DSYMEM_TTL_S);
    checkf("past the TTL the strategy is unknown again", 0.5, sc);
    dsymem_peek(m, DSY_TCP, "x.com", 5, &sc, 50);
    checkf("a clock behind the stamp keeps it", 2.0 / 3, sc);
    uint8_t o[DSY_MEM_MAX];
    dsymem_rank(m, DSY_TCP, "x.com", o, DSY_MEM_MAX, 100 + DSYMEM_TTL_S);
    check("the winner ranks first at the TTL", 5, o[0]);
    dsymem_rank(m, DSY_TCP, "x.com", o, DSY_MEM_MAX, 101 + DSYMEM_TTL_S);
    check("past the TTL id 0 leads again", 0, o[0]);
    check("and id 5 is back in id order", 5, o[6]);
    dsymem_free(m);
}

static void save_keeps_what_follows_a_clock_correction(void) {
    tmp_path();
    struct dsy_mem *m = dsymem_new(0);
    feed(m, "future.com", 3, 1, 0, 4000000000ull);
    feed(m, "now.com", 3, 1, 0, 1000);
    dsymem_save_due(m, tpath, 0, 1005, 1);
    struct dsy_top t[4];
    check("both names stay in memory", 2, (long)dsymem_recent(m, t, 4, 0));
    dsymem_free(m);
    struct dsy_mem *r = dsymem_new(0);
    dsymem_load(r, tpath, 1005);
    check("both names are in the file", 2, (long)dsymem_recent(r, t, 4, 0));
    dsymem_free(r);
    unlink(tpath);
}

static void expired_hosts_are_not_listed(void) {
    struct dsy_mem *m = dsymem_new(0);
    feed(m, "x.com", 5, 1, 0, 100);
    struct dsy_top t[4];
    check("listed at the TTL", 1, (long)dsymem_recent(m, t, 4, 100 + DSYMEM_TTL_S));
    check("counted at the TTL", 1, (long)dsymem_keys(m, 100 + DSYMEM_TTL_S));
    check("not listed past the TTL", 0, (long)dsymem_recent(m, t, 4, 101 + DSYMEM_TTL_S));
    check("not counted past the TTL", 0, (long)dsymem_keys(m, 101 + DSYMEM_TTL_S));
    check("listed with a clock behind the stamp", 1, (long)dsymem_recent(m, t, 4, 50));
    check("counted with a clock behind the stamp", 1, (long)dsymem_keys(m, 50));
    check("a pending change past the TTL is not emitted", 0, (long)dsymem_take_changed(m, t, 4, 101 + DSYMEM_TTL_S));
    feed(m, "x.com", 5, 1, 0, 200);
    check("a pending change at the TTL is emitted", 1, (long)dsymem_take_changed(m, t, 4, 200 + DSYMEM_TTL_S));
    dsymem_free(m);
}

static void fill(uint8_t *want, int *k, int from, int to) {
    for (int id = from; id <= to; id++) want[(*k)++] = (uint8_t)id;
}

static void a_closing_host_leaves_id0_first_for_the_next(void) {
    struct dsy_mem *m = dsymem_new(0);
    for (int id = 0; id <= DSY_QCAT_MAX; id++) qfeed(m, "blocked-a.org", id, 0, 10);
    qfeed(m, "blocked-a.org", 0, 0, 11);
    qfeed(m, "blocked-a.org", 1, 0, 11);
    uint8_t order[QUIC_SLOTS], want[QUIC_SLOTS];
    int k = 0;
    want[k++] = 0;
    want[k++] = GOOGLE;
    fill(want, &k, 1, 24);
    check("rank count", QUIC_SLOTS, dsymem_rank(m, DSY_QUIC, "open-b.org", order, QUIC_SLOTS, 12));
    check("an unseen host tries id 0 first", 0, order[0]);
    check_mem("an unseen host tries the plain hello, the google decoy, then 1..24", want, order, QUIC_SLOTS);
    double sc = 0;
    dsymem_peek(m, DSY_QUIC, "open-b.org", 2, &sc, 12);
    checkf("global id 2 untouched", 0.5, sc);
    check("only the loser's own entry exists", 1, (long)dsymem_count(m));
    dsymem_free(m);
}

static void a_never_won_loss_stays_on_its_host(void) {
    struct dsy_mem *m = dsymem_new(0);
    feed(m, "www.lose.example", 4, 0, 0, 10);
    qfeed(m, "www.lose.example", 4, 0, 10);
    check("tcp and quic host entries only", 2, (long)dsymem_count(m));
    double sc = 0;
    dsymem_peek(m, DSY_TCP, "www.lose.example", 4, &sc, 10);
    checkf("tcp loss on its own entry", 1.0 / 3, sc);
    dsymem_peek(m, DSY_QUIC, "www.lose.example", 4, &sc, 10);
    checkf("quic loss on its own entry", 1.0 / 3, sc);
    dsymem_peek(m, DSY_TCP, "mail.lose.example", 4, &sc, 10);
    checkf("a tcp sibling sees no loss", 0.5, sc);
    dsymem_peek(m, DSY_QUIC, "other.org", 4, &sc, 10);
    checkf("an unseen quic host sees no loss", 0.5, sc);
    struct dsy_top t[2];
    check("both rows listed", 2, (long)dsymem_recent(m, t, 2, 10));
    check("tcp row loss", 1, (long)t[0].losses);
    check("quic row loss", 1, (long)t[1].losses);
    dsymem_free(m);
}

static void a_won_hosts_loss_reaches_global(void) {
    struct dsy_mem *m = dsymem_new(0);
    feed(m, "www.won.example", 5, 1, 0, 10);
    feed(m, "www.won.example", 5, 0, 0, 11);
    feed(m, "www.won.example", 3, 0, 0, 11);
    check("host parent global", 3, (long)dsymem_count(m));
    double sc = 0;
    dsymem_peek(m, DSY_TCP, "fresh.org", 3, &sc, 11);
    checkf("an unseen host sees the loss on global", 1.0 / 3 - 0.03, sc);
    dsymem_peek(m, DSY_TCP, "fresh.org", 5, &sc, 11);
    checkf("and the winner's loss too", 2.0 / 4 - 0.03, sc);
    qfeed(m, "www.won.example", 6, 1, 12);
    qfeed(m, "www.won.example", 2, 0, 12);
    dsymem_peek(m, DSY_QUIC, "fresh.org", 2, &sc, 12);
    checkf("quic: a won host's loss on global", 1.0 / 3 - 0.03, sc);
    dsymem_free(m);
}

static void an_expired_win_does_not_share_losses(void) {
    struct dsy_mem *m = dsymem_new(0);
    feed(m, "old.org", 5, 1, 0, 10);
    feed(m, "old.org", 3, 0, 0, 11 + DSYMEM_TTL_S);
    double sc = 0;
    dsymem_peek(m, DSY_TCP, "fresh.org", 3, &sc, 11 + DSYMEM_TTL_S);
    checkf("an expired win shares no loss", 0.5, sc);
    dsymem_free(m);
}

static void an_expired_closed_host_starts_afresh(void) {
    struct dsy_mem *m = dsymem_new(0);
    for (int id = 0; id <= DSY_QCAT_MAX; id++) qfeed(m, "shut.example", id, 0, 100);
    check("closed before expiry", 1, dsymem_closed(m, "shut.example", 100));
    qfeed(m, "shut.example", 3, 0, 101 + DSYMEM_TTL_S);
    check("one new loss does not close it again", 0, dsymem_closed(m, "shut.example", 101 + DSYMEM_TTL_S));
    struct dsy_top t[2];
    memset(t, 0xff, sizeof t);
    check("listed", 1, (long)dsymem_recent(m, t, 2, 101 + DSYMEM_TTL_S));
    check("its new id", 3, t[0].id);
    check("no wins", 0, (long)t[0].wins);
    check("only the new loss", 1, (long)t[0].losses);
    check("not closed", 0, t[0].closed);
    dsymem_free(m);
}

static void an_expired_win_does_not_revive(void) {
    struct dsy_mem *m = dsymem_new(0);
    feed(m, "old.org", 5, 1, 0, 10);
    feed(m, "old.org", 3, 0, 0, 11 + DSYMEM_TTL_S);
    double sc = 0;
    dsymem_peek(m, DSY_TCP, "old.org", 5, &sc, 11 + DSYMEM_TTL_S);
    checkf("the old win is gone from the host", 0.5, sc);
    struct dsy_top t[2];
    dsymem_recent(m, t, 2, 11 + DSYMEM_TTL_S);
    check("the row is the new loss", 3, t[0].id);
    check("with no wins", 0, (long)t[0].wins);
    check("and one loss", 1, (long)t[0].losses);
    feed(m, "a.org", 5, 1, 0, 10);
    feed(m, "b.org", 7, 1, 0, 11 + DSYMEM_TTL_S);
    dsymem_peek(m, DSY_TCP, "c.org", 5, &sc, 11 + DSYMEM_TTL_S);
    checkf("an expired global win is gone too", 0.5, sc);
    dsymem_free(m);
}

static void an_expired_parent_forgets_its_hosts(void) {
    struct dsy_mem *m = dsymem_new(0);
    char sni[64];
    for (int i = 0; i < 3; i++) {
        snprintf(sni, sizeof sni, "h%d.wide.com", i);
        feed(m, sni, 8, 1, 0, 10);
    }
    for (int i = 0; i < 8; i++) feed(m, "h0.wide.com", 8, 1, 0, 11 + DSYMEM_TTL_S);
    double sc = 0;
    dsymem_peek(m, DSY_TCP, "new.wide.com", 8, &sc, 11 + DSYMEM_TTL_S);
    checkf("one host since expiry: parent gated", 9.0 / 10 - 0.06, sc);
    dsymem_free(m);
}

static void a_live_entry_keeps_accumulating(void) {
    struct dsy_mem *m = dsymem_new(0);
    feed(m, "live.org", 5, 1, 0, 10);
    feed(m, "live.org", 5, 0, 0, 10 + DSYMEM_TTL_S);
    double sc = 0;
    dsymem_peek(m, DSY_TCP, "live.org", 5, &sc, 10 + DSYMEM_TTL_S);
    checkf("win and loss at the TTL", 2.0 / 4, sc);
    feed(m, "live.org", 5, 1, 0, 5);
    dsymem_peek(m, DSY_TCP, "live.org", 5, &sc, 5);
    checkf("a clock behind the stamp keeps counting", 3.0 / 5, sc);
    dsymem_free(m);
}

static void quic_untried_ids_lead_a_hosts_losses(void) {
    struct dsy_mem *m = dsymem_new(0);
    qfeed(m, "blocked-a.org", 24, 1, 9);
    for (int id = 0; id < 24; id++) qfeed(m, "blocked-a.org", id, 0, 10);
    uint8_t order[QUIC_SLOTS], want[QUIC_SLOTS];
    int k = 0;
    want[k++] = 24;
    want[k++] = GOOGLE;
    fill(want, &k, 0, 23);
    dsymem_rank(m, DSY_QUIC, "blocked-b.org", order, QUIC_SLOTS, 11);
    check_mem("b before its own tries: a's win, unknown, then a's losses", want, order, QUIC_SLOTS);
    for (int id = 0; id < 3; id++) qfeed(m, "blocked-b.org", id, 0, 12);
    k = 0;
    want[k++] = 24;
    want[k++] = GOOGLE;
    fill(want, &k, 3, 23);
    fill(want, &k, 0, 2);
    dsymem_rank(m, DSY_QUIC, "blocked-b.org", order, QUIC_SLOTS, 13);
    check_mem("b tries a's lower-scored losses before its own lost 0 1 2", want, order, QUIC_SLOTS);
    dsymem_free(m);
}

static void tcp_untried_ids_lead_a_hosts_losses(void) {
    struct dsy_mem *m = dsymem_new(0);
    feed(m, "blocked-a.org", 40, 1, 30, 9);
    for (int id = 0; id <= 5; id++) feed(m, "blocked-a.org", id, 0, 0, 10);
    for (int id = 6; id <= 8; id++) feed(m, "blocked-b.org", id, 0, 0, 11);
    uint8_t order[TCP_SLOTS], want[TCP_SLOTS];
    int k = 0;
    want[k++] = 40;
    want[k++] = OOB;
    fill(want, &k, 9, 39);
    fill(want, &k, 41, 61);
    fill(want, &k, ZEROS, CUT);
    fill(want, &k, 0, 5);
    want[k++] = WARM;
    fill(want, &k, 6, 8);
    dsymem_rank(m, DSY_TCP, "blocked-b.org", order, TCP_SLOTS, 12);
    check_mem("a's win, unknown, a's losses, the warm-up, then b's own", want, order, TCP_SLOTS);
    feed(m, "blocked-b.org", 30, 1, 30, 13);
    dsymem_rank(m, DSY_TCP, "blocked-b.org", order, TCP_SLOTS, 14);
    check("a host's win leads", 30, order[0]);
    check_mem("its losses still trail", want + TCP_SLOTS - 3, order + TCP_SLOTS - 3, 3);
    dsymem_free(m);
}

static void every_id_tried_orders_losses_by_host_score(void) {
    struct dsy_mem *m = dsymem_new(0);
    feed(m, "other-d.org", 9, 1, 0, 10);
    for (int i = 0; i < 4; i++) feed(m, "other-d.org", 5, 0, 0, 10);
    for (int id = 0; id < TCP_SLOTS; id++) feed(m, "blocked-c.org", id, 0, 0, 11);
    feed(m, "blocked-c.org", 10, 0, 0, 12);
    for (int i = 0; i < 2; i++) feed(m, "blocked-c.org", 20, 0, 0, 12);
    uint8_t order[TCP_SLOTS], want[TCP_SLOTS];
    int k = 0;
    want[k++] = 0;
    want[k++] = OOB;
    fill(want, &k, 1, 9);
    fill(want, &k, 11, 19);
    fill(want, &k, 21, 61);
    fill(want, &k, WARM, CUT);
    want[k++] = 10;
    want[k++] = 20;
    dsymem_rank(m, DSY_TCP, "blocked-c.org", order, TCP_SLOTS, 13);
    check_mem("1/3 in id order, then 1/4, then 1/5", want, order, TCP_SLOTS);
    dsymem_free(m);
}

static void expired_host_losses_rank_as_unknown(void) {
    struct dsy_mem *m = dsymem_new(0);
    feed(m, "x.com", 3, 0, 0, 100);
    uint8_t o[TCP_SLOTS];
    dsymem_rank(m, DSY_TCP, "x.com", o, TCP_SLOTS, 100 + DSYMEM_TTL_S);
    check("a fresh loss trails", 3, o[TCP_SLOTS - 1]);
    dsymem_rank(m, DSY_TCP, "x.com", o, TCP_SLOTS, 101 + DSYMEM_TTL_S);
    check("an expired loss is back in id order", 3, o[4]);
    dsymem_free(m);
}

static void host_winner_with_losses_stays_in_the_first_tier(void) {
    struct dsy_mem *m = dsymem_new(0);
    feed(m, "mixed.org", 7, 1, 0, 10);
    for (int i = 0; i < 4; i++) feed(m, "mixed.org", 7, 0, 0, 11);
    feed(m, "mixed.org", 6, 0, 0, 12);
    uint8_t o[TCP_SLOTS];
    dsymem_rank(m, DSY_TCP, "mixed.org", o, TCP_SLOTS, 13);
    check("a winner at 2/7 follows the unknowns", 7, o[TCP_SLOTS - 3]);
    check("a pure loss at 1/3 goes after it", 6, o[TCP_SLOTS - 1]);
    dsymem_free(m);
}

static void quic_and_tcp_keys_are_separate(void) {
    struct dsy_mem *m = dsymem_new(0);
    feed(m, "a.example", 5, 1, 0, 10);
    qfeed(m, "a.example", 6, 1, 10);
    double sc = 0;
    dsymem_peek(m, DSY_TCP, "a.example", 5, &sc, 10);
    checkf("tcp win on 5 scores", 2.0 / 3, sc);
    dsymem_peek(m, DSY_QUIC, "a.example", 5, &sc, 10);
    checkf("quic 5 is unknown", 0.5, sc);
    dsymem_peek(m, DSY_QUIC, "a.example", 6, &sc, 10);
    checkf("quic win on 6 scores", 2.0 / 3, sc);
    dsymem_peek(m, DSY_TCP, "a.example", 6, &sc, 10);
    checkf("tcp 6 is unknown", 0.5, sc);
    uint8_t order[DSY_MEM_MAX];
    dsymem_rank(m, DSY_QUIC, "a.example", order, DSY_MEM_MAX, 10);
    check("quic ranks its own win first", 6, order[0]);
    dsymem_rank(m, DSY_TCP, "a.example", order, DSY_MEM_MAX, 10);
    check("tcp ranks its own win first", 5, order[0]);
    check("one host row per protocol", 2, (long)dsymem_keys(m, 10));
    dsymem_free(m);
}

static void quic_probe_slots_are_their_own(void) {
    struct dsy_mem *m = dsymem_new(0);
    for (int i = 0; i < DSYMEM_MAX_CONCURRENT; i++) check("tcp slot", 1, dsymem_acquire(m, DSY_TCP, "s.example"));
    check("tcp full", 0, dsymem_acquire(m, DSY_TCP, "s.example"));
    check("quic slot of the same host", 1, dsymem_acquire(m, DSY_QUIC, "s.example"));
    dsymem_release(m, DSY_QUIC, "s.example");
    check("a quic release frees no tcp slot", 0, dsymem_acquire(m, DSY_TCP, "s.example"));
    for (int i = 0; i < DSYMEM_MAX_CONCURRENT; i++) dsymem_release(m, DSY_TCP, "s.example");
    dsymem_free(m);
}

static void closed_when_every_quic_id_failed(void) {
    struct dsy_mem *m = dsymem_new(0);
    for (int id = 0; id < DSY_QCAT_MAX; id++) qfeed(m, "c.example", id, 0, 100);
    check("id 24 untried: open", 0, dsymem_closed(m, "c.example", 100));
    qfeed(m, "c.example", DSY_QCAT_MAX, 0, 100);
    check("every id failed: closed", 1, dsymem_closed(m, "c.example", 100));
    check("case folded", 1, dsymem_closed(m, "C.Example", 100));
    for (int id = 1; id <= DSY_QCAT_MAX; id++) qfeed(m, "z.example", id, 0, 100);
    check("id 0 untried: open", 0, dsymem_closed(m, "z.example", 100));
    for (int id = 0; id <= DSY_QCAT_MAX; id++) feed(m, "t.example", id, 0, 0, 100);
    check("tcp losses never close", 0, dsymem_closed(m, "t.example", 100));
    struct dsy_top t[8];
    size_t n = dsymem_recent(m, t, 8, 100);
    int tcp_closed = -1;
    for (size_t i = 0; i < n; i++)
        if (strcmp(t[i].host, "t.example") == 0) tcp_closed = t[i].closed;
    check("a tcp row with every id lost is not closed", 0, tcp_closed);
    check("unknown host open", 0, dsymem_closed(m, "u.example", 100));
    qfeed(m, "c.example", 7, 1, 101);
    check("one win reopens", 0, dsymem_closed(m, "c.example", 101));
    dsymem_free(m);
}

static void closed_expires_by_real_clock(void) {
    struct dsy_mem *m = dsymem_new(0);
    for (int id = 0; id <= DSY_QCAT_MAX; id++) qfeed(m, "e.example", id, 0, 100);
    check("closed at the TTL", 1, dsymem_closed(m, "e.example", 100 + DSYMEM_TTL_S));
    check("open past the TTL", 0, dsymem_closed(m, "e.example", 101 + DSYMEM_TTL_S));
    check("closed with a clock behind the stamp", 1, dsymem_closed(m, "e.example", 50));
    dsymem_free(m);
}

static void host_without_win_is_listed_with_losses(void) {
    struct dsy_mem *m = dsymem_new(0);
    feed(m, "l.example", 1, 0, 0, 10);
    feed(m, "l.example", 3, 0, 0, 11);
    feed(m, "l.example", 3, 0, 0, 12);
    struct dsy_top t[4];
    memset(t, 0xff, sizeof t);
    check("a loser is listed", 1, (long)dsymem_recent(m, t, 4, 12));
    check_str("its host", "l.example", t[0].host);
    check("the most tried id", 3, t[0].id);
    check("no wins", 0, (long)t[0].wins);
    check("its losses count every slot", 3, (long)t[0].losses);
    check("at is its last attempt", 12, (long)t[0].at);
    check("tcp row", DSY_TCP, t[0].proto);
    check("tcp is never closed", 0, t[0].closed);
    check("its change is emitted", 1, (long)dsymem_take_changed(m, t, 4, 12));
    check("emitted with no wins", 0, (long)t[0].wins);
    feed(m, "l.example", 2, 1, 0, 13);
    dsymem_recent(m, t, 4, 13);
    check("a win takes the row", 2, t[0].id);
    check("with its win", 1, (long)t[0].wins);
    check("a winner counts only its own losses", 0, (long)t[0].losses);
    check("at is the switch to it", 13, (long)t[0].at);
    dsymem_free(m);
}

static void connect_failure_does_not_demote_id0_elsewhere(void) {
    struct dsy_mem *m = dsymem_new(0);
    dsymem_record_host(m, DSY_TCP, "dead.example", 0, 0, 0, "timeout", 10);
    uint8_t order[TCP_SLOTS];
    check("rank count", TCP_SLOTS, dsymem_rank(m, DSY_TCP, "fresh.org", order, TCP_SLOTS, 10));
    check("a new host still tries id 0 first", 0, order[0]);
    check("a sibling still tries id 0 first", TCP_SLOTS, dsymem_rank(m, DSY_TCP, "www.dead.example", order, TCP_SLOTS, 10));
    check("sibling id 0 first", 0, order[0]);
    dsymem_rank(m, DSY_TCP, "dead.example", order, TCP_SLOTS, 10);
    check("the failing host moves id 0 back", OOB, order[0]);
    struct dsy_top t[2];
    memset(t, 0xff, sizeof t);
    check("the failing host is listed", 1, (long)dsymem_recent(m, t, 2, 10));
    check_str("its host", "dead.example", t[0].host);
    check("its id 0", 0, t[0].id);
    check("no wins", 0, (long)t[0].wins);
    check("its loss", 1, (long)t[0].losses);
    check("at its attempt", 10, (long)t[0].at);
    double sc = 0;
    dsymem_peek(m, DSY_TCP, "dead.example", 0, &sc, 10);
    checkf("its own score holds the loss", 1.0 / 3, sc);
    dsymem_free(m);
}

static void closed_quic_host_is_listed_closed(void) {
    struct dsy_mem *m = dsymem_new(0);
    for (int id = 0; id < DSY_QCAT_MAX; id++) qfeed(m, "q.example", id, 0, 100);
    struct dsy_top t[4];
    memset(t, 0xff, sizeof t);
    check("listed before the last id", 1, (long)dsymem_recent(m, t, 4, 100));
    check("open while id 24 is untried", 0, t[0].closed);
    check("a tie lists the lowest id", 0, t[0].id);
    dsymem_take_changed(m, t, 4, 100);
    qfeed(m, "q.example", DSY_QCAT_MAX, 0, 100);
    memset(t, 0, sizeof t);
    check("the closing loss is emitted", 1, (long)dsymem_take_changed(m, t, 4, 100));
    check("emitted as quic", DSY_QUIC, t[0].proto);
    check("emitted closed", 1, t[0].closed);
    check("the tie still lists the lowest id", 0, t[0].id);
    check("the closing row counts all 26 losses", 26, (long)t[0].losses);
    check("the closing row has no win", 0, (long)t[0].wins);
    qfeed(m, "q.example", 9, 0, 100);
    memset(t, 0, sizeof t);
    check("listed", 1, (long)dsymem_recent(m, t, 4, 100));
    check_str("host without the prefix", "q.example", t[0].host);
    check("quic row", DSY_QUIC, t[0].proto);
    check("closed", 1, t[0].closed);
    check("most tried", 9, t[0].id);
    check("losses", 27, (long)t[0].losses);
    qfeed(m, "o.example", 4, 0, 101);
    memset(t, 0, sizeof t);
    dsymem_recent(m, t, 4, 101);
    check_str("newest last", "o.example", t[1].host);
    check("open quic loser not closed", 0, t[1].closed);
    check("open quic loser is quic", DSY_QUIC, t[1].proto);
    check("not listed past its TTL", 0, (long)dsymem_recent(m, t, 4, 102 + DSYMEM_TTL_S));
    dsymem_free(m);
}

static void longest_quic_key_fits(void) {
    char host[DSYMEM_HOST_MAX + 1];
    memset(host, 'a', DSYMEM_HOST_MAX);
    host[DSYMEM_HOST_MAX] = 0;
    for (int i = 63; i < DSYMEM_HOST_MAX; i += 64) host[i] = '.';
    struct dsy_mem *m = dsymem_new(0);
    dsymem_epoch_token(m, "abcdefghijklmno");
    qfeed(m, host, 2, 1, 10);
    struct dsy_top t[2];
    check("listed", 1, (long)dsymem_recent(m, t, 2, 10));
    check_str("whole host", host, t[0].host);
    check("quic", DSY_QUIC, t[0].proto);
    tmp_path();
    check("saved", 0, dsymem_save_due(m, tpath, 0, 10, 1));
    dsymem_free(m);
    m = dsymem_new(0);
    dsymem_load(m, tpath, 10);
    check("listed after load", 1, (long)dsymem_recent(m, t, 2, 10));
    check_str("whole host after load", host, t[0].host);
    double sc = 0;
    dsymem_peek(m, DSY_QUIC, host, 2, &sc, 10);
    checkf("its win after load", 2.0 / 3, sc);
    dsymem_free(m);
    unlink(tpath);
}

static void learn(struct dsy_mem *m, const char *sni, int id, int ok, uint64_t t) {
    dsymem_record_learn(m, DSY_TCP, sni, (uint8_t)id, ok, 0, ok ? "ok" : "silent", t, 0);
}

static int span(uint8_t *w, int n, int lo, int hi, uint64_t skip) {
    for (int id = lo; id <= hi; id++)
        if (!(skip >> id & 1)) w[n++] = (uint8_t)id;
    return n;
}

static void check_sweep(const char *what, struct dsy_mem *m, enum dsy_proto p, const char *sni, int ncat,
                        const uint8_t *want, int nw, uint64_t now) {
    uint8_t got[DSY_MEM_MAX];
    memset(got, 0xff, sizeof got);
    int n = dsymem_sweep(m, p, sni, ncat, got, DSY_MEM_MAX, now);
    int eq = n == nw && memcmp(want, got, (size_t)nw) == 0;
    check(what, 1, eq);
    if (eq) return;
    printf("     want(%d):", nw);
    for (int i = 0; i < nw; i++) printf(" %d", want[i]);
    printf("\n     got(%d): ", n);
    for (int i = 0; i < n && i < DSY_MEM_MAX; i++) printf(" %d", got[i]);
    printf("\n");
}

static void learned_is_the_last_verdict_win(void) {
    struct dsy_mem *m = dsymem_new(0);
    uint8_t id = 99;
    check("fresh name not learned", 0, dsymem_learned(m, DSY_TCP, "a.com", 10, &id));
    feed(m, "a.com", 7, 1, 0, 10);
    check("a win learns", 1, dsymem_learned(m, DSY_TCP, "a.com", 10, &id));
    check("learned id 7", 7, id);
    feed(m, "a.com", 3, 0, 0, 11);
    id = 99;
    check("another id's loss keeps it", 1, dsymem_learned(m, DSY_TCP, "a.com", 11, &id));
    check("still id 7", 7, id);
    feed(m, "a.com", 7, 0, 0, 12);
    check("its loss unlearns", 0, dsymem_learned(m, DSY_TCP, "a.com", 12, &id));
    feed(m, "a.com", 7, 1, 0, 13);
    id = 99;
    check("a new win learns again", 1, dsymem_learned(m, DSY_TCP, "a.com", 13, &id));
    check("id 7 again", 7, id);
    check("tcp win is not quic", 0, dsymem_learned(m, DSY_QUIC, "a.com", 13, &id));
    dsymem_free(m);
}

static void learned_ignores_seed_reason_and_expired_entries(void) {
    struct dsy_mem *m = dsymem_new(0);
    dsymem_epoch_token(m, "r1");
    uint8_t id = 99;
    dsymem_record(m, DSY_TCP, "s.com", 4, 1, 0, "seed", 10);
    check("a seed win is not learned", 0, dsymem_learned(m, DSY_TCP, "s.com", 10, &id));
    dsymem_record(m, DSY_TCP, "e.com", 4, 1, 0, "ok", 100);
    check("learned at the TTL", 1, dsymem_learned(m, DSY_TCP, "e.com", 100 + DSYMEM_TTL_S, &id));
    check("id 4", 4, id);
    check("expired past the TTL", 0, dsymem_learned(m, DSY_TCP, "e.com", 101 + DSYMEM_TTL_S, &id));
    dsymem_epoch_token(m, "r2");
    check("another route not learned", 0, dsymem_learned(m, DSY_TCP, "e.com", 100, &id));
    dsymem_free(m);
}

static void learned_picks_best_score_lower_id_on_tie(void) {
    struct dsy_mem *m = dsymem_new(0);
    uint8_t id = 99;
    feed(m, "b.com", 9, 1, 0, 10);
    feed(m, "b.com", 4, 1, 0, 10);
    check("tie learned", 1, dsymem_learned(m, DSY_TCP, "b.com", 10, &id));
    check("tie goes to the lower id", 4, id);
    feed(m, "b.com", 12, 1, 0, 11);
    feed(m, "b.com", 12, 1, 0, 11);
    dsymem_learned(m, DSY_TCP, "b.com", 11, &id);
    check("better score wins", 12, id);
    for (int i = 0; i < 9; i++) feed(m, "b.com", 20, 1, 0, 12);
    feed(m, "b.com", 20, 0, 0, 12);
    dsymem_learned(m, DSY_TCP, "b.com", 12, &id);
    check("a higher score whose last verdict lost is not learned", 12, id);
    feed(m, "c.com", 5, 1, 300, 10);
    feed(m, "c.com", 8, 1, 100, 10);
    dsymem_learned(m, DSY_TCP, "c.com", 10, &id);
    check("latency breaks the tie", 8, id);
    dsymem_free(m);
}

static void sweep_of_a_new_name_starts_with_plain_then_rank(void) {
    struct dsy_mem *m = dsymem_new(0);
    char sni[64];
    for (int i = 0; i < 40; i++) {
        snprintf(sni, sizeof sni, "www.h%d.com", i);
        feed(m, sni, 23, 1, 0, 10);
    }
    feed(m, "w.com", 5, 1, 0, 10);
    feed(m, "w.com", 5, 0, 0, 11);
    feed(m, "w.com", 5, 0, 0, 11);
    uint8_t want[DSY_MEM_MAX];
    int n = 0;
    want[n++] = 0;
    want[n++] = 23;
    n = span(want, n, 1, 45, 1ull << 5 | 1ull << 23);
    want[n++] = 5;
    check_sweep("new name: plain, global winner, untried, global loser", m, DSY_TCP, "new.com", 45, want, n, 11);
    n = span(want, 0, 0, 10, 1ull << 5);
    want[n++] = 5;
    check_sweep("ncat 10 keeps ids 0..10", m, DSY_TCP, "new.com", 10, want, n, 11);
    dsymem_free(m);
}

static void sweep_one_live_loss_keeps_last_loser_first(void) {
    struct dsy_mem *m = dsymem_new(0);
    learn(m, "s.com", 6, 1, 10);
    learn(m, "s.com", 9, 1, 10);
    feed(m, "s.com", 6, 0, 0, 11);
    uint8_t want[DSY_MEM_MAX];
    int n = 0;
    want[n++] = 6;
    want[n++] = 9;
    n = span(want, n, 0, 45, 1ull << 6 | 1ull << 9);
    check_sweep("last loser 6 before 9", m, DSY_TCP, "s.com", 45, want, n, 11);
    feed(m, "s.com", 6, 0, 0, 12);
    check_sweep("a loss after a loss does not run on", m, DSY_TCP, "s.com", 45, want, n, 12);
    dsymem_free(m);
}

static void sweep_two_live_losses_send_the_id_to_lost_tier(void) {
    struct dsy_mem *m = dsymem_new(0);
    learn(m, "d.com", 9, 1, 10);
    learn(m, "d.com", 6, 1, 10);
    feed(m, "d.com", 6, 0, 0, 11);
    learn(m, "d.com", 6, 1, 12);
    feed(m, "d.com", 6, 0, 0, 13);
    uint8_t want[DSY_MEM_MAX];
    int n = 0;
    want[n++] = 9;
    n = span(want, n, 0, 45, 1ull << 6 | 1ull << 9);
    want[n++] = 6;
    check_sweep("6 after every untried id", m, DSY_TCP, "d.com", 45, want, n, 13);
    dsymem_free(m);
}

static void live_win_resets_the_loser_run(void) {
    struct dsy_mem *m = dsymem_new(0);
    learn(m, "d.com", 9, 1, 10);
    learn(m, "d.com", 9, 1, 10);
    learn(m, "d.com", 6, 1, 10);
    feed(m, "d.com", 6, 0, 0, 11);
    feed(m, "d.com", 6, 1, 0, 12);
    feed(m, "d.com", 6, 0, 0, 13);
    uint8_t want[DSY_MEM_MAX];
    int n = 0;
    want[n++] = 6;
    want[n++] = 9;
    n = span(want, n, 0, 45, 1ull << 6 | 1ull << 9);
    check_sweep("a live win between losses keeps 6 first", m, DSY_TCP, "d.com", 45, want, n, 13);
    dsymem_free(m);
}

static void sweep_skips_plain_first_when_the_host_lost_it_and_never_won(void) {
    struct dsy_mem *m = dsymem_new(0);
    feed(m, "p.com", 0, 0, 0, 10);
    uint8_t want[DSY_MEM_MAX];
    int n = span(want, 0, 1, 45, 0);
    want[n++] = 0;
    check_sweep("plain lost, never won: last", m, DSY_TCP, "p.com", 45, want, n, 10);
    feed(m, "q.com", 0, 1, 0, 10);
    feed(m, "q.com", 0, 0, 0, 11);
    n = span(want, 0, 0, 45, 0);
    check_sweep("plain won once: first", m, DSY_TCP, "q.com", 45, want, n, 11);
    learn(m, "r.com", 0, 1, 10);
    feed(m, "r.com", 0, 0, 0, 11);
    learn(m, "r.com", 0, 1, 12);
    feed(m, "r.com", 0, 0, 0, 13);
    n = span(want, 0, 1, 45, 0);
    want[n++] = 0;
    check_sweep("plain lost two live flows: last", m, DSY_TCP, "r.com", 45, want, n, 13);
    dsymem_free(m);
}

static void sweep_keeps_losers_last_not_excluded(void) {
    struct dsy_mem *m = dsymem_new(0);
    feed(m, "k.com", 0, 0, 0, 10);
    feed(m, "k.com", 2, 0, 0, 10);
    feed(m, "k.com", 2, 0, 0, 10);
    feed(m, "k.com", 5, 0, 0, 10);
    uint8_t want[DSY_MEM_MAX];
    int n = span(want, 0, 1, 45, 1ull << 2 | 1ull << 5);
    want[n++] = 0;
    want[n++] = 5;
    want[n++] = 2;
    check_sweep("losers last by host score", m, DSY_TCP, "k.com", 45, want, n, 10);
    dsymem_free(m);
}

static void sweep_quic_has_26_ids(void) {
    struct dsy_mem *m = dsymem_new(0);
    char sni[64];
    for (int i = 0; i < 5; i++) {
        snprintf(sni, sizeof sni, "h%d.net", i);
        qfeed(m, sni, 7, 1, 10);
    }
    qfeed(m, "q.com", 3, 1, 10);
    uint8_t id = 99;
    check("quic learned", 1, dsymem_learned(m, DSY_QUIC, "q.com", 10, &id));
    check("quic learned id", 3, id);
    uint8_t want[DSY_MEM_MAX];
    int n = 0;
    want[n++] = 3;
    want[n++] = 0;
    want[n++] = 7;
    want[n++] = GOOGLE;
    n = span(want, n, 1, 24, 1ull << 3 | 1ull << 7);
    check("26 quic ids", 26, n);
    check_sweep("quic host sweep", m, DSY_QUIC, "q.com", DSY_QCAT_MAX, want, n, 10);
    n = 0;
    want[n++] = 0;
    want[n++] = 7;
    want[n++] = 3;
    want[n++] = GOOGLE;
    n = span(want, n, 1, 24, 1ull << 3 | 1ull << 7);
    check_sweep("quic new name sweep", m, DSY_QUIC, "n.com", DSY_QCAT_MAX, want, n, 10);
    dsymem_free(m);
}

static void learn_records_leave_last_loser_alone(void) {
    struct dsy_mem *m = dsymem_new(0);
    learn(m, "e.com", 9, 1, 10);
    learn(m, "e.com", 6, 1, 10);
    learn(m, "e.com", 6, 0, 11);
    learn(m, "e.com", 6, 1, 12);
    learn(m, "e.com", 6, 0, 13);
    uint8_t want[DSY_MEM_MAX];
    int n = 0;
    want[n++] = 9;
    want[n++] = 6;
    n = span(want, n, 0, 45, 1ull << 6 | 1ull << 9);
    check_sweep("learner losses neither lead nor demote", m, DSY_TCP, "e.com", 45, want, n, 13);
    dsymem_free(m);
}

static void last_loser_not_saved(void) {
    struct dsy_mem *m = dsymem_new(0);
    learn(m, "s.com", 6, 1, 10);
    learn(m, "s.com", 9, 1, 10);
    feed(m, "s.com", 6, 0, 0, 10);
    learn(m, "d.com", 9, 1, 10);
    learn(m, "d.com", 6, 1, 10);
    feed(m, "d.com", 6, 0, 0, 10);
    learn(m, "d.com", 6, 1, 10);
    feed(m, "d.com", 6, 0, 0, 10);
    uint8_t want[DSY_MEM_MAX];
    int n = 0;
    want[n++] = 6;
    want[n++] = 9;
    n = span(want, n, 0, 45, 1ull << 6 | 1ull << 9);
    check_sweep("before save: 6 leads", m, DSY_TCP, "s.com", 45, want, n, 10);
    n = 0;
    want[n++] = 9;
    n = span(want, n, 0, 45, 1ull << 6 | 1ull << 9);
    want[n++] = 6;
    check_sweep("before save: 6 demoted", m, DSY_TCP, "d.com", 45, want, n, 10);
    tmp_path();
    check("saved", 0, dsymem_save_due(m, tpath, 0, 10, 1));
    dsymem_free(m);
    m = dsymem_new(0);
    check("loaded", 0, dsymem_load(m, tpath, 10));
    n = 0;
    want[n++] = 9;
    want[n++] = 6;
    n = span(want, n, 0, 45, 1ull << 6 | 1ull << 9);
    check_sweep("after load: no lead", m, DSY_TCP, "s.com", 45, want, n, 10);
    check_sweep("after load: no demotion", m, DSY_TCP, "d.com", 45, want, n, 10);
    dsymem_free(m);
    unlink(tpath);
}

static void two_live_losses(struct dsy_mem *m, const char *sni, uint64_t t) {
    learn(m, sni, 9, 1, t);
    learn(m, sni, 6, 1, t);
    feed(m, sni, 6, 0, 0, t);
    learn(m, sni, 6, 1, t);
    feed(m, sni, 6, 0, 0, t);
}

static void one_live_loss_after_9(struct dsy_mem *m, const char *sni, uint64_t t) {
    learn(m, sni, 9, 1, t);
    learn(m, sni, 9, 1, t);
    learn(m, sni, 6, 1, t);
    feed(m, sni, 6, 0, 0, t);
}

static void clear_and_afresh_forget_last_loser(void) {
    struct dsy_mem *m = dsymem_new(0);
    uint8_t want[DSY_MEM_MAX];
    int n = 0;
    want[n++] = 6;
    want[n++] = 9;
    n = span(want, n, 0, 45, 1ull << 6 | 1ull << 9);
    two_live_losses(m, "d.com", 10);
    dsymem_clear(m);
    one_live_loss_after_9(m, "d.com", 11);
    check_sweep("after clear: one loss, 6 leads", m, DSY_TCP, "d.com", 45, want, n, 11);
    uint64_t later = 101 + DSYMEM_TTL_S;
    two_live_losses(m, "f.com", 100);
    one_live_loss_after_9(m, "f.com", later);
    check_sweep("after expiry: one loss, 6 leads", m, DSY_TCP, "f.com", 45, want, n, later);
    learn(m, "g.com", 6, 1, 100);
    feed(m, "g.com", 6, 0, 0, 100);
    learn(m, "g.com", 9, 1, later);
    learn(m, "g.com", 9, 1, later);
    learn(m, "g.com", 6, 1, later);
    n = 0;
    want[n++] = 9;
    want[n++] = 6;
    n = span(want, n, 0, 45, 1ull << 6 | 1ull << 9);
    check_sweep("after expiry: the old loser does not lead", m, DSY_TCP, "g.com", 45, want, n, later);
    dsymem_free(m);
}

static void fb_silent_closes_until_a_win_epoch_or_clear(void) {
    struct dsy_mem *m = dsymem_new(0);
    dsymem_epoch_token(m, "a");
    check("open before", 0, dsymem_closed(m, "s.example", 100));
    dsymem_fb_silent(m, "S.Example", 100);
    check("closed by the flag", 1, dsymem_closed(m, "s.example", 100));
    check("another name stays open", 0, dsymem_closed(m, "www.s.example", 100));
    check("a slotless entry is not listed", 0, (int)dsymem_keys(m, 100));
    qfeed(m, "s.example", 3, 0, 101);
    check("a quic loss keeps it", 1, dsymem_closed(m, "s.example", 101));
    feed(m, "s.example", 0, 1, 5, 101);
    check("a tcp win keeps it", 1, dsymem_closed(m, "s.example", 101));
    dsymem_record_learn(m, DSY_QUIC, "s.example", 4, 0, 0, "silent", 101, 1);
    check("a learner loss keeps it", 1, dsymem_closed(m, "s.example", 101));
    qfeed(m, "s.example", 3, 1, 102);
    check("a live quic win lifts it", 0, dsymem_closed(m, "s.example", 102));
    dsymem_fb_silent(m, "s.example", 103);
    check("closed again", 1, dsymem_closed(m, "s.example", 103));
    dsymem_record_learn(m, DSY_QUIC, "s.example", 5, 1, 0, "ok", 103, 0);
    check("a learner quic win lifts it", 0, dsymem_closed(m, "s.example", 103));
    dsymem_fb_silent(m, "e.example", 104);
    dsymem_epoch_token(m, "b");
    check("hidden by the new route", 0, dsymem_closed(m, "e.example", 104));
    dsymem_epoch_token(m, "a");
    check("an epoch change lifts it for good", 0, dsymem_closed(m, "e.example", 104));
    dsymem_fb_silent(m, "c.example", 105);
    dsymem_clear(m);
    check("a clear lifts it", 0, dsymem_closed(m, "c.example", 105));
    dsymem_fb_silent(m, "r1.example", 106);
    qfeed(m, "r2.example", 2, 0, 106);
    dsymem_fb_silent(m, "r2.example", 106);
    dsymem_fb_silent_reset(m);
    check("a reset lifts the first", 0, dsymem_closed(m, "r1.example", 106));
    check("a reset lifts the second", 0, dsymem_closed(m, "r2.example", 106));
    check("the second keeps its slots", 1, (int)dsymem_keys(m, 106));
    dsymem_free(m);
}

static void fb_silent_is_not_saved(void) {
    struct dsy_mem *m = dsymem_new(0);
    dsymem_epoch_token(m, "a");
    qfeed(m, "kept.example", 2, 0, 100);
    dsymem_fb_silent(m, "kept.example", 100);
    dsymem_fb_silent(m, "bare.example", 100);
    check("both closed", 2, dsymem_closed(m, "kept.example", 100) +
                               dsymem_closed(m, "bare.example", 100));
    check("only the entry with slots is listed", 1, (int)dsymem_keys(m, 100));
    tmp_path();
    check("saved", 0, dsymem_save_due(m, tpath, 0, 100, 1));
    dsymem_free(m);
    m = dsymem_new(0);
    check("loaded", 0, dsymem_load(m, tpath, 100));
    check("one entry came back", 1, (int)dsymem_count(m));
    check("its flag did not", 0, dsymem_closed(m, "kept.example", 100));
    check("the bare name is open", 0, dsymem_closed(m, "bare.example", 100));
    dsymem_free(m);
    unlink(tpath);
}

static void same_row(const char *what, const struct dsy_top *a, const struct dsy_top *b) {
    char w[96];
    snprintf(w, sizeof w, "%s: host", what);
    check_str(w, a->host, b->host);
    snprintf(w, sizeof w, "%s: id wins losses at proto closed", what);
    check(w, 1, a->id == b->id && a->wins == b->wins && a->losses == b->losses && a->at == b->at &&
                    a->proto == b->proto && a->closed == b->closed);
}

static void top_of_one_host_matches_the_listing(void) {
    struct dsy_mem *m = dsymem_new(0);
    dsymem_epoch_token(m, "a");
    feed(m, "l.example", 1, 0, 0, 10);
    feed(m, "l.example", 3, 0, 0, 11);
    feed(m, "l.example", 3, 0, 0, 12);
    feed(m, "other.example", 5, 1, 0, 9);
    struct dsy_top r[4], t;
    memset(r, 0, sizeof r);
    memset(&t, 0xff, sizeof t);
    check("top: two listed", 2, (long)dsymem_recent(m, r, 4, 12));
    check("top: a loser is listed", 1, dsymem_top(m, DSY_TCP, "L.Example", &t, 12));
    same_row("top: the loser", &r[1], &t);
    check("top: its most tried id", 3, t.id);
    check("top: its losses", 3, (long)t.losses);
    check("top: at its last attempt", 12, (long)t.at);
    feed(m, "l.example", 2, 1, 0, 13);
    dsymem_recent(m, r, 4, 13);
    check("top: after a win", 1, dsymem_top(m, DSY_TCP, "l.example", &t, 13));
    same_row("top: the winner", &r[1], &t);
    check("top: the winning id", 2, t.id);
    check("top: at the switch", 13, (long)t.at);
    memset(&t, 0xff, sizeof t);
    check("top: an unknown name has no listing", 0, dsymem_top(m, DSY_TCP, "new.example", &t, 20));
    check_str("top: its host", "new.example", t.host);
    check("top: id 0, no wins, no losses, at now", 1, t.id == 0 && t.wins == 0 && t.losses == 0 && t.at == 20);
    check("top: tcp, open", 1, t.proto == DSY_TCP && !t.closed);
    memset(&t, 0xff, sizeof t);
    check("top: quic is its own row", 0, dsymem_top(m, DSY_QUIC, "l.example", &t, 21));
    check("top: a quic row with no listing", 1, t.id == 0 && t.wins == 0 && t.losses == 0 && t.at == 21 && t.proto == DSY_QUIC);
    check("top: an empty name", -1, dsymem_top(m, DSY_TCP, "", &t, 21));
    check("top: a name that is never listed", -1, dsymem_top(m, DSY_TCP, "a_b.example", &t, 21));
    dsymem_epoch_token(m, "b");
    check("top: another route has no listing", 0, dsymem_top(m, DSY_TCP, "l.example", &t, 22));
    check("top: at now there", 22, (long)t.at);
    dsymem_epoch_token(m, "a");
    check("top: past its TTL there is no listing", 0, dsymem_top(m, DSY_TCP, "l.example", &t, 14 + DSYMEM_TTL_S));
    check("top: and no wins", 0, (long)t.wins);
    dsymem_free(m);
}

static void fb_silent_name_is_listed_closed(void) {
    struct dsy_mem *m = dsymem_new(0);
    dsymem_epoch_token(m, "a");
    qfeed(m, "k.example", 2, 0, 100);
    struct dsy_top t[4];
    dsymem_take_changed(m, t, 4, 100);
    memset(t, 0, sizeof t);
    check("fb_silent card: open before", 1, (long)dsymem_recent(m, t, 4, 100));
    check("fb_silent card: not closed", 0, t[0].closed);
    dsymem_fb_silent(m, "k.example", 101);
    memset(t, 0, sizeof t);
    check("fb_silent card: the flag is a change", 1, (long)dsymem_take_changed(m, t, 4, 101));
    check("fb_silent card: emitted closed", 1, t[0].closed);
    check("fb_silent card: as quic", DSY_QUIC, t[0].proto);
    memset(t, 0, sizeof t);
    dsymem_recent(m, t, 4, 101);
    check("fb_silent card: listed closed", 1, t[0].closed);
    struct dsy_top one;
    check("fb_silent card: its top", 1, dsymem_top(m, DSY_QUIC, "k.example", &one, 101));
    check("fb_silent card: its top closed", 1, one.closed);
    check("fb_silent card: tcp of the name stays open", 0,
          dsymem_top(m, DSY_TCP, "k.example", &one, 101) != 0 || one.closed);
    dsymem_fb_silent(m, "bare.example", 101);
    check("fb_silent card: a slotless name has no listing", 0, dsymem_top(m, DSY_QUIC, "bare.example", &one, 102));
    check("fb_silent card: yet shows closed", 1, one.closed);
    dsymem_fb_silent_reset(m);
    memset(t, 0, sizeof t);
    check("fb_silent card: the reset is a change", 1, (long)dsymem_take_changed(m, t, 4, 102));
    check("fb_silent card: emitted open", 0, t[0].closed);
    check("fb_silent card: a reset name has no closed top", 0,
          dsymem_top(m, DSY_QUIC, "bare.example", &one, 102) != 0 || one.closed);
    dsymem_free(m);
}

static void fb_silent_never_evicts(void) {
    struct dsy_mem *m = dsymem_new(2);
    dsymem_epoch_token(m, "a");
    uint8_t id = 0;
    qfeed(m, "a.example", 3, 1, 100);
    check("the table is full", 2, (long)dsymem_count(m));
    dsymem_fb_silent(m, "b.example", 200);
    check("the learned name is kept", 1, dsymem_learned(m, DSY_QUIC, "a.example", 200, &id));
    check("with its id", 3, id);
    check("the new name got no room", 0, dsymem_closed(m, "b.example", 200));
    dsymem_fb_silent(m, "a.example", 201);
    check("a held name still takes the flag", 1, dsymem_closed(m, "a.example", 201));
    dsymem_free(m);
}

static void own_files(int tls, int quic) {
    int n = tls + quic;
    char dir[] = "/tmp/dsymemXXXXXX";
    char path[64];
    dsystrat_load_dir(NULL);
    if (n == 0) return;
    if (!mkdtemp(dir)) {
        check("mkdtemp", 0, -1);
        return;
    }
    for (int pass = 0; pass < 2; pass++) {
        if (pass) check("own strategies loaded", n, dsystrat_load_dir(dir));
        for (int i = 0; i < n; i++) {
            snprintf(path, sizeof path, "%s/%c%02d", dir, i < tls ? 'u' : 'v', i);
            FILE *f = pass ? NULL : fopen(path, "w");
            if (f) {
                fprintf(f, i < tls ? "--lua-desync=multisplit:pos=%d" : "--filter-udp=443 --lua-desync=udplen:increment=%d", 7 + i);
                fclose(f);
            }
            if (pass) unlink(path);
        }
    }
    rmdir(dir);
}

static void users(int n) { own_files(n, 0); }

static void name_closes_after_every_quic_id_failed(void) {
    for (int own = 0; own <= 8; own += 8) {
        own_files(2, own);
        struct dsy_mem *m = dsymem_new(0);
        uint8_t order[DSY_MEM_MAX];
        int n = dsymem_rank(m, DSY_QUIC, "all.example", order, DSY_MEM_MAX, 100), foreign = 0;
        check("quic closing: every quic slot is ranked", 26 + own, n);
        for (int i = 0; i < n; i++) foreign += order[i] > DSY_QCAT_MAX && order[i] < 68;
        check("quic closing: no tls slot is ranked", 0, foreign);
        if (own) check_mem("quic closing: the untried own ones go behind the plain hello", ((uint8_t[]){0, 68, 69}), order, 3);
        for (int i = 0; i + 1 < n; i++) qfeed(m, "all.example", order[i], 0, 100);
        check("quic closing: one left", 0, dsymem_closed(m, "all.example", 100));
        qfeed(m, "all.example", order[n - 1], 0, 100);
        check("quic closing: none left", 1, dsymem_closed(m, "all.example", 100));
        check("quic closing: tls ranks no quic slot", 68, dsymem_rank(m, DSY_TCP, "all.example", order, DSY_MEM_MAX, 100));
        dsymem_free(m);
    }
    own_files(0, 0);
}

static void check_rank(const char *what, struct dsy_mem *m, const char *sni, const uint8_t *want, int n, uint64_t t) {
    uint8_t order[DSY_MEM_MAX] = {0};
    dsymem_rank(m, DSY_TCP, sni, order, DSY_MEM_MAX, t);
    check_mem(what, want, order, (size_t)n);
}

static void untried_user_slot_goes_before_global_winners(void) {
    users(2);
    struct dsy_mem *m = dsymem_new(0);
    check_rank("own first: an empty memory", m, "new.org", (uint8_t[]){0, 66, 67, OOB, 1, 2}, 6, 10);
    feed(m, "won.org", 7, 1, 0, 10);
    check_rank("own first: before the global winner", m, "new.org", (uint8_t[]){0, 66, 67, 7, OOB, 1, 2}, 7, 10);
    uint8_t order[DSY_MEM_MAX];
    check("own first: every slot is ranked", 68, dsymem_rank(m, DSY_TCP, "new.org", order, DSY_MEM_MAX, 10));
    check("own first: the learner sweeps every slot", 68, dsymem_sweep(m, DSY_TCP, "new.org", 95, order, DSY_MEM_MAX, 10));
    check_mem("own first: the learner takes the same order", ((uint8_t[]){0, 66, 67, 7, OOB, 1, 2}), order, 7);
    feed(m, "won.org", 0, 1, 0, 10);
    feed(m, "won.org", 0, 0, 0, 10);
    feed(m, "won.org", 0, 0, 0, 10);
    check_rank("own first: the plain hello stays ahead with a bad global score", m, "new.org",
               (uint8_t[]){0, 66, 67, 7, OOB, 1, 2}, 7, 10);
    feed(m, "new.org", 0, 0, 0, 11);
    check_rank("own first: a plain hello lost here is no longer ahead", m, "new.org", (uint8_t[]){66, 67, 7, OOB, 1, 2}, 6, 11);
    check("own first: quic has no own slots", 26, dsymem_rank(m, DSY_QUIC, "new.org", order, DSY_MEM_MAX, 11));
    check_mem("own first: quic order is as it was", ((uint8_t[]){0, GOOGLE, 1, 2}), order, 4);
    dsymem_free(m);
    users(0);
}

static void name_that_has_a_winner_keeps_it_first(void) {
    users(2);
    struct dsy_mem *m = dsymem_new(0);
    feed(m, "a.org", 7, 1, 0, 10);
    feed(m, "b.org", 9, 1, 0, 10);
    feed(m, "b.org", 9, 1, 0, 10);
    check_rank("winner first: its own, then plain, own, global", m, "a.org", (uint8_t[]){7, 0, 66, 67, 9, OOB, 1}, 7, 10);
    for (int i = 0; i < 3; i++) feed(m, "a.org", 7, 0, 0, 11);
    check_rank("winner first: also with one win of four", m, "a.org", (uint8_t[]){7, 0, 66, 67, 9, OOB, 1}, 7, 11);
    feed(m, "c.org", 66, 1, 0, 12);
    check_rank("winner first: an own strategy that won", m, "c.org", (uint8_t[]){66, 0, 67, 9}, 4, 12);
    dsymem_free(m);
    users(0);
}

static void user_slot_with_any_result_is_ranked_by_score(void) {
    users(2);
    struct dsy_mem *m = dsymem_new(0);
    feed(m, "won.org", 7, 1, 0, 10);
    feed(m, "dead.org", 66, 0, 0, 10);
    check_rank("by score: one loss on another name ends the lead", m, "new.org", (uint8_t[]){0, 67, 7, OOB, 1, 2}, 6, 10);
    uint8_t order[DSY_MEM_MAX];
    dsymem_rank(m, DSY_TCP, "new.org", order, DSY_MEM_MAX, 10);
    check("by score: it stands in id order among the unknown", 66, order[66]);
    feed(m, "dead.org", 67, 0, 0, 10);
    check_rank("by score: with none untried the global winner leads again", m, "new.org", (uint8_t[]){7, 0, OOB, 1, 2}, 5, 10);
    feed(m, "good.org", 67, 1, 0, 10);
    feed(m, "good.org", 67, 1, 0, 10);
    check_rank("by score: two wins elsewhere put it above one", m, "new.org", (uint8_t[]){67, 7, 0, OOB, 1}, 5, 10);
    dsymem_rank(m, DSY_TCP, "dead.org", order, DSY_MEM_MAX, 10);
    check("by score: lost here, it goes last", 67, order[67]);
    dsymem_free(m);
    users(0);
}

static void a_skipped_user_slot_no_longer_leads(void) {
    users(2);
    struct dsy_mem *m = dsymem_new(0);
    static struct dsy_own o;
    uint8_t order[DSY_MEM_MAX];
    dsymem_epoch_token(m, "wan1");
    feed(m, "won.org", 7, 1, 0, 100);
    dsymem_skipped(m, 66, 0, 100);
    check_rank("skipped: the other own strategy still leads", m, "new.org", (uint8_t[]){0, 67, 7, OOB, 1, 2}, 6, 100);
    dsymem_skipped(m, 67, 0, 100);
    check_rank("skipped: with none left the global winner leads", m, "new.org", (uint8_t[]){7, 0, OOB, 1, 2}, 5, 100);
    dsymem_sweep(m, DSY_TCP, "new.org", 95, order, DSY_MEM_MAX, 100);
    check_mem("skipped: the learner tries the global winner before them", ((uint8_t[]){0, 7, OOB, 1, 2}), order, 5);
    dsymem_owns(m, 66, 1, &o, 100);
    check("skipped: it is not a try", 0, (long)(o.tried + o.won));
    dsymem_skipped(m, 66, 0, 50);
    dsymem_skipped(m, 7, 0, 100);
    feed(m, "won.org", 7, 1, 0, 80000);
    check_rank("skipped: for a day", m, "new.org", (uint8_t[]){7, 0, OOB, 1, 2}, 5, 100 + 86400);
    check_rank("skipped: not longer", m, "new.org", (uint8_t[]){0, 66, 67, 7, OOB, 1}, 6, 100 + 86401);
    dsymem_epoch_token(m, "wan2");
    check_rank("skipped: they lead on another route", m, "new.org", (uint8_t[]){0, 66, 67, OOB, 1}, 5, 100);
    dsymem_free(m);
    users(0);
}

static void a_quic_strategy_that_never_plays_keeps_no_name_open(void) {
#define NAME "a_quic_strategy_that_never_plays_keeps_no_name_open"
    own_files(1, 2);
    struct dsy_mem *m = dsymem_new(0);
    for (int id = 0; id <= DSY_QCAT_MAX; id++) qfeed(m, "c.example", id, 0, 100);
    qfeed(m, "c.example", 67, 0, 100);
    check(NAME ": one untried", 0, dsymem_closed(m, "c.example", 100));
    dsymem_skipped(m, 68, 1, 100);
    check(NAME ": it cannot be played", 1, dsymem_closed(m, "c.example", 100));
    for (int i = 0; i < 300; i++) {
        dsymem_skipped(m, 68, 1, 100);
        if (!dsymem_closed(m, "c.example", 100)) check(NAME ": however often it is skipped", -1, i);
    }
    qfeed(m, "other.example", 68, 0, 100);
    check(NAME ": it was played on another name, so it can be here", 0, dsymem_closed(m, "c.example", 100));
    dsymem_skipped(m, 68, 1, 100);
    dsymem_clear(m);
    for (int id = 0; id <= DSY_QCAT_MAX; id++) qfeed(m, "c.example", id, 0, 100);
    qfeed(m, "c.example", 67, 0, 100);
    check(NAME ": forgotten with the memory", 0, dsymem_closed(m, "c.example", 100));
    dsymem_free(m);
    own_files(0, 0);
#undef NAME
}

static void a_user_slot_unfit_five_times_in_a_row_no_longer_leads(void) {
#define NAME "a_user_slot_unfit_five_times_in_a_row_no_longer_leads"
    struct dsy_mem *m = dsymem_new(0);
    for (int i = 0; i < 4; i++) dsymem_skipped(m, 66, 1, 100);
    check(NAME ": four are not enough", 1, dsymem_own_leads(m, "new.org", 66, 100));
    dsymem_skipped(m, 66, 1, 100);
    check(NAME ": the fifth is", 0, dsymem_own_leads(m, "new.org", 66, 100));
    check(NAME ": the other one leads on", 1, dsymem_own_leads(m, "new.org", 67, 100));
    check(NAME ": again after a day", 1, dsymem_own_leads(m, "new.org", 66, 100 + 86401));
    for (int i = 0; i < 4; i++) dsymem_skipped(m, 66, 1, 100 + 86401);
    check(NAME ": the count starts afresh", 1, dsymem_own_leads(m, "new.org", 66, 100 + 86401));
    feed(m, "dead.org", 66, 0, 0, 100 + 86401);
    for (int i = 0; i < 4; i++) dsymem_skipped(m, 66, 1, 100 + 2 * 86401 + 1);
    check(NAME ": and after a try", 1, dsymem_own_leads(m, "new.org", 66, 100 + 2 * 86401 + 1));
    dsymem_free(m);
#undef NAME
}

static void own_leads_until_a_result_or_a_skip(void) {
    struct dsy_mem *m = dsymem_new(0);
    check("own leads: nothing known", 1, dsymem_own_leads(m, "new.org", 66, 100));
    check("own leads: a built-in one never does", 0, dsymem_own_leads(m, "new.org", OOB, 100));
    check("own leads: not for a flow without a name", 0, dsymem_own_leads(m, "", 66, 100));
    feed(m, "dead.org", 66, 0, 0, 100);
    check("own leads: not after a result", 0, dsymem_own_leads(m, "new.org", 66, 100));
    dsymem_skipped(m, 67, 0, 100);
    check("own leads: not after a skip", 0, dsymem_own_leads(m, "new.org", 67, 100));
    check("own leads: again after a day", 1, dsymem_own_leads(m, "new.org", 67, 100 + 86401));
    dsymem_free(m);
}

static void a_user_slot_is_untried_again_when_its_results_are_gone(void) {
    users(1);
    tmp_path();
    const uint8_t first[] = {0, 66, OOB}, tried[] = {0, OOB, 1};
    struct dsy_mem *m = dsymem_new(0);
    dsymem_epoch_token(m, "wan1");
    feed(m, "dead.org", 66, 0, 0, 100);
    check_rank("untried again: not while the result lives", m, "new.org", tried, 3, 100 + 86400);
    check_rank("untried again: after a day", m, "new.org", first, 3, 100 + 86401);
    dsymem_epoch_token(m, "wan2");
    check_rank("untried again: on another route", m, "new.org", first, 3, 100);
    dsymem_epoch_token(m, "wan1");
    check_rank("untried again: not back on the first route", m, "new.org", tried, 3, 100);
    struct dsy_mem *r = dsymem_new(0);
    uint64_t ident[67];
    for (int i = 0; i < 67; i++) ident[i] = dsystrat_ident(i);
    dsymem_set_idents(m, ident, 67);
    check("untried again: saved with its identity", 0, dsymem_save_due(m, tpath, 1, 100, 1));
    dsymem_set_idents(r, ident, 67);
    check("untried again: loaded", 0, dsymem_load(r, tpath, 100));
    check_rank("untried again: not after a restart", r, "new.org", tried, 3, 100);
    dsymem_clear(m);
    check_rank("untried again: after a clear", m, "new.org", first, 3, 100);
    feed(m, "dead.org", 66, 0, 0, 100);
    feed(m, "gone.org", 66, 0, 0, 50);
    dsymem_epoch_token(m, "wan2");
    dsymem_epoch_token(m, "wan1");
    check_rank("untried again: the latest result counts", m, "new.org", tried, 3, 50 + 86401);
    dsymem_clear(m);
    feed(m, "dead.org", 66, 0, 0, 100);
    feed(m, "gone.org", 66, 0, 0, 50);
    check_rank("untried again: an older result does not hide a later one", m, "new.org", tried, 3, 50 + 86401);
    dsymem_clear(m);
    dsymem_record_learn(m, DSY_TCP, "dead.org", 66, 0, 0, "silent", 100, 0);
    check_rank("untried again: not after a loss of the learner", m, "new.org", tried, 3, 100);
    dsymem_clear(m);
    feed(m, "won.org", 66, 1, 0, 100);
    feed(m, "won.org", 7, 1, 0, 80000);
    feed(m, "won.org", 7, 1, 0, 80000);
    check_rank("untried again: not while a shared score holds its win", m, "new.org", (uint8_t[]){7, 66, 0, OOB, 1}, 5, 90000);
    dsymem_free(m);
    dsymem_free(r);
    unlink(tpath);
    users(0);
}

static void won_counts_a_win_that_no_longer_leads(void) {
    struct dsy_mem *m = dsymem_new(0);
    static struct dsy_own o;
    feed(m, "a.com", 66, 1, 0, 10);
    for (int i = 0; i < 4; i++) feed(m, "a.com", 66, 0, 0, 11);
    for (int i = 0; i < 4; i++) feed(m, "a.com", 7, 1, 0, 12);
    feed(m, "b.com", 66, 0, 0, 13);
    feed(m, "c.com", 7, 1, 0, 14);
    feed(m, "d.com", 66, 1, 0, 15);
    feed(m, "e.com", 67, 1, 0, 16);
    qfeed(m, "q.com", 68, 1, 17);
    dsymem_owns(m, 66, 1, &o, 20);
    check("own stats: tried on three names", 3, (long)o.tried);
    check("own stats: won on two", 2, (long)o.won);
    check("own stats: two names", 2, o.nnames);
    check_str("own stats: the latest first", "d.com", o.names[0]);
    check_str("own stats: a win that no longer leads", "a.com", o.names[1]);
    feed(m, "a.com", 7, 1, 0, 18);
    dsymem_owns(m, 66, 1, &o, 20);
    check_str("own stats: a name used again moves up", "a.com", o.names[0]);
    static struct dsy_own two[2];
    dsymem_owns(m, 66, 2, two, 20);
    check("own stats: both at once, the first", 3, (long)two[0].tried);
    check("own stats: both at once, the second", 1, (long)two[1].tried);
    check_str("own stats: both at once, its name", "e.com", two[1].names[0]);
    dsymem_owns(m, 68, 1, &o, 20);
    check("own stats: a quic strategy counts too", 1, (long)o.won);
    check_str("own stats: its name", "q.com", o.names[0]);
    dsymem_clear(m);
    dsymem_owns(m, 66, 1, &o, 20);
    check("own stats: nothing after a clear", 0, (long)(o.tried + o.won) + o.nnames);
    dsymem_free(m);
}

static void own_stats_name_the_32_latest(void) {
    struct dsy_mem *m = dsymem_new(0);
    static struct dsy_own o;
    char sni[64];
    for (int i = 0; i < 40; i++) {
        snprintf(sni, sizeof sni, "n%d.com", (i * 7) % 40);
        feed(m, sni, 66, 1, 0, 100 + (uint64_t)((i * 7) % 40));
    }
    dsymem_owns(m, 66, 1, &o, 200);
    check("32 names: every win counts", 40, (long)o.won);
    check("32 names: 32 named", 32, o.nnames);
    int ok = 1;
    for (int i = 0; i < 32; i++) {
        snprintf(sni, sizeof sni, "n%d.com", 39 - i);
        ok &= strcmp(sni, o.names[i]) == 0;
    }
    check("32 names: from the latest down", 1, ok);
    dsymem_clear(m);
    for (int i = 0; i < 40; i++) {
        snprintf(sni, sizeof sni, "n%d.com", i);
        feed(m, sni, 66, 1, 0, 100);
    }
    dsymem_owns(m, 66, 1, &o, 200);
    ok = 1;
    for (int i = 0; i < 32; i++) {
        snprintf(sni, sizeof sni, "n%d.com", i);
        ok &= strcmp(sni, o.names[i]) == 0;
    }
    check("32 names: of one second they keep their places", 1, ok);
    dsymem_free(m);
}

static void expired_and_other_route_entries_do_not_count(void) {
    struct dsy_mem *m = dsymem_new(0);
    static struct dsy_own o;
    dsymem_epoch_token(m, "wan1");
    feed(m, "old.com", 66, 1, 0, 100);
    feed(m, "new.com", 66, 1, 0, 200);
    dsymem_owns(m, 66, 1, &o, 100 + 86400);
    check("not counted: both live at a day", 2, (long)o.tried);
    dsymem_owns(m, 66, 1, &o, 100 + 86401);
    check("not counted: one expired", 1, (long)o.tried);
    check("not counted: its win neither", 1, (long)o.won);
    check_str("not counted: the live one is named", "new.com", o.names[0]);
    dsymem_epoch_token(m, "wan2");
    feed(m, "there.com", 66, 0, 0, 201);
    dsymem_owns(m, 66, 1, &o, 201);
    check("not counted: another route's names", 1, (long)o.tried);
    check("not counted: another route's wins", 0, (long)o.won);
    dsymem_free(m);
}

static void parent_and_global_keys_do_not_count(void) {
    struct dsy_mem *m = dsymem_new(0);
    static struct dsy_own o;
    feed(m, "www.a.com", 66, 1, 0, 10);
    check("host, parent and global entries", 3, (long)dsymem_count(m));
    dsymem_owns(m, 66, 1, &o, 10);
    check("host entries only: tried", 1, (long)o.tried);
    check("host entries only: won", 1, (long)o.won);
    check("host entries only: names", 1, o.nnames);
    check_str("host entries only: the host", "www.a.com", o.names[0]);
    dsymem_free(m);
}

static void a_name_that_is_no_host_name_counts_unnamed(void) {
    struct dsy_mem *m = dsymem_new(0);
    static struct dsy_own o[2];
    feed(m, "a_b\"c", 66, 1, 0, 9);
    feed(m, "www.a.com", 66, 1, 0, 10);
    feed(m, "a_b.example.org", 66, 1, 0, 11);
    feed(m, "a_b.example.org", 67, 0, 0, 11);
    feed(m, "a_b.example.org", 7, 1, 0, 11);
    feed(m, "www.a.com", 7, 1, 0, 10);
    dsymem_owns(m, 66, 2, o, 11);
    check("no host name: tried", 3, (long)o[0].tried);
    check("no host name: won", 3, (long)o[0].won);
    check("no host name: not named", 1, o[0].nnames);
    check_str("no host name: the host is", "www.a.com", o[0].names[0]);
    check("no host name: a loss counts too", 1, (long)o[1].tried);
    check("no host name: and is no win", 0, (long)o[1].won);
    check("no host name: only the host has a card row", 1, (long)dsymem_keys(m, 11));
    dsymem_free(m);
}

static void own_stats_are_due_after_a_change_or_ten_minutes(void) {
    check("own stats due: changed, within two seconds", 0, dsy_own_due(1, 1999));
    check("own stats due: changed, after two seconds", 1, dsy_own_due(1, 2000));
    check("own stats due: unchanged, within ten minutes", 0, dsy_own_due(0, 599999));
    check("own stats due: unchanged, after ten minutes", 1, dsy_own_due(0, 600000));
}

static int place_of(const uint8_t *v, int n, int id) {
    for (int i = 0; i < n; i++)
        if (v[i] == id) return i;
    return -1;
}

static int learned_id(struct dsy_mem *m, const char *sni, uint64_t now) {
    uint8_t id = 0;
    return dsymem_learned(m, DSY_TCP, sni, now, &id) ? id : -1;
}

#define VIDEO "rr1---sn-x.googlevideo.com"

static void the_name_test_of_the_video_hosts(void) {
    static const struct {
        const char *host;
        bool want;
    } row[] = {
        {"googlevideo.com", true},
        {"rr1---sn-x.googlevideo.com", true},
        {"a.b.googlevideo.com", true},
        {"GoogleVideo.COM", true},
        {"RR1.GOOGLEVIDEO.com", true},
        {"notgooglevideo.com", false},
        {"xgooglevideo.com", false},
        {"googlevideo.com.example", false},
        {"googlevideo.co", false},
        {"video.com", false},
        {"googlevideo", false},
        {"", false},
        {NULL, false},
    };
    for (size_t i = 0; i < sizeof row / sizeof *row; i++) {
        char what[96];
        snprintf(what, sizeof what, "is_video: \"%s\"", row[i].host ? row[i].host : "(null)");
        check(what, row[i].want, dsy_is_video(row[i].host));
    }
}

static void a_video_name_starts_with_what_opens_video_nodes(void) {
    struct dsy_mem *m = dsymem_new(0);
    uint8_t v[DSY_MEM_MAX];
    int n = dsymem_rank(m, DSY_TCP, VIDEO, v, DSY_MEM_MAX, 10);
    check("video: every slot is ranked", TCP_SLOTS, n);
    check_mem("video: the zeros, the warm-up, the bare cut, the plain hello, the rest",
              ((uint8_t[]){ZEROS, WARM, CUT, 0, OOB, 1}), v, 6);
    check("video: each stands once", 1, v[n - 1] == 61);
    n = dsymem_sweep(m, DSY_TCP, VIDEO, DSY_MEM_MAX - 1, v, DSY_MEM_MAX, 10);
    check("video: the learner tries every slot", TCP_SLOTS, n);
    check_mem("video: the learner takes the same order", ((uint8_t[]){0, ZEROS, WARM, CUT, OOB, 1}), v, 6);
    n = dsymem_rank(m, DSY_QUIC, VIDEO, v, DSY_MEM_MAX, 10);
    check("video: quic is as it was", 1, n > 3 && v[0] == 0 && v[1] == GOOGLE && v[2] == 1);
    dsymem_free(m);
}

static void other_names_keep_the_warm_up_last(void) {
    static const char *const host[] = {"notgooglevideo.com", "googlevideo.com.example", "www.youtube.com", "xgooglevideo.com"};
    struct dsy_mem *m = dsymem_new(0);
    uint8_t v[DSY_MEM_MAX];
    for (size_t i = 0; i < sizeof host / sizeof *host; i++) {
        int n = dsymem_rank(m, DSY_TCP, host[i], v, DSY_MEM_MAX, 10);
        check(host[i], 1, in_built_in_order(v, n));
        n = dsymem_sweep(m, DSY_TCP, host[i], DSY_MEM_MAX - 1, v, DSY_MEM_MAX, 10);
        check_mem("sweep: the plain hello, the urgent byte, golden:1", ((uint8_t[]){0, OOB, 1}), v, 3);
        check("sweep: the warm-up last", WARM, v[n - 1]);
    }
    dsymem_free(m);
}

static void wins_on_video_names_do_not_bring_the_warm_up_to_others(void) {
    struct dsy_mem *m = dsymem_new(0);
    uint8_t v[DSY_MEM_MAX];
    for (int i = 0; i < 9; i++) feed(m, VIDEO, WARM, 1, 0, 10);
    feed(m, "x.example", 40, 1, 0, 10);
    feed(m, "x.example", 5, 0, 0, 10);
    int n = dsymem_rank(m, DSY_TCP, "www.other.example", v, DSY_MEM_MAX, 11);
    check("others: the warm-up behind even a strategy that lost elsewhere", 1, v[n - 1] == WARM && v[n - 2] == 5);
    n = dsymem_rank(m, DSY_TCP, "rr2---sn-y.googlevideo.com", v, DSY_MEM_MAX, 11);
    check("another video name: the warm-up first", WARM, v[0]);
    feed(m, "www.other.example", WARM, 1, 0, 12);
    n = dsymem_rank(m, DSY_TCP, "www.other.example", v, DSY_MEM_MAX, 13);
    check("others: its own win brings it first", WARM, v[0]);
    dsymem_free(m);
}

static void a_learned_video_name_keeps_its_winner_first(void) {
    struct dsy_mem *m = dsymem_new(0);
    uint8_t v[DSY_MEM_MAX];
    feed(m, VIDEO, 3, 1, 0, 10);
    int n = dsymem_rank(m, DSY_TCP, VIDEO, v, DSY_MEM_MAX, 11);
    check_mem("learned: the winner, the warm-up, the cuts, the plain hello", ((uint8_t[]){3, WARM, ZEROS, CUT, 0, OOB, 1}), v, 7);
    check("learned: the warm-up stands once", 1, place_of(v, n, WARM));
    feed(m, VIDEO, WARM, 1, 0, 12);
    feed(m, VIDEO, WARM, 1, 0, 13);
    n = dsymem_rank(m, DSY_TCP, VIDEO, v, DSY_MEM_MAX, 14);
    check_mem("won by the warm-up: it is first and not moved", ((uint8_t[]){WARM, 3, ZEROS, CUT, 0, OOB}), v, 6);
    check("won by the warm-up: it stands once", 1, place_of(v, n, WARM) == 0);
    dsymem_free(m);
}

static void a_weaker_win_of_the_warm_up_is_not_lifted(void) {
    struct dsy_mem *m = dsymem_new(0);
    uint8_t v[DSY_MEM_MAX];
    for (int i = 0; i < 6; i++) feed(m, VIDEO, 3, 1, 0, 10);
    for (int i = 0; i < 4; i++) feed(m, VIDEO, 5, 1, 0, 11);
    feed(m, VIDEO, WARM, 1, 0, 12);
    dsymem_rank(m, DSY_TCP, VIDEO, v, DSY_MEM_MAX, 13);
    check_mem("two stronger winners stay before the warm-up", ((uint8_t[]){3, 5, WARM}), v, 3);
    dsymem_free(m);
}

static void the_warm_up_goes_before_untried_user_slots(void) {
    users(1);
    struct dsy_mem *m = dsymem_new(0);
    check_rank("video: the warm-up before a new user strategy", m, VIDEO, (uint8_t[]){0, WARM, 66, OOB, 1}, 5, 10);
    dsymem_free(m);
    users(0);
}

static void five_in_order(struct dsy_mem *m) {
    uint8_t key[DSY_USER_MAX] = {0};
    key[0] = DSY_ORDER_BELOW + 1;
    key[2] = 2;
    key[3] = DSY_ORDER_BELOW;
    key[4] = 1;
    dsymem_set_order(m, key);
}

static void check_tail(const char *what, struct dsy_mem *m, enum dsy_proto p, const char *sni, const uint8_t *want, int k,
                       int total, uint64_t t) {
    uint8_t order[DSY_MEM_MAX] = {0};
    int n = dsymem_rank(m, p, sni, order, DSY_MEM_MAX, t);
    char label[128];
    snprintf(label, sizeof label, "%s: every slot", what);
    check(label, total, n);
    snprintf(label, sizeof label, "%s: the tail", what);
    check_mem(label, want, order + n - k, (size_t)k);
}

static void an_order_puts_own_strategies_above_and_below_the_built_ins(void) {
    users(5);
    struct dsy_mem *m = dsymem_new(0);
    check_rank("order: none saved", m, "new.org", (uint8_t[]){0, 66, 67, 68, 69, 70, OOB, 1}, 8, 10);
    five_in_order(m);
    check_rank("order: the new one first, then the list", m, "new.org", (uint8_t[]){0, 67, 70, 68, OOB, 1, 2}, 7, 10);
    check_tail("order: below after every built-in", m, DSY_TCP, "new.org", (uint8_t[]){ZEROS, CUT, WARM, 69, 66}, 5, 71, 10);
    dsymem_clear(m);
    check_rank("order: a clear keeps it", m, "new.org", (uint8_t[]){0, 67, 70, 68, OOB}, 5, 10);
    dsymem_set_order(m, NULL);
    check_rank("order: dropped again", m, "new.org", (uint8_t[]){0, 66, 67, 68, 69, 70, OOB, 1}, 8, 10);
    dsymem_free(m);
    users(0);
}

static void a_placed_strategy_keeps_its_place_after_results_elsewhere(void) {
    users(5);
    struct dsy_mem *m = dsymem_new(0);
    five_in_order(m);
    feed(m, "won.org", 7, 1, 0, 10);
    feed(m, "dead.org", 68, 0, 0, 10);
    feed(m, "dead.org", 70, 0, 0, 10);
    feed(m, "dead.org", 67, 0, 0, 10);
    for (int i = 0; i < 4; i++) feed(m, "good.org", 66, 1, 0, 10);
    check_rank("placed: losses elsewhere move nothing", m, "new.org", (uint8_t[]){0, 67, 70, 68, 7, OOB, 1}, 7, 10);
    check_tail("placed: wins elsewhere lift no one from below", m, DSY_TCP, "new.org", (uint8_t[]){WARM, 69, 66}, 3, 71, 10);
    dsymem_set_order(m, NULL);
    check_rank("placed: without the order they rank by score", m, "new.org", (uint8_t[]){0, 69, 66, 7, OOB}, 5, 10);
    dsymem_free(m);
    users(0);
}

static void what_is_known_of_a_name_wins_over_the_order(void) {
    users(5);
    struct dsy_mem *m = dsymem_new(0);
    five_in_order(m);
    feed(m, "a.org", 66, 1, 0, 10);
    check_rank("known: won here, from below", m, "a.org", (uint8_t[]){66, 0, 67, 70, 68, OOB}, 6, 10);
    feed(m, "b.org", 68, 0, 0, 10);
    check_rank("known: lost here leaves its place", m, "b.org", (uint8_t[]){0, 67, 70, OOB}, 4, 10);
    check_tail("known: lost here goes last", m, DSY_TCP, "b.org", (uint8_t[]){69, 66, 68}, 3, 71, 10);
    dsymem_froze(m, DSY_TCP, "c.org", 70, 10);
    check_rank("known: frozen leaves its place", m, "c.org", (uint8_t[]){0, 67, 68, OOB}, 4, 10);
    check_tail("known: frozen after those below", m, DSY_TCP, "c.org", (uint8_t[]){69, 66, 70}, 3, 71, 10);
    feed(m, "c.org", 0, 0, 0, 10);
    check_rank("known: a plain hello lost here", m, "c.org", (uint8_t[]){67, 68, OOB}, 3, 10);
    dsymem_free(m);
    users(0);
}

static void what_opened_a_neighbour_wins_over_the_order(void) {
    users(5);
    struct dsy_mem *m = dsymem_new(0);
    five_in_order(m);
    feed(m, "a.example.com", 9, 1, 0, 10);
    check_rank("neighbour, order: one win is enough", m, "d.example.com", (uint8_t[]){9, 0, 67, 70, 68, OOB}, 6, 10);
    check_rank("neighbour, order: another domain keeps it", m, "d.example.org", (uint8_t[]){0, 67, 70, 68, 9, OOB}, 6, 10);
    feed(m, "b.example.com", 66, 1, 0, 10);
    check_rank("neighbour, order: one placed below stays there", m, "d.example.com", (uint8_t[]){9, 0, 67, 70, 68, OOB}, 6, 10);
    for (int i = 0; i < 9; i++) feed(m, (const char *[]){"a.example.com", "b.example.com", "c.example.com"}[i % 3], 0, 1, 0, 11);
    check_rank("neighbour, order: nine plain wins there do not pass it", m, "d.example.com", (uint8_t[]){9, 0, 67, 70, 68, OOB}, 6, 11);
    dsymem_free(m);
    users(0);
}

static void the_warm_up_follows_the_own_ones_above(void) {
    users(5);
    struct dsy_mem *m = dsymem_new(0);
    five_in_order(m);
    check_rank("order video: after those above", m, VIDEO, (uint8_t[]){0, 67, 70, 68, WARM, OOB, 1}, 7, 10);
    feed(m, VIDEO, 3, 1, 0, 10);
    check_rank("order video: a winner and the plain hello first", m, VIDEO, (uint8_t[]){3, 0, 67, 70, 68, WARM, OOB}, 7, 11);
    uint8_t key[DSY_USER_MAX];
    memset(key, DSY_ORDER_BELOW, sizeof key);
    dsymem_set_order(m, key);
    check_rank("order video: none above, second as without one", m, VIDEO, (uint8_t[]){3, WARM, ZEROS, CUT, 0, OOB}, 6, 11);
    dsymem_free(m);
    users(0);
}

static void the_learner_sweeps_in_the_same_order(void) {
    users(5);
    struct dsy_mem *m = dsymem_new(0);
    uint8_t order[DSY_MEM_MAX];
    five_in_order(m);
    int n = dsymem_sweep(m, DSY_TCP, "new.org", 95, order, DSY_MEM_MAX, 10);
    check("order sweep: every slot", 71, n);
    check_mem("order sweep: the head", ((uint8_t[]){0, 67, 70, 68, OOB}), order, 5);
    check_mem("order sweep: the tail", ((uint8_t[]){WARM, 69, 66}), order + n - 3, 3);
    dsymem_free(m);
    users(0);
}

static void own_quic_strategies_take_the_same_order(void) {
    own_files(1, 2);
    struct dsy_mem *m = dsymem_new(0);
    uint8_t key[DSY_USER_MAX] = {0};
    check_rank("order quic: none saved", m, "q.org", (uint8_t[]){0, 66, OOB}, 3, 10);
    key[0] = DSY_ORDER_BELOW;
    key[1] = DSY_ORDER_BELOW;
    key[2] = 1;
    dsymem_set_order(m, key);
    uint8_t order[DSY_MEM_MAX];
    int n = dsymem_rank(m, DSY_QUIC, "q.org", order, DSY_MEM_MAX, 10);
    check("order quic: every quic slot", 28, n);
    check_mem("order quic: above first", ((uint8_t[]){0, 68, GOOGLE, 1}), order, 4);
    check("order quic: below last", 67, order[n - 1]);
    check_tail("order quic: tls below too", m, DSY_TCP, "q.org", (uint8_t[]){WARM, 66}, 2, 67, 10);
    dsymem_free(m);
    own_files(0, 0);
}

static void an_own_strategy_below_never_plays_before_the_fallback(void) {
    struct dsy_mem *m = dsymem_new(0);
    five_in_order(m);
    check("order leads: below never", 0, dsymem_own_leads(m, "new.org", 66, 100));
    check("order leads: a new one does", 1, dsymem_own_leads(m, "new.org", 67, 100));
    check("order leads: one above does", 1, dsymem_own_leads(m, "new.org", 68, 100));
    feed(m, "dead.org", 68, 0, 0, 100);
    check("order leads: on every new name", 1, dsymem_own_leads(m, "new.org", 68, 100));
    check("order leads: not where it lost", 0, dsymem_own_leads(m, "dead.org", 68, 101));
    dsymem_froze(m, DSY_TCP, "cold.org", 67, 100);
    check("order leads: not where it froze", 0, dsymem_own_leads(m, "cold.org", 67, 101));
    dsymem_set_order(m, NULL);
    check("order leads: without it the one below leads", 1, dsymem_own_leads(m, "new.org", 66, 100));
    check("order leads: without it once per route and day", 0, dsymem_own_leads(m, "new.org", 68, 100));
    dsymem_free(m);
}

static void a_lost_or_frozen_warm_up_keeps_its_place(void) {
    struct dsy_mem *m = dsymem_new(0);
    uint8_t v[DSY_MEM_MAX];
    feed(m, VIDEO, WARM, 0, 0, 10);
    int n = dsymem_rank(m, DSY_TCP, VIDEO, v, DSY_MEM_MAX, 11);
    check_mem("lost: the cuts, the plain hello, the urgent byte, golden:1", ((uint8_t[]){ZEROS, CUT, 0, OOB, 1}), v, 5);
    check("lost: it is last", n - 1, place_of(v, n, WARM));
    n = dsymem_sweep(m, DSY_TCP, VIDEO, DSY_MEM_MAX - 1, v, DSY_MEM_MAX, 11);
    check_mem("lost: the learner starts with the plain hello", ((uint8_t[]){0, ZEROS, CUT, OOB, 1}), v, 5);
    check("lost: the learner has it behind the rest", 1, place_of(v, n, WARM) > 3);
    feed(m, "rr2.googlevideo.com", WARM, 1, 0, 20);
    dsymem_froze(m, DSY_TCP, "rr2.googlevideo.com", WARM, 21);
    n = dsymem_rank(m, DSY_TCP, "rr2.googlevideo.com", v, DSY_MEM_MAX, 22);
    check_mem("frozen: the cuts, the plain hello, the urgent byte, golden:1", ((uint8_t[]){ZEROS, CUT, 0, OOB, 1}), v, 5);
    check("frozen: it is behind the rest", 1, place_of(v, n, WARM) > 3);
    dsymem_free(m);
}

static void a_video_name_moves_past_the_cuts_that_lost(void) {
    struct dsy_mem *m = dsymem_new(0);
    uint8_t v[DSY_MEM_MAX];
    feed(m, VIDEO, ZEROS, 0, 0, 10);
    int n = dsymem_rank(m, DSY_TCP, VIDEO, v, DSY_MEM_MAX, 11);
    check_mem("the zeros lost: the bare cut, the warm-up", ((uint8_t[]){CUT, WARM, 0, OOB, 1}), v, 5);
    check("the zeros lost: they are last", ZEROS, v[n - 1]);
    feed(m, VIDEO, CUT, 0, 0, 12);
    n = dsymem_rank(m, DSY_TCP, VIDEO, v, DSY_MEM_MAX, 13);
    check_mem("both lost: as it was", ((uint8_t[]){0, WARM, OOB, 1}), v, 4);
    dsymem_froze(m, DSY_TCP, "rr2.googlevideo.com", ZEROS, 20);
    dsymem_rank(m, DSY_TCP, "rr2.googlevideo.com", v, DSY_MEM_MAX, 21);
    check_mem("the zeros froze: the bare cut leads", ((uint8_t[]){CUT, WARM, 0}), v, 3);
    dsymem_free(m);
}

static void what_opened_the_site_leads_over_what_opens_many_others(void) {
    struct dsy_mem *m = dsymem_new(0);
    static const char *const others[] = {"a.com", "b.com", "c.com", "d.com", "e.com"};
    for (int i = 0; i < 5; i++) dsymem_record(m, DSY_TCP, others[i], 7, 1, 10, "ok", 10);
    check_rank("site win: unknown, the common winner leads", m, "x.org", (uint8_t[]){7, 0, OOB}, 3, 10);
    dsymem_record(m, DSY_TCP, "x.org", 9, 1, 10, "ok", 10);
    check_rank("site win: its own winner leads", m, "x.org", (uint8_t[]){9, 7, 0, OOB}, 4, 10);
    dsymem_record(m, DSY_TCP, "x.org", 9, 0, 0, "reset", 10);
    check_rank("site win: not after it lost", m, "x.org", (uint8_t[]){7, 0, OOB}, 3, 10);
    dsymem_free(m);
}

static void what_opened_one_name_leads_on_its_neighbours(void) {
    users(1);
    struct dsy_mem *m = dsymem_new(0);
    static const char next[] = "b.site.com";
    for (int i = 0; i < 5; i++) feed(m, (const char *[]){"a.org", "b.org", "c.org", "d.org", "e.org"}[i], 7, 1, 0, 10);
    feed(m, "a.site.com", 5, 1, 0, 10);
    check_rank("neighbour: before the common winner and a new own one", m, next, (uint8_t[]){5, 0, 66, 7, OOB}, 5, 11);
    check_rank("neighbour: the domain itself is one too", m, "site.com", (uint8_t[]){5, 0, 66, 7, OOB}, 5, 11);
    feed(m, "shop.net", 5, 1, 0, 11);
    check_rank("neighbour: what opened the domain leads on its names", m, "www.shop.net", (uint8_t[]){5, 0, 66, 7, OOB}, 5, 11);
    check_rank("neighbour: another domain starts as before", m, "b.other.com", (uint8_t[]){0, 66, 7, 5, OOB}, 5, 11);
    feed(m, "c.site.com", 9, 1, 0, 12);
    feed(m, "c.site.com", 9, 1, 0, 13);
    feed(m, "c.site.com", WARM, 1, 0, 13);
    check_rank("neighbour: several winners, the better first", m, next, (uint8_t[]){9, 5, WARM, 0, 66, 7}, 6, 14);
    feed(m, next, 3, 1, 0, 14);
    check_rank("neighbour: behind the name's own winner", m, next, (uint8_t[]){3, 9, 5, WARM, 0}, 5, 14);
    feed(m, next, 9, 0, 0, 15);
    dsymem_froze(m, DSY_TCP, "d.site.com", WARM, 15);
    check_rank("neighbour: not what lost here or froze nearby", m, next, (uint8_t[]){3, 5, 0, 66, 7}, 5, 16);
    check_rank("neighbour: not after a day", m, "e.site.com", (uint8_t[]){0, 66, OOB, 1}, 4, 20 + DSYMEM_TTL_S);
    dsymem_free(m);
    users(0);
}

static void the_plain_hello_does_not_lead_on_neighbours(void) {
    struct dsy_mem *m = dsymem_new(0);
    feed(m, "won.org", 7, 1, 0, 10);
    feed(m, "won.org", 7, 1, 0, 10);
    feed(m, "a.site.com", 0, 1, 0, 10);
    check_rank("plain: a name next to an open one", m, "b.site.com", (uint8_t[]){7, 0, OOB}, 3, 11);
    feed(m, VIDEO, 0, 1, 0, 11);
    feed(m, VIDEO, 0, 1, 0, 11);
    check_rank("plain: on video nodes it leads", m, "rr2---sn-y.googlevideo.com", (uint8_t[]){0, WARM, ZEROS, CUT}, 4, 12);
    feed(m, VIDEO, 5, 1, 0, 12);
    check_rank("plain: there behind any strategy", m, "rr2---sn-y.googlevideo.com", (uint8_t[]){5, WARM, 0, ZEROS}, 4, 13);
    dsymem_free(m);
}

static void the_learner_and_quic_start_with_what_opened_a_neighbour(void) {
    struct dsy_mem *m = dsymem_new(0);
    uint8_t order[DSY_MEM_MAX];
    feed(m, "won.org", 7, 1, 0, 10);
    feed(m, "a.site.com", 5, 1, 0, 10);
    int n = dsymem_sweep(m, DSY_TCP, "b.site.com", DSY_MEM_MAX - 1, order, DSY_MEM_MAX, 11);
    check("neighbour sweep: every slot", TCP_SLOTS, n);
    check_mem("neighbour sweep: it, the plain hello, the common winner", ((uint8_t[]){5, 0, 7, OOB}), order, 4);
    feed(m, "b.site.com", 9, 1, 0, 11);
    dsymem_sweep(m, DSY_TCP, "b.site.com", DSY_MEM_MAX - 1, order, DSY_MEM_MAX, 11);
    check_mem("neighbour sweep: behind the name's own winner", ((uint8_t[]){9, 5, 0, 7}), order, 4);
    qfeed(m, "a.site.com", 4, 1, 10);
    dsymem_rank(m, DSY_QUIC, "b.site.com", order, DSY_MEM_MAX, 11);
    check_mem("neighbour quic: its own winners", ((uint8_t[]){4, 0, GOOGLE, 1}), order, 4);
    dsymem_free(m);
}

static void wins_on_video_nodes_say_nothing_about_other_sites(void) {
    struct dsy_mem *m = dsymem_new(0);
    feed(m, "rutracker.org", 5, 1, 0, 10);
    for (int i = 0; i < 20; i++) feed(m, VIDEO, ZEROS, 1, 0, 10);
    check_rank("video wins: a new site starts with what opens sites", m, "static.cdninstagram.com", (uint8_t[]){5, 0, OOB, 1}, 4, 11);
    for (int i = 0; i < 9; i++) feed(m, VIDEO, 5, 0, 0, 11);
    check_rank("video losses: nor do they", m, "static.cdninstagram.com", (uint8_t[]){5, 0, OOB, 1}, 4, 12);
    for (int i = 0; i < 3; i++) qfeed(m, VIDEO, 4, 1, 10);
    uint8_t order[DSY_MEM_MAX];
    dsymem_rank(m, DSY_QUIC, "www.youtube.com", order, DSY_MEM_MAX, 11);
    check("video wins: quic counts them as before", 4, order[0]);
    dsymem_free(m);
}

static void the_warm_up_that_won_on_one_node_leads_on_the_next(void) {
    struct dsy_mem *m = dsymem_new(0);
    uint8_t v[DSY_MEM_MAX];
    feed(m, VIDEO, WARM, 1, 0, 10);
    dsymem_rank(m, DSY_TCP, "rr2---sn-y.googlevideo.com", v, DSY_MEM_MAX, 11);
    check_mem("the next node: the warm-up, then the cuts", ((uint8_t[]){WARM, ZEROS, CUT, 0, OOB}), v, 5);
    dsymem_clear(m);
    feed(m, "rutracker.org", OOB, 1, 0, 10);
    dsymem_rank(m, DSY_TCP, VIDEO, v, DSY_MEM_MAX, 11);
    check_mem("a win on another site does not go first", ((uint8_t[]){ZEROS, WARM, CUT, OOB, 0}), v, 5);
    dsymem_free(m);
}

static void what_opened_one_video_node_leads_on_the_next(void) {
    struct dsy_mem *m = dsymem_new(0);
    static const char next[] = "rr2---sn-y.googlevideo.com";
    feed(m, "rutracker.org", 7, 1, 0, 10);
    feed(m, VIDEO, 5, 1, 0, 10);
    check_rank("next node: the winner, the warm-up, the cuts, what won on other sites", m, next,
               (uint8_t[]){5, WARM, ZEROS, CUT, 7, 0}, 6, 11);
    feed(m, "rr3---sn-z.googlevideo.com", 9, 1, 0, 12);
    feed(m, "rr3---sn-z.googlevideo.com", 9, 1, 0, 13);
    check_rank("next node: two winners, the better one first", m, next, (uint8_t[]){9, WARM, 5, ZEROS, CUT}, 5, 14);
    feed(m, next, 9, 0, 0, 15);
    check_rank("next node: what lost here does not lead", m, next, (uint8_t[]){5, WARM, ZEROS, CUT}, 4, 16);
    dsymem_froze(m, DSY_TCP, "rr4---sn-w.googlevideo.com", 5, 17);
    check_rank("next node: what froze nearby does not lead", m, next, (uint8_t[]){ZEROS, WARM, CUT, 7, 0}, 5, 18);
    dsymem_clear(m);
    feed(m, VIDEO, 5, 1, 0, 10);
    check_rank("next node: a win of two days ago does not lead", m, next, (uint8_t[]){ZEROS, WARM, CUT, 0}, 4, 10 + 2 * DSYMEM_TTL_S);
    dsymem_free(m);
}

static void a_win_that_no_longer_holds_here_does_not_lead(void) {
    struct dsy_mem *m = dsymem_new(0);
    feed(m, VIDEO, 5, 1, 0, 10);
    feed(m, VIDEO, 5, 0, 0, 11);
    check_rank("lost here after a win: the bundled ones first", m, VIDEO, (uint8_t[]){ZEROS, WARM, CUT, 0, OOB}, 5, 12);
    check_rank("lost here after a win: the next node still starts with it", m, "rr2---sn-y.googlevideo.com",
               (uint8_t[]){5, WARM, ZEROS, CUT}, 4, 12);
    dsymem_free(m);
}

static void own_strategies_keep_their_places_on_video_nodes(void) {
    users(1);
    struct dsy_mem *m = dsymem_new(0);
    feed(m, "rr3---sn-z.googlevideo.com", 5, 1, 0, 10);
    feed(m, VIDEO, 0, 0, 0, 10);
    check_rank("video: what opened a node goes before an untried own one", m, VIDEO, (uint8_t[]){5, WARM, 66, OOB}, 4, 11);
    uint8_t key[DSY_USER_MAX];
    memset(key, DSY_ORDER_BELOW, sizeof key);
    dsymem_set_order(m, key);
    feed(m, "rr3---sn-z.googlevideo.com", 66, 1, 0, 12);
    check_rank("video: one placed below stays there after a win on another node", m, "rr4---sn-w.googlevideo.com",
               (uint8_t[]){5, WARM, ZEROS, CUT, 0, OOB}, 6, 13);
    dsymem_free(m);
    users(0);
}

static void a_frozen_win_is_no_longer_learned(void) {
    struct dsy_mem *m = dsymem_new(0);
    uint8_t v[DSY_MEM_MAX];
    feed(m, "a.x.com", 0, 1, 30, 1000);
    check("plain is learned", 0, learned_id(m, "a.x.com", 1001));
    dsymem_froze(m, DSY_TCP, "A.x.com", 0, 1002);
    check("nothing is learned", -1, learned_id(m, "a.x.com", 1003));
    int n = dsymem_rank(m, DSY_TCP, "a.x.com", v, DSY_MEM_MAX, 1003);
    check("the flow tries it last", n - 1, place_of(v, n, 0));
    feed(m, "a.x.com", 7, 0, 0, 1003);
    n = dsymem_rank(m, DSY_TCP, "a.x.com", v, DSY_MEM_MAX, 1003);
    check("but before one that never opened", n - 2, place_of(v, n, 0));
    n = dsymem_sweep(m, DSY_TCP, "a.x.com", DSY_MEM_MAX - 1, v, DSY_MEM_MAX, 1003);
    check("the learner does not try it", -1, place_of(v, n, 0));
    check("the learner tries all the rest", TCP_SLOTS - 1, n);
    dsymem_record_learn(m, DSY_TCP, "a.x.com", 0, 1, 30, "ok", 1004, 0);
    feed(m, "a.x.com", 0, 1, 30, 1004);
    check("a first answer does not bring it back", -1, learned_id(m, "a.x.com", 1005));
    feed(m, "a.x.com", 4, 1, 30, 1006);
    check("another one is learned", 4, learned_id(m, "a.x.com", 1007));
    check("quic is not touched", 0, dsymem_rank(m, DSY_QUIC, "a.x.com", v, DSY_MEM_MAX, 1007) ? v[0] : -1);
    dsymem_free(m);
}

static void a_freeze_warns_the_neighbours(void) {
    struct dsy_mem *m = dsymem_new(0);
    uint8_t v[DSY_MEM_MAX];
    feed(m, "won.x.com", 0, 1, 30, 1000);
    dsymem_froze(m, DSY_TCP, "a.x.com", 0, 1000);
    int n = dsymem_sweep(m, DSY_TCP, "b.x.com", DSY_MEM_MAX - 1, v, DSY_MEM_MAX, 1001);
    check("the learner tries it last for a neighbour", TCP_SLOTS - 1, place_of(v, n, 0));
    n = dsymem_rank(m, DSY_TCP, "b.x.com", v, DSY_MEM_MAX, 1001);
    check("so does a flow", TCP_SLOTS - 1, place_of(v, n, 0));
    check("a neighbour that won with it keeps it", 0, learned_id(m, "won.x.com", 1001));
    dsymem_rank(m, DSY_TCP, "won.x.com", v, DSY_MEM_MAX, 1001);
    check("and has it first", 0, v[0]);
    dsymem_rank(m, DSY_TCP, "b.y.com", v, DSY_MEM_MAX, 1001);
    check("another domain starts with it", 0, v[0]);
    feed(m, "b.x.com", 0, 1, 30, 1002);
    check("a neighbour may still win with it", 0, learned_id(m, "b.x.com", 1003));
    dsymem_free(m);
}

static void a_freeze_is_forgiven_after_a_day(void) {
    struct dsy_mem *m = dsymem_new(0);
    uint8_t v[DSY_MEM_MAX];
    double w = 0;
    for (int i = 0; i < 100; i++) feed(m, "a.x.com", 0, 1, 30, 1000);
    dsymem_froze(m, DSY_TCP, "a.x.com", 0, 1000);
    feed(m, "a.x.com", 7, 0, 0, 1000 + DSYMEM_TTL_S);
    feed(m, "a.x.com", 0, 1, 30, 1000 + DSYMEM_TTL_S);
    int n = dsymem_sweep(m, DSY_TCP, "a.x.com", DSY_MEM_MAX - 1, v, DSY_MEM_MAX, 1000 + DSYMEM_TTL_S);
    check("within the day it is not tried", -1, place_of(v, n, 0));
    n = dsymem_sweep(m, DSY_TCP, "a.x.com", DSY_MEM_MAX - 1, v, DSY_MEM_MAX, 1001 + DSYMEM_TTL_S);
    check("after the day the learner starts with it", 0, place_of(v, n, 0));
    n = dsymem_rank(m, DSY_TCP, "a.x.com", v, DSY_MEM_MAX, 1001 + DSYMEM_TTL_S);
    check("and so does a flow", 0, place_of(v, n, 0));
    dsymem_peek(m, DSY_TCP, "a.x.com", 0, &w, 1001 + DSYMEM_TTL_S);
    check("its old losses are gone", 1, w >= 0.5);
    feed(m, "a.x.com", 0, 1, 30, 1001 + DSYMEM_TTL_S);
    check("and it may win again", 0, learned_id(m, "a.x.com", 1002 + DSYMEM_TTL_S));
    dsymem_free(m);
}

static void neighbours_are_warned_for_a_day(void) {
    struct dsy_mem *m = dsymem_new(0);
    uint8_t v[DSY_MEM_MAX];
    dsymem_froze(m, DSY_TCP, "a.x.com", 0, 1000);
    int n = dsymem_sweep(m, DSY_TCP, "c.x.com", DSY_MEM_MAX - 1, v, DSY_MEM_MAX, 1000 + DSYMEM_TTL_S);
    check("within the day it is last", TCP_SLOTS - 1, place_of(v, n, 0));
    feed(m, "b.x.com", 4, 1, 30, 1000 + DSYMEM_TTL_S);
    n = dsymem_sweep(m, DSY_TCP, "c.x.com", DSY_MEM_MAX - 1, v, DSY_MEM_MAX, 1001 + DSYMEM_TTL_S);
    check("after the day it follows what opened a neighbour", 1, place_of(v, n, 0));
    dsymem_free(m);
}

static void a_name_where_everything_freezes_is_left_alone(void) {
    struct dsy_mem *m = dsymem_new(0);
    uint8_t v[DSY_MEM_MAX];
    for (int id = 0; id < DSYMEM_FROZEN_MAX - 1; id++) dsymem_froze(m, DSY_TCP, "a.x.com", (uint8_t)id, 1000);
    check("four frozen: the learner goes on", TCP_SLOTS - 4, dsymem_sweep(m, DSY_TCP, "a.x.com", DSY_MEM_MAX - 1, v, DSY_MEM_MAX, 1001));
    dsymem_froze(m, DSY_TCP, "a.x.com", 9, 1000);
    check("five frozen: it stops", 0, dsymem_sweep(m, DSY_TCP, "a.x.com", DSY_MEM_MAX - 1, v, DSY_MEM_MAX, 1001));
    check("a flow still has them all", TCP_SLOTS, dsymem_rank(m, DSY_TCP, "a.x.com", v, DSY_MEM_MAX, 1001));
    feed(m, "a.x.com", 12, 1, 30, 1000);
    feed(m, "a.x.com", 13, 0, 30, 1000);
    check("what has worked there is still tried", 1, dsymem_sweep(m, DSY_TCP, "a.x.com", DSY_MEM_MAX - 1, v, DSY_MEM_MAX, 1001));
    check("and nothing else", 12, v[0]);
    dsymem_free(m);
}

static void a_freeze_shows_as_one_loss(void) {
    struct dsy_mem *m = dsymem_new(0);
    struct dsy_top t;
    for (int i = 0; i < 9; i++) feed(m, "a.x.com", 0, 1, 30, 1000);
    dsymem_froze(m, DSY_TCP, "a.x.com", 0, 1000);
    dsymem_top(m, DSY_TCP, "a.x.com", &t, 1001);
    check("no wins", 0, (long)t.wins);
    check("one loss", 1, (long)t.losses);
    dsymem_free(m);
}

static void a_freeze_is_saved(void) {
    tmp_path();
    struct dsy_mem *m = dsymem_new(0), *r = dsymem_new(0);
    uint8_t v[DSY_MEM_MAX];
    feed(m, "a.x.com", 4, 1, 30, 1000);
    dsymem_froze(m, DSY_TCP, "a.x.com", 0, 1000);
    check("saved unforced", 0, dsymem_save_due(m, tpath, 0, 1001, 0));
    check("loaded", 0, dsymem_load(r, tpath, 1002));
    int n = dsymem_sweep(r, DSY_TCP, "a.x.com", DSY_MEM_MAX - 1, v, DSY_MEM_MAX, 1003);
    check("still not tried", -1, place_of(v, n, 0));
    check("the winner next to it is kept", 4, learned_id(r, "a.x.com", 1003));
    dsymem_free(m);
    dsymem_free(r);
    unlink(tpath);
}

static void a_name_that_froze_is_known_for_a_day(void) {
    struct dsy_mem *m = dsymem_new(0);
    feed(m, "a.x.com", 0, 1, 30, 1000);
    check("any_frozen: a win is no freeze", 0, dsymem_any_frozen(m, DSY_TCP, "a.x.com", 1000));
    dsymem_froze(m, DSY_TCP, "a.x.com", 0, 1000);
    check("any_frozen: a freeze is", 1, dsymem_any_frozen(m, DSY_TCP, "A.x.com", 1001));
    dsymem_record_learn(m, DSY_TCP, "a.x.com", 4, 1, 30, "ok", 50000, 0);
    check("any_frozen: another strategy is learned", 4, learned_id(m, "a.x.com", 50001));
    check("any_frozen: that does not lift it", 1, dsymem_any_frozen(m, DSY_TCP, "a.x.com", 50001));
    feed(m, "b.x.com", 4, 1, 30, 1000);
    check("any_frozen: a neighbour is not", 0, dsymem_any_frozen(m, DSY_TCP, "b.x.com", 1001));
    check("any_frozen: nor QUIC of the name", 0, dsymem_any_frozen(m, DSY_QUIC, "a.x.com", 1001));
    check("any_frozen: at 24 h still", 1, dsymem_any_frozen(m, DSY_TCP, "a.x.com", 1000 + 86400));
    check("any_frozen: a second later no more", 0, dsymem_any_frozen(m, DSY_TCP, "a.x.com", 1000 + 86401));
    dsymem_free(m);
}

static void the_told_answer_is_kept_in_memory_only(void) {
    tmp_path();
    struct dsy_mem *m = dsymem_new(0), *r = dsymem_new(0);
    dsymem_tell_yields(m, "a.x.com", true);
    check("told: a name without a QUIC entry keeps nothing", 0, dsymem_told_yields(m, "a.x.com"));
    dsymem_record(m, DSY_QUIC, "a.x.com", 0, 0, 0, "silent", 1000);
    check("told: nothing at first", 0, dsymem_told_yields(m, "a.x.com"));
    dsymem_tell_yields(m, "A.x.com", true);
    check("told: yes", 1, dsymem_told_yields(m, "a.x.com"));
    check("saved", 0, dsymem_save_due(m, tpath, 0, 1001, 1));
    check("loaded", 0, dsymem_load(r, tpath, 1002));
    check("told: not in the file", 0, dsymem_told_yields(r, "a.x.com"));
    dsymem_tell_yields(m, "a.x.com", false);
    check("told: no", 0, dsymem_told_yields(m, "a.x.com"));
    dsymem_free(m);
    dsymem_free(r);
    unlink(tpath);
}

static void a_token_change_forgets_what_was_told(void) {
    struct dsy_mem *m = dsymem_new(0);
    dsymem_epoch_token(m, "A");
    dsymem_record(m, DSY_QUIC, "a.x.com", 0, 0, 0, "silent", 1000);
    dsymem_tell_yields(m, "a.x.com", true);
    dsymem_epoch_token(m, "A");
    check("told: the same token keeps it", 1, dsymem_told_yields(m, "a.x.com"));
    dsymem_epoch_token(m, "B");
    dsymem_epoch_token(m, "A");
    check("told: a token that went and came back does not", 0, dsymem_told_yields(m, "a.x.com"));
    dsymem_free(m);
}

static void told_names_are_walked_in_portions(void) {
    struct dsy_mem *m = dsymem_new(0);
    struct dsy_top t[8];
    char name[16];
    size_t at = 0;
    dsymem_epoch_token(m, "A");
    feed(m, "q0.test", 0, 0, 0, 1000);
    for (int i = 0; i < 5; i++) {
        snprintf(name, sizeof name, "q%d.test", i);
        dsymem_record(m, DSY_QUIC, name, 0, 0, 0, "silent", 1000);
    }
    check("walk: no name was told yet", 0, (long)dsymem_told_rows(m, &at, t, 8, 1001));
    dsymem_tell_yields(m, "q0.test", true);
    dsymem_tell_yields(m, "q1.test", false);
    dsymem_tell_yields(m, "q3.test", true);
    dsymem_tell_yields(m, "q4.test", false);
    at = 0;
    check("walk: two at a time", 2, (long)dsymem_told_rows(m, &at, t, 2, 1001));
    check_str("walk: the first", "q0.test", t[0].host);
    check("walk: its QUIC row", DSY_QUIC, t[0].proto);
    check_str("walk: a name told no counts too", "q1.test", t[1].host);
    check("walk: the place is kept in the middle", 1, at != 0);
    check("walk: the next two", 2, (long)dsymem_told_rows(m, &at, t, 2, 1001));
    check_str("walk: past the one never told", "q3.test", t[0].host);
    check_str("walk: to the last", "q4.test", t[1].host);
    check("walk: and starts again after the last", 0, (long)at);
    check("walk: from the first", 2, (long)dsymem_told_rows(m, &at, t, 2, 1001));
    check_str("walk: which is", "q0.test", t[0].host);
    at = 100;
    check("walk: a place past the end has no row", 0, (long)dsymem_told_rows(m, &at, t, 2, 1001));
    check("walk: and starts again", 0, (long)at);
    at = 0;
    check("walk: a forgotten name has no row", 0, (long)dsymem_told_rows(m, &at, t, 8, 1000 + 86401));
    dsymem_epoch_token(m, "B");
    dsymem_epoch_token(m, "A");
    at = 0;
    check("walk: a token change forgets who was told", 0, (long)dsymem_told_rows(m, &at, t, 8, 1001));
    dsymem_free(m);
}

static void a_row_tells_when_the_name_was_last_touched(void) {
    struct dsy_mem *m = dsymem_new(0);
    struct dsy_top t;
    for (int i = 0; i < 3; i++) feed(m, "a.x.com", 3, 1, 30, 1000 + (uint64_t)i * 72000);
    check("seen: the row is there", 1, dsymem_top(m, DSY_TCP, "a.x.com", &t, 145000));
    check("seen: a reuse moves it", 145000, (long)t.seen);
    feed(m, "a.x.com", 3, 0, 0, 148601);
    check("seen: the row stays", 1, dsymem_top(m, DSY_TCP, "a.x.com", &t, 148601));
    check("seen: with its three wins", 3, (long)t.wins);
    check("seen: a loss moves it", 148601, (long)t.seen);
    check("seen: at is still the first win", 1000, (long)t.at);
    check("seen: a name with no entry", 0, dsymem_top(m, DSY_TCP, "new.x.com", &t, 5000));
    check("seen: is seen now", 5000, (long)t.seen);
    dsymem_free(m);
}

static void a_frozen_pin_is_remembered_for_a_day(void) {
    struct dsy_mem *m = dsymem_new(0);
    check("pin_froze: not at first", 0, dsymem_pin_frozen(m, "a.x.com", 4, 1000));
    dsymem_pin_froze(m, "A.x.com", 4, 1000);
    check("pin_froze: the slot that froze", 1, dsymem_pin_frozen(m, "a.x.com", 4, 1000));
    check("pin_froze: another slot counts afresh", 0, dsymem_pin_frozen(m, "a.x.com", 5, 1000));
    check("pin_froze: a neighbour is not touched", 0, dsymem_pin_frozen(m, "b.x.com", 4, 1000));
    check("pin_froze: at 24 h still", 1, dsymem_pin_frozen(m, "a.x.com", 4, 1000 + 86400));
    check("pin_froze: a second later no more", 0, dsymem_pin_frozen(m, "a.x.com", 4, 1000 + 86401));
    dsymem_pin_froze(m, "a.x.com", 0, 2000);
    check("pin_froze: the plain hello can freeze", 1, dsymem_pin_frozen(m, "a.x.com", 0, 2001));
    dsymem_clear(m);
    check("pin_froze: a clear forgets it", 0, dsymem_pin_frozen(m, "a.x.com", 0, 2001));
    dsymem_epoch_token(m, "A");
    dsymem_pin_froze(m, "a.x.com", 4, 3000);
    dsymem_epoch_token(m, "A");
    check("pin_froze: the same token keeps it", 1, dsymem_pin_frozen(m, "a.x.com", 4, 3001));
    dsymem_epoch_token(m, "B");
    dsymem_epoch_token(m, "A");
    check("pin_froze: a token that went and came back does not", 0, dsymem_pin_frozen(m, "a.x.com", 4, 3001));
    dsymem_free(m);
}

static void a_frozen_pin_leaves_the_memory_alone(void) {
    tmp_path();
    struct dsy_mem *m = dsymem_new(0), *r = dsymem_new(0);
    struct dsy_top t;
    dsymem_pin_froze(m, "new.x.com", 4, 1000);
    check("pin_memory: a name with no results is no key", 0, (long)dsymem_keys(m, 1001));
    check("pin_memory: nor a row", 0, (long)dsymem_recent(m, &t, 1, 1001));
    check("pin_memory: nor a change", 0, (long)dsymem_take_changed(m, &t, 1, 1001));
    feed(m, "a.x.com", 4, 1, 30, 1000);
    dsymem_take_changed(m, &t, 1, 1001);
    dsymem_pin_froze(m, "a.x.com", 4, 1500);
    check("pin_memory: a learned strategy stays learned", 4, learned_id(m, "a.x.com", 1501));
    check("pin_memory: no freeze of its own", 0, dsymem_any_frozen(m, DSY_TCP, "a.x.com", 1501));
    dsymem_top(m, DSY_TCP, "a.x.com", &t, 1501);
    check("pin_memory: one win, no loss, not touched", 1, t.wins == 1 && t.losses == 0 && t.seen == 1000);
    check("pin_memory: no change to tell", 0, (long)dsymem_take_changed(m, &t, 1, 1501));
    check("pin_memory: saved", 0, dsymem_save_due(m, tpath, 0, 1501, 1));
    check("pin_memory: loaded", 0, dsymem_load(r, tpath, 1502));
    check("pin_memory: the file holds a host, its parent and the global", 3, (long)dsymem_count(r));
    check("pin_memory: and no frozen pin", 0, dsymem_pin_frozen(r, "a.x.com", 4, 1502));
    dsymem_free(m);
    dsymem_free(r);
    unlink(tpath);
}

static void a_frozen_pin_outlives_the_results_of_the_name(void) {
    tmp_path();
    struct dsy_mem *m = dsymem_new(3);
    feed(m, "a.x.com", 4, 1, 30, 1000);
    dsymem_pin_froze(m, "a.x.com", 5, 80000);
    check("pin_kept: saved a day after the win", 0, dsymem_save_due(m, tpath, 0, 1000 + 86401, 1));
    check("pin_kept: the win is gone", -1, learned_id(m, "a.x.com", 1000 + 86401));
    check("pin_kept: the freeze is not", 1, dsymem_pin_frozen(m, "a.x.com", 5, 1000 + 86401));
    check("pin_kept: saved a day after the freeze", 0, dsymem_save_due(m, tpath, 0, 80000 + 86401, 1));
    check("pin_kept: the entry is gone", 0, (long)dsymem_count(m));
    feed(m, "a.x.com", 4, 1, 30, 200000);
    dsymem_pin_froze(m, "a.x.com", 5, 201000);
    check("pin_kept: the memory is full", 3, (long)dsymem_count(m));
    dsymem_pin_froze(m, "b.y.com", 6, 202000);
    check("pin_kept: another name gets a place", 1, dsymem_pin_frozen(m, "b.y.com", 6, 202001));
    check("pin_kept: not that of the fresh freeze", 1, dsymem_pin_frozen(m, "a.x.com", 5, 202001));
    dsymem_free(m);
    unlink(tpath);
}

static int row_at(const struct dsy_top *t, size_t n, const char *host, int proto) {
    for (size_t i = 0; i < n; i++)
        if (t[i].proto == proto && strcmp(t[i].host, host) == 0) return (int)i;
    return -1;
}

static void every_row_is_listed_at_once(void) {
    struct dsy_mem *m = dsymem_new(256);
    dsymem_epoch_token(m, "r1");
    char sni[64];
    for (int i = 0; i < 100; i++) {
        snprintf(sni, sizeof sni, "n%d.test", i);
        feed(m, sni, 1 + i % 45, 1, 0, 1000 + (uint64_t)i);
    }
    qfeed(m, "n7.test", 3, 1, 2000);
    static struct dsy_top t[256];
    size_t n = dsymem_all(m, t, 256, 2000);
    check("all: a hundred names and one more over QUIC", 101, (long)n);
    check("all: as many as the count says", (long)dsymem_keys(m, 2000), (long)n);
    int at = row_at(t, n, "n0.test", DSY_TCP);
    check("all: the oldest name is there", 1, at >= 0 && t[at].id == 1 && t[at].wins == 1 && t[at].seen == 1000);
    at = row_at(t, n, "n7.test", DSY_QUIC);
    check("all: the QUIC row is there", 1, at >= 0 && t[at].id == 3);
    check("all: no more than asked", 5, (long)dsymem_all(m, t, 5, 2000));
    check("all: the forgotten are left out", 1, (long)dsymem_all(m, t, 256, 1100 + DSYMEM_TTL_S));
    dsymem_epoch_token(m, "r2");
    check("all: another route is left out", 0, (long)dsymem_all(m, t, 256, 2000));
    dsymem_free(m);
}

static void a_forgotten_name_leaves_only_itself(void) {
    struct dsy_mem *m = dsymem_new(8);
    dsymem_epoch_token(m, "r1");
    feed(m, "a.test", 5, 1, 0, 100);
    qfeed(m, "a.test", 3, 1, 101);
    feed(m, "b.test", 6, 1, 0, 102);
    feed(m, "last.test", 7, 1, 0, 103);
    size_t before = dsymem_count(m);
    check("forget: a name never seen", 0, dsymem_forget(m, DSY_TCP, "c.test"));
    check("forget: nothing left for it", (long)before, (long)dsymem_count(m));
    check("forget: a.test over TCP, in any case", 1, dsymem_forget(m, DSY_TCP, "A.test"));
    check("forget: one entry less", (long)before - 1, (long)dsymem_count(m));
    check("forget: not twice", 0, dsymem_forget(m, DSY_TCP, "a.test"));
    uint8_t id = 0;
    check("forget: a.test is not learned", 0, dsymem_learned(m, DSY_TCP, "a.test", 110, &id));
    check("forget: its QUIC side stays", 1, dsymem_learned(m, DSY_QUIC, "a.test", 110, &id) && id == 3);
    check("forget: b.test stays", 1, dsymem_learned(m, DSY_TCP, "b.test", 110, &id) && id == 6);
    check("forget: the last one stays", 1, dsymem_learned(m, DSY_TCP, "last.test", 110, &id) && id == 7);
    check("forget: the last one goes too", 1, dsymem_forget(m, DSY_TCP, "last.test"));
    check("forget: and is gone", 0, dsymem_learned(m, DSY_TCP, "last.test", 110, &id));
    feed(m, "a.test", 9, 1, 0, 120);
    check("forget: a.test is learned afresh", 1, dsymem_learned(m, DSY_TCP, "a.test", 121, &id) && id == 9);
    struct dsy_top t;
    check("forget: with no old counts", 1, dsymem_top(m, DSY_TCP, "a.test", &t, 121) == 1 && t.wins == 1 && t.losses == 0);
    dsymem_free(m);
}

static void a_forget_lifts_the_freeze_of_the_name(void) {
    struct dsy_mem *m = dsymem_new(0);
    uint8_t v[DSY_MEM_MAX];
    int n = dsymem_rank(m, DSY_TCP, "a.x.com", v, DSY_MEM_MAX, 1000);
    int was = place_of(v, n, 5);
    dsymem_froze(m, DSY_TCP, "a.x.com", 5, 1000);
    dsymem_froze(m, DSY_TCP, "b.x.com", 6, 1000);
    n = dsymem_rank(m, DSY_TCP, "a.x.com", v, DSY_MEM_MAX, 1001);
    check("forget_freeze: it goes back while it is frozen", 1, place_of(v, n, 5) > was);
    int neighbour = place_of(v, n, 6);
    check("forget_freeze: forgotten", 1, dsymem_forget(m, DSY_TCP, "a.x.com"));
    n = dsymem_rank(m, DSY_TCP, "a.x.com", v, DSY_MEM_MAX, 1001);
    check("forget_freeze: it has its place again", was, place_of(v, n, 5));
    check("forget_freeze: what froze next door still warns", 1, place_of(v, n, 6) >= neighbour);
    dsymem_free(m);
}

static void a_full_memory_takes_a_new_name_after_a_forget(void) {
    struct dsy_mem *m = dsymem_new(4);
    dsymem_epoch_token(m, "r1");
    feed(m, "a.test", 5, 1, 0, 100);
    feed(m, "b.test", 5, 1, 0, 101);
    feed(m, "c.test", 5, 1, 0, 102);
    uint8_t id;
    check("forget_full: b goes", 1, dsymem_forget(m, DSY_TCP, "b.test"));
    feed(m, "d.test", 5, 1, 0, 103);
    check("forget_full: a, c and d are all there", 3,
          dsymem_learned(m, DSY_TCP, "a.test", 104, &id) + dsymem_learned(m, DSY_TCP, "c.test", 104, &id) +
              dsymem_learned(m, DSY_TCP, "d.test", 104, &id));
    feed(m, "e.test", 5, 1, 0, 105);
    check("forget_full: the oldest gives way", 0, dsymem_learned(m, DSY_TCP, "a.test", 106, &id));
    check("forget_full: the rest stays", 3,
          dsymem_learned(m, DSY_TCP, "c.test", 106, &id) + dsymem_learned(m, DSY_TCP, "d.test", 106, &id) +
              dsymem_learned(m, DSY_TCP, "e.test", 106, &id));
    dsymem_free(m);
}

static void a_forget_is_saved(void) {
    char path[] = "/tmp/dsyforget.XXXXXX";
    int fd = mkstemp(path);
    close(fd);
    struct dsy_mem *m = dsymem_new(8);
    dsymem_epoch_token(m, "r1");
    feed(m, "a.test", 5, 1, 0, 100);
    feed(m, "b.test", 6, 1, 0, 100);
    check("forget_saved: saved first", 0, dsymem_save_due(m, path, 1000, 110, 0));
    dsymem_forget(m, DSY_TCP, "a.test");
    check("forget_saved: saved when due", 0, dsymem_save_due(m, path, 9000, 111, 0));
    struct dsy_mem *r = dsymem_new(8);
    dsymem_load(r, path, 112);
    uint8_t id;
    check("forget_saved: a is not in the file", 0, dsymem_learned(r, DSY_TCP, "a.test", 112, &id));
    check("forget_saved: b is", 1, dsymem_learned(r, DSY_TCP, "b.test", 112, &id));
    dsymem_free(r);
    dsymem_free(m);
    unlink(path);
}

int main(void) {
    first_qualifying_level_wins();
    host_gate_level_via_peek();
    unknown_half_in_id_order();
    ewma_latency();
    epoch_hides_old();
    bounded_by_max_entries();
    eviction_keeps_the_global_entries();
    eviction_takes_an_old_routes_global();
    eviction_takes_a_one_letter_host();
    apex_has_no_parent_key();
    first_latency_zero_reseeds();
    roundtrip_preserves_rank_ewma_epoch_hosts();
    truncated_loads_empty();
    garbage_loads_empty();
    bad_magic_loads_empty();
    good_file_loads_control();
    stale_crc_rejected();
    bad_field_rejected();
    loader_rejections();
    failed_write_preserves_file();
    ttl_drops_stale();
    throttle_and_force();
    clear_empties_and_saves();
    clear_keeps_probe_slots();
    epoch_same_token_keeps_memory();
    epoch_new_token_bumps();
    token_persisted_across_load();
    switched_persisted();
    old_version_file_loads_empty();
    header_lists_every_silver_and_user_ident();
    same_idents_keep_every_row();
    swapped_user_rows_follow_their_ident();
    a_vanished_ident_drops_its_rows();
    a_changed_silver_ident_drops_its_row();
    a_row_of_an_unnamed_slot_is_dropped();
    a_file_of_sixty_two_built_ins_moves_its_user_row_past_silver_18();
    two_rows_of_one_ident_rejected();
    quic_rows_follow_their_ident();
    the_row_of_the_64th_file_follows_it();
    a_v3_file_loads_empty_and_is_rewritten_as_v5();
    every_record_marks_pending();
    recent_lists_newest_oldest_first();
    non_hostname_not_listed();
    boot_clock_load_is_not_rewritten();
    load_that_drops_or_misses_is_saved();
    token_return_revives_and_persists();
    keys_counts_current_names();
    token_bar_does_not_fake_a_host();
    clean_tick_not_blocked_by_a_save();
    record_keeps_the_host_it_just_added();
    save_drops_expired_entries();
    expired_entries_do_not_rank();
    save_keeps_what_follows_a_clock_correction();
    expired_hosts_are_not_listed();
    quic_and_tcp_keys_are_separate();
    quic_untried_ids_lead_a_hosts_losses();
    tcp_untried_ids_lead_a_hosts_losses();
    every_id_tried_orders_losses_by_host_score();
    expired_host_losses_rank_as_unknown();
    host_winner_with_losses_stays_in_the_first_tier();
    quic_probe_slots_are_their_own();
    closed_when_every_quic_id_failed();
    name_closes_after_every_quic_id_failed();
    closed_expires_by_real_clock();
    host_without_win_is_listed_with_losses();
    closed_quic_host_is_listed_closed();
    connect_failure_does_not_demote_id0_elsewhere();
    a_closing_host_leaves_id0_first_for_the_next();
    a_never_won_loss_stays_on_its_host();
    a_won_hosts_loss_reaches_global();
    an_expired_win_does_not_share_losses();
    an_expired_closed_host_starts_afresh();
    an_expired_win_does_not_revive();
    an_expired_parent_forgets_its_hosts();
    a_live_entry_keeps_accumulating();
    longest_quic_key_fits();
    learned_is_the_last_verdict_win();
    learned_ignores_seed_reason_and_expired_entries();
    learned_picks_best_score_lower_id_on_tie();
    sweep_of_a_new_name_starts_with_plain_then_rank();
    sweep_one_live_loss_keeps_last_loser_first();
    sweep_two_live_losses_send_the_id_to_lost_tier();
    live_win_resets_the_loser_run();
    sweep_skips_plain_first_when_the_host_lost_it_and_never_won();
    sweep_keeps_losers_last_not_excluded();
    sweep_quic_has_26_ids();
    learn_records_leave_last_loser_alone();
    last_loser_not_saved();
    clear_and_afresh_forget_last_loser();
    fb_silent_closes_until_a_win_epoch_or_clear();
    fb_silent_is_not_saved();
    fb_silent_never_evicts();
    top_of_one_host_matches_the_listing();
    fb_silent_name_is_listed_closed();
    untried_user_slot_goes_before_global_winners();
    name_that_has_a_winner_keeps_it_first();
    user_slot_with_any_result_is_ranked_by_score();
    a_skipped_user_slot_no_longer_leads();
    a_user_slot_unfit_five_times_in_a_row_no_longer_leads();
    a_quic_strategy_that_never_plays_keeps_no_name_open();
    own_leads_until_a_result_or_a_skip();
    a_user_slot_is_untried_again_when_its_results_are_gone();
    won_counts_a_win_that_no_longer_leads();
    own_stats_name_the_32_latest();
    expired_and_other_route_entries_do_not_count();
    parent_and_global_keys_do_not_count();
    a_name_that_is_no_host_name_counts_unnamed();
    own_stats_are_due_after_a_change_or_ten_minutes();
    the_name_test_of_the_video_hosts();
    a_video_name_starts_with_what_opens_video_nodes();
    other_names_keep_the_warm_up_last();
    wins_on_video_names_do_not_bring_the_warm_up_to_others();
    a_learned_video_name_keeps_its_winner_first();
    a_weaker_win_of_the_warm_up_is_not_lifted();
    the_warm_up_goes_before_untried_user_slots();
    an_order_puts_own_strategies_above_and_below_the_built_ins();
    a_placed_strategy_keeps_its_place_after_results_elsewhere();
    what_is_known_of_a_name_wins_over_the_order();
    what_opened_a_neighbour_wins_over_the_order();
    what_opened_one_name_leads_on_its_neighbours();
    the_plain_hello_does_not_lead_on_neighbours();
    the_learner_and_quic_start_with_what_opened_a_neighbour();
    wins_on_video_nodes_say_nothing_about_other_sites();
    the_warm_up_follows_the_own_ones_above();
    the_learner_sweeps_in_the_same_order();
    own_quic_strategies_take_the_same_order();
    an_own_strategy_below_never_plays_before_the_fallback();
    a_lost_or_frozen_warm_up_keeps_its_place();
    a_video_name_moves_past_the_cuts_that_lost();
    what_opened_the_site_leads_over_what_opens_many_others();
    the_warm_up_that_won_on_one_node_leads_on_the_next();
    what_opened_one_video_node_leads_on_the_next();
    a_win_that_no_longer_holds_here_does_not_lead();
    own_strategies_keep_their_places_on_video_nodes();
    a_frozen_win_is_no_longer_learned();
    a_freeze_warns_the_neighbours();
    a_freeze_is_forgiven_after_a_day();
    neighbours_are_warned_for_a_day();
    a_name_where_everything_freezes_is_left_alone();
    a_freeze_shows_as_one_loss();
    a_freeze_is_saved();
    a_name_that_froze_is_known_for_a_day();
    the_told_answer_is_kept_in_memory_only();
    a_token_change_forgets_what_was_told();
    told_names_are_walked_in_portions();
    a_row_tells_when_the_name_was_last_touched();
    a_frozen_pin_is_remembered_for_a_day();
    a_frozen_pin_leaves_the_memory_alone();
    a_frozen_pin_outlives_the_results_of_the_name();
    every_row_is_listed_at_once();
    a_forgotten_name_leaves_only_itself();
    a_forget_lifts_the_freeze_of_the_name();
    a_full_memory_takes_a_new_name_after_a_forget();
    a_forget_is_saved();
    return unit_done("dsymemmatch");
}
