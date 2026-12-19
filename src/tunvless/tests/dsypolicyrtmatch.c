#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "unit.h"
#include "../src/desync/dsypolicy.h"
#undef POLICY_HOSTKEY_MAX
#undef POLICY_FORMAT_MAX_STATS
#undef POLICY_SNAPSHOT_CAP
#include "../src/desync/dsypolicy_io.h"
#include "../src/desync/dsypolicy_rt.h"
#include "../src/desync/dsylearn.h"
#include "../src/desync/dsymem.h"
#include "../src/desync2/d2policy_adapter.h"
#include "../src/control.h"
#include "firc/policy_file.h"
#include "firc/strategy_requirements.h"
#include "desync2/d2boot.h"

#ifndef D2_TEST_FIXTURE_DIR
#define D2_TEST_FIXTURE_DIR "tests/fixtures"
#endif

/* ---- minimal learner stubs (runtime unit test has no network) ------------ */

static int g_learner_starts;
static int g_fallback_down_calls;
static int g_shutdown_entered;
static int g_shutdown_delay_us;

void dsylearn_stop(void) {
    __atomic_store_n(&g_shutdown_entered, 1, __ATOMIC_RELEASE);
    if (g_shutdown_delay_us > 0) usleep((useconds_t)g_shutdown_delay_us);
}
int dsylearn_start_provider(const struct dsyl_provider *prov, uint32_t mark) {
    (void)prov;
    (void)mark;
    g_learner_starts++;
    return 0;
}
int dsylearn_configure_provider(const struct dsyl_provider *prov, uint32_t mark) {
    (void)prov;
    (void)mark;
    return 0;
}
int dsylearn_via(enum dsy_proto p, const char *name, uint64_t now_ms, bool *learning,
                 uint64_t *retry_at_wall) {
    (void)p;
    (void)name;
    (void)now_ms;
    if (learning) *learning = false;
    if (retry_at_wall) *retry_at_wall = 0;
    return 0;
}
size_t dsylearn_take_changed(struct dsyl_changed *out, size_t cap) {
    (void)out;
    (void)cap;
    return 0;
}
void dsylearn_fallback_down(void) { g_fallback_down_calls++; }
int dsylearn_policy_epoch(int (*bump)(void *ud), void *ud) {
    return bump != NULL ? bump(ud) : 0;
}
int dsylearn_policy_clear(int (*wipe)(void *ud), void *ud) {
    return wipe != NULL ? wipe(ud) : -1;
}


int dsyl_tls_verdict(const uint8_t *p, size_t n, const char **reason) {
    if (n < 6) return 0;
    if (p[0] == 0x16 && p[1] == 0x03 && p[5] == 0x02) return 1;
    *reason = p[0] == 0x15 ? "alert" : "bad";
    return -1;
}

/* ---- helpers ------------------------------------------------------------- */

static uint8_t *read_fixture(const char *name, size_t *len_out) {
    char path[512];
    snprintf(path, sizeof path, "%s/%s", D2_TEST_FIXTURE_DIR, name);
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long sz = ftell(f);
    if (sz < 0 || fseek(f, 0, SEEK_SET) != 0) { fclose(f); return NULL; }
    uint8_t *b = malloc((size_t)sz + 1u);
    if (!b) { fclose(f); return NULL; }
    size_t n = fread(b, 1u, (size_t)sz, f);
    fclose(f);
    if (n != (size_t)sz) { free(b); return NULL; }
    *len_out = n;
    return b;
}

static int load_fixture_registry(d2_registry_t *reg) {
    size_t len = 0;
    uint8_t *b = read_fixture("d2_flow.snap", &len);
    if (!b) return -1;
    firc_strategy_error_t err;
    memset(reg, 0, sizeof *reg);
    firc_err_t rc = d2_registry_load_bytes(b, len, D2_REGISTRY_GRANT_NONE, NULL, reg, &err);
    free(b);
    return rc == FIRC_OK ? 0 : -1;
}

static int write_file_raw(const char *path, const uint8_t *b, size_t n) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return -1;
    size_t off = 0;
    while (off < n) {
        ssize_t w = write(fd, b + off, n - off);
        if (w < 0) { if (errno == EINTR) continue; close(fd); return -1; }
        off += (size_t)w;
    }
    return close(fd) == 0 ? 0 : -1;
}

static uint8_t *read_file_raw(const char *path, size_t *n_out) {
    struct stat st;
    if (stat(path, &st) != 0 || st.st_size < 0) return NULL;
    size_t n = (size_t)st.st_size;
    uint8_t *b = malloc(n + 1u);
    if (!b) return NULL;
    int fd = open(path, O_RDONLY);
    if (fd < 0) { free(b); return NULL; }
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, b + got, n - got);
        if (r <= 0) break;
        got += (size_t)r;
    }
    close(fd);
    *n_out = got;
    return b;
}

static void capture(char *out, size_t cap, void (*fn)(void)) {
    int p[2];
    out[0] = 0;
    if (cap == 0 || pipe(p) != 0) return;
    int saved = dup(1);
    if (saved < 0) { close(p[0]); close(p[1]); return; }
    dup2(p[1], 1);
    fn();
    dup2(saved, 1);
    close(saved);
    close(p[1]);
    ssize_t n = read(p[0], out, cap - 1);
    close(p[0]);
    out[n > 0 ? n : 0] = 0;
}

static struct dsypolicy_rt *g_emit_rt;
static uint64_t g_clear_seq = 0;
static void do_emit_policy(void) { dsypolicy_rt_emit_policy(g_emit_rt); }
static void do_emit_recent(void) { dsypolicy_rt_emit_recent(g_emit_rt); }
static void do_tick(void) { dsypolicy_rt_tick(g_emit_rt); }
static void do_clear(void) { dsypolicy_rt_clear(g_emit_rt, g_clear_seq); }
static const char *g_epoch_tok;
static void do_epoch(void) { dsypolicy_rt_epoch(g_emit_rt, g_epoch_tok); }

static void cleanup_dir(const char *dir, const char *const *names, size_t n) {
    char p[512];
    for (size_t i = 0; i < n; i++) {
        snprintf(p, sizeof p, "%s/%s", dir, names[i]);
        unlink(p);
    }
    rmdir(dir);
}

/* ---- minimal legacy .desync v3 fixture ----------------------------------- */

struct vb { uint8_t *b; size_t n, cap; };

static void vb_bytes(struct vb *v, const void *p, size_t n) {
    if (v->n + n > v->cap) return;
    memcpy(v->b + v->n, p, n);
    v->n += n;
}
static void vb_u8(struct vb *v, uint8_t x) { vb_bytes(v, &x, 1); }
static void vb_u16(struct vb *v, uint16_t x) {
    uint8_t b[2] = { (uint8_t)x, (uint8_t)(x >> 8) };
    vb_bytes(v, b, 2);
}
static void vb_u32(struct vb *v, uint32_t x) {
    uint8_t b[4] = { (uint8_t)x, (uint8_t)(x >> 8), (uint8_t)(x >> 16), (uint8_t)(x >> 24) };
    vb_bytes(v, b, 4);
}
static void vb_u64(struct vb *v, uint64_t x) {
    vb_u32(v, (uint32_t)x);
    vb_u32(v, (uint32_t)(x >> 32));
}
static uint32_t test_crc(const uint8_t *p, size_t n) {
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; i++) {
        c ^= p[i];
        for (int k = 0; k < 8; k++) c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1u)));
    }
    return ~c;
}

struct vslot { uint8_t id; uint32_t s, n, ew; const char *reason; };
struct vent { const char *key; uint64_t updated, switched; const char *host; const struct vslot *slots; uint8_t nslots; };

static void vb_entry(struct vb *v, const struct vent *e) {
    uint16_t kl = (uint16_t)strlen(e->key);
    vb_u16(v, kl);
    vb_bytes(v, e->key, kl);
    vb_u64(v, e->updated);
    vb_u64(v, e->switched);
    vb_u8(v, 1);
    uint8_t hl = (uint8_t)strlen(e->host);
    vb_u8(v, hl);
    vb_bytes(v, e->host, hl);
    vb_u8(v, e->nslots);
    for (uint8_t i = 0; i < e->nslots; i++) {
        vb_u8(v, e->slots[i].id);
        vb_u32(v, e->slots[i].s);
        vb_u32(v, e->slots[i].n);
        vb_u32(v, e->slots[i].ew);
        const char *r = e->slots[i].reason;
        uint8_t rl = (uint8_t)strlen(r);
        vb_u8(v, rl);
        vb_bytes(v, r, rl);
    }
}

static int write_v3_fixture(const char *path) {
    struct vb v;
    v.cap = 4096;
    v.n = 0;
    v.b = malloc(v.cap);
    if (!v.b) return -1;
    const char *token = "wan1";
    vb_bytes(&v, "DSYM", 4);
    vb_u16(&v, 3);
    vb_u8(&v, (uint8_t)strlen(token));
    vb_bytes(&v, token, strlen(token));
    vb_u32(&v, 2);
    static const struct vslot s1[] = {
        { 1, 2, 3, 12500, "ok" },
        { 0, 0, 1, 0, "rst" }
    };
    struct vent e1 = { "host:a.example.com|route:wan1", 5000, 4990, "host:a.example.com", s1, 2 };
    vb_entry(&v, &e1);
    static const struct vslot s2[] = { { 30, 1, 1, 0, "ok" } };
    struct vent e2 = { "quic|host:q.example.com|route:wan1", 6000, 6000, "host:q.example.com", s2, 1 };
    vb_entry(&v, &e2);
    uint32_t crc = test_crc(v.b, v.n);
    vb_u32(&v, crc);
    int rc = write_file_raw(path, v.b, v.n);
    free(v.b);
    return rc;
}

static int doc_has_stat(const pol_io_doc_t *doc, const uint8_t *id, uint16_t id_len, uint32_t s,
                        uint32_t n, double ewma_ms, const char *reason) {
    if (doc->entries_n < 1) return 0;
    const pol_io_entry_t *e = &doc->entries[0];
    for (uint16_t k = 0; k < e->stats_n; k++) {
        const pol_io_stat_t *st = &e->stats[k];
        if (st->id.len == id_len && memcmp(st->id.data, id, id_len) == 0) {
            return st->s == s && st->n == n && st->ewma_ms == ewma_ms &&
                   strcmp(st->reason, reason) == 0;
        }
    }
    return 0;
}

/* ---- tests --------------------------------------------------------------- */

static void test_fresh_empty_and_events(void) {
    char dir[] = "/tmp/dsypolrtXXXXXX";
    check("fresh mkdtemp", 1, mkdtemp(dir) != NULL);
    char ppath[512], lpath[512];
    snprintf(ppath, sizeof ppath, "%s/t.policy", dir);
    snprintf(lpath, sizeof lpath, "%s/t.desync", dir);
    d2_registry_t reg;
    check("fresh registry", 0, load_fixture_registry(&reg));
    char why[256] = "";
    struct dsypolicy_rt *rt = NULL;
    int rc = dsypolicy_rt_init(&rt, ppath, lpath, &reg, 0, 0, 1000, why, sizeof why);
    check("fresh init", 0, rc);
    if (rc != 0) printf("  why: %s\n", why);
    if (rc == 0) {
        check("fresh policy file created", 0, access(ppath, F_OK));
        check("fresh legacy file untouched/missing", -1, access(lpath, F_OK));
        pol_io_read_opts_t ropts;
        memset(&ropts, 0, sizeof ropts);
        pol_io_doc_t doc;
        memset(&doc, 0, sizeof doc);
        char rwhy[128] = "";
        check("fresh policy strict read", POL_IO_READ_OK,
              pol_io_read_file(ppath, &ropts, &doc, rwhy, sizeof rwhy));
        check("fresh policy baseline 71", 71, (long)doc.baseline_n);
        check("fresh policy entries 0", 0, (long)doc.entries_n);
        check("fresh policy intro 0", 0, (long)doc.intro_n);
        check("fresh policy token empty", 0, doc.token_len);
        pol_io_doc_free(&doc);
        struct pol_ctx *pol = dsypolicy_rt_pol(rt);
        check("runtime pol present", 1, pol != NULL);
        check("runtime candidates 72", 72, (long)pol_candidate_count(pol));
        struct pol_accounting a;
        memset(&a, 0, sizeof a);
        pol_accounting(pol, &a);
        check("accounting baseline 71", 71, (long)a.baseline_n);
        d2_pool_stats_t dps;
        memset(&dps, 0, sizeof dps);
        check("runtime D2 attempt pool stats ok", 0, dsypolicy_rt_d2_pool_stats(rt, &dps));
        check("runtime D2 pool bounded <= 1MiB and empty", 1,
              dps.capacity > 0 && dps.capacity <= D2_POOL_BYTES && dps.used_bytes == 0 &&
                  dps.live_blocks == 0 && dps.release_rejects == 0);
        const d2_lease_ledger_t *rl = dsypolicy_rt_d2_raw_ledger(rt);
        check("runtime D2 raw ledger shared and empty", 1,
              rl != NULL && rl->bytes_limit == D2_RAW_LEASE_BYTES &&
                  rl->leases_limit == D2_RAW_LEASES && rl->fds_limit == D2_RAW_FDS &&
                  rl->bytes_used == 0 && rl->leases_used == 0 && rl->fds_used == 0);
        check("mixed snapshot with probeable D2 flow needs probe worker", 1,
              pol_needs_probe_worker(pol));
        /* check candidate descriptors pointer identity / D2 seam */
        const struct d2policy_cands *c = dsypolicy_rt_cands(rt);
        check("runtime cands 72", 72, (long)c->count);
        check("runtime cands D2 CAN_PLAY|CAN_PROBE", POL_CAND_CAN_PLAY | POL_CAND_CAN_PROBE,
              (long)c->desc[71].flags);
        check("runtime D1 slot0 legacy", 1,
              pol_candidate_is_legacy(pol,
                  &(struct pol_candidate_ref){ .index = 0,
                      .handle = pol_candidate_desc_at(pol, 0)->handle }));
        g_emit_rt = rt;
        char ev[1024], want[1200];
        capture(ev, sizeof ev, do_emit_policy);
        snprintf(want, sizeof want,
                 "{\"type\":\"policy\",\"state\":\"active\",\"path\":\"%s\","
                 "\"durableGen\":1,\"lastSaveError\":\"\"}\n", ppath);
        check_str("initial policy event exact JSON", want, ev);
        /* Intro ledger round-trips through the runtime snapshot encoder. */
        uint64_t fp = 123456789ull;
        char iwhy[128] = "";
        check("load_intro staging", POL_OK,
              pol_load_intro(pol, POL_PROTO_TCP, "tok", "intro.example.com", &fp, 1, iwhy,
                             sizeof iwhy));
        dsypolicy_rt_shutdown(rt);
        check("runtime D2 pool freed on shutdown (empty)", -1,
              dsypolicy_rt_d2_pool_stats(rt, &dps));
        memset(&doc, 0, sizeof doc);
        check("intro policy read after shutdown", POL_IO_READ_OK,
              pol_io_read_file(ppath, &ropts, &doc, rwhy, sizeof rwhy));
        check("intro persisted count", 1, (long)doc.intro_n);
        if (doc.intro_n == 1) {
            check("intro persisted proto", 0, (long)doc.intro[0].proto);
            check("intro persisted route", 0, strcmp((const char *)doc.intro[0].route, "tok"));
            check("intro persisted host", 0, strcmp(doc.intro[0].host, "intro.example.com"));
            check("intro persisted tried fp", 1,
                  doc.intro[0].tried_n == 1 && doc.intro[0].tried[0] == fp);
        }
        pol_io_doc_free(&doc);
        dsypolicy_rt_free(rt);
    }
    d2_registry_free(&reg);
    const char *names[] = { "t.policy" };
    cleanup_dir(dir, names, 1);
}

static void test_import_priority_and_tombstone(void) {
    char dir[] = "/tmp/dsypolrtXXXXXX";
    check("import mkdtemp", 1, mkdtemp(dir) != NULL);
    char ppath[512], lpath[512];
    snprintf(ppath, sizeof ppath, "%s/t.policy", dir);
    snprintf(lpath, sizeof lpath, "%s/t.desync", dir);
    check("write v3 fixture", 0, write_v3_fixture(lpath));
    size_t llen0 = 0;
    uint8_t *lbytes0 = read_file_raw(lpath, &llen0);
    struct stat lst0;
    memset(&lst0, 0, sizeof lst0);
    check("stat legacy before", 0, stat(lpath, &lst0));
    d2_registry_t reg;
    check("import registry", 0, load_fixture_registry(&reg));
    char why[256] = "";
    struct dsypolicy_rt *rt = NULL;
    int rc = dsypolicy_rt_init(&rt, ppath, lpath, &reg, 0, 0, 6000, why, sizeof why);
    check("import init", 0, rc);
    if (rc != 0) printf("  why: %s\n", why);
    if (rc == 0) {
        check("import creates policy", 0, access(ppath, F_OK));
        size_t llen1 = 0;
        uint8_t *lbytes1 = read_file_raw(lpath, &llen1);
        struct stat lst1;
        memset(&lst1, 0, sizeof lst1);
        (void)stat(lpath, &lst1);
        check("legacy bytes unchanged", 1,
              lbytes0 && lbytes1 && llen0 == llen1 && memcmp(lbytes0, lbytes1, llen0) == 0);
        check("legacy size/mtime unchanged", 1,
              lst0.st_size == lst1.st_size && lst0.st_mtim.tv_sec == lst1.st_mtim.tv_sec &&
                  lst0.st_mtim.tv_nsec == lst1.st_mtim.tv_nsec);
        free(lbytes1);
        pol_io_read_opts_t ropts;
        memset(&ropts, 0, sizeof ropts);
        pol_io_doc_t doc;
        memset(&doc, 0, sizeof doc);
        char rwhy[128] = "";
        check("import policy strict read", POL_IO_READ_OK,
              pol_io_read_file(ppath, &ropts, &doc, rwhy, sizeof rwhy));
        check("import token wan1", 0, strcmp(doc.token, "wan1"));
        check("import baseline 71", 71, (long)doc.baseline_n);
        check("import entries 1", 1, (long)doc.entries_n);
        check("import intro 0", 0, (long)doc.intro_n);
        if (doc.entries_n == 1) {
            const pol_io_entry_t *e = &doc.entries[0];
            check("import key", 0, strcmp(e->key, "host:a.example.com|route:wan1"));
            check("import updated", 5000, (long)e->updated);
            check("import switched", 4990, (long)e->switched);
            check("import hosts 1", 1, (long)e->hosts_n);
            check("import host", 0, strcmp(e->hosts[0], "host:a.example.com"));
            check("import stats 2 (unknown QUIC slot dropped)", 2, (long)e->stats_n);
            const struct d2policy_cands *c = dsypolicy_rt_cands(rt);
            uint16_t ci1 = 0, ci0 = 0;
            (void)d2policy_cands_find_d1_slot(c, POL_PROTO_TCP, 1, &ci1);
            (void)d2policy_cands_find_d1_slot(c, POL_PROTO_TCP, 0, &ci0);
            check("import TCP slot1 stat exact", 1,
                  doc_has_stat(&doc, c->desc[ci1].id, c->desc[ci1].id_len, 2, 3, 12.5, "ok"));
            check("import TCP slot0 stat exact", 1,
                  doc_has_stat(&doc, c->desc[ci0].id, c->desc[ci0].id_len, 0, 1, 0.0, "rst"));
        }
        pol_io_doc_free(&doc);
        dsypolicy_rt_shutdown(rt);
        dsypolicy_rt_free(rt);
    }
    free(lbytes0);

    /* .policy priority: corrupt .desync is ignored when .policy exists. */
    const uint8_t garbage[] = "not a desync file";
    check("corrupt legacy write", 0, write_file_raw(lpath, garbage, sizeof garbage - 1));
    rt = NULL;
    why[0] = 0;
    rc = dsypolicy_rt_init(&rt, ppath, lpath, &reg, 0, 0, 6000, why, sizeof why);
    check("existing policy ignores corrupt legacy", 0, rc);
    if (rc == 0) {
        pol_io_read_opts_t ropts;
        memset(&ropts, 0, sizeof ropts);
        pol_io_doc_t doc;
        memset(&doc, 0, sizeof doc);
        char rwhy[128] = "";
        check("priority policy read", POL_IO_READ_OK,
              pol_io_read_file(ppath, &ropts, &doc, rwhy, sizeof rwhy));
        check("priority token kept", 0, strcmp(doc.token, "wan1"));
        check("priority stats kept", 1, (long)doc.entries_n == 1 && doc.entries[0].stats_n == 2);
        pol_io_doc_free(&doc);
        size_t llen2 = 0;
        uint8_t *lbytes2 = read_file_raw(lpath, &llen2);
        check("priority legacy garbage unchanged", 1,
              lbytes2 && llen2 == sizeof garbage - 1 &&
                  memcmp(lbytes2, garbage, llen2) == 0);
        free(lbytes2);
        dsypolicy_rt_shutdown(rt);
        dsypolicy_rt_free(rt);
    }

    /* Corrupt .policy + valid .desync: explicit error, no overwrite/import. */
    char dir2[] = "/tmp/dsypolrtXXXXXX";
    check("corrupt mkdtemp", 1, mkdtemp(dir2) != NULL);
    char p2[512], l2[512];
    snprintf(p2, sizeof p2, "%s/t.policy", dir2);
    snprintf(l2, sizeof l2, "%s/t.desync", dir2);
    const uint8_t badpol[] = "GBADbadpolicy";
    check("write corrupt policy", 0, write_file_raw(p2, badpol, sizeof badpol - 1));
    check("write valid legacy next to corrupt", 0, write_v3_fixture(l2));
    size_t l2len0 = 0;
    uint8_t *l2bytes0 = read_file_raw(l2, &l2len0);
    rt = NULL;
    why[0] = 0;
    rc = dsypolicy_rt_init(&rt, p2, l2, &reg, 0, 0, 6000, why, sizeof why);
    check("corrupt policy rejected", -1, rc);
    check("corrupt policy why mentions policy file", 1, strstr(why, "policy file") != NULL);
    size_t p2len1 = 0;
    uint8_t *p2bytes1 = read_file_raw(p2, &p2len1);
    check("corrupt policy not overwritten", 1,
          p2bytes1 && p2len1 == sizeof badpol - 1 &&
              memcmp(p2bytes1, badpol, p2len1) == 0);
    size_t l2len1 = 0;
    uint8_t *l2bytes1 = read_file_raw(l2, &l2len1);
    check("corrupt policy did not import/modify legacy", 1,
          l2bytes1 && l2len0 == l2len1 && memcmp(l2bytes0, l2bytes1, l2len0) == 0);
    check("corrupt policy no temp created", 1, access(p2, F_OK) == 0);
    free(p2bytes1);
    free(l2bytes1);
    free(l2bytes0);

    /* Corrupt .desync on first start: error, no .policy created. */
    char dir3[] = "/tmp/dsypolrtXXXXXX";
    check("bad legacy mkdtemp", 1, mkdtemp(dir3) != NULL);
    char p3[512], l3[512];
    snprintf(p3, sizeof p3, "%s/t.policy", dir3);
    snprintf(l3, sizeof l3, "%s/t.desync", dir3);
    const uint8_t badleg[] = "DSYM garbage";
    check("write corrupt legacy", 0, write_file_raw(l3, badleg, sizeof badleg - 1));
    rt = NULL;
    why[0] = 0;
    rc = dsypolicy_rt_init(&rt, p3, l3, &reg, 0, 0, 6000, why, sizeof why);
    check("corrupt legacy rejected", -1, rc);
    check("corrupt legacy why mentions legacy/import", 1, strstr(why, "legacy") != NULL);
    check("corrupt legacy leaves no .policy", -1, access(p3, F_OK));
    size_t b3n = 0;
    uint8_t *b3 = read_file_raw(l3, &b3n);
    check("corrupt legacy untouched", 1,
          b3 && b3n == sizeof badleg - 1 && memcmp(b3, badleg, b3n) == 0);
    free(b3);

    /* TOMBSTONE .policy is valid empty, ignores even corrupt .desync, and
     * normalizes on initial save. */
    char dir4[] = "/tmp/dsypolrtXXXXXX";
    check("tombstone mkdtemp", 1, mkdtemp(dir4) != NULL);
    char p4[512], l4[512];
    snprintf(p4, sizeof p4, "%s/t.policy", dir4);
    snprintf(l4, sizeof l4, "%s/t.desync", dir4);
    uint8_t tomb[FIRC_POLICY_TOMBSTONE_FILE_SIZE];
    size_t tlen = 0;
    check("tombstone encode 23", 0, pol_io_encode_tombstone_buf(tomb, sizeof tomb, &tlen));
    check("tombstone length 23", 23, (long)tlen);
    check("write tombstone", 0, write_file_raw(p4, tomb, tlen));
    check("write corrupt legacy beside tombstone", 0, write_file_raw(l4, garbage, sizeof garbage - 1));
    rt = NULL;
    why[0] = 0;
    rc = dsypolicy_rt_init(&rt, p4, l4, &reg, 0, 0, 6000, why, sizeof why);
    check("tombstone accepted", 0, rc);
    if (rc == 0) {
        pol_io_read_opts_t ropts;
        memset(&ropts, 0, sizeof ropts);
        pol_io_doc_t doc;
        memset(&doc, 0, sizeof doc);
        char rwhy[128] = "";
        check("tombstone normalized read", POL_IO_READ_OK,
              pol_io_read_file(p4, &ropts, &doc, rwhy, sizeof rwhy));
        check("tombstone normalized flags CLEARED no TOMBSTONE", 1,
              (doc.flags & FIRC_POLICY_FLAG_CLEARED) != 0 &&
                  (doc.flags & FIRC_POLICY_FLAG_TOMBSTONE) == 0);
        check("tombstone normalized baseline 71", 71, (long)doc.baseline_n);
        check("tombstone normalized empty", 0, (long)(doc.entries_n + doc.intro_n + doc.token_len));
        pol_io_doc_free(&doc);
        size_t l4n = 0;
        uint8_t *l4b = read_file_raw(l4, &l4n);
        check("tombstone ignores corrupt legacy", 1,
              l4b && l4n == sizeof garbage - 1 && memcmp(l4b, garbage, l4n) == 0);
        free(l4b);
        dsypolicy_rt_shutdown(rt);
        dsypolicy_rt_free(rt);
    }
    const char *n2[] = { "t.policy", "t.desync" };
    cleanup_dir(dir2, n2, 2);
    cleanup_dir(dir3, n2, 2);
    cleanup_dir(dir4, n2, 2);
    const char *n1[] = { "t.policy", "t.desync" };
    cleanup_dir(dir, n1, 2);
    d2_registry_free(&reg);
}

static void test_initial_save_failure(void) {
    char dir[] = "/tmp/dsypolrtXXXXXX";
    check("fail mkdtemp", 1, mkdtemp(dir) != NULL);
    char ppath[512], lpath[512];
    snprintf(ppath, sizeof ppath, "%s/nodefir/t.policy", dir);
    snprintf(lpath, sizeof lpath, "%s/t.desync", dir);
    d2_registry_t reg;
    check("fail registry", 0, load_fixture_registry(&reg));
    char why[256] = "";
    struct dsypolicy_rt *rt = NULL;
    int rc = dsypolicy_rt_init(&rt, ppath, lpath, &reg, 0, 0, 1000, why, sizeof why);
    check("initial save failure fails init", -1, rc);
    check("initial save failure error structured", 1,
          strstr(why, "initial policy save failed") != NULL &&
              strstr(why, "POLICY_IO_FAILED") != NULL);
    check("initial save failure no policy file", -1, access(ppath, F_OK));
    check("initial save failure rt null", 1, rt == NULL);
    d2_registry_free(&reg);
    const char *n[] = { "t.desync" };
    cleanup_dir(dir, n, 1);
}

static void test_clear_epoch_rows_shutdown(void) {
    char dir[] = "/tmp/dsypolrtXXXXXX";
    check("lifecycle mkdtemp", 1, mkdtemp(dir) != NULL);
    char ppath[512], lpath[512];
    snprintf(ppath, sizeof ppath, "%s/t.policy", dir);
    snprintf(lpath, sizeof lpath, "%s/t.desync", dir);
    d2_registry_t reg;
    check("lifecycle registry", 0, load_fixture_registry(&reg));
    char why[256] = "";
    struct dsypolicy_rt *rt = NULL;
    int rc = dsypolicy_rt_init(&rt, ppath, lpath, &reg, 0, 0, 1000, why, sizeof why);
    check("lifecycle init", 0, rc);
    if (rc != 0) { d2_registry_free(&reg); return; }
    struct pol_ctx *pol = dsypolicy_rt_pol(rt);
    const struct d2policy_cands *c = dsypolicy_rt_cands(rt);
    uint64_t now = (uint64_t)time(NULL);

    /* Epoch hides/restores per-route stats and emits reset + rows. */
    g_emit_rt = rt;
    g_epoch_tok = "r1";
    char ev[4096];
    capture(ev, sizeof ev, do_epoch);
    check("epoch r1 emits reset", 1, strstr(ev, "\"type\":\"dsy\",\"reset\":true") != NULL);
    uint16_t ci1 = 0, ci0 = 0;
    (void)d2policy_cands_find_d1_slot(c, POL_PROTO_TCP, 1, &ci1);
    (void)d2policy_cands_find_d1_slot(c, POL_PROTO_TCP, 0, &ci0);
    struct pol_candidate_ref ref1, ref0, refd2;
    memset(&ref1, 0, sizeof ref1);
    memset(&ref0, 0, sizeof ref0);
    memset(&refd2, 0, sizeof refd2);
    pol_candidate_ref_at(pol, ci1, &ref1);
    pol_candidate_ref_at(pol, ci0, &ref0);
    pol_candidate_ref_at(pol, 71, &refd2);
    check("record D1 slot1 under r1", POL_OK,
          pol_record(pol, POL_PROTO_TCP, "restore.example.com", &ref1, 1, 7, "ok", now, 3, 1));
    g_epoch_tok = "r2";
    capture(ev, sizeof ev, do_epoch);
    check("epoch r2 reset", 1, strstr(ev, "\"reset\":true") != NULL);
    check("epoch r2 hides old route row", 0, strstr(ev, "\"type\":\"dsy\",\"key\"") != NULL);
    g_epoch_tok = "r1";
    capture(ev, sizeof ev, do_epoch);
    check("epoch back r1 emits reset", 1, strstr(ev, "\"reset\":true") != NULL);
    check("epoch back r1 emits restored row", 1,
          strstr(ev, "\"type\":\"dsy\",\"key\":\"restore.example.com\"") != NULL &&
              strstr(ev, "\"id\":1") != NULL && strstr(ev, "\"engine\":\"desync1\"") != NULL &&
              strstr(ev, "\"wins\":1") != NULL);

    /* D1 slot0 + D2 rows via tick (D2 never carries id/legacySlot). */
    check("record D1 slot0", POL_OK,
          pol_record(pol, POL_PROTO_TCP, "noop.example.com", &ref0, 1, 0, "ok", now + 1, 3, 1));
    check("record D2 stat", POL_OK,
          pol_record(pol, POL_PROTO_TCP, "d2row.example.com", &refd2, 1, 3, "ok", now + 2, 3, 1));
    capture(ev, sizeof ev, do_tick);
    char *line1 = strstr(ev, "\"key\":\"noop.example.com\"");
    char *line2 = strstr(ev, "\"key\":\"d2row.example.com\"");
    check("tick emits D1 slot0 row", 1, line1 != NULL);
    check("tick emits D2 row", 1, line2 != NULL);
    if (line1 != NULL) {
        check("D1 slot0 row has id 0/legacySlot 0", 1,
              strstr(line1, "\"id\":0,\"legacySlot\":0,\"engine\":\"desync1\"") != NULL);
        check("D1 slot0 row strategyId/name", 1,
              strstr(line1, (const char *)c->desc[ci0].id) != NULL &&
                  (c->desc[ci0].strategy_name == NULL ||
                   strstr(line1, c->desc[ci0].strategy_name) != NULL));
    }
    if (line2 != NULL) {
        char *eol = strchr(line2, '\n');
        size_t len = eol ? (size_t)(eol - line2) : strlen(line2);
        char tmp[1024];
        if (len >= sizeof tmp) len = sizeof tmp - 1;
        memcpy(tmp, line2, len);
        tmp[len] = 0;
        check("D2 row has engine desync2", 1, strstr(tmp, "\"engine\":\"desync2\"") != NULL);
        check("D2 row has no id key", 0, strstr(tmp, "\"id\":") != NULL);
        check("D2 row has no legacySlot", 0, strstr(tmp, "\"legacySlot\"") != NULL);
        check("D2 row proto tcp closed false", 1,
              strstr(tmp, "\"proto\":\"tcp\",\"closed\":false") != NULL);
    }

    /* Lease + clear: active lease preserved across clear, stale verdict
     * dropped, idempotent end releases once; clear events exact-ish. */
    struct pol_stream st;
    int brc = pol_stream_begin(pol, POL_PROTO_TCP, "lease.example.com", now + 3, 0, 0, NULL, 0, &st);
    check("lease begin", POL_OK, brc);
    struct pol_candidate_ref lref;
    int nrc = pol_stream_next(pol, &st, &lref, now + 3);
    check("lease next candidate", 1, nrc);
    struct pol_accounting a;
    memset(&a, 0, sizeof a);
    pol_accounting(pol, &a);
    check("lease active counted", 1, (long)a.leases);
    g_clear_seq = 42;
    capture(ev, sizeof ev, do_clear);
    check("clear emits dsy reset", 1, strstr(ev, "\"type\":\"dsy\",\"reset\":true") != NULL);
    char want_op[256];
    snprintf(want_op, sizeof want_op,
             "{\"type\":\"policy_op\",\"op\":\"clear\",\"seq\":42,\"ok\":true,"
             "\"error\":\"\",\"errorKind\":\"other\"}");
    check("clear policy_op ok seq 42", 1, strstr(ev, want_op) != NULL);
    char want_ev[1024];
    snprintf(want_ev, sizeof want_ev,
             "{\"type\":\"policy\",\"state\":\"active\",\"path\":\"%s\","
             "\"durableGen\":%u,\"lastSaveError\":\"\"}", ppath, pol_durable_gen(pol));
    check("clear policy event durableGen durable", 1, strstr(ev, want_ev) != NULL);
    memset(&a, 0, sizeof a);
    pol_accounting(pol, &a);
    check("clear keeps active lease counters", 1, (long)a.leases);
    struct pol_result vr;
    memset(&vr, 0, sizeof vr);
    vr.outcome = POL_WIN;
    vr.mutated = 1;
    strcpy(vr.reason, "ok");
    check("stale verdict after clear dropped", POL_STALE,
          pol_stream_verdict(pol, &st, &lref, &vr, now + 4, (now + 4) * 1000));
    pol_stream_end(pol, &st);
    pol_stream_end(pol, &st); /* idempotent double end */
    memset(&a, 0, sizeof a);
    pol_accounting(pol, &a);
    check("idempotent release decrements once", 0, (long)a.leases);
    /* Cleared memory has no rows and saved file is valid CLEARED empty with token r1. */
    struct pol_mem_row rowtmp[4];
    check("clear wipes card rows", 0, (long)pol_card_rows(pol, rowtmp, 4, 4, now + 5));
    pol_io_read_opts_t ropts;
    memset(&ropts, 0, sizeof ropts);
    pol_io_doc_t doc;
    memset(&doc, 0, sizeof doc);
    char rwhy[128] = "";
    check("clear policy read", POL_IO_READ_OK,
          pol_io_read_file(ppath, &ropts, &doc, rwhy, sizeof rwhy));
    check("clear keeps token", 0, strcmp(doc.token, "r1"));
    check("clear flags CLEARED", 1, (doc.flags & FIRC_POLICY_FLAG_CLEARED) != 0);
    check("clear baseline 71", 71, (long)doc.baseline_n);
    check("clear entries 0", 0, (long)doc.entries_n);
    pol_io_doc_free(&doc);

    /* Final flush on shutdown persists newly recorded stats. */
    check("record before shutdown", POL_OK,
          pol_record(pol, POL_PROTO_TCP, "final.example.com", &ref1, 1, 4, "ok", now + 6, 3, 1));
    int fbd0 = g_fallback_down_calls;
    dsypolicy_rt_fallback(rt, 0);
    check("fallback down forwarded to policy learner", 1, g_fallback_down_calls == fbd0 + 1);
    dsypolicy_rt_shutdown(rt);
    dsypolicy_rt_shutdown(rt); /* idempotent */
    memset(&doc, 0, sizeof doc);
    check("shutdown final policy read", POL_IO_READ_OK,
          pol_io_read_file(ppath, &ropts, &doc, rwhy, sizeof rwhy));
    check("shutdown final save persisted entry", 1,
          doc.entries_n >= 1 && doc.token_len == 2 && strcmp(doc.token, "r1") == 0);
    int found_final = 0;
    for (uint32_t i = 0; i < doc.entries_n; i++) {
        if (strstr(doc.entries[i].key, "final.example.com") != NULL) found_final = 1;
    }
    check("shutdown final save has final.example.com", 1, found_final);
    pol_io_doc_free(&doc);
    g_learner_starts = 0;
    check("learner start helper records provider", 0, dsypolicy_rt_learner_start(rt, 1));
    check("learner start incremented stub", 1, g_learner_starts);
    dsypolicy_rt_free(rt);
    d2_registry_free(&reg);
    const char *names[] = { "t.policy", "t.desync" };
    cleanup_dir(dir, names, 2);
}

static void test_clear_failure(void) {
    char dir[] = "/tmp/dsypolrtXXXXXX";
    check("clearfail mkdtemp", 1, mkdtemp(dir) != NULL);
    char ppath[512], lpath[512];
    snprintf(ppath, sizeof ppath, "%s/t.policy", dir);
    snprintf(lpath, sizeof lpath, "%s/t.desync", dir);
    d2_registry_t reg;
    check("clearfail registry", 0, load_fixture_registry(&reg));
    char why[256] = "";
    struct dsypolicy_rt *rt = NULL;
    int rc = dsypolicy_rt_init(&rt, ppath, lpath, &reg, 0, 0, 1000, why, sizeof why);
    check("clearfail init", 0, rc);
    if (rc == 0) {
        char removed[600];
        snprintf(removed, sizeof removed, "%s/t.policy", dir);
        check("clearfail remove policy", 0, unlink(removed));
        check("clearfail remove dir", 0, rmdir(dir));
        g_emit_rt = rt;
        g_clear_seq = 43;
        char ev[4096];
        capture(ev, sizeof ev, do_clear);
        check("clear failure emits reset", 1, strstr(ev, "\"type\":\"dsy\",\"reset\":true") != NULL);
        check("clear failure policy_op ok false seq 43", 1,
              strstr(ev, "\"type\":\"policy_op\",\"op\":\"clear\",\"seq\":43,\"ok\":false") != NULL);
        check("clear failure errorKind io_failed", 1,
              strstr(ev, "\"errorKind\":\"io_failed\"") != NULL);
        check("clear failure error string POLICY_IO_FAILED", 1,
              strstr(ev, "POLICY_IO_FAILED:") != NULL);
        check("clear failure policy event state error", 1,
              strstr(ev, "\"type\":\"policy\",\"state\":\"error\"") != NULL &&
                  strstr(ev, "\"lastSaveError\":\"POLICY_IO_FAILED:") != NULL);
        dsypolicy_rt_shutdown(rt);
        dsypolicy_rt_free(rt);
    }
    d2_registry_free(&reg);
}

struct wb {
    uint8_t b[4096];
    size_t n;
    int ov;
};
static int wb_emit(void *ctx, const uint8_t *d, size_t n) {
    struct wb *w = ctx;
    if (w->ov || n > sizeof w->b - w->n) { w->ov = 1; return -1; }
    memcpy(w->b + w->n, d, n);
    w->n += n;
    return 0;
}

static void test_unknown_policy_filter(void) {
    char dir[] = "/tmp/dsypolrtXXXXXX";
    check("unknown mkdtemp", 1, mkdtemp(dir) != NULL);
    char ppath[512], lpath[512];
    snprintf(ppath, sizeof ppath, "%s/t.policy", dir);
    snprintf(lpath, sizeof lpath, "%s/t.desync", dir);
    d2_registry_t reg;
    check("unknown registry", 0, load_fixture_registry(&reg));
    char known[FIRC_STRATEGY_ID_BUF];
    known[0] = 0;
    for (size_t i = 0; i < d2_registry_count(&reg); i++) {
        const firc_snapshot_entry_t *e = d2_registry_entry(&reg, i);
        if (e && e->source == FIRC_SOURCE_BUILTIN_D1 && e->engine == FIRC_ENGINE_DESYNC1 &&
            e->d1.protocols == FIRC_PROTO_TCP && e->d1.slot == 1) {
            snprintf(known, sizeof known, "%s", e->id);
            break;
        }
    }
    check("unknown known D1 slot1 id found", 1, known[0] != 0);
    static const char unk_id[] = "d2:unknown";
    pol_io_id_t base[2];
    memset(base, 0, sizeof base);
    base[0].data = (const uint8_t *)known;
    base[0].len = (uint8_t)strlen(known);
    base[1].data = (const uint8_t *)unk_id;
    base[1].len = (uint8_t)strlen(unk_id);
    const char *hosts[1] = { "host:unk.example.com" };
    pol_io_stat_t stats[2];
    memset(stats, 0, sizeof stats);
    stats[0].id = base[0];
    stats[0].s = 1;
    stats[0].n = 1;
    stats[0].reason = "ok";
    stats[0].reason_len = 2;
    stats[1].id = base[1];
    stats[1].s = 2;
    stats[1].n = 2;
    stats[1].reason = "ok";
    stats[1].reason_len = 2;
    pol_io_entry_t entry;
    memset(&entry, 0, sizeof entry);
    entry.key = "host:unk.example.com|route:u1";
    entry.key_len = (uint16_t)strlen(entry.key);
    entry.updated = 5000;
    entry.switched = 4990;
    entry.hosts_n = 1;
    entry.hosts[0] = hosts[0];
    entry.host_len[0] = (uint8_t)strlen(hosts[0]);
    entry.stats_n = 2;
    entry.stats = stats;
    uint64_t tried[1] = { 77 };
    pol_io_intro_t intro;
    memset(&intro, 0, sizeof intro);
    intro.proto = POL_PROTO_TCP;
    intro.route = (const uint8_t *)"u1";
    intro.route_len = 2;
    intro.host = "i.example.com";
    intro.host_len = (uint16_t)strlen(intro.host);
    intro.tried_n = 1;
    intro.tried = tried;
    pol_io_doc_t wdoc;
    memset(&wdoc, 0, sizeof wdoc);
    wdoc.version = 1;
    wdoc.flags = 0;
    wdoc.token = "u1";
    wdoc.token_len = 2;
    wdoc.baseline_n = 2;
    wdoc.baseline = base;
    wdoc.entries_n = 1;
    wdoc.entries = &entry;
    wdoc.intro_n = 1;
    wdoc.intro = &intro;
    struct wb wb;
    memset(&wb, 0, sizeof wb);
    pol_io_writer_t w;
    pol_io_writer_init(&w, wb_emit, &wb);
    check("unknown doc encode", 0, pol_io_writer_encode_doc(&w, &wdoc));
    check("unknown policy write", 0, write_file_raw(ppath, wb.b, wb.n));
    const uint8_t garbage[] = "corrupt legacy";
    check("unknown legacy garbage write", 0, write_file_raw(lpath, garbage, sizeof garbage - 1));
    char why[256] = "";
    struct dsypolicy_rt *rt = NULL;
    int rc = dsypolicy_rt_init(&rt, ppath, lpath, &reg, 0, 0, 6000, why, sizeof why);
    check("policy with unknown IDs loads", 0, rc);
    if (rc == 0) {
        pol_io_read_opts_t ropts;
        memset(&ropts, 0, sizeof ropts);
        pol_io_doc_t doc;
        memset(&doc, 0, sizeof doc);
        char rwhy[128] = "";
        check("filtered policy read", POL_IO_READ_OK,
              pol_io_read_file(ppath, &ropts, &doc, rwhy, sizeof rwhy));
        check("unknown baseline dropped, known kept", 1,
              doc.baseline_n == 1 && doc.baseline[0].len == strlen(known) &&
                  memcmp(doc.baseline[0].data, known, strlen(known)) == 0);
        check("unknown token kept", 0, strcmp(doc.token, "u1"));
        check("unknown entry/stat dropped, known stat kept", 1,
              doc.entries_n == 1 && doc.entries[0].stats_n == 1 &&
                  doc.entries[0].stats[0].s == 1 && doc.entries[0].stats[0].n == 1 &&
                  doc.entries[0].stats[0].id.len == strlen(known) &&
                  memcmp(doc.entries[0].stats[0].id.data, known, strlen(known)) == 0);
        check("intro preserved through load/save", 1,
              doc.intro_n == 1 && doc.intro[0].tried_n == 1 && doc.intro[0].tried[0] == 77 &&
                  strcmp(doc.intro[0].host, "i.example.com") == 0);
        pol_io_doc_free(&doc);
        size_t glen = 0;
        uint8_t *gb = read_file_raw(lpath, &glen);
        check("unknown legacy garbage untouched", 1,
              gb && glen == sizeof garbage - 1 && memcmp(gb, garbage, glen) == 0);
        free(gb);
        dsypolicy_rt_shutdown(rt);
        dsypolicy_rt_free(rt);
    }
    d2_registry_free(&reg);
    const char *names[] = { "t.policy", "t.desync" };
    cleanup_dir(dir, names, 2);
}

/* Save -> reload round-trip across the old staging-cap asymmetry: 600 hosts
 * x 46 TCP D1 candidates stays within the 4 MiB live pool (< ~2.1 MiB) while
 * its decoded full-document staging previously exceeded 4 MiB. */
static void test_large_policy_reload_roundtrip(void) {
    char dir[] = "/tmp/dsypolrtXXXXXX";
    check("large mkdtemp", 1, mkdtemp(dir) != NULL);
    char ppath[512], lpath[512];
    snprintf(ppath, sizeof ppath, "%s/t.policy", dir);
    snprintf(lpath, sizeof lpath, "%s/t.desync", dir);
    d2_registry_t reg;
    check("large registry", 0, load_fixture_registry(&reg));
    char why[256] = "";
    struct dsypolicy_rt *rt = NULL;
    int rc = dsypolicy_rt_init(&rt, ppath, lpath, &reg, 0, 0, 6000, why, sizeof why);
    check("large init", 0, rc);
    if (rc != 0) printf("  why: %s\n", why);
    struct pol_accounting a0;
    memset(&a0, 0, sizeof a0);
    if (rc == 0) {
        struct pol_ctx *pol = dsypolicy_rt_pol(rt);
        struct pol_candidate_ref refs[46];
        size_t nrefs = 0;
        for (size_t i = 0; i < pol_candidate_count(pol) && nrefs < 46u; i++) {
            const struct pol_candidate_desc *d = pol_candidate_desc_at(pol, i);
            if (d != NULL && d->engine == POL_ENGINE_D1 &&
                (d->proto_mask & POL_PROTO_BIT_TCP) != 0u &&
                pol_candidate_ref_at(pol, i, &refs[nrefs]) == POL_OK) {
                nrefs++;
            }
        }
        check("large 46 TCP D1 candidates", 46, (long)nrefs);
        int rec_ok = 1;
        char host[64];
        for (unsigned h = 0; h < 600u && rec_ok; h++) {
            snprintf(host, sizeof host, "h%04u.example.com", h);
            for (size_t c = 0; c < nrefs; c++) {
                if (pol_record(pol, POL_PROTO_TCP, host, &refs[c], 1, 1, "ok", 6000, 1, 0) != POL_OK) {
                    rec_ok = 0;
                    break;
                }
            }
        }
        check("large records accepted", 1, rec_ok);
        pol_accounting(pol, &a0);
        check("large live entries 600", 600, (long)a0.entries);
        check("large live bytes > 2,000,000", 1, a0.live_bytes > 2000000u);
        dsypolicy_rt_shutdown(rt);
        dsypolicy_rt_free(rt);
        rt = NULL;
        struct stat st;
        memset(&st, 0, sizeof st);
        check("large policy stat", 0, stat(ppath, &st));
        check("large policy file > 2,300,000", 1, st.st_size > 2300000);
        memset(why, 0, sizeof why);
        rc = dsypolicy_rt_init(&rt, ppath, lpath, &reg, 0, 0, 6000, why, sizeof why);
        if (rc != 0) printf("  reload why: %s\n", why);
        check("large policy reload succeeds", 0, rc);
        if (rc == 0) {
            struct pol_accounting a1;
            memset(&a1, 0, sizeof a1);
            pol_accounting(dsypolicy_rt_pol(rt), &a1);
            check("reloaded entries 600", 600, (long)a1.entries);
            check("reloaded live bytes match", (long)a0.live_bytes, (long)a1.live_bytes);
            check("reloaded baseline 71", 71, (long)a1.baseline_n);
            dsypolicy_rt_shutdown(rt);
            dsypolicy_rt_free(rt);
        }
    }
    d2_registry_free(&reg);
    const char *names[] = { "t.policy" };
    cleanup_dir(dir, names, 1);
}

static void *shutdown_thread(void *ud) {
    dsypolicy_rt_shutdown((struct dsypolicy_rt *)ud);
    return NULL;
}

static void test_concurrent_shutdown_waits(void) {
    char dir[] = "/tmp/dsypolrtXXXXXX";
    check("shut mkdtemp", 1, mkdtemp(dir) != NULL);
    char ppath[512], lpath[512];
    snprintf(ppath, sizeof ppath, "%s/t.policy", dir);
    snprintf(lpath, sizeof lpath, "%s/t.desync", dir);
    d2_registry_t reg;
    check("shut registry", 0, load_fixture_registry(&reg));
    char why[256] = "";
    struct dsypolicy_rt *rt = NULL;
    int rc = dsypolicy_rt_init(&rt, ppath, lpath, &reg, 0, 0, 1000, why, sizeof why);
    check("shut init", 0, rc);
    if (rc == 0) {
        check("shut learner start", 0, dsypolicy_rt_learner_start(rt, 0));
        __atomic_store_n(&g_shutdown_entered, 0, __ATOMIC_RELAXED);
        g_shutdown_delay_us = 80000;
        pthread_t th;
        check("shut thread create", 0, pthread_create(&th, NULL, shutdown_thread, rt));
        for (int i = 0; i < 1000 && !__atomic_load_n(&g_shutdown_entered, __ATOMIC_ACQUIRE); i++)
            usleep(1000);
        check("shut thread entered learner stop", 1,
              __atomic_load_n(&g_shutdown_entered, __ATOMIC_ACQUIRE) != 0);
        struct timespec t0, t1;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        dsypolicy_rt_shutdown(rt);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        long elapsed_ms = (long)(t1.tv_sec - t0.tv_sec) * 1000L +
                          (long)(t1.tv_nsec - t0.tv_nsec) / 1000000L;
        check("shut second caller waited for first", 1, elapsed_ms >= 30);
        (void)pthread_join(th, NULL);
        dsypolicy_rt_free(rt);
        g_shutdown_delay_us = 0;
    }
    d2_registry_free(&reg);
    const char *names[] = { "t.policy" };
    cleanup_dir(dir, names, 1);
}

struct snap_release_arg {
    struct pol_ctx *pol;
    const struct pol_snapshot *snap;
    int delay_us;
};

static void *snap_release_thread(void *ud) {
    struct snap_release_arg *a = ud;
    if (a->delay_us > 0) usleep((useconds_t)a->delay_us);
    pol_snapshot_release(a->pol, a->snap);
    return NULL;
}

/* A saver COW snapshot pinning >1 MiB of live entries must not make clear
 * fail with a spurious cap error: cancel/wait for the snapshot and retry. */
static void test_clear_waits_for_snapshot_release(void) {
    char dir[] = "/tmp/dsypolrtXXXXXX";
    check("clearcap mkdtemp", 1, mkdtemp(dir) != NULL);
    char ppath[512], lpath[512];
    snprintf(ppath, sizeof ppath, "%s/t.policy", dir);
    snprintf(lpath, sizeof lpath, "%s/t.desync", dir);
    d2_registry_t reg;
    check("clearcap registry", 0, load_fixture_registry(&reg));
    char why[256] = "";
    struct dsypolicy_rt *rt = NULL;
    int rc = dsypolicy_rt_init(&rt, ppath, lpath, &reg, 0, 0, 6000, why, sizeof why);
    check("clearcap init", 0, rc);
    if (rc != 0) printf("  why: %s\n", why);
    if (rc == 0) {
        struct pol_ctx *pol = dsypolicy_rt_pol(rt);
        struct pol_candidate_ref refs[8];
        size_t nrefs = 0;
        for (size_t i = 0; i < pol_candidate_count(pol) && nrefs < 8u; i++) {
            const struct pol_candidate_desc *d = pol_candidate_desc_at(pol, i);
            if (d != NULL && d->engine == POL_ENGINE_D1 &&
                (d->proto_mask & POL_PROTO_BIT_TCP) != 0u &&
                pol_candidate_ref_at(pol, i, &refs[nrefs]) == POL_OK) {
                nrefs++;
            }
        }
        check("clearcap 8 D1 TCP candidates", 8, (long)nrefs);
        int rec_ok = 1;
        char host[64];
        for (unsigned h = 0; h < 800u && rec_ok; h++) {
            snprintf(host, sizeof host, "c%04u.example.com", h);
            for (size_t c = 0; c < nrefs; c++) {
                if (pol_record(pol, POL_PROTO_TCP, host, &refs[c], 1, 1, "ok", 6000, 1, 0) != POL_OK) {
                    rec_ok = 0;
                    break;
                }
            }
        }
        check("clearcap records accepted", 1, rec_ok);
        struct pol_accounting before;
        memset(&before, 0, sizeof before);
        pol_accounting(pol, &before);
        check("clearcap live > 1 MiB", 1, before.live_bytes > 1024u * 1024u);
        const struct pol_snapshot *snap = NULL;
        check("clearcap snapshot acquire", POL_OK, pol_snapshot_acquire(pol, &snap));
        struct snap_release_arg arg = { pol, snap, 50000 };
        pthread_t th;
        check("clearcap release thread create", 0, pthread_create(&th, NULL, snap_release_thread, &arg));
        g_emit_rt = rt;
        g_clear_seq = 77;
        struct timespec t0, t1;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        char ev[512];
        capture(ev, sizeof ev, do_clear);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        long elapsed_ms = (long)(t1.tv_sec - t0.tv_sec) * 1000L +
                          (long)(t1.tv_nsec - t0.tv_nsec) / 1000000L;
        (void)pthread_join(th, NULL);
        struct pol_accounting after;
        memset(&after, 0, sizeof after);
        pol_accounting(pol, &after);
        check("clearcap clear waited for snapshot", 1, elapsed_ms >= 30);
        check("clearcap clear succeeded (entries 0)", 0, (long)after.entries);
        check("clearcap clear ack ok true", 1, strstr(ev, "\"ok\":true") != NULL);
        dsypolicy_rt_shutdown(rt);
        dsypolicy_rt_free(rt);
    }
    d2_registry_free(&reg);
    const char *names[] = { "t.policy" };
    cleanup_dir(dir, names, 1);
}

int main(void) {
    ctl_init(1);
    test_fresh_empty_and_events();
    test_import_priority_and_tombstone();
    test_unknown_policy_filter();
    test_initial_save_failure();
    test_clear_epoch_rows_shutdown();
    test_clear_failure();
    test_large_policy_reload_roundtrip();
    test_concurrent_shutdown_waits();
    test_clear_waits_for_snapshot_release();
    ctl_init(0);
    return unit_done("dsypolicyrtmatch");
}
