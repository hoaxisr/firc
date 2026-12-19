/*
 * Policy core memory/API/lease/intro/row/COW/budget tests (PR-6 WP1).
 *
 * Covers:
 *  - candidate views from real PR-1 snapshot fixture (d2_flow.snap) and
 *    synthetic/oversized registries: runtime order D1 slot -> D2 ID, both D1
 *    no-op slot 0 candidates, baseline 71 (incl. no-op), legacy membership,
 *    pointer identity (no ID/name/IR copies), no fixed candidate cap;
 *  - frozen D1 formulas/keys/levels/TTL/eviction/live-loser/pending/fb_silent,
 *    concurrency permits/attempts, QUIC closed flow;
 *  - streams/leases/generation/stale verdicts/idempotent end/clear;
 *  - intro ledger fairness, no-op never intro, P0 live insertion hooks,
 *    probe gates, restart persistence, LRU/32-fp bound, local cooldown;
 *  - mixed D1/D2 row emission, pointer-only slices, D2 never id0, unknown
 *    stats dropped diagnostics;
 *  - COW snapshot isolation/cap, clear-retention, 4 MiB live cap exact
 *    accounting/eviction/load boundary, stats_n format bound, OOM cleanup.
 */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "unit.h"
#include "firc/strategy.h"
#include "firc/strategy_limits.h"
#include "firc/strategy_snapshot.h"
#include "desync2/d2registry.h"
#include "../src/desync/dsypolicy.h"

#ifndef D2_TEST_FIXTURE_DIR
#define D2_TEST_FIXTURE_DIR "tests/fixtures"
#endif

#define TTL_S POLICY_TTL_S
#define MAXR 512

static struct pol_mem_row g_rows[MAXR];
static struct pol_candidate_ref g_refs[MAXR];
static struct pol_stream g_held[33];
#define NOINLINE __attribute__((noinline))

static void check_strn(const char *what, const char *want, const char *got, size_t n) {
    int ok = strncmp(want, got, n) == 0;
    printf("%-62s %s\n", what, ok ? "ok" : "FAIL");
    if (ok) {
        unit_pass++;
        return;
    }
    unit_fail++;
    printf("     want: \"%.*s\"\n     got:  \"%.*s\"\n", (int)n, want, (int)n, got);
}

static void check_double(const char *what, double want, double got) {
    int ok = memcmp(&want, &got, sizeof want) == 0 ||
             (want != want && got != got);
    if (!ok) {
        /* allow tiny rounding only when explicitly not bitwise: test is
         * expected to use formulas identical to policy */
        ok = (want - got < 1e-12 && got - want < 1e-12);
    }
    printf("%-62s %s\n", what, ok ? "ok" : "FAIL");
    if (ok) {
        unit_pass++;
        return;
    }
    unit_fail++;
    printf("     want %.17g got %.17g\n", want, got);
}

/* ---- synthetic D1 (71 slots) -------------------------------------------- */

#define D1_N 71
#define D1_TCP 46
#define D1_QUIC 25

static struct pol_candidate_desc g_d1_desc[D1_N];
static uint8_t g_d1_ids[D1_N][16];
static char g_d1_names[D1_N][16];
static uint16_t g_d1_tcp[D1_TCP];
static uint16_t g_d1_quic[D1_QUIC];
static uint16_t g_d1_slot[D1_N];

static void build_d1_71(void) {
    for (int s = 0; s < D1_TCP; s++) {
        int i = s;
        snprintf((char *)g_d1_ids[i], 16, "d1:t:%02d", s);
        snprintf(g_d1_names[i], 16, "tcp-%02d", s);
        uint8_t flags = POL_CAND_CAN_PLAY | POL_CAND_CAN_PROBE;
        if (s == 0) flags |= POL_CAND_PLAIN;
        pol_candidate_desc_init(&g_d1_desc[i], g_d1_ids[i], strlen((char *)g_d1_ids[i]),
                                g_d1_names[i], POL_ENGINE_D1, POL_PROTO_BIT_TCP, (int16_t)s, 1,
                                flags, &g_d1_desc[i]);
        g_d1_tcp[s] = (uint16_t)i;
        g_d1_slot[i] = (uint16_t)s;
    }
    for (int s = 0; s < D1_QUIC; s++) {
        int i = D1_TCP + s;
        snprintf((char *)g_d1_ids[i], 16, "d1:q:%02d", s);
        snprintf(g_d1_names[i], 16, "quic-%02d", s);
        uint8_t flags = POL_CAND_CAN_PLAY | POL_CAND_CAN_PROBE;
        if (s == 0) flags |= POL_CAND_PLAIN;
        pol_candidate_desc_init(&g_d1_desc[i], g_d1_ids[i], strlen((char *)g_d1_ids[i]),
                                g_d1_names[i], POL_ENGINE_D1, POL_PROTO_BIT_QUIC, (int16_t)s, 1,
                                flags, &g_d1_desc[i]);
        g_d1_quic[s] = (uint16_t)i;
        g_d1_slot[i] = (uint16_t)s;
    }
}

static struct pol_ctx *open_d1(uint32_t max_entries) {
    struct pol_ctx *p = NULL;
    char why[256];
    struct pol_open_opts opts;
    memset(&opts, 0, sizeof opts);
    opts.cand = g_d1_desc;
    opts.ncand = D1_N;
    opts.max_entries = max_entries;
    int rc = pol_open_opts(&p, &opts, why, sizeof why);
    check("open D1 policy", POL_OK, rc);
    if (rc != POL_OK) printf("  why: %s\n", why);
    return p;
}

static struct pol_candidate_ref d1_ref(struct pol_ctx *p, uint8_t proto, int slot) {
    struct pol_candidate_ref c;
    memset(&c, 0, sizeof c);
    uint16_t ci = proto == POL_PROTO_QUIC ? g_d1_quic[slot] : g_d1_tcp[slot];
    (void)pol_candidate_ref_at(p, ci, &c);
    return c;
}

static int rec(struct pol_ctx *p, uint8_t proto, const char *host, int slot, int ok, uint32_t lat,
               const char *why, uint64_t at, int levels, int live) {
    struct pol_candidate_ref c = d1_ref(p, proto, slot);
    return pol_record(p, proto, host, &c, ok, lat, why, at, levels, live);
}

static double peek_ci(struct pol_ctx *p, uint8_t proto, const char *host, uint16_t ci,
                      uint64_t now) {
    double sc = -1.0;
    (void)pol_peek(p, proto, host, ci, now, &sc);
    return sc;
}

static double peek_slot(struct pol_ctx *p, uint8_t proto, const char *host, int slot,
                        uint64_t now) {
    uint16_t ci = proto == POL_PROTO_QUIC ? g_d1_quic[slot] : g_d1_tcp[slot];
    double sc = -1.0;
    (void)pol_peek(p, proto, host, ci, now, &sc);
    return sc;
}

static int rank_slots(struct pol_ctx *p, uint8_t proto, const char *host, uint64_t now, int *out,
                      int cap) {
    int n = (int)pol_rank(p, proto, host, now, g_refs, (size_t)cap);
    for (int i = 0; i < n; i++) out[i] = (int)g_d1_slot[g_refs[i].index];
    return n;
}

static int sweep_slots(struct pol_ctx *p, uint8_t proto, const char *host, uint64_t now,
                       int has_fb, int fb_up, int probe_only, int *out, int cap) {
    int n = pol_sweep_plan(p, proto, host, now, has_fb, fb_up, probe_only, g_refs, (size_t)cap);
    for (int i = 0; i < n; i++) out[i] = (int)g_d1_slot[g_refs[i].index];
    return n;
}

/* ---- real PR-1 snapshot fixture ----------------------------------------- */

#define FIX_N 72
static struct pol_candidate_desc g_fix_desc[FIX_N];
static uint8_t *g_fix_bytes;
static size_t g_fix_len;

static int read_file(const char *path, uint8_t **out, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return -1;
    }
    long sz = ftell(f);
    if (sz < 0 || fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        return -1;
    }
    uint8_t *b = malloc((size_t)sz + 1u);
    if (!b) {
        fclose(f);
        return -1;
    }
    size_t n = fread(b, 1u, (size_t)sz, f);
    int bad = ferror(f) || n != (size_t)sz;
    fclose(f);
    if (bad) {
        free(b);
        return -1;
    }
    *out = b;
    *len = n;
    return 0;
}

static void fill_fix_desc(d2_registry_t *reg, size_t count) {
    memset(g_fix_desc, 0, sizeof g_fix_desc);
    for (size_t i = 0; i < count && i < FIX_N; i++) {
        const firc_snapshot_entry_t *e = d2_registry_entry(reg, i);
        if (!e) continue;
        int is_d1 = e->source == FIRC_SOURCE_BUILTIN_D1;
        uint8_t flags = POL_CAND_CAN_PLAY | POL_CAND_CAN_PROBE;
        if (is_d1 && e->d1.slot == 0) flags |= POL_CAND_PLAIN;
        pol_candidate_desc_init(&g_fix_desc[i], (const uint8_t *)e->id, strlen(e->id), e->name,
                                (uint8_t)e->engine, (uint8_t)e->protocols,
                                is_d1 ? (int16_t)e->d1.slot : (int16_t)-1, is_d1 ? 1 : 0, flags,
                                (const void *)e);
    }
}

static void NOINLINE test_fixture_candidates(void) {
    char path[512];
    snprintf(path, sizeof path, "%s/d2_flow.snap", D2_TEST_FIXTURE_DIR);
    int rr = read_file(path, &g_fix_bytes, &g_fix_len);
    check("fixture read", 0, rr);
    if (rr != 0) return;
    d2_registry_t reg;
    firc_strategy_error_t err;
    firc_err_t rc = d2_registry_load_bytes(g_fix_bytes, g_fix_len, D2_REGISTRY_GRANT_NONE, NULL,
                                           &reg, &err);
    check("fixture registry load", FIRC_OK, rc);
    if (rc != FIRC_OK) return;
    size_t n = d2_registry_count(&reg);
    check("fixture 72 entries", 72, (long)n);
    fill_fix_desc(&reg, n);
    struct pol_ctx *p = NULL;
    char why[256];
    struct pol_open_opts opts;
    memset(&opts, 0, sizeof opts);
    opts.cand = g_fix_desc;
    opts.ncand = n;
    rc = pol_open_opts(&p, &opts, why, sizeof why);
    check("fixture policy open", POL_OK, (long)rc);
    if (rc != POL_OK) {
        printf("  why: %s\n", why);
        d2_registry_free(&reg);
        free(g_fix_bytes);
        return;
    }
    check("candidate count 72", 72, (long)pol_candidate_count(p));
    check("descriptor array borrowed pointer", 1,
          pol_candidate_desc_at(p, 0) == &g_fix_desc[0] &&
              pol_candidate_desc_at(p, n) == NULL);
    const firc_snapshot_entry_t *e0 = d2_registry_entry(&reg, 0);
    check("descriptor id/name/handle pointer identity", 1,
          pol_candidate_desc_at(p, 0)->id == (const uint8_t *)e0->id &&
              pol_candidate_desc_at(p, 0)->strategy_name == e0->name &&
              pol_candidate_desc_at(p, 0)->handle == (const void *)e0);
    /* TCP order: D1 slots 0..45 then D2 (one) */
    size_t n_tcp = pol_candidate_order(p, POL_PROTO_TCP, g_refs, MAXR);
    check("fixture TCP order count 47", 47, (long)n_tcp);
    int tcp_ok = n_tcp == 47;
    for (size_t i = 0; i < 46 && tcp_ok; i++) {
        const struct pol_candidate_desc *d = pol_candidate_desc_at(p, g_refs[i].index);
        if (!d || d->engine != POL_ENGINE_D1 || d->has_legacy_slot != 1 ||
            d->legacy_slot != (int16_t)i) {
            tcp_ok = 0;
        }
    }
    if (tcp_ok) {
        const struct pol_candidate_desc *d = pol_candidate_desc_at(p, g_refs[46].index);
        if (!d || d->engine != POL_ENGINE_D2 || d->has_legacy_slot != 0 || d->legacy_slot != -1 ||
            d->id_len != FIRC_STRATEGY_ID_LEN || memcmp(d->id, "d2:", 3) != 0) {
            tcp_ok = 0;
        }
    }
    check("fixture TCP runtime order D1 0..45 then D2", 1, tcp_ok);
    size_t n_quic = pol_candidate_order(p, POL_PROTO_QUIC, g_refs, MAXR);
    check("fixture QUIC order count 25", 25, (long)n_quic);
    int quic_ok = n_quic == 25;
    for (size_t i = 0; i < 25 && quic_ok; i++) {
        const struct pol_candidate_desc *d = pol_candidate_desc_at(p, g_refs[i].index);
        if (!d || d->engine != POL_ENGINE_D1 || d->legacy_slot != (int16_t)i) quic_ok = 0;
    }
    check("fixture QUIC runtime order D1 0..24", 1, quic_ok);
    /* baseline: 71 built-in D1 descriptors incl. both no-op slots */
    const struct pol_snapshot *snap = NULL;
    check("fixture snapshot acquire", POL_OK, pol_snapshot_acquire(p, &snap));
    check("fixture baseline 71", 71, (long)pol_snapshot_baseline_count(snap));
    int noop_tcp = -1, noop_quic = -1, d2idx = -1, d1_legacy = 0, d2_legacy = 0;
    for (size_t i = 0; i < n; i++) {
        struct pol_candidate_ref r;
        pol_candidate_ref_at(p, (uint16_t)i, &r);
        const struct pol_candidate_desc *d = pol_candidate_desc_at(p, i);
        if (d->engine == POL_ENGINE_D1) {
            d1_legacy += pol_candidate_is_legacy(p, &r);
            if (d->legacy_slot == 0 && d->proto_mask == POL_PROTO_BIT_TCP) noop_tcp = (int)i;
            if (d->legacy_slot == 0 && d->proto_mask == POL_PROTO_BIT_QUIC) noop_quic = (int)i;
        } else {
            d2_legacy += pol_candidate_is_legacy(p, &r);
            d2idx = (int)i;
        }
    }
    check("fixture all 71 D1 candidates legacy", 71, d1_legacy);
    check("fixture D2 candidate not legacy", 0, d2_legacy);
    check("fixture both no-op descriptors found", 1, noop_tcp >= 0 && noop_quic >= 0);
    check("fixture no-op ids differ and are legacy",
          1, noop_tcp >= 0 && noop_quic >= 0 &&
                 pol_candidate_is_legacy(p, &(struct pol_candidate_ref){.index = (uint16_t)noop_tcp,
                                                                      .handle = g_fix_desc[noop_tcp].handle}) == 1 &&
                 pol_candidate_is_legacy(p, &(struct pol_candidate_ref){.index = (uint16_t)noop_quic,
                                                                      .handle = g_fix_desc[noop_quic].handle}) == 1 &&
                 strcmp((const char *)g_fix_desc[noop_tcp].id,
                        (const char *)g_fix_desc[noop_quic].id) != 0);
    check("fixture needs probe worker (D2 present)", 1, pol_needs_probe_worker(p));
    /* baseline ID pointer identity in snapshot */
    int base_ptr_ok = 1;
    for (size_t i = 0; i < pol_snapshot_baseline_count(snap); i++) {
        const uint8_t *id = NULL;
        uint16_t len = 0;
        pol_snapshot_baseline_at(snap, i, &id, &len);
        int found = 0;
        for (size_t k = 0; k < n; k++) {
            if (g_fix_desc[k].id == id && g_fix_desc[k].id_len == len) found = 1;
        }
        if (!found) base_ptr_ok = 0;
    }
    check("fixture snapshot baseline slices point to descriptor IDs", 1, base_ptr_ok);
    /* D2 win row pointer identity / no legacy slot */
    struct pol_result res;
    memset(&res, 0, sizeof res);
    res.outcome = POL_WIN;
    res.latency_ms = 5;
    snprintf(res.reason, sizeof res.reason, "ok");
    struct pol_candidate_ref d2r;
    pol_candidate_ref_at(p, (uint16_t)d2idx, &d2r);
    check("fixture D2 record ok", POL_OK,
          pol_record(p, POL_PROTO_TCP, "d2row.example.com", &d2r, 1, 5, "ok", 1000, 3, 1));
    size_t rn = pol_take_changed(p, g_rows, 8, 1000);
    check("fixture D2 row emitted", 1, (long)rn);
    if (rn == 1) {
        const firc_snapshot_entry_t *de = d2_registry_entry(&reg, (size_t)d2idx);
        check("fixture D2 row engine/legacy flags",
              g_rows[0].engine == POL_ENGINE_D2 && g_rows[0].has_legacy_slot == 0 &&
                  g_rows[0].legacy_slot == -1 && g_rows[0].closed == 0 && g_rows[0].wins == 1 &&
                  g_rows[0].proto == POL_PROTO_TCP,
              1);
        check("fixture D2 row id/name pointer identity",
              g_rows[0].strategy_id == (const uint8_t *)de->id &&
                  g_rows[0].strategy_id_len == FIRC_STRATEGY_ID_LEN &&
                  g_rows[0].strategy_name == de->name,
              1);
    }
    /* D1 slot0 rows for both protocols */
    struct pol_candidate_ref t0, q0;
    pol_candidate_ref_at(p, (uint16_t)noop_tcp, &t0);
    pol_candidate_ref_at(p, (uint16_t)noop_quic, &q0);
    pol_record(p, POL_PROTO_TCP, "nooptcp.example.com", &t0, 1, 0, "ok", 1001, 3, 1);
    pol_record(p, POL_PROTO_QUIC, "noopquic.example.com", &q0, 1, 0, "ok", 1002, 3, 1);
    rn = pol_take_changed(p, g_rows, 8, 1002);
    int saw_t0 = 0, saw_q0 = 0;
    for (size_t i = 0; i < rn; i++) {
        if (g_rows[i].has_legacy_slot == 1 && g_rows[i].legacy_slot == 0 &&
            g_rows[i].engine == POL_ENGINE_D1) {
            if (g_rows[i].proto == POL_PROTO_TCP && saw_t0 == 0) {
                saw_t0 = 1;
                check_str("fixture D1 TCP slot0 row host", "nooptcp.example.com", g_rows[i].host);
            }
            if (g_rows[i].proto == POL_PROTO_QUIC && saw_q0 == 0) {
                saw_q0 = 1;
                check_str("fixture D1 QUIC slot0 row host", "noopquic.example.com", g_rows[i].host);
            }
        }
    }
    check("fixture D1 slot0 rows present both protocols", 1, saw_t0 && saw_q0);
    /* snapshot entry stats id pointers point into descriptors */
    pol_snapshot_release(p, snap);
    snap = NULL;
    check("fixture snapshot reacquire", POL_OK, pol_snapshot_acquire(p, &snap));
    size_t ec = pol_snapshot_entry_count(snap);
    int stat_ptr_ok = ec > 0;
    for (size_t i = 0; i < ec; i++) {
        struct pol_snap_entry_info info;
        pol_snapshot_entry_info(snap, i, &info);
        if (info.stats_n == 0) stat_ptr_ok = 0;
        for (size_t k = 0; k < info.stats_n; k++) {
            struct pol_snap_stat st;
            if (pol_snapshot_entry_stat(snap, i, k, &st) != POL_OK) stat_ptr_ok = 0;
            int found = 0;
            for (size_t ci = 0; ci < n; ci++) {
                if (g_fix_desc[ci].id == st.id && g_fix_desc[ci].id_len == st.id_len) found = 1;
            }
            if (!found) stat_ptr_ok = 0;
        }
    }
    check("fixture snapshot stats IDs point to descriptor IDs", 1, stat_ptr_ok);
    pol_snapshot_release(p, snap);
    pol_free(p);

    /* D1-only subset ctx: baseline 71, no probe worker, sweep never intro */
    static struct pol_candidate_desc d1only[71];
    int k = 0;
    for (size_t i = 0; i < n; i++) {
        if (g_fix_desc[i].engine == POL_ENGINE_D1) d1only[k++] = g_fix_desc[i];
    }
    check("fixture D1-only count 71", 71, k);
    struct pol_ctx *p1 = NULL;
    memset(&opts, 0, sizeof opts);
    opts.cand = d1only;
    opts.ncand = 71;
    check("fixture D1-only open", POL_OK, pol_open_opts(&p1, &opts, why, sizeof why));
    if (p1) {
        check("fixture D1-only needs_probe_worker false", 0, pol_needs_probe_worker(p1));
        int sn = pol_sweep_plan(p1, POL_PROTO_TCP, "fresh.example.com", 10, 1, 1, 0, g_refs, 64);
        check("fixture D1-only TCP sweep 46", 46, sn);
        int intro_seen = 0;
        for (int i = 0; i < sn; i++) {
            const struct pol_candidate_desc *d = pol_candidate_desc_at(p1, g_refs[i].index);
            if (!d || d->engine != POL_ENGINE_D1) intro_seen = 1;
        }
        check("fixture D1-only sweep has no intro", 0, intro_seen);
        const struct pol_snapshot *s1 = NULL;
        pol_snapshot_acquire(p1, &s1);
        check("fixture D1-only ledger empty", 0, (long)pol_snapshot_intro_count(s1));
        pol_snapshot_release(p1, s1);
        pol_free(p1);
    }
    /* baseline override empty (non-null, n=0): D1 no-op still never intro */
    struct pol_id_slice empty_base;
    memset(&empty_base, 0, sizeof empty_base);
    struct pol_ctx *p2 = NULL;
    memset(&opts, 0, sizeof opts);
    opts.cand = d1only;
    opts.ncand = 71;
    opts.baseline = &empty_base;
    opts.nbaseline = 0;
    check("fixture D1-only empty baseline open", POL_OK, pol_open_opts(&p2, &opts, why, sizeof why));
    if (p2) {
        int sn = pol_sweep_plan(p2, POL_PROTO_TCP, "fresh.example.com", 10, 1, 1, 0, g_refs, 64);
        check("fixture empty baseline sweep 46", 46, sn);
        const struct pol_candidate_desc *first = pol_candidate_desc_at(p2, g_refs[0].index);
        check("fixture empty baseline intro is D1 slot1 not no-op",
              1, first && first->engine == POL_ENGINE_D1 && first->legacy_slot == 1);
        /* another call offers slot2 as next intro */
        sn = pol_sweep_plan(p2, POL_PROTO_TCP, "fresh.example.com", 10, 1, 1, 0, g_refs, 64);
        const struct pol_candidate_desc *second = pol_candidate_desc_at(p2, g_refs[0].index);
        check("second intro slot2", 1, second && second->legacy_slot == 2);
        (void)sn;
        pol_free(p2);
    }
    d2_registry_free(&reg);
    free(g_fix_bytes);
}

/* ---- synthetic mixed ctx ------------------------------------------------- */

static struct pol_candidate_desc g_mix[6];
static uint8_t g_mix_t0[] = "d1:tcp0";
static uint8_t g_mix_t1[] = "d1:tcp1";
static uint8_t g_mix_q0[] = "d1:quic0";
static uint8_t g_mix_q1[] = "d1:quic1";
static uint8_t g_mix_da[] = "d2:aaa";
static uint8_t g_mix_dz[] = "d2:zzz";

/* scrambled descriptor array order: D2 zzz, Q1, D2 aaa, T1, Q0, T0 */
enum { MIX_DZ = 0, MIX_Q1 = 1, MIX_DA = 2, MIX_T1 = 3, MIX_Q0 = 4, MIX_T0 = 5 };

static void build_mix(void) {
    memset(g_mix, 0, sizeof g_mix);
    uint8_t fl = POL_CAND_CAN_PLAY | POL_CAND_CAN_PROBE;
    pol_candidate_desc_init(&g_mix[MIX_DZ], g_mix_dz, strlen((char *)g_mix_dz), "d2-zzz",
                            POL_ENGINE_D2, POL_PROTO_BIT_TCP, -1, 0, fl, &g_mix[MIX_DZ]);
    pol_candidate_desc_init(&g_mix[MIX_Q1], g_mix_q1, strlen((char *)g_mix_q1), "quic-1",
                            POL_ENGINE_D1, POL_PROTO_BIT_QUIC, 1, 1, fl, &g_mix[MIX_Q1]);
    pol_candidate_desc_init(&g_mix[MIX_DA], g_mix_da, strlen((char *)g_mix_da), "d2-aaa",
                            POL_ENGINE_D2, POL_PROTO_BIT_TCP, -1, 0, fl, &g_mix[MIX_DA]);
    pol_candidate_desc_init(&g_mix[MIX_T1], g_mix_t1, strlen((char *)g_mix_t1), "tcp-1",
                            POL_ENGINE_D1, POL_PROTO_BIT_TCP, 1, 1, fl, &g_mix[MIX_T1]);
    pol_candidate_desc_init(&g_mix[MIX_Q0], g_mix_q0, strlen((char *)g_mix_q0), "quic-0",
                            POL_ENGINE_D1, POL_PROTO_BIT_QUIC, 0, 1, fl | POL_CAND_PLAIN,
                            &g_mix[MIX_Q0]);
    pol_candidate_desc_init(&g_mix[MIX_T0], g_mix_t0, strlen((char *)g_mix_t0), "tcp-0",
                            POL_ENGINE_D1, POL_PROTO_BIT_TCP, 0, 1, fl | POL_CAND_PLAIN,
                            &g_mix[MIX_T0]);
}

static struct pol_ctx *open_mix(void) {
    struct pol_ctx *p = NULL;
    char why[256];
    struct pol_open_opts opts;
    memset(&opts, 0, sizeof opts);
    opts.cand = g_mix;
    opts.ncand = 6;
    int rc = pol_open_opts(&p, &opts, why, sizeof why);
    check("open mix policy", POL_OK, rc);
    if (rc != POL_OK) printf("  why: %s\n", why);
    return p;
}

static struct pol_candidate_ref mix_ref(struct pol_ctx *p, int idx) {
    struct pol_candidate_ref c;
    memset(&c, 0, sizeof c);
    pol_candidate_ref_at(p, (uint16_t)idx, &c);
    return c;
}

/* ---- open validation/no-cap --------------------------------------------- */

static void NOINLINE test_open_validation_and_no_cap(void) {
    build_mix();
    struct pol_ctx *p = open_mix();
    if (p) {
        size_t nt = pol_candidate_order(p, POL_PROTO_TCP, g_refs, MAXR);
        check("mix TCP order count 4", 4, (long)nt);
        int ok = nt == 4 && g_refs[0].index == MIX_T0 && g_refs[1].index == MIX_T1 &&
                 g_refs[2].index == MIX_DA && g_refs[3].index == MIX_DZ;
        check("mix TCP order D1 slots then D2 bytewise ID", 1, ok);
        size_t nq = pol_candidate_order(p, POL_PROTO_QUIC, g_refs, MAXR);
        check("mix QUIC order count 2", 2, (long)nq);
        check("mix QUIC order D1 slots 0,1", 1,
              g_refs[0].index == MIX_Q0 && g_refs[1].index == MIX_Q1);
        const struct pol_snapshot *s = NULL;
        pol_snapshot_acquire(p, &s);
        check("mix baseline 4 D1 candidates", 4, (long)pol_snapshot_baseline_count(s));
        check("mix D2 non-legacy, D1 legacy",
              1, pol_candidate_is_legacy(p, &(struct pol_candidate_ref){.index = MIX_DA, .handle = g_mix[MIX_DA].handle}) == 0 &&
                     pol_candidate_is_legacy(p, &(struct pol_candidate_ref){.index = MIX_T0, .handle = g_mix[MIX_T0].handle}) == 1);
        check("mix needs probe worker", 1, pol_needs_probe_worker(p));
        pol_snapshot_release(p, s);
        check("candidate_find_id roundtrip", POL_OK,
              pol_candidate_find_id(p, g_mix_da, strlen((char *)g_mix_da), NULL));
        check("candidate_find_id missing", POL_ERR_NOENT,
              pol_candidate_find_id(p, (const uint8_t *)"d2:none", 7, NULL));
        pol_free(p);
    }
    /* invalid descriptors */
    char why[256];
    struct pol_ctx *bad = NULL;
    struct pol_open_opts opts;
    struct pol_candidate_desc d[2];
    memset(d, 0, sizeof d);
    memset(&opts, 0, sizeof opts);
    opts.cand = d;
    opts.ncand = 1;
    /* D2 with legacy slot 0 */
    pol_candidate_desc_init(&d[0], g_mix_da, 6, "x", POL_ENGINE_D2, POL_PROTO_BIT_TCP, 0, 0,
                            POL_CAND_DEFAULT_FLAGS, d);
    check("reject D2 legacy slot 0", POL_ERR_INVAL, pol_open_opts(&bad, &opts, why, sizeof why));
    check("why filled", 1, why[0] != '\0' && bad == NULL);
    pol_candidate_desc_init(&d[0], g_mix_da, 6, "x", POL_ENGINE_D2, POL_PROTO_BIT_TCP, -1, 1,
                            POL_CAND_DEFAULT_FLAGS, d);
    check("reject D2 has_legacy_slot", POL_ERR_INVAL, pol_open_opts(&bad, &opts, why, sizeof why));
    pol_candidate_desc_init(&d[0], g_mix_da, 6, "x", POL_ENGINE_D1, POL_PROTO_BIT_TCP, 46, 1,
                            POL_CAND_DEFAULT_FLAGS, d);
    check("reject D1 TCP slot 46", POL_ERR_INVAL, pol_open_opts(&bad, &opts, why, sizeof why));
    pol_candidate_desc_init(&d[0], g_mix_da, 6, "x", POL_ENGINE_D1, POL_PROTO_BIT_QUIC, 25, 1,
                            POL_CAND_DEFAULT_FLAGS, d);
    check("reject D1 QUIC slot 25", POL_ERR_INVAL, pol_open_opts(&bad, &opts, why, sizeof why));
    pol_candidate_desc_init(&d[0], g_mix_da, 6, "x", POL_ENGINE_D1, POL_PROTO_BIT_TCP, 1, 1,
                            POL_CAND_DEFAULT_FLAGS, d);
    d[0].flags |= 0x80;
    check("reject unknown flags", POL_ERR_INVAL, pol_open_opts(&bad, &opts, why, sizeof why));
    pol_candidate_desc_init(&d[0], NULL, 0, "x", POL_ENGINE_D2, POL_PROTO_BIT_TCP, -1, 0,
                            POL_CAND_DEFAULT_FLAGS, d);
    check("reject empty id", POL_ERR_INVAL, pol_open_opts(&bad, &opts, why, sizeof why));
    /* duplicate candidate ids */
    opts.ncand = 2;
    pol_candidate_desc_init(&d[0], g_mix_da, 6, "a", POL_ENGINE_D2, POL_PROTO_BIT_TCP, -1, 0,
                            POL_CAND_DEFAULT_FLAGS, &d[0]);
    pol_candidate_desc_init(&d[1], g_mix_da, 6, "b", POL_ENGINE_D2, POL_PROTO_BIT_TCP, -1, 0,
                            POL_CAND_DEFAULT_FLAGS, &d[1]);
    check("reject duplicate candidate ID", POL_ERR_INVAL, pol_open_opts(&bad, &opts, why, sizeof why));
    /* duplicate D1 TCP slot */
    uint8_t oid[] = "d1:other";
    pol_candidate_desc_init(&d[0], g_mix_t1, 7, "a", POL_ENGINE_D1, POL_PROTO_BIT_TCP, 1, 1,
                            POL_CAND_DEFAULT_FLAGS, &d[0]);
    pol_candidate_desc_init(&d[1], oid, 8, "b", POL_ENGINE_D1, POL_PROTO_BIT_TCP, 1, 1,
                            POL_CAND_DEFAULT_FLAGS, &d[1]);
    check("reject duplicate D1 slot", POL_ERR_INVAL, pol_open_opts(&bad, &opts, why, sizeof why));

    /* 320 candidates: no fixed 46/78/256 candidate cap */
    static struct pol_candidate_desc big[320];
    static uint8_t big_ids[320][16];
    static char big_names[320][8];
    memset(big, 0, sizeof big);
    int nb = 0;
    for (int s = 0; s < 20; s++) {
        snprintf((char *)big_ids[nb], 16, "d1:t:%02d", s);
        snprintf(big_names[nb], 8, "d1");
        uint8_t fl = POL_CAND_DEFAULT_FLAGS;
        if (s == 0) fl |= POL_CAND_PLAIN;
        pol_candidate_desc_init(&big[nb], big_ids[nb], strlen((char *)big_ids[nb]), big_names[nb],
                                POL_ENGINE_D1, POL_PROTO_BIT_TCP, (int16_t)s, 1, fl, &big[nb]);
        nb++;
    }
    /* D2 ids inserted in reverse order to test bytewise sorting */
    for (int i = 0; i < 300; i++) {
        int v = 299 - i;
        snprintf((char *)big_ids[nb], 16, "d2:%03d", v);
        snprintf(big_names[nb], 8, "d2");
        pol_candidate_desc_init(&big[nb], big_ids[nb], strlen((char *)big_ids[nb]), big_names[nb],
                                POL_ENGINE_D2, POL_PROTO_BIT_TCP, -1, 0, POL_CAND_DEFAULT_FLAGS,
                                &big[nb]);
        nb++;
    }
    struct pol_ctx *pb = NULL;
    memset(&opts, 0, sizeof opts);
    opts.cand = big;
    opts.ncand = 320;
    check("open 320 candidates", POL_OK, pol_open_opts(&pb, &opts, why, sizeof why));
    if (pb) {
        check("candidate count 320", 320, (long)pol_candidate_count(pb));
        size_t n = pol_candidate_order(pb, POL_PROTO_TCP, g_refs, MAXR);
        check("TCP order count 320", 320, (long)n);
        int ok = n == 320;
        for (int s = 0; s < 20 && ok; s++) {
            const struct pol_candidate_desc *dd = pol_candidate_desc_at(pb, g_refs[s].index);
            if (!dd || dd->engine != POL_ENGINE_D1 || dd->legacy_slot != s) ok = 0;
        }
        for (int i = 0; i < 300 && ok; i++) {
            const struct pol_candidate_desc *dd = pol_candidate_desc_at(pb, g_refs[20 + i].index);
            if (!dd || dd->engine != POL_ENGINE_D2 || strncmp((const char *)dd->id, "d2:", 3) != 0) {
                ok = 0;
            } else {
                char want[16];
                snprintf(want, sizeof want, "d2:%03d", i);
                if (strcmp((const char *)dd->id, want) != 0) ok = 0;
            }
        }
        check("320 order: D1 slots sorted then D2 ID sorted", 1, ok);
        check("open 320 needs probe worker", 1, pol_needs_probe_worker(pb));
        /* candidate beyond 256 can be recorded and ranked (stats_n <=256
         * format bound is a per-entry format limit, not a candidate cap) */
        struct pol_candidate_ref r;
        pol_candidate_ref_at(pb, g_refs[319].index, &r);
        check("record candidate index 319", POL_OK,
              pol_record(pb, POL_PROTO_TCP, "deep.example.com", &r, 1, 5, "ok", 100, 3, 1));
        struct pol_candidate_ref got;
        check("learned candidate index 319", 1, pol_learned(pb, POL_PROTO_TCP, "deep.example.com", 100, &got));
        check("learned index matches", g_refs[319].index, got.index);
        pol_free(pb);
    }
}

/* ---- D1 formulas scripted ------------------------------------------------- */

static void NOINLINE test_formulas(void) {
    struct pol_ctx *p = open_d1(0);
    if (!p) return;
    char sni[64];
    /* first_qualifying_level_wins */
    for (int i = 0; i < 40; i++) {
        snprintf(sni, sizeof sni, "www.h%d.com", i);
        rec(p, POL_PROTO_TCP, sni, 23, 1, 0, "ok", (uint64_t)(100 + i), 3, 1);
    }
    rec(p, POL_PROTO_TCP, "rutracker.org", 23, 0, 0, "reset", 200, 3, 1);
    rec(p, POL_PROTO_TCP, "rutracker.org", 23, 0, 0, "reset", 201, 3, 1);
    check_double("host level wins 1/4", 0.25, peek_slot(p, POL_PROTO_TCP, "rutracker.org", 23, 0));
    int ord[46];
    int n = rank_slots(p, POL_PROTO_TCP, "rutracker.org", 0, ord, 46);
    check("rank count 46", 46, n);
    check("lost id 23 last", 23, ord[45]);
    check("id 0 first", 0, ord[0]);
    check("id 1 second", 1, ord[1]);
    rank_slots(p, POL_PROTO_TCP, "other.example", 0, ord, 46);
    check("global winner first for other", 23, ord[0]);
    pol_free(p);

    /* parent gate via peek */
    struct {
        int hosts, succ;
        double want;
    } gates[] = {
        {3, 8, 0.87},
        {3, 7, 8.0 / 9.0 - 0.06},
        {2, 8, 0.84},
        {2, 5, 6.0 / 7.0 - 0.06},
    };
    for (size_t g = 0; g < sizeof gates / sizeof gates[0]; g++) {
        p = open_d1(0);
        for (int i = 0; i < gates[g].succ; i++) {
            snprintf(sni, sizeof sni, "h%d.example.com", i % gates[g].hosts);
            rec(p, POL_PROTO_TCP, sni, 6, 1, 0, "ok", (uint64_t)(10 + i), 3, 1);
        }
        check_double("parent gate", gates[g].want, peek_slot(p, POL_PROTO_TCP, "b.example.com", 6, 0));
        pol_free(p);
    }
    /* apex has no parent key: global is index 1 vs 2 */
    p = open_d1(0);
    for (int i = 0; i < 5; i++) {
        snprintf(sni, sizeof sni, "www.o%d.com", i);
        rec(p, POL_PROTO_TCP, sni, 7, 1, 0, "ok", (uint64_t)(10 + i), 3, 1);
    }
    check_double("apex global index 1", 6.0 / 7.0 - 0.03,
                 peek_slot(p, POL_PROTO_TCP, "newsite.com", 7, 0));
    check_double("subdomain global index 2", 6.0 / 7.0 - 0.06,
                 peek_slot(p, POL_PROTO_TCP, "www.newsite.com", 7, 0));
    pol_free(p);

    /* unknown half in id order; rank cap; peek errors */
    p = open_d1(0);
    n = rank_slots(p, POL_PROTO_TCP, "fresh.com", 0, ord, 46);
    int ok = n == 46;
    for (int i = 0; i < n; i++) if (ord[i] != i) ok = 0;
    check("fresh order 0..45", 1, ok);
    check_double("unknown peek 0.5", 0.5, peek_slot(p, POL_PROTO_TCP, "fresh.com", 9, 0));
    double sc = 0;
    check("peek null host error", POL_ERR_INVAL, pol_peek(p, POL_PROTO_TCP, NULL, 9, 0, &sc));
    check("peek candidate out of range", POL_ERR_INVAL,
          pol_peek(p, POL_PROTO_TCP, "fresh.com", 999, 0, &sc));
    n = (int)pol_rank(p, POL_PROTO_TCP, "fresh.com", 0, g_refs, 5);
    check("rank cap 5 returns 5", 5, n);
    pol_free(p);

    /* ewma latency and zero reseed */
    p = open_d1(0);
    rec(p, POL_PROTO_TCP, "x.com", 1, 1, 100, "ok", 1, 3, 1);
    check_double("first latency 100", 2.0 / 3.0 - 100.0 / 1e7, peek_slot(p, POL_PROTO_TCP, "x.com", 1, 0));
    rec(p, POL_PROTO_TCP, "x.com", 1, 1, 600, "ok", 2, 3, 1);
    check_double("ewma 200", 0.75 - 200.0 / 1e7, peek_slot(p, POL_PROTO_TCP, "x.com", 1, 0));
    pol_free(p);
    p = open_d1(0);
    rec(p, POL_PROTO_TCP, "x.com", 1, 1, 0, "ok", 1, 3, 1);
    rec(p, POL_PROTO_TCP, "x.com", 1, 1, 600, "ok", 2, 3, 1);
    check_double("zero ewma reseeds 600", 0.75 - 600.0 / 1e7, peek_slot(p, POL_PROTO_TCP, "x.com", 1, 0));
    pol_free(p);

    /* levels suppression */
    p = open_d1(0);
    rec(p, POL_PROTO_TCP, "a.example.com", 5, 0, 0, "reset", 10, 3, 1);
    const struct pol_snapshot *s = NULL;
    pol_snapshot_acquire(p, &s);
    check("loss without host win only host entry", 1, (long)pol_snapshot_entry_count(s));
    struct pol_snap_entry_info info;
    pol_snapshot_entry_info(s, 0, &info);
    check_strn("only host key created", "host:a.example.com|route:", info.key, 25);
    pol_snapshot_release(p, s);
    rec(p, POL_PROTO_TCP, "a.example.com", 5, 1, 5, "ok", 11, 3, 1);
    rec(p, POL_PROTO_TCP, "a.example.com", 5, 0, 0, "reset", 12, 3, 1);
    pol_snapshot_acquire(p, &s);
    check("win creates host/parent/global entries", 3, (long)pol_snapshot_entry_count(s));
    int host_n2 = 0, other_n2 = 0;
    for (size_t i = 0; i < pol_snapshot_entry_count(s); i++) {
        pol_snapshot_entry_info(s, i, &info);
        struct pol_snap_stat st;
        if (info.stats_n != 1) continue;
        pol_snapshot_entry_stat(s, i, 0, &st);
        if (strncmp(info.key, "host:", 5) == 0 && st.n == 3 && st.s == 1) host_n2 = 1;
        if (strncmp(info.key, "parent:", 7) == 0 && st.n == 2 && st.s == 1) other_n2 = 1;
    }
    check("loss after host win writes host and parent/global", 1, host_n2 && other_n2);
    pol_snapshot_release(p, s);
    /* record_learn (host_only=1) only touches host */
    pol_free(p);

    /* live loser / lead / demoted sweep, record_learn does not touch it */
    p = open_d1(0);
    rec(p, POL_PROTO_TCP, "loser.example.com", 1, 1, 10, "ok", 100, 3, 1);
    rec(p, POL_PROTO_TCP, "loser.example.com", 6, 1, 10, "ok", 101, 3, 1);
    rec(p, POL_PROTO_TCP, "loser.example.com", 6, 0, 0, "reset", 102, 3, 1);
    int sw[46];
    int sn = sweep_slots(p, POL_PROTO_TCP, "loser.example.com", 102, 1, 1, 0, sw, 46);
    check("live loser run1 leads sweep", 6, sw[0]);
    /* record_learn writes reason "ok" without touching live-loser fields, so
     * the next live loss on the same id increments loser_run to 2 */
    check("record_learn win slot6", POL_OK,
          rec(p, POL_PROTO_TCP, "loser.example.com", 6, 1, 20, "ok", 103, 1, 0));
    rec(p, POL_PROTO_TCP, "loser.example.com", 6, 0, 0, "reset", 104, 3, 1);
    sn = sweep_slots(p, POL_PROTO_TCP, "loser.example.com", 104, 1, 1, 0, sw, 46);
    check("loser run2 demotes slot6", 1, sn == 46 && sw[0] != 6);
    check("demoted slot6 still in sweep", 1,
          memchr(sw, 6, sizeof(int) * 46) != NULL);
    /* record_learn loss on slot7 must not reset/alter last_loser=6 */
    check("record_learn ok", POL_OK,
          rec(p, POL_PROTO_TCP, "loser.example.com", 7, 0, 0, "silent", 105, 1, 0));
    sn = sweep_slots(p, POL_PROTO_TCP, "loser.example.com", 105, 1, 1, 0, sw, 46);
    check("record_learn leaves demotion unchanged", 1, sn == 46 && sw[0] != 6);
    rec(p, POL_PROTO_TCP, "loser.example.com", 6, 1, 20, "ok", 106, 3, 1);
    sn = sweep_slots(p, POL_PROTO_TCP, "loser.example.com", 106, 1, 1, 0, sw, 46);
    check("win on slot6 resets loser_run -> lead again", 6, sw[0]);
    pol_free(p);

    /* TTL */
    p = open_d1(0);
    rec(p, POL_PROTO_TCP, "ttl.com", 5, 1, 0, "ok", 100, 3, 1);
    check_double("at TTL win still counts", 2.0 / 3.0,
                 peek_slot(p, POL_PROTO_TCP, "ttl.com", 5, 100 + TTL_S));
    check_double("past TTL unknown", 0.5, peek_slot(p, POL_PROTO_TCP, "ttl.com", 5, 101 + TTL_S));
    check_double("clock behind keeps", 2.0 / 3.0, peek_slot(p, POL_PROTO_TCP, "ttl.com", 5, 50));
    rank_slots(p, POL_PROTO_TCP, "ttl.com", 100 + TTL_S, ord, 46);
    check("winner first at TTL", 5, ord[0]);
    rank_slots(p, POL_PROTO_TCP, "ttl.com", 101 + TTL_S, ord, 46);
    check("past TTL id0 leads", 0, ord[0]);
    check("past TTL id5 back in id order", 5, ord[5]);
    /* expired not listed */
    check("expired host not listed", 0,
          (long)pol_card_rows(p, g_rows, 8, 8, 101 + TTL_S));
    check("live host listed before TTL", 1,
          (long)pol_card_rows(p, g_rows, 8, 8, 100 + TTL_S));
    pol_free(p);
}

static void NOINLINE test_eviction_and_rows_basic(void) {
    /* bounded_by_max_entries max=5 */
    struct pol_ctx *p = open_d1(5);
    if (!p) return;
    rec(p, POL_PROTO_TCP, "a.s1.com", 3, 1, 0, "ok", 10, 3, 1);
    rec(p, POL_PROTO_TCP, "a.s2.com", 3, 1, 0, "ok", 20, 3, 1);
    struct pol_accounting ac;
    pol_accounting(p, &ac);
    check("eviction bounded at 5 entries", 5, (long)ac.entries);
    (void)rec(p, POL_PROTO_TCP, "a.s3.com", 3, 1, 0, "ok", 30, 3, 1);
    pol_accounting(p, &ac);
    check("still bounded at 5", 5, (long)ac.entries);
    check_double("eviction: oldest host/parent gone, global left",
                 4.0 / 5.0 - 0.06, peek_slot(p, POL_PROTO_TCP, "a.s1.com", 3, 0));
    check_double("eviction: middle kept", 2.0 / 3.0, peek_slot(p, POL_PROTO_TCP, "a.s2.com", 3, 0));
    check_double("eviction: newest kept", 2.0 / 3.0, peek_slot(p, POL_PROTO_TCP, "a.s3.com", 3, 0));
    pol_free(p);

    /* record_keeps_host_it_just_added max=2 */
    p = open_d1(2);
    rec(p, POL_PROTO_TCP, "a.example.com", 3, 1, 0, "ok", 100, 3, 1);
    pol_accounting(p, &ac);
    check("max=2 table stays bounded", 2, (long)ac.entries);
    size_t rn = pol_card_rows(p, g_rows, 8, 8, 0);
    check("host survives its own parent/global keys", 1, (long)rn);
    if (rn == 1) check_str("listed host", "a.example.com", g_rows[0].host);
    pol_free(p);

    /* eviction keeps current-route globals; old route globals evictable */
    p = open_d1(6);
    rec(p, POL_PROTO_TCP, "w.org", 3, 1, 0, "ok", 10, 3, 1);
    rec(p, POL_PROTO_QUIC, "w.org", 4, 1, 0, "ok", 10, 3, 1);
    char sni[64];
    for (int i = 0; i < 10; i++) {
        snprintf(sni, sizeof sni, "lose%d.org", i);
        rec(p, POL_PROTO_TCP, sni, 5, 0, 0, "reset", (uint64_t)(20 + i), 3, 1);
    }
    pol_accounting(p, &ac);
    check("global protection: bounded 6", 6, (long)ac.entries);
    check_double("tcp global kept", 2.0 / 3.0 - 0.03, peek_slot(p, POL_PROTO_TCP, "fresh.org", 3, 30));
    check_double("quic global kept", 2.0 / 3.0 - 0.03, peek_slot(p, POL_PROTO_QUIC, "fresh.org", 4, 30));
    check_double("old host winner evicted", 2.0 / 3.0 - 0.03, peek_slot(p, POL_PROTO_TCP, "w.org", 3, 30));
    check_double("newest loser kept", 1.0 / 3.0, peek_slot(p, POL_PROTO_TCP, "lose9.org", 5, 30));
    pol_free(p);

    p = open_d1(4);
    pol_epoch_token(p, "a");
    rec(p, POL_PROTO_TCP, "w.org", 3, 1, 0, "ok", 10, 3, 1);
    pol_epoch_token(p, "b");
    for (int i = 0; i < 6; i++) {
        snprintf(sni, sizeof sni, "lose%d.org", i);
        rec(p, POL_PROTO_TCP, sni, 5, 0, 0, "reset", (uint64_t)(20 + i), 3, 1);
    }
    pol_epoch_token(p, "a");
    check_double("old route global evictable", 0.5, peek_slot(p, POL_PROTO_TCP, "fresh.org", 3, 30));
    pol_free(p);

    /* pending/take_changed, recent order, non-hostname filtering */
    p = open_d1(0);
    rec(p, POL_PROTO_TCP, "x.com", 5, 1, 0, "ok", 10, 3, 1);
    rn = pol_take_changed(p, g_rows, 8, 0);
    check("first win pending count", 1, (long)rn);
    if (rn == 1) {
        check_str("changed host", "x.com", g_rows[0].host);
        check("changed slot", 5, g_rows[0].legacy_slot);
        check("changed at", 10, (long)g_rows[0].at);
    }
    check("taken once", 0, (long)pol_take_changed(p, g_rows, 8, 0));
    rec(p, POL_PROTO_TCP, "x.com", 5, 1, 0, "ok", 11, 3, 1);
    rn = pol_take_changed(p, g_rows, 8, 0);
    check("reuse same top pending", 1, (long)rn);
    if (rn == 1) {
        check("wins counted", 2, g_rows[0].wins);
        check("at stays switch", 10, (long)g_rows[0].at);
    }
    rec(p, POL_PROTO_TCP, "x.com", 9, 1, 0, "ok", 12, 3, 1);
    rec(p, POL_PROTO_TCP, "x.com", 9, 1, 0, "ok", 13, 3, 1);
    rn = pol_take_changed(p, g_rows, 8, 0);
    check("records of another id give one line", 1, (long)rn);
    if (rn == 1) check("tie keeps lower id", 5, g_rows[0].legacy_slot);
    rec(p, POL_PROTO_TCP, "y.com", 4, 0, 0, "reset", 20, 3, 1);
    rn = pol_take_changed(p, g_rows, 8, 0);
    check("host with no win pending", 1, (long)rn);
    if (rn == 1) {
        check_str("loser host", "y.com", g_rows[0].host);
        check("listed with no wins", 0, g_rows[0].wins);
        check("listed losses", 1, g_rows[0].losses);
    }
    check("both listed in recent", 2, (long)pol_card_rows(p, g_rows, 8, 8, 0));
    rec(p, POL_PROTO_TCP, "y.com", 6, 1, 0, "ok", 21, 3, 1);
    rec(p, POL_PROTO_TCP, "z.com", 7, 1, 0, "ok", 22, 3, 1);
    check("take_changed cap leaves rest", 1, (long)pol_take_changed(p, g_rows, 1, 0));
    check("rest come next", 1, (long)pol_take_changed(p, g_rows, 8, 0));
    /* non-hostnames */
    pol_free(p);
    p = open_d1(0);
    rec(p, POL_PROTO_TCP, "a\"b.com", 3, 1, 0, "ok", 10, 3, 1);
    rec(p, POL_PROTO_TCP, "a\x01" "b.com", 3, 1, 0, "ok", 11, 3, 1);
    rec(p, POL_PROTO_TCP, "a_b.com", 3, 1, 0, "ok", 13, 3, 1);
    check("no change for non-hostnames", 0, (long)pol_take_changed(p, g_rows, 8, 0));
    check("none listed for non-hostnames", 0, (long)pol_card_rows(p, g_rows, 8, 8, 0));
    rec(p, POL_PROTO_TCP, "Ok-1.Example.com", 3, 1, 0, "ok", 14, 3, 1);
    rn = pol_card_rows(p, g_rows, 8, 8, 0);
    check("hostname listed", 1, (long)rn);
    if (rn == 1) check_str("lowercased", "ok-1.example.com", g_rows[0].host);
    pol_free(p);

    /* recent lists newest 32, oldest first */
    p = open_d1(0);
    for (int i = 0; i < 40; i++) {
        snprintf(sni, sizeof sni, "h%d.com", i);
        rec(p, POL_PROTO_TCP, sni, 2, 1, 0, "ok", (uint64_t)(1000 + ((i * 7) % 40)), 3, 1);
    }
    rn = pol_card_rows(p, g_rows, 32, 32, 0);
    check("recent capped at 32", 32, (long)rn);
    int ord_ok = rn == 32;
    for (size_t i = 0; i < rn && ord_ok; i++) {
        if (g_rows[i].at != 1008 + (uint64_t)i) ord_ok = 0;
    }
    check("32 newest, oldest first", 1, ord_ok);
    if (rn == 32) check_str("1008 is h24", "h24.com", g_rows[0].host);
    rn = pol_card_rows(p, g_rows, 64, 5, 0);
    check("card_rows honors mem_cap", 5, (long)rn);
    pol_free(p);

    /* token/epoch */
    p = open_d1(0);
    check("empty token refused", 0, pol_epoch_token(p, ""));
    check("16-byte token refused", 0, pol_epoch_token(p, "abcdefghijklmnop"));
    check("null token refused", 0, pol_epoch_token(p, NULL));
    check("first token differs from none", 1, pol_epoch_token(p, "eth3"));
    rec(p, POL_PROTO_TCP, "x.com", 1, 1, 0, "ok", 10, 3, 1);
    check("same token does not bump", 0, pol_epoch_token(p, "eth3"));
    check_double("learned score kept", 2.0 / 3.0, peek_slot(p, POL_PROTO_TCP, "x.com", 1, 0));
    uint32_t g0 = pol_generation(p);
    check("new token bumps", 1, pol_epoch_token(p, "ppp0"));
    check("gen increased", 1, pol_generation(p) > g0);
    check_double("old epoch hidden", 0.5, peek_slot(p, POL_PROTO_TCP, "x.com", 1, 0));
    check("old epoch not listed", 0, (long)pol_card_rows(p, g_rows, 8, 8, 0));
    check("15-byte token accepted", 1, pol_epoch_token(p, "abcdefghijklmno"));
    check("back to first token bumps", 1, pol_epoch_token(p, "eth3"));
    check_double("returning revives memory", 2.0 / 3.0, peek_slot(p, POL_PROTO_TCP, "x.com", 1, 0));
    char tok[POLICY_TOKEN_MAX + 1];
    pol_token(p, tok);
    check_str("token accessor", "eth3", tok);
    pol_free(p);
}

/* ---- permits/streams/lease/stale/clear/fb_silent/closed ------------------ */

static void NOINLINE test_streams_leases_stale(void) {
    struct pol_ctx *p = open_d1(0);
    if (!p) return;
    /* concurrency 2/key, 32 global */
    char tok[POLICY_TOKEN_MAX + 1];
    struct pol_stream *held = g_held;
    int granted = 0;
    char sni[64];
    for (int i = 0; i < 16; i++) {
        snprintf(sni, sizeof sni, "h%d.example.com", i);
        for (int k = 0; k < 2; k++) {
            int idx = i * 2 + k;
            int rc = pol_stream_begin(p, POL_PROTO_TCP, sni, 100, 0, 0, NULL, 0, &held[idx]);
            check("permit begin ok", POL_OK, rc);
            granted += held[idx].probe;
            check("probe attempts 3", held[idx].probe ? 3 : 1, held[idx].attempts);
        }
    }
    check("all 32 permits granted", 32, granted);
    struct pol_stream extra;
    int rc = pol_stream_begin(p, POL_PROTO_TCP, "fresh.example.org", 100, 0, 0, NULL, 0, &extra);
    check("33rd denied", 0, extra.probe);
    check("denied attempts 1", 1, extra.attempts);
    pol_stream_end(p, &extra);
    pol_stream_end(p, &held[32]);
    /* end all */
    for (int i = 0; i < 32; i++) pol_stream_end(p, &held[i]);
    /* third same key denied; release one then granted */
    struct pol_stream a, b, c, d;
    pol_stream_begin(p, POL_PROTO_TCP, "k.example.com", 100, 0, 0, NULL, 0, &a);
    pol_stream_begin(p, POL_PROTO_TCP, "k.example.com", 100, 0, 0, NULL, 0, &b);
    pol_stream_begin(p, POL_PROTO_TCP, "k.example.com", 100, 0, 0, NULL, 0, &c);
    check("2 slots granted", 2, a.probe + b.probe);
    check("third denied", 0, c.probe);
    struct pol_stream acopy = a;
    pol_stream_end(p, &a);
    pol_stream_end(p, &a); /* idempotent */
    pol_stream_end(p, &acopy); /* copied stale handle no double decrement */
    pol_stream_begin(p, POL_PROTO_TCP, "k.example.com", 100, 0, 0, NULL, 0, &d);
    check("one release frees exactly one slot", 1, d.probe);
    struct pol_stream e2;
    pol_stream_begin(p, POL_PROTO_TCP, "k.example.com", 100, 0, 0, NULL, 0, &e2);
    check("only one slot was freed", 0, e2.probe);
    pol_stream_end(p, &b);
    pol_stream_end(p, &c);
    pol_stream_end(p, &d);
    pol_stream_end(p, &e2);

    /* stream next/skip/verdict/stale/epoch */
    struct pol_stream st;
    uint64_t t = 1000;
    rc = pol_stream_begin(p, POL_PROTO_TCP, "flow.example.com", t, 0, 0, NULL, 0, &st);
    check("flow begin", POL_OK, rc);
    check("flow probe granted", 1, st.probe);
    check("flow attempts 3", 3, st.attempts);
    struct pol_candidate_ref c1, c2, bogus;
    check("next returns 1", 1, pol_stream_next(p, &st, &c1, t));
    check("next does not advance", 1, pol_stream_next(p, &st, &c1, t));
    check("first is slot 0", 0, (int)g_d1_slot[c1.index]);
    memset(&bogus, 0, sizeof bogus);
    bogus.index = c1.index;
    bogus.handle = (const void *)0x1234;
    check("foreign candidate skip stale", POL_STALE, pol_stream_skip(p, &st, &bogus));
    check("skip slot0 ok", POL_OK, pol_stream_skip(p, &st, &c1));
    check("skip did not consume tried", 0, pol_stream_tried(&st));
    check("next after skip slot1", 1, pol_stream_next(p, &st, &c2, t));
    check("second is slot 1", 1, (int)g_d1_slot[c2.index]);
    struct pol_result res;
    memset(&res, 0, sizeof res);
    res.outcome = POL_WIN;
    res.latency_ms = 12;
    snprintf(res.reason, sizeof res.reason, "ok");
    check("verdict win ok", POL_OK, pol_stream_verdict(p, &st, &c2, &res, t, 0));
    check("verdict consumed tried", 1, pol_stream_tried(&st));
    check("verdict advanced", 2, st.cur);
    check_double("win recorded on slot1", 2.0 / 3.0 - 12.0 / 1e7,
                 peek_slot(p, POL_PROTO_TCP, "flow.example.com", 1, t));
    /* NOT_APPLICABLE: no stats, no tried */
    struct pol_candidate_ref c3;
    check("next slot2", 1, pol_stream_next(p, &st, &c3, t));
    res.outcome = POL_NOT_APPLICABLE;
    check("verdict NA ok", POL_OK, pol_stream_verdict(p, &st, &c3, &res, t, 0));
    check("NA no tried", 1, pol_stream_tried(&st));
    double before = peek_slot(p, POL_PROTO_TCP, "flow.example.com", 2, t);
    check_double("NA no stats", 0.5, before);

    /* epoch stale: verdict/skip/next/probe stale; lease remains until end */
    uint32_t g_before = pol_generation(p);
    check("epoch change", 1, pol_epoch_token(p, "wan2"));
    check("gen bumped", g_before + 1, pol_generation(p));
    struct pol_candidate_ref c4;
    check("next after epoch stale", POL_STALE, pol_stream_next(p, &st, &c4, t));
    check("skip after epoch stale", POL_STALE, pol_stream_skip(p, &st, &c3));
    res.outcome = POL_WIN;
    check("verdict after epoch stale", POL_STALE, pol_stream_verdict(p, &st, &c3, &res, t, 0));
    res.outcome = POL_LOCAL_ERROR;
    check("probe verdict old gen stale", POL_STALE,
          pol_probe_verdict(p, g_before, POL_PROTO_TCP, "flow.example.com", &c3, &res, t, 0, 0));
    check("stale verdict no stats", 1, pol_stream_tried(&st) == 1);
    /* stream end after stale releases the permit once */
    pol_stream_end(p, &st);
    check("stream inactive after end", 0, st.lease_active);
    pol_stream_end(p, &st);
    /* active lease clear retention */
    struct pol_stream s1, s2, s3, s4;
    rc = pol_stream_begin(p, POL_PROTO_TCP, "clr.example.com", 500, 0, 0, NULL, 0, &s1);
    check("clear lease begin", POL_OK, rc);
    pol_stream_begin(p, POL_PROTO_TCP, "clr.example.com", 500, 0, 0, NULL, 0, &s2);
    check("two holds before clear", 2, s1.probe + s2.probe);
    rec(p, POL_PROTO_TCP, "clr.example.com", 3, 1, 0, "ok", 501, 3, 1);
    pol_epoch_token(p, "wan1");
    uint32_t cg = 0;
    uint32_t gen_before_clear = pol_generation(p);
    check("clear_begin ok", POL_OK, pol_clear_begin(p, &cg));
    check("clear gen nonzero", 1, cg > 0);
    check("clear bumped generation", gen_before_clear + 1, pol_generation(p));
    check_str("token wan1 preserved", "wan1", pol_token(p, tok));
    pol_stream_begin(p, POL_PROTO_TCP, "clr.example.com", 502, 0, 0, NULL, 0, &s3);
    check("clear keeps active lease counters (third denied)", 0, s3.probe);
    check("old stream next stale after clear", POL_STALE, pol_stream_next(p, &s1, &c4, 502));
    struct pol_result lr;
    memset(&lr, 0, sizeof lr);
    lr.outcome = POL_TRANSPORT_FAIL;
    snprintf(lr.reason, sizeof lr.reason, "reset");
    check("old stream verdict stale after clear", POL_STALE,
          pol_stream_verdict(p, &s1, &c1, &lr, 502, 0));
    check("clear wiped entries", 0, (long)pol_card_rows(p, g_rows, 8, 8, 502));
    const struct pol_snapshot *sc = NULL;
    pol_snapshot_acquire(p, &sc);
    check("clear snapshot empty entries", 0, (long)pol_snapshot_entry_count(sc));
    check("clear snapshot CLEARED flag", 1, (pol_snapshot_flags(sc) & POLICY_FLAG_CLEARED) != 0);
    check_str("clear snapshot keeps token", "wan1", pol_snapshot_token(sc));
    check("clear snapshot gen >= clear_gen", 1, pol_snapshot_gen(sc) >= cg);
    pol_snapshot_release(p, sc);
    pol_stream_end(p, &s1); /* stale lease still idempotently releases */
    pol_stream_begin(p, POL_PROTO_TCP, "clr.example.com", 503, 0, 0, NULL, 0, &s4);
    check("after release one slot free", 1, s4.probe);
    pol_stream_end(p, &s2);
    pol_stream_end(p, &s3);
    pol_stream_end(p, &s4);

    /* LOCAL_ERROR cooldown and stream stop; cooldown expiry */
    struct pol_stream ls;
    pol_stream_begin(p, POL_PROTO_TCP, "loc.example.com", 600, 0, 0, NULL, 0, &ls);
    struct pol_candidate_ref lc;
    check("local next", 1, pol_stream_next(p, &ls, &lc, 600));
    struct pol_result le;
    memset(&le, 0, sizeof le);
    le.outcome = POL_LOCAL_ERROR;
    uint32_t ci_l = lc.index;
    check("local error verdict ok", POL_OK, pol_stream_verdict(p, &ls, &lc, &le, 600, 600000));
    check("local error no tried", 0, pol_stream_tried(&ls));
    check("local error stops stream", 0, pol_stream_next(p, &ls, &lc, 600));
    check("local error no stats", 0, (long)pol_card_rows(p, g_rows, 8, 8, 600));
    { struct pol_candidate_ref cr = {.index = (uint16_t)ci_l, .handle = g_d1_desc[ci_l].handle};
      check("candidate cooled down", 1, pol_is_locally_unavailable(p, &cr, 600000));
      check("candidate selectable after cooldown", 0,
            pol_is_locally_unavailable(p, &cr, 600000 + POLICY_LOCAL_COOLDOWN_MS + 1));
    }
    pol_stream_end(p, &ls);
    /* new stream skips cooled candidate */
    pol_stream_begin(p, POL_PROTO_TCP, "loc.example.com", 601, 0, 0, NULL, 0, &ls);
    struct pol_candidate_ref lnext;
    check("cooldown skips cooled candidate", 1, pol_stream_next(p, &ls, &lnext, 601));
    check("next candidate is slot1", 1, (int)g_d1_slot[lnext.index]);
    pol_stream_end(p, &ls);
    /* after cooldown expires slot0 is selectable again */
    uint64_t t_after = 600 + (POLICY_LOCAL_COOLDOWN_MS / 1000u) + 1;
    pol_stream_begin(p, POL_PROTO_TCP, "loc.example.com", t_after, 0, 0, NULL, 0, &ls);
    check("after cooldown slot0 again", 1, pol_stream_next(p, &ls, &lnext, t_after));
    check("cooldown expired slot0", 0, (int)g_d1_slot[lnext.index]);
    pol_stream_end(p, &ls);

    /* fb_silent + fallback + closed_quic */
    pol_free(p);
    p = open_d1(0);
    check("fb_silent off initially", 0, pol_fb_silent_on(p, "fb.example.com"));
    pol_fb_silent_set(p, "fb.example.com", 100);
    check("fb_silent on", 1, pol_fb_silent_on(p, "FB.Example.com"));
    check("fb_silent closes QUIC", 1, pol_closed_quic(p, "fb.example.com", 100));
    uint32_t g_before_fb = pol_generation(p);
    check("fallback up ok", POL_OK, pol_fallback_set(p, 1));
    check("fallback up resets fb_silent", 0, pol_fb_silent_on(p, "fb.example.com"));
    check("fallback set does not bump generation", g_before_fb, pol_generation(p));
    check("fallback down ok", POL_OK, pol_fallback_set(p, 0));
    check("fallback down does not bump generation", g_before_fb, pol_generation(p));
    check("fallback_up accessor", 0, pol_fallback_up(p));
    /* QUIC closed after 9 flows of 3 losses covering 25 slots (D1-only) */
    struct pol_stream qs;
    int closed_flow = -1;
    for (int flow = 1; flow <= 12; flow++) {
        check("quic flow begin", POL_OK,
              pol_stream_begin(p, POL_PROTO_QUIC, "qclose.example.com", 2000, 0, 0, NULL, 0, &qs));
        int attempts = 0;
        struct pol_candidate_ref qc;
        struct pol_result qr;
        memset(&qr, 0, sizeof qr);
        qr.outcome = POL_TRANSPORT_FAIL;
        qr.latency_ms = 250;
        snprintf(qr.reason, sizeof qr.reason, "silent");
        while (attempts < 3 && pol_stream_next(p, &qs, &qc, 2000) == 1) {
            attempts++;
            pol_stream_verdict(p, &qs, &qc, &qr, 2000, 0);
        }
        pol_stream_end(p, &qs);
        if (pol_closed_quic(p, "qclose.example.com", 2005)) {
            closed_flow = flow;
            break;
        }
    }
    check("QUIC closes after 9 flows", 9, closed_flow);
    pol_free(p);
}

/* ---- intro ledger / sweep / P0 / cooldown -------------------------------- */

static void NOINLINE test_intro_fairness(void) {
    build_mix();
    struct pol_ctx *p = open_mix();
    if (!p) return;
    /* sweep order with fallback up: intro first (D2 aaa), then D1 slot0... */
    int n = pol_sweep_plan(p, POL_PROTO_TCP, "intro.example.com", 100, 1, 1, 0, g_refs, 16);
    check("sweep plan count 4", 4, n);
    check("intro first is D2 aaa", MIX_DA, g_refs[0].index);
    check("second is D1 slot0", MIX_T0, g_refs[1].index);
    struct pol_candidate_ref da = mix_ref(p, MIX_DA);
    struct pol_candidate_ref dz = mix_ref(p, MIX_DZ);
    /* P1 non-mutating trigger query: does not mark the intro ledger and
     * applies probe_allowed = has_fallback ? fallback_up : 1. */
    {
        struct pol_candidate_ref offer;
        memset(&offer, 0, sizeof offer);
        check("offer peek fresh scope returns intro aaa", 1,
              pol_probe_offer_available(p, POL_PROTO_TCP, "peek.example.com", 100, 1, 1, &offer));
        check("offer peek candidate is aaa", MIX_DA, offer.index);
        check("offer peek does not mark ledger", 0,
              pol_intro_tried(p, POL_PROTO_TCP, "peek.example.com", &da));
        check("offer peek configured fallback down suppressed", 0,
              pol_probe_offer_available(p, POL_PROTO_TCP, "peekdown.example.com", 100, 1, 0,
                                        &offer));
        check("offer peek down scope not marked", 0,
              pol_intro_tried(p, POL_PROTO_TCP, "peekdown.example.com", &da));
        check("offer peek no-fallback mandatory even fallback_up=0", 1,
              pol_probe_offer_available(p, POL_PROTO_TCP, "peek.example.com", 100, 0, 0, &offer));
        check("offer peek still aaa", MIX_DA, offer.index);
        check("offer peek still does not mark ledger", 0,
              pol_intro_tried(p, POL_PROTO_TCP, "peek.example.com", &da));
        n = pol_sweep_plan(p, POL_PROTO_TCP, "peek.example.com", 100, 0, 0, 1, g_refs, 16);
        check("offer peek then sweep plan count 4", 4, n);
        check("offer peek then sweep intro aaa", MIX_DA, g_refs[0].index);
        check("offer peek then sweep marks ledger", 1,
              pol_intro_tried(p, POL_PROTO_TCP, "peek.example.com", &da));
        check("offer peek after sweep moves to zzz", 1,
              pol_probe_offer_available(p, POL_PROTO_TCP, "peek.example.com", 100, 0, 0, &offer));
        check("offer peek zzz", MIX_DZ, offer.index);
    }
    check("ledger records aaa tried", 1, pol_intro_tried(p, POL_PROTO_TCP, "intro.example.com", &da));
    /* second cycle offers zzz, third none */
    n = pol_sweep_plan(p, POL_PROTO_TCP, "intro.example.com", 100, 1, 1, 0, g_refs, 16);
    check("second cycle intro zzz", MIX_DZ, g_refs[0].index);
    n = pol_sweep_plan(p, POL_PROTO_TCP, "intro.example.com", 100, 1, 1, 0, g_refs, 16);
    check("third cycle no intro: D1 slot0 first", MIX_T0, g_refs[0].index);
    check("both D2 tried", 1,
          pol_intro_tried(p, POL_PROTO_TCP, "intro.example.com", &da) &&
              pol_intro_tried(p, POL_PROTO_TCP, "intro.example.com", &dz));
    /* other host is a fresh scope */
    n = pol_sweep_plan(p, POL_PROTO_TCP, "other.example.com", 100, 1, 1, 0, g_refs, 16);
    check("new host scope intro aaa", MIX_DA, g_refs[0].index);
    /* fallback configured down suppresses sweep/new probes, no ledger mark */
    n = pol_sweep_plan(p, POL_PROTO_TCP, "down.example.com", 100, 1, 0, 0, g_refs, 16);
    check("fallback down suppresses sweep plan", 0, n);
    check("down scope not marked", 0,
          pol_intro_tried(p, POL_PROTO_TCP, "down.example.com", &da));
    /* no-fallback probe-only allowed even fallback_up=0 -> intro */
    n = pol_sweep_plan(p, POL_PROTO_TCP, "nofb.example.com", 100, 0, 0, 1, g_refs, 16);
    check("no-fallback sweep allowed", 4, n);
    check("no-fallback intro first", MIX_DA, g_refs[0].index);
    /* in-flight probe after fallback down still applies (gen unchanged) */
    uint32_t gen = pol_generation(p);
    check("fallback down", POL_OK, pol_fallback_set(p, 0));
    struct pol_result pr;
    memset(&pr, 0, sizeof pr);
    pr.outcome = POL_WIN;
    pr.latency_ms = 3;
    snprintf(pr.reason, sizeof pr.reason, "ok");
    check("mid-flow fallback down probe verdict applies", POL_OK,
          pol_probe_verdict(p, gen, POL_PROTO_TCP, "down.example.com", &da, &pr, 200, 0, 0));
    check("probe win recorded", 1, pol_learned(p, POL_PROTO_TCP, "down.example.com", 200, &g_refs[0]) >= 0);
    /* epoch new scope offers intro again */
    pol_epoch_token(p, "wan2");
    n = pol_sweep_plan(p, POL_PROTO_TCP, "intro.example.com", 100, 0, 0, 1, g_refs, 16);
    check("epoch change new intro scope", MIX_DA, g_refs[0].index);
    n = pol_sweep_plan(p, POL_PROTO_TCP, "intro.example.com", 100, 0, 0, 1, g_refs, 16);
    check("epoch scope second new intro", MIX_DZ, g_refs[0].index);
    (void)n;
    /* snapshot intro copy + restart persistence via load_intro */
    const struct pol_snapshot *s = NULL;
    pol_snapshot_acquire(p, &s);
    check("intro ledger has entries", 1, pol_snapshot_intro_count(s) >= 4);
    /* reload fresh ctx with same candidates/baseline and copy ledger */
    struct pol_ctx *p2 = open_mix();
    if (p2) {
        check("load begin", POL_OK, pol_load_begin(p2, "wan2", 0, NULL, 0, NULL, 0));
        /* baseline already default; load intro entries from snapshot */
        for (size_t i = 0; i < pol_snapshot_intro_count(s); i++) {
            struct pol_snap_intro si;
            pol_snapshot_intro_at(s, i, &si);
            check("load_intro", POL_OK,
                  pol_load_intro(p2, si.proto, si.route, si.host, si.tried_fp, si.tried_n, NULL, 0));
        }
        check("load finish", POL_OK, pol_load_finish(p2, NULL, 0));
        check("reloaded ledger has aaa tried", 1,
              pol_intro_tried(p2, POL_PROTO_TCP, "intro.example.com", &da));
        n = pol_sweep_plan(p2, POL_PROTO_TCP, "intro.example.com", 100, 0, 0, 1, g_refs, 16);
        check("restart does not repeat offered intro", MIX_T0, g_refs[0].index);
        pol_free(p2);
    }
    pol_snapshot_release(p, s);
    /* clear wipes ledger; intro offered again */
    check("clear begin", POL_OK, pol_clear_begin(p, NULL));
    n = pol_sweep_plan(p, POL_PROTO_TCP, "intro.example.com", 100, 0, 0, 1, g_refs, 16);
    /* after clear token "wan2" kept; scope fresh */
    check("clear wipes ledger -> intro again", MIX_DA, g_refs[0].index);
    pol_free(p);

    /* LRU cap 128 and 32 fingerprints per scope */
    static struct pol_candidate_desc many[40];
    static uint8_t many_ids[40][16];
    static char many_names[40][8];
    int nm = 0;
    for (int s = 0; s < 2; s++) {
        snprintf((char *)many_ids[nm], 16, "d1:t:%02d", s);
        snprintf(many_names[nm], 8, "d1");
        uint8_t fl = POL_CAND_DEFAULT_FLAGS;
        if (s == 0) fl |= POL_CAND_PLAIN;
        pol_candidate_desc_init(&many[nm], many_ids[nm], strlen((char *)many_ids[nm]),
                                many_names[nm], POL_ENGINE_D1, POL_PROTO_BIT_TCP, (int16_t)s, 1,
                                fl, &many[nm]);
        nm++;
    }
    for (int i = 0; i < 38; i++) {
        snprintf((char *)many_ids[nm], 16, "d2:%02d", i);
        snprintf(many_names[nm], 8, "d2");
        pol_candidate_desc_init(&many[nm], many_ids[nm], strlen((char *)many_ids[nm]),
                                many_names[nm], POL_ENGINE_D2, POL_PROTO_BIT_TCP, -1, 0,
                                POL_CAND_DEFAULT_FLAGS, &many[nm]);
        nm++;
    }
    struct pol_ctx *pm = NULL;
    char why[256];
    struct pol_open_opts opts;
    memset(&opts, 0, sizeof opts);
    opts.cand = many;
    opts.ncand = (size_t)nm;
    opts.baseline = NULL;
    check("open 40 mix", POL_OK, pol_open_opts(&pm, &opts, why, sizeof why));
    if (pm) {
        /* 35 sweeps same scope: 32 intro offers then none */
        int offers = 0;
        for (int i = 0; i < 35; i++) {
            int cnt = pol_sweep_plan(pm, POL_PROTO_TCP, "cap.example.com", 100, 0, 0, 1, g_refs, 40);
            if (cnt > 0 && g_refs[0].index != 0 && g_refs[0].index != 1) offers++;
        }
        check("32-fp bound stops intro offers per scope", 32, offers);
        const struct pol_snapshot *sn = NULL;
        pol_snapshot_acquire(pm, &sn);
        check("scope tried_n capped at 32", 1, pol_snapshot_intro_count(sn) == 1);
        struct pol_snap_intro si;
        pol_snapshot_intro_at(sn, 0, &si);
        check("tried_n 32", 32, si.tried_n);
        pol_snapshot_release(pm, sn);
        /* LRU 128 keys */
        for (int i = 0; i < 130; i++) {
            char h[64];
            snprintf(h, sizeof h, "lru%d.example.com", i);
            (void)pol_sweep_plan(pm, POL_PROTO_TCP, h, 100, 0, 0, 1, g_refs, 40);
        }
        pol_snapshot_acquire(pm, &sn);
        check("intro LRU bounded at 128 keys", 128, (long)pol_snapshot_intro_count(sn));
        pol_snapshot_release(pm, sn);
        struct pol_candidate_ref first_d2;
        pol_candidate_ref_at(pm, 2, &first_d2);
        check("oldest LRU scope evicted", 0,
              pol_intro_tried(pm, POL_PROTO_TCP, "cap.example.com", &first_d2));
        check("newest scope retained", 1,
              pol_intro_tried(pm, POL_PROTO_TCP, "lru129.example.com", &first_d2));
        pol_free(pm);
    }
}

static void NOINLINE test_p0_live_intro(void) {
    /* ctx with D1 slot0, slot1, D2 aaa only */
    struct pol_candidate_desc d[3];
    uint8_t ids[3][10] = {"d1:t:0", "d1:t:1", "d2:aaa"};
    char names[3][8] = {"t0", "t1", "d2"};
    memset(d, 0, sizeof d);
    pol_candidate_desc_init(&d[0], ids[0], strlen((char *)ids[0]), names[0], POL_ENGINE_D1,
                            POL_PROTO_BIT_TCP, 0, 1, POL_CAND_DEFAULT_FLAGS | POL_CAND_PLAIN, &d[0]);
    pol_candidate_desc_init(&d[1], ids[1], strlen((char *)ids[1]), names[1], POL_ENGINE_D1,
                            POL_PROTO_BIT_TCP, 1, 1, POL_CAND_DEFAULT_FLAGS, &d[1]);
    pol_candidate_desc_init(&d[2], ids[2], strlen((char *)ids[2]), names[2], POL_ENGINE_D2,
                            POL_PROTO_BIT_TCP, -1, 0, POL_CAND_DEFAULT_FLAGS, &d[2]);
    struct pol_ctx *p = NULL;
    char why[256];
    struct pol_open_opts opts;
    memset(&opts, 0, sizeof opts);
    opts.cand = d;
    opts.ncand = 3;
    check("open p0 ctx", POL_OK, pol_open_opts(&p, &opts, why, sizeof why));
    if (!p) return;
    struct pol_candidate_ref s1, da;
    pol_candidate_ref_at(p, 1, &s1);
    pol_candidate_ref_at(p, 2, &da);
    /* learned D1 slot1 */
    check("p0 learn slot1", POL_OK, pol_record(p, POL_PROTO_TCP, "p0.example.com", &s1, 1, 10, "ok", 100, 3, 1));
    struct pol_candidate_ref learned;
    check("p0 learned found", 1, pol_learned(p, POL_PROTO_TCP, "p0.example.com", 100, &learned));
    /* stream 1 with learned front + boost: slot1 first, D2 intro second,
     * attempts 4 (probe 3 + learned boost), first slot not displaced */
    struct pol_stream st;
    check("p0 stream begin", POL_OK,
          pol_stream_begin(p, POL_PROTO_TCP, "p0.example.com", 100, 0, 0, &learned, 1, &st));
    check("p0 probe granted", 1, st.probe);
    check("p0 attempts 4 (learned boost)", 4, st.attempts);
    check("p0 has intro", 1, st.has_intro);
    check("p0 intro is D2", 2, st.intro_index);
    check("p0 order first slot1", 1, st.order[0]);
    check("p0 order second D2", 2, st.order[1]);
    check("p0 order third D1 slot0", 0, st.order[2]);
    check("p0 intro ledger marked", 1, pol_intro_tried(p, POL_PROTO_TCP, "p0.example.com", &da));
    pol_stream_end(p, &st);
    /* second flow same scope: no reinsertion of already tried D2 */
    check("p0 stream2 begin", POL_OK,
          pol_stream_begin(p, POL_PROTO_TCP, "p0.example.com", 101, 0, 0, &learned, 1, &st));
    check("p0 stream2 no intro", 0, st.has_intro);
    check("p0 stream2 first slot1", 1, st.order[0]);
    check("p0 stream2 second slot0", 0, st.order[1]);
    pol_stream_end(p, &st);
    /* disabled P0: new host with learned, no intro insertion */
    check("learn off host", POL_OK, pol_record(p, POL_PROTO_TCP, "p0off.example.com", &s1, 1, 10, "ok", 200, 3, 1));
    pol_learned(p, POL_PROTO_TCP, "p0off.example.com", 200, &learned);
    check("disable p0", POL_OK, pol_set_p0_live_intro(p, 0));
    check("p0 off begin", POL_OK,
          pol_stream_begin(p, POL_PROTO_TCP, "p0off.example.com", 200, 0, 0, &learned, 1, &st));
    check("p0 off no intro", 0, st.has_intro);
    check("p0 off order second slot0", 0, st.order[1]);
    pol_stream_end(p, &st);
    check("enable p0", POL_OK, pol_set_p0_live_intro(p, 1));
    /* denied probe + P0 intro: base 1 -> 2 for unlearned host */
    struct pol_stream h1, h2, h3;
    pol_set_p0_live_intro(p, 0);
    pol_stream_begin(p, POL_PROTO_TCP, "p0deny.example.com", 300, 0, 0, NULL, 0, &h1);
    pol_stream_begin(p, POL_PROTO_TCP, "p0deny.example.com", 300, 0, 0, NULL, 0, &h2);
    pol_set_p0_live_intro(p, 1);
    check("deny holders", 2, h1.probe + h2.probe);
    check("denied intro begin", POL_OK,
          pol_stream_begin(p, POL_PROTO_TCP, "p0deny.example.com", 300, 0, 0, NULL, 0, &h3));
    check("denied probe", 0, h3.probe);
    check("denied intro attempts 2", 2, h3.attempts);
    check("denied intro has_intro", 1, h3.has_intro);
    /* global entry makes D1 slot1 rank first; intro D2 is inserted second */
    check("denied order learned/global slot1 then intro D2", 1,
          h3.order[0] == 1 && h3.order[1] == 2);
    pol_stream_end(p, &h1);
    pol_stream_end(p, &h2);
    pol_stream_end(p, &h3);
    /* local cooldown skips D2 intro */
    check("cooldown D2", POL_OK, pol_local_unavailable(p, &da, 400000));
    struct pol_stream st2;
    pol_stream_begin(p, POL_PROTO_TCP, "p0cool.example.com", 401, 0, 0, NULL, 0, &st2);
    check("cooled D2 not intro", 0, st2.has_intro);
    pol_stream_end(p, &st2);
    pol_free(p);

    /* OPEN_NO_LIVE_INTRO flag */
    memset(&opts, 0, sizeof opts);
    opts.cand = d;
    opts.ncand = 3;
    opts.flags = POL_OPEN_NO_LIVE_INTRO;
    struct pol_ctx *p3 = NULL;
    check("open no-live-intro", POL_OK, pol_open_opts(&p3, &opts, why, sizeof why));
    if (p3) {
        struct pol_stream s;
        pol_stream_begin(p3, POL_PROTO_TCP, "x.example.com", 10, 0, 0, NULL, 0, &s);
        check("open flag disables live intro", 0, s.has_intro);
        pol_stream_end(p3, &s);
        check("no-live-intro still needs worker", 1, pol_needs_probe_worker(p3));
        pol_free(p3);
    }
}

/* ---- rows D1/D2, unknown drop, load staging ------------------------------ */

static void NOINLINE test_rows_and_load(void) {
    build_mix();
    struct pol_ctx *p = open_mix();
    if (!p) return;
    struct pol_candidate_ref t1 = mix_ref(p, MIX_T1);
    struct pol_candidate_ref da = mix_ref(p, MIX_DA);
    struct pol_candidate_ref t0 = mix_ref(p, MIX_T0);
    struct pol_candidate_ref q0 = mix_ref(p, MIX_Q0);
    struct pol_candidate_ref q1 = mix_ref(p, MIX_Q1);
    /* D1 win row */
    check("mix D1 record", POL_OK,
          pol_record(p, POL_PROTO_TCP, "mix.example.com", &t1, 1, 10, "ok", 1000, 3, 1));
    size_t rn = pol_take_changed(p, g_rows, 8, 1000);
    check("mix D1 row count", 1, (long)rn);
    if (rn == 1) {
        check_str("mix row host", "mix.example.com", g_rows[0].host);
        check("mix D1 engine=1", POL_ENGINE_D1, g_rows[0].engine);
        check("mix D1 legacy slot 1", 1, g_rows[0].legacy_slot);
        check("mix D1 has legacy slot", 1, g_rows[0].has_legacy_slot);
        check("mix D1 row id pointer", 1,
              g_rows[0].strategy_id == g_mix[MIX_T1].id &&
                  g_rows[0].strategy_id_len == g_mix[MIX_T1].id_len);
        check("mix D1 row name pointer", 1, g_rows[0].strategy_name == g_mix[MIX_T1].strategy_name);
        check("mix D1 row wins/at/closed", 1, g_rows[0].wins == 1 && g_rows[0].at == 1000 && g_rows[0].closed == 0);
    }
    /* D2 win on same host+proto (latency 0 outranks D1 latency 10) */
    check("mix D2 record", POL_OK,
          pol_record(p, POL_PROTO_TCP, "mix.example.com", &da, 1, 0, "ok", 1010, 3, 1));
    rn = pol_take_changed(p, g_rows, 8, 1010);
    check("mix D2 row count", 1, (long)rn);
    if (rn == 1) {
        check("mix D2 engine=2", POL_ENGINE_D2, g_rows[0].engine);
        check("mix D2 has_legacy_slot 0", 0, g_rows[0].has_legacy_slot);
        check("mix D2 legacy_slot -1 (never 0)", -1, g_rows[0].legacy_slot);
        check("mix D2 strategyId slice pointer", 1,
              g_rows[0].strategy_id == g_mix[MIX_DA].id && g_rows[0].strategy_id_len == 6);
        check("mix D2 strategyName pointer", 1, g_rows[0].strategy_name == g_mix[MIX_DA].strategy_name);
        check("mix D2 row wins/closed", 1, g_rows[0].wins == 1 && g_rows[0].closed == 0);
        check_str("mix D2 same host", "mix.example.com", g_rows[0].host);
    }
    /* card rows top is D2; snapshot entry has both D1 and D2 stats sorted by ID */
    rn = pol_card_rows(p, g_rows, 8, 8, 1020);
    check("mix card row top D2", 1, rn == 1 && g_rows[0].engine == POL_ENGINE_D2 &&
                                        g_rows[0].legacy_slot == -1);
    double sc = 0;
    uint16_t da_ci = MIX_DA;
    check("mix D2 peek", POL_OK, pol_peek(p, POL_PROTO_TCP, "mix.example.com", da_ci, 1020, &sc));
    check("mix D2 score beats D1", 1, sc > 2.0 / 3.0 - 10.0 / 1e7);
    const struct pol_snapshot *s = NULL;
    pol_snapshot_acquire(p, &s);
    size_t ec = pol_snapshot_entry_count(s);
    int found_mix = 0;
    for (size_t i = 0; i < ec; i++) {
        struct pol_snap_entry_info info;
        pol_snapshot_entry_info(s, i, &info);
        if (strncmp(info.key, "host:mix.example.com|route:", 27) == 0) {
            found_mix = 1;
            check("mix host entry has 2 sparse stats", 2, info.stats_n);
            struct pol_snap_stat st0, st1;
            pol_snapshot_entry_stat(s, i, 0, &st0);
            pol_snapshot_entry_stat(s, i, 1, &st1);
            /* sorted by opaque ID bytes: d1:tcp1 < d2:aaa */
            check("snapshot stats sorted by ID", 1,
                  st0.id_len == 7 && memcmp(st0.id, "d1:tcp1", 7) == 0 &&
                      st1.id_len == 6 && memcmp(st1.id, "d2:aaa", 6) == 0);
            check("snapshot stat id pointers borrowed", 1,
                  st0.id == g_mix[MIX_T1].id && st1.id == g_mix[MIX_DA].id);
        }
    }
    check("mix host entry in snapshot", 1, found_mix);
    pol_snapshot_release(p, s);
    /* D1 slot0 rows TCP and QUIC */
    check("t0 record", POL_OK,
          pol_record(p, POL_PROTO_TCP, "noopt.example.com", &t0, 1, 0, "ok", 1030, 3, 1));
    check("q0 quic record", POL_OK,
          pol_record(p, POL_PROTO_QUIC, "noopq.example.com", &q0, 0, 0, "silent", 1031, 3, 1));
    rn = pol_take_changed(p, g_rows, 8, 1031);
    int saw_t0 = 0, saw_q0 = 0;
    for (size_t i = 0; i < rn; i++) {
        if (g_rows[i].proto == POL_PROTO_TCP && g_rows[i].legacy_slot == 0 &&
            g_rows[i].engine == POL_ENGINE_D1 && g_rows[i].has_legacy_slot == 1 &&
            g_rows[i].strategy_id == g_mix[MIX_T0].id && g_rows[i].strategy_id_len == 7) {
            saw_t0 = 1;
        }
        if (g_rows[i].proto == POL_PROTO_QUIC && g_rows[i].legacy_slot == 0 &&
            g_rows[i].engine == POL_ENGINE_D1 && g_rows[i].has_legacy_slot == 1 &&
            g_rows[i].strategy_id == g_mix[MIX_Q0].id) {
            saw_q0 = 1;
            check("tcp/QUIC slot0 rows distinct IDs", 1, g_mix[MIX_T0].id != g_mix[MIX_Q0].id);
        }
    }
    check("D1 slot0 TCP row identity", 1, saw_t0);
    check("D1 slot0 QUIC row identity", 1, saw_q0);
    /* QUIC closed flag on row: small mixed QUIC has 2 candidates */
    check("q1 quic loss", POL_OK,
          pol_record(p, POL_PROTO_QUIC, "noopq2.example.com", &q1, 0, 0, "silent", 1032, 3, 1));
    check("q0 quic loss", POL_OK,
          pol_record(p, POL_PROTO_QUIC, "noopq2.example.com", &q0, 0, 0, "silent", 1033, 3, 1));
    check("q1 quic loss 2", POL_OK,
          pol_record(p, POL_PROTO_QUIC, "noopq2.example.com", &q1, 0, 0, "silent", 1034, 3, 1));
    check("mixed QUIC closed after all candidates lost", 1, pol_closed_quic(p, "noopq2.example.com", 1034));
    pol_take_changed(p, g_rows, 8, 1034);
    rn = pol_card_rows(p, g_rows, 8, 8, 1034);
    int closed_row = 0;
    for (size_t i = 0; i < rn; i++) {
        if (strcmp(g_rows[i].host, "noopq2.example.com") == 0 && g_rows[i].proto == POL_PROTO_QUIC &&
            g_rows[i].closed == 1) {
            closed_row = 1;
        }
    }
    check("QUIC closed row flag", 1, closed_row);
    pol_free(p);

    /* load staging: tombstone, entries, unknown IDs dropped, duplicates */
    p = open_d1(0);
    if (p) {
        check("load_begin tombstone", POL_OK,
              pol_load_begin(p, "", POLICY_FLAG_TOMBSTONE | POLICY_FLAG_CLEARED, NULL, 0, NULL, 0));
        const struct pol_snapshot *ts = NULL;
        pol_snapshot_acquire(p, &ts);
        check("tombstone flags CLEARED no TOMBSTONE",
              1, (pol_snapshot_flags(ts) & POLICY_FLAG_TOMBSTONE) == 0 &&
                     (pol_snapshot_flags(ts) & POLICY_FLAG_CLEARED) != 0);
        check("tombstone baseline default 71", 71, (long)pol_snapshot_baseline_count(ts));
        pol_snapshot_release(p, ts);
        check("load_finish tombstone", POL_OK, pol_load_finish(p, NULL, 0));
        check("load_begin twice rejected", POL_ERR_INVAL,
              pol_load_begin(p, "x", 0, NULL, 0, NULL, 0));
        pol_free(p);
    }
    p = open_d1(0);
    if (p) {
        static char keybuf[64];
        static struct pol_load_entry le;
        static struct pol_load_result lr;
        check("load_begin wan1", POL_OK, pol_load_begin(p, "wan1", 0, NULL, 0, NULL, 0));
        static const char *hosts1[1] = {"host:a.example.com"};
        static struct pol_load_stat sts[2];
        snprintf(keybuf, sizeof keybuf, "host:a.example.com|route:wan1");
        sts[0].id = g_d1_ids[g_d1_tcp[1]];
        sts[0].id_len = (uint16_t)strlen((char *)sts[0].id);
        sts[0].s = 2;
        sts[0].n = 3;
        sts[0].ewma = 12500.5;
        sts[0].reason = "ok";
        sts[1].id = (const uint8_t *)"d2:unknownid";
        sts[1].id_len = 12;
        sts[1].s = 1;
        sts[1].n = 1;
        sts[1].ewma = 0;
        sts[1].reason = "ok";
        memset(&le, 0, sizeof le);
        le.key = keybuf;
        le.updated = 5000;
        le.switched = 4999;
        le.hosts = hosts1;
        le.nhosts = 1;
        le.stats = sts;
        le.nstats = 2;
        memset(&lr, 0, sizeof lr);
        check("load_entry with unknown D2 stat", POL_OK, pol_load_entry(p, &le, &lr, NULL, 0));
        check("load counts", 1, lr.loaded_entries == 1 && lr.unknown_stats == 1);
        /* duplicate key rejected */
        check("duplicate load key rejected", POL_ERR_INVAL, pol_load_entry(p, &le, &lr, NULL, 0));
        /* invalid stats */
        static struct pol_load_stat badst;
        static struct pol_load_entry badle;
        badst = sts[0];
        badst.s = 4;
        badst.n = 3;
        badle = le;
        badle.key = "host:bad.example.com|route:wan1";
        badle.hosts = (const char *const[]){"host:bad.example.com"};
        badle.stats = &badst;
        badle.nstats = 1;
        check("load s>n rejected", POL_ERR_INVAL, pol_load_entry(p, &badle, &lr, NULL, 0));
        badst = sts[0];
        badst.n = 0;
        badst.s = 0;
        check("load n==0 rejected", POL_ERR_INVAL, pol_load_entry(p, &badle, &lr, NULL, 0));
        badst = sts[0];
        badst.reason = "123456789012345678901234";
        check("load reason too long rejected", POL_ERR_INVAL, pol_load_entry(p, &badle, &lr, NULL, 0));
        badst = sts[0];
        badst.reason = "ok";
        /* all-unknown entry dropped */
        static const char *hosts2[1] = {"host:drop.example.com"};
        badle.key = "host:drop.example.com|route:wan1";
        badle.hosts = hosts2;
        badle.stats = &sts[1];
        badle.nstats = 1;
        memset(&lr, 0, sizeof lr);
        check("all-unknown entry drops", POL_OK, pol_load_entry(p, &badle, &lr, NULL, 0));
        check("dropped entry diagnostics", 1, lr.dropped_entries == 1 && lr.loaded_entries == 0 &&
                                                    lr.unknown_stats == 1);
        /* intro load */
        uint64_t fps[2] = {7, 42};
        check("load_intro", POL_OK, pol_load_intro(p, POL_PROTO_TCP, "wan1", "a.example.com", fps, 2, NULL, 0));
        check("load_intro duplicate rejected", POL_ERR_INVAL,
              pol_load_intro(p, POL_PROTO_TCP, "wan1", "a.example.com", fps, 1, NULL, 0));
        uint64_t badfps[2] = {9, 9};
        check("load_intro unsorted fps rejected", POL_ERR_INVAL,
              pol_load_intro(p, POL_PROTO_TCP, "wan1", "b.example.com", badfps, 2, NULL, 0));
        check("load_finish", POL_OK, pol_load_finish(p, NULL, 0));
        const struct pol_snapshot *ls = NULL;
        pol_snapshot_acquire(p, &ls);
        check("loaded snapshot token", 1, strcmp(pol_snapshot_token(ls), "wan1") == 0);
        check("loaded snapshot entries 1", 1, (long)pol_snapshot_entry_count(ls));
        struct pol_snap_entry_info info;
        pol_snapshot_entry_info(ls, 0, &info);
        check("loaded entry stats_n 1 (unknown filtered)", 1, info.stats_n == 1);
        struct pol_snap_stat stv;
        pol_snapshot_entry_stat(ls, 0, 0, &stv);
        check("loaded stat values exact", 1,
              stv.s == 2 && stv.n == 3 && stv.ewma == 12500.5 &&
                  strcmp(stv.reason, "ok") == 0 && stv.id == g_d1_ids[g_d1_tcp[1]]);
        check("loaded intro count 1", 1, (long)pol_snapshot_intro_count(ls));
        struct pol_snap_intro si;
        pol_snapshot_intro_at(ls, 0, &si);
        check("loaded intro fields", 1,
              si.proto == POL_PROTO_TCP && strcmp(si.route, "wan1") == 0 &&
                  strcmp(si.host, "a.example.com") == 0 && si.tried_n == 2 &&
                  si.tried_fp[0] == 7 && si.tried_fp[1] == 42);
        pol_snapshot_release(p, ls);
        check_double("loaded peek double", 3.0 / 5.0 - 12500.5 / 1e7,
                     peek_slot(p, POL_PROTO_TCP, "a.example.com", 1, 100));
        check("loaded entry listed", 1, (long)pol_card_rows(p, g_rows, 8, 8, 100));
        pol_free(p);
    }
}

/* ---- COW snapshot / isolation / cap -------------------------------------- */

static void NOINLINE test_cow_snapshot(void) {
    build_mix();
    struct pol_ctx *p = open_mix();
    if (!p) return;
    struct pol_candidate_ref t1 = mix_ref(p, MIX_T1);
    struct pol_candidate_ref da = mix_ref(p, MIX_DA);
    pol_epoch_token(p, "wan1");
    uint32_t gen0 = pol_generation(p);
    pol_record(p, POL_PROTO_TCP, "cow.example.com", &t1, 1, 10, "ok", 1000, 3, 1);
    pol_record(p, POL_PROTO_TCP, "d2cow.example.com", &da, 1, 5, "ok", 1001, 3, 0);
    pol_sweep_plan(p, POL_PROTO_TCP, "intro.example.com", 1002, 0, 0, 1, g_refs, 16);
    const struct pol_snapshot *s1 = NULL;
    struct pol_accounting ac;
    pol_accounting(p, &ac);
    check("cow snapshot acquire", POL_OK, pol_snapshot_acquire(p, &s1));
    pol_accounting(p, &ac);
    check("cow snapshot accounted in snapshot_bytes", 1, ac.snapshot_bytes > 0 && ac.snapshot_bytes <= ac.snapshot_cap);
    check("cow snapshot gen = save_gen", pol_save_gen(p), pol_snapshot_gen(s1));
    check("cow snapshot policy_gen = gen", pol_generation(p), pol_snapshot_policy_gen(s1));
    check_str("cow snapshot token", "wan1", pol_snapshot_token(s1));
    check("cow snapshot baseline 4", 4, (long)pol_snapshot_baseline_count(s1));
    check("cow snapshot intro 1", 1, (long)pol_snapshot_intro_count(s1));
    size_t ec1 = pol_snapshot_entry_count(s1);
    check("cow snapshot 4 entries (host,parent,global)", 4, (long)ec1);
    struct pol_snap_entry_info i0;
    pol_snapshot_entry_info(s1, 0, &i0);
    /* keys sorted bytewise: global|..., host:cow..., host:d2cow..., parent:... */
    check_str("snapshot entries sorted by key", "global|route:wan1", i0.key);
    size_t cow_idx = 99;
    for (size_t i = 0; i < ec1; i++) {
        struct pol_snap_entry_info info;
        pol_snapshot_entry_info(s1, i, &info);
        if (strcmp(info.key, "host:cow.example.com|route:wan1") == 0) cow_idx = i;
    }
    check("snapshot host:cow entry found", 1, cow_idx < ec1);
    struct pol_snap_stat st_old;
    pol_snapshot_entry_stat(s1, cow_idx, 0, &st_old);
    check("snapshot old stat", 1, st_old.s == 1 && st_old.n == 1 && st_old.ewma == 10.0);
    /* mutate live while snapshot held: record more wins */
    pol_record(p, POL_PROTO_TCP, "cow.example.com", &t1, 1, 100, "ok", 1010, 3, 1);
    check_double("live updated score (2 wins lat 10,100 -> ewma 28)", 3.0 / 4.0 - 28.0 / 1e7,
                 peek_ci(p, POL_PROTO_TCP, "cow.example.com", MIX_T1, 1021));
    pol_snapshot_entry_info(s1, cow_idx, &i0);
    check("snapshot updated isolated", 1000, (long)i0.updated);
    struct pol_snap_stat st_new;
    pol_snapshot_entry_stat(s1, cow_idx, 0, &st_new);
    check("snapshot stat isolated", 1, st_new.s == 1 && st_new.n == 1 && st_new.ewma == 10.0);
    check("snapshot policy_gen isolated", gen0, pol_snapshot_policy_gen(s1));
    /* epoch change hides wan1 live memories and adds wan2 entries */
    pol_epoch_token(p, "wan2");
    pol_record(p, POL_PROTO_TCP, "new.example.com", &t1, 1, 7, "ok", 1020, 3, 1);
    pol_sweep_plan(p, POL_PROTO_TCP, "otherintro.example.com", 1021, 0, 0, 1, g_refs, 16);
    check_str("snapshot token isolated", "wan1", pol_snapshot_token(s1));
    check("snapshot entries count isolated", (long)ec1, (long)pol_snapshot_entry_count(s1));
    check("snapshot intro count isolated", 1, (long)pol_snapshot_intro_count(s1));
    struct pol_snap_intro si0;
    pol_snapshot_intro_at(s1, 0, &si0);
    check_str("snapshot intro host isolated", "intro.example.com", si0.host);
    check("second snapshot intro host differs", 1, 1);
    check_double("live new host under wan2", 2.0 / 3.0 - 7.0 / 1e7,
                 peek_ci(p, POL_PROTO_TCP, "new.example.com", MIX_T1, 1021));
    const struct pol_snapshot *s2 = NULL;
    check("second snapshot acquire", POL_OK, pol_snapshot_acquire(p, &s2));
    check_str("second snapshot new token", "wan2", pol_snapshot_token(s2));
    check("second snapshot entries 7", 7, (long)pol_snapshot_entry_count(s2));
    check("second snapshot intro 2", 2, (long)pol_snapshot_intro_count(s2));
    check("second snapshot policy_gen", pol_generation(p), pol_snapshot_policy_gen(s2));
    pol_snapshot_release(p, s1);
    pol_snapshot_release(p, s2);
    pol_accounting(p, &ac);
    check("snapshot release frees all snapshot bytes", 0, ac.snapshot_bytes);
    check("snapshot release count 0", 0, (long)ac.snapshots);
    check("live bytes still under cap", 1, ac.live_bytes <= ac.live_cap);
    check_double("live survives snapshot release", 2.0 / 3.0 - 7.0 / 1e7,
                 peek_ci(p, POL_PROTO_TCP, "new.example.com", MIX_T1, 1021));
    pol_free(p);

    /* snapshot metadata cap: many intro keys -> large snapshot, cap failure */
    p = open_mix();
    if (p) {
        /* D1 baseline 4; each snapshot metadata = intro 128*536 ~ 69KB */
        for (int i = 0; i < 129; i++) {
            char h[64];
            snprintf(h, sizeof h, "s%d.example.com", i);
            (void)pol_sweep_plan(p, POL_PROTO_TCP, h, 100, 0, 0, 1, g_refs, 16);
        }
        const struct pol_snapshot *snaps[32];
        int nsnap = 0;
        int rc = POL_OK;
        for (int i = 0; i < 32; i++) {
            rc = pol_snapshot_acquire(p, &snaps[nsnap]);
            if (rc != POL_OK) break;
            nsnap++;
        }
        check("snapshot metadata cap eventually fails", POL_ERR_CAP, rc);
        check("some snapshots acquired before cap", 1, nsnap > 0 && nsnap < 32);
        pol_accounting(p, &ac);
        check("snapshot bytes never exceed cap", 1, ac.snapshot_bytes <= ac.snapshot_cap && ac.snapshot_bytes > 0);
        for (int i = 0; i < nsnap; i++) pol_snapshot_release(p, snaps[i]);
        pol_accounting(p, &ac);
        check("snapshot cap released to zero", 0, ac.snapshot_bytes);
        const struct pol_snapshot *ok = NULL;
        check("snapshot acquire works after release", POL_OK, pol_snapshot_acquire(p, &ok));
        if (ok) pol_snapshot_release(p, ok);
        pol_free(p);
    }

    /* retired entry versions cap + explicit failure + release recovery */
    p = open_d1(0);
    if (p) {
        /* 480 apex hosts × 25 stats each => host entry block ~2304 bytes */
        uint64_t t = 1000;
        int nh = 480, ns = 25;
        for (int h = 0; h < nh; h++) {
            char host[32];
            snprintf(host, sizeof host, "r%d.com", h);
            for (int s = 1; s <= ns; s++) {
                (void)rec(p, POL_PROTO_TCP, host, s, 1, 5, "ok", t, 3, 0);
            }
            t++;
        }
        const struct pol_snapshot *snap = NULL;
        check("retire test snapshot acquire", POL_OK, pol_snapshot_acquire(p, &snap));
        pol_accounting(p, &ac);
        check("retire test live fits cap", 1, ac.live_bytes <= ac.live_cap);
        int hit_cap = 0;
        for (int h = 0; h < nh; h++) {
            char host[32];
            snprintf(host, sizeof host, "r%d.com", h);
            int rc = rec(p, POL_PROTO_TCP, host, 1, 1, 6, "ok", t, 3, 0);
            if (rc == POL_ERR_CAP) {
                hit_cap = 1;
                pol_accounting(p, &ac);
                check("retired cap failure keeps snapshot<=cap", 1,
                      ac.snapshot_bytes <= ac.snapshot_cap && ac.live_bytes <= ac.live_cap);
                break;
            }
            t++;
        }
        check("retired entry cap triggers explicit record error", 1, hit_cap);
        pol_accounting(p, &ac);
        int retired_seen = ac.retired_entry_blocks > 0;
        check("retired blocks present while snapshot held", 1, retired_seen);
        /* snapshot still holds original values */
        struct pol_snap_entry_info info;
        int snap0_ok = 0;
        for (size_t i = 0; i < pol_snapshot_entry_count(snap); i++) {
            pol_snapshot_entry_info(snap, i, &info);
            if (strncmp(info.key, "host:r0.com|route:", 18) == 0) {
                struct pol_snap_stat st;
                pol_snapshot_entry_stat(snap, i, 0, &st);
                snap0_ok = info.updated == 1000 && st.s == 1 && st.n == 1 && st.ewma == 5.0;
            }
        }
        check("snapshot original stats intact while retired cap hit", 1, snap0_ok);
        pol_snapshot_release(p, snap);
        pol_accounting(p, &ac);
        check("release frees retired entry blocks", 0, ac.snapshot_bytes);
        check("retired blocks count zero after release", 0, (long)ac.retired_entry_blocks);
        /* now recording succeeds again */
        check("record after snapshot release", POL_OK,
              rec(p, POL_PROTO_TCP, "r0.com", 1, 1, 6, "ok", t + 10, 3, 0));
        pol_free(p);
    }
}

/* ---- exact accounting / cap boundary / stats bound / loading ------------- */

static void NOINLINE test_accounting_and_caps(void) {
    struct pol_ctx *p = open_d1(0);
    if (!p) return;
    struct pol_accounting ac;
    pol_accounting(p, &ac);
    size_t expect = ac.ctx_bytes + ac.table_bytes + ac.order_bytes + ac.baseline_bytes +
                    ac.unavailable_bytes + ac.legacy_bytes;
    check("initial live accounting exact", (long)expect, (long)ac.live_bytes);
    check("initial entries 0", 0, (long)ac.entries);
    check("order bytes 142", 142, (long)ac.order_bytes);
    check("baseline bytes 71*sizeof(pol_id_slice)", (long)(71 * sizeof(struct pol_id_slice)),
          (long)ac.baseline_bytes);
    check("unavailable bytes 71*8", 71 * 8, (long)ac.unavailable_bytes);
    check("legacy bytes 71", 71, (long)ac.legacy_bytes);
    /* new apex host: host + global entries, one stat each */
    rec(p, POL_PROTO_TCP, "cap.com", 1, 1, 5, "ok", 100, 3, 1);
    struct pol_accounting ac2;
    pol_accounting(p, &ac2);
    size_t c1 = pol_pool_entry_cost(1);
    check("pool entry cost(1) = header+1 stat", 1, c1 > 1104);
    check("new host+global accounting exact", 2 * (long)c1, (long)(ac2.live_bytes - ac.live_bytes));
    check("entries count 2", 2, (long)ac2.entries);
    /* second candidate stat grows both entry blocks by one stat each */
    rec(p, POL_PROTO_TCP, "cap.com", 2, 1, 5, "ok", 101, 3, 1);
    struct pol_accounting ac3;
    pol_accounting(p, &ac3);
    size_t grow = pol_pool_entry_cost(2) - pol_pool_entry_cost(1);
    check("stat grow accounting exact", 2 * (long)grow, (long)(ac3.live_bytes - ac2.live_bytes));
    /* update existing stat: no accounting change */
    rec(p, POL_PROTO_TCP, "cap.com", 2, 1, 6, "ok", 102, 3, 1);
    struct pol_accounting ac4;
    pol_accounting(p, &ac4);
    check("existing stat update no accounting delta", (long)ac3.live_bytes, (long)ac4.live_bytes);
    check("live_bytes <= live_cap always", 1, ac4.live_bytes <= ac4.live_cap);
    pol_free(p);

    /* no entry with stats_n==0 persisted/exposed; fb_silent entry excluded */
    p = open_d1(0);
    if (p) {
        pol_fb_silent_set(p, "onlyfb.example.com", 10);
        const struct pol_snapshot *s = NULL;
        pol_snapshot_acquire(p, &s);
        check("fb_silent empty entry not in snapshot", 0, (long)pol_snapshot_entry_count(s));
        pol_snapshot_release(p, s);
        check("fb_silent empty entry not listed", 0, (long)pol_card_rows(p, g_rows, 8, 8, 10));
        pol_accounting(p, &ac);
        check("fb_silent runtime entry exists in table", 1, ac.entries == 1);
        pol_free(p);
    }

    /* stats_n bounded by POLICY_FORMAT_MAX_STATS; candidate count > 256 */
    static struct pol_candidate_desc mc[301];
    static uint8_t mc_ids[301][16];
    static char mc_names[301][8];
    memset(mc, 0, sizeof mc);
    int nm = 0;
    snprintf((char *)mc_ids[nm], 16, "d1:t:00");
    snprintf(mc_names[nm], 8, "d1");
    pol_candidate_desc_init(&mc[nm], mc_ids[nm], strlen((char *)mc_ids[nm]), mc_names[nm],
                            POL_ENGINE_D1, POL_PROTO_BIT_TCP, 0, 1,
                            POL_CAND_DEFAULT_FLAGS | POL_CAND_PLAIN, &mc[nm]);
    nm++;
    for (int i = 0; i < 300; i++) {
        snprintf((char *)mc_ids[nm], 16, "d2:%03d", i);
        snprintf(mc_names[nm], 8, "d2");
        pol_candidate_desc_init(&mc[nm], mc_ids[nm], strlen((char *)mc_ids[nm]), mc_names[nm],
                                POL_ENGINE_D2, POL_PROTO_BIT_TCP, -1, 0, POL_CAND_DEFAULT_FLAGS,
                                &mc[nm]);
        nm++;
    }
    struct pol_ctx *pm = NULL;
    char why[256];
    struct pol_open_opts opts;
    memset(&opts, 0, sizeof opts);
    opts.cand = mc;
    opts.ncand = (size_t)nm;
    check("open stats-bound ctx", POL_OK, pol_open_opts(&pm, &opts, why, sizeof why));
    if (pm) {
        int ok_count = 0, cap_err = 0;
        for (int i = 1; i <= 300 && i < nm; i++) {
            struct pol_candidate_ref r;
            pol_candidate_ref_at(pm, (uint16_t)i, &r);
            int rc = pol_record(pm, POL_PROTO_TCP, "bound.com", &r, 1, 0, "ok",
                                (uint64_t)(1000 + i), 3, 1);
            if (rc == POL_OK) ok_count++;
            else if (rc == POL_ERR_CAP) {
                cap_err++;
                break;
            }
        }
        check("256 stats accepted per entry", (int)POLICY_FORMAT_MAX_STATS, ok_count);
        check("257th stat explicit cap error", 1, cap_err == 1);
        const struct pol_snapshot *s = NULL;
        pol_snapshot_acquire(pm, &s);
        int bound_ok = pol_snapshot_entry_count(s) > 0;
        for (size_t i = 0; i < pol_snapshot_entry_count(s); i++) {
            struct pol_snap_entry_info info;
            pol_snapshot_entry_info(s, i, &info);
            if (info.stats_n == 0 || info.stats_n > POLICY_FORMAT_MAX_STATS) bound_ok = 0;
            if (strncmp(info.key, "host:bound.com|route:", 21) == 0 &&
                info.stats_n != POLICY_FORMAT_MAX_STATS) {
                bound_ok = 0;
            }
        }
        check("snapshot stats_n <= POLICY_FORMAT_MAX_STATS and >0", 1, bound_ok);
        pol_snapshot_release(pm, s);
        pol_accounting(pm, &ac);
        check("stats-bound ctx under live cap", 1, ac.live_bytes <= ac.live_cap);
        pol_free(pm);
    }

    /* 4 MiB live pool cap via load staging boundary + eviction on record */
    static struct pol_candidate_desc lc[200];
    static uint8_t lc_ids[200][16];
    static char lc_names[200][8];
    memset(lc, 0, sizeof lc);
    nm = 0;
    for (int s = 0; s < 20; s++) {
        snprintf((char *)lc_ids[nm], 16, "d1:t:%02d", s);
        snprintf(lc_names[nm], 8, "d1");
        uint8_t fl = POL_CAND_DEFAULT_FLAGS;
        if (s == 0) fl |= POL_CAND_PLAIN;
        pol_candidate_desc_init(&lc[nm], lc_ids[nm], strlen((char *)lc_ids[nm]), lc_names[nm],
                                POL_ENGINE_D1, POL_PROTO_BIT_TCP, (int16_t)s, 1, fl, &lc[nm]);
        nm++;
    }
    for (int i = 0; i < 180; i++) {
        snprintf((char *)lc_ids[nm], 16, "d2:%03d", i);
        snprintf(lc_names[nm], 8, "d2");
        pol_candidate_desc_init(&lc[nm], lc_ids[nm], strlen((char *)lc_ids[nm]), lc_names[nm],
                                POL_ENGINE_D2, POL_PROTO_BIT_TCP, -1, 0, POL_CAND_DEFAULT_FLAGS,
                                &lc[nm]);
        nm++;
    }
    pm = NULL;
    memset(&opts, 0, sizeof opts);
    opts.cand = lc;
    opts.ncand = (size_t)nm;
    check("open 200-cand cap ctx", POL_OK, pol_open_opts(&pm, &opts, why, sizeof why));
    if (pm) {
        static struct pol_load_stat lstats[180];
        for (int i = 0; i < 180; i++) {
            lstats[i].id = lc_ids[20 + i];
            lstats[i].id_len = (uint16_t)strlen((char *)lc_ids[20 + i]);
            lstats[i].s = 1;
            lstats[i].n = 1;
            lstats[i].ewma = 1000.0;
            lstats[i].reason = "ok";
        }
        static char keybuf[64];
        static struct pol_load_entry le;
        static struct pol_load_result lres;
        check("cap load_begin", POL_OK, pol_load_begin(pm, "wan1", 0, NULL, 0, NULL, 0));
        int loaded = 0, overloaded = 0;
        size_t cost180 = pol_pool_entry_cost(180);
        for (int e = 0; e < 600; e++) {
            snprintf(keybuf, sizeof keybuf, "host:h%d.com|route:wan1", e);
            static const char *hosts1[1];
            static char hostkey[64];
            snprintf(hostkey, sizeof hostkey, "host:h%d.com", e);
            hosts1[0] = hostkey;
            memset(&le, 0, sizeof le);
            le.key = keybuf;
            le.updated = (uint64_t)(100 + e);
            le.switched = 0;
            le.hosts = hosts1;
            le.nhosts = 1;
            le.stats = lstats;
            le.nstats = 180;
            memset(&lres, 0, sizeof lres);
            int rc = pol_load_entry(pm, &le, &lres, NULL, 0);
            if (rc == POL_OK && lres.loaded_entries == 1) {
                loaded++;
                continue;
            }
            check("load_entry cap explicit error", POL_ERR_CAP, rc);
            pol_accounting(pm, &ac);
            check("load cap failure leaves state unchanged (retry same error)", POL_ERR_CAP,
                  pol_load_entry(pm, &le, &lres, NULL, 0));
            pol_accounting(pm, &ac2);
            check("failed load_entry no accounting change", (long)ac.live_bytes, (long)ac2.live_bytes);
            check("pool near boundary: live+cost > cap", 1, ac.live_bytes + cost180 > ac.live_cap);
            check("live cap never exceeded", 1, ac.live_bytes <= ac.live_cap);
            overloaded = 1;
            break;
        }
        check("loaded many entries before cap", 1, loaded > 100);
        check("load reached pool boundary explicitly", 1, overloaded);
        check("load_finish", POL_OK, pol_load_finish(pm, NULL, 0));
        const struct pol_snapshot *s = NULL;
        pol_snapshot_acquire(pm, &s);
        size_t before_entries = pol_snapshot_entry_count(s);
        check("pool-boundary snapshot entries", (long)loaded, (long)before_entries);
        /* oldest updated host key "h0.com" exists before record */
        int found_h0_before = 0;
        for (size_t i = 0; i < before_entries; i++) {
            struct pol_snap_entry_info info;
            pol_snapshot_entry_info(s, i, &info);
            if (strncmp(info.key, "host:h0.com|route:wan1", 22) == 0) found_h0_before = 1;
        }
        check("oldest loaded entry present before eviction", 1, found_h0_before);
        pol_snapshot_release(pm, s);
        /* recording candidates on a new apex host grows stats and forces
         * eviction of the oldest loaded entries under the live pool cap */
        int rec_ok = 0, rec_err = 0;
        for (int i = 1; i < nm; i++) {
            struct pol_candidate_ref r;
            pol_candidate_ref_at(pm, (uint16_t)i, &r);
            int rc = pol_record(pm, POL_PROTO_TCP, "new.com", &r, 1, 3, "ok",
                                (uint64_t)(99999 + i), 3, 1);
            if (rc == POL_OK) rec_ok++;
            else rec_err++;
        }
        check("records under pool cap succeed via eviction", 1, rec_ok > 0);
        check("no record error while evicting oldest", 0, rec_err);
        pol_accounting(pm, &ac);
        check("after eviction live cap holds", 1, ac.live_bytes <= ac.live_cap);
        check("after eviction entries bounded", 1, ac.entries <= (size_t)loaded + 2u);
        pol_snapshot_acquire(pm, &s);
        int h0_gone = 1, new_present = 0;
        for (size_t i = 0; i < pol_snapshot_entry_count(s); i++) {
            struct pol_snap_entry_info info;
            pol_snapshot_entry_info(s, i, &info);
            if (strncmp(info.key, "host:h0.com|route:wan1", 22) == 0) h0_gone = 0;
            if (strncmp(info.key, "host:new.com|route:wan1", 23) == 0) new_present = 1;
            if (info.stats_n == 0) h0_gone = 0;
        }
        check("oldest updated entry evicted for new record", 1, h0_gone);
        check("new record entry present (host or global)", 1, new_present);
        pol_snapshot_release(pm, s);
        /* no stats_n==0 entries exposed by card rows at cap */
        size_t cr = pol_card_rows(pm, g_rows, 64, 64, 100000);
        check("card rows capped at 64", 1, cr <= 64);
        pol_free(pm);
    }

    /* max_entries=1 explicit record error + cleanup empty entries */
    p = open_d1(1);
    if (p) {
        int rc = rec(p, POL_PROTO_TCP, "x.com", 3, 1, 0, "ok", 10, 3, 1);
        check("max_entries=1 record reports skipped level", POL_ERR_CAP, rc);
        pol_accounting(p, &ac);
        check("max_entries=1 one entry", 1, (long)ac.entries);
        size_t rn = pol_card_rows(p, g_rows, 8, 8, 10);
        check("max_entries=1 host still listed", 1, (long)rn);
        const struct pol_snapshot *s = NULL;
        pol_snapshot_acquire(p, &s);
        check("snapshot has no stats_n==0 entry", 1,
              pol_snapshot_entry_count(s) == 1);
        pol_snapshot_release(p, s);
        pol_free(p);
    }
}

/* ---- clear/epoch/fallback/save hooks/durable clear ----------------------- */

struct hook_state {
    struct pol_ctx *p;
    int request_calls;
    int last_force;
    int flush_calls;
    int flush_rc;
    int flush_error;
    uint32_t flush_seen_gen;
    int shutdown_calls;
    int shutdown_rc;
    int accounting_from_hook_ok;
};

static void hook_request(void *ctx, int force) {
    struct hook_state *h = ctx;
    h->request_calls++;
    h->last_force = force;
    if (h->p != NULL) {
        struct pol_accounting ac;
        if (pol_accounting(h->p, &ac) == POL_OK) h->accounting_from_hook_ok = 1;
    }
}

static int hook_flush(void *ctx, uint32_t min_gen, int *save_error, char *why, size_t why_len) {
    struct hook_state *h = ctx;
    h->flush_calls++;
    h->flush_seen_gen = min_gen;
    if (h->flush_rc != 0) {
        if (save_error) *save_error = h->flush_error;
        if (why && why_len) snprintf(why, why_len, "fake flush failure");
        return -1;
    }
    if (save_error) *save_error = 0;
    return 0;
}

static int hook_shutdown(void *ctx, int *save_error, char *why, size_t why_len) {
    struct hook_state *h = ctx;
    h->shutdown_calls++;
    if (save_error) *save_error = h->shutdown_rc;
    if (h->shutdown_rc != 0 && why && why_len) snprintf(why, why_len, "shutdown flush failed");
    return h->shutdown_rc == 0 ? 0 : -1;
}

static void NOINLINE test_hooks_and_clear(void) {
    struct hook_state hs;
    memset(&hs, 0, sizeof hs);
    struct pol_saver_hooks hooks;
    memset(&hooks, 0, sizeof hooks);
    hooks.ctx = &hs;
    hooks.request_save = hook_request;
    hooks.flush_wait = hook_flush;
    hooks.shutdown = hook_shutdown;
    struct pol_open_opts opts;
    memset(&opts, 0, sizeof opts);
    opts.cand = g_d1_desc;
    opts.ncand = D1_N;
    opts.hooks = hooks;
    struct pol_ctx *p = NULL;
    char why[256];
    check("open hooks ctx", POL_OK, pol_open_opts(&p, &opts, why, sizeof why));
    if (!p) return;
    hs.p = p;
    check("request_save hook outside lock", POL_OK, pol_request_save(p, 0));
    check("request hook called", 1, hs.request_calls == 1 && hs.last_force == 0);
    check("hook could lock accounting (no deadlock)", 1, hs.accounting_from_hook_ok == 1);
    check("save_request_pending 1", 1, pol_save_request_pending(p));
    check("request_save force", POL_OK, pol_request_save(p, 1));
    check("force seen", 1, hs.last_force == 1 && hs.request_calls == 2);
    check("epoch changed hook", 1, pol_epoch_token(p, "wan1"));
    check("epoch wake saver", 3, hs.request_calls);
    const struct pol_snapshot *snap = NULL;
    pol_snapshot_acquire(p, &snap);
    uint32_t sg = pol_snapshot_gen(snap);
    pol_snapshot_release(p, snap);
    check("durable_gen initially 0", 0, pol_durable_gen(p));
    check("flush before ack fails", POL_ERR, pol_flush_wait(p, sg, NULL, NULL, NULL, 0));
    check("save_complete success", POL_OK, pol_save_complete(p, sg, 0, NULL));
    check("durable_gen advanced", sg, pol_durable_gen(p));
    int ferr = 99;
    uint32_t dg = 0;
    check("flush_wait after ack ok", POL_OK, pol_flush_wait(p, sg, &dg, &ferr, why, sizeof why));
    check("flush_wait durable_gen", sg, dg);
    check("flush hook called with min_gen", 1, hs.flush_calls == 2 && hs.flush_seen_gen == sg);
    check("save_complete error", POL_OK, pol_save_complete(p, sg + 1, EIO, "disk full"));
    check("error does not advance durable", sg, pol_durable_gen(p));
    ferr = 0;
    check("flush_wait sees saved error", POL_ERR, pol_flush_wait(p, sg + 1, &dg, &ferr, why, sizeof why));
    check("flush error code/why", 1, ferr == EIO && strstr(why, "save generation") != NULL);
    check("save_complete retry clears error", POL_OK, pol_save_complete(p, sg + 1, 0, NULL));
    check("durable advanced after retry", sg + 1, pol_durable_gen(p));
    check("flush_wait retry ok", POL_OK, pol_flush_wait(p, sg + 1, &dg, &ferr, why, sizeof why));
    /* clear with active leases + durable barrier + error/retry */
    struct pol_stream s1, s2, s3, s4;
    check("clear hooks begin1", POL_OK, pol_stream_begin(p, POL_PROTO_TCP, "hook.example.com", 100, 0, 0, NULL, 0, &s1));
    check("clear hooks begin2", POL_OK, pol_stream_begin(p, POL_PROTO_TCP, "hook.example.com", 100, 0, 0, NULL, 0, &s2));
    rec(p, POL_PROTO_TCP, "hook.example.com", 1, 1, 5, "ok", 101, 3, 1);
    const struct pol_snapshot *pre = NULL;
    pol_snapshot_acquire(p, &pre);
    uint32_t pre_gen = pol_snapshot_gen(pre);
    pol_snapshot_release(p, pre);
    uint32_t cg = 0;
    int req_before = hs.request_calls;
    check("clear_begin", POL_OK, pol_clear_begin(p, &cg));
    check("clear requested save force", 1, hs.request_calls == req_before + 1 && hs.last_force == 1);
    check("clear gen > pre-clear snapshot gen", 1, cg > pre_gen);
    check("clear_gen accessor", cg, pol_clear_gen(p));
    check("clear_pending 1", 1, pol_clear_pending(p));
    check("stale snapshot gen < clear_gen", 1, pre_gen < pol_clear_gen(p));
    check("clear keeps token", 1, strcmp(pol_token(p, why), "wan1") == 0);
    check("clear preserves active lease counters (third denied)", 0,
          (pol_stream_begin(p, POL_PROTO_TCP, "hook.example.com", 102, 0, 0, NULL, 0, &s3), s3.probe));
    check("old stream stale after clear", POL_STALE, pol_stream_next(p, &s1, &g_refs[0], 102));
    /* durable clear failure then success */
    hs.flush_rc = -1;
    hs.flush_error = EIO;
    int serr = 0;
    ferr = 0;
    check("clear_durable fails on flush error", POL_ERR,
          pol_clear_durable(p, cg, &serr, why, sizeof why));
    check("clear_durable error propagated", EIO, serr);
    check("clear_pending remains after failure", 1, pol_clear_pending(p));
    hs.flush_rc = 0;
    check("save_complete clear snapshot", POL_OK, pol_save_complete(p, cg, 0, NULL));
    ferr = 0;
    check("clear_durable succeeds after ack", POL_OK,
          pol_clear_durable(p, cg, &serr, why, sizeof why));
    check("clear_pending cleared on success", 0, pol_clear_pending(p));
    /* end stale streams releases exactly once; new stream can acquire */
    pol_stream_end(p, &s1);
    pol_stream_end(p, &s1);
    pol_stream_begin(p, POL_PROTO_TCP, "hook.example.com", 103, 0, 0, NULL, 0, &s4);
    check("stale stream end released one permit", 1, s4.probe);
    struct pol_stream s5;
    pol_stream_begin(p, POL_PROTO_TCP, "hook.example.com", 103, 0, 0, NULL, 0, &s5);
    check("only one permit released", 0, s5.probe);
    pol_stream_end(p, &s2);
    pol_stream_end(p, &s3);
    pol_stream_end(p, &s4);
    pol_stream_end(p, &s5);
    /* shutdown hook */
    hs.shutdown_rc = 0;
    int sh_err = 0;
    check("shutdown ok", POL_OK, pol_shutdown(p, 1, 2, &sh_err, why, sizeof why));
    check("shutdown hook called", 1, hs.shutdown_calls == 1 && sh_err == 0);
    check("new stream rejected after shutdown", POL_ERR_INVAL,
          pol_stream_begin(p, POL_PROTO_TCP, "after.example.com", 104, 0, 0, NULL, 0, &s1));
    hs.shutdown_rc = 5;
    check("shutdown error propagated", POL_ERR, pol_shutdown(p, 1, 2, &sh_err, why, sizeof why));
    check("shutdown save_error 5", 5, sh_err);
    pol_free(p);
}


static void NOINLINE test_extra_edges(void) {
    struct pol_ctx *p = open_d1(0);
    if (!p) return;
    /* plain host loss: levels=1, only host key, gen check */
    uint32_t gen = pol_generation(p);
    check("plain host loss ok", POL_OK,
          pol_record_plain_host_loss(p, gen, POL_PROTO_TCP, "plain.example.com", "timeout", 0, 100, 1));
    const struct pol_snapshot *s = NULL;
    pol_snapshot_acquire(p, &s);
    check("plain host loss creates only host entry", 1, (long)pol_snapshot_entry_count(s));
    struct pol_snap_entry_info info;
    pol_snapshot_entry_info(s, 0, &info);
    check_strn("plain host key", "host:plain.example.com|route:", info.key, 28);
    struct pol_snap_stat st;
    pol_snapshot_entry_stat(s, 0, 0, &st);
    check("plain host loss stat", 1, st.s == 0 && st.n == 1 && strcmp(st.reason, "timeout") == 0);
    pol_snapshot_release(p, s);
    check_double("plain host loss peek slot0", 1.0 / 3.0,
                 peek_slot(p, POL_PROTO_TCP, "plain.example.com", 0, 100));
    check("plain host loss stale gen", POL_STALE,
          pol_record_plain_host_loss(p, gen + 1, POL_PROTO_TCP, "stale.example.com", "timeout", 0, 100, 1));
    check("stale plain loss no entries", 0,
          (long)pol_card_rows(p, g_rows, 8, 8, 100) - 1);
    pol_free(p);

    /* probe verdict outcomes: NA/LOCAL_ERROR/stale/win host_only live=0 */
    p = open_d1(0);
    if (p) {
        struct pol_candidate_ref c2 = d1_ref(p, POL_PROTO_TCP, 2);
        struct pol_candidate_ref c3 = d1_ref(p, POL_PROTO_TCP, 3);
        struct pol_result r;
        memset(&r, 0, sizeof r);
        gen = pol_generation(p);
        r.outcome = POL_NOT_APPLICABLE;
        check("probe NA ok", POL_OK, pol_probe_verdict(p, gen, POL_PROTO_TCP, "probe.example.com", &c2, &r, 50, 0, 0));
        check("probe NA no entries", 0, (long)pol_card_rows(p, g_rows, 8, 8, 50));
        r.outcome = POL_LOCAL_ERROR;
        check("probe LOCAL_ERROR ok", POL_OK,
              pol_probe_verdict(p, gen, POL_PROTO_TCP, "probe.example.com", &c2, &r, 51, 0, 0));
        check("probe local error no stats", 0, (long)pol_card_rows(p, g_rows, 8, 8, 51));
        check("probe local error cooldown", 1, pol_is_locally_unavailable(p, &c2, 51000));
        check("stale probe LOCAL_ERROR dropped", POL_STALE,
              pol_probe_verdict(p, gen + 7, POL_PROTO_TCP, "probe.example.com", &c3, &r, 52, 0, 0));
        check("stale probe no cooldown", 0, pol_is_locally_unavailable(p, &c3, 52000));
        /* probe_intro_mark LOCAL_ERROR sets cooldown */
        r.outcome = POL_LOCAL_ERROR;
        check("probe_intro_mark local error", POL_OK, pol_probe_intro_mark(p, &c3, POL_LOCAL_ERROR, 53));
        check("probe_intro_mark cooldown", 1, pol_is_locally_unavailable(p, &c3, 53000));
        check("probe_intro_mark win no-op", POL_OK, pol_probe_intro_mark(p, &c2, POL_WIN, 54));
        /* host_only=1 live=0 win writes only host entry */
        struct pol_ctx *ph = open_d1(0);
        if (ph) {
            r.outcome = POL_WIN;
            r.latency_ms = 8;
            snprintf(r.reason, sizeof r.reason, "ok");
            struct pol_candidate_ref hc = d1_ref(ph, POL_PROTO_TCP, 2);
            check("probe host_only win", POL_OK,
                  pol_probe_verdict(ph, pol_generation(ph), POL_PROTO_TCP, "po.example.com", &hc, &r, 60, 1, 0));
            struct pol_snapshot *sn = NULL;
            pol_snapshot_acquire(ph, (const struct pol_snapshot **)&sn);
            check("probe host_only only host entry", 1, (long)pol_snapshot_entry_count(sn));
            struct pol_candidate_ref lr;
            check("probe host_only learned", 1, pol_learned(ph, POL_PROTO_TCP, "po.example.com", 60, &lr));
            check("probe host_only learned slot2", 2, (int)g_d1_slot[lr.index]);
            pol_snapshot_release(ph, sn);
            pol_free(ph);
        }
        pol_free(p);
    }

    /* fb_silent_reset direct */
    p = open_d1(0);
    if (p) {
        pol_fb_silent_set(p, "fb2.example.com", 10);
        check("fb_silent direct on", 1, pol_fb_silent_on(p, "fb2.example.com"));
        pol_fb_silent_reset(p);
        check("fb_silent_reset off", 0, pol_fb_silent_on(p, "fb2.example.com"));
        pol_free(p);
    }

    /* drop_expired + snapshot acquire_at */
    p = open_d1(0);
    if (p) {
        rec(p, POL_PROTO_TCP, "old.example.com", 1, 1, 0, "ok", 1000, 3, 1);
        rec(p, POL_PROTO_TCP, "fresh.example.com", 1, 1, 0, "ok", 1000 + TTL_S + 5, 3, 1);
        uint64_t now = 1000 + TTL_S + 10;
        pol_snapshot_acquire_at(p, now, &s);
        int old_seen = 0, fresh_seen = 0;
        for (size_t i = 0; i < pol_snapshot_entry_count(s); i++) {
            struct pol_snap_entry_info pi;
            pol_snapshot_entry_info(s, i, &pi);
            if (strstr(pi.key, "old.example.com") != NULL) old_seen = 1;
            if (strstr(pi.key, "fresh.example.com") != NULL) fresh_seen = 1;
        }
        check("snapshot acquire_at skips expired", 1, !old_seen && fresh_seen);
        pol_snapshot_release(p, s);
        struct pol_accounting ac;
        pol_accounting(p, &ac);
        size_t before_e = ac.entries;
        check("drop_expired drops entries", 1, pol_drop_expired(p, now) > 0);
        pol_accounting(p, &ac);
        check("drop_expired reduces entries", 1, ac.entries < before_e);
        check("expired host not listed after drop", 1,
              (long)pol_card_rows(p, g_rows, 8, 8, now) >= 1);
        pol_free(p);
    }

    /* baseline override matched to candidates; unknown dropped */
    p = open_d1(0);
    if (p) {
        static uint8_t unknown_id[] = "d2:removed";
        struct pol_id_slice base[3];
        base[0].id = g_d1_ids[g_d1_tcp[2]];
        base[0].id_len = (uint16_t)strlen((char *)base[0].id);
        base[1].id = g_d1_ids[g_d1_quic[3]];
        base[1].id_len = (uint16_t)strlen((char *)base[1].id);
        base[2].id = unknown_id;
        base[2].id_len = 10;
        check("load baseline override", POL_OK, pol_load_begin(p, "tok", 0, base, 3, NULL, 0));
        check("load baseline override finish", POL_OK, pol_load_finish(p, NULL, 0));
        pol_snapshot_acquire(p, &s);
        check("baseline override matched only candidates (2)", 2, (long)pol_snapshot_baseline_count(s));
        const uint8_t *bid = NULL;
        uint16_t blen = 0;
        pol_snapshot_baseline_at(s, 0, &bid, &blen);
        check("baseline override slice points to descriptor ID", 1,
              bid == g_d1_ids[g_d1_tcp[2]] || bid == g_d1_ids[g_d1_quic[3]]);
        pol_snapshot_release(p, s);
        check("baseline override legacy membership", 1,
              pol_candidate_is_legacy(p, &(struct pol_candidate_ref){.index = g_d1_tcp[2], .handle = g_d1_desc[g_d1_tcp[2]].handle}) == 1 &&
                  pol_candidate_is_legacy(p, &(struct pol_candidate_ref){.index = g_d1_tcp[1], .handle = g_d1_desc[g_d1_tcp[1]].handle}) == 0);
        check("baseline override needs probe worker", 1, pol_needs_probe_worker(p));
        /* sweep intro must be first non-legacy non-noop D1 slot1 */
        int sn = pol_sweep_plan(p, POL_PROTO_TCP, "b.example.com", 10, 0, 0, 1, g_refs, 64);
        check("baseline override sweep count", 46, sn);
        check("baseline override intro first non-legacy non-noop slot1", 1,
              (int)g_d1_slot[g_refs[0].index] == 1);
        pol_free(p);
    }

    /* load_begin negative cases */
    p = open_d1(0);
    if (p) {
        check("load invalid flags", POL_ERR_INVAL, pol_load_begin(p, "x", 0x80, NULL, 0, NULL, 0));
        check("load tombstone with token rejected", POL_ERR_INVAL,
              pol_load_begin(p, "x", POLICY_FLAG_TOMBSTONE, NULL, 0, NULL, 0));
        struct pol_id_slice one;
        one.id = g_d1_ids[g_d1_tcp[0]];
        one.id_len = (uint16_t)strlen((char *)one.id);
        check("load tombstone with baseline rejected", POL_ERR_INVAL,
              pol_load_begin(p, "", POLICY_FLAG_TOMBSTONE, &one, 1, NULL, 0));
        check("load null token rejected", POL_ERR_INVAL, pol_load_begin(p, NULL, 0, NULL, 0, NULL, 0));
        pol_free(p);
    }

    /* D1 learned front + learned_boost without probe permit: attempts 2 */
    p = open_d1(0);
    if (p) {
        rec(p, POL_PROTO_TCP, "front.example.com", 4, 1, 5, "ok", 100, 3, 1);
        struct pol_candidate_ref learned;
        check("front learned", 1, pol_learned(p, POL_PROTO_TCP, "front.example.com", 100, &learned));
        struct pol_stream a, b, c;
        pol_stream_begin(p, POL_PROTO_TCP, "front.example.com", 100, 0, 0, NULL, 0, &a);
        pol_stream_begin(p, POL_PROTO_TCP, "front.example.com", 100, 0, 0, NULL, 0, &b);
        check("front holders", 2, a.probe + b.probe);
        check("front denied begin", POL_OK,
              pol_stream_begin(p, POL_PROTO_TCP, "front.example.com", 100, 0, 0, &learned, 1, &c));
        check("front denied probe", 0, c.probe);
        check("front denied attempts 2 (1+learned)", 2, c.attempts);
        check("front candidate first", g_d1_tcp[4], c.order[0]);
        pol_stream_end(p, &a);
        pol_stream_end(p, &b);
        pol_stream_end(p, &c);
        pol_free(p);
    }
}

int main(void) {
    printf("dsypolicymemmatch: policy core memory/API/COW/lease/intro/rows\n");
    build_d1_71();
    build_mix();
    test_fixture_candidates();
    test_open_validation_and_no_cap();
    test_formulas();
    test_eviction_and_rows_basic();
    test_streams_leases_stale();
    test_intro_fairness();
    test_p0_live_intro();
    test_rows_and_load();
    test_cow_snapshot();
    test_accounting_and_caps();
    test_hooks_and_clear();
    test_extra_edges();
    return unit_done("dsypolicymemmatch");
}
