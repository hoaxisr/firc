#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "unit.h"
#include "../src/desync/dsypolicy.h"
#include "../src/desync/dsymem.h"
#include "../src/desync/dsycat.h"
#include "../src/desync/dsyadapter_d1.h"

#define D1_N 71
#define D1_TCP 46
#define D1_QUIC 25

static struct pol_candidate_desc g_desc[D1_N];
static uint8_t g_ids[D1_N][16];
static char g_names[D1_N][16];
static int g_slot_of_idx[D1_N];

static void build_descriptors(void) {
    for (int s = 0; s < D1_TCP; s++) {
        int i = s;
        snprintf((char *)g_ids[i], sizeof g_ids[i], "d1:t:%02d", s);
        snprintf(g_names[i], sizeof g_names[i], "tcp-%02d", s);
        uint8_t fl = POL_CAND_CAN_PLAY | POL_CAND_CAN_PROBE;
        if (s == 0) fl |= POL_CAND_PLAIN;
        pol_candidate_desc_init(&g_desc[i], g_ids[i], strlen((char *)g_ids[i]), g_names[i],
                                POL_ENGINE_D1, POL_PROTO_BIT_TCP, (int16_t)s, 1, fl, &g_desc[i]);
        g_slot_of_idx[i] = s;
    }
    for (int s = 0; s < D1_QUIC; s++) {
        int i = D1_TCP + s;
        snprintf((char *)g_ids[i], sizeof g_ids[i], "d1:q:%02d", s);
        snprintf(g_names[i], sizeof g_names[i], "quic-%02d", s);
        uint8_t fl = POL_CAND_CAN_PLAY | POL_CAND_CAN_PROBE;
        if (s == 0) fl |= POL_CAND_PLAIN;
        pol_candidate_desc_init(&g_desc[i], g_ids[i], strlen((char *)g_ids[i]), g_names[i],
                                POL_ENGINE_D1, POL_PROTO_BIT_QUIC, (int16_t)s, 1, fl, &g_desc[i]);
        g_slot_of_idx[i] = s;
    }
}

static struct pol_ctx *open_policy(void) {
    struct pol_ctx *p = NULL;
    struct pol_open_opts opts;
    memset(&opts, 0, sizeof opts);
    opts.cand = g_desc;
    opts.ncand = D1_N;
    char why[128] = "";
    int rc = pol_open_opts(&p, &opts, why, sizeof why);
    check("d1 policy open", POL_OK, rc);
    if (rc != POL_OK) printf("  why: %s\n", why);
    return p;
}

static int ref_slot(const struct pol_candidate_ref *r) {
    return r->index < D1_N ? g_slot_of_idx[r->index] : -99;
}

static void compare_state(struct dsy_mem *m, struct pol_ctx *p, enum dsy_proto proto,
                          const char *host, uint64_t now, const char *label) {
    uint8_t lrank[DSY_MEM_MAX], lfilt[DSY_MEM_MAX];
    struct pol_candidate_ref prefs[D1_N];
    int ln = dsymem_rank(m, proto, host, lrank, (int)sizeof lrank, now);
    int lfn = 0;
    for (int i = 0; i < ln; i++) {
        if (proto == DSY_QUIC && lrank[i] > DSY_QCAT_MAX) continue;
        lfilt[lfn++] = lrank[i];
    }
    ln = lfn;
    int pn = (int)pol_rank(p, proto == DSY_QUIC ? POL_PROTO_QUIC : POL_PROTO_TCP, host, now, prefs,
                           D1_N);
    int rank_ok = ln == pn;
    for (int i = 0; rank_ok && i < ln; i++) rank_ok = lfilt[i] == ref_slot(&prefs[i]);
    char what[128];
    snprintf(what, sizeof what, "%s rank order matches legacy", label);
    check(what, 1, rank_ok);

    /* peeks bitwise */
    int peek_ok = 1;
    int maxslot = proto == DSY_QUIC ? 24 : 45;
    for (int s = 0; s <= maxslot; s++) {
        double ls = 0.0, ps = 0.0;
        int lrc = dsymem_peek(m, proto, host, (uint8_t)s, &ls, now);
        uint16_t ci = (uint16_t)(proto == DSY_QUIC ? D1_TCP + s : s);
        int prc = pol_peek(p, proto == DSY_QUIC ? POL_PROTO_QUIC : POL_PROTO_TCP, host, ci, now,
                           &ps);
        if (lrc != prc || (lrc == 0 && memcmp(&ls, &ps, sizeof ls) != 0)) {
            peek_ok = 0;
            break;
        }
    }
    snprintf(what, sizeof what, "%s peek doubles bitwise match legacy", label);
    check(what, 1, peek_ok);

    uint8_t lid = 0;
    struct pol_candidate_ref lref;
    int ll = dsymem_learned(m, proto, host, now, &lid);
    int pl = pol_learned(p, proto == DSY_QUIC ? POL_PROTO_QUIC : POL_PROTO_TCP, host, now, &lref);
    int learn_ok = ll == pl && (!ll || ref_slot(&lref) == (int)lid);
    snprintf(what, sizeof what, "%s learned matches legacy", label);
    check(what, 1, learn_ok);

    uint8_t lsweep[DSY_MEM_MAX];
    int lsn = dsymem_sweep(m, proto, host, proto == DSY_QUIC ? DSY_QCAT_MAX : DSY_MEM_MAX - 1,
                           lsweep, (int)sizeof lsweep, now);
    int psn = pol_sweep_plan(p, proto == DSY_QUIC ? POL_PROTO_QUIC : POL_PROTO_TCP, host, now, 0,
                             0, 0, prefs, D1_N);
    int sweep_ok = lsn == psn;
    for (int i = 0; sweep_ok && i < lsn; i++) sweep_ok = lsweep[i] == ref_slot(&prefs[i]);
    snprintf(what, sizeof what, "%s sweep order matches legacy", label);
    check(what, 1, sweep_ok);
}

/* Simulate one stream with outcomes per attempt; returns number of attempts
 * consumed and compares candidate order/budget/final state with legacy. */
struct outcome { int win; const char *reason; uint32_t lat; };

static void run_stream(struct dsy_mem *m, struct pol_ctx *p, enum dsy_proto proto, const char *host,
                       uint64_t now, const struct outcome *out, int nout, const char *label) {
    struct dsy_cat cat;
    dsycat_begin(&cat, m, proto, host, now);
    struct pol_stream st;
    int brc = pol_stream_begin(p, proto == DSY_QUIC ? POL_PROTO_QUIC : POL_PROTO_TCP, host, now, 0,
                               0, NULL, 0, &st);
    check("stream begin ok", POL_OK, brc);
    check("stream attempts match legacy", cat.attempts, (long)st.attempts);
    int piter = 0, liter = 0;
    for (;;) {
        struct pol_candidate_ref ref;
        int prc = pol_stream_next(p, &st, &ref, now);
        int has_legacy = cat.tried < cat.attempts && cat.cur < cat.n;
        check("stream continuation matches legacy", has_legacy ? 1 : 0, prc == 1 ? 1 : 0);
        if (prc != 1) break;
        piter++;
        int lslot = cat.order[cat.cur];
        check("stream candidate slot matches legacy", lslot, (long)ref_slot(&ref));
        struct outcome o = piter - 1 < nout ? out[piter - 1] : (struct outcome){ 0, "deadline", 0 };
        struct pol_result r;
        if (o.win) dsy_ad1_result_win(&r, o.lat);
        else dsy_ad1_result_loss(&r, o.reason, 0u, 1u, (uint8_t)POL_RETRY_NONE);
        check("stream verdict ok", POL_OK,
              pol_stream_verdict(p, &st, &ref, &r, now, now * 1000u));
        dsycat_verdict(&cat, o.win, o.win ? o.lat : 0u, o.win ? "ok" : o.reason, now);
        cat.tried++;
        liter++;
        if (o.win) break;
        if (liter > 16 || piter > 16) break;
    }
    check("stream candidate count matches legacy", liter, piter);
    dsycat_end(&cat);
    pol_stream_end(p, &st);
    char w[128];
    snprintf(w, sizeof w, "%s after stream", label);
    compare_state(m, p, proto, host, now, w);
}

static void test_differential(void) {
    build_descriptors();
    struct dsy_mem *m = dsymem_new(0);
    struct pol_ctx *p = open_policy();
    check("d1 legacy alloc", 1, m != NULL);
    check("d1 policy alloc", 1, p != NULL);
    if (!m || !p) return;
    check("D1-only needs no probe worker", 0, pol_needs_probe_worker(p));
    struct pol_accounting a;
    memset(&a, 0, sizeof a);
    pol_accounting(p, &a);
    check("D1 baseline 71 both noops", 71, (long)a.baseline_n);
    compare_state(m, p, DSY_TCP, "fresh.example.com", 1000, "fresh tcp");
    compare_state(m, p, DSY_QUIC, "fresh.example.com", 1000, "fresh quic");

    uint64_t t = 1000;
    struct outcome win0[] = { { 1, "ok", 5 } };
    run_stream(m, p, DSY_TCP, "www.example.com", t, win0, 1, "tcp win slot0");
    compare_state(m, p, DSY_TCP, "www.example.com", t, "tcp after win");

    struct outcome losses[] = { { 0, "rst", 0 }, { 0, "alert", 0 }, { 0, "deadline", 0 } };
    run_stream(m, p, DSY_TCP, "loss.example.com", t + 1, losses, 3, "tcp three losses");
    run_stream(m, p, DSY_TCP, "loss.example.com", t + 2, losses, 3, "tcp repeat losses");
    compare_state(m, p, DSY_TCP, "loss.example.com", t + 2, "tcp loss host");

    struct outcome win2[] = { { 0, "rst", 0 }, { 1, "ok", 17 } };
    run_stream(m, p, DSY_TCP, "retry.example.com", t + 3, win2, 2, "tcp win second attempt");
    compare_state(m, p, DSY_TCP, "retry.example.com", t + 3, "tcp retry host");

    struct outcome qwin[] = { { 1, "ok", 9 } };
    run_stream(m, p, DSY_QUIC, "q.example.com", t + 4, qwin, 1, "quic win");
    run_stream(m, p, DSY_QUIC, "q.example.com", t + 5, qwin, 1, "quic repeat win");
    compare_state(m, p, DSY_QUIC, "q.example.com", t + 5, "quic host");

    /* Parent/global keys via labels */
    struct outcome pwin[] = { { 1, "ok", 2 } };
    run_stream(m, p, DSY_TCP, "a.example.com", t + 6, pwin, 1, "tcp a.example");
    run_stream(m, p, DSY_TCP, "b.example.com", t + 7, pwin, 1, "tcp b.example");
    run_stream(m, p, DSY_TCP, "c.example.com", t + 8, pwin, 1, "tcp c.example");
    compare_state(m, p, DSY_TCP, "d.example.com", t + 8, "tcp sibling parent/global");

    /* Advance beyond TTL: entries expire for rank/learned/peek/sweep. */
    uint64_t late = t + 90000;
    compare_state(m, p, DSY_TCP, "www.example.com", late, "expired tcp");
    compare_state(m, p, DSY_QUIC, "q.example.com", late, "expired quic");

    dsymem_free(m);
    pol_free(p);
}

static void test_lease_idempotence(void) {
    struct pol_ctx *p = open_policy();
    if (!p) return;
    uint64_t now = 5000;
    struct pol_stream s1, s2, s3;
    check("lease begin 1", POL_OK, pol_stream_begin(p, POL_PROTO_TCP, "lease.example.com", now, 0, 0,
                                                    NULL, 0, &s1));
    check("lease begin 2", POL_OK, pol_stream_begin(p, POL_PROTO_TCP, "lease.example.com", now, 0, 0,
                                                    NULL, 0, &s2));
    check("lease begin 3", POL_OK, pol_stream_begin(p, POL_PROTO_TCP, "lease.example.com", now, 0, 0,
                                                    NULL, 0, &s3));
    check("first two get probe permits", 1, s1.probe == 1 && s2.probe == 1 && s1.attempts == 3 &&
                                               s2.attempts == 3);
    check("third has no permit (attempts 1)", 1, s3.probe == 0 && s3.attempts == 1);
    struct pol_accounting a;
    memset(&a, 0, sizeof a);
    pol_accounting(p, &a);
    check("three active leases counted", 3, (long)a.leases);
    pol_stream_end(p, &s1);
    pol_stream_end(p, &s1);
    memset(&a, 0, sizeof a);
    pol_accounting(p, &a);
    check("double end decrements once", 2, (long)a.leases);
    struct pol_stream s4;
    check("new stream after release", POL_OK, pol_stream_begin(p, POL_PROTO_TCP, "lease.example.com",
                                                                now + 1, 0, 0, NULL, 0, &s4));
    check("released permit reacquired", 1, s4.probe == 1 && s4.attempts == 3);
    pol_stream_end(p, &s2);
    pol_stream_end(p, &s3);
    pol_stream_end(p, &s4);
    memset(&a, 0, sizeof a);
    pol_accounting(p, &a);
    check("all leases released", 0, (long)a.leases);

    /* Clear keeps active lease counters; stale verdict is dropped. */
    struct pol_stream s5;
    check("lease before clear", POL_OK, pol_stream_begin(p, POL_PROTO_TCP, "clearlease.example.com",
                                                          now + 2, 0, 0, NULL, 0, &s5));
    struct pol_candidate_ref ref;
    check("lease candidate", 1, pol_stream_next(p, &s5, &ref, now + 2));
    uint32_t before_gen = pol_generation(p);
    uint32_t cg = 0;
    check("clear_begin", POL_OK, pol_clear_begin(p, &cg));
    check("clear bumped generation", 1, pol_generation(p) == before_gen + 1 && cg != 0);
    memset(&a, 0, sizeof a);
    pol_accounting(p, &a);
    check("clear keeps active lease counter", 1, (long)a.leases);
    struct pol_result win;
    dsy_ad1_result_win(&win, 3);
    check("stale verdict dropped", POL_STALE,
          pol_stream_verdict(p, &s5, &ref, &win, now + 3, (now + 3) * 1000u));
    pol_stream_end(p, &s5);
    pol_stream_end(p, &s5);
    memset(&a, 0, sizeof a);
    pol_accounting(p, &a);
    check("stale end idempotent", 0, (long)a.leases);
    check("clear left no entries", 0, (long)a.entries);
    pol_free(p);
}

int main(void) {
    test_differential();
    test_lease_idempotence();
    return unit_done("dsypolicyd1match");
}
