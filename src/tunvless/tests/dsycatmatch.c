#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <string.h>
#include "unit.h"
#include "../src/desync/dsycat.h"

static void next_walks_ranked_order(void) {
    struct dsy_mem *m = dsymem_new(0);
    dsymem_record(m, DSY_TCP, "a.example.com", 23, 1, 10, "ok", 100);
    struct dsy_cat c;
    struct dsy_profile p;
    dsycat_begin(&c, m, DSY_TCP, "a.example.com", 0);
    check("probe", 1, c.probe);
    check("attempts", DSYCAT_MAX_ATTEMPTS, c.attempts);
    check("fresh tried", 0, c.tried);
    check("first", 1, dsycat_next(&c, &p));
    check("first is 23", 23, p.number);
    check("next does not advance", 0, c.cur);
    check("again same", 1, dsycat_next(&c, &p));
    check("again is 23", 23, p.number);
    c.cur = 1;
    check("second", 1, dsycat_next(&c, &p));
    check("second is order[1]", c.order[1], p.number);
    c.cur = 5;
    check("cursor past attempts still yields with budget", 1, dsycat_next(&c, &p));
    c.tried = DSYCAT_MAX_ATTEMPTS;
    check("budget spent stops", 0, dsycat_next(&c, &p));
    c.tried = 0;
    c.cur = c.n;
    check("catalogue exhausted stops", 0, dsycat_next(&c, &p));
    dsycat_end(&c);
    dsymem_free(m);
}

static void none_is_recorded_and_competes(void) {
    struct dsy_mem *m = dsymem_new(0);
    struct dsy_cat c;
    struct dsy_profile p;
    for (int round = 0; round < 2; round++) {
        memset(&p, 0xff, sizeof p);
        dsycat_begin(&c, m, DSY_TCP, "w.example.com", 0);
        check("id 0 leads", 0, c.order[0]);
        check("next ok", 1, dsycat_next(&c, &p));
        check("none number", 0, p.number);
        check("none nstages", 0, p.nstages);
        dsycat_verdict(&c, 1, 0, "ok", 100);
        dsycat_end(&c);
    }
    double sc = 0;
    dsymem_peek(m, DSY_TCP, "w.example.com", 0, &sc, 100);
    check("two wins on none are kept", 1, fabs(sc - 3.0 / 4) < 1e-9);
    dsycat_begin(&c, m, DSY_TCP, "l.example.com", 0);
    dsycat_verdict(&c, 0, 0, "rst", 100);
    dsycat_end(&c);
    dsycat_begin(&c, m, DSY_TCP, "l.example.com", 0);
    check("an unknown leads a lost none", 1, c.order[0]);
    check("the lost none goes last", 0, c.order[c.n - 1]);
    dsycat_end(&c);
    dsymem_record(m, DSY_TCP, "w.example.com", 5, 1, 0, "ok", 100);
    dsycat_begin(&c, m, DSY_TCP, "w.example.com", 0);
    check("none first by score", 0, c.order[0]);
    check("the single win behind it", 5, c.order[1]);
    int zeros = 0;
    for (int i = 0; i < c.n; i++) zeros += c.order[i] == 0;
    check("id 0 once", 1, zeros);
    dsycat_end(&c);
    dsymem_free(m);
}

static void quic_walks_only_its_catalogue(void) {
    struct dsy_mem *m = dsymem_new(0);
    struct dsy_cat c;
    struct dsy_qprofile q, want;
    dsycat_begin(&c, m, DSY_QUIC, "q.example.com", 0);
    check("quic order holds its catalogue", DSY_QCAT_MAX + 1, c.n);
    int over = 0;
    for (int i = 0; i < c.n; i++) over += c.order[i] > DSY_QCAT_MAX;
    check("no tcp id in the quic order", 0, over);
    memset(&q, 0xff, sizeof q);
    check("qnext none", 1, dsycat_qnext(&c, &q));
    check("none id", 0, q.id);
    check("none fake", QF_NONE, q.fake);
    check("none repeats", 0, q.repeats);
    check("none resize", 0, q.resize);
    check("none split", 0, q.split[0]);
    check("none order", 0, q.order);
    dsycat_verdict(&c, 1, 3, "ok", 100);
    memset(&q, 0, sizeof q);
    check("qnext second", 1, dsycat_qnext(&c, &q));
    dsy_qgolden(c.order[1], &want);
    check("second is the catalogue row", 0, memcmp(&want, &q, sizeof q));
    check("second id", 1, q.id);
    c.tried = c.attempts;
    check("budget spent stops", 0, dsycat_qnext(&c, &q));
    c.tried = 0;
    c.cur = c.n;
    check("catalogue exhausted stops", 0, dsycat_qnext(&c, &q));
    dsycat_end(&c);
    double sc = 0;
    dsymem_peek(m, DSY_QUIC, "q.example.com", 0, &sc, 100);
    check("quic verdict lands under quic", 1, sc > 0.5);
    dsymem_peek(m, DSY_TCP, "q.example.com", 0, &sc, 100);
    check("not under tcp", 1, fabs(sc - 0.5) < 1e-9);
    dsycat_begin(&c, m, DSY_QUIC, "q.example.com", 0);
    check("quic probe slot held", 1, c.probe);
    struct dsy_cat d, e, f;
    dsycat_begin(&d, m, DSY_QUIC, "q.example.com", 0);
    dsycat_begin(&e, m, DSY_QUIC, "q.example.com", 0);
    check("quic slots run out", 0, e.probe);
    dsycat_begin(&f, m, DSY_TCP, "q.example.com", 0);
    check("tcp slots are apart", 1, f.probe);
    dsycat_end(&f);
    dsycat_end(&e);
    dsycat_end(&d);
    dsycat_end(&c);
    dsymem_free(m);
}

static void no_slot_one_attempt(void) {
    struct dsy_mem *m = dsymem_new(0);
    struct dsy_cat a, b, d;
    dsycat_begin(&a, m, DSY_TCP, "x.example.com", 0);
    check("holder probe", 1, a.probe);
    check("holder attempts", DSYCAT_MAX_ATTEMPTS, a.attempts);
    dsycat_begin(&b, m, DSY_TCP, "x.example.com", 0);
    check("second holder probe", 1, b.probe);
    dsycat_begin(&d, m, DSY_TCP, "x.example.com", 0);
    check("denied probe", 0, d.probe);
    check("denied attempts", 1, d.attempts);
    dsycat_end(&d);
    dsycat_end(&a);
    dsycat_begin(&d, m, DSY_TCP, "x.example.com", 0);
    check("slot freed", 1, d.probe);
    dsycat_end(&d);
    dsycat_end(&b);
    dsymem_free(m);
}

static void global_cap_denies(void) {
    struct dsy_mem *m = dsymem_new(0);
    struct dsy_cat held[DSYMEM_MAX_CONCURRENT * 16];
    char sni[64];
    int granted = 0;
    for (int i = 0; i < DSYMEM_MAX_CONCURRENT * 16; i++) {
        snprintf(sni, sizeof sni, "h%d.example.com", i / DSYMEM_MAX_CONCURRENT);
        dsycat_begin(&held[i], m, DSY_TCP, sni, 0);
        granted += held[i].probe;
    }
    check("all held granted", DSYMEM_MAX_CONCURRENT * 16, granted);
    struct dsy_cat f;
    dsycat_begin(&f, m, DSY_TCP, "fresh.example.org", 0);
    check("fresh denied", 0, f.probe);
    check("fresh attempts", 1, f.attempts);
    dsycat_end(&f);
    dsycat_end(&held[0]);
    dsycat_begin(&f, m, DSY_TCP, "fresh.example.org", 0);
    check("freed global slot", 1, f.probe);
    dsycat_end(&f);
    for (int i = 1; i < DSYMEM_MAX_CONCURRENT * 16; i++) dsycat_end(&held[i]);
    dsymem_free(m);
}

static void verdict_advances_and_feeds_memory(void) {
    struct dsy_mem *m = dsymem_new(0);
    struct dsy_cat c;
    struct dsy_profile p;
    dsycat_begin(&c, m, DSY_TCP, "v.example.com", 0);
    check("n", DSY_MEM_MAX, c.n);
    check("next 0", 1, dsycat_next(&c, &p));
    check("p0", 0, p.number);
    dsycat_verdict(&c, 0, 0, "reset", 1000);
    check("advanced", 1, c.cur);
    check("next 1", 1, dsycat_next(&c, &p));
    check("p1", 1, p.number);
    dsycat_verdict(&c, 1, 20, "ok", 1001);
    check("advanced twice", 2, c.cur);
    dsycat_end(&c);
    double sc = 0;
    check("peek id 1", 0, dsymem_peek(m, DSY_TCP, "v.example.com", 1, &sc, 0));
    check("won id above half", 1, sc > 0.5);
    check("peek id 0", 0, dsymem_peek(m, DSY_TCP, "v.example.com", 0, &sc, 0));
    check("lost id below half", 1, sc < 0.5);
    dsycat_begin(&c, m, DSY_TCP, "v.example.com", 0);
    check("won id ranks first", 1, c.order[0]);
    dsycat_end(&c);
    dsymem_free(m);
}

static int quic_probe_flows_to_close(struct dsy_mem *m, const char *sni, uint64_t now_s, int cap) {
    struct dsy_cat c;
    struct dsy_qprofile q;
    for (int flows = 1; flows <= cap; flows++) {
        dsycat_begin(&c, m, DSY_QUIC, sni, now_s);
        while (dsycat_qnext(&c, &q)) {
            c.tried++;
            dsycat_verdict(&c, 0, 250, "silent", now_s);
        }
        dsycat_end(&c);
        if (dsymem_closed(m, sni, DSY_QCAT_MAX, now_s)) return flows;
    }
    return -1;
}

static void each_blocked_quic_host_closes_in_nine_flows(void) {
    struct dsy_mem *m = dsymem_new(0);
    for (int i = 0; i < 2; i++) {
        dsymem_record(m, DSY_QUIC, "open-a.org", 0, 1, 40, "ok", 10);
        dsymem_record(m, DSY_QUIC, "open-b.org", 0, 1, 50, "ok", 10);
    }
    int bound = (DSY_QCAT_MAX + 1 + DSYCAT_MAX_ATTEMPTS - 1) / DSYCAT_MAX_ATTEMPTS;
    check("the bound is nine flows", 9, bound);
    char sni[64], what[96];
    for (int h = 1; h <= 5; h++) {
        snprintf(sni, sizeof sni, "blocked-%d.org", h);
        snprintf(what, sizeof what, "blocked host %d closes in %d flows", h, bound);
        check(what, bound, quic_probe_flows_to_close(m, sni, 20 + (uint64_t)h, 64));
    }
    dsymem_free(m);
}

static const char *reason_or_none(int err) {
    const char *r = dsycat_dial_reason(err);
    return r ? r : "none";
}

static void dial_reason_counts_only_network_errors(void) {
    check_str("timeout", "timeout", reason_or_none(ETIMEDOUT));
    check_str("refused", "connect", reason_or_none(ECONNREFUSED));
    check_str("host unreachable", "connect", reason_or_none(EHOSTUNREACH));
    check_str("net unreachable", "connect", reason_or_none(ENETUNREACH));
    check_str("reset", "connect", reason_or_none(ECONNRESET));
    check_str("mark refused", "none", reason_or_none(EPERM));
    check_str("no fd", "none", reason_or_none(EMFILE));
    check_str("no system fd", "none", reason_or_none(ENFILE));
    check_str("no buffers", "none", reason_or_none(ENOBUFS));
    check_str("no error", "none", reason_or_none(0));
    check_str("negative", "none", reason_or_none(-ETIMEDOUT));
}

static void front_moves_learned_id_first_keeps_rest_order(void) {
    struct dsy_cat c;
    memset(&c, 0, sizeof c);
    const uint8_t start[5] = { 4, 9, 2, 7, 5 };
    memcpy(c.order, start, sizeof start);
    c.n = 5;
    dsycat_front(&c, 7);
    const uint8_t mid[5] = { 7, 4, 9, 2, 5 };
    check_mem("a present id moves first", mid, c.order, sizeof mid);
    check("a present id keeps the count", 5, c.n);
    dsycat_front(&c, 7);
    check_mem("the first id stays put", mid, c.order, sizeof mid);
    dsycat_front(&c, 5);
    const uint8_t last[5] = { 5, 7, 4, 9, 2 };
    check_mem("the last id moves first", last, c.order, sizeof last);
    dsycat_front(&c, 11);
    const uint8_t added[6] = { 11, 5, 7, 4, 9, 2 };
    check_mem("an absent id is inserted first", added, c.order, sizeof added);
    check("an absent id grows the count", 6, c.n);
    for (int i = 0; i < DSY_MEM_MAX; i++) c.order[i] = (uint8_t)(i + 1);
    c.n = DSY_MEM_MAX;
    dsycat_front(&c, 0);
    check("full: the absent id goes first", 0, c.order[0]);
    check("full: the rest shifts by one", 1, c.order[1]);
    check("full: the one before last shifts last", DSY_MEM_MAX - 1, c.order[DSY_MEM_MAX - 1]);
    check("full: the count stays", DSY_MEM_MAX, c.n);
    check("the cursor is not moved", 0, c.cur);
}

static void verdict_records_a_live_loser(void) {
    struct dsy_mem *m = dsymem_new(0);
    for (int i = 0; i < 3; i++) dsymem_record_learn(m, DSY_TCP, "lv.example.com", 5, 1, 10, "ok", 100, 1);
    dsymem_record_learn(m, DSY_TCP, "lv.example.com", 9, 1, 10, "ok", 100, 1);
    uint8_t order[DSY_MEM_MAX];
    check("sweep: probe wins rank the stronger id first", 1,
          dsymem_sweep(m, DSY_TCP, "lv.example.com", DSY_MEM_MAX - 1, order, DSY_MEM_MAX, 100) > 1 && order[0] == 5);
    struct dsy_cat c;
    dsycat_begin(&c, m, DSY_TCP, "lv.example.com", 100);
    dsycat_front(&c, 9);
    dsycat_verdict(&c, 0, 0, "rst", 100);
    dsycat_end(&c);
    dsymem_sweep(m, DSY_TCP, "lv.example.com", DSY_MEM_MAX - 1, order, DSY_MEM_MAX, 100);
    check("sweep: a live loss of a won id leads the next sweep", 9, order[0]);
    check("sweep: the stronger id follows", 5, order[1]);
    dsymem_free(m);
}

static void pin_tcp_slots_are_single_attempt_without_memory(void) {
    for (int slot = 0; slot <= 45; slot++) {
        struct dsy_cat c;
        struct dsy_profile p, want;
        memset(&c, 0x55, sizeof c);
        dsycat_pin(&c, DSY_TCP, (uint8_t)slot);
        char what[96];
        snprintf(what, sizeof what, "tcp pin %d fields", slot);
        check(what, 1, c.mem == NULL && c.proto == DSY_TCP && c.n == 1 && c.cur == 0 && c.attempts == 1 &&
                         c.tried == 0 && c.probe == 0 && c.sni[0] == 0 && c.order[0] == slot);
        memset(&p, 0xff, sizeof p);
        int got = dsycat_next(&c, &p);
        check(what, 1, got);
        if (slot == 0) {
            struct dsy_profile zero;
            memset(&zero, 0, sizeof zero);
            check("tcp pin 0 next is a zeroed no-op profile", 0, memcmp(&p, &zero, sizeof p));
        } else {
            check("tcp pin golden row exists", 0, dsy_golden(slot, &want));
            check("tcp pin next is the pinned golden row", 0, memcmp(&p, &want, sizeof p));
        }
        check("tcp pin next does not advance", 0, c.cur);
        dsycat_verdict(&c, 1, 12, "ok", 100);
        check("tcp pin verdict advances once with no memory", 1, c.cur);
        check("tcp pin next after one attempt", 0, dsycat_next(&c, &p));
        dsycat_verdict(&c, 0, 0, "rst", 101);
        check("tcp pin verdict at the end is a no-op", 1, c.cur);
        dsycat_end(&c);
        check("tcp pin end is safe", 0, c.probe);
        dsycat_end(&c);
    }
}

static void pin_quic_slots_are_single_attempt_without_memory(void) {
    for (int slot = 0; slot <= 24; slot++) {
        struct dsy_cat c;
        struct dsy_qprofile q, want;
        memset(&c, 0x55, sizeof c);
        dsycat_pin(&c, DSY_QUIC, (uint8_t)slot);
        char what[96];
        snprintf(what, sizeof what, "quic pin %d fields", slot);
        check(what, 1, c.mem == NULL && c.proto == DSY_QUIC && c.n == 1 && c.cur == 0 && c.attempts == 1 &&
                         c.tried == 0 && c.probe == 0 && c.sni[0] == 0 && c.order[0] == slot);
        memset(&q, 0xff, sizeof q);
        check("quic pin next", 1, dsycat_qnext(&c, &q));
        if (slot == 0) {
            struct dsy_qprofile zero;
            memset(&zero, 0, sizeof zero);
            check("quic pin 0 next is a zeroed no-op profile", 0, memcmp(&q, &zero, sizeof q));
        } else {
            check("quic pin golden row exists", 0, dsy_qgolden(slot, &want));
            check("quic pin next is the pinned golden row", 0, memcmp(&q, &want, sizeof q));
        }
        dsycat_verdict(&c, 1, 3, "ok", 100);
        check("quic pin verdict advances once with no memory", 1, c.cur);
        check("quic pin next after one attempt", 0, dsycat_qnext(&c, &q));
        dsycat_verdict(&c, 0, 250, "silent", 101);
        check("quic pin verdict at the end is a no-op", 1, c.cur);
        dsycat_end(&c);
        check("quic pin end is safe", 0, c.probe);
        dsycat_end(&c);
    }
}

static void pin_end_and_verdict_tolerate_a_missing_memory(void) {
    struct dsy_cat c;
    struct dsy_profile p;
    memset(&c, 0, sizeof c);
    c.proto = DSY_TCP;
    c.n = 2;
    c.order[0] = 7;
    c.order[1] = 9;
    c.cur = 0;
    c.mem = NULL;
    c.probe = 1;
    dsycat_verdict(&c, 1, 5, "ok", 10);
    check("null-mem verdict advances a hand-built cursor", 1, c.cur);
    dsycat_verdict(&c, 0, 0, "rst", 11);
    check("null-mem verdict advances to the end", 2, c.cur);
    dsycat_verdict(&c, 0, 0, "rst", 12);
    check("null-mem verdict stops at the end", 2, c.cur);
    dsycat_end(&c);
    check("null-mem end clears a stray probe without touching memory", 0, c.probe);
    dsycat_end(&c);
    check("null-mem end is idempotent", 0, c.probe);
    dsycat_pin(&c, DSY_TCP, 0);
    check("pin 0 next still yields a no-op profile", 1, dsycat_next(&c, &p));
    check("pin 0 profile is empty", 0, p.number);
}

int main(void) {
    next_walks_ranked_order();
    none_is_recorded_and_competes();
    quic_walks_only_its_catalogue();
    no_slot_one_attempt();
    global_cap_denies();
    verdict_advances_and_feeds_memory();
    each_blocked_quic_host_closes_in_nine_flows();
    dial_reason_counts_only_network_errors();
    front_moves_learned_id_first_keeps_rest_order();
    verdict_records_a_live_loser();
    pin_tcp_slots_are_single_attempt_without_memory();
    pin_quic_slots_are_single_attempt_without_memory();
    pin_end_and_verdict_tolerate_a_missing_memory();
    return unit_done("dsycatmatch");
}
