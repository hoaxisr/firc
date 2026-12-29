#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "unit.h"
#include "../src/desync/dsycat.h"
#include "../src/desync/dsyqgold.h"
#include "../src/desync/dsystrat.h"
#include "../src/desync/dsyplan.h"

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
    check("an unknown leads a lost none", 62, c.order[0]);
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
    dsycat_begin(&c, m, DSY_QUIC, "q.example.com", 0);
    check("quic order holds its catalogue", DSY_QCAT_MAX + 1, c.n);
    int over = 0;
    for (int i = 0; i < c.n; i++) over += c.order[i] > DSY_QCAT_MAX;
    check("no tcp id in the quic order", 0, over);
    int slot = -1;
    check("qnext none", 1, dsycat_qnext(&c, &slot));
    check("none slot", 0, slot);
    dsycat_verdict(&c, 1, 3, "ok", 100);
    check("qnext second", 1, dsycat_qnext(&c, &slot));
    check("second slot, the google decoy", 25, slot);
    c.tried = c.attempts;
    check("budget spent stops", 0, dsycat_qnext(&c, &slot));
    c.tried = 0;
    c.cur = c.n;
    check("catalogue exhausted stops", 0, dsycat_qnext(&c, &slot));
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
    check("n", 66, c.n);
    check("next 0", 1, dsycat_next(&c, &p));
    check("p0", 0, p.number);
    dsycat_verdict(&c, 0, 0, "reset", 1000);
    check("advanced", 1, c.cur);
    check("next 1", 1, dsycat_next(&c, &p));
    check("p1", 62, p.number);
    dsycat_verdict(&c, 1, 20, "ok", 1001);
    check("advanced twice", 2, c.cur);
    dsycat_end(&c);
    double sc = 0;
    check("peek id 62", 0, dsymem_peek(m, DSY_TCP, "v.example.com", 62, &sc, 0));
    check("won id above half", 1, sc > 0.5);
    check("peek id 0", 0, dsymem_peek(m, DSY_TCP, "v.example.com", 0, &sc, 0));
    check("lost id below half", 1, sc < 0.5);
    dsycat_begin(&c, m, DSY_TCP, "v.example.com", 0);
    check("won id ranks first", 62, c.order[0]);
    dsycat_end(&c);
    dsymem_free(m);
}

static void a_video_name_is_offered_what_opens_video_nodes(void) {
    struct dsy_mem *m = dsymem_new(0);
    struct dsy_cat c;
    struct dsy_profile p;
    dsycat_begin(&c, m, DSY_TCP, "rr1---sn-x.googlevideo.com", 0);
    check("video: every slot", 66, c.n);
    check("video: the zeros first", 64, c.order[0]);
    check("video: the warm-up second", 63, c.order[1]);
    check("video: the bare cut third", 65, c.order[2]);
    check("video: the plain hello fourth", 0, c.order[3]);
    check("video: it plays", 1, dsycat_next(&c, &p));
    check("video: the zeros play", 64, p.number);
    dsycat_verdict(&c, 0, 0, "reset", 1000);
    check("video: then the warm-up plays", 1, dsycat_next(&c, &p));
    check("video: its number", 63, p.number);
    check("video: it warms", 1, dsy_warms(&p));
    dsycat_end(&c);
    dsycat_begin(&c, m, DSY_TCP, "notgooglevideo.com", 0);
    check("other: the plain hello first", 0, c.order[0]);
    check("other: the urgent byte second", 62, c.order[1]);
    check("other: the warm-up last", 63, c.order[c.n - 1]);
    dsycat_end(&c);
    dsymem_free(m);
}

static int quic_probe_flows_to_close(struct dsy_mem *m, const char *sni, uint64_t now_s, int cap) {
    struct dsy_cat c;
    int slot;
    for (int flows = 1; flows <= cap; flows++) {
        dsycat_begin(&c, m, DSY_QUIC, sni, now_s);
        while (dsycat_qnext(&c, &slot)) {
            c.tried++;
            dsycat_verdict(&c, 0, 250, "silent", now_s);
        }
        dsycat_end(&c);
        if (dsymem_closed(m, sni, now_s)) return flows;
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

static void a_warm_up_gives_its_own_reason_for_a_network_error(void) {
    struct dsy_profile warm, plain;
    check("the warm-up", 0, dsystrat_tcp(dsystrat_find(DSY_TCP, "silver:18"), &warm));
    check("another one", 0, dsystrat_tcp(dsystrat_find(DSY_TCP, "silver:17"), &plain));
    check_str("its silence", "warm-up", dsycat_open_reason(&warm, ETIMEDOUT));
    check_str("its reset", "warm-up", dsycat_open_reason(&warm, ECONNRESET));
    check("its local error is no loss", 1, dsycat_open_reason(&warm, DSY_ENOTTL) == NULL);
    check_str("the silence of another one", "timeout", dsycat_open_reason(&plain, ETIMEDOUT));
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

static void put(const char *dir, const char *name, const char *text) {
    char path[256];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    FILE *f = fopen(path, "w");
    if (!f) return;
    fputs(text, f);
    fclose(f);
}

static int once_each(const uint8_t *order, int n, int top) {
    int seen[DSY_MEM_MAX] = {0};
    if (n != top + 1) return 0;
    for (int i = 0; i < n; i++) {
        if (order[i] > top || seen[order[i]]) return 0;
        seen[order[i]] = 1;
    }
    return 1;
}

static void user_slots_join_the_tcp_order_only(void) {
    char dir[] = "/tmp/dsycatXXXXXX";
    char cmd[300];
    if (!mkdtemp(dir)) {
        check("mkdtemp", 0, -1);
        return;
    }
    put(dir, "one", "--lua-desync=multisplit:pos=7");
    put(dir, "two", "--lua-desync=multisplit:pos=1,9");
    check("users: two loaded", 2, dsystrat_load_dir(dir));
    struct dsy_mem *m = dsymem_new(0);
    struct dsy_cat c;
    struct dsy_profile p;
    dsycat_begin(&c, m, DSY_TCP, "u.example.com", 0);
    check("users: the tcp order holds 0..67 once each", 1, once_each(c.order, c.n, 67));
    dsycat_end(&c);
    dsycat_begin(&c, m, DSY_QUIC, "u.example.com", 0);
    check("users: the quic order holds 0..25 once each", 1, once_each(c.order, c.n, 25));
    dsycat_end(&c);
    dsymem_record(m, DSY_TCP, "u.example.com", 67, 1, 10, "ok", 100);
    dsycat_begin(&c, m, DSY_TCP, "u.example.com", 100);
    check("users: a win on slot 67 ranks it first", 67, c.order[0]);
    check("users: slot 67 plays its profile", 1, dsycat_next(&c, &p));
    check_str("users: slot 67 cuts at 1 and 9", "1,9", p.stage[0].pos);
    dsycat_end(&c);
    snprintf(cmd, sizeof cmd, "%s/one", dir);
    unlink(cmd);
    check("users: a reload keeps one", 1, dsystrat_load_dir(dir));
    dsycat_begin(&c, m, DSY_TCP, "u.example.com", 100);
    int has67 = 0;
    for (int i = 0; i < c.n; i++) has67 += c.order[i] == 67;
    check("users: after the reload the order has no slot 67", 0, has67);
    check("users: after the reload the order holds 0..66 once each", 1, once_each(c.order, c.n, 66));
    dsycat_end(&c);
    uint8_t order[DSY_MEM_MAX];
    int n = dsymem_sweep(m, DSY_TCP, "u.example.com", DSY_MEM_MAX - 1, order, DSY_MEM_MAX, 100);
    has67 = 0;
    for (int i = 0; i < n; i++) has67 += order[i] == 67;
    check("users: after the reload the sweep has no slot 67", 0, has67);
    check("users: after the reload the sweep holds 0..66", 67, n);
    uint8_t id = 0;
    check("users: after the reload slot 67 is not learned", 0, dsymem_learned(m, DSY_TCP, "u.example.com", 100, &id));
    dsymem_free(m);
    dsystrat_load_dir(NULL);
    snprintf(cmd, sizeof cmd, "rm -rf '%s'", dir);
    if (system(cmd) != 0) check("cleanup", 0, -1);
}

static void losses_on_a_removed_user_slot_do_not_count(void) {
    char dir[] = "/tmp/dsycatXXXXXX";
    char cmd[300];
    if (!mkdtemp(dir)) {
        check("mkdtemp", 0, -1);
        return;
    }
    put(dir, "one", "--lua-desync=multisplit:pos=7");
    put(dir, "two", "--lua-desync=multisplit:pos=1,9");
    check("losses: two loaded", 2, dsystrat_load_dir(dir));
    struct dsy_mem *m = dsymem_new(0);
    dsymem_epoch_token(m, "wan1");
    for (int i = 0; i < 3; i++) dsymem_record(m, DSY_TCP, "l.example.com", 67, 0, 0, "reset", 100);
    dsymem_record(m, DSY_TCP, "l.example.com", 5, 0, 0, "reset", 100);
    struct dsy_top t[4];
    check("losses: one row before", 1, (long)dsymem_recent(m, t, 4, 100));
    check("losses: before the reload the most tried is 67", 67, t[0].id);
    check("losses: before the reload four losses", 4, (long)t[0].losses);
    snprintf(cmd, sizeof cmd, "%s/one", dir);
    unlink(cmd);
    check("losses: a reload keeps one", 1, dsystrat_load_dir(dir));
    check("losses: one row after", 1, (long)dsymem_recent(m, t, 4, 100));
    check("losses: after the reload the most tried is 5", 5, t[0].id);
    check("losses: after the reload only slot 5's loss counts", 1, (long)t[0].losses);
    dsymem_free(m);
    dsystrat_load_dir(NULL);
    snprintf(cmd, sizeof cmd, "rm -rf '%s'", dir);
    if (system(cmd) != 0) check("cleanup", 0, -1);
}

static void a_pin_plays_one_slot_and_records_nothing(void) {
    struct dsy_cat c;
    struct dsy_profile p, want;
    dsycat_pin(&c, DSY_TCP, "x.test", 7);
    check("pin holds no memory", 1, c.mem == NULL);
    check("pin holds no probe slot", 0, c.probe);
    check("pin plays", 1, dsycat_next(&c, &p));
    check("golden 7 exists", 0, dsystrat_tcp(7, &want));
    check("pin plays golden 7", 7, p.number);
    check("pin plays golden 7's stages", want.nstages, p.nstages);
    c.tried++;
    dsycat_verdict(&c, 0, 0, "rst", 100);
    check("pin has no second slot", 0, dsycat_next(&c, &p));
    dsycat_end(&c);
}

int main(void) {
    next_walks_ranked_order();
    none_is_recorded_and_competes();
    quic_walks_only_its_catalogue();
    no_slot_one_attempt();
    global_cap_denies();
    verdict_advances_and_feeds_memory();
    a_video_name_is_offered_what_opens_video_nodes();
    each_blocked_quic_host_closes_in_nine_flows();
    dial_reason_counts_only_network_errors();
    a_warm_up_gives_its_own_reason_for_a_network_error();
    front_moves_learned_id_first_keeps_rest_order();
    verdict_records_a_live_loser();
    user_slots_join_the_tcp_order_only();
    losses_on_a_removed_user_slot_do_not_count();
    a_pin_plays_one_slot_and_records_nothing();
    return unit_done("dsycatmatch");
}
