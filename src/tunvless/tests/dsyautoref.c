/* Test-only reference oracle for the current Desync1 Auto decision policy.
 *
 * This executable drives the existing dsymem/dsycat learner-decision functions and the pure
 * dsylearn queue/backoff/token-bucket helpers through deterministic scenarios. It is deliberately
 * not production code: PR-6 can keep this binary/fixture as an independent oracle for ranking,
 * candidate order, attempt budgets, concurrency permits, fallback markers, learner scheduling and
 * epoch/clear behaviour while the shared policy is implemented.
 *
 *   dsyautoref --emit > tests/desync1-auto-ref.txt
 *   dsyautoref [tests/desync1-auto-ref.txt]
 *
 * The small decision glue for fallback (whether the caller would route to fallback or start a
 * race) records the same rules used in dsydial's dsy_choose/dsy_qchoose/dsy_after_loss; all
 * ordering, attempt, permit, verdict, memory and learner values themselves come from the current
 * implementation.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "unit.h"
#include "../src/desync/dsymem.h"
#include "../src/desync/dsycat.h"
#include "../src/desync/dsylearn.h"
#include "../src/desync/dsyqgold.h"

#define DEFAULT_FIXTURE "tests/desync1-auto-ref.txt"
#define FIXTURE_MAX (4u << 20)
#define TRACE_BASE UINT64_C(1760200000)

static const char *proto_name(enum dsy_proto p) { return p == DSY_QUIC ? "quic" : "tcp"; }

static void emit_order(FILE *out, const struct dsy_cat *c) {
    fputs(" order=", out);
    if (c->n == 0) fputc('-', out);
    for (int i = 0; i < c->n; i++) fprintf(out, "%s%u", i ? "," : "", (unsigned)c->order[i]);
}

static void emit_cat(FILE *out, const char *tag, const struct dsy_cat *c) {
    fprintf(out, "%s proto=%s probe=%d attempts=%d count=%d cur=%d tried=%d", tag,
            proto_name(c->proto), c->probe ? 1 : 0, c->attempts, c->n, c->cur, c->tried);
    emit_order(out, c);
    fputc('\n', out);
}

static void emit_permit(FILE *out, const char *tag, const struct dsy_cat *c) {
    fprintf(out, "%s proto=%s probe=%d attempts=%d\n", tag, proto_name(c->proto),
            c->probe ? 1 : 0, c->attempts);
}

static void emit_learned(FILE *out, struct dsy_mem *m, enum dsy_proto p, const char *host,
                         uint64_t now, const char *tag) {
    uint8_t id = 0;
    int learned = dsymem_learned(m, p, host, now, &id);
    fprintf(out, "%s proto=%s host=%s learned=%d winner=%u\n", tag, proto_name(p), host, learned,
            learned ? (unsigned)id : 0);
}

/* One race decision: candidate sequence and attempt budget are taken from dsycat. */
static void race_attempts(FILE *out, struct dsy_mem *m, const char *host, uint64_t now,
                          const int *wins, const uint32_t *latencies, const char *const *reasons,
                          int n_outcomes, const char *prefix) {
    struct dsy_cat c;
    struct dsy_profile p;
    dsycat_begin(&c, m, DSY_TCP, host, now);
    char tag[64];
    snprintf(tag, sizeof tag, "%s cat-start", prefix);
    emit_cat(out, tag, &c);
    for (int i = 0; i < n_outcomes; i++) {
        int got = dsycat_next(&c, &p);
        uint8_t candidate = c.cur < c.n ? c.order[c.cur] : 0xff;
        fprintf(out, "%s attempt=%d next=%d candidate=%u profile=%d cur=%d tried=%d\n", prefix,
                i + 1, got, (unsigned)candidate, got ? p.number : -1, c.cur, c.tried);
        if (!got) break;
        c.tried++;
        dsycat_verdict(&c, wins[i], latencies[i], reasons[i], now + (uint64_t)i + 1);
        fprintf(out, "%s verdict=%d success=%d reason=%s latency_ms=%" PRIu32
                     " cur=%d tried=%d\n",
                prefix, i + 1, wins[i], reasons[i], latencies[i], c.cur, c.tried);
    }
    int more = dsycat_next(&c, &p);
    fprintf(out, "%s stop next=%d cur=%d tried=%d\n", prefix, more, c.cur, c.tried);
    dsycat_end(&c);
}

static void scenario_tcp_race(FILE *out) {
    struct dsy_mem *m = dsymem_new(0);
    dsymem_epoch_token(m, "wan1");
    uint64_t t = TRACE_BASE;
    fputs("scenario tcp-race begin\n", out);

    emit_learned(out, m, DSY_TCP, "alpha.example.com", t, "flow alpha fallback=down");
    static const int wins_a[] = {0, 0, 1};
    static const uint32_t lat_a[] = {0, 0, 25};
    static const char *const why_a[] = {"timeout", "reset", "ok"};
    race_attempts(out, m, "alpha.example.com", t, wins_a, lat_a, why_a, 3, "alpha");
    emit_learned(out, m, DSY_TCP, "alpha.example.com", t + 10, "memory alpha after-race");

    emit_learned(out, m, DSY_TCP, "beta.example.com", t + 20, "flow beta fallback=down");
    static const int wins_b[] = {0, 0, 0};
    static const uint32_t lat_b[] = {0, 0, 0};
    static const char *const why_b[] = {"timeout", "reset", "silent"};
    race_attempts(out, m, "beta.example.com", t + 20, wins_b, lat_b, why_b, 3, "beta");
    emit_learned(out, m, DSY_TCP, "beta.example.com", t + 30, "memory beta after-race");

    /* Learned winner: front + one extra attempt, then a fallback transition on its loss. */
    uint8_t winner = 0;
    int learned = dsymem_learned(m, DSY_TCP, "alpha.example.com", t + 40, &winner);
    fprintf(out, "flow alpha-learned fallback=up learned=%d winner=%u\n", learned,
            learned ? (unsigned)winner : 0);
    struct dsy_cat c;
    struct dsy_profile p;
    dsycat_begin(&c, m, DSY_TCP, "alpha.example.com", t + 40);
    emit_cat(out, "alpha-learned cat-start", &c);
    if (learned) {
        dsycat_front(&c, winner);
        c.attempts++;
    }
    emit_cat(out, "alpha-learned after-front", &c);
    int got = dsycat_next(&c, &p);
    fprintf(out, "alpha-learned attempt=1 next=%d candidate=%u profile=%d\n", got,
            c.cur < c.n ? (unsigned)c.order[c.cur] : 0xffu, got ? p.number : -1);
    if (got) c.tried++;
    dsycat_verdict(&c, 0, 500, "reset", t + 41);
    fprintf(out, "alpha-learned queued-next=%d cur=%d tried=%d fallback-up=%d route=fallback\n",
            dsycat_next(&c, &p), c.cur, c.tried, 1);
    dsycat_end(&c);
    emit_learned(out, m, DSY_TCP, "alpha.example.com", t + 50,
                 "memory alpha after-learned-loss");

    /* No learned winner while fallback is up: no race begins; learner would be queued. */
    emit_learned(out, m, DSY_TCP, "gamma.example.com", t + 60,
                 "flow gamma fallback=up no-race");
    dsymem_free(m);
    fputs("scenario tcp-race end\n", out);
}

static void scenario_quic(FILE *out) {
    struct dsy_mem *m = dsymem_new(0);
    dsymem_epoch_token(m, "wan1");
    const char *host = "quic.example.com";
    fputs("scenario quic begin\n", out);
    emit_learned(out, m, DSY_QUIC, host, TRACE_BASE + 100, "flow quic fallback=down");
    int closed_flow = -1;
    for (int flow = 1; flow <= 12; flow++) {
        uint64_t now = TRACE_BASE + 100 + (uint64_t)flow * 10;
        struct dsy_cat c;
        struct dsy_qprofile q;
        dsycat_begin(&c, m, DSY_QUIC, host, now);
        char prefix[32];
        snprintf(prefix, sizeof prefix, "quic flow=%d", flow);
        char tag[64];
        snprintf(tag, sizeof tag, "%s cat-start", prefix);
        if (flow == 1) emit_cat(out, tag, &c);
        int attempt = 0, got;
        while ((got = dsycat_qnext(&c, &q)) != 0) {
            attempt++;
            fprintf(out, "%s attempt=%d next=%d candidate=%u id=%u cur=%d tried=%d\n", prefix,
                    attempt, got, c.cur < c.n ? (unsigned)c.order[c.cur] : 255u, (unsigned)q.id,
                    c.cur, c.tried);
            c.tried++;
            dsycat_verdict(&c, 0, 250, "silent", now);
        }
        int closed = dsymem_closed(m, host, DSY_QCAT_MAX, now);
        fprintf(out, "%s stop tried=%d cur=%d attempts=%d closed=%d\n", prefix, c.tried, c.cur,
                c.attempts, closed);
        if (flow == 1) {
            uint8_t first[8];
            for (int i = 0; i < 8; i++) first[i] = i < c.n ? c.order[i] : 0xff;
            fprintf(out, "quic flow=1 initial-order-prefix=");
            for (int i = 0; i < 8; i++) fprintf(out, "%s%u", i ? "," : "", (unsigned)first[i]);
            fputc('\n', out);
        }
        dsycat_end(&c);
        if (closed) {
            closed_flow = flow;
            break;
        }
    }
    fprintf(out, "quic closed-after-flows=%d\n", closed_flow);

    struct dsy_mem *mw = dsymem_new(0);
    dsymem_epoch_token(mw, "wan1");
    dsymem_record(mw, DSY_QUIC, "quic-winner.example.com", 7, 1, 0, "ok", TRACE_BASE + 300);
    emit_learned(out, mw, DSY_QUIC, "quic-winner.example.com", TRACE_BASE + 301,
                 "flow quic-winner fallback=down");
    struct dsy_cat c;
    struct dsy_qprofile q;
    dsycat_begin(&c, mw, DSY_QUIC, "quic-winner.example.com", TRACE_BASE + 301);
    emit_cat(out, "quic-winner cat-start", &c);
    dsycat_front(&c, 7);
    c.attempts++;
    emit_cat(out, "quic-winner after-front", &c);
    int got = dsycat_qnext(&c, &q);
    fprintf(out, "quic-winner attempt=1 next=%d candidate=%u id=%u\n", got, (unsigned)c.order[0],
            (unsigned)q.id);
    if (got) c.tried++;
    dsycat_verdict(&c, 1, 40, "ok", TRACE_BASE + 302);
    fprintf(out, "quic-winner after-win next=%d cur=%d tried=%d\n", dsycat_qnext(&c, &q), c.cur, c.tried);
    dsycat_end(&c);
    emit_learned(out, mw, DSY_QUIC, "quic-winner.example.com", TRACE_BASE + 303,
                 "memory quic-winner after-win");
    dsymem_free(mw);

    struct dsy_mem *mf = dsymem_new(0);
    dsymem_epoch_token(mf, "wan1");
    dsymem_fb_silent(mf, "silent.example.com", TRACE_BASE + 400);
    fprintf(out, "fallback-silent before flag=%d closed-quic=%d learned-tcp=%d\n",
            dsymem_fb_silent_on(mf, "silent.example.com"),
            dsymem_closed(mf, "silent.example.com", DSY_QCAT_MAX, TRACE_BASE + 400),
            dsymem_learned(mf, DSY_TCP, "silent.example.com", TRACE_BASE + 400, &(uint8_t){0}));
    dsymem_fb_silent_reset(mf);
    fprintf(out, "fallback-silent after flag=%d closed-quic=%d\n",
            dsymem_fb_silent_on(mf, "silent.example.com"),
            dsymem_closed(mf, "silent.example.com", DSY_QCAT_MAX, TRACE_BASE + 400));
    dsymem_free(mf);

    dsymem_free(m);
    fputs("scenario quic end\n", out);
}

static void scenario_permits(FILE *out) {
    struct dsy_mem *m = dsymem_new(0);
    dsymem_epoch_token(m, "wan1");
    fputs("scenario permits begin\n", out);
    struct dsy_cat a, b, c, d, e;
    dsycat_begin(&a, m, DSY_TCP, "same.example.com", TRACE_BASE + 500);
    dsycat_begin(&b, m, DSY_TCP, "same.example.com", TRACE_BASE + 500);
    dsycat_begin(&c, m, DSY_TCP, "same.example.com", TRACE_BASE + 500);
    dsycat_begin(&d, m, DSY_TCP, "other.example.com", TRACE_BASE + 500);
    emit_permit(out, "permit local a", &a);
    emit_permit(out, "permit local b", &b);
    emit_permit(out, "permit local c-denied", &c);
    emit_permit(out, "permit local d-other-host", &d);
    dsycat_end(&a);
    dsycat_begin(&e, m, DSY_TCP, "same.example.com", TRACE_BASE + 500);
    emit_permit(out, "permit local e-after-release", &e);
    dsycat_end(&b);
    dsycat_end(&c);
    dsycat_end(&d);
    dsycat_end(&e);

    struct dsy_cat held[DSYMEM_MAX_CONCURRENT * 16];
    int granted = 0;
    char name[64];
    for (int i = 0; i < DSYMEM_MAX_CONCURRENT * 16; i++) {
        snprintf(name, sizeof name, "g%02d.example.com", i / DSYMEM_MAX_CONCURRENT);
        dsycat_begin(&held[i], m, DSY_TCP, name, TRACE_BASE + 600);
        granted += held[i].probe;
    }
    struct dsy_cat x, y;
    dsycat_begin(&x, m, DSY_TCP, "outside.example.com", TRACE_BASE + 600);
    fprintf(out, "permit global holders=%d granted=%d\n", DSYMEM_MAX_CONCURRENT * 16, granted);
    emit_permit(out, "permit global x-denied", &x);
    dsycat_end(&held[0]);
    dsycat_begin(&y, m, DSY_TCP, "outside.example.com", TRACE_BASE + 600);
    emit_permit(out, "permit global y-after-release", &y);
    for (int i = 1; i < DSYMEM_MAX_CONCURRENT * 16; i++) dsycat_end(&held[i]);
    dsycat_end(&x);
    dsycat_end(&y);
    dsymem_free(m);
    fputs("scenario permits end\n", out);
}

static struct dsyl_job job_of(uint8_t proto, const char *name) {
    struct dsyl_job j;
    memset(&j, 0, sizeof j);
    j.proto = proto;
    snprintf(j.name, sizeof j.name, "%s", name);
    j.port = 443;
    return j;
}

static void scenario_learner(FILE *out) {
    fputs("scenario learner begin\n", out);
    struct dsyl_bucket b;
    dsyl_bucket_init(&b, 0);
    fprintf(out, "learner bucket t0:");
    for (int i = 0; i < 10; i++) fprintf(out, " %" PRIu64, dsyl_bucket_take(&b, 0));
    fprintf(out, "\nlearner bucket t1000:");
    for (int i = 0; i < 5; i++) fprintf(out, " %" PRIu64, dsyl_bucket_take(&b, 1000));
    uint64_t wait1100 = dsyl_bucket_take(&b, 1100);
    uint64_t wait1250 = dsyl_bucket_take(&b, 1250);
    fprintf(out, "\nlearner bucket t1100=%" PRIu64 " t1250=%" PRIu64 "\n", wait1100, wait1250);

    static struct dsyl_queue q;
    memset(&q, 0, sizeof q);
    struct dsyl_job a = job_of(DSY_TCP, "a.test"), aq = job_of(DSY_QUIC, "a.test");
    struct dsyl_job bj = job_of(DSY_TCP, "b.test");
    int push1 = dsyl_queue_push(&q, &a);
    int push2 = dsyl_queue_push(&q, &a);
    int push3 = dsyl_queue_push(&q, &aq);
    int push4 = dsyl_queue_push(&q, &bj);
    fprintf(out, "learner queue push=%d,%d,%d,%d n=%d\n", push1, push2, push3, push4, q.n);
    static struct dsyl_queue full;
    memset(&full, 0, sizeof full);
    int accepted = 0;
    char nbuf[32];
    for (int i = 0; i < DSYL_JOBS; i++) {
        snprintf(nbuf, sizeof nbuf, "q%02d.test", i);
        struct dsyl_job j = job_of(DSY_TCP, nbuf);
        accepted += dsyl_queue_push(&full, &j) == 1;
    }
    struct dsyl_job extra = job_of(DSY_TCP, "extra.test");
    struct dsyl_job dup = job_of(DSY_TCP, "q03.test");
    int full_extra = dsyl_queue_push(&full, &extra);
    int full_dup = dsyl_queue_push(&full, &dup);
    fprintf(out, "learner queue full accepted=%d n=%d extra=%d duplicate=%d\n", accepted, full.n,
            full_extra, full_dup);

    struct dsyl_backoff bo;
    dsyl_backoff_reset(&bo);
    uint64_t until = 0;
    fprintf(out, "learner backoff d:");
    for (int i = 0; i < 6; i++) {
        dsyl_backoff_fail(&bo, DSY_TCP, "d.test", 1000);
        int before = dsyl_backoff_blocked(&bo, DSY_TCP, "d.test", until ? until - 1 : 1000, &until);
        int at = dsyl_backoff_blocked(&bo, DSY_TCP, "d.test", until, &until);
        fprintf(out, " %" PRIu64 "/%d/%d", until - 1000, before, at);
    }
    fputc('\n', out);
    dsyl_backoff_forget(&bo, DSY_TCP, "d.test");
    fprintf(out, "learner backoff forgotten=%d\n",
            dsyl_backoff_blocked(&bo, DSY_TCP, "d.test", 0, &until));

    struct dsyl_backoff sep;
    dsyl_backoff_reset(&sep);
    dsyl_backoff_fail(&sep, DSY_TCP, "f.test", 0);
    dsyl_backoff_fail(&sep, DSY_TCP, "o.test", 0);
    dsyl_backoff_fail(&sep, DSY_QUIC, "f.test", 0);
    dsyl_backoff_forget(&sep, DSY_TCP, "f.test");
    fprintf(out, "learner backoff split tcp_f=%d tcp_o=%d quic_f=%d\n",
            dsyl_backoff_blocked(&sep, DSY_TCP, "f.test", 1, &until),
            dsyl_backoff_blocked(&sep, DSY_TCP, "o.test", 1, &until),
            dsyl_backoff_blocked(&sep, DSY_QUIC, "f.test", 1, &until));
    fputs("scenario learner end\n", out);
}

static void scenario_epoch_clear(FILE *out) {
    struct dsy_mem *m = dsymem_new(0);
    dsymem_epoch_token(m, "wan1");
    dsymem_record(m, DSY_TCP, "alpha.example.com", 1, 1, 20, "ok", TRACE_BASE + 700);
    dsymem_record(m, DSY_TCP, "alpha.example.com", 6, 0, 0, "reset", TRACE_BASE + 701);
    dsymem_record(m, DSY_QUIC, "alpha.example.com", 8, 1, 0, "ok", TRACE_BASE + 702);
    fputs("scenario epoch-clear begin\n", out);
    emit_learned(out, m, DSY_TCP, "alpha.example.com", TRACE_BASE + 710, "epoch initial-tcp");
    emit_learned(out, m, DSY_QUIC, "alpha.example.com", TRACE_BASE + 710, "epoch initial-quic");
    int bumped = dsylearn_epoch(m, "wan2");
    fprintf(out, "epoch change wan2 bumped=%d\n", bumped);
    emit_learned(out, m, DSY_TCP, "alpha.example.com", TRACE_BASE + 710, "epoch wan2-tcp");
    bumped = dsylearn_epoch(m, "wan2");
    fprintf(out, "epoch same wan2 bumped=%d\n", bumped);
    bumped = dsylearn_epoch(m, "wan1");
    fprintf(out, "epoch change wan1 bumped=%d\n", bumped);
    emit_learned(out, m, DSY_TCP, "alpha.example.com", TRACE_BASE + 710, "epoch wan1-restored-tcp");
    struct dsy_cat c;
    dsycat_begin(&c, m, DSY_TCP, "alpha.example.com", TRACE_BASE + 710);
    emit_cat(out, "epoch restored order", &c);
    dsycat_end(&c);
    dsylearn_clear(m);
    emit_learned(out, m, DSY_TCP, "alpha.example.com", TRACE_BASE + 720, "clear-tcp");
    emit_learned(out, m, DSY_QUIC, "alpha.example.com", TRACE_BASE + 720, "clear-quic");
    dsycat_begin(&c, m, DSY_TCP, "alpha.example.com", TRACE_BASE + 720);
    emit_cat(out, "clear order", &c);
    dsycat_end(&c);
    fputs("scenario epoch-clear end\n", out);
    dsymem_free(m);
}

static int emit_all(FILE *out) {
    fputs("# firc desync1 auto reference trace v1\n", out);
    fputs("# test-only oracle: calls existing dsymem/dsycat/dsylearn decision helpers\n", out);
    scenario_tcp_race(out);
    scenario_quic(out);
    scenario_permits(out);
    scenario_learner(out);
    scenario_epoch_clear(out);
    return ferror(out) ? -1 : 0;
}

static unsigned char *read_all(FILE *f, size_t *len_out) {
    if (fseek(f, 0, SEEK_END) != 0) return NULL;
    long end = ftell(f);
    if (end < 0 || (unsigned long)end > FIXTURE_MAX || fseek(f, 0, SEEK_SET) != 0) return NULL;
    unsigned char *buf = malloc((size_t)end + 1);
    if (buf == NULL) return NULL;
    size_t n = fread(buf, 1, (size_t)end, f);
    if (n != (size_t)end || ferror(f)) {
        free(buf);
        return NULL;
    }
    buf[n] = 0;
    *len_out = n;
    return buf;
}

static unsigned char *read_fixture(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (f == NULL) return NULL;
    unsigned char *buf = read_all(f, len);
    fclose(f);
    return buf;
}

static void report_mismatch(const unsigned char *want, size_t want_n, const unsigned char *got,
                            size_t got_n) {
    size_t at = 0, line = 1;
    while (at < want_n && at < got_n && want[at] == got[at]) {
        if (want[at] == '\n') line++;
        at++;
    }
    printf("     first difference at byte %zu, line %zu (want %zu bytes, got %zu)\n", at, line,
           want_n, got_n);
    size_t wl = at, gl = at, we = at, ge = at;
    while (wl > 0 && want[wl - 1] != '\n') wl--;
    while (gl > 0 && got[gl - 1] != '\n') gl--;
    while (we < want_n && want[we] != '\n') we++;
    while (ge < got_n && got[ge] != '\n') ge++;
    printf("     want: %.*s\n", (int)(we - wl), (const char *)want + wl);
    printf("     got:  %.*s\n", (int)(ge - gl), (const char *)got + gl);
}

int main(int argc, char **argv) {
    FILE *mem = tmpfile();
    if (mem == NULL) {
        fprintf(stderr, "dsyautoref: tmpfile failed: %s\n", strerror(errno));
        return 2;
    }
    if (emit_all(mem) != 0 || fflush(mem) != 0) {
        fprintf(stderr, "dsyautoref: cannot emit reference\n");
        fclose(mem);
        return 2;
    }
    size_t got_n = 0;
    unsigned char *got = read_all(mem, &got_n);
    fclose(mem);
    if (got == NULL) {
        fprintf(stderr, "dsyautoref: cannot read reference\n");
        return 2;
    }

    if (argc == 2 && strcmp(argv[1], "--emit") == 0) {
        int rc = fwrite(got, 1, got_n, stdout) == got_n && fflush(stdout) == 0 ? 0 : 1;
        free(got);
        return rc;
    }
    if (argc > 2) {
        fprintf(stderr, "usage: dsyautoref [%s] | --emit\n", DEFAULT_FIXTURE);
        free(got);
        return 2;
    }
    const char *path = argc == 2 ? argv[1] : DEFAULT_FIXTURE;
    size_t want_n = 0;
    unsigned char *want = read_fixture(path, &want_n);
    if (want == NULL) {
        fprintf(stderr, "dsyautoref: cannot read fixture %s: %s\n", path, strerror(errno));
        free(got);
        return 2;
    }
    check("auto reference trace matches frozen fixture", 1,
          want_n == got_n && memcmp(want, got, want_n) == 0);
    if (want_n != got_n || memcmp(want, got, want_n) != 0)
        report_mismatch(want, want_n, got, got_n);
    free(want);
    free(got);
    return unit_done("dsyautoref");
}
