/* Frozen reference for the built-in Desync1 strategies and their plans.
 *
 * This is a test-only capture of the current tables: it is not a second copy used by fir. The
 * fixture records parsed fields for all 45 TCP and 24 QUIC profiles and the plan produced for each
 * TCP profile from the fixed dsy-hello fixture. PR-0 adds it so later work on the shared policy
 * and Desync2 cannot change Desync1 silently.
 *
 *   dsybaseline --emit > tests/desync1-baseline.txt
 *   dsybaseline [tests/desync1-baseline.txt]
 *
 * Host randomness is deterministic: the linker does not include osrand.c, so the test's
 * os_rand_seed() below satisfies the reference from dsyblob/dsyplan.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "unit.h"
#include "dsy-hello.h"
#include "../src/desync/dsyhello.h"
#include "../src/desync/dsyblob.h"
#include "../src/desync/dsygolden.h"
#include "../src/desync/dsyplan.h"
#include "../src/desync/dsyqgold.h"

#define DEFAULT_FIXTURE "tests/desync1-baseline.txt"
#define FIXTURE_MAX (4u << 20)
#define PLAN_INPUT_LEN ((int)sizeof dsy_hello_rutracker)

static uint64_t rng_state;

static void rng_reset(void) {
    rng_state = UINT64_C(0x9e3779b97f4a7c15);
}

int os_rand_seed(unsigned char *out, unsigned int n) {
    for (unsigned int i = 0; i < n; i++) {
        rng_state ^= rng_state >> 12;
        rng_state ^= rng_state << 25;
        rng_state ^= rng_state >> 27;
        out[i] = (unsigned char)((rng_state * UINT64_C(0x2545f4914f6cdd1d)) >> 56);
    }
    return 0;
}

static uint64_t fnv1a(uint64_t h, const void *data, size_t n) {
    const unsigned char *p = data;
    for (size_t i = 0; i < n; i++) {
        h ^= p[i];
        h *= UINT64_C(1099511628211);
    }
    return h;
}

static uint64_t payload_hash(const struct dsy_plan *pl, const struct dsy_pkt *pkt) {
    uint64_t h = UINT64_C(14695981039346656037);
    if (pkt->data <= sizeof pl->buf && pkt->len <= sizeof pl->buf - pkt->data)
        h = fnv1a(h, pl->buf + pkt->data, pkt->len);
    else
        h = fnv1a(h, "invalid", 7);
    return h;
}

static void emit_tcp(FILE *out, int number, struct dsy_profile *p) {
    fprintf(out, "profile\ttcp\t%d\tfamily=%u\tnstages=%u\n", number, (unsigned)p->family,
            (unsigned)p->nstages);
    for (int i = 0; i < 2; i++) {
        const struct dsy_stage *s = &p->stage[i];
        if (i >= p->nstages) {
            fprintf(out, "stage\t%d\tunused\n", i);
            continue;
        }
        fprintf(out,
                "stage\t%d\tkind=%d\tblob=%s\tsni=%s\tpos=%s\thost=%s\ttcp_seq=%" PRId32
                "\ttcp_ts=%" PRId32 "\ttcp_md5=%u\tnodrop=%u\tseqovl=%u\trepeats=%u\n",
                i, (int)s->kind, s->blob, s->sni, s->pos, s->host, s->tcp_seq, s->tcp_ts,
                (unsigned)s->tcp_md5, (unsigned)s->nodrop, (unsigned)s->seqovl,
                (unsigned)s->repeats);
    }
}

static int emit_plan(FILE *out, int number, const struct dsy_profile *p) {
    struct dsy_hello h;
    struct dsy_plan pl;
    memset(&pl, 0, sizeof pl);
    rng_reset();
    int rc = dsy_hello_parse(dsy_hello_rutracker, PLAN_INPUT_LEN, &h);
    if (rc != 1) {
        fprintf(out, "plan\ttcp\t%d\tfixture_error=%d\n", number, rc);
        return -1;
    }
    rc = dsy_plan_build(&h, p, &pl);
    fprintf(out, "plan\ttcp\t%d\trc=%d\tn=%d\tused=%zu\tbytes=%016" PRIx64 "\n", number, rc,
            rc == 0 ? pl.n : 0, rc == 0 ? pl.used : (size_t)0,
            rc == 0 ? fnv1a(UINT64_C(14695981039346656037), pl.buf, pl.used) : UINT64_C(0));
    if (rc != 0) return rc;
    for (int i = 0; i < pl.n; i++) {
        const struct dsy_pkt *pkt = &pl.pkt[i];
        fprintf(out,
                "packet\t%d\toff=%" PRIu32 "\tlen=%u\tdata=%u\tfake=%u\tseq=%" PRId32
                "\tts=%" PRId32 "\tmd5=%u\tpayload=%016" PRIx64 "\n",
                i, pkt->off, (unsigned)pkt->len, (unsigned)pkt->data, (unsigned)pkt->fake,
                pkt->seq_delta, pkt->ts_delta, (unsigned)pkt->md5, payload_hash(&pl, pkt));
    }
    return 0;
}

static void emit_quic(FILE *out, int number, const struct dsy_qprofile *q) {
    fprintf(out,
            "profile\tquic\t%d\tid=%u\tfake=%d\tfake_ttl=%u\trepeats=%u\tout_range=%u\tresize=%u"
            "\tsplit=%s\torder=%u\n",
            number, (unsigned)q->id, (int)q->fake, (unsigned)q->fake_ttl, (unsigned)q->repeats,
            (unsigned)q->out_range, (unsigned)q->resize, q->split, (unsigned)q->order);
}

struct emit_counts {
    int tcp;
    int quic;
    int plans_ok;
};

static int emit_all(FILE *out, struct emit_counts *counts) {
    memset(counts, 0, sizeof *counts);
    fputs("# firc desync1 baseline fixture v1\n", out);
    fputs("# fixed input: dsy-hello.h dsy_hello_rutracker (255 bytes); deterministic os_rand_seed\n",
          out);
    for (int n = 1; n <= 45; n++) {
        struct dsy_profile p;
        memset(&p, 0, sizeof p);
        if (dsy_golden(n, &p) != 0) {
            fprintf(stderr, "dsy_golden(%d) failed\n", n);
            return -1;
        }
        emit_tcp(out, n, &p);
        counts->tcp++;
        if (emit_plan(out, n, &p) == 0) counts->plans_ok++;
    }
    for (int n = 1; n <= DSY_QCAT_MAX; n++) {
        struct dsy_qprofile q;
        memset(&q, 0, sizeof q);
        if (dsy_qgolden(n, &q) != 0) {
            fprintf(stderr, "dsy_qgolden(%d) failed\n", n);
            return -1;
        }
        emit_quic(out, n, &q);
        counts->quic++;
    }
    return ferror(out) ? -1 : 0;
}

static unsigned char *read_all(FILE *f, size_t *len_out) {
    if (fseek(f, 0, SEEK_END) != 0) return NULL;
    long end = ftell(f);
    if (end < 0 || (unsigned long)end > FIXTURE_MAX) return NULL;
    if (fseek(f, 0, SEEK_SET) != 0) return NULL;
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

static int read_fixture(const char *path, unsigned char **buf, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (f == NULL) return -1;
    *buf = read_all(f, len);
    fclose(f);
    return *buf != NULL ? 0 : -1;
}

static void report_mismatch(const unsigned char *want, size_t want_n, const unsigned char *got,
                            size_t got_n) {
    size_t line = 1, at = 0;
    while (at < want_n && at < got_n && want[at] == got[at]) {
        if (want[at] == '\n') line++;
        at++;
    }
    printf("     first difference at byte %zu, line %zu (want %zu bytes, got %zu)\n", at, line,
           want_n, got_n);
    size_t wl = at, gl = at;
    while (wl > 0 && want[wl - 1] != '\n') wl--;
    while (gl > 0 && got[gl - 1] != '\n') gl--;
    size_t we = at, ge = at;
    while (we < want_n && want[we] != '\n') we++;
    while (ge < got_n && got[ge] != '\n') ge++;
    printf("     want: %.*s\n", (int)(we - wl), (const char *)want + wl);
    printf("     got:  %.*s\n", (int)(ge - gl), (const char *)got + gl);
}

int main(int argc, char **argv) {
    FILE *mem = tmpfile();
    if (mem == NULL) {
        fprintf(stderr, "dsybaseline: tmpfile failed: %s\n", strerror(errno));
        return 2;
    }
    struct emit_counts counts;
    if (emit_all(mem, &counts) != 0 || fflush(mem) != 0) {
        fprintf(stderr, "dsybaseline: cannot emit reference\n");
        fclose(mem);
        return 2;
    }
    size_t got_n = 0;
    unsigned char *got = read_all(mem, &got_n);
    fclose(mem);
    if (got == NULL) {
        fprintf(stderr, "dsybaseline: cannot read reference\n");
        return 2;
    }

    if (argc == 2 && strcmp(argv[1], "--emit") == 0) {
        int rc = fwrite(got, 1, got_n, stdout) == got_n && fflush(stdout) == 0 ? 0 : 1;
        free(got);
        return rc;
    }

    const char *path = argc > 1 ? argv[1] : DEFAULT_FIXTURE;
    unsigned char *want = NULL;
    size_t want_n = 0;
    if (read_fixture(path, &want, &want_n) != 0) {
        fprintf(stderr, "dsybaseline: cannot read fixture %s: %s\n", path, strerror(errno));
        free(got);
        return 2;
    }

    check("45 built-in TCP profiles emitted", 45, counts.tcp);
    check("24 built-in QUIC profiles emitted", 24, counts.quic);
    check("all built-in TCP plans build", 45, counts.plans_ok);
    check("baseline text matches frozen fixture", 1, want_n == got_n && memcmp(want, got, want_n) == 0);
    if (want_n != got_n || memcmp(want, got, want_n) != 0)
        report_mismatch(want, want_n, got, got_n);
    free(want);
    free(got);
    return unit_done("dsybaseline");
}
