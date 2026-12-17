/* Frozen v3 .desync reference produced by the current Desync1 memory code.
 *
 * PR-0 captures a deterministic training trace as the real binary memory file. The test loads the
 * committed fixture, checks the learned choices and that a forced save reproduces the exact bytes.
 * It also verifies that loading leaves the fixture intact and that a corrupted copy is rejected
 * into an empty state. A future shared policy must import this state without changing those D1
 * decisions; the original file itself is never rewritten by this test.
 *
 *   dsymemgolden --emit > tests/desync1-memory-v3.bin
 *   dsymemgolden [tests/desync1-memory-v3.bin]
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "unit.h"
#include "../src/desync/dsymem.h"
#include "../src/desync/dsyqgold.h"

#define DEFAULT_FIXTURE "tests/desync1-memory-v3.bin"
#define FIXTURE_MAX (1u << 20)
#define TRACE_BASE UINT64_C(1760000000)
#define LOAD_NOW (TRACE_BASE + 7200)

static void feed(struct dsy_mem *m, enum dsy_proto proto, const char *sni, int id, int ok,
                 uint32_t latency, const char *reason, uint64_t at) {
    dsymem_record(m, proto, sni, (uint8_t)id, ok, latency, reason, at);
}

static void build_trace(struct dsy_mem *m) {
    dsymem_epoch_token(m, "wan1");

    /* Host-level TCP: the success with a lower EWMA must be the learned winner. */
    feed(m, DSY_TCP, "www.example.com", 1, 1, 100, "ok", TRACE_BASE + 1);
    feed(m, DSY_TCP, "www.example.com", 6, 1, 200, "ok", TRACE_BASE + 2);
    feed(m, DSY_TCP, "www.example.com", 1, 1, 150, "ok", TRACE_BASE + 3);
    feed(m, DSY_TCP, "www.example.com", 3, 0, 0, "reset", TRACE_BASE + 4);
    feed(m, DSY_TCP, "www.example.com", 6, 0, 0, "silent", TRACE_BASE + 5);
    feed(m, DSY_TCP, "www.example.com", 8, 1, 40, "ok", TRACE_BASE + 6);

    /* Siblings feed the parent and global keys and leave host fingerprints for the fixture. */
    feed(m, DSY_TCP, "a.example.com", 1, 1, 120, "ok", TRACE_BASE + 7);
    feed(m, DSY_TCP, "b.example.com", 6, 1, 80, "ok", TRACE_BASE + 8);
    feed(m, DSY_TCP, "news.other.org", 9, 1, 50, "ok", TRACE_BASE + 9);

    /* QUIC lives in the same v3 file under its own key namespace. */
    feed(m, DSY_QUIC, "www.example.com", 8, 1, 0, "ok", TRACE_BASE + 10);
    feed(m, DSY_QUIC, "www.example.com", 8, 1, 0, "ok", TRACE_BASE + 11);
    feed(m, DSY_QUIC, "www.example.com", 4, 0, 0, "silent", TRACE_BASE + 12);
}

static unsigned char *read_all_file(const char *path, size_t *n_out) {
    FILE *f = fopen(path, "rb");
    if (f == NULL) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return NULL;
    }
    long end = ftell(f);
    if (end < 0 || (unsigned long)end > FIXTURE_MAX || fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        return NULL;
    }
    unsigned char *buf = malloc((size_t)end + 1);
    if (buf == NULL) {
        fclose(f);
        return NULL;
    }
    size_t n = fread(buf, 1, (size_t)end, f);
    int bad = ferror(f) || n != (size_t)end;
    fclose(f);
    if (bad) {
        free(buf);
        return NULL;
    }
    buf[n] = 0;
    *n_out = n;
    return buf;
}

static int save_trace(const char *path) {
    struct dsy_mem *m = dsymem_new(64);
    if (m == NULL) return -1;
    build_trace(m);
    int rc = dsymem_save_due(m, path, 1, TRACE_BASE + 1000, 1);
    dsymem_free(m);
    return rc;
}

static int compare_files(const unsigned char *want, size_t want_n, const char *path) {
    size_t got_n = 0;
    unsigned char *got = read_all_file(path, &got_n);
    if (got == NULL) return 0;
    int eq = got_n == want_n && memcmp(got, want, want_n) == 0;
    free(got);
    return eq;
}

static char g_workdir[2048];

static void workfile(char *out, size_t cap, const char *name) {
    snprintf(out, cap, "%s/%s", g_workdir, name);
}

/* Invoked by atexit after a private mkdtemp directory was created. */
static void cleanup_workdir(void) {
    static const char *const names[] = {"trace.bin", "saved.bin", "bad.bin"};
    char path[sizeof g_workdir + 32];
    if (g_workdir[0] == 0) return;
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
        workfile(path, sizeof path, names[i]);
        unlink(path);
    }
    rmdir(g_workdir);
}

static int make_workdir(void) {
    const char *base = getenv("TMPDIR");
    if (base == NULL || base[0] == 0) base = "/tmp";
    int n = snprintf(g_workdir, sizeof g_workdir, "%s/dsymemgolden.XXXXXX", base);
    if (n < 0 || (size_t)n >= sizeof g_workdir || mkdtemp(g_workdir) == NULL) {
        g_workdir[0] = 0;
        return -1;
    }
    if (atexit(cleanup_workdir) != 0) {
        rmdir(g_workdir);
        g_workdir[0] = 0;
        return -1;
    }
    return 0;
}

int main(int argc, char **argv) {
    if (make_workdir() != 0) {
        fprintf(stderr, "dsymemgolden: cannot create private temporary directory: %s\n", strerror(errno));
        return 2;
    }
    char tracepath[sizeof g_workdir + 32], savedpath[sizeof g_workdir + 32];
    char badpath[sizeof g_workdir + 32];
    workfile(tracepath, sizeof tracepath, "trace.bin");
    workfile(savedpath, sizeof savedpath, "saved.bin");
    workfile(badpath, sizeof badpath, "bad.bin");

    if (argc == 2 && strcmp(argv[1], "--emit") == 0) {
        if (save_trace(tracepath) != 0) {
            fprintf(stderr, "dsymemgolden: trace save failed\n");
            return 1;
        }
        size_t n = 0;
        unsigned char *buf = read_all_file(tracepath, &n);
        if (buf == NULL) {
            fprintf(stderr, "dsymemgolden: cannot read trace\n");
            return 1;
        }
        int rc = fwrite(buf, 1, n, stdout) == n && fflush(stdout) == 0 ? 0 : 1;
        free(buf);
        return rc;
    }

    if (argc > 2) {
        fprintf(stderr, "usage: dsymemgolden [%s] | --emit\n", DEFAULT_FIXTURE);
        return 2;
    }
    const char *path = argc == 2 ? argv[1] : DEFAULT_FIXTURE;
    size_t want_n = 0;
    unsigned char *want = read_all_file(path, &want_n);
    if (want == NULL) {
        fprintf(stderr, "dsymemgolden: cannot read fixture %s: %s\n", path, strerror(errno));
        return 2;
    }

    struct dsy_mem *m = dsymem_new(64);
    if (m == NULL) {
        fprintf(stderr, "dsymemgolden: out of memory\n");
        free(want);
        return 2;
    }

    check("fixture load succeeds", 1, dsymem_load(m, path, LOAD_NOW) == 0);
    check("fixture has learned entries", 1, dsymem_count(m) > 0);
    check("fixture file is not modified by load", 1, compare_files(want, want_n, path));

    char token[DSYMEM_TOKEN_MAX + 1] = "";
    dsymem_token(m, token);
    check_str("route token survives load", "wan1", token);

    uint8_t learned = 0;
    check("learned TCP winner exists", 1, dsymem_learned(m, DSY_TCP, "www.example.com", LOAD_NOW, &learned));
    check("learned TCP winner is slot 1", 1, learned);
    learned = 0;
    check("learned QUIC winner exists", 1, dsymem_learned(m, DSY_QUIC, "www.example.com", LOAD_NOW, &learned));
    check("learned QUIC winner is slot 8", 8, learned);

    uint8_t order[DSY_MEM_MAX];
    memset(order, 0xff, sizeof order);
    int n = dsymem_rank(m, DSY_TCP, "www.example.com", order, DSY_MEM_MAX, LOAD_NOW);
    check("rank returns all slots", DSY_MEM_MAX, n);
    check("rank keeps TCP winner first", 1, order[0]);
    double score = 0;
    check("winner score is readable", 0, dsymem_peek(m, DSY_TCP, "www.example.com", 1, &score, LOAD_NOW));
    check("winner score beats neutral prior", 1, score > 0.5);

    /* Frozen learner decisions: parent winners, global fallback, sweep order and QUIC separation. */
    learned = 0;
    check("parent a.example.com learns from its own host", 1,
          dsymem_learned(m, DSY_TCP, "a.example.com", LOAD_NOW, &learned));
    check("parent a.example.com picks slot 1", 1, learned);
    learned = 0;
    check("parent b.example.com learns from its own host", 1,
          dsymem_learned(m, DSY_TCP, "b.example.com", LOAD_NOW, &learned));
    check("parent b.example.com picks slot 6", 6, learned);
    learned = 0;
    check("unknown host has no learned winner", 0,
          dsymem_learned(m, DSY_TCP, "fresh.example.com", LOAD_NOW, &learned));
    learned = 0;
    check("unknown host does not learn from global QUIC", 0,
          dsymem_learned(m, DSY_QUIC, "fresh.example.com", LOAD_NOW, &learned));

    memset(order, 0xff, sizeof order);
    check("unknown TCP host ranks all slots", DSY_MEM_MAX,
          dsymem_rank(m, DSY_TCP, "fresh.example.com", order, DSY_MEM_MAX, LOAD_NOW));
    const uint8_t fresh_tcp[] = {1, 8, 9, 6, 0, 2, 4, 5};
    check_mem("unknown TCP host ranks by global history", fresh_tcp, order, sizeof fresh_tcp);

    memset(order, 0xff, sizeof order);
    check("unknown QUIC host ranks all slots", DSY_MEM_MAX,
          dsymem_rank(m, DSY_QUIC, "fresh.example.com", order, DSY_MEM_MAX, LOAD_NOW));
    const uint8_t fresh_quic[] = {8, 0, 1, 2, 3, 5, 6, 7};
    check_mem("unknown QUIC host ranks by QUIC history", fresh_quic, order, sizeof fresh_quic);

    uint8_t sweep[DSY_MEM_MAX];
    memset(sweep, 0xff, sizeof sweep);
    int sn = dsymem_sweep(m, DSY_TCP, "www.example.com", DSY_MEM_MAX - 1, sweep, DSY_MEM_MAX, LOAD_NOW);
    check("TCP sweep returns all slots", DSY_MEM_MAX, sn);
    const uint8_t www_tcp_sweep[] = {1, 8, 6, 0, 9, 2, 4, 5};
    check_mem("TCP learned host sweep keeps tried order", www_tcp_sweep, sweep, sizeof www_tcp_sweep);

    memset(sweep, 0xff, sizeof sweep);
    sn = dsymem_sweep(m, DSY_QUIC, "www.example.com", DSY_QCAT_MAX, sweep, DSY_MEM_MAX, LOAD_NOW);
    check("QUIC sweep stays inside its 24-slot catalogue plus direct", DSY_QCAT_MAX + 1, sn);
    const uint8_t www_quic_sweep[] = {8, 0, 1, 2, 3, 5, 6, 7};
    check_mem("QUIC learned host sweep keeps its winner first", www_quic_sweep, sweep,
              sizeof www_quic_sweep);

    memset(sweep, 0xff, sizeof sweep);
    sn = dsymem_sweep(m, DSY_TCP, "fresh.example.com", DSY_MEM_MAX - 1, sweep, DSY_MEM_MAX, LOAD_NOW);
    check("fresh TCP host sweep returns all slots", DSY_MEM_MAX, sn);
    const uint8_t fresh_sweep[] = {0, 1, 8, 9, 6, 2, 4, 5};
    check_mem("fresh host sweep puts untried direct first, then history", fresh_sweep, sweep,
              sizeof fresh_sweep);

    check("loaded state saves successfully", 0, dsymem_save_due(m, savedpath, 1, LOAD_NOW, 1));
    check("saved bytes equal frozen v3 fixture", 1, compare_files(want, want_n, savedpath));

    /* A route epoch hides old decisions and switching back to wan1 restores them. */
    check("route epoch changes", 1, dsymem_epoch_token(m, "wan2"));
    learned = 0;
    check("new route has no learned TCP winner", 0,
          dsymem_learned(m, DSY_TCP, "www.example.com", LOAD_NOW, &learned));
    memset(order, 0xff, sizeof order);
    dsymem_rank(m, DSY_TCP, "www.example.com", order, DSY_MEM_MAX, LOAD_NOW);
    const uint8_t neutral[] = {0, 1, 2, 3, 4, 5, 6, 7};
    check_mem("new route ranks neutral", neutral, order, sizeof neutral);
    check("return to wan1 changes epoch", 1, dsymem_epoch_token(m, "wan1"));
    learned = 0;
    check("wan1 restores the learned TCP winner", 1,
          dsymem_learned(m, DSY_TCP, "www.example.com", LOAD_NOW, &learned));
    check("wan1 restored winner is slot 1", 1, learned);

    /* A CRC-damaged copy must not load any partially populated state. */
    size_t bad_n = want_n;
    unsigned char *bad = malloc(bad_n ? bad_n : 1);
    if (bad != NULL && bad_n > 8) {
        memcpy(bad, want, bad_n);
        bad[bad_n / 2] ^= 0x5a;
        FILE *bf = fopen(badpath, "wb");
        int wrote = 0;
        if (bf != NULL) {
            wrote = fwrite(bad, 1, bad_n, bf) == bad_n;
            if (fclose(bf) != 0) wrote = 0;
        }
        if (wrote) {
            struct dsy_mem *empty = dsymem_new(64);
            if (empty != NULL) {
                check("damaged fixture load reports handled state", 0, dsymem_load(empty, badpath, LOAD_NOW));
                check("damaged fixture yields no entries", 0, (long)dsymem_count(empty));
                dsymem_free(empty);
            }
        }
    }
    free(bad);

    dsymem_free(m);
    free(want);
    return unit_done("dsymemgolden");
}
