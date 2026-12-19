#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "unit.h"
#include "../src/desync/dsypolicy_io.h"
#include "firc/strategy.h"
#include "firc/strategy_snapshot.h"
#include "desync2/d2registry.h"

#ifndef D2_TEST_FIXTURE_DIR
#define D2_TEST_FIXTURE_DIR "tests/fixtures"
#endif

/* ---- golden vectors (independently generated from POLICY §7.2 wire spec) ---- */

static const char *const G1_HEX =
    "4453504c010000000477616e3104000764313a616161610764313a626262620764313a636363630764323a6464646403"
    "000000020000001100676c6f62616c7c726f7574653a77616e31e8030000000000008403000000000000020e686f7374"
    "3a622e6578616d706c650e686f73743a612e6578616d706c6502000764313a6161616103000000050000003a300000"
    "026f6b0764323a646464640000000002000000000000000572657365741900686f73743a612e6578616d706c657c72"
    "6f7574653a77616e31d0070000000000000000000000000000010e686f73743a612e6578616d706c6501000764313a"
    "626262620100000001000000ffffffff001e00717569637c686f73743a712e6578616d706c657c726f7574653a77616e"
    "31b80b000000000000c4090000000000000001000764313a636363630200000009000000000000000673696c656e74"
    "000477616e3109612e6578616d706c65030001000000000000002a000000000000000807060504030201010009712e"
    "6578616d706c650000223f39a9";
static const char *const G2_HEX =
    "4453504c010001000477616e3101000764313a616161610000000000000000d091750c";
static const char *const TOMB_HEX =
    "4453504c01000300000000000000000000000022b7bac7";

/* ---- helpers ---- */

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static uint8_t *hex_decode(const char *hex, size_t *len_out) {
    size_t n = strlen(hex);
    if (n % 2 != 0) return NULL;
    uint8_t *b = malloc(n / 2 + 1);
    if (!b) return NULL;
    for (size_t i = 0; i < n / 2; i++) {
        int hi = hexval(hex[2 * i]), lo = hexval(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            free(b);
            return NULL;
        }
        b[i] = (uint8_t)((hi << 4) | lo);
    }
    *len_out = n / 2;
    return b;
}

static uint32_t test_crc(const uint8_t *p, size_t n) {
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; i++) {
        c ^= p[i];
        for (int k = 0; k < 8; k++) c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1u)));
    }
    return ~c;
}

struct ebuf {
    uint8_t *p;
    size_t n, cap;
    int fail_after; /* -1 = never; else fail when emits >= fail_after */
    int emits;
};

static int ebuf_emit(void *ctx, const uint8_t *d, size_t len) {
    struct ebuf *b = ctx;
    if (b->fail_after >= 0 && b->emits >= b->fail_after) {
        errno = EIO;
        return -1;
    }
    b->emits++;
    if (b->n + len > b->cap) {
        size_t c = b->cap ? b->cap : 64;
        while (c < b->n + len) c *= 2;
        uint8_t *q = realloc(b->p, c);
        if (!q) {
            errno = ENOMEM;
            return -1;
        }
        b->p = q;
        b->cap = c;
    }
    memcpy(b->p + b->n, d, len);
    b->n += len;
    return 0;
}

static void ebuf_free(struct ebuf *b) {
    free(b->p);
    b->p = NULL;
    b->n = b->cap = 0;
}

static int write_all_fd(int fd, const uint8_t *p, size_t n) {
    size_t off = 0;
    while (off < n) {
        ssize_t w = write(fd, p + off, n - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (w == 0) return -1;
        off += (size_t)w;
    }
    return 0;
}

static int write_file(const char *path, const uint8_t *p, size_t n) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return -1;
    int rc = write_all_fd(fd, p, n);
    if (close(fd) != 0) rc = -1;
    return rc;
}

static uint8_t *read_whole_file(const char *path, size_t *n_out) {
    struct stat st;
    if (stat(path, &st) != 0 || st.st_size < 0) return NULL;
    size_t n = (size_t)st.st_size;
    uint8_t *b = malloc(n + 1);
    if (!b) return NULL;
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        free(b);
        return NULL;
    }
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, b + got, n - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            close(fd);
            free(b);
            return NULL;
        }
        if (r == 0) break;
        got += (size_t)r;
    }
    close(fd);
    *n_out = got;
    return b;
}

/* Counting allocator for staging peak tests. */
struct astat {
    size_t cur, peak, allocs, frees, max_single;
    int fail_on; /* -1 = never; fail when allocs >= fail_on */
};

union ahdr {
    struct {
        size_t size;
    } s;
    max_align_t align;
};

static void *astat_alloc(void *ctx, size_t n) {
    struct astat *a = ctx;
    if (a->fail_on >= 0 && a->allocs >= (size_t)a->fail_on) return NULL;
    union ahdr *h = malloc(sizeof *h + n);
    if (!h) return NULL;
    h->s.size = n;
    a->cur += n;
    a->allocs++;
    if (a->cur > a->peak) a->peak = a->cur;
    if (n > a->max_single) a->max_single = n;
    return (void *)(h + 1);
}

static void astat_free(void *ctx, void *p) {
    if (!p) return;
    struct astat *a = ctx;
    union ahdr *h = (union ahdr *)p - 1;
    a->cur = a->cur >= h->s.size ? a->cur - h->s.size : 0;
    a->frees++;
    free(h);
}

/* ---- G1 static document ---- */

static const uint8_t id_aaaa[] = "d1:aaaa";
static const uint8_t id_bbbb[] = "d1:bbbb";
static const uint8_t id_cccc[] = "d1:cccc";
static const uint8_t id_dddd[] = "d2:dddd";

static pol_io_id_t g1_baseline[4] = {
    { id_aaaa, 7 },
    { id_bbbb, 7 },
    { id_cccc, 7 },
    { id_dddd, 7 },
};

static pol_io_stat_t g1_stats0[2] = {
    { { id_aaaa, 7 }, 3, 5, 12346, 12.3456, "ok", 2 },
    { { id_dddd, 7 }, 0, 2, 0, 0.0, "reset", 5 },
};

static pol_io_stat_t g1_stats1[1] = {
    { { id_bbbb, 7 }, 1, 1, 0xFFFFFFFFu, 4294967.295, "", 0 },
};

static pol_io_stat_t g1_stats2[1] = {
    { { id_cccc, 7 }, 2, 9, 0, 0.0004, "silent", 6 },
};

static pol_io_entry_t g1_entries[3] = {
    { .key = "global|route:wan1",
      .key_len = 17,
      .updated = 1000,
      .switched = 900,
      .hosts_n = 2,
      .hosts = { "host:b.example", "host:a.example" },
      .host_len = { 14, 14 },
      .stats_n = 2,
      .stats = g1_stats0 },
    { .key = "host:a.example|route:wan1",
      .key_len = 25,
      .updated = 2000,
      .switched = 0,
      .hosts_n = 1,
      .hosts = { "host:a.example" },
      .host_len = { 14 },
      .stats_n = 1,
      .stats = g1_stats1 },
    { .key = "quic|host:q.example|route:wan1",
      .key_len = 30,
      .updated = 3000,
      .switched = 2500,
      .hosts_n = 0,
      .stats_n = 1,
      .stats = g1_stats2 },
};

static uint64_t g1_tried0[3] = { 1, 42, 0x0102030405060708ull };

static pol_io_intro_t g1_intro[2] = {
    { .proto = 0, .route = (const uint8_t *)"wan1", .route_len = 4, .host = "a.example", .host_len = 9,
      .tried_n = 3, .tried = g1_tried0 },
    { .proto = 1, .route = (const uint8_t *)"", .route_len = 0, .host = "q.example", .host_len = 9,
      .tried_n = 0, .tried = NULL },
};

static void build_g1(pol_io_doc_t *doc) {
    memset(doc, 0, sizeof *doc);
    doc->version = FIRC_POLICY_VERSION;
    doc->flags = 0;
    doc->token = "wan1";
    doc->token_len = 4;
    doc->baseline_n = 4;
    doc->baseline = g1_baseline;
    doc->entries_n = 3;
    doc->entries = g1_entries;
    doc->intro_n = 2;
    doc->intro = g1_intro;
}

/* ---- test-side malformed wire builder (independent of the encoder) ---- */

struct tb {
    uint8_t b[4096];
    size_t n;
    int ov;
};

static void tb_bytes(struct tb *t, const void *p, size_t n) {
    if (t->ov || t->n + n > sizeof t->b) {
        t->ov = 1;
        return;
    }
    if (n > 0) memcpy(t->b + t->n, p, n);
    t->n += n;
}

static void tb_u8(struct tb *t, uint32_t v) {
    uint8_t b = (uint8_t)v;
    tb_bytes(t, &b, 1);
}

static void tb_u16(struct tb *t, uint32_t v) {
    uint8_t b[2] = { (uint8_t)v, (uint8_t)(v >> 8) };
    tb_bytes(t, b, 2);
}

static void tb_u32(struct tb *t, uint32_t v) {
    uint8_t b[4] = { (uint8_t)v, (uint8_t)(v >> 8), (uint8_t)(v >> 16), (uint8_t)(v >> 24) };
    tb_bytes(t, b, 4);
}

static void tb_u64(struct tb *t, uint64_t v) {
    tb_u32(t, (uint32_t)v);
    tb_u32(t, (uint32_t)(v >> 32));
}

static void tb_crc(struct tb *t) {
    uint32_t c = test_crc(t->b, t->n);
    tb_u32(t, c);
}

static void tb_id(struct tb *t, const void *p, uint8_t len) {
    tb_u8(t, len);
    tb_bytes(t, p, len);
}

static void tb_hdr(struct tb *t, uint16_t flags, const void *token, uint8_t token_len,
                   uint16_t baseline_n) {
    t->n = 0;
    t->ov = 0;
    tb_bytes(t, "DSPL", 4);
    tb_u16(t, 1);
    tb_u16(t, flags);
    tb_u8(t, token_len);
    tb_bytes(t, token, token_len);
    tb_u16(t, baseline_n);
}

struct tstat {
    const uint8_t *id;
    uint8_t id_len;
    uint32_t s, n, ew;
    const char *reason;
    uint8_t rlen;
};

struct tent {
    const uint8_t *key;
    uint16_t key_len;
    uint64_t updated, switched;
    const char *const *hosts;
    const uint8_t *host_lens;
    uint8_t nhosts;
    const struct tstat *stats;
    uint16_t nstats;
};

struct tintro {
    uint8_t proto;
    const uint8_t *route;
    uint8_t route_len;
    const char *host;
    uint8_t host_len;
    const uint64_t *tried;
    uint16_t ntried;
};

static void tb_entry(struct tb *t, const struct tent *e) {
    tb_u16(t, e->key_len);
    tb_bytes(t, e->key, e->key_len);
    tb_u64(t, e->updated);
    tb_u64(t, e->switched);
    tb_u8(t, e->nhosts);
    for (uint8_t i = 0; i < e->nhosts; i++) {
        tb_u8(t, e->host_lens[i]);
        tb_bytes(t, e->hosts[i], e->host_lens[i]);
    }
    tb_u16(t, e->nstats);
    for (uint16_t i = 0; i < e->nstats; i++) {
        tb_id(t, e->stats[i].id, e->stats[i].id_len);
        tb_u32(t, e->stats[i].s);
        tb_u32(t, e->stats[i].n);
        tb_u32(t, e->stats[i].ew);
        tb_u8(t, e->stats[i].rlen);
        tb_bytes(t, e->stats[i].reason, e->stats[i].rlen);
    }
}

static void tb_intro(struct tb *t, const struct tintro *it) {
    tb_u8(t, it->proto);
    tb_u8(t, it->route_len);
    tb_bytes(t, it->route, it->route_len);
    tb_u8(t, it->host_len);
    tb_bytes(t, it->host, it->host_len);
    tb_u16(t, it->ntried);
    for (uint16_t i = 0; i < it->ntried; i++) tb_u64(t, it->tried[i]);
}

/* Build a full file from header fields + items and append a valid CRC. */
struct tbid {
    const uint8_t *id;
    uint8_t len;
};

static void tb_make(struct tb *t, uint16_t flags, const void *token, uint8_t token_len,
                    const struct tbid *bl, uint16_t nbl, const struct tent *es, uint16_t ne,
                    const struct tintro *ins, uint16_t ni, int add_crc) {
    tb_hdr(t, flags, token, token_len, nbl);
    for (uint16_t i = 0; i < nbl; i++) tb_id(t, bl[i].id, bl[i].len);
    tb_u32(t, ne);
    tb_u32(t, ni);
    for (uint16_t i = 0; i < ne; i++) tb_entry(t, &es[i]);
    for (uint16_t i = 0; i < ni; i++) tb_intro(t, &ins[i]);
    if (add_crc) tb_crc(t);
}

/* ---- temp dir/file helpers ---- */

static char g_dir[64];
static char g_path[256];

static const char *tpath(const char *name) {
    snprintf(g_path, sizeof g_path, "%s/%s", g_dir, name);
    return g_path;
}

static void remove_tree_file(const char *name) {
    char p[512];
    snprintf(p, sizeof p, "%s/%s", g_dir, name);
    unlink(p);
}

/* ---- read failure helper ---- */

static pol_io_read_result_t read_bytes_res(const uint8_t *data, size_t len, char *why, size_t why_cap,
                                           pol_io_doc_t *doc) {
    const char *p = tpath("case.bin");
    if (write_file(p, data, len) != 0) return POL_IO_READ_IO;
    memset(doc, 0, sizeof *doc);
    return pol_io_read_file(p, NULL, doc, why, why_cap);
}

static void expect_read(const char *name, const uint8_t *data, size_t len, pol_io_read_result_t want) {
    pol_io_doc_t doc;
    char why[160];
    pol_io_read_result_t got = read_bytes_res(data, len, why, sizeof why, &doc);
    check(name, (long)want, (long)got);
    if (got != want) printf("     why: %s\n", why);
    if (got != POL_IO_READ_OK) {
        check("failed read leaves doc zeroed", 1, doc.entries_n == 0 && doc.pool_head == NULL &&
                                                       doc.baseline_n == 0 && doc.intro_n == 0);
    }
    pol_io_doc_free(&doc);
    unlink(tpath("case.bin"));
}

static pol_io_read_result_t read_doc_file(const uint8_t *data, size_t len, const pol_io_read_opts_t *opts,
                                          pol_io_doc_t *doc, char *why, size_t why_cap) {
    const char *p = tpath("doc.policy");
    if (write_file(p, data, len) != 0) return POL_IO_READ_IO;
    memset(doc, 0, sizeof *doc);
    return pol_io_read_file(p, opts, doc, why, why_cap);
}

/* ---- tests: golden encode/decode/TOMBSTONE/EWMA ---- */

static void golden_encode_g1(void) {
    size_t glen = 0;
    uint8_t *golden = hex_decode(G1_HEX, &glen);
    check("golden G1 hex decodes", 1, golden != NULL && glen == 392);
    pol_io_doc_t doc;
    build_g1(&doc);
    struct ebuf b = { .fail_after = -1 };
    check("encode G1 ok", 0, pol_io_encode_doc(&doc, ebuf_emit, &b));
    check("G1 encoded length 392", 392, (long)b.n);
    check_mem("G1 canonical bytes match golden", golden, b.p, glen);
    check("G1 trailer is CRC32 of body", test_crc(golden, glen - 4),
          (long)((uint32_t)golden[glen - 4] | ((uint32_t)golden[glen - 3] << 8) |
                 ((uint32_t)golden[glen - 2] << 16) | ((uint32_t)golden[glen - 1] << 24)));
    ebuf_free(&b);
    free(golden);
}

static void golden_encode_g2_and_tombstone(void) {
    size_t glen = 0, tlen = 0;
    uint8_t *golden_g2 = hex_decode(G2_HEX, &glen);
    uint8_t *golden_tomb = hex_decode(TOMB_HEX, &tlen);
    check("golden G2 decodes (35)", 1, golden_g2 != NULL && glen == 35);
    check("golden TOMB decodes (23)", 1, golden_tomb != NULL && tlen == 23);
    check("tombstone constant length", 23, (long)FIRC_POLICY_TOMBSTONE_FILE_SIZE);
    check("tombstone golden CRC", 0xc7bab722u, test_crc(golden_tomb, 19));

    pol_io_id_t bl[1] = { { id_aaaa, 7 } };
    pol_io_doc_t d2;
    memset(&d2, 0, sizeof d2);
    d2.version = 1;
    d2.flags = FIRC_POLICY_FLAG_CLEARED;
    d2.token = "wan1";
    d2.token_len = 4;
    d2.baseline_n = 1;
    d2.baseline = bl;
    struct ebuf b = { .fail_after = -1 };
    check("encode G2 ok", 0, pol_io_encode_doc(&d2, ebuf_emit, &b));
    check("G2 length 35", 35, (long)b.n);
    check_mem("G2 canonical bytes match golden", golden_g2, b.p, glen);
    ebuf_free(&b);

    b.p = NULL;
    b.n = b.cap = 0;
    b.emits = 0;
    check("encode TOMBSTONE ok", 0, pol_io_encode_tombstone(ebuf_emit, &b));
    check("tombstone length 23", 23, (long)b.n);
    check_mem("TOMBSTONE bytes match golden", golden_tomb, b.p, tlen);
    ebuf_free(&b);

    uint8_t sbuf[23];
    size_t slen = 0;
    check("tombstone_buf ok", 0, pol_io_encode_tombstone_buf(sbuf, sizeof sbuf, &slen));
    check("tombstone_buf length", 23, (long)slen);
    check_mem("tombstone_buf bytes", golden_tomb, sbuf, 23);
    check("tombstone_buf too small fails", -1, pol_io_encode_tombstone_buf(sbuf, 22, &slen));

    /* Encoder-side canonical doc of the tombstone equals the helper. */
    pol_io_doc_t td;
    memset(&td, 0, sizeof td);
    td.version = 1;
    td.flags = FIRC_POLICY_FLAG_TOMBSTONE | FIRC_POLICY_FLAG_CLEARED;
    td.token = "";
    td.token_len = 0;
    struct ebuf tb = { .fail_after = -1 };
    check("encode_doc tombstone ok", 0, pol_io_encode_doc(&td, ebuf_emit, &tb));
    check("encode_doc tombstone length", 23, (long)tb.n);
    check_mem("encode_doc tombstone bytes identical", golden_tomb, tb.p, 23);
    ebuf_free(&tb);
    free(golden_g2);
    free(golden_tomb);
}

static void golden_decode_and_roundtrip(void) {
    size_t glen = 0;
    uint8_t *golden = hex_decode(G1_HEX, &glen);
    pol_io_doc_t doc;
    char why[160];
    const char *p = tpath("g1.policy");
    check("write G1 file", 0, write_file(p, golden, glen));
    struct stat st0;
    stat(p, &st0);
    check("read G1 ok", POL_IO_READ_OK, pol_io_read_file(p, NULL, &doc, why, sizeof why));
    if (doc.entries_n != 3) {
        printf("     why: %s\n", why);
        check("G1 decoded shape", 3, (long)doc.entries_n);
        pol_io_doc_free(&doc);
        free(golden);
        return;
    }
    check("G1 version", 1, doc.version);
    check("G1 flags", 0, doc.flags);
    check_str("G1 token", "wan1", doc.token);
    check("G1 token_len", 4, doc.token_len);
    check("G1 baseline_n", 4, doc.baseline_n);
    check_mem("G1 baseline id0", "d1:aaaa", doc.baseline[0].data, 7);
    check_mem("G1 baseline id3", "d2:dddd", doc.baseline[3].data, 7);
    check("G1 entries_n", 3, doc.entries_n);
    check_str("G1 entry0 key", "global|route:wan1", doc.entries[0].key);
    check("G1 entry0 updated", 1000, (long)doc.entries[0].updated);
    check("G1 entry0 switched", 900, (long)doc.entries[0].switched);
    check("G1 entry0 hosts_n", 2, doc.entries[0].hosts_n);
    check_str("G1 entry0 host order preserved 0", "host:b.example", doc.entries[0].hosts[0]);
    check_str("G1 entry0 host order preserved 1", "host:a.example", doc.entries[0].hosts[1]);
    check("G1 entry0 host_len 0", 14, doc.entries[0].host_len[0]);
    check("G1 entry0 stats_n", 2, doc.entries[0].stats_n);
    check("G1 stat0 s", 3, doc.entries[0].stats[0].s);
    check("G1 stat0 n", 5, doc.entries[0].stats[0].n);
    check("G1 stat0 ewma_us", 12346, doc.entries[0].stats[0].ewma_us);
    check("G1 stat0 ewma_ms exact", 1, doc.entries[0].stats[0].ewma_ms == 12346.0 / 1000.0);
    check_str("G1 stat0 reason", "ok", doc.entries[0].stats[0].reason);
    check("G1 stat0 id", 7, doc.entries[0].stats[0].id.len);
    check_mem("G1 stat1 id", "d2:dddd", doc.entries[0].stats[1].id.data, 7);
    check("G1 stat1 s", 0, doc.entries[0].stats[1].s);
    check("G1 stat1 n", 2, doc.entries[0].stats[1].n);
    check_str("G1 stat1 reason", "reset", doc.entries[0].stats[1].reason);
    check_str("G1 entry1 key", "host:a.example|route:wan1", doc.entries[1].key);
    check("G1 entry1 ewma saturation", 0xFFFFFFFFu, doc.entries[1].stats[0].ewma_us);
    check("G1 entry1 ewma_ms exact", 1, doc.entries[1].stats[0].ewma_ms == 4294967.295);
    check("G1 entry1 reason_len 0", 0, doc.entries[1].stats[0].reason_len);
    check_str("G1 entry1 reason empty", "", doc.entries[1].stats[0].reason);
    check_str("G1 entry2 key", "quic|host:q.example|route:wan1", doc.entries[2].key);
    check("G1 entry2 hosts_n 0", 0, doc.entries[2].hosts_n);
    check("G1 entry2 ewma_us", 0, doc.entries[2].stats[0].ewma_us);
    check_str("G1 entry2 reason", "silent", doc.entries[2].stats[0].reason);
    check("G1 intro_n", 2, doc.intro_n);
    check("G1 intro0 proto", 0, doc.intro[0].proto);
    check("G1 intro0 route_len", 4, doc.intro[0].route_len);
    check_mem("G1 intro0 route", "wan1", doc.intro[0].route, 4);
    check_str("G1 intro0 host", "a.example", doc.intro[0].host);
    check("G1 intro0 host_len", 9, doc.intro[0].host_len);
    check("G1 intro0 tried_n", 3, doc.intro[0].tried_n);
    check("G1 intro0 tried[2]", 1, doc.intro[0].tried[2] == 0x0102030405060708ull);
    check("G1 intro1 proto", 1, doc.intro[1].proto);
    check("G1 intro1 route_len 0", 0, doc.intro[1].route_len);
    check_str("G1 intro1 route empty", "", (const char *)doc.intro[1].route);
    check("G1 intro1 tried_n 0", 0, doc.intro[1].tried_n);
    check("G1 staging bounded", 1, doc.pool_total > 0 && doc.pool_total <= POLICY_IO_STAGING_CAP);

    /* Re-encoding the decoded document is byte-identical (canonical). */
    struct ebuf b = { .fail_after = -1 };
    check("re-encode decoded G1 ok", 0, pol_io_encode_doc(&doc, ebuf_emit, &b));
    check("re-encoded G1 same length", (long)glen, (long)b.n);
    check_mem("re-encoded G1 byte-identical", golden, b.p, glen);
    ebuf_free(&b);
    pol_io_doc_free(&doc);
    check("doc_free zeroes doc", 1, doc.pool_head == NULL && doc.entries_n == 0 && doc.entries == NULL);

    /* File unchanged by read (bytes + mtime). */
    struct stat st1;
    stat(p, &st1);
    check("read leaves mtime unchanged", 1, st0.st_mtime == st1.st_mtime &&
                                               st0.st_mtime == st1.st_mtime && st0.st_size == st1.st_size);
    size_t rn = 0;
    uint8_t *rb = read_whole_file(p, &rn);
    check("read leaves bytes unchanged", 1, rb != NULL && rn == glen && memcmp(rb, golden, glen) == 0);
    free(rb);
    unlink(p);
    free(golden);
}

static void golden_decode_tombstone_and_g2(void) {
    size_t tlen = 0, g2len = 0;
    uint8_t *tomb = hex_decode(TOMB_HEX, &tlen);
    uint8_t *g2 = hex_decode(G2_HEX, &g2len);
    pol_io_doc_t doc;
    char why[160];
    const char *p = tpath("tomb.policy");
    check("write tombstone file", 0, write_file(p, tomb, tlen));
    check("read tombstone ok", POL_IO_READ_OK, pol_io_read_file(p, NULL, &doc, why, sizeof why));
    check("tombstone flags", FIRC_POLICY_FLAG_TOMBSTONE | FIRC_POLICY_FLAG_CLEARED, doc.flags);
    check("tombstone token_len 0", 0, doc.token_len);
    check("tombstone baseline_n 0", 0, doc.baseline_n);
    check("tombstone entries_n 0", 0, doc.entries_n);
    check("tombstone intro_n 0", 0, doc.intro_n);
    struct ebuf b = { .fail_after = -1 };
    check("re-encode decoded tombstone ok", 0, pol_io_encode_doc(&doc, ebuf_emit, &b));
    check("re-encoded tombstone identical", 1, b.n == 23 && memcmp(b.p, tomb, 23) == 0);
    ebuf_free(&b);
    pol_io_doc_free(&doc);
    unlink(p);

    p = tpath("g2.policy");
    check("write G2 file", 0, write_file(p, g2, g2len));
    check("read G2 ok", POL_IO_READ_OK, pol_io_read_file(p, NULL, &doc, why, sizeof why));
    check("G2 flags CLEARED", FIRC_POLICY_FLAG_CLEARED, doc.flags);
    check_str("G2 token", "wan1", doc.token);
    check("G2 baseline_n 1", 1, doc.baseline_n);
    check("G2 entries_n 0", 0, doc.entries_n);
    check("G2 intro_n 0", 0, doc.intro_n);
    pol_io_doc_free(&doc);
    unlink(p);
    free(tomb);
    free(g2);
}

static void ewma_rules(void) {
    check("ewma 0", 0, pol_io_ewma_encode(0.0));
    check("ewma negative -> 0", 0, pol_io_ewma_encode(-5.0));
    check("ewma NaN -> 0", 0, pol_io_ewma_encode(nan("")));
    check("ewma 1ms -> 1000us", 1000, pol_io_ewma_encode(1.0));
    check("ewma 0.0004 -> 0 (0.9 trunc)", 0, pol_io_ewma_encode(0.0004));
    check("ewma 0.0005 -> 1 (1.0)", 1, pol_io_ewma_encode(0.0005));
    check("ewma 12.3456 -> 12346 (round up .1)", 12346, pol_io_ewma_encode(12.3456));
    check("ewma 12.3454 -> 12345 (trunc .9)", 12345, pol_io_ewma_encode(12.3454));
    check("ewma 12.3455 -> 12346 (exact .0)", 12346, pol_io_ewma_encode(12.3455));
    check("ewma saturation", 0xFFFFFFFFu, pol_io_ewma_encode(4294967.295));
    check("ewma huge saturation", 0xFFFFFFFFu, pol_io_ewma_encode(1e300));
    check("ewma positive infinity saturation", 0xFFFFFFFFu, pol_io_ewma_encode(INFINITY));
    check("ewma decode 12346", 1, pol_io_ewma_decode(12346) == 12.346);
    check("ewma decode max", 1, pol_io_ewma_decode(0xFFFFFFFFu) == 4294967.295);
    /* Every critical u32 round-trips exactly through decode->encode. */
    static const uint32_t vals[] = { 0,        1,        999,      1000,     1001,     12345,
                                     12346,    0x7FFFFFFFu, 0x80000000u, 0xFFFFFFFEu, 0xFFFFFFFFu };
    int ok = 1;
    for (size_t i = 0; i < sizeof vals / sizeof vals[0]; i++) {
        if (pol_io_ewma_encode(pol_io_ewma_decode(vals[i])) != vals[i]) ok = 0;
    }
    check("ewma u32 decode/encode roundtrip", 1, ok);
    check("tombstone CRC helper matches legacy", 0xc7bab722u,
          pol_io_crc32((const uint8_t *)"DSPL\x01\x00\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00", 19));
}

/* ---- encoder streaming / failures ---- */

static void streaming_writer_equivalence(void) {
    pol_io_doc_t doc;
    build_g1(&doc);
    size_t glen = 0;
    uint8_t *golden = hex_decode(G1_HEX, &glen);
    struct ebuf one = { .fail_after = -1 };
    check("streaming encode G1 ok", 0, pol_io_encode_doc(&doc, ebuf_emit, &one));
    check_mem("streaming encode equals golden", golden, one.p, glen);

    struct ebuf viaw = { .fail_after = -1 };
    pol_io_writer_t w;
    pol_io_writer_init(&w, ebuf_emit, &viaw);
    check("writer_encode_doc ok", 0, pol_io_writer_encode_doc(&w, &doc));
    check("writer finished flag", 1, w.finished && !w.failed);
    check("writer total matches golden", (long)glen, (long)w.total);
    check_mem("writer_encode_doc equals golden", golden, viaw.p, glen);
    check("finish twice fails", -1, pol_io_writer_finish(&w));
    ebuf_free(&viaw);

    /* Lowered size cap fails before finishing and reports over_limit/EFBIG. */
    struct ebuf small = { .fail_after = -1 };
    pol_io_writer_init_limit(&w, ebuf_emit, &small, 64);
    check("limit writer init capped", 64, w.max_size);
    check("writer_encode_doc over limit fails", -1, pol_io_writer_encode_doc(&w, &doc));
    check("over_limit flagged", 1, w.over_limit && w.failed && w.emit_errno == EFBIG);
    check("over limit did not finish", 0, w.finished);
    check("over limit bounded emission", 1, small.n <= 64);
    ebuf_free(&small);

    /* Emit failure propagates. */
    struct ebuf fail = { .fail_after = 2 };
    pol_io_writer_init(&w, ebuf_emit, &fail);
    check("writer encode emit failure", -1, pol_io_writer_encode_doc(&w, &doc));
    check("emit failure flagged", 1, w.failed && w.emit_errno == EIO && errno == EIO);
    ebuf_free(&fail);

    /* Minimal hand-written writer stream matches pol_io_encode_tombstone. */
    struct ebuf mb = { .fail_after = -1 };
    pol_io_writer_init(&w, ebuf_emit, &mb);
    pol_io_writer_bytes(&w, "DSPL", 4);
    pol_io_writer_u16(&w, 1);
    pol_io_writer_u16(&w, 3);
    pol_io_writer_u8(&w, 0);
    pol_io_writer_u16(&w, 0);
    pol_io_writer_u32(&w, 0);
    pol_io_writer_u32(&w, 0);
    check("manual writer finish ok", 0, pol_io_writer_finish(&w));
    size_t tglen = 0;
    uint8_t *tg = hex_decode(TOMB_HEX, &tglen);
    check("manual writer equals tombstone golden", 23, (long)mb.n);
    check_mem("manual writer tombstone bytes", tg, mb.p, tglen);
    free(tg);
    ebuf_free(&mb);
    ebuf_free(&one);
    free(golden);
}

static void encoder_rejects_noncanonical(void) {
    pol_io_doc_t doc;
    build_g1(&doc);
    struct ebuf b = { .fail_after = -1 };
    pol_io_stat_t stats[2];
    pol_io_id_t bl[2];
    pol_io_entry_t e;
    pol_io_intro_t it;
    uint64_t tried[2];

    /* unsorted baseline */
    bl[0] = g1_baseline[1];
    bl[1] = g1_baseline[0];
    pol_io_doc_t d = doc;
    d.baseline = bl;
    d.baseline_n = 2;
    check("encoder rejects unsorted baseline", -1, pol_io_encode_doc(&d, ebuf_emit, &b));
    check("unsorted baseline emitted nothing", 0, (long)b.n);
    /* duplicate baseline */
    bl[1] = bl[0];
    check("encoder rejects duplicate baseline", -1, pol_io_encode_doc(&d, ebuf_emit, &b));
    /* NUL in baseline ID */
    uint8_t nulid[4] = { 'd', 0, 'x', 'y' };
    pol_io_id_t bln[1] = { { nulid, 4 } };
    d.baseline = bln;
    d.baseline_n = 1;
    check("encoder rejects NUL baseline ID", -1, pol_io_encode_doc(&d, ebuf_emit, &b));
    /* ID length 0 / 129 */
    pol_io_id_t bl0[1] = { { id_aaaa, 0 } };
    d.baseline = bl0;
    check("encoder rejects zero ID len", -1, pol_io_encode_doc(&d, ebuf_emit, &b));
    uint8_t bigid[129];
    memset(bigid, 'a', sizeof bigid);
    pol_io_id_t blbig[1] = { { bigid, 129 } };
    d.baseline = blbig;
    check("encoder rejects 129-byte ID", -1, pol_io_encode_doc(&d, ebuf_emit, &b));
    /* unknown flag / tombstone inconsistencies */
    d = doc;
    d.flags = 0x0004;
    check("encoder rejects unknown flag", -1, pol_io_encode_doc(&d, ebuf_emit, &b));
    d.flags = FIRC_POLICY_FLAG_TOMBSTONE;
    check("encoder rejects TOMBSTONE without CLEARED", -1, pol_io_encode_doc(&d, ebuf_emit, &b));
    d.flags = FIRC_POLICY_FLAG_TOMBSTONE | FIRC_POLICY_FLAG_CLEARED;
    check("encoder rejects TOMBSTONE with data", -1, pol_io_encode_doc(&d, ebuf_emit, &b));
    /* token too long / NUL */
    d = doc;
    d.token_len = 16;
    check("encoder rejects token_len 16", -1, pol_io_encode_doc(&d, ebuf_emit, &b));
    char tnul[4] = { 'w', 0, 'n', '1' };
    d = doc;
    d.token = tnul;
    check("encoder rejects NUL token", -1, pol_io_encode_doc(&d, ebuf_emit, &b));
    /* entries unsorted / duplicate / bad key */
    pol_io_entry_t ents[2];
    d = doc;
    ents[0] = g1_entries[1];
    ents[1] = g1_entries[0];
    d.entries = ents;
    d.entries_n = 2;
    check("encoder rejects unsorted entries", -1, pol_io_encode_doc(&d, ebuf_emit, &b));
    ents[1] = ents[0];
    check("encoder rejects duplicate entry key", -1, pol_io_encode_doc(&d, ebuf_emit, &b));
    e = g1_entries[0];
    e.key_len = 0;
    d.entries = &e;
    d.entries_n = 1;
    check("encoder rejects zero key_len", -1, pol_io_encode_doc(&d, ebuf_emit, &b));
    e = g1_entries[0];
    e.key_len = 289;
    check("encoder rejects key_len 289", -1, pol_io_encode_doc(&d, ebuf_emit, &b));
    char knul[8] = "global";
    knul[3] = 0;
    e = g1_entries[0];
    e.key = knul;
    e.key_len = 6;
    check("encoder rejects NUL key", -1, pol_io_encode_doc(&d, ebuf_emit, &b));
    /* hosts: limit 9, len 0/96, duplicate, NUL */
    e = g1_entries[1];
    e.hosts_n = 9;
    check("encoder rejects hosts_n 9", -1, pol_io_encode_doc(&d, ebuf_emit, &b));
    e = g1_entries[1];
    e.host_len[0] = 0;
    check("encoder rejects host_len 0", -1, pol_io_encode_doc(&d, ebuf_emit, &b));
    e = g1_entries[1];
    e.host_len[0] = 96;
    check("encoder rejects host_len 96", -1, pol_io_encode_doc(&d, ebuf_emit, &b));
    e = g1_entries[0];
    e.hosts[1] = e.hosts[0];
    check("encoder rejects duplicate host", -1, pol_io_encode_doc(&d, ebuf_emit, &b));
    /* stats: 0, unsorted, duplicate, bad counts, reason 24/NUL */
    e = g1_entries[1];
    e.stats_n = 0;
    check("encoder rejects stats_n 0", -1, pol_io_encode_doc(&d, ebuf_emit, &b));
    stats[0] = g1_stats0[1];
    stats[1] = g1_stats0[1]; /* duplicate id */
    e = g1_entries[0];
    e.stats = stats;
    e.stats_n = 2;
    check("encoder rejects duplicate stat ID", -1, pol_io_encode_doc(&d, ebuf_emit, &b));
    stats[1].id = g1_stats0[0].id; /* sorted? "d2:dddd" then "d1:aaaa" unsorted */
    check("encoder rejects unsorted stats", -1, pol_io_encode_doc(&d, ebuf_emit, &b));
    stats[0] = g1_stats1[0];
    stats[0].n = 0;
    e.stats_n = 1;
    check("encoder rejects stat n=0", -1, pol_io_encode_doc(&d, ebuf_emit, &b));
    stats[0] = g1_stats1[0];
    stats[0].s = 2;
    check("encoder rejects stat s>n", -1, pol_io_encode_doc(&d, ebuf_emit, &b));
    stats[0] = g1_stats1[0];
    stats[0].reason_len = 24;
    check("encoder rejects reason_len 24", -1, pol_io_encode_doc(&d, ebuf_emit, &b));
    /* intro: unsorted key, unsorted tried, duplicate tried, bad proto/host */
    pol_io_intro_t ints[2];
    d = doc;
    ints[0] = g1_intro[1];
    ints[1] = g1_intro[0];
    d.intro = ints;
    d.intro_n = 2;
    check("encoder rejects unsorted intro", -1, pol_io_encode_doc(&d, ebuf_emit, &b));
    ints[0] = g1_intro[0];
    ints[1] = g1_intro[0];
    check("encoder rejects duplicate intro key", -1, pol_io_encode_doc(&d, ebuf_emit, &b));
    it = g1_intro[0];
    tried[0] = 5;
    tried[1] = 5;
    it.tried = tried;
    it.tried_n = 2;
    d.intro = &it;
    d.intro_n = 1;
    check("encoder rejects duplicate tried", -1, pol_io_encode_doc(&d, ebuf_emit, &b));
    tried[0] = 9;
    tried[1] = 5;
    check("encoder rejects unsorted tried", -1, pol_io_encode_doc(&d, ebuf_emit, &b));
    it = g1_intro[0];
    it.proto = 2;
    d.intro = &it;
    check("encoder rejects intro proto 2", -1, pol_io_encode_doc(&d, ebuf_emit, &b));
    it = g1_intro[0];
    it.host_len = 0;
    check("encoder rejects intro host_len 0", -1, pol_io_encode_doc(&d, ebuf_emit, &b));
    it = g1_intro[0];
    it.host_len = 254;
    check("encoder rejects intro host_len 254", -1, pol_io_encode_doc(&d, ebuf_emit, &b));
    it = g1_intro[0];
    it.route_len = 16;
    check("encoder rejects intro route_len 16", -1, pol_io_encode_doc(&d, ebuf_emit, &b));
    it = g1_intro[0];
    it.tried_n = 33;
    check("encoder rejects tried_n 33", -1, pol_io_encode_doc(&d, ebuf_emit, &b));
    ebuf_free(&b);
}

/* ---- decoder negatives ---- */

struct chg_ctx {
    const char *path;
    const uint8_t *data;
    size_t len;
    int mode;
};
static void chg_do(struct chg_ctx *c);
static void chg_between(void *ud);
static void chg_after(void *ud);

static void decoder_negatives(void) {
    struct tb t;
    char why[160];
    pol_io_doc_t doc;
    const uint8_t tok[] = "wan1";
    const uint8_t ida[] = "d1:aaaa";
    const uint8_t idb[] = "d1:bbbb";
    struct tbid blok[2] = { { ida, 7 }, { idb, 7 } };
    const char *hosts1[1] = { "host:a" };
    const uint8_t hl1[1] = { 6 };
    struct tstat sok = { ida, 7, 1, 2, 1000, "ok", 2 };
    struct tent eok = { (const uint8_t *)"host:a|route:wan1", 17, 10, 5, hosts1, hl1, 1, &sok, 1 };
    uint64_t triedok[2] = { 1, 2 };
    struct tintro iok = { 0, tok, 4, "a.example", 9, triedok, 2 };
    struct tintro iok2 = { 1, (const uint8_t *)"", 0, "b.example", 9, NULL, 0 };

    /* control: builder produces a valid file */
    tb_make(&t, 0, tok, 4, blok, 2, &eok, 1, &iok, 1, 1);
    check("control builder file valid", POL_IO_READ_OK, read_bytes_res(t.b, t.n, why, sizeof why, &doc));
    pol_io_doc_free(&doc);

    /* magic / version / flags / tombstone / short / CRC / trailing */
    tb_hdr(&t, 0, tok, 4, 0);
    t.b[0] = 'X';
    tb_u32(&t, 0);
    tb_u32(&t, 0);
    tb_crc(&t);
    expect_read("reject bad magic", t.b, t.n, POL_IO_READ_BAD);

    tb_make(&t, 0, tok, 4, NULL, 0, NULL, 0, NULL, 0, 1);
    t.b[4] = 2;
    t.b[5] = 0;
    t.n -= 4;
    tb_crc(&t);
    expect_read("reject version 2", t.b, t.n, POL_IO_READ_BAD);

    tb_make(&t, 0x0004, tok, 4, NULL, 0, NULL, 0, NULL, 0, 1);
    expect_read("reject unknown flag bit", t.b, t.n, POL_IO_READ_BAD);

    tb_make(&t, FIRC_POLICY_FLAG_TOMBSTONE, NULL, 0, NULL, 0, NULL, 0, NULL, 0, 1);
    expect_read("reject TOMBSTONE without CLEARED", t.b, t.n, POL_IO_READ_BAD);

    tb_make(&t, FIRC_POLICY_FLAG_TOMBSTONE | FIRC_POLICY_FLAG_CLEARED, tok, 4, NULL, 0, NULL, 0, NULL,
            0, 1);
    expect_read("reject TOMBSTONE with token", t.b, t.n, POL_IO_READ_BAD);

    tb_make(&t, FIRC_POLICY_FLAG_TOMBSTONE | FIRC_POLICY_FLAG_CLEARED, NULL, 0, blok, 1, NULL, 0, NULL,
            0, 1);
    expect_read("reject TOMBSTONE with baseline", t.b, t.n, POL_IO_READ_BAD);

    tb_make(&t, FIRC_POLICY_FLAG_TOMBSTONE | FIRC_POLICY_FLAG_CLEARED, NULL, 0, NULL, 0, &eok, 1, NULL,
            0, 1);
    expect_read("reject TOMBSTONE with entries", t.b, t.n, POL_IO_READ_BAD);

    tb_make(&t, FIRC_POLICY_FLAG_TOMBSTONE | FIRC_POLICY_FLAG_CLEARED, NULL, 0, NULL, 0, NULL, 0, &iok, 1,
            1);
    expect_read("reject TOMBSTONE with intro", t.b, t.n, POL_IO_READ_BAD);

    tb_make(&t, 0, tok, 4, NULL, 0, NULL, 0, NULL, 0, 1);
    expect_read("reject short header", t.b, 18, POL_IO_READ_BAD);
    expect_read("reject empty file", t.b, 0, POL_IO_READ_BAD);
    expect_read("reject header-only without CRC", t.b, t.n - 4, POL_IO_READ_BAD);
    t.b[t.n - 1] ^= 0x01;
    expect_read("reject bad CRC", t.b, t.n, POL_IO_READ_BAD);

    tb_make(&t, 0, tok, 4, NULL, 0, NULL, 0, NULL, 0, 1);
    tb_u8(&t, 0xAB);
    expect_read("reject trailing byte after CRC", t.b, t.n, POL_IO_READ_BAD);

    tb_make(&t, 0, tok, 4, blok, 2, &eok, 1, &iok, 1, 1);
    t.n -= 4;
    tb_u8(&t, 0xAB);
    tb_crc(&t);
    expect_read("reject trailing byte before CRC", t.b, t.n, POL_IO_READ_BAD);

    tb_make(&t, 0, tok, 4, blok, 2, &eok, 1, &iok, 1, 1);
    for (size_t cut = 1; cut < 20 && cut < t.n; cut++) {
        /* Truncated copies of a valid file must be rejected. */
        struct tb tr = t;
        tr.n -= cut;
        /* Deliberately leave stale CRC bytes in the shortened body. */
        pol_io_read_result_t r = read_bytes_res(tr.b, tr.n, why, sizeof why, &doc);
        check("reject truncated valid file", 1, r != POL_IO_READ_OK);
        pol_io_doc_free(&doc);
    }

    /* token */
    uint8_t tok16[16];
    memset(tok16, 'w', sizeof tok16);
    tb_make(&t, 0, tok16, 16, NULL, 0, NULL, 0, NULL, 0, 1);
    expect_read("reject token_len 16", t.b, t.n, POL_IO_READ_BAD);
    const uint8_t tok_nul[4] = { 'w', 0, 'n', '1' };
    tb_make(&t, 0, tok_nul, 4, NULL, 0, NULL, 0, NULL, 0, 1);
    expect_read("reject NUL token", t.b, t.n, POL_IO_READ_BAD);

    /* baseline */
    tb_hdr(&t, 0, tok, 4, 257);
    tb_u32(&t, 0);
    tb_u32(&t, 0);
    tb_crc(&t);
    expect_read("reject baseline_n 257", t.b, t.n, POL_IO_READ_BAD);

    {
        struct tb x;
        tb_make(&x, 0, tok, 4, blok, 2, NULL, 0, NULL, 0, 0);
        /* Replace first baseline ID length byte (offset 9+4+2=15? compute via header sizes). */
        size_t off = 4 + 2 + 2 + 1 + 4 + 2; /* magic ver flags token_len token baseline_n */
        x.b[off] = 0;
        tb_u32(&x, 0);
        tb_u32(&x, 0);
        tb_crc(&x);
        expect_read("reject baseline id_len 0", x.b, x.n, POL_IO_READ_BAD);
        tb_make(&x, 0, tok, 4, blok, 2, NULL, 0, NULL, 0, 0);
        x.b[off] = 129;
        tb_u32(&x, 0);
        tb_u32(&x, 0);
        tb_crc(&x);
        expect_read("reject baseline id_len 129", x.b, x.n, POL_IO_READ_BAD);
        const uint8_t nid[3] = { 'a', 0, 'b' };
        struct tbid bln[1] = { { nid, 3 } };
        tb_make(&x, 0, tok, 4, bln, 1, NULL, 0, NULL, 0, 1);
        expect_read("reject NUL baseline ID", x.b, x.n, POL_IO_READ_BAD);
        struct tbid blu[2] = { { idb, 7 }, { ida, 7 } };
        tb_make(&x, 0, tok, 4, blu, 2, NULL, 0, NULL, 0, 1);
        expect_read("reject unsorted baseline", x.b, x.n, POL_IO_READ_BAD);
        struct tbid bld[2] = { { ida, 7 }, { ida, 7 } };
        tb_make(&x, 0, tok, 4, bld, 2, NULL, 0, NULL, 0, 1);
        expect_read("reject duplicate baseline", x.b, x.n, POL_IO_READ_BAD);
    }

    /* header counts beyond limits */
    tb_hdr(&t, 0, tok, 4, 0);
    tb_u32(&t, 1025);
    tb_u32(&t, 0);
    tb_crc(&t);
    expect_read("reject entries_n 1025", t.b, t.n, POL_IO_READ_BAD);
    tb_hdr(&t, 0, tok, 4, 0);
    tb_u32(&t, 0);
    tb_u32(&t, 129);
    tb_crc(&t);
    expect_read("reject intro_n 129", t.b, t.n, POL_IO_READ_BAD);

    /* entry field negatives */
    {
        struct tb x;
        struct tent e = eok;
        struct tstat st = sok;
        /* key length 0 */
        e = eok;
        e.key_len = 0;
        tb_make(&x, 0, tok, 4, NULL, 0, &e, 1, NULL, 0, 1);
        expect_read("reject key_len 0", x.b, x.n, POL_IO_READ_BAD);
        uint8_t big_key[289];
        memset(big_key, 'k', sizeof big_key);
        e = eok;
        e.key = big_key;
        e.key_len = 289;
        tb_make(&x, 0, tok, 4, NULL, 0, &e, 1, NULL, 0, 1);
        expect_read("reject key_len 289", x.b, x.n, POL_IO_READ_BAD);
        e = eok;
        e.key = (const uint8_t *)"host:\0a|route:wan1";
        e.key_len = 18;
        tb_make(&x, 0, tok, 4, NULL, 0, &e, 1, NULL, 0, 1);
        expect_read("reject NUL key", x.b, x.n, POL_IO_READ_BAD);
        /* hosts */
        const uint8_t hl0[1] = { 0 };
        e = eok;
        e.host_lens = hl0;
        tb_make(&x, 0, tok, 4, NULL, 0, &e, 1, NULL, 0, 1);
        expect_read("reject host_len 0", x.b, x.n, POL_IO_READ_BAD);
        const uint8_t hl96[1] = { 96 };
        char host96[96];
        memset(host96, 'h', sizeof host96);
        const char *host96p[1] = { host96 };
        e = eok;
        e.hosts = host96p;
        e.host_lens = hl96;
        tb_make(&x, 0, tok, 4, NULL, 0, &e, 1, NULL, 0, 1);
        expect_read("reject host_len 96", x.b, x.n, POL_IO_READ_BAD);
        const char *nine_hosts[9];
        const uint8_t nine_lens[9] = { 6, 6, 6, 6, 6, 6, 6, 6, 6 };
        for (int hi = 0; hi < 9; hi++) nine_hosts[hi] = "host:a";
        e = eok;
        e.hosts = nine_hosts;
        e.host_lens = nine_lens;
        e.nhosts = 9;
        tb_make(&x, 0, tok, 4, NULL, 0, &e, 1, NULL, 0, 1);
        expect_read("reject hosts_n 9", x.b, x.n, POL_IO_READ_BAD);
        e = eok;
        e.hosts = hosts1;
        const char *dup_hosts[2] = { "host:a", "host:a" };
        const uint8_t dup_lens[2] = { 6, 6 };
        e.hosts = dup_hosts;
        e.host_lens = dup_lens;
        e.nhosts = 2;
        tb_make(&x, 0, tok, 4, NULL, 0, &e, 1, NULL, 0, 1);
        expect_read("reject duplicate host", x.b, x.n, POL_IO_READ_BAD);
        const char *nul_hosts[1] = { "ho\0st" };
        const uint8_t nul_hl[1] = { 6 };
        e = eok;
        e.hosts = nul_hosts;
        e.host_lens = nul_hl;
        tb_make(&x, 0, tok, 4, NULL, 0, &e, 1, NULL, 0, 1);
        expect_read("reject NUL host", x.b, x.n, POL_IO_READ_BAD);
        /* stats */
        e = eok;
        e.nstats = 0;
        tb_make(&x, 0, tok, 4, NULL, 0, &e, 1, NULL, 0, 1);
        expect_read("reject stats_n 0", x.b, x.n, POL_IO_READ_BAD);
        tb_hdr(&x, 0, tok, 4, 0);
        tb_u32(&x, 1);
        tb_u32(&x, 0);
        tb_u16(&x, 17);
        tb_bytes(&x, "host:a|route:wan1", 17);
        tb_u64(&x, 10);
        tb_u64(&x, 5);
        tb_u8(&x, 0);      /* hosts_n */
        tb_u16(&x, 1025);  /* stats_n over POLICY_FORMAT_MAX_STATS */
        tb_crc(&x);
        expect_read("reject stats_n 1025", x.b, x.n, POL_IO_READ_BAD);
        e = eok;
        st = sok;
        st.n = 0;
        e.stats = &st;
        tb_make(&x, 0, tok, 4, NULL, 0, &e, 1, NULL, 0, 1);
        expect_read("reject stat n=0", x.b, x.n, POL_IO_READ_BAD);
        st = sok;
        st.s = 3;
        tb_make(&x, 0, tok, 4, NULL, 0, &e, 1, NULL, 0, 1);
        expect_read("reject stat s>n", x.b, x.n, POL_IO_READ_BAD);
        st = sok;
        st.id_len = 0;
        tb_make(&x, 0, tok, 4, NULL, 0, &e, 1, NULL, 0, 1);
        expect_read("reject stat id_len 0", x.b, x.n, POL_IO_READ_BAD);
        uint8_t big_stat_id[129];
        memset(big_stat_id, 'i', sizeof big_stat_id);
        st = sok;
        st.id = big_stat_id;
        st.id_len = 129;
        tb_make(&x, 0, tok, 4, NULL, 0, &e, 1, NULL, 0, 1);
        expect_read("reject stat id_len 129", x.b, x.n, POL_IO_READ_BAD);
        const uint8_t snid[3] = { 'a', 0, 'b' };
        st = sok;
        st.id = snid;
        st.id_len = 3;
        tb_make(&x, 0, tok, 4, NULL, 0, &e, 1, NULL, 0, 1);
        expect_read("reject NUL stat ID", x.b, x.n, POL_IO_READ_BAD);
        struct tstat two[2] = { sok, sok };
        e = eok;
        e.stats = two;
        e.nstats = 2;
        tb_make(&x, 0, tok, 4, NULL, 0, &e, 1, NULL, 0, 1);
        expect_read("reject duplicate stat ID", x.b, x.n, POL_IO_READ_BAD);
        two[0].id = idb;
        two[1].id = ida;
        tb_make(&x, 0, tok, 4, NULL, 0, &e, 1, NULL, 0, 1);
        expect_read("reject unsorted stats", x.b, x.n, POL_IO_READ_BAD);
        st = sok;
        st.rlen = 24;
        st.reason = "abcdefghijklmnopqrstuvwx";
        e.stats = &st;
        e.nstats = 1;
        tb_make(&x, 0, tok, 4, NULL, 0, &e, 1, NULL, 0, 1);
        expect_read("reject reason_len 24", x.b, x.n, POL_IO_READ_BAD);
        st = sok;
        st.reason = "o\0k";
        st.rlen = 3;
        tb_make(&x, 0, tok, 4, NULL, 0, &e, 1, NULL, 0, 1);
        expect_read("reject NUL reason", x.b, x.n, POL_IO_READ_BAD);
        /* truncated entry body */
        tb_hdr(&x, 0, tok, 4, 0);
        tb_u32(&x, 1);
        tb_u32(&x, 0);
        tb_crc(&x);
        expect_read("reject truncated entry body", x.b, x.n, POL_IO_READ_BAD);
        /* duplicate/unsorted entries */
        struct tent ents[2];
        ents[0] = eok;
        ents[1] = eok;
        tb_make(&x, 0, tok, 4, NULL, 0, ents, 2, NULL, 0, 1);
        expect_read("reject duplicate entry key", x.b, x.n, POL_IO_READ_BAD);
        const uint8_t ekeyb[] = "house|route:wan1";
        struct tstat sokb = sok;
        sokb.id = idb;
        struct tent eb = eok;
        eb.key = ekeyb;
        eb.key_len = 16;
        eb.stats = &sokb;
        eb.hosts = NULL;
        eb.nhosts = 0;
        ents[0] = eb;
        ents[1] = eok;
        tb_make(&x, 0, tok, 4, NULL, 0, ents, 2, NULL, 0, 1);
        expect_read("reject unsorted entries", x.b, x.n, POL_IO_READ_BAD);
        /* intro negatives */
        struct tintro it = iok;
        it.proto = 2;
        tb_make(&x, 0, tok, 4, NULL, 0, NULL, 0, &it, 1, 1);
        expect_read("reject intro proto 2", x.b, x.n, POL_IO_READ_BAD);
        uint8_t route16[16];
        memset(route16, 'r', sizeof route16);
        it = iok;
        it.route = route16;
        it.route_len = 16;
        tb_make(&x, 0, tok, 4, NULL, 0, NULL, 0, &it, 1, 1);
        expect_read("reject intro route_len 16", x.b, x.n, POL_IO_READ_BAD);
        const uint8_t rnul[4] = { 'w', 0, 'n', '1' };
        it = iok;
        it.route = rnul;
        tb_make(&x, 0, tok, 4, NULL, 0, NULL, 0, &it, 1, 1);
        expect_read("reject NUL intro route", x.b, x.n, POL_IO_READ_BAD);
        it = iok;
        it.host_len = 0;
        tb_make(&x, 0, tok, 4, NULL, 0, NULL, 0, &it, 1, 1);
        expect_read("reject intro host_len 0", x.b, x.n, POL_IO_READ_BAD);
        char host254[254];
        memset(host254, 'h', sizeof host254);
        it = iok;
        it.host = host254;
        it.host_len = 254;
        tb_make(&x, 0, tok, 4, NULL, 0, NULL, 0, &it, 1, 1);
        expect_read("reject intro host_len 254", x.b, x.n, POL_IO_READ_BAD);
        it = iok;
        it.host = "a\0example";
        tb_make(&x, 0, tok, 4, NULL, 0, NULL, 0, &it, 1, 1);
        expect_read("reject NUL intro host", x.b, x.n, POL_IO_READ_BAD);
        uint64_t tried33[33];
        for (int ti = 0; ti < 33; ti++) tried33[ti] = (uint64_t)ti;
        it = iok;
        it.tried = tried33;
        it.ntried = 33;
        tb_make(&x, 0, tok, 4, NULL, 0, NULL, 0, &it, 1, 1);
        expect_read("reject intro tried_n 33", x.b, x.n, POL_IO_READ_BAD);
        uint64_t badtried[2] = { 2, 1 };
        it = iok;
        it.tried = badtried;
        it.ntried = 2;
        tb_make(&x, 0, tok, 4, NULL, 0, NULL, 0, &it, 1, 1);
        expect_read("reject intro tried unsorted", x.b, x.n, POL_IO_READ_BAD);
        badtried[0] = 2;
        badtried[1] = 2;
        tb_make(&x, 0, tok, 4, NULL, 0, NULL, 0, &it, 1, 1);
        expect_read("reject intro tried duplicate", x.b, x.n, POL_IO_READ_BAD);
        struct tintro ints[2] = { iok2, iok };
        tb_make(&x, 0, tok, 4, NULL, 0, NULL, 0, ints, 2, 1);
        expect_read("reject intro unsorted (proto 1 before 0)", x.b, x.n, POL_IO_READ_BAD);
        ints[0] = iok;
        ints[1] = iok;
        tb_make(&x, 0, tok, 4, NULL, 0, NULL, 0, ints, 2, 1);
        expect_read("reject duplicate intro key", x.b, x.n, POL_IO_READ_BAD);
        /* intro order: same proto, route sorted before host */
        struct tintro same_proto[2];
        same_proto[0] = iok;
        same_proto[1] = iok;
        same_proto[1].route = tok;
        same_proto[1].route_len = 4;
        same_proto[1].host = "a.example";
        same_proto[1].host_len = 9;
        same_proto[1].tried = NULL;
        same_proto[1].ntried = 0;
        tb_make(&x, 0, tok, 4, NULL, 0, NULL, 0, same_proto, 2, 1);
        expect_read("reject duplicate (proto,route,host)", x.b, x.n, POL_IO_READ_BAD);
    }

    /* filesystem errors / sizes */
    unlink(tpath("case.bin"));
    memset(&doc, 0, sizeof doc);
    check("missing file -> MISSING", POL_IO_READ_MISSING,
          pol_io_read_file(tpath("case.bin"), NULL, &doc, why, sizeof why));
    check("null path -> INVAL", POL_IO_READ_INVAL, pol_io_read_file(NULL, NULL, &doc, why, sizeof why));
    check("empty path -> INVAL", POL_IO_READ_INVAL, pol_io_read_file("", NULL, &doc, why, sizeof why));
    check("null out -> INVAL", POL_IO_READ_INVAL, pol_io_read_file(tpath("case.bin"), NULL, NULL, why, sizeof why));
    check("directory -> BAD", POL_IO_READ_BAD, pol_io_read_file(g_dir, NULL, &doc, why, sizeof why));

    const char *over = tpath("over.policy");
    int ofd = open(over, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    check("create oversize sparse", 1, ofd >= 0 && ftruncate(ofd, (off_t)POLICY_FILE_MAX + 1) == 0);
    if (ofd >= 0) close(ofd);
    struct astat ast;
    memset(&ast, 0, sizeof ast);
    ast.fail_on = -1;
    pol_io_alloc_t al = { .ctx = &ast, .alloc = astat_alloc, .free = astat_free };
    pol_io_read_opts_t ropts = { .alloc = &al };
    check("oversize file -> TOO_LARGE", POL_IO_READ_TOO_LARGE, pol_io_read_file(over, &ropts, &doc, why, sizeof why));
    check("oversize rejected before allocation", 0, (long)ast.allocs);
    unlink(over);

    /* tiny staging cap -> TOO_LARGE, staging freed */
    size_t glen = 0;
    uint8_t *golden = hex_decode(G1_HEX, &glen);
    memset(&ast, 0, sizeof ast);
    ast.fail_on = -1;
    ropts.alloc = &al;
    ropts.staging_cap = 128;
    check("tiny staging cap -> TOO_LARGE", POL_IO_READ_TOO_LARGE,
          read_doc_file(golden, glen, &ropts, &doc, why, sizeof why));
    check("tiny staging cap frees all allocations", 1, ast.cur == 0 && ast.allocs > 0 && ast.allocs == ast.frees);
    check("tiny staging cap peak bounded", 1, ast.peak <= POLICY_IO_BUF + 2048 + 128);
    ropts.staging_cap = 0;

    /* allocator OOM paths: fail at every allocation up to the real count */
    memset(&ast, 0, sizeof ast);
    ast.fail_on = -1;
    ropts.staging_cap = 0;
    check("count-alloc read G1 ok", POL_IO_READ_OK, read_doc_file(golden, glen, &ropts, &doc, why, sizeof why));
    size_t n_allocs = ast.allocs;
    check("G1 decode uses 2..8 bounded allocations", 1, n_allocs >= 2 && n_allocs <= 8);
    pol_io_doc_free(&doc);
    check("count-alloc read frees everything", 1, ast.cur == 0);
    for (size_t fail_at = 0; fail_at <= n_allocs; fail_at++) {
        memset(&ast, 0, sizeof ast);
        ast.fail_on = (int)fail_at;
        ropts.staging_cap = 0;
        pol_io_read_result_t r = read_doc_file(golden, glen, &ropts, &doc, why, sizeof why);
        if (fail_at < n_allocs) {
            check("OOM injection -> OOM", POL_IO_READ_OOM, r);
            check("OOM injection frees everything", 1, ast.cur == 0);
        } else {
            check("all allocations allowed -> OK", POL_IO_READ_OK, r);
            pol_io_doc_free(&doc);
            check("allowed read frees everything after doc_free", 1, ast.cur == 0);
        }
    }

    /* streaming peak: single 16 KiB read context + staging only; zero leak */
    memset(&ast, 0, sizeof ast);
    ast.fail_on = -1;
    ropts.staging_cap = 0;
    check("peak read G1 ok", POL_IO_READ_OK, read_doc_file(golden, glen, &ropts, &doc, why, sizeof why));
    if (!(ast.peak == ast.cur && ast.peak <= POLICY_IO_BUF + 2048 + doc.pool_total)) {
        printf("     peak=%zu cur=%zu pool_total=%zu max_single=%zu\n", ast.peak, ast.cur, doc.pool_total,
               ast.max_single);
    }
    check("peak read uses one 16 KiB context + staging", 1,
          ast.cur == doc.pool_total && ast.peak > ast.cur &&
              ast.peak <= POLICY_IO_BUF + 2048 + doc.pool_total);
    check("read work allocation <= 16 KiB + header", 1, ast.max_single <= POLICY_IO_BUF + 2048);
    check("staging within default cap", 1, doc.pool_total <= POLICY_IO_STAGING_CAP);
    pol_io_doc_free(&doc);
    check("peak read frees everything", 1, ast.cur == 0 && ast.allocs == ast.frees);

    /* change between passes: rewrite, truncate, append, replace */
    for (int mode = 0; mode < 5; mode++) {
        const char *cp = tpath("chg.policy");
        check("write change test base", 0, write_file(cp, golden, glen));
        struct chg_ctx cc = { cp, golden, glen, mode };
        pol_io_read_hooks_t hk = { .ud = &cc, .between_passes = chg_between };
        pol_io_read_opts_t o2 = { .hooks = &hk };
        memset(&doc, 0, sizeof doc);
        pol_io_read_result_t r = pol_io_read_file(cp, &o2, &doc, why, sizeof why);
        check("change between passes rejected", POL_IO_READ_BAD, r);
        pol_io_doc_free(&doc);
        unlink(cp);
    }
    for (int mode = 1; mode < 4; mode++) {
        const char *cp = tpath("chg2.policy");
        check("write change test base2", 0, write_file(cp, golden, glen));
        struct chg_ctx cc = { cp, golden, glen, mode };
        pol_io_read_hooks_t hk = { .ud = &cc, .after_decode = chg_after };
        pol_io_read_opts_t o2 = { .hooks = &hk };
        memset(&doc, 0, sizeof doc);
        pol_io_read_result_t r = pol_io_read_file(cp, &o2, &doc, why, sizeof why);
        check("change after decode rejected", POL_IO_READ_BAD, r);
        pol_io_doc_free(&doc);
        unlink(cp);
    }
    free(golden);
}

/* Hook implementations for change-during-read tests. */
static void chg_do(struct chg_ctx *c) {
    if (c->mode == 0) {
        /* in-place rewrite same size, different token byte */
        uint8_t *copy = malloc(c->len);
        if (!copy) return;
        memcpy(copy, c->data, c->len);
        copy[9] = 'x';
        write_file(c->path, copy, c->len);
        free(copy);
    } else if (c->mode == 1) {
        if (truncate(c->path, (off_t)(c->len - 5)) != 0) return;
    } else if (c->mode == 2) {
        int fd = open(c->path, O_WRONLY | O_APPEND);
        if (fd >= 0) {
            uint8_t z = 0;
            ssize_t w = write(fd, &z, 1);
            (void)w;
            close(fd);
        }
    } else if (c->mode == 3) {
        /* replace path with a new inode containing valid bytes */
        char alt[300];
        snprintf(alt, sizeof alt, "%s.alt", c->path);
        write_file(alt, c->data, c->len);
        (void)rename(alt, c->path);
    } else {
        /* in-place rewrite of an entry body byte, same size/header */
        uint8_t *copy = malloc(c->len);
        if (!copy) return;
        memcpy(copy, c->data, c->len);
        copy[c->len > 120 ? 100 : 0] ^= 0x40;
        write_file(c->path, copy, c->len);
        free(copy);
    }
}
static void chg_between(void *ud) {
    chg_do((struct chg_ctx *)ud);
}
static void chg_after(void *ud) {
    chg_do((struct chg_ctx *)ud);
}

/* ---- unknown ID filter ---- */

static int known_cb(void *ud, const uint8_t *id, size_t len) {
    const char *known = ud;
    size_t kl = strlen(known);
    return len == kl && memcmp(id, known, len) == 0;
}

static void unknown_id_filter(void) {
    size_t glen = 0;
    uint8_t *golden = hex_decode(G1_HEX, &glen);
    pol_io_doc_t doc;
    char why[160];
    const char *p = tpath("filter.policy");
    write_file(p, golden, glen);
    check("filter read ok", POL_IO_READ_OK, pol_io_read_file(p, NULL, &doc, why, sizeof why));
    /* Keep only d1:aaaa: baseline drops 3, entry0 keeps 1 stat (drops d2:dddd),
       entry1 drops (d1:bbbb unknown), entry2 drops (d1:cccc unknown). */
    pol_io_filter_diag_t dg;
    pol_io_doc_filter_unknown(&doc, known_cb, (void *)"d1:aaaa", &dg);
    check("filter baseline kept 1 dropped 3", 1, doc.baseline_n == 1 && dg.baseline_dropped == 3);
    check("filter baseline kept id", 1, doc.baseline_n == 1 && doc.baseline[0].len == 7 &&
                                            memcmp(doc.baseline[0].data, "d1:aaaa", 7) == 0);
    check("filter entries kept 1 dropped 2", 1, doc.entries_n == 1 && dg.entries_dropped == 2);
    check("filter stats kept 1 dropped 3", 1, doc.entries_n == 1 && doc.entries[0].stats_n == 1 &&
                                                dg.stats_dropped == 3);
    check("filter kept key entry0", 1, doc.entries_n == 1 && strcmp(doc.entries[0].key, "global|route:wan1") == 0);
    check("filter kept known stat", 1, doc.entries_n == 1 &&
                                          memcmp(doc.entries[0].stats[0].id.data, "d1:aaaa", 7) == 0);
    struct ebuf b = { .fail_after = -1 };
    check("re-encode filtered doc ok", 0, pol_io_encode_doc(&doc, ebuf_emit, &b));
    check("filtered doc encodes cleanly", 1, b.n > 23 && b.n < glen);
    ebuf_free(&b);
    pol_io_doc_free(&doc);
    unlink(p);

    /* TOMBSTONE and known==NULL unchanged. */
    size_t tlen = 0;
    uint8_t *tomb = hex_decode(TOMB_HEX, &tlen);
    write_file(p, tomb, tlen);
    check("filter tombstone read ok", POL_IO_READ_OK, pol_io_read_file(p, NULL, &doc, why, sizeof why));
    pol_io_doc_filter_unknown(&doc, known_cb, (void *)"d1:aaaa", &dg);
    check("filter tombstone unchanged", 1, doc.flags == (FIRC_POLICY_FLAG_TOMBSTONE | FIRC_POLICY_FLAG_CLEARED) &&
                                              doc.baseline_n == 0 && doc.entries_n == 0 && dg.baseline_dropped == 0);
    pol_io_doc_free(&doc);
    unlink(p);
    write_file(p, golden, glen);
    check("filter null known read ok", POL_IO_READ_OK, pol_io_read_file(p, NULL, &doc, why, sizeof why));
    pol_io_doc_filter_unknown(&doc, NULL, NULL, &dg);
    check("filter null known keeps all", 1, doc.baseline_n == 4 && doc.entries_n == 3);
    pol_io_doc_free(&doc);
    unlink(p);
    free(tomb);
    free(golden);
}

/* ---- real PR-1 D1 descriptors as baseline ---- */

static uint8_t *read_fixture_bytes(const char *name, size_t *len_out) {
    char path[1024];
    snprintf(path, sizeof path, "%s/%s", D2_TEST_FIXTURE_DIR, name);
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz < 0) {
        fclose(f);
        return NULL;
    }
    uint8_t *b = malloc((size_t)sz + 1);
    if (!b) {
        fclose(f);
        return NULL;
    }
    size_t got = fread(b, 1, (size_t)sz, f);
    fclose(f);
    if (got != (size_t)sz) {
        free(b);
        return NULL;
    }
    *len_out = got;
    return b;
}

static void real_d1_baseline(void) {
    size_t flen = 0;
    uint8_t *flow = read_fixture_bytes("d2_flow.snap", &flen);
    check("d2_flow fixture exists", 1, flow != NULL && flen > 64);
    if (!flow) return;
    d2_registry_t reg;
    firc_strategy_error_t err;
    check("registry loads fixture", FIRC_OK,
          d2_registry_load_bytes(flow, flen, D2_REGISTRY_GRANT_NONE, NULL, &reg, &err));
    const firc_snapshot_t *snap = d2_registry_snapshot(&reg);
    check("fixture 72 entries", 72, (long)d2_registry_count(&reg));
    pol_io_id_t bl[71];
    size_t nbl = 0;
    int noop_tcp = 0, noop_quic = 0;
    const char *d2id = NULL;
    const char *tcp0 = "d1:259bea637e64e6d3af65d7fe4b0ad5cf0dd9f50f9f21f89501931755ae5b650b";
    const char *quic0 = "d1:785db20edb9c978cfbba7a2de2d11efa313bdc19034321fe289e23d045119227";
    for (size_t i = 0; i < snap->count; i++) {
        const firc_snapshot_entry_t *e = &snap->entries[i];
        if (e->source == FIRC_SOURCE_BUILTIN_D1) {
            size_t l = strlen(e->id);
            if (!(l == 67 && l <= POLICY_ID_MAX)) {
                check("D1 ID canonical length 67", 67, (long)l);
            }
            if (nbl < 71) {
                bl[nbl].data = (const uint8_t *)e->id;
                bl[nbl].len = (uint8_t)l;
                nbl++;
            }
            if (strcmp(e->id, tcp0) == 0) noop_tcp = 1;
            if (strcmp(e->id, quic0) == 0) noop_quic = 1;
        } else if (e->source == FIRC_SOURCE_EXTERNAL_D2) {
            d2id = e->id;
        }
    }
    check("71 D1 descriptors", 71, (long)nbl);
    check("both no-op slot-0 IDs present in baseline", 1, noop_tcp && noop_quic);
    check("D2 fixture id present", 1, d2id != NULL && strlen(d2id) == 67);

    /* Baseline sorted? Snapshot entries are sorted by ID already. */
    int sorted = 1;
    for (size_t i = 1; i < nbl; i++) {
        size_t a = bl[i - 1].len, b = bl[i].len;
        size_t m = a < b ? a : b;
        int c = memcmp(bl[i - 1].data, bl[i].data, m);
        if (c > 0 || (c == 0 && a >= b)) sorted = 0;
    }
    check("D1 descriptor IDs sorted", 1, sorted);

    pol_io_stat_t st[2];
    memset(st, 0, sizeof st);
    st[0].id = bl[0]; /* TCP slot 0 no-op */
    st[0].s = 4;
    st[0].n = 6;
    st[0].ewma_ms = 1.25;
    st[0].ewma_us = 0;
    st[0].reason = "ok";
    st[0].reason_len = 2;
    st[1].id.data = (const uint8_t *)d2id;
    st[1].id.len = (uint8_t)strlen(d2id);
    st[1].s = 2;
    st[1].n = 3;
    st[1].ewma_ms = 0.0;
    st[1].reason = "ok";
    st[1].reason_len = 2;
    /* Sort stats by ID: d1: < d2: so order is already ascending. */
    pol_io_entry_t ent;
    memset(&ent, 0, sizeof ent);
    ent.key = "host:example.com|route:wan1";
    ent.key_len = (uint16_t)strlen(ent.key);
    ent.updated = 123456;
    ent.switched = 123400;
    ent.hosts_n = 1;
    ent.hosts[0] = "host:example.com";
    ent.host_len[0] = 16;
    ent.stats_n = 2;
    ent.stats = st;

    pol_io_doc_t doc;
    memset(&doc, 0, sizeof doc);
    doc.version = 1;
    doc.flags = 0;
    doc.token = "wan1";
    doc.token_len = 4;
    doc.baseline_n = (uint16_t)nbl;
    doc.baseline = bl;
    doc.entries_n = 1;
    doc.entries = &ent;
    struct ebuf b = { .fail_after = -1 };
    check("encode doc with real 71 D1 IDs ok", 0, pol_io_encode_doc(&doc, ebuf_emit, &b));
    const char *p = tpath("real.policy");
    write_file(p, b.p, b.n);
    pol_io_doc_t rd;
    char why[160];
    check("decode doc with real 71 D1 IDs ok", POL_IO_READ_OK, pol_io_read_file(p, NULL, &rd, why, sizeof why));
    check("real baseline roundtrip count", 71, rd.baseline_n);
    int same = 1;
    for (size_t i = 0; i < nbl && i < rd.baseline_n; i++) {
        if (rd.baseline[i].len != bl[i].len || memcmp(rd.baseline[i].data, bl[i].data, bl[i].len) != 0)
            same = 0;
    }
    check("real baseline IDs byte-identical", 1, same);
    check("real stat ewma exact", 1, rd.entries_n == 1 && rd.entries[0].stats_n == 2 &&
                                         rd.entries[0].stats[0].ewma_us == 1250 &&
                                         rd.entries[0].stats[0].ewma_ms == 1.25);
    struct ebuf b2 = { .fail_after = -1 };
    check("re-encode real-ID doc ok", 0, pol_io_encode_doc(&rd, ebuf_emit, &b2));
    check("real-ID doc byte-identical roundtrip", 1, b2.n == b.n && memcmp(b2.p, b.p, b.n) == 0);
    ebuf_free(&b2);
    pol_io_doc_free(&rd);
    unlink(p);
    ebuf_free(&b);
    d2_registry_free(&reg);
    free(flow);
}

static void clean_tmp_dir(void) {
    DIR *d = opendir(g_dir);
    if (d) {
        struct dirent *e;
        char p[512];
        while ((e = readdir(d)) != NULL) {
            if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0) continue;
            snprintf(p, sizeof p, "%s/%s", g_dir, e->d_name);
            unlink(p);
        }
        closedir(d);
    }
    rmdir(g_dir);
}

int main(void) {
    char tmpl[] = "/tmp/dsypolicyio.XXXXXX";
    char *d = mkdtemp(tmpl);
    if (!d) {
        printf("mkdtemp failed: %s\n", strerror(errno));
        return 1;
    }
    snprintf(g_dir, sizeof g_dir, "%s", d);
    golden_encode_g1();
    golden_encode_g2_and_tombstone();
    golden_decode_and_roundtrip();
    golden_decode_tombstone_and_g2();
    ewma_rules();
    streaming_writer_equivalence();
    encoder_rejects_noncanonical();
    decoder_negatives();
    unknown_id_filter();
    real_d1_baseline();
    clean_tmp_dir();
    return unit_done("dsypolicyiomatch");
}
