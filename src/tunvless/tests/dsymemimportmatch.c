#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "unit.h"
#include "../src/desync/dsymem.h"

static char g_dir[64];
static char g_path[256];

static const char *tpath(const char *name) {
    snprintf(g_path, sizeof g_path, "%s/%s", g_dir, name);
    return g_path;
}

static int write_file(const char *path, const void *data, size_t n) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return -1;
    const uint8_t *p = data;
    size_t off = 0;
    while (off < n) {
        ssize_t w = write(fd, p + off, n - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        if (w == 0) {
            close(fd);
            return -1;
        }
        off += (size_t)w;
    }
    return close(fd) == 0 ? 0 : -1;
}

static uint8_t *read_file(const char *path, size_t *n_out) {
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

static uint32_t test_crc(const uint8_t *p, size_t n) {
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; i++) {
        c ^= p[i];
        for (int k = 0; k < 8; k++) c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1u)));
    }
    return ~c;
}

/* ---- collector visitor ---- */

struct cslot {
    uint8_t slot;
    uint32_t s, n;
    double ewma_ms;
    uint32_t ewma_us;
    char reason[24];
};

struct centry {
    char key[288];
    enum dsy_proto proto;
    uint64_t updated, switched;
    size_t nhosts;
    char hosts[8][96];
    size_t ns;
    struct cslot slots[46];
};

struct collector {
    char token[16];
    int token_calls;
    int entries_n;
    int ended_entries;
    int dropped_n;
    char dropped_keys[16][288];
    int end_calls;
    int end_dropped_any;
    int abort_token;
    int abort_entry;
    int abort_slot_at;
    int abort_entry_end;
    int slots_seen;
    int bad_key_order;
    struct centry entries[1024];
};

static struct collector g_col;

static void col_reset(struct collector *c) {
    memset(c, 0, sizeof *c);
    c->abort_slot_at = -1;
}

static int col_token(void *ud, const char *token) {
    struct collector *c = ud;
    c->token_calls++;
    snprintf(c->token, sizeof c->token, "%s", token);
    return c->abort_token ? 1 : 0;
}

static int col_entry(void *ud, const char *key, uint64_t updated, uint64_t switched,
                     const char *const *hosts, size_t nhosts) {
    struct collector *c = ud;
    if (c->abort_entry) return 1;
    if (c->entries_n >= 1024) return 1;
    struct centry *e = &c->entries[c->entries_n++];
    snprintf(e->key, sizeof e->key, "%s", key);
    e->updated = updated;
    e->switched = switched;
    e->nhosts = nhosts > 8 ? 8 : nhosts;
    for (size_t i = 0; i < e->nhosts; i++) snprintf(e->hosts[i], sizeof e->hosts[i], "%s", hosts[i]);
    e->ns = 0;
    return 0;
}

static int col_slot(void *ud, const char *key, enum dsy_proto proto, uint8_t slot, uint32_t s, uint32_t n,
                    double ewma_ms, uint32_t ewma_us, const char *reason) {
    struct collector *c = ud;
    if (c->abort_slot_at >= 0 && c->slots_seen >= c->abort_slot_at) return 1;
    c->slots_seen++;
    if (c->entries_n <= 0) return 1;
    struct centry *e = &c->entries[c->entries_n - 1];
    if (strcmp(e->key, key) != 0) c->bad_key_order = 1;
    e->proto = proto;
    if (e->ns >= 46) return 1;
    struct cslot *sl = &e->slots[e->ns++];
    sl->slot = slot;
    sl->s = s;
    sl->n = n;
    sl->ewma_ms = ewma_ms;
    sl->ewma_us = ewma_us;
    snprintf(sl->reason, sizeof sl->reason, "%s", reason);
    return 0;
}

static int col_entry_end(void *ud, const char *key) {
    struct collector *c = ud;
    (void)key;
    if (c->abort_entry_end) return 1;
    c->ended_entries++;
    return 0;
}

static void col_dropped(void *ud, const char *key) {
    struct collector *c = ud;
    if (c->dropped_n < 16) snprintf(c->dropped_keys[c->dropped_n], sizeof c->dropped_keys[0], "%s", key);
    c->dropped_n++;
}

static void col_end(void *ud, int dropped_any) {
    struct collector *c = ud;
    c->end_calls++;
    c->end_dropped_any = dropped_any;
}

static const struct dsymem_import_visitor g_vis = {
    .token = col_token,
    .entry = col_entry,
    .slot = col_slot,
    .entry_end = col_entry_end,
    .dropped = col_dropped,
    .end = col_end,
};

static struct centry *find_entry(struct collector *c, const char *key) {
    for (int i = 0; i < c->entries_n; i++)
        if (strcmp(c->entries[i].key, key) == 0) return &c->entries[i];
    return NULL;
}

static struct cslot *find_slot(struct centry *e, uint8_t id) {
    for (size_t i = 0; i < e->ns; i++)
        if (e->slots[i].slot == id) return &e->slots[i];
    return NULL;
}

/* ---- v3 test-side wire builder ---- */

struct vb {
    uint8_t *b;
    size_t n, cap;
    int ov;
};

static void vb_bytes(struct vb *v, const void *p, size_t n) {
    if (v->ov || v->n + n > v->cap) {
        v->ov = 1;
        return;
    }
    if (n > 0) memcpy(v->b + v->n, p, n);
    v->n += n;
}

static void vb_u8(struct vb *v, uint32_t x) {
    uint8_t b = (uint8_t)x;
    vb_bytes(v, &b, 1);
}

static void vb_u16(struct vb *v, uint32_t x) {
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

static void vb_crc(struct vb *v) {
    if (v->ov) return;
    uint32_t c = test_crc(v->b, v->n);
    vb_u32(v, c);
}

struct vslot {
    uint8_t id;
    uint32_t s, n, ew;
    const char *reason;
    uint8_t rlen;
};

struct vent {
    const char *key;
    uint16_t key_len;
    uint64_t updated, switched;
    const char *hosts[9];
    uint8_t host_lens[9];
    uint8_t nhosts;
    const struct vslot *slots;
    uint8_t nslots;
};

static void vb_entry(struct vb *v, const struct vent *e) {
    vb_u16(v, e->key_len);
    vb_bytes(v, e->key, e->key_len);
    vb_u64(v, e->updated);
    vb_u64(v, e->switched);
    vb_u8(v, e->nhosts);
    for (uint8_t i = 0; i < e->nhosts; i++) {
        vb_u8(v, e->host_lens[i]);
        vb_bytes(v, e->hosts[i], e->host_lens[i]);
    }
    vb_u8(v, e->nslots);
    for (uint8_t i = 0; i < e->nslots; i++) {
        vb_u8(v, e->slots[i].id);
        vb_u32(v, e->slots[i].s);
        vb_u32(v, e->slots[i].n);
        vb_u32(v, e->slots[i].ew);
        vb_u8(v, e->slots[i].rlen);
        vb_bytes(v, e->slots[i].reason, e->slots[i].rlen);
    }
}

static void vb_file(struct vb *v, const void *token, uint8_t tlen, uint32_t declared_count,
                    const struct vent *es, uint32_t ne, int add_crc) {
    v->n = 0;
    v->ov = 0;
    vb_bytes(v, "DSYM", 4);
    vb_u16(v, 3);
    vb_u8(v, tlen);
    vb_bytes(v, token, tlen);
    vb_u32(v, declared_count);
    for (uint32_t i = 0; i < ne; i++) vb_entry(v, &es[i]);
    if (add_crc) vb_crc(v);
}

static void vb_init(struct vb *v, size_t cap) {
    v->b = malloc(cap);
    v->cap = cap;
    v->n = 0;
    v->ov = 0;
}

static void vb_free(struct vb *v) {
    free(v->b);
    v->b = NULL;
    v->cap = 0;
}

/* ---- helpers to run import/legacy on a buffer ---- */

static enum dsymem_import_status import_buf(const char *name, const uint8_t *b, size_t n, uint64_t now,
                                            struct collector *c, char *why, size_t why_cap) {
    const char *p = tpath(name);
    if (write_file(p, b, n) != 0) return DSYM_IMPORT_IO;
    if (c) col_reset(c);
    return dsymem_import_read(p, now, c ? &g_vis : NULL, c, why, why_cap);
}

static long legacy_count(const char *name, const uint8_t *b, size_t n, uint64_t now) {
    const char *p = tpath(name);
    if (write_file(p, b, n) != 0) return -1;
    struct dsy_mem *m = dsymem_new(0);
    if (!m) return -2;
    (void)dsymem_load(m, p, now);
    long c = (long)dsymem_count(m);
    dsymem_free(m);
    return c;
}

/* ---- hooks for allocation and change-during-read tests ---- */

struct hctx {
    size_t cur, peak, allocs, frees;
    int fail_alloc;
    const char *path;
    uint8_t *data;
    size_t len;
    int mode;
};

struct hhdr {
    size_t size;
    max_align_t align;
};

static void *h_alloc(void *ud, size_t n) {
    struct hctx *h = ud;
    if (h->fail_alloc) return NULL;
    struct hhdr *x = malloc(sizeof *x + n);
    if (!x) return NULL;
    x->size = n;
    h->cur += n;
    h->allocs++;
    if (h->cur > h->peak) h->peak = h->cur;
    return x + 1;
}

static void h_free(void *ud, void *p) {
    if (!p) return;
    struct hctx *h = ud;
    struct hhdr *x = (struct hhdr *)p - 1;
    h->cur = h->cur >= x->size ? h->cur - x->size : 0;
    h->frees++;
    free(x);
}

static void h_mutate(struct hctx *h) {
    if (h->mode == 0) {
        uint8_t *copy = malloc(h->len);
        if (!copy) return;
        memcpy(copy, h->data, h->len);
        copy[h->len > 20 ? 12 : 0] ^= 0x55;
        write_file(h->path, copy, h->len);
        free(copy);
    } else if (h->mode == 1) {
        if (truncate(h->path, (off_t)(h->len - 6)) != 0) return;
    } else if (h->mode == 2) {
        int fd = open(h->path, O_WRONLY | O_APPEND);
        if (fd >= 0) {
            uint8_t z = 0;
            ssize_t w = write(fd, &z, 1);
            (void)w;
            close(fd);
        }
    } else {
        char alt[300];
        snprintf(alt, sizeof alt, "%s.alt", h->path);
        write_file(alt, h->data, h->len);
        (void)rename(alt, h->path);
    }
}

static void hook_between(void *ud) {
    h_mutate((struct hctx *)ud);
}

static void hook_after(void *ud) {
    h_mutate((struct hctx *)ud);
}

/* ---- tests ---- */

static void legacy_roundtrip_fixture(void) {
    const char *p = tpath("fixture.desync");
    unlink(p);
    struct dsy_mem *m = dsymem_new(0);
    check("new legacy mem", 1, m != NULL);
    dsymem_epoch_token(m, "wan1");
    /* TCP x.com slot 1: two wins 100ms, 600ms -> ewma 200ms; loss slot 5; win slot 0. */
    dsymem_record(m, DSY_TCP, "x.com", 1, 1, 100, "ok", 1000);
    dsymem_record(m, DSY_TCP, "x.com", 1, 1, 600, "ok", 1001);
    dsymem_record(m, DSY_TCP, "x.com", 5, 0, 0, "rst", 1002);
    dsymem_record(m, DSY_TCP, "x.com", 0, 1, 50, "ok", 1003);
    dsymem_record(m, DSY_QUIC, "q.example", 8, 1, 0, "ok", 1004);
    dsymem_record(m, DSY_QUIC, "q.example", 3, 0, 0, "silent", 1005);
    for (int i = 0; i < 4; i++) {
        char h[64];
        snprintf(h, sizeof h, "h%d.example.com", i % 2);
        dsymem_record(m, DSY_TCP, h, 6, 1, 0, "ok", 1010 + i);
    }
    check("legacy save fixture", 0, dsymem_save_due(m, p, 0, 0, 1));
    dsymem_free(m);

    size_t orig_len = 0;
    uint8_t *orig = read_file(p, &orig_len);
    check("fixture bytes read", 1, orig != NULL && orig_len > 15);
    struct stat st0, st1;
    stat(p, &st0);

    col_reset(&g_col);
    char why[160];
    enum dsymem_import_status st = dsymem_import_read(p, 2000, &g_vis, &g_col, why, sizeof why);
    check("import fixture OK", DSYM_IMPORT_OK, st);
    if (st != DSYM_IMPORT_OK) printf("     why: %s\n", why);
    check("token callback once", 1, g_col.token_calls == 1);
    check_str("import token wan1", "wan1", g_col.token);
    check("end callback once", 1, g_col.end_calls == 1 && g_col.end_dropped_any == 0);
    check("entries ended match entries", g_col.entries_n, g_col.ended_entries);
    check("no dropped entries", 0, g_col.dropped_n);

    struct dsy_mem *l = dsymem_new(0);
    check("legacy load fixture", 0, dsymem_load(l, p, 2000));
    check("import entry count equals legacy", (long)g_col.entries_n, (long)dsymem_count(l));
    char ltok[DSYMEM_TOKEN_MAX + 1];
    dsymem_token(l, ltok);
    check_str("legacy token matches", "wan1", ltok);

    struct centry *e = find_entry(&g_col, "host:x.com|route:wan1");
    check("x.com host entry present", 1, e != NULL);
    if (e) {
        check("x.com entry updated", 1003, (long)e->updated);
        check("x.com entry hosts", 1, e->nhosts == 1 && strcmp(e->hosts[0], "host:x.com") == 0);
        check("x.com proto tcp", DSY_TCP, e->proto);
        struct cslot *s1 = find_slot(e, 1);
        struct cslot *s5 = find_slot(e, 5);
        struct cslot *s0 = find_slot(e, 0);
        check("slot1 present", 1, s1 != NULL);
        if (s1) {
            check("slot1 s", 2, s1->s);
            check("slot1 n", 2, s1->n);
            check("slot1 ewma_us 200000", 200000, s1->ewma_us);
            check("slot1 ewma_ms 200.0 exact", 1, s1->ewma_ms == 200.0);
            check_str("slot1 reason", "ok", s1->reason);
        }
        check("slot5 loss", 1, s5 != NULL && s5->s == 0 && s5->n == 1);
        if (s5) {
            check("slot5 ewma_us 0", 0, s5->ewma_us);
            check_str("slot5 reason", "rst", s5->reason);
        }
        check("slot0 present", 1, s0 != NULL && s0->s == 1 && s0->n == 1);
    }
    struct centry *q = find_entry(&g_col, "quic|host:q.example|route:wan1");
    check("quic host entry present", 1, q != NULL);
    if (q) {
        check("quic proto", DSY_QUIC, q->proto);
        struct cslot *s8 = find_slot(q, 8);
        struct cslot *s3 = find_slot(q, 3);
        check("quic slot8 win", 1, s8 != NULL && s8->s == 1 && s8->n == 1 && strcmp(s8->reason, "ok") == 0);
        check("quic slot3 loss", 1, s3 != NULL && s3->s == 0 && s3->n == 1 && strcmp(s3->reason, "silent") == 0);
    }

    /* Legacy decisions on the same file still hold (D1 regression). */
    uint8_t learned = 0;
    check("legacy learned TCP x.com = slot 1", 1, dsymem_learned(l, DSY_TCP, "x.com", 2000, &learned) == 1 && learned == 1);
    double sc = 0;
    check("legacy peek ok", 0, dsymem_peek(l, DSY_TCP, "x.com", 1, &sc, 2000));
    check("legacy win rate preserved", 1, fabs(sc - (3.0 / 4.0 - 200.0 / 1e7)) < 1e-12);

    /* File bytes/mtime unchanged by the read-only import. */
    size_t after_len = 0;
    uint8_t *after = read_file(p, &after_len);
    check("import leaves .desync bytes unchanged", 1, after != NULL && after_len == orig_len &&
                                                         memcmp(after, orig, orig_len) == 0);
    stat(p, &st1);
    check("import leaves .desync mtime unchanged", 1, st0.st_mtime == st1.st_mtime && st0.st_size == st1.st_size);
    free(after);

    /* Legacy load + force save reproduces the fixture byte-for-byte (no legacy change). */
    const char *resave = tpath("resave.bin");
    unlink(resave);
    check("legacy resave after load", 0, dsymem_save_due(l, resave, 0, 0, 1));
    size_t rs_len = 0;
    uint8_t *rs = read_file(resave, &rs_len);
    check("legacy load->save byte-identical to fixture", 1, rs != NULL && rs_len == orig_len &&
                                                               memcmp(rs, orig, orig_len) == 0);
    free(rs);
    unlink(resave);
    dsymem_free(l);

    /* Corrupt copy: legacy masks to 0/empty, strict import fails CORRUPT. */
    orig[orig_len - 5] ^= 0x01;
    write_file(p, orig, orig_len);
    struct dsy_mem *bad = dsymem_new(0);
    check("legacy corrupt fixture returns 0", 0, dsymem_load(bad, p, 2000));
    check("legacy corrupt fixture is empty", 0, (long)dsymem_count(bad));
    dsymem_free(bad);
    col_reset(&g_col);
    st = dsymem_import_read(p, 2000, &g_vis, &g_col, why, sizeof why);
    check("strict import corrupt fixture -> CORRUPT", DSYM_IMPORT_CORRUPT, st);
    check("failed import does not call end", 0, g_col.end_calls);
    unlink(p);
    unlink(resave);
    free(orig);
}

static void empty_and_missing(void) {
    const char *p = tpath("empty.desync");
    unlink(p);
    struct dsy_mem *m = dsymem_new(0);
    dsymem_epoch_token(m, "eth0");
    check("empty token-only save", 0, dsymem_save_due(m, p, 0, 0, 1));
    dsymem_free(m);
    col_reset(&g_col);
    char why[160];
    check("empty token-only import OK", DSYM_IMPORT_OK, dsymem_import_read(p, 100, &g_vis, &g_col, why, sizeof why));
    check_str("empty token eth0", "eth0", g_col.token);
    check("empty token entries 0", 0, g_col.entries_n);
    check("empty token end once", 1, g_col.end_calls == 1 && g_col.end_dropped_any == 0);
    {
        size_t en = 0;
        uint8_t *eb = read_file(p, &en);
        check("empty token legacy load count 0", 0, legacy_count("empty2.desync", eb, en, 100));
        free(eb);
    }
    unlink(p);

    /* empty token (no route token) */
    struct dsy_mem *z = dsymem_new(0);
    check("no-token save", 0, dsymem_save_due(z, p, 0, 0, 1));
    dsymem_free(z);
    col_reset(&g_col);
    check("no-token import OK", DSYM_IMPORT_OK, dsymem_import_read(p, 100, &g_vis, &g_col, why, sizeof why));
    check_str("no-token empty", "", g_col.token);
    check("no-token entries 0", 0, g_col.entries_n);
    size_t n = 0;
    uint8_t *b = read_file(p, &n);
    check("no-token legacy load count 0", 0, legacy_count("empty2.desync", b, n, 100));
    free(b);
    unlink(p);
    unlink(tpath("empty2.desync"));

    memset(&g_col, 0, sizeof g_col);
    check("missing -> MISSING", DSYM_IMPORT_MISSING, dsymem_import_read(p, 100, &g_vis, &g_col, why, sizeof why));
    check("missing no callbacks", 0, g_col.token_calls + g_col.end_calls);
    check("null path -> INVALID", DSYM_IMPORT_INVALID, dsymem_import_read(NULL, 100, &g_vis, &g_col, why, sizeof why));
    check("empty path -> INVALID", DSYM_IMPORT_INVALID, dsymem_import_read("", 100, &g_vis, &g_col, why, sizeof why));
    check("directory -> INVALID", DSYM_IMPORT_INVALID, dsymem_import_read(g_dir, 100, &g_vis, &g_col, why, sizeof why));
    check("null visitor validates file", DSYM_IMPORT_MISSING, dsymem_import_read(p, 100, NULL, NULL, why, sizeof why));

    /* unreadable file (skip as root) */
    if (geteuid() != 0) {
        struct dsy_mem *r = dsymem_new(0);
        check("perm fixture save", 0, dsymem_save_due(r, p, 0, 0, 1));
        dsymem_free(r);
        chmod(p, 0000);
        check("unreadable -> IO", DSYM_IMPORT_IO, dsymem_import_read(p, 100, &g_vis, &g_col, why, sizeof why));
        chmod(p, 0600);
        unlink(p);
    }
}

static void builder_valid_full_limits(void) {
    struct vb v;
    vb_init(&v, 300000);
    const char tok[] = "wan1";

    /* EWMA boundary values + 8 hosts (order preserved) + empty reason + 23-byte reason. */
    const char *hosts8[8] = { "host:h0", "host:h1", "host:h2", "host:h3",
                              "host:h4", "host:h5", "host:h6", "host:h7" };
    uint8_t hl8[8] = { 7, 7, 7, 7, 7, 7, 7, 7 };
    const char *longreason = "abcdefghijklmnopqrstuvw"; /* 23 chars */
    struct vslot sl[7] = {
        { 0, 1, 2, 0, "ok", 2 },
        { 1, 0, 1, 1, "", 0 },
        { 2, 2, 2, 1000, longreason, 23 },
        { 3, 1, 3, 12345, "x", 1 },
        { 4, 1, 4, 1234567, "mixed", 5 },
        { 5, 0, 5, 0, "zero", 4 },
        { 6, 7, 9, 0xFFFFFFFFu, "sat", 3 },
    };
    struct vent e;
    memset(&e, 0, sizeof e);
    e.key = "host:example.com|route:wan1";
    e.key_len = (uint16_t)strlen(e.key);
    e.updated = 5000;
    e.switched = 4900;
    for (int i = 0; i < 8; i++) {
        e.hosts[i] = hosts8[i];
        e.host_lens[i] = hl8[i];
    }
    e.nhosts = 8;
    e.slots = sl;
    e.nslots = 7;
    vb_file(&v, tok, 4, 1, &e, 1, 1);
    check("builder valid full file fits", 1, !v.ov);

    col_reset(&g_col);
    char why[160];
    enum dsymem_import_status st = import_buf("full.desync", v.b, v.n, 6000, &g_col, why, sizeof why);
    check("valid builder import OK", DSYM_IMPORT_OK, st);
    if (st != DSYM_IMPORT_OK) printf("     why: %s\n", why);
    check("valid builder entry count", 1, g_col.entries_n);
    if (g_col.entries_n == 1) {
        check("valid builder updated/switched", 1, g_col.entries[0].updated == 5000 && g_col.entries[0].switched == 4900);
        check("valid builder 8 hosts", 8, (long)g_col.entries[0].nhosts);
        int hsame = 1;
        for (int i = 0; i < 8; i++)
            if (strcmp(g_col.entries[0].hosts[i], hosts8[i]) != 0) hsame = 0;
        check("valid builder host order preserved", 1, hsame);
        check("valid builder slots", 7, (long)g_col.entries[0].ns);
        for (int i = 0; i < 7; i++) {
            struct cslot *cs = find_slot(&g_col.entries[0], sl[i].id);
            check("valid builder slot present", 1, cs != NULL);
            if (cs) {
                check("valid builder slot ewma_us exact", sl[i].ew, cs->ewma_us);
                check("valid builder slot ewma_ms exact", 1, cs->ewma_ms == (double)sl[i].ew / 1000.0);
                check("valid builder slot s/n", 1, cs->s == sl[i].s && cs->n == sl[i].n);
                check_str("valid builder slot reason", sl[i].reason, cs->reason);
            }
        }
    }
    check("valid builder legacy load count 1", 1, legacy_count("full_legacy.desync", v.b, v.n, 6000) == 1);
    unlink(tpath("full_legacy.desync"));

    /* Legacy load -> force save reproduces crafted canonical file byte-for-byte. */
    const char *lp = tpath("full_legacy2.desync");
    write_file(lp, v.b, v.n);
    struct dsy_mem *lm = dsymem_new(0);
    check("legacy load valid crafted", 0, dsymem_load(lm, lp, 6000));
    const char *rp = tpath("full_resave.bin");
    unlink(rp);
    check("legacy resave crafted", 0, dsymem_save_due(lm, rp, 0, 0, 1));
    size_t rn = 0;
    uint8_t *rb = read_file(rp, &rn);
    check("crafted v3 canonical roundtrip byte-identical", 1, rb != NULL && rn == v.n && memcmp(rb, v.b, v.n) == 0);
    free(rb);
    dsymem_free(lm);
    unlink(lp);
    unlink(rp);

    /* Empty-stats entry (ns=0) is accepted by legacy decode; import delivers it with no slots. */
    struct vent e0 = e;
    e0.nslots = 0;
    e0.slots = NULL;
    vb_file(&v, tok, 4, 1, &e0, 1, 1);
    col_reset(&g_col);
    st = import_buf("zerostats.desync", v.b, v.n, 6000, &g_col, why, sizeof why);
    check("ns=0 entry import OK (mirrors legacy)", DSYM_IMPORT_OK, st);
    check("ns=0 entry delivered with 0 slots", 1, g_col.entries_n == 1 && g_col.entries[0].ns == 0 &&
                                                   g_col.ended_entries == 1);
    check("ns=0 legacy load count 1", 1, legacy_count("zerostats_legacy.desync", v.b, v.n, 6000) == 1);
    unlink(tpath("zerostats_legacy.desync"));

    /* QUIC key with out-of-range raw slot 45 is accepted (policy filters); slot 0 too. */
    struct vslot qsl[2] = { { 0, 1, 1, 1000, "ok", 2 }, { 45, 1, 2, 2000, "ok", 2 } };
    struct vent qe = e;
    qe.key = "quic|host:q.example|route:wan1";
    qe.key_len = (uint16_t)strlen(qe.key);
    qe.nhosts = 0;
    qe.slots = qsl;
    qe.nslots = 2;
    vb_file(&v, tok, 4, 1, &qe, 1, 1);
    col_reset(&g_col);
    st = import_buf("qraw.desync", v.b, v.n, 6000, &g_col, why, sizeof why);
    check("quic raw slot 45 import OK", DSYM_IMPORT_OK, st);
    check("quic raw proto derived", 1, g_col.entries_n == 1 && g_col.entries[0].proto == DSY_QUIC);
    if (g_col.entries_n == 1) {
        check("quic raw slot 0 delivered", 1, find_slot(&g_col.entries[0], 0) != NULL);
        check("quic raw slot 45 delivered", 1, find_slot(&g_col.entries[0], 45) != NULL);
    }
    check("quic raw legacy count 1", 1, legacy_count("qraw_legacy.desync", v.b, v.n, 6000) == 1);
    unlink(tpath("qraw_legacy.desync"));

    /* 1024 entries: full capacity accepted by import and legacy. */
    static struct vent many[1024];
    static struct vslot mslot[1024];
    static char mkey[1024][40];
    for (int i = 0; i < 1024; i++) {
        snprintf(mkey[i], sizeof mkey[i], "host:h%04d.example|route:wan1", i);
        mslot[i].id = (uint8_t)(i % 46);
        mslot[i].s = 1;
        mslot[i].n = 2;
        mslot[i].ew = (uint32_t)i;
        mslot[i].reason = "ok";
        mslot[i].rlen = 2;
        memset(&many[i], 0, sizeof many[i]);
        many[i].key = mkey[i];
        many[i].key_len = (uint16_t)strlen(mkey[i]);
        many[i].updated = 5000;
        many[i].switched = 5000;
        many[i].nhosts = 0;
        many[i].slots = &mslot[i];
        many[i].nslots = 1;
    }
    vb_file(&v, tok, 4, 1024, many, 1024, 1);
    check("1024-entry file built", 1, !v.ov && v.n > 10000);
    struct hctx hc;
    memset(&hc, 0, sizeof hc);
    struct dsymem_import_hooks hk = { .ud = &hc, .alloc = h_alloc, .free = h_free };
    const char *mp = tpath("many.desync");
    write_file(mp, v.b, v.n);
    col_reset(&g_col);
    st = dsymem_import_read_hooks(mp, 6000, &g_vis, &g_col, &hk, why, sizeof why);
    check("1024 entries import OK", DSYM_IMPORT_OK, st);
    check("1024 entries delivered", 1024, g_col.entries_n);
    check("1024 entries ended", 1024, g_col.ended_entries);
    check("1024 import alloc peak bounded (<= 16KiB + 8KiB + slack)", 1,
          hc.allocs == 1 && hc.cur == 0 && hc.frees == 1 && hc.peak <= DSYMEM_IMPORT_BUF + 8192 + 256);
    check("1024 import peak smaller than file (no full-file buffer)", 1, hc.peak < v.n);
    check("1024 legacy load count", 1024, legacy_count("many_legacy.desync", v.b, v.n, 6000));
    unlink(tpath("many_legacy.desync"));
    unlink(mp);

    /* 1025 entries declared: TOO_LARGE, legacy rejects. */
    vb_file(&v, tok, 4, 1025, many, 1, 1);
    col_reset(&g_col);
    st = import_buf("over.desync", v.b, v.n, 6000, &g_col, why, sizeof why);
    check("count 1025 -> TOO_LARGE", DSYM_IMPORT_TOO_LARGE, st);
    check("count 1025 legacy empty", 0, legacy_count("over_legacy.desync", v.b, v.n, 6000));
    unlink(tpath("over_legacy.desync"));

    /* TTL drops: fresh + stale; expired unique + fresh duplicate accepted; fresh + expired duplicate rejected. */
    struct vent ttl[2];
    struct vslot tsl = { 3, 1, 1, 1000, "ok", 2 };
    uint64_t now = 2000 + DSYMEM_TTL_S + 10;
    memset(&ttl[0], 0, sizeof ttl[0]);
    ttl[0].key = "host:fresh.example|route:wan1";
    ttl[0].key_len = (uint16_t)strlen(ttl[0].key);
    ttl[0].updated = now - 100;
    ttl[0].slots = &tsl;
    ttl[0].nslots = 1;
    ttl[1] = ttl[0];
    ttl[1].key = "host:stale.example|route:wan1";
    ttl[1].key_len = (uint16_t)strlen(ttl[1].key);
    ttl[1].updated = 1;
    vb_file(&v, tok, 4, 2, ttl, 2, 1);
    col_reset(&g_col);
    st = import_buf("ttl.desync", v.b, v.n, now, &g_col, why, sizeof why);
    check("TTL expired entry dropped (OK)", DSYM_IMPORT_OK, st);
    check("TTL fresh kept", 1, g_col.entries_n == 1 && strcmp(g_col.entries[0].key, "host:fresh.example|route:wan1") == 0);
    check("TTL dropped callback + end dropped_any", 1, g_col.dropped_n == 1 && g_col.end_dropped_any == 1 &&
                                                         g_col.end_calls == 1);
    check("TTL legacy count 1", 1, legacy_count("ttl_legacy.desync", v.b, v.n, now) == 1);
    unlink(tpath("ttl_legacy.desync"));

    /* first stale, second fresh with same key: legacy accepts (stale not stored), import accepts */
    struct vent ttl2[2] = { ttl[1], ttl[0] };
    ttl2[0].key = "host:dup.example|route:wan1";
    ttl2[0].key_len = (uint16_t)strlen(ttl2[0].key);
    ttl2[1] = ttl2[0];
    ttl2[1].updated = now - 100;
    vb_file(&v, tok, 4, 2, ttl2, 2, 1);
    col_reset(&g_col);
    st = import_buf("ttl_dup_ok.desync", v.b, v.n, now, &g_col, why, sizeof why);
    check("expired duplicate then fresh accepted", DSYM_IMPORT_OK, st);
    check("expired duplicate then fresh count 1 + dropped 1", 1, g_col.entries_n == 1 && g_col.dropped_n == 1);
    check("expired duplicate then fresh legacy count 1", 1,
          legacy_count("ttl_dup_ok_legacy.desync", v.b, v.n, now) == 1);
    unlink(tpath("ttl_dup_ok_legacy.desync"));

    /* fresh then stale duplicate: legacy rejects through find(t) before TTL check */
    struct vent ttl3[2];
    ttl3[0] = ttl2[0];
    ttl3[0].updated = now - 100;
    ttl3[1] = ttl2[1];
    ttl3[1].updated = 1;
    vb_file(&v, tok, 4, 2, ttl3, 2, 1);
    col_reset(&g_col);
    st = import_buf("ttl_dup_bad.desync", v.b, v.n, now, &g_col, why, sizeof why);
    check("fresh then expired duplicate rejected", DSYM_IMPORT_CORRUPT, st);
    check("fresh then expired duplicate legacy empty", 0, legacy_count("ttl_dup_bad_legacy.desync", v.b, v.n, now));
    unlink(tpath("ttl_dup_bad_legacy.desync"));

    vb_free(&v);
}

static void expect_bad_v3(const char *name, const uint8_t *b, size_t n, enum dsymem_import_status want,
                          uint64_t now) {
    char why[160];
    col_reset(&g_col);
    enum dsymem_import_status got = import_buf("bad.desync", b, n, now, &g_col, why, sizeof why);
    check(name, (long)want, (long)got);
    if (got != want) printf("     why: %s\n", why);
    if (got != DSYM_IMPORT_OK) check("bad import did not call end", 0, g_col.end_calls);
    /* Legacy load on the same bytes must mask any rejection to 0/empty. */
    long lc = legacy_count("bad_legacy.desync", b, n, now);
    check("legacy load rejects bad fixture as empty", 0, lc);
    unlink(tpath("bad.desync"));
    unlink(tpath("bad_legacy.desync"));
}

static void builder_negatives(void) {
    struct vb v;
    vb_init(&v, 8192);
    const char tok[] = "wan1";
    struct vslot sl = { 1, 1, 2, 1000, "ok", 2 };
    struct vent e;
    memset(&e, 0, sizeof e);
    e.key = "host:a.example|route:wan1";
    e.key_len = (uint16_t)strlen(e.key);
    e.updated = 100;
    e.switched = 50;
    e.slots = &sl;
    e.nslots = 1;

    /* magic/version/CRC/trailing */
    vb_file(&v, tok, 4, 1, &e, 1, 1);
    v.b[0] = 'X';
    check("bad magic legacy empty", 0, legacy_count("badm.desync", v.b, v.n, 1000));
    {
        char why[160];
        col_reset(&g_col);
        check("bad magic -> INVALID", DSYM_IMPORT_INVALID, import_buf("badm.desync", v.b, v.n, 1000, &g_col, why, sizeof why));
    }
    unlink(tpath("badm.desync"));
    vb_file(&v, tok, 4, 1, &e, 1, 1);
    v.b[4] = 2;
    v.b[5] = 0;
    check("version 2 -> UNSUPPORTED", DSYM_IMPORT_UNSUPPORTED, import_buf("bad.desync", v.b, v.n, 1000, &g_col, NULL, 0));
    check("version 2 legacy empty", 0, legacy_count("bad_legacy.desync", v.b, v.n, 1000));
    vb_file(&v, tok, 4, 1, &e, 1, 1);
    v.b[4] = 4;
    v.b[5] = 0;
    check("version 4 -> UNSUPPORTED", DSYM_IMPORT_UNSUPPORTED, import_buf("bad.desync", v.b, v.n, 1000, &g_col, NULL, 0));
    check("version 4 legacy empty", 0, legacy_count("bad_legacy.desync", v.b, v.n, 1000));

    vb_file(&v, tok, 4, 1, &e, 1, 1);
    v.b[v.n - 1] ^= 0x80;
    expect_bad_v3("bad CRC -> CORRUPT", v.b, v.n, DSYM_IMPORT_CORRUPT, 1000);

    for (size_t cut = 1; cut < 20; cut++) {
        struct vb tr = v;
        vb_file(&tr, tok, 4, 1, &e, 1, 1);
        tr.n -= (cut < tr.n ? cut : tr.n);
        /* Missing CRC/body -> corrupt or too short; never OK. */
        char why[160];
        col_reset(&g_col);
        enum dsymem_import_status got = import_buf("trunc.desync", tr.b, tr.n, 1000, &g_col, why, sizeof why);
        check("truncated v3 rejected", 1, got != DSYM_IMPORT_OK);
        check("truncated v3 no end", 0, g_col.end_calls);
        check("truncated v3 legacy empty", 0, legacy_count("trunc_legacy.desync", tr.b, tr.n, 1000));
        unlink(tpath("trunc.desync"));
        unlink(tpath("trunc_legacy.desync"));
    }

    /* trailing bytes: valid entry body + garbage before CRC (legacy r.p != r.end) */
    vb_file(&v, tok, 4, 1, &e, 1, 0);
    vb_u8(&v, 0xAB);
    vb_crc(&v);
    expect_bad_v3("trailing bytes before CRC -> CORRUPT", v.b, v.n, DSYM_IMPORT_CORRUPT, 1000);

    /* valid file with extra byte after CRC (CRC/EOF mismatch) */
    vb_file(&v, tok, 4, 1, &e, 1, 1);
    vb_u8(&v, 0xCD);
    expect_bad_v3("trailing byte after CRC rejected", v.b, v.n, DSYM_IMPORT_CORRUPT, 1000);

    /* token negatives */
    uint8_t tok16[16];
    memset(tok16, 'w', sizeof tok16);
    vb_file(&v, tok16, 16, 0, NULL, 0, 1);
    expect_bad_v3("token_len 16 -> CORRUPT", v.b, v.n, DSYM_IMPORT_CORRUPT, 1000);
    const char tnul[4] = { 'w', 0, 'n', '1' };
    vb_file(&v, tnul, 4, 0, NULL, 0, 1);
    expect_bad_v3("NUL token -> CORRUPT", v.b, v.n, DSYM_IMPORT_CORRUPT, 1000);

    /* key negatives */
    char bigkey[288];
    memset(bigkey, 'k', sizeof bigkey);
    struct vent bad = e;
    bad.key = bigkey;
    bad.key_len = 288;
    vb_file(&v, tok, 4, 1, &bad, 1, 1);
    expect_bad_v3("key_len 288 (legacy rstr cap 288) -> CORRUPT", v.b, v.n, DSYM_IMPORT_CORRUPT, 1000);
    bad = e;
    bad.key_len = 0;
    vb_file(&v, tok, 4, 1, &bad, 1, 1);
    expect_bad_v3("key_len 0 -> CORRUPT", v.b, v.n, DSYM_IMPORT_CORRUPT, 1000);
    const char knul[18] = "host:\0a|route:wan";
    bad = e;
    bad.key = knul;
    bad.key_len = 17;
    vb_file(&v, tok, 4, 1, &bad, 1, 1);
    expect_bad_v3("NUL key -> CORRUPT", v.b, v.n, DSYM_IMPORT_CORRUPT, 1000);

    /* hosts negatives */
    char host96[96];
    memset(host96, 'h', sizeof host96);
    const char *h96p = host96;
    bad = e;
    bad.hosts[0] = h96p;
    bad.host_lens[0] = 96;
    bad.nhosts = 1;
    vb_file(&v, tok, 4, 1, &bad, 1, 1);
    expect_bad_v3("host_len 96 -> CORRUPT", v.b, v.n, DSYM_IMPORT_CORRUPT, 1000);
    bad = e;
    bad.hosts[0] = "host:a";
    bad.host_lens[0] = 0;
    bad.nhosts = 1;
    vb_file(&v, tok, 4, 1, &bad, 1, 1);
    expect_bad_v3("host_len 0 -> CORRUPT", v.b, v.n, DSYM_IMPORT_CORRUPT, 1000);
    const char hnul[6] = { 'h', 0, 's', 't', ':', 'a' };
    bad = e;
    bad.hosts[0] = hnul;
    bad.host_lens[0] = 6;
    bad.nhosts = 1;
    vb_file(&v, tok, 4, 1, &bad, 1, 1);
    expect_bad_v3("NUL host -> CORRUPT", v.b, v.n, DSYM_IMPORT_CORRUPT, 1000);
    bad = e;
    const char *h9[9];
    uint8_t hl9[9];
    for (int i = 0; i < 9; i++) {
        h9[i] = "host:a";
        hl9[i] = 6;
    }
    for (int i = 0; i < 9; i++) {
        bad.hosts[i] = h9[i];
        bad.host_lens[i] = hl9[i];
    }
    bad.nhosts = 9;
    vb_file(&v, tok, 4, 1, &bad, 1, 1);
    expect_bad_v3("hosts_n 9 -> CORRUPT", v.b, v.n, DSYM_IMPORT_CORRUPT, 1000);

    /* slots negatives */
    struct vslot two[2] = { { 3, 1, 1, 0, "ok", 2 }, { 3, 1, 1, 0, "ok", 2 } };
    bad = e;
    bad.slots = two;
    bad.nslots = 2;
    vb_file(&v, tok, 4, 1, &bad, 1, 1);
    expect_bad_v3("duplicate slot id -> CORRUPT", v.b, v.n, DSYM_IMPORT_CORRUPT, 1000);
    struct vslot sbad = { 1, 1, 2, 1000, "ok", 2 };
    bad = e;
    sbad.n = 0;
    bad.slots = &sbad;
    vb_file(&v, tok, 4, 1, &bad, 1, 1);
    expect_bad_v3("slot n=0 -> CORRUPT", v.b, v.n, DSYM_IMPORT_CORRUPT, 1000);
    sbad = sl;
    sbad.s = 3;
    vb_file(&v, tok, 4, 1, &bad, 1, 1);
    expect_bad_v3("slot s>n -> CORRUPT", v.b, v.n, DSYM_IMPORT_CORRUPT, 1000);
    sbad = sl;
    sbad.id = 46;
    vb_file(&v, tok, 4, 1, &bad, 1, 1);
    expect_bad_v3("slot id 46 -> CORRUPT", v.b, v.n, DSYM_IMPORT_CORRUPT, 1000);
    sbad = sl;
    sbad.rlen = 24;
    sbad.reason = "abcdefghijklmnopqrstuvwx";
    vb_file(&v, tok, 4, 1, &bad, 1, 1);
    expect_bad_v3("reason_len 24 -> CORRUPT", v.b, v.n, DSYM_IMPORT_CORRUPT, 1000);
    sbad = sl;
    sbad.reason = "o\0k";
    sbad.rlen = 3;
    vb_file(&v, tok, 4, 1, &bad, 1, 1);
    expect_bad_v3("NUL reason -> CORRUPT", v.b, v.n, DSYM_IMPORT_CORRUPT, 1000);
    struct vslot many47[47];
    for (int i = 0; i < 47; i++) {
        many47[i].id = (uint8_t)i;
        many47[i].s = 1;
        many47[i].n = 1;
        many47[i].ew = 0;
        many47[i].reason = "ok";
        many47[i].rlen = 2;
    }
    bad = e;
    bad.slots = many47;
    bad.nslots = 47;
    vb_file(&v, tok, 4, 1, &bad, 1, 1);
    expect_bad_v3("stats_n 47 -> CORRUPT", v.b, v.n, DSYM_IMPORT_CORRUPT, 1000);

    /* duplicate keys */
    struct vent dupe[2] = { e, e };
    vb_file(&v, tok, 4, 2, dupe, 2, 1);
    expect_bad_v3("duplicate key -> CORRUPT", v.b, v.n, DSYM_IMPORT_CORRUPT, 1000);

    /* declared count vs bytes: count 2 but only one entry present -> truncated */
    vb_file(&v, tok, 4, 2, &e, 1, 1);
    expect_bad_v3("declared count larger than body -> CORRUPT", v.b, v.n, DSYM_IMPORT_CORRUPT, 1000);

    /* oversize: sparse file at and above 32 MiB -> TOO_LARGE before allocation */
    const char *big = tpath("big.desync");
    for (int variant = 0; variant < 2; variant++) {
        int fd = open(big, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        off_t sz = variant == 0 ? (off_t)DSYMEM_IMPORT_FILE_MAX : (off_t)DSYMEM_IMPORT_FILE_MAX + 1024;
        check("create oversize sparse", 1, fd >= 0 && ftruncate(fd, sz) == 0);
        if (fd >= 0) close(fd);
        struct hctx hc;
        memset(&hc, 0, sizeof hc);
        struct dsymem_import_hooks hk = { .ud = &hc, .alloc = h_alloc, .free = h_free };
        col_reset(&g_col);
        char why[160];
        check("oversize .desync -> TOO_LARGE", DSYM_IMPORT_TOO_LARGE,
              dsymem_import_read_hooks(big, 1000, &g_vis, &g_col, &hk, why, sizeof why));
        check("oversize rejected before allocation", 0, (long)hc.allocs);
        check("oversize no callbacks/end", 0, g_col.token_calls + g_col.end_calls);
        unlink(big);
    }
    vb_free(&v);
}

static void breaks_and_hooks(void) {
    struct vb v;
    vb_init(&v, 8192);
    const char tok[] = "wan1";
    struct vslot sl[2] = { { 1, 1, 2, 1000, "ok", 2 }, { 2, 0, 1, 0, "rst", 3 } };
    struct vent e;
    memset(&e, 0, sizeof e);
    e.key = "host:a.example|route:wan1";
    e.key_len = (uint16_t)strlen(e.key);
    e.updated = 100;
    e.switched = 50;
    e.hosts[0] = "host:a.example";
    e.host_lens[0] = 14;
    e.nhosts = 1;
    e.slots = sl;
    e.nslots = 2;
    vb_file(&v, tok, 4, 1, &e, 1, 1);
    const char *p = tpath("hooks.desync");
    write_file(p, v.b, v.n);
    char why[160];

    /* Visitor aborts at token / entry / slot / entry_end. */
    col_reset(&g_col);
    g_col.abort_token = 1;
    check("visitor token abort -> ABORTED", DSYM_IMPORT_ABORTED, dsymem_import_read(p, 1000, &g_vis, &g_col, why, sizeof why));
    check("token abort no end", 0, g_col.end_calls);
    col_reset(&g_col);
    g_col.abort_entry = 1;
    check("visitor entry abort -> ABORTED", DSYM_IMPORT_ABORTED, dsymem_import_read(p, 1000, &g_vis, &g_col, why, sizeof why));
    check("entry abort no end", 0, g_col.end_calls);
    col_reset(&g_col);
    g_col.abort_slot_at = 1;
    check("visitor slot abort -> ABORTED", DSYM_IMPORT_ABORTED, dsymem_import_read(p, 1000, &g_vis, &g_col, why, sizeof why));
    check("slot abort no end", 0, g_col.end_calls);
    check("slot abort saw first slot only", 1, g_col.slots_seen == 1);
    col_reset(&g_col);
    g_col.abort_entry_end = 1;
    check("visitor entry_end abort -> ABORTED", DSYM_IMPORT_ABORTED, dsymem_import_read(p, 1000, &g_vis, &g_col, why, sizeof why));
    check("entry_end abort no end", 0, g_col.end_calls);

    /* Allocation failure -> IO, no end. */
    struct hctx hc;
    memset(&hc, 0, sizeof hc);
    hc.fail_alloc = 1;
    struct dsymem_import_hooks hk = { .ud = &hc, .alloc = h_alloc, .free = h_free };
    col_reset(&g_col);
    check("alloc failure -> IO", DSYM_IMPORT_IO,
          dsymem_import_read_hooks(p, 1000, &g_vis, &g_col, &hk, why, sizeof why));
    check("alloc failure no end", 0, g_col.end_calls);

    /* Change between passes / after decode: rewrite, truncate, append, replace. */
    for (int mode = 0; mode < 4; mode++) {
        write_file(p, v.b, v.n);
        struct hctx h;
        memset(&h, 0, sizeof h);
        h.path = p;
        h.data = v.b;
        h.len = v.n;
        h.mode = mode;
        struct dsymem_import_hooks hh = { .ud = &h, .alloc = h_alloc, .free = h_free,
                                          .between_passes = hook_between };
        col_reset(&g_col);
        enum dsymem_import_status st = dsymem_import_read_hooks(p, 1000, &g_vis, &g_col, &hh, why, sizeof why);
        check("change between passes rejected", 1, st != DSYM_IMPORT_OK);
        check("change between passes non-OK (IO/CORRUPT)", 1, st == DSYM_IMPORT_IO || st == DSYM_IMPORT_CORRUPT);
        check("change between passes no end", 0, g_col.end_calls);
        check("change between passes frees work", 1, h.cur == 0 && h.allocs == h.frees && h.allocs == 1);
        unlink(p);
    }
    for (int mode = 1; mode < 4; mode++) {
        write_file(p, v.b, v.n);
        struct hctx h;
        memset(&h, 0, sizeof h);
        h.path = p;
        h.data = v.b;
        h.len = v.n;
        h.mode = mode;
        struct dsymem_import_hooks hh = { .ud = &h, .alloc = h_alloc, .free = h_free,
                                          .after_decode = hook_after };
        col_reset(&g_col);
        enum dsymem_import_status st = dsymem_import_read_hooks(p, 1000, &g_vis, &g_col, &hh, why, sizeof why);
        check("change after decode rejected", 1, st != DSYM_IMPORT_OK);
        check("change after decode no end", 0, g_col.end_calls);
        unlink(p);
    }

    /* Work allocation is a single bounded block; freed on success too. */
    write_file(p, v.b, v.n);
    memset(&hc, 0, sizeof hc);
    col_reset(&g_col);
    check("hooks clean import OK", DSYM_IMPORT_OK, dsymem_import_read_hooks(p, 1000, &g_vis, &g_col, &hk, why, sizeof why));
    check("hooks clean import work alloc bounded", 1, hc.allocs == 1 && hc.frees == 1 && hc.cur == 0 &&
                                                       hc.peak <= DSYMEM_IMPORT_BUF + 8192 + 256);
    unlink(p);
    vb_free(&v);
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
    char tmpl[] = "/tmp/dsymemimport.XXXXXX";
    char *d = mkdtemp(tmpl);
    if (!d) {
        printf("mkdtemp failed: %s\n", strerror(errno));
        return 1;
    }
    snprintf(g_dir, sizeof g_dir, "%s", d);
    legacy_roundtrip_fixture();
    empty_and_missing();
    builder_valid_full_limits();
    builder_negatives();
    breaks_and_hooks();
    clean_tmp_dir();
    return unit_done("dsymemimportmatch");
}
