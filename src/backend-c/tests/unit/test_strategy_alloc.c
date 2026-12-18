#include "greatest.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <cjson/cJSON.h>

#include "firc/hash.h"
#include "firc/strategy.h"
#include "firc/strategy_snapshot.h"

/*
 * Allocator fault injection and resident/peak accounting for the strategy
 * module.  The test binary is linked with
 *   --wrap=malloc --wrap=calloc --wrap=realloc --wrap=strdup --wrap=free
 * so every strategy allocation goes through the tracker below.  cJSON lives
 * in shared libcjson, whose internal libc malloc/free calls would bypass
 * --wrap on their own; json_strict.c installs process-wide cJSON hooks that
 * delegate to libc malloc/free, and in this executable those calls bind to
 * __wrap_malloc/__wrap_free.  Direct cJSON_Parse calls and firc_js_parse DOM
 * allocations are therefore tracked and fault-injectable too.
 */

void *__real_malloc(size_t n);
void *__real_calloc(size_t a, size_t b);
void *__real_realloc(void *p, size_t n);
char *__real_strdup(const char *s);
void __real_free(void *p);

void *__wrap_malloc(size_t n);
void *__wrap_calloc(size_t a, size_t b);
void *__wrap_realloc(void *p, size_t n);
char *__wrap_strdup(const char *s);
void __wrap_free(void *p);

/* ---- tracked allocator -------------------------------------------------- */

#define TRACK_BUCKETS 4096
#define TRACK_NODES 16384

typedef struct track_node {
    void *p;
    size_t sz;
    int next;
} track_node_t;

static track_node_t g_nodes[TRACK_NODES];
static int g_buckets[TRACK_BUCKETS];
static volatile bool g_track_ready;
static volatile int g_free_head = -1;
static volatile size_t g_live_bytes;
static volatile size_t g_live_count;
static volatile size_t g_peak_bytes;

static volatile bool g_fail_active;
static volatile long g_fail_from_at;
static volatile long g_alloc_index;

static firc_strategy_error_t g_serr;

static void track_ensure(void) {
    if (g_track_ready) { return; }
    for (size_t i = 0; i < TRACK_BUCKETS; i++) { g_buckets[i] = -1; }
    for (size_t i = 0; i < TRACK_NODES; i++) {
        g_nodes[i].p = NULL;
        g_nodes[i].sz = 0;
        g_nodes[i].next = (i + 1u < TRACK_NODES) ? (int)(i + 1u) : -1;
    }
    g_free_head = 0;
    g_track_ready = true;
}

static size_t track_hash(const void *p) {
    uint64_t x = (uint64_t)(uintptr_t)p;
    x ^= x >> 33;
    x *= UINT64_C(0xff51afd7ed558ccd);
    x ^= x >> 33;
    x *= UINT64_C(0xc4ceb9fe1a85ec53);
    x ^= x >> 33;
    return (size_t)x & (TRACK_BUCKETS - 1u);
}

static void track_add(void *p, size_t sz) {
    if (p == NULL) { return; }
    track_ensure();
    if (g_free_head < 0) { abort(); }
    int idx = g_free_head;
    g_free_head = g_nodes[idx].next;
    size_t b = track_hash(p);
    g_nodes[idx].p = p;
    g_nodes[idx].sz = sz;
    g_nodes[idx].next = g_buckets[b];
    g_buckets[b] = idx;
    g_live_bytes += sz;
    g_live_count++;
    if (g_live_bytes > g_peak_bytes) { g_peak_bytes = g_live_bytes; }
}

static bool track_remove(void *p, size_t *sz_out) {
    if (p == NULL) { return false; }
    track_ensure();
    size_t b = track_hash(p);
    int prev = -1;
    for (int idx = g_buckets[b]; idx >= 0; idx = g_nodes[idx].next) {
        if (g_nodes[idx].p == p) {
            if (prev < 0) {
                g_buckets[b] = g_nodes[idx].next;
            } else {
                g_nodes[prev].next = g_nodes[idx].next;
            }
            if (sz_out != NULL) { *sz_out = g_nodes[idx].sz; }
            g_live_bytes -= g_nodes[idx].sz;
            g_live_count--;
            g_nodes[idx].p = NULL;
            g_nodes[idx].sz = 0;
            g_nodes[idx].next = g_free_head;
            g_free_head = idx;
            return true;
        }
        prev = idx;
    }
    return false;
}

static bool fail_now(void) {
    if (!g_fail_active) { return false; }
    long i = g_alloc_index++;
    return i >= g_fail_from_at;
}

void *__wrap_malloc(size_t n) {
    track_ensure();
    if (fail_now()) { return NULL; }
    void *p = __real_malloc(n);
    track_add(p, n);
    return p;
}

void *__wrap_calloc(size_t a, size_t b) {
    track_ensure();
    if (fail_now()) { return NULL; }
    void *p = __real_calloc(a, b);
    if (p != NULL) { track_add(p, a * b); }
    return p;
}

void *__wrap_realloc(void *p, size_t n) {
    track_ensure();
    if (fail_now()) { return NULL; }
    void *q = __real_realloc(p, n);
    if (q == NULL) { return NULL; }
    if (p == NULL) {
        track_add(q, n);
    } else {
        size_t old_sz = 0;
        if (track_remove(p, &old_sz)) { track_add(q, n); }
    }
    return q;
}

char *__wrap_strdup(const char *s) {
    track_ensure();
    if (fail_now()) { return NULL; }
    char *q = __real_strdup(s);
    if (q != NULL) { track_add(q, strlen(q) + 1u); }
    return q;
}

void __wrap_free(void *p) {
    track_ensure();
    if (p != NULL) { (void)track_remove(p, NULL); }
    __real_free(p);
}

static size_t live_bytes(void) { return g_live_bytes; }
static size_t live_count(void) { return g_live_count; }
static size_t peak_bytes(void) { return g_peak_bytes; }
static void reset_peak(void) { g_peak_bytes = g_live_bytes; }

static void arm_from(long at) {
    g_alloc_index = 0;
    g_fail_from_at = at;
    g_fail_active = true;
}

static void disarm(void) {
    g_fail_active = false;
}

static long alloc_seen(void) { return g_alloc_index; }

/* Count the allocations of a direct cJSON parse.  firc_js_parse uses the same
 * hook allocator and DOM allocation sequence, so this gives the number of
 * cJSON-internal allocations for a document without hardcoding a cJSON
 * version's internal node layout. */
static long cjson_parse_alloc_count(const char *doc) {
    arm_from(1000000L);
    cJSON *root = cJSON_Parse(doc);
    long n = alloc_seen();
    disarm();
    if (root == NULL) { return -1; }
    cJSON_Delete(root);
    return n;
}

/* ---- test documents ----------------------------------------------------- */

static char *minimal_doc(const char *name, int variant) {
    size_t cap = 1024;
    char *d = malloc(cap);
    if (d == NULL) { return NULL; }
    int n = snprintf(d, cap,
                     "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\","
                     "\"metadata\":{\"name\":\"%s\"},\"assets\":{},"
                     "\"definition\":{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\","
                     "\"stages\":[{\"kind\":\"split\",\"pos\":\"%d\"}]}]}}",
                     name, variant);
    if (n <= 0 || (size_t)n >= cap) {
        free(d);
        return NULL;
    }
    return d;
}

static char *complex_doc(const char *name, int variant) {
    size_t cap = 2048;
    char *d = malloc(cap);
    if (d == NULL) { return NULL; }
    int n = snprintf(d, cap,
                     "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\","
                     "\"metadata\":{\"name\":\"%s\",\"description\":\"complex\","
                     "\"tags\":[\"alloc\",\"test\"]},"
                     "\"assets\":{\"fake\":\"hex:1603010001\",\"pat\":\"base64:AQID\"},"
                     "\"definition\":{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\","
                     "\"ports\":[\"443\",\"8000-8100\"],\"payload\":[\"tls_client_hello\",\"http_req\"],"
                     "\"stages\":[{\"kind\":\"tlsrec\",\"pos\":\"1,midsld\"},"
                     "{\"kind\":\"fake\",\"blob\":\"fake\",\"delay\":5,\"repeats\":2,"
                     "\"tcp_ts\":-1000,\"tcp_seq\":%d,\"tcp_md5\":true},"
                     "{\"kind\":\"multidisorder\",\"pos\":\"sni+1,2,midsld\",\"blob\":\"fake\","
                     "\"seqovl\":1,\"seqovl_pattern\":\"pat\",\"nodrop\":true}]}]}}",
                     name, variant);
    if (n <= 0 || (size_t)n >= cap) {
        free(d);
        return NULL;
    }
    return d;
}

/* Maximal single-asset document: 60,000 zero bytes as canonical base64. */
static char *maxdoc(const char *name, int variant) {
    const size_t raw = 60000;
    const size_t b64len = (raw / 3u) * 4u; /* 80,000, exact, no padding */
    size_t cap = b64len + 1024u;
    char *d = malloc(cap);
    if (d == NULL) { return NULL; }
    int n = snprintf(d, cap,
                     "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\","
                     "\"metadata\":{\"name\":\"%s\"},\"assets\":{\"a\":\"base64:",
                     name);
    if (n <= 0 || (size_t)n >= cap) {
        free(d);
        return NULL;
    }
    char *p = d + n;
    memset(p, 'A', b64len);
    p += b64len;
    n = snprintf(p, cap - (size_t)(p - d),
                 "\"},\"definition\":{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\","
                 "\"stages\":[{\"kind\":\"fake\",\"blob\":\"a\",\"tcp_seq\":%d}]}]}}",
                 variant);
    if (n <= 0 || (size_t)n >= cap - (size_t)(p - d)) {
        free(d);
        return NULL;
    }
    return d;
}

/* Boundary document: maximal metadata plus a 11,500-byte asset (32 copies
 * fill the 512 KiB D2-set resident budget on 64-bit, less on 32-bit). */
static char *boundary_doc(int variant) {
    const size_t raw = 11500;
    const size_t b64len = ((raw + 2u) / 3u) * 4u;
    size_t cap = b64len + 4096u;
    char *d = malloc(cap);
    if (d == NULL) { return NULL; }
    char *p = d;
    int n = snprintf(p, cap - (size_t)(p - d),
                     "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\","
                     "\"metadata\":{\"name\":\"");
    if (n <= 0 || (size_t)n >= cap) {
        free(d);
        return NULL;
    }
    p += n;
    memset(p, 'n', 128);
    p += 128;
    n = snprintf(p, cap - (size_t)(p - d), "\",\"description\":\"");
    if (n <= 0 || (size_t)n >= cap - (size_t)(p - d)) {
        free(d);
        return NULL;
    }
    p += n;
    memset(p, 'd', 1024);
    p += 1024;
    n = snprintf(p, cap - (size_t)(p - d), "\",\"tags\":[");
    if (n <= 0 || (size_t)n >= cap - (size_t)(p - d)) {
        free(d);
        return NULL;
    }
    p += n;
    for (int t = 0; t < 16; t++) {
        char tag[33];
        snprintf(tag, sizeof tag, "tag%02d_abcdefghijklmnopqrstuvwxy%c", t, 'a' + (t % 26));
        if (t != 0) { *p++ = ','; }
        *p++ = '"';
        memcpy(p, tag, 32);
        p += 32;
        *p++ = '"';
    }
    n = snprintf(p, cap - (size_t)(p - d), "]},\"assets\":{\"a\":\"base64:");
    if (n <= 0 || (size_t)n >= cap - (size_t)(p - d)) {
        free(d);
        return NULL;
    }
    p += n;
    size_t full = raw / 3u;
    for (size_t i = 0; i < full; i++) {
        *p++ = 'A'; *p++ = 'A'; *p++ = 'A'; *p++ = 'A';
    }
    if ((raw % 3u) == 1u) {
        *p++ = 'A'; *p++ = 'A'; *p++ = '='; *p++ = '=';
    } else if ((raw % 3u) == 2u) {
        *p++ = 'A'; *p++ = 'A'; *p++ = 'A'; *p++ = '=';
    }
    n = snprintf(p, cap - (size_t)(p - d),
                 "\"},\"definition\":{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\","
                 "\"stages\":[{\"kind\":\"fake\",\"blob\":\"a\",\"tcp_seq\":%d}]}]}}",
                 variant);
    if (n <= 0 || (size_t)n >= cap - (size_t)(p - d)) {
        free(d);
        return NULL;
    }
    return d;
}

/* ---- fault injection sweeps --------------------------------------------- */

TEST compile_fault_injection_is_atomic_and_leak_free(void) {
    size_t outer_bytes = live_bytes();
    size_t outer_count = live_count();
    char *doc = complex_doc("alloc.compile", 77);
    ASSERT(doc != NULL);
    size_t base_bytes = live_bytes();
    size_t base_count = live_count();
    bool reached_success = false;
    for (long at = 0; at < 10000; at++) {
        firc_d2_strategy_t *s = (firc_d2_strategy_t *)(uintptr_t)1;
        firc_strategy_error_t err;
        arm_from(at);
        firc_err_t r = firc_d2_strategy_compile(doc, strlen(doc), &s, &err);
        long seen = alloc_seen();
        disarm();
        if (r == FIRC_OK) {
            ASSERT(s != NULL);
            ASSERT(seen >= 1);
            ASSERT_EQ(FIRC_OK, firc_d2_strategy_verify(s, NULL, 0));
            firc_d2_strategy_free(s);
            ASSERT_EQ(base_bytes, live_bytes());
            ASSERT_EQ(base_count, live_count());
            reached_success = true;
            break;
        }
        ASSERT(s == NULL);
        ASSERT_EQ(FIRC_ERR_NOMEM, r);
        ASSERT_EQ(FIRC_STRATEGY_ERROR_OTHER, err.kind);
        ASSERT(err.field[0] != '\0' && err.why[0] != '\0');
        ASSERT(seen > at);
        ASSERT_EQ(base_bytes, live_bytes());
        ASSERT_EQ(base_count, live_count());
    }
    ASSERT(reached_success);
    free(doc);
    ASSERT_EQ(outer_bytes, live_bytes());
    ASSERT_EQ(outer_count, live_count());
    PASS();
}

TEST ir_encode_decode_fault_injection_is_atomic_and_leak_free(void) {
    size_t outer_bytes = live_bytes();
    size_t outer_count = live_count();
    char *doc = complex_doc("alloc.ir", 78);
    ASSERT(doc != NULL);
    firc_d2_strategy_t *s = NULL;
    firc_strategy_error_t serr;
    ASSERT_EQ(FIRC_OK, firc_d2_strategy_compile(doc, strlen(doc), &s, &serr));
    free(doc);
    ASSERT(s != NULL);

    uint8_t *gold = NULL;
    size_t gold_len = 0;
    ASSERT_EQ(FIRC_OK, firc_d2_ir_encode(s->ir, &gold, &gold_len));
    ASSERT(gold != NULL && gold_len > FIRC_D2_IR_HEADER_LEN);

    size_t enc_base_bytes = live_bytes();
    size_t enc_base_count = live_count();
    bool enc_done = false;
    for (long at = 0; at < 10000; at++) {
        uint8_t *out = (uint8_t *)(uintptr_t)1;
        size_t out_len = 999;
        arm_from(at);
        firc_err_t r = firc_d2_ir_encode(s->ir, &out, &out_len);
        long seen = alloc_seen();
        disarm();
        if (r == FIRC_OK) {
            ASSERT(out != NULL);
            ASSERT_EQ(gold_len, out_len);
            ASSERT_EQ(0, memcmp(gold, out, gold_len));
            ASSERT(seen >= 1);
            free(out);
            ASSERT_EQ(enc_base_bytes, live_bytes());
            ASSERT_EQ(enc_base_count, live_count());
            enc_done = true;
            break;
        }
        ASSERT_EQ(FIRC_ERR_NOMEM, r);
        ASSERT(out == NULL);
        ASSERT_EQ(0u, out_len);
        ASSERT(seen > at);
        ASSERT_EQ(enc_base_bytes, live_bytes());
        ASSERT_EQ(enc_base_count, live_count());
    }
    ASSERT(enc_done);
    firc_d2_strategy_free(s);

    size_t dec_base_bytes = live_bytes();
    size_t dec_base_count = live_count();
    bool dec_done = false;
    for (long at = 0; at < 10000; at++) {
        firc_d2_ir_t *dec = (firc_d2_ir_t *)(uintptr_t)1;
        char why[128] = "";
    (void)why;
        arm_from(at);
        firc_err_t r = firc_d2_ir_decode(gold, gold_len, &dec, why, sizeof why);
        long seen = alloc_seen();
        disarm();
        if (r == FIRC_OK) {
            ASSERT(dec != NULL);
            uint8_t *re = NULL;
            size_t relen = 0;
            ASSERT_EQ(FIRC_OK, firc_d2_ir_encode(dec, &re, &relen));
            ASSERT_EQ(gold_len, relen);
            ASSERT_EQ(0, memcmp(gold, re, gold_len));
            free(re);
            firc_d2_ir_free(dec);
            ASSERT_EQ(dec_base_bytes, live_bytes());
            ASSERT_EQ(dec_base_count, live_count());
            dec_done = true;
            break;
        }
        ASSERT_EQ(FIRC_ERR_NOMEM, r);
        ASSERT(dec == NULL);
        ASSERT(seen > at);
        ASSERT_EQ(dec_base_bytes, live_bytes());
        ASSERT_EQ(dec_base_count, live_count());
    }
    ASSERT(dec_done);
    free(gold);
    ASSERT_EQ(outer_bytes, live_bytes());
    ASSERT_EQ(outer_count, live_count());
    PASS();
}

TEST catalog_builtin_d1_fault_injection_rolls_back(void) {
    size_t outer_bytes = live_bytes();
    size_t outer_count = live_count();
    char *doc = minimal_doc("base", 1);
    ASSERT(doc != NULL);
    firc_strategy_catalog_t *cat = firc_strategy_catalog_new();
    ASSERT(cat != NULL);
    firc_strategy_error_t err;
    ASSERT_EQ(FIRC_OK, firc_strategy_catalog_add_d2_json(cat, doc, strlen(doc), "base", &err));
    free(doc);
    ASSERT(cat != NULL);
    ASSERT_EQ(1u, firc_strategy_catalog_count(cat));
    const firc_strategy_entry_t *base_entry = firc_strategy_catalog_at(cat, 0);
    ASSERT(base_entry != NULL);
    char base_id[FIRC_STRATEGY_ID_BUF];
    memcpy(base_id, base_entry->id, sizeof base_id);
    size_t base_resident = firc_strategy_catalog_resident_bytes(cat);
    size_t base_d2_resident = firc_strategy_catalog_d2_resident_bytes(cat);
    size_t base_bytes = live_bytes();
    size_t base_count = live_count();
    bool reached_success = false;
    for (long at = 0; at < 100000; at++) {
        firc_strategy_error_t ferr;
        arm_from(at);
        firc_err_t r = firc_strategy_catalog_add_builtin_d1(cat, &ferr);
        long seen = alloc_seen();
        disarm();
        if (r == FIRC_OK) {
            ASSERT_EQ(72u, firc_strategy_catalog_count(cat));
            ASSERT_EQ(base_entry, firc_strategy_catalog_find(cat, base_id));
            ASSERT(firc_strategy_catalog_resident_bytes(cat) > base_resident);
            ASSERT_EQ(base_d2_resident, firc_strategy_catalog_d2_resident_bytes(cat));
            ASSERT(seen >= 1);
            reached_success = true;
            break;
        }
        ASSERT_EQ(FIRC_ERR_NOMEM, r);
        ASSERT(seen > at);
        ASSERT_EQ(1u, firc_strategy_catalog_count(cat));
        ASSERT_EQ(base_resident, firc_strategy_catalog_resident_bytes(cat));
        ASSERT_EQ(base_d2_resident, firc_strategy_catalog_d2_resident_bytes(cat));
        ASSERT_EQ(base_entry, firc_strategy_catalog_at(cat, 0));
        ASSERT_EQ(base_entry, firc_strategy_catalog_find(cat, base_id));
        ASSERT_STR_EQ("base", base_entry->name);
        ASSERT_EQ(base_bytes, live_bytes());
        ASSERT_EQ(base_count, live_count());
    }
    ASSERT(reached_success);
    firc_strategy_catalog_free(cat);
    ASSERT_EQ(outer_bytes, live_bytes());
    ASSERT_EQ(outer_count, live_count());
    PASS();
}

TEST catalog_add_d2_fault_injection_rolls_back(void) {
    size_t outer_bytes = live_bytes();
    size_t outer_count = live_count();
    firc_strategy_catalog_t *cat = firc_strategy_catalog_new();
    ASSERT(cat != NULL);
    firc_strategy_error_t err;
    ASSERT_EQ(FIRC_OK, firc_strategy_catalog_add_builtin_d1(cat, &err));
    char *doc = minimal_doc("newd2", 2);
    ASSERT(doc != NULL);
    firc_d2_strategy_t *s = NULL;
    ASSERT_EQ(FIRC_OK, firc_d2_strategy_compile(doc, strlen(doc), &s, &err));
    free(doc);
    ASSERT(s != NULL);
    size_t base_resident = firc_strategy_catalog_resident_bytes(cat);
    size_t base_d2_resident = firc_strategy_catalog_d2_resident_bytes(cat);
    size_t base_bytes = live_bytes();
    size_t base_count = live_count();
    bool reached_success = false;
    for (long at = 0; at < 10000; at++) {
        firc_strategy_error_t ferr;
        arm_from(at);
        firc_err_t r = firc_strategy_catalog_add_d2(cat, s, "newd2", &ferr);
        long seen = alloc_seen();
        disarm();
        if (r == FIRC_OK) {
            ASSERT_EQ(72u, firc_strategy_catalog_count(cat));
            ASSERT(firc_strategy_catalog_d2_resident_bytes(cat) > base_d2_resident);
            ASSERT(firc_strategy_catalog_d2_resident_bytes(cat) >=
                   firc_d2_strategy_resident_bytes(s));
            ASSERT(firc_strategy_catalog_resident_bytes(cat) > base_resident);
            ASSERT(seen >= 1);
            reached_success = true;
            break;
        }
        ASSERT_EQ(FIRC_ERR_NOMEM, r);
        ASSERT(seen > at);
        ASSERT_EQ(71u, firc_strategy_catalog_count(cat));
        ASSERT_EQ(base_resident, firc_strategy_catalog_resident_bytes(cat));
        ASSERT_EQ(base_d2_resident, firc_strategy_catalog_d2_resident_bytes(cat));
        ASSERT_EQ(FIRC_OK, firc_d2_strategy_verify(s, NULL, 0));
        ASSERT_EQ(base_bytes, live_bytes());
        ASSERT_EQ(base_count, live_count());
    }
    ASSERT(reached_success);
    /* On success the catalog owns s. */
    firc_strategy_catalog_free(cat);
    ASSERT_EQ(outer_bytes, live_bytes());
    ASSERT_EQ(outer_count, live_count());
    PASS();
}

TEST catalog_add_d2_json_fault_injection_rolls_back(void) {
    size_t outer_bytes = live_bytes();
    size_t outer_count = live_count();
    firc_strategy_catalog_t *cat = firc_strategy_catalog_new();
    ASSERT(cat != NULL);
    char *base_doc = minimal_doc("basejson", 1);
    char *doc = complex_doc("sweepjson", 79);
    ASSERT(base_doc != NULL && doc != NULL);
    firc_strategy_error_t err;
    ASSERT_EQ(FIRC_OK, firc_strategy_catalog_add_d2_json(cat, base_doc, strlen(base_doc), "base",
                                                         &err));
    free(base_doc);
    ASSERT_EQ(1u, firc_strategy_catalog_count(cat));
    const firc_strategy_entry_t *base_entry = firc_strategy_catalog_at(cat, 0);
    ASSERT(base_entry != NULL);
    char base_id[FIRC_STRATEGY_ID_BUF];
    memcpy(base_id, base_entry->id, sizeof base_id);
    size_t base_resident = firc_strategy_catalog_resident_bytes(cat);
    size_t base_d2_resident = firc_strategy_catalog_d2_resident_bytes(cat);
    size_t base_bytes = live_bytes();
    size_t base_count = live_count();
    bool reached_success = false;
    for (long at = 0; at < 10000; at++) {
        firc_strategy_error_t ferr;
        arm_from(at);
        firc_err_t r = firc_strategy_catalog_add_d2_json(cat, doc, strlen(doc), "sweep", &ferr);
        long seen = alloc_seen();
        disarm();
        if (r == FIRC_OK) {
            ASSERT_EQ(2u, firc_strategy_catalog_count(cat));
            ASSERT_EQ(base_entry, firc_strategy_catalog_find(cat, base_id));
            ASSERT(firc_strategy_catalog_resident_bytes(cat) > base_resident);
            ASSERT(firc_strategy_catalog_d2_resident_bytes(cat) > base_d2_resident);
            ASSERT(seen >= 1);
            reached_success = true;
            break;
        }
        ASSERT_EQ(FIRC_ERR_NOMEM, r);
        ASSERT_EQ(FIRC_STRATEGY_ERROR_OTHER, ferr.kind);
        ASSERT(ferr.field[0] != '\0' && ferr.why[0] != '\0');
        ASSERT(seen > at);
        ASSERT_EQ(1u, firc_strategy_catalog_count(cat));
        ASSERT_EQ(base_resident, firc_strategy_catalog_resident_bytes(cat));
        ASSERT_EQ(base_d2_resident, firc_strategy_catalog_d2_resident_bytes(cat));
        ASSERT_EQ(base_entry, firc_strategy_catalog_at(cat, 0));
        ASSERT_EQ(base_entry, firc_strategy_catalog_find(cat, base_id));
        ASSERT_STR_EQ("basejson", base_entry->name);
        ASSERT_EQ(base_bytes, live_bytes());
        ASSERT_EQ(base_count, live_count());
    }
    ASSERT(reached_success);
    free(doc);
    firc_strategy_catalog_free(cat);
    ASSERT_EQ(outer_bytes, live_bytes());
    ASSERT_EQ(outer_count, live_count());
    PASS();
}

TEST snapshot_encode_fault_injection_is_atomic_and_leak_free(void) {
    size_t outer_bytes = live_bytes();
    size_t outer_count = live_count();
    firc_strategy_catalog_t *cat = firc_strategy_catalog_new();
    ASSERT(cat != NULL);
    firc_strategy_error_t err;
    ASSERT_EQ(FIRC_OK, firc_strategy_catalog_add_builtin_d1(cat, &err));
    char *doc = complex_doc("snapenc", 80);
    ASSERT(doc != NULL);
    ASSERT_EQ(FIRC_OK, firc_strategy_catalog_add_d2_json(cat, doc, strlen(doc), "enc", &err));
    free(doc);
    ASSERT_EQ(72u, firc_strategy_catalog_count(cat));
    size_t base_bytes = live_bytes();
    size_t base_count = live_count();
    bool reached_success = false;
    for (long at = 0; at < 100000; at++) {
        uint8_t *out = (uint8_t *)(uintptr_t)1;
        size_t out_len = 999;
        char why[128] = "";
    (void)why;
        arm_from(at);
        firc_err_t r = firc_strategy_snapshot_encode(cat, &out, &out_len, &g_serr);
        long seen = alloc_seen();
        disarm();
        if (r == FIRC_OK) {
            ASSERT(out != NULL);
            ASSERT(out_len > FIRC_STRATEGY_SNAPSHOT_HEADER_LEN);
            ASSERT(out_len <= FIRC_STRATEGY_SERIALIZED_MAX_BYTES);
            ASSERT(seen >= 1);
            free(out);
            ASSERT_EQ(base_bytes, live_bytes());
            ASSERT_EQ(base_count, live_count());
            reached_success = true;
            break;
        }
        ASSERT_EQ(FIRC_ERR_NOMEM, r);
        ASSERT(out == NULL);
        ASSERT_EQ(0u, out_len);
        ASSERT(seen > at);
        ASSERT_EQ(base_bytes, live_bytes());
        ASSERT_EQ(base_count, live_count());
    }
    ASSERT(reached_success);
    firc_strategy_catalog_free(cat);
    ASSERT_EQ(outer_bytes, live_bytes());
    ASSERT_EQ(outer_count, live_count());
    PASS();
}

TEST snapshot_decode_fault_injection_is_atomic_and_leak_free(void) {
    size_t outer_bytes = live_bytes();
    size_t outer_count = live_count();
    firc_strategy_catalog_t *cat = firc_strategy_catalog_new();
    ASSERT(cat != NULL);
    firc_strategy_error_t err;
    ASSERT_EQ(FIRC_OK, firc_strategy_catalog_add_builtin_d1(cat, &err));
    char *doc = complex_doc("snapdec", 81);
    ASSERT(doc != NULL);
    ASSERT_EQ(FIRC_OK, firc_strategy_catalog_add_d2_json(cat, doc, strlen(doc), "dec", &err));
    free(doc);
    uint8_t *snap = NULL;
    size_t snap_len = 0;
    char why[128] = "";
    (void)why;
    ASSERT_EQ(FIRC_OK, firc_strategy_snapshot_encode(cat, &snap, &snap_len, &g_serr));
    ASSERT(snap != NULL && snap_len > FIRC_STRATEGY_SNAPSHOT_HEADER_LEN);
    firc_strategy_catalog_free(cat);
    size_t base_bytes = live_bytes();
    size_t base_count = live_count();
    bool reached_success = false;
    for (long at = 0; at < 100000; at++) {
        firc_snapshot_t out;
        memset(&out, 0x5a, sizeof out);
        char dwhy[128] = "";
        (void)dwhy;
        arm_from(at);
        firc_err_t r = firc_strategy_snapshot_decode(snap, snap_len, &out, &g_serr);
        long seen = alloc_seen();
        disarm();
        if (r == FIRC_OK) {
            ASSERT_EQ(1u, (unsigned)out.abi_version);
            ASSERT_EQ(72u, out.count);
            ASSERT(out.entries != NULL);
            ASSERT(firc_snapshot_d2_resident_bytes(&out) > 0);
            ASSERT(firc_snapshot_d2_resident_bytes(&out) <= FIRC_D2_SET_RESIDENT_MAX_BYTES);
            ASSERT(firc_snapshot_resident_bytes(&out) > 0);
            firc_snapshot_free(&out);
            ASSERT_EQ(base_bytes, live_bytes());
            ASSERT_EQ(base_count, live_count());
            ASSERT(seen >= 1);
            reached_success = true;
            break;
        }
        ASSERT_EQ(FIRC_ERR_NOMEM, r);
        ASSERT_EQ(0u, (unsigned)out.abi_version);
        ASSERT_EQ(0u, out.count);
        ASSERT(out.entries == NULL);
        ASSERT(seen > at);
        ASSERT_EQ(base_bytes, live_bytes());
        ASSERT_EQ(base_count, live_count());
    }
    ASSERT(reached_success);
    free(snap);
    ASSERT_EQ(outer_bytes, live_bytes());
    ASSERT_EQ(outer_count, live_count());
    PASS();
}

/* ---- resident accounting, limits and measurements ----------------------- */

TEST compact_ir_resident_measurements_1_16_32_minimal(void) {
    size_t outer_bytes = live_bytes();
    size_t outer_count = live_count();
    const int counts[] = {1, 16, 32};
    for (size_t ci = 0; ci < sizeof counts / sizeof counts[0]; ci++) {
        int n = counts[ci];
        char *docs[32];
        memset(docs, 0, sizeof docs);
        for (int i = 0; i < n; i++) {
            char name[32];
            snprintf(name, sizeof name, "min%d_%d", n, i);
            docs[i] = minimal_doc(name, i + 1);
            ASSERT(docs[i] != NULL);
        }
        firc_strategy_catalog_t *cat = firc_strategy_catalog_new();
        ASSERT(cat != NULL);
        size_t base = live_bytes();
        reset_peak();
        firc_strategy_error_t err;
        for (int i = 0; i < n; i++) {
            firc_err_t r = firc_strategy_catalog_add_d2_json(cat, docs[i], strlen(docs[i]), "min",
                                                             &err);
            free(docs[i]);
            docs[i] = NULL;
            ASSERT_EQ(FIRC_OK, r);
        }
        size_t peak_load = peak_bytes() - base;
        ASSERT(peak_load > 0);
        ASSERT_EQ((size_t)n, firc_strategy_catalog_count(cat));
        size_t resident = firc_strategy_catalog_d2_resident_bytes(cat);
        ASSERT(resident > 0);
        ASSERT(resident <= FIRC_D2_SET_RESIDENT_MAX_BYTES);
        ASSERT(firc_strategy_catalog_resident_bytes(cat) > 0u);
        ASSERT(resident <= FIRC_D2_SET_RESIDENT_MAX_BYTES);
        for (size_t i = 0; i < (size_t)n; i++) {
            const firc_strategy_entry_t *e = firc_strategy_catalog_at(cat, i);
            ASSERT(e != NULL && e->source == FIRC_SOURCE_EXTERNAL_D2);
            const firc_d2_strategy_t *s = e->handle;
            ASSERT(s != NULL);
            size_t single = firc_d2_strategy_resident_bytes(s);
            ASSERT(firc_d2_ir_resident_bytes(s->ir) < 1024u);
            ASSERT(single < 1024u);
            ASSERT(single <= FIRC_D2_STRATEGY_RESIDENT_MAX_BYTES);
            ASSERT_EQ(FIRC_OK, firc_d2_strategy_verify(s, NULL, 0));
        }
        base = live_bytes();
        reset_peak();
        uint8_t *snap = NULL;
        size_t snap_len = 0;
        char why[128] = "";
    (void)why;
        ASSERT_EQ(FIRC_OK, firc_strategy_snapshot_encode(cat, &snap, &snap_len, &g_serr));
        size_t peak_encode = peak_bytes() - base;
        ASSERT(peak_encode > 0);
        ASSERT(snap != NULL && snap_len > FIRC_STRATEGY_SNAPSHOT_HEADER_LEN);
        ASSERT(snap_len <= FIRC_STRATEGY_SERIALIZED_MAX_BYTES);
        base = live_bytes();
        reset_peak();
        firc_snapshot_t dec;
        ASSERT_EQ(FIRC_OK, firc_strategy_snapshot_decode(snap, snap_len, &dec, &g_serr));
        size_t peak_decode = peak_bytes() - base;
        ASSERT(peak_decode > 0);
        ASSERT_EQ((size_t)n, dec.count);
        ASSERT(firc_snapshot_d2_resident_bytes(&dec) > 0);
        ASSERT(firc_snapshot_d2_resident_bytes(&dec) <= FIRC_D2_SET_RESIDENT_MAX_BYTES);
        firc_snapshot_free(&dec);
        free(snap);
        firc_strategy_catalog_free(cat);
        ASSERT_EQ(outer_bytes, live_bytes());
        ASSERT_EQ(outer_count, live_count());
    }
    PASS();
}

TEST boundary_max_metadata_resident_measurements_1_16_32(void) {
    size_t outer_bytes = live_bytes();
    size_t outer_count = live_count();
    const int counts[] = {1, 16, 32};
    for (size_t ci = 0; ci < sizeof counts / sizeof counts[0]; ci++) {
        int n = counts[ci];
        firc_strategy_catalog_t *cat = firc_strategy_catalog_new();
        ASSERT(cat != NULL);
        size_t base = live_bytes();
        reset_peak();
        firc_strategy_error_t err;
        for (int i = 0; i < n; i++) {
            char *d = boundary_doc(i + 1);
            ASSERT(d != NULL);
            firc_err_t r = firc_strategy_catalog_add_d2_json(cat, d, strlen(d), "boundary", &err);
            free(d);
            ASSERT_EQ(FIRC_OK, r);
        }
        size_t peak_load = peak_bytes() - base;
        ASSERT(peak_load > 0);
        ASSERT_EQ((size_t)n, firc_strategy_catalog_count(cat));
        size_t resident = firc_strategy_catalog_d2_resident_bytes(cat);
        ASSERT(resident > 0);
        ASSERT(resident <= FIRC_D2_SET_RESIDENT_MAX_BYTES);
        if (n == 32) { ASSERT(resident > 480000u); }
        const firc_strategy_entry_t *e = firc_strategy_catalog_at(cat, 0);
        ASSERT(e != NULL);
        const firc_d2_strategy_t *s = e->handle;
        ASSERT(s != NULL);
        ASSERT(firc_d2_strategy_resident_bytes(s) >= 11500u);
        ASSERT(firc_d2_strategy_resident_bytes(s) <= FIRC_D2_STRATEGY_RESIDENT_MAX_BYTES);
        ASSERT_EQ(FIRC_OK, firc_d2_strategy_verify(s, NULL, 0));
        base = live_bytes();
        reset_peak();
        uint8_t *snap = NULL;
        size_t snap_len = 0;
        char why[128] = "";
    (void)why;
        ASSERT_EQ(FIRC_OK, firc_strategy_snapshot_encode(cat, &snap, &snap_len, &g_serr));
        size_t peak_encode = peak_bytes() - base;
        ASSERT(peak_encode > 0);
        ASSERT(snap != NULL && snap_len > FIRC_STRATEGY_SNAPSHOT_HEADER_LEN);
        ASSERT(snap_len <= FIRC_STRATEGY_SERIALIZED_MAX_BYTES);
        base = live_bytes();
        reset_peak();
        firc_snapshot_t dec;
        ASSERT_EQ(FIRC_OK, firc_strategy_snapshot_decode(snap, snap_len, &dec, &g_serr));
        size_t peak_decode = peak_bytes() - base;
        ASSERT(peak_decode > 0);
        ASSERT_EQ((size_t)n, dec.count);
        size_t dec_resident = firc_snapshot_d2_resident_bytes(&dec);
        ASSERT(dec_resident > 0);
        ASSERT(dec_resident <= FIRC_D2_SET_RESIDENT_MAX_BYTES);
        if (n == 32) { ASSERT(dec_resident > 400000u); }
        firc_snapshot_free(&dec);
        free(snap);
        firc_strategy_catalog_free(cat);
        ASSERT_EQ(outer_bytes, live_bytes());
        ASSERT_EQ(outer_count, live_count());
    }
    PASS();
}

TEST boundary_maxdoc_resident_limits_and_over_limit_atomicity(void) {
    size_t outer_bytes = live_bytes();
    size_t outer_count = live_count();

    /* Single maximal-asset document fits <= 64 KiB resident and survives the
     * snapshot roundtrip including its 60,000 raw asset bytes. */
    firc_strategy_catalog_t *one = firc_strategy_catalog_new();
    ASSERT(one != NULL);
    char *doc = maxdoc("maxsingle", 1);
    ASSERT(doc != NULL);
    firc_strategy_error_t err;
    ASSERT_EQ(FIRC_OK, firc_strategy_catalog_add_d2_json(one, doc, strlen(doc), "max", &err));
    free(doc);
    ASSERT_EQ(1u, firc_strategy_catalog_count(one));
    const firc_strategy_entry_t *e0 = firc_strategy_catalog_at(one, 0);
    ASSERT(e0 != NULL);
    const firc_d2_strategy_t *s0 = e0->handle;
    size_t single_resident = firc_d2_strategy_resident_bytes(s0);
    ASSERT(single_resident >= 60000u);
    ASSERT(single_resident <= FIRC_D2_STRATEGY_RESIDENT_MAX_BYTES);
    ASSERT(firc_d2_ir_resident_bytes(s0->ir) <= FIRC_D2_STRATEGY_RESIDENT_MAX_BYTES);
    uint8_t *snap = NULL;
    size_t snap_len = 0;
    char why[128] = "";
    (void)why;
    ASSERT_EQ(FIRC_OK, firc_strategy_snapshot_encode(one, &snap, &snap_len, &g_serr));
    firc_snapshot_t dec;
    ASSERT_EQ(FIRC_OK, firc_strategy_snapshot_decode(snap, snap_len, &dec, &g_serr));
    ASSERT_EQ(1u, dec.count);
    ASSERT(dec.entries != NULL);
    ASSERT(dec.entries[0].source == FIRC_SOURCE_EXTERNAL_D2);
    ASSERT(dec.entries[0].ir != NULL);
    ASSERT_EQ(60000u, (unsigned)dec.entries[0].ir->asset_data_len);
    const uint8_t *asset_bytes = firc_d2_ir_asset_data(dec.entries[0].ir);
    ASSERT(asset_bytes != NULL);
    for (size_t i = 0; i < 60000u; i++) {
        ASSERT_EQ(0u, (unsigned)asset_bytes[i]);
    }
    ASSERT(firc_snapshot_d2_resident_bytes(&dec) <= FIRC_D2_STRATEGY_RESIDENT_MAX_BYTES);
    firc_snapshot_free(&dec);
    free(snap);
    firc_strategy_catalog_free(one);
    ASSERT_EQ(outer_bytes, live_bytes());
    ASSERT_EQ(outer_count, live_count());

    /* A set of maximal-asset documents hits the 512 KiB set limit before 16
     * strategies; the rejected addition leaves the catalog unchanged. */
    firc_strategy_catalog_t *set = firc_strategy_catalog_new();
    ASSERT(set != NULL);
    bool rejected = false;
    for (int i = 0; i < 16; i++) {
        char name[32];
        snprintf(name, sizeof name, "maxset%d", i);
        size_t clean_live = live_bytes();
        size_t before_count = firc_strategy_catalog_count(set);
        size_t before_resident = firc_strategy_catalog_d2_resident_bytes(set);
        char *d = maxdoc(name, i + 1);
        ASSERT(d != NULL);
        firc_strategy_error_t ferr;
        firc_err_t r = firc_strategy_catalog_add_d2_json(set, d, strlen(d), "max", &ferr);
        free(d);
        if (r != FIRC_OK) {
            ASSERT_EQ(FIRC_ERR_LIMIT, r);
            ASSERT_EQ(before_count, firc_strategy_catalog_count(set));
            ASSERT_EQ(before_resident, firc_strategy_catalog_d2_resident_bytes(set));
            ASSERT_EQ(clean_live, live_bytes());
            rejected = true;
            break;
        }
        ASSERT_EQ(before_count + 1u, firc_strategy_catalog_count(set));
        ASSERT(firc_strategy_catalog_d2_resident_bytes(set) <= FIRC_D2_SET_RESIDENT_MAX_BYTES);
    }
    ASSERT(rejected);
    size_t loaded = firc_strategy_catalog_count(set);
    ASSERT(loaded >= 1u && loaded < 16u);
    ASSERT(firc_strategy_catalog_d2_resident_bytes(set) <= FIRC_D2_SET_RESIDENT_MAX_BYTES);
    ASSERT_EQ(FIRC_OK, firc_strategy_snapshot_encode(set, &snap, &snap_len, &g_serr));
    ASSERT_EQ(FIRC_OK, firc_strategy_snapshot_decode(snap, snap_len, &dec, &g_serr));
    ASSERT_EQ(loaded, dec.count);
    ASSERT(firc_snapshot_d2_resident_bytes(&dec) <= FIRC_D2_SET_RESIDENT_MAX_BYTES);
    firc_snapshot_free(&dec);
    free(snap);
    firc_strategy_catalog_free(set);
    ASSERT_EQ(outer_bytes, live_bytes());
    ASSERT_EQ(outer_count, live_count());

    /* 32 minimal D2 documents fill the document limit; the 33rd is rejected
     * atomically with no state/accounting change or leak. */
    firc_strategy_catalog_t *full = firc_strategy_catalog_new();
    ASSERT(full != NULL);
    for (int i = 0; i < 32; i++) {
        char name[32];
        snprintf(name, sizeof name, "full%d", i);
        char *d = minimal_doc(name, i + 1);
        ASSERT(d != NULL);
        firc_err_t r = firc_strategy_catalog_add_d2_json(full, d, strlen(d), "full", &err);
        free(d);
        ASSERT_EQ(FIRC_OK, r);
    }
    ASSERT_EQ(32u, firc_strategy_catalog_count(full));
    size_t full_resident = firc_strategy_catalog_d2_resident_bytes(full);
    size_t full_live = live_bytes();
    char *extra = minimal_doc("full33", 33);
    ASSERT(extra != NULL);
    firc_strategy_error_t eerr;
    ASSERT_EQ(FIRC_ERR_LIMIT,
              firc_strategy_catalog_add_d2_json(full, extra, strlen(extra), "extra", &eerr));
    free(extra);
    ASSERT_EQ(32u, firc_strategy_catalog_count(full));
    ASSERT_EQ(full_resident, firc_strategy_catalog_d2_resident_bytes(full));
    ASSERT_EQ(full_live, live_bytes());
    firc_strategy_catalog_free(full);
    ASSERT_EQ(outer_bytes, live_bytes());
    ASSERT_EQ(outer_count, live_count());
    PASS();
}

TEST metadata_is_fully_validated_before_every_use(void) {
    size_t outer_bytes = live_bytes();
    size_t outer_count = live_count();
    ASSERT(firc_strategy_metadata_valid("ok", "", NULL, 0));
    const char *ok_tags[] = {"a", "b"};
    ASSERT(firc_strategy_metadata_valid("ok", "desc", (char *const *)ok_tags, 2));
    ASSERT(!firc_strategy_metadata_valid(NULL, "", NULL, 0));
    ASSERT(!firc_strategy_metadata_valid("", "", NULL, 0));
    ASSERT(!firc_strategy_metadata_valid("bad\x01", "", NULL, 0));
    ASSERT(!firc_strategy_metadata_valid("ok", NULL, NULL, 0));
    ASSERT(!firc_strategy_metadata_valid("ok", "", NULL, 1));
    const char *bad_tags[] = {"a", "a"};
    ASSERT(!firc_strategy_metadata_valid("ok", "", (char *const *)bad_tags, 2));
    const char *empty_tag[] = {""};
    ASSERT(!firc_strategy_metadata_valid("ok", "", (char *const *)empty_tag, 1));
    const char *null_tag[] = {NULL};
    ASSERT(!firc_strategy_metadata_valid("ok", "", (char *const *)null_tag, 1));
    const char *ctrl_tag[] = {"x\x02"};
    ASSERT(!firc_strategy_metadata_valid("ok", "", (char *const *)ctrl_tag, 1));
    char long_name[FIRC_STRATEGY_NAME_MAX + 2u];
    memset(long_name, 'a', sizeof long_name - 1u);
    long_name[sizeof long_name - 1u] = '\0';
    ASSERT(!firc_strategy_metadata_valid(long_name, "", NULL, 0));
    long_name[FIRC_STRATEGY_NAME_MAX] = '\0';
    ASSERT(firc_strategy_metadata_valid(long_name, "", NULL, 0));
    char long_desc[FIRC_STRATEGY_DESCRIPTION_MAX + 2u];
    memset(long_desc, 'd', sizeof long_desc - 1u);
    long_desc[sizeof long_desc - 1u] = '\0';
    ASSERT(!firc_strategy_metadata_valid("ok", long_desc, NULL, 0));
    long_desc[FIRC_STRATEGY_DESCRIPTION_MAX] = '\0';
    ASSERT(firc_strategy_metadata_valid("ok", long_desc, NULL, 0));
    const char *many_tags[FIRC_STRATEGY_TAGS_MAX + 1u];
    for (size_t i = 0; i < FIRC_STRATEGY_TAGS_MAX + 1u; i++) { many_tags[i] = "t"; }
    ASSERT(!firc_strategy_metadata_valid("ok", "", (char *const *)many_tags,
                                         FIRC_STRATEGY_TAGS_MAX + 1u));

    /* Direct strategy verification rejects tampered name/description/tags. */
    char *doc = complex_doc("meta.check", 82);
    ASSERT(doc != NULL);
    firc_d2_strategy_t *s = NULL;
    firc_strategy_error_t err;
    ASSERT_EQ(FIRC_OK, firc_d2_strategy_compile(doc, strlen(doc), &s, &err));
    free(doc);
    char why[128] = "";
    (void)why;
    ASSERT_EQ(FIRC_OK, firc_d2_strategy_verify(s, why, sizeof why));
    s->name[0] = '\x01';
    ASSERT_EQ(FIRC_ERR_PROTO, firc_d2_strategy_verify(s, why, sizeof why));
    s->name[0] = 'm';
    s->description[0] = '\x1f';
    ASSERT_EQ(FIRC_ERR_PROTO, firc_d2_strategy_verify(s, why, sizeof why));
    s->description[0] = 'c';
    s->tags[0][0] = '\x03';
    ASSERT_EQ(FIRC_ERR_PROTO, firc_d2_strategy_verify(s, why, sizeof why));
    s->tags[0][0] = 'a';
    s->n_tags = FIRC_STRATEGY_TAGS_MAX + 1u;
    ASSERT_EQ(FIRC_ERR_PROTO, firc_d2_strategy_verify(s, why, sizeof why));
    s->n_tags = 2;
    ASSERT_EQ(FIRC_OK, firc_d2_strategy_verify(s, why, sizeof why));
    firc_d2_strategy_free(s);

    /* Snapshot encode validates catalog entry and handle metadata before use. */
    firc_strategy_catalog_t *cat = firc_strategy_catalog_new();
    ASSERT(cat != NULL);
    char *d2 = complex_doc("catmeta", 83);
    ASSERT(d2 != NULL);
    ASSERT_EQ(FIRC_OK, firc_strategy_catalog_add_d2_json(cat, d2, strlen(d2), "meta", &err));
    free(d2);
    const firc_strategy_entry_t *ce = firc_strategy_catalog_at(cat, 0);
    ASSERT(ce != NULL);
    firc_strategy_entry_t *me = (firc_strategy_entry_t *)(uintptr_t)ce;
    uint8_t *snap = NULL;
    size_t snap_len = 0;
    ASSERT_EQ(FIRC_OK, firc_strategy_snapshot_encode(cat, &snap, &snap_len, &g_serr));
    free(snap);
    snap = NULL;
    char saved = me->name[0];
    me->name[0] = '\x01';
    snap = (uint8_t *)(uintptr_t)1;
    snap_len = 999;
    ASSERT(firc_strategy_snapshot_encode(cat, &snap, &snap_len, &g_serr) != FIRC_OK);
    ASSERT(snap == NULL);
    ASSERT_EQ(0u, snap_len);
    me->name[0] = saved;
    const firc_d2_strategy_t *cs = ce->handle;
    ASSERT(cs != NULL);
    firc_d2_strategy_t *ms = (firc_d2_strategy_t *)(uintptr_t)cs;
    char **orig_tags = ms->tags;
    size_t orig_n_tags = ms->n_tags;
    ASSERT(orig_n_tags == 2u);
    ms->tags = NULL;
    ms->n_tags = 1u;
    ASSERT(firc_strategy_snapshot_encode(cat, &snap, &snap_len, &g_serr) != FIRC_OK);
    ASSERT(snap == NULL);
    ASSERT_EQ(0u, snap_len);
    ms->tags = orig_tags;
    ms->n_tags = orig_n_tags;
    ASSERT_EQ(FIRC_OK, firc_strategy_snapshot_encode(cat, &snap, &snap_len, &g_serr));
    free(snap);
    firc_strategy_catalog_free(cat);
    ASSERT_EQ(outer_bytes, live_bytes());
    ASSERT_EQ(outer_count, live_count());
    PASS();
}


TEST batch_load_fault_injection_is_atomic_and_leak_free(void) {
    size_t outer_bytes = live_bytes();
    size_t outer_count = live_count();
    firc_strategy_catalog_t *cat = firc_strategy_catalog_new();
    ASSERT(cat != NULL);
    firc_strategy_error_t err;
    ASSERT_EQ(FIRC_OK, firc_strategy_catalog_add_builtin_d1(cat, &err));
    char *doc_a = minimal_doc("batchA", 201);
    char *doc_b = complex_doc("batchB", 202);
    ASSERT(doc_a != NULL && doc_b != NULL);
    firc_strategy_d2_source_t sources[2] = {
        {doc_a, strlen(doc_a), "a"},
        {doc_b, strlen(doc_b), "b"},
    };
    size_t base_resident = firc_strategy_catalog_resident_bytes(cat);
    size_t base_d2_resident = firc_strategy_catalog_d2_resident_bytes(cat);
    size_t base_bytes = live_bytes();
    size_t base_count = live_count();
    ASSERT(base_resident > 0u);
    bool reached_success = false;
    for (long at = 0; at < 100000; at++) {
        firc_strategy_source_result_t results[2];
        firc_strategy_error_t ferr;
        arm_from(at);
        firc_err_t r = firc_strategy_catalog_load_d2_batch(cat, sources, 2, results, &ferr);
        long seen = alloc_seen();
        disarm();
        if (r == FIRC_OK) {
            ASSERT_EQ(73u, firc_strategy_catalog_count(cat));
            ASSERT(firc_strategy_catalog_resident_bytes(cat) > base_resident);
            ASSERT(firc_strategy_catalog_d2_resident_bytes(cat) > base_d2_resident);
            ASSERT(results[0].valid && results[0].staged);
            ASSERT(results[1].valid && results[1].staged);
            ASSERT(seen >= 1);
            reached_success = true;
            break;
        }
        ASSERT_EQ(FIRC_ERR_NOMEM, r);
        ASSERT_EQ(FIRC_STRATEGY_ERROR_OTHER, ferr.kind);
        ASSERT(seen > at);
        ASSERT_EQ(71u, firc_strategy_catalog_count(cat));
        ASSERT_EQ(base_resident, firc_strategy_catalog_resident_bytes(cat));
        ASSERT_EQ(base_d2_resident, firc_strategy_catalog_d2_resident_bytes(cat));
        ASSERT_EQ(base_bytes, live_bytes());
        ASSERT_EQ(base_count, live_count());
    }
    ASSERT(reached_success);
    free(doc_a);
    free(doc_b);
    firc_strategy_catalog_free(cat);
    ASSERT_EQ(outer_bytes, live_bytes());
    ASSERT_EQ(outer_count, live_count());
    PASS();
}

TEST error_kind_contract_api_arguments_and_nomem(void) {
    size_t outer_bytes = live_bytes();
    size_t outer_count = live_count();
    firc_strategy_error_t err;
    char *doc = complex_doc("kindcheck", 301);
    char *doc_b = minimal_doc("batchkind", 303);
    ASSERT(doc != NULL && doc_b != NULL);
    const char *bad_doc = "{\"format\":\"wrong\"}";

    /* Invalid API arguments are OTHER/INVAL, not DOC_LIMIT. */
    ASSERT_EQ(FIRC_ERR_INVAL,
              firc_d2_strategy_compile(doc, strlen(doc), NULL, &err));
    ASSERT_EQ(FIRC_STRATEGY_ERROR_OTHER, err.kind);
    ASSERT(err.field[0] != '\0' && err.why[0] != '\0');
    firc_d2_strategy_t *s = (firc_d2_strategy_t *)(uintptr_t)1;
    ASSERT_EQ(FIRC_ERR_INVAL, firc_d2_strategy_compile(NULL, 0, &s, &err));
    ASSERT(s == NULL);
    ASSERT_EQ(FIRC_STRATEGY_ERROR_OTHER, err.kind);
    ASSERT(err.why[0] != '\0');
    s = (firc_d2_strategy_t *)(uintptr_t)1;
    ASSERT_EQ(FIRC_ERR_INVAL, firc_d2_strategy_compile(NULL, 7, &s, &err));
    ASSERT(s == NULL);
    ASSERT_EQ(FIRC_STRATEGY_ERROR_OTHER, err.kind);

    /* Genuine document/schema errors remain DOC_LIMIT. */
    s = (firc_d2_strategy_t *)(uintptr_t)1;
    ASSERT_EQ(FIRC_ERR_INVAL, firc_d2_strategy_compile("", 0, &s, &err));
    ASSERT(s == NULL);
    ASSERT_EQ(FIRC_STRATEGY_ERROR_DOC_LIMIT, err.kind);
    s = (firc_d2_strategy_t *)(uintptr_t)1;
    ASSERT_EQ(FIRC_ERR_INVAL,
              firc_d2_strategy_compile(bad_doc, strlen(bad_doc), &s, &err));
    ASSERT(s == NULL);
    ASSERT_EQ(FIRC_STRATEGY_ERROR_DOC_LIMIT, err.kind);
    ASSERT(err.why[0] != '\0');

    /* Injected NOMEM while copying the JSON document is NOMEM/OTHER. */
    size_t base_bytes = live_bytes();
    size_t base_count = live_count();
    arm_from(0);
    s = (firc_d2_strategy_t *)(uintptr_t)1;
    firc_err_t r = firc_d2_strategy_compile(doc, strlen(doc), &s, &err);
    long seen = alloc_seen();
    disarm();
    ASSERT_EQ(FIRC_ERR_NOMEM, r);
    ASSERT(s == NULL);
    ASSERT(seen > 0);
    ASSERT_EQ(FIRC_STRATEGY_ERROR_OTHER, err.kind);
    ASSERT(err.why[0] != '\0');
    ASSERT_EQ(base_bytes, live_bytes());
    ASSERT_EQ(base_count, live_count());

    /* add_d2_json propagates compile NOMEM as OTHER and stays atomic. */
    firc_strategy_catalog_t *cat = firc_strategy_catalog_new();
    ASSERT(cat != NULL);
    ASSERT_EQ(FIRC_OK, firc_strategy_catalog_add_builtin_d1(cat, &err));
    size_t cat_resident = firc_strategy_catalog_resident_bytes(cat);
    size_t cat_d2_resident = firc_strategy_catalog_d2_resident_bytes(cat);
    base_bytes = live_bytes();
    base_count = live_count();
    arm_from(0);
    r = firc_strategy_catalog_add_d2_json(cat, doc, strlen(doc), "nomem", &err);
    seen = alloc_seen();
    disarm();
    ASSERT_EQ(FIRC_ERR_NOMEM, r);
    ASSERT(seen > 0);
    ASSERT_EQ(FIRC_STRATEGY_ERROR_OTHER, err.kind);
    ASSERT(err.why[0] != '\0');
    ASSERT_EQ(71u, firc_strategy_catalog_count(cat));
    ASSERT_EQ(cat_resident, firc_strategy_catalog_resident_bytes(cat));
    ASSERT_EQ(cat_d2_resident, firc_strategy_catalog_d2_resident_bytes(cat));
    ASSERT_EQ(base_bytes, live_bytes());
    ASSERT_EQ(base_count, live_count());
    ASSERT_EQ(FIRC_ERR_INVAL,
              firc_strategy_catalog_add_d2_json(cat, NULL, 0, "nullbody", &err));
    ASSERT_EQ(FIRC_STRATEGY_ERROR_OTHER, err.kind);
    ASSERT_EQ(71u, firc_strategy_catalog_count(cat));
    ASSERT_EQ(base_bytes, live_bytes());

    /* Batch per-source NOMEM: source result kind and overall kind are OTHER. */
    firc_strategy_d2_source_t sources[2] = {
        {doc, strlen(doc), "a"},
        {doc_b, strlen(doc_b), "b"},
    };
    firc_strategy_source_result_t results[2];
    arm_from(0);
    r = firc_strategy_catalog_load_d2_batch(cat, sources, 2, results, &err);
    seen = alloc_seen();
    disarm();
    ASSERT_EQ(FIRC_ERR_NOMEM, r);
    ASSERT(seen > 0);
    ASSERT_EQ(FIRC_STRATEGY_ERROR_OTHER, err.kind);
    ASSERT(err.why[0] != '\0');
    ASSERT_EQ(FIRC_ERR_NOMEM, results[0].error);
    ASSERT_EQ(FIRC_STRATEGY_ERROR_OTHER, results[0].kind);
    ASSERT_EQ(FIRC_ERR_NOMEM, results[1].error);
    ASSERT_EQ(FIRC_STRATEGY_ERROR_OTHER, results[1].kind);
    ASSERT(!results[0].valid && !results[0].staged);
    ASSERT(!results[1].valid && !results[1].staged);
    ASSERT_EQ(71u, firc_strategy_catalog_count(cat));
    ASSERT_EQ(cat_resident, firc_strategy_catalog_resident_bytes(cat));
    ASSERT_EQ(cat_d2_resident, firc_strategy_catalog_d2_resident_bytes(cat));
    ASSERT_EQ(base_bytes, live_bytes());
    ASSERT_EQ(base_count, live_count());

    /* Normal DOC_LIMIT batch document error stays DOC_LIMIT (no over-broad change). */
    firc_strategy_d2_source_t mixed[2] = {
        {bad_doc, strlen(bad_doc), "bad"},
        {doc_b, strlen(doc_b), "good"},
    };
    r = firc_strategy_catalog_load_d2_batch(cat, mixed, 2, results, &err);
    ASSERT_EQ(FIRC_ERR_INVAL, r);
    ASSERT_EQ(FIRC_STRATEGY_ERROR_DOC_LIMIT, err.kind);
    ASSERT(err.why[0] != '\0');
    ASSERT_EQ(FIRC_ERR_INVAL, results[0].error);
    ASSERT_EQ(FIRC_STRATEGY_ERROR_DOC_LIMIT, results[0].kind);
    ASSERT(!results[0].valid && !results[0].staged && results[0].why[0] != '\0');
    ASSERT(results[1].valid && !results[1].staged);
    ASSERT_EQ(FIRC_OK, results[1].error);
    ASSERT_EQ(FIRC_STRATEGY_ERROR_NONE, results[1].kind);
    ASSERT_EQ(71u, firc_strategy_catalog_count(cat));
    ASSERT_EQ(cat_resident, firc_strategy_catalog_resident_bytes(cat));
    ASSERT_EQ(cat_d2_resident, firc_strategy_catalog_d2_resident_bytes(cat));
    ASSERT_EQ(base_bytes, live_bytes());
    ASSERT_EQ(base_count, live_count());

    firc_strategy_catalog_free(cat);
    free(doc);
    free(doc_b);
    ASSERT_EQ(outer_bytes, live_bytes());
    ASSERT_EQ(outer_count, live_count());
    PASS();
}

TEST accounting_is_conservative_upper_bound_of_tracked_allocations(void) {
    size_t outer_bytes = live_bytes();
    size_t outer_count = live_count();
    firc_strategy_error_t err;

    size_t before_cat = live_bytes();
    firc_strategy_catalog_t *cat = firc_strategy_catalog_new();
    ASSERT(cat != NULL);
    ASSERT_EQ(FIRC_OK, firc_strategy_catalog_add_builtin_d1(cat, &err));
    size_t d1_live = live_bytes() - before_cat;
    ASSERT(firc_strategy_catalog_resident_bytes(cat) >= d1_live);

    char *doc = complex_doc("acct", 210);
    ASSERT(doc != NULL);
    size_t before_compile = live_bytes();
    firc_d2_strategy_t *s = NULL;
    ASSERT_EQ(FIRC_OK, firc_d2_strategy_compile(doc, strlen(doc), &s, &err));
    size_t compiled_live = live_bytes() - before_compile;
    ASSERT(firc_d2_strategy_resident_bytes(s) >= compiled_live);
    free(doc);
    ASSERT_EQ(FIRC_OK, firc_strategy_catalog_add_d2(cat, s, "acct", &err));
    size_t total_live = live_bytes() - before_cat;
    ASSERT(firc_strategy_catalog_resident_bytes(cat) >= total_live);
    ASSERT(firc_strategy_catalog_d2_resident_bytes(cat) >=
           FIRC_D2_SET_CONTAINER_ACCOUNT_BYTES);
    size_t d2_after = firc_strategy_catalog_d2_resident_bytes(cat);
    uint8_t *snap = NULL;
    size_t snap_len = 0;
    size_t before_enc = live_bytes();
    reset_peak();
    ASSERT_EQ(FIRC_OK, firc_strategy_snapshot_encode(cat, &snap, &snap_len, &err));
    ASSERT_EQ(snap_len, peak_bytes() - before_enc);
    ASSERT(snap != NULL && snap_len <= FIRC_STRATEGY_SERIALIZED_MAX_BYTES);

    firc_snapshot_reserve_t reserve;
    ASSERT_EQ(FIRC_OK, firc_strategy_snapshot_estimate(snap, snap_len, &reserve, &err));
    ASSERT_EQ(d2_after, reserve.d2_resident_bytes);

    size_t base = live_bytes();
    reset_peak();
    firc_snapshot_t dec;
    ASSERT_EQ(FIRC_OK, firc_strategy_snapshot_decode(snap, snap_len, &dec, &err));
    size_t dec_peak = peak_bytes() - base;
    size_t dec_live = live_bytes() - base;
    ASSERT(dec_peak > 0u);
    ASSERT_EQ(dec_live, dec_peak);
    ASSERT(dec_live <= firc_snapshot_resident_bytes(&dec));
    ASSERT_EQ(firc_snapshot_resident_bytes(&dec), reserve.resident_bytes);
    ASSERT_EQ(firc_snapshot_d2_resident_bytes(&dec), d2_after);
    firc_snapshot_free(&dec);
    ASSERT_EQ(base, live_bytes());
    free(snap);

    /* Compile workspace: strategy accounting is smaller than the peak parse
     * workspace, but the returned object itself is bounded by the limit. */
    ASSERT(firc_d2_strategy_resident_bytes(s) <= FIRC_D2_STRATEGY_RESIDENT_MAX_BYTES);
    firc_strategy_catalog_free(cat);
    ASSERT_EQ(outer_bytes, live_bytes());
    ASSERT_EQ(outer_count, live_count());
    PASS();
}

TEST decode_peak_and_zero_workspace_bounds(void) {
    size_t outer_bytes = live_bytes();
    size_t outer_count = live_count();
    firc_strategy_error_t err;
    ASSERT_EQ(0u, FIRC_STRATEGY_DECODE_WORKSPACE_MAX_BYTES);

    /* Valid near-boundary 32-document D2 set (max metadata) decode peak is
     * exactly the returned snapshot's own accounted lifecycle, with zero
     * transient workspace. */
    firc_strategy_catalog_t *cat = firc_strategy_catalog_new();
    ASSERT(cat != NULL);
    ASSERT_EQ(FIRC_OK, firc_strategy_catalog_add_builtin_d1(cat, &err));
    for (int i = 0; i < 32; i++) {
        char *d = boundary_doc(i + 1);
        ASSERT(d != NULL);
        ASSERT_EQ(FIRC_OK, firc_strategy_catalog_add_d2_json(cat, d, strlen(d), "bd", &err));
        free(d);
    }
    ASSERT_EQ(103u, firc_strategy_catalog_count(cat));
    ASSERT(firc_strategy_catalog_d2_resident_bytes(cat) <= FIRC_D2_SET_RESIDENT_MAX_BYTES);
    uint8_t *snap = NULL;
    size_t snap_len = 0;
    size_t base = live_bytes();
    reset_peak();
    ASSERT_EQ(FIRC_OK, firc_strategy_snapshot_encode(cat, &snap, &snap_len, &err));
    ASSERT_EQ(snap_len, peak_bytes() - base);
    firc_snapshot_reserve_t reserve;
    base = live_bytes();
    reset_peak();
    ASSERT_EQ(FIRC_OK, firc_strategy_snapshot_estimate(snap, snap_len, &reserve, &err));
    ASSERT_EQ(0u, peak_bytes() - base);
    ASSERT_EQ(base, live_bytes());
    base = live_bytes();
    reset_peak();
    firc_snapshot_t dec;
    ASSERT_EQ(FIRC_OK, firc_strategy_snapshot_decode(snap, snap_len, &dec, &err));
    size_t dec_peak = peak_bytes() - base;
    size_t dec_live = live_bytes() - base;
    ASSERT(dec_peak > 0u);
    ASSERT_EQ(dec_live, dec_peak);
    ASSERT(dec_live <= firc_snapshot_resident_bytes(&dec));
    ASSERT_EQ(reserve.resident_bytes, firc_snapshot_resident_bytes(&dec));
    ASSERT_EQ(reserve.d2_resident_bytes, firc_snapshot_d2_resident_bytes(&dec));
    ASSERT_EQ(32u, reserve.d2_documents);
    firc_snapshot_free(&dec);
    ASSERT_EQ(base, live_bytes());

    /* Crafted/truncated/oversized snapshots are rejected in preflight with
     * zero heap allocation (no attacker-declared-length allocation). */
    uint8_t *bad = malloc(snap_len + 8u);
    ASSERT(bad != NULL);
    /* truncated */
    memcpy(bad, snap, snap_len);
    base = live_bytes();
    reset_peak();
    ASSERT_EQ(FIRC_ERR_INVAL, firc_strategy_snapshot_decode(bad, snap_len - 7u, &dec, &err));
    ASSERT_EQ(0u, peak_bytes() - base);
    ASSERT_EQ(base, live_bytes());
    /* header entry count declares 104 entries (over the 103 limit) */
    memcpy(bad, snap, snap_len);
    bad[16] = 104;
    bad[17] = 0;
    bad[18] = 0;
    bad[19] = 0;
    base = live_bytes();
    reset_peak();
    ASSERT(firc_strategy_snapshot_decode(bad, snap_len, &dec, &err) != FIRC_OK);
    ASSERT_EQ(0u, peak_bytes() - base);
    ASSERT_EQ(base, live_bytes());
    ASSERT(dec.count == 0 && dec.entries == NULL);
    /* trailing byte with unchanged header */
    memcpy(bad, snap, snap_len);
    bad[snap_len] = 0;
    base = live_bytes();
    reset_peak();
    ASSERT_EQ(FIRC_ERR_INVAL, firc_strategy_snapshot_decode(bad, snap_len + 1u, &dec, &err));
    ASSERT_EQ(0u, peak_bytes() - base);
    ASSERT_EQ(base, live_bytes());
    /* oversized input length: refused before any parse/allocation */
    size_t huge = FIRC_STRATEGY_SERIALIZED_MAX_BYTES + 1u;
    uint8_t *huge_buf = calloc(1, huge);
    ASSERT(huge_buf != NULL);
    base = live_bytes();
    reset_peak();
    ASSERT_EQ(FIRC_ERR_LIMIT, firc_strategy_snapshot_decode(huge_buf, huge, &dec, &err));
    ASSERT_EQ(FIRC_STRATEGY_ERROR_SET_LIMIT, err.kind);
    ASSERT_EQ(0u, peak_bytes() - base);
    free(huge_buf);
    free(bad);
    free(snap);
    firc_strategy_catalog_free(cat);

    /* Attacker-declared per-entry canonical length (0x00ffffff) with a
     * resealed body hash is refused in preflight with zero allocation. */
    firc_strategy_catalog_t *one = firc_strategy_catalog_new();
    ASSERT(one != NULL);
    char *mdoc = minimal_doc("D2", 301);
    ASSERT(mdoc != NULL);
    ASSERT_EQ(FIRC_OK, firc_strategy_catalog_add_d2_json(one, mdoc, strlen(mdoc), "one", &err));
    free(mdoc);
    uint8_t *one_snap = NULL;
    size_t one_len = 0;
    ASSERT_EQ(FIRC_OK, firc_strategy_snapshot_encode(one, &one_snap, &one_len, &err));
    firc_strategy_catalog_free(one);
    ASSERT(one_len > FIRC_STRATEGY_SNAPSHOT_HEADER_LEN + 121u);
    /* Single D2 entry body: fixed fields + id + digest + empty unavailable +
     * 2-byte name + 2-byte name bytes + 2-byte description len + 1 tag count
     * puts canonical_len at body offset 117. */
    size_t canon_off = FIRC_STRATEGY_SNAPSHOT_HEADER_LEN + 117u;
    uint8_t *crafted = malloc(one_len);
    ASSERT(crafted != NULL);
    memcpy(crafted, one_snap, one_len);
    crafted[canon_off] = 0xffu;
    crafted[canon_off + 1u] = 0xffu;
    crafted[canon_off + 2u] = 0xffu;
    crafted[canon_off + 3u] = 0x00u;
    uint8_t csha[32];
    firc_sha256(crafted + FIRC_STRATEGY_SNAPSHOT_HEADER_LEN,
                one_len - FIRC_STRATEGY_SNAPSHOT_HEADER_LEN, csha);
    memcpy(crafted + 24, csha, 32);
    base = live_bytes();
    reset_peak();
    ASSERT_EQ(FIRC_ERR_LIMIT, firc_strategy_snapshot_decode(crafted, one_len, &dec, &err));
    ASSERT_EQ(FIRC_STRATEGY_ERROR_DOC_LIMIT, err.kind);
    ASSERT(err.why[0] != '\0');
    ASSERT_EQ(0u, peak_bytes() - base);
    ASSERT_EQ(base, live_bytes());
    free(crafted);
    free(one_snap);

    /* IR decode allocates exactly the final compact IR block; crafted/oversized
     * IR headers are rejected with zero allocations. */
    char *doc = complex_doc("peakir", 211);
    ASSERT(doc != NULL);
    firc_d2_strategy_t *s = NULL;
    ASSERT_EQ(FIRC_OK, firc_d2_strategy_compile(doc, strlen(doc), &s, &err));
    free(doc);
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    base = live_bytes();
    reset_peak();
    ASSERT_EQ(FIRC_OK, firc_d2_ir_encode(s->ir, &wire, &wire_len));
    ASSERT_EQ(wire_len, peak_bytes() - base);
    base = live_bytes();
    reset_peak();
    firc_d2_ir_t *ir = NULL;
    ASSERT_EQ(FIRC_OK, firc_d2_ir_decode(wire, wire_len, &ir, NULL, 0));
    ASSERT_EQ(firc_d2_ir_resident_bytes(ir), peak_bytes() - base);
    base = live_bytes();
    reset_peak();
    uint8_t digest[32];
    size_t canonical_len = 0;
    ASSERT_EQ(FIRC_OK, firc_d2_ir_canonicalize(ir, digest, NULL, &canonical_len));
    ASSERT_EQ(0u, peak_bytes() - base);
    uint8_t *canon = NULL;
    base = live_bytes();
    reset_peak();
    ASSERT_EQ(FIRC_OK, firc_d2_ir_canonicalize(ir, digest, &canon, &canonical_len));
    ASSERT_EQ(canonical_len, peak_bytes() - base);
    free(canon);
    uint8_t *bad_wire = malloc(wire_len + 8u);
    ASSERT(bad_wire != NULL);
    memcpy(bad_wire, wire, wire_len);
    bad_wire[12] = (uint8_t)((wire_len + 1u) & 0xffu);
    base = live_bytes();
    reset_peak();
    firc_d2_ir_t *ir_bad = NULL;
    ASSERT(firc_d2_ir_decode(bad_wire, wire_len, &ir_bad, NULL, 0) != FIRC_OK);
    ASSERT(ir_bad == NULL);
    ASSERT_EQ(0u, peak_bytes() - base);
    ASSERT_EQ(base, live_bytes());
    free(bad_wire);
    firc_d2_ir_free(ir);
    free(wire);
    firc_d2_strategy_free(s);

    /* Compile length limit is enforced before input copy / cJSON DOM. */
    size_t huge_doc_len = FIRC_STRATEGY_SERIALIZED_MAX_BYTES + 1u;
    char *huge_doc = calloc(1, huge_doc_len);
    ASSERT(huge_doc != NULL);
    firc_d2_strategy_t *huge_out = (firc_d2_strategy_t *)(uintptr_t)1;
    base = live_bytes();
    reset_peak();
    firc_strategy_error_t cerr;
    ASSERT_EQ(FIRC_ERR_LIMIT,
              firc_d2_strategy_compile(huge_doc, huge_doc_len, &huge_out, &cerr));
    ASSERT_EQ(FIRC_STRATEGY_ERROR_DOC_LIMIT, cerr.kind);
    ASSERT(huge_out == NULL);
    ASSERT_EQ(0u, peak_bytes() - base);
    ASSERT_EQ(base, live_bytes());
    free(huge_doc);
    ASSERT_EQ(outer_bytes, live_bytes());
    ASSERT_EQ(outer_count, live_count());
    PASS();
}

TEST cjson_internal_allocations_are_intercepted(void) {
    size_t outer_bytes = live_bytes();
    size_t outer_count = live_count();
    static const char json[] = "{\"a\":[1,2,3],\"b\":{\"c\":\"text\",\"d\":true}}";

    /* A plain cJSON_Parse (not via strategy code) allocates its DOM through
     * the process-wide hooks, so the wrapped allocator sees live memory. */
    cJSON *root = cJSON_Parse(json);
    ASSERT(root != NULL);
    ASSERT(live_bytes() > outer_bytes);
    cJSON_Delete(root);
    ASSERT_EQ(outer_bytes, live_bytes());
    ASSERT_EQ(outer_count, live_count());

    /* Every cJSON DOM malloc fails under wrapper injection and the partial
     * DOM is freed through the wrapped free hook with no leak. */
    bool reached_success = false;
    for (long at = 0; at < 10000; at++) {
        cJSON *out = (cJSON *)(uintptr_t)1;
        arm_from(at);
        out = cJSON_Parse(json);
        long seen = alloc_seen();
        disarm();
        if (out != NULL) {
            ASSERT(at > 0);
            ASSERT(seen > 0);
            cJSON_Delete(out);
            ASSERT_EQ(outer_bytes, live_bytes());
            ASSERT_EQ(outer_count, live_count());
            reached_success = true;
            break;
        }
        ASSERT(seen > at);
        ASSERT_EQ(outer_bytes, live_bytes());
        ASSERT_EQ(outer_count, live_count());
    }
    ASSERT(reached_success);
    PASS();
}

TEST compile_cjson_dom_oom_is_nomem_other_and_resets_tls(void) {
    size_t outer_bytes = live_bytes();
    size_t outer_count = live_count();
    char *doc = complex_doc("cjsonoom", 401);
    ASSERT(doc != NULL);
    size_t len = strlen(doc);
    size_t base_bytes = live_bytes();
    size_t base_count = live_count();
    long dom_allocs = cjson_parse_alloc_count(doc);
    ASSERT(dom_allocs > 0);
    ASSERT_EQ(base_bytes, live_bytes());
    ASSERT_EQ(base_count, live_count());

    /* Allocation 0 is firc_js_parse's input copy; indices 1..dom_allocs are
     * the cJSON DOM allocations inside cJSON_ParseWithLengthOpts. */
    for (long at = 1; at <= dom_allocs; at++) {
        firc_d2_strategy_t *s = (firc_d2_strategy_t *)(uintptr_t)1;
        firc_strategy_error_t err;
        memset(&err, 0x5a, sizeof err);
        arm_from(at);
        firc_err_t r = firc_d2_strategy_compile(doc, len, &s, &err);
        long seen = alloc_seen();
        disarm();
        ASSERT_EQ(FIRC_ERR_NOMEM, r);
        ASSERT(s == NULL);
        ASSERT(seen > at);
        ASSERT_EQ(FIRC_STRATEGY_ERROR_OTHER, err.kind);
        ASSERT_STR_EQ("document", err.field);
        ASSERT_STR_EQ("out of memory", err.why);
        ASSERT_EQ(base_bytes, live_bytes());
        ASSERT_EQ(base_count, live_count());
    }

    /* A failed cJSON allocation immediately followed by malformed JSON on the
     * same thread must stay INVAL/DOC_LIMIT with "invalid JSON", not out of
     * memory: the thread-local cJSON OOM flag cannot leak across calls. */
    const char *bad_doc = "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\",}";
    firc_d2_strategy_t *s = (firc_d2_strategy_t *)(uintptr_t)1;
    firc_strategy_error_t err;
    arm_from(1);
    firc_err_t oom_r = firc_d2_strategy_compile(doc, len, &s, &err);
    disarm();
    ASSERT_EQ(FIRC_ERR_NOMEM, oom_r);
    ASSERT(s == NULL);
    ASSERT_EQ(FIRC_STRATEGY_ERROR_OTHER, err.kind);
    ASSERT_STR_EQ("out of memory", err.why);
    ASSERT_EQ(base_bytes, live_bytes());
    ASSERT_EQ(base_count, live_count());

    s = (firc_d2_strategy_t *)(uintptr_t)1;
    memset(&err, 0x5a, sizeof err);
    firc_err_t bad_r = firc_d2_strategy_compile(bad_doc, strlen(bad_doc), &s, &err);
    ASSERT_EQ(FIRC_ERR_INVAL, bad_r);
    ASSERT(s == NULL);
    ASSERT_EQ(FIRC_STRATEGY_ERROR_DOC_LIMIT, err.kind);
    ASSERT_STR_EQ("invalid JSON", err.why);
    ASSERT_EQ(base_bytes, live_bytes());
    ASSERT_EQ(base_count, live_count());

    /* Malformed JSON is not sticky either; a valid compile succeeds. */
    s = (firc_d2_strategy_t *)(uintptr_t)1;
    memset(&err, 0x5a, sizeof err);
    firc_err_t ok_r = firc_d2_strategy_compile(doc, len, &s, &err);
    ASSERT_EQ(FIRC_OK, ok_r);
    ASSERT(s != NULL);
    ASSERT_EQ(FIRC_STRATEGY_ERROR_NONE, err.kind);
    ASSERT_EQ(FIRC_OK, firc_d2_strategy_verify(s, NULL, 0));
    firc_d2_strategy_free(s);
    ASSERT_EQ(base_bytes, live_bytes());
    ASSERT_EQ(base_count, live_count());
    free(doc);
    ASSERT_EQ(outer_bytes, live_bytes());
    ASSERT_EQ(outer_count, live_count());
    PASS();
}

TEST add_d2_json_and_batch_cjson_dom_oom_roll_back(void) {
    size_t outer_bytes = live_bytes();
    size_t outer_count = live_count();
    firc_strategy_error_t err;
    firc_strategy_catalog_t *cat = firc_strategy_catalog_new();
    ASSERT(cat != NULL);
    ASSERT_EQ(FIRC_OK, firc_strategy_catalog_add_builtin_d1(cat, &err));
    char *doc = complex_doc("domadd", 402);
    char *doc_b = minimal_doc("dombatch", 403);
    ASSERT(doc != NULL && doc_b != NULL);
    const char *bad_doc = "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\",}";

    size_t base_bytes = live_bytes();
    size_t base_count = live_count();
    size_t base_resident = firc_strategy_catalog_resident_bytes(cat);
    size_t base_d2_resident = firc_strategy_catalog_d2_resident_bytes(cat);
    ASSERT_EQ(71u, firc_strategy_catalog_count(cat));

    long dom_allocs = cjson_parse_alloc_count(doc);
    ASSERT(dom_allocs > 0);
    ASSERT_EQ(base_bytes, live_bytes());
    ASSERT_EQ(base_count, live_count());

    /* add_d2_json: allocation 0 is compile's input copy; 1..dom_allocs are
     * cJSON DOM allocations.  Each cJSON OOM must be NOMEM/OTHER with the
     * catalog count/resident/D2 accounting unchanged and no leaks. */
    for (long at = 1; at <= dom_allocs; at++) {
        firc_strategy_error_t ferr;
        memset(&ferr, 0x5a, sizeof ferr);
        arm_from(at);
        firc_err_t r = firc_strategy_catalog_add_d2_json(cat, doc, strlen(doc), "domoom", &ferr);
        long seen = alloc_seen();
        disarm();
        ASSERT_EQ(FIRC_ERR_NOMEM, r);
        ASSERT(seen > at);
        ASSERT_EQ(FIRC_STRATEGY_ERROR_OTHER, ferr.kind);
        ASSERT_STR_EQ("document", ferr.field);
        ASSERT_STR_EQ("out of memory", ferr.why);
        ASSERT_EQ(71u, firc_strategy_catalog_count(cat));
        ASSERT_EQ(base_resident, firc_strategy_catalog_resident_bytes(cat));
        ASSERT_EQ(base_d2_resident, firc_strategy_catalog_d2_resident_bytes(cat));
        ASSERT_EQ(base_bytes, live_bytes());
        ASSERT_EQ(base_count, live_count());
    }

    /* Batch load: failure inside the first source's cJSON DOM is reported as
     * NOMEM/OTHER for that source and for the overall call; every source
     * result has kind OTHER and the catalog stays unchanged. */
    firc_strategy_d2_source_t sources[2] = {
        {doc, strlen(doc), "a"},
        {doc_b, strlen(doc_b), "b"},
    };
    long first_dom_allocs = cjson_parse_alloc_count(doc);
    ASSERT(first_dom_allocs > 0);
    ASSERT_EQ(base_bytes, live_bytes());
    ASSERT_EQ(base_count, live_count());
    for (long at = 1; at <= first_dom_allocs; at++) {
        firc_strategy_source_result_t results[2];
        memset(results, 0x5a, sizeof results);
        firc_strategy_error_t ferr;
        memset(&ferr, 0x5a, sizeof ferr);
        arm_from(at);
        firc_err_t r = firc_strategy_catalog_load_d2_batch(cat, sources, 2, results, &ferr);
        long seen = alloc_seen();
        disarm();
        ASSERT_EQ(FIRC_ERR_NOMEM, r);
        ASSERT(seen > at);
        ASSERT_EQ(FIRC_STRATEGY_ERROR_OTHER, ferr.kind);
        ASSERT_STR_EQ("document", ferr.field);
        ASSERT_STR_EQ("out of memory", ferr.why);
        for (size_t i = 0; i < 2; i++) {
            ASSERT_EQ(FIRC_ERR_NOMEM, results[i].error);
            ASSERT_EQ(FIRC_STRATEGY_ERROR_OTHER, results[i].kind);
            ASSERT(!results[i].valid && !results[i].staged);
            ASSERT_STR_EQ("document", results[i].field);
            ASSERT_STR_EQ("out of memory", results[i].why);
        }
        ASSERT_EQ(71u, firc_strategy_catalog_count(cat));
        ASSERT_EQ(base_resident, firc_strategy_catalog_resident_bytes(cat));
        ASSERT_EQ(base_d2_resident, firc_strategy_catalog_d2_resident_bytes(cat));
        ASSERT_EQ(base_bytes, live_bytes());
        ASSERT_EQ(base_count, live_count());
    }

    /* Malformed JSON in a batch after cJSON OOM stays INVAL/DOC_LIMIT with
     * "invalid JSON"; the valid sibling is reported valid/not staged and the
     * failed batch frees its staged strategy. */
    firc_strategy_d2_source_t mixed[2] = {
        {bad_doc, strlen(bad_doc), "bad"},
        {doc_b, strlen(doc_b), "good"},
    };
    firc_strategy_source_result_t results[2];
    memset(results, 0x5a, sizeof results);
    memset(&err, 0x5a, sizeof err);
    firc_err_t mixed_r = firc_strategy_catalog_load_d2_batch(cat, mixed, 2, results, &err);
    ASSERT_EQ(FIRC_ERR_INVAL, mixed_r);
    ASSERT_EQ(FIRC_STRATEGY_ERROR_DOC_LIMIT, err.kind);
    ASSERT_STR_EQ("document", err.field);
    ASSERT_STR_EQ("invalid JSON", err.why);
    ASSERT_EQ(FIRC_ERR_INVAL, results[0].error);
    ASSERT_EQ(FIRC_STRATEGY_ERROR_DOC_LIMIT, results[0].kind);
    ASSERT(!results[0].valid && !results[0].staged);
    ASSERT_STR_EQ("invalid JSON", results[0].why);
    ASSERT_EQ(FIRC_OK, results[1].error);
    ASSERT_EQ(FIRC_STRATEGY_ERROR_NONE, results[1].kind);
    ASSERT(results[1].valid && !results[1].staged);
    ASSERT_EQ(71u, firc_strategy_catalog_count(cat));
    ASSERT_EQ(base_resident, firc_strategy_catalog_resident_bytes(cat));
    ASSERT_EQ(base_d2_resident, firc_strategy_catalog_d2_resident_bytes(cat));
    ASSERT_EQ(base_bytes, live_bytes());
    ASSERT_EQ(base_count, live_count());

    /* Catalog remains usable: a valid add succeeds after the OOM sweeps. */
    memset(&err, 0x5a, sizeof err);
    ASSERT_EQ(FIRC_OK,
              firc_strategy_catalog_add_d2_json(cat, doc_b, strlen(doc_b), "afteroom", &err));
    ASSERT_EQ(72u, firc_strategy_catalog_count(cat));
    ASSERT(firc_strategy_catalog_d2_resident_bytes(cat) > base_d2_resident);
    firc_strategy_catalog_free(cat);
    free(doc);
    free(doc_b);
    ASSERT_EQ(outer_bytes, live_bytes());
    ASSERT_EQ(outer_count, live_count());
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_TEST(compile_fault_injection_is_atomic_and_leak_free);
    RUN_TEST(ir_encode_decode_fault_injection_is_atomic_and_leak_free);
    RUN_TEST(catalog_builtin_d1_fault_injection_rolls_back);
    RUN_TEST(catalog_add_d2_fault_injection_rolls_back);
    RUN_TEST(catalog_add_d2_json_fault_injection_rolls_back);
    RUN_TEST(snapshot_encode_fault_injection_is_atomic_and_leak_free);
    RUN_TEST(snapshot_decode_fault_injection_is_atomic_and_leak_free);
    RUN_TEST(compact_ir_resident_measurements_1_16_32_minimal);
    RUN_TEST(boundary_max_metadata_resident_measurements_1_16_32);
    RUN_TEST(boundary_maxdoc_resident_limits_and_over_limit_atomicity);
    RUN_TEST(metadata_is_fully_validated_before_every_use);
    RUN_TEST(batch_load_fault_injection_is_atomic_and_leak_free);
    RUN_TEST(error_kind_contract_api_arguments_and_nomem);
    RUN_TEST(accounting_is_conservative_upper_bound_of_tracked_allocations);
    RUN_TEST(decode_peak_and_zero_workspace_bounds);
    RUN_TEST(cjson_internal_allocations_are_intercepted);
    RUN_TEST(compile_cjson_dom_oom_is_nomem_other_and_resets_tls);
    RUN_TEST(add_d2_json_and_batch_cjson_dom_oom_roll_back);
    GREATEST_MAIN_END();
}
