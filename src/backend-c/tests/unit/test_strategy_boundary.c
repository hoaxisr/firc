#include "greatest.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "firc/hash.h"
#include "firc/strategy.h"
#include "firc/strategy_snapshot.h"

/* ---- document builders -------------------------------------------------- */

static const char DOC_A[] =
    "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\","
    "\"metadata\":{\"name\":\"Strategy A\",\"description\":\"first\",\"tags\":[\"one\",\"two\"]},"
    "\"assets\":{},\"definition\":{\"schema\":\"desync2/v1\",\"profiles\":["
    "{\"network\":\"tcp\",\"stages\":[{\"kind\":\"split\",\"pos\":\"1,midsld\"}]}]}}";

static const char DOC_B[] =
    "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\","
    "\"metadata\":{\"name\":\"Strategy B\"},"
    "\"assets\":{\"f\":\"hex:1603010001\"},"
    "\"definition\":{\"schema\":\"desync2/v1\",\"profiles\":["
    "{\"network\":\"tcp\",\"stages\":[{\"kind\":\"fake\",\"blob\":\"f\"}]}]}}";

static char *minimal_doc(const char *name, int variant) {
    char tmp[512];
    int n = snprintf(tmp, sizeof tmp,
                     "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\","
                     "\"metadata\":{\"name\":\"%s\"},\"assets\":{},"
                     "\"definition\":{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\","
                     "\"stages\":[{\"kind\":\"split\",\"pos\":\"%d\"}]}]}}",
                     name, variant);
    if (n <= 0 || (size_t)n >= sizeof tmp) { return NULL; }
    char *out = malloc((size_t)n + 1u);
    if (out != NULL) { memcpy(out, tmp, (size_t)n + 1u); }
    return out;
}

static char *complex_doc(const char *name, int variant) {
    char tmp[2048];
    int n = snprintf(tmp, sizeof tmp,
                     "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\","
                     "\"metadata\":{\"name\":\"%s\",\"description\":\"complex\","
                     "\"tags\":[\"alloc\",\"test\"]},"
                     "\"assets\":{\"fake\":\"hex:1603010001\",\"pat\":\"base64:AQID\"},"
                     "\"definition\":{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\","
                     "\"ports\":[\"443\",\"8000-8100\"],"
                     "\"payload\":[\"tls_client_hello\",\"http_req\"],"
                     "\"stages\":[{\"kind\":\"tlsrec\",\"pos\":\"1,midsld\"},"
                     "{\"kind\":\"fake\",\"blob\":\"fake\",\"delay\":5,\"repeats\":2,"
                     "\"tcp_ts\":-1000,\"tcp_seq\":%d,\"tcp_md5\":true},"
                     "{\"kind\":\"multidisorder\",\"pos\":\"sni+1,2,midsld\",\"blob\":\"fake\","
                     "\"seqovl\":1,\"seqovl_pattern\":\"pat\",\"nodrop\":true}]}]}}",
                     name, variant);
    if (n <= 0 || (size_t)n >= sizeof tmp) { return NULL; }
    char *out = malloc((size_t)n + 1u);
    if (out != NULL) { memcpy(out, tmp, (size_t)n + 1u); }
    return out;
}

/* Maximal single 60,000-byte asset document. */
static char *max_asset_doc(const char *name, int variant) {
    const size_t raw = 60000;
    const size_t hexlen = raw * 2u;
    const size_t cap = hexlen + 1024u;
    char *d = malloc(cap);
    if (d == NULL) { return NULL; }
    int n = snprintf(d, cap,
                     "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\","
                     "\"metadata\":{\"name\":\"%s\"},\"assets\":{\"a\":\"hex:",
                     name);
    if (n <= 0 || (size_t)n >= cap) { free(d); return NULL; }
    char *p = d + n;
    for (size_t i = 0; i < hexlen; i++) { *p++ = (i & 1u) ? '0' : '4'; }
    n = snprintf(p, cap - (size_t)(p - d),
                 "\"},\"definition\":{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\","
                 "\"stages\":[{\"kind\":\"fake\",\"blob\":\"a\",\"tcp_seq\":%d}]}]}}",
                 variant);
    if (n <= 0 || (size_t)n >= cap - (size_t)(p - d)) { free(d); return NULL; }
    return d;
}

/* Max-metadata document with two hex assets of raw1/raw2 bytes. */
static char *two_asset_maxmeta_doc(size_t raw1, size_t raw2, int variant) {
    size_t h1 = raw1 * 2u;
    size_t h2 = raw2 * 2u;
    size_t cap = h1 + h2 + 8192u;
    char *d = malloc(cap);
    if (d == NULL) { return NULL; }
    char *p = d;
    int n = snprintf(p, cap, "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\","
                             "\"metadata\":{\"name\":\"");
    if (n <= 0 || (size_t)n >= cap) { free(d); return NULL; }
    p += n;
    memset(p, 'n', 128);
    p += 128;
    n = snprintf(p, cap - (size_t)(p - d), "\",\"description\":\"");
    if (n <= 0 || (size_t)n >= cap - (size_t)(p - d)) { free(d); return NULL; }
    p += n;
    memset(p, 'd', 1024);
    p += 1024;
    n = snprintf(p, cap - (size_t)(p - d), "\",\"tags\":[");
    if (n <= 0 || (size_t)n >= cap - (size_t)(p - d)) { free(d); return NULL; }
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
    n = snprintf(p, cap - (size_t)(p - d), "]}," "\"assets\":{\"a\":\"hex:");
    if (n <= 0 || (size_t)n >= cap - (size_t)(p - d)) { free(d); return NULL; }
    p += n;
    for (size_t i = 0; i < h1; i++) { *p++ = (i & 1u) ? '1' : '4'; }
    n = snprintf(p, cap - (size_t)(p - d), "\",\"b\":\"hex:");
    if (n <= 0 || (size_t)n >= cap - (size_t)(p - d)) { free(d); return NULL; }
    p += n;
    for (size_t i = 0; i < h2; i++) { *p++ = (i & 1u) ? '2' : '4'; }
    n = snprintf(p, cap - (size_t)(p - d),
                 "\"},\"definition\":{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\","
                 "\"stages\":[{\"kind\":\"fake\",\"blob\":\"a\",\"tcp_seq\":%d},"
                 "{\"kind\":\"fake\",\"blob\":\"b\"},"
                 "{\"kind\":\"split\",\"pos\":\"1\"}]}]}}",
                 variant);
    if (n <= 0 || (size_t)n >= cap - (size_t)(p - d)) { free(d); return NULL; }
    return d;
}

/* Solve a max-metadata document whose unified per-strategy accounting is exactly target. */
static char *doc_with_accounted_target(size_t target, int variant,
                                       size_t *out_raw1, size_t *out_raw2) {
    firc_strategy_error_t err;
    char *probe = two_asset_maxmeta_doc(1, 1, variant);
    if (probe == NULL) { return NULL; }
    firc_d2_strategy_t *s = NULL;
    if (firc_d2_strategy_compile(probe, strlen(probe), &s, &err) != FIRC_OK) {
        free(probe);
        return NULL;
    }
    size_t base = firc_d2_strategy_resident_bytes(s);
    firc_d2_strategy_free(s);
    free(probe);
    if (base >= target) { return NULL; }
    size_t delta = target - base;
    size_t raw1 = 1u + delta;
    size_t raw2 = 1u;
    if (raw1 > 60000u) {
        size_t excess = raw1 - 60000u;
        raw1 = 60000u;
        raw2 = 1u + excess;
    }
    if (raw2 > 60000u) { return NULL; }
    char *doc = two_asset_maxmeta_doc(raw1, raw2, variant);
    if (doc == NULL) { return NULL; }
    s = NULL;
    if (firc_d2_strategy_compile(doc, strlen(doc), &s, &err) != FIRC_OK) {
        free(doc);
        return NULL;
    }
    size_t got = firc_d2_strategy_resident_bytes(s);
    firc_d2_strategy_free(s);
    if (got != target) {
        free(doc);
        return NULL;
    }
    if (out_raw1 != NULL) { *out_raw1 = raw1; }
    if (out_raw2 != NULL) { *out_raw2 = raw2; }
    return doc;
}

static void wr32le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

typedef struct entry_blob {
    uint8_t *data;
    size_t len;
    char id[FIRC_STRATEGY_ID_BUF];
} entry_blob_t;

static int entry_blob_cmp(const void *pa, const void *pb) {
    const entry_blob_t *a = pa;
    const entry_blob_t *b = pb;
    return strcmp(a->id, b->id);
}

/*
 * Assemble a structurally valid snapshot containing exactly the given D2
 * documents, bypassing catalog aggregate enforcement so decode/estimate can be
 * tested against an over-limit snapshot.  Returns NULL on any failure.
 */
static uint8_t *snapshot_from_individual_docs(char *const *docs, size_t n, size_t *out_len) {
    entry_blob_t *blobs = calloc(n, sizeof *blobs);
    if (blobs == NULL) { return NULL; }
    for (size_t i = 0; i < n; i++) {
        firc_strategy_catalog_t *cat = firc_strategy_catalog_new();
        firc_strategy_error_t err;
        if (cat == NULL ||
            firc_strategy_catalog_add_d2_json(cat, docs[i], strlen(docs[i]), "one", &err) != FIRC_OK) {
            firc_strategy_catalog_free(cat);
            goto fail;
        }
        uint8_t *snap = NULL;
        size_t snap_len = 0;
        if (firc_strategy_snapshot_encode(cat, &snap, &snap_len, &err) != FIRC_OK) {
            firc_strategy_catalog_free(cat);
            goto fail;
        }
        size_t body_len = snap_len - FIRC_STRATEGY_SNAPSHOT_HEADER_LEN;
        blobs[i].data = malloc(body_len);
        if (blobs[i].data == NULL) {
            free(snap);
            firc_strategy_catalog_free(cat);
            goto fail;
        }
        memcpy(blobs[i].data, snap + FIRC_STRATEGY_SNAPSHOT_HEADER_LEN, body_len);
        blobs[i].len = body_len;
        memcpy(blobs[i].id, blobs[i].data + 9, FIRC_STRATEGY_ID_LEN);
        blobs[i].id[FIRC_STRATEGY_ID_LEN] = '\0';
        free(snap);
        firc_strategy_catalog_free(cat);
    }
    qsort(blobs, n, sizeof blobs[0], entry_blob_cmp);
    size_t total = FIRC_STRATEGY_SNAPSHOT_HEADER_LEN;
    for (size_t i = 0; i < n; i++) { total += blobs[i].len; }
    uint8_t *out = calloc(1, total);
    if (out == NULL) { goto fail; }
    size_t at = FIRC_STRATEGY_SNAPSHOT_HEADER_LEN;
    for (size_t i = 0; i < n; i++) {
        memcpy(out + at, blobs[i].data, blobs[i].len);
        at += blobs[i].len;
    }
    memcpy(out, FIRC_STRATEGY_SNAPSHOT_MAGIC, FIRC_STRATEGY_SNAPSHOT_MAGIC_LEN);
    out[8] = (uint8_t)FIRC_STRATEGY_SNAPSHOT_ABI_VERSION;
    out[10] = 0;
    wr32le(out + 12, (uint32_t)total);
    wr32le(out + 16, (uint32_t)n);
    wr32le(out + 20, (uint32_t)n);
    uint8_t sha[32];
    firc_sha256(out + FIRC_STRATEGY_SNAPSHOT_HEADER_LEN,
                total - FIRC_STRATEGY_SNAPSHOT_HEADER_LEN, sha);
    memcpy(out + 24, sha, 32);
    for (size_t i = 0; i < n; i++) { free(blobs[i].data); }
    free(blobs);
    *out_len = total;
    return out;
fail:
    for (size_t i = 0; i < n; i++) { free(blobs[i].data); }
    free(blobs);
    return NULL;
}

static bool has_text(const char *s, const char *part) {
    return s != NULL && part != NULL && strstr(s, part) != NULL;
}

/* ---- tests -------------------------------------------------------------- */

TEST accounting_primitives_are_unified_and_portable(void) {
    const char *tags[] = {"aa", "bbb"};
    size_t meta = firc_d2_metadata_alloc_bytes("name", "desc", (char *const *)tags, 2);
    ASSERT_EQ(5u + 5u + 2u * sizeof(char *) + 3u + 4u, meta);
    ASSERT(firc_strategy_entry_overhead_bytes() >= sizeof(firc_strategy_entry_t));
    ASSERT_EQ(0u, firc_d2_set_accounted_bytes(0, 12345u));
    size_t one = firc_d2_set_accounted_bytes(1, 1000u);
    ASSERT_EQ(1000u + FIRC_D2_SET_CONTAINER_ACCOUNT_BYTES, one);
    ASSERT_EQ(SIZE_MAX, firc_d2_strategy_accounted_bytes(SIZE_MAX, 1u, 1u));

    firc_strategy_catalog_t *cat = firc_strategy_catalog_new();
    ASSERT(cat != NULL);
    firc_strategy_error_t err;
    ASSERT_EQ(FIRC_OK, firc_strategy_catalog_add_builtin_d1(cat, &err));
    size_t d1_only_resident = firc_strategy_catalog_resident_bytes(cat);
    ASSERT(d1_only_resident > 0u);

    /* D1-only snapshot roundtrip + estimate. */
    uint8_t *snap = NULL;
    size_t snap_len = 0;
    ASSERT_EQ(FIRC_OK, firc_strategy_snapshot_encode(cat, &snap, &snap_len, &err));
    firc_snapshot_reserve_t reserve;
    ASSERT_EQ(FIRC_OK, firc_strategy_snapshot_estimate(snap, snap_len, &reserve, &err));
    ASSERT_EQ(71u, reserve.entries);
    ASSERT_EQ(0u, reserve.d2_documents);
    ASSERT_EQ(0u, reserve.d2_resident_bytes);
    ASSERT_EQ(snap_len, reserve.serialized_bytes);
    firc_snapshot_t dec;
    ASSERT_EQ(FIRC_OK, firc_strategy_snapshot_decode(snap, snap_len, &dec, &err));
    ASSERT_EQ(71u, dec.count);
    ASSERT_EQ(0u, firc_snapshot_d2_resident_bytes(&dec));
    ASSERT_EQ(firc_snapshot_resident_bytes(&dec), reserve.resident_bytes);
    firc_snapshot_free(&dec);
    free(snap);

    /* D1+D2 catalog D2 accounting equals decoded snapshot accounting. */
    ASSERT_EQ(FIRC_OK, firc_strategy_catalog_add_d2_json(cat, DOC_A, strlen(DOC_A), "a", &err));
    ASSERT_EQ(FIRC_OK, firc_strategy_catalog_add_d2_json(cat, DOC_B, strlen(DOC_B), "b", &err));
    snap = NULL;
    snap_len = 0;
    ASSERT_EQ(FIRC_OK, firc_strategy_snapshot_encode(cat, &snap, &snap_len, &err));
    ASSERT_EQ(FIRC_OK, firc_strategy_snapshot_estimate(snap, snap_len, &reserve, &err));
    ASSERT_EQ(73u, reserve.entries);
    ASSERT_EQ(2u, reserve.d2_documents);
    ASSERT_EQ(firc_strategy_catalog_d2_resident_bytes(cat), reserve.d2_resident_bytes);
    ASSERT(reserve.resident_bytes > 0u);
    ASSERT_EQ(FIRC_OK, firc_strategy_snapshot_decode(snap, snap_len, &dec, &err));
    ASSERT_EQ(firc_strategy_catalog_d2_resident_bytes(cat),
              firc_snapshot_d2_resident_bytes(&dec));
    ASSERT_EQ(firc_snapshot_resident_bytes(&dec), reserve.resident_bytes);
    size_t sum_u = 0;
    for (size_t i = 0; i < dec.count; i++) {
        if (dec.entries[i].source != FIRC_SOURCE_EXTERNAL_D2) { continue; }
        size_t m = firc_d2_metadata_alloc_bytes(dec.entries[i].name, dec.entries[i].description,
                                                 dec.entries[i].tags, dec.entries[i].n_tags);
        sum_u += firc_d2_strategy_accounted_bytes(m, dec.entries[i].canonical_len,
                                                   firc_d2_ir_resident_bytes(dec.entries[i].ir));
    }
    ASSERT_EQ(sum_u + FIRC_D2_SET_CONTAINER_ACCOUNT_BYTES,
              firc_snapshot_d2_resident_bytes(&dec));
    firc_snapshot_free(&dec);
    free(snap);
    firc_strategy_catalog_free(cat);
    PASS();
}

TEST exact_64k_per_strategy_boundary_and_plus_one(void) {
    size_t raw1 = 0, raw2 = 0;
    char *doc = doc_with_accounted_target(FIRC_D2_STRATEGY_RESIDENT_MAX_BYTES, 1, &raw1, &raw2);
    ASSERT(doc != NULL);
    ASSERT(raw1 <= 60000u && raw2 <= 60000u);
    firc_strategy_error_t err;
    firc_d2_strategy_t *s = NULL;
    ASSERT_EQ(FIRC_OK, firc_d2_strategy_compile(doc, strlen(doc), &s, &err));
    ASSERT_EQ(FIRC_STRATEGY_ERROR_NONE, err.kind);
    ASSERT_EQ((size_t)FIRC_D2_STRATEGY_RESIDENT_MAX_BYTES, firc_d2_strategy_resident_bytes(s));
    ASSERT_EQ(FIRC_OK, firc_d2_strategy_verify(s, NULL, 0));

    firc_strategy_catalog_t *cat = firc_strategy_catalog_new();
    ASSERT(cat != NULL);
    ASSERT_EQ(FIRC_OK, firc_strategy_catalog_add_builtin_d1(cat, &err));
    ASSERT_EQ(FIRC_OK, firc_strategy_catalog_add_d2(cat, s, "exact64", &err));
    ASSERT_EQ(72u, firc_strategy_catalog_count(cat));
    ASSERT_EQ((size_t)FIRC_D2_STRATEGY_RESIDENT_MAX_BYTES +
                  FIRC_D2_SET_CONTAINER_ACCOUNT_BYTES,
              firc_strategy_catalog_d2_resident_bytes(cat));
    uint8_t *snap = NULL;
    size_t snap_len = 0;
    ASSERT_EQ(FIRC_OK, firc_strategy_snapshot_encode(cat, &snap, &snap_len, &err));
    firc_snapshot_reserve_t reserve;
    ASSERT_EQ(FIRC_OK, firc_strategy_snapshot_estimate(snap, snap_len, &reserve, &err));
    ASSERT_EQ((size_t)FIRC_D2_STRATEGY_RESIDENT_MAX_BYTES +
                  FIRC_D2_SET_CONTAINER_ACCOUNT_BYTES,
              reserve.d2_resident_bytes);
    firc_snapshot_t dec;
    ASSERT_EQ(FIRC_OK, firc_strategy_snapshot_decode(snap, snap_len, &dec, &err));
    ASSERT_EQ((size_t)FIRC_D2_STRATEGY_RESIDENT_MAX_BYTES +
                  FIRC_D2_SET_CONTAINER_ACCOUNT_BYTES,
              firc_snapshot_d2_resident_bytes(&dec));
    firc_snapshot_free(&dec);
    free(snap);
    firc_strategy_catalog_free(cat);

    /* +1 byte of accounted resident is rejected by compile atomically. */
    char *over = doc_with_accounted_target(FIRC_D2_STRATEGY_RESIDENT_MAX_BYTES + 1u, 2, NULL, NULL);
    if (over == NULL) {
        /* Target +1 may exceed the raw asset cap with this builder; use raw+1 doc directly. */
        over = doc_with_accounted_target(FIRC_D2_STRATEGY_RESIDENT_MAX_BYTES, 1, NULL, NULL);
        ASSERT(over != NULL);
    }
    /* For the exact +1 case, grow one raw byte of the exact-boundary document itself. */
    free(over);
    char *plus = two_asset_maxmeta_doc(raw1, raw2 + 1u, 1);
    ASSERT(plus != NULL);
    firc_d2_strategy_t *bad = (firc_d2_strategy_t *)(uintptr_t)1;
    firc_err_t r = firc_d2_strategy_compile(plus, strlen(plus), &bad, &err);
    ASSERT_EQ(FIRC_ERR_LIMIT, r);
    ASSERT(bad == NULL);
    ASSERT_EQ(FIRC_STRATEGY_ERROR_DOC_LIMIT, err.kind);
    ASSERT(err.why[0] != '\0');
    ASSERT(has_text(err.why, "resident") || has_text(err.why, "limit"));
    free(plus);

    /* Exact-boundary doc still passes after the rejection. */
    s = NULL;
    ASSERT_EQ(FIRC_OK, firc_d2_strategy_compile(doc, strlen(doc), &s, &err));
    ASSERT_EQ((size_t)FIRC_D2_STRATEGY_RESIDENT_MAX_BYTES, firc_d2_strategy_resident_bytes(s));
    firc_d2_strategy_free(s);
    free(doc);
    PASS();
}

TEST exact_512k_d2_set_boundary_and_plus_one(void) {
    char *docs[32];
    memset(docs, 0, sizeof docs);
    char *over_docs[32];
    memset(over_docs, 0, sizeof over_docs);
    firc_strategy_error_t err;
    for (int i = 0; i < 32; i++) {
        docs[i] = doc_with_accounted_target(16320u, i + 1, NULL, NULL);
        ASSERT(docs[i] != NULL);
        over_docs[i] = doc_with_accounted_target(i == 31 ? 16321u : 16320u, i + 101, NULL, NULL);
        ASSERT(over_docs[i] != NULL);
    }
    firc_strategy_d2_source_t sources[32];
    firc_strategy_source_result_t results[32];
    for (int i = 0; i < 32; i++) {
        sources[i].body = docs[i];
        sources[i].len = strlen(docs[i]);
        sources[i].source_name = "exact-set";
    }
    firc_strategy_catalog_t *cat = firc_strategy_catalog_new();
    ASSERT(cat != NULL);
    ASSERT_EQ(FIRC_OK, firc_strategy_catalog_add_builtin_d1(cat, &err));
    ASSERT_EQ(FIRC_OK, firc_strategy_catalog_load_d2_batch(cat, sources, 32, results, &err));
    ASSERT_EQ(103u, firc_strategy_catalog_count(cat));
    ASSERT_EQ((size_t)FIRC_D2_SET_RESIDENT_MAX_BYTES,
              firc_strategy_catalog_d2_resident_bytes(cat));
    for (int i = 0; i < 32; i++) {
        ASSERT(results[i].valid && results[i].staged);
        ASSERT_EQ(FIRC_OK, results[i].error);
        ASSERT_EQ(FIRC_STRATEGY_ERROR_NONE, results[i].kind);
    }
    uint8_t *snap = NULL;
    size_t snap_len = 0;
    ASSERT_EQ(FIRC_OK, firc_strategy_snapshot_encode(cat, &snap, &snap_len, &err));
    firc_snapshot_reserve_t reserve;
    ASSERT_EQ(FIRC_OK, firc_strategy_snapshot_estimate(snap, snap_len, &reserve, &err));
    ASSERT_EQ((size_t)FIRC_D2_SET_RESIDENT_MAX_BYTES, reserve.d2_resident_bytes);
    firc_snapshot_t dec;
    ASSERT_EQ(FIRC_OK, firc_strategy_snapshot_decode(snap, snap_len, &dec, &err));
    ASSERT_EQ((size_t)FIRC_D2_SET_RESIDENT_MAX_BYTES, firc_snapshot_d2_resident_bytes(&dec));
    ASSERT_EQ(103u, dec.count);
    firc_snapshot_free(&dec);
    free(snap);

    /* +1 accounted byte in one document: compile passes (per-strategy ok),
     * single add and full batch load reject SET_LIMIT atomically. */
    size_t over_count = firc_strategy_catalog_count(cat);
    size_t over_resident = firc_strategy_catalog_d2_resident_bytes(cat);
    firc_strategy_catalog_t *base = firc_strategy_catalog_new();
    ASSERT(base != NULL);
    ASSERT_EQ(FIRC_OK, firc_strategy_catalog_add_builtin_d1(base, &err));
    for (int i = 0; i < 31; i++) {
        ASSERT_EQ(FIRC_OK,
                  firc_strategy_catalog_add_d2_json(base, docs[i], strlen(docs[i]), "exact", &err));
    }
    ASSERT_EQ(FIRC_ERR_LIMIT,
              firc_strategy_catalog_add_d2_json(base, over_docs[31], strlen(over_docs[31]),
                                                "over", &err));
    ASSERT_EQ(FIRC_STRATEGY_ERROR_SET_LIMIT, err.kind);
    ASSERT(err.why[0] != '\0');
    ASSERT(has_text(err.why, "resident") || has_text(err.why, "524288"));
    ASSERT_EQ(102u, firc_strategy_catalog_count(base));
    ASSERT(firc_strategy_catalog_d2_resident_bytes(base) <
           (size_t)FIRC_D2_SET_RESIDENT_MAX_BYTES);
    firc_strategy_error_t e1 = err;
    firc_strategy_error_t e2;
    firc_strategy_source_result_t r1[32], r2[32];
    firc_strategy_d2_source_t s1[32], s2[32];
    for (int i = 0; i < 32; i++) {
        s1[i].body = over_docs[i];
        s1[i].len = strlen(over_docs[i]);
        s1[i].source_name = "over";
    }
    for (int i = 0; i < 32; i++) { s2[i] = s1[31 - i]; }
    firc_err_t br1 = firc_strategy_catalog_load_d2_batch(base, s1, 32, r1, &err);
    ASSERT_EQ(FIRC_ERR_LIMIT, br1);
    ASSERT_EQ(FIRC_STRATEGY_ERROR_SET_LIMIT, err.kind);
    char why1[FIRC_STRATEGY_ERR_WHY_MAX];
    memcpy(why1, err.why, sizeof why1);
    ASSERT(has_text(why1, "32") || has_text(why1, "documents"));
    firc_err_t br2 = firc_strategy_catalog_load_d2_batch(base, s2, 32, r2, &err);
    ASSERT_EQ(FIRC_ERR_LIMIT, br2);
    ASSERT_EQ(FIRC_STRATEGY_ERROR_SET_LIMIT, err.kind);
    ASSERT_STR_EQ(why1, err.why);
    ASSERT_EQ(102u, firc_strategy_catalog_count(base));
    ASSERT(firc_strategy_catalog_d2_resident_bytes(base) <
           (size_t)FIRC_D2_SET_RESIDENT_MAX_BYTES);
    for (int i = 0; i < 32; i++) {
        ASSERT(r1[i].valid && !r1[i].staged);
        ASSERT(r2[i].valid && !r2[i].staged);
    }
    (void)e1;
    (void)e2;
    (void)over_count;
    (void)over_resident;
    firc_strategy_catalog_free(base);

    /* Fresh catalog (no pre-existing D2 docs) with 32 over-set documents:
     * this exercises the 512 KiB resident-set branch itself, independently of
     * the 32-document count branch above, in forward and reverse order. */
    firc_strategy_catalog_t *fresh = firc_strategy_catalog_new();
    ASSERT(fresh != NULL);
    ASSERT_EQ(FIRC_OK, firc_strategy_catalog_add_builtin_d1(fresh, &err));
    size_t fresh_resident = firc_strategy_catalog_resident_bytes(fresh);
    firc_err_t fr1 = firc_strategy_catalog_load_d2_batch(fresh, s1, 32, r1, &err);
    ASSERT_EQ(FIRC_ERR_LIMIT, fr1);
    ASSERT_EQ(FIRC_STRATEGY_ERROR_SET_LIMIT, err.kind);
    char fresh_why[FIRC_STRATEGY_ERR_WHY_MAX];
    memcpy(fresh_why, err.why, sizeof fresh_why);
    ASSERT(has_text(fresh_why, "524288") || has_text(fresh_why, "resident set"));
    ASSERT(!has_text(fresh_why, "documents"));
    firc_err_t fr2 = firc_strategy_catalog_load_d2_batch(fresh, s2, 32, r2, &err);
    ASSERT_EQ(FIRC_ERR_LIMIT, fr2);
    ASSERT_EQ(FIRC_STRATEGY_ERROR_SET_LIMIT, err.kind);
    ASSERT_STR_EQ(fresh_why, err.why);
    ASSERT_EQ(71u, firc_strategy_catalog_count(fresh));
    ASSERT_EQ(fresh_resident, firc_strategy_catalog_resident_bytes(fresh));
    ASSERT_EQ(0u, firc_strategy_catalog_d2_resident_bytes(fresh));
    for (int i = 0; i < 32; i++) {
        ASSERT(r1[i].valid && !r1[i].staged);
        ASSERT(r2[i].valid && !r2[i].staged);
    }
    firc_strategy_catalog_free(fresh);

    /* A structurally valid snapshot with the same over-limit set (assembled
     * from individually valid single-doc snapshots) is rejected by estimate
     * and decode with SET_LIMIT before any output allocation. */
    size_t over_snap_len = 0;
    uint8_t *over_snap = snapshot_from_individual_docs(over_docs, 32, &over_snap_len);
    ASSERT(over_snap != NULL);
    ASSERT_EQ(FIRC_ERR_LIMIT,
              firc_strategy_snapshot_estimate(over_snap, over_snap_len, &reserve, &err));
    ASSERT_EQ(FIRC_STRATEGY_ERROR_SET_LIMIT, err.kind);
    firc_snapshot_t d0;
    memset(&d0, 0x5a, sizeof d0);
    ASSERT_EQ(FIRC_ERR_LIMIT,
              firc_strategy_snapshot_decode(over_snap, over_snap_len, &d0, &err));
    ASSERT_EQ(FIRC_STRATEGY_ERROR_SET_LIMIT, err.kind);
    ASSERT_EQ(0u, d0.count);
    ASSERT(d0.entries == NULL);
    free(over_snap);
    firc_strategy_catalog_free(cat);
    for (int i = 0; i < 32; i++) {
        free(docs[i]);
        free(over_docs[i]);
    }
    PASS();
}

TEST end_to_end_sets_1_16_32_minimal_complex_boundary(void) {
    firc_strategy_error_t err;
    const int counts[] = {1, 16, 32};
    for (int kind = 0; kind < 3; kind++) {
        for (size_t ci = 0; ci < sizeof counts / sizeof counts[0]; ci++) {
            int n = counts[ci];
            char *docs[32];
            memset(docs, 0, sizeof docs);
            for (int i = 0; i < n; i++) {
                char name[32];
                snprintf(name, sizeof name, "e2e_%d_%d_%d", kind, n, i);
                if (kind == 0) {
                    docs[i] = minimal_doc(name, i + 1);
                } else if (kind == 1) {
                    docs[i] = complex_doc(name, i + 1);
                } else {
                    /* Boundary doc with maximal metadata, 16,320 accounted bytes each. */
                    docs[i] = doc_with_accounted_target(16320u, i + 1, NULL, NULL);
                }
                ASSERT(docs[i] != NULL);
            }
            firc_strategy_d2_source_t sources[32];
            for (int i = 0; i < n; i++) {
                sources[i].body = docs[i];
                sources[i].len = strlen(docs[i]);
                sources[i].source_name = "e2e";
            }
            firc_strategy_catalog_t *cat = firc_strategy_catalog_new();
            ASSERT(cat != NULL);
            ASSERT_EQ(FIRC_OK, firc_strategy_catalog_add_builtin_d1(cat, &err));
            firc_strategy_source_result_t results[32];
            ASSERT_EQ(FIRC_OK, firc_strategy_catalog_load_d2_batch(cat, sources, (size_t)n,
                                                                   results, &err));
            size_t d1 = 71u;
            ASSERT_EQ(d1 + (size_t)n, firc_strategy_catalog_count(cat));
            for (int i = 0; i < n; i++) {
                ASSERT(results[i].valid && results[i].staged);
            }
            size_t d2_cat = firc_strategy_catalog_d2_resident_bytes(cat);
            ASSERT(d2_cat > 0u);
            ASSERT(d2_cat <= FIRC_D2_SET_RESIDENT_MAX_BYTES);
            uint8_t *snap = NULL;
            size_t snap_len = 0;
            ASSERT_EQ(FIRC_OK, firc_strategy_snapshot_encode(cat, &snap, &snap_len, &err));
            firc_snapshot_reserve_t reserve;
            ASSERT_EQ(FIRC_OK, firc_strategy_snapshot_estimate(snap, snap_len, &reserve, &err));
            ASSERT_EQ(d2_cat, reserve.d2_resident_bytes);
            ASSERT_EQ(d1 + (size_t)n, reserve.entries);
            ASSERT_EQ((size_t)n, reserve.d2_documents);
            firc_snapshot_t dec;
            ASSERT_EQ(FIRC_OK, firc_strategy_snapshot_decode(snap, snap_len, &dec, &err));
            ASSERT_EQ(d1 + (size_t)n, dec.count);
            ASSERT_EQ(d2_cat, firc_snapshot_d2_resident_bytes(&dec));
            ASSERT_EQ(firc_snapshot_resident_bytes(&dec), reserve.resident_bytes);
            ASSERT_EQ(snap_len, reserve.serialized_bytes);
            firc_snapshot_free(&dec);
            free(snap);
            firc_strategy_catalog_free(cat);
            for (int i = 0; i < n; i++) { free(docs[i]); }
        }
    }
    PASS();
}

TEST max_asset_docs_load_and_atomic_set_limit(void) {
    firc_strategy_error_t err;
    char *docs[32];
    memset(docs, 0, sizeof docs);
    for (int i = 0; i < 32; i++) {
        char name[32];
        snprintf(name, sizeof name, "maxasset%02d", i);
        docs[i] = max_asset_doc(name, i + 1);
        ASSERT(docs[i] != NULL);
    }
    /* A single max-asset document fits 64 KiB per-strategy and roundtrips. */
    firc_strategy_catalog_t *one = firc_strategy_catalog_new();
    ASSERT(one != NULL);
    ASSERT_EQ(FIRC_OK, firc_strategy_catalog_add_d2_json(one, docs[0], strlen(docs[0]), "max", &err));
    ASSERT_EQ(1u, firc_strategy_catalog_count(one));
    ASSERT(firc_strategy_catalog_d2_resident_bytes(one) <= FIRC_D2_SET_RESIDENT_MAX_BYTES);
    uint8_t *snap = NULL;
    size_t snap_len = 0;
    ASSERT_EQ(FIRC_OK, firc_strategy_snapshot_encode(one, &snap, &snap_len, &err));
    firc_snapshot_t dec;
    ASSERT_EQ(FIRC_OK, firc_strategy_snapshot_decode(snap, snap_len, &dec, &err));
    ASSERT_EQ(1u, dec.count);
    ASSERT_EQ(60000u, (unsigned)dec.entries[0].ir->asset_data_len);
    ASSERT(firc_snapshot_d2_resident_bytes(&dec) <= FIRC_D2_SET_RESIDENT_MAX_BYTES);
    firc_snapshot_free(&dec);
    free(snap);
    firc_strategy_catalog_free(one);

    /* Sequential single adds fill 8 slots, 9th rejects SET_LIMIT atomically. */
    firc_strategy_catalog_t *seq = firc_strategy_catalog_new();
    ASSERT(seq != NULL);
    ASSERT_EQ(FIRC_OK, firc_strategy_catalog_add_builtin_d1(seq, &err));
    int loaded = 0;
    for (int i = 0; i < 16; i++) {
        size_t before_count = firc_strategy_catalog_count(seq);
        size_t before_res = firc_strategy_catalog_d2_resident_bytes(seq);
        firc_err_t r = firc_strategy_catalog_add_d2_json(seq, docs[i], strlen(docs[i]), "max", &err);
        if (r != FIRC_OK) {
            ASSERT_EQ(FIRC_ERR_LIMIT, r);
            ASSERT_EQ(FIRC_STRATEGY_ERROR_SET_LIMIT, err.kind);
            ASSERT(err.why[0] != '\0');
            ASSERT_EQ(before_count, firc_strategy_catalog_count(seq));
            ASSERT_EQ(before_res, firc_strategy_catalog_d2_resident_bytes(seq));
            break;
        }
        loaded++;
    }
    ASSERT_EQ(8, loaded);
    ASSERT_EQ(79u, firc_strategy_catalog_count(seq));
    /* Loaded 8-doc snapshot roundtrips within limits. */
    snap = NULL;
    snap_len = 0;
    ASSERT_EQ(FIRC_OK, firc_strategy_snapshot_encode(seq, &snap, &snap_len, &err));
    ASSERT_EQ(FIRC_OK, firc_strategy_snapshot_decode(snap, snap_len, &dec, &err));
    ASSERT_EQ(79u, dec.count);
    ASSERT_EQ(firc_strategy_catalog_d2_resident_bytes(seq),
              firc_snapshot_d2_resident_bytes(&dec));
    firc_snapshot_free(&dec);
    free(snap);
    firc_strategy_catalog_free(seq);

    /* Full batch load of 16 or 32 max-asset docs rejects SET_LIMIT atomically. */
    firc_strategy_d2_source_t sources[32];
    for (int i = 0; i < 32; i++) {
        sources[i].body = docs[i];
        sources[i].len = strlen(docs[i]);
        sources[i].source_name = "maxbatch";
    }
    const size_t batch_ns[] = {16, 32};
    for (size_t bi = 0; bi < 2; bi++) {
        size_t n = batch_ns[bi];
        firc_strategy_catalog_t *cat = firc_strategy_catalog_new();
        ASSERT(cat != NULL);
        ASSERT_EQ(FIRC_OK, firc_strategy_catalog_add_builtin_d1(cat, &err));
        size_t before_res = firc_strategy_catalog_resident_bytes(cat);
        firc_strategy_source_result_t results[32];
        ASSERT_EQ(FIRC_ERR_LIMIT,
                  firc_strategy_catalog_load_d2_batch(cat, sources, n, results, &err));
        ASSERT_EQ(FIRC_STRATEGY_ERROR_SET_LIMIT, err.kind);
        ASSERT_EQ(71u, firc_strategy_catalog_count(cat));
        ASSERT_EQ(before_res, firc_strategy_catalog_resident_bytes(cat));
        ASSERT_EQ(0u, firc_strategy_catalog_d2_resident_bytes(cat));
        for (size_t i = 0; i < n; i++) {
            ASSERT(results[i].valid);
            ASSERT(!results[i].staged);
        }
        firc_strategy_catalog_free(cat);
    }
    for (int i = 0; i < 32; i++) { free(docs[i]); }
    PASS();
}

TEST structured_error_kinds_and_batch_order_independence(void) {
    firc_strategy_error_t err;
    /* Compile schema errors are DOC_LIMIT and keep informative why/field. */
    firc_d2_strategy_t *s = (firc_d2_strategy_t *)(uintptr_t)1;
    const char *bad_doc = "{\"format\":\"wrong\"}";
    ASSERT_EQ(FIRC_ERR_INVAL, firc_d2_strategy_compile(bad_doc, strlen(bad_doc), &s, &err));
    ASSERT(s == NULL);
    ASSERT_EQ(FIRC_STRATEGY_ERROR_DOC_LIMIT, err.kind);
    ASSERT(err.field[0] != '\0');
    ASSERT(err.why[0] != '\0');
    /* Compile over-serialized-limit is DOC_LIMIT + FIRC_ERR_LIMIT. */
    size_t huge_len = FIRC_STRATEGY_SERIALIZED_MAX_BYTES + 1u;
    char *huge = calloc(1, huge_len);
    ASSERT(huge != NULL);
    ASSERT_EQ(FIRC_ERR_LIMIT, firc_d2_strategy_compile(huge, huge_len, &s, &err));
    ASSERT_EQ(FIRC_STRATEGY_ERROR_DOC_LIMIT, err.kind);
    ASSERT(has_text(err.why, "exceeds") || has_text(err.why, "limit"));
    free(huge);

    /* Single add distinguishes duplicate, SET_LIMIT and leaves state alone. */
    firc_strategy_catalog_t *cat = firc_strategy_catalog_new();
    ASSERT(cat != NULL);
    ASSERT_EQ(FIRC_OK, firc_strategy_catalog_add_builtin_d1(cat, &err));
    ASSERT_EQ(FIRC_OK, firc_strategy_catalog_add_d2_json(cat, DOC_A, strlen(DOC_A), "a", &err));
    size_t res = firc_strategy_catalog_resident_bytes(cat);
    size_t d2res = firc_strategy_catalog_d2_resident_bytes(cat);
    ASSERT_EQ(FIRC_ERR_EXIST, firc_strategy_catalog_add_d2_json(cat, DOC_A, strlen(DOC_A), "a2",
                                                                &err));
    ASSERT_EQ(FIRC_STRATEGY_ERROR_DUPLICATE, err.kind);
    ASSERT(has_text(err.field, "id") && has_text(err.why, "duplicate"));
    ASSERT_EQ(72u, firc_strategy_catalog_count(cat));
    ASSERT_EQ(res, firc_strategy_catalog_resident_bytes(cat));
    ASSERT_EQ(d2res, firc_strategy_catalog_d2_resident_bytes(cat));
    ASSERT_EQ(FIRC_ERR_INVAL, firc_strategy_catalog_add_d2_json(cat, bad_doc, strlen(bad_doc),
                                                               "bad", &err));
    ASSERT_EQ(FIRC_STRATEGY_ERROR_DOC_LIMIT, err.kind);
    ASSERT_EQ(res, firc_strategy_catalog_resident_bytes(cat));

    /* Batch A,B vs B,A produce identical catalogs and ownership. */
    firc_strategy_d2_source_t ab[2] = {
        {DOC_A, sizeof(DOC_A) - 1u, "a.json"},
        {DOC_B, sizeof(DOC_B) - 1u, "b.json"},
    };
    firc_strategy_d2_source_t ba[2] = {
        {DOC_B, sizeof(DOC_B) - 1u, "b.json"},
        {DOC_A, sizeof(DOC_A) - 1u, "a.json"},
    };
    firc_strategy_source_result_t rab[2], rba[2];
    firc_strategy_catalog_t *c1 = firc_strategy_catalog_new();
    firc_strategy_catalog_t *c2 = firc_strategy_catalog_new();
    ASSERT(c1 != NULL && c2 != NULL);
    ASSERT_EQ(FIRC_OK, firc_strategy_catalog_add_builtin_d1(c1, &err));
    ASSERT_EQ(FIRC_OK, firc_strategy_catalog_add_builtin_d1(c2, &err));
    ASSERT_EQ(FIRC_OK, firc_strategy_catalog_load_d2_batch(c1, ab, 2, rab, &err));
    ASSERT_EQ(FIRC_OK, firc_strategy_catalog_load_d2_batch(c2, ba, 2, rba, &err));
    ASSERT_EQ(73u, firc_strategy_catalog_count(c1));
    ASSERT_EQ(73u, firc_strategy_catalog_count(c2));
    ASSERT_EQ(firc_strategy_catalog_resident_bytes(c1), firc_strategy_catalog_resident_bytes(c2));
    ASSERT_EQ(firc_strategy_catalog_d2_resident_bytes(c1),
              firc_strategy_catalog_d2_resident_bytes(c2));
    ASSERT(rab[0].staged && rab[1].staged && rba[0].staged && rba[1].staged);
    for (size_t i = 0; i < 73; i++) {
        const firc_strategy_entry_t *e1 = firc_strategy_catalog_at(c1, i);
        const firc_strategy_entry_t *e2 = firc_strategy_catalog_at(c2, i);
        ASSERT_STR_EQ(e1->id, e2->id);
    }
    ASSERT_EQ(FIRC_OK, firc_d2_strategy_verify(
                           (const firc_d2_strategy_t *)
                               firc_strategy_catalog_at(c1, 72)->handle, NULL, 99));
    firc_strategy_catalog_free(c1);
    firc_strategy_catalog_free(c2);

    /* Invalid document position permutations: atomic, identical overall
       classification/why and explicit per-source DOC_LIMIT result. */
    const char *invalid = "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\","
                          "\"metadata\":{},\"assets\":{},\"definition\":{\"schema\":\"desync2/v1\","
                          "\"profiles\":[]}}";
    firc_strategy_d2_source_t perms[3][3];
    firc_strategy_source_result_t rperm[3][3];
    firc_strategy_error_kind_t expect_kind[3];
    firc_err_t expect_code[3];
    char expect_why[3][FIRC_STRATEGY_ERR_WHY_MAX];
    for (int p = 0; p < 3; p++) {
        const char *docs[3];
        docs[0] = DOC_A;
        docs[1] = DOC_B;
        docs[2] = invalid;
        if (p == 1) {
            docs[0] = invalid; docs[1] = DOC_A; docs[2] = DOC_B;
        } else if (p == 2) {
            docs[0] = DOC_A; docs[1] = invalid; docs[2] = DOC_B;
        }
        for (int k = 0; k < 3; k++) {
            perms[p][k].body = docs[k];
            perms[p][k].len = strlen(docs[k]);
            perms[p][k].source_name = "perm";
        }
        firc_strategy_catalog_t *pc = firc_strategy_catalog_new();
        ASSERT(pc != NULL);
        ASSERT_EQ(FIRC_OK, firc_strategy_catalog_add_builtin_d1(pc, &err));
        size_t before = firc_strategy_catalog_resident_bytes(pc);
        ASSERT_EQ(FIRC_ERR_INVAL,
                  firc_strategy_catalog_load_d2_batch(pc, perms[p], 3, rperm[p], &err));
        ASSERT_EQ(71u, firc_strategy_catalog_count(pc));
        ASSERT_EQ(before, firc_strategy_catalog_resident_bytes(pc));
        ASSERT_EQ(0u, firc_strategy_catalog_d2_resident_bytes(pc));
        for (int k = 0; k < 3; k++) {
            if (strcmp(perms[p][k].body, invalid) == 0) {
                ASSERT(!rperm[p][k].valid);
                ASSERT_EQ(FIRC_STRATEGY_ERROR_DOC_LIMIT, rperm[p][k].kind);
                ASSERT_EQ(FIRC_ERR_INVAL, rperm[p][k].error);
                ASSERT(rperm[p][k].why[0] != '\0');
                ASSERT(!rperm[p][k].staged);
            } else {
                ASSERT(rperm[p][k].valid);
                ASSERT_EQ(FIRC_STRATEGY_ERROR_NONE, rperm[p][k].kind);
                ASSERT(!rperm[p][k].staged);
            }
        }
        expect_kind[p] = err.kind;
        expect_code[p] = FIRC_ERR_INVAL;
        snprintf(expect_why[p], sizeof expect_why[p], "%s", err.why);
        firc_strategy_catalog_free(pc);
    }
    for (int p = 1; p < 3; p++) {
        ASSERT_EQ(expect_kind[0], expect_kind[p]);
        ASSERT_EQ(FIRC_STRATEGY_ERROR_DOC_LIMIT, expect_kind[p]);
        ASSERT_EQ(expect_code[0], expect_code[p]);
        ASSERT_STR_EQ(expect_why[0], expect_why[p]);
    }

    /* Duplicate batch (A,A) vs reverse: DUPLICATE/EXIST, catalog unchanged,
       both sources explicitly marked DUPLICATE, same why. */
    firc_strategy_d2_source_t dup_a[2] = {
        {DOC_A, sizeof(DOC_A) - 1u, "a1"},
        {DOC_A, sizeof(DOC_A) - 1u, "a2"},
    };
    firc_strategy_d2_source_t dup_b[2] = {dup_a[1], dup_a[0]};
    firc_strategy_source_result_t rd1[2], rd2[2];
    char dup_why[FIRC_STRATEGY_ERR_WHY_MAX] = "";
    for (int which = 0; which < 2; which++) {
        firc_strategy_catalog_t *dc = firc_strategy_catalog_new();
        ASSERT(dc != NULL);
        ASSERT_EQ(FIRC_OK, firc_strategy_catalog_add_builtin_d1(dc, &err));
        ASSERT_EQ(FIRC_ERR_EXIST,
                  firc_strategy_catalog_load_d2_batch(dc, which == 0 ? dup_a : dup_b, 2,
                                                      which == 0 ? rd1 : rd2, &err));
        ASSERT_EQ(FIRC_STRATEGY_ERROR_DUPLICATE, err.kind);
        ASSERT(has_text(err.why, "duplicate"));
        if (which == 0) {
            snprintf(dup_why, sizeof dup_why, "%s", err.why);
        } else {
            ASSERT_STR_EQ(dup_why, err.why);
        }
        for (int k = 0; k < 2; k++) {
            firc_strategy_source_result_t *rr = which == 0 ? &rd1[k] : &rd2[k];
            ASSERT_EQ(FIRC_ERR_EXIST, rr->error);
            ASSERT_EQ(FIRC_STRATEGY_ERROR_DUPLICATE, rr->kind);
            ASSERT(rr->valid && !rr->staged);
        }
        ASSERT_EQ(71u, firc_strategy_catalog_count(dc));
        ASSERT_EQ(0u, firc_strategy_catalog_d2_resident_bytes(dc));
        firc_strategy_catalog_free(dc);
    }

    /* Duplicate of an existing catalog ID in a batch: DUPLICATE/EXIST,
       catalog unchanged, explicit per-source result. */
    {
        firc_strategy_d2_source_t one_src[1] = {
            {DOC_A, sizeof(DOC_A) - 1u, "again"},
        };
        firc_strategy_source_result_t one_res[1];
        ASSERT_EQ(FIRC_ERR_EXIST,
                  firc_strategy_catalog_load_d2_batch(cat, one_src, 1, one_res, &err));
        ASSERT_EQ(FIRC_STRATEGY_ERROR_DUPLICATE, err.kind);
        ASSERT_EQ(FIRC_ERR_EXIST, one_res[0].error);
        ASSERT_EQ(FIRC_STRATEGY_ERROR_DUPLICATE, one_res[0].kind);
        ASSERT(one_res[0].valid && !one_res[0].staged);
        ASSERT(has_text(err.why, "duplicate"));
        ASSERT_EQ(72u, firc_strategy_catalog_count(cat));
        ASSERT_EQ(d2res, firc_strategy_catalog_d2_resident_bytes(cat));
    }
    /* Identity collision against an existing catalog entry: tampered canonical
       bytes differ while the ID matches -> DUPLICATE/PROTO deterministic. */
    {
        const firc_strategy_entry_t *de = firc_strategy_catalog_find(cat, "");
        for (size_t i = 0; i < firc_strategy_catalog_count(cat); i++) {
            const firc_strategy_entry_t *e = firc_strategy_catalog_at(cat, i);
            if (e->source == FIRC_SOURCE_EXTERNAL_D2) { de = e; break; }
        }
        ASSERT(de != NULL && de->source == FIRC_SOURCE_EXTERNAL_D2);
        firc_d2_strategy_t *stored = (firc_d2_strategy_t *)(uintptr_t)de->handle;
        uint8_t saved = stored->canonical[0];
        stored->canonical[0] ^= 0x01u;
        firc_strategy_d2_source_t one_src[1] = {
            {DOC_A, sizeof(DOC_A) - 1u, "collide"},
        };
        firc_strategy_source_result_t one_res[1];
        ASSERT_EQ(FIRC_ERR_PROTO,
                  firc_strategy_catalog_load_d2_batch(cat, one_src, 1, one_res, &err));
        ASSERT_EQ(FIRC_STRATEGY_ERROR_DUPLICATE, err.kind);
        ASSERT_EQ(FIRC_ERR_PROTO, one_res[0].error);
        ASSERT_EQ(FIRC_STRATEGY_ERROR_DUPLICATE, one_res[0].kind);
        ASSERT(has_text(err.why, "collision"));
        ASSERT_EQ(72u, firc_strategy_catalog_count(cat));
        stored->canonical[0] = saved;
    }
    /* Mixed duplicate + collision batch: overall collision diagnostic must
       name the colliding ID even when a duplicate group sorts earlier. */
    {
        const firc_strategy_entry_t *de = NULL;
        for (size_t i = 0; i < firc_strategy_catalog_count(cat); i++) {
            const firc_strategy_entry_t *e = firc_strategy_catalog_at(cat, i);
            if (e->source == FIRC_SOURCE_EXTERNAL_D2) { de = e; break; }
        }
        ASSERT(de != NULL);
        firc_d2_strategy_t *stored = (firc_d2_strategy_t *)(uintptr_t)de->handle;
        uint8_t saved = stored->canonical[0];
        stored->canonical[0] ^= 0x01u;
        firc_strategy_d2_source_t mix[3] = {
            {DOC_A, sizeof(DOC_A) - 1u, "collide"},
            {DOC_B, sizeof(DOC_B) - 1u, "dup1"},
            {DOC_B, sizeof(DOC_B) - 1u, "dup2"},
        };
        firc_strategy_source_result_t mix_res[3];
        ASSERT_EQ(FIRC_ERR_PROTO,
                  firc_strategy_catalog_load_d2_batch(cat, mix, 3, mix_res, &err));
        ASSERT_EQ(FIRC_STRATEGY_ERROR_DUPLICATE, err.kind);
        ASSERT(has_text(err.why, "collision"));
        ASSERT(strstr(err.why, stored->id) != NULL);
        ASSERT_EQ(FIRC_ERR_PROTO, mix_res[0].error);
        ASSERT_EQ(FIRC_STRATEGY_ERROR_DUPLICATE, mix_res[0].kind);
        ASSERT_EQ(FIRC_ERR_EXIST, mix_res[1].error);
        ASSERT_EQ(FIRC_STRATEGY_ERROR_DUPLICATE, mix_res[1].kind);
        ASSERT_EQ(FIRC_ERR_EXIST, mix_res[2].error);
        ASSERT_EQ(FIRC_STRATEGY_ERROR_DUPLICATE, mix_res[2].kind);
        ASSERT_EQ(72u, firc_strategy_catalog_count(cat));
        ASSERT_EQ(d2res, firc_strategy_catalog_d2_resident_bytes(cat));
        stored->canonical[0] = saved;
    }

    /* Invalid document plus 33 valid documents: SET_LIMIT takes precedence
       regardless of where the invalid source appears. */
    char *many[33];
    for (int i = 0; i < 33; i++) {
        char name[32];
        snprintf(name, sizeof name, "many%02d", i);
        many[i] = minimal_doc(name, i + 1);
        ASSERT(many[i] != NULL);
    }
    for (int pos = 0; pos < 2; pos++) {
        firc_strategy_d2_source_t src[34];
        firc_strategy_source_result_t res34[34];
        for (int i = 0; i < 33; i++) {
            src[i].body = many[i];
            src[i].len = strlen(many[i]);
            src[i].source_name = "many";
        }
        src[33].body = invalid;
        src[33].len = strlen(invalid);
        src[33].source_name = "bad";
        if (pos == 1) {
            firc_strategy_d2_source_t tmp = src[0];
            src[0] = src[33];
            src[33] = tmp;
        }
        firc_strategy_catalog_t *mc = firc_strategy_catalog_new();
        ASSERT(mc != NULL);
        ASSERT_EQ(FIRC_OK, firc_strategy_catalog_add_builtin_d1(mc, &err));
        ASSERT_EQ(FIRC_ERR_LIMIT,
                  firc_strategy_catalog_load_d2_batch(mc, src, 34, res34, &err));
        ASSERT_EQ(FIRC_STRATEGY_ERROR_SET_LIMIT, err.kind);
        ASSERT_EQ(71u, firc_strategy_catalog_count(mc));
        ASSERT_EQ(0u, firc_strategy_catalog_d2_resident_bytes(mc));
        firc_strategy_catalog_free(mc);
    }
    for (int i = 0; i < 33; i++) { free(many[i]); }

    firc_strategy_catalog_free(cat);
    PASS();
}

TEST snapshot_error_kinds_are_structured(void) {
    firc_strategy_catalog_t *cat = firc_strategy_catalog_new();
    ASSERT(cat != NULL);
    firc_strategy_error_t err;
    ASSERT_EQ(FIRC_OK, firc_strategy_catalog_add_builtin_d1(cat, &err));
    ASSERT_EQ(FIRC_OK, firc_strategy_catalog_add_d2_json(cat, DOC_A, strlen(DOC_A), "a", &err));
    uint8_t *snap = NULL;
    size_t snap_len = 0;
    ASSERT_EQ(FIRC_OK, firc_strategy_snapshot_encode(cat, &snap, &snap_len, &err));
    firc_snapshot_t d;
    /* Bad magic / truncated are DOC_LIMIT. */
    ASSERT_EQ(FIRC_ERR_INVAL, firc_strategy_snapshot_decode(snap, 8, &d, &err));
    ASSERT_EQ(FIRC_STRATEGY_ERROR_DOC_LIMIT, err.kind);
    ASSERT(err.why[0] != '\0');
    uint8_t *bad = malloc(snap_len + 8u);
    ASSERT(bad != NULL);
    memcpy(bad, snap, snap_len);
    bad[0] = 'X';
    ASSERT_EQ(FIRC_ERR_INVAL, firc_strategy_snapshot_decode(bad, snap_len, &d, &err));
    ASSERT_EQ(FIRC_STRATEGY_ERROR_DOC_LIMIT, err.kind);
    /* Header count over 103 and D2 header over 32 are SET_LIMIT. */
    memcpy(bad, snap, snap_len);
    bad[16] = 104;
    ASSERT_EQ(FIRC_ERR_LIMIT, firc_strategy_snapshot_decode(bad, snap_len, &d, &err));
    ASSERT_EQ(FIRC_STRATEGY_ERROR_SET_LIMIT, err.kind);
    memcpy(bad, snap, snap_len);
    bad[20] = 33;
    ASSERT_EQ(FIRC_ERR_LIMIT, firc_strategy_snapshot_decode(bad, snap_len, &d, &err));
    ASSERT_EQ(FIRC_STRATEGY_ERROR_SET_LIMIT, err.kind);
    /* Body hash tamper is DOC_LIMIT/PROTO and why is human-readable. */
    memcpy(bad, snap, snap_len);
    bad[snap_len - 1u] ^= 1u;
    ASSERT_EQ(FIRC_ERR_PROTO, firc_strategy_snapshot_decode(bad, snap_len, &d, &err));
    ASSERT_EQ(FIRC_STRATEGY_ERROR_DOC_LIMIT, err.kind);
    ASSERT(has_text(err.why, "digest") || has_text(err.why, "snapshot"));
    /* Estimate uses the same classification. */
    firc_snapshot_reserve_t reserve;
    ASSERT_EQ(FIRC_ERR_PROTO, firc_strategy_snapshot_estimate(bad, snap_len, &reserve, &err));
    ASSERT_EQ(FIRC_STRATEGY_ERROR_DOC_LIMIT, err.kind);
    memcpy(bad, snap, snap_len);
    bad[16] = 104;
    ASSERT_EQ(FIRC_ERR_LIMIT, firc_strategy_snapshot_estimate(bad, snap_len, &reserve, &err));
    ASSERT_EQ(FIRC_STRATEGY_ERROR_SET_LIMIT, err.kind);
    free(bad);
    free(snap);
    firc_strategy_catalog_free(cat);
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_TEST(accounting_primitives_are_unified_and_portable);
    RUN_TEST(exact_64k_per_strategy_boundary_and_plus_one);
    RUN_TEST(exact_512k_d2_set_boundary_and_plus_one);
    RUN_TEST(end_to_end_sets_1_16_32_minimal_complex_boundary);
    RUN_TEST(max_asset_docs_load_and_atomic_set_limit);
    RUN_TEST(structured_error_kinds_and_batch_order_independence);
    RUN_TEST(snapshot_error_kinds_are_structured);
    GREATEST_MAIN_END();
}
