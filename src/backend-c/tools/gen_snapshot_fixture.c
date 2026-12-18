/*
 * Build-time generator for the checked-in tunvless Desync2 snapshot fixtures.
 *
 * This tool lives in backend-c only: it uses the full PR-1 catalog/D2 compiler
 * (cJSON) to compile fixed strategy documents and encode verbatim PR-1
 * snapshots.  tunvless and its tests never link this tool or cJSON; they only
 * read the committed binary snapshot bytes.
 *
 * Usage: gen_snapshot_fixture <output-dir>
 * Writes d2_flow.snap, d2_raw.snap, d2_set512.snap and manifest.txt into
 * <output-dir>.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "firc/hash.h"
#include "firc/strategy.h"
#include "firc/strategy_snapshot.h"

static const char FLOW_DOC[] =
    "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\","
    "\"metadata\":{\"name\":\"Fixture Flow Split\",\"description\":\"PR-4/5 flow-only fixture\","
    "\"tags\":[\"fixture\",\"flow\"]},"
    "\"assets\":{},\"definition\":{\"schema\":\"desync2/v1\",\"profiles\":["
    "{\"network\":\"tcp\",\"stages\":[{\"kind\":\"split\",\"pos\":\"1,midsld\"}]}]}}";

static const char RAW_DOC[] =
    "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\","
    "\"metadata\":{\"name\":\"Fixture Raw Fake\",\"description\":\"PR-4/5 raw-requirement fixture\","
    "\"tags\":[\"fixture\",\"raw\"]},"
    "\"assets\":{\"f\":\"hex:1603010001\"},\"definition\":{\"schema\":\"desync2/v1\",\"profiles\":["
    "{\"network\":\"tcp\",\"stages\":[{\"kind\":\"fake\",\"blob\":\"f\"}]}]}}";

static int join_path(char *out, size_t cap, const char *dir, const char *name) {
    int n = snprintf(out, cap, "%s/%s", dir, name);
    return n > 0 && (size_t)n < cap ? 0 : -1;
}

static int write_file(const char *dir, const char *name, const uint8_t *data, size_t len) {
    char path[512];
    if (join_path(path, sizeof path, dir, name) != 0) {
        fprintf(stderr, "gen_snapshot_fixture: path too long: %s/%s\n", dir, name);
        return -1;
    }
    FILE *f = fopen(path, "wb");
    if (f == NULL) {
        fprintf(stderr, "gen_snapshot_fixture: cannot open %s: %s\n", path, strerror(errno));
        return -1;
    }
    if (len > 0 && fwrite(data, 1u, len, f) != len) {
        fprintf(stderr, "gen_snapshot_fixture: write failed: %s\n", path);
        fclose(f);
        return -1;
    }
    if (fclose(f) != 0) {
        fprintf(stderr, "gen_snapshot_fixture: close failed: %s\n", path);
        return -1;
    }
    return 0;
}

static void hex_encode(const uint8_t *in, size_t len, char *out) {
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2u] = hex[in[i] >> 4];
        out[i * 2u + 1u] = hex[in[i] & 0x0fu];
    }
    out[len * 2u] = '\0';
}

#define SET512_D2_COUNT 32u
/* LP64 PR-1 accounting tune: 32 * (160+408+2*35+97+172+15413) + 2048 = 512 KiB. */
#define SET512_ASSET_BYTES 15413u

static int make_set512_fixture(const char *dir, FILE *manifest) {
    firc_strategy_error_t err;
    firc_strategy_error_clear(&err);
    firc_strategy_catalog_t *cat = firc_strategy_catalog_new();
    if (cat == NULL) {
        fprintf(stderr, "gen_snapshot_fixture: out of memory creating catalog\n");
        return -1;
    }
    if (firc_strategy_catalog_add_builtin_d1(cat, &err) != FIRC_OK) {
        fprintf(stderr, "gen_snapshot_fixture: built-in D1 add failed: %s: %s\n",
                firc_strategy_error_kind_str(err.kind), err.why);
        firc_strategy_catalog_free(cat);
        return -1;
    }
    size_t doc_cap = 2048u + (size_t)SET512_ASSET_BYTES * 2u;
    char *doc = malloc(doc_cap);
    char *hex = malloc((size_t)SET512_ASSET_BYTES * 2u + 1u);
    if (doc == NULL || hex == NULL) {
        fprintf(stderr, "gen_snapshot_fixture: out of memory building set512 docs\n");
        free(doc);
        free(hex);
        firc_strategy_catalog_free(cat);
        return -1;
    }
    static const char hex_digits[] = "0123456789abcdef";
    for (unsigned idx = 0; idx < SET512_D2_COUNT; idx++) {
        for (size_t i = 0; i < (size_t)SET512_ASSET_BYTES; i++) {
            uint32_t x = (uint32_t)i * 131u + idx * 73u + 0x5au + ((uint32_t)i >> 8);
            unsigned b = (unsigned)(x & 0xffu);
            hex[i * 2u] = hex_digits[b >> 4];
            hex[i * 2u + 1u] = hex_digits[b & 0x0fu];
        }
        hex[(size_t)SET512_ASSET_BYTES * 2u] = '\0';
        int n = snprintf(
            doc, doc_cap,
            "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\","
            "\"metadata\":{\"name\":\"Set512 #%02u\",\"description\":\"PR-4/5 boundary fixture\"},"
            "\"assets\":{\"f\":\"hex:%s\"},\"definition\":{\"schema\":\"desync2/v1\",\"profiles\":["
            "{\"network\":\"tcp\",\"stages\":[{\"kind\":\"fake\",\"blob\":\"f\"}]}]}}",
            idx, hex);
        if (n <= 0 || (size_t)n >= doc_cap) {
            fprintf(stderr, "gen_snapshot_fixture: set512 doc %u too long\n", idx);
            free(doc);
            free(hex);
            firc_strategy_catalog_free(cat);
            return -1;
        }
        firc_strategy_error_clear(&err);
        if (firc_strategy_catalog_add_d2_json(cat, doc, (size_t)n, "d2_set512", &err) != FIRC_OK) {
            fprintf(stderr, "gen_snapshot_fixture: set512 doc %u compile/add failed: %s: %s\n",
                    idx, firc_strategy_error_kind_str(err.kind), err.why);
            free(doc);
            free(hex);
            firc_strategy_catalog_free(cat);
            return -1;
        }
    }
    free(doc);
    free(hex);

    size_t count = firc_strategy_catalog_count(cat);
    size_t d2_count = 0;
    char first_id[FIRC_STRATEGY_ID_BUF] = "";
    char last_id[FIRC_STRATEGY_ID_BUF] = "";
    for (size_t i = 0; i < count; i++) {
        const firc_strategy_entry_t *e = firc_strategy_catalog_at(cat, i);
        if (e != NULL && e->source == FIRC_SOURCE_EXTERNAL_D2) {
            if (d2_count == 0) { snprintf(first_id, sizeof first_id, "%s", e->id); }
            snprintf(last_id, sizeof last_id, "%s", e->id);
            d2_count++;
        }
    }
    if (count != FIRC_STRATEGY_MAX_ENTRIES || d2_count != SET512_D2_COUNT) {
        fprintf(stderr, "gen_snapshot_fixture: set512 unexpected counts entries=%zu d2=%zu\n",
                count, d2_count);
        firc_strategy_catalog_free(cat);
        return -1;
    }
    size_t d2_resident = firc_strategy_catalog_d2_resident_bytes(cat);
    if (d2_resident != FIRC_D2_SET_RESIDENT_MAX_BYTES) {
        fprintf(stderr,
                "gen_snapshot_fixture: set512 D2 resident accounting is %zu, expected %zu "
                "(boundary fixture is tuned for LP64 PR-1 accounting)\n",
                d2_resident, (size_t)FIRC_D2_SET_RESIDENT_MAX_BYTES);
        firc_strategy_catalog_free(cat);
        return -1;
    }
    uint8_t *snap = NULL;
    size_t snap_len = 0;
    if (firc_strategy_snapshot_encode(cat, &snap, &snap_len, &err) != FIRC_OK) {
        fprintf(stderr, "gen_snapshot_fixture: set512 snapshot encode failed: %s: %s\n",
                firc_strategy_error_kind_str(err.kind), err.why);
        firc_strategy_catalog_free(cat);
        return -1;
    }
    firc_snapshot_reserve_t reserve;
    firc_strategy_error_clear(&err);
    if (firc_strategy_snapshot_estimate(snap, snap_len, &reserve, &err) != FIRC_OK) {
        fprintf(stderr, "gen_snapshot_fixture: set512 estimate failed: %s: %s\n",
                firc_strategy_error_kind_str(err.kind), err.why);
        free(snap);
        firc_strategy_catalog_free(cat);
        return -1;
    }
    if (reserve.entries != count || reserve.d2_documents != d2_count ||
        reserve.d2_resident_bytes != FIRC_D2_SET_RESIDENT_MAX_BYTES ||
        reserve.resident_bytes <= FIRC_STRATEGY_SNAPSHOT_RESIDENT_MAX_BYTES) {
        fprintf(stderr,
                "gen_snapshot_fixture: set512 boundary check failed entries=%zu d2_docs=%zu "
                "resident=%zu d2_resident=%zu\n",
                reserve.entries, reserve.d2_documents, reserve.resident_bytes,
                reserve.d2_resident_bytes);
        free(snap);
        firc_strategy_catalog_free(cat);
        return -1;
    }
    if (write_file(dir, "d2_set512.snap", snap, snap_len) != 0) {
        free(snap);
        firc_strategy_catalog_free(cat);
        return -1;
    }
    uint8_t digest[FIRC_SHA256_DIGEST_LEN];
    firc_sha256(snap, snap_len, digest);
    char digest_hex[FIRC_SHA256_DIGEST_LEN * 2u + 1u];
    hex_encode(digest, FIRC_SHA256_DIGEST_LEN, digest_hex);
    fprintf(manifest, "%s  %s  bytes=%zu  entries=%zu  d2_documents=%zu  d2_id=%s\n",
            digest_hex, "d2_set512.snap", snap_len, count, d2_count, first_id);
    printf("d2_set512.snap %s (%zu bytes, entries=%zu, d2=%zu, resident=%zu, d2_resident=%zu, "
           "first_d2_id=%s, last_d2_id=%s)\n",
           digest_hex, snap_len, count, d2_count, reserve.resident_bytes,
           reserve.d2_resident_bytes, first_id, last_id);
    free(snap);
    firc_strategy_catalog_free(cat);
    return 0;
}

static int make_fixture(const char *dir, const char *file_name, const char *doc,
                        FILE *manifest) {
    firc_strategy_error_t err;
    firc_strategy_error_clear(&err);
    firc_strategy_catalog_t *cat = firc_strategy_catalog_new();
    if (cat == NULL) {
        fprintf(stderr, "gen_snapshot_fixture: out of memory creating catalog\n");
        return -1;
    }
    if (firc_strategy_catalog_add_builtin_d1(cat, &err) != FIRC_OK) {
        fprintf(stderr, "gen_snapshot_fixture: built-in D1 add failed: %s: %s\n",
                firc_strategy_error_kind_str(err.kind), err.why);
        firc_strategy_catalog_free(cat);
        return -1;
    }
    if (firc_strategy_catalog_add_d2_json(cat, doc, strlen(doc), file_name, &err) != FIRC_OK) {
        fprintf(stderr, "gen_snapshot_fixture: D2 compile/add failed: %s: %s\n",
                firc_strategy_error_kind_str(err.kind), err.why);
        firc_strategy_catalog_free(cat);
        return -1;
    }
    size_t count = firc_strategy_catalog_count(cat);
    size_t d2_count = 0;
    char d2_id[FIRC_STRATEGY_ID_BUF] = "";
    for (size_t i = 0; i < count; i++) {
        const firc_strategy_entry_t *e = firc_strategy_catalog_at(cat, i);
        if (e != NULL && e->source == FIRC_SOURCE_EXTERNAL_D2) {
            d2_count++;
            snprintf(d2_id, sizeof d2_id, "%s", e->id);
        }
    }
    uint8_t *snap = NULL;
    size_t snap_len = 0;
    if (firc_strategy_snapshot_encode(cat, &snap, &snap_len, &err) != FIRC_OK) {
        fprintf(stderr, "gen_snapshot_fixture: snapshot encode failed: %s: %s\n",
                firc_strategy_error_kind_str(err.kind), err.why);
        firc_strategy_catalog_free(cat);
        return -1;
    }
    if (write_file(dir, file_name, snap, snap_len) != 0) {
        free(snap);
        firc_strategy_catalog_free(cat);
        return -1;
    }
    uint8_t digest[FIRC_SHA256_DIGEST_LEN];
    firc_sha256(snap, snap_len, digest);
    char digest_hex[FIRC_SHA256_DIGEST_LEN * 2u + 1u];
    hex_encode(digest, FIRC_SHA256_DIGEST_LEN, digest_hex);
    fprintf(manifest, "%s  %s  bytes=%zu  entries=%zu  d2_documents=%zu  d2_id=%s\n",
            digest_hex, file_name, snap_len, count, d2_count, d2_id);
    printf("%s %s (%zu bytes, d2_id=%s)\n", file_name, digest_hex, snap_len, d2_id);
    free(snap);
    firc_strategy_catalog_free(cat);
    return 0;
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s <output-dir>\n", argv[0]);
        return 2;
    }
    const char *dir = argv[1];
    char manifest_path[512];
    if (join_path(manifest_path, sizeof manifest_path, dir, "manifest.txt") != 0) {
        fprintf(stderr, "gen_snapshot_fixture: manifest path too long\n");
        return 1;
    }
    FILE *manifest = fopen(manifest_path, "wb");
    if (manifest == NULL) {
        fprintf(stderr, "gen_snapshot_fixture: cannot open %s: %s\n", manifest_path,
                strerror(errno));
        return 1;
    }
    fprintf(manifest, "# generated by src/backend-c/tools/gen_snapshot_fixture.c; do not edit\n");
    fprintf(manifest, "# format: sha256  file  bytes  entries  d2_documents  d2_id\n");
    int rc = make_fixture(dir, "d2_flow.snap", FLOW_DOC, manifest);
    if (rc == 0) { rc = make_fixture(dir, "d2_raw.snap", RAW_DOC, manifest); }
    if (rc == 0) { rc = make_set512_fixture(dir, manifest); }
    if (fclose(manifest) != 0 && rc == 0) {
        fprintf(stderr, "gen_snapshot_fixture: manifest close failed\n");
        rc = -1;
    }
    return rc == 0 ? 0 : 1;
}
