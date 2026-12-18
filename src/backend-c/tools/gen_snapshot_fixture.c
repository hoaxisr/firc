/*
 * Build-time generator for the checked-in tunvless Desync2 snapshot fixtures.
 *
 * This tool lives in backend-c only: it uses the full PR-1 catalog/D2 compiler
 * (cJSON) to compile two fixed strategy documents and encode verbatim PR-1
 * snapshots.  tunvless and its tests never link this tool or cJSON; they only
 * read the committed binary snapshot bytes.
 *
 * Usage: gen_snapshot_fixture <output-dir>
 * Writes d2_flow.snap, d2_raw.snap and manifest.txt into <output-dir>.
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
    if (fclose(manifest) != 0 && rc == 0) {
        fprintf(stderr, "gen_snapshot_fixture: manifest close failed\n");
        rc = -1;
    }
    return rc == 0 ? 0 : 1;
}
