/*
 * Build-time generator for the checked-in tunvless Desync2 snapshot fixtures.
 *
 * This tool lives in backend-c only: it uses the full PR-1 catalog/D2 compiler
 * (cJSON) to compile fixed strategy documents and encode verbatim PR-1
 * snapshots.  tunvless and its tests never link this tool or cJSON; they only
 * read the committed binary snapshot bytes.
 *
 * Usage: gen_snapshot_fixture <output-dir>
 * Writes d2_flow.snap, d2_raw.snap, d2_raw_exec.snap, d2_set512.snap and
 * manifest.txt into <output-dir>.
 */
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "firc/hash.h"
#include "firc/strategy.h"
#include "firc/strategy_ir.h"
#include "firc/strategy_requirements.h"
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

/*
 * PR-5 executable raw fixture (d2_raw_exec.snap).  It is a valid, consuming
 * raw-only profile restricted to TLS ClientHello on TCP port 443:
 *
 *   1. fake: deterministic 36-byte fake TLS ClientHello record blob with
 *      tcp_seq=-1000.  The negative sequence offset keeps the fake frame
 *      outside the receiver's initial window (dropped by a real server) while
 *      a passive observer sees it before the split real ClientHello; it is
 *      never part of the reassembled server byte stream.  No tcp_ts/tcp_md5/
 *      delay/repeats so no TCP timestamps are required and the plan is
 *      byte-for-byte deterministic.
 *   2. multisplit: pos "1,midsld", NODROP clear -> the consuming stage that
 *      stops the chain and replaces the original ClientHello prefix.  No
 *      seqovl/blob/pattern/repeats/delay/tcp_md5/tcp_ts, so a single-record
 *      ClientHello yields 4 plan frames (1 fake asset frame + 3 input slices)
 *      and plan.consumed == flight record length.
 *
 * Whole-IR requirements are FLOW_STREAM | RAW_IPV4 | TCP_REPAIR_SENDQ |
 * REPAIR_NO_WP == 0x0f.  The exact asset hex is generated from RAW_EXEC_BLOB
 * below; the generator validates the compiled IR shape before writing.
 */
static const uint8_t RAW_EXEC_BLOB[36] = {
    0x16, 0x03, 0x03, 0x00, 0x1f, 0x01, 0x00, 0x00, 0x1b, 0x03, 0x03,
    0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7,
    0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff,
    0x00, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00, 0x00, 0x00
};

static void hex_encode(const uint8_t *in, size_t len, char *out);

static int build_raw_exec_doc(char *doc, size_t cap) {
    char hex[sizeof RAW_EXEC_BLOB * 2u + 1u];
    hex_encode(RAW_EXEC_BLOB, sizeof RAW_EXEC_BLOB, hex);
    int n = snprintf(doc, cap,
        "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\","
        "\"metadata\":{\"name\":\"Fixture Raw Exec\","
        "\"description\":\"PR-5 executable raw fixture: fake + multisplit\","
        "\"tags\":[\"fixture\",\"raw\",\"exec\"]},"
        "\"assets\":{\"blob\":\"hex:%s\"},"
        "\"definition\":{\"schema\":\"desync2/v1\",\"profiles\":["
        "{\"network\":\"tcp\",\"ports\":[\"443\"],\"payload\":[\"tls_client_hello\"],"
        "\"stages\":[{\"kind\":\"fake\",\"blob\":\"blob\",\"tcp_seq\":-1000},"
        "{\"kind\":\"multisplit\",\"pos\":\"1,midsld\"}]}]}}",
        hex);
    return n > 0 && (size_t)n < cap ? 0 : -1;
}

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

/*
 * Validates the compiled d2_raw_exec strategy IR shape/environment required
 * by the PR-5 raw fixture contract.  This repeats only the PR-1 structural
 * invariants (raw-only stages, NODROP clear consuming multisplit, deterministic
 * asset and tcp_seq=-1000 fake, requirements 0x0f); the full raw plan builder
 * check (d2_raw_ir_check/d2_raw_plan_build) lives in tunvless tests/tools.
 */
static int raw_exec_validate(const firc_d2_strategy_t *st, uint32_t *req_out, char *why,
                             size_t cap) {
    if (st == NULL || st->ir == NULL) {
        snprintf(why, cap, "missing compiled strategy or IR");
        return -1;
    }
    const firc_d2_ir_t *ir = st->ir;
    uint32_t req = 0;
    if (firc_d2_requirements_derive(ir, &req, why, cap) != FIRC_OK) { return -1; }
    if (req != (FIRC_D2_REQ_FLOW_STREAM | FIRC_D2_REQ_RAW_MASK)) {
        snprintf(why, cap, "requirements 0x%x, expected 0x0f", (unsigned)req);
        return -1;
    }
    const firc_d2_profile_t *p = firc_d2_ir_profile(ir, 0);
    if (ir->profile_count != 1 || p == NULL) {
        snprintf(why, cap, "expected 1 profile");
        return -1;
    }
    const firc_d2_port_range_t *pr = firc_d2_ir_port(ir, 0, 0);
    if (p->network != FIRC_D2_NET_TCP || p->port_range_count != 1 || p->stage_count != 2 ||
        p->payload_mask != FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO || pr == NULL || pr->first != 443 ||
        pr->last != 443) {
        snprintf(why, cap, "profile shape/ports/payload mismatch");
        return -1;
    }
    const firc_d2_stage_t *f = firc_d2_ir_stage(ir, 0, 0);
    const firc_d2_stage_t *m = firc_d2_ir_stage(ir, 0, 1);
    if (f == NULL || m == NULL) {
        snprintf(why, cap, "missing stages");
        return -1;
    }
    if (f->kind != FIRC_D2_OP_FAKE || f->flags != 0 || f->repeats != 1 || f->delay_ms != 0 ||
        f->seqovl != 0 || f->tcp_seq != -1000 || f->tcp_ts != 0 || f->blob_asset != 0 ||
        f->pattern_asset != -1 || f->pos_count != 0) {
        snprintf(why, cap, "fake stage fields mismatch");
        return -1;
    }
    if (m->kind != FIRC_D2_OP_MULTISPLIT ||
        (m->flags & FIRC_D2_STAGE_FLAG_NODROP) != 0 || m->flags != 0 || m->repeats != 1 ||
        m->delay_ms != 0 || m->seqovl != 0 || m->tcp_seq != 0 || m->tcp_ts != 0 ||
        m->blob_asset != -1 || m->pattern_asset != -1 || m->pos_count != 2) {
        snprintf(why, cap, "multisplit stage fields mismatch");
        return -1;
    }
    bool have_num1 = false, have_mid = false;
    for (uint32_t k = 0; k < 2u; k++) {
        const firc_d2_pos_t *pos = firc_d2_ir_pos(ir, 0, 1, k);
        if (pos == NULL) {
            snprintf(why, cap, "missing position %u", (unsigned)k);
            return -1;
        }
        if (pos->base == FIRC_D2_POS_NUM && pos->value == 1) {
            have_num1 = true;
        } else if (pos->base == FIRC_D2_POS_MIDSLD && pos->value == 0) {
            have_mid = true;
        } else {
            snprintf(why, cap, "unexpected position base=%u value=%d", (unsigned)pos->base,
                     (int)pos->value);
            return -1;
        }
    }
    if (!have_num1 || !have_mid) {
        snprintf(why, cap, "positions are not NUM:1 + MIDSLD:0");
        return -1;
    }
    if (ir->asset_count != 1u) {
        snprintf(why, cap, "expected 1 asset, got %u", (unsigned)ir->asset_count);
        return -1;
    }
    const firc_d2_asset_t *a = firc_d2_ir_asset(ir, 0);
    const uint8_t *ad = firc_d2_ir_asset_data(ir);
    if (a == NULL || ad == NULL || a->len != (uint32_t)sizeof RAW_EXEC_BLOB ||
        memcmp(ad, RAW_EXEC_BLOB, sizeof RAW_EXEC_BLOB) != 0) {
        snprintf(why, cap, "blob asset bytes/len mismatch");
        return -1;
    }
    /* This fixture's raw plan stays far below the 256-frame cap: one 36-byte
     * fake frame plus at most 3 real slices of a <=64 KiB ClientHello chunked
     * at >=1120 bytes/frame -> <= 1 + 3 + 64 = 68 frames worst case (a
     * single-record hello with the two resolved cuts yields 4 frames). */
    if (ir->stage_count != 2u || ir->position_count != 2u) {
        snprintf(why, cap, "unexpected stage/position counts");
        return -1;
    }
    const size_t max_frames = 1u + 3u + (65536u / 1120u);
    if (max_frames > 256u) {
        snprintf(why, cap, "plan frame bound check failed: %zu", max_frames);
        return -1;
    }
    if (req_out != NULL) { *req_out = req; }
    return 0;
}

static __attribute__((noinline)) int make_raw_exec_fixture(const char *dir, FILE *manifest) {
    char doc[1024];
    if (build_raw_exec_doc(doc, sizeof doc) != 0) {
        fprintf(stderr, "gen_snapshot_fixture: raw_exec doc too long\n");
        return -1;
    }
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
    if (firc_strategy_catalog_add_d2_json(cat, doc, strlen(doc), "d2_raw_exec", &err) !=
        FIRC_OK) {
        fprintf(stderr, "gen_snapshot_fixture: raw_exec D2 compile/add failed: %s: %s\n",
                firc_strategy_error_kind_str(err.kind), err.why);
        firc_strategy_catalog_free(cat);
        return -1;
    }
    size_t count = firc_strategy_catalog_count(cat);
    size_t d2_count = 0;
    const firc_strategy_entry_t *d2_entry = NULL;
    for (size_t i = 0; i < count; i++) {
        const firc_strategy_entry_t *e = firc_strategy_catalog_at(cat, i);
        if (e != NULL && e->source == FIRC_SOURCE_EXTERNAL_D2) {
            d2_count++;
            d2_entry = e;
        }
    }
    if (count != FIRC_STRATEGY_MAX_D1_ENTRIES + 1u || d2_count != 1u || d2_entry == NULL ||
        d2_entry->engine != FIRC_ENGINE_DESYNC2 || !d2_entry->valid ||
        d2_entry->protocols != FIRC_PROTO_TCP) {
        fprintf(stderr, "gen_snapshot_fixture: raw_exec unexpected counts entries=%zu d2=%zu\n",
                count, d2_count);
        firc_strategy_catalog_free(cat);
        return -1;
    }
    const firc_d2_strategy_t *strat = d2_entry->handle;
    char why[FIRC_STRATEGY_ERR_WHY_MAX] = "";
    uint32_t req = 0;
    if (raw_exec_validate(strat, &req, why, sizeof why) != 0) {
        fprintf(stderr, "gen_snapshot_fixture: raw_exec IR validation failed: %s\n", why);
        firc_strategy_catalog_free(cat);
        return -1;
    }
    uint8_t *snap = NULL;
    size_t snap_len = 0;
    if (firc_strategy_snapshot_encode(cat, &snap, &snap_len, &err) != FIRC_OK) {
        fprintf(stderr, "gen_snapshot_fixture: raw_exec snapshot encode failed: %s: %s\n",
                firc_strategy_error_kind_str(err.kind), err.why);
        firc_strategy_catalog_free(cat);
        return -1;
    }
    firc_snapshot_reserve_t reserve;
    firc_strategy_error_clear(&err);
    if (firc_strategy_snapshot_estimate(snap, snap_len, &reserve, &err) != FIRC_OK) {
        fprintf(stderr, "gen_snapshot_fixture: raw_exec estimate failed: %s: %s\n",
                firc_strategy_error_kind_str(err.kind), err.why);
        free(snap);
        firc_strategy_catalog_free(cat);
        return -1;
    }
    if (reserve.entries != count || reserve.d2_documents != d2_count ||
        reserve.d2_resident_bytes > FIRC_D2_SET_RESIDENT_MAX_BYTES ||
        reserve.resident_bytes > FIRC_STRATEGY_SNAPSHOT_RESIDENT_MAX_BYTES ||
        reserve.serialized_bytes != snap_len) {
        fprintf(stderr,
                "gen_snapshot_fixture: raw_exec estimate check failed entries=%zu d2_docs=%zu "
                "resident=%zu d2_resident=%zu serialized=%zu\n",
                reserve.entries, reserve.d2_documents, reserve.resident_bytes,
                reserve.d2_resident_bytes, reserve.serialized_bytes);
        free(snap);
        firc_strategy_catalog_free(cat);
        return -1;
    }
    if (write_file(dir, "d2_raw_exec.snap", snap, snap_len) != 0) {
        free(snap);
        firc_strategy_catalog_free(cat);
        return -1;
    }
    uint8_t digest[FIRC_SHA256_DIGEST_LEN];
    firc_sha256(snap, snap_len, digest);
    char digest_hex[FIRC_SHA256_DIGEST_LEN * 2u + 1u];
    hex_encode(digest, FIRC_SHA256_DIGEST_LEN, digest_hex);
    fprintf(manifest, "%s  %s  bytes=%zu  entries=%zu  d2_documents=%zu  d2_id=%s\n",
            digest_hex, "d2_raw_exec.snap", snap_len, count, d2_count, d2_entry->id);
    printf("d2_raw_exec.snap %s (%zu bytes, entries=%zu, d2=%zu, resident=%zu, d2_resident=%zu, "
           "d2_id=%s, requirements=0x%02x, structure=raw-consuming, stages=fake+multisplit, "
           "positions=NUM:1,MIDSLD:0, blob_bytes=%zu)\n",
           digest_hex, snap_len, count, d2_count, reserve.resident_bytes,
           reserve.d2_resident_bytes, d2_entry->id, (unsigned)req, sizeof RAW_EXEC_BLOB);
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
    if (rc == 0) { rc = make_raw_exec_fixture(dir, manifest); }
    if (rc == 0) { rc = make_set512_fixture(dir, manifest); }
    if (fclose(manifest) != 0 && rc == 0) {
        fprintf(stderr, "gen_snapshot_fixture: manifest close failed\n");
        rc = -1;
    }
    return rc == 0 ? 0 : 1;
}
