#include "firc/strategy_snapshot.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "firc/hash.h"
#include "internal.h"

/* Snapshot wire magic ("FIRCSN01") as fixed binary bytes, not a NUL-terminated string. */
static const uint8_t k_snapshot_magic[FIRC_STRATEGY_SNAPSHOT_MAGIC_LEN] = {
    0x46u, 0x49u, 0x52u, 0x43u, 0x53u, 0x4eu, 0x30u, 0x31u,
};
_Static_assert(sizeof(FIRC_STRATEGY_SNAPSHOT_MAGIC) - 1u == FIRC_STRATEGY_SNAPSHOT_MAGIC_LEN,
               "snapshot magic literal must match FIRC_STRATEGY_SNAPSHOT_MAGIC_LEN");

static firc_err_t snap_fail(firc_strategy_error_t *err, firc_strategy_error_kind_t kind,
                            firc_err_t code, const char *field, const char *fmt, ...)
    __attribute__((format(printf, 5, 6)));

static firc_err_t snap_fail(firc_strategy_error_t *err, firc_strategy_error_kind_t kind,
                            firc_err_t code, const char *field, const char *fmt, ...) {
    if (err != NULL) {
        err->kind = kind;
        snprintf(err->field, sizeof err->field, "%s", field != NULL ? field : "");
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(err->why, sizeof err->why, fmt, ap);
        va_end(ap);
    }
    return code;
}

static void format_id(char out[FIRC_STRATEGY_ID_BUF], const char *prefix, const uint8_t digest[32]) {
    static const char hex[] = "0123456789abcdef";
    memcpy(out, prefix, 3);
    for (unsigned i = 0; i < 32; i++) {
        out[3 + i * 2u] = hex[digest[i] >> 4];
        out[4 + i * 2u] = hex[digest[i] & 0x0fu];
    }
    out[FIRC_STRATEGY_ID_LEN] = '\0';
}

static void wr16le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

static void wr32le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static bool sat_add(size_t a, size_t b, size_t *out) {
    if (a > SIZE_MAX - b) { return false; }
    *out = a + b;
    return true;
}

/* ---- encode (single exact allocation, no temporary copy) ---------------- */

typedef struct snap_writer {
    uint8_t *p;
    size_t cap;
    size_t len;
} snap_writer_t;

static bool sw_bytes(snap_writer_t *w, const void *data, size_t n) {
    if (n == 0) { return true; }
    if (n > w->cap - w->len) { return false; }
    memcpy(w->p + w->len, data, n);
    w->len += n;
    return true;
}

static bool sw_u8(snap_writer_t *w, uint8_t v) {
    return sw_bytes(w, &v, 1u);
}

static bool sw_u16le(snap_writer_t *w, uint16_t v) {
    uint8_t d[2] = {(uint8_t)v, (uint8_t)(v >> 8)};
    return sw_bytes(w, d, sizeof d);
}

static bool sw_u32le(snap_writer_t *w, uint32_t v) {
    uint8_t d[4] = {(uint8_t)v, (uint8_t)(v >> 8), (uint8_t)(v >> 16), (uint8_t)(v >> 24)};
    return sw_bytes(w, d, sizeof d);
}

static bool sw_u16str(snap_writer_t *w, const char *s) {
    size_t n = strlen(s);
    if (n > 0xffffu) { return false; }
    if (!sw_u16le(w, (uint16_t)n)) { return false; }
    return sw_bytes(w, s, n);
}

static firc_err_t snapshot_entry_validate(const firc_strategy_entry_t *e, size_t index,
                                          firc_strategy_error_t *err) {
    if (e == NULL) {
        return snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_INVAL, "catalog",
                         "missing catalog entry %zu", index);
    }
    if ((e->source != FIRC_SOURCE_BUILTIN_D1 && e->source != FIRC_SOURCE_EXTERNAL_D2) ||
        (e->engine != FIRC_ENGINE_DESYNC1 && e->engine != FIRC_ENGINE_DESYNC2) ||
        ((e->source == FIRC_SOURCE_BUILTIN_D1) != (e->engine == FIRC_ENGINE_DESYNC1)) ||
        (e->protocols == 0 || (e->protocols & ~FIRC_PROTO_KNOWN_MASK) != 0) ||
        strlen(e->id) != FIRC_STRATEGY_ID_LEN ||
        !firc_strategy_metadata_valid(e->name, e->description, e->tags, e->n_tags) ||
        !firc_strategy_text_valid(e->unavailable_reason, FIRC_STRATEGY_UNAVAILABLE_MAX, true)) {
        return snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_INVAL, "catalog",
                         "catalog entry %zu is malformed", index);
    }
    char want_id[FIRC_STRATEGY_ID_BUF];
    format_id(want_id, e->source == FIRC_SOURCE_BUILTIN_D1 ? FIRC_STRATEGY_ID_PREFIX_D1
                                                           : FIRC_STRATEGY_ID_PREFIX_D2,
              e->id_digest);
    if (strcmp(want_id, e->id) != 0) {
        return snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_PROTO, "id",
                         "catalog entry %zu id/digest mismatch", index);
    }
    if (e->source == FIRC_SOURCE_BUILTIN_D1) {
        const firc_d1_descriptor_t *d = e->handle;
        if (d == NULL || d->protocols != e->protocols ||
            (d->protocols != FIRC_PROTO_TCP && d->protocols != FIRC_PROTO_QUIC) ||
            (d->protocols == FIRC_PROTO_TCP && d->slot > 45) ||
            (d->protocols == FIRC_PROTO_QUIC && d->slot > 24) ||
            memcmp(d->digest, e->id_digest, 32) != 0) {
            return snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_INVAL, "d1",
                             "catalog D1 entry %zu is malformed", index);
        }
    } else {
        const firc_d2_strategy_t *s = e->handle;
        if (s == NULL) {
            return snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_INVAL, "d2",
                             "catalog D2 entry %zu has no handle", index);
        }
        char vwhy[96] = "";
        firc_err_t vr = firc_d2_strategy_verify(s, vwhy, sizeof vwhy);
        if (vr != FIRC_OK) {
            return snap_fail(err, vr == FIRC_ERR_NOMEM ? FIRC_STRATEGY_ERROR_OTHER
                                                       : FIRC_STRATEGY_ERROR_DOC_LIMIT,
                             vr, "d2", "catalog D2 entry %zu failed verification: %s", index,
                             vwhy);
        }
        if (!firc_strategy_limits_strategy_resident_ok(firc_d2_strategy_resident_bytes(s))) {
            return snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_LIMIT, "strategy",
                             "D2 entry %zu exceeds resident limit", index);
        }
        if (s->canonical == NULL || s->canonical_len == 0 ||
            !firc_d2_limits_canonical_bytes_ok(s->canonical_len) ||
            !firc_strategy_limits_serialized_ok(s->canonical_len)) {
            return snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_LIMIT, "strategy",
                             "D2 entry %zu canonical size out of range", index);
        }
        if (firc_d2_ir_wire_encoded_bytes(s->ir) == 0) {
            return snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_LIMIT, "strategy",
                             "D2 entry %zu IR size out of range", index);
        }
    }
    return FIRC_OK;
}

static bool snapshot_entry_wire_size(const firc_strategy_entry_t *e, size_t *out) {
    size_t n = 4u + 4u + 1u + FIRC_STRATEGY_ID_LEN + 32u;
    size_t u = strlen(e->unavailable_reason);
    size_t name = strlen(e->name);
    size_t desc = strlen(e->description);
    if (!sat_add(n, 2u + u, &n) || !sat_add(n, 2u + name, &n) ||
        !sat_add(n, 2u + desc, &n) || !sat_add(n, 1u, &n)) {
        return false;
    }
    for (size_t t = 0; t < e->n_tags; t++) {
        size_t tl = strlen(e->tags[t]);
        if (!sat_add(n, 2u + tl, &n)) { return false; }
    }
    if (e->source == FIRC_SOURCE_BUILTIN_D1) {
        if (!sat_add(n, 2u, &n)) { return false; }
    } else {
        const firc_d2_strategy_t *s = e->handle;
        size_t ir_len = firc_d2_ir_wire_encoded_bytes(s->ir);
        if (!sat_add(n, 4u + s->canonical_len, &n) || !sat_add(n, 4u + ir_len, &n)) {
            return false;
        }
    }
    *out = n;
    return true;
}

firc_err_t firc_strategy_snapshot_encode(const firc_strategy_catalog_t *catalog,
                                         uint8_t **out, size_t *out_len,
                                         firc_strategy_error_t *err) {
    if (err != NULL) { firc_strategy_error_clear(err); }
    if (out != NULL) { *out = NULL; }
    if (out_len != NULL) { *out_len = 0; }
    if (out == NULL || out_len == NULL || catalog == NULL) {
        return snap_fail(err, FIRC_STRATEGY_ERROR_OTHER, FIRC_ERR_INVAL, "snapshot",
                         "snapshot encode argument is null");
    }
    size_t count = firc_strategy_catalog_count(catalog);
    if (!firc_strategy_limits_entries_ok(count)) {
        return snap_fail(err, FIRC_STRATEGY_ERROR_SET_LIMIT, FIRC_ERR_LIMIT, "catalog",
                         "snapshot exceeds %u entries", (unsigned)FIRC_STRATEGY_MAX_ENTRIES);
    }
    size_t d2_count = 0;
    size_t total = FIRC_STRATEGY_SNAPSHOT_HEADER_LEN;
    for (size_t i = 0; i < count; i++) {
        const firc_strategy_entry_t *e = firc_strategy_catalog_at(catalog, i);
        firc_err_t vr = snapshot_entry_validate(e, i, err);
        if (vr != FIRC_OK) { return vr; }
        if (e->source == FIRC_SOURCE_EXTERNAL_D2) { d2_count++; }
        size_t esz = 0;
        if (!snapshot_entry_wire_size(e, &esz) || !sat_add(total, esz, &total)) {
            return snap_fail(err, FIRC_STRATEGY_ERROR_SET_LIMIT, FIRC_ERR_LIMIT, "snapshot",
                             "snapshot exceeds serialized limit");
        }
    }
    if (!firc_strategy_limits_d2_documents_ok(d2_count)) {
        return snap_fail(err, FIRC_STRATEGY_ERROR_SET_LIMIT, FIRC_ERR_LIMIT, "snapshot",
                         "snapshot exceeds %u external D2 documents",
                         (unsigned)FIRC_STRATEGY_MAX_D2_DOCUMENTS);
    }
    if (!firc_strategy_limits_d2_set_resident_ok(
            firc_strategy_catalog_d2_resident_bytes(catalog))) {
        return snap_fail(err, FIRC_STRATEGY_ERROR_SET_LIMIT, FIRC_ERR_LIMIT, "catalog",
                         "catalog D2 resident set exceeds limit");
    }
    if (!firc_strategy_limits_serialized_ok(total) || total > UINT32_MAX) {
        return snap_fail(err, FIRC_STRATEGY_ERROR_SET_LIMIT, FIRC_ERR_LIMIT, "snapshot",
                         "snapshot exceeds serialized limit");
    }
    uint8_t *buf = malloc(total);
    if (buf == NULL) {
        return snap_fail(err, FIRC_STRATEGY_ERROR_OTHER, FIRC_ERR_NOMEM, "snapshot", "%s",
                         firc_err_str(FIRC_ERR_NOMEM));
    }
    snap_writer_t w = {buf, total, 0};
    uint8_t zero_header[FIRC_STRATEGY_SNAPSHOT_HEADER_LEN] = {0};
    if (!sw_bytes(&w, zero_header, sizeof zero_header)) { goto internal_fail; }
    for (size_t i = 0; i < count; i++) {
        const firc_strategy_entry_t *e = firc_strategy_catalog_at(catalog, i);
        if (!sw_u8(&w, (uint8_t)e->source) || !sw_u8(&w, (uint8_t)e->engine) ||
            !sw_u8(&w, (uint8_t)(e->valid ? 1u : 0u)) ||
            !sw_u8(&w, (uint8_t)(e->compatible ? 1u : 0u)) ||
            !sw_u32le(&w, e->protocols) ||
            !sw_u8(&w, (uint8_t)FIRC_STRATEGY_ID_LEN) ||
            !sw_bytes(&w, e->id, FIRC_STRATEGY_ID_LEN) ||
            !sw_bytes(&w, e->id_digest, 32) ||
            !sw_u16str(&w, e->unavailable_reason) ||
            !sw_u16str(&w, e->name) || !sw_u16str(&w, e->description) ||
            !sw_u8(&w, (uint8_t)e->n_tags)) {
            goto internal_fail;
        }
        for (size_t t = 0; t < e->n_tags; t++) {
            if (!sw_u16str(&w, e->tags[t])) { goto internal_fail; }
        }
        if (e->source == FIRC_SOURCE_BUILTIN_D1) {
            const firc_d1_descriptor_t *d = e->handle;
            if (!sw_u8(&w, d->protocols) || !sw_u8(&w, d->slot)) { goto internal_fail; }
        } else {
            const firc_d2_strategy_t *s = e->handle;
            size_t ir_len = firc_d2_ir_wire_encoded_bytes(s->ir);
            if (ir_len == 0 || ir_len > UINT32_MAX || s->canonical_len > UINT32_MAX ||
                !sw_u32le(&w, (uint32_t)s->canonical_len) ||
                !sw_bytes(&w, s->canonical, s->canonical_len) ||
                !sw_u32le(&w, (uint32_t)ir_len)) {
                goto internal_fail;
            }
            if (ir_len > w.cap - w.len) { goto internal_fail; }
            size_t encoded_len = 0;
            if (firc_d2_ir_encode_into(s->ir, w.p + w.len, w.cap - w.len, &encoded_len) != FIRC_OK ||
                encoded_len != ir_len) {
                goto internal_fail;
            }
            w.len += ir_len;
        }
    }
    if (w.len != total) { goto internal_fail; }
    uint8_t body_sha[32];
    firc_sha256(buf + FIRC_STRATEGY_SNAPSHOT_HEADER_LEN,
                total - FIRC_STRATEGY_SNAPSHOT_HEADER_LEN, body_sha);
    memcpy(buf, k_snapshot_magic, sizeof k_snapshot_magic);
    wr16le(buf + 8, (uint16_t)FIRC_STRATEGY_SNAPSHOT_ABI_VERSION);
    wr16le(buf + 10, 0u);
    wr32le(buf + 12, (uint32_t)total);
    wr32le(buf + 16, (uint32_t)count);
    wr32le(buf + 20, (uint32_t)d2_count);
    memcpy(buf + 24, body_sha, sizeof body_sha);
    *out = buf;
    *out_len = total;
    return FIRC_OK;
internal_fail:
    free(buf);
    return snap_fail(err, FIRC_STRATEGY_ERROR_OTHER, FIRC_ERR_INVAL, "snapshot",
                     "catalog changed during snapshot encode");
}
