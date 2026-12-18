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

static uint16_t rd16le(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd32le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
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

/* ---- cursor and zero-allocation preflight ------------------------------ */

typedef struct snap_cursor {
    const uint8_t *p;
    size_t len;
    size_t pos;
} snap_cursor_t;

static bool cur_bytes(snap_cursor_t *c, const uint8_t **out, size_t n) {
    if (n > c->len - c->pos) { return false; }
    if (out != NULL) { *out = c->p + c->pos; }
    c->pos += n;
    return true;
}

static bool cur_u8(snap_cursor_t *c, uint8_t *out) {
    const uint8_t *p = NULL;
    if (!cur_bytes(c, &p, 1)) { return false; }
    *out = p[0];
    return true;
}

static bool cur_u16(snap_cursor_t *c, uint16_t *out) {
    const uint8_t *p = NULL;
    if (!cur_bytes(c, &p, 2)) { return false; }
    *out = rd16le(p);
    return true;
}

static bool cur_u32(snap_cursor_t *c, uint32_t *out) {
    const uint8_t *p = NULL;
    if (!cur_bytes(c, &p, 4)) { return false; }
    *out = rd32le(p);
    return true;
}

static bool slice_text_valid(const uint8_t *p, size_t n, size_t max_len, bool allow_empty) {
    if (n > max_len || (!allow_empty && n == 0)) { return false; }
    size_t i = 0;
    while (i < n) {
        uint8_t c = p[i];
        if (c < 0x80) {
            if (c < 0x20 || c == 0x7f) { return false; }
            i++;
            continue;
        }
        size_t need;
        uint8_t lo = 0x80, hi = 0xbf;
        if (c >= 0xc2 && c <= 0xdf) {
            need = 1;
        } else if (c >= 0xe0 && c <= 0xef) {
            need = 2;
            if (c == 0xe0) { lo = 0xa0; }
            if (c == 0xed) { hi = 0x9f; }
        } else if (c >= 0xf0 && c <= 0xf4) {
            need = 3;
            if (c == 0xf0) { lo = 0x90; }
            if (c == 0xf4) { hi = 0x8f; }
        } else {
            return false;
        }
        if (need >= n - i) { return false; }
        if (p[i + 1u] < lo || p[i + 1u] > hi) { return false; }
        for (size_t k = 2; k <= need; k++) {
            if (p[i + k] < 0x80 || p[i + k] > 0xbf) { return false; }
        }
        if (c == 0xc2 && p[i + 1u] >= 0x80 && p[i + 1u] <= 0x9f) { return false; }
        i += need + 1u;
    }
    return true;
}

static bool slice_u16str_valid(snap_cursor_t *c, size_t max_len, bool allow_empty,
                               const uint8_t **out, size_t *out_len) {
    uint16_t n = 0;
    const uint8_t *p = NULL;
    if (!cur_u16(c, &n) || !cur_bytes(c, &p, n)) { return false; }
    if (!slice_text_valid(p, n, max_len, allow_empty)) { return false; }
    if (out != NULL) { *out = p; }
    if (out_len != NULL) { *out_len = n; }
    return true;
}

typedef struct snap_preflight {
    size_t entries;
    size_t d2_count;
    size_t resident_bytes;
    size_t d2_resident_bytes;
} snap_preflight_t;

static firc_err_t snapshot_preflight(const uint8_t *data, size_t len, snap_preflight_t *pf,
                                     firc_strategy_error_t *err) {
    if (len < FIRC_STRATEGY_SNAPSHOT_HEADER_LEN) {
        return snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_INVAL, "snapshot",
                         "truncated snapshot header");
    }
    if (!firc_strategy_limits_serialized_ok(len)) {
        return snap_fail(err, FIRC_STRATEGY_ERROR_SET_LIMIT, FIRC_ERR_LIMIT, "snapshot",
                         "snapshot exceeds serialized limit");
    }
    if (memcmp(data, k_snapshot_magic, sizeof k_snapshot_magic) != 0) {
        return snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_INVAL, "snapshot",
                         "bad snapshot magic");
    }
    uint16_t abi = rd16le(data + 8);
    uint16_t flags = rd16le(data + 10);
    uint32_t total = rd32le(data + 12);
    uint32_t count = rd32le(data + 16);
    uint32_t d2_header = rd32le(data + 20);
    if (abi != FIRC_STRATEGY_SNAPSHOT_ABI_VERSION || flags != 0) {
        return snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_INVAL, "snapshot",
                         "unsupported snapshot ABI or flags");
    }
    if (total != len) {
        return snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_INVAL, "snapshot",
                         "snapshot length header mismatch");
    }
    if (!firc_strategy_limits_entries_ok(count) ||
        !firc_strategy_limits_d2_documents_ok(d2_header)) {
        return snap_fail(err, FIRC_STRATEGY_ERROR_SET_LIMIT, FIRC_ERR_LIMIT, "snapshot",
                         "snapshot entry count out of range");
    }
    if (d2_header > count) {
        return snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_INVAL, "snapshot",
                         "snapshot D2 count header mismatch");
    }
    uint8_t body_sha[32];
    firc_sha256(data + FIRC_STRATEGY_SNAPSHOT_HEADER_LEN,
                len - FIRC_STRATEGY_SNAPSHOT_HEADER_LEN, body_sha);
    if (memcmp(body_sha, data + 24, sizeof body_sha) != 0) {
        return snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_PROTO, "snapshot",
                         "snapshot body digest mismatch");
    }
    snap_cursor_t c = {data + FIRC_STRATEGY_SNAPSHOT_HEADER_LEN,
                       len - FIRC_STRATEGY_SNAPSHOT_HEADER_LEN, 0};
    size_t resident = sizeof(firc_snapshot_t);
    if (!sat_add(resident, (size_t)count * sizeof(firc_snapshot_entry_t), &resident)) {
        return snap_fail(err, FIRC_STRATEGY_ERROR_SET_LIMIT, FIRC_ERR_LIMIT, "snapshot",
                         "snapshot resident accounting overflow");
    }
    char prev_id[FIRC_STRATEGY_ID_BUF] = "";
    size_t seen_d2 = 0;
    size_t d2_sum = 0;
    size_t d2_set = 0;
    for (size_t i = 0; i < (size_t)count; i++) {
        const uint8_t *p = NULL;
        uint8_t source = 0, engine = 0, valid = 0, compatible = 0;
        uint32_t protocols = 0;
        uint8_t id_len = 0;
        const uint8_t *id_bytes = NULL;
        const uint8_t *digest = NULL;
        if (!cur_u8(&c, &source) || !cur_u8(&c, &engine) || !cur_u8(&c, &valid) ||
            !cur_u8(&c, &compatible) || !cur_u32(&c, &protocols)) {
            return snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_INVAL, "snapshot",
                             "truncated snapshot entry %zu", i);
        }
        if ((source != FIRC_SOURCE_BUILTIN_D1 && source != FIRC_SOURCE_EXTERNAL_D2) ||
            (engine != FIRC_ENGINE_DESYNC1 && engine != FIRC_ENGINE_DESYNC2) ||
            ((source == FIRC_SOURCE_BUILTIN_D1) != (engine == FIRC_ENGINE_DESYNC1)) ||
            valid > 1 || compatible > 1 || protocols == 0 ||
            (protocols & ~FIRC_PROTO_KNOWN_MASK) != 0) {
            return snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_INVAL, "snapshot",
                             "snapshot entry %zu header is invalid", i);
        }
        if (!cur_u8(&c, &id_len) || id_len != FIRC_STRATEGY_ID_LEN ||
            !cur_bytes(&c, &id_bytes, id_len) || !cur_bytes(&c, &digest, 32)) {
            return snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_INVAL, "snapshot",
                             "snapshot entry %zu id is truncated", i);
        }
        if (memchr(id_bytes, '\0', id_len) != NULL) {
            return snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_INVAL, "snapshot",
                             "snapshot entry %zu id contains NUL", i);
        }
        char id_str[FIRC_STRATEGY_ID_BUF];
        memcpy(id_str, id_bytes, id_len);
        id_str[id_len] = '\0';
        bool digest_zero = true;
        for (size_t k = 0; k < 32; k++) {
            if (digest[k] != 0) { digest_zero = false; }
        }
        if (digest_zero) {
            return snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_PROTO, "id",
                             "snapshot entry %zu has empty digest", i);
        }
        char want_id[FIRC_STRATEGY_ID_BUF];
        format_id(want_id, source == FIRC_SOURCE_BUILTIN_D1 ? FIRC_STRATEGY_ID_PREFIX_D1
                                                            : FIRC_STRATEGY_ID_PREFIX_D2,
                  digest);
        if (strcmp(want_id, id_str) != 0) {
            return snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_PROTO, "id",
                             "snapshot entry %zu id/digest mismatch", i);
        }
        if (i > 0 && strcmp(prev_id, id_str) >= 0) {
            return snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_INVAL, "snapshot",
                             "snapshot entries are not strictly sorted by id");
        }
        memcpy(prev_id, id_str, sizeof prev_id);

        uint16_t ulen = 0;
        if (!cur_u16(&c, &ulen) || !cur_bytes(&c, &p, ulen) || ulen > FIRC_STRATEGY_UNAVAILABLE_MAX ||
            !slice_text_valid(p, ulen, FIRC_STRATEGY_UNAVAILABLE_MAX, true)) {
            return snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_INVAL, "snapshot",
                             "snapshot entry %zu unavailable reason invalid", i);
        }
        const uint8_t *name_p = NULL;
        size_t name_len = 0;
        if (!slice_u16str_valid(&c, FIRC_STRATEGY_NAME_MAX, false, &name_p, &name_len)) {
            return snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_INVAL, "snapshot",
                             "snapshot entry %zu name invalid", i);
        }
        (void)name_p;
        const uint8_t *desc_p = NULL;
        size_t desc_len = 0;
        if (!slice_u16str_valid(&c, FIRC_STRATEGY_DESCRIPTION_MAX, true, &desc_p, &desc_len)) {
            return snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_INVAL, "snapshot",
                             "snapshot entry %zu description invalid", i);
        }
        (void)desc_p;
        uint8_t n_tags = 0;
        if (!cur_u8(&c, &n_tags) || !firc_d2_limits_tags_ok(n_tags)) {
            return snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_INVAL, "snapshot",
                             "snapshot entry %zu tag count invalid", i);
        }
        const uint8_t *tag_p[FIRC_STRATEGY_TAGS_MAX];
        size_t tag_len[FIRC_STRATEGY_TAGS_MAX];
        for (size_t t = 0; t < n_tags; t++) {
            if (!slice_u16str_valid(&c, FIRC_STRATEGY_TAG_MAX, false, &tag_p[t], &tag_len[t])) {
                return snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_INVAL, "snapshot",
                                 "snapshot entry %zu tag invalid", i);
            }
            for (size_t j = 0; j < t; j++) {
                if (tag_len[j] == tag_len[t] &&
                    memcmp(tag_p[j], tag_p[t], tag_len[t]) == 0) {
                    return snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_INVAL, "metadata",
                                     "snapshot entry %zu metadata invalid", i);
                }
            }
        }
        size_t meta_alloc = name_len + 1u + desc_len + 1u;
        if (n_tags > 0) {
            if (!sat_add(meta_alloc, (size_t)n_tags * sizeof(char *), &meta_alloc)) {
                return snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_LIMIT, "snapshot",
                                 "snapshot entry %zu metadata size overflow", i);
            }
            for (size_t t = 0; t < n_tags; t++) {
                if (!sat_add(meta_alloc, tag_len[t] + 1u, &meta_alloc)) {
                    return snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_LIMIT, "snapshot",
                                     "snapshot entry %zu metadata size overflow", i);
                }
            }
        }
        if (source == FIRC_SOURCE_BUILTIN_D1) {
            if (engine != FIRC_ENGINE_DESYNC1 ||
                (protocols != FIRC_PROTO_TCP && protocols != FIRC_PROTO_QUIC)) {
                return snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_INVAL, "snapshot",
                                 "snapshot D1 entry %zu is invalid", i);
            }
            uint8_t d_proto = 0, d_slot = 0;
            if (!cur_u8(&c, &d_proto) || !cur_u8(&c, &d_slot) || d_proto != protocols ||
                (d_proto == FIRC_PROTO_TCP && d_slot > 45) ||
                (d_proto == FIRC_PROTO_QUIC && d_slot > 24)) {
                return snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_INVAL, "snapshot",
                                 "snapshot D1 handle %zu is invalid", i);
            }
            bool known = false;
            for (size_t di = 0; di < firc_d1_builtin_count(); di++) {
                const firc_d1_descriptor_t *kd = firc_d1_builtin_at(di);
                if (kd != NULL && kd->protocols == d_proto && kd->slot == d_slot &&
                    memcmp(kd->digest, digest, 32) == 0) {
                    known = true;
                    break;
                }
            }
            if (!known) {
                return snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_PROTO, "d1",
                                 "snapshot D1 entry %zu is not a built-in descriptor", i);
            }
            if (!sat_add(resident, meta_alloc, &resident)) {
                return snap_fail(err, FIRC_STRATEGY_ERROR_SET_LIMIT, FIRC_ERR_LIMIT, "snapshot",
                                 "snapshot resident accounting overflow");
            }
        } else {
            if (seen_d2 >= FIRC_STRATEGY_MAX_D2_DOCUMENTS) {
                return snap_fail(err, FIRC_STRATEGY_ERROR_SET_LIMIT, FIRC_ERR_LIMIT, "snapshot",
                                 "snapshot exceeds %u external D2 documents",
                                 (unsigned)FIRC_STRATEGY_MAX_D2_DOCUMENTS);
            }
            seen_d2++;
            if (engine != FIRC_ENGINE_DESYNC2 || protocols != FIRC_PROTO_TCP) {
                return snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_INVAL, "snapshot",
                                 "snapshot D2 entry %zu is invalid", i);
            }
            uint32_t canonical_len = 0;
            const uint8_t *canon = NULL;
            if (!cur_u32(&c, &canonical_len)) {
                return snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_INVAL, "snapshot",
                                 "snapshot entry %zu canonical length is truncated", i);
            }
            if (canonical_len == 0 || !firc_d2_limits_canonical_bytes_ok(canonical_len) ||
                !firc_strategy_limits_serialized_ok(canonical_len)) {
                return snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_LIMIT, "strategy",
                                 "snapshot entry %zu canonical is over limit", i);
            }
            if (!cur_bytes(&c, &canon, canonical_len)) {
                return snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_INVAL, "snapshot",
                                 "snapshot entry %zu canonical is truncated", i);
            }
            uint8_t canon_sha[32];
            firc_sha256(canon, canonical_len, canon_sha);
            if (memcmp(canon_sha, digest, 32) != 0) {
                return snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_PROTO, "strategy",
                                 "snapshot entry %zu canonical digest mismatch", i);
            }
            uint32_t ir_len = 0;
            const uint8_t *ir_bytes = NULL;
            if (!cur_u32(&c, &ir_len)) {
                return snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_INVAL, "snapshot",
                                 "snapshot entry %zu IR length is truncated", i);
            }
            if (ir_len < FIRC_D2_IR_HEADER_LEN || !firc_d2_limits_ir_wire_bytes_ok(ir_len) ||
                !firc_strategy_limits_serialized_ok(ir_len)) {
                return snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_LIMIT, "strategy",
                                 "snapshot entry %zu IR size is invalid", i);
            }
            if (!cur_bytes(&c, &ir_bytes, ir_len)) {
                return snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_INVAL, "snapshot",
                                 "snapshot entry %zu IR is truncated", i);
            }
            size_t ir_resident = 0;
            char iwhy[FIRC_STRATEGY_ERR_WHY_MAX] = "";
            firc_err_t ir_err = firc_d2_ir_inspect_wire(ir_bytes, ir_len, &ir_resident, iwhy,
                                                        sizeof iwhy);
            if (ir_err != FIRC_OK) {
                return snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, ir_err, "strategy",
                                 "snapshot entry %zu IR is invalid: %s", i, iwhy);
            }
            if (rd32le(ir_bytes + 16) != protocols ||
                memcmp(ir_bytes + 28, digest, 32) != 0) {
                return snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_PROTO, "strategy",
                                 "snapshot entry %zu IR identity/protocol mismatch", i);
            }
            size_t entry_accounted =
                firc_d2_strategy_accounted_bytes(meta_alloc, canonical_len, ir_resident);
            if (!firc_strategy_limits_strategy_resident_ok(entry_accounted)) {
                return snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_LIMIT, "strategy",
                                 "snapshot entry %zu exceeds %zu resident bytes", i,
                                 FIRC_D2_STRATEGY_RESIDENT_MAX_BYTES);
            }
            if (!sat_add(d2_sum, entry_accounted, &d2_sum)) {
                return snap_fail(err, FIRC_STRATEGY_ERROR_SET_LIMIT, FIRC_ERR_LIMIT, "catalog",
                                 "snapshot D2 resident set exceeds %zu bytes",
                                 FIRC_D2_SET_RESIDENT_MAX_BYTES);
            }
            d2_set = firc_d2_set_accounted_bytes(seen_d2, d2_sum);
            if (!firc_strategy_limits_d2_set_resident_ok(d2_set)) {
                return snap_fail(err, FIRC_STRATEGY_ERROR_SET_LIMIT, FIRC_ERR_LIMIT, "catalog",
                                 "snapshot D2 resident set exceeds %zu bytes",
                                 FIRC_D2_SET_RESIDENT_MAX_BYTES);
            }
            if (!sat_add(resident, meta_alloc, &resident) ||
                !sat_add(resident, canonical_len, &resident) ||
                !sat_add(resident, ir_resident, &resident)) {
                return snap_fail(err, FIRC_STRATEGY_ERROR_SET_LIMIT, FIRC_ERR_LIMIT, "snapshot",
                                 "snapshot resident accounting overflow");
            }
        }
    }
    if (c.pos != c.len) {
        return snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_INVAL, "snapshot",
                         "trailing bytes after snapshot entries");
    }
    if (seen_d2 != (size_t)d2_header) {
        return snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_INVAL, "snapshot",
                         "snapshot D2 count header mismatch");
    }
    pf->entries = count;
    pf->d2_count = seen_d2;
    pf->resident_bytes = resident;
    pf->d2_resident_bytes = d2_set;
    return FIRC_OK;
}

firc_err_t firc_strategy_snapshot_estimate(const uint8_t *data, size_t len,
                                           firc_snapshot_reserve_t *out,
                                           firc_strategy_error_t *err) {
    if (err != NULL) { firc_strategy_error_clear(err); }
    if (out == NULL) {
        return snap_fail(err, FIRC_STRATEGY_ERROR_OTHER, FIRC_ERR_INVAL, "snapshot",
                         "snapshot estimate output is null");
    }
    memset(out, 0, sizeof *out);
    if (data == NULL) {
        return snap_fail(err, FIRC_STRATEGY_ERROR_OTHER, FIRC_ERR_INVAL, "snapshot",
                         "snapshot decode argument is null");
    }
    snap_preflight_t pf;
    firc_err_t r = snapshot_preflight(data, len, &pf, err);
    if (r != FIRC_OK) { return r; }
    out->resident_bytes = pf.resident_bytes;
    out->d2_resident_bytes = pf.d2_resident_bytes;
    out->entries = pf.entries;
    out->d2_documents = pf.d2_count;
    out->serialized_bytes = len;
    return FIRC_OK;
}

/* ---- decode (allocate only returned objects after preflight) ----------- */

static firc_err_t read_text(snap_cursor_t *c, size_t max_len, bool allow_empty, char **out,
                            firc_strategy_error_t *err) {
    uint16_t n = 0;
    const uint8_t *p = NULL;
    if (!cur_u16(c, &n)) {
        return snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_INVAL, "snapshot",
                         "truncated snapshot string");
    }
    if ((size_t)n > max_len || (!allow_empty && n == 0) ||
        !cur_bytes(c, &p, n) || !slice_text_valid(p, n, max_len, allow_empty)) {
        return snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_INVAL, "snapshot",
                         "snapshot string length or text out of range");
    }
    char *s = malloc((size_t)n + 1u);
    if (s == NULL) {
        return snap_fail(err, FIRC_STRATEGY_ERROR_OTHER, FIRC_ERR_NOMEM, "snapshot",
                         "out of memory");
    }
    memcpy(s, p, n);
    s[n] = '\0';
    *out = s;
    return FIRC_OK;
}

void firc_snapshot_free(firc_snapshot_t *snapshot) {
    if (snapshot == NULL) { return; }
    if (snapshot->entries != NULL) {
        for (size_t i = 0; i < snapshot->count; i++) {
            firc_snapshot_entry_t *e = &snapshot->entries[i];
            free(e->name);
            free(e->description);
            if (e->tags != NULL) {
                for (size_t t = 0; t < e->n_tags; t++) { free(e->tags[t]); }
                free(e->tags);
            }
            free(e->canonical);
            firc_d2_ir_free(e->ir);
        }
        free(snapshot->entries);
    }
    memset(snapshot, 0, sizeof *snapshot);
}

size_t firc_snapshot_resident_bytes(const firc_snapshot_t *snapshot) {
    if (snapshot == NULL) { return 0u; }
    size_t total = sizeof(firc_snapshot_t);
    if (!sat_add(total, snapshot->count * sizeof(firc_snapshot_entry_t), &total)) {
        return SIZE_MAX;
    }
    for (size_t i = 0; i < snapshot->count; i++) {
        const firc_snapshot_entry_t *e = &snapshot->entries[i];
        size_t meta = firc_d2_metadata_alloc_bytes(e->name, e->description, e->tags, e->n_tags);
        if (!sat_add(total, meta, &total)) { return SIZE_MAX; }
        if (e->source == FIRC_SOURCE_EXTERNAL_D2) {
            if (!sat_add(total, e->canonical_len, &total) ||
                !sat_add(total, firc_d2_ir_resident_bytes(e->ir), &total)) {
                return SIZE_MAX;
            }
        }
    }
    return total;
}

size_t firc_snapshot_d2_resident_bytes(const firc_snapshot_t *snapshot) {
    if (snapshot == NULL) { return 0u; }
    size_t d2_count = 0;
    size_t sum = 0;
    for (size_t i = 0; i < snapshot->count; i++) {
        const firc_snapshot_entry_t *e = &snapshot->entries[i];
        if (e->source != FIRC_SOURCE_EXTERNAL_D2) { continue; }
        d2_count++;
        size_t meta = firc_d2_metadata_alloc_bytes(e->name, e->description, e->tags, e->n_tags);
        size_t entry = firc_d2_strategy_accounted_bytes(meta, e->canonical_len,
                                                        firc_d2_ir_resident_bytes(e->ir));
        sum = sat_add(sum, entry, &sum) ? sum : SIZE_MAX;
    }
    return firc_d2_set_accounted_bytes(d2_count, sum);
}

firc_err_t firc_strategy_snapshot_decode(const uint8_t *data, size_t len,
                                         firc_snapshot_t *out,
                                         firc_strategy_error_t *err) {
    if (err != NULL) { firc_strategy_error_clear(err); }
    if (out == NULL) {
        return snap_fail(err, FIRC_STRATEGY_ERROR_OTHER, FIRC_ERR_INVAL, "snapshot",
                         "snapshot decode output is null");
    }
    memset(out, 0, sizeof *out);
    if (data == NULL) {
        return snap_fail(err, FIRC_STRATEGY_ERROR_OTHER, FIRC_ERR_INVAL, "snapshot",
                         "snapshot decode argument is null");
    }
    snap_preflight_t pf;
    firc_err_t err_r = snapshot_preflight(data, len, &pf, err);
    if (err_r != FIRC_OK) { return err_r; }
    size_t count = pf.entries;
    out->abi_version = (uint16_t)FIRC_STRATEGY_SNAPSHOT_ABI_VERSION;
    out->count = count;
    if (count > 0) {
        out->entries = calloc(count, sizeof *out->entries);
        if (out->entries == NULL) {
            memset(out, 0, sizeof *out);
            return snap_fail(err, FIRC_STRATEGY_ERROR_OTHER, FIRC_ERR_NOMEM, "snapshot",
                             "out of memory");
        }
    }
    snap_cursor_t c = {data + FIRC_STRATEGY_SNAPSHOT_HEADER_LEN,
                       len - FIRC_STRATEGY_SNAPSHOT_HEADER_LEN, 0};
    size_t seen_d2 = 0;
    firc_err_t errc = FIRC_OK;
    for (size_t i = 0; i < count; i++) {
        firc_snapshot_entry_t *e = &out->entries[i];
        uint8_t source = 0, engine = 0, valid = 0, compatible = 0;
        if (!cur_u8(&c, &source) || !cur_u8(&c, &engine) || !cur_u8(&c, &valid) ||
            !cur_u8(&c, &compatible) || !cur_u32(&c, &e->protocols)) {
            errc = snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_INVAL, "snapshot",
                             "truncated snapshot entry %zu", i);
            goto fail;
        }
        e->source = (firc_strategy_source_t)source;
        e->engine = (firc_strategy_engine_t)engine;
        e->valid = valid != 0;
        e->compatible = compatible != 0;
        uint8_t id_len = 0;
        const uint8_t *id_bytes = NULL;
        const uint8_t *digest = NULL;
        if (!cur_u8(&c, &id_len) || id_len != FIRC_STRATEGY_ID_LEN ||
            !cur_bytes(&c, &id_bytes, id_len) || !cur_bytes(&c, &digest, 32)) {
            errc = snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_INVAL, "snapshot",
                             "snapshot entry %zu id is truncated", i);
            goto fail;
        }
        memcpy(e->id, id_bytes, id_len);
        e->id[id_len] = '\0';
        memcpy(e->id_digest, digest, 32);
        uint16_t ulen = 0;
        const uint8_t *up = NULL;
        if (!cur_u16(&c, &ulen) || !cur_bytes(&c, &up, ulen) || ulen > FIRC_STRATEGY_UNAVAILABLE_MAX) {
            errc = snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_INVAL, "snapshot",
                             "snapshot entry %zu unavailable reason cut", i);
            goto fail;
        }
        memcpy(e->unavailable_reason, up, ulen);
        e->unavailable_reason[ulen] = '\0';
        errc = read_text(&c, FIRC_STRATEGY_NAME_MAX, false, &e->name, err);
        if (errc != FIRC_OK) { goto fail; }
        errc = read_text(&c, FIRC_STRATEGY_DESCRIPTION_MAX, true, &e->description, err);
        if (errc != FIRC_OK) { goto fail; }
        uint8_t n_tags = 0;
        if (!cur_u8(&c, &n_tags) || !firc_d2_limits_tags_ok(n_tags)) {
            errc = snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_INVAL, "snapshot",
                             "snapshot entry %zu tag count invalid", i);
            goto fail;
        }
        if (n_tags > 0) {
            e->tags = calloc(n_tags, sizeof(char *));
            if (e->tags == NULL) {
                errc = snap_fail(err, FIRC_STRATEGY_ERROR_OTHER, FIRC_ERR_NOMEM, "snapshot",
                                 "out of memory");
                goto fail;
            }
        }
        for (size_t t = 0; t < n_tags; t++) {
            errc = read_text(&c, FIRC_STRATEGY_TAG_MAX, false, &e->tags[t], err);
            if (errc != FIRC_OK) { goto fail; }
            e->n_tags = t + 1;
        }
        if (!firc_strategy_metadata_valid(e->name, e->description, (char *const *)e->tags,
                                          e->n_tags)) {
            errc = snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_INVAL, "metadata",
                             "snapshot entry %zu metadata invalid", i);
            goto fail;
        }
        if (e->source == FIRC_SOURCE_BUILTIN_D1) {
            uint8_t d_proto = 0, d_slot = 0;
            if (!cur_u8(&c, &d_proto) || !cur_u8(&c, &d_slot)) {
                errc = snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_INVAL, "snapshot",
                                 "snapshot D1 handle %zu is invalid", i);
                goto fail;
            }
            e->d1.protocols = d_proto;
            e->d1.slot = d_slot;
            memcpy(e->d1.digest, e->id_digest, 32);
        } else {
            seen_d2++;
            uint32_t canonical_len = 0;
            const uint8_t *canon = NULL;
            if (!cur_u32(&c, &canonical_len) ||
                canonical_len == 0 || !firc_d2_limits_canonical_bytes_ok(canonical_len) ||
                !cur_bytes(&c, &canon, canonical_len)) {
                errc = snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_LIMIT, "strategy",
                                 "snapshot entry %zu canonical is invalid", i);
                goto fail;
            }
            e->canonical = malloc(canonical_len);
            if (e->canonical == NULL) {
                errc = snap_fail(err, FIRC_STRATEGY_ERROR_OTHER, FIRC_ERR_NOMEM, "snapshot",
                                 "out of memory");
                goto fail;
            }
            memcpy(e->canonical, canon, canonical_len);
            e->canonical_len = canonical_len;
            uint32_t ir_len = 0;
            const uint8_t *ir_bytes = NULL;
            if (!cur_u32(&c, &ir_len)) {
                errc = snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_INVAL, "snapshot",
                                 "snapshot entry %zu IR length is truncated", i);
                goto fail;
            }
            if (ir_len < FIRC_D2_IR_HEADER_LEN || !firc_d2_limits_ir_wire_bytes_ok(ir_len) ||
                !cur_bytes(&c, &ir_bytes, ir_len)) {
                errc = snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_INVAL, "snapshot",
                                 "snapshot entry %zu IR is truncated", i);
                goto fail;
            }
            char iwhy[FIRC_STRATEGY_ERR_WHY_MAX] = "";
            firc_err_t ir_err = firc_d2_ir_decode(ir_bytes, ir_len, &e->ir, iwhy, sizeof iwhy);
            if (ir_err != FIRC_OK) {
                errc = snap_fail(err,
                                 ir_err == FIRC_ERR_NOMEM ? FIRC_STRATEGY_ERROR_OTHER
                                                          : FIRC_STRATEGY_ERROR_DOC_LIMIT,
                                 ir_err, "strategy", "snapshot entry %zu IR is invalid: %s", i,
                                 iwhy);
                goto fail;
            }
            if (memcmp(e->ir->id_digest, e->id_digest, 32) != 0 ||
                e->ir->protocols != e->protocols) {
                errc = snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_PROTO, "strategy",
                                 "snapshot entry %zu IR identity/protocol mismatch", i);
                goto fail;
            }
            uint8_t canon_digest[32];
            firc_err_t cr = firc_d2_ir_canonical_check(e->ir, e->canonical, e->canonical_len,
                                                       canon_digest);
            if (cr != FIRC_OK || memcmp(canon_digest, e->id_digest, 32) != 0) {
                errc = snap_fail(err, cr == FIRC_ERR_NOMEM ? FIRC_STRATEGY_ERROR_OTHER
                                                           : FIRC_STRATEGY_ERROR_DOC_LIMIT,
                                 cr == FIRC_ERR_NOMEM ? FIRC_ERR_NOMEM : FIRC_ERR_PROTO,
                                 "strategy", "snapshot entry %zu canonical bytes do not match IR",
                                 i);
                goto fail;
            }
        }
    }
    if (c.pos != c.len || seen_d2 != pf.d2_count) {
        errc = snap_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, FIRC_ERR_INVAL, "snapshot",
                         "snapshot entry count mismatch");
        goto fail;
    }
    return FIRC_OK;
fail:
    firc_snapshot_free(out);
    return errc;
}
