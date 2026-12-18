#include "firc/strategy_snapshot.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "firc/bytebuf.h"
#include "firc/hash.h"
#include "firc/utf8.h"
#include "internal.h"

static firc_err_t snap_fail(firc_err_t err, char *why, size_t cap, const char *fmt, ...)
    __attribute__((format(printf, 4, 5)));

static firc_err_t snap_fail(firc_err_t err, char *why, size_t cap, const char *fmt, ...) {
    if (why != NULL && cap > 0) {
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(why, cap, fmt, ap);
        va_end(ap);
    }
    return err;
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

static firc_err_t bb_u8(firc_bytebuf_t *b, uint8_t v) {
    return firc_bytebuf_append_byte(b, v);
}

static firc_err_t bb_u16le(firc_bytebuf_t *b, uint16_t v) {
    uint8_t d[2] = {(uint8_t)v, (uint8_t)(v >> 8)};
    return firc_bytebuf_append(b, d, sizeof d);
}

static firc_err_t bb_u32le(firc_bytebuf_t *b, uint32_t v) {
    uint8_t d[4] = {(uint8_t)v, (uint8_t)(v >> 8), (uint8_t)(v >> 16), (uint8_t)(v >> 24)};
    return firc_bytebuf_append(b, d, sizeof d);
}

static firc_err_t bb_u16str(firc_bytebuf_t *b, const char *s) {
    size_t n = strlen(s);
    if (n > 0xffffu) { return FIRC_ERR_LIMIT; }
    firc_err_t err = bb_u16le(b, (uint16_t)n);
    if (err != FIRC_OK) { return err; }
    return firc_bytebuf_append(b, s, n);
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

static size_t metadata_allocated_bytes(const char *name, const char *description,
                                       char *const *tags, size_t n_tags) {
    size_t n = 0;
    if (name != NULL) { n += strlen(name) + 1u; }
    if (description != NULL) { n += strlen(description) + 1u; }
    if (tags != NULL && n_tags > 0) {
        n += n_tags * sizeof(char *);
        for (size_t i = 0; i < n_tags; i++) {
            if (tags[i] != NULL) { n += strlen(tags[i]) + 1u; }
        }
    }
    return n;
}

static size_t snapshot_d2_payload_bytes(const firc_snapshot_entry_t *e) {
    size_t total = metadata_allocated_bytes(e->name, e->description, e->tags, e->n_tags);
    if (e->canonical != NULL) { total += e->canonical_len; }
    if (e->ir != NULL) { total += firc_d2_ir_resident_bytes(e->ir); }
    return total;
}

static size_t snapshot_entry_allocated_bytes(const firc_snapshot_entry_t *e) {
    size_t total = sizeof *e;
    if (e->source == FIRC_SOURCE_EXTERNAL_D2) {
        total += snapshot_d2_payload_bytes(e);
    } else {
        total += metadata_allocated_bytes(e->name, e->description, e->tags, e->n_tags);
    }
    return total;
}

size_t firc_snapshot_d2_resident_bytes(const firc_snapshot_t *snapshot) {
    if (snapshot == NULL) { return 0; }
    size_t total = 0;
    for (size_t i = 0; i < snapshot->count; i++) {
        if (snapshot->entries[i].source == FIRC_SOURCE_EXTERNAL_D2) {
            total += snapshot_entry_allocated_bytes(&snapshot->entries[i]);
        }
    }
    return total;
}

size_t firc_snapshot_resident_bytes(const firc_snapshot_t *snapshot) {
    if (snapshot == NULL) { return 0; }
    size_t total = 0;
    for (size_t i = 0; i < snapshot->count; i++) {
        total += snapshot_entry_allocated_bytes(&snapshot->entries[i]);
    }
    return total;
}

firc_err_t firc_strategy_snapshot_encode(const firc_strategy_catalog_t *catalog,
                                         uint8_t **out, size_t *out_len,
                                         char *why, size_t why_cap) {
    if (out == NULL || out_len == NULL || catalog == NULL) {
        return snap_fail(FIRC_ERR_INVAL, why, why_cap, "snapshot encode argument is null");
    }
    *out = NULL;
    *out_len = 0;
    size_t count = firc_strategy_catalog_count(catalog);
    if (!firc_strategy_limits_entries_ok(count)) {
        return snap_fail(FIRC_ERR_LIMIT, why, why_cap, "snapshot exceeds %u entries",
                         (unsigned)FIRC_STRATEGY_MAX_ENTRIES);
    }
    size_t d2_count = 0;
    for (size_t i = 0; i < count; i++) {
        const firc_strategy_entry_t *e = firc_strategy_catalog_at(catalog, i);
        if (e == NULL) { return snap_fail(FIRC_ERR_INVAL, why, why_cap, "missing catalog entry"); }
        if (e->source == FIRC_SOURCE_EXTERNAL_D2) { d2_count++; }
    }
    if (!firc_strategy_limits_d2_documents_ok(d2_count)) {
        return snap_fail(FIRC_ERR_LIMIT, why, why_cap, "snapshot exceeds %u external D2 documents",
                         (unsigned)FIRC_STRATEGY_MAX_D2_DOCUMENTS);
    }
    if (!firc_strategy_limits_d2_set_resident_ok(firc_strategy_catalog_d2_resident_bytes(catalog))) {
        return snap_fail(FIRC_ERR_LIMIT, why, why_cap, "catalog D2 resident set exceeds limit");
    }
    firc_bytebuf_t b;
    firc_bytebuf_init_bounded(&b, FIRC_STRATEGY_SERIALIZED_MAX_BYTES);
    uint8_t zero_header[FIRC_STRATEGY_SNAPSHOT_HEADER_LEN] = {0};
    firc_err_t err = firc_bytebuf_append(&b, zero_header, sizeof zero_header);
    if (err != FIRC_OK) { goto fail; }
#define SNAP_APPEND(expr)                    \
    do {                                     \
        err = (expr);                        \
        if (err != FIRC_OK) { goto fail; }   \
    } while (0)
    for (size_t i = 0; i < count; i++) {
        const firc_strategy_entry_t *e = firc_strategy_catalog_at(catalog, i);
        if ((e->source != FIRC_SOURCE_BUILTIN_D1 && e->source != FIRC_SOURCE_EXTERNAL_D2) ||
            (e->engine != FIRC_ENGINE_DESYNC1 && e->engine != FIRC_ENGINE_DESYNC2) ||
            ((e->source == FIRC_SOURCE_BUILTIN_D1) != (e->engine == FIRC_ENGINE_DESYNC1)) ||
            (e->protocols == 0 || (e->protocols & ~FIRC_PROTO_KNOWN_MASK) != 0) ||
            strlen(e->id) != FIRC_STRATEGY_ID_LEN ||
            !firc_strategy_metadata_valid(e->name, e->description, e->tags, e->n_tags) ||
            !firc_strategy_text_valid(e->unavailable_reason, FIRC_STRATEGY_UNAVAILABLE_MAX, true)) {
            err = snap_fail(FIRC_ERR_INVAL, why, why_cap, "catalog entry %zu is malformed", i);
            goto fail;
        }
        char want_id[FIRC_STRATEGY_ID_BUF];
        format_id(want_id, e->source == FIRC_SOURCE_BUILTIN_D1 ? FIRC_STRATEGY_ID_PREFIX_D1
                                                               : FIRC_STRATEGY_ID_PREFIX_D2,
                  e->id_digest);
        if (strcmp(want_id, e->id) != 0) {
            err = snap_fail(FIRC_ERR_PROTO, why, why_cap, "catalog entry %zu id/digest mismatch", i);
            goto fail;
        }
        if (e->source == FIRC_SOURCE_BUILTIN_D1) {
            const firc_d1_descriptor_t *d = e->handle;
            if (d == NULL || d->protocols != e->protocols ||
                (d->protocols != FIRC_PROTO_TCP && d->protocols != FIRC_PROTO_QUIC) ||
                (d->protocols == FIRC_PROTO_TCP && d->slot > 45) ||
                (d->protocols == FIRC_PROTO_QUIC && d->slot > 24) ||
                memcmp(d->digest, e->id_digest, 32) != 0) {
                err = snap_fail(FIRC_ERR_INVAL, why, why_cap, "catalog D1 entry %zu is malformed", i);
                goto fail;
            }
        } else {
            const firc_d2_strategy_t *s = e->handle;
            if (s == NULL) {
                err = snap_fail(FIRC_ERR_INVAL, why, why_cap, "catalog D2 entry %zu has no handle", i);
                goto fail;
            }
            char vwhy[96] = "";
            err = firc_d2_strategy_verify(s, vwhy, sizeof vwhy);
            if (err != FIRC_OK) {
                err = snap_fail(err, why, why_cap, "catalog D2 entry %zu failed verification: %s", i,
                                vwhy);
                goto fail;
            }
        }
        SNAP_APPEND(bb_u8(&b, (uint8_t)e->source));
        SNAP_APPEND(bb_u8(&b, (uint8_t)e->engine));
        SNAP_APPEND(bb_u8(&b, (uint8_t)(e->valid ? 1u : 0u)));
        SNAP_APPEND(bb_u8(&b, (uint8_t)(e->compatible ? 1u : 0u)));
        SNAP_APPEND(bb_u32le(&b, e->protocols));
        SNAP_APPEND(bb_u8(&b, (uint8_t)FIRC_STRATEGY_ID_LEN));
        SNAP_APPEND(firc_bytebuf_append(&b, e->id, FIRC_STRATEGY_ID_LEN));
        SNAP_APPEND(firc_bytebuf_append(&b, e->id_digest, 32));
        SNAP_APPEND(bb_u16str(&b, e->unavailable_reason));
        SNAP_APPEND(bb_u16str(&b, e->name));
        SNAP_APPEND(bb_u16str(&b, e->description));
        SNAP_APPEND(bb_u8(&b, (uint8_t)e->n_tags));
        for (size_t t = 0; t < e->n_tags; t++) { SNAP_APPEND(bb_u16str(&b, e->tags[t])); }
        if (e->source == FIRC_SOURCE_BUILTIN_D1) {
            const firc_d1_descriptor_t *d = e->handle;
            SNAP_APPEND(bb_u8(&b, d->protocols));
            SNAP_APPEND(bb_u8(&b, d->slot));
        } else {
            const firc_d2_strategy_t *s = e->handle;
            if (s->canonical == NULL || s->canonical_len == 0 ||
                !firc_strategy_limits_serialized_ok(s->canonical_len)) {
                err = snap_fail(FIRC_ERR_LIMIT, why, why_cap, "D2 entry %zu canonical size out of range",
                                i);
                goto fail;
            }
            uint8_t *ir_wire = NULL;
            size_t ir_len = 0;
            err = firc_d2_ir_encode(s->ir, &ir_wire, &ir_len);
            if (err != FIRC_OK) { goto fail; }
            if (!firc_strategy_limits_serialized_ok(ir_len)) {
                free(ir_wire);
                err = snap_fail(FIRC_ERR_LIMIT, why, why_cap, "D2 entry %zu IR size out of range", i);
                goto fail;
            }
            err = bb_u32le(&b, (uint32_t)s->canonical_len);
            if (err == FIRC_OK) { err = firc_bytebuf_append(&b, s->canonical, s->canonical_len); }
            if (err == FIRC_OK) { err = bb_u32le(&b, (uint32_t)ir_len); }
            if (err == FIRC_OK) { err = firc_bytebuf_append(&b, ir_wire, ir_len); }
            free(ir_wire);
            if (err != FIRC_OK) { goto fail; }
        }
    }
#undef SNAP_APPEND
    if (!firc_strategy_limits_serialized_ok(b.len)) {
        err = snap_fail(FIRC_ERR_LIMIT, why, why_cap, "snapshot exceeds serialized limit");
        goto fail;
    }
    uint8_t body_sha[32];
    firc_sha256(b.data + FIRC_STRATEGY_SNAPSHOT_HEADER_LEN,
                b.len - FIRC_STRATEGY_SNAPSHOT_HEADER_LEN, body_sha);
    memcpy(b.data, FIRC_STRATEGY_SNAPSHOT_MAGIC, FIRC_STRATEGY_SNAPSHOT_MAGIC_LEN);
    wr16le(b.data + 8, (uint16_t)FIRC_STRATEGY_SNAPSHOT_ABI_VERSION);
    wr16le(b.data + 10, 0u);
    wr32le(b.data + 12, (uint32_t)b.len);
    wr32le(b.data + 16, (uint32_t)count);
    wr32le(b.data + 20, (uint32_t)d2_count);
    memcpy(b.data + 24, body_sha, sizeof body_sha);
    uint8_t *exact = malloc(b.len);
    if (exact == NULL) {
        err = snap_fail(FIRC_ERR_NOMEM, why, why_cap, "%s", firc_err_str(FIRC_ERR_NOMEM));
        goto fail;
    }
    memcpy(exact, b.data, b.len);
    *out = exact;
    *out_len = b.len;
    firc_bytebuf_free(&b);
    return FIRC_OK;
fail:
    firc_bytebuf_free(&b);
    return err;
}

typedef struct snap_cursor {
    const uint8_t *p;
    size_t len;
    size_t pos;
} snap_cursor_t;

static bool cur_bytes(snap_cursor_t *c, const uint8_t **out, size_t n) {
    if (n > c->len - c->pos) { return false; }
    *out = c->p + c->pos;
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
    *out = (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
    return true;
}

static bool cur_u32(snap_cursor_t *c, uint32_t *out) {
    const uint8_t *p = NULL;
    if (!cur_bytes(c, &p, 4)) { return false; }
    *out = (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
    return true;
}

static uint16_t rd16le(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd32le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static firc_err_t read_text(snap_cursor_t *c, size_t max_len, bool allow_empty, char **out,
                            char *why, size_t why_cap) {
    uint16_t n = 0;
    const uint8_t *p = NULL;
    if (!cur_u16(c, &n)) { return snap_fail(FIRC_ERR_INVAL, why, why_cap, "truncated snapshot string"); }
    if ((size_t)n > max_len || (!allow_empty && n == 0)) {
        return snap_fail(FIRC_ERR_INVAL, why, why_cap, "snapshot string length out of range");
    }
    if (!cur_bytes(c, &p, n)) { return snap_fail(FIRC_ERR_INVAL, why, why_cap, "truncated snapshot string"); }
    if (memchr(p, '\0', n) != NULL) {
        return snap_fail(FIRC_ERR_INVAL, why, why_cap, "snapshot string contains NUL");
    }
    char *s = malloc((size_t)n + 1u);
    if (s == NULL) { return snap_fail(FIRC_ERR_NOMEM, why, why_cap, "out of memory"); }
    memcpy(s, p, n);
    s[n] = '\0';
    if (!firc_strategy_text_valid(s, max_len, allow_empty)) {
        free(s);
        return snap_fail(FIRC_ERR_INVAL, why, why_cap, "snapshot string is not safe text");
    }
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

firc_err_t firc_strategy_snapshot_decode(const uint8_t *data, size_t len,
                                         firc_snapshot_t *out,
                                         char *why, size_t why_cap) {
    if (out == NULL || data == NULL) {
        return snap_fail(FIRC_ERR_INVAL, why, why_cap, "snapshot decode argument is null");
    }
    memset(out, 0, sizeof *out);
    if (len < FIRC_STRATEGY_SNAPSHOT_HEADER_LEN) {
        return snap_fail(FIRC_ERR_INVAL, why, why_cap, "truncated snapshot header");
    }
    if (!firc_strategy_limits_serialized_ok(len)) {
        return snap_fail(FIRC_ERR_LIMIT, why, why_cap, "snapshot exceeds serialized limit");
    }
    if (memcmp(data, FIRC_STRATEGY_SNAPSHOT_MAGIC, FIRC_STRATEGY_SNAPSHOT_MAGIC_LEN) != 0) {
        return snap_fail(FIRC_ERR_INVAL, why, why_cap, "bad snapshot magic");
    }
    uint16_t abi = rd16le(data + 8);
    uint16_t flags = rd16le(data + 10);
    uint32_t total = rd32le(data + 12);
    uint32_t count = rd32le(data + 16);
    uint32_t d2_count = rd32le(data + 20);
    if (abi != FIRC_STRATEGY_SNAPSHOT_ABI_VERSION || flags != 0) {
        return snap_fail(FIRC_ERR_INVAL, why, why_cap, "unsupported snapshot ABI or flags");
    }
    if (total != len) {
        return snap_fail(FIRC_ERR_INVAL, why, why_cap, "snapshot length header mismatch");
    }
    if (!firc_strategy_limits_entries_ok(count) ||
        !firc_strategy_limits_d2_documents_ok(d2_count) || d2_count > count) {
        return snap_fail(FIRC_ERR_LIMIT, why, why_cap, "snapshot entry count out of range");
    }
    uint8_t body_sha[32];
    firc_sha256(data + FIRC_STRATEGY_SNAPSHOT_HEADER_LEN,
                len - FIRC_STRATEGY_SNAPSHOT_HEADER_LEN, body_sha);
    if (memcmp(body_sha, data + 24, sizeof body_sha) != 0) {
        return snap_fail(FIRC_ERR_PROTO, why, why_cap, "snapshot body digest mismatch");
    }
    out->abi_version = abi;
    out->count = (size_t)count;
    if (count > 0) {
        out->entries = calloc((size_t)count, sizeof *out->entries);
        if (out->entries == NULL) {
            memset(out, 0, sizeof *out);
            return snap_fail(FIRC_ERR_NOMEM, why, why_cap, "out of memory");
        }
    }
    snap_cursor_t c = {data + FIRC_STRATEGY_SNAPSHOT_HEADER_LEN,
                       len - FIRC_STRATEGY_SNAPSHOT_HEADER_LEN, 0};
    size_t seen_d2 = 0;
    size_t d2_resident = 0;
    firc_err_t err = FIRC_OK;
    for (size_t i = 0; i < (size_t)count; i++) {
        firc_snapshot_entry_t *e = &out->entries[i];
        uint8_t source = 0, engine = 0, valid = 0, compatible = 0;
        if (!cur_u8(&c, &source) || !cur_u8(&c, &engine) || !cur_u8(&c, &valid) ||
            !cur_u8(&c, &compatible) || !cur_u32(&c, &e->protocols)) {
            err = snap_fail(FIRC_ERR_INVAL, why, why_cap, "truncated snapshot entry %zu", i);
            goto fail;
        }
        if ((source != FIRC_SOURCE_BUILTIN_D1 && source != FIRC_SOURCE_EXTERNAL_D2) ||
            (engine != FIRC_ENGINE_DESYNC1 && engine != FIRC_ENGINE_DESYNC2) ||
            ((source == FIRC_SOURCE_BUILTIN_D1) != (engine == FIRC_ENGINE_DESYNC1)) ||
            valid > 1 || compatible > 1 || e->protocols == 0 ||
            (e->protocols & ~FIRC_PROTO_KNOWN_MASK) != 0) {
            err = snap_fail(FIRC_ERR_INVAL, why, why_cap, "snapshot entry %zu header is invalid", i);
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
            err = snap_fail(FIRC_ERR_INVAL, why, why_cap, "snapshot entry %zu id is truncated", i);
            goto fail;
        }
        if (memchr(id_bytes, '\0', id_len) != NULL) {
            err = snap_fail(FIRC_ERR_INVAL, why, why_cap, "snapshot entry %zu id contains NUL", i);
            goto fail;
        }
        memcpy(e->id, id_bytes, id_len);
        e->id[id_len] = '\0';
        memcpy(e->id_digest, digest, 32);
        bool digest_zero = true;
        for (size_t k = 0; k < 32; k++) {
            if (e->id_digest[k] != 0) { digest_zero = false; }
        }
        if (digest_zero) {
            err = snap_fail(FIRC_ERR_PROTO, why, why_cap, "snapshot entry %zu has empty digest", i);
            goto fail;
        }
        char want_id[FIRC_STRATEGY_ID_BUF];
        format_id(want_id, source == FIRC_SOURCE_BUILTIN_D1 ? FIRC_STRATEGY_ID_PREFIX_D1
                                                             : FIRC_STRATEGY_ID_PREFIX_D2,
                  e->id_digest);
        if (strcmp(want_id, e->id) != 0) {
            err = snap_fail(FIRC_ERR_PROTO, why, why_cap, "snapshot entry %zu id/digest mismatch", i);
            goto fail;
        }
        if (i > 0 && strcmp(out->entries[i - 1].id, e->id) >= 0) {
            err = snap_fail(FIRC_ERR_INVAL, why, why_cap,
                            "snapshot entries are not strictly sorted by id");
            goto fail;
        }
        uint16_t ulen = 0;
        const uint8_t *up = NULL;
        if (!cur_u16(&c, &ulen) || ulen > FIRC_STRATEGY_UNAVAILABLE_MAX ||
            !cur_bytes(&c, &up, ulen)) {
            err = snap_fail(FIRC_ERR_INVAL, why, why_cap, "snapshot entry %zu unavailable reason cut", i);
            goto fail;
        }
        if (memchr(up, '\0', ulen) != NULL) {
            err = snap_fail(FIRC_ERR_INVAL, why, why_cap, "snapshot entry %zu unavailable reason has NUL",
                            i);
            goto fail;
        }
        memcpy(e->unavailable_reason, up, ulen);
        e->unavailable_reason[ulen] = '\0';
        if (!firc_strategy_text_valid(e->unavailable_reason, FIRC_STRATEGY_UNAVAILABLE_MAX, true)) {
            err = snap_fail(FIRC_ERR_INVAL, why, why_cap, "snapshot entry %zu unavailable reason invalid",
                            i);
            goto fail;
        }
        err = read_text(&c, FIRC_STRATEGY_NAME_MAX, false, &e->name, why, why_cap);
        if (err != FIRC_OK) { goto fail; }
        err = read_text(&c, FIRC_STRATEGY_DESCRIPTION_MAX, true, &e->description, why, why_cap);
        if (err != FIRC_OK) { goto fail; }
        uint8_t n_tags = 0;
        if (!cur_u8(&c, &n_tags) || !firc_d2_limits_tags_ok(n_tags)) {
            err = snap_fail(FIRC_ERR_INVAL, why, why_cap, "snapshot entry %zu tag count invalid", i);
            goto fail;
        }
        if (n_tags > 0) {
            e->tags = calloc(n_tags, sizeof(char *));
            if (e->tags == NULL) {
                err = snap_fail(FIRC_ERR_NOMEM, why, why_cap, "out of memory");
                goto fail;
            }
        }
        for (size_t t = 0; t < n_tags; t++) {
            err = read_text(&c, FIRC_STRATEGY_TAG_MAX, false, &e->tags[t], why, why_cap);
            if (err != FIRC_OK) { goto fail; }
            e->n_tags = t + 1;
        }
        if (!firc_strategy_metadata_valid(e->name, e->description, (char *const *)e->tags,
                                          e->n_tags)) {
            err = snap_fail(FIRC_ERR_INVAL, why, why_cap, "snapshot entry %zu metadata invalid", i);
            goto fail;
        }
        if (e->source == FIRC_SOURCE_BUILTIN_D1) {
            if (e->engine != FIRC_ENGINE_DESYNC1 ||
                (e->protocols != FIRC_PROTO_TCP && e->protocols != FIRC_PROTO_QUIC)) {
                err = snap_fail(FIRC_ERR_INVAL, why, why_cap, "snapshot D1 entry %zu is invalid", i);
                goto fail;
            }
            uint8_t d_proto = 0, d_slot = 0;
            if (!cur_u8(&c, &d_proto) || !cur_u8(&c, &d_slot) || d_proto != e->protocols ||
                (d_proto == FIRC_PROTO_TCP && d_slot > 45) ||
                (d_proto == FIRC_PROTO_QUIC && d_slot > 24)) {
                err = snap_fail(FIRC_ERR_INVAL, why, why_cap, "snapshot D1 handle %zu is invalid", i);
                goto fail;
            }
            e->d1.protocols = d_proto;
            e->d1.slot = d_slot;
            memcpy(e->d1.digest, e->id_digest, 32);
            bool known = false;
            for (size_t di = 0; di < firc_d1_builtin_count(); di++) {
                const firc_d1_descriptor_t *kd = firc_d1_builtin_at(di);
                if (kd != NULL && kd->protocols == e->d1.protocols && kd->slot == e->d1.slot &&
                    memcmp(kd->digest, e->d1.digest, 32) == 0) {
                    known = true;
                    break;
                }
            }
            if (!known) {
                err = snap_fail(FIRC_ERR_PROTO, why, why_cap,
                                "snapshot D1 entry %zu is not a built-in descriptor", i);
                goto fail;
            }
        } else {
            if (e->engine != FIRC_ENGINE_DESYNC2 || e->protocols != FIRC_PROTO_TCP ||
                !firc_strategy_limits_d2_documents_ok(seen_d2 + 1u)) {
                err = snap_fail(FIRC_ERR_INVAL, why, why_cap, "snapshot D2 entry %zu is invalid", i);
                goto fail;
            }
            seen_d2++;
            uint32_t canonical_len = 0;
            const uint8_t *canon = NULL;
            if (!cur_u32(&c, &canonical_len)) {
                err = snap_fail(FIRC_ERR_INVAL, why, why_cap,
                                "snapshot entry %zu canonical length is truncated", i);
                goto fail;
            }
            if (canonical_len == 0 || !firc_strategy_limits_serialized_ok(canonical_len) ||
                !firc_strategy_limits_strategy_resident_ok(canonical_len)) {
                err = snap_fail(FIRC_ERR_LIMIT, why, why_cap,
                                "snapshot entry %zu canonical is over limit", i);
                goto fail;
            }
            if (!cur_bytes(&c, &canon, canonical_len)) {
                err = snap_fail(FIRC_ERR_INVAL, why, why_cap,
                                "snapshot entry %zu canonical is truncated", i);
                goto fail;
            }
            e->canonical = malloc(canonical_len);
            if (e->canonical == NULL) {
                err = snap_fail(FIRC_ERR_NOMEM, why, why_cap, "out of memory");
                goto fail;
            }
            memcpy(e->canonical, canon, canonical_len);
            e->canonical_len = canonical_len;
            uint8_t canon_sha[32];
            firc_sha256(e->canonical, e->canonical_len, canon_sha);
            if (memcmp(canon_sha, e->id_digest, 32) != 0) {
                err = snap_fail(FIRC_ERR_PROTO, why, why_cap,
                                "snapshot entry %zu canonical digest mismatch", i);
                goto fail;
            }
            uint32_t ir_len = 0;
            const uint8_t *ir_bytes = NULL;
            if (!cur_u32(&c, &ir_len)) {
                err = snap_fail(FIRC_ERR_INVAL, why, why_cap,
                                "snapshot entry %zu IR length is truncated", i);
                goto fail;
            }
            if (ir_len < FIRC_D2_IR_HEADER_LEN ||
                !firc_strategy_limits_serialized_ok(ir_len) ||
                !firc_strategy_limits_strategy_resident_ok(ir_len)) {
                err = snap_fail(FIRC_ERR_LIMIT, why, why_cap, "snapshot entry %zu IR size is invalid", i);
                goto fail;
            }
            if (!cur_bytes(&c, &ir_bytes, ir_len)) {
                err = snap_fail(FIRC_ERR_INVAL, why, why_cap, "snapshot entry %zu IR is truncated", i);
                goto fail;
            }
            err = firc_d2_ir_decode(ir_bytes, ir_len, &e->ir, why, why_cap);
            if (err != FIRC_OK) { goto fail; }
            if (memcmp(e->ir->id_digest, e->id_digest, 32) != 0 ||
                e->ir->protocols != e->protocols) {
                err = snap_fail(FIRC_ERR_PROTO, why, why_cap,
                                "snapshot entry %zu IR identity/protocol mismatch", i);
                goto fail;
            }
            uint8_t ir_digest[32];
            uint8_t *ir_canon = NULL;
            size_t ir_canon_len = 0;
            err = firc_d2_ir_canonicalize(e->ir, ir_digest, &ir_canon, &ir_canon_len);
            if (err != FIRC_OK) {
                free(ir_canon);
                if (err == FIRC_ERR_NOMEM) {
                    err = snap_fail(FIRC_ERR_NOMEM, why, why_cap, "out of memory");
                } else {
                    err = snap_fail(FIRC_ERR_PROTO, why, why_cap,
                                    "snapshot entry %zu IR does not canonicalize", i);
                }
                goto fail;
            }
            if (memcmp(ir_digest, e->id_digest, 32) != 0 || ir_canon_len != e->canonical_len ||
                memcmp(ir_canon, e->canonical, e->canonical_len) != 0) {
                free(ir_canon);
                err = snap_fail(FIRC_ERR_PROTO, why, why_cap,
                                "snapshot entry %zu canonical bytes do not match IR", i);
                goto fail;
            }
            free(ir_canon);
            size_t entry_resident = sizeof(*e) + snapshot_d2_payload_bytes(e);
            if (!firc_strategy_limits_strategy_resident_ok(entry_resident)) {
                err = snap_fail(FIRC_ERR_LIMIT, why, why_cap,
                                "snapshot entry %zu exceeds %zu resident bytes", i,
                                FIRC_D2_STRATEGY_RESIDENT_MAX_BYTES);
                goto fail;
            }
            d2_resident += entry_resident;
            if (!firc_strategy_limits_d2_set_resident_ok(d2_resident)) {
                err = snap_fail(FIRC_ERR_LIMIT, why, why_cap,
                                "snapshot D2 resident set exceeds %zu bytes",
                                FIRC_D2_SET_RESIDENT_MAX_BYTES);
                goto fail;
            }
        }
    }
    if (c.pos != c.len) {
        err = snap_fail(FIRC_ERR_INVAL, why, why_cap, "trailing bytes after snapshot entries");
        goto fail;
    }
    if (seen_d2 != d2_count) {
        err = snap_fail(FIRC_ERR_INVAL, why, why_cap, "snapshot D2 count header mismatch");
        goto fail;
    }
    return FIRC_OK;
fail:
    firc_snapshot_free(out);
    return err;
}
