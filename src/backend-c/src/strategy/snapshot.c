#include "firc/strategy_snapshot.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "firc/bytebuf.h"
#include "firc/hash.h"
#include "firc/utf8.h"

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

static bool text_ok(const char *s, size_t max_len, bool allow_empty) {
    if (s == NULL) { return false; }
    size_t n = strlen(s);
    if (n > max_len || (!allow_empty && n == 0)) { return false; }
    return firc_utf8_valid(s) && !firc_text_has_control(s);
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

firc_err_t firc_strategy_snapshot_encode(const firc_strategy_catalog_t *catalog,
                                         uint8_t **out, size_t *out_len,
                                         char *why, size_t why_cap) {
    if (out == NULL || out_len == NULL || catalog == NULL) {
        return snap_fail(FIRC_ERR_INVAL, why, why_cap, "snapshot encode argument is null");
    }
    *out = NULL;
    *out_len = 0;
    size_t count = firc_strategy_catalog_count(catalog);
    if (count > FIRC_STRATEGY_SNAPSHOT_MAX_ENTRIES) {
        return snap_fail(FIRC_ERR_LIMIT, why, why_cap, "snapshot exceeds %u entries",
                         (unsigned)FIRC_STRATEGY_SNAPSHOT_MAX_ENTRIES);
    }
    size_t d2_count = 0;
    for (size_t i = 0; i < count; i++) {
        const firc_strategy_entry_t *e = firc_strategy_catalog_at(catalog, i);
        if (e == NULL) { return snap_fail(FIRC_ERR_INVAL, why, why_cap, "missing catalog entry"); }
        if (e->source == FIRC_SOURCE_EXTERNAL_D2) { d2_count++; }
    }
    if (d2_count > FIRC_STRATEGY_SNAPSHOT_MAX_D2_DOCUMENTS) {
        return snap_fail(FIRC_ERR_LIMIT, why, why_cap, "snapshot exceeds %u external D2 documents",
                         (unsigned)FIRC_STRATEGY_SNAPSHOT_MAX_D2_DOCUMENTS);
    }
    firc_bytebuf_t b;
    firc_bytebuf_init_bounded(&b, FIRC_STRATEGY_SNAPSHOT_MAX_BYTES);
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
            strlen(e->id) != FIRC_STRATEGY_ID_LEN || !text_ok(e->name, FIRC_STRATEGY_NAME_MAX, false) ||
            !text_ok(e->description, FIRC_STRATEGY_DESCRIPTION_MAX, true) ||
            e->n_tags > FIRC_STRATEGY_TAGS_MAX ||
            !text_ok(e->unavailable_reason, FIRC_STRATEGY_UNAVAILABLE_MAX, true)) {
            err = snap_fail(FIRC_ERR_INVAL, why, why_cap, "catalog entry %zu is malformed", i);
            goto fail;
        }
        for (size_t t = 0; t < e->n_tags; t++) {
            if (!text_ok(e->tags[t], FIRC_STRATEGY_TAG_MAX, false)) {
                err = snap_fail(FIRC_ERR_INVAL, why, why_cap, "catalog entry %zu tag is malformed", i);
                goto fail;
            }
        }
        char expected_id[FIRC_STRATEGY_ID_BUF];
        format_id(expected_id,
                  e->source == FIRC_SOURCE_BUILTIN_D1 ? FIRC_STRATEGY_ID_PREFIX_D1
                                                       : FIRC_STRATEGY_ID_PREFIX_D2,
                  e->id_digest);
        if (strcmp(expected_id, e->id) != 0) {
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
                s->canonical_len > FIRC_STRATEGY_CANONICAL_MAX_BYTES) {
                err = snap_fail(FIRC_ERR_LIMIT, why, why_cap, "D2 entry %zu canonical size out of range",
                                i);
                goto fail;
            }
            uint8_t *ir_wire = NULL;
            size_t ir_len = 0;
            err = firc_d2_ir_encode(&s->ir, &ir_wire, &ir_len);
            if (err != FIRC_OK) { goto fail; }
            if (ir_len > FIRC_D2_IR_MAX_BYTES) {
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
    if (b.len > FIRC_STRATEGY_SNAPSHOT_MAX_BYTES || b.len > 0xffffffffu) {
        err = snap_fail(FIRC_ERR_LIMIT, why, why_cap, "snapshot exceeds %u bytes",
                        (unsigned)FIRC_STRATEGY_SNAPSHOT_MAX_BYTES);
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
    *out = b.data;
    *out_len = b.len;
    b.data = NULL;
    b.len = 0;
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
    if (!firc_utf8_valid(s) || firc_text_has_control(s)) {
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
            free(e->ir);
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
    if (len > FIRC_STRATEGY_SNAPSHOT_MAX_BYTES) {
        return snap_fail(FIRC_ERR_LIMIT, why, why_cap, "snapshot exceeds %u bytes",
                         (unsigned)FIRC_STRATEGY_SNAPSHOT_MAX_BYTES);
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
    if (count > FIRC_STRATEGY_SNAPSHOT_MAX_ENTRIES ||
        d2_count > FIRC_STRATEGY_SNAPSHOT_MAX_D2_DOCUMENTS || d2_count > count) {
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
        if (!firc_utf8_valid(e->unavailable_reason) || firc_text_has_control(e->unavailable_reason)) {
            err = snap_fail(FIRC_ERR_INVAL, why, why_cap, "snapshot entry %zu unavailable reason invalid",
                            i);
            goto fail;
        }
        err = read_text(&c, FIRC_STRATEGY_NAME_MAX, false, &e->name, why, why_cap);
        if (err != FIRC_OK) { goto fail; }
        err = read_text(&c, FIRC_STRATEGY_DESCRIPTION_MAX, true, &e->description, why, why_cap);
        if (err != FIRC_OK) { goto fail; }
        uint8_t n_tags = 0;
        if (!cur_u8(&c, &n_tags) || n_tags > FIRC_STRATEGY_TAGS_MAX) {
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
            for (size_t j = 0; j < t; j++) {
                if (strcmp(e->tags[j], e->tags[t]) == 0) {
                    err = snap_fail(FIRC_ERR_INVAL, why, why_cap, "snapshot entry %zu duplicate tag", i);
                    goto fail;
                }
            }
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
                seen_d2 >= FIRC_STRATEGY_SNAPSHOT_MAX_D2_DOCUMENTS) {
                err = snap_fail(FIRC_ERR_INVAL, why, why_cap, "snapshot D2 entry %zu is invalid", i);
                goto fail;
            }
            seen_d2++;
            uint32_t canonical_len = 0;
            const uint8_t *canon = NULL;
            if (!cur_u32(&c, &canonical_len) || canonical_len == 0 ||
                canonical_len > FIRC_STRATEGY_CANONICAL_MAX_BYTES ||
                !cur_bytes(&c, &canon, canonical_len)) {
                err = snap_fail(FIRC_ERR_INVAL, why, why_cap, "snapshot entry %zu canonical is invalid", i);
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
            if (!cur_u32(&c, &ir_len) || ir_len < FIRC_D2_IR_HEADER_LEN ||
                ir_len > FIRC_D2_IR_MAX_BYTES || !cur_bytes(&c, &ir_bytes, ir_len)) {
                err = snap_fail(FIRC_ERR_INVAL, why, why_cap, "snapshot entry %zu IR size is invalid", i);
                goto fail;
            }
            e->ir = calloc(1, sizeof *e->ir);
            if (e->ir == NULL) {
                err = snap_fail(FIRC_ERR_NOMEM, why, why_cap, "out of memory");
                goto fail;
            }
            err = firc_d2_ir_decode(ir_bytes, ir_len, e->ir, why, why_cap);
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
                err = snap_fail(FIRC_ERR_PROTO, why, why_cap,
                                "snapshot entry %zu IR does not canonicalize", i);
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
