#include "desync2/d2registry.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "firc/strategy_limits.h"
#include "firc/strategy_requirements.h"

static firc_err_t reg_fail(firc_strategy_error_t *err, firc_strategy_error_kind_t kind,
                           firc_err_t code, const char *field, const char *why) {
    firc_strategy_error_set(err, kind, field, why);
    return code;
}

/* Read the inherited FD exactly once into a bounded 2 MiB + 1 transport buffer. */
static firc_err_t registry_read_fd(int fd, const d2_io_ops_t *io, uint8_t **out_buf,
                                   size_t *out_len, firc_strategy_error_t *err) {
    *out_buf = NULL;
    *out_len = 0;
    const size_t cap = FIRC_STRATEGY_SERIALIZED_MAX_BYTES + 1u;
    uint8_t *buf = malloc(cap);
    if (buf == NULL) {
        (void)io->close(fd);
        return reg_fail(err, FIRC_STRATEGY_ERROR_OTHER, FIRC_ERR_NOMEM, "snapshot",
                        "out of memory");
    }
    size_t len = 0;
    firc_err_t rc = FIRC_OK;
    const char *why = "";
    for (;;) {
        if (len == cap) {
            rc = FIRC_ERR_LIMIT;
            why = "snapshot exceeds serialized limit";
            break;
        }
        size_t room = cap - len;
        ssize_t n = io->read(fd, buf + len, room);
        if (n < 0) {
            if (errno == EINTR) { continue; }
            rc = FIRC_ERR_IO;
            why = "snapshot read failed";
            break;
        }
        if (n == 0) { break; }
        if ((size_t)n > room) {
            rc = FIRC_ERR_IO;
            why = "snapshot read overflow";
            break;
        }
        len += (size_t)n;
        if (len == cap) {
            rc = FIRC_ERR_LIMIT;
            why = "snapshot exceeds serialized limit";
            break;
        }
    }
    (void)io->close(fd);
    if (rc != FIRC_OK) {
        free(buf);
        return reg_fail(err,
                        rc == FIRC_ERR_LIMIT ? FIRC_STRATEGY_ERROR_SET_LIMIT
                                             : FIRC_STRATEGY_ERROR_OTHER,
                        rc, "snapshot", why);
    }
    *out_buf = buf;
    *out_len = len;
    return FIRC_OK;
}

static firc_err_t registry_check_reserve(const firc_snapshot_reserve_t *reserve,
                                         size_t granted_reserve,
                                         firc_strategy_error_t *err) {
    if (!firc_strategy_limits_d2_set_resident_ok(reserve->d2_resident_bytes)) {
        return reg_fail(err, FIRC_STRATEGY_ERROR_SET_LIMIT, FIRC_ERR_LIMIT, "catalog",
                        "decode D2 resident set exceeds limit");
    }
    if (!firc_strategy_limits_snapshot_resident_ok(reserve->resident_bytes)) {
        return reg_fail(err, FIRC_STRATEGY_ERROR_SET_LIMIT, FIRC_ERR_LIMIT, "snapshot",
                        "decoded snapshot resident size exceeds limit");
    }
    if (granted_reserve != 0 && reserve->resident_bytes > granted_reserve) {
        return reg_fail(err, FIRC_STRATEGY_ERROR_SET_LIMIT, FIRC_ERR_LIMIT, "reserve",
                        "snapshot resident estimate exceeds granted reservation");
    }
    return FIRC_OK;
}

static firc_err_t registry_finalize(d2_registry_t *reg, const firc_snapshot_reserve_t *reserve,
                                    size_t granted_reserve, const char *id_required,
                                    firc_strategy_error_t *err) {
    size_t actual = firc_snapshot_resident_bytes(&reg->snap);
    size_t d2_actual = firc_snapshot_d2_resident_bytes(&reg->snap);
    if (actual == SIZE_MAX || d2_actual == SIZE_MAX ||
        actual > reserve->resident_bytes ||
        (granted_reserve != 0 && actual > granted_reserve) ||
        !firc_strategy_limits_snapshot_resident_ok(actual) ||
        !firc_strategy_limits_d2_set_resident_ok(d2_actual) ||
        d2_actual > reserve->d2_resident_bytes) {
        return reg_fail(err, FIRC_STRATEGY_ERROR_SET_LIMIT, FIRC_ERR_LIMIT, "reserve",
                        "decoded snapshot exceeds accounted reservation");
    }
    for (size_t i = 0; i < reg->snap.count; i++) {
        const firc_snapshot_entry_t *e = &reg->snap.entries[i];
        if (e->source != FIRC_SOURCE_EXTERNAL_D2) { continue; }
        uint32_t req = 0;
        char why[FIRC_STRATEGY_ERR_WHY_MAX] = "";
        firc_err_t dr = firc_d2_requirements_derive(e->ir, &req, why, sizeof why);
        if (dr != FIRC_OK) {
            return reg_fail(err, FIRC_STRATEGY_ERROR_DOC_LIMIT,
                            dr == FIRC_ERR_LIMIT ? FIRC_ERR_LIMIT : FIRC_ERR_PROTO,
                            "strategy",
                            why[0] != '\0' ? why : "unsupported D2 strategy combination");
        }
    }
    reg->accounted_bytes = actual;
    reg->d2_accounted_bytes = d2_actual;
    if (id_required != NULL) {
        firc_err_t vr = d2_registry_validate_manual_id(reg, id_required, NULL, err);
        if (vr != FIRC_OK) { return vr; }
    }
    return FIRC_OK;
}

firc_err_t d2_registry_load_fd_ops(int fd, size_t granted_reserve, const char *id_required,
                                   const d2_io_ops_t *io, d2_registry_t *reg,
                                   firc_strategy_error_t *err) {
    if (err != NULL) { firc_strategy_error_clear(err); }
    if (io == NULL) { io = &d2_io_sys; }
    if (reg == NULL) {
        if (io->close != NULL && fd >= 0) { (void)io->close(fd); }
        return reg_fail(err, FIRC_STRATEGY_ERROR_OTHER, FIRC_ERR_INVAL, "registry",
                        "registry output is null");
    }
    memset(reg, 0, sizeof *reg);
    if (io->read == NULL || io->close == NULL) {
        if (io->close != NULL && fd >= 0) { (void)io->close(fd); }
        return reg_fail(err, FIRC_STRATEGY_ERROR_OTHER, FIRC_ERR_INVAL, "snapshot",
                        "snapshot io ops are invalid");
    }
    if (fd < 0) {
        return reg_fail(err, FIRC_STRATEGY_ERROR_OTHER, FIRC_ERR_INVAL, "snapshot",
                        "snapshot fd is invalid");
    }
    uint8_t *buf = NULL;
    size_t len = 0;
    firc_err_t fr = registry_read_fd(fd, io, &buf, &len, err);
    if (fr != FIRC_OK) { return fr; }

    firc_snapshot_reserve_t reserve;
    fr = firc_strategy_snapshot_estimate(buf, len, &reserve, err);
    if (fr != FIRC_OK) {
        free(buf);
        return fr;
    }
    fr = registry_check_reserve(&reserve, granted_reserve, err);
    if (fr != FIRC_OK) {
        free(buf);
        return fr;
    }
    fr = firc_strategy_snapshot_decode(buf, len, &reg->snap, err);
    free(buf);
    buf = NULL;
    if (fr != FIRC_OK) {
        memset(reg, 0, sizeof *reg);
        return fr;
    }
    fr = registry_finalize(reg, &reserve, granted_reserve, id_required, err);
    if (fr != FIRC_OK) {
        d2_registry_free(reg);
        return fr;
    }
    return FIRC_OK;
}

firc_err_t d2_registry_load_fd(int fd, size_t granted_reserve, const char *id_required,
                               d2_registry_t *reg, firc_strategy_error_t *err) {
    return d2_registry_load_fd_ops(fd, granted_reserve, id_required, &d2_io_sys, reg, err);
}

firc_err_t d2_registry_load_bytes(const uint8_t *data, size_t len, size_t granted_reserve,
                                  const char *id_required, d2_registry_t *reg,
                                  firc_strategy_error_t *err) {
    if (err != NULL) { firc_strategy_error_clear(err); }
    if (reg == NULL) {
        return reg_fail(err, FIRC_STRATEGY_ERROR_OTHER, FIRC_ERR_INVAL, "registry",
                        "registry output is null");
    }
    memset(reg, 0, sizeof *reg);
    if (data == NULL) {
        return reg_fail(err, FIRC_STRATEGY_ERROR_OTHER, FIRC_ERR_INVAL, "snapshot",
                        "snapshot bytes are null");
    }
    firc_snapshot_reserve_t reserve;
    firc_err_t fr = firc_strategy_snapshot_estimate(data, len, &reserve, err);
    if (fr != FIRC_OK) { return fr; }
    fr = registry_check_reserve(&reserve, granted_reserve, err);
    if (fr != FIRC_OK) { return fr; }
    fr = firc_strategy_snapshot_decode(data, len, &reg->snap, err);
    if (fr != FIRC_OK) {
        memset(reg, 0, sizeof *reg);
        return fr;
    }
    fr = registry_finalize(reg, &reserve, granted_reserve, id_required, err);
    if (fr != FIRC_OK) {
        d2_registry_free(reg);
        return fr;
    }
    return FIRC_OK;
}

void d2_registry_free(d2_registry_t *reg) {
    if (reg == NULL) { return; }
    firc_snapshot_free(&reg->snap);
    memset(reg, 0, sizeof *reg);
}

const firc_snapshot_t *d2_registry_snapshot(const d2_registry_t *reg) {
    return reg != NULL ? &reg->snap : NULL;
}

size_t d2_registry_count(const d2_registry_t *reg) {
    return reg != NULL ? reg->snap.count : 0u;
}

size_t d2_registry_accounted_bytes(const d2_registry_t *reg) {
    return reg != NULL ? reg->accounted_bytes : 0u;
}

size_t d2_registry_d2_accounted_bytes(const d2_registry_t *reg) {
    return reg != NULL ? reg->d2_accounted_bytes : 0u;
}

const firc_snapshot_entry_t *d2_registry_entry(const d2_registry_t *reg, size_t index) {
    if (reg == NULL || reg->snap.entries == NULL || index >= reg->snap.count) { return NULL; }
    return &reg->snap.entries[index];
}

bool d2_registry_view_at(const d2_registry_t *reg, size_t index, d2_entry_view_t *out) {
    if (out == NULL) { return false; }
    const firc_snapshot_entry_t *entry = d2_registry_entry(reg, index);
    if (entry == NULL) { return false; }
    memset(out, 0, sizeof *out);
    out->entry = entry;
    if (entry->source == FIRC_SOURCE_BUILTIN_D1) {
        out->d1 = &entry->d1;
    } else if (entry->source == FIRC_SOURCE_EXTERNAL_D2) {
        out->ir = entry->ir;
        out->requirements = firc_d2_requirements(entry->ir);
    }
    return true;
}

const firc_snapshot_entry_t *d2_registry_find_id(const d2_registry_t *reg, const char *id) {
    if (reg == NULL || reg->snap.entries == NULL || id == NULL) { return NULL; }
    size_t lo = 0;
    size_t hi = reg->snap.count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        int c = strcmp(reg->snap.entries[mid].id, id);
        if (c == 0) { return &reg->snap.entries[mid]; }
        if (c < 0) {
            lo = mid + 1u;
        } else {
            hi = mid;
        }
    }
    return NULL;
}

size_t d2_registry_iter_runtime(const d2_registry_t *reg, uint32_t protocol_bit,
                                d2_registry_visit_fn cb, void *ud) {
    if (reg == NULL || cb == NULL || reg->snap.entries == NULL) { return 0u; }
    if (protocol_bit == 0 || (protocol_bit & (protocol_bit - 1u)) != 0) { return 0u; }
    if ((protocol_bit & FIRC_PROTO_KNOWN_MASK) == 0) { return 0u; }
    size_t visited = 0;
    size_t count = reg->snap.count;
    const firc_snapshot_entry_t *entries = reg->snap.entries;
    if (protocol_bit == FIRC_PROTO_TCP || protocol_bit == FIRC_PROTO_QUIC) {
        unsigned max_slot = protocol_bit == FIRC_PROTO_TCP ? 45u : 24u;
        for (unsigned slot = 0; slot <= max_slot; slot++) {
            for (size_t i = 0; i < count; i++) {
                const firc_snapshot_entry_t *e = &entries[i];
                if (e->source != FIRC_SOURCE_BUILTIN_D1 || e->engine != FIRC_ENGINE_DESYNC1 ||
                    e->d1.protocols != protocol_bit || e->d1.slot != slot ||
                    !firc_strategy_protocol_covers(e->protocols, protocol_bit)) {
                    continue;
                }
                d2_entry_view_t view;
                if (!d2_registry_view_at(reg, i, &view)) { return visited; }
                visited++;
                if (!cb(&view, ud)) { return visited; }
                break;
            }
        }
    }
    for (size_t i = 0; i < count; i++) {
        const firc_snapshot_entry_t *e = &entries[i];
        if (e->source != FIRC_SOURCE_EXTERNAL_D2 || e->engine != FIRC_ENGINE_DESYNC2 ||
            !firc_strategy_protocol_covers(e->protocols, protocol_bit)) {
            continue;
        }
        d2_entry_view_t view;
        if (!d2_registry_view_at(reg, i, &view)) { continue; }
        visited++;
        if (!cb(&view, ud)) { return visited; }
    }
    return visited;
}

static bool manual_id_syntax_ok(const char *id) {
    if (id == NULL || strlen(id) != FIRC_STRATEGY_ID_LEN) { return false; }
    if (memcmp(id, FIRC_STRATEGY_ID_PREFIX_D2, 3u) != 0) { return false; }
    for (size_t i = 3; i < FIRC_STRATEGY_ID_LEN; i++) {
        char c = id[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) { return false; }
    }
    return true;
}

firc_err_t d2_registry_validate_manual_id(const d2_registry_t *reg, const char *id,
                                          d2_entry_view_t *view_out,
                                          firc_strategy_error_t *err) {
    if (err != NULL) { firc_strategy_error_clear(err); }
    if (reg == NULL || id == NULL || !manual_id_syntax_ok(id)) {
        return reg_fail(err, FIRC_STRATEGY_ERROR_OTHER, FIRC_ERR_INVAL, "id",
                        "manual strategy id must be d2: followed by 64 lowercase hex digits");
    }
    const firc_snapshot_entry_t *entry = d2_registry_find_id(reg, id);
    if (entry == NULL) {
        return reg_fail(err, FIRC_STRATEGY_ERROR_OTHER, FIRC_ERR_NOENT, "id",
                        "manual strategy id was not found in the snapshot");
    }
    if (entry->source != FIRC_SOURCE_EXTERNAL_D2 || entry->engine != FIRC_ENGINE_DESYNC2) {
        return reg_fail(err, FIRC_STRATEGY_ERROR_OTHER, FIRC_ERR_PROTO, "id",
                        "manual strategy id is not a Desync2 strategy");
    }
    if (!entry->valid) {
        return reg_fail(err, FIRC_STRATEGY_ERROR_OTHER, FIRC_ERR_PROTO, "id",
                        "manual Desync2 strategy is invalid");
    }
    if (entry->ir == NULL) {
        return reg_fail(err, FIRC_STRATEGY_ERROR_OTHER, FIRC_ERR_PROTO, "strategy",
                        "manual Desync2 strategy has no IR");
    }
    uint32_t req = 0;
    char why[FIRC_STRATEGY_ERR_WHY_MAX] = "";
    firc_err_t dr = firc_d2_requirements_derive(entry->ir, &req, why, sizeof why);
    if (dr != FIRC_OK) {
        char msg[FIRC_STRATEGY_ERR_WHY_MAX];
        snprintf(msg, sizeof msg, "manual Desync2 strategy is unsupported: %.96s",
                 why[0] != '\0' ? why : "unknown combination");
        return reg_fail(err, FIRC_STRATEGY_ERROR_OTHER,
                        dr == FIRC_ERR_LIMIT ? FIRC_ERR_LIMIT : FIRC_ERR_INVAL, "strategy", msg);
    }
    if (view_out != NULL) {
        memset(view_out, 0, sizeof *view_out);
        view_out->entry = entry;
        view_out->ir = entry->ir;
        view_out->d1 = NULL;
        view_out->requirements = req;
    }
    return FIRC_OK;
}
