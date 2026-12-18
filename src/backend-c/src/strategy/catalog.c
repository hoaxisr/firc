#include "firc/strategy.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "internal.h"
#include "json_strict.h"

struct firc_strategy_catalog {
    firc_strategy_entry_t **items;
    size_t count;
    size_t cap;
    size_t d2_docs;
    size_t d2_accounted_sum;
    size_t metadata_bytes;
    size_t serialized_payload_bytes;
};

static void format_id(char out[FIRC_STRATEGY_ID_BUF], const char *prefix, const uint8_t digest[32]) {
    static const char hex[] = "0123456789abcdef";
    memcpy(out, prefix, 3);
    for (unsigned i = 0; i < 32; i++) {
        out[3 + i * 2u] = hex[digest[i] >> 4];
        out[4 + i * 2u] = hex[digest[i] & 0x0fu];
    }
    out[FIRC_STRATEGY_ID_LEN] = '\0';
}

static size_t metadata_serialized_bytes(const char *name, const char *description,
                                        char *const *tags, size_t n_tags) {
    size_t n = name != NULL ? strlen(name) : 0;
    n += description != NULL ? strlen(description) : 0;
    if (tags != NULL) {
        for (size_t i = 0; i < n_tags; i++) {
            n += tags[i] != NULL ? strlen(tags[i]) : 0;
        }
    }
    return n;
}

static size_t metadata_allocated_bytes(const char *name, const char *description,
                                       char *const *tags, size_t n_tags) {
    return firc_d2_metadata_alloc_bytes(name, description, tags, n_tags);
}

static size_t entry_allocated_bytes(const char *name, const char *description,
                                    char *const *tags, size_t n_tags) {
    return sizeof(firc_strategy_entry_t) +
           metadata_allocated_bytes(name, description, tags, n_tags);
}

static void free_meta(firc_strategy_entry_t *e) {
    if (e == NULL) { return; }
    free(e->name);
    free(e->description);
    if (e->tags != NULL) {
        for (size_t i = 0; i < e->n_tags; i++) { free(e->tags[i]); }
    }
    free(e->tags);
    e->name = NULL;
    e->description = NULL;
    e->tags = NULL;
    e->n_tags = 0;
}

static void entry_free(firc_strategy_entry_t *e) {
    if (e == NULL) { return; }
    free_meta(e);
    if (e->source == FIRC_SOURCE_EXTERNAL_D2) {
        firc_d2_strategy_free((firc_d2_strategy_t *)e->handle);
    }
    free(e);
}

firc_strategy_catalog_t *firc_strategy_catalog_new(void) {
    return calloc(1, sizeof(firc_strategy_catalog_t));
}

void firc_strategy_catalog_free(firc_strategy_catalog_t *catalog) {
    if (catalog == NULL) { return; }
    for (size_t i = 0; i < catalog->count; i++) { entry_free(catalog->items[i]); }
    free(catalog->items);
    free(catalog);
}

static size_t find_pos(const firc_strategy_catalog_t *catalog, const char *id, bool *found) {
    size_t lo = 0, hi = catalog->count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        int c = strcmp(catalog->items[mid]->id, id);
        if (c == 0) {
            if (found != NULL) { *found = true; }
            return mid;
        }
        if (c < 0) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    if (found != NULL) { *found = false; }
    return lo;
}

static firc_err_t catalog_insert(firc_strategy_catalog_t *catalog, firc_strategy_entry_t *entry,
                                 const char *source_name, firc_strategy_error_t *err) {
    bool found = false;
    size_t pos = find_pos(catalog, entry->id, &found);
    if (found) {
        firc_strategy_entry_t *old = catalog->items[pos];
        if (entry->source == FIRC_SOURCE_EXTERNAL_D2 && old->source == FIRC_SOURCE_EXTERNAL_D2) {
            const firc_d2_strategy_t *a = old->handle;
            const firc_d2_strategy_t *b = entry->handle;
            if (a->canonical_len == b->canonical_len && a->canonical != NULL && b->canonical != NULL &&
                memcmp(a->canonical, b->canonical, a->canonical_len) == 0) {
                firc_js_error_kind(err, FIRC_STRATEGY_ERROR_DUPLICATE, "id",
                                   "duplicate strategy id %s (%s)", entry->id,
                                   source_name != NULL ? source_name : "external");
                return FIRC_ERR_EXIST;
            }
            firc_js_error_kind(err, FIRC_STRATEGY_ERROR_DUPLICATE, "id",
                               "strategy id collision %s: canonical content differs (%s)",
                               entry->id, source_name != NULL ? source_name : "external");
            return FIRC_ERR_PROTO;
        }
        firc_js_error_kind(err, FIRC_STRATEGY_ERROR_DUPLICATE, "id",
                           "strategy id collision %s with an existing entry", entry->id);
        return FIRC_ERR_PROTO;
    }
    if (catalog->count == catalog->cap) {
        size_t newcap = catalog->cap == 0 ? 16 : catalog->cap * 2;
        firc_strategy_entry_t **tmp =
            realloc(catalog->items, newcap * sizeof(firc_strategy_entry_t *));
        if (tmp == NULL) {
            firc_js_error_kind(err, FIRC_STRATEGY_ERROR_OTHER, "catalog", "%s",
                               firc_err_str(FIRC_ERR_NOMEM));
            return FIRC_ERR_NOMEM;
        }
        catalog->items = tmp;
        catalog->cap = newcap;
    }
    memmove(catalog->items + pos + 1, catalog->items + pos,
            (catalog->count - pos) * sizeof(firc_strategy_entry_t *));
    catalog->items[pos] = entry;
    catalog->count++;
    return FIRC_OK;
}

static bool dup_tags(char *const *src, size_t n, char ***out) {
    *out = NULL;
    if (n == 0) { return true; }
    char **tags = calloc(n, sizeof(char *));
    if (tags == NULL) { return false; }
    for (size_t i = 0; i < n; i++) {
        tags[i] = firc_strategy_dup_text(src[i]);
        if (tags[i] == NULL) {
            for (size_t j = 0; j < i; j++) { free(tags[j]); }
            free(tags);
            return false;
        }
    }
    *out = tags;
    return true;
}

typedef struct d1_meta_text {
    char name[48];
    char description[96];
    const char *tags[3];
    size_t serialized_bytes;
    size_t allocated_bytes;
} d1_meta_text_t;

static firc_err_t d1_format_meta(const firc_d1_descriptor_t *desc, d1_meta_text_t *out,
                                 firc_strategy_error_t *err) {
    bool tcp = desc->protocols == FIRC_PROTO_TCP;
    bool quic = desc->protocols == FIRC_PROTO_QUIC;
    if ((!tcp && !quic) || (tcp && desc->slot > 45) || (quic && desc->slot > 24)) {
        firc_js_error_kind(err, FIRC_STRATEGY_ERROR_OTHER, "d1",
                           "generated Desync1 descriptor is malformed");
        return FIRC_ERR_INVAL;
    }
    memset(out, 0, sizeof *out);
    if (desc->slot == 0) {
        if (tcp) {
            snprintf(out->name, sizeof out->name, "None (TCP)");
            snprintf(out->description, sizeof out->description,
                     "Built-in Desync1 TCP no-op slot #0");
        } else {
            snprintf(out->name, sizeof out->name, "None (QUIC)");
            snprintf(out->description, sizeof out->description,
                     "Built-in Desync1 QUIC no-op slot #0");
        }
    } else if (tcp) {
        snprintf(out->name, sizeof out->name, "Golden #%u", (unsigned)desc->slot);
        snprintf(out->description, sizeof out->description,
                 "Built-in Desync1 TCP strategy #%u", (unsigned)desc->slot);
    } else {
        snprintf(out->name, sizeof out->name, "QUIC #%u", (unsigned)desc->slot);
        snprintf(out->description, sizeof out->description,
                 "Built-in Desync1 QUIC strategy #%u", (unsigned)desc->slot);
    }
    out->tags[0] = "builtin";
    out->tags[1] = "desync1";
    out->tags[2] = tcp ? "tcp" : "quic";
    if (!firc_strategy_metadata_valid(out->name, out->description,
                                      (char *const *)out->tags, 3u)) {
        firc_js_error_kind(err, FIRC_STRATEGY_ERROR_OTHER, "d1",
                           "generated Desync1 metadata is invalid");
        return FIRC_ERR_INVAL;
    }
    out->serialized_bytes = metadata_serialized_bytes(out->name, out->description,
                                                      (char *const *)out->tags, 3u);
    out->allocated_bytes = entry_allocated_bytes(out->name, out->description,
                                                 (char *const *)out->tags, 3u);
    return FIRC_OK;
}

static firc_strategy_entry_t *d1_entry_alloc(const firc_d1_descriptor_t *desc,
                                             const d1_meta_text_t *meta) {
    firc_strategy_entry_t *entry = calloc(1, sizeof *entry);
    if (entry == NULL) { return NULL; }
    format_id(entry->id, FIRC_STRATEGY_ID_PREFIX_D1, desc->digest);
    memcpy(entry->id_digest, desc->digest, sizeof entry->id_digest);
    entry->engine = FIRC_ENGINE_DESYNC1;
    entry->source = FIRC_SOURCE_BUILTIN_D1;
    entry->protocols = desc->protocols;
    entry->valid = true;
    entry->compatible = true;
    entry->unavailable_reason[0] = '\0';
    entry->name = firc_strategy_dup_text(meta->name);
    entry->description = firc_strategy_dup_text(meta->description);
    if (entry->name == NULL || entry->description == NULL ||
        !dup_tags((char *const *)meta->tags, 3u, &entry->tags)) {
        entry_free(entry);
        return NULL;
    }
    entry->n_tags = 3u;
    entry->handle = desc;
    return entry;
}

firc_err_t firc_strategy_catalog_add_builtin_d1(firc_strategy_catalog_t *catalog,
                                                firc_strategy_error_t *err) {
    firc_strategy_error_clear(err);
    if (catalog == NULL) {
        firc_js_error_kind(err, FIRC_STRATEGY_ERROR_OTHER, "catalog", "catalog is null");
        return FIRC_ERR_INVAL;
    }
    size_t n = firc_d1_builtin_count();
    if (n == 0) {
        firc_js_error_kind(err, FIRC_STRATEGY_ERROR_OTHER, "d1",
                           "generated Desync1 descriptor table is empty");
        return FIRC_ERR_INVAL;
    }
    if (!firc_strategy_limits_d1_entries_ok(n)) {
        firc_js_error_kind(err, FIRC_STRATEGY_ERROR_SET_LIMIT, "d1",
                           "generated Desync1 descriptor table exceeds %u entries",
                           (unsigned)FIRC_STRATEGY_MAX_D1_ENTRIES);
        return FIRC_ERR_LIMIT;
    }
    /* Phase 1: validate every descriptor, collision and metadata budget before
     * touching the catalog or retaining any allocation. */
    d1_meta_text_t meta;
    size_t total_meta = catalog->metadata_bytes;
    size_t total_entry_alloc = 0;
    for (size_t i = 0; i < n; i++) {
        const firc_d1_descriptor_t *desc = firc_d1_builtin_at(i);
        if (desc == NULL) {
            firc_js_error_kind(err, FIRC_STRATEGY_ERROR_OTHER, "d1",
                               "missing Desync1 descriptor");
            return FIRC_ERR_INVAL;
        }
        firc_err_t r = d1_format_meta(desc, &meta, err);
        if (r != FIRC_OK) { return r; }
        char id[FIRC_STRATEGY_ID_BUF];
        format_id(id, FIRC_STRATEGY_ID_PREFIX_D1, desc->digest);
        bool found = false;
        size_t pos = find_pos(catalog, id, &found);
        if (found) {
            const firc_strategy_entry_t *old = catalog->items[pos];
            if (old->source == FIRC_SOURCE_BUILTIN_D1) {
                const firc_d1_descriptor_t *od = old->handle;
                if (od->protocols == desc->protocols && od->slot == desc->slot &&
                    memcmp(od->digest, desc->digest, sizeof desc->digest) == 0) {
                    firc_js_error_kind(err, FIRC_STRATEGY_ERROR_DUPLICATE, "id",
                                       "duplicate built-in Desync1 id %s", id);
                    return FIRC_ERR_EXIST;
                }
            }
            firc_js_error_kind(err, FIRC_STRATEGY_ERROR_DUPLICATE, "id",
                               "built-in Desync1 id collision %s", id);
            return FIRC_ERR_PROTO;
        }
        if (!firc_strategy_limits_serialized_ok(meta.serialized_bytes) ||
            total_meta > FIRC_STRATEGY_SERIALIZED_MAX_BYTES - meta.serialized_bytes) {
            firc_js_error_kind(err, FIRC_STRATEGY_ERROR_SET_LIMIT, "catalog",
                               "catalog metadata exceeds serialized limit");
            return FIRC_ERR_LIMIT;
        }
        total_meta += meta.serialized_bytes;
        total_entry_alloc += meta.allocated_bytes;
    }
    if (catalog->count > FIRC_STRATEGY_MAX_ENTRIES - n ||
        !firc_strategy_limits_entries_ok(catalog->count + n)) {
        firc_js_error_kind(err, FIRC_STRATEGY_ERROR_SET_LIMIT, "catalog",
                           "catalog exceeds %u entries",
                           (unsigned)FIRC_STRATEGY_MAX_ENTRIES);
        return FIRC_ERR_LIMIT;
    }
    /* Phase 2: allocate the new entries and pointer array into private storage.
     * Any failure frees everything and leaves the catalog untouched. */
    size_t new_count = catalog->count + n;
    firc_strategy_entry_t **new_items = malloc(new_count * sizeof *new_items);
    if (new_items == NULL) {
        firc_js_error_kind(err, FIRC_STRATEGY_ERROR_OTHER, "catalog", "%s",
                           firc_err_str(FIRC_ERR_NOMEM));
        return FIRC_ERR_NOMEM;
    }
    firc_strategy_entry_t *new_entries[FIRC_STRATEGY_MAX_D1_ENTRIES];
    size_t made = 0;
    for (size_t i = 0; i < n; i++) {
        const firc_d1_descriptor_t *desc = firc_d1_builtin_at(i);
        firc_err_t r = d1_format_meta(desc, &meta, err);
        if (r == FIRC_OK) { new_entries[i] = d1_entry_alloc(desc, &meta); }
        else { new_entries[i] = NULL; }
        if (new_entries[i] == NULL) {
            for (size_t j = 0; j < made; j++) { entry_free(new_entries[j]); }
            free(new_items);
            if (r == FIRC_OK) {
                firc_js_error_kind(err, FIRC_STRATEGY_ERROR_OTHER, "catalog", "%s",
                                   firc_err_str(FIRC_ERR_NOMEM));
                return FIRC_ERR_NOMEM;
            }
            return r;
        }
        made = i + 1u;
    }
    /* Phase 3: merge sorted pointers and publish atomically. */
    if (catalog->count > 0) {
        memcpy(new_items, catalog->items, catalog->count * sizeof *new_items);
    }
    size_t used = catalog->count;
    for (size_t i = 0; i < n; i++) {
        size_t pos = 0;
        size_t hi = used;
        while (pos < hi) {
            size_t mid = pos + (hi - pos) / 2;
            if (strcmp(new_items[mid]->id, new_entries[i]->id) < 0) {
                pos = mid + 1u;
            } else {
                hi = mid;
            }
        }
        if (pos < used && strcmp(new_items[pos]->id, new_entries[i]->id) == 0) {
            firc_js_error_kind(err, FIRC_STRATEGY_ERROR_DUPLICATE, "id",
                               "duplicate built-in Desync1 id %s", new_entries[i]->id);
            for (size_t j = 0; j < made; j++) { entry_free(new_entries[j]); }
            free(new_items);
            return FIRC_ERR_PROTO;
        }
        memmove(new_items + pos + 1u, new_items + pos, (used - pos) * sizeof *new_items);
        new_items[pos] = new_entries[i];
        used++;
    }
    firc_strategy_entry_t **old_items = catalog->items;
    catalog->items = new_items;
    catalog->cap = new_count;
    catalog->count = new_count;
    (void)total_entry_alloc;
    catalog->metadata_bytes = total_meta;
    free(old_items);
    return FIRC_OK;
}

static bool canon_equal(const firc_d2_strategy_t *a, const firc_d2_strategy_t *b) {
    return a->canonical != NULL && b->canonical != NULL &&
           a->canonical_len == b->canonical_len &&
           memcmp(a->canonical, b->canonical, a->canonical_len) == 0;
}

firc_err_t firc_strategy_catalog_add_d2(firc_strategy_catalog_t *catalog, firc_d2_strategy_t *strategy,
                                        const char *source_name, firc_strategy_error_t *err) {
    firc_strategy_error_clear(err);
    if (catalog == NULL || strategy == NULL) {
        firc_js_error_kind(err, FIRC_STRATEGY_ERROR_OTHER, "catalog", "catalog or strategy is null");
        return FIRC_ERR_INVAL;
    }
    char why[FIRC_STRATEGY_ERR_WHY_MAX] = "";
    firc_err_t verify = firc_d2_strategy_verify(strategy, why, sizeof why);
    if (verify != FIRC_OK) {
        firc_js_error_kind(err, verify == FIRC_ERR_NOMEM ? FIRC_STRATEGY_ERROR_OTHER
                                                         : FIRC_STRATEGY_ERROR_DOC_LIMIT,
                           "id", "strategy integrity error: %s", why);
        return verify;
    }
    bool found = false;
    size_t pos = find_pos(catalog, strategy->id, &found);
    if (found) {
        const firc_strategy_entry_t *old = catalog->items[pos];
        if (old->source == FIRC_SOURCE_EXTERNAL_D2 && old->handle != NULL) {
            const firc_d2_strategy_t *other = old->handle;
            if (canon_equal(other, strategy)) {
                firc_js_error_kind(err, FIRC_STRATEGY_ERROR_DUPLICATE, "id",
                                   "duplicate strategy id %s (%s)", strategy->id,
                                   source_name != NULL ? source_name : "external");
                return FIRC_ERR_EXIST;
            }
        }
        firc_js_error_kind(err, FIRC_STRATEGY_ERROR_DUPLICATE, "id",
                           "strategy id collision %s: canonical content differs (%s)",
                           strategy->id, source_name != NULL ? source_name : "external");
        return FIRC_ERR_PROTO;
    }
    if (!firc_strategy_limits_d2_documents_ok(catalog->d2_docs + 1u)) {
        firc_js_error_kind(err, FIRC_STRATEGY_ERROR_SET_LIMIT, "catalog",
                           "catalog exceeds %u external D2 documents",
                           (unsigned)FIRC_STRATEGY_MAX_D2_DOCUMENTS);
        return FIRC_ERR_LIMIT;
    }
    if (!firc_strategy_limits_entries_ok(catalog->count + 1u)) {
        firc_js_error_kind(err, FIRC_STRATEGY_ERROR_SET_LIMIT, "catalog",
                           "catalog exceeds %u entries", (unsigned)FIRC_STRATEGY_MAX_ENTRIES);
        return FIRC_ERR_LIMIT;
    }
    size_t strategy_resident = firc_d2_strategy_resident_bytes(strategy);
    if (!firc_strategy_limits_strategy_resident_ok(strategy_resident)) {
        firc_js_error_kind(err, FIRC_STRATEGY_ERROR_DOC_LIMIT, "strategy",
                           "strategy resident allocation exceeds %zu bytes",
                           FIRC_D2_STRATEGY_RESIDENT_MAX_BYTES);
        return FIRC_ERR_LIMIT;
    }
    size_t new_sum = catalog->d2_accounted_sum;
    if (strategy_resident > SIZE_MAX - new_sum) {
        firc_js_error_kind(err, FIRC_STRATEGY_ERROR_SET_LIMIT, "catalog",
                           "D2 resident set exceeds %zu bytes",
                           FIRC_D2_SET_RESIDENT_MAX_BYTES);
        return FIRC_ERR_LIMIT;
    }
    new_sum += strategy_resident;
    size_t new_set = firc_d2_set_accounted_bytes(catalog->d2_docs + 1u, new_sum);
    if (!firc_strategy_limits_d2_set_resident_ok(new_set)) {
        firc_js_error_kind(err, FIRC_STRATEGY_ERROR_SET_LIMIT, "catalog",
                           "D2 resident set exceeds %zu bytes",
                           FIRC_D2_SET_RESIDENT_MAX_BYTES);
        return FIRC_ERR_LIMIT;
    }
    size_t new_meta = metadata_serialized_bytes(strategy->name, strategy->description, strategy->tags,
                                                strategy->n_tags);
    size_t ir_wire = firc_d2_ir_wire_encoded_bytes(strategy->ir);
    size_t new_payload = strategy->canonical_len + ir_wire;
    size_t total_meta = catalog->metadata_bytes > SIZE_MAX - new_meta
                            ? SIZE_MAX
                            : catalog->metadata_bytes + new_meta;
    size_t total_payload = catalog->serialized_payload_bytes > SIZE_MAX - new_payload
                               ? SIZE_MAX
                               : catalog->serialized_payload_bytes + new_payload;
    if (!firc_strategy_limits_serialized_ok(total_meta) ||
        !firc_strategy_limits_serialized_ok(total_payload) ||
        total_meta > FIRC_STRATEGY_SERIALIZED_MAX_BYTES - total_payload) {
        firc_js_error_kind(err, FIRC_STRATEGY_ERROR_SET_LIMIT, "catalog",
                           "catalog serialized/metadata exceeds limit");
        return FIRC_ERR_LIMIT;
    }
    firc_strategy_entry_t *entry = calloc(1, sizeof *entry);
    if (entry == NULL) {
        firc_js_error_kind(err, FIRC_STRATEGY_ERROR_OTHER, "catalog", "%s",
                           firc_err_str(FIRC_ERR_NOMEM));
        return FIRC_ERR_NOMEM;
    }
    memcpy(entry->id, strategy->id, sizeof entry->id);
    memcpy(entry->id_digest, strategy->id_digest, sizeof entry->id_digest);
    entry->engine = FIRC_ENGINE_DESYNC2;
    entry->source = FIRC_SOURCE_EXTERNAL_D2;
    entry->protocols = strategy->protocols;
    entry->valid = true;
    entry->compatible = true;
    entry->unavailable_reason[0] = '\0';
    entry->name = firc_strategy_dup_text(strategy->name);
    entry->description = firc_strategy_dup_text(strategy->description);
    if (entry->name == NULL || entry->description == NULL ||
        !dup_tags((char *const *)strategy->tags, strategy->n_tags, &entry->tags)) {
        free_meta(entry);
        free(entry);
        firc_js_error_kind(err, FIRC_STRATEGY_ERROR_OTHER, "catalog", "%s",
                           firc_err_str(FIRC_ERR_NOMEM));
        return FIRC_ERR_NOMEM;
    }
    entry->n_tags = strategy->n_tags;
    entry->handle = strategy;
    firc_err_t r = catalog_insert(catalog, entry, source_name, err);
    if (r != FIRC_OK) {
        free_meta(entry);
        free(entry);
        return r;
    }
    catalog->d2_docs++;
    catalog->d2_accounted_sum = new_sum;
    catalog->metadata_bytes = total_meta;
    catalog->serialized_payload_bytes = total_payload;
    return FIRC_OK;
}

firc_err_t firc_strategy_catalog_add_d2_json(firc_strategy_catalog_t *catalog, const char *body,
                                             size_t len, const char *source_name,
                                             firc_strategy_error_t *err) {
    firc_strategy_error_clear(err);
    if (catalog == NULL) {
        firc_js_error_kind(err, FIRC_STRATEGY_ERROR_OTHER, "catalog", "catalog is null");
        return FIRC_ERR_INVAL;
    }
    firc_d2_strategy_t *strategy = NULL;
    firc_err_t r = firc_d2_strategy_compile(body, len, &strategy, err);
    if (r != FIRC_OK) { return r; }
    r = firc_strategy_catalog_add_d2(catalog, strategy, source_name, err);
    if (r != FIRC_OK) {
        firc_d2_strategy_free(strategy);
        return r;
    }
    return FIRC_OK;
}

size_t firc_strategy_catalog_count(const firc_strategy_catalog_t *catalog) {
    return catalog != NULL ? catalog->count : 0;
}

const firc_strategy_entry_t *firc_strategy_catalog_at(const firc_strategy_catalog_t *catalog, size_t index) {
    if (catalog == NULL || index >= catalog->count) { return NULL; }
    return catalog->items[index];
}

const firc_strategy_entry_t *firc_strategy_catalog_find(const firc_strategy_catalog_t *catalog,
                                                        const char *id) {
    if (catalog == NULL || id == NULL) { return NULL; }
    bool found = false;
    size_t pos = find_pos(catalog, id, &found);
    return found ? catalog->items[pos] : NULL;
}

size_t firc_strategy_catalog_d2_resident_bytes(const firc_strategy_catalog_t *catalog) {
    if (catalog == NULL) { return 0u; }
    return firc_d2_set_accounted_bytes(catalog->d2_docs, catalog->d2_accounted_sum);
}

size_t firc_strategy_catalog_resident_bytes(const firc_strategy_catalog_t *catalog) {
    if (catalog == NULL) { return 0u; }
    size_t total = sizeof *catalog;
    if (catalog->cap > 0) {
        if (catalog->cap > SIZE_MAX / sizeof(firc_strategy_entry_t *)) { return SIZE_MAX; }
        if (total > SIZE_MAX - catalog->cap * sizeof(firc_strategy_entry_t *)) { return SIZE_MAX; }
        total += catalog->cap * sizeof(firc_strategy_entry_t *);
    }
    for (size_t i = 0; i < catalog->count; i++) {
        const firc_strategy_entry_t *e = catalog->items[i];
        size_t add;
        if (e->source == FIRC_SOURCE_EXTERNAL_D2) {
            add = firc_d2_strategy_resident_bytes((const firc_d2_strategy_t *)e->handle);
        } else {
            add = entry_allocated_bytes(e->name, e->description, e->tags, e->n_tags);
        }
        if (add > SIZE_MAX - total) { return SIZE_MAX; }
        total += add;
    }
    return total;
}

/* ---- atomic full catalog load ------------------------------------------ */

static void copy_diag(char *dst, size_t cap, const char *src) {
    if (dst == NULL || cap == 0) { return; }
    size_t i = 0;
    if (src != NULL) {
        while (src[i] != '\0' && i + 1u < cap) {
            dst[i] = src[i];
            i++;
        }
    }
    dst[i] = '\0';
}

typedef struct staged_slot {
    firc_d2_strategy_t *s;
    size_t source_index;
} staged_slot_t;

static int staged_cmp(const void *pa, const void *pb) {
    const staged_slot_t *a = pa;
    const staged_slot_t *b = pb;
    int c = strcmp(a->s->id, b->s->id);
    if (c != 0) { return c; }
    if (a->s->canonical_len != b->s->canonical_len) {
        return a->s->canonical_len < b->s->canonical_len ? -1 : 1;
    }
    if (a->s->canonical_len > 0) {
        c = memcmp(a->s->canonical, b->s->canonical, a->s->canonical_len);
        if (c != 0) { return c < 0 ? -1 : 1; }
    }
    return 0;
}

static size_t sat_add_size(size_t a, size_t b) {
    if (a > SIZE_MAX - b) { return SIZE_MAX; }
    return a + b;
}

static firc_strategy_entry_t *d2_entry_shell_alloc(firc_d2_strategy_t *strategy) {
    firc_strategy_entry_t *entry = calloc(1, sizeof *entry);
    if (entry == NULL) { return NULL; }
    memcpy(entry->id, strategy->id, sizeof entry->id);
    memcpy(entry->id_digest, strategy->id_digest, sizeof entry->id_digest);
    entry->engine = FIRC_ENGINE_DESYNC2;
    entry->source = FIRC_SOURCE_EXTERNAL_D2;
    entry->protocols = strategy->protocols;
    entry->valid = true;
    entry->compatible = true;
    entry->unavailable_reason[0] = '\0';
    entry->name = firc_strategy_dup_text(strategy->name);
    entry->description = firc_strategy_dup_text(strategy->description);
    if (entry->name == NULL || entry->description == NULL ||
        !dup_tags((char *const *)strategy->tags, strategy->n_tags, &entry->tags)) {
        free_meta(entry);
        free(entry);
        return NULL;
    }
    entry->n_tags = strategy->n_tags;
    entry->handle = strategy;
    return entry;
}

static int doc_error_rank(firc_err_t err) {
    switch (err) {
    case FIRC_ERR_LIMIT: return 5;
    case FIRC_ERR_NOMEM: return 4;
    case FIRC_ERR_INVAL: return 3;
    case FIRC_ERR_PROTO: return 2;
    case FIRC_ERR_EXIST: return 1;
    default: return 0;
    }
}

static firc_strategy_error_kind_t source_result_kind(firc_err_t code,
                                                      firc_strategy_error_kind_t kind) {
    if (code == FIRC_ERR_NOMEM) { return FIRC_STRATEGY_ERROR_OTHER; }
    if (kind != FIRC_STRATEGY_ERROR_NONE) { return kind; }
    return FIRC_STRATEGY_ERROR_DOC_LIMIT;
}

firc_err_t firc_strategy_catalog_load_d2_batch(firc_strategy_catalog_t *catalog,
                                               const firc_strategy_d2_source_t *sources,
                                               size_t source_count,
                                               firc_strategy_source_result_t *results,
                                               firc_strategy_error_t *err) {
    firc_strategy_error_clear(err);
    if (catalog == NULL || (sources == NULL && source_count > 0)) {
        firc_js_error_kind(err, FIRC_STRATEGY_ERROR_OTHER, "catalog", "invalid batch load argument");
        return FIRC_ERR_INVAL;
    }
    if (source_count == 0) { return FIRC_OK; }
    for (size_t i = 0; i < source_count; i++) {
        if (results != NULL) {
            memset(&results[i], 0, sizeof results[i]);
            results[i].kind = FIRC_STRATEGY_ERROR_NONE;
        }
    }
    staged_slot_t staged[FIRC_STRATEGY_MAX_D2_DOCUMENTS];
    size_t staged_n = 0;
    bool overflow_valid = false;
    int best_rank = -1;
    firc_err_t best_code = FIRC_OK;
    firc_strategy_error_kind_t best_kind = FIRC_STRATEGY_ERROR_NONE;
    char best_field[FIRC_STRATEGY_ERR_FIELD_MAX] = "";
    char best_why[FIRC_STRATEGY_ERR_WHY_MAX] = "";
    for (size_t i = 0; i < source_count; i++) {
        firc_d2_strategy_t *s = NULL;
        firc_strategy_error_t cerr;
        firc_strategy_error_clear(&cerr);
        firc_err_t r = firc_d2_strategy_compile(sources[i].body, sources[i].len, &s, &cerr);
        if (r == FIRC_OK && s != NULL) {
            char vwhy[FIRC_STRATEGY_ERR_WHY_MAX] = "";
            firc_err_t vr = firc_d2_strategy_verify(s, vwhy, sizeof vwhy);
            if (vr != FIRC_OK) {
                firc_d2_strategy_free(s);
                s = NULL;
                r = vr;
                firc_strategy_error_set(&cerr,
                                        vr == FIRC_ERR_NOMEM ? FIRC_STRATEGY_ERROR_OTHER
                                                             : FIRC_STRATEGY_ERROR_DOC_LIMIT,
                                        "strategy", vwhy);
            }
        }
        if (r != FIRC_OK || s == NULL) {
            firc_strategy_error_kind_t rkind = source_result_kind(r, cerr.kind);
            if (results != NULL) {
                results[i].error = r;
                results[i].kind = rkind;
                results[i].valid = false;
                results[i].staged = false;
                copy_diag(results[i].field, sizeof results[i].field, cerr.field);
                copy_diag(results[i].why, sizeof results[i].why, cerr.why);
            }
            int rank = doc_error_rank(r);
            if (rank > best_rank ||
                (rank == best_rank && rank >= 0 &&
                 (strcmp(cerr.field, best_field) < 0 ||
                  (strcmp(cerr.field, best_field) == 0 &&
                   strcmp(cerr.why, best_why) < 0)))) {
                best_rank = rank;
                best_code = r;
                best_kind = rkind;
                copy_diag(best_field, sizeof best_field, cerr.field);
                copy_diag(best_why, sizeof best_why, cerr.why);
            }
            continue;
        }
        if (results != NULL) {
            results[i].error = FIRC_OK;
            results[i].kind = FIRC_STRATEGY_ERROR_NONE;
            results[i].valid = true;
            results[i].staged = false;
            memcpy(results[i].id, s->id, sizeof results[i].id);
        }
        if (staged_n < FIRC_STRATEGY_MAX_D2_DOCUMENTS) {
            staged[staged_n].s = s;
            staged[staged_n].source_index = i;
            staged_n++;
        } else {
            overflow_valid = true;
            firc_d2_strategy_free(s);
        }
    }
    if (staged_n > 1) { qsort(staged, staged_n, sizeof staged[0], staged_cmp); }
    bool any_dup = false;
    bool any_collision = false;
    char first_dup_id[FIRC_STRATEGY_ID_BUF] = "";
    char first_collision_id[FIRC_STRATEGY_ID_BUF] = "";
    size_t unique_count = 0;
    size_t meta_sum = 0;
    size_t payload_sum = 0;
    size_t d2_sum = catalog->d2_accounted_sum;
    for (size_t i = 0; i < staged_n;) {
        size_t j = i + 1u;
        while (j < staged_n && strcmp(staged[j].s->id, staged[i].s->id) == 0) { j++; }
        bool existing = false;
        (void)find_pos(catalog, staged[i].s->id, &existing);
        firc_err_t dup_code = FIRC_OK;
        bool group_collision = false;
        char dup_why[FIRC_STRATEGY_ERR_WHY_MAX] = "";
        if (existing) {
            const firc_strategy_entry_t *old = firc_strategy_catalog_find(catalog, staged[i].s->id);
            bool same = old != NULL && old->source == FIRC_SOURCE_EXTERNAL_D2 && old->handle != NULL &&
                        canon_equal((const firc_d2_strategy_t *)old->handle, staged[i].s);
            dup_code = same ? FIRC_ERR_EXIST : FIRC_ERR_PROTO;
            group_collision = !same;
            if (same) {
                snprintf(dup_why, sizeof dup_why, "duplicate strategy id %s", staged[i].s->id);
            } else {
                snprintf(dup_why, sizeof dup_why,
                         "strategy id collision %s: canonical content differs", staged[i].s->id);
            }
        } else if (j - i > 1u) {
            bool all_same = true;
            for (size_t k = i + 1u; k < j; k++) {
                if (!canon_equal(staged[i].s, staged[k].s)) { all_same = false; }
            }
            dup_code = all_same ? FIRC_ERR_EXIST : FIRC_ERR_PROTO;
            group_collision = !all_same;
            if (all_same) {
                snprintf(dup_why, sizeof dup_why, "duplicate strategy id %s in load batch",
                         staged[i].s->id);
            } else {
                snprintf(dup_why, sizeof dup_why,
                         "strategy id collision %s: canonical content differs in load batch",
                         staged[i].s->id);
            }
        }
        if (dup_code != FIRC_OK) {
            any_dup = true;
            if (group_collision) {
                any_collision = true;
                if (first_collision_id[0] == '\0') {
                    memcpy(first_collision_id, staged[i].s->id, sizeof first_collision_id);
                }
            } else if (first_dup_id[0] == '\0') {
                memcpy(first_dup_id, staged[i].s->id, sizeof first_dup_id);
            }
            for (size_t k = i; k < j; k++) {
                if (results != NULL) {
                    size_t ri = staged[k].source_index;
                    results[ri].error = dup_code;
                    results[ri].kind = FIRC_STRATEGY_ERROR_DUPLICATE;
                    results[ri].valid = true;
                    results[ri].staged = false;
                    copy_diag(results[ri].field, sizeof results[ri].field, "id");
                    copy_diag(results[ri].why, sizeof results[ri].why, dup_why);
                }
            }
        } else {
            unique_count++;
            size_t u = firc_d2_strategy_resident_bytes(staged[i].s);
            d2_sum = sat_add_size(d2_sum, u);
            size_t m = metadata_serialized_bytes(staged[i].s->name, staged[i].s->description,
                                                 staged[i].s->tags, staged[i].s->n_tags);
            meta_sum = sat_add_size(meta_sum, m);
            size_t p = firc_d2_ir_wire_encoded_bytes(staged[i].s->ir) +
                       staged[i].s->canonical_len;
            payload_sum = sat_add_size(payload_sum, p);
        }
        i = j;
    }
    size_t total_d2_docs = catalog->d2_docs + unique_count;
    size_t total_entries = catalog->count + unique_count;
    size_t total_set = firc_d2_set_accounted_bytes(total_d2_docs, d2_sum);
    size_t total_meta = sat_add_size(catalog->metadata_bytes, meta_sum);
    size_t total_payload = sat_add_size(catalog->serialized_payload_bytes, payload_sum);
    bool set_docs = overflow_valid ||
                    !firc_strategy_limits_d2_documents_ok(total_d2_docs);
    bool set_entries = !firc_strategy_limits_entries_ok(total_entries);
    bool set_resident = !firc_strategy_limits_d2_set_resident_ok(total_set) || d2_sum == SIZE_MAX;
    bool set_serialized = !firc_strategy_limits_serialized_ok(total_meta) ||
                          !firc_strategy_limits_serialized_ok(total_payload) ||
                          total_meta > FIRC_STRATEGY_SERIALIZED_MAX_BYTES - total_payload;
    if (set_docs || set_entries || set_resident || set_serialized) {
        for (size_t i = 0; i < staged_n; i++) { firc_d2_strategy_free(staged[i].s); }
        if (set_docs) {
            firc_js_error_kind(err, FIRC_STRATEGY_ERROR_SET_LIMIT, "catalog",
                               "catalog exceeds %u external D2 documents",
                               (unsigned)FIRC_STRATEGY_MAX_D2_DOCUMENTS);
        } else if (set_entries) {
            firc_js_error_kind(err, FIRC_STRATEGY_ERROR_SET_LIMIT, "catalog",
                               "catalog exceeds %u entries",
                               (unsigned)FIRC_STRATEGY_MAX_ENTRIES);
        } else if (set_resident) {
            firc_js_error_kind(err, FIRC_STRATEGY_ERROR_SET_LIMIT, "catalog",
                               "D2 resident set exceeds %zu bytes",
                               FIRC_D2_SET_RESIDENT_MAX_BYTES);
        } else {
            firc_js_error_kind(err, FIRC_STRATEGY_ERROR_SET_LIMIT, "catalog",
                               "catalog serialized/metadata exceeds limit");
        }
        return FIRC_ERR_LIMIT;
    }
    if (any_dup) {
        for (size_t i = 0; i < staged_n; i++) { firc_d2_strategy_free(staged[i].s); }
        char why[FIRC_STRATEGY_ERR_WHY_MAX];
        if (any_collision) {
            snprintf(why, sizeof why, "strategy id collision %s: canonical content differs",
                     first_collision_id);
            firc_strategy_error_set(err, FIRC_STRATEGY_ERROR_DUPLICATE, "id", why);
            return FIRC_ERR_PROTO;
        }
        snprintf(why, sizeof why, "duplicate strategy id %s", first_dup_id);
        firc_strategy_error_set(err, FIRC_STRATEGY_ERROR_DUPLICATE, "id", why);
        return FIRC_ERR_EXIST;
    }
    if (best_rank >= 0) {
        for (size_t i = 0; i < staged_n; i++) { firc_d2_strategy_free(staged[i].s); }
        firc_strategy_error_set(err,
                                best_kind != FIRC_STRATEGY_ERROR_NONE
                                    ? best_kind
                                    : source_result_kind(best_code, FIRC_STRATEGY_ERROR_NONE),
                                best_field, best_why);
        return best_code;
    }
    if (staged_n == 0) { return FIRC_OK; }
    size_t new_count = catalog->count + staged_n;
    firc_strategy_entry_t **new_items = malloc(new_count * sizeof *new_items);
    if (new_items == NULL) {
        for (size_t i = 0; i < staged_n; i++) { firc_d2_strategy_free(staged[i].s); }
        firc_js_error_kind(err, FIRC_STRATEGY_ERROR_OTHER, "catalog", "%s",
                           firc_err_str(FIRC_ERR_NOMEM));
        return FIRC_ERR_NOMEM;
    }
    firc_strategy_entry_t *new_entries[FIRC_STRATEGY_MAX_D2_DOCUMENTS];
    size_t made = 0;
    for (size_t i = 0; i < staged_n; i++) {
        new_entries[i] = d2_entry_shell_alloc(staged[i].s);
        if (new_entries[i] == NULL) {
            for (size_t j = 0; j < made; j++) {
                free_meta(new_entries[j]);
                free(new_entries[j]);
            }
            free(new_items);
            for (size_t j = 0; j < staged_n; j++) { firc_d2_strategy_free(staged[j].s); }
            firc_js_error_kind(err, FIRC_STRATEGY_ERROR_OTHER, "catalog", "%s",
                               firc_err_str(FIRC_ERR_NOMEM));
            return FIRC_ERR_NOMEM;
        }
        made = i + 1u;
    }
    size_t ai = 0, bi = 0, out = 0;
    while (ai < catalog->count && bi < staged_n) {
        if (strcmp(catalog->items[ai]->id, new_entries[bi]->id) < 0) {
            new_items[out++] = catalog->items[ai++];
        } else {
            new_items[out++] = new_entries[bi++];
        }
    }
    while (ai < catalog->count) { new_items[out++] = catalog->items[ai++]; }
    while (bi < staged_n) { new_items[out++] = new_entries[bi++]; }
    firc_strategy_entry_t **old_items = catalog->items;
    catalog->items = new_items;
    catalog->cap = new_count;
    catalog->count = new_count;
    catalog->d2_docs += staged_n;
    catalog->d2_accounted_sum = d2_sum;
    catalog->metadata_bytes = total_meta;
    catalog->serialized_payload_bytes = total_payload;
    free(old_items);
    if (results != NULL) {
        for (size_t i = 0; i < staged_n; i++) {
            results[staged[i].source_index].staged = true;
        }
    }
    return FIRC_OK;
}
