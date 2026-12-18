#ifndef FIRC_TEST_STRATEGY_UTIL_H
#define FIRC_TEST_STRATEGY_UTIL_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "tmpdirs.h"
#include "firc/strategy.h"
#include "firc/strategy_snapshot.h"
#include "firc/strategy_snapshot_host.h"

#define STRAT_TEST_D2_DOC                                                                              \
    "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\","                                        \
    "\"metadata\":{\"name\":\"Test Split\",\"description\":\"split\",\"tags\":[\"tls\"]},"           \
    "\"assets\":{},\"definition\":{\"schema\":\"desync2/v1\",\"profiles\":["                          \
    "{\"network\":\"tcp\",\"stages\":[{\"kind\":\"split\",\"pos\":\"1,midsld\"}]}]}}"

#define STRAT_TEST_D2_RAW_DOC                                                                          \
    "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\","                                        \
    "\"metadata\":{\"name\":\"Raw Fake\"},"                                                           \
    "\"assets\":{\"f\":\"hex:1603010001\"},"                                                          \
    "\"definition\":{\"schema\":\"desync2/v1\",\"profiles\":["                                        \
    "{\"network\":\"tcp\",\"stages\":[{\"kind\":\"fake\",\"blob\":\"f\"}]}]}}"

static inline char *strat_test_make_dir(void) {
    char tmpl[] = "/tmp/firc_strat_util_XXXXXX";
    char *d = tmpdirs_make(tmpl);
    return d != NULL ? strdup(d) : NULL;
}

static inline bool strat_test_write(const char *dir, const char *name, const char *text) {
    char path[512];
    int n = snprintf(path, sizeof path, "%s/%s", dir, name);
    if (n <= 0 || (size_t)n >= sizeof path) { return false; }
    FILE *f = fopen(path, "wb");
    if (f == NULL) { return false; }
    size_t len = strlen(text);
    bool ok = fwrite(text, 1u, len, f) == len;
    if (fclose(f) != 0) { ok = false; }
    return ok;
}

/* Loads a host snapshot from a fresh temp dir: D1-only when d2_doc is NULL, D1 + one D2 document otherwise. */
static inline firc_strategy_snapshot_host_t *strat_test_host(const char *d2_doc) {
    char *dir = strat_test_make_dir();
    if (dir == NULL) { return NULL; }
    bool ok = d2_doc == NULL || strat_test_write(dir, "one.json", d2_doc);
    firc_strategy_snapshot_host_t *host = ok ? firc_strategy_snapshot_host_load(dir) : NULL;
    free(dir);
    return host;
}

static inline const firc_snapshot_t *strat_test_snap(const firc_strategy_snapshot_host_t *host) {
    return firc_strategy_snapshot_host_snapshot(host);
}

static inline const firc_snapshot_entry_t *strat_test_d1(const firc_snapshot_t *snap, uint32_t proto,
                                                         uint8_t slot) {
    if (snap == NULL || snap->entries == NULL) { return NULL; }
    for (size_t i = 0; i < snap->count; i++) {
        const firc_snapshot_entry_t *e = &snap->entries[i];
        if (e->source == FIRC_SOURCE_BUILTIN_D1 && e->engine == FIRC_ENGINE_DESYNC1 && e->d1.protocols == proto &&
            e->d1.slot == slot && e->protocols == proto) {
            return e;
        }
    }
    return NULL;
}

static inline const firc_snapshot_entry_t *strat_test_d2(const firc_snapshot_t *snap) {
    if (snap == NULL || snap->entries == NULL) { return NULL; }
    for (size_t i = 0; i < snap->count; i++) {
        if (snap->entries[i].source == FIRC_SOURCE_EXTERNAL_D2) { return &snap->entries[i]; }
    }
    return NULL;
}

static inline const firc_snapshot_entry_t *strat_test_find(const firc_snapshot_t *snap, const char *id) {
    if (snap == NULL || snap->entries == NULL || id == NULL) { return NULL; }
    for (size_t i = 0; i < snap->count; i++) {
        if (strcmp(snap->entries[i].id, id) == 0) { return &snap->entries[i]; }
    }
    return NULL;
}

/* Shallow copy of entries for artificial-compat/static mutation tests; strings stay owned by base. */
static inline firc_snapshot_entry_t *strat_test_clone_entries(const firc_snapshot_t *base, firc_snapshot_t *out) {
    memset(out, 0, sizeof *out);
    if (base == NULL || base->entries == NULL || base->count == 0) { return NULL; }
    firc_snapshot_entry_t *v = malloc(base->count * sizeof *v);
    if (v == NULL) { return NULL; }
    memcpy(v, base->entries, base->count * sizeof *v);
    out->abi_version = base->abi_version;
    out->count = base->count;
    out->entries = v;
    return v;
}

#endif /* FIRC_TEST_STRATEGY_UTIL_H */
