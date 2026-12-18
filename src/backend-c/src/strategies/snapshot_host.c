#include "firc/strategy_snapshot_host.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "firc/log.h"
#include "firc/paths.h"
#include "firc/strategy.h"
#include "firc/strategy_compat.h"
#include "firc/strategy_limits.h"

struct firc_strategy_snapshot_host {
    firc_snapshot_t snapshot;
    uint8_t *serialized;
    size_t serialized_len;
};

typedef struct d2_name_list {
    char **names;
    size_t count;
    size_t cap;
} d2_name_list_t;

typedef enum d2_file_status {
    D2_FILE_OK = 0,
    D2_FILE_SKIP,
    D2_FILE_NOMEM
} d2_file_status_t;

static const char *kind_label(firc_strategy_error_kind_t kind) {
    switch (kind) {
    case FIRC_STRATEGY_ERROR_DOC_LIMIT: return "DOC_LIMIT";
    case FIRC_STRATEGY_ERROR_SET_LIMIT: return "SET_LIMIT";
    case FIRC_STRATEGY_ERROR_DUPLICATE: return "DUPLICATE";
    case FIRC_STRATEGY_ERROR_OTHER: return "OTHER";
    case FIRC_STRATEGY_ERROR_NONE: return "NONE";
    }
    return "UNKNOWN";
}

static void free_name_list(d2_name_list_t *list) {
    if (list == NULL) { return; }
    for (size_t i = 0; i < list->count; i++) { free(list->names[i]); }
    free(list->names);
    list->names = NULL;
    list->count = 0;
    list->cap = 0;
}

static bool name_list_add(d2_name_list_t *list, const char *name) {
    if (list->count == list->cap) {
        if (list->cap > SIZE_MAX / 2u / sizeof *list->names) { return false; }
        size_t new_cap = list->cap == 0 ? 16u : list->cap * 2u;
        char **grown = realloc(list->names, new_cap * sizeof *grown);
        if (grown == NULL) { return false; }
        list->names = grown;
        list->cap = new_cap;
    }
    size_t n = strlen(name);
    char *copy = malloc(n + 1u);
    if (copy == NULL) { return false; }
    memcpy(copy, name, n + 1u);
    list->names[list->count++] = copy;
    return true;
}

static int name_cmp(const void *pa, const void *pb) {
    const char *const *a = pa;
    const char *const *b = pb;
    return strcmp(*a, *b);
}

static char *path_join(const char *dir, const char *name) {
    size_t dlen = strlen(dir);
    size_t nlen = strlen(name);
    if (nlen > SIZE_MAX - 2u || dlen > SIZE_MAX - nlen - 2u) { return NULL; }
    size_t total = dlen + 1u + nlen + 1u;
    char *path = malloc(total);
    if (path == NULL) { return NULL; }
    memcpy(path, dir, dlen);
    path[dlen] = '/';
    memcpy(path + dlen + 1u, name, nlen);
    path[dlen + 1u + nlen] = '\0';
    return path;
}

static bool make_d1_catalog(firc_strategy_catalog_t **out) {
    firc_strategy_error_t err;
    firc_strategy_error_clear(&err);
    firc_strategy_catalog_t *cat = firc_strategy_catalog_new();
    if (cat == NULL) {
        FIRC_ERROR("strategies: out of memory creating catalog");
        return false;
    }
    if (firc_strategy_catalog_add_builtin_d1(cat, &err) != FIRC_OK) {
        FIRC_ERROR("strategies: built-in descriptors failed: %s: %s: %s", kind_label(err.kind),
                   err.field[0] != '\0' ? err.field : "-",
                   err.why[0] != '\0' ? err.why : "-");
        firc_strategy_catalog_free(cat);
        return false;
    }
    *out = cat;
    return true;
}

/*
 * Scans `dir` for visible regular *.json candidate names and sorts them bytewise
 * before any parse.  A missing/unreadable directory sets *dir_failed (the
 * caller then publishes D1-only); the function returns false only on OOM.
 */
static bool collect_d2_names(const char *dir, d2_name_list_t *out, bool *dir_failed) {
    *dir_failed = false;
    DIR *dp = opendir(dir);
    if (dp == NULL) {
        if (errno == ENOENT) {
            FIRC_INFO("strategies: directory %s not found; using built-in Desync1 strategies only", dir);
        } else {
            FIRC_WARN("strategies: cannot open directory %s: %s; using built-in Desync1 strategies only", dir,
                      strerror(errno));
        }
        *dir_failed = true;
        return true;
    }
    bool oom = false;
    errno = 0;
    for (;;) {
        struct dirent *entry = readdir(dp);
        if (entry == NULL) { break; }
        const char *name = entry->d_name;
        size_t len = strlen(name);
        bool candidate = name[0] != '.' && len >= 5u && strcmp(name + len - 5u, ".json") == 0;
        if (candidate && !name_list_add(out, name)) {
            oom = true;
            break;
        }
        errno = 0;
    }
    int read_errno = errno;
    closedir(dp);
    if (oom) {
        free_name_list(out);
        return false;
    }
    if (read_errno != 0) {
        FIRC_WARN("strategies: cannot read directory %s: %s; using built-in Desync1 strategies only", dir,
                  strerror(read_errno));
        free_name_list(out);
        *dir_failed = true;
        return true;
    }
    if (out->count > 1u) {
        qsort(out->names, out->count, sizeof out->names[0], name_cmp);
    }
    return true;
}

/*
 * Reads one candidate D2 file with the P1 serialized limit enforced before any
 * read.  Diagnostic failures are logged per document and reported as SKIP;
 * allocation failure is reported as NOMEM so the loader can fail closed.
 */
static d2_file_status_t read_d2_file(const char *path, char **out_body, size_t *out_len) {
    struct stat st;
    if (lstat(path, &st) != 0) {
        FIRC_WARN("strategies: %s: cannot stat: %s; skipped", path, strerror(errno));
        return D2_FILE_SKIP;
    }
    if (S_ISLNK(st.st_mode)) {
        FIRC_INFO("strategies: %s: skipped symlink", path);
        return D2_FILE_SKIP;
    }
    if (!S_ISREG(st.st_mode)) {
        FIRC_INFO("strategies: %s: skipped non-regular file", path);
        return D2_FILE_SKIP;
    }
    if (st.st_size < 0 || (uintmax_t)st.st_size > (uintmax_t)FIRC_STRATEGY_SERIALIZED_MAX_BYTES ||
        !firc_strategy_limits_serialized_ok((size_t)st.st_size)) {
        FIRC_WARN("strategies: %s: DOC_LIMIT: file size %lld exceeds serialized limit %zu; skipped", path,
                  (long long)st.st_size, FIRC_STRATEGY_SERIALIZED_MAX_BYTES);
        return D2_FILE_SKIP;
    }
    int flags = O_RDONLY;
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
    int fd = open(path, flags);
    if (fd < 0) {
        FIRC_WARN("strategies: %s: cannot open: %s; skipped", path, strerror(errno));
        return D2_FILE_SKIP;
    }
    struct stat fst;
    if (fstat(fd, &fst) != 0) {
        FIRC_WARN("strategies: %s: cannot stat open file: %s; skipped", path, strerror(errno));
        (void)close(fd);
        return D2_FILE_SKIP;
    }
    if (!S_ISREG(fst.st_mode)) {
        FIRC_INFO("strategies: %s: skipped non-regular file", path);
        (void)close(fd);
        return D2_FILE_SKIP;
    }
    if (fst.st_size < 0 || (uintmax_t)fst.st_size > (uintmax_t)FIRC_STRATEGY_SERIALIZED_MAX_BYTES ||
        !firc_strategy_limits_serialized_ok((size_t)fst.st_size)) {
        FIRC_WARN("strategies: %s: DOC_LIMIT: file size %lld exceeds serialized limit %zu; skipped", path,
                  (long long)fst.st_size, FIRC_STRATEGY_SERIALIZED_MAX_BYTES);
        (void)close(fd);
        return D2_FILE_SKIP;
    }
    size_t len = (size_t)fst.st_size;
    if (len > SIZE_MAX - 1u) {
        (void)close(fd);
        return D2_FILE_NOMEM;
    }
    char *buf = malloc(len + 1u);
    if (buf == NULL) {
        (void)close(fd);
        return D2_FILE_NOMEM;
    }
    size_t got = 0;
    while (got < len) {
        ssize_t n = read(fd, buf + got, len - got);
        if (n < 0) {
            if (errno == EINTR) { continue; }
            FIRC_WARN("strategies: %s: read failed: %s; skipped", path, strerror(errno));
            free(buf);
            (void)close(fd);
            return D2_FILE_SKIP;
        }
        if (n == 0) { break; }
        got += (size_t)n;
    }
    if (got != len) {
        FIRC_WARN("strategies: %s: short read (%zu of %zu bytes); skipped", path, got, len);
        free(buf);
        (void)close(fd);
        return D2_FILE_SKIP;
    }
    for (;;) {
        char extra = 0;
        ssize_t n = read(fd, &extra, 1u);
        if (n < 0) {
            if (errno == EINTR) { continue; }
            FIRC_WARN("strategies: %s: read failed: %s; skipped", path, strerror(errno));
            free(buf);
            (void)close(fd);
            return D2_FILE_SKIP;
        }
        if (n > 0) {
            FIRC_WARN("strategies: %s: DOC_LIMIT: file changed while reading; skipped", path);
            free(buf);
            (void)close(fd);
            return D2_FILE_SKIP;
        }
        break;
    }
    (void)close(fd);
    buf[len] = '\0';
    *out_body = buf;
    *out_len = len;
    return D2_FILE_OK;
}

/*
 * One-time catalog -> P1 snapshot conversion.  Always releases `cat` before
 * decoding so the staging catalog and decoded snapshot are never live together.
 * On success the exact encode buffer is returned to the caller (retained by
 * the host, never re-encoded); on failure it is freed and *out_bytes is NULL.
 */
static firc_err_t snapshot_from_catalog(firc_strategy_catalog_t *cat, firc_snapshot_t *out,
                                        uint8_t **out_bytes, size_t *out_len,
                                        firc_strategy_error_t *err) {
    uint8_t *bytes = NULL;
    size_t len = 0;
    *out_bytes = NULL;
    *out_len = 0;
    firc_err_t r = firc_strategy_snapshot_encode(cat, &bytes, &len, err);
    firc_strategy_catalog_free(cat);
    if (r != FIRC_OK) {
        free(bytes);
        return r;
    }
    r = firc_strategy_snapshot_decode(bytes, len, out, err);
    if (r != FIRC_OK) {
        free(bytes);
        return r;
    }
    *out_bytes = bytes;
    *out_len = len;
    return FIRC_OK;
}

firc_strategy_snapshot_host_t *firc_strategy_snapshot_host_load(const char *dir) {
    if (dir == NULL || dir[0] == '\0') { dir = firc_strategies_dir(); }
    firc_strategy_catalog_t *cat = NULL;
    if (!make_d1_catalog(&cat)) { return NULL; }

    d2_name_list_t names = {0};
    bool dir_failed = false;
    if (!collect_d2_names(dir, &names, &dir_failed)) {
        firc_strategy_catalog_free(cat);
        FIRC_ERROR("strategies: out of memory scanning %s", dir);
        return NULL;
    }
    bool d1_only = dir_failed;
    bool set_limit = false;
    for (size_t i = 0; i < names.count; i++) {
        const char *name = names.names[i];
        char *path = path_join(dir, name);
        if (path == NULL) { goto oom; }
        char *body = NULL;
        size_t body_len = 0;
        d2_file_status_t fr = read_d2_file(path, &body, &body_len);
        if (fr == D2_FILE_NOMEM) {
            free(path);
            goto oom;
        }
        if (fr == D2_FILE_SKIP) {
            free(path);
            continue;
        }
        firc_strategy_error_t err;
        firc_strategy_error_clear(&err);
        firc_err_t r = firc_strategy_catalog_add_d2_json(cat, body, body_len, name, &err);
        free(body);
        if (r == FIRC_OK) {
            free(path);
            continue;
        }
        if (err.kind == FIRC_STRATEGY_ERROR_SET_LIMIT) {
            FIRC_ERROR("strategies: %s: SET_LIMIT: %s: %s; discarding all external D2 staging; serving "
                       "built-in Desync1 strategies only",
                       path, err.field[0] != '\0' ? err.field : "catalog",
                       err.why[0] != '\0' ? err.why : "set limit exceeded");
            free(path);
            set_limit = true;
            break;
        }
        if (r == FIRC_ERR_NOMEM) {
            FIRC_ERROR("strategies: %s: out of memory while loading strategy", path);
            free(path);
            goto oom;
        }
        FIRC_WARN("strategies: %s: %s: %s%s%s; skipped", path, kind_label(err.kind),
                  err.field[0] != '\0' ? err.field : "-",
                  err.why[0] != '\0' ? ": " : "",
                  err.why[0] != '\0' ? err.why : "");
        free(path);
    }
    free_name_list(&names);
    if (set_limit) {
        firc_strategy_catalog_free(cat);
        cat = NULL;
        d1_only = true;
        if (!make_d1_catalog(&cat)) { return NULL; }
    }

    firc_snapshot_t snap;
    memset(&snap, 0, sizeof snap);
    uint8_t *snap_bytes = NULL;
    size_t snap_len = 0;
    for (;;) {
        firc_strategy_error_t serr;
        firc_strategy_error_clear(&serr);
        uint8_t *bytes = NULL;
        size_t len = 0;
        firc_err_t r = snapshot_from_catalog(cat, &snap, &bytes, &len, &serr);
        cat = NULL;
        if (r == FIRC_OK) {
            snap_bytes = bytes;
            snap_len = len;
            break;
        }
        if (r == FIRC_ERR_NOMEM) {
            FIRC_ERROR("strategies: snapshot build failed: %s: %s: %s", kind_label(serr.kind),
                       serr.field[0] != '\0' ? serr.field : "-",
                       serr.why[0] != '\0' ? serr.why : "out of memory");
            firc_snapshot_free(&snap);
            return NULL;
        }
        FIRC_ERROR("strategies: snapshot %s: %s: %s; discarding external D2 staging; serving built-in "
                   "Desync1 strategies only",
                   kind_label(serr.kind), serr.field[0] != '\0' ? serr.field : "-",
                   serr.why[0] != '\0' ? serr.why : "snapshot error");
        firc_snapshot_free(&snap);
        memset(&snap, 0, sizeof snap);
        if (d1_only) { return NULL; }
        d1_only = true;
        if (!make_d1_catalog(&cat)) { return NULL; }
    }
    firc_strategy_snapshot_apply_static_compat(&snap);
    firc_strategy_snapshot_host_t *host = calloc(1, sizeof *host);
    if (host == NULL) {
        firc_snapshot_free(&snap);
        free(snap_bytes);
        return NULL;
    }
    host->snapshot = snap;
    host->serialized = snap_bytes;
    host->serialized_len = snap_len;
    size_t d1_count = 0;
    size_t d2_count = 0;
    for (size_t i = 0; i < host->snapshot.count; i++) {
        if (host->snapshot.entries[i].source == FIRC_SOURCE_BUILTIN_D1) { d1_count++; }
        else if (host->snapshot.entries[i].source == FIRC_SOURCE_EXTERNAL_D2) { d2_count++; }
    }
    FIRC_INFO("strategies: loaded %zu strategies (%zu built-in Desync1, %zu external Desync2) from %s",
              host->snapshot.count, d1_count, d2_count, dir);
    return host;

oom:
    free_name_list(&names);
    firc_strategy_catalog_free(cat);
    FIRC_ERROR("strategies: out of memory loading catalog from %s", dir);
    return NULL;
}

void firc_strategy_snapshot_host_free(firc_strategy_snapshot_host_t *host) {
    if (host == NULL) { return; }
    free(host->serialized);
    host->serialized = NULL;
    host->serialized_len = 0;
    firc_snapshot_free(&host->snapshot);
    free(host);
}

const firc_snapshot_t *firc_strategy_snapshot_host_snapshot(const firc_strategy_snapshot_host_t *host) {
    return host != NULL ? &host->snapshot : NULL;
}

bool firc_strategy_snapshot_host_bytes(const firc_strategy_snapshot_host_t *host,
                                       const uint8_t **out_bytes, size_t *out_len) {
    if (host == NULL || host->serialized == NULL || host->serialized_len == 0) { return false; }
    if (out_bytes != NULL) { *out_bytes = host->serialized; }
    if (out_len != NULL) { *out_len = host->serialized_len; }
    return true;
}

size_t firc_strategy_snapshot_host_count(const firc_strategy_snapshot_host_t *host) {
    return host != NULL ? host->snapshot.count : 0u;
}

const firc_snapshot_entry_t *firc_strategy_snapshot_host_at(const firc_strategy_snapshot_host_t *host,
                                                           size_t index) {
    if (host == NULL || host->snapshot.entries == NULL || index >= host->snapshot.count) { return NULL; }
    return &host->snapshot.entries[index];
}

const firc_snapshot_entry_t *firc_strategy_snapshot_host_find(const firc_strategy_snapshot_host_t *host,
                                                             const char *id) {
    if (host == NULL || host->snapshot.entries == NULL || id == NULL) { return NULL; }
    size_t lo = 0;
    size_t hi = host->snapshot.count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        int c = strcmp(host->snapshot.entries[mid].id, id);
        if (c == 0) { return &host->snapshot.entries[mid]; }
        if (c < 0) { lo = mid + 1u; }
        else { hi = mid; }
    }
    return NULL;
}

const firc_snapshot_entry_t *firc_strategy_snapshot_host_find_d1(const firc_strategy_snapshot_host_t *host,
                                                                uint32_t protocol, uint8_t slot) {
    if (host == NULL || host->snapshot.entries == NULL) { return NULL; }
    if (protocol != FIRC_PROTO_TCP && protocol != FIRC_PROTO_QUIC) { return NULL; }
    for (size_t i = 0; i < host->snapshot.count; i++) {
        const firc_snapshot_entry_t *e = &host->snapshot.entries[i];
        if (e->source != FIRC_SOURCE_BUILTIN_D1 || e->engine != FIRC_ENGINE_DESYNC1) { continue; }
        if (e->d1.protocols == protocol && e->d1.slot == slot && e->protocols == protocol) {
            return e;
        }
    }
    return NULL;
}
