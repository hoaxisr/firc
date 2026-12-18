#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/syscall.h>
long syscall(long number, ...);
#endif

#include "unit.h"
#include "firc/hash.h"
#include "firc/strategy_limits.h"
#include "firc/strategy_requirements.h"
#include "firc/strategy_snapshot.h"
#include "desync2/d2.h"
#include "desync2/d2io.h"
#include "desync2/d2registry.h"

#ifndef D2_TEST_FIXTURE_DIR
#define D2_TEST_FIXTURE_DIR "tests/fixtures"
#endif

static void check_ok(const char *what, int cond) {
    check(what, 1, cond ? 1 : 0);
}

static int fixture_path(char *out, size_t cap, const char *name) {
    int n = snprintf(out, cap, "%s/%s", D2_TEST_FIXTURE_DIR, name);
    return n > 0 && (size_t)n < cap ? 0 : -1;
}

static uint8_t *read_fixture(const char *name, size_t *len_out) {
    char path[1024];
    *len_out = 0;
    if (fixture_path(path, sizeof path, name) != 0) { return NULL; }
    FILE *f = fopen(path, "rb");
    if (f == NULL) {
        fprintf(stderr, "cannot open fixture %s: %s\n", path, strerror(errno));
        return NULL;
    }
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long sz = ftell(f);
    if (sz < 0) { fclose(f); return NULL; }
    if (fseek(f, 0, SEEK_SET) != 0) { fclose(f); return NULL; }
    uint8_t *buf = NULL;
    if (sz > 0) {
        buf = malloc((size_t)sz);
        if (buf == NULL) { fclose(f); return NULL; }
        if (fread(buf, 1u, (size_t)sz, f) != (size_t)sz) {
            free(buf);
            fclose(f);
            return NULL;
        }
    }
    fclose(f);
    *len_out = (size_t)sz;
    return buf;
}

static int manifest_sha_for(const char *name, char out[65]) {
    char path[1024];
    if (fixture_path(path, sizeof path, "manifest.txt") != 0) { return -1; }
    FILE *f = fopen(path, "rb");
    if (f == NULL) { return -1; }
    char line[512];
    int found = -1;
    while (fgets(line, sizeof line, f) != NULL) {
        if (line[0] == '#') { continue; }
        char sha[65];
        char file[128];
        if (sscanf(line, "%64s %127s", sha, file) != 2) { continue; }
        if (strcmp(file, name) == 0) {
            memcpy(out, sha, 65u);
            found = 0;
            break;
        }
    }
    fclose(f);
    return found;
}

static void sha256_hex(const uint8_t *data, size_t len, char out[65]) {
    static const char hex[] = "0123456789abcdef";
    uint8_t digest[FIRC_SHA256_DIGEST_LEN];
    firc_sha256(data, len, digest);
    for (size_t i = 0; i < sizeof digest; i++) {
        out[i * 2u] = hex[digest[i] >> 4];
        out[i * 2u + 1u] = hex[digest[i] & 0x0fu];
    }
    out[64] = '\0';
}

static int write_all_fd(int fd, const uint8_t *data, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, data + off, len - off);
        if (n < 0) {
            if (errno == EINTR) { continue; }
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static int temp_file_fd(const uint8_t *data, size_t len) {
    char tmpl[] = "/tmp/firc_d2_registry_XXXXXX";
    int fd = mkstemp(tmpl);
    if (fd < 0) { return -1; }
    if (unlink(tmpl) != 0 || write_all_fd(fd, data, len) != 0 || lseek(fd, 0, SEEK_SET) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int fd_is_closed(int fd) {
    errno = 0;
    return fcntl(fd, F_GETFD) == -1 && errno == EBADF;
}

#if defined(__linux__) && defined(SYS_memfd_create)
static int memfd_file_fd(const uint8_t *data, size_t len) {
    int fd = (int)syscall(SYS_memfd_create, "firc-d2-registry-test", 0);
    if (fd < 0) { return -1; }
    if (write_all_fd(fd, data, len) != 0 || lseek(fd, 0, SEEK_SET) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}
#endif

/* ---- injectable fake transport for read/close error and EINTR paths ---- */

typedef struct fake_transport {
    const uint8_t *data;
    size_t len;
    size_t pos;
    size_t max_chunk;
    unsigned eintr_left;
    int fail_errno;
    int close_calls;
} fake_transport_t;

static fake_transport_t *g_fake;
static fake_transport_t g_fake_slot;

static ssize_t fake_read(int fd, void *buf, size_t cap) {
    (void)fd;
    if (g_fake->eintr_left > 0) {
        g_fake->eintr_left--;
        errno = EINTR;
        return -1;
    }
    if (g_fake->fail_errno != 0) {
        errno = g_fake->fail_errno;
        return -1;
    }
    if (g_fake->pos >= g_fake->len) { return 0; }
    size_t n = g_fake->len - g_fake->pos;
    if (n > cap) { n = cap; }
    if (g_fake->max_chunk != 0 && n > g_fake->max_chunk) { n = g_fake->max_chunk; }
    memcpy(buf, g_fake->data + g_fake->pos, n);
    g_fake->pos += n;
    return (ssize_t)n;
}

static int fake_close(int fd) {
    (void)fd;
    g_fake->close_calls++;
    return 0;
}

static void fake_init(const uint8_t *data, size_t len) {
    memset(&g_fake_slot, 0, sizeof g_fake_slot);
    g_fake_slot.data = data;
    g_fake_slot.len = len;
    g_fake = &g_fake_slot;
}

static const d2_io_ops_t g_fake_ops = {
    .read = fake_read,
    .close = fake_close,
};

/* ---- runtime iteration callback ---- */

typedef struct visit_log {
    d2_entry_view_t views[128];
    size_t n;
    size_t stop_after;
} visit_log_t;

static bool visit_collect(const d2_entry_view_t *view, void *ud) {
    visit_log_t *log = ud;
    if (log->n < sizeof log->views / sizeof log->views[0]) {
        log->views[log->n] = *view;
    }
    log->n++;
    if (log->stop_after != 0 && log->n >= log->stop_after) { return false; }
    return true;
}

static int load_fixture_from_pipe(const uint8_t *data, size_t len, d2_registry_t *reg,
                                   firc_strategy_error_t *err, int *closed_out) {
    int p[2];
    *closed_out = 0;
    if (pipe(p) != 0) { return -1; }
    pid_t pid = fork();
    if (pid < 0) {
        close(p[0]);
        close(p[1]);
        return -1;
    }
    if (pid == 0) {
        close(p[0]);
        (void)write_all_fd(p[1], data, len);
        close(p[1]);
        _exit(0);
    }
    close(p[1]);
    firc_err_t fr = d2_registry_load_fd(p[0], D2_REGISTRY_GRANT_NONE, NULL, reg, err);
    *closed_out = fd_is_closed(p[0]);
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    return (int)fr;
}

static void write_u32le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

int main(void) {
    size_t flow_len = 0, raw_len = 0, set_len = 0;
    uint8_t *flow = read_fixture("d2_flow.snap", &flow_len);
    uint8_t *raw = read_fixture("d2_raw.snap", &raw_len);
    uint8_t *set = read_fixture("d2_set512.snap", &set_len);
    check_ok("flow fixture exists", flow != NULL && flow_len > FIRC_STRATEGY_SNAPSHOT_HEADER_LEN);
    check_ok("raw fixture exists", raw != NULL && raw_len > FIRC_STRATEGY_SNAPSHOT_HEADER_LEN);
    check_ok("set512 fixture exists", set != NULL && set_len > FIRC_STRATEGY_SNAPSHOT_HEADER_LEN);
    if (flow == NULL || raw == NULL || set == NULL) {
        free(flow);
        free(raw);
        free(set);
        return unit_done("d2_registrymatch");
    }

    /* Fixture provenance manifests record the exact SHA-256 of each file. */
    char manifest_sha[65];
    char got_sha[65];
    check_ok("flow manifest entry exists", manifest_sha_for("d2_flow.snap", manifest_sha) == 0);
    if (manifest_sha_for("d2_flow.snap", manifest_sha) == 0) {
        sha256_hex(flow, flow_len, got_sha);
        check_str("flow fixture sha256 matches manifest", manifest_sha, got_sha);
    }
    check_ok("raw manifest entry exists", manifest_sha_for("d2_raw.snap", manifest_sha) == 0);
    if (manifest_sha_for("d2_raw.snap", manifest_sha) == 0) {
        sha256_hex(raw, raw_len, got_sha);
        check_str("raw fixture sha256 matches manifest", manifest_sha, got_sha);
    }
    check_ok("set512 manifest entry exists", manifest_sha_for("d2_set512.snap", manifest_sha) == 0);
    if (manifest_sha_for("d2_set512.snap", manifest_sha) == 0) {
        sha256_hex(set, set_len, got_sha);
        check_str("set512 fixture sha256 matches manifest", manifest_sha, got_sha);
    }

    firc_strategy_error_t err;
    firc_snapshot_reserve_t flow_est, raw_est, set_est;
    check_ok("flow estimate ok",
             FIRC_OK == firc_strategy_snapshot_estimate(flow, flow_len, &flow_est, &err));
    check_ok("raw estimate ok",
             FIRC_OK == firc_strategy_snapshot_estimate(raw, raw_len, &raw_est, &err));
    check_ok("set512 estimate ok",
             FIRC_OK == firc_strategy_snapshot_estimate(set, set_len, &set_est, &err));
    check_ok("set512 boundary counts",
             set_est.entries == 103u && set_est.d2_documents == 32u &&
                 set_est.serialized_bytes == set_len);
    check_ok("set512 full snapshot resident exceeds 512KiB",
             set_est.resident_bytes > FIRC_STRATEGY_SNAPSHOT_RESIDENT_MAX_BYTES);
#if UINTPTR_MAX > 0xffffffffu
    check_ok("set512 D2 set is exactly 512KiB (LP64)",
             set_est.d2_resident_bytes == FIRC_D2_SET_RESIDENT_MAX_BYTES);
#else
    check_ok("set512 D2 set within 512KiB (ILP32)",
             set_est.d2_resident_bytes <= FIRC_D2_SET_RESIDENT_MAX_BYTES);
#endif
    check_ok("flow estimate counts", flow_est.entries == 72u && flow_est.d2_documents == 1u);
    check_ok("flow estimate limits",
             flow_est.d2_resident_bytes <= FIRC_D2_SET_RESIDENT_MAX_BYTES &&
                 flow_est.resident_bytes <= FIRC_STRATEGY_SNAPSHOT_RESIDENT_MAX_BYTES);

    /* Load from bytes and verify accounting/view/lookup/order. */
    d2_registry_t reg;
    memset(&reg, 0xaa, sizeof reg);
    check_ok("load flow bytes",
             FIRC_OK == d2_registry_load_bytes(flow, flow_len, D2_REGISTRY_GRANT_NONE, NULL, &reg, &err));
    check_ok("bytes count", d2_registry_count(&reg) == 72u);
    check_ok("bytes accounting equality",
             d2_registry_accounted_bytes(&reg) == flow_est.resident_bytes);
    check_ok("bytes d2 accounting equality",
             d2_registry_d2_accounted_bytes(&reg) == flow_est.d2_resident_bytes);
    check_ok("bytes actual snapshot accounting",
             firc_snapshot_resident_bytes(d2_registry_snapshot(&reg)) == flow_est.resident_bytes);
    check_ok("bytes actual d2 accounting",
             firc_snapshot_d2_resident_bytes(d2_registry_snapshot(&reg)) ==
                 flow_est.d2_resident_bytes);
    check_ok("bytes counts match estimate",
             d2_registry_snapshot(&reg)->count == flow_est.entries);

    const firc_snapshot_t *snap = d2_registry_snapshot(&reg);
    const firc_snapshot_entry_t *d2_entry = NULL;
    const firc_snapshot_entry_t *d1_entry = NULL;
    size_t d2_index = 0, d1_index = 0;
    for (size_t i = 0; i < snap->count; i++) {
        if (snap->entries[i].source == FIRC_SOURCE_EXTERNAL_D2 && d2_entry == NULL) {
            d2_entry = &snap->entries[i];
            d2_index = i;
        }
        if (snap->entries[i].source == FIRC_SOURCE_BUILTIN_D1 && d1_entry == NULL) {
            d1_entry = &snap->entries[i];
            d1_index = i;
        }
    }
    check_ok("flow D1/D2 entries present", d2_entry != NULL && d1_entry != NULL);
    check_ok("flow D2 entry fields",
             d2_entry != NULL && d2_entry->engine == FIRC_ENGINE_DESYNC2 &&
                 d2_entry->source == FIRC_SOURCE_EXTERNAL_D2 && d2_entry->valid &&
                 d2_entry->protocols == FIRC_PROTO_TCP && d2_entry->ir != NULL &&
                 strncmp(d2_entry->id, "d2:", 3) == 0 &&
                 strlen(d2_entry->id) == FIRC_STRATEGY_ID_LEN);
    char d2_id[FIRC_STRATEGY_ID_BUF] = "";
    char d1_id[FIRC_STRATEGY_ID_BUF] = "";
    if (d2_entry != NULL) { snprintf(d2_id, sizeof d2_id, "%s", d2_entry->id); }
    if (d1_entry != NULL) { snprintf(d1_id, sizeof d1_id, "%s", d1_entry->id); }

    check_ok("entry iteration", d2_registry_entry(&reg, 0) == snap->entries);
    check_ok("entry out of range", d2_registry_entry(&reg, 72) == NULL);
    check_ok("find exact D2 id", d2_registry_find_id(&reg, d2_id) == d2_entry);
    check_ok("find exact D1 id", d2_registry_find_id(&reg, d1_id) == d1_entry);
    check_ok("find missing id",
             d2_registry_find_id(
                 &reg, "d2:0000000000000000000000000000000000000000000000000000000000000000") ==
                 NULL);
    check_ok("find null id", d2_registry_find_id(&reg, NULL) == NULL);

    d2_entry_view_t view;
    check_ok("view D2", d2_registry_view_at(&reg, d2_index, &view));
    check_ok("view D2 pointer identity",
             d2_entry != NULL && view.entry == d2_entry && view.ir == d2_entry->ir &&
                 view.d1 == NULL && view.requirements == FIRC_D2_REQ_FLOW_STREAM);
    check_ok("view D1", d2_registry_view_at(&reg, d1_index, &view));
    check_ok("view D1 pointer identity",
             view.entry == d1_entry && view.ir == NULL && view.d1 == &d1_entry->d1 &&
                 view.requirements == 0);
    check_ok("view out of range", !d2_registry_view_at(&reg, 72, &view));
    check_ok("view null output", !d2_registry_view_at(&reg, 0, NULL));

    visit_log_t log;
    memset(&log, 0, sizeof log);
    size_t visited = d2_registry_iter_runtime(&reg, FIRC_PROTO_TCP, visit_collect, &log);
    check_ok("tcp runtime visited/log count", visited == 47u && log.n == 47u);
    int order_ok = visited == 47u && log.n == 47u;
    for (size_t i = 0; i < 46 && order_ok; i++) {
        const d2_entry_view_t *v = &log.views[i];
        if (v->entry == NULL || v->entry->source != FIRC_SOURCE_BUILTIN_D1 ||
            v->entry->d1.protocols != FIRC_PROTO_TCP || v->entry->d1.slot != i || v->d1 == NULL ||
            v->ir != NULL || v->requirements != 0) {
            order_ok = 0;
        }
    }
    if (order_ok) {
        const d2_entry_view_t *last = &log.views[46];
        if (last->entry != d2_entry || last->ir != d2_entry->ir ||
            last->requirements != FIRC_D2_REQ_FLOW_STREAM) {
            order_ok = 0;
        }
    }
    check_ok("tcp runtime order D1 slots 0..45 then D2", order_ok);

    memset(&log, 0, sizeof log);
    visited = d2_registry_iter_runtime(&reg, FIRC_PROTO_QUIC, visit_collect, &log);
    check_ok("quic runtime visited count", visited == 25u && log.n == 25u);
    order_ok = visited == 25u;
    for (size_t i = 0; i < 25 && order_ok; i++) {
        const d2_entry_view_t *v = &log.views[i];
        if (v->entry == NULL || v->entry->source != FIRC_SOURCE_BUILTIN_D1 ||
            v->entry->d1.protocols != FIRC_PROTO_QUIC || v->entry->d1.slot != i) {
            order_ok = 0;
        }
    }
    check_ok("quic runtime order D1 slots 0..24", order_ok);

    memset(&log, 0, sizeof log);
    check_ok("udp runtime visits nothing",
             d2_registry_iter_runtime(&reg, FIRC_PROTO_UDP, visit_collect, &log) == 0u);
    check_ok("invalid proto bit visits nothing",
             d2_registry_iter_runtime(&reg, 0, visit_collect, &log) == 0u);
    check_ok("multi proto bit visits nothing",
             d2_registry_iter_runtime(&reg, FIRC_PROTO_TCP | FIRC_PROTO_QUIC, visit_collect,
                                      &log) == 0u);
    memset(&log, 0, sizeof log);
    log.stop_after = 1;
    check_ok("callback early stop count",
             d2_registry_iter_runtime(&reg, FIRC_PROTO_TCP, visit_collect, &log) == 1u &&
                 log.n == 1u);

    /* Manual ID validation success and failures. */
    d2_entry_view_t manual_view;
    check_ok("manual flow id ok",
             FIRC_OK == d2_registry_validate_manual_id(&reg, d2_id, &manual_view, &err) &&
                 err.kind == FIRC_STRATEGY_ERROR_NONE);
    check_ok("manual flow view", d2_entry != NULL && manual_view.entry == d2_entry &&
                                     manual_view.ir == d2_entry->ir &&
                                     manual_view.requirements == FIRC_D2_REQ_FLOW_STREAM);
    check_ok("manual D1 id rejected",
             FIRC_OK != d2_registry_validate_manual_id(&reg, d1_id, NULL, &err) &&
                 err.kind == FIRC_STRATEGY_ERROR_OTHER);
    check_ok("manual malformed id rejected",
             FIRC_OK != d2_registry_validate_manual_id(&reg, "d2:xyz", NULL, &err) &&
                 err.kind == FIRC_STRATEGY_ERROR_OTHER);
    char upper_id[FIRC_STRATEGY_ID_BUF];
    snprintf(upper_id, sizeof upper_id, "%s", d2_id);
    upper_id[FIRC_STRATEGY_ID_LEN - 1u] =
        (upper_id[FIRC_STRATEGY_ID_LEN - 1u] >= 'a' && upper_id[FIRC_STRATEGY_ID_LEN - 1u] <= 'f')
            ? (char)(upper_id[FIRC_STRATEGY_ID_LEN - 1u] - 'a' + 'A')
            : 'A';
    check_ok("manual uppercase id rejected",
             FIRC_OK != d2_registry_validate_manual_id(&reg, upper_id, NULL, &err) &&
                 err.kind == FIRC_STRATEGY_ERROR_OTHER);
    check_ok("manual unknown id rejected",
             FIRC_OK != d2_registry_validate_manual_id(
                             &reg,
                             "d2:0000000000000000000000000000000000000000000000000000000000000000",
                             NULL, &err) &&
                 err.kind == FIRC_STRATEGY_ERROR_OTHER && err.why[0] != '\0');
    check_ok("manual null id rejected",
             FIRC_OK != d2_registry_validate_manual_id(&reg, NULL, NULL, &err) &&
                 err.kind == FIRC_STRATEGY_ERROR_OTHER);

    /* Entry source/engine/valid checks on the registry-owned snapshot. */
    if (d2_entry != NULL) {
        firc_snapshot_entry_t *mut = &reg.snap.entries[d2_index];
        mut->valid = false;
        check_ok("manual invalid entry rejected",
                 FIRC_OK != d2_registry_validate_manual_id(&reg, d2_id, NULL, &err) &&
                     err.kind == FIRC_STRATEGY_ERROR_OTHER);
        mut->valid = true;
        mut->engine = FIRC_ENGINE_DESYNC1;
        check_ok("manual wrong engine rejected",
                 FIRC_OK != d2_registry_validate_manual_id(&reg, d2_id, NULL, &err) &&
                     err.kind == FIRC_STRATEGY_ERROR_OTHER);
        mut->engine = FIRC_ENGINE_DESYNC2;
        mut->source = FIRC_SOURCE_BUILTIN_D1;
        check_ok("manual wrong source rejected",
                 FIRC_OK != d2_registry_validate_manual_id(&reg, d2_id, NULL, &err) &&
                     err.kind == FIRC_STRATEGY_ERROR_OTHER);
        mut->source = FIRC_SOURCE_EXTERNAL_D2;
        check_ok("manual restored ok",
                 FIRC_OK == d2_registry_validate_manual_id(&reg, d2_id, &manual_view, &err));
    }

    /* Load bytes with manual id_required and grants. */
    d2_registry_t reg_req;
    check_ok("load bytes with valid id_required",
             FIRC_OK == d2_registry_load_bytes(flow, flow_len, D2_REGISTRY_GRANT_NONE, d2_id, &reg_req, &err));
    check_ok("id_required count", d2_registry_count(&reg_req) == 72u);
    d2_registry_free(&reg_req);
    check_ok("load bytes with missing id fails",
             FIRC_OK != d2_registry_load_bytes(
                             flow, flow_len, D2_REGISTRY_GRANT_NONE,
                             "d2:0000000000000000000000000000000000000000000000000000000000000000",
                             &reg_req, &err) &&
                 err.kind == FIRC_STRATEGY_ERROR_OTHER &&
                 d2_registry_count(&reg_req) == 0u);
    d2_registry_free(&reg_req);

    size_t flow_reserve = flow_est.resident_bytes;
    check_ok("flow reserve is nonzero", flow_reserve > 0);
    check_ok("short grant rejected",
             FIRC_OK != d2_registry_load_bytes(flow, flow_len, flow_reserve - 1u, NULL, &reg_req,
                                               &err) &&
                 err.kind == FIRC_STRATEGY_ERROR_SET_LIMIT &&
                 strcmp(err.field, "reserve") == 0 && err.why[0] != '\0' &&
                 d2_registry_count(&reg_req) == 0u);
    d2_registry_free(&reg_req);
    memset(&reg_req, 0xaa, sizeof reg_req);
    check_ok("zero grant bytes rejected",
             FIRC_OK != d2_registry_load_bytes(flow, flow_len, 0, NULL, &reg_req, &err) &&
                 err.kind == FIRC_STRATEGY_ERROR_SET_LIMIT &&
                 strcmp(err.field, "reserve") == 0 && err.why[0] != '\0');
    check_ok("zero grant bytes registry zeroed",
             d2_registry_count(&reg_req) == 0u &&
                 d2_registry_snapshot(&reg_req) != NULL &&
                 d2_registry_snapshot(&reg_req)->entries == NULL &&
                 d2_registry_accounted_bytes(&reg_req) == 0u &&
                 d2_registry_d2_accounted_bytes(&reg_req) == 0u);
    d2_registry_free(&reg_req);
    check_ok("no reservation sentinel accepted",
             FIRC_OK == d2_registry_load_bytes(flow, flow_len, D2_REGISTRY_GRANT_NONE, NULL,
                                               &reg_req, &err) &&
                 err.kind == FIRC_STRATEGY_ERROR_NONE && d2_registry_count(&reg_req) == 72u);
    d2_registry_free(&reg_req);
    check_ok("sentinel still rejects truncated snapshot",
             FIRC_OK != d2_registry_load_bytes(flow, flow_len - 1u, D2_REGISTRY_GRANT_NONE,
                                               NULL, &reg_req, &err) &&
                 err.kind == FIRC_STRATEGY_ERROR_DOC_LIMIT &&
                 d2_registry_count(&reg_req) == 0u);
    d2_registry_free(&reg_req);
    check_ok("exact grant accepted",
             FIRC_OK == d2_registry_load_bytes(flow, flow_len, flow_reserve, NULL, &reg_req, &err) &&
                 d2_registry_count(&reg_req) == 72u);
    d2_registry_free(&reg_req);
    check_ok("larger grant accepted",
             FIRC_OK == d2_registry_load_bytes(flow, flow_len, flow_reserve + 4096u, NULL,
                                                &reg_req, &err));
    d2_registry_free(&reg_req);

    /* Load from temp-file FD, verify FD closed and accounting equal. */
    int tfd = temp_file_fd(flow, flow_len);
    check_ok("temp fixture fd created", tfd >= 0);
    d2_registry_t reg_fd;
    check_ok("load flow temp fd",
             FIRC_OK ==
                 d2_registry_load_fd(tfd, D2_REGISTRY_GRANT_NONE, NULL, &reg_fd, &err));
    check_ok("temp fd closed after success", fd_is_closed(tfd));
    check_ok("temp fd count", d2_registry_count(&reg_fd) == 72u);
    check_ok("temp fd accounting equality",
             d2_registry_accounted_bytes(&reg_fd) == flow_est.resident_bytes);
    const firc_snapshot_entry_t *fd_d2 = d2_registry_find_id(&reg_fd, d2_id);
    check_ok("temp fd D2 id lookup", fd_d2 != NULL && fd_d2->ir != NULL);
    d2_registry_free(&reg_fd);

    int zfd = temp_file_fd(flow, flow_len);
    check_ok("zero grant fd created", zfd >= 0);
    d2_registry_t reg_zfd;
    memset(&reg_zfd, 0xaa, sizeof reg_zfd);
    check_ok("zero grant fd rejected",
             FIRC_OK != d2_registry_load_fd(zfd, 0, NULL, &reg_zfd, &err) &&
                 err.kind == FIRC_STRATEGY_ERROR_SET_LIMIT &&
                 strcmp(err.field, "reserve") == 0 && err.why[0] != '\0' &&
                 fd_is_closed(zfd));
    check_ok("zero grant fd registry zeroed",
             d2_registry_count(&reg_zfd) == 0u && reg_zfd.snap.entries == NULL &&
                 d2_registry_accounted_bytes(&reg_zfd) == 0u);
    d2_registry_free(&reg_zfd);

#if defined(__linux__) && defined(SYS_memfd_create)
    /* Linux memfd FD transport (the supervisor's primary export). */
    int mfd = memfd_file_fd(flow, flow_len);
    check_ok("memfd created", mfd >= 0);
    if (mfd >= 0) {
        d2_registry_t reg_mem;
        check_ok("load flow memfd",
                 FIRC_OK == d2_registry_load_fd(mfd, flow_reserve, NULL, &reg_mem, &err));
        check_ok("memfd closed after success", fd_is_closed(mfd));
        check_ok("memfd count/accounting",
                 d2_registry_count(&reg_mem) == 72u &&
                     d2_registry_accounted_bytes(&reg_mem) == flow_est.resident_bytes);
        d2_registry_free(&reg_mem);
    }
#else
    check_ok("memfd test skipped on non-Linux host", 1);
#endif

    /* Load from pipe FD; fork writer keeps this independent of pipe capacity. */
    d2_registry_t reg_pipe;
    int pipe_closed = 0;
    int pipe_rc = load_fixture_from_pipe(flow, flow_len, &reg_pipe, &err, &pipe_closed);
    check_ok("load flow pipe fd", pipe_rc == (int)FIRC_OK);
    check_ok("pipe fd closed after success", pipe_closed == 1);
    check_ok("pipe fd count", d2_registry_count(&reg_pipe) == 72u);
    check_ok("pipe fd accounting equality",
             d2_registry_accounted_bytes(&reg_pipe) == flow_est.resident_bytes);
    d2_registry_free(&reg_pipe);

    /* Independent file descriptors have independent offsets. */
    char flow_path[1024];
    check_ok("flow path", fixture_path(flow_path, sizeof flow_path, "d2_flow.snap") == 0);
    int off_fd1 = open(flow_path, O_RDONLY);
    int off_fd2 = open(flow_path, O_RDONLY);
    check_ok("open fixture twice", off_fd1 >= 0 && off_fd2 >= 0);
    uint8_t skipped[5];
    check_ok("advance first fd offset",
             read(off_fd1, skipped, sizeof skipped) == (ssize_t)sizeof skipped);
    d2_registry_t reg_off1, reg_off2;
    check_ok("load offset first fd fails",
             FIRC_OK != d2_registry_load_fd(off_fd1, D2_REGISTRY_GRANT_NONE, NULL, &reg_off1, &err) &&
                 err.kind == FIRC_STRATEGY_ERROR_DOC_LIMIT);
    check_ok("offset first fd closed", fd_is_closed(off_fd1));
    check_ok("load second fd succeeds",
             FIRC_OK == d2_registry_load_fd(off_fd2, D2_REGISTRY_GRANT_NONE, NULL, &reg_off2, &err));
    check_ok("offset second fd closed", fd_is_closed(off_fd2));
    check_ok("offset second count", d2_registry_count(&reg_off2) == 72u);
    d2_registry_free(&reg_off2);
    d2_registry_free(&reg_off1);

    /* Raw fixture: D2 requirements include raw bits. */
    d2_registry_t reg_raw;
    check_ok("load raw bytes",
             FIRC_OK == d2_registry_load_bytes(raw, raw_len, D2_REGISTRY_GRANT_NONE, NULL, &reg_raw, &err));
    const firc_snapshot_entry_t *raw_d2 = NULL;
    for (size_t i = 0; i < d2_registry_count(&reg_raw); i++) {
        const firc_snapshot_entry_t *e = d2_registry_entry(&reg_raw, i);
        if (e != NULL && e->source == FIRC_SOURCE_EXTERNAL_D2) { raw_d2 = e; break; }
    }
    check_ok("raw D2 entry present", raw_d2 != NULL && raw_d2->ir != NULL);
    d2_entry_view_t raw_view;
    if (raw_d2 != NULL) {
        size_t raw_index = (size_t)(raw_d2 - reg_raw.snap.entries);
        check_ok("raw view requirements",
                 d2_registry_view_at(&reg_raw, raw_index, &raw_view) &&
                     raw_view.requirements ==
                         (FIRC_D2_REQ_FLOW_STREAM | FIRC_D2_REQ_RAW_IPV4 |
                          FIRC_D2_REQ_TCP_REPAIR_SENDQ | FIRC_D2_REQ_REPAIR_NO_WP));
        check_ok("manual raw id ok",
                 FIRC_OK == d2_registry_validate_manual_id(&reg_raw, raw_d2->id, &raw_view,
                                                           &err));
    }
    check_ok("raw d2 accounting equality",
             d2_registry_d2_accounted_bytes(&reg_raw) == raw_est.d2_resident_bytes);
    check_ok("raw fixture 72 entries", d2_registry_count(&reg_raw) == 72u);
    d2_registry_free(&reg_raw);

    /*
     * Boundary regression: full snapshot resident > 512 KiB must be accepted
     * because PR-1 caps only the D2 set (512 KiB) and each D2 strategy (64 KiB),
     * not D1 descriptors/containers/overhead of the full decoded snapshot.
     */
    d2_registry_t reg_set;
    check_ok("set512 load granted=estimate",
             FIRC_OK == d2_registry_load_bytes(set, set_len, set_est.resident_bytes, NULL,
                                               &reg_set, &err));
    check_ok("set512 granted registry state",
             d2_registry_count(&reg_set) == 103u &&
                 d2_registry_accounted_bytes(&reg_set) == set_est.resident_bytes &&
                 d2_registry_d2_accounted_bytes(&reg_set) == set_est.d2_resident_bytes &&
                 d2_registry_accounted_bytes(&reg_set) >
                     FIRC_STRATEGY_SNAPSHOT_RESIDENT_MAX_BYTES);
    size_t set_d1 = 0, set_d2 = 0;
    for (size_t i = 0; i < d2_registry_count(&reg_set); i++) {
        const firc_snapshot_entry_t *e = d2_registry_entry(&reg_set, i);
        if (e == NULL) { continue; }
        if (e->source == FIRC_SOURCE_BUILTIN_D1) { set_d1++; }
        if (e->source == FIRC_SOURCE_EXTERNAL_D2) { set_d2++; }
    }
    check_ok("set512 registry has 71 D1 + 32 D2 entries", set_d1 == 71u && set_d2 == 32u);
    d2_registry_free(&reg_set);
    check_ok("set512 load no-reservation sentinel accepted",
             FIRC_OK == d2_registry_load_bytes(set, set_len, D2_REGISTRY_GRANT_NONE, NULL,
                                               &reg_set, &err) &&
                 d2_registry_count(&reg_set) == 103u &&
                 d2_registry_accounted_bytes(&reg_set) == set_est.resident_bytes);
    d2_registry_free(&reg_set);
    check_ok("set512 zero grant rejected",
             FIRC_OK != d2_registry_load_bytes(set, set_len, 0, NULL, &reg_set, &err) &&
                 err.kind == FIRC_STRATEGY_ERROR_SET_LIMIT &&
                 strcmp(err.field, "reserve") == 0 &&
                 d2_registry_count(&reg_set) == 0u);
    d2_registry_free(&reg_set);
    check_ok("set512 grant below 512KiB rejected",
             FIRC_OK != d2_registry_load_bytes(set, set_len,
                                                (size_t)FIRC_D2_SET_RESIDENT_MAX_BYTES - 1u,
                                                NULL, &reg_set, &err) &&
                 err.kind == FIRC_STRATEGY_ERROR_SET_LIMIT &&
                 d2_registry_count(&reg_set) == 0u);
    d2_registry_free(&reg_set);
    check_ok("set512 grant equal to D2 set below full resident rejected",
             FIRC_OK != d2_registry_load_bytes(set, set_len,
                                                FIRC_D2_SET_RESIDENT_MAX_BYTES, NULL, &reg_set,
                                                &err) &&
                 err.kind == FIRC_STRATEGY_ERROR_SET_LIMIT &&
                 d2_registry_count(&reg_set) == 0u);
    d2_registry_free(&reg_set);
    check_ok("set512 short grant rejected",
             FIRC_OK != d2_registry_load_bytes(set, set_len, set_est.resident_bytes - 1u, NULL,
                                                &reg_set, &err) &&
                 err.kind == FIRC_STRATEGY_ERROR_SET_LIMIT &&
                 d2_registry_count(&reg_set) == 0u);
    d2_registry_free(&reg_set);

    /* Failure paths from bytes: empty/truncated/trailing/bad magic/hash/limit. */
    uint8_t byte = 0;
    check_ok("empty bytes rejected",
             FIRC_OK != d2_registry_load_bytes(&byte, 0, D2_REGISTRY_GRANT_NONE, NULL, &reg_req, &err) &&
                 err.kind == FIRC_STRATEGY_ERROR_DOC_LIMIT &&
                 d2_registry_count(&reg_req) == 0u);
    d2_registry_free(&reg_req);
    uint8_t *mut = malloc(flow_len + 2u);
    check_ok("mutation buffer", mut != NULL);
    if (mut != NULL) {
        memcpy(mut, flow, flow_len);
        check_ok("truncated header rejected",
                 FIRC_OK != d2_registry_load_bytes(mut, 20, D2_REGISTRY_GRANT_NONE, NULL, &reg_req, &err) &&
                     err.kind == FIRC_STRATEGY_ERROR_DOC_LIMIT);
        check_ok("truncated body rejected",
                 FIRC_OK != d2_registry_load_bytes(mut, flow_len - 1u, D2_REGISTRY_GRANT_NONE, NULL, &reg_req, &err) &&
                     err.kind == FIRC_STRATEGY_ERROR_DOC_LIMIT);
        mut[flow_len] = 0x42;
        check_ok("trailing extra byte rejected",
                 FIRC_OK != d2_registry_load_bytes(mut, flow_len + 1u, D2_REGISTRY_GRANT_NONE, NULL, &reg_req, &err) &&
                     err.kind == FIRC_STRATEGY_ERROR_DOC_LIMIT);
        memcpy(mut, flow, flow_len);
        mut[0] = (uint8_t)'X';
        check_ok("bad magic rejected",
                 FIRC_OK != d2_registry_load_bytes(mut, flow_len, D2_REGISTRY_GRANT_NONE, NULL, &reg_req, &err) &&
                     err.kind == FIRC_STRATEGY_ERROR_DOC_LIMIT);
        memcpy(mut, flow, flow_len);
        mut[24] ^= 0x01u;
        check_ok("hash mismatch rejected",
                 FIRC_OK != d2_registry_load_bytes(mut, flow_len, D2_REGISTRY_GRANT_NONE, NULL, &reg_req, &err) &&
                     err.kind == FIRC_STRATEGY_ERROR_DOC_LIMIT);
        memcpy(mut, flow, flow_len);
        write_u32le(mut + 16, 104u);
        firc_err_t lr = d2_registry_load_bytes(mut, flow_len, D2_REGISTRY_GRANT_NONE, NULL, &reg_req, &err);
        check_ok("entry count limit rejected",
                 lr == FIRC_ERR_LIMIT && err.kind == FIRC_STRATEGY_ERROR_SET_LIMIT &&
                     d2_registry_count(&reg_req) == 0u);
        mut[0] = 0;
    }
    free(mut);
    check_ok("null bytes rejected",
             FIRC_OK != d2_registry_load_bytes(NULL, flow_len, D2_REGISTRY_GRANT_NONE, NULL, &reg_req, &err) &&
                 err.kind == FIRC_STRATEGY_ERROR_OTHER);
    check_ok("null registry rejected",
             FIRC_OK != d2_registry_load_bytes(flow, flow_len, D2_REGISTRY_GRANT_NONE, NULL, NULL, &err) &&
                 err.kind == FIRC_STRATEGY_ERROR_OTHER);

    /* FD failure paths: empty temp file, bad temp file, all closed. */
    int efd = temp_file_fd(NULL, 0);
    check_ok("empty temp fd", efd >= 0);
    d2_registry_t reg_err;
    check_ok("empty fd rejected",
             FIRC_OK != d2_registry_load_fd(efd, D2_REGISTRY_GRANT_NONE, NULL, &reg_err, &err) &&
                 err.kind == FIRC_STRATEGY_ERROR_DOC_LIMIT && fd_is_closed(efd));
    uint8_t bad_data[64];
    memset(bad_data, 0, sizeof bad_data);
    int bfd = temp_file_fd(bad_data, sizeof bad_data);
    check_ok("bad temp fd", bfd >= 0);
    check_ok("bad fd rejected",
             FIRC_OK != d2_registry_load_fd(bfd, D2_REGISTRY_GRANT_NONE, NULL, &reg_err, &err) &&
                 err.kind == FIRC_STRATEGY_ERROR_DOC_LIMIT && fd_is_closed(bfd));
    check_ok("negative fd rejected",
             FIRC_OK != d2_registry_load_fd(-1, D2_REGISTRY_GRANT_NONE, NULL, &reg_err, &err) &&
                 err.kind == FIRC_STRATEGY_ERROR_OTHER);
    int sgfd = temp_file_fd(flow, flow_len);
    check_ok("short grant fd created", sgfd >= 0);
    check_ok("short grant fd rejected",
             FIRC_OK != d2_registry_load_fd(sgfd, flow_reserve - 1u, NULL, &reg_err, &err) &&
                 err.kind == FIRC_STRATEGY_ERROR_SET_LIMIT &&
                 strcmp(err.field, "reserve") == 0 && fd_is_closed(sgfd));

    /* Injectable ops: EINTR, short reads, read error, over-limit, close exactly once. */
    fake_init(flow, flow_len);
    g_fake_slot.max_chunk = 7u;
    g_fake_slot.eintr_left = 2u;
    check_ok("fake fd EINTR/short reads",
             FIRC_OK == d2_registry_load_fd_ops(42, D2_REGISTRY_GRANT_NONE, NULL, &g_fake_ops, &reg_err, &err));
    check_ok("fake EINTR/short close count",
             g_fake->close_calls == 1 && d2_registry_count(&reg_err) == 72u);
    d2_registry_free(&reg_err);

    fake_init(flow, flow_len);
    g_fake_slot.fail_errno = EIO;
    check_ok("fake read error",
             FIRC_OK != d2_registry_load_fd_ops(42, D2_REGISTRY_GRANT_NONE, NULL, &g_fake_ops, &reg_err, &err) &&
                 err.kind == FIRC_STRATEGY_ERROR_OTHER && g_fake->close_calls == 1 &&
                 d2_registry_count(&reg_err) == 0u);

    fake_init(bad_data, sizeof bad_data);
    check_ok("fake decode error",
             FIRC_OK != d2_registry_load_fd_ops(42, D2_REGISTRY_GRANT_NONE, NULL, &g_fake_ops, &reg_err, &err) &&
                 err.kind == FIRC_STRATEGY_ERROR_DOC_LIMIT && g_fake->close_calls == 1);

    /* Over 2 MiB transport limit: 2 MiB + 1 zero bytes read until cap -> SET_LIMIT. */
    size_t over_len = FIRC_STRATEGY_SERIALIZED_MAX_BYTES + 1u;
    uint8_t *over = calloc(1u, over_len);
    check_ok("over-limit buffer", over != NULL);
    if (over != NULL) {
        fake_init(over, over_len);
        check_ok("over 2MiB fd rejected",
                 FIRC_OK != d2_registry_load_fd_ops(42, D2_REGISTRY_GRANT_NONE, NULL, &g_fake_ops, &reg_err, &err) &&
                     err.kind == FIRC_STRATEGY_ERROR_SET_LIMIT && g_fake->close_calls == 1 &&
                     g_fake->pos <= FIRC_STRATEGY_SERIALIZED_MAX_BYTES + 1u);
    }
    free(over);

    /* reg == NULL still closes a valid inherited FD (fake ops). */
    fake_init(flow, flow_len);
    check_ok("null registry fd rejected",
             FIRC_OK != d2_registry_load_fd_ops(42, D2_REGISTRY_GRANT_NONE, NULL, &g_fake_ops, NULL, &err) &&
                 err.kind == FIRC_STRATEGY_ERROR_OTHER && g_fake->close_calls == 1);

    /* No retained copy of the input buffer: free/mutate input after load, then use registry. */
    uint8_t *copy = malloc(flow_len);
    check_ok("copy buffer", copy != NULL);
    if (copy != NULL) {
        memcpy(copy, flow, flow_len);
        d2_registry_t reg_copy;
        check_ok("load copy bytes",
                 FIRC_OK == d2_registry_load_bytes(copy, flow_len, D2_REGISTRY_GRANT_NONE, NULL, &reg_copy, &err));
        const firc_snapshot_entry_t *orig_d2 = NULL;
        for (size_t i = 0; i < d2_registry_count(&reg_copy); i++) {
            const firc_snapshot_entry_t *e = d2_registry_entry(&reg_copy, i);
            if (e != NULL && e->source == FIRC_SOURCE_EXTERNAL_D2) { orig_d2 = e; break; }
        }
        memset(copy, 0xa5, flow_len);
        free(copy);
        copy = NULL;
        check_ok("decoded D2 survives input free/mutation",
                 orig_d2 != NULL && orig_d2->ir != NULL &&
                     strcmp(orig_d2->name, "Fixture Flow Split") == 0 &&
                     strcmp(orig_d2->description, "PR-4/5 flow-only fixture") == 0 &&
                     d2_registry_find_id(&reg_copy, orig_d2->id) == orig_d2);
        const firc_d2_stage_t *stage = NULL;
        if (orig_d2 != NULL && orig_d2->ir != NULL) {
            stage = firc_d2_ir_stage(orig_d2->ir, 0, 0);
        }
        check_ok("decoded D2 IR fields intact",
                 stage != NULL && stage->kind == FIRC_D2_OP_SPLIT);
        d2_entry_view_t cv;
        size_t ci = orig_d2 != NULL ? (size_t)(orig_d2 - reg_copy.snap.entries) : 0u;
        check_ok("view pointers point into snapshot",
                 orig_d2 != NULL && d2_registry_view_at(&reg_copy, ci, &cv) &&
                     cv.entry == &reg_copy.snap.entries[ci] && cv.ir == orig_d2->ir);
        d2_registry_free(&reg_copy);
        check_ok("double free safe", d2_registry_count(&reg_copy) == 0u);
    }
    d2_registry_free(NULL);
    check_ok("null accessors safe",
             d2_registry_snapshot(NULL) == NULL && d2_registry_count(NULL) == 0 &&
                 d2_registry_entry(NULL, 0) == NULL &&
                 d2_registry_iter_runtime(NULL, FIRC_PROTO_TCP, visit_collect, &log) == 0);

    d2_registry_free(&reg);
    free(flow);
    free(raw);
    free(set);
    return unit_done("d2_registrymatch");
}
