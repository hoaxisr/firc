#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "unit.h"
#include "firc/strategy.h"
#include "firc/strategy_limits.h"
#include "firc/strategy_snapshot.h"
#include "control.h"
#include "desync2/d2.h"
#include "desync2/d2boot.h"

#ifndef D2_TEST_FIXTURE_DIR
#define D2_TEST_FIXTURE_DIR "tests/fixtures"
#endif

#define FLOW_ID "d2:576731815bd93a9821df09fdc2fe73c71bbe824e2cde85ef33ffba5d960039bd"
#define RAW_ID "d2:bf5c94cbc78edabeda3780588f7ca0eae63220cb7b8723c7365833bb078a8a87"
#define MISSING_ID "d2:0000000000000000000000000000000000000000000000000000000000000000"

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
    if (f == NULL) { return NULL; }
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long sz = ftell(f);
    if (sz < 0) { fclose(f); return NULL; }
    if (fseek(f, 0, SEEK_SET) != 0) { fclose(f); return NULL; }
    uint8_t *buf = malloc((size_t)sz > 0 ? (size_t)sz : 1u);
    if (buf == NULL) { fclose(f); return NULL; }
    if (sz > 0 && fread(buf, 1u, (size_t)sz, f) != (size_t)sz) {
        free(buf);
        fclose(f);
        return NULL;
    }
    fclose(f);
    *len_out = (size_t)sz;
    return buf;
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
    char tmpl[] = "/tmp/firc_d2_boot_XXXXXX";
    int fd = mkstemp(tmpl);
    if (fd < 0) { return -1; }
    if (unlink(tmpl) != 0 || (len > 0 && write_all_fd(fd, data, len) != 0) ||
        lseek(fd, 0, SEEK_SET) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int fd_is_closed(int fd) {
    errno = 0;
    return fcntl(fd, F_GETFD) == -1 && errno == EBADF;
}

static int wait_start_from_bytes(const char *in, size_t len, int check_trailing) {
    int p[2];
    if (pipe(p) != 0) { return -100; }
    if (len > 0 && write_all_fd(p[1], (const uint8_t *)in, len) != 0) {
        close(p[0]); close(p[1]);
        return -101;
    }
    close(p[1]);
    int rc = d2_boot_await_start(p[0]);
    if (rc == 0 && check_trailing) {
        char tail[8];
        ssize_t n = read(p[0], tail, sizeof tail);
        close(p[0]);
        if (n != 4 || memcmp(tail, "map\n", 4) != 0) { return -102; }
        return rc;
    }
    close(p[0]);
    return rc;
}

static void capture_stdout(char *out, size_t cap, void (*fn)(void)) {
    int p[2];
    out[0] = 0;
    if (cap == 0 || pipe(p) != 0) { return; }
    int saved = dup(1);
    if (saved < 0) {
        close(p[0]);
        close(p[1]);
        return;
    }
    (void)dup2(p[1], 1);
    fn();
    (void)dup2(saved, 1);
    close(saved);
    close(p[1]);
    ssize_t n = read(p[0], out, cap - 1);
    close(p[0]);
    out[n > 0 ? n : 0] = 0;
}

static void emit_prepared(void) { ctl_emit_d2_prepared(); }
static void emit_doc(void) { ctl_emit_bad_config(CTL_D2_BAD_DOC_LIMIT, "doc bad"); }
static void emit_set(void) { ctl_emit_bad_config(CTL_D2_BAD_SET_LIMIT, "set bad"); }
static void emit_adm(void) { ctl_emit_bad_config(CTL_D2_BAD_ADMISSION, "adm bad"); }
static void emit_busy(void) { ctl_emit_bad_config(CTL_D2_BAD_BUSY, "busy bad"); }
static void emit_other(void) { ctl_emit_bad_config(CTL_D2_BAD_OTHER, "a\"b\\c\nx"); }
static char g_long_why[900];
static void emit_long(void) { ctl_emit_bad_config(CTL_D2_BAD_OTHER, g_long_why); }

static int child_kept_fd_test(int keep_check) {
    int p1[2], p2[2];
    if (pipe(p1) != 0) { _exit(2); }
    if (pipe(p2) != 0) { _exit(2); }
    if (keep_check) {
        ctl_close_inherited_fds_except(p1[0]);
        if (fcntl(p1[0], F_GETFD) == -1) { _exit(3); }
        errno = 0;
        if (!(fcntl(p1[1], F_GETFD) == -1 && errno == EBADF)) { _exit(4); }
        errno = 0;
        if (!(fcntl(p2[0], F_GETFD) == -1 && errno == EBADF)) { _exit(5); }
        errno = 0;
        if (!(fcntl(p2[1], F_GETFD) == -1 && errno == EBADF)) { _exit(6); }
        close(p1[0]);
    } else {
        ctl_close_inherited_fds();
        errno = 0;
        if (!(fcntl(p1[0], F_GETFD) == -1 && errno == EBADF)) { _exit(7); }
        errno = 0;
        if (!(fcntl(p1[1], F_GETFD) == -1 && errno == EBADF)) { _exit(8); }
        errno = 0;
        if (!(fcntl(p2[0], F_GETFD) == -1 && errno == EBADF)) { _exit(9); }
        errno = 0;
        if (!(fcntl(p2[1], F_GETFD) == -1 && errno == EBADF)) { _exit(10); }
    }
    _exit(0);
}

static int run_child_fd_test(int keep) {
    pid_t pid = fork();
    if (pid < 0) { return -1; }
    if (pid == 0) { child_kept_fd_test(keep); }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    return WIFEXITED(status) ? WEXITSTATUS(status) : -2;
}

static void test_parsers(void) {
    check_ok("id valid flow syntax", d2_boot_id_syntax(FLOW_ID));
    check_ok("id null invalid", !d2_boot_id_syntax(NULL));
    check_ok("id empty invalid", !d2_boot_id_syntax(""));
    check_ok("id d1 prefix invalid", !d2_boot_id_syntax("d1:0000000000000000000000000000000000000000000000000000000000000000"));
    check_ok("id short invalid", !d2_boot_id_syntax("d2:abc"));
    char idbuf[80];
    snprintf(idbuf, sizeof idbuf, "%s0", FLOW_ID);
    check_ok("id long invalid", !d2_boot_id_syntax(idbuf));
    snprintf(idbuf, sizeof idbuf, "%s", FLOW_ID);
    idbuf[3] = 'A';
    check_ok("id uppercase invalid", !d2_boot_id_syntax(idbuf));
    snprintf(idbuf, sizeof idbuf, "%s", FLOW_ID);
    idbuf[FIRC_STRATEGY_ID_LEN - 1u] = 'g';
    check_ok("id non-hex invalid", !d2_boot_id_syntax(idbuf));

    int fd = 0;
    check_ok("fd 3 valid", d2_boot_parse_snapshot_fd("3", &fd) && fd == 3);
    check_ok("fd 198 valid", d2_boot_parse_snapshot_fd("198", &fd) && fd == 198);
    check_ok("fd INT_MAX valid",
             d2_boot_parse_snapshot_fd("2147483647", &fd) && fd == 2147483647);
    check_ok("fd 2 rejected", !d2_boot_parse_snapshot_fd("2", &fd));
    check_ok("fd 0 rejected", !d2_boot_parse_snapshot_fd("0", &fd));
    check_ok("fd negative rejected", !d2_boot_parse_snapshot_fd("-3", &fd));
    check_ok("fd plus rejected", !d2_boot_parse_snapshot_fd("+3", &fd));
    check_ok("fd suffix rejected", !d2_boot_parse_snapshot_fd("3x", &fd));
    check_ok("fd empty rejected", !d2_boot_parse_snapshot_fd("", &fd));
    check_ok("fd null rejected", !d2_boot_parse_snapshot_fd(NULL, &fd));
    check_ok("fd overflow rejected", !d2_boot_parse_snapshot_fd("999999999999999999999", &fd));

    size_t rv = 0;
    check_ok("reserve 0 parses", d2_boot_parse_reserve("0", &rv) && rv == 0);
    check_ok("reserve 123 parses", d2_boot_parse_reserve("123", &rv) && rv == 123);
    char smax[32];
    snprintf(smax, sizeof smax, "%zu", SIZE_MAX);
    check_ok("reserve SIZE_MAX parses", d2_boot_parse_reserve(smax, &rv) && rv == SIZE_MAX);
    check_ok("reserve overflow rejected", !d2_boot_parse_reserve("18446744073709551616", &rv));
    check_ok("reserve negative rejected", !d2_boot_parse_reserve("-1", &rv));
    check_ok("reserve plus rejected", !d2_boot_parse_reserve("+1", &rv));
    check_ok("reserve suffix rejected", !d2_boot_parse_reserve("1x", &rv));
    check_ok("reserve empty rejected", !d2_boot_parse_reserve("", &rv));
    check_ok("reserve null rejected", !d2_boot_parse_reserve(NULL, &rv));
}

static void test_handshake(void) {
    check("handshake exact d2start", 0, wait_start_from_bytes("d2start\n", 8, 0));
    check("handshake skips empty lines", 0, wait_start_from_bytes("\n\r\n\nd2start\n", 12, 0));
    check("handshake preserves trailing stdin",
          0, wait_start_from_bytes("d2start\nmap\n", 12, 1));
    check("handshake CRLF d2start rejected", -1, wait_start_from_bytes("d2start\r\n", 9, 0));
    check("handshake EOF rejected", -1, wait_start_from_bytes("", 0, 0));
    check("handshake partial EOF rejected", -1, wait_start_from_bytes("d2sta", 5, 0));
    check("handshake other line rejected", -1, wait_start_from_bytes("start\n", 6, 0));
    check("handshake other before start rejected",
          -1, wait_start_from_bytes("\nnope\nd2start\n", 14, 0));
    check("handshake long line rejected",
          -1, wait_start_from_bytes("aaaaaaaaaaaaaaaaaaaaaaaa\n", 25, 0));
    check("handshake invalid fd", -1, d2_boot_await_start(-1));
}

static void test_control_events(void) {
    char ev[1024];
    ctl_init(1);
    capture_stdout(ev, sizeof ev, emit_prepared);
    check_str("d2_prepared exact JSON", "{\"type\":\"d2_prepared\"}\n", ev);
    capture_stdout(ev, sizeof ev, emit_doc);
    check_str("bad_config doc_limit exact JSON",
              "{\"type\":\"bad_config\",\"kind\":\"doc_limit\",\"why\":\"doc bad\"}\n", ev);
    capture_stdout(ev, sizeof ev, emit_set);
    check_str("bad_config set_limit exact JSON",
              "{\"type\":\"bad_config\",\"kind\":\"set_limit\",\"why\":\"set bad\"}\n", ev);
    capture_stdout(ev, sizeof ev, emit_adm);
    check_str("bad_config admission exact JSON",
              "{\"type\":\"bad_config\",\"kind\":\"admission\",\"why\":\"adm bad\"}\n", ev);
    capture_stdout(ev, sizeof ev, emit_busy);
    check_str("bad_config busy exact JSON",
              "{\"type\":\"bad_config\",\"kind\":\"busy\",\"why\":\"busy bad\"}\n", ev);
    capture_stdout(ev, sizeof ev, emit_other);
    check_str("bad_config other escapes why",
              "{\"type\":\"bad_config\",\"kind\":\"other\",\"why\":\"a\\\"b\\\\c\\u000ax\"}\n", ev);
    memset(g_long_why, 'w', sizeof g_long_why - 1u);
    g_long_why[sizeof g_long_why - 1u] = '\0';
    capture_stdout(ev, sizeof ev, emit_long);
    size_t n = strlen(ev);
    check_ok("bad_config long why bounded and one line",
             n > 0 && n < sizeof ev && ev[n - 1] == '\n' &&
                 strchr(ev, '\n') == ev + n - 1 &&
                 strstr(ev, "\"type\":\"bad_config\"") != NULL &&
                 strstr(ev, "\"kind\":\"other\"") != NULL);
    ctl_init(0);
    capture_stdout(ev, sizeof ev, emit_prepared);
    check("control disabled emits nothing", 0, (long)strlen(ev));
    capture_stdout(ev, sizeof ev, emit_doc);
    check("control disabled bad_config emits nothing", 0, (long)strlen(ev));
    ctl_init(1);
}

static void test_fd_except(void) {
    check("inherited close except keeps one fd", 0, run_child_fd_test(1));
    check("inherited close all closes every fd", 0, run_child_fd_test(0));
}

static int boot_failed_zeroed(const d2_boot_t *boot) {
    return boot->registry_loaded == false && boot->pool_ready == false &&
           boot->pool_arena == NULL && boot->view.ir == NULL && boot->registry.snap.entries == NULL;
}

static void test_boot(void) {
    size_t flow_len = 0, raw_len = 0;
    uint8_t *flow = read_fixture("d2_flow.snap", &flow_len);
    uint8_t *raw = read_fixture("d2_raw.snap", &raw_len);
    check_ok("boot fixtures exist", flow != NULL && flow_len > 0 && raw != NULL && raw_len > 0);
    if (flow == NULL || raw == NULL) { free(flow); free(raw); return; }

    firc_strategy_error_t e;
    firc_snapshot_reserve_t flow_est;
    check_ok("flow estimate",
             firc_strategy_snapshot_estimate(flow, flow_len, &flow_est, &e) == FIRC_OK &&
                 flow_est.resident_bytes > 0);
    d2_boot_t boot;
    firc_strategy_error_t err;

    /* Successful boot, no reservation argument. */
    memset(&boot, 0xaa, sizeof boot);
    int fd = temp_file_fd(flow, flow_len);
    check_ok("boot success fd created", fd >= 0);
    firc_err_t fr = d2_boot_load(fd, false, 0, FLOW_ID, &boot, &err);
    check("boot success", FIRC_OK, fr);
    check("boot success err none", FIRC_STRATEGY_ERROR_NONE, err.kind);
    check("boot success fd closed", 1, fd_is_closed(fd));
    check_ok("boot success registry/pool/view",
             boot.registry_loaded && boot.pool_ready && boot.pool_arena != NULL &&
                 d2_registry_count(&boot.registry) == 72u &&
                 boot.view.entry != NULL && boot.view.ir != NULL &&
                 boot.view.requirements == 0x01u);
    d2_pool_stats_t pst;
    check_ok("boot pool empty 1MiB",
             d2_pool_get_stats(&boot.pool, &pst) && pst.used_bytes == 0 &&
                 pst.capacity <= D2_POOL_BYTES && pst.capacity >= D2_POOL_BYTES - 64u);
    d2_boot_free(&boot);
    check_ok("boot free clears", boot.pool_arena == NULL && !boot.pool_ready &&
                                     !boot.registry_loaded && boot.view.ir == NULL);
    d2_boot_free(&boot); /* idempotent */

    /* Exact reservation grant succeeds; short/zero/oversize grants fail SET_LIMIT. */
    fd = temp_file_fd(flow, flow_len);
    fr = d2_boot_load(fd, true, flow_est.resident_bytes, FLOW_ID, &boot, &err);
    check("boot exact grant ok", FIRC_OK, fr);
    check("boot exact grant fd closed", 1, fd_is_closed(fd));
    d2_boot_free(&boot);

    fd = temp_file_fd(flow, flow_len);
    fr = d2_boot_load(fd, true, flow_est.resident_bytes - 1u, FLOW_ID, &boot, &err);
    check_ok("boot short grant rejected",
             fr != FIRC_OK && err.kind == FIRC_STRATEGY_ERROR_SET_LIMIT && err.why[0] != '\0' &&
                 fd_is_closed(fd) && boot_failed_zeroed(&boot));
    d2_boot_free(&boot);

    fd = temp_file_fd(flow, flow_len);
    fr = d2_boot_load(fd, true, 0, FLOW_ID, &boot, &err);
    check_ok("boot zero grant rejected",
             fr != FIRC_OK && err.kind == FIRC_STRATEGY_ERROR_SET_LIMIT &&
                 fd_is_closed(fd) && boot_failed_zeroed(&boot));
    d2_boot_free(&boot);

    fd = temp_file_fd(flow, flow_len);
    fr = d2_boot_load(fd, true, D2_BOOT_RESERVE_MAX + 1u, FLOW_ID, &boot, &err);
    check_ok("boot oversized grant rejected",
             fr != FIRC_OK && err.kind == FIRC_STRATEGY_ERROR_SET_LIMIT &&
                 fd_is_closed(fd) && boot_failed_zeroed(&boot));
    d2_boot_free(&boot);

    /* Manual ID failures close the FD and allocate no pool. */
    fd = temp_file_fd(flow, flow_len);
    fr = d2_boot_load(fd, false, 0, MISSING_ID, &boot, &err);
    check_ok("boot missing id rejected",
             fr != FIRC_OK && err.kind == FIRC_STRATEGY_ERROR_OTHER && err.why[0] != '\0' &&
                 fd_is_closed(fd) && boot_failed_zeroed(&boot));
    d2_boot_free(&boot);

    fd = temp_file_fd(flow, flow_len);
    fr = d2_boot_load(fd, false, 0, "d2:xyz", &boot, &err);
    check_ok("boot malformed id rejected",
             fr != FIRC_OK && err.kind == FIRC_STRATEGY_ERROR_OTHER &&
                 fd_is_closed(fd) && boot_failed_zeroed(&boot));
    d2_boot_free(&boot);

    /* Raw-requirement strategy must fail before TUN even though the snapshot is valid. */
    fd = temp_file_fd(raw, raw_len);
    fr = d2_boot_load(fd, false, 0, RAW_ID, &boot, &err);
    check_ok("boot raw strategy refused",
             fr != FIRC_OK && err.kind == FIRC_STRATEGY_ERROR_OTHER &&
                 strstr(err.why, "raw") != NULL && strstr(err.why, "flow-only") != NULL &&
                 fd_is_closed(fd) && boot_failed_zeroed(&boot));
    d2_boot_free(&boot);

    /* Empty/truncated/trailing snapshots are DOC_LIMIT and leave no pool. */
    fd = temp_file_fd(NULL, 0);
    fr = d2_boot_load(fd, false, 0, FLOW_ID, &boot, &err);
    check_ok("boot empty snapshot doc_limit",
             fr != FIRC_OK && err.kind == FIRC_STRATEGY_ERROR_DOC_LIMIT &&
                 fd_is_closed(fd) && boot_failed_zeroed(&boot));
    d2_boot_free(&boot);

    fd = temp_file_fd(flow, flow_len - 1u);
    fr = d2_boot_load(fd, false, 0, FLOW_ID, &boot, &err);
    check_ok("boot truncated snapshot doc_limit",
             fr != FIRC_OK && err.kind == FIRC_STRATEGY_ERROR_DOC_LIMIT &&
                 fd_is_closed(fd) && boot_failed_zeroed(&boot));
    d2_boot_free(&boot);

    uint8_t *extra = malloc(flow_len + 1u);
    check_ok("extra snapshot buffer", extra != NULL);
    if (extra != NULL) {
        memcpy(extra, flow, flow_len);
        extra[flow_len] = 0x42;
        fd = temp_file_fd(extra, flow_len + 1u);
        fr = d2_boot_load(fd, false, 0, FLOW_ID, &boot, &err);
        check_ok("boot trailing byte doc_limit",
                 fr != FIRC_OK && err.kind == FIRC_STRATEGY_ERROR_DOC_LIMIT &&
                     fd_is_closed(fd) && boot_failed_zeroed(&boot));
        d2_boot_free(&boot);
        free(extra);
    }

    /* >2 MiB serialized transport is SET_LIMIT and closes the FD. */
    char tmpl[] = "/tmp/firc_d2_boot_big_XXXXXX";
    int bigfd = mkstemp(tmpl);
    check_ok("big sparse temp fd", bigfd >= 0);
    if (bigfd >= 0) {
        (void)unlink(tmpl);
        check("sparse oversize file",
              0, ftruncate(bigfd, (off_t)(FIRC_STRATEGY_SERIALIZED_MAX_BYTES + 1u)));
        (void)lseek(bigfd, 0, SEEK_SET);
        fr = d2_boot_load(bigfd, false, 0, FLOW_ID, &boot, &err);
        check_ok("boot over 2MiB set_limit",
                 fr != FIRC_OK && err.kind == FIRC_STRATEGY_ERROR_SET_LIMIT &&
                     fd_is_closed(bigfd) && boot_failed_zeroed(&boot));
        d2_boot_free(&boot);
    }

    /* Null boot still closes the supplied FD. */
    fd = temp_file_fd(flow, flow_len);
    fr = d2_boot_load(fd, false, 0, FLOW_ID, NULL, &err);
    check_ok("boot null output closes fd",
             fr != FIRC_OK && err.kind == FIRC_STRATEGY_ERROR_OTHER && fd_is_closed(fd));

    free(flow);
    free(raw);
}

int main(void) {
    test_parsers();
    test_handshake();
    test_control_events();
    test_fd_except();
    test_boot();
    return unit_done("d2_bootmatch");
}
