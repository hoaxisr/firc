#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#include "unit.h"
#include "firc/strategy.h"
#include "firc/strategy_requirements.h"
#include "desync2/d2.h"
#include "desync2/d2engine.h"
#include "desync2/d2flight.h"
#include "desync2/d2io.h"
#include "desync2/d2pool.h"
#include "desync2/d2registry.h"
#include "d2_testir.h"

#ifndef D2_TEST_FIXTURE_DIR
#define D2_TEST_FIXTURE_DIR "tests/fixtures"
#endif

#define FAKE_FD 17
#define FAKE_MAX_STEPS 512
#define FAKE_SENT_CAP 131072

enum fake_kind { FK_OK = 1, FK_EAGAIN, FK_EINTR, FK_ERR, FK_ZERO };

typedef struct fake_step {
    uint8_t kind;
    int err;
    size_t max;
} fake_step_t;

typedef struct fake_state {
    fake_step_t steps[FAKE_MAX_STEPS];
    size_t step_count;
    size_t step_idx;
    size_t default_max;
    uint8_t sent[FAKE_SENT_CAP];
    size_t sent_len;
    int send_calls;
    const void *last_send_ptr;
    size_t last_send_len;
    int flags_seen_nonzero;
    int close_calls;
    int last_closed_fd;
    int shutdown_calls;
    int shutdown_rc;
    int shutdown_errno;
    int setsockopt_calls;
    int linger_set;
    struct linger linger;
    int recv_calls;
    int recv_rc;
    int recv_errno;
    uint8_t recv_data[64];
    size_t recv_len;
} fake_state_t;

static fake_state_t fs;
_Alignas(max_align_t) static uint8_t g_arena[D2_POOL_BYTES];
static d2_pool_t g_pool;
static d2_attempt_t g_att;
static d2_test_ir_t g_spec;
static uint8_t g_hello[82] = {
    0x16,0x03,0x03,0x00,0x4d,0x01,0x00,0x00,0x49,0x03,0x03,
    0xa0,0xa1,0xa2,0xa3,0xa4,0xa5,0xa6,0xa7,0xa8,0xa9,0xaa,0xab,
    0xac,0xad,0xae,0xaf,0xb0,0xb1,0xb2,0xb3,0xb4,0xb5,0xb6,0xb7,
    0xb8,0xb9,0xba,0xbb,0xbc,0xbd,0xbe,0xbf,
    0x00,0x00,0x02,0x13,0x01,0x01,0x00,
    0x00,0x1e,
    0x00,0x00,0x00,0x14,0x00,0x12,0x00,0x00,0x0f,
    0x77,0x77,0x77,0x2e,0x65,0x78,0x61,0x6d,0x70,0x6c,0x65,0x2e,0x63,0x6f,0x6d,
    0x00,0x0b,0x00,0x02,0x01,0x00
};

static void fake_reset(void) {
    memset(&fs, 0, sizeof fs);
    fs.shutdown_rc = 0;
    fs.recv_rc = 0;
}

static void fake_push(uint8_t kind, size_t max, int err) {
    if (fs.step_count < FAKE_MAX_STEPS) {
        fs.steps[fs.step_count].kind = kind;
        fs.steps[fs.step_count].max = max;
        fs.steps[fs.step_count].err = err;
        fs.step_count++;
    }
}

static void fake_push_ok(size_t max) { fake_push(FK_OK, max, 0); }
static void fake_push_err(int err) { fake_push(FK_ERR, 0, err); }

static ssize_t fake_send_impl(int fd, const void *buf, size_t len) {
    fs.send_calls++;
    fs.last_send_ptr = buf;
    fs.last_send_len = len;
    if (fd != FAKE_FD) { errno = EBADF; return -1; }
    size_t n = len;
    if (fs.step_idx < fs.step_count) {
        fake_step_t st = fs.steps[fs.step_idx++];
        if (st.kind == FK_EAGAIN) { errno = EAGAIN; return -1; }
        if (st.kind == FK_EINTR) { errno = EINTR; return -1; }
        if (st.kind == FK_ERR) { errno = st.err; return -1; }
        if (st.kind == FK_ZERO) { return 0; }
        if (st.max > 0 && st.max < n) { n = st.max; }
    } else if (fs.default_max > 0 && fs.default_max < n) {
        n = fs.default_max;
    }
    if (fs.sent_len + n > sizeof fs.sent) { errno = EIO; return -1; }
    memcpy(fs.sent + fs.sent_len, buf, n);
    fs.sent_len += n;
    return (ssize_t)n;
}

static ssize_t fake_send(int fd, const void *buf, size_t len, int flags) {
    if (flags != 0) { fs.flags_seen_nonzero = 1; }
    return fake_send_impl(fd, buf, len);
}

static int fake_close(int fd) {
    fs.close_calls++;
    fs.last_closed_fd = fd;
    return 0;
}

static ssize_t fake_recv(int fd, void *buf, size_t cap, int flags) {
    if (flags != 0) { fs.flags_seen_nonzero = 1; }
    fs.recv_calls++;
    if (fd != FAKE_FD) { errno = EBADF; return -1; }
    if (fs.recv_rc < 0) { errno = fs.recv_errno != 0 ? fs.recv_errno : EAGAIN; return -1; }
    size_t n = fs.recv_len < cap ? fs.recv_len : cap;
    if (fs.recv_rc > 0 && (size_t)fs.recv_rc < n) { n = (size_t)fs.recv_rc; }
    memcpy(buf, fs.recv_data, n);
    return (ssize_t)n;
}

static int fake_shutdown(int fd, int how) {
    (void)fd;
    (void)how;
    fs.shutdown_calls++;
    if (fs.shutdown_rc < 0) {
        errno = fs.shutdown_errno != 0 ? fs.shutdown_errno : EIO;
        return -1;
    }
    return 0;
}

static int fake_setsockopt(int fd, int level, int optname, const void *optval,
                           socklen_t optlen) {
    (void)fd;
    fs.setsockopt_calls++;
    if (level == SOL_SOCKET && optname == SO_LINGER && optval != NULL &&
        optlen == (socklen_t)sizeof(struct linger)) {
        fs.linger_set = 1;
        memcpy(&fs.linger, optval, sizeof(struct linger));
    }
    return 0;
}

static int fake_getsockopt(int fd, int level, int optname, void *optval, socklen_t *optlen) {
    (void)fd;
    (void)level;
    (void)optname;
    (void)optval;
    (void)optlen;
    return -1;
}

static const d2_io_ops_t g_fake_io = {
    .read = NULL,
    .close = fake_close,
    .send = fake_send,
    .recv = fake_recv,
    .shutdown = fake_shutdown,
    .setsockopt = fake_setsockopt,
    .getsockopt = fake_getsockopt,
};

static void check_ok(const char *what, int cond) {
    check(what, 1, cond ? 1 : 0);
}

static void pool_setup(void) {
    check("pool init", D2_OK, d2_pool_init(&g_pool, g_arena, sizeof g_arena));
}

static void check_pool_released(const char *what) {
    d2_pool_stats_t st;
    bool got = d2_pool_get_stats(&g_pool, &st);
    check_ok(what, got && st.used_bytes == 0 && st.live_blocks == 0);
}

static int open_att(d2_attempt_t *att, d2_pool_t *pool, const firc_d2_ir_t *ir,
                    uint16_t dport) {
    d2_attempt_cfg_t cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.fd = FAKE_FD;
    cfg.io = &g_fake_io;
    cfg.pool = pool;
    cfg.ir = ir;
    cfg.dport = dport;
    return d2_attempt_open(att, &cfg);
}

static firc_d2_ir_t *make_split_ir(uint32_t mask, uint16_t delay_ms,
                                   const uint8_t *bases, const int32_t *vals, size_t npos) {
    d2_tir_reset(&g_spec);
    d2_test_profile_t *p = d2_tir_add_profile(&g_spec, mask);
    d2_test_stage_t *st = d2_tir_add_stage(p, FIRC_D2_OP_SPLIT);
    st->st.delay_ms = delay_ms;
    for (size_t i = 0; i < npos; i++) { d2_tir_add_pos(st, bases[i], vals[i]); }
    return d2_tir_build(&g_spec, NULL);
}

static firc_d2_ir_t *make_tlsrec_split_ir(const uint8_t *bases, const int32_t *vals,
                                          size_t npos, int with_split,
                                          const uint8_t *sbases, const int32_t *svals,
                                          size_t ns, uint16_t split_delay) {
    d2_tir_reset(&g_spec);
    d2_test_profile_t *p = d2_tir_add_profile(&g_spec, FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO);
    d2_test_stage_t *t = d2_tir_add_stage(p, FIRC_D2_OP_TLSREC);
    for (size_t i = 0; i < npos; i++) { d2_tir_add_pos(t, bases[i], vals[i]); }
    if (with_split) {
        d2_test_stage_t *s = d2_tir_add_stage(p, FIRC_D2_OP_SPLIT);
        s->st.delay_ms = split_delay;
        for (size_t i = 0; i < ns; i++) { d2_tir_add_pos(s, sbases[i], svals[i]); }
    }
    return d2_tir_build(&g_spec, NULL);
}

static bool load_fixture_ir(const char *name, d2_registry_t *reg, d2_entry_view_t *view) {
    char path[1024];
    int n = snprintf(path, sizeof path, "%s/%s", D2_TEST_FIXTURE_DIR, name);
    if (n <= 0 || (size_t)n >= sizeof path) { return false; }
    FILE *f = fopen(path, "rb");
    if (f == NULL) { return false; }
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return false; }
    long sz = ftell(f);
    if (sz <= 0) { fclose(f); return false; }
    if (fseek(f, 0, SEEK_SET) != 0) { fclose(f); return false; }
    uint8_t *data = malloc((size_t)sz);
    if (data == NULL) { fclose(f); return false; }
    bool ok = fread(data, 1u, (size_t)sz, f) == (size_t)sz;
    fclose(f);
    firc_strategy_error_t err;
    bool loaded = ok &&
                  d2_registry_load_bytes(data, (size_t)sz, D2_REGISTRY_GRANT_NONE, NULL, reg,
                                         &err) == FIRC_OK;
    free(data);
    if (!loaded) { return false; }
    bool found = false;
    for (size_t i = 0; i < d2_registry_count(reg); i++) {
        const firc_snapshot_entry_t *e = d2_registry_entry(reg, i);
        if (e != NULL && e->source == FIRC_SOURCE_EXTERNAL_D2) {
            found = d2_registry_view_at(reg, i, view);
            break;
        }
    }
    if (!found) { d2_registry_free(reg); }
    return found;
}

static void drive_simple_to_terminal(d2_attempt_t *att, uint64_t *now, int max_calls) {
    for (int i = 0; i < max_calls; i++) {
        if (d2_attempt_peek_result(att) != D2_RESULT_NONE) { return; }
        int next = -2;
        int rc = d2_attempt_due(att, *now, &next);
        if (rc != D2_OK || next == -2) { return; }
        if (next > 0) { *now += (uint64_t)next; }
    }
}

static void test_transition_table(void) {
    static const bool legal[6][6] = {
        /* to: OPEN COLLECTING PLANNING READY COMMITTED RELAY */
        {false, true, false, false, false, false},
        {false, false, true, false, false, false},
        {false, false, false, true, false, false},
        {false, false, false, false, true, false},
        {false, false, false, false, false, true},
        {false, false, false, false, false, false},
    };
    bool trans_ok = true;
    for (int a = 0; a < 6; a++) {
        for (int b = 0; b < 6; b++) {
            if (d2_attempt_transition_allowed((enum d2_phase)a, (enum d2_phase)b) != legal[a][b]) {
                trans_ok = false;
            }
        }
    }
    check_ok("transition table exact", trans_ok);
    check_ok("clean only precommit",
             d2_attempt_result_allowed(D2_PHASE_COLLECTING, D2_RESULT_NOT_APPLICABLE) &&
                 d2_attempt_result_allowed(D2_PHASE_READY_TO_COMMIT, D2_RESULT_LOCAL_ERROR_CLEAN) &&
                 !d2_attempt_result_allowed(D2_PHASE_COMMITTED, D2_RESULT_NOT_APPLICABLE) &&
                 !d2_attempt_result_allowed(D2_PHASE_COMMITTED, D2_RESULT_LOCAL_ERROR_CLEAN));
    check_ok("abort/transport only committed",
             d2_attempt_result_allowed(D2_PHASE_COMMITTED, D2_RESULT_LOCAL_ABORT) &&
                 d2_attempt_result_allowed(D2_PHASE_COMMITTED, D2_RESULT_TRANSPORT_FAILURE) &&
                 !d2_attempt_result_allowed(D2_PHASE_PLANNING, D2_RESULT_LOCAL_ABORT) &&
                 !d2_attempt_result_allowed(D2_PHASE_RELAY, D2_RESULT_TRANSPORT_FAILURE));
    check_ok("applied committed/relay",
             d2_attempt_result_allowed(D2_PHASE_COMMITTED, D2_RESULT_APPLIED) &&
                 d2_attempt_result_allowed(D2_PHASE_RELAY, D2_RESULT_APPLIED) &&
                 !d2_attempt_result_allowed(D2_PHASE_READY_TO_COMMIT, D2_RESULT_APPLIED));
    check_ok("cancelled active phases",
             d2_attempt_result_allowed(D2_PHASE_OPEN, D2_RESULT_CANCELLED) &&
                 d2_attempt_result_allowed(D2_PHASE_COMMITTED, D2_RESULT_CANCELLED) &&
                 !d2_attempt_result_allowed(D2_PHASE_RELAY, D2_RESULT_CANCELLED) &&
                 !d2_attempt_result_allowed(D2_PHASE_OPEN, D2_RESULT_NONE));
    check_ok("result names",
             strcmp(d2_attempt_result_name(D2_RESULT_NOT_APPLICABLE), "not_applicable") == 0 &&
                 strcmp(d2_attempt_result_name(D2_RESULT_LOCAL_ERROR_CLEAN), "local_error_clean") == 0 &&
                 strcmp(d2_attempt_result_name(D2_RESULT_APPLIED), "applied") == 0 &&
                 strcmp(d2_attempt_result_name(D2_RESULT_LOCAL_ABORT), "local_abort") == 0 &&
                 strcmp(d2_attempt_result_name(D2_RESULT_TRANSPORT_FAILURE),
                        "transport_failure") == 0 &&
                 strcmp(d2_attempt_result_name(D2_RESULT_CANCELLED), "cancelled") == 0);
}

static void test_open_empty_and_timeout(void) {
    fake_reset();
    pool_setup();
    const uint8_t ex[] = {0};
    firc_d2_ir_t *ir = make_split_ir(FIRC_D2_PAYLOAD_ALL, 0,
                                     (const uint8_t[]){FIRC_D2_POS_NUM}, (const int32_t[]){1}, 1);
    check_ok("empty ir", ir != NULL);
    if (ir == NULL) { return; }
    d2_attempt_cfg_t cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.fd = -1;
    cfg.io = &g_fake_io;
    cfg.pool = &g_pool;
    cfg.ir = ir;
    check("open invalid fd", D2_ERR_INVAL, d2_attempt_open(&g_att, &cfg));
    cfg.fd = FAKE_FD;
    cfg.io = NULL;
    check("open invalid io", D2_ERR_INVAL, d2_attempt_open(&g_att, &cfg));
    cfg.io = &g_fake_io;
    cfg.pool = NULL;
    check("open invalid pool", D2_ERR_INVAL, d2_attempt_open(&g_att, &cfg));
    check_ok("open valid", open_att(&g_att, &g_pool, ir, 443) == D2_OK);
    check("open phase open", D2_PHASE_OPEN, d2_attempt_phase(&g_att));
    check("open no result", D2_RESULT_NONE, d2_attempt_peek_result(&g_att));
    check("open fd", FAKE_FD, d2_attempt_fd(&g_att));
    int next = 0;
    check("open due -2", D2_OK, d2_attempt_due(&g_att, 100, &next));
    check("open due next -2", -2, next);
    check("open due no io", 0, fs.send_calls + fs.close_calls);

    /* send(n=0) is the server-first clean passthrough signal. */
    check("send n0 fatal", D2_SEND_FATAL, d2_attempt_send(&g_att, NULL, 0, 100));
    check("send n0 result", D2_RESULT_NOT_APPLICABLE, d2_attempt_peek_result(&g_att));
    check("send n0 no fd close", 0, fs.close_calls);
    check("send n0 fd still open", FAKE_FD, d2_attempt_fd(&g_att));
    check("send n0 no send", 0, fs.send_calls);
    size_t owned_len = 99;
    const uint8_t *owned = d2_attempt_owned_bytes(&g_att, &owned_len);
    check_ok("send n0 empty owned", owned == NULL && owned_len == 0);
    check_ok("send n0 release false", !d2_attempt_owned_bytes_release(&g_att));
    check_pool_released("send n0 pool clean");
    enum d2_attempt_result res = D2_RESULT_NONE;
    check("result first", D2_OK, d2_attempt_result(&g_att, &res));
    check("result value NA", D2_RESULT_NOT_APPLICABLE, res);
    check("result one-shot", D2_ERR_NOENT, d2_attempt_result(&g_att, &res));
    check("step after terminal rejected", D2_ERR_STATE, d2_attempt_step(&g_att, 101));
    check("send after terminal invalid", D2_SEND_INVAL,
          d2_attempt_send(&g_att, ex, 1, 101));
    next = 0;
    check("due after terminal", D2_OK, d2_attempt_due(&g_att, 102, &next));
    check("due after terminal -2", -2, next);
    check("close after clean ok", D2_OK, d2_attempt_close(&g_att, 103));
    check("close after clean no fd close", 0, fs.close_calls);
    check("close idempotent", D2_OK, d2_attempt_close(&g_att, 104));
    check("close idempotent no fd close", 0, fs.close_calls);

    /* First send larger than 64KiB: clean not_applicable without allocation. */
    check_ok("reopen valid", open_att(&g_att, &g_pool, ir, 443) == D2_OK);
    static uint8_t big[65537];
    memset(big, 'G', sizeof big);
    big[0] = 'G';
    big[1] = 'E';
    big[2] = 'T';
    big[3] = ' ';
    check("oversize first send fatal", D2_SEND_FATAL,
          d2_attempt_send(&g_att, big, sizeof big, 100));
    check("oversize first send NA", D2_RESULT_NOT_APPLICABLE,
          d2_attempt_peek_result(&g_att));
    owned = d2_attempt_owned_bytes(&g_att, &owned_len);
    check_ok("oversize first send empty owned", owned == NULL && owned_len == 0);
    check("oversize first send no send", 0, fs.send_calls);
    check("oversize first send fd open", FAKE_FD, d2_attempt_fd(&g_att));
    check_pool_released("oversize first send pool clean");
    check("close oversize", D2_OK, d2_attempt_close(&g_att, 101));

    /* Unknown payload: immediate clean passthrough with exact original bytes. */
    fake_reset();
    check_ok("reopen unknown", open_att(&g_att, &g_pool, ir, 443) == D2_OK);
    const uint8_t ssh[] = "SSH-2.0-OpenSSH_9.0\r\n";
    check("ssh send accepted then terminal", D2_SEND_FATAL,
          d2_attempt_send(&g_att, ssh, sizeof ssh - 1u, 200));
    check("ssh result NA", D2_RESULT_NOT_APPLICABLE, d2_attempt_peek_result(&g_att));
    owned = d2_attempt_owned_bytes(&g_att, &owned_len);
    check("ssh owned len exact", sizeof ssh - 1u, (long)(owned_len));
    check_mem("ssh owned original bytes", ssh, owned, sizeof ssh - 1u);
    check("ssh no socket sends", 0, fs.send_calls);
    check("ssh fd open", FAKE_FD, d2_attempt_fd(&g_att));
    check_ok("ssh owned release", d2_attempt_owned_bytes_release(&g_att));
    check_ok("ssh double reveal release rejected", !d2_attempt_owned_bytes_release(&g_att));
    check_ok("ssh owned gone", d2_attempt_owned_bytes(&g_att, &owned_len) == NULL &&
                                   owned_len == 0);
    check_pool_released("ssh pool released");
    check("ssh close", D2_OK, d2_attempt_close(&g_att, 201));
    check("ssh close no fd close", 0, fs.close_calls);

    /* Collection timeout: 250ms from first byte, repeated sends do not extend. */
    fake_reset();
    check_ok("reopen timeout", open_att(&g_att, &g_pool, ir, 443) == D2_OK);
    check("timeout part1", D2_SEND_OK,
          d2_attempt_send(&g_att, (const uint8_t *)"GET /", 5, 1000));
    check("timeout collecting", D2_PHASE_COLLECTING, d2_attempt_phase(&g_att));
    check("timeout pool used", 1, g_pool.used_bytes > 0);
    next = -1;
    check("timeout due", D2_OK, d2_attempt_due(&g_att, 1000, &next));
    check("timeout due 250", 250, next);
    check("timeout part2", D2_SEND_OK,
          d2_attempt_send(&g_att, (const uint8_t *)"host", 4, 1100));
    check("timeout due at 1100", D2_OK, d2_attempt_due(&g_att, 1100, &next));
    check("timeout still 150", 150, next);
    check("timeout before deadline ok", D2_OK, d2_attempt_step(&g_att, 1249));
    check("timeout before deadline no result", D2_RESULT_NONE, d2_attempt_peek_result(&g_att));
    check("timeout due at deadline", D2_OK, d2_attempt_due(&g_att, 1250, &next));
    check("timeout result NA", D2_RESULT_NOT_APPLICABLE, d2_attempt_peek_result(&g_att));
    check("timeout due after -2", -2, next);
    owned = d2_attempt_owned_bytes(&g_att, &owned_len);
    check("timeout owned len", 9, (long)(owned_len));
    check_mem("timeout owned bytes", "GET /host", owned, 9);
    check("timeout no send", 0, fs.send_calls);
    check("timeout fd open", FAKE_FD, d2_attempt_fd(&g_att));
    check_ok("timeout release owned", d2_attempt_owned_bytes_release(&g_att));
    check_pool_released("timeout pool released");
    check("timeout close", D2_OK, d2_attempt_close(&g_att, 1251));
    check("timeout no fd close", 0, fs.close_calls);

    /* send after deadline but before due also returns clean result. */
    fake_reset();
    check_ok("reopen send-expiry", open_att(&g_att, &g_pool, ir, 443) == D2_OK);
    check("send-expiry partial", D2_SEND_OK,
          d2_attempt_send(&g_att, (const uint8_t *)"POST /", 6, 50));
    check("send-expiry late send fatal", D2_SEND_FATAL,
          d2_attempt_send(&g_att, (const uint8_t *)"x", 1, 300));
    check("send-expiry result NA", D2_RESULT_NOT_APPLICABLE, d2_attempt_peek_result(&g_att));
    owned = d2_attempt_owned_bytes(&g_att, &owned_len);
    check_ok("send-expiry original bytes only", owned != NULL && owned_len == 6 &&
                                                   memcmp(owned, "POST /", 6) == 0);
    check_ok("send-expiry release", d2_attempt_owned_bytes_release(&g_att));
    check_pool_released("send-expiry pool released");
    check("send-expiry close", D2_OK, d2_attempt_close(&g_att, 301));
    free(ir);
}

static void test_first_byte_no_pool_and_backpressure(void) {
    _Alignas(max_align_t) static uint8_t small_arena[64];
    d2_pool_t small;
    check("tiny pool init", D2_OK, d2_pool_init(&small, small_arena, sizeof small_arena));
    fake_reset();
    const uint8_t bases[] = {FIRC_D2_POS_NUM};
    const int32_t vals[] = {1};
    firc_d2_ir_t *ir = make_split_ir(FIRC_D2_PAYLOAD_ALL, 0, bases, vals, 1);
    check_ok("tiny ir", ir != NULL);
    if (ir == NULL) { return; }
    /* Fill the tiny pool with one raw block so nothing is left for the first byte. */
    void *block = d2_pool_alloc(&small, 1);
    check_ok("tiny blocker", block != NULL);
    d2_pool_stats_t before;
    d2_pool_get_stats(&small, &before);
    check_ok("open tiny", open_att(&g_att, &small, ir, 80) == D2_OK);
    check("first byte no pool fatal", D2_SEND_FATAL,
          d2_attempt_send(&g_att, (const uint8_t *)"G", 1, 1000));
    check("first byte no pool result clean", D2_RESULT_LOCAL_ERROR_CLEAN,
          d2_attempt_peek_result(&g_att));
    check("first byte no pool no send", 0, fs.send_calls);
    check("first byte no pool fd open", FAKE_FD, d2_attempt_fd(&g_att));
    d2_pool_stats_t after;
    d2_pool_get_stats(&small, &after);
    check("first byte no pool accounting unchanged",
          (long)(before.used_bytes), (long)(after.used_bytes));
    int next = 0;
    check("first byte no pool due -2", D2_OK, d2_attempt_due(&g_att, 1000, &next));
    check("first byte no pool next -2", -2, next);
    size_t len = 9;
    check_ok("first byte no pool no owned", d2_attempt_owned_bytes(&g_att, &len) == NULL &&
                                                len == 0);
    check("tiny close", D2_OK, d2_attempt_close(&g_att, 1001));
    check("tiny blocker release", 1, d2_pool_release(&small, block));
    d2_pool_stats_t finalst;
    d2_pool_get_stats(&small, &finalst);
    check("tiny pool zero", 0, (long)(finalst.used_bytes));
    d2_pool_destroy(&small);

    /* After first accepted byte: growth failure -> SEND_AGAIN no copy, timeout clean. */
    _Alignas(max_align_t) static uint8_t mid_arena[1024];
    d2_pool_t mid;
    check("mid pool init", D2_OK, d2_pool_init(&mid, mid_arena, sizeof mid_arena));
    fake_reset();
    check_ok("open mid", open_att(&g_att, &mid, ir, 80) == D2_OK);
    check("mid accept small", D2_SEND_OK,
          d2_attempt_send(&g_att, (const uint8_t *)"GET ", 4, 500));
    d2_pool_stats_t mid_before;
    d2_pool_get_stats(&mid, &mid_before);
    static uint8_t chunk[1000];
    memset(chunk, 'x', sizeof chunk);
    check("mid second send backpressure", D2_SEND_AGAIN,
          d2_attempt_send(&g_att, chunk, sizeof chunk, 501));
    d2_pool_stats_t mid_after;
    d2_pool_get_stats(&mid, &mid_after);
    check("backpressure no alloc/copy", (long)(mid_before.used_bytes), (long)(mid_after.used_bytes));
    check("backpressure accepted len unchanged", 4, (long)(g_att.accepted_len));
    check("mid no result yet", D2_RESULT_NONE, d2_attempt_peek_result(&g_att));
    next = -1;
    check("mid due armed", D2_OK, d2_attempt_due(&g_att, 501, &next));
    check("mid due 249", 249, next);
    check("mid due at deadline", D2_OK, d2_attempt_due(&g_att, 750, &next));
    check("mid expiry NA", D2_RESULT_NOT_APPLICABLE, d2_attempt_peek_result(&g_att));
    size_t olen = 0;
    const uint8_t *ob = d2_attempt_owned_bytes(&g_att, &olen);
    check_ok("mid expiry owned exact", ob != NULL && olen == 4 && memcmp(ob, "GET ", 4) == 0);
    check_ok("mid release owned", d2_attempt_owned_bytes_release(&g_att));
    d2_pool_stats_t mid_end;
    d2_pool_get_stats(&mid, &mid_end);
    check("mid pool zero after release", 0, (long)(mid_end.used_bytes));
    check("mid close", D2_OK, d2_attempt_close(&g_att, 751));
    d2_pool_destroy(&mid);
    free(ir);
}

static void test_plan_wait_and_raw_clean(void) {
    /* Plan wait: pool has enough for data + plan but not the 64KiB stream reservation. */
    _Alignas(max_align_t) static uint8_t wait_arena[32768];
    d2_pool_t wp;
    check("wait pool init", D2_OK, d2_pool_init(&wp, wait_arena, sizeof wait_arena));
    fake_reset();
    const uint8_t bases[] = {FIRC_D2_POS_NUM, FIRC_D2_POS_MIDSLD};
    const int32_t vals[] = {1, 0};
    firc_d2_ir_t *ir = make_split_ir(FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO, 0, bases, vals, 2);
    check_ok("wait ir", ir != NULL);
    if (ir == NULL) { return; }
    check_ok("open wait", open_att(&g_att, &wp, ir, 443) == D2_OK);
    check("wait send hello", D2_SEND_OK,
          d2_attempt_send(&g_att, g_hello, sizeof g_hello, 2000));
    check("wait phase planning", D2_PHASE_PLANNING, d2_attempt_phase(&g_att));
    check("wait no result", D2_RESULT_NONE, d2_attempt_peek_result(&g_att));
    check("wait no socket send", 0, fs.send_calls);
    int next = -1;
    check("wait due", D2_OK, d2_attempt_due(&g_att, 2000, &next));
    check("wait retry 50ms", 50, next);
    int calls = 1;
    uint64_t now = 2000;
    while (d2_attempt_peek_result(&g_att) == D2_RESULT_NONE && calls < 100) {
        check("wait due step", D2_OK, d2_attempt_due(&g_att, now, &next));
        if (d2_attempt_peek_result(&g_att) != D2_RESULT_NONE) { break; }
        check_ok("wait timer positive, no zero spin", next > 0);
        now += (uint64_t)next;
        calls++;
    }
    check("wait expiry result clean", D2_RESULT_LOCAL_ERROR_CLEAN,
          d2_attempt_peek_result(&g_att));
    check("wait expiry happened at admit deadline", 3000, (long)(now));
    check_ok("wait retries bounded (no busy loop)", calls <= 25);
    check("wait expiry no sends", 0, fs.send_calls);
    size_t olen = 0;
    const uint8_t *ob = d2_attempt_owned_bytes(&g_att, &olen);
    check_ok("wait expiry original bytes", ob != NULL && olen == sizeof g_hello &&
                                              memcmp(ob, g_hello, sizeof g_hello) == 0);
    check("wait expiry fd open", FAKE_FD, d2_attempt_fd(&g_att));
    check_ok("wait release", d2_attempt_owned_bytes_release(&g_att));
    d2_pool_stats_t wst;
    d2_pool_get_stats(&wp, &wst);
    check("wait pool zero", 0, (long)(wst.used_bytes));
    check("wait close", D2_OK, d2_attempt_close(&g_att, now));
    d2_pool_destroy(&wp);

    /* Pool frees before deadline: retry plans and flow completes through due. */
    d2_pool_t fp;
    check("free pool init", D2_OK, d2_pool_init(&fp, g_arena, D2_POOL_BYTES));
    fake_reset();
    /* Reserve almost the whole pool so plan/grow cannot be reserved initially. */
    size_t free_now = d2_pool_free_bytes(&fp);
    void *blocker = d2_pool_alloc(&fp, free_now > 10000u ? free_now - 10000u : 0);
    check_ok("free blocker", blocker != NULL);
    check_ok("open free", open_att(&g_att, &fp, ir, 443) == D2_OK);
    check("free send hello", D2_SEND_OK,
          d2_attempt_send(&g_att, g_hello, sizeof g_hello, 100));
    check("free planning", D2_PHASE_PLANNING, d2_attempt_phase(&g_att));
    check("free plan wait flagged", 1, g_att.plan_wait ? 1 : 0);
    next = -1;
    check("free due retry", D2_OK, d2_attempt_due(&g_att, 100, &next));
    check("free retry timer positive", 1, next > 0);
    check("free still planning", D2_PHASE_PLANNING, d2_attempt_phase(&g_att));
    check_ok("free release blocker", d2_pool_release(&fp, blocker));
    /* Retry at 150 succeeds after space is freed. */
    check("free due 150", D2_OK, d2_attempt_due(&g_att, 150, &next));
    check("free phase ready", D2_PHASE_READY_TO_COMMIT, d2_attempt_phase(&g_att));
    /* due calls step again on next call at same time? Step now commits. */
    check("free due commit", D2_OK, d2_attempt_due(&g_att, 150, &next));
    check("free applied", D2_RESULT_APPLIED, d2_attempt_peek_result(&g_att));
    check("free next -2", -2, next);
    check("free sent hello", sizeof g_hello, (long)(fs.sent_len));
    check_mem("free sent bytes", g_hello, fs.sent, sizeof g_hello);
    check("free fd open", FAKE_FD, d2_attempt_fd(&g_att));
    d2_pool_stats_t fst;
    d2_pool_get_stats(&fp, &fst);
    check("free pool zero after applied", 0, (long)(fst.used_bytes));
    check("free close", D2_OK, d2_attempt_close(&g_att, 151));
    check("free no fd close", 0, fs.close_calls);
    d2_pool_destroy(&fp);
    free(ir);

    /* Raw fixture IR: clean unsupported, fd + original bytes returned, no send. */
    fake_reset();
    pool_setup();
    d2_registry_t reg;
    d2_entry_view_t view = {0};
    check_ok("raw fixture load", load_fixture_ir("d2_raw.snap", &reg, &view));
    if (view.ir != NULL) {
        check_ok("raw fixture open", open_att(&g_att, &g_pool, view.ir, 443) == D2_OK);
        check("raw fixture send fatal", D2_SEND_FATAL,
              d2_attempt_send(&g_att, g_hello, sizeof g_hello, 500));
        check("raw fixture clean result", D2_RESULT_LOCAL_ERROR_CLEAN,
              d2_attempt_peek_result(&g_att));
        size_t len = 0;
        const uint8_t *p = d2_attempt_owned_bytes(&g_att, &len);
        check_ok("raw fixture bytes returned", p != NULL && len == sizeof g_hello &&
                                                   memcmp(p, g_hello, sizeof g_hello) == 0);
        check("raw fixture no send", 0, fs.send_calls);
        check("raw fixture fd open", FAKE_FD, d2_attempt_fd(&g_att));
        check_ok("raw fixture release", d2_attempt_owned_bytes_release(&g_att));
        check_pool_released("raw fixture pool clean");
        check("raw fixture close", D2_OK, d2_attempt_close(&g_att, 501));
        check("raw fixture no fd close", 0, fs.close_calls);
    }
    d2_registry_free(&reg);
}

static void test_split_execution_partial_eagain_eintr(void) {
    fake_reset();
    pool_setup();
    const uint8_t bases[] = {FIRC_D2_POS_NUM, FIRC_D2_POS_MIDSLD};
    const int32_t vals[] = {1, 0};
    firc_d2_ir_t *ir = make_split_ir(FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO, 0, bases, vals, 2);
    check_ok("exec ir", ir != NULL);
    if (ir == NULL) { return; }
    check_ok("exec open", open_att(&g_att, &g_pool, ir, 443) == D2_OK);
    check("exec send hello", D2_SEND_OK,
          d2_attempt_send(&g_att, g_hello, sizeof g_hello, 100));
    check("exec ready", D2_PHASE_READY_TO_COMMIT, d2_attempt_phase(&g_att));
    check("exec no send before commit", 0, fs.send_calls);
    /* First step: EINTR retried, partial 3 bytes, then EAGAIN stops the pass. */
    fake_push(FK_EINTR, 0, 0);
    fake_push_ok(3); /* step 0 has 1 byte: writes 1 */
    fake_push_ok(2); /* step 1: writes 2 more bytes */
    fake_push(FK_EAGAIN, 0, 0);
    int next = -1;
    check("exec due commit", D2_OK, d2_attempt_due(&g_att, 100, &next));
    check("exec committed", D2_PHASE_COMMITTED, d2_attempt_phase(&g_att));
    check("exec no result", D2_RESULT_NONE, d2_attempt_peek_result(&g_att));
    check("exec sent partial 3", 3, (long)(fs.sent_len));
    check_mem("exec partial bytes", g_hello, fs.sent, 3);
    check("exec send calls EINTR+partials+EAGAIN", 4, fs.send_calls);
    check("exec next writable 0", 0, next);
    /* EAGAIN again at same time: still no resend, one call per step. */
    fake_push(FK_EAGAIN, 0, 0);
    check("exec due eagain", D2_OK, d2_attempt_due(&g_att, 100, &next));
    check("exec still 3 bytes", 3, (long)(fs.sent_len));
    check("exec next still 0", 0, next);
    check("exec no duplicate after eagain", 5, fs.send_calls);
    /* Allow writes with default chunk 5: one pass retries remaining but stops at quantum? */
    fs.default_max = 5;
    check("exec due writable", D2_OK, d2_attempt_due(&g_att, 101, &next));
    check("exec applied", D2_RESULT_APPLIED, d2_attempt_peek_result(&g_att));
    check("exec next -2", -2, next);
    check("exec sent total", sizeof g_hello, (long)(fs.sent_len));
    check_mem("exec full stream exact", g_hello, fs.sent, sizeof g_hello);
    check("exec phase relay", D2_PHASE_RELAY, d2_attempt_phase(&g_att));
    check("exec fd open", FAKE_FD, d2_attempt_fd(&g_att));
    check_ok("exec no close/linger", fs.close_calls == 0 && !fs.linger_set);
    check("exec flags zero", 0, fs.flags_seen_nonzero);
    check("exec data quota zero", 0, (long)(g_att.data_q.used_bytes));
    check("exec plan quota zero", 0, (long)(g_att.plan_q.used_bytes));
    check_pool_released("exec pool released on applied");
    /* One-shot result. */
    enum d2_attempt_result res = D2_RESULT_NONE;
    check("exec result take", D2_OK, d2_attempt_result(&g_att, &res));
    check("exec result applied", D2_RESULT_APPLIED, res);
    check("exec result second rejected", D2_ERR_NOENT, d2_attempt_result(&g_att, &res));
    /* Relay ops are direct: no pool allocation/copy, pointer identity, no timers. */
    fs.default_max = 0;
    d2_pool_stats_t st_before;
    d2_pool_get_stats(&g_pool, &st_before);
    const uint8_t relay_bytes[] = "relay-payload-direct";
    size_t sent_before = fs.sent_len;
    ssize_t sn = d2_attempt_relay_send(&g_att, relay_bytes, sizeof relay_bytes - 1u);
    check("relay send count", sizeof relay_bytes - 1u, sn);
    check_ok("relay send pointer identity", fs.last_send_ptr == relay_bytes);
    check("relay send appended", sizeof relay_bytes - 1u, (long)(fs.sent_len - sent_before));
    check_mem("relay send bytes", relay_bytes, fs.sent + sent_before, sizeof relay_bytes - 1u);
    /* Relay recv direct. */
    memcpy(fs.recv_data, "server", 6);
    fs.recv_len = 6;
    uint8_t rbuf[16];
    memset(rbuf, 0, sizeof rbuf);
    ssize_t rn = d2_attempt_relay_recv(&g_att, rbuf, sizeof rbuf);
    check("relay recv count", 6, rn);
    check_mem("relay recv bytes", "server", rbuf, 6);
    check("relay recv calls", 1, fs.recv_calls);
    fs.recv_rc = -1;
    fs.recv_errno = EAGAIN;
    check("relay recv eagain", -1, d2_attempt_relay_recv(&g_att, rbuf, sizeof rbuf));
    d2_pool_stats_t st_after;
    d2_pool_get_stats(&g_pool, &st_after);
    check_ok("relay no pool alloc/release", st_before.alloc_calls == st_after.alloc_calls &&
                                               st_before.release_calls == st_after.release_calls &&
                                               st_after.used_bytes == 0);
    check("relay due -2", D2_OK, d2_attempt_due(&g_att, 200, &next));
    check("relay due next -2", -2, next);
    check("relay step rejected", D2_ERR_STATE, d2_attempt_step(&g_att, 200));
    check("relay send after applied rejects engine send", D2_SEND_INVAL,
          d2_attempt_send(&g_att, (const uint8_t *)"x", 1, 200));
    check("relay finish shutdown", D2_OK, d2_attempt_finish(&g_att, 201));
    check("relay finish shutdown once", 1, fs.shutdown_calls);
    check("relay finish twice noop", D2_OK, d2_attempt_finish(&g_att, 202));
    check("relay finish still once", 1, fs.shutdown_calls);
    check("relay close", D2_OK, d2_attempt_close(&g_att, 203));
    check("relay close no fd close", 0, fs.close_calls);
    check("relay close idempotent", D2_OK, d2_attempt_close(&g_att, 204));
    free(ir);
}

static void test_quantum_and_delays(void) {
    fake_reset();
    pool_setup();
    /* 40KiB HTTP header to exercise 32KiB quantum cap. */
    static uint8_t req[40960];
    req[0] = 'G';
    req[1] = 'E';
    req[2] = 'T';
    req[3] = ' ';
    req[4] = '/';
    memset(req + 5, 'a', sizeof req - 5u - 4u);
    req[sizeof req - 4u] = '\r';
    req[sizeof req - 3u] = '\n';
    req[sizeof req - 2u] = '\r';
    req[sizeof req - 1u] = '\n';
    const uint8_t hb[] = {FIRC_D2_POS_NUM};
    const int32_t hv[] = {10};
    firc_d2_ir_t *hir = make_split_ir(FIRC_D2_PAYLOAD_HTTP_REQ, 0, hb, hv, 1);
    check_ok("quantum ir", hir != NULL);
    if (hir != NULL) {
        check_ok("quantum open", open_att(&g_att, &g_pool, hir, 80) == D2_OK);
        check("quantum send", D2_SEND_OK, d2_attempt_send(&g_att, req, sizeof req, 100));
        check("quantum ready", D2_PHASE_READY_TO_COMMIT, d2_attempt_phase(&g_att));
        int next = -1;
        check("quantum step1 due", D2_OK, d2_attempt_due(&g_att, 100, &next));
        check("quantum step1 committed", D2_PHASE_COMMITTED, d2_attempt_phase(&g_att));
        check("quantum step1 sent 32KiB", D2_QUANTUM_BYTES, (long)(fs.sent_len));
        check("quantum step1 next 0", 0, next);
        check("quantum no result yet", D2_RESULT_NONE, d2_attempt_peek_result(&g_att));
        check("quantum step2 due", D2_OK, d2_attempt_due(&g_att, 100, &next));
        check("quantum applied", D2_RESULT_APPLIED, d2_attempt_peek_result(&g_att));
        check("quantum next -2", -2, next);
        check("quantum total len", sizeof req, (long)(fs.sent_len));
        check_mem("quantum exact bytes", req, fs.sent, sizeof req);
        check_pool_released("quantum pool released");
        check("quantum close", D2_OK, d2_attempt_close(&g_att, 101));
        free(hir);
    }

    /* Delay as absolute deadline between split parts, no sleep/reset on repeated due. */
    fake_reset();
    const uint8_t bases[] = {FIRC_D2_POS_NUM, FIRC_D2_POS_MIDSLD};
    const int32_t vals[] = {1, 0};
    firc_d2_ir_t *ir = make_split_ir(FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO, 25, bases, vals, 2);
    check_ok("delay ir", ir != NULL);
    if (ir == NULL) { return; }
    check_ok("delay open", open_att(&g_att, &g_pool, ir, 443) == D2_OK);
    check("delay send", D2_SEND_OK, d2_attempt_send(&g_att, g_hello, sizeof g_hello, 100));
    int next = -1;
    check("delay due commit", D2_OK, d2_attempt_due(&g_att, 100, &next));
    check("delay part0 sent", 1, (long)(fs.sent_len));
    check("delay armed 25", 25, next);
    check("delay phase committed", D2_PHASE_COMMITTED, d2_attempt_phase(&g_att));
    check("delay due early", D2_OK, d2_attempt_due(&g_att, 110, &next));
    check("delay remaining 15", 15, next);
    check("delay no send before due", 1, (long)(fs.sent_len));
    check("delay repeated due no reset", D2_OK, d2_attempt_due(&g_att, 110, &next));
    check("delay still 15", 15, next);
    check("delay at 125", D2_OK, d2_attempt_due(&g_att, 125, &next));
    check("delay part1 sent total 68", 68, (long)(fs.sent_len));
    check("delay armed next 25", 25, next);
    check("delay at 149", D2_OK, d2_attempt_due(&g_att, 149, &next));
    check("delay remaining 1", 1, next);
    check("delay at 150", D2_OK, d2_attempt_due(&g_att, 150, &next));
    check("delay applied", D2_RESULT_APPLIED, d2_attempt_peek_result(&g_att));
    check("delay next -2", -2, next);
    check("delay final len", sizeof g_hello, (long)(fs.sent_len));
    check_mem("delay exact stream", g_hello, fs.sent, sizeof g_hello);
    check_pool_released("delay pool released");
    check("delay close", D2_OK, d2_attempt_close(&g_att, 151));
    free(ir);
}

static void test_tlsrec_execution_and_clean_original(void) {
    /* Successful tlsrec execution sends golden rewritten records. */
    fake_reset();
    pool_setup();
    const uint8_t bases[] = {FIRC_D2_POS_NUM, FIRC_D2_POS_MIDSLD};
    const int32_t vals[] = {10, 0};
    firc_d2_ir_t *ir = make_tlsrec_split_ir(bases, vals, 2, 0, NULL, NULL, 0, 0);
    check_ok("tlsrec exec ir", ir != NULL);
    if (ir != NULL) {
        check_ok("tlsrec open", open_att(&g_att, &g_pool, ir, 443) == D2_OK);
        check("tlsrec send", D2_SEND_OK, d2_attempt_send(&g_att, g_hello, sizeof g_hello, 100));
        check("tlsrec ready", D2_PHASE_READY_TO_COMMIT, d2_attempt_phase(&g_att));
        check("tlsrec no send precommit", 0, fs.send_calls);
        int next = -1;
        check("tlsrec due", D2_OK, d2_attempt_due(&g_att, 100, &next));
        check("tlsrec applied", D2_RESULT_APPLIED, d2_attempt_peek_result(&g_att));
        check("tlsrec golden len", 92, (long)(fs.sent_len));
        static const uint8_t h0[5] = {0x16, 0x03, 0x03, 0x00, 0x0a};
        static const uint8_t h1[5] = {0x16, 0x03, 0x03, 0x00, 0x35};
        static const uint8_t h2[5] = {0x16, 0x03, 0x03, 0x00, 0x0e};
        check_mem("tlsrec sent h0", h0, fs.sent, 5);
        check_mem("tlsrec sent p0", g_hello + 5, fs.sent + 5, 10);
        check_mem("tlsrec sent h1", h1, fs.sent + 15, 5);
        check_mem("tlsrec sent p1", g_hello + 15, fs.sent + 20, 53);
        check_mem("tlsrec sent h2", h2, fs.sent + 73, 5);
        check_mem("tlsrec sent p2", g_hello + 68, fs.sent + 78, 14);
        check_pool_released("tlsrec exec pool released");
        check("tlsrec close", D2_OK, d2_attempt_close(&g_att, 101));
        free(ir);
    }

    /* Finish before commit with tlsrec plan returns ORIGINAL accepted bytes, not rewritten. */
    fake_reset();
    ir = make_tlsrec_split_ir(bases, vals, 2, 0, NULL, NULL, 0, 0);
    if (ir != NULL) {
        check_ok("tlsrec finish open", open_att(&g_att, &g_pool, ir, 443) == D2_OK);
        check("tlsrec finish send", D2_SEND_OK,
              d2_attempt_send(&g_att, g_hello, sizeof g_hello, 200));
        check("tlsrec finish ready", D2_PHASE_READY_TO_COMMIT, d2_attempt_phase(&g_att));
        check("tlsrec finish ok", D2_OK, d2_attempt_finish(&g_att, 200));
        check("tlsrec finish clean result", D2_RESULT_NOT_APPLICABLE,
              d2_attempt_peek_result(&g_att));
        size_t olen = 0;
        const uint8_t *ob = d2_attempt_owned_bytes(&g_att, &olen);
        check("tlsrec finish original len", sizeof g_hello, (long)(olen));
        check_mem("tlsrec finish original bytes", g_hello, ob, sizeof g_hello);
        check("tlsrec finish no send", 0, fs.send_calls);
        check("tlsrec finish no shutdown", 0, fs.shutdown_calls);
        check("tlsrec finish fd open", FAKE_FD, d2_attempt_fd(&g_att));
        check("tlsrec finish plan quota zero", 0, (long)(g_att.plan_q.used_bytes));
        check_ok("tlsrec finish release", d2_attempt_owned_bytes_release(&g_att));
        check_pool_released("tlsrec finish pool released");
        check("tlsrec finish close", D2_OK, d2_attempt_close(&g_att, 201));
        check("tlsrec finish no fd close", 0, fs.close_calls);
        free(ir);
    }
}

static void test_after_flight_queue_and_finish(void) {
    fake_reset();
    pool_setup();
    const uint8_t bases[] = {FIRC_D2_POS_NUM, FIRC_D2_POS_MIDSLD};
    const int32_t vals[] = {1, 0};
    firc_d2_ir_t *ir = make_split_ir(FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO, 25, bases, vals, 2);
    check_ok("queue ir", ir != NULL);
    if (ir == NULL) { return; }
    check_ok("queue open", open_att(&g_att, &g_pool, ir, 443) == D2_OK);
    check("queue send hello", D2_SEND_OK,
          d2_attempt_send(&g_att, g_hello, sizeof g_hello, 100));
    int next = -1;
    /* Commit and send first part (1 byte), then delay holds. */
    check("queue commit", D2_OK, d2_attempt_due(&g_att, 100, &next));
    check("queue committed", D2_PHASE_COMMITTED, d2_attempt_phase(&g_att));
    check("queue first part", 1, (long)(fs.sent_len));
    d2_pool_stats_t st_before;
    d2_pool_get_stats(&g_pool, &st_before);
    check("queue pool at commit used", 1, st_before.used_bytes > 0);
    /* Finish after commit defers shutdown until applied. */
    check("queue finish pending", D2_OK, d2_attempt_finish(&g_att, 100));
    check("queue finish no shutdown yet", 0, fs.shutdown_calls);
    check("queue no result yet", D2_RESULT_NONE, d2_attempt_peek_result(&g_att));
    /* Queue after-flight bytes within the same 64KiB stream quota. */
    size_t room = D2_FLIGHT_MAX - sizeof g_hello;
    static uint8_t extra[D2_FLIGHT_MAX];
    for (size_t i = 0; i < sizeof extra; i++) { extra[i] = (uint8_t)(i * 31u + 7u); }
    check("queue fill quota ok", D2_SEND_OK,
          d2_attempt_send(&g_att, extra, room, 110));
    d2_pool_stats_t st_full;
    d2_pool_get_stats(&g_pool, &st_full);
    check_ok("queue post-commit no alloc", st_full.alloc_calls == st_before.alloc_calls);
    check("queue accepted len full", D2_FLIGHT_MAX, (long)(g_att.accepted_len));
    check("queue full refuses", D2_SEND_AGAIN,
          d2_attempt_send(&g_att, (const uint8_t *)"Z", 1, 111));
    d2_pool_stats_t st_rej;
    d2_pool_get_stats(&g_pool, &st_rej);
    check("queue refusal no accounting change",
          (long)(st_full.used_bytes), (long)(st_rej.used_bytes));
    check("queue refusal accepted len unchanged", D2_FLIGHT_MAX, (long)(g_att.accepted_len));
    /* Plan parts continue after delays; suffix included after last part. */
    check("queue due 125", D2_OK, d2_attempt_due(&g_att, 125, &next));
    check("queue not applied during suffix", D2_RESULT_NONE, d2_attempt_peek_result(&g_att));
    check("queue next timed for last part", 25, next);
    check("queue sent up to part1", 68, (long)(fs.sent_len));
    check("queue finish still no shutdown", 0, fs.shutdown_calls);
    check("queue due 150 pass1", D2_OK, d2_attempt_due(&g_att, 150, &next));
    check("queue still not applied after quantum", D2_RESULT_NONE,
          d2_attempt_peek_result(&g_att));
    check("queue quantum continuation next 0", 0, next);
    check("queue sent plan + partial suffix", 32836, (long)(fs.sent_len));
    check("queue finish still no shutdown", 0, fs.shutdown_calls);
    check("queue due 150 pass2", D2_OK, d2_attempt_due(&g_att, 150, &next));
    check("queue applied", D2_RESULT_APPLIED, d2_attempt_peek_result(&g_att));
    check("queue next -2", -2, next);
    check("queue finish shutdown deferred until applied", 1, fs.shutdown_calls);
    check("queue sent total full stream", D2_FLIGHT_MAX, (long)(fs.sent_len));
    check_ok("queue prefix exact hello", memcmp(fs.sent, g_hello, sizeof g_hello) == 0);
    check_ok("queue suffix exact", memcmp(fs.sent + sizeof g_hello, extra, room) == 0);
    check_pool_released("queue pool released after applied");
    check("queue close", D2_OK, d2_attempt_close(&g_att, 151));
    check("queue no fd close", 0, fs.close_calls);
    free(ir);
}

static void test_commit_failures_and_abort_paths(void) {
    const uint8_t bases[] = {FIRC_D2_POS_NUM, FIRC_D2_POS_MIDSLD};
    const int32_t vals[] = {1, 0};
    firc_d2_ir_t *ir = make_split_ir(FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO, 0, bases, vals, 2);
    check_ok("fail ir", ir != NULL);
    if (ir == NULL) { return; }

    struct fail_case {
        const char *name;
        int err;
        enum d2_attempt_result want;
    };
    static const struct fail_case cases[] = {
        {"first send EIO -> local_abort", EIO, D2_RESULT_LOCAL_ABORT},
        {"first send EPIPE -> transport_failure", EPIPE, D2_RESULT_TRANSPORT_FAILURE},
        {"first send ECONNRESET -> transport_failure", ECONNRESET, D2_RESULT_TRANSPORT_FAILURE},
    };
    for (size_t c = 0; c < sizeof cases / sizeof cases[0]; c++) {
        fake_reset();
        pool_setup();
        fake_push_err(cases[c].err);
        check_ok("fail open", open_att(&g_att, &g_pool, ir, 443) == D2_OK);
        check("fail send", D2_SEND_OK, d2_attempt_send(&g_att, g_hello, sizeof g_hello, 100));
        int next = -1;
        check("fail due", D2_OK, d2_attempt_due(&g_att, 100, &next));
        check(cases[c].name, cases[c].want, d2_attempt_peek_result(&g_att));
        check("fail no bytes sent", 0, (long)(fs.sent_len));
        check("fail abortive linger set", 1, fs.linger_set);
        check("fail linger off/zero", 1, fs.linger.l_onoff == 1 && fs.linger.l_linger == 0);
        check("fail fd closed once", 1, fs.close_calls);
        check("fail fd closed fd", FAKE_FD, fs.last_closed_fd);
        check("fail accessor fd -1", -1, d2_attempt_fd(&g_att));
        check_pool_released("fail pool released");
        check("fail due terminal -2", D2_OK, d2_attempt_due(&g_att, 101, &next));
        check("fail next -2", -2, next);
        check("fail no extra sends", 1, fs.send_calls);
        check("fail close terminal", D2_OK, d2_attempt_close(&g_att, 102));
        check("fail close no extra fd close", 1, fs.close_calls);
    }

    /* Partial plan then transport failure: no resend, no suffix, abortive close. */
    fake_reset();
    pool_setup();
    check_ok("partial fail open", open_att(&g_att, &g_pool, ir, 443) == D2_OK);
    check("partial fail send", D2_SEND_OK,
          d2_attempt_send(&g_att, g_hello, sizeof g_hello, 100));
    /* Queue suffix before commit; it must never be sent after commit failure. */
    check("partial fail queue suffix", D2_SEND_OK,
          d2_attempt_send(&g_att, (const uint8_t *)"SUFFIX", 6, 100));
    fake_push_ok(1);  /* step 0 writes its 1 byte */
    fake_push_ok(9);  /* step 1 writes 9 bytes (10 total) */
    fake_push_err(ECONNRESET);
    int next = -1;
    check("partial fail due", D2_OK, d2_attempt_due(&g_att, 100, &next));
    check("partial fail result transport", D2_RESULT_TRANSPORT_FAILURE,
          d2_attempt_peek_result(&g_att));
    check("partial fail sent only partial 10", 10, (long)(fs.sent_len));
    check_mem("partial fail bytes prefix", g_hello, fs.sent, 10);
    check("partial fail no suffix", 1, fs.sent_len < sizeof g_hello + 6u);
    check_ok("partial fail linger+close", fs.linger_set && fs.close_calls == 1);
    check("partial fail fd -1", -1, d2_attempt_fd(&g_att));
    check("partial fail send calls stuck", 3, fs.send_calls);
    check_pool_released("partial fail pool released");
    check("partial fail due -2", D2_OK, d2_attempt_due(&g_att, 101, &next));
    check("partial fail next -2", -2, next);
    check("partial fail step rejected", D2_ERR_STATE, d2_attempt_step(&g_att, 102));
    check("partial fail send rejected", D2_SEND_INVAL,
          d2_attempt_send(&g_att, (const uint8_t *)"x", 1, 102));
    enum d2_attempt_result res = D2_RESULT_NONE;
    check("partial fail result take", D2_OK, d2_attempt_result(&g_att, &res));
    check("partial fail result value", D2_RESULT_TRANSPORT_FAILURE, res);
    check("partial fail result one-shot", D2_ERR_NOENT, d2_attempt_result(&g_att, &res));
    check("partial fail close", D2_OK, d2_attempt_close(&g_att, 103));
    check("partial fail close idempotent", D2_OK, d2_attempt_close(&g_att, 104));
    check("partial fail no extra close", 1, fs.close_calls);
    free(ir);
}

static void test_cancel_close_and_finish(void) {
    const uint8_t bases[] = {FIRC_D2_POS_NUM, FIRC_D2_POS_MIDSLD};
    const int32_t vals[] = {1, 0};
    firc_d2_ir_t *ir = make_split_ir(FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO, 25, bases, vals, 2);
    check_ok("cancel ir", ir != NULL);
    if (ir == NULL) { return; }

    /* Cancel pre-commit closes fd normally and releases all resources. */
    fake_reset();
    pool_setup();
    check_ok("cancel-pre open", open_att(&g_att, &g_pool, ir, 443) == D2_OK);
    check("cancel-pre send", D2_SEND_OK,
          d2_attempt_send(&g_att, (const uint8_t *)"GET /", 5, 100));
    check("cancel-pre cancel", D2_OK, d2_attempt_cancel(&g_att, 101));
    check("cancel-pre result", D2_RESULT_CANCELLED, d2_attempt_peek_result(&g_att));
    check("cancel-pre fd closed", 1, fs.close_calls);
    check("cancel-pre no linger", 0, fs.linger_set);
    check("cancel-pre fd accessor -1", -1, d2_attempt_fd(&g_att));
    check("cancel-pre no send", 0, fs.send_calls);
    check_ok("cancel-pre no owned", d2_attempt_owned_bytes(&g_att, NULL) == NULL);
    check_pool_released("cancel-pre pool released");
    check("cancel-pre second cancel rejected", D2_ERR_STATE, d2_attempt_cancel(&g_att, 102));
    check("cancel-pre close", D2_OK, d2_attempt_close(&g_att, 103));
    check("cancel-pre close idempotent", D2_OK, d2_attempt_close(&g_att, 104));
    check("cancel-pre no extra close", 1, fs.close_calls);

    /* Close during collecting behaves as cancel and is idempotent. */
    fake_reset();
    check_ok("close-col open", open_att(&g_att, &g_pool, ir, 443) == D2_OK);
    check("close-col send", D2_SEND_OK,
          d2_attempt_send(&g_att, (const uint8_t *)"POST /", 6, 200));
    check("close-col close", D2_OK, d2_attempt_close(&g_att, 201));
    check("close-col result cancelled", D2_RESULT_CANCELLED, d2_attempt_peek_result(&g_att));
    check("close-col fd closed once", 1, fs.close_calls);
    check("close-col no linger", 0, fs.linger_set);
    check("close-col close again", D2_OK, d2_attempt_close(&g_att, 202));
    check("close-col still one close", 1, fs.close_calls);
    check_pool_released("close-col pool released");

    /* Close after commit before applied: abortive RST, no suffix, no shutdown. */
    fake_reset();
    check_ok("close-com open", open_att(&g_att, &g_pool, ir, 443) == D2_OK);
    check("close-com send", D2_SEND_OK,
          d2_attempt_send(&g_att, g_hello, sizeof g_hello, 300));
    int next = -1;
    check("close-com commit", D2_OK, d2_attempt_due(&g_att, 300, &next));
    check("close-com first part", 1, (long)(fs.sent_len));
    check("close-com close", D2_OK, d2_attempt_close(&g_att, 301));
    check("close-com result cancelled", D2_RESULT_CANCELLED, d2_attempt_peek_result(&g_att));
    check("close-com linger set", 1, fs.linger_set);
    check("close-com fd closed once", 1, fs.close_calls);
    check("close-com no shutdown", 0, fs.shutdown_calls);
    check("close-com no suffix sent", 1, (long)(fs.sent_len));
    check_pool_released("close-com pool released");
    check("close-com close again", D2_OK, d2_attempt_close(&g_att, 302));
    check("close-com still one close", 1, fs.close_calls);

    /* Cancel after commit: same abortive close; no further sends. */
    fake_reset();
    check_ok("cancel-com open", open_att(&g_att, &g_pool, ir, 443) == D2_OK);
    check("cancel-com send", D2_SEND_OK,
          d2_attempt_send(&g_att, g_hello, sizeof g_hello, 400));
    check("cancel-com commit", D2_OK, d2_attempt_due(&g_att, 400, &next));
    check("cancel-com cancel", D2_OK, d2_attempt_cancel(&g_att, 401));
    check("cancel-com result cancelled", D2_RESULT_CANCELLED, d2_attempt_peek_result(&g_att));
    check_ok("cancel-com linger+close", fs.linger_set && fs.close_calls == 1);
    check("cancel-com sent only first part", 1, (long)(fs.sent_len));
    check("cancel-com no shutdown", 0, fs.shutdown_calls);
    check_pool_released("cancel-com pool released");
    check("cancel-com close", D2_OK, d2_attempt_close(&g_att, 402));
    check("cancel-com no extra close", 1, fs.close_calls);

    /* Finish precommit with bytes -> clean passthrough, fd preserved, no FIN call. */
    fake_reset();
    check_ok("finish-pre open", open_att(&g_att, &g_pool, ir, 443) == D2_OK);
    check("finish-pre finish empty", D2_OK, d2_attempt_finish(&g_att, 500));
    check("finish-pre empty NA", D2_RESULT_NOT_APPLICABLE, d2_attempt_peek_result(&g_att));
    check("finish-pre no shutdown", 0, fs.shutdown_calls);
    check("finish-pre empty fd open", FAKE_FD, d2_attempt_fd(&g_att));
    check("finish-pre close", D2_OK, d2_attempt_close(&g_att, 501));
    check("finish-pre no fd close", 0, fs.close_calls);

    check_ok("finish-bytes open", open_att(&g_att, &g_pool, ir, 443) == D2_OK);
    check("finish-bytes send", D2_SEND_OK,
          d2_attempt_send(&g_att, (const uint8_t *)"GET /", 5, 600));
    check("finish-bytes finish", D2_OK, d2_attempt_finish(&g_att, 601));
    check("finish-bytes NA", D2_RESULT_NOT_APPLICABLE, d2_attempt_peek_result(&g_att));
    size_t olen = 0;
    const uint8_t *ob = d2_attempt_owned_bytes(&g_att, &olen);
    check_ok("finish-bytes exact bytes", ob != NULL && olen == 5 && memcmp(ob, "GET /", 5) == 0);
    check_ok("finish-bytes no send/shutdown", fs.send_calls == 0 && fs.shutdown_calls == 0);
    check_ok("finish-bytes release", d2_attempt_owned_bytes_release(&g_att));
    check_pool_released("finish-bytes pool released");
    check("finish-bytes close", D2_OK, d2_attempt_close(&g_att, 602));
    check("finish-bytes no fd close", 0, fs.close_calls);

    /* Shutdown failure after commit -> local_abort, abortive close, no applied. */
    fake_reset();
    check_ok("shutdown-fail open", open_att(&g_att, &g_pool, ir, 443) == D2_OK);
    check("shutdown-fail send", D2_SEND_OK,
          d2_attempt_send(&g_att, g_hello, sizeof g_hello, 700));
    check("shutdown-fail commit", D2_OK, d2_attempt_due(&g_att, 700, &next));
    check("shutdown-fail finish", D2_OK, d2_attempt_finish(&g_att, 700));
    fs.shutdown_rc = -1;
    fs.shutdown_errno = EIO;
    check("shutdown-fail due 725", D2_OK, d2_attempt_due(&g_att, 725, &next));
    check("shutdown-fail due 750", D2_OK, d2_attempt_due(&g_att, 750, &next));
    check("shutdown-fail local_abort", D2_RESULT_LOCAL_ABORT, d2_attempt_peek_result(&g_att));
    check_ok("shutdown-fail abortive close", fs.linger_set && fs.close_calls == 1);
    check_ok("shutdown-fail no applied", D2_RESULT_APPLIED != d2_attempt_peek_result(&g_att));
    check_pool_released("shutdown-fail pool released");
    check("shutdown-fail close", D2_OK, d2_attempt_close(&g_att, 751));
    check("shutdown-fail no extra close", 1, fs.close_calls);
    free(ir);
}

static void test_open_io_requirements(void) {
    fake_reset();
    pool_setup();
    const uint8_t b[] = {FIRC_D2_POS_NUM};
    const int32_t v[] = {1};
    firc_d2_ir_t *ir = make_split_ir(FIRC_D2_PAYLOAD_ALL, 0, b, v, 1);
    check_ok("io req ir", ir != NULL);
    if (ir == NULL) { return; }
    d2_attempt_cfg_t cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.fd = FAKE_FD;
    cfg.pool = &g_pool;
    cfg.ir = ir;
    cfg.dport = 443;
    static const char *const missing_ops[] = {
        "setsockopt", "shutdown", "recv", "send", "close"
    };
    d2_io_ops_t ops;
    char what[96];
    for (size_t i = 0; i < sizeof missing_ops / sizeof missing_ops[0]; i++) {
        ops = g_fake_io;
        if (strcmp(missing_ops[i], "setsockopt") == 0) {
            ops.setsockopt = NULL;
        } else if (strcmp(missing_ops[i], "shutdown") == 0) {
            ops.shutdown = NULL;
        } else if (strcmp(missing_ops[i], "recv") == 0) {
            ops.recv = NULL;
        } else if (strcmp(missing_ops[i], "send") == 0) {
            ops.send = NULL;
        } else {
            ops.close = NULL;
        }
        cfg.io = &ops;
        snprintf(what, sizeof what, "open rejects null %s", missing_ops[i]);
        check(what, D2_ERR_INVAL, d2_attempt_open(&g_att, &cfg));
        snprintf(what, sizeof what, "rejected null %s no fd touch", missing_ops[i]);
        check(what, 0,
              fs.send_calls + fs.recv_calls + fs.close_calls + fs.shutdown_calls +
                  fs.setsockopt_calls);
        snprintf(what, sizeof what, "rejected null %s inactive attempt", missing_ops[i]);
        check(what, 1,
              d2_attempt_phase(&g_att) == D2_PHASE_OPEN &&
                  d2_attempt_peek_result(&g_att) == D2_RESULT_NONE &&
                  d2_attempt_fd(&g_att) == -1);
    }
    ops = g_fake_io;
    cfg.io = &ops;
    check("open complete custom ops ok", D2_OK, d2_attempt_open(&g_att, &cfg));
    check("open complete custom ops state", 1,
          d2_attempt_phase(&g_att) == D2_PHASE_OPEN &&
              d2_attempt_peek_result(&g_att) == D2_RESULT_NONE &&
              d2_attempt_fd(&g_att) == FAKE_FD);
    check("open complete custom ops no fd touch", 0,
          fs.send_calls + fs.recv_calls + fs.close_calls + fs.shutdown_calls +
              fs.setsockopt_calls);
    cfg.io = &d2_io_sys;
    check("open production io_sys ok", D2_OK, d2_attempt_open(&g_att, &cfg));
    check("open production io_sys state", 1,
          d2_attempt_phase(&g_att) == D2_PHASE_OPEN &&
              d2_attempt_peek_result(&g_att) == D2_RESULT_NONE &&
              d2_attempt_fd(&g_att) == FAKE_FD);
    free(ir);
}

static void test_no_io_after_relay_and_cleanup(void) {
    /* After clean result, close must not close fd; owned buffer release exactly once. */
    fake_reset();
    pool_setup();
    const uint8_t b[] = {FIRC_D2_POS_NUM};
    const int32_t v[] = {1};
    firc_d2_ir_t *ir = make_split_ir(FIRC_D2_PAYLOAD_ALL, 0, b, v, 1);
    check_ok("clean close ir", ir != NULL);
    if (ir == NULL) { return; }
    check_ok("clean close open", open_att(&g_att, &g_pool, ir, 80) == D2_OK);
    check("clean close send ssh", D2_SEND_FATAL,
          d2_attempt_send(&g_att, (const uint8_t *)"SSH-2.0\r\n", 9, 100));
    check("clean close result NA", D2_RESULT_NOT_APPLICABLE, d2_attempt_peek_result(&g_att));
    check("clean close plan released", 0, (long)(g_att.plan_q.used_bytes));
    check("clean close data quota held", 1, g_att.data_q.used_bytes > 0);
    /* close without taking result releases owned bytes but leaves fd open */
    check("clean close close", D2_OK, d2_attempt_close(&g_att, 101));
    check("clean close pool released", 0, (long)(g_att.data_q.used_bytes));
    check_pool_released("clean close pool released");
    check("clean close no fd close", 0, fs.close_calls);
    check("clean close fd open", FAKE_FD, d2_attempt_fd(&g_att));
    check_ok("clean close owned gone", d2_attempt_owned_bytes(&g_att, NULL) == NULL);
    check("clean close release after close false", 1,
          !d2_attempt_owned_bytes_release(&g_att) ? 1 : 0);
    free(ir);
}

int main(void) {
    test_transition_table();
    test_open_empty_and_timeout();
    test_first_byte_no_pool_and_backpressure();
    test_plan_wait_and_raw_clean();
    test_split_execution_partial_eagain_eintr();
    test_quantum_and_delays();
    test_tlsrec_execution_and_clean_original();
    test_after_flight_queue_and_finish();
    test_commit_failures_and_abort_paths();
    test_cancel_close_and_finish();
    test_open_io_requirements();
    test_no_io_after_relay_and_cleanup();
    return unit_done("d2_enginematch");
}
