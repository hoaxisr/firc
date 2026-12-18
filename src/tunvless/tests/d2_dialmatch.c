#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h>

#include "unit.h"
#include "firc/strategy.h"
#include "firc/strategy_requirements.h"
#include "desync2/d2.h"
#include "desync2/d2dial.h"
#include "desync2/d2engine.h"
#include "desync2/d2flight.h"
#include "desync2/d2io.h"
#include "desync2/d2pool.h"
#include "d2_testir.h"

#ifndef SO_MARK
#define SO_MARK 36
#endif

#define FAKE_SENT_CAP (3u * 1024u * 1024u)
#define FAKE_MAX_STEPS 128u

/* Frozen golden TLS ClientHello (1 record, SNI www.example.com). */
static const uint8_t HELLO_WWW[82] = {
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

enum fake_kind { FS_OK = 1, FS_EAGAIN, FS_EINTR, FS_ERR, FS_ZERO };

typedef struct fake_step {
    uint8_t kind;
    int err;
    size_t max;
} fake_step_t;

typedef struct fake_io_state {
    fake_step_t steps[FAKE_MAX_STEPS];
    size_t step_count;
    size_t step_idx;
    size_t default_max;
    int auto_partial;
    size_t auto_max;
    unsigned auto_eagain_every;
    unsigned auto_calls;
    int send_calls;
    const void *last_send_ptr;
    size_t last_send_len;
    uint8_t sent[FAKE_SENT_CAP];
    size_t sent_len;
    int flags_nonzero;
    int recv_calls;
    int recv_err;
    int recv_eintr;
    int recv_eof;
    size_t recv_max;
    uint8_t recv_data[65536];
    size_t recv_len;
    size_t recv_off;
    int close_calls;
    int last_closed_fd;
    int shutdown_calls;
    int shutdown_how;
    int shutdown_rc;
    int shutdown_errno;
    size_t shutdown_sent_len;
    int setsockopt_calls;
    int linger_set;
    struct linger linger;
} fake_io_state_t;

static fake_io_state_t g_fake;
_Alignas(max_align_t) static uint8_t g_arena[D2_POOL_BYTES];
static d2_pool_t g_pool;
static d2dial_ctx_t g_ctx;
_Alignas(16) static uint8_t g_sess[256];
static int g_listener = -1;
static struct flow_key g_key;
static uint64_t g_now_ms = 1000;
static int g_prepare_calls;
static int g_prepare_fd;
static int g_prepare_rc;
static d2_test_ir_t g_spec;
static uint8_t g_big[65536];
static uint8_t g_stream[2u * 1024u * 1024u];

static void check_ok(const char *what, int cond) {
    check(what, 1, cond ? 1 : 0);
}

static uint64_t fake_now(void) { return g_now_ms; }

static int fake_prepare(int fd) {
    g_prepare_calls++;
    g_prepare_fd = fd;
    return g_prepare_rc != 0 ? -1 : 0;
}

static void fake_reset(void) {
    memset(&g_fake, 0, sizeof g_fake);
    g_prepare_calls = 0;
    g_prepare_fd = -1;
    g_prepare_rc = 0;
    g_now_ms = 1000;
}

static void fake_push(uint8_t kind, size_t max, int err) {
    if (g_fake.step_count < FAKE_MAX_STEPS) {
        fake_step_t *st = &g_fake.steps[g_fake.step_count++];
        st->kind = kind;
        st->max = max;
        st->err = err;
    }
}

static ssize_t fake_send(int fd, const void *buf, size_t len, int flags) {
    (void)fd;
    g_fake.send_calls++;
    if (flags != 0) { g_fake.flags_nonzero = 1; }
    g_fake.last_send_ptr = buf;
    g_fake.last_send_len = len;
    size_t n = len;
    if (g_fake.auto_partial) {
        unsigned c = g_fake.auto_calls++;
        if (g_fake.auto_eagain_every > 0 &&
            (c % g_fake.auto_eagain_every) == g_fake.auto_eagain_every - 1u) {
            errno = EAGAIN;
            return -1;
        }
        if (g_fake.auto_max > 0 && n > g_fake.auto_max) { n = g_fake.auto_max; }
        if (g_fake.sent_len + n > sizeof g_fake.sent) { errno = EIO; return -1; }
        if (n > 0 && buf != NULL) { memcpy(g_fake.sent + g_fake.sent_len, buf, n); }
        g_fake.sent_len += n;
        return (ssize_t)n;
    }
    if (g_fake.step_idx < g_fake.step_count) {
        fake_step_t st = g_fake.steps[g_fake.step_idx++];
        if (st.kind == FS_EAGAIN) { errno = EAGAIN; return -1; }
        if (st.kind == FS_EINTR) { errno = EINTR; return -1; }
        if (st.kind == FS_ERR) { errno = st.err != 0 ? st.err : EIO; return -1; }
        if (st.kind == FS_ZERO) { return 0; }
        if (st.max > 0 && n > st.max) { n = st.max; }
    } else if (g_fake.default_max > 0 && n > g_fake.default_max) {
        n = g_fake.default_max;
    }
    if (g_fake.sent_len + n > sizeof g_fake.sent) { errno = EIO; return -1; }
    if (n > 0 && buf != NULL) { memcpy(g_fake.sent + g_fake.sent_len, buf, n); }
    g_fake.sent_len += n;
    return (ssize_t)n;
}

static int fake_close(int fd) {
    g_fake.close_calls++;
    g_fake.last_closed_fd = fd;
    if (fd >= 0) { (void)close(fd); }
    return 0;
}

static ssize_t fake_recv(int fd, void *buf, size_t cap, int flags) {
    (void)fd;
    g_fake.recv_calls++;
    if (flags != 0) { g_fake.flags_nonzero = 1; }
    if (g_fake.recv_eintr > 0) {
        g_fake.recv_eintr--;
        errno = EINTR;
        return -1;
    }
    if (g_fake.recv_err != 0) {
        errno = g_fake.recv_err;
        return -1;
    }
    if (g_fake.recv_off < g_fake.recv_len) {
        size_t n = g_fake.recv_len - g_fake.recv_off;
        if (n > cap) { n = cap; }
        if (g_fake.recv_max > 0 && n > g_fake.recv_max) { n = g_fake.recv_max; }
        memcpy(buf, g_fake.recv_data + g_fake.recv_off, n);
        g_fake.recv_off += n;
        return (ssize_t)n;
    }
    if (g_fake.recv_eof) { return 0; }
    errno = EAGAIN;
    return -1;
}

static int fake_shutdown(int fd, int how) {
    (void)fd;
    g_fake.shutdown_calls++;
    g_fake.shutdown_how = how;
    g_fake.shutdown_sent_len = g_fake.sent_len;
    if (g_fake.shutdown_rc < 0) {
        errno = g_fake.shutdown_errno != 0 ? g_fake.shutdown_errno : EIO;
        return -1;
    }
    return 0;
}

static int fake_setsockopt(int fd, int level, int optname, const void *optval,
                           socklen_t optlen) {
    (void)fd;
    g_fake.setsockopt_calls++;
    if (level == SOL_SOCKET && optname == SO_LINGER && optval != NULL &&
        optlen == (socklen_t)sizeof(struct linger)) {
        g_fake.linger_set = 1;
        memcpy(&g_fake.linger, optval, sizeof g_fake.linger);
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

static const d2_io_ops_t g_fake_ops = {
    .read = NULL,
    .close = fake_close,
    .send = fake_send,
    .recv = fake_recv,
    .shutdown = fake_shutdown,
    .setsockopt = fake_setsockopt,
    .getsockopt = fake_getsockopt,
};

static firc_d2_ir_t *make_split_ir(uint32_t mask, uint16_t delay_ms, const uint8_t *bases,
                                   const int32_t *vals, size_t npos) {
    d2_tir_reset(&g_spec);
    d2_test_profile_t *p = d2_tir_add_profile(&g_spec, mask);
    if (p == NULL) { return NULL; }
    d2_test_stage_t *st = d2_tir_add_stage(p, FIRC_D2_OP_SPLIT);
    if (st == NULL) { return NULL; }
    st->st.delay_ms = delay_ms;
    for (size_t i = 0; i < npos; i++) { d2_tir_add_pos(st, bases[i], vals[i]); }
    return d2_tir_build(&g_spec, NULL);
}

static firc_d2_ir_t *make_raw_stage_ir(void) {
    d2_tir_reset(&g_spec);
    d2_test_profile_t *p = d2_tir_add_profile(&g_spec, FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO);
    if (p == NULL) { return NULL; }
    d2_test_stage_t *st = d2_tir_add_stage(p, FIRC_D2_OP_FAKE);
    if (st == NULL) { return NULL; }
    return d2_tir_build(&g_spec, NULL);
}

/* ---- compact fake raw ops for dialer raw handoff/passthrough tests ---------- */
#define DFR_RAW_FD 500
typedef struct dfr_state {
    int calls;
    int socket_calls;
    int raw_close_calls;
    int tcp_close_calls;
    int tcp_linger_calls;
    int repair_on_calls;
    int nowp_calls;
    int write_calls;
    int seq_calls;
    int sndbuf_current;
    int sndbuf_set_calls;
    int sndbuf_restore_bad;
    int send_calls;
    int send_fail_errno;
    int frame_count;
    uint32_t snd_nxt;
    uint32_t rcv_nxt;
} dfr_state_t;
static dfr_state_t dfr;

static void dfr_reset(void) {
    memset(&dfr, 0, sizeof dfr);
    dfr.sndbuf_current = 16;
    dfr.snd_nxt = 0x11223344u;
    dfr.rcv_nxt = 0x55667788u;
}

static int dfr_socket(int d, int t, int p) {
    (void)d; (void)t; (void)p;
    dfr.calls++; dfr.socket_calls++;
    return DFR_RAW_FD;
}
static int dfr_close(int fd) {
    dfr.calls++;
    if (fd >= DFR_RAW_FD) {
        dfr.raw_close_calls++;
    } else {
        dfr.tcp_close_calls++;
        if (fd >= 0) { (void)close(fd); }
    }
    return 0;
}
static int dfr_setsockopt(int fd, int level, int optname, const void *optval, socklen_t optlen) {
    int val = 0;
    if (optval != NULL && optlen >= (socklen_t)sizeof(int)) { memcpy(&val, optval, sizeof val); }
    dfr.calls++;
    if (fd >= DFR_RAW_FD) { return 0; }
    if (level == SOL_SOCKET && optname == SO_SNDBUF) {
        dfr.sndbuf_set_calls++;
        if (dfr.sndbuf_restore_bad && dfr.sndbuf_set_calls >= 2) {
            dfr.sndbuf_current = val * 2 + 26;
        } else {
            dfr.sndbuf_current = val * 2;
        }
        return 0;
    }
    if (level == SOL_SOCKET && optname == SO_LINGER) { dfr.tcp_linger_calls++; return 0; }
    if (level == IPPROTO_TCP && optname == TCP_REPAIR) {
        if (val == TCP_REPAIR_ON) { dfr.repair_on_calls++; }
        else if (val == TCP_REPAIR_OFF_NO_WP) { dfr.nowp_calls++; }
        return 0;
    }
    if (level == IPPROTO_TCP && optname == TCP_REPAIR_QUEUE) { return 0; }
    return 0;
}
static int dfr_getsockopt(int fd, int level, int optname, void *optval, socklen_t *optlen) {
    (void)fd;
    dfr.calls++;
    if (optval == NULL || optlen == NULL) { errno = EINVAL; return -1; }
    if (level == SOL_SOCKET && optname == SO_SNDBUF) {
        int v = dfr.sndbuf_current;
        if (*optlen >= (socklen_t)sizeof v) { memcpy(optval, &v, sizeof v); *optlen = sizeof v; }
        return 0;
    }
    if (level == SOL_SOCKET && optname == SO_MARK) {
        uint32_t v = 0;
        memcpy(optval, &v, sizeof v);
        *optlen = (socklen_t)sizeof v;
        return 0;
    }
    if (level == SOL_SOCKET && optname == SO_BINDTODEVICE) {
        ((char *)optval)[0] = '\0';
        *optlen = 0;
        return 0;
    }
    if (level == IPPROTO_IP && optname == IP_TTL) {
        int v = 64;
        memcpy(optval, &v, sizeof v);
        *optlen = (socklen_t)sizeof v;
        return 0;
    }
    if (level == IPPROTO_TCP && optname == TCP_INFO) {
        int rlen = *optlen < 64 ? (int)*optlen : 64;
        uint8_t *b = (uint8_t *)optval;
        memset(b, 0, (size_t)rlen);
        if (rlen >= 64) {
            uint32_t pmtu = 1500;
            memcpy(b + 60, &pmtu, sizeof pmtu);
        }
        *optlen = (socklen_t)rlen;
        return 0;
    }
    if (level == IPPROTO_TCP && optname == TCP_QUEUE_SEQ) {
        dfr.seq_calls++;
        uint32_t seq = dfr.seq_calls == 1 ? dfr.snd_nxt : dfr.rcv_nxt;
        memcpy(optval, &seq, sizeof seq);
        *optlen = (socklen_t)sizeof seq;
        return 0;
    }
    errno = ENOPROTOOPT;
    return -1;
}
static int dfr_getsockname(int fd, struct sockaddr *addr, socklen_t *len) {
    (void)fd;
    dfr.calls++;
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(0x0a000001u);
    a.sin_port = htons(40000);
    if (addr != NULL && len != NULL) {
        memcpy(addr, &a, sizeof a);
        *len = (socklen_t)sizeof a;
    }
    return 0;
}
static int dfr_getpeername(int fd, struct sockaddr *addr, socklen_t *len) {
    (void)fd;
    dfr.calls++;
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(0x0a000002u);
    a.sin_port = htons(g_key.dport != 0 ? g_key.dport : 443);
    if (addr != NULL && len != NULL) {
        memcpy(addr, &a, sizeof a);
        *len = (socklen_t)sizeof a;
    }
    return 0;
}
static ssize_t dfr_sendto(int fd, const void *buf, size_t len, int flags,
                          const struct sockaddr *addr, socklen_t addrlen) {
    (void)fd; (void)buf; (void)flags; (void)addr; (void)addrlen;
    dfr.calls++;
    dfr.send_calls++;
    if (dfr.send_fail_errno != 0) {
        errno = dfr.send_fail_errno;
        return -1;
    }
    dfr.frame_count++;
    return (ssize_t)len;
}
static ssize_t dfr_recv(int fd, void *buf, size_t len, int flags) {
    (void)fd; (void)buf; (void)len; (void)flags;
    dfr.calls++;
    errno = EAGAIN;
    return -1;
}
static ssize_t dfr_write(int fd, const void *buf, size_t len) {
    (void)fd; (void)buf;
    dfr.calls++;
    dfr.write_calls++;
    return (ssize_t)len;
}
static const d2_raw_ops_t g_dfr_ops = {
    .socket = dfr_socket,
    .close = dfr_close,
    .setsockopt = dfr_setsockopt,
    .getsockopt = dfr_getsockopt,
    .getsockname = dfr_getsockname,
    .getpeername = dfr_getpeername,
    .sendto = dfr_sendto,
    .recv = dfr_recv,
    .write = dfr_write,
};

static firc_d2_ir_t *make_raw_multisplit_ir(void) {
    d2_tir_reset(&g_spec);
    d2_test_profile_t *p = d2_tir_add_profile(&g_spec, FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO);
    if (p == NULL) { return NULL; }
    d2_test_stage_t *st = d2_tir_add_stage(p, FIRC_D2_OP_MULTISPLIT);
    if (st == NULL) { return NULL; }
    d2_tir_add_pos(st, FIRC_D2_POS_NUM, 10);
    return d2_tir_build(&g_spec, NULL);
}

static int ctx_begin_with_io(firc_d2_ir_t *ir, const d2_io_ops_t *io) {
    fake_reset();
    g_listener = -1;
    if (d2_pool_init(&g_pool, g_arena, sizeof g_arena) != D2_OK) { return -1; }
    if (d2dial_ctx_init(&g_ctx, &g_pool, ir, io, fake_prepare, fake_now) != 0) {
        return -1;
    }
    return 0;
}

static int ctx_begin(firc_d2_ir_t *ir) { return ctx_begin_with_io(ir, &g_fake_ops); }

static void ctx_end(firc_d2_ir_t *ir) {
    if (g_listener >= 0) { (void)close(g_listener); g_listener = -1; }
    d2dial_ctx_destroy(&g_ctx);
    d2_pool_destroy(&g_pool);
    free(ir);
}

static int make_listener(int v6, uint16_t *port_out) {
    int fam = v6 ? AF_INET6 : AF_INET;
    int fd = socket(fam, SOCK_STREAM, 0);
    if (fd < 0) { return -1; }
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, (socklen_t)sizeof one);
    int rc = -1;
    if (v6) {
        struct sockaddr_in6 a;
        memset(&a, 0, sizeof a);
        a.sin6_family = AF_INET6;
        a.sin6_addr = in6addr_loopback;
        a.sin6_port = 0;
        rc = bind(fd, (struct sockaddr *)&a, (socklen_t)sizeof a);
        socklen_t al = (socklen_t)sizeof a;
        if (rc == 0) { rc = getsockname(fd, (struct sockaddr *)&a, &al); }
        if (rc == 0) { *port_out = ntohs(a.sin6_port); }
    } else {
        struct sockaddr_in a;
        memset(&a, 0, sizeof a);
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        a.sin_port = 0;
        rc = bind(fd, (struct sockaddr *)&a, (socklen_t)sizeof a);
        socklen_t al = (socklen_t)sizeof a;
        if (rc == 0) { rc = getsockname(fd, (struct sockaddr *)&a, &al); }
        if (rc == 0) { *port_out = ntohs(a.sin_port); }
    }
    if (rc != 0 || listen(fd, 8) != 0) {
        (void)close(fd);
        return -1;
    }
    return fd;
}

static void fill_key(int v6, uint16_t port) {
    memset(&g_key, 0, sizeof g_key);
    g_key.proto = (uint8_t)IPPROTO_TCP;
    g_key.v6 = (uint8_t)(v6 ? 1 : 0);
    g_key.dport = port;
    if (v6) {
        (void)inet_pton(AF_INET6, "::1", g_key.dst.b);
    } else {
        (void)inet_pton(AF_INET, "127.0.0.1", g_key.dst.b);
    }
}

static int open_connected(int v6) {
    uint16_t port = 0;
    g_listener = make_listener(v6, &port);
    if (g_listener < 0) { return -1; }
    fill_key(v6, port);
    const struct dialer_ops *ops = &desync_dialer2;
    ops->clear(g_sess);
    if (ops->flow_open(&g_ctx, g_sess, &g_key, 0, 0) != 0) { return -2; }
    if (ops->connect(&g_ctx, g_sess, 1) != 0) { return -3; }
    return 0;
}

static void close_listener(void) {
    if (g_listener >= 0) {
        (void)close(g_listener);
        g_listener = -1;
    }
}

static void check_pool_empty(const char *what) {
    d2_pool_stats_t st;
    int got = d2_pool_get_stats(&g_pool, &st);
    check_ok(what, got && st.used_bytes == 0 && st.live_blocks == 0 && st.release_rejects == 0);
}

static int fd_is_closed(int fd) {
    errno = 0;
    return fcntl(fd, F_GETFD) == -1 && errno == EBADF;
}

static int g_emit_calls;
static const unsigned char *g_emit_ptr;
static size_t g_emit_len;
static int emit_capture(void *arg, const unsigned char *p, size_t n) {
    (void)arg;
    g_emit_calls++;
    g_emit_ptr = p;
    g_emit_len = n;
    return 0;
}

static void test_metadata_and_refusals(void) {
    firc_d2_ir_t *ir = make_split_ir(FIRC_D2_PAYLOAD_ALL, 0,
                                     (const uint8_t[]){FIRC_D2_POS_NUM},
                                     (const int32_t[]){1}, 1);
    check_ok("refusal ir", ir != NULL);
    if (ir == NULL) { return; }
    check("refusal ctx begin", 0, ctx_begin(ir));
    const struct dialer_ops *ops = &desync_dialer2;
    check_str("d2 dialer name", "desync2", ops->name);
    check_ok("d2 dialer sessions small", ops->sess_size <= 128 && ops->sess_size >= 16);
    check_ok("d2 caps no preconnect/udp/pacing",
             (ops->caps & (DC_PRECONNECT | DC_UDP_OWN | DC_ACK_PACED)) == 0);
    check_str("d2 peer", "direct", ops->peer(&g_ctx));
    char desc[64] = "";
    ops->describe(&g_ctx, desc, sizeof desc);
    check_ok("d2 describe", strstr(desc, "desync2") != NULL);
    check_str("d2 strerror ok", "ok", ops->strerror(0));
    check_ok("d2 strerror errno", ops->strerror(ECONNRESET) != NULL);
    ops->clear(g_sess);
    check("clear fd -1", -1, ops->fd(g_sess));
    check("has_data 0", 0, ops->has_data(g_sess));
    check("dgram_frame refuses", 0, (long)ops->dgram_frame(&g_ctx, g_sess, HELLO_WWW,
                                                           sizeof HELLO_WWW, g_big,
                                                           sizeof g_big));
    /* UDP/QUIC refusal (IPv4 and generic ports) touches no socket/pool state. */
    const uint16_t ports[] = {53, 443, 8443};
    for (size_t pi = 0; pi < sizeof ports / sizeof ports[0]; pi++) {
        fill_key(0, ports[pi]);
        for (int udp = 0; udp <= 1; udp++) {
            for (int quic = 0; quic <= 1; quic++) {
                if (!udp && !quic) { continue; }
                ops->clear(g_sess);
                int rc = ops->flow_open(&g_ctx, g_sess, &g_key, udp, quic);
                check("udp/quic flow_open refused", -1, rc);
                check("udp/quic fd stays -1", -1, ops->fd(g_sess));
                ops->close(g_sess);
            }
        }
    }
    fill_key(1, 443);
    ops->clear(g_sess);
    check("ipv6 udp flow_open refused", -1, ops->flow_open(&g_ctx, g_sess, &g_key, 1, 1));
    ops->close(g_sess);
    d2_pool_stats_t pst;
    (void)d2_pool_get_stats(&g_pool, &pst);
    check_ok("refusals touched no dialer state",
             g_prepare_calls == 0 && g_fake.send_calls == 0 && g_fake.recv_calls == 0 &&
                 g_fake.close_calls == 0 && pst.alloc_calls == 0 && pst.live_blocks == 0);
    /* TCP flow_open alone exposes no fd until connect. */
    ops->clear(g_sess);
    check("tcp flow_open ok", 0, ops->flow_open(&g_ctx, g_sess, &g_key, 0, 0));
    check("tcp flow_open fd -1", -1, ops->fd(g_sess));
    ops->close(g_sess);
    check("tcp flow_open close no fd close", 0, g_fake.close_calls);
    /* prepare_sock failure refuses connect cleanly without leaking the raw socket fd. */
    uint16_t port = 0;
    g_listener = make_listener(0, &port);
    check_ok("prepare failure listener", g_listener >= 0);
    fill_key(0, port);
    ops->clear(g_sess);
    check("prepare failure flow_open", 0, ops->flow_open(&g_ctx, g_sess, &g_key, 0, 0));
    g_prepare_rc = -1;
    int cr = ops->connect(&g_ctx, g_sess, 1);
    check_ok("prepare failure connect refused", cr != 0 && cr == EPERM);
    check("prepare failure prepare calls", 1, g_prepare_calls);
    check("prepare failure fd -1", -1, ops->fd(g_sess));
    ops->close(g_sess);
    check("prepare failure close idempotent", 0, g_fake.close_calls);
    close_listener();
    ctx_end(ir);
}

static void test_applied_relay_zero_alloc(void) {
    firc_d2_ir_t *ir = make_split_ir(FIRC_D2_PAYLOAD_ALL, 0,
                                     (const uint8_t[]){FIRC_D2_POS_NUM, FIRC_D2_POS_MIDSLD},
                                     (const int32_t[]){1, 0}, 2);
    check_ok("applied ir", ir != NULL);
    if (ir == NULL) { return; }
    check("applied ctx begin", 0, ctx_begin(ir));
    const struct dialer_ops *ops = &desync_dialer2;
    check("applied connect", 0, open_connected(0));
    int rfd = ops->fd(g_sess);
    check_ok("connect sets prepare fd/nonblock/cloexec",
             g_prepare_calls == 1 && g_prepare_fd == rfd && rfd >= 0 &&
                 (fcntl(rfd, F_GETFD) & FD_CLOEXEC) != 0 &&
                 (fcntl(rfd, F_GETFL) & O_NONBLOCK) != 0);
    check("send hello accepted", SEND_OK,
          ops->send(&g_ctx, g_sess, &g_key, 0, HELLO_WWW, sizeof HELLO_WWW));
    check("no send before commit", 0, g_fake.send_calls);
    d2_pool_stats_t during;
    (void)d2_pool_get_stats(&g_pool, &during);
    check_ok("pool holds active attempt", during.used_bytes > 0 && during.live_blocks > 0);
    int next = -1;
    g_now_ms = 1000;
    check("due commit", SEND_OK, ops->due(g_sess, g_now_ms, &next));
    check("due applied next -1 (due stays armed)", -1, next);
    check("applied sent hello", sizeof HELLO_WWW, (long)(g_fake.sent_len));
    check_mem("applied bytes exact", HELLO_WWW, g_fake.sent, sizeof HELLO_WWW);
    check("engine did not close owner fd", 0, g_fake.close_calls);
    check("owner fd still open", rfd, ops->fd(g_sess));
    check_pool_empty("applied releases pool");
    d2_pool_stats_t before_relay, after_relay;
    (void)d2_pool_get_stats(&g_pool, &before_relay);
    /* Direct relay: pointer-identity send, read/deliver, no pool alloc/copy. */
    static const uint8_t relay_payload[] = "relay-payload-direct";
    check("relay send", SEND_OK,
          ops->send(&g_ctx, g_sess, &g_key, 0, relay_payload, sizeof relay_payload - 1u));
    check_ok("relay send pointer identity", g_fake.last_send_ptr == relay_payload);
    check("relay send appended", sizeof relay_payload - 1u,
          (long)(g_fake.sent_len - sizeof HELLO_WWW));
    check_mem("relay send bytes", relay_payload, g_fake.sent + sizeof HELLO_WWW,
              sizeof relay_payload - 1u);
    int sc = g_fake.send_calls;
    check("relay send n=0 noop", SEND_OK, ops->send(&g_ctx, g_sess, &g_key, 0, NULL, 0));
    check("relay send n=0 no syscall", sc, g_fake.send_calls);
    memcpy(g_fake.recv_data, "server-response", 15);
    g_fake.recv_len = 15;
    g_fake.recv_off = 0;
    g_fake.recv_eintr = 1; /* EINTR is retried, not a failure */
    unsigned char rbuf[64];
    const unsigned char *rx = NULL;
    size_t got = 0;
    memset(rbuf, 0, sizeof rbuf);
    check("relay read", 0, ops->read(g_sess, rbuf, sizeof rbuf, &rx, &got));
    check("relay read got", 15, (long)(got));
    check_ok("relay read zero-copy pointer", rx == rbuf);
    check_mem("relay read bytes", "server-response", rbuf, 15);
    check("relay read EINTR retried", 2, g_fake.recv_calls);
    g_emit_calls = 0;
    g_emit_ptr = NULL;
    g_emit_len = 0;
    check("relay deliver", 0,
          ops->deliver(&g_ctx, g_sess, 0, rx, got, emit_capture, NULL));
    check_ok("relay deliver pointer/n", g_emit_calls == 1 && g_emit_ptr == rx &&
                                         g_emit_len == got);
    check("relay deliver rejects udp", -1,
          ops->deliver(&g_ctx, g_sess, 1, rx, got, emit_capture, NULL));
    check("relay read EAGAIN no data", 0, ops->read(g_sess, rbuf, sizeof rbuf, &rx, &got));
    check("relay read EAGAIN got 0", 0, (long)(got));
    g_fake.recv_eof = 1;
    check("relay read EOF READ_CLOSED", READ_CLOSED,
          ops->read(g_sess, rbuf, sizeof rbuf, &rx, &got));
    g_fake.recv_eof = 0;
    check("relay due", SEND_OK, ops->due(g_sess, g_now_ms, &next));
    check("relay due next -1", -1, next);
    (void)d2_pool_get_stats(&g_pool, &after_relay);
    check_ok("relay no pool alloc/release",
             before_relay.alloc_calls == after_relay.alloc_calls &&
                 before_relay.release_calls == after_relay.release_calls &&
                 after_relay.used_bytes == 0);
    check_ok("all io flags zero", g_fake.flags_nonzero == 0);
    check("close owner fd", 1, (ops->close(g_sess), g_fake.close_calls));
    check("close closed real fd", 1, fd_is_closed(rfd));
    ops->close(g_sess);
    check("close idempotent no second close", 1, g_fake.close_calls);
    close_listener();
    check_pool_empty("applied close pool empty");
    ctx_end(ir);
}

static void test_committed_eagain_afterflight(void) {
    firc_d2_ir_t *ir = make_split_ir(FIRC_D2_PAYLOAD_ALL, 0,
                                     (const uint8_t[]){FIRC_D2_POS_NUM, FIRC_D2_POS_MIDSLD},
                                     (const int32_t[]){1, 0}, 2);
    check_ok("afterflight ir", ir != NULL);
    if (ir == NULL) { return; }
    check("afterflight ctx begin", 0, ctx_begin(ir));
    const struct dialer_ops *ops = &desync_dialer2;
    check("afterflight connect", 0, open_connected(0));
    fake_push(FS_EAGAIN, 0, 0);
    check("afterflight send hello", SEND_OK,
          ops->send(&g_ctx, g_sess, &g_key, 0, HELLO_WWW, sizeof HELLO_WWW));
    int next = -1;
    g_now_ms = 1000;
    check("afterflight due EAGAIN", SEND_OK, ops->due(g_sess, g_now_ms, &next));
    check("afterflight next EPOLLOUT 0", 0, next);
    check("afterflight first send EAGAIN", 1, g_fake.send_calls);
    check("afterflight sent zero", 0, (long)(g_fake.sent_len));
    fake_push(FS_EAGAIN, 0, 0);
    check("afterflight second due", SEND_OK, ops->due(g_sess, g_now_ms, &next));
    check("afterflight second next 0", 0, next);
    check("afterflight no resend before writable", 2, g_fake.send_calls);
    check("afterflight still zero bytes", 0, (long)(g_fake.sent_len));
    /* After-flight queue accepted within the same 64 KiB stream quota. */
    check("afterflight queue accept", SEND_OK,
          ops->send(&g_ctx, g_sess, &g_key, 0, (const unsigned char *)"ABCD", 4));
    d2_pool_stats_t p1, p2;
    (void)d2_pool_get_stats(&g_pool, &p1);
    memset(g_big, 'Z', sizeof g_big);
    check("afterflight queue over quota returns AGAIN", SEND_AGAIN,
          ops->send(&g_ctx, g_sess, &g_key, 0, g_big, sizeof g_big));
    (void)d2_pool_get_stats(&g_pool, &p2);
    check_ok("over-quota send no copy/allocation",
             p1.used_bytes == p2.used_bytes && p1.alloc_calls == p2.alloc_calls);
    int sc = g_fake.send_calls;
    check("over-quota send no syscall", sc, g_fake.send_calls);
    /* Partial progress then EAGAIN: next_ms 0, no duplicate; final due completes. */
    fake_push(FS_OK, 7, 0);
    fake_push(FS_EAGAIN, 0, 0);
    check("afterflight partial due", SEND_OK, ops->due(g_sess, g_now_ms + 1, &next));
    check("afterflight partial next 0", 0, next);
    check_ok("afterflight partial wrote prefix only",
             g_fake.sent_len > 0 && g_fake.sent_len < sizeof HELLO_WWW + 4u);
    size_t partial = g_fake.sent_len;
    check_mem("afterflight partial prefix exact", HELLO_WWW, g_fake.sent, partial);
    check("afterflight complete due", SEND_OK, ops->due(g_sess, g_now_ms + 2, &next));
    check("afterflight complete next -1", -1, next);
    check("afterflight total sent", sizeof HELLO_WWW + 4u, (long)(g_fake.sent_len));
    check_mem("afterflight plan+suffix exact", HELLO_WWW, g_fake.sent, sizeof HELLO_WWW);
    check_mem("afterflight queued bytes", "ABCD", g_fake.sent + sizeof HELLO_WWW, 4);
    check("afterflight no close before owner close", 0, g_fake.close_calls);
    check_pool_empty("afterflight pool released");
    ops->close(g_sess);
    check("afterflight close", 1, g_fake.close_calls);
    close_listener();
    ctx_end(ir);
}

static void test_clean_passthrough_drain(void) {
    firc_d2_ir_t *ir = make_split_ir(FIRC_D2_PAYLOAD_ALL, 0,
                                     (const uint8_t[]){FIRC_D2_POS_NUM},
                                     (const int32_t[]){1}, 1);
    check_ok("clean ir", ir != NULL);
    if (ir == NULL) { return; }
    check("clean ctx begin", 0, ctx_begin(ir));
    const struct dialer_ops *ops = &desync_dialer2;
    check("clean connect", 0, open_connected(0));
    static const uint8_t garbage[] = {0x01, 0x02, 0x03, 0x04, 0xff, 'X', 0x7f};
    fake_push(FS_OK, 2, 0);
    fake_push(FS_EAGAIN, 0, 0);
    check("clean send fatal-free SEND_OK", SEND_OK,
          ops->send(&g_ctx, g_sess, &g_key, 0, garbage, sizeof garbage));
    check("clean first bytes drained", 2, (long)(g_fake.sent_len));
    check_mem("clean partial exact", garbage, g_fake.sent, 2);
    d2_pool_stats_t pending;
    (void)d2_pool_get_stats(&g_pool, &pending);
    check_ok("clean engine still holds owned bytes", pending.used_bytes > 0);
    /* New client bytes while clean drain pending: SEND_AGAIN, no copy/send. */
    fake_push(FS_EAGAIN, 0, 0);
    check("clean drain pending send AGAIN", SEND_AGAIN,
          ops->send(&g_ctx, g_sess, &g_key, 0, (const unsigned char *)"NEW", 3));
    check("clean drain still 2 bytes", 2, (long)(g_fake.sent_len));
    int next = -1;
    g_now_ms = 1000;
    check("clean drain due", SEND_OK, ops->due(g_sess, g_now_ms, &next));
    check("clean drain due next -1", -1, next);
    check("clean original bytes intact", sizeof garbage, (long)(g_fake.sent_len));
    check_mem("clean full garbage exact", garbage, g_fake.sent, sizeof garbage);
    check_pool_empty("clean drain released owned/attempt");
    d2_pool_stats_t before;
    (void)d2_pool_get_stats(&g_pool, &before);
    static const uint8_t passthru[] = "NEW";
    check("clean relay send", SEND_OK,
          ops->send(&g_ctx, g_sess, &g_key, 0, passthru, 3));
    check_ok("clean relay pointer identity", g_fake.last_send_ptr == passthru);
    check("clean relay appended", sizeof garbage + 3u, (long)(g_fake.sent_len));
    check_mem("clean relay bytes", passthru, g_fake.sent + sizeof garbage, 3);
    d2_pool_stats_t after;
    (void)d2_pool_get_stats(&g_pool, &after);
    check_ok("clean relay no pool activity",
             before.alloc_calls == after.alloc_calls &&
                 before.release_calls == after.release_calls);
    check("clean close", 1, (ops->close(g_sess), g_fake.close_calls));
    close_listener();
    ctx_end(ir);
}

static void test_local_error_clean_passthrough(void) {
    firc_d2_ir_t *ir = make_raw_stage_ir();
    check_ok("local-error-clean ir", ir != NULL);
    if (ir == NULL) { return; }
    check("local-error-clean ctx begin", 0, ctx_begin(ir));
    const struct dialer_ops *ops = &desync_dialer2;
    check("local-error-clean connect", 0, open_connected(0));
    check("local-error-clean send", SEND_OK,
          ops->send(&g_ctx, g_sess, &g_key, 0, HELLO_WWW, sizeof HELLO_WWW));
    check("local-error-clean passthrough bytes", sizeof HELLO_WWW, (long)(g_fake.sent_len));
    check_mem("local-error-clean original bytes", HELLO_WWW, g_fake.sent, sizeof HELLO_WWW);
    check_pool_empty("local-error-clean pool released");
    int next = -1;
    check("local-error-clean due", SEND_OK, ops->due(g_sess, g_now_ms, &next));
    check("local-error-clean due -1", -1, next);
    check("local-error-clean relay send", SEND_OK,
          ops->send(&g_ctx, g_sess, &g_key, 0, (const unsigned char *)"ok", 2));
    check("local-error-clean close", 1, (ops->close(g_sess), g_fake.close_calls));
    close_listener();
    ctx_end(ir);
}

static void test_clean_collecting_overflow(void) {
    firc_d2_ir_t *ir = make_split_ir(FIRC_D2_PAYLOAD_ALL, 0,
                                     (const uint8_t[]){FIRC_D2_POS_NUM},
                                     (const int32_t[]){1}, 1);
    check_ok("overflow ir", ir != NULL);
    if (ir == NULL) { return; }
    check("overflow ctx begin", 0, ctx_begin(ir));
    const struct dialer_ops *ops = &desync_dialer2;
    check("overflow connect", 0, open_connected(0));
    int rfd = ops->fd(g_sess);
    memset(g_big, 'a', sizeof g_big);
    /* plausible HTTP prefix keeps collecting until 64 KiB */
    g_big[0] = 'G';
    g_big[1] = 'E';
    g_big[2] = 'T';
    g_big[3] = ' ';
    check("overflow first 64KiB send", SEND_OK,
          ops->send(&g_ctx, g_sess, &g_key, 0, g_big, sizeof g_big));
    check("overflow no send while collecting", 0, (long)(g_fake.sent_len));
    unsigned char extra = 'b';
    /* Clean result with n>0 but new bytes not held (exact-length mismatch):
     * manual adapter refuses/closes the flow instead of silently entering
     * passthrough on a retry. */
    check("overflow new byte clean mismatch fatal", SEND_FATAL,
          ops->send(&g_ctx, g_sess, &g_key, 0, &extra, 1));
    check("overflow nothing sent", 0, (long)(g_fake.sent_len));
    check("overflow closes fd once", 1, g_fake.close_calls);
    check("overflow real fd closed", 1, fd_is_closed(rfd));
    check("overflow session fd -1", -1, ops->fd(g_sess));
    check_pool_empty("overflow released");
    int next = -1;
    check("overflow due dead fatal", SEND_FATAL, ops->due(g_sess, g_now_ms, &next));
    check("overflow retry fatal", SEND_FATAL,
          ops->send(&g_ctx, g_sess, &g_key, 0, &extra, 1));
    check("overflow retry no send", 0, g_fake.send_calls);
    ops->close(g_sess);
    check("overflow close idempotent", 1, g_fake.close_calls);
    close_listener();
    ctx_end(ir);
}

static void test_clean_timeout_due(void) {
    firc_d2_ir_t *ir = make_split_ir(FIRC_D2_PAYLOAD_ALL, 0,
                                     (const uint8_t[]){FIRC_D2_POS_NUM},
                                     (const int32_t[]){1}, 1);
    check_ok("timeout ir", ir != NULL);
    if (ir == NULL) { return; }
    check("timeout ctx begin", 0, ctx_begin(ir));
    const struct dialer_ops *ops = &desync_dialer2;
    check("timeout connect", 0, open_connected(0));
    g_now_ms = 100;
    check("timeout send http prefix", SEND_OK,
          ops->send(&g_ctx, g_sess, &g_key, 0, (const unsigned char *)"GET ", 4));
    check("timeout no send yet", 0, (long)(g_fake.sent_len));
    int next = 0;
    check("timeout due at first", SEND_OK, ops->due(g_sess, 100, &next));
    check("timeout timer 250", 250, next);
    check("timeout due before deadline", SEND_OK, ops->due(g_sess, 349, &next));
    check("timeout remaining 1", 1, next);
    check("timeout no send before deadline", 0, (long)(g_fake.sent_len));
    check("timeout due expiry", SEND_OK, ops->due(g_sess, 350, &next));
    check("timeout expiry next -1", -1, next);
    check("timeout passthrough bytes", 4, (long)(g_fake.sent_len));
    check_mem("timeout passthrough exact", "GET ", g_fake.sent, 4);
    check_pool_empty("timeout pool released");
    check("timeout relay send", SEND_OK,
          ops->send(&g_ctx, g_sess, &g_key, 0, (const unsigned char *)"x", 1));
    check("timeout relay appended", 5, (long)(g_fake.sent_len));
    check("timeout close", 1, (ops->close(g_sess), g_fake.close_calls));
    close_listener();
    ctx_end(ir);
}

static void test_server_first(void) {
    firc_d2_ir_t *ir = make_split_ir(FIRC_D2_PAYLOAD_ALL, 0,
                                     (const uint8_t[]){FIRC_D2_POS_NUM},
                                     (const int32_t[]){1}, 1);
    check_ok("server-first ir", ir != NULL);
    if (ir == NULL) { return; }
    check("server-first ctx begin", 0, ctx_begin(ir));
    const struct dialer_ops *ops = &desync_dialer2;
    /* send(n=0) in OPEN starts clean passthrough immediately. */
    check("server-first send0 connect", 0, open_connected(0));
    check("server-first send0 accepted", SEND_OK,
          ops->send(&g_ctx, g_sess, &g_key, 0, NULL, 0));
    d2_pool_stats_t pst;
    (void)d2_pool_get_stats(&g_pool, &pst);
    check_ok("server-first send0 no pool/send", pst.alloc_calls == 0 && g_fake.send_calls == 0);
    memcpy(g_fake.recv_data, "SSH-2.0-Test\r\n", 14);
    g_fake.recv_len = 14;
    g_fake.recv_off = 0;
    unsigned char rbuf[64];
    const unsigned char *rx = NULL;
    size_t got = 0;
    check("server-first read", 0, ops->read(g_sess, rbuf, sizeof rbuf, &rx, &got));
    check("server-first read got", 14, (long)(got));
    check_mem("server-first banner exact", "SSH-2.0-Test\r\n", rbuf, 14);
    g_emit_calls = 0;
    check("server-first deliver", 0,
          ops->deliver(&g_ctx, g_sess, 0, rx, got, emit_capture, NULL));
    check_ok("server-first deliver exact", g_emit_calls == 1 && g_emit_len == 14);
    check("server-first relay send", SEND_OK,
          ops->send(&g_ctx, g_sess, &g_key, 0, (const unsigned char *)"client", 6));
    check("server-first relay sent", 6, (long)(g_fake.sent_len));
    (void)d2_pool_get_stats(&g_pool, &pst);
    check_ok("server-first still zero pool allocations", pst.alloc_calls == 0);
    check("server-first finish relay shutdown", SEND_OK, ops->finish(&g_ctx, g_sess));
    check("server-first shutdown once", 1, g_fake.shutdown_calls);
    check("server-first finish twice noop", SEND_OK, ops->finish(&g_ctx, g_sess));
    check("server-first shutdown still once", 1, g_fake.shutdown_calls);
    check("server-first close", 1, (ops->close(g_sess), g_fake.close_calls));
    close_listener();
    fake_reset();

    /* Server data before send(0): read forces clean passthrough, still no attempt/pool. */
    check("server-first read-first connect", 0, open_connected(0));
    memcpy(g_fake.recv_data, "220 smtp ready\r\n", 16);
    g_fake.recv_len = 16;
    g_fake.recv_off = 0;
    got = 0;
    check("server-first read-first read", 0, ops->read(g_sess, rbuf, sizeof rbuf, &rx, &got));
    check("server-first read-first got", 16, (long)(got));
    check_mem("server-first read-first banner", "220 smtp ready\r\n", rbuf, 16);
    check("server-first read-first send", SEND_OK,
          ops->send(&g_ctx, g_sess, &g_key, 0, (const unsigned char *)"EHLO", 4));
    check("server-first read-first sent", 4, (long)(g_fake.sent_len));
    (void)d2_pool_get_stats(&g_pool, &pst);
    check("server-first read-first no pool alloc", 0, (long)(pst.alloc_calls));
    check("server-first read-first close", 1, (ops->close(g_sess), g_fake.close_calls));
    close_listener();
    ctx_end(ir);
}

static void test_post_commit_abort(void) {
    const uint8_t bases[] = {FIRC_D2_POS_NUM, FIRC_D2_POS_MIDSLD};
    const int32_t vals[] = {1, 0};
    firc_d2_ir_t *ir = make_split_ir(FIRC_D2_PAYLOAD_ALL, 0, bases, vals, 2);
    check_ok("abort ir", ir != NULL);
    if (ir == NULL) { return; }
    check("abort ctx begin", 0, ctx_begin(ir));
    const struct dialer_ops *ops = &desync_dialer2;
    check("abort connect", 0, open_connected(0));
    int rfd = ops->fd(g_sess);
    fake_push(FS_OK, 3, 0);
    fake_push(FS_ERR, 0, ECONNRESET);
    check("abort send hello", SEND_OK,
          ops->send(&g_ctx, g_sess, &g_key, 0, HELLO_WWW, sizeof HELLO_WWW));
    int next = -1;
    g_now_ms = 1000;
    check("abort due returns fatal", SEND_FATAL, ops->due(g_sess, g_now_ms, &next));
    check("abort due next -2", -2, next);
    check_ok("abort partial prefix only",
             g_fake.sent_len > 0 && g_fake.sent_len < sizeof HELLO_WWW);
    check_mem("abort partial prefix exact", HELLO_WWW, g_fake.sent, g_fake.sent_len);
    check_ok("abort sets RST linger", g_fake.linger_set && g_fake.linger.l_onoff == 1 &&
                                           g_fake.linger.l_linger == 0);
    check("abort closes fd exactly once", 1, g_fake.close_calls);
    check("abort real fd closed", 1, fd_is_closed(rfd));
    check("abort session fd -1", -1, ops->fd(g_sess));
    check_pool_empty("abort pool released");
    int send_calls = g_fake.send_calls;
    ops->close(g_sess);
    check("abort close idempotent no double close", 1, g_fake.close_calls);
    check("abort no resend after failure", send_calls, g_fake.send_calls);
    close_listener();
    ctx_end(ir);

    /* Local abort (non-transport errno) also closes abortively, no clean fallback. */
    ir = make_split_ir(FIRC_D2_PAYLOAD_ALL, 0, bases, vals, 2);
    check_ok("local-abort ir", ir != NULL);
    if (ir == NULL) { return; }
    check("local-abort ctx begin", 0, ctx_begin(ir));
    check("local-abort connect", 0, open_connected(0));
    rfd = ops->fd(g_sess);
    fake_push(FS_ERR, 0, EIO);
    check("local-abort send hello", SEND_OK,
          ops->send(&g_ctx, g_sess, &g_key, 0, HELLO_WWW, sizeof HELLO_WWW));
    check("local-abort due fatal", SEND_FATAL, ops->due(g_sess, g_now_ms, &next));
    check("local-abort sent zero", 0, (long)(g_fake.sent_len));
    check_ok("local-abort sets RST linger", g_fake.linger_set &&
                                                g_fake.linger.l_onoff == 1 &&
                                                g_fake.linger.l_linger == 0);
    check("local-abort closes fd once", 1, g_fake.close_calls);
    check("local-abort real fd closed", 1, fd_is_closed(rfd));
    check_pool_empty("local-abort pool released");
    ops->close(g_sess);
    check("local-abort close idempotent", 1, g_fake.close_calls);
    close_listener();
    ctx_end(ir);
}

static void test_finish_precommit(void) {
    const uint8_t bases[] = {FIRC_D2_POS_NUM};
    const int32_t vals[] = {1};
    firc_d2_ir_t *ir = make_split_ir(FIRC_D2_PAYLOAD_ALL, 0, bases, vals, 1);
    check_ok("finish ir", ir != NULL);
    if (ir == NULL) { return; }
    check("finish ctx begin", 0, ctx_begin(ir));
    const struct dialer_ops *ops = &desync_dialer2;

    /* finish while collecting: clean passthrough, strategy never commits. */
    check("finish collecting connect", 0, open_connected(0));
    g_now_ms = 100;
    check("finish collecting send", SEND_OK,
          ops->send(&g_ctx, g_sess, &g_key, 0, (const unsigned char *)"GET ", 4));
    check("finish collecting no send yet", 0, (long)(g_fake.sent_len));
    check("finish collecting ok", SEND_OK, ops->finish(&g_ctx, g_sess));
    check("finish collecting sent original", 4, (long)(g_fake.sent_len));
    check_mem("finish collecting bytes", "GET ", g_fake.sent, 4);
    check("finish collecting shutdown once", 1, g_fake.shutdown_calls);
    check("finish collecting shutdown after bytes", 4, (long)(g_fake.shutdown_sent_len));
    check("finish collecting shutdown how", SHUT_WR, g_fake.shutdown_how);
    check_pool_empty("finish collecting released");
    check("finish collecting close", 1, (ops->close(g_sess), g_fake.close_calls));
    close_listener();
    fake_reset();

    /* finish while clean drain pending (EAGAIN): shutdown deferred until drain completes. */
    check("finish pending connect", 0, open_connected(0));
    static const uint8_t garbage[] = {0x11, 0x22, 0x33};
    fake_push(FS_EAGAIN, 0, 0);
    check("finish pending send", SEND_OK,
          ops->send(&g_ctx, g_sess, &g_key, 0, garbage, sizeof garbage));
    check("finish pending no bytes yet", 0, (long)(g_fake.sent_len));
    fake_push(FS_EAGAIN, 0, 0);
    check("finish pending finish ok", SEND_OK, ops->finish(&g_ctx, g_sess));
    check("finish pending shutdown still 0", 0, g_fake.shutdown_calls);
    int next = -1;
    check("finish pending due", SEND_OK, ops->due(g_sess, g_now_ms, &next));
    check("finish pending due -1", -1, next);
    check("finish pending sent original", sizeof garbage, (long)(g_fake.sent_len));
    check_mem("finish pending bytes", garbage, g_fake.sent, sizeof garbage);
    check("finish pending shutdown once", 1, g_fake.shutdown_calls);
    check("finish pending shutdown after drain", sizeof garbage, (long)(g_fake.shutdown_sent_len));
    check_pool_empty("finish pending released");
    check("finish pending finish after relay noop", SEND_OK, ops->finish(&g_ctx, g_sess));
    check("finish pending shutdown still once", 1, g_fake.shutdown_calls);
    check("finish pending close", 1, (ops->close(g_sess), g_fake.close_calls));
    close_listener();
    ctx_end(ir);
}

static void test_finish_committed_deferred(void) {
    const uint8_t bases[] = {FIRC_D2_POS_NUM};
    const int32_t vals[] = {1};
    firc_d2_ir_t *ir = make_split_ir(FIRC_D2_PAYLOAD_ALL, 25, bases, vals, 1);
    check_ok("finish committed ir", ir != NULL);
    if (ir == NULL) { return; }
    check("finish committed ctx begin", 0, ctx_begin(ir));
    const struct dialer_ops *ops = &desync_dialer2;
    check("finish committed connect", 0, open_connected(0));
    g_now_ms = 100;
    check("finish committed send hello", SEND_OK,
          ops->send(&g_ctx, g_sess, &g_key, 0, HELLO_WWW, sizeof HELLO_WWW));
    int next = -1;
    check("finish committed due commit", SEND_OK, ops->due(g_sess, 100, &next));
    check("finish committed delay timer 25", 25, next);
    check_ok("finish committed partial plan sent",
             g_fake.sent_len > 0 && g_fake.sent_len < sizeof HELLO_WWW);
    check("finish committed shutdown still 0", 0, g_fake.shutdown_calls);
    check("finish committed finish deferred ok", SEND_OK, ops->finish(&g_ctx, g_sess));
    check("finish committed no early shutdown", 0, g_fake.shutdown_calls);
    check("finish committed due rest", SEND_OK, ops->due(g_sess, 125, &next));
    check("finish committed due -1", -1, next);
    check("finish committed sent all", sizeof HELLO_WWW, (long)(g_fake.sent_len));
    check_mem("finish committed bytes exact", HELLO_WWW, g_fake.sent, sizeof HELLO_WWW);
    check("finish committed engine shutdown once", 1, g_fake.shutdown_calls);
    check("finish committed shutdown after all bytes",
          sizeof HELLO_WWW, (long)(g_fake.shutdown_sent_len));
    check_pool_empty("finish committed released");
    check("finish committed finish after relay", SEND_OK, ops->finish(&g_ctx, g_sess));
    check("finish committed shutdown still once", 1, g_fake.shutdown_calls);
    check("finish committed close", 1, (ops->close(g_sess), g_fake.close_calls));
    close_listener();
    ctx_end(ir);
}

static void test_first_byte_no_pool(void) {
    firc_d2_ir_t *ir = make_split_ir(FIRC_D2_PAYLOAD_ALL, 0,
                                     (const uint8_t[]){FIRC_D2_POS_NUM},
                                     (const int32_t[]){1}, 1);
    check_ok("no-pool ir", ir != NULL);
    if (ir == NULL) { return; }
    check("no-pool ctx begin", 0, ctx_begin(ir));
    const struct dialer_ops *ops = &desync_dialer2;
    check("no-pool connect", 0, open_connected(0));
    int rfd = ops->fd(g_sess);
    size_t free_bytes = d2_pool_free_bytes(&g_pool);
    size_t blocker_bytes = free_bytes > 512u ? free_bytes - 256u : free_bytes / 2u;
    void *blocker = d2_pool_alloc(&g_pool, blocker_bytes);
    check_ok("no-pool blocker", blocker != NULL);
    check("no-pool first send immediate fatal", SEND_FATAL,
          ops->send(&g_ctx, g_sess, &g_key, 0, (const unsigned char *)"x", 1));
    check("no-pool no direct fallback send", 0, g_fake.send_calls);
    check("no-pool closes fd immediately", 1, g_fake.close_calls);
    check("no-pool real fd closed", 1, fd_is_closed(rfd));
    check("no-pool session fd -1", -1, ops->fd(g_sess));
    check("no-pool retry fatal", SEND_FATAL,
          ops->send(&g_ctx, g_sess, &g_key, 0, (const unsigned char *)"x", 1));
    check("no-pool release blocker", 1, d2_pool_release(&g_pool, blocker));
    ops->close(g_sess);
    check("no-pool close idempotent", 1, g_fake.close_calls);
    check_pool_empty("no-pool pool clean");
    close_listener();
    ctx_end(ir);
}

static void test_first_send_data_alloc_failure(void) {
    firc_d2_ir_t *ir = make_split_ir(FIRC_D2_PAYLOAD_ALL, 0,
                                     (const uint8_t[]){FIRC_D2_POS_NUM},
                                     (const int32_t[]){1}, 1);
    check_ok("data-alloc ir", ir != NULL);
    if (ir == NULL) { return; }
    check("data-alloc ctx begin", 0, ctx_begin(ir));
    const struct dialer_ops *ops = &desync_dialer2;
    check("data-alloc connect", 0, open_connected(0));
    int rfd = ops->fd(g_sess);
    /* Leave ~4 KiB free: the attempt block (includes PR-5 raw frame scratch,
     * still < 4 KiB; guarded in d2_raw_enginematch) fits, an 8192-byte data
     * block does not. */
    size_t fb = d2_pool_free_bytes(&g_pool);
    size_t blocker_bytes = fb > 4112u ? fb - 4112u : fb / 2u;
    void *blocker = d2_pool_alloc(&g_pool, blocker_bytes);
    check_ok("data-alloc blocker", blocker != NULL);
    size_t free_now = d2_pool_free_bytes(&g_pool);
    check_ok("data-alloc free room between attempt and 8192",
             free_now > 1024u && free_now < 8192u);
    memset(g_big, 'q', 8192);
    check("data-alloc first send n=8192 fatal", SEND_FATAL,
          ops->send(&g_ctx, g_sess, &g_key, 0, g_big, 8192));
    check("data-alloc no bytes sent", 0, g_fake.send_calls);
    check("data-alloc no direct fallback", 0, (long)(g_fake.sent_len));
    check("data-alloc closes fd once", 1, g_fake.close_calls);
    check("data-alloc real fd closed", 1, fd_is_closed(rfd));
    check("data-alloc session fd -1", -1, ops->fd(g_sess));
    check("data-alloc retry fatal", SEND_FATAL,
          ops->send(&g_ctx, g_sess, &g_key, 0, g_big, 8192));
    check("data-alloc retry no send", 0, g_fake.send_calls);
    ops->close(g_sess);
    check("data-alloc close idempotent", 1, g_fake.close_calls);
    check("data-alloc release blocker", 1, d2_pool_release(&g_pool, blocker));
    check_pool_empty("data-alloc pool clean");
    close_listener();
    ctx_end(ir);
}

static int apply_hello_relay(const struct dialer_ops *ops, size_t *base_sent) {
    if (ops == NULL || base_sent == NULL) { return -1; }
    if (open_connected(0) != 0) { return -1; }
    if (ops->send(&g_ctx, g_sess, &g_key, 0, HELLO_WWW, sizeof HELLO_WWW) != SEND_OK) {
        return -2;
    }
    int next = 0;
    if (ops->due(g_sess, g_now_ms, &next) != SEND_OK || next != -1) { return -3; }
    *base_sent = g_fake.sent_len;
    return 0;
}

static void test_relay_partial_eagain_backpressure(void) {
    firc_d2_ir_t *ir = make_split_ir(FIRC_D2_PAYLOAD_ALL, 0,
                                     (const uint8_t[]){FIRC_D2_POS_NUM},
                                     (const int32_t[]){1}, 1);
    check_ok("relay-bp ir", ir != NULL);
    if (ir == NULL) { return; }
    check("relay-bp ctx begin", 0, ctx_begin(ir));
    const struct dialer_ops *ops = &desync_dialer2;
    size_t base = 0;
    check("relay-bp apply", 0, apply_hello_relay(ops, &base));
    check("relay-bp baseline hello", sizeof HELLO_WWW, (long)(base));
    uint8_t chunkA[100], chunkB[40], chunkC[8];
    for (size_t i = 0; i < sizeof chunkA; i++) { chunkA[i] = (uint8_t)(i * 3u + 1u); }
    for (size_t i = 0; i < sizeof chunkB; i++) { chunkB[i] = (uint8_t)(0x80u + i); }
    for (size_t i = 0; i < sizeof chunkC; i++) { chunkC[i] = (uint8_t)(0x40u + i); }
    d2_pool_stats_t pool_before, pool_after;
    (void)d2_pool_get_stats(&g_pool, &pool_before);

    /* Partial direct write then EAGAIN: remainder retained, SEND_OK means
     * the whole 100-byte stack call is owned, no duplicate on later flush. */
    fake_push(FS_OK, 13, 0);
    fake_push(FS_EAGAIN, 0, 0);
    check("relay-bp partial send OK", SEND_OK,
          ops->send(&g_ctx, g_sess, &g_key, 0, chunkA, sizeof chunkA));
    check("relay-bp partial wrote 13", (long)(base + 13u), (long)(g_fake.sent_len));
    check_mem("relay-bp partial prefix exact", chunkA, g_fake.sent + base, 13);

    /* New call while tail pending: flush attempt EAGAIN, accepted into tail. */
    fake_push(FS_EAGAIN, 0, 0);
    check("relay-bp append pending OK", SEND_OK,
          ops->send(&g_ctx, g_sess, &g_key, 0, chunkB, sizeof chunkB));
    check("relay-bp append no new write", (long)(base + 13u), (long)(g_fake.sent_len));

    /* Tail full / oversized call: SEND_AGAIN without writing new bytes. */
    fake_push(FS_EAGAIN, 0, 0);
    int calls_before = g_fake.send_calls;
    check("relay-bp full tail AGAIN", SEND_AGAIN,
          ops->send(&g_ctx, g_sess, &g_key, 0, g_big, sizeof g_big));
    check("relay-bp full tail no write", (long)(base + 13u), (long)(g_fake.sent_len));
    check("relay-bp full tail only flush attempt", calls_before + 1,
          g_fake.send_calls);

    /* due reports writable wait while tail pending, then flushes exactly once. */
    fake_push(FS_EAGAIN, 0, 0);
    int next = 0;
    check("relay-bp due pending", SEND_OK, ops->due(g_sess, g_now_ms, &next));
    check("relay-bp due pending next 0", 0, next);
    check("relay-bp due pending no write", (long)(base + 13u), (long)(g_fake.sent_len));
    check("relay-bp due flush", SEND_OK, ops->due(g_sess, g_now_ms, &next));
    check("relay-bp due drained next -1", -1, next);
    check("relay-bp drained length", (long)(base + sizeof chunkA + sizeof chunkB),
          (long)(g_fake.sent_len));
    check_mem("relay-bp chunkA exact", chunkA, g_fake.sent + base, sizeof chunkA);
    check_mem("relay-bp chunkB exact", chunkB, g_fake.sent + base + sizeof chunkA,
              sizeof chunkB);

    /* Fast path after tail drained remains zero-copy / no pool activity. */
    check("relay-bp fast send", SEND_OK,
          ops->send(&g_ctx, g_sess, &g_key, 0, chunkC, sizeof chunkC));
    check_ok("relay-bp fast pointer identity", g_fake.last_send_ptr == chunkC);
    check("relay-bp fast appended", (long)(base + sizeof chunkA + sizeof chunkB + sizeof chunkC),
          (long)(g_fake.sent_len));
    check_mem("relay-bp chunkC exact", chunkC,
              g_fake.sent + base + sizeof chunkA + sizeof chunkB, sizeof chunkC);
    (void)d2_pool_get_stats(&g_pool, &pool_after);
    check_ok("relay-bp no pool alloc/release on relay",
             pool_before.alloc_calls == pool_after.alloc_calls &&
                 pool_before.release_calls == pool_after.release_calls &&
                 pool_after.used_bytes == 0);
    check("relay-bp due idle", SEND_OK, ops->due(g_sess, g_now_ms, &next));
    check("relay-bp due idle -1", -1, next);
    int rfd = ops->fd(g_sess);
    ops->close(g_sess);
    check("relay-bp close once", 1, g_fake.close_calls);
    check("relay-bp real fd closed", 1, fd_is_closed(rfd));
    check_pool_empty("relay-bp pool clean");
    close_listener();
    ctx_end(ir);
}

static void test_relay_finish_deferred_tail(void) {
    firc_d2_ir_t *ir = make_split_ir(FIRC_D2_PAYLOAD_ALL, 0,
                                     (const uint8_t[]){FIRC_D2_POS_NUM},
                                     (const int32_t[]){1}, 1);
    check_ok("relay-fin ir", ir != NULL);
    if (ir == NULL) { return; }
    check("relay-fin ctx begin", 0, ctx_begin(ir));
    const struct dialer_ops *ops = &desync_dialer2;
    size_t base = 0;
    check("relay-fin apply", 0, apply_hello_relay(ops, &base));
    uint8_t chunk[20];
    for (size_t i = 0; i < sizeof chunk; i++) { chunk[i] = (uint8_t)(0x30u + i); }
    fake_push(FS_OK, 5, 0);
    fake_push(FS_EAGAIN, 0, 0);
    check("relay-fin partial send OK", SEND_OK,
          ops->send(&g_ctx, g_sess, &g_key, 0, chunk, sizeof chunk));
    check("relay-fin wrote 5", (long)(base + 5u), (long)(g_fake.sent_len));
    /* finish while tail pending: flush EAGAIN -> deferred, no shutdown yet. */
    fake_push(FS_EAGAIN, 0, 0);
    check("relay-fin finish deferred OK", SEND_OK, ops->finish(&g_ctx, g_sess));
    check("relay-fin shutdown deferred", 0, g_fake.shutdown_calls);
    fake_push(FS_EAGAIN, 0, 0);
    int next = 0;
    check("relay-fin due pending", SEND_OK, ops->due(g_sess, g_now_ms, &next));
    check("relay-fin due pending 0", 0, next);
    check("relay-fin shutdown still deferred", 0, g_fake.shutdown_calls);
    check("relay-fin due drains", SEND_OK, ops->due(g_sess, g_now_ms, &next));
    check("relay-fin due next -1", -1, next);
    check("relay-fin total bytes", (long)(base + sizeof chunk), (long)(g_fake.sent_len));
    check_mem("relay-fin bytes exact", chunk, g_fake.sent + base, sizeof chunk);
    check("relay-fin shutdown once after drain", 1, g_fake.shutdown_calls);
    check("relay-fin shutdown after tail bytes", (long)(base + sizeof chunk),
          (long)(g_fake.shutdown_sent_len));
    check("relay-fin shutdown how", SHUT_WR, g_fake.shutdown_how);
    check("relay-fin finish again OK", SEND_OK, ops->finish(&g_ctx, g_sess));
    check("relay-fin no second shutdown", 1, g_fake.shutdown_calls);
    ops->close(g_sess);
    check("relay-fin close once", 1, g_fake.close_calls);
    check_pool_empty("relay-fin pool clean");
    close_listener();
    ctx_end(ir);
}

static void test_relay_close_frees_pending_tail(void) {
    firc_d2_ir_t *ir = make_split_ir(FIRC_D2_PAYLOAD_ALL, 0,
                                     (const uint8_t[]){FIRC_D2_POS_NUM},
                                     (const int32_t[]){1}, 1);
    check_ok("relay-close ir", ir != NULL);
    if (ir == NULL) { return; }
    check("relay-close ctx begin", 0, ctx_begin(ir));
    const struct dialer_ops *ops = &desync_dialer2;
    size_t base = 0;
    check("relay-close apply", 0, apply_hello_relay(ops, &base));
    uint8_t chunk[32];
    memset(chunk, 0x5a, sizeof chunk);
    fake_push(FS_OK, 4, 0);
    fake_push(FS_EAGAIN, 0, 0);
    check("relay-close pending send OK", SEND_OK,
          ops->send(&g_ctx, g_sess, &g_key, 0, chunk, sizeof chunk));
    int rfd = ops->fd(g_sess);
    ops->close(g_sess);
    check("relay-close fd closed once", 1, g_fake.close_calls);
    check("relay-close real fd closed", 1, fd_is_closed(rfd));
    check("relay-close session fd -1", -1, ops->fd(g_sess));
    ops->close(g_sess);
    check("relay-close idempotent", 1, g_fake.close_calls);
    check_pool_empty("relay-close pool clean");
    close_listener();
    ctx_end(ir);
}

static void test_relay_2mib_stream_partial_eagain(void) {
    firc_d2_ir_t *ir = make_split_ir(FIRC_D2_PAYLOAD_ALL, 0,
                                     (const uint8_t[]){FIRC_D2_POS_NUM},
                                     (const int32_t[]){1}, 1);
    check_ok("relay-2mib ir", ir != NULL);
    if (ir == NULL) { return; }
    check("relay-2mib ctx begin", 0, ctx_begin(ir));
    const struct dialer_ops *ops = &desync_dialer2;
    size_t base = 0;
    check("relay-2mib apply", 0, apply_hello_relay(ops, &base));
    d2_pool_stats_t before, after;
    (void)d2_pool_get_stats(&g_pool, &before);
    for (size_t i = 0; i < sizeof g_stream; i++) {
        g_stream[i] = (uint8_t)((i * 31u) ^ (i >> 8) ^ (i >> 16));
    }
    g_fake.auto_partial = 1;
    g_fake.auto_max = 4096;
    /* 4096 * 4 == the 16384 call chunk: with every=6 (non-divisor) EAGAIN lands
     * mid-call after 8192 bytes (partial write + EAGAIN), genuinely exercising
     * the relay tail instead of always failing at off==0. */
    g_fake.auto_eagain_every = 6;
    g_fake.auto_calls = 0;
    size_t off = 0;
    const size_t total = sizeof g_stream;
    const size_t chunk_max = 16384;
    int ok = 1;
    unsigned guard = 0;
    while (off < total && ok) {
        if (++guard > 200000u) { ok = 0; break; }
        size_t n = total - off < chunk_max ? total - off : chunk_max;
        int sr = ops->send(&g_ctx, g_sess, &g_key, 0, g_stream + off, n);
        if (sr == SEND_OK) {
            off += n;
            int next = 0;
            if (ops->due(g_sess, g_now_ms, &next) != SEND_OK) { ok = 0; }
            continue;
        }
        if (sr != SEND_AGAIN) { ok = 0; break; }
        /* Stack retries the same unacknowledged call after writable wakeups. */
        for (;;) {
            int next = 0;
            int dr = ops->due(g_sess, g_now_ms, &next);
            if (dr != SEND_OK) { ok = 0; break; }
            if (next != 0) { break; }
            if (++guard > 200000u) { ok = 0; break; }
        }
    }
    check_ok("relay-2mib loop completed and exact call count", ok && off == total);
    int next = 0;
    for (unsigned n = 0; ok && n < 200000u; n++) {
        if (ops->due(g_sess, g_now_ms, &next) != SEND_OK) { break; }
        if (next != 0) { break; }
    }
    check("relay-2mib drained next -1", -1, next);
    check_ok("relay-2mib sent length", base + total == g_fake.sent_len);
    if (base + total == g_fake.sent_len) {
        check_mem("relay-2mib stream prefix exact", g_stream, g_fake.sent + base, 64u);
        /* Full-length comparison without huge unit diff output. */
        check_ok("relay-2mib entire stream matches",
                 memcmp(g_fake.sent + base, g_stream, total) == 0);
    }
    (void)d2_pool_get_stats(&g_pool, &after);
    check_ok("relay-2mib pool remains zero",
             after.alloc_calls == before.alloc_calls &&
                 after.release_calls == before.release_calls &&
                 after.used_bytes == 0);
    check("relay-2mib finish", SEND_OK, ops->finish(&g_ctx, g_sess));
    check("relay-2mib shutdown once", 1, g_fake.shutdown_calls);
    int rfd = ops->fd(g_sess);
    ops->close(g_sess);
    check("relay-2mib close once", 1, g_fake.close_calls);
    check("relay-2mib real fd closed", 1, fd_is_closed(rfd));
    check_pool_empty("relay-2mib pool clean");
    close_listener();
    ctx_end(ir);
}

static int real_read_exact(int fd, unsigned char *buf, size_t n) {
    size_t off = 0;
    while (off < n) {
        ssize_t r = read(fd, buf + off, n - off);
        if (r <= 0) { return -1; }
        off += (size_t)r;
    }
    return 0;
}

static void test_real_loopback_sys_io(void) {
    firc_d2_ir_t *ir = make_split_ir(FIRC_D2_PAYLOAD_ALL, 0,
                                     (const uint8_t[]){FIRC_D2_POS_NUM, FIRC_D2_POS_MIDSLD},
                                     (const int32_t[]){1, 0}, 2);
    check_ok("real-io ir", ir != NULL);
    if (ir == NULL) { return; }
    check("real-io ctx begin", 0, ctx_begin_with_io(ir, NULL));
    const struct dialer_ops *ops = &desync_dialer2;
    check("real-io connect", 0, open_connected(0));
    if (g_listener < 0) {
        ops->close(g_sess);
        close_listener();
        ctx_end(ir);
        return;
    }
    int peer = accept(g_listener, NULL, NULL);
    check_ok("real-io accept", peer >= 0);
    if (peer < 0) {
        ops->close(g_sess);
        close_listener();
        ctx_end(ir);
        return;
    }
    check("real-io send hello", SEND_OK,
          ops->send(&g_ctx, g_sess, &g_key, 0, HELLO_WWW, sizeof HELLO_WWW));
    int next = -1;
    g_now_ms = 1000;
    check("real-io due applied", SEND_OK, ops->due(g_sess, g_now_ms, &next));
    check("real-io applied next -1", -1, next);
    unsigned char rx[256];
    memset(rx, 0, sizeof rx);
    check("real-io server reads hello", 0,
          real_read_exact(peer, rx, sizeof HELLO_WWW));
    check_mem("real-io hello exact", HELLO_WWW, rx, sizeof HELLO_WWW);
    check_pool_empty("real-io applied pool released");
    static const uint8_t relay[] = "real-relay";
    check("real-io relay send", SEND_OK,
          ops->send(&g_ctx, g_sess, &g_key, 0, relay, sizeof relay - 1u));
    memset(rx, 0, sizeof rx);
    check("real-io server reads relay", 0, real_read_exact(peer, rx, sizeof relay - 1u));
    check_mem("real-io relay exact", relay, rx, sizeof relay - 1u);
    static const uint8_t response[] = "server-response";
    check_ok("real-io server writes response",
             write(peer, response, sizeof response - 1u) == (ssize_t)(sizeof response - 1u));
    int rfd = ops->fd(g_sess);
    struct pollfd pfd = { .fd = rfd, .events = POLLIN };
    check("real-io server response readable",
          (poll(&pfd, 1, 1000) > 0 && (pfd.revents & POLLIN) != 0) ? 1 : 0, 1);
    const unsigned char *gotp = NULL;
    size_t got = 0;
    check("real-io adapter read", 0, ops->read(g_sess, rx, sizeof rx, &gotp, &got));
    check("real-io adapter read got", sizeof response - 1u, (long)(got));
    check_mem("real-io response exact", response, rx, sizeof response - 1u);
    g_emit_calls = 0;
    check("real-io deliver", 0,
          ops->deliver(&g_ctx, g_sess, 0, gotp, got, emit_capture, NULL));
    check_ok("real-io deliver exact", g_emit_calls == 1 && g_emit_len == got);
    check("real-io finish shutdown", SEND_OK, ops->finish(&g_ctx, g_sess));
    unsigned char eofb = 0;
    check("real-io server sees FIN", 0, read(peer, &eofb, 1));
    check("real-io server shutdown write", 0, shutdown(peer, SHUT_WR));
    struct pollfd epfd = { .fd = rfd, .events = POLLIN };
    check_ok("real-io EOF readable", poll(&epfd, 1, 1000) > 0);
    const unsigned char *eofp = NULL;
    size_t eofgot = 1;
    check("real-io adapter clean EOF READ_CLOSED", READ_CLOSED,
          ops->read(g_sess, rx, sizeof rx, &eofp, &eofgot));
    check("real-io clean EOF got 0", 0, (long)(eofgot));
    ops->close(g_sess);
    check("real-io fd closed", 1, fd_is_closed(rfd));
    (void)close(peer);
    close_listener();
    check_pool_empty("real-io final pool empty");
    ctx_end(ir);
}

static void test_ipv6_flow_only(void) {
    if (!unit_have_lo6()) {
        check("ipv6 loopback unavailable (skipped)", 1, 1);
        return;
    }
    firc_d2_ir_t *ir = make_split_ir(FIRC_D2_PAYLOAD_ALL, 0,
                                     (const uint8_t[]){FIRC_D2_POS_NUM},
                                     (const int32_t[]){1}, 1);
    check_ok("ipv6 ir", ir != NULL);
    if (ir == NULL) { return; }
    check("ipv6 ctx begin", 0, ctx_begin(ir));
    const struct dialer_ops *ops = &desync_dialer2;
    int oc = open_connected(1);
    check("ipv6 connect", 0, oc);
    if (oc != 0) {
        close_listener();
        ctx_end(ir);
        return;
    }
    check_ok("ipv6 prepare called", g_prepare_calls == 1 && ops->fd(g_sess) >= 0);
    check("ipv6 send hello", SEND_OK,
          ops->send(&g_ctx, g_sess, &g_key, 0, HELLO_WWW, sizeof HELLO_WWW));
    int next = -1;
    check("ipv6 due applied", SEND_OK, ops->due(g_sess, g_now_ms, &next));
    check("ipv6 applied next -1", -1, next);
    check("ipv6 applied bytes", sizeof HELLO_WWW, (long)(g_fake.sent_len));
    check_mem("ipv6 applied exact", HELLO_WWW, g_fake.sent, sizeof HELLO_WWW);
    check_pool_empty("ipv6 pool released");
    check("ipv6 relay send", SEND_OK,
          ops->send(&g_ctx, g_sess, &g_key, 0, (const unsigned char *)"v6", 2));
    check("ipv6 close", 1, (ops->close(g_sess), g_fake.close_calls));
    close_listener();
    ctx_end(ir);
}

static void test_raw_dialer_handoff_and_abort(void) {
    /* ctx init owns a clean raw ledger and defaults to sys raw ops. */
    firc_d2_ir_t *ir = make_raw_multisplit_ir();
    check_ok("dialer raw ir", ir != NULL);
    if (ir == NULL) { return; }
    check("dialer raw ctx begin", 0, ctx_begin(ir));
    check_ok("dialer raw ctx ledger/ops defaults",
             g_ctx.raw_ledger.bytes_limit == D2_RAW_LEASE_BYTES &&
                 g_ctx.raw_ledger.leases_limit == D2_RAW_LEASES &&
                 g_ctx.raw_ledger.fds_limit == D2_RAW_FDS &&
                 g_ctx.raw_ledger.bytes_used == 0 && g_ctx.raw_ledger.leases_used == 0 &&
                 g_ctx.raw_ledger.fds_used == 0 && g_ctx.raw_ops == &d2_raw_ops_sys &&
                 g_ctx.raw_rng == NULL);
    g_ctx.raw_ops = &g_dfr_ops;
    dfr_reset();
    dfr.sndbuf_restore_bad = 1;
    const struct dialer_ops *ops = &desync_dialer2;
    check("dialer raw connect", 0, open_connected(0));
    int rfd = ops->fd(g_sess);
    check("dialer raw send accepted", SEND_OK,
          ops->send(&g_ctx, g_sess, &g_key, 0, HELLO_WWW, sizeof HELLO_WWW));
    check_ok("dialer raw not committed by send", dfr.socket_calls == 0 && dfr.send_calls == 0);
    int next = -1;
    g_now_ms = 1000;
    check("dialer raw due applied", SEND_OK, ops->due(g_sess, g_now_ms, &next));
    check("dialer raw due next -1", -1, next);
    check("dialer raw frames", 2, dfr.frame_count);
    check("dialer raw prefix queued", 1, dfr.write_calls);
    check("dialer raw socket closed", 1, dfr.raw_close_calls);
    check("dialer raw no tcp close on apply", 0, dfr.tcp_close_calls);
    check_ok("dialer raw no normal bytes sent on apply", g_fake.sent_len == 0);
    check_pool_empty("dialer raw pool released");
    check_ok("dialer raw lease handed to session after close",
             g_ctx.raw_ledger.leases_used == 1 &&
                 g_ctx.raw_ledger.bytes_used == sizeof HELLO_WWW &&
                 g_ctx.raw_ledger.lease_releases == 0 && ops->fd(g_sess) == rfd &&
                 !fd_is_closed(rfd));
    /* Relay direct after applied. */
    check("dialer raw relay send", SEND_OK,
          ops->send(&g_ctx, g_sess, &g_key, 0, (const unsigned char *)"relay-ok", 8));
    check("dialer raw relay bytes", 8, (long)g_fake.sent_len);
    /* Closing the session closes the TCP fd first, then releases the lease once. */
    ops->close(g_sess);
    check_ok("dialer raw close closes fd and releases lease after",
             g_fake.close_calls == 1 && fd_is_closed(rfd) &&
                 g_ctx.raw_ledger.leases_used == 0 && g_ctx.raw_ledger.bytes_used == 0 &&
                 g_ctx.raw_ledger.lease_releases == 1 &&
                 g_ctx.raw_ledger.lease_release_rejects == 0 &&
                 g_ctx.raw_ledger.fds_used == 0);
    ops->close(g_sess);
    check_ok("dialer raw close idempotent no double release",
             g_fake.close_calls == 1 && g_ctx.raw_ledger.lease_releases == 1 &&
                 g_ctx.raw_ledger.lease_release_rejects == 0);
    close_listener();
    ctx_end(ir);

    /* Post-commit transport failure through dialer: abort closes fd+lease once. */
    ir = make_raw_multisplit_ir();
    check_ok("dialer abort ir", ir != NULL);
    if (ir == NULL) { return; }
    check("dialer abort ctx begin", 0, ctx_begin(ir));
    g_ctx.raw_ops = &g_dfr_ops;
    dfr_reset();
    check("dialer abort connect", 0, open_connected(0));
    rfd = ops->fd(g_sess);
    check("dialer abort send", SEND_OK,
          ops->send(&g_ctx, g_sess, &g_key, 0, HELLO_WWW, sizeof HELLO_WWW));
    dfr.send_fail_errno = EPIPE;
    g_now_ms = 1000;
    check("dialer abort due fatal", SEND_FATAL, ops->due(g_sess, g_now_ms, &next));
    check("dialer abort next -2", -2, next);
    check_ok("dialer abort closes raw+tcp(rst)+lease once",
             dfr.raw_close_calls == 1 && dfr.tcp_close_calls == 1 &&
                 dfr.tcp_linger_calls == 1 && g_ctx.raw_ledger.leases_used == 0 &&
                 g_ctx.raw_ledger.bytes_used == 0 && g_ctx.raw_ledger.lease_releases == 1 &&
                 g_ctx.raw_ledger.fds_used == 0 &&
                 g_ctx.raw_ledger.lease_release_rejects == 0);
    check_ok("dialer abort real fd closed, session fd -1",
             fd_is_closed(rfd) && ops->fd(g_sess) == -1 && g_fake.close_calls == 0 &&
                 g_fake.sent_len == 0);
    check_pool_empty("dialer abort pool released");
    ops->close(g_sess);
    check("dialer abort close idempotent no extra tcp close", 1, dfr.tcp_close_calls);
    close_listener();
    ctx_end(ir);
}

static void test_raw_dialer_ipv6_passthrough(void) {
    if (!unit_have_lo6()) {
        check("raw ipv6 loopback unavailable (skipped)", 1, 1);
        return;
    }
    firc_d2_ir_t *ir = make_raw_multisplit_ir();
    check_ok("dialer raw6 ir", ir != NULL);
    if (ir == NULL) { return; }
    check("dialer raw6 ctx begin", 0, ctx_begin(ir));
    g_ctx.raw_ops = &g_dfr_ops;
    dfr_reset();
    const struct dialer_ops *ops = &desync_dialer2;
    int oc = open_connected(1);
    check("dialer raw6 connect", 0, oc);
    if (oc != 0) {
        close_listener();
        ctx_end(ir);
        return;
    }
    int rfd = ops->fd(g_sess);
    check("dialer raw6 send passthrough", SEND_OK,
          ops->send(&g_ctx, g_sess, &g_key, 0, HELLO_WWW, sizeof HELLO_WWW));
    check("dialer raw6 bytes drained unchanged", sizeof HELLO_WWW, (long)g_fake.sent_len);
    check_mem("dialer raw6 exact bytes", HELLO_WWW, g_fake.sent, sizeof HELLO_WWW);
    check("dialer raw6 zero raw calls", 0, dfr.calls);
    check_ok("dialer raw6 lease/fd untouched",
             g_ctx.raw_ledger.lease_acquires == 0 && g_ctx.raw_ledger.fd_acquires == 0);
    check_pool_empty("dialer raw6 pool released");
    check_ok("dialer raw6 fd open until close", ops->fd(g_sess) == rfd && !fd_is_closed(rfd));
    int next = -1;
    check("dialer raw6 due", SEND_OK, ops->due(g_sess, g_now_ms, &next));
    check("dialer raw6 due next -1", -1, next);
    check("dialer raw6 relay send", SEND_OK,
          ops->send(&g_ctx, g_sess, &g_key, 0, (const unsigned char *)"v6r", 3));
    ops->close(g_sess);
    check_ok("dialer raw6 close closes only tcp fd",
             g_fake.close_calls == 1 && fd_is_closed(rfd) &&
                 g_ctx.raw_ledger.lease_releases == 0);
    close_listener();
    ctx_end(ir);
}

int main(void) {
    test_metadata_and_refusals();
    test_applied_relay_zero_alloc();
    test_committed_eagain_afterflight();
    test_clean_passthrough_drain();
    test_local_error_clean_passthrough();
    test_clean_collecting_overflow();
    test_clean_timeout_due();
    test_server_first();
    test_post_commit_abort();
    test_finish_precommit();
    test_finish_committed_deferred();
    test_first_byte_no_pool();
    test_first_send_data_alloc_failure();
    test_relay_partial_eagain_backpressure();
    test_relay_finish_deferred_tail();
    test_relay_close_frees_pending_tail();
    test_relay_2mib_stream_partial_eagain();
    test_real_loopback_sys_io();
    test_ipv6_flow_only();
    test_raw_dialer_handoff_and_abort();
    test_raw_dialer_ipv6_passthrough();
    return unit_done("d2_dialmatch");
}
