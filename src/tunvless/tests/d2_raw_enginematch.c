/*
 * PR-5 S8 deterministic raw-engine unit tests (no root, no real network).
 *
 * Uses a fake d2_raw_ops_t (attrs/repair/socket/sendto/recv), fake d2_io_ops_t
 * (nonblocking TCP send/recv/close/shutdown), a fake lease ledger, fake clock
 * and injected RNG with synthetic PR-1 IRs (d2_testir.h).
 */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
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
#include "desync2/d2raw.h"
#include "d2_testir.h"

#ifndef SO_MARK
#define SO_MARK 36
#endif
#ifndef SO_BINDTODEVICE
#define SO_BINDTODEVICE 25
#endif

#define FAKE_FD 17
#define RAW_FD_BASE 1000
#define FRAME_CAP 260

/* Frozen golden TLS ClientHello (1 record, SNI www.example.com, 82 bytes). */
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
static const uint8_t HTTP_REQ[] = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
#define HTTP_REQ_LEN (sizeof(HTTP_REQ) - 1u)
static const char SUFFIX_STR[] = "SUFFIX-0123456789!";
#define SUFFIX18_LEN (sizeof SUFFIX_STR - 1u)

static void check_ok(const char *what, int cond) {
    check(what, 1, cond ? 1 : 0);
}

/* ------------------------------------------------------------------------- */
/* Shared event log (ordering across fake io and fake raw ops)               */
/* ------------------------------------------------------------------------- */

enum ev_kind {
    EV_IO_SEND = 1,
    EV_IO_CLOSE,
    EV_SHUTDOWN,
    EV_RAW_SOCKET,
    EV_RAW_SENDTO,
    EV_RAW_CLOSE,
    EV_RAW_TCP_CLOSE,
    EV_TCP_LINGER
};

typedef struct ev_entry {
    int kind;
    int fd;
    size_t len;
} ev_entry_t;

#define EV_MAX 2048
static ev_entry_t g_ev[EV_MAX];
static int g_ev_count;

static void ev_add(int kind, int fd, size_t len) {
    if (g_ev_count < EV_MAX) {
        g_ev[g_ev_count].kind = kind;
        g_ev[g_ev_count].fd = fd;
        g_ev[g_ev_count].len = len;
        g_ev_count++;
    }
}

static int ev_first(int kind) {
    for (int i = 0; i < g_ev_count; i++) {
        if (g_ev[i].kind == kind) { return i; }
    }
    return -1;
}

static int ev_last(int kind) {
    int idx = -1;
    for (int i = 0; i < g_ev_count; i++) {
        if (g_ev[i].kind == kind) { idx = i; }
    }
    return idx;
}

static int ev_count(int kind) {
    int n = 0;
    for (int i = 0; i < g_ev_count; i++) {
        if (g_ev[i].kind == kind) { n++; }
    }
    return n;
}

/* ------------------------------------------------------------------------- */
/* Fake d2_io_ops_t (TCP send/recv/close/shutdown/setsockopt)                */
/* ------------------------------------------------------------------------- */

enum fio_kind { FIO_OK = 1, FIO_EAGAIN, FIO_EINTR, FIO_ERR, FIO_ZERO };

typedef struct fio_step {
    uint8_t kind;
    int err;
    size_t max;
} fio_step_t;

typedef struct fio_state {
    fio_step_t steps[128];
    size_t step_count;
    size_t step_idx;
    size_t default_max;
    uint8_t sent[8192];
    size_t sent_len;
    int send_calls;
    const void *last_send_ptr;
    size_t last_send_len;
    int flags_nonzero;
    int close_calls;
    int last_closed_fd;
    int double_close;
    int closed_once_fd;
    int shutdown_calls;
    int shutdown_how;
    int shutdown_rc;
    int shutdown_errno;
    int setsockopt_calls;
    int linger_set;
    struct linger linger;
    int recv_calls;
    int recv_errno;
    int recv_eof;
    int recv_rc;
    uint8_t recv_data[64];
    size_t recv_len;
} fio_state_t;

static fio_state_t fio;

static void fio_reset(void) {
    memset(&fio, 0, sizeof fio);
    fio.shutdown_rc = 0;
    fio.last_closed_fd = -1;
    fio.closed_once_fd = -1;
}

static void fio_push(uint8_t kind, size_t max, int err) {
    if (fio.step_count < sizeof fio.steps / sizeof fio.steps[0]) {
        fio_step_t *st = &fio.steps[fio.step_count++];
        st->kind = kind;
        st->max = max;
        st->err = err;
    }
}

static ssize_t fio_send(int fd, const void *buf, size_t len, int flags) {
    fio.send_calls++;
    if (flags != 0) { fio.flags_nonzero = 1; }
    fio.last_send_ptr = buf;
    fio.last_send_len = len;
    ev_add(EV_IO_SEND, fd, len);
    if (fd != FAKE_FD) {
        errno = EBADF;
        return -1;
    }
    size_t n = len;
    if (fio.step_idx < fio.step_count) {
        fio_step_t st = fio.steps[fio.step_idx++];
        if (st.kind == FIO_EAGAIN) {
            errno = EAGAIN;
            return -1;
        }
        if (st.kind == FIO_EINTR) {
            errno = EINTR;
            return -1;
        }
        if (st.kind == FIO_ERR) {
            errno = st.err != 0 ? st.err : EIO;
            return -1;
        }
        if (st.kind == FIO_ZERO) { return 0; }
        if (st.max > 0 && st.max < n) { n = st.max; }
    } else if (fio.default_max > 0 && fio.default_max < n) {
        n = fio.default_max;
    }
    if (fio.sent_len + n > sizeof fio.sent) {
        errno = EIO;
        return -1;
    }
    if (n > 0 && buf != NULL) { memcpy(fio.sent + fio.sent_len, buf, n); }
    fio.sent_len += n;
    return (ssize_t)n;
}

static int fio_close(int fd) {
    fio.close_calls++;
    fio.last_closed_fd = fd;
    if (fio.closed_once_fd == fd) { fio.double_close = 1; }
    fio.closed_once_fd = fd;
    ev_add(EV_IO_CLOSE, fd, 0);
    return 0;
}

static ssize_t fio_recv(int fd, void *buf, size_t cap, int flags) {
    fio.recv_calls++;
    if (flags != 0) { fio.flags_nonzero = 1; }
    if (fd != FAKE_FD) {
        errno = EBADF;
        return -1;
    }
    if (fio.recv_eof) { return 0; }
    if (fio.recv_rc < 0) {
        errno = fio.recv_errno != 0 ? fio.recv_errno : EAGAIN;
        return -1;
    }
    size_t n = fio.recv_len < cap ? fio.recv_len : cap;
    if (n > 0) { memcpy(buf, fio.recv_data, n); }
    return (ssize_t)n;
}

static int fio_shutdown(int fd, int how) {
    fio.shutdown_calls++;
    fio.shutdown_how = how;
    ev_add(EV_SHUTDOWN, fd, 0);
    if (fio.shutdown_rc < 0) {
        errno = fio.shutdown_errno != 0 ? fio.shutdown_errno : EIO;
        return -1;
    }
    return 0;
}

static int fio_setsockopt(int fd, int level, int optname, const void *optval,
                          socklen_t optlen) {
    (void)fd;
    fio.setsockopt_calls++;
    if (level == SOL_SOCKET && optname == SO_LINGER && optval != NULL &&
        optlen == (socklen_t)sizeof(struct linger)) {
        fio.linger_set = 1;
        memcpy(&fio.linger, optval, sizeof fio.linger);
    }
    return 0;
}

static int fio_getsockopt(int fd, int level, int optname, void *optval, socklen_t *optlen) {
    (void)fd;
    (void)level;
    (void)optname;
    (void)optval;
    (void)optlen;
    return -1;
}

static const d2_io_ops_t g_fio_ops = {
    .read = NULL,
    .close = fio_close,
    .send = fio_send,
    .recv = fio_recv,
    .shutdown = fio_shutdown,
    .setsockopt = fio_setsockopt,
    .getsockopt = fio_getsockopt,
};

/* ------------------------------------------------------------------------- */
/* Fake d2_raw_ops_t (attrs, repair, raw socket, sendto, recv MSG_PEEK)      */
/* ------------------------------------------------------------------------- */

enum op_code {
    OPS_GETSOCKNAME = 1,
    OPS_GETPEERNAME,
    OPS_MARK_GET,
    OPS_BINDDEV_GET,
    OPS_TTL_GET,
    OPS_TCPINFO,
    OPS_TS_GET,
    OPS_SNDBUF_GET,
    OPS_SNDBUF_SET,
    OPS_REPAIR_ON,
    OPS_QUEUE_SEL,
    OPS_QUEUE_SEQ,
    OPS_WRITE,
    OPS_NO_WP,
    OPS_REPAIR_OFF0,
    OPS_RAW_SOCKET,
    OPS_RAW_HDRINCL,
    OPS_RAW_MARK_SET,
    OPS_RAW_BINDDEV_SET,
    OPS_SENDTO,
    OPS_RAW_CLOSE,
    OPS_TCP_LINGER,
    OPS_TCP_CLOSE,
    OPS_RECV_PEEK
};

enum rf_send_kind { RF_OK = 0, RF_EAGAIN, RF_ENOBUFS, RF_EINTR, RF_SHORT, RF_ERR };

typedef struct rf_send_action {
    int kind;
    int err;
} rf_send_action_t;

/* NOLINTNEXTLINE(clang-analyzer-optin.performance.Padding): test-only fake state, not hot data */
typedef struct raw_fake {
    int op[1024];
    int op_count;
    /* attributes */
    bool fail_getsockname;
    bool fail_getpeername;
    bool short_local_len;
    bool short_peer_len;
    uint8_t local_family;
    uint8_t peer_family;
    uint8_t local_ip[4];
    uint8_t peer_ip[4];
    uint16_t local_port;
    uint16_t peer_port;
    bool fail_mark;
    uint32_t mark_val;
    bool fail_binddev;
    char binddev[16];
    bool binddev_len_override;
    socklen_t binddev_len;
    bool fail_ttl;
    int ttl_val;
    int ttl_len;
    bool fail_tcpinfo;
    uint8_t tcpinfo_options;
    uint32_t tcpinfo_pmtu;
    int tcpinfo_len;
    bool fail_ts;
    int ts_val;
    int ts_len;
    /* send buffer */
    int sndbuf_current;
    int sndbuf_get_calls;
    int sndbuf_get_fail_at;
    int sndbuf_set_calls;
    int sndbuf_set_fail_at;
    bool sndbuf_restore_bad;
    /* repair */
    int repair_on_calls;
    bool fail_repair_on;
    int nowp_calls;
    bool fail_no_wp;
    int off_zero_calls;
    int queue_set_calls;
    int queue_set_fail_at;
    int seq_get_calls;
    int seq_get_fail_at;
    uint32_t snd_nxt;
    uint32_t rcv_nxt;
    int write_mode;
    int write_calls;
    size_t last_write_len;
    uint8_t last_write_first;
    uint8_t last_write[128];
    int linger_calls;
    struct linger last_linger;
    int tcp_close_calls;
    int last_tcp_closed_fd;
    bool tcp_double_close;
    /* raw socket */
    int next_fd;
    bool fail_socket;
    int socket_errno;
    bool fail_hdrincl;
    bool fail_mark_set;
    bool fail_binddev_set;
    int socket_calls;
    int last_socket_domain;
    int last_socket_type;
    int last_socket_proto;
    int hdrincl_calls;
    int raw_mark_set_calls;
    uint32_t raw_mark_set_val;
    int raw_binddev_set_calls;
    char raw_binddev_set_val[16];
    int raw_close_calls;
    int last_raw_closed_fd;
    bool raw_double_close;
    /* peer check */
    ssize_t recv_rc;
    int recv_errno;
    int recv_calls;
    int recv_flags;
    /* sendto */
    rf_send_action_t send_script[256];
    int send_action_count;
    int send_action_idx;
    int send_calls;
    int send_flags_bad;
    int send_addr_bad;
    uint8_t last_dst_ip[4];
    uint16_t last_dst_port;
    int last_dst_family;
    uint8_t frames[FRAME_CAP * D2_RAW_FRAME_MAX];
    uint16_t frame_len[FRAME_CAP];
    int frame_count;
    bool frames_overflow;
    uint8_t last_attempt[D2_RAW_FRAME_MAX];
    size_t last_attempt_len;
    /* rng */
    int rng_calls;
    uint8_t rng_seed;
    bool rng_fail;
} raw_fake_t;

static raw_fake_t rf;

static void rf_op(int code) {
    if (rf.op_count < (int)(sizeof rf.op / sizeof rf.op[0])) {
        rf.op[rf.op_count++] = code;
    }
}

static int rf_op_index(int code, int nth) {
    int seen = 0;
    for (int i = 0; i < rf.op_count; i++) {
        if (rf.op[i] == code) {
            if (seen == nth) { return i; }
            seen++;
        }
    }
    return -1;
}

static int rf_op_count(int code) {
    int n = 0;
    for (int i = 0; i < rf.op_count; i++) {
        if (rf.op[i] == code) { n++; }
    }
    return n;
}

static void rf_push_send(int kind, int err) {
    if (rf.send_action_count < (int)(sizeof rf.send_script / sizeof rf.send_script[0])) {
        rf_send_action_t *a = &rf.send_script[rf.send_action_count++];
        a->kind = kind;
        a->err = err;
    }
}

static void rf_reset(void) {
    memset(&rf, 0, sizeof rf);
    rf.next_fd = RAW_FD_BASE;
    rf.local_family = AF_INET;
    rf.peer_family = AF_INET;
    rf.local_ip[0] = 10; rf.local_ip[1] = 0; rf.local_ip[2] = 0; rf.local_ip[3] = 1;
    rf.peer_ip[0] = 10; rf.peer_ip[1] = 0; rf.peer_ip[2] = 0; rf.peer_ip[3] = 2;
    rf.local_port = 40000;
    rf.peer_port = 443;
    rf.ttl_val = 64;
    rf.ttl_len = 4;
    rf.tcpinfo_options = 0;
    rf.tcpinfo_pmtu = 1500;
    rf.tcpinfo_len = 64;
    rf.ts_val = 0x00112233;
    rf.ts_len = 4;
    rf.sndbuf_current = 16;
    rf.snd_nxt = 0x11223344u;
    rf.rcv_nxt = 0x55667788u;
    rf.recv_rc = -1;
    rf.recv_errno = EAGAIN;
    rf.last_tcp_closed_fd = -1;
    rf.last_raw_closed_fd = -1;
    rf.rng_seed = 0x10;
}

static int rf_socket(int domain, int type, int protocol) {
    rf.socket_calls++;
    rf.last_socket_domain = domain;
    rf.last_socket_type = type;
    rf.last_socket_proto = protocol;
    rf_op(OPS_RAW_SOCKET);
    ev_add(EV_RAW_SOCKET, -1, 0);
    if (rf.fail_socket) {
        errno = rf.socket_errno != 0 ? rf.socket_errno : EPERM;
        return -1;
    }
    int fd = rf.next_fd++;
    return fd;
}

static int rf_close(int fd) {
    if (fd >= RAW_FD_BASE) {
        if (rf.raw_close_calls > 0) { rf.raw_double_close = true; }
        rf.raw_close_calls++;
        rf.last_raw_closed_fd = fd;
        rf_op(OPS_RAW_CLOSE);
        ev_add(EV_RAW_CLOSE, fd, 0);
    } else {
        if (rf.tcp_close_calls > 0) { rf.tcp_double_close = true; }
        rf.tcp_close_calls++;
        rf.last_tcp_closed_fd = fd;
        rf_op(OPS_TCP_CLOSE);
        ev_add(EV_RAW_TCP_CLOSE, fd, 0);
    }
    return 0;
}

static int rf_setsockopt(int fd, int level, int optname, const void *optval, socklen_t optlen) {
    int val = 0;
    if (optval != NULL && optlen >= (socklen_t)sizeof(int)) {
        memcpy(&val, optval, sizeof val);
    }
    if (fd >= RAW_FD_BASE) {
        if (level == IPPROTO_IP && optname == IP_HDRINCL) {
            rf.hdrincl_calls++;
            rf_op(OPS_RAW_HDRINCL);
            if (rf.fail_hdrincl) {
                errno = EPERM;
                return -1;
            }
            return 0;
        }
        if (level == SOL_SOCKET && optname == SO_MARK) {
            rf.raw_mark_set_calls++;
            if (optval != NULL && optlen >= (socklen_t)sizeof(uint32_t)) {
                memcpy(&rf.raw_mark_set_val, optval, sizeof rf.raw_mark_set_val);
            }
            rf_op(OPS_RAW_MARK_SET);
            if (rf.fail_mark_set) {
                errno = EPERM;
                return -1;
            }
            return 0;
        }
        if (level == SOL_SOCKET && optname == SO_BINDTODEVICE) {
            rf.raw_binddev_set_calls++;
            size_t n = optlen > 15 ? 15u : (size_t)optlen;
            if (optval != NULL && n > 0) { memcpy(rf.raw_binddev_set_val, optval, n); }
            rf.raw_binddev_set_val[n] = '\0';
            rf_op(OPS_RAW_BINDDEV_SET);
            if (rf.fail_binddev_set) {
                errno = EPERM;
                return -1;
            }
            return 0;
        }
        errno = ENOPROTOOPT;
        return -1;
    }
    if (level == SOL_SOCKET && optname == SO_SNDBUF) {
        rf.sndbuf_set_calls++;
        rf_op(OPS_SNDBUF_SET);
        if (rf.sndbuf_set_fail_at != 0 && rf.sndbuf_set_calls == rf.sndbuf_set_fail_at) {
            errno = ENOMEM;
            return -1;
        }
        if (rf.sndbuf_restore_bad && rf.sndbuf_set_calls >= 2) {
            rf.sndbuf_current = val * 2 + 26;
        } else {
            rf.sndbuf_current = val * 2;
        }
        return 0;
    }
    if (level == SOL_SOCKET && optname == SO_LINGER) {
        rf.linger_calls++;
        memset(&rf.last_linger, 0, sizeof rf.last_linger);
        if (optval != NULL && optlen == (socklen_t)sizeof(struct linger)) {
            memcpy(&rf.last_linger, optval, sizeof rf.last_linger);
        }
        rf_op(OPS_TCP_LINGER);
        ev_add(EV_TCP_LINGER, fd, 0);
        return 0;
    }
    if (level == IPPROTO_TCP && optname == TCP_REPAIR) {
        if (val == TCP_REPAIR_ON) {
            rf.repair_on_calls++;
            rf_op(OPS_REPAIR_ON);
            if (rf.fail_repair_on) {
                errno = EPERM;
                return -1;
            }
        } else if (val == TCP_REPAIR_OFF_NO_WP) {
            rf.nowp_calls++;
            rf_op(OPS_NO_WP);
            if (rf.fail_no_wp) {
                errno = EINVAL;
                return -1;
            }
        } else if (val == TCP_REPAIR_OFF) {
            rf.off_zero_calls++;
            rf_op(OPS_REPAIR_OFF0);
        }
        return 0;
    }
    if (level == IPPROTO_TCP && optname == TCP_REPAIR_QUEUE) {
        rf.queue_set_calls++;
        rf_op(OPS_QUEUE_SEL);
        if (rf.queue_set_fail_at != 0 && rf.queue_set_calls == rf.queue_set_fail_at) {
            errno = EINVAL;
            return -1;
        }
        return 0;
    }
    errno = ENOPROTOOPT;
    return -1;
}

static int rf_getsockopt(int fd, int level, int optname, void *optval, socklen_t *optlen) {
    if (fd != FAKE_FD || optval == NULL || optlen == NULL) {
        errno = EBADF;
        return -1;
    }
    if (level == SOL_SOCKET && optname == SO_SNDBUF) {
        rf.sndbuf_get_calls++;
        rf_op(OPS_SNDBUF_GET);
        if ((rf.sndbuf_get_fail_at != 0 && rf.sndbuf_get_calls == rf.sndbuf_get_fail_at) ||
            *optlen < (socklen_t)sizeof(int)) {
            errno = EIO;
            return -1;
        }
        int v = rf.sndbuf_current;
        memcpy(optval, &v, sizeof v);
        *optlen = (socklen_t)sizeof v;
        return 0;
    }
    if (level == SOL_SOCKET && optname == SO_MARK) {
        rf_op(OPS_MARK_GET);
        if (rf.fail_mark || *optlen < (socklen_t)sizeof(uint32_t)) {
            errno = EPERM;
            return -1;
        }
        memcpy(optval, &rf.mark_val, sizeof rf.mark_val);
        *optlen = (socklen_t)sizeof rf.mark_val;
        return 0;
    }
    if (level == SOL_SOCKET && optname == SO_BINDTODEVICE) {
        rf_op(OPS_BINDDEV_GET);
        if (rf.fail_binddev) {
            errno = EPERM;
            return -1;
        }
        char *out = (char *)optval;
        size_t n = strlen(rf.binddev);
        if (n > 15u) { n = 15u; }
        if (n > 0) { memcpy(out, rf.binddev, n); }
        out[n] = '\0';
        *optlen = rf.binddev_len_override ? rf.binddev_len
                                          : (socklen_t)(n > 0 ? n + 1u : 0u);
        return 0;
    }
    if (level == IPPROTO_IP && optname == IP_TTL) {
        rf_op(OPS_TTL_GET);
        if (rf.fail_ttl || *optlen < (socklen_t)sizeof(int)) {
            errno = EINVAL;
            return -1;
        }
        int v = rf.ttl_val;
        memcpy(optval, &v, sizeof v);
        *optlen = (socklen_t)rf.ttl_len;
        return 0;
    }
    if (level == IPPROTO_TCP && optname == TCP_INFO) {
        rf_op(OPS_TCPINFO);
        if (rf.fail_tcpinfo) {
            errno = ENOPROTOOPT;
            return -1;
        }
        int rlen = rf.tcpinfo_len;
        if (rlen < 0) { rlen = 0; }
        if (rlen > 64) { rlen = 64; }
        if (*optlen < (socklen_t)rlen) { rlen = (int)*optlen; }
        if (rlen < 0) { rlen = 0; }
        uint8_t *bytes = (uint8_t *)optval;
        memset(bytes, 0, (size_t)rlen);
        if (rlen >= 6) { bytes[5] = rf.tcpinfo_options; }
        if (rlen >= 64) { memcpy(bytes + 60, &rf.tcpinfo_pmtu, sizeof rf.tcpinfo_pmtu); }
        *optlen = (socklen_t)rlen;
        return 0;
    }
    if (level == IPPROTO_TCP && optname == TCP_TIMESTAMP) {
        rf_op(OPS_TS_GET);
        if (rf.fail_ts || *optlen < (socklen_t)sizeof(int)) {
            errno = EINVAL;
            return -1;
        }
        int v = rf.ts_val;
        memcpy(optval, &v, sizeof v);
        *optlen = (socklen_t)rf.ts_len;
        return 0;
    }
    if (level == IPPROTO_TCP && optname == TCP_QUEUE_SEQ) {
        rf.seq_get_calls++;
        rf_op(OPS_QUEUE_SEQ);
        if ((rf.seq_get_fail_at != 0 && rf.seq_get_calls == rf.seq_get_fail_at) ||
            *optlen < (socklen_t)sizeof(uint32_t)) {
            errno = EINVAL;
            return -1;
        }
        uint32_t seq = rf.seq_get_calls == 1 ? rf.snd_nxt : rf.rcv_nxt;
        memcpy(optval, &seq, sizeof seq);
        *optlen = (socklen_t)sizeof seq;
        return 0;
    }
    errno = ENOPROTOOPT;
    return -1;
}

static int rf_getsockname(int fd, struct sockaddr *addr, socklen_t *len) {
    rf_op(OPS_GETSOCKNAME);
    if (rf.fail_getsockname || addr == NULL || len == NULL) {
        errno = EBADF;
        return -1;
    }
    (void)fd;
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = rf.local_family;
    memcpy(&a.sin_addr.s_addr, rf.local_ip, 4);
    a.sin_port = htons(rf.local_port);
    socklen_t n = *len < (socklen_t)sizeof a ? *len : (socklen_t)sizeof a;
    memcpy(addr, &a, n);
    *len = rf.short_local_len ? (socklen_t)(sizeof a - 4u) : (socklen_t)sizeof a;
    return 0;
}

static int rf_getpeername(int fd, struct sockaddr *addr, socklen_t *len) {
    rf_op(OPS_GETPEERNAME);
    if (rf.fail_getpeername || addr == NULL || len == NULL) {
        errno = ENOTCONN;
        return -1;
    }
    (void)fd;
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = rf.peer_family;
    memcpy(&a.sin_addr.s_addr, rf.peer_ip, 4);
    a.sin_port = htons(rf.peer_port);
    socklen_t n = *len < (socklen_t)sizeof a ? *len : (socklen_t)sizeof a;
    memcpy(addr, &a, n);
    *len = rf.short_peer_len ? (socklen_t)(sizeof a - 4u) : (socklen_t)sizeof a;
    return 0;
}

static ssize_t rf_write(int fd, const void *buf, size_t len) {
    rf.write_calls++;
    rf.last_write_len = len;
    const uint8_t *b = (const uint8_t *)buf;
    rf.last_write_first = (b != NULL && len > 0) ? b[0] : 0;
    if (b != NULL && len > 0) {
        size_t n = len < sizeof rf.last_write ? len : sizeof rf.last_write;
        memcpy(rf.last_write, b, n);
    }
    rf_op(OPS_WRITE);
    switch (rf.write_mode) {
    case 1: return len > 0 ? (ssize_t)(len - 1u) : 0;
    case 2: return 0;
    case 3:
        errno = EIO;
        return -1;
    case 4:
        errno = ENOSPC;
        return -1;
    default:
        (void)fd;
        return (ssize_t)len;
    }
}

static ssize_t rf_recv(int fd, void *buf, size_t len, int flags) {
    (void)buf;
    (void)len;
    (void)fd;
    rf.recv_calls++;
    rf.recv_flags = flags;
    rf_op(OPS_RECV_PEEK);
    if (rf.recv_rc < 0) {
        errno = rf.recv_errno != 0 ? rf.recv_errno : EAGAIN;
        return -1;
    }
    return rf.recv_rc;
}

static ssize_t rf_sendto(int fd, const void *buf, size_t len, int flags,
                         const struct sockaddr *addr, socklen_t addrlen) {
    rf.send_calls++;
    rf_op(OPS_SENDTO);
    ev_add(EV_RAW_SENDTO, fd, len);
    if (flags != MSG_DONTWAIT) { rf.send_flags_bad++; }
    if (addr == NULL || addrlen != (socklen_t)sizeof(struct sockaddr_in)) {
        rf.send_addr_bad++;
    } else {
        const struct sockaddr_in *dst = (const struct sockaddr_in *)addr;
        if (dst->sin_family != AF_INET) { rf.send_addr_bad++; }
        memcpy(rf.last_dst_ip, &dst->sin_addr.s_addr, 4);
        rf.last_dst_port = ntohs(dst->sin_port);
        rf.last_dst_family = dst->sin_family;
    }
    if (len <= sizeof rf.last_attempt && buf != NULL) {
        memcpy(rf.last_attempt, buf, len);
        rf.last_attempt_len = len;
    }
    int kind = RF_OK;
    int err = 0;
    if (rf.send_action_idx < rf.send_action_count) {
        kind = rf.send_script[rf.send_action_idx].kind;
        err = rf.send_script[rf.send_action_idx].err;
        rf.send_action_idx++;
    }
    (void)fd;
    switch (kind) {
    case RF_EAGAIN:
        errno = EAGAIN;
        return -1;
    case RF_ENOBUFS:
        errno = ENOBUFS;
        return -1;
    case RF_EINTR:
        errno = EINTR;
        return -1;
    case RF_SHORT:
        return len > 0 ? (ssize_t)(len - 1u) : 0;
    case RF_ERR:
        errno = err != 0 ? err : EPERM;
        return -1;
    case RF_OK:
    default:
        if (rf.frame_count < FRAME_CAP && len <= D2_RAW_FRAME_MAX && buf != NULL) {
            memcpy(rf.frames + (size_t)rf.frame_count * D2_RAW_FRAME_MAX, buf, len);
            rf.frame_len[rf.frame_count] = (uint16_t)len;
            rf.frame_count++;
        } else {
            rf.frames_overflow = true;
        }
        return (ssize_t)len;
    }
}

static int rf_rng(void *ud, uint8_t *out, size_t len) {
    (void)ud;
    rf.rng_calls++;
    if (rf.rng_fail) { return -1; }
    for (size_t i = 0; i < len; i++) {
        out[i] = (uint8_t)(rf.rng_seed + (uint8_t)(i * 7u));
    }
    return 0;
}

static const d2_raw_ops_t g_raw_ops = {
    .socket = rf_socket,
    .close = rf_close,
    .setsockopt = rf_setsockopt,
    .getsockopt = rf_getsockopt,
    .getsockname = rf_getsockname,
    .getpeername = rf_getpeername,
    .sendto = rf_sendto,
    .recv = rf_recv,
    .write = rf_write,
};

/* ------------------------------------------------------------------------- */
/* Engine test helpers                                                       */
/* ------------------------------------------------------------------------- */

_Alignas(max_align_t) static uint8_t g_arena[D2_POOL_BYTES];
static d2_pool_t g_pool;
static d2_lease_ledger_t g_ledger;
static d2_attempt_t g_att;
static d2_test_ir_t g_spec;

static void pool_reset(uint8_t *arena, size_t bytes) {
    check("pool init", D2_OK, d2_pool_init(&g_pool, arena, bytes));
}

static void reset_base(uint8_t *arena, size_t bytes) {
    fio_reset();
    rf_reset();
    g_ev_count = 0;
    d2_lease_ledger_init(&g_ledger);
    pool_reset(arena, bytes);
}

static void reset_all(void) {
    reset_base(g_arena, sizeof g_arena);
}

static int open_att_cfg(const firc_d2_ir_t *ir, uint16_t dport, bool ipv6,
                        const d2_raw_ops_t *rops, d2_lease_ledger_t *ledger,
                        d2_raw_rng_fn rng) {
    d2_attempt_cfg_t cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.fd = FAKE_FD;
    cfg.io = &g_fio_ops;
    cfg.pool = &g_pool;
    cfg.ir = ir;
    cfg.dport = dport;
    cfg.ipv6 = ipv6;
    cfg.raw_ops = rops;
    cfg.raw_ledger = ledger;
    cfg.rng = rng;
    return d2_attempt_open(&g_att, &cfg);
}

static int open_att(const firc_d2_ir_t *ir, uint16_t dport, bool ipv6) {
    return open_att_cfg(ir, dport, ipv6, &g_raw_ops, &g_ledger, rf_rng);
}

static void check_pool_empty(const char *what) {
    d2_pool_stats_t st;
    int got = d2_pool_get_stats(&g_pool, &st);
    check_ok(what, got && st.used_bytes == 0 && st.live_blocks == 0 &&
                       st.release_rejects == 0);
}

static void check_ledger_clean(const char *what) {
    check_ok(what, g_ledger.bytes_used == 0 && g_ledger.leases_used == 0 &&
                       g_ledger.fds_used == 0 && g_ledger.lease_release_rejects == 0 &&
                       g_ledger.fd_release_rejects == 0);
}

static void check_clean_pristine(const char *what, const uint8_t *orig, size_t orig_len) {
    char label[128];
    snprintf(label, sizeof label, "%s: clean result", what);
    check(label, D2_RESULT_LOCAL_ERROR_CLEAN, d2_attempt_peek_result(&g_att));
    snprintf(label, sizeof label, "%s: fd pristine", what);
    check(label, FAKE_FD, d2_attempt_fd(&g_att));
    size_t olen = 0;
    const uint8_t *ob = d2_attempt_owned_bytes(&g_att, &olen);
    snprintf(label, sizeof label, "%s: owned original bytes", what);
    check_ok(label, ob != NULL && olen == orig_len && memcmp(ob, orig, orig_len) == 0);
    snprintf(label, sizeof label, "%s: no socket send", what);
    check(label, 0, fio.send_calls);
    snprintf(label, sizeof label, "%s: no io close/linger/shutdown", what);
    check_ok(label, fio.close_calls == 0 && fio.linger_set == 0 && fio.shutdown_calls == 0);
    snprintf(label, sizeof label, "%s: no raw socket/tcp close", what);
    check_ok(label, rf.socket_calls == 0 && rf.tcp_close_calls == 0 &&
                       rf.raw_close_calls == 0);
    snprintf(label, sizeof label, "%s: ledger clean", what);
    check_ok(label, g_ledger.bytes_used == 0 && g_ledger.leases_used == 0 &&
                       g_ledger.fds_used == 0);
    snprintf(label, sizeof label, "%s: release owned", what);
    check_ok(label, d2_attempt_owned_bytes_release(&g_att));
    d2_pool_stats_t st;
    (void)d2_pool_get_stats(&g_pool, &st);
    snprintf(label, sizeof label, "%s: pool released", what);
    check_ok(label, st.used_bytes == 0 && st.live_blocks == 0);
    snprintf(label, sizeof label, "%s: close ok", what);
    check(label, D2_OK, d2_attempt_close(&g_att, 9999));
}

static int drive_terminal(uint64_t *now, int max_calls, int *zero_calls) {
    int zeros = 0;
    for (int i = 0; i < max_calls; i++) {
        if (d2_attempt_peek_result(&g_att) != D2_RESULT_NONE) {
            if (zero_calls != NULL) { *zero_calls = zeros; }
            return i;
        }
        int next = -2;
        int rc = d2_attempt_due(&g_att, *now, &next);
        if (rc != D2_OK) { return -1; }
        if (d2_attempt_peek_result(&g_att) != D2_RESULT_NONE) {
            if (zero_calls != NULL) { *zero_calls = zeros; }
            return i + 1;
        }
        if (next > 0) {
            *now += (uint64_t)next;
        } else if (next == 0) {
            zeros++;
        } else {
            return -1;
        }
    }
    if (zero_calls != NULL) { *zero_calls = zeros; }
    return -1;
}

/* IR builders */
static firc_d2_ir_t *make_flow_split_ir(uint32_t mask, uint16_t pfirst, uint16_t plast,
                                        int32_t pos, uint16_t delay) {
    d2_tir_reset(&g_spec);
    d2_test_profile_t *p = d2_tir_add_profile(&g_spec, mask);
    if (p == NULL) { return NULL; }
    if (pfirst != 0 || plast != 0) { d2_tir_add_port(p, pfirst, plast); }
    d2_test_stage_t *st = d2_tir_add_stage(p, FIRC_D2_OP_SPLIT);
    if (st == NULL) { return NULL; }
    st->st.delay_ms = delay;
    d2_tir_add_pos(st, FIRC_D2_POS_NUM, pos);
    return d2_tir_build(&g_spec, NULL);
}

static firc_d2_ir_t *make_multi_ir_full(uint8_t op, uint32_t mask, uint16_t pfirst,
                                        uint16_t plast, const int32_t *vals, size_t npos,
                                        uint8_t flags, uint8_t repeats, uint16_t delay,
                                        uint16_t seqovl, int32_t tcp_seq, int32_t tcp_ts) {
    d2_tir_reset(&g_spec);
    d2_test_profile_t *p = d2_tir_add_profile(&g_spec, mask);
    if (p == NULL) { return NULL; }
    if (pfirst != 0 || plast != 0) { d2_tir_add_port(p, pfirst, plast); }
    d2_test_stage_t *st = d2_tir_add_stage(p, op);
    if (st == NULL) { return NULL; }
    st->st.flags = flags;
    st->st.repeats = repeats != 0 ? repeats : 1;
    st->st.delay_ms = delay;
    st->st.seqovl = seqovl;
    st->st.tcp_seq = tcp_seq;
    st->st.tcp_ts = tcp_ts;
    for (size_t i = 0; i < npos; i++) { d2_tir_add_pos(st, FIRC_D2_POS_NUM, vals[i]); }
    return d2_tir_build(&g_spec, NULL);
}

static firc_d2_ir_t *make_multi_ir(uint8_t op, const int32_t *vals, size_t npos,
                                   uint8_t flags, uint8_t repeats, uint16_t delay) {
    return make_multi_ir_full(op, FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO, 0, 0, vals, npos, flags,
                              repeats, delay, 0, 0, 0);
}

static firc_d2_ir_t *make_mixed_ir(void) {
    d2_tir_reset(&g_spec);
    d2_test_profile_t *p0 = d2_tir_add_profile(&g_spec, FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO);
    if (p0 == NULL) { return NULL; }
    d2_tir_add_port(p0, 443, 443);
    d2_test_stage_t *s = d2_tir_add_stage(p0, FIRC_D2_OP_SPLIT);
    if (s == NULL) { return NULL; }
    d2_tir_add_pos(s, FIRC_D2_POS_NUM, 10);
    d2_test_profile_t *p1 = d2_tir_add_profile(&g_spec, FIRC_D2_PAYLOAD_ALL);
    if (p1 == NULL) { return NULL; }
    d2_tir_add_port(p1, 8443, 8443);
    d2_test_stage_t *m = d2_tir_add_stage(p1, FIRC_D2_OP_MULTISPLIT);
    if (m == NULL) { return NULL; }
    d2_tir_add_pos(m, FIRC_D2_POS_NUM, 20);
    return d2_tir_build(&g_spec, NULL);
}

/* Frames helpers */
static const uint8_t *frame_at(int idx) {
    if (idx < 0 || idx >= rf.frame_count || idx >= FRAME_CAP) { return NULL; }
    return rf.frames + (size_t)idx * D2_RAW_FRAME_MAX;
}

static uint32_t be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static uint16_t be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static void check_applied_and_clean(const char *what) {
    char label[128];
    snprintf(label, sizeof label, "%s: applied result", what);
    check(label, D2_RESULT_APPLIED, d2_attempt_peek_result(&g_att));
    snprintf(label, sizeof label, "%s: relay phase", what);
    check(label, D2_PHASE_RELAY, d2_attempt_phase(&g_att));
    snprintf(label, sizeof label, "%s: fd returned open", what);
    check(label, FAKE_FD, d2_attempt_fd(&g_att));
    snprintf(label, sizeof label, "%s: engine did not close fd", what);
    check(label, 0, fio.close_calls);
    snprintf(label, sizeof label, "%s: no raw lease held", what);
    check_ok(label, !d2_attempt_raw_lease_active(&g_att));
    snprintf(label, sizeof label, "%s: pool plan/data released", what);
    check_ok(label, g_att.plan_q.used_bytes == 0 && g_att.data_q.used_bytes == 0);
    check_pool_empty(what);
    check_ledger_clean(what);
}

/* ------------------------------------------------------------------------- */
/* Tests                                                                     */
/* ------------------------------------------------------------------------- */

static void test_flow_and_ipv6(void) {
    /* Flow-only IPv4 still works and never calls raw ops. */
    reset_all();
    firc_d2_ir_t *ir = make_flow_split_ir(FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO, 0, 0, 10, 0);
    check_ok("flow ir", ir != NULL);
    if (ir == NULL) { return; }
    check("flow open", D2_OK, open_att(ir, 443, false));
    check("flow send", D2_SEND_OK, d2_attempt_send(&g_att, HELLO_WWW, sizeof HELLO_WWW, 100));
    check("flow ready", D2_PHASE_READY_TO_COMMIT, d2_attempt_phase(&g_att));
    int next = -1;
    check("flow due", D2_OK, d2_attempt_due(&g_att, 100, &next));
    check("flow applied", D2_RESULT_APPLIED, d2_attempt_peek_result(&g_att));
    check("flow bytes sent", sizeof HELLO_WWW, (long)fio.sent_len);
    check_mem("flow exact bytes", HELLO_WWW, fio.sent, sizeof HELLO_WWW);
    check_ok("flow raw ops untouched",
             rf.op_count == 0 && rf.socket_calls == 0 && rf.send_calls == 0 &&
                 rf.recv_calls == 0 && rf.socket_calls == 0);
    check_applied_and_clean("flow");
    check("flow close", D2_OK, d2_attempt_close(&g_att, 101));
    free(ir);

    /* Flow-only IPv6 executes the flow path too (no raw). */
    reset_all();
    ir = make_flow_split_ir(FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO, 0, 0, 10, 0);
    check_ok("flow6 ir", ir != NULL);
    if (ir == NULL) { return; }
    check("flow6 open", D2_OK, open_att(ir, 443, true));
    check("flow6 send", D2_SEND_OK, d2_attempt_send(&g_att, HELLO_WWW, sizeof HELLO_WWW, 100));
    check("flow6 due", D2_OK, d2_attempt_due(&g_att, 100, &next));
    check("flow6 applied", D2_RESULT_APPLIED, d2_attempt_peek_result(&g_att));
    check("flow6 bytes sent", sizeof HELLO_WWW, (long)fio.sent_len);
    check_mem("flow6 exact bytes", HELLO_WWW, fio.sent, sizeof HELLO_WWW);
    check_ok("flow6 raw ops untouched", rf.op_count == 0 && rf.socket_calls == 0);
    check("flow6 close", D2_OK, d2_attempt_close(&g_att, 101));
    free(ir);

    /* Raw-required on IPv6: clean NOT_APPLICABLE before attrs/peer/socket. */
    reset_all();
    ir = make_multi_ir(FIRC_D2_OP_MULTISPLIT, (const int32_t[]){20}, 1, 0, 1, 0);
    check_ok("raw6 ir", ir != NULL);
    if (ir == NULL) { return; }
    check("raw6 open", D2_OK, open_att(ir, 443, true));
    size_t inlen = sizeof HELLO_WWW + SUFFIX18_LEN;
    uint8_t input[128];
    memcpy(input, HELLO_WWW, sizeof HELLO_WWW);
    memcpy(input + sizeof HELLO_WWW, SUFFIX_STR, SUFFIX18_LEN);
    check("raw6 send fatal", D2_SEND_FATAL,
          d2_attempt_send(&g_att, input, inlen, 100));
    check("raw6 result NA", D2_RESULT_NOT_APPLICABLE, d2_attempt_peek_result(&g_att));
    check("raw6 fd pristine", FAKE_FD, d2_attempt_fd(&g_att));
    check_ok("raw6 no attrs/peer/socket/lease",
             rf.op_count == 0 && rf.recv_calls == 0 && rf.socket_calls == 0 &&
                 rf.send_calls == 0 && g_ledger.lease_acquires == 0 &&
                 g_ledger.fd_acquires == 0 && fio.send_calls == 0 && fio.close_calls == 0);
    size_t olen = 0;
    const uint8_t *ob = d2_attempt_owned_bytes(&g_att, &olen);
    check_ok("raw6 owned original bytes pristine",
             ob != NULL && olen == inlen && memcmp(ob, input, inlen) == 0);
    check_ok("raw6 release owned", d2_attempt_owned_bytes_release(&g_att));
    check_pool_empty("raw6 pool empty");
    check("raw6 close", D2_OK, d2_attempt_close(&g_att, 101));
    free(ir);

    /* Mixed IR on IPv6: whole-IR raw requirement -> clean passthrough. */
    reset_all();
    firc_d2_ir_t *mixed = make_mixed_ir();
    check_ok("mixed6 ir", mixed != NULL);
    if (mixed != NULL) {
        check_ok("mixed requirements raw", (firc_d2_requirements(mixed) & FIRC_D2_REQ_RAW_MASK) != 0);
        check("mixed6 open", D2_OK, open_att(mixed, 443, true));
        check("mixed6 send fatal", D2_SEND_FATAL,
              d2_attempt_send(&g_att, HELLO_WWW, sizeof HELLO_WWW, 100));
        check("mixed6 result NA", D2_RESULT_NOT_APPLICABLE, d2_attempt_peek_result(&g_att));
        check_ok("mixed6 no raw ops", rf.op_count == 0 && rf.socket_calls == 0 &&
                                          g_ledger.lease_acquires == 0);
        size_t mlen = 0;
        const uint8_t *mb = d2_attempt_owned_bytes(&g_att, &mlen);
        check_ok("mixed6 bytes pristine",
                 mb != NULL && mlen == sizeof HELLO_WWW &&
                     memcmp(mb, HELLO_WWW, sizeof HELLO_WWW) == 0);
        check_ok("mixed6 release", d2_attempt_owned_bytes_release(&g_att));
        check_pool_empty("mixed6 pool");
        check("mixed6 close", D2_OK, d2_attempt_close(&g_att, 101));
        free(mixed);
    }
}

static void test_mixed_profiles_execution(void) {
    reset_all();
    firc_d2_ir_t *mixed = make_mixed_ir();
    check_ok("mixed ir", mixed != NULL);
    if (mixed == NULL) { return; }

    /* 443 + TLS selects the flow-only profile: flow plan executes, raw untouched. */
    check("mixed flow open", D2_OK, open_att(mixed, 443, false));
    check("mixed flow send", D2_SEND_OK,
          d2_attempt_send(&g_att, HELLO_WWW, sizeof HELLO_WWW, 100));
    check("mixed flow ready", D2_PHASE_READY_TO_COMMIT, d2_attempt_phase(&g_att));
    check_ok("mixed flow raw ops untouched before commit",
             rf.op_count == 0 && rf.socket_calls == 0 && rf.recv_calls == 0);
    int next = -1;
    check("mixed flow due", D2_OK, d2_attempt_due(&g_att, 100, &next));
    check("mixed flow applied", D2_RESULT_APPLIED, d2_attempt_peek_result(&g_att));
    check("mixed flow bytes", sizeof HELLO_WWW, (long)fio.sent_len);
    check_mem("mixed flow exact", HELLO_WWW, fio.sent, sizeof HELLO_WWW);
    check_ok("mixed flow never raw", rf.op_count == 0 && rf.socket_calls == 0 &&
                                         g_ledger.lease_acquires == 0);
    check_applied_and_clean("mixed flow");
    check("mixed flow close", D2_OK, d2_attempt_close(&g_att, 101));

    /* 8443 selects the raw profile: raw path executes. */
    reset_all();
    check("mixed raw open", D2_OK, open_att(mixed, 8443, false));
    check("mixed raw send", D2_SEND_OK,
          d2_attempt_send(&g_att, HELLO_WWW, sizeof HELLO_WWW, 100));
    check("mixed raw ready", D2_PHASE_READY_TO_COMMIT, d2_attempt_phase(&g_att));
    check_ok("mixed raw attrs/plan/peer done",
             rf.op_count > 0 && rf.recv_calls == 1 && rf.socket_calls == 0);
    check("mixed raw due", D2_OK, d2_attempt_due(&g_att, 100, &next));
    check("mixed raw applied", D2_RESULT_APPLIED, d2_attempt_peek_result(&g_att));
    check_ok("mixed raw frames sent", rf.frame_count >= 1 && rf.send_calls >= 1);
    check("mixed raw no normal socket send", 0, fio.send_calls);
    check("mixed raw socket closed", 1, rf.raw_close_calls);
    check_applied_and_clean("mixed raw");
    check("mixed raw close", D2_OK, d2_attempt_close(&g_att, 101));

    /* No matching profile: clean NOT_APPLICABLE before any raw op. */
    reset_all();
    check("mixed none open", D2_OK, open_att(mixed, 9999, false));
    check("mixed none send fatal", D2_SEND_FATAL,
          d2_attempt_send(&g_att, HELLO_WWW, sizeof HELLO_WWW, 100));
    check("mixed none NA", D2_RESULT_NOT_APPLICABLE, d2_attempt_peek_result(&g_att));
    check_ok("mixed none no raw ops", rf.op_count == 0 && rf.socket_calls == 0 &&
                                          rf.recv_calls == 0 && g_ledger.lease_acquires == 0);
    size_t olen = 0;
    const uint8_t *ob = d2_attempt_owned_bytes(&g_att, &olen);
    check_ok("mixed none pristine bytes",
             ob != NULL && olen == sizeof HELLO_WWW &&
                 memcmp(ob, HELLO_WWW, sizeof HELLO_WWW) == 0);
    check_ok("mixed none release", d2_attempt_owned_bytes_release(&g_att));
    check_pool_empty("mixed none pool");
    check("mixed none close", D2_OK, d2_attempt_close(&g_att, 101));
    free(mixed);
}


static void check_open_fail_clean(const char *what, const uint8_t *orig, size_t orig_len) {
    char label[128];
    snprintf(label, sizeof label, "%s: result clean", what);
    check(label, D2_RESULT_LOCAL_ERROR_CLEAN, d2_attempt_peek_result(&g_att));
    snprintf(label, sizeof label, "%s: fd pristine", what);
    check(label, FAKE_FD, d2_attempt_fd(&g_att));
    size_t olen = 0;
    const uint8_t *ob = d2_attempt_owned_bytes(&g_att, &olen);
    snprintf(label, sizeof label, "%s: owned original", what);
    check_ok(label, ob != NULL && olen == orig_len && memcmp(ob, orig, orig_len) == 0);
    snprintf(label, sizeof label, "%s: no tcp mutation", what);
    check_ok(label, fio.send_calls == 0 && fio.close_calls == 0 && fio.linger_set == 0 &&
                       fio.shutdown_calls == 0 && rf.tcp_close_calls == 0 &&
                       rf.write_calls == 0 && rf.send_calls == 0 && rf.linger_calls == 0);
    snprintf(label, sizeof label, "%s: ledger clean", what);
    check_ok(label, g_ledger.bytes_used == 0 && g_ledger.leases_used == 0 &&
                       g_ledger.fds_used == 0);
    snprintf(label, sizeof label, "%s: release owned", what);
    check_ok(label, d2_attempt_owned_bytes_release(&g_att));
    d2_pool_stats_t st;
    (void)d2_pool_get_stats(&g_pool, &st);
    snprintf(label, sizeof label, "%s: pool empty", what);
    check_ok(label, st.used_bytes == 0 && st.live_blocks == 0);
    snprintf(label, sizeof label, "%s: close", what);
    check(label, D2_OK, d2_attempt_close(&g_att, 5000));
}

static void test_attrs_order_and_failures(void) {
    const int32_t pos10[] = {10};
    reset_all();
    firc_d2_ir_t *ir = make_multi_ir(FIRC_D2_OP_MULTISPLIT, pos10, 1, 0, 1, 0);
    check_ok("attrs ir", ir != NULL);
    if (ir == NULL) { return; }
    check("attrs open", D2_OK, open_att(ir, 443, false));
    check("attrs send", D2_SEND_OK, d2_attempt_send(&g_att, HELLO_WWW, sizeof HELLO_WWW, 100));
    check("attrs ready", D2_PHASE_READY_TO_COMMIT, d2_attempt_phase(&g_att));
    static const int want_order[7] = {
        OPS_GETSOCKNAME, OPS_GETPEERNAME, OPS_MARK_GET, OPS_BINDDEV_GET,
        OPS_TTL_GET, OPS_TCPINFO, OPS_RECV_PEEK
    };
    bool order_ok = rf.op_count == 7;
    for (int i = 0; order_ok && i < 7; i++) {
        if (rf.op[i] != want_order[i]) { order_ok = false; }
    }
    check_ok("attrs exact read order then peer check", order_ok);
    check_ok("attrs no raw socket before commit",
             rf.socket_calls == 0 && g_ledger.lease_acquires == 0 && g_ledger.fd_acquires == 0);
    check("attrs finish precommit", D2_OK, d2_attempt_finish(&g_att, 100));
    check("attrs finish NA", D2_RESULT_NOT_APPLICABLE, d2_attempt_peek_result(&g_att));
    size_t olen = 0;
    const uint8_t *ob = d2_attempt_owned_bytes(&g_att, &olen);
    check_ok("attrs finish original bytes",
             ob != NULL && olen == sizeof HELLO_WWW &&
                 memcmp(ob, HELLO_WWW, sizeof HELLO_WWW) == 0);
    check_ok("attrs finish release", d2_attempt_owned_bytes_release(&g_att));
    check_pool_empty("attrs finish pool");
    check("attrs finish close", D2_OK, d2_attempt_close(&g_att, 101));

    /* Timestamps negotiated -> TCP_TIMESTAMP read is appended in order. */
    reset_all();
    rf.tcpinfo_options = (uint8_t)TCPI_OPT_TIMESTAMPS;
    rf.ts_val = 0x00abcdef;
    check("attrs-ts open", D2_OK, open_att(ir, 443, false));
    check("attrs-ts send", D2_SEND_OK,
          d2_attempt_send(&g_att, HELLO_WWW, sizeof HELLO_WWW, 100));
    static const int want_ts_order[8] = {
        OPS_GETSOCKNAME, OPS_GETPEERNAME, OPS_MARK_GET, OPS_BINDDEV_GET,
        OPS_TTL_GET, OPS_TCPINFO, OPS_TS_GET, OPS_RECV_PEEK
    };
    order_ok = rf.op_count == 8;
    for (int i = 0; order_ok && i < 8; i++) {
        if (rf.op[i] != want_ts_order[i]) { order_ok = false; }
    }
    check_ok("attrs-ts exact read order", order_ok);
    check("attrs-ts finish", D2_OK, d2_attempt_finish(&g_att, 100));
    check_ok("attrs-ts release", d2_attempt_owned_bytes_release(&g_att));
    check("attrs-ts close", D2_OK, d2_attempt_close(&g_att, 101));

    /* Every attribute failure is a clean pre-commit refusal with no socket/lease. */
    for (int c = 0; c < 21; c++) {
        reset_all();
        switch (c) {
        case 0: rf.fail_getsockname = true; break;
        case 1: rf.fail_getpeername = true; break;
        case 2: rf.local_family = AF_INET6; break;
        case 3: rf.short_local_len = true; break;
        case 4: rf.peer_family = AF_INET6; break;
        case 5: rf.short_peer_len = true; break;
        case 6: rf.local_port = 0; break;
        case 7: rf.peer_port = 0; break;
        case 8: rf.fail_mark = true; break;
        case 9: rf.fail_binddev = true; break;
        case 10: rf.binddev_len_override = true; rf.binddev_len = 20; break;
        case 11: rf.fail_ttl = true; break;
        case 12: rf.ttl_val = 0; break;
        case 13: rf.ttl_val = 256; break;
        case 14: rf.ttl_len = 2; break;
        case 15: rf.fail_tcpinfo = true; break;
        case 16: rf.tcpinfo_len = 5; break;
        case 17: rf.tcpinfo_options = (uint8_t)TCPI_OPT_TIMESTAMPS; rf.fail_ts = true; break;
        case 18: rf.tcpinfo_options = (uint8_t)TCPI_OPT_TIMESTAMPS; rf.ts_len = 2; break;
        case 19: rf.sndbuf_current = 16384; rf.mark_val = 0; rf.fail_ttl = true; break;
        default: rf.tcpinfo_len = 0; break;
        }
        char label[64];
        snprintf(label, sizeof label, "attr-fail[%d]", c);
        check(label, D2_OK, open_att(ir, 443, false));
        enum d2_send_result sr =
            d2_attempt_send(&g_att, HELLO_WWW, sizeof HELLO_WWW, 100);
        check_ok(label, sr == D2_SEND_FATAL && d2_attempt_peek_result(&g_att) ==
                                                    D2_RESULT_LOCAL_ERROR_CLEAN);
        check(label, 0, rf.recv_calls);
        check_clean_pristine(label, HELLO_WWW, sizeof HELLO_WWW);
    }
    free(ir);
}

static firc_d2_ir_t *make_same_profile_mixed_ir(void) {
    d2_tir_reset(&g_spec);
    d2_test_profile_t *p = d2_tir_add_profile(&g_spec, FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO);
    if (p == NULL) { return NULL; }
    d2_test_stage_t *t = d2_tir_add_stage(p, FIRC_D2_OP_TLSREC);
    if (t == NULL) { return NULL; }
    d2_tir_add_pos(t, FIRC_D2_POS_NUM, 10);
    d2_test_stage_t *m = d2_tir_add_stage(p, FIRC_D2_OP_MULTISPLIT);
    if (m == NULL) { return NULL; }
    d2_tir_add_pos(m, FIRC_D2_POS_NUM, 20);
    return d2_tir_build(&g_spec, NULL);
}

static void test_plan_statuses_and_peer(void) {
    const int32_t pos10[] = {10};
    const int32_t pos1[] = {1};

    /* NODROP-only raw chain: ir_check NON_CONSUMING -> clean before attrs. */
    reset_all();
    firc_d2_ir_t *ir = make_multi_ir(FIRC_D2_OP_MULTISPLIT, pos10, 1,
                                     FIRC_D2_STAGE_FLAG_NODROP, 1, 0);
    check_ok("nodrop ir", ir != NULL);
    if (ir != NULL) {
        check("nodrop open", D2_OK, open_att(ir, 443, false));
        check("nodrop send fatal", D2_SEND_FATAL,
              d2_attempt_send(&g_att, HELLO_WWW, sizeof HELLO_WWW, 100));
        check("nodrop no raw ops", 0, rf.op_count);
        check_clean_pristine("nodrop", HELLO_WWW, sizeof HELLO_WWW);
        free(ir);
    }

    /* Same-profile tlsrec + multisplit: ir_check UNSUPPORTED -> clean before attrs. */
    reset_all();
    ir = make_same_profile_mixed_ir();
    check_ok("same-profile ir", ir != NULL);
    if (ir != NULL) {
        check("same-profile open", D2_OK, open_att(ir, 443, false));
        check("same-profile send fatal", D2_SEND_FATAL,
              d2_attempt_send(&g_att, HELLO_WWW, sizeof HELLO_WWW, 100));
        check("same-profile no raw ops", 0, rf.op_count);
        check_clean_pristine("same-profile", HELLO_WWW, sizeof HELLO_WWW);
        free(ir);
    }

    /* Fake-only with missing asset: ir_check UNSUPPORTED -> clean before attrs. */
    reset_all();
    d2_tir_reset(&g_spec);
    d2_test_profile_t *fp = d2_tir_add_profile(&g_spec, FIRC_D2_PAYLOAD_ALL);
    d2_test_stage_t *fst = fp != NULL ? d2_tir_add_stage(fp, FIRC_D2_OP_FAKE) : NULL;
    if (fst != NULL) { fst->st.blob_asset = 0; }
    ir = d2_tir_build(&g_spec, NULL);
    check_ok("fake-ir", ir != NULL);
    if (ir != NULL) {
        check("fake open", D2_OK, open_att(ir, 443, false));
        check("fake send fatal", D2_SEND_FATAL,
              d2_attempt_send(&g_att, HELLO_WWW, sizeof HELLO_WWW, 100));
        check("fake no raw ops", 0, rf.op_count);
        check_clean_pristine("fake-invalid", HELLO_WWW, sizeof HELLO_WWW);
        free(ir);
    }

    /* NO_TS: tcp_ts != 0 without negotiated timestamps -> clean NOT_APPLICABLE. */
    reset_all();
    ir = make_multi_ir_full(FIRC_D2_OP_MULTISPLIT, FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO, 0, 0,
                            pos10, 1, 0, 1, 0, 0, 0, 5);
    check_ok("no-ts ir", ir != NULL);
    if (ir != NULL) {
        check("no-ts open", D2_OK, open_att(ir, 443, false));
        check("no-ts send fatal", D2_SEND_FATAL,
              d2_attempt_send(&g_att, HELLO_WWW, sizeof HELLO_WWW, 100));
        check("no-ts NA", D2_RESULT_NOT_APPLICABLE, d2_attempt_peek_result(&g_att));
        check_ok("no-ts attrs read, plan failed before peer/socket",
                 rf.op_count == 6 && rf.recv_calls == 0 && rf.socket_calls == 0 &&
                     g_ledger.lease_acquires == 0);
        size_t olen = 0;
        const uint8_t *ob = d2_attempt_owned_bytes(&g_att, &olen);
        check_ok("no-ts original bytes",
                 ob != NULL && olen == sizeof HELLO_WWW &&
                     memcmp(ob, HELLO_WWW, sizeof HELLO_WWW) == 0);
        check_ok("no-ts release", d2_attempt_owned_bytes_release(&g_att));
        check_pool_empty("no-ts pool");
        check("no-ts close", D2_OK, d2_attempt_close(&g_att, 101));
        free(ir);
    }

    /* Zero effective cuts: raw plan builds zero frames -> NOT_APPLICABLE clean. */
    reset_all();
    const int32_t pos_zero[] = {0, 82};
    ir = make_multi_ir(FIRC_D2_OP_MULTISPLIT, pos_zero, 2, 0, 1, 0);
    check_ok("zero-cut ir", ir != NULL);
    if (ir != NULL) {
        check("zero-cut open", D2_OK, open_att(ir, 443, false));
        check("zero-cut send fatal", D2_SEND_FATAL,
              d2_attempt_send(&g_att, HELLO_WWW, sizeof HELLO_WWW, 100));
        check("zero-cut NA", D2_RESULT_NOT_APPLICABLE, d2_attempt_peek_result(&g_att));
        check_ok("zero-cut attrs read, no peer/socket",
                 rf.op_count == 6 && rf.recv_calls == 0 && rf.socket_calls == 0);
        check_ok("zero-cut release", d2_attempt_owned_bytes_release(&g_att));
        check_pool_empty("zero-cut pool");
        check("zero-cut close", D2_OK, d2_attempt_close(&g_att, 101));
        free(ir);
    }

    /* Invalid PMTU -> plan INVAL -> clean LOCAL_ERROR_CLEAN before peer/socket. */
    reset_all();
    rf.tcpinfo_pmtu = 50;
    ir = make_multi_ir(FIRC_D2_OP_MULTISPLIT, pos10, 1, 0, 1, 0);
    check_ok("bad-pmtu ir", ir != NULL);
    if (ir != NULL) {
        check("bad-pmtu open", D2_OK, open_att(ir, 443, false));
        check("bad-pmtu send fatal", D2_SEND_FATAL,
              d2_attempt_send(&g_att, HELLO_WWW, sizeof HELLO_WWW, 100));
        check("bad-pmtu recv 0", 0, rf.recv_calls);
        check_clean_pristine("bad-pmtu", HELLO_WWW, sizeof HELLO_WWW);
        free(ir);
    }

    /* Plan > 256 frames -> TOO_LARGE -> clean LOCAL_ERROR_CLEAN before peer/socket. */
    reset_all();
    rf.tcpinfo_pmtu = 73; /* chunk_max = 1 -> 82 frames * repeats 16 > 256 */
    ir = make_multi_ir(FIRC_D2_OP_MULTISPLIT, pos1, 1, 0, 16, 0);
    check_ok("too-large ir", ir != NULL);
    if (ir != NULL) {
        check("too-large open", D2_OK, open_att(ir, 443, false));
        check("too-large send fatal", D2_SEND_FATAL,
              d2_attempt_send(&g_att, HELLO_WWW, sizeof HELLO_WWW, 100));
        check("too-large recv 0", 0, rf.recv_calls);
        check_clean_pristine("too-large", HELLO_WWW, sizeof HELLO_WWW);
        free(ir);
    }

    /* Peer already sent data / closed: clean NOT_APPLICABLE passthrough. */
    for (int p = 0; p < 2; p++) {
        reset_all();
        rf.recv_rc = p == 0 ? 1 : 0;
        ir = make_multi_ir(FIRC_D2_OP_MULTISPLIT, pos10, 1, 0, 1, 0);
        check_ok("peer ir", ir != NULL);
        if (ir == NULL) { return; }
        char label[64];
        snprintf(label, sizeof label, "peer-%s", p == 0 ? "data" : "eof");
        check(label, D2_OK, open_att(ir, 443, false));
        check(label, D2_SEND_FATAL,
              d2_attempt_send(&g_att, HELLO_WWW, sizeof HELLO_WWW, 100));
        check(label, D2_RESULT_NOT_APPLICABLE, d2_attempt_peek_result(&g_att));
        check_ok(label, rf.recv_calls == 1 && rf.socket_calls == 0 &&
                           g_ledger.lease_acquires == 0 && g_ledger.fd_acquires == 0);
        size_t olen = 0;
        const uint8_t *ob = d2_attempt_owned_bytes(&g_att, &olen);
        check_ok(label, ob != NULL && olen == sizeof HELLO_WWW &&
                           memcmp(ob, HELLO_WWW, sizeof HELLO_WWW) == 0);
        check_ok(label, d2_attempt_owned_bytes_release(&g_att));
        check_pool_empty(label);
        check(label, D2_OK, d2_attempt_close(&g_att, 101));
        free(ir);
    }

    /* Peer check error: clean LOCAL_ERROR_CLEAN, no mutation. */
    reset_all();
    rf.recv_errno = ECONNRESET;
    ir = make_multi_ir(FIRC_D2_OP_MULTISPLIT, pos10, 1, 0, 1, 0);
    check_ok("peer-err ir", ir != NULL);
    if (ir != NULL) {
        check("peer-err open", D2_OK, open_att(ir, 443, false));
        check("peer-err send fatal", D2_SEND_FATAL,
              d2_attempt_send(&g_att, HELLO_WWW, sizeof HELLO_WWW, 100));
        check("peer-err recv 1", 1, rf.recv_calls);
        check_clean_pristine("peer-err", HELLO_WWW, sizeof HELLO_WWW);
        free(ir);
    }
}

static void test_pmtu_and_ts_plan_fields(void) {
    const int32_t pos10[] = {10};
    reset_all();
    rf.tcpinfo_pmtu = 100;
    firc_d2_ir_t *ir = make_multi_ir_full(FIRC_D2_OP_MULTISPLIT,
                                          FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO, 0, 0, pos10, 1,
                                          0, 1, 0, 0, -5, 7);
    check_ok("pmtu-ts ir", ir != NULL);
    if (ir == NULL) { return; }
    rf.tcpinfo_options = (uint8_t)TCPI_OPT_TIMESTAMPS;
    rf.ts_val = 0x00001000;
    check("pmtu-ts open", D2_OK, open_att(ir, 443, false));
    check("pmtu-ts send", D2_SEND_OK,
          d2_attempt_send(&g_att, HELLO_WWW, sizeof HELLO_WWW, 100));
    check("pmtu-ts ready", D2_PHASE_READY_TO_COMMIT, d2_attempt_phase(&g_att));
    uint32_t plan_frames = 0;
    check_ok("pmtu/ts_ok passed to raw plan",
             g_att.raw_plan != NULL && g_att.raw_plan->pmtu == 100 &&
                 g_att.raw_plan->chunk_max == 28 && g_att.raw_plan->frame_count > 3 &&
                 g_att.raw_plan->frame_count < 260);
    if (g_att.raw_plan != NULL) { plan_frames = g_att.raw_plan->frame_count; }
    int next = -1;
    check("pmtu-ts due", D2_OK, d2_attempt_due(&g_att, 2000, &next));
    check("pmtu-ts applied", D2_RESULT_APPLIED, d2_attempt_peek_result(&g_att));
    check_ok("pmtu-ts frames within pmtu",
             rf.frame_count == (int)g_att.raw_sender.frames_sent &&
                 rf.frame_count == (int)plan_frames && rf.frame_count > 3);
    bool len_ok = true;
    bool tuple_ok = true;
    uint32_t stream_off = 0;
    const uint8_t srcw[4] = {10, 0, 0, 1};
    const uint8_t dstw[4] = {10, 0, 0, 2};
    for (int i = 0; i < rf.frame_count; i++) {
        const uint8_t *f = frame_at(i);
        if (f == NULL) { len_ok = false; break; }
        uint16_t total = be16(f + 2);
        uint32_t pay = total > 52 ? (uint32_t)(total - 52u) : 0u;
        if (total != rf.frame_len[i] || total > 100) { len_ok = false; }
        if (pay > 28 || pay == 0) { len_ok = false; }
        if (be32(f + 24) != (uint32_t)(0x11223344u - 5u + stream_off)) { tuple_ok = false; }
        if (be32(f + 28) != 0x55667788u) { tuple_ok = false; }
        if (be32(f + 44) != (uint32_t)(0x00001000u + 7u)) { tuple_ok = false; }
        if (f[8] != 64 || f[9] != 6 || f[33] != 0x18 || be16(f + 34) != 502u) {
            tuple_ok = false;
        }
        if (memcmp(f + 12, srcw, 4) != 0 || memcmp(f + 16, dstw, 4) != 0 ||
            be16(f + 20) != 40000 || be16(f + 22) != 443) {
            tuple_ok = false;
        }
        if (d2_raw_ipv4_checksum(f, 20) != 0 ||
            d2_raw_tcp_checksum(srcw, dstw, f + 20, total - 20) != 0) {
            tuple_ok = false;
        }
        /* Verify payload slices match the original hello stream at stream_off. */
        if (pay > 0 && stream_off + pay <= sizeof HELLO_WWW &&
            memcmp(f + 52, HELLO_WWW + stream_off, pay) != 0) {
            tuple_ok = false;
        }
        stream_off += pay;
    }
    check_ok("pmtu-ts frame lengths <= pmtu and chunk_max", len_ok);
    check_ok("pmtu-ts tuple seq/ack/ts/ttl/ports/checksums", tuple_ok);
    check("pmtu-ts payload covers whole hello", sizeof HELLO_WWW, (long)stream_off);
    check_ok("pmtu-ts stage seq delta applied",
             g_att.raw_sender.frames_sent > 0 &&
                 be32(frame_at(0) + 24) == (uint32_t)(0x11223344u - 5u));
    check_applied_and_clean("pmtu-ts");
    check("pmtu-ts close", D2_OK, d2_attempt_close(&g_att, 2001));
    free(ir);
}

static void test_socket_open_failures(void) {
    const int32_t pos10[] = {10};
    firc_d2_ir_t *ir = make_multi_ir(FIRC_D2_OP_MULTISPLIT, pos10, 1, 0, 1, 0);
    check_ok("open-fail ir", ir != NULL);
    if (ir == NULL) { return; }
    for (int c = 0; c < 4; c++) {
        reset_all();
        if (c == 1) { rf.fail_hdrincl = true; }
        if (c == 2) { rf.mark_val = 0x55; rf.fail_mark_set = true; }
        if (c == 3) { strcpy(rf.binddev, "eth0"); rf.fail_binddev_set = true; }
        if (c == 0) { rf.fail_socket = true; rf.socket_errno = EPERM; }
        char label[64];
        snprintf(label, sizeof label, "open-fail[%d]", c);
        check(label, D2_OK, open_att(ir, 443, false));
        check(label, D2_SEND_OK,
              d2_attempt_send(&g_att, HELLO_WWW, sizeof HELLO_WWW, 100));
        int next = -1;
        check(label, D2_OK, d2_attempt_due(&g_att, 1000, &next));
        check(label, D2_RESULT_LOCAL_ERROR_CLEAN, d2_attempt_peek_result(&g_att));
        check(label, FAKE_FD, d2_attempt_fd(&g_att));
        size_t olen = 0;
        const uint8_t *ob = d2_attempt_owned_bytes(&g_att, &olen);
        check_ok(label, ob != NULL && olen == sizeof HELLO_WWW &&
                           memcmp(ob, HELLO_WWW, sizeof HELLO_WWW) == 0);
        check_ok(label, rf.tcp_close_calls == 0 && rf.repair_on_calls == 0 &&
                           rf.write_calls == 0 && rf.send_calls == 0 &&
                           fio.send_calls == 0 && fio.close_calls == 0 &&
                           fio.linger_set == 0);
        check_ok(label, g_ledger.bytes_used == 0 && g_ledger.leases_used == 0 &&
                           g_ledger.fds_used == 0 && g_ledger.lease_acquires == 0);
        if (c == 0) {
            check(label, 1, rf.socket_calls);
            check(label, 0, rf.raw_close_calls);
        } else {
            check(label, 1, rf.raw_close_calls);
            check(label, 0, rf.raw_double_close);
            check(label, 1, (long)g_ledger.fd_acquires);
            check(label, 1, (long)g_ledger.fd_releases);
        }
        if (c == 2) { check(label, 1, rf.raw_mark_set_calls); }
        if (c == 3) { check(label, 1, rf.raw_binddev_set_calls); }
        check_ok(label, d2_attempt_owned_bytes_release(&g_att));
        check_pool_empty(label);
        check(label, D2_OK, d2_attempt_close(&g_att, 1001));
    }
    /* Raw fd quota exhausted: clean refusal before socket(), dummy tokens intact. */
    reset_all();
    d2_raw_fd_token_t dummies[D2_RAW_FDS];
    bool got_all = true;
    for (unsigned i = 0; i < D2_RAW_FDS; i++) {
        if (!d2_fd_quota_acquire(&g_ledger, &dummies[i])) { got_all = false; }
    }
    check_ok("open-fail quota dummies acquired", got_all);
    check("open-fail quota open", D2_OK, open_att(ir, 443, false));
    check("open-fail quota send", D2_SEND_OK,
          d2_attempt_send(&g_att, HELLO_WWW, sizeof HELLO_WWW, 100));
    int next = -1;
    check("open-fail quota due", D2_OK, d2_attempt_due(&g_att, 1000, &next));
    check("open-fail quota result clean", D2_RESULT_LOCAL_ERROR_CLEAN,
          d2_attempt_peek_result(&g_att));
    check_ok("open-fail quota no socket()",
             rf.socket_calls == 0 && g_ledger.fds_used == D2_RAW_FDS &&
                 g_ledger.fd_acquire_failures == 1 && rf.tcp_close_calls == 0 &&
                 fio.close_calls == 0);
    check("open-fail quota fd pristine", FAKE_FD, d2_attempt_fd(&g_att));
    size_t olen = 0;
    const uint8_t *ob = d2_attempt_owned_bytes(&g_att, &olen);
    check_ok("open-fail quota owned original",
             ob != NULL && olen == sizeof HELLO_WWW &&
                 memcmp(ob, HELLO_WWW, sizeof HELLO_WWW) == 0);
    for (unsigned i = 0; i < D2_RAW_FDS; i++) {
        (void)d2_fd_quota_release(&g_ledger, &dummies[i]);
    }
    check_ok("open-fail quota release owned", d2_attempt_owned_bytes_release(&g_att));
    check_pool_empty("open-fail quota pool");
    check_ledger_clean("open-fail quota");
    check("open-fail quota close", D2_OK, d2_attempt_close(&g_att, 1001));
    free(ir);
}


static void test_happy_path_full(void) {
    const int32_t pos2[] = {1, 5};
    reset_all();
    rf.mark_val = 0x424242u;
    strcpy(rf.binddev, "eth0");
    rf.tcpinfo_options = (uint8_t)TCPI_OPT_TIMESTAMPS;
    rf.ts_val = 0x10203040;
    firc_d2_ir_t *ir = make_multi_ir(FIRC_D2_OP_MULTISPLIT, pos2, 2, 0, 1, 0);
    check_ok("happy ir", ir != NULL);
    if (ir == NULL) { return; }
    uint8_t input[128];
    size_t inlen = sizeof HELLO_WWW + SUFFIX18_LEN;
    memcpy(input, HELLO_WWW, sizeof HELLO_WWW);
    memcpy(input + sizeof HELLO_WWW, SUFFIX_STR, SUFFIX18_LEN);
    check("happy open", D2_OK, open_att(ir, 443, false));
    check("happy send", D2_SEND_OK, d2_attempt_send(&g_att, input, inlen, 1000));
    check("happy ready", D2_PHASE_READY_TO_COMMIT, d2_attempt_phase(&g_att));
    check_ok("happy planning read attrs then peer check only",
             rf.socket_calls == 0 && rf.recv_calls == 1 && g_ledger.lease_acquires == 0 &&
                 g_ledger.fd_acquires == 0);
    check_ok("happy plan built", g_att.raw_plan != NULL && g_att.raw_plan->magic ==
                                                           D2_RAW_PLAN_MAGIC &&
                                   g_att.raw_plan->consumed == sizeof HELLO_WWW &&
                                   g_att.raw_plan->frame_count == 3 &&
                                   g_att.plan_q.used_bytes == sizeof(d2_raw_plan_t));
    static const int attr_order[7] = {
        OPS_GETSOCKNAME, OPS_GETPEERNAME, OPS_MARK_GET, OPS_BINDDEV_GET,
        OPS_TTL_GET, OPS_TCPINFO, OPS_TS_GET
    };
    bool attr_ok = true;
    for (int i = 0; i < 7; i++) {
        if (rf_op_index(attr_order[i], 0) != i) { attr_ok = false; }
    }
    check_ok("happy attr read order", attr_ok && rf_op_index(OPS_RECV_PEEK, 0) == 7);
    int next = -1;
    check("happy due commit", D2_OK, d2_attempt_due(&g_att, 5000, &next));
    check("happy applied", D2_RESULT_APPLIED, d2_attempt_peek_result(&g_att));
    check("happy next -2", -2, next);
    check("happy relay phase", D2_PHASE_RELAY, d2_attempt_phase(&g_att));
    check("happy fd open", FAKE_FD, d2_attempt_fd(&g_att));
    bool sock_args_ok = rf.socket_calls == 1 && rf.last_socket_domain == AF_INET &&
                        (rf.last_socket_type & SOCK_RAW) != 0 &&
                        rf.last_socket_proto == IPPROTO_TCP;
#ifdef SOCK_NONBLOCK
    if ((rf.last_socket_type & SOCK_NONBLOCK) == 0) { sock_args_ok = false; }
#endif
#ifdef SOCK_CLOEXEC
    if ((rf.last_socket_type & SOCK_CLOEXEC) == 0) { sock_args_ok = false; }
#endif
    check_ok("happy raw socket args", sock_args_ok);
    check_ok("happy inherited mark/device applied to raw socket",
             rf.hdrincl_calls == 1 && rf.raw_mark_set_calls == 1 &&
                 rf.raw_mark_set_val == 0x424242u && rf.raw_binddev_set_calls == 1 &&
                 strcmp(rf.raw_binddev_set_val, "eth0") == 0);
    check_ok("happy raw socket closed once",
             rf.raw_close_calls == 1 && rf.last_raw_closed_fd == RAW_FD_BASE &&
                 !rf.raw_double_close && !rf.tcp_double_close && rf.tcp_close_calls == 0);
    check_ok("happy repair sequence order",
             rf_op_index(OPS_RAW_SOCKET, 0) < rf_op_index(OPS_RAW_HDRINCL, 0) &&
                 rf_op_index(OPS_RAW_HDRINCL, 0) < rf_op_index(OPS_RAW_MARK_SET, 0) &&
                 rf_op_index(OPS_RAW_MARK_SET, 0) < rf_op_index(OPS_RAW_BINDDEV_SET, 0) &&
                 rf_op_index(OPS_RAW_BINDDEV_SET, 0) < rf_op_index(OPS_SNDBUF_GET, 0) &&
                 rf_op_index(OPS_SNDBUF_GET, 0) < rf_op_index(OPS_SNDBUF_SET, 0) &&
                 rf_op_index(OPS_SNDBUF_SET, 0) < rf_op_index(OPS_REPAIR_ON, 0) &&
                 rf_op_index(OPS_REPAIR_ON, 0) < rf_op_index(OPS_QUEUE_SEL, 0) &&
                 rf_op_index(OPS_QUEUE_SEL, 0) < rf_op_index(OPS_QUEUE_SEQ, 0) &&
                 rf_op_index(OPS_QUEUE_SEQ, 0) < rf_op_index(OPS_QUEUE_SEL, 1) &&
                 rf_op_index(OPS_QUEUE_SEL, 1) < rf_op_index(OPS_QUEUE_SEQ, 1) &&
                 rf_op_index(OPS_QUEUE_SEQ, 1) < rf_op_index(OPS_QUEUE_SEL, 2) &&
                 rf_op_index(OPS_QUEUE_SEL, 2) < rf_op_index(OPS_WRITE, 0) &&
                 rf_op_index(OPS_WRITE, 0) < rf_op_index(OPS_NO_WP, 0) &&
                 rf_op_index(OPS_NO_WP, 0) < rf_op_index(OPS_SENDTO, 0) &&
                 rf_op_index(OPS_SENDTO, 0) < rf_op_index(OPS_RAW_CLOSE, 0) &&
                 rf_op_index(OPS_RAW_CLOSE, 0) < rf_op_index(OPS_SNDBUF_SET, 1) &&
                 rf_op_index(OPS_SNDBUF_SET, 1) < rf_op_index(OPS_SNDBUF_GET, 2));
    check_ok("happy repair prefix write exact",
             rf.write_calls == 1 && rf.last_write_len == sizeof HELLO_WWW &&
                 rf.last_write_first == 0x16 &&
                 memcmp(rf.last_write, HELLO_WWW, sizeof HELLO_WWW) == 0);
    check_ok("happy NO_WP only, never TCP_REPAIR_OFF",
             rf.nowp_calls == 1 && rf.off_zero_calls == 0 && rf.repair_on_calls == 1);
    check_ok("happy raw frames captured",
             rf.frame_count == 3 && rf.send_calls == 3 && rf.send_flags_bad == 0 &&
                 rf.send_addr_bad == 0 && g_att.raw_sender.frames_sent == 3 &&
                 g_att.raw_sender.md5_calls == 0);
    check_ok("happy sendto destination tuple",
             rf.last_dst_family == AF_INET && rf.last_dst_port == 443 &&
                 rf.last_dst_ip[0] == 10 && rf.last_dst_ip[3] == 2);
    /* Byte-level frame checks (tuple, TS option, payload slices, checksums). */
    const uint32_t seqs[3] = {0x11223344u, 0x11223345u, 0x11223349u};
    const uint32_t offs[3] = {0u, 1u, 5u};
    const uint32_t lens[3] = {1u, 4u, 77u};
    bool frames_ok = true;
    const uint8_t srcw[4] = {10, 0, 0, 1};
    const uint8_t dstw[4] = {10, 0, 0, 2};
    for (int i = 0; i < 3; i++) {
        const uint8_t *f = frame_at(i);
        if (f == NULL) { frames_ok = false; break; }
        size_t flen = 40u + 12u + lens[i];
        if (rf.frame_len[i] != flen) { frames_ok = false; }
        if (be16(f + 2) != flen || f[0] != 0x45 || f[8] != 64 || f[9] != 6 ||
            be16(f + 6) != 0x4000u) {
            frames_ok = false;
        }
        if (memcmp(f + 12, srcw, 4) != 0 || memcmp(f + 16, dstw, 4) != 0) {
            frames_ok = false;
        }
        if (be16(f + 20) != 40000 || be16(f + 22) != 443 ||
            be32(f + 24) != seqs[i] || be32(f + 28) != 0x55667788u) {
            frames_ok = false;
        }
        if (f[32] != 0x80 || f[33] != 0x18 || be16(f + 34) != 502u) { frames_ok = false; }
        if (f[40] != 1 || f[41] != 1 || f[42] != 8 || f[43] != 10 ||
            be32(f + 44) != 0x10203040u || be32(f + 48) != 0) {
            frames_ok = false;
        }
        if (memcmp(f + 52, HELLO_WWW + offs[i], lens[i]) != 0) { frames_ok = false; }
        if (d2_raw_ipv4_checksum(f, 20) != 0 ||
            d2_raw_tcp_checksum(srcw, dstw, f + 20, flen - 20) != 0) {
            frames_ok = false;
        }
    }
    check_ok("happy frame bytes tuple/options/payload/checksums", frames_ok);
    check("happy suffix sent normally", SUFFIX18_LEN, (long)fio.sent_len);
    check_mem("happy suffix exact bytes", SUFFIX_STR, fio.sent, SUFFIX18_LEN);
    check("happy one normal send", 1, fio.send_calls);
    check_ok("happy raw fd closed before suffix send",
             ev_first(EV_RAW_CLOSE) >= 0 && ev_first(EV_IO_SEND) > ev_first(EV_RAW_CLOSE) &&
                 ev_count(EV_RAW_CLOSE) == 1 && ev_count(EV_IO_SEND) == 1);
    check_ok("happy lease lifecycle confirmed restore",
             g_ledger.lease_acquires == 1 && g_ledger.lease_releases == 1 &&
                 g_ledger.lease_release_rejects == 0 && g_ledger.peak_bytes ==
                                                            sizeof HELLO_WWW &&
                 g_ledger.peak_leases == 1 && g_ledger.bytes_used == 0 &&
                 g_ledger.leases_used == 0 && g_ledger.fd_acquires == 1 &&
                 g_ledger.fd_releases == 1 && g_ledger.peak_fds == 1 &&
                 g_ledger.fds_used == 0);
    check_ok("happy sndbuf increased then restored",
             rf.sndbuf_get_calls == 3 && rf.sndbuf_set_calls == 2 &&
                 rf.sndbuf_current == 16 && rf.nowp_calls == 1);
    check_applied_and_clean("happy");
    check("happy take lease false", 0, d2_attempt_take_raw_lease(&g_att, NULL) ? 1 : 0);
    check("happy close", D2_OK, d2_attempt_close(&g_att, 6001));
    check("happy close idempotent", D2_OK, d2_attempt_close(&g_att, 6002));
    check("happy no fd close on close", 0, fio.close_calls);
    free(ir);
}

static void test_suffix_and_afterflight(void) {
    const int32_t pos10[] = {10};
    /* Suffix partial + EAGAIN: written prefix not resent; raw closed before suffix. */
    reset_all();
    firc_d2_ir_t *ir = make_multi_ir(FIRC_D2_OP_MULTISPLIT, pos10, 1, 0, 1, 0);
    check_ok("suffix ir", ir != NULL);
    if (ir == NULL) { return; }
    uint8_t input[128];
    size_t inlen = sizeof HELLO_WWW + SUFFIX18_LEN;
    memcpy(input, HELLO_WWW, sizeof HELLO_WWW);
    memcpy(input + sizeof HELLO_WWW, SUFFIX_STR, SUFFIX18_LEN);
    fio_push(FIO_OK, 4, 0);
    fio_push(FIO_EAGAIN, 0, 0);
    check("suffix open", D2_OK, open_att(ir, 443, false));
    check("suffix send", D2_SEND_OK, d2_attempt_send(&g_att, input, inlen, 1000));
    int next = -1;
    check("suffix due commit", D2_OK, d2_attempt_due(&g_att, 1000, &next));
    check("suffix partial: still none", D2_RESULT_NONE, d2_attempt_peek_result(&g_att));
    check("suffix partial: next 0", 0, next);
    check("suffix partial: raw frames sent", 2, rf.frame_count);
    check("suffix partial: raw closed once", 1, rf.raw_close_calls);
    check("suffix partial: first 4 bytes written", 4, (long)fio.sent_len);
    check_mem("suffix partial bytes", SUFFIX_STR, fio.sent, 4);
    check("suffix partial: no resend", 2, fio.send_calls);
    check_ok("suffix partial: lease still held before restore",
             g_ledger.bytes_used == sizeof HELLO_WWW && g_ledger.leases_used == 1);
    check("suffix due flush", D2_OK, d2_attempt_due(&g_att, 1000, &next));
    check("suffix applied", D2_RESULT_APPLIED, d2_attempt_peek_result(&g_att));
    check("suffix next -2", -2, next);
    check("suffix total bytes", SUFFIX18_LEN, (long)fio.sent_len);
    check_mem("suffix exact no duplicate", SUFFIX_STR, fio.sent, SUFFIX18_LEN);
    check_ok("suffix raw closed before all normal sends",
             ev_first(EV_RAW_CLOSE) >= 0 && ev_first(EV_IO_SEND) > ev_first(EV_RAW_CLOSE) &&
                 rf.raw_close_calls == 1 && !rf.raw_double_close);
    check_applied_and_clean("suffix");
    check("suffix close", D2_OK, d2_attempt_close(&g_att, 6003));
    free(ir);

    /* >16 frames gives MORE; after-flight bytes accepted in COMMITTED join suffix. */
    reset_all();
    rf.tcpinfo_pmtu = 76; /* chunk 4 */
    const int32_t pos2[] = {1, 4};
    ir = make_multi_ir(FIRC_D2_OP_MULTISPLIT, pos2, 2, 0, 1, 0);
    check_ok("afterflight ir", ir != NULL);
    if (ir == NULL) { return; }
    check("afterflight open", D2_OK, open_att(ir, 443, false));
    check("afterflight send", D2_SEND_OK,
          d2_attempt_send(&g_att, HELLO_WWW, sizeof HELLO_WWW, 1000));
    check("afterflight plan frames > 16",
          1, g_att.raw_plan != NULL && g_att.raw_plan->frame_count > 16);
    check("afterflight due1", D2_OK, d2_attempt_due(&g_att, 1000, &next));
    check("afterflight still none", D2_RESULT_NONE, d2_attempt_peek_result(&g_att));
    check("afterflight due1 next 0 (MORE)", 0, next);
    check("afterflight 16 frames first pass", 16, rf.send_calls);
    check("afterflight raw fd still open", 0, rf.raw_close_calls);
    check("afterflight finish pending", D2_OK, d2_attempt_finish(&g_att, 1000));
    check("afterflight no shutdown yet", 0, fio.shutdown_calls);
    check("afterflight append accepted", D2_SEND_OK,
          d2_attempt_send(&g_att, (const uint8_t *)"after", 5, 1000));
    check("afterflight due2", D2_OK, d2_attempt_due(&g_att, 1000, &next));
    check("afterflight applied", D2_RESULT_APPLIED, d2_attempt_peek_result(&g_att));
    check("afterflight total frames", 22, rf.frame_count);
    check("afterflight suffix only appended bytes", 5, (long)fio.sent_len);
    check_mem("afterflight suffix bytes", "after", fio.sent, 5);
    check("afterflight shutdown once", 1, fio.shutdown_calls);
    check("afterflight shutdown SHUT_WR", SHUT_WR, fio.shutdown_how);
    check_ok("afterflight raw close before suffix before shutdown",
             ev_first(EV_RAW_CLOSE) >= 0 && ev_first(EV_IO_SEND) > ev_first(EV_RAW_CLOSE) &&
                 ev_first(EV_SHUTDOWN) > ev_first(EV_IO_SEND) && ev_count(EV_SHUTDOWN) == 1);
    check_applied_and_clean("afterflight");
    check("afterflight close", D2_OK, d2_attempt_close(&g_att, 6004));
    free(ir);
}

static void test_sender_progress(void) {
    int next = -1;
    /* MORE: 22 frames => two quanta of 16 + 6. */
    reset_all();
    rf.tcpinfo_pmtu = 76;
    const int32_t pos2[] = {1, 4};
    firc_d2_ir_t *ir = make_multi_ir(FIRC_D2_OP_MULTISPLIT, pos2, 2, 0, 1, 0);
    check_ok("more ir", ir != NULL);
    if (ir == NULL) { return; }
    check("more open", D2_OK, open_att(ir, 443, false));
    check("more send", D2_SEND_OK,
          d2_attempt_send(&g_att, HELLO_WWW, sizeof HELLO_WWW, 1000));
    check("more due1", D2_OK, d2_attempt_due(&g_att, 1000, &next));
    check("more next 0", 0, next);
    check("more frames_sent 16", 16, (long)g_att.raw_sender.frames_sent);
    check("more sendto 16", 16, rf.send_calls);
    check("more none", D2_RESULT_NONE, d2_attempt_peek_result(&g_att));
    check("more raw open", 0, rf.raw_close_calls);
    check("more due2", D2_OK, d2_attempt_due(&g_att, 1000, &next));
    check("more applied", D2_RESULT_APPLIED, d2_attempt_peek_result(&g_att));
    check("more total", 22, rf.frame_count);
    check("more sendto total", 22, rf.send_calls);
    check_applied_and_clean("more");
    check("more close", D2_OK, d2_attempt_close(&g_att, 7001));
    free(ir);

    /* Delay: absolute deadline, repeated due does not reset, no send before due. */
    reset_all();
    const int32_t pos15[] = {1, 5};
    ir = make_multi_ir(FIRC_D2_OP_MULTISPLIT, pos15, 2, 0, 1, 25);
    check_ok("delay ir", ir != NULL);
    if (ir == NULL) { return; }
    check("delay open", D2_OK, open_att(ir, 443, false));
    check("delay send", D2_SEND_OK,
          d2_attempt_send(&g_att, HELLO_WWW, sizeof HELLO_WWW, 1000));
    check("delay due 1000", D2_OK, d2_attempt_due(&g_att, 1000, &next));
    check("delay next 25", 25, next);
    check("delay one frame sent", 1, rf.send_calls);
    check("delay frames_sent 1", 1, (long)g_att.raw_sender.frames_sent);
    check("delay due 1010", D2_OK, d2_attempt_due(&g_att, 1010, &next));
    check("delay remaining 15", 15, next);
    check("delay no send early", 1, rf.send_calls);
    check("delay due 1010 repeat", D2_OK, d2_attempt_due(&g_att, 1010, &next));
    check("delay remaining still 15", 15, next);
    check("delay due 1024", D2_OK, d2_attempt_due(&g_att, 1024, &next));
    check("delay remaining 1", 1, next);
    check("delay due 1025", D2_OK, d2_attempt_due(&g_att, 1025, &next));
    check("delay next 25 again", 25, next);
    check("delay second frame sent", 2, rf.send_calls);
    check("delay due 1050", D2_OK, d2_attempt_due(&g_att, 1050, &next));
    check("delay applied", D2_RESULT_APPLIED, d2_attempt_peek_result(&g_att));
    check("delay three frames", 3, rf.frame_count);
    check("delay send calls", 3, rf.send_calls);
    check_applied_and_clean("delay");
    check("delay close", D2_OK, d2_attempt_close(&g_att, 7002));
    free(ir);

    /* EAGAIN: bounded backoff via due; no sendto before retry_at; resets on success. */
    reset_all();
    const int32_t pos1[] = {1};
    ir = make_multi_ir(FIRC_D2_OP_MULTISPLIT, pos1, 1, 0, 1, 0);
    check_ok("eagain ir", ir != NULL);
    if (ir == NULL) { return; }
    rf_push_send(RF_EAGAIN, 0);
    check("eagain open", D2_OK, open_att(ir, 443, false));
    check("eagain send", D2_SEND_OK,
          d2_attempt_send(&g_att, HELLO_WWW, sizeof HELLO_WWW, 1000));
    check("eagain due", D2_OK, d2_attempt_due(&g_att, 1000, &next));
    check("eagain next 10", 10, next);
    check("eagain send_calls 1", 1, rf.send_calls);
    check("eagain frames 0", 0, (long)g_att.raw_sender.frames_sent);
    check("eagain retries 1", 1, (long)g_att.raw_sender.retries);
    check("eagain count 1", 1, (long)g_att.raw_sender.eagain_count);
    check("eagain due early", D2_OK, d2_attempt_due(&g_att, 1004, &next));
    check("eagain next 6", 6, next);
    check("eagain no syscall before due", 1, rf.send_calls);
    check("eagain due 1010", D2_OK, d2_attempt_due(&g_att, 1010, &next));
    check("eagain applied after retry", D2_RESULT_APPLIED, d2_attempt_peek_result(&g_att));
    check("eagain send_calls 3", 3, rf.send_calls);
    check("eagain frames 2", 2, rf.frame_count);
    check("eagain backoff reset", 0, (long)g_att.raw_sender.backoff_ms);
    check_applied_and_clean("eagain");
    check("eagain close", D2_OK, d2_attempt_close(&g_att, 7003));
    free(ir);

    /* ENOBUFS backoff sequence 10,20,40,80,100,100,100 then success. */
    reset_all();
    ir = make_multi_ir(FIRC_D2_OP_MULTISPLIT, pos1, 1, 0, 1, 0);
    check_ok("enobufs ir", ir != NULL);
    if (ir == NULL) { return; }
    for (int i = 0; i < 7; i++) { rf_push_send(RF_ENOBUFS, 0); }
    check("enobufs open", D2_OK, open_att(ir, 443, false));
    check("enobufs send", D2_SEND_OK,
          d2_attempt_send(&g_att, HELLO_WWW, sizeof HELLO_WWW, 1000));
    static const int want_next[7] = {10, 20, 40, 80, 100, 100, 100};
    uint64_t now = 1000;
    bool enobufs_ok = true;
    for (int i = 0; i < 7; i++) {
        if (d2_attempt_due(&g_att, now, &next) != D2_OK || next != want_next[i] ||
            d2_attempt_peek_result(&g_att) != D2_RESULT_NONE) {
            enobufs_ok = false;
        }
        now += (uint64_t)want_next[i];
    }
    check_ok("enobufs backoff exact capped", enobufs_ok);
    check("enobufs 7 attempts", 7, rf.send_calls);
    check("enobufs retries 7", 7, (long)g_att.raw_sender.retries);
    check("enobufs count 7", 7, (long)g_att.raw_sender.enobufs_count);
    check("enobufs frames 0", 0, (long)g_att.raw_sender.frames_sent);
    check("enobufs due success", D2_OK, d2_attempt_due(&g_att, now, &next));
    check("enobufs applied", D2_RESULT_APPLIED, d2_attempt_peek_result(&g_att));
    check("enobufs send calls 9", 9, rf.send_calls);
    check("enobufs frames 2", 2, rf.frame_count);
    check_applied_and_clean("enobufs");
    check("enobufs close", D2_OK, d2_attempt_close(&g_att, 7004));
    free(ir);

    /* EINTR retries immediately inside the same step. */
    reset_all();
    ir = make_multi_ir(FIRC_D2_OP_MULTISPLIT, pos1, 1, 0, 1, 0);
    check_ok("eintr ir", ir != NULL);
    if (ir == NULL) { return; }
    rf_push_send(RF_EINTR, 0);
    check("eintr open", D2_OK, open_att(ir, 443, false));
    check("eintr send", D2_SEND_OK,
          d2_attempt_send(&g_att, HELLO_WWW, sizeof HELLO_WWW, 1000));
    check("eintr due", D2_OK, d2_attempt_due(&g_att, 1000, &next));
    check("eintr applied one step", D2_RESULT_APPLIED, d2_attempt_peek_result(&g_att));
    check("eintr sendto calls 3", 3, rf.send_calls);
    check("eintr frames 2", 2, rf.frame_count);
    check("eintr count 1", 1, (long)g_att.raw_sender.eintr_count);
    check_applied_and_clean("eintr");
    check("eintr close", D2_OK, d2_attempt_close(&g_att, 7005));
    free(ir);
}

static void check_commit_abort(const char *what, enum d2_attempt_result want) {
    char label[128];
    snprintf(label, sizeof label, "%s: result", what);
    check(label, want, d2_attempt_peek_result(&g_att));
    snprintf(label, sizeof label, "%s: fd closed (-1)", what);
    check(label, -1, d2_attempt_fd(&g_att));
    snprintf(label, sizeof label, "%s: no owned bytes", what);
    size_t olen = 77;
    const uint8_t *ob = d2_attempt_owned_bytes(&g_att, &olen);
    check_ok(label, ob == NULL && olen == 0);
    snprintf(label, sizeof label, "%s: raw closed once", what);
    check_ok(label, rf.raw_close_calls == 1 && !rf.raw_double_close &&
                       rf.last_raw_closed_fd == RAW_FD_BASE);
    snprintf(label, sizeof label, "%s: tcp RST closed once", what);
    check_ok(label, rf.tcp_close_calls == 1 && !rf.tcp_double_close &&
                       rf.last_tcp_closed_fd == FAKE_FD && rf.linger_calls == 1 &&
                       rf.last_linger.l_onoff == 1 && rf.last_linger.l_linger == 0);
    snprintf(label, sizeof label, "%s: no clean io close or shutdown", what);
    check_ok(label, fio.close_calls == 0 && fio.shutdown_calls == 0);
    snprintf(label, sizeof label, "%s: lease released once", what);
    check_ok(label, g_ledger.lease_acquires == 1 && g_ledger.lease_releases == 1 &&
                       g_ledger.lease_release_rejects == 0 && g_ledger.bytes_used == 0 &&
                       g_ledger.leases_used == 0 && g_ledger.fds_used == 0 &&
                       g_ledger.fd_acquires == 1 && g_ledger.fd_releases == 1);
    snprintf(label, sizeof label, "%s: pool released", what);
    check_ok(label, g_att.plan_q.used_bytes == 0 && g_att.data_q.used_bytes == 0);
    d2_pool_stats_t st;
    (void)d2_pool_get_stats(&g_pool, &st);
    snprintf(label, sizeof label, "%s: pool empty", what);
    check_ok(label, st.used_bytes == 0 && st.live_blocks == 0);
    snprintf(label, sizeof label, "%s: due terminal -2", what);
    int next = 0;
    check(label, -2, (d2_attempt_due(&g_att, 99999, &next), next));
    snprintf(label, sizeof label, "%s: close ok idempotent", what);
    check(label, D2_OK, d2_attempt_close(&g_att, 8000));
    snprintf(label, sizeof label, "%s: second close no double", what);
    check_ok(label, d2_attempt_close(&g_att, 8001) == D2_OK && rf.raw_close_calls == 1 &&
                       rf.tcp_close_calls == 1 && g_ledger.lease_releases == 1);
}

static void test_deadline_and_send_errors(void) {
    const int32_t pos10[] = {10};
    const int32_t pos1[] = {1};
    uint8_t input[128];
    size_t inlen = sizeof HELLO_WWW + SUFFIX18_LEN;
    memcpy(input, HELLO_WWW, sizeof HELLO_WWW);
    memcpy(input + sizeof HELLO_WWW, SUFFIX_STR, SUFFIX18_LEN);

    /* Deadline: persistent EAGAIN hits absolute attempt deadline -> LOCAL_ABORT. */
    reset_all();
    firc_d2_ir_t *ir = make_multi_ir(FIRC_D2_OP_MULTISPLIT, pos10, 1, 0, 1, 0);
    check_ok("deadline ir", ir != NULL);
    if (ir == NULL) { return; }
    for (int i = 0; i < 64; i++) { rf_push_send(RF_EAGAIN, 0); }
    check("deadline open", D2_OK, open_att(ir, 443, false));
    check("deadline send", D2_SEND_OK, d2_attempt_send(&g_att, input, inlen, 1000));
    uint64_t now = 1000;
    int zeros = 0;
    int calls = drive_terminal(&now, 60, &zeros);
    check_ok("deadline terminal bounded", calls > 0 && calls < 40 && zeros == 0);
    check("deadline now at deadline", 2000, (long)now);
    check("deadline no suffix/original send", 0, fio.send_calls);
    check("deadline no frame completed", 0, rf.frame_count);
    check_commit_abort("deadline", D2_RESULT_LOCAL_ABORT);
    free(ir);

    /* Local sendto error (EPERM) -> LOCAL_ABORT. */
    reset_all();
    ir = make_multi_ir(FIRC_D2_OP_MULTISPLIT, pos10, 1, 0, 1, 0);
    check_ok("localerr ir", ir != NULL);
    if (ir == NULL) { return; }
    rf_push_send(RF_ERR, EPERM);
    check("localerr open", D2_OK, open_att(ir, 443, false));
    check("localerr send", D2_SEND_OK, d2_attempt_send(&g_att, input, inlen, 1000));
    int next = -1;
    check("localerr due", D2_OK, d2_attempt_due(&g_att, 1000, &next));
    check("localerr no send", 0, fio.send_calls);
    check_commit_abort("localerr", D2_RESULT_LOCAL_ABORT);
    free(ir);

    /* Short sendto -> LOCAL_ABORT, never retried. */
    reset_all();
    ir = make_multi_ir(FIRC_D2_OP_MULTISPLIT, pos10, 1, 0, 1, 0);
    check_ok("short ir", ir != NULL);
    if (ir == NULL) { return; }
    rf_push_send(RF_SHORT, 0);
    check("short open", D2_OK, open_att(ir, 443, false));
    check("short send", D2_SEND_OK, d2_attempt_send(&g_att, input, inlen, 1000));
    check("short due", D2_OK, d2_attempt_due(&g_att, 1000, &next));
    check("short one sendto", 1, rf.send_calls);
    check("short no suffix/original", 0, fio.send_calls);
    check_commit_abort("short", D2_RESULT_LOCAL_ABORT);
    free(ir);

    /* RNG failure on MD5 frame -> LOCAL_ABORT. */
    reset_all();
    ir = make_multi_ir(FIRC_D2_OP_MULTISPLIT, pos10, 1, FIRC_D2_STAGE_FLAG_TCP_MD5, 1, 0);
    check_ok("rngfail ir", ir != NULL);
    if (ir == NULL) { return; }
    rf.rng_fail = true;
    check("rngfail open", D2_OK, open_att(ir, 443, false));
    check("rngfail send", D2_SEND_OK, d2_attempt_send(&g_att, input, inlen, 1000));
    check("rngfail due", D2_OK, d2_attempt_due(&g_att, 1000, &next));
    check("rngfail no sendto", 0, rf.send_calls);
    check("rngfail no suffix/original", 0, fio.send_calls);
    check_commit_abort("rngfail", D2_RESULT_LOCAL_ABORT);
    free(ir);

    /* Transport error after first frame -> TRANSPORT_FAILURE, no suffix. */
    reset_all();
    ir = make_multi_ir(FIRC_D2_OP_MULTISPLIT, pos1, 1, 0, 1, 0);
    check_ok("transerr ir", ir != NULL);
    if (ir == NULL) { return; }
    rf_push_send(RF_OK, 0);
    rf_push_send(RF_ERR, ECONNRESET);
    check("transerr open", D2_OK, open_att(ir, 443, false));
    check("transerr send", D2_SEND_OK, d2_attempt_send(&g_att, input, inlen, 1000));
    check("transerr due", D2_OK, d2_attempt_due(&g_att, 1000, &next));
    check("transerr one frame sent", 1, rf.frame_count);
    check("transerr no suffix", 0, fio.send_calls);
    check_commit_abort("transerr", D2_RESULT_TRANSPORT_FAILURE);
    free(ir);

    /* Suffix error (EPIPE/transport) and suffix partial then error (EIO/local). */
    for (int c = 0; c < 3; c++) {
        reset_all();
        ir = make_multi_ir(FIRC_D2_OP_MULTISPLIT, pos10, 1, 0, 1, 0);
        check_ok("suf-err ir", ir != NULL);
        if (ir == NULL) { return; }
        if (c == 0) {
            fio_push(FIO_ERR, 0, EPIPE);
        } else if (c == 1) {
            fio_push(FIO_ERR, 0, EIO);
        } else {
            fio_push(FIO_OK, 3, 0);
            fio_push(FIO_ERR, 0, EPIPE);
        }
        check("suf-err open", D2_OK, open_att(ir, 443, false));
        check("suf-err send", D2_SEND_OK, d2_attempt_send(&g_att, input, inlen, 1000));
        check("suf-err due", D2_OK, d2_attempt_due(&g_att, 1000, &next));
        check("suf-err raw frames ok", 2, rf.frame_count);
        check("suf-err raw already closed once", 1, rf.raw_close_calls);
        if (c == 2) {
            check("suf-err partial written", 3, (long)fio.sent_len);
            check("suf-err no suffix retry", 2, fio.send_calls);
        } else {
            check("suf-err nothing written", 0, (long)fio.sent_len);
            check("suf-err one send attempt", 1, fio.send_calls);
        }
        check_commit_abort(c == 1 ? "suf-eio" : "suf-epipe",
                           c == 1 ? D2_RESULT_LOCAL_ABORT : D2_RESULT_TRANSPORT_FAILURE);
        free(ir);
    }
}

static void test_repair_clean_failures(void) {
    const int32_t pos10[] = {10};
    uint8_t input[128];
    size_t inlen = sizeof HELLO_WWW + SUFFIX18_LEN;
    memcpy(input, HELLO_WWW, sizeof HELLO_WWW);
    memcpy(input + sizeof HELLO_WWW, SUFFIX_STR, SUFFIX18_LEN);
    int next = -1;

    /* Lease budget exhausted: clean LOCAL_ERROR_CLEAN, raw closed, fd pristine. */
    reset_all();
    firc_d2_ir_t *ir = make_multi_ir(FIRC_D2_OP_MULTISPLIT, pos10, 1, 0, 1, 0);
    check_ok("rlimit ir", ir != NULL);
    if (ir == NULL) { return; }
    d2_raw_lease_t dummy[D2_RAW_LEASES];
    bool all = true;
    for (unsigned i = 0; i < D2_RAW_LEASES; i++) {
        if (!d2_lease_acquire(&g_ledger, 16, &dummy[i])) { all = false; }
    }
    check_ok("rlimit dummy leases", all);
    check("rlimit open", D2_OK, open_att(ir, 443, false));
    check("rlimit send", D2_SEND_OK, d2_attempt_send(&g_att, input, inlen, 1000));
    check("rlimit due", D2_OK, d2_attempt_due(&g_att, 1000, &next));
    check("rlimit clean result", D2_RESULT_LOCAL_ERROR_CLEAN, d2_attempt_peek_result(&g_att));
    check("rlimit fd pristine", FAKE_FD, d2_attempt_fd(&g_att));
    check_ok("rlimit raw opened then closed, no repair",
             rf.socket_calls == 1 && rf.raw_close_calls == 1 && !rf.raw_double_close &&
                 rf.repair_on_calls == 0 && rf.write_calls == 0 && rf.tcp_close_calls == 0 &&
                 fio.close_calls == 0 && fio.linger_set == 0 && rf.send_calls == 0);
    check_ok("rlimit lease failure counted, fd token released",
             g_ledger.lease_acquire_failures == 1 && g_ledger.lease_acquires == D2_RAW_LEASES &&
                 g_ledger.fds_used == 0 && g_ledger.fd_acquires == 1 &&
                 g_ledger.fd_releases == 1);
    size_t olen = 0;
    const uint8_t *ob = d2_attempt_owned_bytes(&g_att, &olen);
    check_ok("rlimit owned original", ob != NULL && olen == inlen &&
                                          memcmp(ob, input, inlen) == 0);
    for (unsigned i = 0; i < D2_RAW_LEASES; i++) {
        (void)d2_lease_release(&g_ledger, &dummy[i]);
    }
    check_ok("rlimit release owned", d2_attempt_owned_bytes_release(&g_att));
    check_pool_empty("rlimit pool");
    check_ledger_clean("rlimit ledger");
    check("rlimit close", D2_OK, d2_attempt_close(&g_att, 9001));
    free(ir);

    /* Clean pre-commit ERR_ATTR/ERR_REPAIR_ON cases (phase IDLE confirmed). */
    for (int c = 0; c < 3; c++) {
        reset_all();
        if (c == 0) { rf.sndbuf_get_fail_at = 1; }           /* SO_SNDBUF read fails */
        if (c == 1) { rf.fail_repair_on = true; rf.sndbuf_current = 16384; } /* unchanged sndbuf */
        if (c == 2) { rf.fail_repair_on = true; }            /* changed sndbuf restored confirmed */
        ir = make_multi_ir(FIRC_D2_OP_MULTISPLIT, pos10, 1, 0, 1, 0);
        check_ok("clean-repair ir", ir != NULL);
        if (ir == NULL) { return; }
        char label[64];
        snprintf(label, sizeof label, "clean-repair[%d]", c);
        check(label, D2_OK, open_att(ir, 443, false));
        check(label, D2_SEND_OK, d2_attempt_send(&g_att, input, inlen, 1000));
        check(label, D2_OK, d2_attempt_due(&g_att, 1000, &next));
        check_open_fail_clean(label, input, inlen);
        check_ok(label, rf.raw_close_calls == 1 && !rf.raw_double_close &&
                           rf.tcp_close_calls == 0 && rf.repair_on_calls == (c == 0 ? 0 : 1) &&
                           g_ledger.lease_acquires == 1 && g_ledger.lease_releases == 1 &&
                           g_ledger.lease_release_rejects == 0 &&
                           g_ledger.fd_acquires == 1 && g_ledger.fd_releases == 1 &&
                           rf.last_linger.l_onoff == 0);
        if (c == 2) {
            check_ok(label, rf.sndbuf_set_calls == 2 && rf.sndbuf_get_calls == 3 &&
                               rf.sndbuf_current == 16);
        }
        free(ir);
    }
}

static void test_repair_unconfirmed_and_committed_failures(void) {
    const int32_t pos10[] = {10};
    uint8_t input[128];
    size_t inlen = sizeof HELLO_WWW + SUFFIX18_LEN;
    memcpy(input, HELLO_WWW, sizeof HELLO_WWW);
    memcpy(input + sizeof HELLO_WWW, SUFFIX_STR, SUFFIX18_LEN);
    int next = -1;

    /* Pre-commit SNDBUF_UNCONFIRMED (ERR_ATTR and ERR_REPAIR_ON): never clean. */
    for (int c = 0; c < 2; c++) {
        reset_all();
        if (c == 0) {
            rf.sndbuf_get_fail_at = 2; /* increase verify fails */
            rf.sndbuf_set_fail_at = 2; /* restore set fails -> unconfirmed */
        } else {
            rf.fail_repair_on = true;  /* increase verified, repair ON fails */
            rf.sndbuf_set_fail_at = 2; /* restore set fails -> unconfirmed */
        }
        firc_d2_ir_t *ir = make_multi_ir(FIRC_D2_OP_MULTISPLIT, pos10, 1, 0, 1, 0);
        check_ok("unconf ir", ir != NULL);
        if (ir == NULL) { return; }
        check("unconf open", D2_OK, open_att(ir, 443, false));
        check("unconf send", D2_SEND_OK, d2_attempt_send(&g_att, input, inlen, 1000));
        check("unconf due", D2_OK, d2_attempt_due(&g_att, 1000, &next));
        if (c == 0) {
            check_commit_abort("unconf-attr", D2_RESULT_LOCAL_ABORT);
        } else {
            check_commit_abort("unconf-repair-on", D2_RESULT_LOCAL_ABORT);
        }
        check("unconf repair not committed", 0,
              (int)d2_repair_committed(&g_att.repair) ? 1 : 0);
        check("unconf never exit/no-wp/queue", 0,
              (int)rf.nowp_calls + rf.write_calls + rf.send_calls);
        check_ok("unconf sndbuf restore attempted",
                 rf.sndbuf_set_calls >= 2 && rf.sndbuf_get_calls >= 2);
        free(ir);
    }

    /* Committed ERR_SNAPSHOT: helper already closed raw/tcp/released lease. */
    reset_all();
    rf.seq_get_fail_at = 1;
    firc_d2_ir_t *ir = make_multi_ir(FIRC_D2_OP_MULTISPLIT, pos10, 1, 0, 1, 0);
    check_ok("snap ir", ir != NULL);
    if (ir == NULL) { return; }
    check("snap open", D2_OK, open_att(ir, 443, false));
    check("snap send", D2_SEND_OK, d2_attempt_send(&g_att, input, inlen, 1000));
    check("snap due", D2_OK, d2_attempt_due(&g_att, 1000, &next));
    check("snap no frame/suffix", 0, rf.send_calls + fio.send_calls);
    check_commit_abort("snapshot", D2_RESULT_LOCAL_ABORT);
    check("snap queue never written", 0, rf.write_calls);
    free(ir);

    /* Committed queue failures (short/zero/error): one write, abort, no retry. */
    for (int mode = 1; mode <= 4; mode++) {
        reset_all();
        rf.write_mode = mode;
        ir = make_multi_ir(FIRC_D2_OP_MULTISPLIT, pos10, 1, 0, 1, 0);
        check_ok("queue-fail ir", ir != NULL);
        if (ir == NULL) { return; }
        char label[48];
        snprintf(label, sizeof label, "queue-fail[%d]", mode);
        check(label, D2_OK, open_att(ir, 443, false));
        check(label, D2_SEND_OK, d2_attempt_send(&g_att, input, inlen, 1000));
        check(label, D2_OK, d2_attempt_due(&g_att, 1000, &next));
        check("queue single write only", 1, rf.write_calls);
        check("queue no raw frames", 0, rf.send_calls);
        check("queue no suffix", 0, fio.send_calls);
        check_commit_abort(label, D2_RESULT_LOCAL_ABORT);
        check("queue no exit/no-wp", 0, rf.nowp_calls);
        free(ir);
    }

    /* Committed ERR_NO_WP: never falls back to TCP_REPAIR_OFF (0). */
    reset_all();
    rf.fail_no_wp = true;
    ir = make_multi_ir(FIRC_D2_OP_MULTISPLIT, pos10, 1, 0, 1, 0);
    check_ok("nowp ir", ir != NULL);
    if (ir == NULL) { return; }
    check("nowp open", D2_OK, open_att(ir, 443, false));
    check("nowp send", D2_SEND_OK, d2_attempt_send(&g_att, input, inlen, 1000));
    check("nowp due", D2_OK, d2_attempt_due(&g_att, 1000, &next));
    check("nowp exit attempted", 1, rf.nowp_calls);
    check("nowp never TCP_REPAIR_OFF", 0, rf.off_zero_calls);
    check("nowp no raw frames", 0, rf.send_calls);
    check("nowp no suffix", 0, fio.send_calls);
    check_commit_abort("nowp", D2_RESULT_LOCAL_ABORT);
    free(ir);
}


static void test_restore_unconfirmed_lease_handoff(void) {
    const int32_t pos10[] = {10};
    int next = -1;

    /* Unconfirmed SO_SNDBUF restore after APPLIED: token handed to owner. */
    reset_all();
    rf.sndbuf_restore_bad = true;
    firc_d2_ir_t *ir = make_multi_ir(FIRC_D2_OP_MULTISPLIT, pos10, 1, 0, 1, 0);
    check_ok("handoff ir", ir != NULL);
    if (ir == NULL) { return; }
    check("handoff open", D2_OK, open_att(ir, 443, false));
    check("handoff send", D2_SEND_OK,
          d2_attempt_send(&g_att, HELLO_WWW, sizeof HELLO_WWW, 1000));
    check("handoff due", D2_OK, d2_attempt_due(&g_att, 1000, &next));
    check("handoff applied", D2_RESULT_APPLIED, d2_attempt_peek_result(&g_att));
    check("handoff fd open", FAKE_FD, d2_attempt_fd(&g_att));
    check_ok("handoff lease still active after unconfirmed restore",
             g_ledger.bytes_used == sizeof HELLO_WWW && g_ledger.leases_used == 1 &&
                 g_ledger.lease_acquires == 1 && g_ledger.lease_releases == 0);
    check_ok("handoff attempt holds lease token",
             d2_attempt_raw_lease_active(&g_att) && g_att.raw_lease_held &&
                 g_att.raw_lease_token.owner == &g_ledger &&
                 g_att.raw_lease_token.bytes == sizeof HELLO_WWW &&
                 g_att.raw_lease_token.active);
    check_ok("handoff raw socket closed before handoff",
             rf.raw_close_calls == 1 && !rf.raw_double_close && rf.tcp_close_calls == 0 &&
                 rf.sndbuf_current != 16);
    check_ok("handoff plan/data released", g_att.plan_q.used_bytes == 0 &&
                                               g_att.data_q.used_bytes == 0);
    check_pool_empty("handoff pool");
    /* Engine refuses close while an active lease token is untaken. */
    check("handoff close refuses untaken lease", D2_ERR_STATE,
          d2_attempt_close(&g_att, 10000));
    check_ok("handoff refusal keeps token/fd intact",
             d2_attempt_raw_lease_active(&g_att) && g_ledger.leases_used == 1 &&
                 g_ledger.bytes_used == sizeof HELLO_WWW && !g_att.closed &&
                 g_ledger.lease_release_rejects == 0);
    d2_raw_lease_t tok;
    memset(&tok, 0xaa, sizeof tok);
    check_ok("handoff take token true",
             d2_attempt_take_raw_lease(&g_att, &tok) && tok.owner == &g_ledger &&
                 tok.bytes == sizeof HELLO_WWW && tok.id != 0 && tok.active);
    check_ok("handoff attempt no longer active",
             !d2_attempt_raw_lease_active(&g_att) && !g_att.raw_lease_held);
    d2_raw_lease_t tok2;
    memset(&tok2, 0xaa, sizeof tok2);
    check_ok("handoff second take false zeroed",
             !d2_attempt_take_raw_lease(&g_att, &tok2) && tok2.owner == NULL &&
                 tok2.bytes == 0 && tok2.id == 0 && !tok2.active);
    check("handoff close after take", D2_OK, d2_attempt_close(&g_att, 10001));
    check("handoff close idempotent", D2_OK, d2_attempt_close(&g_att, 10002));
    check_ok("handoff ledger still held while fd open",
             g_ledger.bytes_used == sizeof HELLO_WWW && g_ledger.leases_used == 1 &&
                 g_ledger.lease_releases == 0 && fio.close_calls == 0);
    /* Owner closes TCP fd first, then releases the token exactly once. */
    check("handoff owner closes fd", 1, (fio_close(FAKE_FD), fio.close_calls));
    check("handoff owner release token", 1, d2_raw_lease_release(&g_ledger, &tok) ? 1 : 0);
    check_ok("handoff ledger clean after close+release",
             g_ledger.bytes_used == 0 && g_ledger.leases_used == 0 &&
                 g_ledger.lease_releases == 1 && g_ledger.lease_release_rejects == 0);
    check("handoff double release rejected", 0,
          d2_raw_lease_release(&g_ledger, &tok) ? 1 : 0);
    check_ok("handoff double release no underflow",
             g_ledger.bytes_used == 0 && g_ledger.leases_used == 0 &&
                 g_ledger.lease_release_rejects == 1);
    free(ir);

    /* Confirmed restore: lease already released, no token to take. */
    reset_all();
    ir = make_multi_ir(FIRC_D2_OP_MULTISPLIT, pos10, 1, 0, 1, 0);
    check_ok("confirmed ir", ir != NULL);
    if (ir == NULL) { return; }
    check("confirmed open", D2_OK, open_att(ir, 443, false));
    check("confirmed send", D2_SEND_OK,
          d2_attempt_send(&g_att, HELLO_WWW, sizeof HELLO_WWW, 1000));
    check("confirmed due", D2_OK, d2_attempt_due(&g_att, 1000, &next));
    check("confirmed applied", D2_RESULT_APPLIED, d2_attempt_peek_result(&g_att));
    check_ok("confirmed lease released, no token",
             !d2_attempt_raw_lease_active(&g_att) && g_ledger.leases_used == 0 &&
                 g_ledger.bytes_used == 0 && g_ledger.lease_releases == 1);
    check("confirmed take false", 0, d2_attempt_take_raw_lease(&g_att, &tok) ? 1 : 0);
    check("confirmed close ok", D2_OK, d2_attempt_close(&g_att, 10003));
    check_pool_empty("confirmed pool");
    free(ir);
}

static void test_finish_cancel_close(void) {
    const int32_t pos10[] = {10};
    const int32_t pos15[] = {1, 5};
    int next = -1;
    uint8_t input[128];
    size_t inlen = sizeof HELLO_WWW + SUFFIX18_LEN;
    memcpy(input, HELLO_WWW, sizeof HELLO_WWW);
    memcpy(input + sizeof HELLO_WWW, SUFFIX_STR, SUFFIX18_LEN);

    /* Finish before raw commit: clean NOT_APPLICABLE with original bytes. */
    reset_all();
    firc_d2_ir_t *ir = make_multi_ir(FIRC_D2_OP_MULTISPLIT, pos10, 1, 0, 1, 0);
    check_ok("finish-pre ir", ir != NULL);
    if (ir == NULL) { return; }
    check("finish-pre open", D2_OK, open_att(ir, 443, false));
    check("finish-pre send", D2_SEND_OK, d2_attempt_send(&g_att, input, inlen, 1000));
    check("finish-pre ready", D2_PHASE_READY_TO_COMMIT, d2_attempt_phase(&g_att));
    check("finish-pre finish", D2_OK, d2_attempt_finish(&g_att, 1000));
    check("finish-pre NA", D2_RESULT_NOT_APPLICABLE, d2_attempt_peek_result(&g_att));
    size_t olen = 0;
    const uint8_t *ob = d2_attempt_owned_bytes(&g_att, &olen);
    check_ok("finish-pre original bytes pristine",
             ob != NULL && olen == inlen && memcmp(ob, input, inlen) == 0);
    check_ok("finish-pre no socket/lease/send/shutdown",
             rf.socket_calls == 0 && g_ledger.lease_acquires == 0 && fio.send_calls == 0 &&
                 fio.shutdown_calls == 0);
    check_ok("finish-pre release", d2_attempt_owned_bytes_release(&g_att));
    check_pool_empty("finish-pre pool");
    check("finish-pre close", D2_OK, d2_attempt_close(&g_att, 11001));
    free(ir);

    /* Finish while raw frames are delayed: SHUT_WR deferred until APPLIED. */
    reset_all();
    ir = make_multi_ir(FIRC_D2_OP_MULTISPLIT, pos15, 2, 0, 1, 25);
    check_ok("finish-def ir", ir != NULL);
    if (ir == NULL) { return; }
    check("finish-def open", D2_OK, open_att(ir, 443, false));
    check("finish-def send", D2_SEND_OK,
          d2_attempt_send(&g_att, HELLO_WWW, sizeof HELLO_WWW, 1000));
    check("finish-def due1", D2_OK, d2_attempt_due(&g_att, 1000, &next));
    check("finish-def ready WAIT", 25, next);
    check("finish-def finish pending", D2_OK, d2_attempt_finish(&g_att, 1000));
    check("finish-def no shutdown yet", 0, fio.shutdown_calls);
    check("finish-def still none", D2_RESULT_NONE, d2_attempt_peek_result(&g_att));
    check("finish-def due 1025", D2_OK, d2_attempt_due(&g_att, 1025, &next));
    check("finish-def still no shutdown", 0, fio.shutdown_calls);
    check("finish-def due 1050", D2_OK, d2_attempt_due(&g_att, 1050, &next));
    check("finish-def applied", D2_RESULT_APPLIED, d2_attempt_peek_result(&g_att));
    check("finish-def shutdown once", 1, fio.shutdown_calls);
    check("finish-def SHUT_WR", SHUT_WR, fio.shutdown_how);
    check_ok("finish-def raw close before shutdown",
             ev_first(EV_RAW_CLOSE) >= 0 && ev_first(EV_SHUTDOWN) > ev_first(EV_RAW_CLOSE));
    check("finish-def finish again noop", D2_OK, d2_attempt_finish(&g_att, 1051));
    check("finish-def still one shutdown", 1, fio.shutdown_calls);
    check_applied_and_clean("finish-def");
    check("finish-def close", D2_OK, d2_attempt_close(&g_att, 11002));
    free(ir);

    /* Finish while suffix is blocked (EAGAIN): shutdown waits for suffix. */
    reset_all();
    ir = make_multi_ir(FIRC_D2_OP_MULTISPLIT, pos10, 1, 0, 1, 0);
    check_ok("finish-suf ir", ir != NULL);
    if (ir == NULL) { return; }
    fio_push(FIO_EAGAIN, 0, 0);
    check("finish-suf open", D2_OK, open_att(ir, 443, false));
    check("finish-suf send", D2_SEND_OK, d2_attempt_send(&g_att, input, inlen, 1000));
    check("finish-suf due1", D2_OK, d2_attempt_due(&g_att, 1000, &next));
    check("finish-suf next 0", 0, next);
    check("finish-suf none", D2_RESULT_NONE, d2_attempt_peek_result(&g_att));
    check("finish-suf raw closed", 1, rf.raw_close_calls);
    check("finish-suf finish", D2_OK, d2_attempt_finish(&g_att, 1000));
    check("finish-suf no shutdown yet", 0, fio.shutdown_calls);
    check("finish-suf due2", D2_OK, d2_attempt_due(&g_att, 1000, &next));
    check("finish-suf applied", D2_RESULT_APPLIED, d2_attempt_peek_result(&g_att));
    check("finish-suf suffix sent", SUFFIX18_LEN, (long)fio.sent_len);
    check_mem("finish-suf suffix bytes", SUFFIX_STR, fio.sent, SUFFIX18_LEN);
    check("finish-suf shutdown once", 1, fio.shutdown_calls);
    check_ok("finish-suf order raw close < suffix send < shutdown",
             ev_first(EV_RAW_CLOSE) >= 0 && ev_first(EV_IO_SEND) > ev_first(EV_RAW_CLOSE) &&
                 ev_first(EV_SHUTDOWN) > ev_last(EV_IO_SEND));
    check_applied_and_clean("finish-suf");
    check("finish-suf close", D2_OK, d2_attempt_close(&g_att, 11003));
    free(ir);

    /* Cancel while committed raw frames pending: CANCELLED + abort once. */
    reset_all();
    ir = make_multi_ir(FIRC_D2_OP_MULTISPLIT, pos15, 2, 0, 1, 25);
    check_ok("cancel ir", ir != NULL);
    if (ir == NULL) { return; }
    check("cancel open", D2_OK, open_att(ir, 443, false));
    check("cancel send", D2_SEND_OK,
          d2_attempt_send(&g_att, HELLO_WWW, sizeof HELLO_WWW, 1000));
    check("cancel due1", D2_OK, d2_attempt_due(&g_att, 1000, &next));
    check("cancel next 25", 25, next);
    check("cancel call", D2_OK, d2_attempt_cancel(&g_att, 1010));
    check("cancel result", D2_RESULT_CANCELLED, d2_attempt_peek_result(&g_att));
    check("cancel fd -1", -1, d2_attempt_fd(&g_att));
    size_t clen = 9;
    check_ok("cancel no owned bytes", d2_attempt_owned_bytes(&g_att, &clen) == NULL &&
                                          clen == 0);
    check_ok("cancel abort once",
             rf.raw_close_calls == 1 && !rf.raw_double_close && rf.tcp_close_calls == 1 &&
                 !rf.tcp_double_close && rf.linger_calls == 1 &&
                 rf.last_linger.l_onoff == 1 && rf.last_linger.l_linger == 0 &&
                 g_ledger.lease_acquires == 1 && g_ledger.lease_releases == 1 &&
                 g_ledger.bytes_used == 0 && g_ledger.leases_used == 0);
    check_ok("cancel no suffix/original/io close",
             fio.send_calls == 0 && fio.close_calls == 0 && fio.shutdown_calls == 0);
    check_pool_empty("cancel pool");
    check("cancel second rejected", D2_ERR_STATE, d2_attempt_cancel(&g_att, 1011));
    check("cancel close idempotent", D2_OK, d2_attempt_close(&g_att, 1012));
    check("cancel second close no double", D2_OK, d2_attempt_close(&g_att, 1013));
    check_ok("cancel still once", rf.raw_close_calls == 1 && rf.tcp_close_calls == 1 &&
                                      g_ledger.lease_releases == 1);
    free(ir);

    /* Close while committed raw frames pending: cancel path aborts once. */
    reset_all();
    ir = make_multi_ir(FIRC_D2_OP_MULTISPLIT, pos15, 2, 0, 1, 25);
    check_ok("close-active ir", ir != NULL);
    if (ir == NULL) { return; }
    check("close-active open", D2_OK, open_att(ir, 443, false));
    check("close-active send", D2_SEND_OK,
          d2_attempt_send(&g_att, HELLO_WWW, sizeof HELLO_WWW, 1000));
    check("close-active due1", D2_OK, d2_attempt_due(&g_att, 1000, &next));
    check("close-active close", D2_OK, d2_attempt_close(&g_att, 1010));
    check("close-active cancelled", D2_RESULT_CANCELLED, d2_attempt_peek_result(&g_att));
    check_ok("close-active abort once",
             rf.raw_close_calls == 1 && rf.tcp_close_calls == 1 && rf.linger_calls == 1 &&
                 g_ledger.lease_releases == 1 && fio.close_calls == 0 &&
                 fio.send_calls == 0);
    check_pool_empty("close-active pool");
    check("close-active idempotent", D2_OK, d2_attempt_close(&g_att, 1011));
    check_ok("close-active no double", rf.raw_close_calls == 1 && rf.tcp_close_calls == 1 &&
                                           g_ledger.lease_releases == 1);
    free(ir);

    /* Close active READY_TO_COMMIT raw (no raw socket yet): precommit cancel. */
    reset_all();
    ir = make_multi_ir(FIRC_D2_OP_MULTISPLIT, pos10, 1, 0, 1, 0);
    check_ok("close-ready ir", ir != NULL);
    if (ir == NULL) { return; }
    check("close-ready open", D2_OK, open_att(ir, 443, false));
    check("close-ready send", D2_SEND_OK,
          d2_attempt_send(&g_att, HELLO_WWW, sizeof HELLO_WWW, 1000));
    check("close-ready ready", D2_PHASE_READY_TO_COMMIT, d2_attempt_phase(&g_att));
    check("close-ready close", D2_OK, d2_attempt_close(&g_att, 1010));
    check("close-ready cancelled", D2_RESULT_CANCELLED, d2_attempt_peek_result(&g_att));
    check_ok("close-ready precommit close only",
             fio.close_calls == 1 && fio.last_closed_fd == FAKE_FD && fio.linger_set == 0 &&
                 rf.socket_calls == 0 && rf.tcp_close_calls == 0 &&
                 g_ledger.lease_acquires == 0 && g_ledger.fd_acquires == 0);
    check_pool_empty("close-ready pool");
    check("close-ready idempotent", D2_OK, d2_attempt_close(&g_att, 1011));
    check("close-ready still one close", 1, fio.close_calls);
    free(ir);
}

_Alignas(max_align_t) static uint8_t g_small_arena[1024];
_Alignas(max_align_t) static uint8_t g_mid_arena[96u * 1024u];

static void test_planning_wait_and_pool_accounting(void) {
    const int32_t pos10[] = {10};
    int next = -1;

    /* Plan allocation never fits: bounded admission wait, then clean expiry. */
    reset_base(g_small_arena, sizeof g_small_arena);
    firc_d2_ir_t *ir = make_multi_ir(FIRC_D2_OP_MULTISPLIT, pos10, 1, 0, 1, 0);
    check_ok("wait-timeout ir", ir != NULL);
    if (ir == NULL) { return; }
    check("wait-timeout open", D2_OK, open_att(ir, 443, false));
    check("wait-timeout send", D2_SEND_OK,
          d2_attempt_send(&g_att, HELLO_WWW, sizeof HELLO_WWW, 100));
    check("wait-timeout planning", D2_PHASE_PLANNING, d2_attempt_phase(&g_att));
    check("wait-timeout plan_wait", 1, g_att.plan_wait ? 1 : 0);
    check("wait-timeout no raw ops before plan", 0, rf.op_count);
    uint64_t now = 100;
    int zeros = 0;
    int calls = drive_terminal(&now, 60, &zeros);
    check_ok("wait-timeout bounded no zero spin", calls > 5 && calls < 30 && zeros == 0);
    check("wait-timeout expired at admit deadline", 1100, (long)now);
    check("wait-timeout clean result", D2_RESULT_LOCAL_ERROR_CLEAN,
          d2_attempt_peek_result(&g_att));
    check("wait-timeout no raw ops ever", 0, rf.op_count);
    check("wait-timeout fd pristine", FAKE_FD, d2_attempt_fd(&g_att));
    size_t olen = 0;
    const uint8_t *ob = d2_attempt_owned_bytes(&g_att, &olen);
    check_ok("wait-timeout original bytes",
             ob != NULL && olen == sizeof HELLO_WWW &&
                 memcmp(ob, HELLO_WWW, sizeof HELLO_WWW) == 0);
    check_ok("wait-timeout no socket/lease/send",
             rf.socket_calls == 0 && g_ledger.lease_acquires == 0 && fio.send_calls == 0);
    check_ok("wait-timeout release", d2_attempt_owned_bytes_release(&g_att));
    check_pool_empty("wait-timeout pool");
    check("wait-timeout close", D2_OK, d2_attempt_close(&g_att, 12001));
    free(ir);

    /* Plan fits but 64 KiB data grow waits; freeing room lets retry succeed. */
    reset_base(g_mid_arena, sizeof g_mid_arena);
    size_t fb = d2_pool_free_bytes(&g_pool);
    void *blocker = d2_pool_alloc(&g_pool, fb > 12000u ? fb - 12000u : fb / 2u);
    check_ok("wait-retry blocker", blocker != NULL);
    ir = make_multi_ir(FIRC_D2_OP_MULTISPLIT, pos10, 1, 0, 1, 0);
    check_ok("wait-retry ir", ir != NULL);
    if (ir == NULL) { return; }
    check("wait-retry open", D2_OK, open_att(ir, 443, false));
    check("wait-retry send", D2_SEND_OK,
          d2_attempt_send(&g_att, HELLO_WWW, sizeof HELLO_WWW, 100));
    check("wait-retry planning", D2_PHASE_PLANNING, d2_attempt_phase(&g_att));
    check("wait-retry plan_wait", 1, g_att.plan_wait ? 1 : 0);
    check_ok("wait-retry plan released on grow failure",
             g_att.raw_plan == NULL && g_att.plan_q.used_bytes == 0);
    check_ok("wait-retry attrs/plan/peer attempted once, no socket",
             rf_op_count(OPS_GETSOCKNAME) == 1 && rf_op_count(OPS_RECV_PEEK) == 1 &&
                 rf.socket_calls == 0 && g_ledger.lease_acquires == 0);
    check("wait-retry due early", D2_OK, d2_attempt_due(&g_att, 100, &next));
    check("wait-retry next 50", 50, next);
    check("wait-retry no raw socket in wait", 0, rf.socket_calls);
    check_ok("wait-retry release blocker", d2_pool_release(&g_pool, blocker));
    check("wait-retry due at 150", D2_OK, d2_attempt_due(&g_att, 150, &next));
    check("wait-retry ready", D2_PHASE_READY_TO_COMMIT, d2_attempt_phase(&g_att));
    check("wait-retry next 0", 0, next);
    check_ok("wait-retry attrs/plan/peer redone",
             rf_op_count(OPS_GETSOCKNAME) == 2 && rf_op_count(OPS_RECV_PEEK) == 2 &&
                 rf.socket_calls == 0 && g_ledger.lease_acquires == 0 &&
                 g_att.raw_plan != NULL && g_att.plan_q.used_bytes == sizeof(d2_raw_plan_t));
    d2_quota_stats_t dq;
    check_ok("wait-retry data quota 64KiB",
             d2_quota_get_stats(&g_att.data_q, &dq) && dq.used_bytes == D2_FLIGHT_MAX);
    check("wait-retry due commit", D2_OK, d2_attempt_due(&g_att, 150, &next));
    check("wait-retry applied", D2_RESULT_APPLIED, d2_attempt_peek_result(&g_att));
    check("wait-retry frames 2", 2, rf.frame_count);
    check_applied_and_clean("wait-retry");
    check("wait-retry close", D2_OK, d2_attempt_close(&g_att, 12002));
    free(ir);

    /* Attempt storage guard + per-attempt local ledger + default OS RNG. */
    check_ok("attempt struct bounded with raw scratch",
             sizeof(d2_attempt_t) >= D2_RAW_FRAME_MAX && sizeof(d2_attempt_t) <= 4096 &&
                 offsetof(d2_attempt_t, raw_frame) + D2_RAW_FRAME_MAX <=
                     sizeof(d2_attempt_t));
    reset_all();
    ir = make_multi_ir(FIRC_D2_OP_MULTISPLIT, pos10, 1, 0, 1, 0);
    check_ok("local-ledger ir", ir != NULL);
    if (ir == NULL) { return; }
    check("local-ledger open", D2_OK,
          open_att_cfg(ir, 443, false, &g_raw_ops, NULL, NULL));
    check_ok("local-ledger selected and os rng default",
             g_att.raw_ledger == &g_att.local_raw_ledger && g_att.rng != NULL &&
                 g_att.raw_ledger != &g_ledger);
    check("local-ledger send", D2_SEND_OK,
          d2_attempt_send(&g_att, HELLO_WWW, sizeof HELLO_WWW, 1000));
    check("local-ledger due", D2_OK, d2_attempt_due(&g_att, 1000, &next));
    check("local-ledger applied", D2_RESULT_APPLIED, d2_attempt_peek_result(&g_att));
    check_ok("local-ledger lifecycle exact",
             g_att.local_raw_ledger.lease_acquires == 1 &&
                 g_att.local_raw_ledger.lease_releases == 1 &&
                 g_att.local_raw_ledger.fd_acquires == 1 &&
                 g_att.local_raw_ledger.fd_releases == 1 &&
                 g_att.local_raw_ledger.bytes_used == 0 &&
                 g_att.local_raw_ledger.leases_used == 0 &&
                 g_att.local_raw_ledger.fds_used == 0 &&
                 g_att.local_raw_ledger.lease_release_rejects == 0 &&
                 g_att.local_raw_ledger.fd_release_rejects == 0);
    check_ok("local-ledger shared ledger untouched",
             g_ledger.lease_acquires == 0 && g_ledger.fd_acquires == 0);
    check("local-ledger close", D2_OK, d2_attempt_close(&g_att, 12003));
    check_pool_empty("local-ledger pool");
    free(ir);

    /* Default raw_ops_sys is wired when cfg.raw_ops is NULL (flow path). */
    reset_all();
    ir = make_flow_split_ir(FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO, 0, 0, 10, 0);
    check_ok("default-ops ir", ir != NULL);
    if (ir == NULL) { return; }
    check("default-ops open", D2_OK, open_att_cfg(ir, 443, false, NULL, &g_ledger, NULL));
    check_ok("default-ops points to sys table",
             g_att.raw_ops == &d2_raw_ops_sys && g_att.raw_ledger == &g_ledger);
    check("default-ops send", D2_SEND_OK,
          d2_attempt_send(&g_att, HELLO_WWW, sizeof HELLO_WWW, 1000));
    check("default-ops due", D2_OK, d2_attempt_due(&g_att, 1000, &next));
    check("default-ops applied", D2_RESULT_APPLIED, d2_attempt_peek_result(&g_att));
    check("default-ops close", D2_OK, d2_attempt_close(&g_att, 12004));
    free(ir);

    /* Incomplete injected raw ops: attrs read fails INVAL -> clean, no ops. */
    reset_all();
    d2_raw_ops_t bad = g_raw_ops;
    bad.socket = NULL;
    ir = make_multi_ir(FIRC_D2_OP_MULTISPLIT, pos10, 1, 0, 1, 0);
    check_ok("bad-raw-ops ir", ir != NULL);
    if (ir != NULL) {
        check("bad-raw-ops open", D2_OK, open_att_cfg(ir, 443, false, &bad, &g_ledger, rf_rng));
        check("bad-raw-ops send fatal", D2_SEND_FATAL,
              d2_attempt_send(&g_att, HELLO_WWW, sizeof HELLO_WWW, 1000));
        check("bad-raw-ops no raw op", 0, rf.op_count);
        check_clean_pristine("bad-raw-ops", HELLO_WWW, sizeof HELLO_WWW);
        free(ir);
    }
}

static void test_md5_rng_deltas_and_clean_suffix(void) {
    const int32_t pos10[] = {10};
    int next = -1;

    /* MD5 option bytes from injected RNG, stable per frame, fresh per frame. */
    reset_all();
    firc_d2_ir_t *ir = make_multi_ir(FIRC_D2_OP_MULTISPLIT, pos10, 1,
                                     FIRC_D2_STAGE_FLAG_TCP_MD5, 1, 0);
    check_ok("md5 ir", ir != NULL);
    if (ir == NULL) { return; }
    check("md5 open", D2_OK, open_att(ir, 443, false));
    check("md5 send", D2_SEND_OK,
          d2_attempt_send(&g_att, HELLO_WWW, sizeof HELLO_WWW, 1000));
    check("md5 due", D2_OK, d2_attempt_due(&g_att, 1000, &next));
    check("md5 applied", D2_RESULT_APPLIED, d2_attempt_peek_result(&g_att));
    check("md5 frames 2", 2, rf.frame_count);
    check("md5 rng called once per frame", 2, rf.rng_calls);
    check("md5 sender md5_calls 2", 2, (long)g_att.raw_sender.md5_calls);
    bool md5_ok = rf.frame_count == 2;
    for (int i = 0; i < rf.frame_count; i++) {
        const uint8_t *f = frame_at(i);
        if (f == NULL) { md5_ok = false; break; }
        /* 20 IP + 20 TCP + 20 MD5 = 60; data offset 10 words -> 0xA0. */
        if (rf.frame_len[i] < 60 || f[32] != 0xA0) { md5_ok = false; }
        if (f[40] != 19 || f[41] != 18) { md5_ok = false; }
        for (size_t k = 0; k < 16; k++) {
            if (f[42 + k] != (uint8_t)(rf.rng_seed + (uint8_t)(k * 7u))) { md5_ok = false; }
        }
        if (f[58] != 1 || f[59] != 1) { md5_ok = false; }
    }
    check_ok("md5 option bytes/golden pattern", md5_ok);
    check_applied_and_clean("md5");
    check("md5 close", D2_OK, d2_attempt_close(&g_att, 13001));
    free(ir);

    /* Default engine OS RNG works for MD5 when cfg.rng == NULL. */
    reset_all();
    ir = make_multi_ir(FIRC_D2_OP_MULTISPLIT, pos10, 1, FIRC_D2_STAGE_FLAG_TCP_MD5, 1, 0);
    check_ok("osrng ir", ir != NULL);
    if (ir == NULL) { return; }
    check("osrng open", D2_OK, open_att_cfg(ir, 443, false, &g_raw_ops, &g_ledger, NULL));
    check("osrng send", D2_SEND_OK,
          d2_attempt_send(&g_att, HELLO_WWW, sizeof HELLO_WWW, 1000));
    check("osrng due", D2_OK, d2_attempt_due(&g_att, 1000, &next));
    check("osrng applied", D2_RESULT_APPLIED, d2_attempt_peek_result(&g_att));
    check("osrng frames 2", 2, rf.frame_count);
    check("osrng fake rng not called", 0, rf.rng_calls);
    check("osrng md5 option kind", 19, frame_at(0) != NULL ? frame_at(0)[40] : -1);
    check_applied_and_clean("osrng");
    check("osrng close", D2_OK, d2_attempt_close(&g_att, 13002));
    free(ir);

    /* Payload mismatch: raw-required TLS-only profile on HTTP request -> clean NA. */
    reset_all();
    ir = make_multi_ir(FIRC_D2_OP_MULTISPLIT, pos10, 1, 0, 1, 0);
    check_ok("payload ir", ir != NULL);
    if (ir == NULL) { return; }
    check("payload open", D2_OK, open_att(ir, 443, false));
    check("payload send fatal", D2_SEND_FATAL,
          d2_attempt_send(&g_att, HTTP_REQ, HTTP_REQ_LEN, 1000));
    check("payload NA", D2_RESULT_NOT_APPLICABLE, d2_attempt_peek_result(&g_att));
    check_ok("payload mismatch no raw ops",
             rf.op_count == 0 && rf.socket_calls == 0 && g_ledger.lease_acquires == 0);
    size_t olen = 0;
    const uint8_t *ob = d2_attempt_owned_bytes(&g_att, &olen);
    check_ok("payload pristine HTTP bytes",
             ob != NULL && olen == HTTP_REQ_LEN && memcmp(ob, HTTP_REQ, HTTP_REQ_LEN) == 0);
    check_ok("payload release", d2_attempt_owned_bytes_release(&g_att));
    check_pool_empty("payload pool");
    check("payload close", D2_OK, d2_attempt_close(&g_att, 13003));
    free(ir);

    /* Clean refusal with hello+suffix returns all original bytes pristine. */
    reset_all();
    rf.fail_ttl = true;
    ir = make_multi_ir(FIRC_D2_OP_MULTISPLIT, pos10, 1, 0, 1, 0);
    check_ok("clean-suffix ir", ir != NULL);
    if (ir == NULL) { return; }
    uint8_t input[128];
    size_t inlen = sizeof HELLO_WWW + SUFFIX18_LEN;
    memcpy(input, HELLO_WWW, sizeof HELLO_WWW);
    memcpy(input + sizeof HELLO_WWW, SUFFIX_STR, SUFFIX18_LEN);
    check("clean-suffix open", D2_OK, open_att(ir, 443, false));
    check("clean-suffix send fatal", D2_SEND_FATAL,
          d2_attempt_send(&g_att, input, inlen, 1000));
    check("clean-suffix no send", 0, fio.send_calls);
    check_clean_pristine("clean-suffix", input, inlen);
    free(ir);
}

static void test_relay_zero_copy_after_raw(void) {
    const int32_t pos10[] = {10};
    int next = -1;
    reset_all();
    firc_d2_ir_t *ir = make_multi_ir(FIRC_D2_OP_MULTISPLIT, pos10, 1, 0, 1, 0);
    check_ok("relay ir", ir != NULL);
    if (ir == NULL) { return; }
    check("relay open", D2_OK, open_att(ir, 443, false));
    check("relay send", D2_SEND_OK,
          d2_attempt_send(&g_att, HELLO_WWW, sizeof HELLO_WWW, 1000));
    check("relay due", D2_OK, d2_attempt_due(&g_att, 1000, &next));
    check("relay applied", D2_RESULT_APPLIED, d2_attempt_peek_result(&g_att));
    check("relay fd is tcp fd", FAKE_FD, d2_attempt_fd(&g_att));
    check("relay raw fd was internal", RAW_FD_BASE, rf.last_raw_closed_fd);
    d2_pool_stats_t before, after;
    (void)d2_pool_get_stats(&g_pool, &before);
    int ops_before = rf.op_count;
    int sendto_before = rf.send_calls;
    int fio_sends_before = fio.send_calls;
    static const uint8_t relay_msg[] = "raw-relay-direct-payload";
    ssize_t sn = d2_attempt_relay_send(&g_att, relay_msg, sizeof relay_msg - 1u);
    check("relay send count", sizeof relay_msg - 1u, (long)sn);
    check_ok("relay send pointer identity", fio.last_send_ptr == relay_msg);
    check("relay send normal socket count", fio_sends_before + 1, fio.send_calls);
    check("relay send bytes", sizeof relay_msg - 1u, (long)fio.sent_len);
    check_mem("relay send exact", relay_msg, fio.sent, sizeof relay_msg - 1u);
    fio.recv_len = 7;
    memcpy(fio.recv_data, "resp123", 7);
    uint8_t rbuf[16];
    ssize_t rn = d2_attempt_relay_recv(&g_att, rbuf, sizeof rbuf);
    check("relay recv count", 7, (long)rn);
    check_mem("relay recv bytes", "resp123", rbuf, 7);
    (void)d2_pool_get_stats(&g_pool, &after);
    check_ok("relay no pool alloc/release",
             before.alloc_calls == after.alloc_calls &&
                 before.release_calls == after.release_calls && after.used_bytes == 0 &&
                 after.live_blocks == 0);
    check_ok("relay no raw ops/frames",
             rf.op_count == ops_before && rf.send_calls == sendto_before);
    check("relay due -2", -2, (d2_attempt_due(&g_att, 2000, &next), next));
    check("relay step rejected", D2_ERR_STATE, d2_attempt_step(&g_att, 2000));
    check("relay engine send rejected", D2_SEND_INVAL,
          d2_attempt_send(&g_att, (const uint8_t *)"x", 1, 2000));
    check("relay finish shutdown", D2_OK, d2_attempt_finish(&g_att, 2001));
    check("relay finish shutdown once", 1, fio.shutdown_calls);
    check("relay finish twice", D2_OK, d2_attempt_finish(&g_att, 2002));
    check("relay finish still once", 1, fio.shutdown_calls);
    check("relay close", D2_OK, d2_attempt_close(&g_att, 2003));
    check("relay close no fd close", 0, fio.close_calls);
    check("relay close idempotent", D2_OK, d2_attempt_close(&g_att, 2004));
    check("relay owner close", 1, (fio_close(FAKE_FD), fio.close_calls));
    free(ir);
}

int main(void) {
    test_flow_and_ipv6();
    test_mixed_profiles_execution();
    test_attrs_order_and_failures();
    test_plan_statuses_and_peer();
    test_pmtu_and_ts_plan_fields();
    test_socket_open_failures();
    test_happy_path_full();
    test_suffix_and_afterflight();
    test_sender_progress();
    test_deadline_and_send_errors();
    test_repair_clean_failures();
    test_repair_unconfirmed_and_committed_failures();
    test_restore_unconfirmed_lease_handoff();
    test_finish_cancel_close();
    test_planning_wait_and_pool_accounting();
    test_md5_rng_deltas_and_clean_suffix();
    test_relay_zero_copy_after_raw();
    return unit_done("d2_raw_enginematch");
}
