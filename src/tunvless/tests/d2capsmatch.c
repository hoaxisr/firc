#if defined(__linux__)
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#endif

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>

#include "unit.h"
#include "desync2/d2.h"
#include "desync2/d2caps.h"

/*
 * Fake caps ops: simulates a loopback TCP connected pair and records every
 * callback so tests can assert exact call order, arguments, cleanup and that
 * no probe fd is left open.  No real privileges/network are needed.
 */

#define FAKE_FD_BASE 100
#define FAKE_MAX_FD 8
#define FAKE_LOG_MAX 64

enum fake_call_kind {
    FK_SOCKET = 1,
    FK_SETSOCKOPT,
    FK_GETSOCKOPT,
    FK_BIND,
    FK_LISTEN,
    FK_ACCEPT,
    FK_CONNECT,
    FK_GETSOCKNAME,
    FK_CLOSE
};

typedef struct fake_call {
    int kind;
    int fd;
    int a;
    int b;
    int c;
    int val;
    int len;
} fake_call_t;

typedef struct fake_caps {
    int next_fd;
    int raw_fd;
    int listen_fd;
    int client_fd;
    int server_fd;
    int fail_socket_call; /* 1-based socket() call number to fail, 0 none */
    int socket_calls;
    bool fail_hdrincl;
    bool fail_bind;
    bool fail_listen;
    bool fail_getsockname;
    bool fail_connect;
    bool fail_accept;
    bool fail_repair_on;
    bool fail_queue;
    bool fail_seq;
    int seq_len;          /* returned optlen for TCP_QUEUE_SEQ (default 4) */
    bool fail_no_wp;
    bool close_returns_error;
    bool bad_family;
    bool bad_port;
    bool short_addr_len;
    int repair_on_calls;
    int queue_calls;
    int seq_calls;
    int nowp_calls;
    int off_zero_calls;
    int off_fallback_calls;
    int open_fds[FAKE_MAX_FD];
    int close_calls[FAKE_MAX_FD];
    int total_sockets;
    int in_hdrincl_ok;
    fake_call_t log[FAKE_LOG_MAX];
    int log_count;
} fake_caps_t;

static fake_caps_t fc;

static void fc_log(int kind, int fd, int a, int b, int c, int val, int len) {
    if (fc.log_count < FAKE_LOG_MAX) {
        fake_call_t *e = &fc.log[fc.log_count++];
        e->kind = kind;
        e->fd = fd;
        e->a = a;
        e->b = b;
        e->c = c;
        e->val = val;
        e->len = len;
    }
}

static void fc_reset(void) {
    memset(&fc, 0, sizeof fc);
    fc.next_fd = FAKE_FD_BASE;
    fc.raw_fd = -1;
    fc.listen_fd = -1;
    fc.client_fd = -1;
    fc.server_fd = -1;
    fc.seq_len = (int)sizeof(uint32_t);
}

static int fc_index(int fd) {
    int idx = fd - FAKE_FD_BASE;
    return idx >= 0 && idx < FAKE_MAX_FD ? idx : -1;
}

static int fc_alloc_fd(void) {
    int fd = fc.next_fd++;
    int idx = fc_index(fd);
    if (idx < 0) { return -1; }
    fc.open_fds[idx] = 1;
    return fd;
}

static int fake_socket(int domain, int type, int protocol) {
    fc.socket_calls++;
    fc_log(FK_SOCKET, -1, domain, type, protocol, 0, 0);
    if (fc.fail_socket_call == fc.socket_calls) {
        errno = EPERM;
        return -1;
    }
    if (domain != AF_INET) {
        errno = EAFNOSUPPORT;
        return -1;
    }
    if ((type & 0xff) == SOCK_RAW && protocol == IPPROTO_TCP) {
        int fd = fc_alloc_fd();
        if (fd < 0) { errno = EMFILE; return -1; }
        fc.raw_fd = fd;
        fc.total_sockets++;
        return fd;
    }
    if ((type & 0xff) == SOCK_STREAM && protocol == 0) {
        int fd = fc_alloc_fd();
        if (fd < 0) { errno = EMFILE; return -1; }
        fc.total_sockets++;
        if (fc.listen_fd < 0) {
            fc.listen_fd = fd;
        } else {
            fc.client_fd = fd;
        }
        return fd;
    }
    errno = EINVAL;
    return -1;
}

static int fake_setsockopt(int fd, int level, int optname, const void *optval, socklen_t optlen) {
    int val = -999;
    if (optval != NULL && optlen >= sizeof(int)) {
        int v = 0;
        memcpy(&v, optval, sizeof v);
        val = v;
    }
    fc_log(FK_SETSOCKOPT, fd, level, optname, 0, val, (int)optlen);
    if (level == IPPROTO_IP && optname == IP_HDRINCL) {
        if (fc.raw_fd != fd || fc.fail_hdrincl || val != 1 || optlen != sizeof(int)) {
            errno = EPERM;
            return -1;
        }
        fc.in_hdrincl_ok = 1;
        return 0;
    }
    if (level == IPPROTO_TCP && optname == TCP_REPAIR) {
        if (val == TCP_REPAIR_ON) {
            fc.repair_on_calls++;
            if (fd != fc.client_fd || fc.fail_repair_on) {
                errno = EPERM;
                return -1;
            }
            return 0;
        }
        if (val == TCP_REPAIR_OFF_NO_WP) {
            fc.nowp_calls++;
            if (fd != fc.client_fd || fc.fail_no_wp || optlen != sizeof(int)) {
                errno = EINVAL;
                return -1;
            }
            return 0;
        }
        if (val == TCP_REPAIR_OFF) {
            fc.off_zero_calls++;
            return 0; /* pretend ordinary OFF works: probe must never use it */
        }
        errno = EINVAL;
        return -1;
    }
    if (level == IPPROTO_TCP && optname == TCP_REPAIR_QUEUE) {
        fc.queue_calls++;
        if (fd != fc.client_fd || fc.fail_queue || (val != TCP_SEND_QUEUE && val != TCP_RECV_QUEUE)) {
            errno = EINVAL;
            return -1;
        }
        return 0;
    }
    errno = ENOPROTOOPT;
    return -1;
}

static int fake_getsockopt(int fd, int level, int optname, void *optval, socklen_t *optlen) {
    fc_log(FK_GETSOCKOPT, fd, level, optname, 0, 0, optlen != NULL ? (int)*optlen : -1);
    if (level != IPPROTO_TCP || optname != TCP_QUEUE_SEQ || optval == NULL || optlen == NULL ||
        fd != fc.client_fd || fc.fail_seq || *optlen < sizeof(uint32_t)) {
        errno = EINVAL;
        return -1;
    }
    fc.seq_calls++;
    uint32_t seq = 0x11223344u + (uint32_t)fc.seq_calls;
    memcpy(optval, &seq, sizeof seq);
    *optlen = (socklen_t)fc.seq_len;
    return 0;
}

static int fake_bind(int fd, const struct sockaddr *addr, socklen_t len) {
    fc_log(FK_BIND, fd, 0, 0, 0, 0, (int)len);
    if (fd != fc.listen_fd || addr == NULL || len < (socklen_t)sizeof(struct sockaddr_in) ||
        fc.fail_bind) {
        errno = EADDRINUSE;
        return -1;
    }
    const struct sockaddr_in *a = (const struct sockaddr_in *)(const void *)addr;
    if (a->sin_family != AF_INET || a->sin_addr.s_addr != htonl(INADDR_LOOPBACK) ||
        a->sin_port != 0) {
        errno = EINVAL;
        return -1;
    }
    return 0;
}

static int fake_listen(int fd, int backlog) {
    fc_log(FK_LISTEN, fd, backlog, 0, 0, 0, 0);
    if (fd != fc.listen_fd || backlog < 1 || fc.fail_listen) {
        errno = EOPNOTSUPP;
        return -1;
    }
    return 0;
}

static int fake_getsockname(int fd, struct sockaddr *addr, socklen_t *len) {
    fc_log(FK_GETSOCKNAME, fd, 0, 0, 0, 0, len != NULL ? (int)*len : -1);
    if (fd != fc.listen_fd || addr == NULL || len == NULL || fc.fail_getsockname) {
        errno = EBADF;
        return -1;
    }
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = fc.bad_family ? AF_INET6 : AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = fc.bad_port ? 0 : htons(54321);
    size_t n = sizeof a;
    if (len != NULL) { n = (size_t)*len < sizeof a ? (size_t)*len : sizeof a; }
    if (n > sizeof a) { n = sizeof a; }
    memcpy(addr, &a, n);
    *len = fc.short_addr_len ? (socklen_t)(sizeof a - 4u) : (socklen_t)sizeof a;
    return 0;
}

static int fake_connect(int fd, const struct sockaddr *addr, socklen_t len) {
    fc_log(FK_CONNECT, fd, 0, 0, 0, 0, (int)len);
    if (addr == NULL || len < (socklen_t)sizeof(struct sockaddr_in) || fc.fail_connect) {
        errno = ECONNREFUSED;
        return -1;
    }
    const struct sockaddr_in *a = (const struct sockaddr_in *)(const void *)addr;
    if (fd != fc.client_fd || a->sin_family != AF_INET ||
        a->sin_addr.s_addr != htonl(INADDR_LOOPBACK) || a->sin_port != htons(54321)) {
        errno = EINVAL;
        return -1;
    }
    return 0;
}

static int fake_accept(int fd, struct sockaddr *addr, socklen_t *len) {
    fc_log(FK_ACCEPT, fd, addr != NULL ? 1 : 0, len != NULL ? 1 : 0, 0, 0, 0);
    if (fd != fc.listen_fd || fc.fail_accept) {
        errno = EAGAIN;
        return -1;
    }
    int sfd = fc_alloc_fd();
    if (sfd < 0) {
        errno = EMFILE;
        return -1;
    }
    fc.server_fd = sfd;
    fc.total_sockets++;
    return sfd;
}

static int fake_close(int fd) {
    fc_log(FK_CLOSE, fd, 0, 0, 0, 0, 0);
    int idx = fc_index(fd);
    if (idx < 0 || fc.open_fds[idx] == 0) {
        errno = EBADF;
        return -1;
    }
    fc.open_fds[idx] = 0;
    fc.close_calls[idx]++;
    if (fc.close_returns_error) {
        errno = EIO;
        return -1;
    }
    return 0;
}

static d2_caps_ops_t fake_ops(void) {
    d2_caps_ops_t ops;
    ops.socket = fake_socket;
    ops.setsockopt = fake_setsockopt;
    ops.getsockopt = fake_getsockopt;
    ops.bind = fake_bind;
    ops.listen = fake_listen;
    ops.accept = fake_accept;
    ops.connect = fake_connect;
    ops.getsockname = fake_getsockname;
    ops.close = fake_close;
    return ops;
}

static void check_ok(const char *what, int cond) {
    check(what, 1, cond ? 1 : 0);
}

/* Every fd created by fake_socket must be closed exactly once and no fd may
 * remain open (independent of how far the probe got). */
static void check_fds_closed(const char *tag) {
    char w[128];
    int all_ok = 1;
    int total_closes = 0;
    for (int i = 0; i < FAKE_MAX_FD; i++) {
        int created = FAKE_FD_BASE + i < fc.next_fd;
        if (created && (fc.open_fds[i] != 0 || fc.close_calls[i] != 1)) { all_ok = 0; }
        total_closes += fc.close_calls[i];
    }
    snprintf(w, sizeof w, "%s: all created fds closed exactly once", tag);
    check_ok(w, all_ok);
    snprintf(w, sizeof w, "%s: open fd count zero", tag);
    check(w, 0, total_closes - fc.total_sockets);
}

static int count_kind(int kind) {
    int n = 0;
    for (int i = 0; i < fc.log_count; i++) {
        if (fc.log[i].kind == kind) { n++; }
    }
    return n;
}

static int find_setsockopt_val(int optname) {
    for (int i = 0; i < fc.log_count; i++) {
        if (fc.log[i].kind == FK_SETSOCKOPT && fc.log[i].b == optname) { return fc.log[i].val; }
    }
    return -9999;
}

static int find_setsockopt_val_last(int optname, int level) {
    for (int i = fc.log_count - 1; i >= 0; i--) {
        if (fc.log[i].kind == FK_SETSOCKOPT && fc.log[i].b == optname &&
            fc.log[i].a == level) {
            return fc.log[i].val;
        }
    }
    return -9999;
}

static void test_success(void) {
    fc_reset();
    d2_caps_ops_t ops = fake_ops();
    d2_caps_t caps;
    memset(&caps, 0xAA, sizeof caps);
    check("success: probe rc ok", D2_OK, d2_caps_probe(&ops, &caps));
    check("success: probed flag", 1, caps.probed ? 1 : 0);
    check("success: bits", D2_CAP_FLOW_STREAM | D2_CAP_RAW_IPV4 | D2_CAP_TCP_REPAIR_SENDQ |
                               D2_CAP_REPAIR_NO_WP,
          (long)caps.bits);
    check("success: diag flags", 1,
          caps.raw_socket_ok && caps.repair_on_ok && caps.repair_sendq_ok &&
                  caps.repair_no_wp_ok);
    check_ok("success: raw usable", d2_caps_raw_usable(&caps));
    check_ok("success: satisfy raw req", d2_caps_satisfy(&caps, FIRC_D2_REQ_RAW_MASK | FIRC_D2_REQ_FLOW_STREAM));
    check("success: missing bits", 0, (long)d2_caps_missing_bits(&caps, FIRC_D2_REQ_RAW_MASK));
    char why[128] = "junk";
    check_ok("success: reason ok", d2_caps_missing_reason(&caps, FIRC_D2_REQ_RAW_MASK | FIRC_D2_REQ_FLOW_STREAM, why, sizeof why));
    check_str("success: reason text", "ok", why);
    check("success: raw socket count", 4, fc.total_sockets);
    check("success: IP_HDRINCL set once with 1", 1, fc.in_hdrincl_ok);
    check("success: IP_HDRINCL value", 1, find_setsockopt_val(IP_HDRINCL));
    check("success: repair ON calls", 1, fc.repair_on_calls);
    check("success: repair queue calls", 1, fc.queue_calls);
    check("success: queue seq calls", 1, fc.seq_calls);
    check("success: NO_WP calls", 1, fc.nowp_calls);
    check("success: TCP_REPAIR ON value 1", 1, find_setsockopt_val(TCP_REPAIR));
    check("success: last TCP_REPAIR call is NO_WP (-1)", TCP_REPAIR_OFF_NO_WP,
          find_setsockopt_val_last(TCP_REPAIR, IPPROTO_TCP));
    check("success: ordinary OFF never called", 0, fc.off_zero_calls);
    check("success: bind/listen/connect/accept each once", 4,
          count_kind(FK_BIND) + count_kind(FK_LISTEN) + count_kind(FK_CONNECT) + count_kind(FK_ACCEPT));
    check_fds_closed("success");
    /* No probe fd is still open even though raw carried the first fd id. */
    check("success: raw fd closed", 1, fc.raw_fd >= 0 && fc.close_calls[fc_index(fc.raw_fd)] == 1);
    /* Every op except the first raw socket() targeted this probe's own fds. */
    int foreign = 0;
    for (int i = 0; i < fc.log_count; i++) {
        int fd = fc.log[i].fd;
        if (fd >= 0 && fc_index(fd) < 0) { foreign++; }
    }
    check("success: no foreign/user fd touched", 0, foreign);
}

static void test_raw_failures(void) {
    /* Raw socket creation fails EPERM: repair probe still runs independently. */
    fc_reset();
    fc.fail_socket_call = 1;
    d2_caps_ops_t ops = fake_ops();
    d2_caps_t caps;
    check("raw sock fail: probe rc ok", D2_OK, d2_caps_probe(&ops, &caps));
    check("raw sock fail: no RAW bit", 0, (long)(caps.bits & D2_CAP_RAW_IPV4));
    check("raw sock fail: SENDQ bit", D2_CAP_TCP_REPAIR_SENDQ,
          (long)(caps.bits & D2_CAP_TCP_REPAIR_SENDQ));
    check("raw sock fail: NO_WP bit", D2_CAP_REPAIR_NO_WP, (long)(caps.bits & D2_CAP_REPAIR_NO_WP));
    check_ok("raw sock fail: not raw usable", !d2_caps_raw_usable(&caps));
    check_ok("raw sock fail: raw req unsatisfied", !d2_caps_satisfy(&caps, FIRC_D2_REQ_RAW_MASK));
    check("raw sock fail: missing raw bit", D2_CAP_RAW_IPV4,
          (long)d2_caps_missing_bits(&caps, FIRC_D2_REQ_RAW_MASK));
    char why[128] = "";
    check_ok("raw sock fail: reason false", !d2_caps_missing_reason(&caps, FIRC_D2_REQ_RAW_MASK, why, sizeof why));
    check_str("raw sock fail: reason text", "missing capabilities: raw_ipv4", why);
    check("raw sock fail: three stream probe fds closed", 3, count_kind(FK_CLOSE));
    check_fds_closed("raw sock fail");

    /* IP_HDRINCL rejected: raw fd is still closed. */
    fc_reset();
    fc.fail_hdrincl = true;
    check("hdrincl fail: probe rc ok", D2_OK, d2_caps_probe(&ops, &caps));
    check("hdrincl fail: no RAW bit", 0, (long)(caps.bits & D2_CAP_RAW_IPV4));
    check("hdrincl fail: raw socket closed", 1,
          fc.raw_fd >= 0 && fc.close_calls[fc_index(fc.raw_fd)] == 1);
    check_fds_closed("hdrincl fail");
}

static void test_repair_failures(void) {
    d2_caps_ops_t ops = fake_ops();
    d2_caps_t caps;

    /* TCP_REPAIR ON rejected (EPERM): no queue/seq/exit calls, fds closed. */
    fc_reset();
    fc.fail_repair_on = true;
    check("repair on fail: rc ok", D2_OK, d2_caps_probe(&ops, &caps));
    check("repair on fail: bits", D2_CAP_FLOW_STREAM | D2_CAP_RAW_IPV4, (long)caps.bits);
    check("repair on fail: no queue call", 0, fc.queue_calls);
    check("repair on fail: no seq call", 0, fc.seq_calls);
    check("repair on fail: no NO_WP call", 0, fc.nowp_calls);
    check("repair on fail: no OFF call", 0, fc.off_zero_calls);
    check("repair on fail: diagnostics", 1,
          caps.raw_socket_ok && !caps.repair_on_ok && !caps.repair_sendq_ok && !caps.repair_no_wp_ok);
    check_fds_closed("repair on fail");

    /* Missing NO_WP: ordinary TCP_REPAIR_OFF would succeed but is never tried. */
    fc_reset();
    fc.fail_no_wp = true;
    check("no_wp fail: rc ok", D2_OK, d2_caps_probe(&ops, &caps));
    check("no_wp fail: bits", D2_CAP_FLOW_STREAM | D2_CAP_RAW_IPV4 | D2_CAP_TCP_REPAIR_SENDQ,
          (long)caps.bits);
    check("no_wp fail: NO_WP attempted once", 1, fc.nowp_calls);
    check("no_wp fail: ordinary OFF never called", 0, fc.off_zero_calls);
    check_ok("no_wp fail: not raw usable", !d2_caps_raw_usable(&caps));
    check("no_wp fail: missing NO_WP bit", D2_CAP_REPAIR_NO_WP,
          (long)d2_caps_missing_bits(&caps, FIRC_D2_REQ_RAW_MASK));
    char why[128] = "";
    check_ok("no_wp fail: reason false", !d2_caps_missing_reason(&caps, FIRC_D2_REQ_RAW_MASK, why, sizeof why));
    check_str("no_wp fail: reason text", "missing capabilities: repair_no_wp", why);
    check_fds_closed("no_wp fail");

    /* Queue select fails: SENDQ absent, NO_WP still probed/absent? It succeeds. */
    fc_reset();
    fc.fail_queue = true;
    check("queue fail: rc ok", D2_OK, d2_caps_probe(&ops, &caps));
    check("queue fail: no SENDQ bit", 0, (long)(caps.bits & D2_CAP_TCP_REPAIR_SENDQ));
    check("queue fail: NO_WP bit present", D2_CAP_REPAIR_NO_WP, (long)(caps.bits & D2_CAP_REPAIR_NO_WP));
    check("queue fail: seq not read", 0, fc.seq_calls);
    check("queue fail: NO_WP still attempted", 1, fc.nowp_calls);
    check_ok("queue fail: not raw usable", !d2_caps_raw_usable(&caps));
    check_fds_closed("queue fail");

    /* TCP_QUEUE_SEQ getsockopt fails: SENDQ absent. */
    fc_reset();
    fc.fail_seq = true;
    check("seq fail: rc ok", D2_OK, d2_caps_probe(&ops, &caps));
    check("seq fail: no SENDQ bit", 0, (long)(caps.bits & D2_CAP_TCP_REPAIR_SENDQ));
    check("seq fail: NO_WP bit present", D2_CAP_REPAIR_NO_WP, (long)(caps.bits & D2_CAP_REPAIR_NO_WP));
    check("seq fail: no ordinary OFF", 0, fc.off_zero_calls);
    check_fds_closed("seq fail");

    /* TCP_QUEUE_SEQ returns a short optlen: SENDQ absent. */
    fc_reset();
    fc.seq_len = 2;
    check("seq short: rc ok", D2_OK, d2_caps_probe(&ops, &caps));
    check("seq short: no SENDQ bit", 0, (long)(caps.bits & D2_CAP_TCP_REPAIR_SENDQ));
    check_fds_closed("seq short");

    /* close() reporting an error still never leaks/fails the probe logic. */
    fc_reset();
    fc.close_returns_error = true;
    check("close err: rc ok", D2_OK, d2_caps_probe(&ops, &caps));
    check("close err: all caps still determined", D2_CAP_FLOW_STREAM | D2_CAP_RAW_IPV4 |
                                                     D2_CAP_TCP_REPAIR_SENDQ | D2_CAP_REPAIR_NO_WP,
          (long)caps.bits);
    check_fds_closed("close err");
}

static void test_loopback_failures(void) {
    d2_caps_ops_t ops = fake_ops();
    d2_caps_t caps;
    struct {
        const char *name;
        int fail_socket_call;
        bool fail_bind;
        bool fail_listen;
        bool fail_getsockname;
        bool fail_connect;
        bool fail_accept;
        bool bad_family;
        bool short_addr_len;
    } cases[] = {
        {"listen socket fails", 2, false, false, false, false, false, false, false},
        {"bind fails", 0, true, false, false, false, false, false, false},
        {"listen fails", 0, false, true, false, false, false, false, false},
        {"getsockname fails", 0, false, false, true, false, false, false, false},
        {"client socket fails", 3, false, false, false, false, false, false, false},
        {"connect fails", 0, false, false, false, true, false, false, false},
        {"accept fails", 0, false, false, false, false, true, false, false},
        {"getsockname non-AF_INET", 0, false, false, false, false, false, true, false},
        {"getsockname short len", 0, false, false, false, false, false, false, true},
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        fc_reset();
        fc.fail_socket_call = cases[i].fail_socket_call;
        fc.fail_bind = cases[i].fail_bind;
        fc.fail_listen = cases[i].fail_listen;
        fc.fail_getsockname = cases[i].fail_getsockname;
        fc.fail_connect = cases[i].fail_connect;
        fc.fail_accept = cases[i].fail_accept;
        fc.bad_family = cases[i].bad_family;
        fc.short_addr_len = cases[i].short_addr_len;
        check("loopback fail: probe rc ok", D2_OK, d2_caps_probe(&ops, &caps));
        char w[128];
        snprintf(w, sizeof w, "loopback fail (%s): only FLOW+RAW bits", cases[i].name);
        check(w, D2_CAP_FLOW_STREAM | D2_CAP_RAW_IPV4, (long)caps.bits);
        snprintf(w, sizeof w, "loopback fail (%s): no queue/seq/no_wp calls", cases[i].name);
        check(w, 0, fc.queue_calls + fc.seq_calls + fc.nowp_calls + fc.off_zero_calls);
        check_fds_closed(cases[i].name);
    }
}

/* ENOSYS table behaves like a non-Linux stub: every callback fails. */
static int enosys_socket(int d, int t, int p) { (void)d; (void)t; (void)p; errno = ENOSYS; return -1; }
static int enosys_setsockopt(int fd, int l, int o, const void *v, socklen_t n) {
    (void)fd; (void)l; (void)o; (void)v; (void)n; errno = ENOSYS; return -1;
}
static int enosys_getsockopt(int fd, int l, int o, void *v, socklen_t *n) {
    (void)fd; (void)l; (void)o; (void)v; (void)n; errno = ENOSYS; return -1;
}
static int enosys_bind(int fd, const struct sockaddr *a, socklen_t n) {
    (void)fd; (void)a; (void)n; errno = ENOSYS; return -1;
}
static int enosys_listen(int fd, int b) { (void)fd; (void)b; errno = ENOSYS; return -1; }
static int enosys_accept(int fd, struct sockaddr *a, socklen_t *n) {
    (void)fd; (void)a; (void)n; errno = ENOSYS; return -1;
}
static int enosys_connect(int fd, const struct sockaddr *a, socklen_t n) {
    (void)fd; (void)a; (void)n; errno = ENOSYS; return -1;
}
static int enosys_getsockname(int fd, struct sockaddr *a, socklen_t *n) {
    (void)fd; (void)a; (void)n; errno = ENOSYS; return -1;
}
static int enosys_close(int fd) { (void)fd; errno = ENOSYS; return -1; }

static d2_caps_ops_t enosys_ops(void) {
    d2_caps_ops_t ops;
    ops.socket = enosys_socket;
    ops.setsockopt = enosys_setsockopt;
    ops.getsockopt = enosys_getsockopt;
    ops.bind = enosys_bind;
    ops.listen = enosys_listen;
    ops.accept = enosys_accept;
    ops.connect = enosys_connect;
    ops.getsockname = enosys_getsockname;
    ops.close = enosys_close;
    return ops;
}

static void test_enosys_and_invalid(void) {
    d2_caps_ops_t ops = enosys_ops();
    d2_caps_t caps;
    memset(&caps, 0xAA, sizeof caps);
    check("enosys: probe rc ok", D2_OK, d2_caps_probe(&ops, &caps));
    check("enosys: probed", 1, caps.probed ? 1 : 0);
    check("enosys: only FLOW_STREAM bit", D2_CAP_FLOW_STREAM, (long)caps.bits);
    check("enosys: diagnostics false", 1,
          !caps.raw_socket_ok && !caps.repair_on_ok && !caps.repair_sendq_ok && !caps.repair_no_wp_ok);
    check_ok("enosys: flow requirement satisfied", d2_caps_satisfy(&caps, FIRC_D2_REQ_FLOW_STREAM));
    check_ok("enosys: raw requirement not satisfied", !d2_caps_satisfy(&caps, FIRC_D2_REQ_RAW_MASK));
    check("enosys: raw not usable", 0, d2_caps_raw_usable(&caps) ? 1 : 0);
    char why[128] = "";
    check_ok("enosys: reason false", !d2_caps_missing_reason(&caps, FIRC_D2_REQ_FLOW_STREAM | FIRC_D2_REQ_RAW_MASK, why, sizeof why));
    check_str("enosys: reason text", "missing capabilities: raw_ipv4,tcp_repair_sendq,repair_no_wp", why);

    /* Invalid requirement arguments. */
    check("satisfy: zero req false", 0, d2_caps_satisfy(&caps, 0) ? 1 : 0);
    check("satisfy: unknown bit false", 0, d2_caps_satisfy(&caps, 0x8000u) ? 1 : 0);
    check("satisfy: null caps false", 0, d2_caps_satisfy(NULL, FIRC_D2_REQ_FLOW_STREAM) ? 1 : 0);
    check("missing_bits: null caps returns req", FIRC_D2_REQ_RAW_MASK,
          (long)d2_caps_missing_bits(NULL, FIRC_D2_REQ_RAW_MASK));
    check_ok("missing_reason: null why ok", !d2_caps_missing_reason(&caps, FIRC_D2_REQ_RAW_MASK, NULL, 0));
    why[0] = '\0';
    check_ok("missing_reason: unknown req false", !d2_caps_missing_reason(&caps, 0x40u, why, sizeof why));
    check_str("missing_reason: unknown text", "unsupported requirements 0x00000040", why);
    check("satisfy: null caps", 0, d2_caps_satisfy(&caps, 0x80u) ? 1 : 0);
    check_ok("raw_usable: null", !d2_caps_raw_usable(NULL));
    check_str("bit name raw", "raw_ipv4", d2_cap_bit_name(D2_CAP_RAW_IPV4));
    check_str("bit name sendq", "tcp_repair_sendq", d2_cap_bit_name(D2_CAP_TCP_REPAIR_SENDQ));
    check_str("bit name no_wp", "repair_no_wp", d2_cap_bit_name(D2_CAP_REPAIR_NO_WP));
    check_str("bit name flow", "flow_stream", d2_cap_bit_name(D2_CAP_FLOW_STREAM));
    check_str("bit name unknown", "unknown", d2_cap_bit_name(0x4000u));

    /* Raw usable requires the exact 3-bit intersection. */
    d2_caps_t partial;
    memset(&partial, 0, sizeof partial);
    partial.probed = true;
    partial.bits = D2_CAP_FLOW_STREAM | D2_CAP_RAW_IPV4 | D2_CAP_TCP_REPAIR_SENDQ;
    check_ok("raw_usable: missing no_wp false", !d2_caps_raw_usable(&partial));
    partial.bits = D2_CAP_FLOW_STREAM | D2_CAP_TCP_REPAIR_SENDQ | D2_CAP_REPAIR_NO_WP;
    check_ok("raw_usable: missing raw false", !d2_caps_raw_usable(&partial));
    partial.bits = D2_CAP_FLOW_STREAM | D2_CAP_RAW_IPV4 | D2_CAP_REPAIR_NO_WP;
    check_ok("raw_usable: missing sendq false", !d2_caps_raw_usable(&partial));
    partial.bits = D2_CAP_RAW_MASK;
    check_ok("raw_usable: exact 3 bits true", d2_caps_raw_usable(&partial));

    /* Invalid probe arguments: out zeroed, INVAL. */
    memset(&caps, 0xAA, sizeof caps);
    check("probe: null ops", D2_ERR_INVAL, d2_caps_probe(NULL, &caps));
    check("probe: null out", D2_ERR_INVAL, d2_caps_probe(&ops, NULL));
    d2_caps_ops_t partial_ops = ops;
    partial_ops.accept = NULL;
    memset(&caps, 0xAA, sizeof caps);
    check("probe: missing callback", D2_ERR_INVAL, d2_caps_probe(&partial_ops, &caps));
    check("probe: out zeroed on invalid", 0, (long)caps.bits | (long)caps.probed);
}

static int g_cache_socket_calls;

static int cache_socket(int domain, int type, int protocol) {
    g_cache_socket_calls++;
    return fake_socket(domain, type, protocol);
}

static void test_process_once(void) {
    /* process_once caches the first result and never probes again. */
    fc_reset();
    g_cache_socket_calls = 0;
    d2_caps_ops_t ops = fake_ops();
    ops.socket = cache_socket;
    const d2_caps_t *a = d2_caps_process_once(&ops);
    check_ok("process_once: first returns result", a != NULL);
    if (a == NULL) { return; }
    long bits_first = (long)a->bits;
    int calls_first = g_cache_socket_calls;
    int log_first = fc.log_count;
    check_ok("process_once: probed on first call", calls_first == 3);
    const d2_caps_t *b = d2_caps_process_once(&ops);
    check_ok("process_once: second returns same pointer", b == a);
    check("process_once: second makes no syscalls", log_first, fc.log_count);
    check("process_once: bits unchanged", bits_first, (long)b->bits);
    check("process_once: bits full", D2_CAP_FLOW_STREAM | D2_CAP_RAW_IPV4 |
                                         D2_CAP_TCP_REPAIR_SENDQ | D2_CAP_REPAIR_NO_WP,
          (long)b->bits);
    check_ok("process_once: null ops returns null", d2_caps_process_once(NULL) == NULL);
    check("process_once: still no extra syscalls", log_first, fc.log_count);
}

#if !defined(__linux__)
static void test_nonlinux_stub(void) {
    d2_caps_t caps;
    memset(&caps, 0xAA, sizeof caps);
    check("non-Linux sys stub: probe rc ok", D2_OK, d2_caps_probe(&d2_caps_sys, &caps));
    check("non-Linux sys stub: only FLOW_STREAM", D2_CAP_FLOW_STREAM, (long)caps.bits);
    check("non-Linux sys stub: raw unusable", 0, d2_caps_raw_usable(&caps) ? 1 : 0);
    check_ok("non-Linux sys stub: probed", caps.probed);
}
#endif

int main(void) {
    test_success();
    test_raw_failures();
    test_repair_failures();
    test_loopback_failures();
    test_enosys_and_invalid();
#if !defined(__linux__)
    test_nonlinux_stub();
#endif
    test_process_once();
    return unit_done("d2capsmatch");
}
