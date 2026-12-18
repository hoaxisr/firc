#include "desync2/d2caps.h"

#include <errno.h>
#include <netinet/in.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "desync2/d2.h"

/* ------------------------------------------------------------------------- */
/* Real system table: Linux syscalls; ENOSYS stubs everywhere else.          */
/* ------------------------------------------------------------------------- */

#if defined(__linux__)

static int sys_socket(int domain, int type, int protocol) {
    return socket(domain, type, protocol);
}

static int sys_setsockopt(int fd, int level, int optname, const void *optval, socklen_t optlen) {
    return setsockopt(fd, level, optname, optval, optlen);
}

static int sys_getsockopt(int fd, int level, int optname, void *optval, socklen_t *optlen) {
    return getsockopt(fd, level, optname, optval, optlen);
}

static int sys_bind(int fd, const struct sockaddr *addr, socklen_t len) {
    return bind(fd, addr, len);
}

static int sys_listen(int fd, int backlog) {
    return listen(fd, backlog);
}

static int sys_accept(int fd, struct sockaddr *addr, socklen_t *len) {
    return accept(fd, addr, len);
}

static int sys_connect(int fd, const struct sockaddr *addr, socklen_t len) {
    return connect(fd, addr, len);
}

static int sys_getsockname(int fd, struct sockaddr *addr, socklen_t *len) {
    return getsockname(fd, addr, len);
}

static int sys_close(int fd) {
    return close(fd);
}

#else /* !__linux__ */

/*
 * Non-Linux production stub: probe reports no raw/repair capabilities.  The
 * callbacks still fail cleanly with ENOSYS so d2_caps_probe() exercises its
 * full failure/cleanup logic without touching the host network.
 */
static int stub_fail_int(void) {
    errno = ENOSYS;
    return -1;
}

static int stub_socket(int domain, int type, int protocol) {
    (void)domain;
    (void)type;
    (void)protocol;
    return stub_fail_int();
}

static int stub_setsockopt(int fd, int level, int optname, const void *optval, socklen_t optlen) {
    (void)fd;
    (void)level;
    (void)optname;
    (void)optval;
    (void)optlen;
    return stub_fail_int();
}

static int stub_getsockopt(int fd, int level, int optname, void *optval, socklen_t *optlen) {
    (void)fd;
    (void)level;
    (void)optname;
    (void)optval;
    (void)optlen;
    return stub_fail_int();
}

static int stub_bind(int fd, const struct sockaddr *addr, socklen_t len) {
    (void)fd;
    (void)addr;
    (void)len;
    return stub_fail_int();
}

static int stub_listen(int fd, int backlog) {
    (void)fd;
    (void)backlog;
    return stub_fail_int();
}

static int stub_accept(int fd, struct sockaddr *addr, socklen_t *len) {
    (void)fd;
    (void)addr;
    (void)len;
    return stub_fail_int();
}

static int stub_connect(int fd, const struct sockaddr *addr, socklen_t len) {
    (void)fd;
    (void)addr;
    (void)len;
    return stub_fail_int();
}

static int stub_getsockname(int fd, struct sockaddr *addr, socklen_t *len) {
    (void)fd;
    (void)addr;
    (void)len;
    return stub_fail_int();
}

static int stub_close(int fd) {
    (void)fd;
    return stub_fail_int();
}

#endif /* __linux__ */

const d2_caps_ops_t d2_caps_sys = {
#if defined(__linux__)
    .socket = sys_socket,
    .setsockopt = sys_setsockopt,
    .getsockopt = sys_getsockopt,
    .bind = sys_bind,
    .listen = sys_listen,
    .accept = sys_accept,
    .connect = sys_connect,
    .getsockname = sys_getsockname,
    .close = sys_close,
#else
    .socket = stub_socket,
    .setsockopt = stub_setsockopt,
    .getsockopt = stub_getsockopt,
    .bind = stub_bind,
    .listen = stub_listen,
    .accept = stub_accept,
    .connect = stub_connect,
    .getsockname = stub_getsockname,
    .close = stub_close,
#endif
};

/* ------------------------------------------------------------------------- */
/* Probe implementation (portable, fake-ops testable)                        */
/* ------------------------------------------------------------------------- */

static const d2_caps_ops_t *caps_ops_valid(const d2_caps_ops_t *ops) {
    if (ops == NULL || ops->socket == NULL || ops->setsockopt == NULL ||
        ops->getsockopt == NULL || ops->bind == NULL || ops->listen == NULL ||
        ops->accept == NULL || ops->connect == NULL || ops->getsockname == NULL ||
        ops->close == NULL) {
        return NULL;
    }
    return ops;
}

static void close_if_open(const d2_caps_ops_t *ops, int *fd) {
    if (*fd >= 0) {
        (void)ops->close(*fd);
        *fd = -1;
    }
}

/* Step 1: AF_INET raw socket + IP_HDRINCL, closed on every path. */
static bool probe_raw_ipv4(const d2_caps_ops_t *ops) {
    int fd = ops->socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
    if (fd < 0) { return false; }
    int one = 1;
    bool ok = ops->setsockopt(fd, IPPROTO_IP, IP_HDRINCL, &one, (socklen_t)sizeof one) == 0;
    (void)ops->close(fd);
    return ok;
}

/*
 * Step 2: ephemeral loopback TCP connected pair, TCP_REPAIR ON, SEND queue +
 * TCP_QUEUE_SEQ probe, then exit strictly with TCP_REPAIR_OFF_NO_WP (-1).
 * Never calls TCP_REPAIR_OFF (0) as a fallback.  All created fds are closed.
 */
static void probe_repair(const d2_caps_ops_t *ops, d2_caps_t *out) {
    int listen_fd = -1;
    int client_fd = -1;
    int server_fd = -1;

    listen_fd = ops->socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd < 0) { goto done; }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (ops->bind(listen_fd, (const struct sockaddr *)&addr, (socklen_t)sizeof addr) != 0) {
        goto done;
    }
    if (ops->listen(listen_fd, 1) != 0) { goto done; }
    socklen_t addr_len = (socklen_t)sizeof addr;
    if (ops->getsockname(listen_fd, (struct sockaddr *)&addr, &addr_len) != 0) { goto done; }
    if (addr_len < (socklen_t)sizeof addr || addr.sin_family != AF_INET) { goto done; }

    client_fd = ops->socket(AF_INET, SOCK_STREAM, 0);
    if (client_fd < 0) { goto done; }
    if (ops->connect(client_fd, (const struct sockaddr *)&addr, (socklen_t)sizeof addr) != 0) {
        goto done;
    }
    server_fd = ops->accept(listen_fd, NULL, NULL);
    if (server_fd < 0) { goto done; }
    /* The listening socket is no longer needed once the pair is accepted. */
    close_if_open(ops, &listen_fd);

    int on = TCP_REPAIR_ON;
    if (ops->setsockopt(client_fd, IPPROTO_TCP, TCP_REPAIR, &on, (socklen_t)sizeof on) != 0) {
        goto done;
    }
    out->repair_on_ok = true;

    int queue = D2_TCP_SEND_QUEUE;
    if (ops->setsockopt(client_fd, IPPROTO_TCP, TCP_REPAIR_QUEUE, &queue,
                        (socklen_t)sizeof queue) == 0) {
        uint32_t seq = 0;
        socklen_t slen = (socklen_t)sizeof seq;
        if (ops->getsockopt(client_fd, IPPROTO_TCP, TCP_QUEUE_SEQ, &seq, &slen) == 0 &&
            slen == (socklen_t)sizeof seq) {
            out->repair_sendq_ok = true;
            out->bits |= D2_CAP_TCP_REPAIR_SENDQ;
        }
    }

    /* Exit strictly with NO_WP; ordinary TCP_REPAIR_OFF is never attempted. */
    int off_no_wp = TCP_REPAIR_OFF_NO_WP;
    if (ops->setsockopt(client_fd, IPPROTO_TCP, TCP_REPAIR, &off_no_wp,
                        (socklen_t)sizeof off_no_wp) == 0) {
        out->repair_no_wp_ok = true;
        out->bits |= D2_CAP_REPAIR_NO_WP;
    }

done:
    close_if_open(ops, &listen_fd);
    close_if_open(ops, &client_fd);
    close_if_open(ops, &server_fd);
}

int d2_caps_probe(const d2_caps_ops_t *ops, d2_caps_t *out) {
    if (out != NULL) { memset(out, 0, sizeof *out); }
    if (out == NULL || caps_ops_valid(ops) == NULL) { return D2_ERR_INVAL; }

    out->probed = true;
    out->bits = D2_CAP_FLOW_STREAM;
    if (probe_raw_ipv4(ops)) {
        out->raw_socket_ok = true;
        out->bits |= D2_CAP_RAW_IPV4;
    }
    probe_repair(ops, out);
    return D2_OK;
}

const d2_caps_t *d2_caps_process_once(const d2_caps_ops_t *ops) {
    static d2_caps_t cached;
    static bool done;
    static int rc;
    if (ops == NULL) { return NULL; }
    if (!done) {
        rc = d2_caps_probe(ops, &cached);
        done = true;
    }
    return rc == D2_OK ? &cached : NULL;
}

uint32_t d2_caps_missing_bits(const d2_caps_t *caps, uint32_t req) {
    if (req == 0) { return 0; }
    if (caps == NULL) { return req; }
    return req & ~caps->bits;
}

bool d2_caps_satisfy(const d2_caps_t *caps, uint32_t req) {
    if (caps == NULL || req == 0 || (req & ~D2_CAP_KNOWN_MASK) != 0) { return false; }
    return (caps->bits & req) == req;
}

bool d2_caps_raw_usable(const d2_caps_t *caps) {
    if (caps == NULL) { return false; }
    return (caps->bits & D2_CAP_RAW_MASK) == D2_CAP_RAW_MASK;
}

const char *d2_cap_bit_name(uint32_t bit) {
    switch (bit) {
    case D2_CAP_FLOW_STREAM: return "flow_stream";
    case D2_CAP_RAW_IPV4: return "raw_ipv4";
    case D2_CAP_TCP_REPAIR_SENDQ: return "tcp_repair_sendq";
    case D2_CAP_REPAIR_NO_WP: return "repair_no_wp";
    default: return "unknown";
    }
}

static bool reason_append(char *why, size_t cap, size_t *used, const char *s) {
    if (why == NULL || cap == 0) { return false; }
    size_t n = strlen(s);
    if (*used >= cap) { return false; }
    size_t room = cap - 1u - *used;
    size_t take = n < room ? n : room;
    if (take > 0) { memcpy(why + *used, s, take); }
    *used += take;
    why[*used] = '\0';
    return take == n;
}

bool d2_caps_missing_reason(const d2_caps_t *caps, uint32_t req, char *why, size_t cap) {
    if (why != NULL && cap > 0) { why[0] = '\0'; }
    size_t used = 0;
    if (caps == NULL) {
        (void)reason_append(why, cap, &used, "capabilities unavailable");
        return false;
    }
    if (req == 0) {
        (void)reason_append(why, cap, &used, "empty capability requirement");
        return false;
    }
    uint32_t unknown = req & ~D2_CAP_KNOWN_MASK;
    if (unknown != 0) {
        (void)reason_append(why, cap, &used, "unsupported requirements 0x");
        static const char hex[] = "0123456789abcdef";
        char digits[9];
        size_t nd = 0;
        for (int shift = 28; shift >= 0; shift -= 4) {
            unsigned nib = (unsigned)((unknown >> (unsigned)shift) & 0x0fu);
            digits[nd++] = hex[nib];
        }
        digits[nd] = '\0';
        (void)reason_append(why, cap, &used, digits);
        return false;
    }
    uint32_t missing = d2_caps_missing_bits(caps, req);
    if (missing == 0) {
        (void)reason_append(why, cap, &used, "ok");
        return true;
    }
    (void)reason_append(why, cap, &used, "missing capabilities:");
    static const uint32_t order[] = {
        D2_CAP_FLOW_STREAM, D2_CAP_RAW_IPV4, D2_CAP_TCP_REPAIR_SENDQ, D2_CAP_REPAIR_NO_WP
    };
    bool first = true;
    for (size_t i = 0; i < sizeof order / sizeof order[0]; i++) {
        uint32_t bit = order[i];
        if ((missing & bit) == 0) { continue; }
        if (first) {
            (void)reason_append(why, cap, &used, " ");
            first = false;
        } else {
            (void)reason_append(why, cap, &used, ",");
        }
        (void)reason_append(why, cap, &used, d2_cap_bit_name(bit));
    }
    if (first) {
        (void)reason_append(why, cap, &used, " unknown");
    }
    return false;
}
