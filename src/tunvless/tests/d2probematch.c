#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "unit.h"
#include "dsy-hello.h"
#include "../src/desync/dsypolicy.h"
#include "../src/desync2/d2.h"
#include "../src/desync2/d2engine.h"
#include "../src/desync2/d2io.h"
#include "../src/desync2/d2pool.h"
#include "../src/desync2/d2probe.h"
#include "../src/desync2/d2raw.h"
#include "../src/desync2/d2registry.h"

#ifndef D2_TEST_FIXTURE_DIR
#define D2_TEST_FIXTURE_DIR "tests/fixtures"
#endif
#ifndef D2_TLSREC_FIXTURE
#define D2_TLSREC_FIXTURE "tests/desync2/fixtures/d2_tlsrec.snap"
#endif

/* ---- dsyl probe reply verdict stub (same logic as dsylprobe.c) ----------- */

int dsyl_tls_verdict(const uint8_t *p, size_t n, const char **reason) {
    if (n < 6) return 0;
    if (p[0] == 0x16 && p[1] == 0x03 && p[5] == 0x02) return 1;
    *reason = p[0] == 0x15 ? "alert" : "bad";
    return -1;
}

/* ---- injectable io wrapper (syscall forwarding + counters) -------------- */

typedef struct pio_state {
    const d2_io_ops_t *base;
    int closes;
    int sends;
    int recvs;
    int fail_send_errno;
    int fail_send_left;
    int leases_at_close;
    int last_close_fd;
    d2_lease_ledger_t *watch;
} pio_state_t;

static pio_state_t pio;

static void pio_reset(void) {
    memset(&pio, 0, sizeof pio);
    pio.base = &d2_io_sys;
    pio.leases_at_close = -1;
    pio.last_close_fd = -1;
}

static int pio_close(int fd) {
    if (pio.watch != NULL) pio.leases_at_close = (int)pio.watch->leases_used;
    pio.last_close_fd = fd;
    pio.closes++;
    return pio.base->close(fd);
}
static ssize_t pio_send(int fd, const void *buf, size_t len, int flags) {
    pio.sends++;
    if (pio.fail_send_errno != 0 && pio.fail_send_left > 0) {
        pio.fail_send_left--;
        errno = pio.fail_send_errno;
        return -1;
    }
    return pio.base->send(fd, buf, len, flags);
}
static ssize_t pio_recv(int fd, void *buf, size_t len, int flags) {
    pio.recvs++;
    return pio.base->recv(fd, buf, len, flags);
}
static int pio_shutdown(int fd, int how) { return pio.base->shutdown(fd, how); }
static int pio_setsockopt(int fd, int level, int optname, const void *optval, socklen_t optlen) {
    return pio.base->setsockopt(fd, level, optname, optval, optlen);
}

static const d2_io_ops_t g_pio_ops = {
    .read = NULL,
    .close = pio_close,
    .send = pio_send,
    .recv = pio_recv,
    .shutdown = pio_shutdown,
    .setsockopt = pio_setsockopt,
    .getsockopt = NULL,
};

/* ---- tiny deterministic raw-ops fake (attrs/repair/raw socket) ----------- */

#define TR_RAW_FD_BASE 5000

typedef struct traw_state {
    int fail_getsockname;
    int sndbuf_current;
    int sndbuf_set_calls;
    int sndbuf_restore_bad;
    int socket_calls;
    int next_fd;
    int close_calls;
    int sendto_calls;
    int write_calls;
    int repair_on_calls;
    int nowp_calls;
    int off_zero_calls;
    int seq_calls;
    uint32_t snd_nxt;
    uint32_t rcv_nxt;
} traw_state_t;

static traw_state_t traw;

static void traw_reset(void) {
    memset(&traw, 0, sizeof traw);
    traw.sndbuf_current = 16;
    traw.next_fd = TR_RAW_FD_BASE;
    traw.snd_nxt = 0x11223344u;
    traw.rcv_nxt = 0x55667788u;
}

static int traw_socket(int domain, int type, int protocol) {
    (void)type; (void)protocol;
    if (domain != AF_INET) { errno = EAFNOSUPPORT; return -1; }
    traw.socket_calls++;
    return traw.next_fd++;
}
static int traw_close(int fd) { (void)fd; traw.close_calls++; return 0; }
static int traw_setsockopt(int fd, int level, int optname, const void *optval, socklen_t optlen) {
    int val = 0;
    if (optval != NULL && optlen >= (socklen_t)sizeof val) memcpy(&val, optval, sizeof val);
    if (fd >= TR_RAW_FD_BASE) {
        if (level == IPPROTO_IP && optname == IP_HDRINCL) return 0;
        if (level == SOL_SOCKET && optname == SO_MARK) return 0;
#ifdef SO_BINDTODEVICE
        if (level == SOL_SOCKET && optname == SO_BINDTODEVICE) return 0;
#endif
        errno = ENOPROTOOPT;
        return -1;
    }
    if (level == SOL_SOCKET && optname == SO_SNDBUF) {
        traw.sndbuf_set_calls++;
        if (traw.sndbuf_restore_bad && traw.sndbuf_set_calls >= 2) {
            traw.sndbuf_current = val * 2 + 26;
        } else {
            traw.sndbuf_current = val * 2;
        }
        return 0;
    }
    if (level == SOL_SOCKET && optname == SO_LINGER) return 0;
    if (level == IPPROTO_TCP && optname == TCP_REPAIR) {
        if (val == TCP_REPAIR_ON) traw.repair_on_calls++;
        else if (val == TCP_REPAIR_OFF_NO_WP) traw.nowp_calls++;
        else if (val == TCP_REPAIR_OFF) traw.off_zero_calls++;
        return 0;
    }
    if (level == IPPROTO_TCP && optname == TCP_REPAIR_QUEUE) return 0;
    errno = ENOPROTOOPT;
    return -1;
}
static int traw_getsockopt(int fd, int level, int optname, void *optval, socklen_t *optlen) {
    (void)fd;
    if (optval == NULL || optlen == NULL) { errno = EINVAL; return -1; }
    if (level == SOL_SOCKET && optname == SO_SNDBUF) {
        int v = traw.sndbuf_current;
        memcpy(optval, &v, sizeof v);
        *optlen = (socklen_t)sizeof v;
        return 0;
    }
    if (level == SOL_SOCKET && optname == SO_MARK) {
        uint32_t v = 0;
        memcpy(optval, &v, sizeof v);
        *optlen = (socklen_t)sizeof v;
        return 0;
    }
#ifdef SO_BINDTODEVICE
    if (level == SOL_SOCKET && optname == SO_BINDTODEVICE) {
        char dev[16];
        memset(dev, 0, sizeof dev);
        socklen_t n = *optlen < (socklen_t)sizeof dev ? *optlen : (socklen_t)sizeof dev;
        memcpy(optval, dev, (size_t)n);
        *optlen = 0;
        return 0;
    }
#endif
    if (level == IPPROTO_IP && optname == IP_TTL) {
        int v = 64;
        memcpy(optval, &v, sizeof v);
        *optlen = (socklen_t)sizeof v;
        return 0;
    }
    if (level == IPPROTO_TCP && optname == TCP_INFO) {
        uint8_t bytes[64];
        memset(bytes, 0, sizeof bytes);
        uint32_t pmtu = 1500;
        memcpy(bytes + 60, &pmtu, sizeof pmtu);
        socklen_t n = *optlen < (socklen_t)sizeof bytes ? *optlen : (socklen_t)sizeof bytes;
        memcpy(optval, bytes, (size_t)n);
        *optlen = n;
        return 0;
    }
    if (level == IPPROTO_TCP && optname == TCP_QUEUE_SEQ) {
        traw.seq_calls++;
        uint32_t seq = (traw.seq_calls & 1) ? traw.snd_nxt : traw.rcv_nxt;
        memcpy(optval, &seq, sizeof seq);
        *optlen = (socklen_t)sizeof seq;
        return 0;
    }
    errno = ENOPROTOOPT;
    return -1;
}
static int traw_getsockname(int fd, struct sockaddr *addr, socklen_t *len) {
    (void)fd;
    if (traw.fail_getsockname || addr == NULL || len == NULL) { errno = EBADF; return -1; }
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(0x0a000001u);
    a.sin_port = htons(40000);
    memcpy(addr, &a, sizeof a);
    *len = (socklen_t)sizeof a;
    return 0;
}
static int traw_getpeername(int fd, struct sockaddr *addr, socklen_t *len) {
    (void)fd;
    if (addr == NULL || len == NULL) { errno = ENOTCONN; return -1; }
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(0x0a000002u);
    a.sin_port = htons(443);
    memcpy(addr, &a, sizeof a);
    *len = (socklen_t)sizeof a;
    return 0;
}
static ssize_t traw_sendto(int fd, const void *buf, size_t len, int flags,
                           const struct sockaddr *addr, socklen_t addrlen) {
    (void)fd; (void)buf; (void)flags; (void)addr; (void)addrlen;
    traw.sendto_calls++;
    return (ssize_t)len;
}
static ssize_t traw_recv(int fd, void *buf, size_t len, int flags) {
    (void)fd; (void)buf; (void)len; (void)flags;
    errno = EAGAIN;
    return -1;
}
static ssize_t traw_write(int fd, const void *buf, size_t len) {
    (void)fd; (void)buf;
    traw.write_calls++;
    return (ssize_t)len;
}
static int traw_rng(void *ud, uint8_t *out, size_t len) {
    (void)ud;
    if (out == NULL) return -1;
    for (size_t i = 0; i < len; i++) out[i] = (uint8_t)(0x31u + i * 7u);
    return 0;
}
static const d2_raw_ops_t g_traw_ops = {
    .socket = traw_socket,
    .close = traw_close,
    .setsockopt = traw_setsockopt,
    .getsockopt = traw_getsockopt,
    .getsockname = traw_getsockname,
    .getpeername = traw_getpeername,
    .sendto = traw_sendto,
    .recv = traw_recv,
    .write = traw_write,
};

/* ---- probe hooks --------------------------------------------------------- */

static int g_stale;

static void h_lock(void *ud) { (void)ud; }
static void h_unlock(void *ud) { (void)ud; }
static uint64_t h_now(void *ud) {
    (void)ud;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}
static int h_wait(void *ud, int fd, short ev, int ms) {
    (void)ud;
    if (g_stale) return -2;
    if (fd < 0) {
        struct pollfd p = { .fd = -1, .events = 0 };
        (void)poll(&p, 1, ms > 0 ? ms : 0);
        return 0;
    }
    struct pollfd p = { .fd = fd, .events = ev };
    int r = poll(&p, 1, ms > 0 ? ms : 0);
    if (r < 0) return 0;
    return r > 0 ? 1 : 0;
}
static int h_stale(void *ud) { (void)ud; return g_stale; }

static const struct d2probe_hooks g_hooks = {
    .ud = NULL,
    .lock = h_lock,
    .unlock = h_unlock,
    .now_ms = h_now,
    .wait = h_wait,
    .stale = h_stale,
};

/* ---- helpers ------------------------------------------------------------- */

static uint8_t *read_file(const char *path, size_t *len_out) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long sz = ftell(f);
    if (sz < 0 || fseek(f, 0, SEEK_SET) != 0) { fclose(f); return NULL; }
    uint8_t *b = malloc((size_t)sz + 1u);
    if (!b) { fclose(f); return NULL; }
    size_t n = fread(b, 1u, (size_t)sz, f);
    fclose(f);
    if (n != (size_t)sz) { free(b); return NULL; }
    *len_out = n;
    return b;
}

static int load_registry_path(const char *path, d2_registry_t *reg) {
    size_t len = 0;
    uint8_t *b = read_file(path, &len);
    if (!b) return -1;
    firc_strategy_error_t err;
    memset(reg, 0, sizeof *reg);
    firc_err_t rc = d2_registry_load_bytes(b, len, D2_REGISTRY_GRANT_NONE, NULL, reg, &err);
    free(b);
    return rc == FIRC_OK ? 0 : -1;
}

static int d2_view_of(d2_registry_t *reg, d2_entry_view_t *out) {
    size_t n = d2_registry_count(reg);
    for (size_t i = 0; i < n; i++) {
        const firc_snapshot_entry_t *e = d2_registry_entry(reg, i);
        if (e != NULL && e->source == FIRC_SOURCE_EXTERNAL_D2) {
            return d2_registry_view_at(reg, i, out) ? 0 : -1;
        }
    }
    return -1;
}

static int make_listener(uint16_t *port_out) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = 0;
    if (bind(fd, (struct sockaddr *)&a, sizeof a) != 0 || listen(fd, 4) != 0) {
        close(fd);
        return -1;
    }
    socklen_t sl = sizeof a;
    if (getsockname(fd, (struct sockaddr *)&a, &sl) != 0) { close(fd); return -1; }
    *port_out = ntohs(a.sin_port);
    return fd;
}

static int accept_timeout(int lfd, int ms) {
    struct pollfd p = { .fd = lfd, .events = POLLIN };
    int r = poll(&p, 1, ms);
    if (r <= 0) return -1;
    return accept(lfd, NULL, NULL);
}

/* Creates a connected loopback pair: probe fd (nonblocking, client) and
 * server fd.  Returns 0 on success. */
static int make_pair(uint16_t *port_out, int *lfd_out, int *cfd_out, int *sfd_out) {
    int lfd = make_listener(port_out);
    if (lfd < 0) return -1;
    int cfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (cfd < 0) { close(lfd); return -1; }
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons(*port_out);
    if (connect(cfd, (struct sockaddr *)&a, sizeof a) != 0) {
        close(cfd); close(lfd); return -1;
    }
    int sfd = accept_timeout(lfd, 1000);
    if (sfd < 0) { close(cfd); close(lfd); return -1; }
    int fl = fcntl(cfd, F_GETFL, 0);
    if (fl >= 0) (void)fcntl(cfd, F_SETFL, fl | O_NONBLOCK);
    *lfd_out = lfd;
    *cfd_out = cfd;
    *sfd_out = sfd;
    return 0;
}

static void mk_cfg(struct d2probe_cfg *cfg, const d2_entry_view_t *view, d2_pool_t *pool,
                   d2_lease_ledger_t *ledger, int fd, uint16_t dport, uint32_t timeout_ms) {
    memset(cfg, 0, sizeof *cfg);
    cfg->io = &g_pio_ops;
    cfg->raw_ops = &g_traw_ops;
    cfg->pool = pool;
    cfg->raw_ledger = ledger;
    cfg->rng = traw_rng;
    cfg->ir = view->ir;
    cfg->fd = fd;
    cfg->dport = dport;
    cfg->timeout_ms = timeout_ms;
    cfg->hooks = &g_hooks;
}

static void check_pool_empty(d2_pool_t *pool, const char *what) {
    d2_pool_stats_t st;
    memset(&st, 0, sizeof st);
    int rc = d2_pool_get_stats(pool, &st) ? 0 : -1;
    char msg[128];
    snprintf(msg, sizeof msg, "%s: pool empty/no rejects", what);
    check(msg, 1, rc == 0 && st.used_bytes == 0 && st.live_blocks == 0 && st.release_rejects == 0);
}

static void check_ledger_clean(d2_lease_ledger_t *l, const char *what) {
    char msg[128];
    snprintf(msg, sizeof msg, "%s: raw ledger empty/no rejects", what);
    check(msg, 1, l->leases_used == 0 && l->fds_used == 0 && l->bytes_used == 0 &&
                      l->lease_release_rejects == 0 && l->fd_release_rejects == 0);
}

static int fd_is_closed(int fd) {
    errno = 0;
    return fcntl(fd, F_GETFD) == -1 && errno == EBADF;
}

static void check_closed_once(int fd, const char *what) {
    char msg[160];
    snprintf(msg, sizeof msg, "%s: probe fd closed exactly once", what);
    check(msg, 1, fd_is_closed(fd) && pio.closes == 1 && pio.last_close_fd == fd);
}

static int send_all_fd(int fd, const void *buf, size_t n) {
    const uint8_t *p = buf;
    size_t off = 0;
    while (off < n) {
        ssize_t w = send(fd, p + off, n - off, 0);
        if (w <= 0) return -1;
        off += (size_t)w;
    }
    return 0;
}

static int server_got_bytes(int fd, const void *want, size_t n) {
    uint8_t got[512];
    if (n > sizeof got) return 0;
    size_t off = 0;
    for (int tries = 0; tries < 100 && off < n; tries++) {
        ssize_t r = recv(fd, got + off, n - off, 0);
        if (r > 0) off += (size_t)r;
        else if (r == 0) break;
        else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) break;
        else {
            struct timespec ts = { 0, 2 * 1000 * 1000 };
            nanosleep(&ts, NULL);
        }
    }
    return off == n && memcmp(got, want, n) == 0;
}

int main(void) {
    static uint8_t arena[D2_POOL_BYTES];
    d2_registry_t flow_reg, tlsrec_reg, raw_reg;
    memset(&flow_reg, 0, sizeof flow_reg);
    memset(&tlsrec_reg, 0, sizeof tlsrec_reg);
    memset(&raw_reg, 0, sizeof raw_reg);
    char flow_fix[600], raw_fix[600];
    snprintf(flow_fix, sizeof flow_fix, "%s/d2_flow.snap", D2_TEST_FIXTURE_DIR);
    snprintf(raw_fix, sizeof raw_fix, "%s/d2_raw_exec.snap", D2_TEST_FIXTURE_DIR);
    check("probe flow registry load", 0, load_registry_path(flow_fix, &flow_reg));
    check("probe tlsrec registry load", 0, load_registry_path(D2_TLSREC_FIXTURE, &tlsrec_reg));
    check("probe raw registry load", 0, load_registry_path(raw_fix, &raw_reg));
    d2_entry_view_t flow_view, tlsrec_view, raw_view;
    check("probe flow view", 0, d2_view_of(&flow_reg, &flow_view));
    check("probe tlsrec view", 0, d2_view_of(&tlsrec_reg, &tlsrec_view));
    check("probe raw view", 0, d2_view_of(&raw_reg, &raw_view));

    /* ---- win: valid ServerHello first bytes on the separate probe fd ----- */
    {
        d2_pool_t pool;
        check("win pool init", D2_OK, d2_pool_init(&pool, arena, sizeof arena));
        d2_lease_ledger_t ledger;
        d2_lease_ledger_init(&ledger);
        pio_reset();
        g_stale = 0;
        uint16_t port = 0;
        int lfd = -1, cfd = -1, sfd = -1;
        check("win pair", 0, make_pair(&port, &lfd, &cfd, &sfd));
        static const uint8_t srv_hello[] = { 0x16, 0x03, 0x03, 0x00, 0x02, 0x02, 0x00 };
        check("win server reply staged", 0, send_all_fd(sfd, srv_hello, sizeof srv_hello));
        struct d2probe_cfg cfg;
        mk_cfg(&cfg, &flow_view, &pool, &ledger, cfd, port, 2000);
        struct pol_result res;
        memset(&res, 0, sizeof res);
        check("win probe rc 0", 0, d2probe_execute(&cfg, dsy_hello_rutracker, sizeof dsy_hello_rutracker, &res));
        check("win outcome WIN", POL_WIN, res.outcome);
        check("win reason ok", 0, strcmp(res.reason, "ok"));
        check("win mutated", 1, res.mutated);
        check_closed_once(cfd, "win");
        check_pool_empty(&pool, "win");
        check_ledger_clean(&ledger, "win");
        check("win server received control hello", 1,
              server_got_bytes(sfd, dsy_hello_rutracker, sizeof dsy_hello_rutracker));
        check("win no retry on same fd (accept none)", -1, accept_timeout(lfd, 30));
        close(sfd); close(lfd);
        d2_pool_destroy(&pool);
    }

    /* ---- alert (0x15) and bad first bytes are losses --------------------- */
    {
        d2_pool_t pool;
        check("alert pool init", D2_OK, d2_pool_init(&pool, arena, sizeof arena));
        d2_lease_ledger_t ledger;
        d2_lease_ledger_init(&ledger);
        static const uint8_t srv_alert[] = { 0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28 };
        pio_reset();
        g_stale = 0;
        uint16_t port = 0;
        int lfd = -1, cfd = -1, sfd = -1;
        check("alert pair", 0, make_pair(&port, &lfd, &cfd, &sfd));
        check("alert server reply staged", 0, send_all_fd(sfd, srv_alert, sizeof srv_alert));
        struct d2probe_cfg cfg;
        mk_cfg(&cfg, &flow_view, &pool, &ledger, cfd, port, 2000);
        struct pol_result res;
        check("alert probe rc 0", 0, d2probe_execute(&cfg, dsy_hello_rutracker, sizeof dsy_hello_rutracker, &res));
        check("alert outcome TRANSPORT_FAIL", POL_TRANSPORT_FAIL, res.outcome);
        check("alert reason alert", 0, strcmp(res.reason, "alert"));
        check("alert mutated", 1, res.mutated);
        check_closed_once(cfd, "alert");
        check_pool_empty(&pool, "alert");
        check_ledger_clean(&ledger, "alert");
        close(sfd); close(lfd);

        static const uint8_t srv_bad[] = { 0x17, 0x03, 0x03, 0x00, 0x01, 0x00 };
        pio_reset();
        lfd = -1; cfd = -1; sfd = -1;
        check("bad pair", 0, make_pair(&port, &lfd, &cfd, &sfd));
        check("bad server reply staged", 0, send_all_fd(sfd, srv_bad, sizeof srv_bad));
        mk_cfg(&cfg, &flow_view, &pool, &ledger, cfd, port, 2000);
        check("bad probe rc 0", 0, d2probe_execute(&cfg, dsy_hello_rutracker, sizeof dsy_hello_rutracker, &res));
        check("bad outcome TRANSPORT_FAIL", POL_TRANSPORT_FAIL, res.outcome);
        check("bad reason bad", 0, strcmp(res.reason, "bad"));
        check_closed_once(cfd, "bad");
        check_pool_empty(&pool, "bad");
        check_ledger_clean(&ledger, "bad");
        close(sfd); close(lfd);
        d2_pool_destroy(&pool);
    }

    /* ---- reset before reply: transport loss ------------------------------ */
    {
        d2_pool_t pool;
        check("rst pool init", D2_OK, d2_pool_init(&pool, arena, sizeof arena));
        d2_lease_ledger_t ledger;
        d2_lease_ledger_init(&ledger);
        pio_reset();
        g_stale = 0;
        uint16_t port = 0;
        int lfd = -1, cfd = -1, sfd = -1;
        check("rst pair", 0, make_pair(&port, &lfd, &cfd, &sfd));
        /* Abortive RST close before the probe sends: connect/send fails as a
         * classified transport failure (or EOF after apply) -> loss, no NA. */
        struct linger lg = { .l_onoff = 1, .l_linger = 0 };
        (void)setsockopt(sfd, SOL_SOCKET, SO_LINGER, &lg, sizeof lg);
        close(sfd);
        sfd = -1;
        struct d2probe_cfg cfg;
        mk_cfg(&cfg, &flow_view, &pool, &ledger, cfd, port, 2000);
        struct pol_result res;
        check("rst probe rc 0", 0, d2probe_execute(&cfg, dsy_hello_rutracker, sizeof dsy_hello_rutracker, &res));
        check("rst outcome TRANSPORT_FAIL", POL_TRANSPORT_FAIL, res.outcome);
        check("rst reason rst", 0, strcmp(res.reason, "rst"));
        check("rst mutated", 1, res.mutated);
        check_closed_once(cfd, "rst");
        check_pool_empty(&pool, "rst");
        check_ledger_clean(&ledger, "rst");
        close(lfd);
        d2_pool_destroy(&pool);
    }

    /* ---- silent timeout after apply -> loss "silent" --------------------- */
    {
        d2_pool_t pool;
        check("silent pool init", D2_OK, d2_pool_init(&pool, arena, sizeof arena));
        d2_lease_ledger_t ledger;
        d2_lease_ledger_init(&ledger);
        pio_reset();
        g_stale = 0;
        uint16_t port = 0;
        int lfd = -1, cfd = -1, sfd = -1;
        check("silent pair", 0, make_pair(&port, &lfd, &cfd, &sfd));
        struct d2probe_cfg cfg;
        mk_cfg(&cfg, &flow_view, &pool, &ledger, cfd, port, 350);
        struct pol_result res;
        uint64_t t0 = h_now(NULL);
        check("silent probe rc 0", 0, d2probe_execute(&cfg, dsy_hello_rutracker, sizeof dsy_hello_rutracker, &res));
        uint64_t elapsed = h_now(NULL) - t0;
        check("silent outcome TRANSPORT_FAIL", POL_TRANSPORT_FAIL, res.outcome);
        check("silent reason silent", 0, strcmp(res.reason, "silent"));
        check("silent bounded wait", 1, elapsed >= 300 && elapsed < 1500);
        check_closed_once(cfd, "silent");
        check_pool_empty(&pool, "silent");
        check_ledger_clean(&ledger, "silent");
        close(sfd); close(lfd);
        d2_pool_destroy(&pool);
    }

    /* ---- NOT_APPLICABLE pre-mutation (port-443-only profile on other port) */
    {
        d2_pool_t pool;
        check("na pool init", D2_OK, d2_pool_init(&pool, arena, sizeof arena));
        d2_lease_ledger_t ledger;
        d2_lease_ledger_init(&ledger);
        pio_reset();
        g_stale = 0;
        uint16_t port = 0;
        int lfd = -1, cfd = -1, sfd = -1;
        check("na pair", 0, make_pair(&port, &lfd, &cfd, &sfd));
        check("na port is not 443", 1, port != 443);
        struct d2probe_cfg cfg;
        mk_cfg(&cfg, &tlsrec_view, &pool, &ledger, cfd, port, 2000);
        struct pol_result res;
        check("na probe rc 0", 0, d2probe_execute(&cfg, dsy_hello_rutracker, sizeof dsy_hello_rutracker, &res));
        check("na outcome NOT_APPLICABLE", POL_NOT_APPLICABLE, res.outcome);
        check("na mutated 0", 0, res.mutated);
        check_closed_once(cfd, "na");
        check_pool_empty(&pool, "na");
        check_ledger_clean(&ledger, "na");
        errno = 0;
        uint8_t b = 0;
        ssize_t r = recv(sfd, &b, 1, MSG_DONTWAIT);
        check("na no bytes sent to server", 1,
              r == 0 || (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)));
        close(sfd); close(lfd);
        d2_pool_destroy(&pool);
    }

    /* ---- LOCAL_ERROR_CLEAN pre-mutation (raw attrs fail) ----------------- */
    {
        d2_pool_t pool;
        check("localclean pool init", D2_OK, d2_pool_init(&pool, arena, sizeof arena));
        d2_lease_ledger_t ledger;
        d2_lease_ledger_init(&ledger);
        pio_reset();
        traw_reset();
        traw.fail_getsockname = 1;
        g_stale = 0;
        uint16_t port = 0;
        int lfd = -1, cfd = -1, sfd = -1;
        check("localclean pair", 0, make_pair(&port, &lfd, &cfd, &sfd));
        struct d2probe_cfg cfg;
        mk_cfg(&cfg, &raw_view, &pool, &ledger, cfd, 443, 2000);
        struct pol_result res;
        check("localclean probe rc 0", 0, d2probe_execute(&cfg, dsy_hello_rutracker, sizeof dsy_hello_rutracker, &res));
        check("localclean outcome LOCAL_ERROR", POL_LOCAL_ERROR, res.outcome);
        check("localclean mutated 0", 0, res.mutated);
        check_closed_once(cfd, "localclean");
        check_pool_empty(&pool, "localclean");
        check_ledger_clean(&ledger, "localclean");
        errno = 0;
        uint8_t b = 0;
        ssize_t r = recv(sfd, &b, 1, MSG_DONTWAIT);
        check("localclean no bytes sent to server", 1,
              r == 0 || (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)));
        close(sfd); close(lfd);
        d2_pool_destroy(&pool);
    }

    /* ---- LOCAL_ABORT after mutation (non-transport send error) ----------- */
    {
        d2_pool_t pool;
        check("localabort pool init", D2_OK, d2_pool_init(&pool, arena, sizeof arena));
        d2_lease_ledger_t ledger;
        d2_lease_ledger_init(&ledger);
        pio_reset();
        pio.fail_send_errno = EIO;
        pio.fail_send_left = 1;
        g_stale = 0;
        uint16_t port = 0;
        int lfd = -1, cfd = -1, sfd = -1;
        check("localabort pair", 0, make_pair(&port, &lfd, &cfd, &sfd));
        struct d2probe_cfg cfg;
        mk_cfg(&cfg, &flow_view, &pool, &ledger, cfd, port, 2000);
        struct pol_result res;
        check("localabort probe rc 0", 0, d2probe_execute(&cfg, dsy_hello_rutracker, sizeof dsy_hello_rutracker, &res));
        check("localabort outcome LOCAL_ERROR", POL_LOCAL_ERROR, res.outcome);
        check("localabort mutated 1", 1, res.mutated);
        check_closed_once(cfd, "localabort");
        check_pool_empty(&pool, "localabort");
        check_ledger_clean(&ledger, "localabort");
        close(sfd); close(lfd);
        d2_pool_destroy(&pool);
    }

    /* ---- stale/cancel: no verdict, fd closed, pool/ledger clean ---------- */
    {
        d2_pool_t pool;
        check("stale pool init", D2_OK, d2_pool_init(&pool, arena, sizeof arena));
        d2_lease_ledger_t ledger;
        d2_lease_ledger_init(&ledger);
        pio_reset();
        g_stale = 1;
        uint16_t port = 0;
        int lfd = -1, cfd = -1, sfd = -1;
        check("stale pair", 0, make_pair(&port, &lfd, &cfd, &sfd));
        struct d2probe_cfg cfg;
        mk_cfg(&cfg, &flow_view, &pool, &ledger, cfd, port, 2000);
        struct pol_result res;
        check("stale probe rc cancelled", 1, d2probe_execute(&cfg, dsy_hello_rutracker, sizeof dsy_hello_rutracker, &res));
        check_closed_once(cfd, "stale");
        check_pool_empty(&pool, "stale");
        check_ledger_clean(&ledger, "stale");
        errno = 0;
        uint8_t b = 0;
        ssize_t r = recv(sfd, &b, 1, MSG_DONTWAIT);
        check("stale no bytes sent", 1,
              r == 0 || (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)));
        g_stale = 0;
        close(sfd); close(lfd);
        d2_pool_destroy(&pool);
    }

    /* ---- raw probe with unconfirmed SO_SNDBUF restore: lease taken before
     * attempt close, TCP fd closed before lease release exactly once ------- */
    {
        d2_pool_t pool;
        check("rawlease pool init", D2_OK, d2_pool_init(&pool, arena, sizeof arena));
        d2_lease_ledger_t ledger;
        d2_lease_ledger_init(&ledger);
        pio_reset();
        pio.watch = &ledger;
        traw_reset();
        traw.sndbuf_restore_bad = 1;
        g_stale = 0;
        uint16_t port = 0;
        int lfd = -1, cfd = -1, sfd = -1;
        check("rawlease pair", 0, make_pair(&port, &lfd, &cfd, &sfd));
        static const uint8_t srv_hello[] = { 0x16, 0x03, 0x03, 0x00, 0x01, 0x02 };
        check("rawlease server reply staged", 0, send_all_fd(sfd, srv_hello, sizeof srv_hello));
        struct d2probe_cfg cfg;
        mk_cfg(&cfg, &raw_view, &pool, &ledger, cfd, 443, 2000);
        struct pol_result res;
        check("rawlease probe rc 0", 0, d2probe_execute(&cfg, dsy_hello_rutracker, sizeof dsy_hello_rutracker, &res));
        check("rawlease outcome WIN", POL_WIN, res.outcome);
        check("rawlease fake raw executed", 1,
              traw.repair_on_calls == 1 && traw.nowp_calls == 1 && traw.off_zero_calls == 0 &&
                  traw.sendto_calls >= 4 && traw.write_calls == 1);
        check("rawlease fd closed once with lease still held", 1,
              fd_is_closed(cfd) && pio.closes == 1 && pio.leases_at_close == 1);
        check("rawlease lease released once after fd close", 1,
              ledger.leases_used == 0 && ledger.bytes_used == 0 &&
                  ledger.lease_acquires == 1 && ledger.lease_releases == 1 &&
                  ledger.lease_release_rejects == 0);
        check_pool_empty(&pool, "rawlease");
        check_ledger_clean(&ledger, "rawlease");
        close(sfd); close(lfd);
        d2_pool_destroy(&pool);
    }

    /* ---- raw probe with a per-attempt local ledger (cfg.raw_ledger NULL):
     * token owner lives inside the attempt block; the block must stay alive
     * until after fd close and lease release (ASan/LSan sensitive). ---------- */
    {
        d2_pool_t pool;
        check("rawlocal pool init", D2_OK, d2_pool_init(&pool, arena, sizeof arena));
        pio_reset();
        traw_reset();
        traw.sndbuf_restore_bad = 1;
        g_stale = 0;
        uint16_t port = 0;
        int lfd = -1, cfd = -1, sfd = -1;
        check("rawlocal pair", 0, make_pair(&port, &lfd, &cfd, &sfd));
        static const uint8_t srv_hello[] = { 0x16, 0x03, 0x03, 0x00, 0x01, 0x02 };
        check("rawlocal reply staged", 0, send_all_fd(sfd, srv_hello, sizeof srv_hello));
        struct d2probe_cfg cfg;
        mk_cfg(&cfg, &raw_view, &pool, NULL, cfd, 443, 2000);
        struct pol_result res;
        check("rawlocal probe rc 0", 0,
              d2probe_execute(&cfg, dsy_hello_rutracker, sizeof dsy_hello_rutracker, &res));
        check("rawlocal outcome WIN", POL_WIN, res.outcome);
        check_closed_once(cfd, "rawlocal");
        check_pool_empty(&pool, "rawlocal");
        close(sfd); close(lfd);
        d2_pool_destroy(&pool);
    }

    /* ---- pool exhaustion before attempt open -> LOCAL_ERROR, fd closed ---- */
    {
        uint8_t tiny[512];
        d2_pool_t pool;
        check("poolfail init", D2_OK, d2_pool_init(&pool, tiny, sizeof tiny));
        d2_lease_ledger_t ledger;
        d2_lease_ledger_init(&ledger);
        pio_reset();
        g_stale = 0;
        uint16_t port = 0;
        int lfd = -1, cfd = -1, sfd = -1;
        check("poolfail pair", 0, make_pair(&port, &lfd, &cfd, &sfd));
        struct d2probe_cfg cfg;
        mk_cfg(&cfg, &flow_view, &pool, &ledger, cfd, port, 2000);
        struct pol_result res;
        check("poolfail probe rc 0", 0, d2probe_execute(&cfg, dsy_hello_rutracker, sizeof dsy_hello_rutracker, &res));
        check("poolfail outcome LOCAL_ERROR", POL_LOCAL_ERROR, res.outcome);
        check("poolfail mutated 0", 0, res.mutated);
        check_closed_once(cfd, "poolfail");
        check_pool_empty(&pool, "poolfail");
        check_ledger_clean(&ledger, "poolfail");
        close(sfd); close(lfd);
        d2_pool_destroy(&pool);
    }

    d2_registry_free(&flow_reg);
    d2_registry_free(&tlsrec_reg);
    d2_registry_free(&raw_reg);
    return unit_done("d2probematch");
}
