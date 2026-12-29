/* The VLESS tunnel's packet handling without a network: handle_packet and its neighbours over a
 * faked node connection.
 *
 * The tests/run-tunnel*.sh scripts run the whole tunnel but cannot reach some paths: a closed
 * HTTP/2 window (SEND_AGAIN) happens only with grpc and xhttp, while the scripts' fake server
 * speaks plain tcp, and a failure to create connector threads cannot be caused on demand. Here
 * such cases are set up by hand, and what is checked is what shows from outside: the packets
 * written to the device and whether the connection stays alive.
 *
 * HOW. The test includes the tunnel stack src/tunnel/stack.c whole (what it needs there is
 * static), uses the real VLESS dialer (src/proto/vless/vldial.c: header, Vision, response parsing)
 * and fakes the node connection under it: vless_connect and transport_* answer as each check
 * needs. The device is a socket pair: what the tunnel writes to "TUN" the test reads at the other
 * end and parses with the same ip_parse. The session descriptor is a pipe with an unread byte:
 * poll always sees it readable, and only the faked transport reads from it, that is, nobody.
 *
 * CONNECTOR THREAD FAILURE is made by the test: while g_refuse_threads is set, the overridden
 * pthread_attr_setstacksize asks for an impossible stack and pthread_create fails, on any libc.
 *
 * No network, privileges or crypto library: the library's types are not in the headers (they see
 * only src/lib/scrypto.h), so no header stubs are needed, and everything that needs TLS is faked.
 * So the test runs in `make unit-test`.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <time.h>
#include <sys/socket.h>
#include <signal.h>
#include <sys/wait.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <sched.h>

/* ---- connector thread stacks --------------------------------------------------- */

static int g_refuse_threads;

int pthread_attr_setstacksize(pthread_attr_t *a, size_t s) {
    static int (*real)(pthread_attr_t *, size_t);
    if (!real) real = (int (*)(pthread_attr_t *, size_t))dlsym(RTLD_NEXT,
                                                               "pthread_attr_setstacksize");
    /* Nearly all of size_t: larger than any address space, 32-bit included. The stack cannot be
     * mapped, so pthread_create fails without creating a thread. */
    if (g_refuse_threads) s = SIZE_MAX & ~(size_t)0xffff;
    return real(a, s);
}

/* ---- sleeps of connq_release --------------------------------------------------- */

/* connq_release waits for the connectors to report, sleeping 10 ms at a time for up to 15 s. The
 * check needs not the time but what is decided after the LAST sleep: with the hook on, sleeps
 * return at once, and on the given sleep the job behind g_sleep_c "reports". Otherwise a real
 * sleep. */
static int g_sleep_hook;
static int g_sleep_n;
static int g_sleep_report_at;
static int *g_sleep_c;             /* done field of the job that will "report" */

int nanosleep(const struct timespec *req, struct timespec *rem) {
    static int (*real)(const struct timespec *, struct timespec *);
    if (g_sleep_hook) {
        if (++g_sleep_n == g_sleep_report_at && g_sleep_c)
            __atomic_store_n(g_sleep_c, 1, __ATOMIC_RELEASE);
        return 0;
    }
    if (!real) real = (int (*)(const struct timespec *, struct timespec *))dlsym(RTLD_NEXT,
                                                                           "nanosleep");
    return real(req, rem);
}

#include <sys/epoll.h>

struct epctl_rec { int op; int fd; int rc; };
static struct epctl_rec g_epctl[4096];
static int g_epctl_n;
static int g_epctl_on;
extern int __real_epoll_ctl(int epfd, int op, int fd, struct epoll_event *ev);
int __wrap_epoll_ctl(int epfd, int op, int fd, struct epoll_event *ev) {
    int rc = __real_epoll_ctl(epfd, op, fd, ev);
    if (__atomic_load_n(&g_epctl_on, __ATOMIC_ACQUIRE) && g_epctl_n < 4096) {
        g_epctl[g_epctl_n].op = op;
        g_epctl[g_epctl_n].fd = fd;
        g_epctl[g_epctl_n++].rc = rc;
    }
    return rc;
}

static __thread int g_calloc_fail;
extern void *__real_calloc(size_t k, size_t n);
void *__wrap_calloc(size_t k, size_t n) {
    return g_calloc_fail ? NULL : __real_calloc(k, n);
}

#include "../src/tunnel/stack.c"
#include "vldial.h"
#include "trxmux.h"
#include "client.h"
#include "oooq.h"
#include "../src/tunnel/pool.c"
#include "../src/tunnel/pool_bw.c"

/* ---- faked node connection ----------------------------------------------------- */

static int g_sess_pipe[2] = { -1, -1 };
static int g_send_rc;                 /* what transport_write returns: 0 or H2_EWINDOW */
static int g_send_again_n;            /* return H2_EWINDOW this many times, then 0 */
static int g_send_calls;
static size_t g_send_last_n;          /* length of the last transport_write */
static size_t g_send_sz[64];
static int g_send_szn;
static int g_tx_direct_n;
static int g_send_dir[64];
static int g_send_ok_first;
static int g_whole;
static long g_grpc_win = -1;
/* The node's room (transport_room): -1 no limit. g_room_on_read, when not -2, becomes the room at
 * the next read, as a WINDOW_UPDATE read from the node would make it. */
static long g_room = -1;
static long g_room_on_read = -2;
static int g_recv_calls;
static int g_recv_rc;                 /* what transport_read_zc returns: 0 or -1 (end of stream) */
static unsigned char g_recv_buf[4096];
static size_t g_recv_n;               /* bytes returned once when g_recv_rc == 0 */
static int g_own_fd;
static int g_connect_ms;
static int g_connect_hold;
static int g_connect_in;
static int g_send_hold;
static int g_wire_on;
static unsigned char g_wire[256 * 1024];
static size_t g_wire_n;
static struct { const struct transport *t; size_t off, n; } g_wlog[8192];
static int g_wlog_n;
static int g_due_arm;
static int g_due_on_read;
static int g_due_rc;
static uint64_t g_due_at;
static uint64_t g_due_target;
static uint64_t g_due_sent;
static uint64_t g_due_calls[256];
static int g_due_n;
static long g_mask_room = -1;
static char g_fm_dummy;
static int g_due_block;

static uint64_t due_mono(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000u + (uint64_t)t.tv_nsec / 1000000u;
}

int vless_connect(const struct vless_node *node, struct transport *conn, int timeout_s) {
    (void)node; (void)timeout_s;
    __atomic_add_fetch(&g_connect_in, 1, __ATOMIC_ACQ_REL);
    struct timespec tick = { 0, 1000000L };
    while (__atomic_load_n(&g_connect_hold, __ATOMIC_ACQUIRE)) nanosleep(&tick, NULL);
    int ms = __atomic_load_n(&g_connect_ms, __ATOMIC_ACQUIRE);
    struct timespec t0, t;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (;;) {
        clock_gettime(CLOCK_MONOTONIC, &t);
        if ((t.tv_sec - t0.tv_sec) * 1000 + (t.tv_nsec - t0.tv_nsec) / 1000000 >= ms) break;
        nanosleep(&tick, NULL);
    }
    memset(conn, 0, sizeof(*conn));
    conn->link.fd = __atomic_load_n(&g_own_fd, __ATOMIC_ACQUIRE) ? eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC)
                                                                 : g_sess_pipe[0];
    conn->link.plain = 1;
    conn->link.tls.fm = (struct fm_link *)&g_fm_dummy;
    return 0;
}
int transport_write(struct transport *c, const unsigned char *d, size_t n) {
    g_send_calls++;
    g_send_last_n = n;
    if (g_send_szn < 64) {
        g_send_dir[g_send_szn] = g_tx_direct_n;
        g_send_sz[g_send_szn++] = n;
    }
    if (g_grpc_win >= 0) {
        long cost = (long)n + 6 + (n < 128 ? 1 : n < 16384 ? 2 : 3);
        if (cost > g_grpc_win) return H2_EWINDOW;
        g_grpc_win -= cost;
    }
    int rc;
    if (g_send_ok_first > 0) {
        g_send_ok_first--;
        rc = 0;
    } else {
        if (g_send_hold) return H2_EWINDOW;
        if (g_send_again_n > 0) { g_send_again_n--; return H2_EWINDOW; }
        rc = g_send_rc;
    }
    if (!rc && g_due_arm) {
        g_due_arm = 0;
        g_due_at = due_mono() + 30;
        g_due_target = g_due_at;
    }
    if (!rc && g_wire_on && g_wire_n + n <= sizeof g_wire && g_wlog_n < 8192) {
        g_wlog[g_wlog_n].t = c;
        g_wlog[g_wlog_n].off = g_wire_n;
        g_wlog[g_wlog_n++].n = n;
        memcpy(g_wire + g_wire_n, d, n);
        g_wire_n += n;
    }
    return rc;
}
int transport_whole_writes(const struct transport *t) { (void)t; return g_whole; }
const struct transport_ops tr_tcp = { .name = "tcp" };
const struct transport_ops tr_grpc = { .name = "grpc" };
int transport_read_zc(struct transport *c, unsigned char *buf, size_t cap,
                      const unsigned char **data, size_t *got) {
    (void)buf; (void)cap;
    g_recv_calls++;
    if (g_due_on_read) {
        uint64_t v;
        ssize_t rd = read(c->link.fd, &v, sizeof v);
        (void)rd;
        g_due_on_read = 0;
        g_due_at = due_mono() + 30;
        g_due_target = g_due_at;
    }
    if (g_room_on_read != -2) { g_room = g_room_on_read; g_room_on_read = -2; }
    *got = 0;
    if (g_recv_rc) return g_recv_rc;
    *data = g_recv_buf;
    *got = g_recv_n;
    g_recv_n = 0;
    return 0;
}
static int g_held_on;
int transport_has_data(const struct transport *c) { (void)c; return g_held_on && g_recv_n > 0; }
long transport_room(struct transport *c) {
    (void)c;
    if (g_grpc_win >= 0) return g_grpc_win > 9 ? g_grpc_win - 9 : 0;
    return g_room;
}
void transport_close(struct transport *c) {
    if (__atomic_load_n(&g_own_fd, __ATOMIC_ACQUIRE) && c->link.fd >= 0 && c->link.fd != g_sess_pipe[0])
        close(c->link.fd);
    c->link.fd = -1;
}
void transport_moved(struct transport *c) { (void)c; }
void transport_set_loop(struct transport *c) { (void)c; }
static int g_up_fd = -1;
int transport_up_fd(const struct transport *t) { (void)t; return g_up_fd; }
static int g_full, g_mask = 1, g_tail;
int transport_full(const struct transport *c, int udp) { (void)c; return g_full >> !!udp & 1; }
int fm_masked(const struct fm_link *l) { return l && g_mask; }
int fm_waits(const struct fm_link *l) { return l && g_tail; }
int transport_due(struct transport *c, uint64_t now_ms, int *next_ms) {
    *next_ms = -1;
    if (g_due_n < 256) g_due_calls[g_due_n++] = now_ms;
    if (g_due_block) {
        struct pollfd p = { .fd = c->link.fd, .events = POLLOUT };
        if (poll(&p, 1, 0) == 1 && (p.revents & POLLOUT)) {
            g_due_block = 0;
            g_due_sent = now_ms;
            return 0;
        }
        *next_ms = 0;
        return 0;
    }
    if (!g_due_at) return 0;
    if (now_ms < g_due_at) {
        *next_ms = (int)(g_due_at - now_ms);
        return 0;
    }
    if (g_due_rc) return g_due_rc;
    g_due_at = 0;
    g_due_sent = now_ms;
    return 0;
}
long transport_mask_room(struct transport *c) { (void)c; return g_mask_room; }
void transport_direct(struct transport *c) { c->link.rx_direct = 1; }
static int g_can_direct = 1;
void transport_tx_direct(struct transport *c) { (void)c; g_tx_direct_n++; }
int transport_can_tx_direct(const struct transport *c) { (void)c; return g_can_direct; }
int tr_xmux_shares(const struct tr_node *n) { (void)n; return 0; }
int tr_xmux_attach(struct transport *t, const struct tr_node *n, const void *key, const void *dl_key,
                   uint16_t owner, const struct xc_ref *ref)
    { (void)t; (void)n; (void)key; (void)dl_key; (void)owner; (void)ref; return XA_NONE; }
void tr_xmux_host(const struct mux_host *h, int (*stale)(const struct xc_ref *r)) { (void)h; (void)stale; }
int tr_xmux_dial(void *link, int timeout_s) { (void)link; (void)timeout_s; return TR_ECONNECT; }
int tr_xmux_event(unsigned idx, uint32_t ev) { (void)idx; (void)ev; return 0; }
int tr_xmux_pass(uint64_t now_ms, int phase) { (void)now_ms; (void)phase; return 0; }
int tr_xmux_cut(const struct transport *t) { (void)t; return 0; }
int tr_xmux_busy(void) { return 0; }
void tr_xmux_dropped(void *link) { (void)link; }
const char *vless_strerror(int rc) { (void)rc; return "stub"; }
int vless_probe(const struct vless_node *node, int timeout_s, char *why, size_t why_n) {
    (void)node; (void)timeout_s; (void)why; (void)why_n; return -1;
}
int vless_probe_timed(const struct vless_node *node, int timeout_s, char *why, size_t why_n,
                      int *handshake_ms, int *ttfb_ms) {
    (void)node; (void)timeout_s; (void)why; (void)why_n; (void)handshake_ms; (void)ttfb_ms;
    return -1;
}

/* ---- device and client packets ------------------------------------------------- */

static struct tun_dev g_tun;
static int g_dev_peer = -1;           /* other end of "TUN": what the tunnel writes */
static struct vless_node g_node;
/* The stack's dialer: real VLESS to the test node. syn_bad swaps ctx for a node with a bad
 * UUID. */
static struct dialer g_dial = { .ops = &vless_dialer, .ctx = &g_node };

#define CLI_IP  0x0164330au           /* 10.51.100.1 in network order, as ip_parse reads it */
#define SRV_IP  0x0771cbcbu
#define CLI_PORT 40000
#define SRV_PORT 443

static int g_fail;
static void check(int ok, const char *what) {
    printf("%-72s %s\n", what, ok ? "ok" : "FAIL");
    if (!ok) g_fail = 1;
}

static unsigned g_syn_mss = 1460;
static unsigned g_syn6_mss = 1440;

/* One client packet in the middle of a TUN batch: gathered data stays gathered. */
static void cli_send_more(uint32_t seq, uint32_t ack, unsigned char flags, uint16_t win,
                          const unsigned char *d, size_t n) {
    unsigned char p[2048];
    size_t l = tcp_build(p, sizeof(p), CLI_IP, SRV_IP, CLI_PORT, SRV_PORT, seq, ack, flags,
                         d, n, win, (flags & TCP_SYN) ? g_syn_mss : 0, -1);
    handle_packet(&g_tun, p, l);
}

/* One client packet as a whole TUN batch: what the loop does after a batch, up_flush. */
static void cli_send(uint32_t seq, uint32_t ack, unsigned char flags, uint16_t win,
                     const unsigned char *d, size_t n) {
    cli_send_more(seq, ack, flags, win, d, n);
    up_flush(&g_tun);
}

/* Read everything the tunnel wrote to the device. Returns the number of packets; last gets the
 * key of the last one (it holds the ack number). */
static int dev_drain(struct flow_key *last) {
    unsigned char p[70000];
    int cnt = 0;
    for (;;) {
        ssize_t r = recv(g_dev_peer, p, sizeof(p), MSG_DONTWAIT);
        if (r <= 0) break;
        struct flow_key k;
        size_t off;
        if (ip_parse(p, (size_t)r, &k, &off) == 0) { if (last) *last = k; cnt++; }
    }
    return cnt;
}

static struct flow_key cli_key(void) {
    struct flow_key k;
    memset(&k, 0, sizeof(k));
    k.src.v4 = CLI_IP; k.dst.v4 = SRV_IP; k.sport = CLI_PORT; k.dport = SRV_PORT; k.proto = 6;
    return k;
}

/* What worker_loop does for a ready job: wait for the connector, up to a deadline, then
 * conn_ready. -1 — no report, or the flow did not open. */
static int wait_ready(struct conn *c, int ms) {
    for (int i = 0; i < ms; i++) {
        if (__atomic_load_n(&c->done, __ATOMIC_ACQUIRE)) return conn_ready(c, &g_tun) ? -1 : 0;
        struct timespec ts = { 0, 1000000 };
        nanosleep(&ts, NULL);
    }
    return -1;
}

/* Open a connection up to "flow ready, the server answered with the header and 1000 bytes, the
 * client has not acknowledged them yet". Client ISN 1000. */
static struct conn *open_conn_isn(uint16_t win, uint32_t isn) {
    struct flow_key k = cli_key();
    struct conn *c = conn_find(&k);
    if (c) conn_drop(c);
    cli_send(isn, 0, TCP_SYN, win, NULL, 0);
    c = conn_find(&k);
    if (!c || !c->pending || wait_ready(c, 2000) != 0) return NULL;
    cli_send(isn + 1, 2, TCP_ACK, win, NULL, 0);
    g_recv_rc = 0;
    g_recv_buf[0] = 0; g_recv_buf[1] = 0;                 /* VLESS reply: version, addons length */
    memset(g_recv_buf + 2, 'r', 1000);
    g_recv_n = 1002;
    drain_conn(c, &g_tun);
    dev_drain(NULL);
    /* Check the setup itself, so a FAIL cannot mean a broken fixture. "VLESS response
     * consumed" is dialer state, kept in its session. */
    const struct vl_sess *vs = SESS(c);
    if (!vs->established || c->rtx.len != 1000 || c->srv_closed) return NULL;
    return c;
}

static struct conn *open_conn(uint16_t win) { return open_conn_isn(win, 1000); }

/* ---- checks -------------------------------------------------------------------- */

/* Not one connector thread could be created. The SYN must be refused: a queue taken as started
 * would answer SYN-ACK and leave the job pending forever, with neither RST nor retry. */
static void t_no_connectors(void) {
    g_refuse_threads = 1;
    struct flow_key k = cli_key();
    cli_send(1000, 0, TCP_SYN, 65535, NULL, 0);
    struct conn *c = conn_find(&k);
    struct flow_key last;
    int synack = 0;
    int n = dev_drain(&last);
    if (n && (last.tcp_flags & TCP_SYN)) synack = 1;
    check(!c && !synack, "no connector threads: SYN refused, no SYN-ACK sent");
    if (c) conn_drop(c);

    /* Threads work again: the next SYN must get a connector, the failure does not stick. */
    g_refuse_threads = 0;
    cli_send(1000, 0, TCP_SYN, 65535, NULL, 0);
    c = conn_find(&k);
    check(c && c->pending && wait_ready(c, 2000) == 0,
          "after the failure, connectors start on the next SYN");
    if (c) conn_drop(c);
    dev_drain(NULL);
}

/* The server speaks first (SSH, SMTP): the client sends nothing after the handshake. VLESS gives
 * the node the destination only in the request header, so the stack must send the header alone
 * after SERVER_FIRST_MS, once, and without a Vision frame (as Xray's client does). Before this
 * such a flow never opened: the node waited for the header, the client for the greeting. */
static void server_first(const char *flow, size_t header_n) {
    snprintf(g_node.flow, sizeof(g_node.flow), "%s", flow);
    struct flow_key k = cli_key();
    cli_send(1000, 0, TCP_SYN, 65535, NULL, 0);
    struct conn *c = conn_find(&k);
    if (!c || wait_ready(c, 2000) != 0) {
        check(0, "server first: test connection did not open");
        if (c) conn_drop(c);
        g_node.flow[0] = 0;
        return;
    }
    char what[96];
    int calls = g_send_calls;
    /* The SYN-ACK was lost: the client has not acknowledged it and will repeat its SYN. Opening
     * the flow now would let the server's answer go out ahead of the handshake, after which the
     * repeated SYN can no longer be answered: nothing may go, however long it waits. */
    conn_deadlines(c, &g_tun, g_now_ns + 2000 * 1000000ull);
    snprintf(what, sizeof(what), "server first%s: nothing sent before the client's ACK",
             flow[0] ? ", Vision" : "");
    check(g_send_calls == calls && c->our_seq == 2, what);
    cli_send(1001, 2, TCP_ACK, 65535, NULL, 0);
    conn_deadlines(c, &g_tun, c->estab_ns + 499 * 1000000ull);
    snprintf(what, sizeof(what), "server first%s: nothing sent at 499 ms", flow[0] ? ", Vision" : "");
    check(g_send_calls == calls, what);
    conn_deadlines(c, &g_tun, c->estab_ns + 500 * 1000000ull);
    const struct vl_sess *vs = SESS(c);
    snprintf(what, sizeof(what), "server first%s: then at 500 ms the %zu-byte header alone",
             flow[0] ? ", Vision" : "", header_n);
    check(g_send_calls == calls + 1 && g_send_last_n == header_n && vs->header_sent, what);
    conn_deadlines(c, &g_tun, c->estab_ns + 600 * 1000000ull);
    snprintf(what, sizeof(what), "server first%s: and only once", flow[0] ? ", Vision" : "");
    check(g_send_calls == calls + 1, what);
    conn_drop(c);
    dev_drain(NULL);
    g_node.flow[0] = 0;
}

static void t_server_first(void) {
    server_first("", 26);                    /* version, UUID, no addons, cmd, port, IPv4 */
    server_first("xtls-rprx-vision", 44);    /* plus the flow addon: 0a 10 "xtls-rprx-vision" */
}

static struct conn *sf_pending(int connect_ms) {
    snprintf(g_node.flow, sizeof(g_node.flow), "xtls-rprx-vision");
    __atomic_store_n(&g_connect_ms, connect_ms, __ATOMIC_RELEASE);
    struct flow_key k = cli_key();
    g_now_ns = now_ns();
    cli_send(1000, 0, TCP_SYN, 65535, NULL, 0);
    struct conn *c = conn_find(&k);
    return c && c->pending ? c : NULL;
}

static int sf_ready(struct conn *c) {
    uint64_t end = now_ns() + 10000 * 1000000ull;
    while (!__atomic_load_n(&c->done, __ATOMIC_ACQUIRE) && now_ns() < end) {
        struct timespec ts = { 0, 1000000 };
        nanosleep(&ts, NULL);
    }
    __atomic_store_n(&g_connect_ms, 0, __ATOMIC_RELEASE);
    if (!__atomic_load_n(&c->done, __ATOMIC_ACQUIRE)) return -1;
    g_now_ns = now_ns();
    return conn_ready(c, &g_tun) ? -2 : 0;
}

static void sf_end(struct conn *c) {
    __atomic_store_n(&g_connect_ms, 0, __ATOMIC_RELEASE);
    if (c) conn_drop(c);
    dev_drain(NULL);
    g_node.flow[0] = 0;
}

/* catches: the wait counted from the client's handshake while the link was still dialing */
static void t_server_first_from_ready(void) {
    struct conn *c = sf_pending(301);
    if (!c) {
        check(0, "server first from ready: fixture pending connection");
        sf_end(NULL);
        return;
    }
    cli_send(1001, 2, TCP_ACK, 65535, NULL, 0);
    uint64_t t0 = c->estab_ns;
    int calls = g_send_calls;
    int r = sf_ready(c);
    if (r != 0) {
        check(0, r == -1 ? "server first from ready: fixture dial done" : "server first from ready: fixture flow ready");
        sf_end(NULL);
        return;
    }
    check(t0 && c->estab_ns >= t0 + 300 * 1000000ull,
          "server first from ready: the wait starts when the link is ready");
    conn_deadlines(c, &g_tun, t0 + 600 * 1000000ull);
    check(g_send_calls == calls, "server first from ready: nothing 600 ms after the client's handshake");
    conn_deadlines(c, &g_tun, c->estab_ns + 500 * 1000000ull);
    check(g_send_calls == calls + 1 && g_send_last_n == 44,
          "server first from ready: the header alone 500 ms after the link is ready");
    sf_end(c);
}

/* catches: the helper's condition without sent_any, which keeps a flow that spoke waiting and spins the loop */
static void t_server_first_early_twin(void) {
    struct conn *c = sf_pending(100);
    if (!c) {
        check(0, "server first early: fixture pending connection");
        sf_end(NULL);
        return;
    }
    unsigned char d[100];
    memset(d, 'e', sizeof d);
    cli_send(1001, 2, TCP_ACK | TCP_PSH, 65535, d, sizeof d);
    int held = c->early_n == 100;
    int calls = g_send_calls;
    g_send_szn = 0;
    if (!held || sf_ready(c) != 0) {
        check(0, "server first early: fixture early data and flow ready");
        sf_end(NULL);
        return;
    }
    check(g_send_calls == calls + 1 && g_send_last_n > 44 + 100 && !c->early,
          "server first early: the header and the data in one send at ready");
    int gone = conn_deadlines(c, &g_tun, c->estab_ns + 500 * 1000000ull);
    if (!gone) gone = conn_deadlines(c, &g_tun, c->estab_ns + 1000 * 1000000ull);
    int lone = 0;
    for (int i = 0; i < g_send_szn; i++) lone |= g_send_sz[i] == 44;
    check(!gone && g_send_calls == calls + 1 && !lone && first_wait_left(c, c->estab_ns + 1000 * 1000000ull) < 0,
          "server first early: no lone header after the data");
    sf_end(gone ? NULL : c);
}

/* catches: a flow the node already ended still waiting for its first payload */
static void t_server_first_srv_closed(void) {
    struct flow_key k = cli_key();
    cli_send(1000, 0, TCP_SYN, 65535, NULL, 0);
    struct conn *c = conn_find(&k);
    if (!c || wait_ready(c, 2000) != 0) {
        check(0, "server first closed: fixture connection");
        if (c) conn_drop(c);
        return;
    }
    g_now_ns = now_ns();
    cli_send(1001, 2, TCP_ACK, 65535, NULL, 0);
    g_recv_rc = -1;
    g_recv_n = 0;
    drain_conn(c, &g_tun);
    g_recv_rc = 0;
    c = conn_find(&k);
    if (!c || !c->srv_closed || c->sent_any) {
        check(0, "server first closed: fixture stream ended by the node");
        if (c) conn_drop(c);
        dev_drain(NULL);
        return;
    }
    int calls = g_send_calls;
    int64_t left = first_wait_left(c, c->estab_ns + 600 * 1000000ull);
    int gone = conn_deadlines(c, &g_tun, c->estab_ns + 600 * 1000000ull);
    check(left < 0 && g_send_calls == calls, "server first closed: no header into a stream the node ended");
    if (!gone) conn_drop(c);
    dev_drain(NULL);
}

/* catches: the helper's condition without early, which sends a lone header ahead of refused early data */
static void t_server_first_early_refused(void) {
    struct conn *c = sf_pending(100);
    if (!c) {
        check(0, "server first early refused: fixture pending connection");
        sf_end(NULL);
        return;
    }
    unsigned char d[100];
    memset(d, 'e', sizeof d);
    cli_send(1001, 2, TCP_ACK | TCP_PSH, 65535, d, sizeof d);
    int held = c->early_n == 100;
    g_send_szn = 0;
    g_send_again_n = 2;
    if (!held || sf_ready(c) != 0 || !c->early) {
        g_send_again_n = 0;
        check(0, "server first early refused: fixture early data held at ready");
        sf_end(NULL);
        return;
    }
    int gone = conn_deadlines(c, &g_tun, c->estab_ns + 500 * 1000000ull);
    int lone = 0;
    for (int i = 0; i < g_send_szn; i++) lone |= g_send_sz[i] == 44;
    if (!gone) gone = conn_deadlines(c, &g_tun, c->estab_ns + 600 * 1000000ull);
    g_send_again_n = 0;
    check(!gone && !lone && !c->early && g_send_last_n > 44 + 100,
          "server first early refused: the data goes with the header, never a lone header first");
    sf_end(gone ? NULL : c);
}

/* The node's room caps the client's window (dialer_ops.room). Before, the client was granted the
 * full window whatever the node could take: against a 94 KB HTTP/2 window every refusal was a
 * "loss" and a retransmission timeout, uploads over grpc ran at 10-20 Mbit/s with stalls. */
static void t_room_window(void) {
    struct conn *c = open_conn(65535);
    if (!c) { check(0, "room: test connection did not open"); return; }
    unsigned char d[100];
    memset(d, 'u', sizeof(d));
    struct flow_key last;
    uint32_t seq = 1001;
    cli_send(seq, 2, TCP_ACK | TCP_PSH, 65535, d, sizeof(d));        /* the header goes */
    seq += sizeof(d);
    flush_acks(&g_tun);
    dev_drain(&last);
    check(last.window == 65535, "room: no limit from the transport, the full window");

    g_room = 5000;
    cli_send(seq, 2, TCP_ACK | TCP_PSH, 65535, d, sizeof(d));
    seq += sizeof(d);
    flush_acks(&g_tun);
    memset(&last, 0, sizeof(last));
    dev_drain(&last);
    check(last.ack == seq && last.window == 5000, "room: the window is capped by the node's room");

    g_room = 0;
    cli_send(seq, 2, TCP_ACK | TCP_PSH, 65535, d, sizeof(d));
    seq += sizeof(d);
    flush_acks(&g_tun);
    memset(&last, 0, sizeof(last));
    dev_drain(&last);
    check(last.ack == seq && last.window == 0, "room: no room, zero window");

    /* The client's zero-window probe: one number below the expected, no data. */
    cli_send(seq - 1, 2, TCP_ACK, 65535, NULL, 0);
    flush_acks(&g_tun);
    memset(&last, 0, sizeof(last));
    int n = dev_drain(&last);
    check(n == 1 && last.ack == seq && last.window == 0, "room: a zero-window probe is answered");

    /* A WINDOW_UPDATE from the node: the window update goes to the client without waiting for
     * a packet from it. */
    g_room_on_read = 60000;
    g_win_woke = 0;
    drain_conn(c, &g_tun);
    check(c->ack_due && g_win_woke, "room: grown by a read from the node, window update due");
    flush_acks(&g_tun);
    g_win_woke = 0;
    memset(&last, 0, sizeof(last));
    n = dev_drain(&last);
    check(n >= 1 && last.ack == seq && last.window == 60000, "room: the update carries the new window");

    /* Growth below WIN_UPDATE_MIN on an open window waits for the next ACK. */
    g_room_on_read = 60000 + WIN_UPDATE_MIN - 1;
    drain_conn(c, &g_tun);
    check(!c->ack_due && !g_win_woke, "room: small growth sends nothing by itself");

    g_room = -1;
    g_room_on_read = -2;

    /* The loop behind the device (a TUN batch hit TUN_DRAIN_MAX): a scaled client gets at most
     * RCV_WND_BACKLOG, so its unacknowledged data, which waits in the device queue ahead of the
     * ACKs of downloads, stays short; the full window again once the loop keeps up. */
    uint32_t save_wnd = g_rcv_wnd;
    uint8_t save_shift = g_rcv_shift;
    rcv_window_set(4u << 20);
    c->ws_on = 1;
    uint32_t full = (uint32_t)rcv_win_field(c) << g_rcv_shift;
    g_tun_backlog = 1;
    uint32_t held = (uint32_t)rcv_win_field(c) << g_rcv_shift;
    g_tun_backlog = 0;
    uint32_t back = (uint32_t)rcv_win_field(c) << g_rcv_shift;
    check(full >= (4u << 20) && held <= RCV_WND_BACKLOG && held > RCV_WND_BACKLOG / 2 && back == full,
          "backlog: the window drops to RCV_WND_BACKLOG while behind, and comes back");
    c->ws_on = 0;
    g_rcv_wnd = save_wnd;
    g_rcv_shift = save_shift;
    conn_drop(c);
    dev_drain(NULL);
}

static void t_node_closed_with_no_room_opens_the_window(void) {
    struct conn *c = open_conn(65535);
    if (!c) { check(0, "no room at the close: test connection did not open"); return; }
    unsigned char d[100];
    memset(d, 'u', sizeof d);
    struct flow_key last = {0};
    g_room = 0;
    cli_send(1001, 1002, TCP_ACK | TCP_PSH, 65535, d, sizeof d);
    flush_acks(&g_tun);
    dev_drain(&last);
    check(last.window == 0, "no room at the close: the client's window is shut before it");
    c->srv_closed = 1;
    c->closed_at = g_now_ns;
    memset(&last, 0, sizeof last);
    int gone = conn_deadlines(c, &g_tun, g_now_ns);
    int n = dev_drain(&last);
    g_room = -1;
    check(gone == 1 && n == 1 && (last.tcp_flags & TCP_FIN) && last.window == 65535,
          "no room at the close: the FIN opens the window, so the upload goes on and meets its RST");
    if (!gone) conn_drop(c);
    dev_drain(NULL);
}

static int g_fin_calls, g_fin_rc, g_fin_at;
static int t_fin_count(const void *ctx, void *sess) {
    (void)ctx;
    (void)sess;
    g_fin_calls++;
    g_fin_at = g_send_calls;
    return g_fin_rc;
}

static void t_client_fin_reaches_the_dialer(void) {
    static struct dialer_ops fo;
    fo = vless_dialer;
    fo.finish = t_fin_count;
    static struct dialer fd = { .ops = &fo, .ctx = &g_node };
    stack_setup(&fd);
    struct conn *c = open_conn(65535);
    if (!c) { check(0, "client FIN: test connection did not open"); stack_setup(&g_dial); return; }
    unsigned char d[10];
    memset(d, 'f', sizeof d);
    g_fin_calls = 0;
    g_fin_rc = SEND_AGAIN;
    int calls = g_send_calls;
    cli_send(1001, 2, TCP_ACK | TCP_FIN, 65535, d, sizeof d);
    check(c->client_fin && g_fin_calls == 0, "client FIN: taken, the dialer not asked yet");
    conn_deadlines(c, &g_tun, g_now_ns);
    check(g_fin_calls == 1 && g_fin_at == calls + 1, "client FIN: the dialer is told after the segment's data");
    conn_deadlines(c, &g_tun, g_now_ns);
    check(g_fin_calls == 2, "client FIN: a FIN the dialer cannot take yet is offered again");
    g_fin_rc = SEND_OK;
    conn_deadlines(c, &g_tun, g_now_ns);
    conn_deadlines(c, &g_tun, g_now_ns);
    check(g_fin_calls == 3 && conn_find(&c->key) == c, "client FIN: once taken, never again, and the flow stays");
    conn_drop(c);
    dev_drain(NULL);
    c = open_conn(65535);
    if (!c) { check(0, "client FIN: test connection did not open"); stack_setup(&g_dial); return; }
    g_fin_calls = 0;
    cli_send(1001, 2, TCP_ACK | TCP_FIN, 65535, d, sizeof d);
    c->srv_closed = 1;
    c->closed_at = g_now_ns;
    conn_deadlines(c, &g_tun, g_now_ns);
    check(g_fin_calls == 0, "client FIN: not told once the server has closed");
    conn_drop(c);
    dev_drain(NULL);
    c = open_conn(65535);
    if (!c) { check(0, "client FIN: test connection did not open"); stack_setup(&g_dial); return; }
    g_fin_calls = 0;
    check(early_hold(c, d, sizeof d) == 0, "client FIN: a tail held for the node");
    c->client_fin = 1;
    g_send_again_n = 1;
    calls = g_send_calls;
    conn_deadlines(c, &g_tun, g_now_ns);
    check(c->early && g_fin_calls == 0, "client FIN: not told while data before the FIN waits");
    conn_deadlines(c, &g_tun, g_now_ns);
    check(!c->early && g_fin_calls == 1 && g_fin_at > calls, "client FIN: told once that data went");
    conn_drop(c);
    dev_drain(NULL);
    c = open_conn(65535);
    if (!c) { check(0, "client FIN: test connection did not open"); stack_setup(&g_dial); return; }
    struct flow_key k = c->key, last;
    g_fin_rc = SEND_FATAL;
    cli_send(1001, 2, TCP_ACK | TCP_FIN, 65535, NULL, 0);
    dev_drain(NULL);
    int gone = conn_deadlines(c, &g_tun, g_now_ns);
    memset(&last, 0, sizeof last);
    dev_drain(&last);
    check(gone == 1 && !conn_find(&k) && (last.tcp_flags & TCP_RST), "client FIN: a FIN the dialer refuses resets the client");
    g_fin_rc = SEND_OK;
    stack_setup(&g_dial);
}

static void t_drain_waits_for_the_dialers_fin(void) {
    static struct dialer_ops fo;
    fo = vless_dialer;
    fo.finish = t_fin_count;
    static struct dialer fd = { .ops = &fo, .ctx = &g_node };
    stack_setup(&fd);
    struct conn *c = open_conn(65535);
    if (!c) { check(0, "drain: test connection did not open"); stack_setup(&g_dial); return; }
    struct flow_key k = c->key;
    g_fin_rc = SEND_AGAIN;
    g_fin_calls = 0;
    cli_send(1001, 2, TCP_ACK | TCP_FIN, 65535, NULL, 0);
    c->last = g_now_s - 10;
    conn_deadlines(c, &g_tun, g_now_ns);
    check(conn_find(&k) == c && !c->srv_closed && g_fin_calls == 1,
          "drain: a FIN the dialer has not taken keeps the flow past the drain time");
    g_fin_rc = SEND_OK;
    conn_deadlines(c, &g_tun, g_now_ns);
    check(c->fin_up && !c->srv_closed, "drain: once the dialer takes the FIN, the drain starts from there");
    c->last = g_now_s - 10;
    conn_deadlines(c, &g_tun, g_now_ns);
    check(c->srv_closed, "drain: then the silence closes it as before");
    conn_drop(c);
    dev_drain(NULL);
    stack_setup(&g_dial);
    c = open_conn(65535);
    if (!c) { check(0, "drain: test connection did not open"); return; }
    cli_send(1001, 2, TCP_ACK | TCP_FIN, 65535, NULL, 0);
    c->last = g_now_s - 10;
    conn_deadlines(c, &g_tun, g_now_ns);
    check(c->srv_closed, "drain: a dialer without finish drains as before");
    conn_drop(c);
    dev_drain(NULL);
    g_fin_rc = SEND_OK;
}

static int t_send_take(const void *ctx, void *sess, const struct flow_key *k, int udp, const unsigned char *d, size_t n) {
    (void)ctx, (void)sess, (void)k, (void)udp, (void)d, (void)n;
    return SEND_OK;
}

static int t_due_later(void *sess, uint64_t now_ms, int *next_ms) {
    (void)sess, (void)now_ms;
    *next_ms = 50;
    return SEND_OK;
}

static int (*g_half_due)(void *, uint64_t, int *);
static int half_closed_after(const char *req, const char *resp, const char *more, int silent_s, int full) {
    static struct dialer_ops fo;
    fo = vless_dialer;
    fo.finish = t_fin_count;
    fo.send = t_send_take;
    if (g_half_due) fo.due = g_half_due, fo.fd_up = NULL;
    static struct dialer fd = { .ops = &fo, .ctx = &g_node };
    stack_setup(&fd);
    g_fin_rc = SEND_OK;
    struct conn *c = open_conn(65535);
    if (!c) { check(0, "half-close: test connection did not open"); stack_setup(&g_dial); return -1; }
    int ok = !req || upstream_send(c, (const unsigned char *)req, strlen(req)) == SEND_OK;
    if (resp) ok &= emit_to_client(c, &g_tun, (const unsigned char *)resp, strlen(resp)) == 0;
    c->client_ack = c->our_seq;
    rtx_drop(&c->rtx, c->rtx.len);
    if (more) ok &= upstream_send(c, (const unsigned char *)more, strlen(more)) == SEND_OK;
    cli_send(1001, 2, TCP_ACK | TCP_FIN, 65535, NULL, 0);
    conn_deadlines(c, &g_tun, g_now_ns);
    ok &= c->client_fin && c->fin_up;
    if (full) g_free_n = g_slot_count - conn_cap() + conn_cap() / 2;
    c->last = g_now_s - silent_s;
    int closed = conn_deadlines(c, &g_tun, g_now_ns);
    if (!closed) conn_drop(c);
    dev_drain(NULL);
    stack_setup(&g_dial);
    return ok ? closed : -1;
}

static void t_a_half_closed_client_waits_for_its_answer(void) {
    check(half_closed_after("GET / HTTP/1.0\r\n\r\n", NULL, NULL, 30, 0) == 0 &&
              half_closed_after("GET / HTTP/1.0\r\n\r\n", NULL, NULL, 31, 0) == 1,
          "half-close with a request unanswered: 30 s of silence, not 5");
    check(half_closed_after("a", "b", NULL, 5, 0) == 0 && half_closed_after("a", "b", NULL, 6, 0) == 1,
          "  answered: 5 s as before");
    check(half_closed_after("a", "b", "c", 30, 0) == 0, "  answered and asked again: 30 s");
    check(half_closed_after(NULL, NULL, NULL, 6, 0) == 1, "  nothing asked: 5 s");
    check(half_closed_after("\x16\x03\x01", "b", "\x17\x03\x03", 6, 0) == 1, "  TLS, its closing alert last: 5 s");
    check(half_closed_after("a", NULL, NULL, 6, 1) == 1, "  half of the slots taken: 5 s");
    g_half_due = t_due_later;
    check(half_closed_after("a", "b", NULL, 5, 0) == 0 && half_closed_after("a", "b", NULL, 6, 0) == 1,
          "  a dialer that asks for time with nothing to send: 5 s");
    g_half_due = NULL;
}

/* Consecutive data segments of one flow in one TUN batch go to the node as ONE send (g_up in
 * stack.c): one TLS record and one write instead of one per 1.4 KB segment, which cost uploads
 * 80% of the loop. Acknowledged only once the node took them, as before. */
static void t_gather(void) {
    struct conn *c = open_conn(65535);
    if (!c) { check(0, "gather: test connection did not open"); return; }
    unsigned char d[1000];
    memset(d, 'g', sizeof(d));
    struct flow_key last;
    int calls = g_send_calls;
    cli_send_more(1001, 2, TCP_ACK, 65535, d, sizeof(d));
    cli_send_more(2001, 2, TCP_ACK, 65535, d, sizeof(d));
    cli_send_more(3001, 2, TCP_ACK | TCP_PSH, 65535, d, sizeof(d));
    check(g_send_calls == calls && c->client_seq == 1001,
          "gather: three segments in a batch, nothing sent or acknowledged yet");
    up_flush(&g_tun);
    flush_acks(&g_tun);
    memset(&last, 0, sizeof(last));
    dev_drain(&last);
    check(g_send_calls == calls + 1 && g_send_last_n == 26 + 3000 && c->client_seq == 4001 &&
          last.ack == 4001, "gather: end of batch, one send (header + 3000), one ACK of all");

    /* A FIN after gathered data: the data goes first, then the FIN's own segment. */
    calls = g_send_calls;
    cli_send_more(4001, 2, TCP_ACK, 65535, d, sizeof(d));
    cli_send_more(5001, 2, TCP_ACK | TCP_FIN, 65535, d, 10);
    check(g_send_calls == calls + 2 && c->client_seq == 5012 && c->client_fin,
          "gather: a FIN sends the gathered data first, in order");
    conn_drop(c);
    dev_drain(NULL);

    /* A gap: the gathered bytes go, the segment past the gap is not taken. */
    c = open_conn(65535);
    if (!c) { check(0, "gather: test connection did not open"); return; }
    calls = g_send_calls;
    cli_send_more(1001, 2, TCP_ACK, 65535, d, sizeof(d));
    cli_send_more(3001, 2, TCP_ACK, 65535, d, sizeof(d));
    up_flush(&g_tun);
    check(g_send_calls == calls + 1 && c->client_seq == 2001,
          "gather: a segment past a gap sends what was gathered, and is not taken");

    /* The node refuses the gathered send (window closed): nothing is acknowledged, and the
     * continuation in the same batch is not taken either: the client resends from 2001. */
    g_send_again_n = 1;
    g_recv_rc = -1;                     /* no WINDOW_UPDATE comes: the wait reads end of stream */
    cli_send_more(2001, 2, TCP_ACK, 65535, d, sizeof(d));
    up_flush(&g_tun);
    check(c->client_seq == 2001, "gather: send refused, nothing acknowledged");
    g_send_again_n = 0;
    g_recv_rc = 0;
    conn_drop(c);
    dev_drain(NULL);

    /* The buffer is full and the next segment forces a send, which the node refuses (window
     * closed, and still closed after the wait). That segment follows bytes that were NOT taken:
     * it must not start a new gathering, or the stream would skip them. */
    c = open_conn(65535);
    if (!c) { check(0, "gather: test connection did not open"); return; }
    uint32_t seq = 1001;
    while (seq - 1001 + sizeof(d) <= UP_MAX) {
        cli_send_more(seq, 2, TCP_ACK, 65535, d, sizeof(d));
        seq += sizeof(d);
    }
    g_send_again_n = 2;                 /* the send and its retry after the wait */
    g_recv_rc = 0;
    g_recv_n = 0;
    cli_send_more(seq, 2, TCP_ACK, 65535, d, sizeof(d));
    up_flush(&g_tun);
    check(c->client_seq == 1001 && g_ls->up.c == NULL,
          "gather: a refused send when full, the next segment is not taken either");
    g_send_again_n = 0;
    conn_drop(c);
    dev_drain(NULL);
}

static unsigned char g_up_stream[16400];

static void up_stream_fill(void) {
    for (size_t i = 0; i < sizeof g_up_stream; i++) g_up_stream[i] = (unsigned char)('a' + i / 1000);
}

static struct conn *up_open_isn(uint32_t isn) {
    struct conn *c = open_conn_isn(65535, isn);
    if (!c) return NULL;
    unsigned char d[100];
    memset(d, 'h', sizeof d);
    cli_send(isn + 1, 2, TCP_ACK, 65535, d, sizeof d);
    flush_acks(&g_tun);
    dev_drain(NULL);
    if (c->client_seq != isn + 101 || !((const struct vl_sess *)SESS(c))->header_sent) return NULL;
    g_send_szn = 0;
    g_wire_on = 1;
    g_wire_n = 0;
    g_wlog_n = 0;
    return c;
}

static struct conn *up_open(void) { return up_open_isn(1000); }

static void up_close(struct conn *c) {
    g_wire_on = 0;
    g_send_ok_first = 0;
    g_send_again_n = 0;
    g_send_rc = 0;
    g_whole = 0;
    g_room = -1;
    g_grpc_win = -1;
    g_recv_rc = 0;
    g_recv_n = 0;
    g_node.flow[0] = 0;
    if (c && c->used) conn_drop(c);
    dev_drain(NULL);
}

static void up_gather(uint32_t seq, int segs) {
    for (int i = 0; i < segs; i++)
        cli_send_more(seq + (uint32_t)i * 1000, 2, TCP_ACK, 65535, g_up_stream + i * 1000, 1000);
}

static void t_up_cut(void) {
    /* catches: the gather sent as one 16 KiB write */
    up_stream_fill();
    struct conn *c = up_open();
    if (!c) { check(0, "up cut: test connection did not open"); up_close(NULL); return; }
    uint32_t seq = c->client_seq;
    up_gather(seq, 16);
    up_flush(&g_tun);
    flush_acks(&g_tun);
    struct flow_key last;
    memset(&last, 0, sizeof last);
    int acks = dev_drain(&last);
    check(g_send_szn == 2 && g_send_sz[0] == 8192 && g_send_sz[1] == 7808 &&
              g_wire_n == 16000 && !memcmp(g_wire, g_up_stream, 16000),
          "up cut: a 16000-byte gather goes as 8192 + 7808, in order");
    check(c->client_seq == seq + 16000 && acks == 1 && last.ack == seq + 16000,
          "up cut: all 16000 acknowledged, with one ACK");
    up_close(c);
}

static void t_up_cut_partial(void) {
    /* catches: all or nothing acknowledged for a partly taken gather */
    up_stream_fill();
    struct conn *c = up_open();
    if (!c) { check(0, "up cut partial: test connection did not open"); up_close(NULL); return; }
    uint32_t seq = c->client_seq;
    g_send_ok_first = 1;
    g_send_again_n = 2;
    g_recv_rc = 0;
    g_recv_n = 0;
    up_gather(seq, 16);
    up_flush(&g_tun);
    check(g_send_szn == 3 && g_send_sz[0] == 8192 && g_send_sz[1] == 7808 && g_send_sz[2] == 7808 &&
              g_wire_n == 8192 && !memcmp(g_wire, g_up_stream, 8192),
          "up cut partial: the first piece taken, the second refused twice");
    flush_acks(&g_tun);
    struct flow_key last;
    memset(&last, 0, sizeof last);
    dev_drain(&last);
    check(c->client_seq == seq + 8192 && g_ls->up.c == NULL && c->used && !c->srv_closed &&
              last.ack == seq + 8192,
          "up cut partial: exactly the 8192 taken bytes acknowledged, nothing left gathered");
    g_send_szn = 0;
    cli_send(seq + 8192, 2, TCP_ACK, 65535, g_up_stream + 8192, 1000);
    check(g_send_szn == 1 && g_send_sz[0] == 1000 && c->client_seq == seq + 9192 &&
              g_wire_n == 9192 && !memcmp(g_wire, g_up_stream, 9192),
          "up cut partial: the client's resend at the new seq goes on, no byte lost or doubled");
    up_close(c);
}

static void t_up_cut_resend_whole(void) {
    up_stream_fill();
    struct conn *c = up_open();
    if (!c) { check(0, "up cut resend: test connection did not open"); up_close(NULL); return; }
    uint32_t seq = c->client_seq;
    g_send_ok_first = 1;
    g_send_again_n = 2;
    g_recv_rc = 0;
    g_recv_n = 0;
    up_gather(seq, 16);
    up_flush(&g_tun);
    flush_acks(&g_tun);
    dev_drain(NULL);
    if (c->client_seq != seq + 8192) { check(0, "up cut resend: the first piece was not taken"); up_close(c); return; }
    g_send_szn = 0;
    c->ack_due = 0;
    cli_send(seq + 7000, 2, TCP_ACK, 65535, g_up_stream + 7000, 1000);
    check(g_send_szn == 0 && c->client_seq == seq + 8192 && c->ack_due && g_wire_n == 8192,
          "up cut resend: a segment wholly below the ACK is dropped and acknowledged again");
    cli_send(seq + 9000, 2, TCP_ACK, 65535, g_up_stream + 9000, 1000);
    struct flow_key last;
    memset(&last, 0, sizeof last);
    int acks = dev_drain(&last);
    check(g_send_szn == 0 && c->client_seq == seq + 8192 && acks == 1 && last.ack == seq + 8192 && g_wire_n == 8192,
          "up cut resend: a segment past the ACK is kept and the ACK repeated");
    cli_send(seq + 8000, 2, TCP_ACK, 65535, g_up_stream + 8000, 1000);
    check(g_send_szn == 1 && g_send_sz[0] == 1808 && c->client_seq == seq + 10000 &&
              g_wire_n == 10000 && !memcmp(g_wire, g_up_stream, 10000),
          "up cut resend: the segment across the ACK sends its 808-byte tail, then the kept 1000");
    cli_send(seq + 9000, 2, TCP_ACK | TCP_FIN, 65535, g_up_stream + 9000, 1001);
    check(g_send_szn == 2 && g_send_sz[1] == 1 && c->client_seq == seq + 10002 && c->client_fin &&
              g_wire_n == 10001 && !memcmp(g_wire, g_up_stream, 10001),
          "up cut resend: a FIN on a trimmed segment stays with its tail");
    up_close(c);
    c = up_open();
    if (!c) { check(0, "up cut resend: second test connection did not open"); up_close(NULL); return; }
    seq = c->client_seq;
    cli_send(seq, 2, TCP_ACK, 65535, g_up_stream, 1000);
    g_send_szn = 0;
    cli_send(seq, 2, TCP_ACK | TCP_FIN, 65535, g_up_stream, 1000);
    check(g_send_szn == 0 && c->client_seq == seq + 1001 && c->client_fin && g_wire_n == 1000,
          "up cut resend: taken data resent with a FIN gives the FIN alone");
    up_close(c);
}

static void t_up_cut_resend_wrap(void) {
    /* catches: the trim bounds compared unsigned, so a resent segment across 2^32 is dropped */
    up_stream_fill();
    struct conn *c = up_open_isn(0xFFFFFFFFu - 8200u);
    if (!c) { check(0, "up cut resend wrap: test connection did not open"); up_close(NULL); return; }
    uint32_t seq = c->client_seq;
    g_send_ok_first = 1;
    g_send_again_n = 2;
    g_recv_rc = 0;
    g_recv_n = 0;
    up_gather(seq, 16);
    up_flush(&g_tun);
    flush_acks(&g_tun);
    dev_drain(NULL);
    if (seq != 0xFFFFFFFFu - 8099u || c->client_seq != 92) {
        check(0, "up cut resend wrap: the partial ACK did not land past 2^32");
        up_close(c);
        return;
    }
    g_send_szn = 0;
    cli_send(seq + 8000, 2, TCP_ACK, 65535, g_up_stream + 8000, 1000);
    check(g_send_szn == 1 && g_send_sz[0] == 808 && c->client_seq == 900 &&
              g_wire_n == 9000 && !memcmp(g_wire, g_up_stream, 9000),
          "up cut resend wrap: the segment across 2^32 sends its 808-byte tail only");
    up_close(c);
}

static void t_up_cut_resend_early(void) {
    /* catches: a fully taken duplicate trimmed to nothing and held behind the early tail without an ACK */
    up_stream_fill();
    struct conn *c = up_open();
    if (!c) { check(0, "up cut resend early: test connection did not open"); up_close(NULL); return; }
    uint32_t seq = c->client_seq;
    c->early = malloc(EARLY_CAP);
    if (!c->early) { check(0, "up cut resend early: no memory"); up_close(c); return; }
    memset(c->early, 'e', 10);
    c->early_n = 10;
    c->early_off = 0;
    g_send_again_n = 1;
    c->ack_due = 0;
    unsigned char d[100];
    memset(d, 'h', sizeof d);
    cli_send(seq - 100, 2, TCP_ACK, 65535, d, sizeof d);
    check(c->ack_due && g_send_szn == 0 && c->client_seq == seq && c->early_n == 10 && c->early_off == 0,
          "up cut resend early: a taken duplicate is acknowledged again while the early tail waits");
    up_close(c);
}

static void t_up_cut_fatal(void) {
    /* catches: client_seq moved only after the whole gather, or the rest skipped */
    up_stream_fill();
    struct conn *c = up_open();
    if (!c) { check(0, "up cut fatal: test connection did not open"); up_close(NULL); return; }
    uint32_t seq = c->client_seq;
    struct flow_key k = cli_key();
    g_send_ok_first = 1;
    g_send_rc = -1;
    up_gather(seq, 16);
    up_flush(&g_tun);
    struct flow_key last;
    memset(&last, 0, sizeof last);
    dev_drain(&last);
    check(g_send_szn == 2 && g_send_sz[0] == 8192 && g_send_sz[1] == 7808 && conn_find(&k) == NULL,
          "up cut fatal: the second piece fails, the flow is reset");
    check((last.tcp_flags & TCP_RST) && last.ack == seq + 8192,
          "up cut fatal: the RST acknowledges the taken 8192 bytes");
    up_close(NULL);
}

static void t_up_whole_packet_up(void) {
    /* catches: private packet-up cut into two POSTs per gather */
    up_stream_fill();
    struct conn *c = up_open();
    if (!c) { check(0, "up whole: test connection did not open"); up_close(NULL); return; }
    uint32_t seq = c->client_seq;
    g_whole = 1;
    up_gather(seq, 16);
    up_flush(&g_tun);
    check(g_send_szn == 1 && g_send_sz[0] == 16000 && c->client_seq == seq + 16000 &&
              !memcmp(g_wire, g_up_stream, 16000),
          "up whole: packet-up keeps the 16000-byte gather as one write");
    up_close(c);
}

static struct conn *first_open(const char *flow) {
    snprintf(g_node.flow, sizeof(g_node.flow), "%s", flow);
    struct flow_key k = cli_key();
    struct conn *c = conn_find(&k);
    if (c) conn_drop(c);
    cli_send(1000, 0, TCP_SYN, 65535, NULL, 0);
    c = conn_find(&k);
    if (!c || wait_ready(c, 2000) != 0) return NULL;
    cli_send(1001, 2, TCP_ACK, 65535, NULL, 0);
    dev_drain(NULL);
    if (((const struct vl_sess *)SESS(c))->header_sent) return NULL;
    g_send_szn = 0;
    g_wire_on = 1;
    g_wire_n = 0;
    g_wlog_n = 0;
    return c;
}

static const unsigned char g_hdr_uuid[16] = { 0x8f, 0x7d, 0x3b, 0x1a, 0x2c, 0x4e, 0x4f, 0x60,
                                              0x9a, 0x81, 0xb5, 0xd7, 0xe6, 0xc3, 0x01, 0x24 };

static size_t first_header(int vision, unsigned char *h) {
    size_t i = 0;
    h[i++] = 0;
    memcpy(h + i, g_hdr_uuid, 16);
    i += 16;
    if (vision) {
        h[i++] = 18;
        h[i++] = 0x0a;
        h[i++] = 16;
        memcpy(h + i, "xtls-rprx-vision", 16);
        i += 16;
    } else {
        h[i++] = 0;
    }
    h[i++] = 1;
    h[i++] = 0x01;
    h[i++] = 0xbb;
    h[i++] = 1;
    uint32_t a = SRV_IP;
    memcpy(h + i, &a, 4);
    i += 4;
    return i;
}

static void t_first_write_as_xray(void) {
    /* catches: header and data cut at the gather's own pieces (8192, 26, 808), not packed as Xray's BufferedWriter packs them, or the Vision gather's first piece cut at 8148 with 44 B sent unframed */
    up_stream_fill();
    unsigned char h[64];
    size_t hn = first_header(0, h);
    struct conn *c = first_open("");
    if (!c) { check(0, "first write: test connection did not open"); up_close(NULL); return; }
    up_gather(1001, 9);
    up_flush(&g_tun);
    check(hn == 26 && g_send_szn == 2 && g_send_sz[0] == 8192 && g_send_sz[1] == 834 &&
              g_wire_n == 26 + 9000 && !memcmp(g_wire, h, 26) &&
              !memcmp(g_wire + 26, g_up_stream, 9000) && c->client_seq == 10001,
          "first write: header + 9000 goes as 8192, 834, in order");
    up_close(c);

    hn = first_header(1, h);
    c = first_open("xtls-rprx-vision");
    if (!c) { check(0, "first write: Vision connection did not open"); up_close(NULL); return; }
    up_gather(1001, 9);
    up_flush(&g_tun);
    size_t vf[3][3] = {{0}};
    size_t at = 44 + 16, vfn = 0;
    int vok = g_wire_n >= at && !memcmp(g_wire, h, 44) && !memcmp(g_wire + 44, g_hdr_uuid, 16);
    while (vok && vfn < 3 && at + 5 <= g_wire_n) {
        const unsigned char *f = g_wire + at;
        vf[vfn][0] = f[0];
        vf[vfn][1] = ((size_t)f[1] << 8) | f[2];
        vf[vfn][2] = ((size_t)f[3] << 8) | f[4];
        at += 5 + vf[vfn][1] + vf[vfn][2];
        vfn++;
    }
    vok = vok && vfn == 3 && at == g_wire_n;
    size_t pa = vf[0][2], pb = vf[1][2], pc = vf[2][2];
    check(hn == 44 && vok && g_send_szn == 3 && g_send_sz[0] == 8192 &&
              g_send_sz[1] == 70 + pa + pb && g_send_sz[2] == 813 + pc &&
              pa < 256 && pb < 256 && pc < 256,
          "first write, Vision, as Xray: writes 8192, 70 + pads, 813 + pad");
    check(vok && vf[0][0] == VISION_CMD_CONTINUE && vf[1][0] == VISION_CMD_CONTINUE &&
              vf[2][0] == VISION_CMD_CONTINUE && vf[0][1] == 4096 && vf[1][1] == 4096 &&
              vf[2][1] == 808 && !memcmp(g_wire + 60 + 5, g_up_stream, 4096) &&
              !memcmp(g_wire + 60 + 5 + 4096 + pa + 5, g_up_stream + 4096, 4096) &&
              !memcmp(g_wire + 60 + 15 + 8192 + pa + pb, g_up_stream + 8192, 808) &&
              c->client_seq == 10001,
          "Vision, as Xray: header + 4096 + 4096, then 808");
    up_close(c);

    hn = first_header(0, h);
    c = first_open("");
    if (!c) { check(0, "first write: packet-up connection did not open"); up_close(NULL); return; }
    g_whole = 1;
    up_gather(1001, 9);
    up_flush(&g_tun);
    check(g_send_szn == 1 && g_send_sz[0] == 9026 && !memcmp(g_wire, h, 26) &&
              !memcmp(g_wire + 26, g_up_stream, 9000),
          "first write, packet-up: header + 9000 as one write of 9026");
    up_close(c);
}

static void t_first_write_cut_per_piece(void) {
    /* catches: the cut read once per flush, so every piece of a first gather is 8192 less the header */
    up_stream_fill();
    unsigned char h[64];
    first_header(0, h);
    struct conn *c = first_open("");
    if (!c) { check(0, "first write per piece: test connection did not open"); up_close(NULL); return; }
    up_gather(1001, 16);
    cli_send_more(1001 + 16000, 2, TCP_ACK, 65535, g_up_stream + 16000, 392);
    up_flush(&g_tun);
    check(g_send_szn == 3 && g_send_sz[0] == 8192 && g_send_sz[1] == 8192 && g_send_sz[2] == 34 &&
              g_wire_n == 26 + 16392 && !memcmp(g_wire, h, 26) &&
              !memcmp(g_wire + 26, g_up_stream, 16392) && c->client_seq == 1001 + 16392,
          "first write per piece: header + 16392 goes as 8192, 8192, 34");
    up_close(c);
}

static void t_up_write_size(void) {
    /* catches: the first piece sized without the header, or with the wrong header for the host, family or flow */
    static struct vl_sess s;
    struct flow_key k = cli_key();
    size_t v4, host, v6, vis, sent, whole;
    memset(&s, 0, offsetof(struct vl_sess, dg));
    s.t.link.fd = -1;
    vless_dialer.clear(&s);
    vless_dialer.flow_open(&g_node, &s, &k, 0, 0);
    v4 = vless_dialer.up_write(&g_node, &s);
    vless_dialer.set_host(&s, "example.com");
    host = vless_dialer.up_write(&g_node, &s);
    s.header_sent = 1;
    sent = vless_dialer.up_write(&g_node, &s);
    g_whole = 1;
    whole = vless_dialer.up_write(&g_node, &s);
    g_whole = 0;
    k.v6 = 1;
    vless_dialer.clear(&s);
    vless_dialer.flow_open(&g_node, &s, &k, 0, 0);
    v6 = vless_dialer.up_write(&g_node, &s);
    k.v6 = 0;
    snprintf(g_node.flow, sizeof g_node.flow, "xtls-rprx-vision");
    vless_dialer.clear(&s);
    vless_dialer.flow_open(&g_node, &s, &k, 0, 0);
    vis = vless_dialer.up_write(&g_node, &s);
    g_node.flow[0] = 0;
    check(v4 == 8192 - 26 && host == 8192 - 34 && v6 == 8192 - 38 && vis == 8192 &&
              sent == 8192 && whole == 0,
          "up_write: 8192 less the unsent header (IPv4 26, host 34, IPv6 38), Vision 8192, then 8192");
}

static size_t sh(unsigned char *o, unsigned cipher, int sv) {
    size_t ext = sv ? 46 : 40, hl = 72 + ext, i = 0;
    o[i++] = 0x16; o[i++] = 0x03; o[i++] = 0x03;
    o[i++] = (unsigned char)((hl + 4) >> 8); o[i++] = (unsigned char)(hl + 4);
    o[i++] = 0x02; o[i++] = 0x00; o[i++] = (unsigned char)(hl >> 8); o[i++] = (unsigned char)hl;
    o[i++] = 0x03; o[i++] = 0x03;
    memset(o + i, 0x11, 32); i += 32;
    o[i++] = 0x20;
    memset(o + i, 0x22, 32); i += 32;
    o[i++] = (unsigned char)(cipher >> 8); o[i++] = (unsigned char)cipher;
    o[i++] = 0x00;
    o[i++] = (unsigned char)(ext >> 8); o[i++] = (unsigned char)ext;
    if (sv) {
        static const unsigned char v[6] = {0x00, 0x2b, 0x00, 0x02, 0x03, 0x04};
        memcpy(o + i, v, 6); i += 6;
    }
    static const unsigned char ks[8] = {0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20};
    memcpy(o + i, ks, 8); i += 8;
    memset(o + i, 0x33, 32); i += 32;
    return i;
}

static size_t vframe(unsigned char *o, int cmd, const unsigned char *d, size_t n) {
    o[0] = (unsigned char)cmd;
    o[1] = (unsigned char)(n >> 8);
    o[2] = (unsigned char)n;
    o[3] = 0;
    o[4] = 0;
    memcpy(o + 5, d, n);
    return 5 + n;
}

static size_t down_head(unsigned char *o) {
    o[0] = 0;
    o[1] = 0;
    memcpy(o + 2, g_hdr_uuid, 16);
    return 18;
}

static int g_emit_n;
static int down_emit(void *arg, const unsigned char *p, size_t n) {
    (void)arg; (void)p; (void)n;
    g_emit_n++;
    return 0;
}

static size_t up_ch(unsigned char *b) {
    static const unsigned char h[6] = {0x16, 0x03, 0x01, 0x05, 0xc1, 0x01};
    memset(b, 0x42, 1478);
    memcpy(b, h, 6);
    return 1478;
}

static size_t up_fl(unsigned char *b) {
    static const unsigned char h[11] = {0x14, 0x03, 0x03, 0x00, 0x01, 0x01, 0x17, 0x03, 0x03, 0x00, 0x35};
    memcpy(b, h, 11);
    memset(b + 11, 0xaa, 53);
    return 64;
}

static size_t up_get(unsigned char *b) {
    static const unsigned char h[5] = {0x17, 0x03, 0x03, 0x00, 0x77};
    memcpy(b, h, 5);
    memset(b + 5, 0x47, 119);
    return 124;
}

static int wire_frame(size_t at, const unsigned char *d, size_t n) {
    if (at + 5 + n > g_wire_n || ((size_t)g_wire[at + 1] << 8 | g_wire[at + 2]) != n) return -1;
    if (memcmp(g_wire + at + 5, d, n)) return -1;
    return g_wire[at];
}

static void switch_up(int can, int again) {
    char what[112];
    const char *tag = again ? ", resent" : can ? "" : ", gate shut";
    static unsigned char d[2048];
    unsigned char r[256], hs[160];
    g_can_direct = can;
    g_tx_direct_n = 0;
    struct conn *c = first_open("xtls-rprx-vision");
    if (!c) {
        snprintf(what, sizeof what, "vision switch up%s: test connection did not open", tag);
        check(0, what);
        up_close(NULL);
        g_can_direct = 1;
        return;
    }
    struct vl_sess *vs = SESS(c);
    size_t n = up_ch(d);
    int s1 = upstream_send(c, d, n);
    int ch = g_wire_n > 60 && !memcmp(g_wire + 44, g_hdr_uuid, 16) ? wire_frame(60, d, n) : -1;
    size_t rn = down_head(r);
    rn += vframe(r + rn, 0, hs, sh(hs, 0x1301, 1));
    int dr = vless_dialer.deliver(&g_node, vs, 0, r, rn, down_emit, NULL);
    int xtls = vs->vis.enable_xtls;
    size_t at = g_wire_n;
    n = up_fl(d);
    int s2 = upstream_send(c, d, n);
    int fl = wire_frame(at, d, n);
    snprintf(what, sizeof what, "vision switch up%s: CH and Finished continue, the ServerHello enables", tag);
    check(s1 == SEND_OK && s2 == SEND_OK && dr == 0 && ch == VISION_CMD_CONTINUE && xtls == 1 &&
              fl == VISION_CMD_CONTINUE && g_tx_direct_n == 0, what);
    n = up_get(d);
    int refused = 0;
    if (again) {
        g_send_again_n = 1;
        int sa = upstream_send(c, d, n);
        refused = sa == SEND_AGAIN && g_tx_direct_n == 0 && vs->vis.is_padding == 1 && vs->vis.tx_switch == 0;
        snprintf(what, sizeof what, "vision switch up%s: a refused GET keeps padding and does not switch", tag);
        check(refused, what);
    }
    at = g_wire_n;
    int wi = g_send_szn;
    int s3 = upstream_send(c, d, n);
    int get = wire_frame(at, d, n);
    snprintf(what, sizeof what, "vision switch up%s: GET frame %s, switch %s", tag,
             can ? "direct" : "end", can ? "once, after its write" : "never");
    if (can)
        check(s3 == SEND_OK && get == VISION_CMD_DIRECT && g_tx_direct_n == 1 && wi < 64 &&
                  g_send_szn == wi + 1 && g_send_dir[wi] == 0, what);
    else
        check(s3 == SEND_OK && get == VISION_CMD_END && g_tx_direct_n == 0, what);
    unsigned char u[100];
    memset(u, 'u', sizeof u);
    int s4 = upstream_send(c, u, sizeof u);
    snprintf(what, sizeof what, "vision switch up%s: the next 100 B go as they are", tag);
    check(s4 == SEND_OK && g_send_last_n == 100 && g_wire_n >= 100 &&
              !memcmp(g_wire + g_wire_n - 100, u, 100) && g_tx_direct_n == (can ? 1 : 0), what);
    up_close(c);
    g_can_direct = 1;
}

/* catches: direct where the gate forbids it, the switch before the frame left, a retry that loses it */
static void t_vision_switch_up(void) {
    switch_up(1, 0);
    switch_up(0, 0);
    switch_up(1, 1);
}

static void t_splice_default(void) {
    check(splice_wanted(NULL, 3600), "splice: on when the variable is unset");
    check(splice_wanted("1", 3600), "splice: on with 1");
    check(!splice_wanted("0", 3600), "splice: off with 0");
    check(!splice_wanted(NULL, 0), "splice: off without kernel TCP");
}

static void t_tcp_workers_default(void) {
    check(tcp_workers_wanted(NULL) == 2, "kernel TCP workers: two when the variable is unset");
    check(tcp_workers_wanted("1") == 1, "kernel TCP workers: one with 1");
    check(tcp_workers_wanted("4") == 4, "kernel TCP workers: four with 4");
    check(tcp_workers_wanted("5") == 2 && tcp_workers_wanted("0") == 2 && tcp_workers_wanted("12") == 2,
          "kernel TCP workers: an invalid value keeps the default");
}

static int pair_read(void *sess, unsigned char *buf, size_t cap, const unsigned char **data, size_t *got) {
    (void)buf;
    (void)cap;
    struct tls13 *tls = &((struct vl_sess *)sess)->t.link.tls;
    if (!g_recv_n) return READ_CLOSED;
    *data = tls->rbuf + tls->rbuf_off;
    *got = 3;
    tls->rbuf_off += 3;
    --g_recv_n;
    return 0;
}

static void t_kernel_tcp_pair(void) {
    int fd[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK, 0, fd)) {
        check(0, "kernel TCP pair: socketpair");
        return;
    }
    struct vless_node node = g_node;
    snprintf(node.flow, sizeof node.flow, "xtls-rprx-vision");
    snprintf(node.security, sizeof node.security, "reality");
    struct dialer_ops ops = vless_dialer;
    ops.read = pair_read;
    struct dialer dial = { .ops = &ops, .ctx = &node };
    const struct dialer *prev = g_dl;
    g_dl = &dial;
    struct conn *c = conn_take();
    memset(c, 0, sizeof *c);
    c->used = c->sock = c->sent_any = 1;
    c->fd = -1;
    c->cfd = fd[0];
    live_put(c);
    struct vl_sess *s = SESS(c);
    memset(s, 0, sizeof *s);
    s->t.fr = &tr_tcp;
    s->t.link.fd = -1;
    s->t.link.tls.ready = 1;
    s->established = s->header_sent = s->vis.recv_done = 1;
    memcpy(s->t.link.tls.rbuf, "abcdef", 6);
    int held = g_held_on;
    size_t n = g_recv_n;
    g_held_on = 1;
    g_recv_n = 2;
    g_due_n = 0;
    drain_conn_reads(c, &g_tun);
    char out[8];
    check(!g_recv_n && recv(fd[1], out, sizeof out, MSG_DONTWAIT) == 6 && !memcmp(out, "abcdef", 6),
          "kernel TCP pair: two buffered records in one write");
    check(g_due_n == 2, "kernel TCP pair: an answer a record left behind is asked for after each");
    s->t.link.tls.rbuf_off = 0;
    g_recv_n = 2;
    g_due_at = 1;
    g_due_rc = TR_EIO;
    c->srv_closed = c->aborted = 0;
    drain_conn_reads(c, &g_tun);
    check(c->srv_closed && c->aborted && recv(fd[1], out, sizeof out, MSG_DONTWAIT) == 3,
          "kernel TCP pair: one that cannot leave cuts the flow, what was read goes to the client");
    g_due_at = g_due_rc = 0;
    g_recv_n = n;
    g_held_on = held;
    c->cfd = -1;
    conn_drop(c);
    close(fd[0]);
    close(fd[1]);
    g_dl = prev;
}

static void t_sock_pair(void) {
    struct sock_pair b = {0};
    const unsigned char data[] = "abcdefghi";
    check(!pair_collect(&b, data, 4) && !pair_collect(&b, data + 4, 5), "pair: collect");
    check(pair_collect(&b, data, 1) < 0, "pair: bound");
    for (unsigned i = 0; i <= 9; i++) {
        struct conn c = {0};
        const unsigned char *p = NULL;
        int ok = !pair_queue_tail(&c, &b, i) && c.rtx.len == 9 - i;
        if (ok && i < 9) ok = rtx_peek(&c.rtx, 9, &p) == 9 - i && !memcmp(data + i, p, 9 - i);
        check(ok, "pair: suffix intact for every short write");
        rtx_done(&c.rtx);
    }
    int fd[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fd)) { check(0, "pair: socket"); return; }
    struct conn c = { .cfd = fd[0] };
    unsigned char out[64];
    check(!pair_flush(&c, &b) && recv(fd[1], out, sizeof out, MSG_DONTWAIT) == 9 &&
          !memcmp(out, data, 9) && !c.rtx.len, "pair: ordered sendmsg");
    b.count = 1;
    check(!pair_flush(&c, &b) && recv(fd[1], out, sizeof out, MSG_DONTWAIT) == 4 &&
          !memcmp(out, data, 4), "pair: first payload before close or alert");
    b.count = 2;
    while (send(fd[0], data, 9, MSG_DONTWAIT) > 0) {}
    check(!pair_flush(&c, &b) && c.rtx.len == 9 && !c.aborted, "pair: EAGAIN queues both");
    while (recv(fd[1], out, sizeof out, MSG_DONTWAIT) > 0) {}
    sock_flush(&c);
    check(!c.rtx.len && recv(fd[1], out, sizeof out, MSG_DONTWAIT) == 9 &&
          !memcmp(out, data, 9), "pair: flush after backpressure");
    close(fd[1]);
    check(pair_flush(&c, &b) < 0 && c.aborted, "pair: closed client");
    close(fd[0]);
    rtx_done(&c.rtx);
}

static void t_vision_pair_ready(void) {
    const unsigned char data[4] = {0};
    struct vl_sess sess = {0};
    struct vless_node node = {0};
    strcpy(node.flow, "xtls-rprx-vision");
    snprintf(node.security, sizeof node.security, "reality");
    sess.t.fr = &tr_tcp;
    struct tls13 *tls = &sess.t.link.tls;
    sess.established = sess.header_sent = sess.vis.recv_done = tls->ready = 1;
    tls->rbuf_off = 32;
    int oldheld = g_held_on;
    size_t oldn = g_recv_n;
    g_held_on = 1;
    g_recv_n = 4;
    check(vless_dialer.pair_ready(&node, &sess, tls->rbuf, 16), "pair: ready");
    int marker;
    tls->fm = (void *)&marker;
    check(!vless_dialer.pair_ready(&node, &sess, tls->rbuf, 16), "pair: finalmask excluded");
    g_mask = 0;
    check(vless_dialer.pair_ready(&node, &sess, tls->rbuf, 16), "pair: a send tail is no mask");
    g_mask = 1;
    tls->fm = NULL;
    check(!vless_dialer.pair_ready(&node, &sess, data, 4), "pair: foreign buffer");
    check(!vless_dialer.pair_ready(&node, &sess, tls->rbuf + 30, 4), "pair: crossing buffer boundary");
    sess.vis.recv_direct = 1;
    check(!vless_dialer.pair_ready(&node, &sess, tls->rbuf, 16), "pair: direct excluded");
    sess.vis.recv_direct = 0;
    sess.vis.recv_done = 0;
    check(!vless_dialer.pair_ready(&node, &sess, tls->rbuf, 16), "pair: Vision framing excluded");
    sess.vis.recv_done = 1;
    sess.vis.filter_left = 1;
    check(!vless_dialer.pair_ready(&node, &sess, tls->rbuf, 16), "pair: active filter excluded");
    sess.vis.filter_left = 0;
    g_recv_n = 0;
    check(!vless_dialer.pair_ready(&node, &sess, tls->rbuf, 16), "pair: no waiting for data");
    g_recv_n = oldn;
    g_held_on = oldheld;
}

static void t_vision_raw_ready(void) {
    struct vless_node node = g_node;
    struct vl_sess sess = {0};
    struct tr_link *link = &sess.t.link;
    snprintf(node.flow, sizeof node.flow, "xtls-rprx-vision");
    snprintf(node.security, sizeof node.security, "reality");
    sess.t.fr = &tr_tcp;
    link->fd = g_sess_pipe[0];
    link->tls.ready = 1;
    link->tx_direct = 1;
    check(!vless_dialer.raw_ready(&node, &sess), "raw Vision: wait for the VLESS request to leave");
    sess.header_sent = 1;
    check(vless_dialer.raw_ready(&node, &sess) == DIAL_RAW_TX, "raw Vision: TX independently ready");
    link->tx_direct = 0;
    link->rx_direct = 1;
    sess.vis.recv_direct = 1;
    check(!vless_dialer.raw_ready(&node, &sess), "raw Vision: wait for the VLESS response parser");
    sess.established = 1;
    size_t held = g_recv_n;
    int held_on = g_held_on;
    g_recv_n = 1;
    g_held_on = 1;
    check(!vless_dialer.raw_ready(&node, &sess), "raw Vision: wait for raw bytes already read into TLS");
    g_recv_n = held;
    g_held_on = held_on;
    check(vless_dialer.raw_ready(&node, &sess) == DIAL_RAW_RX, "raw Vision: RX independently ready");
    link->tx_direct = 1;
    check(vless_dialer.raw_ready(&node, &sess) == (DIAL_RAW_TX | DIAL_RAW_RX), "raw Vision: both ready");
    link->tls.ready = 0;
    check(!vless_dialer.raw_ready(&node, &sess), "raw Vision: no unverified link");
    link->tls.ready = 1;
    snprintf(node.security, sizeof node.security, "tls");
    check(!vless_dialer.raw_ready(&node, &sess), "raw Vision: no alternate security");
    snprintf(node.security, sizeof node.security, "reality");
    sess.t.fr = &tr_grpc;
    check(!vless_dialer.raw_ready(&node, &sess), "raw Vision: no framed transport");
    sess.t.fr = &tr_tcp;
    int marker;
    sess.t.enc = (void *)&marker;
    check(!vless_dialer.raw_ready(&node, &sess), "raw Vision: no VLESS encryption");
    sess.t.enc = NULL;
    link->tls.fm = (void *)&marker;
    check(!vless_dialer.raw_ready(&node, &sess), "raw Vision: no finalmask");
    g_mask = 0;
    check(vless_dialer.raw_ready(&node, &sess) == (DIAL_RAW_TX | DIAL_RAW_RX), "raw Vision: an empty tail is no mask");
    g_tail = 1;
    check(vless_dialer.raw_ready(&node, &sess) == DIAL_RAW_RX, "raw Vision: TX waits for the tail, RX does not");
    g_tail = 0;
    g_mask = 1;
}

static void t_vision_raw_half_close(int rx_first) {
    int client[2] = {-1, -1}, node[2] = {-1, -1};
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, client) ||
        socketpair(AF_UNIX, SOCK_STREAM, 0, node)) {
        check(0, "raw Vision FIN fixture: two socket pairs");
        for (int i = 0; i < 2; i++) {
            if (client[i] >= 0) close(client[i]);
            if (node[i] >= 0) close(node[i]);
        }
        return;
    }
    struct vless_node reality = g_node;
    snprintf(reality.flow, sizeof reality.flow, "xtls-rprx-vision");
    snprintf(reality.security, sizeof reality.security, "reality");
    struct dialer dial = { .ops = &vless_dialer, .ctx = &reality };
    const struct dialer *prev = g_dl;
    g_dl = &dial;

    struct conn *c = conn_take();
    memset(c, 0, sizeof *c);
    c->used = c->sock = c->sent_any = 1;
    c->raw = RAW_CHECK;
    c->fd = node[1];
    c->cfd = client[1];
    live_put(c);
    struct vl_sess *s = SESS(c);
    s->t = (struct transport){0};
    s->t.fr = &tr_tcp;
    s->t.link.fd = c->fd;
    s->t.link.tls.ready = 1;
    s->established = s->header_sent = 1;

    char b[16];
    if (!rx_first) {
        check(shutdown(client[0], SHUT_WR) == 0, "raw Vision FIN fixture: client half-closed during the switch");
        sock_read(c, &g_tun);
        check(c->client_fin && !(c->raw & RAW_ACTIVE), "raw Vision: buffered path records client EOF before TX is ready");
        s->t.link.tx_direct = 1;
        c->fm_wait = 2;
        c->fin_up = 1;
        check(conn_deadlines(c, &g_tun, g_now_ns) == 0 && !(c->raw & RAW_ACTIVE) &&
              recv(node[0], b, sizeof b, MSG_DONTWAIT) < 0 && sock_again(),
              "raw Vision: a queued direct switch cannot forward FIN early");
        c->fm_wait = 0;
        check(conn_deadlines(c, &g_tun, g_now_ns) == 0 && (c->raw & RAW_TX_FIN) &&
              !(c->raw & DIAL_RAW_RX) && recv(node[0], b, sizeof b, MSG_DONTWAIT) == 0,
              "raw Vision: the loop forwards a latched FIN after TX drains, even before RX direct");
    }
    s->t.link.rx_direct = 1;
    s->vis.recv_direct = 1;

    c->rtx.len = 1;
    check(!conn_raw_ready(c, DIAL_RAW_RX), "raw Vision: queued client bytes precede new node reads");
    c->rtx.len = 0;
    check(write(node[0], "down", 4) == 4 && shutdown(node[0], SHUT_WR) == 0,
          "raw Vision FIN fixture: node sent data and FIN");
    drain_conn_reads(c, &g_tun);
    check((c->raw & RAW_RX_FIN) && !!(c->raw & DIAL_RAW_TX) == !rx_first && !c->srv_closed &&
          recv(client[0], b, sizeof b, MSG_DONTWAIT) == 4 && !memcmp(b, "down", 4) &&
          recv(client[0], b, sizeof b, MSG_DONTWAIT) == 0,
          "raw Vision: downstream delivers payload before its FIN");
    if (rx_first) {
        check(!(fcntl(node[1], F_GETFL) & O_NONBLOCK), "raw Vision: RX-only keeps node available for TLS writes");
        c->client_fin = 1;
        c->fm_wait = 2;
        check(conn_deadlines(c, &g_tun, g_now_ns) == 0 && !c->fin_up,
              "raw Vision: upload FIN waits for queued transport bytes");
        if (rx_first == 2) {
            check(recv(node[0], b, sizeof b, MSG_DONTWAIT) < 0 && sock_again(),
                  "raw Vision: no FIN at the node before the queued bytes");
            c->fm_wait = 0;
            conn_deadlines(c, &g_tun, g_now_ns);
            check(recv(node[0], b, sizeof b, MSG_DONTWAIT) == 0, "raw Vision: the FIN follows the queued bytes");
            goto done;
        }
        c->client_fin = c->fm_wait = 0;
        s->t.link.tx_direct = 1;
        c->early = (void *)b;
        check(!conn_raw_ready(c, DIAL_RAW_TX), "raw Vision: held early bytes precede new client reads");
        c->early = NULL;
        check(write(client[0], "up", 2) == 2 && shutdown(client[0], SHUT_WR) == 0,
              "raw Vision FIN fixture: client sent data after receiving FIN");
        sock_read(c, &g_tun);
        check(c->client_fin && c->fin_up && (c->raw & DIAL_RAW_TX) &&
              recv(node[0], b, sizeof b, MSG_DONTWAIT) == 2 && !memcmp(b, "up", 2) &&
              recv(node[0], b, sizeof b, MSG_DONTWAIT) == 0,
              "raw Vision: upload reaches the node before its FIN");
    }
    s->t.link.fd = -1;
    check(conn_deadlines(c, &g_tun, g_now_ns) == 1 && !c->used, "raw Vision: reclaim the flow after both FINs");
    if (c->used) conn_drop(c);
    if (!rx_first) {
        struct linger linger = {0};
        socklen_t len = sizeof linger;
        check(getsockopt(node[1], SOL_SOCKET, SO_LINGER, &linger, &len) == 0 && !linger.l_onoff,
              "raw Vision: complete FINs keep the node leg orderly");
        c = conn_take();
        c->used = c->sock = 1;
        c->raw = DIAL_RAW_TX;
        c->fd = node[1];
        c->cfd = -1;
        live_put(c);
        conn_drop(c);
        check(getsockopt(node[1], SOL_SOCKET, SO_LINGER, &linger, &len) == 0 && linger.l_onoff &&
              !linger.l_linger, "raw Vision: retirement aborts an incomplete upstream leg");
    }
done:
    if (rx_first == 2 && c->used) {
        s->t.link.fd = -1;
        conn_drop(c);
    }
    close(client[0]);
    close(node[0]);
    close(node[1]);
    g_dl = prev;
}

static struct conn *rf_conn(int pending);

static void t_send_refused_whole(void) {
    static unsigned char d[2048];
    struct conn *c = first_open("xtls-rprx-vision");
    if (!c) { check(0, "refused whole: test connection did not open"); up_close(NULL); return; }
    struct vl_sess *s = SESS(c);
    struct vision before = s->vis;
    size_t n = up_ch(d);
    int calls = g_send_calls;
    g_full = 1;
    check(upstream_send(c, d, n) == SEND_AGAIN && g_send_calls == calls && !s->header_sent &&
              !memcmp(&before, &s->vis, sizeof before),
          "refused whole: nothing written, the header still to go, Vision as it was");
    g_full = 2;
    unsigned char h[64];
    size_t hn = first_header(1, h);
    check(upstream_send(c, d, n) == SEND_OK && s->header_sent && g_wire_n > hn && !memcmp(g_wire, h, hn),
          "refused whole: the same data goes with the header once there is room");
    g_full = 0;
    up_close(c);

    struct conn *u = rf_conn(0);
    struct vl_sess *us = SESS(u);
    memset(us, 0, offsetof(struct vl_sess, dg));
    us->t.link.fd = -1;
    vless_dialer.clear(us);
    vless_dialer.flow_open(&g_node, us, &u->key, 1, 0);
    g_wire_on = 1;
    g_wire_n = 0;
    calls = g_send_calls;
    g_full = 2;
    unsigned char dg[102] = { 0, 100 };
    check(upstream_send(u, dg, sizeof dg) == SEND_AGAIN && g_send_calls == calls && !us->header_sent && u->used,
          "refused whole: a datagram past the queue is dropped, the flow lives");
    g_full = 1;
    check(upstream_send(u, dg, sizeof dg) == SEND_OK && g_wire_n > sizeof dg &&
              !memcmp(g_wire + g_wire_n - 100, dg + 2, 100),
          "refused whole: the next one passes whole");
    g_full = g_wire_on = 0;
    conn_drop(u);
}

static void t_wait_for_the_socket(void) {
    int client[2], node[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, client) ||
        socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, node)) {
        check(0, "socket wait: two socket pairs");
        return;
    }
    struct loop L;
    if (loop_open(&L, &g_tun, 0)) { check(0, "socket wait: a loop"); return; }
    struct conn *c = conn_take();
    memset(c, 0, sizeof *c);
    c->used = c->sock = c->sent_any = 1;
    c->fd = node[1];
    c->cfd = client[1];
    c->client_win = 65535;
    live_put(c);
    struct vl_sess *s = SESS(c);
    s->t = (struct transport){0};
    s->t.fr = &tr_tcp;
    s->t.link.fd = c->fd;
    s->established = s->header_sent = 1;

    char b[16];
    int calls = g_send_calls;
    check(write(client[0], "up", 2) == 2, "socket wait: the client wrote");
    c->fm_wait = 2;
    sock_arm(&L, c);
    check(!(c->carmed & ARM_IN), "socket wait: the client is not watched");
    sock_read(c, &g_tun);
    check(g_send_calls == calls && recv(client[1], b, sizeof b, MSG_PEEK | MSG_DONTWAIT) == 2,
          "socket wait: nor read");
    c->fm_wait = 0;
    sock_arm(&L, c);
    check(c->carmed & ARM_IN, "socket wait: watched again after it");
    sock_read(c, &g_tun);
    check(g_send_calls == calls + 1 && recv(client[1], b, sizeof b, MSG_PEEK | MSG_DONTWAIT) < 0,
          "socket wait: and read");

    int reads = g_recv_calls;
    check(write(node[0], "dn", 2) == 2, "socket wait: the node wrote");
    g_full = 1;
    c->fm_wait = 2;
    check(send_or_wait(c, &g_tun, (const unsigned char *)"x", 1) == SEND_AGAIN && g_recv_calls == reads,
          "socket wait: a refusal comes back at once");
    c->fm_wait = 0;
    check(send_or_wait(c, &g_tun, (const unsigned char *)"x", 1) == SEND_AGAIN && g_recv_calls > reads,
          "socket wait: without it the node is read first");
    g_full = 0;

    c->client_fin = c->fin_up = 1;
    c->last = g_now_s - 100;
    c->fm_wait = 2;
    check(conn_deadlines(c, &g_tun, g_now_ns) == 0 && !c->srv_closed,
          "socket wait: a half-closed flow with bytes to send is not idle");
    c->fm_wait = 1;
    check(conn_deadlines(c, &g_tun, g_now_ns) == 0 && !c->srv_closed,
          "socket wait: nor with bytes on a link that is asked by time");
    int next;
    check(!conn_due(c, g_now_ns / 1000000, &next) && !c->fm_wait && c->last == g_now_s,
          "socket wait: its wait for the answer starts when the last byte left");
    c->last = g_now_s - 100;
    check(!conn_due(c, g_now_ns / 1000000, &next) && c->last == g_now_s - 100,
          "socket wait: with nothing sent it does not start again");
    conn_deadlines(c, &g_tun, g_now_ns);
    check(!c->used || c->srv_closed, "socket wait: without them it is");
    s->t.link.fd = -1;
    if (c->used) conn_drop(c);
    loop_close(&L);
    close(client[0]);
    close(node[0]);
    close(node[1]);
}

/* catches: the uplink filter stopped with the padding, so a later upload is never filtered */
static void t_vision_filter_up_after_padding(void) {
    static unsigned char d[2048];
    struct conn *c = first_open("xtls-rprx-vision");
    if (!c) { check(0, "vision filter up: test connection did not open"); up_close(NULL); return; }
    struct vl_sess *vs = SESS(c);
    int s1 = upstream_send(c, d, up_ch(d));
    size_t at = g_wire_n;
    size_t n = up_get(d);
    int s2 = upstream_send(c, d, n);
    int get = wire_frame(at, d, n);
    int mid = vs->vis.filter_left, pad = vs->vis.is_padding;
    unsigned char u[100];
    memset(u, 'u', sizeof u);
    int s3 = upstream_send(c, u, sizeof u);
    check(s1 == SEND_OK && s2 == SEND_OK && s3 == SEND_OK && get == VISION_CMD_END && mid == 6 &&
              pad == 0 && vs->vis.filter_left == 5 && g_send_last_n == 100 &&
              !memcmp(g_wire + g_wire_n - 100, u, 100),
          "vision filter up: padding over, the next upload still filtered, 6 -> 5, sent as is");
    up_close(c);
}

/* catches: the XUDP uplink framed with the old first-frame end, or left out of the writer */
static void t_vision_xudp_up(void) {
    snprintf(g_node.flow, sizeof g_node.flow, "xtls-rprx-vision");
    struct conn *c = conn_new(&g_tun);
    memset(c, 0, sizeof(*c));
    c->used = 1;
    c->fd = -1;
    c->key = cli_key();
    c->key.proto = 17;
    c->key.sport = 30002;
    c->key.dport = 53;
    c->is_udp = 1;
    conn_link(c);
    struct vl_sess *s = SESS(c);
    memset(s, 0, offsetof(struct vl_sess, dg));
    s->t.link.fd = -1;
    vless_dialer.clear(s);
    int fo = vless_dialer.flow_open(&g_node, s, &c->key, 1, 0);
    g_wire_on = 1;
    g_wire_n = 0;
    g_send_szn = 0;
    unsigned char d[102];
    int ok = fo == 0, cmd[9], plain[9];
    size_t at[10], pad[9];
    for (int i = 0; i < 9; i++) {
        d[0] = 0;
        d[1] = 100;
        memset(d + 2, 'a' + i, 100);
        at[i] = g_wire_n;
        ok = ok && upstream_send(c, d, sizeof d) == SEND_OK;
        at[i + 1] = g_wire_n;
    }
    static const unsigned char hd[37 - 17] = { 18, 0x0a, 16, 'x', 't', 'l', 's', '-', 'r', 'p', 'r', 'x',
                                               '-', 'v', 'i', 's', 'i', 'o', 'n', 3 };
    static const unsigned char m1[12] = { 0, 20, 0, 0, 1, 1, 2, 0, 53, 1, 0xcb, 0xcb };
    static const unsigned char mk[8] = { 0, 4, 0, 0, 2, 1, 0, 100 };
    ok = ok && g_wire_n > 58 && g_wire[0] == 0 && !memcmp(g_wire + 1, g_hdr_uuid, 16) &&
         !memcmp(g_wire + 17, hd, sizeof hd) && !memcmp(g_wire + 37, g_hdr_uuid, 16);
    for (int i = 0; ok && i < 9; i++) {
        size_t f = i ? at[i] : 53, len = i ? 108 : 124;
        const unsigned char *x = g_wire + f;
        plain[i] = at[i + 1] - at[i] == len;
        if (plain[i]) {
            cmd[i] = -1;
            pad[i] = 0;
            ok = !memcmp(x, mk, 6) && x[6] == 0 && x[7] == 100 && x[8] == 'a' + i;
            continue;
        }
        cmd[i] = x[0];
        pad[i] = ((size_t)x[3] << 8) | x[4];
        ok = (((size_t)x[1] << 8) | x[2]) == len && at[i + 1] == f + 5 + len + pad[i] &&
             !memcmp(x + 5, i ? mk : m1, i ? 6 : sizeof m1) && x[5 + len - 100] == 'a' + i &&
             x[5 + len - 1] == 'a' + i;
        for (size_t j = 0; ok && j < pad[i]; j++) ok = x[5 + len + j] == 0;
    }
    int framed = ok;
    for (int i = 0; ok && i < 9; i++) ok = i < 7 ? !plain[i] && pad[i] < 256 : plain[i];
    check(framed && ok && cmd[0] == VISION_CMD_CONTINUE && cmd[1] == VISION_CMD_CONTINUE &&
              cmd[5] == VISION_CMD_CONTINUE && cmd[6] == VISION_CMD_END && s->vis.filter_left == 0 &&
              s->vis.is_padding == 0,
          "vision XUDP up: six datagrams continue, the seventh ends, short pads, the rest unframed");
    g_wire_on = 0;
    g_node.flow[0] = 0;
    conn_drop(c);
    dev_drain(NULL);
}

static struct vl_sess *down_sess(int udp) {
    static struct vl_sess s;
    struct flow_key k = cli_key();
    if (udp) k.proto = 17;
    memset(&s, 0, offsetof(struct vl_sess, dg));
    s.t.link.fd = -1;
    vless_dialer.clear(&s);
    snprintf(g_node.flow, sizeof g_node.flow, "xtls-rprx-vision");
    vless_dialer.flow_open(&g_node, &s, &k, udp, 0);
    return &s;
}

/* catches: the filter fed per Vision piece, cut other than 8 KiB after the response header, fed an empty slice, or after the server's direct */
static void t_vision_filter_down_slices(void) {
    static unsigned char r[9100], x[9000];
    unsigned char hs[160];
    memset(x, 'x', sizeof x);
    struct vl_sess *s = down_sess(0);
    size_t rn = down_head(r);
    rn += vframe(r + rn, 0, x, 9000);
    int before = s->vis.filter_left;
    int dr = vless_dialer.deliver(&g_node, s, 0, r, rn, down_emit, NULL);
    check(rn == 2 + 9021 && dr == 0 && before == 8 && s->vis.filter_left == 6,
          "vision filter down: 9021 B after the response header are two slices, 8 -> 6");

    s = down_sess(0);
    rn = down_head(r);
    rn += vframe(r + rn, 0, x, 10);
    rn += vframe(r + rn, 0, hs, sh(hs, 0x1301, 1));
    dr = vless_dialer.deliver(&g_node, s, 0, r, rn, down_emit, NULL);
    check(dr == 0 && s->vis.enable_xtls == 0 && s->vis.filter_left == 7,
          "vision filter down: two frames in one slice are one buffer starting with x");

    s = down_sess(0);
    rn = down_head(r);
    rn += vframe(r + rn, VISION_CMD_DIRECT, x, 5);
    dr = vless_dialer.deliver(&g_node, s, 0, r, rn, down_emit, NULL);
    int mid = s->vis.filter_left, direct = s->t.link.rx_direct;
    rn = sh(r, 0x1301, 1);
    int dr2 = vless_dialer.deliver(&g_node, s, 0, r, rn, down_emit, NULL);
    check(dr == 0 && dr2 == 0 && direct == 1 && mid == 7 && s->vis.filter_left == 7 &&
              s->vis.enable_xtls == 0,
          "vision filter down: nothing is filtered after the server's direct");

    s = down_sess(0);
    rn = down_head(r);
    rn += vframe(r + rn, 0, x, 8171);
    dr = vless_dialer.deliver(&g_node, s, 0, r, rn, down_emit, NULL);
    check(rn == 2 + 8192 && dr == 0 && s->vis.filter_left == 7,
          "vision filter down: 8192 B after the response header are one slice, 8 -> 7");

    s = down_sess(0);
    rn = down_head(r);
    rn += vframe(r + rn, 0, x, 8172);
    dr = vless_dialer.deliver(&g_node, s, 0, r, rn, down_emit, NULL);
    check(rn == 2 + 8193 && dr == 0 && s->vis.filter_left == 6,
          "vision filter down: 8193 B after the response header are two slices, 8 -> 6");

    s = down_sess(0);
    rn = down_head(r);
    rn += vframe(r + rn, VISION_CMD_DIRECT, x, 8171);
    rn += sh(r + rn, 0x1301, 1);
    dr = vless_dialer.deliver(&g_node, s, 0, r, rn, down_emit, NULL);
    check(dr == 0 && s->vis.filter_left == 7 && s->vis.enable_xtls == 0,
          "vision filter down: the slice after direct in the same delivery is not filtered");

    s = down_sess(0);
    rn = down_head(r);
    rn += vframe(r + rn, 0, x, 10) - 10;
    dr = vless_dialer.deliver(&g_node, s, 0, r, rn, down_emit, NULL);
    check(dr == 0 && s->vis.filter_left == 8, "vision filter down: a slice with no payload is not filtered");
    g_node.flow[0] = 0;
}

/* catches: the XUDP branch of vl_deliver left without the filter */
static void t_vision_filter_down_xudp(void) {
    static const unsigned char ka[6] = {0x00, 0x04, 0x00, 0x00, 0x04, 0x00};
    unsigned char r[64];
    struct vl_sess *s = down_sess(1);
    g_emit_n = 0;
    size_t rn = down_head(r);
    rn += vframe(r + rn, 0, ka, sizeof ka);
    int before = s->vis.filter_left;
    int dr = vless_dialer.deliver(&g_node, s, 1, r, rn, down_emit, NULL);
    int first = s->vis.filter_left;
    int ok = dr == 0;
    for (int i = 0; i < 7; i++) {
        rn = vframe(r, 0, ka, sizeof ka);
        ok = ok && vless_dialer.deliver(&g_node, s, 1, r, rn, down_emit, NULL) == 0;
    }
    check(ok && before == 8 && first == 7 && s->vis.filter_left == 0 && g_emit_n == 0,
          "vision filter down, XUDP: each KeepAlive delivery is one slice, 8 -> 7 -> 0");
    g_node.flow[0] = 0;
}

static void t_up_cut_grpc_room(void) {
    /* catches: a gather sized to the gRPC room refused in part once each piece is a message of its own */
    up_stream_fill();
    struct conn *c = up_open();
    if (!c) { check(0, "up cut gRPC: test connection did not open"); up_close(NULL); return; }
    struct vl_sess *vs = SESS(c);
    vs->t.fr = &tr_grpc;
    g_grpc_win = 16018;
    g_recv_rc = 0;
    g_recv_n = 0;
    long room = conn_room(c);
    uint32_t seq = c->client_seq;
    uint32_t got = 0;
    while (room > 0 && got + 1000 <= (uint32_t)room) {
        cli_send_more(seq + got, 2, TCP_ACK, 65535, g_up_stream + got, 1000);
        got += 1000;
    }
    if (room > 0 && got < (uint32_t)room) {
        cli_send_more(seq + got, 2, TCP_ACK, 65535, g_up_stream + got, (uint32_t)room - got);
        got = (uint32_t)room;
    }
    up_flush(&g_tun);
    check(room > 8192 && got == (uint32_t)room && g_send_szn == 2 && g_send_sz[0] == 8192 &&
              g_send_sz[1] == (size_t)room - 8192 && c->client_seq == seq + got &&
              !memcmp(g_wire, g_up_stream, got),
          "up cut gRPC: a gather of the whole room goes as two messages, all taken");
    vs->t.fr = NULL;
    up_close(c);
}

static void t_first_write_second_refused(void) {
    /* catches: a refused second part of the first write taken as a closed window */
    up_stream_fill();
    struct conn *c = first_open("");
    if (!c) { check(0, "first write refused: test connection did not open"); up_close(NULL); return; }
    g_send_ok_first = 1;
    g_send_again_n = 1;
    int sr = upstream_send(c, g_up_stream, 8192);
    check(sr == SEND_FATAL && g_send_szn == 2 && g_send_sz[0] == 8192 && g_send_sz[1] == 26,
          "first write: the second part refused, the send fails");
    up_close(c);
}

static void first_room(const char *flow) {
    up_stream_fill();
    unsigned char h[64];
    size_t hn = first_header(flow[0] != 0, h);
    struct conn *c = first_open(flow);
    char what[96];
    const char *tag = flow[0] ? ", Vision" : "";
    if (!c) {
        snprintf(what, sizeof what, "first write room%s: test connection did not open", tag);
        check(0, what);
        up_close(NULL);
        return;
    }
    struct vl_sess *vs = SESS(c);
    struct vision before = vs->vis;
    g_room = 8000;
    int sr = upstream_send(c, g_up_stream, 8192);
    snprintf(what, sizeof what, "first write room%s: refused before any write", tag);
    check(sr == SEND_AGAIN && g_send_szn == 0 && !vs->header_sent &&
              vs->vis.need_uuid == before.need_uuid && vs->vis.is_padding == before.is_padding &&
              vs->vis.filter_left == before.filter_left &&
              vs->vis.sent_frames == before.sent_frames, what);
    g_room = -1;
    sr = upstream_send(c, g_up_stream, 8192);
    size_t rest = hn;
    if (flow[0] && g_wire_n >= hn + 21) {
        size_t pa = ((size_t)g_wire[hn + 19] << 8) | g_wire[hn + 20];
        size_t nx = hn + 21 + 4096 + pa;
        rest = g_wire_n >= nx + 5 ? 70 + pa + (((size_t)g_wire[nx + 3] << 8) | g_wire[nx + 4]) : 0;
    } else if (flow[0]) {
        rest = 0;
    }
    snprintf(what, sizeof what, "first write room%s: the resend goes as 8192 + the rest", tag);
    check(sr == SEND_OK && g_send_szn == 2 && g_send_sz[0] == 8192 && g_send_sz[1] == rest && rest &&
              !memcmp(g_wire, h, hn) && vs->header_sent, what);
    up_close(c);
}

static void t_first_write_room(void) {
    /* catches: the first part written when the second cannot follow */
    first_room("");
    first_room("xtls-rprx-vision");
}

static void t_first_write_room_edge(void) {
    /* catches: the room compared with the first part, or refused when it equals the whole */
    up_stream_fill();
    struct conn *c = first_open("");
    if (!c) { check(0, "first write room edge: test connection did not open"); up_close(NULL); return; }
    struct vl_sess *vs = SESS(c);
    g_room = 26 + 8192 - 1;
    int sr = upstream_send(c, g_up_stream, 8192);
    check(sr == SEND_AGAIN && g_send_szn == 0 && !vs->header_sent,
          "first write room edge: room 8217 for 8218 refuses with no write");
    g_room = 26 + 8192;
    sr = upstream_send(c, g_up_stream, 8192);
    check(sr == SEND_OK && g_send_szn == 2 && g_send_sz[0] == 8192 && g_send_sz[1] == 26 && vs->header_sent,
          "first write room edge: room 8218 for 8218 gives 8192, 26");
    up_close(c);
}

static void t_first_write_room_grpc(void) {
    /* catches: the first write's room on gRPC checked without the second message's overhead, so half a request goes out */
    up_stream_fill();
    struct conn *c = first_open("");
    if (!c) { check(0, "first write room gRPC: test connection did not open"); up_close(NULL); return; }
    struct vl_sess *vs = SESS(c);
    vs->t.fr = &tr_grpc;
    g_grpc_win = 9 + 8218;
    int sr = upstream_send(c, g_up_stream, 8192);
    check(sr == SEND_AGAIN && g_send_szn == 0 && !vs->header_sent,
          "first write room gRPC: room 8218 for 8218 in two messages refuses with no write");
    g_grpc_win = 9 + 8218 + 8;
    sr = upstream_send(c, g_up_stream, 8192);
    check(sr == SEND_AGAIN && g_send_szn == 0 && !vs->header_sent,
          "first write room gRPC: room 8226 refuses with no write");
    g_grpc_win = 9 + 8218 + 9;
    sr = upstream_send(c, g_up_stream, 8192);
    check(sr == SEND_OK && g_send_szn == 2 && g_send_sz[0] == 8192 && g_send_sz[1] == 26 && vs->header_sent,
          "first write room gRPC: room 8227 gives 8192, 26");
    vs->t.fr = NULL;
    up_close(c);
}

/* SEND_AGAIN (the HTTP/2 window to the node is closed) while the client has no window either:
 * the server must not be read, and the client resends the packet. */
static void t_sendagain_window(void) {
    struct conn *c = open_conn(65535);
    if (!c) { check(0, "SEND_AGAIN: test connection did not open"); return; }
    /* The client has not acknowledged the 1000 bytes and its window is exactly 1000: no room. */
    const unsigned char d[] = "GET / HTTP/1.1\r\n";
    g_send_rc = H2_EWINDOW;
    g_recv_rc = 0;
    memset(g_recv_buf, 'r', 1000);
    g_recv_n = 1000;
    int calls = g_recv_calls;
    cli_send(1001, 2, TCP_ACK | TCP_PSH, 1000, d, sizeof(d) - 1);
    check(g_recv_calls == calls, "SEND_AGAIN, client window closed: server not read");
    g_send_rc = 0;
    g_recv_n = 0;
    conn_drop(c);
    dev_drain(NULL);
}

/* The other side: the client's window is open, so the server is read (the WINDOW_UPDATE comes
 * from there), the retried send succeeds and the packet is taken. */
static void t_sendagain_retry(void) {
    struct conn *c = open_conn(65535);
    if (!c) { check(0, "SEND_AGAIN: test connection did not open"); return; }
    const unsigned char d[] = "GET / HTTP/1.1\r\n";
    g_send_again_n = 1;
    g_recv_rc = 0;
    g_recv_n = 0;                                       /* a control frame: no data */
    int calls = g_recv_calls;
    cli_send(1001, 2, TCP_ACK | TCP_PSH, 65535, d, sizeof(d) - 1);
    check(g_recv_calls > calls && c->used && c->client_seq == 1001 + sizeof(d) - 1,
          "SEND_AGAIN, client window open: server read, retried send succeeded");
    g_send_again_n = 0;
    conn_drop(c);
    dev_drain(NULL);
}

/* The server ends the stream on that same read. The connection must live until what was
 * already sent is acknowledged (srv_closed, as in drain_conn), not vanish with the ring. And the
 * packet is not sent again into the ended stream: the window would allow it now (only the first
 * send is refused), but it is neither sent nor acknowledged. */
static void t_sendagain_eof(void) {
    struct conn *c = open_conn(65535);
    if (!c) { check(0, "SEND_AGAIN: test connection did not open"); return; }
    const unsigned char d[] = "GET / HTTP/1.1\r\n";
    g_send_again_n = 1;
    g_recv_rc = -1;
    int sends = g_send_calls;
    cli_send(1001, 2, TCP_ACK | TCP_PSH, 65535, d, sizeof(d) - 1);
    struct flow_key k = cli_key();
    c = conn_find(&k);
    check(c && c->srv_closed && c->rtx.len == 1000,
          "SEND_AGAIN, end of stream: connection alive, 1000 bytes await ACK");
    check(c && g_send_calls == sends + 1 && c->client_seq == 1001 && !c->ack_due,
          "SEND_AGAIN, end of stream: the packet is not retried, not acknowledged");
    g_send_again_n = 0;
    g_recv_rc = 0;
    if (c) conn_drop(c);
    dev_drain(NULL);
}

/* Receive window scaling (RFC 7323). A client with the scale option in its SYN gets our option in
 * the SYN-ACK and an unscaled window there (a SYN or SYN-ACK window is never scaled); in data and
 * ACKs the window field is the ceiling divided by our factor, so the real window can exceed 64 KB.
 * A client without the option does not get it back (the option in a SYN-ACK to a SYN without it
 * breaks RFC 7323, 2.2) and sees 65535 in every packet.
 *
 * Also checked: the shift itself (rcv_window_set), the smallest whose field holds the ceiling;
 * and the window field rounded up (rcv_win_field), so 65535 with shift 7 does not become 65408. */
static void syn_opts(uint32_t seq, int wscale) {
    unsigned char p[128];
    size_t l = tcp_build(p, sizeof(p), CLI_IP, SRV_IP, CLI_PORT, SRV_PORT, seq, 0, TCP_SYN, NULL, 0,
                         65535, 1460, wscale);
    handle_packet(&g_tun, p, l);
}

/* Send 100 bytes of client data; last gets the key of the last packet written to the device,
 * the return value is how many there were. */
static int ack_after_data(uint32_t seq, struct flow_key *last) {
    static const unsigned char d[100] = { 0 };
    cli_send(seq, 2, TCP_ACK | TCP_PSH, 65535, d, sizeof(d));
    flush_acks(&g_tun);
    memset(last, 0, sizeof(*last));
    return dev_drain(last);
}

static int small_window_packet(uint32_t seq, size_t n) {
    unsigned char bytes[1536];
    ssize_t got = recv(g_dev_peer, bytes, sizeof bytes, MSG_DONTWAIT);
    struct flow_key key;
    size_t off;
    if (got < 0 || ip_parse(bytes, (size_t)got, &key, &off) != 0 ||
        key.seq != seq || (size_t)got - off != n) return 0;
    for (size_t i = 0; i < n; i++)
        if (bytes[off + i] != (unsigned char)((seq - 1002 + i) % 251)) return 0;
    return 1;
}

static void t_small_download_window(void) {
    struct conn *c = open_conn(65535);
    if (!c) {
        check(0, "small download window: established fixture");
        return;
    }
    cli_send(1001, 1002, TCP_ACK, 500, NULL, 0);
    for (size_t i = 0; i < 1200; i++) g_recv_buf[i] = (unsigned char)(i % 251);
    g_recv_n = 1200;
    if (conn_can_take(c)) drain_conn(c, &g_tun);
    check(c->our_seq == 1502 && small_window_packet(1002, 500),
          "small download window: a read delivers only 500 bytes of the record");

    rtx_resend(c, &g_tun, "test loss");
    check(small_window_packet(1002, 500), "small download window: resend only bytes already sent");
    cli_send(1001, 1502, TCP_ACK, 0, NULL, 0);
    check(c->our_seq == 1502 && dev_drain(NULL) == 0,
          "small download window: keep pending bytes behind a zero window");
    uint64_t before_probe = g_now_ns;
    uint64_t due = before_probe + (uint64_t)rto_floor() * 1000000;
    struct flow_key probe = { 0 };
    conn_deadlines(c, &g_tun, due - 1);
    check(dev_drain(NULL) == 0, "small download window: no probe before the deadline");
    g_now_ns = due;
    conn_deadlines(c, &g_tun, due);
    check(dev_drain(&probe) == 1 && probe.seq == 1501 && probe.tcp_flags == TCP_ACK &&
          c->our_seq == 1502 && c->rtx.len == 700,
          "small download window: probe for a lost window update without advancing sequence");
    conn_deadlines(c, &g_tun, due);
    check(dev_drain(NULL) == 0, "small download window: probe backs off");
    g_now_ns = before_probe;
    cli_send(1001, 1502, TCP_ACK, 500, NULL, 0);
    check(c->our_seq == 2002 && small_window_packet(1502, 500),
          "small download window: ACK makes room for the second 500 bytes");
    cli_send(1001, 2002, TCP_ACK, 500, NULL, 0);
    check(c->our_seq == 2202 && small_window_packet(2002, 200),
          "small download window: remaining 200 bytes stay in order");
    cli_send(1001, 2202, TCP_ACK, 500, NULL, 0);
    check(c->rtx.len == 0, "small download window: all acknowledged bytes retire");

    g_recv_n = 0;
    conn_drop(c);
    dev_drain(NULL);
}

static void t_small_window_ack_bounds(void) {
    struct conn *c = open_conn(65535);
    if (!c) {
        check(0, "small window ACK bounds: established fixture");
        return;
    }
    cli_send(1001, 1002, TCP_ACK, 8, NULL, 0);
    uint32_t first = UINT32_MAX - 3;
    c->our_seq = c->client_ack = first;
    c->rtx.head = c->rtx.cap - 4;
    const unsigned char bytes[16] = { 0 };
    check(emit_to_client(c, &g_tun, bytes, sizeof bytes) == 0 &&
          c->our_seq == 4 && c->rtx.len == 16 && dev_drain(NULL) == 1,
          "small window ACK bounds: both TCP sequence and ring wrap");
    cli_send(1001, 5, TCP_ACK, 0, NULL, 0);
    check(c->client_ack == first && c->our_seq == 4 && c->rtx.len == 16,
          "small window ACK bounds: future ACK cannot retire the sent prefix");
    dev_drain(NULL);
    cli_send(1001, 4, TCP_ACK, 0, NULL, 0);
    check(c->client_ack == 4 && c->our_seq == 4 && c->rtx.len == 8,
          "small window ACK bounds: valid ACK across wrap retires the prefix");
    cli_send(1001, first, TCP_ACK, 8, NULL, 0);
    check(c->client_win == 0 && c->our_seq == 4 && c->rtx.len == 8 && dev_drain(NULL) == 0,
          "small window ACK bounds: stale ACK cannot open the window");
    cli_send(1000, 4, TCP_ACK, 8, NULL, 0);
    check(c->client_win == 0 && c->our_seq == 4 && c->rtx.len == 8,
          "small window ACK bounds: old sequence cannot open the window");
    dev_drain(NULL);

    cli_send(1001, 4, TCP_ACK | TCP_FIN, 0, NULL, 0);
    check(c->client_fin && c->client_seq == 1002 && c->rtx.len == 8,
          "small window ACK bounds: client FIN preserves the staged response");
    flush_acks(&g_tun);
    dev_drain(NULL);
    cli_send(1002, 4, TCP_ACK, 8, NULL, 0);
    struct flow_key payload = { 0 };
    check(c->our_seq == 12 && dev_drain(&payload) == 1 && payload.seq == 4,
          "small window ACK bounds: valid update drains the tail after FIN");
    cli_send(1002, 12, TCP_ACK, 8, NULL, 0);
    check(!c->rtx.len && c->client_ack == 12, "small window ACK bounds: final ACK retires the tail");
    conn_drop(c);
    dev_drain(NULL);
}

static struct conn *staged_behind_zero_window(void) {
    struct conn *c = open_conn(65535);
    if (!c) return NULL;
    cli_send(1001, 1002, TCP_ACK, 8, NULL, 0);
    c->our_seq = c->client_ack = UINT32_MAX - 3;
    const unsigned char bytes[16] = { 0 };
    emit_to_client(c, &g_tun, bytes, sizeof bytes);
    cli_send(1001, 4, TCP_ACK, 0, NULL, 0);
    dev_drain(NULL);
    return c->client_win == 0 && c->our_seq == 4 && c->rtx.len == 8 ? c : NULL;
}

static void t_small_window_overlap_opens(void) {
    const unsigned char up[2] = { 'a', 'b' };
    struct conn *c = staged_behind_zero_window();
    check(c != NULL, "small window overlap: staged tail fixture");
    if (!c) return;
    cli_send(1000, 4, TCP_ACK, 8, up, 1);
    check(c->client_win == 0 && c->our_seq == 4,
          "small window overlap: a segment ending at the next byte stays old");
    cli_send(1000, 4, TCP_ACK, 8, up, sizeof up);
    check(c->client_win == 8 && c->our_seq == 12 && c->client_seq == 1002,
          "small window overlap: a segment overlapping the next byte opens the window");
    conn_drop(c);
    dev_drain(NULL);

    c = staged_behind_zero_window();
    check(c != NULL, "small window overlap: staged tail fixture again");
    if (!c) return;
    cli_send(1000, 4, TCP_ACK | TCP_FIN, 8, up, 1);
    check(c->client_win == 8 && c->our_seq == 12 && c->client_fin,
          "small window overlap: an old byte with a new FIN opens the window");
    conn_drop(c);
    dev_drain(NULL);
}

static void t_window_scale(void) {
    uint32_t keep_wnd = g_rcv_wnd;
    uint8_t keep_shift = g_rcv_shift;

    rcv_window_set(100);
    check(g_rcv_wnd == 65535 && g_rcv_shift == 0, "window scale: below 65535 -> 65535, shift 0");
    rcv_window_set(65535);
    check(g_rcv_wnd == 65535 && g_rcv_shift == 0, "  exactly 65535: shift 0");
    rcv_window_set(65536);
    check(g_rcv_wnd == 65536 && g_rcv_shift == 1, "  65536: shift 1 (65535 << 0 too small)");
    rcv_window_set(1u << 20);
    check(g_rcv_wnd == (1u << 20) && g_rcv_shift == 5, "  1 MiB: shift 5 (65535 << 4 too small)");
    rcv_window_set(4u << 20);
    check(g_rcv_wnd == (4u << 20) && g_rcv_shift == 7, "  4 MiB: shift 7 (65535 << 6 too small)");
    rcv_window_set(0xFFFFFFFFu);
    check(g_rcv_shift == 14 && g_rcv_wnd == (65535u << 14), "  above max: shift 14, ceiling 65535 << 14");

    /* From here: ceiling 1 MiB, shift 5, window field 32768. */
    rcv_window_set(1u << 20);
    struct flow_key k = cli_key(), last;
    struct conn *c0 = conn_find(&k);
    if (c0) conn_drop(c0);
    dev_drain(NULL);

    syn_opts(1000, 7);                                    /* client: window scale 7 */
    struct conn *c = conn_find(&k);
    memset(&last, 0, sizeof(last));
    int n = dev_drain(&last);
    check(c && n == 1 && (last.tcp_flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK) && last.ws_seen &&
              last.wscale == 5,
          "SYN with window scale: SYN-ACK carries our option with shift 5");
    check(n == 1 && last.window == EARLY_CAP, "  window in the SYN-ACK itself: the early buffer, unscaled");
    check(c && c->ws_on && c->client_wscale == 7, "  connection: scaling on, client shift 7 read");
    if (c && wait_ready(c, 2000) == 0) {
        cli_send(1001, 2, TCP_ACK, 65535, NULL, 0);
        n = ack_after_data(1001, &last);
        check(n == 1 && (last.tcp_flags & TCP_ACK) && last.ack == 1101 && last.window == 32768,
              "  data ACK: window field 32768, with shift 5 that is 1 MiB");
        check(((uint32_t)last.window << 5) == (1u << 20), "  field << 5 is the ceiling");
    } else {
        check(0, "  connector did not report");
    }
    if (c) conn_drop(c);
    dev_drain(NULL);

    /* Ceiling 65537, shift 1: the field is the ceiling divided by 2^shift, rounded up, so the
     * window is not below the ceiling: 32769, not 32768. The ceiling is odd: with an even one
     * both roundings give the same field. */
    rcv_window_set(65537);
    syn_opts(1500, 3);
    c = conn_find(&k);
    if (c && wait_ready(c, 2000) == 0) {
        cli_send(1501, 2, TCP_ACK, 65535, NULL, 0);
        dev_drain(NULL);
        n = ack_after_data(1501, &last);
        check(n == 1 && g_rcv_shift == 1 && last.window == 32769,
              "ceiling 65537, shift 1: field 32769, rounded up, window not below the ceiling");
    } else {
        check(0, "  connector did not report (rounding)");
    }
    if (c) conn_drop(c);
    dev_drain(NULL);
    rcv_window_set(1u << 20);

    /* Window scale with shift 0 is still the option: it must be answered, and the window scaled. */
    syn_opts(2000, 0);
    c = conn_find(&k);
    memset(&last, 0, sizeof(last));
    n = dev_drain(&last);
    check(c && c->ws_on && n == 1 && last.ws_seen && last.wscale == 5 && c->client_wscale == 0,
          "SYN with window scale 0: option seen (ws_seen), SYN-ACK with our shift");
    if (c) wait_ready(c, 2000);                           /* a job in progress cannot be dropped */
    if (c) conn_drop(c);
    dev_drain(NULL);

    /* SYN without window scale. */
    syn_opts(3000, -1);
    c = conn_find(&k);
    memset(&last, 0, sizeof(last));
    n = dev_drain(&last);
    check(c && !c->ws_on && n == 1 && !last.ws_seen && last.window == EARLY_CAP,
          "SYN without window scale: SYN-ACK without it, window the early buffer");
    if (c && wait_ready(c, 2000) == 0) {
        cli_send(3001, 2, TCP_ACK, 65535, NULL, 0);
        n = ack_after_data(3001, &last);
        check(n == 1 && last.ack == 3101 && last.window == 65535,
              "  and the data ACK: window 65535, not scaled");
    } else {
        check(0, "  connector did not report");
    }
    if (c) conn_drop(c);
    dev_drain(NULL);

    rcv_window_set(keep_wnd);
    g_rcv_shift = keep_shift;
}

/* catches: a window wider than the early buffer while the flow dials, which drops the client's segments past it unacknowledged */
static void t_early_window(void) {
    uint32_t keep_wnd = g_rcv_wnd;
    uint8_t keep_shift = g_rcv_shift;
    rcv_window_set(1u << 20);
    struct flow_key k = cli_key(), last;
    struct conn *c = conn_find(&k);
    if (c) conn_drop(c);
    dev_drain(NULL);
    __atomic_store_n(&g_connect_ms, 50, __ATOMIC_RELEASE);
    syn_opts(5000, 7);
    c = conn_find(&k);
    memset(&last, 0, sizeof last);
    int n = dev_drain(&last);
    if (!c || !c->pending || n != 1 || !(last.tcp_flags & TCP_SYN)) {
        check(0, "early window: fixture pending flow and its SYN-ACK");
        sf_end(c && c->pending ? (sf_ready(c) == 0 ? c : NULL) : c);
        rcv_window_set(keep_wnd);
        g_rcv_shift = keep_shift;
        return;
    }
    check(last.window <= EARLY_CAP, "early window: the SYN-ACK offers no more than the early buffer holds");
    uint32_t seq = 5001, edge = 5001 + last.window;
    int refused = 0;
    unsigned char d[1460];
    memset(d, 'u', sizeof d);
    cli_send(seq, 2, TCP_ACK, 65535, NULL, 0);
    dev_drain(NULL);
    while ((int32_t)(edge - seq) > 0 && seq - 5001 < 65536 && !refused) {
        size_t m = edge - seq < sizeof d ? edge - seq : sizeof d;
        cli_send(seq, 2, TCP_ACK | TCP_PSH, 65535, d, m);
        seq += (uint32_t)m;
        flush_acks(&g_tun);
        memset(&last, 0, sizeof last);
        if (dev_drain(&last) != 1 || last.ack != seq) refused = 1;
        uint32_t e = last.ack + ((uint32_t)last.window << g_rcv_shift);
        if ((int32_t)(e - edge) > 0) edge = e;
    }
    check(!refused && c->early_n == seq - 5001 && seq - 5001 >= 4096,
          "early window: every byte inside the offered window is held and acknowledged");
    g_win_woke = 0;
    int r = sf_ready(c);
    check(r == 0 && c->ack_due && g_win_woke,
          "early window: the ready flow's window update is due this turn");
    g_win_woke = 0;
    memset(&last, 0, sizeof last);
    n = r == 0 ? (flush_acks(&g_tun), dev_drain(&last)) : 0;
    check(r == 0 && n == 1 && last.ack == seq && last.window == 32768,
          "early window: the flow ready, the window opens to 32768 (1 MiB at shift 5)");
    sf_end(r == 0 ? c : NULL);
    rcv_window_set(keep_wnd);
    g_rcv_shift = keep_shift;
}

/* A connector reports during the LAST sleep of the wait. The report must be checked after that
 * sleep too; otherwise the verdict "did not report within 15 s" comes from the loop counter
 * alone, and the table is then deliberately not freed. */
static void t_finish_keeps_the_eventfd_of_a_stuck_dial(void) {
    struct loop L;
    if (loop_open(&L, &g_tun, 0) != 0) {
        check(0, "fixture: a loop");
        return;
    }
    int efd = L.efd;
    struct conn *c = &g_conns[MAX_CONNS - 1];
    struct conn save = *c;
    c->used = 1;
    c->pending = 1;
    __atomic_store_n(&c->done, 0, __ATOMIC_RELEASE);
    g_sleep_c = (int *)&c->done;
    g_sleep_n = 0;
    g_sleep_report_at = 0;
    g_sleep_hook = 1;
    int save_err = dup(2), nul = open("/dev/null", O_WRONLY);
    dup2(nul, 2);
    loop_finish(&L, 0);
    fflush(stderr);
    dup2(save_err, 2); close(save_err); close(nul);
    g_sleep_hook = 0;
    check(efd >= 0 && fcntl(efd, F_GETFD) != -1,
          "a loop that ends with a dial still running leaves that dial's eventfd open");
    if (efd >= 0 && fcntl(efd, F_GETFD) != -1) close(efd);
    *c = save;
}

static void t_release_last_sleep(void) {
    struct conn *c = &g_conns[MAX_CONNS - 1];
    struct conn save = *c;
    c->used = 1;
    c->pending = 1;
    __atomic_store_n(&c->done, 0, __ATOMIC_RELEASE);
    g_sleep_c = (int *)&c->done;
    g_sleep_n = 0;
    g_sleep_report_at = 1500;
    g_sleep_hook = 1;
    int save_err = dup(2), nul = open("/dev/null", O_WRONLY);
    dup2(nul, 2);
    int rc = connq_release(g_conns);
    fflush(stderr);
    dup2(save_err, 2); close(save_err); close(nul);
    g_sleep_hook = 0;
    check(rc == 0, "report during the last wait sleep accepted, table released");

    /* And the reverse: no report at all fails the wait. */
    __atomic_store_n(&c->done, 0, __ATOMIC_RELEASE);
    c->pending = 1;
    g_sleep_n = 0;
    g_sleep_report_at = 0;
    g_sleep_hook = 1;
    save_err = dup(2); nul = open("/dev/null", O_WRONLY);
    dup2(nul, 2);
    rc = connq_release(g_conns);
    fflush(stderr);
    dup2(save_err, 2); close(save_err); close(nul);
    g_sleep_hook = 0;
    check(rc == -1 && g_sleep_n == 1500, "no report within 15 s: wait fails after 1500 sleeps");
    g_sleep_c = NULL;
    *c = save;
}

/* Run f with stderr going to a file; return whether needle appears in what was written. */
static void stderr_of(void (*f)(void *), void *arg, char *buf, size_t cap) {
    char path[] = "/tmp/tunnelmatch-err.XXXXXX";
    buf[0] = 0;
    int fd = mkstemp(path);
    if (fd < 0) return;
    fflush(stderr);
    int save = dup(2);
    dup2(fd, 2);
    f(arg);
    fflush(stderr);
    dup2(save, 2); close(save);
    ssize_t r = pread(fd, buf, cap - 1, 0);
    close(fd); unlink(path);
    buf[r > 0 ? r : 0] = 0;
}

static int stderr_has(void (*f)(void *), void *arg, const char *needle) {
    char buf[4096];
    stderr_of(f, arg, buf, sizeof buf);
    return strstr(buf, needle) != NULL;
}

static void syn_bad(void *arg) {
    struct vless_node *bad = arg;
    unsigned char p[128];
    size_t l = tcp_build(p, sizeof(p), CLI_IP, SRV_IP, CLI_PORT, SRV_PORT, 1000, 0, TCP_SYN,
                         NULL, 0, 65535, 1460, -1);
    g_dial.ctx = bad;
    handle_packet(&g_tun, p, l);
    g_dial.ctx = &g_node;
}

static int bad_probe(const void *node, int t, char *why, size_t n, int *hs, int *ttfb) {
    (void)node; (void)t; (void)hs; (void)ttfb; snprintf(why, n, "stub"); return -1;
}
static const char *bad_name(const void *node) { return ((const struct vless_node *)node)->name; }
static const struct pool_proto bad_proto = { .ops = &vless_dialer, .probe = bad_probe,
                                             .name = bad_name };

static int g_run_rc;
static const void *g_bad_node;
static const void *bad_at(int i) { (void)i; return g_bad_node; }
static void run_bad(void *arg) {
    /* A name longer than 15 characters: tun_open refuses it anyway, so no device appears even
     * without the UUID check; what differs is whether the reason is named. The pool gets a
     * protocol, so a run past the check reaches tun_open instead of crashing on the way. */
    struct tun_cfg tc = { .dev = "tunnelmatch-no-such-dev", .prefix = 32 };
    g_bad_node = arg;
    struct pool_cfg pc = { .proto = &bad_proto, .node = bad_at, .first = 0 };
    g_run_rc = vless_tunnel_run(&tc, &pc, NULL, NULL);
}

/* The node's UUID does not parse. The connection must not close silently, and vless_tunnel_run
 * must refuse before it brings up a device that would close every connection. */
static void t_bad_uuid(void) {
    struct vless_node bad = g_node;
    /* Shorter than 31 characters is a valid derived UUID (SHA-1 of the string, as in Xray);
     * longer than 36 never parses. */
    memset(bad.uuid, 0, sizeof(bad.uuid));
    memset(bad.uuid, 'x', 40);
    snprintf(bad.name, sizeof(bad.name), "test-node");
    struct flow_key k = cli_key();
    struct conn *c = conn_find(&k);
    if (c) conn_drop(c);
    g_now_s += 10;                                   /* past the log line's rate limit */
    int said = stderr_has(syn_bad, &bad, "the UUID of node test-node does not parse");
    c = conn_find(&k);
    check(said && !c, "SYN to a node with a bad UUID: refused, reason logged");
    if (c) conn_drop(c);
    dev_drain(NULL);
    said = stderr_has(run_bad, &bad, "the UUID of node test-node does not parse");
    check(said && g_run_rc == 1, "startup names the bad UUID before the device comes up");
}

static void t_from_key_quotes_addresses_and_ports(void) {
    struct flow_key k;
    memset(&k, 0, sizeof k);
    const unsigned char src[4] = {10, 77, 0, 1}, dst[4] = {10, 78, 0, 2};
    memcpy(k.src.b, src, 4);
    memcpy(k.dst.b, dst, 4);
    k.sport = 40000;
    k.dport = 443;
    k.proto = 17;
    const unsigned char quote[28] = {0x45, 0x00, 0x04, 0xcc, 0, 0, 0, 0, 0x40, 0x11, 0x61, 0x84, 10, 77, 0, 1,
                                     10, 78, 0, 2, 0x9c, 0x40, 0x01, 0xbb, 0x04, 0xb8, 0, 0};
    unsigned char o[80];
    size_t n = icmp_unreach_from_key(o, sizeof o, &k, 1208);
    check(n == 56, "from_key: a 56-byte ICMP error");
    check(o[9] == 1 && o[20] == 3 && o[21] == 3, "from_key: ICMP destination unreachable, port unreachable");
    check(memcmp(o + 12, dst, 4) == 0 && memcmp(o + 16, src, 4) == 0, "from_key: from the flow's destination to its source");
    check(memcmp(o + 28, quote, sizeof quote) == 0, "from_key: quotes the rebuilt IPv4 and UDP headers");
    uint32_t sum = 0;
    for (size_t i = 20; i + 1 < 56; i += 2) sum += (uint32_t)o[i] << 8 | o[i + 1];
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    check(sum == 0xFFFF, "from_key: the ICMP checksum covers the quote");
    check(icmp_unreach_from_key(o, 55, &k, 1208) == 0, "from_key: no room, no packet");
    check(icmp_unreach_from_key(o, sizeof o, &k, 7) == 0, "from_key: a UDP length under its header is refused");
    k.v6 = 1;
    check(icmp_unreach_from_key(o, sizeof o, &k, 1208) == 0, "from_key: an IPv6 key gets no IPv4 error");
}

static void send_refused(void *arg) {
    (void)arg;
    const unsigned char d[] = "GET / HTTP/1.1\r\n";
    g_send_rc = H2_ESTATUS;
    cli_send(1001, 2, TCP_ACK | TCP_PSH, 65535, d, sizeof(d) - 1);
    g_send_rc = 0;
}

/* The xhttp server refused an upload chunk (transport_write returned H2_ESTATUS). The connection
 * closes as on any send failure, but the reason must be logged: a silent RST makes the node look
 * alive. */
static void t_send_refused(void) {
    struct conn *c = open_conn(65535);
    if (!c) { check(0, "send refused: test connection did not open"); return; }
    g_now_s += 10;
    int said = stderr_has(send_refused, NULL, "refused the data");
    struct flow_key k = cli_key();
    c = conn_find(&k);
    check(said && !c, "server refused the data: reason logged, connection closed");
    if (c) conn_drop(c);
    dev_drain(NULL);
}

/* UDP datagrams held until the flow is ready go to the dialer one at a time, one send call each,
 * not as one piece. A dialer may send each call as its own message, so joining them would merge
 * the client's three datagrams (1000, 2300 and 3000 bytes) into one, and a QUIC client's first
 * flight (two Initials, or an Initial with 0-RTT) would be lost. */
static size_t g_es_len[8];
static int g_es_n;
static size_t es_frame(const void *ctx, const void *sess, const unsigned char *p, size_t n, unsigned char *out,
                       size_t cap) {
    (void)ctx;
    (void)sess;
    if (n > cap) return 0;
    memcpy(out, p, n);
    return n;
}
static int es_send(const void *ctx, void *sess, const struct flow_key *k, int udp,
                   const unsigned char *d, size_t n) {
    (void)ctx; (void)sess; (void)k; (void)udp; (void)d;
    if (g_es_n < 8) g_es_len[g_es_n] = n;
    g_es_n++;
    return SEND_OK;
}
static int g_rf_n, g_rf_at;
static int rf_send(const void *ctx, void *sess, const struct flow_key *k, int udp, const unsigned char *d, size_t n) {
    (void)ctx; (void)sess; (void)k; (void)udp; (void)d; (void)n;
    return ++g_rf_n == g_rf_at ? SEND_REFUSE : SEND_OK;
}
static void rf_close(void *sess) { (void)sess; }
static long rf_icmp_udp_len(int *pkts) {
    unsigned char p[2048];
    long len = -1;
    *pkts = 0;
    for (;;) {
        ssize_t r = recv(g_dev_peer, p, sizeof p, MSG_DONTWAIT);
        if (r <= 0) break;
        (*pkts)++;
        if (r == 56 && p[9] == 1 && p[20] == 3 && p[21] == 3 && p[28 + 9] == 17) len = p[52] << 8 | p[53];
    }
    return len;
}
static struct conn *rf_conn(int pending) {
    struct conn *c = conn_new(&g_tun);
    memset(c, 0, sizeof(*c));
    c->used = 1;
    c->fd = -1;
    c->key = cli_key();
    c->key.proto = 17;
    c->key.sport = 30002;
    c->is_udp = 1;
    c->pending = (uint8_t)pending;
    conn_link(c);
    return c;
}
static void t_udp_refuse_answers_icmp(void) {
    static const struct dialer_ops rf_ops = { .name = "refuse", .dgram_frame = es_frame, .send = rf_send,
                                              .close = rf_close, .clear = rf_close };
    static const struct dialer rf_dl = { &rf_ops, NULL, 0 };
    const struct dialer *save = g_dl;
    g_dl = &rf_dl;
    static unsigned char d[400];
    memset(d, 0x33, sizeof d);
    dev_drain(NULL);
    struct conn *c = rf_conn(1);
    g_rf_n = 0;
    g_rf_at = 2;
    int held = udp_send_dgram(c, d, 100) == SEND_OK && udp_send_dgram(c, d, 200) == SEND_OK;
    c->pending = 0;
    int fr = early_flush(c, &g_tun);
    int pkts;
    long ul = rf_icmp_udp_len(&pkts);
    check(held && fr < 0 && pkts == 1 && ul == 208, "refused held datagram: one ICMP quoting its UDP length 208");
    conn_drop(c);
    struct flow_key k = cli_key();
    k.proto = 17;
    k.sport = 30002;
    c = rf_conn(0);
    g_rf_n = 0;
    g_rf_at = 1;
    int sent = udp_out(c, &g_tun, &c->key, d, 300);
    ul = rf_icmp_udp_len(&pkts);
    check(sent == 0 && pkts == 1 && ul == 308 && !conn_find(&k), "refused fresh datagram: one ICMP, the flow closed");
    c = rf_conn(0);
    g_rf_n = 0;
    g_rf_at = 1;
    udp_out(c, NULL, &c->key, d, 300);
    rf_icmp_udp_len(&pkts);
    check(pkts == 0 && !conn_find(&k), "refused datagram of a flow with no device: closed, nothing written");
    g_dl = save;
    dev_drain(NULL);
}

static const unsigned char g_udp6_orig[60] = {
    0x60, 0x00, 0x00, 0x00, 0x00, 0x14, 0x11, 0x40,
    0xfd, 0x00, 0x00, 0x77, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
    0xfd, 0x00, 0x00, 0x78, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02,
    0x9c, 0x40, 0x01, 0xbb, 0x00, 0x14, 0x12, 0x34,
    'h', 'e', 'l', 'l', 'o', ' ', 'q', 'u', 'i', 'c', '!', '!'};

static int icmp6_sum_ok(const unsigned char *p, size_t n) {
    uint32_t sum = 0;
    for (int i = 0; i < 32; i += 2) sum += (uint32_t)p[8 + i] << 8 | p[8 + i + 1];
    sum += (uint32_t)(n - 40) + 58;
    for (size_t i = 40; i + 1 < n; i += 2) sum += (uint32_t)p[i] << 8 | p[i + 1];
    if ((n - 40) & 1) sum += (uint32_t)p[n - 1] << 8;
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    return sum == 0xFFFF;
}

static void t_icmp6_unreach_matches_hand_built(void) {
    unsigned char want[108] = {
        0x60, 0x00, 0x00, 0x00, 0x00, 0x44, 0x3a, 0x40,
        0xfd, 0x00, 0x00, 0x78, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02,
        0xfd, 0x00, 0x00, 0x77, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
        0x01, 0x04, 0xa7, 0x11, 0, 0, 0, 0};
    memcpy(want + 48, g_udp6_orig, sizeof g_udp6_orig);
    unsigned char o[256];
    memset(o, 0xee, sizeof o);
    size_t n = icmp6_unreach_build(o, sizeof o, g_udp6_orig, sizeof g_udp6_orig);
    check(n == 108 && memcmp(o, want, sizeof want) == 0, "icmp6 unreachable: the hand-built 108 bytes, checksum 0xa711");
    check(icmp6_unreach_build(o, 107, g_udp6_orig, sizeof g_udp6_orig) == 0, "icmp6 unreachable: no room, no packet");
    check(icmp6_unreach_build(o, sizeof o, g_udp6_orig, 39) == 0, "icmp6 unreachable: under an IPv6 header, nothing");
    unsigned char v4[60];
    memcpy(v4, g_udp6_orig, sizeof v4);
    v4[0] = 0x45;
    check(icmp6_unreach_build(o, sizeof o, v4, sizeof v4) == 0, "icmp6 unreachable: an IPv4 packet gets no ICMPv6");
}

static void t_icmp6_skips_multicast_and_unspecified(void) {
    unsigned char p[60], o[256];
    memcpy(p, g_udp6_orig, sizeof p);
    p[24] = 0xff; p[25] = 0x02;
    check(icmp6_unreach_build(o, sizeof o, p, sizeof p) == 0, "icmp6 unreachable: none to a multicast destination");
    memcpy(p, g_udp6_orig, sizeof p);
    memset(p + 8, 0, 16);
    check(icmp6_unreach_build(o, sizeof o, p, sizeof p) == 0, "icmp6 unreachable: none to an unspecified source");
    memcpy(p, g_udp6_orig, sizeof p);
    p[8] = 0xff; p[9] = 0x02;
    check(icmp6_unreach_build(o, sizeof o, p, sizeof p) == 0, "icmp6 unreachable: none to a multicast source");
    memcpy(p, g_udp6_orig, sizeof p);
    memset(p + 8, 0, 10);
    p[18] = 0xff; p[19] = 0xff; p[20] = 10; p[21] = 77; p[22] = 0; p[23] = 1;
    check(icmp6_unreach_build(o, sizeof o, p, sizeof p) == 0, "icmp6 unreachable: none to a v4-mapped source");
    memcpy(p, g_udp6_orig, sizeof p);
    memset(p + 24, 0, 10);
    p[34] = 0xff; p[35] = 0xff; p[36] = 10; p[37] = 78; p[38] = 0; p[39] = 2;
    check(icmp6_unreach_build(o, sizeof o, p, sizeof p) == 0, "icmp6 unreachable: none from a v4-mapped destination");
    memcpy(p, g_udp6_orig, sizeof p);
    p[24] = 0xfe;
    check(icmp6_unreach_build(o, sizeof o, p, sizeof p) == 108, "icmp6 unreachable: a unicast fe00:: destination is answered");
}

static void t_icmp6_caps_reply_at_1280(void) {
    static unsigned char p[1500], o[2048];
    for (size_t i = 0; i < sizeof p; i++) p[i] = (unsigned char)(i * 7 + 3);
    memcpy(p, g_udp6_orig, 48);
    p[4] = (1460 >> 8) & 0xFF;
    p[5] = 1460 & 0xFF;
    size_t n = icmp6_unreach_build(o, sizeof o, p, sizeof p);
    check(n == 1280, "icmp6 unreachable: a 1500-byte packet is quoted into a 1280-byte reply");
    check(o[4] == 0x04 && o[5] == 0xd8 && memcmp(o + 48, p, 1232) == 0 && icmp6_sum_ok(o, 1280),
          "icmp6 unreachable: payload 1240, the first 1232 bytes quoted, checksum over them");
    check(icmp6_unreach_build(o, 1279, p, sizeof p) == 0, "icmp6 unreachable: 1279 bytes of room are too few");
}

static void t_icmp6_rate_bucket(void) {
    struct icmp6_rate r;
    memset(&r, 0, sizeof r);
    uint64_t t0 = 5000000000ull;
    int n = 0;
    for (int i = 0; i < 80; i++) n += icmp6_rate_take(&r, t0);
    check(n == 50, "icmp6 rate: a burst of 50 at once");
    check(!icmp6_rate_take(&r, t0 + 9999999ull), "icmp6 rate: nothing 1 ns short of 10 ms");
    check(icmp6_rate_take(&r, t0 + 10000000ull) && !icmp6_rate_take(&r, t0 + 10000000ull),
          "icmp6 rate: one more after 10 ms, then empty");
    n = 0;
    for (int i = 0; i < 200; i++) n += icmp6_rate_take(&r, t0 + 10000000000ull);
    check(n == 50, "icmp6 rate: 10 s idle refills to 50, not more");
    n = 0;
    for (int i = 1; i <= 100; i++) n += icmp6_rate_take(&r, t0 + 10000000000ull + (uint64_t)i * 10000000ull);
    check(n == 100, "icmp6 rate: 100 a second once the burst is spent");
    check(!icmp6_rate_take(&r, t0), "icmp6 rate: a clock behind the last take gives nothing");
}

static const struct dialer_ops g_nu6_ops = { .name = "nou6", .caps = DC_NO_UDP6 };
static const struct dialer g_nu6_dl = { &g_nu6_ops, NULL, 0 };

static void t_udp6_refused_by_cap(void) {
    const struct dialer *save = g_dl;
    g_dl = &g_nu6_dl;
    dev_drain(NULL);
    unsigned char p[60], r[2048];
    memcpy(p, g_udp6_orig, sizeof p);
    handle_packet(&g_tun, p, sizeof p);
    ssize_t got = recv(g_dev_peer, r, sizeof r, MSG_DONTWAIT);
    struct flow_key k;
    size_t off;
    int parsed = ip_parse(p, sizeof p, &k, &off) == 0;
    check(got == 108 && r[6] == 58 && r[40] == 1 && r[41] == 4 && memcmp(r + 48, p, 60) == 0,
          "udp6 with DC_NO_UDP6: one ICMPv6 port unreachable quoting the datagram");
    check(parsed && !conn_find(&k), "udp6 with DC_NO_UDP6: no flow is kept");
    check(recv(g_dev_peer, r, sizeof r, MSG_DONTWAIT) < 0, "udp6 with DC_NO_UDP6: nothing else written");
    g_dl = save;
    dev_drain(NULL);
}

static void t_udp6_refused_by_address_costs_no_token(void) {
    const struct dialer *save = g_dl;
    uint64_t now_save = g_now_ns;
    g_dl = &g_nu6_dl;
    g_now_ns = 7000000000ull;
    memset(&g_icmp6_rate, 0, sizeof g_icmp6_rate);
    dev_drain(NULL);
    unsigned char p[60], r[2048];
    memcpy(p, g_udp6_orig, sizeof p);
    p[24] = 0xff;
    p[25] = 0x02;
    for (int i = 0; i < 60; i++) handle_packet(&g_tun, p, sizeof p);
    int quiet = recv(g_dev_peer, r, sizeof r, MSG_DONTWAIT) < 0;
    memcpy(p, g_udp6_orig, sizeof p);
    handle_packet(&g_tun, p, sizeof p);
    ssize_t got = recv(g_dev_peer, r, sizeof r, MSG_DONTWAIT);
    check(quiet && got == 108, "udp6 to multicast: 60 refusals burn no token, the next unicast is answered");
    g_now_ns = now_save;
    g_dl = save;
    dev_drain(NULL);
}

static void t_v6_non_udp_gets_no_v4_icmp(void) {
    dev_drain(NULL);
    unsigned char p[48];
    memcpy(p, g_udp6_orig, 40);
    p[0] = 0x65;
    p[1] = 0x00;
    p[5] = 8;
    p[6] = 58;
    memset(p + 40, 0, 8);
    p[40] = 128;
    p[45] = 1;
    p[47] = 1;
    handle_packet(&g_tun, p, sizeof p);
    unsigned char r[256];
    check(recv(g_dev_peer, r, sizeof r, MSG_DONTWAIT) < 0, "an ICMPv6 echo with traffic class 0x50 gets no reply");
    check(icmp_unreach_build(r, sizeof r, p, sizeof p) == 0, "the IPv4 unreachable builder refuses an IPv6 packet");
}

static void t_udp_early_bounds(void) {
    static const struct dialer_ops es_ops = { .name = "bounds", .dgram_frame = es_frame,
                                              .send = es_send, .clear = rf_close };
    static const struct dialer es_dl = { &es_ops, NULL, 0 };
    const struct dialer *save = g_dl;
    g_dl = &es_dl;
    struct conn *c = conn_new(&g_tun);
    memset(c, 0, sizeof(*c));
    c->used = 1;
    c->fd = -1;
    c->key = cli_key();
    c->key.proto = 17;
    c->key.sport = 30001;
    c->is_udp = 1;
    c->pending = 1;
    conn_link(c);
    static unsigned char d[3000];
    memset(d, 0x5a, sizeof d);
    g_es_n = 0;
    int ok = udp_send_dgram(c, d, 1000) == SEND_OK && udp_send_dgram(c, d, 2300) == SEND_OK &&
             udp_send_dgram(c, d, 3000) == SEND_OK;
    check(ok && g_es_n == 0, "UDP before the flow is ready: three datagrams held");
    c->pending = 0;
    int fr = early_flush(c, &g_tun);
    check(fr == 0 && g_es_n == 3 && g_es_len[0] == 1000 && g_es_len[1] == 2300 && g_es_len[2] == 3000,
          "UDP once ready: held datagrams sent one by one: 1000, 2300, 3000");
    if (fr != 0 || g_es_n != 3)
        fprintf(stderr, "  send calls %d: %zu %zu %zu\n", g_es_n, g_es_len[0], g_es_len[1], g_es_len[2]);
    g_dl = save;
    conn_drop(c);
    dev_drain(NULL);
}

static int full_table_gives_udp(uint16_t dport, int idle_s, uint8_t shared) {
    struct conn *u = NULL;
    int n = 0;
    while (g_free_n) {
        struct conn *c = conn_new(&g_tun);
        memset(c, 0, sizeof(*c));
        c->used = 1;
        c->fd = -1;
        c->key = cli_key();
        c->key.sport = (uint16_t)(20000 + n++);
        c->last = g_now_s;
        if (!u) {
            u = c;
            c->is_udp = 1;
            c->key.proto = 17;
            c->key.dport = dport;
            c->key.shared = shared;
            c->last = g_now_s - idle_s;
        }
        conn_link(c);
    }
    int save = dup(2), nul = open("/dev/null", O_WRONLY);
    dup2(nul, 2);
    struct conn *got = conn_new(&g_tun);
    fflush(stderr);
    dup2(save, 2); close(save); close(nul);
    int gave = got && got == u;
    if (got) {                          /* link the slot given, so the cleanup frees it */
        memset(got, 0, sizeof(*got));
        got->used = 1;
        got->fd = -1;
        got->key = cli_key();
        got->key.sport = 19999;
        conn_link(got);
    }
    /* Cleanup: every live entry back to the free list. */
    while (g_live_n) conn_drop(&g_conns[g_live[g_live_n - 1]]);
    dev_drain(NULL);
    return gave;
}

static void t_dns_evict(void) {
    check(full_table_gives_udp(443, IDLE_EVICT_S + 10, 0), "full table: flow idle over 120 s evicted");
    check(full_table_gives_udp(53, DNS_IDLE_S, 0),
          "full table: DNS flow idle DNS_IDLE_S gives up its slot");
    check(!full_table_gives_udp(443, 15, 0), "full table: non-DNS UDP flow idle 15 s is kept");
    check(!full_table_gives_udp(53, DNS_IDLE_S - 1, 0), "full table: DNS flow idle 1 s less is kept");
    check(!full_table_gives_udp(53, DNS_IDLE_S, 1),
          "full table: a shared source whose last datagram went to port 53 is kept");
}

/* Spare pool: a ready session is handed to a connection, and its slot is empty afterwards. The
 * move is the dialer's take, checked in tests/takematch.c on the real transport; the pool slot is
 * the stack's job, checked here. */
static const void *g_fdup_sess;
static int f_fd_up(const void *sess) {
    g_fdup_sess = sess;
    return g_up_fd;
}

static unsigned silence_of(int fd) {
    unsigned ms = 0;
    socklen_t l = sizeof ms;
    getsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &ms, &l);
    return ms;
}

static void t_silence_on_both_links(void) {
    static struct dialer_ops ops;
    ops = vless_dialer;
    ops.fd_up = f_fd_up;
    static struct dialer d = { .ops = &ops, .ctx = &g_node, .silence_s = 20 };
    const struct dialer *prev = g_dl;
    int l = socket(AF_INET, SOCK_STREAM, 0), down = socket(AF_INET, SOCK_STREAM, 0);
    int a = socket(AF_INET, SOCK_STREAM, 0), b = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in la = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t ln = sizeof la;
    check(!bind(l, (struct sockaddr *)&la, ln) && !listen(l, 1) && !getsockname(l, (struct sockaddr *)&la, &ln) &&
              !connect(down, (struct sockaddr *)&la, ln), "fixture: a connected link");
    check(vless_dialer.fd_up != NULL, "silence: vless names its POST link");
    g_dl = &d;
    struct conn *c = conn_take();
    memset(c, 0, sizeof *c);
    c->used = c->is_udp = c->pending = c->answered = 1;
    c->fd = c->cfd = -1;
    live_put(c);
    struct vl_sess *s = SESS(c);
    memset(s, 0, offsetof(struct vl_sess, dg));
    s->t.link.fd = down;
    g_up_fd = a;
    conn_ready(c, &g_tun);
    check(silence_of(down) == 20000 && silence_of(a) == 20000, "silence: set on the POST link of a split download too");
    static struct vl_sess spare;
    memset(&spare, 0, sizeof spare);
    spare.t.link.fd = down;
    struct spare *sp = &g_spares[0], save = *sp;
    int want = g_spare_want;
    sp->sess = &spare;
    sp->state = SPARE_READY;
    sp->born_ns = now_ns();
    g_spare_want = 1;
    g_up_fd = b;
    int fl = flow_link(c, 1);
    check(fl == 0 && silence_of(b) == 20000, "silence: and on a link taken from the spares");
    *sp = save;
    g_spare_want = want;
    g_up_fd = -1;
    s->t.link.fd = -1;
    c->fd = -1;
    if (c->used) conn_drop(c);
    close(l);
    close(down);
    close(a);
    close(b);
    g_dl = prev;
}

static void t_spare_slot(void) {
    static struct vl_sess spare;
    memset(&spare, 0, sizeof(spare));
    spare.t.link.fd = -1;
    struct spare *sp = &g_spares[0];
    struct spare save = *sp;
    sp->sess = &spare;
    sp->state = SPARE_READY;
    sp->born_ns = now_ns();
    static struct vl_sess out;
    memset(&out, 0, sizeof(out));
    check(spare_checkout(&out) == 0, "spare pool: ready session taken");
    check(sp->state == SPARE_EMPTY, "spare pool: slot freed");
    *sp = save;
}


/* ==== NODE LINK CUT AND CONNECTION RESETS ==================================================
 *
 * WHAT IS CHECKED. The link to the node is CUT (RST from the node, kernel timeout): the client
 * gets RST, not FIN, and the dialer is told lost. The node closes the link cleanly (FIN): the
 * client gets FIN. A send to the node fails: RST, not a silent close. Data for a connection not in
 * the table (the client restarted): RST. The silence threshold is set on the link socket
 * (TCP_USER_TIMEOUT, keepalive).
 *
 * HOW. The protocol is a fake dialer whose link is real TCP over loopback to the test's listener,
 * so the node's RST and FIN are real, and the stack asks the kernel for the socket state
 * (TCP_INFO), not the fake. The device is the same socket pair. */

/* ---- fake protocol: node and link ----------------------------------------------------------- */

struct fnode { char name[16]; char host[16]; int alive; };
#define FN_N 24
static struct fnode g_fn[FN_N];

struct fsess { int fd; const struct fnode *node; int flow_opens; int udp; char host[256]; };

static int g_lfd = -1;
static uint16_t g_lport;
static pthread_mutex_t g_srv_mu = PTHREAD_MUTEX_INITIALIZER;
static int g_srv[256];
static const struct fnode *g_srv_node[256];
static int g_srv_n;
static void srv_reset(void);

static const char *f_peer(const void *ctx) { return ((const struct fnode *)ctx)->host; }
static void f_describe(const void *ctx, char *out, size_t n) {
    snprintf(out, n, "%s", ((const struct fnode *)ctx)->name);
}
static const char *f_strerror(int rc) { (void)rc; return "fake"; }
static int f_connect(const void *ctx, void *sess, int t) {
    (void)t;
    const struct fnode *n = ctx;
    struct fsess *s = sess;
    if (!n->alive) return TR_ECONNECT;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(g_lport) };
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (fd < 0 || connect(fd, (struct sockaddr *)&sa, sizeof sa) != 0) return TR_ECONNECT;
    int a = accept(g_lfd, NULL, NULL);
    pthread_mutex_lock(&g_srv_mu);
    g_srv_node[g_srv_n] = n;
    g_srv[g_srv_n++] = a;
    pthread_mutex_unlock(&g_srv_mu);
    s->fd = fd;
    return 0;
}
static void f_take(void *dst, void *src) {
    struct fsess *d = dst, *s = src;
    d->fd = s->fd;
    s->fd = -1;
}
static void f_close(void *sess) {
    struct fsess *s = sess;
    if (s->fd >= 0) close(s->fd);
    s->fd = -1;
}
static void f_clear(void *sess) {
    struct fsess *s = sess;
    s->fd = -1;
    s->node = NULL;
    s->flow_opens = 0;
}
static int f_fd(const void *sess) { return ((const struct fsess *)sess)->fd; }
static int g_f_buffered;
static int f_has_data(const void *sess) {
    int fd = ((const struct fsess *)sess)->fd, n = 0;
    return g_f_buffered && fd >= 0 && ioctl(fd, FIONREAD, &n) == 0 && n > 0;
}
static int g_fopen_fail;
static struct flow_key g_fopen_key;
static int f_flow_open(const void *ctx, void *sess, const struct flow_key *k, int udp, int quic) {
    (void)quic;
    g_fopen_key = *k;
    if (g_fopen_fail) return -1;
    struct fsess *s = sess;
    s->node = ctx;
    s->udp = udp;
    s->flow_opens++;
    s->host[0] = 0;
    return 0;
}
static int f_set_host(void *sess, const char *host) {
    snprintf(((struct fsess *)sess)->host, sizeof ((struct fsess *)sess)->host, "%s", host);
    return 0;
}
static int f_send(const void *ctx, void *sess, const struct flow_key *k, int udp,
                  const unsigned char *d, size_t n) {
    (void)ctx; (void)k; (void)udp;
    struct fsess *s = sess;
    return n == 0 || send(s->fd, d, n, MSG_NOSIGNAL) == (ssize_t)n ? SEND_OK : SEND_FATAL;
}
static size_t f_dgram_frame(const void *ctx, const void *sess, const unsigned char *p, size_t n, unsigned char *out,
                            size_t cap) {
    (void)ctx;
    (void)sess;
    if (n + 2 > cap) return 0;
    out[0] = (unsigned char)(n >> 8);
    out[1] = (unsigned char)n;
    memcpy(out + 2, p, n);
    return n + 2;
}
static int g_f_eclosed;
static int f_read(void *sess, unsigned char *buf, size_t cap, const unsigned char **data, size_t *got) {
    struct fsess *s = sess;
    *got = 0;
    ssize_t r = recv(s->fd, buf, cap, MSG_DONTWAIT);
    if (r > 0) { *data = buf; *got = (size_t)r; return 0; }
    return g_f_eclosed && r == 0 ? TR_ECLOSED : -1;
}
static int f_deliver(const void *ctx, void *sess, int udp, const unsigned char *d, size_t n,
                     dialer_emit_fn emit, void *arg) {
    (void)ctx; (void)sess; (void)udp;
    return emit(arg, d, n);
}
static int g_lost;
static void f_lost(const void *ctx, const void *sess) { (void)ctx; (void)sess; g_lost++; }

static const struct dialer_ops f_ops = {
    .name = "fake", .caps = DC_PRECONNECT, .sess_size = sizeof(struct fsess),
    .peer = f_peer, .describe = f_describe, .strerror = f_strerror, .connect = f_connect,
    .take = f_take, .close = f_close, .clear = f_clear, .fd = f_fd, .has_data = f_has_data,
    .flow_open = f_flow_open, .send = f_send, .dgram_frame = f_dgram_frame, .read = f_read,
    .deliver = f_deliver, .lost = f_lost, .set_host = f_set_host,
};

/* A fresh stack with the fake dialer to one node and a 20 s silence threshold. */
static void fake_new(void) {
    static struct dialer d = { .ops = &f_ops, .ctx = &g_fn[0], .silence_s = 20 };
    while (g_conns && g_live_n) conn_drop(&g_conns[g_live[0]]);
    g_spare_want = 0;
    stack_setup(&d);
}

static void pm_send(uint16_t sport, uint32_t dst, uint32_t seq, uint32_t ack, unsigned char flags,
                     const unsigned char *d, size_t n) {
    unsigned char p[2048];
    size_t l = tcp_build(p, sizeof(p), CLI_IP, dst, sport, 443, seq, ack, flags, d, n, 65535,
                         (flags & TCP_SYN) ? g_syn_mss : 0, -1);
    handle_packet(&g_tun, p, l);
    up_flush(&g_tun);                       /* a packet is a whole batch here, as in cli_send */
}

/* Packets the stack wrote to the device: how many, the flags of all ORed, the seq of the last. */
static int pm_drain(unsigned *flags, uint32_t *seq) {
    unsigned char p[70000];
    int cnt = 0;
    if (flags) *flags = 0;
    for (;;) {
        ssize_t r = recv(g_dev_peer, p, sizeof(p), MSG_DONTWAIT);
        if (r <= 0) break;
        struct flow_key k;
        size_t off;
        if (ip_parse(p, (size_t)r, &k, &off) == 0) {
            if (flags) *flags |= k.tcp_flags;
            if (seq) *seq = k.seq;
            cnt++;
        }
    }
    return cnt;
}

static struct flow_key pm_key(uint16_t sport, uint32_t dst) {
    struct flow_key k;
    memset(&k, 0, sizeof(k));
    k.src.v4 = CLI_IP; k.dst.v4 = dst; k.sport = sport; k.dport = 443; k.proto = 6;
    return k;
}

/* A connection up to "flow ready": SYN, connector, conn_ready, the client's ACK. */
static struct conn *pm_open(uint16_t sport, uint32_t dst) {
    struct flow_key k = pm_key(sport, dst);
    pm_send(sport, dst, 1000, 0, TCP_SYN, NULL, 0);
    struct conn *c = conn_find(&k);
    if (!c || !c->pending) return NULL;
    for (int i = 0; i < 3000 && !__atomic_load_n(&c->done, __ATOMIC_ACQUIRE); i++) {
        struct timespec ts = { 0, 1000000 };
        nanosleep(&ts, NULL);
    }
    if (!__atomic_load_n(&c->done, __ATOMIC_ACQUIRE) || conn_ready(c, &g_tun)) return NULL;
    pm_send(sport, dst, 1001, 2, TCP_ACK, NULL, 0);
    pm_drain(NULL, NULL);
    return conn_find(&k);
}

static int pm_srv_of(const struct conn *c) {
    /* The server end of the connection's link, found by port: the client's local port is the
     * server's peer port. */
    struct sockaddr_in a;
    socklen_t al = sizeof a;
    if (getsockname(c->fd, (struct sockaddr *)&a, &al) != 0) return -1;
    pthread_mutex_lock(&g_srv_mu);
    int found = -1;
    for (int i = 0; i < g_srv_n; i++) {
        struct sockaddr_in b;
        socklen_t bl = sizeof b;
        if (g_srv[i] >= 0 && getpeername(g_srv[i], (struct sockaddr *)&b, &bl) == 0 &&
            b.sin_port == a.sin_port) found = g_srv[i];
    }
    pthread_mutex_unlock(&g_srv_mu);
    return found;
}

static void pm_srv_rst(int fd) {
    struct linger lg = { 1, 0 };
    setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof lg);
    close(fd);
    struct timespec ts = { 0, 50000000 };
    nanosleep(&ts, NULL);
}

static void pm_sweep(void) {
    g_now_ns = now_ns();
    g_now_s = (time_t)(g_now_ns / 1000000000ull);
    static unsigned seen;
    nodes_sweep(&seen, g_now_ns);
    for (int li = 0; li < g_live_n; ) {
        struct conn *c = &g_conns[g_live[li]];
        if (c->pending || !conn_deadlines(c, &g_tun, g_now_ns)) li++;
    }
}


/* ==== NODE POOL (src/tunnel/pool.c) ========================================================
 *
 * The pool runs over the fake dialer above, whose nodes answer a probe while `alive` is set.
 * Checks (pl_check) are called by hand instead of from the health thread, so every step of a
 * failover is deterministic. */

static int g_probes[FN_N];              /* probes per node */
static int g_hook_node = -1;
static const int *g_hook_sel;
static int g_pool_fb;
static size_t g_hook_n;
static int g_hook_wake_node = -1;
static int g_hook_wake_idx[1];
static int g_hook_slow_node = -1;
static int g_hook_net_node = -1;
static uint64_t g_hook_slow_ms;
static int g_f_hs = -1, g_f_ttfb = -1;
static int g_f_probe_t_seen;
static int g_f_ttfb_of[FN_N];
static int g_f_probe_rc_of[FN_N];
static int g_f_use_per_node;
static void (*g_f_probe_cb)(int idx);
static int g_f_probe6_calls;
static int f_probe(const void *node, int t, char *why, size_t n, int *hs, int *ttfb) {
    g_f_probe_t_seen = t;
    int idx = (int)((const struct fnode *)node - g_fn);
    g_probes[idx]++;
    if (idx == g_hook_slow_node) {
        g_hook_slow_node = -1;
        g_pl_clock_ms += g_hook_slow_ms;
    }
    if (idx == g_hook_node) {
        g_hook_node = -1;
        pool_select(g_hook_sel, g_hook_n);
    }
    if (idx == g_hook_wake_node) {
        g_hook_wake_node = -1;
        pool_wake(g_hook_wake_idx, 1);
    }
    if (idx == g_hook_net_node) {
        g_hook_net_node = -1;
        pool_net();
    }
    if (g_f_probe_cb) g_f_probe_cb(idx);
    *hs = g_f_hs;
    *ttfb = g_f_use_per_node ? g_f_ttfb_of[idx] : g_f_ttfb;
    if (g_f_use_per_node && g_f_probe_rc_of[idx] != 0) {
        snprintf(why, n, "test node failed");
        ck_set(CK_TARGET_NO_DATA, NULL);
        return -1;
    }
    if (((const struct fnode *)node)->alive) return 0;
    snprintf(why, n, "test node is silent");
    ck_set(CK_TARGET_NO_DATA, NULL);
    return -1;
}
static int f_lat_probe6(const void *node, int t, char *why, size_t n) {
    (void)node; (void)t; (void)why; (void)n;
    g_f_probe6_calls++;
    return 0;
}
enum { SV_PASS, SV_FAIL, SV_DEAD };
static int g_svc_v[FN_N][SVC_MAX];
static int g_svc_gets[FN_N][SVC_MAX];
static uint64_t g_svc_slow_ms;
static int f_svc(const void *node, const struct svc_url *u, int t, int *status, char *why, size_t n) {
    (void)t;
    int i = (int)((const struct fnode *)node - g_fn), k = svc_index(u->url);
    g_pl_clock_ms += g_svc_slow_ms;
    if (k < 0) return -1;
    g_svc_gets[i][k]++;
    int v = g_svc_v[i][k];
    *status = v == SV_PASS ? 200 : v == SV_FAIL ? 403 : 0;
    if (v != SV_PASS) snprintf(why, n, "test service fails");
    return v == SV_PASS ? 1 : v == SV_FAIL ? 0 : -1;
}
static const char *f_name(const void *node) { return ((const struct fnode *)node)->name; }
static const struct pool_proto f_proto = { .ops = &f_ops, .probe = f_probe, .svc = f_svc, .name = f_name };
static const struct pool_proto *g_pproto = &f_proto;

static int g_cand[FN_N] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23 };
static const void *f_at(int i) { return &g_fn[i]; }

/* A fresh pool: `active` slots, candidates 0..ncand-1, node 0 chosen at startup. */
static void pool_build(int active, int by, int ncand, int checked) {
    while (g_conns && g_live_n) conn_drop(&g_conns[g_live[0]]);
    free(g_pl.slot);
    memset(&g_pl.cf, 0, sizeof g_pl.cf);
    g_pl.sig[0] = '\0';
    g_pl.said_up = 0;
    g_pl.pub = 0;
    g_pl.why[0] = '\0';
    g_pl.any_v6 = 0;
    g_pl.sig6 = 0;
    struct pool_cfg pc = {
        .proto = g_pproto, .node = f_at, .sel = g_cand,
        .sel_n = (size_t)ncand, .first = 0, .checked = checked, .active = active, .by = by,
        .interval_s = 60, .silence_s = 20, .failback = g_pool_fb,
    };
    const struct dialer *d = pool_setup(&pc);
    g_spare_want = 0;
    stack_setup(d);
    if (g_conns) {
        memset(g_sess, 0, g_tables_len - TABLES_HEAD);
        conn_table_init();
    }
}
static void pool_new_ex(int active, int by, int ncand, int checked) {
    free(g_pl.cand);
    g_pl.cand = NULL;
    g_pl.cand_n = 0;
    g_pl.down_n = 0;
    g_pl.net_gen = 0;
    g_pl.net_late = 0;
    g_pl_clock_ms = 0;
    pool_build(active, by, ncand, checked);
}
static void pool_new_keep(int active, int by, int ncand) { pool_build(active, by, ncand, 1); }
static void pool_new(int active, int by, int ncand) { pool_new_ex(active, by, ncand, 1); }

static void all_alive(void) { for (int i = 0; i < 5; i++) g_fn[i].alive = 1; }

static const void *g_sender_of;
static int f_sender(const void *sess, union fk_addr *a, uint8_t *v6, uint16_t *port) {
    g_sender_of = sess;
    a->v4 = 0x01020304u;
    *v6 = 0;
    *port = 77;
    return 1;
}

static void t_pool_names_the_sender(void) {
    static struct dialer_ops ops;
    static struct pool_proto proto;
    ops = f_ops;
    ops.sender = f_sender;
    proto = f_proto;
    proto.ops = &ops;
    all_alive();
    pool_new(1, POOL_BY_CONNECTION, 1);
    check(g_dl->ops->sender == NULL, "a pool of dialers without a sender has none");
    g_pproto = &proto;
    pool_new(1, POOL_BY_CONNECTION, 1);
    struct conn *c = pm_open(51950, 0x0b0b0b0bu);
    union fk_addr a = { 0 };
    uint8_t v6 = 9;
    uint16_t port = 0;
    int rc = c && g_dl->ops->sender ? g_dl->ops->sender(SESS(c), &a, &v6, &port) : -1;
    check(rc == 1 && a.v4 == 0x01020304u && !v6 && port == 77 &&
          g_sender_of == CINNER((const struct pl_sess *)SESS(c)),
          "the pool asks the node's own dialer, with its own session, for the sender");
    g_pproto = &f_proto;
    pool_new(1, POOL_BY_CONNECTION, 1);
}

static void t_pool_setup(void) {
    check(pool_by_parse("connection") == POOL_BY_CONNECTION && pool_by_parse("site") == POOL_BY_SITE &&
          pool_by_parse("site-client") == POOL_BY_SITE_CLIENT &&
          pool_by_parse("site_client") == POOL_BY_SITE_CLIENT && pool_by_parse("node") == -1,
          "--by: connection, site, site-client (and site_client) parse; anything else is refused");
    check(!strcmp(pool_by_name(POOL_BY_SITE_CLIENT), "site-client") &&
          !strcmp(pool_by_name(POOL_BY_SITE), "site") &&
          !strcmp(pool_by_name(POOL_BY_CONNECTION), "connection"),
          "pool_by_name names each mode as --by takes it");
    all_alive();
    pool_new(4, POOL_BY_CONNECTION, 2);
    check(g_pl.n == 2, "more active nodes asked than candidates — one slot per candidate");
    pool_new(2, POOL_BY_CONNECTION, 3);
    uint64_t now = pl_now_ms();
    check(g_pl.slot[0].node == 0 && g_pl.slot[0].up && g_pl.slot[0].due > now + 50000 &&
          g_pl.slot[0].due <= now + 60000 && g_pl.slot[1].node == -1 && g_pl.slot[1].due <= now,
          "startup: slot 0 holds the probed node, next check in a period; the empty slot searches now");
    pool_new_ex(1, POOL_BY_CONNECTION, 3, 0);
    check(g_pl.slot[0].node == 0 && g_pl.slot[0].due <= pl_now_ms(),
          "a node not probed at startup (named) is checked at once");
}

/* The node of a connection stops being active: its connections are reset, the others stay. */
static void t_done_job_after_drain_wakes_at_once(void) {
    all_alive();
    pool_new(1, POOL_BY_CONNECTION, 1);
    struct loop L;
    if (loop_open(&L, &g_tun, 0) != 0) {
        check(0, "fixture: a loop");
        return;
    }
    struct flow_key k = pm_key(51900, 0x0b0b0b0bu);
    pm_send(51900, 0x0b0b0b0bu, 1000, 0, TCP_SYN, NULL, 0);
    struct conn *c = conn_find(&k);
    for (int i = 0; c && i < 3000 && !__atomic_load_n(&c->done, __ATOMIC_ACQUIRE); i++) {
        struct timespec ts = { 0, 1000000 };
        nanosleep(&ts, NULL);
    }
    int ready = c && c->pending && !c->mux && __atomic_load_n(&c->done, __ATOMIC_ACQUIRE);
    uint64_t v;
    ssize_t rd = read(L.efd, &v, sizeof v);
    (void)rd;
    pm_drain(NULL, NULL);
    uint64_t t0 = now_ns();
    loop_turn(&L, 1000);
    uint64_t ms = (now_ns() - t0) / 1000000ull;
    c = conn_find(&k);
    check(ready && ms < 300 && c && !c->pending,
          "a job done after its wakeup was drained is taken in the next turn, not after the wait");
    while (g_live_n) conn_drop(&g_conns[g_live[0]]);
    loop_close(&L);
}

static void t_pool_stale(void) {
    all_alive();
    pool_new(2, POOL_BY_CONNECTION, 4);
    pl_check(1);
    check(g_pl.slot[1].node == 1 && g_pl.slot[1].up, "an empty slot takes the first free candidate (1)");
    struct conn *a = NULL, *b = NULL;
    for (uint16_t p = 51000; p < 51100 && (!a || !b); p++) {
        struct conn *c = pm_open(p, 0x0b0b0b0bu);
        if (!c) break;                      /* broken: do not wait 3 s a hundred times */
        const struct pl_sess *ps = SESS(c);
        if (ps->slot == 0 && !a) a = c;
        else if (ps->slot == 1 && !b) b = c;
        else conn_reset(c, &g_tun);
    }
    pm_drain(NULL, NULL);
    check(a && b, "by connection: connections land on both active nodes");
    if (!a || !b) return;
    struct flow_key ka = a->key, kb = b->key;
    unsigned ep0 = __atomic_load_n(&g_nodes_epoch, __ATOMIC_ACQUIRE);
    g_fn[0].alive = 0;
    pl_check(0);
    check(g_pl.slot[0].up && g_pl.slot[0].node == 0 &&
              __atomic_load_n(&g_nodes_epoch, __ATOMIC_ACQUIRE) == ep0 &&
              g_pl.slot[0].due == g_pl.slot[0].checked_at + 3000,
          "one failed check — the node is still active (confirmed 3 s later)");
    g_fn[0].alive = 1;
    pl_check(0);
    check(g_pl.slot[0].up && g_pl.slot[0].due == g_pl.slot[0].checked_at + 60000,
          "the confirmation passes — the next check a period (60 s) later");
    g_fn[0].alive = 0;
    pl_check(0);
    check(g_pl.slot[0].up && g_pl.slot[0].node == 0,
          "  a failure after it is the first again, not the second in a row");
    memset(g_probes, 0, sizeof g_probes);
    pl_check(0);
    check(g_pl.slot[0].up && g_pl.slot[0].node == 2,
          "two failed checks in a row — replaced by the next free candidate (1 is taken, 2 is used)");
    check(g_probes[0] == 1 && g_probes[1] == 0 && g_probes[2] == 1,
          "  the search probes free candidates only: not the failed node again, not a taken one");
    /* Death and replacement both tell it; each one alone is checked in t_pool_refill. */
    check(__atomic_load_n(&g_nodes_epoch, __ATOMIC_ACQUIRE) != ep0,
          "a dead node replaced — the stack is told the node set changed");
    pm_sweep();
    unsigned fl;
    pm_drain(&fl, NULL);
    check(!conn_find(&ka) && (fl & TCP_RST), "a connection of the dead node — RST to the client, no restart");
    check(conn_find(&kb) != NULL, "a connection of a live node — left alone");
    struct conn *cb = conn_find(&kb);
    if (cb) conn_reset(cb, &g_tun);
    pm_drain(NULL, NULL);
}

static void t_pool_pick(void) {
    all_alive();
    pool_new(3, POOL_BY_SITE, 5);
    pl_check(1);
    pl_check(2);
    check(g_pl.slot[1].node == 1 && g_pl.slot[2].node == 2, "three slots — nodes 0, 1, 2 in candidate order");
    int at[200], per[3] = { 0, 0, 0 }, same = 1;
    struct flow_key k = pm_key(1, 0);
    for (int i = 0; i < 200; i++) {
        k.dst.v4 = htonl(0x5db80000u + (uint32_t)i * 7919u);
        k.sport = (uint16_t)(1000 + i);
        at[i] = pl_pick(&k);
        k.sport = (uint16_t)(2000 + i);
        k.src.v4 = htonl(0x0a000099u);
        if (pl_pick(&k) != at[i]) same = 0;
        k.src.v4 = CLI_IP;
        per[at[i]]++;
    }
    check(same, "by site: a site stays on one node whatever the port and the client");
    check(per[0] > 30 && per[1] > 30 && per[2] > 30, "by site: sites spread over all three nodes");
    g_pl.slot[1].up = 0;
    int kept = 1, moved = 1;
    for (int i = 0; i < 200; i++) {
        k.dst.v4 = htonl(0x5db80000u + (uint32_t)i * 7919u);
        int now = pl_pick(&k);
        if (at[i] != 1 && now != at[i]) kept = 0;
        if (at[i] == 1 && now == 1) moved = 0;
    }
    check(kept, "a node goes down — the sites of live nodes stay where they are");
    check(moved, "a node goes down — its sites move to live nodes");
    g_pl.slot[1].up = 1;

    pool_new(3, POOL_BY_SITE_CLIENT, 5);
    pl_check(1);
    pl_check(2);
    k.dst.v4 = htonl(0x5db80001u);
    int seen[3] = { 0, 0, 0 }, stable = 1;
    for (uint32_t c = 0; c < 60; c++) {
        k.src.v4 = htonl(0x0a000002u + c);
        int s1 = pl_pick(&k);
        k.sport = (uint16_t)(k.sport + 1);
        if (pl_pick(&k) != s1) stable = 0;
        seen[s1] = 1;
    }
    check(seen[0] + seen[1] + seen[2] >= 2, "by site-client: one site, different clients — different nodes");
    check(stable, "by site-client: one client and site stay on one node whatever the port");

    pool_new(3, POOL_BY_CONNECTION, 5);
    pl_check(1);
    pl_check(2);
    int cnt[3] = { 0, 0, 0 };
    for (int i = 0; i < 3000; i++) cnt[pl_pick(&k)]++;
    check(cnt[0] > 800 && cnt[1] > 800 && cnt[2] > 800, "by connection: new connections spread evenly");
    for (int i = 0; i < 3; i++) g_pl.slot[i].up = 0;
    check(pl_pick(&k) == 0, "no live node — a slot that has one, so the connection fails fast");
    for (int i = 0; i < 3; i++) g_pl.slot[i].node = -1;
    check(pl_pick(&k) == -1, "no slot has a node — none");
}

/* Catches: a connection bound to a slot the pool marked dead dialled anyway, so each SYN waits out the connect timeout. */
static void t_pool_dead_slot_refuses(void) {
    all_alive();
    pool_new(1, POOL_BY_CONNECTION, 1);
    _Alignas(max_align_t) unsigned char buf[PL_HDR + sizeof(struct fsess)];
    memset(buf, 0, sizeof buf);
    struct pl_sess *s = (struct pl_sess *)buf;
    ((struct fsess *)INNER(s))->fd = -1;
    pthread_mutex_lock(&g_pl.mu);
    pl_bind(s, 0);
    pthread_mutex_unlock(&g_pl.mu);
    g_pl.slot[0].up = 0;
    check(pl_connect(NULL, s, 1) == TR_ENONODE, "a slot the pool marked dead: refused without dialling");
    g_pl.slot[0].up = 1;
    int rc = pl_connect(NULL, s, 1);
    check(rc == 0, "the same slot live again: dialled");
    if (rc == 0) close(((struct fsess *)INNER(s))->fd);
}

static const void *g_upw_ctx;
static const void *g_upw_sess;
static size_t f_up_write(const void *ctx, void *sess) {
    g_upw_ctx = ctx;
    g_upw_sess = sess;
    return 4321;
}

static int f_pair_ready(const void *ctx, const void *sess, const unsigned char *data, size_t n) {
    return ctx == g_upw_ctx && sess == g_upw_sess && n == 1 && data[0] == 42;
}

static void t_pool_up_write(void) {
    /* catches: the pool handing the inner dialer its own session, or no piece size at all */
    all_alive();
    pool_new(1, POOL_BY_CONNECTION, 1);
    check(g_pl_ops.up_write == NULL, "pool: no piece size when the inner dialer has none");
    static struct dialer_ops up_ops;
    static struct pool_proto up_proto;
    up_ops = f_ops;
    up_ops.pair_ready = f_pair_ready;
    up_ops.up_write = f_up_write;
    up_ops.fd_up = f_fd_up;
    up_proto = f_proto;
    up_proto.ops = &up_ops;
    g_pproto = &up_proto;
    pool_new(1, POOL_BY_CONNECTION, 1);
    _Alignas(max_align_t) unsigned char buf[PL_HDR + sizeof(struct fsess)];
    memset(buf, 0, sizeof buf);
    struct pl_sess *s = (struct pl_sess *)buf;
    pthread_mutex_lock(&g_pl.mu);
    pl_bind(s, 0);
    pthread_mutex_unlock(&g_pl.mu);
    g_upw_ctx = g_upw_sess = NULL;
    size_t w = g_pl_ops.up_write ? g_pl_ops.up_write(&g_pl, s) : 0;
    check(w == 4321 && s->node && g_upw_ctx == s->node && g_upw_sess == INNER(s),
          "pool: the piece size is the inner dialer's, asked for the inner session");
    g_up_fd = 91;
    check(g_pl_ops.fd_up && g_pl_ops.fd_up(s) == 91 && g_fdup_sess == INNER(s),
          "pool: the POST link is the inner dialer's");
    g_up_fd = -1;
    unsigned char data = 42;
    check(g_pl_ops.pair_ready && g_pl_ops.pair_ready(&g_pl, s, &data, 1),
          "pair: pool forwards inner session and payload");
    s->udp = 1;
    check(g_pl_ops.pair_ready && !g_pl_ops.pair_ready(&g_pl, s, &data, 1),
          "pair: pool excludes UDP");
    g_pproto = &f_proto;
    pool_new(1, POOL_BY_CONNECTION, 1);
}

/* Catches: a full connector queue blamed on the CPU while the handshakes wait for a silent node, or the other way round. */
static void t_connq_full_cause(void) {
    char b[96];
    check(strstr(connq_full_cause(0, b, sizeof b), "the CPU cannot keep up") != NULL, "no handshake running: the CPU");
    check(strstr(connq_full_cause(2999, b, sizeof b), "the CPU cannot keep up") != NULL, "a handshake under 3 s: the CPU");
    check(strcmp(connq_full_cause(3000, b, sizeof b), "the node does not answer (a handshake waits 3 s)") == 0,
          "a handshake at 3 s: the node, with its age");
    check(strcmp(connq_full_cause(7999, b, sizeof b), "the node does not answer (a handshake waits 7 s)") == 0,
          "the age in whole seconds");
    memset(g_conn_busy_ms, 0, sizeof g_conn_busy_ms);
    check(connq_busy_ms() == 0, "no connector busy: no age");
    g_conn_busy_ms[1] = mono_ms() - 1000;
    g_conn_busy_ms[3] = mono_ms() - 5000;
    uint32_t got = connq_busy_ms();
    check(got >= 5000 && got < 6000, "the oldest running handshake counts, not the first or the newest");
    memset(g_conn_busy_ms, 0, sizeof g_conn_busy_ms);
}

static void t_pool_refill(void) {
    all_alive();
    g_fn[1].alive = 0;
    pool_new(3, POOL_BY_CONNECTION, 5);
    pl_check(1);
    pl_check(2);
    check(g_pl.slot[1].node == 2 && g_pl.slot[2].node == 3,
          "empty slots fill in candidate order, a silent candidate skipped");
    /* Connections, as the pool's session header: on slot 0's node, and (bound below) on it once
     * dead, where pl_pick sends new ones when no slot is live. */
    struct pl_sess on_live, on_dead;
    pthread_mutex_lock(&g_pl.mu);
    pl_bind(&on_live, 0);
    pthread_mutex_unlock(&g_pl.mu);
    for (int i = 0; i < 5; i++) g_fn[i].alive = 0;
    unsigned ep = __atomic_load_n(&g_nodes_epoch, __ATOMIC_ACQUIRE);
    pl_check(0);
    uint64_t t0 = pl_now_ms();
    pl_check(0);
    uint64_t t1 = pl_now_ms();
    check(!g_pl.slot[0].up && g_pl.slot[0].node == 0 && g_pl.slot[0].due >= t0 + 300000 &&
              g_pl.slot[0].due <= t1 + 300000 && g_pl.slot[0].retry == 30,
          "no replacement answers while other slots live — the slot waits 5 min for the next round, the pause doubles");
    check(__atomic_load_n(&g_nodes_epoch, __ATOMIC_ACQUIRE) != ep,
          "a dead node without a replacement still tells the stack the node set changed");
    check(pl_stale(&g_pl, &on_live),
          "  and its connections are stale at once, not on a replacement");
    pthread_mutex_lock(&g_pl.mu);
    pl_bind(&on_dead, 0);
    pthread_mutex_unlock(&g_pl.mu);
    check(g_pl.said_up == 1, "other slots are alive — the pool is still up");
    for (int s = 1; s < 3; s++) { pl_check(s); pl_check(s); }
    check(g_pl.said_up == 0, "no live slot left — the pool says so");
    g_fn[3].alive = 1;
    pl_check(0);
    check(!g_pl.slot[0].up, "a round: the node a dead slot waits for is not given to another slot");
    pl_check(2);
    check(g_pl.slot[2].up && g_pl.slot[2].node == 3 && g_pl.said_up == 1 && g_pl.cand_n > 3 &&
              g_pl.cand[3].fails == 0,
          "a round: the slot's own node answers again — the slot lives on it, the pool is up again");
    g_fn[4].alive = 1;
    ep = __atomic_load_n(&g_nodes_epoch, __ATOMIC_ACQUIRE);
    g_pl_clock_ms = pl_now_ms() + 600000;
    pl_check(0);
    check(g_pl.slot[0].up && g_pl.slot[0].node == 4 &&
              __atomic_load_n(&g_nodes_epoch, __ATOMIC_ACQUIRE) != ep,
          "a round: a free candidate answers — the slot takes it, the stack is told");
    check(pl_stale(&g_pl, &on_dead), "  connections bound to the slot's dead node are stale then");
    g_pl_clock_ms = 0;
    int dup = 0;
    for (int i = 0; i < 3; i++)
        for (int j = i + 1; j < 3; j++)
            if (g_pl.slot[i].up && g_pl.slot[j].up && g_pl.slot[i].node == g_pl.slot[j].node) dup = 1;
    check(!dup, "two live slots never share a node");
}

static void t_pool_spares(void) {
    all_alive();
    pool_new(2, POOL_BY_SITE, 3);
    pl_check(1);
    static unsigned char dst[PL_HDR + sizeof(struct fsess)], src[PL_HDR + sizeof(struct fsess)];
    struct pl_sess *d = (struct pl_sess *)dst, *s = (struct pl_sess *)src;
    pl_clear(dst);
    pl_clear(src);
    struct flow_key k = pm_key(1, htonl(0x5db80001u));
    pl_flow_open(&g_pl, dst, &k, 0, 0);
    pthread_mutex_lock(&g_pl.mu);
    pl_bind(s, 1 - d->slot);
    pthread_mutex_unlock(&g_pl.mu);
    check(pl_match(&g_pl, dst, src) == 0, "by site: a spare to another node does not suit the site's connection");
    pthread_mutex_lock(&g_pl.mu);
    pl_bind(s, d->slot);
    pthread_mutex_unlock(&g_pl.mu);
    check(pl_match(&g_pl, dst, src) == 1, "by site: a spare to its own node suits");
    g_pl.slot[d->slot].gen++;
    check(pl_match(&g_pl, dst, src) == -1, "a spare to a node no longer active — dropped");

    pool_new(2, POOL_BY_CONNECTION, 3);
    pl_check(1);
    pl_clear(dst);
    pl_clear(src);
    pl_flow_open(&g_pl, dst, &k, 0, 0);
    pthread_mutex_lock(&g_pl.mu);
    pl_bind(s, 1 - d->slot);
    pthread_mutex_unlock(&g_pl.mu);
    const void *want = s->node;
    int want_slot = s->slot;
    unsigned want_gen = s->gen;
    check(pl_match(&g_pl, dst, src) == 1, "by connection: a spare to any live node suits");
    ((struct fsess *)INNER(src))->fd = -1;
    pl_take(dst, src);
    const struct fsess *fd = INNER(dst);
    /* The slot and generation move too: they decide when the connection is stale. */
    check(d->node == want && d->slot == want_slot && d->gen == want_gen && fd->node == want &&
              fd->flow_opens == 2,
          "a spare to another node — the connection moves to it, its flow set up again for that node");

    /* Spares go to the live slots in turn. */
    int slots[2] = { -1, -1 };
    for (int i = 0; i < 2; i++) {
        pl_clear(src);
        if (pl_connect(&g_pl, src, 1) == 0) slots[i] = s->slot;
        pl_close(src);
    }
    check(slots[0] >= 0 && slots[1] >= 0 && slots[0] != slots[1], "spares are opened to the live nodes in turn");
    g_pl.slot[0].up = g_pl.slot[1].up = 0;
    pl_clear(src);
    check(pl_connect(&g_pl, src, 1) == TR_ENONODE && s->slot == -1, "no live node — no spare is opened");
    g_pl.slot[0].up = g_pl.slot[1].up = 1;

    /* A streak of failed connects brings the check forward. */
    g_pl.slot[0].kick = 0;
    pl_clear(dst);
    pthread_mutex_lock(&g_pl.mu);
    pl_bind(d, 0);
    pthread_mutex_unlock(&g_pl.mu);
    pl_seen_at(d, -1, pl_now_ms());
    pl_seen_at(d, -1, pl_now_ms());
    check(!g_pl.slot[0].kick, "two failed connects — no early check yet");
    pl_seen_at(d, 0, pl_now_ms());
    pl_seen_at(d, -1, pl_now_ms());
    pl_seen_at(d, -1, pl_now_ms());
    check(!g_pl.slot[0].kick, "a successful connect breaks the streak");
    pl_seen_at(d, -1, pl_now_ms());
    check(g_pl.slot[0].kick == 1, "three failed connects in a row — check the node now");
    g_pl.slot[0].kick = 0;
    pl_seen_at(d, 0, pl_now_ms());
    struct pl_sess former = *d;                 /* a connection to the slot's previous node */
    former.gen--;
    for (int i = 0; i < 3; i++) pl_seen_at(&former, -1, pl_now_ms());
    check(!g_pl.slot[0].kick,
          "failed connects to the slot's previous node do not count against it");
    g_pl.slot[0].checked_at = pl_now_ms();
    pl_lost(&g_pl, d);
    check(!g_pl.slot[0].kick, "a cut right after a check does not call another (cuts come in bursts)");

    /* After a stall the node is dead on the first failed check. */
    all_alive();
    pool_new(2, POOL_BY_CONNECTION, 3);
    pl_check(1);
    g_pl.slot[0].checked_at = 0;
    pthread_mutex_lock(&g_pl.mu);
    pl_bind(d, 0);
    pthread_mutex_unlock(&g_pl.mu);
    pl_lost(&g_pl, d);
    check(g_pl.slot[0].kick == 1 && g_pl.slot[0].lost == 1, "a cut connection — check its node now");
    g_fn[0].alive = 0;
    pl_check(0);
    check(g_pl.slot[0].up && g_pl.slot[0].node == 2,
          "a stall and one failed check — replaced without the 3 s confirmation");
    g_fn[0].alive = 1;

    /* A stall whose check passes is forgotten: a later failure waits for its confirmation. */
    pool_new(2, POOL_BY_CONNECTION, 3);
    pl_check(1);
    g_pl.slot[0].checked_at = 0;
    pthread_mutex_lock(&g_pl.mu);
    pl_bind(d, 0);
    pthread_mutex_unlock(&g_pl.mu);
    pl_lost(&g_pl, d);
    pl_check(0);
    g_fn[0].alive = 0;
    pl_check(0);
    check(g_pl.slot[0].up && g_pl.slot[0].node == 0,
          "a stall whose check passed — the next failure is confirmed again");
    g_fn[0].alive = 1;
}

static void t_pool_kick_once(void) {
    all_alive();
    pool_new(1, POOL_BY_CONNECTION, 1);
    static unsigned char dst[PL_HDR + sizeof(struct fsess)];
    struct pl_sess *d = (struct pl_sess *)dst;
    pl_clear(dst);
    pthread_mutex_lock(&g_pl.mu);
    pl_bind(d, 0);
    pthread_mutex_unlock(&g_pl.mu);
    for (int i = 0; i < 3; i++) pl_seen_at(d, -1, pl_now_ms());
    check(g_pl.slot[0].kick == 1, "kick once: three failed connects ask for a check");
    g_pl.slot[0].kick = 0;
    pl_seen_at(d, -1, pl_now_ms());
    check(!g_pl.slot[0].kick, "kick once: the next failure after a taken kick does not ask again");
    pl_seen_at(d, -1, pl_now_ms());
    check(!g_pl.slot[0].kick, "kick once: two new failures do not ask yet");
    pl_seen_at(d, -1, pl_now_ms());
    check(g_pl.slot[0].kick == 1, "kick once: three new failures ask again");
}

static void t_pool_retry_cap(void) {
    for (int i = 0; i < 5; i++) g_fn[i].alive = 0;
    pool_new(1, POOL_BY_CONNECTION, 2);
    pl_check(0);
    pl_check(0);
    for (int k = 0; k < 8; k++) pl_check(0);
    uint64_t t0 = pl_now_ms();
    pl_check(0);
    uint64_t t1 = pl_now_ms();
    check(!g_pl.slot[0].up && g_pl.slot[0].retry == 30 && g_pl.slot[0].due >= t0 + 30000 &&
              g_pl.slot[0].due <= t1 + 30000,
          "retry cap: after many empty rounds a dead slot searches again every 30 s");
    g_fn[1].alive = 1;
    pl_check(0);
    check(g_pl.slot[0].up && g_pl.slot[0].node == 1 && g_pl.slot[0].retry == 15,
          "retry cap: a node found again, the round pause starts at 15 s");
    all_alive();
}

static void publish(void *arg) { (void)arg; pl_publish(); }
static void check_slot0(void *arg) { (void)arg; pl_check(0); pl_check(0); }

static void t_pool_log(void) {
    all_alive();
    pool_new(3, POOL_BY_SITE, 5);
    pl_check(1);
    pl_check(2);
    g_pl.sig[0] = '\0';
    check(stderr_has(publish, NULL, "active: n0 (#0), n1 (#1), n2 (#2)"),
          "the log names the active nodes with their numbers");
    check(!stderr_has(publish, NULL, "active:"), "the same active set is not logged again");
    g_fn[0].alive = 0;
    check(stderr_has(check_slot0, NULL, "node n0 does not answer — n3 takes its place"),
          "a replacement is logged with both names");
    for (int i = 0; i < 5; i++) g_fn[i].alive = 0;
    pool_new(1, POOL_BY_CONNECTION, 1);
    pl_publish();
    check(stderr_has(check_slot0, NULL, "no active node answers (test node is silent)"),
          "the last node dies — the log says no node answers, with the reason");
    g_fn[0].alive = 1;
    check(stderr_has(check_slot0, NULL, "node n0 answers again"), "it comes back — the log says so");
    all_alive();
}


static int stdout_has(void (*f)(void *), void *arg, const char *needle) {
    int p[2];
    if (pipe(p) != 0) return 0;
    int save = dup(1);
    dup2(p[1], 1);
    ctl_init(1);
    f(arg);
    ctl_init(0);
    dup2(save, 1);
    close(save);
    close(p[1]);
    char buf[4096];
    ssize_t r = read(p[0], buf, sizeof buf - 1);
    close(p[0]);
    buf[r > 0 ? r : 0] = 0;
    return strstr(buf, needle) != NULL;
}

static void ev_cap(void (*f)(void *), void *arg, char *buf, size_t cap) {
    int p[2];
    buf[0] = 0;
    if (pipe(p) != 0) return;
    int save = dup(1);
    dup2(p[1], 1);
    ctl_init(1);
    f(arg);
    ctl_init(0);
    dup2(save, 1);
    close(save);
    close(p[1]);
    ssize_t r = read(p[0], buf, cap - 1);
    close(p[0]);
    buf[r > 0 ? r : 0] = 0;
}

static int count_in(const char *hay, const char *needle) {
    int n = 0;
    for (const char *q = hay; (q = strstr(q, needle)) != NULL; q += strlen(needle)) n++;
    return n;
}

static void ev_check_slot(void *arg) { pl_check(*(const int *)arg); }
static void ev_fb_probe(void *arg) { pl_fb_probe(*(const int *)arg); }
static void ev_fb_move(void *arg) { pl_fb_move(*(const int *)arg); }

static struct pl_sess *g_up_sess;
static void unproven_streak(void *arg) {
    (void)arg;
    for (int i = 0; i < 3; i++) pl_seen_at(g_up_sess, -1, pl_now_ms());
    pl_check(0);
}

static void t_pool_unproven(void) {
    all_alive();
    g_fn[1].alive = 0;
    pool_new(1, POOL_BY_CONNECTION, 2);
    static unsigned char dst[PL_HDR + sizeof(struct fsess)];
    struct pl_sess *d = (struct pl_sess *)dst;
    g_up_sess = d;
    pl_clear(dst);
    pthread_mutex_lock(&g_pl.mu);
    pl_bind(d, 0);
    pthread_mutex_unlock(&g_pl.mu);
    pl_check(0);
    pl_check(0);
    check(g_pl.slot[0].up, "unproven: scheduled checks that pass never count against the node");
    for (int i = 0; i < 2; i++) {
        g_pl.slot[0].checked_at = 0;
        pl_lost(&g_pl, d);
        pl_check(0);
    }
    check(g_pl.slot[0].up, "unproven: checks a cut connection asked for and that pass never count");
    unproven_streak(NULL);
    check(g_pl.slot[0].up, "unproven: a check passing after the first streak keeps the node");
    pl_seen_at(d, 0, pl_now_ms());
    unproven_streak(NULL);
    check(g_pl.slot[0].up, "unproven: a successful connect between streaks starts the count again");
    char upev[4096];
    ev_cap(unproven_streak, NULL, upev, sizeof upev);
    check(strstr(upev, "{\"type\":\"node_down\",\"node\":\"n0\",\"index\":0,\"why\":\"the check passes but "
                       "connections do not open (6 failed connects in a row)\",\"code\":\"unproven\",\"arg\":\"6\"}") !=
              NULL,
          "unproven: a second streak whose check passes drops the node with that reason");
    const char *upok = strstr(upev, "{\"type\":\"check\",\"node\":\"n0\",\"index\":0,\"ok\":true,");
    const char *upfail = strstr(upev, "{\"type\":\"check\",\"node\":\"n0\",\"index\":0,\"ok\":false,\"handshake_ms\":-1,"
                                      "\"first_byte_ms\":-1,\"why\":\"the check passes but connections do not open (6 "
                                      "failed connects in a row)\",\"code\":\"unproven\",\"arg\":\"6\"}\n");
    check(upok && upfail && upok < upfail,
          "unproven: the drop follows the passing check as a failed check with code unproven and the count");
    check(!g_pl.slot[0].up && g_pl.said_up == 0, "unproven: the slot is dead and the pool says so");
    uint64_t retry = g_pl.slot[0].retry;
    pl_check(0);
    check(g_pl.slot[0].up && g_pl.slot[0].node == 0, "unproven: a round finds the node answering again");
    pthread_mutex_lock(&g_pl.mu);
    pl_bind(d, 0);
    pthread_mutex_unlock(&g_pl.mu);
    for (int i = 0; i < 3; i++) pl_seen_at(d, -1, pl_now_ms());
    uint64_t t0 = pl_now_ms();
    pl_check(0);
    check(!g_pl.slot[0].up && g_pl.slot[0].due >= t0 + retry * 1000,
          "unproven: revived without a connect, the first streak drops it and the round pause holds");
    pthread_mutex_lock(&g_pl.mu);
    pl_bind(d, 0);
    pthread_mutex_unlock(&g_pl.mu);
    pl_check(0);
    pl_seen_at(d, 0, pl_now_ms());
    unproven_streak(NULL);
    check(g_pl.slot[0].up, "unproven: a successful connect after reviving clears the verdict");
    g_fn[1].alive = 1;

    pool_new(1, POOL_BY_CONNECTION, 2);
    pthread_mutex_lock(&g_pl.mu);
    pl_bind(d, 0);
    pthread_mutex_unlock(&g_pl.mu);
    unproven_streak(NULL);
    unproven_streak(NULL);
    check(g_pl.slot[0].up && g_pl.slot[0].node == 1, "unproven: a dropped node is replaced by a free candidate");
    pthread_mutex_lock(&g_pl.mu);
    pl_bind(d, 0);
    pthread_mutex_unlock(&g_pl.mu);
    unproven_streak(NULL);
    check(g_pl.slot[0].up && g_pl.slot[0].node == 1,
          "unproven: the replacement starts its own count, one streak does not drop it");
}

static void t_pool_unproven_alone(void) {
    all_alive();
    pool_new(1, POOL_BY_CONNECTION, 1);
    static unsigned char dst[PL_HDR + sizeof(struct fsess)];
    struct pl_sess *d = (struct pl_sess *)dst;
    g_up_sess = d;
    pl_clear(dst);
    pthread_mutex_lock(&g_pl.mu);
    pl_bind(d, 0);
    pthread_mutex_unlock(&g_pl.mu);
    unproven_streak(NULL);
    unsigned gen = g_pl.slot[0].gen;
    unproven_streak(NULL);
    check(g_pl.slot[0].up && g_pl.slot[0].node == 0,
          "unproven alone: with no free candidate the only node limps on");
    check(g_pl.slot[0].gen == gen, "unproven alone: its connections are not reset");
    pool_new(2, POOL_BY_CONNECTION, 2);
    pl_check(1);
    pl_clear(dst);
    pthread_mutex_lock(&g_pl.mu);
    pl_bind(d, 0);
    pthread_mutex_unlock(&g_pl.mu);
    unproven_streak(NULL);
    unproven_streak(NULL);
    check(g_pl.slot[0].up && g_pl.slot[0].node == 0 && g_pl.slot[1].up,
          "unproven alone: every candidate in a slot, the node limps on");
}

static void t_pool_streak_after_check(void) {
    all_alive();
    pool_new(1, POOL_BY_CONNECTION, 2);
    static unsigned char dst[PL_HDR + sizeof(struct fsess)];
    struct pl_sess *d = (struct pl_sess *)dst;
    g_up_sess = d;
    pl_clear(dst);
    pthread_mutex_lock(&g_pl.mu);
    pl_bind(d, 0);
    pthread_mutex_unlock(&g_pl.mu);
    uint64_t before = pl_now_ms() - 1000;
    unproven_streak(NULL);
    check(g_pl.slot[0].up && g_pl.slot[0].node == 0, "restart burst: the first streak's check passes");
    for (int i = 0; i < 3; i++) pl_seen_at(d, -1, before);
    check(!g_pl.slot[0].kick && g_pl.slot[0].streak == 0,
          "restart burst: failures of connects started before the check do not count");
    pl_check(0);
    check(g_pl.slot[0].up && g_pl.slot[0].node == 0, "restart burst: the node is not dropped for them");
    pl_seen_at(d, -1, g_pl.slot[0].checked_at);
    check(g_pl.slot[0].streak == 1, "restart burst: a connect started at the check counts");
    pl_seen_at(d, 0, before);
    check(g_pl.slot[0].streak == 0 && g_pl.slot[0].unproven == 0,
          "restart burst: a success counts whenever it started");
}

static const int g_sel_13[] = { 1, 3 };
static const int g_sel_012[] = { 0, 1, 2 };
static const int g_sel_02[] = { 0, 2 };
static const int g_sel_12[] = { 1, 2 };
static const int g_sel_3[] = { 3 };
static const int g_sel_134[] = { 1, 3, 4 };

static void t_pool_swap(void) {
    all_alive();
    pool_new(2, POOL_BY_CONNECTION, 3);
    pl_check(1);
    struct conn *a = NULL;
    for (uint16_t p = 52000; p < 52100 && !a; p++) {
        struct conn *c = pm_open(p, 0x0b0b0b0cu);
        if (!c) break;
        if (((const struct pl_sess *)SESS(c))->slot == 0) a = c;
        else conn_reset(c, &g_tun);
    }
    pm_drain(NULL, NULL);
    check(a != NULL, "swap fixture: a connection on node 0");
    if (!a) return;
    struct flow_key ka = a->key;
    static unsigned char spare[PL_HDR + sizeof(struct fsess)];
    struct pl_sess *sp = (struct pl_sess *)spare;
    pl_clear(spare);
    pthread_mutex_lock(&g_pl.mu);
    pl_bind(sp, 0);
    pthread_mutex_unlock(&g_pl.mu);
    static unsigned char dst[PL_HDR + sizeof(struct fsess)];
    pl_clear(dst);
    unsigned gen1 = g_pl.slot[1].gen;
    unsigned ep = __atomic_load_n(&g_nodes_epoch, __ATOMIC_ACQUIRE);
    pool_select(g_sel_13, 2);
    /* catches: a swap resetting a node that stays in the list */
    check(g_pl.slot[1].node == 1 && g_pl.slot[1].up && g_pl.slot[1].gen == gen1,
          "swap: a node kept in the list keeps its slot and generation");
    /* catches: a removed node still taking new connections */
    check(g_pl.slot[0].node == -1 && __atomic_load_n(&g_nodes_epoch, __ATOMIC_ACQUIRE) != ep &&
              g_pl.slot[0].due <= pl_now_ms(),
          "swap: a removed node leaves its slot, the slot searches at once");
    /* catches: a spare to a removed node handed to a new connection */
    check(pl_match(&g_pl, dst, spare) == -1, "swap: a spare to a removed node is dropped");
    pl_check(0);
    /* catches: an added node never used */
    check(g_pl.slot[0].node == 3 && g_pl.slot[0].up, "swap: the slot refills from the new list (3)");
    pm_sweep();
    struct conn *c = conn_find(&ka);
    /* catches: a drained node's connections reset like a dead node's */
    check(c != NULL, "swap: a connection of a removed node is not reset");
    if (!c) return;
    const struct pl_sess *ps = SESS(c);
    /* catches: a drained session left bound to the slot's new node */
    check(ps->slot == -1 && ps->node == &g_fn[0], "swap: it keeps its node and leaves the slot");
    struct pl_sess on3;
    pthread_mutex_lock(&g_pl.mu);
    pl_bind(&on3, 0);
    pthread_mutex_unlock(&g_pl.mu);
    g_fn[3].alive = 0;
    pl_check(0);
    pl_check(0);
    /* catches: every generation change treated as a drain */
    check(pl_stale(&g_pl, &on3), "swap: a node of the new list that dies still resets its connections");
    g_fn[3].alive = 1;
    conn_reset(c, &g_tun);
    pm_drain(NULL, NULL);
}

static void t_pool_swap_grow(void) {
    all_alive();
    pool_new(3, POOL_BY_CONNECTION, 1);
    check(g_pl.n == 1, "grow fixture: one candidate, one slot");
    pool_select(g_sel_012, 3);
    pl_check(1);
    pl_check(2);
    /* catches: slots fixed at startup by the first list's length */
    check(g_pl.n == 3 && g_pl.slot[1].node == 1 && g_pl.slot[2].node == 2,
          "swap: a longer list fills the active slots it lacked");

    pool_new(2, POOL_BY_CONNECTION, 2);
    g_fn[1].alive = 0;
    pl_check(1);
    check(g_pl.slot[1].node == -1 && g_pl.slot[1].due > pl_now_ms() + 10000,
          "backoff fixture: the empty slot waits for its next round");
    g_fn[1].alive = 1;
    pool_select(g_sel_012, 3);
    /* catches: a waiting empty slot ignoring the new list until its pause ends */
    check(g_pl.slot[1].due <= pl_now_ms() && g_pl.slot[1].retry == 15,
          "swap: an empty slot searches the new list at once");
}

static void check0(void *arg) { (void)arg; pl_check(0); }

static void t_pool_swap_races(void) {
    all_alive();
    pool_new(2, POOL_BY_CONNECTION, 3);
    g_hook_node = 1;
    g_hook_sel = g_sel_02;
    g_hook_n = 2;
    pl_check(1);
    /* catches: refill taking a candidate removed while it was probed */
    check(g_pl.slot[1].node == 2, "swap during a probe: the removed candidate is not taken");

    pool_new(2, POOL_BY_CONNECTION, 2);
    g_fn[1].alive = 0;
    g_hook_node = 1;
    g_hook_sel = g_sel_012;
    g_hook_n = 3;
    pl_check(1);
    /* catches: a round over the old list putting off the new one */
    check(g_pl.slot[1].node == -1 && g_pl.slot[1].due <= pl_now_ms(),
          "swap during a failed round: the slot searches the new list at once");
    all_alive();

    pool_new(1, POOL_BY_CONNECTION, 3);
    pl_check(0);
    g_fn[0].alive = 0;
    g_fn[1].alive = 0;
    pl_check(0);
    memset(g_probes, 0, sizeof g_probes);
    g_hook_node = 1;
    g_hook_sel = g_sel_12;
    g_hook_n = 2;
    pl_check(0);
    /* catches: a round going on over a slot drained under it */
    check(g_probes[1] == 1 && g_probes[2] == 0, "swap during a round: the round stops at once");
    all_alive();

    pool_new(1, POOL_BY_CONNECTION, 3);
    g_pl.slot[0].lost = 1;
    g_fn[0].alive = 0;
    g_hook_node = 0;
    g_hook_sel = g_sel_12;
    g_hook_n = 2;
    /* catches: a check finishing on a slot drained under it */
    check(!stderr_has(check0, NULL, "node n0 does not answer"),
          "swap during a check: the removed node is not declared dead");
    all_alive();

    pool_new(2, POOL_BY_CONNECTION, 3);
    pl_check(1);
    g_fn[0].alive = 0;
    g_fn[2].alive = 0;
    pl_check(0);
    pl_check(0);
    check(!g_pl.slot[0].up && g_pl.slot[0].node == 0, "revive fixture: slot 0 waits for its dead node");
    g_fn[0].alive = 1;
    g_hook_node = 0;
    g_hook_sel = g_sel_12;
    g_hook_n = 2;
    pl_check(0);
    /* catches: a dead slot revived on its own node after the node was removed */
    check(g_pl.slot[0].node == -1 && !g_pl.slot[0].up, "swap during a revive: the removed node does not come back");
    g_hook_node = -1;
    all_alive();
}

static void t_pool_swap_events(void) {
    all_alive();
    pool_new(2, POOL_BY_CONNECTION, 3);
    pl_check(1);
    pool_select(g_sel_13, 2);
    pl_check(0);
    g_pl.sig[0] = '\0';
    /* catches: events without the node's index in the store */
    check(stdout_has(publish, NULL, "{\"type\":\"active\",\"nodes\":[\"n3\",\"n1\"],\"index\":[3,1],\"v6\":[false,false]}"),
          "the active event carries each node's index");
    g_fn[3].alive = 0;
    g_pl.slot[0].lost = 1;
    check(stdout_has(check0, NULL, "{\"type\":\"node_down\",\"node\":\"n3\",\"index\":3,"),
          "node_down carries the node's index");
    g_fn[3].alive = 1;

    pool_new(1, POOL_BY_CONNECTION, 3);
    pl_publish();
    g_fn[3].alive = 0;
    pool_select(g_sel_3, 1);
    int cand = -1;
    pthread_mutex_lock(&g_pl.mu);
    int next = pl_next(&cand);
    pthread_mutex_unlock(&g_pl.mu);
    /* catches: a drain the pool thread does not publish */
    check(next == -1, "a drain asks the pool thread to publish the active set");
    /* catches: a removed node still named active when nothing replaces it */
    check(stdout_has(check0, NULL, "{\"type\":\"active\",\"nodes\":[],\"index\":[],\"v6\":[]}"),
          "nothing active after a swap: the active event says so");
    g_fn[3].alive = 1;
}

static volatile int g_thr_stop;
static void *thr_select(void *arg) {
    (void)arg;
    for (unsigned k = 0; !__atomic_load_n(&g_thr_stop, __ATOMIC_ACQUIRE); k++) {
        pool_select(k & 1 ? g_sel_012 : g_sel_134, 3);
        nanosleep(&(struct timespec){ 0, 200000 }, NULL);
    }
    return NULL;
}
static void *thr_conn(void *arg) {
    (void)arg;
    static unsigned char d[PL_HDR + sizeof(struct fsess)], sp[PL_HDR + sizeof(struct fsess)];
    struct flow_key k = pm_key(1, htonl(0x5db80001u));
    while (!__atomic_load_n(&g_thr_stop, __ATOMIC_ACQUIRE)) {
        pl_clear(d);
        pl_clear(sp);
        pl_flow_open(&g_pl, d, &k, 0, 0);
        pthread_mutex_lock(&g_pl.mu);
        int s = pl_pick(&k);
        if (s >= 0) pl_bind((struct pl_sess *)sp, s);
        pthread_mutex_unlock(&g_pl.mu);
        pl_match(&g_pl, d, sp);
        pl_stale(&g_pl, d);
        pl_stale(&g_pl, sp);
        pl_lost(&g_pl, d);
        pl_peer_of(&g_pl, d);
    }
    return NULL;
}
static void *thr_check(void *arg) {
    (void)arg;
    for (unsigned k = 0; !__atomic_load_n(&g_thr_stop, __ATOMIC_ACQUIRE); k++) {
        pthread_mutex_lock(&g_pl.mu);
        int n = g_pl.n;
        pthread_mutex_unlock(&g_pl.mu);
        pl_check((int)(k % (unsigned)n));
    }
    return NULL;
}

static void quiet(void *arg) {
    pthread_t a, b, c;
    __atomic_store_n(&g_thr_stop, 0, __ATOMIC_RELEASE);
    pthread_create(&a, NULL, thr_select, NULL);
    pthread_create(&b, NULL, thr_conn, NULL);
    pthread_create(&c, NULL, thr_check, NULL);
    nanosleep(&(struct timespec){ 1, 0 }, NULL);
    __atomic_store_n(&g_thr_stop, 1, __ATOMIC_RELEASE);
    pthread_join(a, NULL);
    pthread_join(b, NULL);
    pthread_join(c, NULL);
    *(int *)arg = 1;
}

static void t_pool_threads(void) {
    all_alive();
    pool_new(2, POOL_BY_CONNECTION, 3);
    int done = 0;
    stderr_has(quiet, &done, "-");
    int dup = 0;
    pthread_mutex_lock(&g_pl.mu);
    if (g_pl.slot[0].node >= 0 && g_pl.slot[0].node == g_pl.slot[1].node) dup = 1;
    pthread_mutex_unlock(&g_pl.mu);
    /* catches: swaps, checks and connections racing into a broken slot set (run under TSan) */
    check(done && !dup, "swaps, checks and connections on three threads keep the slots sound");
}

static _Alignas(64) unsigned char g_pin[PL_HDR + sizeof(struct fsess)];

static const struct fnode *pin_dial(void) {
    int n0 = g_srv_n;
    if (g_pl_ops.connect(&g_pl, g_pin, 1) != 0 || g_srv_n != n0 + 1) return NULL;
    pthread_mutex_lock(&g_srv_mu);
    const struct fnode *n = g_srv_node[--g_srv_n];
    close(g_srv[g_srv_n]);
    pthread_mutex_unlock(&g_srv_mu);
    g_pl_ops.close(g_pin);
    return n;
}

/* Catches a pinned session that picks a slot instead of dialling the node it was given. */
static void t_pin_dials_the_named_node(void) {
    all_alive();
    pool_new(3, POOL_BY_CONNECTION, 3);
    pl_check(1);
    pl_check(2);
    struct flow_key k = pm_key(52000, 0x0b0b0b0bu);
    int hits = 0;
    for (int i = 0; i < 20; i++) {
        g_pl_ops.clear(g_pin);
        if (pool_flow_open_on(g_pin, 2, &k, 0, 0, NULL) == 0 && pin_dial() == &g_fn[2]) hits++;
        k.sport++;
    }
    check(hits == 20, "a pinned session dials its node, 20 times out of 20");
    g_pl_ops.clear(g_pin);
}

/* Catches a pinned session refused or moved because its node holds no live slot. */
static void t_pin_survives_a_dead_slot(void) {
    all_alive();
    pool_new(2, POOL_BY_CONNECTION, 3);
    pl_check(1);
    struct flow_key k = pm_key(52100, 0x0b0b0b0bu);
    g_pl_ops.clear(g_pin);
    check(g_pl.slot[0].node == 0 && g_pl.slot[1].node == 1 && pool_flow_open_on(g_pin, 2, &k, 0, 0, NULL) == 0 &&
              pin_dial() == &g_fn[2],
          "a pinned node outside the active slots is still dialled");
    g_pl.slot[1].up = 0;
    g_pl_ops.clear(g_pin);
    check(pool_flow_open_on(g_pin, 1, &k, 0, 0, NULL) == 0 && pin_dial() == &g_fn[1],
          "a pinned node whose slot is down is still dialled");
    g_pl.slot[1].up = 1;
    g_pl_ops.clear(g_pin);
}

/* Catches a spare handed to a pinned session, which would move it off its node. */
static void t_pin_never_takes_a_spare(void) {
    all_alive();
    pool_new(1, POOL_BY_CONNECTION, 3);
    static _Alignas(64) unsigned char spare[PL_HDR + sizeof(struct fsess)];
    struct pl_sess *ps = (struct pl_sess *)spare;
    struct spare *sp = &g_spares[0];
    struct spare save = *sp;
    struct flow_key k = pm_key(52200, 0x0b0b0b0bu);
    int took[2];
    const void *pinned_node = NULL;
    for (int pin = 1; pin >= 0; pin--) {
        g_pl_ops.clear(spare);
        pl_bind(ps, 0);
        sp->sess = spare;
        sp->state = SPARE_READY;
        sp->born_ns = now_ns();
        g_pl_ops.clear(g_pin);
        if (pin) pool_flow_open_on(g_pin, 2, &k, 0, 0, NULL);
        else g_pl_ops.flow_open(&g_pl, g_pin, &k, 0, 0);
        took[pin] = spare_checkout(g_pin);
        if (pin) pinned_node = ((struct pl_sess *)g_pin)->node;
    }
    check(took[1] == -1 && pinned_node == &g_fn[2], "a pinned session never takes a spare and keeps its node");
    check(took[0] == 0, "a session cleared after a pin takes a spare again");
    *sp = save;
    g_pl_ops.clear(g_pin);
}

static int g_v6ok[5];
static int g_probes6[5];
static int g_v6cb_n, g_v6cb_last = -1;
static int g_hook6_node = -1;
static int g_pick6_in_probe = -2;
static int g_v6_in_probe = -1;
static int f_probe6(const void *node, int t, char *why, size_t n) {
    (void)t;
    int i = (int)((const struct fnode *)node - g_fn);
    g_probes6[i]++;
    if (i == g_hook6_node) {
        g_hook6_node = -1;
        pool_select(g_hook_sel, g_hook_n);
    }
    if (g_pick6_in_probe == -1) {
        struct flow_key k = pm_key(1, 0);
        k.v6 = 1;
        pthread_mutex_lock(&g_pl.mu);
        g_pick6_in_probe = pl_pick(&k);
        g_v6_in_probe = g_pl.slot[0].v6;
        pthread_mutex_unlock(&g_pl.mu);
    }
    if (g_v6ok[i]) return 0;
    snprintf(why, n, "no IPv6");
    return -1;
}
static const struct pool_proto f6_proto = { .ops = &f_ops, .probe = f_probe, .probe6 = f_probe6,
                                            .name = f_name };
static int g_v6cb_rc;
static int f_v6cb(int on) { g_v6cb_n++; g_v6cb_last = on; return g_v6cb_rc; }

static void pool_new6(int active, int by, int ncand, int checked) {
    pool_new_ex(active, by, ncand, checked);
    g_pl.cf.proto = &f6_proto;
    g_pl.cf.v6_changed = f_v6cb;
    memset(g_probes6, 0, sizeof g_probes6);
    g_v6cb_n = 0;
    g_v6cb_last = -1;
    g_v6cb_rc = 0;
}

static struct flow_key pkey6(uint16_t sport, unsigned char last) {
    struct flow_key k = pm_key(sport, 0);
    static const unsigned char cli[16] = { 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 };
    static const unsigned char srv[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    memcpy(k.src.b, cli, 16);
    memcpy(k.dst.b, srv, 16);
    k.dst.b[15] = last;
    k.v6 = 1;
    return k;
}

static void t_pool_v6_flows_only_to_a_v6_node(void) {
    all_alive();
    memset(g_v6ok, 0, sizeof g_v6ok);
    g_v6ok[0] = 1;
    for (int by = POOL_BY_CONNECTION; by <= POOL_BY_SITE_CLIENT; by++) {
        pool_new6(2, by, 3, 1);
        pl_check(1);
        pl_check(0);
        int only0 = 1, v4[2] = { 0, 0 };
        for (int i = 0; i < 300; i++) {
            struct flow_key k = pkey6((uint16_t)(1000 + i), (unsigned char)i);
            k.src.b[14] = (unsigned char)i;
            if (pl_pick(&k) != 0) only0 = 0;
            struct flow_key k4 = pm_key((uint16_t)(1000 + i), htonl(0x5db80000u + (uint32_t)i * 7919u));
            k4.src.v4 = htonl(0x0a000002u + (uint32_t)i);
            int s = pl_pick(&k4);
            if (s == 0 || s == 1) v4[s]++;
        }
        check(only0, "v6: every v6 flow goes to the one v6-capable node, whatever the spread");
        check(v4[0] > 30 && v4[1] > 30, "v6: v4 flows still spread over both nodes");
    }
}

static void t_pool_v6_none_refuses_v6_only(void) {
    all_alive();
    memset(g_v6ok, 0, sizeof g_v6ok);
    pool_new6(1, POOL_BY_CONNECTION, 1, 1);
    pl_check(0);
    static unsigned char s6[PL_HDR + sizeof(struct fsess)], s4[PL_HDR + sizeof(struct fsess)];
    pl_clear(s6);
    pl_clear(s4);
    struct flow_key k6 = pkey6(2000, 1), k4 = pm_key(2000, htonl(0x5db80001u));
    check(pl_flow_open(&g_pl, s6, &k6, 0, 0) == -1, "v6: no v6-capable node — a v6 flow does not open");
    check(pl_flow_open(&g_pl, s4, &k4, 0, 0) == 0, "v6: no v6-capable node — a v4 flow opens");
    g_v6ok[0] = 1;
    pl_check(0);
    g_pl.slot[0].up = 0;
    check(pl_pick(&k6) == -1 && pl_pick(&k4) == 0,
          "v6: a dead v6 node is no fallback for a v6 flow, as it is for a v4 one");
    g_pl.slot[0].up = 1;
}

static void t_pool_v6_changed_once_per_flip(void) {
    all_alive();
    memset(g_v6ok, 0, sizeof g_v6ok);
    g_v6ok[0] = 1;
    pool_new6(1, POOL_BY_CONNECTION, 1, 1);
    pl_check(0);
    check(g_v6cb_n == 1 && g_v6cb_last == 1 && g_probes6[0] == 1,
          "v6: the first passing v6 check turns IPv6 on once");
    pl_check(0);
    check(g_v6cb_n == 1 && g_probes6[0] == 2, "v6: the next passing check does not call it again");
    g_fn[0].alive = 0;
    pl_check(0);
    check(g_pl.slot[0].up && g_pl.slot[0].v6 && g_v6cb_n == 1 && g_probes6[0] == 2,
          "v6: one failed v4 check keeping the node up leaves IPv6 on and skips the v6 check");
    pl_check(0);
    check(!g_pl.slot[0].up && g_v6cb_n == 2 && g_v6cb_last == 0 && g_probes6[0] == 2,
          "v6: the node dies — IPv6 off once, no v6 check of a dead node");
    pl_check(0);
    check(g_v6cb_n == 2 && g_probes6[0] == 2, "v6: a failed search round neither checks v6 nor calls again");
    g_fn[0].alive = 1;
    pl_check(0);
    check(g_pl.slot[0].up && g_v6cb_n == 3 && g_v6cb_last == 1 && g_probes6[0] == 3,
          "v6: the node answers again — IPv6 on once");
    g_v6ok[0] = 0;
    pl_check(0);
    check(g_pl.slot[0].up && !g_pl.slot[0].v6 && g_v6cb_n == 4 && g_v6cb_last == 0,
          "v6: one failed v6 check turns IPv6 off");
    g_v6ok[0] = 1;
}

static void t_pool_v6_failed_apply_retried_while_on(void) {
    all_alive();
    memset(g_v6ok, 0, sizeof g_v6ok);
    g_v6ok[0] = 1;
    pool_new6(1, POOL_BY_CONNECTION, 1, 1);
    g_v6cb_rc = -1;
    pl_check(0);
    check(g_v6cb_n == 1 && g_v6cb_last == 1, "v6: the first apply is tried");
    pl_check(0);
    check(g_v6cb_n == 2 && g_v6cb_last == 1, "v6: a failed apply is tried again at the next check");
    g_v6cb_rc = 0;
    pl_check(0);
    check(g_v6cb_n == 3, "v6: a failed apply is tried until it succeeds");
    pl_check(0);
    check(g_v6cb_n == 3, "v6: an applied flag is not called again");
    g_v6cb_rc = -1;
    g_v6ok[0] = 0;
    pl_check(0);
    check(g_v6cb_n == 4 && g_v6cb_last == 0, "v6: IPv6 off is called once");
    pl_check(0);
    check(g_v6cb_n == 4, "v6: a failed removal is not retried");
    g_v6ok[0] = 1;
}

static void t_pool_v6_replacement_starts_v4_only(void) {
    all_alive();
    memset(g_v6ok, 0, sizeof g_v6ok);
    g_v6ok[0] = 1;
    pool_new6(1, POOL_BY_CONNECTION, 2, 1);
    pl_check(0);
    g_fn[0].alive = 0;
    pl_check(0);
    g_pick6_in_probe = -1;
    g_v6_in_probe = -1;
    pl_check(0);
    int pick = g_pick6_in_probe;
    g_pick6_in_probe = -2;
    check(g_pl.slot[0].up && g_pl.slot[0].node == 1 && g_probes6[1] == 1,
          "v6 replacement fixture: node 1 replaces node 0 and gets its v6 check");
    check(pick == -1 && g_v6_in_probe == 0,
          "v6: a replacement node carries no v6 flow before its own v6 check passes");
    check(g_v6cb_n == 2 && g_v6cb_last == 0, "v6: a v4-only replacement turns IPv6 off");
    g_fn[0].alive = 1;
}

static void t_pool_v6_stale_result_dropped(void) {
    all_alive();
    for (int i = 0; i < 5; i++) g_v6ok[i] = 1;
    pool_new6(1, POOL_BY_CONNECTION, 3, 1);
    pl_check(0);
    static const int sel_1[] = { 1 };
    g_hook_sel = sel_1;
    g_hook_n = 1;
    g_hook6_node = 0;
    pl_check(0);
    check(g_v6cb_n == 1 && g_pl.slot[0].node == -1 && !g_pl.slot[0].v6,
          "v6: a v6 check result for a node that left meanwhile is dropped, its flag cleared");
    g_hook6_node = -1;
    pl_publish();
    check(g_v6cb_n == 2 && g_v6cb_last == 0, "v6: the node left — IPv6 off");
}

static void t_pool_v6_spare_on_v4_node_kept(void) {
    all_alive();
    memset(g_v6ok, 0, sizeof g_v6ok);
    g_v6ok[0] = 1;
    pool_new6(2, POOL_BY_CONNECTION, 3, 1);
    pl_check(1);
    pl_check(0);
    static _Alignas(64) unsigned char spare[PL_HDR + sizeof(struct fsess)];
    static _Alignas(64) unsigned char sess[PL_HDR + sizeof(struct fsess)];
    struct pl_sess *ps = (struct pl_sess *)spare;
    struct spare *sp = &g_spares[0];
    struct spare save = *sp;
    g_pl_ops.clear(spare);
    pthread_mutex_lock(&g_pl.mu);
    pl_bind(ps, 1);
    pthread_mutex_unlock(&g_pl.mu);
    sp->sess = spare;
    sp->state = SPARE_READY;
    sp->born_ns = now_ns();
    g_pl_ops.clear(sess);
    struct flow_key k6 = pkey6(3000, 3);
    int opened = g_pl_ops.flow_open(&g_pl, sess, &k6, 0, 0);
    int took = spare_checkout(sess);
    check(opened == 0 && took == -1 && sp->state == SPARE_READY && ((struct pl_sess *)sess)->slot == 0,
          "v6: a v6 flow does not take a spare on a v4-only node, and the spare stays");
    g_pl_ops.clear(sess);
    struct flow_key k4 = pm_key(3001, htonl(0x5db80003u));
    g_pl_ops.flow_open(&g_pl, sess, &k4, 0, 0);
    check(spare_checkout(sess) == 0, "v6: the same spare goes to a v4 flow");
    pthread_mutex_lock(&g_pl.mu);
    pl_bind(ps, 0);
    pthread_mutex_unlock(&g_pl.mu);
    g_pl_ops.clear(sess);
    g_pl_ops.flow_open(&g_pl, sess, &k6, 0, 0);
    check(pl_match(&g_pl, sess, spare) == 1, "v6: a spare on the v6 node suits a v6 flow");
    *sp = save;
    g_pl_ops.clear(sess);
}


static void t_pool_plays_the_node_of_the_flow(void) {
    all_alive();
    pool_new(2, POOL_BY_CONNECTION, 3);
    pl_check(1);
    pl_check(0);
    static _Alignas(64) unsigned char spare[PL_HDR + sizeof(struct fsess)];
    static _Alignas(64) unsigned char sess[PL_HDR + sizeof(struct fsess)];
    struct pl_sess *ps = (struct pl_sess *)spare, *s = (struct pl_sess *)sess;
    struct spare *sp = &g_spares[0];
    struct spare save = *sp;
    struct dial_play p = { .index = -1 };
    g_pl_ops.clear(sess);
    g_pl_ops.plays(&g_pl, sess, &p);
    int none = p.index == -1;
    struct flow_key k = pm_key(3101, htonl(0x5db80011u));
    g_pl_ops.flow_open(&g_pl, sess, &k, 0, 0);
    g_pl_ops.plays(&g_pl, sess, &p);
    int bound = s->slot >= 0 && p.index == g_pl.slot[s->slot].node;
    g_pl_ops.clear(spare);
    pthread_mutex_lock(&g_pl.mu);
    pl_bind(ps, 1 - s->slot);
    pthread_mutex_unlock(&g_pl.mu);
    int other = g_pl.slot[1 - s->slot].node;
    sp->sess = spare;
    sp->state = SPARE_READY;
    sp->born_ns = now_ns();
    int took = spare_checkout(sess);
    p.index = -1;
    g_pl_ops.plays(&g_pl, sess, &p);
    int moved = took == 0 && p.index == other;
    g_pl_ops.clear(sess);
    pool_flow_open_on(sess, 2, &k, 0, 0, NULL);
    p.index = -1;
    g_pl_ops.plays(&g_pl, sess, &p);
    check(none && bound && moved && p.index == 2 && g_pl.slot[0].node != 2 && g_pl.slot[1].node != 2,
          "pool: a flow plays the index of its node, through a spare's move and a pinned node; a cleared one none");
    *sp = save;
    g_pl_ops.clear(sess);
}

static void t_pool_v6_null_hooks(void) {
    all_alive();
    memset(g_v6ok, 0, sizeof g_v6ok);
    g_v6ok[0] = 1;
    pool_new(1, POOL_BY_CONNECTION, 1);
    pl_check(0);
    struct flow_key k6 = pkey6(4000, 4);
    check(g_pl.slot[0].up && !g_pl.slot[0].v6 && pl_pick(&k6) == -1,
          "v6: a protocol without a v6 check — every node is v4-only");
    pool_new6(1, POOL_BY_CONNECTION, 1, 1);
    g_pl.cf.v6_changed = NULL;
    pl_check(0);
    check(g_pl.slot[0].v6 && pl_pick(&k6) == 0, "v6: no v6_changed hook — the flag still works");
}

static void t_pool_v6_checked_first_node(void) {
    all_alive();
    memset(g_v6ok, 0, sizeof g_v6ok);
    g_v6ok[0] = 1;
    pool_new6(1, POOL_BY_CONNECTION, 1, 1);
    pl_start6();
    check(g_probes6[0] == 1 && g_pl.slot[0].v6 && g_v6cb_n == 1 && g_v6cb_last == 1,
          "v6: a node probed at startup gets its v6 check when the checks start");
    pool_new6(1, POOL_BY_CONNECTION, 1, 0);
    pl_start6();
    check(g_probes6[0] == 0, "v6: a node not probed at startup waits for its own first check");
}

static void checks0(int n) { for (int k = 0; k < n; k++) pl_check(0); }

/* catches: a v4-only node dialled for v6 on every check, or the gap not restarting after a failure */
static void t_pool_v6_gap_on_v4_only_node(void) {
    all_alive();
    memset(g_v6ok, 0, sizeof g_v6ok);
    pool_new6(1, POOL_BY_CONNECTION, 1, 1);
    pl_check(0);
    check(g_pl.slot[0].up && !g_pl.slot[0].v6 && g_probes6[0] == 1, "v6 gap: the first check dials v6 once");
    checks0(9);
    check(g_pl.slot[0].up && g_probes6[0] == 1, "v6 gap: the next nine checks of a v4-only node dial no v6");
    pl_check(0);
    check(g_probes6[0] == 2, "v6 gap: the tenth check dials v6 again");
    checks0(9);
    check(g_probes6[0] == 2, "v6 gap: a failure at the tenth check starts the gap again");
    pl_check(0);
    check(g_probes6[0] == 3, "v6 gap: and the next tenth dials it");
}

/* catches: the gap applied while IPv6 is on, so a node losing v6 keeps it for ten checks */
static void t_pool_v6_on_checked_every_time(void) {
    all_alive();
    memset(g_v6ok, 0, sizeof g_v6ok);
    g_v6ok[0] = 1;
    pool_new6(1, POOL_BY_CONNECTION, 1, 1);
    checks0(12);
    check(g_pl.slot[0].v6 && g_probes6[0] == 12, "v6 gap: with IPv6 on every check dials v6");
    g_v6ok[0] = 0;
    pl_check(0);
    check(!g_pl.slot[0].v6 && g_probes6[0] == 13 && g_v6cb_last == 0,
          "v6 gap: a node losing v6 turns IPv6 off at the next check");
}

/* catches: the gap gating the v6 check of a node new to the slot */
static void t_pool_v6_gap_reset_by_node_change(void) {
    all_alive();
    memset(g_v6ok, 0, sizeof g_v6ok);
    g_v6ok[1] = 1;
    pool_new6(1, POOL_BY_CONNECTION, 2, 1);
    pl_check(0);
    g_fn[0].alive = 0;
    checks0(2);
    check(g_pl.slot[0].up && g_pl.slot[0].node == 1 && g_probes6[0] == 1 && g_probes6[1] == 1,
          "v6 gap: the replacement node is dialled for v6 at once");
    check(g_pl.slot[0].v6 && g_v6cb_last == 1, "v6 gap: a v6 replacement turns IPv6 on");
    pl_check(0);
    check(g_probes6[1] == 2, "v6 gap: and its next check dials v6 too");
    g_fn[0].alive = 1;
}

/* catches: a v6 check passing after the gap that does not turn IPv6 on */
static void t_pool_v6_gap_then_pass(void) {
    all_alive();
    memset(g_v6ok, 0, sizeof g_v6ok);
    pool_new6(1, POOL_BY_CONNECTION, 1, 1);
    pl_check(0);
    checks0(9);
    g_v6ok[0] = 1;
    check(!g_pl.slot[0].v6 && g_probes6[0] == 1, "v6 gap: the node gained v6, not yet dialled");
    pl_check(0);
    check(g_pl.slot[0].v6 && g_probes6[0] == 2 && g_v6cb_n == 1 && g_v6cb_last == 1,
          "v6 gap: the tenth check passes v6 and turns IPv6 on");
    pl_check(0);
    check(g_probes6[0] == 3, "v6 gap: IPv6 on again means a v6 check every time");
}

static void check_slot0_once(void *arg) { (void)arg; pl_check(0); }

static void t_pool_v6_flag_publishes(void) {
    all_alive();
    memset(g_v6ok, 0, sizeof g_v6ok);
    pool_new6(1, POOL_BY_CONNECTION, 1, 1);
    pl_publish();
    g_v6ok[0] = 1;
    check(stdout_has(check_slot0_once, NULL, "{\"type\":\"active\",\"nodes\":[\"n0\"],\"index\":[0],\"v6\":[true]}\n"),
          "v6: the same node turning v6-capable publishes the active set again");
}

static void t_addr6_of(void) {
    static const unsigned char want[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0xc6, 0x33, 0x64, 0x02 };
    unsigned char got[16];
    struct in_addr a;
    inet_pton(AF_INET, "198.51.100.2", &a);
    ifcfg_addr6_of(a.s_addr, got);
    check(!memcmp(got, want, 16), "v6: the device address is 2001:db8:: and the IPv4 address in network order");
}

static void pool_v6_part(void) {
    t_pool_v6_flows_only_to_a_v6_node();
    t_pool_v6_none_refuses_v6_only();
    t_pool_v6_changed_once_per_flip();
    t_pool_v6_failed_apply_retried_while_on();
    t_pool_v6_replacement_starts_v4_only();
    t_pool_v6_stale_result_dropped();
    t_pool_v6_spare_on_v4_node_kept();
    t_pool_plays_the_node_of_the_flow();
    t_pool_v6_null_hooks();
    t_pool_v6_checked_first_node();
    t_pool_v6_flag_publishes();
    t_pool_v6_gap_on_v4_only_node();
    t_pool_v6_on_checked_every_time();
    t_pool_v6_gap_reset_by_node_change();
    t_pool_v6_gap_then_pass();
    t_addr6_of();
}

#define CT 1000000ull

static int ints_are(const int *got, size_t n, const int *want, size_t wn) {
    return n == wn && !memcmp(got, want, n * sizeof *got);
}

static void cand_pool(void) {
    pool_new(2, POOL_BY_CONNECTION, 5);
    g_pl.slot[0].node = g_pl.slot[1].node = -1;
}

static void t_pool_cand_backoff(void) {
    /* catches: a schedule that does not start at 300 s, does not double, has no 30-min cap, overflows on a long run, or a pass that leaves the backoff */
    pool_new(2, POOL_BY_CONNECTION, 5);
    static const uint64_t back[5] = { 300000, 600000, 1200000, 1800000, 1800000 };
    int ok = 1;
    for (int j = 0; j < 5; j++) {
        pl_note(3, 0, CT + (uint64_t)j);
        ok = ok && g_pl.cand_n > 3 && g_pl.cand[3].fails == (uint32_t)j + 1 &&
             g_pl.cand[3].last == CT + (uint64_t)j && g_pl.cand[3].next == CT + (uint64_t)j + back[j];
    }
    check(ok, "a candidate failing in a row backs off 300, 600, 1200, 1800, 1800 s from its last failure");
    pl_note(3, 1, CT + 5);
    check(g_pl.cand_n > 3 && g_pl.cand[3].fails == 0 && g_pl.cand[3].next == 0 && g_pl.cand[3].last == 0,
          "a passing probe clears the record");
    for (int j = 0; j < 40; j++) pl_note(3, 0, CT + 10 + (uint64_t)j);
    check(g_pl.cand_n > 3 && g_pl.cand[3].fails == 40 && g_pl.cand[3].last == CT + 49 &&
              g_pl.cand[3].next == CT + 49 + 1800000,
          "forty failures in a row stay at the 30-min cap");
    pl_note(4096, 0, CT);
    check(g_pl.cand_n > 4096 && g_pl.cand[4096].fails == 1 && g_pl.cand[4096].next == CT + 300000,
          "a record far past the others is grown on demand");
    pl_note(4097, 0, CT);
    check(g_pl.cand_n == 8194, "the records grow to twice their size, not one at a time");
    size_t n = g_pl.cand_n;
    pl_note(-1, 0, CT);
    check(g_pl.cand_n == n && pl_rec(-1) == NULL, "a negative index has no record and is not noted");
}

static void t_pool_cand_order_clean_is_fircd_order(void) {
    /* catches: candidates sorted by index instead of fircd's order, or the slot's previous node or another slot's node offered */
    cand_pool();
    static const int sel[5] = { 4, 2, 0, 3, 1 };
    static const int all[5] = { 4, 2, 0, 3, 1 }, no2[4] = { 4, 0, 3, 1 }, no0[4] = { 4, 2, 3, 1 };
    int out[8];
    int ok = 1;
    for (int down = 0; down < 2; down++) {
        ok = ok && ints_are(out, pl_order(sel, 5, -1, -1, down, CT, out, 8), all, 5);
        ok = ok && ints_are(out, pl_order(sel, 5, -1, 2, down, CT, out, 8), no2, 4);
    }
    check(ok, "no records: both orders are fircd's, without the slot's previous node");
    g_pl.slot[1].node = 0;
    ok = 1;
    for (int down = 0; down < 2; down++) {
        ok = ok && ints_are(out, pl_order(sel, 5, 0, -1, down, CT, out, 8), no0, 4);
        ok = ok && ints_are(out, pl_order(sel, 5, 1, -1, down, CT, out, 8), all, 5);
    }
    check(ok, "another slot's node is left out; the asking slot's own is not another's");
}

static void t_pool_cand_order_extra_waits(void) {
    /* catches: backoff ignored in extra mode, an expiry compared with > instead of >=, or an expired candidate kept behind clean ones */
    cand_pool();
    static const int sel[5] = { 0, 1, 2, 3, 4 }, wait[4] = { 0, 2, 3, 4 };
    int out[8];
    pl_note(1, 0, CT);
    check(ints_are(out, pl_order(sel, 5, -1, -1, 0, CT + 299999, out, 8), wait, 4),
          "extra mode: a candidate in backoff is left out");
    check(ints_are(out, pl_order(sel, 5, -1, -1, 0, CT + 300000, out, 8), sel, 5),
          "extra mode: an expired backoff is clean again, in fircd's order");
}

static void t_pool_cand_order_extra_heals(void) {
    /* catches: extra mode ordered by last failure, so a healed pool never returns to fircd's order */
    cand_pool();
    static const int sel[5] = { 0, 1, 2, 3, 4 };
    int out[8];
    for (int c = 4; c >= 0; c--) pl_note(c, 0, CT + (uint64_t)(4 - c));
    check(ints_are(out, pl_order(sel, 5, -1, -1, 0, CT + 400000, out, 8), sel, 5),
          "extra mode: a healed pool is back in fircd's order, not in the order of failures");
}

static void t_pool_cand_order_down_rotates(void) {
    /* catches: down mode leaving out candidates in backoff (the tunnel stays down), not oldest-first, ordered by next, or a cleared candidate not first */
    cand_pool();
    static const int sel[5] = { 0, 1, 2, 3, 4 }, three[3] = { 3, 1, 4 }, five[5] = { 3, 1, 4, 2, 0 };
    static const int tie[5] = { 0, 1, 2, 3, 4 }, two[5] = { 2, 0, 1, 3, 4 };
    int out[16];
    pl_note(0, 0, CT + 4);
    pl_note(1, 0, CT + 1);
    pl_note(2, 0, CT + 3);
    pl_note(4, 0, CT + 2);
    pl_note(3, 0, CT - 1000);
    pl_note(3, 0, CT);
    check(ints_are(out, pl_order(sel, 5, -1, -1, 1, CT + 5, out, 3), three, 3),
          "down mode: all in backoff, the oldest failures first, capped");
    check(ints_are(out, pl_order(sel, 5, -1, -1, 1, CT + 5, out, 16), five, 5),
          "down mode: nobody is left out");
    for (int c = 0; c < 5; c++) pl_note(c, 0, CT);
    check(ints_are(out, pl_order(sel, 5, -1, -1, 1, CT + 5, out, 16), tie, 5),
          "down mode: failures at one moment fall back to fircd's order");
    pl_note(2, 1, CT + 6);
    check(ints_are(out, pl_order(sel, 5, -1, -1, 1, CT + 6, out, 16), two, 5),
          "down mode: a clean candidate comes before the failed ones");
}

static void t_pool_order_start(void) {
    /* catches: the start's later rounds probing the same first sixteen, or never coming back to the ones that failed */
    cand_pool();
    int sel[20], want[16], out[16];
    for (int c = 0; c < 20; c++) sel[c] = c;
    check(ints_are(out, pool_order(sel, 20, out, 16), sel, 16), "the start's order: fircd's first sixteen");
    g_pl_clock_ms = CT;
    for (int c = 0; c < 16; c++) pool_note(c, 0);
    for (int c = 0; c < 16; c++) want[c] = c < 4 ? 16 + c : c - 4;
    check(ints_are(out, pool_order(sel, 20, out, 16), want, 16) && g_pl.cand_n > 15 &&
              g_pl.cand[15].last == CT && g_pl.cand[15].next == CT + 300000,
          "after sixteen failures the untried four come first, then the failed ones");
    g_pl_clock_ms = 0;
}

static void tick(void) { g_pl_clock_ms += 31000; }

static void fn_alive(int a, int b, int alive) {
    for (int i = a; i <= b; i++) g_fn[i].alive = alive;
}

static int probes_are(int a, int b, int n) {
    for (int i = a; i <= b; i++)
        if (g_probes[i] != n) return 0;
    return 1;
}

static void t_pool_walk_extra_capped(void) {
    /* catches: an uncapped walk, the same eight every round, backoff ignored in extra mode, the extra slot searching after 15 s, or a 5-min pause after a round that probed nothing */
    all_alive();
    fn_alive(1, 20, 0);
    pool_new(2, POOL_BY_CONNECTION, 21);
    memset(g_probes, 0, sizeof g_probes);
    uint64_t b = pl_now_ms();
    g_pl_clock_ms = b;
    pl_check(1);
    check(probes_are(1, 8, 1) && probes_are(9, 20, 0) && g_probes[0] == 0 && g_pl.slot[1].node == -1 &&
              g_pl.slot[1].due == b + 300000,
          "extra mode: a round probes the first eight free candidates, then waits 5 min");
    tick();
    pl_check(1);
    check(probes_are(1, 16, 1) && probes_are(17, 20, 0), "extra mode: the next round takes the next eight");
    tick();
    pl_check(1);
    check(probes_are(1, 20, 1) && g_probes[0] == 0, "extra mode: the third round takes the last four");
    tick();
    pl_check(1);
    check(probes_are(1, 20, 1) && g_pl.slot[1].due == b + 93000 + 30000,
          "extra mode: every candidate in backoff, no probe, and the round pause is 30 s, not 5 min");
    g_pl_clock_ms = b + 300000;
    pl_check(1);
    check(probes_are(1, 8, 2) && probes_are(9, 20, 1) && g_probes[0] == 0,
          "extra mode: the expired backoffs come back in fircd's order");
    g_pl_clock_ms = 0;
    fn_alive(0, FN_N - 1, 1);
}

static void t_pool_extra_own_node_cadence(void) {
    /* catches: a dead slot whose free candidates are in backoff re-probing its own node only every 5 min */
    all_alive();
    pool_new(2, POOL_BY_CONNECTION, 3);
    uint64_t b = pl_now_ms();
    g_pl_clock_ms = b;
    pl_check(1);
    check(g_pl.slot[1].up && g_pl.slot[1].node == 1, "own node cadence: the empty slot takes node 1");
    pl_note(2, 0, b);
    g_fn[1].alive = 0;
    memset(g_probes, 0, sizeof g_probes);
    pl_check(1);
    pl_check(1);
    check(!g_pl.slot[1].up && g_pl.slot[1].due == b + 15000 && g_pl.slot[1].retry == 30 && g_probes[2] == 0,
          "own node cadence: dead, no free candidate to probe, the next round in 15 s");
    check(g_pl.cand_n > 1 && g_pl.cand[1].fails == 1 && g_pl.cand[1].next == b + 300000,
          "own node cadence: the death backs the node off");
    tick();
    pl_check(1);
    check(g_probes[1] == 3 && g_probes[2] == 0 && g_pl.slot[1].due == b + 31000 + 30000,
          "own node cadence: the own node probed again, the next round in 30 s");
    check(g_pl.cand[1].fails == 2 && g_pl.cand[1].last == b + 31000 && g_pl.cand[1].next == b + 31000 + 600000,
          "own node cadence: the own node's failed probe is noted at the round's time");
    g_pl_clock_ms = 0;
    all_alive();
}

static void t_pool_walk_down_rotates(void) {
    /* catches: down mode honouring backoff (no probe and the tunnel stays down), a quota other than 16, the pause doubling before a full rotation (retry 30 after round 1), no rotation, or the own node skipped */
    fn_alive(0, 20, 0);
    pool_new(1, POOL_BY_CONNECTION, 21);
    memset(g_probes, 0, sizeof g_probes);
    uint64_t b = pl_now_ms();
    g_pl_clock_ms = b;
    pl_check(0);
    pl_check(0);
    check(!g_pl.slot[0].up && probes_are(1, 16, 1) && probes_are(17, 20, 0) && g_pl.slot[0].due == b + 15000 &&
              g_pl.slot[0].retry == 15,
          "down mode: the death's round probes sixteen, the pause stays 15 s before a full rotation");
    tick();
    pl_check(0);
    check(g_probes[0] == 3 && probes_are(17, 20, 1) && probes_are(1, 12, 2) && probes_are(13, 16, 1) &&
              g_pl.slot[0].due == b + 31000 + 15000 && g_pl.slot[0].retry == 30,
          "down mode: own node, the untried four, then the oldest failures; the rotation done, the pause doubles");
    g_fn[14].alive = 1;
    tick();
    pl_check(0);
    check(g_pl.slot[0].up && g_pl.slot[0].node == 14 && g_probes[13] == 2 && g_probes[14] == 2 &&
              g_probes[15] == 1 && g_probes[16] == 1 && g_pl.cand[14].fails == 0,
          "down mode: the oldest failures first, the round stops at the node that answers");
    g_pl_clock_ms = 0;
    fn_alive(0, FN_N - 1, 1);
}

static void t_pool_walk_one_leader(void) {
    /* catches: every dead slot walking the free candidates, or the last death leaving the leader on its 5-min extra pause */
    all_alive();
    pool_new(3, POOL_BY_CONNECTION, 6);
    pl_check(1);
    pl_check(2);
    check(g_pl.slot[1].node == 1 && g_pl.slot[2].node == 2, "one leader: slots 1 and 2 take nodes 1 and 2");
    fn_alive(0, 5, 0);
    memset(g_probes, 0, sizeof g_probes);
    uint64_t b = pl_now_ms();
    g_pl_clock_ms = b;
    pl_check(0);
    pl_check(0);
    check(probes_are(3, 5, 1) && g_pl.slot[0].due == b + 300000,
          "one leader: slot 0 dies while others live, probes the free three, waits 5 min");
    pl_check(1);
    pl_check(1);
    check(probes_are(3, 5, 1), "one leader: slot 1 dies, the free three are in backoff");
    unsigned w0 = g_pl.slot[0].woke, w1 = g_pl.slot[1].woke;
    pl_check(2);
    pl_check(2);
    check(g_pl.slot[0].due <= b && g_pl.slot[0].retry == 15 && g_pl.slot[1].retry == 15 &&
              g_pl.slot[0].woke != w0 && g_pl.slot[1].woke != w1,
          "one leader: the last death re-arms the other slots at once");
    check(probes_are(3, 5, 1), "one leader: the last dying slot is not the leader and probes no free candidate");
    memset(g_probes, 0, sizeof g_probes);
    pl_check(1);
    check(g_probes[1] == 1 && probes_are(3, 5, 0), "one leader: a slot that is not the leader probes its own node only");
    pl_check(0);
    check(g_probes[0] == 1 && probes_are(3, 5, 1), "one leader: the leader probes its own node and the free ones");
    g_pl_clock_ms = 0;
    fn_alive(0, FN_N - 1, 1);
}

static void t_pool_start_records_carry(void) {
    /* catches: pool_setup wiping the start's records, so the first spare-slot round probes again what the start just saw fail */
    all_alive();
    pool_new(1, POOL_BY_CONNECTION, 5);
    g_pl_clock_ms = CT;
    for (int c = 1; c <= 3; c++) pool_note(c, 0);
    pool_new_keep(2, POOL_BY_CONNECTION, 5);
    memset(g_probes, 0, sizeof g_probes);
    pl_check(1);
    check(g_pl.slot[1].up && g_pl.slot[1].node == 4 && probes_are(1, 3, 0),
          "the start's failures carry into the pool: the spare slot skips them");
    g_pl_clock_ms = 0;
}

static void t_pool_select_clears_new_only(void) {
    /* catches: a node list resetting every record (a refresh of one node makes all N probed again), or a new node inheriting a stale record */
    all_alive();
    g_fn[1].alive = g_fn[2].alive = 0;
    pool_new(2, POOL_BY_CONNECTION, 3);
    memset(g_probes, 0, sizeof g_probes);
    uint64_t b = pl_now_ms();
    g_pl_clock_ms = b;
    pl_check(1);
    pl_note(3, 0, b);
    unsigned w = g_pl.slot[1].woke;
    static const int sel[4] = { 0, 1, 2, 3 };
    pool_select(sel, 4);
    check(g_pl.cand_n > 3 && g_pl.cand[3].fails == 0 && g_pl.cand[3].next == 0 && g_pl.cand[1].fails == 1 &&
              g_pl.cand[2].fails == 1,
          "a node list: a node new to the selection starts clean, kept ones keep their records");
    check(g_pl.slot[1].due <= b && g_pl.slot[1].woke != w, "a node list re-arms the empty slot");
    g_fn[3].alive = 0;
    tick();
    pl_check(1);
    check(g_probes[3] == 1 && g_probes[1] == 1 && g_probes[2] == 1,
          "a node list: the new node is probed, the kept ones stay in backoff");
    g_pl_clock_ms = 0;
    all_alive();
}

static void t_pool_check_pass_clears(void) {
    /* catches: a live node that passes its check keeping an old backoff, so it is skipped as a spare once its slot moves */
    all_alive();
    pool_new(1, POOL_BY_CONNECTION, 2);
    g_pl_clock_ms = CT;
    pl_note(0, 0, CT);
    pl_check(0);
    check(g_pl.slot[0].up && g_pl.cand_n > 0 && g_pl.cand[0].fails == 0 && g_pl.cand[0].next == 0,
          "a passing check clears the node's record");
    g_pl_clock_ms = 0;
}

static void t_pool_walk_down_old_records(void) {
    /* catches: a rotation that does not start at the death, the re-arm or a node list, so failures from earlier extra rounds count and the pause doubles before every candidate was tried */
    all_alive();
    fn_alive(1, 20, 0);
    pool_new(2, POOL_BY_CONNECTION, 21);
    memset(g_probes, 0, sizeof g_probes);
    uint64_t b = pl_now_ms();
    g_pl_clock_ms = b;
    pl_check(1);
    tick();
    pl_check(1);
    tick();
    pl_check(1);
    check(probes_are(1, 20, 1) && g_pl.slot[1].node == -1, "old records: the extra rounds tried all twenty");
    tick();
    g_fn[0].alive = 0;
    memset(g_probes, 0, sizeof g_probes);
    pl_check(0);
    pl_check(0);
    check(!g_pl.slot[0].up && probes_are(1, 16, 1) && probes_are(17, 20, 0) && g_pl.slot[0].retry == 15,
          "old records: the death's round probes sixteen, and failures before the death do not finish the rotation");
    pl_check(1);
    check(g_pl.slot[1].retry == 15, "old records: the re-armed slot's rotation starts at the death too");
    tick();
    pl_check(0);
    check(g_pl.slot[0].retry == 30, "old records: every candidate tried since the death, the pause doubles");
    tick();
    pool_select(g_cand, 21);
    pl_check(1);
    check(g_pl.slot[1].retry == 15, "old records: a node list starts a new rotation");
    g_pl_clock_ms = 0;
    fn_alive(0, FN_N - 1, 1);
}

static char g_reach_ok[FN_N];
static int g_reach_dns = -1;
static int g_reach_calls;
static int g_reach_timeout_seen;
static size_t g_reach_n;
static int g_reach_at[FN_N];
static int f_reach(const void *const *nodes, size_t n, int t, char *ok, int *err) {
    g_reach_timeout_seen = t;
    g_reach_calls++;
    g_reach_n = n;
    for (size_t k = 0; k < n; k++) {
        int i = (int)((const struct fnode *)nodes[k] - g_fn);
        if (k < FN_N) g_reach_at[k] = i;
        ok[k] = g_reach_ok[i];
        err[k] = ok[k] ? 0 : i == g_reach_dns ? TR_EDNS : TR_ECONNREFUSED;
    }
    return 0;
}
static const struct pool_proto fr_proto = { .ops = &f_ops, .probe = f_probe, .reach = f_reach, .name = f_name };

static int reach_at_are(const int *want, size_t n) {
    if (g_reach_n != n) return 0;
    for (size_t k = 0; k < n; k++)
        if (g_reach_at[k] != want[k]) return 0;
    return 1;
}

static int fails_are(int a, int b, uint32_t n, uint64_t last) {
    if (g_pl.cand_n <= (size_t)b) return 0;
    for (int i = a; i <= b; i++)
        if (g_pl.cand[i].fails != n || g_pl.cand[i].last != last) return 0;
    return 1;
}

static void t_pool_prepass(void) {
    /* catches: unreachable candidates handshaked, a pre-pass per candidate, or a pre-pass failure not noted (it would lead every round) */
    fn_alive(0, 20, 0);
    memset(g_reach_ok, 0, sizeof g_reach_ok);
    memset(g_reach_ok + 11, 1, 10);
    g_pproto = &fr_proto;
    pool_new(1, POOL_BY_CONNECTION, 21);
    memset(g_probes, 0, sizeof g_probes);
    g_reach_calls = 0;
    uint64_t b = pl_now_ms();
    g_pl_clock_ms = b;
    pl_check(0);
    check(g_reach_calls == 0, "pre-pass: a live slot's check runs no pre-pass");
    pl_check(0);
    static const int r1[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
    check(g_reach_calls == 1 && reach_at_are(r1, 16),
          "pre-pass: the death's round runs one pre-pass over its sixteen candidates in order");
    check(probes_are(1, 10, 0) && probes_are(11, 16, 1) && probes_are(17, 20, 0),
          "pre-pass: only the candidates that connected are probed");
    check(fails_are(1, 10, 1, b) && fails_are(11, 16, 1, b), "pre-pass: a candidate that did not connect is noted failed");
    tick();
    g_reach_calls = 0;
    pl_check(0);
    static const int r2[16] = { 17, 18, 19, 20, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
    check(g_reach_calls == 1 && reach_at_are(r2, 16),
          "pre-pass: the next round's pre-pass takes the untried four, then the oldest failures");
    check(probes_are(1, 10, 0) && probes_are(11, 12, 2) && probes_are(13, 20, 1),
          "pre-pass: the next round probes only the candidates that connected");
    g_pl_clock_ms = 0;
    g_pproto = &f_proto;
    fn_alive(0, FN_N - 1, 1);
}

static void t_pool_prepass_none_reached(void) {
    /* catches: a round with only pre-pass failures read as one that probed nothing, or their reason lost */
    fn_alive(0, 20, 0);
    memset(g_reach_ok, 0, sizeof g_reach_ok);
    g_pproto = &fr_proto;
    pool_new(1, POOL_BY_CONNECTION, 21);
    memset(g_probes, 0, sizeof g_probes);
    g_reach_calls = 0;
    uint64_t b = pl_now_ms();
    g_pl_clock_ms = b;
    pl_check(0);
    pl_check(0);
    check(g_reach_calls == 1 && g_reach_n == 16 && probes_are(1, 20, 0) && fails_are(1, 16, 1, b) &&
              g_pl.slot[0].due == b + 15000 && g_pl.slot[0].retry == 15,
          "pre-pass, none connects, down mode: nothing probed, sixteen noted, the pause is the retry");
    fn_alive(0, 0, 1);
    pool_new(2, POOL_BY_CONNECTION, 21);
    memset(g_probes, 0, sizeof g_probes);
    g_reach_calls = 0;
    g_pl_clock_ms = b;
    pl_check(1);
    check(g_reach_calls == 1 && g_reach_n == 8 && probes_are(1, 20, 0) && fails_are(1, 8, 1, b) &&
              g_pl.slot[1].due == b + 300000,
          "pre-pass, none connects, extra mode: the round counts eight probed and waits 5 min");
    check(!strcmp(g_pl.why, "node refused the TCP connection (nothing listens on that port)"),
          "pre-pass, none connects: the reason is the connect's own");
    g_pl_clock_ms = 0;
    g_pproto = &f_proto;
    fn_alive(0, FN_N - 1, 1);
}

static void t_pool_wake_extra(void) {
    /* catches: wake not reaching the backoff (node 3 waits 5-30 min), wake clearing every record, or wake touching a live slot */
    all_alive();
    fn_alive(1, 4, 0);
    pool_new(2, POOL_BY_CONNECTION, 5);
    memset(g_probes, 0, sizeof g_probes);
    uint64_t b = pl_now_ms();
    g_pl_clock_ms = b;
    pl_check(1);
    check(probes_are(1, 4, 1) && g_pl.slot[1].node == -1 && g_pl.slot[1].due == b + 300000,
          "wake, extra mode: the round fails 1..4 and waits 5 min");
    g_fn[3].alive = 1;
    uint64_t due0 = g_pl.slot[0].due;
    unsigned gen0 = g_pl.slot[0].gen;
    static const int w[1] = { 3 };
    check(pool_wake(w, 1) == 0, "wake returns 0");
    check(g_pl.slot[1].due <= b && g_pl.slot[1].retry == 15, "wake: the empty slot searches at once, retry 15 s");
    check(g_pl.cand[3].fails == 0 && g_pl.cand[1].fails == 1 && g_pl.cand[2].fails == 1 && g_pl.cand[4].fails == 1,
          "wake: only the woken node's record is cleared");
    check(g_pl.slot[0].due == due0 && g_pl.slot[0].gen == gen0, "wake: the live slot is untouched");
    memset(g_probes, 0, sizeof g_probes);
    pl_check(1);
    check(g_pl.slot[1].up && g_pl.slot[1].node == 3 && g_probes[1] == 0 && g_probes[2] == 0 && g_probes[4] == 0,
          "wake, extra mode: the next round takes the woken node, the others stay in backoff");
    g_pl_clock_ms = 0;
    fn_alive(0, FN_N - 1, 1);
}

static void t_pool_wake_down_first(void) {
    /* catches: a woken node left behind the oldest-first queue */
    fn_alive(0, 20, 0);
    pool_new(1, POOL_BY_CONNECTION, 21);
    memset(g_probes, 0, sizeof g_probes);
    uint64_t b = pl_now_ms();
    g_pl_clock_ms = b;
    pl_check(0);
    pl_check(0);
    tick();
    pl_check(0);
    check(!g_pl.slot[0].up && probes_are(17, 20, 1) && probes_are(1, 12, 2) && probes_are(13, 16, 1),
          "wake, down mode: two rounds probe every candidate");
    g_fn[20].alive = 1;
    static const int w[1] = { 20 };
    pool_wake(w, 1);
    memset(g_probes, 0, sizeof g_probes);
    pl_check(0);
    check(g_pl.slot[0].up && g_pl.slot[0].node == 20 && g_probes[0] == 1 && probes_are(1, 19, 0),
          "wake, down mode: the woken node is probed first, right after the own node");
    g_pl_clock_ms = 0;
    fn_alive(0, FN_N - 1, 1);
}

static void t_pool_wake_mid_round(void) {
    /* catches: the end of a round overwriting a wake fired while it ran */
    all_alive();
    fn_alive(1, 4, 0);
    pool_new(2, POOL_BY_CONNECTION, 5);
    memset(g_probes, 0, sizeof g_probes);
    uint64_t b = pl_now_ms();
    g_pl_clock_ms = b;
    g_hook_wake_node = 2;
    g_hook_wake_idx[0] = 4;
    pl_check(1);
    check(g_hook_wake_node == -1 && probes_are(1, 4, 1), "wake mid-round: fired while node 2 was probed");
    check(g_pl.slot[1].node == -1 && g_pl.slot[1].due <= b && g_pl.slot[1].retry == 15,
          "wake mid-round: the round's end keeps the wake, not its 5-min pause");
    g_hook_wake_node = -1;
    g_pl_clock_ms = 0;
    fn_alive(0, FN_N - 1, 1);
}

static int g_next_got = -2;
static void *next_thread(void *arg) {
    (void)arg;
    int cand = -1;
    pthread_mutex_lock(&g_pl.mu);
    int i = pl_next(&cand);
    pthread_mutex_unlock(&g_pl.mu);
    __atomic_store_n(&g_next_got, i, __ATOMIC_RELEASE);
    return NULL;
}

static void t_pool_wake_signals(void) {
    /* catches: a wake that never signals the health thread, so the slot waits out its old due */
    all_alive();
    pool_new(2, POOL_BY_CONNECTION, 3);
    uint64_t far = pl_now_ms() + 600000;
    g_pl.slot[0].due = g_pl.slot[1].due = far;
    g_next_got = -2;
    pthread_t t;
    pthread_create(&t, NULL, next_thread, NULL);
    struct timespec ts = { 0, 100000000 };
    nanosleep(&ts, NULL);
    pool_wake(NULL, 0);
    uint64_t t0 = pl_now_ms();
    while (__atomic_load_n(&g_next_got, __ATOMIC_ACQUIRE) == -2 && pl_now_ms() - t0 < 1000) {
        struct timespec s = { 0, 5000000 };
        nanosleep(&s, NULL);
    }
    uint64_t took = pl_now_ms() - t0;
    int got = __atomic_load_n(&g_next_got, __ATOMIC_ACQUIRE);
    if (got == -2) {
        pthread_mutex_lock(&g_pl.mu);
        g_pl.slot[1].due = 0;
        pthread_cond_signal(&g_pl.cv);
        pthread_mutex_unlock(&g_pl.mu);
    }
    pthread_join(t, NULL);
    check(got == 1 && took < 100, "wake: the health thread takes the woken slot at once");
}

static void t_pool_net_late_wakes_the_loop(void) {
    all_alive();
    pool_new(2, POOL_BY_CONNECTION, 3);
    uint64_t far = pl_now_ms() + 600000;
    g_pl.slot[0].due = g_pl.slot[1].due = far;
    g_pl.slot[1].up = 0;
    g_pl.net_gen = 1;
    g_pl.net_at = pl_now_ms() - PL_NET_GAP_MS + 200;
    g_pl.net_late = 1;
    g_next_got = -2;
    pthread_t t;
    pthread_create(&t, NULL, next_thread, NULL);
    uint64_t t0 = pl_now_ms();
    while (__atomic_load_n(&g_next_got, __ATOMIC_ACQUIRE) == -2 && pl_now_ms() - t0 < 2000) {
        struct timespec s = { 0, 5000000 };
        nanosleep(&s, NULL);
    }
    int got = __atomic_load_n(&g_next_got, __ATOMIC_ACQUIRE);
    if (got == -2) {
        pthread_mutex_lock(&g_pl.mu);
        g_pl.slot[0].due = 0;
        pthread_cond_signal(&g_pl.cv);
        pthread_mutex_unlock(&g_pl.mu);
    }
    pthread_join(t, NULL);
    check(got == 1 && g_pl.net_gen == 2 && !g_pl.net_late, "net late: the loop wakes at the gap's end and applies it");
    g_pl.slot[1].up = 1;
}

static int fb_pick(uint64_t *when) {
    pthread_mutex_lock(&g_pl.mu);
    int c = pl_fb_pick(pl_now_ms(), when, 0);
    pthread_mutex_unlock(&g_pl.mu);
    return c;
}

static void fb_mark_down(int c) {
    pthread_mutex_lock(&g_pl.mu);
    pl_mark_down(c);
    pthread_mutex_unlock(&g_pl.mu);
}

static int fb_is_down(int c) {
    pthread_mutex_lock(&g_pl.mu);
    int d = pl_down_has(c);
    pthread_mutex_unlock(&g_pl.mu);
    return d;
}

static void fb_probe0(void *arg) {
    (void)arg;
    pl_fb_probe(0);
}

static void fb_node0_replaced(uint64_t b) {
    all_alive();
    pool_new(1, POOL_BY_CONNECTION, 3);
    g_pl_clock_ms = b;
    g_fn[0].alive = 0;
    pl_check(0);
    pl_check(0);
    g_fn[0].alive = 1;
}

static void t_pool_fb_down_probed(void) {
    /* catches: a down node never probed while every slot is up, or a passing one left marked down */
    uint64_t b = CT;
    fb_node0_replaced(b);
    check(g_pl.slot[0].up && g_pl.slot[0].node == 1 && fb_is_down(0) && g_pl.cand[0].next == b + 300000,
          "fb: node 0 dies, node 1 takes the slot, node 0 is down and backs off 5 min");
    g_pl_clock_ms = b + 300000;
    memset(g_probes, 0, sizeof g_probes);
    uint64_t when = 0;
    int c = fb_pick(&when);
    check(c == 0, "fb: every slot up, the down node's backoff over: it is the candidate");
    check(stdout_has(fb_probe0, NULL, "{\"type\":\"node_up\",\"node\":\"n0\",\"index\":0}"),
          "fb: the down node passes and node_up names it");
    check(g_probes[0] == 1 && g_probes[1] == 0 && !fb_is_down(0) && g_pl.cand[0].fails == 0 &&
              g_pl.slot[0].node == 1 && g_pl.slot[0].up,
          "fb: probed once, unmarked, its record cleared, the slot stays where it is");
    check(fb_pick(&when) == -1, "fb: failback off, a healed node leaves the set after one pass");
    g_pl_clock_ms = 0;
}

static void t_pool_fb_down_log(void) {
    /* catches: the background pass not logging that the node answers again */
    fb_node0_replaced(CT);
    g_pl_clock_ms = CT + 300000;
    check(stderr_has(fb_probe0, NULL, "node n0 answers again"), "fb: a healed down node is logged");
    g_pl_clock_ms = 0;
}

static void t_pool_fb_down_waits(void) {
    /* catches: a down node probed before its backoff ends, compared with > instead of >=, or a wake time other than its next */
    uint64_t b = CT;
    fb_node0_replaced(b);
    g_pl_clock_ms = b + 299999;
    uint64_t when = 0;
    check(fb_pick(&when) == -1 && when == b + 300000,
          "fb: the down node's backoff not over: no candidate, the wake time is its next");
    g_pl_clock_ms = b + 300000;
    check(fb_pick(&when) == 0, "fb: at its next the down node is the candidate");
    g_pl_clock_ms = 0;
}

static void t_pool_fb_failed_stays_down(void) {
    /* catches: a failed background probe not noted, so the down node is probed back to back */
    uint64_t b = CT;
    fb_node0_replaced(b);
    g_fn[0].alive = 0;
    g_pl_clock_ms = b + 300000;
    memset(g_probes, 0, sizeof g_probes);
    pl_fb_probe(0);
    uint64_t when = 0;
    check(g_probes[0] == 1 && fb_is_down(0) && g_pl.cand[0].fails == 2 && fb_pick(&when) == -1 &&
              when == b + 300000 + 600000,
          "fb: a down node that fails again stays down and waits 10 min");
    g_pl_clock_ms = 0;
    all_alive();
}

static void fb_probe1(void *arg) {
    (void)arg;
    pl_fb_probe(1);
}

static void fb_search_state(uint64_t b) {
    all_alive();
    pool_new(1, POOL_BY_CONNECTION, 4);
    g_pl_clock_ms = b;
    g_fn[0].alive = 0;
    g_fn[1].alive = 0;
    pl_check(0);
    pl_check(0);
}

static void fb_note_start(void *arg) {
    pool_note(0, *(int *)arg);
}

static void t_pool_search_fail_marks_down(void) {
    uint64_t b = CT;
    fb_search_state(b);
    check(g_pl.slot[0].node == 2 && g_pl.slot[0].up, "search: node 2 takes the slot");
    check(fb_is_down(1), "search: a node that failed its search probe is down");
    g_pl_clock_ms = b + 300000;
    g_fn[1].alive = 1;
    pl_fb_probe(0);
    uint64_t when = 0;
    check(fb_pick(&when) == 1, "search: the searched-out node is the background candidate");
    g_pl_clock_ms = 0;
    all_alive();
}

static void t_pool_search_heal_node_up_once(void) {
    uint64_t b = CT;
    fb_search_state(b);
    g_pl_clock_ms = b + 300000;
    g_fn[1].alive = 1;
    check(stdout_has(fb_probe1, NULL, "{\"type\":\"node_up\",\"node\":\"n1\",\"index\":1}"),
          "search: the healed node emits node_up");
    check(!fb_is_down(1), "search: the healed node is no longer down");
    check(!stdout_has(fb_probe1, NULL, "node_up"), "search: a second pass emits no node_up");
    g_pl_clock_ms = 0;
    all_alive();
}

static void pl_next_pub(void) {
    int cand = -1;
    pthread_mutex_lock(&g_pl.mu);
    g_pl.pub = 1;
    pl_next(&cand);
    pthread_mutex_unlock(&g_pl.mu);
}

static void select_012(void *arg) {
    (void)arg;
    pool_select(g_sel_012, 3);
}

static void t_pool_select_return_unmarks_down(void) {
    uint64_t b = CT;
    fb_node0_replaced(b);
    check(fb_is_down(0) && g_pl.cand[0].fails == 1, "select return: node 0 is down with one failure");
    pool_select(g_sel_12, 2);
    check(stdout_has(select_012, NULL, "{\"type\":\"node_up\",\"node\":\"n0\",\"index\":0}"),
          "select return: node_up names the node that was down");
    uint64_t when = 0;
    check(!fb_is_down(0) && g_pl.cand[0].fails == 0 && fb_pick(&when) == -1,
          "select return: a node back in the list is no longer down");
    g_pl_clock_ms = 0;
    all_alive();
}

static void t_pool_net_makes_down_due(void) {
    uint64_t b = CT;
    fb_node0_replaced(b);
    g_fn[0].alive = 0;
    g_pl_clock_ms = b + 1000;
    pool_net();
    uint64_t when = 0;
    check(g_pl.cand[0].next <= b + 1000 && g_pl.cand[0].fails == 1 && fb_is_down(0),
          "net: a down node in backoff is due at once, its fails kept");
    check(fb_pick(&when) == 0, "net: the due down node is the background candidate");
    g_pl_clock_ms = 0;
    all_alive();
}

static void t_pool_net_repeat_ignored(void) {
    uint64_t b = CT;
    fb_node0_replaced(b);
    g_fn[0].alive = 0;
    pool_net();
    g_pl_clock_ms = b + 1000;
    pl_fb_probe(0);
    check(g_pl.cand[0].fails == 2 && g_pl.cand[0].next == b + 601000,
          "net repeat: the re-probe after a net fails and backs off 10 min");
    g_pl_clock_ms = b + 29999;
    pool_net();
    check(g_pl.cand[0].next == b + 601000, "net repeat: a second net within 30 s is not applied at once");
    pl_next_pub();
    check(g_pl.cand[0].next == b + 601000, "net repeat: the pool loop holds it until the gap ends");
    g_pl_clock_ms = b + 30000;
    pl_next_pub();
    check(g_pl.cand[0].next == b + 30000, "net repeat: the held net is applied when the gap ends");
    g_pl_clock_ms = 0;
    all_alive();
}

static void t_pool_net_refusals_apply_once(void) {
    uint64_t b = CT;
    fb_node0_replaced(b);
    g_pl_clock_ms = b + 1000;
    pool_net();
    unsigned g = g_pl.net_gen;
    g_pl_clock_ms = b + 2000;
    pool_net();
    g_pl_clock_ms = b + 3000;
    pool_net();
    check(g_pl.net_gen == g, "net refusals: two nets inside the gap are not applied at once");
    g_pl_clock_ms = b + 31000;
    pl_next_pub();
    check(g_pl.net_gen == g + 1, "net refusals: the gap's end applies one net");
    pl_next_pub();
    g_pl_clock_ms = b + 61000;
    pl_next_pub();
    check(g_pl.net_gen == g + 1, "net refusals: no second net follows from them");
    g_pl_clock_ms = 0;
    all_alive();
}

static void t_pool_net_while_searching(void) {
    all_alive();
    fn_alive(1, 4, 0);
    pool_new(2, POOL_BY_CONNECTION, 5);
    uint64_t b = CT;
    g_pl_clock_ms = b;
    pl_check(1);
    check(g_pl.slot[0].up && g_pl.slot[1].node == -1 && fb_is_down(3) && g_pl.cand[3].next == b + 300000,
          "net search: one slot up, one empty, node 3 down in backoff");
    g_fn[3].alive = 1;
    g_pl_clock_ms = b + 1000;
    memset(g_probes, 0, sizeof g_probes);
    pl_check(1);
    check(g_probes[3] == 0 && g_pl.slot[1].node == -1, "net search: a round before the net skips node 3");
    pool_net();
    pl_check(1);
    check(g_probes[3] == 1 && g_pl.slot[1].node == 3 && g_pl.slot[1].up,
          "net search: the round after the net probes node 3 and takes it");
    g_pl_clock_ms = 0;
    fn_alive(0, FN_N - 1, 1);
}

static void t_pool_net_wakes_an_empty_slot(void) {
    all_alive();
    fn_alive(1, 4, 0);
    pool_new(2, POOL_BY_CONNECTION, 5);
    uint64_t b = CT;
    g_pl_clock_ms = b;
    pl_check(1);
    check(g_pl.slot[0].up && g_pl.slot[1].node == -1 && g_pl.slot[1].due == b + 300000,
          "net wake: one slot up, the empty one waits 5 min");
    uint64_t due0 = g_pl.slot[0].due;
    unsigned gen0 = g_pl.slot[0].gen;
    g_pl_clock_ms = b + 1000;
    pool_net();
    check(g_pl.slot[1].due <= b + 1000 && g_pl.slot[1].retry == 15, "net wake: the empty slot searches at once, retry 15 s");
    check(g_pl.slot[0].due == due0 && g_pl.slot[0].gen == gen0, "net wake: the live slot is untouched");
    pl_check(1);
    unsigned woke1 = g_pl.slot[1].woke;
    check(g_pl.slot[1].node == -1 && g_pl.slot[1].due == b + 301000, "net wake: the round after the net fails and waits 5 min");
    g_pl_clock_ms = b + 2000;
    pool_net();
    check(g_pl.slot[1].due == b + 301000 && g_pl.slot[1].woke == woke1, "net wake: a refused repeat leaves the re-paused slot alone");
    g_pl_clock_ms = b + 31000;
    pl_next_pub();
    check(g_pl.slot[1].due == b + 31000 && g_pl.slot[1].woke == woke1 + 1 && g_pl.slot[1].retry == 15,
          "net wake: the refused net wakes the slot when the gap ends");
    g_pl_clock_ms = 0;
    fn_alive(0, FN_N - 1, 1);
}

static void t_pool_net_during_probe(void) {
    uint64_t b = CT;
    fb_node0_replaced(b);
    g_fn[0].alive = 0;
    g_pl_clock_ms = b + 300000;
    g_hook_net_node = 0;
    pl_fb_probe(0);
    check(g_hook_net_node == -1, "net mid-probe: fired while node 0 was probed");
    check(g_pl.cand[0].fails == 2 && g_pl.cand[0].next == b + 300000,
          "net mid-probe: the failure counts but the node stays due, not 10 min away");
    g_hook_net_node = -1;
    g_pl_clock_ms = 0;
    all_alive();
}

static void t_pool_net_during_search_probe(void) {
    all_alive();
    fn_alive(1, 4, 0);
    pool_new(2, POOL_BY_CONNECTION, 5);
    uint64_t b = CT;
    g_pl_clock_ms = b;
    memset(g_probes, 0, sizeof g_probes);
    g_hook_net_node = 2;
    pl_check(1);
    check(g_hook_net_node == -1 && probes_are(1, 4, 1), "net mid-search: fired while node 2 was probed");
    check(g_pl.cand[1].next == b && g_pl.cand[2].next == b && g_pl.cand[2].fails == 1,
          "net mid-search: the node down before the net and the node probed across it are due");
    check(g_pl.cand[3].next == b + 300000 && g_pl.cand[4].next == b + 300000,
          "net mid-search: nodes probed after the net back off 5 min");
    g_hook_net_node = -1;
    g_pl_clock_ms = 0;
    fn_alive(0, FN_N - 1, 1);
}

static void t_pool_start_pass_pass_unmarks(void) {
    all_alive();
    pool_new(1, POOL_BY_CONNECTION, 3);
    int bad = 0, good = 1;
    stdout_has(fb_note_start, &bad, "x");
    check(fb_is_down(0), "start pass: a failed probe marks the node down");
    check(!stdout_has(fb_note_start, &good, "node_up"), "start pass: a pass emits no node_up");
    check(!fb_is_down(0), "start pass: a pass unmarks the node");
    all_alive();
}

static void t_pool_select_drops_down_node(void) {
    all_alive();
    pool_new(1, POOL_BY_CONNECTION, 5);
    g_pl_clock_ms = CT;
    fb_mark_down(3);
    pool_select(g_sel_012, 3);
    g_pl_clock_ms = CT + 3600000;
    uint64_t when = 0;
    check(fb_pick(&when) != 3, "select: a down node outside the new selection is never the candidate");
    g_pl_clock_ms = 0;
    all_alive();
}

static void t_pool_down_mode_no_background(void) {
    all_alive();
    pool_new(2, POOL_BY_CONNECTION, 3);
    g_pl_clock_ms = CT;
    g_pl.slot[1].up = 0;
    fb_mark_down(1);
    uint64_t when = 0;
    check(fb_pick(&when) == -1, "down mode: a slot is down, no background candidate");
    g_pl_clock_ms = 0;
    all_alive();
}

static void t_pool_fb_lower_not_picked(void) {
    /* catches: a rank comparison that takes nodes below the worst live slot, or a down node not ahead of them */
    all_alive();
    g_pool_fb = 1;
    pool_new(1, POOL_BY_CONNECTION, 3);
    g_pl_clock_ms = CT;
    fb_mark_down(2);
    pl_note(2, 0, CT);
    g_pl_clock_ms = CT + 300000;
    uint64_t when = 0;
    check(fb_pick(&when) == 2, "fb: a due down node below the slot's node is the candidate, not the healthy node 1");
    pl_fb_probe(2);
    check(!fb_is_down(2) && g_pl.fb_cand == -1 && fb_pick(&when) == -1 && when == UINT64_MAX,
          "fb: once node 2 is back, nodes below the slot's are never candidates, nothing pending");
    g_pl_clock_ms = CT + 303000;
    check(fb_pick(&when) == -1 && g_pl.slot[0].node == 0, "fb: 3 s later still none, the slot stays on node 0");
    g_pl.slot[0].node = 1;
    check(fb_pick(&when) == 0, "fb: with the slot on node 1, node 0 above it is the candidate");
    pl_fb_probe(0);
    g_pl_clock_ms = CT + 306000;
    pl_fb_probe(0);
    check(g_pl.slot[0].node == 0, "fb: and the slot moves to it");
    g_pool_fb = 0;
    g_pl_clock_ms = 0;
}

static void t_pool_fb_one_slot(void) {
    /* catches: a down node left out when it ranks below the slot's node */
    all_alive();
    g_pool_fb = 1;
    pool_new(1, POOL_BY_CONNECTION, 2);
    uint64_t when = 0;
    check(fb_pick(&when) == -1 && when == UINT64_MAX, "fb: -A 1 on node 0, node 1 healthy: no candidate, nothing to wake for");
    fb_mark_down(1);
    check(fb_pick(&when) == 1, "fb: -A 1 on node 0, node 1 down with no record: the candidate at once");
    g_pool_fb = 0;
}

static void t_pool_fb_doubt(void) {
    /* catches: candidates probed while a slot is dead, empty, failing, streaking or stalled (a WAN loss noted against every node) */
    all_alive();
    pool_new(2, POOL_BY_CONNECTION, 4);
    pl_check(1);
    fb_mark_down(3);
    uint64_t when = 0;
    check(g_pl.slot[1].up && g_pl.slot[1].node == 1 && fb_pick(&when) == 3, "fb doubt: both slots up, node 3 down: candidate");
    g_pl.slot[1].streak = 1;
    check(fb_pick(&when) == -1, "fb doubt: a slot with failed connects in a row: none");
    g_pl.slot[1].streak = 0;
    g_pl.slot[0].fails = 1;
    check(fb_pick(&when) == -1, "fb doubt: a slot with a failed check: none");
    g_pl.slot[0].fails = 0;
    g_pl.slot[1].lost = 1;
    check(fb_pick(&when) == -1, "fb doubt: a slot whose connection was cut for silence: none");
    g_pl.slot[1].lost = 0;
    g_pl.slot[1].up = 0;
    check(fb_pick(&when) == -1, "fb doubt: a dead slot: none");
    g_pl.slot[1].up = 1;
    g_pl.slot[1].node = -1;
    check(fb_pick(&when) == -1, "fb doubt: an empty slot: none");
    g_pl.slot[1].node = 1;
    check(fb_pick(&when) == 3, "fb doubt: doubt gone, node 3 is the candidate again");
}

static void t_pool_fb_higher(void) {
    /* catches: higher nodes probed with failback off, never with it on, the bar ignored, or the backoff ignored */
    all_alive();
    pool_new(1, POOL_BY_CONNECTION, 3);
    g_pl.slot[0].node = 1;
    g_pl_clock_ms = CT;
    uint64_t when = 0;
    check(fb_pick(&when) == -1, "fb off: a healthy node above the slot's is no candidate");
    fb_mark_down(0);
    check(fb_pick(&when) == 0, "fb off: the same node down is the candidate");
    pthread_mutex_lock(&g_pl.mu);
    pl_unmark_down(0);
    pthread_mutex_unlock(&g_pl.mu);
    g_pl.cf.failback = 1;
    check(fb_pick(&when) == 0, "fb on: a healthy node above the slot's is the candidate");
    pl_rec(0)->bar_until = CT + 1000;
    check(fb_pick(&when) == -1 && when == CT + 1000, "fb on: a barred higher node waits for its bar");
    g_pl_clock_ms = CT + 1000;
    check(fb_pick(&when) == 0, "fb on: at the end of its bar it is the candidate");
    pl_note(0, 0, CT + 1000);
    check(fb_pick(&when) == -1 && when == CT + 1000 + 300000, "fb on: a higher node in backoff waits for its next");
    pl_rec(0)->bar_until = CT + 1000 + 400000;
    check(fb_pick(&when) == -1 && when == CT + 1000 + 300000, "fb on: a down node ignores the bar, waits for its next");
    g_pl_clock_ms = 0;
}

static void t_pool_fb_higher_pass_quiet(void) {
    /* catches: a passing node that was never down announced as answering again */
    all_alive();
    pool_new(1, POOL_BY_CONNECTION, 3);
    g_pl.slot[0].node = 1;
    g_pl.cf.failback = 1;
    memset(g_probes, 0, sizeof g_probes);
    check(!stdout_has(fb_probe0, NULL, "node_up") && g_probes[0] == 1,
          "fb on: a healthy higher node is probed and no node_up is sent for it");
}

static void t_pool_fb_worst_slot(void) {
    /* catches: the rank taken from the best live slot instead of the worst */
    all_alive();
    pool_new(2, POOL_BY_CONNECTION, 3);
    g_pl.slot[1].node = 2;
    g_pl.slot[1].up = 1;
    g_pl.cf.failback = 1;
    uint64_t when = 0;
    check(fb_pick(&when) == 1, "fb on: slots on nodes 0 and 2, node 1 ranks above the worst: candidate");
    g_pl.slot[1].node = 1;
    check(fb_pick(&when) == -1, "fb on: slots on nodes 0 and 1, node 2 ranks below both: none");
}

static void t_pool_fb_next(void) {
    /* catches: a candidate code that reads as publish, a candidate ahead of a due or kicked slot, or a publish behind a candidate */
    all_alive();
    pool_new(1, POOL_BY_CONNECTION, 3);
    g_pl.slot[0].node = 1;
    fb_mark_down(0);
    uint64_t now = pl_now_ms();
    g_pl.slot[0].due = now + 300;
    int c = -5;
    pthread_mutex_lock(&g_pl.mu);
    int a = pl_next(&c);
    g_pl.slot[0].due = now;
    int s = pl_next(&c);
    g_pl.slot[0].due = now + 300;
    g_pl.slot[0].kick = 1;
    int k = pl_next(&c);
    g_pl.slot[0].kick = 0;
    g_pl.pub = 1;
    int p = pl_next(&c);
    pthread_mutex_unlock(&g_pl.mu);
    check(a == PL_NEXT_FB, "fb next: no slot due, a due candidate: the candidate code");
    check(s == 0, "fb next: a due slot wins over the candidate");
    check(k == 0, "fb next: a kicked slot wins over the candidate");
    check(p == -1, "fb next: a publish request wins over the candidate");
}

static void t_pool_fb_next_cand(void) {
    /* catches: a candidate code without the candidate's index */
    all_alive();
    pool_new(1, POOL_BY_CONNECTION, 3);
    g_pl.slot[0].node = 2;
    fb_mark_down(1);
    g_pl.slot[0].due = pl_now_ms() + 300;
    int c = -5;
    pthread_mutex_lock(&g_pl.mu);
    int r = pl_next(&c);
    pthread_mutex_unlock(&g_pl.mu);
    check(r == PL_NEXT_FB && c == 1, "fb next: the candidate code names node 1");
}

static int g_fb_got = -9, g_fb_cand = -9;
static void *fb_next_thread(void *arg) {
    (void)arg;
    int c = -9;
    pthread_mutex_lock(&g_pl.mu);
    int i = pl_next(&c);
    pthread_mutex_unlock(&g_pl.mu);
    __atomic_store_n(&g_fb_cand, c, __ATOMIC_RELAXED);
    __atomic_store_n(&g_fb_got, i, __ATOMIC_RELEASE);
    return NULL;
}

static void t_pool_fb_next_wakes(void) {
    /* catches: the pool thread sleeping to the slot's due when a candidate's backoff ends first */
    all_alive();
    pool_new(1, POOL_BY_CONNECTION, 3);
    g_pl.slot[0].node = 1;
    fb_mark_down(0);
    uint64_t now = pl_now_ms();
    pthread_mutex_lock(&g_pl.mu);
    pl_note(0, 0, now);
    g_pl.cand[0].next = now + 200;
    g_pl.slot[0].due = now + 600000;
    pthread_mutex_unlock(&g_pl.mu);
    g_fb_got = -9;
    pthread_t t;
    pthread_create(&t, NULL, fb_next_thread, NULL);
    uint64_t t0 = pl_now_ms();
    while (__atomic_load_n(&g_fb_got, __ATOMIC_ACQUIRE) == -9 && pl_now_ms() - t0 < 2000) {
        struct timespec s = { 0, 5000000 };
        nanosleep(&s, NULL);
    }
    int got = __atomic_load_n(&g_fb_got, __ATOMIC_ACQUIRE);
    if (got == -9) {
        pthread_mutex_lock(&g_pl.mu);
        g_pl.slot[0].due = 0;
        pthread_cond_signal(&g_pl.cv);
        pthread_mutex_unlock(&g_pl.mu);
    }
    pthread_join(t, NULL);
    check(got == PL_NEXT_FB && __atomic_load_n(&g_fb_cand, __ATOMIC_RELAXED) == 0,
          "fb next: the pool thread wakes when the candidate's backoff ends");
}

static void t_pool_fb_prepass(void) {
    /* catches: a background probe without the TCP pre-pass, or a pre-pass failure not noted */
    memset(g_reach_ok, 1, sizeof g_reach_ok);
    g_pproto = &fr_proto;
    uint64_t b = CT;
    fb_node0_replaced(b);
    g_reach_ok[0] = 0;
    g_pl_clock_ms = b + 300000;
    memset(g_probes, 0, sizeof g_probes);
    g_reach_calls = 0;
    pl_fb_probe(0);
    static const int r0[1] = { 0 };
    check(g_reach_calls == 1 && reach_at_are(r0, 1) && g_probes[0] == 0 && fb_is_down(0) &&
              g_pl.cand[0].fails == 2 && g_pl.cand[0].last == b + 300000,
          "fb pre-pass: the node does not connect: no handshake, noted failed");
    g_reach_ok[0] = 1;
    g_pl_clock_ms = b + 300000 + 600000;
    pl_fb_probe(0);
    check(g_reach_calls == 2 && g_probes[0] == 1 && !fb_is_down(0), "fb pre-pass: it connects: probed and unmarked");
    g_pl_clock_ms = 0;
    g_pproto = &f_proto;
}

static uint64_t fb_first_pass(uint64_t b) {
    g_pool_fb = 1;
    fb_node0_replaced(b);
    g_pl_clock_ms = b + 300000;
    pl_fb_probe(0);
    return b + 300000;
}

static void fb_done(void) {
    g_pool_fb = 0;
    g_pl_clock_ms = 0;
    all_alive();
}

static int fb_drained_has(const struct pl_slot *sl, unsigned v) {
    unsigned want = (pl_gen_tag(v - 1u) << 2) | PL_CUT_NONE;
    for (int k = 0; k < PL_DRAINED; k++)
        if (sl->drained[k] == want) return 1;
    return 0;
}

static void t_pool_fb_move_waits(void) {
    /* catches: a passing higher node probed again at once instead of at the end of its 3-s confirmation */
    uint64_t t = fb_first_pass(CT);
    uint64_t when = 0;
    check(g_pl.slot[0].node == 1 && !fb_is_down(0) && fb_pick(&when) == -1 && when == t + 3000,
          "fb move: after a first pass the slot stays, node 0 waits 3 s");
    g_pl_clock_ms = t + 2999;
    check(fb_pick(&when) == -1, "fb move: not a millisecond before the confirmation");
    g_pl_clock_ms = t + 3000;
    check(fb_pick(&when) == 0, "fb move: at the confirmation time node 0 is picked again");
    fb_done();
}

static void t_pool_fb_move_waits_slow(void) {
    /* catches: the confirmation timed from before a slow first probe, so it runs back to back */
    g_pool_fb = 1;
    fb_node0_replaced(CT);
    g_pl_clock_ms = CT + 300000;
    g_hook_slow_node = 0;
    g_hook_slow_ms = 4000;
    pl_fb_probe(0);
    uint64_t when = 0;
    check(g_pl_clock_ms == CT + 304000 && g_pl.fb_cand == 0 && fb_pick(&when) == -1 && when == CT + 307000,
          "fb move: a first probe ending 4 s late: node 0 waits 3 s from its end");
    g_pl_clock_ms = CT + 306999;
    check(fb_pick(&when) == -1, "fb move: not a millisecond before 3 s after the slow probe");
    g_pl_clock_ms = CT + 307000;
    check(fb_pick(&when) == 0, "fb move: 3 s after the slow probe node 0 is picked again");
    fb_done();
}

static const int g_sel_102[] = { 1, 0, 2 };

static void t_pool_fb_swap_pending(void) {
    /* catches: a selection swap that keeps the pending candidate, so it is picked under the new order */
    uint64_t t = fb_first_pass(CT);
    g_pl_clock_ms = t + 3000;
    uint64_t when = 0;
    check(g_pl.fb_cand == 0 && fb_pick(&when) == 0, "fb swap pending: without a swap node 0 is picked at its time");
    fb_done();
    t = fb_first_pass(CT);
    pool_select(g_sel_102, 3);
    g_pl_clock_ms = t + 3000;
    check(g_pl.slot[0].node == 1 && g_pl.fb_cand == -1 && fb_pick(&when) == -1 && when == UINT64_MAX,
          "fb swap pending: node 0 moved below node 1: the swap drops it, never picked");
    fb_done();
}

static void t_pool_fb_move(void) {
    /* catches: no move on the second pass, a double generation bump, no drained entry, no take time, the stack not told, or the move not logged */
    uint64_t t = fb_first_pass(CT);
    unsigned g = g_pl.slot[0].gen;
    unsigned ep = __atomic_load_n(&g_nodes_epoch, __ATOMIC_ACQUIRE);
    g_pl_clock_ms = t + 3000;
    memset(g_probes, 0, sizeof g_probes);
    check(stderr_has(fb_probe0, NULL, "node n0 answers again — new connections go through it instead of n1"),
          "fb move: the move is logged with both nodes");
    const struct pl_slot *sl = &g_pl.slot[0];
    check(sl->node == 0 && sl->up && sl->gen == g + 1 && fb_drained_has(sl, g + 1) && g_probes[0] == 1 &&
              g_probes[1] == 0,
          "fb move: the second pass moves the slot to node 0, one generation, the old one drained");
    check(__atomic_load_n(&g_nodes_epoch, __ATOMIC_ACQUIRE) != ep, "fb move: the stack is told the nodes changed");
    check(sl->by_move && sl->took_at == t + 3000 && sl->due == t + 3000 + 60000 && !sl->fails && !sl->streak &&
              !sl->unproven,
          "fb move: the slot took node 0 by a move at the move's time, the slot's next check a full interval later");
    uint64_t when = 0;
    check(fb_pick(&when) == -1 && when == UINT64_MAX, "fb move: after the move nothing is picked again");
    fb_done();
}

static void t_pool_fb_move_flows(void) {
    /* catches: a move that resets the old node's connections, keeps them on the slot, or sends new ones to the old node */
    g_pool_fb = 1;
    fb_node0_replaced(CT);
    struct conn *a = pm_open(52300, 0x0b0b0b0cu);
    check(a && ((const struct pl_sess *)SESS(a))->node == &g_fn[1], "fb flows fixture: a connection on node 1");
    if (!a) { fb_done(); return; }
    struct flow_key ka = a->key;
    static unsigned char spare[PL_HDR + sizeof(struct fsess)];
    static unsigned char dst[PL_HDR + sizeof(struct fsess)];
    pl_clear(spare);
    pl_clear(dst);
    pthread_mutex_lock(&g_pl.mu);
    pl_bind((struct pl_sess *)spare, 0);
    pthread_mutex_unlock(&g_pl.mu);
    g_pl_clock_ms = CT + 300000;
    pl_fb_probe(0);
    g_pl_clock_ms = CT + 303000;
    pl_fb_probe(0);
    pm_sweep();
    struct conn *c = conn_find(&ka);
    check(c != NULL, "fb flows: the old node's connection is not reset");
    const struct pl_sess *ps = c ? SESS(c) : NULL;
    check(ps && ps->slot == -1 && ps->node == &g_fn[1], "fb flows: it keeps node 1 and leaves the slot");
    check(pl_match(&g_pl, dst, spare) == -1, "fb flows: a spare to the old node is not handed out");
    struct conn *n = pm_open(52301, 0x0b0b0b0cu);
    check(n && ((const struct pl_sess *)SESS(n))->node == &g_fn[0] && ((const struct pl_sess *)SESS(n))->slot == 0,
          "fb flows: a new connection takes node 0");
    if (n) conn_reset(n, &g_tun);
    if (c) conn_reset(c, &g_tun);
    pm_drain(NULL, NULL);
    fb_done();
}

static size_t q_long(unsigned char *out, unsigned char first, uint32_t version, unsigned char len) {
    size_t p = 0;
    out[p++] = first;
    out[p++] = (unsigned char)(version >> 24);
    out[p++] = (unsigned char)(version >> 16);
    out[p++] = (unsigned char)(version >> 8);
    out[p++] = (unsigned char)version;
    out[p++] = 8;
    for (int i = 0; i < 8; i++) out[p++] = (unsigned char)(0x10 + i);
    out[p++] = 0;
    out[p++] = 0;
    out[p++] = 0x40;
    out[p++] = len;
    for (int i = 0; i < 20; i++) out[p++] = 0xaa;
    return p;
}

static void t_quic_flag_v1_initial(void) {
    unsigned char b[64];
    size_t n = q_long(b, 0xc3, 0x00000001u, 20);
    check(n == 38 && dsyq_is_initial(b, n) == 1, "quic flag: a v1 Initial (type 00) is QUIC");
    check(dsyq_is_initial(b, n - 1) == 0, "quic flag: a v1 Initial one byte short of its length is not");
    b[0] = 0xd3;
    check(dsyq_is_initial(b, n) == 0, "quic flag: a v1 0-RTT (type 01) is not an Initial");
}

static void t_quic_flag_v2_initial(void) {
    unsigned char b[64];
    size_t n = q_long(b, 0xd3, 0x6b3343cfu, 20);
    check(dsyq_is_initial(b, n) == 1, "quic flag: a v2 Initial (type 01) is QUIC");
    b[0] = 0xc3;
    check(dsyq_is_initial(b, n) == 0, "quic flag: v2 with type 00 (its Retry) is not an Initial");
}

static void t_quic_flag_draft29(void) {
    unsigned char b[64];
    size_t n = q_long(b, 0xc3, 0xff00001du, 20);
    check(dsyq_is_initial(b, n) == 1, "quic flag: a draft-29 Initial is QUIC");
}

static void t_quic_flag_short_header_not_quic(void) {
    unsigned char b[64];
    b[0] = 0x43;
    for (int i = 1; i < 40; i++) b[i] = (unsigned char)i;
    check(dsyq_is_initial(b, 40) == 0, "quic flag: a short-header packet is not an Initial");
}

static void t_quic_flag_garbage_not_quic(void) {
    static const unsigned char dns[] = { 0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                                         0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0x03, 'c', 'o', 'm', 0x00,
                                         0x00, 0x01, 0x00, 0x01 };
    unsigned char b[64];
    check(dsyq_is_initial(dns, sizeof dns) == 0, "quic flag: a DNS query is not QUIC");
    size_t n = q_long(b, 0xc3, 0x00000002u, 20);
    check(dsyq_is_initial(b, n) == 0, "quic flag: an unknown version is not QUIC");
    n = q_long(b, 0xc3, 0x00000000u, 20);
    check(dsyq_is_initial(b, n) == 0, "quic flag: version negotiation is not an Initial");
    n = q_long(b, 0xc3, 0x00000001u, 19);
    check(dsyq_is_initial(b, n - 1) == 0, "quic flag: a length under 20 is not an Initial");
    check(dsyq_is_initial(b, 6) == 0 && dsyq_is_initial(b, 0) == 0, "quic flag: a stump is not QUIC");
}

#define CUT_DST 0x0b0b0b0du

static struct conn *cut_udp(uint16_t sport, const unsigned char *d, size_t n) {
    struct flow_key k = pm_key(sport, CUT_DST);
    k.proto = 17;
    udp_packet(&g_tun, NULL, &k, d, n, 0);
    struct conn *c = conn_find(&k);
    if (!c) return NULL;
    for (int i = 0; i < 3000 && !__atomic_load_n(&c->done, __ATOMIC_ACQUIRE); i++) {
        struct timespec ts = { 0, 1000000 };
        nanosleep(&ts, NULL);
    }
    if (!__atomic_load_n(&c->done, __ATOMIC_ACQUIRE) || conn_ready(c, &g_tun)) return NULL;
    pm_drain(NULL, NULL);
    return conn_find(&k);
}

static void cut_slot0(int cut) {
    pthread_mutex_lock(&g_pl.mu);
    if (cut) pl_hand_cut(&g_pl.slot[0], 1);
    else pl_hand(&g_pl.slot[0], 1);
    pthread_mutex_unlock(&g_pl.mu);
    stack_nodes_changed();
}

static void cut_clear(void) {
    while (g_live_n) conn_reset(&g_conns[g_live[0]], &g_tun);
    pm_drain(NULL, NULL);
    all_alive();
}

static void t_pool_cut_resets_tcp(void) {
    all_alive();
    pool_new(1, POOL_BY_CONNECTION, 3);
    struct conn *a = pm_open(52400, CUT_DST);
    check(a && ((const struct pl_sess *)SESS(a))->node == &g_fn[0], "cut tcp fixture: a connection on node 0");
    if (!a) return;
    struct flow_key ka = a->key;
    cut_slot0(1);
    pm_sweep();
    unsigned fl;
    pm_drain(&fl, NULL);
    check(!conn_find(&ka) && (fl & TCP_RST), "cut: a TCP connection of the old node gets RST");
    cut_clear();
}

static void t_pool_cut_resets_quic(void) {
    all_alive();
    pool_new(1, POOL_BY_CONNECTION, 3);
    unsigned char b[64];
    size_t n = q_long(b, 0xc3, 0x00000001u, 20);
    struct conn *q = cut_udp(52401, b, n);
    check(q && ((const struct pl_sess *)SESS(q))->quic == 1 && ((const struct pl_sess *)SESS(q))->udp == 1,
          "cut quic fixture: a flow opened by a v1 Initial is marked QUIC");
    if (!q) return;
    struct flow_key kq = q->key;
    cut_slot0(1);
    pm_sweep();
    check(!conn_find(&kq), "cut: a QUIC flow of the old node is reset");
    cut_clear();
}

static void t_pool_cut_keeps_udp(void) {
    all_alive();
    pool_new(1, POOL_BY_CONNECTION, 3);
    struct conn *u = cut_udp(52402, (const unsigned char *)"ping", 4);
    check(u && ((const struct pl_sess *)SESS(u))->quic == 0 && ((const struct pl_sess *)SESS(u))->udp == 1,
          "cut udp fixture: a flow opened by a plain datagram is not QUIC");
    if (!u) return;
    struct flow_key ku = u->key;
    cut_slot0(1);
    pm_sweep();
    struct conn *c = conn_find(&ku);
    const struct pl_sess *ps = c ? SESS(c) : NULL;
    check(ps && ps->slot == -1 && ps->node == &g_fn[0], "cut: a plain UDP flow finishes on the old node");
    cut_clear();
}

static void t_pool_hand_uncut_keeps_all(void) {
    all_alive();
    pool_new(1, POOL_BY_CONNECTION, 3);
    unsigned char b[64];
    size_t n = q_long(b, 0xd3, 0x6b3343cfu, 20);
    struct conn *a = pm_open(52403, CUT_DST);
    struct conn *q = cut_udp(52404, b, n);
    struct conn *u = cut_udp(52405, (const unsigned char *)"ping", 4);
    check(a && q && u && ((const struct pl_sess *)SESS(q))->quic == 1,
          "uncut fixture: TCP, QUIC and UDP flows on node 0");
    if (!a || !q || !u) {
        cut_clear();
        return;
    }
    struct flow_key ka = a->key, kq = q->key, ku = u->key;
    struct xc_ref r = { &g_fn[0], 0, g_pl.slot[0].gen };
    cut_slot0(0);
    pm_sweep();
    int kept = 1;
    struct flow_key ks[3] = { ka, kq, ku };
    for (int i = 0; i < 3; i++) {
        struct conn *c = conn_find(&ks[i]);
        const struct pl_sess *ps = c ? SESS(c) : NULL;
        kept &= ps && ps->slot == -1 && ps->node == &g_fn[0];
    }
    check(kept, "uncut hand: TCP, QUIC and UDP flows all finish on the old node");
    check(pool_ref_stale(&r) == 0, "uncut hand: the old node's link is not stale");
    cut_clear();
}

static void t_pool_dead_resets_udp(void) {
    all_alive();
    pool_new(1, POOL_BY_CONNECTION, 3);
    struct conn *u = cut_udp(52406, (const unsigned char *)"ping", 4);
    check(u != NULL, "dead udp fixture: a plain UDP flow on node 0");
    if (!u) return;
    struct flow_key ku = u->key;
    g_fn[0].alive = 0;
    pl_check(0);
    pl_check(0);
    check(g_pl.slot[0].node != 0, "dead udp fixture: node 0 replaced");
    pm_sweep();
    check(!conn_find(&ku), "dead node: a plain UDP flow is reset too");
    cut_clear();
}

static struct conn *cut_pending(uint16_t sport) {
    pm_send(sport, CUT_DST, 1000, 0, TCP_SYN, NULL, 0);
    struct flow_key k = pm_key(sport, CUT_DST);
    struct conn *c = conn_find(&k);
    if (!c || !c->pending) return NULL;
    for (int i = 0; i < 3000 && !__atomic_load_n(&c->done, __ATOMIC_ACQUIRE); i++) {
        struct timespec ts = { 0, 1000000 };
        nanosleep(&ts, NULL);
    }
    return __atomic_load_n(&c->done, __ATOMIC_ACQUIRE) ? c : NULL;
}

static void t_pool_cut_pending_connect_resets(void) {
    all_alive();
    pool_new(1, POOL_BY_CONNECTION, 3);
    struct conn *c = cut_pending(52407);
    check(c != NULL, "cut pending fixture: a TCP connect done but not ready");
    if (!c) return;
    struct flow_key k = c->key;
    pm_drain(NULL, NULL);
    cut_slot0(1);
    int r = conn_ready(c, &g_tun);
    unsigned fl;
    pm_drain(&fl, NULL);
    check(r == 1 && !conn_find(&k) && (fl & TCP_RST), "cut: a TCP connect pending at the cut gets RST");
    cut_clear();
    pool_new(1, POOL_BY_CONNECTION, 3);
    c = cut_pending(52408);
    check(c != NULL, "uncut pending fixture: a TCP connect done but not ready");
    if (!c) return;
    k = c->key;
    cut_slot0(0);
    r = conn_ready(c, &g_tun);
    check(r == 0 && conn_find(&k) != NULL, "uncut hand: a TCP connect pending at the hand goes on");
    cut_clear();
}

static void t_pool_fb_second_fails(void) {
    /* catches: a failed second probe that moves anyway, is not noted, or leaves the node due at once */
    uint64_t t = fb_first_pass(CT);
    unsigned g = g_pl.slot[0].gen;
    g_fn[0].alive = 0;
    g_pl_clock_ms = t + 3000;
    pl_fb_probe(0);
    uint64_t when = 0;
    check(g_pl.slot[0].node == 1 && g_pl.slot[0].gen == g && g_pl.cand[0].fails == 1 &&
              g_pl.cand[0].next == t + 3000 + 300000 && fb_pick(&when) == -1 && when == t + 3000 + 300000,
          "fb second fails: the slot stays, node 0 waits 5 min");
    g_fn[0].alive = 1;
    g_pl_clock_ms = t + 3000 + 300000;
    check(fb_pick(&when) == 0, "fb second fails: after its backoff node 0 is picked");
    pl_fb_probe(0);
    g_pl_clock_ms = t + 3000 + 303000;
    pl_fb_probe(0);
    check(g_pl.slot[0].node == 0 && g_pl.slot[0].gen == g + 1, "fb second fails: two passes later it moves");
    fb_done();
}

static void t_pool_fb_second_fails_net(void) {
    uint64_t t = fb_first_pass(CT);
    g_fn[0].alive = 0;
    g_pl_clock_ms = t + 3000;
    g_hook_net_node = 0;
    pl_fb_probe(0);
    check(g_hook_net_node == -1 && g_pl.cand[0].fails == 1 && g_pl.cand[0].next == t + 3000 && fb_is_down(0),
          "fb second fails net: a net during the confirming probe keeps node 0 due");
    g_hook_net_node = -1;
    fb_done();
}

static void t_pool_fb_swap_between(void) {
    /* catches: a move after the selection changed between the passes, or a pending candidate left behind */
    uint64_t t = fb_first_pass(CT);
    pool_select(g_sel_012, 3);
    unsigned g = g_pl.slot[0].gen;
    check(g_pl.fb_cand == -1, "fb swap: a new selection between the passes drops the candidate");
    g_pl_clock_ms = t + 3000;
    uint64_t when = 0;
    check(fb_pick(&when) == 0, "fb swap: node 0 starts over under the new selection");
    pl_fb_probe(0);
    check(g_pl.slot[0].node == 1 && g_pl.slot[0].gen == g && g_pl.fb_cand == 0,
          "fb swap: its probe after the swap is a first pass: no move");
    g_pl_clock_ms = t + 6000;
    pl_fb_probe(0);
    check(g_pl.slot[0].node == 0 && g_pl.slot[0].gen == g + 1, "fb swap: under one selection it moves");
    fb_done();
}

static void t_pool_fb_swap_in_move(void) {
    /* catches: a move after the selection changed during the confirming probe */
    uint64_t t = fb_first_pass(CT);
    unsigned g = g_pl.slot[0].gen;
    g_pl_clock_ms = t + 3000;
    pl_fb_probe(0);
    check(g_pl.slot[0].node == 0 && g_pl.slot[0].gen == g + 1, "fb swap in move: without a swap the second probe moves");
    fb_done();
    t = fb_first_pass(CT);
    g = g_pl.slot[0].gen;
    g_hook_node = 0;
    g_hook_sel = g_sel_012;
    g_hook_n = 3;
    g_pl_clock_ms = t + 3000;
    pl_fb_probe(0);
    check(g_hook_node == -1 && g_pl.slot[0].node == 1 && g_pl.slot[0].gen == g && g_pl.fb_cand == -1,
          "fb swap in move: a swap during the second probe: no move, the candidate dropped");
    fb_done();
}

static void t_pool_fb_dead_between(void) {
    /* catches: a move onto a slot that died between the passes, or a second hand-over of a slot that refilled */
    uint64_t t = fb_first_pass(CT);
    unsigned g = g_pl.slot[0].gen;
    g_pl.slot[0].up = 0;
    g_pl_clock_ms = t + 3000;
    pl_fb_probe(0);
    check(g_pl.slot[0].node == 1 && !g_pl.slot[0].up && g_pl.slot[0].gen == g && g_pl.fb_cand == -1,
          "fb dead: a slot down at the second pass: no move, the candidate dropped");
    g_pl.slot[0].up = 1;
    pl_fb_probe(0);
    g_pl_clock_ms = t + 6000;
    pl_fb_probe(0);
    check(g_pl.slot[0].node == 0 && g_pl.slot[0].up && g_pl.slot[0].gen == g + 1,
          "fb dead: the same slot up: it moves");
    t = fb_first_pass(CT);
    g_fn[1].alive = 0;
    pl_check(0);
    pl_check(0);
    g = g_pl.slot[0].gen;
    check(g_pl.slot[0].node == 0 && g_pl.slot[0].up, "fb dead: node 1 dies, the slot refills with node 0");
    g_pl_clock_ms = t + 3000;
    pl_fb_probe(0);
    check(g_pl.slot[0].node == 0 && g_pl.slot[0].gen == g && g_pl.fb_cand == -1,
          "fb dead: the second pass finds node 0 taken and the generation moved: nothing changes");
    fb_done();
}

static void t_pool_fb_gen_between(void) {
    /* catches: a move onto a slot whose node died and came back between the passes */
    uint64_t t = fb_first_pass(CT);
    unsigned g = g_pl.slot[0].gen;
    g_fn[0].alive = g_fn[1].alive = g_fn[2].alive = 0;
    pl_check(0);
    pl_check(0);
    g_fn[1].alive = 1;
    pl_check(0);
    g_fn[0].alive = g_fn[2].alive = 1;
    unsigned g2 = g_pl.slot[0].gen;
    check(g_pl.slot[0].node == 1 && g_pl.slot[0].up && g2 != g, "fb gen fixture: node 1 died and holds the slot again");
    g_pl_clock_ms = t + 3000;
    pl_fb_probe(0);
    check(g_pl.slot[0].node == 1 && g_pl.slot[0].gen == g2 && g_pl.fb_cand == -1,
          "fb gen: another generation at the second pass: no move, the candidate dropped");
    fb_done();
}

static void t_pool_fb_taken_between(void) {
    /* catches: a move onto a candidate another slot took between the passes */
    g_pool_fb = 1;
    all_alive();
    pool_new(2, POOL_BY_CONNECTION, 4);
    g_pl_clock_ms = CT;
    pl_check(1);
    g_fn[0].alive = 0;
    pl_check(0);
    pl_check(0);
    g_fn[0].alive = 1;
    g_pl_clock_ms = CT + 300000;
    pl_fb_probe(0);
    unsigned g0 = g_pl.slot[0].gen;
    g_fn[1].alive = 0;
    pl_check(1);
    pl_check(1);
    g_fn[1].alive = 1;
    check(g_pl.slot[0].node == 2 && g_pl.slot[0].gen == g0 && g_pl.slot[1].node == 0,
          "fb taken fixture: the other slot took node 0, the slot on node 2 unchanged");
    g_pl_clock_ms = CT + 303000;
    pl_fb_probe(0);
    check(g_pl.slot[0].node == 2 && g_pl.slot[0].gen == g0 && g_pl.slot[1].node == 0 && g_pl.fb_cand == -1,
          "fb taken: the second pass finds node 0 taken: no move");
    fb_done();
}

static void t_pool_fb_worst_moves(void) {
    /* catches: the move taken by the first slot or the best one instead of the worst */
    g_pool_fb = 1;
    all_alive();
    pool_new(2, POOL_BY_CONNECTION, 4);
    g_pl_clock_ms = CT;
    pl_check(1);
    g_fn[0].alive = 0;
    pl_check(0);
    pl_check(0);
    g_fn[0].alive = 1;
    check(g_pl.slot[0].node == 2 && g_pl.slot[1].node == 1, "fb -A 2 fixture: slots on nodes 2 and 1");
    unsigned g0 = g_pl.slot[0].gen, g1 = g_pl.slot[1].gen;
    g_pl_clock_ms = CT + 300000;
    uint64_t when = 0;
    check(fb_pick(&when) == 0, "fb -A 2: node 0 is the candidate");
    pl_fb_probe(0);
    g_pl_clock_ms = CT + 303000;
    pl_fb_probe(0);
    check(g_pl.slot[0].node == 0 && g_pl.slot[0].gen == g0 + 1 && g_pl.slot[1].node == 1 && g_pl.slot[1].gen == g1,
          "fb -A 2: the slot on node 2 moves to node 0, the slot on node 1 stays");
    fb_done();
}

static int fb_v6_move(int ok0) {
    g_pool_fb = 1;
    all_alive();
    memset(g_v6ok, 0, sizeof g_v6ok);
    g_v6ok[0] = ok0;
    g_v6ok[1] = 1;
    pool_new6(1, POOL_BY_CONNECTION, 2, 1);
    g_pl_clock_ms = CT;
    g_fn[0].alive = 0;
    pl_check(0);
    pl_check(0);
    g_fn[0].alive = 1;
    int fixture = g_pl.slot[0].node == 1 && g_pl.slot[0].v6;
    memset(g_probes6, 0, sizeof g_probes6);
    g_v6cb_last = -1;
    g_pl_clock_ms = CT + 300000;
    pl_fb_probe(0);
    g_pl_clock_ms = CT + 303000;
    pl_fb_probe(0);
    int r = fixture && g_pl.slot[0].node == 0 && g_probes6[0] == 1 && g_pl.slot[0].v6 == ok0 &&
            g_pl.slot[0].skip6 == PL_GAP6 - 1 && g_v6cb_last == (ok0 ? -1 : 0);
    memset(g_v6ok, 0, sizeof g_v6ok);
    fb_done();
    return r;
}

static void t_pool_fb_move_v6(void) {
    /* catches: a moved slot keeping the old node's IPv6 flag, or the candidate's IPv6 not probed in the confirmation */
    check(fb_v6_move(0), "fb v6: a candidate without IPv6: the moved slot carries none");
    check(fb_v6_move(1), "fb v6: a candidate with IPv6: the moved slot carries it");
}

static uint64_t fb_moved(void) {
    uint64_t t = fb_first_pass(CT);
    g_pl_clock_ms = t + 3000;
    pl_fb_probe(0);
    return t + 3000;
}

static void fb_kill_at(uint64_t at, int unproven) {
    g_pl_clock_ms = at;
    if (unproven) {
        g_pl.slot[0].kick = 1;
        g_pl.slot[0].unproven = 1;
        pl_check(0);
        return;
    }
    g_fn[0].alive = 0;
    pl_check(0);
    pl_check(0);
    g_fn[0].alive = 1;
}

static uint32_t fb_strikes_after(uint64_t off, int unproven, uint64_t *bar) {
    uint64_t m = fb_moved();
    fb_kill_at(m + off, unproven);
    uint32_t s = g_pl.slot[0].node == 1 ? g_pl.cand[0].strikes : 99;
    *bar = g_pl.cand[0].bar_until - (m + off);
    fb_done();
    return s;
}

static void t_pool_fb_strike_window(void) {
    /* catches: a strike outside 1800 s of a move, none inside it, or the unproven path left without strikes */
    uint64_t bar = 0;
    check(fb_strikes_after(600000, 0, &bar) == 1 && bar == 300000, "fb strike: death 10 min after a move bars 5 min");
    check(fb_strikes_after(1799999, 0, &bar) == 1, "fb strike: death just inside 30 min strikes");
    check(fb_strikes_after(1800000, 0, &bar) == 0, "fb strike: death at 30 min after the move does not");
    check(fb_strikes_after(600000, 1, &bar) == 1 && bar == 300000, "fb strike: unproven 10 min after a move bars 5 min");
    check(fb_strikes_after(1800000, 1, &bar) == 0, "fb strike: unproven 30 min after the move does not");
}

static void t_pool_fb_strike_second(void) {
    /* catches: a second strike not doubling the bar, a down node moved onto through its bar, or the bar never ending */
    uint64_t m1 = fb_moved();
    uint64_t d1 = m1 + 600000;
    fb_kill_at(d1, 0);
    g_pl_clock_ms = d1 + 300000;
    uint64_t when = 0;
    check(fb_pick(&when) == 0, "fb strike 2: node 0 down, its backoff over: picked");
    pl_fb_probe(0);
    g_pl_clock_ms = d1 + 303000;
    pl_fb_probe(0);
    uint64_t m2 = d1 + 303000;
    check(g_pl.slot[0].node == 0 && g_pl.slot[0].took_at == m2, "fb strike 2: the bar of 5 min over, it moves again");
    uint64_t d2 = m2 + 600000;
    fb_kill_at(d2, 0);
    check(g_pl.cand[0].strikes == 2 && g_pl.cand[0].bar_until == d2 + 600000, "fb strike 2: a second death bars 10 min");
    g_pl_clock_ms = d2 + 300000;
    check(fb_pick(&when) == 0, "fb strike 2: down, its backoff over: probed despite the bar");
    pl_fb_probe(0);
    check(!fb_is_down(0) && g_pl.fb_cand == -1 && g_pl.slot[0].node == 1 && fb_pick(&when) == -1 &&
              when == d2 + 600000,
          "fb strike 2: it answers, is unmarked, but no move until the bar ends");
    g_pl_clock_ms = d2 + 600000;
    check(fb_pick(&when) == 0, "fb strike 2: at the end of the bar it is the candidate");
    pl_fb_probe(0);
    g_pl_clock_ms = d2 + 603000;
    pl_fb_probe(0);
    check(g_pl.slot[0].node == 0, "fb strike 2: and it moves");
    fb_done();
}

static void t_pool_fb_strike_clear(void) {
    /* catches: strikes cleared by a plain pass, by a live check before 30 min held, or never */
    uint64_t m1 = fb_moved();
    uint64_t d1 = m1 + 600000;
    fb_kill_at(d1, 0);
    uint64_t bar = g_pl.cand[0].bar_until;
    g_pl_clock_ms = d1 + 300000;
    pl_fb_probe(0);
    check(g_pl.cand[0].strikes == 1 && g_pl.cand[0].bar_until == bar && g_pl.cand[0].fails == 0,
          "fb clear: a plain pass leaves the strikes and the bar");
    g_pl_clock_ms = d1 + 303000;
    pl_fb_probe(0);
    uint64_t m2 = d1 + 303000;
    g_pl_clock_ms = m2 + 1799999;
    pl_check(0);
    check(g_pl.slot[0].node == 0 && g_pl.cand[0].strikes == 1, "fb clear: a live check before 30 min keeps them");
    g_pl_clock_ms = m2 + 1800000;
    pl_check(0);
    check(g_pl.slot[0].node == 0 && g_pl.cand[0].strikes == 0, "fb clear: a live check at 30 min held clears them");
    fb_done();
}

static uint64_t fb_refill_take(void) {
    uint64_t m = fb_moved();
    fb_kill_at(m + 1000, 0);
    int fixture = g_pl.slot[0].node == 1 && g_pl.cand[0].strikes == 1;
    uint64_t r = m + 2000;
    g_pl_clock_ms = r;
    g_fn[1].alive = g_fn[2].alive = 0;
    pl_check(0);
    pl_check(0);
    g_fn[1].alive = g_fn[2].alive = 1;
    return fixture && g_pl.slot[0].node == 0 && g_pl.slot[0].up ? r : 0;
}

static void t_pool_fb_strike_refill(void) {
    /* catches: a strike for a death on a node the slot took back by a refill, keyed on the last move */
    uint64_t r = fb_refill_take();
    check(r != 0, "fb refill fixture: node 0 struck once, then a refill puts it back on the slot");
    fb_kill_at(r + 600000, 0);
    check(g_pl.slot[0].node != 0 && g_pl.cand[0].strikes == 1,
          "fb refill: it dies 10 min after the refill took it: no strike");
    fb_done();
}

static void t_pool_fb_clear_refill(void) {
    /* catches: strikes cleared by the time since the last move instead of since the slot took the node */
    uint64_t r = fb_refill_take();
    g_pl_clock_ms = r + 1799999;
    pl_check(0);
    check(r && g_pl.slot[0].node == 0 && g_pl.cand[0].strikes == 1, "fb refill: held 1799999 ms since the refill: strikes kept");
    g_pl_clock_ms = r + 1800000;
    pl_check(0);
    check(r && g_pl.slot[0].node == 0 && g_pl.cand[0].strikes == 0, "fb refill: held 1800 s since the refill: strikes cleared");
    fb_done();
}

static void fb_wake0(void) {
    static const int w0[1] = { 0 };
    pool_wake(w0, 1);
}

static void fb_backoff_higher(void) {
    g_pool_fb = 1;
    fb_node0_replaced(CT);
    pthread_mutex_lock(&g_pl.mu);
    pl_unmark_down(0);
    pthread_mutex_unlock(&g_pl.mu);
    g_pl_clock_ms = CT + 1000;
}

static void t_pool_fb_wake(void) {
    /* catches: a wake that does not clear a higher node's backoff, touches a live slot, or leads to no move */
    fb_backoff_higher();
    uint64_t when = 0;
    check(g_pl.slot[0].node == 1 && fb_pick(&when) == -1 && when == CT + 300000,
          "fb wake fixture: node 0 above the slot's node waits for its backoff");
    unsigned g = g_pl.slot[0].gen;
    uint64_t due = g_pl.slot[0].due;
    fb_wake0();
    check(fb_pick(&when) == 0, "fb wake: a hand check makes node 0 the candidate at once");
    check(g_pl.slot[0].node == 1 && g_pl.slot[0].up && g_pl.slot[0].gen == g && g_pl.slot[0].due == due,
          "fb wake: the live slot is left as it was");
    pl_fb_probe(0);
    g_pl_clock_ms = CT + 4000;
    pl_fb_probe(0);
    check(g_pl.slot[0].node == 0 && g_pl.slot[0].gen == g + 1, "fb wake: 3 s later the slot moves to node 0");
    fb_done();
}

static void t_pool_fb_wake_barred(void) {
    /* catches: a wake that clears the strikes or lets a barred node through */
    fb_backoff_higher();
    pl_rec(0)->strikes = 1;
    pl_rec(0)->bar_until = CT + 1000 + 300000;
    fb_wake0();
    uint64_t when = 0;
    check(fb_pick(&when) == -1 && when == CT + 1000 + 300000 && g_pl.cand[0].strikes == 1,
          "fb wake: a barred node waits for its bar, its strikes kept");
    g_pl_clock_ms = CT + 1000 + 300000;
    check(fb_pick(&when) == 0, "fb wake: at the end of the bar it is the candidate");
    fb_done();
}

static void t_pool_check_event_passing(void) {
    all_alive();
    g_f_hs = 12;
    g_f_ttfb = 34;
    pool_new(1, POOL_BY_CONNECTION, 2);
    char ev[4096];
    int s0 = 0;
    ev_cap(ev_check_slot, &s0, ev, sizeof ev);
    check(!strcmp(ev, "{\"type\":\"check\",\"node\":\"n0\",\"index\":0,\"ok\":true,\"handshake_ms\":12,"
                      "\"first_byte_ms\":34}\n"),
          "check event: a passing slot check sends one line with the probe's timings");
    g_f_hs = g_f_ttfb = -1;
}

static void t_pool_check_event_failing_and_replacement(void) {
    all_alive();
    g_f_hs = 5;
    g_f_ttfb = 9;
    pool_new(1, POOL_BY_CONNECTION, 3);
    g_fn[0].alive = 0;
    char ev[4096];
    int s0 = 0;
    ev_cap(ev_check_slot, &s0, ev, sizeof ev);
    check(!strcmp(ev, "{\"type\":\"check\",\"node\":\"n0\",\"index\":0,\"ok\":false,\"handshake_ms\":-1,"
                      "\"first_byte_ms\":-1,\"why\":\"test node is silent\",\"code\":\"target_no_data\"}\n"),
          "check event: a failing check sends ok false with the reason and no timings");
    ev_cap(ev_check_slot, &s0, ev, sizeof ev);
    const char *down = strstr(ev, "{\"type\":\"check\",\"node\":\"n0\",\"index\":0,\"ok\":false,");
    const char *rep = strstr(ev, "{\"type\":\"check\",\"node\":\"n1\",\"index\":1,\"ok\":true,\"handshake_ms\":5,"
                                 "\"first_byte_ms\":9}\n");
    check(down && rep && down < rep && count_in(ev, "\"type\":\"check\"") == 2,
          "check event: the dying node's check, then the replacement's under its own index");
    g_f_hs = g_f_ttfb = -1;
    all_alive();
}

static void t_pool_check_event_prepass(void) {
    all_alive();
    memset(g_reach_ok, 1, sizeof g_reach_ok);
    g_reach_ok[1] = 0;
    g_pproto = &fr_proto;
    pool_new(1, POOL_BY_CONNECTION, 3);
    g_fn[0].alive = 0;
    char ev[4096];
    int s0 = 0;
    pl_check(0);
    ev_cap(ev_check_slot, &s0, ev, sizeof ev);
    check(strstr(ev, "{\"type\":\"check\",\"node\":\"n1\",\"index\":1,\"ok\":false,\"handshake_ms\":-1,"
                     "\"first_byte_ms\":-1,\"why\":\"node refused the TCP connection (nothing listens on that "
                     "port)\",\"code\":\"tcp_refused\"}\n") != NULL &&
              strstr(ev, "\"node\":\"n2\",\"index\":2,\"ok\":true") != NULL,
          "check event: a candidate the pre-pass could not connect is reported failed with the connect's reason");
    int c = 1;
    ev_cap(ev_fb_probe, &c, ev, sizeof ev);
    check(!strcmp(ev, "{\"type\":\"check\",\"node\":\"n1\",\"index\":1,\"ok\":false,\"handshake_ms\":-1,"
                      "\"first_byte_ms\":-1,\"why\":\"node refused the TCP connection (nothing listens on that "
                      "port)\",\"code\":\"tcp_refused\"}\n"),
          "check event: a failback probe stopped by the pre-pass is reported failed");
    c = 0;
    g_fn[0].alive = 1;
    g_reach_ok[0] = 1;
    ev_cap(ev_fb_probe, &c, ev, sizeof ev);
    check(strstr(ev, "{\"type\":\"check\",\"node\":\"n0\",\"index\":0,\"ok\":true,\"handshake_ms\":-1,"
                     "\"first_byte_ms\":-1}\n") != NULL && count_in(ev, "\"type\":\"check\"") == 1,
          "check event: a failback probe that passes is reported once");
    g_reach_ok[1] = 0;
    g_reach_dns = 1;
    c = 1;
    ev_cap(ev_fb_probe, &c, ev, sizeof ev);
    check(!strcmp(ev, "{\"type\":\"check\",\"node\":\"n1\",\"index\":1,\"ok\":false,\"handshake_ms\":-1,"
                      "\"first_byte_ms\":-1,\"why\":\"name did not resolve\",\"code\":\"dns\"}\n"),
          "check event: a name the pre-pass could not resolve says so, with code dns");
    g_reach_dns = -1;
    g_pproto = &f_proto;
    all_alive();
}

static void t_pool_check_event_not_for_v6(void) {
    all_alive();
    g_v6ok[0] = g_v6ok[1] = 1;
    g_pproto = &f6_proto;
    pool_new(1, POOL_BY_CONNECTION, 3);
    char ev[4096];
    int s0 = 0;
    int p6 = g_probes6[0];
    ev_cap(ev_check_slot, &s0, ev, sizeof ev);
    check(g_probes6[0] == p6 + 1 && count_in(ev, "\"type\":\"check\"") == 1,
          "check event: the IPv6 check after a passing one sends nothing");
    int c = 1;
    p6 = g_probes6[1];
    ev_cap(ev_fb_move, &c, ev, sizeof ev);
    check(g_probes6[1] == p6 + 1 && count_in(ev, "\"type\":\"check\"") == 1,
          "check event: the move's inline IPv6 check sends nothing");
    g_v6ok[0] = g_v6ok[1] = 0;
    g_pproto = &f_proto;
}

static const char *const g_su[3] = { "http://a.test/", "http://b.test/", "http://c.test/" };

static void svc_urls_from(const char *const *u, size_t n, int interval_s) {
    char why[128];
    svc_set(u, n, why, sizeof why);
    pool_svc_changed(interval_s);
}

static void svc_urls(size_t n) { svc_urls_from(g_su, n, 300); }

static void svc_start(int active, int ncand) {
    all_alive();
    memset(g_svc_v, 0, sizeof g_svc_v);
    memset(g_svc_gets, 0, sizeof g_svc_gets);
    g_svc_slow_ms = 0;
    svc_urls(0);
    pool_new(active, POOL_BY_CONNECTION, ncand);
    g_pl_clock_ms = CT;
    for (int i = 0; i < g_pl.n; i++) g_pl.slot[i].due = CT + 60000;
}

static void svc_end(void) {
    svc_urls(0);
    memset(g_svc_v, 0, sizeof g_svc_v);
    g_svc_slow_ms = 0;
    g_pool_fb = 0;
    g_pl_clock_ms = 0;
    all_alive();
}

static void svc_bits(int c, unsigned known, unsigned pass) {
    pthread_mutex_lock(&g_pl.mu);
    struct pl_cand *r = pl_rec(c);
    r->svc_known = (uint16_t)known;
    r->svc_pass = (uint16_t)pass;
    pthread_mutex_unlock(&g_pl.mu);
}

static const int g_hsel_102[] = { 1, 0, 2 };
static const int g_hsel_201[] = { 2, 0, 1 };
static const int g_hsel_3012[] = { 3, 0, 1, 2 };

static int hand_due(void) {
    pthread_mutex_lock(&g_pl.mu);
    int c = pl_hand_due_locked();
    pthread_mutex_unlock(&g_pl.mu);
    return c;
}

static void hand_take1(void *arg) {
    (void)arg;
    pl_hand_take(1);
}

static int g_hand_logged;

static void hand_take1_logged(void *arg) {
    g_hand_logged = stderr_has(hand_take1, arg, "node n1 chosen by hand — new connections go through it instead of n0");
}

static void hand_end(void) {
    pool_first(-1);
    g_f_probe_cb = NULL;
    g_pl.cf.select = POOL_SELECT_ORDER;
    fb_done();
}

static void t_pool_hand_waits_until_ranked_first(void) {
    all_alive();
    pool_new(1, POOL_BY_CONNECTION, 3);
    pool_first(1);
    check(hand_due() == -1, "hand: node 1 behind node 0 in the order is not due");
    pool_select(g_hsel_102, 3);
    check(hand_due() == 1, "hand: once the order puts node 1 first it is due");
    pthread_mutex_lock(&g_pl.mu);
    int c = -1, r = pl_next(&c);
    pthread_mutex_unlock(&g_pl.mu);
    check(r == PL_NEXT_HAND && c == 1, "hand: the pool loop takes it next");
    pool_first(-1);
    check(hand_due() == -1 && g_pl.hand == 0, "hand: a drop forgets it");
    hand_end();
}

static void t_pool_hand_moves_at_once(void) {
    all_alive();
    pool_new(1, POOL_BY_CONNECTION, 3);
    g_pl_clock_ms = CT;
    pool_select(g_hsel_102, 3);
    pool_first(1);
    unsigned g = g_pl.slot[0].gen;
    memset(g_probes, 0, sizeof g_probes);
    char ev[1024];
    ev_cap(hand_take1_logged, NULL, ev, sizeof ev);
    check(strstr(ev, "\"node\":\"n1\",\"index\":1,\"ok\":true,") && strstr(ev, ",\"hand\":true}\n"),
          "hand: the probe sends its check event, marked hand");
    check(g_hand_logged, "hand: the move is logged with both nodes");
    const struct pl_slot *sl = &g_pl.slot[0];
    check(sl->node == 1 && sl->up && sl->gen == g + 1 && fb_drained_has(sl, g + 1),
          "hand: the slot moves to node 1 in one generation, node 0 drained");
    check(g_probes[1] == 1 && g_probes[0] == 0, "hand: one probe of node 1, none of node 0");
    check(sl->by_move && sl->took_at == CT && sl->due == CT + 60000 && g_pl.hand == 0,
          "hand: taken by a move now, the next check a full interval away, nothing pending");
    uint64_t when = 0;
    check(fb_pick(&when) == -1, "hand: failback off, nothing else is picked");
    hand_end();
}

static void t_pool_hand_dead_node_moves_nothing(void) {
    all_alive();
    pool_new(1, POOL_BY_CONNECTION, 3);
    g_pl_clock_ms = CT;
    pool_select(g_hsel_102, 3);
    pool_first(1);
    g_fn[1].alive = 0;
    unsigned g = g_pl.slot[0].gen;
    char ev[1024];
    ev_cap(hand_take1, NULL, ev, sizeof ev);
    check(strstr(ev, "\"node\":\"n1\",\"index\":1,\"ok\":false,") && strstr(ev, ",\"hand\":true}\n"),
          "hand: a failed probe sends its check event, marked hand");
    check(g_pl.slot[0].node == 0 && g_pl.slot[0].up && g_pl.slot[0].gen == g, "hand: the slot stays on node 0");
    check(g_pl.cand[1].fails == 1 && g_pl.cand[1].next == CT + 300000, "hand: the failure is noted like any probe");
    g_fn[1].alive = 1;
    check(g_pl.hand == 0 && hand_due() == -1, "hand: a failed choice is not tried again");
    hand_end();
}

static void t_pool_hand_active_node_is_left(void) {
    all_alive();
    pool_new(1, POOL_BY_CONNECTION, 3);
    pool_first(0);
    check(hand_due() == 0, "hand: the active node first in the order is due");
    unsigned g = g_pl.slot[0].gen;
    memset(g_probes, 0, sizeof g_probes);
    pl_hand_take(0);
    check(g_probes[0] == 0 && g_pl.slot[0].gen == g && g_pl.hand == 0, "hand: an active node is not probed or moved");
    hand_end();
}

static void t_pool_hand_passes_the_bar(void) {
    all_alive();
    pool_new(1, POOL_BY_CONNECTION, 3);
    g_pl_clock_ms = CT;
    pl_rec(1)->strikes = 2;
    pl_rec(1)->bar_until = CT + 900000;
    pool_select(g_hsel_102, 3);
    pool_first(1);
    pl_hand_take(1);
    check(g_pl.slot[0].node == 1 && g_pl.cand[1].strikes == 2 && g_pl.cand[1].bar_until == CT + 900000,
          "hand: a barred node is taken, its strikes and bar kept");
    g_pl_clock_ms = CT + 600000;
    g_fn[1].alive = 0;
    pl_check(0);
    pl_check(0);
    g_fn[1].alive = 1;
    check(g_pl.slot[0].node != 1 && g_pl.cand[1].strikes == 3 && g_pl.cand[1].bar_until == CT + 600000 + 1200000,
          "hand: its death 10 min later is a third strike, barred 20 min");
    hand_end();
}

static void t_pool_hand_hold_clears_strikes(void) {
    all_alive();
    pool_new(1, POOL_BY_CONNECTION, 3);
    g_pl_clock_ms = CT;
    pl_rec(1)->strikes = 1;
    pool_select(g_hsel_102, 3);
    pool_first(1);
    pl_hand_take(1);
    g_pl_clock_ms = CT + 1799999;
    pl_check(0);
    check(g_pl.slot[0].node == 1 && g_pl.cand[1].strikes == 1, "hand: held just under 30 min, the strike stays");
    g_pl_clock_ms = CT + 1800000;
    pl_check(0);
    check(g_pl.slot[0].node == 1 && g_pl.cand[1].strikes == 0, "hand: held 30 min since the hand move, it clears");
    hand_end();
}

static void t_pool_hand_takes_the_worst_slot(void) {
    all_alive();
    pool_new(2, POOL_BY_CONNECTION, 4);
    pl_check(1);
    unsigned g0 = g_pl.slot[0].gen;
    int fixture = g_pl.slot[1].node == 1 && g_pl.slot[1].up;
    pool_select(g_hsel_3012, 4);
    pool_first(3);
    pl_hand_take(3);
    check(fixture && g_pl.slot[1].node == 3 && g_pl.slot[1].up && g_pl.slot[0].node == 0 && g_pl.slot[0].gen == g0,
          "hand: slots on nodes 0 and 1, node 3 replaces node 1, the lower one");
    hand_end();
}

static void t_pool_hand_fills_a_dead_slot(void) {
    all_alive();
    pool_new(2, POOL_BY_CONNECTION, 4);
    pl_check(1);
    g_pl.slot[1].up = 0;
    unsigned g0 = g_pl.slot[0].gen;
    pool_select(g_hsel_3012, 4);
    pool_first(3);
    pl_hand_take(3);
    check(g_pl.slot[1].node == 3 && g_pl.slot[1].up && g_pl.slot[0].node == 0 && g_pl.slot[0].gen == g0,
          "hand: a dead slot is filled before a live one is taken");
    hand_end();
    pool_new(1, POOL_BY_CONNECTION, 3);
    g_pl.slot[0].up = 0;
    pool_select(g_hsel_102, 3);
    pool_first(1);
    check(stderr_has(hand_take1, NULL, "node n1 chosen by hand — active node 1 of 1") && g_pl.slot[0].node == 1 &&
              g_pl.slot[0].up,
          "hand: with no node up the choice becomes the active node");
    hand_end();
}

static int g_hand_next = -1;
static void hand_cmd_cb(int idx) {
    if (idx == 1 && g_hand_next >= 0) {
        pool_first(g_hand_next);
        g_hand_next = -1;
    }
}

static void t_pool_hand_newer_choice_wins(void) {
    all_alive();
    pool_new(1, POOL_BY_CONNECTION, 3);
    pool_select(g_hsel_102, 3);
    pool_first(2);
    pool_first(1);
    check(hand_due() == 1, "hand: the later of two choices is the one pending");
    g_hand_next = 2;
    g_f_probe_cb = hand_cmd_cb;
    pl_hand_take(1);
    check(g_pl.slot[0].node == 0 && g_pl.hand == 3, "hand: a choice made during the probe stops the move and stays");
    pool_select(g_hsel_201, 3);
    check(hand_due() == 2, "hand: and is due once its order arrives");
    hand_end();
}

static void t_pool_hand_survives_a_held_candidate(void) {
    uint64_t t = fb_first_pass(CT);
    int fixture = g_pl.fb_cand == 0 && g_pl.slot[0].node == 1;
    pool_first(2);
    pool_select(g_hsel_201, 3);
    check(fixture && g_pl.fb_cand == -1 && hand_due() == 2, "hand: a swap drops the held candidate, not the hand");
    g_pl_clock_ms = t + 1000;
    pl_hand_take(2);
    g_pl_clock_ms = t + 3000;
    uint64_t when = 0;
    check(g_pl.slot[0].node == 2 && fb_pick(&when) == -1 && when == UINT64_MAX,
          "hand: failback on, node 2 first: nothing moves the slot back");
    hand_end();
}

static void t_pool_hand_rechecks_a_failed_url(void) {
    svc_start(1, 3);
    svc_urls(1);
    svc_bits(1, 1, 0);
    pool_select(g_hsel_102, 3);
    pool_first(1);
    g_svc_v[1][0] = SV_FAIL;
    char ev[1024];
    ev_cap(hand_take1, NULL, ev, sizeof ev);
    check(g_svc_gets[1][0] == 1 && g_pl.slot[0].node == 0 && g_pl.hand == 0 &&
              strstr(ev, "\"node\":\"n1\",\"index\":1,\"ok\":false,") && strstr(ev, ",\"code\":\"service\"") &&
              strstr(ev, ",\"hand\":true}\n"),
          "hand: a URL the node failed is asked again, a second failure is a service check and nothing moves");
    g_svc_v[1][0] = SV_PASS;
    pool_first(1);
    pl_hand_take(1);
    check(g_svc_gets[1][0] == 2 && g_pl.slot[0].node == 1 && pl_peek(1) && pl_peek(1)->svc_pass == 1,
          "hand: a pass on the second ask takes the node");
    svc_end();
    hand_end();
}

static void hand_lost1(void *arg) {
    (void)arg;
    pool_first_lost(1);
}

static void t_pool_hand_lost_name_is_a_dns_check(void) {
    all_alive();
    pool_new(1, POOL_BY_CONNECTION, 3);
    pool_select(g_hsel_102, 3);
    pool_first(1);
    char ev[1024];
    ev_cap(hand_lost1, NULL, ev, sizeof ev);
    check(strstr(ev, "\"node\":\"n1\",\"index\":1,\"ok\":false,") && strstr(ev, ",\"code\":\"dns\"") &&
              strstr(ev, ",\"hand\":true}\n") && g_pl.hand == 0 && g_pl.slot[0].node == 0,
          "hand: a name that never resolved ends the choice with a dns check");
    hand_end();
}

static void hand_on_probe1(int idx) {
    if (idx == 1) pool_first(0);
}

static void t_pool_hand_cuts_an_outage_search(void) {
    all_alive();
    pool_new(1, POOL_BY_CONNECTION, 4);
    g_fn[0].alive = g_fn[1].alive = g_fn[2].alive = g_fn[3].alive = 0;
    g_pl.slot[0].up = 0;
    memset(g_probes, 0, sizeof g_probes);
    g_f_probe_cb = hand_on_probe1;
    int r = pl_refill(0, 1, 0);
    check(r == 0 && g_probes[1] == 1 && g_probes[2] == 0 && g_probes[3] == 0 && hand_due() == 0,
          "hand: a choice made during an outage search stops the walk after the probe in hand");
    all_alive();
    hand_end();
}

static int hand_v6(int ok1) {
    all_alive();
    memset(g_v6ok, 0, sizeof g_v6ok);
    g_v6ok[0] = 1;
    g_v6ok[1] = ok1;
    pool_new6(1, POOL_BY_CONNECTION, 2, 1);
    pl_probe6(0, 0, g_pl.slot[0].gen);
    int fixture = g_pl.slot[0].v6 == 1;
    memset(g_probes6, 0, sizeof g_probes6);
    g_v6cb_last = -1;
    pool_select(g_hsel_102, 2);
    pool_first(1);
    pl_hand_take(1);
    int r = fixture && g_pl.slot[0].node == 1 && g_probes6[1] == 1 && g_pl.slot[0].v6 == ok1 &&
            g_pl.slot[0].skip6 == PL_GAP6 - 1 && g_v6cb_last == (ok1 ? -1 : 0);
    memset(g_v6ok, 0, sizeof g_v6ok);
    hand_end();
    return r;
}

static void t_pool_hand_v6_from_its_probe(void) {
    check(hand_v6(0), "hand v6: a node without IPv6 turns IPv6 off");
    check(hand_v6(1), "hand v6: a node with IPv6 carries it");
}

static void t_pool_hand_off_in_latency_mode(void) {
    all_alive();
    pool_new(1, POOL_BY_CONNECTION, 3);
    g_pl.cf.select = POOL_SELECT_LATENCY;
    pool_first(0);
    check(g_pl.hand == 0, "hand: latency mode keeps no hand choice");
    hand_end();
}

static unsigned svc_known_of(int c) { return pl_peek(c) ? pl_peek(c)->svc_known : 0; }
static unsigned svc_pass_of(int c) { return pl_peek(c) ? pl_peek(c)->svc_pass : 0; }

static int svc_gets_all(void) {
    int s = 0;
    for (int i = 0; i < FN_N; i++)
        for (int k = 0; k < SVC_MAX; k++) s += g_svc_gets[i][k];
    return s;
}

static void svc_confirm_fail(int slot) {
    pl_svc_check(slot);
    g_pl_clock_ms += 3000;
    pl_svc_check(slot);
}

static int svc_due_any(uint64_t t) {
    int any = 0;
    pthread_mutex_lock(&g_pl.mu);
    for (int i = 0; i < g_pl.n; i++) {
        const struct pl_slot *sl = &g_pl.slot[i];
        if (sl->due <= t || (sl->kick && sl->up)) any = 1;
        if (g_pl.svc_n && sl->node >= 0 && sl->up && sl->svc_due <= t) any = 1;
    }
    pthread_mutex_unlock(&g_pl.mu);
    return any;
}

static int svc_next_code(int *c) {
    pthread_mutex_lock(&g_pl.mu);
    int i = pl_next(c);
    pthread_mutex_unlock(&g_pl.mu);
    return i;
}

static void t_pool_svc_separate_due(void) {
    svc_start(1, 2);
    svc_urls(1);
    int live = 0, gets = 0, other = 0, last[2] = { -9, -9 }, at_end = 0;
    for (uint64_t t = CT; t <= CT + 300000; t += 1000) {
        g_pl_clock_ms = t;
        while (svc_due_any(t)) {
            int c = -1, i = svc_next_code(&c);
            if (t == CT + 300000 && at_end < 2) last[at_end++] = i;
            if (i == PL_NEXT_SVC && c == 0) { pl_svc_check(c); gets++; }
            else if (i == 0) { pl_check(0); live++; }
            else { other++; break; }
        }
    }
    check(live == 5 && gets == 2 && other == 0,
          "svc due: over 300 s five liveness checks at 60 s and two service GETs at 0 and 300 s");
    check(last[0] == 0 && last[1] == PL_NEXT_SVC, "svc due: both due at once, the liveness check goes first");
    check(g_pl.slot[0].svc_due == CT + 600000 && g_pl.slot[0].due == CT + 360000,
          "svc due: the next GET 300 s on, the next liveness check 60 s on");
    svc_end();
}

static void t_pool_svc_none_no_code(void) {
    svc_start(1, 2);
    g_pl_clock_ms = 0;
    uint64_t now = pl_now_ms();
    g_pl.slot[0].due = now + 200;
    g_pl.slot[0].svc_due = 0;
    int c = -5;
    int a = svc_next_code(&c);
    check(a == 0 && c == -5, "no service URLs: a slot's service due never yields a service pass");
    svc_urls(1);
    g_pl.slot[0].due = pl_now_ms() + 600000;
    int b = svc_next_code(&c);
    check(b == PL_NEXT_SVC && c == 0, "one service URL: the slot's service due yields a service pass on slot 0");
    svc_end();
}

static void t_pool_svc_one_get_per_pass(void) {
    svc_start(1, 3);
    svc_urls(3);
    g_svc_slow_ms = 8000;
    pl_svc_check(0);
    check(svc_gets_all() == 1 && g_svc_gets[0][0] == 1 && g_pl_clock_ms == CT + 8000 && g_pl.slot[0].svc_next == 1 &&
              g_pl.slot[0].svc_due == CT + 8000,
          "svc pass: one GET of the first URL, the next URL due at once");
    pl_svc_check(0);
    pl_svc_check(0);
    check(svc_gets_all() == 3 && g_svc_gets[0][1] == 1 && g_svc_gets[0][2] == 1 && g_pl_clock_ms == CT + 24000 &&
              g_pl.slot[0].svc_next == 0 && g_pl.slot[0].svc_due == CT + 24000 + 300000,
          "svc pass: three passes ask three URLs, the round's end waits 300 s");
    svc_bits(0, 3, 0);
    memset(g_svc_gets, 0, sizeof g_svc_gets);
    uint64_t when = 0;
    check(fb_pick(&when) == 1, "svc pass: node 0 fails two URLs, node 1 is the candidate");
    uint64_t t0 = g_pl_clock_ms;
    pl_fb_probe(1);
    check(svc_gets_all() == 1 && g_svc_gets[1][0] == 1 && g_pl_clock_ms == t0 + 8000 && g_pl.fb_cand == 1,
          "svc pass: the candidate's first pass asks one URL");
    check(fb_pick(&when) == 1, "svc pass: the candidate's second URL is due at once");
    pl_fb_probe(1);
    check(svc_gets_all() == 2 && g_svc_gets[1][1] == 1 && g_pl_clock_ms == t0 + 16000 &&
              g_pl.fb_at == t0 + 16000 + 3000,
          "svc pass: the second pass asks the second URL, the confirmation waits 3 s");
    svc_end();
}

static void t_pool_svc_single_fail_no_move(void) {
    svc_start(1, 2);
    svc_urls(1);
    g_svc_v[0][0] = SV_FAIL;
    pl_svc_check(0);
    uint64_t when = 0;
    check(svc_known_of(0) == 0 && g_pl.slot[0].svc_next == 0 && g_pl.slot[0].svc_due == CT + 3000 &&
              fb_pick(&when) == -1,
          "svc doubt: one failure records nothing, the URL is asked again in 3 s, no candidate");
    g_svc_v[0][0] = SV_PASS;
    g_pl_clock_ms = CT + 3000;
    pl_svc_check(0);
    check(svc_known_of(0) == 1 && svc_pass_of(0) == 1 && g_pl.slot[0].svc_due == CT + 3000 + 300000 &&
              g_pl.slot[0].node == 0 && fb_pick(&when) == -1,
          "svc doubt: the retry passes, the node passes, the slot stays");
    svc_end();
}

static void t_pool_svc_candidate_twice(void) {
    svc_start(1, 2);
    svc_urls(1);
    g_svc_v[0][0] = SV_FAIL;
    svc_confirm_fail(0);
    uint64_t when = 0;
    check(svc_known_of(0) == 1 && svc_pass_of(0) == 0 && fb_pick(&when) == 1,
          "svc candidate: a second failure 3 s on is recorded, node 1 is the candidate");
    pl_fb_probe(1);
    check(g_pl.fb_cand == 1 && g_pl.fb_at == CT + 6000 && g_svc_gets[1][0] == 1, "svc candidate: its first GET passes, held 3 s");
    g_svc_v[1][0] = SV_FAIL;
    g_pl_clock_ms = CT + 6000;
    pl_fb_probe(1);
    check(g_pl.slot[0].node == 0 && g_pl.fb_cand == -1 && g_svc_gets[1][0] == 2 && svc_known_of(1) == 1 &&
              svc_pass_of(1) == 0,
          "svc candidate: its second GET fails, no move, its failure recorded");
    svc_end();
}

static void t_pool_svc_due_now_after_start_and_take(void) {
    svc_start(1, 3);
    check(g_pl.slot[0].svc_due <= CT, "svc due: after the start the slot's GET is due at once");
    svc_urls(1);
    check(g_pl.slot[0].svc_due == CT && g_pl.slot[0].svc_next == 0, "svc due: a new URL set is due at once");
    pl_svc_check(0);
    g_fn[0].alive = 0;
    g_pl_clock_ms = CT + 1000;
    pl_check(0);
    pl_check(0);
    check(g_pl.slot[0].node == 1 && g_pl.slot[0].svc_due == CT + 1000 && g_pl.slot[0].svc_next == 0,
          "svc due: a refill takes node 1, its GET is due at once");
    g_pl.slot[0].svc_due = CT + 900000;
    g_fn[0].alive = 1;
    g_pl.cf.failback = 1;
    g_pl_clock_ms = CT + 301000;
    pl_fb_probe(0);
    g_pl_clock_ms = CT + 304000;
    pl_fb_probe(0);
    check(g_pl.slot[0].node == 0 && g_pl.slot[0].svc_due == CT + 304000,
          "svc due: a failback move to node 0, its GET is due at once");
    svc_end();
}

static void t_pool_svc_unfit_higher_probed_once_per_interval(void) {
    svc_start(1, 3);
    g_pl.cf.failback = 1;
    svc_urls(2);
    g_pl.slot[0].node = 1;
    svc_bits(0, 3, 1);
    svc_bits(1, 3, 3);
    g_svc_v[0][1] = SV_FAIL;
    uint64_t when = 0;
    check(fb_pick(&when) == 0, "svc higher: node 0 above the slot's fails a URL, still a failback candidate");
    pl_fb_probe(0);
    check(g_svc_gets[0][0] == 0 && g_svc_gets[0][1] == 1 && g_pl.fb_cand == -1 && g_pl.slot[0].node == 1,
          "svc higher: its probe asks only the URL it failed, fails again, no move");
    check(fb_pick(&when) == -1 && when == CT + 300000, "svc higher: next asked one service interval later");
    g_pl_clock_ms = CT + 299999;
    check(fb_pick(&when) == -1, "svc higher: not a millisecond before");
    g_pl_clock_ms = CT + 300000;
    check(fb_pick(&when) == 0, "svc higher: at the interval it is the candidate again");
    svc_end();
}

static unsigned svc_unfit_move(void) {
    svc_start(1, 2);
    svc_urls(1);
    g_svc_v[0][0] = SV_FAIL;
    svc_confirm_fail(0);
    pl_fb_probe(1);
    g_pl_clock_ms = CT + 6000;
    unsigned g = g_pl.slot[0].gen;
    pl_fb_probe(1);
    return g;
}

static int svc_drained_cut(const struct pl_slot *sl, unsigned v) {
    unsigned want = (pl_gen_tag(v - 1u) << 2) | PL_CUT_TCP_QUIC;
    for (int k = 0; k < PL_DRAINED; k++)
        if (sl->drained[k] == want) return 1;
    return 0;
}

static void t_pool_svc_unfit_moves_to_fit(void) {
    unsigned g = svc_unfit_move();
    const struct pl_slot *sl = &g_pl.slot[0];
    check(sl->node == 1 && sl->up && sl->gen == g + 1 && svc_drained_cut(sl, g + 1) && g_svc_gets[1][0] == 2,
          "svc unfit: node 1 passes twice 3 s apart, the slot moves to it with a cut drain");
    check(sl->svc_due == CT + 6000 && g_pl.fb_cand == -1, "svc unfit: the new node's GET is due at once");
    svc_end();
}

static void t_pool_svc_none_fit_no_move(void) {
    svc_start(1, 2);
    svc_urls(1);
    g_svc_v[0][0] = SV_FAIL;
    g_svc_v[1][0] = SV_FAIL;
    svc_confirm_fail(0);
    uint64_t when = 0;
    check(fb_pick(&when) == 1, "svc none fit: node 1 not yet asked is the candidate");
    pl_fb_probe(1);
    check(g_pl.fb_cand == -1 && svc_known_of(1) == 1 && svc_pass_of(1) == 0 && fb_pick(&when) == -1 &&
              when == CT + 3000 + 300000,
          "svc none fit: node 1 fails too, no move, it is asked again one interval later");
    g_pl_clock_ms = CT + 3000 + 299999;
    check(fb_pick(&when) == -1, "svc none fit: not a millisecond before the interval");
    g_pl_clock_ms = CT + 3000 + 300000;
    check(fb_pick(&when) == 1, "svc none fit: at the interval node 1 is the candidate again");
    pl_fb_probe(1);
    check(g_pl.fb_cand == -1 && g_svc_gets[1][0] == 2 && g_pl.slot[0].node == 0 && fb_pick(&when) == -1 &&
              when == CT + 3000 + 600000,
          "svc none fit: it fails again, the slot stays, next asked one more interval later");
    svc_end();
}

static void t_pool_svc_candidate_blip_retried(void) {
    svc_start(1, 2);
    svc_urls(1);
    g_svc_v[0][0] = SV_FAIL;
    g_svc_v[1][0] = SV_FAIL;
    svc_confirm_fail(0);
    pl_fb_probe(1);
    check(g_pl.fb_cand == -1 && svc_known_of(1) == 1 && svc_pass_of(1) == 0, "svc blip: node 1 fails its one GET, recorded");
    g_svc_v[1][0] = SV_PASS;
    g_pl_clock_ms = CT + 3000 + 300000;
    uint64_t when = 0;
    check(fb_pick(&when) == 1, "svc blip: one interval later node 1 is asked again");
    pl_fb_probe(1);
    check(g_pl.fb_cand == 1 && g_pl.fb_at == CT + 306000 && svc_pass_of(1) == 1, "svc blip: it passes now, held 3 s");
    g_pl_clock_ms = CT + 306000;
    pl_fb_probe(1);
    check(g_pl.slot[0].node == 1 && g_svc_gets[1][0] == 3, "svc blip: it passes again, the slot moves to node 1");
    svc_end();
}

static void t_pool_svc_retry_one_per_interval(void) {
    svc_start(1, 4);
    svc_urls(1);
    for (int c = 0; c < 4; c++) g_svc_v[c][0] = SV_FAIL;
    svc_bits(1, 1, 0);
    svc_bits(2, 1, 0);
    svc_bits(3, 1, 0);
    svc_confirm_fail(0);
    uint64_t t = CT + 3000, when = 0;
    int seq[4];
    for (int r = 0; r < 4; r++) {
        g_pl_clock_ms = t + (uint64_t)r * 300000;
        seq[r] = fb_pick(&when);
        if (seq[r] >= 0) pl_fb_probe(seq[r]);
        int again = fb_pick(&when);
        check(again == -1 && when == t + (uint64_t)(r + 1) * 300000,
              "svc retry: one unfit candidate per interval, the rest wait for the next");
    }
    check(seq[0] == 1 && seq[1] == 2 && seq[2] == 3 && seq[3] == 1 && g_svc_gets[1][0] == 2 && g_svc_gets[2][0] == 1 &&
              g_svc_gets[3][0] == 1 && g_pl.slot[0].node == 0,
          "svc retry: the candidates take turns, the longest unasked first, the slot stays");
    svc_end();
}

static void t_pool_svc_same_set_keeps_hold(void) {
    svc_start(1, 2);
    svc_urls(1);
    g_svc_v[0][0] = SV_FAIL;
    svc_confirm_fail(0);
    pl_fb_probe(1);
    uint64_t due = g_pl.slot[0].svc_due;
    check(g_pl.fb_cand == 1 && due == CT + 3000 + 300000, "svc same set: fixture, node 1 held after its first pass");
    g_pl_clock_ms = CT + 4000;
    svc_urls_from(g_su, 1, 900);
    check(g_pl.fb_cand == 1 && g_pl.slot[0].svc_due == due && g_pl.svc_s == 900,
          "svc same set: the same URLs again keep the hold and the slot's due, only the interval changes");
    g_pl_clock_ms = CT + 6000;
    pl_fb_probe(1);
    check(g_pl.slot[0].node == 1, "svc same set: and the move completes");
    svc_end();
}

static unsigned svc_hold_on_unfit_slot1(void) {
    svc_start(1, 2);
    svc_urls(1);
    g_pl.slot[0].node = 1;
    svc_bits(1, 1, 0);
    uint64_t when = 0;
    check(fb_pick(&when) == 0, "svc take: slot on node 1 failing the URL, node 0 is the candidate");
    pl_fb_probe(0);
    svc_bits(1, 1, 1);
    g_pl_clock_ms = CT + 3000;
    unsigned g = g_pl.slot[0].gen;
    pl_fb_probe(0);
    return g;
}

static void t_pool_svc_take_recomputes_cut(void) {
    svc_hold_on_unfit_slot1();
    check(g_pl.slot[0].node == 1 && g_pl.fb_cand == -1,
          "svc take: the slot's node passes again during the hold, failback off: no move by rank");
    svc_end();
    g_pool_fb = 1;
    unsigned g = svc_hold_on_unfit_slot1();
    const struct pl_slot *sl = &g_pl.slot[0];
    check(sl->node == 0 && fb_drained_has(sl, g + 1) && !svc_drained_cut(sl, g + 1) && sl->by_move,
          "svc take: with failback on it is a failback move, uncut and counted as a move");
    svc_end();
}

static void t_pool_svc_prefers_more_passes(void) {
    svc_start(1, 4);
    svc_urls(3);
    g_pl.slot[0].node = 3;
    svc_bits(0, 7, 1);
    svc_bits(1, 7, 3);
    svc_bits(2, 7, 7);
    g_fn[3].alive = 0;
    pl_check(0);
    pl_check(0);
    check(g_pl.slot[0].node == 2, "svc rank: of nodes passing one, two and three URLs the refill takes the one passing three");
    svc_bits(2, 7, 3);
    g_fn[2].alive = 0;
    g_fn[3].alive = 1;
    svc_bits(3, 7, 1);
    pl_check(0);
    pl_check(0);
    check(g_pl.slot[0].node == 1, "svc rank: node 0 passing one loses to node 1 passing two below it");
    svc_end();
}

static void t_pool_svc_failback_not_to_worse_tier(void) {
    svc_start(1, 2);
    g_pl.cf.failback = 1;
    svc_urls(1);
    g_pl.slot[0].node = 1;
    svc_bits(1, 1, 1);
    svc_bits(0, 1, 0);
    g_svc_v[0][0] = SV_FAIL;
    pl_fb_probe(0);
    check(g_pl.fb_cand == -1 && g_pl.slot[0].node == 1 && g_svc_gets[0][0] == 1,
          "svc failback: node 0 above still fails the URL, no move to it");
    pthread_mutex_lock(&g_pl.mu);
    pl_fb_hold(0, CT);
    int held = g_pl.fb_cand;
    pthread_mutex_unlock(&g_pl.mu);
    check(held == -1, "svc failback: a higher node in a worse tier is never held");
    svc_urls(0);
    pthread_mutex_lock(&g_pl.mu);
    pl_fb_hold(0, CT);
    held = g_pl.fb_cand;
    g_pl.fb_cand = -1;
    pthread_mutex_unlock(&g_pl.mu);
    check(held == 0, "svc failback: with no URLs the same node is held by rank");
    svc_end();
}

static void t_pool_svc_unfit_move_no_strike(void) {
    svc_unfit_move();
    const struct pl_cand *r0 = pl_peek(0);
    check(g_pl.slot[0].node == 1 && !g_pl.slot[0].by_move && (!r0 || (!r0->strikes && !r0->bar_until)),
          "svc strike: the unfit move is no blame, the old node gets no strike");
    g_fn[1].alive = 0;
    g_pl_clock_ms = CT + 10000;
    pl_check(0);
    pl_check(0);
    const struct pl_cand *r1 = pl_peek(1);
    check(r1 && !r1->strikes && !r1->bar_until, "svc strike: the node moved onto dies at once, no strike either");
    svc_end();
}

static int svc_pick_slot(const struct flow_key *k) {
    pthread_mutex_lock(&g_pl.mu);
    int s = pl_pick(k);
    pthread_mutex_unlock(&g_pl.mu);
    return s;
}

static void t_pool_svc_pick_skips_unfit_slot(void) {
    svc_start(2, 3);
    pl_check(1);
    svc_urls(1);
    svc_bits(0, 1, 0);
    int on[2] = { 0, 0 };
    for (int k = 0; k < 64; k++) on[svc_pick_slot(NULL) == 1]++;
    check(g_pl.slot[1].node == 1 && g_pl.slot[1].up && on[0] == 0 && on[1] == 64,
          "svc pick: slot 0's node fails the URL, every new connection goes to slot 1");
    g_pl.cf.by = POOL_BY_SITE;
    int site0 = 0;
    for (uint32_t d = 1; d <= 64; d++) {
        struct flow_key fk = pm_key(1000, d);
        site0 += svc_pick_slot(&fk) == 0;
    }
    check(site0 == 0, "svc pick: by site no destination lands on the unfit slot");
    g_pl.cf.by = POOL_BY_CONNECTION;
    svc_bits(1, 1, 0);
    on[0] = on[1] = 0;
    for (int k = 0; k < 64; k++) on[svc_pick_slot(NULL) == 1]++;
    check(on[0] > 0 && on[1] > 0, "svc pick: both fail, both take new connections");
    svc_end();
}

static const char *svc_last(const char *hay, const char *needle) {
    const char *at = NULL;
    for (const char *p = strstr(hay, needle); p; p = strstr(p + 1, needle)) at = p;
    return at;
}

static int svc_count(const char *hay, const char *needle) {
    int n = 0;
    for (const char *p = strstr(hay, needle); p; p = strstr(p + 1, needle)) n++;
    return n;
}

static void svc_mixed_run(void *arg) {
    (void)arg;
    pl_svc_check(0);
    pl_svc_check(1);
    pl_svc_check(1);
    g_pl_clock_ms = CT + 3000;
    pl_svc_check(0);
    pl_svc_check(0);
    pl_svc_check(1);
}

static void t_pool_svc_ok_strict_mixed_slots(void) {
    svc_start(2, 3);
    pl_check(1);
    svc_urls(2);
    g_svc_v[0][0] = SV_FAIL;
    g_svc_v[1][1] = SV_FAIL;
    svc_bits(2, 3, 0);
    char buf[4096];
    ev_cap(svc_mixed_run, NULL, buf, sizeof buf);
    const char *af = svc_last(buf, "{\"type\":\"svc\",\"url\":\"http://a.test/\",\"ok\":false}");
    const char *at = svc_last(buf, "{\"type\":\"svc\",\"url\":\"http://a.test/\",\"ok\":true}");
    const char *bf = svc_last(buf, "{\"type\":\"svc\",\"url\":\"http://b.test/\",\"ok\":false}");
    const char *bt = svc_last(buf, "{\"type\":\"svc\",\"url\":\"http://b.test/\",\"ok\":true}");
    check(svc_known_of(0) == 3 && svc_pass_of(0) == 2 && svc_known_of(1) == 3 && svc_pass_of(1) == 1,
          "svc strict: slot 0 fails a, slot 1 fails b, both recorded");
    check(af && bf && (!at || at < af) && (!bt || bt < bf),
          "svc strict: neither slot fits, each URL is blocked on a slot in use: both last reported failing");
    svc_end();
}

static void t_pool_svc_set_shrinks(void) {
    svc_start(1, 2);
    svc_urls(3);
    svc_bits(0, 7, 5);
    g_pl.slot[0].svc_next = 2;
    g_pl.slot[0].svc_due = CT + 900000;
    static const char *const bc[2] = { "http://b.test/", "http://c.test/" };
    g_pl_clock_ms = CT + 5000;
    svc_urls_from(bc, 2, 600);
    check(svc_known_of(0) == 3 && svc_pass_of(0) == 2 && g_pl.svc_n == 2,
          "svc set: bits follow the URL string, a's dropped, b now first and failing, c second and passing");
    check(g_pl.slot[0].svc_next == 0 && g_pl.slot[0].svc_due == CT + 5000, "svc set: a new set is due at once from its first URL");
    svc_urls_from(bc + 1, 1, 600);
    check(svc_known_of(0) == 1 && svc_pass_of(0) == 1, "svc set: b dropped, c first, node 0 now fits");
    pl_svc_check(0);
    check(g_pl.slot[0].svc_due == CT + 5000 + 600000, "svc set: the round ends 600 s on, the interval given");
    svc_end();
}

static void svc_change_run(void *arg) {
    (void)arg;
    pl_publish();
    pl_svc_check(0);
    g_pl_clock_ms = CT + 300000;
    pl_svc_check(0);
    pl_publish();
    g_svc_v[0][0] = SV_FAIL;
    g_pl_clock_ms = CT + 600000;
    pl_svc_check(0);
    g_pl_clock_ms = CT + 603000;
    pl_svc_check(0);
    pl_publish();
}

static void t_pool_svc_event_on_change_only(void) {
    svc_start(1, 1);
    svc_urls(1);
    char buf[4096];
    ev_cap(svc_change_run, NULL, buf, sizeof buf);
    const char *t = strstr(buf, "{\"type\":\"svc\",\"url\":\"http://a.test/\",\"ok\":true}\n");
    const char *f = strstr(buf, "{\"type\":\"svc\",\"url\":\"http://a.test/\",\"ok\":false}\n");
    check(svc_count(buf, "\"type\":\"svc\"") == 2 && t && f && t < f,
          "svc event: once after the first GET, again only when the URL turns failing");
    svc_urls(1);
    ev_cap(svc_change_run, NULL, buf, sizeof buf);
    check(svc_count(buf, "\"type\":\"svc\"") == 0, "svc event: the same set again, no repeat of a known state");
    svc_end();
}

static int g_svc_got = -9;
static uint64_t g_svc_took;
static void *svc_next_thread(void *arg) {
    (void)arg;
    int c = -1;
    pthread_mutex_lock(&g_pl.mu);
    int i = pl_next(&c);
    pthread_mutex_unlock(&g_pl.mu);
    __atomic_store_n(&g_svc_got, i, __ATOMIC_RELEASE);
    return NULL;
}

static void t_idle_default_is_the_larger_of_1800_and_interval(void) {
    check(pool_idle_default(POOL_SELECT_LATENCY, 60) == 1800, "idle default: latency, short interval, 1800");
    check(pool_idle_default(POOL_SELECT_LATENCY, 3600) == 3600, "idle default: latency, long interval, the interval");
    check(pool_idle_default(POOL_SELECT_LATENCY, 1800) == 1800, "idle default: latency, interval 1800");
    check(pool_idle_default(POOL_SELECT_ORDER, 3600) == 0, "idle default: order, none");
}

static void t_pool_svc_changed_signals(void) {
    svc_start(1, 2);
    g_pl_clock_ms = 0;
    g_pl.slot[0].due = pl_now_ms() + 600000;
    g_svc_got = -9;
    pthread_t t;
    pthread_create(&t, NULL, svc_next_thread, NULL);
    struct timespec ts = { 0, 100000000 };
    nanosleep(&ts, NULL);
    svc_urls(1);
    uint64_t t0 = pl_now_ms();
    while (__atomic_load_n(&g_svc_got, __ATOMIC_ACQUIRE) == -9 && pl_now_ms() - t0 < 1000) {
        struct timespec s = { 0, 5000000 };
        nanosleep(&s, NULL);
    }
    int got = __atomic_load_n(&g_svc_got, __ATOMIC_ACQUIRE);
    if (got == -9) {
        pthread_mutex_lock(&g_pl.mu);
        g_pl.slot[0].due = 0;
        pthread_cond_signal(&g_pl.cv);
        pthread_mutex_unlock(&g_pl.mu);
    }
    pthread_join(t, NULL);
    check(got == PL_NEXT_SVC, "svc set: a new set wakes the pool thread for its first GET");
    svc_end();
}

static void t_pool_svc_wakes_at_due(void) {
    svc_start(1, 2);
    svc_urls(1);
    g_pl_clock_ms = 0;
    uint64_t t0 = pl_now_ms();
    g_pl.slot[0].due = t0 + 600000;
    g_pl.slot[0].svc_due = t0 + 200;
    g_svc_got = -9;
    pthread_t t;
    pthread_create(&t, NULL, svc_next_thread, NULL);
    while (__atomic_load_n(&g_svc_got, __ATOMIC_ACQUIRE) == -9 && pl_now_ms() - t0 < 1500) {
        struct timespec s = { 0, 5000000 };
        nanosleep(&s, NULL);
    }
    g_svc_took = pl_now_ms() - t0;
    int got = __atomic_load_n(&g_svc_got, __ATOMIC_ACQUIRE);
    if (got == -9) {
        pthread_mutex_lock(&g_pl.mu);
        g_pl.slot[0].due = 0;
        pthread_cond_signal(&g_pl.cv);
        pthread_mutex_unlock(&g_pl.mu);
    }
    pthread_join(t, NULL);
    check(got == PL_NEXT_SVC && g_svc_took >= 200 && g_svc_took < 1500,
          "svc due: the pool thread sleeps until the next GET is due, not until the next liveness check");
    svc_end();
}

static void svc_confirm_run(void *arg) {
    (void)arg;
    svc_confirm_fail(0);
}

static void svc_cand_run(void *arg) {
    pl_fb_probe(*(int *)arg);
}

static void svc_move_run(void *arg) {
    (void)arg;
    svc_confirm_fail(0);
    pl_fb_probe(1);
    g_pl_clock_ms = CT + 6000;
    pl_fb_probe(1);
}

static void t_pool_svc_fit_candidate_no_false(void) {
    svc_start(1, 2);
    svc_urls(1);
    g_svc_v[0][0] = SV_FAIL;
    char buf[4096];
    ev_cap(svc_move_run, NULL, buf, sizeof buf);
    check(g_pl.slot[0].node == 1 && svc_count(buf, "{\"type\":\"svc\",\"url\":\"http://a.test/\",\"ok\":false}") == 0 &&
              svc_count(buf, "{\"type\":\"svc\",\"url\":\"http://a.test/\",\"ok\":true}") == 1,
          "svc verdict: the slot fails, node 1 passes, the slot moves and the URL is never said failing");
    svc_end();
}

static void t_pool_svc_no_fit_candidate_false(void) {
    svc_start(1, 2);
    svc_urls(1);
    g_svc_v[0][0] = SV_FAIL;
    g_svc_v[1][0] = SV_FAIL;
    char buf[4096];
    ev_cap(svc_confirm_run, NULL, buf, sizeof buf);
    check(svc_count(buf, "\"type\":\"svc\"") == 0, "svc verdict: the slot fails, node 1 not yet asked, nothing said");
    int c = 1;
    ev_cap(svc_cand_run, &c, buf, sizeof buf);
    check(svc_count(buf, "\"type\":\"svc\"") == 1 &&
              svc_count(buf, "{\"type\":\"svc\",\"url\":\"http://a.test/\",\"ok\":false}") == 1 && g_pl.slot[0].node == 0,
          "svc verdict: node 1 fails it too, no candidate is left, the URL is said failing");
    svc_end();
    svc_start(1, 1);
    svc_urls(1);
    g_svc_v[0][0] = SV_FAIL;
    ev_cap(svc_confirm_run, NULL, buf, sizeof buf);
    check(svc_count(buf, "{\"type\":\"svc\",\"url\":\"http://a.test/\",\"ok\":false}") == 1,
          "svc verdict: with no other node the confirmed failure is said at once");
    svc_end();
    svc_start(1, 2);
    svc_urls(1);
    g_svc_v[0][0] = SV_FAIL;
    svc_confirm_fail(0);
    g_fn[1].alive = 0;
    ev_cap(svc_cand_run, &c, buf, sizeof buf);
    check(svc_count(buf, "{\"type\":\"svc\",\"url\":\"http://a.test/\",\"ok\":false}") == 1,
          "svc verdict: node 1 does not answer at all, the URL is said failing");
    svc_end();
}

static void svc_pub_run(void *arg) {
    (void)arg;
    pl_publish();
}

static void t_pool_svc_false_bound(void) {
    svc_start(1, 2);
    svc_urls(2);
    g_svc_v[0][0] = SV_FAIL;
    g_svc_v[1][1] = SV_FAIL;
    svc_bits(1, 3, 1);
    g_pl.slot[0].due = CT + 900000;
    char buf[4096];
    ev_cap(svc_confirm_run, NULL, buf, sizeof buf);
    pl_svc_check(0);
    g_pl_clock_ms = CT + 3000 + 59999;
    ev_cap(svc_pub_run, NULL, buf, sizeof buf);
    check(svc_count(buf, "{\"type\":\"svc\",\"url\":\"http://a.test/\",\"ok\":false}") == 0, "svc bound: node 1 could pass a, nothing said 59.999 s on");
    g_pl.pub = 0;
    int c = -1;
    int early = svc_next_code(&c);
    g_pl_clock_ms = CT + 3000 + 60000;
    g_pl.pub = 0;
    int at = svc_next_code(&c);
    check(early != -1 && at == -1, "svc bound: the pool thread wakes to report at 60 s");
    ev_cap(svc_pub_run, NULL, buf, sizeof buf);
    check(!strcmp(buf, "{\"type\":\"svc\",\"url\":\"http://a.test/\",\"ok\":false}\n"),
          "svc bound: 60 s after the confirmed failure the URL is said failing");
    g_pl.pub = 0;
    g_pl_clock_ms = CT + 3000 + 60001;
    check(svc_next_code(&c) != -1, "svc bound: once said, the pool thread is not woken for it again");
    svc_end();
}

static void t_pool_svc_shorter_interval_applies(void) {
    svc_start(1, 2);
    svc_urls_from(g_su, 1, 900);
    pl_svc_check(0);
    check(g_pl.slot[0].svc_due == CT + 900000, "svc interval: fixture, the next round 900 s on");
    g_pl_clock_ms = CT + 10000;
    svc_urls_from(g_su, 1, 300);
    check(g_pl.slot[0].svc_due == CT + 10000 + 300000, "svc interval: a shorter interval brings the round to 300 s from now");
    g_pl_clock_ms = CT + 20000;
    svc_urls_from(g_su, 1, 600);
    check(g_pl.slot[0].svc_due == CT + 10000 + 300000, "svc interval: a longer one does not push it later");
    svc_end();
}

static void t_an_order_slot_dead_across_a_net_change_is_due_at_once(void) {
    all_alive();
    pool_new(1, POOL_BY_CONNECTION, 2);
    g_pl_clock_ms = CT;
    g_fn[0].alive = 0;
    pl_check(0);
    g_hook_net_node = 0;
    pl_check(0);
    check(g_hook_net_node == -1 && g_pl.slot[0].node == 1 && g_pl.cand[0].fails == 1 && fb_is_down(0) &&
              g_pl.cand[0].next == CT,
          "order net death: a node that dies across a net change is due at once, its fails kept");
    g_hook_net_node = -1;
    g_pl_clock_ms = 0;
    all_alive();
}

static void fb_pick_and_probe(void) {
    uint64_t when = 0;
    int c = fb_pick(&when);
    if (c >= 0) pl_fb_probe(c);
}

static void t_a_held_failback_candidate_taken_by_its_slots_refill_costs_no_probe(void) {
    uint64_t t = fb_first_pass(CT);
    g_fn[1].alive = 0;
    pl_check(0);
    pl_check(0);
    g_fn[1].alive = 1;
    check(g_pl.slot[0].node == 0 && g_pl.slot[0].up && fb_is_down(1),
          "fb held taken fixture: node 1 dies, the refill takes the held node 0");
    g_pl_clock_ms = t + 3000;
    memset(g_probes, 0, sizeof g_probes);
    uint64_t when = 0;
    check(fb_pick(&when) == -1 && g_pl.fb_cand == -1, "fb held taken: the taken candidate is dropped at the pick");
    fb_pick_and_probe();
    check(g_probes[0] == 0 && g_probes[1] == 0 && g_probes[2] == 0, "fb held taken: no probe is spent on it");
    fb_done();
}

static void t_a_held_failback_candidate_of_a_refilled_slot_costs_no_probe(void) {
    uint64_t t = fb_first_pass(CT);
    g_fn[0].alive = g_fn[1].alive = 0;
    pl_check(0);
    pl_check(0);
    g_fn[0].alive = g_fn[1].alive = 1;
    check(g_pl.slot[0].node == 2 && g_pl.slot[0].up && g_pl.fb_cand == 0 && fb_is_down(0),
          "fb held refilled fixture: the slot refilled with node 2, node 0 still held");
    g_pl_clock_ms = t + 3000;
    memset(g_probes, 0, sizeof g_probes);
    fb_pick_and_probe();
    check(g_probes[0] == 0 && g_pl.fb_cand == -1 && g_pl.slot[0].node == 2,
          "fb held refilled: a candidate held for another generation is dropped without a probe");
    fb_done();
}

static void t_order_health_gate_blocks_failback_while_a_slot_doubts(void) {
    uint64_t t = fb_first_pass(CT);
    g_pl_clock_ms = t + 3000;
    g_pl.slot[0].fails = 1;
    uint64_t when = 0;
    check(fb_pick(&when) == -1 && g_pl.fb_cand == 0, "fb gate: a doubting slot holds the candidate back");
    g_pl.slot[0].fails = 0;
    check(fb_pick(&when) == 0, "fb gate: the doubt gone, the held candidate is picked");
    fb_done();
}

static void t_a_failback_get_on_a_taken_candidate_stops_before_the_url(void) {
    svc_start(1, 3);
    svc_urls(1);
    pthread_mutex_lock(&g_pl.mu);
    g_pl.fb_cand = 0;
    g_pl.fb_slot = 0;
    g_pl.fb_stage = 3;
    g_pl.fb_left = 1;
    g_pl.fb_at = CT;
    pthread_mutex_unlock(&g_pl.mu);
    pl_fb_get(0);
    check(g_svc_gets[0][0] == 0 && g_pl.fb_cand == -1, "fb get taken: no service GET, the candidate dropped");
    svc_end();
}

static int g_a2_take_on_get = -1;
static int a2_svc_take(const void *node, const struct svc_url *u, int t, int *status, char *why, size_t n) {
    if (g_a2_take_on_get >= 0) {
        g_pl.slot[0].node = g_a2_take_on_get;
        g_a2_take_on_get = -1;
    }
    return f_svc(node, u, t, status, why, n);
}
static const struct pool_proto a2_svc_proto = { .ops = &f_ops, .probe = f_probe, .svc = a2_svc_take, .name = f_name };

static void t_a_failback_candidate_taken_during_its_get_is_dropped(void) {
    g_pproto = &a2_svc_proto;
    svc_start(1, 3);
    svc_urls(2);
    pthread_mutex_lock(&g_pl.mu);
    g_pl.fb_cand = 1;
    g_pl.fb_slot = 0;
    g_pl.fb_stage = 3;
    g_pl.fb_left = 3;
    g_pl.fb_at = CT;
    pthread_mutex_unlock(&g_pl.mu);
    g_a2_take_on_get = 1;
    pl_fb_get(1);
    check(g_svc_gets[1][0] == 1 && g_pl.fb_cand == -1, "fb get taken during: one GET, then the candidate dropped");
    g_pl.slot[0].node = 0;
    g_a2_take_on_get = -1;
    g_pproto = &f_proto;
    svc_end();
}

static void t_a_failback_candidate_dropped_from_the_selection_is_not_probed(void) {
    uint64_t b = CT;
    fb_node0_replaced(b);
    g_pl_clock_ms = b + 300000;
    uint64_t when = 0;
    int c = fb_pick(&when);
    pool_select(g_sel_12, 2);
    memset(g_probes, 0, sizeof g_probes);
    pl_fb_probe(c);
    check(c == 0 && g_probes[0] == 0, "fb out of list: a candidate the selection dropped is not probed");
    pool_select(g_sel_012, 3);
    g_pl_clock_ms = 0;
    all_alive();
}

static const int g_a2_sel_0[] = { 0 };

static void t_a_failback_candidate_dropped_from_the_list_during_its_probe_is_not_held(void) {
    svc_start(1, 2);
    svc_urls(1);
    g_svc_v[0][0] = SV_FAIL;
    svc_confirm_fail(0);
    uint64_t when = 0;
    int c = fb_pick(&when);
    g_hook_node = 1;
    g_hook_sel = g_a2_sel_0;
    g_hook_n = 1;
    memset(g_probes, 0, sizeof g_probes);
    pl_fb_probe(c);
    check(c == 1 && g_hook_node == -1 && g_pl.fb_cand == -1 && g_svc_gets[1][0] == 0,
          "fb list swap in probe: the dropped node is neither asked nor held");
    int picks = 0;
    for (int k = 0; k < 8; k++) {
        g_pl_clock_ms += 3000;
        int p = fb_pick(&when);
        if (p == 1) picks++;
        if (p >= 0) pl_fb_probe(p);
    }
    check(picks == 0 && g_probes[1] == 1 && g_pl.slot[0].node == 0 && g_pl.slot[0].up,
          "fb list swap in probe: never picked again, the slot stays on its listed node");
    g_hook_node = -1;
    svc_end();
}

static int g_a2_probe_t, g_a2_reach_t;
static int a2_probe_t(const void *node, int t, char *why, size_t n, int *hs, int *ttfb) {
    g_a2_probe_t = t;
    return f_probe(node, t, why, n, hs, ttfb);
}
static int a2_reach_t(const void *const *nodes, size_t n, int t, char *ok, int *err) {
    g_a2_reach_t = t;
    for (size_t k = 0; k < n; k++) {
        ok[k] = 1;
        err[k] = 0;
    }
    (void)nodes;
    return 0;
}
static const struct pool_proto a2_t_proto = { .ops = &f_ops, .probe = a2_probe_t, .reach = a2_reach_t, .svc = f_svc, .name = f_name };

static void t_order_mode_probe_timeouts_are_mains(void) {
    g_pproto = &a2_t_proto;
    all_alive();
    pool_new(1, POOL_BY_CONNECTION, 3);
    g_pl_clock_ms = CT;
    g_a2_probe_t = g_a2_reach_t = 0;
    pl_check(0);
    check(g_a2_probe_t == 8, "order timeouts: a slot check waits 8 s");
    g_fn[0].alive = 0;
    pl_check(0);
    g_a2_probe_t = 0;
    pl_check(0);
    check(g_pl.slot[0].node == 1 && g_a2_reach_t == 3000 && g_a2_probe_t == 8,
          "order timeouts: a search reaches for 3 s and probes for 8 s");
    g_pproto = &f_proto;
    g_pl_clock_ms = 0;
    all_alive();
}

static void t_order_kick_before_a_net_woken_dead_slot(void) {
    all_alive();
    pool_new(2, POOL_BY_CONNECTION, 3);
    g_pl_clock_ms = CT;
    pthread_mutex_lock(&g_pl.mu);
    g_pl.slot[0].up = 0;
    g_pl.slot[1].node = 1;
    g_pl.slot[1].up = 1;
    g_pl.slot[1].due = CT + 60000;
    g_pl.slot[1].kick = 1;
    pthread_mutex_unlock(&g_pl.mu);
    pool_net();
    int cand = -1;
    pthread_mutex_lock(&g_pl.mu);
    g_pl.pub = 0;
    int i = pl_next(&cand);
    g_pl.slot[1].kick = 0;
    pthread_mutex_unlock(&g_pl.mu);
    check(i == 1, "order net wake: a kicked live slot still goes before a woken dead one");
    g_pl_clock_ms = 0;
    all_alive();
}

static void t_pool_svc_candidate_fail_logged(void) {
    svc_start(1, 2);
    svc_urls(1);
    g_svc_v[0][0] = SV_FAIL;
    g_svc_v[1][0] = SV_FAIL;
    svc_confirm_fail(0);
    int c = 1;
    check(stderr_has(svc_cand_run, &c, "candidate n1 fails http://a.test/: test service fails"),
          "svc log: a candidate's failed GET names the node, the URL and why");
    svc_end();
}

static void pool_lat_new(int active, int ncand, int sel_iv_s, int tol_ms, int idle_s, int tmo_s,
                         const int *init_lat, int checked, const struct pool_proto *pr) {
    while (g_conns && g_live_n) conn_drop(&g_conns[g_live[0]]);
    free(g_pl.slot);
    free(g_pl.cand);
    g_pl.cand = NULL;
    g_pl.cand_n = 0;
    g_pl.down_n = 0;
    g_pl.net_gen = 0;
    g_pl.net_late = 0;
    g_pl.svc_n = 0;
    g_pl.svc_seen = g_pl.svc_said = g_pl.svc_ok = g_pl.svc_wait = 0;
    g_pl.sig[0] = '\0';
    g_pl.said_up = 0;
    g_pl.pub = 0;
    g_pl.why[0] = '\0';
    g_pl.any_v6 = 0;
    g_pl.sig6 = 0;
    g_pl_clock_ms = CT;
    g_pl_sel_confirm_ms = 1000;
    struct pool_cfg pc = {
        .proto = pr ? pr : &f_proto,
        .node = f_at,
        .sel = g_cand,
        .sel_n = (size_t)ncand,
        .first = 0,
        .checked = checked,
        .active = active,
        .by = POOL_BY_CONNECTION,
        .interval_s = 60,
        .silence_s = 20,
        .failback = 0,
        .select = POOL_SELECT_LATENCY,
        .probe_timeout_s = tmo_s,
        .selected_check_interval_s = sel_iv_s,
        .tolerance_ms = tol_ms,
        .idle_timeout_s = idle_s,
        .init_lat = init_lat,
    };
    const struct dialer *d = pool_setup(&pc);
    g_spare_want = 0;
    stack_setup(d);
    if (g_conns) {
        memset(g_sess, 0, g_tables_len - TABLES_HEAD);
        conn_table_init();
    }
}

static int q_bad_cnt(const struct pl_qual *q) {
    int n = 0;
    for (int i = 0; i < q->count; i++) n += q->s[i].bad;
    return n;
}
static int q_hard_cnt(const struct pl_qual *q) {
    int n = 0;
    for (int i = 0; i < q->count; i++) n += q->s[i].hard;
    return n;
}

static void t_pool_qual_window(void) {
    struct pl_qual q;
    memset(&q, 0, sizeof q);
    check(pl_qual_score(&q, 42) == 42, "qual: empty window returns fallback");
    pl_qual_record(&q, 1, 100, 1000, 5000, 50);
    pl_qual_record(&q, 1, 900, 1000, 5000, 50);
    check(q.count == 1 && !q.unstable, "qual: duplicate timestamp ignored");
    pl_qual_record(&q, 1, 0, 2000, 5000, 50);
    check(q.s[1].delay == 1, "qual: clamps low latency to 1 ms");
    pl_qual_record(&q, 1, 9000, 3000, 5000, 50);
    check(q.s[2].delay == 5000 && q.s[2].hard == 1 && q.s[2].bad == 1,
          "qual: clamps high latency and flags hard");

    memset(&q, 0, sizeof q);
    static const int jit[6] = { 280, 320, 290, 310, 295, 305 };
    for (int i = 0; i < 6; i++)
        pl_qual_record(&q, 1, jit[i], (uint64_t)(i + 1) * 1000, 5000, 50);
    check(q_bad_cnt(&q) == 0 && !q.unstable && q.baseline < 295.0,
          "qual: healthy symmetric jitter stays stable with low baseline");

    memset(&q, 0, sizeof q);
    pl_qual_record(&q, 1, 50, 1000, 5000, 50);
    pl_qual_record(&q, 1, 50, 2000, 5000, 50);
    pl_qual_record(&q, 1, 260, 3000, 5000, 50);
    check(!q.unstable && q_bad_cnt(&q) == 1, "qual: single spike stays stable");
    pl_qual_record(&q, 1, 260, 4000, 5000, 50);
    check(q.unstable && q_bad_cnt(&q) == 2, "qual: two bad samples mark unstable");
    pl_qual_record(&q, 1, 50, 5000, 5000, 50);
    pl_qual_record(&q, 1, 50, 6000, 5000, 50);
    pl_qual_record(&q, 1, 50, 7000, 5000, 50);
    pl_qual_record(&q, 1, 50, 8000, 5000, 50);
    pl_qual_record(&q, 1, 50, 9000, 5000, 50);
    pl_qual_record(&q, 1, 50, 10000, 5000, 50);
    check(q_bad_cnt(&q) == 0 && !q.unstable, "qual: clearing bad samples restores stability");

    memset(&q, 0, sizeof q);
    pl_qual_record(&q, 1, 2499, 1000, 5000, 50);
    pl_qual_record(&q, 1, 2500, 2000, 5000, 50);
    check(q.s[0].hard == 0 && q.s[1].hard == 1 && q.s[1].bad == 1,
          "qual: hard triggers at exact timeout/2 boundary");

    memset(&q, 0, sizeof q);
    pl_qual_record(&q, 1, 50, 1000, 5000, 100);
    pl_qual_record(&q, 1, 449, 2000, 5000, 100);
    int b449 = q.s[1].bad;
    memset(&q, 0, sizeof q);
    pl_qual_record(&q, 1, 50, 1000, 5000, 100);
    pl_qual_record(&q, 1, 450, 2000, 5000, 100);
    check(b449 == 0 && q.s[1].bad == 1,
          "qual: baseline + 4*tol floor governs over 3*baseline");

    memset(&q, 0, sizeof q);
    pl_qual_record(&q, 0, 10, 1000, 5000, 50);
    check(!q.unstable && q_hard_cnt(&q) == 1 && pl_qual_score(&q, 10) == 10 &&
              pl_qual_score(&q, 0) == 5000,
          "qual: single failed sample uses fallback when >0 and sample when 0");

    memset(&q, 0, sizeof q);
    pl_qual_record(&q, 1, 100, 1000, 5000, 50);
    for (int i = 0; i < 6; i++)
        pl_qual_record(&q, 1, i == 5 ? 2600 : 400, (uint64_t)(i + 2) * 1000, 5000, 50);
    check(q_bad_cnt(&q) == 6 && q.unstable && q.baseline == 100.0,
          "qual: 6/6 plateau with hard sample does not auto-rebase");

    memset(&q, 0, sizeof q);
    pl_qual_record(&q, 1, 100, 1000, 5000, 50);
    for (int i = 0; i < 6; i++)
        pl_qual_record(&q, 1, i % 2 ? 900 : 400, (uint64_t)(i + 2) * 1000, 5000, 50);
    check(q_bad_cnt(&q) == 6 && q.unstable && q.baseline == 100.0,
          "qual: 6/6 plateau with max >= 2*min does not auto-rebase");

    memset(&q, 0, sizeof q);
    pl_qual_record(&q, 1, 100, 1000, 5000, 50);
    for (int i = 0; i < 6; i++)
        pl_qual_record(&q, 1, 400 + (i % 2) * 20, (uint64_t)(i + 2) * 1000, 5000, 50);
    check(q_bad_cnt(&q) == 0 && !q.unstable && q.baseline >= 400.0,
          "qual: 6/6 non-hard plateau auto-rebases");

    memset(&q, 0, sizeof q);
    pl_qual_record(&q, 1, 100, 1000, 5000, 50);
    pl_qual_record(&q, 1, 100, 2000, 5000, 50);
    pl_qual_record(&q, 1, 100, 3000, 5000, 50);
    pl_qual_record(&q, 1, 4000, 4000, 5000, 50);
    check(pl_qual_score(&q, 4000) == 100, "qual: trimmed score drops worst outlier");

    memset(&q, 0, sizeof q);
    pl_qual_record(&q, 1, 100, 1000, 5000, 50);
    pl_qual_record(&q, 1, 120, 2000, 5000, 50);
    pl_qual_record(&q, 1, 140, 3000, 5000, 50);
    pl_qual_record(&q, 1, 4000, 4000, 5000, 50);
    check(pl_qual_score(&q, 4000) == 147, "qual: trimmed score adds 2*MAD on variance");
}

static void t_pool_lat_timeouts_and_select(void) {
    check(pool_select_parse("order") == POOL_SELECT_ORDER &&
              pool_select_parse("latency") == POOL_SELECT_LATENCY &&
              pool_select_parse("bad") == -1,
          "select parse: order, latency, reject others");
    all_alive();
    pool_new(1, POOL_BY_CONNECTION, 2);
    check(pl_probe_timeout_s() == 8 && pl_reach_ms() == POOL_REACH_MS,
          "order timeout: 8s default and full reach timeout");
    pool_lat_new(1, 2, 0, 50, 0, 0, NULL, 1, &fr_proto);
    check(pl_probe_timeout_s() == 5 && pl_reach_ms() == (POOL_REACH_MS < 5000 ? POOL_REACH_MS : 5000),
          "latency timeout: 5s default caps reach");
    pool_lat_new(1, 2, 0, 50, 0, 2, NULL, 1, &fr_proto);
    memset(g_reach_ok, 0, sizeof g_reach_ok);
    g_reach_timeout_seen = 0;
    pl_fb_probe_one(1);
    check(g_reach_timeout_seen == 2000, "pl_fb_probe_one caps reach at pl_reach_ms (2000 ms)");
    g_reach_ok[1] = 1;
    g_f_probe_t_seen = 0;
    pl_fb_probe_one(1);
    check(g_f_probe_t_seen == 2, "pl_fb_probe_one passes probe_timeout_s to probe");
    g_pl_clock_ms = 0;
}

static void t_pool_lat_rounds_rebalance_storm(void) {
    all_alive();
    int init[4] = { 100, 300, -1, 50 };
    pool_lat_new(3, 4, 0, 50, 0, 5, init, 1, NULL);
    check(g_pl.slot[0].node == 0 && g_pl.slot[1].node == 3 && g_pl.slot[2].node == 1,
          "init_lat: fills active slots in latency order");
    pool_new(1, POOL_BY_CONNECTION, 4);
    g_pl_clock_ms = CT;
    pool_note(2, 0);
    free(g_pl.slot);
    struct pool_cfg icf = {
        .proto = &f_proto, .node = f_at, .sel = g_cand, .sel_n = 4, .first = 0,
        .checked = 1, .active = 2, .by = POOL_BY_CONNECTION, .interval_s = 60,
        .silence_s = 20, .select = POOL_SELECT_LATENCY, .probe_timeout_s = 5,
        .tolerance_ms = 50, .init_lat = init,
    };
    pool_setup(&icf);
    check(g_pl.cand[2].fails == 1 && g_pl.cand[2].lat_at == 0 && g_pl.cand[2].qual.count == 1,
          "init_lat: pre-failed candidate keeps fails==1 without double backoff");
    int init_out[4] = { 100, -1, -1, -1 };
    pool_lat_new(2, 4, 0, 50, 0, 5, init_out, 1, NULL);
    check(g_pl.slot[0].node == 0 && g_pl.slot[1].node == -1 && g_pl.outage_swept == 1,
          "init_lat: sets outage_swept when all checked and empty slot remains");

    pool_lat_new(1, 3, 0, 50, 0, 5, NULL, 0, NULL);
    g_f_use_per_node = 1;
    g_f_probe_rc_of[0] = g_f_probe_rc_of[1] = g_f_probe_rc_of[2] = 0;
    g_f_ttfb_of[0] = 200; g_f_ttfb_of[1] = 80; g_f_ttfb_of[2] = 160;
    uint64_t when = 0;
    pthread_mutex_lock(&g_pl.mu);
    int c1 = pl_lat_pick(g_pl_clock_ms, &when);
    pthread_mutex_unlock(&g_pl.mu);
    check(c1 == 1, "lat round: picks reserve 1");
    pl_lat_probe(1);
    pthread_mutex_lock(&g_pl.mu);
    int c2 = pl_lat_pick(g_pl_clock_ms, &when);
    pthread_mutex_unlock(&g_pl.mu);
    check(c2 == 2, "lat round: picks reserve 2");
    pl_lat_probe(2);
    pthread_mutex_lock(&g_pl.mu);
    int done = pl_lat_pick(g_pl_clock_ms, &when);
    pthread_mutex_unlock(&g_pl.mu);
    check(done == PL_NEXT_LAT_DONE, "lat round: finishes after reserves");
    pl_lat_round_done();
    pl_lat_move();
    check(g_pl.slot[0].node == 1, "lat round: tier-0 no-probe slot yields to reachable stable reserve");

    pool_lat_new(2, 4, 0, 50, 0, 5, NULL, 1, NULL);
    pthread_mutex_lock(&g_pl.mu);
    g_pl.slot[0].node = 0; g_pl.slot[0].up = 1;
    g_pl.slot[1].node = 1; g_pl.slot[1].up = 1;
    pl_note_lat_net(0, 1, 100, g_pl_clock_ms, g_pl.net_gen);
    pl_note_lat_net(1, 1, 280, g_pl_clock_ms, g_pl.net_gen);
    pl_note_lat_net(2, 1, 200, g_pl_clock_ms, g_pl.net_gen);
    pl_note_lat_net(3, 1, 400, g_pl_clock_ms, g_pl.net_gen);
    g_pl.cand[0].qual.unstable = 0;
    g_pl.cand[1].qual.unstable = 1;
    g_pl.cand[2].qual.unstable = 1;
    g_pl.cand[3].qual.unstable = 1;
    struct pl_move mv[4];
    int nm = pl_lat_rebalance_locked(g_pl_clock_ms, mv);
    pthread_mutex_unlock(&g_pl.mu);
    check(nm == 0, "storm margin: active=2 unstable slot keeps node inside 1.5x margin (200+100 >= 280)");

    pthread_mutex_lock(&g_pl.mu);
    g_pl.cand[1].latency_ms = 320;
    nm = pl_lat_rebalance_locked(g_pl_clock_ms, mv);
    pthread_mutex_unlock(&g_pl.mu);
    check(nm == 1 && mv[0].slot == 1 && mv[0].new_node == 2,
          "storm margin: switches unstable slot beyond 1.5x margin (200+100 < 320)");

    pthread_mutex_lock(&g_pl.mu);
    g_pl.slot[0].node = 0; g_pl.slot[0].up = 1;
    g_pl.slot[1].node = 1; g_pl.slot[1].up = 1;
    g_pl.cand[0].latency_ms = 280; g_pl.cand[0].qual.unstable = 0; g_pl.cand[0].qual.count = 0;
    g_pl.cand[1].latency_ms = 100; g_pl.cand[1].qual.unstable = 0; g_pl.cand[1].qual.count = 0;
    g_pl.cand[2].latency_ms = 200; g_pl.cand[2].qual.unstable = 0; g_pl.cand[2].qual.count = 0;
    g_pl.cand[3].latency_ms = 5;   g_pl.cand[3].qual.unstable = 1; g_pl.cand[3].qual.count = 0;
    nm = pl_lat_rebalance_locked(g_pl_clock_ms, mv);
    pthread_mutex_unlock(&g_pl.mu);
    check(nm == 1 && mv[0].slot == 0 && mv[0].new_node == 2,
          "storm margin: stable tier uses normal tolerance (200+50 < 280) and skips unstable node 3");

    pool_lat_new(1, 4, 0, 50, 0, 5, NULL, 1, NULL);
    pthread_mutex_lock(&g_pl.mu);
    pl_note_lat_net(2, 1, 10, g_pl_clock_ms, g_pl.net_gen);
    g_pl.slot[0].up = 0;
    pthread_mutex_unlock(&g_pl.mu);
    g_f_use_per_node = 0;
    all_alive();
    memset(g_probes, 0, sizeof g_probes);
    pl_refill(0, 0, 0);
    check(g_pl.slot[0].node == 2 && g_probes[1] == 0 && g_probes[2] == 1,
          "non-split latency pl_refill prefers known faster live node over earlier unprobed node");

    pool_lat_new(1, 3, 0, 50, 0, 5, NULL, 1, NULL);
    g_fn[0].alive = g_fn[1].alive = g_fn[2].alive = 0;
    g_pl.slot[0].up = 0;
    g_pl.slot[0].retry = 15;
    pl_refill(0, 1, 0);
    check(g_pl.slot[0].retry == 30,
          "non-split latency pl_refill preserves rotation clock so retry doubles");

    g_f_use_per_node = 0;
    g_pl_clock_ms = 0;
    all_alive();
}

static int g_cb_mode;
static int g_cb_node;
static int g_cb_hits;
static void lat_race_cb(int idx) {
    if (g_cb_mode == 1 && idx == 0) {
        if (++g_cb_hits == 2) {
            g_cb_mode = 0;
            g_fn[0].alive = 1;
        }
    } else if (g_cb_mode == 2 && idx == 1) {
        g_cb_mode = 0;
        pthread_mutex_lock(&g_pl.mu);
        g_pl.slot[0].gen++;
        pthread_mutex_unlock(&g_pl.mu);
    } else if (g_cb_mode == 3 && idx == g_cb_node) {
        g_cb_mode = 0;
        pthread_mutex_lock(&g_pl.mu);
        g_pl.slot[1].node = idx;
        g_pl.slot[1].up = 1;
        g_pl.slot[1].gen++;
        pthread_mutex_unlock(&g_pl.mu);
    } else if (g_cb_mode == 4 && idx == g_cb_node) {
        g_cb_mode = 0;
        static const int ns[2] = { 0, 2 };
        pool_select(ns, 2);
    } else if (g_cb_mode == 5 && idx == g_cb_node) {
        if (++g_cb_hits == 1) {
            g_cb_mode = 0;
            g_fn[idx].alive = 0;
            pthread_mutex_lock(&g_pl.mu);
            g_pl.slot[1].node = idx;
            g_pl.slot[1].up = 1;
            g_pl.slot[1].gen++;
            pthread_mutex_unlock(&g_pl.mu);
        }
    } else if (g_cb_mode == 6 && idx == g_cb_node) {
        g_cb_mode = 0;
        const char *su[1] = { "https://mid.test/" };
        char swy[64] = "";
        svc_set(su, 1, swy, sizeof swy);
        pool_svc_changed(300);
    } else if (g_cb_mode == 8 && idx == g_cb_node) {
        if (++g_cb_hits == 2) {
            g_cb_mode = 0;
            g_fn[idx].alive = 0;
            pthread_mutex_lock(&g_pl.mu);
            g_pl.slot[1].node = idx;
            g_pl.slot[1].up = 1;
            g_pl.slot[1].gen++;
            pthread_mutex_unlock(&g_pl.mu);
        }
    } else if (g_cb_mode == 9 && idx == g_cb_node) {
        if (++g_cb_hits == 2) {
            g_cb_mode = 0;
            g_fn[idx].alive = 0;
            pool_net();
        }
    } else if (g_cb_mode == 10 && idx == g_cb_node) {
        g_cb_mode = 0;
        pthread_mutex_lock(&g_pl.mu);
        g_pl.cand[0].qual.unstable = 0;
        pthread_mutex_unlock(&g_pl.mu);
    }
}

static int esc_drain(void) {
    int sw = 0;
    for (int k = 0; k < 32 && g_pl.esc_on; k++) {
        if (g_pl.esc_at > g_pl_clock_ms) g_pl_clock_ms = g_pl.esc_at;
        sw |= pl_esc_step();
    }
    return sw;
}

static void esc_arm(int i, int node, unsigned gen) {
    pthread_mutex_lock(&g_pl.mu);
    pl_esc_arm_locked(i, node, gen);
    pthread_mutex_unlock(&g_pl.mu);
}

static int esc_run(int i, int node, unsigned gen) {
    esc_arm(i, node, gen);
    return esc_drain();
}

static void t_pool_lat_split_cadence_and_outage(void) {
    static const struct pool_proto p6 = { .ops = &f_ops, .probe = f_probe, .probe6 = f_lat_probe6, .name = f_name };
    all_alive();
    int init[5] = { 50, 100, 120, 140, 160 };
    pool_lat_new(1, 5, 15, 50, 0, 5, init, 1, &p6);
    g_f_probe6_calls = 0;
    g_pl_clock_ms = CT + 15000;
    pl_check(0);
    check(g_f_probe6_calls == 1, "split v6: runs on first check");
    g_pl_clock_ms = CT + 30000;
    pl_check(0);
    check(g_f_probe6_calls == 1, "split v6: skips before interval_s");

    memset(g_probes, 0, sizeof g_probes);
    g_fn[0].alive = 0;
    g_cb_mode = 1;
    g_cb_hits = 0;
    g_f_probe_cb = lat_race_cb;
    uint64_t t0 = g_pl_clock_ms = CT + 60000;
    pl_check(0);
    check(g_pl.slot[0].node == 0 && g_pl.slot[0].up && g_probes[0] == 2 &&
              g_pl_clock_ms == t0 + 1000 && g_probes[1] == 0,
          "split confirm: transient fail with had_live retries after 1s and stays");

    pthread_mutex_lock(&g_pl.mu);
    g_pl.cand[0].lat_at = 0;
    memset(&g_pl.cand[0].qual, 0, sizeof g_pl.cand[0].qual);
    pthread_mutex_unlock(&g_pl.mu);
    memset(g_probes, 0, sizeof g_probes);
    g_fn[0].alive = 0;
    g_cb_mode = 1;
    g_cb_hits = 0;
    t0 = g_pl_clock_ms = CT + 75000;
    pl_check(0);
    check(g_pl.slot[0].node == 0 && g_pl.slot[0].up && g_probes[0] == 2 &&
              g_pl_clock_ms == t0 + 1000,
          "split confirm: had_live==0 with has_live_free==1 still retries");

    pool_lat_new(1, 3, 15, 50, 0, 5, NULL, 1, &p6);
    g_pl.outage_swept = 1;
    g_pl.full_due = CT + 60000;
    g_fn[0].alive = g_fn[1].alive = g_fn[2].alive = 0;
    t0 = g_pl_clock_ms = CT + 15000;
    pl_check(0);
    check(g_pl.slot[0].up && g_pl.slot[0].fails == 1,
          "split outage: the first failed check is tolerated with the slot up and one fail counted");
    memset(g_probes, 0, sizeof g_probes);
    pl_check(0);
    check(!g_pl.slot[0].up && g_probes[0] == 1 && g_probes[1] == 1 && g_probes[2] == 1 &&
              g_pl_clock_ms == t0 && g_pl.outage_swept == 1,
          "split outage: up->down skips confirm and sweeps once into outage_swept");

    memset(g_probes, 0, sizeof g_probes);
    t0 = g_pl_clock_ms = CT + 30000;
    pl_check(0);
    check(!g_pl.slot[0].up && g_probes[0] == 1 && g_probes[1] == 0 && g_probes[2] == 0 &&
              g_pl_clock_ms == t0,
          "split outage: swept outage stays O(1) with zero reserve probes");

    int w0 = 0;
    pool_wake(&w0, 1);
    check(g_pl.outage_swept == 0 && g_pl.full_due == g_pl_clock_ms && g_pl.slot[0].probe_now == 1,
          "pool_wake clears outage_swept, resets full_due, and sets probe_now");

    g_pl.outage_swept = 1;
    g_pl.full_due = g_pl_clock_ms + 60000;
    g_pl.lat_round_at = g_pl_clock_ms;
    g_pl.slot[0].probe_now = 0;
    g_pl.net_gen = 0;
    pool_net();
    check(g_pl.outage_swept == 0 && g_pl.full_due == g_pl_clock_ms &&
              g_pl.lat_round_at == 0 && g_pl.slot[0].probe_now == 1,
          "pool_net clears outage_swept, lat_round_at, resets full_due, and sets probe_now");
    pl_lat_round_done();
    check(g_pl.full_due == g_pl_clock_ms,
          "pl_lat_round_done after mid-round pool_net leaves full_due intact");

    g_pl.outage_swept = 1;
    g_pl.full_due = g_pl_clock_ms;
    memset(g_probes, 0, sizeof g_probes);
    pl_refill_split(0, 1, 0);
    check(g_probes[0] == 1 && g_probes[1] == 1 && g_probes[2] == 1,
          "refill_split Step B re-sweeps when full_due is reached");

    pool_lat_new(2, 4, 15, 50, 0, 5, NULL, 1, &p6);
    g_pl.slot[0].node = 0; g_pl.slot[0].up = 0;
    g_pl.slot[1].node = 1; g_pl.slot[1].up = 0;
    g_pl.outage_swept = 0;
    g_fn[0].alive = g_fn[1].alive = g_fn[2].alive = g_fn[3].alive = 0;
    memset(g_probes, 0, sizeof g_probes);
    pl_refill_split(1, 0, 0);
    check(g_probes[2] == 0 && g_probes[3] == 0,
          "refill_split Step B: non-leader slot skips sweep when all slots are down");

    pthread_mutex_lock(&g_pl.mu);
    pl_note_lat_net(0, 1, 50, CT, g_pl.net_gen);
    pthread_mutex_unlock(&g_pl.mu);
    g_pl.outage_swept = 1;
    g_pl.full_due = CT + 60000;
    g_fn[0].alive = g_fn[1].alive = g_fn[2].alive = 0;
    g_pl.slot[0].up = 1;
    g_pl.slot[0].node = 0;
    g_pl_clock_ms = CT + 16000;
    g_cb_mode = 9;
    g_cb_hits = 0;
    g_cb_node = 0;
    g_f_probe_cb = lat_race_cb;
    pl_check(0);
    check(g_cb_mode == 0 && g_pl.cand[0].next <= g_pl_clock_ms,
          "split check Probe 2: net_gen re-snapshot keeps failed node due after pool_net");
    g_f_probe_cb = NULL;

    all_alive();
    int init5[5] = { 100, 10, 20, 30, 40 };
    pool_lat_new(1, 5, 15, 50, 0, 5, init5, 1, &p6);
    g_fn[1].alive = g_fn[2].alive = g_fn[3].alive = 0;
    g_hook_net_node = 1;
    pl_refill_split(0, 0, 1);
    check(g_hook_net_node == -1 && g_pl.cand[1].next <= g_pl_clock_ms,
          "refill_split Step A: net_gen snapshot keeps failed candidate due after pool_net");

    all_alive();
    pool_lat_new(1, 5, 15, 50, 0, 5, init5, 1, &p6);
    g_fn[1].alive = g_fn[2].alive = g_fn[3].alive = 0;
    g_f_probe6_calls = 0;
    memset(g_probes, 0, sizeof g_probes);
    pl_refill_split(0, 0, 1);
    check(g_pl.slot[0].node == 4 && g_probes[1] == 1 && g_probes[2] == 1 &&
              g_probes[3] == 1 && g_probes[4] == 0,
          "refill_split Step A: caps at 3 probes and commits 4th cached without a probe");

    all_alive();
    pool_lat_new(1, 3, 15, 50, 0, 5, init5, 1, &p6);
    pthread_mutex_lock(&g_pl.mu);
    pl_qual_record_cand_locked(0, 1, 400, CT + 1000);
    pl_qual_record_cand_locked(0, 1, 400, CT + 2000);
    pthread_mutex_unlock(&g_pl.mu);
    g_fn[0].alive = 0;
    g_cb_mode = 1;
    g_cb_hits = 0;
    g_f_probe_cb = lat_race_cb;
    g_pl_clock_ms = CT + 3000;
    pl_check(0);
    esc_drain();
    check(g_pl.slot[0].node == 1 && g_pl.slot[0].up,
          "split confirm: Probe 2 success on unstable node falls through to escape");

    all_alive();
    int init_unp[4] = { 50, 60, -1, -1 };
    pool_lat_new(3, 4, 15, 50, 0, 5, init_unp, 1, &p6);
    g_fn[2].alive = 1;
    g_fn[3].alive = 0;
    g_pl.slot[0].unproven = PL_UNPROVEN - 1;
    g_pl.slot[0].kick = 1;
    g_pl.slot[0].lost = 0;
    g_f_probe_cb = NULL;
    memset(g_probes, 0, sizeof g_probes);
    g_pl_clock_ms = CT + 15000;
    pl_check(0);
    check(g_pl.slot[0].node == 2 && g_pl.slot[0].up && g_pl.slot[1].node == 1 &&
              g_pl.slot[1].up && g_probes[2] == 1 && g_pl_clock_ms == CT + 15000,
          "split unproven: keeps had_live=1 and sweeps Step B without 1s confirm");

    g_f_probe_cb = NULL;
    g_pl_clock_ms = 0;
    all_alive();
}

static void t_a_split_slot_without_a_live_alternative_survives_one_loss(void) {
    static const struct pool_proto p6 = { .ops = &f_ops, .probe = f_probe, .probe6 = f_lat_probe6, .name = f_name };
    all_alive();
    g_f_probe_cb = NULL;
    pool_lat_new(0, 1, 15, 50, 0, 5, NULL, 1, &p6);
    memset(g_probes, 0, sizeof g_probes);
    g_fn[0].alive = 0;
    uint64_t t0 = g_pl_clock_ms = CT + 15000;
    pl_check(0);
    check(g_pl.slot[0].node == 0 && g_pl.slot[0].up && g_probes[0] == 1 && g_pl_clock_ms == t0 &&
              g_pl.slot[0].fails == 1 && g_pl.slot[0].due == t0 + PL_CONFIRM_S * 1000ull,
          "split no alternative: one failed check keeps the slot up and due in PL_CONFIRM_S");
    pl_check(0);
    check(!g_pl.slot[0].up && g_probes[0] == 2 && g_pl.slot[0].fails == 0 &&
              g_pl.slot[0].due == t0 + PL_RETRY_S * 1000ull,
          "split no alternative: a second failed check takes the slot down");
    g_pl_clock_ms = 0;
    all_alive();
}

static void t_a_split_slot_without_a_live_alternative_goes_down_at_once_when_lost(void) {
    static const struct pool_proto p6 = { .ops = &f_ops, .probe = f_probe, .probe6 = f_lat_probe6, .name = f_name };
    all_alive();
    g_f_probe_cb = NULL;
    pool_lat_new(0, 1, 15, 50, 0, 5, NULL, 1, &p6);
    memset(g_probes, 0, sizeof g_probes);
    g_fn[0].alive = 0;
    g_pl_clock_ms = CT + 15000;
    pthread_mutex_lock(&g_pl.mu);
    g_pl.slot[0].lost = 1;
    pthread_mutex_unlock(&g_pl.mu);
    pl_check(0);
    check(!g_pl.slot[0].up && g_probes[0] == 1,
          "split no alternative: a failed check on a lost slot takes it down at once");
    g_pl_clock_ms = 0;
    all_alive();
}

static void t_a_split_slot_with_a_live_alternative_confirms_in_one_second(void) {
    static const struct pool_proto p6 = { .ops = &f_ops, .probe = f_probe, .probe6 = f_lat_probe6, .name = f_name };
    all_alive();
    g_f_probe_cb = NULL;
    int init[3] = { 50, 100, 120 };
    pool_lat_new(0, 3, 15, 50, 0, 5, init, 1, &p6);
    memset(g_probes, 0, sizeof g_probes);
    g_fn[0].alive = 0;
    uint64_t t0 = g_pl_clock_ms = CT + 15000;
    pl_check(0);
    check(g_pl.slot[0].node == 1 && g_pl.slot[0].up && g_probes[0] == 2 && g_probes[1] == 1 &&
              g_pl_clock_ms == t0 + 1000,
          "split live alternative: one failed check retries after 1s, then the slot moves to the live alternative");
    g_pl_clock_ms = 0;
    all_alive();
}

static void t_pool_lat_escape_unstable_races(void) {
    all_alive();
    int init[4] = { 100, 10, 20, 30 };
    pool_lat_new(2, 4, 15, 50, 0, 5, init, 1, NULL);
    pthread_mutex_lock(&g_pl.mu);
    g_pl.slot[0].node = 0; g_pl.slot[0].up = 1;
    g_pl.slot[1].node = 3; g_pl.slot[1].up = 1;
    g_pl.cand[0].qual.unstable = 1;
    g_pl.cand[1].qual.unstable = 0;
    g_pl.cand[2].qual.unstable = 0;
    unsigned gen0 = g_pl.slot[0].gen;
    pthread_mutex_unlock(&g_pl.mu);

    g_cb_mode = 3;
    g_cb_node = 1;
    g_f_probe_cb = lat_race_cb;
    memset(g_probes, 0, sizeof g_probes);
    int sw = esc_run(0, 0, gen0);
    check(sw == 1 && g_pl.slot[0].node == 2 && g_pl.slot[1].node == 1 && g_probes[1] == 1 && g_probes[2] == 2,
          "escape: candidate taken during probe 1 is skipped and next stable candidate wins");

    pool_lat_new(2, 4, 15, 50, 0, 5, init, 1, NULL);
    pthread_mutex_lock(&g_pl.mu);
    g_pl.slot[0].node = 0; g_pl.slot[0].up = 1;
    g_pl.slot[1].node = 3; g_pl.slot[1].up = 1;
    g_pl.cand[0].qual.unstable = 1;
    gen0 = g_pl.slot[0].gen;
    pthread_mutex_unlock(&g_pl.mu);
    g_cb_mode = 2;
    memset(g_probes, 0, sizeof g_probes);
    sw = esc_run(0, 0, gen0);
    check(sw == 0 && g_pl.slot[0].gen == gen0 + 1 && g_probes[1] == 1 && g_probes[2] == 0,
          "escape: sl->gen change aborts escape cleanly");

    pool_lat_new(1, 3, 15, 50, 0, 5, init, 1, NULL);
    pthread_mutex_lock(&g_pl.mu);
    g_pl.cand[0].qual.unstable = 1;
    gen0 = g_pl.slot[0].gen;
    pthread_mutex_unlock(&g_pl.mu);
    g_f_probe_cb = NULL;
    g_hook_net_node = 1;
    g_fn[1].alive = 0;
    sw = esc_run(0, 0, gen0);
    check(sw == 1 && g_pl.slot[0].node == 2 && g_pl.cand[1].next <= g_pl_clock_ms,
          "escape: net_gen snapshot keeps failed candidate due after pool_net");

    pool_lat_new(2, 4, 15, 50, 0, 5, init, 1, NULL);
    pthread_mutex_lock(&g_pl.mu);
    g_pl.slot[0].node = 0; g_pl.slot[0].up = 1;
    g_pl.slot[1].node = 3; g_pl.slot[1].up = 1;
    g_pl.cand[0].qual.unstable = 1;
    uint64_t lat1_before = g_pl.cand[1].lat_at;
    gen0 = g_pl.slot[0].gen;
    pthread_mutex_unlock(&g_pl.mu);
    g_cb_mode = 5;
    g_cb_hits = 0;
    g_cb_node = 1;
    g_f_probe_cb = lat_race_cb;
    g_pl_clock_ms = CT + 5000;
    sw = esc_run(0, 0, gen0);
    check(sw == 1 && g_pl.slot[0].node == 2 && g_pl.cand[1].lat_at == lat1_before &&
              g_pl.cand[1].qual.last_at == CT + 5000,
          "escape: failed probe on taken candidate preserves lat_at while recording qual");
    all_alive();

    pool_lat_new(2, 4, 15, 50, 0, 5, init, 1, NULL);
    pthread_mutex_lock(&g_pl.mu);
    g_pl.slot[0].node = 0; g_pl.slot[0].up = 1;
    g_pl.slot[1].node = 3; g_pl.slot[1].up = 1;
    g_pl.cand[0].qual.unstable = 1;
    gen0 = g_pl.slot[0].gen;
    pthread_mutex_unlock(&g_pl.mu);
    g_f_probe_cb = NULL;
    memset(g_probes, 0, sizeof g_probes);
    esc_arm(0, 0, gen0);
    pl_esc_step();
    pthread_mutex_lock(&g_pl.mu);
    g_pl.slot[1].node = 1;
    g_pl.slot[1].up = 1;
    g_pl.slot[1].gen++;
    pthread_mutex_unlock(&g_pl.mu);
    sw = esc_drain();
    check(sw == 1 && g_pl.slot[0].node == 2 && g_pl.slot[1].node == 1 && g_probes[1] == 1 && g_probes[2] == 2,
          "escape: candidate taken during confirm wait is skipped without Probe 2");

    static const struct pool_proto p6e = { .ops = &f_ops, .probe = f_probe, .probe6 = f_lat_probe6, .name = f_name };
    pool_lat_new(1, 3, 15, 50, 0, 5, init, 1, &p6e);
    pthread_mutex_lock(&g_pl.mu);
    g_pl.cand[0].qual.unstable = 1;
    g_pl.slot[0].skip6 = 0;
    pthread_mutex_unlock(&g_pl.mu);
    g_f_probe6_calls = 0;
    pl_check(0);
    check(g_pl.slot[0].node == 0 && g_f_probe6_calls == 1 && g_pl.esc_on,
          "pl_check arms the escape and probes IPv6 on the node it checked");
    esc_drain();
    check(g_pl.slot[0].node == 1 && g_f_probe6_calls == 2 && g_pl.slot[0].v6 == 1,
          "escape: the swap probes IPv6 on the replacement");

    pool_lat_new(1, 3, 15, 50, 0, 5, init, 1, NULL);
    pthread_mutex_lock(&g_pl.mu);
    g_pl.cand[0].qual.unstable = 1;
    gen0 = g_pl.slot[0].gen;
    pthread_mutex_unlock(&g_pl.mu);
    g_cb_mode = 6;
    g_cb_node = 1;
    g_f_probe_cb = lat_race_cb;
    sw = esc_run(0, 0, gen0);
    check(sw == 0 && g_pl.slot[0].node == 0 && g_pl.svc_n == 1,
          "escape: mid-probe svc_n change aborts escape cleanly");
    char swy[64] = "";
    svc_set(NULL, 0, swy, sizeof swy);
    pool_svc_changed(300);

    all_alive();
    pool_lat_new(2, 4, 15, 50, 0, 5, init, 1, NULL);
    pthread_mutex_lock(&g_pl.mu);
    g_pl.slot[0].node = 0; g_pl.slot[0].up = 1;
    g_pl.slot[1].node = 3; g_pl.slot[1].up = 1;
    g_pl.cand[0].qual.unstable = 1;
    lat1_before = g_pl.cand[1].lat_at;
    gen0 = g_pl.slot[0].gen;
    pthread_mutex_unlock(&g_pl.mu);
    g_cb_mode = 8;
    g_cb_hits = 0;
    g_cb_node = 1;
    g_f_probe_cb = lat_race_cb;
    g_pl_clock_ms = CT + 7000;
    sw = esc_run(0, 0, gen0);
    check(sw == 1 && g_pl.slot[0].node == 2 && g_pl.slot[1].node == 1 &&
              g_pl.cand[1].lat_at == CT + 7000 && g_pl.cand[1].qual.last_at == CT + 8000,
          "escape: Probe 2 fail on taken candidate preserves lat_at, records qual, switches to 2");

    all_alive();
    pool_lat_new(1, 3, 15, 50, 0, 5, init, 1, NULL);
    pthread_mutex_lock(&g_pl.mu);
    g_pl.cand[0].qual.unstable = 1;
    gen0 = g_pl.slot[0].gen;
    pthread_mutex_unlock(&g_pl.mu);
    g_cb_mode = 9;
    g_cb_hits = 0;
    g_cb_node = 1;
    g_f_probe_cb = lat_race_cb;
    g_pl_clock_ms = CT + 9000;
    sw = esc_run(0, 0, gen0);
    check(sw == 1 && g_pl.slot[0].node == 2 && g_pl.cand[1].next <= g_pl_clock_ms,
          "escape: net_gen2 snapshot keeps Probe 2 failed candidate due after pool_net");

    all_alive();
    int init_f[4] = { 100, 10, 15, 25 };
    pool_lat_new(1, 4, 15, 50, 0, 5, init_f, 1, NULL);
    const char *su2[2] = { "https://svc1.test/", "https://svc2.test/" };
    char swy2[64] = "";
    svc_set(su2, 2, swy2, sizeof swy2);
    pool_svc_changed(300);
    pthread_mutex_lock(&g_pl.mu);
    pl_svc_note(0, 0, 0); pl_svc_note(0, 1, 1);
    pl_svc_note(1, 0, 1); pl_svc_note(1, 1, 1);
    pl_svc_note(2, 0, 0); pl_svc_note(2, 1, 0);
    pl_svc_note(3, 0, 0); pl_svc_note(3, 1, 1);
    g_pl.cand[0].qual.unstable = 1;
    gen0 = g_pl.slot[0].gen;
    pthread_mutex_unlock(&g_pl.mu);
    g_f_probe_cb = NULL;
    memset(g_probes, 0, sizeof g_probes);
    sw = esc_run(0, 0, gen0);
    check(sw == 1 && g_pl.slot[0].node == 3 && g_probes[1] == 0 && g_probes[2] == 0,
          "escape: svc_n=2 skips lower and higher fit_tier candidates and uses equal fit_tier");
    svc_set(NULL, 0, swy2, sizeof swy2);
    pool_svc_changed(300);

    all_alive();
    int init_u[5] = { 200, 10, 20, 30, 40 };
    pool_lat_new(1, 5, 15, 50, 0, 5, init_u, 1, NULL);
    pthread_mutex_lock(&g_pl.mu);
    g_pl.cand[0].qual.unstable = 1;
    gen0 = g_pl.slot[0].gen;
    pthread_mutex_unlock(&g_pl.mu);
    g_f_use_per_node = 1;
    g_f_probe_rc_of[1] = g_f_probe_rc_of[2] = g_f_probe_rc_of[3] = 0;
    g_f_ttfb_of[1] = g_f_ttfb_of[2] = g_f_ttfb_of[3] = 150;
    g_pl_clock_ms = CT + 1000;
    memset(g_probes, 0, sizeof g_probes);
    sw = esc_run(0, 0, gen0);
    check(sw == 0 && g_pl.slot[0].node == 0 && g_probes[4] == 0,
          "escape: refuses unprobed top candidate after 3 probes (tried[tpos] != 2)");
    g_f_use_per_node = 0;

    all_alive();
    pool_lat_new(1, 3, 15, 50, 0, 5, init, 1, NULL);
    pthread_mutex_lock(&g_pl.mu);
    g_pl.cand[0].qual.unstable = 1;
    gen0 = g_pl.slot[0].gen;
    pthread_mutex_unlock(&g_pl.mu);
    g_cb_mode = 10;
    g_cb_node = 1;
    g_f_probe_cb = lat_race_cb;
    sw = esc_run(0, 0, gen0);
    check(sw == 0 && g_pl.slot[0].node == 0,
          "escape: aborts when orig_node becomes stable mid-escape");

    g_f_probe_cb = NULL;
    g_hook_net_node = -1;
    g_pl_clock_ms = 0;
    all_alive();
}

static struct conn *side_conn(uint16_t sport, int udp, int sock);

static void *dekker_activity_worker(void *arg) {
    (void)arg;
    pl_activity();
    return NULL;
}

static void t_pool_lat_idle_dekker_and_rawrelay(void) {
    all_alive();
    pool_lat_new(1, 2, 15, 50, 0, 5, NULL, 1, NULL);
    check(g_pl_ops.activity == NULL, "idle off: dialer activity callback is NULL");

    pool_lat_new(1, 2, 15, 50, 60, 5, NULL, 1, NULL);
    check(g_pl_ops.activity != NULL, "idle on: dialer activity callback is wired");
    g_pl_clock_ms = CT + 59000;
    pthread_mutex_lock(&g_pl.mu);
    check(pl_enter_idle_locked(g_pl_clock_ms) == 0 && !g_pl.idle, "idle: stays awake before timeout");
    g_pl_clock_ms = CT + 61000;
    g_pl.slot[0].fails = 1;
    g_pl.slot[0].due = g_pl_clock_ms;
    int cand = -1;
    int nxt = pl_next(&cand);
    pthread_mutex_unlock(&g_pl.mu);
    check(nxt == 0 && !g_pl.idle, "idle: confirming slot prevents sleeping");
    g_pl.slot[0].fails = 0;
    g_pl.slot[0].due = g_pl_clock_ms + 60000;
    pthread_mutex_lock(&g_pl.mu);
    check(pl_enter_idle_locked(g_pl_clock_ms) == 1 && g_pl.idle == 1, "idle: enters sleep after timeout");
    pthread_mutex_unlock(&g_pl.mu);

    g_pl_clock_ms = CT + 125000;
    g_pl.outage_swept = 1;
    g_pl_ops.activity(g_dl->ctx);
    check(g_pl.idle == 0 && g_pl.slot[0].probe_now == 1 && g_pl.full_due == g_pl_clock_ms &&
              g_pl.outage_swept == 0,
          "idle wake via activity callback refreshes stale slot and clears outage_swept");

    g_pl_clock_ms = CT + 200000;
    pthread_mutex_lock(&g_pl.mu);
    g_pl.cf.interval_s = 120;
    g_pl.slot[0].checked_at = CT + 190000;
    g_pl.slot[0].probe_now = 0;
    g_pl.slot[0].due = CT + 250000;
    check(pl_enter_idle_locked(g_pl_clock_ms) == 1 && g_pl.idle == 1, "idle: re-enters sleep");
    pthread_mutex_unlock(&g_pl.mu);
    g_pl_clock_ms = CT + 205000;
    g_pl_ops.activity(g_dl->ctx);
    check(g_pl.idle == 0 && g_pl.slot[0].probe_now == 0 && g_pl.slot[0].due == CT + 205000,
          "idle non-stale wake keeps probe_now clear and schedules next slot check");
    g_pl.cf.interval_s = 60;

    g_pl.slot[0].up = 0;
    g_pl_clock_ms = CT + 300000;
    pthread_mutex_lock(&g_pl.mu);
    g_pl.last_active_s = (uint32_t)((CT + 205000) / 1000ull);
    check(pl_enter_idle_locked(g_pl_clock_ms) == 1 && g_pl.idle == 1, "idle: sleeps while down");
    pthread_mutex_unlock(&g_pl.mu);
    g_pl_clock_ms = CT + 310000;
    unsigned char fake_sess[PL_HDR + sizeof(struct fsess)] = { 0 };
    struct flow_key fk = cli_key();
    g_pl_ops.flow_open(g_dl->ctx, fake_sess, &fk, 0, 0);
    check(g_pl.idle == 0 && g_pl.slot[0].probe_now == 1,
          "idle wake via pl_flow_open wakes sleeping down outage");

    g_pl.slot[0].up = 1;
    g_pl.slot[0].probe_now = 0;
    g_pl_clock_ms = CT + 400000;
    pthread_mutex_lock(&g_pl.mu);
    g_pl.last_active_s = (uint32_t)((CT + 310000) / 1000ull);
    check(pl_enter_idle_locked(g_pl_clock_ms) == 1 && g_pl.idle == 1, "idle: sleeps before rawrelay");
    pthread_mutex_unlock(&g_pl.mu);
    int rsp[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, rsp) == 0) {
        struct conn *rc = side_conn(53999, 0, 1);
        rc->fd = rsp[0];
        rc->cfd = rsp[1];
        rc->raw = RAW_NODE_NB;
        const char msg[] = "hi";
        if (write(rsp[1], msg, sizeof msg) == (ssize_t)sizeof msg) {
            g_pl_clock_ms = CT + 470000;
            conn_raw_drive(rc, DIAL_RAW_RX, 1024);
        }
        check(g_pl.idle == 0 && g_pl.slot[0].probe_now == 1,
              "idle wake via conn_raw_drive fires dialer activity callback");
        close(rsp[0]);
        close(rsp[1]);
        rc->fd = rc->cfd = -1;
        conn_drop(rc);
    } else {
        check(0, "rawrelay idle socketpair");
    }

    g_pl.slot[0].up = 1;
    g_pl.slot[0].probe_now = 0;
    g_pl_clock_ms = CT + 600000;
    int stuck = 0;
    for (int it = 0; it < 200; it++) {
        __atomic_store_n(&g_pl.idle, 0, __ATOMIC_RELAXED);
        __atomic_store_n(&g_pl.last_active_s, (uint32_t)((CT + 500000) / 1000ull), __ATOMIC_RELAXED);
        pthread_t th;
        pthread_create(&th, NULL, dekker_activity_worker, NULL);
        pthread_mutex_lock(&g_pl.mu);
        pl_enter_idle_locked(g_pl_clock_ms);
        pthread_mutex_unlock(&g_pl.mu);
        pthread_join(th, NULL);
        if (__atomic_load_n(&g_pl.idle, __ATOMIC_RELAXED)) stuck++;
    }
    check(stuck == 0, "idle Dekker: concurrent pl_activity never leaves pool asleep");

    g_pl.svc_n = 1;
    g_pl.svc_wait = 1;
    g_pl.svc_bad_at[0] = CT + 500000;
    g_pl.slot[0].due = CT + 900000;
    g_pl.slot[0].probe_now = 0;
    g_pl_clock_ms = CT + 560000;
    __atomic_store_n(&g_pl.last_active_s, (uint32_t)((CT + 400000) / 1000ull), __ATOMIC_RELAXED);
    pthread_mutex_lock(&g_pl.mu);
    int idle_sw = pl_next(&stuck);
    pthread_mutex_unlock(&g_pl.mu);
    check(idle_sw == -1 && g_pl.idle == 1,
          "idle: pl_next wakes to emit expired deferred svc report");
    g_pl.svc_n = 0;
    g_pl.svc_wait = 0;
    g_pl.svc_bad_at[0] = 0;
    g_pl_clock_ms = 0;
}

static void t_pool_lat_select_and_late_probe(void) {
    all_alive();
    int init[4] = { 10, 20, 30, 40 };
    pool_lat_new(1, 4, 15, 50, 0, 5, init, 1, NULL);
    static const int s_drop[3] = { 0, 1, 2 };
    pool_select(s_drop, 3);
    check(g_pl.cand[3].lat_at == 0 && g_pl.cand[3].qual.count == 0 && g_pl.cand[1].lat_at > 0,
          "pool_select: clears removed node qual/lat and preserves surviving node");
    memset(g_probes, 0, sizeof g_probes);
    uint64_t saved_retry = g_pl.svc_retry_at;
    pl_lat_probe(3);
    pl_fb_probe_one(3);
    check(g_probes[3] == 0 && g_pl.cand[3].lat_at == 0 && g_pl.cand[3].qual.count == 0 &&
              g_pl.svc_retry_at == saved_retry,
          "pl_lat_probe and pl_fb_probe_one skip removed node after pool_select");
    static const int s_readd[4] = { 0, 1, 2, 3 };
    g_pl.cand[3].lat_at = CT;
    g_pl.cand[3].qual.count = 1;
    pool_select(s_readd, 4);
    check(g_pl.cand[3].lat_at == 0 && g_pl.cand[3].qual.count == 0,
          "pool_select: clears re-added node qual/lat");

    g_cb_mode = 4;
    g_cb_node = 1;
    g_f_probe_cb = lat_race_cb;
    pl_lat_probe(1);
    check(g_pl.cand[1].lat_at == 0 && g_pl.cand[1].qual.count == 0,
          "late pl_lat_probe after pool_select does not pollute removed node");

    g_pl.lat_round_at = 0;
    g_pl.full_due = g_pl_clock_ms;
    pl_lat_round_done();
    check(g_pl.full_due == g_pl_clock_ms,
          "pl_lat_round_done returns early when lat_round_at was cleared");

    pool_lat_new(1, 2, 0, 50, 0, 5, init, 1, NULL);
    g_pl_clock_ms = CT + 10000;
    g_pl.full_due = g_pl_clock_ms;
    g_pl.lat_round_at = 0;
    g_pl.cand[0].latency_ms = 100;
    g_pl.cand[0].qual.count = 0;
    g_pl.cand[1].latency_ms = 1;
    g_pl.cand[1].qual.count = 0;
    uint64_t fw = 0;
    pthread_mutex_lock(&g_pl.mu);
    int fp = pl_lat_pick(g_pl_clock_ms, &fw);
    pthread_mutex_unlock(&g_pl.mu);
    check(fp == PL_NEXT_LAT_DONE && g_pl.lat_round_at != 0,
          "pl_lat_pick returns PL_NEXT_LAT_DONE when all free candidates are fresh");
    pl_lat_round_done();
    pl_lat_move();
    check(g_pl.slot[0].node == 1,
          "pl_lat_round_done rebalances onto fresh faster reserve");

    pool_lat_new(1, 2, 0, 50, 0, 5, init, 1, NULL);
    g_pl_clock_ms = CT + 10000;
    g_pl.net_gen = 0;
    pool_net();
    pthread_mutex_lock(&g_pl.mu);
    int nf = pl_lat_pick(g_pl_clock_ms, &fw);
    pthread_mutex_unlock(&g_pl.mu);
    check(nf == 1 && g_pl.lat_force_at == g_pl_clock_ms,
          "pool_net bypasses fresh_ms in pl_lat_pick");
    pl_lat_round_done();
    check(g_pl.lat_force_at == g_pl_clock_ms,
          "pl_lat_round_done keeps the time of the network change");

    pool_lat_new(1, 3, 0, 50, 0, 5, NULL, 1, NULL);
    g_pl_clock_ms = CT + 50000;
    g_pl.full_due = g_pl_clock_ms;
    g_pl.lat_round_at = 0;
    pthread_mutex_lock(&g_pl.mu);
    pl_note_lat_net(1, 1, 20, g_pl_clock_ms - 1000, g_pl.net_gen);
    pl_note_lat_net(2, 1, 30, g_pl_clock_ms - 70000, g_pl.net_gen);
    int mp1 = pl_lat_pick(g_pl_clock_ms, &fw);
    pthread_mutex_unlock(&g_pl.mu);
    check(mp1 == 2, "pl_lat_pick mixed round picks stale reserve 2 over fresh 1");
    pl_lat_probe(2);
    pthread_mutex_lock(&g_pl.mu);
    int mp2 = pl_lat_pick(g_pl_clock_ms, &fw);
    pthread_mutex_unlock(&g_pl.mu);
    check(mp2 == PL_NEXT_LAT_DONE, "pl_lat_pick mixed round finishes without re-probing fresh reserve 1");

    g_fn[2].alive = 0;
    g_pl.lat_round_at = 0;
    g_pl.cand[2].lat_at = 0;
    g_pl.cand[2].fails = 0;
    g_pl.cand[2].last = 0;
    g_hook_net_node = 2;
    g_pl_clock_ms = CT + 55000;
    pl_lat_probe(2);
    check(g_hook_net_node == -1 && g_pl.cand[2].next <= g_pl_clock_ms,
          "pl_lat_probe: net_gen snapshot keeps failed reserve due after pool_net");
    g_fn[2].alive = 1;

    pool_new(1, POOL_BY_CONNECTION, 2);
    g_pl.cf.idle_timeout_s = 60;
    g_pl.slot[0].probe_now = 0;
    static const int s_only1[1] = { 1 };
    pool_select(s_only1, 1);
    check(g_pl.slot[0].probe_now == 1,
          "pool_select in order mode sets probe_now on drained slot");

    pool_lat_new(2, 3, 15, 50, 0, 5, init, 1, NULL);
    g_pl.slot[1].node = -1;
    g_pl.slot[1].up = 0;
    uint64_t old_lat = g_pl.cand[1].lat_at;
    g_cb_mode = 3;
    g_cb_node = 1;
    g_pl_clock_ms = CT + 5000;
    pl_lat_probe(1);
    check(g_pl.cand[1].lat_at == old_lat,
          "late pl_lat_probe for candidate taken mid-probe does not overwrite slot record");
    g_f_probe_cb = NULL;
    g_pl_clock_ms = 0;
}

static void t_pool_lat_svc_and_net_coexist(void) {
    all_alive();
    int init[4] = { 50, 60, 70, 80 };
    pool_lat_new(2, 4, 15, 50, 0, 5, init, 1, NULL);
    const char *surls[1] = { "https://svc.test/" };
    char swhy[128] = "";
    svc_set(surls, 1, swhy, sizeof swhy);
    pool_svc_changed(300);
    g_svc_v[0][0] = SV_FAIL;
    pthread_mutex_lock(&g_pl.mu);
    pl_svc_note(0, 0, 0);
    pl_svc_note(1, 0, 1);
    pl_svc_note(2, 0, 1);
    pl_svc_note(3, 0, 0);
    g_pl.cand[0].qual.count = 0;
    g_pl.cand[1].qual.count = 0;
    g_pl.cand[2].qual.count = 0;
    g_pl.cand[3].qual.count = 0;
    g_pl.cand[0].latency_ms = 100;
    g_pl.cand[1].latency_ms = 100;
    g_pl.cand[2].latency_ms = 10;
    g_pl.cand[3].latency_ms = 120;
    struct pl_move mv[2];
    int nm = pl_lat_rebalance_locked(g_pl_clock_ms, mv);
    check(nm == 1 && mv[0].slot == 1 && mv[0].new_node == 2 && g_pl.slot[0].node == 0,
          "lat+svc rebalance: refuses blind fit_tier<want_fit swap and allows equal fit_tier swap");
    g_pl.cand[2].latency_ms = 100;
    g_pl.cand[3].latency_ms = 1;
    g_pl.slot[1].node = 1;
    g_pl.cand[1].latency_ms = 100;
    nm = pl_lat_rebalance_locked(g_pl_clock_ms, mv);
    check(nm == 1 && mv[0].slot == 0 && mv[0].new_node == 3 && g_pl.slot[1].node == 1,
          "lat+svc rebalance: refuses fit_tier>want_fit swap into tier-0 slot");
    g_pl.slot[0].node = 0;
    g_pl.slot[1].node = 2;
    g_pl.cand[2].latency_ms = 10;
    g_pl.fb_cand = 1;
    g_pl.fb_stage = 2;
    g_pl.fb_slot = 0;
    g_pl.fb_gen = g_pl.slot[0].gen + 99;
    uint64_t when = 0;
    int p = pl_fb_pick(g_pl_clock_ms, &when, 1);
    check(g_pl.fb_cand == -1 && p == 1, "fb_pick(svc_only): resets stale fb_cand on changed fb_gen");
    g_pl.fb_cand = 2;
    g_pl.fb_stage = 1;
    p = pl_fb_pick(g_pl_clock_ms, &when, 1);
    check(g_pl.fb_cand == -1 && p == 1, "fb_pick(svc_only): resets fb_cand when taken");
    pl_svc_note(0, 0, 1);
    g_pl.fb_cand = 3;
    p = pl_fb_pick(g_pl_clock_ms, &when, 1);
    check(p == -1 && g_pl.fb_cand == -1, "fb_pick(svc_only): clears fb_cand when wt drops to 0");
    pl_svc_note(0, 0, 0);
    pl_mark_down(1);
    p = pl_fb_pick(g_pl_clock_ms, &when, 1);
    check(p == 3, "fb_pick(svc_only): skips down candidate 1");
    pthread_mutex_unlock(&g_pl.mu);
    g_svc_v[0][0] = SV_PASS;
    pthread_mutex_lock(&g_pl.mu);
    g_pl.fb_cand = 3;
    g_pl.slot[0].svc_next = 0;
    pthread_mutex_unlock(&g_pl.mu);
    pl_svc_check(0);
    check(g_pl.fb_cand == -1, "pl_svc_check: clears fb_cand when wt drops to 0");

    pthread_mutex_lock(&g_pl.mu);
    g_pl.fb_cand = 1;
    uint64_t lw = 0;
    check(pl_lat_pick(g_pl_clock_ms, &lw) == -1, "pl_lat_pick pauses while fb_cand >= 0");
    g_pl.fb_cand = -1;
    g_pl.slot[0].due = g_pl_clock_ms + 60000;
    g_pl.slot[1].due = g_pl_clock_ms + 60000;
    g_pl.slot[0].svc_due = g_pl_clock_ms + 60000;
    g_pl.slot[1].svc_due = g_pl_clock_ms + 60000;
    g_pl.slot[0].probe_now = g_pl.slot[1].probe_now = 0;
    g_pl.slot[0].fails = g_pl.slot[1].fails = 0;
    g_pl.full_due = g_pl_clock_ms;
    pl_svc_note(0, 0, 0);
    pl_unmark_down(1);
    g_pl.cand[3].lat_at = 0;
    g_pl.cand[1].lat_at = 0;
    int nc = -1;
    int nr = pl_next(&nc);
    check(nr == PL_NEXT_FB && nc == 1,
          "pl_next in latency mode returns PL_NEXT_FB when svc_n > 0 and wt > 0");
    pl_svc_note(0, 0, 1);
    nr = pl_next(&nc);
    check(nr == PL_NEXT_LAT,
          "pl_next in latency mode resumes PL_NEXT_LAT when wt drops to 0");
    pl_svc_note(0, 0, 0);
    g_pl.lat_round_at = 0;
    pthread_mutex_unlock(&g_pl.mu);

    g_f_use_per_node = 1;
    g_f_probe_rc_of[1] = 0;
    g_f_ttfb_of[1] = 77;
    g_pl.cand[1].lat_at = 0;
    g_pl.cand[1].qual.count = 0;
    g_pl_clock_ms = CT + 9000;
    pl_fb_probe_one(1);
    check(g_pl.cand[1].latency_ms == 77 && g_pl.cand[1].lat_at == CT + 9000 && g_pl.cand[1].qual.count == 1,
          "pl_fb_probe_one records ttfb and qual in latency mode");

    g_pl.fb_cand = 1;
    g_pl.fb_sel = g_pl.sel;
    g_pl.fb_slot = 0;
    g_pl.fb_gen = g_pl.slot[0].gen;
    g_pl.fb_ask = 0;
    g_f_ttfb_of[1] = 33;
    g_pl_clock_ms = CT + 10000;
    pl_svc_note(0, 0, 0);
    pl_svc_note(1, 0, 1);
    static const struct pool_proto p6m = { .ops = &f_ops, .probe = f_probe, .probe6 = f_lat_probe6, .svc = f_svc, .name = f_name };
    g_pl.cf.proto = &p6m;
    pl_fb_move(1);
    check(g_pl.cand[1].latency_ms == 33 && g_pl.slot[0].node == 1 &&
              g_pl.slot[0].v6_at == pl_ts(CT + 10000) &&
              (g_pl.slot[0].drained[(g_pl.slot[0].drained_n - 1) % PL_DRAINED] & 3u) == PL_CUT_TCP_QUIC,
          "pl_fb_move records ttfb, sets v6_at, and cuts slot with failback==0 when fit_tier improves");
    g_pl.cf.proto = &f_proto;

    g_pl.cand[2].lat_at = 0;
    g_cb_mode = 4;
    g_cb_node = 2;
    g_f_probe_cb = lat_race_cb;
    pl_fb_probe_one(2);
    check(g_pl.cand[2].lat_at == 0, "pl_fb_probe_one skips stale sel write after pool_select");

    g_pl.fb_cand = 2;
    g_pl.fb_sel = g_pl.sel;
    g_pl.fb_slot = 0;
    g_pl.fb_gen = g_pl.slot[0].gen;
    g_pl.fb_ask = 0;
    g_pl.cand[2].lat_at = 0;
    g_f_probe_t_seen = 0;
    g_cb_mode = 4;
    g_cb_node = 2;
    g_f_probe_cb = lat_race_cb;
    pl_fb_move(2);
    check(g_pl.cand[2].lat_at == 0 && g_pl.fb_cand == -1 && g_f_probe_t_seen == 5,
          "pl_fb_move passes probe_timeout_s, clears fb_cand, and skips stale sel write");

    pool_select(g_cand, 3);
    g_pl.cf.proto = &fr_proto;
    g_fn[1].alive = 0;
    g_reach_ok[1] = 0;
    g_pl.cand[1].fails = 0;
    g_pl.cand[1].lat_at = 0;
    g_pl.cand[1].qual.count = 0;
    g_cb_mode = 0;
    g_f_probe_cb = NULL;
    pl_fb_probe_one(1);
    check(g_pl.cand[1].fails == 1 && g_pl.cand[1].qual.count == 1,
          "pl_fb_probe_one reach failure records fails and qual in latency mode");
    g_reach_ok[1] = 1;
    g_pl.cand[1].fails = 0;
    g_pl.cand[1].qual.count = 0;
    g_cb_mode = 4;
    g_cb_node = 1;
    g_f_probe_cb = lat_race_cb;
    pl_fb_probe_one(1);
    check(g_pl.cand[1].fails == 0 && g_pl.cand[1].qual.count == 0,
          "pl_fb_probe_one probe failure skips stale sel write after pool_select");
    g_pl.cf.proto = &f_proto;
    g_fn[1].alive = 1;
    g_f_probe_cb = NULL;
    g_f_use_per_node = 0;

    svc_set(NULL, 0, swhy, sizeof swhy);
    pool_svc_changed(300);
    g_pl_clock_ms = 0;
}

static uint64_t g_lat_step_ms = 1000;

static int lat_round_run(int *dead_n) {
    int n = 0;
    *dead_n = 0;
    while (n <= 40) {
        uint64_t w;
        pthread_mutex_lock(&g_pl.mu);
        int c = pl_lat_pick(g_pl_clock_ms, &w);
        const struct pl_cand *r = c >= 0 ? pl_peek(c) : NULL;
        int dead = r && r->fails;
        pthread_mutex_unlock(&g_pl.mu);
        if (c < 0) break;
        n++;
        *dead_n += dead;
        pl_lat_probe(c);
        g_pl_clock_ms += g_lat_step_ms;
    }
    return n;
}

static void lat_mark_dead(int c) {
    pthread_mutex_lock(&g_pl.mu);
    struct pl_cand *r = pl_rec(c);
    r->fails = 1;
    r->last = g_pl_clock_ms - 1000;
    r->next = g_pl_clock_ms;
    r->lat_at = 0;
    pthread_mutex_unlock(&g_pl.mu);
}

static void t_a_round_probes_at_most_eight_with_at_most_two_dead(void) {
    int saved[FN_N];
    for (int i = 0; i < FN_N; i++) saved[i] = g_fn[i].alive;
    memset(g_probes, 0, sizeof g_probes);
    for (int i = 0; i < 14; i++) g_fn[i].alive = i < 10;
    pool_lat_new(1, 14, 0, 50, 0, 5, NULL, 1, NULL);
    for (int c = 10; c < 14; c++) lat_mark_dead(c);
    uint64_t w;
    pthread_mutex_lock(&g_pl.mu);
    int first = pl_lat_pick(g_pl_clock_ms, &w);
    g_pl.lat_round_at = 0;
    pthread_mutex_unlock(&g_pl.mu);
    check(first == 1, "round cap: a live candidate goes before the dead ones");
    int dead_n, n = lat_round_run(&dead_n);
    check(n == 8 && dead_n == 1, "round cap: nine live and four dead give seven live probes and one dead");
    check(g_probes[1] == 1 && g_probes[7] == 1 && g_probes[8] == 0 && g_probes[10] == 1 && g_probes[11] == 0,
          "round cap: the seven oldest live candidates and the first due dead one are probed");

    memset(g_probes, 0, sizeof g_probes);
    for (int i = 0; i < 8; i++) g_fn[i].alive = i < 4;
    pool_lat_new(1, 8, 0, 50, 0, 5, NULL, 1, NULL);
    for (int c = 4; c < 8; c++) lat_mark_dead(c);
    n = lat_round_run(&dead_n);
    check(n == 5 && dead_n == 2, "round cap: three live and four dead give three live and two dead probes");
    check(g_probes[4] == 1 && g_probes[5] == 1 && g_probes[6] == 0 && g_probes[7] == 0,
          "round cap: the first two due dead candidates are probed");

    memset(g_probes, 0, sizeof g_probes);
    for (int i = 0; i < 10; i++) g_fn[i].alive = 1;
    pool_lat_new(1, 10, 0, 50, 0, 5, NULL, 1, NULL);
    pthread_mutex_lock(&g_pl.mu);
    for (int c = 1; c < 10; c++) pl_note_lat_net(c, 1, 50, g_pl_clock_ms - 130000 - (uint64_t)c * 1000, g_pl.net_gen);
    pthread_mutex_unlock(&g_pl.mu);
    g_pl_clock_ms += 1;
    pthread_mutex_lock(&g_pl.mu);
    first = pl_lat_pick(g_pl_clock_ms, &w);
    g_pl.lat_round_at = 0;
    pthread_mutex_unlock(&g_pl.mu);
    check(first == 9, "round cap: the oldest latency goes first");
    n = lat_round_run(&dead_n);
    check(n == 8 && g_probes[1] == 0 && g_probes[2] == 1 && g_probes[9] == 1,
          "round cap: the eight oldest of nine are probed");

    for (int i = 0; i < 24; i++) g_fn[i].alive = i < 23;
    pool_lat_new(1, 24, 0, 50, 0, 5, NULL, 1, NULL);
    lat_mark_dead(23);
    pthread_mutex_lock(&g_pl.mu);
    uint64_t age = pl_lat_age_ms_locked();
    pthread_mutex_unlock(&g_pl.mu);
    check(age == 300000, "round cap: twenty-two live and one dead keep a latency five intervals");
    for (int i = 0; i < FN_N; i++) g_fn[i].alive = saved[i];
    g_pl_clock_ms = 0;
}

static int lat_eligible(int c) {
    pthread_mutex_lock(&g_pl.mu);
    for (int k = 0; k < 21; k++) {
        struct pl_cand *r = pl_rec(k);
        r->qual.count = 0;
        r->qual.unstable = 0;
        r->latency_ms = k == 0 ? 1000 : k == c ? 10 : 500;
    }
    struct pl_move mv = { -1, -1, -1 };
    int moved = pl_lat_rebalance_locked(g_pl_clock_ms, &mv);
    pthread_mutex_unlock(&g_pl.mu);
    return moved && mv.new_node == c;
}

static void t_twenty_live_nodes_all_stay_eligible_for_rebalance(void) {
    int saved[FN_N];
    for (int i = 0; i < FN_N; i++) saved[i] = g_fn[i].alive;
    for (int i = 0; i < 21; i++) g_fn[i].alive = 1;
    pool_lat_new(1, 21, 0, 50, 0, 5, NULL, 1, NULL);
    pthread_mutex_lock(&g_pl.mu);
    pl_note_lat_net(0, 1, 1000, g_pl_clock_ms, g_pl.net_gen);
    uint64_t age = pl_lat_age_ms_locked();
    pthread_mutex_unlock(&g_pl.mu);
    check(age == 240000, "lat age: twenty live candidates keep a latency four intervals");
    g_lat_step_ms = 5000;
    static const int want[6] = { 8, 8, 4, 8, 0, 8 };
    int per[6], all = 1;
    for (int round = 0; round < 6; round++) {
        int dead_n;
        per[round] = lat_round_run(&dead_n);
        pl_lat_round_done();
        if (round >= 2)
            for (int c = 1; c < 21; c++) all &= lat_eligible(c);
        g_pl_clock_ms = g_pl.full_due;
    }
    g_lat_step_ms = 1000;
    pthread_mutex_lock(&g_pl.mu);
    age = pl_lat_age_ms_locked();
    pthread_mutex_unlock(&g_pl.mu);
    check(age == 400000, "lat age: a 40 s round stretches the latency's life to four rounds of 100 s");
    check(!memcmp(per, want, sizeof per), "lat age: six rounds of 5 s probes probe 8, 8, 4, 8, 0 and 8 candidates");
    check(all, "lat age: every live candidate stays eligible for a move after each round");
    for (int i = 0; i < FN_N; i++) g_fn[i].alive = saved[i];
    g_pl_clock_ms = 0;
}

static void t_a_network_change_remeasures_every_candidate(void) {
    int saved[FN_N];
    for (int i = 0; i < FN_N; i++) saved[i] = g_fn[i].alive;
    for (int i = 0; i < 21; i++) g_fn[i].alive = 1;
    pool_lat_new(1, 21, 0, 50, 0, 5, NULL, 1, NULL);
    pthread_mutex_lock(&g_pl.mu);
    for (int c = 0; c < 21; c++) pl_note_lat_net(c, 1, 100, g_pl_clock_ms, g_pl.net_gen);
    g_pl.full_due = g_pl_clock_ms + 600000;
    pthread_mutex_unlock(&g_pl.mu);
    memset(g_probes, 0, sizeof g_probes);
    g_pl_clock_ms += 10000;
    g_pl.net_gen = 0;
    pool_net();
    int per[3], dead_n;
    for (int round = 0; round < 3; round++) {
        per[round] = lat_round_run(&dead_n);
        pl_lat_round_done();
        g_pl_clock_ms = g_pl.full_due;
    }
    int once = 1;
    for (int c = 1; c < 21; c++) once &= g_probes[c] == 1;
    check(per[0] == 8 && per[1] == 8 && per[2] == 4 && once,
          "net change: the rounds after it measure every candidate again, eight at a time");
    for (int i = 0; i < FN_N; i++) g_fn[i].alive = saved[i];
    g_pl_clock_ms = 0;
}

static void t_a_stalled_round_keeps_its_span_within_the_longest_real_round(void) {
    int saved[FN_N];
    for (int i = 0; i < FN_N; i++) saved[i] = g_fn[i].alive;
    for (int i = 0; i < 21; i++) g_fn[i].alive = 1;
    pool_lat_new(1, 21, 0, 50, 0, 5, NULL, 1, NULL);
    pthread_mutex_lock(&g_pl.mu);
    for (int c = 0; c < 21; c++) pl_note_lat_net(c, 1, 100, g_pl_clock_ms, g_pl.net_gen);
    pthread_mutex_unlock(&g_pl.mu);
    g_pl_clock_ms += 200000;
    g_pl.full_due = g_pl_clock_ms;
    uint64_t w;
    for (int k = 0; k < 3; k++) {
        pthread_mutex_lock(&g_pl.mu);
        int c = pl_lat_pick(g_pl_clock_ms, &w);
        pthread_mutex_unlock(&g_pl.mu);
        pl_lat_probe(c);
        g_pl_clock_ms += 1000;
    }
    pthread_mutex_lock(&g_pl.mu);
    g_pl.slot[0].fails = 1;
    int stalled = pl_lat_pick(g_pl_clock_ms, &w);
    pthread_mutex_unlock(&g_pl.mu);
    g_pl_clock_ms += 3600000;
    pthread_mutex_lock(&g_pl.mu);
    g_pl.slot[0].fails = 0;
    pthread_mutex_unlock(&g_pl.mu);
    int dead_n, rest = lat_round_run(&dead_n);
    pl_lat_round_done();
    pthread_mutex_lock(&g_pl.mu);
    uint64_t span = g_pl.lat_span_ms, age = pl_lat_age_ms_locked();
    pthread_mutex_unlock(&g_pl.mu);
    check(stalled == -1 && rest == 5 && span == 64000 && age == 496000,
          "stalled round: an hour's stall counts as the longest real round, 64 s");
    g_pl_clock_ms = g_pl.full_due;
    int next = lat_round_run(&dead_n);
    check(next == 8 && g_probes[9] >= 1, "stalled round: the next round still measures eight candidates");
    for (int i = 0; i < FN_N; i++) g_fn[i].alive = saved[i];
    g_pl_clock_ms = 0;
}

static int g_ls_lat[24];
static int g_ls_calls, g_ls_busy, g_ls_peak, g_ls_done;
static int g_ls_hold, g_ls_open, g_ls_expired;
static pthread_mutex_t g_ls_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_ls_cv = PTHREAD_COND_INITIALIZER;

static void ls_check(void *u, size_t k, struct pool_lat_res *r) {
    (void)u;
    pthread_mutex_lock(&g_ls_mu);
    g_ls_calls++;
    if (++g_ls_busy > g_ls_peak) g_ls_peak = g_ls_busy;
    pthread_cond_broadcast(&g_ls_cv);
    struct timespec end;
    clock_gettime(CLOCK_REALTIME, &end);
    end.tv_sec += 5;
    while ((int)k < g_ls_hold ? !g_ls_open : g_ls_peak <= g_ls_hold)
        if (pthread_cond_timedwait(&g_ls_cv, &g_ls_mu, &end) == ETIMEDOUT) {
            g_ls_expired = 1;
            break;
        }
    g_ls_busy--;
    r->ok = g_ls_lat[k] > 0;
    r->ttfb = g_ls_lat[k];
    pthread_mutex_unlock(&g_ls_mu);
}

static void ls_done(void *u, size_t k, const struct pool_lat_res *r) {
    (void)u;
    pthread_mutex_lock(&g_ls_mu);
    g_ls_done += r->ok == (g_ls_lat[k] > 0);
    pthread_mutex_unlock(&g_ls_mu);
}

static void ls_reset(int hold) {
    pthread_mutex_lock(&g_ls_mu);
    g_ls_calls = g_ls_busy = g_ls_peak = g_ls_done = g_ls_open = g_ls_expired = 0;
    g_ls_hold = hold;
    pthread_mutex_unlock(&g_ls_mu);
}

static int ls_threads(void) {
    DIR *d = opendir("/proc/self/task");
    int n = 0;
    if (!d) return -1;
    for (struct dirent *e; (e = readdir(d));) n += e->d_name[0] != '.';
    closedir(d);
    return n;
}

static int ls_same(const int *lat, int from, int to, int v) {
    for (int k = from; k < to; k++)
        if (lat[k] != v) return 0;
    return 1;
}

static void t_startup_does_not_wait_for_slow_checks(void) {
    static int lat[20];
    memset(lat, 0, sizeof lat);
    ls_reset(3);
    for (int k = 0; k < 20; k++) g_ls_lat[k] = k >= 3 && k < 11 ? -1 : 100 + k;
    int threads = ls_threads();
    pool_lat_start(lat, 20, 1, 4, ls_check, ls_done, NULL);
    pthread_mutex_lock(&g_ls_mu);
    check(!g_ls_expired && g_ls_busy == 3 && g_ls_calls == 12 && g_ls_peak == 4 && lat[11] == 111,
          "startup: three hanging checks hold neither the queue nor the start");
    g_ls_open = 1;
    pthread_cond_broadcast(&g_ls_cv);
    pthread_mutex_unlock(&g_ls_mu);
    for (int i = 0; i < 5000 && ls_threads() > threads; i++) usleep(1000);
    check(ls_threads() == threads, "startup: the late checks end on their own");
    check(g_ls_calls == 12 && g_ls_done == 9 && ls_same(lat, 0, 3, 0) && ls_same(lat, 3, 11, -1) &&
              ls_same(lat, 12, 20, 0),
          "startup: a check that ends after the start is neither recorded nor reported");
}

static void t_startup_serves_once_enough_nodes_passed(void) {
    int lat[20];
    ls_reset(0);
    for (int k = 0; k < 20; k++) g_ls_lat[k] = k < 10 ? -1 : 100 + k;
    memset(lat, 0, sizeof lat);
    pool_lat_start(lat, 20, 2, 1, ls_check, ls_done, NULL);
    check(g_ls_calls == 12 && g_ls_done == 12 && ls_same(lat, 0, 10, -1) && lat[10] == 110 && lat[11] == 111 &&
              ls_same(lat, 12, 20, 0),
          "startup: the second pass ends the search for two nodes");

    ls_reset(0);
    memset(lat, 0, sizeof lat);
    for (int k = 0; k < 20; k++) g_ls_lat[k] = k == 6 ? 106 : -1;
    pool_lat_start(lat, 20, 2, 4, ls_check, ls_done, NULL);
    check(g_ls_calls == 20 && g_ls_done == 20 && lat[6] == 106 && ls_same(lat, 0, 6, -1) && ls_same(lat, 7, 20, -1),
          "startup: too few passes check every node");

    ls_reset(0);
    for (int k = 0; k < 20; k++) g_ls_lat[k] = 100 + k;
    memset(lat, 0, sizeof lat);
    for (int k = 0; k < 8; k++) lat[k] = -1;
    pool_lat_start(lat, 20, 1, 1, ls_check, ls_done, NULL);
    check(g_ls_calls == 1 && ls_same(lat, 0, 8, -1) && lat[8] == 108 && ls_same(lat, 9, 20, 0),
          "startup: unreached nodes are not probed and not counted");

    for (int k = 0; k < 20; k++) lat[k] = -1;
    ls_reset(0);
    pool_lat_start(lat, 20, 1, 4, ls_check, ls_done, NULL);
    check(g_ls_calls == 0, "startup: nothing reached, nothing checked");

    all_alive();
    static const int init[4] = { 100, 200, 0, 0 };
    pool_lat_new(1, 4, 0, 50, 0, 5, init, 1, NULL);
    check(g_pl.full_due == CT, "startup: the first round measures the unprobed nodes at once");
    g_pl_clock_ms = 0;
}

static int g_lmv_v6_ok[FN_N];
static int g_lmv_v6_calls[FN_N];
static void (*g_lmv_v6_cb)(int idx);
static int f_lmv_probe6(const void *node, int t, char *why, size_t n) {
    (void)t;
    int idx = (int)((const struct fnode *)node - g_fn);
    g_lmv_v6_calls[idx]++;
    if (g_lmv_v6_cb) g_lmv_v6_cb(idx);
    if (g_lmv_v6_ok[idx]) return 0;
    snprintf(why, n, "test node has no IPv6");
    return -1;
}
static const struct pool_proto f_lmv_proto = { .ops = &f_ops, .probe = f_probe, .probe6 = f_lmv_probe6,
                                               .name = f_name };

static void lmv_pool(int active, int ncand, const int *lat) {
    all_alive();
    pool_lat_new(active, ncand, 0, 50, 0, 5, NULL, 1, &f_lmv_proto);
    memset(g_lmv_v6_ok, 0, sizeof g_lmv_v6_ok);
    memset(g_lmv_v6_calls, 0, sizeof g_lmv_v6_calls);
    g_lmv_v6_cb = NULL;
    pthread_mutex_lock(&g_pl.mu);
    for (int k = 0; k < ncand; k++) {
        pl_note_lat_net(k, 1, lat[k], g_pl_clock_ms, g_pl.net_gen);
        g_pl.cand[k].qual.count = 0;
        g_pl.cand[k].qual.unstable = 0;
    }
    for (int i = 0; i < active; i++) {
        struct pl_slot *sl = &g_pl.slot[i];
        sl->node = i;
        sl->up = 1;
        sl->v6 = 1;
        sl->kick = sl->probe_now = 0;
        sl->due = g_pl_clock_ms + 60000;
    }
    g_pl.pub = 0;
    g_pl.lat_round_at = g_pl_clock_ms;
    pthread_mutex_unlock(&g_pl.mu);
}

static int lmv_next(void) {
    int c = -1;
    pthread_mutex_lock(&g_pl.mu);
    int k = pl_next(&c);
    pthread_mutex_unlock(&g_pl.mu);
    return k;
}

static void lmv_round_over(void) {
    pthread_mutex_lock(&g_pl.mu);
    g_pl.full_due = g_pl_clock_ms;
    pthread_mutex_unlock(&g_pl.mu);
}

static void lmv_bump_slot0(int idx) {
    (void)idx;
    pthread_mutex_lock(&g_pl.mu);
    g_pl.slot[0].gen++;
    pthread_mutex_unlock(&g_pl.mu);
}

static void lmv_take_by_slot1(int idx) {
    pthread_mutex_lock(&g_pl.mu);
    g_pl.slot[1].node = idx;
    pthread_mutex_unlock(&g_pl.mu);
}

static void t_a_latency_swap_onto_a_v6_node_keeps_ipv6(void) {
    static const int lat[2] = { 300, 50 };
    lmv_pool(1, 2, lat);
    g_lmv_v6_ok[1] = 1;
    pl_lat_round_done();
    check(g_pl.slot[0].node == 0 && g_pl.slot[0].v6 == 1 && g_lmv_v6_calls[1] == 0,
          "lmv v6: the round end arms the move without swapping");
    check(lmv_next() == PL_NEXT_LMV, "lmv v6: the pool step is the move");
    pl_lat_move();
    check(g_pl.slot[0].node == 1 && g_pl.slot[0].up == 1 && g_lmv_v6_calls[1] == 1,
          "lmv v6: the move probes the candidate's IPv6 and swaps");
    check(g_pl.slot[0].v6 == 1 && g_pl.any_v6 == 1, "lmv v6: IPv6 stays on across the swap");
    check(g_pl.slot[0].skip6 == PL_GAP6 - 1 && g_pl.slot[0].v6_at == CT,
          "lmv v6: the probe counts as the slot's IPv6 check");
    g_pl_clock_ms = 0;
}

static void t_a_latency_swap_onto_a_v4_node_turns_ipv6_off(void) {
    static const int lat[2] = { 300, 50 };
    lmv_pool(1, 2, lat);
    g_lmv_v6_ok[0] = 1;
    pl_lat_round_done();
    check(lmv_next() == PL_NEXT_LMV, "lmv v4: the pool step is the move");
    pl_lat_move();
    check(g_pl.slot[0].node == 1 && g_lmv_v6_calls[1] == 1, "lmv v4: the move probes the candidate and swaps");
    check(g_pl.slot[0].v6 == 0, "lmv v4: IPv6 is off on a node without it");
    check(g_pl.slot[0].skip6 == PL_GAP6 - 1 && g_pl.slot[0].v6_at == CT,
          "lmv v4: the failed probe is not repeated at the next check");
    g_pl_clock_ms = 0;
}

static void t_a_move_whose_slot_changed_during_probe6_is_dropped(void) {
    static const int lat[2] = { 300, 50 };
    lmv_pool(1, 2, lat);
    g_lmv_v6_ok[1] = 1;
    pl_lat_round_done();
    check(lmv_next() == PL_NEXT_LMV, "lmv gen: the pool step is the move");
    unsigned gen = g_pl.slot[0].gen;
    g_lmv_v6_cb = lmv_bump_slot0;
    pl_lat_move();
    g_lmv_v6_cb = NULL;
    check(g_lmv_v6_calls[1] == 1, "lmv gen: the candidate's IPv6 was probed");
    check(g_pl.slot[0].node == 0 && g_pl.slot[0].gen == gen + 1,
          "lmv gen: a slot that changed during the probe keeps its node");
    g_pl_clock_ms = 0;
}

static void t_two_slots_never_get_the_same_candidate(void) {
    static const int lat[3] = { 300, 290, 50 };
    lmv_pool(2, 3, lat);
    g_lmv_v6_ok[2] = 1;
    pl_lat_round_done();
    check(lmv_next() == PL_NEXT_LMV, "lmv two: the first step is a move");
    pl_lat_move();
    check(g_pl.slot[0].node == 2 && g_pl.slot[1].node == 1, "lmv two: the worst slot takes the candidate");
    lmv_round_over();
    check(lmv_next() == PL_NEXT_LAT_DONE, "lmv two: the next pick sees the candidate taken");
    check(g_pl.slot[0].node == 2 && g_pl.slot[1].node == 1 && g_lmv_v6_calls[2] == 1,
          "lmv two: the other slot keeps its node");

    lmv_pool(2, 3, lat);
    g_lmv_v6_ok[2] = 1;
    pl_lat_round_done();
    check(lmv_next() == PL_NEXT_LMV, "lmv taken: the first step is a move");
    g_lmv_v6_cb = lmv_take_by_slot1;
    pl_lat_move();
    g_lmv_v6_cb = NULL;
    check(g_lmv_v6_calls[2] == 1 && g_pl.slot[1].node == 2, "lmv taken: the candidate was taken during the probe");
    check(g_pl.slot[0].node == 0, "lmv taken: a candidate taken during the probe is not handed twice");
    g_pl_clock_ms = 0;
}

static void t_each_move_is_its_own_step(void) {
    static const int lat[4] = { 300, 290, 50, 60 };
    lmv_pool(2, 4, lat);
    g_lmv_v6_ok[2] = g_lmv_v6_ok[3] = 1;
    g_f_use_per_node = 1;
    memset(g_f_probe_rc_of, 0, sizeof g_f_probe_rc_of);
    for (int k = 0; k < 4; k++) g_f_ttfb_of[k] = lat[k];
    memset(g_probes, 0, sizeof g_probes);
    pl_lat_round_done();
    check(lmv_next() == PL_NEXT_LMV, "lmv step: the first step is a move");
    pl_lat_move();
    check(g_pl.slot[0].node == 2 && g_pl.slot[1].node == 1 && g_lmv_v6_calls[3] == 0,
          "lmv step: one step moves one slot");
    g_pl.slot[1].due = g_pl_clock_ms;
    check(lmv_next() == 1, "lmv step: a due slot goes before the next move");
    pl_check(1);
    check(g_probes[1] == 1 && g_pl.slot[1].node == 1, "lmv step: the due slot is checked on its node");
    check(lmv_next() == PL_NEXT_LMV, "lmv step: the next move follows the check");
    pl_lat_move();
    check(g_pl.slot[0].node == 2 && g_pl.slot[1].node == 3 && g_lmv_v6_calls[3] == 1 &&
              g_pl.slot[1].v6 == 1,
          "lmv step: the second move has its own IPv6 probe");
    lmv_round_over();
    check(lmv_next() == PL_NEXT_LAT_DONE, "lmv step: nothing is left to move");
    g_f_use_per_node = 0;
    memset(g_f_ttfb_of, 0, sizeof g_f_ttfb_of);
    g_pl_clock_ms = 0;
}

static uint64_t g_esc_probe_at[8];
static int g_esc_probe_n;
static void esc_slow_cb(int idx) {
    (void)idx;
    g_pl_clock_ms += 5000;
}
static void esc_stamp_cb(int idx) {
    if (idx == 1 && g_esc_probe_n < 8) g_esc_probe_at[g_esc_probe_n++] = g_pl_clock_ms;
}

static void esc_pool(void) {
    static const int init[4] = { 100, 10, 20, 30 };
    all_alive();
    pool_lat_new(2, 4, 15, 50, 0, 5, init, 1, &f_lmv_proto);
    memset(g_lmv_v6_ok, 0, sizeof g_lmv_v6_ok);
    memset(g_lmv_v6_calls, 0, sizeof g_lmv_v6_calls);
    g_lmv_v6_cb = NULL;
    g_lmv_v6_ok[0] = g_lmv_v6_ok[1] = 1;
    g_f_probe_cb = NULL;
    g_esc_probe_n = 0;
    pthread_mutex_lock(&g_pl.mu);
    g_pl.slot[0].node = 0;
    g_pl.slot[1].node = 3;
    for (int i = 0; i < 2; i++) {
        g_pl.slot[i].up = 1;
        g_pl.slot[i].v6 = 1;
        g_pl.slot[i].kick = g_pl.slot[i].probe_now = 0;
    }
    g_pl.cand[0].qual.unstable = 1;
    g_pl.cand[1].qual.unstable = g_pl.cand[2].qual.unstable = 0;
    g_pl.pub = 0;
    pthread_mutex_unlock(&g_pl.mu);
    pl_check(0);
    pthread_mutex_lock(&g_pl.mu);
    for (int i = 0; i < 2; i++) g_pl.slot[i].due = g_pl_clock_ms + 600000;
    g_pl.full_due = g_pl_clock_ms + 600000;
    g_pl.lat_round_at = 0;
    g_pl.pub = 0;
    pthread_mutex_unlock(&g_pl.mu);
    memset(g_probes, 0, sizeof g_probes);
}

static void t_an_escape_never_holds_the_thread_past_one_probe(void) {
    esc_pool();
    check(g_pl.esc_on && g_pl.slot[0].node == 0, "esc budget: the check arms the escape and keeps its node");
    g_f_probe_cb = esc_slow_cb;
    uint64_t t = g_pl_clock_ms;
    check(lmv_next() == PL_NEXT_ESC, "esc budget: the escape is a pool step");
    pl_esc_step();
    check(g_probes[1] == 1 && g_probes[2] == 0 && g_pl_clock_ms == t + 5000 && g_pl.slot[0].node == 0,
          "esc budget: the first step is one probe");
    g_pl.slot[1].due = g_pl_clock_ms;
    check(lmv_next() == 1, "esc budget: a due slot goes between the escape's probes");
    pl_check(1);
    check(g_probes[3] == 1 && g_probes[1] == 1 && g_pl_clock_ms == t + 10000,
          "esc budget: the due slot is checked on its node");
    g_pl.slot[1].due = g_pl_clock_ms + 600000;
    check(lmv_next() == PL_NEXT_ESC, "esc budget: the confirmation is the next step");
    pl_esc_step();
    check(g_probes[1] == 2 && g_probes[2] == 0 && g_pl_clock_ms == t + 15000 && g_pl.slot[0].node == 0,
          "esc budget: the confirmation step is one probe");
    check(lmv_next() == PL_NEXT_ESC, "esc budget: the swap is its own step");
    pl_esc_step();
    check(g_probes[1] == 2 && g_pl_clock_ms == t + 15000 && g_pl.slot[0].node == 1 && !g_pl.esc_on,
          "esc budget: the swap step runs no check probe");
    g_f_probe_cb = NULL;
    g_pl_clock_ms = 0;
}

static void t_an_escape_swaps_after_two_stable_probes_one_second_apart(void) {
    esc_pool();
    g_f_probe_cb = esc_stamp_cb;
    uint64_t t0 = g_pl_clock_ms;
    check(lmv_next() == PL_NEXT_ESC, "esc swap: the escape starts at once");
    pl_esc_step();
    check(g_esc_probe_n == 1 && g_pl.slot[0].node == 0, "esc swap: one stable probe does not swap");
    pthread_mutex_lock(&g_pl.mu);
    g_pl.full_due = t0 + 999;
    pthread_mutex_unlock(&g_pl.mu);
    g_pl_clock_ms = t0 + 999;
    check(lmv_next() == PL_NEXT_LAT_DONE, "esc swap: the confirmation is not due before one second");
    pthread_mutex_lock(&g_pl.mu);
    g_pl.full_due = t0 + 600000;
    g_pl.lat_round_at = 0;
    pthread_mutex_unlock(&g_pl.mu);
    g_pl_clock_ms = t0 + 1000;
    check(lmv_next() == PL_NEXT_ESC, "esc swap: the confirmation is due after one second");
    pl_esc_step();
    check(g_esc_probe_n == 2 && g_esc_probe_at[0] == t0 && g_esc_probe_at[1] == t0 + 1000 &&
              g_pl.slot[0].node == 0,
          "esc swap: the second probe runs one second after the first");
    check(lmv_next() == PL_NEXT_ESC, "esc swap: the swap follows the confirmation");
    pl_esc_step();
    check(g_pl.slot[0].node == 1 && g_pl.slot[0].up == 1 && g_lmv_v6_calls[1] == 1 && g_esc_probe_n == 2,
          "esc swap: the swap probes the candidate's IPv6 and swaps");
    check(g_pl.slot[0].v6 == 1 && g_pl.slot[0].skip6 == PL_GAP6 - 1 && g_pl.slot[0].v6_at == t0 + 1000,
          "esc swap: IPv6 stays on onto a node with IPv6");
    check(!g_pl.esc_on && g_pl.slot[1].node == 3, "esc swap: the escape is over and the other slot keeps its node");
    g_f_probe_cb = NULL;
    g_pl_clock_ms = 0;
}

static void t_an_escape_aborts_when_its_slot_moves(void) {
    esc_pool();
    uint64_t t0 = g_pl_clock_ms;
    pl_esc_step();
    check(g_probes[1] == 1 && g_pl.esc_on, "esc moved: the first probe ran");
    pthread_mutex_lock(&g_pl.mu);
    g_pl.slot[0].node = 2;
    g_pl.slot[0].gen++;
    pthread_mutex_unlock(&g_pl.mu);
    g_pl_clock_ms = t0 + 1000;
    check(lmv_next() == PL_NEXT_ESC, "esc moved: the pending escape is stepped");
    pl_esc_step();
    check(g_probes[1] == 1 && !g_pl.esc_on && g_pl.slot[0].node == 2 && g_lmv_v6_calls[1] == 0,
          "esc moved: a slot moved during the gap ends the escape without a probe");

    esc_pool();
    t0 = g_pl_clock_ms;
    pl_esc_step();
    g_pl_clock_ms = t0 + 1000;
    pl_esc_step();
    check(g_probes[1] == 2 && g_pl.esc_on, "esc moved: the candidate is confirmed");
    unsigned gen = g_pl.slot[0].gen;
    g_lmv_v6_cb = lmv_bump_slot0;
    pl_esc_step();
    g_lmv_v6_cb = NULL;
    check(g_lmv_v6_calls[1] == 1 && g_pl.slot[0].node == 0 && g_pl.slot[0].gen == gen + 1 && !g_pl.esc_on,
          "esc moved: a slot changed during the swap's IPv6 probe keeps its node");

    esc_pool();
    static const int sel2[3] = { 0, 1, 3 };
    pl_esc_step();
    pool_select(sel2, 3);
    g_pl_clock_ms += 1000;
    pl_esc_step();
    check(g_probes[1] == 1 && !g_pl.esc_on && g_pl.slot[0].node == 0,
          "esc moved: a new selection ends the escape");
    g_pl_clock_ms = 0;
}

static void t_an_escape_onto_a_node_without_ipv6_turns_ipv6_off(void) {
    esc_pool();
    g_lmv_v6_ok[1] = 0;
    uint64_t t0 = g_pl_clock_ms;
    esc_drain();
    check(g_pl.slot[0].node == 1 && g_lmv_v6_calls[1] == 1, "esc v4: the escape probes the candidate and swaps");
    check(g_pl.slot[0].v6 == 0 && g_pl.slot[0].skip6 == PL_GAP6 - 1 && g_pl.slot[0].v6_at == t0 + 1000,
          "esc v4: IPv6 is off on a node without it and the probe counts as its check");
    g_pl_clock_ms = 0;
}

static void t_an_escape_never_takes_a_candidate_a_latency_move_took(void) {
    esc_pool();
    pl_esc_step();
    check(g_probes[1] == 1 && g_pl.esc_on && g_pl.esc_cand == 1, "esc taken: the first probe holds candidate 1");
    pthread_mutex_lock(&g_pl.mu);
    g_pl.lmv = (struct pl_lmv){ 1, 3, 1, g_pl.slot[1].gen, g_pl.sel, PL_CUT_NONE, 0 };
    g_pl.lmv_on = 1;
    pthread_mutex_unlock(&g_pl.mu);
    pl_lat_move();
    check(g_pl.slot[1].node == 1, "esc taken: the latency move hands candidate 1 to slot 1 during the gap");
    esc_drain();
    check(g_probes[1] == 1 && g_probes[2] == 2 && g_pl.slot[0].node == 2 && g_pl.slot[1].node == 1,
          "esc taken: the escape skips the taken candidate and confirms the next one");

    esc_pool();
    pl_esc_step();
    g_pl_clock_ms += 1000;
    pl_esc_step();
    check(g_probes[1] == 2 && g_pl.esc_on, "esc taken: candidate 1 is confirmed");
    g_lmv_v6_cb = lmv_take_by_slot1;
    pl_esc_step();
    g_lmv_v6_cb = NULL;
    check(g_pl.slot[1].node == 1 && g_pl.slot[0].node == 0 && !g_pl.esc_on,
          "esc taken: a candidate taken during the swap's IPv6 probe is not handed twice");
    g_pl_clock_ms = 0;
}

static void esc_stable0_cb(int idx) {
    if (idx != 2 || g_pl.esc_slot != 0) return;
    pthread_mutex_lock(&g_pl.mu);
    g_pl.cand[0].qual.unstable = 0;
    pthread_mutex_unlock(&g_pl.mu);
}

static void t_a_second_unstable_slot_escapes_after_the_first_ends(void) {
    static const int init[4] = { 100, 100, 10, 20 };
    all_alive();
    pool_lat_new(2, 4, 15, 50, 0, 5, init, 1, &f_lmv_proto);
    memset(g_lmv_v6_ok, 0, sizeof g_lmv_v6_ok);
    memset(g_lmv_v6_calls, 0, sizeof g_lmv_v6_calls);
    g_lmv_v6_cb = NULL;
    pthread_mutex_lock(&g_pl.mu);
    for (int i = 0; i < 2; i++) {
        g_pl.slot[i].node = i;
        g_pl.slot[i].up = 1;
        g_pl.cand[i].qual.unstable = 1;
    }
    g_pl.cand[2].qual.unstable = g_pl.cand[3].qual.unstable = 0;
    pthread_mutex_unlock(&g_pl.mu);
    pl_check(0);
    check(g_pl.esc_on && g_pl.esc_slot == 0, "esc queue: slot 1's check arms its escape");
    pl_check(1);
    check(g_pl.esc_on && g_pl.esc_slot == 0 && g_pl.slot[1].esc_want == 1,
          "esc queue: slot 2's check waits behind the pending escape");
    memset(g_probes, 0, sizeof g_probes);
    g_f_probe_cb = esc_stable0_cb;
    pl_esc_step();
    g_f_probe_cb = NULL;
    check(g_probes[2] == 1 && g_pl.slot[0].node == 0 && g_pl.esc_on && g_pl.esc_slot == 1,
          "esc queue: slot 1's escape ends without a swap and slot 2's escape starts");
    pthread_mutex_lock(&g_pl.mu);
    g_pl.cand[0].qual.unstable = 1;
    pthread_mutex_unlock(&g_pl.mu);
    pl_check(0);
    check(g_pl.esc_slot == 1 && g_pl.slot[0].esc_want == 1, "esc queue: slot 1 checked again waits its turn");
    for (int k = 0; k < 8 && g_pl.esc_on && g_pl.esc_slot == 1; k++) {
        if (g_pl.esc_at > g_pl_clock_ms) g_pl_clock_ms = g_pl.esc_at;
        pl_esc_step();
    }
    check(g_pl.slot[1].node == 2 && g_pl.slot[0].node == 0, "esc queue: slot 2 escapes within the cycle");
    check(g_pl.esc_on && g_pl.esc_slot == 0, "esc queue: slot 1 gets the next turn");
    esc_drain();
    check(g_pl.slot[0].node == 3 && g_pl.slot[1].node == 2 && !g_pl.esc_on, "esc queue: slot 1 escapes after it");
    g_pl_clock_ms = 0;
}

static void esc_unstable1_cb(int idx) {
    pthread_mutex_lock(&g_pl.mu);
    g_pl.cand[idx].qual.unstable = 1;
    pthread_mutex_unlock(&g_pl.mu);
}

static void t_an_escape_drops_a_candidate_that_turns_unstable_during_its_swap(void) {
    esc_pool();
    pl_esc_step();
    g_pl_clock_ms += 1000;
    pl_esc_step();
    check(g_probes[1] == 2 && g_pl.esc_on, "esc unstable: candidate 1 is confirmed");
    g_lmv_v6_cb = esc_unstable1_cb;
    pl_esc_step();
    g_lmv_v6_cb = NULL;
    check(g_lmv_v6_calls[1] == 1 && g_pl.slot[0].node == 0 && !g_pl.esc_on,
          "esc unstable: a candidate that turns unstable during the swap's IPv6 probe is not taken");
    g_pl_clock_ms = 0;
}

static void t_a_waiting_slot_after_the_ended_one_goes_first(void) {
    static const int init[6] = { 100, 100, 100, 10, 20, 30 };
    all_alive();
    pool_lat_new(3, 6, 15, 50, 0, 5, init, 1, &f_lmv_proto);
    memset(g_lmv_v6_calls, 0, sizeof g_lmv_v6_calls);
    g_lmv_v6_cb = NULL;
    pthread_mutex_lock(&g_pl.mu);
    for (int i = 0; i < 3; i++) {
        g_pl.slot[i].node = i;
        g_pl.slot[i].up = 1;
        g_pl.cand[i].qual.unstable = 1;
        g_pl.cand[i + 3].qual.unstable = 0;
    }
    pthread_mutex_unlock(&g_pl.mu);
    pl_check(1);
    pl_check(0);
    pl_check(2);
    check(g_pl.esc_on && g_pl.esc_slot == 1 && g_pl.slot[0].esc_want && g_pl.slot[2].esc_want,
          "esc turn: slot 2 escapes while slots 1 and 3 wait");
    pthread_mutex_lock(&g_pl.mu);
    g_pl.slot[1].gen++;
    pthread_mutex_unlock(&g_pl.mu);
    pl_esc_step();
    check(g_pl.esc_on && g_pl.esc_slot == 2 && g_pl.slot[0].esc_want,
          "esc turn: the slot after the ended one is armed first");
    pthread_mutex_lock(&g_pl.mu);
    g_pl.slot[2].gen++;
    pthread_mutex_unlock(&g_pl.mu);
    pl_esc_step();
    check(g_pl.esc_on && g_pl.esc_slot == 0, "esc turn: then the scan wraps to slot 1");
    g_pl_clock_ms = 0;
}

static void sweep_setup(void) {
    static const struct pool_proto p6 = { .ops = &f_ops, .probe = f_probe, .probe6 = f_lat_probe6, .name = f_name };
    for (int i = 0; i < FN_N; i++) g_fn[i].alive = 0;
    g_fn[1].alive = 1;
    g_f_probe_cb = NULL;
    g_f_use_per_node = 0;
    pool_lat_new(2, FN_N, 15, 50, 0, 5, NULL, 1, &p6);
    pthread_mutex_lock(&g_pl.mu);
    g_pl.slot[0].node = 0;
    g_pl.slot[0].up = 0;
    g_pl.slot[0].probe_now = 0;
    g_pl.slot[0].due = g_pl_clock_ms;
    g_pl.slot[1].node = 1;
    g_pl.slot[1].up = 1;
    g_pl.slot[1].probe_now = 0;
    g_pl.slot[1].due = g_pl_clock_ms + 600000;
    g_pl.outage_swept = 0;
    g_pl.pub = 0;
    pthread_mutex_unlock(&g_pl.mu);
    memset(g_probes, 0, sizeof g_probes);
}

static void t_an_outage_sweep_probes_one_batch_per_step(void) {
    int saved[FN_N];
    for (int i = 0; i < FN_N; i++) saved[i] = g_fn[i].alive;
    sweep_setup();
    uint64_t t0 = g_pl_clock_ms;
    pl_check(0);
    int first = 0, twice = 0;
    for (int c = 2; c < FN_N; c++) {
        first += g_probes[c];
        twice |= g_probes[c] > 1;
    }
    check(g_probes[0] == 1 && first == POOL_WALK_DOWN && !twice && g_pl.outage_swept == 0 &&
              g_pl.slot[0].node == 0 && !g_pl.slot[0].up && g_pl.slot[0].due == t0 + 1,
          "outage sweep: one step probes its own node and one batch of sixteen, then is due again");
    pthread_mutex_lock(&g_pl.mu);
    g_pl.slot[1].due = t0;
    g_pl.pub = 0;
    int c = -1, nx = pl_next(&c);
    g_pl.slot[1].due = t0 + 600000;
    pthread_mutex_unlock(&g_pl.mu);
    check(nx == 1, "outage sweep: a slot due during the batch is checked before the next batch");
    pl_check(0);
    int once = 1;
    for (int k = 2; k < FN_N; k++) once &= g_probes[k] == 1;
    check(g_probes[0] == 1 && once && g_pl.outage_swept == 1 && g_pl.slot[0].due == t0 + 15000,
          "outage sweep: the next step walks on from where the last stopped and ends the sweep");
    for (int i = 0; i < FN_N; i++) g_fn[i].alive = saved[i];
    g_pl_clock_ms = 0;
}

static void t_a_network_change_stops_an_outage_sweep_between_probes(void) {
    int saved[FN_N];
    for (int i = 0; i < FN_N; i++) saved[i] = g_fn[i].alive;
    sweep_setup();
    g_hook_net_node = 5;
    pl_check(0);
    int after = 0;
    for (int c = 6; c < FN_N; c++) after += g_probes[c];
    check(g_hook_net_node == -1 && g_probes[2] == 1 && g_probes[5] == 1 && after == 0,
          "outage sweep: a network change during a probe stops the batch after that probe");
    pl_check(0);
    check(g_probes[0] == 2 && g_probes[6] == 1,
          "outage sweep: after a network change the next step starts over with its own node");
    for (int i = 0; i < FN_N; i++) g_fn[i].alive = saved[i];
    g_pl_clock_ms = 0;
}

static void t_a_refill_whose_allocation_fails_still_waits_for_its_next_round(void) {
    int saved[FN_N];
    for (int i = 0; i < FN_N; i++) saved[i] = g_fn[i].alive;
    static const struct pool_proto p6 = { .ops = &f_ops, .probe = f_probe, .probe6 = f_lat_probe6, .name = f_name };
    g_f_probe_cb = NULL;
    pool_lat_new(1, 3, 15, 50, 0, 5, NULL, 1, &p6);
    g_fn[0].alive = g_fn[1].alive = g_fn[2].alive = 0;
    pthread_mutex_lock(&g_pl.mu);
    g_pl.slot[0].up = 0;
    g_pl.slot[0].due = g_pl_clock_ms;
    pthread_mutex_unlock(&g_pl.mu);
    uint64_t t0 = g_pl_clock_ms;
    g_calloc_fail = 1;
    pl_refill_split(0, 1, 0);
    g_calloc_fail = 0;
    check(g_pl.slot[0].due > t0, "refill: a step that cannot allocate still leaves its slot due later");
    for (int i = 0; i < FN_N; i++) g_fn[i].alive = saved[i];
    g_pl_clock_ms = 0;
}

static void t_a_refill_taking_an_unprobed_live_node_checks_its_ipv6(void) {
    static const struct pool_proto p6 = { .ops = &f_ops, .probe = f_probe, .probe6 = f_lat_probe6, .name = f_name };
    all_alive();
    g_f_probe_cb = NULL;
    int init[5] = { 100, 10, 20, 30, 40 };
    pool_lat_new(1, 5, 15, 50, 0, 5, init, 1, &p6);
    g_fn[1].alive = g_fn[2].alive = g_fn[3].alive = 0;
    g_f_probe6_calls = 0;
    memset(g_probes, 0, sizeof g_probes);
    pl_refill_split(0, 0, 1);
    check(g_pl.slot[0].node == 4 && g_probes[4] == 0 && g_f_probe6_calls == 1 && g_pl.slot[0].v6 == 1,
          "refill: a live node taken unprobed after three failed probes gets its IPv6 checked");
    all_alive();
    g_pl_clock_ms = 0;
}

static void t_a_move_never_takes_a_latency_measured_before_a_network_change(void) {
    int saved[FN_N];
    for (int i = 0; i < FN_N; i++) saved[i] = g_fn[i].alive;
    for (int i = 0; i < 22; i++) g_fn[i].alive = 1;
    g_f_probe_cb = NULL;
    pool_lat_new(1, 22, 0, 50, 0, 5, NULL, 1, NULL);
    pthread_mutex_lock(&g_pl.mu);
    pl_note_lat_net(0, 1, 300, g_pl_clock_ms, g_pl.net_gen);
    for (int c = 1; c < 22; c++) pl_note_lat_net(c, 1, c == 21 ? 10 : 100, g_pl_clock_ms, g_pl.net_gen);
    g_pl.full_due = g_pl_clock_ms + 600000;
    pthread_mutex_unlock(&g_pl.mu);
    g_pl_clock_ms += 10000;
    g_pl.net_gen = 0;
    pool_net();
    g_f_use_per_node = 1;
    for (int c = 0; c < 22; c++) {
        g_f_probe_rc_of[c] = 0;
        g_f_ttfb_of[c] = c ? 200 : 300;
    }
    memset(g_probes, 0, sizeof g_probes);
    pl_check(0);
    int dead_n, n = lat_round_run(&dead_n);
    pl_lat_round_done();
    int cand = g_pl.lmv_on ? g_pl.lmv.cand : -1;
    check(n == 8 && g_probes[21] == 0 && cand >= 1 && cand <= 8,
          "net change: a move takes a node measured after it, never one measured before");
    g_f_use_per_node = 0;
    for (int i = 0; i < FN_N; i++) g_fn[i].alive = saved[i];
    g_pl_clock_ms = 0;
}

static void t_a_slot_measured_before_a_network_change_is_not_moved(void) {
    int saved[FN_N];
    for (int i = 0; i < FN_N; i++) saved[i] = g_fn[i].alive;
    for (int i = 0; i < 3; i++) g_fn[i].alive = 1;
    g_f_probe_cb = NULL;
    pool_lat_new(1, 3, 0, 50, 0, 5, NULL, 1, NULL);
    pthread_mutex_lock(&g_pl.mu);
    pl_note_lat_net(0, 1, 300, g_pl_clock_ms, g_pl.net_gen);
    pl_note_lat_net(1, 1, 300, g_pl_clock_ms, g_pl.net_gen);
    pl_note_lat_net(2, 1, 300, g_pl_clock_ms, g_pl.net_gen);
    pthread_mutex_unlock(&g_pl.mu);
    g_pl_clock_ms += 10000;
    g_pl.net_gen = 0;
    pool_net();
    g_f_use_per_node = 1;
    g_f_probe_rc_of[1] = g_f_probe_rc_of[2] = 0;
    g_f_ttfb_of[1] = 100;
    g_f_ttfb_of[2] = 120;
    int dead_n, n = lat_round_run(&dead_n);
    pl_lat_round_done();
    int before = g_pl.lmv_on;
    g_f_probe_rc_of[0] = 0;
    g_f_ttfb_of[0] = 300;
    pl_check(0);
    pthread_mutex_lock(&g_pl.mu);
    int after = pl_lmv_arm_locked(g_pl_clock_ms);
    int cand = g_pl.lmv.cand;
    pthread_mutex_unlock(&g_pl.mu);
    check(n == 2 && !before && after && cand == 1,
          "net change: a slot whose own node predates it waits for its own check before a move");
    g_f_use_per_node = 0;
    for (int i = 0; i < FN_N; i++) g_fn[i].alive = saved[i];
    g_pl_clock_ms = 0;
}

static void t_a_network_change_restarts_a_nodes_quality_window(void) {
    int saved[FN_N];
    for (int i = 0; i < FN_N; i++) saved[i] = g_fn[i].alive;
    for (int i = 0; i < 3; i++) g_fn[i].alive = 1;
    g_f_probe_cb = NULL;
    pool_lat_new(1, 3, 0, 50, 0, 5, NULL, 1, NULL);
    pthread_mutex_lock(&g_pl.mu);
    pl_note_lat_net(0, 1, 300, g_pl_clock_ms, g_pl.net_gen);
    for (int s = 1; s <= 5; s++) {
        uint64_t at = g_pl_clock_ms + (uint64_t)s * 1000;
        pl_note_lat_net(1, 1, 20, at, g_pl.net_gen);
        pl_qual_record_cand_locked(1, 1, 20, at);
    }
    pl_note_lat_net(2, 1, 100, g_pl_clock_ms + 1000, g_pl.net_gen);
    pl_qual_record_cand_locked(2, 1, 100, g_pl_clock_ms + 1000);
    g_pl.full_due = g_pl_clock_ms + 600000;
    pthread_mutex_unlock(&g_pl.mu);
    g_pl_clock_ms += 10000;
    g_pl.net_gen = 0;
    pool_net();
    g_f_use_per_node = 1;
    g_f_probe_rc_of[0] = g_f_probe_rc_of[1] = g_f_probe_rc_of[2] = 0;
    g_f_ttfb_of[0] = 300;
    g_f_ttfb_of[1] = 250;
    g_f_ttfb_of[2] = 100;
    pl_check(0);
    int dead_n, n = lat_round_run(&dead_n);
    pl_lat_round_done();
    int cand = g_pl.lmv_on ? g_pl.lmv.cand : -1;
    check(n == 2 && g_pl.cand[1].qual.count == 1 && cand == 2,
          "net change: a node's first check after it starts a new window, older checks do not outvote it");
    g_f_use_per_node = 0;
    for (int i = 0; i < FN_N; i++) g_fn[i].alive = saved[i];
    g_pl_clock_ms = 0;
}

static double g_tbw_mbps[FN_N];
static uint64_t g_tbw_bytes;
static int g_tbw_429[FN_N], g_tbw_err[FN_N], g_tbw_calls[FN_N], g_tbw_total;
static void (*g_tbw_hook)(int idx);

static int tbw_probe(const void *node, const struct pool_bw_cfg *cfg, int (*stop)(void *), void *ud,
                     struct pool_bw_sample *out) {
    (void)cfg; (void)stop; (void)ud;
    const struct fnode *fn = node;
    int idx = (int)(fn - g_fn);
    g_tbw_calls[idx]++;
    __atomic_add_fetch(&g_tbw_total, 1, __ATOMIC_ACQ_REL);
    if (g_tbw_hook) g_tbw_hook(idx);
    memset(out, 0, sizeof *out);
    if (g_tbw_429[idx]) {
        out->rate_limited = 1;
        snprintf(out->why, sizeof out->why, "HTTP status 429");
        ck_fill(&out->ck, CK_BW_LIMITED, "429");
        return -1;
    }
    if (g_tbw_err[idx]) {
        snprintf(out->why, sizeof out->why, "the server answered 503");
        ck_fill(&out->ck, CK_UPGRADE_STATUS, "503");
        return -1;
    }
    out->mbps = g_tbw_mbps[idx];
    out->bytes = out->took = g_tbw_bytes;
    return 0;
}

static void tbw_reset(void) {
    memset(g_tbw_mbps, 0, sizeof g_tbw_mbps);
    memset(g_tbw_429, 0, sizeof g_tbw_429);
    memset(g_tbw_err, 0, sizeof g_tbw_err);
    memset(g_tbw_calls, 0, sizeof g_tbw_calls);
    __atomic_store_n(&g_tbw_total, 0, __ATOMIC_RELEASE);
    g_tbw_bytes = 2u << 20;
    g_tbw_hook = NULL;
    pool_bw_set_pause_ms(0);
}

static uint64_t tbw_key(int i) { return 1000u + (uint64_t)i; }

static void pool_bw_new(int active, int ncand, const struct pool_bw_cfg *bw, int interrupt, int sel_iv_s, int idle_s) {
    static const struct pool_proto bw_proto = {
        .ops = &f_ops, .probe = f_probe, .bw = tbw_probe, .name = f_name,
    };
    g_pl_clock_ms = CT;
    all_alive();
    free(g_pl.slot);
    free(g_pl.cand);
    g_pl.slot = NULL;
    g_pl.cand = NULL;
    g_pl.cand_n = 0;
    while (g_pl.sel) {
        struct pl_sel *old = g_pl.sel->old;
        free(g_pl.sel);
        g_pl.sel = old;
    }
    g_pl.down_n = 0;
    g_pl.svc_n = 0;
    for (int i = 0; i < ncand; i++) g_cand[i] = i;
    struct pool_cfg pc = {
        .proto = &bw_proto, .node = f_at, .sel = g_cand, .sel_n = (size_t)ncand,
        .first = 0, .checked = 1, .active = active, .by = POOL_BY_CONNECTION,
        .interval_s = 60, .selected_check_interval_s = sel_iv_s, .tolerance_ms = 50,
        .idle_timeout_s = idle_s, .silence_s = 20, .select = POOL_SELECT_LATENCY,
        .bw = *bw, .bw_key = tbw_key, .interrupt = interrupt,
    };
    const struct dialer *d = pool_setup(&pc);
    g_spare_want = 0;
    stack_setup(d);
    if (g_conns) {
        memset(g_sess, 0, g_tables_len - TABLES_HEAD);
        conn_table_init();
    }
    for (int i = 0; i < ncand; i++) {
        g_fn[i].alive = 1;
        pthread_mutex_lock(&g_pl.mu);
        pl_note_lat_net(i, 1, 20, CT, g_pl.net_gen);
        pl_qual_record_cand_locked(i, 1, 20, CT);
        pthread_mutex_unlock(&g_pl.mu);
    }
}

static void tbw_moves(void) {
    for (int k = 0; k < 8; k++) {
        pthread_mutex_lock(&g_pl.mu);
        int on = g_pl.lmv_on && pl_lmv_arm_locked(g_pl_clock_ms);
        pthread_mutex_unlock(&g_pl.mu);
        if (!on) return;
        pl_lat_move();
    }
}

static void tbw_set_res(int c, double mbps, int adm, uint64_t at, int rl, const char *why) {
    pthread_mutex_lock(&g_pl.mu);
    struct pool_bw_cand *r = bw_cand(c);
    r->mbps = mbps;
    r->peak = mbps;
    r->at = at;
    r->bytes = 2u * 1024u * 1024u;
    r->admitted = (uint8_t)adm;
    r->rate_limited = (uint8_t)rl;
    snprintf(r->why, sizeof r->why, "%s", why ? why : "");
    pthread_mutex_unlock(&g_pl.mu);
}

static void tbw_later(uint64_t at) {
    pthread_mutex_lock(&g_pl.mu);
    g_pl_clock_ms = at;
    for (size_t c = 0; c < g_pl.cand_n; c++)
        if (g_pl.cand[c].lat_at) g_pl.cand[c].lat_at = at;
    pthread_mutex_unlock(&g_pl.mu);
}

static void t_pool_bw_throughput_and_qualify(void) {
    tbw_reset();
    struct pool_bw_cfg bw = {
        .enabled = 1, .strategy = POOL_BW_THROUGHPUT, .min_mbps = 0,
        .speed_tolerance = 20, .interval_s = 3600, .timeout_s = 10,
        .sample_mib = 8, .budget_mib = 16384, .confirmations = 2, .adaptive = 1, .selected_interval_s = 600,
    };
    pool_bw_new(1, 3, &bw, POOL_INT_DEGRADED, 15, 0);
    g_f_use_per_node = 0;
    g_f_ttfb = 20;
    pthread_mutex_lock(&g_pl.mu);
    memset(&g_pl.cand[0].qual, 0, sizeof g_pl.cand[0].qual);
    memset(&g_pl.cand[1].qual, 0, sizeof g_pl.cand[1].qual);
    memset(&g_pl.cand[2].qual, 0, sizeof g_pl.cand[2].qual);
    pl_note_lat_net(0, 1, 80, CT, g_pl.net_gen);
    pl_qual_record_cand_locked(0, 1, 80, CT);
    pl_note_lat_net(1, 1, 20, CT, g_pl.net_gen);
    pl_qual_record_cand_locked(1, 1, 20, CT);
    pl_note_lat_net(2, 1, 5, CT, g_pl.net_gen);
    pl_qual_record_cand_locked(2, 1, 5, CT);
    pthread_mutex_unlock(&g_pl.mu);
    g_tbw_mbps[0] = 200.0; g_tbw_mbps[1] = 180.0; g_tbw_mbps[2] = 100.0;

    pthread_mutex_lock(&g_pl.mu);
    g_bw.running = 1; g_bw.mode = PL_BW_FULL; g_bw.completed_full = 0;
    struct pool_bw_corridor cor;
    int init_c = pool_bw_corridor_locked(CT, &cor);
    g_bw.running = 0; g_bw.mode = PL_BW_NONE;
    pthread_mutex_unlock(&g_pl.mu);
    check(init_c == 0, "bw: initial full with min_mbps=0 stays on latency");

    pthread_mutex_lock(&g_pl.mu);
    pool_bw_step_locked();
    pthread_mutex_unlock(&g_pl.mu);
    tbw_moves();
    check(g_pl.slot[0].node == 1 && g_tbw_calls[0] == 1 && g_tbw_calls[1] == 1 && g_tbw_calls[2] == 1,
          "bw throughput: the first sweep measures each node once and picks B (180 >= 200/1.2, 20ms < 80ms)");

    bw.min_mbps = 50;
    pool_bw_new(1, 3, &bw, POOL_INT_DEGRADED, 15, 0);
    tbw_set_res(0, 30.0, 0, CT, 0, "");
    tbw_set_res(1, 20.0, 0, CT, 0, "");
    tbw_set_res(2, 10.0, 0, CT, 0, "");
    pthread_mutex_lock(&g_pl.mu);
    g_bw.completed_full = 1;
    int slot, cand;
    int nm = pool_bw_pick_locked(CT, &slot, &cand);
    pthread_mutex_unlock(&g_pl.mu);
    check(nm == 0 && g_pl.slot[0].node == 0,
          "bw throughput: retains fastest node (30 Mbps) when all fall below min_mbps");

    bw.strategy = POOL_BW_QUALIFY;
    bw.min_mbps = 50;
    pool_bw_new(1, 2, &bw, POOL_INT_DEGRADED, 15, 0);
    g_tbw_mbps[0] = 30.0; g_tbw_mbps[1] = 80.0;
    pthread_mutex_lock(&g_pl.mu);
    pool_bw_step_locked();
    pthread_mutex_unlock(&g_pl.mu);
    tbw_moves();
    check(g_pl.slot[0].node == 1 && g_bw.cand[1].admitted && !g_bw.cand[0].admitted,
          "bw qualify: admits only >= min_mbps");

    g_pl.slot[0].node = 0; g_pl.slot[0].up = 1;
    pthread_mutex_lock(&g_pl.mu);
    g_bw.cand[0].admitted = 1; g_bw.cand[0].at = CT; g_bw.cand[0].mbps = 100.0;
    g_bw.cand[1].admitted = 1; g_bw.cand[1].at = CT; g_bw.cand[1].mbps = 200.0;
    pl_qual_record_cand_locked(1, 0, 0, CT + 1000);
    pl_qual_record_cand_locked(1, 0, 0, CT + 2000);
    nm = pool_bw_pick_locked(CT + 3000, &slot, &cand);
    pthread_mutex_unlock(&g_pl.mu);
    check(nm == 0 && g_pl.slot[0].node == 0, "bw: stability outranks higher bandwidth");
}

static void t_pool_bw_429_and_refresh_nudge(void) {
    tbw_reset();
    struct pool_bw_cfg bw = {
        .enabled = 1, .strategy = POOL_BW_THROUGHPUT, .min_mbps = 0,
        .speed_tolerance = 20, .interval_s = 3600, .timeout_s = 10,
        .sample_mib = 8, .budget_mib = 16384, .confirmations = 2, .adaptive = 1, .selected_interval_s = 600,
    };
    pool_bw_new(1, 3, &bw, POOL_INT_DEGRADED, 15, 0);
    tbw_set_res(0, 150.0, 1, CT, 0, "");
    tbw_set_res(1, 100.0, 1, CT, 0, "");
    tbw_set_res(2, 50.0, 1, CT, 0, "");
    g_tbw_429[0] = 1;
    g_tbw_mbps[1] = 100.0; g_tbw_mbps[2] = 50.0;
    tbw_later(CT + 700000ull);
    pthread_mutex_lock(&g_pl.mu);
    g_bw.completed_full = 1;
    pool_bw_step_locked();
    pthread_mutex_unlock(&g_pl.mu);
    tbw_moves();
    check(g_bw.cand[0].at == CT && g_bw.cand[0].admitted && g_bw.cand[0].rate_limited &&
              g_pl.slot[0].node == 0,
          "bw 429 selected: preserves original timestamp, admitted flag, and active node");

    pthread_mutex_lock(&g_pl.mu);
    g_bw.cfg.adaptive = 0;
    g_pl_clock_ms = CT + 4400000ull;
    pool_bw_step_locked();
    pthread_mutex_unlock(&g_pl.mu);
    tbw_moves();
    check(g_bw.cand[0].at == CT && g_bw.cand[0].admitted && g_tbw_calls[0] == 2 && g_tbw_calls[1] == 1,
          "bw 429 full: preserves original timestamp and admitted flag");

    tbw_reset();
    pool_bw_new(1, 2, &bw, POOL_INT_DEGRADED, 15, 0);
    tbw_set_res(0, 200.0, 1, CT, 0, "");
    tbw_set_res(1, 150.0, 1, CT, 0, "");
    g_tbw_err[0] = 1;
    g_tbw_429[1] = 1;
    tbw_later(CT + 700000ull);
    pthread_mutex_lock(&g_pl.mu);
    g_bw.completed_full = 1;
    pool_bw_step_locked();
    pthread_mutex_unlock(&g_pl.mu);
    tbw_moves();
    check(g_bw.cand[1].at == CT && g_bw.cand[1].admitted && g_bw.cand[1].rate_limited,
          "bw 429 recovery: preserves original timestamp and admitted flag");

    pthread_mutex_lock(&g_pl.mu);
    struct pool_bw_corridor cor;
    pool_bw_corridor_locked(CT + 800000ull, &cor);
    int tier = 0; uint64_t ord = 0;
    pool_bw_order_key_locked(1, CT + 800000ull, &cor, &tier, &ord);
    int deg429 = pool_bw_is_speed_degraded_locked(1, CT + 800000ull);
    pthread_mutex_unlock(&g_pl.mu);
    check(tier == 0 && !deg429, "bw 429: stays in corridor tier and is never speed-degraded");

    tbw_reset();
    pool_bw_new(1, 2, &bw, POOL_INT_DEGRADED, 0, 0);
    g_fn[0].alive = 0;
    g_pl.slot[0].kick = 0; g_pl.slot[0].unproven = 0; g_pl.slot[0].probe_now = 0;
    g_pl_clock_ms = CT + 61000ull;
    int rmem[2] = { 0, 1 };
    uint8_t rskip[2] = { 0, 0 };
    uint32_t rgen;
    pthread_mutex_lock(&g_pl.mu);
    rgen = g_bw.gen;
    pthread_mutex_unlock(&g_pl.mu);
    bw_refresh_reach(rmem, 2, rgen, rskip);
    check(g_pl.slot[0].probe_now == 1 && g_pl.slot[0].kick == 0 && g_pl.slot[0].unproven == 0 &&
              rskip[0] == 1 && rskip[1] == 0,
          "bw refresh reach: failing active slot sets probe_now without kick/unproven and sets skip_bw");
}

static void t_pool_bw_recovery_peak_and_active2(void) {
    tbw_reset();
    struct pool_bw_cfg bw = {
        .enabled = 1, .strategy = POOL_BW_THROUGHPUT, .min_mbps = 0,
        .speed_tolerance = 20, .interval_s = 3600, .timeout_s = 10,
        .sample_mib = 8, .budget_mib = 16384, .confirmations = 2, .adaptive = 1, .selected_interval_s = 600,
    };
    pool_bw_new(1, 2, &bw, POOL_INT_DEGRADED, 15, 0);
    tbw_set_res(0, 200.0, 1, CT, 0, "");
    tbw_set_res(1, 5.0, 1, CT, 0, "");
    g_tbw_mbps[0] = 15.0; g_tbw_mbps[1] = 5.0;
    tbw_later(CT + 700000ull);
    pthread_mutex_lock(&g_pl.mu);
    g_bw.completed_full = 1;
    pool_bw_step_locked();
    pthread_mutex_unlock(&g_pl.mu);
    tbw_moves();
    check(g_pl.slot[0].node == 0 && g_tbw_calls[0] == 2 && g_tbw_calls[1] == 1 &&
              g_bw.cand[0].peak == 15.0,
          "bw prev_peak/2: triggers recovery, keeps A, resets peak to 15");
    g_tbw_calls[0] = 0; g_tbw_calls[1] = 0;
    g_pl_clock_ms += 700000ull;
    pthread_mutex_lock(&g_pl.mu);
    pool_bw_step_locked();
    pthread_mutex_unlock(&g_pl.mu);
    tbw_moves();
    check(g_tbw_calls[0] == 1 && g_tbw_calls[1] == 0,
          "bw prev_peak/2: next adaptive tick takes 1 probe without looping recovery");

    tbw_reset();
    pool_bw_new(1, 4, &bw, POOL_INT_DEGRADED, 15, 0);
    tbw_set_res(0, 200.0, 1, CT, 0, "");
    tbw_set_res(1, 190.0, 1, CT, 0, "");
    tbw_set_res(2, 180.0, 1, CT, 0, "");
    tbw_set_res(3, 185.0, 1, CT, 0, "");
    pthread_mutex_lock(&g_pl.mu);
    memset(&g_pl.cand[3].qual, 0, sizeof g_pl.cand[3].qual);
    pl_note_lat_net(3, 1, 10, CT, g_pl.net_gen);
    pl_qual_record_cand_locked(3, 1, 10, CT);
    pthread_mutex_unlock(&g_pl.mu);
    g_tbw_mbps[0] = 40.0; g_tbw_mbps[1] = 20.0; g_tbw_mbps[2] = 180.0; g_tbw_mbps[3] = 10.0;
    tbw_later(CT + 700000ull);
    pthread_mutex_lock(&g_pl.mu);
    g_bw.completed_full = 1;
    pool_bw_step_locked();
    pthread_mutex_unlock(&g_pl.mu);
    tbw_moves();
    check(g_pl.slot[0].node == 2 && g_tbw_calls[1] == 1 && g_tbw_calls[3] == 1 && g_tbw_calls[2] == 1 &&
              g_bw.cand[2].peak == 180.0,
          "bw verify-the-winner: probes D then B then C and switches directly to C");

    tbw_reset();
    pool_bw_new(1, 2, &bw, POOL_INT_DEGRADED, 15, 0);
    tbw_set_res(0, 200.0, 1, CT, 0, "");
    tbw_set_res(1, 250.0, 1, CT, 0, "");
    g_tbw_mbps[0] = 40.0; g_tbw_mbps[1] = 120.0;
    tbw_later(CT + 700000ull);
    pthread_mutex_lock(&g_pl.mu);
    g_bw.completed_full = 1;
    pool_bw_step_locked();
    pthread_mutex_unlock(&g_pl.mu);
    tbw_moves();
    check(g_bw.cand[1].peak == 120.0, "bw recovery: firstRecoverySuccess resets peak to 120");

    tbw_reset();
    pool_bw_new(2, 4, &bw, POOL_INT_DEGRADED, 15, 0);
    g_pl.slot[1].node = 1; g_pl.slot[1].up = 1;
    tbw_set_res(0, 200.0, 1, CT, 0, "");
    tbw_set_res(1, 195.0, 1, CT, 0, "");
    tbw_set_res(2, 180.0, 1, CT, 0, "");
    tbw_set_res(3, 175.0, 1, CT, 0, "");
    g_tbw_mbps[0] = 30.0; g_tbw_mbps[1] = 35.0; g_tbw_mbps[2] = 180.0; g_tbw_mbps[3] = 175.0;
    tbw_later(CT + 700000ull);
    pthread_mutex_lock(&g_pl.mu);
    g_bw.completed_full = 1;
    pool_bw_step_locked();
    pthread_mutex_unlock(&g_pl.mu);
    tbw_moves();
    check((g_pl.slot[0].node == 2 || g_pl.slot[0].node == 3) &&
              (g_pl.slot[1].node == 2 || g_pl.slot[1].node == 3) &&
              g_pl.slot[0].node != g_pl.slot[1].node &&
              g_tbw_calls[2] == 1 && g_tbw_calls[3] == 1,
          "bw active=2: replaces both degraded slots with verified reserves");

    tbw_reset();
    pool_bw_new(2, 4, &bw, POOL_INT_DEGRADED, 15, 0);
    g_pl.slot[1].node = 1; g_pl.slot[1].up = 1;
    pthread_mutex_lock(&g_pl.mu);
    for (int i = 0; i < 4; i++) memset(&g_pl.cand[i].qual, 0, sizeof g_pl.cand[i].qual);
    pl_note_lat_net(0, 1, 20, CT, g_pl.net_gen); pl_qual_record_cand_locked(0, 1, 20, CT);
    pl_note_lat_net(1, 1, 80, CT, g_pl.net_gen); pl_qual_record_cand_locked(1, 1, 80, CT);
    pl_note_lat_net(2, 1, 25, CT, g_pl.net_gen); pl_qual_record_cand_locked(2, 1, 25, CT);
    pl_note_lat_net(3, 1, 10, CT, g_pl.net_gen); pl_qual_record_cand_locked(3, 1, 10, CT);
    pthread_mutex_unlock(&g_pl.mu);
    tbw_set_res(0, 200.0, 1, CT, 0, "");
    tbw_set_res(1, 195.0, 1, CT, 0, "");
    tbw_set_res(2, 165.0, 1, CT, 0, "");
    tbw_set_res(3, 180.0, 1, CT, 0, "");
    g_tbw_mbps[0] = 30.0; g_tbw_mbps[1] = 195.0; g_tbw_mbps[2] = 10.0; g_tbw_mbps[3] = 180.0;
    tbw_later(CT + 700000ull);
    pthread_mutex_lock(&g_pl.mu);
    g_bw.completed_full = 1;
    pool_bw_step_locked();
    pthread_mutex_unlock(&g_pl.mu);
    tbw_moves();
    check(g_tbw_calls[2] == 1 && g_tbw_calls[3] == 1 &&
              (g_pl.slot[0].node == 3 || g_pl.slot[1].node == 3) &&
              (g_pl.slot[0].node == 1 || g_pl.slot[1].node == 1),
          "bw active=2: lowered corridor verifies healthy-slot reserve (2) and keeps 1 when 2 drops");
}

static void tbw_select_mid(int idx) {
    (void)idx;
    int next[2] = { 0, 2 };
    pool_select(next, 2);
}

static void t_pool_bw_gen_retry_and_idle(void) {
    tbw_reset();
    struct pool_bw_cfg bw = {
        .enabled = 1, .strategy = POOL_BW_THROUGHPUT, .min_mbps = 0,
        .speed_tolerance = 20, .interval_s = 3600, .timeout_s = 10,
        .sample_mib = 8, .budget_mib = 16384, .confirmations = 1, .adaptive = 1, .selected_interval_s = 600,
    };
    pool_bw_new(1, 2, &bw, POOL_INT_DEGRADED, 15, 600);
    tbw_set_res(0, 120.0, 1, CT - 3600000, 0, "");
    tbw_set_res(1, 80.0, 1, CT - 3600000, 0, "");
    g_bw.cfg.adaptive = 0;
    g_tbw_mbps[0] = 120.0; g_tbw_mbps[1] = 80.0;
    g_tbw_hook = tbw_select_mid;
    pthread_mutex_lock(&g_pl.mu);
    g_bw.completed_full = 1;
    int retry = pool_bw_step_locked();
    pthread_mutex_unlock(&g_pl.mu);
    tbw_moves();
    check(retry == 1 && g_bw.cand[0].at == CT - 3600000 && g_bw.cand[1].at == 0 && g_bw.completed_full == 1,
          "bw_gen: pool_select mid-sweep clears removed, preserves survivor, requests retry");

    tbw_reset();
    pool_bw_new(1, 1, &bw, POOL_INT_DEGRADED, 15, 600);
    tbw_later(CT + 700000ull);
    pthread_mutex_lock(&g_pl.mu);
    int skipped = pool_bw_step_locked();
    pthread_mutex_unlock(&g_pl.mu);
    tbw_moves();
    check(skipped == 0 && g_tbw_total == 0, "bw idle: the sweep is skipped when idle");

    g_tbw_mbps[0] = 100.0;
    g_pl_clock_ms = CT;
    pthread_mutex_lock(&g_pl.mu);
    int awake = pool_bw_step_locked();
    pthread_mutex_unlock(&g_pl.mu);
    tbw_moves();
    check(awake == 0 && g_tbw_total == 1, "bw idle: the sweep runs once traffic is back");
}

static void t_pool_interrupt_modes_and_severe(void) {
    tbw_reset();
    struct pool_bw_cfg bw = {
        .enabled = 1, .strategy = POOL_BW_THROUGHPUT, .min_mbps = 0,
        .speed_tolerance = 20, .interval_s = 3600, .timeout_s = 10,
        .sample_mib = 8, .budget_mib = 16384, .confirmations = 2, .adaptive = 1, .selected_interval_s = 600,
    };

    struct pl_sess stcp, sudp;
    memset(&stcp, 0, sizeof stcp);
    memset(&sudp, 0, sizeof sudp);
    stcp.node = f_at(0);
    sudp.node = f_at(0);

    pool_bw_new(1, 2, &bw, POOL_INT_ALL, 0, 0);
    stcp.slot = 0; stcp.gen = g_pl.slot[0].gen;
    int only1[1] = { 1 };
    pool_select(only1, 1);
    check(pl_stale(&g_pl, &stcp) == 1, "interrupt all: pool_select drain cuts TCP");

    pool_bw_new(1, 2, &bw, POOL_INT_ALL, 0, 0);
    g_pl.cf.failback = 1;
    g_pl.slot[0].node = 1; g_pl.slot[0].up = 1;
    g_pl.fb_cand = 0; g_pl.fb_sel = g_pl.sel; g_pl.fb_slot = 0; g_pl.fb_gen = g_pl.slot[0].gen;
    stcp.slot = 0; stcp.gen = g_pl.slot[0].gen;
    pl_fb_take(0);
    check(pl_stale(&g_pl, &stcp) == 1, "interrupt all: pl_fb_take(cut=0) cuts TCP");

    pool_bw_new(1, 2, &bw, POOL_INT_DEAD, 0, 0);
    stcp.slot = 0; stcp.gen = g_pl.slot[0].gen;
    sudp.slot = 0; sudp.gen = g_pl.slot[0].gen; sudp.udp = 1; sudp.quic = 0;
    struct pl_sess sq = sudp;
    sq.quic = 1;
    pl_hand_cut(&g_pl.slot[0], 1);
    struct xc_ref svc_ref = { .node = f_at(0), .slot = 0, .gen = stcp.gen };
    check(pl_stale(&g_pl, &stcp) == 1 && pl_stale(&g_pl, &sq) == 1 &&
              pl_stale(&g_pl, &sudp) == 0 && sudp.slot == -1 && pool_ref_stale(&svc_ref) == 1,
          "interrupt dead: PL_MOVE_SVC cuts TCP/QUIC, detaches plain UDP, and marks ref stale");

    pool_bw_new(1, 2, &bw, POOL_INT_DEGRADED, 0, 0);
    stcp.slot = 0; stcp.gen = g_pl.slot[0].gen;
    sudp.slot = 0; sudp.gen = g_pl.slot[0].gen; sudp.udp = 1; sudp.quic = 0;
    pl_hand_cut(&g_pl.slot[0], 1);
    check(pl_stale(&g_pl, &stcp) == 1 && pl_stale(&g_pl, &sudp) == 0 && sudp.slot == -1,
          "interrupt degraded: PL_MOVE_SVC cuts TCP and detaches plain UDP");

    for (int k = 0; k < 12; k++) pl_hand_as(&g_pl.slot[0], 1, PL_CUT_ALL);
    check(pl_stale(&g_pl, &sudp) == 0, "detached plain UDP survives drained wraparound");
    struct xc_ref xr = { .node = f_at(0), .slot = 0, .gen = 0 };
    check(pool_ref_stale(&xr) == 1, "pool_ref_stale: returns stale after wraparound");

    pool_bw_new(1, 2, &bw, POOL_INT_ALL, 0, 0);
    stcp.slot = 0; stcp.gen = g_pl.slot[0].gen;
    sudp.slot = 0; sudp.gen = g_pl.slot[0].gen; sudp.udp = 1; sudp.quic = 0;
    pl_hand_cut(&g_pl.slot[0], 1);
    check(pl_stale(&g_pl, &stcp) == 1 && pl_stale(&g_pl, &sudp) == 1,
          "interrupt all: PL_MOVE_SVC cuts TCP and plain UDP");

    pool_bw_new(1, 3, &bw, POOL_INT_DEGRADED, 15, 0);
    tbw_set_res(0, 50.0, 0, CT, 0, "");
    tbw_set_res(1, 200.0, 1, CT, 0, "");
    tbw_set_res(2, 190.0, 1, CT, 0, "");
    pthread_mutex_lock(&g_pl.mu);
    int deg_slow = pl_move_is_degraded_locked(0, 1, CT);
    int deg_same = pl_move_is_degraded_locked(1, 2, CT);
    pthread_mutex_unlock(&g_pl.mu);
    tbw_set_res(0, 195.0, 0, CT, 0, "");
    pthread_mutex_lock(&g_pl.mu);
    pl_qual_record_cand_locked(0, 1, 200, CT + 1000);
    pl_qual_record_cand_locked(0, 1, 1000, CT + 2000);
    pl_qual_record_cand_locked(0, 1, 1000, CT + 3000);
    int deg_from_adm = pl_move_is_degraded_locked(0, 1, CT + 4000);
    pthread_mutex_unlock(&g_pl.mu);
    check(deg_slow == 1 && deg_same == 0 && deg_from_adm == 1,
          "degraded: flags slow and from_admitted unstable, spares in-corridor ping swap");

    struct pool_bw_cfg no_bw = { .enabled = 0 };
    pool_bw_new(1, 3, &no_bw, POOL_INT_DEGRADED, 15, 0);
    pthread_mutex_lock(&g_pl.mu);
    pl_qual_record_cand_locked(0, 1, 100, CT + 1000);
    pl_qual_record_cand_locked(0, 1, 1200, CT + 2000);
    pl_qual_record_cand_locked(0, 1, 1200, CT + 3000);
    int deg_mod = pl_move_is_degraded_locked(0, 1, CT + 4000);
    pl_qual_record_cand_locked(0, 1, 3000, CT + 5000);
    pl_qual_record_cand_locked(0, 1, 3000, CT + 6000);
    int deg_sev = pl_move_is_degraded_locked(0, 1, CT + 7000);
    pl_qual_record_cand_locked(2, 1, 100, CT + 1000);
    pl_qual_record_cand_locked(2, 1, 3000, CT + 2000);
    pl_qual_record_cand_locked(2, 1, 3000, CT + 3000);
    int deg_storm = pl_move_is_degraded_locked(0, 2, CT + 8000);
    pthread_mutex_unlock(&g_pl.mu);
    check(deg_mod == 0 && deg_sev == 1 && deg_storm == 0,
          "degraded w/o bw: moderate=0, severely_unstable->stable=1, storm->unstable=0");
}

static unsigned lmv_last_cut(int i) {
    const struct pl_slot *sl = &g_pl.slot[i];
    return sl->drained[(sl->drained_n - 1) % PL_DRAINED] & 3u;
}

static void lmv_two_failed_checks(int c) {
    pthread_mutex_lock(&g_pl.mu);
    pl_qual_record_cand_locked(c, 0, 0, g_pl_clock_ms + 1);
    pl_qual_record_cand_locked(c, 0, 0, g_pl_clock_ms + 2);
    pthread_mutex_unlock(&g_pl.mu);
}

static struct pl_sess lmv_flow(int udp) {
    struct pl_sess s;
    memset(&s, 0, sizeof s);
    s.node = f_at(g_pl.slot[0].node);
    s.slot = 0;
    s.gen = g_pl.slot[0].gen;
    s.udp = (uint8_t)udp;
    return s;
}

static void t_a_degraded_latency_move_still_cuts_tcp_after_staging(void) {
    static const int lat[2] = { 300, 50 };
    lmv_pool(1, 2, lat);
    g_pl.cf.interrupt = POOL_INT_DEGRADED;
    lmv_two_failed_checks(0);
    struct pl_sess tcp = lmv_flow(0), udp = lmv_flow(1);
    pl_lat_round_done();
    check(g_pl.lmv_on && g_pl.slot[0].node == 0 && pl_stale(&g_pl, &tcp) == 0,
          "degraded move: nothing is reset while the move is staged");
    pl_lat_move();
    check(g_pl.slot[0].node == 1 && lmv_last_cut(0) == PL_CUT_TCP_QUIC,
          "degraded move: the staged commit writes the TCP and QUIC cut");
    check(pl_stale(&g_pl, &tcp) == 1 && pl_stale(&g_pl, &udp) == 0,
          "degraded move: TCP is reset, plain UDP stays");
    g_pl_clock_ms = 0;
}

static void t_a_degraded_latency_move_resets_nothing_in_dead_mode(void) {
    static const int lat[2] = { 300, 50 };
    lmv_pool(1, 2, lat);
    lmv_two_failed_checks(0);
    struct pl_sess tcp = lmv_flow(0);
    pl_lat_round_done();
    pl_lat_move();
    check(g_pl.slot[0].node == 1 && lmv_last_cut(0) == PL_CUT_NONE && pl_stale(&g_pl, &tcp) == 0,
          "dead mode: a move off a degraded node keeps its TCP flows");
    g_pl_clock_ms = 0;
}

static void t_a_degraded_escape_cuts_tcp(void) {
    esc_pool();
    g_pl.cf.interrupt = POOL_INT_DEGRADED;
    lmv_two_failed_checks(0);
    struct pl_sess tcp = lmv_flow(0);
    esc_drain();
    check(g_pl.slot[0].node == 1 && lmv_last_cut(0) == PL_CUT_TCP_QUIC && pl_stale(&g_pl, &tcp) == 1,
          "degraded escape: the swap resets TCP");
    g_pl_clock_ms = 0;
}

static struct xc_ref off_pool(void) {
    static const int lat[2] = { 300, 50 };
    lmv_pool(1, 2, lat);
    g_pl.cf.interrupt = POOL_INT_OFF;
    return (struct xc_ref){ .node = f_at(0), .slot = 0, .gen = g_pl.slot[0].gen };
}

static void t_interrupt_off_still_retires_a_link_to_a_dead_node(void) {
    struct xc_ref link = off_pool();
    struct pl_sess tcp = lmv_flow(0);
    pthread_mutex_lock(&g_pl.mu);
    pl_refill_commit_locked(0, 0, 1, 0, 0);
    check(pool_ref_stale(&link) == 1, "interrupt off: a link to a node that died is retired");
    check(pl_stale(&g_pl, &tcp) == 0 && tcp.slot == 0, "interrupt off: the client flow itself is not reset");
    g_pl_clock_ms = 0;
}

static void t_interrupt_off_keeps_a_client_flow_on_a_moved_slot(void) {
    off_pool();
    struct pl_sess tcp = lmv_flow(0), udp = lmv_flow(1);
    for (int k = 0; k <= PL_DRAINED; k++) {
        pl_hand_as(&g_pl.slot[0], 1, PL_CUT_ALL);
        check(pl_stale(&g_pl, &tcp) == 0 && pl_stale(&g_pl, &udp) == 0,
              "interrupt off: a client flow stays through every move of its slot");
    }
    g_pl_clock_ms = 0;
}

static void t_interrupt_off_keeps_a_link_of_a_plain_drain(void) {
    struct xc_ref link = off_pool();
    pl_hand(&g_pl.slot[0], 1);
    check(lmv_last_cut(0) == PL_CUT_NONE && pool_ref_stale(&link) == 0,
          "interrupt off: a link of a plain drain is kept");
    g_pl_clock_ms = 0;
}

static void t_a_drain_is_told_apart_across_a_generation_wrap(void) {
    static const int lat[2] = { 300, 50 };
    lmv_pool(1, 2, lat);
    struct pl_slot *sl = &g_pl.slot[0];
    sl->gen = UINT_MAX - 3;
    for (int k = 0; k < 4; k++) pl_hand_as(sl, 1, PL_CUT_NONE);
    struct pl_sess tcp = lmv_flow(0);
    check(tcp.gen == 0, "gen wrap: the generation starts over");
    pl_hand_as(sl, 0, PL_CUT_TCP_QUIC);
    check(pl_gen_stale(tcp.node, 0, tcp.gen, &tcp) == 1 && pl_gen_stale(tcp.node, 0, UINT_MAX - 3, &tcp) == -1,
          "gen wrap: each generation finds its own cut");
    g_pl_clock_ms = 0;
}

static void lmv_bw_on(void) {
    pthread_mutex_lock(&g_pl.mu);
    g_bw.cfg = (struct pool_bw_cfg){
        .enabled = 1, .strategy = POOL_BW_THROUGHPUT, .speed_tolerance = 20, .interval_s = 3600,
        .timeout_s = 10, .sample_mib = 8, .budget_mib = 16384, .confirmations = 2, .selected_interval_s = 600,
    };
    bw_cand_room_locked(g_pl.sel->c, g_pl.sel->n);
    pthread_mutex_unlock(&g_pl.mu);
}

static void lmv_bw_results(int idx) {
    (void)idx;
    tbw_set_res(0, 200.0, 1, g_pl_clock_ms, 0, "");
    tbw_set_res(1, 100.0, 1, g_pl_clock_ms, 0, "");
}

static void t_a_latency_move_is_dropped_once_bandwidth_ranks(void) {
    static const int lat[2] = { 300, 50 };
    lmv_pool(1, 2, lat);
    lmv_bw_on();
    pl_lat_round_done();
    check(g_pl.lmv_on && g_pl.lmv.cand == 1, "bandwidth ranks: without results latency stages its move");
    g_lmv_v6_cb = lmv_bw_results;
    pl_lat_move();
    g_lmv_v6_cb = NULL;
    check(g_lmv_v6_calls[1] == 1 && g_pl.slot[0].node == 0,
          "bandwidth ranks: results in during the IPv6 probe drop the latency move");
    pthread_mutex_lock(&g_pl.mu);
    int armed = pl_lmv_arm_locked(g_pl_clock_ms);
    pthread_mutex_unlock(&g_pl.mu);
    check(!armed, "bandwidth ranks: latency stages no move against the results");
    g_pl_clock_ms = 0;
}

static void lmv_bw_pool(void) {
    static const int lat[3] = { 300, 50, 60 };
    lmv_pool(1, 3, lat);
    lmv_bw_on();
    tbw_set_res(0, 10.0, 1, g_pl_clock_ms, 0, "");
    tbw_set_res(2, 200.0, 1, g_pl_clock_ms, 0, "");
    g_pl.any_v6 = 1;
    g_pl.cf.v6_changed = f_v6cb;
    g_v6cb_n = 0;
}

static void t_a_bandwidth_swap_onto_a_v6_node_keeps_ipv6(void) {
    lmv_bw_pool();
    g_lmv_v6_ok[2] = 1;
    pl_lat_round_done();
    check(g_pl.slot[0].node == 0 && g_pl.lmv_on && g_pl.lmv.cand == 2,
          "bandwidth v6: the fast node is staged, not the near one");
    check(lmv_next() == PL_NEXT_LMV, "bandwidth v6: the pool step is the move");
    pl_lat_move();
    check(g_pl.slot[0].node == 2 && g_lmv_v6_calls[2] == 1 && g_pl.slot[0].v6 == 1,
          "bandwidth v6: the move probes IPv6 and swaps");
    pl_publish();
    check(g_v6cb_n == 0 && g_pl.any_v6 == 1, "bandwidth v6: IPv6 is never reported off");
    g_pl.cf.v6_changed = NULL;
    g_pl_clock_ms = 0;
}

static void t_a_bandwidth_swap_onto_a_v4_node_turns_ipv6_off(void) {
    lmv_bw_pool();
    pl_lat_round_done();
    pl_lat_move();
    check(g_pl.slot[0].node == 2 && g_lmv_v6_calls[2] == 1 && g_pl.slot[0].v6 == 0,
          "bandwidth v4: the node's failed probe is kept");
    check(g_v6cb_n == 1 && g_v6cb_last == 0, "bandwidth v4: IPv6 is reported off once");
    g_pl.cf.v6_changed = NULL;
    g_pl_clock_ms = 0;
}

static void lmv_bw_turns(int idx) {
    (void)idx;
    tbw_set_res(1, 400.0, 1, g_pl_clock_ms, 0, "");
}

static void t_a_bandwidth_move_no_longer_wanted_is_dropped(void) {
    lmv_bw_pool();
    pl_lat_round_done();
    g_lmv_v6_cb = lmv_bw_turns;
    pl_lat_move();
    g_lmv_v6_cb = NULL;
    check(g_lmv_v6_calls[2] == 1 && g_pl.slot[0].node == 0,
          "bandwidth stale: a result in during the IPv6 probe drops the staged node");
    tbw_moves();
    check(g_pl.slot[0].node == 1 && g_lmv_v6_calls[1] == 1, "bandwidth stale: the new best node is staged next");
    g_pl.cf.v6_changed = NULL;
    g_pl_clock_ms = 0;
}

static void t_a_bandwidth_move_waits_for_checks_after_a_network_change(void) {
    lmv_bw_pool();
    pthread_mutex_lock(&g_pl.mu);
    g_pl_clock_ms += 10000;
    uint64_t now = g_pl_clock_ms;
    g_pl.lat_force_at = now;
    int none = pl_lmv_arm_locked(now);
    pl_note_lat_net(2, 1, 60, now, g_pl.net_gen);
    int cand_only = pl_lmv_arm_locked(now);
    pl_note_lat_net(0, 1, 300, now, g_pl.net_gen);
    int both = pl_lmv_arm_locked(now);
    int cand = g_pl.lmv.cand;
    g_pl.cand[2].lat_at = now - 1;
    int slot_only = pl_lmv_arm_locked(now) && g_pl.lmv.cand == 2;
    pthread_mutex_unlock(&g_pl.mu);
    check(!none, "bandwidth net change: nothing moves on old checks");
    check(!cand_only, "bandwidth net change: a slot measured before it is not moved");
    check(!slot_only, "bandwidth net change: a node measured before it is not taken");
    check(both && cand == 2, "bandwidth net change: the move is back once both are measured again");
    g_pl.cf.v6_changed = NULL;
    g_pl_clock_ms = 0;
}

static void tbw_round_during_recheck(int idx) {
    (void)idx;
    pthread_mutex_lock(&g_pl.mu);
    g_pl.lat_round_at = g_pl_clock_ms;
    pthread_mutex_unlock(&g_pl.mu);
    pl_lat_round_done();
}

static void t_a_round_during_a_recheck_loses_no_bandwidth_move(void) {
    tbw_reset();
    struct pool_bw_cfg bw = {
        .enabled = 1, .strategy = POOL_BW_THROUGHPUT, .speed_tolerance = 20, .interval_s = 3600,
        .timeout_s = 10, .sample_mib = 8, .budget_mib = 16384, .confirmations = 1, .adaptive = 1, .selected_interval_s = 600,
    };
    pool_bw_new(1, 2, &bw, POOL_INT_DEGRADED, 15, 0);
    tbw_set_res(0, 200.0, 1, CT, 0, "");
    tbw_set_res(1, 190.0, 1, CT, 0, "");
    g_tbw_mbps[0] = 20.0; g_tbw_mbps[1] = 190.0;
    g_tbw_hook = tbw_round_during_recheck;
    tbw_later(CT + 700000ull);
    pthread_mutex_lock(&g_pl.mu);
    g_pl.lmv_on = 1;
    g_bw.completed_full = 1;
    pool_bw_step_locked();
    int on = g_pl.lmv_on;
    pthread_mutex_unlock(&g_pl.mu);
    check(on && g_pl.slot[0].node == 0, "recheck: its end asks for a move after a round cleared the staged one");
    tbw_moves();
    check(g_pl.slot[0].node == 1 && g_bw.cand[0].peak == 200.0,
          "recheck: the slow node is moved off and keeps its peak");
    tbw_reset();
    g_pl_clock_ms = 0;
}

static uint64_t g_tbw_user, g_tbw_user_add, g_tbw_end;
static uint64_t tbw_user_bytes(void) { return g_tbw_user; }
static void tbw_user_moves(int idx) {
    (void)idx;
    g_tbw_user += g_tbw_user_add;
}

static void tbw_recheck(double mbps, uint64_t own, uint64_t user) {
    tbw_reset();
    struct pool_bw_cfg bw = {
        .enabled = 1, .strategy = POOL_BW_THROUGHPUT, .speed_tolerance = 20, .interval_s = 3600,
        .timeout_s = 10, .sample_mib = 8, .budget_mib = 16384, .confirmations = 2, .adaptive = 1, .selected_interval_s = 600,
    };
    pool_bw_new(1, 2, &bw, POOL_INT_DEGRADED, 15, 0);
    tbw_set_res(0, 200.0, 1, CT, 0, "");
    tbw_set_res(1, 190.0, 1, CT, 0, "");
    g_tbw_mbps[0] = mbps; g_tbw_mbps[1] = 190.0;
    g_tbw_bytes = own;
    g_tbw_user = 5000;
    g_tbw_user_add = user;
    g_tbw_hook = tbw_user_moves;
    g_bw.h.user_bytes = tbw_user_bytes;
    tbw_later(CT + 700000ull);
    pthread_mutex_lock(&g_pl.mu);
    g_bw.completed_full = 1;
    pthread_mutex_unlock(&g_pl.mu);
}

static void tbw_recheck_run(void) {
    pthread_mutex_lock(&g_pl.mu);
    pool_bw_step_locked();
    pthread_mutex_unlock(&g_pl.mu);
    tbw_moves();
}

static int tbw_no_verdict(void) {
    return g_tbw_calls[0] == 1 && g_tbw_calls[1] == 0 && g_pl.slot[0].node == 0 &&
           g_bw.cand[0].at == CT && g_bw.cand[0].mbps == 200.0 && g_bw.cand[0].admitted;
}

static int tbw_slow_verdict(void) {
    return g_tbw_calls[0] == 2 && g_pl.slot[0].node == 1 && g_bw.cand[0].at == CT + 700000ull;
}

static void t_a_slow_sample_under_user_load_is_discarded(void) {
    tbw_recheck(20.0, 8u << 20, 2u << 20);
    tbw_recheck_run();
    check(tbw_no_verdict(), "busy: a slow 8 MiB sample with 2 MiB of user traffic gives no verdict");
    tbw_reset();
    g_pl_clock_ms = 0;
}

static void t_a_slow_sample_with_light_load_counts(void) {
    tbw_recheck(20.0, 8u << 20, 1u << 19);
    tbw_recheck_run();
    check(tbw_slow_verdict() && g_bw.cand[0].mbps == 20.0, "light load: 0.5 MiB of user traffic leaves the verdict");
    tbw_recheck(20.0, 8u << 20, 1u << 20);
    tbw_recheck_run();
    check(tbw_slow_verdict(), "light load: exactly an eighth of the sample still counts");
    tbw_reset();
    g_pl_clock_ms = 0;
}

static void t_a_fast_sample_under_load_is_recorded(void) {
    tbw_recheck(210.0, 8u << 20, 64u << 20);
    tbw_recheck_run();
    check(g_tbw_calls[0] == 1 && g_bw.cand[0].mbps == 210.0 && g_bw.cand[0].at == CT + 700000ull,
          "fast under load: the result is recorded");
    tbw_reset();
    g_pl_clock_ms = 0;
}

static void t_a_failed_sample_is_held_to_an_eighth_of_a_mebibyte(void) {
    tbw_recheck(0.0, 0, 128u << 10);
    tbw_recheck_run();
    check(tbw_slow_verdict(), "failed sample: 128 KiB of user traffic does not excuse it");
    tbw_recheck(0.0, 0, (128u << 10) + 1);
    tbw_recheck_run();
    check(tbw_no_verdict(), "failed sample: more than that does");
    tbw_reset();
    g_pl_clock_ms = 0;
}

static uint64_t tbw_ticking(void) { return g_pl_clock_ms += 500; }
static void tbw_sample_ends(int idx) {
    (void)idx;
    g_tbw_end = g_pl_clock_ms;
}
static uint64_t tbw_late_bytes(void) { return g_tbw_end && g_pl_clock_ms >= g_tbw_end + 1000 ? 2u << 20 : 0; }

static void t_user_traffic_reported_a_second_late_still_counts(void) {
    tbw_recheck(20.0, 8u << 20, 0);
    g_tbw_end = 0;
    g_tbw_hook = tbw_sample_ends;
    g_bw.h.user_bytes = tbw_late_bytes;
    g_bw.h.now_ms = tbw_ticking;
    pool_bw_set_pause_ms(1000);
    tbw_recheck_run();
    check(tbw_no_verdict(), "late counters: the workers' last second is waited for");
    tbw_reset();
    g_pl_clock_ms = 0;
}

static int g_lmv_waited;
static void *lmv_wait_main(void *arg) {
    (void)arg;
    int k = lmv_next();
    __atomic_store_n(&g_lmv_waited, k, __ATOMIC_RELEASE);
    return NULL;
}

static void t_a_bandwidth_decision_wakes_the_pool_thread(void) {
    lmv_bw_pool();
    g_pl_clock_ms = 0;
    uint64_t now = pl_now_ms();
    pthread_mutex_lock(&g_pl.mu);
    g_pl.slot[0].due = now + 600000;
    g_pl.full_due = now + 600000;
    g_pl.lat_round_at = 0;
    for (int c = 0; c < 3; c++) {
        g_pl.cand[c].lat_at = now;
        g_bw.cand[c].at = c == 1 ? 0 : now;
    }
    pthread_mutex_unlock(&g_pl.mu);
    g_lmv_waited = 0;
    pthread_t t;
    if (pthread_create(&t, NULL, lmv_wait_main, NULL) != 0) abort();
    usleep(100000);
    int early = __atomic_load_n(&g_lmv_waited, __ATOMIC_ACQUIRE);
    pthread_mutex_lock(&g_pl.mu);
    g_bw.h.want_move();
    pthread_mutex_unlock(&g_pl.mu);
    int got = 0;
    for (int k = 0; k < 200 && !got; k++) {
        usleep(10000);
        got = __atomic_load_n(&g_lmv_waited, __ATOMIC_ACQUIRE);
    }
    check(early == 0 && got == PL_NEXT_LMV, "bandwidth wake: a decision ends the pool thread's wait at once");
    pthread_mutex_lock(&g_pl.mu);
    g_pl.lmv_on = 1;
    pthread_cond_signal(&g_pl.cv);
    pthread_mutex_unlock(&g_pl.mu);
    pthread_join(t, NULL);
    g_pl.cf.v6_changed = NULL;
}

#define TBW_MIB (1024ull * 1024ull)
#define TBW_DAY 20000u
static char g_tbw_dir[64], g_tbw_file[96];
static int g_tbw_writes, g_tbw_write_fails, g_tbw_write_locked;

int __real_atomicfile_write(const char *path, const uint8_t *p, size_t n);
int __wrap_atomicfile_write(const char *path, const uint8_t *p, size_t n);
int __wrap_atomicfile_write(const char *path, const uint8_t *p, size_t n) {
    g_tbw_writes++;
    if (pthread_mutex_trylock(&g_pl.mu) != 0) g_tbw_write_locked++;
    else pthread_mutex_unlock(&g_pl.mu);
    if (g_tbw_write_fails) {
        errno = ENOSPC;
        return -1;
    }
    return __real_atomicfile_write(path, p, n);
}

static uint64_t g_tbw_wall_add;
static uint64_t tbw_wall(void) { return (uint64_t)TBW_DAY * 86400u + (g_pl_clock_ms - CT) / 1000u + g_tbw_wall_add; }

static struct pool_bw_cfg tbw_cfg(int budget) {
    struct pool_bw_cfg c = POOL_BW_DEFAULTS;
    c.enabled = 1;
    c.budget_mib = budget;
    c.mem_path = g_tbw_file;
    return c;
}

static void tbw_mem_new(const struct pool_bw_cfg *c, int ncand) {
    uint64_t at = g_pl_clock_ms > CT ? g_pl_clock_ms : CT;
    tbw_reset();
    pool_bw_new(1, ncand, c, POOL_INT_DEGRADED, 0, 0);
    g_pl_clock_ms = at;
    g_bw_wall_s = tbw_wall;
    pthread_mutex_lock(&g_pl.mu);
    struct pool_bw_host h = g_bw.h;
    struct pool_bw_cfg cfg = g_bw.cfg;
    pool_bw_init(&h, &cfg);
    pool_bw_on_select_locked(0, NULL, 0, g_pl.sel->c, g_pl.sel->n);
    for (int i = 0; i < ncand; i++) {
        memset(&g_pl.cand[i].qual, 0, sizeof g_pl.cand[i].qual);
        pl_note_lat_net(i, 1, 20 + i, at, g_pl.net_gen);
        pl_qual_record_cand_locked(i, 1, 20 + i, at);
    }
    pthread_mutex_unlock(&g_pl.mu);
    for (int i = 0; i < ncand; i++) g_tbw_mbps[i] = 200.0 - i;
    g_tbw_bytes = 8 * TBW_MIB;
}

static void tbw_fresh(const struct pool_bw_cfg *c, int ncand) {
    unlink(g_tbw_file);
    g_pl_clock_ms = CT;
    g_tbw_writes = g_tbw_write_locked = g_tbw_write_fails = 0;
    tbw_mem_new(c, ncand);
}

static void tbw_run(void) {
    pthread_mutex_lock(&g_pl.mu);
    g_bw.tick = 1;
    for (int k = 0; k < 50 && g_bw.tick; k++) pool_bw_step_locked();
    pthread_mutex_unlock(&g_pl.mu);
}

static void tbw_done(void) {
    unlink(g_tbw_file);
    tbw_reset();
    g_bw.cfg.enabled = 0;
    g_bw_wall_s = bw_real_s;
    g_pl_clock_ms = 0;
}

static uint64_t tbw_file_spent(void) {
    static struct bwmem m;
    return bwmem_load(&m, g_tbw_file, tbw_wall(), g_pl_clock_ms, 1) == 0 ? m.spent : UINT64_MAX;
}

static void t_twenty_nodes_fit_the_default_budget(void) {
    struct pool_bw_cfg c = tbw_cfg(256);
    c.adaptive = 1;
    tbw_fresh(&c, 20);
    int day_calls[3] = { 0 }, stale = 0;
    for (int k = 0; k <= 576; k++) {
        int before = g_tbw_total;
        tbw_run();
        day_calls[(g_pl_clock_ms - CT) / 86400000u] += g_tbw_total - before;
        pthread_mutex_lock(&g_pl.mu);
        bw_sweep_ms_locked();
        for (int i = 0; k >= 240 && i < 20; i++) stale += !bw_fresh_locked(bw_cand(i), g_pl_clock_ms);
        pthread_mutex_unlock(&g_pl.mu);
        g_pl_clock_ms += 300000;
    }
    check(stale == 0, "default budget: twenty nodes always have a verdict after hour 20");
    check(day_calls[0] <= 32 && day_calls[1] <= 32, "default budget: at most 256 MiB a day");
    check(day_calls[1] >= 20, "default budget: the second day goes on measuring");
    check(g_tbw_writes <= 2 * 2 * 32 + 2, "default budget: at most two writes a sample");
    tbw_done();
}

static void t_a_day_of_the_smallest_samples_writes_a_bounded_number_of_times(void) {
    struct pool_bw_cfg c = tbw_cfg(16384);
    c.sample_mib = 1;
    c.interval_s = 300;
    c.selected_interval_s = 60;
    c.adaptive = 1;
    tbw_fresh(&c, 20);
    g_tbw_bytes = TBW_MIB;
    for (int k = 0; k < 1440; k++) {
        tbw_run();
        g_pl_clock_ms += 60000;
    }
    check(g_tbw_total > 5000, "smallest samples: thousands of samples a day");
    check(g_tbw_writes <= 2 * (1440 + 288) + 33, "smallest samples: two writes a run and 32 reservations, not two a sample");
    tbw_done();
}

static void t_a_restart_keeps_verdicts_and_runs_no_sweep(void) {
    struct pool_bw_cfg c = tbw_cfg(256);
    tbw_fresh(&c, 3);
    g_tbw_err[2] = 1;
    tbw_run();
    check(g_tbw_total == 3, "restart: three nodes are measured first");
    g_pl_clock_ms += 3600000;
    tbw_mem_new(&c, 3);
    tbw_run();
    const struct pool_bw_cand *a = &g_bw.cand[0], *f = &g_bw.cand[2];
    check(g_tbw_total == 0, "restart: nothing is measured again");
    check(a->mbps == 200.0 && a->admitted && !a->why[0] && a->at == g_pl_clock_ms - 3600000,
          "restart: a verdict is back with its age");
    check(!f->admitted && f->why[0], "restart: a failed node is still failed");
    check(g_bw.completed_full && g_bw.mem.spent == 16 * TBW_MIB, "restart: the day's spending is back");
    tbw_done();
}

static struct { int node[8], n, states, running; uint64_t age[8], spent, first; double mbps[8]; char why[8][160], mode[16]; } g_tbw_told;
static void tbw_told_node(int index, const char *node, double mbps, uint64_t bytes, int admitted, const char *why,
                          const struct ck *ck, uint64_t age_s) {
    (void)node, (void)bytes, (void)admitted;
    if (g_tbw_told.n == 8) return;
    g_tbw_told.node[g_tbw_told.n] = index;
    g_tbw_told.mbps[g_tbw_told.n] = mbps;
    snprintf(g_tbw_told.why[g_tbw_told.n], sizeof g_tbw_told.why[0], "%s|%s|%s", why, ck_name(ck->code), ck->arg);
    g_tbw_told.age[g_tbw_told.n++] = age_s;
}
static void tbw_told_state(int running, const char *mode, uint64_t spent) {
    if (!g_tbw_told.states++) g_tbw_told.first = spent;
    g_tbw_told.running = running;
    g_tbw_told.spent = spent;
    snprintf(g_tbw_told.mode, sizeof g_tbw_told.mode, "%s", mode);
}
static void tbw_listen(void) {
    memset(&g_tbw_told, 0, sizeof g_tbw_told);
    g_bw.h.emit_node = tbw_told_node;
    g_bw.h.emit_state = tbw_told_state;
}

static void t_a_restart_tells_the_kept_speeds_with_their_age_once(void) {
    struct pool_bw_cfg c = tbw_cfg(256);
    tbw_fresh(&c, 2);
    tbw_run();
    g_pl_clock_ms += 3600000;
    tbw_mem_new(&c, 2);
    tbw_listen();
    tbw_run();
    tbw_run();
    check(g_tbw_told.n == 2 && g_tbw_told.node[0] == 0 && g_tbw_told.node[1] == 1 &&
              g_tbw_told.mbps[0] == 200.0 && g_tbw_told.mbps[1] == 199.0,
          "told: every kept speed once");
    check(g_tbw_told.age[0] == 3600 && g_tbw_told.age[1] == 3600, "told: with its age in seconds");
    check(g_tbw_told.states == 1 && !g_tbw_told.running && g_tbw_told.spent == 16 * TBW_MIB,
          "told: the day's spending, with nothing running");
    tbw_done();
}

static void t_a_finished_run_tells_the_bytes_really_taken(void) {
    struct pool_bw_cfg c = tbw_cfg(256);
    tbw_fresh(&c, 1);
    tbw_listen();
    g_tbw_bytes = 3 * TBW_MIB;
    tbw_run();
    check(g_tbw_told.n == 1 && g_tbw_told.age[0] == 0, "told: a new speed has no age");
    check(!g_tbw_told.running && g_tbw_told.spent == 3 * TBW_MIB, "told: the run ends with the bytes taken");
    tbw_done();
}

static uint64_t g_tbw_told_at[2];

static void tbw_told_so_far(int idx) {
    check(g_tbw_told.running && strcmp(g_tbw_told.mode, "full") == 0, "spending: the run is told as going on");
    g_tbw_told_at[idx] = g_tbw_told.spent;
}

static void t_the_spending_is_told_after_each_sample(void) {
    struct pool_bw_cfg c = tbw_cfg(256);
    tbw_fresh(&c, 2);
    tbw_listen();
    g_tbw_bytes = 3 * TBW_MIB;
    g_tbw_hook = tbw_told_so_far;
    tbw_run();
    check(g_tbw_total == 2 && g_tbw_told_at[0] == 0 && g_tbw_told_at[1] == 3 * TBW_MIB,
          "spending: the first sample is told before the second starts");
    tbw_done();
}

static void t_a_node_set_change_measures_only_new_nodes(void) {
    struct pool_bw_cfg c = tbw_cfg(256);
    tbw_fresh(&c, 4);
    static const int first[] = { 0, 1, 2 }, second[] = { 0, 2, 3 }, third[] = { 0, 1, 2, 3 };
    pool_select(first, 3);
    tbw_run();
    check(g_tbw_total == 3 && g_tbw_calls[3] == 0, "node set: the first three are measured");
    pool_select(second, 3);
    pthread_mutex_lock(&g_pl.mu);
    pl_note_lat_net(3, 1, 20, g_pl_clock_ms, g_pl.net_gen);
    pthread_mutex_unlock(&g_pl.mu);
    tbw_run();
    check(g_tbw_total == 4 && g_tbw_calls[3] == 1, "node set: only the new node is measured");
    pool_select(third, 4);
    pthread_mutex_lock(&g_pl.mu);
    pl_note_lat_net(1, 1, 20, g_pl_clock_ms, g_pl.net_gen);
    pthread_mutex_unlock(&g_pl.mu);
    tbw_run();
    check(g_tbw_total == 4 && g_bw.cand[1].mbps == 199.0, "node set: a node that came back keeps its verdict");
    tbw_done();
}

static uint64_t g_tbw_seen;
static void tbw_reads_file(int idx) {
    (void)idx;
    g_tbw_seen = tbw_file_spent();
}

static void t_a_crash_mid_sample_charges_the_reserved_bytes(void) {
    struct pool_bw_cfg c = tbw_cfg(256);
    tbw_fresh(&c, 1);
    g_tbw_hook = tbw_reads_file;
    g_tbw_bytes = 3 * TBW_MIB;
    tbw_run();
    check(g_tbw_seen == 8 * TBW_MIB, "crash: the file holds the whole sample while it runs");
    check(tbw_file_spent() == 3 * TBW_MIB, "crash: afterwards it holds the bytes taken");
    tbw_done();
}

static int g_tbw_waiting;
static void tbw_waits_for_stop(int idx) {
    (void)idx;
    __atomic_store_n(&g_tbw_waiting, 1, __ATOMIC_RELEASE);
    uint32_t gen = __atomic_load_n(&g_bw.gen, __ATOMIC_ACQUIRE);
    for (int k = 0; k < 500 && !bw_stop_cb(&gen); k++) usleep(10000);
}
static void *tbw_run_main(void *arg) {
    (void)arg;
    tbw_run();
    return NULL;
}

static void t_a_stop_mid_sample_charges_the_real_bytes(void) {
    struct pool_bw_cfg c = tbw_cfg(256);
    tbw_fresh(&c, 2);
    g_tbw_hook = tbw_waits_for_stop;
    g_tbw_bytes = 3 * TBW_MIB;
    __atomic_store_n(&g_tbw_waiting, 0, __ATOMIC_RELEASE);
    pthread_t t;
    if (pthread_create(&t, NULL, tbw_run_main, NULL) != 0) abort();
    while (!__atomic_load_n(&g_tbw_waiting, __ATOMIC_ACQUIRE)) usleep(1000);
    pool_bw_stop();
    uint64_t spent = tbw_file_spent();
    pthread_join(t, NULL);
    check(spent == 3 * TBW_MIB, "stop: the file holds the bytes of the cut sample once the stop returns");
    check(g_tbw_total == 1 && g_bw.cand[0].at == 0, "stop: the cut sample gives no verdict and no other starts");
    tbw_done();
}

static void t_no_sample_starts_past_the_budget(void) {
    struct pool_bw_cfg c = tbw_cfg(24);
    tbw_fresh(&c, 5);
    tbw_run();
    tbw_run();
    check(g_tbw_total == 3 && g_bw.mem.spent == 24 * TBW_MIB, "budget: exactly three samples of 8 MiB fit 24 MiB");
    check(g_tbw_calls[0] && g_tbw_calls[1] && g_tbw_calls[2], "budget: the nearest unmeasured nodes go first");
    g_pl_clock_ms += 86400000;
    tbw_run();
    check(g_tbw_total == 5 && g_tbw_calls[3] == 1 && g_tbw_calls[4] == 1,
          "budget: the nodes left out come first the next day");
    tbw_fresh(&c, 5);
    g_tbw_bytes = 8 * TBW_MIB + 1;
    tbw_run();
    check(g_tbw_total == 2, "budget: header bytes count too");
    tbw_done();
}

static void t_the_memory_is_written_without_the_pool_lock(void) {
    struct pool_bw_cfg c = tbw_cfg(256);
    tbw_fresh(&c, 3);
    tbw_run();
    check(g_tbw_writes >= 4 && g_tbw_write_locked == 0, "write: the pool is never locked while the file is written");
    tbw_done();
}

static void t_a_bad_memory_file_ends_the_checks_for_the_day(void) {
    struct pool_bw_cfg c = tbw_cfg(256);
    tbw_fresh(&c, 2);
    __real_atomicfile_write(g_tbw_file, (const uint8_t *)"junk", 4);
    tbw_mem_new(&c, 2);
    tbw_run();
    check(g_tbw_total == 0 && g_bw.dirty, "bad file: nothing is measured today");
    g_pl_clock_ms += 86400000;
    tbw_run();
    check(g_tbw_total == 2, "bad file: the next day starts afresh");
    tbw_done();
}

static void t_the_sweep_leaves_a_quarter_for_rechecks(void) {
    struct pool_bw_cfg c = tbw_cfg(64);
    c.adaptive = 1;
    tbw_fresh(&c, 10);
    tbw_run();
    check(g_tbw_total == 6, "quarter: the sweep stops at six samples of eight");
    g_pl_clock_ms += 43200000 - 1000;
    tbw_run();
    check(g_tbw_total == 6, "quarter: one active node with two rechecks a day waits twelve hours");
    g_pl_clock_ms += 1000;
    tbw_run();
    check(g_tbw_total == 7 && g_tbw_calls[0] == 2, "quarter: then the active node is measured again");
    tbw_done();
}

static void tbw_old_verdicts(int n) {
    uint64_t now = g_pl_clock_ms;
    for (int i = 0; i < n; i++) tbw_set_res(i, 200.0 - i, 1, now, 0, "");
    g_bw.completed_full = 1;
}

static void t_the_oldest_verdict_is_measured_first(void) {
    struct pool_bw_cfg c = tbw_cfg(16);
    tbw_fresh(&c, 4);
    uint64_t iv = 86400000ull * 4 / 2;
    g_pl_clock_ms += iv + 5000;
    tbw_old_verdicts(4);
    g_bw.cand[1].at -= iv + 1000;
    g_bw.cand[2].at -= iv + 3000;
    g_bw.cand[3].at -= iv + 2000;
    tbw_run();
    check(g_tbw_total == 2 && g_tbw_calls[2] == 1 && g_tbw_calls[3] == 1, "oldest first: the two oldest of three due");
    tbw_done();
}

static void t_unmeasured_ranks_with_below_corridor_in_throughput(void) {
    struct pool_bw_cfg c = tbw_cfg(256);
    tbw_fresh(&c, 4);
    tbw_set_res(0, 200.0, 1, g_pl_clock_ms, 0, "");
    tbw_set_res(1, 50.0, 1, g_pl_clock_ms, 0, "");
    pthread_mutex_lock(&g_pl.mu);
    struct pool_bw_corridor cor;
    pool_bw_corridor_locked(g_pl_clock_ms, &cor);
    int known = bw_tier_locked(1, g_pl_clock_ms, &cor), un = bw_tier_locked(2, g_pl_clock_ms, &cor);
    int tk, tu, tv, best;
    uint64_t ok, ou, ov, ob;
    pool_bw_order_key_locked(0, g_pl_clock_ms, &cor, &best, &ob);
    pool_bw_order_key_locked(1, g_pl_clock_ms, &cor, &tk, &ok);
    pool_bw_order_key_locked(2, g_pl_clock_ms, &cor, &tu, &ou);
    pool_bw_order_key_locked(3, g_pl_clock_ms, &cor, &tv, &ov);
    g_pl.slot[0].node = 1;
    int slot, cand;
    int off_slow = pool_bw_pick_locked(g_pl_clock_ms, &slot, &cand) && cand == 0;
    g_pl.cand[0].fails = 1;
    int between = pool_bw_pick_locked(g_pl_clock_ms, &slot, &cand);
    pthread_mutex_unlock(&g_pl.mu);
    check(known == 3 && un == 3 && best < tk, "unmeasured: the tier of a node below the corridor, under a fast one");
    check(tu == tk && ou < ok && ou < ov, "unmeasured: not behind a slow node, and by latency among themselves");
    check(off_slow, "unmeasured: a slow slot moves to the fast node");
    check(between <= 0, "unmeasured: a measured slot is not moved to an unknown node");
    tbw_done();
}

static void t_a_slot_on_an_unmeasured_node_is_not_moved_to_a_known_slow_one(void) {
    struct pool_bw_cfg c = tbw_cfg(256);
    c.mem_path = NULL;
    tbw_reset();
    pool_bw_new(2, 3, &c, POOL_INT_DEGRADED, 0, 0);
    tbw_set_res(0, 200.0, 1, g_pl_clock_ms, 0, "");
    tbw_set_res(1, 50.0, 1, g_pl_clock_ms, 0, "");
    pthread_mutex_lock(&g_pl.mu);
    g_pl.slot[0].node = 0;
    g_pl.slot[1].node = 2;
    g_pl.slot[1].up = 1;
    memset(&g_pl.cand[2].qual, 0, sizeof g_pl.cand[2].qual);
    pl_qual_record_cand_locked(2, 1, 900, g_pl_clock_ms);
    int slot, cand;
    int rc = pool_bw_pick_locked(g_pl_clock_ms, &slot, &cand);
    g_bw.cand[1].at = 0;
    int between_unknown = pool_bw_pick_locked(g_pl_clock_ms, &slot, &cand);
    pthread_mutex_unlock(&g_pl.mu);
    check(rc == 0, "unmeasured slot: a nearer node known to be slow does not take it");
    check(between_unknown == 1 && slot == 1 && cand == 1, "unmeasured slot: a nearer unmeasured node does");
    tbw_done();
}

static void t_unmeasured_never_beats_an_admitted_node_in_qualify(void) {
    struct pool_bw_cfg c = tbw_cfg(256);
    c.strategy = POOL_BW_QUALIFY;
    c.min_mbps = 50;
    tbw_fresh(&c, 3);
    tbw_set_res(2, 60.0, 1, g_pl_clock_ms, 0, "");
    pthread_mutex_lock(&g_pl.mu);
    int slot, cand;
    int rc = pool_bw_pick_locked(g_pl_clock_ms, &slot, &cand);
    g_pl.cand[2].fails = 1;
    int none = pool_bw_pick_locked(g_pl_clock_ms, &slot, &cand);
    g_pl.cand[2].fails = 0;
    struct pool_bw_corridor cor;
    pool_bw_corridor_locked(g_pl_clock_ms, &cor);
    int unknown = bw_tier_locked(0, g_pl_clock_ms, &cor);
    pthread_mutex_unlock(&g_pl.mu);
    check(unknown == 2, "qualify: an unknown node ranks with the ones below the minimum");
    check(rc == 1 && cand == 2, "qualify: the admitted node wins over nearer unknown ones");
    check(none == -1, "qualify: with none admitted latency alone decides");
    tbw_done();
}

static void t_a_429_keeps_the_old_verdict_without_extending_it(void) {
    struct pool_bw_cfg c = tbw_cfg(256);
    tbw_fresh(&c, 2);
    tbw_run();
    uint64_t at = g_bw.cand[1].at;
    g_tbw_429[1] = 1;
    g_pl_clock_ms += 21600000;
    tbw_run();
    tbw_run();
    check(g_tbw_calls[1] == 2 && g_bw.cand[1].at == at && g_bw.cand[1].mbps == 199.0,
          "429: one try a sweep, the old verdict keeps its time");
    tbw_mem_new(&c, 2);
    check(g_bw.cand[1].rate_limited && g_bw.cand[1].at == at, "429: a restart does not extend it either");
    tbw_done();
}

static void tbw_reserve(double mbps, uint64_t user, int valid) {
    struct pool_bw_cfg c = tbw_cfg(256);
    tbw_fresh(&c, 2);
    g_pl_clock_ms += 43200000;
    uint64_t now = g_pl_clock_ms;
    tbw_set_res(0, 200.0, 1, now, 0, "");
    tbw_set_res(1, 190.0, 1, valid ? now - 21600000 : now - 43200001, 0, "");
    g_bw.completed_full = 1;
    g_tbw_mbps[1] = mbps;
    g_tbw_err[1] = mbps == 0.0;
    g_tbw_user = 0;
    g_tbw_user_add = user;
    g_tbw_hook = tbw_user_moves;
    g_bw.h.user_bytes = tbw_user_bytes;
    tbw_run();
}

static int tbw_reserve_kept(void) {
    return g_tbw_calls[1] == 1 && g_bw.cand[1].mbps == 190.0 && g_bw.cand[1].admitted &&
           g_bw.cand[1].at == g_pl_clock_ms - 21600000;
}

static void t_a_slow_reserve_sample_under_load_keeps_its_verdict(void) {
    tbw_reserve(20.0, 2 * TBW_MIB, 1);
    check(tbw_reserve_kept(), "reserve under load: a slower result leaves the old verdict and its time");
    check(g_bw.mem.spent == 8 * TBW_MIB, "reserve under load: its bytes are charged");
    tbw_run();
    check(g_tbw_calls[1] == 1, "reserve under load: it is not measured again at once");
    tbw_reserve(0.0, 2 * TBW_MIB, 1);
    check(tbw_reserve_kept(), "reserve under load: neither does a failed one replace it");
    tbw_reserve(20.0, TBW_MIB, 1);
    check(g_bw.cand[1].mbps == 20.0, "reserve under light load: the slow result counts");
    tbw_done();
}

static void t_a_slow_sample_under_load_is_recorded_without_a_valid_verdict(void) {
    tbw_reserve(20.0, 2 * TBW_MIB, 0);
    check(g_tbw_calls[1] == 1 && g_bw.cand[1].mbps == 20.0 && g_bw.cand[1].at == g_pl_clock_ms,
          "no valid verdict: the slow result under load is recorded");
    tbw_done();
}

static void t_a_faster_reserve_sample_under_load_is_recorded(void) {
    tbw_reserve(195.0, 64 * TBW_MIB, 1);
    check(g_bw.cand[1].mbps == 195.0 && g_bw.cand[1].at == g_pl_clock_ms,
          "reserve under load: a faster result is kept");
    tbw_done();
}

static void t_a_slow_sweep_sample_of_the_active_node_under_load_keeps_its_verdict(void) {
    struct pool_bw_cfg c = tbw_cfg(256);
    tbw_fresh(&c, 1);
    g_pl_clock_ms += 21600000;
    tbw_set_res(0, 200.0, 1, g_pl_clock_ms - 21600000, 0, "");
    g_tbw_mbps[0] = 180.0;
    g_tbw_user = 0;
    g_tbw_user_add = 2 * TBW_MIB;
    g_tbw_hook = tbw_user_moves;
    g_bw.h.user_bytes = tbw_user_bytes;
    tbw_run();
    check(g_tbw_total == 1 && g_bw.cand[0].mbps == 200.0 && g_bw.cand[0].at == g_pl_clock_ms - 21600000,
          "active under load: the sweep leaves its verdict");
    tbw_done();
}

static int tbw_pick(void) {
    int slot, cand;
    pthread_mutex_lock(&g_pl.mu);
    int rc = pool_bw_pick_locked(g_pl_clock_ms, &slot, &cand);
    pthread_mutex_unlock(&g_pl.mu);
    return rc == 1 ? cand : -1;
}

static void t_a_speed_measured_before_a_network_change_moves_nothing(void) {
    struct pool_bw_cfg c = tbw_cfg(256);
    tbw_fresh(&c, 4);
    tbw_set_res(0, 20.0, 1, g_pl_clock_ms, 0, "");
    tbw_set_res(1, 200.0, 1, g_pl_clock_ms, 0, "");
    tbw_set_res(2, 30.0, 1, g_pl_clock_ms, 0, "");
    tbw_set_res(3, 25.0, 1, g_pl_clock_ms, 0, "");
    g_bw.completed_full = 1;
    check(tbw_pick() == 1, "net and speed: before the change the fast node is wanted");
    g_pl_clock_ms += 1000;
    pool_net();
    g_pl_clock_ms += 1000;
    pthread_mutex_lock(&g_pl.mu);
    for (int i = 0; i < 4; i++) pl_note_lat_net(i, 1, 20 + i, g_pl_clock_ms, g_pl.net_gen);
    pthread_mutex_unlock(&g_pl.mu);
    check(tbw_pick() == -1, "net and speed: fresh latencies do not make the old speeds good");
    g_tbw_mbps[0] = 100.0;
    g_tbw_mbps[1] = 90.0;
    tbw_run();
    check(g_tbw_total == 3 && g_tbw_calls[0] == 2 && g_tbw_calls[1] == 1,
          "net and speed: only the two nodes of the wanted move are measured");
    check(tbw_pick() == -1, "net and speed: on the new network the move is not wanted");
    g_tbw_mbps[1] = 300.0;
    pthread_mutex_lock(&g_pl.mu);
    g_bw.cand[1].mbps = 300.0;
    pthread_mutex_unlock(&g_pl.mu);
    check(tbw_pick() == 1, "net and speed: speeds measured after the change move the slot");
    tbw_done();
}

static void t_a_restored_speed_moves_nothing_until_measured_again(void) {
    struct pool_bw_cfg c = tbw_cfg(256);
    tbw_fresh(&c, 2);
    g_tbw_mbps[0] = 20.0;
    tbw_run();
    g_pl_clock_ms += 60000;
    tbw_mem_new(&c, 2);
    check(tbw_pick() == -1, "restored speed: it moves nothing by itself");
    g_tbw_mbps[0] = 20.0;
    tbw_run();
    check(g_tbw_calls[0] == 2 && g_tbw_calls[1] == 1, "restored speed: the pair is measured");
    check(tbw_pick() == 1, "restored speed: then the move is wanted");
    tbw_done();
}

static void t_a_wanted_check_thrown_away_under_load_is_not_repeated_at_once(void) {
    struct pool_bw_cfg c = tbw_cfg(256);
    tbw_fresh(&c, 2);
    tbw_set_res(0, 20.0, 1, g_pl_clock_ms, 0, "");
    tbw_set_res(1, 200.0, 1, g_pl_clock_ms, 0, "");
    g_bw.completed_full = 1;
    g_pl_clock_ms += 1000;
    pool_net();
    g_tbw_mbps[0] = 10.0;
    g_tbw_mbps[1] = 10.0;
    g_tbw_user = 0;
    g_tbw_user_add = 2 * TBW_MIB;
    g_tbw_hook = tbw_user_moves;
    g_bw.h.user_bytes = tbw_user_bytes;
    for (int k = 0; k < 10; k++) {
        g_pl_clock_ms += 60000;
        pthread_mutex_lock(&g_pl.mu);
        for (int i = 0; i < 2; i++) pl_note_lat_net(i, 1, 20 + i, g_pl_clock_ms, g_pl.net_gen);
        pthread_mutex_unlock(&g_pl.mu);
        tbw_pick();
        tbw_run();
    }
    check(g_tbw_calls[0] == 1 && g_tbw_calls[1] == 1, "wanted under load: each node is tried once in ten rounds");
    tbw_done();
}

static void tbw_lat(int c, int ms) {
    pthread_mutex_lock(&g_pl.mu);
    memset(&g_pl.cand[c].qual, 0, sizeof g_pl.cand[c].qual);
    pl_note_lat_net(c, 1, ms, g_pl_clock_ms, g_pl.net_gen);
    pl_qual_record_cand_locked(c, 1, ms, g_pl_clock_ms);
    pthread_mutex_unlock(&g_pl.mu);
}

enum { TBW_NO_MOVE, TBW_BY_LATENCY, TBW_BY_SPEED };

static int tbw_arm(void) {
    pthread_mutex_lock(&g_pl.mu);
    int on = pl_lmv_arm_locked(g_pl_clock_ms);
    pthread_mutex_unlock(&g_pl.mu);
    return !on ? TBW_NO_MOVE : g_pl.lmv.by_bw ? TBW_BY_SPEED : TBW_BY_LATENCY;
}

static void tbw_net_pair(int budget, double a, double b) {
    struct pool_bw_cfg c = tbw_cfg(budget);
    tbw_fresh(&c, 2);
    g_tbw_mbps[0] = a;
    g_tbw_mbps[1] = b;
    tbw_set_res(0, a, 1, g_pl_clock_ms, 0, "");
    tbw_set_res(1, b, 1, g_pl_clock_ms, 0, "");
    g_bw.completed_full = 1;
    g_pl_clock_ms += 1000;
    pool_net();
    g_pl_clock_ms += 1000;
    tbw_lat(0, 900);
    tbw_lat(1, 20);
}

static void t_a_failing_write_starts_no_sample(void) {
    struct pool_bw_cfg c = tbw_cfg(24);
    tbw_fresh(&c, 5);
    g_tbw_write_fails = 1;
    for (int k = 0; k < 10; k++) {
        tbw_run();
        g_pl_clock_ms += 59999;
    }
    check(g_tbw_total == 0 && g_bw.mem.spent == 0, "write fails: nothing is measured or charged");
    check(g_tbw_writes == 1, "write fails: ten rounds in ten minutes try it once");
    g_tbw_write_fails = 0;
    tbw_run();
    check(g_tbw_total == 0, "write fails: the next try is ten minutes later");
    g_pl_clock_ms += 10;
    tbw_run();
    check(g_tbw_total == 3 && tbw_file_spent() == 24 * TBW_MIB, "write works again: the checks go on");
    tbw_net_pair(256, 200.0, 190.0);
    g_tbw_write_fails = 1;
    tbw_arm();
    tbw_run();
    check(g_tbw_total == 0 && tbw_arm() == TBW_BY_LATENCY, "write fails: latency decides instead");
    tbw_done();
}

static void t_a_wanted_pair_that_cannot_be_measured_leaves_the_choice_to_latency(void) {
    tbw_net_pair(256, 200.0, 190.0);
    check(tbw_arm() == TBW_NO_MOVE, "pair: old speeds are measured before a move");
    tbw_run();
    check(g_tbw_total == 2 && tbw_arm() == TBW_BY_SPEED, "pair: then the speeds decide");
    tbw_net_pair(256, 200.0, 190.0);
    g_bw.mem.spent = 256 * TBW_MIB;
    check(tbw_arm() == TBW_BY_LATENCY, "pair: with the budget spent latency decides at once");
    tbw_net_pair(256, 200.0, 190.0);
    g_tbw_429[0] = g_tbw_429[1] = 1;
    check(tbw_arm() == TBW_NO_MOVE, "pair: a refusal is not known before the try");
    tbw_run();
    check(g_tbw_total == 2 && tbw_arm() == TBW_BY_LATENCY, "pair: refused with 429 since the change, latency decides");
    pl_lat_move();
    check(g_pl.slot[0].node == 1, "pair: and its move is committed");
    tbw_net_pair(256, 200.0, 190.0);
    g_tbw_mbps[0] = g_tbw_mbps[1] = 10.0;
    g_tbw_user = 0;
    g_tbw_user_add = 2 * TBW_MIB;
    g_tbw_hook = tbw_user_moves;
    g_bw.h.user_bytes = tbw_user_bytes;
    tbw_arm();
    tbw_run();
    check(g_tbw_total == 2 && tbw_arm() == TBW_BY_LATENCY, "pair: thrown away under load since the change, latency decides");
    tbw_done();
}

static void t_speeds_from_before_a_network_change_do_not_hold_latency_back(void) {
    tbw_net_pair(256, 200.0, 20.0);
    check(tbw_arm() == TBW_NO_MOVE, "old hold: the speeds are measured before latency may move");
    tbw_run();
    check(g_tbw_calls[0] == 1 && g_tbw_calls[1] == 1 && tbw_arm() == TBW_NO_MOVE,
          "old hold: speeds of the new network hold the slot on the fast node");
    tbw_net_pair(256, 200.0, 20.0);
    g_bw.mem.spent = 256 * TBW_MIB;
    check(tbw_arm() == TBW_BY_LATENCY, "old hold: with the budget spent the slow answer moves the slot");
    pl_lat_move();
    check(g_pl.slot[0].node == 1, "old hold: and the move is committed");
    tbw_lat(0, 900);
    check(tbw_arm() == TBW_NO_MOVE, "old hold: the old speeds do not bring it back");
    tbw_net_pair(256, 200.0, 20.0);
    tbw_arm();
    g_tbw_429[0] = g_tbw_429[1] = 1;
    tbw_run();
    check(g_tbw_total == 2 && tbw_arm() == TBW_BY_LATENCY, "old hold: refused since the change, latency decides");
    tbw_net_pair(256, 200.0, 20.0);
    tbw_arm();
    g_tbw_429[1] = 1;
    tbw_run();
    check(g_tbw_total == 2 && tbw_arm() == TBW_BY_LATENCY, "old hold: one old speed is enough");
    tbw_done();
}

static void t_speeds_kept_over_a_restart_still_hold_latency_back(void) {
    struct pool_bw_cfg c = tbw_cfg(256);
    tbw_fresh(&c, 2);
    tbw_set_res(0, 200.0, 1, g_pl_clock_ms, 0, "");
    tbw_set_res(1, 20.0, 1, g_pl_clock_ms, 0, "");
    g_bw.start_at = g_pl_clock_ms += 60000;
    g_bw.mem.spent = 256 * TBW_MIB;
    tbw_lat(0, 900);
    tbw_lat(1, 20);
    check(tbw_arm() == TBW_NO_MOVE, "restart hold: without a network change the kept speeds decide");
    tbw_done();
}

static void tbw_restart(int budget, double a, double b) {
    struct pool_bw_cfg c = tbw_cfg(budget);
    tbw_fresh(&c, 2);
    g_tbw_mbps[0] = a;
    g_tbw_mbps[1] = b;
    tbw_run();
    g_pl_clock_ms += 60000;
    tbw_mem_new(&c, 2);
    g_tbw_mbps[0] = a;
    g_tbw_mbps[1] = b;
}

static void t_a_restart_with_the_budget_spent_moves_on_the_kept_speeds(void) {
    tbw_restart(16, 5.0, 35.9);
    check(tbw_arm() == TBW_BY_SPEED, "restart, budget spent: the kept speeds make the move");
    pl_lat_move();
    tbw_run();
    check(g_pl.slot[0].node == 1 && g_tbw_total == 0, "restart, budget spent: it is committed with nothing measured");
    tbw_lat(0, 20);
    tbw_lat(1, 900);
    check(tbw_arm() == TBW_NO_MOVE, "restart, budget spent: and latency does not undo it");
    tbw_done();
}

static void t_a_restart_with_budget_left_measures_before_it_moves(void) {
    tbw_restart(256, 5.0, 35.9);
    check(tbw_arm() == TBW_NO_MOVE, "restart, budget left: the kept speeds are measured first");
    tbw_run();
    check(g_tbw_calls[0] == 2 && g_tbw_calls[1] == 1 && tbw_arm() == TBW_BY_SPEED, "restart, budget left: then the slot moves");
    tbw_restart(256, 5.0, 35.9);
    g_tbw_write_fails = 1;
    tbw_arm();
    tbw_run();
    check(g_tbw_total == 0 && tbw_arm() == TBW_BY_SPEED, "restart, write fails: the kept speeds decide");
    tbw_restart(256, 5.0, 35.9);
    g_tbw_429[0] = g_tbw_429[1] = 1;
    tbw_arm();
    tbw_run();
    check(g_tbw_total == 2 && tbw_arm() == TBW_BY_SPEED, "restart, both refused: the kept speeds decide");
    tbw_done();
}

static void t_a_network_change_after_a_restart_drops_the_kept_speeds(void) {
    tbw_restart(16, 5.0, 35.9);
    check(tbw_arm() == TBW_BY_SPEED, "restart and net: a move is on");
    g_pl_clock_ms += 1000;
    pool_net();
    g_pl_clock_ms += 1000;
    tbw_lat(0, 20);
    tbw_lat(1, 21);
    pl_lat_move();
    check(g_pl.slot[0].node == 0, "restart and net: the change before the commit calls it off");
    check(tbw_arm() == TBW_NO_MOVE, "restart and net: nor is it wanted again");
    pthread_mutex_lock(&g_pl.mu);
    bw_cand(0)->at = g_pl_clock_ms;
    pthread_mutex_unlock(&g_pl.mu);
    check(tbw_arm() == TBW_NO_MOVE, "restart and net: one speed from before the change is enough");
    tbw_lat(0, 900);
    check(tbw_arm() == TBW_BY_LATENCY, "restart and net: latency decides");
    tbw_done();
}

static void t_speeds_from_before_a_reboot_count_as_kept(void) {
    for (int fast = 0; fast < 2; fast++) {
        tbw_restart(16, fast ? 5.0 : 35.9, fast ? 35.9 : 5.0);
        pthread_mutex_lock(&g_pl.mu);
        for (int i = 0; i < 2; i++) bw_cand(i)->at = UINT64_MAX - 60000;
        pthread_mutex_unlock(&g_pl.mu);
        tbw_lat(fast ? 1 : 0, 900);
        check(tbw_arm() == (fast ? TBW_BY_SPEED : TBW_NO_MOVE),
              fast ? "reboot: a speed older than the uptime moves the slot" : "reboot: and holds it against latency");
    }
    tbw_done();
}

static void t_a_refused_node_is_tried_again_with_a_small_budget(void) {
    tbw_net_pair(24, 20.0, 200.0);
    g_tbw_429[0] = 1;
    tbw_arm();
    tbw_run();
    check(g_tbw_calls[0] == 1 && g_tbw_calls[1] == 1, "small budget: both nodes of the pair are tried");
    g_tbw_429[0] = 0;
    g_pl_clock_ms += 86400000ull * 2 / 3 - 1;
    tbw_lat(0, 20);
    tbw_lat(1, 21);
    tbw_arm();
    tbw_run();
    check(g_tbw_calls[0] == 1, "small budget: not before a sweep interval, two thirds of a day for two nodes");
    g_pl_clock_ms += 1;
    tbw_lat(0, 20);
    tbw_lat(1, 21);
    tbw_arm();
    tbw_run();
    check(g_tbw_calls[0] == 3 && tbw_arm() == TBW_BY_SPEED, "small budget: then again and confirmed, and the slot moves");
    tbw_done();
}

static void t_an_expired_speed_does_not_hold_a_move(void) {
    tbw_net_pair(256, 20.0, 200.0);
    uint64_t now = g_pl_clock_ms;
    pthread_mutex_lock(&g_pl.mu);
    bw_sweep_ms_locked();
    bw_cand(0)->at = now - g_bw.life_ms - 1;
    bw_cand(1)->at = now;
    pthread_mutex_unlock(&g_pl.mu);
    check(tbw_pick() == 1, "expired: the slot counts as unmeasured and moves to the node measured since the change");
    pthread_mutex_lock(&g_pl.mu);
    bw_cand(0)->at = now - g_bw.life_ms;
    pthread_mutex_unlock(&g_pl.mu);
    check(tbw_pick() == -1, "expired: a verdict still valid is measured first");
    tbw_done();
}

static void t_a_bandwidth_move_never_takes_a_latency_older_than_the_rounds_allow(void) {
    struct pool_bw_cfg c = tbw_cfg(256);
    tbw_fresh(&c, 2);
    tbw_set_res(0, 20.0, 1, g_pl_clock_ms, 0, "");
    tbw_set_res(1, 200.0, 1, g_pl_clock_ms, 0, "");
    g_pl_clock_ms += 120000;
    check(tbw_pick() == 1, "old latency: two rounds old is still good");
    g_pl_clock_ms += 1;
    check(tbw_pick() == -1, "old latency: a node that answered longer ago is not taken");
    tbw_lat(1, 20);
    check(tbw_pick() == 1, "old latency: it is once it answers again");
    tbw_done();
}

static int g_tbw_shaken;
static void tbw_checks_in_sample(int idx) {
    (void)idx;
    g_f_ttfb = 260;
    for (int k = 0; k < 2; k++) {
        g_pl_clock_ms += 1000;
        pl_check(0);
        g_tbw_shaken |= g_pl.cand[0].qual.unstable;
    }
    g_f_ttfb = 20;
}

static void tbw_load_pool(void) {
    struct pool_bw_cfg c = tbw_cfg(256);
    c.mem_path = NULL;
    tbw_reset();
    pool_bw_new(1, 3, &c, POOL_INT_DEGRADED, 15, 0);
    g_tbw_mbps[0] = 200.0;
    g_tbw_mbps[1] = g_tbw_mbps[2] = 195.0;
    g_f_use_per_node = 0;
    g_f_ttfb = 20;
    for (int k = 0; k < 6; k++) {
        g_pl_clock_ms += 15000;
        pl_check(0);
    }
}

static void t_a_download_does_not_make_the_active_node_look_unstable(void) {
    tbw_load_pool();
    g_tbw_shaken = 0;
    g_tbw_hook = tbw_checks_in_sample;
    tbw_run();
    check(g_tbw_total == 3 && !g_tbw_shaken && g_pl.cand[0].lat_at > CT + 90000,
          "load: six answers slowed by the downloads leave the active node stable");
    check(bw_h_cand_score(0) == 20, "load: and leave its score");
    tbw_moves();
    check(g_pl.slot[0].node == 0, "load: the slot stays on its node");
    tbw_done();
}

static void tbw_fails_in_sample(int idx) {
    (void)idx;
    pthread_mutex_lock(&g_pl.mu);
    pl_qual_record_cand_locked(0, 0, 0, g_pl_clock_ms + 1);
    pl_qual_record_cand_locked(0, 0, 0, g_pl_clock_ms + 2);
    pthread_mutex_unlock(&g_pl.mu);
}

static void t_a_failed_check_during_a_download_is_recorded(void) {
    tbw_load_pool();
    g_tbw_hook = tbw_fails_in_sample;
    tbw_run();
    check(g_pl.cand[0].qual.unstable, "load: failed checks count during a download");
    tbw_done();
}

static void t_a_check_that_began_during_a_download_is_not_recorded(void) {
    tbw_load_pool();
    tbw_run();
    pthread_mutex_lock(&g_pl.mu);
    uint8_t n = g_pl.cand[0].qual.next;
    pl_qual_record_cand_locked(0, 1, 260, g_pl_clock_ms + 260);
    int over = g_pl.cand[0].qual.next == n;
    pl_qual_record_cand_locked(0, 1, 260, g_pl_clock_ms + 261);
    int after = g_pl.cand[0].qual.next != n;
    pthread_mutex_unlock(&g_pl.mu);
    check(over, "load: a check that began before the download ended is not recorded");
    check(after, "load: one that began after it is");
    tbw_done();
}

static void t_the_clock_jumping_ahead_stops_the_checks_for_a_day_at_most(void) {
    struct pool_bw_cfg c = tbw_cfg(24);
    tbw_fresh(&c, 10);
    tbw_run();
    g_pl_clock_ms += 60000;
    g_tbw_wall_add = 3650ull * 86400u;
    tbw_run();
    check(g_tbw_total == 6, "clock ahead: a later day has a budget of its own");
    g_tbw_wall_add = 0;
    g_pl_clock_ms += 86400000 - 1;
    tbw_run();
    check(g_tbw_total == 6, "clock ahead: back on time nothing is measured for a day");
    g_pl_clock_ms += 1;
    tbw_run();
    check(g_tbw_total == 9 && g_bw.mem.day == TBW_DAY + 1, "clock ahead: then the days go on");
    g_pl_clock_ms += 86400000 - 60000 - 1;
    tbw_run();
    check(g_tbw_total == 9, "clock ahead: the day is not over before its midnight");
    g_pl_clock_ms += 1;
    tbw_run();
    check(g_tbw_total == 10 && g_bw.mem.day == TBW_DAY + 2, "clock ahead: the next midnight rolls as ever");
    tbw_done();
}

static int g_tbw_net_at;
static void tbw_net_mid(int idx) {
    if (idx != g_tbw_net_at) return;
    g_tbw_net_at = -1;
    g_pl_clock_ms += 40000;
    pool_net();
    g_pl_clock_ms += 5000;
}

static void t_a_sample_across_a_network_change_is_not_kept(void) {
    struct pool_bw_cfg c = tbw_cfg(256);
    tbw_fresh(&c, 2);
    tbw_listen();
    g_tbw_net_at = 0;
    g_tbw_hook = tbw_net_mid;
    tbw_run();
    check(g_tbw_calls[0] == 1 && bw_cand(0)->at == 0 && bw_cand(0)->mbps == 0.0 && bw_cand(0)->tried,
          "net in a sample: it is only a try");
    check(g_tbw_told.n == 1 && g_tbw_told.node[0] == 1, "net in a sample: nothing is told of it");
    tbw_net_pair(256, 20.0, 200.0);
    g_tbw_net_at = 0;
    g_tbw_hook = tbw_net_mid;
    tbw_arm();
    tbw_run();
    tbw_lat(0, 20);
    tbw_lat(1, 21);
    check(g_tbw_calls[0] == 1 && tbw_arm() == TBW_NO_MOVE, "net in a sample: the pair waits for the new network");
    tbw_run();
    check(g_tbw_calls[0] == 3 && g_tbw_calls[1] == 1 && tbw_arm() == TBW_BY_SPEED,
          "net in a sample: the node is measured again and confirmed at once, not after a recheck interval");
    tbw_done();
}

static int g_tbw_lock_held, g_tbw_rests;
static int tbw_lock_file(void) {
    char p[128];
    snprintf(p, sizeof p, "%s/bw.lock", g_tbw_dir);
    int fd = open(p, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0) abort();
    if (flock(fd, LOCK_EX | LOCK_NB) == 0) return fd;
    close(fd);
    return -1;
}

static void tbw_tries_lock(int idx) {
    (void)idx;
    int fd = tbw_lock_file();
    g_tbw_lock_held += fd < 0;
    if (fd >= 0) close(fd);
}

static int tbw_never_idle(uint64_t now) {
    (void)now;
    __atomic_add_fetch(&g_tbw_rests, 1, __ATOMIC_RELAXED);
    return 0;
}

static void t_samples_of_several_tunnels_take_turns(void) {
    struct pool_bw_cfg c = tbw_cfg(256);
    tbw_fresh(&c, 2);
    g_tbw_lock_held = 0;
    g_tbw_hook = tbw_tries_lock;
    tbw_run();
    int fd = tbw_lock_file();
    check(g_tbw_total == 2 && g_tbw_lock_held == 2, "turns: the lock is held around each sample");
    check(fd >= 0, "turns: and is free afterwards");

    tbw_fresh(&c, 1);
    g_pl_clock_ms = 0;
    g_bw_wall_s = bw_real_s;
    g_tbw_rests = 0;
    g_bw.h.enter_idle = tbw_never_idle;
    pool_bw_set_pause_ms(20);
    pthread_t t;
    if (pthread_create(&t, NULL, tbw_run_main, NULL) != 0) abort();
    usleep(400000);
    int early = __atomic_load_n(&g_tbw_total, __ATOMIC_ACQUIRE), rests = __atomic_load_n(&g_tbw_rests, __ATOMIC_ACQUIRE);
    pthread_mutex_lock(&g_pl.mu);
    uint64_t spent = g_bw.mem.spent, tried = bw_cand(0)->tried;
    pthread_mutex_unlock(&g_pl.mu);
    if (fd >= 0) close(fd);
    pthread_join(t, NULL);
    check(early == 0 && spent == 0 && tried == 0, "turns: while another tunnel measures, nothing is tried or charged");
    check(rests >= 3 && rests <= 25, "turns: the wait does not spin");
    check(g_tbw_total == 1, "turns: the sample runs once the lock is free");

    g_pl_clock_ms = CT;
    c.mem_path = NULL;
    fd = tbw_lock_file();
    tbw_fresh(&c, 1);
    tbw_run();
    check(fd >= 0 && g_tbw_total == 1, "turns: without a memory path there is no lock");
    if (fd >= 0) close(fd);
    tbw_done();
}

static void tbw_goes_idle(int idx) {
    (void)idx;
    g_pl_clock_ms += 700000;
}

static void t_a_sweep_stops_when_the_tunnel_goes_idle(void) {
    struct pool_bw_cfg c = tbw_cfg(256);
    tbw_fresh(&c, 3);
    pthread_mutex_lock(&g_pl.mu);
    g_pl.cf.idle_timeout_s = 600;
    pthread_mutex_unlock(&g_pl.mu);
    pl_activity();
    g_tbw_hook = tbw_goes_idle;
    tbw_run();
    check(g_tbw_total == 1 && g_bw.tick, "idle: a running sweep ends and stays wanted");
    g_tbw_hook = NULL;
    pl_activity();
    tbw_run();
    check(g_tbw_total == 3, "idle: the rest is measured once traffic is back");
    g_pl.cf.idle_timeout_s = 0;
    tbw_done();
}

static void t_a_huge_spending_in_the_file_ends_the_checks(void) {
    struct pool_bw_cfg c = tbw_cfg(256);
    tbw_fresh(&c, 2);
    uint8_t b[BWMEM_FILE_MAX];
    size_t n = bwmem_encode(&g_bw.mem, UINT64_MAX, tbw_wall(), g_pl_clock_ms, b);
    __real_atomicfile_write(g_tbw_file, b, n);
    tbw_mem_new(&c, 2);
    tbw_run();
    check(g_tbw_total == 0, "huge spending: it does not wrap into a free budget");
    tbw_done();
}

static void t_a_restart_keeps_the_share_of_rechecks(void) {
    struct pool_bw_cfg c = tbw_cfg(64);
    c.adaptive = 1;
    tbw_fresh(&c, 5);
    tbw_run();
    g_pl_clock_ms += 43200000;
    tbw_run();
    check(g_tbw_total == 6 && g_tbw_calls[0] == 2, "share: five nodes and one recheck");
    tbw_mem_new(&c, 6);
    tbw_run();
    check(g_tbw_total == 1 && g_tbw_calls[5] == 1, "share: after a restart the sweep still has its sixth sample");
    tbw_done();
}

static void tbw_three_mib_recheck(int idx) { g_tbw_bytes = (idx ? 7 : 3) * TBW_MIB; }

static void t_a_recheck_counts_the_bytes_it_took(void) {
    struct pool_bw_cfg c = tbw_cfg(64);
    c.adaptive = 1;
    tbw_fresh(&c, 10);
    tbw_set_res(0, 200.0, 1, g_pl_clock_ms, 0, "");
    g_pl_clock_ms += 43200000;
    g_tbw_hook = tbw_three_mib_recheck;
    tbw_run();
    check(g_tbw_calls[0] == 1 && g_tbw_total == 7, "recheck bytes: six samples of 7 MiB fit the sweep's 48 MiB");
    tbw_done();
}

static void tbw_midnight(int idx) {
    (void)idx;
    g_pl_clock_ms += 86400000;
    pthread_mutex_lock(&g_pl.mu);
    bw_affords_locked(0);
    pthread_mutex_unlock(&g_pl.mu);
}

static void t_a_day_that_ends_during_a_sample_is_charged_what_it_took(void) {
    struct pool_bw_cfg c = tbw_cfg(256);
    tbw_fresh(&c, 1);
    g_tbw_hook = tbw_midnight;
    g_tbw_bytes = 3 * TBW_MIB;
    tbw_run();
    check(g_tbw_total == 1 && g_bw.mem.spent == 3 * TBW_MIB, "midnight: the new day holds the bytes of the sample");
    tbw_done();
}

static void t_a_new_day_writes_its_first_reservation(void) {
    struct pool_bw_cfg c = tbw_cfg(256);
    tbw_fresh(&c, 1);
    tbw_run();
    g_pl_clock_ms += 86400000;
    g_tbw_seen = 0;
    g_tbw_hook = tbw_reads_file;
    tbw_run();
    check(g_tbw_total == 2 && g_tbw_seen == 8 * TBW_MIB, "new day: a crash in its first sample is charged to it");
    tbw_done();
}

static void t_a_new_day_is_told_with_nothing_spent(void) {
    struct pool_bw_cfg c = tbw_cfg(256);
    tbw_fresh(&c, 2);
    tbw_run();
    tbw_listen();
    g_bw.tell = 1;
    g_pl_clock_ms += 86400000;
    tbw_run();
    check(g_tbw_told.states > 0 && g_tbw_told.first == 0, "new day: yesterday's spending is not told as today's");
    tbw_done();
}

static int tbw_told_why(int i, const char *want) {
    if (strcmp(g_tbw_told.why[i], want) == 0) return 1;
    printf("told %s, want %s\n", g_tbw_told.why[i], want);
    return 0;
}

static void t_a_speed_is_told_with_the_code_of_its_failure(void) {
    struct pool_bw_cfg c = tbw_cfg(256);
    tbw_fresh(&c, 3);
    tbw_listen();
    g_tbw_err[1] = 1;
    tbw_run();
    check(g_tbw_told.n == 3 && tbw_told_why(0, "|other|") && tbw_told_why(1, "the server answered 503|upgrade_status|503"),
          "code: a failed sample's reason goes with its verdict");
    g_pl_clock_ms += 43200000;
    g_tbw_429[0] = 1;
    g_tbw_err[1] = 0;
    memset(&g_tbw_told, 0, sizeof g_tbw_told);
    tbw_run();
    int limited = -1, good = -1;
    for (int i = 0; i < g_tbw_told.n; i++) {
        if (g_tbw_told.node[i] == 0) limited = i;
        if (g_tbw_told.node[i] == 1) good = i;
    }
    check(limited >= 0 && tbw_told_why(limited, "HTTP status 429|bw_limited|429"), "code: a 429 over a kept verdict too");
    check(good >= 0 && tbw_told_why(good, "|other|"), "code: a good sample clears it");
    tbw_done();
}

static void t_a_failure_kept_over_a_restart_is_told_with_a_code_of_its_own(void) {
    struct pool_bw_cfg c = tbw_cfg(256);
    tbw_fresh(&c, 2);
    tbw_set_res(0, 0.0, 0, g_pl_clock_ms, 0, "the server answered 503");
    tbw_set_res(1, 100.0, 1, g_pl_clock_ms, 1, "HTTP status 429");
    pthread_mutex_lock(&g_pl.mu);
    bw_store_locked(0, bw_cand(0), g_pl_clock_ms);
    bw_store_locked(1, bw_cand(1), g_pl_clock_ms);
    pthread_mutex_unlock(&g_pl.mu);
    bw_save(0);
    tbw_mem_new(&c, 2);
    tbw_listen();
    tbw_run();
    check(g_tbw_told.n == 2 && tbw_told_why(0, "the last check failed|bw_failed|") &&
              tbw_told_why(1, "HTTP status 429|bw_limited|429"),
          "code: the file keeps that a check failed, and a 429");
    tbw_done();
}

static void t_a_node_never_measured_is_not_told(void) {
    struct pool_bw_cfg c = tbw_cfg(256);
    tbw_fresh(&c, 1);
    tbw_listen();
    g_tbw_429[0] = 1;
    tbw_run();
    check(g_tbw_total == 1 && g_tbw_told.n == 0, "never measured: a 429 tells no speed");
    tbw_done();
}

static void t_only_speed_checks_make_room_for_speeds(void) {
    struct pool_bw_cfg c = tbw_cfg(256);
    tbw_fresh(&c, 5);
    size_t on = g_bw.cand_n;
    c.enabled = 0;
    tbw_mem_new(&c, 5);
    check(on == 5 && g_bw.cand_n == 0 && !g_bw.cand, "off: a pool without speed checks keeps no speeds");
    tbw_done();
}

static void tbw_svc(int n, int bad) {
    pthread_mutex_lock(&g_pl.mu);
    g_pl.svc_n = 1;
    for (int i = 0; i < n; i++) pl_svc_note(i, 0, i != bad);
    pthread_mutex_unlock(&g_pl.mu);
}

static void t_a_speed_move_goes_only_to_a_node_of_the_same_fit(void) {
    struct pool_bw_cfg c = tbw_cfg(256);
    tbw_fresh(&c, 3);
    tbw_set_res(0, 20.0, 1, g_pl_clock_ms, 0, "");
    tbw_set_res(1, 200.0, 1, g_pl_clock_ms, 0, "");
    tbw_set_res(2, 190.0, 1, g_pl_clock_ms, 0, "");
    check(tbw_pick() == 1, "fit: without service checks the nearest fast node is wanted");
    tbw_svc(3, 1);
    check(tbw_pick() == 2, "fit: one failing the service check is not");
    g_pl.svc_n = 0;
    tbw_done();
}

static void tbw_recovery_pool(int n, double was) {
    struct pool_bw_cfg c = tbw_cfg(16384);
    c.adaptive = 1;
    tbw_fresh(&c, n);
    tbw_set_res(0, was, 1, g_pl_clock_ms, 0, "");
    g_bw.completed_full = 1;
    g_pl_clock_ms += 700000;
    for (int i = 0; i < n; i++) tbw_lat(i, 20 + i);
}

static void tbw_step(void) {
    pthread_mutex_lock(&g_pl.mu);
    pool_bw_step_locked();
    pthread_mutex_unlock(&g_pl.mu);
}

static void t_a_recovery_measures_only_nodes_of_the_same_fit(void) {
    tbw_recovery_pool(3, 200.0);
    tbw_set_res(1, 190.0, 1, g_pl_clock_ms, 0, "");
    tbw_svc(3, 1);
    g_tbw_mbps[0] = 20.0;
    g_tbw_mbps[1] = 190.0;
    g_tbw_mbps[2] = 180.0;
    tbw_step();
    check(g_tbw_calls[0] == 2 && g_tbw_calls[1] == 0 && g_tbw_calls[2] == 1,
          "recovery fit: the faster node that fails the service check is not measured");
    g_pl.svc_n = 0;
    tbw_done();
}

static int tbw_recovery_goes_on(double winner) {
    tbw_recovery_pool(3, 300.0);
    tbw_lat(0, 900);
    tbw_set_res(1, winner, 1, g_pl_clock_ms, 0, "");
    tbw_set_res(2, 50.0, 1, g_pl_clock_ms, 0, "");
    g_tbw_mbps[0] = 100.0;
    g_tbw_mbps[1] = winner;
    g_tbw_mbps[2] = 50.0;
    tbw_step();
    check(g_tbw_calls[0] == 2 && g_tbw_calls[1] == 1, "recovery: the slow node and the wanted one are measured");
    int on = g_tbw_calls[2];
    tbw_done();
    return on;
}

static void t_a_recovery_ends_with_a_node_faster_by_the_tolerance(void) {
    check(tbw_recovery_goes_on(119.0) == 1, "recovery: 119 Mbps for 100 is within the tolerance, one more is measured");
    check(tbw_recovery_goes_on(121.0) == 0, "recovery: 121 Mbps for 100 ends it");
}

static int g_tbw_mid_arm;
static void tbw_arms_in_sample(int idx) {
    (void)idx;
    g_tbw_mid_arm = tbw_arm();
}

static void t_nothing_moves_while_the_active_node_is_rechecked(void) {
    tbw_recovery_pool(2, 200.0);
    tbw_set_res(1, 190.0, 1, g_pl_clock_ms, 0, "");
    tbw_lat(0, 900);
    g_tbw_mbps[0] = 200.0;
    check(tbw_arm() == TBW_BY_SPEED, "recheck: before it the near node is wanted");
    g_tbw_mid_arm = -1;
    g_tbw_hook = tbw_arms_in_sample;
    tbw_step();
    check(g_tbw_calls[0] == 1 && g_tbw_mid_arm == TBW_NO_MOVE, "recheck: nothing is staged while it runs");
    tbw_done();
}

static void t_unstable_nodes_of_one_tier_need_half_a_score(void) {
    struct pool_bw_cfg c = tbw_cfg(256);
    tbw_fresh(&c, 2);
    tbw_set_res(0, 200.0, 1, g_pl_clock_ms, 0, "");
    tbw_set_res(1, 200.0, 1, g_pl_clock_ms, 0, "");
    tbw_lat(0, 300);
    tbw_lat(1, 200);
    g_pl.cand[0].qual.unstable = g_pl.cand[1].qual.unstable = 1;
    check(tbw_pick() == -1, "unstable: 100 ms nearer than 300 is not enough for a node at 200");
    tbw_lat(0, 301);
    g_pl.cand[0].qual.unstable = 1;
    check(tbw_pick() == 1, "unstable: more than half its score is");
    tbw_done();
}

static int tbw_ticked(void) {
    pthread_mutex_lock(&g_pl.mu);
    int on = g_bw.tick;
    g_bw.tick = 0;
    pthread_mutex_unlock(&g_pl.mu);
    return on;
}

static void t_a_node_back_and_a_finished_round_ask_for_speeds(void) {
    struct pool_bw_cfg c = tbw_cfg(256);
    tbw_fresh(&c, 2);
    tbw_ticked();
    tbw_lat(1, 20);
    check(!tbw_ticked(), "ask: another answer of a live node does not");
    pthread_mutex_lock(&g_pl.mu);
    pl_note_lat_net(1, 0, 0, g_pl_clock_ms, g_pl.net_gen);
    pthread_mutex_unlock(&g_pl.mu);
    tbw_lat(1, 20);
    check(tbw_ticked(), "ask: a node that answers again does");
    pthread_mutex_lock(&g_pl.mu);
    g_pl.lat_round_at = g_pl_clock_ms;
    pthread_mutex_unlock(&g_pl.mu);
    pl_lat_round_done();
    check(tbw_ticked(), "ask: a finished round does");
    tbw_done();
}

static int g_tbw_woken;
static void *tbw_waits_for_wake(void *arg) {
    (void)arg;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    ts.tv_sec += 5;
    pthread_mutex_lock(&g_pl.mu);
    g_tbw_woken = -1;
    int rc = pthread_cond_timedwait(&g_pl.bw_cv, &g_pl.mu, &ts);
    g_tbw_woken = rc == 0;
    pthread_mutex_unlock(&g_pl.mu);
    return NULL;
}

static void t_traffic_after_an_idle_pause_wakes_the_speed_checks(void) {
    struct pool_bw_cfg c = tbw_cfg(256);
    tbw_fresh(&c, 1);
    pthread_mutex_lock(&g_pl.mu);
    g_pl.cf.idle_timeout_s = 600;
    __atomic_store_n(&g_pl.idle, 1, __ATOMIC_RELEASE);
    g_tbw_woken = 0;
    pthread_mutex_unlock(&g_pl.mu);
    pthread_t t;
    if (pthread_create(&t, NULL, tbw_waits_for_wake, NULL) != 0) abort();
    for (int k = 0, in = 0; k < 500 && !in; k++) {
        usleep(1000);
        pthread_mutex_lock(&g_pl.mu);
        in = g_tbw_woken == -1;
        pthread_mutex_unlock(&g_pl.mu);
    }
    pl_activity();
    pthread_join(t, NULL);
    check(g_tbw_woken == 1, "wake: traffic wakes the bandwidth thread");
    g_pl.cf.idle_timeout_s = 0;
    tbw_done();
}

static void pool_bw_part(void) {
    t_pool_bw_throughput_and_qualify();
    t_pool_bw_429_and_refresh_nudge();
    t_pool_bw_recovery_peak_and_active2();
    t_pool_bw_gen_retry_and_idle();
    t_pool_interrupt_modes_and_severe();
    t_a_degraded_latency_move_still_cuts_tcp_after_staging();
    t_a_degraded_latency_move_resets_nothing_in_dead_mode();
    t_a_degraded_escape_cuts_tcp();
    t_interrupt_off_still_retires_a_link_to_a_dead_node();
    t_interrupt_off_keeps_a_client_flow_on_a_moved_slot();
    t_interrupt_off_keeps_a_link_of_a_plain_drain();
    t_a_drain_is_told_apart_across_a_generation_wrap();
    t_a_latency_move_is_dropped_once_bandwidth_ranks();
    t_a_bandwidth_swap_onto_a_v6_node_keeps_ipv6();
    t_a_bandwidth_swap_onto_a_v4_node_turns_ipv6_off();
    t_a_bandwidth_move_no_longer_wanted_is_dropped();
    t_a_bandwidth_move_waits_for_checks_after_a_network_change();
    t_a_round_during_a_recheck_loses_no_bandwidth_move();
    t_a_bandwidth_decision_wakes_the_pool_thread();
    t_a_slow_sample_under_user_load_is_discarded();
    t_a_slow_sample_with_light_load_counts();
    t_a_fast_sample_under_load_is_recorded();
    t_a_failed_sample_is_held_to_an_eighth_of_a_mebibyte();
    t_user_traffic_reported_a_second_late_still_counts();
    snprintf(g_tbw_dir, sizeof g_tbw_dir, "/tmp/tunnelmatch-bw-XXXXXX");
    if (!mkdtemp(g_tbw_dir)) abort();
    snprintf(g_tbw_file, sizeof g_tbw_file, "%s/a.bw", g_tbw_dir);
    t_twenty_nodes_fit_the_default_budget();
    t_a_day_of_the_smallest_samples_writes_a_bounded_number_of_times();
    t_a_restart_keeps_verdicts_and_runs_no_sweep();
    t_a_restart_tells_the_kept_speeds_with_their_age_once();
    t_a_finished_run_tells_the_bytes_really_taken();
    t_the_spending_is_told_after_each_sample();
    t_a_node_set_change_measures_only_new_nodes();
    t_a_crash_mid_sample_charges_the_reserved_bytes();
    t_a_stop_mid_sample_charges_the_real_bytes();
    t_no_sample_starts_past_the_budget();
    t_the_memory_is_written_without_the_pool_lock();
    t_a_bad_memory_file_ends_the_checks_for_the_day();
    t_the_sweep_leaves_a_quarter_for_rechecks();
    t_the_oldest_verdict_is_measured_first();
    t_unmeasured_ranks_with_below_corridor_in_throughput();
    t_a_slot_on_an_unmeasured_node_is_not_moved_to_a_known_slow_one();
    t_unmeasured_never_beats_an_admitted_node_in_qualify();
    t_a_429_keeps_the_old_verdict_without_extending_it();
    t_a_slow_reserve_sample_under_load_keeps_its_verdict();
    t_a_slow_sample_under_load_is_recorded_without_a_valid_verdict();
    t_a_faster_reserve_sample_under_load_is_recorded();
    t_a_slow_sweep_sample_of_the_active_node_under_load_keeps_its_verdict();
    t_a_speed_measured_before_a_network_change_moves_nothing();
    t_a_restored_speed_moves_nothing_until_measured_again();
    t_a_wanted_check_thrown_away_under_load_is_not_repeated_at_once();
    t_a_failing_write_starts_no_sample();
    t_a_wanted_pair_that_cannot_be_measured_leaves_the_choice_to_latency();
    t_speeds_from_before_a_network_change_do_not_hold_latency_back();
    t_speeds_kept_over_a_restart_still_hold_latency_back();
    t_a_restart_with_the_budget_spent_moves_on_the_kept_speeds();
    t_a_restart_with_budget_left_measures_before_it_moves();
    t_a_network_change_after_a_restart_drops_the_kept_speeds();
    t_speeds_from_before_a_reboot_count_as_kept();
    t_a_refused_node_is_tried_again_with_a_small_budget();
    t_an_expired_speed_does_not_hold_a_move();
    t_a_bandwidth_move_never_takes_a_latency_older_than_the_rounds_allow();
    t_a_download_does_not_make_the_active_node_look_unstable();
    t_a_failed_check_during_a_download_is_recorded();
    t_a_check_that_began_during_a_download_is_not_recorded();
    t_the_clock_jumping_ahead_stops_the_checks_for_a_day_at_most();
    t_a_sample_across_a_network_change_is_not_kept();
    t_samples_of_several_tunnels_take_turns();
    t_a_sweep_stops_when_the_tunnel_goes_idle();
    t_a_huge_spending_in_the_file_ends_the_checks();
    t_a_restart_keeps_the_share_of_rechecks();
    t_a_recheck_counts_the_bytes_it_took();
    t_a_day_that_ends_during_a_sample_is_charged_what_it_took();
    t_a_new_day_writes_its_first_reservation();
    t_a_new_day_is_told_with_nothing_spent();
    t_a_node_never_measured_is_not_told();
    t_a_speed_is_told_with_the_code_of_its_failure();
    t_a_failure_kept_over_a_restart_is_told_with_a_code_of_its_own();
    t_only_speed_checks_make_room_for_speeds();
    t_a_speed_move_goes_only_to_a_node_of_the_same_fit();
    t_a_recovery_measures_only_nodes_of_the_same_fit();
    t_a_recovery_ends_with_a_node_faster_by_the_tolerance();
    t_nothing_moves_while_the_active_node_is_rechecked();
    t_unstable_nodes_of_one_tier_need_half_a_score();
    t_a_node_back_and_a_finished_round_ask_for_speeds();
    t_traffic_after_an_idle_pause_wakes_the_speed_checks();
    snprintf(g_tbw_file, sizeof g_tbw_file, "%s/bw.lock", g_tbw_dir);
    unlink(g_tbw_file);
    rmdir(g_tbw_dir);
    g_pl_clock_ms = 0;
}

static void pool_lat_part(void) {
    t_pool_qual_window();
    t_pool_lat_timeouts_and_select();
    t_pool_lat_rounds_rebalance_storm();
    t_pool_lat_split_cadence_and_outage();
    t_a_split_slot_without_a_live_alternative_survives_one_loss();
    t_a_split_slot_without_a_live_alternative_goes_down_at_once_when_lost();
    t_a_split_slot_with_a_live_alternative_confirms_in_one_second();
    t_pool_lat_escape_unstable_races();
    t_pool_lat_idle_dekker_and_rawrelay();
    t_pool_lat_select_and_late_probe();
    t_pool_lat_svc_and_net_coexist();
    t_a_round_probes_at_most_eight_with_at_most_two_dead();
    t_twenty_live_nodes_all_stay_eligible_for_rebalance();
    t_a_network_change_remeasures_every_candidate();
    t_a_stalled_round_keeps_its_span_within_the_longest_real_round();
    t_startup_does_not_wait_for_slow_checks();
    t_startup_serves_once_enough_nodes_passed();
    t_a_latency_swap_onto_a_v6_node_keeps_ipv6();
    t_a_latency_swap_onto_a_v4_node_turns_ipv6_off();
    t_a_move_whose_slot_changed_during_probe6_is_dropped();
    t_two_slots_never_get_the_same_candidate();
    t_each_move_is_its_own_step();
    t_an_escape_never_holds_the_thread_past_one_probe();
    t_an_escape_swaps_after_two_stable_probes_one_second_apart();
    t_an_escape_aborts_when_its_slot_moves();
    t_an_escape_onto_a_node_without_ipv6_turns_ipv6_off();
    t_an_escape_never_takes_a_candidate_a_latency_move_took();
    t_a_second_unstable_slot_escapes_after_the_first_ends();
    t_an_escape_drops_a_candidate_that_turns_unstable_during_its_swap();
    t_a_waiting_slot_after_the_ended_one_goes_first();
    t_an_outage_sweep_probes_one_batch_per_step();
    t_a_network_change_stops_an_outage_sweep_between_probes();
    t_a_refill_whose_allocation_fails_still_waits_for_its_next_round();
    t_a_refill_taking_an_unprobed_live_node_checks_its_ipv6();
    t_a_move_never_takes_a_latency_measured_before_a_network_change();
    t_a_slot_measured_before_a_network_change_is_not_moved();
    t_a_network_change_restarts_a_nodes_quality_window();
    pool_bw_part();
}

static void pool_part(void) {
    t_pool_setup();
    t_pool_names_the_sender();
    t_pool_cand_backoff();
    t_pool_cand_order_clean_is_fircd_order();
    t_pool_cand_order_extra_waits();
    t_pool_cand_order_extra_heals();
    t_pool_cand_order_down_rotates();
    t_pool_order_start();
    t_pool_stale();
    t_done_job_after_drain_wakes_at_once();
    t_pool_pick();
    t_pool_refill();
    t_pool_walk_extra_capped();
    t_pool_extra_own_node_cadence();
    t_pool_walk_down_rotates();
    t_pool_walk_one_leader();
    t_pool_start_records_carry();
    t_pool_select_clears_new_only();
    t_pool_check_pass_clears();
    t_pool_walk_down_old_records();
    t_pool_prepass();
    t_pool_prepass_none_reached();
    t_pool_check_event_passing();
    t_pool_check_event_failing_and_replacement();
    t_pool_check_event_prepass();
    t_pool_check_event_not_for_v6();
    t_pool_wake_extra();
    t_pool_wake_down_first();
    t_pool_wake_mid_round();
    t_pool_wake_signals();
    t_pool_fb_down_probed();
    t_pool_fb_down_log();
    t_pool_fb_down_waits();
    t_pool_fb_failed_stays_down();
    t_pool_search_fail_marks_down();
    t_pool_search_heal_node_up_once();
    t_pool_select_return_unmarks_down();
    t_pool_net_makes_down_due();
    t_pool_net_repeat_ignored();
    t_pool_net_refusals_apply_once();
    t_pool_net_late_wakes_the_loop();
    t_pool_net_while_searching();
    t_pool_net_during_probe();
    t_pool_net_wakes_an_empty_slot();
    t_pool_net_during_search_probe();
    t_pool_start_pass_pass_unmarks();
    t_pool_down_mode_no_background();
    t_pool_select_drops_down_node();
    t_pool_fb_lower_not_picked();
    t_pool_fb_one_slot();
    t_pool_fb_doubt();
    t_pool_fb_higher();
    t_pool_fb_higher_pass_quiet();
    t_pool_fb_worst_slot();
    t_pool_fb_next();
    t_pool_fb_next_cand();
    t_pool_fb_next_wakes();
    t_pool_fb_prepass();
    t_pool_fb_move_waits();
    t_pool_fb_move_waits_slow();
    t_pool_fb_swap_pending();
    t_pool_fb_move();
    t_pool_fb_move_flows();
    t_quic_flag_v1_initial();
    t_quic_flag_v2_initial();
    t_quic_flag_draft29();
    t_quic_flag_short_header_not_quic();
    t_quic_flag_garbage_not_quic();
    t_pool_cut_resets_tcp();
    t_pool_cut_resets_quic();
    t_pool_cut_keeps_udp();
    t_pool_hand_uncut_keeps_all();
    t_pool_dead_resets_udp();
    t_pool_cut_pending_connect_resets();
    t_pool_fb_second_fails();
    t_pool_fb_second_fails_net();
    t_pool_fb_swap_between();
    t_pool_fb_swap_in_move();
    t_pool_fb_dead_between();
    t_pool_fb_gen_between();
    t_pool_fb_taken_between();
    t_an_order_slot_dead_across_a_net_change_is_due_at_once();
    t_a_held_failback_candidate_taken_by_its_slots_refill_costs_no_probe();
    t_a_held_failback_candidate_of_a_refilled_slot_costs_no_probe();
    t_order_health_gate_blocks_failback_while_a_slot_doubts();
    t_a_failback_get_on_a_taken_candidate_stops_before_the_url();
    t_a_failback_candidate_taken_during_its_get_is_dropped();
    t_a_failback_candidate_dropped_from_the_selection_is_not_probed();
    t_a_failback_candidate_dropped_from_the_list_during_its_probe_is_not_held();
    t_order_mode_probe_timeouts_are_mains();
    t_order_kick_before_a_net_woken_dead_slot();
    t_pool_fb_worst_moves();
    t_pool_fb_move_v6();
    t_pool_fb_strike_window();
    t_pool_fb_strike_second();
    t_pool_fb_strike_clear();
    t_pool_fb_strike_refill();
    t_pool_fb_clear_refill();
    t_pool_fb_wake();
    t_pool_fb_wake_barred();
    t_pool_hand_waits_until_ranked_first();
    t_pool_hand_moves_at_once();
    t_pool_hand_dead_node_moves_nothing();
    t_pool_hand_active_node_is_left();
    t_pool_hand_passes_the_bar();
    t_pool_hand_hold_clears_strikes();
    t_pool_hand_takes_the_worst_slot();
    t_pool_hand_fills_a_dead_slot();
    t_pool_hand_newer_choice_wins();
    t_pool_hand_survives_a_held_candidate();
    t_pool_hand_rechecks_a_failed_url();
    t_pool_hand_lost_name_is_a_dns_check();
    t_pool_hand_cuts_an_outage_search();
    t_pool_hand_v6_from_its_probe();
    t_pool_hand_off_in_latency_mode();
    t_pool_dead_slot_refuses();
    t_pool_up_write();
    t_connq_full_cause();
    t_pool_spares();
    t_pool_kick_once();
    t_pool_unproven();
    t_pool_streak_after_check();
    t_pool_unproven_alone();
    t_pool_retry_cap();
    t_pool_log();
    t_pool_swap();
    t_pool_swap_grow();
    t_pool_swap_races();
    t_pool_swap_events();
    t_pool_threads();
    t_pin_dials_the_named_node();
    t_pin_survives_a_dead_slot();
    t_pin_never_takes_a_spare();
    t_pool_svc_separate_due();
    t_pool_svc_none_no_code();
    t_pool_svc_one_get_per_pass();
    t_pool_svc_single_fail_no_move();
    t_pool_svc_candidate_twice();
    t_pool_svc_due_now_after_start_and_take();
    t_pool_svc_unfit_higher_probed_once_per_interval();
    t_pool_svc_unfit_moves_to_fit();
    t_pool_svc_none_fit_no_move();
    t_pool_svc_candidate_blip_retried();
    t_pool_svc_retry_one_per_interval();
    t_pool_svc_same_set_keeps_hold();
    t_pool_svc_take_recomputes_cut();
    t_pool_svc_prefers_more_passes();
    t_pool_svc_failback_not_to_worse_tier();
    t_pool_svc_unfit_move_no_strike();
    t_pool_svc_pick_skips_unfit_slot();
    t_pool_svc_ok_strict_mixed_slots();
    t_pool_svc_set_shrinks();
    t_pool_svc_event_on_change_only();
    t_pool_svc_changed_signals();
    t_idle_default_is_the_larger_of_1800_and_interval();
    t_pool_svc_wakes_at_due();
    t_pool_svc_fit_candidate_no_false();
    t_pool_svc_no_fit_candidate_false();
    t_pool_svc_false_bound();
    t_pool_svc_shorter_interval_applies();
    t_pool_svc_candidate_fail_logged();
    pool_v6_part();
    pool_lat_part();
}

static struct conn *side_conn(uint16_t sport, int udp, int sock) {
    struct conn *c = conn_new(&g_tun);
    memset(c, 0, sizeof(*c));
    c->used = 1;
    c->fd = -1;
    c->cfd = -1;
    c->key = cli_key();
    c->key.sport = sport;
    c->key.proto = udp ? 17 : 6;
    c->is_udp = (uint8_t)udp;
    c->sock = (uint8_t)sock;
    c->our_seq = 5000;
    c->client_ack = 4000;
    c->client_seq = 6000;
    conn_link(c);
    return c;
}

static int stop_rsts(uint16_t dport, uint32_t *seq, uint32_t *ack, int cap, int *wrong) {
    unsigned char p[70000];
    int n = 0;
    *wrong = 0;
    for (;;) {
        ssize_t r = recv(g_dev_peer, p, sizeof(p), MSG_DONTWAIT);
        if (r <= 0) break;
        struct flow_key k;
        size_t off;
        if (ip_parse(p, (size_t)r, &k, &off) != 0) continue;
        if (k.src.v4 != SRV_IP || k.dst.v4 != CLI_IP || k.sport != SRV_PORT || k.dport != dport ||
            k.tcp_flags != (TCP_RST | TCP_ACK)) {
            (*wrong)++;
            continue;
        }
        if (n < cap) {
            seq[n] = k.seq;
            ack[n] = k.ack;
        }
        n++;
    }
    return n;
}

/* Catches: an orderly stop leaving open TUN connections hanging, an RST the client refuses (tuple or numbers), or one sent for a socket or UDP connection. */
static void t_stop_resets(void) {
    struct conn *c = open_conn(65535);
    if (!c) {
        check(0, "fixture: an open TUN connection with data in flight");
        return;
    }
    uint32_t a = c->client_ack, o = c->our_seq, q = c->client_seq;
    side_conn(40001, 0, 1);
    side_conn(40002, 1, 0);
    dev_drain(NULL);
    stop_reset(&g_tun, 0);
    uint32_t seq[4], ack[4];
    int wrong;
    int n = stop_rsts(CLI_PORT, seq, ack, 4, &wrong);
    check(a != o && n == 2 && wrong == 0 && seq[0] == a && seq[1] == o && ack[0] == q && ack[1] == q,
          "stop: RST|ACK to the TUN client at client_ack then our_seq, nothing for a socket or UDP");
    while (g_live_n) conn_drop(&g_conns[g_live[0]]);
    int before = __atomic_load_n(&g_stop_loops, __ATOMIC_ACQUIRE), mid = -1;
    struct loop L;
    if (loop_open(&L, &g_tun, 0) == 0) {
        mid = __atomic_load_n(&g_stop_loops, __ATOMIC_ACQUIRE);
        loop_close(&L);
    }
    check(mid == before + 1 && __atomic_load_n(&g_stop_loops, __ATOMIC_ACQUIRE) == before,
          "stop: an open loop is counted, a closed one no longer is");
}

static int g_stop_ms = -1;
static struct loop g_L_due;
static void *stop_thread(void *arg) {
    (void)arg;
    uint64_t t0 = now_ns();
    stack_stop(2000);
    __atomic_store_n(&g_stop_ms, (int)((now_ns() - t0) / 1000000ull), __ATOMIC_RELEASE);
    return NULL;
}

/* Catches: a stop that never wakes an idle loop, so it waits out its deadline and the RSTs never leave. */
static void t_stop_wakes_the_loop(void) {
    struct loop L;
    if (loop_open(&L, &g_tun, 0) != 0) {
        check(0, "fixture: a loop");
        return;
    }
    struct conn *c = open_conn(65535);
    if (!c) {
        check(0, "fixture: an open TUN connection with data in flight");
        loop_close(&L);
        return;
    }
    uint32_t a = c->client_ack, o = c->our_seq;
    dev_drain(NULL);
    pthread_t t;
    if (pthread_create(&t, NULL, stop_thread, NULL) != 0) {
        check(0, "fixture: a thread");
        loop_close(&L);
        return;
    }
    for (int i = 0; i < 50 && __atomic_load_n(&g_stop_ms, __ATOMIC_ACQUIRE) < 0; i++) loop_turn(&L, 100);
    pthread_join(t, NULL);
    uint64_t v;
    ssize_t rd = read(g_stop_efd, &v, sizeof v);
    (void)rd;
    uint32_t seq[4], ack[4];
    int wrong;
    int n = stop_rsts(CLI_PORT, seq, ack, 4, &wrong);
    check(g_stop_ms >= 0 && g_stop_ms < 1000 && n == 2 && seq[0] == a && seq[1] == o,
          "stop: the loop is woken, resets its TUN connection, and the stop returns at once");
    while (g_live_n) conn_drop(&g_conns[g_live[0]]);
    loop_close(&L);
}

static struct conn *due_open(struct loop *L) {
    if (loop_open(L, &g_tun, 0) != 0) return NULL;
    __atomic_store_n(&g_own_fd, 1, __ATOMIC_RELEASE);
    struct conn *c = open_conn(65535);
    __atomic_store_n(&g_own_fd, 0, __ATOMIC_RELEASE);
    if (!c) {
        loop_close(L);
        return NULL;
    }
    cli_send(1001, 1002, TCP_ACK, 65535, NULL, 0);
    flush_acks(&g_tun);
    loop_turn(L, 0);
    dev_drain(NULL);
    g_due_at = g_due_sent = 0;
    g_due_n = 0;
    g_due_rc = 0;
    return c;
}

static void due_close(struct loop *L) {
    __atomic_store_n(&g_own_fd, 1, __ATOMIC_RELEASE);
    while (g_live_n) conn_drop(&g_conns[g_live[0]]);
    __atomic_store_n(&g_own_fd, 0, __ATOMIC_RELEASE);
    loop_close(L);
    dev_drain(NULL);
    g_due_at = g_due_sent = 0;
    g_due_arm = g_due_on_read = g_due_rc = g_due_block = 0;
    g_due_n = 0;
}

static int due_calls(void) {
    int k = 0;
    for (int i = 0; i < g_due_n; i++) k += g_due_calls[i] <= g_due_sent;
    return k;
}

static void due_run(uint64_t t0, int ms) {
    while (!g_due_sent && due_mono() < t0 + (uint64_t)ms && g_live_n) loop_turn(&g_L_due, 1000);
}

/* catches: the loop sleeping its full max_ms past a mask delay, or polling due on every connection */
static void t_due_wakes_loop(void) {
    struct conn *c = due_open(&g_L_due);
    if (!c) {
        check(0, "due: fixture connection");
        return;
    }
    unsigned char d[100];
    memset(d, 'u', sizeof d);
    g_due_arm = 1;
    uint64_t t0 = due_mono();
    cli_send(1001, 1002, TCP_ACK | TCP_PSH, 65535, d, sizeof d);
    flush_acks(&g_tun);
    dev_drain(NULL);
    check(g_due_at != 0 && c->fm_wait, "due: a send that leaves a piece behind a gap flags the connection");
    due_run(t0, 300);
    check(g_due_sent && g_due_sent < t0 + 300, "due: the loop asks due again within 300 ms");
    check(g_due_sent >= g_due_target, "due: and never before the piece is due");
    check(due_calls() <= 8, "due: no polling on every turn meanwhile");
    check(!c->fm_wait, "due: the flag clears once nothing waits");
    int n = g_due_n;
    loop_turn(&g_L_due, 30);
    loop_turn(&g_L_due, 30);
    check(g_due_n == n, "due: not asked again once cleared");
    due_close(&g_L_due);
}

/* catches: the delay flag set only after sends, so a read-path write behind a gap never leaves */
static void t_due_after_read(void) {
    struct conn *c = due_open(&g_L_due);
    if (!c) {
        check(0, "due read: fixture connection");
        return;
    }
    g_recv_n = 0;
    g_due_on_read = 1;
    uint64_t one = 1;
    uint64_t t0 = due_mono();
    ssize_t w = write(c->fd, &one, sizeof one);
    check(w == (ssize_t)sizeof one, "due read: the node's socket made readable");
    due_run(t0, 300);
    check(!g_due_on_read, "due read: the read ran");
    check(g_due_sent && g_due_sent < t0 + 300 && g_due_sent >= g_due_target,
          "due read: the pong leaves within 300 ms, not before its due time");
    check(due_calls() <= 8, "due read: no polling on every turn meanwhile");
    memset(g_recv_buf, 'd', 10);
    g_recv_n = 10;
    g_due_sent = 0;
    g_due_n = 0;
    g_due_on_read = 1;
    t0 = due_mono();
    w = write(c->fd, &one, sizeof one);
    due_run(t0, 300);
    check(g_due_sent && g_due_sent < t0 + 300 && g_due_sent >= g_due_target,
          "due read: also after a read that carried data");
    check(due_calls() <= 8, "due read: and no polling then either");
    due_close(&g_L_due);
}

/* catches: a link blocked on a full socket polled with a zero wait, or never woken when it drains */
static void t_due_writable(void) {
    struct conn *c = due_open(&g_L_due);
    int sp[2];
    if (!c || socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sp) != 0) {
        check(0, "due writable: fixture connection");
        if (c) due_close(&g_L_due);
        return;
    }
    unsigned char fill[4096];
    memset(fill, 'f', sizeof fill);
    while (send(sp[0], fill, sizeof fill, MSG_DONTWAIT) > 0) {}
    struct vl_sess *vs = SESS(c);
    close(c->fd);
    c->fd = vs->t.link.fd = sp[0];
    c->armed = 0;
    unsigned char d[100];
    memset(d, 'u', sizeof d);
    g_due_block = 1;
    cli_send(1001, 1002, TCP_ACK | TCP_PSH, 65535, d, sizeof d);
    flush_acks(&g_tun);
    dev_drain(NULL);
    check(c->fm_wait == 2, "due writable: a link held by a full socket waits for writability");
    uint64_t t1 = due_mono();
    loop_turn(&g_L_due, 200);
    check(due_mono() - t1 >= 150, "due writable: the loop sleeps while the socket is full");
    check(!g_due_sent && (c->armed & ARM_OUT), "due writable: not kicked while full, writability watched");
    g_asked_s = g_now_s + 1000;
    loop_turn(&g_L_due, 0);
    int asked = g_due_n;
    for (int i = 0; i < 10; i++) {
        g_asked_s = now_ns() / 1000000000ull;
        cli_send(1001 + sizeof d, 1002, TCP_ACK | TCP_PSH, 65535, d, sizeof d);
        loop_turn(&g_L_due, 0);
    }
    check(g_due_n <= asked + 1, "due writable: other traffic does not make it ask");
    asked = g_due_n;
    g_asked_s = 0;
    loop_turn(&g_L_due, 0);
    check(g_due_n == asked + 1, "due writable: a new second does");
    unsigned char b[65536];
    while (recv(sp[1], b, sizeof b, MSG_DONTWAIT) > 0) {}
    uint64_t drained = due_mono();
    struct epoll_event ev[8];
    int n = epoll_wait(g_L_due.ep, ev, 8, 0), out = 0;
    for (int i = 0; i < n; i++)
        if (ev[i].data.u32 == (uint32_t)(c - g_conns) && (ev[i].events & EPOLLOUT)) out = 1;
    check(out, "due writable: the drained socket wakes the loop");
    g_asked_s = (time_t)(now_ns() / 1000000000ull);
    c->last = g_asked_s - IDLE_EVICT_S - 5;
    loop_turn(&g_L_due, 0);
    check(g_live_n == 1, "due writable: a link that drains slowly is not idle");
    while (!g_due_sent && due_mono() < drained + 3000 && g_live_n) {
        g_asked_s = now_ns() / 1000000000ull;
        loop_turn(&g_L_due, 100);
    }
    check(g_due_sent && g_due_sent >= drained, "due writable: kicked once the socket drains, not before");
    due_close(&g_L_due);
    close(sp[1]);
}

/* catches: a failed delayed write ignored */
static void t_due_fatal(void) {
    struct conn *c = due_open(&g_L_due);
    if (!c) {
        check(0, "due fatal: fixture connection");
        return;
    }
    unsigned char d[100];
    memset(d, 'u', sizeof d);
    g_due_arm = 1;
    g_due_rc = TR_EIO;
    uint64_t t0 = due_mono();
    cli_send(1001, 1002, TCP_ACK | TCP_PSH, 65535, d, sizeof d);
    flush_acks(&g_tun);
    dev_drain(NULL);
    while (g_live_n && due_mono() < t0 + 300) loop_turn(&g_L_due, 1000);
    struct flow_key k = cli_key();
    uint32_t seq[4], ack[4];
    int wrong;
    int r = stop_rsts(CLI_PORT, seq, ack, 4, &wrong);
    check(!conn_find(&k) && r >= 1, "due fatal: the flow ends with RST to the client");
    due_close(&g_L_due);
}

/* catches: the deadline checked only when the loop wakes, or a busy loop */
static void t_server_first_wakes_loop(void) {
    snprintf(g_node.flow, sizeof(g_node.flow), "xtls-rprx-vision");
    g_now_ns = now_ns();
    struct conn *c = due_open(&g_L_due);
    if (!c || c->sent_any || c->rtx.len || !c->estab_ns) {
        check(0, "server first loop: fixture silent connection");
        if (c) due_close(&g_L_due);
        g_node.flow[0] = 0;
        return;
    }
    uint64_t est = c->estab_ns;
    int calls = g_send_calls, turns = 0;
    while (g_send_calls == calls && now_ns() < est + 2000 * 1000000ull && g_live_n) {
        loop_turn(&g_L_due, 1000);
        turns++;
    }
    uint64_t at = now_ns();
    check(g_send_calls == calls + 1 && g_send_last_n == 44, "server first loop: the header alone leaves");
    check(at >= est + 500 * 1000000ull && at < est + 900 * 1000000ull,
          "server first loop: at 500 ms, not at the loop's next wake");
    check(turns <= 4, "server first loop: without spinning");
    due_close(&g_L_due);
    g_node.flow[0] = 0;
}

/* catches: a flow already due when the loop computes its sleep, left to the loop's next wake */
static void t_server_first_due_at_sleep(void) {
    snprintf(g_node.flow, sizeof(g_node.flow), "xtls-rprx-vision");
    g_now_ns = now_ns();
    struct conn *c = due_open(&g_L_due);
    if (!c || c->sent_any || c->rtx.len || !c->estab_ns) {
        check(0, "server first due: fixture silent connection");
        if (c) due_close(&g_L_due);
        g_node.flow[0] = 0;
        return;
    }
    c->estab_ns = now_ns() - 600 * 1000000ull;
    int calls = g_send_calls;
    uint64_t t = now_ns();
    loop_turn(&g_L_due, 1000);
    uint64_t took = now_ns() - t;
    check(g_send_calls == calls + 1 && g_send_last_n == 44 && took < 300 * 1000000ull,
          "server first due: a flow past its deadline sends on a turn that does not sleep");
    due_close(&g_L_due);
    g_node.flow[0] = 0;
}

/* catches: a refused deadline send that keeps the wait at 0 and spins the loop */
static void t_server_first_again_no_spin(void) {
    snprintf(g_node.flow, sizeof(g_node.flow), "xtls-rprx-vision");
    g_now_ns = now_ns();
    struct conn *c = due_open(&g_L_due);
    if (!c || c->sent_any || c->rtx.len || !c->estab_ns) {
        check(0, "server first again: fixture silent connection");
        if (c) due_close(&g_L_due);
        g_node.flow[0] = 0;
        return;
    }
    g_send_hold = 1;
    uint64_t est = c->estab_ns;
    int calls = g_send_calls;
    while (g_send_calls == calls && now_ns() < est + 2000 * 1000000ull && g_live_n) loop_turn(&g_L_due, 1000);
    check(g_send_calls > calls && !c->sent_any && c->fw_again,
          "server first again: the refused header send backs off");
    int slow = 1, flagged = 1;
    for (int i = 0; i < 5; i++) {
        uint64_t t = now_ns();
        loop_turn(&g_L_due, 200);
        if (now_ns() - t < 150 * 1000000ull) slow = 0;
        if (!c->fw_again) flagged = 0;
    }
    check(slow && flagged, "server first again: the loop sleeps while the window stays closed");
    g_send_hold = 0;
    calls = g_send_calls;
    loop_turn(&g_L_due, 200);
    int sent = g_send_calls == calls + 1 && g_send_last_n == 44 && c->sent_any && !c->fw_again;
    loop_turn(&g_L_due, 50);
    check(sent && g_send_calls == calls + 1, "server first again: the header leaves once on the next turn");
    due_close(&g_L_due);
    g_node.flow[0] = 0;
}

/* catches: room ignoring the queue, so a delayed flow buffers without limit */
static void t_room_held(void) {
    struct conn *c = open_conn(65535);
    if (!c) {
        check(0, "room held: fixture connection");
        return;
    }
    unsigned char d[100];
    memset(d, 'u', sizeof d);
    g_mask_room = 65536 - 60000;
    cli_send(1001, 2, TCP_ACK | TCP_PSH, 65535, d, sizeof d);
    flush_acks(&g_tun);
    struct flow_key last;
    memset(&last, 0, sizeof last);
    dev_drain(&last);
    check(last.ack == 1101 && last.window <= 5536, "room held: 60000 queued, the window is at most 5536");
    g_mask_room = -1;
    conn_drop(c);
    dev_drain(NULL);
}

/* ---- stack --------------------------------------------------------------------------------- */

/* Catches counting moved into upstream_send or the dialer's emit path, so TUN bytes count as redirected and the card counts them twice. */
static void t_bytes_tun(void) {
    uint64_t rx0 = g_kb.rx, tx0 = g_kb.tx;
    struct conn *c = pm_open(50021, 0x0a0a0a0cu);
    if (!c) { check(0, "fixture: TUN connection did not open"); return; }
    const unsigned char d[] = "GET / HTTP/1.1\r\n";
    pm_send(50021, 0x0a0a0a0cu, 1001, c->our_seq, TCP_ACK | TCP_PSH, d, sizeof d - 1);
    int s = pm_srv_of(c);
    if (send(s, "abcdef", 6, 0) != 6) check(0, "fixture: server send failed");
    struct timespec ts = { 0, 30000000 };
    nanosleep(&ts, NULL);
    drain_conn(c, &g_tun);
    pm_drain(NULL, NULL);
    check(g_kb.rx == rx0 && g_kb.tx == tx0, "TUN traffic does not move the redirected byte counters");
}

static void t_stack_abort(void) {
    fake_new();
    unsigned fl;
    uint32_t sq;

    /* Data for a connection that does not exist. */
    const unsigned char d[] = "GET / HTTP/1.1\r\n";
    pm_send(50001, 0x0a0a0a0au, 5000, 777, TCP_ACK | TCP_PSH, d, sizeof d - 1);
    int n = pm_drain(&fl, &sq);
    check(n == 1 && (fl & TCP_RST) && sq == 777,
          "data without a connection (client restarted): RST with seq = its ack");
    pm_send(50001, 0x0a0a0a0au, 5000, 778, TCP_ACK, NULL, 0);
    n = pm_drain(&fl, &sq);
    check(n == 1 && (fl & TCP_RST) && sq == 778,
          "ACK without a connection (challenge ACK to our RST): RST with seq = its ack");
    /* With ACK, as clients usually send it: a bare RST would be left unanswered for lacking one. */
    pm_send(50001, 0x0a0a0a0au, 5000, 779, TCP_RST | TCP_ACK, NULL, 0);
    check(pm_drain(NULL, NULL) == 0, "RST without a connection: no answer");

    /* Silence threshold on the link socket. */
    struct conn *c = pm_open(50002, 0x0a0a0a0bu);
    check(c != NULL, "fixture: connection opened");
    if (!c) return;
    unsigned uto = 0;
    int ka = 0, idle = 0;
    socklen_t l = sizeof uto;
    getsockopt(c->fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &uto, &l);
    l = sizeof ka;
    getsockopt(c->fd, SOL_SOCKET, SO_KEEPALIVE, &ka, &l);
    l = sizeof idle;
    getsockopt(c->fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, &l);
    check(uto == 20000 && ka == 1 && idle == 20,
          "silence 20 s: link socket has TCP_USER_TIMEOUT 20000 ms, keepalive idle 20 s");

    /* The node resets the link in the middle of a response. */
    g_lost = 0;
    int s = pm_srv_of(c);
    if (send(s, "abc", 3, 0) != 3) check(0, "fixture: server send failed");
    struct timespec ts = { 0, 30000000 };
    nanosleep(&ts, NULL);
    drain_conn(c, &g_tun);
    pm_drain(NULL, NULL);
    pm_send(50002, 0x0a0a0a0bu, 1001, c->our_seq, TCP_ACK, NULL, 0);
    pm_srv_rst(s);
    drain_conn(c, &g_tun);
    check(c->srv_closed && c->aborted, "RST from the node: link aborted, not closed");
    check(g_lost == 1, "link cut: dialer told lost");
    pm_sweep();
    n = pm_drain(&fl, NULL);
    struct flow_key k = pm_key(50002, 0x0a0a0a0bu);
    check(n == 1 && (fl & TCP_RST) && !(fl & TCP_FIN) && !conn_find(&k),
          "cut link: client gets RST, not FIN (a truncated response must not look whole)");

    /* A cut while the client has not acknowledged all it got: the seq it expects is unknown, so RST
     * with both. */
    c = pm_open(50005, 0x0a0a0a0bu);
    if (!c) { check(0, "fixture: connection for the two-RST case did not open"); return; }
    s = pm_srv_of(c);
    if (send(s, "abcdef", 6, 0) != 6) check(0, "fixture: server send failed");
    nanosleep(&ts, NULL);
    drain_conn(c, &g_tun);
    pm_drain(NULL, NULL);
    uint32_t ca = c->client_ack, os = c->our_seq;
    pm_srv_rst(s);
    drain_conn(c, &g_tun);
    pm_sweep();
    {
        unsigned char p[2048];
        uint32_t seqs[4];
        int m = 0;
        ssize_t r;
        while (m < 4 && (r = recv(g_dev_peer, p, sizeof p, MSG_DONTWAIT)) > 0) {
            struct flow_key kk;
            size_t off;
            if (ip_parse(p, (size_t)r, &kk, &off) == 0 && (kk.tcp_flags & TCP_RST)) seqs[m++] = kk.seq;
        }
        check(os == ca + 6 && m == 2 && seqs[0] == ca && seqs[1] == os,
              "cut with unacked data: RST at both the acked and the sent seq (RFC 5961)");
    }

    /* The node closes the link cleanly. */
    c = pm_open(50003, 0x0a0a0a0bu);
    if (!c) { check(0, "fixture: second connection did not open"); return; }
    s = pm_srv_of(c);
    shutdown(s, SHUT_WR);
    nanosleep(&ts, NULL);
    drain_conn(c, &g_tun);
    check(c->srv_closed && !c->aborted, "FIN from the node: closed, not aborted");
    pm_sweep();
    uint32_t fin_seq = 0;
    n = pm_drain(&fl, &fin_seq);
    check(n == 1 && (fl & TCP_FIN) && !(fl & TCP_RST), "link closed by the node: client gets FIN");
    close(s);

    /* After FIN the slot is free, but the ACK of our FIN and the client's FIN are not strangers'
     * segments (fin_recent_take): the first is taken silently, the second gets an ACK, not RST. */
    pm_send(50003, 0x0a0a0a0bu, 1001, fin_seq + 1, TCP_ACK, NULL, 0);
    check(pm_drain(NULL, NULL) == 0, "ACK of our FIN after the close: no RST");
    /* Data after our FIN cannot be delivered: RST, as the closed server would answer. Taken
     * silently, an uploading client blocked until its own timeout (sigpipe.sh). */
    pm_send(50003, 0x0a0a0a0bu, 1001, fin_seq + 1, TCP_ACK | TCP_PSH, (const unsigned char *)"more", 4);
    n = pm_drain(&fl, NULL);
    check(n == 1 && (fl & TCP_RST), "data after our FIN: RST, not silence");
    pm_send(50003, 0x0a0a0a0bu, 1001, fin_seq + 1, TCP_FIN | TCP_ACK, NULL, 0);
    {
        unsigned char p[2048];
        ssize_t r = recv(g_dev_peer, p, sizeof p, MSG_DONTWAIT);
        struct flow_key kk;
        size_t off;
        int got = r > 0 && ip_parse(p, (size_t)r, &kk, &off) == 0;
        check(got && kk.tcp_flags == TCP_ACK && kk.ack == 1002 && kk.seq == fin_seq + 1 &&
              pm_drain(NULL, NULL) == 0,
              "client's FIN after ours: ACK of its seq + 1, not RST");
    }
    pm_send(50003, 0x0a0a0a0bu, 1002, fin_seq + 1, TCP_ACK, NULL, 0);
    n = pm_drain(&fl, NULL);
    check(n == 1 && (fl & TCP_RST), "both halves closed: RST again, as to a stranger");

    /* A send to the node fails. */
    c = pm_open(50004, 0x0a0a0a0bu);
    if (!c) { check(0, "fixture: third connection did not open"); return; }
    pm_srv_rst(pm_srv_of(c));
    pm_send(50004, 0x0a0a0a0bu, 1001, 2, TCP_ACK | TCP_PSH, d, sizeof d - 1);
    n = pm_drain(&fl, NULL);
    k = pm_key(50004, 0x0a0a0a0bu);
    check((fl & TCP_RST) && !conn_find(&k), "failed send to node: client gets RST, not silence");
}

static void t_stack_clean_close_then_rst(void) {
    fake_new();
    struct flow_key k = pm_key(50021, 0x0a0a0a0bu);
    struct conn *c = pm_open(50021, 0x0a0a0a0bu);
    if (!c) { check(0, "clean close then RST: fixture connection did not open"); return; }
    g_lost = 0;
    int s = pm_srv_of(c);
    if (send(s, "abc", 3, 0) != 3) check(0, "clean close then RST: fixture server send failed");
    shutdown(s, SHUT_WR);
    pm_srv_rst(s);
    g_f_eclosed = 1;
    drain_conn(c, &g_tun);
    g_f_eclosed = 0;
    check(c->srv_closed && !c->aborted && g_lost == 0,
          "clean close then RST: a stream the transport ended cleanly is closed, not cut");
    pm_drain(NULL, NULL);
    pm_send(50021, 0x0a0a0a0bu, 1001, c->our_seq, TCP_ACK, NULL, 0);
    pm_sweep();
    unsigned fl;
    pm_drain(&fl, NULL);
    check((fl & TCP_FIN) && !(fl & TCP_RST), "clean close then RST: the client gets FIN after the whole reply");
    if ((c = conn_find(&k))) conn_drop(c);
    dev_drain(NULL);
}

/* A fake dialer with a bounded queue (DC_ACK_PACED): the link is a SOCK_SEQPACKET pair, and its
 * other end g_hpeer is the "multiplexer", which the test drains by hand. The queue is small (16 KiB
 * send buffer, writable while at most a quarter full) so a few packets fill it. The test checks
 * what shows from outside: the ACK to the client is held while the queue is above the low mark
 * and goes out once it drains. Waiting for writability in epoll (ARM_OUT) is worker_loop's job
 * and is not covered here. */
struct hsess { int fd; };
static int g_hpeer = -1;

static const char *h_peer(const void *ctx) { (void)ctx; return "queue"; }
static void h_describe(const void *ctx, char *out, size_t n) { (void)ctx; snprintf(out, n, "queue"); }
static const char *h_strerror(int rc) { (void)rc; return "fake"; }
static int h_connect(const void *ctx, void *sess, int t) {
    (void)ctx; (void)t;
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK, 0, sv) != 0) return -1;
    int sz = 16 * 1024;
    setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &sz, sizeof sz);
    g_hpeer = sv[1];
    ((struct hsess *)sess)->fd = sv[0];
    return 0;
}
static void h_take(void *dst, void *src) { (void)dst; (void)src; }
static void h_close(void *sess) {
    struct hsess *s = sess;
    if (s->fd >= 0) close(s->fd);
    s->fd = -1;
}
static void h_clear(void *sess) { ((struct hsess *)sess)->fd = -1; }
static int h_fd(const void *sess) { return ((const struct hsess *)sess)->fd; }
static int h_has_data(const void *sess) { (void)sess; return 0; }
static int h_flow_open(const void *ctx, void *sess, const struct flow_key *k, int udp, int quic) {
    (void)quic;
    (void)ctx; (void)sess; (void)k; (void)udp;
    return 0;
}
static int h_send(const void *ctx, void *sess, const struct flow_key *k, int udp,
                  const unsigned char *d, size_t n) {
    (void)ctx; (void)k; (void)udp;
    ssize_t w = send(((struct hsess *)sess)->fd, d, n, MSG_DONTWAIT | MSG_NOSIGNAL);
    if (w == (ssize_t)n) return SEND_OK;
    return w < 0 && errno == EAGAIN ? SEND_AGAIN : SEND_FATAL;
}
static int h_read(void *sess, unsigned char *buf, size_t cap, const unsigned char **data, size_t *got) {
    ssize_t r = recv(((struct hsess *)sess)->fd, buf, cap, MSG_DONTWAIT);
    *data = buf;
    *got = r > 0 ? (size_t)r : 0;
    return 0;
}
static int h_deliver(const void *ctx, void *sess, int udp, const unsigned char *d, size_t n,
                     dialer_emit_fn emit, void *arg) {
    (void)ctx; (void)sess; (void)udp;
    return emit(arg, d, n);
}

static const struct dialer_ops h_ops = {
    .name = "queue", .caps = DC_ACK_PACED, .rcv_wnd_max = 100000, .sess_size = sizeof(struct hsess),
    .peer = h_peer, .describe = h_describe, .strerror = h_strerror, .connect = h_connect,
    .take = h_take, .close = h_close, .clear = h_clear, .fd = h_fd, .has_data = h_has_data,
    .flow_open = h_flow_open, .send = h_send, .dgram_frame = f_dgram_frame, .read = h_read,
    .deliver = h_deliver,
};

struct csess { int fd; };
static int g_cd_rc;
static int g_cd_spare;
static int g_cd_busy;

static int cd_connect(const void *ctx, void *sess, int t) {
    (void)ctx; (void)t;
    __atomic_add_fetch(&g_cd_busy, 1, __ATOMIC_SEQ_CST);
    for (int i = 0; i < SPARE_MAX; i++)
        if (g_spares[i].sess == sess) __atomic_add_fetch(&g_cd_spare, 1, __ATOMIC_SEQ_CST);
    int rc = g_cd_rc;
    ((struct csess *)sess)->fd = rc == 0 ? 99 : -1;
    __atomic_sub_fetch(&g_cd_busy, 1, __ATOMIC_SEQ_CST);
    return rc;
}
static void cd_take(void *dst, void *src) { (void)dst; (void)src; }
static void cd_close(void *sess) { ((struct csess *)sess)->fd = -1; }
static void cd_clear(void *sess) { ((struct csess *)sess)->fd = -1; }
static int cd_fd(const void *sess) { (void)sess; return -1; }
static int cd_has_data(const void *sess) { (void)sess; return 0; }
static const struct dialer_ops cd_ops = {
    .name = "count", .caps = DC_PRECONNECT, .rcv_wnd_max = 100000, .sess_size = sizeof(struct csess),
    .peer = h_peer, .describe = h_describe, .strerror = h_strerror, .connect = cd_connect,
    .take = cd_take, .close = cd_close, .clear = cd_clear, .fd = cd_fd, .has_data = cd_has_data,
    .flow_open = h_flow_open, .send = h_send, .dgram_frame = f_dgram_frame, .read = h_read,
    .deliver = h_deliver,
};

static void cd_settle(void) {
    for (int i = 0; i < 400; i++) {
        pthread_mutex_lock(&g_cq.mu);
        int n = (int)g_cq.n;
        pthread_mutex_unlock(&g_cq.mu);
        if (!n && !__atomic_load_n(&g_cd_busy, __ATOMIC_SEQ_CST)) {
            usleep(20000);
            pthread_mutex_lock(&g_spare_mu);
            pthread_mutex_unlock(&g_spare_mu);
            return;
        }
        usleep(5000);
    }
}

static void cd_at(uint64_t t_ms) { g_spare_clock_ns = t_ms * 1000000ull + 1000000000000ull; }

static void cd_syn(uint64_t t_ms) {
    cd_at(t_ms);
    static struct csess out;
    spare_sweep();
    if (spare_checkout(&out) == 0) cd_close(&out);
    spare_refill();
    cd_settle();
}

static void cd_reset(int rc) {
    cd_settle();
    for (int i = 0; i < SPARE_MAX; i++) g_spares[i].state = SPARE_EMPTY;
    g_spare_fail_ns = 0;
    g_spare_fail_n = 0;
    g_spare_syn_ns = 0;
    g_cd_rc = rc;
    g_cd_spare = 0;
}

static void t_spare_churn(void) {
    static struct dialer cd = { .ops = &cd_ops, .ctx = NULL };
    const struct dialer *save_dl = g_dl;
    int save_want = g_spare_want;
    g_spare_want = 4;
    stack_setup(&cd);

    cd_reset(0);
    for (int k = 0; k < 6; k++) cd_syn((uint64_t)k * 10000);
    check(g_cd_spare == 0, "spares: lone connections 10 s apart open no spare");

    g_cd_spare = 0;
    for (int k = 0; k < 5; k++) cd_syn(100000 + (uint64_t)k * 100);
    check(g_cd_spare == 7, "spares: a flow of connections fills the pool (4) and tops it up (1 per taken)");

    g_cd_spare = 0;
    cd_at(400000);
    spare_sweep();
    cd_settle();
    check(g_cd_spare == 0, "spares: no connections, no attempt to the node");

    cd_reset(-1);
    for (int k = 0; k < 120; k++) cd_syn(1000000 + (uint64_t)k * 1000);
    check(g_cd_spare == 12,
          "spares: a refusing node and a connection a second for 120 s cost 12 spare attempts (pause 40 s, then 60 s)");

    g_cd_rc = 0;
    g_cd_spare = 0;
    for (int k = 0; k < 4; k++) cd_syn(2000000 + (uint64_t)k * 100);
    check(g_cd_spare == 6, "spares: the node answers again, the pool fills");

    g_cd_rc = -1;
    for (int i = 0; i < SPARE_MAX; i++) g_spares[i].state = SPARE_EMPTY;
    g_cd_spare = 0;
    cd_syn(3000000);
    cd_syn(3000100);
    cd_syn(3045000);
    cd_syn(3045100);
    check(g_cd_spare == 8, "spares: a success clears the failures, so the next pause is 40 s again, not 60 s");

    cd_reset(-1);
    static struct conn live;
    static struct csess live_sess;
    memset(&live, 0, sizeof live);
    struct connjob j = { .c = &live, .sess = &live_sess, .sp = NULL, .efd = -1 };
    cd_at(4000000);
    check(connq_push(&j) == 0, "spares: a live connect is queued");
    cd_settle();
    cd_syn(4001000);
    cd_syn(4001100);
    check(g_cd_spare == 0, "spares: a failed live connect pauses the refill too");
    cd_syn(4006000);
    cd_syn(4006100);
    check(g_cd_spare == 4, "spares: 5 s after one failure the refill runs again");

    cd_reset(-1);
    cd_at(5000000);
    for (int i = 0; i < 5; i++) {
        connq_push(&j);
        cd_settle();
    }
    cd_syn(5061000);
    cd_syn(5061100);
    check(g_cd_spare == 4, "spares: five failures in a row pause the refill for 60 s, not longer");

    cd_reset(-1);
    cd_at(6000000);
    connq_push(&j);
    cd_settle();
    g_cd_rc = 0;
    cd_at(6001000);
    connq_push(&j);
    cd_settle();
    cd_syn(6002000);
    cd_syn(6002100);
    check(g_cd_spare == 4, "spares: a success right after a failure lifts the pause at once");

    cd_reset(0);
    g_spare_clock_ns = 0;
    g_spare_want = save_want;
    stack_setup(save_dl);
}

/* ACKs written to the device: how many, and the ack number of the last. */
static int h_acks(uint32_t *ack) {
    unsigned char p[70000];
    int cnt = 0;
    for (;;) {
        ssize_t r = recv(g_dev_peer, p, sizeof(p), MSG_DONTWAIT);
        if (r <= 0) break;
        struct flow_key k;
        size_t off;
        if (ip_parse(p, (size_t)r, &k, &off) == 0 && (k.tcp_flags & TCP_ACK)) {
            if (ack) *ack = k.ack;
            cnt++;
        }
    }
    return cnt;
}

static int h_writable(int fd) {
    struct pollfd pf = { .fd = fd, .events = POLLOUT };
    return poll(&pf, 1, 0) > 0 && (pf.revents & POLLOUT);
}

static void t_ack_paced(void) {
    static const struct dialer hd = { .ops = &h_ops, .ctx = NULL };
    while (g_conns && g_live_n) conn_drop(&g_conns[g_live[0]]);
    g_spare_want = 0;
    stack_setup(&hd);
    pm_drain(NULL, NULL);
    struct conn *c = pm_open(41000, SRV_IP);
    int ty = 0;
    socklen_t tl = sizeof ty;
    check(c && getsockopt(c->fd, SOL_SOCKET, SO_TYPE, &ty, &tl) == 0 && ty == SOCK_SEQPACKET,
          "queue: connection opened, its fd is the SEQPACKET pair");
    if (!c) return;

    uint32_t save_wnd = g_rcv_wnd;
    uint8_t save_shift = g_rcv_shift;
    rcv_window_set(4u << 20);
    c->ws_on = 1;
    uint32_t seen = (uint32_t)rcv_win_field(c) << g_rcv_shift;
    check(seen >= h_ops.rcv_wnd_max && seen < h_ops.rcv_wnd_max + (1u << g_rcv_shift),
          "scaled client window: the dialer's rcv_wnd_max, not the stack's 4 MiB ceiling");
    c->ws_on = 0;
    check(rcv_win_field(c) == 65535, "  unscaled: 65535, as with any dialer");
    g_rcv_wnd = save_wnd;
    g_rcv_shift = save_shift;

    unsigned char d[1000];
    memset(d, 'x', sizeof d);
    uint32_t seq = 1001, ack = 0;

    /* Queue empty: the ACK goes at once, as with any dialer. */
    pm_send(41000, SRV_IP, seq, 2, TCP_ACK | TCP_PSH, d, sizeof d);
    seq += sizeof d;
    flush_acks(&g_tun);
    check(h_acks(&ack) == 1 && ack == seq && !c->ack_hold && !c->ack_due,
          "queue empty: data taken and acknowledged at once");

    /* Fill until the queue is above the low mark. Every packet is taken (the multiplexer drains
     * nothing), and no ACKs go between them: flush_acks sends them, and the loop calls it after a
     * batch of packets, not after each. */
    int sent = 0;
    while (h_writable(c->fd) && sent < 200) {
        pm_send(41000, SRV_IP, seq, 2, TCP_ACK | TCP_PSH, d, sizeof d);
        seq += sizeof d;
        sent++;
    }
    check(sent > 1 && sent < 200 && !h_writable(c->fd),
          "queue: not writable after a few packets (above the low mark)");
    check(c->client_seq == seq, "queue: all packets taken and passed on (client_seq moved)");

    /* Not writable: the ACK is held until the fd is writable. */
    h_acks(NULL);
    flush_acks(&g_tun);
    check(h_acks(NULL) == 0 && c->ack_hold && c->ack_due,
          "queue above the low mark: ACK held until writable");

    pm_send(41000, SRV_IP, seq, 2, TCP_ACK | TCP_PSH, d, sizeof d);
    seq += sizeof d;
    flush_acks(&g_tun);
    check(h_acks(NULL) == 0 && c->ack_hold, "  still held until the multiplexer drains the queue");
    c->ack_due = 0;
    pm_send(41000, SRV_IP, seq + 5000, 2, TCP_ACK | TCP_PSH, d, sizeof d);
    check(h_acks(NULL) == 0 && c->ack_hold && c->ack_due, "  nor is a segment past a hole answered before that");
    c->key.sack_ok = 1;
    c->ack_due = 0;
    pm_send(41000, SRV_IP, seq - 1000, 2, TCP_ACK | TCP_PSH, d, sizeof d);
    check(h_acks(NULL) == 0 && c->ack_hold && c->ack_due, "  nor a repeat of taken data from a client with SACK");
    c->ack_due = 0;
    pm_send(41000, SRV_IP, seq + 5000, 2, TCP_ACK | TCP_PSH, d, sizeof d);
    check(h_acks(NULL) == 0 && c->ack_hold && c->ack_due, "  nor its repeat of a segment past the hole");

    /* The multiplexer drains the queue: writable, and the ACK goes out covering all data taken. */
    unsigned char sink[4096];
    while (recv(g_hpeer, sink, sizeof sink, MSG_DONTWAIT) > 0) {}
    check(h_writable(c->fd), "queue drained: writable");
    flush_acks(&g_tun);
    check(h_acks(&ack) == 1 && ack == seq && !c->ack_hold && !c->ack_due,
          "writable: ACK sent covering all data taken, no longer held");
    pm_send(41000, SRV_IP, seq - 1000, 2, TCP_ACK | TCP_PSH, d, sizeof d);
    check(h_acks(&ack) == 1 && ack == seq && !c->ack_due, "writable: a repeat is answered at once");

    conn_drop(c);
    close(g_hpeer);
    g_hpeer = -1;
    pm_drain(NULL, NULL);
}

/* Link cuts, the bounded queue and the pool come after the packet checks: they set up their own
 * dialers, and the connection table lives with them from here on. */
static const unsigned char CLI6[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
static const unsigned char SRV6[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5 };

static uint32_t sum6(const unsigned char *p, size_t n) {
    size_t plen = ((size_t)p[4] << 8) | p[5];
    uint32_t s = 0;
    for (size_t i = 8; i < 40; i += 2) s += (uint32_t)(p[i] << 8 | p[i + 1]);
    s += (uint32_t)plen + p[6];
    for (size_t i = 0; i < plen && 40 + i < n; i++) s += (i & 1) ? p[40 + i] : (uint32_t)p[40 + i] << 8;
    while (s >> 16) s = (s & 0xffff) + (s >> 16);
    return s;
}

static int sum6_ok(const unsigned char *p, size_t n) {
    return n >= 40 && 40 + (((size_t)p[4] << 8) | p[5]) == n && sum6(p, n) == 0xffff;
}

static void p6_send(const unsigned char *src, const unsigned char *dst, uint16_t sport, uint32_t seq,
                    uint32_t ack, unsigned char flags, const unsigned char *opt, size_t opt_n,
                    const unsigned char *d, size_t n) {
    unsigned char p[2048], o[40] = {2, 4, (unsigned char)(g_syn6_mss >> 8), (unsigned char)g_syn6_mss};
    if ((flags & TCP_SYN) && g_syn6_mss) {
        if (opt_n) memcpy(o + 4, opt, opt_n);
        opt = o;
        opt_n += 4;
    }
    size_t l = tcp6_build(p, sizeof p, src, dst, sport, 443, seq, ack, flags, 65535, opt, opt_n, d, n);
    handle_packet(&g_tun, p, l);
    up_flush(&g_tun);
    flush_acks(&g_tun);
}

static void u6_send(const unsigned char *src, uint16_t sport, uint16_t dport, const char *d) {
    unsigned char p[256];
    size_t n = strlen(d), ul = 8 + n;
    memset(p, 0, 48);
    p[0] = 0x60;
    p[4] = (unsigned char)(ul >> 8); p[5] = (unsigned char)ul;
    p[6] = 17; p[7] = 64;
    memcpy(p + 8, src, 16);
    memcpy(p + 24, SRV6, 16);
    p[40] = (unsigned char)(sport >> 8); p[41] = (unsigned char)sport;
    p[42] = (unsigned char)(dport >> 8); p[43] = (unsigned char)dport;
    p[44] = (unsigned char)(ul >> 8); p[45] = (unsigned char)ul;
    memcpy(p + 48, d, n);
    uint16_t cs = (uint16_t)~sum6(p, 48 + n);
    p[46] = (unsigned char)(cs >> 8); p[47] = (unsigned char)cs;
    handle_packet(&g_tun, p, 48 + n);
}

static unsigned char g_pk[16][2048];
static size_t g_pk_n[16];
static struct flow_key g_pk_k[16];
static size_t g_pk_off[16];

static int dev_take(void) {
    int m = 0;
    unsigned char sink[70000];
    for (;;) {
        unsigned char *b = m < 16 ? g_pk[m] : sink;
        ssize_t r = recv(g_dev_peer, b, m < 16 ? sizeof g_pk[0] : sizeof sink, MSG_DONTWAIT);
        if (r <= 0) break;
        if (m < 16) {
            g_pk_n[m] = (size_t)r;
            if (ip_parse(b, (size_t)r, &g_pk_k[m], &g_pk_off[m]) != 0) g_pk_k[m].proto = 0;
        }
        m++;
    }
    return m;
}

static int from6(int i, const unsigned char *src, const unsigned char *dst, uint16_t cport) {
    const struct flow_key *k = &g_pk_k[i];
    return (g_pk[i][0] >> 4) == 6 && k->v6 && k->proto && !memcmp(k->src.b, src, 16) &&
           !memcmp(k->dst.b, dst, 16) && k->sport == 443 && k->dport == cport &&
           sum6_ok(g_pk[i], g_pk_n[i]);
}

static struct flow_key key6(const unsigned char *src, const unsigned char *dst, uint16_t sport) {
    struct flow_key k;
    memset(&k, 0, sizeof k);
    memcpy(k.src.b, src, 16);
    memcpy(k.dst.b, dst, 16);
    k.v6 = 1;
    k.sport = sport;
    k.dport = 443;
    k.proto = 6;
    return k;
}

static struct conn *p6_syn(const unsigned char *src, const unsigned char *dst, uint16_t sport,
                           const unsigned char *opt, size_t opt_n) {
    struct flow_key k = key6(src, dst, sport);
    p6_send(src, dst, sport, 1000, 0, TCP_SYN, opt, opt_n, NULL, 0);
    struct conn *c = conn_find(&k);
    return c && c->pending ? c : NULL;
}

static struct conn *p6_ready(struct conn *c, const unsigned char *src, const unsigned char *dst,
                             uint16_t sport) {
    struct flow_key k = key6(src, dst, sport);
    if (!c) return NULL;
    for (int i = 0; i < 3000 && !__atomic_load_n(&c->done, __ATOMIC_ACQUIRE); i++) {
        struct timespec ts = { 0, 1000000 };
        nanosleep(&ts, NULL);
    }
    if (!__atomic_load_n(&c->done, __ATOMIC_ACQUIRE) || conn_ready(c, &g_tun)) return NULL;
    p6_send(src, dst, sport, 1001, 2, TCP_ACK, NULL, 0, NULL, 0);
    dev_take();
    return conn_find(&k);
}

static struct conn *p6_open(const unsigned char *src, const unsigned char *dst, uint16_t sport) {
    return p6_ready(p6_syn(src, dst, sport, NULL, 0), src, dst, sport);
}

static struct { int rc[8]; int calls, fins; size_t cut, n; } g_oq;
static unsigned char g_oq_src[1 << 20], g_oq_got[1 << 20];
static int g_oq6;
static uint16_t g_oq_port;
static uint32_t g_oq_isn;
static const char *const g_fam[2] = { "v4", "v6" };

static int oq_send(const void *ctx, void *sess, const struct flow_key *k, int udp, const unsigned char *d, size_t n) {
    (void)ctx; (void)sess; (void)k; (void)udp;
    if (!n) return SEND_OK;
    int rc = g_oq.calls < 8 ? g_oq.rc[g_oq.calls] : SEND_OK;
    g_oq.calls++;
    if ((rc == SEND_OK || rc == SEND_REDIAL_TAKEN) && g_oq.n + n <= sizeof g_oq_got) {
        memcpy(g_oq_got + g_oq.n, d, n);
        g_oq.n += n;
    }
    return rc;
}

static int oq_finish(const void *ctx, void *sess) {
    (void)ctx; (void)sess;
    g_oq.fins++;
    return SEND_OK;
}

static size_t oq_cut(const void *ctx, void *sess) {
    (void)ctx; (void)sess;
    return g_oq.cut;
}

static void oq_check(int ok, const char *what) {
    char b[200];
    snprintf(b, sizeof b, "ooo %s: %s", g_fam[g_oq6], what);
    check(ok, b);
}

static void oq_in(uint32_t seq, uint32_t ack, unsigned char flags, const unsigned char *opt, size_t on,
                  const unsigned char *d, size_t n) {
    unsigned char p[2048];
    size_t l = g_oq6 ? tcp6_build(p, sizeof p, CLI6, SRV6, g_oq_port, 443, seq, ack, flags, 65535, opt, on, d, n)
               : on  ? tcp_build_opt(p, sizeof p, CLI_IP, SRV_IP, g_oq_port, SRV_PORT, seq, ack, flags, 65535, opt, on)
                     : tcp_build(p, sizeof p, CLI_IP, SRV_IP, g_oq_port, SRV_PORT, seq, ack, flags, d, n, 65535, 0, -1);
    handle_packet(&g_tun, p, l);
}

static uint32_t oq_seq(uint32_t off) { return g_oq_isn + 1 + off; }

static void oq_seg(uint32_t from, uint32_t to, int fin) {
    oq_in(oq_seq(from), 2, (unsigned char)(TCP_ACK | (fin ? TCP_FIN : 0)), NULL, 0, g_oq_src + from, to - from);
}

static void oq_end(void) {
    up_flush(&g_tun);
    flush_acks(&g_tun);
}

static void oq_one(uint32_t from, uint32_t to, int fin) {
    oq_seg(from, to, fin);
    oq_end();
}

static int oq_got(size_t n) { return g_oq.n == n && !memcmp(g_oq_got, g_oq_src, n); }

static int oq_pure_ack(int i, uint32_t off, const unsigned char *opt, size_t on) {
    size_t th = g_oq6 ? 40 : 20;
    return i < 16 && g_pk_k[i].proto == 6 && g_pk_k[i].tcp_flags == TCP_ACK && g_pk_k[i].ack == oq_seq(off) &&
           g_pk_n[i] == th + 20 + on && (size_t)(g_pk[i][th + 12] >> 4) * 4 == 20 + on &&
           (!on || !memcmp(g_pk[i] + th + 20, opt, on));
}

static struct conn *oq_syn(int sack, int ws, uint32_t isn) {
    unsigned char opt[12] = { 2, 4, 0x05, 0x78 };
    size_t on = 4;
    if (ws >= 0) {
        const unsigned char w[4] = { 1, 3, 3, (unsigned char)ws };
        memcpy(opt + on, w, 4);
        on += 4;
    }
    if (sack) {
        memcpy(opt + on, "\1\1\4\2", 4);
        on += 4;
    }
    struct flow_key k = g_oq6 ? key6(CLI6, SRV6, g_oq_port) : cli_key();
    k.sport = g_oq_port;
    g_oq_isn = isn;
    oq_in(isn, 0, TCP_SYN, opt, on, NULL, 0);
    return conn_find(&k);
}

static struct conn *oq_open(int sack, int ws, uint32_t isn) {
    dev_take();
    struct conn *c = oq_syn(sack, ws, isn);
    if (!c || !c->pending || wait_ready(c, 2000) != 0) {
        oq_check(0, "fixture connection did not open");
        return NULL;
    }
    oq_in(isn + 1, 2, TCP_ACK, NULL, 0, NULL, 0);
    oq_end();
    dev_take();
    return c;
}

static void oq_script(int a, int b, int c) {
    memset(&g_oq, 0, sizeof g_oq);
    g_oq.rc[0] = a;
    g_oq.rc[1] = b;
    g_oq.rc[2] = c;
}

static void oq_begin(int v6) {
    static struct dialer_ops fo;
    static struct dialer fd = { .ops = &fo, .ctx = &g_node };
    fo = vless_dialer;
    fo.send = oq_send;
    fo.finish = oq_finish;
    fo.up_write = oq_cut;
    while (g_live_n) conn_drop(&g_conns[g_live[0]]);
    stack_setup(&fd);
    for (size_t i = 0; i < sizeof g_oq_src; i++) g_oq_src[i] = (unsigned char)(i * 167 + (i >> 8) * 13);
    oq_script(0, 0, 0);
    g_recv_rc = 0;
    g_recv_n = 0;
    g_oq6 = v6;
    g_oq_port = 42000;
}

static void oq_over(void) {
    while (g_live_n) conn_drop(&g_conns[g_live[0]]);
    g_recv_rc = 0;
    stack_setup(&g_dial);
    dev_take();
}

static void t_out_of_order_dupack(void) {
    oq_begin(0);
    struct conn *c = oq_open(0, -1, 1000);
    if (c) {
        oq_one(500, 600, 0);
        int n = dev_take();
        oq_check(n == 1 && oq_pure_ack(0, 0, NULL, 0) && c->client_seq == 1001 && !g_oq.calls,
                 "a segment past a hole: kept, the expected number acknowledged");
        oq_one(0, 500, 0);
        n = dev_take();
        oq_check(n == 1 && oq_pure_ack(0, 600, NULL, 0) && c->client_seq == 1601 && oq_got(600),
                 "the fill takes both, 600 bytes in order");
        oq_one(0, 500, 0);
        n = dev_take();
        oq_check(n == 1 && oq_pure_ack(0, 600, NULL, 0) && c->client_seq == 1601 && oq_got(600),
                 "a repeat of taken data: not taken twice, the current number acknowledged");
    }
    oq_over();
}

static void t_ooo_sack_ack(int v6) {
    uint32_t keep_wnd = g_rcv_wnd;
    uint8_t keep_shift = g_rcv_shift;
    rcv_window_set(1u << 20);
    oq_begin(v6);
    size_t at = v6 ? 60 : 40;
    unsigned char want[12] = { 2, 4, 0x05, (unsigned char)(v6 ? 0xa0 : 0xb4), 1, 3, 3, 5, 1, 1, 4, 2 };
    dev_take();
    struct conn *c = oq_syn(1, 7, 1000);
    int n = dev_take();
    oq_check(n == 1 && g_pk_k[0].tcp_flags == (TCP_SYN | TCP_ACK) && g_pk_n[0] == at + 12 &&
                 g_pk[0][at - 8] == 0x80 && !memcmp(g_pk[0] + at, want, 12),
             "SYN with scale and SACK: MSS, scale, SACK permitted");
    if (c) wait_ready(c, 2000);
    g_oq_port++;
    memcpy(want + 4, want + 8, 4);
    c = oq_syn(1, -1, 1000);
    n = dev_take();
    oq_check(n == 1 && g_pk_n[0] == at + 8 && g_pk[0][at - 8] == 0x70 && !memcmp(g_pk[0] + at, want, 8),
             "SYN with SACK alone: MSS, SACK permitted");
    if (c) wait_ready(c, 2000);
    g_oq_port++;
    c = oq_open(1, -1, 1000);
    if (c) {
        static const unsigned char one[12] = { 1, 1, 5, 10, 0, 0, 0x05, 0xdd, 0, 0, 0x06, 0x41 };
        static const unsigned char two[20] = { 1, 1, 5, 18, 0, 0, 0x07, 0xd1, 0, 0, 0x08, 0x35,
                                               0, 0, 0x05, 0xdd, 0, 0, 0x06, 0x41 };
        oq_one(500, 600, 0);
        n = dev_take();
        oq_check(n == 1 && oq_pure_ack(0, 0, one, 12), "a segment past a hole: ACK 1001, SACK 1501-1601");
        oq_seg(1000, 1050, 0);
        oq_seg(1050, 1100, 0);
        oq_end();
        n = dev_take();
        oq_check(n == 1 && oq_pure_ack(0, 0, two, 20), "two in one batch: one ACK, the newest block first");
        oq_one(0, 500, 0);
        n = dev_take();
        memcpy(want, two, 12);
        want[3] = 10;
        oq_check(n == 1 && oq_pure_ack(0, 600, want, 12), "the first hole filled: ACK 1601, the second block stays");
        oq_one(600, 1000, 0);
        n = dev_take();
        oq_check(n == 1 && oq_pure_ack(0, 1100, NULL, 0) && oq_got(1100) && !oooq_total(),
                 "all filled: an ACK without options, 1100 bytes in order, nothing held");
    }
    oq_over();
    rcv_window_set(keep_wnd);
    g_rcv_shift = keep_shift;
}

static void t_ooo_no_sack_client(int v6) {
    oq_begin(v6);
    size_t at = v6 ? 60 : 40;
    const unsigned char want[4] = { 2, 4, 0x05, (unsigned char)(v6 ? 0xa0 : 0xb4) };
    dev_take();
    struct conn *c = oq_syn(0, -1, 1000);
    int n = dev_take();
    oq_check(n == 1 && g_pk_n[0] == at + 4 && !memcmp(g_pk[0] + at, want, 4), "SYN without SACK: MSS alone");
    if (c) wait_ready(c, 2000);
    g_oq_port++;
    c = oq_open(0, -1, 1000);
    if (c) {
        oq_seg(500, 600, 0);
        oq_seg(600, 700, 0);
        oq_seg(700, 800, 0);
        n = dev_take();
        oq_check(n == 3 && oq_pure_ack(0, 0, NULL, 0) && oq_pure_ack(1, 0, NULL, 0) && oq_pure_ack(2, 0, NULL, 0),
                 "no SACK: three segments past a hole, three ACKs of 1001 at once");
        oq_end();
        oq_check(dev_take() == 0, "no SACK: the end of the batch adds none");
    }
    oq_over();
}

static void t_ooo_ack_with_data(int v6) {
    static const unsigned char blk[12] = { 1, 1, 5, 10, 0, 0, 0x05, 0xdd, 0, 0, 0x06, 0x41 };
    oq_begin(v6);
    struct conn *c = oq_open(1, -1, 1000);
    if (c) {
        oq_seg(500, 600, 0);
        int r = emit_to_client(c, &g_tun, g_oq_src, 100);
        oq_end();
        int n = dev_take();
        oq_check(!r && n == 2 && g_pk_n[0] - g_pk_off[0] == 100 && oq_pure_ack(1, 0, blk, 12),
                 "data to the client carries no SACK, the ACK with it still goes");
        oq_one(0, 500, 0);
        dev_take();
        c->ack_due = 1;
        emit_to_client(c, &g_tun, g_oq_src, 100);
        oq_end();
        oq_check(dev_take() == 1, "without a queue the data is the ACK");
    }
    g_oq_port++;
    c = oq_open(0, -1, 1000);
    if (c) {
        oq_seg(500, 600, 0);
        dev_take();
        c->ack_due = 1;
        emit_to_client(c, &g_tun, g_oq_src, 100);
        oq_end();
        oq_check(dev_take() == 1, "a client without SACK: the data is the ACK");
    }
    oq_over();
}

static void t_ooo_fin(int v6) {
    oq_begin(v6);
    struct conn *c = oq_open(1, -1, 1000);
    if (c) {
        oq_one(500, 600, 1);
        oq_check(!c->client_fin && c->client_seq == 1001, "FIN past a hole: not taken yet");
        oq_one(0, 500, 0);
        oq_check(c->client_fin && c->client_seq == 1602 && oq_got(600) && !oooq_total(),
                 "FIN past a hole: taken after the fill and the tail, byte for byte");
        dev_take();
        oq_one(500, 600, 1);
        conn_deadlines(c, &g_tun, g_now_ns);
        conn_deadlines(c, &g_tun, g_now_ns);
        oq_check(g_oq.fins == 1 && oq_got(600) && dev_take() == 1 && oq_pure_ack(0, 601, NULL, 0),
                 "FIN past a hole: the half-close once, a repeat only acknowledged");
    }
    g_oq_port++;
    oq_script(0, 0, 0);
    c = oq_open(1, -1, 1000);
    if (c) {
        oq_one(500, 500, 1);
        int before = !c->client_fin && c->client_seq == 1001;
        oq_one(0, 500, 0);
        oq_check(before && c->client_fin && c->client_seq == 1502 && oq_got(500) && !oooq_total(),
                 "a bare FIN past a hole: taken after the fill");
    }
    g_oq_port++;
    oq_script(SEND_AGAIN, SEND_AGAIN, SEND_OK);
    c = oq_open(1, -1, 1000);
    if (c) {
        oq_one(500, 600, 1);
        oq_one(0, 500, 0);
        oq_check(!c->client_fin && c->client_seq == 1001 && !g_oq.n && !oooq_total(),
                 "the fill refused: neither it nor the FIN behind it is taken");
        oq_one(0, 500, 0);
        oq_one(500, 600, 1);
        oq_check(c->client_fin && c->client_seq == 1602 && oq_got(600), "the fill refused: the repeat is taken");
    }
    g_oq_port++;
    oq_script(SEND_OK, SEND_AGAIN, SEND_AGAIN);
    g_oq.cut = 250;
    c = oq_open(1, -1, 1000);
    if (c) {
        oq_one(500, 600, 1);
        oq_one(0, 500, 0);
        oq_check(!c->client_fin && c->client_seq == 1251 && oq_got(250) && !oooq_total(),
                 "half of the fill refused: the FIN behind it is not taken");
        oq_one(250, 500, 0);
        oq_one(500, 600, 1);
        oq_check(c->client_fin && c->client_seq == 1602 && oq_got(600), "half of the fill refused: the repeat is taken");
    }
    oq_over();
}

static void t_ooo_refused(int v6) {
    oq_begin(v6);
    oq_script(SEND_OK, SEND_AGAIN, SEND_AGAIN);
    g_oq.cut = 500;
    struct conn *c = oq_open(1, -1, 1000);
    if (c) {
        oq_one(500, 1000, 0);
        dev_take();
        oq_one(0, 500, 0);
        int n = dev_take();
        oq_check(n == 1 && oq_pure_ack(0, 500, NULL, 0) && c->client_seq == 1501 && oq_got(500) && !oooq_total(),
                 "queued data refused: only what the node took is acknowledged, the queue is empty");
        oq_one(500, 1000, 0);
        oq_check(c->client_seq == 2001 && oq_got(1000), "queued data refused: the repeat is taken");
    }
    g_oq_port++;
    oq_script(SEND_AGAIN, SEND_AGAIN, SEND_OK);
    c = oq_open(1, -1, 1000);
    if (c) {
        for (uint32_t o = 1000; o < 20000; o += 1000) oq_seg(o, o + 1000, 0);
        oq_one(0, 1000, 0);
        oq_check(c->client_seq == 1001 && !g_oq.n && !oooq_total(),
                 "more than one gathering refused: nothing after it is taken, the queue is empty");
        for (uint32_t o = 0; o < 20000; o += 1000) oq_one(o, o + 1000, 0);
        oq_check(c->client_seq == 21001 && oq_got(20000), "more than one gathering refused: the repeat is taken");
    }
    oq_over();
}

static void t_ooo_fill_refused(int v6) {
    static const unsigned char blk[12] = { 1, 1, 5, 10, 0, 0, 0x46, 0x51, 0, 0, 0x4a, 0x39 };
    static const int rc[3] = { SEND_AGAIN, SEND_REDIAL, SEND_FATAL };
    oq_begin(v6);
    for (int i = 0; i < 3; i++, g_oq_port++) {
        oq_script(rc[i], rc[i], SEND_OK);
        struct conn *c = oq_open(1, -1, 1000);
        if (!c) break;
        oq_one(17000, 18000, 1);
        dev_take();
        for (uint32_t o = 0; o < 17000; o += 1000) oq_seg(o, o + 1000, 0);
        if (i) {
            oq_check(!oooq_total() && !g_oq.n && (i == 1 ? c->pending : !c->used),
                     i == 1 ? "a redial instead of the client's own packet: the queue is gone"
                            : "the node lost on the client's own packet: the queue is gone");
            if (i == 1) wait_ready(c, 2000);
            continue;
        }
        c->ack_due = 1;
        oq_end();
        int n = dev_take();
        oq_check(n == 1 && oq_pure_ack(0, 0, blk, 12) && oooq_total() == 1064 && !g_oq.n,
                 "the client's own packet refused: the queue stays, its block above the ACK");
        for (uint32_t o = 0; o < 17000; o += 1000) oq_one(o, o + 1000, 0);
        oq_check(c->client_fin && c->client_seq == 19002 && oq_got(18000) && !oooq_total(),
                 "the client's own packet refused: its repeat alone completes all, each byte once");
    }
    oq_over();
}

static void t_ooo_node_lost(int v6) {
    oq_begin(v6);
    oq_script(SEND_FATAL, SEND_OK, SEND_OK);
    struct conn *c = oq_open(1, -1, 0u - 16001u);
    if (c) {
        struct flow_key k = c->key;
        for (uint32_t o = 1000; o < 20000; o += 1000) oq_seg(o, o + 1000, 0);
        oq_end();
        dev_take();
        oq_seg(0, 1000, 0);
        int held = g_ls->up.c != NULL;
        oq_end();
        int n = dev_take();
        oq_check(n == 1 && (g_pk_k[0].tcp_flags & TCP_RST) && g_pk_k[0].ack == oq_seq(0),
                 "the node lost while the queue is read: RST");
        oq_check(!held && !c->used && !conn_find(&k) && !oooq_total() && g_oq.calls == 1,
                 "the node lost while the queue is read: the flow and the queue are gone, no further send");
    }
    oq_over();
}

static void t_ooo_srv_closed(int v6) {
    static const unsigned char blk[12] = { 1, 1, 5, 10, 0, 0, 0x05, 0xdd, 0, 0, 0x06, 0x41 };
    oq_begin(v6);
    struct conn *c = oq_open(1, -1, 1000);
    if (c) {
        emit_to_client(c, &g_tun, g_oq_src, 100);
        dev_take();
        oq_one(500, 600, 0);
        int n = dev_take();
        int had = n == 1 && oq_pure_ack(0, 0, blk, 12) && oooq_total() == 164;
        g_recv_rc = -1;
        drain_conn(c, &g_tun);
        g_recv_rc = 0;
        int closed = c->srv_closed && !c->aborted;
        int gone = conn_deadlines(c, &g_tun, g_now_ns);
        oq_check(had && closed && !gone && c->rtx.len == 100 && !oooq_total(),
                 "the server closed, the client still reads: the queue is freed");
        dev_take();
        oq_one(500, 600, 0);
        n = dev_take();
        oq_check(!oooq_total() && n == 1 && oq_pure_ack(0, 0, NULL, 0),
                 "the server closed: a segment past a hole is acknowledged, not kept");
    }
    oq_over();
}

static void t_ooo_redial(int v6) {
    oq_begin(v6);
    oq_script(SEND_REDIAL_TAKEN, SEND_OK, SEND_OK);
    struct conn *c = oq_open(1, -1, 1000);
    if (c) {
        oq_one(3000, 3100, 0);
        oq_one(500, 600, 1);
        oq_one(0, 500, 0);
        oq_check(c->pending && g_oq.calls == 1 && c->client_seq == 1501 && !c->client_fin && oq_got(500) &&
                     !oooq_total(),
                 "a redial that took the fill: nothing more goes, the queue is gone");
        oq_one(3000, 3100, 0);
        oq_check(g_oq.calls == 1 && !oooq_total(), "a flow that waits for its link queues nothing");
        int r = wait_ready(c, 2000);
        oq_one(500, 600, 1);
        oq_check(r == 0 && c->client_fin && c->client_seq == 1602 && oq_got(600),
                 "the link ready: the client's repeat is taken");
    }
    g_oq_port++;
    oq_script(SEND_REDIAL_TAKEN, SEND_OK, SEND_OK);
    c = oq_open(1, -1, 1000);
    if (c) {
        for (uint32_t o = 1000; o < 18000; o += 1000) oq_seg(o, o + 1000, 0);
        oq_seg(0, 1000, 0);
        int held = g_ls->up.c != NULL;
        oq_end();
        oq_check(c->pending && !held && g_oq.calls == 1 && c->client_seq == 17001 && oq_got(16000) && !oooq_total(),
                 "a redial in the middle of the queue: nothing is gathered for the waiting flow");
        int r = wait_ready(c, 2000);
        oq_one(16000, 17000, 0);
        oq_one(17000, 18000, 0);
        oq_check(r == 0 && oq_got(18000), "a redial in the middle of the queue: the repeat is taken");
    }
    g_oq_port++;
    oq_script(SEND_REDIAL_TAKEN, SEND_OK, SEND_OK);
    c = oq_open(1, -1, 1000);
    if (c) {
        oq_one(500, 600, 0);
        int held = oooq_total() == 164;
        oq_one(0, 400, 0);
        oq_check(held && c->pending && c->client_seq == 1401 && !oooq_total(),
                 "a redial with the hole still open: the queue is gone");
        wait_ready(c, 2000);
    }
    g_oq_port++;
    oq_script(SEND_REDIAL, SEND_OK, SEND_OK);
    c = oq_open(1, -1, 1000);
    if (c) {
        oq_one(500, 600, 0);
        oq_one(0, 500, 0);
        oq_check(c->pending && g_oq.calls == 1 && c->client_seq == 1001 && !g_oq.n && !oooq_total(),
                 "a redial that did not take the fill: nothing acknowledged, the queue is gone");
        int r = wait_ready(c, 2000);
        oq_one(0, 500, 0);
        oq_one(500, 600, 0);
        oq_check(r == 0 && c->client_seq == 1601 && oq_got(600), "a redial that did not take the fill: the repeat is taken");
    }
    oq_over();
}

static void t_ooo_overlap(int v6) {
    oq_begin(v6);
    struct conn *c = oq_open(1, -1, 1000);
    if (c) {
        oq_one(500, 700, 0);
        oq_one(900, 1000, 0);
        oq_one(1100, 1400, 0);
        oq_one(300, 1200, 0);
        oq_one(1300, 1500, 0);
        int held = c->client_seq == 1001 && !g_oq.calls;
        oq_one(0, 600, 0);
        oq_check(held && c->client_seq == 2501 && oq_got(1500) && !oooq_total(),
                 "repeats across queued segments: every byte once, in order");
    }
    g_oq_port++;
    oq_script(0, 0, 0);
    c = oq_open(1, -1, 1000);
    if (c) {
        oq_one(500, 600, 0);
        oq_one(700, 800, 0);
        oq_one(1200, 1300, 0);
        dev_take();
        oq_one(0, 1000, 0);
        static const unsigned char blk[12] = { 1, 1, 5, 10, 0, 0, 0x08, 0x99, 0, 0, 0x08, 0xfd };
        int n = dev_take();
        oq_check(n == 1 && oq_pure_ack(0, 1000, blk, 12) && oq_got(1000),
                 "a fill over whole queued segments: they are dropped, the next stays reported");
        oq_one(1000, 1200, 0);
        oq_check(c->client_seq == 2301 && oq_got(1300) && !oooq_total(), "a fill over whole queued segments: then the rest");
    }
    oq_over();
}

static void t_ooo_wrap(int v6) {
    static const uint32_t isn[3] = { 0xFFFFFFFFu - 300, 0xFFFFFFFFu - 500, 0xFFFFFFFFu - 700 };
    static const uint32_t end[3] = { 700, 500, 300 };
    int ok = 1;
    oq_begin(v6);
    for (int i = 0; i < 3; i++, g_oq_port++) {
        oq_script(0, 0, 0);
        struct conn *c = oq_open(1, -1, isn[i]);
        if (!c) break;
        oq_one(800, 1000, 0);
        oq_one(500, 850, 0);
        ok &= !g_oq.calls && c->client_seq == isn[i] + 1;
        oq_one(0, 500, 0);
        ok &= c->client_seq == end[i] && oq_got(1000) && !oooq_total();
    }
    oq_check(ok, "numbers past 2^32 before, at and inside the queued data: all 1000 bytes in order");
    oq_over();
}

static int oq_dup_ack(int i, uint32_t off, const uint32_t (*b)[2], int nb) {
    unsigned char o[36] = { 1, 1, 5, (unsigned char)(2 + 8 * nb) };
    for (int j = 0; j < 2 * nb; j++) {
        uint32_t v = oq_seq(b[j / 2][j % 2]);
        for (int s = 0; s < 4; s++) o[4 + 4 * j + s] = (unsigned char)(v >> (24 - 8 * s));
    }
    return oq_pure_ack(i, off, o, 4 + 8 * (size_t)nb);
}

static void t_dsack_taken(int v6) {
    oq_begin(v6);
    struct conn *c = oq_open(1, -1, 1000);
    if (c) {
        oq_one(0, 500, 0);
        dev_take();
        oq_seg(100, 300, 0);
        oq_seg(300, 500, 0);
        int n = dev_take();
        oq_check(n == 2 && oq_dup_ack(0, 500, (const uint32_t[][2]){ { 100, 300 } }, 1) &&
                     oq_dup_ack(1, 500, (const uint32_t[][2]){ { 300, 500 } }, 1) && oq_got(500),
                 "two repeats of taken data: each reported at once by an ACK of its own");
        oq_end();
        int more = dev_take();
        oq_one(500, 600, 0);
        n = dev_take();
        oq_check(!more && n == 1 && oq_pure_ack(0, 600, NULL, 0), "a repeat is reported once: the next ACK has no options");
        oq_seg(400, 700, 0);
        n = dev_take();
        oq_check(n == 1 && oq_dup_ack(0, 700, (const uint32_t[][2]){ { 400, 600 } }, 1) && oq_got(700),
                 "a repeat with new bytes behind: they are taken and acknowledged, the old part reported");
        oq_one(900, 1000, 0);
        dev_take();
        oq_seg(600, 800, 0);
        n = dev_take();
        oq_check(n == 1 && oq_dup_ack(0, 800, (const uint32_t[][2]){ { 600, 700 }, { 900, 1000 } }, 2),
                 "a repeat below the ACK with a queue: the repeat, then the queued block");
        oq_one(800, 900, 0);
        dev_take();
        oq_seg(100, 100, 1);
        int bare = dev_take();
        oq_end();
        n = dev_take();
        oq_check(!bare && !c->client_fin && n == 1 && oq_pure_ack(0, 1000, NULL, 0), "an old FIN without data: a plain ACK");
        oq_seg(950, 1000, 1);
        n = dev_take();
        oq_check(n == 1 && c->client_fin && oq_dup_ack(0, 1001, (const uint32_t[][2]){ { 950, 1000 } }, 1),
                 "a repeat with a new FIN: the FIN is acknowledged, the data reported");
        oq_one(100, 300, 0);
        int quiet = dev_take();
        oq_one(950, 1000, 1);
        n = dev_take();
        oq_check(!quiet && n == 1 && oq_pure_ack(0, 1001, NULL, 0),
                 "after the FIN a repeat of data is not answered, a repeated FIN by a plain ACK");
    }
    g_oq_port++;
    c = oq_open(0, -1, 1000);
    if (c) {
        oq_one(0, 500, 0);
        dev_take();
        oq_seg(100, 300, 0);
        oq_seg(400, 600, 0);
        int now = dev_take(), held = g_ls->up.c == c;
        oq_end();
        int n = dev_take();
        oq_check(!now && held && n == 1 && oq_pure_ack(0, 600, NULL, 0), "a client without SACK: one plain ACK at the end of the batch");
        oq_one(800, 900, 0);
        dev_take();
        oq_seg(800, 900, 0);
        n = dev_take();
        oq_check(n == 1 && oq_pure_ack(0, 600, NULL, 0), "a client without SACK repeats a queued segment: a plain ACK");
    }
    oq_over();
}

static void t_dsack_gathered(int v6) {
    oq_begin(v6);
    struct conn *c = oq_open(1, -1, 1000);
    if (c) {
        oq_seg(0, 500, 0);
        oq_seg(500, 800, 0);
        int held = g_ls->up.c == c && !g_oq.calls;
        oq_seg(500, 800, 0);
        int n = dev_take();
        oq_check(held && n == 1 && oq_got(800) && oq_dup_ack(0, 800, (const uint32_t[][2]){ { 500, 800 } }, 1),
                 "a repeat of gathered bytes: they go to the node first, the ACK covers the repeat");
    }
    g_oq_port++;
    oq_script(SEND_AGAIN, SEND_AGAIN, SEND_OK);
    c = oq_open(1, -1, 1000);
    if (c) {
        oq_seg(0, 500, 0);
        oq_seg(0, 500, 0);
        int now = dev_take();
        oq_end();
        int n = dev_take();
        oq_check(!now && n == 1 && oq_pure_ack(0, 500, NULL, 0) && oq_got(500),
                 "a repeat of gathered bytes the node refused: it is taken, not reported");
    }
    g_oq_port++;
    oq_script(SEND_OK, SEND_AGAIN, SEND_AGAIN);
    c = oq_open(1, -1, 1000);
    if (c) {
        oq_one(0, 500, 0);
        dev_take();
        oq_seg(300, 700, 0);
        int n = dev_take();
        oq_check(n == 1 && oq_got(500) && oq_dup_ack(0, 500, (const uint32_t[][2]){ { 300, 500 } }, 1),
                 "new bytes behind a repeat refused: not acknowledged, the old part reported");
    }
    static const int rc[2] = { SEND_REDIAL, SEND_FATAL };
    for (int i = 0; i < 2; i++) {
        g_oq_port++;
        oq_script(SEND_OK, rc[i], SEND_OK);
        c = oq_open(1, -1, 1000);
        if (!c) break;
        oq_one(0, 500, 0);
        dev_take();
        oq_seg(300, 700, 0);
        int n = dev_take();
        if (i) {
            oq_check(n == 1 && (g_pk_k[0].tcp_flags & TCP_RST) && !c->used && !c->ack_due,
                     "new bytes behind a repeat lose the node: RST and nothing more");
        } else {
            oq_check(!n && c->pending && c->ack_due, "new bytes behind a repeat start a redial: no report");
            wait_ready(c, 2000);
        }
    }
    oq_over();
}

static void t_dsack_queued(int v6) {
    oq_begin(v6);
    struct conn *c = oq_open(1, -1, 1000);
    if (c) {
        oq_one(1000, 1100, 0);
        oq_one(1200, 1300, 0);
        oq_one(1400, 1500, 0);
        dev_take();
        oq_seg(1220, 1280, 0);
        int n = dev_take();
        oq_check(n == 1 && oq_dup_ack(0, 0, (const uint32_t[][2]){ { 1220, 1280 }, { 1200, 1300 }, { 1000, 1100 }, { 1400, 1500 } }, 4),
                 "a repeat of queued bytes: reported at once, then the block that holds it, then the rest");
        oq_end();
        int more = dev_take();
        oq_seg(1250, 1350, 0);
        int now = dev_take();
        oq_end();
        n = dev_take();
        oq_check(!more && !now && n == 1 && oq_dup_ack(0, 0, (const uint32_t[][2]){ { 1200, 1350 }, { 1000, 1100 }, { 1400, 1500 } }, 3),
                 "queued bytes with new ones behind: an ordinary ACK at the end of the batch");
    }
    oq_over();
}

static void t_dsack_numbers(int v6) {
    oq_begin(v6);
    struct conn *c = oq_open(1, -1, 0xFFFFFFFFu - 300);
    if (c) {
        oq_one(0, 1000, 0);
        dev_take();
        oq_seg(200, 500, 0);
        int n = dev_take();
        oq_check(n == 1 && oq_dup_ack(0, 1000, (const uint32_t[][2]){ { 200, 500 } }, 1), "a repeat across 2^32 is reported");
    }
    g_oq_port++;
    c = oq_open(1, -1, 0xFFFFFFFFu - 600);
    if (c) {
        oq_one(500, 800, 0);
        dev_take();
        oq_seg(500, 800, 0);
        int n = dev_take();
        oq_check(n == 1 && oq_dup_ack(0, 0, (const uint32_t[][2]){ { 500, 800 }, { 500, 800 } }, 2),
                 "a repeat of queued bytes across 2^32 is reported");
    }
    g_oq_port++;
    c = oq_open(1, -1, 1000);
    if (c) {
        uint32_t far = 0u - 1048576u;
        oq_in(oq_seq(far), 2, TCP_ACK, NULL, 0, g_oq_src, 100);
        int n = dev_take();
        oq_check(n == 1 && oq_dup_ack(0, 0, (const uint32_t[][2]){ { far, far + 100 } }, 1), "a repeat 1 MiB below the ACK is reported");
        oq_in(oq_seq(far - 1), 2, TCP_ACK, NULL, 0, g_oq_src, 100);
        int now = dev_take();
        oq_end();
        n = dev_take();
        oq_check(!now && n == 1 && oq_pure_ack(0, 0, NULL, 0), "one byte lower: a plain ACK");
    }
    oq_over();
}

static void t_ooo_early(void) {
    oq_begin(0);
    struct conn *c = oq_open(1, -1, 1000);
    if (c && (c->early = malloc(EARLY_CAP))) {
        memset(c->early, 'e', 10);
        c->early_n = 10;
        oq_script(SEND_AGAIN, SEND_OK, SEND_OK);
        oq_one(500, 600, 1);
        oq_one(0, 500, 0);
        oq_check(c->early && !g_oq.n && c->client_seq == 1001 && !c->client_fin,
                 "early data still waiting: neither the fill nor the queue goes ahead of it");
        oq_one(0, 500, 0);
        oq_check(!c->early && c->client_fin && g_oq.n == 610 && !memcmp(g_oq_got, "eeeeeeeeee", 10) &&
                     !memcmp(g_oq_got + 10, g_oq_src, 600),
                 "early data gone: then the fill, then the queue");
    }
    oq_over();
}

static void t_ooo_stuck(void) {
    oq_begin(0);
    struct conn *c = oq_open(1, -1, 1000);
    if (c) {
        time_t keep = g_now_s;
        uint32_t held[7];
        oq_one(500, 600, 0);
        for (int s = 0; s < 7; s++, g_now_s++) {
            oq_one(0, 0, 0);
            conn_deadlines(c, &g_tun, g_now_ns);
            held[s] = oooq_total();
        }
        oq_check(held[4] == 164 && !held[5] && !held[6] && c->used,
                 "a client that sends only bare ACKs: the queue is freed 5 s after the hole last moved");
        oq_one(0, 600, 0);
        oq_check(c->client_seq == 1601 && oq_got(600), "after that the client's repeat is taken");
        oq_one(1100, 1200, 0);
        for (int s = 0; s < 7; s++, g_now_s++) {
            oq_one(600 + (uint32_t)s * 10, 610 + (uint32_t)s * 10, 0);
            conn_deadlines(c, &g_tun, g_now_ns);
            held[s] = oooq_total();
        }
        oq_check(held[6] == 164, "a client that fills the hole slowly: the queue is kept");
        g_now_s = keep;
    }
    oq_over();
}

static void t_ooo_drop_frees(void) {
    oq_begin(0);
    struct conn *c = oq_open(1, -1, 1000);
    if (c) {
        oq_one(500, 600, 0);
        int held = oooq_total() == 164;
        conn_drop(c);
        oq_check(held && !oooq_total(), "conn_drop frees the queue");
        c = oq_open(1, -1, 1000);
        if (c) {
            oq_one(0, 500, 0);
            oq_check(c->client_seq == 1501 && oq_got(500), "the next connection of the slot starts without a queue");
        }
    }
    oq_over();
}

static void t_window_fits_queue(void) {
    uint32_t keep_wnd = g_rcv_wnd;
    uint8_t keep_shift = g_rcv_shift;
    setenv("STEER_TUN_RCVWND", "16777216", 1);
    rcv_window_init();
    unsetenv("STEER_TUN_RCVWND");
    check(g_rcv_wnd == 1048576 && g_rcv_shift == 5, "window: 16 MiB asked, 1 MiB given, what the queue holds");
    oq_begin(0);
    struct conn *c = oq_open(1, 7, 1000);
    if (c) {
        struct oooq *q[3] = { NULL, NULL, NULL };
        oooq_put(&q[0], 0, 1, g_oq_src, 1048512, 0);
        oooq_put(&q[1], 0, 1, g_oq_src, 1048512, 0);
        uint32_t half = oooq_total(), at = (uint32_t)rcv_win_field(c) << g_rcv_shift;
        oooq_put(&q[2], 0, 1, g_oq_src, 1, 0);
        uint32_t over = (uint32_t)rcv_win_field(c) << g_rcv_shift;
        for (int i = 0; i < 3; i++) oooq_free(&q[i]);
        uint32_t back = (uint32_t)rcv_win_field(c) << g_rcv_shift;
        check(half == 2097152 && at == 1048576, "window: 2 MiB queued on the thread, still 1 MiB");
        check(over == 65536, "window: more than 2 MiB queued, 64 KiB");
        check(back == 1048576, "window: the queues gone, 1 MiB again");
    }
    oq_over();
    rcv_window_set(keep_wnd);
    g_rcv_shift = keep_shift;
}

#define OQ_FLOWS 6
#define OQ_SEGS 700
#define OQ_SEG 1400u

static void t_ooo_many(void) {
    struct conn *c[OQ_FLOWS];
    uint32_t keep_wnd = g_rcv_wnd;
    uint8_t keep_shift = g_rcv_shift;
    int open = 1, repeats = 0, whole = 0, over = 0;
    rcv_window_set(1u << 20);
    oq_begin(0);
    for (int f = 0; f < OQ_FLOWS; f++, g_oq_port++) open &= (c[f] = oq_open(1, 7, 1000)) != NULL;
    for (uint32_t s = 1; open && s < OQ_SEGS; s++) {
        for (int f = 0; f < OQ_FLOWS; f++) {
            g_oq_port = (uint16_t)(42000 + f);
            oq_seg(s * OQ_SEG, (s + 1) * OQ_SEG, 0);
        }
        oq_end();
        dev_take();
        over |= oooq_total() > 4u << 20;
    }
    uint32_t full = oooq_total(), wnd = open ? (uint32_t)rcv_win_field(c[0]) << g_rcv_shift : 0;
    oq_check(!g_oq.calls && !over && full > (4u << 20) - (OQ_SEG + 64) && wnd == 65536,
             "six lossy uploads: the queues stop at 4 MiB, the window at 64 KiB");
    for (int f = 0; open && f < OQ_FLOWS; f++) {
        g_oq_port = (uint16_t)(42000 + f);
        oq_script(0, 0, 0);
        for (uint32_t at = 0; at < OQ_SEGS * OQ_SEG && repeats < OQ_FLOWS * OQ_SEGS; repeats++) {
            oq_one(at, at + OQ_SEG, 0);
            dev_take();
            at = c[f]->client_seq - 1001;
        }
        whole += oq_got(OQ_SEGS * OQ_SEG);
    }
    oq_check(whole == OQ_FLOWS && !oooq_total(), "six lossy uploads: every one completes, the memory is given back");
    oq_check(repeats <= OQ_FLOWS * OQ_SEGS - 2864, "six lossy uploads: nothing the queues hold is sent again");
    oq_over();
    rcv_window_set(keep_wnd);
    g_rcv_shift = keep_shift;
}

/* catches: a client without window scaling offered the scaled-down space, a v6 SYN-ACK still at 65535, a SYN-ACK of a flow with its link up cut to the early buffer */
static void t_early_window_rows(void) {
    uint32_t keep_wnd = g_rcv_wnd;
    uint8_t keep_shift = g_rcv_shift;
    rcv_window_set(1u << 20);
    struct flow_key k = cli_key(), last;
    struct conn *c = conn_find(&k);
    if (c) conn_drop(c);
    dev_drain(NULL);
    __atomic_store_n(&g_connect_ms, 50, __ATOMIC_RELEASE);
    syn_opts(6000, -1);
    c = conn_find(&k);
    memset(&last, 0, sizeof last);
    int n = dev_drain(&last);
    if (!c || !c->pending || n != 1 || !(last.tcp_flags & TCP_SYN)) {
        check(0, "early window rows: fixture pending flow without scaling");
        sf_end(c && c->pending ? (sf_ready(c) == 0 ? c : NULL) : c);
    } else {
        static unsigned char d[1460];
        memset(d, 'u', sizeof d);
        cli_send(6001, 2, TCP_ACK, 65535, NULL, 0);
        dev_drain(NULL);
        cli_send(6001, 2, TCP_ACK | TCP_PSH, 65535, d, sizeof d);
        flush_acks(&g_tun);
        memset(&last, 0, sizeof last);
        n = dev_drain(&last);
        check(n == 1 && last.ack == 7461 && last.window == 6732,
              "early window rows: no scaling, 1460 held, the field is the bytes left, 6732");
        int r = sf_ready(c);
        memset(&last, 0, sizeof last);
        n = r == 0 ? (flush_acks(&g_tun), dev_drain(&last)) : 0;
        check(r == 0 && n == 1 && last.ack == 7461 && last.window == 65535,
              "early window rows: no scaling, the flow ready, 65535");
        sf_end(r == 0 ? c : NULL);
    }

    c = p6_syn(CLI6, SRV6, 51900, NULL, 0);
    n = dev_take();
    check(c && n == 1 && from6(0, SRV6, CLI6, 51900) && g_pk_k[0].window == 8192,
          "early window rows: a v6 SYN-ACK of a pending flow offers 8192");
    if (c) sf_end(sf_ready(c) == 0 ? c : NULL);
    else sf_end(NULL);

    void *old = g_spares[0].sess;
    int keep_own = __atomic_load_n(&g_own_fd, __ATOMIC_ACQUIRE);
    __atomic_store_n(&g_own_fd, 1, __ATOMIC_RELEASE);
    g_spare_want = 1;
    stack_setup(&g_dial);
    free(old);
    g_spare_syn_ns = 0;
    spare_refill();
    spare_refill();
    int ready = 0;
    for (int i = 0; i < 500 && !ready; i++) {
        pthread_mutex_lock(&g_spare_mu);
        ready = g_spares[0].state == SPARE_READY;
        pthread_mutex_unlock(&g_spare_mu);
        if (!ready) usleep(2000);
    }
    check(ready, "early window rows: fixture, a spare session is ready");
    __atomic_store_n(&g_connect_ms, 0, __ATOMIC_RELEASE);
    syn_opts(7000, 7);
    c = conn_find(&k);
    memset(&last, 0, sizeof last);
    n = dev_drain(&last);
    check(c && !c->pending && n == 1 && (last.tcp_flags & TCP_SYN) && last.window == 65535,
          "early window rows: a flow with its link up, the SYN-ACK still offers 65535");
    sf_end(c);
    g_spare_want = 0;
    for (int i = 0, filling = 1; i < 500 && filling; i++) {
        filling = 0;
        pthread_mutex_lock(&g_spare_mu);
        for (int j = 0; j < SPARE_MAX; j++) filling |= g_spares[j].state == SPARE_FILLING;
        pthread_mutex_unlock(&g_spare_mu);
        if (filling) usleep(2000);
    }
    for (int j = 0; j < SPARE_MAX; j++)
        if (g_spares[j].state == SPARE_READY) {
            g_dl->ops->close(g_spares[j].sess);
            g_spares[j].state = SPARE_EMPTY;
        }
    free(g_spares[0].sess);
    for (int j = 0; j < SPARE_MAX; j++) g_spares[j].sess = NULL;
    stack_setup(&g_dial);
    __atomic_store_n(&g_own_fd, keep_own, __ATOMIC_RELEASE);
    rcv_window_set(keep_wnd);
    g_rcv_shift = keep_shift;
}

static void settle(void) {
    struct timespec ts = { 0, 30000000 };
    nanosleep(&ts, NULL);
}

static ssize_t srv_got(int s, unsigned char *b, size_t cap) {
    settle();
    return recv(s, b, cap, MSG_DONTWAIT);
}

static void t6_end(void) {
    while (g_live_n) conn_drop(&g_conns[g_live[0]]);
    dev_take();
}

static void t6_tcp_flow(void) {
    fake_new();
    dev_take();
    struct conn *c = p6_syn(CLI6, SRV6, 51000, NULL, 0);
    int n = dev_take();
    const unsigned char *p = g_pk[0];
    static const unsigned char mss[4] = { 2, 4, 0x05, 0xa0 };
    check(n == 1 && from6(0, SRV6, CLI6, 51000) && g_pk_n[0] == 64 && p[52] == 0x60 &&
              g_pk_k[0].tcp_flags == (TCP_SYN | TCP_ACK) && g_pk_k[0].seq == 1 &&
              g_pk_k[0].ack == 1001 && !memcmp(p + 60, mss, 4),
          "v6 SYN: one v6 SYN-ACK, seq 1, ack 1001, MSS 1440 only");

    static const unsigned char ws[4] = { 1, 3, 3, 7 };
    p6_ready(c, CLI6, SRV6, 51000);
    c = p6_syn(CLI6, SRV6, 51001, ws, 4);
    n = dev_take();
    const unsigned char want[8] = { 2, 4, 0x05, 0xa0, 1, 3, 3, g_rcv_shift };
    check(n == 1 && from6(0, SRV6, CLI6, 51001) && g_pk_n[0] == 68 && p[52] == 0x70 &&
              !memcmp(p + 60, want, 8),
          "v6 SYN with window scale: SYN-ACK carries MSS 1440, NOP, our shift");
    p6_ready(c, CLI6, SRV6, 51001);

    c = p6_open(CLI6, SRV6, 51002);
    check(c != NULL, "fixture: v6 connection opened");
    if (!c) return;
    int s = pm_srv_of(c);
    static unsigned char big[3000];
    for (size_t i = 0; i < sizeof big; i++) big[i] = (unsigned char)(i * 7 + 3);
    if (send(s, big, sizeof big, 0) != (ssize_t)sizeof big) check(0, "fixture: server send failed");
    settle();
    drain_conn(c, &g_tun);
    n = dev_take();
    int ok = n > 0 && n <= 16;
    size_t at = 0, most = 0;
    for (int i = 0; ok && i < n; i++) {
        size_t dn = g_pk_n[i] - g_pk_off[i];
        ok = from6(i, SRV6, CLI6, 51002) && g_pk_k[i].proto == 6 &&
             g_pk_k[i].tcp_flags == (TCP_ACK | TCP_PSH) && g_pk_k[i].seq == 2 + at &&
             g_pk_k[i].ack == 1001 && dn <= 1440 && at + dn <= sizeof big &&
             !memcmp(g_pk[i] + g_pk_off[i], big + at, dn);
        at += dn;
        if (dn > most) most = dn;
    }
    check(ok && at == sizeof big && most == 1440,
          "v6 data from the node: v6 segments of at most 1440 bytes, seq from 2, in order");

    p6_send(CLI6, SRV6, 51002, 1001, 3002, TCP_ACK | TCP_PSH | TCP_FIN, NULL, 0,
            (const unsigned char *)"hi", 2);
    n = dev_take();
    check(n == 1 && from6(0, SRV6, CLI6, 51002) && g_pk_k[0].tcp_flags == TCP_ACK &&
              g_pk_k[0].seq == 3002 && g_pk_k[0].ack == 1004,
          "v6 data with FIN from the client: v6 ACK of both");
    unsigned char got[16];
    check(srv_got(s, got, sizeof got) == 2 && !memcmp(got, "hi", 2),
          "v6 client data before its FIN reaches the node");

    shutdown(s, SHUT_WR);
    settle();
    drain_conn(c, &g_tun);
    pm_sweep();
    n = dev_take();
    check(n == 1 && from6(0, SRV6, CLI6, 51002) && g_pk_k[0].tcp_flags == (TCP_FIN | TCP_ACK) &&
              g_pk_k[0].seq == 3002 && g_pk_k[0].ack == 1004,
          "node closes a v6 flow: v6 FIN|ACK to the client");
    close(s);
}

static void t6_trailing_bytes_not_forwarded(void) {
    fake_new();
    dev_take();
    struct conn *c = p6_open(CLI6, SRV6, 51020);
    check(c != NULL, "fixture: v6 connection for trailing bytes opened");
    if (!c) return;
    unsigned char p[2048];
    size_t l = tcp6_build(p, sizeof p, CLI6, SRV6, 51020, 443, 1001, 2, TCP_ACK | TCP_PSH, 65535, NULL, 0,
                          (const unsigned char *)"data", 4);
    memcpy(p + l, "JUNK", 4);
    handle_packet(&g_tun, p, l + 4);
    up_flush(&g_tun);
    flush_acks(&g_tun);
    int n = dev_take();
    check(n == 1 && from6(0, SRV6, CLI6, 51020) && g_pk_k[0].ack == 1005,
          "v6 bytes past the payload length: not acknowledged");
    int s = pm_srv_of(c);
    unsigned char got[16];
    check(srv_got(s, got, sizeof got) == 4 && !memcmp(got, "data", 4),
          "v6 bytes past the payload length: only the payload reaches the node");
    close(s);
}

static void t6_fin_recent(void) {
    fake_new();
    dev_take();
    struct conn *c = p6_open(CLI6, SRV6, 51010);
    check(c != NULL, "fixture: v6 connection for fin_recent opened");
    if (!c) return;
    const unsigned char d[] = "data";
    p6_send(CLI6, SRV6, 51010, 1001, 2, TCP_ACK | TCP_PSH, NULL, 0, d, 4);
    int n = dev_take();
    check(n == 1 && from6(0, SRV6, CLI6, 51010) && g_pk_k[0].tcp_flags == TCP_ACK &&
              g_pk_k[0].ack == 1005,
          "v6 client data: v6 ACK of it");
    int s = pm_srv_of(c);
    unsigned char got[16];
    check(srv_got(s, got, sizeof got) == 4 && !memcmp(got, "data", 4),
          "v6 client data reaches the node");
    shutdown(s, SHUT_WR);
    settle();
    drain_conn(c, &g_tun);
    pm_sweep();
    n = dev_take();
    uint32_t fin_seq = g_pk_k[0].seq;
    check(n == 1 && from6(0, SRV6, CLI6, 51010) && (g_pk_k[0].tcp_flags & TCP_FIN) && fin_seq == 2,
          "v6 FIN to the client after the node closed");
    close(s);

    p6_send(CLI6, SRV6, 51010, 1005, fin_seq + 1, TCP_ACK, NULL, 0, NULL, 0);
    check(dev_take() == 0, "late v6 ACK of our FIN: taken silently");
    p6_send(CLI6, SRV6, 51010, 1005, fin_seq + 1, TCP_FIN | TCP_ACK, NULL, 0, NULL, 0);
    n = dev_take();
    check(n == 1 && from6(0, SRV6, CLI6, 51010) && g_pk_n[0] == 60 &&
              g_pk_k[0].tcp_flags == TCP_ACK && g_pk_k[0].seq == fin_seq + 1 &&
              g_pk_k[0].ack == 1006,
          "v6 FIN after ours: the fin_recent ACK is v6, ack of its seq + 1");

    p6_send(CLI6, SRV6, 51999, 5000, 777, TCP_ACK, NULL, 0, NULL, 0);
    n = dev_take();
    check(n == 1 && from6(0, SRV6, CLI6, 51999) && g_pk_n[0] == 60 &&
              g_pk_k[0].tcp_flags == TCP_RST && g_pk_k[0].seq == 777,
          "stray v6 ACK: v6 RST with seq = its ack");
}

static void t6_cut_resets(void) {
    fake_new();
    dev_take();
    struct conn *c = p6_open(CLI6, SRV6, 51020);
    check(c != NULL, "fixture: v6 connection for the cut opened");
    if (!c) return;
    pm_srv_rst(pm_srv_of(c));
    drain_conn(c, &g_tun);
    pm_sweep();
    int n = dev_take();
    int ok = n >= 1 && n <= 2;
    for (int i = 0; ok && i < n; i++)
        ok = from6(i, SRV6, CLI6, 51020) && g_pk_k[i].tcp_flags == (TCP_RST | TCP_ACK) &&
             g_pk_k[i].ack == 1001;
    struct flow_key k = key6(CLI6, SRV6, 51020);
    check(ok && !conn_find(&k), "v6 link cut: the client gets a v6 RST");
}

static void t6_udp(void) {
    fake_new();
    dev_take();
    memset(&g_fopen_key, 0, sizeof g_fopen_key);
    u6_send(CLI6, 52001, 53, "ping");
    struct flow_key k = key6(CLI6, SRV6, 52001);
    k.dport = 53;
    k.proto = 17;
    struct conn *c = conn_find(&k);
    check(c && c->is_udp && g_fopen_key.v6 == 1 && g_fopen_key.proto == 17 &&
              !memcmp(g_fopen_key.dst.b, SRV6, 16) && !memcmp(g_fopen_key.src.b, CLI6, 16) &&
              g_fopen_key.dport == 53,
          "v6 datagram: the dialer opens a UDP flow with the 16-byte destination");
    if (!c) return;
    for (int i = 0; i < 3000 && !__atomic_load_n(&c->done, __ATOMIC_ACQUIRE); i++) {
        struct timespec ts = { 0, 1000000 };
        nanosleep(&ts, NULL);
    }
    if (!__atomic_load_n(&c->done, __ATOMIC_ACQUIRE) || conn_ready(c, &g_tun)) {
        check(0, "fixture: v6 UDP flow did not become ready");
        return;
    }
    int s = pm_srv_of(c);
    unsigned char got[16];
    static const unsigned char framed[6] = { 0, 4, 'p', 'i', 'n', 'g' };
    check(srv_got(s, got, sizeof got) == 6 && !memcmp(got, framed, 6),
          "v6 datagram reaches the node");

    if (send(s, "pong", 4, 0) != 4) check(0, "fixture: server send failed");
    settle();
    drain_conn(c, &g_tun);
    int n = dev_take();
    const unsigned char *p = g_pk[0];
    check(n == 1 && (p[0] >> 4) == 6 && g_pk_k[0].v6 && g_pk_k[0].proto == 17 && g_pk_n[0] == 52 &&
              !memcmp(p + 8, SRV6, 16) && !memcmp(p + 24, CLI6, 16) && g_pk_k[0].sport == 53 &&
              g_pk_k[0].dport == 52001 && !memcmp(p + 48, "pong", 4) && sum6_ok(p, g_pk_n[0]),
          "reply on a v6 flow: v6 datagram to the client");

    static unsigned char big[1500];
    memset(big, 'z', sizeof big);
    if (send(s, big, sizeof big, 0) != (ssize_t)sizeof big) check(0, "fixture: server send failed");
    settle();
    drain_conn(c, &g_tun);
    check(dev_take() == 0, "1500-byte reply on a v6 flow: dropped, nothing written");
    if (send(s, "pong", 4, 0) != 4) check(0, "fixture: server send failed");
    settle();
    drain_conn(c, &g_tun);
    n = dev_take();
    check(n == 1 && g_pk_k[0].v6 && g_pk_k[0].proto == 17 && !memcmp(g_pk[0] + 48, "pong", 4) &&
              !c->srv_closed,
          "after a dropped 1500-byte reply the v6 flow still carries the next one");
    if (send(s, big, 1452, 0) != 1452) check(0, "fixture: server send failed");
    settle();
    drain_conn(c, &g_tun);
    n = dev_take();
    check(n == 1 && g_pk_n[0] == 1500 && g_pk_k[0].v6 && sum6_ok(g_pk[0], g_pk_n[0]),
          "1452-byte reply on a v6 flow: one full 1500-byte v6 packet");

    static const unsigned char odd[16] = { 0x20, 0x11, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    memset(&g_fopen_key, 0, sizeof g_fopen_key);
    u6_send(odd, 52002, 53, "ping");
    check(g_fopen_key.v6 == 1 && !memcmp(g_fopen_key.src.b, odd, 16) && g_fopen_key.sport == 52002,
          "v6 datagram whose bytes look like a v4 fragment is not taken for one");
    struct flow_key ko = key6(odd, SRV6, 52002);
    ko.dport = 53;
    ko.proto = 17;
    struct conn *co = conn_find(&ko);
    for (int i = 0; co && i < 3000 && !__atomic_load_n(&co->done, __ATOMIC_ACQUIRE); i++) {
        struct timespec ts = { 0, 1000000 };
        nanosleep(&ts, NULL);
    }
    if (co && conn_ready(co, &g_tun)) check(0, "fixture: the second v6 UDP flow did not open");
}

static void t6_refused_syn(void) {
    fake_new();
    dev_take();
    g_fopen_fail = 1;
    p6_send(CLI6, SRV6, 53001, 1000, 0, TCP_SYN, NULL, 0, NULL, 0);
    int n = dev_take();
    static const unsigned char want[60] = {
        0x60, 0, 0, 0, 0x00, 0x14, 0x06, 0x40,
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5,
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        0x01, 0xbb, 0xcf, 0x09, 0, 0, 0, 0, 0x00, 0x00, 0x03, 0xe9,
        0x50, 0x14, 0x00, 0x00, 0x7f, 0xab, 0x00, 0x00,
    };
    struct flow_key k = key6(CLI6, SRV6, 53001);
    check(n == 1 && g_pk_n[0] == 60 && !memcmp(g_pk[0], want, 60) && !conn_find(&k),
          "v6 SYN the dialer refuses: one v6 RST|ACK, seq 0, ack 1001, window 0");

    pm_send(53002, SRV_IP, 1000, 0, TCP_SYN, NULL, 0);
    struct flow_key k4 = pm_key(53002, SRV_IP);
    check(dev_take() == 0 && !conn_find(&k4), "v4 SYN the dialer refuses: nothing written");

    u6_send(CLI6, 53003, 53, "ping");
    check(dev_take() == 0, "v6 datagram the dialer refuses: nothing written");
    g_fopen_fail = 0;
}

static void t6_same_low_bytes(void) {
    fake_new();
    dev_take();
    unsigned char c6[16] = { 0 }, s6[16] = { 0 };
    uint32_t ci = CLI_IP, si = SRV_IP;
    memcpy(c6, &ci, 4);
    memcpy(s6, &si, 4);
    uint16_t sp = 0;
    for (uint32_t t = 1024; t < 65536 && !sp; t++) {
        struct flow_key k4 = pm_key((uint16_t)t, SRV_IP), k6 = key6(c6, s6, (uint16_t)t);
        if (flow_hash(&k4) == flow_hash(&k6)) sp = (uint16_t)t;
    }
    check(sp != 0, "fixture: a port where the v4 and the v6 key share a bucket");
    struct conn *a = pm_open(sp, SRV_IP);
    struct conn *b = p6_open(c6, s6, sp);
    check(a && b && a != b && !a->key.v6 && b->key.v6,
          "v4 and v6 SYN with the same address bytes: two connections");
    if (!a || !b) return;
    int sa = pm_srv_of(a), sb = pm_srv_of(b);
    pm_send(sp, SRV_IP, 1001, 2, TCP_ACK | TCP_PSH, (const unsigned char *)"four", 4);
    p6_send(c6, s6, sp, 1001, 2, TCP_ACK | TCP_PSH, NULL, 0, (const unsigned char *)"six!", 4);
    unsigned char ga[16], gb[16];
    ssize_t na = srv_got(sa, ga, sizeof ga), nb = recv(sb, gb, sizeof gb, MSG_DONTWAIT);
    check(na == 4 && !memcmp(ga, "four", 4) && nb == 4 && !memcmp(gb, "six!", 4),
          "same address bytes: client data goes to its own flow's node");
    dev_take();
    if (send(sa, "AAAA", 4, 0) != 4 || send(sb, "BBBB", 4, 0) != 4) check(0, "fixture: send failed");
    settle();
    drain_conn(a, &g_tun);
    drain_conn(b, &g_tun);
    int n = dev_take(), v4 = 0, v6 = 0;
    for (int i = 0; i < n && i < 16; i++) {
        const unsigned char *d = g_pk[i] + g_pk_off[i];
        size_t dn = g_pk_n[i] - g_pk_off[i];
        if ((g_pk[i][0] >> 4) == 4 && !g_pk_k[i].v6 && dn == 4 && !memcmp(d, "AAAA", 4)) v4++;
        if (from6(i, s6, c6, sp) && dn == 4 && !memcmp(d, "BBBB", 4)) v6++;
    }
    check(n == 2 && v4 == 1 && v6 == 1, "same address bytes: node data goes to its own family");

    pm_send(sp, SRV_IP, 1005, a->our_seq, TCP_ACK, NULL, 0);
    p6_send(c6, s6, sp, 1005, b->our_seq, TCP_ACK, NULL, 0, NULL, 0);
    dev_take();
    shutdown(sa, SHUT_WR);
    settle();
    drain_conn(a, &g_tun);
    pm_sweep();
    n = dev_take();
    uint32_t fin4 = g_pk_k[0].seq;
    check(n == 1 && !g_pk_k[0].v6 && (g_pk_k[0].tcp_flags & TCP_FIN),
          "same address bytes: the v4 flow closes with a v4 FIN");
    conn_drop(b);
    p6_send(c6, s6, sp, 1005, fin4 + 1, TCP_ACK, NULL, 0, NULL, 0);
    n = dev_take();
    check(n == 1 && from6(0, s6, c6, sp) && g_pk_k[0].tcp_flags == TCP_RST &&
              g_pk_k[0].seq == fin4 + 1,
          "same address bytes: a v6 ACK of the v4 FIN is a stranger's, RST");
}

struct mss_rd { int n, extra; size_t len[64]; unsigned char head[64][80]; };

static void *mss_reader(void *arg) {
    struct mss_rd *r = arg;
    static unsigned char b[70000];
    struct pollfd p = { .fd = g_dev_peer, .events = POLLIN };
    while (poll(&p, 1, 300) > 0) {
        ssize_t got = recv(g_dev_peer, b, sizeof b, MSG_DONTWAIT);
        if (got <= 0) continue;
        if (r->n < 64) {
            r->len[r->n] = (size_t)got;
            memcpy(r->head[r->n], b, got < 80 ? (size_t)got : 80);
        }
        r->n++;
    }
    return NULL;
}

static unsigned char g_mss_buf[20000];

static int mss_emit(struct conn *c, size_t n, struct mss_rd *r) {
    memset(r, 0, sizeof *r);
    for (size_t i = 0; i < n; i++) g_mss_buf[i] = (unsigned char)(i * 13 + 5);
    pthread_t t;
    if (pthread_create(&t, NULL, mss_reader, r) != 0) return -1;
    int rc = c ? emit_to_client(c, &g_tun, g_mss_buf, n) : -1;
    pthread_join(t, NULL);
    unsigned char b[2048];
    while (recv(g_dev_peer, b, sizeof b, MSG_DONTWAIT) > 0) r->extra++;
    return rc;
}

static int mss_sizes(const struct mss_rd *r, size_t hdr, const size_t *want, int n) {
    if (r->n != n || r->extra) return 0;
    for (int i = 0; i < n; i++)
        if (r->len[i] != hdr + want[i]) return 0;
    return 1;
}

static unsigned vnet_gso_size(const unsigned char *raw) {
    uint16_t v;
    memcpy(&v, raw + 4, 2);
    return v;
}

static struct conn *mss_open4(uint16_t sport, unsigned syn_mss) {
    g_syn_mss = syn_mss;
    struct conn *c = pm_open(sport, SRV_IP);
    g_syn_mss = 1460;
    return c;
}

static struct conn *mss_open6(uint16_t sport, unsigned syn_mss) {
    g_syn6_mss = syn_mss;
    struct conn *c = p6_open(CLI6, SRV6, sport);
    g_syn6_mss = 1440;
    return c;
}

static void t_mss_from_syn(void) {
    fake_new();
    dev_take();
    struct mss_rd r;
    int rc = mss_emit(mss_open4(41000, 1200), 20000, &r);
    size_t want[17];
    for (int i = 0; i < 16; i++) want[i] = 1200;
    want[16] = 800;
    /* catches: one constant MSS for every client */
    check(rc == 0 && mss_sizes(&r, 40, want, 17),
          "SYN MSS 1200: 20000 bytes go out as 16 segments of 1200 and one of 800");
    t6_end();
}

static void t_mss_from_syn_gso(void) {
    fake_new();
    dev_take();
    struct conn *c = mss_open4(41001, 1200);
    g_tun.gso = 1;
    uint16_t s = g_ip_id;
    struct mss_rd r;
    int rc = mss_emit(c, 20000, &r);
    g_tun.gso = 0;
    size_t want[2] = { 16384, 3616 };
    /* catches: a writer that ignores the connection's MSS, or a write rounded to a multiple of it */
    check(rc == 0 && mss_sizes(&r, 10 + 40, want, 2) && vnet_gso_size(r.head[0]) == 1200 &&
              vnet_gso_size(r.head[1]) == 1200,
          "SYN MSS 1200 with offload: writes of 16384 and 3616, both split by 1200");
    /* catches: the id count and the split taking different MSS values */
    check(r.n == 2 && ((r.head[0][14] << 8) | r.head[0][15]) == (uint16_t)(s + 1) &&
              ((r.head[1][14] << 8) | r.head[1][15]) == (uint16_t)(s + 15) &&
              g_ip_id == (uint16_t)(s + 18),
          "MSS 1200 offload writes carry s+1 and s+15, the counter ends at s+18");
    t6_end();
}

static void t_mss_from_syn_gso6(void) {
    fake_new();
    dev_take();
    struct conn *c = mss_open6(52003, 1200);
    g_tun.gso = 1;
    struct mss_rd r;
    int rc = mss_emit(c, 20000, &r);
    g_tun.gso = 0;
    size_t want[2] = { 16384, 3616 };
    /* catches: the IPv6 writer split by the constant, not the connection's MSS */
    check(rc == 0 && mss_sizes(&r, 10 + 60, want, 2) && vnet_gso_size(r.head[0]) == 1200 &&
              vnet_gso_size(r.head[1]) == 1200,
          "IPv6 SYN MSS 1200 with offload: writes of 16384 and 3616, both split by 1200");
    t6_end();
}

static void t_mss_default(void) {
    fake_new();
    dev_take();
    struct mss_rd r;
    int rc = mss_emit(mss_open4(41002, 0), 1200, &r);
    size_t w4[3] = { 536, 536, 128 };
    /* catches: an IPv4 SYN without MSS taken as 1460, or as the IPv6 default */
    check(rc == 0 && mss_sizes(&r, 40, w4, 3), "IPv4 SYN without MSS: 1200 bytes as 536 + 536 + 128");
    rc = mss_emit(mss_open6(52000, 0), 1300, &r);
    size_t w6[2] = { 1220, 80 };
    /* catches: an IPv6 SYN without MSS taken as 1440, or as the IPv4 default */
    check(rc == 0 && mss_sizes(&r, 60, w6, 2), "IPv6 SYN without MSS: 1300 bytes as 1220 + 80");
    t6_end();
}

static void t_mss_clamp(void) {
    fake_new();
    dev_take();
    struct mss_rd r;
    int rc = mss_emit(mss_open4(41003, 9000), 3000, &r);
    size_t w4[3] = { 1460, 1460, 80 };
    /* catches: no upper bound on an IPv4 client's MSS */
    check(rc == 0 && mss_sizes(&r, 40, w4, 3), "IPv4 SYN MSS 9000: 3000 bytes as 1460 + 1460 + 80");
    rc = mss_emit(mss_open6(52001, 9000), 3000, &r);
    size_t w6[3] = { 1440, 1440, 120 };
    /* catches: the IPv4 bound used for IPv6 */
    check(rc == 0 && mss_sizes(&r, 60, w6, 3), "IPv6 SYN MSS 9000: 3000 bytes as 1440 + 1440 + 120");
    size_t lo[4] = { 64, 64, 64, 8 };
    rc = mss_emit(mss_open4(41004, 10), 200, &r);
    /* catches: no lower bound on an IPv4 client's MSS */
    check(rc == 0 && mss_sizes(&r, 40, lo, 4), "IPv4 SYN MSS 10: 200 bytes as 64 + 64 + 64 + 8");
    rc = mss_emit(mss_open6(52002, 10), 200, &r);
    /* catches: no lower bound on an IPv6 client's MSS */
    check(rc == 0 && mss_sizes(&r, 60, lo, 4), "IPv6 SYN MSS 10: 200 bytes as 64 + 64 + 64 + 8");
    t6_end();
}

static void t_mss_retransmit(void) {
    fake_new();
    dev_take();
    struct conn *c = mss_open4(41005, 1200);
    struct mss_rd r;
    int rc = mss_emit(c, 3000, &r);
    unsigned char b[70000];
    ssize_t n = -1;
    if (c) {
        rtx_resend(c, &g_tun, "test");
        n = recv(g_dev_peer, b, sizeof b, MSG_DONTWAIT);
    }
    struct flow_key k;
    size_t off;
    /* catches: a resend sized apart from the connection's MSS */
    check(rc == 0 && r.n == 3 && n == 40 + 1200 && ip_parse(b, (size_t)n, &k, &off) == 0 && k.seq == 2,
          "SYN MSS 1200: a resend without offload is one segment of 1200 from seq 2");
    t6_end();

    fake_new();
    dev_take();
    c = mss_open4(41006, 1200);
    g_tun.gso = 1;
    rc = mss_emit(c, 20000, &r);
    n = -1;
    if (c) {
        rtx_resend(c, &g_tun, "test");
        n = recv(g_dev_peer, b, sizeof b, MSG_DONTWAIT);
    }
    g_tun.gso = 0;
    /* catches: a resend with offload split by a constant MSS */
    check(rc == 0 && r.n == 2 && n == 10 + 40 + 16384 && vnet_gso_size(b) == 1200,
          "SYN MSS 1200: a resend with offload is 16384 bytes split by 1200");
    t6_end();
}

static void stats_turn(void *arg) {
    struct loop *L = arg;
    L->stats_at = now_ns() - 3000000000ull;
    loop_turn(L, 0);
}

static void t_mss_trace(void) {
    fake_new();
    dev_take();
    g_stats = 1;
    worker_init(0);
    struct conn *a = mss_open4(41007, 1200);
    struct conn *b = mss_open4(41008, 1400);
    struct loop L;
    int ok = 0;
    if (a && b && loop_open(&L, &g_tun, 0) == 0) {
        ok = stderr_has(stats_turn, &L, "client MSS 1200..1400");
        loop_close(&L);
    }
    g_stats = 0;
    /* catches: a trace that shows the constant, or one connection's MSS for both ends */
    check(ok, "tun-stats with clients of MSS 1200 and 1400 says client MSS 1200..1400");
    t6_end();
}

static void mss_part(void) {
    t_mss_from_syn();
    t_mss_from_syn_gso();
    t_mss_from_syn_gso6();
    t_mss_default();
    t_mss_clamp();
    t_mss_retransmit();
    t_mss_trace();
}

static int g_rd_connects;
static int g_rd_fd_first = -1;
static int g_rd_fd_second = -1;
static int g_rd_redial;
static int g_rd_hold;
static int g_rd_in_connect;

static int rd_connect_count(void) {
    return __atomic_load_n(&g_rd_connects, __ATOMIC_RELAXED);
}

static int rd_connect(const void *ctx, void *sess, int t) {
    (void)t;
    const struct fnode *n = ctx;
    struct fsess *s = sess;
    if (!n->alive) return TR_ECONNECT;
    __atomic_store_n(&g_rd_in_connect, 1, __ATOMIC_RELEASE);
    while (__atomic_load_n(&g_rd_hold, __ATOMIC_ACQUIRE)) {
        struct timespec tick = { 0, 1000000L };
        nanosleep(&tick, NULL);
    }
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(g_lport) };
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (fd < 0 || connect(fd, (struct sockaddr *)&sa, sizeof sa) != 0) {
        if (fd >= 0) close(fd);
        return TR_ECONNECT;
    }
    int a = accept(g_lfd, NULL, NULL);
    pthread_mutex_lock(&g_srv_mu);
    g_srv_node[g_srv_n] = n;
    g_srv[g_srv_n++] = a;
    pthread_mutex_unlock(&g_srv_mu);
    if (s->fd >= 0 && s->fd != fd && dup2(fd, s->fd) == s->fd) {
        close(fd);
        fd = s->fd;
    }
    s->fd = fd;
    int k = __atomic_add_fetch(&g_rd_connects, 1, __ATOMIC_SEQ_CST);
    if (k == 1) g_rd_fd_first = fd;
    else if (k == 2) g_rd_fd_second = fd;
    return 0;
}

static int rd_read(void *sess, unsigned char *buf, size_t cap, const unsigned char **data, size_t *got) {
    struct fsess *s = sess;
    *got = 0;
    if (__atomic_exchange_n(&g_rd_redial, 0, __ATOMIC_ACQ_REL)) return SEND_REDIAL;
    ssize_t r = recv(s->fd, buf, cap, MSG_DONTWAIT);
    if (r > 0) { *data = buf; *got = (size_t)r; return 0; }
    return -1;
}

static const struct dialer_ops rd_ops = {
    .name = "redial", .caps = DC_PRECONNECT, .sess_size = sizeof(struct fsess),
    .peer = f_peer, .describe = f_describe, .strerror = f_strerror, .connect = rd_connect,
    .take = f_take, .close = f_close, .clear = f_clear, .fd = f_fd, .has_data = f_has_data,
    .flow_open = f_flow_open, .send = f_send, .dgram_frame = f_dgram_frame, .read = rd_read,
    .deliver = f_deliver, .lost = f_lost, .set_host = f_set_host,
};

static void t_rotated_fd_rearm(void) {
    static struct dialer rd = { .ops = &rd_ops, .ctx = &g_fn[0], .silence_s = 20 };
    while (g_conns && g_live_n) conn_drop(&g_conns[g_live[0]]);
    g_spare_want = 0;
    __atomic_store_n(&g_rd_connects, 0, __ATOMIC_RELAXED);
    g_rd_fd_first = g_rd_fd_second = -1;
    __atomic_store_n(&g_rd_redial, 0, __ATOMIC_RELEASE);
    stack_setup(&rd);

    struct conn *c = pm_open(50040, 0x0a0a0a0du);
    if (!c) {
        check(0, "rotated fd: fixture connection did not open");
        stack_setup(&g_dial);
        return;
    }
    struct loop L;
    if (loop_open(&L, &g_tun, 0) != 0) {
        check(0, "rotated fd: fixture loop");
        while (g_live_n) conn_drop(&g_conns[g_live[0]]);
        stack_setup(&g_dial);
        return;
    }
    loop_turn(&L, 0);
    int fd0 = c->fd;

    g_epctl_n = 0;
    __atomic_store_n(&g_epctl_on, 1, __ATOMIC_RELEASE);
    __atomic_store_n(&g_rd_in_connect, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_rd_hold, 1, __ATOMIC_RELEASE);
    __atomic_store_n(&g_rd_redial, 1, __ATOMIC_RELEASE);
    drain_conn(c, &g_tun);
    check(c->pending && c->fd < 0,
          "rotated fd: a read that asks to re-dial re-submits the conn (pending, fd cleared)");

    for (int i = 0; i < 2000 && !__atomic_load_n(&g_rd_in_connect, __ATOMIC_ACQUIRE); i++) {
        struct timespec ts = { 0, 1000000 };
        nanosleep(&ts, NULL);
    }
    check(__atomic_load_n(&g_rd_in_connect, __ATOMIC_ACQUIRE),
          "rotated fd: the connector picked up the re-dial job");
    for (int i = 0; i < 60; i++) loop_turn(&L, 1);
    check(c->pending && c->fd < 0 && rd_connect_count() == 1,
          "rotated fd: conn_ready waits for the re-connect to finish, not a stale done");

    __atomic_store_n(&g_rd_hold, 0, __ATOMIC_RELEASE);
    for (int i = 0; i < 3000 && c->pending; i++) loop_turn(&L, 1);
    check(!c->pending, "rotated fd: the re-dial completed");
    loop_turn(&L, 0);
    __atomic_store_n(&g_epctl_on, 0, __ATOMIC_RELEASE);

    int fd1 = c->fd;
    check(rd_connect_count() == 2, "rotated fd: the dialer was asked to connect a second time");
    check(fd0 >= 0 && fd1 == fd0, "rotated fd: the re-dial reused the same fd number");

    int add = 0, badmod = 0;
    for (int i = 0; i < g_epctl_n; i++) {
        if (g_epctl[i].fd != fd1) continue;
        if (g_epctl[i].op == EPOLL_CTL_ADD && g_epctl[i].rc == 0) add = 1;
        if (g_epctl[i].op == EPOLL_CTL_MOD) badmod = 1;
    }
    check(add && !badmod,
          "rotated fd: the reused fd is re-armed with a fresh EPOLL_CTL_ADD, not a stale MOD");

    unsigned uto = 0;
    socklen_t l = sizeof uto;
    getsockopt(c->fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &uto, &l);
    check(uto == 20000, "rotated fd: silence re-applied on the fresh fd");

    while (g_live_n) conn_drop(&g_conns[g_live[0]]);
    loop_close(&L);
    stack_setup(&g_dial);
    dev_drain(NULL);
}

static unsigned char g_tk_log[512];
static size_t g_tk_n;
static int g_tk_sends;
static int g_tk_at;
static int g_tk_fired;
static int g_tk_armed;
static int g_tk_empty;
static int g_tk_fin;

static int tk_send(const void *ctx, void *sess, const struct flow_key *k, int udp, const unsigned char *d,
                   size_t n) {
    (void)ctx;
    (void)sess;
    (void)k;
    (void)udp;
    if (!n) {
        if (g_tk_empty && !g_tk_fired) g_tk_armed = 1;
        return SEND_OK;
    }
    if (g_tk_n + n <= sizeof g_tk_log) memcpy(g_tk_log + g_tk_n, d, n);
    g_tk_n += n;
    g_tk_sends++;
    if (!g_tk_fired && g_tk_sends == g_tk_at) g_tk_armed = 1;
    return SEND_OK;
}

static int tk_finish(const void *ctx, void *sess) {
    (void)ctx;
    (void)sess;
    g_tk_fin++;
    return SEND_OK;
}

static int tk_due(void *sess, uint64_t now, int *next_ms) {
    (void)sess;
    (void)now;
    *next_ms = -1;
    if (!g_tk_armed) return SEND_OK;
    g_tk_armed = 0;
    g_tk_fired = 1;
    return SEND_REDIAL;
}

static const struct dialer_ops tk_ops = {
    .name = "taken", .caps = DC_PRECONNECT, .sess_size = sizeof(struct fsess),
    .peer = f_peer, .describe = f_describe, .strerror = f_strerror, .connect = rd_connect,
    .take = f_take, .close = f_close, .clear = f_clear, .fd = f_fd, .has_data = f_has_data,
    .flow_open = f_flow_open, .send = tk_send, .due = tk_due, .dgram_frame = f_dgram_frame, .read = f_read,
    .deliver = f_deliver, .lost = f_lost, .set_host = f_set_host, .finish = tk_finish,
};
static struct dialer g_tk_dl = { .ops = &tk_ops, .ctx = &g_fn[0], .silence_s = 20 };

static void tk_arm(int at) {
    while (g_conns && g_live_n) conn_drop(&g_conns[g_live[0]]);
    g_spare_want = 0;
    __atomic_store_n(&g_rd_connects, 0, __ATOMIC_RELAXED);
    g_rd_fd_first = g_rd_fd_second = -1;
    __atomic_store_n(&g_rd_hold, 0, __ATOMIC_RELEASE);
    g_tk_n = 0;
    g_tk_sends = 0;
    g_tk_at = at;
    g_tk_fired = 0;
    g_tk_armed = 0;
    g_tk_empty = 0;
    g_tk_fin = 0;
    memset(g_tk_log, 0, sizeof g_tk_log);
    stack_setup(&g_tk_dl);
}

static int tk_ready(struct conn *c) {
    for (int i = 0; i < 3000 && !__atomic_load_n(&c->done, __ATOMIC_ACQUIRE); i++) {
        struct timespec ts = { 0, 1000000 };
        nanosleep(&ts, NULL);
    }
    return __atomic_load_n(&c->done, __ATOMIC_ACQUIRE) && conn_ready(c, &g_tun) == 0;
}

static void tk_msg(unsigned char *m, size_t n) {
    for (size_t i = 0; i < n; i++) m[i] = (unsigned char)(i < 100 ? 'h' + i % 7 : 'X' + i % 3);
}

static void tk_tun_case(int fin) {
    const uint16_t sport = (uint16_t)(fin ? 50061 : 50060);
    const uint32_t dst = 0x0a0a0a1du;
    unsigned char msg[150];
    tk_msg(msg, sizeof msg);
    tk_arm(2);
    struct conn *c = pm_open(sport, dst);
    if (!c) {
        check(0, "taken once: fixture connection did not open");
        stack_setup(&g_dial);
        return;
    }
    dev_drain(NULL);
    unsigned char xf = (unsigned char)(TCP_ACK | TCP_PSH | (fin ? TCP_FIN : 0));
    pm_send(sport, dst, 1001, 2, TCP_ACK | TCP_PSH, msg, 100);
    pm_send(sport, dst, 1101, 2, xf, msg + 100, 50);
    int redialed = c->pending && g_tk_fired;
    flush_acks(&g_tun);
    struct flow_key last;
    memset(&last, 0, sizeof last);
    int n = dev_drain(&last);
    uint32_t want = 1151u + (fin ? 1u : 0u);
    if (last.ack >= 1001 && last.ack < 1151)
        pm_send(sport, dst, last.ack, 2, xf, msg + (last.ack - 1001), 1151 - last.ack);
    int ready = tk_ready(c);
    struct flow_key k = pm_key(sport, dst);
    int alive = conn_find(&k) == c && !c->pending;
    char what[160];
    snprintf(what, sizeof what,
             "a redial asked right after the dialer took X%s: ACK %u covers it, the dialer holds 150 bytes once",
             fin ? " with FIN" : "", (unsigned)want);
    check(redialed && n == 1 && last.ack == want && !(last.tcp_flags & TCP_RST) && ready && alive &&
              g_tk_n == 150 && !memcmp(g_tk_log, msg, 150) && rd_connect_count() == 2,
          what);
    if (last.ack != want || g_tk_n != 150)
        fprintf(stderr, "  ack %u (want %u), dialer bytes %zu, connects %d\n", (unsigned)last.ack, (unsigned)want,
                g_tk_n, rd_connect_count());
    if (fin && alive) {
        g_now_ns = now_ns();
        int gone = conn_deadlines(c, &g_tun, g_now_ns);
        if (!gone) gone = conn_deadlines(c, &g_tun, g_now_ns);
        check(!gone && g_tk_fin == 1 && c->fin_up, "  the FIN taken with X reaches the dialer once the redial is done");
    }
    while (g_live_n) conn_drop(&g_conns[g_live[0]]);
    stack_setup(&g_dial);
    dev_drain(NULL);
}

static void t_post_hello_bytes_at_trial_deadline_are_taken_once(void) {
    tk_tun_case(0);
    tk_tun_case(1);
}

static void t_early_bytes_at_trial_deadline_are_taken_once(void) {
    const uint16_t sport = 50062;
    const uint32_t dst = 0x0a0a0a1eu;
    unsigned char msg[150];
    tk_msg(msg, sizeof msg);
    tk_arm(1);
    pm_send(sport, dst, 1000, 0, TCP_SYN, NULL, 0);
    struct flow_key k = pm_key(sport, dst);
    struct conn *c = conn_find(&k);
    if (!c || !c->pending) {
        check(0, "early taken once: fixture connection did not start");
        stack_setup(&g_dial);
        return;
    }
    pm_send(sport, dst, 1001, 2, TCP_ACK | TCP_PSH, msg, 100);
    int held = c->early_n == 100 && c->client_seq == 1101;
    int first = tk_ready(c);
    int redialed = c->pending && g_tk_fired && g_tk_n == 100;
    int second = tk_ready(c);
    check(held && first && redialed && second && conn_find(&k) == c && !c->early && g_tk_n == 100 &&
              !memcmp(g_tk_log, msg, 100) && rd_connect_count() == 2,
          "early data the dialer took before asking a redial is not sent again after it");
    if (g_tk_n != 100) fprintf(stderr, "  dialer bytes %zu, connects %d\n", g_tk_n, rd_connect_count());
    while (g_live_n) conn_drop(&g_conns[g_live[0]]);
    stack_setup(&g_dial);
    dev_drain(NULL);
}

static void t_taken_datagrams_go_once_and_a_fresh_one_keeps_the_flow(void) {
    tk_arm(1);
    u6_send(CLI6, 52061, 53, "ping");
    struct flow_key k = key6(CLI6, SRV6, 52061);
    k.dport = 53;
    k.proto = 17;
    struct conn *c = conn_find(&k);
    if (!c || !c->pending) {
        check(0, "datagrams taken once: fixture flow did not start");
        stack_setup(&g_dial);
        return;
    }
    int first = tk_ready(c);
    int redialed = c->pending && g_tk_fired && g_tk_n == 6;
    int second = tk_ready(c);
    static const unsigned char ping[6] = { 0, 4, 'p', 'i', 'n', 'g' };
    check(first && redialed && second && conn_find(&k) == c && !c->early && g_tk_n == 6 &&
              !memcmp(g_tk_log, ping, 6),
          "a held datagram the dialer took before asking a redial is not sent again after it");
    if (g_tk_n != 6) fprintf(stderr, "  dialer bytes %zu, connects %d\n", g_tk_n, rd_connect_count());
    g_tk_n = 0;
    g_tk_sends = 0;
    g_tk_at = 1;
    g_tk_fired = 0;
    g_tk_armed = 0;
    u6_send(CLI6, 52061, 53, "pong");
    static const unsigned char pong[6] = { 0, 4, 'p', 'o', 'n', 'g' };
    int kept = conn_find(&k) == c && c->pending;
    check(g_tk_fired && kept && g_tk_n == 6 && !memcmp(g_tk_log, pong, 6),
          "a fresh datagram the dialer took before asking a redial keeps the flow, redialing");
    int again = tk_ready(c);
    check(again && conn_find(&k) == c && !c->pending && g_tk_n == 6 && !memcmp(g_tk_log, pong, 6),
          "  and the fresh datagram is not sent again after the redial");
    while (g_live_n) conn_drop(&g_conns[g_live[0]]);
    stack_setup(&g_dial);
    dev_drain(NULL);
}

static size_t tk_up_write(const void *ctx, void *sess) {
    (void)ctx;
    (void)sess;
    return 50;
}

static void t_a_taken_redial_stops_the_gathered_pieces(void) {
    static struct dialer_ops ops;
    ops = tk_ops;
    ops.up_write = tk_up_write;
    static struct dialer dl = { .ops = &ops, .ctx = &g_fn[0], .silence_s = 20 };
    const uint16_t sport = 50064;
    const uint32_t dst = 0x0a0a0a21u;
    unsigned char msg[150];
    tk_msg(msg, sizeof msg);
    tk_arm(1);
    stack_setup(&dl);
    struct conn *c = pm_open(sport, dst);
    if (!c) {
        check(0, "gathered pieces: fixture connection did not open");
        stack_setup(&g_dial);
        return;
    }
    dev_drain(NULL);
    pm_send(sport, dst, 1001, 2, TCP_ACK | TCP_PSH, msg, 150);
    int sends = g_tk_sends, pend = c->pending;
    uint32_t seq = c->client_seq;
    flush_acks(&g_tun);
    struct flow_key last;
    memset(&last, 0, sizeof last);
    int n = dev_drain(&last);
    check(g_tk_fired && sends == 1 && pend && seq == 1051 && n == 1 && last.ack == 1051 && g_tk_n == 50 &&
              !memcmp(g_tk_log, msg, 50),
          "a redial asked at the first 50-byte piece: only that piece is acknowledged, the other 100 bytes wait");
    if (last.ack >= 1001 && last.ack < 1151)
        pm_send(sport, dst, last.ack, 2, TCP_ACK | TCP_PSH, msg + (last.ack - 1001), 1151 - last.ack);
    int ready = tk_ready(c);
    check(ready && !c->pending && g_tk_n == 150 && !memcmp(g_tk_log, msg, 150),
          "  the client's resend of the other 100 bytes reaches the dialer after the redial, once");
    while (g_live_n) conn_drop(&g_conns[g_live[0]]);
    stack_setup(&g_dial);
    dev_drain(NULL);
}

static void t_server_first_send_at_a_redial_stops_the_deadlines(void) {
    const uint16_t sport = 50063;
    const uint32_t dst = 0x0a0a0a20u;
    tk_arm(0);
    struct conn *c = pm_open(sport, dst);
    if (!c) {
        check(0, "server first redial: fixture connection did not open");
        stack_setup(&g_dial);
        return;
    }
    pm_send(sport, dst, 1001, 2, TCP_ACK | TCP_FIN, NULL, 0);
    g_tk_empty = 1;
    int fixture = c->client_fin && !c->sent_any && !c->early && c->estab_ns;
    uint64_t at = c->estab_ns + (SERVER_FIRST_MS + 1) * 1000000ull;
    int gone = conn_deadlines(c, &g_tun, at);
    check(fixture && !gone && g_tk_fired && c->pending && !c->fw_again && g_tk_fin == 0 && g_tk_n == 0,
          "a redial asked after the server-first empty send ends the deadline pass: no retry flag, no FIN to the dialer");
    tk_ready(c);
    while (g_live_n) conn_drop(&g_conns[g_live[0]]);
    stack_setup(&g_dial);
    dev_drain(NULL);
}

static int g_df_connects;
static size_t g_df_seen;
static int g_df_slow_ms;

static int df_connect(const void *ctx, void *sess, int t) {
    struct fsess *s = sess;
    if (!__atomic_load_n(&g_tk_fired, __ATOMIC_ACQUIRE)) {
        s->fd = -1;
        __atomic_add_fetch(&g_df_connects, 1, __ATOMIC_SEQ_CST);
        return 0;
    }
    __atomic_store_n(&g_df_seen, g_tk_n, __ATOMIC_RELEASE);
    __atomic_add_fetch(&g_df_connects, 1, __ATOMIC_SEQ_CST);
    int slow = __atomic_load_n(&g_df_slow_ms, __ATOMIC_ACQUIRE);
    if (slow) usleep((useconds_t)slow * 1000);
    return rd_connect(ctx, sess, t);
}

static int df_send(const void *ctx, void *sess, const struct flow_key *k, int udp, const unsigned char *d,
                   size_t n) {
    struct fsess *s = sess;
    if (s->fd >= 0 || !n) return tk_send(ctx, sess, k, udp, d, n);
    tk_send(ctx, sess, k, udp, d, n);
    if (g_tk_n < 100) return SEND_OK;
    __atomic_store_n(&g_tk_fired, 1, __ATOMIC_RELEASE);
    return SEND_REDIAL_TAKEN;
}

static const struct dialer_ops df_ops = {
    .name = "deferred", .sess_size = sizeof(struct fsess),
    .peer = f_peer, .describe = f_describe, .strerror = f_strerror, .connect = df_connect,
    .take = f_take, .close = f_close, .clear = f_clear, .fd = f_fd, .has_data = f_has_data,
    .flow_open = f_flow_open, .send = df_send, .dgram_frame = f_dgram_frame, .read = f_read,
    .deliver = f_deliver, .lost = f_lost, .set_host = f_set_host,
};
static struct dialer g_df_dl = { .ops = &df_ops, .ctx = &g_fn[0], .silence_s = 20 };

static void df_arm(void) {
    tk_arm(0);
    g_df_connects = 0;
    g_df_seen = 0;
    g_df_slow_ms = 0;
    stack_setup(&g_df_dl);
}

static int df_epctl_bad(void) {
    int bad = 0;
    for (int i = 0; i < g_epctl_n; i++) bad += g_epctl[i].fd < 0;
    return bad;
}

static void t_a_deferred_session_takes_bytes_before_its_socket(void) {
    const uint16_t sport = 50070;
    const uint32_t dst = 0x0a0a0a2au;
    unsigned char msg[150];
    tk_msg(msg, sizeof msg);
    df_arm();
    struct conn *c = pm_open(sport, dst);
    struct loop L;
    if (!c || loop_open(&L, &g_tun, 0) != 0) {
        check(0, "deferred: fixture connection did not open");
        while (g_live_n) conn_drop(&g_conns[g_live[0]]);
        stack_setup(&g_dial);
        return;
    }
    dev_drain(NULL);
    g_epctl_n = 0;
    __atomic_store_n(&g_epctl_on, 1, __ATOMIC_RELEASE);
    loop_turn(&L, 0);
    loop_turn(&L, 0);
    int deferred = c->fd < 0 && !c->pending && g_df_connects == 1;
    pm_send(sport, dst, 1001, 2, TCP_ACK | TCP_PSH, msg, 60);
    loop_turn(&L, 0);
    int held = !c->pending && g_tk_n == 60 && !g_tk_fired;
    pm_send(sport, dst, 1061, 2, TCP_ACK | TCP_PSH, msg + 60, 40);
    int redialed = c->pending && g_tk_fired && g_tk_n == 100;
    pm_send(sport, dst, 1101, 2, TCP_ACK | TCP_PSH, msg + 100, 50);
    flush_acks(&g_tun);
    struct flow_key last;
    memset(&last, 0, sizeof last);
    dev_drain(&last);
    if (last.ack >= 1001 && last.ack < 1151)
        pm_send(sport, dst, last.ack, 2, TCP_ACK | TCP_PSH, msg + (last.ack - 1001), 1151 - last.ack);
    int ready = tk_ready(c);
    for (int i = 0; i < 5; i++) loop_turn(&L, 0);
    flush_acks(&g_tun);
    struct flow_key fin;
    memset(&fin, 0, sizeof fin);
    dev_drain(&fin);
    __atomic_store_n(&g_epctl_on, 0, __ATOMIC_RELEASE);
    int bad = df_epctl_bad();
    struct flow_key k = pm_key(sport, dst);
    check(deferred && held && redialed && ready && conn_find(&k) == c && !c->pending && c->fd >= 0 &&
              g_df_connects == 2 && g_df_seen == 100 && g_tk_n == 150 && !memcmp(g_tk_log, msg, 150) &&
              (fin.ack == 1151 || last.ack == 1151) && !(last.tcp_flags & TCP_RST) && !(fin.tcp_flags & TCP_RST) &&
              bad == 0,
          "a deferred session takes the hello before its socket: ACKed, one redial, its connect sees 100 bytes once");
    if (bad || g_tk_n != 150 || g_df_seen != 100)
        fprintf(stderr, "  epoll_ctl on fd -1: %d, dialer bytes %zu, seen at connect %zu, connects %d\n", bad, g_tk_n,
                g_df_seen, g_df_connects);
    while (g_live_n) conn_drop(&g_conns[g_live[0]]);
    loop_close(&L);
    stack_setup(&g_dial);
    dev_drain(NULL);
}

#define US_A 0x216433c6u
#define US_B 0x226433c6u
#define US_C 0x237100cbu
#define US_D 0x247100cbu
#define US_CALLS 32
struct us_call {
    struct flow_key k;
    char d[16];
};
static struct us_call g_us_calls[US_CALLS];
static int g_us_n, g_us_sends, g_us_at, g_us_rc, g_us_named, g_us_asked;
static union fk_addr g_us_from;
static uint8_t g_us_from6;
static uint16_t g_us_port;

static int us_send(const void *ctx, void *sess, const struct flow_key *k, int udp, const unsigned char *d, size_t n) {
    int rc = ++g_us_sends == g_us_at ? g_us_rc : SEND_OK;
    if (rc == SEND_AGAIN || rc == SEND_REDIAL) return rc;
    if (udp && n >= 2 && g_us_n < US_CALLS) {
        struct us_call *u = &g_us_calls[g_us_n++];
        memset(u, 0, sizeof *u);
        u->k = *k;
        memcpy(u->d, d + 2, n - 2 < sizeof u->d ? n - 2 : sizeof u->d - 1);
    }
    return rc == SEND_OK ? f_send(ctx, sess, k, udp, d, n) : rc;
}

static int us_sender(const void *sess, union fk_addr *a, uint8_t *v6, uint16_t *port) {
    (void)sess;
    g_us_asked++;
    if (!g_us_named) return 0;
    *a = g_us_from;
    *v6 = g_us_from6;
    *port = g_us_port;
    return 1;
}

static const struct dialer_ops us_ops = {
    .name = "senders", .caps = DC_PRECONNECT, .sess_size = sizeof(struct fsess),
    .peer = f_peer, .describe = f_describe, .strerror = f_strerror, .connect = rd_connect,
    .take = f_take, .close = f_close, .clear = f_clear, .fd = f_fd, .has_data = f_has_data,
    .flow_open = f_flow_open, .send = us_send, .dgram_frame = f_dgram_frame, .read = f_read,
    .deliver = f_deliver, .lost = f_lost, .set_host = f_set_host, .sender = us_sender,
};

static const struct pool_proto us_proto = { .ops = &us_ops, .probe = f_probe, .svc = f_svc, .name = f_name };

static void us_reset(void) {
    __atomic_store_n(&g_share_over, 0, __ATOMIC_RELAXED);
    g_us_n = g_us_sends = g_us_at = g_us_named = g_us_asked = 0;
}

static void us_new(void) {
    static struct dialer d = { .ops = &us_ops, .ctx = &g_fn[0], .silence_s = 20 };
    while (g_conns && g_live_n) conn_drop(&g_conns[g_live[0]]);
    g_spare_want = 0;
    srv_reset();
    us_reset();
    stack_setup(&d);
    dev_take();
}

static void us_end(void) {
    while (g_live_n) conn_drop(&g_conns[g_live[0]]);
    us_reset();
    stack_setup(&g_dial);
    dev_take();
}

static void us_say(uint32_t a, int v6, uint16_t port) {
    memset(&g_us_from, 0, sizeof g_us_from);
    g_us_from.v4 = a;
    g_us_from6 = (uint8_t)v6;
    g_us_port = port;
    g_us_named = 1;
}

static void u4_send(uint16_t sport, uint32_t dst, uint16_t dport, const char *d) {
    unsigned char p[128] = { 0x45 };
    uint32_t src = CLI_IP;
    size_t n = strlen(d);
    p[3] = (unsigned char)(28 + n);
    p[8] = 64;
    p[9] = 17;
    memcpy(p + 12, &src, 4);
    memcpy(p + 16, &dst, 4);
    p[20] = (unsigned char)(sport >> 8); p[21] = (unsigned char)sport;
    p[22] = (unsigned char)(dport >> 8); p[23] = (unsigned char)dport;
    p[25] = (unsigned char)(8 + n);
    memcpy(p + 28, d, n);
    handle_packet(&g_tun, p, 28 + n);
}

static int us_links(uint16_t sport) {
    int n = 0;
    for (int li = 0; li < g_live_n; li++) {
        const struct conn *c = &g_conns[g_live[li]];
        n += c->is_udp && c->key.sport == sport;
    }
    return n;
}

static struct conn *us_newest(void) { return g_live_n ? &g_conns[g_live[g_live_n - 1]] : NULL; }

static struct conn *us_open(uint16_t sport, uint32_t dst, uint16_t dport, const char *d) {
    int n0 = g_live_n;
    u4_send(sport, dst, dport, d);
    struct conn *c = us_newest();
    return g_live_n == n0 + 1 && c->pending && tk_ready(c) ? c : NULL;
}

static int us_sent(int i, uint32_t dst, uint16_t dport, const char *d) {
    const struct us_call *u = &g_us_calls[i];
    return i < g_us_n && u->k.dst.v4 == dst && u->k.dport == dport && !strcmp(u->d, d);
}

static int us_answer(struct conn *c, const char *d) {
    int s = pm_srv_of(c);
    if (s < 0 || send(s, d, strlen(d), MSG_NOSIGNAL) != (ssize_t)strlen(d)) check(0, "fixture: the node's answer");
    settle();
    drain_conn(c, &g_tun);
    return dev_take();
}

static int us_heard(uint32_t src, uint16_t sport, uint16_t cport, const char *d) {
    const struct flow_key *k = &g_pk_k[0];
    return !k->v6 && k->proto == 17 && k->src.v4 == src && k->sport == sport && k->dst.v4 == CLI_IP &&
           k->dport == cport && g_pk_n[0] == 28 + strlen(d) && !memcmp(g_pk[0] + 28, d, strlen(d));
}

static void t_a_second_destination_opens_no_link(void) {
    us_new();
    struct conn *c = us_open(40100, US_A, 5000, "one");
    u4_send(40100, US_B, 6000, "two");
    u4_send(40100, US_A, 5001, "three");
    check(c && us_links(40100) == 1 && us_sent(0, US_A, 5000, "one") && us_sent(1, US_B, 6000, "two") &&
              us_sent(2, US_A, 5001, "three") && g_us_n == 3 && g_us_calls[0].k.shared == 1 && g_fopen_key.shared == 1,
          "another address, then another port, from one UDP source: the same link, each datagram for its own");
    u4_send(40100, US_A, 5002, "port");
    check(c && us_links(40100) == 1 && us_sent(3, US_A, 5002, "port"), "  only the port changes: it goes to the new one");
    struct conn *o = us_open(40101, US_A, 5000, "four");
    check(o && o != c && us_links(40101) == 1 && us_links(40100) == 1, "  another source port has a link of its own");
    us_end();
}

static void t_an_answer_comes_from_its_sender(void) {
    us_new();
    struct conn *c = us_open(40110, US_A, 5000, "one");
    if (!c) { check(0, "fixture: a shared source"); us_end(); return; }
    u4_send(40110, US_B, 6000, "two");
    us_say(US_A, 0, 5000);
    int n = us_answer(c, "from-a");
    check(n == 1 && us_heard(US_A, 5000, 40110, "from-a"), "the answer of the earlier address comes from that address");
    us_say(US_B, 0, 6000);
    n = us_answer(c, "from-b");
    check(n == 1 && us_heard(US_B, 6000, 40110, "from-b"), "  the next one from the other");
    us_say(US_C, 0, 7000);
    n = us_answer(c, "from-c");
    check(n == 1 && us_heard(US_C, 7000, 40110, "from-c"), "  and one of an address never asked is written as well");
    us_end();
}

static void t_held_datagrams_keep_their_destinations(void) {
    us_new();
    u4_send(40120, US_A, 5000, "one");
    u4_send(40120, US_B, 6000, "two");
    u4_send(40120, US_C, 7000, "three");
    struct conn *c = us_newest();
    int held = us_links(40120) == 1 && c->pending && g_us_n == 0;
    check(held && tk_ready(c) && g_us_n == 3 && us_sent(0, US_A, 5000, "one") && us_sent(1, US_B, 6000, "two") &&
              us_sent(2, US_C, 7000, "three"),
          "three addresses while the link opens: each held datagram leaves for its own, in order");

    static const struct { int rc; const char *what; } rows[2] = {
        { SEND_REDIAL, "a redial at the second held datagram: it and the rest go to their addresses over the new link" },
        { SEND_REDIAL_TAKEN, "a redial after the second was taken: the third goes to its address over the new link" },
    };
    for (int r = 0; r < 2; r++) {
        us_new();
        g_us_at = 2;
        g_us_rc = rows[r].rc;
        u4_send(40121, US_A, 5000, "one");
        u4_send(40121, US_B, 6000, "two");
        u4_send(40121, US_C, 7000, "three");
        c = us_newest();
        int first = c && tk_ready(c) && c->pending && g_us_n == 1 + r;
        u4_send(40121, US_D, 8000, "four");
        check(first && us_links(40121) == 1 && tk_ready(c) && g_us_n == 4 && us_sent(0, US_A, 5000, "one") &&
                  us_sent(1, US_B, 6000, "two") && us_sent(2, US_C, 7000, "three") && us_sent(3, US_D, 8000, "four"),
              rows[r].what);
    }

    us_new();
    g_us_at = 2;
    g_us_rc = SEND_AGAIN;
    u4_send(40122, US_A, 5000, "one");
    u4_send(40122, US_B, 6000, "two");
    c = us_newest();
    int tail = c && tk_ready(c) && !c->pending && g_us_n == 1;
    u4_send(40122, US_C, 7000, "three");
    check(tail && g_us_n == 3 && us_sent(1, US_B, 6000, "two") && us_sent(2, US_C, 7000, "three"),
          "a fresh datagram behind a held one: both leave for their own addresses");
    us_end();
}

static void t_dns_and_quic_have_records_of_their_own(void) {
    us_new();
    static const struct { uint32_t dst; uint16_t port; } rows[5] = {
        { US_A, 5000 }, { US_A, 53 }, { US_A, 443 }, { US_B, 53 }, { US_B, 443 },
    };
    struct conn *c[5];
    int ok = 1;
    for (int i = 0; i < 5; i++) {
        c[i] = us_open(40130, rows[i].dst, rows[i].port, "x");
        ok &= c[i] && us_sent(i, rows[i].dst, rows[i].port, "x") && g_us_calls[i].k.shared == (i == 0);
    }
    u4_send(40130, US_B, 5000, "y");
    u4_send(40130, US_A, 443, "z");
    check(ok && us_links(40130) == 5 && us_sent(5, US_B, 5000, "y") && us_sent(6, US_A, 443, "z"),
          "ports 53 and 443 of one source: a record per address, beside the one the rest share");
    us_say(US_C, 0, 7000);
    int n = ok ? us_answer(c[2], "quic") : 0;
    check(n == 1 && us_heard(US_A, 443, 40130, "quic") && g_us_asked == 0,
          "  their answers come from their address, the dialer is not asked for a sender");
    us_end();
}

static void t_a_private_address_has_a_link_of_its_own(void) {
    static const struct { const char *a; int shares; } rows[] = {
        { "9.255.255.255", 1 }, { "10.0.0.0", 0 }, { "10.255.255.255", 0 }, { "11.0.0.0", 1 },
        { "100.63.255.255", 1 }, { "100.64.0.0", 0 }, { "100.127.255.255", 0 }, { "100.128.0.0", 1 },
        { "126.255.255.255", 1 }, { "127.0.0.0", 0 }, { "127.255.255.255", 0 }, { "128.0.0.0", 1 },
        { "169.253.255.255", 1 }, { "169.254.0.0", 0 }, { "169.254.255.255", 0 }, { "169.255.0.0", 1 },
        { "172.15.255.255", 1 }, { "172.16.0.0", 0 }, { "172.31.255.255", 0 }, { "172.32.0.0", 1 },
        { "192.167.255.255", 1 }, { "192.168.0.0", 0 }, { "192.168.255.255", 0 }, { "192.169.0.0", 1 },
        { "101.64.0.1", 1 }, { "170.254.0.1", 1 }, { "173.16.0.1", 1 }, { "193.168.0.1", 1 },
        { "fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", 1 }, { "fc00::", 0 },
        { "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", 0 }, { "fe00::", 1 },
        { "fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff", 1 }, { "fe80::", 0 },
        { "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff", 0 }, { "fec0::", 1 },
        { "0a00::1", 1 }, { "7f00::1", 1 }, { "ac10::1", 1 }, { "c0a8::1", 1 }, { "6440::1", 1 }, { "a9fe::1", 1 },
        { "252.0.0.1", 1 }, { "254.128.0.1", 1 },
    };
    us_new();
    for (size_t i = 0; i < sizeof rows / sizeof rows[0]; i++) {
        struct flow_key k;
        char what[128];
        memset(&k, 0, sizeof k);
        k.v6 = strchr(rows[i].a, ':') != NULL;
        k.proto = 17;
        k.sport = k.dport = 5000;
        inet_pton(k.v6 ? AF_INET6 : AF_INET, rows[i].a, k.dst.b);
        snprintf(what, sizeof what, "%s: %s", rows[i].a, rows[i].shares ? "shares its source's link" : "a link of its own");
        check(udp_shares(&k) == rows[i].shares, what);
    }
    const uint32_t lan = htonl(0xc0a80105u), lan2 = htonl(0xc0a80106u);
    struct conn *p = us_open(40135, lan, 5000, "lan"), *c = us_open(40135, US_A, 5000, "one"), *q = us_open(40135, lan2, 5000, "lan2");
    u4_send(40135, US_B, 6000, "two");
    u4_send(40135, lan, 5000, "again");
    check(p && c && q && us_links(40135) == 3 && g_us_n == 5 && !g_us_calls[0].k.shared && g_us_calls[1].k.shared &&
              !g_us_calls[2].k.shared && us_sent(3, US_B, 6000, "two") && g_us_calls[3].k.shared &&
              us_sent(4, lan, 5000, "again") && !g_us_calls[4].k.shared,
          "one source to two LAN addresses and two public ones: a link per LAN address, one for the public two");
    us_end();
}

static void t_an_answer_of_the_other_family_is_dropped(void) {
    us_new();
    struct conn *c = us_open(40140, US_A, 5000, "one");
    if (!c) { check(0, "fixture: a shared source"); us_end(); return; }
    int keep = g_stats;
    g_stats = 1;
    uint64_t d0 = g_st.udp_drops;
    us_say(US_B, 1, 6000);
    int n = us_answer(c, "six");
    check(n == 0 && g_st.udp_drops == d0 + 1, "an IPv6 sender's answer to an IPv4 client: dropped and counted");
    us_say(US_B, 0, 6000);
    n = us_answer(c, "four");
    check(n == 1 && us_heard(US_B, 6000, 40140, "four"), "  the link lives on, the next IPv4 one is written");

    u6_send(CLI6, 40141, 5000, "ping");
    struct conn *s = us_newest();
    if (s == c || !tk_ready(s)) { check(0, "fixture: a shared IPv6 source"); g_stats = keep; us_end(); return; }
    n = us_answer(s, "four");
    check(n == 0 && g_st.udp_drops == d0 + 2, "an IPv4 sender's answer to an IPv6 client: dropped and counted");
    g_stats = keep;
    memcpy(g_us_from.b, CLI6, 16);
    g_us_from.b[15] = 0x77;
    g_us_from6 = 1;
    n = us_answer(s, "six");
    check(n == 1 && g_pk_k[0].v6 && !memcmp(g_pk_k[0].src.b, g_us_from.b, 16) && g_pk_k[0].sport == 6000 &&
              !memcmp(g_pk_k[0].dst.b, CLI6, 16) && g_pk_k[0].dport == 40141 && !memcmp(g_pk[0] + 48, "six", 3),
          "  an IPv6 one comes from its sender");
    us_end();
}

struct us_reply { struct conn *c; const char *d; int n; };
static void us_answer_to(void *arg) {
    struct us_reply *r = arg;
    r->n = us_answer(r->c, r->d);
}

static uint32_t us_same_bucket(uint16_t sport, uint16_t dport) {
    struct flow_key s, k;
    memset(&s, 0, sizeof s);
    s.src.v4 = CLI_IP;
    s.sport = sport;
    s.dport = dport;
    s.proto = 17;
    k = s;
    s.shared = 1;
    for (uint32_t i = 1; i < 1000000; i++) {
        k.dst.v4 = htonl(0xcb000000u | i);
        if (flow_hash(&k) == flow_hash(&s)) return k.dst.v4;
    }
    return 0;
}

static void t_a_sender_that_is_no_host(void) {
    static const struct { const char *a; int v6, heard; const char *what; } rows[] = {
        { "0.0.0.0", 0, 1, "a sender 0.0.0.0 is no name: the last address answers" },
        { "127.0.0.1", 0, 0, "a loopback sender: dropped" },
        { "239.1.2.3", 0, 0, "a multicast sender: dropped" },
        { "255.255.255.255", 0, 0, "a broadcast sender: dropped" },
        { "223.255.255.1", 0, 2, "the last unicast range is written" },
        { "::", 1, 1, "a sender :: is no name: the last address answers" },
        { "::1", 1, 0, "an IPv6 loopback sender: dropped" },
        { "ff02::1", 1, 0, "an IPv6 multicast sender: dropped" },
        { "fd00::1", 1, 2, "an IPv6 unicast sender is written" },
    };
    int keep = g_stats;
    g_stats = 1;
    for (size_t i = 0; i < sizeof rows / sizeof rows[0]; i++) {
        us_new();
        int v6 = rows[i].v6;
        if (v6) u6_send(CLI6, 40145, 5000, "one");
        else u4_send(40145, US_A, 5000, "one");
        struct conn *c = us_newest();
        if (!c || !tk_ready(c)) { check(0, "fixture: a shared source"); break; }
        union fk_addr asked = c->key.dst, from = { 0 };
        inet_pton(v6 ? AF_INET6 : AF_INET, rows[i].a, from.b);
        us_say(0, v6, 6000);
        g_us_from = from;
        uint64_t d0 = g_st.udp_drops;
        int n = us_answer(c, "ans");
        const struct flow_key *k = &g_pk_k[0];
        check(rows[i].heard ? n == 1 && g_st.udp_drops == d0 && fk_same_addr(&k->src, rows[i].heard == 1 ? &asked : &from) &&
                                  k->sport == (rows[i].heard == 1 ? 5000 : 6000)
                            : n == 0 && g_st.udp_drops == d0 + 1,
              rows[i].what);
    }
    us_new();
    struct conn *c = us_open(40146, US_A, 5000, "one");
    us_say(US_B, 0, 0);
    int n = c ? us_answer(c, "ans") : 0;
    check(n == 1 && us_heard(US_A, 5000, 40146, "ans"), "a sender with port 0 is no name");
    g_stats = keep;
    us_end();
}

static void t_the_hold_keeps_whole_datagrams(void) {
    us_new();
    char d[75];
    memset(d, 'h', 74);
    d[74] = 0;
    for (int i = 0; i < 200; i++) u4_send(40125, US_A, (uint16_t)(5000 + i), d);
    struct conn *c = us_newest();
    check(c && c->pending && sizeof(struct held_dgram) == 24 && c->early_n == 81 * (24 + 2 + 74),
          "datagrams past the hold are dropped whole, no header is left without its body");
    g_us_n = 0;
    check(c && tk_ready(c) && c->used && us_links(40125) == 1, "  the held ones leave and the link lives");
    us_end();
}

static void t_a_nameless_answer_ends_sharing(void) {
    static const char said[] = "tunnel: a node does not name the senders of UDP answers — a link per address from now on\n";
    char err[4096];
    us_new();
    uint32_t a = us_same_bucket(40150, 5000);
    struct conn *c = us_open(40150, a, 5000, "one");
    if (!a || !c) { check(0, "fixture: a shared source"); us_end(); return; }
    struct us_reply r = { c, "alone", 0 };
    stderr_of(us_answer_to, &r, err, sizeof err);
    int alone = r.n == 1 && us_heard(a, 5000, 40150, "alone") && !strstr(err, "senders of UDP");
    u4_send(40150, US_B, 6000, "two");
    check(alone && us_links(40150) == 1, "a nameless answer with one address asked: from that address, sharing goes on");
    u4_send(40150, a, 5000, "three");
    r.d = "which";
    stderr_of(us_answer_to, &r, err, sizeof err);
    const char *at = strstr(err, said);
    check(r.n == 1 && us_heard(a, 5000, 40150, "which") && at && !strstr(at + 1, said),
          "with two asked: from the last address, and the log says once that sharing ends");
    struct conn *n1 = us_open(40150, a, 5000, "four"), *n2 = us_open(40150, US_C, 7000, "five");
    check(n1 && n2 && n1 != c && n2 != c && us_links(40150) == 3 && g_us_n == 5 && !g_us_calls[3].k.shared &&
              us_sent(3, a, 5000, "four") && us_sent(4, US_C, 7000, "five"),
          "after it each address opens a link of its own, the last one asked too");
    stderr_of(us_answer_to, &r, err, sizeof err);
    check(r.n == 1 && us_heard(a, 5000, 40150, "which") && !strstr(err, "senders of UDP"),
          "  the old link still delivers and nothing is said again");
    if (!n1 || !n2) { us_end(); return; }
    conn_drop(c);
    int left = 0;
    for (int b = 0; b < CONN_BUCKETS; b++)
        for (int i = g_bucket[b]; i >= 0 && left < 100; i = g_conns[i].hnext) left++;
    u4_send(40150, a, 5000, "six");
    u4_send(40150, US_C, 7000, "seven");
    check(left == 2 && us_links(40150) == 2 && us_sent(5, a, 5000, "six") && us_sent(6, US_C, 7000, "seven"),
          "the old link freed: the hash holds the two others and finds them");
    us_end();
}

#define US_NO_ANSWER "tunnel: node h0 closed a UDP link without one answer, it may refuse UDP"

static void us_hang_up(void *arg) {
    struct conn *c = arg;
    int s = pm_srv_of(c);
    if (s >= 0) shutdown(s, SHUT_RDWR);
    settle();
    drain_conn(c, &g_tun);
    conn_deadlines(c, &g_tun, g_now_ns);
}

static void t_a_link_closed_without_an_answer_is_said(void) {
    static const struct { uint16_t dport; int answer, wait, said; const char *more, *what; } rows[] = {
        { 5000, 0, 0, 1, "\n", "a node closes a shared UDP link that brought no answer: one line names it" },
        { 5000, 0, 55, 0, "", "  a second within the minute is held" },
        { 5000, 0, 61, 1, " (1 more since the last)\n", "  the next minute's line tells of the held one" },
        { 5000, 1, 61, 0, "", "  a link that brought an answer: not a word" },
        { 5000, 2, 61, 0, "", "  nor one whose only answer was not for this client's family" },
        { 443, 0, 61, 0, "", "  nor a link of one address" },
    };
    char err[4096];
    memset(&g_silent_said, 0, sizeof g_silent_said);
    us_new();
    for (size_t i = 0; i < sizeof rows / sizeof rows[0]; i++) {
        uint16_t sport = (uint16_t)(40170 + i);
        struct conn *c = us_open(sport, US_A, rows[i].dport, "one");
        if (!c) { check(0, "fixture: a UDP link"); break; }
        if (rows[i].answer) {
            us_say(US_A, rows[i].answer == 2, 5000);
            int n = us_answer(c, "ans");
            check(n == (rows[i].answer == 1), "fixture: the answer");
        }
        unsigned nx = atomic_load(&g_silent_said.next);
        if (nx) atomic_store(&g_silent_said.next, nx - (unsigned)rows[i].wait);
        stderr_of(us_hang_up, c, err, sizeof err);
        const char *at = strstr(err, US_NO_ANSWER);
        check(us_links(sport) == 0 && (rows[i].said ? at && !strncmp(at + strlen(US_NO_ANSWER), rows[i].more, strlen(rows[i].more))
                                                    : !strstr(err, "without one answer")),
              rows[i].what);
    }
    memset(&g_silent_said, 0, sizeof g_silent_said);
    us_end();
}

static void t_a_desync_tunnel_has_a_record_per_flow(void) {
    static struct dialer_ops ops;
    static struct dialer d = { .ops = &ops, .ctx = &g_fn[0], .silence_s = 20 };
    ops = us_ops;
    ops.sender = NULL;
    us_new();
    stack_setup(&d);
    struct conn *a = us_open(40160, US_A, 5000, "one"), *b = us_open(40160, US_B, 5000, "two");
    u4_send(40160, US_A, 5000, "three");
    check(a && b && us_links(40160) == 2 && g_us_n == 3 && !g_us_calls[0].k.shared && us_sent(2, US_A, 5000, "three"),
          "a dialer that cannot name senders, as the desync one: a record per address");
    int n = b ? us_answer(a, "from-a") : 0;
    check(n == 1 && us_heard(US_A, 5000, 40160, "from-a"), "  and each answers from its own");
    us_end();
}

static int fake_listener_open(void) {
    for (int i = 0; i < FN_N; i++) {
        snprintf(g_fn[i].name, sizeof g_fn[i].name, "n%d", i);
        snprintf(g_fn[i].host, sizeof g_fn[i].host, "h%d", i);
        g_fn[i].alive = 1;
    }
    g_lfd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa = { .sin_family = AF_INET };
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t sl = sizeof sa;
    if (g_lfd < 0 || bind(g_lfd, (struct sockaddr *)&sa, sizeof sa) != 0 || listen(g_lfd, 64) != 0 ||
        getsockname(g_lfd, (struct sockaddr *)&sa, &sl) != 0) return 2;
    g_lport = ntohs(sa.sin_port);
    return 0;
}

static int stack_part(void) {
    signal(SIGPIPE, SIG_IGN);
    if (fake_listener_open() != 0) return 2;
    dev_drain(NULL);
    t_stack_abort();
    t_stack_clean_close_then_rst();
    t_bytes_tun();
    t_ack_paced();
    t6_tcp_flow();
    t6_end();
    t6_trailing_bytes_not_forwarded();
    t6_fin_recent();
    t6_end();
    t6_cut_resets();
    t6_end();
    t6_udp();
    t6_end();
    t6_refused_syn();
    t6_end();
    t6_same_low_bytes();
    t6_end();
    t_rotated_fd_rearm();
    t_post_hello_bytes_at_trial_deadline_are_taken_once();
    t_early_bytes_at_trial_deadline_are_taken_once();
    t_server_first_send_at_a_redial_stops_the_deadlines();
    t_a_taken_redial_stops_the_gathered_pieces();
    t_taken_datagrams_go_once_and_a_fresh_one_keeps_the_flow();
    t_a_deferred_session_takes_bytes_before_its_socket();
    t_a_second_destination_opens_no_link();
    t_an_answer_comes_from_its_sender();
    t_held_datagrams_keep_their_destinations();
    t_dns_and_quic_have_records_of_their_own();
    t_a_private_address_has_a_link_of_its_own();
    t_an_answer_of_the_other_family_is_dropped();
    t_a_sender_that_is_no_host();
    t_the_hold_keeps_whole_datagrams();
    t_a_nameless_answer_ends_sharing();
    t_a_link_closed_without_an_answer_is_said();
    t_a_desync_tunnel_has_a_record_per_flow();
    mss_part();
    pool_part();
    return 0;
}

struct odent { uint16_t cport; struct cm_addr a; uint16_t p; };
static struct odent g_od[1024];
static int g_od_n;
static struct loop g_L;
static int g_kport;

int getsockopt(int fd, int level, int opt, void *val, socklen_t *len) {
    static int (*real)(int, int, int, void *, socklen_t *);
    if (!real) real = (int (*)(int, int, int, void *, socklen_t *))dlsym(RTLD_NEXT, "getsockopt");
    if ((level != SOL_IP && level != SOL_IPV6) || opt != 80) return real(fd, level, opt, val, len);
    struct sockaddr_in6 p;
    socklen_t pl = sizeof p, need = level == SOL_IP ? sizeof(struct sockaddr_in) : sizeof p;
    if (getpeername(fd, (struct sockaddr *)&p, &pl) == 0 && *len >= need)
        for (int i = g_od_n - 1; i >= 0; i--) {
            const struct odent *e = &g_od[i];
            if (e->cport != ntohs(p.sin6_port) || cm_is_v4(&e->a) != (level == SOL_IP)) continue;
            struct sockaddr_in o4 = { .sin_family = AF_INET, .sin_port = htons(e->p) };
            struct sockaddr_in6 o6 = { .sin6_family = AF_INET6, .sin6_port = htons(e->p) };
            memcpy(&o4.sin_addr, e->a.b + 12, 4);
            memcpy(&o6.sin6_addr, e->a.b, 16);
            memcpy(val, level == SOL_IP ? (void *)&o4 : (void *)&o6, need);
            *len = need;
            return 0;
        }
    errno = ENOENT;
    return -1;
}

static uint32_t ip4(int a, int b, int c, int d) {
    return htonl((uint32_t)a << 24 | (uint32_t)b << 16 | (uint32_t)c << 8 | (uint32_t)d);
}

static int k_sock_to(const struct cm_addr *a, uint16_t p, int reg) {
    int v4 = cm_is_v4(a), fd = socket(v4 ? AF_INET : AF_INET6, SOCK_STREAM, 0);
    struct sockaddr_in6 me = { .sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT };
    struct sockaddr_in me4 = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t ml = v4 ? sizeof me4 : sizeof me;
    if (v4) memcpy(&me, &me4, sizeof me4);
    if (fd < 0) return -1;
    if (bind(fd, (struct sockaddr *)&me, ml) != 0 || getsockname(fd, (struct sockaddr *)&me, &ml) != 0) {
        close(fd);
        return -1;
    }
    if (reg && g_od_n < 1024) g_od[g_od_n++] = (struct odent){ ntohs(me.sin6_port), *a, p };
    return fd;
}

static int k_sock(uint32_t a, uint16_t p, int reg) {
    struct cm_addr to = cm_v4(a);
    return k_sock_to(&to, p, reg);
}

static int k_connect(int fd) {
    struct sockaddr_in6 to;
    socklen_t tl = sizeof to;
    if (fd < 0 || getsockname(fd, (struct sockaddr *)&to, &tl) != 0) return -1;
    to.sin6_port = htons((uint16_t)g_kport);
    return connect(fd, (struct sockaddr *)&to, tl) == 0 ? fd : -1;
}

static int k6_dial(const struct cm_addr *a, uint16_t p, int reg) {
    int fd = k_sock_to(a, p, reg);
    if (fd >= 0 && k_connect(fd) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int k_dial(uint32_t a, uint16_t p, int reg) {
    int fd = k_sock(a, p, reg);
    if (fd >= 0 && k_connect(fd) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void spin(int n) {
    for (int i = 0; i < n; i++) loop_turn(&g_L, 10);
}

static int k_seen(int fd) {
    char b;
    ssize_t r = recv(fd, &b, 1, MSG_DONTWAIT | MSG_PEEK);
    if (r > 0) return 'D';
    if (r == 0) return 'F';
    if (errno == ECONNRESET) return 'R';
    return errno == EAGAIN || errno == EWOULDBLOCK ? 'W' : 'E';
}

static int k_wait(int fd, int turns) {
    for (int i = 0; i < turns; i++) {
        loop_turn(&g_L, 10);
        int s = k_seen(fd);
        if (s != 'W') return s;
    }
    return 'W';
}

static struct conn *k_conn_of(int fd) {
    struct sockaddr_in6 me;
    socklen_t ml = sizeof me;
    if (fd < 0 || getsockname(fd, (struct sockaddr *)&me, &ml) != 0) return NULL;
    for (int li = 0; li < g_live_n; li++) {
        struct conn *c = &g_conns[g_live[li]];
        if (c->sock && c->key.sport == ntohs(me.sin6_port) &&
            (me.sin6_family == AF_INET6) == !memcmp(c->key.src.b, &in6addr_loopback, 16)) return c;
    }
    return NULL;
}

static struct conn *k_ready(int fd, int turns) {
    for (int i = 0; i < turns; i++) {
        loop_turn(&g_L, 10);
        struct conn *c = k_conn_of(fd);
        if (c && !c->pending && c->fd >= 0) return c;
    }
    return NULL;
}

static void k_reset(void) {
    for (int i = 0; i < 300; i++) {
        int p = 0;
        for (int li = 0; li < g_live_n; li++) p += g_conns[g_live[li]].pending;
        if (!p) break;
        loop_turn(&g_L, 10);
    }
    while (g_park_n) sock_rst(park_take(g_park_n - 1).fd);
    while (g_live_n) conn_drop(&g_conns[g_live[0]]);
    g_od_n = 0;
    loop_turn(&g_L, 0);
}

static void k_cmd(const char *body, int close_cmd) {
    FILE *f = fmemopen((void *)body, strlen(body), "r");
    char *line = NULL;
    size_t cap = 0;
    if (!f) return;
    if (close_cmd) ctlmap_read_close(f, &line, &cap);
    else ctlmap_read_cmd(f, &line, &cap, 0);
    free(line);
    fclose(f);
}

static int g_out_save = -1, g_out_pipe[2];
static void out_start(void) {
    fflush(stdout);
    if (pipe(g_out_pipe) != 0) return;
    g_out_save = dup(1);
    dup2(g_out_pipe[1], 1);
    ctl_init(1);
}
static void out_end(char *buf, size_t cap) {
    ctl_init(0);
    dup2(g_out_save, 1);
    close(g_out_save);
    close(g_out_pipe[1]);
    ssize_t r = read(g_out_pipe[0], buf, cap - 1);
    close(g_out_pipe[0]);
    buf[r > 0 ? r : 0] = 0;
}

static int count_of(const char *hay, const char *needle) {
    int n = 0;
    for (const char *p = hay; (p = strstr(p, needle)) != NULL; p += strlen(needle)) n++;
    return n;
}

static const unsigned char g_uuid_b[16] = { 0x8f, 0x7d, 0x3b, 0x1a, 0x2c, 0x4e, 0x4f, 0x60,
                                            0x9a, 0x81, 0xb5, 0xd7, 0xe6, 0xc3, 0x01, 0x24 };

static size_t host_header(struct vl_sess *s, const char *host, int reopen, unsigned char *w, size_t cap) {
    char flow[sizeof g_node.flow];
    memcpy(flow, g_node.flow, sizeof flow);
    g_node.flow[0] = 0;
    struct flow_key k = cli_key();
    k.dst.v4 = ip4(93, 184, 216, 34);
    k.dport = 8443;
    memset(s, 0, offsetof(struct vl_sess, dg));
    s->t.link.fd = -1;
    vless_dialer.clear(s);
    vless_dialer.flow_open(&g_node, s, &k, 0, 0);
    vless_dialer.set_host(s, host);
    if (reopen) {
        vless_dialer.clear(s);
        vless_dialer.flow_open(&g_node, s, &k, 0, 0);
    }
    g_send_rc = 0;
    g_send_hold = 0;
    g_send_again_n = 0;
    g_wire_on = 1;
    g_wire_n = 0;
    g_wlog_n = 0;
    size_t n = 0;
    if (vless_dialer.send(&g_node, s, &k, 0, NULL, 0) == SEND_OK)
        for (int i = 0; i < g_wlog_n; i++)
            if (g_wlog[i].t == &s->t && n + g_wlog[i].n <= cap) {
                memcpy(w + n, g_wire + g_wlog[i].off, g_wlog[i].n);
                n += g_wlog[i].n;
            }
    g_wire_on = 0;
    memcpy(g_node.flow, flow, sizeof flow);
    return n;
}

/* Catches a host dropped from the request or sent with the wrong address type, length or port. */
static void t_host_is_atyp_domain(void) {
    static struct vl_sess s;
    unsigned char w[512], want[34] = { 0 };
    memcpy(want + 1, g_uuid_b, 16);
    want[17] = 0;
    want[18] = 1;
    want[19] = 0x20;
    want[20] = 0xfb;
    want[21] = 2;
    want[22] = 11;
    memcpy(want + 23, "example.com", 11);
    size_t n = host_header(&s, "example.com", 0, w, sizeof w);
    check(n == sizeof want && !memcmp(w, want, sizeof want),
          "a host goes as ATYP 2: length 11, example.com, port 8443");
}

static int ipv4_header(const unsigned char *w, size_t n) {
    static const unsigned char tail[9] = { 0, 1, 0x20, 0xfb, 1, 93, 184, 216, 34 };
    return n == 26 && w[0] == 0 && !memcmp(w + 1, g_uuid_b, 16) && !memcmp(w + 17, tail, 9);
}

/* Catches a NULL host taken as a name instead of keeping the IPv4 destination. */
static void t_no_host_stays_ipv4(void) {
    static struct vl_sess s;
    unsigned char w[512];
    size_t n = host_header(&s, NULL, 0, w, sizeof w);
    check(ipv4_header(w, n), "no host: the request carries the IPv4 93.184.216.34:8443 (ATYP 1)");
}

/* Catches a host left from a session's previous flow leaking into the next one. */
static void t_host_is_cleared_on_reuse(void) {
    static struct vl_sess s;
    unsigned char w[512];
    size_t n = host_header(&s, "example.com", 1, w, sizeof w);
    check(ipv4_header(w, n), "a reused session without a host dials the IPv4 again (ATYP 1)");
}

static const void *vl_at(int i) { return i == 3 ? &g_node : NULL; }

/* Catches the pool dropping the host, or setting it before flow_open clears it. */
static void t_pin_carries_the_host(void) {
    static const struct pool_proto vp = { .ops = &vless_dialer, .probe = f_probe, .name = f_name };
    struct pool_cfg pc = { .proto = &vp, .node = vl_at, .sel = g_cand, .sel_n = 1, .first = 3, .checked = 1,
                           .active = 1, .by = POOL_BY_CONNECTION, .interval_s = 60 };
    free(g_pl.slot);
    g_pl.slot = NULL;
    const struct dialer *d = pool_setup(&pc);
    static _Alignas(64) unsigned char buf[PL_HDR + sizeof(struct vl_sess)];
    struct vl_sess *s = (struct vl_sess *)(buf + PL_HDR);
    char flow[sizeof g_node.flow];
    memcpy(flow, g_node.flow, sizeof flow);
    g_node.flow[0] = 0;
    memset(buf, 0, sizeof buf);
    s->t.link.fd = -1;
    d->ops->clear(buf);
    struct flow_key k = cli_key();
    k.dport = 8443;
    g_send_rc = 0;
    g_send_hold = 0;
    g_send_again_n = 0;
    g_wire_on = 1;
    g_wire_n = 0;
    g_wlog_n = 0;
    int rc = pool_flow_open_on(buf, 3, &k, 0, 0, "example.com");
    int sent = rc == 0 && d->ops->send(d->ctx, buf, &k, 0, NULL, 0) == SEND_OK;
    g_wire_on = 0;
    memcpy(g_node.flow, flow, sizeof flow);
    check(sent && g_wlog_n == 1 && g_wlog[0].t == &s->t && g_wlog[0].n == 34 && g_wire[21] == 2 &&
              g_wire[22] == 11 && !memcmp(g_wire + 23, "example.com", 11) && g_wire[19] == 0x20 &&
              g_wire[20] == 0xfb,
          "pool_flow_open_on: the pinned session's request carries the host (ATYP 2)");
    d->ops->clear(buf);
}

static void long_host(char *h, size_t n) {
    memset(h, 'a', n);
    h[n] = 0;
}

static int room_send(int vision, long *bare) {
    static struct vl_sess s;
    static unsigned char d[TUNNEL_BUF];
    char host[256], flow[sizeof g_node.flow];
    long_host(host, 255);
    memcpy(flow, g_node.flow, sizeof flow);
    if (!vision) g_node.flow[0] = 0;
    else snprintf(g_node.flow, sizeof g_node.flow, "xtls-rprx-vision");
    struct flow_key k = cli_key();
    memset(&s, 0, offsetof(struct vl_sess, dg));
    s.t.link.fd = -1;
    vless_dialer.clear(&s);
    vless_dialer.flow_open(&g_node, &s, &k, 0, 0);
    g_room = TUNNEL_BUF;
    if (bare) *bare = vless_dialer.room(&g_node, &s);
    vless_dialer.set_host(&s, host);
    long r = vless_dialer.room(&g_node, &s);
    g_send_rc = 0;
    g_send_hold = 0;
    g_send_again_n = 0;
    g_wire_on = 0;
    int sr = r > 0 ? vless_dialer.send(&g_node, &s, &k, 0, d, (size_t)r) : SEND_FATAL;
    g_room = -1;
    memcpy(g_node.flow, flow, sizeof flow);
    return sr;
}

static void t_room_vision_reserve(void) {
    /* catches: the Vision reserve kept after padding ends, or dropped while Vision pads */
    static struct vl_sess s;
    struct flow_key k = cli_key();
    snprintf(g_node.flow, sizeof g_node.flow, "xtls-rprx-vision");
    memset(&s, 0, offsetof(struct vl_sess, dg));
    s.t.link.fd = -1;
    vless_dialer.clear(&s);
    vless_dialer.flow_open(&g_node, &s, &k, 0, 0);
    g_room = TUNNEL_BUF;
    long padding = vless_dialer.room(&g_node, &s);
    s.vis.is_padding = 0;
    long over = vless_dialer.room(&g_node, &s);
    g_room = -1;
    g_node.flow[0] = 0;
    check(padding == TUNNEL_BUF - 64 - 2048 && over == TUNNEL_BUF - 64,
          "room, Vision: 2048 reserved while padding, none after");
}

/* Catches a room that reserves 64 bytes for a request header that carries a 255-byte host. */
static void t_room_covers_a_long_host(void) {
    long bare = 0;
    check(room_send(0, &bare) == SEND_OK && bare == TUNNEL_BUF - 64,
          "a first write of the whole room with a 255-byte host is sent; no host keeps 64");
    check(room_send(1, &bare) == SEND_OK && bare == TUNNEL_BUF - 64 - 2048,
          "  and with Vision too, 2048 more kept");
}

/* Catches a host over 255 bytes cut to fit instead of refused, at the dialer and the pool. */
static void t_long_host_refused(void) {
    static struct vl_sess s;
    char h255[256], h256[257];
    long_host(h255, 255);
    long_host(h256, 256);
    memset(&s, 0, offsetof(struct vl_sess, dg));
    s.t.link.fd = -1;
    vless_dialer.clear(&s);
    check(vless_dialer.set_host(&s, h256) == -1 && vless_dialer.set_host(&s, h255) == 0 &&
              strlen(s.host) == 255,
          "set_host: 256 bytes refused, 255 kept whole");
    static const struct pool_proto vp = { .ops = &vless_dialer, .probe = f_probe, .name = f_name };
    struct pool_cfg pc = { .proto = &vp, .node = vl_at, .sel = g_cand, .sel_n = 1, .first = 3, .checked = 1,
                           .active = 1, .by = POOL_BY_CONNECTION, .interval_s = 60 };
    free(g_pl.slot);
    g_pl.slot = NULL;
    const struct dialer *d = pool_setup(&pc);
    static _Alignas(64) unsigned char buf[PL_HDR + sizeof(struct vl_sess)];
    memset(buf, 0, sizeof buf);
    ((struct vl_sess *)(buf + PL_HDR))->t.link.fd = -1;
    d->ops->clear(buf);
    struct flow_key k = cli_key();
    int over = pool_flow_open_on(buf, 3, &k, 0, 0, h256);
    d->ops->clear(buf);
    int fits = pool_flow_open_on(buf, 3, &k, 0, 0, h255);
    d->ops->clear(buf);
    check(over == -1 && fits == 0, "pool_flow_open_on: a 256-byte host fails the open, 255 opens");
}

/* Catches a host dropped in silence when the inner dialer cannot carry one. */
static void t_host_needs_set_host(void) {
    static struct dialer_ops bare;
    bare = f_ops;
    bare.set_host = NULL;
    static const struct pool_proto bp = { .ops = &bare, .probe = f_probe, .name = f_name };
    struct pool_cfg pc = { .proto = &bp, .node = f_at, .sel = g_cand, .sel_n = 3, .first = 0, .checked = 1,
                           .active = 1, .by = POOL_BY_CONNECTION, .interval_s = 60 };
    free(g_pl.slot);
    g_pl.slot = NULL;
    const struct dialer *d = pool_setup(&pc);
    static _Alignas(64) unsigned char buf[PL_HDR + sizeof(struct fsess)];
    struct flow_key k = cli_key();
    d->ops->clear(buf);
    int named = pool_flow_open_on(buf, 1, &k, 0, 0, "example.com");
    d->ops->clear(buf);
    int none = pool_flow_open_on(buf, 1, &k, 0, 0, NULL);
    d->ops->clear(buf);
    int empty = pool_flow_open_on(buf, 1, &k, 0, 0, "");
    d->ops->clear(buf);
    check(named == -1 && none == 0 && empty == 0,
          "a dialer without set_host: a named open fails, an address-only open goes");
}

static int g_pf_calls;
static const void *g_pf_ctx;
static int t_pf(const void *ctx, void *sess) {
    (void)sess;
    g_pf_calls++;
    g_pf_ctx = ctx;
    return SEND_AGAIN;
}

static unsigned t_pf_kind(const void *node) { return node == f_at(1); }

static void t_pool_passes_a_client_fin(void) {
    static struct dialer_ops fo;
    fo = f_ops;
    fo.finish = t_pf;
    static const struct pool_proto mp = { .ops = &f_ops, .alt = {&fo}, .kind = t_pf_kind, .probe = f_probe,
                                          .name = f_name };
    static const struct pool_proto np = { .ops = &f_ops, .probe = f_probe, .name = f_name };
    struct pool_cfg pc = { .proto = &np, .node = f_at, .sel = g_cand, .sel_n = 3, .first = 0, .checked = 1,
                           .active = 1, .by = POOL_BY_CONNECTION, .interval_s = 60 };
    free(g_pl.slot);
    g_pl.slot = NULL;
    const struct dialer *d = pool_setup(&pc);
    check(d->ops->finish == NULL, "pool: no FIN to pass when the dialer takes none");
    pc.proto = &mp;
    free(g_pl.slot);
    g_pl.slot = NULL;
    d = pool_setup(&pc);
    check(d->ops->finish != NULL, "pool: the second kind's FIN turns the op on");
    static _Alignas(64) unsigned char buf[PL_HDR + sizeof(struct fsess)];
    struct flow_key k = cli_key();
    d->ops->clear(buf);
    g_pf_calls = 0;
    int op = pool_flow_open_on(buf, 1, &k, 0, 0, NULL);
    int r = d->ops->finish ? d->ops->finish(d->ctx, buf) : -100;
    check(op == 0 && r == SEND_AGAIN && g_pf_calls == 1 && g_pf_ctx == f_at(1),
          "pool: a client FIN on a second-kind node reaches its dialer and its answer comes back");
    d->ops->clear(buf);
    g_pf_calls = 0;
    op = pool_flow_open_on(buf, 0, &k, 0, 0, NULL);
    r = d->ops->finish ? d->ops->finish(d->ctx, buf) : -100;
    check(op == 0 && r == SEND_OK && g_pf_calls == 0, "pool: a client FIN on a first-kind node is taken as done");
    d->ops->clear(buf);
}

static size_t wire_of(const struct conn *c, unsigned char *out, size_t cap) {
    const struct transport *t = &((const struct vl_sess *)SESS(c))->t;
    size_t n = 0;
    for (int i = 0; i < g_wlog_n; i++) {
        if (g_wlog[i].t != t || n + g_wlog[i].n > cap) continue;
        memcpy(out + n, g_wire + g_wlog[i].off, g_wlog[i].n);
        n += g_wlog[i].n;
    }
    return n;
}

static int header_is(const unsigned char *w, size_t n, uint32_t a, uint16_t p) {
    const unsigned char *q = (const unsigned char *)&a;
    return n >= 26 && w[0] == 0 && w[17] == 0 && w[18] == 1 && w[19] == (p >> 8) && w[20] == (p & 255) &&
           w[21] == 1 && !memcmp(w + 22, q, 4);
}

static void k_vless(void) {
    k_reset();
    g_miss.since = now_ns();
    __atomic_store_n(&g_own_fd, 1, __ATOMIC_RELEASE);
    g_spare_want = 0;
    stack_setup(&g_dial);
    g_recv_rc = 0;
    g_recv_n = 0;
    g_room = -1;
    g_send_rc = 0;
    g_send_again_n = 0;
    g_send_hold = 0;
    g_wire_on = 1;
    g_wire_n = 0;
    g_wlog_n = 0;
}

static void k_fake(void) {
    k_reset();
    fake_new();
    all_alive();
}

static unsigned char pat(size_t i) { return (unsigned char)(i * 7 + i / 251); }

#define FAKE(x) ip4(198, 18, 0, x)

static int od_is(const struct cm_addr *od, uint32_t v4) {
    struct cm_addr want = cm_v4(v4);
    return !memcmp(od, &want, sizeof want);
}

/* Catches serving the open port: a connection with no original destination must be reset. */
static void t_k_direct(void) {
    k_vless();
    int fd = k_dial(0, 0, 0);
    check(fd >= 0 && k_wait(fd, 50) == 'R' && g_live_n == 0 && g_park_n == 0,
          "a direct connection is reset (no original destination)");
    if (fd >= 0) close(fd);
}

/* Catches a loop through the listener: its own address and port as the destination is reset. */
static void t_k_listener_itself(void) {
    k_vless();
    int fd = k_dial(htonl(INADDR_LOOPBACK), (uint16_t)g_kport, 1);
    check(fd >= 0 && k_wait(fd, 50) == 'R' && g_live_n == 0 && g_park_n == 0,
          "the listener itself as the destination is reset");
    if (fd >= 0) close(fd);
}

static void t_k_mapped(void) {
    k_vless();
    k_cmd("198.18.0.10 10.1.2.3\n\n", 0);
    unsigned miss0 = g_miss.miss;
    int fd = k_dial(FAKE(10), 443, 1);
    struct conn *c = k_ready(fd, 200);
    if (fd >= 0 && send(fd, "hello", 5, 0) != 5) check(0, "fixture: client send failed");
    static unsigned char w[4096];
    size_t n = 0;
    for (int i = 0; c && i < 100 && n < 31; i++) {
        spin(1);
        n = wire_of(c, w, sizeof w);
    }
    check(c && od_is(&c->odst, FAKE(10)) && c->key.dst.v4 == ip4(10, 1, 2, 3) && n == 31 && g_miss.miss == miss0 &&
              header_is(w, n, ip4(10, 1, 2, 3), 443) && !memcmp(w + 26, "hello", 5),
          "a mapped fake dials the real address (VLESS header carries 10.1.2.3:443)");
    if (fd >= 0) close(fd);
}

/* Catches a destination outside the pool being parked or rewritten instead of dialled as is. */
static void t_k_real(void) {
    k_vless();
    int fd = k_dial(ip4(93, 184, 216, 34), 80, 1);
    struct conn *c = k_ready(fd, 200);
    static unsigned char w[4096];
    int nd = 0;
    socklen_t nl = sizeof nd;
    if (c) getsockopt(c->cfd, IPPROTO_TCP, TCP_NODELAY, &nd, &nl);
    check(c && nd == 1, "an accepted socket has TCP_NODELAY");
    uint64_t t0 = now_ns();
    while (c && (now_ns() - t0) / 1000000 < SERVER_FIRST_MS + 50) spin(1);
    size_t n = c ? wire_of(c, w, sizeof w) : 0;
    check(n == 26 && header_is(w, n, ip4(93, 184, 216, 34), 80),
          "a silent client: the header goes alone after 100 ms (server speaks first)");
    if (fd >= 0 && send(fd, "GET", 3, 0) != 3) check(0, "fixture: client send failed");
    for (int i = 0; c && i < 100 && n < 29; i++) {
        spin(1);
        n = wire_of(c, w, sizeof w);
    }
    check(c && n == 29 && header_is(w, n, ip4(93, 184, 216, 34), 80) && !memcmp(w + 26, "GET", 3),
          "a real destination dials as is (93.184.216.34:80)");
    if (fd >= 0) close(fd);
}

/* Catches a client read past the node's room, and a socket connection woken by room_watch onto the TUN. */
static void t_k_room(void) {
    k_vless();
    int fd = k_dial(ip4(93, 184, 216, 41), 443, 1);
    struct conn *c = k_ready(fd, 200);
    g_room = 64;
    static unsigned char d[100];
    memset(d, 'r', sizeof d);
    if (fd >= 0 && send(fd, d, sizeof d, 0) != (ssize_t)sizeof d) check(0, "fixture: client send failed");
    uint64_t t0 = now_ns();
    loop_turn(&g_L, 50);
    uint64_t ms = (now_ns() - t0) / 1000000;
    int none = g_wlog_n == 0 && ms >= 40;
    g_room = 74;
    spin(3);
    int first = g_wlog_n >= 1 ? (int)g_wlog[0].n : -1;
    dev_drain(NULL);
    g_room = 1 << 20;
    spin(5);
    unsigned char w[256];
    size_t n = c ? wire_of(c, w, sizeof w) : 0;
    check(none && first == 36 && n == 126 && dev_drain(NULL) == 0,
          "the node's room bounds the client read (0: none, 10: 10 bytes), nothing on the TUN");
    g_room = -1;
    if (fd >= 0) close(fd);
}

/* catches: data a transport took off the socket outside a read left waiting for a socket event */
static void t_k_held_data(void) {
    k_vless();
    int fd = k_dial(ip4(93, 184, 216, 42), 443, 1);
    struct conn *c = k_ready(fd, 200);
    if (fd >= 0 && send(fd, "GET", 3, 0) != 3) check(0, "fixture: client send failed");
    unsigned char w[64];
    size_t n = 0;
    for (int i = 0; c && i < 100 && n < 29; i++) {
        spin(1);
        n = wire_of(c, w, sizeof w);
    }
    g_recv_buf[0] = 0;
    g_recv_buf[1] = 0;
    memcpy(g_recv_buf + 2, "pong", 4);
    g_recv_n = 6;
    g_held_on = 1;
    char b[8] = { 0 };
    int seen = k_wait(fd, 20);
    ssize_t r = seen == 'D' ? recv(fd, b, sizeof b, MSG_DONTWAIT) : -1;
    g_held_on = 0;
    check(c && n == 29 && r == 4 && !memcmp(b, "pong", 4),
          "data the transport holds goes to the client without a socket event");
    if (fd >= 0) close(fd);
}

/* Catches an evicted socket connection reset on the TUN instead of on its socket. */
static void t_k_evict(void) {
    k_vless();
    int a = k_dial(ip4(93, 184, 216, 42), 443, 1);
    struct conn *ca = k_ready(a, 200);
    if (ca) ca->last = g_now_s - IDLE_EVICT_S - 5;
    dev_drain(NULL);
    int n0 = g_free_n;
    uint16_t f0 = g_freelist[0];
    g_free_n = 0;
    int b = k_dial(ip4(93, 184, 216, 43), 443, 1);
    for (int i = 0; i < 20 && !k_conn_of(b); i++) loop_turn(&g_L, 10);
    struct conn *cb = k_conn_of(b);
    g_freelist[0] = f0;
    g_free_n = n0;
    check(ca && cb && cb == ca && k_wait(a, 5) == 'R' && dev_drain(NULL) == 0,
          "an evicted socket connection is reset on its socket, nothing on the TUN");
    if (a >= 0) close(a);
    if (b >= 0) close(b);
}

/* Catches the client's first bytes left unread when the connector reports, so the header goes alone. */
static void t_k_spoke_early(void) {
    k_vless();
    __atomic_store_n(&g_connect_ms, 150, __ATOMIC_RELEASE);
    int fd = k_dial(ip4(93, 184, 216, 39), 443, 1);
    if (fd >= 0 && send(fd, "hi", 2, 0) != 2) check(0, "fixture: client send failed");
    struct conn *c = k_ready(fd, 200);
    __atomic_store_n(&g_connect_ms, 0, __ATOMIC_RELEASE);
    spin(2);
    const struct transport *t = c ? &((const struct vl_sess *)SESS(c))->t : NULL;
    int first = -1;
    for (int i = 0; t && i < g_wlog_n && first < 0; i++)
        if (g_wlog[i].t == t) first = i;
    check(first >= 0 && g_wlog[first].n == 28 && !memcmp(g_wire + g_wlog[first].off + 26, "hi", 2),
          "bytes sent during the handshake go with the header");
    if (fd >= 0) close(fd);
}

/* Catches a half-closed client left armed: its end of stream would wake the loop every turn. */
static void t_k_half_close(void) {
    k_vless();
    int fd = k_dial(ip4(93, 184, 216, 40), 443, 1);
    struct conn *c = k_ready(fd, 200);
    if (fd >= 0) shutdown(fd, SHUT_WR);
    spin(3);
    uint64_t t0 = now_ns();
    loop_turn(&g_L, 50);
    uint64_t ms = (now_ns() - t0) / 1000000;
    check(c && k_conn_of(fd) == c && c->client_fin && !(c->carmed & ARM_IN) && ms >= 40,
          "a client half-close stops reading it, the connection stays");
    if (fd >= 0) close(fd);
}

static void t_post_hello_bytes_at_trial_deadline_are_taken_once_on_a_socket(void) {
    k_reset();
    tk_arm(2);
    unsigned char msg[150];
    tk_msg(msg, sizeof msg);
    int fd = k_dial(ip4(93, 184, 216, 41), 443, 1);
    struct conn *c = k_ready(fd, 200);
    int sent = c && send(fd, msg, 100, MSG_NOSIGNAL) == 100;
    for (int i = 0; sent && i < 200 && g_tk_n < 100; i++) loop_turn(&g_L, 10);
    sent = sent && g_tk_n == 100 && send(fd, msg + 100, 50, MSG_NOSIGNAL) == 50;
    for (int i = 0; sent && i < 300 && !(g_tk_fired && rd_connect_count() == 2 && !c->pending); i++) loop_turn(&g_L, 10);
    spin(5);
    check(sent && g_tk_fired && rd_connect_count() == 2 && k_conn_of(fd) == c && !c->pending && k_seen(fd) == 'W' &&
              g_tk_n == 150 && !memcmp(g_tk_log, msg, 150),
          "a socket: a redial asked right after the dialer took X keeps the client, 150 bytes once");
    if (g_tk_n != 150) fprintf(stderr, "  dialer bytes %zu, connects %d\n", g_tk_n, rd_connect_count());
    if (fd >= 0) close(fd);
    k_reset();
    stack_setup(&g_dial);
}

static void t_a_deferred_sock_session_takes_bytes_before_its_socket(void) {
    k_reset();
    df_arm();
    unsigned char msg[150];
    tk_msg(msg, sizeof msg);
    g_epctl_n = 0;
    __atomic_store_n(&g_epctl_on, 1, __ATOMIC_RELEASE);
    int fd = k_dial(ip4(93, 184, 216, 42), 443, 1);
    struct conn *c = NULL;
    for (int i = 0; fd >= 0 && i < 200 && !c; i++) {
        loop_turn(&g_L, 10);
        struct conn *x = k_conn_of(fd);
        if (x && !x->pending) c = x;
    }
    spin(3);
    int deferred = c && c->fd < 0 && g_df_connects == 1;
    int sent = c && send(fd, msg, 60, MSG_NOSIGNAL) == 60;
    for (int i = 0; sent && i < 200 && g_tk_n < 60; i++) loop_turn(&g_L, 10);
    int held = sent && g_tk_n == 60 && !g_tk_fired && !c->pending;
    sent = held && send(fd, msg + 60, 40, MSG_NOSIGNAL) == 40;
    for (int i = 0; sent && i < 200 && !g_tk_fired; i++) loop_turn(&g_L, 10);
    sent = sent && g_tk_fired && g_tk_n == 100 && send(fd, msg + 100, 50, MSG_NOSIGNAL) == 50;
    for (int i = 0; sent && i < 300 && !(g_tk_n == 150 && !c->pending); i++) loop_turn(&g_L, 10);
    spin(5);
    __atomic_store_n(&g_epctl_on, 0, __ATOMIC_RELEASE);
    int bad = df_epctl_bad();
    check(deferred && held && sent && g_df_connects == 2 && g_df_seen == 100 && k_conn_of(fd) == c && !c->pending &&
              c->fd >= 0 && k_seen(fd) == 'W' && g_tk_n == 150 && !memcmp(g_tk_log, msg, 150) && bad == 0,
          "a deferred socket session takes the hello before its socket: one redial, its connect sees 100 bytes once");
    if (bad || g_tk_n != 150 || g_df_seen != 100)
        fprintf(stderr, "  epoll_ctl on fd -1: %d, dialer bytes %zu, seen at connect %zu, connects %d\n", bad, g_tk_n,
                g_df_seen, g_df_connects);
    if (fd >= 0) close(fd);
    k_reset();
    stack_setup(&g_dial);
}

static void t_a_held_hello_does_not_spin_the_loop_while_its_redial_connects(void) {
    k_reset();
    df_arm();
    unsigned char msg[150];
    tk_msg(msg, sizeof msg);
    int fd = k_dial(ip4(93, 184, 216, 43), 443, 1);
    struct conn *c = NULL;
    for (int i = 0; fd >= 0 && i < 200 && !c; i++) {
        loop_turn(&g_L, 10);
        struct conn *x = k_conn_of(fd);
        if (x && !x->pending) c = x;
    }
    spin(3);
    int sent = c && c->fd < 0 && send(fd, msg, 60, MSG_NOSIGNAL) == 60;
    for (int i = 0; sent && i < 200 && g_tk_n < 60; i++) loop_turn(&g_L, 10);
    __atomic_store_n(&g_df_slow_ms, 200, __ATOMIC_RELEASE);
    sent = sent && g_tk_n == 60 && send(fd, msg + 60, 40, MSG_NOSIGNAL) == 40;
    for (int i = 0; sent && i < 200 && !g_tk_fired; i++) loop_turn(&g_L, 10);
    sent = sent && g_tk_fired && c->pending && send(fd, msg + 100, 50, MSG_NOSIGNAL) == 50;
    int turns = 0;
    uint64_t end = now_ns() + 3000000000ull;
    while (sent && now_ns() < end && c->pending) {
        loop_turn(&g_L, 10);
        turns++;
    }
    for (int i = 0; sent && i < 300 && g_tk_n != 150; i++) loop_turn(&g_L, 10);
    spin(5);
    check(sent && turns > 0 && turns < 100 && !c->pending && g_tk_n == 150 && !memcmp(g_tk_log, msg, 150),
          "a held hello does not spin the loop while its redial connects, the bytes go after it once");
    if (!(turns > 0 && turns < 100)) fprintf(stderr, "  turns while connecting: %d\n", turns);
    if (fd >= 0) close(fd);
    k_reset();
    stack_setup(&g_dial);
}

/* Catches the prototype's handshake per flow (+110 ms): a ready spare is taken at accept. */
static void t_k_spare(void) {
    k_vless();
    void *old = g_spares[0].sess;
    g_spare_want = 1;
    stack_setup(&g_dial);
    free(old);
    g_spare_syn_ns = 0;
    spare_refill();
    spare_refill();
    int ready = 0;
    for (int i = 0; i < 500 && !ready; i++) {
        pthread_mutex_lock(&g_spare_mu);
        ready = g_spares[0].state == SPARE_READY;
        pthread_mutex_unlock(&g_spare_mu);
        if (!ready) usleep(2000);
    }
    check(ready, "fixture: one spare session is ready");
    int fd = k_dial(ip4(93, 184, 216, 35), 443, 1);
    struct conn *c = NULL;
    for (int i = 0; i < 50 && !c; i++) {
        loop_turn(&g_L, 10);
        c = k_conn_of(fd);
    }
    check(c && !c->pending && c->fd >= 0, "a new connection takes a spare (no connector job)");
    if (fd >= 0) close(fd);
    k_reset();
    for (int i = 0, filling = 1; i < 500 && filling; i++) {
        filling = 0;
        pthread_mutex_lock(&g_spare_mu);
        for (int j = 0; j < SPARE_MAX; j++) filling |= g_spares[j].state == SPARE_FILLING;
        pthread_mutex_unlock(&g_spare_mu);
        if (filling) usleep(2000);
    }
    g_spare_want = 0;
    stack_setup(&g_dial);
}

/* Catches a miss emitted per socket instead of once per fake. */
static void t_k_ask_once(int *a, int *b) {
    k_vless();
    char out[4096];
    out_start();
    *a = k_dial(FAKE(20), 443, 1);
    *b = k_dial(FAKE(20), 443, 1);
    spin(5);
    out_end(out, sizeof out);
    check(*a >= 0 && *b >= 0 && g_park_n == 2 && count_of(out, "\"miss\"") == 1 &&
              strstr(out, "{\"type\":\"miss\",\"fake\":\"198.18.0.20\"}") != NULL,
          "two accepts to one unmapped fake: both parked, one miss asked");
}

static void t_k_answer(int a, int b) {
    k_cmd("198.18.0.20 10.9.9.9\n\n", 0);
    for (int i = 0; i < 10 && g_park_n; i++) spin(1);
    struct conn *ca = k_conn_of(a), *cb = k_conn_of(b);
    struct cm_real r;
    struct cm_addr fake = cm_v4(FAKE(20));
    check(!g_park_n && ca && cb && ca->key.dst.v4 == ip4(10, 9, 9, 9) && cb->key.dst.v4 == ip4(10, 9, 9, 9) &&
              od_is(&ca->odst, FAKE(20)) && k_seen(a) == 'W' && k_seen(b) == 'W' &&
              ctlmap_answer(&fake, &r) == CM_NONE,
          "an answer opens both parked connections and the ask is let go after the last");
    if (a >= 0) close(a);
    if (b >= 0) close(b);
}

/* Catches a dash read as "no answer yet": the parked socket must go at once, not at the deadline. */
static void t_k_dash(void) {
    k_vless();
    int fd = k_dial(FAKE(21), 443, 1);
    for (int i = 0; i < 10 && !g_park_n; i++) spin(1);
    if (g_park_n) g_park[0].at -= 50000000ull;
    unsigned ans = g_miss.answered, tmo = g_miss.timed_out;
    uint64_t t0 = now_ns();
    k_cmd("198.18.0.21 -\n\n", 0);
    int s = k_wait(fd, 40);
    uint64_t ms = (now_ns() - t0) / 1000000;
    check(g_park_n == 0 && s == 'R' && ms < 150, "a dash resets the parked connection at once");
    check(g_miss.answered == ans + 1 && g_miss.timed_out == tmo && g_miss.max_ms >= 50,
          "  counted as answered, its wait in the max");
    if (fd >= 0) close(fd);
}

/* Catches a miss that never times out, or a loop that sleeps through the 300 ms deadline. */
static void t_k_deadline(void) {
    k_vless();
    uint64_t t0 = now_ns();
    int fd = k_dial(FAKE(22), 443, 1);
    for (int i = 0; i < 10 && !g_park_n; i++) spin(1);
    unsigned ans = g_miss.answered, tmo = g_miss.timed_out;
    while ((now_ns() - t0) / 1000000 < 250) spin(1);
    int early = k_seen(fd) == 'W' && g_park_n == 1;
    uint64_t t1 = now_ns();
    for (int i = 0; i < 3 && g_park_n; i++) loop_turn(&g_L, 1000);
    uint64_t ms = (now_ns() - t1) / 1000000;
    check(early && g_park_n == 0 && k_wait(fd, 3) == 'R' && ms < 400,
          "300 ms without an answer resets it (not before, and the loop wakes for it)");
    check(g_miss.timed_out == tmo + 1 && g_miss.answered == ans, "  counted as timed out");
    if (fd >= 0) close(fd);
}

/* Catches an unbounded parked set: past 256 the socket is reset at once. */
static void t_k_park_cap(void) {
    k_vless();
    static int fds[PARK_MAX + 1];
    int ok = 1;
    for (int i = 0; i < PARK_MAX; i++) {
        fds[i] = k_dial(FAKE(23), 443, 1);
        if (fds[i] < 0) ok = 0;
        if (i % 32 == 31) {
            spin(1);
            for (int j = 0; j < g_park_n; j++) g_park[j].at = now_ns();
        }
    }
    for (int i = 0; i < 20 && g_park_n < PARK_MAX; i++) {
        spin(1);
        for (int j = 0; j < g_park_n; j++) g_park[j].at = now_ns();
    }
    check(ok && g_park_n == PARK_MAX, "fixture: 256 connections parked");
    fds[PARK_MAX] = k_dial(FAKE(23), 443, 1);
    int s = k_wait(fds[PARK_MAX], 10);
    check(s == 'R' && g_park_n == PARK_MAX && k_seen(fds[0]) == 'W' && k_seen(fds[PARK_MAX - 1]) == 'W',
          "the 257th parked is reset at once, the 256 stay parked");
    k_cmd("198.18.0.23 -\n\n", 0);
    spin(3);
    for (int i = 0; i <= PARK_MAX; i++)
        if (fds[i] >= 0) close(fds[i]);
}

static uint64_t longer_of_two_turns(int max_ms) {
    uint64_t best = 0;
    for (int i = 0; i < 2; i++) {
        uint64_t t0 = now_ns();
        loop_turn(&g_L, max_ms);
        uint64_t ms = (now_ns() - t0) / 1000000;
        if (ms > best) best = ms;
    }
    return best;
}

/* Catches a read past EARLY_CAP - early_n (bytes lost) and a read while early holds a byte (bytes swapped). */
static void t_k_send_again(void) {
    static unsigned char buf[40960], w[64 * 1024];
    for (size_t i = 0; i < sizeof buf; i++) buf[i] = pat(i);
    k_vless();
    int fd = k_dial(ip4(93, 184, 216, 36), 443, 1);
    struct conn *c = k_ready(fd, 200);
    g_send_hold = 1;
    if (fd >= 0 && send(fd, buf, sizeof buf, 0) != (ssize_t)sizeof buf) check(0, "fixture: client send failed");
    spin(20);
    int unread = -1;
    if (c) ioctl(c->cfd, FIONREAD, &unread);
    check(c && c->used && c->sock && !c->aborted && c->early_n == EARLY_CAP && unread == 40960 - EARLY_CAP,
          "SEND_AGAIN: one read of 8192 held, the client is not read further");
    g_send_hold = 0;
    size_t n = 0;
    for (int i = 0; c && i < 300 && n < 26 + sizeof buf; i++) {
        spin(1);
        n = wire_of(c, w, sizeof w);
    }
    check(n == 26 + sizeof buf && !memcmp(w + 26, buf, sizeof buf),
          "SEND_AGAIN released: the node received all 40 KB in order");
    if (fd >= 0) close(fd);

    k_vless();
    fd = k_dial(ip4(93, 184, 216, 37), 443, 1);
    c = k_ready(fd, 200);
    g_send_hold = 1;
    if (fd >= 0 && send(fd, buf, 3000, 0) != 3000) check(0, "fixture: client send failed");
    spin(10);
    int held = c && c->early_n == 3000;
    if (fd >= 0 && send(fd, buf + 3000, sizeof buf - 3000, 0) != (ssize_t)(sizeof buf - 3000))
        check(0, "fixture: client send failed");
    spin(5);
    unread = -1;
    if (c) ioctl(c->cfd, FIONREAD, &unread);
    uint64_t ms = longer_of_two_turns(50);
    check(held && unread == (int)sizeof buf - 3000 && ms >= 40,
          "SEND_AGAIN: no read while early holds a byte, and no wake for the waiting bytes");
    g_send_hold = 0;
    n = 0;
    for (int i = 0; c && i < 300 && n < 26 + sizeof buf; i++) {
        spin(1);
        n = wire_of(c, w, sizeof w);
    }
    check(n == 26 + sizeof buf && !memcmp(w + 26, buf, sizeof buf),
          "SEND_AGAIN released: the held 3000 bytes go before the rest");
    if (fd >= 0) close(fd);
}

/* Catches a listener left disarmed past the next turn, or never disarmed (a spinning loop). */
static void t_k_fd_table(void) {
    k_vless();
    struct rlimit save, rl;
    getrlimit(RLIMIT_NOFILE, &save);
    g_park_room = park_room_for(FD_RESERVE + 100, MAX_CONNS, 1);
    int cap100 = park_cap();
    g_park_room = park_room_for(FD_RESERVE, MAX_CONNS, 1);
    int cap0 = park_cap();
    g_park_room = PARK_ROOM_MAX;
    check(cap100 == 100 && cap0 == 0 && park_cap() == PARK_MAX, "the parked cap follows the fd limit");

    int fd = k_sock(ip4(93, 184, 216, 38), 443, 1);
    int top = open("/dev/null", O_RDONLY);
    static int fill[256];
    int nf = 0;
    rl = save;
    rl.rlim_cur = (rlim_t)top + 32;
    setrlimit(RLIMIT_NOFILE, &rl);
    int x;
    while (nf < 256 && (x = open("/dev/null", O_RDONLY)) >= 0) fill[nf++] = x;
    k_connect(fd);
    for (int i = 0; i < 3; i++) loop_turn(&g_L, 0);
    int off = g_L.lst_off;
    uint64_t ms = longer_of_two_turns(1000);
    check(off && g_L.lst_off && ms >= 5 && !k_conn_of(fd), "EMFILE disarms the listener, the loop does not spin");
    for (int i = 0; i < 24 && nf; i++) close(fill[--nf]);
    uint64_t t0 = now_ns();
    loop_turn(&g_L, 1000);
    ms = (now_ns() - t0) / 1000000;
    check(k_conn_of(fd) != NULL && !g_L.lst_off && ms < 100,
          "a full fd table does not stop accepting: an idle loop accepts within 100 ms");
    setrlimit(RLIMIT_NOFILE, &save);
    while (nf) close(fill[--nf]);
    close(top);
    if (fd >= 0) close(fd);
}

/* Catches unbounded buffering: a client that does not read must stop the reads from the node. */
static void t_k_full_client(void) {
    static unsigned char big[1 << 20], got[1 << 20];
    for (size_t i = 0; i < sizeof big; i++) big[i] = pat(i);
    k_fake();
    int fd = k_sock(ip4(10, 0, 0, 9), 443, 1);
    int small = 4096;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &small, sizeof small);
    k_connect(fd);
    struct conn *c = k_ready(fd, 300);
    if (!c) { check(0, "fixture: full-client connection did not open"); close(fd); return; }
    setsockopt(c->cfd, SOL_SOCKET, SO_SNDBUF, &small, sizeof small);
    int s = pm_srv_of(c);
    fcntl(s, F_SETFL, fcntl(s, F_GETFL) | O_NONBLOCK);
    size_t off = 0;
    uint64_t rx0 = g_rx_total;
    for (int i = 0; i < 300; i++) {
        ssize_t w = send(s, big + off, sizeof big - off, MSG_DONTWAIT);
        if (w > 0) off += (size_t)w;
        loop_turn(&g_L, 2);
    }
    int left = 0;
    ioctl(c->fd, FIONREAD, &left);
    check(k_conn_of(fd) == c && !c->aborted && c->rtx.len > 0 && c->rtx.len <= RTX_CAP &&
              !(c->armed & ARM_IN) && left > 0 && g_rx_total - rx0 < 128 * 1024,
          "a full client socket stops reading the node (tail held, node not armed)");
    size_t rx = 0;
    for (int i = 0; i < 20000 && rx < sizeof big; i++) {
        if (off < sizeof big) {
            ssize_t w = send(s, big + off, sizeof big - off, MSG_DONTWAIT);
            if (w > 0) off += (size_t)w;
        }
        loop_turn(&g_L, 1);
        ssize_t r = recv(fd, got + rx, sizeof got - rx, MSG_DONTWAIT);
        if (r > 0) rx += (size_t)r;
    }
    check(rx == sizeof big && !memcmp(got, big, sizeof big), "  then the client gets all of it, in order");
    close(fd);
}

static void t_k_close(void) {
    k_vless();
    k_cmd("198.18.4.1 10.4.4.1\n198.18.5.1 10.5.5.1\n\n", 0);
    int a = k_dial(ip4(198, 18, 4, 1), 443, 1);
    int b = k_dial(ip4(198, 18, 5, 1), 443, 1);
    int d = k_dial(ip4(10, 0, 0, 7), 443, 1);
    int p = k_dial(ip4(198, 18, 4, 9), 443, 1);
    struct conn *ca = k_ready(a, 200), *cb = k_ready(b, 200), *cd = k_ready(d, 200);
    check(ca && cb && cd && g_park_n == 1, "fixture: three open, one parked");
    char out[4096];
    out_start();
    for (int j = 0; j < g_park_n; j++) g_park[j].at = now_ns();
    k_cmd("198.18.4.0/24\n10.0.0.0/8\n\n", 1);
    spin(3);
    out_end(out, sizeof out);
    struct cm_addr fake = cm_v4(ip4(198, 18, 4, 9));
    check(strstr(out, "{\"type\":\"close\",\"count\":3}") != NULL && k_wait(a, 5) == 'R' &&
              k_wait(d, 5) == 'R' && k_wait(p, 5) == 'R' && k_seen(b) == 'W' && k_conn_of(b) == cb &&
              g_park_n == 0 && ctlmap_answer(&fake, &(struct cm_real){ { 0 }, 0 }) == CM_NONE,
          "close resets only inside the prefixes and counts them (3)");
    close(a); close(b); close(d); close(p);
}

static struct cm_addr db8(uint8_t last) {
    return (struct cm_addr){ { 0x20, 0x01, 0x0d, 0xb8, [15] = last } };
}

static void t_k_close_takes_a_v6_fake(void) {
    k_vless();
    int a = k_dial(ip4(10, 0, 0, 21), 443, 1), b = k_dial(ip4(10, 0, 0, 22), 443, 1);
    struct conn *ca = k_ready(a, 200), *cb = k_ready(b, 200);
    if (ca) ca->odst = db8(1);
    char out[4096];
    out_start();
    k_cmd("0.0.0.0/0\n\n", 1);
    spin(3);
    out_end(out, sizeof out);
    check(ca && cb && strstr(out, "{\"type\":\"close\",\"count\":1}") && k_wait(b, 5) == 'R' && k_seen(a) == 'W',
          "close 0.0.0.0/0: the v4 flow ends, the v6 one stays");
    out_start();
    k_cmd("2001:db8::/64\n\n", 1);
    spin(3);
    out_end(out, sizeof out);
    check(strstr(out, "{\"type\":\"close\",\"count\":1}") && k_wait(a, 5) == 'R', "close 2001:db8::/64: the v6 flow ends");
    close(a);
    close(b);
}

static void t_k_overflow_closes_both_families(void) {
    k_vless();
    int a = k_dial(ip4(10, 0, 0, 23), 443, 1), b = k_dial(ip4(10, 0, 0, 24), 443, 1);
    struct conn *ca = k_ready(a, 200), *cb = k_ready(b, 200);
    if (ca) ca->odst = db8(1);
    static char big[4096 * 16 + 2];
    size_t n = 0;
    for (int i = 0; i < 4096; i++) n += (size_t)sprintf(big + n, "192.0.2.1/32\n");
    strcpy(big + n, "\n");
    char out[4096];
    out_start();
    for (int i = 0; i < 5; i++) k_cmd(big, 1);
    spin(3);
    out_end(out, sizeof out);
    check(ca && cb && k_wait(a, 5) == 'R' && k_wait(b, 5) == 'R', "an overflow of the close queue ends a v4 and a v6 flow");
    check(strstr(out, "{\"type\":\"close\",\"count\":2}") && count_of(out, "\"close\"") == 5,
          "  and every one of the five commands is acked");
    close(a);
    close(b);
}

static void t_k_v6_miss(void) {
    k_vless();
    int sv[2] = { -1, -1 };
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sv) != 0) check(0, "fixture: a socket pair");
    struct cm_addr fake = db8(9), peer = cm_v4(ip4(10, 0, 0, 1));
    char out[4096];
    out_start();
    g_now_ns = now_ns();
    park(&g_tun, sv[0], &peer, 1234, &fake, 443);
    out_end(out, sizeof out);
    check(strstr(out, "{\"type\":\"miss\",\"fake\":\"2001:db8::9\"}") && g_park_n == 1,
          "a v6 fake without a pair is parked and asked as v6 text");
    k_cmd("2001:db8::9 -\n\n", 0);
    spin(3);
    check(g_park_n == 0 && k_seen(sv[1]) == 'F', "  and its dash lets it go");
    close(sv[1]);
}

/* Catches: two close commands drained in one pass acked once, so fircd waits out the second's deadline. */
static void t_k_close_two_cmds(void) {
    k_vless();
    k_cmd("198.18.6.1 10.6.6.1\n198.18.7.1 10.7.7.1\n198.18.7.2 10.7.7.2\n\n", 0);
    int a = k_dial(ip4(198, 18, 6, 1), 443, 1);
    int b = k_dial(ip4(198, 18, 7, 1), 443, 1);
    int c = k_dial(ip4(198, 18, 7, 2), 443, 1);
    check(k_ready(a, 200) && k_ready(b, 200) && k_ready(c, 200), "fixture: three open");
    char out[4096];
    out_start();
    k_cmd("198.18.6.0/24\n\n", 1);
    k_cmd("198.18.7.0/24\n\n", 1);
    k_cmd("\n", 1);
    spin(3);
    out_end(out, sizeof out);
    const char *one = strstr(out, "{\"type\":\"close\",\"count\":1}");
    const char *two = one ? strstr(one, "{\"type\":\"close\",\"count\":2}") : NULL;
    const char *empty = two ? strstr(two, "{\"type\":\"close\",\"count\":0}") : NULL;
    check(count_of(out, "\"type\":\"close\"") == 3 && one && two && empty,
          "three close commands in one pass: three acks, in order, each with its own count (1, 2, 0)");
    close(a); close(b); close(c);
}

static void kb_sum(const char *out, uint64_t *rx, uint64_t *tx, int *n) {
    *rx = 0; *tx = 0; *n = 0;
    for (const char *p = out; (p = strstr(p, "{\"type\":\"bytes\",\"rx\":")) != NULL; p++) {
        unsigned long long a = 0, b = 0;
        if (sscanf(p, "{\"type\":\"bytes\",\"rx\":%llu,\"tx\":%llu}", &a, &b) == 2) { *rx += a; *tx += b; (*n)++; }
    }
}

/* Catches a redirected download not counted (direct or queued write), counted as upload, or a bytes event sent while nothing moved. */
static void t_k_bytes(void) {
    static unsigned char big[100000], got[100000];
    static char out[8192];
    for (size_t i = 0; i < sizeof big; i++) big[i] = pat(i);
    k_fake();
    int fd = k_sock(ip4(10, 0, 0, 11), 443, 1);
    int small = 4096;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &small, sizeof small);
    k_connect(fd);
    struct conn *c = k_ready(fd, 300);
    if (!c) { check(0, "fixture: bytes connection did not open"); if (fd >= 0) close(fd); return; }
    setsockopt(c->cfd, SOL_SOCKET, SO_SNDBUF, &small, sizeof small);
    int s = pm_srv_of(c);
    fcntl(s, F_SETFL, fcntl(s, F_GETFL) | O_NONBLOCK);
    g_kb.sent_rx = g_kb.rx;
    g_kb.sent_tx = g_kb.tx;
    out_start();
    if (send(fd, "hello", 5, 0) != 5) check(0, "fixture: client send failed");
    size_t off = 0, rx = 0;
    for (int i = 0; i < 20000 && rx < sizeof big; i++) {
        if (off < sizeof big) {
            ssize_t w = send(s, big + off, sizeof big - off, MSG_DONTWAIT);
            if (w > 0) off += (size_t)w;
        }
        loop_turn(&g_L, 1);
        if (i < 100) continue;
        ssize_t r = recv(fd, got + rx, sizeof got - rx, MSG_DONTWAIT);
        if (r > 0) rx += (size_t)r;
    }
    g_kb.at = g_now_ns - KB_PERIOD_NS - 1;
    loop_turn(&g_L, 0);
    out_end(out, sizeof out);
    uint64_t srx, stx;
    int n;
    kb_sum(out, &srx, &stx, &n);
    check(rx == sizeof big && n >= 1 && srx == 100000 && stx == 5,
          "a redirected download counts 100000 down and 5 up in bytes events");
    g_kb.at = g_now_ns - KB_PERIOD_NS - 1;
    out_start();
    loop_turn(&g_L, 0);
    out_end(out, sizeof out);
    check(strstr(out, "\"bytes\"") == NULL, "  and no bytes event once nothing moves");
    g_kb.rx = g_kb.sent_rx + KB_EARLY;
    g_kb.at = g_now_ns;
    out_start();
    loop_turn(&g_L, 0);
    out_end(out, sizeof out);
    check(strstr(out, "{\"type\":\"bytes\",\"rx\":2147483648,\"tx\":0}") != NULL,
          "  2^31 bytes are sent at once, before the second, so a delta never wraps");
    close(fd);
}

static void *ub_worker(void *arg) {
    const uint32_t *b = arg;
    memset(&g_kb, 0, sizeof g_kb);
    g_kb.rx = b[0];
    g_kb.tx = b[1];
    tcp_bytes_publish(KB_PERIOD_NS);
    return NULL;
}

static void t_user_bytes_sums_every_worker(void) {
    static char out[4096];
    const char *dev = g_dev;
    g_dev = NULL;
    uint64_t before = stack_user_bytes();
    uint32_t a[2] = { 1000, 20 }, b[2] = { 300, 4 };
    pthread_t ta, tb;
    if (pthread_create(&ta, NULL, ub_worker, a) != 0 || pthread_create(&tb, NULL, ub_worker, b) != 0) abort();
    pthread_join(ta, NULL);
    pthread_join(tb, NULL);
    check(stack_user_bytes() - before == 1324, "user bytes: both workers' traffic is summed, both ways");
    struct kbc kb = g_kb;
    struct ib_lst ib = g_ib[0];
    memset(&g_kb, 0, sizeof g_kb);
    memset(&g_ib[0], 0, sizeof g_ib[0]);
    g_kb.rx = 50000;
    g_ib[0].used = 1;
    g_ib[0].kb.tx = 700000;
    g_tcp_rx = g_tcp_tx = 0;
    out_start();
    bytes_report(KB_PERIOD_NS);
    out_end(out, sizeof out);
    g_kb = kb;
    g_ib[0] = ib;
    check(stack_user_bytes() - before == 751324, "user bytes: the main loop's flows and inbounds are in the sum");
    g_dev = dev;
}

static void t_spliced_and_copied_bytes_count_as_user_traffic(void) {
    static unsigned char buf[4096];
    for (int splice_on = 0; splice_on < 2; splice_on++) {
        int node[2], cli[2];
        if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, node) != 0 ||
            socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, cli) != 0) abort();
        struct conn *c = side_conn(53998, 0, 1);
        c->fd = node[1];
        c->cfd = cli[1];
        c->raw = RAW_NODE_NB;
        unsigned limit = g_raw_pool.limit;
        int stats = g_stats;
        g_raw_pool.limit = splice_on ? 2 : 0;
        g_stats = 1;
        uint64_t rx = g_kb.rx, tx = g_kb.tx, sp = g_spliced[0] + g_spliced[1];
        if (write(node[0], buf, 4000) != 4000 || write(cli[0], buf, 300) != 300) abort();
        conn_raw_drive(c, DIAL_RAW_RX, sizeof buf);
        conn_raw_drive(c, DIAL_RAW_TX, sizeof buf);
        sp = g_spliced[0] + g_spliced[1] - sp;
        check(sp == (splice_on ? 4300u : 0u), "raw relay fixture: spliced or copied as asked");
        check(g_kb.rx - rx == 4000 && g_kb.tx - tx == 300, "user bytes: the raw relay's bytes count, both ways");
        g_stats = stats;
        conn_raw_close(c);
        g_raw_pool.limit = limit;
        close(node[0]); close(node[1]); close(cli[0]); close(cli[1]);
        c->fd = c->cfd = -1;
        c->raw = 0;
        conn_drop(c);
    }
}

static void ub_put(const char *dir, const char *name, const char *text) {
    char p[256];
    snprintf(p, sizeof p, "%s/tvs9/statistics/%s", dir, name);
    FILE *f = fopen(p, "we");
    if (!f || fputs(text, f) < 0 || fclose(f) != 0) abort();
}

static void t_user_bytes_count_the_tun_device(void) {
    char dir[] = "/tmp/tunnelmatch-net.XXXXXX", p[256];
    if (!mkdtemp(dir)) abort();
    snprintf(p, sizeof p, "%s/tvs9", dir);
    mkdir(p, 0700);
    snprintf(p, sizeof p, "%s/tvs9/statistics", dir);
    mkdir(p, 0700);
    ub_put(dir, "rx_bytes", "6000000000\n");
    ub_put(dir, "tx_bytes", "70\n");
    const char *dev = g_dev, *net = g_sysfs_net;
    g_dev = NULL;
    uint64_t before = stack_user_bytes();
    g_dev = "tvs9";
    g_sysfs_net = dir;
    uint64_t with = stack_user_bytes();
    g_dev = dev;
    g_sysfs_net = net;
    check(with - before == 6000000070ull, "user bytes: the TUN device counts, both ways, past 32 bits");
    snprintf(p, sizeof p, "%s/tvs9/statistics/rx_bytes", dir); unlink(p);
    snprintf(p, sizeof p, "%s/tvs9/statistics/tx_bytes", dir); unlink(p);
    snprintf(p, sizeof p, "%s/tvs9/statistics", dir); rmdir(p);
    snprintf(p, sizeof p, "%s/tvs9", dir); rmdir(p);
    rmdir(dir);
}

/* Catches freeing a pending record under its connector (use after free). */
static void t_k_close_pending(void) {
    k_vless();
    int in0 = __atomic_load_n(&g_connect_in, __ATOMIC_ACQUIRE);
    __atomic_store_n(&g_connect_hold, 1, __ATOMIC_RELEASE);
    int fd = k_dial(ip4(10, 0, 0, 8), 443, 1);
    for (int i = 0; i < 500 && __atomic_load_n(&g_connect_in, __ATOMIC_ACQUIRE) == in0; i++) spin(1);
    struct conn *c = k_conn_of(fd);
    int pend = c && c->pending;
    if (!pend)
        fprintf(stderr, "close during a connector job: fd %d conn %s pending %d done %d connects %d seen %c\n", fd,
                c ? "found" : "gone", c ? c->pending : -1, c ? __atomic_load_n(&c->done, __ATOMIC_ACQUIRE) : -1,
                __atomic_load_n(&g_connect_in, __ATOMIC_ACQUIRE) - in0, k_seen(fd));
    char out[4096];
    out_start();
    k_cmd("10.0.0.0/8\n\n", 1);
    spin(2);
    out_end(out, sizeof out);
    int marked = k_conn_of(fd) == c && c && c->pending && c->client_gone && k_seen(fd) == 'W';
    __atomic_store_n(&g_connect_hold, 0, __ATOMIC_RELEASE);
    int s = k_wait(fd, 100);
    check(fd >= 0 && pend, "close during a connector job: fixture: the connection is with its connector");
    check(marked && strstr(out, "{\"type\":\"close\",\"count\":1}") != NULL,
          "  the close marks it and counts it, without touching it");
    check(s == 'R' && !k_conn_of(fd), "  reset after the connector reports");
    close(fd);
}

/* Catches a cut node link passed on as a clean end. */
static void t_k_aborted(void) {
    k_fake();
    int fd = k_dial(ip4(10, 0, 0, 10), 443, 1);
    struct conn *c = k_ready(fd, 300);
    int s = c ? pm_srv_of(c) : -1;
    if (s < 0 || send(s, "abc", 3, 0) != 3) { check(0, "fixture: node send failed"); close(fd); return; }
    char b[8];
    int st = k_wait(fd, 50);
    ssize_t r = recv(fd, b, sizeof b, MSG_DONTWAIT);
    pm_srv_rst(s);
    check(st == 'D' && r == 3 && k_wait(fd, 50) == 'R', "an aborted node resets the client");
    close(fd);
}

/* Catches a truncated download looking whole: FIN only after the held tail is written. */
static void t_k_fin(void) {
    static unsigned char big[200000], got[200000];
    for (size_t i = 0; i < sizeof big; i++) big[i] = pat(i + 3);
    k_fake();
    int fd = k_sock(ip4(10, 0, 0, 11), 443, 1);
    int small = 4096;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &small, sizeof small);
    k_connect(fd);
    struct conn *c = k_ready(fd, 300);
    if (!c) { check(0, "fixture: FIN connection did not open"); close(fd); return; }
    setsockopt(c->cfd, SOL_SOCKET, SO_SNDBUF, &small, sizeof small);
    int s = pm_srv_of(c);
    fcntl(s, F_SETFL, fcntl(s, F_GETFL) | O_NONBLOCK);
    size_t off = 0, rx = 0;
    int shut = 0, end = 'W';
    for (int i = 0; i < 40000 && end == 'W'; i++) {
        if (off < sizeof big) {
            ssize_t w = send(s, big + off, sizeof big - off, MSG_DONTWAIT);
            if (w > 0) off += (size_t)w;
        } else if (!shut) {
            shutdown(s, SHUT_WR);
            shut = 1;
        }
        loop_turn(&g_L, 1);
        if (i % 4) continue;
        ssize_t r = recv(fd, got + rx, sizeof got - rx > 1000 ? 1000 : sizeof got - rx, MSG_DONTWAIT);
        if (r > 0) rx += (size_t)r;
        else if (r == 0) end = 'F';
        else if (errno == ECONNRESET) end = 'R';
    }
    check(end == 'F' && rx == sizeof big && !memcmp(got, big, sizeof big),
          "a closed node ends with FIN after the whole tail");
    close(fd);
    close(s);
}

/* Catches: an accepted socket closed with a FIN when the process dies, so an unfinished download reads as complete. */
static void t_k_killed_resets(void) {
    k_vless();
    k_cmd("198.18.0.15 10.1.2.7\n\n", 0);
    int fd = k_dial(FAKE(15), 443, 1);
    struct conn *c = k_ready(fd, 200);
    if (!c || c->cfd < 0) {
        check(0, "fixture: an open socket connection");
        if (fd >= 0) close(fd);
        return;
    }
    pid_t kid = fork();
    if (kid == 0) {
        for (;;) pause();
    }
    close(c->cfd);
    c->cfd = -1;
    kill(kid, SIGKILL);
    waitpid(kid, NULL, 0);
    check(k_seen(fd) == 'R', "a killed process holding an unfinished redirected download resets it");
    close(fd);
}

/* Catches a second loop opening the same parked socket: only the listener's loop owns the park list. */
static int g_w1_stop, g_w1_turns, g_w1_most = -1;
static void *w1_loop(void *arg) {
    (void)arg;
    static struct loop l1;
    struct tun_dev t;
    memset(&t, 0, sizeof t);
    t.fd = -1;
    if (conn_table_init() != 0 || loop_open(&l1, &t, 0) != 0) return NULL;
    int most = 0;
    while (!__atomic_load_n(&g_w1_stop, __ATOMIC_ACQUIRE)) {
        loop_turn(&l1, 5);
        if (g_live_n > most) most = g_live_n;
        __atomic_add_fetch(&g_w1_turns, 1, __ATOMIC_RELEASE);
    }
    while (g_live_n) conn_drop(&g_conns[g_live[0]]);
    loop_close(&l1);
    conn_table_free();
    __atomic_store_n(&g_w1_most, most, __ATOMIC_RELEASE);
    return NULL;
}

static void t_k_two_loops(void) {
    k_vless();
    pthread_t t;
    if (pthread_create(&t, NULL, w1_loop, NULL) != 0) { check(0, "fixture: second loop thread"); return; }
    while (__atomic_load_n(&g_w1_turns, __ATOMIC_ACQUIRE) < 3) usleep(1000);
    int fd = k_dial(FAKE(24), 443, 1);
    for (int i = 0; i < 10 && !g_park_n; i++) spin(1);
    int parked = g_park_n;
    k_cmd("198.18.0.24 10.2.4.6\n\n", 0);
    usleep(60000);
    int kept = g_park_n;
    for (int i = 0; i < 10 && !k_conn_of(fd); i++) spin(1);
    struct conn *c = k_conn_of(fd);
    __atomic_store_n(&g_w1_stop, 1, __ATOMIC_RELEASE);
    pthread_join(t, NULL);
    check(parked == 1 && kept == 1 && c && c->key.dst.v4 == ip4(10, 2, 4, 6) && k_seen(fd) == 'W' &&
              __atomic_load_n(&g_w1_most, __ATOMIC_ACQUIRE) == 0,
          "two loops: only the listener's loop opens a parked socket, once");
    if (fd >= 0) close(fd);
}

struct tcp_fixture {
    pthread_barrier_t step;
    int stop, report, started, live, upstream, pause_close;
    uint32_t dst;
};

static int g_tcp_fixture_hold, g_tcp_fixture_dialed, g_tcp_fixture_stale;
static __thread struct tcp_fixture *g_tcp_fixture;

static int tcp_fixture_connect(const void *ctx, void *sess, int timeout) {
    if (__atomic_load_n(&g_tcp_fixture_hold, __ATOMIC_ACQUIRE)) {
        __atomic_store_n(&g_tcp_fixture_dialed, 1, __ATOMIC_RELEASE);
        while (__atomic_load_n(&g_tcp_fixture_hold, __ATOMIC_ACQUIRE)) usleep(1000);
    }
    return f_connect(ctx, sess, timeout);
}

static int tcp_fixture_stale(const void *ctx, const void *sess) {
    (void)ctx;
    (void)sess;
    return g_tcp_fixture_stale;
}

static void tcp_fixture_close(void *sess) {
    struct tcp_fixture *f = g_tcp_fixture;
    if (f && f->pause_close) {
        f->pause_close = 0;
        pthread_barrier_wait(&f->step);
        pthread_barrier_wait(&f->step);
    }
    f_close(sess);
}

static void *tcp_test_turns(void *arg) {
    struct tcp_fixture *f = arg;
    struct loop L;
    struct tun_dev tun = { .fd = -1 };
    worker_init(1);
    g_tcp_fixture = f;
    g_slot_count = g_tcp_cap;
    f->started = conn_table_init() == 0 && loop_open(&L, &tun, 0) == 0;
    L.tcp = &g_tcp_lanes[0];
    tcp_worker_ready(L.tcp, f->started ? L.efd : -1);
    for (;;) {
        pthread_barrier_wait(&f->step);
        if (f->stop) break;
        if (f->started) {
            if (f->report) g_kb.at = now_ns() - KB_PERIOD_NS;
            loop_turn(&L, 0);
            f->live = g_live_n;
            f->upstream = -1;
            if (g_live_n) {
                struct conn *c = &g_conns[g_live[0]];
                f->dst = c->key.dst.v4;
                if (!c->pending) f->upstream = pm_srv_of(c);
            }
        }
        pthread_barrier_wait(&f->step);
    }
    if (f->started) {
        tcp_retire(L.tcp, 0);
        if (connq_release(g_conns) == 0) {
            while (g_live_n) conn_drop(&g_conns[g_live[0]]);
            conn_table_free();
        } else {
            L.efd = -1;
        }
        loop_close(&L);
    }
    return NULL;
}

static void tcp_step(struct tcp_fixture *f) {
    pthread_barrier_wait(&f->step);
    pthread_barrier_wait(&f->step);
}

static void lanes_set(int n0, int free0, int n1, int free1) {
    memset(g_tcp_lanes, 0, sizeof g_tcp_lanes);
    g_tcp_lanes[0] = (struct tcp_lane){ .n = n0, .free = free0, .running = 1, .efd = -1 };
    g_tcp_lanes[1] = (struct tcp_lane){ .n = n1, .free = free1, .running = 1, .efd = -1 };
}

static void t_tcp_pick(void) {
    int keep_free = g_free_n, keep_n = g_tcp_n, keep_slots = g_slot_count, keep_cap = g_conn_cap;
    g_slot_count = MAX_CONNS;
    g_conn_cap = MAX_CONNS;
    g_free_n = 0;
    g_tcp_n = 3;

    lanes_set(0, 5, 0, 5);
    g_tcp_cursor = 1;
    int a = tcp_pick();
    check(a == 1 && g_tcp_cursor == 2, "pick: the cursor's worker with room, the cursor moves past it");

    lanes_set(0, 5, 0, 5);
    g_tcp_lanes[0].retiring = 1;
    g_tcp_cursor = 1;
    check(tcp_pick() == 2, "pick: a retiring worker is skipped");

    lanes_set(TCP_HANDOFF_MAX, 100, 0, 5);
    g_tcp_cursor = 1;
    check(tcp_pick() == 2, "pick: a worker with a full mailbox is skipped");

    lanes_set(0, 1, 0, 5);
    g_tcp_cursor = 1;
    check(tcp_pick() == 1, "pick: one free slot is room");

    lanes_set(2, 2, 0, 5);
    g_tcp_cursor = 1;
    check(tcp_pick() == 2, "pick: queued offers count against a worker's free slots");

    lanes_set(0, 0, 0, 0);
    g_tcp_cursor = 2;
    check(tcp_pick() == 2, "pick: with no room anywhere the first eligible owner from the cursor");

    g_free_n = 3;
    lanes_set(0, 0, 0, 0);
    g_tcp_lanes[1].running = 0;
    g_tcp_cursor = 1;
    check(tcp_pick() == 0, "pick: the listener takes the flow when only it has room");

    memset(g_tcp_lanes, 0, sizeof g_tcp_lanes);
    g_tcp_cursor = 0;
    g_free_n = keep_free;
    g_tcp_n = keep_n;
    g_slot_count = keep_slots;
    g_conn_cap = keep_cap;
}

static void t_tcp_close_fence(void) {
    int keep_n = g_tcp_n, keep_main = g_tcp_main_efd;
    int e0 = eventfd(0, EFD_NONBLOCK), em = eventfd(0, EFD_NONBLOCK);
    g_tcp_n = 3;
    memset(g_tcp_lanes, 0, sizeof g_tcp_lanes);
    g_tcp_lanes[0] = (struct tcp_lane){ .running = 1, .efd = e0 };
    g_tcp_lanes[1] = (struct tcp_lane){ .running = 0, .efd = -1 };
    struct cm_addr base = cm_v4(ip4(10, 9, 0, 0));
    uint8_t len = 112;
    int started = tcp_close_start(&base, &len, 1);
    uint64_t v = 0;
    check(started && g_tcp_close.pending == 1 && g_tcp_lanes[0].closing && !g_tcp_lanes[1].closing &&
              read(e0, &v, sizeof v) == sizeof v,
          "close fence: only a running worker is asked, and woken");
    g_tcp_main_efd = em;
    tcp_close_done(&g_tcp_lanes[0], 3);
    check(g_tcp_close.pending == 0 && g_tcp_close.count == 3 && !g_tcp_lanes[0].closing &&
              read(em, &v, sizeof v) == sizeof v,
          "close fence: the last reply counts its sockets and wakes the listener");
    memset(g_tcp_lanes, 0, sizeof g_tcp_lanes);
    memset(&g_tcp_close, 0, sizeof g_tcp_close);
    g_tcp_n = keep_n;
    g_tcp_main_efd = keep_main;
    close(e0);
    close(em);
}

static void *retire_thread(void *arg) {
    tcp_retire(arg, 1);
    return NULL;
}

static void t_tcp_retire_counts_queued(void) {
    int keep_n = g_tcp_n;
    g_tcp_n = 2;
    memset(g_tcp_lanes, 0, sizeof g_tcp_lanes);
    struct tcp_lane *w = &g_tcp_lanes[0];
    *w = (struct tcp_lane){ .running = 1, .closing = 1, .efd = -1, .n = 2 };
    w->q[0] = (struct tcp_offer){ .od = cm_v4(ip4(10, 9, 0, 1)), .fd = socket(AF_INET, SOCK_STREAM, 0) };
    w->q[1] = (struct tcp_offer){ .od = cm_v4(ip4(10, 10, 0, 1)), .fd = socket(AF_INET, SOCK_STREAM, 0) };
    g_tcp_close.base[0] = cm_v4(ip4(10, 9, 0, 0));
    g_tcp_close.len[0] = 112;
    g_tcp_close.n = 1;
    g_tcp_close.pending = 1;
    g_tcp_close.count = 0;
    pthread_t t;
    int ok = pthread_create(&t, NULL, retire_thread, w) == 0;
    if (ok) pthread_join(t, NULL);
    check(ok && g_tcp_close.count == 1 && g_tcp_close.pending == 0 && !w->running && !w->n,
          "retire: a queued socket inside the close is counted once, the fence completes");
    memset(g_tcp_lanes, 0, sizeof g_tcp_lanes);
    memset(&g_tcp_close, 0, sizeof g_tcp_close);
    g_tcp_n = keep_n;
}

struct retire_probe {
    struct tcp_lane *w;
    int kept, hint;
};

static void *retire_pending_thread(void *arg) {
    struct retire_probe *p = arg;
    if (conn_table_init() != 0) return NULL;
    struct conn *c = conn_new(&g_tun);
    if (!c) return NULL;
    live_put(c);
    c->pending = 1;
    c->cfd = -1;
    tcp_retire(p->w, 1);
    p->kept = g_live_n == 1 && g_conns[g_live[0]].pending;
    g_live_n = 0;
    conn_table_free();
    return NULL;
}

static void *handoff_thread(void *arg) {
    struct retire_probe *p = arg;
    struct loop L = { .tcp = p->w, .tun = g_tun };
    int before = conn_free_n();
    tcp_handoffs(&L);
    p->hint = __atomic_load_n(&p->w->free, __ATOMIC_RELAXED) == before - 2;
    return NULL;
}

static void t_tcp_retire_keeps_pending(void) {
    int keep_n = g_tcp_n;
    g_tcp_n = 2;
    memset(g_tcp_lanes, 0, sizeof g_tcp_lanes);
    struct retire_probe p = { .w = &g_tcp_lanes[0] };
    *p.w = (struct tcp_lane){ .running = 1, .efd = -1 };
    pthread_t t;
    int ok = pthread_create(&t, NULL, retire_pending_thread, &p) == 0;
    if (ok) pthread_join(t, NULL);
    check(ok && p.kept, "retire: a session still with its connector stays in the table");

    *p.w = (struct tcp_lane){ .running = 1, .closing = 1, .efd = -1, .n = 2 };
    p.w->q[0] = (struct tcp_offer){ .od = cm_v4(ip4(10, 9, 0, 1)), .fd = socket(AF_INET, SOCK_STREAM, 0) };
    p.w->q[1] = (struct tcp_offer){ .od = cm_v4(ip4(10, 9, 0, 2)), .fd = socket(AF_INET, SOCK_STREAM, 0) };
    g_tcp_close.base[0] = cm_v4(ip4(10, 9, 0, 0));
    g_tcp_close.len[0] = 112;
    g_tcp_close.n = 1;
    g_tcp_close.pending = 1;
    ok = pthread_create(&t, NULL, handoff_thread, &p) == 0;
    if (ok) pthread_join(t, NULL);
    check(ok && p.hint && g_tcp_close.count == 2 && !p.w->n,
          "handoff: the worker's free hint drops by the batch it took");
    memset(g_tcp_lanes, 0, sizeof g_tcp_lanes);
    memset(&g_tcp_close, 0, sizeof g_tcp_close);
    g_tcp_n = keep_n;
}

static void t_tcp_fd_split(void) {
    pid_t pid = fork();
    if (pid == 0) {
        g_loops = 1;
        g_tcp_n = 2;
        g_splice_enabled = 0;
        rlim_t lim = (rlim_t)FD_FIXED + PARK_MIN + 2 * (rlim_t)MUX_IDX_MAX + TCP_FD_FIXED + 400;
        struct rlimit rl = { lim, lim };
        if (setrlimit(RLIMIT_NOFILE, &rl) != 0) _exit(2);
        fd_limits_init();
        rlim_t used = (rlim_t)FD_FIXED + FD_LOOP(g_conn_cap) + FD_LOOP(g_tcp_cap) + TCP_FD_FIXED;
        _exit(g_tcp_n == 2 && g_tcp_cap == 100 && g_conn_cap == 100 && used <= lim ? 0 : 1);
    }
    int st = 0;
    check(pid > 0 && waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0,
          "fd budget: a tight limit is split evenly between the listener and the worker");
    g_tcp_n = 2;
    check(mux_loops() == g_loops + 1, "mux budgets divide over every loop and worker");
    g_tcp_n = 1;
}

static void t_k_worker_handoffs(void) {
    k_fake();
    static struct dialer_ops ops;
    static struct dialer dial = { .ops = &ops, .ctx = &g_fn[0], .silence_s = 20 };
    ops = f_ops;
    ops.close = tcp_fixture_close;
    ops.connect = tcp_fixture_connect;
    ops.stale = tcp_fixture_stale;
    stack_setup(&dial);
    struct tcp_fixture f = { .upstream = -1 };
    if (pthread_barrier_init(&f.step, NULL, 2) != 0) {
        check(0, "fixture: TCP worker barrier");
        return;
    }
    g_tcp_n = 2;
    g_tcp_cap = 8;
    pthread_t tid;
    if (pthread_create(&tid, NULL, tcp_test_turns, &f) != 0) {
        check(0, "fixture: TCP worker thread");
        g_tcp_n = 1;
        pthread_barrier_destroy(&f.step);
        return;
    }
    tcp_listener_ready(g_L.efd);
    check(f.started && g_tcp_lanes[0].running, "fixture: TCP-only worker attached to its wakeup fd");

    int local = k_dial(ip4(10, 7, 0, 1), 443, 1);
    check(k_ready(local, 100) != NULL, "kernel TCP workers: the first redirected flow stays on the listener");
    int remote = k_dial(FAKE(201), 443, 1);
    spin(1);
    int parked = g_park_n;
    k_cmd("198.18.0.201 10.77.0.1\n\n", 0);
    spin(1);
    check(parked == 1 && g_park_n == 0 && !k_conn_of(remote) && g_tcp_lanes[0].n == 1,
          "  a FakeIP answer hands a socket to the other owner before allocating it");
    for (int i = 0; i < 100 && f.upstream < 0; i++) {
        tcp_step(&f);
        if (f.upstream < 0) usleep(1000);
    }
    check(f.live == 1 && f.dst == ip4(10, 77, 0, 1) && f.upstream >= 0,
          "  the worker owns the flow and dials the resolved address");

    char out[4096], buf[8];
    uint64_t rx, tx;
    int n;
    g_kb.sent_rx = g_kb.rx;
    g_kb.sent_tx = g_kb.tx;
    ssize_t up = remote >= 0 ? send(remote, "up", 2, MSG_NOSIGNAL) : -1;
    ssize_t down = f.upstream >= 0 ? send(f.upstream, "down", 4, MSG_NOSIGNAL) : -1;
    f.report = 1;
    for (int i = 0; i < 10; i++) {
        tcp_step(&f);
        if (k_seen(remote) == 'D') break;
        usleep(1000);
    }
    g_kb.at = now_ns() - KB_PERIOD_NS;
    out_start();
    loop_turn(&g_L, 0);
    out_end(out, sizeof out);
    kb_sum(out, &rx, &tx, &n);
    check(up == 2 && down == 4 && n == 1 && rx == 4 && tx == 2 &&
              recv(remote, buf, sizeof buf, MSG_DONTWAIT) == 4 && !memcmp(buf, "down", 4),
          "  the listener reports the worker's upload and download bytes once");

    g_tcp_cursor = 1;
    int queued = k_dial(ip4(10, 7, 0, 2), 443, 1);
    int missed = k_dial(FAKE(202), 443, 1);
    spin(1);
    check(g_tcp_lanes[0].n == 1 && g_park_n == 1, "fixture: one queued and one parked socket");

    k_cmd("10.7.0.0/16\n198.18.0.201/32\n198.18.0.202/32\n\n", 1);
    k_cmd("\n", 1);
    out_start();
    spin(1);
    out_end(out, sizeof out);
    check(g_L.lst_paused && k_seen(local) == 'R' && !strstr(out, "\"type\":\"close\""),
          "  the close pauses dispatch and waits for the worker before acknowledging");

    out_start();
    tcp_step(&f);
    spin(1);
    out_end(out, sizeof out);
    const char *four = strstr(out, "{\"type\":\"close\",\"count\":4}");
    check(!g_L.lst_paused && g_park_n == 0 && f.live == 0 &&
              k_seen(remote) == 'R' && k_seen(queued) == 'R' && k_seen(missed) == 'R' &&
              count_of(out, "\"type\":\"close\"") == 2 && four &&
              strstr(four, "{\"type\":\"close\",\"count\":0}"),
          "  close acknowledges parked, queued and live sockets once, in command order");

    g_tcp_cursor = 1;
    int waiting = k_dial(ip4(10, 7, 0, 7), 443, 1);
    k_cmd("10.7.0.7/32\n\n", 1);
    struct pollfd ready[] = {{g_lst[0], POLLIN, 0}, {g_L.ctl, POLLIN, 0}};
    check(waiting >= 0 && poll(ready, 2, 0) == 2 &&
              (ready[0].revents & POLLIN) && (ready[1].revents & POLLIN),
          "fixture: a redirected client and its matching close are ready in the same turn");
    out_start();
    spin(1);
    out_end(out, sizeof out);
    check(g_L.lst_paused && g_tcp_lanes[0].n == 1 && !strstr(out, "\"type\":\"close\""),
          "  a ready listener hands off the client before starting the close fence");
    out_start();
    tcp_step(&f);
    spin(1);
    out_end(out, sizeof out);
    check(!g_L.lst_paused && !g_tcp_lanes[0].n && !f.live && k_seen(waiting) == 'R' &&
              count_of(out, "\"type\":\"close\"") == 1 && strstr(out, "{\"type\":\"close\",\"count\":1}"),
          "  the close fence resets the co-ready client before acknowledging it");
    if (waiting >= 0) close(waiting);

    __atomic_store_n(&g_tcp_fixture_hold, 1, __ATOMIC_RELEASE);
    g_tcp_cursor = 1;
    int dialing = k_dial(ip4(10, 7, 0, 3), 443, 1);
    spin(1);
    tcp_step(&f);
    for (int i = 0; i < 100 && !__atomic_load_n(&g_tcp_fixture_dialed, __ATOMIC_ACQUIRE); i++) usleep(1000);
    check(f.live == 1 && f.upstream < 0 && __atomic_load_n(&g_tcp_fixture_dialed, __ATOMIC_ACQUIRE),
          "fixture: the worker's session is with a connector");
    k_cmd("10.7.0.0/16\n\n", 1);
    k_cmd("10.7.0.0/16\n\n", 1);
    out_start();
    for (int i = 0; i < 3; i++) {
        spin(1);
        tcp_step(&f);
    }
    out_end(out, sizeof out);
    const char *one = strstr(out, "{\"type\":\"close\",\"count\":1}");
    check(f.live == 1 && k_seen(dialing) == 'W' && count_of(out, "\"type\":\"close\"") == 2 && one &&
              strstr(one, "{\"type\":\"close\",\"count\":0}"),
          "  overlapping closes count a pending session once and leave it with the connector");
    __atomic_store_n(&g_tcp_fixture_hold, 0, __ATOMIC_RELEASE);
    for (int i = 0; i < 100 && f.live; i++) {
        tcp_step(&f);
        if (f.live) usleep(1000);
    }
    check(!f.live && k_seen(dialing) == 'R', "  completion wakes the owner and resets the fenced client");

    g_tcp_cursor = 1;
    int stale = k_dial(ip4(10, 7, 0, 4), 443, 1);
    spin(1);
    for (int i = 0; i < 100 && f.upstream < 0; i++) {
        tcp_step(&f);
        if (f.upstream < 0) usleep(1000);
    }
    check(f.upstream >= 0, "fixture: an established flow on the auxiliary loop");
    g_tcp_fixture_stale = 1;
    stack_nodes_changed();
    tcp_step(&f);
    check(!f.live && k_seen(stale) == 'R', "  the auxiliary observes a failover epoch");
    g_tcp_fixture_stale = 0;

    g_tcp_cursor = 1;
    k_cmd("198.18.0.203 2001:db8::40\n\n", 0);
    int six = k_dial(FAKE(203), 443, 1);
    spin(1);
    for (int i = 0; i < 100 && f.upstream < 0; i++) {
        tcp_step(&f);
        if (f.upstream < 0) usleep(1000);
    }
    check(f.live == 1 && f.upstream >= 0, "fixture: a flow with an IPv6 real on the auxiliary loop");
    struct pollfd woken = { g_tcp_lanes[0].efd, POLLIN, 0 };
    int before = poll(&woken, 1, 0);
    stack_tcp6(0);
    check(before == 0 && poll(&woken, 1, 0) == 1, "  the end of IPv6 wakes the auxiliary");
    tcp_step(&f);
    check(!f.live && k_seen(six) == 'R', "  and it resets its flow");
    if (six >= 0) close(six);

    g_tcp_cursor = 1;
    int leaving = k_dial(ip4(10, 7, 0, 5), 443, 1);
    spin(1);
    for (int i = 0; i < 100 && f.upstream < 0; i++) {
        tcp_step(&f);
        if (f.upstream < 0) usleep(1000);
    }
    int leaving_upstream = f.upstream;
    g_tcp_cursor = 1;
    int retiring = k_dial(ip4(10, 7, 0, 6), 443, 1);
    spin(1);
    int paused = f.live == 1 && leaving_upstream >= 0;
    check(paused, "fixture: a retiring owner has an established upstream session");
    f.pause_close = paused;
    f.stop = 1;
    pthread_barrier_wait(&f.step);
    int fallback = -1;
    if (paused) {
        pthread_barrier_wait(&f.step);
        g_tcp_cursor = 1;
        fallback = k_dial(ip4(10, 8, 0, 1), 443, 1);
        check(k_ready(fallback, 100) != NULL, "  dispatch skips the retiring worker");
        k_cmd("10.7.0.0/16\n\n", 1);
        out_start();
        spin(1);
        out_end(out, sizeof out);
        check(g_L.lst_paused && k_seen(retiring) == 'R' && k_seen(leaving) == 'R' &&
                  k_seen(leaving_upstream) == 'W' && !strstr(out, "\"type\":\"close\""),
              "  a close started during retirement waits for the upstream session to close");
        pthread_barrier_wait(&f.step);
    }
    pthread_join(tid, NULL);
    pthread_barrier_destroy(&f.step);
    out_start();
    spin(1);
    out_end(out, sizeof out);
    check(!g_L.lst_paused && k_seen(leaving_upstream) == 'F' && !g_tcp_lanes[0].running &&
              count_of(out, "\"type\":\"close\"") == 1 && strstr(out, "{\"type\":\"close\",\"count\":0}"),
          "  retirement completes the fence without counting sockets that were already reset");

    int clients[] = { local, remote, queued, missed, dialing, stale, leaving, retiring, fallback };
    for (size_t i = 0; i < sizeof clients / sizeof clients[0]; i++)
        if (clients[i] >= 0) close(clients[i]);
    g_tcp_n = 1;
    g_tcp_main_efd = -1;
    k_reset();
    srv_reset();
}

/* Catches a client error during the ring flush left to idle eviction instead of a reset. */
static void t_k_flush_error(void) {
    static unsigned char big[1 << 19];
    for (size_t i = 0; i < sizeof big; i++) big[i] = pat(i);
    k_fake();
    int fd = k_sock(ip4(10, 0, 0, 13), 443, 1);
    int small = 4096;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &small, sizeof small);
    k_connect(fd);
    struct conn *c = k_ready(fd, 300);
    if (!c) { check(0, "fixture: flush-error connection did not open"); close(fd); return; }
    setsockopt(c->cfd, SOL_SOCKET, SO_SNDBUF, &small, sizeof small);
    int s = pm_srv_of(c);
    fcntl(s, F_SETFL, fcntl(s, F_GETFL) | O_NONBLOCK);
    size_t off = 0;
    for (int i = 0; i < 100 && !c->rtx.len; i++) {
        ssize_t w = send(s, big + off, sizeof big - off, MSG_DONTWAIT);
        if (w > 0) off += (size_t)w;
        loop_turn(&g_L, 2);
    }
    int held = c->rtx.len > 0;
    sock_rst(fd);
    int gone = 0;
    for (int i = 0; i < 20 && !gone; i++) {
        loop_turn(&g_L, 10);
        gone = !c->used || !c->sock;
    }
    check(held && gone, "a client error while the tail is held resets the connection");
}

/* Catches a failed connect left open instead of reset. */
static void t_k_no_node(void) {
    k_fake();
    g_fn[0].alive = 0;
    int fd = k_dial(ip4(10, 0, 0, 12), 443, 1);
    int s = k_wait(fd, 100);
    g_fn[0].alive = 1;
    check(s == 'R' && !k_conn_of(fd), "no active node: the connection is reset when the connector reports");
    close(fd);
}

static void miss_set(void) {
    g_miss.since = 1;
    g_miss.miss = 3;
    g_miss.answered = 2;
    g_miss.timed_out = 1;
    g_miss.max_ms = 17;
}

static void miss_early(void *arg) {
    (void)arg;
    miss_set();
    miss_report(60000000000ull);
}

static void miss_line(void *arg) {
    (void)arg;
    miss_set();
    miss_report(60000000001ull);
}

static void quiet_minute(void *arg) {
    (void)arg;
    memset(&g_miss, 0, sizeof g_miss);
    g_miss.since = 1;
    miss_report(60000000001ull);
}

static void v6_wish(int on) {
    stack_tcp6(on);
    spin(1);
}

static void lst_begin(void *arg) { lst_start(arg); }

static void t_k_slot0_not_stop(void) {
    k_vless();
    k_cmd("198.18.0.11 10.1.2.3\n\n", 0);
    for (int i = 0; i < g_free_n; i++) {
        if (g_freelist[i] != 0) continue;
        g_freelist[i] = g_freelist[g_free_n - 1];
        g_freelist[g_free_n - 1] = 0;
        break;
    }
    int fd = k_dial(FAKE(11), 443, 1);
    struct conn *s = k_ready(fd, 200);
    struct conn *t = s && s - g_conns == 0 ? open_conn(65535) : NULL;
    if (!t || g_L.stop_in != 1) {
        check(0, "fixture: a socket connection in slot 0, a TUN connection, the loop armed for stop");
        if (fd >= 0) close(fd);
        return;
    }
    uint32_t a = t->client_ack, o = t->our_seq;
    dev_drain(NULL);
    if (send(fd, "hello", 5, 0) != 5) check(0, "fixture: client send failed");
    static unsigned char w[4096];
    size_t n = 0;
    for (int i = 0; i < 100 && n < 31; i++) {
        spin(1);
        n = wire_of(s, w, sizeof w);
    }
    uint32_t seq[4], ack[4];
    int wrong;
    int rst = stop_rsts(CLI_PORT, seq, ack, 4, &wrong);
    check(n == 31 && !memcmp(w + 26, "hello", 5) && rst == 0 && g_L.stop_in == 1,
          "socket slot 0 readable: its data is pumped, no TUN connection is reset, the stop stays armed");
    uint64_t one = 1;
    if (write(g_stop_efd, &one, sizeof one) != (ssize_t)sizeof one) check(0, "fixture: stop write");
    spin(2);
    rst = stop_rsts(CLI_PORT, seq, ack, 4, &wrong);
    check(rst == 2 && seq[0] == a && seq[1] == o && g_L.stop_in == 0, "  and the stop itself still resets the TUN connection");
    uint64_t t0 = now_ns();
    loop_turn(&g_L, 40);
    check(now_ns() - t0 >= 30 * 1000000ull, "  a loop that answered the stop no longer wakes on it");
    uint64_t v;
    ssize_t rd = read(g_stop_efd, &v, sizeof v);
    (void)rd;
    close(fd);
    if (lst_start(&(struct tun_cfg){ .tcp6 = 1 }) != 0) check(0, "fixture: listener reopened");
    g_kport = stack_tcp_port();
    lst_arm(&g_L);
}

static void t_k_stop_resets_sockets(void) {
    k_vless();
    k_cmd("198.18.0.12 10.1.2.4\n\n", 0);
    k_cmd("198.18.0.13 10.1.2.5\n198.18.0.14 10.1.2.6\n\n", 0);
    int fd = k_dial(FAKE(12), 443, 1);
    struct conn *s = k_ready(fd, 200);
    int dfd = k_dial(FAKE(13), 443, 1);
    struct conn *d = k_ready(dfd, 200);
    int tfd = k_dial(FAKE(14), 443, 1);
    struct conn *t = k_ready(tfd, 200);
    v6_wish(1);
    int six = g_lst[1] >= 0;
    int pfd = k_dial(FAKE(23), 443, 1);
    for (int i = 0; i < 10 && !g_park_n; i++) spin(1);
    if (!s || s->cfd < 0 || !d || d->cfd < 0 || !t || t->cfd < 0 || g_park_n != 1) {
        check(0, "fixture: three open socket connections and one parked");
        if (fd >= 0) close(fd);
        if (dfd >= 0) close(dfd);
        if (tfd >= 0) close(tfd);
        if (pfd >= 0) close(pfd);
        return;
    }
    d->srv_closed = 1;
    t->srv_closed = 1;
    t->rtx.len = 10;
    stop_reset(&g_L.tun, 1);
    t->rtx.len = 0;
    close(s->cfd);
    s->cfd = -1;
    close(d->cfd);
    d->cfd = -1;
    close(t->cfd);
    t->cfd = -1;
    close(g_park[0].fd);
    g_park_n = 0;
    check(k_seen(fd) == 'R' && k_seen(pfd) == 'R',
          "stop: an open and a parked redirected socket are reset when the process closes them");
    check(k_seen(tfd) == 'R', "  a finished node whose tail is still held is reset");
    close(tfd);
    check(k_seen(dfd) == 'F', "  a connection the node already finished ends with a FIN");
    int late = k_sock(FAKE(12), 443, 1);
    check(six && g_lst[0] < 0 && g_lst[1] < 0 && k_connect(late) < 0,
          "  and both listeners are closed, so nothing is accepted after the stop");
    v6_wish(1);
    check(g_lst[1] < 0, "  and the wish for IPv6 does not open one after the stop");
    if (late >= 0) close(late);
    close(fd);
    close(dfd);
    close(pfd);
}

#define IB_UUID "b831381d-6324-4d53-ad4f-8cda48b30811"
#define IB_L0 "vless://" IB_UUID "@ha:443?security=none&type=tcp#n0"
#define IB_L1 "vless://" IB_UUID "@hb:443?security=none&type=tcp#n1"
#define LO htonl(INADDR_LOOPBACK)

static void ib_nodes(void) {
    const char *l[2] = { IB_L0, IB_L1 };
    nodes_init(sizeof(struct vless_node));
    sl_set_interner(nodes_intern);
    for (int i = 0; i < 2; i++) {
        struct vless_node nd;
        memset(&nd, 0, sizeof nd);
        if (vless_parse_url(l[i], &nd) != 0 || nodes_add(&nd, l[i]) != i) check(0, "fixture: node store");
    }
    sl_set_interner(NULL);
}

static void ib_cmd(const char *body) {
    FILE *f = fmemopen((void *)body, strlen(body), "r");
    char *line = NULL;
    size_t cap = 0;
    if (!f) return;
    sl_set_interner(nodes_intern);
    ctlinb_read_cmd(f, &line, &cap);
    sl_set_interner(NULL);
    free(line);
    fclose(f);
}

static void ib_cmd_spin(void *arg) {
    ib_cmd(arg);
    spin(2);
}

static void ib_events(const char *body, char *out, size_t cap) {
    out_start();
    ib_cmd_spin((void *)body);
    out_end(out, cap);
}

static void srv_reset(void) {
    pthread_mutex_lock(&g_srv_mu);
    for (int i = 0; i < g_srv_n; i++)
        if (g_srv[i] >= 0) close(g_srv[i]);
    g_srv_n = 0;
    pthread_mutex_unlock(&g_srv_mu);
}

static int srv_count(void) {
    pthread_mutex_lock(&g_srv_mu);
    int n = g_srv_n;
    pthread_mutex_unlock(&g_srv_mu);
    return n;
}

static void ib_fixture(void) {
    k_reset();
    ib_cmd_spin("\n");
    srv_reset();
    all_alive();
    pool_new(1, POOL_BY_CONNECTION, 3);
}

static uint16_t free_port(uint32_t addr) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET };
    a.sin_addr.s_addr = addr;
    socklen_t l = sizeof a;
    uint16_t p = 0;
    if (fd >= 0 && bind(fd, (struct sockaddr *)&a, sizeof a) == 0 && getsockname(fd, (struct sockaddr *)&a, &l) == 0)
        p = ntohs(a.sin_port);
    if (fd >= 0) close(fd);
    return p;
}

static int ib_dial(uint32_t addr, uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port) };
    a.sin_addr.s_addr = addr;
    if (fd >= 0 && connect(fd, (struct sockaddr *)&a, sizeof a) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int ib_send_all(int fd, const void *p, size_t n) {
    return fd >= 0 && send(fd, p, n, MSG_NOSIGNAL) == (ssize_t)n ? 0 : -1;
}

static int ib_socks_at(uint32_t addr, uint16_t port, uint32_t dst, uint16_t dport) {
    int fd = ib_dial(addr, port);
    unsigned char m[13] = { 5, 1, 0, 5, 1, 0, 1 };
    memcpy(m + 7, &dst, 4);
    m[11] = (unsigned char)(dport >> 8);
    m[12] = (unsigned char)dport;
    if (fd >= 0 && ib_send_all(fd, m, sizeof m) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int ib_socks(uint16_t port, uint32_t dst) { return ib_socks_at(LO, port, dst, 443); }

static size_t ib_read(int fd, unsigned char *b, size_t want, int turns) {
    size_t got = 0;
    for (int i = 0; fd >= 0 && i < turns && got < want; i++) {
        loop_turn(&g_L, 10);
        ssize_t r = recv(fd, b + got, want - got, MSG_DONTWAIT);
        if (r > 0) got += (size_t)r;
        else if (r == 0 || (errno != EAGAIN && errno != EWOULDBLOCK)) break;
    }
    return got;
}

static const unsigned char IB_OK[12] = { 5, 0, 5, 0, 0, 1 };

static int ib_reply_is(int fd, unsigned char rep) {
    unsigned char r[12], want[12] = { 5, 0, 5, rep, 0, 1 };
    return ib_read(fd, r, sizeof r, 300) == sizeof r && !memcmp(r, want, sizeof r);
}

static int ib_reply_is_rest(int fd, unsigned char rep) {
    unsigned char r[10], want[10] = { 5, rep, 0, 1 };
    return ib_read(fd, r, sizeof r, 300) == sizeof r && !memcmp(r, want, sizeof r);
}

static int ib_open(uint16_t port, uint32_t dst, struct conn **cc, int *srv) {
    int fd = ib_socks(port, dst);
    int ok = ib_reply_is(fd, 0);
    struct conn *c = ok ? k_conn_of(fd) : NULL;
    *cc = c;
    *srv = c ? pm_srv_of(c) : -1;
    return fd;
}

static int ib_echo(int fd, int srv) {
    unsigned char b[4];
    if (srv < 0 || ib_send_all(fd, "ping", 4) != 0) return 0;
    size_t got = 0;
    for (int i = 0; i < 300 && got < 4; i++) {
        loop_turn(&g_L, 10);
        ssize_t r = recv(srv, b + got, 4 - got, MSG_DONTWAIT);
        if (r > 0) got += (size_t)r;
    }
    if (got != 4 || memcmp(b, "ping", 4) || ib_send_all(srv, "pong", 4) != 0) return 0;
    return ib_read(fd, b, 4, 300) == 4 && !memcmp(b, "pong", 4);
}

static void ib_line(char *cmd, size_t cap, uint32_t addr, uint16_t port, const char *creds, const char *link) {
    char a[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &addr, a, sizeof a);
    snprintf(cmd, cap, "%s:%u %s %s\n\n", a, port, creds, link);
}

static int ib_event(const char *out, uint16_t port, const char *state, const char *why_part) {
    char k[96];
    snprintf(k, sizeof k, "{\"type\":\"inbound\",\"port\":%u,\"state\":\"%s\",\"why\":\"", port, state);
    const char *p = strstr(out, k);
    if (!p) return 0;
    const char *e = strchr(p, '\n');
    const char *w = strstr(p + strlen(k), why_part);
    return *why_part ? w && (!e || w < e) : p[strlen(k)] == '"';
}

/* Catches an inbound that dials the pool's pick, or replies after the node's bytes instead of first. */
static void t_ib_listens_on_its_address(void) {
    ib_fixture();
    uint16_t p = free_port(LO);
    char cmd[512], out[4096];
    ib_line(cmd, sizeof cmd, LO, p, "- -", IB_L1);
    ib_events(cmd, out, sizeof out);
    check(ib_event(out, p, "up", ""), "an inbound line: its port listens, the event says up");
    int n0 = srv_count();
    int fd = ib_socks(p, ip4(10, 9, 8, 7));
    for (int i = 0; i < 300 && srv_count() == n0; i++) spin(1);
    int s = srv_count() > n0 ? g_srv[n0] : -1;
    if (s >= 0) ib_send_all(s, "pong", 4);
    unsigned char r[16], want[16];
    memcpy(want, IB_OK, 12);
    memcpy(want + 12, "pong", 4);
    size_t n = ib_read(fd, r, sizeof r, 300);
    struct conn *c = k_conn_of(fd);
    check(srv_count() == n0 + 1 && g_srv_node[n0] == &g_fn[1] && n == 16 && !memcmp(r, want, 16) && c &&
              c->key.dst.v4 == ip4(10, 9, 8, 7) && c->key.dport == 443 && c->ib == 1,
          "a SOCKS CONNECT dials node 1; the client reads 05 00, the success reply, then the node's bytes");
    unsigned char b[4];
    size_t got = 0;
    if (fd >= 0 && ib_send_all(fd, "ping", 4) == 0)
        for (int i = 0; s >= 0 && i < 300 && got < 4; i++) {
            loop_turn(&g_L, 10);
            ssize_t k = recv(s, b + got, 4 - got, MSG_DONTWAIT);
            if (k > 0) got += (size_t)k;
        }
    check(got == 4 && !memcmp(b, "ping", 4), "  and the client's bytes reach the node");
    if (fd >= 0) close(fd);
}

/* Catches a gone node (a dash, or an index past the node store) dialled instead of refused with 03. */
static void t_ib_gone_replies_03(void) {
    ib_fixture();
    uint16_t p = free_port(LO);
    char cmd[512], out[4096];
    ib_line(cmd, sizeof cmd, LO, p, "- -", "-");
    ib_events(cmd, out, sizeof out);
    int n0 = srv_count();
    int fd = ib_socks(p, ip4(10, 9, 8, 7));
    int rep = ib_reply_is(fd, 3);
    check(ib_event(out, p, "no-node", "") && rep && k_wait(fd, 50) == 'F' && srv_count() == n0 && g_live_n == 0,
          "a dash: the port listens, a CONNECT reads 03 then EOF, no dial");
    if (fd >= 0) close(fd);
    ib_line(cmd, sizeof cmd, LO, p, "- -", IB_L1);
    ib_cmd_spin(cmd);
    nodes_init(sizeof(struct vless_node));
    fd = ib_socks(p, ip4(10, 9, 8, 7));
    rep = ib_reply_is(fd, 3);
    ib_nodes();
    check(rep && srv_count() == n0 && g_live_n == 0, "a node index past the store: 03, no dial");
    if (fd >= 0) close(fd);
}

/* Catches a failed dial answered with a reset instead of 04 and a clean close. */
static void t_ib_dial_fail_replies_04(void) {
    ib_fixture();
    uint16_t p = free_port(LO);
    char cmd[512];
    ib_line(cmd, sizeof cmd, LO, p, "- -", IB_L1);
    ib_cmd_spin(cmd);
    g_fn[1].alive = 0;
    int fd = ib_socks(p, ip4(10, 9, 8, 7));
    int rep = ib_reply_is(fd, 4);
    int end = k_wait(fd, 50);
    g_fn[1].alive = 1;
    check(rep && end == 'F' && g_live_n == 0, "node 1 refuses: the client reads 04, then EOF, not a reset");
    if (fd >= 0) close(fd);
}

static int ib_http(uint16_t port, const char *want) {
    int fd = ib_dial(LO, port);
    const char *req = "CONNECT 10.9.8.7:443 HTTP/1.1\r\nHost: 10.9.8.7:443\r\n\r\n";
    char r[128];
    size_t n = strlen(want);
    int ok = ib_send_all(fd, req, strlen(req)) == 0 && ib_read(fd, (unsigned char *)r, n, 300) == n &&
             !memcmp(r, want, n);
    if (fd >= 0) close(fd);
    return ok;
}

/* Catches an HTTP client answered in SOCKS bytes, after a dial or a gone node. */
static void t_ib_http_replies(void) {
    ib_fixture();
    uint16_t p = free_port(LO);
    char cmd[512];
    ib_line(cmd, sizeof cmd, LO, p, "- -", IB_L1);
    ib_cmd_spin(cmd);
    int ok = ib_http(p, "HTTP/1.1 200 Connection established\r\n\r\n");
    g_fn[1].alive = 0;
    int bad = ib_http(p, "HTTP/1.1 502 Bad Gateway\r\n\r\n");
    g_fn[1].alive = 1;
    ib_line(cmd, sizeof cmd, LO, p, "- -", "-");
    ib_cmd_spin(cmd);
    int gone = ib_http(p, "HTTP/1.1 503 Service Unavailable\r\n\r\n");
    check(ok && bad && gone, "HTTP CONNECT: 200 dialled, 502 dial failed, 503 node gone");
}

/* Catches the line's credentials not reaching the handshake. */
static void t_ib_auth_from_the_line(void) {
    ib_fixture();
    uint16_t p = free_port(LO);
    char cmd[512];
    ib_line(cmd, sizeof cmd, LO, p, "alice pw", IB_L1);
    ib_cmd_spin(cmd);
    int fd = ib_dial(LO, p);
    unsigned char m[] = { 5, 1, 2, 1, 5, 'a', 'l', 'i', 'c', 'e', 2, 'p', 'w', 5, 1, 0, 1, 10, 9, 8, 7, 1, 187 };
    unsigned char r[14], want[14] = { 5, 2, 1, 0, 5, 0, 0, 1 };
    int ok = ib_send_all(fd, m, sizeof m) == 0 && ib_read(fd, r, sizeof r, 300) == sizeof r && !memcmp(r, want, 14);
    if (fd >= 0) close(fd);
    fd = ib_dial(LO, p);
    unsigned char g[3] = { 5, 1, 0 }, ff[2];
    int refused = ib_send_all(fd, g, 3) == 0 && ib_read(fd, ff, 2, 300) == 2 && ff[0] == 5 && ff[1] == 0xff;
    check(ok && refused, "user and password from the line: 02 with them succeeds, a client without them gets FF");
    if (fd >= 0) close(fd);
}

/* Catches a handshake begun without auth finishing a CONNECT after the line gained credentials, or one cut by a command that kept them. */
static void t_ib_creds_change_ends_handshakes(void) {
    ib_fixture();
    uint16_t p = free_port(LO);
    char cmd[512];
    ib_line(cmd, sizeof cmd, LO, p, "- -", IB_L1);
    ib_cmd_spin(cmd);
    unsigned char g[3] = { 5, 1, 0 }, ok2[2], req[10] = { 5, 1, 0, 1, 10, 9, 8, 7, 1, 187 };
    int a = ib_dial(LO, p);
    int greeted = ib_send_all(a, g, 3) == 0 && ib_read(a, ok2, 2, 300) == 2 && ok2[0] == 5 && ok2[1] == 0;
    ib_cmd_spin(cmd);
    int kept = ib_send_all(a, req, sizeof req) == 0 && ib_reply_is_rest(a, 0);
    int n0 = srv_count(), live0 = g_live_n;
    int b = ib_dial(LO, p);
    int greeted_b = ib_send_all(b, g, 3) == 0 && ib_read(b, ok2, 2, 300) == 2 && ok2[0] == 5 && ok2[1] == 0;
    ib_line(cmd, sizeof cmd, LO, p, "alice pw", IB_L1);
    ib_cmd_spin(cmd);
    int ended = k_wait(b, 50) == 'F';
    ib_send_all(b, req, sizeof req);
    spin(5);
    check(greeted && kept && greeted_b && ended && srv_count() == n0 && g_live_n == live0,
          "a line gains a password: a handshake begun without it is closed and never dials; the same line keeps one");
    if (a >= 0) close(a);
    if (b >= 0) close(b);
}

/* Catches a domain resolved, dropped, or put into the destination address instead of carried as the host. */
static void t_ib_domain_is_the_host(void) {
    ib_fixture();
    uint16_t p = free_port(LO);
    char cmd[512];
    ib_line(cmd, sizeof cmd, LO, p, "- -", IB_L1);
    ib_cmd_spin(cmd);
    int fd = ib_dial(LO, p);
    unsigned char m[] = { 5, 1, 0, 5, 1, 0, 3, 11, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm', 1, 187 };
    int ok = ib_send_all(fd, m, sizeof m) == 0 && ib_reply_is(fd, 0);
    struct conn *c = ok ? k_conn_of(fd) : NULL;
    const struct fsess *fs = c ? CINNER(SESS(c)) : NULL;
    check(fs && !strcmp(fs->host, "example.com") && c->key.dst.v4 == 0 && c->key.dport == 443,
          "a SOCKS domain goes to the dialer as the host, the address left 0");
    if (fd >= 0) close(fd);
}

/* Catches early bytes past the handshake buffer failing a good request, or reaching the node out of order. */
static void t_ib_early_data(void) {
    ib_fixture();
    uint16_t p = free_port(LO);
    char cmd[512];
    ib_line(cmd, sizeof cmd, LO, p, "- -", IB_L1);
    ib_cmd_spin(cmd);
    static unsigned char m[13 + 900], got[900];
    unsigned char h[13] = { 5, 1, 0, 5, 1, 0, 1, 10, 9, 8, 7, 1, 187 };
    memcpy(m, h, 13);
    for (size_t i = 0; i < 900; i++) m[13 + i] = pat(i);
    int n0 = srv_count();
    int fd = ib_dial(LO, p);
    int ok = ib_send_all(fd, m, sizeof m) == 0 && ib_reply_is(fd, 0);
    int s = srv_count() > n0 ? g_srv[n0] : -1;
    size_t n = 0;
    for (int i = 0; s >= 0 && i < 300 && n < sizeof got; i++) {
        loop_turn(&g_L, 10);
        ssize_t r = recv(s, got + n, sizeof got - n, MSG_DONTWAIT);
        if (r > 0) n += (size_t)r;
    }
    check(ok && n == sizeof got && !memcmp(got, m + 13, sizeof got),
          "900 bytes pipelined after the request: success, and the node gets all of them in order");
    if (fd >= 0) close(fd);
}

/* Catches one busy port taking down the other inbound, a busy port without its reason, a password logged, or every retry logged. */
static void t_ib_busy_one_of_two(void) {
    ib_fixture();
    int hold = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in ha = { .sin_family = AF_INET };
    ha.sin_addr.s_addr = LO;
    socklen_t hl = sizeof ha;
    uint16_t a = 0, b = free_port(LO);
    if (hold >= 0 && bind(hold, (struct sockaddr *)&ha, sizeof ha) == 0 && listen(hold, 1) == 0 &&
        getsockname(hold, (struct sockaddr *)&ha, &hl) == 0)
        a = ntohs(ha.sin_port);
    char cmd[1024], out[4096], said[96];
    snprintf(cmd, sizeof cmd, "127.0.0.1:%u alice s3cret " IB_L1 "\n127.0.0.1:%u - - " IB_L1 "\n\n", a, b);
    snprintf(said, sizeof said, "tunvless[error] tunnel: inbound :%u cannot listen: ", a);
    char err1[4096], err2[4096];
    out_start();
    stderr_of(ib_cmd_spin, cmd, err1, sizeof err1);
    int leaked = strstr(err1, "s3cret") || strstr(err1, "alice");
    out_end(out, sizeof out);
    check(a && ib_event(out, a, "busy", "in use") && strstr(err1, said) && !leaked,
          "a taken port: event busy with the kernel's reason, one error line, no credentials in it");
    out_start();
    stderr_of(ib_cmd_spin, cmd, err2, sizeof err2);
    out_end(out, sizeof out);
    check(ib_event(out, a, "busy", "in use") && !strstr(err2, said),
          "  the same command again: busy again, the same error not logged twice");
    struct conn *c;
    int s;
    int fd = ib_open(b, ip4(10, 9, 8, 7), &c, &s);
    check(ib_event(out, b, "up", "") && c && ib_echo(fd, s), "  the other inbound is up and serves");
    if (fd >= 0) close(fd);
    if (hold >= 0) close(hold);
}

/* Catches a port that came up and was lost again staying silent in the log. */
static void t_ib_busy_again_after_up(void) {
    ib_fixture();
    uint32_t two = htonl(0x7f000002);
    int hold = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in ha = { .sin_family = AF_INET };
    ha.sin_addr.s_addr = two;
    socklen_t hl = sizeof ha;
    uint16_t a = 0;
    if (hold >= 0 && bind(hold, (struct sockaddr *)&ha, sizeof ha) == 0 && listen(hold, 1) == 0 &&
        getsockname(hold, (struct sockaddr *)&ha, &hl) == 0)
        a = ntohs(ha.sin_port);
    char on2[256], on1[256], out[4096], said[96], e1[4096], e2[4096], e3[4096];
    snprintf(on2, sizeof on2, "127.0.0.2:%u - - " IB_L1 "\n\n", a);
    snprintf(on1, sizeof on1, "127.0.0.1:%u - - " IB_L1 "\n\n", a);
    snprintf(said, sizeof said, "tunvless[error] tunnel: inbound :%u cannot listen: ", a);
    out_start();
    stderr_of(ib_cmd_spin, on2, e1, sizeof e1);
    stderr_of(ib_cmd_spin, on1, e2, sizeof e2);
    stderr_of(ib_cmd_spin, on2, e3, sizeof e3);
    out_end(out, sizeof out);
    check(a && strstr(e1, said) && !strstr(e2, said) && ib_event(out, a, "up", "") && strstr(e3, said),
          "busy, up on another address, busy again: the error is logged both times");
    if (hold >= 0) close(hold);
}

static uint32_t kb_of(const char *out, uint16_t port, const char *field) {
    char k[64];
    snprintf(k, sizeof k, "{\"type\":\"ibytes\",\"port\":%u,", port);
    const char *p = strstr(out, k);
    const char *f = p ? strstr(p, field) : NULL;
    return f ? (uint32_t)strtoul(f + strlen(field), NULL, 10) : UINT32_MAX;
}

static void ib_flush_counts(char *out, size_t cap) {
    g_kb.at = 0;
    for (int i = 0; i < IB_MAX; i++) g_ib[i].kb.at = 0;
    out_start();
    loop_turn(&g_L, 0);
    out_end(out, cap);
}

/* Catches a rebind that cuts live flows, a closed listener left open, or an old flow counted to a new port. */
static void t_ib_rebind_keeps_live_conns(void) {
    ib_fixture();
    uint32_t two = ip4(127, 0, 0, 2);
    uint16_t p = free_port(LO), q = free_port(LO);
    char cmd[512], out[4096];
    ib_line(cmd, sizeof cmd, LO, p, "- -", IB_L1);
    ib_cmd_spin(cmd);
    struct conn *c;
    int s;
    int fd = ib_open(p, ip4(10, 9, 8, 7), &c, &s);
    ib_line(cmd, sizeof cmd, two, p, "- -", IB_L1);
    ib_cmd_spin(cmd);
    int old = ib_dial(LO, p);
    int fresh = ib_socks_at(two, p, ip4(10, 9, 8, 6), 443);
    check(c && old < 0 && ib_reply_is(fresh, 0) && ib_echo(fd, s),
          "a new address: the old one refuses, the new one serves, the live flow still echoes");
    if (fresh >= 0) close(fresh);
    ib_line(cmd, sizeof cmd, LO, q, "- -", IB_L1);
    ib_cmd_spin(cmd);
    ib_flush_counts(out, sizeof out);
    int gone = ib_dial(two, p);
    check(gone < 0 && ib_echo(fd, s), "another port: the old port refuses, the live flow still echoes");
    ib_flush_counts(out, sizeof out);
    check(c->ib == IB_ORPHAN && kb_of(out, q, "\"rx\":") == UINT32_MAX && !strstr(out, "\"bytes\""),
          "  and its bytes are counted to neither the new port nor the kernel");
    if (gone >= 0) close(gone);
    if (old >= 0) close(old);
    if (fd >= 0) close(fd);
}

/* Catches an empty command that leaves the old listeners open. */
static void t_ib_cleared_closes_listeners(void) {
    ib_fixture();
    uint16_t p = free_port(LO), q = free_port(LO);
    char cmd[1024];
    snprintf(cmd, sizeof cmd, "127.0.0.1:%u - - " IB_L1 "\n127.0.0.1:%u - - -\n\n", p, q);
    ib_cmd_spin(cmd);
    int before = ib_dial(LO, p);
    ib_cmd_spin("\n");
    int a = ib_dial(LO, p), b = ib_dial(LO, q);
    check(before >= 0 && a < 0 && b < 0, "an empty command: both ports refuse connections");
    if (before >= 0) close(before);
    if (a >= 0) close(a);
    if (b >= 0) close(b);
}

/* Catches an inbound flow that takes a spare session instead of dialling its node. */
static void t_ib_no_spare(void) {
    ib_fixture();
    void *old = g_spares[0].sess;
    g_spare_want = 1;
    stack_setup(g_dl);
    free(old);
    g_spare_syn_ns = 0;
    spare_refill();
    spare_refill();
    int ready = 0;
    for (int i = 0; i < 500 && !ready; i++) {
        pthread_mutex_lock(&g_spare_mu);
        ready = g_spares[0].state == SPARE_READY;
        pthread_mutex_unlock(&g_spare_mu);
        if (!ready) usleep(2000);
    }
    uint16_t p = free_port(LO);
    char cmd[512];
    ib_line(cmd, sizeof cmd, LO, p, "- -", IB_L1);
    ib_cmd_spin(cmd);
    int n0 = srv_count();
    struct conn *c;
    int s;
    int fd = ib_open(p, ip4(10, 9, 8, 7), &c, &s);
    pthread_mutex_lock(&g_spare_mu);
    int kept = g_spares[0].state == SPARE_READY;
    pthread_mutex_unlock(&g_spare_mu);
    check(ready && c && kept && srv_count() == n0 + 1 && g_srv_node[n0] == &g_fn[1] && ib_echo(fd, s),
          "a ready spare: the inbound flow dials node 1 itself and the spare stays");
    if (fd >= 0) close(fd);
    k_reset();
    pthread_mutex_lock(&g_spare_mu);
    for (int j = 0; j < SPARE_MAX; j++)
        if (g_spares[j].state == SPARE_READY) {
            g_dl->ops->close(g_spares[j].sess);
            g_spares[j].state = SPARE_EMPTY;
        }
    pthread_mutex_unlock(&g_spare_mu);
    g_spare_want = 0;
}

/* Catches inbound bytes counted into the kernel bytes event, the handshake counted, or ibytes missing its port. */
static void t_ib_not_in_kernel_bytes(void) {
    ib_fixture();
    uint16_t p = free_port(LO);
    char cmd[512], out[4096];
    ib_line(cmd, sizeof cmd, LO, p, "- -", IB_L1);
    ib_cmd_spin(cmd);
    struct conn *c;
    int s;
    int fd = ib_open(p, ip4(10, 9, 8, 7), &c, &s);
    ib_flush_counts(out, sizeof out);
    int quiet = kb_of(out, p, "\"rx\":") == UINT32_MAX;
    int moved = ib_echo(fd, s) && ib_echo(fd, s);
    ib_flush_counts(out, sizeof out);
    check(quiet && moved && kb_of(out, p, "\"rx\":") == 8 && kb_of(out, p, "\"tx\":") == 8 && !strstr(out, "\"bytes\""),
          "inbound traffic: ibytes with its port, 8 down and 8 up, and no bytes event");
    if (fd >= 0) close(fd);
}

static void t_ib_close_prefix_skips(void) {
    ib_fixture();
    uint16_t p = free_port(LO);
    char cmd[512], out[4096];
    ib_line(cmd, sizeof cmd, LO, p, "- -", IB_L1);
    ib_cmd_spin(cmd);
    struct conn *c;
    int s;
    int fd = ib_open(p, ip4(10, 9, 8, 7), &c, &s);
    out_start();
    k_cmd("0.0.0.0/0\n::/0\n\n", 1);
    spin(3);
    out_end(out, sizeof out);
    check(c && strstr(out, "{\"type\":\"close\",\"count\":0}") && k_seen(fd) == 'W' && ib_echo(fd, s),
          "close of both families: the inbound flow is not counted and still echoes");
    if (fd >= 0) close(fd);
}

static struct conn *ib_fake(uint8_t ib) {
    struct conn *c = &g_conns[g_freelist[--g_free_n]];
    memset(c, 0, sizeof(*c));
    g_dl->ops->clear(SESS(c));
    c->used = 1;
    c->pending = 1;
    c->ib = ib;
    c->fd = c->cfd = -1;
    c->hnext = -1;
    c->livepos = (int16_t)g_live_n;
    g_live[g_live_n++] = (uint16_t)(c - g_conns);
    return c;
}

/* Catches an inbound cap off by one, or a refusal that takes a slot first. */
static void t_ib_conn_cap(void) {
    ib_fixture();
    uint16_t p = free_port(LO);
    char cmd[512];
    ib_line(cmd, sizeof cmd, LO, p, "- -", IB_L1);
    ib_cmd_spin(cmd);
    struct conn *c;
    int s;
    int fd = ib_open(p, ip4(10, 9, 8, 7), &c, &s);
    static struct conn *fk[IB_CONNS_MAX];
    for (int i = 0; i < IB_CONNS_MAX - 1; i++) fk[i] = ib_fake(1);
    int free0 = g_free_n;
    int n0 = srv_count();
    int over = ib_socks(p, ip4(10, 9, 8, 6));
    int refused = ib_reply_is(over, 1) && g_free_n == free0 && srv_count() == n0;
    fk[IB_CONNS_MAX - 2]->pending = 0;
    conn_drop(fk[IB_CONNS_MAX - 2]);
    int under = ib_socks(p, ip4(10, 9, 8, 5));
    int taken = ib_reply_is(under, 0);
    check(c && refused && taken && ib_echo(fd, s),
          "128 inbound flows: the 129th reads 01 with no slot taken; at 127 the next one opens");
    for (int i = 0; i < IB_CONNS_MAX - 2; i++) {
        fk[i]->pending = 0;
        conn_drop(fk[i]);
    }
    if (over >= 0) close(over);
    if (under >= 0) close(under);
    if (fd >= 0) close(fd);
}

/* Catches an inbound that evicts a connection or eats the last free slots the TUN needs. */
static void t_ib_reserve(void) {
    ib_fixture();
    uint16_t p = free_port(LO);
    char cmd[512];
    ib_line(cmd, sizeof cmd, LO, p, "- -", IB_L1);
    ib_cmd_spin(cmd);
    struct conn *dns = ib_fake(0);
    dns->pending = 0;
    dns->is_udp = 1;
    dns->key.proto = 17;
    dns->key.dport = 53;
    dns->last = g_now_s - DNS_IDLE_S - 1;
    int n0 = g_free_n;
    g_free_n = 0;
    int a = ib_socks(p, ip4(10, 9, 8, 6));
    int none = ib_reply_is(a, 1) && dns->used && dns->is_udp && dns->key.dport == 53 && g_live_n == 1;
    g_free_n = ib_reserve_for(MAX_CONNS) - 1;
    int b = ib_socks(p, ip4(10, 9, 8, 5));
    int short_ = ib_reply_is(b, 1) && g_free_n == ib_reserve_for(MAX_CONNS) - 1;
    g_free_n = ib_reserve_for(MAX_CONNS);
    int d = ib_socks(p, ip4(10, 9, 8, 4));
    int at = ib_reply_is(d, 0) && g_free_n == ib_reserve_for(MAX_CONNS) - 1;
    g_freelist[ib_reserve_for(MAX_CONNS) - 1] = g_freelist[n0 - 1];
    g_free_n = n0 - 1;
    check(none && short_ && at,
          "free slots: 0 refuses with 01 and keeps an evictable DNS flow; 63 refuses; 64 opens");
    int n1 = g_free_n;
    if (MAX_CONNS - 100 + 24 >= n1) {
        check(0, "fixture: enough free slots below the cap of 100");
        return;
    }
    g_conn_cap = 100;
    g_free_n = MAX_CONNS - 100 + 24;
    int e = ib_socks(p, ip4(10, 9, 8, 3));
    int short_cap = ib_reply_is(e, 1) && g_free_n == MAX_CONNS - 100 + 24;
    g_free_n = MAX_CONNS - 100 + 25;
    int f = ib_socks(p, ip4(10, 9, 8, 2));
    int at_cap = ib_reply_is(f, 0) && g_free_n == MAX_CONNS - 100 + 24;
    g_freelist[MAX_CONNS - 100 + 24] = g_freelist[n1 - 1];
    g_free_n = n1 - 1;
    g_conn_cap = MAX_CONNS;
    check(short_cap && at_cap, "  at a cap of 100 the reserve is 25: 24 free refuses, 25 opens");
    if (e >= 0) close(e);
    if (f >= 0) close(f);
    conn_drop(dns);
    if (a >= 0) close(a);
    if (b >= 0) close(b);
    if (d >= 0) close(d);
}

/* Catches a handshake that never ends, or one cut before its 5000 ms. */
static void t_ib_handshake_deadline(void) {
    ib_fixture();
    uint16_t p = free_port(LO);
    char cmd[512];
    ib_line(cmd, sizeof cmd, LO, p, "- -", IB_L1);
    ib_cmd_spin(cmd);
    int fd = ib_dial(LO, p);
    ib_send_all(fd, "\x05", 1);
    int j = -1;
    for (int i = 0; i < 50 && j < 0; i++) {
        spin(1);
        for (int k = 0; k < IB_HS_MAX; k++)
            if (g_hs[k].ib) j = k;
    }
    uint64_t at = j >= 0 ? g_hs[j].at : 0;
    if (j >= 0) ib_deadlines(at + 4999ull * 1000000ull);
    int early = j >= 0 && g_hs[j].ib && k_seen(fd) == 'W';
    if (j >= 0) ib_deadlines(at + 5001ull * 1000000ull);
    check(early && !g_hs[j].ib && k_seen(fd) != 'W',
          "a client silent after 05: open at 4999 ms, closed at 5001 ms");
    if (fd >= 0) close(fd);
}

/* Catches a stop that leaves inbound listeners, handshakes or flows to end with a FIN. */
static void t_ib_stop_resets(void) {
    ib_fixture();
    uint16_t p = free_port(LO);
    char cmd[512];
    ib_line(cmd, sizeof cmd, LO, p, "- -", IB_L1);
    ib_cmd_spin(cmd);
    struct conn *c;
    int s;
    int fd = ib_open(p, ip4(10, 9, 8, 7), &c, &s);
    int hs = ib_dial(LO, p);
    ib_send_all(hs, "\x05", 1);
    int j = -1;
    for (int i = 0; i < 50 && j < 0; i++) {
        spin(1);
        for (int k = 0; k < IB_HS_MAX; k++)
            if (g_hs[k].ib) j = k;
    }
    if (!c || c->cfd < 0 || j < 0) {
        check(0, "fixture: an inbound flow and a handshake");
        return;
    }
    stop_reset(&g_L.tun, 1);
    close(c->cfd);
    c->cfd = -1;
    int late = ib_dial(LO, p);
    check(k_seen(fd) == 'R' && k_seen(hs) == 'R' && late < 0,
          "stop: the inbound flow and the handshake are reset, the port refuses");
    if (late >= 0) close(late);
    close(hs);
    close(fd);
}

static int ib_assoc_open(uint16_t port, uint16_t *relay) {
    int fd = ib_dial(LO, port);
    unsigned char m[13] = { 5, 1, 0, 5, 3, 0, 1 }, r[12], want[10] = { 5, 0, 5, 0, 0, 1, 127, 0, 0, 1 };
    *relay = 0;
    if (ib_send_all(fd, m, sizeof m) == 0 && ib_read(fd, r, sizeof r, 300) == sizeof r && !memcmp(r, want, 10))
        *relay = (uint16_t)(r[10] << 8 | r[11]);
    return fd;
}

static int ib_ucli(uint32_t addr) {
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    struct sockaddr_in a = { .sin_family = AF_INET };
    a.sin_addr.s_addr = addr;
    if (fd >= 0 && bind(fd, (struct sockaddr *)&a, sizeof a) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void ib_dgram(int u, uint16_t relay, const unsigned char *h, size_t hn, const char *d) {
    unsigned char b[512];
    size_t n = strlen(d);
    memcpy(b, h, hn);
    memcpy(b + hn, d, n);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(relay) };
    a.sin_addr.s_addr = LO;
    if (u >= 0) sendto(u, b, hn + n, 0, (struct sockaddr *)&a, sizeof a);
}

static void ib_to(int u, uint16_t relay, uint32_t dst, uint16_t dport, const char *d) {
    unsigned char h[10] = { 0, 0, 0, 1 };
    memcpy(h + 4, &dst, 4);
    h[8] = (unsigned char)(dport >> 8);
    h[9] = (unsigned char)dport;
    ib_dgram(u, relay, h, sizeof h, d);
}

static struct conn *ib_ucon(uint32_t dst, uint16_t dport) {
    for (int li = 0; li < g_live_n; li++) {
        struct conn *c = &g_conns[g_live[li]];
        if (c->ib_udp && c->key.dst.v4 == dst && c->key.dport == dport) return c;
    }
    return NULL;
}

static int ib_ucount(void) {
    int n = 0;
    for (int li = 0; li < g_live_n; li++) n += g_conns[g_live[li]].ib_udp != 0;
    return n;
}

static int ib_slots_used(void) {
    int n = 0;
    for (int a = 0; a < IB_ASSOC_MAX; a++) n += g_assoc[a].ib && g_assoc[a].conn >= 0;
    return n;
}

static struct conn *ib_uready(uint32_t dst, uint16_t dport) {
    for (int i = 0; i < 300; i++) {
        struct conn *c = ib_ucon(dst, dport);
        if (c && !c->pending && c->fd >= 0) return c;
        loop_turn(&g_L, 10);
    }
    return NULL;
}

static int ib_srv_got(int srv, const void *want, size_t n) {
    unsigned char b[512];
    size_t got = 0;
    for (int i = 0; srv >= 0 && i < 300 && got < n; i++) {
        loop_turn(&g_L, 10);
        ssize_t r = recv(srv, b + got, sizeof b - got, MSG_DONTWAIT);
        if (r > 0) got += (size_t)r;
    }
    return got == n && !memcmp(b, want, n);
}

static int ib_cli_got(int u, uint16_t relay, const void *want, size_t n) {
    unsigned char b[512];
    for (int i = 0; u >= 0 && i < 300; i++) {
        loop_turn(&g_L, 10);
        struct sockaddr_in a;
        socklen_t al = sizeof a;
        ssize_t r = recvfrom(u, b, sizeof b, MSG_DONTWAIT, (struct sockaddr *)&a, &al);
        if (r >= 0)
            return (size_t)r == n && !memcmp(b, want, n) && a.sin_addr.s_addr == LO && ntohs(a.sin_port) == relay;
    }
    return 0;
}

static uint16_t ib_udp_fixture(char *cmd, size_t cap, int *tcp, uint16_t *relay, int *u) {
    ib_fixture();
    us_reset();
    uint16_t p = free_port(LO);
    ib_line(cmd, cap, LO, p, "- -", IB_L1);
    ib_cmd_spin(cmd);
    *tcp = ib_assoc_open(p, relay);
    *u = ib_ucli(LO);
    return p;
}

static void ib_udp_done(int tcp, int u) {
    if (tcp >= 0) close(tcp);
    if (u >= 0) close(u);
    spin(2);
}

/* Catches a relay that dials the pool's pick, drops the destination, or answers without the SOCKS header. */
static void t_ib_udp_relay(void) {
    char cmd[512], out[4096];
    int tcp, u;
    uint16_t relay;
    uint16_t p = ib_udp_fixture(cmd, sizeof cmd, &tcp, &relay, &u);
    int n0 = srv_count();
    ib_to(u, relay, ip4(10, 9, 8, 7), 443, "ping");
    struct conn *c = ib_uready(ip4(10, 9, 8, 7), 443);
    int s = c ? pm_srv_of(c) : -1;
    static const unsigned char framed[6] = { 0, 4, 'p', 'i', 'n', 'g' };
    const struct fsess *fs = c ? CINNER(SESS(c)) : NULL;
    check(relay && c && fs && fs->udp == 1 && c->is_udp && c->key.proto == 17 && c->cfd == -1 && c->ib == 1 &&
              srv_count() == n0 + 1 &&
              g_srv_node[n0] == &g_fn[1] && ib_srv_got(s, framed, sizeof framed),
          "UDP ASSOCIATE: 05 00 with the listen address and a relay port; a datagram opens a UDP flow on node 1");
    static const unsigned char back[14] = { 0, 0, 0, 1, 10, 9, 8, 7, 1, 187, 'p', 'o', 'n', 'g' };
    ib_send_all(s, "pong", 4);
    check(ib_cli_got(u, relay, back, sizeof back), "  the answer reaches the client from the relay port behind 00 00 00 01 10.9.8.7:443");
    ib_flush_counts(out, sizeof out);
    /* catches: UDP payloads counted into the kernel bytes event, or not counted to the inbound */
    check(kb_of(out, p, "\"rx\":") == 4 && kb_of(out, p, "\"tx\":") == 4 && !strstr(out, "\"bytes\""),
          "  ibytes counts the payloads: 4 down, 4 up, no bytes event");
    ib_udp_done(tcp, u);
}

static int ib_us_wait(int n) {
    for (int i = 0; i < 300 && g_us_n < n; i++) loop_turn(&g_L, 10);
    return g_us_n == n;
}

static void t_a_socks_client_follows_the_tun_rule(void) {
    char cmd[512];
    int tcp, u, n0;
    uint16_t relay;
    ib_udp_fixture(cmd, sizeof cmd, &tcp, &relay, &u);
    n0 = srv_count();
    const uint32_t a = ip4(203, 0, 113, 7), b = ip4(203, 0, 113, 6);
    static const uint16_t port[4] = { 5000, 443, 53, 443 };
    struct conn *c[4];
    int ok = 1;
    for (int i = 0; i < 4; i++) {
        ib_to(u, relay, i == 3 ? b : a, port[i], "x");
        c[i] = ib_uready(i == 3 ? b : a, port[i]);
        ok &= c[i] && ib_us_wait(i + 1) && us_sent(i, i == 3 ? b : a, port[i], "x") &&
              g_us_calls[i].k.shared == (i == 0) && g_srv_node[n0 + i] == &g_fn[1];
    }
    check(ok && ib_ucount() == 4 && srv_count() == n0 + 4,
          "ports 443 and 53 of one SOCKS client: a session per address on node 1, beside the one of another port");
    if (!ok) { ib_udp_done(tcp, u); return; }
    static const unsigned char w0[9] = { 0, 1, 'x', 0, 1, 'y', 0, 1, 'w' }, w1[6] = { 0, 1, 'x', 0, 1, 'z' };
    ib_to(u, relay, b, 6000, "y");
    ib_to(u, relay, a, 443, "z");
    ib_to(u, relay, a, 5000, "w");
    int s = pm_srv_of(c[0]);
    check(ib_us_wait(7) && us_sent(4, b, 6000, "y") && us_sent(5, a, 443, "z") && us_sent(6, a, 5000, "w") &&
              ib_srv_got(s, w0, sizeof w0) && ib_srv_got(pm_srv_of(c[1]), w1, sizeof w1) && ib_ucount() == 4 &&
              srv_count() == n0 + 4,
          "  two other ports share one session, a datagram to a known address opens none");
    static const struct { uint16_t port; unsigned char back[12]; } rows[2] = {
        { 6000, { 0, 0, 0, 1, 203, 0, 113, 6, 0x17, 0x70, 'o', 'k' } },
        { 7000, { 0, 0, 0, 1, 203, 0, 113, 77, 0x1b, 0x58, 'o', 'k' } },
    };
    int heard[2];
    for (int i = 0; i < 2; i++) {
        us_say(ip4(203, 0, 113, i ? 77 : 6), 0, rows[i].port);
        ib_send_all(s, "ok", 2);
        heard[i] = ib_cli_got(u, relay, rows[i].back, sizeof rows[i].back);
    }
    check(heard[0], "  the answer of the earlier address carries 203.0.113.6:6000");
    check(heard[1], "  and one of an address never asked carries 203.0.113.77:7000");
    static const unsigned char quic[12] = { 0, 0, 0, 1, 203, 0, 113, 6, 1, 187, 'q', 'b' };
    int asked = g_us_asked;
    ib_send_all(pm_srv_of(c[3]), "qb", 2);
    check(ib_cli_got(u, relay, quic, sizeof quic) && g_us_asked == asked,
          "  an answer of a 443 session carries its own address, the dialer is not asked");
    int keep = g_stats;
    g_stats = 1;
    uint64_t d0 = g_st.udp_drops;
    us_say(b, 1, 6000);
    ib_send_all(s, "six", 3);
    for (int i = 0; i < 100 && g_st.udp_drops == d0; i++) loop_turn(&g_L, 10);
    unsigned char r;
    check(g_st.udp_drops == d0 + 1 && recv(u, &r, 1, MSG_DONTWAIT) < 0, "  an IPv6 sender's answer is dropped");
    g_stats = keep;
    ib_udp_done(tcp, u);
}

/* Catches a relay that takes datagrams from any source instead of the control connection's address. */
static void t_ib_udp_foreign_source_dropped(void) {
    char cmd[512];
    int tcp, u;
    uint16_t relay;
    ib_udp_fixture(cmd, sizeof cmd, &tcp, &relay, &u);
    int f = ib_ucli(ip4(127, 0, 0, 2));
    ib_to(f, relay, ip4(10, 9, 8, 7), 443, "x");
    ib_to(u, relay, ip4(10, 9, 8, 6), 443, "y");
    struct conn *b = ib_uready(ip4(10, 9, 8, 6), 443);
    spin(5);
    check(f >= 0 && b && ib_ucount() == 1 && !ib_ucon(ip4(10, 9, 8, 7), 443) && g_us_n == 1,
          "a datagram from 127.0.0.2: no flow; the client's own opens one");
    if (f >= 0) close(f);
    ib_udp_done(tcp, u);
}

/* Catches a fragment sent on as a whole datagram. */
static void t_ib_udp_frag_dropped(void) {
    char cmd[512];
    int tcp, u;
    uint16_t relay;
    ib_udp_fixture(cmd, sizeof cmd, &tcp, &relay, &u);
    static const unsigned char h[10] = { 0, 0, 1, 1, 10, 9, 8, 7, 1, 187 };
    ib_dgram(u, relay, h, sizeof h, "x");
    ib_to(u, relay, ip4(10, 9, 8, 6), 443, "y");
    struct conn *b = ib_uready(ip4(10, 9, 8, 6), 443);
    spin(5);
    check(b && ib_ucount() == 1 && !ib_ucon(ip4(10, 9, 8, 7), 443) && g_us_n == 1, "FRAG 1: dropped; a whole datagram opens a flow");
    ib_udp_done(tcp, u);
}

static struct conn *ib_unamed(const char *host, uint16_t dport) {
    for (int i = 0; i < 300; i++) {
        for (int li = 0; li < g_live_n; li++) {
            struct conn *c = &g_conns[g_live[li]];
            if (c->ib_udp && c->host && !strcmp(c->host, host) && c->key.dport == dport && !c->pending && c->fd >= 0)
                return c;
        }
        loop_turn(&g_L, 10);
    }
    return NULL;
}

static void t_ib_udp_name_has_its_own_session(void) {
    char cmd[512];
    int tcp, u;
    uint16_t relay;
    ib_udp_fixture(cmd, sizeof cmd, &tcp, &relay, &u);
    int n0 = srv_count();
    static const unsigned char ha[10] = { 0, 0, 0, 3, 3, 'a', '.', 'b', 0x13, 0x88 };
    static const unsigned char hb[10] = { 0, 0, 0, 3, 3, 'c', '.', 'd', 0x13, 0x88 };
    static const unsigned char hp[10] = { 0, 0, 0, 3, 3, 'a', '.', 'b', 0x13, 0x89 };
    ib_dgram(u, relay, ha, sizeof ha, "1");
    struct conn *a = ib_unamed("a.b", 5000);
    ib_dgram(u, relay, hb, sizeof hb, "2");
    struct conn *b = ib_unamed("c.d", 5000);
    ib_dgram(u, relay, hp, sizeof hp, "3");
    struct conn *p = ib_unamed("a.b", 5001);
    ib_to(u, relay, ip4(203, 0, 113, 7), 5000, "4");
    struct conn *s = ib_uready(ip4(203, 0, 113, 7), 5000);
    const struct fsess *fa = a ? CINNER(SESS(a)) : NULL, *fb = b ? CINNER(SESS(b)) : NULL,
                       *fs = s ? CINNER(SESS(s)) : NULL;
    int ok = a && b && p && s && a != b && a != p && s != a && srv_count() == n0 + 4;
    check(ok && !strcmp(fa->host, "a.b") && !strcmp(fb->host, "c.d") && !a->key.shared && a->key.dst.v4 == 0 &&
              g_srv_node[n0] == &g_fn[1],
          "a datagram to a name: the dialer gets the name, no address, a session on node 1 that is not shared");
    check(ok && s->key.shared == 1 && !fs->host[0], "  a session per name and port, an address keeps the shared one");
    if (!ok) { ib_udp_done(tcp, u); return; }
    static const unsigned char w[6] = { 0, 1, '1', 0, 1, '5' };
    ib_dgram(u, relay, ha, sizeof ha, "5");
    check(ib_srv_got(pm_srv_of(a), w, sizeof w) && srv_count() == n0 + 4, "  the name again: the same session");
    unsigned char back[12];
    memcpy(back, hb, sizeof hb);
    memcpy(back + 10, "ok", 2);
    ib_send_all(pm_srv_of(b), "ok", 2);
    check(ib_cli_got(u, relay, back, sizeof back), "  the answer carries the name that was asked");
    ib_udp_done(tcp, u);
}

static void t_ib_udp_a_refused_datagram_keeps_sessions(void) {
    char cmd[512];
    int tcp, u;
    uint16_t relay;
    ib_udp_fixture(cmd, sizeof cmd, &tcp, &relay, &u);
    unsigned char h[10] = { 0, 0, 0, 3, 3, 'a', '.', 'b', 0, 0 };
    static const unsigned char h6[22] = { 0, 0, 0, 4, 0x20, 0x01, 0x0d, 0xb8, [19] = 7, [20] = 1, [21] = 187 };
    int up = 0;
    for (int i = 0; i < IB_UDP_MAX; i++) {
        h[9] = (unsigned char)(i + 1);
        ib_dgram(u, relay, h, sizeof h, "x");
        up += ib_unamed("a.b", (uint16_t)(i + 1)) != NULL;
    }
    g_ib[0].cfg.node = IB_NODE_POOL;
    g_pl.slot[0].v6 = 0;
    ib_dgram(u, relay, h6, sizeof h6, "x");
    spin(5);
    int kept = 0;
    for (int i = 0; i < IB_UDP_MAX; i++) kept += ib_unamed("a.b", (uint16_t)(i + 1)) != NULL;
    g_ib[0].cfg.node = 1;
    h[9] = IB_UDP_MAX + 1;
    ib_dgram(u, relay, h, sizeof h, "x");
    struct conn *c = ib_unamed("a.b", IB_UDP_MAX + 1);
    check(up == 16 && kept == 16 && c && ib_ucount() == 16,
          "sixteen sessions: an IPv6 datagram no node can take ends none of them, one that opens replaces one");
    ib_udp_done(tcp, u);
}

static void t_ib_udp_longest_name_and_payload(void) {
    static unsigned char b[4 + 1 + 255 + 2 + UDP_DGRAM_MAX + 1], got[2 + UDP_DGRAM_MAX];
    char cmd[512], name[256];
    int tcp, u;
    uint16_t relay;
    ib_udp_fixture(cmd, sizeof cmd, &tcp, &relay, &u);
    int n0 = srv_count();
    memset(name, 'a', 255);
    name[255] = 0;
    memcpy(b, "\0\0\0\3\377", 5);
    memcpy(b + 5, name, 255);
    b[260] = 1;
    b[261] = 187;
    for (int i = 0; i <= UDP_DGRAM_MAX; i++) b[262 + i] = (unsigned char)(i * 7 + (i >> 8));
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(relay) };
    a.sin_addr.s_addr = LO;
    int over = sendto(u, b, sizeof b, 0, (struct sockaddr *)&a, sizeof a) == (ssize_t)sizeof b;
    spin(5);
    int none = ib_ucount() == 0 && srv_count() == n0;
    int sent = sendto(u, b, sizeof b - 1, 0, (struct sockaddr *)&a, sizeof a) == (ssize_t)sizeof b - 1;
    struct conn *c = ib_unamed(name, 443);
    int srv = c ? pm_srv_of(c) : -1;
    size_t n = 0;
    for (int i = 0; srv >= 0 && i < 300 && n < sizeof got; i++) {
        loop_turn(&g_L, 10);
        ssize_t r = recv(srv, got + n, sizeof got - n, MSG_DONTWAIT);
        if (r > 0) n += (size_t)r;
    }
    check(over && none && sent && n == 4098 && got[0] == 0x10 && got[1] == 0 && !memcmp(got + 2, b + 262, 4096),
          "a 255-byte name with 4096 bytes of payload arrives whole; 4097 bytes are dropped");
    ib_udp_done(tcp, u);
}

static void t_ib_udp_ipv6(void) {
    char cmd[512];
    int tcp, u;
    uint16_t relay;
    ib_udp_fixture(cmd, sizeof cmd, &tcp, &relay, &u);
    int n0 = srv_count();
    static const unsigned char h6[22] = { 0, 0, 0, 4, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7, 0x13, 0x88 };
    unsigned char h9[22], back[24];
    memcpy(h9, h6, sizeof h9);
    h9[19] = 9;
    ib_to(u, relay, ip4(203, 0, 113, 7), 5000, "4");
    struct conn *v4 = ib_uready(ip4(203, 0, 113, 7), 5000);
    ib_dgram(u, relay, h6, sizeof h6, "6");
    int six = ib_us_wait(2);
    ib_dgram(u, relay, h9, sizeof h9, "9");
    int nine = ib_us_wait(3);
    struct conn *c = NULL;
    for (int li = 0; li < g_live_n; li++)
        if (g_conns[g_live[li]].key.v6) c = &g_conns[g_live[li]];
    int ok = v4 && six && nine && c && c != v4;
    check(ok && g_us_calls[1].k.v6 == 1 && !memcmp(g_us_calls[1].k.dst.b, h6 + 4, 16) && g_us_calls[1].k.dport == 5000 &&
              !memcmp(g_us_calls[2].k.dst.b, h9 + 4, 16) && g_us_calls[1].k.shared == 1 && srv_count() == n0 + 2,
          "ATYP 4 datagrams: one shared IPv6 session beside the IPv4 one, each for its own address");
    if (!ok) { ib_udp_done(tcp, u); return; }
    memcpy(back, h9, sizeof h9);
    memcpy(back + 22, "ok", 2);
    ib_send_all(pm_srv_of(c), "ok", 2);
    check(ib_cli_got(u, relay, back, sizeof back), "  the answer carries ATYP 4 and the address");
    ib_udp_done(tcp, u);
}

static void t_ib_connect_ipv6(void) {
    static const unsigned char m[25] = { 5, 1, 0, 5, 1, 0, 4, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7, 1, 187 };
    for (int pool = 0; pool < 3; pool++) {
        ib_fixture();
        g_pl.slot[0].v6 = pool == 2;
        uint16_t p = free_port(LO);
        char cmd[512];
        ib_line(cmd, sizeof cmd, LO, p, "- -", pool ? "*" : IB_L1);
        ib_cmd_spin(cmd);
        int fd = ib_dial(LO, p);
        int sent = ib_send_all(fd, m, sizeof m) == 0;
        if (pool == 1) {
            check(sent && ib_reply_is(fd, 4), "the whole pool with no node that carries IPv6: 04 at once");
        } else {
            struct conn *c = sent && ib_reply_is(fd, 0) ? k_conn_of(fd) : NULL;
            const struct fsess *fs = c ? CINNER(SESS(c)) : NULL;
            check(c && c->key.v6 == 1 && !memcmp(c->key.dst.b, m + 7, 16) && c->key.dport == 443 && !fs->host[0],
                  pool ? "  with one that does: opened" : "SOCKS CONNECT to an IPv6 address: opened on the node of the port");
        }
        if (fd >= 0) close(fd);
        g_pl.slot[0].v6 = 0;
    }
}

/* Catches a destination drop that closes the relay socket or leaves its slot taken. */
static void t_ib_udp_drop_keeps_relay(void) {
    char cmd[512];
    int tcp, u;
    uint16_t relay;
    ib_udp_fixture(cmd, sizeof cmd, &tcp, &relay, &u);
    int n0 = srv_count();
    ib_to(u, relay, ip4(10, 9, 8, 7), 443, "a1");
    struct conn *a = ib_uready(ip4(10, 9, 8, 7), 443);
    int cfd = a ? a->cfd : 0;
    int sa = a ? pm_srv_of(a) : -1;
    if (sa >= 0) close(sa);
    for (int i = 0; i < 300 && ib_ucon(ip4(10, 9, 8, 7), 443); i++) loop_turn(&g_L, 10);
    int gone = !ib_ucon(ip4(10, 9, 8, 7), 443);
    ib_to(u, relay, ip4(10, 9, 8, 7), 443, "a2");
    struct conn *b = ib_uready(ip4(10, 9, 8, 7), 443);
    int sb = b ? pm_srv_of(b) : -1;
    static const unsigned char w[4] = { 0, 2, 'a', '2' };
    check(a && cfd == -1 && gone && b && srv_count() == n0 + 2 && ib_srv_got(sb, w, sizeof w) && k_seen(tcp) == 'W' &&
              ib_slots_used() == 1,
          "the node ends a destination: the relay stays, the next datagram opens a new session");
    ib_udp_done(tcp, u);
}

/* Catches a relay that follows the client to whichever port of its address sends next. */
static void t_ib_udp_client_port_pinned(void) {
    char cmd[512];
    int tcp, u;
    uint16_t relay;
    ib_udp_fixture(cmd, sizeof cmd, &tcp, &relay, &u);
    int v = ib_ucli(LO);
    ib_to(u, relay, ip4(10, 9, 8, 6), 443, "y");
    struct conn *b = ib_uready(ip4(10, 9, 8, 6), 443);
    ib_to(v, relay, ip4(10, 9, 8, 7), 443, "x");
    spin(5);
    check(v >= 0 && b && ib_ucount() == 1 && !ib_ucon(ip4(10, 9, 8, 7), 443) && g_us_n == 1,
          "a second port of the client's address after the first: dropped, no flow");
    if (v >= 0) close(v);
    ib_udp_done(tcp, u);
}

/* Catches a listen-address change that leaves associations bound to the old address. */
static void t_ib_udp_ends_on_address_change(void) {
    char cmd[512];
    int tcp, u;
    uint16_t relay;
    uint16_t p = ib_udp_fixture(cmd, sizeof cmd, &tcp, &relay, &u);
    ib_to(u, relay, ip4(10, 9, 8, 7), 443, "a1");
    struct conn *a = ib_uready(ip4(10, 9, 8, 7), 443);
    int before = a && ib_ucount() == 1;
    ib_line(cmd, sizeof cmd, ip4(127, 0, 0, 2), p, "- -", IB_L1);
    ib_cmd_spin(cmd);
    spin(5);
    unsigned char b;
    int live = 0;
    for (int i = 0; i < IB_ASSOC_MAX; i++) live += g_assoc[i].ib != 0;
    check(before && live == 0 && ib_ucount() == 0 && recv(tcp, &b, 1, MSG_DONTWAIT) <= 0,
          "the listen address changes: the association and its UDP session end");
    ib_udp_done(tcp, u);
}

/* Catches an association that outlives its TCP connection. */
static void t_ib_udp_ends_with_tcp(void) {
    char cmd[512];
    int tcp, u;
    uint16_t relay;
    ib_udp_fixture(cmd, sizeof cmd, &tcp, &relay, &u);
    ib_to(u, relay, ip4(10, 9, 8, 7), 443, "a1");
    struct conn *a = ib_uready(ip4(10, 9, 8, 7), 443);
    int sa = a ? pm_srv_of(a) : -1;
    static const unsigned char w[4] = { 0, 2, 'a', '1' };
    int sent = ib_srv_got(sa, w, sizeof w);
    close(tcp);
    spin(10);
    unsigned char b;
    ssize_t eof = sa >= 0 ? recv(sa, &b, 1, MSG_DONTWAIT) : -1;
    int again = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in ra = { .sin_family = AF_INET, .sin_port = htons(relay) };
    ra.sin_addr.s_addr = LO;
    int bound = again >= 0 && bind(again, (struct sockaddr *)&ra, sizeof ra) == 0;
    check(relay && sent && ib_ucount() == 0 && eof == 0 && bound,
          "the TCP connection closes: the relay port is free again and the session to the node is closed");
    if (again >= 0) close(again);
    ib_udp_done(-1, u);
}

static void t_a_socks_client_shares_without_a_limit(void) {
    char cmd[512];
    int tcp, u;
    uint16_t relay;
    ib_udp_fixture(cmd, sizeof cmd, &tcp, &relay, &u);
    int n0 = srv_count();
    ib_to(u, relay, ip4(203, 0, 113, 1), 5000, "x");
    struct conn *c = ib_uready(ip4(203, 0, 113, 1), 5000);
    for (int i = 2; i <= 20; i++) {
        ib_to(u, relay, ip4(203, 0, 113, i), (uint16_t)(5000 + i), "x");
        spin(1);
    }
    int each = ib_us_wait(20);
    for (int i = 1; each && i <= 20; i++) each = us_sent(i - 1, ip4(203, 0, 113, i), (uint16_t)(i == 1 ? 5000 : 5000 + i), "x");
    check(c && each && ib_ucount() == 1 && ib_slots_used() == 1 && srv_count() == n0 + 1,
          "twenty destinations of one SOCKS client on other ports: one session, every datagram for its own");

    static const unsigned char back[12] = { 0, 0, 0, 1, 203, 0, 113, 20, 0x13, 0x9c, 'o', 'k' };
    if (c) ib_send_all(pm_srv_of(c), "ok", 2);
    int last = ib_cli_got(u, relay, back, sizeof back);
    check(last && __atomic_load_n(&g_share_over, __ATOMIC_RELAXED), "a nameless answer: from the last address, and sharing ends");
    static const struct { int host; const char *d; } rows[3] = { { 21, "y" }, { 22, "z" }, { 21, "w" } };
    int own = 1;
    for (int i = 0; i < 3; i++) {
        ib_to(u, relay, ip4(203, 0, 113, rows[i].host), 5000, rows[i].d);
        own &= ib_uready(ip4(203, 0, 113, rows[i].host), 5000) && ib_us_wait(21 + i) &&
               us_sent(20 + i, ip4(203, 0, 113, rows[i].host), 5000, rows[i].d) && !g_us_calls[20 + i].k.shared;
    }
    check(own && ib_ucount() == 3 && srv_count() == n0 + 3, "  after it each address of the SOCKS client has a session of its own");
    ib_udp_done(tcp, u);
}

static void ib_uhold(struct conn *c) {
    c->done = 0;
    c->pending = 1;
}

static struct conn *ib_uaged(uint32_t dst, int s) {
    struct conn *c = ib_ucon(dst, 443);
    if (c) c->last = g_now_s - s;
    return c;
}

static void ib_hang_up(void *arg) {
    int s = pm_srv_of(arg);
    if (s >= 0) shutdown(s, SHUT_RDWR);
    for (int i = 0; i < 300 && ib_ucount(); i++) loop_turn(&g_L, 10);
}

static void t_a_socks_link_closed_without_an_answer_is_said(void) {
    char cmd[512], err[4096];
    int tcp, u, ok = 1;
    uint16_t relay;
    static const unsigned char back[12] = { 0, 0, 0, 1, 203, 0, 113, 1, 0x13, 0x88, 'o', 'k' };
    ib_udp_fixture(cmd, sizeof cmd, &tcp, &relay, &u);
    for (int answered = 0; answered < 2; answered++) {
        ib_to(u, relay, ip4(203, 0, 113, 1), 5000, "x");
        struct conn *c = ib_uready(ip4(203, 0, 113, 1), 5000);
        if (!c) { ok = 0; break; }
        if (answered) {
            us_say(ip4(203, 0, 113, 1), 0, 5000);
            ib_send_all(pm_srv_of(c), "ok", 2);
            ok &= ib_cli_got(u, relay, back, sizeof back);
        }
        memset(&g_silent_said, 0, sizeof g_silent_said);
        stderr_of(ib_hang_up, c, err, sizeof err);
        ok &= ib_ucount() == 0 && (strstr(err, "h1 closed a UDP link without one answer") == NULL) == answered;
    }
    check(ok, "a SOCKS client's link closed by node 1: said when it brought no answer, not when it did");
    memset(&g_silent_said, 0, sizeof g_silent_said);
    ib_udp_done(tcp, u);
}

static void t_the_17th_address_evicts_the_longest_silent(void) {
    char cmd[512];
    int tcp, u, tcp2, u2;
    uint16_t relay, relay2;
    uint16_t p = ib_udp_fixture(cmd, sizeof cmd, &tcp, &relay, &u);
    tcp2 = ib_assoc_open(p, &relay2);
    u2 = ib_ucli(LO);
    const uint32_t other = ip4(10, 9, 8, 40);
    ib_to(u2, relay2, other, 443, "x");
    int ready = ib_uready(other, 443) != NULL;
    for (int i = 1; i <= 16; i++) {
        ib_to(u, relay, ip4(10, 9, 8, i), 443, "x");
        ready &= ib_uready(ip4(10, 9, 8, i), 443) != NULL;
    }
    int n0 = srv_count();
    for (int i = 1; i <= 16; i++) ready &= ib_uaged(ip4(10, 9, 8, i), 10) != NULL;
    ready &= ib_uaged(other, 60) != NULL && ib_uaged(ip4(10, 9, 8, 7), 30) != NULL;
    struct conn *busy = ib_uaged(ip4(10, 9, 8, 3), 50);
    if (!ready || !busy || ib_ucount() != 17) {
        check(0, "fixture: sixteen ready addresses and one of another client");
        ib_udp_done(tcp, u);
        ib_udp_done(tcp2, u2);
        return;
    }
    ib_uhold(busy);
    ib_to(u, relay, ip4(10, 9, 8, 17), 443, "x");
    struct conn *n = ib_uready(ip4(10, 9, 8, 17), 443);
    int left = 1;
    for (int i = 1; i <= 16; i++) left &= (ib_ucon(ip4(10, 9, 8, i), 443) == NULL) == (i == 7);
    check(n && left && ib_ucon(other, 443) && ib_ucount() == 17 && srv_count() == n0 + 1,
          "the 17th address of a SOCKS client on 443: the longest silent makes room, not a pending one or another client's");
    struct conn *mine[16];
    int m = 0;
    for (int li = 0; li < g_live_n; li++) {
        struct conn *c = &g_conns[g_live[li]];
        if (c->ib_udp == busy->ib_udp && m < 16) mine[m++] = c;
    }
    for (int i = 0; i < m; i++) ib_uhold(mine[i]);
    ib_to(u, relay, ip4(10, 9, 8, 18), 443, "x");
    spin(5);
    int kept = m == 16 && !ib_ucon(ip4(10, 9, 8, 18), 443) && ib_ucount() == 17 && srv_count() == n0 + 1;
    for (int i = 0; i < m; i++) mine[i]->pending = 0;
    check(kept, "  with all sixteen pending the datagram is dropped");
    ib_to(u2, relay2, ip4(10, 9, 8, 1), 443, "y");
    for (int i = 0; i < 300 && srv_count() < n0 + 2; i++) loop_turn(&g_L, 10);
    check(ib_ucount() == 18 && srv_count() == n0 + 2, "  another client's datagram to an address of the first opens its own session");
    ib_udp_done(tcp, u);
    ib_udp_done(tcp2, u2);
}

static void t_an_ended_association_leaves_no_record(void) {
    char cmd[512];
    int tcp, u;
    uint16_t relay;
    uint16_t p = ib_udp_fixture(cmd, sizeof cmd, &tcp, &relay, &u);
    int ready = 1;
    for (int i = 1; i <= 5; i++) {
        ib_to(u, relay, ip4(203, 0, 113, i), i == 5 ? 5000 : 443, "x");
        ready &= ib_uready(ip4(203, 0, 113, i), i == 5 ? 5000 : 443) != NULL;
    }
    struct conn *late = ib_ucon(ip4(203, 0, 113, 2), 443);
    if (!ready || !late || ib_ucount() != 5) { check(0, "fixture: five sessions"); ib_udp_done(tcp, u); return; }
    int slot = late->ib_udp;
    ib_uhold(late);
    ib_udp_done(tcp, u);
    spin(3);
    check(ib_ucount() == 0 && g_live_n == 1 && late->used && late->client_gone && !g_assoc[slot - 1].ib,
          "an ended association: its sessions close, the pending one is left for its connector");
    tcp = ib_assoc_open(p, &relay);
    u = ib_ucli(LO);
    ib_to(u, relay, ip4(203, 0, 113, 2), 443, "y");
    struct conn *now = ib_uready(ip4(203, 0, 113, 2), 443);
    int at = now ? g_assoc[slot - 1].conn : -1;
    late->pending = 0;
    conn_drop(late);
    check(now && now != late && now->ib_udp == slot && at == now - g_conns && g_assoc[slot - 1].conn == at && ib_ucount() == 1,
          "  the pending one, freed late, does not touch the association that took the place");
    ib_udp_done(tcp, u);
}

static void t_a_socks_client_without_senders_has_a_session_per_address(void) {
    char cmd[512];
    int tcp, u;
    uint16_t relay;
    g_pproto = &f_proto;
    ib_udp_fixture(cmd, sizeof cmd, &tcp, &relay, &u);
    ib_to(u, relay, ip4(203, 0, 113, 1), 5000, "a");
    struct conn *a = ib_uready(ip4(203, 0, 113, 1), 5000);
    ib_to(u, relay, ip4(203, 0, 113, 2), 5000, "b");
    struct conn *b = ib_uready(ip4(203, 0, 113, 2), 5000);
    static const unsigned char back[12] = { 0, 0, 0, 1, 203, 0, 113, 1, 0x13, 0x88, 'o', 'k' };
    if (a) ib_send_all(pm_srv_of(a), "ok", 2);
    check(relay && a && b && a != b && ib_ucount() == 2 && !a->key.shared && ib_cli_got(u, relay, back, sizeof back),
          "UDP ASSOCIATE over a dialer that names no senders: a session per address, each answers from its own");
    ib_udp_done(tcp, u);
    g_pproto = &us_proto;
    ib_fixture();
}

static void t_a_late_session_does_not_detach_a_new_one(void) {
    ib_fixture();
    struct ib_assoc *a = &g_assoc[IB_ASSOC_MAX - 1];
    struct conn *old = ib_fake(1), *now = ib_fake(1);
    old->pending = now->pending = 0;
    old->ib_udp = now->ib_udp = IB_ASSOC_MAX;
    a->conn = (int)(now - g_conns);
    conn_drop(old);
    int kept = a->conn == now - g_conns;
    conn_drop(now);
    check(kept && a->conn == -1, "a session of an ended association dropped late: the new one keeps its own");
}

static void t_ib_udp_counts_in_cap(void) {
    char cmd[512];
    int tcp, u;
    uint16_t relay;
    ib_udp_fixture(cmd, sizeof cmd, &tcp, &relay, &u);
    static struct conn *fk[IB_CONNS_MAX];
    for (int i = 0; i < IB_CONNS_MAX; i++) fk[i] = ib_fake(1);
    ib_to(u, relay, ip4(10, 9, 8, 2), 443, "x");
    spin(5);
    int capped = ib_ucount() == 0;
    fk[0]->pending = 0;
    conn_drop(fk[0]);
    int free0 = g_free_n;
    g_free_n = ib_reserve_for(MAX_CONNS) - 1;
    ib_to(u, relay, ip4(10, 9, 8, 3), 443, "x");
    spin(5);
    int reserved = ib_ucount() == 0 && g_free_n == ib_reserve_for(MAX_CONNS) - 1;
    g_free_n = free0;
    ib_to(u, relay, ip4(10, 9, 8, 4), 443, "x");
    struct conn *d = ib_uready(ip4(10, 9, 8, 4), 443);
    check(capped && reserved && d, "UDP sessions count: the 129th inbound conn and a short reserve drop the datagram; the 128th opens");
    if (d) conn_drop(d);
    int free1 = g_free_n, low = MAX_CONNS - 200 + 49;
    if (low >= free1) {
        check(0, "fixture: enough free slots below the cap of 200");
        ib_udp_done(tcp, u);
        return;
    }
    g_conn_cap = 200;
    g_free_n = low;
    ib_to(u, relay, ip4(10, 9, 8, 5), 443, "x");
    spin(5);
    int short_cap = ib_ucount() == 0 && g_free_n == low;
    g_free_n = low + 1;
    ib_to(u, relay, ip4(10, 9, 8, 6), 443, "x");
    struct conn *e = ib_uready(ip4(10, 9, 8, 6), 443);
    int at_cap = e && g_free_n == low;
    g_freelist[low] = g_freelist[free1 - 1];
    g_free_n = free1 - 1;
    g_conn_cap = MAX_CONNS;
    check(short_cap && at_cap, "  at a cap of 200 the UDP reserve is 50: 49 free drops the datagram, 50 opens");
    for (int i = 1; i < IB_CONNS_MAX; i++) {
        fk[i]->pending = 0;
        conn_drop(fk[i]);
    }
    ib_udp_done(tcp, u);
}

/* Catches a 33rd association taken past the table, or a gone node given a relay. */
static void t_ib_udp_assoc_limits(void) {
    ib_fixture();
    uint16_t p = free_port(LO), relay;
    char cmd[512];
    ib_line(cmd, sizeof cmd, LO, p, "- -", IB_L1);
    ib_cmd_spin(cmd);
    static int t[IB_ASSOC_MAX];
    int all = 1;
    for (int i = 0; i < IB_ASSOC_MAX; i++) {
        t[i] = ib_assoc_open(p, &relay);
        all &= relay != 0;
    }
    int fd = ib_dial(LO, p);
    unsigned char m[13] = { 5, 1, 0, 5, 3, 0, 1 }, r[12], full[12] = { 5, 0, 5, 1, 0, 1 };
    int refused = ib_send_all(fd, m, sizeof m) == 0 && ib_read(fd, r, sizeof r, 300) == sizeof r && !memcmp(r, full, 12);
    if (fd >= 0) close(fd);
    close(t[0]);
    spin(3);
    t[0] = ib_assoc_open(p, &relay);
    check(all && refused && relay, "32 associations: the 33rd reads 01; one closes and the next gets a relay");
    for (int i = 0; i < IB_ASSOC_MAX; i++)
        if (t[i] >= 0) close(t[i]);
    spin(3);
    ib_line(cmd, sizeof cmd, LO, p, "- -", "-");
    ib_cmd_spin(cmd);
    fd = ib_dial(LO, p);
    unsigned char gone[12] = { 5, 0, 5, 3, 0, 1 };
    int g = ib_send_all(fd, m, sizeof m) == 0 && ib_read(fd, r, sizeof r, 300) == sizeof r && !memcmp(r, gone, 12);
    check(g && k_wait(fd, 50) == 'F', "a dash: UDP ASSOCIATE reads 03, then EOF");
    if (fd >= 0) close(fd);
}

/* Catches an association left open after its inbound is removed, or ended with a FIN at a stop. */
static void t_ib_udp_removed_and_stop(void) {
    char cmd[512];
    int tcp, u;
    uint16_t relay;
    ib_udp_fixture(cmd, sizeof cmd, &tcp, &relay, &u);
    ib_cmd_spin("\n");
    int end = k_wait(tcp, 50);
    int again = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in ra = { .sin_family = AF_INET, .sin_port = htons(relay) };
    ra.sin_addr.s_addr = LO;
    int bound = again >= 0 && bind(again, (struct sockaddr *)&ra, sizeof ra) == 0;
    if (again >= 0) close(again);
    check(relay && end == 'F' && bound, "an inbound removed: its association ends, the relay port is free");
    ib_udp_done(tcp, u);
    ib_udp_fixture(cmd, sizeof cmd, &tcp, &relay, &u);
    stop_reset(&g_L.tun, 1);
    check(relay && k_seen(tcp) == 'R', "stop: the association's TCP connection is reset");
    ib_udp_done(tcp, u);
}

static void ib_part(void) {
    g_pproto = &us_proto;
    ib_nodes();
    t_ib_listens_on_its_address();
    t_ib_gone_replies_03();
    t_ib_dial_fail_replies_04();
    t_ib_http_replies();
    t_ib_auth_from_the_line();
    t_ib_creds_change_ends_handshakes();
    t_ib_domain_is_the_host();
    t_ib_early_data();
    t_ib_busy_one_of_two();
    t_ib_busy_again_after_up();
    t_ib_rebind_keeps_live_conns();
    t_ib_cleared_closes_listeners();
    t_ib_no_spare();
    t_ib_not_in_kernel_bytes();
    t_ib_close_prefix_skips();
    t_ib_conn_cap();
    t_ib_reserve();
    t_ib_handshake_deadline();
    t_ib_stop_resets();
    t_ib_udp_relay();
    t_a_socks_client_follows_the_tun_rule();
    t_ib_udp_foreign_source_dropped();
    t_ib_udp_frag_dropped();
    t_ib_udp_name_has_its_own_session();
    t_ib_udp_ipv6();
    t_ib_udp_a_refused_datagram_keeps_sessions();
    t_ib_udp_longest_name_and_payload();
    t_ib_connect_ipv6();
    t_ib_udp_drop_keeps_relay();
    t_ib_udp_client_port_pinned();
    t_ib_udp_ends_on_address_change();
    t_ib_udp_ends_with_tcp();
    t_a_socks_client_shares_without_a_limit();
    t_a_socks_link_closed_without_an_answer_is_said();
    t_the_17th_address_evicts_the_longest_silent();
    t_an_ended_association_leaves_no_record();
    t_a_late_session_does_not_detach_a_new_one();
    t_ib_udp_counts_in_cap();
    t_ib_udp_assoc_limits();
    t_ib_udp_removed_and_stop();
    t_a_socks_client_without_senders_has_a_session_per_address();
    us_reset();
    g_pproto = &f_proto;
    ib_fixture();
}

struct msess { const struct fnode *node; int udp; };

static const struct mux_host *g_mh;
static int g_m_attach_rc, g_m_attach_n, g_m_connect_n, g_m_lost, g_m_cut, g_m_read_rc, g_m_send_rc;
static int g_m_send_n, g_m_dial_n, g_m_dial_in, g_m_release, g_m_dropped_n;
static uint16_t g_m_owner;
static struct xc_ref g_m_ref;
static unsigned char g_m_sent[4096];
static size_t g_m_sent_n, g_m_rn, g_m_wake_rn;
static long g_m_room, g_m_wake_room;
static unsigned g_m_wake_what;
static int g_m_wake_rc;
static struct xconn g_m_link[CONNECTORS + 1];
static uint16_t g_m_link_owner[CONNECTORS + 1];
static int g_m_link_gone[CONNECTORS + 1];
static int g_m_link_n;
static char g_m_log[64];
static size_t g_m_log_n;
static int g_m_sp[2] = { -1, -1 };
static int g_m_watch_on, g_m_watch_rc, g_m_dial_rc;
static unsigned g_m_watch_ev;
static int g_m_ev_n;
static unsigned g_m_ev_idx, g_m_ev_last;

static void m_log(char ch) {
    if (g_m_log_n + 1 < sizeof g_m_log) g_m_log[g_m_log_n++] = ch;
    g_m_log[g_m_log_n] = 0;
}

static int m_connect(const void *ctx, void *sess, int t) {
    (void)ctx; (void)sess; (void)t;
    __atomic_add_fetch(&g_m_connect_n, 1, __ATOMIC_SEQ_CST);
    return TR_ECONNECT;
}
static void m_take(void *dst, void *src) { (void)dst; (void)src; }
static void m_close(void *sess) { (void)sess; }
static int g_m_clear_n;
static void m_clear(void *sess) {
    g_m_clear_n++;
    memset(sess, 0, sizeof(struct msess));
}
static int m_fd(const void *sess) { (void)sess; return -1; }
static int m_has_data(const void *sess) { (void)sess; return g_m_rn > 0; }
static int m_flow_open(const void *ctx, void *sess, const struct flow_key *k, int udp, int quic) {
    (void)quic;
    (void)k;
    struct msess *s = sess;
    s->node = ctx;
    s->udp = udp;
    return 0;
}
static int m_set_host(void *sess, const char *host) { (void)sess; (void)host; return 0; }
static int m_send(const void *ctx, void *sess, const struct flow_key *k, int udp, const unsigned char *d, size_t n) {
    (void)ctx; (void)sess; (void)k; (void)udp;
    g_m_send_n++;
    if (g_m_send_rc != SEND_OK) return g_m_send_rc;
    if (g_m_sent_n + n > sizeof g_m_sent) return SEND_FATAL;
    if (n) {
        memcpy(g_m_sent + g_m_sent_n, d, n);
        m_log('S');
    }
    g_m_sent_n += n;
    return SEND_OK;
}
static long m_room(const void *ctx, void *sess) { (void)ctx; (void)sess; return g_m_room; }
static int m_read(void *sess, unsigned char *buf, size_t cap, const unsigned char **data, size_t *got) {
    (void)sess;
    *got = 0;
    if (g_m_read_rc) return g_m_read_rc;
    size_t n = g_m_rn < cap ? g_m_rn : cap;
    memset(buf, 'r', n);
    if (n) m_log('R');
    *data = buf;
    *got = n;
    g_m_rn -= n;
    return 0;
}
static void m_lost(const void *ctx, const void *sess) { (void)ctx; (void)sess; g_m_lost++; }

static int m_sender(const void *sess, union fk_addr *a, uint8_t *v6, uint16_t *port) {
    (void)sess; (void)a; (void)v6; (void)port;
    return 0;
}

static void m_host(const struct mux_host *h) { g_mh = h; }
static int m_attach(const void *ctx, void *sess, uint16_t owner, const struct xc_ref *ref) {
    (void)ctx; (void)sess;
    g_m_attach_n++;
    g_m_owner = owner;
    if (ref) g_m_ref = *ref;
    return g_m_attach_rc;
}
static int m_dial(const void *ctx, void *link, int t) {
    (void)ctx; (void)link; (void)t;
    __atomic_add_fetch(&g_m_dial_n, 1, __ATOMIC_SEQ_CST);
    __atomic_add_fetch(&g_m_dial_in, 1, __ATOMIC_SEQ_CST);
    while (!__atomic_load_n(&g_m_release, __ATOMIC_ACQUIRE)) sched_yield();
    return g_m_dial_rc;
}
static int m_event(unsigned idx, uint32_t ev) {
    g_m_ev_n++;
    g_m_ev_idx = idx;
    g_m_ev_last = ev;
    return 0;
}
static int g_m_due;
static int m_pass(uint64_t now, int phase) {
    (void)now;
    m_log(phase == MUXP_EARLY ? 'E' : 'L');
    if (phase == MUXP_LATE) return g_m_due;
    if (phase == MUXP_EARLY && g_m_watch_on) {
        g_m_watch_on = 0;
        g_m_watch_rc = g_mh->watch(0, g_m_sp[0], g_m_watch_ev);
    }
    if (phase != MUXP_EARLY || !g_m_wake_what) return 0;
    if (g_m_wake_rn) g_m_rn = g_m_wake_rn;
    if (g_m_wake_room != -2) g_m_room = g_m_wake_room;
    unsigned what = g_m_wake_what;
    g_m_wake_what = 0;
    g_m_wake_rn = 0;
    g_m_wake_room = -2;
    g_mh->wake(g_mh->arg, g_m_owner, what, g_m_wake_rc);
    return 0;
}
static int m_cut(const void *sess) { (void)sess; return g_m_cut; }
static int m_busy(void) {
    int n = 0;
    for (int i = 0; i < g_m_link_n; i++)
        n += !g_m_link_gone[i] && !__atomic_load_n(&g_m_link[i].done, __ATOMIC_ACQUIRE);
    return n;
}
static void m_dropped(void *link) {
    int i = (int)((struct xconn *)link - g_m_link);
    g_m_link_gone[i] = 1;
    __atomic_add_fetch(&g_m_dropped_n, 1, __ATOMIC_RELEASE);
    if (g_m_link_owner[i] != UINT16_MAX) g_mh->wake(g_mh->arg, g_m_link_owner[i], XW_DONE, TR_ECLOSED);
}

static const struct dialer_mux m_mux = {
    .host = m_host, .attach = m_attach, .dial = m_dial, .event = m_event, .pass = m_pass, .cut = m_cut,
    .busy = m_busy, .dropped = m_dropped,
};
static const struct dialer_ops m_ops = {
    .name = "mux", .sess_size = sizeof(struct msess), .peer = f_peer, .describe = f_describe,
    .strerror = tr_dial_strerror, .connect = m_connect, .take = m_take, .close = m_close, .clear = m_clear,
    .fd = m_fd, .has_data = m_has_data, .flow_open = m_flow_open, .send = m_send, .room = m_room,
    .dgram_frame = f_dgram_frame, .read = m_read, .deliver = f_deliver, .lost = m_lost, .set_host = m_set_host,
    .sender = m_sender, .mux = &m_mux,
};
static const struct pool_proto m_proto = { .ops = &m_ops, .probe = f_probe, .name = f_name };

static void m_zero(void) {
    g_m_attach_rc = XA_READY;
    g_m_attach_n = g_m_lost = g_m_cut = g_m_read_rc = g_m_send_n = g_m_dial_n = g_m_dial_in = 0;
    g_m_dropped_n = g_m_link_n = 0;
    g_m_watch_on = g_m_watch_rc = g_m_dial_rc = g_m_ev_n = 0;
    g_m_log_n = 0;
    g_m_log[0] = 0;
    g_m_send_rc = SEND_OK;
    __atomic_store_n(&g_m_connect_n, 0, __ATOMIC_SEQ_CST);
    __atomic_store_n(&g_m_release, 0, __ATOMIC_SEQ_CST);
    g_m_sent_n = g_m_rn = g_m_wake_rn = 0;
    g_m_room = -1;
    g_m_wake_room = -2;
    g_m_wake_what = 0;
    g_m_wake_rc = 0;
    g_m_due = 0;
    memset(&g_m_ref, 0, sizeof g_m_ref);
    memset(g_m_link_gone, 0, sizeof g_m_link_gone);
    memset(g_m_link, 0, sizeof g_m_link);
    pm_drain(NULL, NULL);
}

static void m_new(void) {
    static struct dialer d = { .ops = &m_ops, .ctx = &g_fn[0], .silence_s = 20 };
    k_reset();
    g_spare_want = 0;
    stack_setup(&d);
    loop_mux(&g_L);
    m_zero();
}

static void m_pool(void) {
    k_reset();
    ib_nodes();
    ib_cmd_spin("\n");
    srv_reset();
    all_alive();
    g_pproto = &m_proto;
    pool_new(1, POOL_BY_CONNECTION, 3);
    g_pproto = &f_proto;
    loop_mux(&g_L);
    m_zero();
}

static int m_queued(void) {
    pthread_mutex_lock(&g_cq.mu);
    int n = (int)g_cq.n;
    pthread_mutex_unlock(&g_cq.mu);
    return n;
}

static int m_drain(unsigned *flags, uint16_t *win) {
    unsigned char p[70000];
    int cnt = 0;
    *flags = 0;
    for (;;) {
        ssize_t r = recv(g_dev_peer, p, sizeof(p), MSG_DONTWAIT);
        if (r <= 0) break;
        struct flow_key k;
        size_t off;
        if (ip_parse(p, (size_t)r, &k, &off) == 0) {
            *flags |= k.tcp_flags;
            if (win) *win = k.window;
            cnt++;
        }
    }
    return cnt;
}

static struct conn *m_flow(uint16_t sport) {
    g_m_attach_rc = XA_READY;
    pm_send(sport, SRV_IP, 1000, 0, TCP_SYN, NULL, 0);
    pm_send(sport, SRV_IP, 1001, 2, TCP_ACK, NULL, 0);
    pm_drain(NULL, NULL);
    struct flow_key k = pm_key(sport, SRV_IP);
    struct conn *c = conn_find(&k);
    return c && c->mux && !c->pending && c->fd == -1 ? c : NULL;
}

static uint64_t m_turn_ms(int max_ms) {
    uint64_t t0 = now_ns();
    loop_turn(&g_L, max_ms);
    return (now_ns() - t0) / 1000000;
}

static void m_turn(void *arg) { (void)arg; loop_turn(&g_L, 0); }

/* catches: a shared flow queued for a connector */
static void t_mux_ready_no_connector(void) {
    m_new();
    pm_send(41100, SRV_IP, 1000, 0, TCP_SYN, NULL, 0);
    struct flow_key k = pm_key(41100, SRV_IP);
    struct conn *c = conn_find(&k);
    unsigned fl;
    int n = m_drain(&fl, NULL);
    check(c && c->mux && !c->pending && c->fd == -1 && g_m_attach_n == 1 && g_m_owner == c - g_conns &&
              n == 1 && fl == (TCP_SYN | TCP_ACK) && m_queued() == 0 && g_m_connect_n == 0,
          "mux READY: SYN-ACK at once, owner is the slot, no connector job");
    pm_send(41100, SRV_IP, 1001, 2, TCP_ACK | TCP_PSH, (const unsigned char *)"hello", 5);
    check(g_m_sent_n == 5 && !memcmp(g_m_sent, "hello", 5), "  the client's first data goes to the shared stream at once");
}

/* catches: waiters never released, or early data reordered */
static void t_mux_wait_then_done(void) {
    m_new();
    g_m_attach_rc = XA_WAIT;
    pm_send(41110, SRV_IP, 1000, 0, TCP_SYN, NULL, 0);
    struct flow_key k = pm_key(41110, SRV_IP);
    struct conn *c = conn_find(&k);
    unsigned fl;
    int n = m_drain(&fl, NULL);
    unsigned char e[300], l[100];
    memset(e, 'e', sizeof e);
    memset(l, 'l', sizeof l);
    pm_send(41110, SRV_IP, 1001, 2, TCP_ACK | TCP_PSH, e, sizeof e);
    check(c && c->mux && c->pending && !c->done && n == 1 && fl == (TCP_SYN | TCP_ACK) && g_m_sent_n == 0 &&
              m_queued() == 0,
          "mux WAIT: SYN-ACK at once, the flow pends, early data held");
    g_m_wake_what = XW_DONE;
    loop_turn(&g_L, 0);
    int same_turn = g_m_sent_n == 300 && !memcmp(g_m_sent, e, 300) && !c->pending;
    pm_send(41110, SRV_IP, 1301, 2, TCP_ACK | TCP_PSH, l, sizeof l);
    check(same_turn && g_m_sent_n == 400 && !memcmp(g_m_sent + 300, l, 100),
          "mux WAIT then XW_DONE: the 300 early bytes go in that turn, before the next segment");
}

/* catches: a waiter resolved between turns left until the next second's wake */
static void t_mux_done_between_turns(void) {
    m_new();
    g_m_attach_rc = XA_WAIT;
    pm_send(41115, SRV_IP, 1000, 0, TCP_SYN, NULL, 0);
    pm_drain(NULL, NULL);
    struct flow_key k = pm_key(41115, SRV_IP);
    struct conn *c = conn_find(&k);
    if (c) g_mh->wake(g_mh->arg, (uint16_t)(c - g_conns), XW_DONE, 0);
    uint64_t ms = m_turn_ms(300);
    check(c && !c->pending && ms < 100, "mux WAIT resolved outside a pass: the next turn does not wait");
}

/* catches: a failed attach taken as ready or queued for a connector */
static void t_mux_attach_fails(void) {
    m_new();
    g_m_attach_rc = TR_ECONNREFUSED;
    pm_send(41125, SRV_IP, 1000, 0, TCP_SYN, NULL, 0);
    struct flow_key k = pm_key(41125, SRV_IP);
    struct conn *c = conn_find(&k);
    int pend = c && c->mux && c->pending && c->done && m_queued() == 0;
    memset(&g_said_open, 0, sizeof g_said_open);
    char buf[4096];
    stderr_of(m_turn, NULL, buf, sizeof buf);
    unsigned fl;
    m_drain(&fl, NULL);
    check(pend && (fl & TCP_SYN) && (fl & TCP_RST) && !conn_find(&k) && g_m_connect_n == 0 &&
              strstr(buf, "refused the TCP connection"),
          "mux attach < 0: SYN-ACK, then RST in the next turn, no connector");
}

/* catches: link tokens never dispatched, or watch unable to add, change or remove a link */
static void t_mux_link_events(void) {
    m_new();
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, g_m_sp) != 0) {
        check(0, "fixture: link socketpair");
        return;
    }
    if (send(g_m_sp[1], "x", 1, 0) != 1) check(0, "fixture: link byte");
    g_m_watch_ev = EPOLLIN;
    g_m_watch_on = 1;
    loop_turn(&g_L, 0);
    int add_rc = g_m_watch_rc;
    loop_turn(&g_L, 0);
    check(add_rc == 0 && g_m_ev_n == 1 && g_m_ev_idx == 0 && g_m_ev_last == EPOLLIN,
          "mux watch: a new link fd is added, its readiness reaches event(0) next turn");
    g_m_watch_ev = EPOLLIN | EPOLLOUT;
    g_m_watch_on = 1;
    loop_turn(&g_L, 0);
    int mod_rc = g_m_watch_rc;
    loop_turn(&g_L, 0);
    check(mod_rc == 0 && (g_m_ev_last & EPOLLOUT) && (g_m_ev_last & EPOLLIN), "  re-watched with EPOLLOUT: the next event carries it");
    g_m_watch_ev = 0;
    g_m_watch_on = 1;
    loop_turn(&g_L, 0);
    int del_rc = g_m_watch_rc, before = g_m_ev_n;
    close(g_m_sp[1]);
    loop_turn(&g_L, 0);
    check(del_rc == 0 && g_m_ev_n == before, "  watched with 0: the fd is gone, not even a hang-up reaches event");
    close(g_m_sp[0]);
    g_m_sp[0] = g_m_sp[1] = -1;
}

/* catches: queued frames left unflushed after the TUN batch, the forced read or the deadlines */
static void t_mux_phase_order(void) {
    m_new();
    struct conn *c = m_flow(41135);
    unsigned char p[2048];
    size_t l = tcp_build(p, sizeof p, CLI_IP, SRV_IP, 41135, 443, 1001, 2, TCP_ACK | TCP_PSH,
                         (const unsigned char *)"data", 4, 65535, 0, -1);
    g_m_log_n = 0;
    if (send(g_dev_peer, p, l, 0) != (ssize_t)l) check(0, "fixture: device write");
    loop_turn(&g_L, 0);
    check(c && !strcmp(g_m_log, "ESLLL"), "mux phases: a TUN segment gives EARLY, the send, then LATE thrice");
    g_m_log_n = 0;
    g_m_wake_what = XW_READ;
    g_m_wake_rn = 100;
    loop_turn(&g_L, 0);
    check(c && !strcmp(g_m_log, "ERLL"), "  a woken read gives EARLY, the read, then LATE after it and the deadlines");
}

/* catches: a mux deadline (packet-up's POST interval) left out of the loop's wait */
static void t_mux_deadline_wakes_loop(void) {
    m_new();
    g_m_due = 40;
    loop_turn(&g_L, 0);
    uint64_t ms = m_turn_ms(2000);
    check(ms >= 30 && ms < 500, "mux deadline: a quiet loop waits the 40 ms the mux asked for, not 2 s");
    g_m_due = 0;
    loop_turn(&g_L, 0);
    ms = m_turn_ms(150);
    check(ms >= 120, "  no deadline: the loop waits its own time");
}

static void *m_efd_later(void *arg) {
    struct timespec ts = { 0, 80 * 1000 * 1000 };
    nanosleep(&ts, NULL);
    __atomic_store_n((int *)arg, -1, __ATOMIC_RELEASE);
    return NULL;
}

/* catches: a loop closing its eventfd while a connector is about to write it */
static void t_mux_release_waits_efd(void) {
    m_new();
    int i = CONNECTORS - 1;
    __atomic_store_n(&g_cq_efd[i], g_conn_efd, __ATOMIC_RELEASE);
    pthread_t t;
    int made = g_conn_efd >= 0 && pthread_create(&t, NULL, m_efd_later, &g_cq_efd[i]) == 0;
    int rc = made ? connq_release(g_conns) : -2;
    int held = __atomic_load_n(&g_cq_efd[i], __ATOMIC_ACQUIRE) == g_conn_efd;
    if (made) pthread_join(t, NULL);
    check(rc == 0 && !held, "connq_release waits while a connector holds the loop's eventfd");
}

/* catches: a failed dial leaving the flow hanging */
static void t_mux_wait_fail(void) {
    m_new();
    g_m_attach_rc = XA_WAIT;
    pm_send(41120, SRV_IP, 1000, 0, TCP_SYN, NULL, 0);
    pm_drain(NULL, NULL);
    g_m_wake_what = XW_DONE;
    g_m_wake_rc = TR_ECONNREFUSED;
    memset(&g_said_open, 0, sizeof g_said_open);
    char buf[4096];
    stderr_of(m_turn, NULL, buf, sizeof buf);
    unsigned fl;
    m_drain(&fl, NULL);
    struct flow_key k = pm_key(41120, SRV_IP);
    check((fl & TCP_RST) && !conn_find(&k) && strstr(buf, "flow to h0 did not open") &&
              strstr(buf, "refused the TCP connection"),
          "mux WAIT, the link fails: RST to the client, the log names the node and the refusal");
}

/* catches: a shared flow read only on a socket event it never gets */
static void t_mux_read_wake(void) {
    m_new();
    struct conn *c = m_flow(41130);
    g_m_wake_what = XW_READ;
    g_m_wake_rn = 1000;
    loop_turn(&g_L, 0);
    unsigned fl;
    int n = m_drain(&fl, NULL);
    check(c && c->our_seq == 1002 && n >= 1 && g_m_rn == 0, "mux XW_READ: the 1000 bytes reach the client in that turn");
    pm_send(41130, SRV_IP, 1001, 1002, TCP_ACK, NULL, 0);
    uint64_t idle = m_turn_ms(300);
    g_m_rn = 500;
    uint64_t busy = m_turn_ms(300);
    check(c && idle >= 200 && busy < 100 && c->our_seq == 1502,
          "  the next wait is 0 only while the stream has data");
}

static void m_window(uint16_t sport, uint16_t win) {
    unsigned char p[128];
    size_t l = tcp_build(p, sizeof(p), CLI_IP, SRV_IP, sport, 443, 1001, 2, TCP_ACK, NULL, 0, win, 0, -1);
    handle_packet(&g_tun, p, l);
    up_flush(&g_tun);
}

/* catches: ready flows that cannot take spending the late pass, so a later ready flow is never read */
static void t_mux_ready_tail_drained(void) {
    m_new();
    struct conn *a = m_flow(41135), *b = m_flow(41136), *c = m_flow(41137);
    m_window(41135, 0);
    m_window(41136, 0);
    pm_drain(NULL, NULL);
    g_m_wake_what = 0;
    g_mh->wake(g_mh->arg, (uint16_t)(a - g_conns), XW_READ, 0);
    g_mh->wake(g_mh->arg, (uint16_t)(b - g_conns), XW_READ, 0);
    loop_turn(&g_L, 0);
    check(a && b && c && a->rx_ready && b->rx_ready && !c->rx_ready && c->our_seq == 2,
          "mux: two flows ready with a closed client window, a third one idle");
    g_m_rn = 1000;
    for (int i = 0; i < 3; i++) loop_turn(&g_L, 0);
    check(c && c->our_seq == 1002 && g_m_rn == 0 && a->our_seq == 2 && b->our_seq == 2,
          "  the third flow's data is read in the next turns");
}

/* catches: a ready flow whose client window is closed cutting the wait to zero */
static void t_mux_blocked_ready_waits(void) {
    m_new();
    struct conn *a = m_flow(41140), *b = m_flow(41141);
    m_window(41140, 0);
    m_window(41141, 0);
    pm_drain(NULL, NULL);
    g_m_wake_what = 0;
    g_m_rn = 1000;
    g_mh->wake(g_mh->arg, (uint16_t)(a - g_conns), XW_READ, 0);
    g_mh->wake(g_mh->arg, (uint16_t)(b - g_conns), XW_READ, 0);
    loop_turn(&g_L, 0);
    uint64_t w = m_turn_ms(300);
    check(a && b && a->rx_ready && b->rx_ready && a->our_seq == 2 && b->our_seq == 2 && g_m_rn == 1000 && w >= 200,
          "mux: flows ready behind a closed client window do not make the loop poll");
}

static int g_trims, g_releases, g_trim_order_ok, g_rel_n;
static struct conn *g_trim_watch;
static unsigned char *g_rel_at[256];
static size_t g_rel_len[256];

static void count_trim(void) {
    g_trims++;
    if (g_trim_watch && (g_trim_watch->early || g_trim_watch->rtx.buf)) g_trim_order_ok = 0;
}

static void count_release(void *p, size_t n) {
    g_releases++;
    if (g_rel_n < 256) {
        g_rel_at[g_rel_n] = p;
        g_rel_len[g_rel_n++] = n;
    }
    if (g_trim_watch && (g_trim_watch->early || g_trim_watch->rtx.buf)) g_trim_order_ok = 0;
}

static int released_misses_live(void) {
    long pg = sysconf(_SC_PAGESIZE);
    for (int r = 0; r < g_rel_n; r++) {
        if (((uintptr_t)g_rel_at[r] | g_rel_len[r]) & (uintptr_t)(pg - 1)) return 0;
        for (int i = 0; i < MAX_CONNS; i++) {
            if (!g_conns[i].used) continue;
            unsigned char *a = g_sess + (size_t)i * g_sess_stride, *e = a + g_sess_stride;
            if (a < g_rel_at[r] + g_rel_len[r] && g_rel_at[r] < e) return 0;
        }
    }
    return 1;
}

static size_t released_bytes(void) {
    size_t n = 0;
    for (int r = 0; r < g_rel_n; r++) n += g_rel_len[r];
    return n;
}

static void trim_hooks(int on) {
    static void (*keep)(void);
    static void (*keep_rel)(void *, size_t);
    if (on) {
        keep = g_heap_trim;
        keep_rel = g_sess_release;
        g_heap_trim = count_trim;
        g_sess_release = count_release;
    } else {
        g_heap_trim = keep;
        g_sess_release = keep_rel;
    }
    g_trims = g_releases = g_rel_n = 0;
    g_trim_order_ok = 1;
    g_trim_watch = NULL;
    g_trim_at_ms = 0;
    g_trim_due = 0;
    g_peak = g_live_n;
}

static void t_release_after_a_burst_drains(void) {
    m_new();
    trim_hooks(1);
    uint64_t t = now_ns() / 1000000;
    struct conn *keep = m_flow(42000);
    struct conn *f[40];
    int opened = keep != NULL;
    for (int i = 0; i < 31; i++) opened += (f[i] = m_flow((uint16_t)(42001 + i))) != NULL;
    int peak32 = g_peak == 32;
    int r0 = trim_tick(t);
    int none_full = r0 == -1 && g_releases == 0 && g_trims == 0;
    if (opened != 32) {
        while (g_live_n) conn_drop(&g_conns[g_live[0]]);
        trim_hooks(0);
        check(0, "fixture: a lasting flow and a burst of 31");
        return;
    }
    for (int i = 0; i < 23; i++) conn_drop(f[i]);
    trim_tick(t);
    int none_at_9 = g_releases == 0 && g_trims == 0;
    f[23]->early = malloc(64);
    if (!f[23]->rtx.buf) rtx_init(&f[23]->rtx, 4096);
    g_trim_watch = f[23];
    int held = f[23]->early && f[23]->rtx.buf;
    conn_drop(f[23]);
    int none_in_close = g_releases == 0 && g_trims == 0;
    trim_tick(t);
    int rel8 = g_releases >= 1 && g_trims == 1 && g_peak == 8 && g_live_n == 8;
    int rel8n = g_releases;
    trim_tick(t + 20000);
    int once = g_releases == rel8n && g_trims == 1;
    int spared = released_misses_live() && released_bytes() > 0;
    int ordered = g_trim_order_ok;
    g_trim_watch = NULL;
    int rel1 = g_releases;
    for (int i = 0; i < 24; i++) f[i] = m_flow((uint16_t)(42100 + i));
    int peak2 = g_peak == 32;
    for (int i = 0; i < 24; i++)
        if (f[i]) conn_drop(f[i]);
    int wait = trim_tick(t + 1000);
    int held_off = g_releases == rel1 && g_trims == 1;
    for (int i = 0; i < 12; i++) f[i] = m_flow((uint16_t)(42200 + i));
    trim_tick(t + 10000);
    int late = g_releases > rel1 && g_trims == 2 && g_peak == 20;
    for (int i = 0; i < 12; i++)
        if (f[i]) conn_drop(f[i]);
    while (g_live_n) conn_drop(&g_conns[g_live[0]]);
    pm_drain(NULL, NULL);
    trim_hooks(0);
    check(opened == 32 && peak32 && held, "fixture: a lasting flow and a burst of 31, the peak 32");
    check(none_full && none_at_9, "release: nothing at 32 live or at 9, above a quarter of the peak");
    check(none_in_close, "  nothing inside the close that reaches a quarter");
    check(rel8, "  at 8 live of a peak of 32 the next tick releases and trims once, the peak drops to 8");
    check(once, "  a drained burst releases once: no second release at the same live count after the gap");
    check(spared, "  every released range is whole pages and touches no live slot's session");
    check(ordered, "  the release runs after the closed flow's early and rtx buffers are freed");
    check(peak2 && wait == 9000 && held_off, "  a second drain within 10 s waits for the gap");
    check(late, "  and is not dropped when flows come back meanwhile: released at the gap, peak reset to the live 20");
}

static int drain_releases(int peak, int left, uint16_t port) {
    m_new();
    trim_hooks(1);
    struct conn *f[40];
    int opened = 0;
    for (int i = 0; i < peak; i++) opened += (f[i] = m_flow((uint16_t)(port + i))) != NULL;
    for (int i = 0; i < peak - left; i++)
        if (f[i]) conn_drop(f[i]);
    trim_tick(now_ns() / 1000000);
    int r = opened == peak ? g_releases > 0 && g_trims == 1 : -1;
    while (g_live_n) conn_drop(&g_conns[g_live[0]]);
    pm_drain(NULL, NULL);
    trim_hooks(0);
    return r;
}

static void t_release_floor(void) {
    check(drain_releases(15, 1, 42300) == 0, "release: a peak of 15 drained to 1 releases nothing");
    check(drain_releases(3, 0, 42320) == 1, "release: a small burst drained to 0 releases");
    check(drain_releases(16, 4, 42340) == 1, "release: a peak of 16 drained to 4 releases");
    check(drain_releases(16, 5, 42360) == 0, "release: a peak of 16 drained to 5 releases nothing");
}

static void t_release_walks_every_free_run(void) {
    m_new();
    trim_hooks(1);
    long pg = sysconf(_SC_PAGESIZE);
    size_t stride = (size_t)pg * 3;
    unsigned char *area = mmap(NULL, (size_t)MAX_CONNS * stride, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (area == MAP_FAILED) {
        trim_hooks(0);
        check(0, "fixture: a session area of three pages a slot");
        return;
    }
    unsigned char *keep_sess = g_sess;
    size_t keep_stride = g_sess_stride;
    g_sess = area;
    g_sess_stride = stride;
    g_conns[1].used = 1;
    g_conns[5].used = 1;
    sess_release_free();
    g_conns[1].used = 0;
    g_conns[5].used = 0;
    g_sess = keep_sess;
    g_sess_stride = keep_stride;
    munmap(area, (size_t)MAX_CONNS * stride);
    int ok = g_rel_n == 3 &&
             g_rel_at[0] == area && g_rel_len[0] == stride &&
             g_rel_at[1] == area + 2 * stride && g_rel_len[1] == 3 * stride &&
             g_rel_at[2] == area + 6 * stride && g_rel_len[2] == (size_t)(MAX_CONNS - 6) * stride;
    trim_hooks(0);
    check(ok, "release: with live slots 1 and 5 every free run is released whole: 0, 2-4, 6 to the end");
}

static void t_released_free_pages_read_zero(void) {
    m_new();
    trim_hooks(1);
    g_sess_release = sess_release;
    long pg = sysconf(_SC_PAGESIZE);
    struct conn *keep = m_flow(42400);
    struct conn *f[40];
    int opened = keep != NULL;
    for (int i = 0; i < 31; i++) opened += (f[i] = m_flow((uint16_t)(42401 + i))) != NULL;
    for (int i = 0; i < 31; i++)
        if (f[i]) conn_drop(f[i]);
    unsigned char *live = keep ? SESS(keep) + g_sess_stride - 1 : NULL;
    unsigned char *freep = NULL;
    for (uintptr_t a = ((uintptr_t)g_sess + (uintptr_t)pg - 1) & ~((uintptr_t)pg - 1);
         !freep && a + (uintptr_t)pg <= (uintptr_t)g_sess + (size_t)MAX_CONNS * g_sess_stride; a += (uintptr_t)pg) {
        size_t lo = (a - (uintptr_t)g_sess) / g_sess_stride, hi = (a + (uintptr_t)pg - 1 - (uintptr_t)g_sess) / g_sess_stride;
        int all_free = 1;
        for (size_t i = lo; i <= hi; i++) all_free &= !g_conns[i].used;
        if (all_free) freep = (unsigned char *)a + 8;
    }
    if (live) *live = 0x5a;
    if (freep) *freep = 0xa5;
    trim_tick(now_ns() / 1000000);
    int live_kept = live && *live == 0x5a;
    int free_zero = freep && *freep == 0;
    if (keep) conn_drop(keep);
    pm_drain(NULL, NULL);
    g_sess_release = count_release;
    trim_hooks(0);
    check(opened == 32 && live && freep, "fixture: a lasting flow, 31 drained, a page wholly in free slots");
    check(live_kept && free_zero, "release: the live slot's session keeps its byte, a free slot's page reads zero");
}

static void t_session_cleared_when_taken(void) {
    m_new();
    int n0 = g_m_clear_n;
    struct conn *a = m_flow(41196);
    int n1 = g_m_clear_n;
    if (a) conn_drop(a);
    int n2 = g_m_clear_n;
    pm_drain(NULL, NULL);
    check(a && n1 == n0 + 1 && n2 == n1, "a slot's session is cleared when the slot is taken, not on close");
}

static int g_cap_log;
static void cap_syn(void *arg) {
    (void)arg;
    atomic_store(&g_full_said.next, 0u);
    pm_send(31024, SRV_IP, 1000, 0, TCP_SYN, NULL, 0);
    pm_drain(NULL, NULL);
}

static void t_table_holds_1024_flows(void) {
    m_new();
    int held = 0, found = 0;
    for (int i = 0; i < 1024; i++) held += m_flow((uint16_t)(30000 + i)) != NULL;
    for (int i = 0; i < 1024; i++) {
        struct flow_key k = pm_key((uint16_t)(30000 + i), SRV_IP);
        found += conn_find(&k) != NULL;
    }
    check(held == 1024 && found == 1024 && g_live_n == 1024 && g_free_n == 0,
          "table: 1024 flows at once, every one held and found");
    char err[4096];
    stderr_of(cap_syn, NULL, err, sizeof err);
    g_cap_log = strstr(err, "all 1024 connection slots hold active connections") != NULL;
    struct flow_key k = pm_key(31024, SRV_IP);
    check(g_cap_log && !conn_find(&k) && g_live_n == 1024,
          "  the 1025th SYN is refused while every flow is fresh, and the refusal is logged");
    while (g_live_n) conn_drop(&g_conns[g_live[0]]);
    pm_drain(NULL, NULL);
}

static void t_conn_cap_from_the_fd_limit(void) {
    check(fd_need(1) == 2680 && fd_need(2) == 4856,
          "fd need: 248 fixed (144 inbound) + per thread 128 mux links and 2 per slot + 256 parked");
    check(conn_cap_for(2680, 1) == 1024 && conn_cap_for(2488, 1) == 1024 && conn_cap_for(2487, 1) == 1023,
          "  the cap stays 1024 down to 248 + 64 + 128 + 2048 fds");
    check(conn_cap_for(1024, 1) == 292 && conn_cap_for(1024, 2) == 114 && conn_cap_for(200, 1) == 1,
          "  below that it is what the limit leaves after 312 fds and 128 per thread, split by thread, at least 1");
    check(park_room_for(1024, 292, 1) == 64 && park_room_for(1024, 114, 2) == 64 && park_room_for(2680, 1024, 1) == 256 &&
              park_room_for(2424 + PARK_ROOM_MAX, 1024, 1) == PARK_ROOM_MAX && park_room_for(2000, 1024, 1) == 0,
          "  the parked room is what is left after the slots and the mux links");
    check(ib_reserve_for(1024) == 64 && ib_reserve_for(100) == 25 && ib_reserve_for(1) == 0,
          "  the inbound reserve is 64 slots, a quarter of a smaller cap");
}

struct cap_seen { int cap, park, logged, raised; };

static void cap_init_quiet(void *arg) {
    (void)arg;
    fd_limits_init();
}

static void t_conn_cap_when_the_raise_fails(void) {
    int pp[2];
    struct cap_seen seen = { -1, -1, -1, -1 };
    if (pipe(pp) != 0) {
        check(0, "fixture: pipe");
        return;
    }
    pid_t pid = fork();
    if (pid == 0) {
        close(pp[0]);
        alarm(20);
        struct rlimit lo = { 1000, 1024 };
        struct cap_seen r = { -1, -1, -1, -1 };
        if (setrlimit(RLIMIT_NOFILE, &lo) == 0) {
            g_loops = 1;
            char err[4096];
            stderr_of(cap_init_quiet, NULL, err, sizeof err);
            struct rlimit got;
            getrlimit(RLIMIT_NOFILE, &got);
            r.cap = g_conn_cap;
            r.park = park_cap();
            r.logged = strstr(err, "the open file limit is 1024") != NULL && strstr(err, "292 connection slots") != NULL;
            r.raised = got.rlim_cur > 1024;
        }
        if (write(pp[1], &r, sizeof r) != (ssize_t)sizeof r) _exit(1);
        _exit(0);
    }
    close(pp[1]);
    ssize_t n = pid > 0 ? read(pp[0], &seen, sizeof seen) : -1;
    close(pp[0]);
    if (pid > 0) waitpid(pid, NULL, 0);
    if (n == (ssize_t)sizeof seen && seen.raised == 1) {
        printf("fd limit refused: SKIPPED (the raise succeeded, privileged)\n");
        return;
    }
    check(n == (ssize_t)sizeof seen && seen.cap == 292 && seen.park == 64 && seen.logged == 1,
          "fd limit: a refused raise (soft 1000, hard 1024) lifts soft to 1024, caps the slots at 292, parks 64, says so");
}

static void t_conn_cap_raises_the_limit(void) {
    struct rlimit save, rl;
    getrlimit(RLIMIT_NOFILE, &save);
    rl = save;
    int room = save.rlim_max >= 2680;
    rl.rlim_cur = 1024;
    if (room) setrlimit(RLIMIT_NOFILE, &rl);
    unsigned loops = g_loops;
    g_loops = 1;
    fd_limits_init();
    struct rlimit got;
    getrlimit(RLIMIT_NOFILE, &got);
    int cap = g_conn_cap, park = park_cap();
    g_loops = loops;
    setrlimit(RLIMIT_NOFILE, &save);
    g_conn_cap = MAX_CONNS;
    g_park_room = PARK_ROOM_MAX;
    if (!room) {
        printf("fd limit raise: SKIPPED (hard limit below 2680)\n");
        return;
    }
    check(got.rlim_cur == 2680 && cap == 1024 && park == PARK_MAX, "fd limit: a soft limit of 1024 is raised to the 2680 a thread needs");
}

static void t_conn_cap_evicts_at_the_cap(void) {
    m_new();
    g_conn_cap = 4;
    int held = 0;
    for (int i = 0; i < 4; i++) held += m_flow((uint16_t)(32000 + i)) != NULL;
    char err[4096];
    stderr_of(cap_syn, NULL, err, sizeof err);
    struct flow_key k = pm_key(31024, SRV_IP);
    int refused = strstr(err, "all 4 connection slots hold active connections") != NULL && !conn_find(&k) && g_live_n == 4;
    for (int i = 0; i < g_live_n; i++) g_conns[g_live[i]].last = g_now_s - 200;
    struct conn *x = m_flow(32010);
    int evicted = x && g_live_n == 4;
    g_conn_cap = MAX_CONNS;
    while (g_live_n) conn_drop(&g_conns[g_live[0]]);
    pm_drain(NULL, NULL);
    check(held == 4 && refused, "cap 4: the fifth SYN is refused and logged while the four are fresh");
    check(evicted, "  with the four idle, the fifth evicts one and the table stays at 4");
}

/* catches: the late pass reading a direct flow whose client window is closed */
static void t_late_direct_closed_window(void) {
    fake_new();
    pm_drain(NULL, NULL);
    struct conn *a = pm_open(41150, SRV_IP), *b = pm_open(41151, SRV_IP);
    int sa = a ? pm_srv_of(a) : -1, sb = b ? pm_srv_of(b) : -1;
    static unsigned char big[200000];
    memset(big, 'd', sizeof big);
    check(sa >= 0 && sb >= 0 && send(sa, big, sizeof big, MSG_DONTWAIT) >= 100000,
          "fixture: two direct flows, at least 100000 B waiting for the first");
    settle();
    g_f_buffered = 1;
    loop_turn(&g_L, 0);
    pm_drain(NULL, NULL);
    uint32_t s1 = a ? a->our_seq : 0;
    int full = a && !conn_can_take(a) && a->rx_ready && !a->srv_closed;
    if (sb >= 0 && send(sb, big, 1000, 0) != 1000) check(0, "fixture: server send");
    settle();
    for (int i = 0; i < 3; i++) loop_turn(&g_L, 0);
    pm_drain(NULL, NULL);
    check(full && a->our_seq == s1 && !a->srv_closed && b->our_seq == 1002,
          "late pass: a direct flow with a closed client window reads nothing past it");
    g_f_buffered = 0;
    while (g_live_n) conn_drop(&g_conns[g_live[0]]);
    pm_drain(NULL, NULL);
}

static void m_ack(uint16_t sport, uint32_t ack, uint16_t win) {
    unsigned char p[128];
    size_t l = tcp_build(p, sizeof(p), CLI_IP, SRV_IP, sport, 443, 1001, ack, TCP_ACK, NULL, 0, win, 0, -1);
    handle_packet(&g_tun, p, l);
    up_flush(&g_tun);
}

/* catches: a flow reopened by the TUN batch spending the late pass, so a ready flow counted before the wait is never read */
static void t_mux_reopened_head_spares_tail(void) {
    m_new();
    struct conn *a = m_flow(41138), *c = m_flow(41139);
    m_window(41138, 0);
    m_window(41139, 0);
    pm_drain(NULL, NULL);
    g_m_wake_what = 0;
    g_mh->wake(g_mh->arg, (uint16_t)(a - g_conns), XW_READ, 0);
    g_m_rn = (size_t)1 << 30;
    for (int i = 0; i < 2; i++) loop_turn(&g_L, 0);
    int closed = a && c && a->our_seq == 2 && c->our_seq == 2;
    m_ack(41139, 2, 65535);
    for (int i = 0; i < 50 && a && c; i++) {
        unsigned char p[128];
        size_t l = tcp_build(p, sizeof p, CLI_IP, SRV_IP, 41138, 443, 1001, a->our_seq, TCP_ACK, NULL, 0, 65535, 0, -1);
        if (send(g_dev_peer, p, l, 0) != (ssize_t)l) check(0, "fixture: device write");
        loop_turn(&g_L, 0);
        pm_drain(NULL, NULL);
    }
    check(closed && a->our_seq - 2 > 65536 && c->our_seq - 2 >= 16384,
          "mux: a flow reopened in every TUN batch does not starve a ready flow behind it");
    g_m_rn = 0;
    if (a && c) {
        m_ack(41138, a->our_seq, 65535);
        m_ack(41139, c->our_seq, 65535);
    }
    for (int i = 0; i < 3; i++) loop_turn(&g_L, 0);
    pm_drain(NULL, NULL);
    check(m_turn_ms(300) >= 200, "  with nothing left to read the loop waits again");
}

/* catches: a grown room announced twice */
static void t_mux_room_wake(void) {
    m_new();
    g_m_room = 0;
    struct conn *c = m_flow(41140);
    loop_turn(&g_L, 0);
    pm_drain(NULL, NULL);
    int seen0 = c && c->room_seen == 0;
    g_m_wake_what = XW_ROOM;
    g_m_wake_room = 65536;
    loop_turn(&g_L, 0);
    unsigned fl;
    uint16_t win = 0;
    int n = m_drain(&fl, &win);
    loop_turn(&g_L, 0);
    unsigned fl2;
    int again = m_drain(&fl2, NULL);
    check(seen0 && n == 1 && fl == TCP_ACK && win > 0 && again == 0,
          "mux XW_ROOM: one window update to the client, no second one");
}

/* catches: a cut shared link reported as a clean end */
static void t_mux_cut_rst(void) {
    m_new();
    struct conn *c = m_flow(41150);
    g_m_read_rc = -1;
    g_m_cut = 1;
    g_m_wake_what = XW_READ;
    loop_turn(&g_L, 0);
    unsigned fl;
    m_drain(&fl, NULL);
    struct flow_key k = pm_key(41150, SRV_IP);
    check(c && (fl & TCP_RST) && !(fl & TCP_FIN) && !conn_find(&k) && g_m_lost == 1,
          "mux link cut: RST to the client, lost told once");
    g_m_read_rc = 0;
    c = m_flow(41151);
    g_m_read_rc = -1;
    g_m_cut = 0;
    g_m_wake_what = XW_READ;
    loop_turn(&g_L, 0);
    m_drain(&fl, NULL);
    check(c && (fl & TCP_FIN) && !(fl & TCP_RST) && g_m_lost == 1, "  a stream that ended, not cut: FIN, no lost");
    /* catches: a stream the server refused (GOAWAY) reported to the pool as a dead node */
    g_m_read_rc = 0;
    c = m_flow(41152);
    g_m_read_rc = -1;
    g_m_cut = 2;
    g_m_wake_what = XW_READ;
    loop_turn(&g_L, 0);
    m_drain(&fl, NULL);
    k = pm_key(41152, SRV_IP);
    check(c && (fl & TCP_RST) && !(fl & TCP_FIN) && !conn_find(&k) && g_m_lost == 1,
          "  a refused stream: RST to the client, no lost");
    g_m_read_rc = 0;
    c = m_flow(41153);
    g_m_read_rc = READ_CLOSED;
    g_m_cut = 1;
    g_m_wake_what = XW_READ;
    loop_turn(&g_L, 0);
    m_drain(&fl, NULL);
    k = pm_key(41153, SRV_IP);
    check(c && (fl & TCP_RST) && !(fl & TCP_FIN) && !conn_find(&k) && g_m_lost == 2,
          "  a shared link closed under the stream: RST to the client, lost told");
}

static void t_a_cut_mux_link_says_nothing_of_udp(void) {
    char err[4096];
    for (int cut = 0; cut < 2; cut++) {
        m_new();
        u4_send(41155, US_A, 5000, "x");
        int open = us_links(41155) == 1;
        g_m_read_rc = READ_CLOSED;
        g_m_cut = cut;
        g_m_wake_what = XW_READ;
        memset(&g_silent_said, 0, sizeof g_silent_said);
        stderr_of(m_turn, NULL, err, sizeof err);
        check(open && us_links(41155) == 0 && (strstr(err, US_NO_ANSWER) == NULL) == cut,
              cut ? "  the whole shared link lost: it says nothing" : "a UDP stream of a shared link ended without an answer: said");
    }
    memset(&g_silent_said, 0, sizeof g_silent_said);
}

/* catches: poll(-1, 5 ms) per refused send */
static void t_mux_send_does_not_poll(void) {
    m_new();
    struct conn *c = m_flow(41160);
    g_m_send_rc = SEND_AGAIN;
    unsigned char d[100];
    memset(d, 'd', sizeof d);
    uint64_t best = UINT64_MAX;
    int sr = SEND_OK;
    for (int i = 0; c && i < 3; i++) {
        uint64_t t0 = now_ns();
        sr = send_or_wait(c, &g_tun, d, sizeof d);
        uint64_t dt = now_ns() - t0;
        if (dt < best) best = dt;
    }
    check(c && sr == SEND_AGAIN && best < 1000000, "mux SEND_AGAIN: send_or_wait returns in under 1 ms");
}

/* catches: an entry point left on the per-flow path */
static void t_mux_five_sites(void) {
    m_pool();
    g_pl.slot[0].gen = 7;
    pm_send(41170, SRV_IP, 1000, 0, TCP_SYN, NULL, 0);
    struct flow_key tk = pm_key(41170, SRV_IP);
    struct conn *t = conn_find(&tk);
    check(t && t->mux && !t->pending && g_m_attach_n == 1 && g_m_ref.node == &g_fn[0] && g_m_ref.slot == 0 &&
              g_m_ref.gen == 7,
          "mux sites: a TUN SYN attaches, the pool passes its node, slot and generation");

    struct flow_key uk = pm_key(41171, SRV_IP);
    uk.proto = 17;
    udp_packet(&g_tun, NULL, &uk, (const unsigned char *)"abcd", 4, 0);
    struct conn *u = conn_find(&uk);
    check(u && u->mux && !u->pending && g_m_attach_n == 2 && g_m_sent_n == 6 && !memcmp(g_m_sent + 2, "abcd", 4),
          "  a TUN datagram attaches and goes out");

    int kfd = k_dial(ip4(93, 184, 216, 50), 80, 1);
    struct conn *kc = NULL;
    for (int i = 0; i < 200 && !(kc = k_conn_of(kfd)); i++) spin(1);
    check(kc && kc->mux && !kc->pending && g_m_attach_n == 3, "  a redirected socket attaches");

    uint16_t p = free_port(LO);
    char cmd[512];
    ib_line(cmd, sizeof cmd, LO, p, "- -", IB_L1);
    ib_cmd_spin(cmd);
    int ifd = ib_socks(p, ip4(10, 9, 8, 7));
    int replied = ib_reply_is(ifd, 0);
    struct conn *ic = k_conn_of(ifd);
    check(replied && ic && ic->mux && !ic->pending && g_m_attach_n == 4 && g_m_ref.node == &g_fn[1] &&
              g_m_ref.slot == -1,
          "  an inbound CONNECT attaches pinned to its node and gets 05 00 at once");

    uint16_t relay;
    int tcp = ib_assoc_open(p, &relay);
    int uc = ib_ucli(LO);
    ib_to(uc, relay, ip4(10, 9, 8, 8), 443, "ping");
    struct conn *iu = NULL;
    for (int i = 0; i < 200 && !(iu = ib_ucon(ip4(10, 9, 8, 8), 443)); i++) spin(1);
    check(iu && iu->mux && !iu->pending && g_m_attach_n == 5, "  an inbound datagram attaches");
    check(g_m_connect_n == 0 && m_queued() == 0, "  and none of the five went to a connector");
    if (kfd >= 0) close(kfd);
    if (ifd >= 0) close(ifd);
    if (tcp >= 0) close(tcp);
    if (uc >= 0) close(uc);
    spin(2);
    ib_cmd_spin("\n");
    g_pl.slot[0].gen = 0;
}

static void t_pool_cut_mux_link(void) {
    m_pool();
    struct conn *t = m_flow(41190);
    struct xc_ref tref = g_m_ref;
    struct flow_key tk = pm_key(41190, SRV_IP);
    struct flow_key uk = pm_key(41191, SRV_IP);
    uk.proto = 17;
    udp_packet(&g_tun, NULL, &uk, (const unsigned char *)"abcd", 4, 0);
    struct conn *u = conn_find(&uk);
    struct xc_ref uref = g_m_ref;
    int kfd = k_dial(ip4(93, 184, 216, 51), 80, 1);
    struct conn *kc = NULL;
    for (int i = 0; i < 200 && !(kc = k_conn_of(kfd)); i++) spin(1);
    check(t && u && u->mux && !u->pending && kc && kc->mux && tref.node == &g_fn[0] && uref.node == &g_fn[0] &&
              uref.slot == 0,
          "cut mux fixture: a TCP flow, a UDP flow and a redirected socket on node 0's link");
    if (!t || !u || !kc) {
        if (kfd >= 0) close(kfd);
        k_reset();
        return;
    }
    cut_slot0(1);
    pm_sweep();
    unsigned fl;
    pm_drain(&fl, NULL);
    check(!conn_find(&tk) && (fl & TCP_RST), "cut mux: the TCP flow on the old link gets RST");
    check(!k_conn_of(kfd), "cut mux: the redirected TCP socket on the old link is reset");
    struct conn *c = conn_find(&uk);
    check(c && c->mux && ((const struct pl_sess *)SESS(c))->node == &g_fn[0],
          "cut mux: the plain UDP flow stays on the old link");
    check(pool_ref_stale(&uref) == 1, "cut mux: the old link is stale, no new flow joins it");
    if (kfd >= 0) close(kfd);
    k_reset();
}

static void ib_raw(int u, uint16_t relay, uint32_t dst, uint16_t dport, const unsigned char *d, size_t n) {
    unsigned char b[512] = { 0, 0, 0, 1 };
    memcpy(b + 4, &dst, 4);
    b[8] = (unsigned char)(dport >> 8);
    b[9] = (unsigned char)dport;
    memcpy(b + 10, d, n);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(relay) };
    a.sin_addr.s_addr = LO;
    if (u >= 0) sendto(u, b, 10 + n, 0, (struct sockaddr *)&a, sizeof a);
}

static void t_ib_udp_quic_flag(void) {
    m_pool();
    uint16_t p = free_port(LO);
    char cmd[512];
    ib_line(cmd, sizeof cmd, LO, p, "- -", IB_L1);
    ib_cmd_spin(cmd);
    uint16_t relay, relay2;
    int tcp = ib_assoc_open(p, &relay), tcp2 = ib_assoc_open(p, &relay2);
    int uc = ib_ucli(LO), uc2 = ib_ucli(LO);
    unsigned char b[64];
    size_t n = q_long(b, 0xc3, 0xff00001du, 20);
    ib_raw(uc, relay, ip4(10, 9, 8, 20), 443, b, n);
    ib_raw(uc2, relay2, ip4(10, 9, 8, 21), 443, (const unsigned char *)"ping", 4);
    struct conn *q = NULL, *u = NULL;
    for (int i = 0; i < 200 && !(q && u); i++) {
        spin(1);
        q = ib_ucon(ip4(10, 9, 8, 20), 443);
        u = ib_ucon(ip4(10, 9, 8, 21), 443);
    }
    check(q && ((const struct pl_sess *)SESS(q))->quic == 1 && ((const struct pl_sess *)SESS(q))->udp == 1,
          "inbound: a flow opened by a draft-29 Initial is marked QUIC");
    check(u && ((const struct pl_sess *)SESS(u))->quic == 0, "inbound: a flow opened by a plain datagram is not");
    if (tcp >= 0) close(tcp);
    if (uc >= 0) close(uc);
    if (tcp2 >= 0) close(tcp2);
    if (uc2 >= 0) close(uc2);
    spin(2);
    ib_cmd_spin("\n");
    k_reset();
}

static void *m_release_later(void *arg) {
    (void)arg;
    struct timespec ts = { 0, 80 * 1000 * 1000 };
    for (int i = 0; i < 20000 && !__atomic_load_n(&g_m_dropped_n, __ATOMIC_ACQUIRE); i++) usleep(1000);
    nanosleep(&ts, NULL);
    __atomic_store_n(&g_m_release, 1, __ATOMIC_RELEASE);
    return NULL;
}

static int g_m_rel_rc;
static int g_m_rel_done;
static void m_release(void *arg) {
    (void)arg;
    pthread_t t;
    if (pthread_create(&t, NULL, m_release_later, NULL) != 0) return;
    g_m_rel_rc = connq_release(g_conns);
    g_m_rel_done = 1;
    for (int i = 0; i < CONNECTORS; i++) g_m_rel_done &= __atomic_load_n(&g_m_link[i].done, __ATOMIC_ACQUIRE) == 1;
    pthread_join(t, NULL);
}

/* catches: a link freed under a working connector, or waiters of a dropped job left pending */
static void t_mux_release_waits(void) {
    m_new();
    g_m_attach_rc = XA_WAIT;
    pm_send(41180, SRV_IP, 1000, 0, TCP_SYN, NULL, 0);
    pm_drain(NULL, NULL);
    struct flow_key k = pm_key(41180, SRV_IP);
    struct conn *c = conn_find(&k);
    uint16_t owner = c ? (uint16_t)(c - g_conns) : UINT16_MAX;
    int pushed = 1;
    for (int i = 0; i < CONNECTORS; i++) {
        g_m_link_owner[i] = UINT16_MAX;
        g_m_link_n = i + 1;
        pushed &= g_mh->submit(&g_m_link[i], &g_m_link[i].done) == 0;
    }
    for (int i = 0; i < 2000 && __atomic_load_n(&g_m_dial_in, __ATOMIC_SEQ_CST) < CONNECTORS; i++) usleep(1000);
    g_m_link_owner[CONNECTORS] = owner;
    g_m_link_n = CONNECTORS + 1;
    pushed &= g_mh->submit(&g_m_link[CONNECTORS], &g_m_link[CONNECTORS].done) == 0;
    int queued = m_queued();
    check(c && pushed && __atomic_load_n(&g_m_dial_in, __ATOMIC_SEQ_CST) == CONNECTORS && queued == 1,
          "mux release: every connector busy on a link, one link job queued");
    memset(&g_said_open, 0, sizeof g_said_open);
    char buf[4096];
    stderr_of(m_release, NULL, buf, sizeof buf);
    int all_done = 1;
    for (int i = 0; i < CONNECTORS; i++) all_done &= __atomic_load_n(&g_m_link[i].done, __ATOMIC_ACQUIRE) == 1;
    check(g_m_rel_rc == 0 && g_m_rel_done && all_done && g_m_dial_n == CONNECTORS,
          "  connq_release returns only after the taken link jobs are done");
    if (!(g_m_rel_rc == 0 && g_m_rel_done && all_done && g_m_dial_n == CONNECTORS))
        printf("     rc %d, done at return %d, done now %d, dials %d, stderr: %s\n", g_m_rel_rc, g_m_rel_done, all_done,
               g_m_dial_n, buf);
    unsigned fl;
    m_drain(&fl, NULL);
    check(g_m_dropped_n == 1 && g_m_link[CONNECTORS].done == 0 && m_queued() == 0 && (fl & TCP_RST) && !conn_find(&k),
          "  the queued job is dropped and its waiting flow gets RST");
}

static void t_a_dial_with_no_spare_news_leaves_the_pause(void) {
    m_new();
    __atomic_store_n(&g_m_release, 1, __ATOMIC_SEQ_CST);
    g_spare_fail_n = 3;
    g_spare_fail_ns = spare_now();
    int rcs[2] = { DIAL_NOSPARE, 0 };
    unsigned left[2];
    for (int i = 0; i < 2; i++) {
        g_m_dial_rc = rcs[i];
        g_m_link_owner[i] = UINT16_MAX;
        g_m_link_n = i + 1;
        __atomic_store_n(&g_m_link[i].done, 0, __ATOMIC_SEQ_CST);
        if (g_mh->submit(&g_m_link[i], &g_m_link[i].done) != 0) break;
        for (int w = 0; w < 2000 && !__atomic_load_n(&g_m_link[i].done, __ATOMIC_ACQUIRE); w++) usleep(1000);
        usleep(2000);
        pthread_mutex_lock(&g_spare_mu);
        left[i] = g_spare_fail_n;
        pthread_mutex_unlock(&g_spare_mu);
    }
    check(left[0] == 3 && left[1] == 0,
          "spares: a link dial that answers DIAL_NOSPARE leaves the pause; a good one clears it");
    g_spare_fail_n = 0;
    g_spare_fail_ns = 0;
    m_zero();
}

/* catches: a dial to a slot gone down, or a stale ref read as live */
static void t_pool_ref_dead_slot(void) {
    k_reset();
    all_alive();
    g_pproto = &m_proto;
    pool_new(1, POOL_BY_CONNECTION, 3);
    g_pproto = &f_proto;
    m_zero();
    __atomic_store_n(&g_m_release, 1, __ATOMIC_SEQ_CST);
    static struct xconn x;
    x.ref = (struct xc_ref){ &g_fn[0], 0, g_pl.slot[0].gen };
    int live = g_pl_ops.mux->dial(&g_pl, &x, 1);
    int fresh = pool_ref_stale(&x.ref);
    g_pl.slot[0].up = 0;
    int dead = g_pl_ops.mux->dial(&g_pl, &x, 1);
    g_pl.slot[0].up = 1;
    g_pl.slot[0].gen++;
    int stale = pool_ref_stale(&x.ref);
    g_pl.slot[0].drained[0] = (pl_gen_tag(x.ref.gen) << 2) | PL_CUT_NONE;
    int drained = pool_ref_stale(&x.ref);
    g_pl.slot[0].drained[0] = 0;
    g_pl.slot[0].gen--;
    g_pl.slot[0].streak = 0;
    g_m_dial_rc = TR_ECONNREFUSED;
    int failed = g_pl_ops.mux->dial(&g_pl, &x, 1);
    int streak = g_pl.slot[0].streak;
    g_m_dial_rc = 0;
    check(live == 0 && dead == TR_ENONODE && g_m_dial_n == 2, "pool mux dial: a dead slot is refused without dialling");
    check(fresh == 0 && stale == 1, "  pool_ref_stale: the slot's generation moved on");
    check(drained == 0, "  pool_ref_stale: a drained generation is not stale");
    check(failed == TR_ECONNREFUSED && streak == 1, "  a failed shared dial counts in the slot's streak");
}

static int sh_shares(const void *ctx) { return ctx == &g_fn[0]; }
static const struct dialer_mux sh_mux = {
    .host = m_host, .attach = m_attach, .dial = m_dial, .event = m_event, .pass = m_pass, .cut = m_cut,
    .busy = m_busy, .dropped = m_dropped, .shares = sh_shares,
};
static const struct dialer_ops sh_ops = {
    .name = "shares", .caps = DC_PRECONNECT, .sess_size = sizeof(struct fsess),
    .peer = f_peer, .describe = f_describe, .strerror = f_strerror, .connect = f_connect,
    .take = f_take, .close = f_close, .clear = f_clear, .fd = f_fd, .has_data = f_has_data,
    .flow_open = f_flow_open, .send = f_send, .dgram_frame = f_dgram_frame, .read = f_read,
    .deliver = f_deliver, .lost = f_lost, .set_host = f_set_host, .mux = &sh_mux,
};
static const struct pool_proto sh_proto = { .ops = &sh_ops, .probe = f_probe, .name = f_name };

static void sh_settle(void) {
    for (int i = 0; i < 400; i++) {
        pthread_mutex_lock(&g_cq.mu);
        int n = (int)g_cq.n;
        pthread_mutex_unlock(&g_cq.mu);
        int filling = 0;
        pthread_mutex_lock(&g_spare_mu);
        for (int k = 0; k < SPARE_MAX; k++) filling += g_spares[k].state == SPARE_FILLING;
        pthread_mutex_unlock(&g_spare_mu);
        if (!n && !filling) return;
        usleep(5000);
    }
}

static void sh_round(int *ready, int *on_shared) {
    for (int i = 0; i < SPARE_MAX; i++) g_spares[i].state = SPARE_EMPTY;
    g_spare_fail_ns = 0;
    g_spare_fail_n = 0;
    g_spare_syn_ns = 0;
    g_spare_clock_ns = 7000000000000ull;
    spare_refill();
    g_spare_clock_ns += 100000000ull;
    spare_refill();
    sh_settle();
    *ready = *on_shared = 0;
    for (int i = 0; i < SPARE_MAX; i++) {
        if (g_spares[i].state != SPARE_READY) continue;
        (*ready)++;
        if (((const struct pl_sess *)g_spares[i].sess)->node == &g_fn[0]) (*on_shared)++;
        g_dl->ops->close(g_spares[i].sess);
        g_spares[i].state = SPARE_EMPTY;
    }
}

static void sh_spares(int want) {
    free(g_spares[0].sess);
    for (int i = 0; i < SPARE_MAX; i++) g_spares[i].sess = NULL;
    g_spare_want = want;
    if (want) stack_setup(g_dl);
}

/* catches: spares dialled for flows that never take them */
static void t_spares_skip_shared_nodes(void) {
    k_reset();
    all_alive();
    srv_reset();
    g_pproto = &sh_proto;
    pool_new(1, POOL_BY_CONNECTION, 1);
    g_pproto = &f_proto;
    sh_spares(4);
    int ready, shared;
    sh_round(&ready, &shared);
    check(ready == 0 && g_spare_fail_n == 0, "spares: a node whose flows share gets no spare, and that is no failure");
    g_pproto = &sh_proto;
    pool_new(2, POOL_BY_CONNECTION, 2);
    g_pproto = &f_proto;
    pl_check(1);
    sh_spares(4);
    sh_round(&ready, &shared);
    check(ready == 4 && shared == 0 && g_spare_fail_n == 0, "  with a tcp node beside it the spares go to the tcp node only");
    g_spare_clock_ns = 0;
    sh_spares(0);
    srv_reset();
}

static void mux_part(void) {
    t_mux_ready_no_connector();
    t_mux_wait_then_done();
    t_mux_done_between_turns();
    t_mux_wait_fail();
    t_mux_attach_fails();
    t_mux_link_events();
    t_mux_phase_order();
    t_mux_deadline_wakes_loop();
    t_mux_read_wake();
    t_mux_ready_tail_drained();
    t_mux_blocked_ready_waits();
    t_table_holds_1024_flows();
    t_release_after_a_burst_drains();
    t_release_floor();
    t_release_walks_every_free_run();
    t_released_free_pages_read_zero();
    t_session_cleared_when_taken();
    t_conn_cap_from_the_fd_limit();
    t_conn_cap_raises_the_limit();
    t_conn_cap_when_the_raise_fails();
    t_conn_cap_evicts_at_the_cap();
    t_mux_reopened_head_spares_tail();
    t_late_direct_closed_window();
    t_mux_room_wake();
    t_mux_cut_rst();
    t_a_cut_mux_link_says_nothing_of_udp();
    t_mux_send_does_not_poll();
    t_mux_five_sites();
    t_pool_cut_mux_link();
    t_ib_udp_quic_flag();
    t_mux_release_waits();
    t_mux_release_waits_efd();
    t_pool_ref_dead_slot();
    t_a_dial_with_no_spare_news_leaves_the_pause();
    t_spares_skip_shared_nodes();
}

static const unsigned char g_k6_real[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x40 };

static int k6_pool(int v6_node) {
    k_reset();
    srv_reset();
    all_alive();
    memset(g_v6ok, 0, sizeof g_v6ok);
    if (v6_node >= 0) g_v6ok[v6_node] = 1;
    pool_new6(2, POOL_BY_CONNECTION, 2, 1);
    conn_table_init();
    pl_check(0);
    pl_check(1);
    int six = -1, n6 = 0;
    for (int i = 0; i < g_pl.n; i++)
        if (g_pl.slot[i].node >= 0 && g_pl.slot[i].up && g_pl.slot[i].v6) {
            six = i;
            n6++;
        }
    return n6 == 1 ? six : n6 == 0 ? -1 : -2;
}

static int k6_on(const struct conn *c, int slot) {
    return c && c->key.v6 == 1 && !memcmp(c->key.dst.b, g_k6_real, 16) && c->key.dport == 443 &&
           ((const struct pl_sess *)SESS(c))->slot == slot;
}

/* Catches: a v6 real dialled with a v4 key, on a node without IPv6, or not at all after a miss */
static void t_ktcp_v6_real_dials_a_v6_node(void) {
    int six = k6_pool(1);
    check(six >= 0 && g_pl.slot[1 - six].up && !g_pl.slot[1 - six].v6, "fixture: two live slots, one carries IPv6");
    k_cmd("198.18.0.40 2001:db8::40\n\n", 0);
    int all = 1;
    for (int i = 0; i < 8; i++) {
        int fd = k_dial(FAKE(40), 443, 1);
        struct conn *c = k_ready(fd, 200);
        if (!k6_on(c, six) || !od_is(&c->odst, FAKE(40))) all = 0;
        if (fd >= 0) close(fd);
        k_reset();
    }
    check(all, "a fake mapped to a v6 real dials it with a v6 key, always on the v6 node");
    int fd = k_dial(FAKE(41), 443, 1);
    for (int i = 0; i < 10 && !g_park_n; i++) spin(1);
    int parked = g_park_n == 1;
    k_cmd("198.18.0.41 2001:db8::40\n\n", 0);
    struct conn *c = k_ready(fd, 200);
    check(parked && !g_park_n && k6_on(c, six) && od_is(&c->odst, FAKE(41)),
          "a miss answered with a v6 real opens the parked socket with the v6 key");
    if (fd >= 0) close(fd);
    k_vless();
    k_cmd("198.18.0.42 2001:db8::40\n\n", 0);
    fd = k_dial(FAKE(42), 8443, 1);
    c = k_ready(fd, 200);
    static unsigned char w[4096];
    uint64_t t0 = now_ns();
    while (c && (now_ns() - t0) / 1000000 < SERVER_FIRST_MS + 50) spin(1);
    size_t n = c ? wire_of(c, w, sizeof w) : 0;
    check(n == 38 && w[0] == 0 && w[17] == 0 && w[18] == 1 && w[19] == 0x20 && w[20] == 0xfb && w[21] == 3 &&
              !memcmp(w + 22, g_k6_real, 16),
          "the request names the v6 real: address type 3 and its 16 bytes");
    if (fd >= 0) close(fd);
    k_reset();
}

/* Catches: a v6 real dialled at a v4-only node, or the socket left open when no node carries IPv6 */
static void t_ktcp_v6_real_without_v6_node_is_refused(void) {
    int six = k6_pool(-1);
    check(six == -1 && g_pl.slot[0].up && g_pl.slot[1].up, "fixture: two live slots, none carries IPv6");
    k_cmd("198.18.0.43 2001:db8::40\n\n", 0);
    int dials = srv_count();
    unsigned miss0 = g_miss.miss;
    int fd = k_dial(FAKE(43), 443, 1);
    int st = k_wait(fd, 10);
    check(st == 'R' && !k_conn_of(fd) && srv_count() == dials && g_park_n == 0 && g_miss.miss == miss0,
          "no v6 node: the socket is reset and nothing is dialled");
    if (fd >= 0) close(fd);
    k_reset();
}

/* Catches: a v4 real given a v6 key or stray address bytes, or kept off the v4-only node */
static void t_ktcp_v4_real_unchanged(void) {
    int six = k6_pool(1);
    k_cmd("198.18.0.44 10.4.4.4\n\n", 0);
    int all = 1, on[2] = { 0, 0 };
    static const unsigned char zero[12];
    for (int i = 0; i < 24; i++) {
        int fd = k_dial(FAKE(44), 443, 1);
        struct conn *c = k_ready(fd, 200);
        if (!c || c->key.v6 || c->key.dst.v4 != ip4(10, 4, 4, 4) || memcmp(c->key.dst.b + 4, zero, 12)) all = 0;
        else on[((const struct pl_sess *)SESS(c))->slot & 1]++;
        if (fd >= 0) close(fd);
        k_reset();
    }
    check(six >= 0 && all && on[0] && on[1], "a v4 real dials with a v4 key, on either node");
    k_reset();
}

static int v6_port_hold(int port) {
    struct sockaddr_in6 a = { .sin6_family = AF_INET6, .sin6_port = htons((uint16_t)port) };
    int one = 1, fd = socket(AF_INET6, SOCK_STREAM, 0);
    if (fd >= 0 && setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof one) == 0 &&
        bind(fd, (struct sockaddr *)&a, sizeof a) == 0 && listen(fd, 1) == 0) return fd;
    if (fd >= 0) close(fd);
    return -1;
}

static int v6_listens(void) {
    static const struct cm_addr any = { { 0x26 } };
    int fd = k6_dial(&any, 443, 0);
    if (fd >= 0) close(fd);
    return fd >= 0;
}

static int lst_armed(int v6) {
    struct epoll_event e = { .events = EPOLLIN, .data = { .u32 = LST_TOKEN } };
    return g_lst[v6] >= 0 && epoll_ctl(g_L.ep, EPOLL_CTL_MOD, g_lst[v6], &e) == 0;
}

static void v6_wish_on(void *arg) {
    (void)arg;
    v6_wish(1);
}

static void t_k6_port_is_proved_at_the_start(void) {
    char err[4096], want[96];
    struct tun_cfg tc = { .tcp6 = 1 };
    int ok = lst_start(&tc) == 0, port = stack_tcp_port();
    g_kport = port;
    check(ok && port > 0 && stack_tcp_port6() == port && g_lst[0] >= 0 && g_lst[1] < 0 && !v6_listens(),
          "start: the IPv6 port is the IPv4 one, proved and closed again");
    check(!stack_tcp6_ok(), "  and the IPv6 listener is not open yet");
    lst_shut(0);
    tc.tcp_port = port;
    int hold = v6_port_hold(port);
    stderr_of(lst_begin, &tc, err, sizeof err);
    snprintf(want, sizeof want, "tunvless[warn] tunnel: cannot listen on IPv6 port %d: ", port);
    int four = k_dial(ip4(10, 0, 0, 1), 443, 0);
    check(hold >= 0 && strstr(err, want) && stack_tcp_port() == port && stack_tcp_port6() == 0 && four >= 0,
          "a taken IPv6 port: tcpPort6 0, one warn line, IPv4 listens");
    check(stack_tcp6_ok(), "  and there is nothing to retry");
    if (four >= 0) close(four);
    lst_shut(0);
    tc.tcp6 = 0;
    stderr_of(lst_begin, &tc, err, sizeof err);
    check(!err[0] && stack_tcp_port() == port && stack_tcp_port6() == 0, "no IPv6 pool: tcpPort6 0 without a word");
    lst_shut(0);
    if (hold >= 0) close(hold);
}

static void t_k6_listener_follows_the_wish(void) {
    k_vless();
    check(!v6_listens(), "the IPv6 port is closed until the pool carries IPv6");
    v6_wish(1);
    int fd = g_lst[1];
    check(fd >= 0 && v6_listens() && stack_tcp6_ok(), "wish on: the IPv6 port listens");
    char err[4096];
    stderr_of(v6_wish_on, NULL, err, sizeof err);
    check(g_lst[1] == fd && v6_listens() && !err[0], "  twice on: the same listener, without a word");
    v6_wish(0);
    int four = k_dial(ip4(10, 0, 0, 1), 443, 1);
    check(g_lst[1] < 0 && !v6_listens() && !stack_tcp6_ok() && k_ready(four, 200),
          "wish off: IPv6 is refused, IPv4 goes on");
    v6_wish(0);
    check(g_lst[1] < 0 && !v6_listens() && k_conn_of(four) && k_seen(four) == 'W', "  twice off: nothing more");
    if (four >= 0) close(four);
}

static void *v6_wish_later(void *arg) {
    usleep(50000);
    uint64_t t0 = now_ns();
    stack_tcp6(1);
    while (!stack_tcp6_ok() && now_ns() - t0 < 1000000000ull) usleep(1000);
    *(uint64_t *)arg = (now_ns() - t0) / 1000000;
    return NULL;
}

static void t_k6_wish_wakes_the_loop(void) {
    k_vless();
    spin(2);
    tcp_listener_ready(g_L.efd);
    uint64_t ms = 1000;
    pthread_t t;
    if (pthread_create(&t, NULL, v6_wish_later, &ms) != 0) {
        check(0, "fixture: a second thread");
        return;
    }
    for (int i = 0; i < 3 && g_lst[1] < 0; i++) loop_turn(&g_L, 1500);
    pthread_join(t, NULL);
    check(g_lst[1] >= 0 && ms < 500, "a wish of another thread opens the listener at once, by the sleeping loop");
    g_tcp_main_efd = -1;
    v6_wish(0);
}

static void t_k6_flow(void) {
    k_vless();
    v6_wish(1);
    k_cmd("2001:db8::50 2001:db8::40\n2001:db8::51 ::ffff:10.5.1.1\n\n", 0);
    struct cm_addr real6 = db8(0x50), real4 = db8(0x51), miss = db8(0x52);
    struct cm_addr site = { { 0x26, 0x06, 0x47, [15] = 0x11 } };
    int a = k6_dial(&real6, 8443, 1), b = k6_dial(&real4, 443, 1), d = k6_dial(&site, 443, 1);
    struct conn *ca = k_ready(a, 200), *cb = k_ready(b, 200), *cd = k_ready(d, 200);
    check(ca && ca->key.v6 && !memcmp(ca->key.dst.b, g_k6_real, 16) && !memcmp(&ca->odst, &real6, 16) &&
              !memcmp(ca->key.src.b, &in6addr_loopback, 16) && ca->key.dport == 8443,
          "an IPv6 client of a fake dials its IPv6 real, the key carries the client's whole address");
    if (a >= 0 && send(a, "hello", 5, 0) != 5) check(0, "fixture: client send failed");
    static unsigned char w[4096];
    size_t n = 0;
    for (int i = 0; ca && i < 100 && n < 43; i++) {
        spin(1);
        n = wire_of(ca, w, sizeof w);
    }
    check(n == 43 && w[19] == 0x20 && w[20] == 0xfb && w[21] == 3 && !memcmp(w + 22, g_k6_real, 16) &&
              !memcmp(w + 38, "hello", 5),
          "  its bytes follow a request for the real address");
    check(cb && !cb->key.v6 && cb->key.dst.v4 == ip4(10, 5, 1, 1) && !memcmp(cb->key.src.b, &in6addr_loopback, 16),
          "an IPv6 client of a fake with an IPv4 real dials IPv4");
    check(cd && cd->key.v6 && !memcmp(cd->key.dst.b, site.b, 16), "an IPv6 address outside the pool is dialled as is");
    char out[4096];
    out_start();
    int m = k6_dial(&miss, 443, 1);
    for (int i = 0; i < 10 && !g_park_n; i++) spin(1);
    int parked = g_park_n;
    k_cmd("2001:db8::52 2001:db8::40\n\n", 0);
    struct conn *cm = k_ready(m, 200);
    out_end(out, sizeof out);
    check(parked == 1 && strstr(out, "{\"type\":\"miss\",\"fake\":\"2001:db8::52\"}") && cm && cm->key.v6 &&
              !memcmp(cm->key.dst.b, g_k6_real, 16) && !memcmp(cm->key.src.b, &in6addr_loopback, 16),
          "an IPv6 client of an unknown fake waits for the answer and opens with it");
    close(a); close(b); close(d); close(m);
    v6_wish(0);
}

static void t_k6_direct_and_itself(void) {
    k_vless();
    v6_wish(1);
    struct cm_addr lo;
    memcpy(&lo, &in6addr_loopback, sizeof lo);
    int direct = k6_dial(&lo, 0, 0), itself = k6_dial(&lo, (uint16_t)g_kport, 1);
    check(direct >= 0 && k_wait(direct, 50) == 'R' && itself >= 0 && k_wait(itself, 50) == 'R' && !g_live_n && !g_park_n,
          "an IPv6 client without a redirect, or sent to the listener itself, is reset");
    close(direct); close(itself);
    v6_wish(0);
}

static int k6_both_wait(int four, int six) { return k_conn_of(four) == NULL && k_conn_of(six) == NULL; }

static void t_k6_paused_with_the_other(void) {
    k_vless();
    g_tcp_close.pending = 1;
    g_L.close_waiting = g_L.lst_paused = 1;
    lst_disarm(&g_L);
    v6_wish(1);
    struct cm_addr to = { { 0x26, [15] = 0x21 } };
    int four = k_dial(ip4(10, 0, 0, 1), 443, 1), six = k6_dial(&to, 443, 1);
    spin(3);
    check(four >= 0 && six >= 0 && g_L.lst_paused && k6_both_wait(four, six) && g_lst[1] >= 0 && !lst_armed(0) &&
              !lst_armed(1),
          "a listener opened while a close pauses the other one accepts nothing and is not armed");
    g_tcp_close.pending = 0;
    check(k_ready(four, 200) && k_ready(six, 200) && !g_L.lst_paused, "  both accept once the close is done");
    close(four); close(six);
    v6_wish(0);
}

static void t_k6_off_for_fds_with_the_other(void) {
    k_vless();
    lst_disarm(&g_L);
    g_L.lst_off = 1;
    stack_tcp6(1);
    tcp6_pass(&g_L);
    check(g_lst[1] >= 0 && !lst_armed(1) && g_L.lst_off, "a listener opened while the other one is off for fds is not armed");
    struct cm_addr to = { { 0x26, [15] = 0x22 } };
    int four = k_sock(ip4(10, 0, 0, 1), 443, 1), six = k_sock_to(&to, 443, 1), top = open("/dev/null", O_RDONLY);
    spin(1);
    check(!g_L.lst_off, "  the next turn arms both");
    struct rlimit save, rl;
    getrlimit(RLIMIT_NOFILE, &save);
    rl = save;
    rl.rlim_cur = (rlim_t)top + 8;
    static int fill[256];
    int nf = 0, x;
    setrlimit(RLIMIT_NOFILE, &rl);
    while (nf < 256 && (x = open("/dev/null", O_RDONLY)) >= 0) fill[nf++] = x;
    k_connect(six);
    for (int i = 0; i < 3; i++) loop_turn(&g_L, 0);
    k_connect(four);
    uint64_t ms = longer_of_two_turns(1000);
    check(g_L.lst_off && !lst_armed(0) && !lst_armed(1) && ms >= 5 && k6_both_wait(four, six), "no fds for an IPv6 client takes both listeners off");
    setrlimit(RLIMIT_NOFILE, &save);
    while (nf) close(fill[--nf]);
    check(k_ready(four, 200) && k_ready(six, 200) && !g_L.lst_off, "  and both accept again with fds back");
    close(top); close(four); close(six);
    v6_wish(0);
}

static void t_k6_off_resets_v6_reals(void) {
    k_vless();
    v6_wish(1);
    k_cmd("2001:db8::60 2001:db8::40\n2001:db8::61 ::ffff:10.6.1.1\n198.18.0.62 2001:db8::40\n198.18.0.63 10.6.3.1\n\n", 0);
    struct cm_addr six_six = db8(0x60), six_four = db8(0x61);
    int a = k6_dial(&six_six, 443, 1), b = k6_dial(&six_four, 443, 1), c = k_dial(FAKE(62), 443, 1),
        d = k_dial(FAKE(63), 443, 1);
    check(k_ready(a, 200) && k_ready(b, 200) && k_ready(c, 200) && k_ready(d, 200) && g_live_n == 4, "fixture: four open");
    v6_wish(0);
    check(k_wait(a, 5) == 'R' && k_wait(c, 5) == 'R' && !k_conn_of(a) && !k_conn_of(c),
          "wish off: the flows with an IPv6 real are reset, whatever the family of the fake");
    check(k_seen(b) == 'W' && k_seen(d) == 'W' && k_conn_of(b) && k_conn_of(d) && g_live_n == 2,
          "  those with an IPv4 real stay");
    close(a); close(b); close(c); close(d);
}

static void t_k6_off_marks_a_pending(void) {
    k_vless();
    v6_wish(1);
    k_cmd("2001:db8::64 2001:db8::40\n\n", 0);
    struct cm_addr to = db8(0x64);
    int in0 = __atomic_load_n(&g_connect_in, __ATOMIC_ACQUIRE);
    __atomic_store_n(&g_connect_hold, 1, __ATOMIC_RELEASE);
    int fd = k6_dial(&to, 443, 1);
    for (int i = 0; i < 500 && __atomic_load_n(&g_connect_in, __ATOMIC_ACQUIRE) == in0; i++) spin(1);
    struct conn *c = k_conn_of(fd);
    int pend = c && c->pending;
    v6_wish(0);
    int marked = k_conn_of(fd) == c && c && c->pending && c->client_gone && k_seen(fd) == 'W';
    __atomic_store_n(&g_connect_hold, 0, __ATOMIC_RELEASE);
    check(pend && marked && k_wait(fd, 100) == 'R' && !k_conn_of(fd),
          "wish off during a connector job: the flow is reset when the connector reports");
    close(fd);
}

static void t_k6_parked_outlives_the_listener(void) {
    k_vless();
    v6_wish(1);
    struct cm_addr to = db8(0x65);
    int fd = k6_dial(&to, 443, 1);
    for (int i = 0; i < 10 && !g_park_n; i++) spin(1);
    v6_wish(0);
    int parked = g_park_n == 1 && k_seen(fd) == 'W';
    k_cmd("2001:db8::65 ::ffff:10.6.5.1\n\n", 0);
    struct conn *c = k_ready(fd, 200);
    check(parked && c && !c->key.v6 && c->key.dst.v4 == ip4(10, 6, 5, 1),
          "a parked IPv6 client still opens when its answer is an IPv4 real");
    close(fd);
}

static void t_k6_close_prefix(void) {
    k_vless();
    v6_wish(1);
    struct cm_addr one = db8(1), two = db8(2);
    one.b[5] = 1;
    two.b[5] = 2;
    k_cmd("2001:db8:1::1 ::ffff:10.7.1.1\n2001:db8:2::2 ::ffff:10.7.2.1\n\n", 0);
    int a = k6_dial(&one, 443, 1), b = k6_dial(&two, 443, 1), d = k_dial(ip4(10, 0, 0, 30), 443, 1);
    struct conn *ca = k_ready(a, 200), *cb = k_ready(b, 200), *cd = k_ready(d, 200);
    char out[4096];
    out_start();
    k_cmd("2001:db8:1::/48\n\n", 1);
    spin(3);
    out_end(out, sizeof out);
    check(ca && cb && cd && strstr(out, "{\"type\":\"close\",\"count\":1}") && k_wait(a, 5) == 'R' && k_seen(b) == 'W' &&
              k_conn_of(b) == cb && k_seen(d) == 'W' && k_conn_of(d) == cd,
          "close 2001:db8:1::/48 ends the matching IPv6 client and no other");
    close(a); close(b); close(d);
    v6_wish(0);
}

static void t_k6_a_taken_port_is_retried(void) {
    k_vless();
    int hold = v6_port_hold(g_kport);
    char err[4096], want[96];
    snprintf(want, sizeof want, "tunvless[warn] tunnel: cannot listen on IPv6 port %d: ", g_kport);
    stderr_of(v6_wish_on, NULL, err, sizeof err);
    int four = k_dial(ip4(10, 0, 0, 1), 443, 1);
    check(hold >= 0 && g_lst[1] < 0 && count_of(err, "cannot listen") == 1 && strstr(err, want) && !stack_tcp6_ok() &&
              k_ready(four, 200),
          "the IPv6 port taken later: one warn line, not ok, IPv4 goes on");
    stderr_of(v6_wish_on, NULL, err, sizeof err);
    check(g_lst[1] < 0 && !err[0], "  a repeat that fails too says nothing");
    if (hold >= 0) close(hold);
    v6_wish(1);
    check(g_lst[1] >= 0 && v6_listens() && stack_tcp6_ok(), "  a repeat with the port free opens it");
    v6_wish(0);
    close(four);
}


static struct dial_play g_play;
static const void *g_play_none;
static void play_stub(const void *ctx, const void *sess, struct dial_play *out) {
    (void)ctx;
    if (sess != g_play_none) *out = g_play;
}

static void flows_ask(uint32_t req, char *out, size_t cap) {
    out_start();
    stack_flows(req);
    for (int i = 0; i < 100 && __atomic_load_n(&g_flow_busy, __ATOMIC_ACQUIRE); i++) loop_turn(&g_L, 10);
    out_end(out, cap);
}

static uint16_t sock_port(int fd) {
    struct sockaddr_in6 me;
    socklen_t ml = sizeof me;
    return fd >= 0 && getsockname(fd, (struct sockaddr *)&me, &ml) == 0 ? ntohs(me.sin6_port) : 0;
}

static struct conn *flow_fake(int udp, int v6, const char *src, uint16_t port, const char *dst, uint16_t dport) {
    struct conn *c = ib_fake(0);
    c->pending = 0;
    c->is_udp = (uint8_t)udp;
    c->key.v6 = (uint8_t)v6;
    c->key.sport = port;
    c->key.dport = dport;
    inet_pton(v6 ? AF_INET6 : AF_INET, src, c->key.src.b);
    inet_pton(v6 ? AF_INET6 : AF_INET, dst, c->key.dst.b);
    c->last = g_now_s;
    return c;
}

static void t_k_flows_name_what_each_flow_plays(void) {
    k_vless();
    static struct dialer_ops ops;
    static struct dialer d;
    ops = *g_dial.ops;
    ops.plays = play_stub;
    d = g_dial;
    d.ops = &ops;
    stack_setup(&d);
    v6_wish(1);
    k_cmd("2001:db8::61 ::ffff:10.6.1.1\n\n", 0);
    struct cm_addr fake6 = db8(0x61);
    int a = k_dial(ip4(10, 0, 0, 41), 443, 1), b = k_dial(ip4(10, 0, 0, 42), 443, 1), e = k6_dial(&fake6, 443, 1);
    struct conn *ca = k_ready(a, 200), *cb = k_ready(b, 200), *ce = k_ready(e, 200);
    struct conn *u4 = flow_fake(1, 0, "10.9.9.9", 5353, "198.18.0.9", 3478),
                *u6 = flow_fake(1, 1, "2001:db8::9", 4433, "2001:db8::77", 443);
    struct conn *ib = ib_fake(1), *pend = ib_fake(0);
    ib->pending = 0;
    pend->key.sport = 7;
    g_play = (struct dial_play){ .index = 3 };
    g_play_none = cb ? SESS(cb) : NULL;
    char out[4096], want[5][160];
    flows_ask(9, out, sizeof out);
    snprintf(want[0], sizeof want[0], "flow 9 tcp 127.0.0.1 %u 10.0.0.41 443 node 3\n", sock_port(a));
    snprintf(want[1], sizeof want[1], "flow 9 tcp ::1 %u 2001:db8::61 443 node 3\n", sock_port(e));
    snprintf(want[2], sizeof want[2], "flow 9 udp 10.9.9.9 5353 198.18.0.9 3478 node 3\n");
    snprintf(want[3], sizeof want[3], "flow 9 udp 2001:db8::9 4433 2001:db8::77 443 node 3\n");
    snprintf(want[4], sizeof want[4], "{\"type\":\"flowend\",\"req\":9,\"count\":4}\n");
    check(ca && cb && ce && strstr(out, want[0]) && strstr(out, want[1]) && strstr(out, want[2]) && strstr(out, want[3]) &&
              strstr(out, want[4]) && count_of(out, "flow 9 ") == 4,
          "flows: a line per flow that plays something, IPv6 clients and TUN UDP too; inbound, pending and silent ones left out");
    g_play = (struct dial_play){ .index = -1, .fallback = 1 };
    g_play_none = NULL;
    flows_ask(10, out, sizeof out);
    snprintf(want[0], sizeof want[0], "flow 10 udp 10.9.9.9 5353 198.18.0.9 3478 fallback\n");
    int fb = strstr(out, want[0]) != NULL;
    g_play = (struct dial_play){ .index = -1, .id = "golden:7" };
    flows_ask(11, out, sizeof out);
    snprintf(want[0], sizeof want[0], "flow 11 udp 10.9.9.9 5353 198.18.0.9 3478 strategy golden:7\n");
    check(fb && strstr(out, want[0]) && strstr(out, "{\"type\":\"flowend\",\"req\":11,\"count\":5}\n"),
          "  a fallback flow says via fallback, a desync one its strategy");
    u4->pending = u6->pending = ib->pending = pend->pending = 0;
    conn_drop(u4);
    conn_drop(u6);
    conn_drop(ib);
    conn_drop(pend);
    close(a); close(b); close(e);
    v6_wish(0);
    stack_setup(&g_dial);
}

static int flow_dummy(uint32_t done, size_t n) {
    pthread_mutex_lock(&g_flow_mu);
    int at = -1;
    for (int i = 0; i < FLOW_LOOPS && at < 0; i++)
        if (!g_flow[i].L) at = i;
    if (at >= 0) {
        g_flow[at] = (struct flow_slot){ .L = &g_L, .efd = -1, .done = done, .n = n };
        g_flow[at].rows = n ? calloc(n, sizeof(struct flow_row)) : NULL;
        for (size_t i = 0; i < n && g_flow[at].rows; i++) {
            g_flow[at].rows[i].port = (uint16_t)(i + 1);
            g_flow[at].rows[i].play.index = 1;
        }
    }
    pthread_mutex_unlock(&g_flow_mu);
    return at;
}

static void flow_dummy_end(int at) {
    pthread_mutex_lock(&g_flow_mu);
    free(g_flow[at].rows);
    g_flow[at] = (struct flow_slot){ 0 };
    pthread_mutex_unlock(&g_flow_mu);
}

static void t_k_flows_bounded(void) {
    k_vless();
    static char out[FLOW_ROWS * 96 + 4096];
    int at = flow_dummy(0, 0);
    uint64_t t0 = now_ns();
    flows_ask(21, out, sizeof out);
    uint64_t ms = (now_ns() - t0) / 1000000;
    check(at >= 0 && strstr(out, "{\"type\":\"flowend\",\"req\":21,\"count\":0}\n") && ms >= 180 && ms < 1000,
          "flows: a loop that does not answer is waited for 200 ms, then the answer goes without it");
    if (at >= 0) flow_dummy_end(at);
    struct loop late = { 0 };
    __atomic_store_n(&g_flow_req, 30, __ATOMIC_RELEASE);
    flow_join(&late);
    int joined = late.flow_slot >= 0 && g_flow[late.flow_slot].done == 30;
    flow_leave(&late);
    check(joined, "  a loop that joins during a request is not waited for");
    at = flow_dummy(22, 4101);
    int n = 0;
    out_start();
    fcntl(g_out_pipe[0], F_SETFL, O_NONBLOCK);
    stack_flows(22);
    stack_flows(23);
    for (int i = 0; i < 100 && __atomic_load_n(&g_flow_busy, __ATOMIC_ACQUIRE); i++) {
        loop_turn(&g_L, 10);
        char sink[65536];
        ssize_t r = read(g_out_pipe[0], sink, sizeof sink);
        for (ssize_t j = 0; j < r; j++) n += sink[j] == '\n';
    }
    out_end(out, sizeof out);
    n += count_of(out, "\n");
    flows_ask(24, out, sizeof out);
    check(at >= 0 && n == 4097 && strstr(out, "\"req\":24,\"count\":0}") && !strstr(out, "\"req\":23"),
          "  at most 4096 lines and its end; a request while one runs gets nothing");
    if (at >= 0) flow_dummy_end(at);
}

static void sock_part(int workers_only) {
    int fl = fcntl(g_tun.fd, F_GETFL, 0);
    fcntl(g_tun.fd, F_SETFL, fl | O_NONBLOCK);
    signal(SIGPIPE, SIG_IGN);
    check(sizeof(struct conn) <= 256, "the hot record stays within 256 bytes");

    int busy = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in ba = { .sin_family = AF_INET };
    socklen_t bl = sizeof ba;
    int bport = -1;
    if (busy >= 0 && bind(busy, (struct sockaddr *)&ba, sizeof ba) == 0 && listen(busy, 1) == 0 &&
        getsockname(busy, (struct sockaddr *)&ba, &bl) == 0)
        bport = ntohs(ba.sin_port);
    char want[96];
    snprintf(want, sizeof want, "tunvless[warn] tunnel: cannot listen on port %d: ", bport);
    check(bport > 0 && stderr_has(lst_begin, &(struct tun_cfg){ .tcp_port = bport, .tcp6 = 1 }, want) &&
              stack_tcp_port() == 0 && stack_tcp_port6() == 0 && g_lst[0] < 0,
          "a taken port: tcpPort 0 and one warn line");
    if (busy >= 0) close(busy);

    check(!stderr_has(miss_early, NULL, "misses"), "misses: nothing before the minute is over");
    check(stderr_has(miss_line, NULL,
                     "tunvless[warn] tunnel: 3 misses in the last minute, 2 answered (max 17 ms), 1 timed out\n") &&
              g_miss.miss == 0,
          "misses: one line a minute with answered, max and timed out");
    check(!stderr_has(quiet_minute, NULL, "misses"), "  and none for a minute without misses");

    struct cm_addr pool4 = cm_v4(ip4(198, 18, 0, 0)), pool6 = db8(0);
    ctlmap_init(&pool4, 15, &pool6, 32);
    t_k6_port_is_proved_at_the_start();
    if (ctlinb_init() != 0 || lst_start(&(struct tun_cfg){ .tcp6 = 1 }) != 0 || loop_open(&g_L, &g_tun, 1) != 0) {
        check(0, "fixture: listener and loop");
        return;
    }
    g_kport = stack_tcp_port();
    g_park_room = PARK_ROOM_MAX;
    check(g_kport > 0 && g_L.ctl >= 0 && g_L.ibw >= 0, "fixture: the listener, the map and the inbounds wakes are in the loop");

    if (workers_only) {
        t_k_worker_handoffs();
        k_reset();
        return;
    }

    int a = -1, b = -1;
    t_k_direct();
    t_k_listener_itself();
    t_k_mapped();
    t_k_real();
    t_k_spare();
    t_k_spoke_early();
    t_k_room();
    t_k_held_data();
    t_k_evict();
    t_k_half_close();
    t_post_hello_bytes_at_trial_deadline_are_taken_once_on_a_socket();
    t_a_deferred_sock_session_takes_bytes_before_its_socket();
    t_a_held_hello_does_not_spin_the_loop_while_its_redial_connects();
    t_k_ask_once(&a, &b);
    t_k_answer(a, b);
    t_k_dash();
    t_k_deadline();
    t_k_park_cap();
    t_k_send_again();
    t_k_fd_table();
    t_k_close();
    t_k_close_two_cmds();
    t_k_close_takes_a_v6_fake();
    t_k_overflow_closes_both_families();
    t_k_v6_miss();
    t_k_bytes();
    t_user_bytes_sums_every_worker();
    t_user_bytes_count_the_tun_device();
    t_spliced_and_copied_bytes_count_as_user_traffic();
    t_k_close_pending();
    t_k_full_client();
    t_k_aborted();
    t_k_fin();
    t_k_killed_resets();
    t_k_no_node();
    t_ktcp_v6_real_dials_a_v6_node();
    t_ktcp_v6_real_without_v6_node_is_refused();
    t_ktcp_v4_real_unchanged();
    t_k6_listener_follows_the_wish();
    t_k6_wish_wakes_the_loop();
    t_k6_flow();
    t_k_flows_name_what_each_flow_plays();
    t_k_flows_bounded();
    t_k6_direct_and_itself();
    t_k6_paused_with_the_other();
    t_k6_off_for_fds_with_the_other();
    t_k6_off_resets_v6_reals();
    t_k6_off_marks_a_pending();
    t_k6_parked_outlives_the_listener();
    t_k6_close_prefix();
    t_k6_a_taken_port_is_retried();
    t_k_two_loops();
    t_k_worker_handoffs();
    t_k_flush_error();
    mux_part();
    t_k_slot0_not_stop();
    t_k_stop_resets_sockets();
    ib_part();
    k_reset();
}

static struct conn *key_link(const struct flow_key *k) {
    struct conn *c = conn_new(&g_tun);
    memset(c, 0, sizeof(*c));
    c->used = 1;
    c->fd = -1;
    c->key = *k;
    conn_link(c);
    return c;
}

static void t_v4_and_v6_keys_differ(void) {
    struct flow_key a = cli_key(), b = cli_key();
    memset(&a.src, 0, sizeof a.src);
    memset(&a.dst, 0, sizeof a.dst);
    memset(&b.src, 0, sizeof b.src);
    memset(&b.dst, 0, sizeof b.dst);
    a.src.v4 = 0x0a000001u;
    memcpy(b.src.b + 12, &a.src.v4, 4);
    b.v6 = 1;
    struct conn *ca = key_link(&a);
    check(conn_find(&a) == ca && conn_find(&b) == NULL,
          "a v4 key and a v6 key with the same four bytes are different flows");

    struct flow_key c6 = b, d6 = b;
    c6.dst.b[0] = 0x20;
    d6.dst.b[0] = 0x30;
    struct conn *cc = key_link(&c6);
    struct conn *cd = key_link(&d6);
    check(cc != cd && conn_find(&c6) == cc && conn_find(&d6) == cd && conn_find(&b) == NULL,
          "two v6 keys differing in one leading address byte are found separately");
    struct flow_key l1 = b, l2 = b;
    l1.dst.b[15] = 1;
    l2.dst.b[15] = 2;
    struct conn *cl = key_link(&l1);
    check(!fk_same_addr(&l1.dst, &l2.dst) && flow_hash(&l1) != flow_hash(&l2) &&
              conn_find(&l1) == cl && conn_find(&l2) == NULL,
          "two v6 keys differing only in the last address byte are separate flows");
    struct flow_key e = a;
    e.v6 = 1;
    check(conn_find(&e) == NULL, "identical address bytes with the v6 byte set are another flow");
    while (g_live_n) conn_drop(&g_conns[g_live[g_live_n - 1]]);
    dev_drain(NULL);
}

static void t_ipid_seq(void) {
    struct conn *c = open_conn(65535);
    if (!c) { check(0, "fixture: ipid connection"); return; }
    uint16_t s = g_ip_id;
    unsigned char d[100];
    memset(d, 'd', sizeof d);
    int good = 0, extra = 0;
    for (int i = 1; i <= 100; i++) {
        unsigned char p[2048];
        if (emit_to_client(c, &g_tun, d, sizeof d) != 0) break;
        ssize_t r = recv(g_dev_peer, p, sizeof p, MSG_DONTWAIT);
        if (r == 140 && ((p[4] << 8) | p[5]) == (uint16_t)(s + i)) good++;
        while (recv(g_dev_peer, p, sizeof p, MSG_DONTWAIT) > 0) extra++;
    }
    /* catches: an id fixed at 0, or a counter not advanced per packet */
    check(good == 100 && extra == 0, "100 segments to the client carry ids s+1 .. s+100");
    conn_drop(c);
    dev_drain(NULL);
}

static void t_ipid_gso(void) {
    struct conn *c = open_conn(65535);
    if (!c) { check(0, "fixture: ipid gso connection"); return; }
    g_tun.gso = 1;
    uint16_t s = g_ip_id;
    static unsigned char d[20000];
    memset(d, 'g', sizeof d);
    int rc = emit_to_client(c, &g_tun, d, sizeof d);
    unsigned char p[2][20000];
    ssize_t r0 = recv(g_dev_peer, p[0], sizeof p[0], MSG_DONTWAIT);
    ssize_t r1 = recv(g_dev_peer, p[1], sizeof p[1], MSG_DONTWAIT);
    g_tun.gso = 0;
    check(rc == 0 && r0 == 10 + 40 + 16384 && r1 == 10 + 40 + 3616,
          "20000 bytes with offload are two writes of 16384 and 3616");
    /* catches: the counter advanced by one per write, not per piece */
    check(r0 > 16 && r1 > 16 && ((p[0][14] << 8) | p[0][15]) == (uint16_t)(s + 1) &&
              ((p[1][14] << 8) | p[1][15]) == (uint16_t)(s + 13) && g_ip_id == (uint16_t)(s + 15),
          "offload writes carry s+1 and s+13, the counter ends at s+15");
    conn_drop(c);
    dev_drain(NULL);
}

static void t_ipid_exact(void) {
    struct conn *c = open_conn(65535);
    if (!c) { check(0, "fixture: ipid exact connection"); return; }
    g_tun.gso = 1;
    uint16_t s = g_ip_id;
    static unsigned char d[14600];
    memset(d, 'x', sizeof d);
    int rc = emit_to_client(c, &g_tun, d, sizeof d);
    unsigned char p[16000];
    ssize_t r0 = recv(g_dev_peer, p, sizeof p, MSG_DONTWAIT);
    g_tun.gso = 0;
    /* catches: a piece count that rounds an exact multiple of the MSS up by one */
    check(rc == 0 && r0 == 10 + 40 + 14600 && ((p[14] << 8) | p[15]) == (uint16_t)(s + 1) &&
              g_ip_id == (uint16_t)(s + 10),
          "14600 bytes at MSS 1460 with offload advance the id counter by exactly 10");
    conn_drop(c);
    dev_drain(NULL);
}

static void t_worker_ids(void) {
    uint16_t save = g_ip_id;
    static const uint16_t want[4] = { 0, 16384, 32768, 49152 };
    int ok = MAX_WORKERS == 4;
    for (int i = 0; i < 4; i++) {
        g_ip_id = 7;
        worker_init(i);
        if (g_ip_id != want[i] || g_worker != i || g_st.win_min != 0xFFFFFFFFu) ok = 0;
    }
    worker_init(0);
    g_ip_id = save;
    /* catches: every loop thread starting its id counter at the same value */
    check(ok, "loop threads 0..3 start their ids at 0, 16384, 32768 and 49152");
}

struct kc {
    int flow_open, send, read, deliver, room, close, clear, connect, strerror, why, due, up_write, dgram_frame,
        attach, event, pass, host, fd, has_data, take, peer, describe, cut, busy, set_host;
};
static struct kc g_d0, g_d1;
static unsigned g_kind[FN_N];
static char g_klog[64];
static size_t g_klog_n;
static int g_d1_fill;
static unsigned g_d1_clear_saw;
static unsigned char g_d1_saw[4];
static int g_d0_attach_rc, g_d1_attach_rc, g_d0_connect_rc, g_d1_connect_rc, g_d0_busy_rc, g_d1_busy_rc;
static const void *g_d0_frame_sess, *g_d1_frame_sess, *g_d1_frame_ctx;
static unsigned g_d0_ev, g_d1_ev;
static int g_d0_pass_rc, g_d1_pass_rc;
static const struct mux_host *g_d0_h;
static struct mux_host g_d1_h;
static int g_d1_hold;
static pthread_barrier_t g_d1_bar;
static __thread int g_d1_tid;
struct d1_rec {
    const void *arg;
    unsigned base;
    void (*seen)(const struct xc_ref *r, int rc, uint64_t started_ms);
    int (*stale)(const struct xc_ref *r);
};
static struct d1_rec g_d1_rec[2];
static int g_k_marks[2];

static void k_log(char ch) {
    if (g_klog_n + 1 < sizeof g_klog) g_klog[g_klog_n++] = ch;
    g_klog[g_klog_n] = 0;
}

#define K_COUNTED(p, c)                                                                                          \
    static int p##_connect(const void *x, void *s, int t) {                                                      \
        __atomic_add_fetch(&c.connect, 1, __ATOMIC_SEQ_CST);                                                     \
        int rc = __atomic_load_n(&g_##p##_connect_rc, __ATOMIC_SEQ_CST);                                         \
        return rc ? rc : f_connect(x, s, t);                                                                     \
    }                                                                                                            \
    static int p##_fd(const void *s) {                                                                           \
        c.fd++;                                                                                                  \
        return f_fd(s);                                                                                          \
    }                                                                                                            \
    static int p##_has_data(const void *s) {                                                                     \
        c.has_data++;                                                                                            \
        return f_has_data(s);                                                                                    \
    }                                                                                                            \
    static void p##_take(void *d, void *s) {                                                                     \
        c.take++;                                                                                                \
        f_take(d, s);                                                                                            \
    }                                                                                                            \
    static const char *p##_peer(const void *x) {                                                                 \
        (void)x;                                                                                                 \
        c.peer++;                                                                                                \
        return #p "-peer";                                                                                       \
    }                                                                                                            \
    static void p##_describe(const void *x, char *out, size_t n) {                                               \
        (void)x;                                                                                                 \
        c.describe++;                                                                                            \
        snprintf(out, n, "%s", #p "-node");                                                                      \
    }                                                                                                            \
    static int p##_set_host(void *s, const char *h) {                                                            \
        c.set_host++;                                                                                            \
        return f_set_host(s, h);                                                                                 \
    }                                                                                                            \
    static int p##_busy(void) {                                                                                  \
        c.busy++;                                                                                                \
        return g_##p##_busy_rc;                                                                                  \
    }                                                                                                            \
    static int p##_send(const void *x, void *s, const struct flow_key *k, int u, const unsigned char *d,        \
                        size_t n) {                                                                              \
        c.send++;                                                                                                \
        return f_send(x, s, k, u, d, n);                                                                         \
    }                                                                                                            \
    static int p##_read(void *s, unsigned char *b, size_t cap, const unsigned char **d, size_t *got) {           \
        c.read++;                                                                                                \
        return f_read(s, b, cap, d, got);                                                                        \
    }                                                                                                            \
    static int p##_deliver(const void *x, void *s, int u, const unsigned char *d, size_t n, dialer_emit_fn e,  \
                           void *a) {                                                                            \
        c.deliver++;                                                                                             \
        return f_deliver(x, s, u, d, n, e, a);                                                                   \
    }                                                                                                            \
    static long p##_room(const void *x, void *s) {                                                               \
        (void)x;                                                                                                 \
        (void)s;                                                                                                 \
        c.room++;                                                                                                \
        return -1;                                                                                               \
    }                                                                                                            \
    static const char *p##_strerror(int rc) {                                                                    \
        (void)rc;                                                                                                \
        c.strerror++;                                                                                            \
        return #p "-err";                                                                                        \
    }                                                                                                            \
    static size_t p##_dgram_frame(const void *x, const void *s, const unsigned char *d, size_t n,              \
                                  unsigned char *out, size_t cap) {                                              \
        c.dgram_frame++;                                                                                         \
        g_##p##_frame_sess = s;                                                                                  \
        return f_dgram_frame(x, s, d, n, out, cap);                                                              \
    }                                                                                                            \
    static int p##_attach(const void *x, void *s, uint16_t o, const struct xc_ref *r) {                          \
        (void)x;                                                                                                 \
        (void)s;                                                                                                 \
        (void)o;                                                                                                 \
        (void)r;                                                                                                 \
        c.attach++;                                                                                              \
        return g_##p##_attach_rc;                                                                                \
    }                                                                                                            \
    static int p##_event(unsigned i, uint32_t ev) {                                                              \
        (void)ev;                                                                                                \
        c.event++;                                                                                               \
        g_##p##_ev = i;                                                                                          \
        return 0;                                                                                                \
    }                                                                                                            \
    static int p##_pass(uint64_t now, int ph) {                                                                  \
        (void)now;                                                                                               \
        (void)ph;                                                                                                \
        c.pass++;                                                                                                \
        return g_##p##_pass_rc;                                                                                  \
    }                                                                                                            \
    static int p##_cut(const void *s) {                                                                          \
        (void)s;                                                                                                 \
        c.cut++;                                                                                                 \
        return 0;                                                                                                \
    }

K_COUNTED(d0, g_d0)
K_COUNTED(d1, g_d1)

static void d0_close(void *s) {
    g_d0.close++;
    f_close(s);
}
static void d1_close(void *s) {
    g_d1.close++;
    k_log('x');
    f_close(s);
}
static void d0_clear(void *s) {
    g_d0.clear++;
    f_clear(s);
}
static void d1_clear(void *s) {
    g_d1.clear++;
    k_log('c');
    g_d1_clear_saw = ((const unsigned char *)s)[511];
    if (g_d1.clear <= 4) g_d1_saw[g_d1.clear - 1] = ((const unsigned char *)s)[511];
    f_clear(s);
}
static int d0_flow_open(const void *x, void *s, const struct flow_key *k, int u, int q) {
    g_d0.flow_open++;
    return f_flow_open(x, s, k, u, q);
}
static int d1_flow_open(const void *x, void *s, const struct flow_key *k, int u, int q) {
    g_d1.flow_open++;
    k_log('o');
    if (!g_d1_fill) return f_flow_open(x, s, k, u, q);
    memset(s, 0xAA, 512);
    return 0;
}
static int d0_due(void *s, uint64_t now, int *next_ms) {
    (void)s;
    (void)now;
    g_d0.due++;
    *next_ms = -1;
    return SEND_OK;
}
static size_t d0_up_write(const void *x, void *s) {
    (void)x;
    (void)s;
    g_d0.up_write++;
    return 0;
}
static const char *d0_why(const void *s, int rc) {
    (void)s;
    (void)rc;
    g_d0.why++;
    return "d0-why";
}
static void d0_host(const struct mux_host *h) {
    __atomic_add_fetch(&g_d0.host, 1, __ATOMIC_SEQ_CST);
    if (!g_d1_hold) g_d0_h = h;
}
static void d1_host(const struct mux_host *h) {
    if (!g_d1_hold) {
        g_d1.host++;
        g_d1_h = *h;
        return;
    }
    const struct mux_host *p = h;
    pthread_barrier_wait(&g_d1_bar);
    g_d1_rec[g_d1_tid] = (struct d1_rec){ p->arg, p->idx_base, p->seen, p->stale };
}
static int d0_shares(const void *x) {
    (void)x;
    return 0;
}
static int d1_shares(const void *x) {
    (void)x;
    return 1;
}

static struct dialer_ops g_d0_ops, g_d1_ops;
static struct dialer_mux g_d0_mux, g_d1_mux;
static struct pool_proto g_kp;

static void k_tables(int mux) {
    k_reset();
    g_d0_mux = (struct dialer_mux){ .host = d0_host, .attach = d0_attach, .event = d0_event, .pass = d0_pass,
                                    .cut = d0_cut, .busy = d0_busy, .shares = d0_shares };
    g_d1_mux = (struct dialer_mux){ .host = d1_host, .attach = d1_attach, .event = d1_event, .pass = d1_pass,
                                    .cut = d1_cut, .busy = d1_busy, .shares = d1_shares };
    g_d0_ops = (struct dialer_ops){
        .name = "d0", .caps = DC_PRECONNECT, .sess_size = sizeof(struct fsess), .peer = d0_peer,
        .describe = d0_describe, .strerror = d0_strerror, .why = d0_why, .connect = d0_connect, .take = d0_take,
        .close = d0_close, .clear = d0_clear, .fd = d0_fd, .has_data = d0_has_data, .flow_open = d0_flow_open,
        .send = d0_send, .room = d0_room, .due = d0_due, .up_write = d0_up_write, .dgram_frame = d0_dgram_frame,
        .read = d0_read, .deliver = d0_deliver, .set_host = d0_set_host, .mux = mux ? &g_d0_mux : NULL,
    };
    g_d1_ops = (struct dialer_ops){
        .name = "d1", .sess_size = 512, .peer = d1_peer, .describe = d1_describe, .strerror = d1_strerror,
        .connect = d1_connect, .take = d1_take, .close = d1_close, .clear = d1_clear, .fd = d1_fd,
        .has_data = d1_has_data, .flow_open = d1_flow_open, .send = d1_send, .room = d1_room,
        .dgram_frame = d1_dgram_frame, .read = d1_read, .deliver = d1_deliver, .set_host = d1_set_host,
        .mux = mux ? &g_d1_mux : NULL,
    };
}

static void k_zero(void) {
    memset(&g_d0, 0, sizeof g_d0);
    memset(&g_d1, 0, sizeof g_d1);
    g_klog_n = 0;
    g_klog[0] = 0;
    g_d1_fill = 0;
    g_d1_clear_saw = 0;
    memset(g_d1_saw, 0, sizeof g_d1_saw);
    g_d0_attach_rc = g_d1_attach_rc = XA_NONE;
    g_d0_connect_rc = g_d1_connect_rc = 0;
    g_d0_busy_rc = g_d1_busy_rc = 0;
    g_d0_frame_sess = g_d1_frame_sess = g_d1_frame_ctx = NULL;
    g_d0_ev = g_d1_ev = 0;
    g_d0_pass_rc = g_d1_pass_rc = 0;
}

static unsigned k_kind(const void *node) { return g_kind[(const struct fnode *)node - g_fn]; }

static void k_pool(int active, int by, int ncand) {
    srv_reset();
    all_alive();
    g_kp = (struct pool_proto){ .ops = &g_d0_ops, .alt = {&g_d1_ops}, .kind = k_kind, .probe = f_probe,
                                .name = f_name };
    g_pproto = &g_kp;
    pool_new(active, by, ncand);
    g_pproto = &f_proto;
    for (int i = 1; i < g_pl.n; i++) pl_check(i);
    k_zero();
}

static const struct pl_sess *k_sess(const struct conn *c) { return c ? SESS(c) : NULL; }

static void t_flows_follow_their_nodes_protocol(void) {
    k_tables(0);
    memset(g_kind, 0, sizeof g_kind);
    g_kind[1] = 1;
    k_pool(2, POOL_BY_SITE, 2);
    check(g_pl.slot[0].node == 0 && g_pl.slot[1].node == 1, "fixture: slot 0 holds node 0, slot 1 node 1");
    unsigned char got[16];
    struct conn *a = pm_open(52001, 0x0771cbcbu);
    const struct pl_sess *sa = k_sess(a);
    check(sa && sa->slot == 0 && sa->kind == 0 && g_d0.flow_open == 1 && g_d0.connect == 1 &&
              g_d1.flow_open == 0 && g_d1.connect == 0 && g_d1.clear == 0,
          "a flow hashed to slot 0 opens and connects through the kind-0 table only");
    if (!a) return;
    pm_send(52001, 0x0771cbcbu, 1001, 2, TCP_ACK | TCP_PSH, (const unsigned char *)"hello", 5);
    int fa = pm_srv_of(a);
    ssize_t ra = fa >= 0 ? recv(fa, got, sizeof got, 0) : -1;
    if (fa >= 0 && send(fa, "world", 5, 0) != 5) ra = -1;
    usleep(20000);
    drain_conn(a, &g_tun);
    pm_drain(NULL, NULL);
    conn_drop(a);
    check(ra == 5 && g_d0.send >= 1 && g_d0.read >= 1 && g_d0.deliver >= 1 && g_d0.room >= 1 && g_d0.close == 1 &&
              g_d0.due >= 1 && g_d0.up_write >= 1,
          "  its send, read, deliver, room, due, piece size and close reach the kind-0 table");
    check(g_d1.send == 0 && g_d1.read == 0 && g_d1.deliver == 0 && g_d1.room == 0 && g_d1.close == 0,
          "  and none of them the kind-1 table");
    k_zero();
    struct conn *b = pm_open(52002, 0x0971cbcbu);
    const struct pl_sess *sb = k_sess(b);
    check(sb && sb->slot == 1 && sb->kind == 1 && g_d1.flow_open == 1 && g_d1.connect == 1 &&
              !strcmp(g_klog, "co") && g_d0.flow_open == 0 && g_d0.connect == 0,
          "a flow hashed to slot 1 is cleared by the kind-1 table, then opens and connects through it only");
    if (!b) return;
    pm_send(52002, 0x0971cbcbu, 1001, 2, TCP_ACK | TCP_PSH, (const unsigned char *)"hello", 5);
    int fb = pm_srv_of(b);
    ssize_t rb = fb >= 0 ? recv(fb, got, sizeof got, 0) : -1;
    check(rb == 5 && !memcmp(got, "hello", 5) && !b->fm_wait && g_d1.send == 1 && g_d0.send == 0 &&
              g_d0.due == 0 && g_d0.up_write == 0,
          "  a kind-1 table without due or a piece size: the send goes whole, nothing is ever held back");
    if (fb >= 0 && send(fb, "world", 5, 0) != 5) rb = -1;
    usleep(20000);
    drain_conn(b, &g_tun);
    pm_drain(NULL, NULL);
    const char *why = g_dl->ops->why ? g_dl->ops->why(SESS(b), TR_ECONNECT) : "";
    check(rb == 5 && g_d1.read >= 1 && g_d1.deliver >= 1 && g_d1.room >= 1 && g_d0.read == 0 && g_d0.deliver == 0 &&
              g_d0.room == 0,
          "  its read, deliver and room reach the kind-1 table only");
    check(!strcmp(why, "d1-err") && g_d1.strerror == 1 && g_d0.why == 0 && g_d0.strerror == 0,
          "  a failed open of a kind-1 table without why is told by that table's strerror");
    conn_drop(b);
    check(g_d1.close == 1 && g_d0.close == 0, "  its close reaches the kind-1 table only");
    struct pool_cfg pc = { .proto = &g_kp, .node = f_at, .sel = g_cand, .sel_n = 2, .first = 0, .checked = 1,
                           .active = 2, .by = POOL_BY_SITE, .interval_s = 60 };
    g_d1_ops.has_data = NULL;
    const struct dialer *nb = pool_setup(&pc);
    g_d1_ops.has_data = f_has_data;
    g_d0_ops.has_data = NULL;
    const struct dialer *na = pool_setup(&pc);
    g_d0_ops.has_data = f_has_data;
    check(!nb && !na, "a table without has_data is refused, as either kind");
    k_reset();
}

_Static_assert(512 <= offsetof(struct vl_sess, t), "a 512-byte second session ends before the VLESS transport");

static const void *k2_at(int i) { return i == 3 ? (const void *)&g_node : (const void *)&g_fn[i]; }
static unsigned k2_kind(const void *n) { return n != (const void *)&g_node; }

static void t_a_slot_after_a_hysteria_flow_is_a_clean_vless_session(void) {
    k_tables(0);
    static struct pool_proto p;
    p = (struct pool_proto){ .ops = &vless_dialer, .alt = {&g_d1_ops}, .kind = k2_kind, .probe = f_probe,
                             .name = f_name };
    struct pool_cfg pc = { .proto = &p, .node = k2_at, .sel = g_cand, .sel_n = 1, .first = 3, .checked = 1,
                           .active = 1, .by = POOL_BY_CONNECTION, .interval_s = 60 };
    free(g_pl.slot);
    g_pl.slot = NULL;
    const struct dialer *d = pool_setup(&pc);
    unsigned char *buf = d ? calloc(1, d->ops->sess_size) : NULL;
    if (!buf) {
        check(0, "fixture: a pool over VLESS and the 512-byte table");
        return;
    }
    struct pl_sess *ps = (struct pl_sess *)buf;
    struct vl_sess *v = (struct vl_sess *)(buf + PL_HDR);
    v->t.link.fd = -1;
    d->ops->clear(buf);
    k_zero();
    g_d1_fill = 1;
    buf[PL_HDR + 511] = 0x5C;
    struct flow_key k = cli_key();
    int r1 = pool_flow_open_on(buf, 4, &k, 0, 0, NULL);
    int filled = 1;
    for (int i = 0; i < 512; i++)
        if (buf[PL_HDR + i] != 0xAA) filled = 0;
    check(r1 == 0 && ps->kind == 1 && !strcmp(g_klog, "co") && g_d1_saw[0] == 0 && filled,
          "a slot last used by VLESS: the kind-1 table clears it before its flow_open");
    v->t.link.fd = 77;
    d->ops->close(buf);
    d->ops->clear(buf);
    int left = 0;
    for (int i = 0; i < 512; i++)
        if (buf[PL_HDR + i] == 0xAA) left++;
    check(!strcmp(g_klog, "coxc") && g_d1_clear_saw == 0xAA && left == 0 && v->t.link.fd == -1 && ps->kind == 0,
          "release: the kind-1 clear over its own bytes, its bytes zeroed, then the VLESS clear");
    k_zero();
    int r2 = pool_flow_open_on(buf, 3, &k, 0, 0, NULL);
    int kind0 = ps->kind == 0;
    d->ops->close(buf);
    d->ops->clear(buf);
    check(r2 == 0 && kind0 && g_d1.clear == 0 && g_d1.flow_open == 0 && g_d1.close == 0,
          "the next flow on that slot opens as VLESS, and the kind-1 table never sees it");
    free(buf);
    g_pproto = &f_proto;
    pool_new(1, POOL_BY_CONNECTION, 1);
}

static void t_the_stride_is_the_larger_session(void) {
    k_tables(0);
    g_d0_ops.sess_size = 100;
    g_d1_ops.sess_size = 5000;
    k_pool(1, POOL_BY_CONNECTION, 1);
    size_t one = g_pl_ops.sess_size, s1 = g_sess_stride;
    g_d0_ops.sess_size = 5000;
    g_d1_ops.sess_size = 100;
    k_pool(1, POOL_BY_CONNECTION, 1);
    size_t two = g_pl_ops.sess_size, s2 = g_sess_stride;
    k_tables(0);
    check(one == 5096 && two == 5096 && s1 >= 5096 && s2 >= 5096,
          "a session holds the larger table's session: 5096 bytes both ways round");
}

static void *k_host_thread(void *arg) {
    int t = (int)(intptr_t)arg;
    g_d1_tid = t;
    struct mux_host h = { .submit = mux_submit, .watch = mux_watch, .wake = mux_wake, .arg = &g_k_marks[t],
                          .loops = 2 };
    g_pl_ops.mux->host(&h);
    return NULL;
}

static void t_mux_indexes_do_not_collide(void) {
    k_tables(1);
    k_pool(2, POOL_BY_CONNECTION, 2);
    loop_mux(&g_L);
    int hosted = g_d1.host == 1 && g_d1_h.idx_base == XC_MAX && g_d1_h.arg == &g_L && g_d0_h == &g_L.mh &&
                 g_L.mh.idx_base == 0 && !g_d1_h.submit && g_d0_h->submit == mux_submit;
    int p[2] = { -1, -1 };
    int w = -1;
    if (pipe(p) == 0 && write(p[1], "x", 1) == 1 && g_d1_h.watch)
        w = g_d1_h.watch(g_d1_h.idx_base + 2, p[0], EPOLLIN);
    loop_turn(&g_L, 0);
    check(hosted && w == 0 && g_d1.event == 1 && g_d1_ev == 2 && g_d0.event == 0,
          "the kind-1 mux's link 2 is watched as XC_MAX + 2 and its event comes back as its own 2");
    if (w == 0) g_d1_h.watch(g_d1_h.idx_base + 2, p[0], 0);
    if (p[0] >= 0) close(p[0]);
    if (p[1] >= 0) close(p[1]);
    if (g_pl_ops.mux) g_pl_ops.mux->event(3, EPOLLIN);
    check(g_d0.event == 1 && g_d0_ev == 3 && g_d1.event == 1, "  an event below XC_MAX goes to the kind-0 mux as is");
    memset(g_d1_rec, 0, sizeof g_d1_rec);
    pthread_barrier_init(&g_d1_bar, NULL, 2);
    g_d1_hold = 1;
    pthread_t t[2];
    int made = g_pl_ops.mux && pthread_create(&t[0], NULL, k_host_thread, (void *)(intptr_t)0) == 0;
    if (made && pthread_create(&t[1], NULL, k_host_thread, (void *)(intptr_t)1) != 0) {
        made = 0;
        pthread_cancel(t[0]);
    }
    if (made) {
        pthread_join(t[0], NULL);
        pthread_join(t[1], NULL);
    }
    g_d1_hold = 0;
    pthread_barrier_destroy(&g_d1_bar);
    int ok = made;
    for (int i = 0; i < 2; i++)
        if (g_d1_rec[i].arg != &g_k_marks[i] || g_d1_rec[i].base != XC_MAX || g_d1_rec[i].seen != pl_ref_seen ||
            g_d1_rec[i].stale != pool_ref_stale) ok = 0;
    check(ok, "two loop threads: each kind-1 host is its own thread's, with XC_MAX and the pool's seen and stale");
    loop_mux(&g_L);
    k_reset();
}

static void t_hopping_links_take_their_fds_from_the_parked_cap(void) {
    k_tables(1);
    k_pool(1, POOL_BY_CONNECTION, 1);
    loop_mux(&g_L);
    g_park_room = park_room_for(FD_RESERVE + 216, MAX_CONNS, 1);
    int none = park_cap();
    int carried = g_d0_h && g_d0_h->fd_extra && g_d1_h.fd_extra == g_d0_h->fd_extra;
    if (carried) {
        g_d0_h->fd_extra(2);
        g_d1_h.fd_extra(2);
    }
    int two = park_cap();
    if (carried) {
        g_d1_h.fd_extra(-2);
        g_d0_h->fd_extra(-2);
    }
    int back = park_cap();
    g_park_room = PARK_ROOM_MAX;
    check(carried, "fd_extra reaches both kinds' hosts, the pool's copy carries the stack's");
    check(none == 216 && two == 212 && back == 216 && park_cap() == PARK_MAX,
          "at FD_RESERVE + 216 fds the parked cap is 216, 4 less with two hopping links, back after them");
    k_reset();
}

static int k_late(int a, int b) {
    g_d0_pass_rc = a;
    g_d1_pass_rc = b;
    return g_pl_ops.mux ? g_pl_ops.mux->pass(1000, MUXP_LATE) : -9;
}

static int g_d1_stops;
static void d1_stop(void) { g_d1_stops++; }

static void t_stop_runs_the_mux_stop_once(void) {
    k_tables(1);
    g_d1_mux.stop = d1_stop;
    g_d1_stops = 0;
    k_pool(1, POOL_BY_CONNECTION, 1);
    struct loop L;
    if (loop_open(&L, &g_tun, 0) != 0) {
        check(0, "fixture: a loop");
        k_reset();
        return;
    }
    __atomic_store_n(&g_stop_ms, -1, __ATOMIC_RELEASE);
    pthread_t t;
    if (pthread_create(&t, NULL, stop_thread, NULL) != 0) {
        check(0, "fixture: a thread");
        loop_close(&L);
        k_reset();
        return;
    }
    for (int i = 0; i < 50 && __atomic_load_n(&g_stop_ms, __ATOMIC_ACQUIRE) < 0; i++) loop_turn(&L, 100);
    pthread_join(t, NULL);
    loop_turn(&L, 0);
    loop_turn(&L, 0);
    uint64_t v;
    ssize_t rd = read(g_stop_efd, &v, sizeof v);
    (void)rd;
    check(g_d1_stops == 1 && g_stop_ms >= 0 && g_stop_ms < 1000,
          "stop: the pool's mux stop reaches the kind-1 mux once, and the stop returns at once");
    loop_close(&L);
    k_reset();
}

static void t_the_late_pass_combines(void) {
    k_tables(1);
    k_pool(1, POOL_BY_CONNECTION, 1);
    int r00 = k_late(0, 0), r40 = k_late(40, 0), r47 = k_late(40, 7), r14 = k_late(1, 40), r01 = k_late(0, 1);
    check(r00 == 0 && r40 == 40 && r47 == 7 && r14 == 1 && r01 == 1 && g_d0.pass == 5 && g_d1.pass == 5,
          "LATE asks both muxes: (0,0) 0, (40,0) 40, (40,7) 7, (1,40) 1, (0,1) 1");
    k_zero();
    if (g_pl_ops.mux) g_pl_ops.mux->pass(1000, MUXP_EARLY);
    check(g_d0.pass == 1 && g_d1.pass == 1, "  EARLY reaches both muxes too");
    k_zero();
    if (g_pl_ops.mux) g_pl_ops.mux->pass(1000, MUXP_EXIT);
    check(g_d0.pass == 1 && g_d1.pass == 1, "  EXIT reaches both muxes");
    g_d0_busy_rc = 2;
    g_d1_busy_rc = 3;
    int busy = g_pl_ops.mux ? g_pl_ops.mux->busy() : -1;
    check(busy == 5 && g_d0.busy == 1 && g_d1.busy == 1, "  busy is both muxes' jobs together");
}

static int names_on_kind1(int udp, int *failed) {
    int n = 0;
    *failed = 0;
    for (int i = 0; i < 20; i++) {
        char host[16];
        snprintf(host, sizeof host, "h%d.example", i);
        struct flow_key k = pm_key((uint16_t)(52100 + i), 0);
        k.proto = udp ? 17 : 6;
        struct conn *c = key_link(&k);
        c->is_udp = (uint8_t)udp;
        *failed += pool_flow_open_on(SESS(c), -1, &k, udp, 0, host) != 0;
        n += k_sess(c)->kind == 1;
        conn_drop(c);
    }
    return n;
}

static void t_a_udp_name_avoids_nodes_that_take_none(void) {
    k_tables(0);
    memset(g_kind, 0, sizeof g_kind);
    g_kind[1] = 1;
    k_pool(2, POOL_BY_SITE, 2);
    int f0, f1, f2;
    int any = names_on_kind1(1, &f0);
    g_d1_ops.caps = DC_NO_UDP_NAME;
    int none = names_on_kind1(1, &f1), tcp = names_on_kind1(0, &f2);
    check(any > 0 && any < 20 && none == 0 && tcp == any && f0 + f1 + f2 == 0,
          "names spread over both kinds; UDP ones skip a kind that takes no name, TCP ones do not");
}

static void t_a_datagram_is_framed_by_its_flows_dialer(void) {
    k_tables(0);
    memset(g_kind, 0, sizeof g_kind);
    g_kind[1] = 1;
    k_pool(2, POOL_BY_SITE, 2);
    struct flow_key k = pm_key(52011, 0x0971cbcbu);
    k.proto = 17;
    struct conn *c = key_link(&k);
    c->is_udp = 1;
    int op = g_dl->ops->flow_open(g_dl->ctx, SESS(c), &k, 1, 0);
    c->pending = 1;
    k_zero();
    int rc = udp_send_dgram(c, (const unsigned char *)"dns?", 4);
    const struct pl_sess *s = SESS(c);
    check(op == 0 && s->kind == 1 && rc == SEND_OK && g_d1.dgram_frame == 1 && g_d1_frame_sess == CINNER(s) &&
              g_d0.dgram_frame == 0,
          "a datagram of a kind-1 flow is framed by the kind-1 table, given that flow's session");
    c->pending = 0;
    conn_drop(c);
}

static void t_reach_tests_only_kind_zero_nodes(void) {
    k_tables(0);
    memset(g_kind, 0, sizeof g_kind);
    g_kind[1] = 1;
    struct pool_proto p = { .ops = &g_d0_ops, .alt = {&g_d1_ops}, .kind = k_kind, .probe = f_probe,
                            .reach = f_reach, .name = f_name };
    memset(g_reach_ok, 0, sizeof g_reach_ok);
    const void *nd[3] = { &g_fn[0], &g_fn[1], &g_fn[2] };
    char ok[3] = { 9, 9, 9 };
    int err[3] = { 7, 7, 7 };
    g_reach_calls = 0;
    int rc = pool_reach_some(&p, nd, 3, 100, ok, err);
    static const int want[2] = { 0, 2 };
    check(rc >= 0 && g_reach_calls == 1 && reach_at_are(want, 2) && ok[0] == 0 && ok[1] == 1 && ok[2] == 0 &&
              err[0] == TR_ECONNREFUSED && err[1] == 0 && err[2] == TR_ECONNREFUSED,
          "reach: only the kind-0 nodes are tried; the kind-1 node counts as reached");
    k_reset();
    srv_reset();
    all_alive();
    static struct pool_proto pp;
    pp = p;
    g_pproto = &pp;
    pool_new(1, POOL_BY_CONNECTION, 3);
    g_pproto = &f_proto;
    g_fn[0].alive = 0;
    g_reach_calls = 0;
    memset(g_probes, 0, sizeof g_probes);
    pl_check(0);
    pl_check(0);
    static const int want2[1] = { 2 };
    check(g_reach_calls == 1 && reach_at_are(want2, 1) && g_probes[1] == 1 && g_pl.slot[0].node == 1,
          "  a dead slot's search tries only node 2 first and takes kind-1 node 1 on its probe");
    all_alive();
}

static void t_spares_never_go_to_a_sharing_node(void) {
    k_tables(1);
    memset(g_kind, 0, sizeof g_kind);
    g_kind[0] = 1;
    k_pool(2, POOL_BY_CONNECTION, 2);
    sh_spares(4);
    int ready, shared;
    sh_round(&ready, &shared);
    check(ready == 4 && shared == 0 && g_spare_fail_n == 0,
          "spares: none to the kind-1 node whose flows share, all four to the kind-0 node");
    g_spare_clock_ns = 0;
    sh_spares(0);
    srv_reset();
    memset(g_kind, 0, sizeof g_kind);
}

static void t_seen_counts_shared_link_failures(void) {
    k_tables(1);
    k_pool(2, POOL_BY_CONNECTION, 2);
    loop_mux(&g_L);
    if (!g_d1_h.seen) {
        check(0, "the kind-1 host carries seen");
        return;
    }
    struct xc_ref r = { &g_fn[1], 1, g_pl.slot[1].gen };
    struct xc_ref old = { &g_fn[1], 1, g_pl.slot[1].gen - 1 };
    uint64_t t = pl_now_ms() + 1;
    g_pl.slot[1].kick = g_pl.slot[1].streak = 0;
    g_d1_h.seen(&r, -5, t);
    g_d1_h.seen(&r, -5, t);
    int two = g_pl.slot[1].kick;
    g_d1_h.seen(&r, -5, t);
    int three = g_pl.slot[1].kick;
    g_pl.slot[1].kick = g_pl.slot[1].streak = 0;
    for (int i = 0; i < 3; i++) g_d1_h.seen(&old, -5, t);
    check(!two && three && !g_pl.slot[1].kick && !g_pl.slot[1].streak,
          "three failed shared dials bring the slot's check forward; an old generation's change nothing");
    g_pl.slot[1].kick = 0;
}

static void t_a_dead_slot_refuses_a_hysteria_flow_at_once(void) {
    k_tables(1);
    memset(g_kind, 0, sizeof g_kind);
    g_kind[0] = 1;
    k_pool(1, POOL_BY_CONNECTION, 1);
    unsigned char *buf = calloc(1, g_pl_ops.sess_size);
    if (!buf || !g_pl_ops.mux) {
        free(buf);
        check(0, "fixture: a pool with a combined mux");
        return;
    }
    ((struct fsess *)(buf + PL_HDR))->fd = -1;
    g_pl_ops.clear(buf);
    g_pl.slot[0].up = 0;
    struct flow_key k = cli_key();
    k_zero();
    int op = g_pl_ops.flow_open(&g_pl, buf, &k, 0, 0);
    int at = g_pl_ops.mux->attach(&g_pl, buf, 7, NULL);
    check(op == 0 && ((struct pl_sess *)buf)->kind == 1 && at == TR_ENONODE && g_d1.attach == 0,
          "a kind-1 flow on a dead slot: attach refuses with no node, the kind-1 mux never asked");
    g_pl_ops.close(buf);
    g_pl_ops.clear(buf);
    g_kind[0] = 0;
    int op0 = g_pl_ops.flow_open(&g_pl, buf, &k, 0, 0);
    int cn = g_pl_ops.connect(&g_pl, buf, 1);
    check(op0 == 0 && ((struct pl_sess *)buf)->kind == 0 && cn == TR_ENONODE && g_d0.connect == 0,
          "  the same refusal a kind-0 flow on that slot gets from connect");
    g_pl_ops.close(buf);
    g_pl_ops.clear(buf);
    free(buf);
    g_pl.slot[0].up = 1;
}

static void t_every_session_call_follows_the_flows_kind(void) {
    k_tables(1);
    g_d1_ops.set_host = NULL;
    memset(g_kind, 0, sizeof g_kind);
    g_kind[0] = 1;
    k_pool(1, POOL_BY_CONNECTION, 1);
    loop_mux(&g_L);
    g_d1_attach_rc = XA_READY;
    pm_send(52021, SRV_IP, 1000, 0, TCP_SYN, NULL, 0);
    pm_send(52021, SRV_IP, 1001, 2, TCP_ACK, NULL, 0);
    pm_drain(NULL, NULL);
    struct flow_key k = pm_key(52021, SRV_IP);
    struct conn *c = conn_find(&k);
    const struct pl_sess *s = k_sess(c);
    check(c && c->mux && !c->pending && s->kind == 1 && g_d1.attach == 1 && g_d0.attach == 0,
          "a live kind-1 flow is attached by the kind-1 mux only");
    if (!c) return;
    k_zero();
    void *ss = SESS(c);
    int hd = g_dl->ops->has_data(ss), fd = g_dl->ops->fd(ss);
    const char *po = g_dl->ops->peer_of(g_dl->ctx, ss);
    int cut = g_dl->ops->mux->cut(ss);
    int sh = g_dl->ops->set_host ? g_dl->ops->set_host(ss, "example.com") : 0;
    char dsc[64];
    g_dl->ops->describe(g_dl->ctx, dsc, sizeof dsc);
    const char *pe = g_dl->ops->peer(g_dl->ctx);
    check(hd == 0 && fd == -1 && g_d1.has_data == 1 && g_d0.has_data == 0 && g_d1.fd == 1 && g_d0.fd == 0,
          "  its has_data and fd reach the kind-1 table only");
    check(!strcmp(po, "d1-peer") && cut == 0 && g_d1.cut == 1 && g_d0.cut == 0,
          "  its peer and its cut come from the kind-1 table and mux");
    check(sh == -1 && g_d0.set_host == 0, "  a kind-1 table without set_host refuses a host, the kind-0 one is not asked");
    check(!strncmp(dsc, "d1-node", 7) && !strcmp(pe, "d1-peer") && g_d0.describe == 0 && g_d0.peer == 0,
          "  the active kind-1 node is described and named by its own table");
    conn_drop(c);
    unsigned char *a = calloc(1, g_pl_ops.sess_size), *b = calloc(1, g_pl_ops.sess_size);
    if (a && b) {
        g_pl_ops.clear(a);
        g_pl_ops.clear(b);
        pool_flow_open_on(a, 0, &k, 0, 0, NULL);
        pool_flow_open_on(b, 0, &k, 0, 0, NULL);
        k_zero();
        g_pl_ops.take(a, b);
        check(g_d1.take == 1 && g_d0.take == 0, "  a take between two kind-1 sessions is the kind-1 table's");
        g_pl_ops.close(a);
        g_pl_ops.clear(a);
        g_pl_ops.clear(b);
    }
    free(a);
    free(b);
    k_reset();
}

static void t_a_kind_without_a_second_table_stays_kind_zero(void) {
    k_tables(0);
    memset(g_kind, 0, sizeof g_kind);
    g_kind[1] = 1;
    srv_reset();
    all_alive();
    static struct pool_proto p;
    p = (struct pool_proto){ .ops = &g_d0_ops, .kind = k_kind, .probe = f_probe, .reach = f_reach, .name = f_name };
    g_pproto = &p;
    pool_new(1, POOL_BY_CONNECTION, 2);
    g_pproto = &f_proto;
    unsigned char *buf = calloc(1, g_pl_ops.sess_size);
    if (!buf) return;
    ((struct fsess *)(buf + PL_HDR))->fd = -1;
    g_pl_ops.clear(buf);
    k_zero();
    struct flow_key k = cli_key();
    int op = pool_flow_open_on(buf, 1, &k, 0, 0, NULL);
    struct pl_sess *ps = (struct pl_sess *)buf;
    check(op == 0 && ps->kind == 0 && g_d0.flow_open == 1 && g_d1.flow_open == 0 && g_d1.clear == 0,
          "kind set, no second table: a flow to a kind-1 node opens as kind 0");
    memset(g_reach_ok, 0, sizeof g_reach_ok);
    const void *nd[2] = { &g_fn[0], &g_fn[1] };
    char ok[2];
    int err[2];
    g_reach_calls = 0;
    pool_reach_some(&p, nd, 2, 100, ok, err);
    static const int want[1] = { 0 };
    check(g_reach_calls == 1 && reach_at_are(want, 1) && ok[1] == 1, "  and reach still skips the kind-1 node");
    g_pl_ops.close(buf);
    g_pl_ops.clear(buf);
    ps->kind = 7;
    k_zero();
    int fd = g_pl_ops.fd(buf);
    g_pl_ops.clear(buf);
    int again = pool_flow_open_on(buf, 0, &k, 0, 0, NULL);
    check(fd == -1 && g_d0.fd == 1 && g_d0.clear == 1 && ps->kind == 0 && again == 0 && g_d0.flow_open == 1,
          "a kind byte the pool never wrote is read as kind 0, and the slot is kind 0 again after clear");
    g_pl_ops.close(buf);
    g_pl_ops.clear(buf);
    free(buf);
}

static int g_d0_dial_n, g_d2_dial_n, g_d2_dropped_n, g_d2_dial_rc;
static int d0_dial(const void *n, void *link, int t) {
    (void)n; (void)link; (void)t;
    g_d0_dial_n++;
    return TR_ECONNREFUSED;
}
static int d2_dial(const void *n, void *link, int t) {
    (void)n; (void)link; (void)t;
    g_d2_dial_n++;
    return g_d2_dial_rc;
}
static void d2_dropped(void *link) {
    (void)link;
    g_d2_dropped_n++;
}

static void t_a_third_kind_has_its_own_table(void) {
    k_tables(1);
    g_d0_mux.dial = d0_dial;
    g_d1_mux.dial = d2_dial;
    g_d1_mux.dropped = d2_dropped;
    g_d1_ops.caps = DC_REACH;
    memset(g_kind, 0, sizeof g_kind);
    g_kind[1] = 2;
    g_kind[2] = 1;
    k_reset();
    srv_reset();
    all_alive();
    static struct pool_proto p;
    p = (struct pool_proto){ .ops = &g_d0_ops, .alt = { NULL, &g_d1_ops }, .kind = k_kind, .probe = f_probe,
                             .reach = f_reach, .name = f_name };
    g_pproto = &p;
    pool_new(2, POOL_BY_SITE, 3);
    g_pproto = &f_proto;
    k_zero();
    unsigned char *buf = calloc(1, g_pl_ops.sess_size);
    if (!buf) return;
    ((struct fsess *)(buf + PL_HDR))->fd = -1;
    g_pl_ops.clear(buf);
    struct pl_sess *ps = (struct pl_sess *)buf;
    struct flow_key k = cli_key();
    int o2 = pool_flow_open_on(buf, 1, &k, 0, 0, NULL);
    check(o2 == 0 && ps->kind == 2 && g_d1.flow_open == 1 && g_d0.flow_open == 0,
          "a kind-2 node opens through the third table");
    g_pl_ops.close(buf);
    g_pl_ops.clear(buf);
    k_zero();
    int o1 = pool_flow_open_on(buf, 2, &k, 0, 0, NULL);
    check(o1 == 0 && ps->kind == 0 && g_d0.flow_open == 1 && g_d1.flow_open == 0,
          "  a kind with no table beside it opens as kind 0");
    g_pl_ops.close(buf);
    g_pl_ops.clear(buf);
    free(buf);
    static struct xconn x2, x0;
    x2.ref = (struct xc_ref){ &g_fn[1], -1, 0 };
    x0.ref = (struct xc_ref){ &g_fn[0], -1, 0 };
    g_d0_dial_n = g_d2_dial_n = g_d2_dropped_n = 0;
    g_d2_dial_rc = TR_ECONNREFUSED;
    int r2 = g_pl_ops.mux->dial(&g_pl, &x2, 1);
    int r0 = g_pl_ops.mux->dial(&g_pl, &x0, 1);
    check(g_d2_dial_n == 1 && g_d0_dial_n == 1 && r2 == DIAL_NOSPARE && r0 == TR_ECONNREFUSED,
          "  a link dial goes to its node's table; a table without spares answers DIAL_NOSPARE");
    g_pl_ops.mux->dropped(&x2);
    g_pl_ops.mux->dropped(&x0);
    check(g_d2_dropped_n == 1, "  a dropped link goes to its node's table");
    const void *nd[3] = { &g_fn[0], &g_fn[1], &g_fn[2] };
    char ok[3];
    int err[3];
    memset(g_reach_ok, 0, sizeof g_reach_ok);
    g_reach_calls = 0;
    pool_reach_some(&p, nd, 3, 100, ok, err);
    static const int want[2] = { 0, 1 };
    check(g_reach_calls == 1 && reach_at_are(want, 2) && ok[2] == 1,
          "  reach tries a kind whose table says DC_REACH, and still skips a kind with no table");
    k_tables(0);
    k_reset();
}

static void t_a_hysteria_flow_moves_to_a_vless_spare(void) {
    k_tables(0);
    memset(g_kind, 0, sizeof g_kind);
    g_kind[1] = 1;
    k_pool(2, POOL_BY_CONNECTION, 2);
    sh_spares(1);
    for (int i = 0; i < SPARE_MAX; i++) g_spares[i].state = SPARE_EMPTY;
    g_spare_fail_ns = 0;
    g_spare_fail_n = 0;
    g_spare_syn_ns = 0;
    g_spare_clock_ns = 7000000000000ull;
    spare_refill();
    g_spare_clock_ns += 100000000ull;
    spare_refill();
    sh_settle();
    struct flow_key k = pm_key(52041, SRV_IP);
    struct conn *c = key_link(&k);
    g_pl.slot[0].up = 0;
    int op = g_dl->ops->flow_open(g_dl->ctx, SESS(c), &k, 0, 0);
    g_pl.slot[0].up = 1;
    const struct pl_sess *s = SESS(c);
    int was1 = op == 0 && s->kind == 1 && s->node == &g_fn[1];
    k_zero();
    int took = spare_checkout(SESS(c));
    check(was1 && took == 0 && !strcmp(g_klog, "xc") && s->kind == 0 && s->node == &g_fn[0] && g_d0.clear == 1 &&
              g_d0.flow_open == 1 && g_d0.take == 1 && g_d1.take == 0,
          "by connection a kind-1 flow takes a kind-0 spare: closed and cleared as kind 1, reopened as kind 0");
    conn_drop(c);
    g_spare_clock_ns = 0;
    sh_spares(0);
    srv_reset();
}

static struct conn *k_wait_open(uint16_t sport, uint32_t dst) {
    pm_send(sport, dst, 1000, 0, TCP_SYN, NULL, 0);
    struct flow_key k = pm_key(sport, dst);
    struct conn *c = conn_find(&k);
    for (int i = 0; c && i < 3000 && !__atomic_load_n(&c->done, __ATOMIC_ACQUIRE); i++) usleep(1000);
    return c && __atomic_load_n(&c->done, __ATOMIC_ACQUIRE) ? c : NULL;
}

static void t_a_hysteria_flow_without_a_link_ends_with_its_connect_error(void) {
    k_tables(0);
    memset(g_kind, 0, sizeof g_kind);
    g_kind[1] = 1;
    k_pool(2, POOL_BY_SITE, 2);
    g_d1_connect_rc = -77;
    struct conn *c = k_wait_open(52051, 0x0971cbcbu);
    int rc = c ? c->rc : 0;
    unsigned fl = 0;
    int ended = c && conn_ready(c, &g_tun) == 1;
    pm_drain(&fl, NULL);
    check(rc == -77 && ended && (fl & TCP_RST) && g_d1.connect == 1 && g_d0.connect == 0,
          "a kind-1 flow with no link is dialled by the kind-1 connect, and its error ends the flow");
    g_d1_ops.connect = NULL;
    k_pool(2, POOL_BY_SITE, 2);
    struct conn *n = k_wait_open(52052, 0x0971cbcbu);
    int nrc = n ? n->rc : 0;
    int nended = n && conn_ready(n, &g_tun) == 1;
    pm_drain(NULL, NULL);
    check(nrc == TR_ENONODE && nended && g_d0.connect == 0,
          "  a kind-1 table without connect: the flow ends with no node, nothing is called");
    k_tables(0);
}

static void kind_part(void) {
    t_flows_follow_their_nodes_protocol();
    t_a_slot_after_a_hysteria_flow_is_a_clean_vless_session();
    t_the_stride_is_the_larger_session();
    t_mux_indexes_do_not_collide();
    t_hopping_links_take_their_fds_from_the_parked_cap();
    t_the_late_pass_combines();
    t_stop_runs_the_mux_stop_once();
    t_a_datagram_is_framed_by_its_flows_dialer();
    t_a_udp_name_avoids_nodes_that_take_none();
    t_reach_tests_only_kind_zero_nodes();
    t_spares_never_go_to_a_sharing_node();
    t_seen_counts_shared_link_failures();
    t_a_dead_slot_refuses_a_hysteria_flow_at_once();
    t_every_session_call_follows_the_flows_kind();
    t_a_kind_without_a_second_table_stays_kind_zero();
    t_a_third_kind_has_its_own_table();
    t_a_hysteria_flow_moves_to_a_vless_spare();
    t_a_hysteria_flow_without_a_link_ends_with_its_connect_error();
    k_reset();
    g_pproto = &f_proto;
}

static void t_gso_tail_without_fd_readiness(void) {
    int sp[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, sp) != 0) {
        check(0, "GSO tail: create fake device");
        return;
    }
    struct tun_dev tun = { .fd = sp[0], .gso = 1, .rx_gso = 1 };
    struct tun_dev writer = { .fd = sp[1], .gso = 1 };
    static struct loop loop;
    unsigned char header[TUN_HDR_LEN], payload[(TUN_DRAIN_MAX + 1) * 64] = {0};

    if (loop_open(&loop, &tun, 0) != 0) {
        check(0, "GSO tail: open loop");
        goto close_pair;
    }
    tcp_hdr_build(header, htonl(0xc0000201), htonl(0xc6336407), 5000, 443,
                  1, 0, 0, sizeof payload, 65535, 1);
    check(tun_write_data(&writer, header, payload, sizeof payload, 64) == 0,
          "GSO tail: inject one aggregate");
    check(loop_turn(&loop, 0) == 0 && loop.tun.seg_i == TUN_DRAIN_MAX,
          "GSO tail: first turn respects the packet budget");
    struct pollfd device = { .fd = sp[0], .events = POLLIN };
    check(poll(&device, 1, 0) == 0, "GSO tail: kernel descriptor is already empty");
    check(loop_turn(&loop, 0) == 0 && loop.tun.seg_i == loop.tun.seg_n,
          "GSO tail: next turn processes the last segment without new traffic");

    free(loop.tun.rx);
    loop_close(&loop);
    g_tun_backlog = 0;
close_pair:
    close(sp[0]);
    close(sp[1]);
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IOLBF, 0);       /* a crash or a hang keeps the checks printed so far */
    int sp[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sp) != 0 || pipe(g_sess_pipe) != 0) return 2;
    if (write(g_sess_pipe[1], "x", 1) != 1) return 2;
    memset(&g_tun, 0, sizeof(g_tun));
    g_tun.fd = sp[0];
    g_dev_peer = sp[1];
    snprintf(g_node.uuid, sizeof(g_node.uuid), "8f7d3b1a-2c4e-4f60-9a81-b5d7e6c30124");
    snprintf(g_node.host, sizeof(g_node.host), "stand");
    /* What stack_run does before the threads: the dialer and the session stride. The spare pool
     * is off, so stack_setup allocates nothing for it. */
    g_spare_want = 0;
    stack_setup(&g_dial);
    if (conn_table_init() != 0) return 2;
    g_now_ns = now_ns();
    g_now_s = (time_t)(g_now_ns / 1000000000ull);

    if (argc == 2 && !strcmp(argv[1], "--worker-handoffs")) {
        if (fake_listener_open() != 0) {
            check(0, "fixture: loopback listener failed");
            return g_fail;
        }
        sock_part(1);
        return g_fail;
    }

    t_gso_tail_without_fd_readiness();
    t_no_connectors();
    t_v4_and_v6_keys_differ();
    t_sendagain_window();
    t_sendagain_retry();
    t_sendagain_eof();
    t_out_of_order_dupack();
    for (int v6 = 0; v6 < 2; v6++) {
        t_ooo_sack_ack(v6);
        t_ooo_no_sack_client(v6);
        t_ooo_ack_with_data(v6);
        t_ooo_fin(v6);
        t_ooo_refused(v6);
        t_ooo_fill_refused(v6);
        t_ooo_node_lost(v6);
        t_ooo_srv_closed(v6);
        t_ooo_redial(v6);
        t_ooo_overlap(v6);
        t_ooo_wrap(v6);
        t_dsack_taken(v6);
        t_dsack_gathered(v6);
        t_dsack_queued(v6);
        t_dsack_numbers(v6);
    }
    t_ooo_early();
    t_ooo_stuck();
    t_ooo_drop_frees();
    t_window_fits_queue();
    t_ooo_many();
    t_window_scale();
    t_small_download_window();
    t_small_window_ack_bounds();
    t_small_window_overlap_opens();
    t_early_window();
    t_early_window_rows();
    t_release_last_sleep();
    t_finish_keeps_the_eventfd_of_a_stuck_dial();
    t_bad_uuid();
    t_send_refused();
    t_from_key_quotes_addresses_and_ports();
    t_dns_evict();
    t_spare_slot();
    t_silence_on_both_links();
    t_spare_churn();
    t_host_is_atyp_domain();
    t_no_host_stays_ipv4();
    t_host_is_cleared_on_reuse();
    t_pin_carries_the_host();
    t_room_covers_a_long_host();
    t_room_vision_reserve();
    t_long_host_refused();
    t_host_needs_set_host();
    t_pool_passes_a_client_fin();
    t_udp_early_bounds();
    t_udp_refuse_answers_icmp();
    t_icmp6_unreach_matches_hand_built();
    t_icmp6_skips_multicast_and_unspecified();
    t_icmp6_caps_reply_at_1280();
    t_icmp6_rate_bucket();
    t_udp6_refused_by_cap();
    t_udp6_refused_by_address_costs_no_token();
    t_v6_non_udp_gets_no_v4_icmp();
    t_server_first();
    t_server_first_from_ready();
    t_server_first_early_twin();
    t_server_first_early_refused();
    t_server_first_srv_closed();
    t_room_window();
    t_node_closed_with_no_room_opens_the_window();
    t_gather();
    t_client_fin_reaches_the_dialer();
    t_drain_waits_for_the_dialers_fin();
    t_a_half_closed_client_waits_for_its_answer();
    t_up_cut();
    t_up_cut_partial();
    t_up_cut_resend_whole();
    t_up_cut_resend_wrap();
    t_up_cut_resend_early();
    t_up_cut_fatal();
    t_up_whole_packet_up();
    t_first_write_as_xray();
    t_first_write_cut_per_piece();
    t_first_write_room();
    t_first_write_second_refused();
    t_first_write_room_edge();
    t_first_write_room_grpc();
    t_up_write_size();
    t_vision_switch_up();
    t_splice_default();
    t_tcp_workers_default();
    t_tcp_pick();
    t_tcp_close_fence();
    t_tcp_retire_counts_queued();
    t_tcp_fd_split();
    t_tcp_retire_keeps_pending();
    t_kernel_tcp_pair();
    t_sock_pair();
    t_vision_pair_ready();
    t_vision_raw_ready();
    t_vision_raw_half_close(1);
    t_vision_raw_half_close(2);
    t_vision_raw_half_close(0);
    t_vision_filter_up_after_padding();
    t_send_refused_whole();
    t_wait_for_the_socket();
    t_vision_filter_down_slices();
    t_vision_filter_down_xudp();
    t_vision_xudp_up();
    t_up_cut_grpc_room();
    t_stop_resets();
    t_stop_wakes_the_loop();
    t_due_wakes_loop();
    t_due_after_read();
    t_due_writable();
    t_due_fatal();
    t_server_first_wakes_loop();
    t_server_first_due_at_sleep();
    t_server_first_again_no_spin();
    t_room_held();
    t_ipid_seq();
    t_ipid_gso();
    t_ipid_exact();
    t_worker_ids();
    if (stack_part() != 0) check(0, "fixture: loopback listener failed");
    sock_part(0);
    kind_part();

    printf(g_fail ? "\ntunnelmatch: FAIL\n" : "\nall checks passed\n");
    return g_fail;
}
