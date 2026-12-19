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
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "unit.h"
#include "dsy-hello.h"
#include "../src/desync/dsypolicy.h"
#undef POLICY_HOSTKEY_MAX
#undef POLICY_FORMAT_MAX_STATS
#undef POLICY_SNAPSHOT_CAP
#include "../src/desync/dsypolicy_io.h"
#include "../src/desync/dsypolicy_rt.h"
#include "../src/desync/dsydial.h"
#include "../src/desync/dsylearn.h"
#include "../src/desync/dsymem.h"
#include "../src/desync2/d2.h"
#include "../src/desync2/d2caps.h"
#include "../src/desync2/d2engine.h"
#include "../src/desync2/d2io.h"
#include "../src/desync2/d2policy_adapter.h"
#include "../src/desync2/d2pool.h"
#include "../src/desync2/d2raw.h"
#include "../src/desync2/d2registry.h"
#include "../src/control.h"
#include "../src/lib/scrypto.h"
#include "firc/policy_file.h"

#ifndef D2_TEST_FIXTURE_DIR
#define D2_TEST_FIXTURE_DIR "tests/fixtures"
#endif
#ifndef D2_TLSREC_FIXTURE
#define D2_TLSREC_FIXTURE "tests/desync2/fixtures/d2_tlsrec.snap"
#endif

/* ---- learner / crypto / socket-mark stubs (dsypolicy_rt + dsydial) ------- */

int dsylearn_start(struct dsy_mem *mem, uint32_t mark) { (void)mem; (void)mark; return 0; }
void dsylearn_stop(void) {}
int dsylearn_submit(enum dsy_proto p, const char *name, const uint8_t addr[4], uint16_t port,
                    uint64_t now_ms) {
    (void)p; (void)name; (void)addr; (void)port; (void)now_ms;
    return 0;
}
bool dsylearn_epoch(struct dsy_mem *m, const char *token) { (void)m; (void)token; return false; }
void dsylearn_clear(struct dsy_mem *m) { (void)m; }
void dsylearn_fallback_down(void) {}
int dsylearn_via(enum dsy_proto p, const char *name, uint64_t now_ms, bool *learning,
                 uint64_t *retry_at_wall) {
    (void)p; (void)name; (void)now_ms;
    if (learning) *learning = false;
    if (retry_at_wall) *retry_at_wall = 0;
    return 0;
}
size_t dsylearn_take_changed(struct dsyl_changed *out, size_t cap) {
    (void)out; (void)cap;
    return 0;
}
size_t dsylearn_card(struct dsy_mem *m, struct dsy_top *out, size_t cap, size_t mem_cap,
                     uint64_t now_s) {
    (void)m; (void)out; (void)cap; (void)mem_cap; (void)now_s;
    return 0;
}
int dsylearn_start_provider(const struct dsyl_provider *prov, uint32_t mark) {
    (void)prov; (void)mark;
    return 0;
}
int dsylearn_configure_provider(const struct dsyl_provider *prov, uint32_t mark) {
    (void)prov; (void)mark;
    return 0;
}
int dsylearn_submit_probe(enum dsy_proto p, const char *name, const uint8_t addr[4],
                          uint16_t port, uint64_t now_ms) {
    (void)p; (void)name; (void)addr; (void)port; (void)now_ms;
    return 0;
}
int dsylearn_policy_epoch(int (*bump)(void *ud), void *ud) {
    return bump ? bump(ud) : 0;
}
int dsylearn_policy_clear(int (*wipe)(void *ud), void *ud) {
    return wipe ? wipe(ud) : -1;
}

int tr_sock_prepare(int fd) { (void)fd; return 0; }

int dsyl_tls_verdict(const uint8_t *p, size_t n, const char **reason) {
    if (n < 6) return 0;
    if (p[0] == 0x16 && p[1] == 0x03 && p[5] == 0x02) return 1;
    *reason = p[0] == 0x15 ? "alert" : "bad";
    return -1;
}

size_t sc_aead_key_len(enum sc_aead_alg a) { (void)a; return 16; }
int sc_aead_setkey(struct sc_aead *k, enum sc_aead_alg a, const unsigned char *key) {
    (void)k; (void)a; (void)key;
    return -1;
}
void sc_aead_free(struct sc_aead *k) { (void)k; }
int sc_aead_seal(struct sc_aead *k, const unsigned char nonce[12], const void *aad, size_t aad_n,
                 unsigned char *buf, size_t n, unsigned char tag[16]) {
    (void)k; (void)nonce; (void)aad; (void)aad_n; (void)buf; (void)n; (void)tag;
    return -1;
}
int sc_aead_open(struct sc_aead *k, const unsigned char nonce[12], const void *aad, size_t aad_n,
                 unsigned char *buf, size_t n, const unsigned char tag[16]) {
    (void)k; (void)nonce; (void)aad; (void)aad_n; (void)buf; (void)n; (void)tag;
    return -1;
}
void sc_wipe(void *p, size_t n) { if (p) memset(p, 0, n); }
int sc_hkdf_extract(enum sc_hash h, const void *salt, size_t salt_n, const void *ikm, size_t ikm_n,
                    unsigned char *prk) {
    (void)h; (void)salt; (void)salt_n; (void)ikm; (void)ikm_n; (void)prk;
    return -1;
}
int sc_hkdf_expand(enum sc_hash h, const void *prk, size_t prk_n, const void *info, size_t info_n,
                   unsigned char *out, size_t out_n) {
    (void)h; (void)prk; (void)prk_n; (void)info; (void)info_n; (void)out; (void)out_n;
    return -1;
}
int sc_aes_block(const unsigned char *key, size_t key_n, int decrypt, const unsigned char in[16],
                 unsigned char out[16]) {
    (void)key; (void)key_n; (void)decrypt; (void)in; (void)out;
    return -1;
}

/* ---- tiny deterministic raw-ops fake (attrs/repair/raw socket) ----------- */

#define TR_RAW_FD_BASE 5000

typedef struct traw_state {
    int fail_getsockname;
    int sndbuf_current;
    int sndbuf_set_calls;
    int sndbuf_get_calls;
    int sndbuf_restore_bad;
    int socket_calls;
    int next_fd;
    int close_calls;
    int sendto_calls;
    int write_calls;
    int recv_calls;
    int repair_on_calls;
    int nowp_calls;
    int off_zero_calls;
    int queue_sel_calls;
    int seq_calls;
    int hdrincl_calls;
    int mark_calls;
    int binddev_calls;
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

static int traw_close(int fd) {
    (void)fd;
    traw.close_calls++;
    return 0;
}

static int traw_setsockopt(int fd, int level, int optname, const void *optval, socklen_t optlen) {
    int val = 0;
    if (optval != NULL && optlen >= (socklen_t)sizeof val) memcpy(&val, optval, sizeof val);
    if (fd >= TR_RAW_FD_BASE) {
        if (level == IPPROTO_IP && optname == IP_HDRINCL) { traw.hdrincl_calls++; return 0; }
        if (level == SOL_SOCKET && optname == SO_MARK) { traw.mark_calls++; return 0; }
#ifdef SO_BINDTODEVICE
        if (level == SOL_SOCKET && optname == SO_BINDTODEVICE) { traw.binddev_calls++; return 0; }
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
    if (level == IPPROTO_TCP && optname == TCP_REPAIR_QUEUE) {
        traw.queue_sel_calls++;
        return 0;
    }
    errno = ENOPROTOOPT;
    return -1;
}

static int traw_getsockopt(int fd, int level, int optname, void *optval, socklen_t *optlen) {
    (void)fd;
    if (optval == NULL || optlen == NULL) { errno = EINVAL; return -1; }
    if (level == SOL_SOCKET && optname == SO_SNDBUF) {
        traw.sndbuf_get_calls++;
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
        uint32_t seq = traw.seq_calls == 1 ? traw.snd_nxt : traw.rcv_nxt;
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
    traw.recv_calls++;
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

/* ---- injectable d2_io wrapper (syscall forwarding + fault/order watch) --- */

typedef struct tio_state {
    const d2_io_ops_t *base;
    int fail_send_errno;
    int fail_send_left;
    int sends;
    int closes;
    int shutdowns;
    int setsockopts;
    int recvs;
    int leases_at_close;
    int last_close_fd;
    int last_close_rc;
    d2_lease_ledger_t *watch;
} tio_state_t;

static tio_state_t tio;

static void tio_reset(const d2_io_ops_t *base) {
    memset(&tio, 0, sizeof tio);
    tio.base = base != NULL ? base : &d2_io_sys;
    tio.leases_at_close = -1;
    tio.last_close_fd = -1;
    tio.last_close_rc = -1;
}

static ssize_t tio_read(int fd, void *buf, size_t cap) {
    return tio.base->read != NULL ? tio.base->read(fd, buf, cap) : read(fd, buf, cap);
}

static int tio_close(int fd) {
    if (tio.watch != NULL) tio.leases_at_close = (int)tio.watch->leases_used;
    tio.last_close_fd = fd;
    tio.closes++;
    int rc = tio.base->close != NULL ? tio.base->close(fd) : close(fd);
    tio.last_close_rc = rc;
    return rc;
}

static ssize_t tio_send(int fd, const void *buf, size_t len, int flags) {
    tio.sends++;
    if (tio.fail_send_errno != 0 && tio.fail_send_left > 0) {
        tio.fail_send_left--;
        errno = tio.fail_send_errno;
        return -1;
    }
    return tio.base->send(fd, buf, len, flags);
}

static ssize_t tio_recv(int fd, void *buf, size_t len, int flags) {
    tio.recvs++;
    return tio.base->recv(fd, buf, len, flags);
}

static int tio_shutdown(int fd, int how) {
    tio.shutdowns++;
    return tio.base->shutdown != NULL ? tio.base->shutdown(fd, how) : shutdown(fd, how);
}

static int tio_setsockopt(int fd, int level, int optname, const void *optval, socklen_t optlen) {
    tio.setsockopts++;
    return tio.base->setsockopt(fd, level, optname, optval, optlen);
}

static int tio_getsockopt(int fd, int level, int optname, void *optval, socklen_t *optlen) {
    return tio.base->getsockopt != NULL
               ? tio.base->getsockopt(fd, level, optname, optval, optlen)
               : getsockopt(fd, level, optname, optval, optlen);
}

static const d2_io_ops_t g_tio_ops = {
    .read = tio_read,
    .close = tio_close,
    .send = tio_send,
    .recv = tio_recv,
    .shutdown = tio_shutdown,
    .setsockopt = tio_setsockopt,
    .getsockopt = tio_getsockopt,
};

/* ---- harness -------------------------------------------------------------- */

enum scenario {
    SC_D2_WIN_LOSS = 1,
    SC_D2_POST,
    SC_D2_NA_NEXT,
    SC_D2_LOCAL_CLEAN,
    SC_D2_TRANSPORT_RETRY,
    SC_D2_NO_POST_REPLAY,
    SC_D2_RAW_LEASE,
    SC_D2_STALE_ACTIVE,
    SC_D2_STALE_VERDICT,
    SC_D2_POOL_FULL,
    SC_D2_FIN,
    SC_D2_FIN_APPLIED,
    SC_D2_FIN_RETRY,
    SC_D2_FIN_NA_POST
};

static enum scenario g_sc;

static uint8_t *read_fixture(const char *path, size_t *len_out) {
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
    if (bind(fd, (struct sockaddr *)&a, sizeof a) != 0 || listen(fd, 8) != 0) {
        close(fd);
        return -1;
    }
    socklen_t sl = sizeof a;
    if (getsockname(fd, (struct sockaddr *)&a, &sl) != 0) {
        close(fd);
        return -1;
    }
    *port_out = ntohs(a.sin_port);
    return fd;
}

static int accept_timeout(int lfd, uint16_t port) {
    int seen = 0;
    for (int tries = 0; tries < 200; tries++) {
        struct pollfd p = { .fd = lfd, .events = POLLIN };
        int pr = poll(&p, 1, 20);
        if (pr > 0 && (p.revents & POLLIN)) {
            struct sockaddr_in a;
            socklen_t sl = sizeof a;
            int cfd = accept(lfd, (struct sockaddr *)&a, &sl);
            if (cfd >= 0) {
                if (ntohs(a.sin_port) == 0) { /* keep unused */ }
                struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
                (void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
                return cfd;
            }
        }
        (void)seen;
        (void)port;
    }
    return -1;
}

static void set_flow_key(struct flow_key *k, uint16_t port) {
    memset(k, 0, sizeof *k);
    k->dst.b[0] = 127;
    k->dst.b[3] = 1;
    k->sport = 40000;
    k->dport = port;
    k->proto = 6;
    k->v6 = 0;
}

static int recv_full(int fd, uint8_t *buf, size_t n) {
    size_t got = 0;
    while (got < n) {
        ssize_t r = recv(fd, buf + got, n - got, 0);
        if (r <= 0) return -1;
        got += (size_t)r;
    }
    return 0;
}

static int send_full(int fd, const void *buf, size_t n) {
    const uint8_t *p = buf;
    size_t off = 0;
    while (off < n) {
        ssize_t w = send(fd, p + off, n - off, 0);
        if (w <= 0) return -1;
        off += (size_t)w;
    }
    return 0;
}

static int drive_due(const struct dialer_ops *ops, void *sess, uint64_t now_ms, int *next_out) {
    for (int i = 0; i < 16; i++) {
        int next = -1;
        int rc = ops->due(sess, now_ms, &next);
        if (next_out != NULL) *next_out = next;
        if (rc != SEND_OK) return rc;
        if (next != 0) return SEND_OK;
    }
    return SEND_OK;
}

static int read_some(const struct dialer_ops *ops, const void *ctx, void *sess,
                     unsigned char *buf, size_t cap, const unsigned char **data_out) {
    const unsigned char *data = NULL;
    size_t got = 0;
    for (int i = 0; i < 400; i++) {
        int rc = ops->read(sess, buf, cap, &data, &got);
        if (rc != 0 || got > 0) {
            if (data_out != NULL) *data_out = data;
            return rc == 0 ? (int)got : -1000 - rc;
        }
        struct timespec ts = { 0, 2 * 1000 * 1000 };
        nanosleep(&ts, NULL);
    }
    (void)ctx;
    return 0;
}

/* The runtime saver thread may open a policy temp file right after a closed
 * fd number becomes free (notably after clear triggers a saver request), so a
 * bare fcntl(oldfd) check can see the reused descriptor.  Verify instead that
 * the injected close path closed exactly oldfd successfully and cleared the
 * session's fd. */
static int fd_closed_via_tio(const struct dialer_ops *ops, const void *sess, int fd, int closes_before) {
    return tio.closes == closes_before + 1 && tio.last_close_fd == fd && tio.last_close_rc == 0 &&
           ops->fd(sess) == -1;
}

static size_t count_d2_rows(struct dsypolicy_rt *rt, uint32_t *wins, uint32_t *losses) {
    struct pol_ctx *pol = dsypolicy_rt_pol(rt);
    struct pol_mem_row rows[16];
    memset(rows, 0, sizeof rows);
    size_t n = pol_card_rows(pol, rows, 16, 16, (uint64_t)time(NULL));
    size_t found = 0;
    for (size_t i = 0; i < n; i++) {
        if (rows[i].engine == POL_ENGINE_D2 && rows[i].proto == POL_PROTO_TCP &&
            strcmp(rows[i].host, "rutracker.org") == 0) {
            found++;
            if (wins != NULL) *wins = rows[i].wins;
            if (losses != NULL) *losses = rows[i].losses;
        }
    }
    return found;
}

static int snapshot_d2_stat(struct dsypolicy_rt *rt, const char *host, uint32_t *s_out,
                            uint32_t *n_out) {
    struct pol_ctx *pol = dsypolicy_rt_pol(rt);
    const struct pol_candidate_desc *dd = pol_candidate_desc_at(pol, 71);
    if (dd == NULL) return -1;
    const struct pol_snapshot *snap = NULL;
    if (pol_snapshot_acquire(pol, &snap) != POL_OK || snap == NULL) return -1;
    char want[320];
    snprintf(want, sizeof want, "host:%s|route:", host);
    int found = 0;
    size_t ne = pol_snapshot_entry_count(snap);
    for (size_t i = 0; i < ne && !found; i++) {
        struct pol_snap_entry_info info;
        memset(&info, 0, sizeof info);
        if (pol_snapshot_entry_info(snap, i, &info) != POL_OK || info.key == NULL) continue;
        if (strcmp(info.key, want) != 0) continue;
        for (uint16_t k = 0; k < info.stats_n; k++) {
            struct pol_snap_stat st;
            memset(&st, 0, sizeof st);
            if (pol_snapshot_entry_stat(snap, i, k, &st) != POL_OK) continue;
            if (st.id_len == dd->id_len && st.id != NULL &&
                memcmp(st.id, dd->id, st.id_len) == 0) {
                if (s_out != NULL) *s_out = st.s;
                if (n_out != NULL) *n_out = st.n;
                found = 1;
                break;
            }
        }
    }
    pol_snapshot_release(pol, snap);
    return found ? 0 : -1;
}

static size_t count_d1_slot0_rows(struct dsypolicy_rt *rt, uint32_t *wins, uint32_t *losses) {
    struct pol_ctx *pol = dsypolicy_rt_pol(rt);
    struct pol_mem_row rows[16];
    memset(rows, 0, sizeof rows);
    size_t n = pol_card_rows(pol, rows, 16, 16, (uint64_t)time(NULL));
    size_t found = 0;
    for (size_t i = 0; i < n; i++) {
        if (rows[i].engine == POL_ENGINE_D1 && rows[i].has_legacy_slot == 1 &&
            rows[i].legacy_slot == 0 && strcmp(rows[i].host, "rutracker.org") == 0) {
            found++;
            if (wins != NULL) *wins = rows[i].wins;
            if (losses != NULL) *losses = rows[i].losses;
        }
    }
    return found;
}

static uint64_t mono_ms_now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static uint64_t wall_ms_now(void) {
    return (uint64_t)time(NULL) * 1000u;
}

static int wait_eof(int fd) {
    for (int i = 0; i < 100; i++) {
        uint8_t b = 0;
        ssize_t r = recv(fd, &b, 1, MSG_DONTWAIT);
        if (r == 0) return 0;
        if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
            struct timespec ts = { 0, 2 * 1000 * 1000 };
            nanosleep(&ts, NULL);
            continue;
        }
        return -1;
    }
    return -2;
}

static void check_pool_empty(struct dsypolicy_rt *rt, const char *what) {
    d2_pool_stats_t st;
    memset(&st, 0, sizeof st);
    int rc = dsypolicy_rt_d2_pool_stats(rt, &st);
    char msg[128];
    snprintf(msg, sizeof msg, "%s: pool empty and no rejects", what);
    check(msg, 1, rc == 0 && st.used_bytes == 0 && st.live_blocks == 0 &&
                      st.release_rejects == 0 && st.capacity <= D2_POOL_BYTES &&
                      st.capacity > 0);
}

static void check_ledger_clean(struct dsypolicy_rt *rt, const char *what) {
    const d2_lease_ledger_t *l = dsypolicy_rt_d2_raw_ledger(rt);
    char msg[128];
    snprintf(msg, sizeof msg, "%s: raw ledger empty/no rejects", what);
    check(msg, 1, l != NULL && l->leases_used == 0 && l->fds_used == 0 &&
                      l->bytes_used == 0 && l->lease_release_rejects == 0 &&
                      l->fd_release_rejects == 0);
}

static int scenario_win_loss(const struct dialer_ops *ops, const void *ctx, void *rtv) {
    struct dsypolicy_rt *rt = rtv;
    uint16_t port = 0;
    int lfd = make_listener(&port);
    check("winloss listener", 1, lfd >= 0);
    if (lfd < 0) return 1;
    size_t ss = ops->sess_size;
    void *sess = calloc(1, ss);
    void *dst = calloc(1, ss);
    check("winloss sessions", 1, sess != NULL && dst != NULL);
    struct flow_key k;
    set_flow_key(&k, port);

    /* Flow A: D2 applied, server replies data -> D2 win. */
    ops->clear(sess);
    check("winloss A open", 0, ops->flow_open(ctx, sess, &k, 0, 0));
    check("winloss A connect", 0, ops->connect(ctx, sess, 2));
    int cfd = accept_timeout(lfd, port);
    check("winloss A accepted", 1, cfd >= 0);
    check("winloss A send hello", SEND_OK,
          ops->send(ctx, sess, &k, 0, dsy_hello_rutracker, sizeof dsy_hello_rutracker));
    int next = -1;
    int drc = drive_due(ops, sess, mono_ms_now(), &next);
    check("winloss A due applied ok", SEND_OK, drc);
    uint8_t got[512];
    check("winloss A server receives flight once", 0,
          cfd >= 0 ? recv_full(cfd, got, sizeof dsy_hello_rutracker) : -1);
    check("winloss A server flight exact", 1,
          memcmp(got, dsy_hello_rutracker, sizeof dsy_hello_rutracker) == 0);
    static const uint8_t srv_hello[] = { 0x16, 0x03, 0x03, 0x00, 0x02, 0x02, 0x00 };
    check("winloss A server reply send", 0, send_full(cfd, srv_hello, sizeof srv_hello));
    unsigned char rbuf[256];
    const unsigned char *rd = NULL;
    int rn = read_some(ops, ctx, sess, rbuf, sizeof rbuf, &rd);
    check("winloss A read reply", (int)sizeof srv_hello, rn);
    check("winloss A reply bytes exact", 1,
          rn == (int)sizeof srv_hello && rd != NULL && memcmp(rd, srv_hello, rn) == 0);
    check_pool_empty(rt, "winloss A after application/release");
    uint32_t w = 0, l = 0;
    check("winloss A D2 row count 1", 1, (long)count_d2_rows(rt, &w, &l));
    check("winloss A D2 wins preseed+win, losses 0", 1, w == 2 && l == 0);
    ops->take(dst, sess);
    struct pol_accounting acc;
    memset(&acc, 0, sizeof acc);
    pol_accounting(dsypolicy_rt_pol(rt), &acc);
    check("winloss A take releases lease", 0, (long)acc.leases);
    ops->close(dst);
    ops->close(sess);
    if (cfd >= 0) close(cfd);

    /* Flow B: D2 still learned first; server 0x15 -> alert loss. */
    ops->clear(sess);
    check("winloss B open", 0, ops->flow_open(ctx, sess, &k, 0, 0));
    check("winloss B connect", 0, ops->connect(ctx, sess, 2));
    cfd = accept_timeout(lfd, port);
    check("winloss B accepted", 1, cfd >= 0);
    check("winloss B send hello", SEND_OK,
          ops->send(ctx, sess, &k, 0, dsy_hello_rutracker, sizeof dsy_hello_rutracker));
    drc = drive_due(ops, sess, mono_ms_now(), &next);
    check("winloss B due applied ok", SEND_OK, drc);
    check("winloss B server receives flight once", 0,
          cfd >= 0 ? recv_full(cfd, got, sizeof dsy_hello_rutracker) : -1);
    check("winloss B server flight exact", 1,
          memcmp(got, dsy_hello_rutracker, sizeof dsy_hello_rutracker) == 0);
    static const uint8_t srv_alert[] = { 0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28 };
    check("winloss B server alert send", 0, send_full(cfd, srv_alert, sizeof srv_alert));
    rn = read_some(ops, ctx, sess, rbuf, sizeof rbuf, &rd);
    check("winloss B read alert bytes", (int)sizeof srv_alert, rn);
    check("winloss B alert row wins 2 losses 1", 1,
          count_d2_rows(rt, &w, &l) == 1 && w == 2 && l == 1);
    ops->close(sess);
    check_pool_empty(rt, "winloss B close");
    check_ledger_clean(rt, "winloss B close");
    if (cfd >= 0) close(cfd);
    free(sess);
    free(dst);
    close(lfd);
    return 0;
}

static int scenario_post_reply(const struct dialer_ops *ops, const void *ctx, void *rtv) {
    struct dsypolicy_rt *rt = rtv;
    static const uint8_t post[] = "POST-FIRST-FLIGHT-DATA";
    size_t post_n = sizeof post - 1u;
    uint16_t port = 0;
    int lfd = make_listener(&port);
    check("post listener", 1, lfd >= 0);
    if (lfd < 0) return 1;
    void *sess = calloc(1, ops->sess_size);
    check("post session", 1, sess != NULL);
    struct flow_key k;
    set_flow_key(&k, port);
    ops->clear(sess);
    check("post open", 0, ops->flow_open(ctx, sess, &k, 0, 0));
    check("post connect", 0, ops->connect(ctx, sess, 2));
    int cfd = accept_timeout(lfd, port);
    check("post accepted", 1, cfd >= 0);
    check("post send hello", SEND_OK,
          ops->send(ctx, sess, &k, 0, dsy_hello_rutracker, sizeof dsy_hello_rutracker));
    /* Post-first-flight bytes must be held by the coordinator, not sent to
     * the engine/socket before POL_WIN. */
    check("post send extra held", SEND_OK,
          ops->send(ctx, sess, &k, 0, post, post_n));
    int next = -1;
    check("post due applied ok", SEND_OK, drive_due(ops, sess, mono_ms_now(), &next));
    uint8_t got[512];
    check("post server receives first flight only before reply", 0,
          cfd >= 0 ? recv_full(cfd, got, sizeof dsy_hello_rutracker) : -1);
    check("post first flight bytes exact once", 1,
          memcmp(got, dsy_hello_rutracker, sizeof dsy_hello_rutracker) == 0);
    /* Verify nothing extra arrived yet. */
    struct timeval tv = { 0, 20 * 1000 };
    (void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    uint8_t probe;
    ssize_t early = recv(cfd, &probe, 1, MSG_DONTWAIT);
    check("post no early extra bytes", 1, early < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
    static const uint8_t srv_reply[] = { 0x17, 0x03, 0x03, 0x00, 0x02, 0xaa, 0xbb };
    check("post server reply send", 0, send_full(cfd, srv_reply, sizeof srv_reply));
    unsigned char rbuf[128];
    const unsigned char *rd = NULL;
    int rn = read_some(ops, ctx, sess, rbuf, sizeof rbuf, &rd);
    check("post read reply", (int)sizeof srv_reply, rn);
    /* Stack calls due after delivering reply; post bytes flush exactly once. */
    int dn = -1;
    check("post due flush", SEND_OK, drive_due(ops, sess, mono_ms_now(), &dn));
    check("post server receives held post bytes once", 0, recv_full(cfd, got, post_n));
    check("post held bytes exact", 1, memcmp(got, post, post_n) == 0);
    check("post no duplicate flight bytes", 1,
          recv(cfd, &probe, 1, MSG_DONTWAIT) < 0 &&
              (errno == EAGAIN || errno == EWOULDBLOCK));
    uint32_t w = 0, l = 0;
    check("post D2 win recorded", 1,
          count_d2_rows(rt, &w, &l) == 1 && w == 2 && l == 0);
    ops->close(sess);
    check_pool_empty(rt, "post close");
    check_ledger_clean(rt, "post close");
    if (cfd >= 0) close(cfd);
    free(sess);
    close(lfd);
    return 0;
}

static int scenario_na_next(const struct dialer_ops *ops, const void *ctx, void *rtv) {
    struct dsypolicy_rt *rt = rtv;
    uint16_t port = 0;
    int lfd = make_listener(&port);
    check("na listener", 1, lfd >= 0);
    if (lfd < 0) return 1;
    check("na port is not 443", 1, port != 443);
    void *sess = calloc(1, ops->sess_size);
    check("na session", 1, sess != NULL);
    struct flow_key k;
    set_flow_key(&k, port);
    ops->clear(sess);
    check("na open", 0, ops->flow_open(ctx, sess, &k, 0, 0));
    check("na connect", 0, ops->connect(ctx, sess, 2));
    int cfd = accept_timeout(lfd, port);
    check("na accepted", 1, cfd >= 0);
    check("na send hello", SEND_OK,
          ops->send(ctx, sess, &k, 0, dsy_hello_rutracker, sizeof dsy_hello_rutracker));
    /* D2 tlsrec profile is port 443 only: NOT_APPLICABLE clean on untouched
     * fd, then D1 slot 0 flushes the original first flight exactly once. */
    int next = -1;
    check("na due ok", SEND_OK, drive_due(ops, sess, mono_ms_now(), &next));
    uint8_t got[512];
    check("na server receives original flight once", 0,
          cfd >= 0 ? recv_full(cfd, got, sizeof dsy_hello_rutracker) : -1);
    check("na server flight exact", 1,
          memcmp(got, dsy_hello_rutracker, sizeof dsy_hello_rutracker) == 0);
    check_pool_empty(rt, "na after clean NA release");
    uint32_t w = 0, l = 0;
    check("na D2 stats unchanged (no new stats)", 1,
          count_d2_rows(rt, &w, &l) == 1 && w == 1 && l == 0);
    check("na D1 slot0 not yet recorded", 0, (long)count_d1_slot0_rows(rt, NULL, NULL));
    static const uint8_t srv_reply[] = { 0x16, 0x03, 0x03, 0x00, 0x01, 0x02 };
    check("na server reply send", 0, send_full(cfd, srv_reply, sizeof srv_reply));
    unsigned char rbuf[128];
    const unsigned char *rd = NULL;
    int rn = read_some(ops, ctx, sess, rbuf, sizeof rbuf, &rd);
    check("na read reply after next candidate", (int)sizeof srv_reply, rn);
    check("na D1 slot0 win row", 1,
          count_d1_slot0_rows(rt, &w, &l) == 1 && w == 1 && l == 0);
    uint32_t ds = 0, dn = 0;
    check("na D2 stat still preseed win unchanged", 0, snapshot_d2_stat(rt, "rutracker.org", &ds, &dn));
    check("na D2 stat exact s=1 n=1", 1, ds == 1 && dn == 1);
    check("na accepted exactly once (same socket)", 0, accept_timeout(lfd, port) >= 0 ? -1 : 0);
    ops->close(sess);
    check_pool_empty(rt, "na close");
    check_ledger_clean(rt, "na close");
    if (cfd >= 0) close(cfd);
    free(sess);
    close(lfd);
    return 0;
}

static int scenario_local_clean(const struct dialer_ops *ops, const void *ctx, void *rtv) {
    struct dsypolicy_rt *rt = rtv;
    uint16_t port = 0;
    int lfd = make_listener(&port);
    check("local listener", 1, lfd >= 0);
    if (lfd < 0) return 1;
    void *sess = calloc(1, ops->sess_size);
    check("local session", 1, sess != NULL);
    struct flow_key k;
    set_flow_key(&k, port);
    ops->clear(sess);
    check("local open", 0, ops->flow_open(ctx, sess, &k, 0, 0));
    check("local connect", 0, ops->connect(ctx, sess, 2));
    int cfd = accept_timeout(lfd, port);
    check("local accepted", 1, cfd >= 0);
    check("local send hello", SEND_OK,
          ops->send(ctx, sess, &k, 0, dsy_hello_rutracker, sizeof dsy_hello_rutracker));
    /* Raw attrs read fails before mutation -> LOCAL_ERROR_CLEAN, no stats,
     * runtime cooldown, stream iteration stops and pristine fd passes the
     * original first flight through once. */
    int next = -1;
    check("local due ok", SEND_OK, drive_due(ops, sess, mono_ms_now(), &next));
    uint8_t got[512];
    check("local server receives original flight once", 0,
          cfd >= 0 ? recv_full(cfd, got, sizeof dsy_hello_rutracker) : -1);
    check("local server flight exact", 1,
          memcmp(got, dsy_hello_rutracker, sizeof dsy_hello_rutracker) == 0);
    uint32_t w = 0, l = 0;
    check("local D2 stats unchanged", 1,
          count_d2_rows(rt, &w, &l) == 1 && w == 1 && l == 0);
    check("local no D1 slot0 stats (iteration stopped)", 0,
          (long)count_d1_slot0_rows(rt, NULL, NULL));
    struct pol_candidate_ref d2ref;
    memset(&d2ref, 0, sizeof d2ref);
    check("local d2 ref valid", POL_OK, pol_candidate_ref_at(dsypolicy_rt_pol(rt), 71, &d2ref));
    check("local cooldown/unavailable set", 1,
          pol_is_locally_unavailable(dsypolicy_rt_pol(rt), &d2ref, wall_ms_now()));
    check_pool_empty(rt, "local after clean local error");
    static const uint8_t srv_reply[] = { 0x16, 0x03, 0x03, 0x00, 0x01, 0x02 };
    check("local server reply send", 0, send_full(cfd, srv_reply, sizeof srv_reply));
    unsigned char rbuf[128];
    const unsigned char *rd = NULL;
    check("local read reply on pristine fd", (int)sizeof srv_reply,
          read_some(ops, ctx, sess, rbuf, sizeof rbuf, &rd));
    check("local no D1 stats after reply (stopped stream)", 0,
          (long)count_d1_slot0_rows(rt, NULL, NULL));
    uint32_t ds = 0, dn = 0;
    check("local D2 stat still preseed-only", 0, snapshot_d2_stat(rt, "rutracker.org", &ds, &dn));
    check("local D2 stat exact s=1 n=1", 1, ds == 1 && dn == 1);
    ops->close(sess);
    check_pool_empty(rt, "local close");
    check_ledger_clean(rt, "local close");
    {
        struct pol_ctx *pol = dsypolicy_rt_pol(rt);
        struct pol_stream nst;
        struct pol_candidate_ref nref;
        memset(&nst, 0, sizeof nst);
        uint64_t ws = (uint64_t)time(NULL);
        check("local next stream begin", POL_OK,
              pol_stream_begin(pol, POL_PROTO_TCP, "rutracker.org", ws, 0, 0, NULL, 0, &nst));
        int nrc = pol_stream_next(pol, &nst, &nref, ws);
        const struct pol_candidate_desc *nd = nrc == 1 ? pol_candidate_desc_at(pol, nref.index) : NULL;
        check("local cooled D2 skipped on next stream", 1,
              nrc == 1 && nd != NULL && nd->engine == POL_ENGINE_D1);
        pol_stream_end(pol, &nst);
    }
    if (cfd >= 0) close(cfd);
    free(sess);
    close(lfd);
    return 0;
}

static int scenario_transport_retry(const struct dialer_ops *ops, const void *ctx, void *rtv) {
    struct dsypolicy_rt *rt = rtv;
    uint16_t port = 0;
    int lfd = make_listener(&port);
    check("retry listener", 1, lfd >= 0);
    if (lfd < 0) return 1;
    void *sess = calloc(1, ops->sess_size);
    check("retry session", 1, sess != NULL);
    struct flow_key k;
    set_flow_key(&k, port);
    ops->clear(sess);
    check("retry open", 0, ops->flow_open(ctx, sess, &k, 0, 0));
    check("retry connect", 0, ops->connect(ctx, sess, 2));
    int oldfd = ops->fd(sess);
    int cfd1 = accept_timeout(lfd, port);
    check("retry accepted first conn", 1, cfd1 >= 0 && oldfd >= 0);
    check("retry send hello", SEND_OK,
          ops->send(ctx, sess, &k, 0, dsy_hello_rutracker, sizeof dsy_hello_rutracker));
    int next = -1;
    int closes0 = tio.closes;
    int drc = ops->due(sess, mono_ms_now(), &next);
    check("retry due directly requests redial", SEND_REDIAL, drc);
    check("retry mutated old fd closed", 1, fd_closed_via_tio(ops, sess, oldfd, closes0));
    uint32_t w = 0, l = 0;
    check("retry D2 row wins1 losses1", 1,
          count_d2_rows(rt, &w, &l) == 1 && w == 1 && l == 1);
    check_pool_empty(rt, "retry after transport failure");
    check("retry second connect", 0, ops->connect(ctx, sess, 2));
    int cfd2 = accept_timeout(lfd, port);
    check("retry accepted second conn", 1, cfd2 >= 0);
    uint8_t got[512];
    check("retry server receives saved flight on new conn", 0,
          cfd2 >= 0 ? recv_full(cfd2, got, sizeof dsy_hello_rutracker) : -1);
    check("retry new conn flight exact", 1,
          memcmp(got, dsy_hello_rutracker, sizeof dsy_hello_rutracker) == 0);
    static const uint8_t srv_reply[] = { 0x16, 0x03, 0x03, 0x00, 0x01, 0x02 };
    check("retry server reply send", 0, send_full(cfd2, srv_reply, sizeof srv_reply));
    unsigned char rbuf[128];
    const unsigned char *rd = NULL;
    int rn = read_some(ops, ctx, sess, rbuf, sizeof rbuf, &rd);
    check("retry next candidate read reply", (int)sizeof srv_reply, rn);
    check("retry D1 slot0 win on new conn", 1,
          count_d1_slot0_rows(rt, &w, &l) == 1 && w == 1 && l == 0);
    ops->close(sess);
    check_pool_empty(rt, "retry close");
    check_ledger_clean(rt, "retry close");
    if (cfd1 >= 0) close(cfd1);
    if (cfd2 >= 0) close(cfd2);
    free(sess);
    close(lfd);
    return 0;
}

static int scenario_no_post_replay(const struct dialer_ops *ops, const void *ctx, void *rtv) {
    struct dsypolicy_rt *rt = rtv;
    static const uint8_t post[] = "EXTRA-POST-DATA";
    uint16_t port = 0;
    int lfd = make_listener(&port);
    check("noreplay listener", 1, lfd >= 0);
    if (lfd < 0) return 1;
    void *sess = calloc(1, ops->sess_size);
    check("noreplay session", 1, sess != NULL);
    struct flow_key k;
    set_flow_key(&k, port);
    ops->clear(sess);
    check("noreplay open", 0, ops->flow_open(ctx, sess, &k, 0, 0));
    check("noreplay connect", 0, ops->connect(ctx, sess, 2));
    int oldfd = ops->fd(sess);
    int cfd1 = accept_timeout(lfd, port);
    check("noreplay accepted first conn", 1, cfd1 >= 0 && oldfd >= 0);
    check("noreplay send hello", SEND_OK,
          ops->send(ctx, sess, &k, 0, dsy_hello_rutracker, sizeof dsy_hello_rutracker));
    check("noreplay send post bytes buffered", SEND_OK,
          ops->send(ctx, sess, &k, 0, post, sizeof post - 1u));
    int next = -1;
    int closes0 = tio.closes;
    int drc = drive_due(ops, sess, mono_ms_now(), &next);
    check("noreplay transport failure stops without retry", SEND_FATAL, drc);
    check("noreplay mutated fd closed", 1, fd_closed_via_tio(ops, sess, oldfd, closes0));
    check("noreplay session fd invalid", -1, ops->fd(sess));
    check("noreplay no second connect accepted", 0,
          accept_timeout(lfd, port) >= 0 ? -1 : 0);
    uint32_t w = 0, l = 0;
    check("noreplay loss recorded wins1 losses1", 1,
          count_d2_rows(rt, &w, &l) == 1 && w == 1 && l == 1);
    check_pool_empty(rt, "noreplay after abort");
    ops->close(sess);
    check_pool_empty(rt, "noreplay close");
    check_ledger_clean(rt, "noreplay close");
    if (cfd1 >= 0) close(cfd1);
    free(sess);
    close(lfd);
    return 0;
}

static int scenario_raw_lease(const struct dialer_ops *ops, const void *ctx, void *rtv) {
    struct dsypolicy_rt *rt = rtv;
    uint16_t port = 0;
    int lfd = make_listener(&port);
    check("rawlease listener", 1, lfd >= 0);
    if (lfd < 0) return 1;
    void *sess = calloc(1, ops->sess_size);
    check("rawlease session", 1, sess != NULL);
    struct flow_key k;
    set_flow_key(&k, port);
    ops->clear(sess);
    check("rawlease open", 0, ops->flow_open(ctx, sess, &k, 0, 0));
    check("rawlease connect", 0, ops->connect(ctx, sess, 2));
    int cfd = accept_timeout(lfd, port);
    check("rawlease accepted", 1, cfd >= 0);
    check("rawlease send hello", SEND_OK,
          ops->send(ctx, sess, &k, 0, dsy_hello_rutracker, sizeof dsy_hello_rutracker));
    int next = -1;
    int drc = drive_due(ops, sess, mono_ms_now(), &next);
    check("rawlease due applied ok", SEND_OK, drc);
    check("rawlease fake raw executed raw repair/frames", 1,
          traw.repair_on_calls == 1 && traw.nowp_calls == 1 && traw.off_zero_calls == 0 &&
              traw.sendto_calls >= 4 && traw.write_calls == 1);
    check_pool_empty(rt, "rawlease after applied attempt release");
    d2_lease_ledger_t *led = dsypolicy_rt_d2_raw_ledger(rt);
    check("rawlease unconfirmed restore keeps token in session", 1,
          led != NULL && led->leases_used == 1 && led->bytes_used == sizeof dsy_hello_rutracker &&
              led->lease_acquires == 1 && led->lease_releases == 0 &&
              led->lease_release_rejects == 0);
    static const uint8_t srv_reply[] = { 0x16, 0x03, 0x03, 0x00, 0x01, 0x02 };
    check("rawlease server reply send", 0, send_full(cfd, srv_reply, sizeof srv_reply));
    unsigned char rbuf[128];
    const unsigned char *rd = NULL;
    int rn = read_some(ops, ctx, sess, rbuf, sizeof rbuf, &rd);
    check("rawlease read reply/win", (int)sizeof srv_reply, rn);
    check("rawlease token still held while fd open", 1,
          led->leases_used == 1 && led->bytes_used == sizeof dsy_hello_rutracker);
    uint32_t w = 0, l = 0;
    check("rawlease D2 win recorded", 1,
          count_d2_rows(rt, &w, &l) == 1 && w == 2 && l == 0);
    /* Close path: TCP fd close strictly before raw lease release, once. */
    ops->close(sess);
    check("rawlease fd closed before lease release", 1,
          tio.closes == 1 && tio.leases_at_close == 1);
    check("rawlease lease released exactly once after close", 1,
          led->leases_used == 0 && led->bytes_used == 0 && led->lease_releases == 1 &&
              led->lease_release_rejects == 0);
    ops->close(sess); /* idempotent close */
    check("rawlease idempotent close keeps ledger clean", 1,
          tio.closes == 1 && led->lease_releases == 1 && led->lease_release_rejects == 0);
    check_pool_empty(rt, "rawlease close");
    check_ledger_clean(rt, "rawlease close");
    if (cfd >= 0) close(cfd);

    /* Second flow: take() moves the fd and compact raw lease token to dst;
     * the token stays held until dst's fd is closed. */
    void *sess2 = calloc(1, ops->sess_size);
    void *dst = calloc(1, ops->sess_size);
    check("rawlease take sessions", 1, sess2 != NULL && dst != NULL);
    ops->clear(sess2);
    check("rawlease take open", 0, ops->flow_open(ctx, sess2, &k, 0, 0));
    check("rawlease take connect", 0, ops->connect(ctx, sess2, 2));
    int cfd2 = accept_timeout(lfd, port);
    check("rawlease take accepted", 1, cfd2 >= 0);
    check("rawlease take send hello", SEND_OK,
          ops->send(ctx, sess2, &k, 0, dsy_hello_rutracker, sizeof dsy_hello_rutracker));
    check("rawlease take due applied", SEND_OK,
          drive_due(ops, sess2, mono_ms_now(), &next));
    check("rawlease take token held before take", 1,
          led->leases_used == 1 && led->bytes_used == sizeof dsy_hello_rutracker);
    ops->take(dst, sess2);
    check("rawlease take keeps token until fd close", 1,
          led->leases_used == 1 && led->lease_releases == 1 && ops->fd(sess2) == -1 &&
              ops->fd(dst) >= 0);
    int closes_before = tio.closes;
    ops->close(dst);
    check("rawlease take dst close frees token after fd close", 1,
          tio.closes == closes_before + 1 && tio.leases_at_close == 1 &&
              led->leases_used == 0 && led->bytes_used == 0 && led->lease_releases == 2 &&
              led->lease_release_rejects == 0);
    ops->close(sess2);
    check("rawlease take src close idempotent", 1,
          tio.closes == closes_before + 1 && led->lease_releases == 2 &&
              led->lease_release_rejects == 0);

    /* Third flow: clear() on a session holding an active raw lease token
     * closes the TCP fd first, releases the token exactly once and drops the
     * policy stream lease. */
    void *sess3 = calloc(1, ops->sess_size);
    check("rawlease clear session", 1, sess3 != NULL);
    ops->clear(sess3);
    check("rawlease clear open", 0, ops->flow_open(ctx, sess3, &k, 0, 0));
    check("rawlease clear connect", 0, ops->connect(ctx, sess3, 2));
    int cfd3 = accept_timeout(lfd, port);
    check("rawlease clear accepted", 1, cfd3 >= 0);
    check("rawlease clear send hello", SEND_OK,
          ops->send(ctx, sess3, &k, 0, dsy_hello_rutracker, sizeof dsy_hello_rutracker));
    check("rawlease clear due applied", SEND_OK,
          drive_due(ops, sess3, mono_ms_now(), &next));
    check("rawlease clear token held before clear", 1,
          led->leases_used == 1 && led->bytes_used == sizeof dsy_hello_rutracker);
    closes_before = tio.closes;
    int old_fd3 = ops->fd(sess3);
    ops->clear(sess3);
    check("rawlease clear closes fd before releasing token", 1,
          old_fd3 >= 0 && fd_closed_via_tio(ops, sess3, old_fd3, closes_before) &&
              tio.leases_at_close == 1 && led->leases_used == 0 && led->bytes_used == 0 &&
              led->lease_releases == 3 && led->lease_release_rejects == 0);
    struct pol_accounting acc;
    memset(&acc, 0, sizeof acc);
    pol_accounting(dsypolicy_rt_pol(rt), &acc);
    check("rawlease clear releases policy stream lease", 0, (long)acc.leases);
    ops->close(sess3);
    ops->clear(sess3);
    check("rawlease clear/close idempotent", 1,
          led->lease_releases == 3 && led->lease_release_rejects == 0 &&
              tio.closes == closes_before + 1);
    free(sess2);
    free(dst);
    free(sess3);
    if (cfd2 >= 0) close(cfd2);
    if (cfd3 >= 0) close(cfd3);
    free(sess);
    close(lfd);
    return 0;
}

static int scenario_stale_active(const struct dialer_ops *ops, const void *ctx, void *rtv) {
    struct dsypolicy_rt *rt = rtv;
    uint16_t port = 0;
    int lfd = make_listener(&port);
    check("staleA listener", 1, lfd >= 0);
    if (lfd < 0) return 1;
    void *sess = calloc(1, ops->sess_size);
    struct flow_key k;
    set_flow_key(&k, port);
    ops->clear(sess);
    check("staleA open", 0, ops->flow_open(ctx, sess, &k, 0, 0));
    check("staleA connect", 0, ops->connect(ctx, sess, 2));
    int oldfd = ops->fd(sess);
    int cfd = accept_timeout(lfd, port);
    check("staleA accepted", 1, cfd >= 0 && oldfd >= 0);
    check("staleA send hello", SEND_OK,
          ops->send(ctx, sess, &k, 0, dsy_hello_rutracker, sizeof dsy_hello_rutracker));
    int closes0 = tio.closes;
    uint32_t cg = 0;
    check("staleA clear bumps generation", POL_OK,
          pol_clear_begin(dsypolicy_rt_pol(rt), &cg));
    int next = -1;
    int drc = drive_due(ops, sess, mono_ms_now(), &next);
    check("staleA due abort fatal", SEND_FATAL, drc);
    check("staleA mutated/open attempt fd closed without writes", 1,
          fd_closed_via_tio(ops, sess, oldfd, closes0));
    uint8_t probe = 0;
    ssize_t rd = cfd >= 0 ? recv(cfd, &probe, 1, MSG_DONTWAIT) : 0;
    check("staleA server received no strategy bytes", 1, rd <= 0);
    check_pool_empty(rt, "staleA cancel");
    struct pol_accounting acc;
    memset(&acc, 0, sizeof acc);
    pol_accounting(dsypolicy_rt_pol(rt), &acc);
    check("staleA lease released once after stale cancel", 0, (long)acc.leases);
    struct pol_mem_row rows[4];
    check("staleA no stats after clear/stale", 0,
          (long)pol_card_rows(dsypolicy_rt_pol(rt), rows, 4, 4, (uint64_t)time(NULL)));
    ops->close(sess);
    ops->close(sess);
    memset(&acc, 0, sizeof acc);
    pol_accounting(dsypolicy_rt_pol(rt), &acc);
    check("staleA idempotent close keeps lease 0", 0, (long)acc.leases);
    check_pool_empty(rt, "staleA idempotent close");
    check_ledger_clean(rt, "staleA close");
    if (cfd >= 0) close(cfd);
    free(sess);
    close(lfd);
    return 0;
}

static int scenario_stale_verdict(const struct dialer_ops *ops, const void *ctx, void *rtv) {
    struct dsypolicy_rt *rt = rtv;
    uint16_t port = 0;
    int lfd = make_listener(&port);
    check("staleV listener", 1, lfd >= 0);
    if (lfd < 0) return 1;
    void *sess = calloc(1, ops->sess_size);
    struct flow_key k;
    set_flow_key(&k, port);
    ops->clear(sess);
    check("staleV open", 0, ops->flow_open(ctx, sess, &k, 0, 0));
    check("staleV connect", 0, ops->connect(ctx, sess, 2));
    int oldfd = ops->fd(sess);
    int cfd = accept_timeout(lfd, port);
    check("staleV accepted", 1, cfd >= 0 && oldfd >= 0);
    check("staleV send hello", SEND_OK,
          ops->send(ctx, sess, &k, 0, dsy_hello_rutracker, sizeof dsy_hello_rutracker));
    int next = -1;
    check("staleV due applied ok", SEND_OK, drive_due(ops, sess, mono_ms_now(), &next));
    uint8_t got[512];
    check("staleV server receives flight once", 0,
          cfd >= 0 ? recv_full(cfd, got, sizeof dsy_hello_rutracker) : -1);
    uint32_t cg = 0;
    check("staleV clear bumps generation", POL_OK,
          pol_clear_begin(dsypolicy_rt_pol(rt), &cg));
    static const uint8_t srv_reply[] = { 0x16, 0x03, 0x03, 0x00, 0x01, 0x02 };
    check("staleV server reply send", 0, send_full(cfd, srv_reply, sizeof srv_reply));
    unsigned char rbuf[64];
    const unsigned char *data = NULL;
    size_t gotn = 0;
    int rrc = -1;
    int closes0 = tio.closes;
    for (int i = 0; i < 100; i++) {
        rrc = ops->read(sess, rbuf, sizeof rbuf, &data, &gotn);
        if (rrc != 0) break;
        struct timespec ts = { 0, 2 * 1000 * 1000 };
        nanosleep(&ts, NULL);
    }
    check("staleV stale win verdict closes mutated fd and aborts", -1, rrc);
    check("staleV fd closed after stale verdict", 1,
          fd_closed_via_tio(ops, sess, oldfd, closes0));
    check_pool_empty(rt, "staleV after stale verdict");
    struct pol_accounting acc;
    memset(&acc, 0, sizeof acc);
    pol_accounting(dsypolicy_rt_pol(rt), &acc);
    check("staleV lease released once", 0, (long)acc.leases);
    struct pol_mem_row rows[4];
    check("staleV no revived stats after clear", 0,
          (long)pol_card_rows(dsypolicy_rt_pol(rt), rows, 4, 4, (uint64_t)time(NULL)));
    ops->close(sess);
    memset(&acc, 0, sizeof acc);
    pol_accounting(dsypolicy_rt_pol(rt), &acc);
    check("staleV idempotent close keeps lease 0", 0, (long)acc.leases);
    check_pool_empty(rt, "staleV idempotent close");
    check_ledger_clean(rt, "staleV close");
    if (cfd >= 0) close(cfd);
    free(sess);
    close(lfd);
    return 0;
}

static int scenario_pool_full(const struct dialer_ops *ops, const void *ctx, void *rtv) {
    struct dsypolicy_rt *rt = rtv;
    uint16_t port = 0;
    int lfd = make_listener(&port);
    check("poolfull listener", 1, lfd >= 0);
    if (lfd < 0) return 1;
    void *sess = calloc(1, ops->sess_size);
    struct flow_key k;
    set_flow_key(&k, port);
    ops->clear(sess);
    check("poolfull open", 0, ops->flow_open(ctx, sess, &k, 0, 0));
    check("poolfull connect", 0, ops->connect(ctx, sess, 2));
    int cfd = accept_timeout(lfd, port);
    check("poolfull accepted", 1, cfd >= 0);
    /* Exhaust the shared pool so the per-flow d2_attempt_t allocation fails. */
    d2_pool_t *pool = dsypolicy_rt_d2_pool(rt);
    size_t cap = pool != NULL ? pool->capacity : 0;
    size_t leave = sizeof(d2_attempt_t) + 64u;
    void *filler = NULL;
    if (pool != NULL && cap > leave + 64u) {
        dsypolicy_rt_d2_lock(rt);
        filler = d2_pool_alloc(pool, cap - leave);
        dsypolicy_rt_d2_unlock(rt);
    }
    check("poolfull filler allocated", 1, filler != NULL);
    check("poolfull send hello (no attempt memory)", SEND_OK,
          ops->send(ctx, sess, &k, 0, dsy_hello_rutracker, sizeof dsy_hello_rutracker));
    int next = -1;
    check("poolfull due ok passthrough", SEND_OK, drive_due(ops, sess, mono_ms_now(), &next));
    uint8_t got[512];
    check("poolfull server receives original flight once", 0,
          cfd >= 0 ? recv_full(cfd, got, sizeof dsy_hello_rutracker) : -1);
    check("poolfull flight exact", 1,
          memcmp(got, dsy_hello_rutracker, sizeof dsy_hello_rutracker) == 0);
    uint32_t ds = 0, dn = 0;
    check("poolfull D2 stats unchanged", 0,
          snapshot_d2_stat(rt, "rutracker.org", &ds, &dn));
    check("poolfull D2 stats exact s=1 n=1", 1, ds == 1 && dn == 1);
    struct pol_candidate_ref d2ref;
    memset(&d2ref, 0, sizeof d2ref);
    check("poolfull d2 ref valid", POL_OK,
          pol_candidate_ref_at(dsypolicy_rt_pol(rt), 71, &d2ref));
    check("poolfull local cooldown set", 1,
          pol_is_locally_unavailable(dsypolicy_rt_pol(rt), &d2ref, wall_ms_now()));
    check("poolfull no D1 stats (iteration stopped)", 0,
          (long)count_d1_slot0_rows(rt, NULL, NULL));
    dsypolicy_rt_d2_lock(rt);
    check("poolfull filler release", 1, filler != NULL && d2_pool_release(pool, filler));
    dsypolicy_rt_d2_unlock(rt);
    check_pool_empty(rt, "poolfull after filler release");
    static const uint8_t srv_reply[] = { 0x16, 0x03, 0x03, 0x00, 0x01, 0x02 };
    check("poolfull server reply send", 0, send_full(cfd, srv_reply, sizeof srv_reply));
    unsigned char rbuf[64];
    const unsigned char *rd = NULL;
    check("poolfull read reply on pristine fd", (int)sizeof srv_reply,
          read_some(ops, ctx, sess, rbuf, sizeof rbuf, &rd));
    check("poolfull still no D1 stats", 0, (long)count_d1_slot0_rows(rt, NULL, NULL));
    ops->close(sess);
    check_pool_empty(rt, "poolfull close");
    check_ledger_clean(rt, "poolfull close");
    {
        struct pol_ctx *pol = dsypolicy_rt_pol(rt);
        struct pol_stream nst;
        struct pol_candidate_ref nref;
        memset(&nst, 0, sizeof nst);
        uint64_t ws = (uint64_t)time(NULL);
        check("poolfull next stream begin", POL_OK,
              pol_stream_begin(pol, POL_PROTO_TCP, "rutracker.org", ws, 0, 0, NULL, 0, &nst));
        int nrc = pol_stream_next(pol, &nst, &nref, ws);
        const struct pol_candidate_desc *nd = nrc == 1 ? pol_candidate_desc_at(pol, nref.index) : NULL;
        check("poolfull cooled D2 skipped on next stream", 1,
              nrc == 1 && nd != NULL && nd->engine == POL_ENGINE_D1);
        pol_stream_end(pol, &nst);
    }
    if (cfd >= 0) close(cfd);
    free(sess);
    close(lfd);
    return 0;
}

static int scenario_d2_fin(const struct dialer_ops *ops, const void *ctx, void *rtv) {
    struct dsypolicy_rt *rt = rtv;
    uint16_t port = 0;
    int lfd = make_listener(&port);
    check("fin listener", 1, lfd >= 0);
    if (lfd < 0) return 1;
    void *sess = calloc(1, ops->sess_size);
    check("fin session", 1, sess != NULL);
    struct flow_key k;
    set_flow_key(&k, port);
    ops->clear(sess);
    check("fin open", 0, ops->flow_open(ctx, sess, &k, 0, 0));
    check("fin connect", 0, ops->connect(ctx, sess, 2));
    int cfd = accept_timeout(lfd, port);
    check("fin accepted", 1, cfd >= 0);
    check("fin send hello", SEND_OK,
          ops->send(ctx, sess, &k, 0, dsy_hello_rutracker, sizeof dsy_hello_rutracker));
    check("fin client finish accepted", SEND_OK, ops->finish(ctx, sess));
    int next = -1;
    check("fin due ok passthrough", SEND_OK, drive_due(ops, sess, mono_ms_now(), &next));
    uint8_t got[512];
    check("fin server receives original flight once", 0,
          cfd >= 0 ? recv_full(cfd, got, sizeof dsy_hello_rutracker) : -1);
    check("fin server flight exact", 1,
          memcmp(got, dsy_hello_rutracker, sizeof dsy_hello_rutracker) == 0);
    check("fin server sees EOF", 0, cfd >= 0 ? wait_eof(cfd) : -1);
    check("fin shutdown called once", 1, tio.shutdowns == 1);
    uint32_t w = 0, l = 0;
    check("fin D2 stats unchanged", 1,
          count_d2_rows(rt, &w, &l) == 1 && w == 1 && l == 0);
    check_pool_empty(rt, "fin after passthrough");
    ops->close(sess);
    check_pool_empty(rt, "fin close");
    check_ledger_clean(rt, "fin close");
    if (cfd >= 0) close(cfd);
    free(sess);
    close(lfd);
    return 0;
}

static int scenario_d2_fin_applied(const struct dialer_ops *ops, const void *ctx, void *rtv) {
    struct dsypolicy_rt *rt = rtv;
    uint16_t port = 0;
    int lfd = make_listener(&port);
    check("finA listener", 1, lfd >= 0);
    if (lfd < 0) return 1;
    void *sess = calloc(1, ops->sess_size);
    check("finA session", 1, sess != NULL);
    struct flow_key k;
    set_flow_key(&k, port);
    ops->clear(sess);
    check("finA open", 0, ops->flow_open(ctx, sess, &k, 0, 0));
    check("finA connect", 0, ops->connect(ctx, sess, 2));
    int cfd = accept_timeout(lfd, port);
    check("finA accepted", 1, cfd >= 0);
    check("finA send hello", SEND_OK,
          ops->send(ctx, sess, &k, 0, dsy_hello_rutracker, sizeof dsy_hello_rutracker));
    check("finA finish accepted while attempt active", SEND_OK, ops->finish(ctx, sess));
    check("finA finish defers SHUT_WR until APPLIED", 1, tio.shutdowns == 0);
    int next = -1;
    check("finA due applied ok", SEND_OK, drive_due(ops, sess, mono_ms_now(), &next));
    uint8_t got[512];
    check("finA server receives original flight once", 0,
          cfd >= 0 ? recv_full(cfd, got, sizeof dsy_hello_rutracker) : -1);
    check("finA server flight exact", 1,
          memcmp(got, dsy_hello_rutracker, sizeof dsy_hello_rutracker) == 0);
    check("finA server sees EOF after flight", 0, cfd >= 0 ? wait_eof(cfd) : -1);
    check("finA shutdown once after APPLIED finish", 1, tio.shutdowns == 1);
    uint32_t w = 0, l = 0;
    check("finA D2 stats unchanged", 1,
          count_d2_rows(rt, &w, &l) == 1 && w == 1 && l == 0);
    check_pool_empty(rt, "finA after applied");
    ops->close(sess);
    check("finA close does not repeat shutdown", 1, tio.shutdowns == 1);
    check_pool_empty(rt, "finA close");
    check_ledger_clean(rt, "finA close");
    if (cfd >= 0) close(cfd);
    free(sess);
    close(lfd);
    return 0;
}

static int scenario_d2_fin_retry(const struct dialer_ops *ops, const void *ctx, void *rtv) {
    struct dsypolicy_rt *rt = rtv;
    uint16_t port = 0;
    int lfd = make_listener(&port);
    check("finR listener", 1, lfd >= 0);
    if (lfd < 0) return 1;
    void *sess = calloc(1, ops->sess_size);
    check("finR session", 1, sess != NULL);
    struct flow_key k;
    set_flow_key(&k, port);
    ops->clear(sess);
    check("finR open", 0, ops->flow_open(ctx, sess, &k, 0, 0));
    check("finR connect", 0, ops->connect(ctx, sess, 2));
    int oldfd = ops->fd(sess);
    int cfd1 = accept_timeout(lfd, port);
    check("finR accepted first conn", 1, cfd1 >= 0 && oldfd >= 0);
    check("finR send hello", SEND_OK,
          ops->send(ctx, sess, &k, 0, dsy_hello_rutracker, sizeof dsy_hello_rutracker));
    check("finR finish accepted while attempt active", SEND_OK, ops->finish(ctx, sess));
    check("finR finish defers SHUT_WR until retry replay", 1, tio.shutdowns == 0);
    int next = -1;
    int closes0 = tio.closes;
    int drc = ops->due(sess, mono_ms_now(), &next);
    check("finR transport failure requests direct redial", SEND_REDIAL, drc);
    check("finR mutated old fd closed", 1, fd_closed_via_tio(ops, sess, oldfd, closes0));
    uint32_t w = 0, l = 0;
    check("finR D2 row wins1 losses1", 1,
          count_d2_rows(rt, &w, &l) == 1 && w == 1 && l == 1);
    check_pool_empty(rt, "finR after transport failure");
    check("finR second connect", 0, ops->connect(ctx, sess, 2));
    int cfd2 = accept_timeout(lfd, port);
    check("finR accepted second conn", 1, cfd2 >= 0);
    uint8_t got[512];
    check("finR server receives saved flight on new conn", 0,
          cfd2 >= 0 ? recv_full(cfd2, got, sizeof dsy_hello_rutracker) : -1);
    check("finR new conn flight exact", 1,
          memcmp(got, dsy_hello_rutracker, sizeof dsy_hello_rutracker) == 0);
    check("finR new conn sees EOF after flight", 0, cfd2 >= 0 ? wait_eof(cfd2) : -1);
    check("finR shutdown once for D1 replay fin", 1, tio.shutdowns == 1);
    static const uint8_t srv_reply[] = { 0x16, 0x03, 0x03, 0x00, 0x01, 0x02 };
    check("finR server reply send after half-close", 0,
          cfd2 >= 0 ? send_full(cfd2, srv_reply, sizeof srv_reply) : -1);
    unsigned char rbuf[128];
    const unsigned char *rd = NULL;
    int rn = read_some(ops, ctx, sess, rbuf, sizeof rbuf, &rd);
    check("finR read reply on replayed D1 candidate", (int)sizeof srv_reply, rn);
    check("finR D1 slot0 win on new conn", 1,
          count_d1_slot0_rows(rt, &w, &l) == 1 && w == 1 && l == 0);
    check("finR shutdown not repeated after reply", 1, tio.shutdowns == 1);
    ops->close(sess);
    check_pool_empty(rt, "finR close");
    check_ledger_clean(rt, "finR close");
    if (cfd1 >= 0) close(cfd1);
    if (cfd2 >= 0) close(cfd2);
    free(sess);
    close(lfd);
    return 0;
}

static int scenario_d2_fin_na_post(const struct dialer_ops *ops, const void *ctx, void *rtv) {
    struct dsypolicy_rt *rt = rtv;
    static const uint8_t post[] = "HELD-POST-AFTER-D1-CONTINUATION";
    size_t post_n = sizeof post - 1u;
    uint16_t port = 0;
    int lfd = make_listener(&port);
    check("finNP listener", 1, lfd >= 0);
    if (lfd < 0) return 1;
    void *sess = calloc(1, ops->sess_size);
    check("finNP session", 1, sess != NULL);
    struct flow_key k;
    set_flow_key(&k, port);
    ops->clear(sess);
    check("finNP open", 0, ops->flow_open(ctx, sess, &k, 0, 0));
    check("finNP connect", 0, ops->connect(ctx, sess, 2));
    int cfd = accept_timeout(lfd, port);
    check("finNP accepted", 1, cfd >= 0);
    check("finNP send hello", SEND_OK,
          ops->send(ctx, sess, &k, 0, dsy_hello_rutracker, sizeof dsy_hello_rutracker));
    check("finNP send post bytes held", SEND_OK, ops->send(ctx, sess, &k, 0, post, post_n));
    check("finNP finish accepted with held post bytes", SEND_OK, ops->finish(ctx, sess));
    check("finNP finish defers SHUT_WR while post bytes are held", 1, tio.shutdowns == 0);
    int next = -1;
    check("finNP due ok", SEND_OK, drive_due(ops, sess, mono_ms_now(), &next));
    check("finNP still no early shutdown before reply", 1, tio.shutdowns == 0);
    uint8_t got[512];
    check("finNP server receives original flight once", 0,
          cfd >= 0 ? recv_full(cfd, got, sizeof dsy_hello_rutracker) : -1);
    check("finNP server flight exact", 1,
          memcmp(got, dsy_hello_rutracker, sizeof dsy_hello_rutracker) == 0);
    uint8_t probe = 0;
    ssize_t early = cfd >= 0 ? recv(cfd, &probe, 1, MSG_DONTWAIT) : 0;
    check("finNP post bytes held until reply", 1, early < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
    check("finNP no EOF before reply", 1, tio.shutdowns == 0);
    static const uint8_t srv_reply[] = { 0x16, 0x03, 0x03, 0x00, 0x01, 0x02 };
    check("finNP server reply send", 0, cfd >= 0 ? send_full(cfd, srv_reply, sizeof srv_reply) : -1);
    unsigned char rbuf[128];
    const unsigned char *rd = NULL;
    int rn = read_some(ops, ctx, sess, rbuf, sizeof rbuf, &rd);
    check("finNP read reply after continuation", (int)sizeof srv_reply, rn);
    check("finNP due flush sends post bytes and FIN", SEND_OK,
          drive_due(ops, sess, mono_ms_now(), &next));
    check("finNP shutdown called once after post bytes", 1, tio.shutdowns == 1);
    check("finNP server receives post bytes once", 0, cfd >= 0 ? recv_full(cfd, got, post_n) : -1);
    check("finNP post bytes exact", 1, memcmp(got, post, post_n) == 0);
    check("finNP server sees EOF after post bytes", 0, cfd >= 0 ? wait_eof(cfd) : -1);
    uint32_t w = 0, l = 0;
    uint32_t dsw = 0, dsn = 0;
    check("finNP D2 stat unchanged (preseed only)", 0,
          snapshot_d2_stat(rt, "rutracker.org", &dsw, &dsn));
    check("finNP D2 stat exact s=1 n=1", 1, dsw == 1 && dsn == 1);
    check("finNP D1 slot0 win recorded", 1,
          count_d1_slot0_rows(rt, &w, &l) == 1 && w == 1 && l == 0);
    check_pool_empty(rt, "finNP after flush");
    ops->close(sess);
    check("finNP close does not repeat shutdown", 1, tio.shutdowns == 1);
    check_pool_empty(rt, "finNP close");
    check_ledger_clean(rt, "finNP close");
    if (cfd >= 0) close(cfd);
    free(sess);
    close(lfd);
    return 0;
}

int stack_run(const struct tun_cfg *tc, const struct dialer *d, stack_ready_fn ready, void *arg);
int stack_run(const struct tun_cfg *tc, const struct dialer *d, stack_ready_fn ready, void *arg) {
    (void)tc;
    (void)ready;
    (void)arg;
    if (d == NULL || d->ops == NULL) return 1;
    switch (g_sc) {
    case SC_D2_WIN_LOSS:
        return scenario_win_loss(d->ops, d->ctx, (void *)d->ctx);
    case SC_D2_POST:
        return scenario_post_reply(d->ops, d->ctx, (void *)d->ctx);
    case SC_D2_NA_NEXT:
        return scenario_na_next(d->ops, d->ctx, (void *)d->ctx);
    case SC_D2_LOCAL_CLEAN:
        return scenario_local_clean(d->ops, d->ctx, (void *)d->ctx);
    case SC_D2_TRANSPORT_RETRY:
        return scenario_transport_retry(d->ops, d->ctx, (void *)d->ctx);
    case SC_D2_NO_POST_REPLAY:
        return scenario_no_post_replay(d->ops, d->ctx, (void *)d->ctx);
    case SC_D2_RAW_LEASE:
        return scenario_raw_lease(d->ops, d->ctx, (void *)d->ctx);
    case SC_D2_STALE_ACTIVE:
        return scenario_stale_active(d->ops, d->ctx, (void *)d->ctx);
    case SC_D2_STALE_VERDICT:
        return scenario_stale_verdict(d->ops, d->ctx, (void *)d->ctx);
    case SC_D2_POOL_FULL:
        return scenario_pool_full(d->ops, d->ctx, (void *)d->ctx);
    case SC_D2_FIN:
        return scenario_d2_fin(d->ops, d->ctx, (void *)d->ctx);
    case SC_D2_FIN_APPLIED:
        return scenario_d2_fin_applied(d->ops, d->ctx, (void *)d->ctx);
    case SC_D2_FIN_RETRY:
        return scenario_d2_fin_retry(d->ops, d->ctx, (void *)d->ctx);
    case SC_D2_FIN_NA_POST:
        return scenario_d2_fin_na_post(d->ops, d->ctx, (void *)d->ctx);
    default:
        return 1;
    }
}

static d2_caps_t caps_all(void) {
    d2_caps_t c;
    memset(&c, 0, sizeof c);
    c.bits = 0x0fu;
    c.probed = true;
    c.raw_socket_ok = true;
    c.repair_on_ok = true;
    c.repair_sendq_ok = true;
    c.repair_no_wp_ok = true;
    return c;
}

static int load_registry_file(const char *path, d2_registry_t *reg) {
    size_t len = 0;
    uint8_t *b = read_fixture(path, &len);
    check("d2live fixture read", 1, b != NULL);
    if (!b) return -1;
    firc_strategy_error_t err;
    memset(reg, 0, sizeof *reg);
    firc_err_t rc = d2_registry_load_bytes(b, len, D2_REGISTRY_GRANT_NONE, NULL, reg, &err);
    check("d2live registry load", FIRC_OK, rc);
    free(b);
    return rc == FIRC_OK ? 0 : -1;
}

static void cleanup_dir_files(const char *dir) {
    char p[600];
    static const char *names[] = { "t.policy", "t.desync" };
    for (size_t i = 0; i < 2; i++) {
        snprintf(p, sizeof p, "%s/%s", dir, names[i]);
        unlink(p);
    }
    rmdir(dir);
}

static void run_case(const char *label, enum scenario sc, const char *fixture_path,
                     bool raw_caps, bool inject_io, bool raw_fail_getsockname,
                     bool raw_restore_bad, bool fail_send, bool watch_ledger) {
    char dir[] = "/tmp/dsypold2XXXXXX";
    char ppath[600], lpath[600];
    if (mkdtemp(dir) == NULL) {
        check("d2live mkdtemp", 1, 0);
        return;
    }
    snprintf(ppath, sizeof ppath, "%s/t.policy", dir);
    snprintf(lpath, sizeof lpath, "%s/t.desync", dir);
    d2_registry_t reg;
    if (load_registry_file(fixture_path, &reg) != 0) {
        cleanup_dir_files(dir);
        return;
    }
    g_sc = sc;
    tio_reset(&d2_io_sys);
    traw_reset();
    traw.fail_getsockname = raw_fail_getsockname ? 1 : 0;
    traw.sndbuf_restore_bad = raw_restore_bad ? 1 : 0;
    if (fail_send) {
        tio.fail_send_errno = ECONNRESET;
        tio.fail_send_left = 1;
    }
    if (watch_ledger) tio.watch = NULL; /* set after rt init below */
    struct dsypolicy_rt_opts opts;
    memset(&opts, 0, sizeof opts);
    d2_caps_t caps = caps_all();
    if (raw_caps) opts.caps_override = &caps;
    if (inject_io) opts.d2_io = &g_tio_ops;
    if (raw_caps) {
        opts.d2_raw_ops = &g_traw_ops;
        opts.d2_raw_rng = traw_rng;
        opts.d2_test_dport = 443; /* raw fixtures are port-443 profiles */
    }
    char why[256] = "";
    struct dsypolicy_rt *rt = NULL;
    uint64_t now_s = (uint64_t)time(NULL);
    int rc = dsypolicy_rt_init_ex(&rt, ppath, lpath, &reg, 0, 0, now_s, &opts, why, sizeof why);
    check("d2live policy init", 0, rc);
    if (rc != 0) printf("  why: %s\n", why);
    if (rc == 0) {
        if (watch_ledger) tio.watch = dsypolicy_rt_d2_raw_ledger(rt);
        struct pol_ctx *pol = dsypolicy_rt_pol(rt);
        struct pol_candidate_ref ref;
        memset(&ref, 0, sizeof ref);
        check("d2live candidate 71 is D2", 1,
              dsypolicy_rt_cands(rt)->count == 72 &&
                  dsypolicy_rt_cands(rt)->desc[71].engine == POL_ENGINE_D2 &&
                  (dsypolicy_rt_cands(rt)->desc[71].flags & POL_CAND_CAN_PLAY) != 0 &&
                  (dsypolicy_rt_cands(rt)->desc[71].flags & POL_CAND_CAN_PROBE) != 0);
        check("d2live ref 71", POL_OK, pol_candidate_ref_at(pol, 71, &ref));
        /* Preseed one D2 win so pol_learned places D2 first on the live flow. */
        check("d2live preseed D2 learned win", POL_OK,
              pol_record(pol, POL_PROTO_TCP, "rutracker.org", &ref, 1, 1, "ok", now_s, 3, 1));
        struct tun_cfg tc;
        memset(&tc, 0, sizeof tc);
        int rrc = desync_tunnel_run_policy(&tc, 0, 0, rt, NULL, NULL);
        check("d2live run_policy returned", 0, rrc);
        if (watch_ledger) {
            check("d2live raw lease ledger clean after case", 1,
                  dsypolicy_rt_d2_raw_ledger(rt)->leases_used == 0 &&
                      dsypolicy_rt_d2_raw_ledger(rt)->bytes_used == 0);
        }
        dsypolicy_rt_shutdown(rt);
        dsypolicy_rt_free(rt);
    }
    d2_registry_free(&reg);
    cleanup_dir_files(dir);
    (void)label;
}

int main(void) {
    char flow_fix[600], raw_exec_fix[600];
#ifdef D2_TEST_FIXTURE_DIR
    snprintf(flow_fix, sizeof flow_fix, "%s/d2_flow.snap", D2_TEST_FIXTURE_DIR);
    snprintf(raw_exec_fix, sizeof raw_exec_fix, "%s/d2_raw_exec.snap", D2_TEST_FIXTURE_DIR);
#else
    snprintf(flow_fix, sizeof flow_fix, "tests/fixtures/d2_flow.snap");
    snprintf(raw_exec_fix, sizeof raw_exec_fix, "tests/fixtures/d2_raw_exec.snap");
#endif
    ctl_init(0);
    run_case("winloss", SC_D2_WIN_LOSS, flow_fix, false, false, false, false, false, false);
    run_case("post", SC_D2_POST, flow_fix, false, false, false, false, false, false);
    run_case("na-next", SC_D2_NA_NEXT, D2_TLSREC_FIXTURE, false, false, false, false, false, false);
    run_case("local-clean", SC_D2_LOCAL_CLEAN, raw_exec_fix, true, false, true, false, false, false);
    run_case("transport-retry", SC_D2_TRANSPORT_RETRY, flow_fix, false, true, false, false, true, false);
    run_case("no-post-replay", SC_D2_NO_POST_REPLAY, flow_fix, false, true, false, false, true, false);
    run_case("raw-lease", SC_D2_RAW_LEASE, raw_exec_fix, true, true, false, true, false, true);
    run_case("stale-active", SC_D2_STALE_ACTIVE, flow_fix, false, true, false, false, false, false);
    run_case("stale-verdict", SC_D2_STALE_VERDICT, flow_fix, false, true, false, false, false, false);
    run_case("pool-full", SC_D2_POOL_FULL, flow_fix, false, false, false, false, false, false);
    run_case("fin-local", SC_D2_FIN, raw_exec_fix, true, true, true, false, false, false);
    run_case("fin-na", SC_D2_FIN, D2_TLSREC_FIXTURE, false, true, false, false, false, false);
    run_case("fin-applied", SC_D2_FIN_APPLIED, flow_fix, false, true, false, false, false, false);
    run_case("fin-retry", SC_D2_FIN_RETRY, flow_fix, false, true, false, false, true, false);
    run_case("fin-na-post", SC_D2_FIN_NA_POST, D2_TLSREC_FIXTURE, false, true, false, false, false, false);
    return unit_done("dsypolicyd2livematch");
}
