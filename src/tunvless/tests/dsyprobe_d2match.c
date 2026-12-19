#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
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
#undef POLICY_HOSTKEY_MAX
#undef POLICY_FORMAT_MAX_STATS
#undef POLICY_SNAPSHOT_CAP
#include "../src/desync/dsypolicy_io.h"
#include "../src/desync/dsypolicy_rt.h"
#include "../src/desync/dsydial.h"
#include "../src/desync/dsylearn.h"
#include "../src/desync/dsymem.h"
#include "../src/desync/dsyquic.h"
#include "../src/desync/dsyadapter_d1.h"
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

/* ---- crypto / learner probe stubs (no wolfSSL in unit tests) -------------- */

int dsyl_tls_hello(const char *sni, uint8_t *out, size_t cap, size_t *out_len) {
    (void)sni;
    if (cap < sizeof dsy_hello_rutracker) return -1;
    memcpy(out, dsy_hello_rutracker, sizeof dsy_hello_rutracker);
    *out_len = sizeof dsy_hello_rutracker;
    return 0;
}
int dsyl_tls_verdict(const uint8_t *p, size_t n, const char **reason) {
    if (n < 6) return 0;
    if (p[0] == 0x16 && p[1] == 0x03 && p[5] == 0x02) return 1;
    *reason = p[0] == 0x15 ? "alert" : "bad";
    return -1;
}
int dsyl_quic_initials(const char *sni, struct dsy_qinit *qi, uint8_t out[2][1200],
                       size_t out_n[2]) {
    (void)sni; (void)qi; (void)out; (void)out_n;
    return -1;
}

int tr_sock_prepare(int fd) { (void)fd; return 0; }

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
int sc_hkdf_expand(enum sc_hash h, const void *prk, size_t prk_n, const void *info,
                   size_t info_n, unsigned char *out, size_t out_n) {
    (void)h; (void)prk; (void)prk_n; (void)info; (void)info_n; (void)out; (void)out_n;
    return -1;
}
int sc_aes_block(const unsigned char *key, size_t key_n, int decrypt, const unsigned char in[16],
                 unsigned char out[16]) {
    (void)key; (void)key_n; (void)decrypt; (void)in; (void)out;
    return -1;
}

/* ---- fake raw ops and io watch (same shape as live/raw tests) ------------- */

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

typedef struct pio_state {
    const d2_io_ops_t *base;
    int closes;
    int leases_at_close;
    int last_close_fd;
    d2_lease_ledger_t *watch;
} pio_state_t;

static pio_state_t pio;

static void pio_reset(const d2_io_ops_t *base) {
    memset(&pio, 0, sizeof pio);
    pio.base = base != NULL ? base : &d2_io_sys;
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
    return pio.base->send(fd, buf, len, flags);
}
static ssize_t pio_recv(int fd, void *buf, size_t len, int flags) {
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

/* ---- common helpers ------------------------------------------------------- */

static uint8_t *read_fixture_path(const char *path, size_t *len_out) {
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
    uint8_t *b = read_fixture_path(path, &len);
    if (!b) return -1;
    firc_strategy_error_t err;
    memset(reg, 0, sizeof *reg);
    firc_err_t rc = d2_registry_load_bytes(b, len, D2_REGISTRY_GRANT_NONE, NULL, reg, &err);
    free(b);
    return rc == FIRC_OK ? 0 : -1;
}

static uint64_t mono_ms_now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}
static uint64_t wall_s_now(void) { return (uint64_t)time(NULL); }
static uint64_t wall_ms_now(void) { return (uint64_t)time(NULL) * 1000u; }

static int sleep_ms(int ms) {
    struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000L };
    return nanosleep(&ts, NULL);
}

static int count_threads_named(const char *name) {
    DIR *d = opendir("/proc/self/task");
    if (!d) return -1;
    int count = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] < '0' || e->d_name[0] > '9') continue;
        char p[512], comm[64];
        snprintf(p, sizeof p, "/proc/self/task/%s/comm", e->d_name);
        FILE *f = fopen(p, "r");
        if (!f) continue;
        if (fgets(comm, sizeof comm, f) != NULL) {
            size_t n = strlen(comm);
            while (n > 0 && (comm[n - 1] == '\n' || comm[n - 1] == '\r')) comm[--n] = 0;
            if (strcmp(comm, name) == 0) count++;
        }
        fclose(f);
    }
    closedir(d);
    return count;
}

static int wait_threads(int want, int max_ms) {
    for (int waited = 0; waited <= max_ms; waited += 5) {
        int n = count_threads_named("dsylearn");
        if (n == want) return n;
        sleep_ms(5);
    }
    return count_threads_named("dsylearn");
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
    if (getsockname(fd, (struct sockaddr *)&a, &sl) != 0) { close(fd); return -1; }
    *port_out = ntohs(a.sin_port);
    return fd;
}

static int make_listener6(uint16_t *port_out) {
    int fd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    int zero = 0;
    (void)setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof zero);
    struct sockaddr_in6 a;
    memset(&a, 0, sizeof a);
    a.sin6_family = AF_INET6;
    a.sin6_addr = in6addr_loopback;
    a.sin6_port = 0;
    if (bind(fd, (struct sockaddr *)&a, sizeof a) != 0 || listen(fd, 8) != 0) {
        close(fd);
        return -1;
    }
    socklen_t sl = sizeof a;
    if (getsockname(fd, (struct sockaddr *)&a, &sl) != 0) { close(fd); return -1; }
    *port_out = ntohs(a.sin6_port);
    return fd;
}

static int accept_timeout(int lfd, int ms) {
    uint64_t due = mono_ms_now() + (uint64_t)(ms > 0 ? ms : 0);
    for (;;) {
        uint64_t now = mono_ms_now();
        int left = now >= due ? 0 : (int)(due - now);
        struct pollfd p = { .fd = lfd, .events = POLLIN };
        int r = poll(&p, 1, left);
        if (r > 0 && (p.revents & POLLIN)) {
            int c = accept(lfd, NULL, NULL);
            if (c >= 0) {
                struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
                (void)setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
                (void)setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
                return c;
            }
        }
        if (now >= due) return -1;
    }
}

static int recv_exact(int fd, uint8_t *buf, size_t n, int timeout_ms) {
    uint64_t due = mono_ms_now() + (uint64_t)timeout_ms;
    size_t got = 0;
    while (got < n) {
        ssize_t r = recv(fd, buf + got, n - got, MSG_DONTWAIT);
        if (r > 0) { got += (size_t)r; continue; }
        if (r == 0) return -1;
        if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) return -1;
        if (mono_ms_now() >= due) return -1;
        sleep_ms(2);
    }
    return 0;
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

static int wait_eof_fd(int fd, int timeout_ms) {
    uint64_t due = mono_ms_now() + (uint64_t)timeout_ms;
    for (;;) {
        uint8_t b = 0;
        ssize_t r = recv(fd, &b, 1, MSG_DONTWAIT);
        if (r == 0) return 0;
        if (r > 0) return -1;
        if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) return 0;
        if (mono_ms_now() >= due) return -2;
        sleep_ms(2);
    }
}

/* Wait until the learner no longer reports a queued/running job for host.
 * A finished job may still be backoff-blocked (via == 1, learning == false),
 * which is a completed outcome for these checks. */
static int wait_via_not_learning(enum dsy_proto p, const char *host, int timeout_ms) {
    uint64_t due = mono_ms_now() + (uint64_t)timeout_ms;
    for (;;) {
        bool learning = false;
        uint64_t retry = 0;
        (void)dsylearn_via(p, host, mono_ms_now(), &learning, &retry);
        if (!learning) return 0;
        if (mono_ms_now() >= due) return -1;
        sleep_ms(5);
    }
}

static int find_d1_tcp_slot0(struct pol_ctx *pol, uint16_t *idx_out) {
    size_t n = pol_candidate_count(pol);
    for (size_t i = 0; i < n; i++) {
        const struct pol_candidate_desc *d = pol_candidate_desc_at(pol, i);
        if (d != NULL && d->engine == POL_ENGINE_D1 && d->has_legacy_slot == 1u &&
            d->proto_mask == POL_PROTO_BIT_TCP && d->legacy_slot == 0) {
            *idx_out = (uint16_t)i;
            return 0;
        }
    }
    return -1;
}

static int find_d2_tcp_idx(struct pol_ctx *pol, uint16_t *idx_out) {
    size_t n = pol_candidate_count(pol);
    for (size_t i = 0; i < n; i++) {
        const struct pol_candidate_desc *d = pol_candidate_desc_at(pol, i);
        if (d != NULL && d->engine == POL_ENGINE_D2 && d->proto_mask == POL_PROTO_BIT_TCP) {
            *idx_out = (uint16_t)i;
            return 0;
        }
    }
    return -1;
}

/* Find a statistic for candidate index in the current-route host entry.
 * Returns 0 when present (s/n/reason filled), -1 when absent. */
static int host_cand_stat(struct dsypolicy_rt *rt, const char *host, uint16_t cand_idx,
                          uint32_t *s_out, uint32_t *n_out, const char **reason_out) {
    struct pol_ctx *pol = dsypolicy_rt_pol(rt);
    const struct pol_candidate_desc *dd = pol_candidate_desc_at(pol, cand_idx);
    if (dd == NULL) return -1;
    const struct pol_snapshot *snap = NULL;
    if (pol_snapshot_acquire(pol, &snap) != POL_OK || snap == NULL) return -1;
    char tok[POLICY_TOKEN_MAX + 1];
    pol_token(pol, tok);
    char want[512];
    snprintf(want, sizeof want, "host:%s|route:%s", host, tok);
    int found = -1;
    size_t ne = pol_snapshot_entry_count(snap);
    for (size_t i = 0; i < ne && found < 0; i++) {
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
                if (reason_out != NULL) *reason_out = st.reason;
                found = 0;
                break;
            }
        }
    }
    pol_snapshot_release(pol, snap);
    return found;
}

static int wait_host_cand_stat(struct dsypolicy_rt *rt, const char *host, uint16_t cand_idx,
                               uint32_t want_s, uint32_t want_n, int timeout_ms,
                               uint32_t *s_out, uint32_t *n_out, const char **reason_out) {
    uint64_t due = mono_ms_now() + (uint64_t)timeout_ms;
    for (;;) {
        uint32_t s = 0, n = 0;
        const char *rsn = NULL;
        if (host_cand_stat(rt, host, cand_idx, &s, &n, &rsn) == 0 && s == want_s && n == want_n) {
            if (s_out != NULL) *s_out = s;
            if (n_out != NULL) *n_out = n;
            if (reason_out != NULL) *reason_out = rsn;
            return 0;
        }
        if (mono_ms_now() >= due) return -1;
        sleep_ms(5);
    }
}

static int check_pool_ledger_clean(struct dsypolicy_rt *rt, const char *what) {
    d2_pool_stats_t st;
    memset(&st, 0, sizeof st);
    int prc = dsypolicy_rt_d2_pool_stats(rt, &st);
    const d2_lease_ledger_t *l = dsypolicy_rt_d2_raw_ledger(rt);
    int ok = prc == 0 && st.used_bytes == 0 && st.live_blocks == 0 && st.release_rejects == 0 &&
             l != NULL && l->leases_used == 0 && l->fds_used == 0 && l->bytes_used == 0 &&
             l->lease_release_rejects == 0 && l->fd_release_rejects == 0;
    char msg[160];
    snprintf(msg, sizeof msg, "%s: D2 pool and raw ledger clean", what);
    check(msg, 1, ok);
    return ok;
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
static d2_caps_t caps_none(void) {
    d2_caps_t c;
    memset(&c, 0, sizeof c);
    c.probed = true;
    return c;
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

struct rt_case {
    char dir[64];
    char ppath[600];
    char lpath[600];
    d2_registry_t reg;
    struct dsypolicy_rt *rt;
};

static int case_init(struct rt_case *c, const char *fixture_path, uint32_t fallback_mark,
                     const d2_caps_t *caps, int raw_hooks, uint16_t dport) {
    memset(c, 0, sizeof *c);
    strcpy(c->dir, "/tmp/dsyprbXXXXXX");
    if (mkdtemp(c->dir) == NULL) return -1;
    snprintf(c->ppath, sizeof c->ppath, "%s/t.policy", c->dir);
    snprintf(c->lpath, sizeof c->lpath, "%s/t.desync", c->dir);
    if (load_registry_path(fixture_path, &c->reg) != 0) return -1;
    struct dsypolicy_rt_opts opts;
    memset(&opts, 0, sizeof opts);
    opts.caps_override = caps != NULL ? caps : &(d2_caps_t){0};
    if (raw_hooks) {
        opts.d2_raw_ops = &g_traw_ops;
        opts.d2_raw_rng = traw_rng;
        opts.d2_test_dport = dport;
    }
    char why[256] = "";
    int rc = dsypolicy_rt_init_ex(&c->rt, c->ppath, c->lpath, &c->reg, fallback_mark, 0, 0,
                                  &opts, why, sizeof why);
    if (rc != 0) {
        fprintf(stderr, "dsyprobe_d2: init failed: %s\n", why);
        d2_registry_free(&c->reg);
        cleanup_dir_files(c->dir);
        return -1;
    }
    return 0;
}

static void case_done(struct rt_case *c) {
    if (c->rt != NULL) {
        dsypolicy_rt_shutdown(c->rt);
        dsypolicy_rt_free(c->rt);
        c->rt = NULL;
    }
    d2_registry_free(&c->reg);
    cleanup_dir_files(c->dir);
    c->dir[0] = '\0';
}

/* ---- live dialer flow helpers (same pattern as dsypolicyd2livematch) ------ */

struct live_ctx {
    struct dsypolicy_rt *rt;
    int scenario;
    int result;
};

static int g_scenario;
static struct dsypolicy_rt *g_sc_rt;

static int g_fb_up;
static int fb_query_cb(void *ud) { (void)ud; return g_fb_up; }

static void set_flow_key(struct flow_key *k, uint16_t port) {
    memset(k, 0, sizeof *k);
    k->dst.b[0] = 127;
    k->dst.b[3] = 1;
    k->sport = 40000;
    k->dport = port;
    k->proto = 6;
    k->v6 = 0;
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

static int read_some(const struct dialer_ops *ops, void *sess, unsigned char *buf, size_t cap,
                     const unsigned char **data_out) {
    const unsigned char *data = NULL;
    size_t got = 0;
    for (int i = 0; i < 600; i++) {
        int rc = ops->read(sess, buf, cap, &data, &got);
        if (rc != 0 || got > 0) {
            if (data_out != NULL) *data_out = data;
            return rc == 0 ? (int)got : -1000 - rc;
        }
        sleep_ms(2);
    }
    return 0;
}

/* Scenario 2: P1 no-fallback live flow triggers probe-only, lazy workers,
 * D1 winner live, D2 probe win, next flow selects D2, no second probe. */
static int scenario_live_p1(const struct dialer_ops *ops, const void *ctx) {
    (void)ctx;
    struct dsypolicy_rt *rt = g_sc_rt;
    struct pol_ctx *pol = dsypolicy_rt_pol(rt);
    uint16_t d1_idx = 0, d2_idx = 0;
    check("p1 d1 slot0 found", 0, find_d1_tcp_slot0(pol, &d1_idx));
    check("p1 d2 idx found", 0, find_d2_tcp_idx(pol, &d2_idx));
    check("p1 lazy: zero dsylearn threads before any flow", 0, count_threads_named("dsylearn"));
    /* D1 slot0 preseed: one win + one loss -> weight 0.5, learned, above
     * neutral tie by runtime order (D1 slot0 before D2). */
    struct pol_candidate_ref d1ref;
    check("p1 d1 ref", POL_OK, pol_candidate_ref_at(pol, d1_idx, &d1ref));
    uint64_t now_s = wall_s_now();
    check("p1 preseed d1 win", POL_OK,
          pol_record(pol, POL_PROTO_TCP, "rutracker.org", &d1ref, 1, 0, "ok", now_s, 3, 1));
    check("p1 preseed d1 loss", POL_OK,
          pol_record(pol, POL_PROTO_TCP, "rutracker.org", &d1ref, 0, 0, "rst", now_s, 3, 1));

    static const uint8_t srv_hello[] = { 0x16, 0x03, 0x03, 0x00, 0x02, 0x02, 0x00 };
    uint16_t port = 0;
    int lfd = make_listener(&port);
    check("p1 listener", 1, lfd >= 0);
    if (lfd < 0) return 1;
    void *sess = calloc(1, ops->sess_size);
    check("p1 session", 1, sess != NULL);
    struct flow_key k;
    set_flow_key(&k, port);

    /* Live flow #1: no fallback configured, D1 slot0 wins on the live fd. */
    ops->clear(sess);
    check("p1 live1 open", 0, ops->flow_open(NULL, sess, &k, 0, 0));
    check("p1 live1 connect", 0, ops->connect(NULL, sess, 2));
    int cfd_live = accept_timeout(lfd, 2000);
    check("p1 live1 accepted", 1, cfd_live >= 0);
    check("p1 live1 send hello", SEND_OK,
          ops->send(NULL, sess, &k, 0, dsy_hello_rutracker, sizeof dsy_hello_rutracker));
    uint8_t got[512];
    check("p1 live1 server got one hello", 0,
          recv_exact(cfd_live, got, sizeof dsy_hello_rutracker, 2000));
    check("p1 live1 hello exact", 1,
          memcmp(got, dsy_hello_rutracker, sizeof dsy_hello_rutracker) == 0);
    /* Probe-only submission lazily starts exactly the existing 2 workers. */
    check("p1 lazy: two workers started on first probe-only", 2, wait_threads(2, 1500));
    int cfd_probe = accept_timeout(lfd, 2000);
    check("p1 probe connection accepted", 1, cfd_probe >= 0);
    check("p1 probe uses separate connection (not live fd)", 1,
          cfd_probe >= 0 && cfd_probe != cfd_live);
    if (cfd_probe >= 0) {
        check("p1 probe sent synthetic control hello only", 0,
              recv_exact(cfd_probe, got, sizeof dsy_hello_rutracker, 2000));
        check("p1 probe control hello exact <=4096", 1,
              memcmp(got, dsy_hello_rutracker, sizeof dsy_hello_rutracker) == 0 &&
                  sizeof dsy_hello_rutracker <= 4096);
        check("p1 probe no extra bytes before reply", 1,
              recv(cfd_probe, got, 1, MSG_DONTWAIT) < 0 &&
                  (errno == EAGAIN || errno == EWOULDBLOCK));
        check("p1 probe reply sent", 0, send_all_fd(cfd_probe, srv_hello, sizeof srv_hello));
    }
    uint32_t s = 0, n = 0;
    const char *rsn = NULL;
    check("p1 D2 probe win recorded in shared host key", 0,
          wait_host_cand_stat(rt, "rutracker.org", d2_idx, 1, 1, 2500, &s, &n, &rsn));
    check("p1 D2 probe stat reason ok", 1, rsn != NULL && strcmp(rsn, "ok") == 0);
    check("p1 pool/ledger clean after probe", 1, check_pool_ledger_clean(rt, "p1 probe") == 1);
    if (cfd_probe >= 0) close(cfd_probe);
    /* Live flow #1 still on D1 winner: reply and observe D1 slot0 win. */
    check("p1 live1 reply sent", 0, send_all_fd(cfd_live, srv_hello, sizeof srv_hello));
    unsigned char rbuf[128];
    const unsigned char *rd = NULL;
    int rn = read_some(ops, sess, rbuf, sizeof rbuf, &rd);
    check("p1 live1 read reply", (int)sizeof srv_hello, rn);
    check("p1 live1 D1 slot0 stat preseed+win", 0,
          wait_host_cand_stat(rt, "rutracker.org", d1_idx, 2, 3, 500, &s, &n, &rsn));
    check("p1 live1 D2 still probe only", 0,
          host_cand_stat(rt, "rutracker.org", d2_idx, &s, &n, &rsn));
    check("p1 threads remain two", 2, count_threads_named("dsylearn"));
    ops->close(sess);
    close(cfd_live);

    /* Next live flow: D2 now outranks D1 by formulas (1/1 vs 1/2). */
    ops->clear(sess);
    check("p1 live2 open", 0, ops->flow_open(NULL, sess, &k, 0, 0));
    check("p1 live2 connect", 0, ops->connect(NULL, sess, 2));
    int cfd_live2 = accept_timeout(lfd, 2000);
    check("p1 live2 accepted", 1, cfd_live2 >= 0);
    check("p1 live2 send hello", SEND_OK,
          ops->send(NULL, sess, &k, 0, dsy_hello_rutracker, sizeof dsy_hello_rutracker));
    int next = -1;
    check("p1 live2 due applied", SEND_OK, drive_due(ops, sess, mono_ms_now(), &next));
    check("p1 live2 migrated to D2 first flight", 0,
          recv_exact(cfd_live2, got, sizeof dsy_hello_rutracker, 2000));
    check("p1 live2 flight bytes", 1,
          memcmp(got, dsy_hello_rutracker, sizeof dsy_hello_rutracker) == 0);
    /* No second probe connection/thread storm for the same key. */
    check("p1 no second probe connection", -1, accept_timeout(lfd, 150));
    check("p1 threads still two after next flow", 2, count_threads_named("dsylearn"));
    check("p1 live2 reply sent", 0, send_all_fd(cfd_live2, srv_hello, sizeof srv_hello));
    rn = read_some(ops, sess, rbuf, sizeof rbuf, &rd);
    check("p1 live2 read reply", (int)sizeof srv_hello, rn);
    check("p1 D2 stats probe+live win = 2/2", 0,
          wait_host_cand_stat(rt, "rutracker.org", d2_idx, 2, 2, 1500, &s, &n, &rsn));
    check("p1 pool/ledger clean after live D2", 1, check_pool_ledger_clean(rt, "p1 live2") == 1);
    ops->close(sess);
    free(sess);
    close(cfd_live2);
    close(lfd);
    return 0;
}

/* Scenario restart: persisted ledger+stats mean no new probe job/threads. */
static int scenario_restart_no_reoffer(const struct dialer_ops *ops, const void *ctx) {
    (void)ctx;
    struct dsypolicy_rt *rt = g_sc_rt;
    struct pol_ctx *pol = dsypolicy_rt_pol(rt);
    uint16_t d2_idx = 0;
    check("restart d2 idx", 0, find_d2_tcp_idx(pol, &d2_idx));
    struct pol_candidate_ref d2ref;
    check("restart d2 ref", POL_OK, pol_candidate_ref_at(pol, d2_idx, &d2ref));
    check("restart ledger persisted intro tried", 1,
          pol_intro_tried(pol, POL_PROTO_TCP, "rutracker.org", &d2ref));
    check("restart stats persisted D2 2/2", 0,
          host_cand_stat(rt, "rutracker.org", d2_idx, NULL, NULL, NULL));
    uint32_t s = 0, n = 0;
    check("restart D2 loaded s=2 n=2", 1,
          host_cand_stat(rt, "rutracker.org", d2_idx, &s, &n, NULL) == 0 && s == 2 && n == 2);
    check("restart lazy: zero threads before flow", 0, count_threads_named("dsylearn"));
    check("restart offer unavailable", 0,
          pol_probe_offer_available(pol, POL_PROTO_TCP, "rutracker.org", wall_s_now(), 0, 0,
                                    &d2ref));

    static const uint8_t srv_hello[] = { 0x16, 0x03, 0x03, 0x00, 0x02, 0x02, 0x00 };
    uint16_t port = 0;
    int lfd = make_listener(&port);
    check("restart listener", 1, lfd >= 0);
    if (lfd < 0) return 1;
    void *sess = calloc(1, ops->sess_size);
    check("restart session", 1, sess != NULL);
    struct flow_key k;
    set_flow_key(&k, port);
    ops->clear(sess);
    check("restart live open", 0, ops->flow_open(NULL, sess, &k, 0, 0));
    check("restart live connect", 0, ops->connect(NULL, sess, 2));
    int cfd = accept_timeout(lfd, 2000);
    check("restart live accepted", 1, cfd >= 0);
    check("restart live send hello", SEND_OK,
          ops->send(NULL, sess, &k, 0, dsy_hello_rutracker, sizeof dsy_hello_rutracker));
    int next = -1;
    check("restart live due applied", SEND_OK, drive_due(ops, sess, mono_ms_now(), &next));
    uint8_t got[512];
    check("restart live flight from D2 first", 0,
          recv_exact(cfd, got, sizeof dsy_hello_rutracker, 2000));
    check("restart no probe connection/threads", 0,
          count_threads_named("dsylearn"));
    check("restart no probe accepted", -1, accept_timeout(lfd, 150));
    check("restart threads zero after flow", 0, count_threads_named("dsylearn"));
    check("restart live reply sent", 0, send_all_fd(cfd, srv_hello, sizeof srv_hello));
    unsigned char rbuf[64];
    const unsigned char *rd = NULL;
    check("restart live read reply", (int)sizeof srv_hello,
          read_some(ops, sess, rbuf, sizeof rbuf, &rd));
    check("restart D2 stats become 3/3 from live win", 0,
          wait_host_cand_stat(rt, "rutracker.org", d2_idx, 3, 3, 1500, &s, &n, NULL));
    ops->close(sess);
    free(sess);
    close(cfd);
    close(lfd);
    return 0;
}

/* Scenario: IPv6 TCP flow with a TLS ClientHello-shaped first write.  The
 * PR-7 MVP is IPv4-only for active probing: dsy_flow_open passes IPv6 TCP
 * straight through (PH_PASS, no flight/policy stream/SNI observation), so no
 * probe-only job, learner worker, intro-ledger entry, D2 stat or backoff may
 * be created and the live bytes must pass untouched. */
static int scenario_ipv6_no_job(const struct dialer_ops *ops, const void *ctx) {
    (void)ctx;
    struct dsypolicy_rt *rt = g_sc_rt;
    struct pol_ctx *pol = dsypolicy_rt_pol(rt);
    uint16_t d2_idx = 0;
    check("v6 d2 idx", 0, find_d2_tcp_idx(pol, &d2_idx));
    uint16_t port = 0;
    int lfd = make_listener6(&port);
    check("v6 listener", 1, lfd >= 0);
    if (lfd < 0) return 1;
    void *sess = calloc(1, ops->sess_size);
    check("v6 session", 1, sess != NULL);
    if (sess == NULL) {
        close(lfd);
        return 1;
    }
    struct flow_key k;
    memset(&k, 0, sizeof k);
    struct in6_addr lo6 = IN6ADDR_LOOPBACK_INIT;
    memcpy(k.src.b, &lo6, 16);
    memcpy(k.dst.b, &lo6, 16);
    k.v6 = 1;
    k.sport = 40002;
    k.dport = port;
    k.proto = 6;
    ops->clear(sess);
    check("v6 flow_open ipv6 tcp", 0, ops->flow_open(NULL, sess, &k, 0, 0));
    check("v6 connect loopback", 0, ops->connect(NULL, sess, 2));
    int cfd = accept_timeout(lfd, 2000);
    check("v6 accepted", 1, cfd >= 0);
    check("v6 send hello passthrough", SEND_OK,
          ops->send(NULL, sess, &k, 0, dsy_hello_rutracker, sizeof dsy_hello_rutracker));
    uint8_t got[512];
    check("v6 server got exact hello", 0,
          cfd >= 0 ? recv_exact(cfd, got, sizeof dsy_hello_rutracker, 2000) : -1);
    check("v6 hello bytes exact", 1,
          memcmp(got, dsy_hello_rutracker, sizeof dsy_hello_rutracker) == 0);
    int next = -1;
    check("v6 due passthrough ok", SEND_OK, ops->due(sess, mono_ms_now(), &next));
    check("v6 due no timer", 1, next == -2);
    check("v6 no learner worker threads", 0, count_threads_named("dsylearn"));
    bool learning = false;
    uint64_t retry = 0;
    int via = dsylearn_via(DSY_TCP, "rutracker.org", mono_ms_now(), &learning, &retry);
    check("v6 no learner queue/job for observed host", 1, via == 0 && !learning && retry == 0);
    struct pol_candidate_ref ref;
    memset(&ref, 0, sizeof ref);
    check("v6 intro offer not consumed", 1,
          pol_probe_offer_available(pol, POL_PROTO_TCP, "rutracker.org", wall_s_now(), 0, 0, &ref));
    check("v6 no D2 strategy stats", -1,
          host_cand_stat(rt, "rutracker.org", d2_idx, NULL, NULL, NULL));
    check("v6 no probe connection accepted", -1, accept_timeout(lfd, 150));
    check("v6 threads still zero", 0, count_threads_named("dsylearn"));
    check("v6 pool/ledger clean", 1, check_pool_ledger_clean(rt, "v6 no job") == 1);
    ops->close(sess);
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
    if (g_scenario == 2) return scenario_live_p1(d->ops, d->ctx);
    if (g_scenario == 22) return scenario_restart_no_reoffer(d->ops, d->ctx);
    if (g_scenario == 23) return scenario_ipv6_no_job(d->ops, d->ctx);
    return 0; /* inert stack for zero-thread policy checks */
}

static int test_ipv6_no_probe_job(void) {
    char flow_fix[600];
    snprintf(flow_fix, sizeof flow_fix, "%s/d2_flow.snap", D2_TEST_FIXTURE_DIR);
    d2_caps_t none = caps_none();
    struct rt_case c;
    check("v6 case init", 0, case_init(&c, flow_fix, 0, &none, 0, 0));
    if (c.rt == NULL) return 1;
    struct pol_ctx *pol = dsypolicy_rt_pol(c.rt);
    check("v6 mixed snapshot needs probe worker", 1, pol_needs_probe_worker(pol));
    check("v6 zero threads before run_policy", 0, count_threads_named("dsylearn"));
    struct tun_cfg tc;
    memset(&tc, 0, sizeof tc);
    g_scenario = 23;
    g_sc_rt = c.rt;
    check("v6 run_policy returned", 0, desync_tunnel_run_policy(&tc, 0, 0, c.rt, NULL, NULL));
    check("v6 zero threads after run_policy", 0, count_threads_named("dsylearn"));
    case_done(&c);
    check("v6 threads zero after shutdown", 0, count_threads_named("dsylearn"));
    return 0;
}

static int test_zero_threads_d1_only_and_policy(void) {
    char raw_fix[600];
    snprintf(raw_fix, sizeof raw_fix, "%s/d2_raw_exec.snap", D2_TEST_FIXTURE_DIR);
    d2_caps_t none = caps_none();
    struct rt_case c;
    /* Raw D2 candidate not locally available; D1 legacy baseline: no
     * probeable non-legacy candidate, no fallback -> zero threads. */
    check("zero case init", 0, case_init(&c, raw_fix, 0, &none, 1, 443));
    if (c.rt == NULL) return 1;
    struct pol_ctx *pol = dsypolicy_rt_pol(c.rt);
    const struct d2policy_cands *cands = dsypolicy_rt_cands(c.rt);
    check("zero raw D2 flags 0 (unselectable/unprobeable)", 0, (long)cands->desc[71].flags);
    check("zero raw D2 local missing caps", D2POLICY_LOCAL_RAW_NO_CAPS, cands->local[71]);
    check("zero pol_needs_probe_worker false", 0, pol_needs_probe_worker(pol));
    struct tun_cfg tc;
    memset(&tc, 0, sizeof tc);
    g_scenario = 0;
    check("zero run_policy inert", 0, desync_tunnel_run_policy(&tc, 0, 0, c.rt, NULL, NULL));
    check("zero dsylearn threads", 0, count_threads_named("dsylearn"));
    uint8_t addr[4] = { 127, 0, 0, 1 };
    check("zero submit_probe without learner is inert", 0,
          dsylearn_submit_probe(DSY_TCP, "zero.test", addr, 9, mono_ms_now()));
    check("zero no new threads after submit", 0, count_threads_named("dsylearn"));
    case_done(&c);

    /* D1-only policy with fallback configured: lazy configure, still zero
     * threads until an actual suitable fallback submission. */
    check("zero fb case init", 0, case_init(&c, raw_fix, 0x1234u, &none, 1, 443));
    if (c.rt != NULL) {
        g_scenario = 0;
        check("zero fb run_policy inert", 0, desync_tunnel_run_policy(&tc, 0, 0x1234u, c.rt, NULL, NULL));
        check("zero fb lazy configure creates no threads", 0, count_threads_named("dsylearn"));
        case_done(&c);
    }
    check("zero threads after shutdown", 0, count_threads_named("dsylearn"));
    return 0;
}

static int test_live_p1_and_restart(void) {
    char flow_fix[600];
    snprintf(flow_fix, sizeof flow_fix, "%s/d2_flow.snap", D2_TEST_FIXTURE_DIR);
    d2_caps_t none = caps_none();
    struct rt_case c;
    check("p1 case init", 0, case_init(&c, flow_fix, 0, &none, 0, 0));
    if (c.rt == NULL) return 1;
    struct pol_ctx *pol = dsypolicy_rt_pol(c.rt);
    const struct d2policy_cands *cands = dsypolicy_rt_cands(c.rt);
    check("p1 flow D2 flags CAN_PLAY|CAN_PROBE", POL_CAND_CAN_PLAY | POL_CAND_CAN_PROBE,
          (long)cands->desc[71].flags);
    check("p1 flow needs probe worker", 1, pol_needs_probe_worker(pol));
    check("p1 zero threads before run_policy", 0, count_threads_named("dsylearn"));
    struct tun_cfg tc;
    memset(&tc, 0, sizeof tc);
    g_scenario = 2;
    g_sc_rt = c.rt;
    check("p1 run_policy returned", 0, desync_tunnel_run_policy(&tc, 0, 0, c.rt, NULL, NULL));
    check("p1 threads stopped only at shutdown", 2, count_threads_named("dsylearn"));
    dsypolicy_rt_shutdown(c.rt);
    check("p1 shutdown stops workers", 0, count_threads_named("dsylearn"));
    dsypolicy_rt_free(c.rt);
    c.rt = NULL;
    d2_registry_free(&c.reg);
    /* restart against the same persisted .policy (keep dir/ppath/lpath) */
    check("p1 restart registry reload", 0, load_registry_path(flow_fix, &c.reg));
    struct dsypolicy_rt_opts opts;
    memset(&opts, 0, sizeof opts);
    opts.caps_override = &none;
    char why[256] = "";
    check("p1 restart init from persisted policy", 0,
          dsypolicy_rt_init_ex(&c.rt, c.ppath, c.lpath, &c.reg, 0, 0, 0, &opts, why, sizeof why));
    if (c.rt != NULL) {
        check("p1 restart threads zero initially", 0, count_threads_named("dsylearn"));
        g_scenario = 22;
        g_sc_rt = c.rt;
        check("p1 restart run_policy returned", 0,
              desync_tunnel_run_policy(&tc, 0, 0, c.rt, NULL, NULL));
        check("p1 restart zero threads after flow", 0, count_threads_named("dsylearn"));
        dsypolicy_rt_shutdown(c.rt);
        dsypolicy_rt_free(c.rt);
        c.rt = NULL;
    }
    d2_registry_free(&c.reg);
    cleanup_dir_files(c.dir);
    return 0;
}

static int test_fallback_down_suppresses_and_inflight_completes(void) {
    char flow_fix[600];
    snprintf(flow_fix, sizeof flow_fix, "%s/d2_flow.snap", D2_TEST_FIXTURE_DIR);
    d2_caps_t none = caps_none();
    struct rt_case c;
    check("fb case init", 0, case_init(&c, flow_fix, 0x1234u, &none, 0, 0));
    if (c.rt == NULL) return 1;
    g_fb_up = 1;
    dsypolicy_rt_set_fallback_query(c.rt, fb_query_cb, NULL);
    check("fb lazy configure", 0, dsypolicy_rt_learner_configure(c.rt, 0));
    check("fb zero threads after configure", 0, count_threads_named("dsylearn"));
    struct pol_ctx *pol = dsypolicy_rt_pol(c.rt);
    uint16_t d2_idx = 0, d1_idx = 0;
    check("fb d2 idx", 0, find_d2_tcp_idx(pol, &d2_idx));
    check("fb d1 idx", 0, find_d1_tcp_slot0(pol, &d1_idx));

    static const uint8_t srv_hello[] = { 0x16, 0x03, 0x03, 0x00, 0x02, 0x02, 0x00 };
    uint16_t port = 0;
    int lfd = make_listener(&port);
    check("fb listener", 1, lfd >= 0);
    if (lfd < 0) { case_done(&c); return 1; }
    uint8_t addr[4] = { 127, 0, 0, 1 };

    /* In-flight probe starts while fallback up; fallback down mid-probe does
     * not cancel it and the verdict still applies. */
    check("fb probe1 submit", 1,
          dsylearn_submit_probe(DSY_TCP, "router.test", addr, port, mono_ms_now()));
    check("fb lazy two workers on first probe", 2, wait_threads(2, 1500));
    int cfd = accept_timeout(lfd, 2000);
    check("fb probe1 accepted", 1, cfd >= 0);
    uint8_t got[512];
    check("fb probe1 control hello", 0, recv_exact(cfd, got, sizeof dsy_hello_rutracker, 2000));
    g_fb_up = 0;
    dsypolicy_rt_fallback(c.rt, 0);
    check("fb probe1 reply after fallback down", 0, send_all_fd(cfd, srv_hello, sizeof srv_hello));
    uint32_t s = 0, n = 0;
    check("fb in-flight probe completes and records win", 0,
          wait_host_cand_stat(c.rt, "router.test", d2_idx, 1, 1, 2500, &s, &n, NULL));
    check("fb probe1 via done", 0, wait_via_not_learning(DSY_TCP, "router.test", 1000));
    check("fb pool/ledger clean", 1, check_pool_ledger_clean(c.rt, "fb inflight") == 1);
    if (cfd >= 0) close(cfd);

    /* Configured fallback down suppresses new probes; no backoff change. */
    struct pol_candidate_ref tmp;
    check("fb gate block offer while down", 0,
          pol_probe_offer_available(pol, POL_PROTO_TCP, "other.test", wall_s_now(), 1, 0, &tmp));
    check("fb probe2 submit while down queued? (direct submit neutral)", 1,
          dsylearn_submit_probe(DSY_TCP, "other.test", addr, port, mono_ms_now()));
    check("fb probe2 no connection while down", -1, accept_timeout(lfd, 200));
    check("fb probe2 processed without backoff", 0, wait_via_not_learning(DSY_TCP, "other.test", 1000));
    {
        bool learning = false;
        uint64_t retry = 0;
        check("fb probe2 not backoff-blocked", 0,
              dsylearn_via(DSY_TCP, "other.test", mono_ms_now(), &learning, &retry));
    }
    check("fb probe2 no stats", -1, host_cand_stat(c.rt, "other.test", d2_idx, &s, &n, NULL));
    check("fb threads still two", 2, count_threads_named("dsylearn"));

    /* Fallback up again resumes new probes. */
    g_fb_up = 1;
    dsypolicy_rt_fallback(c.rt, 1);
    check("fb probe3 submit after up", 1,
          dsylearn_submit_probe(DSY_TCP, "other.test", addr, port, mono_ms_now()));
    cfd = accept_timeout(lfd, 2000);
    check("fb probe3 accepted", 1, cfd >= 0);
    if (cfd >= 0) {
        check("fb probe3 control hello", 0, recv_exact(cfd, got, sizeof dsy_hello_rutracker, 2000));
        check("fb probe3 reply", 0, send_all_fd(cfd, srv_hello, sizeof srv_hello));
        /* D2 already has a global observation from probe1, so it is no
         * longer an intro candidate; the resumed probe uses ordinary sweep
         * order (plain D1 slot0 first) and records its probe win. */
        check("fb probe3 win recorded", 0,
              wait_host_cand_stat(c.rt, "other.test", d1_idx, 1, 1, 2500, &s, &n, NULL));
        check("fb probe3 via done", 0, wait_via_not_learning(DSY_TCP, "other.test", 1000));
        close(cfd);
    }
    check("fb pool/ledger clean after resume", 1, check_pool_ledger_clean(c.rt, "fb resume") == 1);
    check("fb threads still two after resume", 2, count_threads_named("dsylearn"));
    close(lfd);
    case_done(&c);
    check("fb threads zero after shutdown", 0, count_threads_named("dsylearn"));
    return 0;
}

static int test_clear_epoch_stale_inflight(void) {
    char flow_fix[600];
    snprintf(flow_fix, sizeof flow_fix, "%s/d2_flow.snap", D2_TEST_FIXTURE_DIR);
    d2_caps_t none = caps_none();
    struct rt_case c;
    check("stale case init", 0, case_init(&c, flow_fix, 0, &none, 0, 0));
    if (c.rt == NULL) return 1;
    check("stale lazy configure", 0, dsypolicy_rt_learner_configure(c.rt, 0));
    struct pol_ctx *pol = dsypolicy_rt_pol(c.rt);
    uint16_t d2_idx = 0;
    check("stale d2 idx", 0, find_d2_tcp_idx(pol, &d2_idx));
    uint16_t port = 0;
    int lfd = make_listener(&port);
    check("stale listener", 1, lfd >= 0);
    if (lfd < 0) { case_done(&c); return 1; }
    uint8_t addr[4] = { 127, 0, 0, 1 };

    /* Clear during in-flight probe: stale drops result, closes fd/attempt. */
    check("stale clear submit", 1,
          dsylearn_submit_probe(DSY_TCP, "clear.test", addr, port, mono_ms_now()));
    check("stale two workers", 2, wait_threads(2, 1500));
    int cfd = accept_timeout(lfd, 2000);
    check("stale clear accepted", 1, cfd >= 0);
    uint8_t got[512];
    check("stale clear hello read", 0, recv_exact(cfd, got, sizeof dsy_hello_rutracker, 2000));
    dsypolicy_rt_clear(c.rt, 7);
    check("stale clear probe fd closed (cancelled)", 0, cfd >= 0 ? wait_eof_fd(cfd, 2000) : -1);
    check("stale clear via done", 0, wait_via_not_learning(DSY_TCP, "clear.test", 1000));
    check("stale clear no D2 stats", -1, host_cand_stat(c.rt, "clear.test", d2_idx, NULL, NULL, NULL));
    check("stale clear pool/ledger clean", 1, check_pool_ledger_clean(c.rt, "clear") == 1);
    check("stale clear threads still two", 2, count_threads_named("dsylearn"));
    struct pol_candidate_ref d2ref;
    check("stale clear d2 ref", POL_OK, pol_candidate_ref_at(pol, d2_idx, &d2ref));
    check("stale clear wiped ledger -> offer available", 1,
          pol_probe_offer_available(pol, POL_PROTO_TCP, "clear.test", wall_s_now(), 0, 0, &d2ref));
    if (cfd >= 0) close(cfd);

    /* Epoch change during in-flight probe: same stale drop semantics. */
    check("stale epoch submit", 1,
          dsylearn_submit_probe(DSY_TCP, "epoch.test", addr, port, mono_ms_now()));
    cfd = accept_timeout(lfd, 2000);
    check("stale epoch accepted", 1, cfd >= 0);
    check("stale epoch hello read", 0, recv_exact(cfd, got, sizeof dsy_hello_rutracker, 2000));
    dsypolicy_rt_epoch(c.rt, "tokA");
    check("stale epoch probe fd closed (cancelled)", 0, cfd >= 0 ? wait_eof_fd(cfd, 2000) : -1);
    check("stale epoch via done", 0, wait_via_not_learning(DSY_TCP, "epoch.test", 1000));
    check("stale epoch no D2 stats", -1, host_cand_stat(c.rt, "epoch.test", d2_idx, NULL, NULL, NULL));
    check("stale epoch pool/ledger clean", 1, check_pool_ledger_clean(c.rt, "epoch") == 1);
    check("stale epoch threads still two", 2, count_threads_named("dsylearn"));
    if (cfd >= 0) close(cfd);
    close(lfd);
    case_done(&c);
    check("stale threads zero after shutdown", 0, count_threads_named("dsylearn"));
    return 0;
}

static int test_loss_backoff_local_error(void) {
    char flow_fix[600], raw_fix[600];
    snprintf(flow_fix, sizeof flow_fix, "%s/d2_flow.snap", D2_TEST_FIXTURE_DIR);
    snprintf(raw_fix, sizeof raw_fix, "%s/d2_raw_exec.snap", D2_TEST_FIXTURE_DIR);
    d2_caps_t none = caps_none();
    struct rt_case c;
    check("loss case init", 0, case_init(&c, flow_fix, 0, &none, 0, 0));
    if (c.rt == NULL) return 1;
    check("loss lazy configure", 0, dsypolicy_rt_learner_configure(c.rt, 0));
    struct pol_ctx *pol = dsypolicy_rt_pol(c.rt);
    uint16_t d2_idx = 0;
    check("loss d2 idx", 0, find_d2_tcp_idx(pol, &d2_idx));
    uint16_t port = 0;
    int lfd = make_listener(&port);
    check("loss listener", 1, lfd >= 0);
    if (lfd < 0) { case_done(&c); return 1; }
    uint8_t addr[4] = { 127, 0, 0, 1 };

    /* Alert loss -> D2 loss recorded; then close listener so the D1 sweep
     * continuation dials fail fast (D2 strict: no D2 strategy stats added). */
    check("loss submit", 1,
          dsylearn_submit_probe(DSY_TCP, "loss.test", addr, port, mono_ms_now()));
    int cfd = accept_timeout(lfd, 2000);
    check("loss accepted", 1, cfd >= 0);
    uint8_t got[512];
    check("loss hello read", 0, recv_exact(cfd, got, sizeof dsy_hello_rutracker, 2000));
    static const uint8_t srv_alert[] = { 0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28 };
    check("loss alert sent", 0, send_all_fd(cfd, srv_alert, sizeof srv_alert));
    close(lfd);
    lfd = -1;
    if (cfd >= 0) close(cfd);
    uint32_t s = 0, n = 0;
    const char *rsn = NULL;
    check("loss D2 alert stat recorded", 0,
          wait_host_cand_stat(c.rt, "loss.test", d2_idx, 0, 1, 2500, &s, &n, &rsn));
    check("loss reason alert", 1, rsn != NULL && strcmp(rsn, "alert") == 0);
    check("loss via done", 0, wait_via_not_learning(DSY_TCP, "loss.test", 2000));
    /* Shared backoff: probe-only submission for the same host is blocked by
     * the same backoff as D1 (D2 cannot bypass limits). */
    check("loss shared backoff blocks probe submit", 0,
          dsylearn_submit_probe(DSY_TCP, "loss.test", addr, port, mono_ms_now()));
    {
        bool learning = false;
        uint64_t retry = 0;
        check("loss via reports backoff", 1,
              dsylearn_via(DSY_TCP, "loss.test", mono_ms_now(), &learning, &retry) == 1 &&
                  !learning && retry > wall_s_now());
    }
    check("loss pool/ledger clean", 1, check_pool_ledger_clean(c.rt, "alert loss") == 1);
    check("loss threads still two", 2, count_threads_named("dsylearn"));
    case_done(&c);
    check("loss threads zero after shutdown", 0, count_threads_named("dsylearn"));

    /* LOCAL_ERROR_CLEAN (raw attrs fail before mutation): no stats, runtime
     * wall-ms cooldown, sweep stops without backoff. */
    d2_caps_t all = caps_all();
    check("local case init", 0, case_init(&c, raw_fix, 0, &all, 1, 443));
    if (c.rt == NULL) return 1;
    traw_reset();
    traw.fail_getsockname = 1;
    check("local lazy configure", 0, dsypolicy_rt_learner_configure(c.rt, 0));
    pol = dsypolicy_rt_pol(c.rt);
    const struct d2policy_cands *cands = dsypolicy_rt_cands(c.rt);
    check("local raw caps D2 CAN_PLAY|CAN_PROBE", POL_CAND_CAN_PLAY | POL_CAND_CAN_PROBE,
          (long)cands->desc[71].flags);
    check("local needs probe worker", 1, pol_needs_probe_worker(pol));
    check("local d2 idx", 0, find_d2_tcp_idx(pol, &d2_idx));
    lfd = make_listener(&port);
    check("local listener", 1, lfd >= 0);
    if (lfd < 0) { case_done(&c); return 1; }
    check("local submit", 1,
          dsylearn_submit_probe(DSY_TCP, "local.test", addr, port, mono_ms_now()));
    cfd = accept_timeout(lfd, 2000);
    check("local accepted", 1, cfd >= 0);
    /* Raw attrs fail before mutation -> engine sends no TCP bytes and returns
     * clean local error; sweep stops on this single item. */
    check("local fd closed clean", 0, cfd >= 0 ? wait_eof_fd(cfd, 2000) : -1);
    if (cfd >= 0) close(cfd);
    check("local via done", 0, wait_via_not_learning(DSY_TCP, "local.test", 1500));
    check("local no D2 stats", -1,
          host_cand_stat(c.rt, "local.test", d2_idx, &s, &n, NULL));
    struct pol_candidate_ref d2ref;
    check("local d2 ref", POL_OK, pol_candidate_ref_at(pol, d2_idx, &d2ref));
    check("local runtime cooldown set (wall ms)", 1,
          pol_is_locally_unavailable(pol, &d2ref, wall_ms_now()));
    {
        bool learning = false;
        uint64_t retry = 0;
        check("local error no backoff", 0,
              dsylearn_via(DSY_TCP, "local.test", mono_ms_now(), &learning, &retry));
    }
    check("local no extra connection (sweep stopped)", -1, accept_timeout(lfd, 150));
    check("local pool/ledger clean", 1, check_pool_ledger_clean(c.rt, "local clean") == 1);
    check("local cooled offer unavailable", 0,
          pol_probe_offer_available(pol, POL_PROTO_TCP, "local2.test", wall_s_now(), 0, 0, &d2ref));
    check("local threads still two", 2, count_threads_named("dsylearn"));
    close(lfd);
    case_done(&c);
    check("local threads zero after shutdown", 0, count_threads_named("dsylearn"));
    return 0;
}

static int test_connect_error_no_stats_shared_backoff(void) {
    char flow_fix[600];
    snprintf(flow_fix, sizeof flow_fix, "%s/d2_flow.snap", D2_TEST_FIXTURE_DIR);
    d2_caps_t none = caps_none();
    struct rt_case c;
    check("conn case init", 0, case_init(&c, flow_fix, 0, &none, 0, 0));
    if (c.rt == NULL) return 1;
    check("conn lazy configure", 0, dsypolicy_rt_learner_configure(c.rt, 0));
    struct pol_ctx *pol = dsypolicy_rt_pol(c.rt);
    uint16_t d2_idx = 0, d1_idx = 0;
    check("conn d2 idx", 0, find_d2_tcp_idx(pol, &d2_idx));
    check("conn d1 slot0 idx", 0, find_d1_tcp_slot0(pol, &d1_idx));
    uint16_t port = 0;
    int lfd = make_listener(&port);
    check("conn listener", 1, lfd >= 0);
    if (lfd >= 0) close(lfd); /* closed loopback port: connect ECONNREFUSED */
    uint8_t addr[4] = { 127, 0, 0, 1 };
    check("conn submit probe", 1,
          dsylearn_submit_probe(DSY_TCP, "conn.test", addr, port, mono_ms_now()));
    check("conn via done", 0, wait_via_not_learning(DSY_TCP, "conn.test", 3000));
    uint32_t s = 0, n = 0;
    const char *rsn = NULL;
    check("conn no D2 strategy stats", -1,
          host_cand_stat(c.rt, "conn.test", d2_idx, &s, &n, &rsn));
    check("conn no D1 slot0 stats", -1,
          host_cand_stat(c.rt, "conn.test", d1_idx, &s, &n, &rsn));
    check("conn pool/ledger clean", 1, check_pool_ledger_clean(c.rt, "connect error") == 1);
    check("conn shared backoff blocks next probe", 0,
          dsylearn_submit_probe(DSY_TCP, "conn.test", addr, port, mono_ms_now()));
    {
        bool learning = false;
        uint64_t retry = 0;
        check("conn via reports shared backoff", 1,
              dsylearn_via(DSY_TCP, "conn.test", mono_ms_now(), &learning, &retry) == 1 &&
                  !learning && retry > wall_s_now());
    }
    case_done(&c);
    check("conn threads zero after shutdown", 0, count_threads_named("dsylearn"));
    return 0;
}

static int test_raw_probe_lease_handoff(void) {
    char raw_fix[600];
    snprintf(raw_fix, sizeof raw_fix, "%s/d2_raw_exec.snap", D2_TEST_FIXTURE_DIR);
    d2_caps_t all = caps_all();
    struct rt_case c;
    check("raw case init", 0, case_init(&c, raw_fix, 0, &all, 1, 443));
    if (c.rt == NULL) return 1;
    traw_reset();
    traw.sndbuf_restore_bad = 1;
    pio_reset(&d2_io_sys);
    d2_lease_ledger_t *led = dsypolicy_rt_d2_raw_ledger(c.rt);
    pio.watch = led;
    dsypolicy_rt_d2_set_hooks(c.rt, &g_pio_ops, &g_traw_ops, traw_rng, NULL);
    check("raw lazy configure", 0, dsypolicy_rt_learner_configure(c.rt, 0));
    struct pol_ctx *pol = dsypolicy_rt_pol(c.rt);
    uint16_t d2_idx = 0;
    check("raw d2 idx", 0, find_d2_tcp_idx(pol, &d2_idx));
    uint16_t port = 0;
    int lfd = make_listener(&port);
    check("raw listener", 1, lfd >= 0);
    if (lfd < 0) { case_done(&c); return 1; }
    uint8_t addr[4] = { 127, 0, 0, 1 };
    check("raw probe submit", 1,
          dsylearn_submit_probe(DSY_TCP, "raw.test", addr, port, mono_ms_now()));
    int cfd = accept_timeout(lfd, 2000);
    check("raw probe accepted", 1, cfd >= 0);
    static const uint8_t srv_hello[] = { 0x16, 0x03, 0x03, 0x00, 0x01, 0x02 };
    check("raw probe reply staged", 0, cfd >= 0 ? send_all_fd(cfd, srv_hello, sizeof srv_hello) : -1);
    uint32_t s = 0, n = 0;
    const char *rsn = NULL;
    check("raw probe win recorded", 0,
          wait_host_cand_stat(c.rt, "raw.test", d2_idx, 1, 1, 3000, &s, &n, &rsn));
    check("raw probe fake raw executed", 1,
          traw.repair_on_calls == 1 && traw.nowp_calls == 1 && traw.off_zero_calls == 0 &&
              traw.sendto_calls >= 4 && traw.write_calls == 1);
    check("raw probe fd closed before lease release", 1,
          pio.closes == 1 && pio.leases_at_close == 1 && led->lease_releases == 1 &&
              led->lease_release_rejects == 0);
    check("raw via done", 0, wait_via_not_learning(DSY_TCP, "raw.test", 1000));
    check("raw pool/ledger clean", 1, check_pool_ledger_clean(c.rt, "raw probe") == 1);
    if (cfd >= 0) close(cfd);
    close(lfd);
    case_done(&c);
    check("raw threads zero after shutdown", 0, count_threads_named("dsylearn"));
    return 0;
}

int main(void) {
    ctl_init(0);
    test_zero_threads_d1_only_and_policy();
    test_live_p1_and_restart();
    test_fallback_down_suppresses_and_inflight_completes();
    test_clear_epoch_stale_inflight();
    test_loss_backoff_local_error();
    test_connect_error_no_stats_shared_backoff();
    test_ipv6_no_probe_job();
    test_raw_probe_lease_handoff();
    return unit_done("dsyprobe_d2match");
}
