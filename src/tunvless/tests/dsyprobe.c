#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include "dsy-hello.h"
#include "../src/desync/dsyblob.h"
#include "../src/desync/dsyflow.h"
#include "../src/desync/dsyframe.h"
#include "../src/desync/dsygolden.h"
#include "../src/desync/dsyhello.h"
#include "../src/desync/dsyplan.h"
#include "../src/desync/dsyuser.h"
#include "../src/lib/osrand.h"
#include "../src/proto/tls/reality.h"
#include "../src/proto/tls/roots.h"
#include "../src/proto/tls/tls13.h"

#ifndef DSY_PROBE_TIMEOUT_MS
#define DSY_PROBE_TIMEOUT_MS 6000
#endif

#ifndef TCP_REPAIR
#define TCP_REPAIR 19
#endif
#ifndef TCP_REPAIR_QUEUE
#define TCP_REPAIR_QUEUE 20
#endif
#ifndef TCP_QUEUE_SEQ
#define TCP_QUEUE_SEQ 21
#endif
#ifndef TCP_TIMESTAMP
#define TCP_TIMESTAMP 24
#endif
#ifndef IP_NODEFRAG
#define IP_NODEFRAG 22
#endif

#define DSY_ROWS 61
#define USER_ROW 1000
#define HARD_RAW 700
#define HARD_CONN 700
#define PORT_SPAN 1000
#define MAX_TO 16
#define MAX_FRAMES 16
#define MAX_PAR 400
#define F_SYN 0x02
#define F_PSH 0x08
#define F_ACK 0x10
#define F_URG 0x20

static void randomize_keyshare(uint8_t *b, const struct dsy_hello *h) {
    size_t p = h->extlen + 2;
    while (p + 4 <= h->end) {
        uint16_t type = (uint16_t)((b[p] << 8) | b[p + 1]);
        uint16_t len = (uint16_t)((b[p + 2] << 8) | b[p + 3]);
        size_t body = p + 4;
        if (body + len > h->end) break;
        if (type == 0x0033 && len >= 2) {
            size_t q = body + 2;
            while (q + 4 <= body + len) {
                uint16_t klen = (uint16_t)((b[q + 2] << 8) | b[q + 3]);
                if (q + 4 + klen > body + len) break;
                os_rand_seed(b + q + 4, klen);
                q += 4 + klen;
            }
        }
        p = body + len;
    }
}

static size_t build_hello(const char *sni, uint8_t *out, size_t cap) {
    struct dsy_hello h;
    if (dsy_hello_parse(dsy_hello_rutracker, sizeof dsy_hello_rutracker, &h) != 1) return 0;
    size_t n = 0;
    if (dsy_blob(&h, "reasm_data", sni, 0, out, cap, &n) != 0) return 0;
    os_rand_seed(out + 11, 32);
    struct dsy_hello hh;
    if (dsy_hello_parse(out, n, &hh) == 1) randomize_keyshare(out, &hh);
    return n;
}

static long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

static void run(const char *ip, const char *sni, int number) {
    struct dsy_profile p;
    memset(&p, 0, sizeof p);
    if (number != 0 && dsy_golden(number, &p) != 0) {
        printf("profile %d: bad\n", number);
        return;
    }
    uint8_t flight[512];
    size_t n = build_hello(sni, flight, sizeof flight);
    if (!n) { printf("profile %d: build-fail\n", number); return; }

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { printf("profile %d: connect-fail %d\n", number, errno); return; }
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons(443);
    if (inet_pton(AF_INET, ip, &sa.sin_addr) != 1) {
        printf("profile %d: bad-ip\n", number);
        close(fd);
        return;
    }
    if (connect(fd, (struct sockaddr *)&sa, sizeof sa) < 0) {
        printf("profile %d: connect-fail %d\n", number, errno);
        close(fd);
        return;
    }
    long t0 = now_ms();
    int rc, werr = 0;
    if (number == 0) {
        rc = 0;
        size_t o = 0;
        while (o < n) {
            ssize_t k = write(fd, flight + o, n - o);
            if (k <= 0) { rc = -1; werr = errno; break; }
            o += (size_t)k;
        }
    } else {
        rc = dsy_play(fd, 0, &(struct dsy_dialed){.connected = dsy_clock(fd)}, flight, n, &p);
        werr = errno;
    }
    if (rc == DSY_ENOTS) { printf("profile %d: enots\n", number); close(fd); return; }
    if (dsy_play_skipped(rc)) { printf("profile %d: play-fail\n", number); close(fd); return; }
    if (rc < 0) {
        if (werr == ECONNRESET || werr == EPIPE)
            printf("profile %d: rst %ld\n", number, now_ms() - t0);
        else
            printf("profile %d: connect-fail %d\n", number, werr);
        close(fd);
        return;
    }
    struct pollfd pfd = {fd, POLLIN, 0};
    int pr = poll(&pfd, 1, DSY_PROBE_TIMEOUT_MS);
    if (pr <= 0) { printf("profile %d: timeout\n", number); close(fd); return; }
    uint8_t rbuf[16];
    ssize_t r = read(fd, rbuf, sizeof rbuf);
    long dt = now_ms() - t0;
    if (r < 0) printf("profile %d: rst %ld\n", number, dt);
    else if (r == 0) printf("profile %d: fin %ld\n", number, dt);
    else if (rbuf[0] == 0x16) printf("profile %d: ok serverhello %ld\n", number, dt);
    else if (rbuf[0] == 0x15) printf("profile %d: alert\n", number);
    else printf("profile %d: other 0x%02x\n", number, rbuf[0]);
    close(fd);
}

struct frame_log {
    uint8_t b[1600];
    size_t n;
};

struct trial {
    int id;
    char kind[24];
    char ip[16];
    char sni[128];
    struct sockaddr_in src, dst;
    int fd, rawfd, ttlfd, in_repair, hiding;
    uint32_t isn, snd, rcv, tsval;
    int ts_ok, ttl_in, ttl_out, synacks;
    struct tcp_info ti;
    size_t hello_n;
    int nframes, row;
    char stage[24];
    int err, soft;
};

enum { K_NONE, K_ODD, K_MSS, K_ENGINE, K_HS };

struct kind {
    const char *name;
    int family;
    int32_t ack_delta, seq_delta;
    uint8_t set, unset, ttl;
    uint8_t md5, badsum, ts_up, small, hop, syn, hide, win1, oob, syndata;
};

static const struct kind kinds[] = {
    {.name = "none", .family = K_NONE},
    {.name = "md5", .family = K_ODD, .md5 = 1},
    {.name = "badsum", .family = K_ODD, .badsum = 1},
    {.name = "ack", .family = K_ODD, .ack_delta = -66000},
    {.name = "ack-small", .family = K_ODD, .ack_delta = -66000, .small = 1},
    {.name = "ack-ts", .family = K_ODD, .ack_delta = -66000, .ts_up = 1},
    {.name = "ack-seq", .family = K_ODD, .ack_delta = -66000, .seq_delta = -10000},
    {.name = "syn", .family = K_ODD, .set = F_SYN},
    {.name = "noack", .family = K_ODD, .unset = F_ACK},
    {.name = "ttl3", .family = K_ODD, .ttl = 3},
    {.name = "ttlhop", .family = K_ODD, .hop = 1, .md5 = 1},
    {.name = "seq", .family = K_ODD, .seq_delta = 1000000},
    {.name = "mss", .family = K_MSS},
    {.name = "row", .family = K_ENGINE},
    {.name = "user", .family = K_ENGINE},
    {.name = "hs-synmd5", .family = K_HS, .syn = 1, .md5 = 1},
    {.name = "hs-syndata", .family = K_HS, .syn = 1, .syndata = 1},
    {.name = "hs-noack", .family = K_HS, .hide = 1},
    {.name = "hs-win", .family = K_HS, .syn = 1, .hide = 1, .win1 = 1},
    {.name = "hs-oob", .family = K_HS, .oob = 1},
};

static volatile sig_atomic_t g_stop;
static struct in_addr g_to[MAX_TO];
static int g_nto;
static int g_raw, g_conn, g_max_raw, g_max_conn;
static int g_pause = 150, g_deadline = 900;
static int g_port_lo = 21000, g_port_at;
static int g_wscale = -1;
static int g_hops = -1;
static struct in_addr g_hops_ip;
static const char *g_decoy = "www.iana.org";
static struct dsy_user g_user;
static struct frame_log g_frames[MAX_FRAMES];

static void on_signal(int s) {
    (void)s;
    g_stop = 1;
}

static void catch_signals(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_signal;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);
    sigaction(SIGALRM, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);
}

static void put16(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void put32(uint8_t *p, uint32_t v) {
    put16(p, v >> 16);
    put16(p + 2, v);
}

static uint32_t sum16(const uint8_t *b, size_t n, uint32_t s) {
    size_t i;
    for (i = 0; i + 1 < n; i += 2) s += (uint32_t)b[i] << 8 | b[i + 1];
    if (n & 1) s += (uint32_t)b[n - 1] << 8;
    return s;
}

static uint16_t sumfin(uint32_t s) {
    while (s >> 16) s = (s & 0xffff) + (s >> 16);
    return (uint16_t)~s;
}

static void ip_header(uint8_t *ip, size_t total, int ttl, int proto, uint32_t id, uint32_t frag,
                      const struct sockaddr_in *src, const struct sockaddr_in *dst) {
    memset(ip, 0, 20);
    ip[0] = 0x45;
    put16(ip + 2, (uint32_t)total);
    put16(ip + 4, id);
    put16(ip + 6, frag);
    ip[8] = (uint8_t)ttl;
    ip[9] = (uint8_t)proto;
    memcpy(ip + 12, &src->sin_addr, 4);
    memcpy(ip + 16, &dst->sin_addr, 4);
    put16(ip + 10, sumfin(sum16(ip, 20, 0)));
}

static int allowed(struct in_addr a) {
    for (int i = 0; i < g_nto; i++)
        if (g_to[i].s_addr == a.s_addr) return 1;
    return 0;
}

static int raw_open(void) {
    return socket(AF_INET, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_RAW);
}

static int raw_send(struct trial *t, const uint8_t *b, size_t n) {
    if (!allowed(t->dst.sin_addr)) {
        errno = EACCES;
        return -1;
    }
    if (g_raw >= g_max_raw || t->nframes >= MAX_FRAMES || n > sizeof g_frames[0].b) {
        errno = EDQUOT;
        return -1;
    }
    g_raw++;
    if (sendto(t->rawfd, b, n, 0, (const struct sockaddr *)&t->dst, sizeof t->dst) != (ssize_t)n) return -1;
    memcpy(g_frames[t->nframes].b, b, n);
    g_frames[t->nframes++].n = n;
    return 0;
}

struct seg {
    uint32_t seq, ack;
    uint8_t flags, ttl, badsum;
    uint16_t win, urp;
    const uint8_t *opt;
    size_t optlen;
    const uint8_t *data;
    size_t n;
};

static int send_seg(struct trial *t, const struct seg *g) {
    uint8_t b[1600];
    size_t total = 40 + g->optlen + g->n;
    if (total > sizeof b) {
        errno = EMSGSIZE;
        return -1;
    }
    ip_header(b, total, g->ttl, IPPROTO_TCP, 0, 0x4000, &t->src, &t->dst);
    uint8_t *c = b + 20;
    memset(c, 0, 20);
    memcpy(c, &t->src.sin_port, 2);
    memcpy(c + 2, &t->dst.sin_port, 2);
    put32(c + 4, g->seq);
    put32(c + 8, g->ack);
    c[12] = (uint8_t)((20 + g->optlen) / 4 << 4);
    c[13] = g->flags;
    put16(c + 14, g->win);
    put16(c + 18, g->urp);
    if (g->optlen) memcpy(c + 20, g->opt, g->optlen);
    if (g->n) memcpy(c + 20 + g->optlen, g->data, g->n);
    size_t tl = total - 20;
    uint16_t ck = sumfin(sum16(c, tl, sum16(b + 12, 8, 0) + 6 + (uint32_t)tl));
    put16(c + 16, g->badsum ? ck ^ 0x5a5a : ck);
    return raw_send(t, b, total);
}

static size_t put_md5(uint8_t *o) {
    o[0] = 19;
    o[1] = 18;
    if (os_rand_seed(o + 2, 16) != 0) memset(o + 2, 0xa5, 16);
    o[18] = o[19] = 0;
    return 20;
}

static size_t data_opts(const struct trial *t, const struct kind *k, uint8_t *o) {
    size_t n = 0;
    if (t->ts_ok) {
        memset(o, 1, 12);
        uint8_t *ts = o + (k->ts_up ? 0 : 2);
        ts[0] = 8;
        ts[1] = 10;
        put32(ts + 2, t->tsval);
        put32(ts + 6, 0);
        n = 12;
    }
    if (k->md5) n += put_md5(o + n);
    return n;
}

static int set_tcp(int fd, int opt, int v) {
    return setsockopt(fd, IPPROTO_TCP, opt, &v, sizeof v);
}

static int set_ttl(struct trial *t, int v) {
    return setsockopt(t->fd, IPPROTO_IP, IP_TTL, &v, sizeof v);
}

static int repair_on(struct trial *t) {
    if (set_tcp(t->fd, TCP_REPAIR, 1) < 0) return -1;
    t->in_repair = 1;
    return 0;
}

static int repair_off(struct trial *t) {
    if (!t->in_repair) return 0;
    if (dsy_repair_off(t->fd) < 0) return -1;
    t->in_repair = 0;
    return 0;
}

static int queue_seq(struct trial *t, int q, uint32_t *v) {
    socklen_t l = sizeof *v;
    if (set_tcp(t->fd, TCP_REPAIR_QUEUE, q) < 0) return -1;
    return getsockopt(t->fd, IPPROTO_TCP, TCP_QUEUE_SEQ, v, &l);
}

static int choose_isn(struct trial *t) {
    if (os_rand_seed((unsigned char *)&t->isn, sizeof t->isn) != 0) return -1;
    if (t->isn == 0) t->isn = 1;
    if (repair_on(t) < 0) return -1;
    int rc = set_tcp(t->fd, TCP_REPAIR_QUEUE, 2);
    if (rc == 0) rc = setsockopt(t->fd, IPPROTO_TCP, TCP_QUEUE_SEQ, &t->isn, sizeof t->isn);
    int e = errno;
    if (repair_off(t) < 0) return -1;
    errno = e;
    return rc;
}

static int read_tsval(struct trial *t) {
    socklen_t l = sizeof t->tsval;
    return getsockopt(t->fd, IPPROTO_TCP, TCP_TIMESTAMP, &t->tsval, &l);
}

static int snapshot(struct trial *t) {
    if (repair_on(t) < 0) return -1;
    int rc = queue_seq(t, 2, &t->snd);
    if (rc == 0) rc = queue_seq(t, 1, &t->rcv);
    int e = errno;
    if (repair_off(t) < 0) return -1;
    errno = e;
    return rc;
}

static int fail(struct trial *t, const char *stage) {
    if (!t->err) {
        t->err = errno ? errno : EIO;
        snprintf(t->stage, sizeof t->stage, "%s", stage);
    }
    return -1;
}

static int local_addr(const struct sockaddr_in *dst, struct sockaddr_in *src, int *mtu) {
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    socklen_t l = sizeof *src;
    int rc = connect(fd, (const struct sockaddr *)dst, sizeof *dst);
    if (rc == 0) rc = getsockname(fd, (struct sockaddr *)src, &l);
    if (mtu) {
        socklen_t ml = sizeof *mtu;
        if (getsockopt(fd, IPPROTO_IP, IP_MTU, mtu, &ml) < 0) *mtu = 1492;
    }
    close(fd);
    return rc;
}

static int bind_next(int fd, struct sockaddr_in *src) {
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (g_port_at >= g_port_lo + PORT_SPAN) {
        errno = EADDRNOTAVAIL;
        return -1;
    }
    src->sin_port = htons((uint16_t)g_port_at++);
    return bind(fd, (struct sockaddr *)src, sizeof *src);
}

static int ttl_open(const struct sockaddr_in *src, const struct sockaddr_in *dst) {
    int fd = socket(AF_INET, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, IPPROTO_TCP);
    if (fd < 0) return -1;
    struct sock_filter f[] = {
        BPF_STMT(BPF_LDX | BPF_B | BPF_MSH, 0),
        BPF_STMT(BPF_LD | BPF_W | BPF_IND, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)ntohs(dst->sin_port) << 16 | ntohs(src->sin_port), 0, 4),
        BPF_STMT(BPF_LD | BPF_B | BPF_IND, 13),
        BPF_STMT(BPF_ALU | BPF_AND | BPF_K, F_SYN | F_ACK),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, F_SYN | F_ACK, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, 128),
        BPF_STMT(BPF_RET | BPF_K, 0),
    };
    struct sock_fprog fp = {sizeof f / sizeof f[0], f};
    struct sockaddr_in peer = *dst;
    peer.sin_port = 0;
    if (setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &fp, sizeof fp) < 0 ||
        connect(fd, (struct sockaddr *)&peer, sizeof peer) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int ttl_read(int fd, int *count) {
    int ttl = -1;
    uint8_t b[256];
    ssize_t n;
    *count = 0;
    while ((n = recv(fd, b, sizeof b, 0)) > 0) {
        if (n < 40) continue;
        if (ttl < 0) ttl = b[8];
        (*count)++;
    }
    return ttl;
}

static int send_syn(struct trial *t, const struct kind *k, int mtu) {
    uint8_t o[40] = {2, 4, 0, 0, 4, 2, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0, 1, 3, 3, 0};
    static const char junk[] = "FAKEDATAFAKEDATA";
    size_t ol = 20;
    put16(o + 2, (uint32_t)mtu - 40);
    if (read_tsval(t) < 0) return -1;
    put32(o + 8, t->tsval + 2);
    o[19] = (uint8_t)(k->win1 ? 6 : g_wscale >= 0 ? g_wscale : 7);
    if (k->md5) ol += put_md5(o + 20);
    struct seg g = {.seq = t->isn, .flags = F_SYN, .ttl = 64, .win = k->win1 ? 1 : 64240, .opt = o, .optlen = ol};
    if (k->syndata) {
        g.data = (const uint8_t *)junk;
        g.n = sizeof junk - 1;
    }
    return send_seg(t, &g);
}

static int start_connect(struct trial *t, const struct kind *k) {
    int fl = fcntl(t->fd, F_GETFL);
    fcntl(t->fd, F_SETFL, fl | O_NONBLOCK);
    int rc = connect(t->fd, (struct sockaddr *)&t->dst, sizeof t->dst);
    int e = errno;
    if (k->hide) {
        if (set_ttl(t, 1) < 0) return -1;
        t->hiding = 1;
    }
    if (rc < 0 && e != EINPROGRESS) {
        errno = e;
        return -1;
    }
    struct pollfd p = {t->fd, POLLOUT, 0};
    int pr = poll(&p, 1, DSY_PROBE_TIMEOUT_MS);
    if (pr <= 0) {
        if (pr == 0) errno = ETIMEDOUT;
        return -1;
    }
    socklen_t l = sizeof e;
    e = 0;
    if (getsockopt(t->fd, SOL_SOCKET, SO_ERROR, &e, &l) < 0) return -1;
    l = sizeof t->ti;
    if (getsockopt(t->fd, IPPROTO_TCP, TCP_INFO, &t->ti, &l) < 0) return -1;
    t->soft = e;
    if (t->ti.tcpi_state != TCP_ESTABLISHED) {
        errno = e ? e : ENOTCONN;
        return -1;
    }
    fcntl(t->fd, F_SETFL, fl & ~O_NONBLOCK);
    return 0;
}

static int write_hello(int fd, const uint8_t *b, size_t n) {
    ssize_t k = write(fd, b, n);
    if (k == (ssize_t)n) return 0;
    if (k >= 0) errno = EMSGSIZE;
    return -1;
}

static int play_raw_hello(struct trial *t, const struct kind *k, const uint8_t *hello, size_t n) {
    uint8_t stream[1400], o[40];
    size_t m = n;
    if (n + 1 > sizeof stream) {
        errno = EMSGSIZE;
        return -1;
    }
    memcpy(stream, hello, n);
    if (k->oob) {
        memmove(stream + 4, stream + 3, n - 3);
        stream[3] = 'X';
        m = n + 1;
    }
    if (repair_on(t) < 0) return -1;
    int rc = set_tcp(t->fd, TCP_REPAIR_QUEUE, 2);
    if (rc == 0) rc = write_hello(t->fd, stream, m);
    int e = errno;
    if (repair_off(t) < 0) return -1;
    if (rc < 0) {
        errno = e;
        return -1;
    }
    size_t ol = data_opts(t, k, o);
    struct seg g = {.seq = t->snd, .ack = t->rcv, .flags = F_PSH | F_ACK, .ttl = 64,
                    .win = k->win1 ? 1 : 502, .opt = o, .optlen = ol, .data = stream, .n = m};
    if (k->oob) {
        g.flags |= F_URG;
        g.urp = 4;
    }
    return send_seg(t, &g);
}

static int send_decoy(struct trial *t, const struct kind *k) {
    uint8_t body[512], o[40];
    size_t n = build_hello(g_decoy, body, sizeof body);
    if (!n) {
        errno = EINVAL;
        return -1;
    }
    size_t ol = data_opts(t, k, o);
    struct seg g = {.seq = t->snd + (uint32_t)k->seq_delta, .ack = t->rcv + (uint32_t)k->ack_delta,
                    .flags = (uint8_t)(((F_PSH | F_ACK) | k->set) & ~k->unset), .ttl = k->ttl ? k->ttl : 64,
                    .badsum = k->badsum, .win = 502, .opt = o, .optlen = ol, .data = body, .n = n};
    if (k->hop) g.ttl = (uint8_t)(g_hops + 1);
    return send_seg(t, &g);
}

static int count_frame(void *ctx, const uint8_t *b, size_t n) {
    (void)b;
    (void)n;
    ++*(int *)ctx;
    return 0;
}

static int count_nothing(void *ctx) {
    (void)ctx;
    return 0;
}

static int engine_frames(const uint8_t *hello, size_t n, const struct dsy_profile *p, const struct trial *t) {
    struct dsy_hello h;
    struct dsy_tuple to = {.ts_ok = (uint8_t)t->ts_ok, .snd_mss = t->ti.tcpi_snd_mss, .snd_cwnd = t->ti.tcpi_snd_cwnd};
    struct dsy_plan *plan = malloc(sizeof *plan);
    int c = 0;
    const struct dsy_sink sink = {count_frame, count_nothing, &c};
    if (!plan || dsy_hello_parse(hello, n, &h) != 1 || dsy_plan_build(&h, p, plan) != 0 || dsy_emit(&to, plan, &h, &sink) != 0) c = -1;
    free(plan);
    return c;
}

static int play_engine(struct trial *t, const uint8_t *hello, size_t n) {
    struct dsy_profile p;
    memset(&p, 0, sizeof p);
    if (t->row == USER_ROW) p = g_user.prof;
    else if (dsy_golden(t->row, &p) != 0) return -1;
    int need = engine_frames(hello, n, &p, t);
    if (need < 0 || g_raw + need > g_max_raw || !allowed(t->dst.sin_addr)) {
        errno = EDQUOT;
        return -1;
    }
    g_raw += need;
    int rc = dsy_play(t->fd, 0, &(struct dsy_dialed){.connected = dsy_clock(t->fd)}, hello, n, &p);
    if (rc < 0 && rc != -1) errno = EPROTO;
    return rc < 0 ? -1 : 0;
}

static void drain(int fd) {
    uint8_t b[4096];
    long end = now_ms() + 1500;
    shutdown(fd, SHUT_WR);
    while (!g_stop) {
        long left = end - now_ms();
        struct pollfd p = {fd, POLLIN, 0};
        if (left <= 0 || poll(&p, 1, (int)left) <= 0) break;
        if (read(fd, b, sizeof b) <= 0) break;
    }
}

static void json_text(const char *key, const char *v) {
    printf(",\"%s\":\"", key);
    for (; *v; v++)
        if ((unsigned char)*v >= 0x20 && *v != '"' && *v != '\\') putchar(*v);
    putchar('"');
}

static void json_open(const char *kind, int id, const char *ip, int port) {
    printf("{\"id\":%d", id);
    json_text("kind", kind);
    json_text("dst", ip);
    printf(",\"dport\":%d", port);
}

static void json_frames(const struct trial *t) {
    printf(",\"frames\":[");
    for (int i = 0; i < t->nframes; i++) {
        printf("%s\"", i ? "," : "");
        for (size_t j = 0; j < g_frames[i].n; j++) printf("%02x", g_frames[i].b[j]);
        putchar('"');
    }
    putchar(']');
}

static void json_close(void) {
    printf(",\"raw_total\":%d,\"conn_total\":%d}\n", g_raw, g_conn);
    fflush(stdout);
}

static int exchange(struct trial *t, const struct kind *k, struct reality_state *st, struct tls13 *tls, char *why, size_t whyn) {
    uint8_t hello[4096];
    size_t n = 0;
    int mtu = 0;
    struct reality_cfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.sni = t->sni;
    cfg.sid = "";
    cfg.fp = "chrome";
    cfg.plain = 1;
    cfg.pq = k->family == K_MSS || k->family == K_ENGINE;
    if (reality_build_hello_carry(&cfg, st, NULL, hello, sizeof hello, &n) != 0) return fail(t, "hello");
    t->hello_n = n;
    if (local_addr(&t->dst, &t->src, &mtu) < 0) return fail(t, "route");
    t->fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (t->fd < 0) return fail(t, "socket");
    if (k->small) {
        int v = 16384;
        setsockopt(t->fd, SOL_SOCKET, SO_RCVBUF, &v, sizeof v);
    }
    struct timeval tv = {DSY_PROBE_TIMEOUT_MS / 1000, 0};
    setsockopt(t->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(t->fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    if (bind_next(t->fd, &t->src) < 0) return fail(t, "bind");
    socklen_t l = sizeof t->ttl_out;
    if (getsockopt(t->fd, IPPROTO_IP, IP_TTL, &t->ttl_out, &l) < 0 || t->ttl_out <= 0) t->ttl_out = 64;
    t->rawfd = raw_open();
    if (t->rawfd < 0) return fail(t, "raw-socket");
    t->ttlfd = ttl_open(&t->src, &t->dst);
    if (t->ttlfd < 0) return fail(t, "ttl-socket");
    if (k->family == K_HS && choose_isn(t) < 0) return fail(t, "isn");
    if (k->hide && set_tcp(t->fd, TCP_QUICKACK, 0) < 0) return fail(t, "quickack");
    if (k->syn && send_syn(t, k, mtu) < 0) return fail(t, "raw-syn");
    g_conn++;
    if (start_connect(t, k) < 0) return fail(t, "connect");
    t->ttl_in = ttl_read(t->ttlfd, &t->synacks);
    l = sizeof t->ti;
    if (getsockopt(t->fd, IPPROTO_TCP, TCP_INFO, &t->ti, &l) < 0) return fail(t, "tcp-info");
    t->ts_ok = (t->ti.tcpi_options & TCPI_OPT_TIMESTAMPS) != 0;
    if (!k->small && g_wscale < 0) g_wscale = t->ti.tcpi_rcv_wscale;
    if (k->family != K_ENGINE && k->family != K_NONE && k->family != K_MSS && snapshot(t) < 0) return fail(t, "snapshot");
    if (t->ts_ok && read_tsval(t) < 0) return fail(t, "tsval");
    if (k->family == K_ODD && send_decoy(t, k) < 0) return fail(t, "decoy");
    if (k->win1 || k->oob) {
        if (play_raw_hello(t, k, hello, n) < 0) return fail(t, "raw-hello");
    }
    if (t->hiding) {
        if (set_ttl(t, t->ttl_out) < 0) return fail(t, "ttl");
        t->hiding = 0;
    }
    if (k->family == K_ENGINE && t->row) {
        if (play_engine(t, hello, n) < 0) return fail(t, "engine");
    } else if (!k->win1 && !k->oob && write_hello(t->fd, hello, n) < 0) return fail(t, "write");
    struct tls13_auth auth;
    memset(&auth, 0, sizeof auth);
    auth.host = t->sni;
    auth.roots = tls_cert_roots();
    auth.cert_algs = reality_cert_algs(REALITY_FP_CHROME);
    if (st->pq) auth.mlkem_dk = st->mlkem_dk;
    int rc = tls13_handshake_auth(tls, t->fd, hello, n, st->priv, &auth);
    if (rc != 0) {
        snprintf(why, whyn, "tls%d %s", rc, rc == TLS13_ECERT ? tls13_verify_reason() : "");
        errno = EPROTO;
        return fail(t, "tls");
    }
    drain(t->fd);
    return 0;
}

static void trial_close(struct trial *t) {
    if (t->fd >= 0) {
        repair_off(t);
        if (t->hiding) set_ttl(t, t->ttl_out);
        close(t->fd);
    }
    if (t->rawfd >= 0) close(t->rawfd);
    if (t->ttlfd >= 0) close(t->ttlfd);
    t->fd = t->rawfd = t->ttlfd = -1;
}

static void tcp_trial(struct trial *t, const struct kind *k) {
    char why[160] = "";
    struct reality_state *st = calloc(1, sizeof *st);
    struct tls13 *tls = calloc(1, sizeof *tls);
    long t0 = now_ms();
    int rc = -1;
    if (st && tls) rc = exchange(t, k, st, tls, why, sizeof why);
    trial_close(t);
    json_open(t->kind, t->id, t->ip, ntohs(t->dst.sin_port));
    json_text("sni", t->sni);
    printf(",\"sport\":%d,\"tls\":%d,\"ms\":%ld,\"errno\":%d", ntohs(t->src.sin_port), rc == 0, now_ms() - t0, t->err);
    json_text("stage", t->stage);
    json_text("why", why);
    printf(",\"isn\":%u,\"snd\":%u,\"rcv\":%u,\"ts\":%d,\"hello\":%zu", t->isn, t->snd, t->rcv, t->ts_ok, t->hello_n);
    printf(",\"snd_mss\":%u,\"pmtu\":%u,\"snd_wscale\":%d,\"rcv_wscale\":%d", t->ti.tcpi_snd_mss, t->ti.tcpi_pmtu,
           t->ti.tcpi_snd_wscale, t->ti.tcpi_rcv_wscale);
    printf(",\"ttl_in\":%d,\"synacks\":%d,\"hops\":%d,\"soft\":%d", t->ttl_in, t->synacks, g_hops, t->soft);
    json_frames(t);
    json_close();
    if (tls) tls13_free(tls);
    free(tls);
    free(st);
}

static void hops_trial(struct trial *t) {
    int seen = -1, def = 64;
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd >= 0 && local_addr(&t->dst, &t->src, NULL) == 0 && bind_next(fd, &t->src) == 0 &&
        connect(fd, (struct sockaddr *)&t->dst, sizeof t->dst) == 0) {
        socklen_t l = sizeof def;
        getsockopt(fd, IPPROTO_IP, IP_TTL, &def, &l);
        for (int i = 0; i < 3 && seen < 0 && !g_stop; i++) {
            char b[32];
            struct pollfd p = {fd, POLLIN, 0};
            if (send(fd, "a3-ttl?", 7, 0) != 7) continue;
            if (poll(&p, 1, 2000) <= 0) continue;
            ssize_t n = recv(fd, b, sizeof b - 1, 0);
            if (n <= 0) continue;
            b[n] = 0;
            if (sscanf(b, "ttl=%d", &seen) != 1) seen = -1;
        }
    }
    if (fd >= 0) close(fd);
    if (seen > 0 && seen <= def) {
        g_hops = def - seen;
        g_hops_ip = t->dst.sin_addr;
    }
    json_open("hops", t->id, t->ip, ntohs(t->dst.sin_port));
    printf(",\"ttl_sent\":%d,\"ttl_seen\":%d,\"hops\":%d", def, seen, g_hops);
    json_close();
}

static void frag_trial(struct trial *t, size_t cut) {
    enum { BODY = 1208 };
    uint8_t d[BODY], b[20 + BODY];
    uint32_t id = 0;
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    int one = 1;
    if (fd < 0 || local_addr(&t->dst, &t->src, NULL) < 0 || bind_next(fd, &t->src) < 0) fail(t, "udp");
    t->rawfd = raw_open();
    if (!t->err && t->rawfd < 0) fail(t, "raw-socket");
    if (!t->err && setsockopt(t->rawfd, IPPROTO_IP, IP_NODEFRAG, &one, sizeof one) < 0) fail(t, "nodefrag");
    if (!t->err && (os_rand_seed(d, sizeof d) != 0 || os_rand_seed((unsigned char *)&id, sizeof id) != 0)) fail(t, "random");
    if (!t->err && g_raw + 2 > g_max_raw) {
        errno = EDQUOT;
        fail(t, "budget");
    }
    if (!t->err) {
        id = (id & 0xffff) | 1;
        memcpy(d, &t->src.sin_port, 2);
        memcpy(d + 2, &t->dst.sin_port, 2);
        put16(d + 4, BODY);
        put16(d + 6, 0);
        ip_header(b, 20 + BODY, 64, IPPROTO_UDP, id, 0, &t->src, &t->dst);
        uint16_t ck = sumfin(sum16(d, BODY, sum16(b + 12, 8, 0) + IPPROTO_UDP + BODY));
        put16(d + 6, ck ? ck : 0xffff);
        ip_header(b, 20 + cut, 64, IPPROTO_UDP, id, 0x2000, &t->src, &t->dst);
        memcpy(b + 20, d, cut);
        if (raw_send(t, b, 20 + cut) < 0) fail(t, "fragment-1");
        ip_header(b, 20 + BODY - cut, 64, IPPROTO_UDP, id, (uint32_t)cut / 8, &t->src, &t->dst);
        memcpy(b + 20, d + cut, BODY - cut);
        if (!t->err && raw_send(t, b, 20 + BODY - cut) < 0) fail(t, "fragment-2");
    }
    if (fd >= 0) close(fd);
    trial_close(t);
    json_open(t->kind, t->id, t->ip, ntohs(t->dst.sin_port));
    printf(",\"sport\":%d,\"errno\":%d", ntohs(t->src.sin_port), t->err);
    json_text("stage", t->stage);
    json_frames(t);
    json_close();
}

static int count_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    int n = 0;
    if (!d) return -1;
    while (readdir(d)) n++;
    closedir(d);
    return n - 3;
}

static void par_trial(struct trial *t, int n) {
    static struct trial c[MAX_PAR];
    struct pollfd p[MAX_PAR];
    struct rlimit rl;
    int before = count_fds(), opened = 0, up = 0, got = 0, peak;
    if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur < 1000 && rl.rlim_max >= 1000) {
        rl.rlim_cur = 1000;
        setrlimit(RLIMIT_NOFILE, &rl);
    }
    for (int i = 0; i < n; i++) {
        c[i] = *t;
        p[i].fd = -1;
        p[i].events = POLLOUT;
        p[i].revents = 0;
    }
    for (int i = 0; i < n && !g_stop; i++) {
        if (g_conn >= g_max_conn) {
            errno = EDQUOT;
            fail(t, "budget");
            break;
        }
        c[i].fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        if (c[i].fd < 0 || local_addr(&t->dst, &c[i].src, NULL) < 0 || bind_next(c[i].fd, &c[i].src) < 0) {
            fail(t, "socket");
            break;
        }
        c[i].ttlfd = ttl_open(&c[i].src, &c[i].dst);
        if (c[i].ttlfd < 0) {
            fail(t, "ttl-socket");
            break;
        }
        g_conn++;
        if (connect(c[i].fd, (struct sockaddr *)&t->dst, sizeof t->dst) < 0 && errno != EINPROGRESS) {
            fail(t, "connect");
            break;
        }
        p[i].fd = c[i].fd;
        opened++;
    }
    peak = count_fds();
    long end = now_ms() + DSY_PROBE_TIMEOUT_MS;
    for (int left = opened; left > 0 && !g_stop && now_ms() < end;) {
        if (poll(p, (nfds_t)n, 200) < 0) break;
        for (int i = 0; i < n; i++) {
            if (p[i].fd < 0 || !p[i].revents) continue;
            int e = 0;
            socklen_t l = sizeof e;
            getsockopt(c[i].fd, SOL_SOCKET, SO_ERROR, &e, &l);
            if (e == 0) {
                up++;
                if (ttl_read(c[i].ttlfd, &c[i].synacks) > 0) got++;
            }
            p[i].fd = -1;
            left--;
        }
    }
    for (int i = 0; i < n; i++) trial_close(&c[i]);
    json_open("par", t->id, t->ip, ntohs(t->dst.sin_port));
    printf(",\"n\":%d,\"connected\":%d,\"ttl_read\":%d,\"fds_before\":%d,\"fds_peak\":%d,\"fds_after\":%d,\"errno\":%d",
           n, up, got, before, peak, count_fds(), t->err);
    json_text("stage", t->stage);
    json_close();
}

static const struct kind *find_kind(const char *name, int *row) {
    int used = 0;
    if (!strcmp(name, "user")) *row = USER_ROW;
    if (sscanf(name, "row%d%n", row, &used) == 1 && !name[used]) return *row >= 0 && *row <= DSY_ROWS ? find_kind("row", row) : NULL;
    for (size_t i = 0; i < sizeof kinds / sizeof kinds[0]; i++)
        if (!strcmp(kinds[i].name, name)) return &kinds[i];
    return NULL;
}

static void pause_ms(int ms) {
    struct timespec ts = {ms / 1000, (long)(ms % 1000) * 1000000L};
    if (!g_stop) nanosleep(&ts, NULL);
}

static int plan(void) {
    char line[256];
    int id = 0;
    g_port_at = g_port_lo;
    while (!g_stop && fgets(line, sizeof line, stdin)) {
        char kind[24], ip[16], sni[128];
        int port, count;
        if (line[0] == '\n') continue;
        if (sscanf(line, "%23s %15s %d %127s %d", kind, ip, &port, sni, &count) != 5 || port < 1 || port > 65535 || count < 1) {
            fprintf(stderr, "dsyprobe: bad line: %s", line);
            return 2;
        }
        struct trial base;
        memset(&base, 0, sizeof base);
        base.fd = base.rawfd = base.ttlfd = -1;
        base.ttl_in = -1;
        base.dst.sin_family = AF_INET;
        base.dst.sin_port = htons((uint16_t)port);
        memcpy(base.kind, kind, sizeof base.kind);
        memcpy(base.ip, ip, sizeof base.ip);
        memcpy(base.sni, sni, sizeof base.sni);
        if (inet_pton(AF_INET, ip, &base.dst.sin_addr) != 1 || !allowed(base.dst.sin_addr)) {
            fprintf(stderr, "dsyprobe: %s is not given with --to\n", ip);
            return 2;
        }
        const struct kind *k = find_kind(kind, &base.row);
        int special = !strcmp(kind, "hops") || !strcmp(kind, "frag8") || !strcmp(kind, "frag88") || !strcmp(kind, "par");
        if (base.row == USER_ROW && !g_user.prof.nstages) {
            fprintf(stderr, "dsyprobe: kind user needs --user\n");
            return 2;
        }
        if (!k && !special) {
            fprintf(stderr, "dsyprobe: unknown kind %s\n", kind);
            return 2;
        }
        if (!strcmp(kind, "par")) {
            base.id = ++id;
            par_trial(&base, count > MAX_PAR ? MAX_PAR : count);
            continue;
        }
        for (int i = 0; i < count && !g_stop; i++) {
            struct trial t = base;
            t.id = ++id;
            if (k && k->hop && (g_hops < 0 || g_hops_ip.s_addr != t.dst.sin_addr.s_addr)) {
                fprintf(stderr, "dsyprobe: no hop count for %s\n", ip);
                return 3;
            }
            if (k && g_conn >= g_max_conn) {
                fprintf(stderr, "dsyprobe: connection cap %d reached\n", g_max_conn);
                return 4;
            }
            if (g_raw >= g_max_raw && k && (k->family == K_ODD || k->family == K_ENGINE || k->syn || k->oob)) {
                fprintf(stderr, "dsyprobe: raw packet cap %d reached\n", g_max_raw);
                return 4;
            }
            if (k) tcp_trial(&t, k);
            else if (!strcmp(kind, "hops")) hops_trial(&t);
            else frag_trial(&t, !strcmp(kind, "frag8") ? 8 : 88);
            pause_ms(g_pause);
        }
    }
    return g_stop ? 5 : 0;
}

static int wanted(const uint8_t *b, size_t n) {
    struct in_addr s, d;
    if (n < 20 || b[0] >> 4 != 4) return 0;
    size_t hl = (size_t)(b[0] & 15) * 4;
    memcpy(&s, b + 12, 4);
    memcpy(&d, b + 16, 4);
    int out = allowed(d);
    if (!out && !allowed(s)) return 0;
    if (b[9] != IPPROTO_TCP && b[9] != IPPROTO_UDP) return 0;
    if (((b[6] & 0x1f) << 8 | b[7]) != 0) return b[9] == IPPROTO_UDP;
    if (n < hl + 4) return 0;
    int port = out ? b[hl] << 8 | b[hl + 1] : b[hl + 2] << 8 | b[hl + 3];
    return port >= g_port_lo && port < g_port_lo + PORT_SPAN;
}

static int capture(const char *iface, const char *path) {
    static uint8_t b[65536];
    struct sockaddr_ll ll;
    memset(&ll, 0, sizeof ll);
    ll.sll_family = AF_PACKET;
    ll.sll_protocol = htons(ETH_P_ALL);
    ll.sll_ifindex = (int)if_nametoindex(iface);
    int fd = socket(AF_PACKET, SOCK_DGRAM | SOCK_CLOEXEC, 0), rb = 4 << 20;
    if (fd < 0 || !ll.sll_ifindex || bind(fd, (struct sockaddr *)&ll, sizeof ll) < 0) {
        perror("dsyprobe: capture");
        if (fd >= 0) close(fd);
        return 1;
    }
    setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &rb, sizeof rb);
    FILE *f = fopen(path, "wb");
    if (!f) {
        perror(path);
        close(fd);
        return 1;
    }
    struct {
        uint32_t magic;
        uint16_t major, minor;
        uint32_t zone, sig, snap, link;
    } gh = {0xa1b2c3d4, 2, 4, 0, 0, 65535, 101};
    fwrite(&gh, sizeof gh, 1, f);
    fflush(f);
    int kept = 0;
    while (!g_stop) {
        struct pollfd p = {fd, POLLIN, 0};
        if (poll(&p, 1, 500) <= 0) {
            fflush(f);
            continue;
        }
        ssize_t n = recv(fd, b, sizeof b, 0);
        if (n <= 0 || !wanted(b, (size_t)n)) continue;
        struct timeval tv;
        gettimeofday(&tv, NULL);
        uint32_t h[4] = {(uint32_t)tv.tv_sec, (uint32_t)tv.tv_usec, (uint32_t)n, (uint32_t)n};
        fwrite(h, sizeof h, 1, f);
        fwrite(b, 1, (size_t)n, f);
        kept++;
    }
    struct tpacket_stats ts = {0, 0};
    socklen_t l = sizeof ts;
    getsockopt(fd, SOL_PACKET, PACKET_STATISTICS, &ts, &l);
    int bad = fclose(f) != 0;
    close(fd);
    printf("{\"kind\":\"capture\",\"kept\":%d,\"dropped\":%u}\n", kept, ts.tp_drops);
    return bad;
}

static int number(const char *s, int hi) {
    char *e;
    long v = strtol(s, &e, 10);
    return *s && !*e && v >= 0 && v <= hi ? (int)v : -1;
}

static int read_user(const char *path) {
    char text[DSY_USER_TEXT_MAX + 1];
    FILE *f = fopen(path, "r");
    if (!f) {
        perror(path);
        return -1;
    }
    size_t n = fread(text, 1, sizeof text - 1, f);
    fclose(f);
    text[n] = 0;
    if (!dsy_user_parse(text, &g_user)) return 0;
    fprintf(stderr, "refused: %s\n", g_user.why);
    return 1;
}

static int bench(int argc, char **argv) {
    static const char usage[] =
        "usage: dsyprobe plan --to <ipv4>... --max-raw <n> --max-conn <n> [--pause ms] [--deadline s] [--sport lo] [--ca pem] [--decoy name] [--user file] < plan\n"
        "       dsyprobe capture <iface> <file> --to <ipv4>... [--sport lo] [--deadline s]\n"
        "plan lines: <kind> <ipv4> <port> <sni> <count>, kind row0..row61: a built-in row, 0 for none, kind user: the strategy in the file of --user\n";
    int cap = !strcmp(argv[1], "capture"), i = cap ? 4 : 2, bad = argc < i;
    g_max_raw = g_max_conn = -1;
    for (; !bad && i < argc; i += 2) {
        const char *a = argv[i], *v = i + 1 < argc ? argv[i + 1] : "";
        if (!strcmp(a, "--to")) bad = g_nto >= MAX_TO || inet_pton(AF_INET, v, &g_to[g_nto++]) != 1;
        else if (!strcmp(a, "--max-raw")) bad = (g_max_raw = number(v, HARD_RAW)) < 0;
        else if (!strcmp(a, "--max-conn")) bad = (g_max_conn = number(v, HARD_CONN)) < 0;
        else if (!strcmp(a, "--pause")) bad = (g_pause = number(v, 10000)) < 20;
        else if (!strcmp(a, "--deadline")) bad = (g_deadline = number(v, 3600)) < 1;
        else if (!strcmp(a, "--sport")) bad = (g_port_lo = number(v, 65535 - PORT_SPAN)) < 1024;
        else if (!strcmp(a, "--ca")) tls_set_cert_roots(v);
        else if (!strcmp(a, "--decoy")) g_decoy = v;
        else if (!strcmp(a, "--user")) {
            int rc = read_user(v);
            if (rc) return rc < 0 ? 2 : 6;
        }
        else bad = 1;
    }
    if (bad || !g_nto || (!cap && (g_max_raw < 0 || g_max_conn < 0))) {
        fputs(usage, stderr);
        return 2;
    }
    catch_signals();
    alarm((unsigned)g_deadline);
    return cap ? capture(argv[2], argv[3]) : plan();
}

int main(int argc, char **argv) {
    if (argc > 1 && (!strcmp(argv[1], "plan") || !strcmp(argv[1], "capture"))) return bench(argc, argv);
    if (argc < 4) {
        fprintf(stderr, "usage: dsyprobe <ipv4> <sni> <profile 0..45|all> [repeat]\n");
        return 2;
    }
    signal(SIGPIPE, SIG_IGN);
    const char *ip = argv[1];
    const char *sni = argv[2];
    int repeat = argc > 4 ? atoi(argv[4]) : 1;
    if (repeat < 1) repeat = 1;

    int lo, hi;
    if (strcmp(argv[3], "all") == 0) { lo = 1; hi = 45; }
    else { lo = hi = atoi(argv[3]); }

    for (int rep = 0; rep < repeat; rep++)
        for (int number = lo; number <= hi; number++)
            run(ip, sni, number);
    return 0;
}
