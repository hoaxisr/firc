#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/ssl.h>

#include "unit.h"
#include "xconn.h"
#include "certgen.h"
#include "ckcode.h"
#include "h2wire.h"
#include "hpack.h"
#include "hy2check.h"
static uint64_t t_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}
static uint64_t hp_ms(void) { return t_now_ms(); }

#include "hy2peer.h"
#include "roots.h"
#include "svcget.h"
#include "transport.h"
#include "urlcheck.h"
#include "vless.h"
#include "vless_proto.h"

#define TEST_UUID "12345678-1234-1234-1234-123456789abc"
#define TEST_HOST "svc.example"

static unsigned g_tx = 1;
static int g_nb;
static unsigned char g_root[2048], g_leaf[2048], g_key[512], g_ip_leaf[2048], g_ip_key[512];
static size_t g_root_n, g_leaf_n, g_key_n, g_ip_leaf_n, g_ip_key_n;
static char g_roots_file[256];
#define HY2_TEST_BYTES (3u * 1024u * 1024u)
static uint8_t g_pat[HY2_TEST_BYTES];

static int fixture_init(void) {
    for (size_t i = 0; i < sizeof g_pat; i++) g_pat[i] = (uint8_t)(i * 37u + 11u);
    struct tcg_key *rk = tcg_key_new(), *lk = tcg_key_new(), *ik = tcg_key_new();
    static char pem[4096];
    unsigned char ip4[4] = { 127, 0, 0, 1 };
    int rc = -1;
    if (!rk || !lk || !ik) goto out;
    if (tcg_issue(rk, "svcio root", NULL, 1, NULL, NULL, 0, g_root, sizeof g_root, &g_root_n) != 0) goto out;
    if (tcg_issue(lk, TEST_HOST, NULL, 0, rk, g_root, g_root_n, g_leaf, sizeof g_leaf, &g_leaf_n) != 0) goto out;
    if (tcg_key_der(lk, g_key, sizeof g_key, &g_key_n) != 0) goto out;
    if (tcg_issue_ip4(ik, "127.0.0.1", ip4, rk, g_root, g_root_n, g_ip_leaf, sizeof g_ip_leaf, &g_ip_leaf_n) != 0) goto out;
    if (tcg_key_der(ik, g_ip_key, sizeof g_ip_key, &g_ip_key_n) != 0) goto out;
    if (tcg_der_to_pem(g_root, g_root_n, pem, sizeof pem) != 0) goto out;
    const char *dir = getenv("TMPDIR");
    snprintf(g_roots_file, sizeof g_roots_file, "%s/svciomatch-XXXXXX", dir && dir[0] ? dir : "/tmp");
    int fd = mkstemp(g_roots_file);
    if (fd < 0) goto out;
    size_t n = strlen(pem);
    rc = write(fd, pem, n) == (ssize_t)n ? 0 : -1;
    close(fd);
    if (rc == 0) tls_set_cert_roots(g_roots_file);
    else unlink(g_roots_file);
out:
    tcg_key_free(rk);
    tcg_key_free(lk);
    tcg_key_free(ik);
    return rc;
}

static int listen_loopback(uint16_t *port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in sa = { .sin_family = AF_INET };
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(fd, (struct sockaddr *)&sa, sizeof sa) != 0 || listen(fd, 8) != 0) {
        close(fd);
        return -1;
    }
    socklen_t sl = sizeof sa;
    if (getsockname(fd, (struct sockaddr *)&sa, &sl) != 0) {
        close(fd);
        return -1;
    }
    *port = ntohs(sa.sin_port);
    return fd;
}

static int fd_read_all(int fd, unsigned char *buf, size_t n) {
    for (size_t got = 0; got < n;) {
        struct pollfd p = { .fd = fd, .events = POLLIN, .revents = 0 };
        if (poll(&p, 1, 3000 * (int)g_tx) <= 0) return -1;
        ssize_t r = read(fd, buf + got, n - got);
        if (r <= 0) return -1;
        got += (size_t)r;
    }
    return 0;
}

static int fd_write_all(int fd, const unsigned char *buf, size_t n) {
    for (size_t off = 0; off < n;) {
        ssize_t w = send(fd, buf + off, n - off, MSG_NOSIGNAL);
        if (w <= 0) return -1;
        off += (size_t)w;
    }
    return 0;
}

static int h2_send_frame(int fd, uint8_t type, uint8_t flags, uint32_t sid,
                         const unsigned char *pay, size_t len) {
    unsigned char hdr[9] = {
        (unsigned char)(len >> 16), (unsigned char)(len >> 8), (unsigned char)len,
        type, flags,
        (unsigned char)(sid >> 24), (unsigned char)(sid >> 16), (unsigned char)(sid >> 8), (unsigned char)sid
    };
    if (fd_write_all(fd, hdr, 9) != 0) return -1;
    return len ? fd_write_all(fd, pay, len) : 0;
}

static int h2_send_settings(int fd, int has_init_win, uint32_t init_win) {
    if (!has_init_win) return h2_send_frame(fd, 4, 0, 0, NULL, 0);
    unsigned char b[6] = {
        0, 4,
        (unsigned char)(init_win >> 24), (unsigned char)(init_win >> 16),
        (unsigned char)(init_win >> 8), (unsigned char)init_win
    };
    return h2_send_frame(fd, 4, 0, 0, b, 6);
}

static int h2_send_wu(int fd, uint32_t sid, uint32_t inc) {
    unsigned char b[4] = {
        (unsigned char)(inc >> 24), (unsigned char)(inc >> 16),
        (unsigned char)(inc >> 8), (unsigned char)inc
    };
    return h2_send_frame(fd, 8, 0, sid, b, 4);
}

static int h2_send_200(int fd, uint32_t sid, const char *ctype) {
    unsigned char blk[128];
    size_t n = 0;
    blk[n++] = 0x88;
    if (ctype) {
        size_t cl = strlen(ctype);
        blk[n++] = 0x00;
        blk[n++] = 12;
        memcpy(blk + n, "content-type", 12);
        n += 12;
        blk[n++] = (unsigned char)cl;
        memcpy(blk + n, ctype, cl);
        n += cl;
    }
    return h2_send_frame(fd, 1, 0x04, sid, blk, n);
}

static size_t grpc_pack(const unsigned char *in, size_t n, unsigned char *out) {
    unsigned char vn[5];
    size_t vlen = 0, tmp = n;
    do {
        unsigned char c = (unsigned char)(tmp & 0x7f);
        tmp >>= 7;
        if (tmp) c |= 0x80;
        vn[vlen++] = c;
    } while (tmp);
    size_t mlen = 1 + vlen + n;
    out[0] = 0;
    out[1] = (unsigned char)(mlen >> 24);
    out[2] = (unsigned char)(mlen >> 16);
    out[3] = (unsigned char)(mlen >> 8);
    out[4] = (unsigned char)mlen;
    out[5] = 0x0a;
    memcpy(out + 6, vn, vlen);
    memcpy(out + 6 + vlen, in, n);
    return 5 + mlen;
}

static void init_vless_node(struct vless_node *n, uint16_t port, const char *type, const char *mode) {
    memset(n, 0, sizeof *n);
    n->proto = VLESS_PROTO_VLESS;
    strcpy(n->host, "127.0.0.1");
    n->port = port;
    strcpy(n->uuid, TEST_UUID);
    strcpy(n->type, type);
    strcpy(n->security, "none");
    if (mode) snprintf(n->mode, sizeof n->mode, "%s", mode);
    if (!strcmp(type, "grpc")) strcpy(n->service, "gun");
    if (!strcmp(type, "xhttp")) strcpy(n->path, "/xh");
}

static int write_all_io(const struct tls13_io *io, const unsigned char *b, size_t n) {
    for (size_t off = 0; off < n;) {
        long w = io->wr(io->u, b + off, n - off);
        if (w <= 0) return (int)w;
        off += (size_t)w;
    }
    return 0;
}

struct vsrv {
    int lfd, reject, saw_v6, stop;
    size_t extra;
    uint16_t port;
    pthread_t th;
};

static void *vsrv_main(void *arg) {
    struct vsrv *s = arg;
    while (!__atomic_load_n(&s->stop, __ATOMIC_ACQUIRE)) {
        struct pollfd p = { .fd = s->lfd, .events = POLLIN, .revents = 0 };
        if (poll(&p, 1, 20) <= 0) continue;
        int fd = accept(s->lfd, NULL, NULL);
        if (fd < 0) continue;
        unsigned char buf[1024];
        ssize_t r = read(fd, buf, sizeof buf);
        if (r > 22) {
            if (buf[21] == 3) s->saw_v6 = 1;
            if (__atomic_load_n(&s->reject, __ATOMIC_ACQUIRE)) {
                unsigned char bad[2] = { 1, 0 };
                (void)fd_write_all(fd, bad, 2);
            } else {
                unsigned char hdr[2] = { 0, 0 };
                (void)fd_write_all(fd, hdr, 2);
                (void)fd_write_all(fd, (const unsigned char *)"OK", 2);
                unsigned char more[512];
                memset(more, 'm', sizeof more);
                for (size_t left = s->extra; left; left -= sizeof more) (void)fd_write_all(fd, more, sizeof more);
            }
        }
        close(fd);
    }
    return NULL;
}

static void t_vless_tcp_and_codes(void) {
    struct vsrv s;
    memset(&s, 0, sizeof s);
    s.lfd = listen_loopback(&s.port);
    check("vsrv listen", 1, s.lfd >= 0);
    pthread_create(&s.th, NULL, vsrv_main, &s);

    struct vless_node n;
    init_vless_node(&n, s.port, "tcp", NULL);
    struct svc_stream st;
    char why[128];
    int hs = -1;
    struct ck ck;

    ck_clear();
    int rc = vless_svc_open_ex(&n, "2001:db8::1", 443, t_now_ms() + 3000 * g_tx, NULL, NULL, &hs, &st, why, sizeof why);
    check("vless tcp v6 open", 0, rc);
    check("vless tcp hs >= 1", 1, hs >= 1);
    check("vless tcp v6 wr", 4, (int)st.io.wr(st.io.u, (const unsigned char *)"PING", 4));
    unsigned char buf[16];
    check("vless tcp v6 rd", 2, (int)st.io.rd(st.io.u, buf, sizeof buf));
    check("vless tcp saw OK", 0, memcmp(buf, "OK", 2));
    check("vless tcp clean eof", 0, (int)st.io.rd(st.io.u, buf, sizeof buf));
    st.close(st.u);

    __atomic_store_n(&s.reject, 1, __ATOMIC_RELEASE);
    ck_clear();
    rc = vless_svc_open_ex(&n, "127.0.0.1", 80, t_now_ms() + 3000 * g_tx, NULL, NULL, NULL, &st, why, sizeof why);
    check("vless reject open", 0, rc);
    (void)st.io.wr(st.io.u, (const unsigned char *)"X", 1);
    check("vless reject rd -1", -1, (int)st.io.rd(st.io.u, buf, sizeof buf));
    check("vless reject failed", 1, st.node_failed(st.u));
    st.close(st.u);

    __atomic_store_n(&s.stop, 1, __ATOMIC_RELEASE);
    pthread_join(s.th, NULL);
    check("vless tcp wire used IPv6", 1, s.saw_v6);
    close(s.lfd);

    ck_clear();
    rc = vless_svc_open_ex(&n, "127.0.0.1", 80, t_now_ms() + 2000 * g_tx, NULL, NULL, NULL, &st, why, sizeof why);
    ck_get(&ck);
    check("vless closed port rc", -1, rc);
    check("vless closed port ck", CK_TCP_REFUSED, ck.code);

    strcpy(n.uuid, "this-uuid-is-too-long-to-be-a-derived-vless-uuid");
    ck_clear();
    rc = vless_svc_open_ex(&n, "127.0.0.1", 80, t_now_ms() + 2000 * g_tx, NULL, NULL, NULL, &st, why, sizeof why);
    ck_get(&ck);
    check("vless bad uuid rc", -1, rc);
    check("vless bad uuid ck", CK_BAD_LINK, ck.code);
}

static void t_a_vless_stream_counts_what_it_received_and_nobody_read(void) {
    struct vsrv s;
    memset(&s, 0, sizeof s);
    s.extra = 40u * 512u;
    s.lfd = listen_loopback(&s.port);
    pthread_create(&s.th, NULL, vsrv_main, &s);
    struct vless_node n;
    init_vless_node(&n, s.port, "tcp", NULL);
    struct svc_stream st;
    memset(&st, 0, sizeof st);
    char why[128];
    int rc = vless_svc_open_ex(&n, "127.0.0.1", 80, t_now_ms() + 3000 * g_tx, NULL, NULL, NULL, &st, why, sizeof why);
    check("vless unread: open", 0, rc);
    (void)st.io.wr(st.io.u, (const unsigned char *)"PING", 4);
    unsigned char buf[1];
    check("vless unread: one byte read", 1, (int)st.io.rd(st.io.u, buf, sizeof buf));
    size_t want = 1 + s.extra, got = 0;
    for (int i = 0; i < 300 && got != want; i++) {
        usleep(10000);
        got = st.unread(st.u);
    }
    check("vless unread: the rest, in our buffer and in the socket", (long)want, (long)got);
    st.close(st.u);
    __atomic_store_n(&s.stop, 1, __ATOMIC_RELEASE);
    pthread_join(s.th, NULL);
    close(s.lfd);
}

struct grpc_srv {
    int lfd, mode, uuid_hits, client_ready;
    uint16_t port;
    size_t rx_data;
    pthread_t th;
};

static void *grpc_srv_main(void *arg) {
    struct grpc_srv *s = arg;
    int fd = accept(s->lfd, NULL, NULL);
    if (fd < 0) return NULL;
    unsigned char pre[24];
    if (fd_read_all(fd, pre, 24) != 0) goto out;
    (void)h2_send_settings(fd, 1, 512);
    int replied = 0;
    for (;;) {
        unsigned char fh[9], pay[16500];
        if (fd_read_all(fd, fh, 9) != 0) break;
        size_t flen = ((size_t)fh[0] << 16) | ((size_t)fh[1] << 8) | fh[2];
        uint8_t ftype = fh[3], fflags = fh[4];
        uint32_t fsid = ((uint32_t)(fh[5] & 0x7f) << 24) | ((uint32_t)fh[6] << 16) |
                        ((uint32_t)fh[7] << 8) | fh[8];
        if (flen > sizeof pay || (flen && fd_read_all(fd, pay, flen) != 0)) break;
        if (ftype == 4 && !(fflags & 1)) {
            (void)h2_send_frame(fd, 4, 1, 0, NULL, 0);
        } else if (ftype == 1 && !replied) {
            replied = 1;
            (void)h2_send_200(fd, fsid, "application/grpc");
            if (s->mode == 0) {
                unsigned char inner[602];
                inner[0] = 0;
                inner[1] = 0;
                memset(inner + 2, 'G', 600);
                unsigned char msg[620];
                size_t mn = grpc_pack(inner, sizeof inner, msg);
                (void)h2_send_frame(fd, 0, 0, fsid, msg, mn);
            } else if (s->mode == 3) {
                unsigned char inner[24];
                inner[0] = 0;
                inner[1] = 0;
                static const unsigned char u[16] = {
                    0x12, 0x34, 0x56, 0x78, 0x12, 0x34, 0x12, 0x34,
                    0x12, 0x34, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc
                };
                memcpy(inner + 2, u, 16);
                inner[18] = 0;
                inner[19] = 0;
                inner[20] = 1;
                inner[21] = 0;
                inner[22] = 0;
                inner[23] = 'R';
                unsigned char msg[48];
                size_t mn = grpc_pack(inner, sizeof inner, msg);
                (void)h2_send_frame(fd, 0, 0, fsid, msg, mn);
                for (int i = 0; i < 200 && !__atomic_load_n(&s->client_ready, __ATOMIC_ACQUIRE); i++)
                    usleep(5000);
                usleep(60000 * g_tx);
                (void)h2_send_wu(fd, 0, 65536);
                (void)h2_send_wu(fd, fsid, 65536);
            } else if (s->mode == 1) {
                unsigned char inner[302];
                inner[0] = 0;
                inner[1] = 0;
                memset(inner + 2, 'E', 300);
                unsigned char msg[320];
                size_t mn = grpc_pack(inner, sizeof inner, msg);
                (void)h2_send_frame(fd, 0, 0, fsid, msg, mn);
                usleep(50000 * g_tx);
                (void)h2_send_frame(fd, 0, 1, fsid, NULL, 0);
                usleep(150000 * g_tx);
                break;
            } else {
                unsigned char inner[302];
                inner[0] = 0;
                inner[1] = 0;
                memset(inner + 2, 'X', 300);
                unsigned char msg[320];
                size_t mn = grpc_pack(inner, sizeof inner, msg);
                (void)h2_send_frame(fd, 0, 0, fsid, msg, mn);
                usleep(50000 * g_tx);
                unsigned char combo[20] = {
                    0, 0, 1, 0, 0,
                    (unsigned char)(fsid >> 24), (unsigned char)(fsid >> 16),
                    (unsigned char)(fsid >> 8), (unsigned char)fsid,
                    'Y',
                    0, 0, 1, 0, 0x08,
                    (unsigned char)(fsid >> 24), (unsigned char)(fsid >> 16),
                    (unsigned char)(fsid >> 8), (unsigned char)fsid,
                    0x05
                };
                (void)fd_write_all(fd, combo, sizeof combo);
                usleep(150000 * g_tx);
                break;
            }
        } else if (ftype == 0) {
            static const unsigned char want_uuid[16] = {
                0x12, 0x34, 0x56, 0x78, 0x12, 0x34, 0x12, 0x34,
                0x12, 0x34, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc
            };
            if (flen >= 16) {
                for (size_t i = 0; i + 16 <= flen; i++) {
                    if (!memcmp(pay + i, want_uuid, 16)) {
                        s->uuid_hits++;
                        i += 15;
                    }
                }
            }
            size_t prev_rx = s->rx_data;
            s->rx_data += flen;
            if (s->mode == 0 && prev_rx == 0 && s->rx_data > 0) {
                for (int i = 0; i < 200 && !__atomic_load_n(&s->client_ready, __ATOMIC_ACQUIRE); i++)
                    usleep(5000);
                usleep(60000 * g_tx);
                (void)h2_send_wu(fd, 0, 65536);
                (void)h2_send_wu(fd, fsid, 65536);
            }
            if (s->mode == 0 && s->rx_data >= 16384) {
                (void)h2_send_frame(fd, 0, 1, fsid, NULL, 0);
                usleep(150000 * g_tx);
                break;
            }
        }
    }
out:
    close(fd);
    return NULL;
}

static void t_vless_grpc_cases(void) {
    for (int mode = 0; mode < 3; mode++) {
        struct grpc_srv s;
        memset(&s, 0, sizeof s);
        s.mode = mode;
        s.lfd = listen_loopback(&s.port);
        check("grpc listen", 1, s.lfd >= 0);
        pthread_create(&s.th, NULL, grpc_srv_main, &s);

        struct vless_node n;
        init_vless_node(&n, s.port, "grpc", "gun");
        struct svc_stream st;
        char why[128];
        int rc = vless_svc_open_ex(&n, "127.0.0.1", 80, t_now_ms() + 3000 * g_tx, NULL, NULL, NULL, &st, why, sizeof why);
        check("grpc open", 0, rc);
        if (mode == 0) {
            check("grpc trigger 1B write", 1, (int)st.io.wr(st.io.u, (const unsigned char *)"A", 1));
            unsigned char first = 0;
            check("grpc pre-read 1B loads SETTINGS(512)", 1, (int)st.io.rd(st.io.u, &first, 1));
            __atomic_store_n(&s.client_ready, 1, __ATOMIC_RELEASE);
            unsigned char *big = malloc(16384);
            memset(big, 'A', 16384);
            uint64_t t0 = t_now_ms();
            int wrc = write_all_io(&st.io, big, 16384);
            uint64_t dt = t_now_ms() - t0;
            free(big);
            check("grpc 16KiB + pend>257 write ok", 0, wrc);
            check("grpc mode0 blocked on ewindow", 1, dt >= 25ull * g_tx);
            unsigned char buf[1024];
            size_t got = 1;
            while (got < 600) {
                long r = st.io.rd(st.io.u, buf + got, sizeof buf - got);
                if (r <= 0) break;
                got += (size_t)r;
            }
            check("grpc pend preserved 600B", 600, (int)got);
            check("grpc clean eof after data", 0, (int)st.io.rd(st.io.u, buf, sizeof buf));
        } else {
            check("grpc trigger 1B write", 1, (int)st.io.wr(st.io.u, (const unsigned char *)"A", 1));
            unsigned char first = 0;
            check("grpc pre-read 1B loads SETTINGS(512)", 1, (int)st.io.rd(st.io.u, &first, 1));
            unsigned char *big2 = malloc(16384);
            memset(big2, 'B', 16384);
            uint64_t t1 = t_now_ms();
            int wrc2 = write_all_io(&st.io, big2, 16384);
            uint64_t dt2 = t_now_ms() - t1;
            free(big2);
            if (mode == 1) {
                check("grpc rx_eof exits wr immediately", -1, wrc2);
                check("grpc rx_eof did not spin", 1, dt2 < 1000ull * g_tx);
                unsigned char buf[512];
                size_t got = 1;
                long r;
                while ((r = st.io.rd(st.io.u, buf, sizeof buf)) > 0) got += (size_t)r;
                check("grpc rx_eof drains pend then 0", 1, got == 300 && r == 0);
            } else {
                check("grpc pend_err fails wr", -1, wrc2);
                unsigned char buf[512];
                long r;
                while ((r = st.io.rd(st.io.u, buf, sizeof buf)) > 0) {}
                check("grpc pend_err rd is -1 not 0", -1, (int)r);
            }
        }
        st.close(st.u);
        pthread_join(s.th, NULL);
        close(s.lfd);
    }
}

struct xh_srv {
    int lfd_up, lfd_dl, mode, got_up;
    uint16_t port_up, port_dl;
    pthread_t th_up, th_dl;
};

static void *xh_up_main(void *arg) {
    struct xh_srv *s = arg;
    int fd = accept(s->lfd_up, NULL, NULL);
    if (fd < 0) return NULL;
    unsigned char pre[24];
    if (fd_read_all(fd, pre, 24) != 0) goto out;
    (void)h2_send_settings(fd, 1, 512);
    for (;;) {
        unsigned char fh[9], pay[16500];
        if (fd_read_all(fd, fh, 9) != 0) break;
        size_t flen = ((size_t)fh[0] << 16) | ((size_t)fh[1] << 8) | fh[2];
        uint8_t ftype = fh[3], fflags = fh[4];
        uint32_t fsid = ((uint32_t)(fh[5] & 0x7f) << 24) | ((uint32_t)fh[6] << 16) |
                        ((uint32_t)fh[7] << 8) | fh[8];
        if (flen > sizeof pay || (flen && fd_read_all(fd, pay, flen) != 0)) break;
        if (ftype == 4 && !(fflags & 1)) {
            (void)h2_send_frame(fd, 4, 1, 0, NULL, 0);
        } else if (ftype == 0 && fsid) {
            __atomic_add_fetch(&s->got_up, (int)flen, __ATOMIC_RELEASE);
            usleep(35000 * g_tx);
            (void)h2_send_200(fd, fsid, NULL);
            (void)h2_send_frame(fd, 0, 1, fsid, NULL, 0);
            (void)h2_send_wu(fd, 0, 65536);
            (void)h2_send_wu(fd, fsid, 65536);
        } else if (ftype == 1 && (fflags & 1) && s->mode == 0) {
            (void)h2_send_200(fd, fsid, NULL);
            (void)h2_send_frame(fd, 0, 1, fsid, NULL, 0);
        }
    }
out:
    close(fd);
    return NULL;
}

static void *xh_dl_main(void *arg) {
    struct xh_srv *s = arg;
    int fd = accept(s->lfd_dl, NULL, NULL);
    if (fd < 0) return NULL;
    unsigned char pre[24];
    if (fd_read_all(fd, pre, 24) != 0) goto out;
    (void)h2_send_settings(fd, 0, 0);
    for (;;) {
        unsigned char fh[9], pay[4096];
        if (fd_read_all(fd, fh, 9) != 0) break;
        size_t flen = ((size_t)fh[0] << 16) | ((size_t)fh[1] << 8) | fh[2];
        uint8_t ftype = fh[3], fflags = fh[4];
        uint32_t fsid = ((uint32_t)(fh[5] & 0x7f) << 24) | ((uint32_t)fh[6] << 16) |
                        ((uint32_t)fh[7] << 8) | fh[8];
        if (flen > sizeof pay || (flen && fd_read_all(fd, pay, flen) != 0)) break;
        if (ftype == 4 && !(fflags & 1)) {
            (void)h2_send_frame(fd, 4, 1, 0, NULL, 0);
        } else if (ftype == 1) {
            (void)h2_send_200(fd, fsid, NULL);
            unsigned char rsp[4] = { 0, 0, 'X', 'H' };
            (void)h2_send_frame(fd, 0, 1, fsid, rsp, 4);
        }
    }
out:
    close(fd);
    return NULL;
}

static void t_vless_xhttp_split(void) {
    struct xh_srv s;
    memset(&s, 0, sizeof s);
    s.lfd_up = listen_loopback(&s.port_up);
    s.lfd_dl = listen_loopback(&s.port_dl);
    check("xh listen", 1, s.lfd_up >= 0 && s.lfd_dl >= 0);
    pthread_create(&s.th_up, NULL, xh_up_main, &s);
    pthread_create(&s.th_dl, NULL, xh_dl_main, &s);

    struct vless_node n, dl;
    init_vless_node(&n, s.port_up, "xhttp", "packet-up");
    init_vless_node(&dl, s.port_dl, "xhttp", "packet-up");
    n.xhx = "scMaxBufferedPosts=1";
    n.post_from = n.post_to = 512;
    n.dl = &dl;
    struct svc_stream st;
    char why[128];
    int rc = vless_svc_open_ex(&n, "127.0.0.1", 80, t_now_ms() + 3000 * g_tx, NULL, NULL, NULL, &st, why, sizeof why);
    check("xhttp split open", 0, rc);
    if (rc == 0) {
        usleep(20000 * g_tx);
        unsigned char payload[1024];
        memset(payload, 'Z', sizeof payload);
        uint64_t t0 = t_now_ms();
        check("xhttp packet-up 512B win wr", 0, write_all_io(&st.io, payload, sizeof payload));
        check("xhttp packet-up waited on slot/window", 1, t_now_ms() - t0 >= 15ull * g_tx);
        unsigned char rx[16];
        check("xhttp split dl rd", 2, (int)st.io.rd(st.io.u, rx, sizeof rx));
        check("xhttp split dl data", 0, memcmp(rx, "XH", 2));
        check("xhttp split clean eof", 0, (int)st.io.rd(st.io.u, rx, sizeof rx));
        for (int i = 0; i < 50 && __atomic_load_n(&s.got_up, __ATOMIC_ACQUIRE) < 1024; i++) usleep(10000);
        check("xhttp upload used priv[0]", 1, __atomic_load_n(&s.got_up, __ATOMIC_ACQUIRE) >= 1024);
        st.close(st.u);
    }
    pthread_join(s.th_up, NULL);
    pthread_join(s.th_dl, NULL);
    close(s.lfd_up);
    close(s.lfd_dl);
}

struct hsrv {
    struct hy2peer p;
    pthread_t th;
    int stop, running, reset;
};

static void *hsrv_main(void *arg) {
    struct hsrv *s = arg;
    int ep = epoll_create1(EPOLL_CLOEXEC);
    struct epoll_event ev = { .events = EPOLLIN };
    epoll_ctl(ep, EPOLL_CTL_ADD, qc_fd(s->p.q), &ev);
    while (!__atomic_load_n(&s->stop, __ATOMIC_ACQUIRE)) {
        int t = qc_timeout_ms(s->p.q);
        if (t < 0 || t > 10) t = 10;
        struct epoll_event e;
        if (epoll_wait(ep, &e, 1, t) > 0) (void)qc_on_readable(s->p.q);
        if (qc_timeout_ms(s->p.q) == 0) (void)qc_on_timer(s->p.q);
        int rst = __atomic_load_n(&s->reset, __ATOMIC_ACQUIRE);
        for (int i = 0; i < HP_MAXST; i++) {
            struct hp_st *st = &s->p.st[i];
            if (!st->used || !st->responded || st->out.fin) continue;
            if (!rst) {
                st->out.fin = 1;
            } else if (st->seen.n >= 4) {
                (void)qc_stream_reset(s->p.q, st->sid, 0);
                st->out.fin = 1;
            }
        }
        hp_drain(&s->p);
        qc_flush(s->p.q);
    }
    close(ep);
    return NULL;
}

static uint16_t hsrv_start(struct hsrv *s, size_t send_bytes, int refuse) {
    memset(s, 0, sizeof *s);
    hp_init(&s->p, g_pat);
    s->p.echo = 0;
    s->p.keep = 1;
    s->p.send_bytes = send_bytes;
    s->p.refuse = refuse;
    struct qc_srv_cfg sc;
    memset(&sc, 0, sizeof sc);
    sc.bind_host = "127.0.0.1";
    sc.alpn = "h3";
    sc.cert_der = g_leaf;
    sc.cert_n = g_leaf_n;
    sc.key_der = g_key;
    sc.key_n = g_key_n;
    sc.datagram_max = 1200;
    sc.no_batch = g_nb;
    if (hp_listen(&s->p, &sc) != 0) return 0;
    if (pthread_create(&s->th, NULL, hsrv_main, s) != 0) return 0;
    s->running = 1;
    return qc_local_port(s->p.q);
}

static void hsrv_stop(struct hsrv *s) {
    if (s->running) {
        __atomic_store_n(&s->stop, 1, __ATOMIC_RELEASE);
        pthread_join(s->th, NULL);
        s->running = 0;
    }
    hp_free(&s->p);
}

static int stop_after_flag(void *u) { return __atomic_load_n((int *)u, __ATOMIC_ACQUIRE); }

static void t_hy2_3mib_and_cancel(void) {
    static struct hsrv s;
    const size_t want = 3u * 1024u * 1024u;
    uint16_t port = hsrv_start(&s, want, 0);
    check("hy2 listen", 1, port > 0);
    struct vless_node n;
    memset(&n, 0, sizeof n);
    n.proto = VLESS_PROTO_HY2;
    strcpy(n.host, "127.0.0.1");
    n.port = port;
    strcpy(n.sni, TEST_HOST);
    n.auth = "secret";
    struct svc_stream st;
    char why[128];
    int hs = -1;
    int rc = hy2_svc_open_ex(&n, "127.0.0.1", 80, t_now_ms() + 15000 * g_tx, NULL, NULL, &hs, &st, why, sizeof why);
    check("hy2 open 3MiB", 0, rc);
    check("hy2 hs >= 1", 1, hs >= 1);
    check("hy2 wr req", 4, (int)st.io.wr(st.io.u, (const unsigned char *)"GET ", 4));
    unsigned char buf[32768];
    size_t got = (size_t)st.io.rd(st.io.u, buf, 1);
    check("hy2 unread counts the rest of the datagram", 1, got == 1 && st.unread(st.u) >= 500);
    int bad = buf[0] != g_pat[0];
    long r;
    while ((r = st.io.rd(st.io.u, buf, sizeof buf)) > 0) {
        for (long i = 0; i < r; i++)
            if (buf[i] != g_pat[(got + (size_t)i) % sizeof g_pat]) {
                bad = 1;
                break;
            }
        got += (size_t)r;
    }
    check("hy2 3MiB clean eof", 0, (int)r);
    check("hy2 3MiB exact bytes", 1, got == want);
    check("hy2 3MiB bytes match", 0, bad);
    st.close(st.u);
    hsrv_stop(&s);

    int stop_f = 1;
    ck_clear();
    rc = hy2_svc_open_ex(&n, "127.0.0.1", 80, t_now_ms() + 5000 * g_tx, stop_after_flag, &stop_f, NULL, &st, why, sizeof why);
    check("hy2 open cancel", SVC_ECANCEL, rc);

    port = hsrv_start(&s, 0, 1);
    n.port = port;
    ck_clear();
    rc = hy2_svc_open_ex(&n, "127.0.0.1", 80, t_now_ms() + 5000 * g_tx, NULL, NULL, NULL, &st, why, sizeof why);
    check("hy2 refuse open", 0, rc);
    if (rc == 0) {
        (void)st.io.wr(st.io.u, (const unsigned char *)"GET ", 4);
        long rr = st.io.rd(st.io.u, buf, sizeof buf);
        struct ck ck;
        ck_get(&ck);
        check("hy2 refuse rd -1", -1, (int)rr);
        check("hy2 refuse ck CK_TARGET_UNREACHABLE", CK_TARGET_UNREACHABLE, ck.code);
        st.close(st.u);
    }
    hsrv_stop(&s);
}

static int stop_never(void *u) {
    (void)u;
    return 0;
}

static void t_a_hy2_stream_reset_reads_as_a_close_on_the_group_check_path(void) {
    static struct hsrv s;
    uint16_t port = hsrv_start(&s, 0, 0);
    __atomic_store_n(&s.reset, 1, __ATOMIC_RELEASE);
    check("hy2 reset listen", 1, port > 0);
    struct vless_node n;
    memset(&n, 0, sizeof n);
    n.proto = VLESS_PROTO_HY2;
    strcpy(n.host, "127.0.0.1");
    n.port = port;
    strcpy(n.sni, TEST_HOST);
    n.auth = "secret";
    struct svc_stream st;
    char why[128];
    unsigned char buf[256];
    int rc = hy2_svc_open_ex(&n, "127.0.0.1", 80, t_now_ms() + 5000 * g_tx, NULL, NULL, NULL, &st, why, sizeof why);
    check("hy2 reset open without stop", 0, rc);
    if (rc == 0) {
        (void)st.io.wr(st.io.u, (const unsigned char *)"GET ", 4);
        check("hy2 reset without stop reads 0", 0, (int)st.io.rd(st.io.u, buf, sizeof buf));
        st.close(st.u);
    }
    hsrv_stop(&s);
    n.port = hsrv_start(&s, 0, 0);
    __atomic_store_n(&s.reset, 1, __ATOMIC_RELEASE);
    rc = hy2_svc_open_ex(&n, "127.0.0.1", 80, t_now_ms() + 5000 * g_tx, stop_never, NULL, NULL, &st, why, sizeof why);
    check("hy2 reset open with stop", 0, rc);
    if (rc == 0) {
        (void)st.io.wr(st.io.u, (const unsigned char *)"GET ", 4);
        check("hy2 reset with stop reads -1", -1, (int)st.io.rd(st.io.u, buf, sizeof buf));
        st.close(st.u);
    }
    hsrv_stop(&s);
}

static int ws_recv_cb(WOLFSSL *s, char *b, int n, void *u) {
    (void)s;
    ssize_t r = read(*(int *)u, b, (size_t)n);
    if (r > 0) return (int)r;
    if (r == 0) return WOLFSSL_CBIO_ERR_CONN_CLOSE;
    return errno == EINTR ? WOLFSSL_CBIO_ERR_ISR : WOLFSSL_CBIO_ERR_GENERAL;
}

static int ws_send_cb(WOLFSSL *s, char *b, int n, void *u) {
    (void)s;
    ssize_t w = send(*(int *)u, b, (size_t)n, MSG_NOSIGNAL);
    if (w > 0) return (int)w;
    return errno == EINTR ? WOLFSSL_CBIO_ERR_ISR : WOLFSSL_CBIO_ERR_CONN_CLOSE;
}

static int ssl_read_all(WOLFSSL *ssl, unsigned char *buf, size_t n) {
    for (size_t got = 0; got < n;) {
        int r = wolfSSL_read(ssl, buf + got, (int)(n - got));
        if (r <= 0) return -1;
        got += (size_t)r;
    }
    return 0;
}

struct tt_srv {
    int lfd, mode;
    uint16_t port;
    pthread_t th;
};

static void *tt_srv_main(void *arg) {
    struct tt_srv *s = arg;
    WOLFSSL_CTX *ctx = wolfSSL_CTX_new(wolfTLSv1_3_server_method());
    if (!ctx) return NULL;
    wolfSSL_CTX_SetIORecv(ctx, ws_recv_cb);
    wolfSSL_CTX_SetIOSend(ctx, ws_send_cb);
    wolfSSL_CTX_use_certificate_buffer(ctx, g_leaf, (long)g_leaf_n, WOLFSSL_FILETYPE_ASN1);
    wolfSSL_CTX_use_PrivateKey_buffer(ctx, g_key, (long)g_key_n, WOLFSSL_FILETYPE_ASN1);
    int fd = accept(s->lfd, NULL, NULL);
    if (fd >= 0) {
        WOLFSSL *ssl = wolfSSL_new(ctx);
        char alpn[] = "h2";
        wolfSSL_UseALPN(ssl, alpn, 2, WOLFSSL_ALPN_CONTINUE_ON_MISMATCH);
        wolfSSL_SetIOReadCtx(ssl, &fd);
        wolfSSL_SetIOWriteCtx(ssl, &fd);
        if (wolfSSL_accept(ssl) == WOLFSSL_SUCCESS) {
            unsigned char pre[24];
            if (ssl_read_all(ssl, pre, 24) == 0) {
                if (s->mode == 2) {
                    unsigned char st[15] = { 0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 0, 0, 2, 0 };
                    (void)wolfSSL_write(ssl, st, sizeof st);
                } else {
                    static const unsigned char st[9] = { 0, 0, 0, 4, 0, 0, 0, 0, 0 };
                    (void)wolfSSL_write(ssl, st, sizeof st);
                }
                int sent_wu = 0;
                size_t rx_total = 0;
                for (;;) {
                    unsigned char fh[9], pay[4096];
                    if (ssl_read_all(ssl, fh, 9) != 0) break;
                    size_t flen = ((size_t)fh[0] << 16) | ((size_t)fh[1] << 8) | fh[2];
                    uint8_t ftype = fh[3], fflags = fh[4];
                    uint32_t fsid = ((uint32_t)(fh[5] & 0x7f) << 24) | ((uint32_t)fh[6] << 16) |
                                    ((uint32_t)fh[7] << 8) | fh[8];
                    if (flen > sizeof pay || (flen && ssl_read_all(ssl, pay, flen) != 0)) break;
                    if (ftype == 4 && !(fflags & 1)) {
                        static const unsigned char ack[9] = { 0, 0, 0, 4, 1, 0, 0, 0, 0 };
                        (void)wolfSSL_write(ssl, ack, sizeof ack);
                    } else if (ftype == 1) {
                        unsigned char h200[10] = { 0, 0, 1, 1, 4,
                            (unsigned char)(fsid >> 24), (unsigned char)(fsid >> 16),
                            (unsigned char)(fsid >> 8), (unsigned char)fsid, 0x88 };
                        (void)wolfSSL_write(ssl, h200, sizeof h200);
                        if (s->mode == 0) {
                            unsigned char df[11] = { 0, 0, 2, 0, 1,
                                (unsigned char)(fsid >> 24), (unsigned char)(fsid >> 16),
                                (unsigned char)(fsid >> 8), (unsigned char)fsid, 'T', 'T' };
                            (void)wolfSSL_write(ssl, df, sizeof df);
                        } else if (s->mode == 1) {
                            unsigned char rs[13] = { 0, 0, 4, 3, 0,
                                (unsigned char)(fsid >> 24), (unsigned char)(fsid >> 16),
                                (unsigned char)(fsid >> 8), (unsigned char)fsid, 0, 0, 0, 8 };
                            (void)wolfSSL_write(ssl, rs, sizeof rs);
                        } else {
                            unsigned char df[12] = { 0, 0, 3, 0, 0,
                                (unsigned char)(fsid >> 24), (unsigned char)(fsid >> 16),
                                (unsigned char)(fsid >> 8), (unsigned char)fsid, 'P', 'R', 'E' };
                            (void)wolfSSL_write(ssl, df, sizeof df);
                        }
                    } else if (ftype == 0 && s->mode == 2) {
                        rx_total += flen;
                        if (!sent_wu) {
                            sent_wu = 1;
                            usleep(40000 * g_tx);
                            unsigned char wu0[13] = { 0, 0, 4, 8, 0, 0, 0, 0, 0, 0, 1, 0, 0 };
                            unsigned char wus[13] = { 0, 0, 4, 8, 0,
                                (unsigned char)(fsid >> 24), (unsigned char)(fsid >> 16),
                                (unsigned char)(fsid >> 8), (unsigned char)fsid, 0, 1, 0, 0 };
                            (void)wolfSSL_write(ssl, wu0, sizeof wu0);
                            (void)wolfSSL_write(ssl, wus, sizeof wus);
                        }
                        if (rx_total >= 1024) {
                            unsigned char df[9] = { 0, 0, 0, 0, 1,
                                (unsigned char)(fsid >> 24), (unsigned char)(fsid >> 16),
                                (unsigned char)(fsid >> 8), (unsigned char)fsid };
                            (void)wolfSSL_write(ssl, df, sizeof df);
                            usleep(100000 * g_tx);
                            break;
                        }
                    }
                }
            }
        }
        wolfSSL_free(ssl);
        close(fd);
    }
    wolfSSL_CTX_free(ctx);
    return NULL;
}

static void t_tt_cases(void) {
    for (int mode = 0; mode < 3; mode++) {
        struct tt_srv s;
        memset(&s, 0, sizeof s);
        s.mode = mode;
        s.lfd = listen_loopback(&s.port);
        check("tt listen", 1, s.lfd >= 0);
        pthread_create(&s.th, NULL, tt_srv_main, &s);

        struct vless_node n;
        memset(&n, 0, sizeof n);
        n.proto = VLESS_PROTO_TT;
        strcpy(n.host, "127.0.0.1");
        n.port = s.port;
        strcpy(n.security, "tls");
        strcpy(n.sni, TEST_HOST);
        n.tt_sni_set = 1;
        n.auth = "user:pass";
        n.tt_ulen = 4;
        struct svc_stream st;
        char why[128];
        int hs = -1;
        int rc = tt_svc_open_ex(&n, "127.0.0.1", 80, t_now_ms() + 3000 * g_tx, NULL, NULL, &hs, &st, why, sizeof why);
        check("tt open", 0, rc);
        check("tt hs >= 1", 1, hs >= 1);
        unsigned char buf[16];
        if (rc == 0) {
            if (mode == 0) {
                check("tt first byte", 1, (int)st.io.rd(st.io.u, buf, 1));
                check("tt unread counts the second", 1, st.unread(st.u) >= 1);
                check("tt clean rd", 1, (int)st.io.rd(st.io.u, buf + 1, sizeof buf - 1));
                check("tt clean data", 0, memcmp(buf, "TT", 2));
                check("tt clean eof", 0, (int)st.io.rd(st.io.u, buf, sizeof buf));
            } else if (mode == 1) {
                check("tt rst rd -1", -1, (int)st.io.rd(st.io.u, buf, sizeof buf));
            } else {
                unsigned char payload[1024];
                memset(payload, 'T', sizeof payload);
                uint64_t t0 = t_now_ms();
                check("tt ewindow with rx buffered ok", 0, write_all_io(&st.io, payload, sizeof payload));
                check("tt ewindow fast", 1, t_now_ms() - t0 < 1500ull * g_tx);
                check("tt rx kept", 3, (int)st.io.rd(st.io.u, buf, sizeof buf));
                check("tt rx PRE", 0, memcmp(buf, "PRE", 3));
                check("tt mode2 eof", 0, (int)st.io.rd(st.io.u, buf, sizeof buf));
            }
            st.close(st.u);
        }
        pthread_join(s.th, NULL);
        close(s.lfd);
    }
}

struct tls_srv {
    int lfd, mode, ip_cert, stop;
    uint16_t port;
    pthread_t th;
};

static void *tls_srv_main(void *arg) {
    struct tls_srv *s = arg;
    WOLFSSL_CTX *ctx = wolfSSL_CTX_new(wolfTLSv1_3_server_method());
    if (!ctx) return NULL;
    wolfSSL_CTX_SetIORecv(ctx, ws_recv_cb);
    wolfSSL_CTX_SetIOSend(ctx, ws_send_cb);
    const unsigned char *lf = s->ip_cert ? g_ip_leaf : g_leaf;
    size_t lfn = s->ip_cert ? g_ip_leaf_n : g_leaf_n;
    const unsigned char *ky = s->ip_cert ? g_ip_key : g_key;
    size_t kyn = s->ip_cert ? g_ip_key_n : g_key_n;
    wolfSSL_CTX_use_certificate_buffer(ctx, lf, (long)lfn, WOLFSSL_FILETYPE_ASN1);
    wolfSSL_CTX_use_PrivateKey_buffer(ctx, ky, (long)kyn, WOLFSSL_FILETYPE_ASN1);
    while (!__atomic_load_n(&s->stop, __ATOMIC_ACQUIRE)) {
        struct pollfd p = { .fd = s->lfd, .events = POLLIN, .revents = 0 };
        if (poll(&p, 1, 20) <= 0) continue;
        int fd = accept(s->lfd, NULL, NULL);
        if (fd < 0) continue;
        WOLFSSL *ssl = wolfSSL_new(ctx);
        char alpn[] = "http/1.1";
        wolfSSL_UseALPN(ssl, alpn, 8, WOLFSSL_ALPN_CONTINUE_ON_MISMATCH);
        wolfSSL_SetIOReadCtx(ssl, &fd);
        wolfSSL_SetIOWriteCtx(ssl, &fd);
        if (wolfSSL_accept(ssl) == WOLFSSL_SUCCESS) {
            char req[512] = "";
            size_t rn = 0;
            while (rn + 1 < sizeof req && !strstr(req, "\r\n\r\n")) {
                int r = wolfSSL_read(ssl, req + rn, (int)(sizeof req - 1 - rn));
                if (r <= 0) break;
                rn += (size_t)r;
                req[rn] = 0;
            }
            static const char rsp[] = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n";
            (void)wolfSSL_write(ssl, rsp, (int)strlen(rsp));
            if (s->mode == 0) {
                wolfSSL_shutdown(ssl);
            } else if (s->mode == 2) {
                unsigned char trunc[3] = { 0x17, 0x03, 0x03 };
                (void)fd_write_all(fd, trunc, 3);
            } else if (s->mode == 3) {
                unsigned char sink[64];
                (void)wolfSSL_read(ssl, sink, sizeof sink);
            }
        }
        wolfSSL_free(ssl);
        close(fd);
    }
    wolfSSL_CTX_free(ctx);
    return NULL;
}

static int raw_tcp_open_ex(const struct vless_node *n, const char *host, uint16_t port, uint64_t dl_ms,
                           svc_stop_fn stop, void *stop_u, int *hs_ms, struct svc_stream *out,
                           char *why, size_t why_n);

struct raw_io { int fd; uint64_t dl_ms; svc_stop_fn stop; void *stop_u; };

static long raw_rd(void *u, unsigned char *b, size_t cap) {
    struct raw_io *r = u;
    for (;;) {
        if (r->stop && r->stop(r->stop_u)) return SVC_ECANCEL;
        uint64_t now = t_now_ms();
        if (now >= r->dl_ms) return SVC_ETIMEOUT;
        struct pollfd p = { .fd = r->fd, .events = POLLIN, .revents = 0 };
        int pr = poll(&p, 1, r->dl_ms - now < 50 ? (int)(r->dl_ms - now) : 50);
        if (pr < 0 && errno == EINTR) continue;
        if (pr < 0) return -1;
        if (pr == 0) continue;
        ssize_t got = read(r->fd, b, cap);
        if (got > 0) return (long)got;
        return got == 0 ? 0 : -1;
    }
}

static int g_inject_bad_rec;

static long raw_wr(void *u, const unsigned char *b, size_t n) {
    struct raw_io *r = u;
    if (r->stop && r->stop(r->stop_u)) return SVC_ECANCEL;
    ssize_t w = send(r->fd, b, n, MSG_NOSIGNAL);
    if (w > 0 && __atomic_load_n(&g_inject_bad_rec, __ATOMIC_ACQUIRE) && b[0] == 0x17) {
        __atomic_store_n(&g_inject_bad_rec, 0, __ATOMIC_RELEASE);
        static const unsigned char bad[22] = { 0x17, 0x03, 0x03, 0x00, 0x11 };
        (void)send(r->fd, bad, sizeof bad, MSG_NOSIGNAL);
    }
    return w > 0 ? (long)w : -1;
}

static void raw_close(void *u) {
    struct raw_io *r = u;
    close(r->fd);
    free(r);
}

static int raw_tcp_open_ex(const struct vless_node *n, const char *host, uint16_t port, uint64_t dl_ms,
                           svc_stop_fn stop, void *stop_u, int *hs_ms, struct svc_stream *out,
                           char *why, size_t why_n) {
    (void)n;
    (void)host;
    (void)why;
    (void)why_n;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(port) };
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (fd < 0 || connect(fd, (struct sockaddr *)&sa, sizeof sa) != 0) {
        if (fd >= 0) close(fd);
        return -1;
    }
    struct raw_io *r = calloc(1, sizeof *r);
    r->fd = fd;
    r->dl_ms = dl_ms;
    r->stop = stop;
    r->stop_u = stop_u;
    if (hs_ms) *hs_ms = 5;
    memset(out, 0, sizeof *out);
    out->io = (struct tls13_io){ .rd = raw_rd, .wr = raw_wr, .u = r };
    out->close = raw_close;
    out->u = r;
    out->stop = stop;
    out->stop_u = stop_u;
    return 0;
}

static int decoy_open_ex(const struct vless_node *n, const char *host, uint16_t port, uint64_t dl_ms,
                         svc_stop_fn stop, void *stop_u, int *hs_ms, struct svc_stream *out,
                         char *why, size_t why_n) {
    (void)n; (void)host; (void)port; (void)dl_ms; (void)stop; (void)stop_u; (void)hs_ms; (void)out;
    snprintf(why, why_n, "decoy");
    ck_set(CK_DECOY, NULL);
    return -1;
}

static int raw_tcp_open_plain(const struct vless_node *n, const char *host, uint16_t port, int timeout_s,
                              struct svc_stream *out, char *why, size_t why_n) {
    uint64_t dl_ms = t_now_ms() + (uint64_t)(timeout_s > 0 ? timeout_s : 5) * 1000ull * g_tx;
    return raw_tcp_open_ex(n, host, port, dl_ms, NULL, NULL, NULL, out, why, why_n);
}

static int raw_wrap_url(const struct vless_node *n, const char *host, uint16_t port, int https,
                        uint64_t dl_ms, svc_stop_fn stop, void *stop_u, struct svc_stream *out,
                        int *hs_ms, uint64_t *after_open_ms, char *why, size_t why_n) {
    return svc_open_url_with(raw_tcp_open_ex, n, host, port, https, dl_ms, stop, stop_u, out,
                             hs_ms, after_open_ms, why, why_n);
}

static int decoy_wrap_url(const struct vless_node *n, const char *host, uint16_t port, int https,
                          uint64_t dl_ms, svc_stop_fn stop, void *stop_u, struct svc_stream *out,
                          int *hs_ms, uint64_t *after_open_ms, char *why, size_t why_n) {
    return svc_open_url_with(decoy_open_ex, n, host, port, https, dl_ms, stop, stop_u, out,
                             hs_ms, after_open_ms, why, why_n);
}

static void *mlkem_sh_srv_main(void *arg) {
    struct tls_srv *s = arg;
    unsigned char priv[32], xpub[32];
    memset(priv, 0x33, sizeof priv);
    if (sc_x25519_base(xpub, priv) != 0) return NULL;
    while (!__atomic_load_n(&s->stop, __ATOMIC_ACQUIRE)) {
        struct pollfd p = { .fd = s->lfd, .events = POLLIN, .revents = 0 };
        if (poll(&p, 1, 20) <= 0) continue;
        int fd = accept(s->lfd, NULL, NULL);
        if (fd < 0) continue;
        unsigned char rh[5];
        if (fd_read_all(fd, rh, 5) == 0 && rh[0] == 0x16) {
            size_t rlen = ((size_t)rh[3] << 8) | rh[4];
            unsigned char *ch = malloc(rlen);
            if (ch && fd_read_all(fd, ch, rlen) == 0 && rlen > 39) {
                size_t sid_n = ch[38];
                if (sid_n <= 32 && 39 + sid_n <= rlen) {
                    unsigned char body[1280];
                    size_t o = 0;
                    body[o++] = 0x03; body[o++] = 0x03;
                    memset(body + o, 0x42, 32); o += 32;
                    body[o++] = (unsigned char)sid_n;
                    memcpy(body + o, ch + 39, sid_n); o += sid_n;
                    body[o++] = 0x13; body[o++] = 0x01;
                    body[o++] = 0x00;
                    size_t ext_len = (4 + 2) + (4 + 4 + SC_MLKEM768_CT + 32);
                    body[o++] = (unsigned char)(ext_len >> 8);
                    body[o++] = (unsigned char)ext_len;
                    body[o++] = 0x00; body[o++] = 0x2b; body[o++] = 0x00; body[o++] = 0x02;
                    body[o++] = 0x03; body[o++] = 0x04;
                    body[o++] = 0x00; body[o++] = 0x33;
                    size_t kse = 4 + SC_MLKEM768_CT + 32;
                    body[o++] = (unsigned char)(kse >> 8);
                    body[o++] = (unsigned char)kse;
                    body[o++] = 0x11; body[o++] = 0xec;
                    size_t ksl = SC_MLKEM768_CT + 32;
                    body[o++] = (unsigned char)(ksl >> 8);
                    body[o++] = (unsigned char)ksl;
                    memset(body + o, 0x01, SC_MLKEM768_CT); o += SC_MLKEM768_CT;
                    memcpy(body + o, xpub, 32); o += 32;
                    unsigned char rec[1300];
                    size_t hs_n = 4 + o;
                    rec[0] = 0x16; rec[1] = 0x03; rec[2] = 0x03;
                    rec[3] = (unsigned char)(hs_n >> 8); rec[4] = (unsigned char)hs_n;
                    rec[5] = 0x02;
                    rec[6] = 0x00; rec[7] = (unsigned char)(o >> 8); rec[8] = (unsigned char)o;
                    memcpy(rec + 9, body, o);
                    (void)fd_write_all(fd, rec, 9 + o);
                }
            }
            free(ch);
        }
        close(fd);
    }
    return NULL;
}

static void t_tls13_wrap_and_urlcheck(void) {
    struct vless_node n;
    memset(&n, 0, sizeof n);
    strcpy(n.fp, "chrome");
    char why[256];
    struct ck ck;
    struct svc_stream st;

    for (int mode = 0; mode < 4; mode++) {
        struct tls_srv s;
        memset(&s, 0, sizeof s);
        s.mode = mode;
        s.lfd = listen_loopback(&s.port);
        pthread_create(&s.th, NULL, tls_srv_main, &s);
        ck_clear();
        int hs = -1;
        uint64_t after = 0;
        int rc = raw_wrap_url(&n, TEST_HOST, s.port, 1, t_now_ms() + 3000 * g_tx, NULL, NULL,
                              &st, &hs, &after, why, sizeof why);
        check("tls wrap open", 0, rc);
        check("tls wrap hs/after", 1, hs > 0 && after > 0);
        const char req[] = "HEAD / HTTP/1.1\r\nHost: svc.example\r\nConnection: close\r\n\r\n";
        if (mode == 3) __atomic_store_n(&g_inject_bad_rec, 1, __ATOMIC_RELEASE);
        check("tls wrap wr", (int)strlen(req), (int)st.io.wr(st.io.u, (const unsigned char *)req, strlen(req)));
        __atomic_store_n(&g_inject_bad_rec, 0, __ATOMIC_RELEASE);
        unsigned char buf[256];
        size_t got = 0;
        long r;
        if (mode == 0) {
            got = (size_t)st.io.rd(st.io.u, buf, 1);
            check("tls unread counts the rest of the record", 1, got == 1 && st.unread(st.u) >= 37);
        }
        while ((r = st.io.rd(st.io.u, buf + got, sizeof buf - got)) > 0) got += (size_t)r;
        if (mode == 0) check("tls ENOTIFY clean eof", 0, (int)r);
        else if (mode == 1) check("tls boundary EOF clean", 0, (int)r);
        else if (mode == 2) check("tls truncated record -1", -1, (int)r);
        else check("tls fatal alert -1 not 0", -1, (int)r);
        st.close(st.u);
        __atomic_store_n(&s.stop, 1, __ATOMIC_RELEASE);
        pthread_join(s.th, NULL);
        close(s.lfd);
    }

    struct tls_srv sip;
    memset(&sip, 0, sizeof sip);
    sip.ip_cert = 1;
    sip.lfd = listen_loopback(&sip.port);
    pthread_create(&sip.th, NULL, tls_srv_main, &sip);
    struct url_parts urls[2];
    struct status_spec sp;
    status_spec_parse("200", &sp);
    char raw[128];
    snprintf(raw, sizeof raw, "https://127.0.0.1:%u/a", sip.port);
    urlcheck_parse(raw, &urls[0], why, sizeof why);
    snprintf(raw, sizeof raw, "https://127.0.0.1:%u/b", sip.port);
    urlcheck_parse(raw, &urls[1], why, sizeof why);
    int hs = -1, ttfb = -1;
    ck_clear();
    int rc = urlcheck_node_with(raw_wrap_url, &n, urls, 2, &sp, 5 * (int)g_tx, NULL, NULL,
                                &hs, &ttfb, why, sizeof why);
    check("https multi-url ip literal ok", 0, rc);
    check("https multi-url hs/ttfb", 1, hs > 0 && ttfb >= 1);

    int cancel = 1;
    ck_clear();
    rc = raw_wrap_url(&n, "127.0.0.1", sip.port, 1, t_now_ms() + 3000 * g_tx, stop_after_flag, &cancel,
                      &st, &hs, NULL, why, sizeof why);
    ck_get(&ck);
    check("tls cancel -3", SVC_ECANCEL, rc);
    check("tls cancel no CK_TLS", CK_OTHER, ck.code);

    vless_set_insecure(0);
    ck_clear();
    rc = raw_wrap_url(&n, "127.0.0.2", sip.port, 1, t_now_ms() + 3000 * g_tx, NULL, NULL,
                      &st, &hs, NULL, why, sizeof why);
    ck_get(&ck);
    check("tls strict rejects host mismatch", 1, rc != 0 && ck.code == CK_CERT_CHAIN);

    vless_set_insecure(1);
    ck_clear();
    rc = raw_wrap_url(&n, "127.0.0.2", sip.port, 1, t_now_ms() + 3000 * g_tx, NULL, NULL,
                      &st, &hs, NULL, why, sizeof why);
    check("tls insecure accepts host mismatch", 0, rc);
    if (rc == 0) st.close(st.u);
    vless_set_insecure(0);

    __atomic_store_n(&sip.stop, 1, __ATOMIC_RELEASE);
    pthread_join(sip.th, NULL);
    close(sip.lfd);

    ck_clear();
    rc = urlcheck_node_with(decoy_wrap_url, &n, urls, 1, &sp, 3 * (int)g_tx, NULL, NULL,
                            &hs, &ttfb, why, sizeof why);
    ck_get(&ck);
    check("urlcheck preserves CK_DECOY", 1, rc != 0 && ck.code == CK_DECOY);

    struct tls_srv sm;
    memset(&sm, 0, sizeof sm);
    sm.lfd = listen_loopback(&sm.port);
    pthread_create(&sm.th, NULL, mlkem_sh_srv_main, &sm);
    struct vless_node nff;
    memset(&nff, 0, sizeof nff);
    strcpy(nff.fp, "firefox");
    ck_clear();
    why[0] = 0;
    rc = raw_wrap_url(&nff, TEST_HOST, sm.port, 1, t_now_ms() + 3000 * g_tx, NULL, NULL,
                      &st, &hs, NULL, why, sizeof why);
    check("tls wrap firefox accepts mlkem key_share", 1, rc != 0 && !strstr(why, "(-16)") && strstr(why, "closed") != NULL);
    struct svc_url su;
    memset(&su, 0, sizeof su);
    snprintf(su.url, sizeof su.url, "https://%s:%u/", TEST_HOST, sm.port);
    check("svc_url parse firefox mlkem", 0, probe_url_parse(su.url, &su.t, su.host, su.path, why, sizeof why));
    int status = 0;
    ck_clear();
    why[0] = 0;
    rc = svc_get_with(raw_tcp_open_plain, &nff, &su, 3 * (int)g_tx, &status, why, sizeof why);
    check("svc_get firefox accepts mlkem key_share", 1, rc == 0 && !strstr(why, "(-16)") && strstr(why, "(-11)") != NULL);
    __atomic_store_n(&sm.stop, 1, __ATOMIC_RELEASE);
    pthread_join(sm.th, NULL);
    close(sm.lfd);
}

static void t_vless_vision_ewindow(void) {
    struct grpc_srv s;
    memset(&s, 0, sizeof s);
    s.mode = 3;
    s.lfd = listen_loopback(&s.port);
    check("vis grpc listen", 1, s.lfd >= 0);
    pthread_create(&s.th, NULL, grpc_srv_main, &s);

    struct vless_node n;
    init_vless_node(&n, s.port, "grpc", "gun");
    strcpy(n.flow, "xtls-rprx-vision");
    struct svc_stream st;
    char why[128];
    int rc = vless_svc_open_ex(&n, "127.0.0.1", 80, t_now_ms() + 3000 * g_tx, NULL, NULL, NULL, &st, why, sizeof why);
    check("vis grpc open", 0, rc);
    if (rc == 0) {
        unsigned char r1 = 0;
        check("vis grpc pre-read 1B loads SETTINGS(512)", 1, (int)st.io.rd(st.io.u, &r1, 1));
        check("vis grpc pre-read byte", 'R', r1);
        __atomic_store_n(&s.client_ready, 1, __ATOMIC_RELEASE);
        unsigned char msg[512];
        memset(msg, 'V', sizeof msg);
        uint64_t t0 = t_now_ms();
        check("vis grpc wr triggers ewindow rollback", 0, write_all_io(&st.io, msg, sizeof msg));
        uint64_t dt = t_now_ms() - t0;
        check("vis grpc blocked on ewindow", 1, dt >= 25ull * g_tx);
        unsigned char big[9000];
        memset(big, 'W', sizeof big);
        check("vis grpc wr 9000B fits", 0, write_all_io(&st.io, big, sizeof big));
        st.close(st.u);
    }
    pthread_join(s.th, NULL);
    check("vis grpc uuid kept on wire", 1, s.uuid_hits >= 2);
    close(s.lfd);
}

struct cancel_arg {
    int stop;
    int delay_ms;
};

static void *flip_stop(void *arg) {
    struct cancel_arg *c = arg;
    usleep((useconds_t)c->delay_ms * 1000u);
    __atomic_store_n(&c->stop, 1, __ATOMIC_RELEASE);
    return NULL;
}

static void *xh_stall_main(void *arg) {
    int *lfd = arg;
    int fd = accept(*lfd, NULL, NULL);
    if (fd >= 0) {
        unsigned char pre[24];
        (void)fd_read_all(fd, pre, 24);
        (void)h2_send_settings(fd, 1, 16u * 1024u * 1024u);
        (void)h2_send_wu(fd, 0, 16u * 1024u * 1024u);
        usleep(1200000 * g_tx);
        close(fd);
    }
    return NULL;
}

static void t_xhttp_out_wait_cancel(void) {
    uint16_t port = 0;
    int lfd = listen_loopback(&port);
    int rcv = 4096;
    setsockopt(lfd, SOL_SOCKET, SO_RCVBUF, &rcv, sizeof rcv);
    pthread_t sth;
    pthread_create(&sth, NULL, xh_stall_main, &lfd);

    struct vless_node n;
    init_vless_node(&n, port, "xhttp", "stream-up");
    struct cancel_arg ca = { .stop = 0, .delay_ms = 60 * (int)g_tx };
    struct svc_stream st;
    char why[128];
    int rc = vless_svc_open_ex(&n, "127.0.0.1", 80, t_now_ms() + 5000 * g_tx,
                               stop_after_flag, &ca.stop, NULL, &st, why, sizeof why);
    check("xh stall open", 0, rc);
    if (rc == 0) {
        pthread_t cth;
        pthread_create(&cth, NULL, flip_stop, &ca);
        unsigned char *chunk = malloc(16384);
        memset(chunk, 'C', 16384);
        uint64_t t0 = t_now_ms();
        int wrc = 0;
        for (int i = 0; i < 512 && wrc == 0; i++)
            wrc = write_all_io(&st.io, chunk, 16384);
        uint64_t dt = t_now_ms() - t0;
        free(chunk);
        pthread_join(cth, NULL);
        check("xh out_wait cancel returns SVC_ECANCEL", SVC_ECANCEL, wrc);
        check("xh out_wait cancel prompt", 1, dt < 1000ull * g_tx);
        st.close(st.u);
    }
    pthread_join(sth, NULL);
    close(lfd);
}

static void *silent_tcp_main(void *arg) {
    int *st = arg;
    int lfd = st[0];
    int fd = accept(lfd, NULL, NULL);
    if (fd >= 0) {
        while (!__atomic_load_n(&st[1], __ATOMIC_ACQUIRE)) usleep(10000);
        close(fd);
    }
    return NULL;
}

static void *silent_tls_main(void *arg) {
    int *st = arg;
    WOLFSSL_CTX *ctx = wolfSSL_CTX_new(wolfTLSv1_3_server_method());
    if (!ctx) return NULL;
    wolfSSL_CTX_SetIORecv(ctx, ws_recv_cb);
    wolfSSL_CTX_SetIOSend(ctx, ws_send_cb);
    wolfSSL_CTX_use_certificate_buffer(ctx, g_ip_leaf, (long)g_ip_leaf_n, WOLFSSL_FILETYPE_ASN1);
    wolfSSL_CTX_use_PrivateKey_buffer(ctx, g_ip_key, (long)g_ip_key_n, WOLFSSL_FILETYPE_ASN1);
    int fd = accept(st[0], NULL, NULL);
    if (fd >= 0) {
        WOLFSSL *ssl = wolfSSL_new(ctx);
        char alpn[] = "http/1.1";
        wolfSSL_UseALPN(ssl, alpn, 8, WOLFSSL_ALPN_CONTINUE_ON_MISMATCH);
        wolfSSL_SetIOReadCtx(ssl, &fd);
        wolfSSL_SetIOWriteCtx(ssl, &fd);
        if (wolfSSL_accept(ssl) == WOLFSSL_SUCCESS) {
            while (!__atomic_load_n(&st[1], __ATOMIC_ACQUIRE)) usleep(10000);
        }
        wolfSSL_free(ssl);
        close(fd);
    }
    wolfSSL_CTX_free(ctx);
    return NULL;
}

static void t_delayed_cancels(void) {
    uint16_t port = 0;
    int lfd = listen_loopback(&port);
    int st_arg[2] = { lfd, 0 };
    pthread_t sth, cth;
    pthread_create(&sth, NULL, silent_tcp_main, st_arg);

    struct vless_node n;
    memset(&n, 0, sizeof n);
    strcpy(n.fp, "chrome");
    struct cancel_arg ca = { .stop = 0, .delay_ms = 40 * (int)g_tx };
    pthread_create(&cth, NULL, flip_stop, &ca);
    struct svc_stream st;
    char why[256];
    int hs = -1;
    uint64_t t0 = t_now_ms();
    ck_clear();
    int rc = raw_wrap_url(&n, "127.0.0.1", port, 1, t_now_ms() + 5000 * g_tx,
                          stop_after_flag, &ca.stop, &st, &hs, NULL, why, sizeof why);
    uint64_t dt = t_now_ms() - t0;
    pthread_join(cth, NULL);
    __atomic_store_n(&st_arg[1], 1, __ATOMIC_RELEASE);
    pthread_join(sth, NULL);
    close(lfd);
    struct ck ck;
    ck_get(&ck);
    check("tls mid-hs cancel -3", SVC_ECANCEL, rc);
    check("tls mid-hs cancel prompt", 1, dt < 1000ull * g_tx);
    check("tls mid-hs cancel no CK_TLS", CK_OTHER, ck.code);

    lfd = listen_loopback(&port);
    st_arg[0] = lfd;
    st_arg[1] = 0;
    pthread_create(&sth, NULL, silent_tls_main, st_arg);
    ca.stop = 0;
    rc = raw_wrap_url(&n, "127.0.0.1", port, 1, t_now_ms() + 5000 * g_tx,
                      stop_after_flag, &ca.stop, &st, &hs, NULL, why, sizeof why);
    check("tls rd cancel open", 0, rc);
    if (rc == 0) {
        pthread_create(&cth, NULL, flip_stop, &ca);
        unsigned char buf[64];
        t0 = t_now_ms();
        long rr = st.io.rd(st.io.u, buf, sizeof buf);
        dt = t_now_ms() - t0;
        pthread_join(cth, NULL);
        check("tls rd delayed cancel -3", SVC_ECANCEL, (int)rr);
        check("tls rd delayed cancel prompt", 1, dt < 1000ull * g_tx);
        st.close(st.u);
    }
    __atomic_store_n(&st_arg[1], 1, __ATOMIC_RELEASE);
    pthread_join(sth, NULL);
    close(lfd);

    int ufd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in usa = { .sin_family = AF_INET };
    usa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t usl = sizeof usa;
    if (ufd >= 0 && bind(ufd, (struct sockaddr *)&usa, sizeof usa) == 0 &&
        getsockname(ufd, (struct sockaddr *)&usa, &usl) == 0) {
        struct vless_node hn;
        memset(&hn, 0, sizeof hn);
        hn.proto = VLESS_PROTO_HY2;
        strcpy(hn.host, "127.0.0.1");
        hn.port = ntohs(usa.sin_port);
        strcpy(hn.sni, TEST_HOST);
        hn.auth = "secret";
        ca.stop = 0;
        pthread_create(&cth, NULL, flip_stop, &ca);
        t0 = t_now_ms();
        rc = hy2_svc_open_ex(&hn, "127.0.0.1", 80, t_now_ms() + 5000 * g_tx,
                             stop_after_flag, &ca.stop, NULL, &st, why, sizeof why);
        dt = t_now_ms() - t0;
        pthread_join(cth, NULL);
        check("hy2 mid-hs cancel -3", SVC_ECANCEL, rc);
        check("hy2 mid-hs cancel prompt", 1, dt < 1000ull * g_tx);
    }
    if (ufd >= 0) close(ufd);
}

static void *silent_h2_main(void *arg) {
    int *st = arg;
    int fd = accept(st[0], NULL, NULL);
    if (fd >= 0) {
        unsigned char pre[24];
        if (fd_read_all(fd, pre, sizeof pre) == 0) (void)h2_send_settings(fd, 0, 0);
        while (!__atomic_load_n(&st[1], __ATOMIC_ACQUIRE)) {
            struct pollfd p = { .fd = fd, .events = POLLIN, .revents = 0 };
            if (poll(&p, 1, 10) > 0) {
                unsigned char sink[4096];
                if (read(fd, sink, sizeof sink) <= 0) break;
            }
        }
        close(fd);
    }
    return NULL;
}

static void read_cancel(const char *type, const char *mode, void *(*srv)(void *)) {
    uint16_t port = 0;
    int lfd = listen_loopback(&port);
    int st_arg[2] = { lfd, 0 };
    pthread_t sth, cth;
    pthread_create(&sth, NULL, srv, st_arg);
    struct vless_node n;
    init_vless_node(&n, port, type, mode);
    struct cancel_arg ca = { .stop = 0, .delay_ms = 520 };
    struct svc_stream st;
    char why[128], what[96];
    int rc = vless_svc_open_ex(&n, "127.0.0.1", 80, t_now_ms() + 5000 * g_tx, stop_after_flag, &ca.stop, NULL, &st,
                               why, sizeof why);
    snprintf(what, sizeof what, "%s rd cancel open", type);
    check(what, 0, rc);
    if (rc == 0) {
        pthread_create(&cth, NULL, flip_stop, &ca);
        unsigned char buf[16];
        uint64_t t0 = t_now_ms();
        long rr = st.io.rd(st.io.u, buf, sizeof buf);
        uint64_t dt = t_now_ms() - t0;
        pthread_join(cth, NULL);
        snprintf(what, sizeof what, "%s rd cancel -3", type);
        check(what, SVC_ECANCEL, (int)rr);
        snprintf(what, sizeof what, "%s rd cancel within a slice of the stop", type);
        check(what, 1, dt >= 520 && dt < 520 + 300ull * g_tx);
        st.close(st.u);
    }
    __atomic_store_n(&st_arg[1], 1, __ATOMIC_RELEASE);
    pthread_join(sth, NULL);
    close(lfd);
}

static void t_a_vless_read_is_cancelled_within_a_slice(void) {
    read_cancel("tcp", NULL, silent_tcp_main);
    read_cancel("grpc", "gun", silent_h2_main);
    read_cancel("xhttp", "stream-one", silent_h2_main);
}

static int h2_only(const char *security, const char *alpn) {
    (void)security;
    (void)alpn;
    return 0;
}

int main(void) {
    xc_http1 = h2_only;
    signal(SIGPIPE, SIG_IGN);
    const char *tx = getenv("QC_TEST_TIME_X");
    if (tx && atoi(tx) > 0) {
        int v = atoi(tx);
        g_tx = (unsigned)(v > 16 ? 16 : v);
    }
    g_nb = getenv("QC_TEST_NO_BATCH") != NULL;
    if (fixture_init() != 0) return 1;
    t_vless_tcp_and_codes();
    t_a_vless_stream_counts_what_it_received_and_nobody_read();
    t_vless_grpc_cases();
    t_vless_vision_ewindow();
    t_vless_xhttp_split();
    t_xhttp_out_wait_cancel();
    t_hy2_3mib_and_cancel();
    t_a_hy2_stream_reset_reads_as_a_close_on_the_group_check_path();
    t_tt_cases();
    t_tls13_wrap_and_urlcheck();
    t_delayed_cancels();
    t_a_vless_read_is_cancelled_within_a_slice();
    unlink(g_roots_file);
    return unit_done("svciomatch");
}
