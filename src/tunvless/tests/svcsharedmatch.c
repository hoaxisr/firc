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
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "unit.h"
#include "roots.h"
#include "svcpeer.h"
#include "xconn.h"
#include "ckcode.h"
#include "svcget.h"
#include "svcurl.h"
#include "vless.h"

#define TEST_UUID "12345678-1234-1234-1234-123456789abc"

static long g_tx = 1;

static uint64_t mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static int listen_lo(uint16_t *port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in sa = { .sin_family = AF_INET };
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t sl = sizeof sa;
    if (bind(fd, (struct sockaddr *)&sa, sizeof sa) || listen(fd, 8) ||
        getsockname(fd, (struct sockaddr *)&sa, &sl)) {
        close(fd);
        return -1;
    }
    *port = ntohs(sa.sin_port);
    return fd;
}

static int accept_in(int lfd, int ms) {
    struct pollfd p = { .fd = lfd, .events = POLLIN };
    if (poll(&p, 1, ms) <= 0) return -1;
    return accept(lfd, NULL, NULL);
}

static int rd_all(int fd, unsigned char *b, size_t n) {
    for (size_t got = 0; got < n;) {
        struct pollfd p = { .fd = fd, .events = POLLIN };
        if (poll(&p, 1, 8000) <= 0) return -1;
        ssize_t r = read(fd, b + got, n - got);
        if (r <= 0) return -1;
        got += (size_t)r;
    }
    return 0;
}

static int wr_all(int fd, const void *b, size_t n) {
    const unsigned char *p = b;
    for (size_t off = 0; off < n;) {
        ssize_t w = send(fd, p + off, n - off, MSG_NOSIGNAL);
        if (w <= 0) return -1;
        off += (size_t)w;
    }
    return 0;
}

static int frame(int fd, uint8_t type, uint8_t flags, uint32_t sid, const void *pay, size_t len) {
    unsigned char h[9] = { (unsigned char)(len >> 16), (unsigned char)(len >> 8), (unsigned char)len, type, flags,
                           (unsigned char)(sid >> 24), (unsigned char)(sid >> 16), (unsigned char)(sid >> 8),
                           (unsigned char)sid };
    if (wr_all(fd, h, 9)) return -1;
    return len ? wr_all(fd, pay, len) : 0;
}

static int settings_win(int fd, uint32_t win) {
    unsigned char b[6] = { 0, 4, (unsigned char)(win >> 24), (unsigned char)(win >> 16), (unsigned char)(win >> 8),
                           (unsigned char)win };
    return frame(fd, 4, 0, 0, b, 6);
}

static int window_update(int fd, uint32_t sid, uint32_t inc) {
    unsigned char b[4] = { (unsigned char)(inc >> 24), (unsigned char)(inc >> 16), (unsigned char)(inc >> 8),
                           (unsigned char)inc };
    return frame(fd, 8, 0, sid, b, 4);
}

static int headers_200(int fd, uint32_t sid) {
    static const unsigned char blk[] = { 0x88, 0x00, 12, 'c', 'o', 'n', 't', 'e', 'n', 't', '-', 't', 'y', 'p', 'e',
                                         16, 'a', 'p', 'p', 'l', 'i', 'c', 'a', 't', 'i', 'o', 'n', '/', 'g', 'r', 'p',
                                         'c' };
    return frame(fd, 1, 0x04, sid, blk, sizeof blk);
}

static size_t grpc_msg(const unsigned char *in, size_t n, unsigned char *out) {
    unsigned char vn[5];
    size_t vl = 0;
    for (size_t t = n;;) {
        unsigned char c = (unsigned char)(t & 0x7f);
        t >>= 7;
        vn[vl++] = (unsigned char)(c | (t ? 0x80 : 0));
        if (!t) break;
    }
    size_t ml = 1 + vl + n;
    out[0] = 0;
    out[1] = (unsigned char)(ml >> 24);
    out[2] = (unsigned char)(ml >> 16);
    out[3] = (unsigned char)(ml >> 8);
    out[4] = (unsigned char)ml;
    out[5] = 0x0a;
    memcpy(out + 6, vn, vl);
    memcpy(out + 6 + vl, in, n);
    return 5 + ml;
}

static size_t grpc_unpack(const unsigned char *in, size_t n, unsigned char *out) {
    size_t o = 0;
    for (size_t p = 0; p + 5 <= n;) {
        size_t ml = ((size_t)in[p + 1] << 24) | ((size_t)in[p + 2] << 16) | ((size_t)in[p + 3] << 8) | in[p + 4];
        if (p + 5 + ml > n || ml < 2) break;
        size_t q = p + 6, len = 0;
        for (int sh = 0; q < p + 5 + ml; sh += 7) {
            unsigned char c = in[q++];
            len |= (size_t)(c & 0x7f) << sh;
            if (!(c & 0x80)) break;
        }
        memcpy(out + o, in + q, len);
        o += len;
        p += 5 + ml;
    }
    return o;
}

static size_t vless_head_len(const unsigned char *b, size_t n) {
    if (n < 22) return 0;
    size_t at = 18u + b[17] + 3u;
    if (at >= n) return 0;
    size_t len = at + 1;
    if (b[at] == 1) len += 4;
    else if (b[at] == 2) len += 1u + b[at + 1];
    else if (b[at] == 3) len += 16;
    return len <= n ? len : 0;
}

static unsigned char pat(size_t i) { return (unsigned char)(i * 7u + 3u); }

static void node_vless(struct vless_node *n, uint16_t port, const char *type) {
    memset(n, 0, sizeof *n);
    n->proto = VLESS_PROTO_VLESS;
    strcpy(n->host, "127.0.0.1");
    n->port = port;
    strcpy(n->uuid, TEST_UUID);
    strcpy(n->type, type);
    strcpy(n->security, "none");
    if (!strcmp(type, "grpc")) {
        strcpy(n->service, "gun");
        strcpy(n->mode, "gun");
    }
}

static long wr_full(const struct tls13_io *io, const unsigned char *b, size_t n) {
    for (size_t off = 0; off < n;) {
        long w = io->wr(io->u, b + off, n - off);
        if (w <= 0) return w;
        off += (size_t)w;
    }
    return 0;
}

struct gsrv {
    int lfd;
    uint32_t init_win;
    size_t body_n;
    int wu_ms;
    int replenish, plain;
    size_t want_rx;
    const char *reply, *a, *b;
    int first_ms, gap_ms;
    pthread_t th;
    unsigned char raw[131072];
    size_t raw_n;
};

static void gsrv_body(int fd, uint32_t sid, size_t body_n, int plain) {
    size_t total = 2 + body_n;
    unsigned char *s = malloc(total);
    unsigned char *m = malloc(8200);
    s[0] = 0;
    s[1] = 0;
    for (size_t i = 0; i < body_n; i++) s[2 + i] = pat(i);
    for (size_t off = 0; off < total;) {
        size_t k = total - off < 8000 ? total - off : 8000;
        if (plain) frame(fd, 0, 0, sid, s + off, k);
        else frame(fd, 0, 0, sid, m, grpc_msg(s + off, k, m));
        off += k;
    }
    free(m);
    free(s);
}

static void *gsrv_main(void *arg) {
    struct gsrv *g = arg;
    int fd = accept_in(g->lfd, 8000);
    if (fd < 0) return NULL;
    unsigned char pre[24];
    if (rd_all(fd, pre, 24)) goto out;
    settings_win(fd, g->init_win);
    int sent_body = 0, done = 0;
    static unsigned char pay[16500];
    while (!done) {
        unsigned char fh[9];
        if (rd_all(fd, fh, 9)) break;
        size_t len = ((size_t)fh[0] << 16) | ((size_t)fh[1] << 8) | fh[2];
        uint32_t sid = ((uint32_t)(fh[5] & 0x7f) << 24) | ((uint32_t)fh[6] << 16) | ((uint32_t)fh[7] << 8) | fh[8];
        if (len > sizeof pay || (len && rd_all(fd, pay, len))) break;
        if (fh[3] == 4 && !(fh[4] & 1)) {
            frame(fd, 4, 1, 0, NULL, 0);
        } else if (fh[3] == 1) {
            headers_200(fd, sid);
        } else if (fh[3] == 0 && sid) {
            if (g->raw_n + len <= sizeof g->raw) {
                memcpy(g->raw + g->raw_n, pay, len);
                g->raw_n += len;
            }
            if (!sent_body) {
                sent_body = 1;
                if (g->body_n) gsrv_body(fd, sid, g->body_n, g->plain);
                if (g->wu_ms >= 0) {
                    usleep((useconds_t)g->wu_ms * 1000u);
                    window_update(fd, 0, 1u << 20);
                    window_update(fd, sid, 1u << 20);
                }
            }
            if (g->replenish && len) {
                window_update(fd, 0, (uint32_t)len);
                window_update(fd, sid, (uint32_t)len);
            }
            static unsigned char plain[131072];
            size_t pn = g->plain ? g->raw_n : grpc_unpack(g->raw, g->raw_n, plain);
            if (pn >= g->want_rx) {
                if (g->a) {
                    unsigned char m[256], r[128];
                    usleep((useconds_t)g->first_ms * 1000u);
                    size_t al = strlen(g->a), bl = strlen(g->b);
                    r[0] = 0;
                    r[1] = 0;
                    memcpy(r + 2, g->a, al);
                    if (g->plain) frame(fd, 0, 0, sid, r, al + 2);
                    else frame(fd, 0, 0, sid, m, grpc_msg(r, al + 2, m));
                    usleep((useconds_t)g->gap_ms * 1000u);
                    if (g->plain) frame(fd, 0, 0, sid, g->b, bl);
                    else frame(fd, 0, 0, sid, m, grpc_msg((const unsigned char *)g->b, bl, m));
                }
                if (g->reply) {
                    unsigned char r[64], m[80];
                    size_t rl = strlen(g->reply);
                    r[0] = 0;
                    r[1] = 0;
                    memcpy(r + 2, g->reply, rl);
                    if (g->plain) frame(fd, 0, 0, sid, r, rl + 2);
                    else frame(fd, 0, 0, sid, m, grpc_msg(r, rl + 2, m));
                }
                frame(fd, 0, 1, sid, NULL, 0);
                usleep(300000);
                done = 1;
            }
        }
    }
out:
    close(fd);
    return NULL;
}

static void t_a_grpc_body_read_during_a_window_wait_is_kept(void) {
    static struct gsrv g;
    memset(&g, 0, sizeof g);
    g.lfd = -1;
    uint16_t port = 0;
    g.lfd = listen_lo(&port);
    g.init_win = 1024;
    g.body_n = 40000;
    g.wu_ms = 150;
    g.want_rx = 81920 + 22;
    pthread_create(&g.th, NULL, gsrv_main, &g);
    struct vless_node n;
    node_vless(&n, port, "grpc");
    struct svc_stream st;
    char why[128] = "";
    int rc = vless_svc_open(&n, "127.0.0.1", 80, 5, &st, why, sizeof why);
    check("grpc body in a window wait: open", 0, rc);
    if (!rc) {
        static unsigned char req[81920];
        memset(req, 'R', sizeof req);
        check("grpc body in a window wait: the request is sent", 0, wr_full(&st.io, req, sizeof req));
        unsigned char *got = malloc(65536);
        size_t gn = 0;
        long r;
        while (gn < 65536 && (r = st.io.rd(st.io.u, got + gn, 65536 - gn)) > 0) gn += (size_t)r;
        check("grpc body in a window wait: every body byte", 40000, (long)gn);
        size_t bad = 0;
        for (size_t i = 0; i < gn && i < 40000; i++) bad += got[i] != pat(i);
        check("grpc body in a window wait: in order", 0, (long)bad);
        free(got);
        st.close(st.u);
    }
    pthread_join(g.th, NULL);
    close(g.lfd);
}

static void t_a_request_larger_than_the_peer_window_is_sent_whole(void) {
    static struct gsrv g;
    memset(&g, 0, sizeof g);
    uint16_t port = 0;
    g.lfd = listen_lo(&port);
    g.init_win = 16384;
    g.wu_ms = -1;
    g.replenish = 1;
    g.reply = "OK";
    enum { REQ = 40960 };
    g.want_rx = REQ + 22;
    pthread_create(&g.th, NULL, gsrv_main, &g);
    struct vless_node n;
    node_vless(&n, port, "grpc");
    struct svc_stream st;
    char why[128] = "";
    int rc = vless_svc_open(&n, "127.0.0.1", 80, 5, &st, why, sizeof why);
    check("grpc request over the window: open", 0, rc);
    unsigned char *req = malloc(REQ);
    for (size_t i = 0; i < REQ; i++) req[i] = pat(i);
    if (!rc) {
        check("grpc request over the window: sent", 0, wr_full(&st.io, req, REQ));
        unsigned char ans[16];
        check("grpc request over the window: the answer", 2, st.io.rd(st.io.u, ans, sizeof ans));
        check("grpc request over the window: OK", 0, memcmp(ans, "OK", 2));
        st.close(st.u);
    }
    pthread_join(g.th, NULL);
    static unsigned char plain[131072];
    size_t pn = grpc_unpack(g.raw, g.raw_n, plain);
    size_t hl = vless_head_len(plain, pn);
    check("grpc request over the window: the server got all of it", REQ, (long)(pn - hl));
    check("grpc request over the window: unchanged", 1, pn - hl == REQ && !memcmp(plain + hl, req, REQ));
    free(req);
    close(g.lfd);
}

static void t_an_xhttp_request_larger_than_the_peer_window_is_sent_whole(void) {
    static struct gsrv g;
    memset(&g, 0, sizeof g);
    uint16_t port = 0;
    g.lfd = listen_lo(&port);
    g.init_win = 16384;
    g.wu_ms = -1;
    g.replenish = 1;
    g.plain = 1;
    g.reply = "OK";
    enum { REQ = 81920 };
    g.want_rx = REQ + 22;
    pthread_create(&g.th, NULL, gsrv_main, &g);
    struct vless_node n;
    node_vless(&n, port, "xhttp");
    strcpy(n.path, "/xh");
    strcpy(n.mode, "stream-one");
    struct svc_stream st;
    char why[128] = "";
    int rc = vless_svc_open(&n, "127.0.0.1", 80, 5, &st, why, sizeof why);
    check("xhttp request over the window: open", 0, rc);
    unsigned char *req = malloc(REQ);
    for (size_t i = 0; i < REQ; i++) req[i] = pat(i);
    if (!rc) {
        check("xhttp request over the window: sent", 0, wr_full(&st.io, req, REQ));
        unsigned char ans[16];
        check("xhttp request over the window: the answer", 2, st.io.rd(st.io.u, ans, sizeof ans));
        check("xhttp request over the window: OK", 0, memcmp(ans, "OK", 2));
        check("xhttp request over the window: then EOF", 0, st.io.rd(st.io.u, ans, sizeof ans));
        st.close(st.u);
    }
    pthread_join(g.th, NULL);
    size_t hl = vless_head_len(g.raw, g.raw_n);
    check("xhttp request over the window: the server got all of it", REQ, (long)(g.raw_n - hl));
    check("xhttp request over the window: unchanged", 1, g.raw_n - hl == REQ && !memcmp(g.raw + hl, req, REQ));
    free(req);
    close(g.lfd);
}

struct pusrv {
    int lup, ldl;
    pthread_t tup, tdl;
    unsigned char raw[131072];
    size_t raw_n;
    size_t want;
};

static void *pu_up_main(void *arg) {
    struct pusrv *s = arg;
    int fd = accept_in(s->lup, 8000);
    if (fd < 0) return NULL;
    unsigned char pre[24];
    if (rd_all(fd, pre, 24)) goto out;
    settings_win(fd, 16384);
    static unsigned char pay[16500];
    while (s->raw_n < s->want) {
        unsigned char fh[9];
        if (rd_all(fd, fh, 9)) break;
        size_t len = ((size_t)fh[0] << 16) | ((size_t)fh[1] << 8) | fh[2];
        uint32_t sid = ((uint32_t)(fh[5] & 0x7f) << 24) | ((uint32_t)fh[6] << 16) | ((uint32_t)fh[7] << 8) | fh[8];
        if (len > sizeof pay || (len && rd_all(fd, pay, len))) break;
        if (fh[3] == 4 && !(fh[4] & 1)) {
            frame(fd, 4, 1, 0, NULL, 0);
        } else if (fh[3] == 0 && sid) {
            if (s->raw_n + len <= sizeof s->raw) {
                memcpy(s->raw + s->raw_n, pay, len);
                s->raw_n += len;
            }
            if (len) {
                window_update(fd, 0, (uint32_t)len);
                window_update(fd, sid, (uint32_t)len);
            }
            if (fh[4] & 1) {
                static const unsigned char st200 = 0x88;
                frame(fd, 1, 0x05, sid, &st200, 1);
            }
        }
    }
    usleep(300000);
out:
    close(fd);
    return NULL;
}

static void *pu_dl_main(void *arg) {
    struct pusrv *s = arg;
    int fd = accept_in(s->ldl, 8000);
    if (fd < 0) return NULL;
    unsigned char pre[24];
    if (rd_all(fd, pre, 24)) goto out;
    frame(fd, 4, 0, 0, NULL, 0);
    static unsigned char pay[16500];
    for (;;) {
        unsigned char fh[9];
        if (rd_all(fd, fh, 9)) break;
        size_t len = ((size_t)fh[0] << 16) | ((size_t)fh[1] << 8) | fh[2];
        uint32_t sid = ((uint32_t)(fh[5] & 0x7f) << 24) | ((uint32_t)fh[6] << 16) | ((uint32_t)fh[7] << 8) | fh[8];
        if (len > sizeof pay || (len && rd_all(fd, pay, len))) break;
        if (fh[3] == 4 && !(fh[4] & 1)) {
            frame(fd, 4, 1, 0, NULL, 0);
        } else if (fh[3] == 1) {
            static const unsigned char st200 = 0x88;
            frame(fd, 1, 0x04, sid, &st200, 1);
            for (int i = 0; i < 800 && s->raw_n < s->want; i++) usleep(10000);
            frame(fd, 0, 1, sid, "\0\0OK", 4);
        }
    }
out:
    close(fd);
    return NULL;
}

static void t_an_xhttp_packet_up_request_larger_than_the_window_is_sent_whole(void) {
    static struct pusrv s;
    memset(&s, 0, sizeof s);
    uint16_t pup = 0, pdl = 0;
    s.lup = listen_lo(&pup);
    s.ldl = listen_lo(&pdl);
    enum { REQ = 81920 };
    s.want = REQ + 22;
    pthread_create(&s.tup, NULL, pu_up_main, &s);
    pthread_create(&s.tdl, NULL, pu_dl_main, &s);
    struct vless_node n, dl;
    node_vless(&n, pup, "xhttp");
    node_vless(&dl, pdl, "xhttp");
    strcpy(n.path, "/xh");
    strcpy(dl.path, "/xh");
    strcpy(n.mode, "packet-up");
    strcpy(dl.mode, "packet-up");
    n.xhx = "scMaxBufferedPosts=1";
    n.post_from = n.post_to = 16384;
    n.dl = &dl;
    struct svc_stream st;
    char why[128] = "";
    int rc = vless_svc_open(&n, "127.0.0.1", 80, 5, &st, why, sizeof why);
    check("xhttp packet-up over the window: open", 0, rc);
    unsigned char *req = malloc(REQ);
    for (size_t i = 0; i < REQ; i++) req[i] = pat(i);
    if (!rc) {
        check("xhttp packet-up over the window: sent", 0, wr_full(&st.io, req, REQ));
        unsigned char ans[16];
        check("xhttp packet-up over the window: the answer", 2, st.io.rd(st.io.u, ans, sizeof ans));
        check("xhttp packet-up over the window: OK", 0, memcmp(ans, "OK", 2));
        st.close(st.u);
    }
    pthread_join(s.tup, NULL);
    pthread_join(s.tdl, NULL);
    close(s.lup);
    close(s.ldl);
    size_t hl = vless_head_len(s.raw, s.raw_n);
    check("xhttp packet-up over the window: the server got all of it", REQ, (long)(s.raw_n - hl));
    check("xhttp packet-up over the window: unchanged", 1, s.raw_n - hl == REQ && !memcmp(s.raw + hl, req, REQ));
    free(req);
}

static void t_a_grpc_stream_ended_after_the_body_reads_eof(void) {
    static struct gsrv g;
    memset(&g, 0, sizeof g);
    uint16_t port = 0;
    g.lfd = listen_lo(&port);
    g.init_win = 65535;
    g.wu_ms = -1;
    g.reply = "BODY";
    g.want_rx = 1;
    pthread_create(&g.th, NULL, gsrv_main, &g);
    struct vless_node n;
    node_vless(&n, port, "grpc");
    struct svc_stream st;
    char why[128] = "";
    int rc = vless_svc_open(&n, "127.0.0.1", 80, 5, &st, why, sizeof why);
    check("grpc end after the body: open", 0, rc);
    if (!rc) {
        check("grpc end after the body: sent", 0, wr_full(&st.io, (const unsigned char *)"GET", 3));
        unsigned char b[16];
        check("grpc end after the body: the body", 4, st.io.rd(st.io.u, b, sizeof b));
        check("grpc end after the body: reads EOF", 0, st.io.rd(st.io.u, b, sizeof b));
        st.close(st.u);
    }
    pthread_join(g.th, NULL);
    close(g.lfd);
}

struct tsrv {
    int lfd;
    int reject;
    int trickle_ms;
    int first_ms, gap_ms;
    const char *a, *b;
    volatile int stop;
    unsigned char req[512];
    size_t req_n;
    pthread_t th;
};

static void *tsrv_main(void *arg) {
    struct tsrv *s = arg;
    int fd = accept_in(s->lfd, 8000);
    if (fd < 0) return NULL;
    struct pollfd p = { .fd = fd, .events = POLLIN };
    if (poll(&p, 1, 8000) > 0) {
        ssize_t r = read(fd, s->req, sizeof s->req);
        s->req_n = r > 0 ? (size_t)r : 0;
    }
    if (s->reject) {
        wr_all(fd, "\1\0", 2);
        usleep(300000);
    } else if (s->trickle_ms) {
        wr_all(fd, "\0\0", 2);
        static const char line[] = "HTTP/1.1 204 No Content\r\n\r\n";
        for (size_t i = 0; i < sizeof line - 1 && !s->stop && wr_all(fd, line + i, 1) == 0; i++)
            usleep((useconds_t)s->trickle_ms * 1000u);
    } else if (s->a) {
        usleep((useconds_t)s->first_ms * 1000u);
        wr_all(fd, "\0\0", 2);
        wr_all(fd, s->a, strlen(s->a));
        usleep((useconds_t)s->gap_ms * 1000u);
        wr_all(fd, s->b, strlen(s->b));
        usleep(300000);
    }
    close(fd);
    return NULL;
}

static int get_url(const struct vless_node *n, const char *url, int timeout_s, int *status, char *why, size_t wn,
                   long *ms) {
    struct svc_url u;
    char e[128];
    if (probe_url_parse(url, &u.t, u.host, u.path, e, sizeof e)) return -99;
    snprintf(u.url, sizeof u.url, "%s", url);
    uint64_t a = mono_ms();
    int rc = svc_get_with(vless_svc_open, n, &u, timeout_s, status, why, wn);
    *ms = (long)(mono_ms() - a);
    return rc;
}

static void t_a_trickle_past_the_deadline_fails_at_the_deadline(void) {
    static struct tsrv s;
    memset(&s, 0, sizeof s);
    uint16_t port = 0;
    s.lfd = listen_lo(&port);
    s.trickle_ms = 900;
    pthread_create(&s.th, NULL, tsrv_main, &s);
    struct vless_node n;
    node_vless(&n, port, "tcp");
    int st = -7;
    char why[256] = "";
    long ms = 0;
    int rc = get_url(&n, "http://svc.example/", 5, &st, why, sizeof why, &ms);
    s.stop = 1;
    pthread_join(s.th, NULL);
    close(s.lfd);
    printf("     why: %s, %ld ms\n", why, ms);
    check("trickle past the deadline: fails", 0, rc);
    check("trickle past the deadline: no status", 0, st);
    check("trickle past the deadline: not before the deadline", 1, ms >= 4900);
    check("trickle past the deadline: ends by 5 s + 0.3 s x the time factor", 1, ms <= 5000 + 300 * g_tx);
}

static void slow_h2(const char *type, const char *name) {
    static struct gsrv g;
    memset(&g, 0, sizeof g);
    uint16_t port = 0;
    g.lfd = listen_lo(&port);
    g.init_win = 65535;
    g.wu_ms = -1;
    g.plain = !strcmp(type, "xhttp");
    g.want_rx = 22;
    g.first_ms = 1500;
    g.gap_ms = 700;
    g.a = "HTTP/1.1 ";
    g.b = "204 No Content\r\n\r\n";
    pthread_create(&g.th, NULL, gsrv_main, &g);
    struct vless_node n;
    node_vless(&n, port, type);
    if (g.plain) {
        strcpy(n.path, "/xh");
        strcpy(n.mode, "stream-one");
    }
    int st = -7;
    char why[256] = "", what[96];
    long ms = 0;
    int rc = get_url(&n, "http://svc.example/", 5, &st, why, sizeof why, &ms);
    pthread_join(g.th, NULL);
    close(g.lfd);
    printf("     why: %s, %ld ms\n", why, ms);
    snprintf(what, sizeof what, "slow answer inside the deadline, %s: passes", name);
    check(what, 1, rc);
    snprintf(what, sizeof what, "slow answer inside the deadline, %s: 204", name);
    check(what, 204, st);
    snprintf(what, sizeof what, "slow answer inside the deadline, %s: after both pieces", name);
    check(what, 1, ms >= 2200);
}

static void t_a_slow_answer_inside_the_deadline_passes(void) {
    static struct tsrv s;
    memset(&s, 0, sizeof s);
    uint16_t port = 0;
    s.lfd = listen_lo(&port);
    s.first_ms = 1500;
    s.gap_ms = 700;
    s.a = "HTTP/1.1 ";
    s.b = "204 No Content\r\n\r\n";
    pthread_create(&s.th, NULL, tsrv_main, &s);
    struct vless_node n;
    node_vless(&n, port, "tcp");
    int st = -7;
    char why[256] = "";
    long ms = 0;
    int rc = get_url(&n, "http://svc.example/", 5, &st, why, sizeof why, &ms);
    pthread_join(s.th, NULL);
    close(s.lfd);
    printf("     why: %s, %ld ms\n", why, ms);
    check("slow answer inside the deadline, tcp: passes", 1, rc);
    check("slow answer inside the deadline, tcp: 204", 204, st);
    check("slow answer inside the deadline, tcp: after both pieces", 1, ms >= 2200);
    slow_h2("grpc", "grpc");
    slow_h2("xhttp", "xhttp");
}

static void t_an_ipv6_literal_url_sends_a_16_byte_address(void) {
    static struct tsrv s;
    memset(&s, 0, sizeof s);
    uint16_t port = 0;
    s.lfd = listen_lo(&port);
    s.first_ms = 0;
    s.a = "HTTP/1.1 204 No Content\r\n\r\n";
    s.b = "";
    pthread_create(&s.th, NULL, tsrv_main, &s);
    struct vless_node n;
    node_vless(&n, port, "tcp");
    struct svc_stream st;
    char why[128] = "";
    int rc = vless_svc_open(&n, "2001:db8::1", 443, 5, &st, why, sizeof why);
    check("ipv6 literal: open", 0, rc);
    if (!rc) {
        check("ipv6 literal: sent", 0, wr_full(&st.io, (const unsigned char *)"PING", 4));
        unsigned char b[64];
        (void)st.io.rd(st.io.u, b, sizeof b);
        st.close(st.u);
    }
    pthread_join(s.th, NULL);
    close(s.lfd);
    static const unsigned char want[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    check("ipv6 literal: the request is long enough", 1, s.req_n >= 22 + 16);
    check("ipv6 literal: address type 3", 3, s.req_n > 21 ? s.req[21] : -1);
    check("ipv6 literal: the 16 address bytes", 1, s.req_n >= 38 && !memcmp(s.req + 22, want, 16));
    check("ipv6 literal: port 443", 443, s.req_n > 20 ? (s.req[19] << 8) | s.req[20] : -1);
}

struct ttsrv {
    int lfd;
    int answer;
    pthread_t th;
    size_t want;
    unsigned char rx[65536];
    size_t rx_n;
};

static void *ttsrv_main(void *arg) {
    struct ttsrv *s = arg;
    int fd = accept_in(s->lfd, 8000);
    if (fd < 0) return NULL;
    unsigned char pre[24];
    if (rd_all(fd, pre, 24)) goto out;
    settings_win(fd, 16384);
    static unsigned char pay[16500];
    while (s->rx_n < s->want) {
        unsigned char fh[9];
        if (rd_all(fd, fh, 9)) break;
        size_t len = ((size_t)fh[0] << 16) | ((size_t)fh[1] << 8) | fh[2];
        uint32_t sid = ((uint32_t)(fh[5] & 0x7f) << 24) | ((uint32_t)fh[6] << 16) | ((uint32_t)fh[7] << 8) | fh[8];
        if (len > sizeof pay || (len && rd_all(fd, pay, len))) break;
        if (fh[3] == 4 && !(fh[4] & 1)) {
            frame(fd, 4, 1, 0, NULL, 0);
        } else if (fh[3] == 1) {
            static const unsigned char st200 = 0x88;
            static const unsigned char st403[] = { 0x08, 0x03, '4', '0', '3' };
            if (s->answer == 200) frame(fd, 1, 0x04, sid, &st200, 1);
            else if (s->answer == 403) frame(fd, 1, 0x05, sid, st403, sizeof st403);
        } else if (fh[3] == 0 && sid) {
            if (s->rx_n + len <= sizeof s->rx) {
                memcpy(s->rx + s->rx_n, pay, len);
                s->rx_n += len;
            }
            usleep(20000);
            window_update(fd, 0, (uint32_t)len);
            window_update(fd, sid, (uint32_t)len);
        }
    }
    frame(fd, 0, 1, 1, NULL, 0);
    usleep(300000);
out:
    close(fd);
    return NULL;
}

static void t_a_tt_request_over_the_stream_room_is_sent_whole(void) {
    static struct ttsrv s;
    memset(&s, 0, sizeof s);
    uint16_t port = 0;
    s.lfd = listen_lo(&port);
    enum { REQ = 40960 };
    s.want = REQ;
    s.answer = 200;
    pthread_create(&s.th, NULL, ttsrv_main, &s);
    struct vless_node n;
    memset(&n, 0, sizeof n);
    n.proto = VLESS_PROTO_TT;
    strcpy(n.host, "127.0.0.1");
    n.port = port;
    strcpy(n.security, "none");
    strcpy(n.type, "tcp");
    strcpy(n.sni, "vpn.example.invalid");
    strcpy(n.name, "tt");
    n.auth = "u:p";
    struct svc_stream st;
    char why[128] = "";
    int rc = tt_svc_open(&n, "127.0.0.1", 80, 5, &st, why, sizeof why);
    check("tt request over the room: open", 0, rc);
    unsigned char *req = malloc(REQ);
    for (size_t i = 0; i < REQ; i++) req[i] = pat(i);
    if (!rc) {
        check("tt request over the room: sent", 0, wr_full(&st.io, req, REQ));
        unsigned char b[16];
        (void)st.io.rd(st.io.u, b, sizeof b);
        st.close(st.u);
    }
    pthread_join(s.th, NULL);
    close(s.lfd);
    check("tt request over the room: the server got all of it", REQ, (long)s.rx_n);
    check("tt request over the room: unchanged", 1, s.rx_n == REQ && !memcmp(s.rx, req, REQ));
    free(req);
}

static void node_tt(struct vless_node *n, uint16_t port) {
    memset(n, 0, sizeof *n);
    n->proto = VLESS_PROTO_TT;
    strcpy(n->host, "127.0.0.1");
    n->port = port;
    strcpy(n->security, "none");
    strcpy(n->type, "tcp");
    strcpy(n->sni, "vpn.example.invalid");
    strcpy(n->name, "tt");
    n->auth = "u:p";
}

static int ck_after(svc_open_fn open, const struct vless_node *n, int timeout_s) {
    struct svc_url u;
    char e[128], why[256] = "";
    if (probe_url_parse("http://svc.example/", &u.t, u.host, u.path, e, sizeof e)) return -99;
    snprintf(u.url, sizeof u.url, "%s", "http://svc.example/");
    int st = 0;
    ck_set(CK_LOCAL, "before");
    svc_get_with(open, n, &u, timeout_s, &st, why, sizeof why);
    struct ck k;
    ck_get(&k);
    printf("     why: %s, ck %d %s\n", why, k.code, k.arg);
    return k.code;
}

static void t_a_failed_check_leaves_the_ck_it_left_before(void) {
    uint16_t port = 0;
    int lfd = listen_lo(&port);
    close(lfd);
    struct vless_node n;
    node_vless(&n, port, "tcp");
    check("ck: vless refused port", CK_LOCAL, ck_after(vless_svc_open, &n, 2));
    strcpy(n.uuid, "this-uuid-is-too-long-to-be-a-derived-vless-uuid");
    check("ck: vless bad uuid", CK_LOCAL, ck_after(vless_svc_open, &n, 2));
    static struct tsrv s;
    memset(&s, 0, sizeof s);
    s.lfd = listen_lo(&port);
    s.reject = 1;
    pthread_create(&s.th, NULL, tsrv_main, &s);
    node_vless(&n, port, "tcp");
    check("ck: vless rejected", CK_LOCAL, ck_after(vless_svc_open, &n, 2));
    pthread_join(s.th, NULL);
    close(s.lfd);
    struct vless_node t;
    lfd = listen_lo(&port);
    close(lfd);
    node_tt(&t, port);
    check("ck: tt refused port", CK_LOCAL, ck_after(tt_svc_open, &t, 2));
    for (int a = 0; a < 2; a++) {
        static struct ttsrv ts;
        memset(&ts, 0, sizeof ts);
        ts.lfd = listen_lo(&port);
        ts.answer = a ? 0 : 403;
        ts.want = 1;
        pthread_create(&ts.th, NULL, ttsrv_main, &ts);
        node_tt(&t, port);
        check(a ? "ck: tt no CONNECT answer" : "ck: tt CONNECT 403", CK_LOCAL, ck_after(tt_svc_open, &t, 2));
        pthread_join(ts.th, NULL);
        close(ts.lfd);
    }
}

struct relay {
    struct svp sv;
    int lfd;
    pthread_t th;
};

static void *relay_main(void *arg) {
    struct relay *r = arg;
    int fd = accept_in(r->lfd, 8000);
    if (fd < 0) return NULL;
    svp_relay(fd, r->sv.peer, 5000);
    close(fd);
    return NULL;
}

static void node_h2_tls(struct vless_node *n, struct relay *r, const char *type, const unsigned char *data, size_t data_n,
                        size_t cut) {
    uint16_t port = 0;
    r->lfd = listen_lo(&port);
    svp_start_h2(&r->sv, data, data_n, cut);
    pthread_create(&r->th, NULL, relay_main, r);
    node_vless(n, port, type);
    strcpy(n->security, "tls");
    strcpy(n->sni, SVP_HOST);
    strcpy(n->fp, "chrome");
    strcpy(n->path, "/xh");
}

static void relay_done(struct relay *r) {
    shutdown(r->sv.peer, SHUT_RDWR);
    pthread_join(r->th, NULL);
    svp_join(&r->sv);
    close(r->lfd);
}

static void t_unread_counts_the_cut_record_of_the_link_that_downloads(void) {
    static const unsigned char plain[] = { 0, 0, 'A' };
    static const unsigned char grpc[] = { 0, 0, 0, 0, 5, 0x0a, 3, 0, 0, 'A' };
    static const struct {
        const char *name, *type, *mode;
        const unsigned char *data;
        size_t data_n;
        int two;
    } c[] = {
        { "xhttp", "xhttp", "stream-one", plain, sizeof plain, 0 },
        { "xhttp with a download node", "xhttp", "stream-up", plain, sizeof plain, 1 },
        { "grpc", "grpc", "gun", grpc, sizeof grpc, 0 },
    };
    check("unread over h2: certificates", 0, svp_init());
    tls_set_cert_roots(svp_roots());
    for (size_t i = 0; i < sizeof c / sizeof *c; i++) {
        static struct relay main_side, down_side;
        struct vless_node n, dl;
        char what[96], why[128] = "";
        node_h2_tls(&n, &main_side, c[i].type, c[i].two ? (const unsigned char *)"" : c[i].data, c[i].two ? 0 : c[i].data_n,
                    c[i].two ? 0 : 1000);
        strcpy(n.mode, c[i].mode);
        if (c[i].two) {
            node_h2_tls(&dl, &down_side, c[i].type, c[i].data, c[i].data_n, 1000);
            strcpy(dl.mode, c[i].mode);
            n.dl = &dl;
        }
        struct svc_stream st;
        int rc = vless_svc_open(&n, "127.0.0.1", 80, 5, &st, why, sizeof why);
        snprintf(what, sizeof what, "unread over h2, %s: open", c[i].name);
        check(what, 0, rc);
        if (!rc) {
            unsigned char b[16] = { 0 };
            check("unread over h2: sent", 0, wr_full(&st.io, (const unsigned char *)"GET", 3));
            check("unread over h2: one byte", 1, st.io.rd(st.io.u, b, sizeof b) == 1 && b[0] == 'A');
            snprintf(what, sizeof what, "unread over h2, %s: a header and 1000 B of a record", c[i].name);
            check(what, 1005, (long)st.unread(st.u));
            st.close(st.u);
        } else {
            printf("     why: %s\n", why);
        }
        relay_done(&main_side);
        if (c[i].two) relay_done(&down_side);
    }
    tls_set_cert_roots(NULL);
    svp_done();
}

static int h2_only(const char *security, const char *alpn) {
    (void)security;
    (void)alpn;
    return 0;
}

int main(int argc, char **argv) {
    xc_http1 = h2_only;
    signal(SIGPIPE, SIG_IGN);
    const char *tx = getenv("QC_TEST_TIME_X");
    if (tx && atoi(tx) > 0) g_tx = atoi(tx) > 16 ? 16 : atoi(tx);
    const char *only = argc > 1 ? argv[1] : NULL;
#define RUN(f) if (!only || strstr(#f, only)) f()
    RUN(t_a_grpc_body_read_during_a_window_wait_is_kept);
    RUN(t_a_request_larger_than_the_peer_window_is_sent_whole);
    RUN(t_an_xhttp_request_larger_than_the_peer_window_is_sent_whole);
    RUN(t_an_xhttp_packet_up_request_larger_than_the_window_is_sent_whole);
    RUN(t_a_grpc_stream_ended_after_the_body_reads_eof);
    RUN(t_a_trickle_past_the_deadline_fails_at_the_deadline);
    RUN(t_a_slow_answer_inside_the_deadline_passes);
    RUN(t_an_ipv6_literal_url_sends_a_16_byte_address);
    RUN(t_a_tt_request_over_the_stream_room_is_sent_whole);
    RUN(t_unread_counts_the_cut_record_of_the_link_that_downloads);
    RUN(t_a_failed_check_leaves_the_ck_it_left_before);
    return unit_done("svcsharedmatch");
}
