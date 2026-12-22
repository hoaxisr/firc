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
#include "ckcode.h"
#include "urlcheck.h"

static unsigned g_tx = 1;

static uint64_t t_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

struct fd_io {
    int fd;
    uint64_t dl_ms;
    svc_stop_fn stop;
    void *stop_u;
};

static long fd_rd(void *u, unsigned char *b, size_t cap) {
    struct fd_io *f = u;
    for (;;) {
        if (f->stop && f->stop(f->stop_u)) return SVC_ECANCEL;
        uint64_t now = t_now_ms();
        if (now >= f->dl_ms) return SVC_ETIMEOUT;
        uint64_t left = f->dl_ms - now;
        struct pollfd p = { .fd = f->fd, .events = POLLIN, .revents = 0 };
        int pr = poll(&p, 1, left < 50 ? (int)left : 50);
        if (pr < 0 && errno == EINTR) continue;
        if (pr < 0) return -1;
        if (pr == 0) continue;
        ssize_t r = read(f->fd, b, cap);
        if (r > 0) return (long)r;
        if (r == 0) return 0;
        if (errno == EINTR || errno == EAGAIN) continue;
        return -1;
    }
}

static long fd_wr(void *u, const unsigned char *b, size_t n) {
    struct fd_io *f = u;
    if (f->stop && f->stop(f->stop_u)) return SVC_ECANCEL;
    if (t_now_ms() >= f->dl_ms) return SVC_ETIMEOUT;
    ssize_t w = send(f->fd, b, n, MSG_NOSIGNAL);
    return w > 0 ? (long)w : -1;
}

static void fd_close(void *u) {
    struct fd_io *f = u;
    if (f->fd >= 0) close(f->fd);
    free(f);
}

static int fd_dial(uint16_t port, uint64_t dl_ms, svc_stop_fn stop, void *stop_u, struct svc_stream *out) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(port) };
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr *)&sa, sizeof sa) != 0) {
        close(fd);
        return -1;
    }
    struct fd_io *f = calloc(1, sizeof *f);
    if (!f) {
        close(fd);
        return -1;
    }
    f->fd = fd;
    f->dl_ms = dl_ms;
    f->stop = stop;
    f->stop_u = stop_u;
    memset(out, 0, sizeof *out);
    out->io = (struct tls13_io){ .rd = fd_rd, .wr = fd_wr, .u = f };
    out->close = fd_close;
    out->u = f;
    out->stop = stop;
    out->stop_u = stop_u;
    return 0;
}

struct http_srv {
    int lfd;
    uint16_t port;
    const char *resp;
    int delay_ms;
    int stop;
    pthread_t th;
};

static void *srv_main(void *arg) {
    struct http_srv *s = arg;
    while (!__atomic_load_n(&s->stop, __ATOMIC_ACQUIRE)) {
        struct pollfd p = { .fd = s->lfd, .events = POLLIN, .revents = 0 };
        if (poll(&p, 1, 20) <= 0) continue;
        int cfd = accept(s->lfd, NULL, NULL);
        if (cfd < 0) continue;
        char buf[1024];
        size_t n = 0;
        buf[0] = 0;
        while (n + 1 < sizeof buf && !strstr(buf, "\r\n\r\n")) {
            struct pollfd cp = { .fd = cfd, .events = POLLIN, .revents = 0 };
            if (poll(&cp, 1, 200) <= 0) break;
            ssize_t r = read(cfd, buf + n, sizeof buf - 1 - n);
            if (r <= 0) break;
            n += (size_t)r;
            buf[n] = 0;
        }
        if (s->delay_ms > 0) usleep((useconds_t)s->delay_ms * 1000u);
        if (s->resp && s->resp[0]) (void)send(cfd, s->resp, strlen(s->resp), MSG_NOSIGNAL);
        close(cfd);
    }
    return NULL;
}

static int srv_start(struct http_srv *s, const char *resp, int delay_ms) {
    memset(s, 0, sizeof *s);
    s->resp = resp;
    s->delay_ms = delay_ms;
    s->lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (s->lfd < 0) return -1;
    int one = 1;
    setsockopt(s->lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in sa = { .sin_family = AF_INET };
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(s->lfd, (struct sockaddr *)&sa, sizeof sa) != 0 || listen(s->lfd, 8) != 0) {
        close(s->lfd);
        return -1;
    }
    socklen_t sl = sizeof sa;
    if (getsockname(s->lfd, (struct sockaddr *)&sa, &sl) != 0) {
        close(s->lfd);
        return -1;
    }
    s->port = ntohs(sa.sin_port);
    return pthread_create(&s->th, NULL, srv_main, s) == 0 ? 0 : -1;
}

static void srv_stop(struct http_srv *s) {
    __atomic_store_n(&s->stop, 1, __ATOMIC_RELEASE);
    pthread_join(s->th, NULL);
    close(s->lfd);
}

static struct {
    int open_count;
    int fail_decoy_port;
    int hang_port;
    int slow_canceled;
} g_stub;

static int stub_open_url(const struct vless_node *n, const char *host, uint16_t port, int https,
                         uint64_t dl_ms, svc_stop_fn stop, void *stop_u, struct svc_stream *out,
                         int *hs_ms, uint64_t *after_open_ms, char *why, size_t why_n) {
    (void)n;
    (void)host;
    (void)https;
    if (hs_ms) *hs_ms = 10 + (int)(port % 50);
    if (why_n) why[0] = 0;
    __atomic_add_fetch(&g_stub.open_count, 1, __ATOMIC_RELAXED);
    if (g_stub.fail_decoy_port && port == (uint16_t)g_stub.fail_decoy_port) {
        ck_set(CK_DECOY, NULL);
        snprintf(why, why_n, "decoy rejected");
        return -50;
    }
    if (g_stub.hang_port && port == (uint16_t)g_stub.hang_port) {
        while (t_now_ms() < dl_ms) {
            if (stop && stop(stop_u)) {
                __atomic_store_n(&g_stub.slow_canceled, 1, __ATOMIC_RELEASE);
                snprintf(why, why_n, "canceled");
                return SVC_ECANCEL;
            }
            usleep(5000);
        }
        snprintf(why, why_n, "timeout");
        return SVC_ETIMEOUT;
    }
    if (fd_dial(port, dl_ms, stop, stop_u, out) != 0) {
        snprintf(why, why_n, "dial failed");
        return -1;
    }
    if (after_open_ms) *after_open_ms = t_now_ms();
    return 0;
}

static int stop_now(void *u) {
    (void)u;
    return 1;
}

static void t_url_parse(void) {
    struct url_parts u;
    char why[128], host[300], big[URLCHECK_URL_MAX + 24];

    check("parse http default", 0, urlcheck_parse("http://example.com", &u, why, sizeof why));
    check("https=0", 0, u.https);
    check_str("host", "example.com", u.host);
    check("port=80", 80, u.port);
    check_str("path=/", "/", u.path);
    check("host header omits :80", 0, url_host_header(&u, host, sizeof host));
    check_str("host header", "example.com", host);

    check("parse https path+query", 0,
          urlcheck_parse("https://www.gstatic.com/generate_204?a=1", &u, why, sizeof why));
    check("https=1", 1, u.https);
    check("port=443", 443, u.port);
    check_str("path", "/generate_204?a=1", u.path);
    check("host header omits :443", 0, url_host_header(&u, host, sizeof host));
    check_str("host header", "www.gstatic.com", host);

    check("parse query without slash", 0, urlcheck_parse("http://example.com?x=1", &u, why, sizeof why));
    check_str("normalized path", "/?x=1", u.path);

    check("parse ipv6 with port", 0,
          urlcheck_parse("https://[2001:db8::1]:8443/check", &u, why, sizeof why));
    check_str("unbracketed ipv6", "2001:db8::1", u.host);
    check("port=8443", 8443, u.port);
    check("host header ipv6:8443", 0, url_host_header(&u, host, sizeof host));
    check_str("host header value", "[2001:db8::1]:8443", host);

    check("parse ipv6 default port", 0, urlcheck_parse("https://[2001:db8::1]/", &u, why, sizeof why));
    check("host header ipv6 default", 0, url_host_header(&u, host, sizeof host));
    check_str("host header value", "[2001:db8::1]", host);

    memset(big, 'a', sizeof big);
    memcpy(big, "https://example.com/", 20);
    big[URLCHECK_URL_MAX + 1] = 0;
    check("rejects >512 byte url", -1, urlcheck_parse(big, &u, why, sizeof why));
    big[URLCHECK_URL_MAX] = 0;
    check("accepts 512 byte url", 0, urlcheck_parse(big, &u, why, sizeof why));

    check("rejects ftp", -1, urlcheck_parse("ftp://example.com/", &u, why, sizeof why));
    check("rejects user@pass", -1, urlcheck_parse("http://user:pass@example.com/", &u, why, sizeof why));
    check("rejects fragment", -1, urlcheck_parse("http://example.com/#top", &u, why, sizeof why));
    check("rejects spaces", -1, urlcheck_parse("http://example.com/a b", &u, why, sizeof why));
    check("rejects ctl", -1, urlcheck_parse("http://example.com/\r\n", &u, why, sizeof why));
    check("rejects port 0", -1, urlcheck_parse("http://example.com:0/", &u, why, sizeof why));
    check("rejects port 65536", -1, urlcheck_parse("http://example.com:65536/", &u, why, sizeof why));
    check("rejects bad ipv6", -1, urlcheck_parse("http://[not-v6]/", &u, why, sizeof why));
}

static void t_a_url_with_a_non_ascii_byte_is_refused(void) {
    struct url_parts u;
    char why[128];
    check("refuses a non-ASCII path", -1, urlcheck_parse("http://example.com/caf\xc3\xa9", &u, why, sizeof why));
    check("refuses a non-ASCII host", -1, urlcheck_parse("http://ex\x80" "ample.com/", &u, why, sizeof why));
    check("refuses 0xff", -1, urlcheck_parse("https://example.com/\xff", &u, why, sizeof why));
    check("accepts the last ASCII printable", 0, urlcheck_parse("https://example.com/~", &u, why, sizeof why));
}

static void t_status_spec(void) {
    struct status_spec sp;
    check("status *", 0, status_spec_parse("*", &sp));
    check("* matches 200", 1, status_spec_match(&sp, 200));
    check("* matches 503", 1, status_spec_match(&sp, 503));
    check("* rejects 99", 0, status_spec_match(&sp, 99));

    check("status 200-299", 0, status_spec_parse("200-299", &sp));
    check("200-299 matches 204", 1, status_spec_match(&sp, 204));
    check("200-299 rejects 301", 0, status_spec_match(&sp, 301));

    check("status mixed / and ,", 0, status_spec_parse("200/204,301-302", &sp));
    check("matches 204", 1, status_spec_match(&sp, 204));
    check("matches 302", 1, status_spec_match(&sp, 302));
    check("rejects 403", 0, status_spec_match(&sp, 403));

    check("rejects empty", -1, status_spec_parse("", &sp));
    check("rejects reversed", -1, status_spec_parse("300-200", &sp));
    check("rejects trailing comma", -1, status_spec_parse("200,", &sp));
    check("rejects 600", -1, status_spec_parse("600", &sp));
    check("rejects alpha", -1, status_spec_parse("abc", &sp));

    check("http status 204", 204, url_http_status("HTTP/1.1 204 No Content", 23));
    check("http status 1.0 200", 200, url_http_status("HTTP/1.0 200", 12));
    check("http status bad prefix", -1, url_http_status("ICY 200 OK", 10));
    check("http status 2000", -1, url_http_status("HTTP/1.1 2000 OK", 16));
}

static int run_http(const char *resp, int delay_ms, const char *spec_s, uint64_t tmo_ms,
                    svc_stop_fn stop, int *ttfb, struct ck *ck_out) {
    struct http_srv s;
    char raw[128], why[128];
    if (srv_start(&s, resp, delay_ms) != 0) return -99;
    snprintf(raw, sizeof raw, "http://127.0.0.1:%u/test", s.port);
    struct url_parts u;
    struct status_spec sp;
    urlcheck_parse(raw, &u, why, sizeof why);
    status_spec_parse(spec_s, &sp);
    struct svc_stream st;
    uint64_t dl = t_now_ms() + tmo_ms;
    int rc = fd_dial(s.port, dl, stop, NULL, &st);
    if (rc == 0) {
        ck_clear();
        rc = urlcheck_http_probe(&st, &u, &sp, dl, ttfb, why, sizeof why);
        ck_get(ck_out);
        st.close(st.u);
    }
    srv_stop(&s);
    return rc;
}

static void t_http_probe(void) {
    struct ck ck;
    int ttfb = -1;
    check("204 ok", 0, run_http("HTTP/1.1 204 No Content\r\n\r\n", 0, "204", 2000 * g_tx, NULL, &ttfb, &ck));
    check("ttfb >= 1", 1, ttfb >= 1);

    check("403 mismatch", -1, run_http("HTTP/1.1 403 Forbidden\r\n\r\n", 0, "200-299", 2000 * g_tx, NULL, &ttfb, &ck));
    check("ck CK_CHECK_URL", CK_CHECK_URL, ck.code);
    check_str("ck arg 403", "403", ck.arg);

    check("malformed http", -1, run_http("NOTHTTP\r\n\r\n", 0, "*", 2000 * g_tx, NULL, &ttfb, &ck));
    check("ck CK_CHECK_URL_NOT_HTTP", CK_CHECK_URL_NOT_HTTP, ck.code);

    char junk[261];
    memset(junk, 'X', 260);
    junk[260] = 0;
    check("oversized non-newline", -1, run_http(junk, 0, "*", 2000 * g_tx, NULL, &ttfb, &ck));
    check("oversized ck CK_CHECK_URL_NOT_HTTP", CK_CHECK_URL_NOT_HTTP, ck.code);

    check("early EOF", -1, run_http("", 0, "*", 2000 * g_tx, NULL, &ttfb, &ck));
    check("ck CK_TARGET_NO_DATA", CK_TARGET_NO_DATA, ck.code);

    check("timeout", SVC_ETIMEOUT, run_http("HTTP/1.1 204 No Content\r\n\r\n", 200 * (int)g_tx, "204", 60 * g_tx, NULL, &ttfb, &ck));
    check("stop cancel", SVC_ECANCEL, run_http("HTTP/1.1 204 No Content\r\n\r\n", 0, "204", 2000 * g_tx, stop_now, &ttfb, &ck));
}

static void t_parallel_urlcheck_node(void) {
    struct http_srv srvs[5];
    int delays[5] = { 10, 45, 20, 15, 25 };
    struct url_parts urls[5];
    char raw[128], why[256];
    for (int i = 0; i < 5; i++) {
        check("par5 start", 0, srv_start(&srvs[i], "HTTP/1.1 204 No Content\r\n\r\n", delays[i]));
        snprintf(raw, sizeof raw, "http://127.0.0.1:%u/p%d", srvs[i].port, i);
        check("par5 parse", 0, urlcheck_parse(raw, &urls[i], why, sizeof why));
    }
    struct status_spec sp;
    status_spec_parse("204", &sp);

    memset(&g_stub, 0, sizeof g_stub);
    int hs = -1, ttfb = -1;
    int rc = urlcheck_node_with(stub_open_url, NULL, urls, 5, &sp, 5 * (int)g_tx, NULL, NULL,
                                &hs, &ttfb, why, sizeof why);
    for (int i = 0; i < 5; i++) srv_stop(&srvs[i]);
    check("par5 ok", 0, rc);
    check("par5 open_count", 5, g_stub.open_count);
    check("par5 max(ttfb) >= 40", 1, ttfb >= 40);
    check("par5 hs >= 10", 1, hs >= 10);

    struct http_srv d1, d2;
    check("dedup srv1", 0, srv_start(&d1, "HTTP/1.1 204 No Content\r\n\r\n", 0));
    check("dedup srv2", 0, srv_start(&d2, "HTTP/1.1 204 No Content\r\n\r\n", 0));
    struct url_parts durls[3];
    snprintf(raw, sizeof raw, "http://127.0.0.1:%u/same", d1.port);
    urlcheck_parse(raw, &durls[0], why, sizeof why);
    urlcheck_parse(raw, &durls[1], why, sizeof why);
    snprintf(raw, sizeof raw, "http://127.0.0.1:%u/other", d2.port);
    urlcheck_parse(raw, &durls[2], why, sizeof why);
    memset(&g_stub, 0, sizeof g_stub);
    rc = urlcheck_node_with(stub_open_url, NULL, durls, 3, &sp, 5 * (int)g_tx, NULL, NULL,
                            &hs, &ttfb, why, sizeof why);
    srv_stop(&d1);
    srv_stop(&d2);
    check("dedup ok", 0, rc);
    check("dedup count == 2", 2, g_stub.open_count);

    struct http_srv bad;
    check("fastfail srv", 0, srv_start(&bad, "HTTP/1.1 403 Forbidden\r\n\r\n", 0));
    struct url_parts furls[2];
    urlcheck_parse("http://127.0.0.1:1001/hang", &furls[0], why, sizeof why);
    snprintf(raw, sizeof raw, "http://127.0.0.1:%u/bad", bad.port);
    urlcheck_parse(raw, &furls[1], why, sizeof why);
    memset(&g_stub, 0, sizeof g_stub);
    g_stub.hang_port = 1001;
    uint64_t t0 = t_now_ms();
    ck_clear();
    rc = urlcheck_node_with(stub_open_url, NULL, furls, 2, &sp, 5 * (int)g_tx, NULL, NULL,
                            &hs, &ttfb, why, sizeof why);
    uint64_t dt = t_now_ms() - t0;
    srv_stop(&bad);
    struct ck ck;
    ck_get(&ck);
    check("fastfail failed", 1, rc != 0);
    check("fastfail canceled fast", 1, g_stub.slow_canceled == 1 && dt < 2000ull * g_tx);
    check("fastfail ck CK_CHECK_URL", CK_CHECK_URL, ck.code);
    check_str("fastfail ck arg 403", "403", ck.arg);

    struct url_parts eurls[2];
    urlcheck_parse("http://127.0.0.1:1001/hang", &eurls[0], why, sizeof why);
    urlcheck_parse("http://127.0.0.1:1002/decoy", &eurls[1], why, sizeof why);
    memset(&g_stub, 0, sizeof g_stub);
    g_stub.hang_port = 1001;
    g_stub.fail_decoy_port = 1002;
    ck_clear();
    rc = urlcheck_node_with(stub_open_url, NULL, eurls, 2, &sp, 5 * (int)g_tx, NULL, NULL,
                            &hs, &ttfb, why, sizeof why);
    ck_get(&ck);
    check("decoy rc -50", -50, rc);
    check("decoy canceled sibling", 1, g_stub.slow_canceled);
    check("decoy CK_DECOY preserved", CK_DECOY, ck.code);
}

struct mem_io {
    size_t off;
};

static const char g_mem_resp[] = "HTTP/1.1 204 No Content\r\n\r\n";

static long mem_rd(void *u, unsigned char *b, size_t cap) {
    struct mem_io *m = u;
    size_t left = sizeof g_mem_resp - 1 - m->off;
    size_t n = left < cap ? left : cap;
    memcpy(b, g_mem_resp + m->off, n);
    m->off += n;
    return (long)n;
}

static long mem_wr(void *u, const unsigned char *b, size_t n) {
    (void)u;
    (void)b;
    return (long)n;
}

static void mem_close(void *u) { free(u); }

static long trickle_rd(void *u, unsigned char *b, size_t cap) {
    (void)u;
    if (!cap) return 0;
    usleep(20000);
    b[0] = 'H';
    return 1;
}

static struct {
    int trickle_port;
    int sleep_ms;
    int fail_port;
    int fail_after_ms;
    int in_flight, max_in_flight, opens;
} g_mo;

static int mem_open_url(const struct vless_node *n, const char *host, uint16_t port, int https,
                        uint64_t dl_ms, svc_stop_fn stop, void *stop_u, struct svc_stream *out,
                        int *hs_ms, uint64_t *after_open_ms, char *why, size_t why_n) {
    (void)n;
    (void)host;
    (void)https;
    __atomic_add_fetch(&g_mo.opens, 1, __ATOMIC_ACQ_REL);
    int cur = __atomic_add_fetch(&g_mo.in_flight, 1, __ATOMIC_ACQ_REL);
    int mx = __atomic_load_n(&g_mo.max_in_flight, __ATOMIC_ACQUIRE);
    while (cur > mx && !__atomic_compare_exchange_n(&g_mo.max_in_flight, &mx, cur, 0, __ATOMIC_ACQ_REL,
                                                    __ATOMIC_ACQUIRE)) {}
    int fail = g_mo.fail_port && port == (uint16_t)g_mo.fail_port;
    uint64_t until = t_now_ms() + (uint64_t)(fail ? g_mo.fail_after_ms : g_mo.sleep_ms);
    int rc = 0;
    for (;;) {
        uint64_t now = t_now_ms();
        if (now >= dl_ms) {
            snprintf(why, why_n, "timeout");
            rc = SVC_ETIMEOUT;
            break;
        }
        if (stop && stop(stop_u)) {
            snprintf(why, why_n, "canceled");
            rc = SVC_ECANCEL;
            break;
        }
        if (now >= until) break;
        usleep(2000);
    }
    __atomic_sub_fetch(&g_mo.in_flight, 1, __ATOMIC_ACQ_REL);
    if (rc) return rc;
    if (fail) {
        snprintf(why, why_n, "refused");
        return -1;
    }
    struct mem_io *m = calloc(1, sizeof *m);
    if (!m) return -1;
    memset(out, 0, sizeof *out);
    int trickle = g_mo.trickle_port && port == (uint16_t)g_mo.trickle_port;
    out->io = (struct tls13_io){ .rd = trickle ? trickle_rd : mem_rd, .wr = mem_wr, .u = m };
    out->close = mem_close;
    out->u = m;
    if (hs_ms) *hs_ms = 1;
    if (after_open_ms) *after_open_ms = t_now_ms();
    return 0;
}

static void mem_urls(struct url_parts *u, size_t n) {
    char raw[64], why[128];
    for (size_t i = 0; i < n; i++) {
        snprintf(raw, sizeof raw, "http://127.0.0.1:%zu/u", 2000 + i);
        urlcheck_parse(raw, &u[i], why, sizeof why);
    }
}

static void t_a_probe_with_eight_slow_urls_ends_at_one_timeout(void) {
    struct url_parts u[8];
    mem_urls(u, 8);
    struct status_spec sp;
    status_spec_parse("204", &sp);
    memset(&g_mo, 0, sizeof g_mo);
    g_mo.sleep_ms = 600 * (int)g_tx;
    char why[256];
    int hs, ttfb;
    uint64_t t0 = t_now_ms();
    int rc = urlcheck_node_with(mem_open_url, NULL, u, 8, &sp, (int)g_tx, NULL, NULL, &hs, &ttfb, why, sizeof why);
    uint64_t dt = t_now_ms() - t0;
    check("one deadline: eight slow URLs fail the probe", SVC_ETIMEOUT, rc);
    check("one deadline: the probe ends at one timeout", 1, dt >= 1000ull * g_tx && dt < 1500ull * g_tx);
}

static void t_a_probe_runs_at_most_four_urls_at_once(void) {
    struct url_parts u[8];
    mem_urls(u, 8);
    struct status_spec sp;
    status_spec_parse("204", &sp);
    memset(&g_mo, 0, sizeof g_mo);
    g_mo.sleep_ms = 100 * (int)g_tx;
    char why[256];
    int hs, ttfb;
    int rc = urlcheck_node_with(mem_open_url, NULL, u, 8, &sp, 5 * (int)g_tx, NULL, NULL, &hs, &ttfb, why, sizeof why);
    check("par: eight URLs pass", 0, rc);
    check("par: every URL was opened", 8, g_mo.opens);
    check("par: four URLs at once, no more", 4, g_mo.max_in_flight);
}

static void t_a_failed_url_cancels_the_queued_ones(void) {
    struct url_parts u[8];
    mem_urls(u, 8);
    struct status_spec sp;
    status_spec_parse("204", &sp);
    memset(&g_mo, 0, sizeof g_mo);
    g_mo.sleep_ms = 3000 * (int)g_tx;
    g_mo.fail_port = 2000;
    g_mo.fail_after_ms = 100 * (int)g_tx;
    char why[256];
    int hs, ttfb;
    uint64_t t0 = t_now_ms();
    int rc = urlcheck_node_with(mem_open_url, NULL, u, 8, &sp, 5 * (int)g_tx, NULL, NULL, &hs, &ttfb, why, sizeof why);
    uint64_t dt = t_now_ms() - t0;
    check("cancel: the failed URL fails the probe", -1, rc);
    check("cancel: the queued URLs are never opened", 1, g_mo.opens >= 1 && g_mo.opens <= 4);
    check("cancel: the running URLs stop at once", 1, dt < 1000ull * g_tx);
}

static void t_a_failed_url_stops_a_sibling_mid_read(void) {
    struct url_parts u[2];
    mem_urls(u, 2);
    struct status_spec sp;
    status_spec_parse("204", &sp);
    memset(&g_mo, 0, sizeof g_mo);
    g_mo.fail_port = 2000;
    g_mo.fail_after_ms = 200 * (int)g_tx;
    g_mo.trickle_port = 2001;
    char why[256];
    int hs, ttfb;
    uint64_t t0 = t_now_ms();
    int rc = urlcheck_node_with(mem_open_url, NULL, u, 2, &sp, 5 * (int)g_tx, NULL, NULL, &hs, &ttfb, why, sizeof why);
    uint64_t dt = t_now_ms() - t0;
    check("mid read: the failed URL fails the probe", -1, rc);
    check("mid read: the sibling's read stops soon after the failure", 1, dt < 1500ull * g_tx);
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    const char *tx = getenv("QC_TEST_TIME_X");
    if (tx && atoi(tx) > 0) {
        int v = atoi(tx);
        g_tx = (unsigned)(v > 16 ? 16 : v);
    }
    t_url_parse();
    t_a_url_with_a_non_ascii_byte_is_refused();
    t_status_spec();
    t_http_probe();
    t_parallel_urlcheck_node();
    t_a_probe_with_eight_slow_urls_ends_at_one_timeout();
    t_a_probe_runs_at_most_four_urls_at_once();
    t_a_failed_url_cancels_the_queued_ones();
    t_a_failed_url_stops_a_sibling_mid_read();
    return unit_done("urlcheckmatch");
}
