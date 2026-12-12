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
#include "pstream_tls.h"
#include "psloop.h"

static unsigned g_tx = 1;

/* Test stub for pstream_open_url() so urlcheckmatch stays in UNIT without wolfSSL. */
static struct {
    int use_barrier;
    pthread_barrier_t barrier;
    int open_count;
    int fail_decoy_on_path;
    int slow_canceled;
} g_stub;

int pstream_open_url(const struct vless_node *node, const struct url_parts *u,
                     uint64_t dl_ms, pstream_stop_fn stop, void *ud,
                     struct pstream **out, int *handshake_ms, uint64_t *after_open_ms,
                     char *why, size_t why_n) {
    (void)node;
    *out = NULL;
    if (handshake_ms) *handshake_ms = 10 + (int)(u->port % 50);
    if (why_n) why[0] = 0;
    __atomic_add_fetch(&g_stub.open_count, 1, __ATOMIC_RELAXED);

    if (g_stub.use_barrier)
        pthread_barrier_wait(&g_stub.barrier);

    if (g_stub.fail_decoy_on_path && !strcmp(u->path, "/decoy")) {
        ck_set(CK_DECOY, NULL);
        snprintf(why, why_n, "decoy rejected");
        return -50;
    }
    if (!strcmp(u->path, "/hang")) {
        while (psloop_now_ms() < dl_ms) {
            if (stop && stop(ud)) {
                __atomic_store_n(&g_stub.slow_canceled, 1, __ATOMIC_RELEASE);
                snprintf(why, why_n, "canceled");
                return PSTREAM_ECANCEL;
            }
            usleep(5000);
        }
        snprintf(why, why_n, "timeout");
        return PSTREAM_ETIMEOUT;
    }

    struct pstream *ps = psloop_dial(u->port);
    if (!ps) {
        snprintf(why, why_n, "dial failed");
        return -1;
    }
    if (after_open_ms) *after_open_ms = psloop_now_ms();
    *out = ps;
    return 0;
}

static void t_url_parse(void) {
    struct url_parts u;
    char why[128], host[300];

    check("urlcheck_parse: http default port and path", 0, urlcheck_parse("http://example.com", &u, why, sizeof why));
    check("  https=0", 0, u.https);
    check_str("  host", "example.com", u.host);
    check("  port=80", 80, u.port);
    check_str("  path=/", "/", u.path);
    check("  host header omits :80", 0, url_host_header(&u, host, sizeof host));
    check_str("  host header value", "example.com", host);

    check("urlcheck_parse: https explicit path and query", 0,
          urlcheck_parse("https://www.gstatic.com/generate_204?a=1", &u, why, sizeof why));
    check("  https=1", 1, u.https);
    check_str("  host", "www.gstatic.com", u.host);
    check("  port=443", 443, u.port);
    check_str("  path", "/generate_204?a=1", u.path);
    check("  host header omits :443", 0, url_host_header(&u, host, sizeof host));
    check_str("  host header value", "www.gstatic.com", host);

    check("urlcheck_parse: http query without slash", 0, urlcheck_parse("http://example.com?x=1", &u, why, sizeof why));
    check_str("  normalized path", "/?x=1", u.path);

    check("urlcheck_parse: ipv6 strips brackets and keeps port", 0,
          urlcheck_parse("https://[2001:db8::1]:8443/check", &u, why, sizeof why));
    check_str("  unbracketed ipv6 host", "2001:db8::1", u.host);
    check("  port=8443", 8443, u.port);
    check("  host header re-brackets ipv6", 0, url_host_header(&u, host, sizeof host));
    check_str("  host header ipv6:8443", "[2001:db8::1]:8443", host);

    check("urlcheck_parse: ipv6 default port omits :443", 0,
          urlcheck_parse("https://[2001:db8::1]/", &u, why, sizeof why));
    check("  host header ipv6 default", 0, url_host_header(&u, host, sizeof host));
    check_str("  host header value", "[2001:db8::1]", host);

    check("urlcheck_parse: rejects ftp", -1, urlcheck_parse("ftp://example.com/", &u, why, sizeof why));
    check("urlcheck_parse: rejects credentials", -1, urlcheck_parse("http://user:pass@example.com/", &u, why, sizeof why));
    check("urlcheck_parse: rejects fragment", -1, urlcheck_parse("http://example.com/#top", &u, why, sizeof why));
    check("urlcheck_parse: rejects spaces", -1, urlcheck_parse("http://example.com/a b", &u, why, sizeof why));
    check("urlcheck_parse: rejects control char", -1, urlcheck_parse("http://example.com/\r\n", &u, why, sizeof why));
    check("urlcheck_parse: rejects port 0", -1, urlcheck_parse("http://example.com:0/", &u, why, sizeof why));
    check("urlcheck_parse: rejects port 65536", -1, urlcheck_parse("http://example.com:65536/", &u, why, sizeof why));
    check("urlcheck_parse: rejects bad ipv6", -1, urlcheck_parse("http://[not-v6]/", &u, why, sizeof why));
}

static void t_status_spec(void) {
    struct status_spec sp;
    check("status_spec: *", 0, status_spec_parse("*", &sp));
    check("  matches 204", 1, status_spec_match(&sp, 204));
    check("  matches 599", 1, status_spec_match(&sp, 599));
    check("  rejects 99", 0, status_spec_match(&sp, 99));

    check("status_spec: 200-299", 0, status_spec_parse("200-299", &sp));
    check("  matches 200", 1, status_spec_match(&sp, 200));
    check("  matches 299", 1, status_spec_match(&sp, 299));
    check("  rejects 300", 0, status_spec_match(&sp, 300));

    check("status_spec: 204/301-302,403", 0, status_spec_parse("204/301-302,403", &sp));
    check("  matches 204", 1, status_spec_match(&sp, 204));
    check("  matches 302", 1, status_spec_match(&sp, 302));
    check("  matches 403", 1, status_spec_match(&sp, 403));
    check("  rejects 200", 0, status_spec_match(&sp, 200));

    check("status_spec: rejects reversed range", -1, status_spec_parse("300-200", &sp));
    check("status_spec: rejects trailing sep", -1, status_spec_parse("204/", &sp));
    check("status_spec: rejects 999", -1, status_spec_parse("999", &sp));
    check("status_spec: rejects alpha", -1, status_spec_parse("abc", &sp));
    check("status_spec: rejects empty", -1, status_spec_parse("", &sp));
}

struct http_srv {
    int lfd;
    uint16_t port;
    const char *reply;
    int delay_ms;
    int accept_n;
    char req[1024];
    pthread_t th;
};

static void *srv_main(void *arg) {
    struct http_srv *s = arg;
    int count = s->accept_n > 0 ? s->accept_n : 1;
    for (int i = 0; i < count; i++) {
        int cfd = accept(s->lfd, NULL, NULL);
        if (cfd < 0) break;
        size_t off = 0;
        while (off + 1 < sizeof s->req) {
            ssize_t r = recv(cfd, s->req + off, sizeof(s->req) - 1 - off, 0);
            if (r <= 0) break;
            off += (size_t)r;
            s->req[off] = 0;
            if (strstr(s->req, "\r\n\r\n")) break;
        }
        if (s->delay_ms > 0) usleep((useconds_t)s->delay_ms * 1000u);
        if (s->reply && s->reply[0])
            (void)send(cfd, s->reply, strlen(s->reply), MSG_NOSIGNAL);
        close(cfd);
    }
    return NULL;
}

static int srv_start(struct http_srv *srv, const char *reply, int delay_ms, int accept_n) {
    memset(srv, 0, sizeof *srv);
    srv->lfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    srv->reply = reply;
    srv->delay_ms = delay_ms;
    srv->accept_n = accept_n;
    struct sockaddr_in sa = { .sin_family = AF_INET };
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t slen = sizeof sa;
    if (bind(srv->lfd, (struct sockaddr *)&sa, sizeof sa) != 0 ||
        listen(srv->lfd, 8) != 0 ||
        getsockname(srv->lfd, (struct sockaddr *)&sa, &slen) != 0) {
        close(srv->lfd);
        return -1;
    }
    srv->port = ntohs(sa.sin_port);
    return pthread_create(&srv->th, NULL, srv_main, srv);
}

static void srv_stop(struct http_srv *srv) {
    pthread_join(srv->th, NULL);
    close(srv->lfd);
}

static int run_one_http(const char *reply, int delay_ms, const char *status_str,
                        int timeout_ms, pstream_stop_fn stop, void *ud,
                        int *ttfb_ms, char *req_out, size_t req_cap, struct ck *ck_out) {
    struct http_srv srv;
    if (srv_start(&srv, reply, delay_ms, 1) != 0) return -99;

    struct url_parts u;
    struct status_spec sp;
    char raw[128], why[128];
    snprintf(raw, sizeof raw, "http://127.0.0.1:%u/generate_204", srv.port);
    urlcheck_parse(raw, &u, why, sizeof why);
    status_spec_parse(status_str, &sp);

    ck_clear();
    struct pstream *ps = psloop_dial(srv.port);
    int rc = urlcheck_http_probe(ps, &u, &sp, psloop_now_ms() + (uint64_t)timeout_ms, stop, ud, ttfb_ms, why, sizeof why);
    pstream_close(ps);
    if (ck_out) ck_get(ck_out);
    srv_stop(&srv);
    if (req_out && req_cap) snprintf(req_out, req_cap, "%s", srv.req);
    return rc;
}

static int stop_now(void *ud) { (void)ud; return 1; }

static void t_http_probe(void) {
    int ttfb = -1;
    char req[1024] = "";
    struct ck ck;

    int rc = run_one_http("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n", 15, "204",
                          2000, NULL, NULL, &ttfb, req, sizeof req, &ck);
    check("http_probe: 204 matches spec 204", 0, rc);
    check("  ttfb >= 10 ms", 1, ttfb >= 10);
    check("  sent HEAD request", 1, strncmp(req, "HEAD /generate_204 HTTP/1.1\r\n", 29) == 0);
    check("  sent Connection: close", 1, strstr(req, "Connection: close\r\n") != NULL);

    rc = run_one_http("HTTP/1.1 403 Forbidden\r\n\r\n", 0, "204", 2000, NULL, NULL, &ttfb, NULL, 0, &ck);
    check("http_probe: 403 rejected by spec 204", -1, rc);
    check("  ck is CK_CHECK_URL", CK_CHECK_URL, ck.code);
    check_str("  ck arg is 403", "403", ck.arg);

    rc = run_one_http("HTTP/1.1 302 Found\r\nLocation: /other\r\n\r\n", 0, "204/301-302",
                      2000, NULL, NULL, &ttfb, NULL, 0, &ck);
    check("http_probe: 302 accepted by 204/301-302 without redirect", 0, rc);

    rc = run_one_http("NOT_HTTP\r\n", 0, "*", 2000, NULL, NULL, &ttfb, NULL, 0, &ck);
    check("http_probe: malformed response fails", -1, rc);
    check("  ck is CK_CHECK_URL_NOT_HTTP", CK_CHECK_URL_NOT_HTTP, ck.code);

    rc = run_one_http("", 0, "*", 2000, NULL, NULL, &ttfb, NULL, 0, &ck);
    check("http_probe: early EOF fails", -1, rc);
    check("  ck is CK_TARGET_NO_DATA", CK_TARGET_NO_DATA, ck.code);

    rc = run_one_http("HTTP/1.1 204 No Content\r\n\r\n", 200, "204", 60, NULL, NULL, &ttfb, NULL, 0, &ck);
    check("http_probe: timeout returns PSTREAM_ETIMEOUT", PSTREAM_ETIMEOUT, rc);

    rc = run_one_http("HTTP/1.1 204 No Content\r\n\r\n", 0, "204", 2000, stop_now, NULL, &ttfb, NULL, 0, &ck);
    check("http_probe: stop callback returns PSTREAM_ECANCEL", PSTREAM_ECANCEL, rc);
}

static void t_parallel_urlcheck_node(void) {
    /* 1. Barrier test: 4 URLs must execute concurrently; returns max(ttfb) and max(hs). */
    struct http_srv srvs[4];
    int delays[4] = { 10, 40, 20, 15 };
    struct url_parts urls[4];
    char raw[128], why[256];
    for (int i = 0; i < 4; i++) {
        check("par4: start srv", 0, srv_start(&srvs[i], "HTTP/1.1 204 No Content\r\n\r\n", delays[i], 1));
        snprintf(raw, sizeof raw, "http://127.0.0.1:%u/p%d", srvs[i].port, i);
        check("par4: parse url", 0, urlcheck_parse(raw, &urls[i], why, sizeof why));
    }
    struct status_spec sp;
    status_spec_parse("204", &sp);

    memset(&g_stub, 0, sizeof g_stub);
    g_stub.use_barrier = 1;
    pthread_barrier_init(&g_stub.barrier, NULL, 4);
    int hs = -1, ttfb = -1;
    int rc = urlcheck_node(NULL, urls, 4, &sp, 5 * (int)g_tx, NULL, NULL, &hs, &ttfb, why, sizeof why);
    pthread_barrier_destroy(&g_stub.barrier);
    for (int i = 0; i < 4; i++) srv_stop(&srvs[i]);
    check("par4: all 4 succeeded in parallel", 0, rc);
    check("par4: open_count == 4", 4, g_stub.open_count);
    check("par4: max(ttfb) >= 35 ms", 1, ttfb >= 35);
    check("par4: handshake measured", 1, hs >= 10);

    /* 2. Deduplication: 2 identical URLs + 1 distinct -> only 2 probes executed. */
    struct http_srv d1, d2;
    check("dedup: start srv1", 0, srv_start(&d1, "HTTP/1.1 204 No Content\r\n\r\n", 0, 1));
    check("dedup: start srv2", 0, srv_start(&d2, "HTTP/1.1 204 No Content\r\n\r\n", 0, 1));
    struct url_parts durls[3];
    snprintf(raw, sizeof raw, "http://127.0.0.1:%u/same", d1.port);
    urlcheck_parse(raw, &durls[0], why, sizeof why);
    urlcheck_parse(raw, &durls[1], why, sizeof why);
    snprintf(raw, sizeof raw, "http://127.0.0.1:%u/other", d2.port);
    urlcheck_parse(raw, &durls[2], why, sizeof why);
    memset(&g_stub, 0, sizeof g_stub);
    rc = urlcheck_node(NULL, durls, 3, &sp, 5 * (int)g_tx, NULL, NULL, &hs, &ttfb, why, sizeof why);
    srv_stop(&d1);
    srv_stop(&d2);
    check("dedup: ok", 0, rc);
    check("dedup: open_count == 2 (not 3)", 2, g_stub.open_count);

    /* 3. Fast-fail cancels slow sibling and transfers worker ck to caller thread. */
    struct http_srv bad;
    check("fastfail: start bad srv", 0, srv_start(&bad, "HTTP/1.1 403 Forbidden\r\n\r\n", 0, 1));
    struct url_parts furls[2];
    urlcheck_parse("http://127.0.0.1:9/hang", &furls[0], why, sizeof why);
    snprintf(raw, sizeof raw, "http://127.0.0.1:%u/bad", bad.port);
    urlcheck_parse(raw, &furls[1], why, sizeof why);
    memset(&g_stub, 0, sizeof g_stub);
    uint64_t t0 = psloop_now_ms();
    ck_clear();
    rc = urlcheck_node(NULL, furls, 2, &sp, 5 * (int)g_tx, NULL, NULL, &hs, &ttfb, why, sizeof why);
    uint64_t dt = psloop_now_ms() - t0;
    srv_stop(&bad);
    struct ck ck;
    ck_get(&ck);
    check("fastfail: failed", 1, rc != 0);
    check("fastfail: slow sibling canceled quickly", 1, g_stub.slow_canceled == 1 && dt < 2000ull * g_tx);
    check("fastfail: worker ck transferred to caller", CK_CHECK_URL, ck.code);
    check_str("fastfail: worker ck arg is 403", "403", ck.arg);

    /* 4. Proxy-layer ck code from worker (CK_DECOY) is preserved on caller thread. */
    struct url_parts eurls[2];
    urlcheck_parse("http://127.0.0.1:9/hang", &eurls[0], why, sizeof why);
    urlcheck_parse("http://127.0.0.1:9/decoy", &eurls[1], why, sizeof why);
    memset(&g_stub, 0, sizeof g_stub);
    g_stub.fail_decoy_on_path = 1;
    ck_clear();
    rc = urlcheck_node(NULL, eurls, 2, &sp, 5 * (int)g_tx, NULL, NULL, &hs, &ttfb, why, sizeof why);
    ck_get(&ck);
    check("decoy ck: failed with -50", -50, rc);
    check("decoy ck: slow sibling canceled", 1, g_stub.slow_canceled);
    check("decoy ck: CK_DECOY preserved on caller", CK_DECOY, ck.code);
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    const char *tx = getenv("QC_TEST_TIME_X");
    if (tx && atoi(tx) > 0) {
        int v = atoi(tx);
        g_tx = (unsigned)(v > 16 ? 16 : v);
    }
    t_url_parse();
    t_status_spec();
    t_http_probe();
    t_parallel_urlcheck_node();
    return unit_done("urlcheckmatch");
}
