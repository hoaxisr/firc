#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>

#include "svcurl.h"
#include "unit.h"
#include "../../backend-c/tests/unit/checkurl_vectors.h"

static void status_parses(void) {
    int st = -1;
    const char *a = "HTTP/1.1 403 Forbidden\r\n";
    check("403 parsed", 1, svc_status((const uint8_t *)a, strlen(a), &st));
    check("403 value", 403, st);
    const char *b = "HTTP/1.0 204 \r\n";
    check("204 parsed", 1, svc_status((const uint8_t *)b, strlen(b), &st));
    check("204 value", 204, st);
    const char *c = "HTTP/1.1 40";
    check("truncated needs more", 0, svc_status((const uint8_t *)c, strlen(c), &st));
    const char *d = "SSH-2.0";
    check("ssh banner is not http", -1, svc_status((const uint8_t *)d, strlen(d), &st));
    const char *e = "HTTP/2 200";
    check("http/2 is not http/1.x", -1, svc_status((const uint8_t *)e, strlen(e), &st));
    const char *f = "HTTP/1.1 2x0 OK\r\n";
    check("non-digit status", -1, svc_status((const uint8_t *)f, strlen(f), &st));
    const char *g = "HTTP/1.1 200";
    check("status without a terminator needs more", 0, svc_status((const uint8_t *)g, strlen(g), &st));
    check("empty needs more", 0, svc_status((const uint8_t *)"", 0, &st));
    const char *h = "HTTP/1.1 2";
    check("one digit needs more", 0, svc_status((const uint8_t *)h, strlen(h), &st));
    st = -1;
    const char *i = "HTTP/1.1 000\r\n";
    check("000 parsed", 1, svc_status((const uint8_t *)i, strlen(i), &st));
    check("000 value", 0, st);
    check("000 does not pass", 0, svc_pass(st));
    const char *j = "HTTP/1.1 1000";
    check("four digits is not http", -1, svc_status((const uint8_t *)j, strlen(j), &st));
    const char *k = " HTTP/1.1 200\r\n";
    check("leading space is not http", -1, svc_status((const uint8_t *)k, strlen(k), &st));
    st = -1;
    const char *l = "HTTP/1.1 200\r";
    check("bare CR terminator parsed", 1, svc_status((const uint8_t *)l, strlen(l), &st));
    check("bare CR value", 200, st);
}

static void pass_edges(void) {
    check("399 passes", 1, svc_pass(399));
    check("400 fails", 0, svc_pass(400));
    check("301 passes", 1, svc_pass(301));
    check("99 fails", 0, svc_pass(99));
    check("100 passes", 1, svc_pass(100));
}

static void set_refuses_17(void) {
    char why[128] = "";
    const char *urls[17];
    char buf[17][40];
    for (int i = 0; i < 17; i++) {
        snprintf(buf[i], sizeof buf[i], "https://h%d.example/", i);
        urls[i] = buf[i];
    }
    check("16 accepted", 0, svc_set(urls, 16, why, sizeof why));
    struct svc_url snap[SVC_MAX];
    check("16 held", 16, (long)svc_snapshot(snap, SVC_MAX));
    check("17 refused", -1, svc_set(urls, 17, why, sizeof why));
    check("17 refusal has a reason", 1, why[0] != 0);
    check("refused set leaves the old one", 16, (long)svc_snapshot(snap, SVC_MAX));
    check("empty set clears", 0, svc_set(NULL, 0, why, sizeof why));
    check("cleared", 0, (long)svc_snapshot(snap, SVC_MAX));
}

static void set_refuses_bad_url(void) {
    char why[128], what[96];
    for (size_t i = 0; i < sizeof CHECK_URL_VECTORS / sizeof CHECK_URL_VECTORS[0]; i++) {
        const char *u = CHECK_URL_VECTORS[i].url;
        why[0] = 0;
        int rc = svc_set(&u, 1, why, sizeof why);
        snprintf(what, sizeof what, "vector %zu: %.40s", i, u);
        check(what, CHECK_URL_VECTORS[i].ok, rc == 0);
        if (!CHECK_URL_VECTORS[i].ok) check("  refused with a reason", 1, why[0] != 0);
    }
}

static void bad_url_keeps_the_set(void) {
    char why[128];
    const char *good[] = { "https://a.example/", "http://b.example:81/x" };
    check("good set", 0, svc_set(good, 2, why, sizeof why));
    const char *mixed[] = { "https://c.example/", "ftp://d" };
    check("mixed refused", -1, svc_set(mixed, 2, why, sizeof why));
    struct svc_url snap[SVC_MAX];
    check("old set kept", 2, (long)svc_snapshot(snap, SVC_MAX));
    check_str("first kept", "https://a.example/", snap[0].url);
    check("index of second", 1, svc_index("http://b.example:81/x"));
    check("index of absent", -1, svc_index("https://c.example/"));
    check("index of NULL", -1, svc_index(NULL));
}

static void snapshot_is_a_copy(void) {
    char why[128];
    const char *u[] = { "http://h.example:8080/p?q=1#f", "https://1.2.3.4/" };
    check("set", 0, svc_set(u, 2, why, sizeof why));
    struct svc_url snap[SVC_MAX];
    check("cap 1 truncates", 1, (long)svc_snapshot(snap, 1));
    check("two", 2, (long)svc_snapshot(snap, SVC_MAX));
    check_str("url as given", "http://h.example:8080/p?q=1#f", snap[0].url);
    check_str("host", "h.example", snap[0].host);
    check_str("path", "/p?q=1", snap[0].path);
    check("port", 8080, snap[0].t.port);
    check("not tls", 0, snap[0].t.tls);
    check("host pointer is the copy's", 1, snap[0].t.host == snap[0].host);
    check("path pointer is the copy's", 1, snap[0].t.path == snap[0].path);
    check("tls", 1, snap[1].t.tls);
    check("literal v4", 4, (long)snap[1].t.ip_len);
    check("port 443", 443, snap[1].t.port);
    const char *dup[] = { "https://a.example/", "https://a.example/" };
    check("duplicates set", 0, svc_set(dup, 2, why, sizeof why));
    check("duplicates are not collapsed here", 2, (long)svc_snapshot(snap, SVC_MAX));
}

static void request_shape(void) {
    char why[128];
    uint8_t out[512];
    const char *u[] = { "https://chatgpt.com/", "http://example.com:8080/x?y" };
    check("set", 0, svc_set(u, 2, why, sizeof why));
    struct svc_url snap[SVC_MAX];
    svc_snapshot(snap, SVC_MAX);
    const char *w1 = "GET / HTTP/1.1\r\nHost: chatgpt.com\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n";
    size_t n = svc_request(&snap[0].t, out, sizeof out);
    check("https length", (long)strlen(w1), (long)n);
    check_mem("https bytes", w1, out, strlen(w1));
    const char *w2 = "GET /x?y HTTP/1.1\r\nHost: example.com:8080\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n";
    n = svc_request(&snap[1].t, out, sizeof out);
    check("http port length", (long)strlen(w2), (long)n);
    check_mem("http port bytes", w2, out, strlen(w2));
    const char *u2[] = { "http://h.example:80/", "https://h.example:8443/" };
    check("set again", 0, svc_set(u2, 2, why, sizeof why));
    svc_snapshot(snap, SVC_MAX);
    const char *w3 = "GET / HTTP/1.1\r\nHost: h.example\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n";
    n = svc_request(&snap[0].t, out, sizeof out);
    check("http port 80 length", (long)strlen(w3), (long)n);
    check_mem("http port 80 omitted", w3, out, strlen(w3));
    const char *w4 = "GET / HTTP/1.1\r\nHost: h.example:8443\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n";
    n = svc_request(&snap[1].t, out, sizeof out);
    check("https 8443 length", (long)strlen(w4), (long)n);
    check_mem("https 8443 kept", w4, out, strlen(w4));
    svc_set(u, 2, why, sizeof why);
    svc_snapshot(snap, SVC_MAX);
    check("too small a buffer", 0, (long)svc_request(&snap[0].t, out, 20));
}

int main(void) {
    status_parses();
    pass_edges();
    set_refuses_17();
    set_refuses_bad_url();
    bad_url_keeps_the_set();
    snapshot_is_a_copy();
    request_shape();
    return unit_done("svcurlmatch");
}
