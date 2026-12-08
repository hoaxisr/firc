#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "client.h"
#include "dsyhello.h"
#include "unit.h"
#include "../../backend-c/tests/unit/checkurl_vectors.h"

int run_quiet(const char *const argv[]) { (void)argv; return 0; }

static const struct probe_target *only(void) {
    size_t n = 0;
    const struct probe_target *t = probe_v4_targets(&n);
    return n == 1 ? t : NULL;
}

static void vectors(void) {
    char why[128], what[96];
    for (size_t i = 0; i < sizeof CHECK_URL_VECTORS / sizeof CHECK_URL_VECTORS[0]; i++) {
        probe_url_reset();
        why[0] = 0;
        int rc = probe_url_set(CHECK_URL_VECTORS[i].url, why, sizeof why);
        snprintf(what, sizeof what, "vector %zu: %.40s", i, CHECK_URL_VECTORS[i].url);
        check(what, CHECK_URL_VECTORS[i].ok, rc == 0);
        if (!CHECK_URL_VECTORS[i].ok) check("  refused with a reason", 1, why[0] != 0);
    }
    probe_url_reset();
}

static void parse(void) {
    char why[128];
    const struct probe_target *t;

    probe_url_reset();
    size_t n = 0;
    t = probe_v4_targets(&n);
    check("no URL: two built-in targets", 2, (long)n);
    check_str("no URL: first is 1.1.1.1", "1.1.1.1", t[0].host);
    check_str("no URL: second is 8.8.8.8", "8.8.8.8", t[1].host);
    check("no URL: built-in port 80", 80, t[0].port);
    check("no URL: built-in is not the URL", 0, t[0].url);
    check("no URL: probe_url is NULL", 1, probe_url() == NULL);

    check("http with port, query, fragment: set", 0, probe_url_set("http://a:8080/x?y=1#f", why, sizeof why));
    t = only();
    check("http with port: one target", 1, t != NULL);
    check_str("http with port: host", "a", t->host);
    check("http with port: port", 8080, t->port);
    check_str("http with port: path keeps the query, drops the fragment", "/x?y=1", t->path);
    check("http with port: not tls", 0, t->tls);
    check("http with port: a name has no literal", 0, (long)t->ip_len);
    check("http with port: marked as the URL", 1, t->url);
    check_str("http with port: probe_url is the URL as given", "http://a:8080/x?y=1#f", probe_url());

    check("https default port: set", 0, probe_url_set("HTTPS://A.b", why, sizeof why));
    t = only();
    check("https default port: 443", 443, t->port);
    check_str("https default port: path /", "/", t->path);
    check("https default port: tls", 1, t->tls);
    check_str("https default port: host as written", "A.b", t->host);

    check("query without a path: set", 0, probe_url_set("http://a?q=1", why, sizeof why));
    check_str("query without a path: path /?q=1", "/?q=1", only()->path);
    check("http default port: 80", 80, only()->port);

    check("IPv4 literal: set", 0, probe_url_set("http://192.0.2.7/204", why, sizeof why));
    t = only();
    static const unsigned char lit[4] = { 192, 0, 2, 7 };
    check("IPv4 literal: four bytes", 4, (long)t->ip_len);
    check_mem("IPv4 literal: the address", lit, t->ip, 4);

    check("dotted non-address: set", 0, probe_url_set("http://1.2.3/", why, sizeof why));
    check("dotted non-address: a name", 0, (long)only()->ip_len);

    check("a refused URL: refused", -1, probe_url_set("ftp://b/", why, sizeof why) == 0 ? 0 : -1);
    check_str("a refused URL: the earlier target stays", "http://1.2.3/", probe_url());
    check("NULL URL: refused", 1, probe_url_set(NULL, why, sizeof why) != 0);

    probe_url_reset();
    check("reset: back to two targets", 1, only() == NULL);
}

static void request_http(void) {
    char why[128];
    uint8_t out[PROBE_REQ_CAP];
    static const char builtin[] = "GET / HTTP/1.1\r\nHost: 1.1.1.1\r\nConnection: close\r\n\r\n";
    probe_url_reset();
    size_t n = probe_request(&PROBE_TARGETS[0], NULL, out, sizeof out);
    check("built-in request: length", (long)strlen(builtin), (long)n);
    check_mem("built-in request: bytes", builtin, out, strlen(builtin));

    probe_url_set("http://cp.cloudflare.com/generate_204", why, sizeof why);
    static const char cf[] = "GET /generate_204 HTTP/1.1\r\nHost: cp.cloudflare.com\r\nConnection: close\r\n\r\n";
    n = probe_request(only(), NULL, out, sizeof out);
    check("URL request: length", (long)strlen(cf), (long)n);
    check_mem("URL request: bytes", cf, out, strlen(cf));

    probe_url_set("http://a:8080/x?y=1#f", why, sizeof why);
    static const char port[] = "GET /x?y=1 HTTP/1.1\r\nHost: a:8080\r\nConnection: close\r\n\r\n";
    n = probe_request(only(), NULL, out, sizeof out);
    check("URL request with a port: length", (long)strlen(port), (long)n);
    check_mem("URL request with a port: bytes", port, out, strlen(port));

    probe_url_set("http://a:80/", why, sizeof why);
    static const char p80[] = "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
    n = probe_request(only(), NULL, out, sizeof out);
    check("URL request on port 80: length", (long)strlen(p80), (long)n);
    check_mem("URL request on port 80: no port in Host", p80, out, strlen(p80));

    check("URL request: a cap one short fails", 0, (long)probe_request(only(), NULL, out, strlen(p80) - 1));
    check("URL request: an exact cap fits", (long)strlen(p80), (long)probe_request(only(), NULL, out, strlen(p80)));

    probe_url_set("http://a/" CUV_X247, why, sizeof why);
    n = probe_request(only(), NULL, out, sizeof out);
    check("longest URL: the request fits PROBE_REQ_CAP", 1, n > 247);
    probe_url_reset();
}

static void request_tls(void) {
    char why[128];
    uint8_t out[PROBE_REQ_CAP];
    struct dsy_hello h;

    probe_url_set("https://check.example:8443/x", why, sizeof why);
    size_t n = probe_request(only(), NULL, out, sizeof out);
    check("tls request: built", 1, n > 0);
    check("tls request: a ClientHello record", 1, dsy_hello_parse(out, n, &h));
    check("tls request: one record, nothing after it", (long)n, (long)h.end);
    check("tls request: SNI present", 1, h.has_host);
    check("tls request: SNI length", 13, (long)(h.host_end - h.host));
    check_mem("tls request: SNI is the URL host", "check.example", out + h.host, 13);
    check("tls request: no HTTP inside", 0, memmem(out, n, "GET ", 4) != NULL);

    n = probe_request(only(), "firefox", out, sizeof out);
    check("tls request firefox: a ClientHello record", 1, dsy_hello_parse(out, n, &h));
    check_mem("tls request firefox: SNI", "check.example", out + h.host, 13);

    probe_url_set("https://192.0.2.7/", why, sizeof why);
    n = probe_request(only(), NULL, out, sizeof out);
    check("tls request to a literal: a ClientHello record", 1, dsy_hello_parse(out, n, &h));
    check("tls request to a literal: no SNI", 0, h.has_host);

    check("tls request: a small cap fails", 0, (long)probe_request(only(), NULL, out, 100));
    probe_url_reset();
}

static int verdict(const char *what, const struct probe_target *t, const char *b, size_t n, int want,
                   const char *why_has) {
    char why[160] = "";
    int rc = probe_verdict(t, (const uint8_t *)b, n, why, sizeof why);
    check(what, want, rc == 0);
    if (why_has) {
        int ok = strstr(why, why_has) != NULL;
        printf("%-62s %s\n", "  reason", ok ? "ok" : "FAIL");
        if (ok) unit_pass++;
        else {
            unit_fail++;
            printf("     want substring: %s\n     got:            %s\n", why_has, why);
        }
    }
    return rc;
}

static void verdicts(void) {
    char why[128];
    probe_url_set("http://cp.cloudflare.com/generate_204", why, sizeof why);
    const struct probe_target *h = only();
#define V(what, s, want, has) verdict(what, h, s, sizeof s - 1, want, has)
    V("http 204: passes", "HTTP/1.1 204 No Content\r\n\r\n", 1, NULL);
    V("http/1.0 204: passes", "HTTP/1.0 204 No Content\r\n", 1, NULL);
    V("http 204 without a reason phrase: passes", "HTTP/1.1 204\r\n", 1, NULL);
    V("http 200: fails", "HTTP/1.1 200 OK\r\n\r\n", 0, "the check URL answered 200, not 204");
    V("http 301: fails", "HTTP/1.1 301 Moved\r\n\r\n", 0, "answered 301, not 204");
    V("http 2040: fails", "HTTP/1.1 2040 X\r\n", 0, NULL);
    V("http/2 204: fails", "HTTP/2 204 \r\n\r\n", 0, "not an HTTP answer");
    V("http/1.1 without a space: fails", "HTTP/1.1204 x\r\n", 0, "not an HTTP answer");
    V("letters for a status: fails", "HTTP/1.1 abc x\r\n", 0, "not an HTTP answer");
    V("garbage: fails", "garbage garbage\r\n", 0, "not an HTTP answer");
    V("a TLS record to an http URL: fails", "\x16\x03\x03\x00\x10xxxxxxxxxxxxxxxx", 0, "not an HTTP answer");
    V("short status line: fails", "HTTP/1.1 204", 0, NULL);
    V("cut status: fails", "HTTP/1.1 20", 0, NULL);
    verdict("no data: fails", h, "", 0, 0, NULL);
#undef V

    probe_url_set("https://a.example/", why, sizeof why);
    const struct probe_target *t = only();
#define V(what, s, want, has) verdict(what, t, s, sizeof s - 1, want, has)
    V("tls: a handshake record passes", "\x16\x03\x03\x00\x7a\x02", 1, NULL);
    V("tls: two bytes are enough", "\x16\x03", 1, NULL);
    V("tls: an alert fails", "\x15\x03\x03\x00\x02\x02\x28", 0, "a.example did not answer TLS");
    V("tls: plain HTTP fails", "HTTP/1.1 400 Bad\r\n", 0, "did not answer TLS");
    V("tls: one byte fails", "\x16", 0, NULL);
    V("tls: 0x16 0x02 fails", "\x16\x02\x00", 0, NULL);
    verdict("tls: no data fails", t, "", 0, 0, NULL);
#undef V

    probe_url_reset();
    verdict("built-in: any data passes", &PROBE_TARGETS[0], "x", 1, 1, NULL);
    verdict("built-in: a 404 passes", &PROBE_TARGETS[0], "HTTP/1.1 404 x\r\n", 16, 1, NULL);
    verdict("built-in: no data fails", &PROBE_TARGETS[0], "", 0, 0, NULL);
}

static void need(void) {
    char why[128];
    probe_url_set("http://a/", why, sizeof why);
    check("http needs 13 bytes for a verdict", 13, (long)probe_verdict_min(only()));
    probe_url_set("https://a/", why, sizeof why);
    check("tls needs 2 bytes for a verdict", 2, (long)probe_verdict_min(only()));
    probe_url_reset();
    check("built-in needs 1 byte", 1, (long)probe_verdict_min(&PROBE_TARGETS[0]));
}

static void warn_once(void) {
    char why[128];
    probe_url_reset();
    probe_url_set("http://a/", why, sizeof why);
    check("warn: first fallback of a node is due", 1, probe_warn_due("n1", 1));
    check("warn: its second is not", 0, probe_warn_due("n1", 1));
    check("warn: another node is due on its own", 1, probe_warn_due("n2", 1));
    check("warn: a clean pass is never due", 0, probe_warn_due("n1", 0));
    check("warn: after a clean pass the next fallback is due again", 1, probe_warn_due("n1", 1));
    check("warn: n2 is still in its streak", 0, probe_warn_due("n2", 1));
    probe_url_reset();
    probe_url_set("http://a/", why, sizeof why);
    check("warn: a reset forgets the streaks", 1, probe_warn_due("n2", 1));
    probe_url_reset();
}

int main(void) {
    vectors();
    parse();
    request_http();
    request_tls();
    verdicts();
    need();
    warn_once();
    return unit_done("probetgtmatch");
}
