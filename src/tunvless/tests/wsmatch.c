#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <pthread.h>
#include <dirent.h>
#include <fcntl.h>
#include <malloc.h>
#include <poll.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "transport.h"
#include "trpath.h"
#include "reality.h"
#include "vless.h"
#include "wrapday.h"
#include "ws-vectors.h"

static long g_live;

void *__real_malloc(size_t n);
void *__real_calloc(size_t k, size_t n);
void *__real_realloc(void *p, size_t n);
void __real_free(void *p);
void *__wrap_malloc(size_t n);
void *__wrap_calloc(size_t k, size_t n);
void *__wrap_realloc(void *p, size_t n);
void __wrap_free(void *p);
static void *live(void *p) { __atomic_add_fetch(&g_live, (long)malloc_usable_size(p), __ATOMIC_RELAXED); return p; }
void *__wrap_malloc(size_t n) { return live(__real_malloc(n)); }
void *__wrap_calloc(size_t k, size_t n) { return live(__real_calloc(k, n)); }
void *__wrap_realloc(void *p, size_t n) {
    __atomic_sub_fetch(&g_live, (long)malloc_usable_size(p), __ATOMIC_RELAXED);
    return live(__real_realloc(p, n));
}
void __wrap_free(void *p) {
    __atomic_sub_fetch(&g_live, (long)malloc_usable_size(p), __ATOMIC_RELAXED);
    __real_free(p);
}

static struct {
    const unsigned char *in;
    size_t in_n, at, chunk;
    int starved;
    unsigned char out[200000];
    size_t out_n, rec[64];
    int recs, fail_at;
} g_tls;

void __wrap_sc_wipe(void *p, size_t n) { memset(p, 0, n); }
int reality_build_hello(const struct reality_cfg *cfg, struct reality_state *st,
                        unsigned char *out, size_t out_n, size_t *out_len)
    { (void)cfg; (void)st; (void)out; (void)out_n; *out_len = 0; return -1; }
int reality_build_hello_carry(const struct reality_cfg *cfg, struct reality_state *st,
                              const struct reality_carrier *car,
                              unsigned char *out, size_t out_n, size_t *out_len)
    { (void)cfg; (void)st; (void)car; (void)out; (void)out_n; *out_len = 0; return -1; }
int tls13_handshake_auth(struct tls13 *t, int fd, const unsigned char *ch, size_t n,
                         const unsigned char *ss, const struct tls13_auth *auth)
    { (void)t; (void)fd; (void)ch; (void)n; (void)ss; (void)auth; return -1; }
const char *tls13_verify_reason(void) { return ""; }
int tls13_verify_code(void) { return 0; }
unsigned tls13_server_group(void) { return 0; }
unsigned tls13_alert(void) { return 0; }
int xc_b64url_decode(const char *in, unsigned char *out, size_t out_n)
    { (void)in; (void)out; (void)out_n; return -1; }
int tls13_has_record(const struct tls13 *t) { (void)t; return g_tls.at < g_tls.in_n; }
size_t tls13_buffered(const struct tls13 *t) { (void)t; return 0; }
size_t tls13_take_pending(struct tls13 *t, unsigned char *out, size_t cap)
    { (void)t; (void)out; (void)cap; return 0; }
int tls13_write(struct tls13 *t, const unsigned char *d, size_t n) {
    (void)t;
    if (g_tls.recs == g_tls.fail_at || g_tls.recs == 64 || g_tls.out_n + n > sizeof(g_tls.out)) return -1;
    memcpy(g_tls.out + g_tls.out_n, d, n);
    g_tls.out_n += n;
    g_tls.rec[g_tls.recs++] = n;
    return 0;
}
int tls13_seal(struct tls13 *t, const unsigned char *d, size_t n, unsigned char *out, size_t cap,
               size_t *out_n)
    { (void)t; (void)d; (void)n; (void)out; (void)cap; *out_n = 0; return -1; }
int tls13_read(struct tls13 *t, unsigned char *o, size_t cap, size_t *got)
    { (void)t; (void)o; (void)cap; *got = 0; return -1; }
int tls13_read_ref(struct tls13 *t, const unsigned char **b, size_t *bn) {
    static unsigned char rec[16384];
    (void)t;
    size_t n = g_tls.in_n - g_tls.at < g_tls.chunk ? g_tls.in_n - g_tls.at : g_tls.chunk;
    if (!n) g_tls.starved++;
    memset(rec, 0xEE, sizeof(rec));
    if (n) memcpy(rec, g_tls.in + g_tls.at, n);
    g_tls.at += n;
    *b = rec;
    *bn = n;
    return 0;
}
void tls13_free(struct tls13 *t) { (void)t; }

/* ---- test -------------------------------------------------------------------------- */

static int g_fail, g_pass;
static void check(int ok, const char *what) {
    if (ok) { g_pass++; return; }
    printf("%-74s FAIL\n", what);
    g_fail = 1;
}
static void check_str(const char *what, const char *want, const char *got) {
    int ok = got && !strcmp(want, got);
    if (!ok) printf("  expected \"%s\"\n  got      \"%s\"\n", want, got ? got : "(NULL)");
    check(ok, what);
}

static int fd_count(void) {
    DIR *d = opendir("/proc/self/fd");
    int n = 0;
    if (!d) return -1;
    while (readdir(d)) n++;
    closedir(d);
    return n;
}

/* ---- 1. path ----------------------------------------------------------------------- */

/* Ed is Xray's uint32(strconv.Atoi(ed)): out of int64 range it is 0, never a wrapped value. */
static void test_ed(void) {
    static const struct { const char *path; uint32_t ed; } V[] = {
        { "/p?ed=2048", 2048 },
        { "/p?ed=9223372036854775807", 0xFFFFFFFFu },
        { "/p?ed=9223372036854775808", 0 },
        { "/p?ed=18446744073709551617", 0 },   /* 2^64 + 1: a wrapping parser gives 1 */
        { "/p?ed=184467440737095516160", 0 },
    };
    for (size_t i = 0; i < sizeof(V) / sizeof(*V); i++) {
        char out[256], what[128];
        uint32_t ed = 12345;
        int rc = tr_upgrade_target_ed(V[i].path, 1, out, sizeof(out), NULL, &ed);
        snprintf(what, sizeof(what), "Ed of '%s' is %u", V[i].path, V[i].ed);
        check(rc == 0 && ed == V[i].ed, what);
    }
}

static void test_path(void) {
    /* Node path, request target for ws, for httpupgrade. NULL: refused (url.Parse fails in Go). */
    static const struct { const char *path, *ws, *hu; } V[] = {
        { "", "/", "/" },
        { "/", "/", "/" },
        { "ws", "/ws", "/ws" },
        { "/p/q?x=1&ed=2048", "/p/q?x=1", "/p/q%3Fx=1" },
        { "/p?ed=2048", "/p", "/p" },
        { "/p?ed=", "/p?ed=", "/p%3Fed=" },
        { "/p?ed=abc&b=2&a=1&a=0", "/p?a=1&a=0&b=2", "/p%3Fa=1&a=0&b=2" },
        { "/a b?ed=1", "/a%20b", "/a%2520b" },
        { "/a%41?ed=1", "/a%41", "/a%2541" },
        { "/a%41", "/a%41", "/a%2541" },
        { "/a b", "/a%20b", "/a%20b" },
        { "/p?", "/p?", "/p%3F" },
        { "/p?x=a+b&ed=1", "/p?x=a+b", "/p%3Fx=a+b" },
        { "/p?x=%zz&ed=1&y=/", "/p?y=%2F", "/p%3Fy=%252F" },
        { "/\xd0\xb6?ed=9", "/%D0%B6", "/%25D0%25B6" },
        { "/a%zz", NULL, "/a%25zz" },
        { "/a%zz?ed=1", NULL, "/a%25zz%3Fed=1" },
        { "/p?q=1;2&ed=1&r", "/p?r=", "/p%3Fr=" },
        { "/(x)*!", "/(x)*!", "/%28x%29%2A%21" },
        { "/p?ed=1&ed=2&e=3", "/p?e=3", "/p%3Fe=3" },
        { "/a%4a?ed=1", "/a%4a", "/a%254a" },
        { "/p?x=a~b&ed=1", "/p?x=a~b", "/p%3Fx=a~b" },
    };
    for (size_t i = 0; i < sizeof(V) / sizeof(*V); i++) {
        char out[1024], what[160];
        for (int ws = 1; ws >= 0; ws--) {
            const char *want = ws ? V[i].ws : V[i].hu;
            int rc = tr_upgrade_target(V[i].path, ws, out, sizeof(out), NULL);
            snprintf(what, sizeof(what), "path '%s' for %s as Xray", V[i].path, ws ? "ws" : "httpupgrade");
            if (!want) check(rc != 0, what);
            else if (rc != 0) check(0, what);
            else check_str(what, want, out);
        }
    }
    /* Every refusal with its reason. The reason becomes the node's skip_reason (upg_node_bad in
     * sublink.c), so it must name what is wrong and fit there whole. The first four are paths
     * Xray would parse ambiguously; they are not in the Go table. "path too long" has three
     * causes: the path over the 1 KB buffers, a query of more pairs than strip_ed holds, and an
     * out buffer too small for the result. */
    static char huge[1100], pairs[160];
    memset(huge, 'a', sizeof(huge) - 1);
    huge[0] = '/';
    strcpy(pairs, "/p?");
    for (int i = 0; i < 65; i++) strcat(pairs, "a&");
    strcat(pairs, "ed=1");
    const struct { const char *path; int ws; size_t cap; const char *why, *note; } bad[] = {
        { "/a\nb", 1, 64, "control character in path", "" },
        { "/a#b", 1, 64, "# in path", "" },
        { "//h/p", 1, 64, "path starts with //", "" },
        { "a:b/c", 1, 64, "path has : before its first /", "" },
        { "/a%zz", 1, 64, "bad %XX in path", "" },
        { huge, 0, 2048, "path too long", " (over 1 KB)" },
        { pairs, 1, 2048, "path too long", " (65 query pairs)" },
        { "/long/path", 1, 4, "path too long", " (out too small)" },
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); i++) {
        char out[2048], what[96];
        const char *why = NULL;
        int rc = tr_upgrade_target(bad[i].path, bad[i].ws, out, bad[i].cap, &why);
        snprintf(what, sizeof(what), "refused, reason \"%s\"%s", bad[i].why, bad[i].note);
        check_str(what, bad[i].why, rc != 0 && why ? why : "(not refused)");
        snprintf(what, sizeof(what), "the reason \"%s\"%s fits skip_reason whole", bad[i].why,
                 bad[i].note);
        check(why && strlen(why) < sizeof(((struct vless_node *)0)->skip_reason), what);
    }

    /* Ed as Xray's Build computes it: uint32(strconv.Atoi(the first ed value)) when ed is
     * stripped. */
    static const struct { const char *path; uint32_t ed; } E[] = {
        { "/w?ed=2048", 2048 }, { "/w?x=1&ed=16", 16 }, { "/w?ed=", 0 }, { "/w?ed=abc", 0 },
        { "/w?ed=+5", 0 } /* query '+' is a space */, { "/w?ed=%2B5", 5 }, { "/w?ed=-1", 4294967295u }, { "/w?ed=4294967296", 0 }, { "/w", 0 },
        { "/a%zz?ed=9", 0 }, { "/w?ed=7&ed=9", 7 }, { "/w?ed=12x", 0 },
        { "/w?ed=-9223372036854775809", 0 },
    };
    for (size_t i = 0; i < sizeof(E) / sizeof(*E); i++) {
        char out[256], what[96];
        uint32_t ed = 7;
        tr_upgrade_target_ed(E[i].path, 0, out, sizeof(out), NULL, &ed);
        snprintf(what, sizeof(what), "Ed of path '%s' is %u, as in Xray", E[i].path, E[i].ed);
        check(ed == E[i].ed, what);
    }
}

/* ---- 2. Upgrade request ------------------------------------------------------------ */

static void node0(struct tr_node *n, const char *type) {
    memset(n, 0, sizeof(*n));
    n->host = "127.0.0.1"; n->port = 1; n->type = type; n->security = "none";
    n->sni = ""; n->fp = ""; n->pbk = ""; n->sid = ""; n->path = "/w"; n->service = ""; n->mode = "";
}

#define FF "User-Agent: firefox\n"

static void test_request(void) {
    static const char *key = "AAAAAAAAAAAAAAAAAAAAAA==";
    static const char *proto = "aGVsbG8sIGVhcmx5IGRhdGGA_w";
    static const struct { const char *name; int ws; const char *sec, *fp, *hdr; int ed; const char *want; int ff; } V[] = {
        { "ws, no TLS", 1, "none", "chrome", "", 0, V_WS_CHROME, 0 },
        { "ws, no TLS, fp firefox", 1, "none", "firefox", "", 0, V_WS_CHROME, 0 },
        { "wss, Chrome", 1, "tls", "chrome", "", 0, V_WSS_CHROME, 0 },
        { "wss, Firefox", 1, "tls", "firefox", "", 0, V_WSS_FIREFOX, 1 },
        { "wss, Firefox, early data", 1, "tls", "firefox", "", 1, V_WSS_FIREFOX_ED, 1 },
        { "wss, Chrome, early data", 1, "tls", "chrome", "", 1, V_WSS_CHROME_ED, 0 },
        { "wss, Chrome, own headers", 1, "tls", "chrome",
          "x-custom: v1\naccept: text/x\norigin: https://o.example\ndnt: 0\nsec-ch-ua: q\ncache-control: max-age=1\n"
          "accept-encoding: br\nx-a: 2\ncookie: a=b\nx-empty:\nsec-websocket-protocol: p1\n",
          0, V_WSS_CHROME_OWN, 0 },
        { "wss, Firefox, own headers", 1, "tls", "firefox",
          "x-custom: v1\naccept: text/x\norigin: https://o.example\ndnt: 0\nsec-fetch-mode: cors\n"
          "accept-language: ru\npragma: p\nx-a: 2\ncookie: a=b\nsec-websocket-protocol: p1\n",
          0, V_WSS_FIREFOX_OWN, 1 },
        { "ws, word firefox", 1, "none", "", FF, 0, V_WS_WORD_FIREFOX, 1 },
        { "wss, word chrome over fp firefox", 1, "tls", "firefox", "User-Agent: chrome\n", 0, V_WSS_WORD_CHROME, 0 },
        { "ws, word safari", 1, "none", "", "User-Agent: safari\n", 0, V_WS_WORD_SAFARI, 0 },
        { "wss, word safari", 1, "tls", "", "User-Agent: safari\n", 0, V_WSS_WORD_SAFARI, 0 },
        { "wss, word edge", 1, "tls", "", "User-Agent: edge\n", 0, V_WSS_WORD_EDGE, 0 },
        { "ws, word curl", 1, "none", "", "User-Agent: curl\n", 0, V_WS_WORD_CURL, 0 },
        { "ws, word golang", 1, "none", "", "User-Agent: golang\n", 0, V_WS_WORD_GOLANG, 0 },
        { "ws, empty User-Agent", 1, "none", "", "User-Agent:\n", 0, V_WS_UA_EMPTY, 0 },
        { "ws, own User-Agent", 1, "none", "", "User-Agent: MyUA/1\n", 0, V_WS_UA_OWN, 0 },
        { "ws, own Firefox User-Agent", 1, "none", "", "User-Agent: X Firefox/1.0\nAccept: a\n", 0, V_WS_UA_OWN_FIREFOX, 1 },
        { "ws, own Safari User-Agent", 1, "none", "", "User-Agent: X Safari/1.0\nAccept: a\n", 0, V_WS_UA_OWN_SAFARI, 0 },
        { "ws, empty Origin", 1, "none", "", "Origin:\n", 0, V_WS_ORIGIN_EMPTY, 0 },
        { "httpupgrade, no TLS", 0, "none", "", "", 0, V_HU_CHROME, 0 },
        { "httpupgrade, TLS", 0, "tls", "chrome", "", 0, V_HUS_CHROME, 0 },
        { "httpupgrade, TLS, fp firefox", 0, "tls", "firefox", "", 0, V_HUS_FIREFOX_FP, 0 },
        { "httpupgrade, own headers as written", 0, "tls", "chrome",
          "x-custom: v1\nPragma: p\nAccept-Encoding: br\nuser-agent: MyUA/1\n", 0, V_HUS_OWN, 0 },
        { "httpupgrade, word firefox", 0, "none", "", FF, 0, V_HU_WORD_FIREFOX, 0 },
        { "httpupgrade, TLS, word firefox", 0, "tls", "", FF, 0, V_HUS_WORD_FIREFOX, 0 },
        { "httpupgrade, TLS, word safari", 0, "tls", "", "User-Agent: safari\n", 0, V_HUS_WORD_SAFARI, 0 },
        { "httpupgrade, word edge", 0, "none", "", "User-Agent: edge\n", 0, V_HU_WORD_EDGE, 0 },
        { "httpupgrade, word curl", 0, "none", "", "User-Agent: curl\n", 0, V_HU_WORD_CURL, 0 },
        { "httpupgrade, own Connection and Upgrade", 0, "none", "", "connection: keep-alive\nUpgrade: h2c\n", 0,
          V_HU_OWN_UPGRADE, 0 },
    };
    struct tr_node n;
    char out[4096];
    int ff = 0;
    for (size_t i = 0; i < sizeof(V) / sizeof(*V); i++) {
        node0(&n, V[i].ws ? "ws" : "httpupgrade");
        n.path = "/w?ed=2048";
        n.http_host = "cdn.example.com";
        n.security = V[i].sec;
        n.fp = V[i].fp;
        n.headers = V[i].hdr;
        size_t k = tr_h1_request(&n, V[i].ws, key, V[i].ed ? proto : NULL, out, sizeof(out), &ff);
        check_str(V[i].name, V[i].want, out);
        check(k == strlen(V[i].want) && ff == V[i].ff, V[i].name);
    }

    node0(&n, "httpupgrade");
    n.headers = "Sec-Websocket-Key: mine\nSec-Websocket-Version: 8\n";
    tr_h1_request(&n, 0, key, NULL, out, sizeof(out), &ff);
    check(strstr(out, "\r\nSec-Websocket-Key: mine\r\nSec-Websocket-Version: 8\r\n") && !strstr(out, key),
          "httpupgrade: the node's own key and version win");
    node0(&n, "ws");
    n.headers = "X-A: a\rb\n";
    tr_h1_request(&n, 1, key, NULL, out, sizeof(out), &ff);
    check(strstr(out, "\r\nX-A: a b\r\n") != NULL, "a bare CR in a value goes as a space");

    static const struct { const char *host, *sni, *want, *what; } H[] = {
        { "127.0.0.1", "mask.example", "\r\nHost: mask.example\r\n", "Host without host: sni" },
        { "127.0.0.1", "", "\r\nHost: 127.0.0.1\r\n", "Host without host or sni: node address" },
        { "2001:db8::1", "", "\r\nHost: [2001:db8::1]\r\n", "Host of an IPv6 node in brackets" },
    };
    for (size_t i = 0; i < sizeof(H) / sizeof(*H); i++) {
        node0(&n, "ws");
        n.host = H[i].host;
        n.sni = H[i].sni;
        tr_h1_request(&n, 1, key, NULL, out, sizeof(out), &ff);
        check(strstr(out, H[i].want) != NULL, H[i].what);
    }

    char small[64];
    node0(&n, "ws");
    check(tr_h1_request(&n, 1, key, NULL, small, sizeof(small), &ff) == 0, "request too long: 0, not cut");
}

static struct transport g_t;

static void mem_open(int firefox, const unsigned char *in, size_t n, size_t chunk) {
    memset(&g_t, 0, sizeof(g_t));
    g_t.fr = &tr_ws;
    g_t.link.fd = open("/dev/null", O_RDWR);
    g_t.h1.upgraded = 1;
    g_t.h1.firefox = (uint8_t)firefox;
    memset(&g_tls, 0, sizeof(g_tls));
    g_tls.in = in;
    g_tls.in_n = n;
    g_tls.chunk = chunk;
    g_tls.fail_at = -1;
}

static size_t cframe(const unsigned char *p, size_t n, int *b0, unsigned char *body, size_t cap, size_t *bn) {
    size_t h = 2, len = n >= 2 ? p[1] & 0x7f : 0;
    if (n < 6 || !(p[1] & 0x80)) return 0;
    if (len == 126) { len = ((size_t)p[2] << 8) | p[3]; h = 4; }
    else if (len == 127) { len = ((size_t)p[6] << 24) | ((size_t)p[7] << 16) | ((size_t)p[8] << 8) | p[9]; h = 10; }
    if (h + 4 + len > n || len > cap) return 0;
    for (size_t i = 0; i < len; i++) body[i] = p[h + 4 + i] ^ p[h + (i & 3)];
    *b0 = p[0];
    *bn = len;
    return h + 4 + len;
}

static void test_mask(void) {
    static const unsigned char rfc[4] = { 0x37, 0xfa, 0x21, 0x3d };
    unsigned char o[96], in[96];
    tr_ws_mask(o, (const unsigned char *)"Hello", 5, rfc, 0);
    check(!memcmp(o, "\x7f\x9f\x4d\x51\x58", 5), "masked \"Hello\": RFC 6455 example, 5.7");
    int bad = 0;
    for (size_t a = 0; a < 8; a++)
        for (size_t b = 0; b < 8; b++)
            for (size_t ph = 0; ph < 4; ph++)
                for (size_t n = 0; n < 40; n++) {
                    for (size_t i = 0; i < sizeof(in); i++) { in[i] = (unsigned char)(i * 37 + 5); o[i] = 0xCC; }
                    tr_ws_mask(o + 8 + a, in + b, n, rfc, ph);
                    for (size_t i = 0; i < sizeof(o); i++) {
                        size_t k = i - 8 - a;
                        unsigned char want = i >= 8 + a && k < n ? (unsigned char)(in[b + k] ^ rfc[(ph + k) % 4]) : 0xCC;
                        if (o[i] != want) bad++;
                    }
                    memcpy(o + 8 + a, in, n);
                    tr_ws_mask(o + 8 + a, o + 8 + a, n, rfc, ph);
                    for (size_t k = 0; k < n; k++) if (o[8 + a + k] != (unsigned char)(in[k] ^ rfc[(ph + k) % 4])) bad++;
                }
    check(!bad, "mask: every alignment, phase and length up to 40, nothing written beside");
}

static void test_frames_out(void) {
    char acc[29];
    tr_ws_accept("dGhlIHNhbXBsZSBub25jZQ==", acc);
    check_str("Sec-WebSocket-Accept: RFC 6455 example, 1.3", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", acc);

    static unsigned char d[70000], body[70000];
    for (size_t i = 0; i < sizeof(d); i++) d[i] = (unsigned char)(i * 7 + (i >> 8));
    static const struct { int ff; size_t n; size_t rec[7]; } V[] = {
        { 0, 1, { 7 } },
        { 0, 125, { 131 } },
        { 0, 126, { 134 } },
        { 0, 1001, { 1009 } },
        { 0, 8192, { 8200 } },
        { 0, 16376, { 16384 } },
        { 0, 16377, { 16384, 1 } },
        { 0, 16384, { 16384, 8 } },
        { 0, 40000, { 16384, 16384, 7240 } },
        { 0, 65535, { 16384, 16384, 16384, 16384, 7 } },
        { 0, 65536, { 16384, 16384, 16384, 16384, 14 } },
        { 0, 70000, { 16384, 16384, 16384, 16384, 4478 } },
        { 1, 125, { 131 } },
        { 1, 1000, { 1008 } },
        { 1, 1001, { 8, 1001 } },
        { 1, 16384, { 8, 16384 } },
        { 1, 40000, { 8, 16384, 16384, 7232 } },
        { 1, 70000, { 14, 16384, 16384, 16384, 16384, 4464 } },
    };
    for (size_t i = 0; i < sizeof(V) / sizeof(*V); i++) {
        char what[96];
        int b0 = 0, recs = 0, ok;
        size_t bn = 0;
        while (recs < 7 && V[i].rec[recs]) recs++;
        mem_open(V[i].ff, NULL, 0, 1);
        ok = transport_write(&g_t, d, V[i].n) == 0 && g_tls.recs == recs;
        for (int k = 0; ok && k < recs; k++) ok = g_tls.rec[k] == V[i].rec[k];
        snprintf(what, sizeof(what), "%s: a %zu-byte write in Xray's records", V[i].ff ? "Firefox" : "Chrome", V[i].n);
        check(ok, what);
        size_t fl = cframe(g_tls.out, g_tls.out_n, &b0, body, sizeof(body), &bn);
        snprintf(what, sizeof(what), "%s: a %zu-byte write is one final binary frame", V[i].ff ? "Firefox" : "Chrome", V[i].n);
        check(fl && fl == g_tls.out_n && b0 == 0x82 && bn == V[i].n && !memcmp(body, d, bn), what);
        transport_close(&g_t);
    }

    mem_open(0, NULL, 0, 1);
    transport_close(&g_t);
    check(g_tls.out_n == 6 && g_tls.out[0] == 0x88 && g_tls.out[1] == 0x80, "closing sends an empty close frame");

    mem_open(0, NULL, 0, 1);
    g_tls.fail_at = 1;
    check(transport_write(&g_t, d, 40000) != 0, "a write broken in the middle fails");
    g_tls.fail_at = -1;
    check(transport_write(&g_t, d, 10) != 0 && g_tls.recs == 1, "nothing follows a part of a frame: no message");
    transport_close(&g_t);
    check(g_tls.recs == 1, "nothing follows a part of a frame: no close");
}

/* ---- 4. parsing server frames ------------------------------------------------------ */

static size_t srv_frame(unsigned char *out, int op, int fin, const void *d, size_t n) {
    size_t h = 0;
    out[h++] = (unsigned char)((fin ? 0x80 : 0) | op);
    if (n > 65535) {
        out[h++] = 127;
        for (int i = 0; i < 8; i++) out[h++] = (unsigned char)((uint64_t)n >> (56 - 8 * i));
    } else if (n > 125) {
        out[h++] = 126; out[h++] = (unsigned char)(n >> 8); out[h++] = (unsigned char)n;
    } else {
        out[h++] = (unsigned char)n;
    }
    memcpy(out + h, d, n);
    return h + n;
}

static size_t zframe(unsigned char *out, const unsigned char *d, size_t n) {
    size_t k = srv_frame(out, 2, 1, d, n);
    out[0] |= 0x40;
    return k;
}

static void text(unsigned char *p, size_t n, uint32_t x) {
    for (size_t i = 0; i < n; i++) {
        x = x * 1103515245u + 12345u;
        p[i] = (unsigned char)('a' + ((x >> 16) & 15));
    }
}

static size_t drain(unsigned char *out, size_t cap, size_t step, int *rc, int *reads) {
    size_t tot = 0, got = 0;
    *rc = 0;
    for (*reads = 0; *reads < 100000 && !*rc && tot < cap && transport_has_data(&g_t); ++*reads) {
        *rc = transport_read(&g_t, out + tot, cap - tot < step ? cap - tot : step, &got);
        tot += got;
    }
    return tot;
}

static void test_inflate(void) {
    static unsigned char in[70000], out[1200000], want[8000], m1[1500], m2[1700], m3[2200];
    static const struct { const char *what; size_t chunk, step; } W[] = {
        { "whole records", 16384, TRANSPORT_MIN_READ_CAP },
        { "byte by byte", 1, TRANSPORT_MIN_READ_CAP },
        { "a reader of 100 bytes", 16384, 100 },
        { "a reader of 1 byte", 7, 1 },
    };
    char what[128];
    int rc, reads;
    text(m1, 1500, 1);
    memcpy(m2, m1, 1400);
    text(m2 + 1400, 300, 2);
    memcpy(m3, m2 + 1000, 700);
    memcpy(m3 + 700, m1, 1500);
    size_t w3 = 0;
    memcpy(want, m1, 1500); w3 += 1500;
    memcpy(want + w3, m2, 1700); w3 += 1700;
    memcpy(want + w3, m3, 2200); w3 += 2200;

    size_t n3 = zframe(in, V_Z_1, sizeof(V_Z_1));
    n3 += zframe(in + n3, V_Z_2, sizeof(V_Z_2));
    n3 += zframe(in + n3, V_Z_3, sizeof(V_Z_3));
    n3 += srv_frame(in + n3, 2, 1, "plain", 5);
    memcpy(want + w3, "plain", 5);
    for (size_t i = 0; i < sizeof(W) / sizeof(*W); i++) {
        mem_open(0, in, n3, W[i].chunk);
        size_t k = drain(out, sizeof(out), W[i].step, &rc, &reads);
        snprintf(what, sizeof(what), "three compressed messages over one window, then a plain one: %s", W[i].what);
        check(!rc && !g_tls.starved && k == w3 + 5 && !memcmp(out, want, k), what);
        transport_close(&g_t);
    }

    size_t n = srv_frame(in, 2, 0, V_Z_1, 300);
    in[0] |= 0x40;
    n += srv_frame(in + n, 9, 1, "pp", 2);
    n += srv_frame(in + n, 0, 1, V_Z_1 + 300, sizeof(V_Z_1) - 300);
    n += zframe(in + n, V_Z_2, sizeof(V_Z_2));
    for (size_t i = 0; i < sizeof(W) / sizeof(*W); i++) {
        mem_open(0, in, n, W[i].chunk);
        size_t k = drain(out, sizeof(out), W[i].step, &rc, &reads), bn = 0;
        unsigned char body[125];
        int b0 = 0;
        size_t fl = cframe(g_tls.out, g_tls.out_n, &b0, body, sizeof(body), &bn);
        snprintf(what, sizeof(what), "a compressed message in two frames with a ping between: %s", W[i].what);
        check(!rc && !g_tls.starved && k == 3200 && !memcmp(out, want, k), what);
        check(fl && fl == g_tls.out_n && b0 == 0x8a && bn == 2 && !memcmp(body, "pp", 2), "the ping between has its pong");
        transport_close(&g_t);
    }

    n = zframe(in, V_Z_FINAL, sizeof(V_Z_FINAL));
    n += zframe(in + n, V_Z_AFTER_FINAL, sizeof(V_Z_AFTER_FINAL));
    for (size_t i = 0; i < sizeof(W) / sizeof(*W); i++) {
        mem_open(0, in, n, W[i].chunk);
        size_t k = drain(out, sizeof(out), W[i].step, &rc, &reads);
        snprintf(what, sizeof(what), "a message after one that ended in a final block refers back into it: %s", W[i].what);
        check(!rc && !g_tls.starved && k == 3200 && !memcmp(out, want, k), what);
        transport_close(&g_t);
    }

    n = zframe(in, V_Z_ZEROS, sizeof(V_Z_ZEROS));
    mem_open(0, in, n, 16384);
    size_t k = drain(out, sizeof(out), TRANSPORT_MIN_READ_CAP, &rc, &reads);
    int zero = 1;
    for (size_t i = 0; i < k; i++) if (out[i]) zero = 0;
    check(!rc && !g_tls.starved && k == 1048576 && zero && reads <= 66,
          "1 MiB from one small record, the socket silent, no idle reads");
    check(!transport_has_data(&g_t), "nothing more is promised after it");
    transport_close(&g_t);

    for (n = 0; n < 60000; n += 5) memcpy(out + n, "\x00\x00\x00\xff\xff", 5);
    out[n++] = 0;
    n = zframe(in, out, n);
    mem_open(0, in, n, 16384);
    k = drain(out, sizeof(out), TRANSPORT_MIN_READ_CAP, &rc, &reads);
    check(!rc && !k && reads == 4, "12000 empty blocks: no data, one read for each of 4 records");
    transport_close(&g_t);

    n = zframe(in, V_Z_1, sizeof(V_Z_1));
    in[1] |= 0x80;
    memmove(in + 8, in + 4, n - 4);
    memcpy(in + 4, "\x37\xfa\x21\x3d", 4);
    for (size_t i = 0; i < n - 4; i++) in[8 + i] ^= in[4 + (i & 3)];
    mem_open(0, in, n + 4, 1000);
    k = drain(out, sizeof(out), 700, &rc, &reads);
    check(!rc && k == 1500 && !memcmp(out, m1, k), "a masked compressed message");
    transport_close(&g_t);
}

static void test_inflate_memory(void) {
    static unsigned char in[4000], out[TRANSPORT_MIN_READ_CAP];
    int rc, reads;
    size_t n = srv_frame(in, 2, 1, "x", 1), n1 = n;
    n += zframe(in + n, V_Z_1, sizeof(V_Z_1));
    n += zframe(in + n, V_Z_2, sizeof(V_Z_2));
    mem_open(0, in, n1, 16384);
    long l0 = __atomic_load_n(&g_live, __ATOMIC_RELAXED);
    drain(out, sizeof(out), sizeof(out), &rc, &reads);
    long l1 = __atomic_load_n(&g_live, __ATOMIC_RELAXED);
    g_tls.in_n = n;
    size_t k = drain(out, sizeof(out), sizeof(out), &rc, &reads);
    long l2 = __atomic_load_n(&g_live, __ATOMIC_RELAXED);
    check(l1 == l0, "no inflater before the first compressed message");
    check(k == 3200 && l2 - l0 > 32768 && l2 - l0 < 48 * 1024, "one inflater for the connection, under 48 KiB");
    printf("wsmatch: the inflater of a connection takes %ld bytes\n", l2 - l0);
    transport_close(&g_t);
    g_tls.out_n = 0;
    check(__atomic_load_n(&g_live, __ATOMIC_RELAXED) <= l0, "it is freed with the connection");
}

static void test_frames_in(void) {
    static const struct { const char *what; unsigned char b[24]; size_t n; const char *data; int end; } V[] = {
        { "text \"Hello\"", "\x81\x05Hello", 7, "Hello", 0 },
        { "masked \"Hello\", RFC 6455, 5.7", "\x81\x85\x37\xfa\x21\x3d\x7f\x9f\x4d\x51\x58", 11, "Hello", 0 },
        { "fragments with a ping between", "\x01\x03Hel\x89\x02pp\x80\x02lo", 13, "Hello", 0 },
        { "empty frame, then data", "\x82\x00\x82\x01y", 5, "y", 0 },
        { "opcode 3 is skipped", "\x83\x01x\x82\x01y", 6, "y", 0 },
        { "opcode 11 is skipped", "\x8b\x00\x82\x01y", 5, "y", 0 },
        { "ping without FIN", "\x09\x01x\x82\x01y", 6, "y", 0 },
        { "continuation of nothing", "\x80\x01y", 3, "y", 0 },
        { "new message inside a fragmented one", "\x02\x01x\x82\x01y", 6, "xy", 0 },
        { "new message inside a compressed one", "\x42\x01\x00\x82\x01y", 6, "", TR_EWSFRAME },
        { "RSV2", "\xa2\x01y", 3, "y", 0 },
        { "RSV1 on a continuation", "\x02\x01x\xc0\x01y", 6, "xy", 0 },
        { "RSV1 on a ping", "\xc9\x01x\x82\x01y", 6, "y", 0 },
        { "ping of 126 bytes", "\x89\x7e\x00\x7e", 4, "", TR_EWSFRAME },
        { "compressed: empty payload", "\xc2\x00", 2, "", TR_EWSFRAME },
        { "compressed: empty message", "\xc2\x01\x00\x82\x01y", 6, "y", 0 },
        { "compressed: garbage", "\xc2\x02\xff\xff", 4, "", TR_EWSFRAME },
        { "compressed: cut stored block", "\xc2\x03\x02\x05\x00", 5, "", TR_EWSFRAME },
        { "compressed: the rest after a final block is dropped",
          "\x42\x05\x01\x01\x00\xfe\xff\x80\x03y\xaa\xbb\x82\x01z", 15, "yz", 0 },
        { "close 1000 after data, nothing after it", "\x82\x02" "ab\x88\x02\x03\xe8\x82\x01z", 11, "ab", TR_ECLOSED },
        { "close 1001 after data", "\x82\x02" "ab\x88\x02\x03\xe9", 8, "ab", TR_EWSCLOSE },
        { "close without a code", "\x88\x00", 2, "", TR_ECLOSED },
        { "close of one byte", "\x88\x01\x03", 3, "", TR_ECLOSED },
        { "close 1000 inside a compressed message", "\x42\x01\x00\x88\x02\x03\xe8", 7, "", TR_EWSCLOSE },
        { "close 1000 after a compressed message", "\xc2\x01\x00\x88\x02\x03\xe8", 7, "", TR_ECLOSED },
    };
    unsigned char out[64];
    char what[128];
    int rc, reads;
    for (size_t i = 0; i < sizeof(V) / sizeof(*V); i++)
        for (size_t chunk = 1; chunk <= 16384; chunk += 16383) {
            mem_open(0, V[i].b, V[i].n, chunk);
            size_t k = drain(out, sizeof(out), sizeof(out), &rc, &reads);
            snprintf(what, sizeof(what), "%s, records of %zu", V[i].what, chunk);
            if (rc != V[i].end) printf("  code %d, data %zu\n", rc, k);
            check(rc == V[i].end && !g_tls.starved &&
                  (rc == TR_EWSFRAME || (k == strlen(V[i].data) && !memcmp(out, V[i].data, k))), what);
            transport_close(&g_t);
        }

    static unsigned char in[90000], d[70000], big[90000];
    static const size_t lens[] = { 125, 126, 65535, 65536, 70000 };
    for (size_t i = 0; i < sizeof(d); i++) d[i] = (unsigned char)(i * 13 + 1);
    for (size_t i = 0; i < sizeof(lens) / sizeof(*lens); i++) {
        size_t n = srv_frame(in, 2, 1, d, lens[i]);
        n += srv_frame(in + n, 2, 1, "z", 1);
        mem_open(0, in, n, 16384);
        size_t k = drain(big, sizeof(big), TRANSPORT_MIN_READ_CAP, &rc, &reads);
        snprintf(what, sizeof(what), "%zu-byte frame, then another", lens[i]);
        check(!rc && k == lens[i] + 1 && !memcmp(big, d, lens[i]) && big[lens[i]] == 'z', what);
        transport_close(&g_t);
    }

    unsigned char body[125];
    size_t bn = 0, got = 0;
    int b0 = 0;
    mem_open(0, (const unsigned char *)"\x88\x05\x03\xe8" "bye", 7, 16384);
    rc = transport_read(&g_t, out, sizeof(out), &got);
    size_t fl = cframe(g_tls.out, g_tls.out_n, &b0, body, sizeof(body), &bn);
    check(rc == TR_ECLOSED && fl == g_tls.out_n && b0 == 0x88 && bn == 5 && !memcmp(body, "\x03\xe8" "bye", 5),
          "a close is answered with its whole body");
    check(transport_write(&g_t, (const unsigned char *)"x", 1) != 0 && g_tls.recs == 1, "no message after our close");
    transport_close(&g_t);
    check(g_tls.recs == 1, "no second close");
}

/* ---- 5. 101 response --------------------------------------------------------------- */

static void test_resp(void) {
    char acc[29];
    tr_ws_accept("dGhlIHNhbXBsZSBub25jZQ==", acc);
    char ok[256];
    snprintf(ok, sizeof(ok), "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
             "Connection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\nTAIL", acc);
    struct h1_resp r;
    size_t used;

    memset(&r, 0, sizeof(r));
    tr_h1_resp_feed(&r, 1, acc, (const unsigned char *)ok, strlen(ok), &used);
    check(r.done && tr_h1_resp_verdict(&r, 1) == 0 && used == strlen(ok) - 4,
          "101 with the right Accept: accepted, bytes after the headers not consumed");

    memset(&r, 0, sizeof(r));
    size_t tot = 0;
    for (size_t i = 0; i < strlen(ok) && !r.done; i++) {
        tr_h1_resp_feed(&r, 1, acc, (const unsigned char *)ok + i, 1, &used);
        tot += used;
    }
    check(r.done && tr_h1_resp_verdict(&r, 1) == 0 && tot == strlen(ok) - 4, "response byte by byte: same");

    static const struct { const char *what, *resp; int ws, want; } V[] = {
        { "ws: 404", "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n", 1, TR_EUPSTATUS },
        { "httpupgrade: 200", "HTTP/1.1 200 OK\r\n\r\n", 0, TR_EUPSTATUS },
        { "101, no Upgrade", "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\r\n", 0, TR_ENOUPGRADE },
        { "101, no Connection", "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n", 0, TR_ENOUPGRADE },
        { "101, wrong Accept", "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
          "Connection: Upgrade\r\nSec-WebSocket-Accept: AAAAAAAAAAAAAAAAAAAAAAAAAAA=\r\n\r\n", 1, TR_EWSACCEPT },
        { "101, no Accept", "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
          "Connection: Upgrade\r\n\r\n", 1, TR_EWSACCEPT },
        { "httpupgrade: 101, no Accept: legal", "HTTP/1.1 101 Switching Protocols\r\nupgrade: WebSocket\r\n"
          "connection: upgrade\r\n\r\n", 0, 0 },
        { "ws: Connection list: taken", "HTTP/1.1 101 x\r\nUpgrade: websocket\r\n"
          "Connection: keep-alive, Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n", 1, 0 },
        { "httpupgrade: Connection list: refused (Xray compares the whole value)",
          "HTTP/1.1 101 x\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\n\r\n", 0, TR_ENOUPGRADE },
        { "not HTTP", "SSH-2.0-OpenSSH\r\n\r\n", 1, TR_EUPTOOBIG },
        { "not HTTP, then a 101: refused at the first line", "SSH-2.0-OpenSSH\r\n"
          "HTTP/1.1 101 x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n", 0, TR_EUPTOOBIG },
        { "status code of four digits: not HTTP",
          "HTTP/1.1 1010 x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n", 0, TR_EUPTOOBIG },
        { "101, Accept cut short", "HTTP/1.1 101 x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
          "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZ\r\n\r\n", 1, TR_EWSACCEPT },
        { "ws: Upgrade list: taken", "HTTP/1.1 101 x\r\nUpgrade: h2c, websocket\r\n"
          "Connection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
          1, 0 },
        { "ws: 101 with nothing but the key's answer: taken", "HTTP/1.1 101 x\r\n"
          "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n", 1, 0 },
        { "bare \\n lines: legal", "HTTP/1.1 101 x\nUpgrade: websocket\nConnection: Upgrade\n\n", 0, 0 },
    };
    for (size_t i = 0; i < sizeof(V) / sizeof(*V); i++) {
        memset(&r, 0, sizeof(r));
        tr_h1_resp_feed(&r, V[i].ws, acc, (const unsigned char *)V[i].resp, strlen(V[i].resp), &used);
        check(tr_h1_resp_verdict(&r, V[i].ws) == V[i].want, V[i].what);
    }
    /* A long line from a middlebox is not refused; an endless response is. */
    static char big[20000];
    int k = snprintf(big, sizeof(big), "HTTP/1.1 101 x\r\nSet-Cookie: ");
    memset(big + k, 'c', 1000);
    snprintf(big + k + 1000, sizeof(big) - (size_t)k - 1000, "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n");
    memset(&r, 0, sizeof(r));
    tr_h1_resp_feed(&r, 0, NULL, (const unsigned char *)big, strlen(big), &used);
    check(tr_h1_resp_verdict(&r, 0) == 0, "a 1000-byte line in the middle: accepted");
    memset(big, 'x', sizeof(big));
    memcpy(big, "HTTP/1.1 101 x\r\nX: ", 19);
    memset(&r, 0, sizeof(r));
    tr_h1_resp_feed(&r, 0, NULL, (const unsigned char *)big, sizeof(big), &used);
    check(r.bad && tr_h1_resp_verdict(&r, 0) == TR_EUPTOOBIG, "headers longer than 16 KB: refused");
}

/* ---- 6. on a socket: the test server ----------------------------------------------- */

enum plan { P_WS_OK, P_HU_OK, P_404, P_NOUP, P_BADACC, P_SILENT, P_HANGUP,
            /* early data (Ed > 0): srv_ed */
            P_WS_ED, P_WS_EDBIG, P_HU_ED };

struct srv {
    int lfd, port;
    enum plan plan;
    char req[4096];                /* what the client sent */
    int rc;
    unsigned char got[9000 + 8192];
    size_t got_n;
    int frames, masked_all, pong_ok, close_ok, ops_ok;
    unsigned char keys[3][4];      /* mask keys of the first three frames */
    char proto[128];
    int early_before_101, close_empty;
    /* ws early data: the client says on go right before its first write and waits for ack;
     * req_at_open — the request was already readable then, i.e. open sent it */
    int go[2], ack[2], req_at_open;
};

static int rd_until(int fd, char *buf, size_t cap, const char *end) {
    size_t n = 0;
    while (n + 1 < cap) {
        ssize_t k = read(fd, buf + n, 1);
        if (k <= 0) return -1;
        n++;
        buf[n] = '\0';
        if (strstr(buf, end)) return (int)n;
    }
    return -1;
}

static int rd_all(int fd, unsigned char *b, size_t n) {
    size_t g = 0;
    while (g < n) {
        ssize_t k = read(fd, b + g, n - g);
        if (k <= 0) return -1;
        g += (size_t)k;
    }
    return 0;
}

static unsigned char g_last_key[4];   /* mask key of the last frame rd_cframe read */

/* Read a client frame, which must be masked. The body is returned unmasked. */
static int rd_cframe(int fd, int *op, int *fin, int *masked, unsigned char *body, size_t cap, size_t *bn) {
    unsigned char h[2];
    if (rd_all(fd, h, 2)) return -1;
    *op = h[0] & 15; *fin = h[0] >> 7; *masked = h[1] >> 7;
    uint64_t len = h[1] & 0x7f;
    if (len == 126) { unsigned char e[2]; if (rd_all(fd, e, 2)) return -1; len = (e[0] << 8) | e[1]; }
    else if (len == 127) { unsigned char e[8]; if (rd_all(fd, e, 8)) return -1; len = 0; for (int i = 0; i < 8; i++) len = (len << 8) | e[i]; }
    unsigned char key[4] = { 0 };
    if (*masked && rd_all(fd, key, 4)) return -1;
    memcpy(g_last_key, key, 4);
    if (len > cap) return -1;
    if (rd_all(fd, body, (size_t)len)) return -1;
    for (size_t i = 0; i < len; i++) body[i] ^= key[i & 3];
    *bn = (size_t)len;
    return 0;
}

static void *srv_ed(struct srv *s, int fd) {
    const char *p = strstr(s->req, "\r\nSec-WebSocket-Protocol: ");
    if (p) sscanf(p + 26, "%127[^\r]", s->proto);
    unsigned char resp[512];
    int n;
    if (s->plan == P_HU_ED) {
        /* security=none: the client waits for the response even with Ed > 0 (trupgrade.c: the
         * Xray server loses data that arrives in one segment with the request). Silence before the
         * response, "echo" after it. */
        struct pollfd pf0 = { .fd = fd, .events = POLLIN, .revents = 0 };
        s->early_before_101 = poll(&pf0, 1, 200) > 0;
        n = snprintf((char *)resp, sizeof(resp), "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n"
                     "Upgrade: websocket\r\n\r\nRAW-START");
        if (write(fd, resp, (size_t)n) != n) { close(fd); return NULL; }
        char b[8];
        s->got_n = rd_all(fd, (unsigned char *)b, 4) == 0 && !memcmp(b, "echo", 4);
        s->rc = 0;
        close(fd);
        return NULL;
    }
    struct pollfd pf = { .fd = fd, .events = POLLIN, .revents = 0 };
    s->early_before_101 = poll(&pf, 1, 200) > 0;
    char acc[29] = "";
    const char *k = strstr(s->req, "\r\nSec-WebSocket-Key: ");
    if (k) { char key[32]; sscanf(k + 21, "%31[^\r]", key); tr_ws_accept(key, acc); }
    n = snprintf((char *)resp, sizeof(resp), "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                 "Connection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", acc);
    n += (int)srv_frame(resp + n, 2, 1, "FIRST", 5);
    if (write(fd, resp, (size_t)n) != n) { close(fd); return NULL; }
    int op, fin, masked;
    size_t bn;
    unsigned char body[9000];
    s->masked_all = 1;
    while (s->got_n < 9000) {
        if (rd_cframe(fd, &op, &fin, &masked, body, sizeof(body), &bn)) { close(fd); return NULL; }
        if (!masked) s->masked_all = 0;
        memcpy(s->got + s->got_n, body, bn);
        s->got_n += bn;
        s->frames++;
    }
    if (rd_cframe(fd, &op, &fin, &masked, body, sizeof(body), &bn) == 0)
        s->close_empty = op == 8 && fin && masked && bn == 0;
    s->rc = 0;
    close(fd);
    return NULL;
}

static void *srv_main(void *arg) {
    struct srv *s = arg;
    int fd = accept(s->lfd, NULL, NULL);
    s->rc = -1;
    if (fd < 0) return NULL;
    if (s->plan == P_WS_ED || s->plan == P_WS_EDBIG) {
        char c;
        struct pollfd pg = { .fd = s->go[0], .events = POLLIN, .revents = 0 };
        if (poll(&pg, 1, 5000) <= 0 || read(s->go[0], &c, 1) != 1) { close(fd); return NULL; }
        struct pollfd pc = { .fd = fd, .events = POLLIN, .revents = 0 };
        s->req_at_open = poll(&pc, 1, 0) > 0;
        if (write(s->ack[1], "k", 1) != 1) { close(fd); return NULL; }
    }
    /* Close without answering AFTER the request is read: closing a socket with an unread
     * request makes the kernel send a reset (RST), and the client would see an end of stream or
     * a reset depending on whether the request arrived before close (on a loaded machine the test
     * failed every other run). */
    if (rd_until(fd, s->req, sizeof(s->req), "\r\n\r\n") < 0) { close(fd); return NULL; }
    if (s->plan == P_HANGUP) { close(fd); s->rc = 0; return NULL; }
    if (s->plan == P_SILENT) { sleep(2); close(fd); s->rc = 0; return NULL; }
    if (s->plan >= P_WS_ED) return srv_ed(s, fd);

    char acc[29] = "";
    const char *k = strstr(s->req, "\r\nSec-WebSocket-Key: ");
    if (k) {
        char key[32];
        sscanf(k + 21, "%31[^\r]", key);
        tr_ws_accept(key, acc);
    }
    unsigned char resp[1024];
    int n = 0;
    switch (s->plan) {
    case P_404:
        n = snprintf((char *)resp, sizeof(resp), "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
        break;
    case P_NOUP:
        n = snprintf((char *)resp, sizeof(resp), "HTTP/1.1 101 Switching Protocols\r\n"
                     "Sec-WebSocket-Accept: %s\r\n\r\n", acc);
        break;
    case P_BADACC:
        n = snprintf((char *)resp, sizeof(resp), "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                     "Connection: Upgrade\r\nSec-WebSocket-Accept: AAAAAAAAAAAAAAAAAAAAAAAAAAA=\r\n\r\n");
        break;
    case P_HU_OK:
        /* The response and the start of the stream in ONE socket write: the rest must come
         * through. */
        n = snprintf((char *)resp, sizeof(resp), "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n"
                     "Upgrade: websocket\r\n\r\nRAW-START");
        break;
    default:
        n = snprintf((char *)resp, sizeof(resp), "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                     "Connection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", acc);
        /* And the first frame in the same write. */
        n += (int)srv_frame(resp + n, 2, 1, "FIRST", 5);
    }
    if (write(fd, resp, (size_t)n) != n) { close(fd); return NULL; }
    if (s->plan != P_WS_OK && s->plan != P_HU_OK) { usleep(200000); close(fd); s->rc = 0; return NULL; }

    if (s->plan == P_HU_OK) {
        /* A raw stream: echo what came in. */
        char b[64];
        ssize_t r = read(fd, b, sizeof(b));
        if (r > 0 && write(fd, b, (size_t)r) != r) r = -1;
        s->got_n = r > 0 ? (size_t)r : 0;
        memcpy(s->got, b, s->got_n);
        s->rc = 0;
        close(fd);
        return NULL;
    }

    s->masked_all = 1;
    s->ops_ok = 1;
    int op, fin, masked;
    size_t bn;
    unsigned char body[9000];
    while (s->got_n < 9000) {
        if (rd_cframe(fd, &op, &fin, &masked, body, sizeof(body), &bn)) { close(fd); return NULL; }
        if (op != 2 || !fin || bn != 3000) s->ops_ok = 0;
        if (!masked) s->masked_all = 0;
        if (s->frames < 3) memcpy(s->keys[s->frames], g_last_key, 4);
        memcpy(s->got + s->got_n, body, bn);
        s->got_n += bn;
        s->frames++;
    }
    unsigned char f[2048];
    size_t fl = zframe(f, V_Z_ZEROS, sizeof(V_Z_ZEROS));
    fl += srv_frame(f + fl, 9, 1, "hb", 2);
    if (write(fd, f, fl) != (ssize_t)fl) { close(fd); return NULL; }
    if (rd_cframe(fd, &op, &fin, &masked, body, sizeof(body), &bn) == 0)
        s->pong_ok = op == 10 && fin && masked && bn == 2 && !memcmp(body, "hb", 2);
    fl = srv_frame(f, 8, 1, "\x03\xe8" "bye", 5);
    if (write(fd, f, fl) != (ssize_t)fl) { close(fd); return NULL; }
    if (rd_cframe(fd, &op, &fin, &masked, body, sizeof(body), &bn) == 0)
        s->close_ok = op == 8 && masked && bn == 5 && !memcmp(body, "\x03\xe8" "bye", 5);
    s->rc = 0;
    close(fd);
    return NULL;
}

static int srv_start(struct srv *s, enum plan p, pthread_t *th) {
    memset(s, 0, sizeof(*s));
    s->plan = p;
    s->lfd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t al = sizeof(a);
    if (bind(s->lfd, (struct sockaddr *)&a, sizeof(a)) || listen(s->lfd, 1) ||
        getsockname(s->lfd, (struct sockaddr *)&a, &al))
        return -1;
    s->port = ntohs(a.sin_port);
    if (pipe(s->go) || pipe(s->ack)) return -1;
    return pthread_create(th, NULL, srv_main, s);
}

static void srv_stop(struct srv *s, pthread_t th) {
    pthread_join(th, NULL);
    close(s->lfd);
    close(s->go[0]); close(s->go[1]); close(s->ack[0]); close(s->ack[1]);
}

/* ws early data: tell the server the first write comes next, and wait until it has looked. */
static void srv_go(struct srv *s) {
    char c;
    struct pollfd p = { .fd = s->ack[0], .events = POLLIN, .revents = 0 };
    if (write(s->go[1], "w", 1) == 1 && poll(&p, 1, 5000) > 0) (void)!read(s->ack[0], &c, 1);
}

/* Wait as the tunnel loop does: for the transport's own unread data or a readable socket. A
 * plain socket is read with a blocking read, and reading without readiness would wait for the
 * socket timeout. */
static int ready(struct transport *t) {
    if (transport_has_data(t)) return 1;
    struct pollfd p = { .fd = transport_fd(t), .events = POLLIN, .revents = 0 };
    return poll(&p, 1, 3000) > 0;
}

/* Read through the transport until something comes or time runs out. */
static int tread(struct transport *t, unsigned char *b, size_t cap, size_t *got) {
    for (int i = 0; i < 20; i++) {
        *got = 0;
        if (!ready(t)) return 0;
        int rc = transport_read(t, b, cap, got);
        if (rc || *got) return rc;
    }
    return 0;
}

static void test_socket(void) {
    struct srv s;
    pthread_t th;
    struct transport t;
    struct tr_node n;
    static unsigned char buf[TRANSPORT_MIN_READ_CAP];
    size_t got;
    int fd0 = fd_count();

    if (srv_start(&s, P_WS_OK, &th)) { check(0, "test server started"); return; }
    node0(&n, "ws");
    n.port = (uint16_t)s.port;
    n.path = "/w?ed=0";                        /* ed is stripped, Ed = 0: upgrade at once */
    n.http_host = "cdn.example.com";
    int rc = transport_open(&t, &n, 3);
    check(rc == 0, "ws: upgrade on a socket succeeds");
    if (!rc) {
        check(transport_has_data(&t), "ws: first frame after 101 ready without the socket");
        rc = tread(&t, buf, sizeof(buf), &got);
        check(!rc && got == 5 && !memcmp(buf, "FIRST", 5), "ws: first frame after 101 not lost");
        static unsigned char up[9000];
        for (size_t i = 0; i < sizeof(up); i++) up[i] = (unsigned char)(i * 31);
        for (size_t i = 0; i < sizeof(up); i += 3000)
            check(transport_write(&t, up + i, 3000) == 0, "ws: 3000-byte write");
        size_t data = 0;
        rc = 0;
        for (int i = 0; i < 100 && !rc && ready(&t); i++) {
            rc = transport_read(&t, buf, sizeof(buf), &got);
            data += got;
        }
        if (rc != TR_ECLOSED || data != 1048576) printf("  code %d (%s), data %zu\n", rc, transport_strerror(rc), data);
        check(rc == TR_ECLOSED && data == 1048576, "ws: a compressed message off a bare socket, then close");
        transport_close(&t);
    }
    srv_stop(&s, th);
    check(!strncmp(s.req, "GET /w HTTP/1.1\r\nHost: cdn.example.com\r\n", 40), "ws: request line and Host");
    check(strstr(s.req, "Sec-WebSocket-Protocol") == NULL, "ws: no early data (ed stripped from path)");
    check(s.frames == 3 && s.ops_ok, "ws: three writes, three final binary frames");
    int keys_ok = s.frames == 3;
    for (int i = 0; keys_ok && i < 3; i++) {
        if (!memcmp(s.keys[i], "\0\0\0\0", 4)) keys_ok = 0;
        for (int j = 0; j < i; j++) if (!memcmp(s.keys[i], s.keys[j], 4)) keys_ok = 0;
    }
    check(s.masked_all && keys_ok, "ws: every client frame masked, each with its own nonzero key");
    int same = s.got_n == 9000;
    for (size_t i = 0; same && i < 9000; i++) if (s.got[i] != (unsigned char)(i * 31)) same = 0;
    check(same, "ws: the server got exactly what was written");
    check(s.pong_ok, "ws: ping answered by a pong with the same body");
    check(s.close_ok, "ws: close answered by a close with the same body");

    /* httpupgrade: the bytes after the response, and an echo. */
    if (srv_start(&s, P_HU_OK, &th)) { check(0, "test server started"); return; }
    node0(&n, "httpupgrade");
    n.port = (uint16_t)s.port;
    rc = transport_open(&t, &n, 3);
    check(rc == 0, "httpupgrade: upgrade on a socket succeeds");
    if (!rc) {
        check(transport_has_data(&t), "httpupgrade: bytes after 101 ready without the socket");
        const unsigned char *data = NULL;
        rc = transport_read_zc(&t, buf, sizeof(buf), &data, &got);
        check(!rc && got == 9 && !memcmp(data, "RAW-START", 9), "httpupgrade: stream start after 101 not lost");
        check(!transport_has_data(&t), "httpupgrade: once taken, not ready without the socket");
        check(transport_write(&t, (const unsigned char *)"echo", 4) == 0, "httpupgrade: raw write");
        rc = tread(&t, buf, sizeof(buf), &got);
        check(!rc && got == 4 && !memcmp(buf, "echo", 4), "httpupgrade: unframed stream both ways");
        transport_close(&t);
    }
    srv_stop(&s, th);
    const char *hk = strstr(s.req, "\r\nSec-Websocket-Key: ");
    check(hk && strcspn(hk + 21, "\r") == 24 && strncmp(hk + 21, "AAAAAAAA", 8) &&
          strstr(s.req, "==\r\nSec-Websocket-Version: 13\r\nUpgrade: websocket\r\n"),
          "httpupgrade: a random key and a version, as Go spells them");

    /* Early data as in Xray: ws holds the request back until the first write. */
    static unsigned char big[9000];
    for (size_t i = 0; i < sizeof(big); i++) big[i] = (unsigned char)(i * 31);
    for (int v = 0; v < 2; v++) {
        const int small = v == 0;
        if (srv_start(&s, small ? P_WS_ED : P_WS_EDBIG, &th)) { check(0, "test server started"); return; }
        node0(&n, "ws");
        n.port = (uint16_t)s.port;
        n.path = small ? "/w?ed=2048" : "/w?ed=16";
        rc = transport_open(&t, &n, 3);
        const int opened = rc == 0;
        const char *tag = small ? "ws ed=2048, first write 5 bytes" : "ws ed=16, first write 9000 bytes";
        char what[160];
        snprintf(what, sizeof(what), "%s: open succeeds", tag);
        check(rc == 0, what);
        if (!rc) {
            srv_go(&s);
            if (small) check(transport_write(&t, (const unsigned char *)"hello", 5) == 0, "ws ed: early data written");
            snprintf(what, sizeof(what), "%s: 9000-byte write before the 101 is queued", tag);
            check(transport_write(&t, big, sizeof(big)) == 0, what);
            rc = tread(&t, buf, sizeof(buf), &got);
            snprintf(what, sizeof(what), "%s: 101 accepted, the first frame after it read", tag);
            check(!rc && got == 5 && !memcmp(buf, "FIRST", 5), what);
            transport_close(&t);
        }
        srv_stop(&s, th);
        snprintf(what, sizeof(what), "%s: open sends no request, the first write does", tag);
        check(opened && !s.req_at_open && s.req[0], what);
        snprintf(what, sizeof(what), "%s: Sec-WebSocket-Protocol", tag);
        check_str(what, small ? "aGVsbG8" : "", s.proto);
        snprintf(what, sizeof(what), "%s: no frames before the 101", tag);
        check(!s.early_before_101, what);
        same = s.got_n == 9000 && s.masked_all;
        for (size_t i = 0; same && i < 9000; i++) if (s.got[i] != big[i]) same = 0;
        snprintf(what, sizeof(what), "%s: 9000 bytes in masked frames after the 101", tag);
        check(same, what);
        snprintf(what, sizeof(what), "%s: an empty close on closing", tag);
        check(s.close_empty, what);
    }

    /* httpupgrade with ed over security=none: the response is awaited (why: trupgrade.c,
     * tr_h1_upgrade). Lazy parsing of the response over TLS and REALITY is checked by vlessmatch
     * (make crypto-test). */
    if (srv_start(&s, P_HU_ED, &th)) { check(0, "test server started"); return; }
    node0(&n, "httpupgrade");
    n.port = (uint16_t)s.port;
    n.path = "/u?ed=1";
    rc = transport_open(&t, &n, 3);
    /* Read in open, the 101 leaves the bytes that came with it held: ready without the socket. */
    check(rc == 0 && transport_has_data(&t), "httpupgrade ed, no TLS: open reads the 101");
    if (!rc) {
        check(transport_write(&t, (const unsigned char *)"echo", 4) == 0, "httpupgrade ed: write after 101");
        const unsigned char *data = NULL;
        size_t tot = 0;
        char acc[32] = "";
        for (int i = 0; i < 20 && tot < 9 && ready(&t); i++) {
            rc = transport_read_zc(&t, buf, sizeof(buf), &data, &got);
            if (rc) break;
            if (tot + got < sizeof(acc)) memcpy(acc + tot, data, got);
            tot += got;
        }
        check(!rc && tot == 9 && !memcmp(acc, "RAW-START", 9), "httpupgrade ed: bytes after 101 intact");
        transport_close(&t);
    }
    srv_stop(&s, th);
    check(!s.early_before_101 && s.got_n == 1, "httpupgrade ed, no TLS: data only after the 101");
    check(!strncmp(s.req, "GET /u HTTP/1.1\r\n", 17), "httpupgrade ed: ed stripped from the path");

    /* Refusals. */
    static const struct { enum plan p; const char *type; int want; const char *what; } F[] = {
        { P_404, "ws", TR_EUPSTATUS, "ws: 404 response refused" },
        { P_404, "httpupgrade", TR_EUPSTATUS, "httpupgrade: 404 response refused" },
        { P_NOUP, "httpupgrade", TR_ENOUPGRADE, "httpupgrade: 101 without Upgrade refused" },
        { P_BADACC, "ws", TR_EWSACCEPT, "ws: wrong Accept refused" },
        { P_SILENT, "ws", TR_EUPTIMEOUT, "ws: silent server times out" },
        { P_HANGUP, "httpupgrade", TR_ECLOSED, "httpupgrade: server closed, refused" },
    };
    for (size_t i = 0; i < sizeof(F) / sizeof(*F); i++) {
        if (srv_start(&s, F[i].p, &th)) { check(0, "test server started"); return; }
        node0(&n, F[i].type);
        n.port = (uint16_t)s.port;
        rc = transport_open(&t, &n, 1);
        if (rc != F[i].want) printf("  %s: code %d (%s)\n", F[i].what, rc, transport_strerror(rc));
        check(rc == F[i].want, F[i].what);
        if (F[i].p == P_404)
            check(strstr(transport_strerror(rc), "404") != NULL, "error text names code 404");
        if (!rc) transport_close(&t);
        srv_stop(&s, th);
    }
    check(fd_count() == fd0, "descriptor count back to where it started");
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("wsmatch: path\n");
    test_path();
    test_ed();
    printf("wsmatch: Upgrade request\n");
    test_request();
    printf("wsmatch: client frames\n");
    test_mask();
    test_frames_out();
    printf("wsmatch: server frames\n");
    test_frames_in();
    test_inflate();
    test_inflate_memory();
    printf("wsmatch: 101 response\n");
    test_resp();
    printf("wsmatch: on a socket\n");
    test_socket();
    printf("wsmatch: %d checks, %s\n", g_pass + g_fail, g_fail ? "SOME FAILED" : "all passed");
    return g_fail ? 1 : 0;
}
