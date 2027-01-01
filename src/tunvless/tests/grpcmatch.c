#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "ckcode.h"
#include "grpcref.h"
#include "reality.h"
#include "transport.h"
#include "wrapday.h"
#include "xconn.h"

void __wrap_sc_wipe(void *p, size_t n) { memset(p, 0, n); }
int reality_build_hello(const struct reality_cfg *cfg, struct reality_state *st, unsigned char *out, size_t out_n,
                        size_t *out_len)
    { (void)cfg; (void)st; (void)out; (void)out_n; *out_len = 0; return -1; }
int reality_build_hello_carry(const struct reality_cfg *cfg, struct reality_state *st,
                              const struct reality_carrier *car, unsigned char *out, size_t out_n, size_t *out_len)
    { (void)cfg; (void)st; (void)car; (void)out; (void)out_n; *out_len = 0; return -1; }
int tls13_handshake_auth(struct tls13 *t, int fd, const unsigned char *ch, size_t n, const unsigned char *ss,
                         const struct tls13_auth *auth)
    { (void)t; (void)fd; (void)ch; (void)n; (void)ss; (void)auth; return -1; }
const char *tls13_verify_reason(void) { return ""; }
int tls13_verify_code(void) { return 0; }
unsigned tls13_server_group(void) { return 0; }
unsigned tls13_alert(void) { return 0; }
int xc_b64url_decode(const char *in, unsigned char *out, size_t out_n)
    { (void)in; (void)out; (void)out_n; return -1; }
int tls13_has_record(const struct tls13 *t) { (void)t; return 0; }
size_t tls13_buffered(const struct tls13 *t) { (void)t; return 0; }
size_t tls13_take_pending(struct tls13 *t, unsigned char *out, size_t cap)
    { (void)t; (void)out; (void)cap; return 0; }
int tls13_seal(struct tls13 *t, const unsigned char *d, size_t n, unsigned char *out, size_t cap, size_t *out_n)
    { (void)t; (void)d; (void)n; (void)out; (void)cap; *out_n = 0; return -1; }
int tls13_read(struct tls13 *t, unsigned char *o, size_t cap, size_t *got)
    { (void)t; (void)o; (void)cap; *got = 0; return -1; }
int tls13_read_ref(struct tls13 *t, const unsigned char **b, size_t *bn)
    { (void)t; *b = NULL; *bn = 0; return -1; }
void tls13_free(struct tls13 *t) { (void)t; }

static unsigned char g_tls[4096];
static size_t g_tls_n;

int tls13_write(struct tls13 *t, const unsigned char *d, size_t n) {
    (void)t;
    if (n > sizeof g_tls - g_tls_n) return -1;
    memcpy(g_tls + g_tls_n, d, n);
    g_tls_n += n;
    return 0;
}

static int fails;

static void check(const char *what, long want, long got) {
    printf("%-84s %s\n", what, want == got ? "ok" : "FAIL");
    if (want != got) {
        printf("    want %ld, got %ld\n", want, got);
        fails++;
    }
}

static size_t unhex(const char *h, unsigned char *out, size_t cap) {
    size_t n = 0;
    unsigned v;
    for (; h[0] && h[1] && n < cap && sscanf(h, "%2x", &v) == 1; h += 2) out[n++] = (unsigned char)v;
    return n;
}

static void check_hex(const char *what, const char *want, const unsigned char *got, size_t n) {
    static unsigned char w[8192];
    size_t wn = unhex(want, w, sizeof w);
    int ok = wn == n && !memcmp(w, got, n);
    check(what, 1, ok);
    if (ok) return;
    printf("    want %s\n    got  ", want);
    for (size_t i = 0; i < n && i < 600; i++) printf("%02x", got[i]);
    printf("\n");
}

static struct tr_node node_of(const char *host, const char *security, const char *sni) {
    struct tr_node n;
    memset(&n, 0, sizeof n);
    n.host = host;
    n.port = 8443;
    n.type = "grpc";
    n.security = security;
    n.sni = sni;
    n.fp = n.pbk = n.sid = n.path = n.mode = n.http_host = n.headers = "";
    n.service = "svc";
    return n;
}

static int g_lst = -1, g_srv = -1;
static uint16_t g_port;

static void listen_on(void) {
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t l = sizeof a;
    g_lst = socket(AF_INET, SOCK_STREAM, 0);
    if (g_lst < 0 || bind(g_lst, (struct sockaddr *)&a, sizeof a) || listen(g_lst, 4) ||
        getsockname(g_lst, (struct sockaddr *)&a, &l)) {
        perror("listen");
        exit(2);
    }
    g_port = ntohs(a.sin_port);
}

static size_t srv_recv(unsigned char *b, size_t want, size_t cap) {
    size_t n = 0;
    struct pollfd p = { .fd = g_srv, .events = POLLIN };
    while (n < cap && poll(&p, 1, n < want ? 2000 : 30) > 0) {
        ssize_t r = recv(g_srv, b + n, cap - n, 0);
        if (r <= 0) break;
        n += (size_t)r;
    }
    return n;
}

static void srv_send(const char *hex) {
    unsigned char b[4096];
    size_t n = unhex(hex, b, sizeof b);
    if (send(g_srv, b, n, MSG_NOSIGNAL) != (ssize_t)n) perror("send");
}

static int open_flow(struct transport *t, struct tr_node *n) {
    n->port = g_port;
    if (g_srv >= 0) close(g_srv);
    int rc = transport_open(t, n, 5);
    g_srv = rc ? -1 : accept(g_lst, NULL, NULL);
    return rc;
}

static void drain(struct transport *t) {
    unsigned char b[2048];
    (void)t;
    srv_recv(b, 100, sizeof b);
}

static int read_until(struct transport *t, unsigned char *out, size_t want, size_t *n) {
    static unsigned char b[TRANSPORT_MIN_READ_CAP];
    *n = 0;
    for (int i = 0; i < 100 && *n < want; i++) {
        size_t got = 0;
        int rc = transport_read(t, b, sizeof b, &got);
        if (rc) return rc;
        memcpy(out + *n, b, got);
        *n += got;
        struct pollfd p = { .fd = transport_fd(t), .events = POLLIN };
        if (!got && !transport_has_data(t)) poll(&p, 1, 50);
    }
    return 0;
}

#define SRV_SETTINGS "000000040000000000"
#define SRV_200      "000001010400000001" "88"
#define SRV_ABC      "00000a000000000001" "00000000050a03616263"
#define CLI_ACK      "000000040100000000"
#define CLI_HELLO    "00000c000000000001" "00000000070a0568656c6c6f"

static void t_flow_on_the_wire(void) {
    struct transport t;
    struct tr_node n = node_of("127.0.0.1", "none", "");
    n.http_host = "Auth.example:99";
    n.mode = "multi";
    check("h2c flow: opens", 0, open_flow(&t, &n));
    unsigned char b[1024], want[1024];
    size_t wn = unhex(GR_CR_START GR_AUTHORITY, want, sizeof want), k = 70 + 9 + 5 + 1;
    check("h2c flow: the reference has :scheme https after :method and :authority", 0x87, want[k + 13]);
    want[k + 13] = 0x86;
    size_t got = srv_recv(b, wn, sizeof b);
    check("h2c flow: the preface and the request are the reference's", 1, got == wn && !memcmp(b, want, wn));
    check("h2c flow: a write", 0, transport_write(&t, (const unsigned char *)"hello", 5));
    got = srv_recv(b, 21, sizeof b);
    check_hex("h2c flow: one DATA frame, one message, one field", CLI_HELLO, b, got);
    transport_close(&t);
    got = srv_recv(b, 9, sizeof b);
    check_hex("h2c flow: closing ends the request body", "000000000100000001", b, got);
}

static void t_headers_with_first_data(void) {
    struct transport t;
    struct tr_node n = node_of("127.0.0.1", "none", "");
    unsigned char b[TRANSPORT_MIN_READ_CAP];
    size_t got;
    check("late headers: opens", 0, open_flow(&t, &n));
    drain(&t);
    check("late headers: writes go out before any answer", 0, transport_write(&t, (const unsigned char *)"hello", 5));
    check("late headers: the server has them", 21, (long)srv_recv(b, 21, sizeof b));
    srv_send(SRV_SETTINGS SRV_200 SRV_ABC);
    check("late headers: the first data is read", 0, read_until(&t, b, 3, &got));
    check("late headers: three bytes", 3, (long)got);
    check("late headers: they are the server's", 0, memcmp(b, "abc", 3));
    transport_close(&t);
}

static unsigned char g_out[4096];
static size_t g_out_n;

static int cap_out(void *ctx, const unsigned char *d, size_t n, unsigned flags) {
    (void)ctx; (void)flags;
    if (n > sizeof g_out - g_out_n) return H2_EIO;
    memcpy(g_out + g_out_n, d, n);
    g_out_n += n;
    return 0;
}

static void vec(const char *what, const struct tr_node *n, const char *start, const char *req, const char *second) {
    struct xh_side s;
    struct h2m_conf_own own;
    struct h2m m;
    struct h2_req r;
    struct h2_field f[2];
    const struct h2m_cb cb = { .out = cap_out };
    uint16_t slot;
    char name[160];
    snprintf(name, sizeof name, "%s: the side", what);
    check(name, 0, gr_side(&s, n));
    h2m_conf_of(&s.opts.h2, h2m_browser(s.browser), &own);
    g_out_n = 0;
    if (h2m_start_conf(&m, &cb, &own.c)) exit(2);
    snprintf(name, sizeof name, "%s: preface", what);
    if (start) check_hex(name, start, g_out, g_out_n);
    for (int i = 0; i < (second ? 2 : 1); i++) {
        g_out_n = 0;
        gr_request(&s, &r, f);
        if (h2m_open(&m, &r, &slot)) exit(2);
        snprintf(name, sizeof name, "%s: request %d", what, i + 1);
        if (i || req) check_hex(name, i ? second : req, g_out, g_out_n);
    }
    h2m_free(&m);
}

static void t_vectors(void) {
    struct tr_node n = node_of("192.0.2.7", "tls", "sni.example");
    n.fp = "chrome";
    vec("tls chrome", &n, GR_CR_START, GR_TLS, NULL);
    n.fp = "firefox";
    vec("tls firefox", &n, GR_FF_START, GR_TLS_FF, NULL);
    n.fp = "chrome";
    n.security = "reality";
    vec("reality: host and port, not the name", &n, GR_CR_START, GR_REALITY, NULL);
    n.host = "node.example";
    vec("reality domain", &n, NULL, GR_REALITY_DOMAIN, NULL);
    n.host = "192.0.2.7";
    n.port = 443;
    vec("reality 443", &n, NULL, GR_REALITY_443, NULL);
    n.port = 8443;
    n.http_host = "Auth.example:99";
    n.mode = "multi";
    vec("authority and multi", &n, NULL, GR_AUTHORITY, NULL);
    n = node_of("192.0.2.7", "none", "");
    n.fp = "firefox";
    vec("h2c", &n, GR_CR_START, GR_H2C, NULL);
    n.host = "2001:db8::7";
    vec("h2c ipv6", &n, NULL, GR_H2C_IP6, NULL);
    n.host = "node.example";
    vec("h2c domain", &n, NULL, GR_H2C_DOMAIN, NULL);
    n = node_of("node.example", "tls", "");
    vec("tls domain without a name", &n, NULL, GR_TLS_DOMAIN_NO_SNI, NULL);
    n.host = "192.0.2.7";
    n.port = 443;
    vec("tls address without a name", &n, NULL, GR_TLS_IP_NO_SNI, NULL);
    n = node_of("192.0.2.7", "tls", "s");
    vec("two flows", &n, NULL, GR_TWO_FIRST, GR_TWO_SECOND);
    n.fp = "firefox";
    vec("two flows, firefox", &n, NULL, NULL, GR_TWO_SECOND_FF);
    n.fp = "chrome";
    n.headers = "User-Agent: grpc-go/1.0\n";
    vec("own user agent", &n, NULL, GR_UA_OWN, NULL);
    n.fp = "firefox";
    vec("own user agent, firefox", &n, NULL, GR_UA_OWN_FF, NULL);
    n.fp = "chrome";
    n.headers = "User-Agent: golang\n";
    vec("user agent golang", &n, NULL, GR_UA_GOLANG, NULL);
    n.headers = "User-Agent: firefox\n";
    vec("user agent firefox", &n, NULL, GR_UA_FIREFOX, NULL);
    n.headers = "";
    n.grpc_win = 100000;
    vec("window chrome", &n, GR_CR_START_100000, GR_TWO_FIRST, NULL);
    n.fp = "firefox";
    vec("window firefox", &n, GR_FF_START_100000, GR_FF_100000, NULL);
}

static void t_paths(void) {
    static const struct { const char *service, *gun, *multi; } P[] = {
        { "", "//Tun", "//TunMulti" },
        { "/Foo", "//Foo", "//Foo" },
        { "/a/One", "/a/One", "/a/One" },
        { "/a b/c,d/E!|F$&+=:@;", "/a%20b/c%2Cd/E%21", "/a%20b/c%2Cd/F$&+=:@%3B" },
        { "a/b?c", "/a%2Fb%3Fc/Tun", "/a%2Fb%3Fc/TunMulti" },
        { "/hello /world!/a|b", "/hello%20/world%21/a", "/hello%20/world%21/b" },
        { "tun\\_serv!ice", "/tun%5C_serv%21ice/Tun", "/tun%5C_serv%21ice/TunMulti" },
        { "\xd0\xb6-_.~", "/%D0%B6-_.~/Tun", "/%D0%B6-_.~/TunMulti" },
    };
    struct xh_side s;
    char what[120];
    for (size_t i = 0; i < sizeof P / sizeof *P; i++)
        for (int multi = 0; multi < 2; multi++) {
            struct tr_node n = node_of("192.0.2.7", "tls", "s");
            n.service = P[i].service;
            n.mode = multi ? "multi" : "gun";
            const char *want = multi ? P[i].multi : P[i].gun;
            snprintf(what, sizeof what, "path of \"%s\", %s", P[i].service, n.mode);
            int ok = !gr_side(&s, &n) && !strcmp(s.base_path, want);
            check(what, 1, ok);
            if (!ok) printf("    want %s\n    got  %s\n", want, s.base_path);
        }
    char big[101];
    memset(big, '%', 100);
    big[100] = '\0';
    struct tr_node n = node_of("192.0.2.7", "tls", "s");
    n.service = big;
    check("path: one that does not fit is refused, not cut", H2_ETOOBIG, gr_side(&s, &n));
}

static void t_options(void) {
    struct xh_side s;
    struct tr_node n = node_of("192.0.2.7", "tls", "s");
    gr_side(&s, &n);
    check("options: no PING of its own", 1, s.opts.h2.ping_ns < 0);
    check("options: one connection at a time", 1, s.opts.xmux.max_conns.from == 1 && s.opts.xmux.max_conns.to == 1);
    struct xm_cfg eff;
    xm_cfg_effective(&s.opts.xmux, &eff);
    check("options: the pool's own defaults do not apply", 1,
          eff.max_conns.from == 1 && eff.max_conns.to == 1 && !eff.h_reqs.to && !eff.h_secs.to);
    n.grpc_ping = 60;
    n.grpc_wait = 7;
    gr_side(&s, &n);
    struct xconn *x = xconn_new(&n, 0, 0);
    if (!x) exit(2);
    xconn_params(x, &s.opts.h2);
    check("options: idle_timeout is the PING period", 60000, (long)x->keepalive_ms);
    check("options: health_check_timeout is its wait", 7000, (long)x->ping_wait_ms);
    xconn_free(x);
}

static void t_big_write(void) {
    static unsigned char d[20000], body[20024], b[21000], w[21000];
    struct transport t;
    struct tr_node n = node_of("127.0.0.1", "none", "");
    for (size_t i = 0; i < sizeof d; i++) d[i] = (unsigned char)(i * 7 + i / 251);
    size_t at = 0;
    at += unhex("0000002003" "0a8040", body + at, 8);
    memcpy(body + at, d, 8192);
    at += 8192;
    at += unhex("0000002003" "0a8040", body + at, 8);
    memcpy(body + at, d + 8192, 8192);
    at += 8192;
    at += unhex("0000000e23" "0aa01c", body + at, 8);
    memcpy(body + at, d + 16384, 3616);
    size_t wn = unhex("003ff7000000000001", w, 9);
    memcpy(w + wn, body, 16375);
    wn += 16375;
    wn += unhex("000e41000000000001", w + wn, 9);
    memcpy(w + wn, body + 16375, 3649);
    wn += 3649;
    check("20000 bytes: opens", 0, open_flow(&t, &n));
    drain(&t);
    check("20000 bytes: one write", 0, transport_write(&t, d, sizeof d));
    size_t got = srv_recv(b, wn, sizeof b);
    check("20000 bytes: three messages in two frames", 1, got == wn && !memcmp(b, w, wn));
    transport_close(&t);
}

static void t_room(void) {
    static unsigned char d[65472], b[70000];
    struct transport t;
    struct tr_node n = node_of("127.0.0.1", "none", "");
    check("room: opens", 0, open_flow(&t, &n));
    drain(&t);
    check("room: a window of 65535 in bytes of data", 65471, transport_room(&t));
    check("room: a byte more is refused whole", H2_EWINDOW, transport_write(&t, d, 65472));
    check("room:   and nothing of it left", 0, (long)srv_recv(b, 0, sizeof b));
    check("room: what it promises goes", 0, transport_write(&t, d, 65471));
    check("room:   all of the window", 65535 + 5 * 9, (long)srv_recv(b, 65535 + 5 * 9, sizeof b));
    check("room: then none", 0, transport_room(&t));
    check("room: and one byte is refused", H2_EWINDOW, transport_write(&t, d, 1));
    transport_close(&t);
}

static void t_unwrap(void) {
    static const char in[] = "0000000009" "0a03616263" "0a026465" "0000000000" "00deadbeef" "0a00" "0a830078797a";
    unsigned char w[64];
    size_t n = unhex(in, w, sizeof w);
    int bad = 0;
    for (size_t step = 1; step <= n; step++) {
        struct grpc_de de = { 0 };
        unsigned char out[64], piece[64];
        size_t o = 0;
        for (size_t at = 0; at < n; at += step) {
            size_t k = n - at < step ? n - at : step, got = 0;
            memcpy(piece, w + at, k);
            if (gr_unwrap(&de, piece, k, &got)) bad++;
            memcpy(out + o, piece, got);
            o += got;
        }
        if (o != 8 || memcmp(out, "abcdexyz", 8)) bad++;
    }
    check("unwrap: the same data whatever the cut", 0, bad);
    static const char *const no[] = { "01", "12", "0a0161" "7a", "0affffffffffffffffff02" };
    for (size_t i = 0; i < sizeof no / sizeof *no; i++) {
        struct grpc_de de = { 0 };
        size_t got;
        n = unhex(no[i], w, sizeof w);
        check("unwrap: any other byte is an error", TR_EGRPC, gr_unwrap(&de, w, n, &got));
    }
    struct grpc_de de = { 0 };
    size_t got;
    n = unhex("0affffffffffffffffff01" "61", w, sizeof w);
    check("unwrap: a length of 64 bits is taken", 0, gr_unwrap(&de, w, n, &got));
    check("unwrap:   with its first byte", 1, (long)got);
}

#define GSTATUS "400b677270632d737461747573"
#define RST(code) "000004030000000001" "000000" code

static void answer(const char *what, const char *srv, int want_rc, const char *text, const char *wire,
                   const char *closing) {
    struct transport t;
    struct tr_node n = node_of("127.0.0.1", "none", "");
    unsigned char b[TRANSPORT_MIN_READ_CAP];
    char name[160];
    size_t got;
    if (open_flow(&t, &n)) exit(2);
    drain(&t);
    srv_send(srv);
    snprintf(name, sizeof name, "%s: the read says so", what);
    check(name, want_rc, read_until(&t, b, 1, &got));
    snprintf(name, sizeof name, "%s: in words", what);
    check(name, 0, strcmp(text, transport_strerror(want_rc)));
    size_t k = srv_recv(b, 22, sizeof b);
    snprintf(name, sizeof name, "%s: the stream is reset", what);
    check_hex(name, wire, b, k);
    transport_close(&t);
    snprintf(name, sizeof name, "%s: what closing adds", what);
    k = srv_recv(b, strlen(closing) / 2, sizeof b);
    check_hex(name, closing, b, k);
}

static void t_answers(void) {
    answer("502", SRV_SETTINGS "000005010400000001" "4803353032", H2_ESTATUS,
           "server answered 502 instead of 200", CLI_ACK RST("08"), "");
    answer("grpc-status 12", SRV_SETTINGS "000011010400000001" "88" GSTATUS "023132", H2_EGRPCST,
           "server answered grpc-status 12", CLI_ACK RST("08"), "");
    answer("grpc-status 12 that ends the stream", SRV_SETTINGS "000011010500000001" "88" GSTATUS "023132",
           H2_EGRPCST, "server answered grpc-status 12", CLI_ACK RST("00"), "");
    answer("a message of another shape", SRV_SETTINGS SRV_200 "000001000000000001" "12", TR_EGRPC,
           "unexpected gRPC stream format", CLI_ACK, "000000000100000001");
}

static void t_taken(void) {
    struct transport t;
    struct tr_node n = node_of("127.0.0.1", "none", "");
    unsigned char b[TRANSPORT_MIN_READ_CAP];
    size_t got;
    if (open_flow(&t, &n)) exit(2);
    drain(&t);
    srv_send(SRV_SETTINGS "000010010400000001" "88" GSTATUS "0130" SRV_ABC
             "000010010500000001" GSTATUS "023132");
    check("grpc-status 0: taken", 0, read_until(&t, b, 3, &got));
    check("grpc-status 0: the data", 0, got == 3 ? memcmp(b, "abc", 3) : -1);
    check("trailers: the end of the stream, whatever they say", H2_ERESET, read_until(&t, b, 1, &got));
    transport_close(&t);
}

static int start_alpn(const char *security, const char *alpn) {
    struct tr_node n = node_of("192.0.2.7", security, "s");
    int sv[2];
    struct xconn *x = xconn_new(&n, 0, 0);
    if (!x || socketpair(AF_UNIX, SOCK_STREAM, 0, sv)) exit(2);
    x->link.fd = sv[0];
    snprintf(x->link.tls.alpn, sizeof x->link.tls.alpn, "%s", alpn);
    g_tls_n = 0;
    int rc = xconn_start(x);
    xconn_free(x);
    close(sv[1]);
    return rc;
}

static void t_alpn(void) {
    check("alpn: h2", 0, start_alpn("tls", "h2"));
    check_hex("alpn:   and the preface is sent", GR_CR_START, g_tls, g_tls_n);
    check("alpn: a server that names nothing is taken", 0, start_alpn("tls", ""));
    check_hex("alpn:   with HTTP/2 too", GR_CR_START, g_tls, g_tls_n);
    check("alpn: http/1.1 is refused", TR_ENOH2, start_alpn("tls", "http/1.1"));
    check("alpn:   before anything is sent", 0, (long)g_tls_n);
}

int main(void) {
    listen_on();
    t_flow_on_the_wire();
    t_headers_with_first_data();
    t_vectors();
    t_paths();
    t_options();
    t_big_write();
    t_room();
    t_unwrap();
    t_answers();
    t_taken();
    t_alpn();
    printf(fails ? "\ngrpcmatch: %d FAILED\n" : "\ngrpcmatch: all checks passed\n", fails);
    return fails ? 1 : 0;
}
