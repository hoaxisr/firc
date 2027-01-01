#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "unit.h"
#include "h1ref.h"
#include "h2mux.h"
#include "h1mux.h"
#include "wrapday.h"

struct rec {
    struct h2m *m;
    char sent[65536], recs[128], log[4096], body[4096];
    size_t sent_n, recs_n, log_n, body_n;
    size_t rec_from;
    int reset_on_status;
};

static int r_out(void *ctx, const unsigned char *d, size_t n, unsigned flags) {
    struct rec *r = ctx;
    if (r->sent_n + n >= sizeof r->sent) return H2_EIO;
    memcpy(r->sent + r->sent_n, d, n);
    r->sent_n += n;
    r->sent[r->sent_n] = '\0';
    if (flags & H2M_END) {
        int k = snprintf(r->recs + r->recs_n, sizeof r->recs - r->recs_n, "%zu ", r->sent_n - r->rec_from);
        if (k > 0 && (size_t)k < sizeof r->recs - r->recs_n) r->recs_n += (size_t)k;
        r->rec_from = r->sent_n;
    }
    return 0;
}

static void r_log(struct rec *r, const char *f, long v) {
    int k = snprintf(r->log + r->log_n, sizeof r->log - r->log_n, f, v);
    if (k > 0 && (size_t)k < sizeof r->log - r->log_n) r->log_n += (size_t)k;
}

static void r_data(void *ctx, uint16_t slot, const unsigned char *d, size_t n) {
    struct rec *r = ctx;
    (void)slot;
    for (size_t i = 0; i < n && r->body_n + 1 < sizeof r->body; i++) r->body[r->body_n++] = (char)d[i];
    r->body[r->body_n] = '\0';
}

static void r_status(void *ctx, uint16_t slot, int status) {
    struct rec *r = ctx;
    (void)slot;
    r_log(r, "S%ld ", status);
    if (r->reset_on_status) h2m_reset(r->m, 0, 8);
}

static void r_end(void *ctx, uint16_t slot, int code, const struct h2m_in *in) {
    (void)slot;
    (void)in;
    r_log(ctx, "E%ld ", code);
}

static void r_goaway(void *ctx, uint32_t last, uint32_t code) {
    (void)code;
    r_log(ctx, "G%ld ", (long)last);
}

static struct h2m g_m;
static struct rec g_r;

static void begin_as(const struct h2m_conf *c) {
    h2m_free(&g_m);
    memset(&g_r, 0, sizeof g_r);
    g_r.m = &g_m;
    struct h2m_cb cb = { &g_r, r_out, r_data, r_status, r_end, r_goaway, NULL, NULL, NULL, NULL, NULL };
    if (h1m_start(&g_m, &cb, c)) check("start", 0, 1);
}

static void begin(void) { begin_as(&H2M_CHROMIUM); }

static void clear(void) {
    g_r.sent_n = g_r.recs_n = g_r.log_n = g_r.body_n = g_r.rec_from = 0;
    g_r.sent[0] = g_r.recs[0] = g_r.log[0] = g_r.body[0] = '\0';
}

static int open_r(const struct h2_req *r) {
    uint16_t slot = 9;
    int rc = h2m_open(&g_m, r, &slot);
    return rc ? rc : slot;
}

#define REFERER { "Referer", "http://h.example/p/?x_padding=XXX" }

static void t_requests(void) {
    static const struct { const char *name; int look; const char *ua, *get, *one, *pkt; } L[] = {
        { "chrome", H2L_CHROME, NULL, REF_GET_CHROME, REF_ONE_CHROME, REF_PKT_CHROME },
        { "edge", H2L_EDGE, NULL, REF_GET_EDGE, REF_ONE_EDGE, REF_PKT_EDGE },
        { "firefox", H2L_FIREFOX, NULL, REF_GET_FIREFOX, REF_ONE_FIREFOX, REF_PKT_FIREFOX },
        { "safari", H2L_SAFARI, NULL, REF_GET_SAFARI, REF_ONE_SAFARI, REF_PKT_SAFARI },
        { "curl", H2L_CURL, NULL, REF_GET_CURL, REF_ONE_CURL, REF_PKT_CURL },
        { "golang", H2L_GOLANG, NULL, REF_GET_GOLANG, REF_ONE_GOLANG, REF_PKT_GOLANG },
        { "own", H2L_NONE, "custom/1", REF_GET_CUSTOM, REF_ONE_CUSTOM, REF_PKT_CUSTOM },
    };
    for (size_t i = 0; i < sizeof L / sizeof *L; i++) {
        struct h2_field f[2] = { REFERER, { "User-Agent", L[i].ua } };
        struct h2_req r = { .authority = "h.example", .path = "/p/SID", .method = "GET", .fields = f,
                            .fields_n = L[i].ua ? 2 : 1, .end_stream = 1, .look = L[i].look };
        char what[64];
        begin();
        snprintf(what, sizeof what, "%s: GET", L[i].name);
        check(what, 0, open_r(&r));
        check_str(what, L[i].get, g_r.sent);
        begin();
        r.method = "POST";
        r.content_type = "application/grpc";
        r.end_stream = 0;
        r.body_len = -1;
        snprintf(what, sizeof what, "%s: streamed POST", L[i].name);
        check(what, 0, open_r(&r));
        check_str(what, L[i].one, g_r.sent);
        begin();
        r.path = "/p/SID/7";
        r.content_type = NULL;
        r.body_len = 5;
        r.packet = 1;
        snprintf(what, sizeof what, "%s: packet POST", L[i].name);
        check(what, 0, open_r(&r));
        check(what, 0, h2m_send(&g_m, 0, (const unsigned char *)"hello", 5, 1));
        check_str(what, L[i].pkt, g_r.sent);
    }
}

static void t_firefox_conf(void) {
    static const struct h2_field f[2] = { REFERER, { "TE", "gzip" } };
    struct h2_req r = { .authority = "h.example", .path = "/p/SID", .method = "GET", .fields = f, .fields_n = 1,
                        .end_stream = 1, .look = H2L_FIREFOX };
    begin_as(&H2M_FIREFOX);
    check("firefox over h1", 0, open_r(&r));
    check_str("firefox over h1: no te of its own", REF_GET_FIREFOX, g_r.sent);
    r.fields_n = 2;
    begin_as(&H2M_FIREFOX);
    check("firefox over h1, the user's te", 0, open_r(&r));
    check("firefox over h1: the user's te stays", 1, strstr(g_r.sent, "\r\nTe: gzip\r\n") != NULL);
}

static void t_data_in_headers(void) {
    static const struct h2_field ck[] = { REFERER, { "cookie", "x_data_0=aGVsbG8gd29ybGQ" }, { "cookie", "x_session=SID" } };
    static const struct h2_field hd[] = { REFERER, { "x-data-0", "aGVsbG8gd29ybGQ" } };
    struct h2_req r = { .authority = "h.example", .path = "/p/7", .method = "POST", .fields = ck, .fields_n = 3,
                        .end_stream = 1, .packet = 1 };
    begin();
    check("data in cookies", 0, open_r(&r));
    check_str("data in cookies", REF_PKT_COOKIE, g_r.sent);
    r.path = "/p/SID/7";
    r.fields = hd;
    r.fields_n = 2;
    begin();
    check("data in headers", 0, open_r(&r));
    check_str("data in headers", REF_PKT_HEADER, g_r.sent);
    r.method = "GET";
    begin();
    check("data in headers of a GET", 0, open_r(&r));
    check_str("data in headers of a GET", REF_PKT_HEADER_GET, g_r.sent);
    static const struct h2_field one[] = { REFERER };
    struct h2_req p = { .authority = "h.example", .path = "/p/SID", .method = "PUT", .fields = one, .fields_n = 1, .body_len = -1 };
    begin();
    check("streamed PUT without grpc", 0, open_r(&p));
    check_str("streamed PUT without grpc", REF_ONE_PUT, g_r.sent);
}

static void t_own_gzip_and_range(void) {
    static const struct h2_field own[] = { { "Accept-Encoding", "br" }, REFERER };
    static const struct h2_field rg[] = { { "Range", "x" }, REFERER };
    struct h2_req r = { .authority = "h", .path = "/", .method = "GET", .fields = own, .fields_n = 2, .end_stream = 1,
                        .look = H2L_GOLANG };
    begin();
    check("own accept-encoding", 0, open_r(&r));
    check_str("own accept-encoding is sorted in, no gzip",
              "GET / HTTP/1.1\r\nHost: h\r\nUser-Agent: Go-http-client/1.1\r\nAccept-Encoding: br\r\n"
              "Referer: http://h.example/p/?x_padding=XXX\r\nConnection: close\r\n\r\n", g_r.sent);
    r.fields = rg;
    begin();
    check("range", 0, open_r(&r));
    check_str("a range asks for no gzip",
              "GET / HTTP/1.1\r\nHost: h\r\nUser-Agent: Go-http-client/1.1\r\nRange: x\r\n"
              "Referer: http://h.example/p/?x_padding=XXX\r\nConnection: close\r\n\r\n", g_r.sent);
}

static const struct h2_req GET = { .authority = "h", .path = "/", .method = "GET", .end_stream = 1, .look = H2L_GOLANG };
static const struct h2_req ONE = { .authority = "h", .path = "/", .method = "POST", .body_len = -1, .look = H2L_GOLANG };
static const struct h2_req PKT = { .authority = "h", .path = "/", .method = "POST", .body_len = 5, .packet = 1, .look = H2L_GOLANG };

static void t_bodies(void) {
    begin();
    check("chunks: open", 0, open_r(&ONE));
    size_t head = g_r.sent_n;
    char want[64];
    snprintf(want, sizeof want, "%zu ", head);
    check_str("chunks: the head is a record of its own", want, g_r.recs);
    clear();
    check("chunks: begin", 0, h2m_send_begin(&g_m, 0, 17, 0));
    check("chunks: first part", 0, h2m_send_put(&g_m, (const unsigned char *)"01234567", 8));
    check("chunks: the rest", 0, h2m_send_put(&g_m, (const unsigned char *)"89abcdefg", 9));
    check_str("chunks: one chunk", "11\r\n0123456789abcdefg\r\n", g_r.sent);
    check_str("chunks: one record", "23 ", g_r.recs);
    clear();
    check("chunks: with the end", 0, h2m_send(&g_m, 0, (const unsigned char *)"hello", 5, 1));
    check_str("chunks: the last one follows", "5\r\nhello\r\n0\r\n\r\n", g_r.sent);
    check_str("chunks: in one record", "15 ", g_r.recs);
    check("chunks: nothing after the end", H2_EPROTO, h2m_send(&g_m, 0, (const unsigned char *)"x", 1, 0));
    begin();
    open_r(&ONE);
    clear();
    check("chunks: a bare end", 0, h2m_send(&g_m, 0, NULL, 0, 1));
    check_str("chunks: a bare end", "0\r\n\r\n", g_r.sent);
    begin();
    check("known: open", 0, open_r(&PKT));
    check_str("known: the head waits for the body", "", g_r.recs);
    head = g_r.sent_n;
    check("known: more than announced", H2_EPROTO, h2m_send(&g_m, 0, (const unsigned char *)"123456", 6, 1));
    check("known: an end too early", H2_EPROTO, h2m_send(&g_m, 0, (const unsigned char *)"1234", 4, 1));
    check("known: a part", 0, h2m_send(&g_m, 0, (const unsigned char *)"he", 2, 0));
    snprintf(want, sizeof want, "%zu ", head + 2);
    check_str("known: head and first bytes are one record", want, g_r.recs);
    check("known: the rest", 0, h2m_send(&g_m, 0, (const unsigned char *)"llo", 3, 1));
    check_str("known: bytes as they are", "hello", g_r.sent + head);
    struct h2_req none = PKT;
    none.body_len = 0;
    begin();
    check("empty body: open", 0, open_r(&none));
    check("empty body: length 0", 1, strstr(g_r.sent, "\r\nContent-Length: 0\r\n") != NULL);
    check("empty body: a record", 1, g_r.recs_n > 0);
    check("empty body: end", 0, h2m_send(&g_m, 0, NULL, 0, 1));
}

static void t_chunks_fit_records(void) {
    static unsigned char b[40000];
    memset(b, 'x', sizeof b);
    begin();
    open_r(&ONE);
    clear();
    check("long write: begin", 0, h2m_send_begin(&g_m, 0, sizeof b, 1));
    check("long write: first part", 0, h2m_send_put(&g_m, b, 10000));
    check("long write: the rest", 0, h2m_send_put(&g_m, b, 30000));
    check_str("long write: a chunk with its frame fills a record", "16384 16384 7261 ", g_r.recs);
    check("long write: first chunk", 0, memcmp(g_r.sent, "3ff8\r\nxx", 8));
    check("long write: second chunk", 0, memcmp(g_r.sent + 16382, "\r\n3ff8\r\nxx", 10));
    check("long write: last chunk", 0, memcmp(g_r.sent + 32766, "\r\n1c50\r\nxx", 10));
    check_str("long write: its end", "xx\r\n0\r\n\r\n", g_r.sent + g_r.sent_n - 9);
}

static void t_windows(void) {
    begin();
    check("windows: one request", 1, (long)h2m_cap(&g_m));
    check("windows: no stream, no room", 0, h2m_room(&g_m, 0));
    open_r(&ONE);
    check("windows: open", 1 << 30, h2m_room(&g_m, 0));
    unsigned char b[1000] = { 0 };
    for (int i = 0; i < 50; i++) h2m_send(&g_m, 0, b, sizeof b, 0);
    check("windows: sending takes nothing", 1 << 30, h2m_room(&g_m, 0));
    check("windows: nor from the link", 1 << 30, h2m_conn_room(&g_m));
    uint16_t s;
    check("windows: a second request waits", H2_EFULL, h2m_open(&g_m, &GET, &s));
    check("windows: header limit unnamed", 8192, (long)h2m_header_budget(&g_m, 0));
    check("windows: header limit named", 4096, (long)h2m_header_budget(&g_m, 4096));
    clear();
    h2m_consumed(&g_m, 0, NULL, 100000, 1);
    h2m_conn_refund(&g_m, 100000);
    h2m_hold(&g_m, 1);
    check("windows: ping", 0, h2m_ping(&g_m, b));
    check("windows: raise", 0, h2m_raise(&g_m, 0, 5));
    check("windows: flush", 0, (long)h2m_stream_flush(&g_m, 0, NULL));
    check("windows: no frame of HTTP/2 goes out", 0, (long)g_r.sent_n);
    check("windows: no ping waits", 0, g_m.ping_out);
}

struct ans { const char *name, *in, *log, *body; int rc; unsigned answered; int eof; };

static const struct ans ANS[] = {
    { "length", "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", "S200 E0 ", "hello", 0, 1, 0 },
    { "length 0", "HTTP/1.1 200 OK\r\ncontent-length:0\r\n\r\n", "S200 E0 ", "", 0, 1, 0 },
    { "short of the length", "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nhello", "S200 ", "hello", 0, 0, 0 },
    { "chunked", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\nA;x=\"1\"\r\n0123456789\r\n0\r\n\r\n",
      "S200 E0 ", "hello0123456789", 0, 1, 0 },
    { "chunked with trailers", "HTTP/1.1 200 OK\r\ntransfer-encoding: Chunked \r\n\r\n1 \r\na\r\n00\r\nX: 1\r\nY: 2\r\n\r\n",
      "S200 E0 ", "a", 0, 1, 0 },
    { "chunked beats the length", "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n0\r\n\r\n",
      "S200 E0 ", "ab", 0, 1, 0 },
    { "until close", "HTTP/1.1 200 OK\r\nServer: x\r\n\r\nabc", "G1 S200 ", "abc", 0, 0, 1 },
    { "connection close", "HTTP/1.1 200 OK\r\nConnection: Keep-Alive, Close\r\nContent-Length: 2\r\n\r\nok", "G1 S200 E0 ", "ok", 0, 1, 0 },
    { "HTTP/1.0", "HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok", "G1 S200 E0 ", "ok", 0, 1, 0 },
    { "a status without words", "HTTP/1.1 200\r\nContent-Length: 0\r\n\r\n", "S200 E0 ", "", 0, 1, 0 },
    { "100 first", "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nContent-Length: 9\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nz",
      "S200 E0 ", "z", 0, 1, 0 },
    { "204", "HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n", "S204 E0 ", "", 0, 1, 0 },
    { "304", "HTTP/1.1 304 Not Modified\r\nContent-Length: 70\r\n\r\n", "S304 E0 ", "", 0, 1, 0 },
    { "404 with a page", "HTTP/1.1 404 Not Found\r\nContent-Length: 3\r\n\r\nno!", "S404 E0 ", "no!", 0, 1, 0 },
    { "bare line feeds", "HTTP/1.1 200 OK\nContent-Length: 1\n\nq", "S200 E0 ", "q", 0, 1, 0 },
    { "the same length twice", "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nq", "S200 E0 ", "q", 0, 1, 0 },
    { "two lengths", "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nq", "", "", H2_EPROTO, 0, 0 },
    { "a length of letters", "HTTP/1.1 200 OK\r\nContent-Length: 1x\r\n\r\nq", "", "", H2_EPROTO, 0, 0 },
    { "a negative length", "HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\nq", "", "", H2_EPROTO, 0, 0 },
    { "an empty length", "HTTP/1.1 200 OK\r\nContent-Length:\r\n\r\nq", "", "", H2_EPROTO, 0, 0 },
    { "a length past 63 bits", "HTTP/1.1 200 OK\r\nContent-Length: 9223372036854775808\r\n\r\nq", "", "", H2_EPROTO, 0, 0 },
    { "the largest length", "HTTP/1.1 200 OK\r\nContent-Length: 9223372036854775807\r\n\r\nq", "S200 ", "q", 0, 0, 0 },
    { "a coding we lack", "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\nq", "", "", H2_EPROTO, 0, 0 },
    { "a chunk size of letters", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n", "S200 ", "", H2_EPROTO, 0, 0 },
    { "an empty chunk size", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\r\n", "S200 ", "", H2_EPROTO, 0, 0 },
    { "a chunk size past 63 bits", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n8000000000000000\r\n", "S200 ", "", H2_EPROTO, 0, 0 },
    { "a chunk longer than said", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nab\r\n", "S200 ", "a", H2_EPROTO, 0, 0 },
    { "HTTP/2 instead", "HTTP/2 200\r\n\r\n", "", "", H2_EPROTO, 0, 0 },
    { "no HTTP", "SSH-2.0-x\r\n", "", "", H2_EPROTO, 0, 0 },
    { "a status of two digits", "HTTP/1.1 20 OK\r\n\r\n", "", "", H2_EPROTO, 0, 0 },
    { "a status of four digits", "HTTP/1.1 2000 OK\r\n\r\n", "", "", H2_EPROTO, 0, 0 },
    { "bytes past the answer", "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nqq", "S200 E0 ", "q", H2_EPROTO, 1, 0 },
    { "bytes past the last answer", "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 1\r\n\r\nqq", "G1 S200 E0 ", "q", 0, 1, 0 },
    { "101", "HTTP/1.1 101 Switching\r\n\r\nabc", "G1 S101 ", "abc", 0, 0, 1 },
};

static void answer(const struct ans *a, size_t cut, int bytes) {
    size_t n = strlen(a->in);
    begin();
    open_r(&GET);
    clear();
    int rc = 0;
    if (bytes) {
        for (size_t i = 0; i < n && !rc; i++) rc = h2m_feed(&g_m, (const unsigned char *)a->in + i, 1);
    } else {
        rc = h2m_feed(&g_m, (const unsigned char *)a->in, cut);
        if (!rc) rc = h2m_feed(&g_m, (const unsigned char *)a->in + cut, n - cut);
    }
    if (a->rc == rc && !strcmp(a->log, g_r.log) && !strcmp(a->body, g_r.body) && g_m.answered == a->answered) return;
    printf("     cut at %zu\n", bytes ? SIZE_MAX : cut);
    check(a->name, a->rc, rc);
    check_str(a->name, a->log, g_r.log);
    check_str(a->name, a->body, g_r.body);
    check(a->name, a->answered, (long)g_m.answered);
}

static void t_answers(void) {
    for (size_t i = 0; i < sizeof ANS / sizeof *ANS; i++) {
        const struct ans *a = &ANS[i];
        for (size_t cut = 0; cut <= strlen(a->in); cut++) answer(a, cut, 0);
        answer(a, 0, 1);
        check(a->name, a->eof, h2m_eof(&g_m));
        if (a->eof) check("  its end", 1, (long)g_m.answered);
    }
}

static void t_head_limit(void) {
    static char big[H1_HEAD_MAX + 64];
    int k = snprintf(big, sizeof big, "HTTP/1.1 200 OK\r\nX: ");
    memset(big + k, 'a', sizeof big - (size_t)k);
    begin();
    open_r(&GET);
    check("head limit: up to it", 0, h2m_feed(&g_m, (const unsigned char *)big, H1_HEAD_MAX));
    check("head limit: one more", H2_ETOOBIG, h2m_feed(&g_m, (const unsigned char *)"a", 1));
}

static void t_long_framing_line(void) {
    static const char *const NAME[] = { "Content-Length", "transfer-encoding" }, *const VALUE[] = { "1", "chunked" };
    char in[512];
    for (int i = 0; i < 2; i++) {
        snprintf(in, sizeof in, "HTTP/1.1 200 OK\r\n%s: %-200s\r\n\r\n", NAME[i], VALUE[i]);
        begin();
        open_r(&GET);
        check(NAME[i], H2_EPROTO, h2m_feed(&g_m, (const unsigned char *)in, strlen(in)));
    }
}

static void t_long_connection_line(void) {
    char in[512];
    snprintf(in, sizeof in, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: %-200s, close\r\n\r\n", "Upgrade");
    begin();
    open_r(&GET);
    clear();
    check("a long Connection line: taken", 0, h2m_feed(&g_m, (const unsigned char *)in, strlen(in)));
    check_str("a long Connection line: the link closes", "G1 S200 E0 ", g_r.log);
}

static void t_second_request(void) {
    static const char OK[] = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    begin();
    for (unsigned i = 0; i < 3; i++) {
        clear();
        check("second request: open", 0, open_r(&PKT));
        check("second request: sid", 2 * (long)i + 1, (long)g_m.st[0].sid);
        check("second request: send", 0, h2m_send(&g_m, 0, (const unsigned char *)"hello", 5, 1));
        check("second request: unanswered", 1, (long)h2m_open_n(&g_m));
        check("second request: answer", 0, h2m_feed(&g_m, (const unsigned char *)OK, sizeof OK - 1));
        check_str("second request: log", "S200 E0 ", g_r.log);
        check("second request: free", 0, (long)h2m_open_n(&g_m));
        check("second request: count", (long)i + 1, (long)g_m.answered);
    }
    check("idle: a byte out of the blue", H2_EPROTO, h2m_feed(&g_m, (const unsigned char *)"H", 1));
}

static void t_early_answer(void) {
    static const char OK[] = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    begin();
    open_r(&PKT);
    h2m_send(&g_m, 0, (const unsigned char *)"he", 2, 0);
    clear();
    check("early answer: taken", 0, h2m_feed(&g_m, (const unsigned char *)OK, sizeof OK - 1));
    check_str("early answer: the link takes no more requests", "S200 G1 E0 ", g_r.log);
    check("early answer: the rest is refused", H2_ERESET, h2m_send(&g_m, 0, (const unsigned char *)"llo", 3, 1));
    uint16_t s;
    check("early answer: no new request", H2_ERESET, h2m_open(&g_m, &PKT, &s));
}

static void t_reset(void) {
    begin();
    open_r(&ONE);
    h2m_send(&g_m, 0, (const unsigned char *)"hello", 5, 0);
    clear();
    check("reset: an open body", 0, h2m_reset(&g_m, 0, 8));
    check_str("reset: ends with the last chunk", "0\r\n\r\n", g_r.sent);
    check_str("reset: the link is over", "G1 ", g_r.log);
    check("reset: twice", H2_ERESET, h2m_reset(&g_m, 0, 8));
    check("reset: what still comes is dropped", 0, h2m_feed(&g_m, (const unsigned char *)"HTTP/1.1 200 OK\r\n\r\nabc", 22));
    check_str("reset: silently", "G1 ", g_r.log);
    begin();
    open_r(&ONE);
    h2m_send_begin(&g_m, 0, 5, 0);
    h2m_send_put(&g_m, (const unsigned char *)"he", 2);
    clear();
    check("reset: in a chunk", 0, h2m_reset(&g_m, 0, 8));
    check_str("reset: no last chunk inside a chunk", "", g_r.sent);
    begin();
    open_r(&GET);
    clear();
    check("reset: a GET", 0, h2m_reset(&g_m, 0, 8));
    check_str("reset: a GET writes nothing", "", g_r.sent);
    begin();
    open_r(&GET);
    clear();
    g_r.reset_on_status = 1;
    check("reset: from the status", 0, h2m_feed(&g_m, (const unsigned char *)"HTTP/1.1 404 No\r\nContent-Length: 2\r\n\r\nno", 41));
    check_str("reset: from the status", "S404 G1 ", g_r.log);
    check_str("reset: no body after it", "", g_r.body);
}

int main(void) {
    t_requests();
    t_firefox_conf();
    t_data_in_headers();
    t_own_gzip_and_range();
    t_bodies();
    t_chunks_fit_records();
    t_windows();
    t_answers();
    t_head_limit();
    t_long_framing_line();
    t_long_connection_line();
    t_second_request();
    t_early_answer();
    t_reset();
    h2m_free(&g_m);
    return unit_done("h1muxmatch");
}
