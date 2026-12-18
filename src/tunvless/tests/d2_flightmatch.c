#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "unit.h"
#include "firc/strategy.h"
#include "firc/strategy_requirements.h"
#include "desync2/d2.h"
#include "desync2/d2flight.h"
#include "desync2/d2registry.h"
#include "d2_testir.h"

#ifndef D2_TEST_FIXTURE_DIR
#define D2_TEST_FIXTURE_DIR "tests/fixtures"
#endif

static void check_ok(const char *what, int cond) {
    check(what, 1, cond ? 1 : 0);
}

/* Frozen golden TLS ClientHello (1 record, SNI www.example.com). */
static const uint8_t HELLO_WWW[82] = {
    0x16,0x03,0x03,0x00,0x4d,0x01,0x00,0x00,0x49,0x03,0x03,
    0xa0,0xa1,0xa2,0xa3,0xa4,0xa5,0xa6,0xa7,0xa8,0xa9,0xaa,0xab,
    0xac,0xad,0xae,0xaf,0xb0,0xb1,0xb2,0xb3,0xb4,0xb5,0xb6,0xb7,
    0xb8,0xb9,0xba,0xbb,0xbc,0xbd,0xbe,0xbf,
    0x00,0x00,0x02,0x13,0x01,0x01,0x00,
    0x00,0x1e,
    0x00,0x00,0x00,0x14,0x00,0x12,0x00,0x00,0x0f,
    0x77,0x77,0x77,0x2e,0x65,0x78,0x61,0x6d,0x70,0x6c,0x65,0x2e,0x63,0x6f,0x6d,
    0x00,0x0b,0x00,0x02,0x01,0x00
};

static uint8_t g_buf[131072];
static uint8_t g_buf2[131072];
static uint8_t g_buf3[131072];
static uint8_t g_colbuf[D2_FLIGHT_MAX];
static uint8_t g_body[70000];
static uint8_t g_out[256];
static uint8_t g_golden[256];
static uint8_t g_reasm[256];
static uint8_t g_payload[128];
static d2_flow_plan_t g_plan;
static d2_test_ir_t g_spec;

static void put16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xffu);
}

static void put24(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 16);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)(v & 0xffu);
}

/* Build a ClientHello handshake with optional SNI and padding extension. */
static size_t build_hello(uint8_t *hs, size_t cap, const char *host, int include_sni,
                          size_t pad_bytes) {
    uint8_t *body = g_body;
    size_t b = 0;
    if (host == NULL) { host = ""; }
    size_t host_len = strlen(host);
    body[b++] = 0x03;
    body[b++] = 0x03;
    for (size_t i = 0; i < 32; i++) { body[b++] = (uint8_t)(0x30u + i); }
    body[b++] = 0; /* session id length */
    body[b++] = 0x00; body[b++] = 0x02; body[b++] = 0x13; body[b++] = 0x01;
    body[b++] = 0x01; body[b++] = 0x00;
    size_t extlen_pos = b;
    body[b++] = 0; body[b++] = 0;
    size_t ext_start = b;
    if (include_sni) {
        size_t elen = 5u + host_len;
        body[b++] = 0x00; body[b++] = 0x00;
        put16(body + b, (uint16_t)elen); b += 2;
        put16(body + b, (uint16_t)(3u + host_len)); b += 2;
        body[b++] = 0x00; /* host_name */
        put16(body + b, (uint16_t)host_len); b += 2;
        memcpy(body + b, host, host_len); b += host_len;
    }
    if (pad_bytes > 0) {
        body[b++] = 0x00; body[b++] = 0x15;
        put16(body + b, (uint16_t)pad_bytes); b += 2;
        for (size_t i = 0; i < pad_bytes; i++) { body[b++] = (uint8_t)(i * 7u + 3u); }
    }
    put16(body + extlen_pos, (uint16_t)(b - ext_start));
    if (b + 4u > cap) { return 0; }
    hs[0] = 0x01;
    put24(hs + 1, (uint32_t)b);
    memcpy(hs + 4, body, b);
    return b + 4u;
}

static size_t append_record(uint8_t *out, size_t at, uint8_t minor, const uint8_t *payload,
                            size_t len) {
    out[at] = 0x16;
    out[at + 1] = 0x03;
    out[at + 2] = minor;
    put16(out + at + 3, (uint16_t)len);
    memcpy(out + at + 5, payload, len);
    return at + 5u + len;
}

static size_t wrap_chunks(uint8_t *out, uint8_t minor, const uint8_t *hs, size_t hs_len,
                          const size_t *chunks, size_t nchunks) {
    size_t at = 0, pos = 0;
    for (size_t i = 0; i < nchunks && pos < hs_len; i++) {
        size_t n = chunks[i];
        if (n > hs_len - pos) { n = hs_len - pos; }
        at = append_record(out, at, minor, hs + pos, n);
        pos += n;
    }
    if (pos < hs_len) { at = append_record(out, at, minor, hs + pos, hs_len - pos); }
    return at;
}

static void feed_chunks(d2_flight_collector_t *c, const uint8_t *data, size_t len,
                        const size_t *chunks, size_t nchunks, uint64_t t0,
                        enum d2_flight_status *last) {
    size_t pos = 0;
    for (size_t i = 0; i < nchunks && pos < len; i++) {
        size_t n = chunks[i];
        if (n > len - pos) { n = len - pos; }
        *last = d2_flight_feed(c, data + pos, n, t0);
        pos += n;
    }
    if (pos < len) { *last = d2_flight_feed(c, data + pos, len - pos, t0); }
}

static size_t sum_step_bytes(const d2_flow_plan_t *p) {
    size_t total = 0;
    for (uint32_t i = 0; i < p->step_count; i++) {
        total += p->steps[i].len + p->steps[i].literal_len;
    }
    return total;
}

static size_t materialize_plan(const d2_flow_plan_t *p, const uint8_t *input,
                               uint8_t *out, size_t cap) {
    size_t at = 0;
    for (uint32_t i = 0; i < p->step_count; i++) {
        const d2_step_t *s = &p->steps[i];
        if (s->literal_len > 0) {
            if (at + s->literal_len > cap) { return SIZE_MAX; }
            memcpy(out + at, s->literal, s->literal_len);
            at += s->literal_len;
        }
        if (s->len > 0) {
            if (at + s->len > cap) { return SIZE_MAX; }
            memcpy(out + at, input + s->offset, s->len);
            at += s->len;
        }
    }
    return at;
}

static bool load_fixture_view(const char *name, d2_registry_t *reg, d2_entry_view_t *view) {
    char path[1024];
    int n = snprintf(path, sizeof path, "%s/%s", D2_TEST_FIXTURE_DIR, name);
    if (n <= 0 || (size_t)n >= sizeof path) { return false; }
    FILE *f = fopen(path, "rb");
    if (f == NULL) { return false; }
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return false; }
    long sz = ftell(f);
    if (sz <= 0) { fclose(f); return false; }
    if (fseek(f, 0, SEEK_SET) != 0) { fclose(f); return false; }
    uint8_t *data = malloc((size_t)sz);
    if (data == NULL) { fclose(f); return false; }
    bool ok = fread(data, 1u, (size_t)sz, f) == (size_t)sz;
    fclose(f);
    firc_strategy_error_t err;
    bool loaded = ok &&
                  d2_registry_load_bytes(data, (size_t)sz, D2_REGISTRY_GRANT_NONE, NULL, reg,
                                         &err) == FIRC_OK;
    free(data);
    if (!loaded) { return false; }
    bool found = false;
    for (size_t i = 0; i < d2_registry_count(reg); i++) {
        const firc_snapshot_entry_t *e = d2_registry_entry(reg, i);
        if (e != NULL && e->source == FIRC_SOURCE_EXTERNAL_D2) {
            found = d2_registry_view_at(reg, i, view);
            break;
        }
    }
    if (!found) { d2_registry_free(reg); }
    return found;
}

static void test_collector_tls(void) {
    d2_flight_collector_t c;
    check_ok("collector init", d2_flight_init(&c, g_colbuf, sizeof g_colbuf));
    const size_t chunks[] = {1, 2, 3, 5, 11, 7, 13, 100};
    enum d2_flight_status st = D2_FLIGHT_NEED_MORE;
    feed_chunks(&c, HELLO_WWW, sizeof HELLO_WWW, chunks, sizeof chunks / sizeof chunks[0], 1000, &st);
    check("single-record hello complete", D2_FLIGHT_COMPLETE_TLS, st);
    d2_flight_view_t v;
    check_ok("tls view", d2_flight_view(&c, &v));
    check("tls payload bit", FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO, v.payload_bit);
    check("tls flight len", 82, (long)(v.flight_len));
    check("tls data len", 82, (long)(v.data_len));
    check("tls record_end", 82, v.tls.record_end);
    check("tls hs_len", 77, v.tls.hs_len);
    check("tls payload_len", 77, v.tls.payload_len);
    check_ok("tls has_host", v.tls.has_host && v.tls.has_mid);
    check("raw_extlen", 50, v.tls.raw_extlen);
    check("raw_sniext", 56, v.tls.raw_sniext);
    check("raw_host", 61, v.tls.raw_host);
    check("raw_host_end", 76, v.tls.raw_host_end);
    check("raw_mid", 68, v.tls.raw_mid);
    check("hs_extlen", 45, v.tls.hs_extlen);
    check("hs_sniext", 51, v.tls.hs_sniext);
    check("hs_host", 56, v.tls.hs_host);
    check("hs_host_end", 71, v.tls.hs_host_end);
    check("hs_mid", 63, v.tls.hs_mid);
    check("feed after complete returns status", D2_FLIGHT_COMPLETE_TLS,
          d2_flight_feed(&c, HELLO_WWW, 3, 1001));
    check("feed after complete does not append", 82, (long)(c.len));
    d2_tls_info_t ti;
    check("standalone parse complete", 1, d2_tls_parse_hello(HELLO_WWW, sizeof HELLO_WWW, &ti));
    bool tls_info_same = ti.has_host == v.tls.has_host && ti.has_mid == v.tls.has_mid &&
                         ti.record_end == v.tls.record_end && ti.hs_len == v.tls.hs_len &&
                         ti.payload_len == v.tls.payload_len &&
                         ti.raw_extlen == v.tls.raw_extlen && ti.raw_host == v.tls.raw_host &&
                         ti.raw_host_end == v.tls.raw_host_end &&
                         ti.raw_sniext == v.tls.raw_sniext && ti.raw_mid == v.tls.raw_mid &&
                         ti.hs_extlen == v.tls.hs_extlen && ti.hs_host == v.tls.hs_host &&
                         ti.hs_host_end == v.tls.hs_host_end &&
                         ti.hs_sniext == v.tls.hs_sniext && ti.hs_mid == v.tls.hs_mid;
    check("standalone anchors match", 1, tls_info_same);

    /* Suffix bytes in the same feed are preserved after the flight. */
    memcpy(g_buf, HELLO_WWW, sizeof HELLO_WWW);
    g_buf[sizeof HELLO_WWW] = 'B';
    g_buf[sizeof HELLO_WWW + 1u] = 'O';
    g_buf[sizeof HELLO_WWW + 2u] = 'D';
    g_buf[sizeof HELLO_WWW + 3u] = 'Y';
    check_ok("collector re-init", d2_flight_init(&c, g_colbuf, sizeof g_colbuf));
    st = d2_flight_feed(&c, g_buf, sizeof HELLO_WWW + 4u, 2000);
    check("hello with suffix status", D2_FLIGHT_COMPLETE_TLS, st);
    check_ok("view with suffix", d2_flight_view(&c, &v));
    check("view suffix flight len", 82, (long)(v.flight_len));
    check("view suffix data len", 86, (long)(v.data_len));
    check_mem("suffix preserved in buffer", "BODY", g_colbuf + 82, 4);
}

static void test_collector_tls_records(void) {
    const uint8_t *hs = HELLO_WWW + 5;
    size_t hs_len = sizeof HELLO_WWW - 5u;
    const size_t chunks[] = {1, 1, 2, 3, 5, 7, 11, 47};
    size_t flen = wrap_chunks(g_buf, 0x03, hs, hs_len, chunks, sizeof chunks / sizeof chunks[0]);
    /* Map handshake offsets to raw offsets for expected anchors. */
    size_t pay_start[16];
    size_t pay_len[16];
    size_t rec_count = 0;
    size_t pos = 0;
    while (pos < flen && rec_count < 16) {
        pay_len[rec_count] = ((size_t)g_buf[pos + 3] << 8) | g_buf[pos + 4];
        pay_start[rec_count] = pos + 5u;
        pos += 5u + pay_len[rec_count];
        rec_count++;
    }
    check("split records count", 8, (long)(rec_count));
    uint32_t raw_at[100] = {0};
    size_t done = 0;
    for (size_t r = 0; r < rec_count; r++) {
        for (size_t j = 0; j < pay_len[r]; j++) { raw_at[done++] = (uint32_t)(pay_start[r] + j); }
    }
    uint32_t raw_host_end_expected = raw_at[70] + 1u;
    d2_flight_collector_t c;
    check_ok("multi-record collector init", d2_flight_init(&c, g_colbuf, sizeof g_colbuf));
    const size_t feed[] = {1, 2, 1, 3, 4, 5, 6, 7, 9, 13, 1000};
    enum d2_flight_status st = D2_FLIGHT_NEED_MORE;
    feed_chunks(&c, g_buf, flen, feed, sizeof feed / sizeof feed[0], 500, &st);
    check("multi-record hello complete", D2_FLIGHT_COMPLETE_TLS, st);
    d2_flight_view_t v;
    check_ok("multi-record view", d2_flight_view(&c, &v));
    check("multi-record flight len", (long)flen, (long)v.flight_len);
    check("multi-record hs_len", 77, v.tls.hs_len);
    check("multi-record payload_len", 77, v.tls.payload_len);
    check("multi-record raw_extlen", (long)raw_at[45], (long)v.tls.raw_extlen);
    check("multi-record raw_sniext", (long)raw_at[51], (long)v.tls.raw_sniext);
    check("multi-record raw_host", (long)raw_at[56], (long)v.tls.raw_host);
    check("multi-record raw_host_end", (long)raw_host_end_expected, (long)v.tls.raw_host_end);
    check("multi-record raw_mid", (long)raw_at[63], (long)v.tls.raw_mid);
    check("multi-record hs anchors unchanged", 1,
          v.tls.hs_extlen == 45u && v.tls.hs_sniext == 51u && v.tls.hs_host == 56u &&
              v.tls.hs_host_end == 71u && v.tls.hs_mid == 63u);
    /* Different minor version across records is accepted (major 0x03 only). */
    size_t p = 0;
    flen = append_record(g_buf2, p, 0x01, hs, 10);
    flen = append_record(g_buf2, flen, 0x03, hs + 10, hs_len - 10u);
    check_ok("mixed-minor collector init", d2_flight_init(&c, g_colbuf, sizeof g_colbuf));
    st = d2_flight_feed(&c, g_buf2, flen, 600);
    check("mixed-minor hello complete", D2_FLIGHT_COMPLETE_TLS, st);
    check_ok("mixed-minor view", d2_flight_view(&c, &v) && v.flight_len == flen);
}

static void test_collector_errors_http(void) {
    d2_flight_collector_t c;
    d2_flight_view_t v;
    /* Non TLS/HTTP is rejected immediately. */
    check_ok("http collector init", d2_flight_init(&c, g_colbuf, sizeof g_colbuf));
    check("ssh banner rejected", D2_FLIGHT_NOT_APPLICABLE,
          d2_flight_feed(&c, (const uint8_t *)"SSH-2.0-OpenSSH\r\n", 17, 10));
    check_ok("not tls/http not complete", !d2_flight_view(&c, &v));

    /* HTTP method prefixes wait, complete on CRLFCRLF, suffix kept. */
    const char *req = "GET /path HTTP/1.1\r\nHost: example.com\r\n\r\nBODY";
    size_t req_len = strlen(req);
    size_t hdr_len = 0;
    check("http probe complete", 1, d2_http_probe((const uint8_t *)req, req_len, &hdr_len));
    check("http probe header len", 41, (long)(hdr_len));
    check("http probe incomplete", 0, d2_http_probe((const uint8_t *)"GET /", 5, &hdr_len));
    check("http probe case-sensitive", -1, d2_http_probe((const uint8_t *)"get / HTTP/1.1\r\n\r\n", 18, &hdr_len));
    check("http probe bad method", -1, d2_http_probe((const uint8_t *)"GEX / HTTP/1.1\r\n\r\n", 18, &hdr_len));
    check_ok("http collector init2", d2_flight_init(&c, g_colbuf, sizeof g_colbuf));
    const size_t chunks[] = {1, 1, 1, 2, 5, 4, 9, 100};
    enum d2_flight_status st = D2_FLIGHT_NEED_MORE;
    feed_chunks(&c, (const uint8_t *)req, req_len, chunks, sizeof chunks / sizeof chunks[0], 100, &st);
    check("http complete", D2_FLIGHT_COMPLETE_HTTP, st);
    check_ok("http view", d2_flight_view(&c, &v));
    check("http payload bit", FIRC_D2_PAYLOAD_HTTP_REQ, v.payload_bit);
    check("http flight len", 41, (long)(v.flight_len));
    check("http data len", (long)req_len, (long)v.data_len);
    check_mem("http suffix preserved", "BODY", g_colbuf + 41, 4);

    /* All method prefixes are recognized. */
    static const char *const methods[] = {
        "GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "PATCH", "CONNECT", "TRACE"
    };
    for (size_t i = 0; i < sizeof methods / sizeof methods[0]; i++) {
        char line[64];
        snprintf(line, sizeof line, "%s / HTTP/1.1\r\n\r\n", methods[i]);
        check_ok("all methods init", d2_flight_init(&c, g_colbuf, sizeof g_colbuf));
        st = d2_flight_feed(&c, (const uint8_t *)line, strlen(line), 50);
        check_ok("method completes", st == D2_FLIGHT_COMPLETE_HTTP);
    }
    /* Exact method at chunk end waits for the required space. */
    check_ok("method exact init", d2_flight_init(&c, g_colbuf, sizeof g_colbuf));
    check("method exact waits", D2_FLIGHT_NEED_MORE,
          d2_flight_feed(&c, (const uint8_t *)"GET", 3, 50));
    check("method followed by non-space rejected", D2_FLIGHT_NOT_APPLICABLE,
          d2_flight_feed(&c, (const uint8_t *)"X", 1, 51));

    /* TLS malformed cases. */
    check_ok("malformed tls init", d2_flight_init(&c, g_colbuf, sizeof g_colbuf));
    uint8_t bad1[] = {0x16, 0x03, 0x03, 0x00, 0x01, 0x02};
    check("non-clienthello handshake rejected", D2_FLIGHT_NOT_APPLICABLE,
          d2_flight_feed(&c, bad1, sizeof bad1, 10));
    check_ok("zero len record init", d2_flight_init(&c, g_colbuf, sizeof g_colbuf));
    uint8_t bad2[] = {0x16, 0x03, 0x03, 0x00, 0x00};
    check("zero-length record rejected", D2_FLIGHT_NOT_APPLICABLE,
          d2_flight_feed(&c, bad2, sizeof bad2, 10));
    check_ok("bad version init", d2_flight_init(&c, g_colbuf, sizeof g_colbuf));
    uint8_t bad3[] = {0x16, 0x02, 0x03, 0x00, 0x01, 0x01};
    check("bad TLS major rejected", D2_FLIGHT_NOT_APPLICABLE,
          d2_flight_feed(&c, bad3, sizeof bad3, 10));
    check_ok("huge record init", d2_flight_init(&c, g_colbuf, sizeof g_colbuf));
    uint8_t bad4[] = {0x16, 0x03, 0x03, 0xff, 0xff};
    check("over-64KiB record rejected", D2_FLIGHT_NOT_APPLICABLE,
          d2_flight_feed(&c, bad4, sizeof bad4, 10));
    check_ok("huge handshake init", d2_flight_init(&c, g_colbuf, sizeof g_colbuf));
    uint8_t bad5[] = {0x16, 0x03, 0x03, 0x00, 0x04, 0x01, 0x00, 0xff, 0xff};
    check("handshake length > 64KiB rejected", D2_FLIGHT_NOT_APPLICABLE,
          d2_flight_feed(&c, bad5, sizeof bad5, 10));
    /* Truncated TLS waits, then times out at 250ms. */
    check_ok("truncated tls init", d2_flight_init(&c, g_colbuf, sizeof g_colbuf));
    check("truncated waits", D2_FLIGHT_NEED_MORE,
          d2_flight_feed(&c, HELLO_WWW, 20, 1000));
    check("timeout just before deadline", D2_FLIGHT_NEED_MORE,
          d2_flight_check_timeout(&c, 1249));
    check("timeout at deadline", D2_FLIGHT_NOT_APPLICABLE,
          d2_flight_check_timeout(&c, 1250));
    check("feed after timeout stays NA", D2_FLIGHT_NOT_APPLICABLE,
          d2_flight_feed(&c, HELLO_WWW + 20, 10, 1300));
    check("timeout did not copy new bytes", 20, (long)(c.len));

    /* HTTP timeout and 64KiB limit. */
    check_ok("http timeout init", d2_flight_init(&c, g_colbuf, sizeof g_colbuf));
    check("http partial waits", D2_FLIGHT_NEED_MORE,
          d2_flight_feed(&c, (const uint8_t *)"POST /", 6, 5000));
    check("http timeout at deadline", D2_FLIGHT_NOT_APPLICABLE,
          d2_flight_feed(&c, (const uint8_t *)"x", 1, 5250));
    check("http timeout kept accepted len", 6, (long)(c.len));

    memset(g_buf, 'A', 65536);
    g_buf[0] = 'G';
    g_buf[1] = 'E';
    g_buf[2] = 'T';
    g_buf[3] = ' ';
    g_buf[4] = '/';
    check_ok("http limit init", d2_flight_init(&c, g_colbuf, sizeof g_colbuf));
    check("http 64KiB no terminator waits", D2_FLIGHT_NEED_MORE,
          d2_flight_feed(&c, g_buf, 65536, 0));
    check("http 64KiB+1 feed rejected", D2_FLIGHT_NOT_APPLICABLE,
          d2_flight_feed(&c, g_buf, 1, 1));
    check("http limit did not copy extra", 65536, (long)(c.len));
    check_ok("http single oversize feed init", d2_flight_init(&c, g_colbuf, sizeof g_colbuf));
    check("http single 64KiB+1 feed rejected", D2_FLIGHT_NOT_APPLICABLE,
          d2_flight_feed(&c, g_buf, 65537, 0));
    check("http oversize copied nothing", 0, (long)(c.len));

    /* Small collector capacity returns NO_ROOM without copying. */
    check_ok("small cap init", d2_flight_init(&c, g_colbuf, 16));
    check("small cap room", D2_FLIGHT_NEED_MORE,
          d2_flight_feed(&c, (const uint8_t *)"GET /", 5, 0));
    check("small cap no room", D2_FLIGHT_NO_ROOM,
          d2_flight_feed(&c, g_buf, 20, 1));
    check("small cap len unchanged", 5, (long)(c.len));
    check_ok("rebind larger", d2_flight_rebind(&c, g_colbuf, 65536));
    check("after rebind completes", D2_FLIGHT_COMPLETE_HTTP,
          d2_flight_feed(&c, (const uint8_t *)" HTTP/1.1\r\n\r\n", 13, 2));
}

static void test_positions_and_profiles(void) {
    d2_flight_collector_t c;
    d2_flight_view_t v;
    d2_flight_init(&c, g_colbuf, sizeof g_colbuf);
    check("parse hello", D2_FLIGHT_COMPLETE_TLS,
          d2_flight_feed(&c, HELLO_WWW, sizeof HELLO_WWW, 0));
    check_ok("view hello", d2_flight_view(&c, &v));
    d2_anchors_t raw, hs;
    check_ok("raw anchors", d2_tls_anchors_raw(&v.tls, &raw));
    check_ok("hs anchors", d2_tls_anchors_hs(&v.tls, &hs));
    size_t cut = 0;
    check_ok("num positive", d2_pos_resolve_token(FIRC_D2_POS_NUM, 10, &raw, 82, &cut) && cut == 10);
    check_ok("num negative", d2_pos_resolve_token(FIRC_D2_POS_NUM, -2, &raw, 82, &cut) && cut == 80);
    check_ok("num zero dropped", !d2_pos_resolve_token(FIRC_D2_POS_NUM, 0, &raw, 82, &cut));
    check_ok("num end dropped", !d2_pos_resolve_token(FIRC_D2_POS_NUM, 82, &raw, 82, &cut));
    check_ok("num negative end dropped", !d2_pos_resolve_token(FIRC_D2_POS_NUM, -82, &raw, 82, &cut));
    check_ok("num out of range", !d2_pos_resolve_token(FIRC_D2_POS_NUM, 1000, &raw, 82, &cut));
    check_ok("sni raw", d2_pos_resolve_token(FIRC_D2_POS_SNI, 0, &raw, 82, &cut) && cut == 61);
    check_ok("sni+1 raw", d2_pos_resolve_token(FIRC_D2_POS_SNI, 1, &raw, 82, &cut) && cut == 62);
    check_ok("sniext raw", d2_pos_resolve_token(FIRC_D2_POS_SNIEXT, 0, &raw, 82, &cut) && cut == 56);
    check_ok("extlen raw", d2_pos_resolve_token(FIRC_D2_POS_EXTLEN, 2, &raw, 82, &cut) && cut == 52);
    check_ok("endhost raw", d2_pos_resolve_token(FIRC_D2_POS_ENDHOST, -1, &raw, 82, &cut) && cut == 75);
    check_ok("midsld raw", d2_pos_resolve_token(FIRC_D2_POS_MIDSLD, 0, &raw, 82, &cut) && cut == 68);
    check_ok("sni hs", d2_pos_resolve_token(FIRC_D2_POS_SNI, 0, &hs, 77, &cut) && cut == 56);
    check_ok("extlen hs", d2_pos_resolve_token(FIRC_D2_POS_EXTLEN, 0, &hs, 77, &cut) && cut == 45);
    check_ok("unknown base unresolved", !d2_pos_resolve_token(99, 0, &raw, 82, &cut));

    /* Host without a dot and no-SNI hello: unresolved anchors are skipped. */
    size_t hs_len = build_hello(g_buf, sizeof g_buf, "localhost", 1, 0);
    size_t flen = append_record(g_buf2, 0, 0x03, g_buf, hs_len);
    d2_flight_init(&c, g_colbuf, sizeof g_colbuf);
    check("localhost complete", D2_FLIGHT_COMPLETE_TLS,
          d2_flight_feed(&c, g_buf2, flen, 0));
    check_ok("localhost view", d2_flight_view(&c, &v));
    check("localhost has_host", 1, v.tls.has_host);
    check("localhost has_mid false", 0, v.tls.has_mid);
    d2_tls_anchors_raw(&v.tls, &raw);
    check_ok("localhost midsld unresolved",
             !d2_pos_resolve_token(FIRC_D2_POS_MIDSLD, 0, &raw, 82, &cut));

    hs_len = build_hello(g_buf, sizeof g_buf, "www.example.com", 0, 0);
    flen = append_record(g_buf2, 0, 0x03, g_buf, hs_len);
    d2_flight_init(&c, g_colbuf, sizeof g_colbuf);
    check("no-sni complete", D2_FLIGHT_COMPLETE_TLS, d2_flight_feed(&c, g_buf2, flen, 0));
    check_ok("no-sni view", d2_flight_view(&c, &v));
    check("no-sni has_host false", 0, v.tls.has_host);
    check_ok("no-sni extlen resolvable", v.tls.raw_extlen > 0 && !v.tls.has_mid);
    d2_tls_anchors_raw(&v.tls, &raw);
    check_ok("no-sni sni unresolved",
             !d2_pos_resolve_token(FIRC_D2_POS_SNI, 0, &raw, flen, &cut));
    check_ok("no-sni extlen resolved",
             d2_pos_resolve_token(FIRC_D2_POS_EXTLEN, 0, &raw, flen, &cut));

    /* Profile order, ports and payload masks. */
    d2_tir_reset(&g_spec);
    d2_test_profile_t *p = d2_tir_add_profile(&g_spec, FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO);
    d2_tir_add_port(p, 443, 443);
    d2_test_stage_t *st = d2_tir_add_stage(p, FIRC_D2_OP_SPLIT);
    d2_tir_add_pos(st, FIRC_D2_POS_NUM, 1);
    p = d2_tir_add_profile(&g_spec, FIRC_D2_PAYLOAD_HTTP_REQ);
    d2_tir_add_port(p, 80, 80);
    d2_tir_add_port(p, 8080, 8081);
    st = d2_tir_add_stage(p, FIRC_D2_OP_SPLIT);
    d2_tir_add_pos(st, FIRC_D2_POS_NUM, 2);
    p = d2_tir_add_profile(&g_spec, FIRC_D2_PAYLOAD_UNKNOWN);
    d2_tir_add_port(p, 8443, 8443);
    st = d2_tir_add_stage(p, FIRC_D2_OP_SPLIT);
    d2_tir_add_pos(st, FIRC_D2_POS_NUM, 3);
    p = d2_tir_add_profile(&g_spec, FIRC_D2_PAYLOAD_ALL);
    st = d2_tir_add_stage(p, FIRC_D2_OP_SPLIT);
    d2_tir_add_pos(st, FIRC_D2_POS_NUM, 4);
    firc_d2_ir_t *ir = d2_tir_build(&g_spec, NULL);
    check_ok("profile spec ir", ir != NULL);
    if (ir != NULL) {
        const firc_d2_profile_t *pr = d2_select_profile(ir, 443, FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO);
        check_ok("first matching TLS 443", pr == firc_d2_ir_profile(ir, 0));
        pr = d2_select_profile(ir, 443, FIRC_D2_PAYLOAD_HTTP_REQ);
        check_ok("HTTP 443 falls to ALL profile", pr == firc_d2_ir_profile(ir, 3));
        pr = d2_select_profile(ir, 80, FIRC_D2_PAYLOAD_HTTP_REQ);
        check_ok("HTTP 80 range first", pr == firc_d2_ir_profile(ir, 1));
        pr = d2_select_profile(ir, 8081, FIRC_D2_PAYLOAD_HTTP_REQ);
        check_ok("HTTP 8081 range last inclusive", pr == firc_d2_ir_profile(ir, 1));
        pr = d2_select_profile(ir, 8082, FIRC_D2_PAYLOAD_HTTP_REQ);
        check_ok("HTTP 8082 not in range -> ALL", pr == firc_d2_ir_profile(ir, 3));
        pr = d2_select_profile(ir, 8443, FIRC_D2_PAYLOAD_UNKNOWN);
        check_ok("UNKNOWN 8443 specific profile", pr == firc_d2_ir_profile(ir, 2));
        pr = d2_select_profile(ir, 443, FIRC_D2_PAYLOAD_UNKNOWN);
        check_ok("UNKNOWN 443 -> ALL", pr == firc_d2_ir_profile(ir, 3));
        pr = d2_select_profile(ir, 443, 0x40u);
        check("invalid payload bit no match", 1, pr == NULL);
        free(ir);
    }
    /* No-match profile set. */
    d2_tir_reset(&g_spec);
    p = d2_tir_add_profile(&g_spec, FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO);
    d2_tir_add_port(p, 443, 443);
    st = d2_tir_add_stage(p, FIRC_D2_OP_SPLIT);
    d2_tir_add_pos(st, FIRC_D2_POS_NUM, 1);
    ir = d2_tir_build(&g_spec, NULL);
    if (ir != NULL) {
        check_ok("no match port", d2_select_profile(ir, 444, FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO) == NULL);
        check_ok("no match payload",
                 d2_select_profile(ir, 443, FIRC_D2_PAYLOAD_HTTP_REQ) == NULL);
        check_ok("no match prof=0", d2_select_profile(NULL, 443, FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO) == NULL);
        free(ir);
    }
    /* Plan builder uses the first matching profile in document order. */
    d2_flight_init(&c, g_colbuf, sizeof g_colbuf);
    check("order hello complete", D2_FLIGHT_COMPLETE_TLS,
          d2_flight_feed(&c, HELLO_WWW, sizeof HELLO_WWW, 0));
    check_ok("order view", d2_flight_view(&c, &v));
    d2_tir_reset(&g_spec);
    p = d2_tir_add_profile(&g_spec, FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO);
    d2_tir_add_port(p, 443, 443);
    st = d2_tir_add_stage(p, FIRC_D2_OP_SPLIT);
    d2_tir_add_pos(st, FIRC_D2_POS_NUM, 5);
    p = d2_tir_add_profile(&g_spec, FIRC_D2_PAYLOAD_ALL);
    st = d2_tir_add_stage(p, FIRC_D2_OP_SPLIT);
    d2_tir_add_pos(st, FIRC_D2_POS_NUM, 10);
    ir = d2_tir_build(&g_spec, NULL);
    if (ir != NULL) {
        check("order profile0 plan", D2_PLAN_OK,
              d2_plan_build_flow(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &v, &g_plan));
        check_ok("order profile0 cut 5", g_plan.step_count == 2 &&
                                              g_plan.steps[0].len == 5 &&
                                              g_plan.steps[1].offset == 5);
        check("order fallback plan", D2_PLAN_OK,
              d2_plan_build_flow(ir, HELLO_WWW, sizeof HELLO_WWW, 444, &v, &g_plan));
        check_ok("order profile1 cut 10", g_plan.step_count == 2 &&
                                              g_plan.steps[0].len == 10 &&
                                              g_plan.steps[1].offset == 10);
        free(ir);
    }
}

static void build_split_spec(uint8_t payload_mask, uint16_t delay_ms,
                             const uint8_t *bases, const int32_t *values, size_t npos) {
    d2_tir_reset(&g_spec);
    d2_test_profile_t *p = d2_tir_add_profile(&g_spec, payload_mask);
    d2_test_stage_t *st = d2_tir_add_stage(p, FIRC_D2_OP_SPLIT);
    st->st.delay_ms = delay_ms;
    for (size_t i = 0; i < npos; i++) { d2_tir_add_pos(st, bases[i], values[i]); }
}

static void test_plan_split(void) {
    d2_flight_collector_t c;
    d2_flight_view_t v;
    d2_flight_init(&c, g_colbuf, sizeof g_colbuf);
    check("split/hello complete", D2_FLIGHT_COMPLETE_TLS,
          d2_flight_feed(&c, HELLO_WWW, sizeof HELLO_WWW, 0));
    check_ok("split view", d2_flight_view(&c, &v));

    const uint8_t bases[] = {FIRC_D2_POS_NUM, FIRC_D2_POS_MIDSLD};
    const int32_t vals[] = {1, 0};
    build_split_spec(FIRC_D2_PAYLOAD_ALL, 0, bases, vals, 2);
    firc_d2_ir_t *ir = d2_tir_build(&g_spec, NULL);
    check_ok("split ir", ir != NULL);
    if (ir != NULL) {
        check("split plan ok", D2_PLAN_OK,
              d2_plan_build_flow(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &v, &g_plan));
        check("split magic", D2_FLOW_PLAN_MAGIC, g_plan.magic);
        check("split consumed", 82, g_plan.consumed);
        check("split rewritten len", 82, g_plan.rewritten_len);
        check("split flags", D2_PLAN_FLAG_SPLIT, g_plan.flags);
        check("split steps", 3, g_plan.step_count);
        check_ok("split step0", g_plan.steps[0].offset == 0 && g_plan.steps[0].len == 1 &&
                                    g_plan.steps[0].literal_len == 0 &&
                                    g_plan.steps[0].delay_ms == 0);
        check_ok("split step1", g_plan.steps[1].offset == 1 && g_plan.steps[1].len == 67 &&
                                    g_plan.steps[1].delay_ms == 0);
        check_ok("split step2", g_plan.steps[2].offset == 68 && g_plan.steps[2].len == 14 &&
                                    g_plan.steps[2].delay_ms == 0);
        check("split step bytes", 82, (long)(sum_step_bytes(&g_plan)));
        size_t n = materialize_plan(&g_plan, HELLO_WWW, g_out, sizeof g_out);
        check("split materialized len", sizeof HELLO_WWW, (long)(n));
        check_mem("split preserves bytes", HELLO_WWW, g_out, sizeof HELLO_WWW);
        free(ir);
    }

    /* Delay attached to every part after the first. */
    build_split_spec(FIRC_D2_PAYLOAD_ALL, 25, bases, vals, 2);
    ir = d2_tir_build(&g_spec, NULL);
    if (ir != NULL) {
        check("delay plan ok", D2_PLAN_OK,
              d2_plan_build_flow(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &v, &g_plan));
        check("delay steps", 3, g_plan.step_count);
        check("delay step0", 0, g_plan.steps[0].delay_ms);
        check("delay step1", 25, g_plan.steps[1].delay_ms);
        check("delay step2", 25, g_plan.steps[2].delay_ms);
        free(ir);
    }

    /* Anchored cuts: sni+1, endhost-1, sniext, extlen+2, midsld. */
    const uint8_t ab[] = {FIRC_D2_POS_NUM, FIRC_D2_POS_SNI, FIRC_D2_POS_MIDSLD,
                          FIRC_D2_POS_SNIEXT, FIRC_D2_POS_ENDHOST, FIRC_D2_POS_EXTLEN};
    const int32_t av[] = {62, 1, 0, 0, -1, 2}; /* NUM 62 duplicates SNI+1 */
    build_split_spec(FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO, 0, ab, av, 6);
    ir = d2_tir_build(&g_spec, NULL);
    if (ir != NULL) {
        check("anchors plan ok", D2_PLAN_OK,
              d2_plan_build_flow(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &v, &g_plan));
        /* Cuts: 52(extlen+2),56(sniext),62(sni+1),68(midsld),75(endhost-1); 61 deduped. */
        check("anchors steps", 6, g_plan.step_count);
        const uint32_t offs[] = {0, 52, 56, 62, 68, 75};
        const uint32_t lens[] = {52, 4, 6, 6, 7, 7};
        for (unsigned i = 0; i < 6; i++) {
            check_ok("anchor range", g_plan.steps[i].offset == offs[i] &&
                                          g_plan.steps[i].len == lens[i]);
        }
        free(ir);
    }

    /* Drop 0/end/out-of-range/unresolved; sort and dedupe. */
    const uint8_t db[] = {FIRC_D2_POS_NUM, FIRC_D2_POS_SNI, FIRC_D2_POS_MIDSLD,
                          FIRC_D2_POS_ENDHOST, FIRC_D2_POS_NUM};
    const int32_t dv[] = {-100, -100, 100, 6, 10};
    build_split_spec(FIRC_D2_PAYLOAD_ALL, 0, db, dv, 5);
    ir = d2_tir_build(&g_spec, NULL);
    if (ir != NULL) {
        check("dropped cuts plan ok", D2_PLAN_OK,
              d2_plan_build_flow(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &v, &g_plan));
        check("dropped cuts steps", 2, g_plan.step_count);
        check_ok("dropped cuts range", g_plan.steps[0].offset == 0 && g_plan.steps[0].len == 10 &&
                                           g_plan.steps[1].offset == 10 &&
                                           g_plan.steps[1].len == 72);
        free(ir);
    }

    /* HTTP split numeric; anchored-only on HTTP yields not_applicable. */
    const char *req = "GET /path HTTP/1.1\r\nHost: example.com\r\n\r\nBODY";
    size_t req_len = strlen(req);
    check_ok("http split collector init", d2_flight_init(&c, g_colbuf, sizeof g_colbuf));
    check("http split complete", D2_FLIGHT_COMPLETE_HTTP,
          d2_flight_feed(&c, (const uint8_t *)req, req_len, 10));
    check_ok("http split view", d2_flight_view(&c, &v));
    const uint8_t hb[] = {FIRC_D2_POS_NUM, FIRC_D2_POS_NUM};
    const int32_t hv[] = {4, -5};
    build_split_spec(FIRC_D2_PAYLOAD_HTTP_REQ, 0, hb, hv, 2);
    ir = d2_tir_build(&g_spec, NULL);
    if (ir != NULL) {
        check("http split plan ok", D2_PLAN_OK,
              d2_plan_build_flow(ir, (const uint8_t *)req, req_len, 80, &v, &g_plan));
        /* flight_len=41; cuts 4 and 36. */
        check("http split steps", 3, g_plan.step_count);
        check_ok("http split ranges", g_plan.steps[0].len == 4 && g_plan.steps[1].offset == 4 &&
                                          g_plan.steps[1].len == 32 &&
                                          g_plan.steps[2].offset == 36 && g_plan.steps[2].len == 5);
        free(ir);
    }
    const uint8_t hb2[] = {FIRC_D2_POS_SNI, FIRC_D2_POS_MIDSLD};
    const int32_t hv2[] = {0, 0};
    build_split_spec(FIRC_D2_PAYLOAD_HTTP_REQ, 0, hb2, hv2, 2);
    ir = d2_tir_build(&g_spec, NULL);
    if (ir != NULL) {
        check("http anchored-only not applicable", D2_PLAN_NOT_APPLICABLE,
              d2_plan_build_flow(ir, (const uint8_t *)req, req_len, 80, &v, &g_plan));
        check("not applicable clears plan", 0, g_plan.step_count);
        free(ir);
    }
    /* HTTP mask mismatch / port mismatch -> not_applicable. */
    build_split_spec(FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO, 0, hb, hv, 2);
    ir = d2_tir_build(&g_spec, NULL);
    if (ir != NULL) {
        check("payload mask mismatch NA", D2_PLAN_NOT_APPLICABLE,
              d2_plan_build_flow(ir, (const uint8_t *)req, req_len, 80, &v, &g_plan));
        free(ir);
    }
    d2_tir_reset(&g_spec);
    d2_test_profile_t *p = d2_tir_add_profile(&g_spec, FIRC_D2_PAYLOAD_HTTP_REQ);
    d2_tir_add_port(p, 8080, 8080);
    d2_test_stage_t *st = d2_tir_add_stage(p, FIRC_D2_OP_SPLIT);
    d2_tir_add_pos(st, FIRC_D2_POS_NUM, 4);
    ir = d2_tir_build(&g_spec, NULL);
    if (ir != NULL) {
        check("port mismatch NA", D2_PLAN_NOT_APPLICABLE,
              d2_plan_build_flow(ir, (const uint8_t *)req, req_len, 80, &v, &g_plan));
        check("port match ok", D2_PLAN_OK,
              d2_plan_build_flow(ir, (const uint8_t *)req, req_len, 8080, &v, &g_plan));
        free(ir);
    }
}

static void test_plan_tlsrec(void) {
    d2_flight_collector_t c;
    d2_flight_view_t v;
    d2_flight_init(&c, g_colbuf, sizeof g_colbuf);
    check("tlsrec/hello complete", D2_FLIGHT_COMPLETE_TLS,
          d2_flight_feed(&c, HELLO_WWW, sizeof HELLO_WWW, 0));
    check_ok("tlsrec view", d2_flight_view(&c, &v));

    d2_tir_reset(&g_spec);
    d2_test_profile_t *p = d2_tir_add_profile(&g_spec, FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO);
    d2_test_stage_t *st = d2_tir_add_stage(p, FIRC_D2_OP_TLSREC);
    d2_tir_add_pos(st, FIRC_D2_POS_NUM, 10);
    d2_tir_add_pos(st, FIRC_D2_POS_MIDSLD, 0);
    firc_d2_ir_t *ir = d2_tir_build(&g_spec, NULL);
    check_ok("tlsrec ir", ir != NULL);
    if (ir != NULL) {
        check("tlsrec plan ok", D2_PLAN_OK,
              d2_plan_build_flow(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &v, &g_plan));
        check("tlsrec consumed", 82, g_plan.consumed);
        check("tlsrec rewritten len", 92, g_plan.rewritten_len);
        check("tlsrec flags", D2_PLAN_FLAG_TLSREC, g_plan.flags);
        check("tlsrec steps", 6, g_plan.step_count);
        static const uint8_t hdr0[5] = {0x16, 0x03, 0x03, 0x00, 0x0a};
        static const uint8_t hdr1[5] = {0x16, 0x03, 0x03, 0x00, 0x35};
        static const uint8_t hdr2[5] = {0x16, 0x03, 0x03, 0x00, 0x0e};
        check_ok("tlsrec step0 hdr", g_plan.steps[0].literal_len == 5 && g_plan.steps[0].len == 0 &&
                                         memcmp(g_plan.steps[0].literal, hdr0, 5) == 0);
        check_ok("tlsrec step1 payload", g_plan.steps[1].literal_len == 0 &&
                                             g_plan.steps[1].offset == 5 &&
                                             g_plan.steps[1].len == 10);
        check_ok("tlsrec step2 hdr", g_plan.steps[2].literal_len == 5 &&
                                         memcmp(g_plan.steps[2].literal, hdr1, 5) == 0);
        check_ok("tlsrec step3 payload", g_plan.steps[3].literal_len == 0 &&
                                             g_plan.steps[3].offset == 15 &&
                                             g_plan.steps[3].len == 53);
        check_ok("tlsrec step4 hdr", g_plan.steps[4].literal_len == 5 &&
                                         memcmp(g_plan.steps[4].literal, hdr2, 5) == 0);
        check_ok("tlsrec step5 payload", g_plan.steps[5].literal_len == 0 &&
                                             g_plan.steps[5].offset == 68 &&
                                             g_plan.steps[5].len == 14);
        size_t n = materialize_plan(&g_plan, HELLO_WWW, g_out, sizeof g_out);
        check("tlsrec materialized len", 92, (long)(n));
        check_mem("tlsrec golden prefix", hdr0, g_out, 5);
        check_mem("tlsrec golden payload0", HELLO_WWW + 5, g_out + 5, 10);
        check_mem("tlsrec golden hdr1", hdr1, g_out + 15, 5);
        check_mem("tlsrec golden payload1", HELLO_WWW + 15, g_out + 20, 53);
        check_mem("tlsrec golden hdr2", hdr2, g_out + 73, 5);
        check_mem("tlsrec golden payload2", HELLO_WWW + 68, g_out + 78, 14);
        /* No effect tlsrec (all cuts dropped) -> not_applicable. */
        free(ir);
    }
    /* Out-of-range tlsrec positions only -> not_applicable. */
    d2_tir_reset(&g_spec);
    p = d2_tir_add_profile(&g_spec, FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO);
    st = d2_tir_add_stage(p, FIRC_D2_OP_TLSREC);
    d2_tir_add_pos(st, FIRC_D2_POS_NUM, 100);
    ir = d2_tir_build(&g_spec, NULL);
    if (ir != NULL) {
        check("tlsrec no effective cuts NA", D2_PLAN_NOT_APPLICABLE,
              d2_plan_build_flow(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &v, &g_plan));
        free(ir);
    }

    /* tlsrec across original records, version copy and trailing payload tail. */
    const uint8_t *hs = HELLO_WWW + 5;
    size_t hs_len = sizeof HELLO_WWW - 5u;
    const size_t chunks[] = {7, 1, 13, 20, 36};
    size_t flen = wrap_chunks(g_buf, 0x01, hs, hs_len, chunks, sizeof chunks / sizeof chunks[0]);
    check_ok("multi tlsrec collector init", d2_flight_init(&c, g_colbuf, sizeof g_colbuf));
    check("multi tlsrec complete", D2_FLIGHT_COMPLETE_TLS,
          d2_flight_feed(&c, g_buf, flen, 0));
    check_ok("multi tlsrec view", d2_flight_view(&c, &v));
    d2_tir_reset(&g_spec);
    p = d2_tir_add_profile(&g_spec, FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO);
    st = d2_tir_add_stage(p, FIRC_D2_OP_TLSREC);
    d2_tir_add_pos(st, FIRC_D2_POS_NUM, 10);
    d2_tir_add_pos(st, FIRC_D2_POS_MIDSLD, 0);
    ir = d2_tir_build(&g_spec, NULL);
    if (ir != NULL) {
        check("multi tlsrec plan ok", D2_PLAN_OK,
              d2_plan_build_flow(ir, g_buf, flen, 443, &v, &g_plan));
        check("multi tlsrec rewritten len", 92, g_plan.rewritten_len);
        size_t n = materialize_plan(&g_plan, g_buf, g_out, sizeof g_out);
        check("multi tlsrec materialized len", 92, (long)(n));
        check("multi tlsrec version copied", 1, g_out[1] == 0x03 && g_out[2] == 0x01);
        check("multi tlsrec version copied all", 1,
              g_out[16] == 0x03 && g_out[17] == 0x01 && g_out[74] == 0x03 && g_out[75] == 0x01);
        /* Reassembled payload equals original handshake. */
        size_t rn = 0;
        check_mem("multi tlsrec payload0", hs, g_out + 5, 10);
        memcpy(g_reasm + rn, g_out + 5, 10); rn += 10;
        check_mem("multi tlsrec payload1", hs + 10, g_out + 20, 53);
        memcpy(g_reasm + rn, g_out + 20, 53); rn += 53;
        check_mem("multi tlsrec payload2", hs + 63, g_out + 78, 14);
        memcpy(g_reasm + rn, g_out + 78, 14); rn += 14;
        check("multi tlsrec reasm len", (long)(hs_len), (long)(rn));
        check_mem("multi tlsrec reasm bytes", hs, g_reasm, hs_len);
        free(ir);
    }

    /* Original final record carries trailing payload bytes after ClientHello. */
    memcpy(g_payload, hs, hs_len);
    g_payload[hs_len] = 0xde;
    g_payload[hs_len + 1] = 0xad;
    g_payload[hs_len + 2] = 0xbe;
    size_t tail_flen = append_record(g_buf2, 0, 0x03, g_payload, hs_len + 3u);
    d2_flight_init(&c, g_colbuf, sizeof g_colbuf);
    check("tail complete", D2_FLIGHT_COMPLETE_TLS, d2_flight_feed(&c, g_buf2, tail_flen, 0));
    check_ok("tail view", d2_flight_view(&c, &v));
    check("tail data flight len", (long)tail_flen, (long)v.flight_len);
    check("tail payload_len", 80, v.tls.payload_len);
    d2_tir_reset(&g_spec);
    p = d2_tir_add_profile(&g_spec, FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO);
    st = d2_tir_add_stage(p, FIRC_D2_OP_TLSREC);
    d2_tir_add_pos(st, FIRC_D2_POS_NUM, 10);
    ir = d2_tir_build(&g_spec, NULL);
    if (ir != NULL) {
        check("tail tlsrec ok", D2_PLAN_OK,
              d2_plan_build_flow(ir, g_buf2, tail_flen, 443, &v, &g_plan));
        check("tail rewritten len", 90, g_plan.rewritten_len);
        size_t n = materialize_plan(&g_plan, g_buf2, g_out, sizeof g_out);
        check("tail materialized len", 90, (long)(n));
        /* Two records: 10 + 5 header, 70 + 5 header. */
        check("tail header0 len", 10, (long)(((size_t)g_out[3] << 8) | g_out[4]));
        check("tail header1 len", 70, (long)(((size_t)g_out[18] << 8) | g_out[19]));
        check_mem("tail bytes preserved", g_payload, g_out + 5, 10);
        check_mem("tail bytes preserved2", g_payload + 10, g_out + 20, 70);
        check_mem("tail extra bytes", "\xde\xad\xbe", g_out + 20 + 67, 3);
        free(ir);
    }

    /* Long hello > 16384 forces extra TLS records with <= 16384 payload. */
    size_t long_hs = build_hello(g_buf3, sizeof g_buf3, "www.example.com", 1, 20000);
    size_t long_flen = append_record(g_buf2, 0, 0x03, g_buf3, long_hs);
    d2_flight_init(&c, g_colbuf, sizeof g_colbuf);
    /* g_buf2 is large enough; long_flen ~ 20082. */
    check("long hello complete", D2_FLIGHT_COMPLETE_TLS,
          d2_flight_feed(&c, g_buf2, long_flen, 0));
    check_ok("long hello view", d2_flight_view(&c, &v) == 1);
    d2_tir_reset(&g_spec);
    p = d2_tir_add_profile(&g_spec, FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO);
    st = d2_tir_add_stage(p, FIRC_D2_OP_TLSREC);
    d2_tir_add_pos(st, FIRC_D2_POS_NUM, 1);
    ir = d2_tir_build(&g_spec, NULL);
    if (ir != NULL) {
        check("long tlsrec ok", D2_PLAN_OK,
              d2_plan_build_flow(ir, g_buf2, long_flen, 443, &v, &g_plan));
        check("long tlsrec flags", D2_PLAN_FLAG_TLSREC, g_plan.flags);
        check_ok("long rewritten > input", g_plan.rewritten_len > long_flen - 5u);
        /* Materialize and verify every new record payload <= 16384 and payloads match. */
        uint8_t *mat = calloc(1u, 70000u);
        check_ok("long mat buffer", mat != NULL);
        if (mat != NULL) {
            size_t n = materialize_plan(&g_plan, g_buf2, mat, 70000);
            check("long materialized len", g_plan.rewritten_len, (long)(n));
            size_t pos = 0, hs_pos = 0;
            int records = 0;
            bool ok = true;
            while (pos < n) {
                if (n - pos < 5 || mat[pos] != 0x16 || mat[pos + 1] != 0x03 ||
                    mat[pos + 2] != 0x03) {
                    ok = false;
                    break;
                }
                size_t rl = ((size_t)mat[pos + 3] << 8) | mat[pos + 4];
                if (rl == 0 || rl > 16384 || pos + 5 + rl > n ||
                    hs_pos + rl > long_hs) {
                    ok = false;
                    break;
                }
                if (memcmp(mat + pos + 5, g_buf3 + hs_pos, rl) != 0) {
                    ok = false;
                    break;
                }
                hs_pos += rl;
                pos += 5 + rl;
                records++;
            }
            check_ok("long tlsrec record framing", ok && hs_pos == long_hs && records >= 3);
            free(mat);
        }
        free(ir);
    }
}

static void test_plan_tlsrec_split(void) {
    d2_flight_collector_t c;
    d2_flight_view_t v;
    d2_flight_init(&c, g_colbuf, sizeof g_colbuf);
    check("tlsrec+split complete", D2_FLIGHT_COMPLETE_TLS,
          d2_flight_feed(&c, HELLO_WWW, sizeof HELLO_WWW, 0));
    check_ok("tlsrec+split view", d2_flight_view(&c, &v));

    /* tlsrec "10,midsld" gives rewritten records at 0(len15),15(len58),73(len19). */
    d2_tir_reset(&g_spec);
    d2_test_profile_t *p = d2_tir_add_profile(&g_spec, FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO);
    d2_test_stage_t *t = d2_tir_add_stage(p, FIRC_D2_OP_TLSREC);
    d2_tir_add_pos(t, FIRC_D2_POS_NUM, 10);
    d2_tir_add_pos(t, FIRC_D2_POS_MIDSLD, 0);
    d2_test_stage_t *s = d2_tir_add_stage(p, FIRC_D2_OP_SPLIT);
    s->st.delay_ms = 7;
    /* Rewritten coordinates: NUM 1, NUM -3=89, sni+1=67, midsld=78, extlen=55, endhost=86. */
    d2_tir_add_pos(s, FIRC_D2_POS_NUM, -3);
    d2_tir_add_pos(s, FIRC_D2_POS_NUM, 1);
    d2_tir_add_pos(s, FIRC_D2_POS_SNI, 1);
    d2_tir_add_pos(s, FIRC_D2_POS_MIDSLD, 0);
    d2_tir_add_pos(s, FIRC_D2_POS_ENDHOST, 0);
    d2_tir_add_pos(s, FIRC_D2_POS_EXTLEN, 0);
    firc_d2_ir_t *ir = d2_tir_build(&g_spec, NULL);
    check_ok("tlsrec+split ir", ir != NULL);
    if (ir != NULL) {
        check("tlsrec+split plan ok", D2_PLAN_OK,
              d2_plan_build_flow(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &v, &g_plan));
        check("tlsrec+split consumed", 82, g_plan.consumed);
        check("tlsrec+split rewritten len", 92, g_plan.rewritten_len);
        check("tlsrec+split flags", D2_PLAN_FLAG_TLSREC | D2_PLAN_FLAG_SPLIT, g_plan.flags);
        size_t en = materialize_plan(&g_plan, HELLO_WWW, g_out, sizeof g_out);
        check("tlsrec+split materialized len", 92, (long)(en));
        /* Golden rewritten stream independent check: payloads + headers. */
        size_t g = 0;
        static const uint8_t h0[5] = {0x16, 0x03, 0x03, 0x00, 0x0a};
        static const uint8_t h1[5] = {0x16, 0x03, 0x03, 0x00, 0x35};
        static const uint8_t h2[5] = {0x16, 0x03, 0x03, 0x00, 0x0e};
        memcpy(g_golden + g, h0, 5); g += 5; memcpy(g_golden + g, HELLO_WWW + 5, 10); g += 10;
        memcpy(g_golden + g, h1, 5); g += 5; memcpy(g_golden + g, HELLO_WWW + 15, 53); g += 53;
        memcpy(g_golden + g, h2, 5); g += 5; memcpy(g_golden + g, HELLO_WWW + 68, 14); g += 14;
        check("golden rewritten len", 92, (long)(g));
        check_mem("tlsrec+split stream bytes", g_golden, g_out, 92);
        /* Verify split boundary steps produce parts with delay 7 on parts > 0. */
        size_t total = sum_step_bytes(&g_plan);
        check("tlsrec+split step bytes", 92, (long)(total));
        /* Walk steps, accumulate stream offsets, check part boundaries and delays. */
        static const uint32_t bounds[] = {1, 55, 67, 78, 86, 89, 92};
        size_t part = 0, off = 0;
        bool ok = true, part_started = false;
        for (uint32_t i = 0; i < g_plan.step_count && ok; i++) {
            uint32_t slen = g_plan.steps[i].len + g_plan.steps[i].literal_len;
            if (part_started && g_plan.steps[i].delay_ms != 0) { ok = false; break; }
            if (!part_started) {
                if (g_plan.steps[i].delay_ms != (part > 0 ? 7 : 0)) { ok = false; break; }
                part_started = true;
            }
            off += slen;
            while (part < sizeof bounds / sizeof bounds[0] && off == bounds[part]) {
                part++;
                part_started = false;
            }
        }
        check_ok("tlsrec+split boundaries/delays",
                 ok && off == 92 && part == sizeof bounds / sizeof bounds[0] &&
                     !part_started);
        free(ir);
    }

    /* Split with only out-of-range rewritten cuts keeps tlsrec steps and no SPLIT flag. */
    d2_tir_reset(&g_spec);
    p = d2_tir_add_profile(&g_spec, FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO);
    t = d2_tir_add_stage(p, FIRC_D2_OP_TLSREC);
    d2_tir_add_pos(t, FIRC_D2_POS_NUM, 10);
    s = d2_tir_add_stage(p, FIRC_D2_OP_SPLIT);
    s->st.delay_ms = 100;
    d2_tir_add_pos(s, FIRC_D2_POS_NUM, 1000);
    d2_tir_add_pos(s, FIRC_D2_POS_SNI, 500);
    ir = d2_tir_build(&g_spec, NULL);
    if (ir != NULL) {
        check("tlsrec+split-no-cuts ok", D2_PLAN_OK,
              d2_plan_build_flow(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &v, &g_plan));
        check("tlsrec+split-no-cuts flags", D2_PLAN_FLAG_TLSREC, g_plan.flags);
        check("tlsrec+split-no-cuts steps", 4, g_plan.step_count);
        bool no_delay = true;
        for (uint32_t i = 0; i < g_plan.step_count; i++) {
            if (g_plan.steps[i].delay_ms != 0) { no_delay = false; }
        }
        check_ok("tlsrec+split-no-cuts no delay", no_delay);
        free(ir);
    }
}

static void test_plan_zero_cut_tlsrec_split(void) {
    d2_flight_collector_t c;
    d2_flight_view_t v;
    d2_flight_init(&c, g_colbuf, sizeof g_colbuf);
    check("zero-cut tlsrec/split hello complete", D2_FLIGHT_COMPLETE_TLS,
          d2_flight_feed(&c, HELLO_WWW, sizeof HELLO_WWW, 0));
    check_ok("zero-cut tlsrec/split view", d2_flight_view(&c, &v));

    /* [tlsrec, split] with every tlsrec position dropped/out-of-range: tlsrec
     * is a no-op rewrite and split alone resolves raw anchors on the original
     * flight, emitting SPLIT-only flags/delay/parts over unchanged bytes. */
    d2_tir_reset(&g_spec);
    d2_test_profile_t *p = d2_tir_add_profile(&g_spec, FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO);
    d2_test_stage_t *t = d2_tir_add_stage(p, FIRC_D2_OP_TLSREC);
    d2_tir_add_pos(t, FIRC_D2_POS_NUM, 0);
    d2_tir_add_pos(t, FIRC_D2_POS_NUM, 100);
    d2_tir_add_pos(t, FIRC_D2_POS_NUM, -82);
    d2_tir_add_pos(t, FIRC_D2_POS_SNI, 1000);
    d2_test_stage_t *s = d2_tir_add_stage(p, FIRC_D2_OP_SPLIT);
    s->st.delay_ms = 9;
    d2_tir_add_pos(s, FIRC_D2_POS_SNI, 0);
    d2_tir_add_pos(s, FIRC_D2_POS_MIDSLD, 0);
    firc_d2_ir_t *ir = d2_tir_build(&g_spec, NULL);
    check_ok("zero-cut tlsrec/split ir", ir != NULL);
    if (ir != NULL) {
        check("zero-cut tlsrec split fallback ok", D2_PLAN_OK,
              d2_plan_build_flow(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &v, &g_plan));
        check("zero-cut tlsrec split magic", D2_FLOW_PLAN_MAGIC, g_plan.magic);
        check("zero-cut tlsrec split consumed", 82, g_plan.consumed);
        check("zero-cut tlsrec split rewritten len", 82, g_plan.rewritten_len);
        check("zero-cut tlsrec split flags", D2_PLAN_FLAG_SPLIT, g_plan.flags);
        check("zero-cut tlsrec split steps", 3, g_plan.step_count);
        check_ok("zero-cut tlsrec split raw anchor ranges",
                 g_plan.steps[0].offset == 0 && g_plan.steps[0].len == 61 &&
                     g_plan.steps[1].offset == 61 && g_plan.steps[1].len == 7 &&
                     g_plan.steps[2].offset == 68 && g_plan.steps[2].len == 14);
        check_ok("zero-cut tlsrec split delays",
                 g_plan.steps[0].delay_ms == 0 && g_plan.steps[1].delay_ms == 9 &&
                     g_plan.steps[2].delay_ms == 9);
        check("zero-cut tlsrec split step bytes", 82, (long)(sum_step_bytes(&g_plan)));
        size_t n = materialize_plan(&g_plan, HELLO_WWW, g_out, sizeof g_out);
        check("zero-cut tlsrec split materialized len", sizeof HELLO_WWW, (long)(n));
        check_mem("zero-cut tlsrec split bytes unchanged", HELLO_WWW, g_out,
                  sizeof HELLO_WWW);
        free(ir);
    }

    /* Both stages resolve zero effective cuts -> not applicable and cleared. */
    d2_tir_reset(&g_spec);
    p = d2_tir_add_profile(&g_spec, FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO);
    t = d2_tir_add_stage(p, FIRC_D2_OP_TLSREC);
    d2_tir_add_pos(t, FIRC_D2_POS_NUM, 100);
    s = d2_tir_add_stage(p, FIRC_D2_OP_SPLIT);
    s->st.delay_ms = 9;
    d2_tir_add_pos(s, FIRC_D2_POS_NUM, 1000);
    d2_tir_add_pos(s, FIRC_D2_POS_SNI, 500);
    ir = d2_tir_build(&g_spec, NULL);
    check_ok("zero-cut both stages ir", ir != NULL);
    if (ir != NULL) {
        check("zero-cut both stages not applicable", D2_PLAN_NOT_APPLICABLE,
              d2_plan_build_flow(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &v, &g_plan));
        check_ok("zero-cut both stages clears plan",
                 g_plan.magic == 0 && g_plan.consumed == 0 && g_plan.rewritten_len == 0 &&
                     g_plan.flags == 0 && g_plan.step_count == 0);
        free(ir);
    }
}

static void test_limits_and_raw(void) {
    d2_flight_collector_t c;
    d2_flight_view_t v;
    /* Plan overflow: >256 steps through tlsrec over many original records. */
    size_t hs_len = build_hello(g_buf, sizeof g_buf, "www.example.com", 1, 220);
    size_t flen = 0;
    check_ok("overflow hello built", hs_len > 250 && hs_len < 500);
    for (size_t i = 0; i < hs_len; i++) {
        flen = append_record(g_buf2, flen, 0x03, g_buf + i, 1);
    }
    d2_flight_init(&c, g_colbuf, sizeof g_colbuf);
    enum d2_flight_status st = D2_FLIGHT_NEED_MORE;
    const size_t feed[] = {100, 200, 300, 1000, 1000};
    feed_chunks(&c, g_buf2, flen, feed, sizeof feed / sizeof feed[0], 0, &st);
    check("many tiny records complete", D2_FLIGHT_COMPLETE_TLS, st);
    check_ok("many tiny records view", d2_flight_view(&c, &v));
    d2_tir_reset(&g_spec);
    d2_test_profile_t *p = d2_tir_add_profile(&g_spec, FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO);
    d2_test_stage_t *t = d2_tir_add_stage(p, FIRC_D2_OP_TLSREC);
    d2_tir_add_pos(t, FIRC_D2_POS_NUM, 10);
    firc_d2_ir_t *ir = d2_tir_build(&g_spec, NULL);
    if (ir != NULL) {
        check("plan overflow -> too_large", D2_PLAN_TOO_LARGE,
              d2_plan_build_flow(ir, g_buf2, flen, 443, &v, &g_plan));
        check("overflow clears plan", 0, g_plan.step_count);
        free(ir);
    }

    /* Raw-requirement strategies rejected cleanly. */
    d2_flight_init(&c, g_colbuf, sizeof g_colbuf);
    check("raw hello complete", D2_FLIGHT_COMPLETE_TLS,
          d2_flight_feed(&c, HELLO_WWW, sizeof HELLO_WWW, 0));
    check_ok("raw hello view", d2_flight_view(&c, &v));
    d2_tir_reset(&g_spec);
    p = d2_tir_add_profile(&g_spec, FIRC_D2_PAYLOAD_ALL);
    d2_test_stage_t *fs = d2_tir_add_stage(p, FIRC_D2_OP_FAKE);
    fs->st.blob_asset = 0; /* requirements helper only checks op -> raw */
    ir = d2_tir_build(&g_spec, NULL);
    /* Builder has asset_count 0; requirements derive sees fake stage raw bit anyway. */
    if (ir != NULL) {
        check("raw requirement rejected", D2_PLAN_UNSUPPORTED,
              d2_plan_build_flow(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &v, &g_plan));
        free(ir);
    }
    d2_tir_reset(&g_spec);
    p = d2_tir_add_profile(&g_spec, FIRC_D2_PAYLOAD_ALL);
    d2_test_stage_t *s0 = d2_tir_add_stage(p, FIRC_D2_OP_TLSREC);
    d2_tir_add_pos(s0, FIRC_D2_POS_NUM, 10);
    d2_test_stage_t *s1 = d2_tir_add_stage(p, FIRC_D2_OP_MULTISPLIT);
    d2_tir_add_pos(s1, FIRC_D2_POS_NUM, 20);
    ir = d2_tir_build(&g_spec, NULL);
    if (ir != NULL) {
        check("mixed raw strategy rejected", D2_PLAN_UNSUPPORTED,
              d2_plan_build_flow(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &v, &g_plan));
        free(ir);
    }
    /* Mixed IR (flow-only profile + raw profile): whole-IR raw bits do not
     * block the flow planner; the selected profile decides. */
    d2_tir_reset(&g_spec);
    d2_test_profile_t *fp = d2_tir_add_profile(&g_spec, FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO);
    d2_tir_add_port(fp, 443, 443);
    d2_test_stage_t *fsp = d2_tir_add_stage(fp, FIRC_D2_OP_SPLIT);
    d2_tir_add_pos(fsp, FIRC_D2_POS_NUM, 10);
    d2_test_profile_t *rp = d2_tir_add_profile(&g_spec, FIRC_D2_PAYLOAD_ALL);
    d2_tir_add_port(rp, 8443, 8443);
    d2_test_stage_t *rms = d2_tir_add_stage(rp, FIRC_D2_OP_MULTISPLIT);
    d2_tir_add_pos(rms, FIRC_D2_POS_NUM, 20);
    ir = d2_tir_build(&g_spec, NULL);
    if (ir != NULL) {
        check("mixed ir requirements include raw", 1,
              (firc_d2_requirements(ir) & FIRC_D2_REQ_RAW_MASK) != 0);
        d2_flight_init(&c, g_colbuf, sizeof g_colbuf);
        check("mixed hello complete", D2_FLIGHT_COMPLETE_TLS,
              d2_flight_feed(&c, HELLO_WWW, sizeof HELLO_WWW, 0));
        check_ok("mixed hello view", d2_flight_view(&c, &v));
        check("mixed ir flow profile selected on 443", D2_PLAN_OK,
              d2_plan_build_flow(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &v, &g_plan));
        check("mixed ir flow plan steps", 2, g_plan.step_count);
        check("mixed ir raw profile selected on 8443", D2_PLAN_UNSUPPORTED,
              d2_plan_build_flow(ir, HELLO_WWW, sizeof HELLO_WWW, 8443, &v, &g_plan));
        check("mixed ir no profile -> not_applicable", D2_PLAN_NOT_APPLICABLE,
              d2_plan_build_flow(ir, HELLO_WWW, sizeof HELLO_WWW, 4433, &v, &g_plan));
        free(ir);
    }
    /* tlsrec on HTTP profile yields clean not_applicable. */
    const char *req = "GET / HTTP/1.1\r\n\r\n";
    d2_flight_init(&c, g_colbuf, sizeof g_colbuf);
    check("http for tlsrec complete", D2_FLIGHT_COMPLETE_HTTP,
          d2_flight_feed(&c, (const uint8_t *)req, strlen(req), 0));
    check_ok("http tlsrec view", d2_flight_view(&c, &v));
    d2_tir_reset(&g_spec);
    p = d2_tir_add_profile(&g_spec, FIRC_D2_PAYLOAD_ALL);
    s0 = d2_tir_add_stage(p, FIRC_D2_OP_TLSREC);
    d2_tir_add_pos(s0, FIRC_D2_POS_NUM, 4);
    ir = d2_tir_build(&g_spec, NULL);
    if (ir != NULL) {
        check("tlsrec on HTTP not_applicable", D2_PLAN_NOT_APPLICABLE,
              d2_plan_build_flow(ir, (const uint8_t *)req, strlen(req), 80, &v, &g_plan));
        free(ir);
    }
    /* Input bounds errors. */
    free(NULL);
}

static void test_fixtures(void) {
    d2_registry_t reg;
    d2_entry_view_t view = {0};
    check_ok("load flow fixture", load_fixture_view("d2_flow.snap", &reg, &view));
    if (view.ir != NULL) {
        d2_flight_collector_t c;
        d2_flight_view_t v;
        d2_flight_init(&c, g_colbuf, sizeof g_colbuf);
        check("fixture hello complete", D2_FLIGHT_COMPLETE_TLS,
              d2_flight_feed(&c, HELLO_WWW, sizeof HELLO_WWW, 0));
        check_ok("fixture view", d2_flight_view(&c, &v));
        enum d2_plan_status ps = d2_plan_build_flow(view.ir, HELLO_WWW, sizeof HELLO_WWW, 443,
                                                     &v, &g_plan);
        check("fixture flow plan", D2_PLAN_OK, ps);
        check("fixture flow steps", 3, g_plan.step_count);
        check_ok("fixture flow ranges", g_plan.steps[0].len == 1 &&
                                            g_plan.steps[1].offset == 1 &&
                                            g_plan.steps[1].len == 67 &&
                                            g_plan.steps[2].offset == 68 &&
                                            g_plan.steps[2].len == 14);
    }
    d2_registry_free(&reg);
    check_ok("load raw fixture", load_fixture_view("d2_raw.snap", &reg, &view));
    if (view.ir != NULL) {
        d2_flight_collector_t c;
        d2_flight_view_t v;
        d2_flight_init(&c, g_colbuf, sizeof g_colbuf);
        d2_flight_feed(&c, HELLO_WWW, sizeof HELLO_WWW, 0);
        check_ok("raw fixture view", d2_flight_view(&c, &v));
        check("fixture raw unsupported", D2_PLAN_UNSUPPORTED,
              d2_plan_build_flow(view.ir, HELLO_WWW, sizeof HELLO_WWW, 443, &v, &g_plan));
    }
    d2_registry_free(&reg);
}

int main(void) {
    test_collector_tls();
    test_collector_tls_records();
    test_collector_errors_http();
    test_positions_and_profiles();
    test_plan_split();
    test_plan_tlsrec();
    test_plan_tlsrec_split();
    test_plan_zero_cut_tlsrec_split();
    test_limits_and_raw();
    test_fixtures();
    return unit_done("d2_flightmatch");
}
