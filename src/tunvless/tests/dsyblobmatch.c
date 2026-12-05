#include <stdint.h>
#include <string.h>
#include "unit.h"
#include "dsy-hello.h"
#include "../src/desync/dsyhello.h"
#include "../src/desync/dsyblob.h"

static const char tmpl_b64[] =
    "FgMBAqMBAAKfAwNBiIItT/2BSJ7nkGUfugV7/6da+VuKj0WLQfA9G93j+CCbI6XSIR6f54Vs/GGA"
    "Oj+6uWC6sw6YJ2z3OChlgF1AOAAiEwETAxMCwCvAL8ypzKjALMAwwArACcATwBQAnACdAC8ANQEA"
    "AjQAAAAWABQAABF3d3cubWljcm9zb2Z0LmNvbQAXAAD/AQABAAAKAA4ADAAdABcAGAAZAQABAQAL"
    "AAIBAAAjAAAAEAAOAAwCaDIIaHR0cC8xLjEABQAFAQAAAAAAIgAKAAgEAwUDBgMCAwASAAAAMwBr"
    "AGkAHQAgaRUWKW2t1WiIJy/er6w8TKTk2Mj7QYf0dk4O+mTE6SkAFwBBBP5iuQjIwyq5hzeEQmtc"
    "zcnKYjjT2ZmKxC3G0KNgshJUQY5SXuOr+cIHgdz48mqRQC/LpP9vJMdNd3ctb+B3qpIAKwAFBAME"
    "AwMADQAYABYEAwUDBgMIBAgFCAYEAQUBBgECAwIBAC0AAgEBABwAAkABABsABwYAAQACAAP+DQEZ"
    "AAABAAMhACBi6IPYlwWKvqHyY07Ok4SOz+fdsuSHBqwRGb4OcYfxpgDv2GsnXsCnXUJOjNzznxxR"
    "Yu//W+3I/e5vu4ibsTCcZkKrD2aJGIsRwW3nKuuWO39SeNv4bQT3lRqo8GRSBznwqB0NFja3GA7I"
    "RCf+8zHw3ox09aHYj29Fl2l5Xi7UsCwMGm/MzpDH3cZglfPCGd5QgL/e8iVjFSZjCR/F3zL16pzS"
    "/5lOZ6LlGpSF4982pYNLChyv10jJS4on3Vh/lfJr3isS0+xNaTecE5sWsEVSOHdp76plGbzCk02w"
    "G39bQf+vulBRw/EnCSX1YJAJseXAx0J4VDsjGX2OchO0081jtsRKKD1FPovbhE94ZDBp4hs=";

static size_t b64_decode(const char *s, uint8_t *out) {
    uint32_t acc = 0;
    int bits = 0;
    size_t n = 0;
    for (; *s && *s != '='; s++) {
        const char *p = strchr("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", *s);
        acc = (acc << 6) | (uint32_t)(p - "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/");
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out[n++] = (uint8_t)(acc >> bits);
        }
    }
    return n;
}

static size_t get16(const uint8_t *b, size_t at) { return ((size_t)b[at] << 8) | b[at + 1]; }
static size_t get24(const uint8_t *b, size_t at) { return ((size_t)b[at] << 16) | ((size_t)b[at + 1] << 8) | b[at + 2]; }

static void default_blob_is_awgm_template(void) {
    uint8_t want[1024], out[1024];
    size_t wn = b64_decode(tmpl_b64, want), n = 0;
    struct dsy_hello h;
    check("template decodes to 680 bytes", 680, (long)wn);
    check("fixture parses", 1, dsy_hello_parse(dsy_hello_rutracker, 255, &h));
    check("default blob ok", 0, dsy_blob(&h, "fake_default_tls", NULL, out, sizeof out, &n));
    check("default blob length", 680, (long)n);
    check_mem("default blob bytes", want, out, wn);
    check("exported length", 680, (long)dsy_fake_default_tls_len);
    check_mem("exported bytes", want, dsy_fake_default_tls, wn);
    check("default blob ignores real", 0, dsy_blob(NULL, "fake_default_tls", NULL, out, sizeof out, &n));
    check_mem("default blob bytes without real", want, out, wn);
}

static void reasm_is_the_real_hello(void) {
    uint8_t out[1024];
    size_t n = 0;
    struct dsy_hello h;
    dsy_hello_parse(dsy_hello_rutracker, 255, &h);
    check("reasm ok", 0, dsy_blob(&h, "reasm_data", NULL, out, sizeof out, &n));
    check("reasm length", 255, (long)n);
    check_mem("reasm bytes", dsy_hello_rutracker, out, 255);
}

static void reasm_trims_trailing_bytes(void) {
    uint8_t in[300], out[1024];
    size_t n = 0;
    struct dsy_hello h;
    memcpy(in, dsy_hello_rutracker, 255);
    memset(in + 255, 0x17, 10);
    in[3] = 1;
    in[4] = 4;
    check("padded hello parses", 1, dsy_hello_parse(in, 265, &h));
    check("padded end", 265, (long)h.end);
    check("trim ok", 0, dsy_blob(&h, "reasm_data", NULL, out, sizeof out, &n));
    check("trim length", 255, (long)n);
    check_mem("trim bytes", dsy_hello_rutracker, out, 255);
}

static void reasm_keeps_two_records(void) {
    uint8_t in[300], out[1024];
    size_t n = 0;
    struct dsy_hello h;
    memcpy(in, dsy_hello_rutracker, 5);
    in[3] = 0;
    in[4] = 50;
    memcpy(in + 5, dsy_hello_rutracker + 5, 50);
    memcpy(in + 55, dsy_hello_rutracker, 3);
    in[58] = 0;
    in[59] = 200;
    memcpy(in + 60, dsy_hello_rutracker + 55, 200);
    check("two-record hello parses", 1, dsy_hello_parse(in, 260, &h));
    check("two-record ok", 0, dsy_blob(&h, "reasm_data", NULL, out, sizeof out, &n));
    check("two-record length", 260, (long)n);
    check_mem("two-record bytes", in, out, 260);
    check("two-record sni refused", -1, dsy_blob(&h, "reasm_data", "google.com", out, sizeof out, &n));
}

static void sni_replaced_lengths_fixed(void) {
    uint8_t out[1024];
    size_t n = 0;
    struct dsy_hello h, r;
    dsy_hello_parse(dsy_hello_rutracker, 255, &h);
    check("sni ok", 0, dsy_blob(&h, "reasm_data", "google.com", out, sizeof out, &n));
    check("sni length", 252, (long)n);
    check("result parses", 1, dsy_hello_parse(out, n, &r));
    check("host start", 109, (long)r.host);
    check("host length", 10, (long)(r.host_end - r.host));
    check_mem("host bytes", "google.com", out + r.host, 10);
    check("record length", 247, (long)get16(out, 3));
    check("handshake length", 243, (long)get24(out, 6));
    check("extensions length", 0x9b - 3, (long)get16(out, 98));
    check("sni extension length", 15, (long)get16(out, 102));
    check("server name list length", 13, (long)get16(out, 104));
    check("name length", 10, (long)get16(out, 107));
    check_mem("record header kept", dsy_hello_rutracker, out, 3);
    check_mem("handshake type and version kept", dsy_hello_rutracker + 5, out + 5, 1);
    check_mem("hello body kept", dsy_hello_rutracker + 9, out + 9, 98 - 9);
    check_mem("extension type kept", dsy_hello_rutracker + 100, out + 100, 2);
    check_mem("name type kept", dsy_hello_rutracker + 106, out + 106, 1);
    check_mem("suffix kept", dsy_hello_rutracker + 122, out + 119, 255 - 122);
    check("suffix end", 252, (long)(119 + 255 - 122));
}

static void sni_grows(void) {
    uint8_t out[1024];
    size_t n = 0;
    struct dsy_hello h, r;
    dsy_hello_parse(dsy_hello_rutracker, 255, &h);
    check("longer sni ok", 0, dsy_blob(&h, "reasm_data", "very.long.example.org", out, sizeof out, &n));
    check("longer sni length", 255 + 8, (long)n);
    check("longer parses", 1, dsy_hello_parse(out, n, &r));
    check("longer record length", 250 + 8, (long)get16(out, 3));
    check("longer handshake length", 246 + 8, (long)get24(out, 6));
    check("longer name length", 21, (long)get16(out, 107));
}

static void sni_on_default_blob(void) {
    uint8_t tmpl[1024], out[1024];
    size_t tn = b64_decode(tmpl_b64, tmpl), n = 0;
    struct dsy_hello t, r, h;
    dsy_hello_parse(dsy_hello_rutracker, 255, &h);
    check("template parses", 1, dsy_hello_parse(tmpl, tn, &t));
    check("template host", 1, t.has_host);
    check("sni on default ok", 0, dsy_blob(&h, "fake_default_tls", "dl.google.com", out, sizeof out, &n));
    check("sni on default length", (long)(tn - (t.host_end - t.host) + 13), (long)n);
    check("default result parses", 1, dsy_hello_parse(out, n, &r));
    check("default host start", (long)t.host, (long)r.host);
    check_mem("default host bytes", "dl.google.com", out + r.host, 13);
    check_mem("default record header", tmpl, out, 3);
    check_mem("default handshake type", tmpl + 5, out + 5, 1);
    check_mem("default hello body", tmpl + 9, out + 9, t.extlen - 9);
    check_mem("default extension head", tmpl + t.extlen + 2, out + t.extlen + 2, t.sniext - 2 - (t.extlen + 2));
    check_mem("default name type", tmpl + t.sniext + 2, out + t.sniext + 2, t.host - 2 - (t.sniext + 2));
    check_mem("default suffix", tmpl + t.host_end, out + r.host_end, tn - t.host_end);
    long d = 13 - (long)(t.host_end - t.host);
    check("default record length", (long)get16(tmpl, 3) + d, (long)get16(out, 3));
    check("default handshake length", (long)get24(tmpl, 6) + d, (long)get24(out, 6));
    check("default extensions length", (long)get16(tmpl, t.extlen) + d, (long)get16(out, t.extlen));
    check("default sni extension length", (long)get16(tmpl, t.sniext - 2) + d, (long)get16(out, t.sniext - 2));
    check("default list length", (long)get16(tmpl, t.sniext) + d, (long)get16(out, t.sniext));
    check("default name length", 13, (long)get16(out, t.host - 2));
}

static void hello_without_sni_is_kept(void) {
    uint8_t in[255], out[1024];
    size_t n = 0;
    struct dsy_hello h;
    memcpy(in, dsy_hello_rutracker, 255);
    in[101] = 1;
    check("sni-less parses", 1, dsy_hello_parse(in, 255, &h));
    check("sni-less has no host", 0, h.has_host);
    check("sni-less ok", 0, dsy_blob(&h, "reasm_data", "google.com", out, sizeof out, &n));
    check("sni-less length", 255, (long)n);
    check_mem("sni-less bytes", in, out, 255);
}

static void invalid_sni_refused(void) {
    uint8_t out[1024];
    char big[256];
    size_t n = 0;
    struct dsy_hello h;
    dsy_hello_parse(dsy_hello_rutracker, 255, &h);
    memset(big, 'a', 254);
    big[254] = 0;
    check("empty sni", -1, dsy_blob(&h, "reasm_data", "", out, sizeof out, &n));
    check("254-byte sni", -1, dsy_blob(&h, "reasm_data", big, out, sizeof out, &n));
    big[253] = 0;
    check("253-byte sni on default", 0, dsy_blob(&h, "fake_default_tls", big, out, sizeof out, &n));
    check("space in sni", -1, dsy_blob(&h, "reasm_data", "a b", out, sizeof out, &n));
    check("crlf in sni", -1, dsy_blob(&h, "reasm_data", "a\r\nb", out, sizeof out, &n));
    check("tab in sni", -1, dsy_blob(&h, "reasm_data", "a\tb", out, sizeof out, &n));
}

static void refusals(void) {
    uint8_t out[1024];
    size_t n = 0;
    struct dsy_hello h;
    dsy_hello_parse(dsy_hello_rutracker, 255, &h);
    check("unknown blob", -1, dsy_blob(&h, "0x00000000", NULL, out, sizeof out, &n));
    check("reasm without real", -1, dsy_blob(NULL, "reasm_data", NULL, out, sizeof out, &n));
    check("cap exactly fits", 0, dsy_blob(&h, "reasm_data", NULL, out, 255, &n));
    check("cap one short", -1, dsy_blob(&h, "reasm_data", NULL, out, 254, &n));
    check("default cap one short", -1, dsy_blob(&h, "fake_default_tls", NULL, out, 679, &n));
    check("sni longer than cap", -1, dsy_blob(&h, "reasm_data", "google.com.example.org", out, 260, &n));
    check("sni cap fits source", 0, dsy_blob(&h, "reasm_data", "google.com", out, 255, &n));
    check("sni cap short of source", -1, dsy_blob(&h, "reasm_data", "google.com", out, 254, &n));
    check("growing sni cap exactly fits", 0, dsy_blob(&h, "reasm_data", "www.google.com", out, 256, &n));
    check("growing sni cap one short", -1, dsy_blob(&h, "reasm_data", "www.google.com", out, 255, &n));
}

int main(void) {
    default_blob_is_awgm_template();
    reasm_is_the_real_hello();
    reasm_trims_trailing_bytes();
    reasm_keeps_two_records();
    sni_replaced_lengths_fixed();
    sni_grows();
    sni_on_default_blob();
    hello_without_sni_is_kept();
    invalid_sni_refused();
    refusals();
    return unit_done("dsyblobmatch");
}
