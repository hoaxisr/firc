#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include "unit.h"
#include "dsy-files.h"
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
    check("default blob ok", 0, dsy_blob(&h, "fake_default_tls", "", 0, out, sizeof out, &n));
    check("default blob length", 680, (long)n);
    check_mem("default blob bytes", want, out, wn);
    check("exported length", 680, (long)sizeof dsy_fake_default_tls);
    check_mem("exported bytes", want, dsy_fake_default_tls, wn);
    check("default blob ignores real", 0, dsy_blob(NULL, "fake_default_tls", "", 0, out, sizeof out, &n));
    check_mem("default blob bytes without real", want, out, wn);
}

static void reasm_is_the_real_hello(void) {
    uint8_t out[1024];
    size_t n = 0;
    struct dsy_hello h;
    dsy_hello_parse(dsy_hello_rutracker, 255, &h);
    check("reasm ok", 0, dsy_blob(&h, "reasm_data", "", 0, out, sizeof out, &n));
    check("reasm length", 255, (long)n);
    check_mem("reasm bytes", dsy_hello_rutracker, out, 255);
}

static void reasm_is_the_records_of_the_hello(void) {
    uint8_t in[300], out[1024];
    size_t n = 0;
    struct dsy_hello h;
    memcpy(in, dsy_hello_rutracker, 255);
    memset(in + 255, 0x17, 10);
    in[3] = 1;
    in[4] = 4;
    check("padded hello parses", 1, dsy_hello_parse(in, 265, &h));
    check("padded end", 265, (long)h.end);
    check("reasm_keeps_what_the_record_holds", 0, dsy_blob(&h, "reasm_data", "", 0, out, sizeof out, &n));
    check("reasm_keeps_what_the_record_holds: length", 265, (long)n);
    check_mem("reasm_keeps_what_the_record_holds: bytes", in, out, 265);
    in[3] = 0;
    in[4] = 250;
    check("bytes behind the record parse", 1, dsy_hello_parse(in, 265, &h));
    check("bytes behind the record are cut", 0, dsy_blob(&h, "reasm_data", "", 0, out, sizeof out, &n));
    check("bytes behind the record are cut: length", 255, (long)n);
}

static void reasm_keeps_a_first_record_of_three_bytes(void) {
    uint8_t in[300], out[1024];
    size_t n = 0;
    struct dsy_hello h;
    memcpy(in, dsy_hello_rutracker, 8);
    in[3] = 0;
    in[4] = 3;
    memcpy(in + 8, dsy_hello_rutracker, 3);
    in[11] = 0;
    in[12] = 247;
    memcpy(in + 13, dsy_hello_rutracker + 8, 247);
    check("three bytes first: parses", 1, dsy_hello_parse(in, 260, &h));
    check("three bytes first", 0, dsy_blob(&h, "reasm_data", "", 0, out, sizeof out, &n));
    check("three bytes first: length", 260, (long)n);
    check_mem("three bytes first: bytes", in, out, 260);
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
    check("two-record ok", 0, dsy_blob(&h, "reasm_data", "", 0, out, sizeof out, &n));
    check("two-record length", 260, (long)n);
    check_mem("two-record bytes", in, out, 260);
    memset(out, 0, sizeof out);
    check("a new name over two records", 0, dsy_blob(&h, "reasm_data", "google.com", 0, out, sizeof out, &n));
    check("a new name over two records leaves the length", 260, (long)n);
    check_mem("a new name over two records leaves the bytes", in, out, 260);
}

static void sni_replaced_lengths_fixed(void) {
    uint8_t out[1024];
    size_t n = 0;
    struct dsy_hello h, r;
    dsy_hello_parse(dsy_hello_rutracker, 255, &h);
    check("sni ok", 0, dsy_blob(&h, "reasm_data", "google.com", 0, out, sizeof out, &n));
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
    check("longer sni ok", 0, dsy_blob(&h, "reasm_data", "very.long.example.org", 0, out, sizeof out, &n));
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
    check("sni on default ok", 0, dsy_blob(&h, "fake_default_tls", "dl.google.com", 0, out, sizeof out, &n));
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
    check("sni-less ok", 0, dsy_blob(&h, "reasm_data", "google.com", 0, out, sizeof out, &n));
    check("sni-less length", 255, (long)n);
    check_mem("sni-less bytes", in, out, 255);
}

static void longest_name(void) {
    uint8_t out[1024];
    char big[64];
    size_t n = 0;
    struct dsy_hello h, r;
    dsy_hello_parse(dsy_hello_rutracker, 255, &h);
    memset(big, 'a', 63);
    big[63] = 0;
    check("63-byte name", 0, dsy_blob(&h, "fake_default_tls", big, 0, out, sizeof out, &n));
    check("63-byte name length", 680 - 17 + 63, (long)n);
    check("63-byte name parses", 1, dsy_hello_parse(out, n, &r));
    check_mem("63-byte name bytes", big, out + r.host, 63);
}

static void refusals(void) {
    uint8_t out[1024];
    size_t n = 0;
    struct dsy_hello h;
    dsy_hello_parse(dsy_hello_rutracker, 255, &h);
    check("unknown blob", DSY_BLOB_SYSTEM, dsy_blob(&h, "no_such_blob", "", 0, out, sizeof out, &n));
    check("reasm without real", DSY_BLOB_SYSTEM, dsy_blob(NULL, "reasm_data", "", 0, out, sizeof out, &n));
    check("cap exactly fits", 0, dsy_blob(&h, "reasm_data", "", 0, out, 255, &n));
    check("cap one short", -1, dsy_blob(&h, "reasm_data", "", 0, out, 254, &n));
    check("default cap one short", -1, dsy_blob(&h, "fake_default_tls", "", 0, out, 679, &n));
    check("sni longer than cap", -1, dsy_blob(&h, "reasm_data", "google.com.example.org", 0, out, 260, &n));
    check("sni cap fits source", 0, dsy_blob(&h, "reasm_data", "google.com", 0, out, 255, &n));
    check("sni cap short of source", -1, dsy_blob(&h, "reasm_data", "google.com", 0, out, 254, &n));
    check("growing sni cap exactly fits", 0, dsy_blob(&h, "reasm_data", "www.google.com", 0, out, 256, &n));
    check("growing sni cap one short", -1, dsy_blob(&h, "reasm_data", "www.google.com", 0, out, 255, &n));
}

static size_t without_session_id(uint8_t *b) {
    memcpy(b, dsy_hello_rutracker, 255);
    memmove(b + 44, b + 76, 255 - 76);
    b[43] = 0;
    b[4] = 250 - 32;
    b[8] = 246 - 32;
    return 255 - 32;
}

static void dupsid_needs_equal_lengths(void) {
    uint8_t in[255], want[1024], out[1024];
    size_t n = 0;
    struct dsy_hello h;
    dsy_hello_parse(dsy_hello_rutracker, 255, &h);
    memcpy(want, dsy_fake_default_tls, sizeof dsy_fake_default_tls);
    memcpy(want + 44, dsy_hello_rutracker + 44, 32);
    check("dupsid plays", 0, dsy_blob(&h, "fake_default_tls", "", DSY_DUPSID, out, sizeof out, &n));
    check("dupsid keeps the length", 680, (long)n);
    check_mem("dupsid copies the session id alone", want, out, 680);
    check("the hello without a session id parses", 1, dsy_hello_parse(in, without_session_id(in), &h));
    check("dupsid_needs_equal_lengths plays", 0, dsy_blob(&h, "fake_default_tls", "", DSY_DUPSID, out, sizeof out, &n));
    check_mem("dupsid_needs_equal_lengths", dsy_fake_default_tls, out, 680);
}

static void padencap_needs_padding_last(void) {
    uint8_t in[255], out[1024];
    size_t n = 0;
    struct dsy_hello h;
    dsy_hello_parse(dsy_hello_rutracker, 255, &h);
    check("padencap adds the padding", 0, dsy_blob(&h, "reasm_data", "", DSY_PADENCAP, out, sizeof out, &n));
    check("padencap adds four bytes", 259, (long)n);
    check("padencap record length", 250 + 4 + 255, (long)get16(out, 3));
    check("padencap handshake length", 246 + 4 + 255, (long)get24(out, 6));
    check("padencap extensions length", 0x9b + 4 + 255, (long)get16(out, 98));
    check("padencap extension type", 21, (long)get16(out, 255));
    check("padencap extension length", 255, (long)get16(out, 257));
    check_mem("padencap keeps the extensions", dsy_hello_rutracker + 100, out + 100, 155);
    memcpy(in, dsy_hello_rutracker, 255);
    in[247] = 21;
    dsy_hello_parse(in, 255, &h);
    check("padencap over a last padding", 0, dsy_blob(&h, "reasm_data", "", DSY_PADENCAP, out, sizeof out, &n));
    check("padencap over a last padding adds nothing", 255, (long)n);
    check("padencap over a last padding: record length", 250 + 255, (long)get16(out, 3));
    check("padencap over a last padding: its length", 5 + 255, (long)get16(out, 248));
    memcpy(in, dsy_hello_rutracker, 255);
    in[123] = 21;
    dsy_hello_parse(in, 255, &h);
    check("padencap over an inner padding", 0, dsy_blob(&h, "reasm_data", "a.com", DSY_PADENCAP, out, sizeof out, &n));
    check("padencap_needs_padding_last: length", 255, (long)n);
    check_mem("padencap_needs_padding_last", in, out, 255);
}

static int mod(const uint8_t *in, size_t n, const char *sni, uint8_t mods, uint8_t *out, size_t cap, size_t *got) {
    const struct dsy_hello h = {.b = in, .n = n, .end = n};
    return dsy_blob(&h, "reasm_data", sni, mods, out, cap, got);
}

static void a_new_name_moves_the_padding(void) {
    uint8_t in[300], out[1024];
    size_t n = 0;
    memcpy(in, dsy_hello_rutracker, 255);
    memcpy(in + 255, "\0\25\0\3abc", 7);
    in[4] = 250 + 7 - 256;
    in[3] = 1;
    in[8] = 246 + 7;
    in[99] = 0x9b + 7;
    check("a_new_name_moves_the_padding", 0, mod(in, 262, "www.example.com", DSY_PADENCAP, out, sizeof out, &n));
    check("a_new_name_moves_the_padding: length", 264, (long)n);
    check("a_new_name_moves_the_padding: record", 257 + 2 + 262, (long)get16(out, 3));
    check("a_new_name_moves_the_padding: handshake", 253 + 2 + 262, (long)get24(out, 6));
    check("a_new_name_moves_the_padding: extensions", 0x9b + 7 + 2 + 262, (long)get16(out, 98));
    check("a_new_name_moves_the_padding: the padding", 3 + 262, (long)get16(out, 259));
    check_mem("a_new_name_moves_the_padding: its bytes", "abc", out + 261, 3);
    check("padding needs four bytes of room", DSY_BLOB_ROOM, mod(dsy_hello_rutracker, 255, "", DSY_PADENCAP, out, 258, &n));
    check("padding needs no more than four", 0, mod(dsy_hello_rutracker, 255, "", DSY_PADENCAP, out, 259, &n));
}

static void a_hello_cut_before_its_session_id_is_left_alone(void) {
    static const uint8_t head[] = {0x16, 3, 1, 0, 8, 1, 0, 0, 4, 3, 3};
    for (size_t size = sizeof head; size <= 43; size++) {
        uint8_t *in = calloc(1, size), *out = malloc(size);
        size_t n = 0;
        if (!in || !out) abort();
        memcpy(in, head, sizeof head);
        check("a_hello_cut_before_its_session_id_is_left_alone", 0, mod(in, size, "", DSY_RND, out, size, &n));
        check_mem("a_hello_cut_before_its_session_id_is_left_alone: bytes", in, out, size);
        free(in);
        free(out);
    }
}

static void a_broken_hello_is_left_alone(void) {
    static const struct {
        const char *what;
        uint8_t at, to;
        int left, bare;
    } rows[] = {
        {"whole", 0, 0x16, 0, 0},
        {"record version 3", 2, 3, 0, 0},
        {"record version 4", 2, 4, 1, 1},
        {"hello version 4", 10, 4, 1, 1},
        {"a server hello", 5, 2, 1, 1},
        {"record longer than the blob", 4, 251, 1, 1},
        {"handshake longer than the blob", 8, 247, 1, 1},
        {"handshake shorter than the record", 8, 245, 0, 0},
        {"name list too short for the name", 105, 15, 1, 0},
        {"name list past its extension", 105, 17, 1, 0},
        {"not a host name", 106, 1, 1, 0},
        {"an empty name", 108, 0, 1, 0},
        {"extensions past the hello", 99, 0x9c, 1, 0},
    };
    for (size_t i = 0; i < sizeof rows / sizeof *rows; i++) {
        uint8_t in[255], out[1024];
        size_t n = 0;
        memcpy(in, dsy_hello_rutracker, 255);
        in[rows[i].at] = rows[i].to;
        check(rows[i].what, 0, mod(in, 255, "", DSY_RND | DSY_RNDSNI, out, sizeof out, &n));
        check("a_broken_hello_is_left_alone", rows[i].left, n == 255 && !memcmp(in, out, 255));
        check("a_broken_hello_is_left_alone: new random bytes", 0, mod(in, 255, "", DSY_RND, out, sizeof out, &n));
        check("a_broken_hello_is_left_alone: new random bytes", rows[i].bare, n == 255 && !memcmp(in, out, 255));
    }
}

static void a_hello_cut_in_its_session_id_is_left_alone(void) {
    for (uint8_t n = 75; n <= 76; n++) {
        uint8_t in[80], out[80];
        size_t got = 0;
        memset(out, 0, sizeof out);
        memcpy(in, dsy_hello_rutracker, sizeof in);
        in[4] = (uint8_t)(n - 5);
        in[7] = 0;
        in[8] = (uint8_t)(n - 9);
        check("a cut hello", 0, mod(in, n, "", DSY_RND, out, sizeof out, &got));
        check(n == 76 ? "a whole session id is drawn anew" : "a_hello_cut_in_its_session_id_is_left_alone", n == 75, !memcmp(in, out, n));
        check("a_hello_cut_in_its_session_id_is_left_alone: length", n, (long)got);
        in[4]++;
        check("a cut hello, a longer record", 0, mod(in, n, "", DSY_RND, out, sizeof out, &got));
        check("a record longer than its data is left alone", 0, memcmp(in, out, n));
    }
}

static void a_random_name_of_seven_letters_has_a_zone(void) {
    for (int len = 6; len <= 7; len++) {
        uint8_t in[255], out[1024];
        size_t n = 0, zone = 0;
        check("a short name", 0, dsy_blob(&(struct dsy_hello){.b = dsy_hello_rutracker, .n = 255, .end = 255}, "reasm_data",
                                          len == 7 ? "abc.com" : "ab.com", 0, in, sizeof in, &n));
        check("a_random_name_of_seven_letters_has_a_zone", 0, mod(in, n, "", DSY_RNDSNI, out, sizeof out, &n));
        for (int i = 0; i < 6; i++) zone += out[109 + len - 4] == '.' && !memcmp(out + 109 + len - 3, dsy_tlds[i], 3);
        check(len == 7 ? "seven letters: a zone" : "six letters: none", len == 7, (long)zone);
    }
}

static void markers_of_other_hellos(void) {
    uint8_t in[255];
    struct dsy_hello h;
    static const struct {
        const char *what;
        uint8_t at, to;
        int host;
    } rows[] = {
        {"a whole hello", 0, 0x16, 1},     {"name list one short", 105, 15, 0},  {"name list one long", 105, 17, 0},
        {"an empty name", 108, 0, 0},      {"an empty name of a kind", 106, 1, 0}, {"a key exchange", 5, 3, 0},
    };
    for (size_t i = 0; i < sizeof rows / sizeof *rows; i++) {
        memcpy(in, dsy_hello_rutracker, 255);
        in[rows[i].at] = rows[i].to;
        dsy_blob_markers(in, 255, &h);
        check(rows[i].what, rows[i].host, h.has_host);
    }
    memcpy(in, dsy_hello_rutracker, 76);
    in[5] = 2;
    memcpy(in + 76, "\x13\x01\0", 3);
    memcpy(in + 79, dsy_hello_rutracker + 98, 26);
    in[80] = 24;
    in[4] = 100;
    in[8] = 96;
    dsy_blob_markers(in, 105, &h);
    check("markers of a server hello", 1, h.has_host);
    check("markers of a server hello: extlen", 79, (long)h.extlen);
    check("markers of a server hello: host", 90, (long)h.host);
}

static void mods_on_a_non_tls_blob_do_nothing(void) {
    uint8_t out[1024], zero[256] = {0};
    size_t n = 0;
    struct dsy_hello h;
    const uint8_t all = DSY_RND | DSY_RNDSNI | DSY_DUPSID | DSY_PADENCAP;
    dsy_hello_parse(dsy_hello_rutracker, 255, &h);
    check("mods on zeros play", 0, dsy_blob(&h, "zero_256", "a.com", all, out, sizeof out, &n));
    check("mods on zeros keep the length", 256, (long)n);
    check_mem("mods_on_a_non_tls_blob_do_nothing", zero, out, 256);
    check("rnd on zeros plays", 0, dsy_blob(&h, "zero_256", "", DSY_RND, out, sizeof out, &n));
    check_mem("mods_on_a_non_tls_blob_do_nothing: rnd alone", zero, out, 256);
    check("mods on hex play", 0, dsy_blob(&h, "0x1603010203", "a.com", all, out, sizeof out, &n));
    check("mods on hex keep the length", 5, (long)n);
    check_mem("mods on hex keep the bytes", "\x16\x03\x01\x02\x03", out, 5);
}

static void rnd_differs_per_flow(void) {
    uint8_t a[1024], b[1024];
    size_t n = 0;
    struct dsy_hello h;
    dsy_hello_parse(dsy_hello_rutracker, 255, &h);
    check("rnd plays", 0, dsy_blob(&h, "fake_default_tls", "", DSY_RND, a, sizeof a, &n));
    check("rnd plays again", 0, dsy_blob(&h, "fake_default_tls", "", DSY_RND, b, sizeof b, &n));
    check("rnd keeps the length", 680, (long)n);
    check("rnd_differs_per_flow: random", 1, memcmp(a + 11, b + 11, 32) != 0);
    check("rnd_differs_per_flow: session id", 1, memcmp(a + 44, b + 44, 32) != 0);
    check_mem("rnd keeps the head", dsy_fake_default_tls, a, 11);
    check("rnd keeps the session id length", 32, a[43]);
    check_mem("rnd keeps the rest", dsy_fake_default_tls + 76, a + 76, 680 - 76);
}

static void rndsni_keeps_the_length_and_ends_in_a_zone(void) {
    uint8_t a[1024], b[1024];
    size_t n = 0;
    struct dsy_hello h, r;
    int bad = 0, zone = 0;
    dsy_hello_parse(dsy_hello_rutracker, 255, &h);
    check("rndsni plays", 0, dsy_blob(&h, "reasm_data", "", DSY_RNDSNI, a, sizeof a, &n));
    check("rndsni plays again", 0, dsy_blob(&h, "reasm_data", "", DSY_RNDSNI, b, sizeof b, &n));
    check("rndsni keeps the length", 255, (long)n);
    check("rndsni parses", 1, dsy_hello_parse(a, n, &r));
    check("rndsni name length", 13, (long)(r.host_end - r.host));
    for (int i = 0; i < 9; i++) bad += !(a[109 + i] >= 'a' && a[109 + i] <= 'z') && !(i && a[109 + i] >= '0' && a[109 + i] <= '9');
    check("rndsni name letters", 0, bad);
    for (int i = 0; i < 6; i++) zone += !memcmp(a + 119, dsy_tlds[i], 3);
    check("rndsni name ends in a zone", 1, zone == 1 && a[118] == '.');
    check("rndsni differs per flow", 1, memcmp(a + 109, b + 109, 9) != 0);
    check_mem("rndsni keeps the head", dsy_hello_rutracker, a, 109);
    check_mem("rndsni keeps the tail", dsy_hello_rutracker + 122, a + 122, 133);
}

static void markers_of_a_cut_hello(void) {
    uint8_t in[255];
    struct dsy_hello h;
    dsy_blob_markers(dsy_hello_rutracker, 130, &h);
    check("a cut hello: end", 130, (long)h.end);
    check("a cut hello: extlen", 98, (long)h.extlen);
    check("a cut hello: sniext", 104, (long)h.sniext);
    check("a cut hello: host", 109, (long)h.host);
    check("a cut hello: endhost", 122, (long)h.host_end);
    check("a cut hello: midsld", 113, (long)h.mid);
    dsy_blob_markers(dsy_hello_rutracker, 121, &h);
    check("a hello cut in the name has no name", 0, h.has_host);
    memcpy(in, dsy_hello_rutracker, 255);
    in[4] = 100;
    dsy_blob_markers(in, 255, &h);
    check("a name behind the first record is not found", 0, h.has_host);
    dsy_blob_markers(dsy_blob_find("zero_256")->b, 256, &h);
    check("zeros have no name", 0, h.has_host);
    check("zeros have a list length after three empty lists", 43 + 1 + 2 + 1, (long)h.extlen);
}

static void shipped_blobs(void) {
    int same = 0, unsorted = 0;
    for (int i = 0; i < DSY_BLOBS_N; i++) {
        for (int j = i + 1; j < DSY_BLOBS_N; j++) {
            const struct dsy_named_blob *a = &dsy_blobs[i], *b = &dsy_blobs[j];
            same += a->b != b->b && a->n == b->n && !memcmp(a->b, b->b, a->n);
            unsorted += strcmp(a->name, b->name) >= 0;
        }
    }
    check("equal contents are stored once", 0, same);
    check("no name twice", 0, unsorted);
    check("one array under two names", 1, dsy_blob_find("stun")->b == dsy_blob_find("stun1")->b);
    check("stun is a 20 byte header and 80 bytes of attributes", 100, (long)dsy_blob_find("stun")->n);
    check("an unknown name", 1, dsy_blob_find("no_such_blob") == NULL);
}

static void packets_of_nfqws2_keenetic(void) {
    static const struct {
        const char *name, *head, *tail, *host;
        long n;
    } want[] = {
        {"quic_initial6", "\xc3\x00\x00\x00\x01\x08\x78\xe7\x98\x46\xbb\xf3", "\x00\x00\x00\x00\x00\x00\x00\x00", "", 1250},
        {"quic_initial7", "\xdb\x1a\x2a\x3a\x4a\x08\xe5\xbe\x9c\xe3\xdd\x6f", "\x00\x00\x00\x00\x00\x00\x00\x00", "", 1200},
        {"quic_initial8", "\xc9\x00\x00\x00\x01\x0f\xc1\x16\x43\x9c\x24\x93", "\x00\x00\x00\x00\x00\x00\x00\x00", "", 1357},
        {"tls_clienthello7", "\x16\x03\x01\x02\xc8\x01\x00\x02\xc4\x03\x03\x3a", "\x00\x00\x00\x00\x00\x00\x00\x00", "www.google.com", 717},
        {"tls_clienthello8", "\x16\x03\x01\x02\x53\x01\x00\x02\x4f\x03\x03\x3a", "\x00\x00\x00\x00\x00\x00\x00\x00", "www.google.com", 600},
    };
    for (size_t i = 0; i < sizeof want / sizeof *want; i++) {
        const struct dsy_named_blob *b = dsy_blob_find(want[i].name);
        struct dsy_hello h;
        check(want[i].name, want[i].n, b ? (long)b->n : -1);
        if (!b || (long)b->n != want[i].n) continue;
        check_mem(want[i].name, want[i].head, b->b, 12);
        check_mem(want[i].name, want[i].tail, b->b + b->n - 8, 8);
        dsy_blob_markers(b->b, b->n, &h);
        check(want[i].name, *want[i].host != 0, h.has_host);
        if (h.has_host) check_mem(want[i].name, want[i].host, b->b + h.host, strlen(want[i].host));
    }
}

static void names_of_files(void) {
    static const char *const ok[] = {"a", "Tls_Max-1.bin", "0", "-x", "_", "a..b",
                                     "a234567890123456789012345678901234567890123456789012345678901234"};
    static const char *const bad[] = {"", ".", "..", ".hidden", "a/b", "../a", "a b", "a\\b", "a:b", "\xd1\x8f", "a\n", "0x16", "reasm_data",
                                      "a2345678901234567890123456789012345678901234567890123456789012345"};
    for (size_t i = 0; i < sizeof ok / sizeof *ok; i++) check(ok[i], 1, dsy_file_name_ok(ok[i]));
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) check(bad[i], 0, dsy_file_name_ok(bad[i]));
}

static void names_of_shipped_files(void) {
    check("a shipped blob", 1, dsy_file_shipped("tls_clienthello_vk_com"));
    check("the file it comes from", 1, dsy_file_shipped("tls_clienthello_vk_com.bin"));
    check("another ending is another file", 0, dsy_file_shipped("tls_clienthello_vk_com.bak"));
    check("a longer name", 0, dsy_file_shipped("tls_clienthello_vk_com2.bin"));
    check("the beginning of a name", 0, dsy_file_shipped("tls_clienthello_vk"));
    check("the file of a shipped blob is that blob", 1,
          dsy_blob_find("tls_clienthello_vk_com.bin") == dsy_blob_find("tls_clienthello_vk_com"));
}

static long length_of(const char *name) {
    const struct dsy_named_blob *b = dsy_blob_find(name);
    return b ? (long)b->n : -1;
}

static void file_of_the_directory_is_a_blob(void) {
    static const uint8_t bytes[] = {0, 1, 0xff, 0, 7};
    uint8_t out[16];
    size_t n = 0;
    char dir[32];
    files_make(dir);
    files_put(dir, "own.bin", bytes, sizeof bytes);
    check("before the directory is set", -1, length_of("own.bin"));
    dsy_files_from(dir);
    check("all its bytes", sizeof bytes, length_of("own.bin"));
    if (dsy_blob_find("own.bin")) {
        check_mem("as they are", bytes, dsy_blob_find("own.bin")->b, sizeof bytes);
        check_str("under its name", "own.bin", dsy_blob_find("own.bin")->name);
    }
    check("the name is exact", -1, length_of("own"));
    check("played", 0, dsy_blob(NULL, "own.bin", "", 0, out, sizeof out, &n));
    check("played whole", sizeof bytes, (long)n);
    dsy_files_from(NULL);
    check("no directory", -1, length_of("own.bin"));
    files_drop(dir);
}

static void files_are_listed_and_the_asked_ones_told_once(void) {
    const char *names[DSY_FILES_MAX] = {0};
    char dir[32], name[8];
    int err = 7;
    files_make(dir);
    files_put(dir, "b.bin", "b", 1);
    files_put(dir, "a.bin", "", 0);
    files_put(dir, "c.bin", "c", 1);
    files_put(dir, ".d.bin.tmp", "d", 1);
    files_put(dir, "tls_clienthello_vk_com.bin", "e", 1);
    dsy_files_from(dir);
    check("three files of ours", 3, (long)dsy_files_list(names, &err));
    check("no error", 0, err);
    check_str("in name order: first", "a.bin", names[0]);
    check_str("in name order: last", "c.bin", names[2]);
    check("a list asks for none", 0, (long)dsy_files_asked());
    dsy_blob_find("c.bin");
    dsy_blob_find("a.bin");
    dsy_blob_find("none.bin");
    dsy_blob_find("tls_clienthello_vk_com");
    check("asked, the empty one too", 5, (long)dsy_files_asked());
    check("told once", 0, (long)dsy_files_asked());
    dsy_blob_find("c.bin");
    check("a second ask of the same file is told again", 4, (long)dsy_files_asked());
    for (int i = 0; i < DSY_FILES_MAX; i++) {
        snprintf(name, sizeof name, "f%02d", i);
        files_put(dir, name, "f", 1);
    }
    dsy_blob_find("b.bin");
    dsy_files_from(dir);
    check("another list forgets what was asked", 0, (long)dsy_files_asked());
    check("no more than the limit", DSY_FILES_MAX, (long)dsy_files_list(names, &err));
    dsy_blob_find("f28");
    check("the last place", 1, dsy_files_asked() == 1u << 31);
    check("a file that is not there is no failure", 0, (dsy_blob_find("gone"), dsy_files_failed()));
    files_put(dir, "z", "z", 1);
    dsy_files_from(files_path(dir, "z"));
    check("no files where the directory is a file", 0, (long)dsy_files_list(names, &err));
    check("and why", ENOTDIR, err);
    check("a directory that cannot be read is told", 1, dsy_files_failed());
    dsy_files_from(NULL);
    files_drop(dir);
}

static int open_files(void) {
    int n = 0;
    for (int fd = 0; fd < 256; fd++) n += fcntl(fd, F_GETFD) >= 0;
    return n;
}

enum { AS_IT_IS, FOUR_BYTES_THEN_EIO, ONE_BY_ONE, BYTE_THEN_END };

static int reading, reads;
ssize_t __real_read(int fd, void *b, size_t n);
ssize_t __wrap_read(int fd, void *b, size_t n);

ssize_t __wrap_read(int fd, void *b, size_t n) {
    int nth = reads++;
    if (reading == AS_IT_IS) return __real_read(fd, b, n);
    if (reading == ONE_BY_ONE) return __real_read(fd, b, n ? 1 : 0);
    if (reading == BYTE_THEN_END) {
        *(char *)b = 'x';
        return !nth;
    }
    if (!nth) return __real_read(fd, b, 4);
    errno = EIO;
    return -1;
}

static int no_memory;
char *__real_strdup(const char *s);
char *__wrap_strdup(const char *s);

char *__wrap_strdup(const char *s) { return no_memory ? NULL : __real_strdup(s); }

static int names_left = -1;
struct dirent *__real_readdir(DIR *d);
struct dirent *__wrap_readdir(DIR *d);

struct dirent *__wrap_readdir(DIR *d) {
    if (names_left < 0) return __real_readdir(d);
    if (names_left-- > 0) return __real_readdir(d);
    names_left = 0;
    errno = EIO;
    return NULL;
}

static const char *fault_of(const char *name) {
    const char *why = "unset";
    int err;
    length_of(name);
    err = dsy_file_error(name, &why);
    return err ? strerror(err) : why ? why : "no such file";
}

static void failed_read_is_an_error_not_a_short_file(void) {
    char dir[32];
    files_make(dir);
    files_put(dir, "own", "abcdefgh", 8);
    dsy_files_from(dir);
    reads = 0;
    reading = FOUR_BYTES_THEN_EIO;
    check("nothing failed before a read", 0, dsy_files_failed());
    check("4 bytes and an error", -1, length_of("own"));
    check("a failed read is told", 1, dsy_files_failed());
    reading = AS_IT_IS;
    check_str("the error is kept", strerror(EIO), fault_of("own"));
    check("until the next start", -1, length_of("own"));
    dsy_files_from(dir);
    reads = 0;
    reading = ONE_BY_ONE;
    check("8 short reads", 8, length_of("own"));
    reading = AS_IT_IS;
    if (dsy_blob_find("own")) check_mem("all the bytes", (const uint8_t *)"abcdefgh", dsy_blob_find("own")->b, 8);
    files_drop(dir);
    dsy_files_from(NULL);
}

static void fifo_that_gives_bytes_is_no_file(void) {
    char dir[32];
    files_make(dir);
    check("fifo", 0, mkfifo(files_path(dir, "own"), 0644));
    dsy_files_from(dir);
    reads = 0;
    reading = BYTE_THEN_END;
    check("a fifo", -1, length_of("own"));
    reading = AS_IT_IS;
    check("it was not read", 0, reads);
    files_drop(dir);
    dsy_files_from(NULL);
}

static void names_that_cannot_be_listed_are_an_error(void) {
    char dir[32];
    files_make(dir);
    files_put(dir, "own", "x", 1);
    dsy_files_from(dir);
    names_left = 0;
    check_str("no name came", strerror(EIO), fault_of("own"));
    dsy_files_from(dir);
    names_left = 3;
    check("a name that came is read", 1, length_of("own"));
    check_str("one that did not may be there", strerror(EIO), fault_of("other"));
    names_left = -1;
    files_drop(dir);
    dsy_files_from(NULL);
}

static void unreadable_files_directory_is_an_error(void) {
    char dir[32], file[64];
    files_make(dir);
    files_put(dir, "plain", "x", 1);
    snprintf(file, sizeof file, "%s/plain", dir);
    dsy_files_from(file);
    check_str("a file in place of the directory", strerror(ENOTDIR), fault_of("own"));
    check_str("a name no file can have", "no such file", fault_of("my hello"));
    check("the shipped ones stay", 517, length_of("tls_clienthello_vk_com"));
    dsy_files_from(dir);
    check_str("a new start forgets the error", "no such file", fault_of("own"));
    files_drop(dir);
    dsy_files_from(dir);
    check_str("no directory is no error", "no such file", fault_of("own"));
    no_memory = 1;
    dsy_files_from("/nonexistent/dsyfiles");
    no_memory = 0;
    check_str("no memory for its name", strerror(ENOMEM), fault_of("own"));
    dsy_files_from(NULL);
    check_str("none given is no error", "no such file", fault_of("own"));
}

static void over_8192_empty_33rd_symlink_and_fifo_are_not_read(void) {
    static uint8_t big[8193];
    char dir[32], name[80];
    int before, fifo;
    files_make(dir);
    for (int i = 0; i < 26; i++) {
        snprintf(name, sizeof name, "m%02d", i);
        files_put(dir, name, big, 1);
    }
    files_put(dir, "a-most", big, 8192);
    files_put(dir, "b-over", big, 8193);
    files_put(dir, "c-empty", big, 0);
    check("fifo", 0, mkfifo(files_path(dir, "d-fifo"), 0644));
    snprintf(name, sizeof name, "%s/m00", dir);
    check("another fifo", 0, mkfifo(files_path(dir, "d-fifo-with-data"), 0644));
    fifo = open(files_path(dir, "d-fifo-with-data"), O_RDWR);
    check("data in it", 1, (long)write(fifo, "x", 1));
    check("symlink", 0, symlink(name, files_path(dir, "e-link")));
    files_put(dir, "z-33rd", big, 1);
    files_put(dir, ".hidden", big, 1);
    files_put(dir, "a name", big, 1);
    files_put(dir, "0x16", big, 1);
    files_put(dir, "fake_default_tls.bin", big, 1);
    before = open_files();
    dsy_files_from(dir);
    alarm(20);
    check("1 byte", 1, length_of("m00"));
    check("8192 bytes", 8192, length_of("a-most"));
    check("8193 bytes", -1, length_of("b-over"));
    check("no bytes", -1, length_of("c-empty"));
    check("a fifo", -1, length_of("d-fifo"));
    check("a fifo with data", -1, length_of("d-fifo-with-data"));
    check("a symlink", -1, length_of("e-link"));
    check_str("8193 bytes: why", "is over 8192 bytes", fault_of("b-over"));
    check_str("no bytes: why", "is empty", fault_of("c-empty"));
    check_str("a fifo: why", "is not a regular file", fault_of("d-fifo"));
    check_str("a symlink: why", "is not a regular file", fault_of("e-link"));
    check("the 32nd name", 1, length_of("m25"));
    check("the 33rd name", -1, length_of("z-33rd"));
    alarm(0);
    check("nothing is left open", before, open_files());
    close(fifo);
    unlink(files_path(dir, "m13"));
    dsy_files_from(dir);
    check("one name less and it is the 32nd", 1, length_of("z-33rd"));
    files_drop(dir);
    dsy_files_from(NULL);
}

static void directory_and_a_path_are_no_files(void) {
    char dir[32], outside[64];
    files_make(dir);
    check("mkdir", 0, mkdir(files_path(dir, "sub"), 0755));
    files_put(dir, "sub/in", "x", 1);
    snprintf(outside, sizeof outside, "../%s/top", dir + 5);
    files_put(dir, "top", "x", 1);
    dsy_files_from(dir);
    check("a directory", -1, length_of("sub"));
    check_str("a directory: why", "is not a regular file", fault_of("sub"));
    check("a file under it", -1, length_of("sub/in"));
    check("a way out and back", -1, length_of(outside));
    check("the file itself", 1, length_of("top"));
    files_drop(dir);
    dsy_files_from(NULL);
}

static void shipped_name_in_the_directory_is_ignored(void) {
    char dir[32];
    files_make(dir);
    files_put(dir, "tls_clienthello_vk_com", "x", 1);
    files_put(dir, "tls_clienthello_vk_com.bin", "x", 1);
    dsy_files_from(dir);
    check("shipped, 517 bytes", 517, length_of("tls_clienthello_vk_com"));
    check("shipped, by its file", 517, length_of("tls_clienthello_vk_com.bin"));
    files_drop(dir);
    dsy_files_from(NULL);
}

static void only_named_files_are_read(void) {
    char dir[32];
    files_make(dir);
    files_put(dir, "a", "1", 1);
    files_put(dir, "b", "1", 1);
    dsy_files_from(dir);
    check("a is read when asked for", 1, length_of("a"));
    files_put(dir, "a", "22", 2);
    files_put(dir, "b", "22", 2);
    check("and kept", 1, length_of("a"));
    check("b was not read before it was named", 2, length_of("b"));
    check("a stays where it is", 1, dsy_blob_find("a") == dsy_blob_find("a"));
    dsy_files_from(dir);
    check("a new start forgets a", 2, length_of("a"));
    unlink(files_path(dir, "a"));
    dsy_files_from(dir);
    check("a file taken away", -1, length_of("a"));
    check("b is there", 2, length_of("b"));
    files_put(dir, "c", "1", 1);
    dsy_files_from(dir);
    check("the names are listed", 2, length_of("b"));
    unlink(files_path(dir, "c"));
    check_str("a file taken away after that", "no such file", fault_of("c"));
    files_drop(dir);
    dsy_files_from(NULL);
}

static void missing_directory_is_no_files(void) {
    dsy_files_from("/nonexistent/dsyfiles");
    check("no such directory", -1, length_of("own.bin"));
    check("the shipped ones stay", 517, length_of("tls_clienthello_vk_com"));
    dsy_files_from(NULL);
}

static void directory_name_need_not_outlive_the_call(void) {
    char dir[32], given[32];
    files_make(dir);
    files_put(dir, "own", "x", 1);
    strcpy(given, dir);
    dsy_files_from(given);
    memset(given, 'x', sizeof given - 1);
    check("the directory given", 1, length_of("own"));
    files_drop(dir);
    dsy_files_from(NULL);
}

int main(void) {
    default_blob_is_awgm_template();
    reasm_is_the_real_hello();
    reasm_is_the_records_of_the_hello();
    reasm_keeps_a_first_record_of_three_bytes();
    reasm_keeps_two_records();
    sni_replaced_lengths_fixed();
    sni_grows();
    sni_on_default_blob();
    hello_without_sni_is_kept();
    longest_name();
    refusals();
    dupsid_needs_equal_lengths();
    padencap_needs_padding_last();
    a_new_name_moves_the_padding();
    a_hello_cut_before_its_session_id_is_left_alone();
    a_broken_hello_is_left_alone();
    a_hello_cut_in_its_session_id_is_left_alone();
    a_random_name_of_seven_letters_has_a_zone();
    markers_of_other_hellos();
    mods_on_a_non_tls_blob_do_nothing();
    rnd_differs_per_flow();
    rndsni_keeps_the_length_and_ends_in_a_zone();
    markers_of_a_cut_hello();
    shipped_blobs();
    packets_of_nfqws2_keenetic();
    names_of_files();
    names_of_shipped_files();
    file_of_the_directory_is_a_blob();
    files_are_listed_and_the_asked_ones_told_once();
    failed_read_is_an_error_not_a_short_file();
    fifo_that_gives_bytes_is_no_file();
    unreadable_files_directory_is_an_error();
    names_that_cannot_be_listed_are_an_error();
    over_8192_empty_33rd_symlink_and_fifo_are_not_read();
    directory_and_a_path_are_no_files();
    shipped_name_in_the_directory_is_ignored();
    only_named_files_are_read();
    missing_directory_is_no_files();
    directory_name_need_not_outlive_the_call();
    return unit_done("dsyblobmatch");
}
