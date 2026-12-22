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
    a_broken_hello_is_left_alone();
    a_hello_cut_in_its_session_id_is_left_alone();
    a_random_name_of_seven_letters_has_a_zone();
    markers_of_other_hellos();
    mods_on_a_non_tls_blob_do_nothing();
    rnd_differs_per_flow();
    rndsni_keeps_the_length_and_ends_in_a_zone();
    markers_of_a_cut_hello();
    shipped_blobs();
    return unit_done("dsyblobmatch");
}
