#include <stdint.h>
#include <string.h>
#include "unit.h"
#include "dsy-hello.h"
#include "../src/desync/dsyhello.h"

static void put16(uint8_t *b, size_t at, size_t v) {
    b[at] = (uint8_t)(v >> 8);
    b[at + 1] = (uint8_t)v;
}

static size_t get16(const uint8_t *b, size_t at) { return ((size_t)b[at] << 8) | b[at + 1]; }

static size_t with_host(uint8_t *out, const char *host) {
    size_t l = strlen(host);
    size_t n = 0;
    memcpy(out, dsy_hello_rutracker, 109);
    memcpy(out + 109, host, l);
    memcpy(out + 109 + l, dsy_hello_rutracker + 122, 255 - 122);
    n = 109 + l + 255 - 122;
    long d = (long)l - 13;
    put16(out, 3, (size_t)((long)get16(out, 3) + d));
    put16(out, 7, (size_t)((long)get16(out, 7) + d));
    put16(out, 98, (size_t)((long)get16(out, 98) + d));
    put16(out, 102, (size_t)((long)get16(out, 102) + d));
    put16(out, 104, (size_t)((long)get16(out, 104) + d));
    put16(out, 107, l);
    return n;
}

static void fixture_parses_complete(void) {
    struct dsy_hello h;
    check("fixture complete", 1, dsy_hello_parse(dsy_hello_rutracker, 255, &h));
    check("fixture end", 255, (long)h.end);
    check("fixture host", 109, (long)h.host);
    check("fixture host_end", 122, (long)h.host_end);
    check("fixture sniext", 104, (long)h.sniext);
    check("fixture extlen", 98, (long)h.extlen);
    check("fixture mid", 113, (long)h.mid);
    check("fixture has_host", 1, h.has_host);
}

static void every_prefix_needs_more(void) {
    struct dsy_hello h;
    int bad = 0;
    for (size_t k = 1; k < 255; k++)
        if (dsy_hello_parse(dsy_hello_rutracker, k, &h) != 0) bad++;
    check("every prefix of 1..254 bytes needs more", 0, bad);
}

static void not_tls_is_rejected(void) {
    struct dsy_hello h;
    uint8_t b[255];
    check("http request", -1, dsy_hello_parse((const uint8_t *)"GET / HTTP/1.1\r\n", 16, &h));
    memcpy(b, dsy_hello_rutracker, 255);
    b[0] = 0x17;
    check("application data record", -1, dsy_hello_parse(b, 255, &h));
    memcpy(b, dsy_hello_rutracker, 255);
    b[5] = 0x02;
    check("server hello type", -1, dsy_hello_parse(b, 255, &h));
    check("server hello type seen from six bytes", -1, dsy_hello_parse(b, 6, &h));
}

static void markers_resolve(void) {
    struct dsy_hello h;
    size_t o;
    dsy_hello_parse(dsy_hello_rutracker, 255, &h);
    static const struct { const char *t; long want; } c[] = {
        { "sni", 109 }, { "host", 109 }, { "endhost", 122 }, { "sniext", 104 }, { "sniext+1", 105 },
        { "extlen", 98 }, { "midsld", 113 }, { "midsld-2", 111 }, { "midsld+2", 115 }, { "endhost-1", 121 },
        { "host+1", 110 }, { "1", 1 }, { "-1", 254 },
    };
    for (size_t i = 0; i < sizeof c / sizeof c[0]; i++) {
        o = 0;
        check(c[i].t, 1, dsy_pos(&h, c[i].t, &o));
        check(c[i].t, c[i].want, (long)o);
    }
    check("1220 is out of range", 0, dsy_pos(&h, "1220", &o));
    check("bogus is unknown", 0, dsy_pos(&h, "bogus", &o));
    check("host-200 is out of range", 0, dsy_pos(&h, "host-200", &o));
    check("host+x is malformed", 0, dsy_pos(&h, "host+x", &o));
}

static void cuts_sorted_unique_in_range(void) {
    struct dsy_hello h;
    size_t cuts[16];
    static const size_t want[] = { 1, 105, 110, 111, 113, 115, 121 };
    dsy_hello_parse(dsy_hello_rutracker, 255, &h);
    size_t n = dsy_cuts(&h, "midsld,1,1,1220,sniext+1,host+1,midsld-2,midsld+2,endhost-1", cuts, 16);
    check("seven cuts", 7, (long)n);
    check_mem("cuts sorted and unique", want, cuts, sizeof want);
    check("cuts respect max", 3, (long)dsy_cuts(&h, "1,2,3,4,5", cuts, 3));
    check("zero is not a cut", 0, (long)dsy_cuts(&h, "0", cuts, 16));
}

static void two_records_map_to_wire(void) {
    uint8_t b[260];
    struct dsy_hello h;
    memcpy(b, dsy_hello_rutracker, 5);
    put16(b, 3, 100);
    memcpy(b + 5, dsy_hello_rutracker + 5, 100);
    b[105] = 0x16;
    b[106] = 0x03;
    b[107] = 0x01;
    put16(b, 108, 150);
    memcpy(b + 110, dsy_hello_rutracker + 105, 150);
    check("two records complete", 1, dsy_hello_parse(b, 260, &h));
    check("two records end", 260, (long)h.end);
    check("two records host", 114, (long)h.host);
    check("two records host_end", 127, (long)h.host_end);
    check("two records mid", 118, (long)h.mid);
    check("two records sniext", 104, (long)h.sniext);
    check("two records extlen", 98, (long)h.extlen);
    check("first record alone needs more", 0, dsy_hello_parse(b, 105, &h));
    check("second record cut short needs more", 0, dsy_hello_parse(b, 259, &h));
}

static void one_char_label_shifts_midsld(void) {
    uint8_t b[255];
    struct dsy_hello h;
    size_t n = with_host(b, "x.com");
    check("x.com complete", 1, dsy_hello_parse(b, n, &h));
    check("x.com host", 109, (long)h.host);
    check("x.com host_end", 114, (long)h.host_end);
    check("x.com mid is host+1", 110, (long)h.mid);
    check("x.com end", (long)n, (long)h.end);
}

static void dotless_host_leaves_midsld_unresolved(void) {
    uint8_t b[255];
    struct dsy_hello h;
    size_t o = 0;
    size_t n = with_host(b, "localhost");
    check("localhost complete", 1, dsy_hello_parse(b, n, &h));
    check("midsld unresolved", 0, dsy_pos(&h, "midsld", &o));
    check("sni resolved", 1, dsy_pos(&h, "sni", &o));
    check("sni value", 109, (long)o);
}

static long at(const struct dsy_hello *h, const char *token) {
    size_t o;
    return dsy_pos(h, token, &o) ? (long)o : -1;
}

static void sld_endsld_markers(void) {
    uint8_t b[255];
    struct dsy_hello h;
    dsy_hello_parse(dsy_hello_rutracker, 255, &h);
    check("rutracker.org sld", 109, at(&h, "sld"));
    check("rutracker.org endsld", 118, at(&h, "endsld"));
    dsy_hello_parse(b, with_host(b, "a.b.co.uk"), &h);
    check("a.b.co.uk sld", 109 + 4, at(&h, "sld"));
    check("a.b.co.uk midsld", 109 + 5, at(&h, "midsld"));
    check("a.b.co.uk endsld", 109 + 6, at(&h, "endsld"));
    check("a.b.co.uk endsld-1", 109 + 5, at(&h, "endsld-1"));
    dsy_hello_parse(b, with_host(b, "localhost"), &h);
    check("localhost sld", -1, at(&h, "sld"));
    check("localhost endsld", -1, at(&h, "endsld"));
}

static void completing_record_must_be_whole(void) {
    uint8_t b[255];
    struct dsy_hello h;
    memcpy(b, dsy_hello_rutracker, 255);
    put16(b, 3, 0x100);
    check("record longer than the buffer needs more", 0, dsy_hello_parse(b, 255, &h));
}

static void malformed_lengths_are_rejected(void) {
    uint8_t b[255];
    struct dsy_hello h;
    memcpy(b, dsy_hello_rutracker, 255);
    b[7] = 0x40;
    b[8] = 0x01;
    check("handshake of 16385 bytes", -1, dsy_hello_parse(b, 255, &h));
    memcpy(b, dsy_hello_rutracker, 255);
    put16(b, 3, 0);
    check("zero-length record", -1, dsy_hello_parse(b, 255, &h));
    memcpy(b, dsy_hello_rutracker, 255);
    put16(b, 3, 16389);
    check("record past the handshake cap", -1, dsy_hello_parse(b, 255, &h));
    memcpy(b, dsy_hello_rutracker, 255);
    put16(b, 98, 156);
    check("extensions past the handshake", -1, dsy_hello_parse(b, 255, &h));
    memcpy(b, dsy_hello_rutracker, 255);
    put16(b, 124, 130);
    check("extension past the extensions block", -1, dsy_hello_parse(b, 255, &h));
}

static void wire_offsets_past_16_bits_are_rejected(void) {
    static uint8_t b[16384 * 6];
    struct dsy_hello h;
    static const uint8_t head[4] = { 0x01, 0x00, 0x3f, 0xfc };
    for (size_t i = 0; i < 16384; i++) {
        b[i * 6] = 0x16;
        b[i * 6 + 1] = 0x03;
        b[i * 6 + 2] = 0x01;
        b[i * 6 + 3] = 0;
        b[i * 6 + 4] = 1;
        b[i * 6 + 5] = i < 4 ? head[i] : 0;
    }
    check("one-byte records past wire offset 65535", -1, dsy_hello_parse(b, sizeof b, &h));
    check("same records short of the limit need more", 0, dsy_hello_parse(b, 10900 * 6, &h));
}

enum { TLS13 = 0x1301, TLS12 = 0xc02f };

static uint8_t answer[128];

static size_t server_hello(int cipher, const uint8_t *sid, size_t sid_n) {
    size_t n = 5 + 4 + 2 + 32 + 1 + sid_n + 2 + 1;
    memset(answer, 0x5a, sizeof answer);
    memcpy(answer, "\x16\x03\x03\x00", 4);
    answer[4] = (uint8_t)(n - 5);
    memcpy(answer + 5, "\x02\x00\x00", 3);
    answer[8] = (uint8_t)(n - 9);
    memcpy(answer + 9, "\x03\x03", 2);
    answer[43] = (uint8_t)sid_n;
    if (sid_n <= 32) memcpy(answer + 44, sid, sid_n);
    put16(answer, 44 + sid_n, (size_t)cipher);
    return n;
}

static int answered(int cipher, const uint8_t *sid, size_t sid_n) {
    return dsy_hello_answered(dsy_hello_rutracker, 255, answer, server_hello(cipher, sid, sid_n));
}

static size_t without_session_id(uint8_t *out) {
    memcpy(out, dsy_hello_rutracker, 43);
    out[43] = 0;
    memcpy(out + 44, dsy_hello_rutracker + 76, 255 - 76);
    put16(out, 3, 218);
    put16(out, 7, 214);
    return 255 - 32;
}

static void an_answer_to_our_hello_is_told_by_the_session_id(void) {
    static const uint8_t retry[32] = {0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
                                      0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c};
    const uint8_t *ours = dsy_hello_rutracker + 44;
    uint8_t other[33], bare[255], two[260];
    struct dsy_hello h;
    size_t n;
    check("the fixture has a session id of 32 bytes", 32, dsy_hello_rutracker[43]);
    memset(other, 0x33, sizeof other);
    check("our id echoed is an answer to us", 1, answered(TLS13, ours, 32));
    check("the id of a decoy is not", -1, answered(TLS13, other, 32));
    memcpy(other, ours, 31);
    check("an id wrong in its last byte is not ours", -1, answered(TLS13, other, 32));
    check("a part of our id is not our id", -1, answered(TLS13, ours, 31));
    check("an empty echo of a full id is not ours", -1, answered(TLS13, ours, 0));
    check("tls 1.2 with an empty id decides nothing", 1, answered(TLS12, ours, 0));
    check("tls 1.2 with a new id decides nothing", 1, answered(TLS12, other, 32));
    check("an id over 32 bytes decides nothing", 1, answered(TLS13, other, 33));

    n = server_hello(TLS13, ours, 32);
    memcpy(answer + 11, retry, 32);
    check("a hello retry request to us", 1, dsy_hello_answered(dsy_hello_rutracker, 255, answer, n));
    answer[44] ^= 1;
    check("a hello retry request to a decoy", -1, dsy_hello_answered(dsy_hello_rutracker, 255, answer, n));

    n = without_session_id(bare);
    check("the hello without a session id parses", 1, dsy_hello_parse(bare, n, &h));
    check("no id echoed as none", 1, dsy_hello_answered(bare, n, answer, server_hello(TLS13, other, 0)));
    check("an id where we sent none is a decoy's", -1, dsy_hello_answered(bare, n, answer, server_hello(TLS13, other, 32)));
    check("tls 1.2 gives a new id where we sent none", 1, dsy_hello_answered(bare, n, answer, server_hello(TLS12, other, 32)));

    memcpy(two, dsy_hello_rutracker, 50);
    put16(two, 3, 45);
    memcpy(two + 50, "\x16\x03\x01", 3);
    put16(two, 53, 205);
    memcpy(two + 55, dsy_hello_rutracker + 50, 205);
    check("our hello in two records cut in the id", 1, dsy_hello_parse(two, 260, &h));
    check("its id is read over both records", 1, dsy_hello_answered(two, 260, answer, server_hello(TLS13, ours, 32)));
    check("a decoy's id against it", -1, dsy_hello_answered(two, 260, answer, server_hello(TLS13, other, 32)));
    check("our hello cut inside its id decides nothing", 1,
          dsy_hello_answered(dsy_hello_rutracker, 60, answer, server_hello(TLS13, other, 32)));
    check("a hello we do not know decides nothing", 1, dsy_hello_answered(two, 0, answer, server_hello(TLS13, other, 32)));
}

static void half_an_answer_waits_for_the_rest(void) {
    static const uint8_t alert[] = {0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28}, done[] = {0x16, 0x03, 0x03, 0x00, 0x04, 0x0e};
    uint8_t other[32], two[133];
    int early = 0;
    memset(other, 0x33, sizeof other);
    server_hello(TLS13, other, 32);
    for (size_t n = 0; n < 77; n++) early += dsy_hello_answered(dsy_hello_rutracker, 255, answer, n) != 0;
    check("no prefix ahead of the cipher decides", 0, early);
    check("the cipher decides", -1, dsy_hello_answered(dsy_hello_rutracker, 255, answer, 77));
    memcpy(two, answer, 5);
    put16(two, 3, 1);
    two[5] = answer[5];
    memcpy(two + 6, answer, 5);
    put16(two, 9, 73);
    memcpy(two + 11, answer + 6, 73);
    check("a ServerHello in two records", -1, dsy_hello_answered(dsy_hello_rutracker, 255, two, 84));
    check("its first record alone waits", 0, dsy_hello_answered(dsy_hello_rutracker, 255, two, 6));
    two[6] = 0x15;
    check("a record of another kind is not a part of it", 0, dsy_hello_answered(dsy_hello_rutracker, 255, two, 84));
    check("an alert is not judged here", 1, dsy_hello_answered(dsy_hello_rutracker, 255, alert, sizeof alert));
    check("another handshake message is not judged here", 1, dsy_hello_answered(dsy_hello_rutracker, 255, done, sizeof done));
}

int main(void) {
    fixture_parses_complete();
    every_prefix_needs_more();
    not_tls_is_rejected();
    markers_resolve();
    cuts_sorted_unique_in_range();
    two_records_map_to_wire();
    one_char_label_shifts_midsld();
    dotless_host_leaves_midsld_unresolved();
    sld_endsld_markers();
    completing_record_must_be_whole();
    malformed_lengths_are_rejected();
    wire_offsets_past_16_bits_are_rejected();
    an_answer_to_our_hello_is_told_by_the_session_id();
    half_an_answer_waits_for_the_rest();
    return unit_done("dsyhellomatch");
}
