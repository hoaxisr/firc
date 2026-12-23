#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "unit.h"
#include "qinit-rfc.h"
#include "../src/desync/dsyquic.h"
#include "../src/desync/dsyhello.h"
#include "../src/lib/scrypto.h"

static const uint8_t rfc_dcid[8] = {0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08};
static const uint8_t my_dcid[8] = {0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87};
static const uint8_t my_scid[5] = {0xa1, 0xb2, 0xc3, 0xd4, 0xe5};

static void put16(uint8_t *b, size_t v) {
    b[0] = (uint8_t)(v >> 8);
    b[1] = (uint8_t)v;
}

static size_t build_ch(uint8_t *b, const char *host, size_t total) {
    size_t hl = strlen(host), p = total - 60 - hl, i = 0;
    b[i++] = 0x01;
    b[i++] = (uint8_t)((total - 4) >> 16);
    b[i++] = (uint8_t)((total - 4) >> 8);
    b[i++] = (uint8_t)(total - 4);
    b[i++] = 0x03;
    b[i++] = 0x03;
    memset(b + i, 0x11, 32);
    i += 32;
    b[i++] = 0;
    put16(b + i, 2);
    i += 2;
    b[i++] = 0x13;
    b[i++] = 0x01;
    b[i++] = 1;
    b[i++] = 0;
    put16(b + i, 9 + hl + 4 + p);
    i += 2;
    put16(b + i, 0);
    put16(b + i + 2, 5 + hl);
    put16(b + i + 4, 3 + hl);
    b[i + 6] = 0;
    put16(b + i + 7, hl);
    i += 9;
    memcpy(b + i, host, hl);
    i += hl;
    put16(b + i, 0x15);
    put16(b + i + 2, p);
    i += 4;
    memset(b + i, 0, p);
    return i + p;
}

static size_t crypto_frame(uint8_t *f, uint64_t off, int off_bytes, const uint8_t *data, size_t len, int len_bytes) {
    size_t i = 0;
    f[i++] = 0x06;
    uint64_t vals[2] = {off, len};
    int sizes[2] = {off_bytes, len_bytes};
    for (int k = 0; k < 2; k++) {
        int s = sizes[k];
        uint8_t prefix = s == 1 ? 0x00 : s == 2 ? 0x40 : s == 4 ? 0x80 : 0xc0;
        for (int j = s - 1; j >= 0; j--) f[i + (size_t)(s - 1 - j)] = (uint8_t)(vals[k] >> (8 * j));
        f[i] |= prefix;
        i += (size_t)s;
    }
    memcpy(f + i, data, len);
    return i + len;
}

static void make_q(struct dsy_qinit *q, uint32_t version, const uint8_t *dcid, size_t dl, const uint8_t *scid, size_t sl) {
    uint8_t pkt[64];
    size_t i = 0;
    pkt[i++] = version == DSYQ_V2 ? 0xd3 : 0xc3;
    pkt[i++] = (uint8_t)(version >> 24);
    pkt[i++] = (uint8_t)(version >> 16);
    pkt[i++] = (uint8_t)(version >> 8);
    pkt[i++] = (uint8_t)version;
    pkt[i++] = (uint8_t)dl;
    memcpy(pkt + i, dcid, dl);
    i += dl;
    pkt[i++] = (uint8_t)sl;
    memcpy(pkt + i, scid, sl);
    i += sl;
    pkt[i++] = 0;
    pkt[i++] = 20;
    memset(pkt + i, 0, 20);
    i += 20;
    memset(q, 0, sizeof *q);
    check("make_q parses its header", 0, dsyq_parse(pkt, i, q));
}

static void v1_client_initial_keys_match_rfc9001(void) {
    struct dsy_qinit q;
    check("v1 rfc packet parses", 0, dsyq_parse(rfc_v1_packet, sizeof rfc_v1_packet, &q));
    check_hex("v1 key", "1f369613dd76d5467730efcbe3b1a22d", q.key, 16);
    check_hex("v1 iv", "fa044b2f42a3fd3b46fb255c", q.iv, 12);
    check_hex("v1 hp", "9f50449e04a0e810283a1e9933adedd2", q.hp, 16);
    check("v1 version", (long)DSYQ_V1, (long)q.version);
    check("v1 dcid_len", 8, q.dcid_len);
    check_mem("v1 dcid", rfc_dcid, q.dcid, 8);
    check("v1 scid_len", 0, q.scid_len);
    check("v1 pn_off", 18, (long)q.pn_off);
    check("v1 pkt_len", 1200, (long)q.pkt_len);
}

static void v2_client_initial_keys_match_rfc9369(void) {
    struct dsy_qinit q;
    check("v2 rfc packet parses", 0, dsyq_parse(rfc_v2_packet, sizeof rfc_v2_packet, &q));
    check_hex("v2 key", "8b1a0bc121284290a29e0971b5cd045d", q.key, 16);
    check_hex("v2 iv", "91f73e2351d8fa91660e909f", q.iv, 12);
    check_hex("v2 hp", "45b95e15235d6f45a6b19cbcb0294ba9", q.hp, 16);
    check("v2 version", (long)DSYQ_V2, (long)q.version);
}

static void d29_client_initial_keys_match_draft(void) {
    struct dsy_qinit q;
    check("d29 draft packet parses", 0, dsyq_parse(rfc_d29_packet, sizeof rfc_d29_packet, &q));
    check_hex("d29 key", "175257a31eb09dea9366d8bb79ad80ba", q.key, 16);
    check_hex("d29 iv", "6b26114b9cba2b63a9e8dd4f", q.iv, 12);
    check_hex("d29 hp", "9ddd12c994c0698b89374a9c077a3077", q.hp, 16);
}

static int all_zero(const uint8_t *b, size_t n) {
    for (size_t i = 0; i < n; i++)
        if (b[i]) return 0;
    return 1;
}

static void opens_rfc_packet(const char *tag, const uint8_t *pkt, const uint8_t *crypto, size_t clen) {
    char what[96];
    struct dsy_qinit q;
    uint8_t plain[1200];
    size_t pl = 0;
    uint64_t pn = 0;
    snprintf(what, sizeof what, "%s parses", tag);
    check(what, 0, dsyq_parse(pkt, 1200, &q));
    snprintf(what, sizeof what, "%s opens", tag);
    check(what, 0, dsyq_open(&q, pkt, 1200, plain, sizeof plain, &pl, &pn));
    snprintf(what, sizeof what, "%s pn is 2", tag);
    check(what, 2, (long)pn);
    snprintf(what, sizeof what, "%s payload is 1162 bytes", tag);
    check(what, 1162, (long)pl);
    snprintf(what, sizeof what, "%s payload starts with the crypto frame", tag);
    check_mem(what, crypto, plain, clen);
    snprintf(what, sizeof what, "%s rest is padding", tag);
    check(what, 1, all_zero(plain + clen, 1162 - clen));
}

static void v1_rfc_packet_opens_to_its_crypto_frame(void) {
    struct dsy_qinit q;
    uint8_t plain[1200];
    size_t pl = 0;
    uint64_t pn = 0;
    opens_rfc_packet("v1", rfc_v1_packet, rfc_v1_crypto, sizeof rfc_v1_crypto);
    dsyq_parse(rfc_v1_packet, 1200, &q);
    dsyq_open(&q, rfc_v1_packet, 1200, plain, sizeof plain, &pl, &pn);
    struct dsy_qcrypto *c = calloc(1, sizeof *c);
    check("v1 crypto complete", 1, dsyq_crypto_add(c, plain, pl));
    check("v1 ch_len", 237, (long)c->ch_len);
    check("v1 have", 241, (long)c->have);
    check_mem("v1 reassembled hello", rfc_v1_crypto + 4, c->buf, 241);
    struct dsy_hello h;
    check("v1 hello parses", 1, dsy_hello_parse_hs(c->buf, c->have, &h));
    check("v1 hello has_host", 1, h.has_host);
    check("v1 hello end", 241, (long)h.end);
    check("v1 hello host", 58, (long)h.host);
    check("v1 hello host_end", 69, (long)h.host_end);
    check("v1 hello sniext", 53, (long)h.sniext);
    check("v1 hello extlen", 47, (long)h.extlen);
    check("v1 hello midsld", 61, (long)h.mid);
    check_mem("v1 sni is example.com", "example.com", c->buf + h.host, 11);
    free(c);
}

static void v2_rfc_packet_opens_to_its_crypto_frame(void) {
    opens_rfc_packet("v2", rfc_v2_packet, rfc_v2_crypto, sizeof rfc_v2_crypto);
}

static void d29_draft_packet_opens_to_its_crypto_frame(void) {
    struct dsy_qinit q;
    uint8_t plain[1200];
    size_t pl = 0;
    uint64_t pn = 0;
    opens_rfc_packet("d29", rfc_d29_packet, rfc_d29_crypto, sizeof rfc_d29_crypto);
    dsyq_parse(rfc_d29_packet, 1200, &q);
    dsyq_open(&q, rfc_d29_packet, 1200, plain, sizeof plain, &pl, &pn);
    struct dsy_qcrypto *c = calloc(1, sizeof *c);
    check("d29 crypto complete", 1, dsyq_crypto_add(c, plain, pl));
    struct dsy_hello h;
    check("d29 hello parses", 1, dsy_hello_parse_hs(c->buf, c->have, &h));
    check("d29 hello host", 60, (long)h.host);
    check("d29 hello host_end", 66, (long)h.host_end);
    check("d29 hello sniext", 55, (long)h.sniext);
    check("d29 hello extlen", 49, (long)h.extlen);
    check("d29 dotless host leaves midsld 0", 0, (long)h.mid);
    check("d29 hello end", 196, (long)h.end);
    free(c);
}

static void seal_reproduces_rfc_packet(const char *tag, const uint8_t *pkt, const uint8_t *crypto, size_t clen) {
    char what[96];
    struct dsy_qinit q;
    uint8_t out[1300];
    size_t ol = 0;
    dsyq_parse(pkt, 1200, &q);
    snprintf(what, sizeof what, "%s seal succeeds", tag);
    check(what, 0, dsyq_seal(&q, 2, crypto, clen, 1200, out, sizeof out, &ol));
    snprintf(what, sizeof what, "%s sealed length 1200", tag);
    check(what, 1200, (long)ol);
    snprintf(what, sizeof what, "%s sealed bytes equal the rfc packet", tag);
    check_mem(what, pkt, out, 1200);
}

static void seal_reproduces_rfc_packets(void) {
    seal_reproduces_rfc_packet("v1", rfc_v1_packet, rfc_v1_crypto, sizeof rfc_v1_crypto);
    seal_reproduces_rfc_packet("v2", rfc_v2_packet, rfc_v2_crypto, sizeof rfc_v2_crypto);
    seal_reproduces_rfc_packet("d29", rfc_d29_packet, rfc_d29_crypto, sizeof rfc_d29_crypto);
}

static void round_trip(const char *tag, uint32_t version, size_t pad_to, uint64_t pn_in) {
    char what[96];
    struct dsy_qinit q, r;
    uint8_t ch[300], frame[320], out[1500], plain[1500];
    size_t cl = build_ch(ch, "a.example.org", sizeof ch);
    size_t fl = crypto_frame(frame, 0, 1, ch, cl, 2);
    size_t ol = 0, pl = 0;
    uint64_t pn = 0;
    make_q(&q, version, my_dcid, sizeof my_dcid, my_scid, sizeof my_scid);
    snprintf(what, sizeof what, "%s pad %zu seal", tag, pad_to);
    check(what, 0, dsyq_seal(&q, pn_in, frame, fl, pad_to, out, sizeof out, &ol));
    snprintf(what, sizeof what, "%s pad %zu datagram length", tag, pad_to);
    check(what, pad_to ? (long)pad_to : 23 + 4 + (long)fl + 16, (long)ol);
    snprintf(what, sizeof what, "%s pad %zu reparses", tag, pad_to);
    check(what, 0, dsyq_parse(out, ol, &r));
    snprintf(what, sizeof what, "%s pad %zu version kept", tag, pad_to);
    check(what, (long)version, (long)r.version);
    snprintf(what, sizeof what, "%s pad %zu dcid kept", tag, pad_to);
    check(what, 1, r.dcid_len == 8 && memcmp(r.dcid, my_dcid, 8) == 0);
    snprintf(what, sizeof what, "%s pad %zu scid kept", tag, pad_to);
    check(what, 1, r.scid_len == 5 && memcmp(r.scid, my_scid, 5) == 0);
    snprintf(what, sizeof what, "%s pad %zu pn_off", tag, pad_to);
    check(what, 23, (long)r.pn_off);
    snprintf(what, sizeof what, "%s pad %zu pkt_len", tag, pad_to);
    check(what, (long)ol, (long)r.pkt_len);
    snprintf(what, sizeof what, "%s pad %zu opens", tag, pad_to);
    check(what, 0, dsyq_open(&r, out, ol, plain, sizeof plain, &pl, &pn));
    snprintf(what, sizeof what, "%s pad %zu pn", tag, pad_to);
    check(what, (long)pn_in, (long)pn);
    snprintf(what, sizeof what, "%s pad %zu plain length", tag, pad_to);
    check(what, (long)(pad_to ? pad_to - 23 - 4 - 16 : fl), (long)pl);
    snprintf(what, sizeof what, "%s pad %zu frame back", tag, pad_to);
    check_mem(what, frame, plain, fl);
    snprintf(what, sizeof what, "%s pad %zu padding zeros", tag, pad_to);
    check(what, 1, all_zero(plain + fl, pl - fl));
    out[30] ^= 0x01;
    snprintf(what, sizeof what, "%s pad %zu flipped ciphertext fails", tag, pad_to);
    check(what, -1, dsyq_open(&r, out, ol, plain, sizeof plain, &pl, &pn));
    out[30] ^= 0x01;
    out[15] ^= 0x01;
    snprintf(what, sizeof what, "%s pad %zu flipped scid fails", tag, pad_to);
    check(what, -1, dsyq_open(&r, out, ol, plain, sizeof plain, &pl, &pn));
    out[15] ^= 0x01;
    out[ol - 1] ^= 0x80;
    snprintf(what, sizeof what, "%s pad %zu flipped tag fails", tag, pad_to);
    check(what, -1, dsyq_open(&r, out, ol, plain, sizeof plain, &pl, &pn));
    out[ol - 1] ^= 0x80;
    snprintf(what, sizeof what, "%s pad %zu small plain buffer fails", tag, pad_to);
    check(what, -1, dsyq_open(&r, out, ol, plain, pl - 1, &pl, &pn));
    snprintf(what, sizeof what, "%s pad %zu stale parse on a shorter buffer fails", tag, pad_to);
    check(what, -1, dsyq_open(&r, out, ol - 1, plain, sizeof plain, &pl, &pn));
    snprintf(what, sizeof what, "%s pad %zu buffer ending inside the sample fails", tag, pad_to);
    check(what, -1, dsyq_open(&r, out, r.pn_off + 19, plain, sizeof plain, &pl, &pn));
    snprintf(what, sizeof what, "%s pad %zu small out buffer fails", tag, pad_to);
    check(what, -1, dsyq_seal(&q, pn_in, frame, fl, pad_to, out, ol - 1, &ol));
}

static void seal_then_open_round_trips(void) {
    round_trip("v1", DSYQ_V1, 1200, 0x0a0b0c0d);
    round_trip("v1", DSYQ_V1, 0, 7);
    round_trip("v2", DSYQ_V2, 1200, 0x0a0b0c0d);
    round_trip("v2", DSYQ_V2, 0, 7);
    round_trip("d29", DSYQ_D29, 1200, 0x0a0b0c0d);
    round_trip("d29", DSYQ_D29, 0, 7);
}

static int open_add(struct dsy_qcrypto *c, const uint8_t *pkt, size_t n, uint64_t want_pn) {
    struct dsy_qinit q;
    uint8_t plain[1500];
    size_t pl = 0;
    uint64_t pn = 99;
    if (dsyq_parse(pkt, n, &q) != 0) return -10;
    if (dsyq_open(&q, pkt, n, plain, sizeof plain, &pl, &pn) != 0) return -11;
    if (pn != want_pn) return -12;
    return dsyq_crypto_add(c, plain, pl);
}

static void crypto_frames_across_two_initials(void) {
    struct dsy_qinit q;
    uint8_t *ch = malloc(1800), frame[1100], a[1300], b[1300];
    size_t al = 0, bl = 0;
    size_t cl = build_ch(ch, "pq.example.net", 1800);
    check("hand-built hello is 1800 bytes", 1800, (long)cl);
    make_q(&q, DSYQ_V1, my_dcid, sizeof my_dcid, my_scid, sizeof my_scid);
    size_t fl = crypto_frame(frame, 0, 1, ch, 1000, 4);
    check("first initial seals", 0, dsyq_seal(&q, 0, frame, fl, 1200, a, sizeof a, &al));
    fl = crypto_frame(frame, 1000, 8, ch + 1000, 800, 2);
    check("second initial seals", 0, dsyq_seal(&q, 1, frame, fl, 1200, b, sizeof b, &bl));
    struct dsy_qcrypto *c = calloc(1, sizeof *c);
    check("first initial needs more", 0, open_add(c, a, al, 0));
    check("first initial have", 1000, (long)c->have);
    check("first initial ch_len", 1796, (long)c->ch_len);
    check("second initial completes", 1, open_add(c, b, bl, 1));
    check("two initials have", 1800, (long)c->have);
    check_mem("two initials reassemble the hello", ch, c->buf, 1800);
    struct dsy_hello h;
    check("split hello parses", 1, dsy_hello_parse_hs(c->buf, c->have, &h));
    check("split hello host", 56, (long)h.host);
    check("split hello host_end", 70, (long)h.host_end);
    check("split hello sniext", 51, (long)h.sniext);
    check("split hello extlen", 45, (long)h.extlen);
    check_mem("split hello sni", "pq.example.net", c->buf + h.host, 14);
    free(c);
    free(ch);
}

static void crypto_frames_out_of_order_in_one_payload(void) {
    uint8_t ch[700], p[900];
    size_t cl = build_ch(ch, "x.example.com", sizeof ch), i = 0;
    p[i++] = 0x01;
    p[i++] = 0x02;
    p[i++] = 0x05;
    p[i++] = 0x00;
    p[i++] = 0x01;
    p[i++] = 0x01;
    p[i++] = 0x00;
    p[i++] = 0x02;
    i += crypto_frame(p + i, 400, 2, ch + 400, cl - 400, 2);
    p[i++] = 0x00;
    p[i++] = 0x03;
    p[i++] = 0x40;
    p[i++] = 0x09;
    p[i++] = 0x00;
    p[i++] = 0x00;
    p[i++] = 0x00;
    p[i++] = 0x01;
    p[i++] = 0x02;
    p[i++] = 0x03;
    i += crypto_frame(p + i, 0, 1, ch, 400, 2);
    p[i++] = 0x00;
    struct dsy_qcrypto *c = calloc(1, sizeof *c);
    check("shuffled frames with ack and ping complete", 1, dsyq_crypto_add(c, p, i));
    check("shuffled frames have", 700, (long)c->have);
    check_mem("shuffled frames reassemble", ch, c->buf, 700);
    free(c);
}

static void crypto_add_rejects_malformed(void) {
    uint8_t ch[100], p[300];
    struct dsy_qcrypto *c = calloc(1, sizeof *c);
    build_ch(ch, "m.example.com", sizeof ch);
    size_t n = crypto_frame(p, 4000, 2, ch, 97, 2);
    check("crypto ending at 4097 overflows", -1, dsyq_crypto_add(c, p, n));
    memset(c, 0, sizeof *c);
    n = crypto_frame(p, 3999, 2, ch, 97, 2);
    check("crypto ending at 4096 fits", 0, dsyq_crypto_add(c, p, n));
    memset(c, 0, sizeof *c);
    n = crypto_frame(p, 0, 1, ch, 50, 1);
    check("crypto longer than its payload is malformed", -1, dsyq_crypto_add(c, p, n - 1));
    memset(c, 0, sizeof *c);
    uint8_t big[8] = {0x01, 0x00, 0x0f, 0xfd, 0x03, 0x03, 0, 0};
    n = crypto_frame(p, 0, 1, big, 8, 1);
    check("hello of 4093+4 bytes overflows", -1, dsyq_crypto_add(c, p, n));
    memset(c, 0, sizeof *c);
    big[3] = 0xfc;
    n = crypto_frame(p, 0, 1, big, 8, 1);
    check("hello of 4092+4 bytes needs more", 0, dsyq_crypto_add(c, p, n));
    memset(c, 0, sizeof *c);
    big[1] = 0x01;
    big[2] = 0x00;
    big[3] = 0x10;
    n = crypto_frame(p, 0, 1, big, 8, 1);
    check("hello length with its high byte set overflows", -1, dsyq_crypto_add(c, p, n));
    big[1] = 0x00;
    memset(c, 0, sizeof *c);
    uint8_t sh[8] = {0x02, 0x00, 0x00, 0x04, 0x03, 0x03, 0, 0};
    n = crypto_frame(p, 0, 1, sh, 8, 1);
    check("a handshake type other than client hello is malformed", -1, dsyq_crypto_add(c, p, n));
    memset(c, 0, sizeof *c);
    n = crypto_frame(p, 0, 1, ch, 50, 1);
    p[n] = 0x08;
    p[n + 1] = 0x00;
    n = n + 2;
    n += crypto_frame(p + n, 50, 1, ch + 50, 50, 1);
    check("frames after an unknown frame are not read", 0, dsyq_crypto_add(c, p, n));
    check("data before the unknown frame is kept", 50, (long)c->have);
    memset(c, 0, sizeof *c);
    uint8_t ack[3] = {0x02, 0x05, 0x00};
    check("truncated ack is malformed", -1, dsyq_crypto_add(c, ack, sizeof ack));
    free(c);
}

static void coalesced_tail_is_kept(void) {
    struct dsy_qinit q, r;
    uint8_t ch[300], frame[320], out[1400], plain[1400];
    size_t cl = build_ch(ch, "c.example.org", sizeof ch);
    size_t fl = crypto_frame(frame, 0, 1, ch, cl, 2);
    size_t ol = 0, pl = 0;
    uint64_t pn = 0;
    make_q(&q, DSYQ_V1, my_dcid, sizeof my_dcid, my_scid, sizeof my_scid);
    dsyq_seal(&q, 0, frame, fl, 0, out, sizeof out, &ol);
    size_t initial = ol;
    out[ol] = 0xe0;
    out[ol + 1] = 0x00;
    out[ol + 2] = 0x00;
    out[ol + 3] = 0x00;
    out[ol + 4] = 0x01;
    for (size_t i = 5; i < 40; i++) out[ol + i] = (uint8_t)(0x30 + i);
    ol += 40;
    check("coalesced datagram parses", 0, dsyq_parse(out, ol, &r));
    check("coalesced pkt_len is the initial only", (long)initial, (long)r.pkt_len);
    check("coalesced initial opens", 0, dsyq_open(&r, out, ol, plain, sizeof plain, &pl, &pn));
    check_mem("coalesced frame back", frame, plain, fl);
}

static void rejects_short_header_unknown_version_and_truncation(void) {
    struct dsy_qinit q;
    uint8_t pkt[1200];
    memcpy(pkt, rfc_v1_packet, 1200);
    pkt[0] = 0x40;
    check("short header", -1, dsyq_parse(pkt, 1200, &q));
    memcpy(pkt, rfc_v1_packet, 1200);
    pkt[4] = 0x02;
    check("version 0x00000002", -1, dsyq_parse(pkt, 1200, &q));
    memcpy(pkt, rfc_v1_packet, 1200);
    pkt[1] = 0xff;
    pkt[2] = 0x00;
    pkt[3] = 0x00;
    pkt[4] = 0x1c;
    check("draft-28", -1, dsyq_parse(pkt, 1200, &q));
    memcpy(pkt, rfc_v1_packet, 1200);
    pkt[0] = 0xe0;
    check("v1 handshake type", -1, dsyq_parse(pkt, 1200, &q));
    pkt[0] = 0xd0;
    check("v1 0-rtt type", -1, dsyq_parse(pkt, 1200, &q));
    memcpy(pkt, rfc_v2_packet, 1200);
    pkt[0] = 0xc7;
    check("v2 with v1 initial bits is a retry", -1, dsyq_parse(pkt, 1200, &q));
    memcpy(pkt, rfc_v1_packet, 1200);
    pkt[5] = 21;
    check("dcid of 21 bytes", -1, dsyq_parse(pkt, 1200, &q));
    int bad = 0;
    for (size_t k = 0; k < 1200; k++)
        if (dsyq_parse(rfc_v1_packet, k, &q) != -1) bad++;
    check("every prefix shorter than the packet is rejected", 0, bad);
    memcpy(pkt, rfc_v1_packet, 1200);
    pkt[16] = 0x40;
    pkt[17] = 0x13;
    check("length too short for the sample", -1, dsyq_parse(pkt, 1200, &q));
    pkt[17] = 0x14;
    check("length just long enough for the sample", 0, dsyq_parse(pkt, 1200, &q));
    check("that packet's pkt_len", 38, (long)q.pkt_len);
}

static void raw_handshake_matches_record_parse(void) {
    uint8_t rec[246];
    struct dsy_hello a, b;
    rec[0] = 0x16;
    rec[1] = 0x03;
    rec[2] = 0x01;
    put16(rec + 3, 241);
    memcpy(rec + 5, rfc_v1_crypto + 4, 241);
    check("record parse of the rfc hello", 1, dsy_hello_parse(rec, sizeof rec, &b));
    check("raw parse of the rfc hello", 1, dsy_hello_parse_hs(rec + 5, 241, &a));
    check("raw host is record host minus 5", (long)b.host - 5, (long)a.host);
    check("raw host_end is record host_end minus 5", (long)b.host_end - 5, (long)a.host_end);
    check("raw sniext is record sniext minus 5", (long)b.sniext - 5, (long)a.sniext);
    check("raw extlen is record extlen minus 5", (long)b.extlen - 5, (long)a.extlen);
    check("raw midsld is record midsld minus 5", (long)b.mid - 5, (long)a.mid);
    check("raw end is record end minus 5", (long)b.end - 5, (long)a.end);
    int bad = 0;
    for (size_t k = 0; k < 241; k++)
        if (dsy_hello_parse_hs(rec + 5, k, &a) != 0) bad++;
    check("every raw prefix needs more", 0, bad);
    check("prefix leaves no host", 0, a.has_host);
    rec[5] = 0x02;
    check("raw server hello is rejected", -1, dsy_hello_parse_hs(rec + 5, 241, &a));
    rec[5] = 0x01;
    rec[6] = 0x00;
    rec[7] = 0x40;
    rec[8] = 0x00;
    check("raw hello longer than 16384 is rejected", -1, dsy_hello_parse_hs(rec + 5, 241, &a));
    rec[7] = 0x3f;
    rec[8] = 0xfc;
    check("raw hello of exactly 16384 needs more", 0, dsy_hello_parse_hs(rec + 5, 241, &a));
}

static void open_short_pn(const char *tag, size_t pnl, uint64_t pn_in) {
    char what[96];
    struct dsy_qinit q;
    uint8_t pkt[1200], plain[1200];
    size_t pl = 0;
    uint64_t pn = 0;
    make_q(&q, DSYQ_V1, rfc_dcid, sizeof rfc_dcid, rfc_dcid, 0);
    size_t i = 0;
    pkt[i++] = (uint8_t)(0xc0 | (pnl - 1));
    pkt[i++] = 0;
    pkt[i++] = 0;
    pkt[i++] = 0;
    pkt[i++] = 1;
    pkt[i++] = 8;
    memcpy(pkt + i, rfc_dcid, 8);
    i += 8;
    pkt[i++] = 0;
    pkt[i++] = 0;
    size_t body = 1200 - i - 2;
    pkt[i++] = (uint8_t)(0x40 | body >> 8);
    pkt[i++] = (uint8_t)body;
    size_t pn_off = i;
    for (size_t k = 0; k < pnl; k++) pkt[i++] = (uint8_t)(pn_in >> (8 * (pnl - 1 - k)));
    size_t ct = 1200 - i - 16;
    memset(pkt + i, 0, ct);
    memcpy(pkt + i, rfc_v1_crypto, sizeof rfc_v1_crypto);
    uint8_t nonce[12];
    memcpy(nonce, q.iv, 12);
    nonce[11] ^= (uint8_t)pn_in;
    nonce[10] ^= (uint8_t)(pn_in >> 8);
    struct sc_aead k;
    sc_aead_setkey(&k, SC_AES128_GCM, q.key);
    sc_aead_seal(&k, nonce, pkt, i, pkt + i, ct, pkt + i + ct);
    sc_aead_free(&k);
    uint8_t mask[16];
    sc_aes_block(q.hp, 16, 0, pkt + pn_off + 4, mask);
    pkt[0] ^= mask[0] & 0x0f;
    for (size_t k = 0; k < pnl; k++) pkt[pn_off + k] ^= mask[1 + k];
    snprintf(what, sizeof what, "%s parses", tag);
    check(what, 0, dsyq_parse(pkt, 1200, &q));
    snprintf(what, sizeof what, "%s opens", tag);
    check(what, 0, dsyq_open(&q, pkt, 1200, plain, sizeof plain, &pl, &pn));
    snprintf(what, sizeof what, "%s pn", tag);
    check(what, (long)pn_in, (long)pn);
    snprintf(what, sizeof what, "%s payload length", tag);
    check(what, (long)ct, (long)pl);
    snprintf(what, sizeof what, "%s crypto frame back", tag);
    check_mem(what, rfc_v1_crypto, plain, sizeof rfc_v1_crypto);
}

static void open_takes_one_and_two_byte_packet_numbers(void) {
    open_short_pn("one-byte pn", 1, 0x05);
    open_short_pn("two-byte pn", 2, 0x0102);
}

static size_t raw_header(uint8_t *h, size_t dl, size_t tl) {
    size_t i = 0;
    h[i++] = 0xc3;
    h[i++] = 0;
    h[i++] = 0;
    h[i++] = 0;
    h[i++] = 1;
    h[i++] = (uint8_t)dl;
    memset(h + i, 0x5a, dl);
    i += dl;
    h[i++] = 0;
    h[i++] = (uint8_t)tl;
    memset(h + i, 0x77, tl);
    i += tl;
    h[i++] = 20;
    memset(h + i, 0, 20);
    return i + 20;
}

static void header_lengths_are_honoured(void) {
    struct dsy_qinit q;
    uint8_t h[128];
    size_t n = raw_header(h, 20, 0);
    check("dcid of 20 bytes parses", 0, dsyq_parse(h, n, &q));
    check("dcid of 20 bytes kept", 20, q.dcid_len);
    n = raw_header(h, 21, 0);
    check("dcid of 21 bytes in a whole packet", -1, dsyq_parse(h, n, &q));
    n = raw_header(h, 8, 3);
    check("three-byte token parses", 0, dsyq_parse(h, n, &q));
    check("token moves pn_off", 1 + 4 + 1 + 8 + 1 + 1 + 3 + 1, (long)q.pn_off);
    check("token packet pkt_len", (long)n, (long)q.pkt_len);
    h[15] = 0x40;
    check("token longer than the datagram", -1, dsyq_parse(h, n, &q));
}

static void crypto_frames_second_initial_first(void) {
    struct dsy_qinit q;
    uint8_t *ch = malloc(1800), frame[1100], a[1300], b[1300];
    size_t al = 0, bl = 0;
    build_ch(ch, "rev.example.net", 1800);
    make_q(&q, DSYQ_V1, my_dcid, sizeof my_dcid, my_scid, sizeof my_scid);
    size_t fl = crypto_frame(frame, 0, 1, ch, 1000, 2);
    dsyq_seal(&q, 0, frame, fl, 1200, a, sizeof a, &al);
    fl = crypto_frame(frame, 1000, 2, ch + 1000, 800, 2);
    dsyq_seal(&q, 1, frame, fl, 1200, b, sizeof b, &bl);
    struct dsy_qcrypto *c = calloc(1, sizeof *c);
    check("second initial first needs more", 0, open_add(c, b, bl, 1));
    check("second initial first leaves have at 0", 0, (long)c->have);
    check("first initial then completes", 1, open_add(c, a, al, 0));
    check("reversed initials have", 1800, (long)c->have);
    check_mem("reversed initials reassemble the hello", ch, c->buf, 1800);
    struct dsy_hello h;
    check("reversed hello parses", 1, dsy_hello_parse_hs(c->buf, c->have, &h));
    check_mem("reversed hello sni", "rev.example.net", c->buf + h.host, 15);
    free(c);
    free(ch);
}

static void crypto_gap_keeps_hello_incomplete(void) {
    uint8_t ch[700], p[900];
    build_ch(ch, "g.example.com", sizeof ch);
    struct dsy_qcrypto *c = calloc(1, sizeof *c);
    size_t n = crypto_frame(p, 0, 1, ch, 300, 2);
    n += crypto_frame(p + n, 301, 2, ch + 301, 399, 2);
    check("one missing byte keeps the hello incomplete", 0, dsyq_crypto_add(c, p, n));
    check("have stops at the gap", 300, (long)c->have);
    n = crypto_frame(p, 300, 2, ch + 300, 1, 1);
    check("the missing byte completes it", 1, dsyq_crypto_add(c, p, n));
    check("have spans the hello", 700, (long)c->have);
    free(c);
}

static void seal_rejects_oversized_plain(void) {
    struct dsy_qinit q;
    uint8_t out[256], plain[1] = {0};
    size_t ol = 0;
    make_q(&q, DSYQ_V1, my_dcid, sizeof my_dcid, my_scid, sizeof my_scid);
    uint8_t fresh[sizeof out];
    memset(out, 0xee, sizeof out);
    memset(fresh, 0xee, sizeof fresh);
    check("plain length that wraps the total", -1, dsyq_seal(&q, 0, plain, (size_t)0 - 3, 0, out, sizeof out, &ol));
    check("a wrapping plain length writes nothing", 0, memcmp(out, fresh, sizeof out));
}

static void open_refuses_a_sample_past_the_packet(void) {
    struct dsy_qinit q, bad;
    uint8_t ch[300], frame[320], plain[1400];
    size_t cl = build_ch(ch, "s.example.org", sizeof ch);
    size_t fl = crypto_frame(frame, 0, 1, ch, cl, 2);
    size_t ol = 0, pl = 0;
    uint64_t pn = 0;
    make_q(&q, DSYQ_V1, my_dcid, sizeof my_dcid, my_scid, sizeof my_scid);
    uint8_t *out = malloc(400);
    dsyq_seal(&q, 0, frame, fl, 0, out, 400, &ol);
    uint8_t *exact = malloc(ol);
    memcpy(exact, out, ol);
    dsyq_parse(exact, ol, &bad);
    bad.pn_off = ol - 5;
    check("pn_off five bytes before the end", -1, dsyq_open(&bad, exact, ol, plain, sizeof plain, &pl, &pn));
    free(exact);
    struct dsy_qinit e;
    uint8_t tiny[64];
    size_t tl = 0;
    check("empty payload seals", 0, dsyq_seal(&q, 9, frame, 0, 0, tiny, sizeof tiny, &tl));
    check("empty payload parses", 0, dsyq_parse(tiny, tl, &e));
    check("packet is exactly pn_off + 20", (long)(e.pn_off + 20), (long)e.pkt_len);
    pl = 99;
    check("a packet of exactly pn_off + 20 opens", 0, dsyq_open(&e, tiny, tl, plain, sizeof plain, &pl, &pn));
    check("its payload is empty", 0, (long)pl);
    check("its pn", 9, (long)pn);
    free(out);
}

static void token_survives_seal_and_parse(void) {
    struct dsy_qinit q, r;
    uint8_t tok[70], frame[64], a[1300], plain[1300];
    size_t al = 0, pl = 0;
    uint64_t pn = 0;
    for (size_t i = 0; i < sizeof tok; i++) tok[i] = (uint8_t)(0x30 + i);
    make_q(&q, DSYQ_V1, my_dcid, sizeof my_dcid, my_scid, sizeof my_scid);
    q.token = tok;
    q.token_len = sizeof tok;
    memset(frame, 0x01, sizeof frame);
    check("token seals", 0, dsyq_seal(&q, 5, frame, sizeof frame, 1200, a, sizeof a, &al));
    check("token datagram is 1200", 1200, (long)al);
    check("token two-byte length", 0x40, a[1 + 4 + 1 + sizeof my_dcid + 1 + sizeof my_scid]);
    check("token parses", 0, dsyq_parse(a, al, &r));
    check("token length kept", (long)sizeof tok, (long)r.token_len);
    check_mem("token bytes kept", tok, r.token, sizeof tok);
    check("token opens", 0, dsyq_open(&r, a, al, plain, sizeof plain, &pl, &pn));
    check("token pn", 5, (long)pn);
    check_mem("token plain", frame, plain, sizeof frame);
    size_t sizes[2] = {63, 64};
    uint8_t first[2] = {63, 0x40};
    for (int i = 0; i < 2; i++) {
        make_q(&q, DSYQ_V1, my_dcid, sizeof my_dcid, my_scid, sizeof my_scid);
        q.token = tok;
        q.token_len = sizes[i];
        check("boundary token seals", 0, dsyq_seal(&q, 1, frame, sizeof frame, 1200, a, sizeof a, &al));
        check("boundary token length byte", first[i], a[1 + 4 + 1 + sizeof my_dcid + 1 + sizeof my_scid]);
        check("boundary token parses", 0, dsyq_parse(a, al, &r));
        check("boundary token length", (long)sizes[i], (long)r.token_len);
        check("boundary token opens", 0, dsyq_open(&r, a, al, plain, sizeof plain, &pl, &pn));
    }
    uint8_t *bigtok = calloc(1, 16384), *bigout = malloc(20000);
    q.token = bigtok;
    q.token_len = 16383;
    check("token of 16383 seals", 0, dsyq_seal(&q, 1, frame, sizeof frame, 0, bigout, 20000, &al));
    q.token_len = 16384;
    check("token of 16384 refused", -1, dsyq_seal(&q, 1, frame, sizeof frame, 0, bigout, 20000, &al));
    free(bigout);
    free(bigtok);
    make_q(&q, DSYQ_V1, my_dcid, sizeof my_dcid, my_scid, sizeof my_scid);
    check("no token parses to null", 1, q.token == NULL && q.token_len == 0);
}

static const uint8_t rfc_server_initial[135] = {
    0xcf, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5, 0x00,
    0x40, 0x75, 0xc0, 0xd9, 0x5a, 0x48, 0x2c, 0xd0, 0x99, 0x1c, 0xd2, 0x5b, 0x0a, 0xac, 0x40, 0x6a,
    0x58, 0x16, 0xb6, 0x39, 0x41, 0x00, 0xf3, 0x7a, 0x1c, 0x69, 0x79, 0x75, 0x54, 0x78, 0x0b, 0xb3,
    0x8c, 0xc5, 0xa9, 0x9f, 0x5e, 0xde, 0x4c, 0xf7, 0x3c, 0x3e, 0xc2, 0x49, 0x3a, 0x18, 0x39, 0xb3,
    0xdb, 0xcb, 0xa3, 0xf6, 0xea, 0x46, 0xc5, 0xb7, 0x68, 0x4d, 0xf3, 0x54, 0x8e, 0x7d, 0xde, 0xb9,
    0xc3, 0xbf, 0x9c, 0x73, 0xcc, 0x3f, 0x3b, 0xde, 0xd7, 0x4b, 0x56, 0x2b, 0xfb, 0x19, 0xfb, 0x84,
    0x02, 0x2f, 0x8e, 0xf4, 0xcd, 0xd9, 0x37, 0x95, 0xd7, 0x7d, 0x06, 0xed, 0xbb, 0x7a, 0xaf, 0x2f,
    0x58, 0x89, 0x18, 0x50, 0xab, 0xbd, 0xca, 0x3d, 0x20, 0x39, 0x8c, 0x27, 0x64, 0x56, 0xcb, 0xc4,
    0x21, 0x58, 0x40, 0x7d, 0xd0, 0x74, 0xee,
};

static const uint8_t rfc_retry[36] = {
    0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5, 0x74,
    0x6f, 0x6b, 0x65, 0x6e, 0x04, 0xa2, 0x65, 0xba, 0x2e, 0xff, 0x4d, 0x82, 0x90, 0x58, 0xfb, 0x3f,
    0x0f, 0x24, 0x96, 0xba,
};

static const uint8_t probe_scid[8] = {0x5c, 0x1d, 0x2e, 0x3f, 0x40, 0x51, 0x62, 0x73};
static const uint8_t server_scid[8] = {0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8};

static void hex_to(const char *h, uint8_t *out) {
    for (size_t i = 0; h[2 * i]; i++) {
        unsigned v;
        sscanf(h + 2 * i, "%2x", &v);
        out[i] = (uint8_t)v;
    }
}

static void rfc_server_q(struct dsy_qinit *s, const uint8_t *to, uint8_t to_len) {
    memset(s, 0, sizeof *s);
    s->version = DSYQ_V1;
    memcpy(s->dcid, to, to_len);
    s->dcid_len = to_len;
    memcpy(s->scid, server_scid, sizeof server_scid);
    s->scid_len = sizeof server_scid;
    hex_to("cf3a5331653c364c88f0f379b6067e37", s->key);
    hex_to("0ac1493ca1905853b0bba03e", s->iv);
    hex_to("c206b8d9b9f0f37644430b490eeaa314", s->hp);
}

static size_t seal_server(const struct dsy_qinit *s, const uint8_t *plain, size_t n, uint8_t *out, size_t cap) {
    size_t len = 0;
    check("seal_server seals", 0, dsyq_seal(s, 0, plain, n, 0, out, cap, &len));
    return len;
}

static void client_keys_match_rfc9001_a1(void) {
    struct dsy_qinit q;
    memset(&q, 0xa5, sizeof q);
    check("client_keys: v1 builds", 0, dsyq_client_keys(&q, DSYQ_V1, rfc_dcid, 8, probe_scid, 8));
    check_hex("client_keys: key", "1f369613dd76d5467730efcbe3b1a22d", q.key, 16);
    check_hex("client_keys: iv", "fa044b2f42a3fd3b46fb255c", q.iv, 12);
    check_hex("client_keys: hp", "9f50449e04a0e810283a1e9933adedd2", q.hp, 16);
    check("client_keys: version", (long)DSYQ_V1, (long)q.version);
    check("client_keys: dcid_len", 8, q.dcid_len);
    check_mem("client_keys: dcid", rfc_dcid, q.dcid, 8);
    check("client_keys: scid_len", 8, q.scid_len);
    check_mem("client_keys: scid", probe_scid, q.scid, 8);
    check("client_keys: no token", 1, q.token == NULL && q.token_len == 0);
    uint8_t big[21] = {0};
    check("client_keys: a dcid of 21 refused", -1, dsyq_client_keys(&q, DSYQ_V1, big, 21, probe_scid, 8));
    check("client_keys: a scid of 21 refused", -1, dsyq_client_keys(&q, DSYQ_V1, rfc_dcid, 8, big, 21));
    check("client_keys: an empty scid builds", 0, dsyq_client_keys(&q, DSYQ_V1, rfc_dcid, 8, NULL, 0));
    check("client_keys: empty scid_len", 0, q.scid_len);
    check_hex("client_keys: key with empty scid", "1f369613dd76d5467730efcbe3b1a22d", q.key, 16);
    check("client_keys: an empty dcid builds", 0, dsyq_client_keys(&q, DSYQ_V1, NULL, 0, probe_scid, 8));
    check("client_keys: empty dcid_len", 0, q.dcid_len);
}

static void server_initial_with_serverhello_is_an_answer(void) {
    struct dsy_qinit probe;
    check("sh_answer: probe keys", 0, dsyq_client_keys(&probe, DSYQ_V1, rfc_dcid, 8, NULL, 0));
    check("sh_answer: rfc server initial is an answer", 1,
          dsyq_server_answer(&probe, rfc_server_initial, sizeof rfc_server_initial));
    uint8_t tail[sizeof rfc_server_initial + 40];
    memcpy(tail, rfc_server_initial, sizeof rfc_server_initial);
    memset(tail + sizeof rfc_server_initial, 0x5a, 40);
    check("sh_answer: a coalesced tail still answers", 1, dsyq_server_answer(&probe, tail, sizeof tail));
    check("sh_answer: one byte short is not", 0,
          dsyq_server_answer(&probe, rfc_server_initial, sizeof rfc_server_initial - 1));

    check("sh_answer: probe with an 8-byte scid", 0, dsyq_client_keys(&probe, DSYQ_V1, rfc_dcid, 8, probe_scid, 8));
    struct dsy_qinit s;
    rfc_server_q(&s, probe_scid, 8);
    static const uint8_t ack_sh[] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x04, 0x02, 0x00, 0x00, 0x56};
    uint8_t pkt[256];
    size_t n = seal_server(&s, ack_sh, sizeof ack_sh, pkt, sizeof pkt);
    check("sh_answer: ack then serverhello is an answer", 1, dsyq_server_answer(&probe, pkt, n));
    static const uint8_t pad_sh[] = {0x00, 0x00, 0x01, 0x06, 0x00, 0x04, 0x02, 0x00, 0x00, 0x56, 0x00, 0x00};
    n = seal_server(&s, pad_sh, sizeof pad_sh, pkt, sizeof pkt);
    check("sh_answer: padding and ping then serverhello is an answer", 1, dsyq_server_answer(&probe, pkt, n));
}

static void a_client_without_an_id_hears_only_its_own_server(void) {
    static const uint8_t versions[] = {0x80, 0, 0, 0, 0, 0, 8, 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08, 0x0a, 0x1a, 0x2a, 0x3a};
    static const uint8_t decoy[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    for (int own = 1; own >= 0; own--) {
        struct dsy_qinit q;
        check("no id: keys", 0, dsyq_client_keys(&q, DSYQ_V1, own ? rfc_dcid : decoy, 8, NULL, 0));
        check("no id: a server initial", own, dsyq_heard(&q, rfc_server_initial, sizeof rfc_server_initial));
        check("no id: a retry", own, dsyq_heard(&q, rfc_retry, sizeof rfc_retry));
        check("no id: a version negotiation", own, dsyq_heard(&q, versions, sizeof versions));
    }
}

static void server_initial_without_serverhello_is_not_a_win(void) {
    struct dsy_qinit probe, s;
    check("no_sh: probe keys", 0, dsyq_client_keys(&probe, DSYQ_V1, rfc_dcid, 8, probe_scid, 8));
    rfc_server_q(&s, probe_scid, 8);
    uint8_t pkt[256];
    static const uint8_t close_tp[] = {0x1c, 0x08, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    size_t n = seal_server(&s, close_tp, sizeof close_tp, pkt, sizeof pkt);
    check("no_sh: connection_close is not a win", 0, dsyq_server_answer(&probe, pkt, n));
    static const uint8_t ack_close[] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x1c, 0x0a, 0x06, 0x00, 0x00, 0x00, 0x00};
    n = seal_server(&s, ack_close, sizeof ack_close, pkt, sizeof pkt);
    check("no_sh: ack then connection_close is not a win", 0, dsyq_server_answer(&probe, pkt, n));
    static const uint8_t ack_only[] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    n = seal_server(&s, ack_only, sizeof ack_only, pkt, sizeof pkt);
    check("no_sh: an ack alone is not a win", 0, dsyq_server_answer(&probe, pkt, n));
    static const uint8_t late_sh[] = {0x06, 0x0a, 0x04, 0x02, 0x00, 0x00, 0x56, 0x00, 0x00, 0x00, 0x00, 0x00};
    n = seal_server(&s, late_sh, sizeof late_sh, pkt, sizeof pkt);
    check("no_sh: a serverhello byte past offset 0 is not a win", 0, dsyq_server_answer(&probe, pkt, n));
    static const uint8_t other_hs[] = {0x06, 0x00, 0x04, 0x08, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00};
    n = seal_server(&s, other_hs, sizeof other_hs, pkt, sizeof pkt);
    check("no_sh: another handshake message is not a win", 0, dsyq_server_answer(&probe, pkt, n));
    struct dsy_qinit c = probe;
    memcpy(c.dcid, probe_scid, 8);
    c.dcid_len = 8;
    memcpy(c.scid, server_scid, 8);
    static const uint8_t sh[] = {0x06, 0x00, 0x04, 0x02, 0x00, 0x00, 0x56, 0x00, 0x00, 0x00, 0x00, 0x00};
    n = seal_server(&c, sh, sizeof sh, pkt, sizeof pkt);
    check("no_sh: sealed with the client keys is not a win", 0, dsyq_server_answer(&probe, pkt, n));
}

static const uint8_t v1_retry[42] = {
    0xf5, 0x00, 0x00, 0x00, 0x01, 0x08, 0x5c, 0x1d, 0x2e, 0x3f, 0x40, 0x51, 0x62, 0x73, 0x08, 0xe1,
    0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0x74, 0x6f, 0x6b, 0xc2, 0x5e, 0x33, 0x11, 0x93, 0x79,
    0xa3, 0x88, 0x9f, 0x5b, 0xef, 0x32, 0x91, 0xc1, 0xf3, 0x20,
};

static const uint8_t v2_retry[42] = {
    0xc5, 0x6b, 0x33, 0x43, 0xcf, 0x08, 0x5c, 0x1d, 0x2e, 0x3f, 0x40, 0x51, 0x62, 0x73, 0x08, 0xe1,
    0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0x74, 0x6f, 0x6b, 0x21, 0xab, 0x03, 0xea, 0xf5, 0xb9,
    0x90, 0x07, 0x49, 0x5a, 0xf6, 0xaf, 0xa8, 0x39, 0x58, 0x64,
};

static const uint8_t v1_retry_no_token[39] = {
    0xf5, 0x00, 0x00, 0x00, 0x01, 0x08, 0x5c, 0x1d, 0x2e, 0x3f, 0x40, 0x51, 0x62, 0x73, 0x08, 0xe1,
    0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0x35, 0xaa, 0x6e, 0x24, 0xe6, 0x3f, 0x63, 0x29, 0xe3,
    0x10, 0x6c, 0x9f, 0x80, 0x1a, 0x9f, 0x57,
};

static size_t vn_full(uint8_t *b, const uint8_t *dcid, uint8_t dl, const uint8_t *echo, const uint8_t *vers, size_t vn) {
    size_t i = 0;
    b[i++] = 0xaa;
    b[i++] = 0;
    b[i++] = 0;
    b[i++] = 0;
    b[i++] = 0;
    b[i++] = dl;
    if (dl) memcpy(b + i, dcid, dl);
    i += dl;
    b[i++] = 8;
    memcpy(b + i, echo, 8);
    i += 8;
    memcpy(b + i, vers, vn);
    return i + vn;
}

static const uint8_t vers_v2[] = {0x6b, 0x33, 0x43, 0xcf};

static size_t vn_to(uint8_t *b, const uint8_t *dcid, uint8_t dl) {
    return vn_full(b, dcid, dl, rfc_dcid, vers_v2, sizeof vers_v2);
}

static void retry_and_vn_to_the_scid_are_answers(void) {
    struct dsy_qinit probe;
    check("retry_vn: probe with an empty scid", 0, dsyq_client_keys(&probe, DSYQ_V1, rfc_dcid, 8, NULL, 0));
    check("retry_vn: rfc retry is an answer", 1, dsyq_server_answer(&probe, rfc_retry, sizeof rfc_retry));
    uint8_t vn[64];
    size_t n = vn_to(vn, NULL, 0);
    check("retry_vn: vn to the empty scid is an answer", 1, dsyq_server_answer(&probe, vn, n));
    check("retry_vn: probe with an 8-byte scid", 0, dsyq_client_keys(&probe, DSYQ_V1, rfc_dcid, 8, probe_scid, 8));
    n = vn_to(vn, probe_scid, 8);
    check("retry_vn: vn to the scid is an answer", 1, dsyq_server_answer(&probe, vn, n));
    check("retry_vn: retry to the scid is an answer", 1, dsyq_server_answer(&probe, v1_retry, sizeof v1_retry));
    uint8_t rt[sizeof v1_retry];
    memcpy(rt, v1_retry, sizeof rt);
    memcpy(rt + 1, "\x1a\x2a\x3a\x4a", 4);
    check("retry_vn: a retry of an unknown version is not", 0, dsyq_server_answer(&probe, rt, sizeof rt));
    check("retry_vn: a v2 retry to a v1 probe is not", 0, dsyq_server_answer(&probe, v2_retry, sizeof v2_retry));
}

static void retry_tags_and_vn_lists_are_checked(void) {
    struct dsy_qinit probe;
    check("retry_tag: probe with an 8-byte scid", 0, dsyq_client_keys(&probe, DSYQ_V1, rfc_dcid, 8, probe_scid, 8));
    uint8_t rt[sizeof v1_retry];
    memcpy(rt, v1_retry, sizeof rt);
    rt[sizeof rt - 1] ^= 1;
    check("retry_tag: a bad tag is not an answer", 0, dsyq_server_answer(&probe, rt, sizeof rt));
    memcpy(rt, v1_retry, sizeof rt);
    rt[24] ^= 1;
    check("retry_tag: a changed token is not an answer", 0, dsyq_server_answer(&probe, rt, sizeof rt));
    check("retry_tag: an empty token is not an answer", 0,
          dsyq_server_answer(&probe, v1_retry_no_token, sizeof v1_retry_no_token));
    check("retry_tag: a retry shorter than its tag is not", 0, dsyq_server_answer(&probe, v1_retry, 30));
    struct dsy_qinit other;
    check("retry_tag: probe of another dcid", 0, dsyq_client_keys(&other, DSYQ_V1, my_dcid, 8, probe_scid, 8));
    check("retry_tag: a tag over another dcid is not an answer", 0,
          dsyq_server_answer(&other, v1_retry, sizeof v1_retry));
    struct dsy_qinit p2;
    check("retry_tag: v2 probe", 0, dsyq_client_keys(&p2, DSYQ_V2, rfc_dcid, 8, probe_scid, 8));
    check("retry_tag: a v2 retry to a v2 probe is an answer", 1, dsyq_server_answer(&p2, v2_retry, sizeof v2_retry));
    memcpy(rt, v1_retry, sizeof rt);
    memcpy(rt + 1, "\x6b\x33\x43\xcf", 4);
    rt[0] = 0xc5;
    check("retry_tag: a v1 tag on a v2 retry is not an answer", 0, dsyq_server_answer(&p2, rt, sizeof rt));

    uint8_t vn[64];
    static const uint8_t vers_v1[] = {0x6b, 0x33, 0x43, 0xcf, 0x00, 0x00, 0x00, 0x01};
    size_t n = vn_full(vn, probe_scid, 8, rfc_dcid, vers_v1, sizeof vers_v1);
    check("vn_list: a vn listing v1 is not an answer", 0, dsyq_server_answer(&probe, vn, n));
    n = vn_full(vn, probe_scid, 8, rfc_dcid, vers_v1, 0);
    check("vn_list: an empty list is not an answer", 0, dsyq_server_answer(&probe, vn, n));
    memset(vn, 0xee, sizeof vn);
    n = vn_full(vn, probe_scid, 8, rfc_dcid, vers_v1, 6);
    check("vn_list: a list cut inside a version is not an answer", 0, dsyq_server_answer(&probe, vn, n));
    n = vn_full(vn, probe_scid, 8, my_dcid, vers_v2, sizeof vers_v2);
    check("vn_list: a vn echoing another dcid is not an answer", 0, dsyq_server_answer(&probe, vn, n));
    static const uint8_t vers_two[] = {0x6b, 0x33, 0x43, 0xcf, 0xff, 0x00, 0x00, 0x1d};
    n = vn_full(vn, probe_scid, 8, rfc_dcid, vers_two, sizeof vers_two);
    check("vn_list: a vn listing v2 and draft-29 is an answer", 1, dsyq_server_answer(&probe, vn, n));
    n = vn_full(vn, probe_scid, 8, rfc_dcid, vers_v1 + 4, 4);
    check("vn_list: a v2 probe takes a vn listing v1", 1, dsyq_server_answer(&p2, vn, n));
}

static void coalesced_initials_are_walked(void) {
    struct dsy_qinit probe, s;
    check("coalesced: probe keys", 0, dsyq_client_keys(&probe, DSYQ_V1, rfc_dcid, 8, probe_scid, 8));
    rfc_server_q(&s, probe_scid, 8);
    static const uint8_t ack_only[] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    static const uint8_t sh[] = {0x06, 0x00, 0x04, 0x02, 0x00, 0x00, 0x56, 0x00, 0x00, 0x00, 0x00, 0x00};
    static const uint8_t close_tp[] = {0x1c, 0x08, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    uint8_t dg[512];
    size_t a = seal_server(&s, ack_only, sizeof ack_only, dg, sizeof dg);
    size_t b = seal_server(&s, sh, sizeof sh, dg + a, sizeof dg - a);
    check("coalesced: ack initial then serverhello initial is an answer", 1, dsyq_server_answer(&probe, dg, a + b));
    b = seal_server(&s, close_tp, sizeof close_tp, dg + a, sizeof dg - a);
    check("coalesced: ack initial then close initial is not", 0, dsyq_server_answer(&probe, dg, a + b));
    memset(dg + a, 0x5a, 60);
    check("coalesced: ack initial then junk is not", 0, dsyq_server_answer(&probe, dg, a + 60));
    uint8_t other[8];
    memcpy(other, probe_scid, 8);
    other[7] ^= 1;
    struct dsy_qinit s2;
    rfc_server_q(&s2, other, 8);
    b = seal_server(&s2, sh, sizeof sh, dg + a, sizeof dg - a);
    check("coalesced: a second initial to another scid is not", 0, dsyq_server_answer(&probe, dg, a + b));
}

static void junk_and_other_scid_are_not(void) {
    struct dsy_qinit probe;
    check("junk: probe with an 8-byte scid", 0, dsyq_client_keys(&probe, DSYQ_V1, rfc_dcid, 8, probe_scid, 8));
    check("junk: rfc server initial to another scid", 0,
          dsyq_server_answer(&probe, rfc_server_initial, sizeof rfc_server_initial));
    check("junk: rfc retry to another scid", 0, dsyq_server_answer(&probe, rfc_retry, sizeof rfc_retry));
    uint8_t vn[64];
    uint8_t other[8];
    memcpy(other, probe_scid, 8);
    other[7] ^= 1;
    size_t n = vn_to(vn, other, 8);
    check("junk: vn to another scid", 0, dsyq_server_answer(&probe, vn, n));
    n = vn_to(vn, probe_scid, 7);
    check("junk: vn to a shorter scid", 0, dsyq_server_answer(&probe, vn, n));
    n = vn_to(vn, probe_scid, 8);
    check("junk: vn cut inside its dcid", 0, dsyq_server_answer(&probe, vn, 10));
    uint8_t junk[1200];
    for (size_t i = 0; i < sizeof junk; i++) junk[i] = (uint8_t)(i * 37 + 11);
    junk[0] = 0xc3;
    memcpy(junk + 1, "\x00\x00\x00\x01", 4);
    junk[5] = 8;
    memcpy(junk + 6, probe_scid, 8);
    junk[14] = 0;
    junk[15] = 0;
    junk[16] = 0x44;
    junk[17] = 0x90;
    check("junk: an injected initial to the scid does not open", 0, dsyq_server_answer(&probe, junk, sizeof junk));
    struct dsy_qinit s;
    rfc_server_q(&s, probe_scid, 8);
    static const uint8_t sh[] = {0x06, 0x00, 0x04, 0x02, 0x00, 0x00, 0x56, 0x00, 0x00, 0x00, 0x00, 0x00};
    uint8_t pkt[256];
    n = seal_server(&s, sh, sizeof sh, pkt, sizeof pkt);
    check("junk: control, a sealed serverhello answers", 1, dsyq_server_answer(&probe, pkt, n));
    pkt[0] = (uint8_t)((pkt[0] & 0xcf) | 0x20);
    check("junk: the same as a handshake packet is not", 0, dsyq_server_answer(&probe, pkt, n));
    n = seal_server(&s, sh, sizeof sh, pkt, sizeof pkt);
    pkt[0] &= 0x7f;
    check("junk: a short header is not", 0, dsyq_server_answer(&probe, pkt, n));
    n = seal_server(&s, sh, sizeof sh, pkt, sizeof pkt);
    memcpy(pkt + 1, "\x1a\x2a\x3a\x4a", 4);
    check("junk: an unknown version is not", 0, dsyq_server_answer(&probe, pkt, n));
    n = seal_server(&s, sh, sizeof sh, pkt, sizeof pkt);
    pkt[n - 1] ^= 1;
    check("junk: a flipped tag is not", 0, dsyq_server_answer(&probe, pkt, n));
    struct dsy_qinit wrong;
    check("junk: probe of another dcid", 0, dsyq_client_keys(&wrong, DSYQ_V1, my_dcid, 8, NULL, 0));
    check("junk: rfc server initial under another dcid", 0,
          dsyq_server_answer(&wrong, rfc_server_initial, sizeof rfc_server_initial));
    check("junk: nothing", 0, dsyq_server_answer(&probe, rfc_server_initial, 0));
    check("junk: six bytes", 0, dsyq_server_answer(&probe, rfc_server_initial, 6));
}

int main(void) {
    v1_client_initial_keys_match_rfc9001();
    v2_client_initial_keys_match_rfc9369();
    d29_client_initial_keys_match_draft();
    v1_rfc_packet_opens_to_its_crypto_frame();
    v2_rfc_packet_opens_to_its_crypto_frame();
    d29_draft_packet_opens_to_its_crypto_frame();
    seal_reproduces_rfc_packets();
    seal_then_open_round_trips();
    crypto_frames_across_two_initials();
    crypto_frames_out_of_order_in_one_payload();
    crypto_add_rejects_malformed();
    coalesced_tail_is_kept();
    rejects_short_header_unknown_version_and_truncation();
    raw_handshake_matches_record_parse();
    open_takes_one_and_two_byte_packet_numbers();
    header_lengths_are_honoured();
    crypto_frames_second_initial_first();
    crypto_gap_keeps_hello_incomplete();
    seal_rejects_oversized_plain();
    open_refuses_a_sample_past_the_packet();
    token_survives_seal_and_parse();
    client_keys_match_rfc9001_a1();
    server_initial_with_serverhello_is_an_answer();
    a_client_without_an_id_hears_only_its_own_server();
    server_initial_without_serverhello_is_not_a_win();
    retry_and_vn_to_the_scid_are_answers();
    junk_and_other_scid_are_not();
    retry_tags_and_vn_lists_are_checked();
    coalesced_initials_are_walked();
    return unit_done("qinitmatch");
}
