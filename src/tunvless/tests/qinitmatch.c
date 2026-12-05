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
    return unit_done("qinitmatch");
}
