#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "unit.h"
#include "../src/desync/dsyquic.h"
#include "../src/desync/dsyhello.h"
#include "../src/desync/dsyqgold.h"
#include "../src/desync/dsyqhdr.h"
#include "../src/desync/dsyqplay.h"

static const uint8_t my_dcid[8] = {0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87};
static const uint8_t my_scid[5] = {0xa1, 0xb2, 0xc3, 0xd4, 0xe5};
static const char *host = "video.example.org";
static uint8_t ch[4096];
static size_t ch_len;

static void put16(uint8_t *b, size_t v) {
    b[0] = (uint8_t)(v >> 8);
    b[1] = (uint8_t)v;
}

static size_t build_ch(uint8_t *b, size_t total) {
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
    memset(b + i, 0x5a, p);
    return i + p;
}

static void make_q(struct dsy_qinit *q) {
    uint8_t pkt[64];
    size_t i = 0;
    pkt[i++] = 0xc3;
    pkt[i++] = 0;
    pkt[i++] = 0;
    pkt[i++] = 0;
    pkt[i++] = 1;
    pkt[i++] = sizeof my_dcid;
    memcpy(pkt + i, my_dcid, sizeof my_dcid);
    i += sizeof my_dcid;
    pkt[i++] = sizeof my_scid;
    memcpy(pkt + i, my_scid, sizeof my_scid);
    i += sizeof my_scid;
    pkt[i++] = 0;
    pkt[i++] = 20;
    memset(pkt + i, 0, 20);
    i += 20;
    dsyq_parse(pkt, i, q);
}

static size_t make_dgram(uint8_t *out, const uint8_t *ch, const size_t *cuts, int ncuts, size_t pad_to, uint64_t pn) {
    struct dsy_qinit q;
    make_q(&q);
    uint8_t plain[4096];
    size_t pl = 0;
    for (int k = 0; k < ncuts; k++) {
        size_t a = cuts[2 * k], b = cuts[2 * k + 1];
        plain[pl++] = 0x06;
        put16(plain + pl, 0x4000 | a);
        put16(plain + pl + 2, 0x4000 | (b - a));
        pl += 4;
        memcpy(plain + pl, ch + a, b - a);
        pl += b - a;
    }
    size_t n = 0;
    dsyq_seal(&q, pn, plain, pl, pad_to, out, 4096, &n);
    return n;
}

static size_t rd_var(const uint8_t *d, size_t *p) {
    size_t len = (size_t)1 << (d[*p] >> 6), v = d[*p] & 0x3f;
    for (size_t i = 1; i < len; i++) v = v << 8 | d[*p + i];
    *p += len;
    return v;
}

struct opened {
    int ok;
    uint64_t pn;
    int nf;
    size_t off[16], len[16];
    uint8_t stream[4096];
};

static void open_frames(const struct dsy_qinit *q, const uint8_t *d, size_t n, struct opened *o) {
    uint8_t plain[4096];
    size_t pl = 0;
    struct dsy_qinit dq;
    memset(o, 0, sizeof *o);
    if (dsyq_parse(d, n, &dq) != 0 || (q && memcmp(dq.key, q->key, sizeof dq.key) != 0)) return;
    if (dsyq_open(&dq, d, n, plain, sizeof plain, &pl, &o->pn) != 0) return;
    o->ok = 1;
    size_t p = 0;
    while (p < pl) {
        uint8_t t = plain[p++];
        if (t == 0x00) continue;
        if (t != 0x06 || o->nf == 16) {
            o->ok = 0;
            return;
        }
        size_t off = rd_var(plain, &p), len = rd_var(plain, &p);
        memcpy(o->stream + off, plain + p, len);
        p += len;
        o->off[o->nf] = off;
        o->len[o->nf++] = len;
    }
}

static int plan_row(int id, const uint8_t *const *held, const size_t *held_n, int nheld, int mtu, struct dsy_qplan *pl) {
    struct dsy_qprofile pr;
    memset(&pr, 0, sizeof pr);
    if (id) dsy_qgolden(id, &pr);
    return dsyq_plan(&pr, held, held_n, nheld, 64, mtu, pl);
}

static void catalogue_has_24_rows_and_gt_rows(void) {
    static const struct row {
        int fake, ttl, rep, range, resize;
        const char *split;
        int order;
    } want[24] = {
        {QF_GEN, 3, 1, 1, 0, "", 0},           {QF_GEN, 3, 2, 2, 0, "", 0},
        {QF_GEN, 3, 3, 3, 0, "", 0},           {QF_GEN, 3, 4, 4, 0, "", 0},
        {QF_GEN, 3, 6, 1, 0, "", 0},           {QF_GEN, 0, 1, 1, 0, "", 0},
        {QF_GEN, 0, 2, 1, 0, "", 0},           {QF_SNI, 3, 1, 1, 0, "", 0},
        {QF_SNI, 3, 2, 1, 0, "", 0},           {QF_SNI, 3, 4, 1, 0, "", 0},
        {QF_NONE, 0, 0, 0, 64, "", 0},         {QF_NONE, 0, 0, 0, 256, "", 0},
        {QF_NONE, 0, 0, 0, 0, "sni+1", 0},     {QF_NONE, 0, 0, 0, 0, "midsld", 0},
        {QF_NONE, 0, 0, 0, 0, "sni+1,endhost-1", 0},
        {QF_NONE, 0, 0, 0, 0, "", 1},          {QF_NONE, 0, 0, 0, 0, "", 2},
        {QF_NONE, 0, 0, 0, 0, "sni+1", 1},     {QF_NONE, 0, 0, 0, 0, "midsld", 2},
        {QF_GEN, 3, 2, 2, 0, "sni+1", 0},      {QF_GEN, 3, 2, 2, 256, "", 0},
        {QF_GEN, 3, 4, 4, 0, "midsld", 0},     {QF_SNI, 3, 2, 1, 0, "sni+1", 0},
        {QF_SNI, 3, 2, 1, 0, "", 1},
    };
    struct dsy_qprofile p;
    check("catalogue size", 24, DSY_QCAT_MAX);
    check("id 0 is not a row", -1, dsy_qgolden(0, &p));
    check("id 25 is not a row", -1, dsy_qgolden(25, &p));
    check("id -1 is not a row", -1, dsy_qgolden(-1, &p));
    int bad = 0, sni_ttl = 1;
    for (int i = 1; i <= 24; i++) {
        memset(&p, 0xee, sizeof p);
        if (dsy_qgolden(i, &p) != 0) { bad++; continue; }
        const struct row *w = &want[i - 1];
        if (p.id != i || (int)p.fake != w->fake || p.fake_ttl != w->ttl || p.repeats != w->rep ||
            p.out_range != w->range || p.resize != w->resize || strcmp(p.split, w->split) != 0 || p.order != w->order) {
            printf("     row %d differs\n", i);
            bad++;
        }
        if (p.fake == QF_SNI && p.fake_ttl != 3) sni_ttl = 0;
    }
    check("rows 1..24 match the table", 0, bad);
    dsy_qgolden(3, &p);
    check("row 3 is GEN", QF_GEN, p.fake);
    check("row 3 ttl 3", 3, p.fake_ttl);
    check("row 3 repeats 3", 3, p.repeats);
    check("row 3 out_range 3", 3, p.out_range);
    check("every SNI row has ttl 3", 1, sni_ttl);
}

static void none_sends_held_as_is(void) {
    uint8_t a[4096], b[4096];
    size_t ca[2] = {0, 300}, cb[2] = {300, ch_len};
    size_t na = make_dgram(a, ch, ca, 1, 1200, 0), nb = make_dgram(b, ch, cb, 1, 1250, 1);
    const uint8_t *held[2] = {a, b};
    size_t hn[2] = {na, nb};
    struct dsy_qplan *pl = malloc(sizeof *pl);
    check("none plans", 0, plan_row(0, held, hn, 2, 1500, pl));
    check("none nd 2", 2, pl->nd);
    check("none d0 length", (long)na, (long)pl->d[0].n);
    check_mem("none d0 bytes", a, pl->d[0].p, na);
    check("none d0 ttl", 64, pl->d[0].ttl);
    check("none d1 length", (long)nb, (long)pl->d[1].n);
    check_mem("none d1 bytes", b, pl->d[1].p, nb);
    check("none d1 ttl", 64, pl->d[1].ttl);
    uint8_t junk[300];
    memset(junk, 0x42, sizeof junk);
    const uint8_t *jh[1] = {junk};
    size_t jn[1] = {sizeof junk};
    check("none passes an unreadable datagram", 0, plan_row(0, jh, jn, 1, 1500, pl));
    check_mem("none unreadable bytes kept", junk, pl->d[0].p, sizeof junk);
    check("split refuses an unreadable datagram", -1, plan_row(13, jh, jn, 1, 1500, pl));
    free(pl);
}

static void gt2_sends_two_fakes_at_ttl3_then_real(void) {
    uint8_t a[4096];
    size_t ca[2] = {0, ch_len};
    size_t na = make_dgram(a, ch, ca, 1, 1200, 0);
    const uint8_t *held[1] = {a};
    size_t hn[1] = {na};
    struct dsy_qinit q;
    make_q(&q);
    struct dsy_qplan *pl = malloc(sizeof *pl);
    check("gt2 plans", 0, plan_row(2, held, hn, 1, 1500, pl));
    check("gt2 nd 3", 3, pl->nd);
    for (int k = 0; k < 2; k++) {
        struct dsy_qinit fq;
        uint8_t plain[2048];
        size_t pln;
        uint64_t pn;
        check("gt2 fake ttl 3", 3, pl->d[k].ttl);
        check("gt2 fake has the real length", (long)na, (long)pl->d[k].n);
        check("gt2 fake parses as an Initial", 0, dsyq_parse(pl->d[k].p, pl->d[k].n, &fq));
        check_mem("gt2 fake carries the real dcid", my_dcid, fq.dcid, sizeof my_dcid);
        check_mem("gt2 fake carries the real scid", my_scid, fq.scid, sizeof my_scid);
        check("gt2 fake does not open", -1, dsyq_open(&fq, pl->d[k].p, pl->d[k].n, plain, sizeof plain, &pln, &pn));
    }
    check("gt2 fakes differ", 1, memcmp(pl->d[0].p + 30, pl->d[1].p + 30, 64) != 0);
    check("gt2 real ttl", 64, pl->d[2].ttl);
    check("gt2 real length", (long)na, (long)pl->d[2].n);
    check_mem("gt2 real bytes", a, pl->d[2].p, na);
    check("row 6 plans", 0, plan_row(6, held, hn, 1, 1500, pl));
    check("row 6 nd 2", 2, pl->nd);
    check("row 6 fake at the socket ttl", 64, pl->d[0].ttl);
    free(pl);
}

static void sni_fake_opens_to_decoy_name(void) {
    uint8_t a[4096];
    size_t ca[2] = {0, ch_len};
    size_t na = make_dgram(a, ch, ca, 1, 1200, 7);
    const uint8_t *held[1] = {a};
    size_t hn[1] = {na};
    struct dsy_qinit q;
    make_q(&q);
    struct dsy_qplan *pl = malloc(sizeof *pl);
    struct opened *o = malloc(sizeof *o);
    check("sni plans", 0, plan_row(8, held, hn, 1, 1500, pl));
    check("sni nd 2", 2, pl->nd);
    check("sni fake ttl 3", 3, pl->d[0].ttl);
    check("sni fake is padded to the real length", (long)na, (long)pl->d[0].n);
    open_frames(NULL, pl->d[0].p, pl->d[0].n, o);
    check("sni fake opens", 1, o->ok);
    check("sni fake has the real pn", 7, (long)o->pn);
    size_t want_len = ch_len - strlen(host) + 14;
    size_t ftotal = 0;
    for (int k = 0; k < o->nf; k++) ftotal += o->len[k];
    check("sni fake carries exactly the decoy", (long)want_len, (long)ftotal);
    check("sni fake hello length", (long)want_len, (long)(4 + ((size_t)o->stream[1] << 16 | (size_t)o->stream[2] << 8 | o->stream[3])));
    struct dsy_hello h;
    check("sni fake hello parses", 1, dsy_hello_parse_hs(o->stream, want_len, &h));
    check("sni fake host length", 14, (long)(h.host_end - h.host));
    check_mem("sni fake host is the decoy", "www.google.com", o->stream + h.host, 14);
    check_mem("sni fake keeps the tail of the hello", ch + 56 + strlen(host), o->stream + 56 + 14, ch_len - 56 - strlen(host));
    check_mem("sni real bytes", a, pl->d[1].p, na);
    check("sni real ttl", 64, pl->d[1].ttl);
    check("sni fake extension length", 5 + 14, (long)((size_t)o->stream[h.sniext - 2] << 8 | o->stream[h.sniext - 1]));
    check("sni fake name list length", 3 + 14, (long)((size_t)o->stream[h.sniext] << 8 | o->stream[h.sniext + 1]));
    check("row 9 sends two fakes", 3, (plan_row(9, held, hn, 1, 1500, pl), pl->nd));
    free(o);
    free(pl);
}

static void split_sni_plus_one_cuts_crypto_at_host_plus_one(void) {
    uint8_t a[4096];
    size_t ca[2] = {0, ch_len};
    size_t na = make_dgram(a, ch, ca, 1, 1200, 3);
    const uint8_t *held[1] = {a};
    size_t hn[1] = {na};
    struct dsy_qinit q;
    make_q(&q);
    struct dsy_qplan *pl = malloc(sizeof *pl);
    struct opened *o = malloc(sizeof *o);
    check("split plans", 0, plan_row(13, held, hn, 1, 1500, pl));
    check("split nd 1", 1, pl->nd);
    check("split ttl", 64, pl->d[0].ttl);
    check("split keeps the original length", 1200, (long)pl->d[0].n);
    open_frames(&q, pl->d[0].p, pl->d[0].n, o);
    check("split opens", 1, o->ok);
    check("split keeps the pn", 3, (long)o->pn);
    check("split two frames", 2, o->nf);
    check("split first offset 0", 0, (long)o->off[0]);
    check("split first ends at host+1", 57, (long)(o->off[0] + o->len[0]));
    check("split second starts at host+1", 57, (long)o->off[1]);
    check("split second ends at the hello end", (long)ch_len, (long)(o->off[1] + o->len[1]));
    check_mem("split reassembles the hello", ch, o->stream, ch_len);
    check("row 15 plans", 0, plan_row(15, held, hn, 1, 1500, pl));
    open_frames(&q, pl->d[0].p, pl->d[0].n, o);
    check("row 15 three frames", 3, o->nf);
    check("row 15 second starts at host+1", 57, (long)o->off[1]);
    check("row 15 third starts at endhost-1", (long)(56 + strlen(host) - 1), (long)o->off[2]);
    check_mem("row 15 reassembles the hello", ch, o->stream, ch_len);
    free(o);
    free(pl);
}

static void split_finds_host_in_second_datagram(void) {
    uint8_t a[4096], b[4096];
    size_t ca[2] = {100, 400}, cb[4] = {0, 100, 400, ch_len};
    size_t na = make_dgram(a, ch, ca, 1, 1200, 0), nb = make_dgram(b, ch, cb, 2, 1200, 1);
    const uint8_t *held[2] = {a, b};
    size_t hn[2] = {na, nb};
    struct dsy_qinit q;
    make_q(&q);
    struct dsy_qplan *pl = malloc(sizeof *pl);
    struct opened *o = malloc(sizeof *o);
    check("split2 plans", 0, plan_row(13, held, hn, 2, 1500, pl));
    check("split2 nd 2", 2, pl->nd);
    open_frames(&q, pl->d[0].p, pl->d[0].n, o);
    check("split2 first datagram one frame", 1, o->nf);
    check("split2 first datagram offset 100", 100, (long)o->off[0]);
    check("split2 first datagram keeps its range", 300, (long)o->len[0]);
    open_frames(&q, pl->d[1].p, pl->d[1].n, o);
    check("split2 second datagram pn", 1, (long)o->pn);
    check("split2 second datagram three frames", 3, o->nf);
    check("split2 cut at host+1", 57, (long)o->off[1]);
    check("split2 last frame offset 400", 400, (long)o->off[2]);
    check_mem("split2 head bytes", ch, o->stream, 100);
    free(o);
    free(pl);
}

static void reverse_order_sends_second_frame_first(void) {
    uint8_t a[4096];
    size_t ca[4] = {0, 100, 100, ch_len};
    size_t na = make_dgram(a, ch, ca, 2, 1200, 0);
    const uint8_t *held[1] = {a};
    size_t hn[1] = {na};
    struct dsy_qinit q;
    make_q(&q);
    struct dsy_qplan *pl = malloc(sizeof *pl);
    struct opened *o = malloc(sizeof *o);
    check("reverse plans", 0, plan_row(16, held, hn, 1, 1500, pl));
    open_frames(&q, pl->d[0].p, pl->d[0].n, o);
    check("reverse opens", 1, o->ok);
    check("reverse two frames", 2, o->nf);
    check("reverse first offset 100", 100, (long)o->off[0]);
    check("reverse second offset 0", 0, (long)o->off[1]);
    check_mem("reverse reassembles the hello", ch, o->stream, ch_len);
    check("row 18 plans", 0, plan_row(18, held, hn, 1, 1500, pl));
    open_frames(&q, pl->d[0].p, pl->d[0].n, o);
    check("row 18 three frames", 3, o->nf);
    check("row 18 offsets descend", 1, o->off[0] == 100 && o->off[1] == 57 && o->off[2] == 0);
    free(o);
    free(pl);
}

static void sni_last_moves_host_frame_to_the_end(void) {
    uint8_t a[4096];
    size_t ca[6] = {120, ch_len, 0, 40, 40, 120};
    size_t na = make_dgram(a, ch, ca, 3, 1200, 0);
    const uint8_t *held[1] = {a};
    size_t hn[1] = {na};
    struct dsy_qinit q;
    make_q(&q);
    struct dsy_qplan *pl = malloc(sizeof *pl);
    struct opened *o = malloc(sizeof *o);
    check("sni_last plans", 0, plan_row(17, held, hn, 1, 1500, pl));
    open_frames(&q, pl->d[0].p, pl->d[0].n, o);
    check("sni_last three frames", 3, o->nf);
    check("sni_last order 0,120,40", 1, o->off[0] == 0 && o->off[1] == 120 && o->off[2] == 40);
    check_mem("sni_last reassembles the hello", ch, o->stream, ch_len);
    free(o);
    free(pl);
}

static void resize_grows_by_n_and_stays_under_mtu(void) {
    uint8_t a[4096], b[4096], c[4096];
    size_t ca[2] = {0, ch_len};
    size_t na = make_dgram(a, ch, ca, 1, 1200, 0), nb = make_dgram(b, ch, ca, 1, 1250, 0),
           nc = make_dgram(c, ch, ca, 1, 1464, 0);
    struct dsy_qinit q;
    make_q(&q);
    struct dsy_qplan *pl = malloc(sizeof *pl);
    struct opened *o = malloc(sizeof *o);
    const uint8_t *ha[1] = {a}, *hb[1] = {b}, *hc[1] = {c};
    check("resize 1200 plans", 0, plan_row(12, ha, &na, 1, 1500, pl));
    check("resize 1200 -> 1456", 1456, (long)pl->d[0].n);
    open_frames(&q, pl->d[0].p, pl->d[0].n, o);
    check("resize opens", 1, o->ok);
    check_mem("resize keeps the hello", ch, o->stream, ch_len);
    check("resize 1250 at mtu 1492 plans", 0, plan_row(12, hb, &nb, 1, 1492, pl));
    check("resize 1250 -> 1464", 1464, (long)pl->d[0].n);
    check("resize 1464 at mtu 1492 plans", 0, plan_row(12, hc, &nc, 1, 1492, pl));
    check("resize 1464 stays", 1464, (long)pl->d[0].n);
    check_mem("resize 1464 bytes kept", c, pl->d[0].p, nc);
    check("row 11 plans", 0, plan_row(11, ha, &na, 1, 1500, pl));
    check("row 11 1200 -> 1264", 1264, (long)pl->d[0].n);
    free(o);
    free(pl);
}

static void gt4_on_four_held_fits_and_overflow_is_refused(void) {
    uint8_t *buf = malloc(4 * 4096);
    size_t ca[2] = {0, ch_len};
    size_t lens[4] = {1472, 1460, 1450, 1440}, hn[4];
    const uint8_t *held[4];
    for (int i = 0; i < 4; i++) {
        hn[i] = make_dgram(buf + i * 4096, ch, ca, 1, lens[i], (uint64_t)i);
        held[i] = buf + i * 4096;
    }
    struct dsy_qplan *pl = malloc(sizeof *pl);
    check("gt4 plans", 0, plan_row(4, held, hn, 4, 1500, pl));
    check("gt4 nd 20", 20, pl->nd);
    int fakes_ok = 1;
    for (int k = 0; k < 16; k++)
        if (pl->d[k].ttl != 3 || pl->d[k].n != lens[k / 4]) fakes_ok = 0;
    check("gt4 four fakes per datagram, in datagram order", 1, fakes_ok);
    int reals_ok = 1;
    for (int i = 0; i < 4; i++)
        if (pl->d[16 + i].ttl != 64 || pl->d[16 + i].n != hn[i] || memcmp(pl->d[16 + i].p, held[i], hn[i]) != 0) reals_ok = 0;
    check("gt4 reals follow as is", 1, reals_ok);
    for (int i = 0; i < 4; i++) hn[i] = make_dgram(buf + i * 4096, ch, ca, 1, 1700, (uint64_t)i);
    check("gt4 over the store is refused", -1, plan_row(4, held, hn, 4, 1800, pl));
    check("gt4 refused plan is empty", 0, pl->nd);
    free(pl);
    free(buf);
}

static void coalesced_tail_survives_rewrite(void) {
    uint8_t a[4096], tail[40];
    size_t ca[2] = {0, ch_len};
    size_t na = make_dgram(a, ch, ca, 1, 1200, 0);
    for (size_t i = 0; i < sizeof tail; i++) tail[i] = (uint8_t)(0xe0 + i);
    memcpy(a + na, tail, sizeof tail);
    size_t n = na + sizeof tail;
    const uint8_t *held[1] = {a};
    struct dsy_qinit q;
    make_q(&q);
    struct dsy_qplan *pl = malloc(sizeof *pl);
    struct opened *o = malloc(sizeof *o);
    check("tail plans", 0, plan_row(13, held, &n, 1, 1500, pl));
    check("tail keeps the datagram length", (long)n, (long)pl->d[0].n);
    check_mem("tail last 40 bytes unchanged", tail, pl->d[0].p + pl->d[0].n - 40, 40);
    open_frames(&q, pl->d[0].p, pl->d[0].n - 40, o);
    check("tail initial opens split", 2, o->nf);
    free(o);
    free(pl);
}

static size_t seal_plain(uint8_t *out, const uint8_t *plain, size_t pl, size_t pad_to, uint64_t pn) {
    struct dsy_qinit q;
    size_t n = 0;
    make_q(&q);
    if (dsyq_seal(&q, pn, plain, pl, pad_to, out, 4096, &n) != 0) return 0;
    return n;
}

static size_t crypto_into(uint8_t *plain, size_t off, const uint8_t *data, size_t len) {
    plain[0] = 0x06;
    put16(plain + 1, 0x4000 | off);
    put16(plain + 3, 0x4000 | len);
    memcpy(plain + 5, data, len);
    return 5 + len;
}

static void short_datagrams_are_padded_to_1200(void) {
    uint8_t a[4096];
    size_t ca[2] = {0, ch_len};
    size_t na = make_dgram(a, ch, ca, 1, 0, 0);
    const uint8_t *held[1] = {a};
    struct dsy_qplan *pl = malloc(sizeof *pl);
    check("short fixture under 1200", 1, na < 1200);
    check("short split plans", 0, plan_row(13, held, &na, 1, 1500, pl));
    check("short split padded to 1200", 1200, (long)pl->d[0].n);
    check("short sni plans", 0, plan_row(8, held, &na, 1, 1500, pl));
    check("short sni fake padded to 1200", 1200, (long)pl->d[0].n);
    free(pl);
}

static void over_cap_datagram_is_not_resized(void) {
    uint8_t a[4096];
    size_t ca[2] = {0, ch_len};
    size_t na = make_dgram(a, ch, ca, 1, 1472, 0);
    const uint8_t *held[1] = {a};
    struct dsy_qplan *pl = malloc(sizeof *pl);
    check("over cap plans", 0, plan_row(12, held, &na, 1, 1492, pl));
    check("over cap length kept", 1472, (long)pl->d[0].n);
    check_mem("over cap bytes kept", a, pl->d[0].p, na);
    free(pl);
}

static void rewrite_over_the_mtu_is_refused(void) {
    static uint8_t big[4096];
    size_t bl = build_ch(big, 1416);
    uint8_t a[4096];
    size_t ca[2] = {0, bl};
    size_t na = make_dgram(a, big, ca, 1, 0, 0);
    const uint8_t *held[1] = {a};
    struct dsy_qplan *pl = malloc(sizeof *pl);
    check("unpadded fixture fills the cap", 1464, (long)na);
    check("split that outgrows the mtu is refused", -1, plan_row(13, held, &na, 1, 1492, pl));
    check("same split fits a wider mtu", 0, plan_row(13, held, &na, 1, 1500, pl));
    free(pl);
}

static void ping_survives_rewrite(void) {
    uint8_t plain[4096], a[4096];
    size_t pl = 0;
    plain[pl++] = 0x01;
    pl += crypto_into(plain + pl, 0, ch, ch_len);
    size_t na = seal_plain(a, plain, pl, 1200, 0);
    const uint8_t *held[1] = {a};
    struct dsy_qplan *p = malloc(sizeof *p);
    struct dsy_qinit q, dq;
    uint8_t out[4096];
    size_t ol = 0;
    uint64_t pn;
    make_q(&q);
    check("ping plans", 0, plan_row(13, held, &na, 1, 1500, p));
    check("ping parses", 0, dsyq_parse(p->d[0].p, p->d[0].n, &dq));
    check("ping opens", 0, dsyq_open(&dq, p->d[0].p, p->d[0].n, out, sizeof out, &ol, &pn));
    check("ping frame first", 0x01, out[0]);
    check("crypto follows the ping", 0x06, out[1]);
    free(p);
}

static void range_one_fakes_only_the_first_datagram(void) {
    uint8_t a[4096], b[4096];
    size_t ca[2] = {0, 300}, cb[2] = {300, ch_len};
    size_t na = make_dgram(a, ch, ca, 1, 1200, 0), nb = make_dgram(b, ch, cb, 1, 1300, 1);
    const uint8_t *held[2] = {a, b};
    size_t hn[2] = {na, nb};
    struct dsy_qplan *pl = malloc(sizeof *pl);
    check("row 5 plans", 0, plan_row(5, held, hn, 2, 1500, pl));
    check("row 5 nd 8", 8, pl->nd);
    int ok = 1;
    for (int k = 0; k < 6; k++)
        if (pl->d[k].n != na || pl->d[k].ttl != 3) ok = 0;
    check("row 5 six fakes of datagram 1", 1, ok);
    free(pl);
}

static size_t dgram_with_scid(uint8_t *out, const uint8_t *scid, uint8_t scid_len) {
    struct dsy_qinit q;
    uint8_t plain[4096];
    size_t n = 0;
    dsyq_client_keys(&q, DSYQ_V1, my_dcid, sizeof my_dcid, scid, scid_len);
    dsyq_seal(&q, 0, plain, crypto_into(plain, 0, ch, ch_len), 1200, out, 4096, &n);
    return n;
}

static void a_reply_to_the_sni_fake_is_not_for_the_client(void) {
    static const uint8_t zero[8] = {0};
    uint8_t a[4096];
    const uint8_t *held[1] = {a};
    struct dsy_qplan *pl = malloc(sizeof *pl);
    for (int k = 0; k < 2; k++) {
        uint8_t len = k ? 0 : sizeof my_scid;
        size_t na = dgram_with_scid(a, my_scid, len);
        struct dsy_qinit real, f[2];
        check("client initial parses", 0, dsyq_parse(a, na, &real));
        check("row 9 plans", 0, plan_row(9, held, &na, 1, 1500, pl));
        for (int i = 0; i < 2; i++) check("fake parses", 0, dsyq_parse(pl->d[i].p, pl->d[i].n, &f[i]));
        check("fake has a destination id of the same length", real.dcid_len, f[0].dcid_len);
        check("fake destination id is its own", 1, memcmp(f[0].dcid, real.dcid, real.dcid_len) != 0);
        check("fake source id length", k ? 8 : 5, f[0].scid_len);
        check("fake source id is its own", 1, memcmp(f[0].scid, my_scid, 5) != 0 && memcmp(f[0].scid, zero, 5) != 0);
        check("repeats share the ids", 1, !memcmp(f[0].dcid, f[1].dcid, f[0].dcid_len) && !memcmp(f[0].scid, f[1].scid, f[0].scid_len));
        check("row 9 plans again", 0, plan_row(9, held, &na, 1, 1500, pl));
        check("fake of the next play parses", 0, dsyq_parse(pl->d[0].p, pl->d[0].n, &f[1]));
        check("the next play has other ids", 1, memcmp(f[0].dcid, f[1].dcid, f[0].dcid_len) != 0);
        uint8_t r[64] = {0xc0, 0, 0, 0, 1};
        r[5] = f[0].scid_len;
        memcpy(r + 6, f[0].scid, f[0].scid_len);
        check("reply to the fake is not for the client", 0, dsyq_is_for(&real, r, sizeof r));
        r[5] = real.scid_len;
        memcpy(r + 6, real.scid, real.scid_len);
        check("reply to the client is", 1, dsyq_is_for(&real, r, sizeof r));
        check("a reply cut in its id is not", real.scid_len == 0, dsyq_is_for(&real, r, 6 + real.scid_len - (real.scid_len > 0)));
        check("a long header with the client's id is heard only when there is an id", !k, dsyq_heard(&real, r, sizeof r));
        r[0] = 0x40;
        check("a short header is not heard", 0, dsyq_heard(&real, r, sizeof r));
        check("an empty datagram is not", 0, dsyq_is_for(&real, r, 0));
    }
    free(pl);
}

static void sni_fake_carries_a_longer_decoy_whole(void) {
    static uint8_t sch[4096];
    const char *keep = host;
    host = "vk.com";
    size_t sl = build_ch(sch, 600);
    host = keep;
    uint8_t a[4096];
    size_t ca[2] = {0, sl};
    size_t na = make_dgram(a, sch, ca, 1, 1200, 2);
    const uint8_t *held[1] = {a};
    struct dsy_qinit q;
    make_q(&q);
    struct dsy_qplan *pl = malloc(sizeof *pl);
    struct opened *o = malloc(sizeof *o);
    check("short host plans", 0, plan_row(8, held, &na, 1, 1500, pl));
    open_frames(NULL, pl->d[0].p, pl->d[0].n, o);
    check("short host fake opens", 1, o->ok);
    size_t want = sl - 6 + 14, total = 0;
    for (int k = 0; k < o->nf; k++) total += o->len[k];
    check("short host fake carries the whole decoy", (long)want, (long)total);
    check_mem("short host fake ends with the hello tail", sch + 56 + 6, o->stream + 56 + 14, sl - 56 - 6);
    free(o);
    free(pl);
}

static void sni_fake_follows_the_host_datagram(void) {
    uint8_t a[4096], b[4096];
    size_t ca[2] = {100, 400}, cb[4] = {0, 100, 400, ch_len};
    size_t na = make_dgram(a, ch, ca, 1, 1200, 0), nb = make_dgram(b, ch, cb, 2, 1250, 1);
    const uint8_t *held[2] = {a, b};
    size_t hn[2] = {na, nb};
    struct dsy_qinit q;
    make_q(&q);
    struct dsy_qplan *pl = malloc(sizeof *pl);
    struct opened *o = malloc(sizeof *o);
    check("host datagram plans", 0, plan_row(8, held, hn, 2, 1500, pl));
    check("host datagram nd 3", 3, pl->nd);
    open_frames(NULL, pl->d[0].p, pl->d[0].n, o);
    check("host datagram fake opens", 1, o->ok);
    check("host datagram fake has pn 1", 1, (long)o->pn);
    check("host datagram fake length", 1250, (long)pl->d[0].n);
    check_mem("host datagram fake has the decoy", "www.google.com", o->stream + 56, 14);
    free(o);
    free(pl);
}

static void sni_last_moves_the_frame_that_starts_at_host(void) {
    uint8_t a[4096];
    size_t ca[6] = {0, 56, 56, 200, 200, ch_len};
    size_t na = make_dgram(a, ch, ca, 3, 1200, 0);
    const uint8_t *held[1] = {a};
    struct dsy_qinit q;
    make_q(&q);
    struct dsy_qplan *pl = malloc(sizeof *pl);
    struct opened *o = malloc(sizeof *o);
    check("host start plans", 0, plan_row(17, held, &na, 1, 1500, pl));
    open_frames(&q, pl->d[0].p, pl->d[0].n, o);
    check("host start order 0,200,56", 1, o->nf == 3 && o->off[0] == 0 && o->off[1] == 200 && o->off[2] == 56);
    free(o);
    free(pl);
}

static void sni_fake_stays_inside_a_host_datagram_without_the_end(void) {
    uint8_t a[4096], b[4096];
    size_t ca[2] = {0, 300}, cb[2] = {300, ch_len};
    size_t na = make_dgram(a, ch, ca, 1, 1200, 0), nb = make_dgram(b, ch, cb, 1, 1200, 1);
    const uint8_t *held[2] = {a, b};
    size_t hn[2] = {na, nb};
    struct dsy_qinit q;
    make_q(&q);
    struct dsy_qplan *pl = malloc(sizeof *pl);
    struct opened *o = malloc(sizeof *o);
    check("head host plans", 0, plan_row(8, held, hn, 2, 1500, pl));
    open_frames(NULL, pl->d[0].p, pl->d[0].n, o);
    size_t total = 0, far = 0;
    for (int k = 0; k < o->nf; k++) {
        total += o->len[k];
        if (o->off[k] + o->len[k] > far) far = o->off[k] + o->len[k];
    }
    check("head host fake has pn 0", 0, (long)o->pn);
    check("head host fake carries only its own range", 300, (long)total);
    check("head host fake ends at 300", 300, (long)far);
    free(o);
    free(pl);
}

static void sni_fake_may_outgrow_its_datagram_within_the_mtu(void) {
    static uint8_t sch[4096];
    const char *keep = host;
    host = "vk.com";
    size_t sl = build_ch(sch, 1252);
    host = keep;
    uint8_t a[4096];
    size_t ca[2] = {0, sl};
    size_t na = make_dgram(a, sch, ca, 1, 0, 0);
    const uint8_t *held[1] = {a};
    struct dsy_qplan *pl = malloc(sizeof *pl);
    check("unpadded short host datagram", 1300, (long)na);
    check("longer fake plans", 0, plan_row(8, held, &na, 1, 1500, pl));
    check("fake grows by the decoy and its extra frame", 1311, (long)pl->d[0].n);
    free(pl);
}

static void rewrite_keeps_a_1200_datagram_under_a_small_mtu(void) {
    uint8_t a[4096];
    size_t ca[2] = {0, ch_len};
    size_t na = make_dgram(a, ch, ca, 1, 1200, 0);
    const uint8_t *held[1] = {a};
    struct dsy_qplan *pl = malloc(sizeof *pl);
    check("small mtu split plans", 0, plan_row(13, held, &na, 1, 1200, pl));
    check("small mtu split stays 1200", 1200, (long)pl->d[0].n);
    free(pl);
}

static void plan_keeps_the_token(void) {
    struct dsy_qinit q, r;
    uint8_t tok[24], plain[4096], a[4096];
    for (size_t i = 0; i < sizeof tok; i++) tok[i] = (uint8_t)(0x70 + i);
    make_q(&q);
    q.token = tok;
    q.token_len = sizeof tok;
    size_t pl = crypto_into(plain, 0, ch, ch_len), na = 0;
    check("token datagram seals", 0, dsyq_seal(&q, 4, plain, pl, 1200, a, sizeof a, &na));
    const uint8_t *held[1] = {a};
    struct dsy_qplan *p = malloc(sizeof *p);
    check("token split plans", 0, plan_row(13, held, &na, 1, 1500, p));
    check("rewrite parses", 0, dsyq_parse(p->d[0].p, p->d[0].n, &r));
    check("rewrite keeps the token length", (long)sizeof tok, (long)r.token_len);
    check_mem("rewrite keeps the token", tok, r.token, sizeof tok);
    check("sni plans with a token", 0, plan_row(8, held, &na, 1, 1500, p));
    check("sni fake parses", 0, dsyq_parse(p->d[0].p, p->d[0].n, &r));
    check_mem("sni fake keeps the token", tok, r.token, sizeof tok);
    free(p);
}

static void hostile_crypto_is_refused(void) {
    uint8_t plain[4096], a[4096], data[64];
    struct dsy_qplan *pl = malloc(sizeof *pl);
    const uint8_t *held[1] = {a};
    size_t n, len;
    memset(data, 0x41, sizeof data);
    len = crypto_into(plain, 0, ch, ch_len);
    n = seal_plain(a, plain, len, 1200, 0);
    check("reverse plans the plain hello", 0, plan_row(16, held, &n, 1, 1500, pl));
    len = crypto_into(plain, 0, ch, ch_len);
    len += crypto_into(plain + len, 4090, data, 10);
    n = seal_plain(a, plain, len, 1200, 0);
    check("offset 4090 + 10 refused", -1, plan_row(16, held, &n, 1, 1500, pl));
    len = crypto_into(plain, 0, ch, ch_len);
    len += crypto_into(plain + len, 5000, data, 10);
    n = seal_plain(a, plain, len, 1200, 0);
    check("offset 5000 refused", -1, plan_row(16, held, &n, 1, 1500, pl));
    len = 0;
    plain[len++] = 0x02;
    plain[len++] = 0;
    plain[len++] = 0;
    plain[len++] = 0x7f;
    plain[len++] = 0;
    n = seal_plain(a, plain, len, 1200, 0);
    check("ack with a huge range count refused", -1, plan_row(13, held, &n, 1, 1500, pl));
    len = 0;
    for (int k = 0; k < 41; k++) len += crypto_into(plain + len, (size_t)k, ch + k, 1);
    n = seal_plain(a, plain, len, 1200, 0);
    check("41 crypto frames refused", -1, plan_row(13, held, &n, 1, 1500, pl));
    plain[0] = 0x1c;
    n = seal_plain(a, plain, 1, 1200, 0);
    check("unknown frame type refused", -1, plan_row(13, held, &n, 1, 1500, pl));
    free(pl);
}

int main(void) {
    ch_len = build_ch(ch, 600);
    catalogue_has_24_rows_and_gt_rows();
    none_sends_held_as_is();
    gt2_sends_two_fakes_at_ttl3_then_real();
    sni_fake_opens_to_decoy_name();
    split_sni_plus_one_cuts_crypto_at_host_plus_one();
    split_finds_host_in_second_datagram();
    reverse_order_sends_second_frame_first();
    sni_last_moves_host_frame_to_the_end();
    resize_grows_by_n_and_stays_under_mtu();
    gt4_on_four_held_fits_and_overflow_is_refused();
    coalesced_tail_survives_rewrite();
    short_datagrams_are_padded_to_1200();
    over_cap_datagram_is_not_resized();
    rewrite_over_the_mtu_is_refused();
    ping_survives_rewrite();
    range_one_fakes_only_the_first_datagram();
    a_reply_to_the_sni_fake_is_not_for_the_client();
    sni_fake_carries_a_longer_decoy_whole();
    sni_fake_follows_the_host_datagram();
    sni_last_moves_the_frame_that_starts_at_host();
    sni_fake_stays_inside_a_host_datagram_without_the_end();
    sni_fake_may_outgrow_its_datagram_within_the_mtu();
    rewrite_keeps_a_1200_datagram_under_a_small_mtu();
    plan_keeps_the_token();
    hostile_crypto_is_refused();
    return unit_done("dsyqplaymatch");
}
