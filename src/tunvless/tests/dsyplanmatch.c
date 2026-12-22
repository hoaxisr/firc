#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sched.h>
#include <stdint.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "unit.h"
#include "dsy-hello.h"
#include "../src/desync/dsyhello.h"
#include "../src/desync/dsyblob.h"
#include "../src/desync/dsygolden.h"
#include "../src/desync/dsyplan.h"
#include "../src/desync/dsyflow.h"

#define F ((long)dsy_fake_default_tls_len)

static struct dsy_hello fixture(void) {
    struct dsy_hello h;
    dsy_hello_parse(dsy_hello_rutracker, 255, &h);
    return h;
}

static struct dsy_profile golden(int n) {
    struct dsy_profile p;
    memset(&p, 0, sizeof p);
    dsy_golden(n, &p);
    return p;
}

static void pkt_is(const char *tag, int i, const struct dsy_plan *pl, long off, long len, long fake, long seq, long ts, long md5) {
    char w[96];
    const struct dsy_pkt *k = &pl->pkt[i];
    snprintf(w, sizeof w, "%s pkt%d off", tag, i);
    check(w, off, (long)k->off);
    snprintf(w, sizeof w, "%s pkt%d len", tag, i);
    check(w, len, (long)k->len);
    snprintf(w, sizeof w, "%s pkt%d fake", tag, i);
    check(w, fake, (long)k->fake);
    snprintf(w, sizeof w, "%s pkt%d seq_delta", tag, i);
    check(w, seq, (long)k->seq_delta);
    snprintf(w, sizeof w, "%s pkt%d ts_delta", tag, i);
    check(w, ts, (long)k->ts_delta);
    snprintf(w, sizeof w, "%s pkt%d md5", tag, i);
    check(w, md5, (long)k->md5);
}

static void real_bytes(const char *tag, int i, const struct dsy_plan *pl, const uint8_t *src) {
    char w[96];
    const struct dsy_pkt *k = &pl->pkt[i];
    snprintf(w, sizeof w, "%s pkt%d data inside buf", tag, i);
    check(w, 1, (long)k->data + k->len <= (long)pl->used && pl->used <= sizeof pl->buf);
    snprintf(w, sizeof w, "%s pkt%d real bytes", tag, i);
    check_mem(w, src + k->off, pl->buf + k->data, k->len);
}

static const uint8_t *payload(const struct dsy_plan *pl, int i) { return pl->buf + pl->pkt[i].data; }

static void three_real_cuts(const char *tag, const struct dsy_plan *pl, int at) {
    pkt_is(tag, at, pl, 0, 1, 0, 0, 0, 0);
    pkt_is(tag, at + 1, pl, 1, 112, 0, 0, 0, 0);
    pkt_is(tag, at + 2, pl, 113, 142, 0, 0, 0, 0);
    for (int i = at; i < at + 3; i++) real_bytes(tag, i, pl, dsy_hello_rutracker);
}

static void profile_1_plan(void) {
    struct dsy_hello h = fixture();
    struct dsy_profile p = golden(1);
    static struct dsy_plan pl;
    check("p1 builds", 0, dsy_plan_build(&h, &p, &pl));
    check("p1 packets", 4, pl.n);
    pkt_is("p1", 0, &pl, 0, F, 1, 0, -1000, 0);
    check_mem("p1 fake is the template", dsy_fake_default_tls, payload(&pl, 0), dsy_fake_default_tls_len);
    three_real_cuts("p1", &pl, 1);
}

static void profile_6_plan(void) {
    struct dsy_hello h = fixture(), fh;
    struct dsy_profile p = golden(6);
    static struct dsy_plan pl;
    char host[64] = "";
    check("p6 builds", 0, dsy_plan_build(&h, &p, &pl));
    check("p6 packets", 4, pl.n);
    check("p6 pkt0 fake", 1, pl.pkt[0].fake);
    check("p6 pkt0 off", 0, (long)pl.pkt[0].off);
    check("p6 pkt0 seq_delta", 1000000, pl.pkt[0].seq_delta);
    check("p6 pkt0 ts_delta", 0, pl.pkt[0].ts_delta);
    check("p6 pkt0 md5", 0, pl.pkt[0].md5);
    check("p6 fake parses", 1, dsy_hello_parse(payload(&pl, 0), pl.pkt[0].len, &fh));
    check("p6 fake length is whole", (long)fh.end, (long)pl.pkt[0].len);
    if (fh.has_host && fh.host_end - fh.host < sizeof host) memcpy(host, fh.b + fh.host, fh.host_end - fh.host);
    check_str("p6 fake host", "dl.google.com", host);
    three_real_cuts("p6", &pl, 1);
}

static void profile_14_plan(void) {
    struct dsy_hello h = fixture();
    struct dsy_profile p = golden(14);
    static struct dsy_plan pl;
    check("p14 builds", 0, dsy_plan_build(&h, &p, &pl));
    check("p14 packets", 5, pl.n);
    pkt_is("p14", 0, &pl, 0, 2, 1, 0, -1000, 0);
    pkt_is("p14", 1, &pl, 2, F - 2, 1, 0, -1000, 0);
    check_mem("p14 fake head", dsy_fake_default_tls, payload(&pl, 0), 2);
    check_mem("p14 fake tail", dsy_fake_default_tls + 2, payload(&pl, 1), dsy_fake_default_tls_len - 2);
    three_real_cuts("p14", &pl, 2);
}

static void profile_21_plan(void) {
    struct dsy_hello h = fixture();
    struct dsy_profile p = golden(21);
    static struct dsy_plan pl;
    check("p21 builds", 0, dsy_plan_build(&h, &p, &pl));
    check("p21 packets", 4, pl.n);
    pkt_is("p21", 0, &pl, 0, F, 1, 0, -1000, 0);
    check_mem("p21 fake is the template", dsy_fake_default_tls, payload(&pl, 0), dsy_fake_default_tls_len);
    pkt_is("p21", 1, &pl, 113, 142, 0, 0, 0, 0);
    real_bytes("p21", 1, &pl, dsy_hello_rutracker);
    pkt_is("p21", 2, &pl, 1, 112, 0, 0, 0, 0);
    check("p21 overlap byte is zero", 0, payload(&pl, 2)[0]);
    check_mem("p21 overlap then fixture 2..113", dsy_hello_rutracker + 2, payload(&pl, 2) + 1, 111);
    pkt_is("p21", 3, &pl, 0, 2, 0, 0, 0, 0);
    real_bytes("p21", 3, &pl, dsy_hello_rutracker);
}

static void decoy_is(const char *tag, const uint8_t *d, size_t n) {
    char w[96];
    int prefix = d[0] >= 'a' && d[0] <= 'z' && ((d[1] >= 'a' && d[1] <= 'z') || (d[1] >= '0' && d[1] <= '9'));
    snprintf(w, sizeof w, "%s decoy ends with google.com", tag);
    check(w, 1, n == 13 && memcmp(d + 3, "google.com", 10) == 0);
    snprintf(w, sizeof w, "%s decoy dot at 2", tag);
    check(w, '.', d[2]);
    snprintf(w, sizeof w, "%s decoy prefix letter then alnum", tag);
    check(w, 1, prefix);
}

static void hostfakesplit_shape(const char *tag, const struct dsy_plan *pl, long ts, long md5) {
    pkt_is(tag, 0, pl, 0, 109, 0, 0, 0, 0);
    pkt_is(tag, 1, pl, 109, 13, 1, 0, ts, md5);
    pkt_is(tag, 2, pl, 109, 13, 0, 0, 0, 0);
    pkt_is(tag, 3, pl, 109, 13, 1, 0, ts, md5);
    pkt_is(tag, 4, pl, 122, 133, 0, 0, 0, 0);
    real_bytes(tag, 0, pl, dsy_hello_rutracker);
    real_bytes(tag, 2, pl, dsy_hello_rutracker);
    real_bytes(tag, 4, pl, dsy_hello_rutracker);
    decoy_is(tag, payload(pl, 1), pl->pkt[1].len);
    check_mem(tag, payload(pl, 1), payload(pl, 3), 13);
}

static void profile_23_plan(void) {
    struct dsy_hello h = fixture();
    struct dsy_profile p = golden(23);
    static struct dsy_plan pl;
    check("p23 builds", 0, dsy_plan_build(&h, &p, &pl));
    check("p23 packets", 5, pl.n);
    hostfakesplit_shape("p23", &pl, 0, 1);
}

static void profile_22_plan_ts(void) {
    struct dsy_hello h = fixture();
    struct dsy_profile p = golden(22);
    static struct dsy_plan pl;
    check("p22 builds", 0, dsy_plan_build(&h, &p, &pl));
    check("p22 packets", 5, pl.n);
    hostfakesplit_shape("p22", &pl, -1000, 0);
}

static uint8_t hostless[233];

static void build_hostless(void) {
    memcpy(hostless, dsy_hello_rutracker, 100);
    memcpy(hostless + 100, dsy_hello_rutracker + 122, 133);
    hostless[3] = 0x00;
    hostless[4] = 0xe4;
    hostless[6] = 0x00;
    hostless[7] = 0x00;
    hostless[8] = 0xe0;
    hostless[98] = 0x00;
    hostless[99] = 0x85;
}

static void hostless_hello_hostfakesplit_refused(void) {
    struct dsy_hello h;
    struct dsy_profile p = golden(23);
    static struct dsy_plan pl;
    build_hostless();
    check("hostless parses", 1, dsy_hello_parse(hostless, sizeof hostless, &h));
    check("hostless has no host", 0, h.has_host);
    check("hostless end", 233, (long)h.end);
    check("hostless hostfakesplit refused", DSY_ENOHOST, dsy_plan_build(&h, &p, &pl));
    p = golden(1);
    check("hostless p1 builds", 0, dsy_plan_build(&h, &p, &pl));
    check("hostless p1 packets", 3, pl.n);
    pkt_is("hostless p1", 0, &pl, 0, F, 1, 0, -1000, 0);
    pkt_is("hostless p1", 1, &pl, 0, 1, 0, 0, 0, 0);
    pkt_is("hostless p1", 2, &pl, 1, 232, 0, 0, 0, 0);
    real_bytes("hostless p1", 1, &pl, hostless);
    real_bytes("hostless p1", 2, &pl, hostless);
}

static struct dsy_stage stage(enum dsy_kind kind, const char *blob, const char *pos) {
    struct dsy_stage s;
    memset(&s, 0, sizeof s);
    s.kind = kind;
    snprintf(s.blob, sizeof s.blob, "%s", blob);
    snprintf(s.pos, sizeof s.pos, "%s", pos);
    s.repeats = 1;
    return s;
}

static struct dsy_profile two(struct dsy_stage a, struct dsy_stage b, int n) {
    struct dsy_profile p;
    memset(&p, 0, sizeof p);
    p.nstages = (uint8_t)n;
    p.stage[0] = a;
    p.stage[1] = b;
    return p;
}

static void repeats_in_place(void) {
    struct dsy_hello h = fixture();
    struct dsy_stage f = stage(DSY_FAKE, "fake_default_tls", ""), m = stage(DSY_MULTISPLIT, "", "midsld");
    struct dsy_profile p;
    static struct dsy_plan pl;
    f.repeats = 3;
    m.repeats = 2;
    p = two(f, m, 2);
    check("repeats builds", 0, dsy_plan_build(&h, &p, &pl));
    check("repeats packets", 3, pl.n);
    pkt_is("repeats", 0, &pl, 0, F, 1, 0, 0, 0);
    pkt_is("repeats", 1, &pl, 0, 113, 0, 0, 0, 0);
    pkt_is("repeats", 2, &pl, 113, 142, 0, 0, 0, 0);
    check("the fake goes three times", 3, pl.pkt[0].rep);
    check("the first part goes twice", 2, pl.pkt[1].rep);
    check("the second part goes twice", 2, pl.pkt[2].rep);
    for (int i = 1; i < 3; i++) real_bytes("repeats", i, &pl, dsy_hello_rutracker);
    f.repeats = 0;
    p = two(f, m, 1);
    check("repeats 0 builds", 0, dsy_plan_build(&h, &p, &pl));
    check("repeats 0 packets", 1, pl.n);
    check("repeats 0 sends once", 1, pl.pkt[0].rep);
}

static void hostfakesplit_repeats_fakes_only(void) {
    struct dsy_hello h = fixture();
    struct dsy_stage s = stage(DSY_HOSTFAKESPLIT, "", "");
    struct dsy_profile p;
    static struct dsy_plan pl;
    snprintf(s.host, sizeof s.host, "google.com");
    s.repeats = 2;
    s.tcp_md5 = 1;
    s.tcp_seq = 7;
    p = two(s, s, 1);
    check("hfs repeats builds", 0, dsy_plan_build(&h, &p, &pl));
    check("hfs repeats packets", 5, pl.n);
    pkt_is("hfs repeats", 0, &pl, 0, 109, 0, 0, 0, 0);
    pkt_is("hfs repeats", 1, &pl, 109, 13, 1, 7, 0, 1);
    pkt_is("hfs repeats", 2, &pl, 109, 13, 0, 0, 0, 0);
    pkt_is("hfs repeats", 3, &pl, 109, 13, 1, 7, 0, 1);
    pkt_is("hfs repeats", 4, &pl, 122, 133, 0, 0, 0, 0);
    for (int i = 0; i < 5; i++) check("hfs repeats its fakes only", i == 1 || i == 3 ? 2 : 1, pl.pkt[i].rep);
}

static void multisplit_real_carries_stage_fooling(void) {
    struct dsy_hello h = fixture();
    struct dsy_stage m = stage(DSY_MULTIDISORDER, "", "midsld");
    struct dsy_profile p;
    static struct dsy_plan pl;
    m.tcp_md5 = 1;
    m.tcp_ts = -5;
    m.tcp_seq = 9;
    p = two(m, m, 1);
    check("fooled disorder builds", 0, dsy_plan_build(&h, &p, &pl));
    check("fooled disorder packets", 2, pl.n);
    pkt_is("fooled disorder", 0, &pl, 113, 142, 0, 9, -5, 1);
    pkt_is("fooled disorder", 1, &pl, 0, 113, 0, 9, -5, 1);
}

static void disorder_overlap_only_below_first_cut(void) {
    struct dsy_hello h = fixture();
    struct dsy_stage m = stage(DSY_MULTIDISORDER, "", "2,midsld");
    struct dsy_profile p;
    static struct dsy_plan pl;
    m.seqovl = 2;
    p = two(m, m, 1);
    check("seqovl 2 builds", 0, dsy_plan_build(&h, &p, &pl));
    check("seqovl 2 packets", 3, pl.n);
    pkt_is("seqovl 2", 0, &pl, 113, 142, 0, 0, 0, 0);
    pkt_is("seqovl 2", 1, &pl, 2, 111, 0, 0, 0, 0);
    pkt_is("seqovl 2", 2, &pl, 0, 2, 0, 0, 0, 0);
    for (int i = 0; i < 3; i++) real_bytes("seqovl 2", i, &pl, dsy_hello_rutracker);
}

static void multisplit_overlap_on_first_part(void) {
    struct dsy_hello h = fixture();
    struct dsy_stage m = stage(DSY_MULTISPLIT, "", "midsld");
    struct dsy_profile p;
    static struct dsy_plan pl;
    const uint8_t zero[3] = {0, 0, 0};
    m.seqovl = 3;
    p = two(m, m, 1);
    check("split seqovl builds", 0, dsy_plan_build(&h, &p, &pl));
    check("split seqovl packets", 2, pl.n);
    pkt_is("split seqovl", 0, &pl, (long)(uint32_t)-3, 116, 0, 0, 0, 0);
    check_mem("split seqovl zeros", zero, payload(&pl, 0), 3);
    check_mem("split seqovl then fixture", dsy_hello_rutracker, payload(&pl, 0) + 3, 113);
    pkt_is("split seqovl", 1, &pl, 113, 142, 0, 0, 0, 0);
    real_bytes("split seqovl", 1, &pl, dsy_hello_rutracker);
}

static void cutting_stage_drops_the_rest(void) {
    struct dsy_hello h = fixture();
    struct dsy_stage m = stage(DSY_MULTISPLIT, "", "midsld"), f = stage(DSY_FAKE, "fake_default_tls", "");
    struct dsy_profile p = two(m, f, 2);
    static struct dsy_plan pl;
    check("drop builds", 0, dsy_plan_build(&h, &p, &pl));
    check("drop skips the later fake", 2, pl.n);
    m.nodrop = 1;
    p = two(m, f, 2);
    check("nodrop builds", 0, dsy_plan_build(&h, &p, &pl));
    check("nodrop keeps the later fake", 3, pl.n);
    pkt_is("nodrop", 2, &pl, 0, F, 1, 0, 0, 0);
}

static void cutless_stage_does_not_drop(void) {
    struct dsy_hello h;
    struct dsy_stage m = stage(DSY_MULTISPLIT, "", "midsld"), f = stage(DSY_FAKE, "fake_default_tls", "");
    struct dsy_profile p = two(m, f, 2);
    static struct dsy_plan pl;
    build_hostless();
    dsy_hello_parse(hostless, sizeof hostless, &h);
    check("cutless builds", 0, dsy_plan_build(&h, &p, &pl));
    check("cutless leaves only the fake", 1, pl.n);
    pkt_is("cutless", 0, &pl, 0, F, 1, 0, 0, 0);
}

static void decoy_template_longer_than_host(void) {
    struct dsy_hello h = fixture();
    struct dsy_stage s = stage(DSY_HOSTFAKESPLIT, "", "");
    struct dsy_profile p;
    static struct dsy_plan pl;
    snprintf(s.host, sizeof s.host, "verylongname.example");
    p = two(s, s, 1);
    check("long template builds", 0, dsy_plan_build(&h, &p, &pl));
    check("long template packets", 5, pl.n);
    check_mem("long template right aligned", "gname.example", payload(&pl, 1), 13);
    snprintf(s.host, sizeof s.host, "ikipedia.org");
    p = two(s, s, 1);
    check("short template builds", 0, dsy_plan_build(&h, &p, &pl));
    check_mem("one short template gets a dot", ".ikipedia.org", payload(&pl, 1), 13);
}

static uint8_t split_rec[260];

static void decoy_skips_record_header(void) {
    struct dsy_hello h;
    struct dsy_stage s = stage(DSY_HOSTFAKESPLIT, "", "");
    struct dsy_profile p;
    static struct dsy_plan pl;
    const uint8_t hdr2[5] = {0x16, 0x03, 0x01, 0x00, 0x8c};
    uint8_t host[13];
    memcpy(split_rec, dsy_hello_rutracker, 115);
    split_rec[3] = 0x00;
    split_rec[4] = 0x6e;
    memcpy(split_rec + 115, hdr2, 5);
    memcpy(split_rec + 120, dsy_hello_rutracker + 115, 140);
    check("split record parses", 1, dsy_hello_parse(split_rec, sizeof split_rec, &h));
    check("split record host_end", 127, (long)h.host_end);
    snprintf(s.host, sizeof s.host, "google.com");
    p = two(s, s, 1);
    check("split record builds", 0, dsy_plan_build(&h, &p, &pl));
    check("split record packets", 5, pl.n);
    pkt_is("split record", 1, &pl, 109, 18, 1, 0, 0, 0);
    pkt_is("split record", 2, &pl, 109, 18, 0, 0, 0, 0);
    pkt_is("split record", 4, &pl, 127, 133, 0, 0, 0, 0);
    real_bytes("split record", 2, &pl, split_rec);
    check_mem("split record header kept in decoy", hdr2, payload(&pl, 1) + 6, 5);
    memcpy(host, payload(&pl, 1), 6);
    memcpy(host + 6, payload(&pl, 1) + 11, 7);
    decoy_is("split record", host, 13);
}

static void decoy_prefix_is_random(void) {
    struct dsy_hello h = fixture();
    struct dsy_profile p = golden(23);
    static struct dsy_plan pl;
    int letters = 1, digit = 0, differ = 0;
    uint8_t first[2] = {0, 0};
    for (int i = 0; i < 256; i++) {
        if (dsy_plan_build(&h, &p, &pl) != 0 || pl.n != 5) letters = 0;
        const uint8_t *d = payload(&pl, 1);
        if (!(d[0] >= 'a' && d[0] <= 'z')) letters = 0;
        if (d[1] >= '0' && d[1] <= '9') digit = 1;
        if (i == 0) memcpy(first, d, 2);
        else if (memcmp(first, d, 2)) differ = 1;
    }
    check("decoy first char always a letter", 1, letters);
    check("decoy second char sometimes a digit", 1, digit);
    check("decoy prefix changes between plans", 1, differ);
}

static void plan_reused(void) {
    struct dsy_hello h = fixture();
    struct dsy_profile p = golden(23);
    static struct dsy_plan pl;
    check("reuse first build", 0, dsy_plan_build(&h, &p, &pl));
    p = golden(1);
    check("reuse second build", 0, dsy_plan_build(&h, &p, &pl));
    check("reuse packets", 4, pl.n);
    check("reuse used", F + 255, (long)pl.used);
    check_mem("reuse fake is the template", dsy_fake_default_tls, payload(&pl, 0), dsy_fake_default_tls_len);
    three_real_cuts("reuse", &pl, 1);
    p = golden(23);
    check("refused build", DSY_ENOHOST, dsy_plan_build(&(struct dsy_hello){0}, &p, &pl));
    check("refused build leaves no packets", 0, pl.n);
}

static uint8_t *padded(size_t total) {
    uint8_t *b = calloc(1, total);
    size_t pad = total - 126;
    memcpy(b, dsy_hello_rutracker, 126);
    b[3] = (uint8_t)((total - 5) >> 8);
    b[4] = (uint8_t)(total - 5);
    b[6] = 0;
    b[7] = (uint8_t)((total - 9) >> 8);
    b[8] = (uint8_t)(total - 9);
    b[98] = (uint8_t)((total - 100) >> 8);
    b[99] = (uint8_t)(total - 100);
    b[124] = (uint8_t)(pad >> 8);
    b[125] = (uint8_t)pad;
    return b;
}

static void buffer_bound(void) {
    struct dsy_stage f = stage(DSY_FAKE, "reasm_data", ""), m = stage(DSY_MULTISPLIT, "", "1");
    struct dsy_profile p = two(f, m, 2);
    static struct dsy_plan pl;
    struct dsy_hello h;
    uint8_t *fit = padded(4096), *over = padded(4097);
    check("4096 parses", 1, dsy_hello_parse(fit, 4096, &h));
    check("two copies of 4096 fit", 0, dsy_plan_build(&h, &p, &pl));
    check("two copies of 4096 packets", 3, pl.n);
    check("two copies of 4096 fill buf", 8192, (long)pl.used);
    real_bytes("fit", 2, &pl, fit);
    check("4097 parses", 1, dsy_hello_parse(over, 4097, &h));
    check("two copies of 4097 refused", DSY_ESKIP, dsy_plan_build(&h, &p, &pl));
    check("two copies of 4097 refused leaves buf empty", 0, (long)pl.used);
    free(fit);
    free(over);
}

static void packet_bound(void) {
    struct dsy_hello h = fixture();
    struct dsy_stage m = stage(DSY_MULTISPLIT, "fake_default_tls", ""), last;
    struct dsy_profile p;
    static struct dsy_plan pl;
    size_t used = 0;
    for (int i = 1; i < 32; i++) used += (size_t)snprintf(m.pos + used, sizeof m.pos - used, i > 1 ? ",%d" : "%d", i);
    m.nodrop = 1;
    last = m;
    p = two(m, last, 2);
    check("64 packets fit", 0, dsy_plan_build(&h, &p, &pl));
    check("64 packets", 64, pl.n);
    snprintf(last.pos + used, sizeof last.pos - used, ",32");
    p = two(m, last, 2);
    check("65 packets refused", DSY_ESKIP, dsy_plan_build(&h, &p, &pl));
    check("65 packets refused leaves no packets", 0, pl.n);
}

static uint64_t mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static int lo_up(void) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq r;
    memset(&r, 0, sizeof r);
    snprintf(r.ifr_name, sizeof r.ifr_name, "lo");
    int rc = ioctl(fd, SIOCGIFFLAGS, &r);
    r.ifr_flags |= IFF_UP;
    if (rc == 0) rc = ioctl(fd, SIOCSIFFLAGS, &r);
    close(fd);
    return rc;
}

static size_t long_hello(uint8_t *out) {
    size_t base = sizeof dsy_hello_rutracker, pad = 1541, total = base + 4 + pad;
    memcpy(out, dsy_hello_rutracker, base);
    size_t o = base;
    out[o++] = 0x00;
    out[o++] = 0x15;
    out[o++] = (uint8_t)(pad >> 8);
    out[o++] = (uint8_t)(pad & 0xff);
    memset(out + o, 0, pad);
    o += pad;
    out[3] = (uint8_t)((total - 5) >> 8);
    out[4] = (uint8_t)((total - 5) & 0xff);
    out[6] = (uint8_t)((total - 9) >> 16);
    out[7] = (uint8_t)((total - 9) >> 8);
    out[8] = (uint8_t)((total - 9) & 0xff);
    uint16_t ev = (uint16_t)(((out[98] << 8) | out[99]) + 4 + pad);
    out[98] = (uint8_t)(ev >> 8);
    out[99] = (uint8_t)(ev & 0xff);
    return o;
}

static int stalled_play_child(void) {
    if (unshare(CLONE_NEWUSER | CLONE_NEWNET) != 0) return 77;
    if (lo_up() != 0) return 77;
    alarm(5);
    int small = 1;
    int ls = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(ls, SOL_SOCKET, SO_RCVBUF, &small, sizeof small);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    if (bind(ls, (struct sockaddr *)&a, sizeof a) != 0 || listen(ls, 1) != 0) return 77;
    socklen_t l = sizeof a;
    getsockname(ls, (struct sockaddr *)&a, &l);
    int c = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(c, SOL_SOCKET, SO_SNDBUF, &small, sizeof small);
    if (connect(c, (struct sockaddr *)&a, sizeof a) != 0) return 77;
    if (accept(ls, NULL, NULL) < 0) return 77;
    int fl = fcntl(c, F_GETFL, 0);
    fcntl(c, F_SETFL, fl | O_NONBLOCK);
    static uint8_t junk[65536];
    for (int i = 0; i < 4096; i++) {
        ssize_t w = send(c, junk, sizeof junk, MSG_NOSIGNAL);
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
        if (w < 0) return 3;
    }
    fcntl(c, F_SETFL, fl & ~O_NONBLOCK);
    struct timeval tv = {.tv_sec = 1};
    setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    struct dsy_profile p = golden(1);
    static uint8_t hello[2048];
    size_t hn = long_hello(hello);
    struct dsy_hello h;
    if (dsy_hello_parse(hello, hn, &h) != 1) return 4;
    uint64_t t0 = mono_ms();
    int rc = dsy_play(c, 0, hello, hn, &p);
    int e = errno;
    uint64_t took = mono_ms() - t0;
    printf("     stalled play: rc %d after %llu ms\n", rc, (unsigned long long)took);
    if (rc != -1) return 6;
    if (took < 900 || took > 1600) return 7;
    if (e != ETIMEDOUT) return 8;
    return 0;
}

static void stalled_play_gives_up_after_one_send_timeout(void) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        int rc = stalled_play_child();
        fflush(stdout);
        _exit(rc);
    }
    int st = 0;
    waitpid(pid, &st, 0);
    if (WIFEXITED(st) && WEXITSTATUS(st) == 77) {
        printf("%-62s skipped (no user namespace)\n", "stalled_play:");
        return;
    }
    check("stalled_play: a play to a full peer fails after 0.9 to 1.6 s", 0,
          WIFEXITED(st) ? WEXITSTATUS(st) : 100 + (WIFSIGNALED(st) ? WTERMSIG(st) : 0));
}

int main(void) {
    profile_1_plan();
    profile_6_plan();
    profile_14_plan();
    profile_21_plan();
    profile_23_plan();
    profile_22_plan_ts();
    hostless_hello_hostfakesplit_refused();
    repeats_in_place();
    hostfakesplit_repeats_fakes_only();
    multisplit_real_carries_stage_fooling();
    disorder_overlap_only_below_first_cut();
    multisplit_overlap_on_first_part();
    cutting_stage_drops_the_rest();
    cutless_stage_does_not_drop();
    decoy_template_longer_than_host();
    decoy_skips_record_header();
    decoy_prefix_is_random();
    plan_reused();
    buffer_bound();
    packet_bound();
    stalled_play_gives_up_after_one_send_timeout();
    return unit_done("dsyplanmatch");
}
