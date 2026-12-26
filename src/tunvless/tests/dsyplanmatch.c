#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <pthread.h>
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
#include "../src/desync/dsyuser.h"
#include "../src/desync/dsyflow.h"

#define F ((long)sizeof dsy_fake_default_tls)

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

static void pkt_is(const char *tag, int i, const struct dsy_plan *pl, long off, long len, long seq, long ts, long md5) {
    char w[96];
    const struct dsy_pkt *k = &pl->pkt[i];
    snprintf(w, sizeof w, "%s pkt%d off", tag, i);
    check(w, off, (long)k->off);
    snprintf(w, sizeof w, "%s pkt%d len", tag, i);
    check(w, len, (long)k->len);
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
    pkt_is(tag, at, pl, 0, 1, 0, 0, 0);
    pkt_is(tag, at + 1, pl, 1, 112, 0, 0, 0);
    pkt_is(tag, at + 2, pl, 113, 142, 0, 0, 0);
    for (int i = at; i < at + 3; i++) real_bytes(tag, i, pl, dsy_hello_rutracker);
}

static void profile_1_plan(void) {
    struct dsy_hello h = fixture();
    struct dsy_profile p = golden(1);
    static struct dsy_plan pl;
    check("p1 builds", 0, dsy_plan_build(&h, &p, &pl));
    check("p1 packets", 4, pl.n);
    pkt_is("p1", 0, &pl, 0, F, 0, -1000, 0);
    check_mem("p1 fake is the template", dsy_fake_default_tls, payload(&pl, 0), sizeof dsy_fake_default_tls);
    three_real_cuts("p1", &pl, 1);
}

static void profile_6_plan(void) {
    struct dsy_hello h = fixture(), fh;
    struct dsy_profile p = golden(6);
    static struct dsy_plan pl;
    char host[64] = "";
    check("p6 builds", 0, dsy_plan_build(&h, &p, &pl));
    check("p6 packets", 4, pl.n);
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
    pkt_is("p14", 0, &pl, 0, 2, 0, -1000, 0);
    pkt_is("p14", 1, &pl, 2, F - 2, 0, -1000, 0);
    check_mem("p14 fake head", dsy_fake_default_tls, payload(&pl, 0), 2);
    check_mem("p14 fake tail", dsy_fake_default_tls + 2, payload(&pl, 1), sizeof dsy_fake_default_tls - 2);
    three_real_cuts("p14", &pl, 2);
}

static void profile_21_plan(void) {
    struct dsy_hello h = fixture();
    struct dsy_profile p = golden(21);
    static struct dsy_plan pl;
    check("p21 builds", 0, dsy_plan_build(&h, &p, &pl));
    check("p21 packets", 4, pl.n);
    pkt_is("p21", 0, &pl, 0, F, 0, -1000, 0);
    check_mem("p21 fake is the template", dsy_fake_default_tls, payload(&pl, 0), sizeof dsy_fake_default_tls);
    pkt_is("p21", 1, &pl, 113, 142, 0, 0, 0);
    real_bytes("p21", 1, &pl, dsy_hello_rutracker);
    pkt_is("p21", 2, &pl, 1, 112, 0, 0, 0);
    check("p21 overlap byte is zero", 0, payload(&pl, 2)[0]);
    check_mem("p21 overlap then fixture 2..113", dsy_hello_rutracker + 2, payload(&pl, 2) + 1, 111);
    pkt_is("p21", 3, &pl, 0, 2, 0, 0, 0);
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
    pkt_is(tag, 0, pl, 0, 109, 0, 0, 0);
    pkt_is(tag, 1, pl, 109, 13, 0, ts, md5);
    pkt_is(tag, 2, pl, 109, 13, 0, 0, 0);
    pkt_is(tag, 3, pl, 109, 13, 0, ts, md5);
    pkt_is(tag, 4, pl, 122, 133, 0, 0, 0);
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

static struct dsy_stage stage(enum dsy_kind kind, const char *blob, const char *pos) {
    struct dsy_stage s;
    memset(&s, 0, sizeof s);
    s.kind = kind;
    snprintf(s.blob, sizeof s.blob, "%s", blob);
    snprintf(s.pos, sizeof s.pos, "%s", pos);
    s.repeats = 1;
    return s;
}

static struct dsy_delivery got;

static int build(const struct dsy_hello *h, const struct dsy_profile *p, struct dsy_plan *pl) {
    int rc = dsy_plan_build(h, p, pl);
    memset(&got, 0, sizeof got);
    return rc ? rc : dsy_plan_deliver(pl, h, 1448, 1, 0, &got);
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

static void a_hello_without_a_name_skips_hostfakesplit(void) {
    struct dsy_hello h;
    struct dsy_profile p = golden(23);
    static struct dsy_plan pl;
    build_hostless();
    check("hostless parses", 1, dsy_hello_parse(hostless, sizeof hostless, &h));
    check("hostless has no host", 0, h.has_host);
    check("hostless end", 233, (long)h.end);
    check("hostfakesplit without a name skips the stage", 0, dsy_plan_build(&h, &p, &pl));
    check("hostfakesplit without a name skips the stage: packets", 0, pl.n);
    check("hostfakesplit without a name skips the stage: the kernel's hello stays", 0, pl.dropped);
    p.stage[p.nstages++] = stage(DSY_MULTISPLIT, "", "1");
    check("hostfakesplit without a name leaves the next stage", 0, dsy_plan_build(&h, &p, &pl));
    check("hostfakesplit without a name leaves the next stage: packets", 2, pl.n);
    p = golden(1);
    check("hostless p1 builds", 0, dsy_plan_build(&h, &p, &pl));
    check("hostless p1 packets", 3, pl.n);
    pkt_is("hostless p1", 0, &pl, 0, F, 0, -1000, 0);
    pkt_is("hostless p1", 1, &pl, 0, 1, 0, 0, 0);
    pkt_is("hostless p1", 2, &pl, 1, 232, 0, 0, 0);
    real_bytes("hostless p1", 1, &pl, hostless);
    real_bytes("hostless p1", 2, &pl, hostless);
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
    f.tcp_md5 = 1;
    m.repeats = 2;
    p = two(f, m, 2);
    check("repeats builds", 0, dsy_plan_build(&h, &p, &pl));
    check("repeats packets", 3, pl.n);
    pkt_is("repeats", 0, &pl, 0, F, 0, 0, 1);
    pkt_is("repeats", 1, &pl, 0, 113, 0, 0, 0);
    pkt_is("repeats", 2, &pl, 113, 142, 0, 0, 0);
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
    pkt_is("hfs repeats", 0, &pl, 0, 109, 0, 0, 0);
    pkt_is("hfs repeats", 1, &pl, 109, 13, 7, 0, 1);
    pkt_is("hfs repeats", 2, &pl, 109, 13, 0, 0, 0);
    pkt_is("hfs repeats", 3, &pl, 109, 13, 7, 0, 1);
    pkt_is("hfs repeats", 4, &pl, 122, 133, 0, 0, 0);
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
    m.nodrop = 1;
    p = two(m, m, 1);
    check("fooled disorder builds", 0, dsy_plan_build(&h, &p, &pl));
    check("fooled disorder packets", 2, pl.n);
    pkt_is("fooled disorder", 0, &pl, 113, 142, 9, -5, 1);
    pkt_is("fooled disorder", 1, &pl, 0, 113, 9, -5, 1);
    m.nodrop = 0;
    p = two(m, m, 1);
    check("fooled segments alone never deliver the hello", DSY_ESPOILED, build(&h, &p, &pl));
    check("fooled segments alone: the reason", DSY_SKIP_LOST, got.skip);
}

static void disorder_overlap_only_below_first_cut(void) {
    struct dsy_hello h = fixture();
    struct dsy_stage m = stage(DSY_MULTIDISORDER, "", "2,midsld");
    struct dsy_profile p;
    static struct dsy_plan pl;
    memcpy(m.seqovl, "2", 2);
    p = two(m, m, 1);
    check("seqovl 2 builds", 0, dsy_plan_build(&h, &p, &pl));
    check("seqovl 2 packets", 3, pl.n);
    pkt_is("seqovl 2", 0, &pl, 113, 142, 0, 0, 0);
    pkt_is("seqovl 2", 1, &pl, 2, 111, 0, 0, 0);
    pkt_is("seqovl 2", 2, &pl, 0, 2, 0, 0, 0);
    for (int i = 0; i < 3; i++) real_bytes("seqovl 2", i, &pl, dsy_hello_rutracker);
}

static void multisplit_overlap_on_first_part(void) {
    struct dsy_hello h = fixture();
    struct dsy_stage m = stage(DSY_MULTISPLIT, "", "midsld");
    struct dsy_profile p;
    static struct dsy_plan pl;
    const uint8_t zero[3] = {0, 0, 0};
    memcpy(m.seqovl, "3", 2);
    p = two(m, m, 1);
    check("split seqovl builds", 0, dsy_plan_build(&h, &p, &pl));
    check("split seqovl packets", 2, pl.n);
    pkt_is("split seqovl", 0, &pl, (long)(uint32_t)-3, 116, 0, 0, 0);
    check_mem("split seqovl zeros", zero, payload(&pl, 0), 3);
    check_mem("split seqovl then fixture", dsy_hello_rutracker, payload(&pl, 0) + 3, 113);
    pkt_is("split seqovl", 1, &pl, 113, 142, 0, 0, 0);
    real_bytes("split seqovl", 1, &pl, dsy_hello_rutracker);
}

static void seqovl_marker_on_disorder(void) {
    struct dsy_hello h = fixture();
    struct dsy_stage m = stage(DSY_MULTIDISORDER, "", "midsld,200");
    struct dsy_profile p;
    static struct dsy_plan pl;
    memcpy(m.seqovl, "midsld-1", 9);
    memcpy(m.pattern, "0x616263", 9);
    p = two(m, m, 1);
    check("seqovl marker builds", 0, dsy_plan_build(&h, &p, &pl));
    check("seqovl marker packets", 3, pl.n);
    pkt_is("seqovl_marker_on_disorder_hits_the_second_segment", 0, &pl, 200, 55, 0, 0, 0);
    pkt_is("seqovl_marker_on_disorder_hits_the_second_segment", 1, &pl, 1, 112 + 87, 0, 0, 0);
    check_mem("seqovl marker pattern", "abcabcabc", payload(&pl, 1), 9);
    check_mem("seqovl marker pattern end", "ca", payload(&pl, 1) + 110, 1);
    check_mem("seqovl marker real bytes", dsy_hello_rutracker + 113, payload(&pl, 1) + 112, 87);
    pkt_is("seqovl_marker_on_disorder_hits_the_second_segment", 2, &pl, 0, 113, 0, 0, 0);
    static const char *const off[] = {"midsld", "midsld+1", "300", "0", "midsld-9999"};
    for (size_t i = 0; i < sizeof off / sizeof *off; i++) {
        char w[96];
        snprintf(m.seqovl, sizeof m.seqovl, "%s", off[i]);
        p = two(m, m, 1);
        check(off[i], 0, dsy_plan_build(&h, &p, &pl));
        snprintf(w, sizeof w, "seqovl_marker_cancelled seqovl=%s", off[i]);
        pkt_is(w, 1, &pl, 113, 87, 0, 0, 0);
    }
}

static void pattern_repeats_to_the_length(void) {
    struct dsy_hello h = fixture();
    struct dsy_stage m = stage(DSY_MULTISPLIT, "", "midsld");
    struct dsy_profile p;
    static struct dsy_plan pl;
    memcpy(m.seqovl, "8", 2);
    memcpy(m.pattern, "0x616263", 9);
    p = two(m, m, 1);
    check("pattern builds", 0, dsy_plan_build(&h, &p, &pl));
    pkt_is("pattern", 0, &pl, (long)(uint32_t)-8, 121, 0, 0, 0);
    check_mem("pattern_repeats_to_the_length", "abcabcab", payload(&pl, 0), 8);
    check_mem("pattern then the hello", dsy_hello_rutracker, payload(&pl, 0) + 8, 113);
    memcpy(m.seqovl, "300", 4);
    snprintf(m.pattern, sizeof m.pattern, "fake_default_tls");
    snprintf(m.pattern_sni, sizeof m.pattern_sni, "%s", "a.com");
    p = two(m, m, 1);
    check("a TLS pattern builds", 0, dsy_plan_build(&h, &p, &pl));
    check_mem("a TLS pattern head", dsy_fake_default_tls, payload(&pl, 0), 3);
    check_mem("a TLS pattern with its own name", "\0\5a.com", payload(&pl, 0) + 123, 7);
}

static void hello_blob_of_a_split_keeps_its_own_name(void) {
    struct dsy_hello h = fixture();
    struct dsy_stage m = stage(DSY_MULTISPLIT, "tls_clienthello_iana_org", "host");
    struct dsy_profile p;
    struct dsy_hello own;
    static struct dsy_plan pl;
    const struct dsy_named_blob *b = dsy_blob_find("tls_clienthello_iana_org");
    m.tcp_md5 = m.nodrop = 1;
    p = two(m, m, 1);
    check("blob split builds", 0, dsy_plan_build(&h, &p, &pl));
    check("the blob parses", 1, dsy_hello_parse(b->b, b->n, &own));
    check_mem("the blob names iana.org", "iana.org", b->b + own.host, 8);
    pkt_is("blob split", 0, &pl, 0, (long)own.host, 0, 0, 1);
    pkt_is("blob split", 1, &pl, (long)own.host, (long)(b->n - own.host), 0, 0, 1);
}

#define NAME "0+109 F109+13 "

static const struct {
    const char *what, *text, *want;
} shapes[] = {
    {"midhost cuts the name", "hostfakesplit:midhost=midsld:tcp_md5", NAME "109+4 113+9 F109+13 122+133"},
    {"midhost_outside_the_host_is_ignored: host", "hostfakesplit:midhost=host:tcp_md5", NAME "109+13 F109+13 122+133"},
    {"midhost_outside_the_host_is_ignored: host+1", "hostfakesplit:midhost=host+1:tcp_md5", NAME "109+1 110+12 F109+13 122+133"},
    {"midhost_outside_the_host_is_ignored: endhost-1", "hostfakesplit:midhost=endhost-1:tcp_md5", NAME "109+12 121+1 F109+13 122+133"},
    {"midhost_outside_the_host_is_ignored: endhost", "hostfakesplit:midhost=endhost:tcp_md5", NAME "109+13 F109+13 122+133"},
    {"midhost_outside_the_host_is_ignored: endhost+1", "hostfakesplit:midhost=endhost+1:tcp_md5", NAME "109+13 F109+13 122+133"},
    {"disorder_after_empty_means_minus_one", "hostfakesplit:disorder_after:tcp_md5", NAME "109+13 F109+13 254+1 122+132"},
    {"disorder_after at the name", "hostfakesplit:disorder_after=endhost:tcp_md5", NAME "109+13 F109+13 122+133"},
    {"disorder_after behind the name", "hostfakesplit:disorder_after=endhost+1:tcp_md5", NAME "109+13 F109+13 123+132 122+1"},
    {"nofake_bits_drop_their_fake_only: name 1", "hostfakesplit:nofake1:tcp_md5", "0+109 109+13 F109+13 122+133"},
    {"nofake_bits_drop_their_fake_only: name 2", "hostfakesplit:nofake2:tcp_md5", NAME "109+13 122+133"},
    {"fakedsplit", "fakedsplit:pos=9:tcp_md5", "F0+9 0+9 F0+9 F9+246 9+246 F9+246"},
    {"fakedsplit at 2 by default", "fakedsplit:tcp_md5", "F0+2 0+2 F0+2 F2+253 2+253 F2+253"},
    {"nofake_bits_drop_their_fake_only: split 1", "fakedsplit:pos=9:nofake1:tcp_md5", "0+9 F0+9 F9+246 9+246 F9+246"},
    {"nofake_bits_drop_their_fake_only: split 2", "fakedsplit:pos=9:nofake2:tcp_md5", "F0+9 0+9 F9+246 9+246 F9+246"},
    {"nofake_bits_drop_their_fake_only: split 3", "fakedsplit:pos=9:nofake3:tcp_md5", "F0+9 0+9 F0+9 9+246 F9+246"},
    {"nofake_bits_drop_their_fake_only: split 4", "fakedsplit:pos=9:nofake4:tcp_md5", "F0+9 0+9 F0+9 F9+246 9+246"},
    {"fakeddisorder", "fakeddisorder:pos=9:tcp_md5", "F9+246 9+246 F9+246 F0+9 0+9 F0+9"},
    {"nofake_bits_drop_their_fake_only: disorder 1", "fakeddisorder:pos=9:nofake1:tcp_md5", "9+246 F9+246 F0+9 0+9 F0+9"},
    {"nofake_bits_drop_their_fake_only: disorder 2", "fakeddisorder:pos=9:nofake2:tcp_md5", "F9+246 9+246 F0+9 0+9 F0+9"},
    {"nofake_bits_drop_their_fake_only: disorder 3", "fakeddisorder:pos=9:nofake3:tcp_md5", "F9+246 9+246 F9+246 0+9 F0+9"},
    {"nofake_bits_drop_their_fake_only: disorder 4", "fakeddisorder:pos=9:nofake4:tcp_md5", "F9+246 9+246 F9+246 F0+9 0+9"},
    {"list_of_markers_takes_the_first", "fakedsplit:pos=1,midsld:tcp_md5", "F0+1 0+1 F0+1 F1+254 1+254 F1+254"},
    {"list_of_markers_takes_the_first: with an offset", "fakedsplit:pos=host+1,midsld:nofake1:nofake2:nofake3:nofake4", "0+110 110+145"},
    {"fakedsplit seqovl is a number", "fakedsplit:pos=9:seqovl=4:nofake1:nofake2:nofake3:nofake4", "-4+13 9+246"},
    {"fakeddisorder seqovl is a marker", "fakeddisorder:pos=midsld:seqovl=midsld-1:nofake1:nofake2:nofake3:nofake4", "1+254 0+113"},
    {"fakeddisorder seqovl at the cut is none", "fakeddisorder:pos=midsld:seqovl=midsld:nofake1:nofake2:nofake3:nofake4", "113+142 0+113"},
    {"tcpseg_whole_range_and_drop_covers_the_hello", "tcpseg:pos=0,-1 --lua-desync=drop", "0+255"},
    {"tcpseg takes both ends in", "tcpseg:pos=host,endhost-1:tcp_md5", "F109+13"},
    {"tcpseg without a left end", "tcpseg:pos=9999,midsld:tcp_md5", "F0+114"},
    {"tcpseg without a right end", "tcpseg:pos=midsld,9999:tcp_md5", "F113+142"},
    {"tcpseg of one byte", "tcpseg:pos=5,5:tcp_md5", "F5+1"},
    {"tcpseg with its ends swapped", "tcpseg:pos=9,1 --lua-desync=multisplit:pos=9", "0+9 9+246"},
    {"tcpseg seqovl", "tcpseg:pos=9,10:seqovl=3", "6+5"},
};

static void split_shapes(void) {
    struct dsy_hello h = fixture();
    static struct dsy_plan pl;
    for (size_t i = 0; i < sizeof shapes / sizeof *shapes; i++) {
        char text[200], got[200] = "";
        struct dsy_user u;
        size_t n = 0;
        snprintf(text, sizeof text, "--lua-desync=%s", shapes[i].text);
        check(shapes[i].text, 0, dsy_user_parse(text, &u) ? -100 : dsy_plan_build(&h, &u.prof, &pl));
        for (int k = 0; k < pl.n; k++) {
            const struct dsy_pkt *p = &pl.pkt[k];
            n += (size_t)snprintf(got + n, sizeof got - n, "%s%s%d+%d", k ? " " : "", p->md5 ? "F" : "", (int)p->off, p->len);
        }
        check_str(shapes[i].what, shapes[i].want, got);
        check("the kernel sends the hello itself", !strncmp(shapes[i].text, "tcpseg", 6) && !strstr(text, "drop") && !strstr(text, "split"),
              !pl.dropped);
    }
}

static void fake_parts_go_on_with_one_pattern(void) {
    struct dsy_hello h = fixture();
    struct dsy_stage m = stage(DSY_FAKEDSPLIT, "", "5");
    struct dsy_profile p;
    static struct dsy_plan pl;
    const uint8_t zero[250] = {0};
    m.tcp_md5 = 1;
    p = two(m, m, 1);
    check("zeros by default", 0, dsy_plan_build(&h, &p, &pl));
    check_mem("the fake is zeros by default", zero, payload(&pl, 3), 250);
    memcpy(m.fill, "0x616263", 9);
    m.repeats = 260;
    p = two(m, m, 1);
    check("a pattern", 0, dsy_plan_build(&h, &p, &pl));
    check_mem("fake_parts_go_on_with_one_pattern: first", "abcab", payload(&pl, 0), 5);
    check_mem("fake_parts_go_on_with_one_pattern: second", "cabca", payload(&pl, 3), 5);
    check("two_hundred_sixty_repeats of a fake", 260, pl.pkt[0].rep);
    check("two_hundred_sixty_repeats: a real part goes once", 1, pl.pkt[1].rep);
}

static void stage_after_a_split_runs(void) {
    struct dsy_hello h = fixture();
    struct dsy_stage m = stage(DSY_MULTISPLIT, "", "midsld"), f = stage(DSY_FAKE, "fake_default_tls", "");
    struct dsy_profile p = two(m, f, 2);
    static struct dsy_plan pl;
    check("stage_after_a_split_runs: builds", 0, dsy_plan_build(&h, &p, &pl));
    check("stage_after_a_split_runs: packets", 3, pl.n);
    pkt_is("stage_after_a_split_runs", 2, &pl, 0, F, 0, 0, 0);
    check("stage_after_a_split_runs: the kernel sends no hello", 1, pl.dropped);
    m.nodrop = 1;
    p = two(m, f, 2);
    check("nodrop builds", 0, dsy_plan_build(&h, &p, &pl));
    check("nodrop keeps the later fake", 3, pl.n);
    pkt_is("nodrop", 2, &pl, 0, F, 0, 0, 0);
}

static void cutless_stage_does_not_drop(void) {
    struct dsy_hello h;
    struct dsy_stage m = stage(DSY_MULTISPLIT, "", "midsld"), f = stage(DSY_FAKE, "fake_default_tls", "");
    struct dsy_profile p = two(m, f, 2);
    static struct dsy_plan pl;
    build_hostless();
    dsy_hello_parse(hostless, sizeof hostless, &h);
    check("cutless with an unfooled fake is skipped", DSY_ESPOILED, build(&h, &p, &pl));
    check("cutless skip reason", DSY_SKIP_SPOILED, got.skip);
    check("cutless skip names the fake", 2, got.stage);
    p.stage[1].tcp_md5 = 1;
    check("cutless builds", 0, dsy_plan_build(&h, &p, &pl));
    check("cutless leaves the hello to the kernel", 0, pl.dropped);
    check("cutless leaves only the fake", 1, pl.n);
    pkt_is("cutless", 0, &pl, 0, F, 0, 0, 1);
}

static void a_random_blob_is_drawn_once(void) {
    static const struct {
        const char *text;
        int same;
    } rows[] = {
        {"\"--lua-init=r=tls_mod(fake_default_tls,'rnd')\" --lua-desync=fake:blob=r:tcp_md5 --lua-desync=fake:blob=r:tcp_md5", 1},
        {"\"--lua-desync=luaexec:code=desync.r=tls_mod(fake_default_tls,'rnd')\" --lua-desync=fake:blob=r:tcp_md5 "
         "--lua-desync=multisplit:blob=r:tcp_md5:nodrop:pos=679", 1},
        {"\"--lua-init=r=tls_mod(fake_default_tls,'rnd')\" \"--lua-init=q=tls_mod(fake_default_tls,'rnd')\" "
         "--lua-desync=fake:blob=r:tcp_md5 --lua-desync=fake:blob=q:tcp_md5", 0},
        {"--lua-desync=fake:blob=fake_default_tls:tls_mod=rnd:tcp_md5 --lua-desync=fake:blob=fake_default_tls:tls_mod=rnd:tcp_md5", 0},
        {"\"--lua-init=r=tls_mod(fake_default_tls,'rnd')\" --lua-desync=fake:blob=r:tls_mod=rnd:tcp_md5 "
         "--lua-desync=fake:blob=r:tls_mod=rnd:tcp_md5", 0},
        {"\"--lua-init=r=tls_mod(fake_default_tls,'rnd')\" --lua-desync=fake:blob=r:tcp_md5 "
         "--lua-desync=multisplit:pos=1:seqovl=680:seqovl_pattern=r", 1},
        {"\"--lua-init=r=tls_mod(fake_default_tls,'rnd')\" --lua-desync=fake:blob=r:tcp_md5 "
         "--lua-desync=fakedsplit:pattern=r:pos=200:tcp_md5", 1},
    };
    struct dsy_hello h = fixture();
    static struct dsy_plan pl;
    for (size_t i = 0; i < sizeof rows / sizeof *rows; i++) {
        struct dsy_user u;
        check(rows[i].text, 0, dsy_user_parse(rows[i].text, &u) ? -100 : dsy_plan_build(&h, &u.prof, &pl));
        check("a_random_blob_is_drawn_once", rows[i].same, !memcmp(payload(&pl, 0) + 11, payload(&pl, 1) + 11, 32));
    }
}

static void decoy_template_longer_than_host(void) {
    struct dsy_hello h = fixture();
    struct dsy_stage s = stage(DSY_HOSTFAKESPLIT, "", "");
    struct dsy_profile p;
    static struct dsy_plan pl;
    s.tcp_md5 = 1;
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
    s.tcp_md5 = 1;
    p = two(s, s, 1);
    check("split record builds", 0, dsy_plan_build(&h, &p, &pl));
    check("split record packets", 5, pl.n);
    pkt_is("split record", 1, &pl, 109, 18, 0, 0, 1);
    pkt_is("split record", 2, &pl, 109, 18, 0, 0, 0);
    pkt_is("split record", 4, &pl, 127, 133, 0, 0, 0);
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
    check_mem("reuse fake is the template", dsy_fake_default_tls, payload(&pl, 0), sizeof dsy_fake_default_tls);
    three_real_cuts("reuse", &pl, 1);
    p = golden(23);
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
    static struct dsy_profile p;
    static struct dsy_plan pl;
    struct dsy_hello h;
    uint8_t *fit = padded(8192);
    f.tcp_md5 = 1;
    p.nstages = 4;
    p.stage[0] = p.stage[1] = p.stage[2] = f;
    p.stage[3] = m;
    check("8192 parses", 1, dsy_hello_parse(fit, 8192, &h));
    check("four copies of 8192 fit", 0, dsy_plan_build(&h, &p, &pl));
    check("four copies of 8192 packets", 5, pl.n);
    check("four copies of 8192 fill buf", 32768, (long)pl.used);
    real_bytes("fit", 4, &pl, fit);
    p.nstages = 5;
    p.stage[3] = f;
    p.stage[4] = m;
    check("five copies of 8192 are a skip", DSY_ESKIP, dsy_plan_build(&h, &p, &pl));
    check("five copies of 8192: the reason", DSY_SKIP_BUFFER, pl.skip);
    check("five copies of 8192 leave no packets", 0, pl.n);
    free(fit);
}

static void packet_bound(void) {
    struct dsy_hello h = fixture();
    struct dsy_stage m = stage(DSY_MULTISPLIT, "fake_default_tls", ""), last;
    struct dsy_profile p;
    static struct dsy_plan pl;
    size_t used = 0;
    for (int i = 1; i < 32; i++) used += (size_t)snprintf(m.pos + used, sizeof m.pos - used, i > 1 ? ",%d" : "%d", i);
    m.nodrop = m.tcp_md5 = 1;
    last = m;
    p = two(m, last, 2);
    check("64 packets fit", 0, dsy_plan_build(&h, &p, &pl));
    check("64 packets", 64, pl.n);
    snprintf(last.pos + used, sizeof last.pos - used, ",32");
    p = two(m, last, 2);
    check("65 packets are a skip", DSY_ESKIP, dsy_plan_build(&h, &p, &pl));
    check("65 packets: the reason", DSY_SKIP_SEGMENTS, pl.skip);
    check("65 packets leave no packets", 0, pl.n);
}

static int fits(const struct dsy_plan *pl, uint32_t mss) {
    static const uint8_t b[1] = {0};
    const struct dsy_hello h = {.b = b};
    return dsy_plan_deliver(pl, &h, mss, 1, 0, &got) != DSY_ESKIP;
}

struct piece {
    int32_t from, delta, ts;
    uint16_t len;
    char byte;
    uint8_t md5;
};

static const char *taken(const struct piece *p, int n, int dropped, uint32_t mss, uint32_t waited) {
    static struct dsy_plan pl;
    static uint8_t hello[1000];
    static char out[64];
    const struct dsy_hello h = {.b = hello, .n = sizeof hello, .end = sizeof hello};
    static const char *const skips[] = {"plays", "segments", "buffer", "system", "frames", "spoiled", "lost"};
    size_t used = 0;
    memset(hello, 'h', sizeof hello);
    memset(&pl, 0, sizeof pl);
    pl.dropped = (uint8_t)dropped;
    for (int i = 0; i < n; i++) {
        memset(pl.buf + used, p[i].byte, p[i].len);
        pl.pkt[pl.n++] = (struct dsy_pkt){.off = (uint32_t)p[i].from, .seq_delta = p[i].delta, .ts_delta = p[i].ts, .len = p[i].len,
                                          .data = (uint16_t)used, .md5 = p[i].md5, .rep = 1, .stage = (uint8_t)(i + 1)};
        used += p[i].len;
    }
    dsy_plan_deliver(&pl, &h, mss, 1, waited, &got);
    if (got.skip) snprintf(out, sizeof out, "%s by %d%s at %d", skips[got.skip], got.stage, got.bare ? " bare" : "", (int)got.at);
    else snprintf(out, sizeof out, "plays, %d bytes", (int)got.reach);
    return out;
}

static void what_the_server_reads(void) {
    static const struct {
        const char *what, *want;
        struct piece p[4];
        int n, dropped;
        uint32_t mss, waited;
    } row[] = {
        {"the segment that starts first is read", "plays, 1000 bytes", {{100, 0, 0, 400, 'h', 0}, {300, 0, 0, 300, 'x', 0}, {450, 0, 0, 550, 'h', 0}}, 3, 0, 1448, 0},
        {"a later start keeps its own tail", "spoiled by 2 bare at 500", {{100, 0, 0, 400, 'h', 0}, {300, 0, 0, 300, 'x', 0}, {450, 0, 0, 550, 'h', 0}, {0, 0, 0, 100, 'h', 0}}, 4, 1, 1448, 0},
        {"a segment over a wrong one replaces it", "plays, 900 bytes", {{300, 0, 0, 300, 'x', 0}, {200, 0, 0, 700, 'h', 0}}, 2, 0, 1448, 0},
        {"of two that start together the longer is read", "plays, 700 bytes", {{300, 0, 0, 300, 'x', 0}, {300, 0, 0, 400, 'h', 0}, {0, 0, 0, 300, 'h', 0}}, 3, 0, 1448, 0},
        {"of two alike the first is read", "spoiled by 1 bare at 300", {{300, 0, 0, 300, 'x', 0}, {300, 0, 0, 300, 'h', 0}, {0, 0, 0, 300, 'h', 0}}, 3, 1, 1448, 0},
        {"of two alike the first is read: a good one", "plays, 600 bytes", {{300, 0, 0, 300, 'h', 0}, {300, 0, 0, 300, 'x', 0}, {0, 0, 0, 300, 'h', 0}}, 3, 0, 1448, 0},
        {"a wrong one never reached", "plays, 1000 bytes", {{300, 0, 0, 300, 'x', 0}, {0, 0, 0, 1000, 'h', 0}}, 2, 1, 1448, 0},
        {"its second segment is held on its own", "spoiled by 2 bare at 500", {{0, 0, 0, 100, 'h', 0}, {200, 0, 0, 400, 'x', 0}, {100, 0, 0, 400, 'h', 0}}, 3, 0, 1448, 0},
        {"covered as far as one of its segments", "spoiled by 1 bare at 400", {{300, 0, 0, 400, 'x', 0}, {0, 0, 0, 400, 'h', 0}}, 2, 1, 200, 0},
        {"each of its segments is held", "plays, 1000 bytes", {{200, 0, 0, 400, 'h', 0}, {600, 0, 0, 400, 'h', 0}, {0, 0, 0, 200, 'h', 0}}, 3, 1, 200, 0},
        {"999999 ahead is kept", "spoiled by 1 at 999999", {{0, 999999, 0, 100, 'x', 0}}, 1, 0, 1448, 0},
        {"1000000 ahead is dropped", "plays, 0 bytes", {{0, 1000000, 0, 100, 'x', 0}}, 1, 0, 1448, 0},
        {"one tick newer is no newer", "plays, 100 bytes", {{0, 0, 1, 100, 'h', 0}}, 1, 0, 1448, 0},
        {"two ticks newer drops the hello after it", "spoiled by 1 at 100", {{0, 0, 2, 100, 'h', 0}}, 1, 0, 1448, 0},
        {"one tick older is taken", "spoiled by 1 at 0", {{0, 0, -1, 100, 'x', 0}}, 1, 0, 1448, 0},
        {"two ticks older is dropped", "plays, 0 bytes", {{0, 0, -2, 100, 'x', 0}}, 1, 0, 1448, 0},
        {"a newer one that ends where the hello starts", "spoiled by 1 at 0", {{0, -100, 2, 100, 'x', 0}}, 1, 0, 1448, 0},
        {"a newer one that ends a byte before it", "plays, 0 bytes", {{0, -101, 2, 100, 'x', 0}}, 1, 0, 1448, 0},
        {"one as old that ends where the hello starts", "plays, 0 bytes", {{0, -100, 0, 100, 'x', 0}}, 1, 0, 1448, 0},
        {"older than now, newer than the connect", "spoiled by 1 at 0", {{0, 0, -1000, 100, 'x', 0}}, 1, 0, 1448, 999},
        {"older than the connect", "plays, 0 bytes", {{0, 0, -1000, 100, 'x', 0}}, 1, 0, 1448, 998},
        {"older than what came just before it", "plays, 100 bytes", {{0, 0, 0, 100, 'h', 0}, {0, 0, -5, 200, 'x', 0}}, 2, 0, 1448, 900000},
        {"the start of the hello has not come yet", "spoiled by 2 at 0", {{100, 0, 0, 100, 'h', 0}, {0, 0, -5, 200, 'x', 0}}, 2, 0, 1448, 900000},
        {"as old as a decoy the server took", "spoiled by 2 at 100", {{0, 0, -5, 100, 'h', 0}, {0, 0, -5, 200, 'x', 0}}, 2, 0, 1448, 900000},
        {"a decoy that ends where the hello starts is seen", "plays, 0 bytes", {{0, -100, -500, 100, 'x', 0}, {0, 0, -1000, 100, 'x', 0}}, 2, 0, 1448, 900000},
        {"a segment past the start of the hello is not seen", "spoiled by 3 at 200", {{0, 0, -1000, 100, 'h', 0}, {100, 0, -10, 100, 'h', 0}, {0, 0, -100, 300, 'x', 0}}, 3, 0, 1448, 900000},
        {"what the server saw never goes back", "plays, 100 bytes", {{0, 0, 0, 100, 'h', 0}, {0, 0, -1, 100, 'h', 0}, {0, 0, -2, 200, 'x', 0}}, 3, 0, 1448, 900000},
        {"a digest protects at any time", "plays, 0 bytes", {{0, 0, -5, 100, 'x', 1}}, 1, 0, 1448, 900000},
        {"a sequence protects at any time", "plays, 0 bytes", {{0, -5000, -5, 100, 'x', 0}}, 1, 0, 1448, 900000},
    };
    for (size_t i = 0; i < sizeof row / sizeof *row; i++)
        check_str(row[i].what, row[i].want, taken(row[i].p, row[i].n, row[i].dropped, row[i].mss, row[i].waited));
}

static const char *odd_taken(int before, int ts_ok, char byte, struct dsy_pkt k) {
    static struct dsy_plan pl;
    static uint8_t hello[1000];
    const struct dsy_hello h = {.b = hello, .n = sizeof hello, .end = sizeof hello};
    memset(hello, 'h', sizeof hello);
    memset(&pl, 0, sizeof pl);
    memset(pl.buf, 'h', 1000);
    memset(pl.buf + 1000, 'x', 100);
    if (before) pl.pkt[pl.n++] = (struct dsy_pkt){.len = 100, .rep = 1};
    k.off += (uint32_t)before;
    k.len = 100;
    k.data = byte == 'h' ? 0 : 1000;
    k.rep = 1;
    pl.pkt[pl.n++] = k;
    dsy_plan_deliver(&pl, &h, 1448, ts_ok, 0, &got);
    return got.skip == DSY_SKIP_SPOILED ? "read" : got.skip ? "?" : "dropped";
}

static void which_odd_frames_the_server_drops(void) {
    enum { FIN = 1, SYN = 2, PSH = 8, ACK = 16, URG = 32 };
    static const struct {
        const char *what;
        struct dsy_pkt k;
        const char *first, *later, *no_ts;
    } row[] = {
        {"a plain decoy", {0}, "read", "read", "read"},
        {"a wrong checksum", {.odd = {.badsum = 1}}, "dropped", "dropped", "dropped"},
        {"SYN", {.odd = {.set = SYN}}, "dropped", "dropped", "dropped"},
        {"SYN without ACK", {.odd = {.set = SYN, .unset = ACK}}, "dropped", "dropped", "dropped"},
        {"no ACK", {.odd = {.unset = ACK}}, "dropped", "dropped", "dropped"},
        {"ACK taken away and given back", {.odd = {.set = ACK, .unset = ACK}}, "read", "read", "read"},
        {"SYN taken away and given", {.odd = {.set = SYN, .unset = SYN}}, "dropped", "dropped", "dropped"},
        {"SYN taken away", {.odd = {.unset = SYN}}, "read", "read", "read"},
        {"no PSH, URG", {.odd = {.set = URG, .unset = PSH}}, "read", "read", "read"},
        {"FIN", {.odd = {.set = FIN}}, "read", "read", "read"},
        {"63 hops", {.odd = {.ttl = 63}}, "dropped", "dropped", "dropped"},
        {"64 hops", {.odd = {.ttl = 64}}, "read", "read", "read"},
        {"an ACK of what was not sent", {.odd = {.ack = 1}}, "dropped", "dropped", "dropped"},
        {"an ACK one byte old", {.odd = {.ack = -1}}, "read", "read", "read"},
        {"an ACK 65536 old", {.odd = {.ack = -65536}, .ts_up = 1}, "read", "read", "read"},
        {"an ACK 65537 old", {.odd = {.ack = -65537}, .ts_up = 1}, "dropped", "dropped", "read"},
        {"an ACK 65537 old, timestamps in their usual place", {.odd = {.ack = -65537}}, "dropped", "read", "read"},
        {"the same, next to a digest", {.odd = {.ack = -65537}, .md5 = 1}, "dropped", "dropped", "dropped"},
    };
    for (size_t i = 0; i < sizeof row / sizeof *row; i++) {
        char w[120];
        snprintf(w, sizeof w, "%s: ahead of the hello", row[i].what);
        check_str(w, row[i].first, odd_taken(0, 1, 'x', row[i].k));
        snprintf(w, sizeof w, "%s: after a part of it", row[i].what);
        check_str(w, row[i].later, odd_taken(100, 1, 'x', row[i].k));
        snprintf(w, sizeof w, "%s: after a part of it, no timestamps", row[i].what);
        check_str(w, row[i].no_ts, odd_taken(100, 0, 'x', row[i].k));
    }
    check_str("an ACK 65537 old ahead of the hello, no timestamps", "dropped", odd_taken(0, 0, 'x', (struct dsy_pkt){.odd = {.ack = -65537}}));
    check("an odd decoy is not a bare piece", 0, (odd_taken(0, 1, 'x', (struct dsy_pkt){.odd = {.ack = -1}}), got.bare));
}

static void odd_frames_of_the_same_bytes(void) {
    enum { SYN = 2, PSH = 8, ACK = 16, URG = 32 };
    static const struct {
        const char *what, *want;
        int before;
        char byte;
        struct dsy_pkt k;
    } row[] = {
        {"PSH and the hello's own bytes", "dropped", 0, 'h', {.odd = {.set = PSH}}},
        {"an ACK one byte old: some servers take it, some do not", "read", 0, 'h', {.odd = {.ack = -1}}},
        {"an ACK 65536 old, the same", "read", 100, 'h', {.odd = {.ack = -65536}, .ts_up = 1}},
        {"an ACK one byte old ahead of its place", "read", 0, 'h', {.off = 50, .odd = {.ack = -1}}},
        {"an ACK one byte old over what is read already", "dropped", 100, 'x', {.off = (uint32_t)-100, .odd = {.ack = -1}}},
        {"an ACK one byte old past what is read already", "read", 100, 'h', {.off = (uint32_t)-99, .odd = {.ack = -1}}},
        {"an ACK 65537 old next to what is read", "read", 100, 'h', {.odd = {.ack = -65537}}},
        {"the same with a newer timestamp", "read", 100, 'h', {.ts_delta = 100000, .odd = {.ack = -65537}}},
        {"an ACK 65537 old that starts inside what is read", "dropped", 100, 'x', {.off = (uint32_t)-50, .odd = {.ack = -65537}}},
        {"an ACK 65537 old past a gap", "dropped", 100, 'x', {.off = 50, .odd = {.ack = -65537}}},
        {"URG takes a byte out", "read", 0, 'h', {.odd = {.set = URG}}},
        {"URG and ACK", "read", 100, 'h', {.odd = {.set = URG | ACK, .unset = URG}}},
        {"URG taken away", "dropped", 0, 'h', {.odd = {.unset = URG}}},
        {"URG next to a digest", "dropped", 0, 'x', {.odd = {.set = URG}, .md5 = 1}},
        {"URG next to SYN", "dropped", 0, 'x', {.odd = {.set = URG | SYN}}},
        {"URG far ahead of the window", "dropped", 0, 'x', {.seq_delta = 1000000, .odd = {.set = URG}}},
    };
    for (size_t i = 0; i < sizeof row / sizeof *row; i++)
        check_str(row[i].what, row[i].want, odd_taken(row[i].before, 1, row[i].byte, row[i].k));
}

static void odd_fields_are_only_on_decoys(void) {
    static const char *const text[] = {"hostfakesplit:midhost=midsld:disorder_after:", "fakedsplit:pos=midsld:", "fakeddisorder:pos=midsld:seqovl=1:"};
    static const int decoys[] = {2, 4, 4}, real[] = {5, 2, 2};
    struct dsy_hello h = fixture();
    static struct dsy_plan pl;
    for (int i = 0; i < 3; i++) {
        char line[200];
        struct dsy_user u;
        int odd = 0, plain = 0, spread = 0;
        snprintf(line, sizeof line, "--lua-desync=%sbadsum:tcp_ack=-66000:tcp_flags_set=SYN,ECE:tcp_flags_unset=ACK,PSH:ip_ttl=7", text[i]);
        check(text[i], 0, dsy_user_parse(line, &u));
        dsy_plan_build(&h, &u.prof, &pl);
        for (int k = 0; k < pl.n; k++) {
            const struct dsy_odd *o = &pl.pkt[k].odd;
            int all = o->badsum && o->ack == -66000 && o->set == 0x42 && o->unset == 0x18 && o->ttl == 7;
            int none = !o->badsum && !o->ack && !o->set && !o->unset && !o->ttl;
            odd += all;
            plain += none;
            spread += !all && !none;
        }
        check("odd_fields_are_only_on_decoys: decoys", decoys[i], odd);
        check("odd_fields_are_only_on_decoys: real pieces", real[i], plain);
        check("odd_fields_are_only_on_decoys: half of them", 0, spread);
    }
}

static void frames_over_the_cap_are_skipped(void) {
    static struct dsy_plan pl;
    memset(&pl, 0, sizeof pl);
    pl.n = 2;
    pl.pkt[0] = (struct dsy_pkt){.len = 101, .rep = 100};
    pl.pkt[1] = (struct dsy_pkt){.len = 0, .rep = 100};
    check("frames_over_the_cap_are_skipped: 300 frames", 1, fits(&pl, 100));
    pl.pkt[1].rep = 101;
    check("frames_over_the_cap_are_skipped: 301 frames", 0, fits(&pl, 100));
    check("frames_over_the_cap_are_skipped: 201 frames of a larger segment", 1, fits(&pl, 101));
    pl.pkt[0] = (struct dsy_pkt){.len = 1024, .rep = 128};
    pl.pkt[1] = (struct dsy_pkt){.len = 0, .rep = 1};
    check("frames_over_the_cap_are_skipped: 131072 bytes", 1, fits(&pl, 1460));
    pl.pkt[1].len = 1;
    check("frames_over_the_cap_are_skipped: 131073 bytes", 0, fits(&pl, 1460));
    pl.pkt[0].md5 = 1;
    pl.pkt[0].rep = 1;
    check("frames_over_the_cap_are_skipped: no room for data", 0, fits(&pl, 20));
    check("frames_over_the_cap_are_skipped: a byte of room, 1025 frames", 0, fits(&pl, 21));
    pl.pkt[0].len = 200;
    check("frames_over_the_cap_are_skipped: a byte of room, 201 frames", 1, fits(&pl, 21));
}

struct painted {
    uint8_t *b;
    size_t n;
    const uint8_t *hello;
    size_t hn;
    struct dsy_profile p;
    int rc, err;
};

static void *play_on_stack(void *arg) {
    struct painted *t = arg;
    t->rc = dsy_play(-1, 0, &(struct dsy_dialed){0}, t->hello, t->hn, &t->p);
    t->err = errno;
    return NULL;
}

static void heaviest_strategy_on_an_8192_byte_hello(void) {
    static struct painted t;
    struct dsy_stage f = stage(DSY_FAKE, "reasm_data", ""), m = stage(DSY_MULTISPLIT, "", "1,midsld");
    uint8_t *big = padded(8192), *over = padded(8193);
    pthread_attr_t a;
    pthread_t th;
    size_t low = 0;
    f.tcp_md5 = 1;
    t.p.nstages = 4;
    t.p.stage[0] = t.p.stage[1] = t.p.stage[2] = f;
    t.p.stage[3] = m;
    t.hello = big;
    t.hn = 8192;
    t.n = 128 * 1024;
    if (posix_memalign((void **)&t.b, 65536, t.n)) return;
    memset(t.b, 0xa5, t.n);
    pthread_attr_init(&a);
    pthread_attr_setstack(&a, t.b, t.n);
    if (pthread_create(&th, &a, play_on_stack, &t) == 0) pthread_join(th, NULL);
    while (low < t.n && t.b[low] == 0xa5) low++;
    printf("     stack of a play: %zu bytes, plan %zu bytes on the heap\n", t.n - low, sizeof(struct dsy_plan));
    check("heaviest_strategy_on_an_8192_byte_hello: planned, then the bad socket", -1, t.rc);
    check("heaviest_strategy_on_an_8192_byte_hello: errno", EBADF, t.err);
    check("heaviest_strategy_on_an_8192_byte_hello: under 24 KB of stack", 1, t.n - low < 24 * 1024);
    check("a hello over 8192 bytes is a skip", DSY_ESKIP, dsy_play(-1, 0, &(struct dsy_dialed){0}, over, 8193, &t.p));
    t.p.nstages = 5;
    t.p.stage[3] = f;
    t.p.stage[4] = m;
    check("overflow_is_a_skip_not_a_loss", DSY_ESKIP, dsy_play(-1, 0, &(struct dsy_dialed){0}, big, 8192, &t.p));
    check("overflow_is_a_skip_not_a_loss: the callers' test", 1, dsy_play_skipped(DSY_ESKIP));
    check("overflow_is_a_skip_not_a_loss: a failure is none", 0, dsy_play_skipped(-1));
    check("overflow_is_a_skip_not_a_loss: a play is none", 0, dsy_play_skipped(0));
    check("overflow_is_a_skip_not_a_loss: no timestamps", 1, dsy_play_skipped(DSY_ENOTS));
    check("overflow_is_a_skip_not_a_loss: no name", 1, dsy_play_skipped(DSY_ENOHOST));
    pthread_attr_destroy(&a);
    free(t.b);
    free(big);
    free(over);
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
    int rc = dsy_play(c, 0, &(struct dsy_dialed){.connected = dsy_clock(c)}, hello, hn, &p);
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

static struct dsy_profile user_profile(const char *text) {
    static struct dsy_user u;
    memset(&u, 0, sizeof u);
    if (dsy_user_parse(text, &u) != 0) memset(&u, 0, sizeof u);
    return u.prof;
}

static void silver_18_warms_and_plays_the_disorder_alone_after_it(void) {
    struct dsy_hello h = fixture();
    struct dsy_profile p = golden(63), w, q = user_profile("--lua-desync=multidisorder:pos=1,midsld");
    static struct dsy_plan a, b;
    check("silver:18 warms", 1, dsy_warms(&p));
    struct dsy_profile s17 = golden(62), g1 = golden(1), cold = user_profile("--lua-desync=wssize:wsize=1:scale=1 --lua-desync=multisplit:pos=1");
    check("silver:17 does not", 0, dsy_warms(&s17));
    check("golden:1 does not", 0, dsy_warms(&g1));
    check("wssize without warm does not", 0, dsy_warms(&cold));
    dsy_warmed(&p, &w);
    check("one stage is left", 1, w.nstages);
    check("it is the disorder", DSY_MULTIDISORDER, w.stage[0].kind);
    check("the number stays", 63, w.number);
    check("the warmed one builds", 0, dsy_plan_build(&h, &w, &a));
    check("the parsed one builds", 0, dsy_plan_build(&h, &q, &b));
    check("three parts", 3, a.n);
    check("the same packets", b.n, a.n);
    check("the same bytes used", (long)b.used, (long)a.used);
    check("the same dropping", b.dropped, a.dropped);
    check_mem("the same descriptions", b.pkt, a.pkt, (size_t)b.n * sizeof *b.pkt);
    check_mem("the same payloads", b.buf, a.buf, b.used);
}

static void a_warmed_profile_with_no_stage_left_is_the_plain_hello(void) {
    struct dsy_hello h = fixture();
    struct dsy_profile p = user_profile("--lua-desync=wssize:wsize=1:scale=1:warm"), w;
    static struct dsy_plan pl;
    check("it warms", 1, dsy_warms(&p));
    dsy_warmed(&p, &w);
    check("no stage is left", 0, w.nstages);
    check("it builds", 0, dsy_plan_build(&h, &w, &pl));
    check("nothing is cut", 0, pl.n);
    check("nothing is dropped", 0, pl.dropped);
    check("nothing is skipped", 0, pl.skip);
}

static void warming_keeps_the_other_stages_in_order(void) {
    struct dsy_profile p = user_profile("--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000 --lua-desync=wssize:wsize=1:warm --lua-desync=multisplit:pos=1"), w;
    struct dsy_profile plain = user_profile("--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000 --lua-desync=multisplit:pos=1"), same;
    dsy_warmed(&p, &w);
    check("two stages are left", 2, w.nstages);
    check("the fake comes first", DSY_FAKE, w.stage[0].kind);
    check("the split follows", DSY_MULTISPLIT, w.stage[1].kind);
    check_mem("they are the stages as they were", &p.stage[0], &w.stage[0], sizeof w.stage[0]);
    dsy_warmed(&plain, &same);
    check("a profile without a handshake stage keeps its count", plain.nstages, same.nstages);
    check_mem("and its stages", plain.stage, same.stage, sizeof plain.stage);
}

int main(void) {
    silver_18_warms_and_plays_the_disorder_alone_after_it();
    a_warmed_profile_with_no_stage_left_is_the_plain_hello();
    warming_keeps_the_other_stages_in_order();
    profile_1_plan();
    profile_6_plan();
    profile_14_plan();
    profile_21_plan();
    profile_23_plan();
    profile_22_plan_ts();
    a_hello_without_a_name_skips_hostfakesplit();
    repeats_in_place();
    hostfakesplit_repeats_fakes_only();
    multisplit_real_carries_stage_fooling();
    disorder_overlap_only_below_first_cut();
    multisplit_overlap_on_first_part();
    seqovl_marker_on_disorder();
    pattern_repeats_to_the_length();
    hello_blob_of_a_split_keeps_its_own_name();
    split_shapes();
    fake_parts_go_on_with_one_pattern();
    stage_after_a_split_runs();
    cutless_stage_does_not_drop();
    a_random_blob_is_drawn_once();
    decoy_template_longer_than_host();
    decoy_skips_record_header();
    decoy_prefix_is_random();
    plan_reused();
    buffer_bound();
    packet_bound();
    what_the_server_reads();
    which_odd_frames_the_server_drops();
    odd_frames_of_the_same_bytes();
    odd_fields_are_only_on_decoys();
    frames_over_the_cap_are_skipped();
    heaviest_strategy_on_an_8192_byte_hello();
    stalled_play_gives_up_after_one_send_timeout();
    return unit_done("dsyplanmatch");
}
