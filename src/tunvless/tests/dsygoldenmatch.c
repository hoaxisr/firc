#include <stdint.h>
#include <string.h>
#include "unit.h"
#include "dsy-stage.h"
#include "../src/desync/dsygolden.h"
#include "../src/desync/dsyuser.h"

static struct dsy_profile get(int n) {
    struct dsy_profile p;
    memset(&p, 0xa5, sizeof p);
    if (dsy_golden(n, &p) != 0) memset(&p, 0, sizeof p);
    return p;
}

static void golden_rows_1_to_45_and_range_ends_at_65(void) {
    struct dsy_profile p;
    int ok = 1, fam = 1;
    for (int n = 1; n <= 45; n++) {
        memset(&p, 0, sizeof p);
        if (dsy_golden(n, &p) != 0 || p.number != n) ok = 0;
        if (p.family < 1 || p.family > 5) fam = 0;
    }
    check("1..45 compile with their number", 1, ok);
    check("1..45 carry a family in 1..5", 1, fam);
    check("0 refused", -1, dsy_golden(0, &p));
    check("66 refused", -1, dsy_golden(66, &p));
    check("-1 refused", -1, dsy_golden(-1, &p));
}

static void profile_1(void) {
    struct dsy_profile p = get(1);
    check("p1 stages", 2, p.nstages);
    check("p1 s0 kind", DSY_FAKE, p.stage[0].kind);
    check_str("p1 s0 blob", "fake_default_tls", p.stage[0].blob);
    check_str("p1 s0 sni", "", p.stage[0].sni);
    check_str("p1 s0 pos", "", p.stage[0].pos);
    check("p1 s0 ts", -1000, p.stage[0].tcp_ts);
    check("p1 s0 seq", 0, p.stage[0].tcp_seq);
    check("p1 s0 md5", 0, p.stage[0].tcp_md5);
    check("p1 s0 repeats", 1, p.stage[0].repeats);
    check("p1 s1 kind", DSY_MULTISPLIT, p.stage[1].kind);
    check_str("p1 s1 pos", "1,midsld", p.stage[1].pos);
    check_str("p1 s1 blob", "", p.stage[1].blob);
    check("p1 s1 ts", 0, p.stage[1].tcp_ts);
    check("p1 s1 nodrop", 0, p.stage[1].nodrop);
    check_str("p1 s1 seqovl", "", p.stage[1].seqovl);
    check("p1 s1 repeats", 0, p.stage[1].repeats);
}

static void profile_2_and_3_positions(void) {
    struct dsy_profile p = get(2);
    check_str("p2 s1 pos", "1,midsld,1220", p.stage[1].pos);
    p = get(3);
    check_str("p3 s1 pos", "1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1", p.stage[1].pos);
}

static void profile_4_to_11_initializer_sni(void) {
    struct dsy_profile p = get(4);
    check_str("p4 blob", "fake_default_tls", p.stage[0].blob);
    check_str("p4 sni", "dl.google.com", p.stage[0].sni);
    check("p4 ts", -1000, p.stage[0].tcp_ts);
    p = get(7);
    check_str("p7 sni", "open.spotify.com", p.stage[0].sni);
    p = get(10);
    check_str("p10 sni", "open.spotify.com", p.stage[0].sni);
    check("p10 seq", 1000000, p.stage[0].tcp_seq);
    check("p10 ts", 0, p.stage[0].tcp_ts);
    p = get(11);
    check_str("p11 sni", "dl.google.com", p.stage[0].sni);
    check_str("p11 s1 sni", "", p.stage[1].sni);
}

static void profile_6(void) {
    struct dsy_profile p = get(6);
    check("p6 stages", 2, p.nstages);
    check("p6 s0 kind", DSY_FAKE, p.stage[0].kind);
    check_str("p6 s0 blob", "fake_default_tls", p.stage[0].blob);
    check_str("p6 s0 sni", "dl.google.com", p.stage[0].sni);
    check("p6 s0 seq", 1000000, p.stage[0].tcp_seq);
    check("p6 s0 ts", 0, p.stage[0].tcp_ts);
    check("p6 s0 repeats", 1, p.stage[0].repeats);
    check_str("p6 s1 pos", "1,midsld", p.stage[1].pos);
}

static void profile_12_both_fooling_keys(void) {
    struct dsy_profile p = get(12);
    check_str("p12 blob", "fake_default_tls", p.stage[0].blob);
    check_str("p12 sni", "", p.stage[0].sni);
    check("p12 ts", -1000, p.stage[0].tcp_ts);
    check("p12 seq", 1000000, p.stage[0].tcp_seq);
}

static void profile_14(void) {
    struct dsy_profile p = get(14);
    check("p14 stages", 2, p.nstages);
    check("p14 s0 kind", DSY_MULTISPLIT, p.stage[0].kind);
    check_str("p14 s0 blob", "fake_default_tls", p.stage[0].blob);
    check("p14 s0 ts", -1000, p.stage[0].tcp_ts);
    check_str("p14 s0 pos", "2", p.stage[0].pos);
    check("p14 s0 nodrop", 1, p.stage[0].nodrop);
    check("p14 s0 repeats", 1, p.stage[0].repeats);
    check("p14 s1 kind", DSY_MULTISPLIT, p.stage[1].kind);
    check_str("p14 s1 pos", "1,midsld", p.stage[1].pos);
    check("p14 s1 nodrop", 0, p.stage[1].nodrop);
    check_str("p14 s1 blob", "", p.stage[1].blob);
}

static void profile_17_and_18_pattern_in_multisplit(void) {
    struct dsy_profile p = get(17);
    check("p17 s0 kind", DSY_MULTISPLIT, p.stage[0].kind);
    check_str("p17 s0 blob", "fake_default_tls", p.stage[0].blob);
    check_str("p17 s0 sni", "dl.google.com", p.stage[0].sni);
    check("p17 s0 nodrop", 1, p.stage[0].nodrop);
    p = get(18);
    check_str("p18 s0 sni", "open.spotify.com", p.stage[0].sni);
    check_str("p18 s0 pos", "2", p.stage[0].pos);
}

static void profile_21(void) {
    struct dsy_profile p = get(21);
    check("p21 stages", 2, p.nstages);
    check("p21 s0 kind", DSY_FAKE, p.stage[0].kind);
    check("p21 s1 kind", DSY_MULTIDISORDER, p.stage[1].kind);
    check_str("p21 s1 pos", "2,midsld", p.stage[1].pos);
    check_str("p21 s1 seqovl", "1", p.stage[1].seqovl);
    check_str("p21 s0 seqovl", "", p.stage[0].seqovl);
}

static void profile_22_to_32_hostfakesplit(void) {
    struct dsy_profile p = get(22);
    check("p22 stages", 1, p.nstages);
    check("p22 kind", DSY_HOSTFAKESPLIT, p.stage[0].kind);
    check_str("p22 host", "google.com", p.stage[0].host);
    check("p22 ts", -1000, p.stage[0].tcp_ts);
    check("p22 md5", 0, p.stage[0].tcp_md5);
    check("p22 repeats", 1, p.stage[0].repeats);
    check_str("p22 blob", "", p.stage[0].blob);
    check_str("p22 pos", "", p.stage[0].pos);
    p = get(23);
    check("p23 stages", 1, p.nstages);
    check("p23 kind", DSY_HOSTFAKESPLIT, p.stage[0].kind);
    check_str("p23 host", "google.com", p.stage[0].host);
    check("p23 md5", 1, p.stage[0].tcp_md5);
    check("p23 ts", 0, p.stage[0].tcp_ts);
    check("p23 repeats", 1, p.stage[0].repeats);
    p = get(26);
    check_str("p26 host", "vk.com", p.stage[0].host);
    check("p26 md5", 1, p.stage[0].tcp_md5);
    p = get(24);
    check_str("p24 host", "4pda.to", p.stage[0].host);
    p = get(32);
    check_str("p32 host", "icloud.com", p.stage[0].host);
    check("p32 md5", 1, p.stage[0].tcp_md5);
}

static void profile_33_and_45(void) {
    struct dsy_profile p = get(33);
    check("p33 s0 kind", DSY_FAKE, p.stage[0].kind);
    check_str("p33 s0 blob", "reasm_data", p.stage[0].blob);
    check_str("p33 s0 sni", "google.com", p.stage[0].sni);
    check("p33 s0 ts", -1000, p.stage[0].tcp_ts);
    check_str("p33 s1 pos", "1,midsld", p.stage[1].pos);
    p = get(45);
    check("p45 stages", 2, p.nstages);
    check("p45 s0 kind", DSY_FAKE, p.stage[0].kind);
    check_str("p45 s0 blob", "reasm_data", p.stage[0].blob);
    check_str("p45 s0 sni", "www.microsoft.com", p.stage[0].sni);
    check("p45 s0 ts", -1000, p.stage[0].tcp_ts);
    check("p45 s0 repeats", 1, p.stage[0].repeats);
    check("p45 s1 kind", DSY_MULTISPLIT, p.stage[1].kind);
    check_str("p45 s1 pos", "1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1", p.stage[1].pos);
    p = get(41);
    check_str("p41 sni", "yandex.ru", p.stage[0].sni);
    p = get(44);
    check_str("p44 sni", "icloud.com", p.stage[0].sni);
}

static void families_follow_ranges(void) {
    int bad = 0;
    for (int n = 1; n <= 45; n++) {
        int want = n <= 13 ? 1 : n <= 20 ? 2 : n == 21 ? 3 : n <= 32 ? 4 : 5;
        if (get(n).family != want) bad++;
    }
    check("families follow ranges", 0, bad);
}

static void stage_counts_follow_families(void) {
    int bad = 0;
    for (int n = 1; n <= 45; n++) {
        int want = (n >= 22 && n <= 32) ? 1 : 2;
        if (get(n).nstages != want) bad++;
    }
    check("only hostfakesplit rows have one stage", 0, bad);
}

#define MAXRU "public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=max.ru'),'experimental TLS SNI failed')"
#define GOOG "public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=dl.google.com'),'experimental TLS SNI failed')"
#define MS1 "--lua-desync=multisplit:pos=1,midsld"
#define MS_D1 "--lua-desync=multidisorder:pos=1,midsld"
#define MS7 "--lua-desync=multisplit:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1"

static const struct {
    const char *stage0, *stage1, *init;
} silver[20] = {
    {"--lua-desync=fake:blob=public_tls_pattern:tcp_ts=-1000:repeats=1", MS1, MAXRU},
    {"--lua-desync=multisplit:blob=public_tls_pattern:tcp_seq=1000000:pos=2:nodrop:repeats=1", MS1, GOOG},
    {"--lua-desync=hostfakesplit:host=9e1ca.test:tcp_ts=-1000:repeats=1", NULL, NULL},
    {"--lua-desync=fake:blob=reasm_data:tls_mod=sni=9e1ca.test:tcp_ts=-1000:repeats=1", MS1, NULL},
    {"--lua-desync=fake:blob=public_tls_pattern:tcp_seq=1000000:repeats=1", MS1, MAXRU},
    {"--lua-desync=multisplit:blob=public_tls_pattern:tcp_seq=1000000:pos=2:nodrop:repeats=1", MS7, GOOG},
    {"--lua-desync=hostfakesplit:host=google.com:tcp_seq=1000000:repeats=1", NULL, NULL},
    {"--lua-desync=fake:blob=reasm_data:tls_mod=sni=9e1ca.test:tcp_ts=-1000:repeats=1", MS7, NULL},
    {"--lua-desync=fake:blob=public_tls_pattern:tcp_ts=-1000:repeats=1", MS7, MAXRU},
    {"--lua-desync=multisplit:blob=public_tls_pattern:tcp_ts=-1000:pos=2:nodrop:repeats=1", MS1, MAXRU},
    {"--lua-desync=hostfakesplit:host=9e1ca.test:tcp_seq=1000000:repeats=1", NULL, NULL},
    {"--lua-desync=fake:blob=reasm_data:tls_mod=sni=google.com:tcp_seq=1000000:repeats=1", MS1, NULL},
    {"--lua-desync=fake:blob=public_tls_pattern:tcp_seq=1000000:repeats=1", MS7, MAXRU},
    {"--lua-desync=multisplit:blob=public_tls_pattern:tcp_seq=1000000:pos=2:nodrop:repeats=1", MS1, MAXRU},
    {"--lua-desync=hostfakesplit:host=9e1ca.test:tcp_md5:repeats=1", NULL, NULL},
    {"--lua-desync=fake:blob=reasm_data:tls_mod=sni=9e1ca.test:tcp_seq=1000000:repeats=1", MS1, NULL},
    {"--lua-desync=oob:urp=midsld", NULL, NULL},
    {"--lua-desync=wssize:wsize=1:scale=1:warm", MS_D1, NULL},
    {"--lua-desync=fake:blob=zero64:tcp_ts=-600000:tcp_ts_up", MS_D1, NULL},
    {MS_D1, NULL, NULL},
};
static const int silver_family[20] = {6, 7, 9, 10, 6, 7, 9, 10, 6, 7, 9, 10, 6, 7, 9, 10, 11, 12, 13, 14};

static void silver_rows_are_the_chosen_numbers(void) {
    int bad = 0, fam = 0, stages = 0;
    for (int i = 0; i < 20; i++) {
        struct dsy_profile p, want;
        char a[512], b[512];
        memset(&want, 0, sizeof want);
        if (dsy_test_stage(silver[i].stage0, silver[i].init, &want.stage[0])) bad++;
        want.nstages = 1;
        if (silver[i].stage1) {
            if (dsy_test_stage(silver[i].stage1, silver[i].init, &want.stage[1])) bad++;
            want.nstages = 2;
        }
        if (dsy_golden(46 + i, &p) != 0 || p.number != 46 + i) {
            bad++;
            continue;
        }
        if (p.family != silver_family[i]) fam++;
        if (p.nstages != want.nstages) stages++;
        for (int k = 0; k < want.nstages && k < p.nstages; k++) {
            dsy_stage_canon(&want.stage[k], a, sizeof a);
            dsy_stage_canon(&p.stage[k], b, sizeof b);
            if (strcmp(a, b)) bad++;
        }
    }
    check("silver rows 46..65 equal the chosen catalogue rows", 0, bad);
    check("silver rows follow families 6 7 9 10 in turn, then 11 to 14", 0, fam);
    check("silver rows carry their stage counts", 0, stages);
    check("silver count", 20, DSY_SILVER_N);
    check("builtin count", 65, DSY_BUILTIN_N);
}

static void silver_rows_are_sane_and_unlike_golden(void) {
    uint64_t id[DSY_BUILTIN_N];
    int insane = 0, same = 0;
    for (int n = 1; n <= DSY_BUILTIN_N; n++) {
        struct dsy_profile p;
        char why[160];
        if (dsy_golden(n, &p) || dsy_profile_sane(&p, why, sizeof why)) insane++;
        id[n - 1] = dsy_profile_ident(&p);
    }
    for (int i = 0; i < DSY_BUILTIN_N; i++)
        for (int j = i + 1; j < DSY_BUILTIN_N; j++)
            if (id[i] == id[j]) same++;
    check("every built-in row is sane", 0, insane);
    check("no two built-in rows share an ident", 0, same);
}

static void on_disk_idents_of_built_ins(void) {
    static const uint64_t want[DSY_BUILTIN_N] = {
        0x0cf22beba9820a78ULL, 0xab99bfa38ec3672bULL, 0x2de129a3c48dacccULL, 0x7e05412ee2ea475aULL,
        0xbf081405c059cfaeULL, 0x1bc2501195bb8105ULL, 0x66476d85b8d2275fULL, 0xabf47ac8df883767ULL,
        0xd9e92f04063e64fcULL, 0x6d16b429575cc5c8ULL, 0x0e688ee5e22511d5ULL, 0x75dfae50864b566dULL,
        0x67949fcb777c65fdULL, 0xd97251fc2c04a4a3ULL, 0xba00766f56800d62ULL, 0xb627b79b95eb7b63ULL,
        0xad00eb021c4cdc31ULL, 0x41b7c9aaf345fc62ULL, 0x0a15f4d7d2524496ULL, 0x6e1e771a701d9d69ULL,
        0xfe60f69d9f4c7702ULL, 0x538021e9a852c0e2ULL, 0x25ec25385f18343bULL, 0x5e2cf8774c99aa42ULL,
        0xc88fac1468c05d3aULL, 0xe058079e1b7c5723ULL, 0x5eb23293ff703eadULL, 0xe36820c292e964f3ULL,
        0x1a5c2fda968c87bcULL, 0x2dd8ea7b16e3abcdULL, 0xfc0f14b27410c61cULL, 0xe32fb59366d64cc2ULL,
        0xff86a8a0f46f5ad4ULL, 0x8699e5bd9ee53720ULL, 0xb2a9037743e8afd6ULL, 0x8604082854896472ULL,
        0x01b1819c47b40088ULL, 0xbd043b195fd1429cULL, 0xc90d1f86e0237f3aULL, 0xa06821766504238eULL,
        0x36b633caa4fa2c2cULL, 0x70ba275c3023669aULL, 0x1c07bcbd0a5ac758ULL, 0xc1d627b927d4300bULL,
        0x0873d5ad5091076eULL, 0x94149a4a2af1a74dULL, 0x7d817ba95c636e72ULL, 0x6d7e67e35d5decf9ULL,
        0x97a6cf747398dfb1ULL, 0x98c7014aba3938aaULL, 0x9861e0ba908f46e6ULL, 0x7a0ce25d6beac955ULL,
        0xc9fd41736c0920d9ULL, 0x338e935ce45da15dULL, 0xe096721dae75d81cULL, 0x79a306ff43a4ba86ULL,
        0x0b2e1d574f423a7fULL, 0x78666863b35894feULL, 0xcc622cd63e6acc23ULL, 0xc45207316e7a6340ULL,
        0x4b8be7853d8afe56ULL, 0x26b19993ca32ab6cULL, 0x0aa78d9096d06b02ULL, 0x5048420b119a2323ULL,
        0x2401b23e7a05d406ULL,
    };
    int bad = 0;
    for (int n = 1; n <= DSY_BUILTIN_N; n++) {
        struct dsy_profile p = get(n);
        bad += dsy_profile_ident(&p) != want[n - 1];
    }
    check("on_disk_idents_of_built_ins", 0, bad);
}

static void repeats_reach_260(void) {
    struct dsy_stage s;
    check("260 repeats parse", 0, dsy_test_stage("--lua-desync=fake:blob=fake_default_tls:repeats=260", NULL, &s));
    check("260 repeats are kept whole", 260, s.repeats);
    check("261 repeats are refused", -1, dsy_test_stage("--lua-desync=fake:blob=fake_default_tls:repeats=261", NULL, &s));
}

static void third_stage_changes_the_ident(void) {
    struct dsy_profile p = get(1), q;
    char text[1200];
    size_t n;
    q = p;
    q.nstages = 3;
    dsy_test_stage("--lua-desync=multisplit:pos=7", NULL, &q.stage[2]);
    check("third_stage_changes_the_ident", 0, dsy_profile_ident(&p) == dsy_profile_ident(&q));
    p = q;
    dsy_test_stage("--lua-desync=multisplit:pos=8", NULL, &q.stage[2]);
    check("third_stage_changes_the_ident: its value too", 0, dsy_profile_ident(&p) == dsy_profile_ident(&q));
    n = dsy_profile_canon(&q, text, sizeof text);
    check("profile_text_shows_every_stage: length", (long)strlen(text), (long)n);
    check("profile_text_shows_every_stage: the last one", 1,
          strstr(text, "\nmultisplit:blob=:sni=:pos=8:host=:tcp_seq=0:tcp_ts=0:tcp_md5=0:nodrop=0:seqovl=0:repeats=1") != NULL);
    check("profile_text_shows_every_stage: the length without a buffer", (long)n, (long)dsy_profile_canon(&q, NULL, 0));
}

static void a_number_over_the_range_is_refused(void) {
    static const char *const v[] = {"2147483648", "-2147483648", "-2147483649", "99999999999", "-99999999999", "99999999999999"};
    struct dsy_stage s;
    char arg[80];
    for (size_t i = 0; i < sizeof v / sizeof *v; i++) {
        snprintf(arg, sizeof arg, "--lua-desync=fake:blob=fake_default_tls:tcp_seq=%s", v[i]);
        check(arg, -1, dsy_test_stage(arg, NULL, &s));
    }
    check("the last one in range", 0, dsy_test_stage("--lua-desync=fake:blob=fake_default_tls:tcp_seq=2147483647", NULL, &s));
    check("its value", 2147483647, s.tcp_seq);
}

int main(void) {
    golden_rows_1_to_45_and_range_ends_at_65();
    profile_1();
    profile_2_and_3_positions();
    profile_4_to_11_initializer_sni();
    profile_6();
    profile_12_both_fooling_keys();
    profile_14();
    profile_17_and_18_pattern_in_multisplit();
    profile_21();
    profile_22_to_32_hostfakesplit();
    profile_33_and_45();
    families_follow_ranges();
    stage_counts_follow_families();
    silver_rows_are_the_chosen_numbers();
    silver_rows_are_sane_and_unlike_golden();
    on_disk_idents_of_built_ins();
    repeats_reach_260();
    third_stage_changes_the_ident();
    a_number_over_the_range_is_refused();
    return unit_done("dsygoldenmatch");
}
