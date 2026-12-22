#include <stdint.h>
#include <string.h>
#include "unit.h"
#include "../src/desync/dsygolden.h"
#include "../src/desync/dsyuser.h"

static struct dsy_profile get(int n) {
    struct dsy_profile p;
    memset(&p, 0xa5, sizeof p);
    if (dsy_golden(n, &p) != 0) memset(&p, 0, sizeof p);
    return p;
}

static void golden_rows_1_to_45_and_range_ends_at_61(void) {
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
    check("62 refused", -1, dsy_golden(62, &p));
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
    check("p1 s1 seqovl", 0, p.stage[1].seqovl);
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
    check("p21 s1 seqovl", 1, p.stage[1].seqovl);
    check("p21 s0 seqovl", 0, p.stage[0].seqovl);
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
#define MS7 "--lua-desync=multisplit:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1"

static const struct {
    const char *stage0, *stage1, *init;
} silver[16] = {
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
};
static const int silver_family[16] = {6, 7, 9, 10, 6, 7, 9, 10, 6, 7, 9, 10, 6, 7, 9, 10};

static void silver_rows_are_the_chosen_numbers(void) {
    int bad = 0, fam = 0, stages = 0;
    for (int i = 0; i < 16; i++) {
        struct dsy_profile p, want;
        char a[512], b[512];
        memset(&want, 0, sizeof want);
        if (dsy_parse_stage(silver[i].stage0, silver[i].init, &want.stage[0])) bad++;
        want.nstages = 1;
        if (silver[i].stage1) {
            if (dsy_parse_stage(silver[i].stage1, silver[i].init, &want.stage[1])) bad++;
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
    check("silver rows 46..61 equal the chosen catalogue rows", 0, bad);
    check("silver rows follow families 6 7 9 10 in turn", 0, fam);
    check("silver rows carry their stage counts", 0, stages);
    check("silver count", 16, DSY_SILVER_N);
    check("builtin count", 61, DSY_BUILTIN_N);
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

static void built_in_idents_stay(void) {
    uint64_t h = 0xcbf29ce484222325ULL;
    for (int n = 1; n <= DSY_BUILTIN_N; n++) {
        struct dsy_profile p = get(n);
        uint64_t id = dsy_profile_ident(&p);
        for (int k = 0; k < 8; k++) h = (h ^ (uint8_t)(id >> (8 * k))) * 0x100000001b3ULL;
    }
    check("the 61 idents are the released ones", 1, h == 0x668055bf1c8f2144ULL);
}

static void a_number_over_the_range_is_refused(void) {
    static const char *const v[] = {"2147483648", "-2147483648", "-2147483649", "99999999999", "-99999999999", "99999999999999"};
    struct dsy_stage s;
    char arg[80];
    for (size_t i = 0; i < sizeof v / sizeof *v; i++) {
        snprintf(arg, sizeof arg, "--lua-desync=fake:blob=fake_default_tls:tcp_seq=%s", v[i]);
        check(arg, -1, dsy_parse_stage(arg, NULL, &s));
    }
    check("the last one in range", 0, dsy_parse_stage("--lua-desync=fake:blob=fake_default_tls:tcp_seq=2147483647", NULL, &s));
    check("its value", 2147483647, s.tcp_seq);
}

int main(void) {
    golden_rows_1_to_45_and_range_ends_at_61();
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
    built_in_idents_stay();
    a_number_over_the_range_is_refused();
    return unit_done("dsygoldenmatch");
}
