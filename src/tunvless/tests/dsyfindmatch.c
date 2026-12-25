#include <malloc.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "unit.h"
#include "../src/desync/dsyblob.h"
#include "../src/desync/dsyfind.h"

enum { MAX_TEXTS = 4096, MAX_PLAYS = 20000, WAITS = 8 };

#define D "--lua-desync="

static uint32_t g_family[MAX_TEXTS];
static uint64_t g_ident[MAX_TEXTS];
static uint8_t g_proto[MAX_TEXTS];
static char *g_text[MAX_TEXTS];
static size_t g_n;

static void forget(void) {
    for (size_t i = 0; i < g_n; i++) free(g_text[i]);
    g_n = 0;
}

static size_t walk(enum dsyf_set set) {
    struct dsyf *f = dsyf_open(set);
    struct dsy_user u;
    char text[DSYF_TEXT_MAX + 1];
    forget();
    while (f && g_n < MAX_TEXTS && dsyf_next(f, text, sizeof text, &u, &g_family[g_n])) {
        g_ident[g_n] = u.ident;
        g_proto[g_n] = u.prof.proto;
        g_text[g_n++] = strdup(text);
    }
    dsyf_close(f);
    return g_n;
}

static long total(enum dsyf_set set) {
    struct dsyf *f = dsyf_open(set);
    long n = f ? (long)dsyf_total(f) : -1;
    dsyf_close(f);
    return n;
}

static size_t find_text(const char *text) {
    size_t i = 0;
    while (i < g_n && strcmp(g_text[i], text)) i++;
    return i;
}

static size_t families(void) {
    static uint8_t seen[MAX_TEXTS];
    size_t n = 0;
    memset(seen, 0, sizeof seen);
    for (size_t i = 0; i < g_n; i++)
        if (g_family[i] < MAX_TEXTS && !seen[g_family[i]]++) n++;
    return n;
}

static const char *const urgent[] = {"--in-range=-s1 --lua-desync=oob:urp=midsld", "--in-range=-s1 --lua-desync=oob:urp=b"};

static void the_urgent_byte_comes_first(void) {
    for (int set = DSYF_QUICK; set <= DSYF_FULL; set++) {
        walk((enum dsyf_set)set);
        check_str("the_urgent_byte_comes_first", urgent[0], g_text[0]);
        check_str("the_urgent_byte_comes_first: then its other place", urgent[1], g_text[1]);
        check("the_urgent_byte_comes_first: the same family", 1, g_family[1] == g_family[0]);
    }
}

static void raw_sets_equal_the_generators(void) {
    static const struct {
        const char *name;
        enum dsyf_set set;
        long n;
        uint64_t sum;
    } want[] = {{"raw_sets_equal_the_generators: quick", DSYF_QUICK, 378, 0x769a9ff0cdd34aa7},
                {"raw_sets_equal_the_generators: full", DSYF_FULL, 3214, 0x42c7c0814c21b8d7}};
    for (int i = 0; i < 2; i++) {
        struct dsyf *f = dsyf_open(want[i].set);
        char text[DSYF_TEXT_MAX + 1];
        uint64_t sum = 0;
        long n = 0;
        for (int k = 0; k < 2; k++) check_str(want[i].name, urgent[k], f && dsyf_raw_next(f, text, sizeof text) ? text : "");
        while (f && n < MAX_PLAYS && dsyf_raw_next(f, text, sizeof text)) {
            uint64_t h = 0xcbf29ce484222325;
            for (const char *p = text; *p; p++) h = (h ^ (uint8_t)*p) * 0x100000001b3;
            sum ^= h;
            n++;
        }
        dsyf_close(f);
        check(want[i].name, want[i].n, n);
        check(want[i].name, 1, sum == want[i].sum);
    }
}

static void raw_full_begins_with_quick(void) {
    struct dsyf *q = dsyf_open(DSYF_QUICK), *f = dsyf_open(DSYF_FULL);
    char a[DSYF_TEXT_MAX + 1], b[DSYF_TEXT_MAX + 1];
    int same = 0;
    while (q && f && dsyf_raw_next(q, a, sizeof a) && dsyf_raw_next(f, b, sizeof b)) same += !strcmp(a, b);
    check("raw_full_begins_with_quick", 380, same);
    dsyf_close(q);
    dsyf_close(f);
}

static void no_ident_comes_twice(void) {
    static const enum dsyf_set set[] = {DSYF_FULL, DSYF_QUIC};
    static const size_t least[] = {1000, 90};
    for (int s = 0; s < 2; s++) {
        int twice = 0;
        walk(set[s]);
        for (size_t i = 0; i < g_n; i++)
            for (size_t k = 0; k < i; k++) twice += g_ident[i] == g_ident[k];
        check("no_ident_comes_twice: there are texts", 1, g_n > least[s]);
        check("no_ident_comes_twice", 0, twice);
    }
}

static void total_is_what_next_gives(void) {
    check("total_is_what_next_gives: quick", (long)walk(DSYF_QUICK), total(DSYF_QUICK));
    check("total_is_what_next_gives: full", (long)walk(DSYF_FULL), total(DSYF_FULL));
    check("total_is_what_next_gives: quic", (long)walk(DSYF_QUIC), total(DSYF_QUIC));
}

static void count_is_the_floor(void) {
    walk(DSYF_QUICK);
    printf("     quick: %zu texts, %zu families\n", g_n, families());
    check("count_is_the_floor: quick", 1, g_n >= 328);
    walk(DSYF_FULL);
    printf("     full: %zu texts, %zu families\n", g_n, families());
    check("count_is_the_floor: full", 1, g_n >= 3042);
}

#define Q "--filter-udp=443 "

static void the_quic_set_is_quic_alone(void) {
#define NAME "the_quic_set_is_quic_alone"
    static const long n[] = {331, 3045, 105}, quic[] = {0, 0, 105};
    for (int set = DSYF_QUICK; set <= DSYF_QUIC; set++) {
        long protos = 0, filters = 0;
        walk((enum dsyf_set)set);
        for (size_t i = 0; i < g_n; i++) {
            protos += g_proto[i] == DSY_QUIC;
            filters += !strncmp(g_text[i], Q D, strlen(Q D));
        }
        check(NAME ": texts", n[set], (long)g_n);
        check(NAME ": of them for quic", quic[set], protos);
        check(NAME ": and say so", quic[set], filters);
    }
#undef NAME
}

static void the_quic_set_has_105_texts(void) {
    struct dsyf *f = dsyf_open(DSYF_QUIC);
    struct dsy_user u;
    char text[DSYF_TEXT_MAX + 1];
    int raw = 0, refused = 0;
    while (f && dsyf_raw_next(f, text, sizeof text)) {
        raw++;
        refused += dsy_user_parse(text, &u) != 0;
    }
    dsyf_close(f);
    check("the_quic_set_has_105_texts: written", 14 * 6 + 12 + 9, raw);
    check("the_quic_set_has_105_texts: refused", 0, refused);
    check("the_quic_set_has_105_texts", 14 * 6 + 12 + 9, (long)walk(DSYF_QUIC));
}

static void the_quic_set_begins_with_real_first_packets(void) {
#define NAME "the_quic_set_begins_with_real_first_packets"
    static const char *const packets[] = {
        "quic_initial",
        "quic_initial2",
        "quic_initial4",
        "quic_initial7",
        "quic_initial8",
        "quic_initial_facebook_com",
        "quic_initial_facebook_com_quiche",
        "quic_initial_rr1---sn-xguxaxjvh-n8me_googlevideo_com_kyber_1",
        "quic_initial_rr1---sn-xguxaxjvh-n8me_googlevideo_com_kyber_2",
        "quic_initial_rr2---sn-gvnuxaxjvh-o8ge_googlevideo_com",
        "quic_initial_rutracker_org",
        "quic_initial_rutracker_org_kyber_1",
        "quic_initial_rutracker_org_kyber_2",
        "quic_initial_vk_com",
    };
    walk(DSYF_QUIC);
    check_str(NAME ": the first", Q D "fake:blob=quic_initial:repeats=6", g_n ? g_text[0] : "");
    for (size_t i = 0; i < 14; i++) {
        char want[160];
        snprintf(want, sizeof want, Q D "fake:blob=%s:repeats=6", packets[i]);
        check_str(NAME, want, i < g_n ? g_text[i] : "");
    }
#undef NAME
}

static void fragments_come_last(void) {
    long all = 0, last = 0;
    walk(DSYF_QUIC);
    for (size_t i = 0; i < g_n; i++) {
        int frag = strstr(g_text[i], "ipfrag") != NULL;
        all += frag;
        last += frag && i + 9 >= g_n;
    }
    check("fragments_come_last: nine", 9, all);
    check("fragments_come_last", 9, last);
}

static size_t quic_text(const char *stages) {
    char text[200];
    snprintf(text, sizeof text, Q D "%s", stages);
    return find_text(text);
}

static void quic_repeats_and_ttl_numbers_are_one_family(void) {
#define NAME "quic_repeats_and_ttl_numbers_are_one_family"
    static const struct {
        const char *a, *b;
        int same;
    } pair[] = {
        {"fake:blob=quic_initial_vk_com:repeats=6", "fake:blob=quic_initial_vk_com:repeats=2", 1},
        {"fake:blob=quic_initial_vk_com:repeats=6", "fake:blob=quic_initial_vk_com:repeats=11", 1},
        {"fake:blob=quic_initial_vk_com:repeats=6:ip_ttl=4", "fake:blob=quic_initial_vk_com:repeats=6:ip_ttl=7", 1},
        {"fake:blob=quic_initial_vk_com:repeats=6", "fake:blob=quic_initial_vk_com:repeats=6:ip_ttl=4", 0},
        {"fake:blob=quic_initial_vk_com:repeats=6", "fake:blob=quic_initial_vk_com:repeats=6 " D "udplen:increment=8", 0},
        {"fake:blob=quic_initial_vk_com:repeats=6", "fake:blob=quic_initial_rutracker_org:repeats=6", 0},
        {"fake:blob=fake_default_quic:repeats=6", "fake:blob=0x00000000000000000000000000000000:repeats=6", 0},
        {"send:ipfrag:ipfrag_pos_udp=8 " D "drop", "send:ipfrag:ipfrag_pos_udp=88 " D "drop", 1},
        {"fake:blob=fake_default_quic:repeats=20 " D "send:ipfrag:ipfrag_pos_udp=8 " D "drop",
         "fake:blob=fake_default_quic:repeats=20 " D "send:ipfrag:ipfrag_pos_udp=64 " D "drop", 1},
        {"send:ipfrag:ipfrag_pos_udp=8 " D "drop", "fake:blob=fake_default_quic:repeats=20 " D "send:ipfrag:ipfrag_pos_udp=8 " D "drop", 0},
        {"udplen:increment=2", "udplen:increment=8", 1},
        {"udplen:increment=8", "send:ipfrag:ipfrag_pos_udp=8 " D "drop", 0},
    };
    walk(DSYF_QUIC);
    for (size_t i = 0; i < sizeof pair / sizeof *pair; i++) {
        size_t a = quic_text(pair[i].a), b = quic_text(pair[i].b);
        check(NAME ": both are there", 1, a < g_n && b < g_n && a != b);
        check(pair[i].b, pair[i].same, a < g_n && b < g_n ? g_family[a] == g_family[b] : -1);
    }
#undef NAME
}

static void no_text_is_over_900_bytes(void) {
    size_t longest = 0;
    struct dsyf *f = dsyf_open(DSYF_FULL);
    char text[4096];
    while (f && dsyf_raw_next(f, text, sizeof text))
        if (strlen(text) > longest) longest = strlen(text);
    dsyf_close(f);
    check("no_text_is_over_900_bytes: the longest is the one of sources.py", 335, (long)longest);
    check("no_text_is_over_900_bytes", 1, longest && longest <= DSYF_TEXT_MAX);
}

static void ttl_numbers_are_one_family(void) {
#define NAME "ttl_numbers_are_one_family"
    static const char *const one[] = {
        D "fake:blob=fake_default_tls:ip_ttl=3 " D "multisplit:pos=2",
        D "fake:blob=fake_default_tls:ip_ttl=7 " D "multisplit:pos=2",
        D "fake:blob=fake_default_tls:ip_ttl=7 " D "multisplit:pos=1,midsld",
    };
    static const char *const others[] = {
        D "fake:blob=fake_default_tls:tcp_md5 " D "multisplit:pos=2",
        D "fake:blob=0x00000000:ip_ttl=3 " D "multisplit:pos=2",
        D "fake:blob=fake_default_tls:ip_autottl=-2,3-20 " D "multisplit:pos=2",
        D "fake:blob=fake_default_tls:ip_ttl=3 " D "multidisorder:pos=2",
        D "multisplit:pos=2",
        D "fakedsplit:pos=2:ip_ttl=3",
        D "hostfakesplit:ip_ttl=3",
        D "hostfakesplit:nofake1:ip_ttl=3",
        D "tcpseg:pos=0,1:ip_id=rnd:repeats=20",
    };
    size_t at;
    walk(DSYF_FULL);
    at = find_text(one[0]);
    check(NAME ": the first text is there", 1, at < g_n);
    for (size_t i = 1; i < sizeof one / sizeof *one && at < g_n; i++) {
        size_t k = find_text(one[i]);
        check(NAME ": the same family", 1, k < g_n && k != at && g_family[k] == g_family[at]);
    }
    for (size_t i = 0; i < sizeof others / sizeof *others && at < g_n; i++) {
        size_t k = find_text(others[i]);
        check(NAME ": there", 1, k < g_n);
        check(NAME ": another family", 1, k < g_n && g_family[k] != g_family[at]);
        for (size_t j = 0; j < i; j++) check(NAME ": all of them differ", 0, k < g_n && g_family[k] == g_family[find_text(others[j])]);
    }
#undef NAME
}

static void other_numbers_are_one_family_too(void) {
#define NAME "other_numbers_are_one_family_too"
    static const char *const pair[][2] = {
        {D "tcpseg:pos=0,1:ip_id=rnd:repeats=20", D "tcpseg:pos=0,midsld:ip_id=rnd:repeats=100"},
        {D "fake:blob=fake_default_tls:ip_autottl=-1,3-20 " D "multisplit:pos=2", D "fake:blob=fake_default_tls:ip_autottl=-5,3-20 " D "multisplit:pos=1"},
        {D "fake:blob=fake_default_tls:tcp_seq=-3000", D "fake:blob=fake_default_tls:tcp_seq=1000000"},
        {D "multidisorder:pos=sniext+1:seqovl=sniext", D "multidisorder:pos=midsld:seqovl=midsld-1"},
    };
    walk(DSYF_FULL);
    for (size_t i = 0; i < sizeof pair / sizeof *pair; i++) {
        size_t a = find_text(pair[i][0]), b = find_text(pair[i][1]);
        check(pair[i][0], 1, a < g_n && b < g_n && a != b);
        check(NAME, 1, a < g_n && b < g_n && g_family[a] == g_family[b]);
    }
#undef NAME
}

static int turns_fall(size_t from, size_t to) {
    static int seen[MAX_TEXTS];
    int turn = 0, falls = 0;
    memset(seen, 0, sizeof seen);
    for (size_t i = from; i < to; i++) {
        int now = ++seen[g_family[i]];
        falls += now < turn;
        turn = now;
    }
    return falls;
}

static void families_are_walked_in_turn(void) {
    size_t quick = walk(DSYF_QUICK);
    check("families_are_walked_in_turn: quick", 0, turns_fall(2, g_n));
    walk(DSYF_QUIC);
    check("families_are_walked_in_turn: quic, the first one of each and on", 0, g_n > 9 ? turns_fall(0, g_n - 9) : -1);
    walk(DSYF_FULL);
    check("families_are_walked_in_turn: full begins with quick", 0, turns_fall(2, quick));
    check("families_are_walked_in_turn: then the rest", 0, turns_fall(quick, g_n));
    check("families_are_walked_in_turn: there is a rest", 1, quick > 100 && g_n > 2 * quick);
}

static void family_with_a_find_is_left(void) {
#define NAME "family_with_a_find_is_left"
    struct dsyf *f = dsyf_open(DSYF_FULL);
    struct dsy_user u;
    char text[DSYF_TEXT_MAX + 1];
    uint32_t family = 0, left = 0;
    size_t before = f ? dsyf_total(f) : 0, at, all = 0, given = 0, again = 0;
    walk(DSYF_FULL);
    at = find_text(D "fake:blob=fake_default_tls:ip_ttl=3 " D "multisplit:pos=2");
    while (f && at < g_n && given <= at && dsyf_next(f, text, sizeof text, &u, &left)) given++;
    for (size_t i = given; i < g_n; i++) all += g_family[i] == left;
    if (f) dsyf_leave(f, left);
    if (f) dsyf_leave(f, left);
    check(NAME ": the family has more", 1, all > 1);
    check(NAME ": the total falls by its rest", (long)(before - all), f ? (long)dsyf_total(f) : -1);
    while (f && dsyf_next(f, text, sizeof text, &u, &family)) {
        given++;
        again += family == left;
    }
    check(NAME ": nothing of it comes", 0, (long)again);
    check(NAME ": the total is what came", f ? (long)dsyf_total(f) : -1, (long)given);
    dsyf_close(f);
#undef NAME
}

static void next_leaves_no_allocation_behind(void) {
    static const enum dsyf_set set[] = {DSYF_FULL, DSYF_QUIC};
    static const size_t least[] = {1000, 90};
    for (int s = 0; s < 2; s++) {
        struct dsyf *f = dsyf_open(set[s]);
        struct dsy_user u;
        char text[DSYF_TEXT_MAX + 1];
        uint32_t family;
        size_t before = mallinfo2().uordblks, n = 0;
        while (f && dsyf_next(f, text, sizeof text, &u, &family)) n++;
        check("next_leaves_no_allocation_behind: texts", 1, n > least[s]);
        check("next_leaves_no_allocation_behind", (long)before, (long)mallinfo2().uordblks);
        dsyf_close(f);
    }
}

struct play {
    size_t row;
    int nth;
    char what[2048];
};

typedef enum dsy_try_end (*world_fn)(const struct play *p, uint32_t *ms);

static struct dsyf *g_f;
static struct dsyc_plan *g_plan;
static struct dsyf_hunt *g_h;
static uint64_t g_now;
static struct play g_play[4];
static int g_live, g_plays, g_most, g_waits;
static uint32_t g_wait[WAITS];
static struct dsyf_find g_find[256];
static char g_found[256][DSYF_TEXT_MAX + 1];
static size_t g_finds;
static char g_last[2][2048];
static int g_last_nth[2];

static void stop(void) {
    dsyf_hunt_free(g_h);
    dsyf_close(g_f);
    free(g_plan);
    g_h = NULL;
    g_f = NULL;
    g_plan = NULL;
}

static void start(enum dsyf_set set, const uint64_t *known, size_t n) {
    stop();
    g_f = dsyf_open(set);
    g_plan = dsyc_plan_new(2, 1);
    g_h = g_f ? dsyf_hunt_new(g_f, g_plan, known, n) : NULL;
    g_now = 1000;
    g_live = g_plays = g_most = g_waits = 0;
    g_finds = 0;
    memset(g_last, 0, sizeof g_last);
    memset(g_last_nth, 0, sizeof g_last_nth);
}

static int next(void) {
    const struct dsy_profile *prof = NULL;
    size_t row = 9;
    uint32_t wait = 0;
    int r = g_h ? dsyf_hunt_next(g_h, g_now, &row, &prof, &wait) : -1;
    if (r == 1) {
        struct play *p = &g_play[g_live++];
        p->row = row;
        p->what[0] = 0;
        if (prof) dsy_profile_canon(prof, p->what, sizeof p->what);
        size_t k = row ? row - 1 : 0;
        if (strcmp(g_last[k], p->what)) g_last_nth[k] = 0;
        memcpy(g_last[k], p->what, sizeof p->what);
        p->nth = ++g_last_nth[k];
        g_plays++;
        if (g_live > g_most) g_most = g_live;
    } else if (r == 0 && wait && !g_live) {
        if (g_waits < WAITS) g_wait[g_waits] = wait;
        g_waits++;
    }
    return r == 0 && wait && !g_live ? 2 : r;
}

static void finish_nth(int nth, enum dsy_try_end end, uint32_t ms) {
    struct play p = g_play[nth];
    memmove(g_play + nth, g_play + nth + 1, sizeof *g_play * (size_t)(--g_live - nth));
    if (dsyf_hunt_done(g_h, g_now, p.row, end, ms, &g_find[g_finds]) && g_finds < 255) {
        snprintf(g_found[g_finds], sizeof g_found[0], "%s", g_find[g_finds].text);
        g_finds++;
    }
}

static void finish(enum dsy_try_end end, uint32_t ms) { finish_nth(0, end, ms); }

static enum dsyf_end hunt(world_fn world, int side_by_side) {
    int r;
    while ((r = next()) >= 0 && g_plays < MAX_PLAYS) {
        if (r == 2) {
            g_now += g_wait[(g_waits - 1) % WAITS];
            continue;
        }
        if (r == 1 && side_by_side) continue;
        if (!g_live) break;
        uint32_t ms = 50;
        enum dsy_try_end end = world(&g_play[0], &ms);
        g_now += 100;
        finish(end, ms);
    }
    return g_h ? dsyf_hunt_end(g_h) : DSYF_GOES_ON;
}

static long finds(int known) {
    long n = 0;
    for (size_t i = 0; i < g_finds; i++) n += g_find[i].known == known;
    return n;
}

static long found_families(int known) {
    long n = 0;
    for (size_t i = 0; i < g_finds; i++) {
        size_t k = 0;
        while (k < i && (g_find[k].known != known || g_find[k].family != g_find[i].family)) k++;
        n += k == i && g_find[i].known == known;
    }
    return n;
}

static enum dsy_try_end all_lost(const struct play *p, uint32_t *ms) {
    (void)p;
    (void)ms;
    return DSY_TRY_LOST;
}

static enum dsy_try_end ttl_wins(const struct play *p, uint32_t *ms) {
    (void)ms;
    return strstr(p->what, ":ip_ttl=") ? DSY_TRY_WON : DSY_TRY_LOST;
}

static void ten_finds_are_ten_families(void) {
#define NAME "ten_finds_are_ten_families"
    for (int side = 0; side < 2; side++) {
        start(DSYF_FULL, NULL, 0);
        check(NAME ": the end", DSYF_ENOUGH, hunt(ttl_wins, side));
        check(NAME ": ten finds", 10, (long)g_finds);
        check(NAME ": ten families", 10, found_families(0));
        int right = 0, numbers = 0;
        for (size_t i = 0; i < g_finds; i++) {
            right += g_find[i].opened == 3 && g_find[i].tried == 3 && g_find[i].ms == 50 && strstr(g_found[i], ":ip_ttl=") != NULL;
            numbers += g_find[i].number == i + 1;
        }
        check(NAME ": each 3 of 3 with ip_ttl", 10, right);
        check(NAME ": numbered from one", 10, numbers);
        check(NAME ": two at once at most", side ? 2 : 1, g_most);
    }
#undef NAME
}

static void known_finds_do_not_end_the_search(void) {
#define NAME "known_finds_do_not_end_the_search"
    uint64_t known[10];
    char was[10][DSYF_TEXT_MAX + 1];
    struct dsy_user u;
    int same = 0;
    memset(known, 0, sizeof known);
    start(DSYF_FULL, NULL, 0);
    hunt(ttl_wins, 0);
    for (int i = 0; i < 10; i++) {
        memcpy(was[i], g_found[i], sizeof was[i]);
        known[i] = dsy_user_parse(was[i], &u) ? 0 : u.ident;
    }
    start(DSYF_FULL, known, 10);
    check(NAME ": the end", DSYF_ENOUGH, hunt(ttl_wins, 0));
    check(NAME ": ten known", 10, finds(1));
    check(NAME ": ten more", 10, finds(0));
    check(NAME ": of ten families", 10, found_families(0));
    for (int i = 0; i < 10; i++) same += g_find[i].known && !strcmp(was[i], g_found[i]);
    check(NAME ": the known ones are the first ten", 10, same);
#undef NAME
}

static enum dsy_try_end first_of_three(const struct play *p, uint32_t *ms) {
    (void)ms;
    return p->row && p->nth == 1 ? DSY_TRY_WON : DSY_TRY_LOST;
}

static void one_of_three_is_not_a_find(void) {
    start(DSYF_QUICK, NULL, 0);
    long n = total(DSYF_QUICK);
    check("one_of_three_is_not_a_find: the end", DSYF_NONE, hunt(first_of_three, 0));
    check("one_of_three_is_not_a_find", 0, (long)g_finds);
    check("one_of_three_is_not_a_find: three attempts each", 3 + 3 * n, g_plays);
}

static enum dsy_try_end two_of_three(const struct play *p, uint32_t *ms) {
    (void)ms;
    return p->row && p->nth != 2 && strstr(p->what, ":tcp_md5=1") ? DSY_TRY_WON : DSY_TRY_LOST;
}

static void two_of_three_is_a_find_and_its_family_goes_on(void) {
#define NAME "two_of_three_is_a_find_and_its_family_goes_on"
    start(DSYF_FULL, NULL, 0);
    long n = total(DSYF_FULL);
    check(NAME ": ten families end it", DSYF_ENOUGH, hunt(two_of_three, 0));
    check(NAME ": ten families", 10, found_families(0));
    check(NAME ": 2 of 3", 23, g_finds ? (long)(g_find[0].opened * 10 + g_find[0].tried) : 0);
    check(NAME ": the total does not fall", n, g_f ? (long)dsyf_total(g_f) : 0);
#undef NAME
}

static char g_best[2048], g_slow[2048];
static int g_tick;
static int g_best_n, g_slow_n, g_after, g_control, g_control_lost, g_lose_controls, g_lose_again, g_wrong;

static enum dsy_try_end two_win_and_control(const struct play *p, uint32_t *ms) {
    int best = !strcmp(p->what, g_best), slow = !strcmp(p->what, g_slow);
    if (best && ++g_best_n > 3) {
        g_control++;
        g_wrong += g_after < 100 || g_after > 101;
        if (g_lose_controls-- > 0) {
            g_control_lost++;
            return DSY_TRY_LOST;
        }
        g_after = 0;
        g_lose_controls = g_lose_again;
        g_lose_again = 0;
        return DSY_TRY_WON;
    }
    g_wrong += slow && ++g_slow_n > 3;
    if (best || slow) {
        *ms = best ? 40 : 90;
        g_after = 0;
        return DSY_TRY_WON;
    }
    g_after++;
    return DSY_TRY_LOST;
}

static void canon_of(const char *text, char out[2048]) {
    struct dsy_user u;
    dsy_user_parse(text, &u);
    dsy_profile_canon(&u.prof, out, 2048);
}

static void control_world(int lose) {
    canon_of(D "multisplit:pos=midsld", g_best);
    canon_of(D "multidisorder:pos=midsld", g_slow);
    g_tick = 0;
    g_best_n = g_slow_n = g_after = g_control = g_control_lost = g_wrong = 0;
    g_lose_controls = lose;
    g_lose_again = 0;
}

static long plays_without_controls(void) { return g_h ? 3 + (long)dsyf_hunt_ended(g_h) + 2 * (long)g_finds : -1; }

static void control_replays_the_best_after_100_losses(void) {
#define NAME "control_replays_the_best_after_100_losses"
    int first[2];
    for (int swap = 0; swap < 2; swap++) {
        control_world(0);
        if (swap) {
            canon_of(D "multidisorder:pos=midsld", g_best);
            canon_of(D "multisplit:pos=midsld", g_slow);
        }
        start(DSYF_FULL, NULL, 0);
        check(NAME ": the search goes to its end", DSYF_NONE, hunt(two_win_and_control, 0));
        check(NAME ": two finds", 2, (long)g_finds);
        first[swap] = g_find[0].ms == 40;
        check(NAME ": the quicker one, each time after 100 and the one in hand", 0, g_wrong);
        check(NAME ": all through the search", 1, g_control >= 20);
        check(NAME ": one win is enough", plays_without_controls() + g_control, g_plays);
        check(NAME ": no pause", 0, g_waits);
    }
    check(NAME ": the quicker one came first once and second once", 1, first[0] + first[1]);
#undef NAME
}

static enum dsy_try_end never_three(const struct play *p, uint32_t *ms) {
    (void)ms;
    if (p->row && !strcmp(p->what, g_best)) {
        g_control++;
        return p->nth == 2 ? DSY_TRY_LOST : DSY_TRY_WON;
    }
    return DSY_TRY_LOST;
}

static void control_without_a_clean_find_is_not_run(void) {
    control_world(0);
    start(DSYF_FULL, NULL, 0);
    check("control_without_a_clean_find_is_not_run: the end", DSYF_NONE, hunt(never_three, 0));
    check("control_without_a_clean_find_is_not_run: one find", 1, (long)g_finds);
    check("control_without_a_clean_find_is_not_run", 3, g_control);
}

static void control_failing_once_then_winning_goes_on(void) {
#define NAME "control_failing_once_then_winning_goes_on"
    control_world(3);
    start(DSYF_FULL, NULL, 0);
    check(NAME ": the end", DSYF_NONE, hunt(two_win_and_control, 0));
    check(NAME ": three lost", 3, g_control_lost);
    check(NAME ": one pause", 1, g_waits);
    check(NAME ": of 30 s", 30000, (long)g_wait[0]);
    check(NAME ": every strategy was played", g_f ? (long)dsyf_total(g_f) : 0, g_h ? (long)dsyf_hunt_ended(g_h) : -1);
    check(NAME ": the count starts anew", 0, g_wrong);
    control_world(5);
    start(DSYF_FULL, NULL, 0);
    check(NAME ": the sixth is enough", DSYF_NONE, hunt(two_win_and_control, 0));
    check(NAME ": five lost", 5, g_control_lost);
    control_world(3);
    g_lose_again = 3;
    start(DSYF_FULL, NULL, 0);
    check(NAME ": lost three times more much later", DSYF_NONE, hunt(two_win_and_control, 0));
    check(NAME ": six lost in all", 6, g_control_lost);
    check(NAME ": a pause each time", 2, g_waits);
#undef NAME
}

static void control_lost_twice_is_turned(void) {
#define NAME "control_lost_twice_is_turned"
    for (int side = 0; side < 2; side++) {
        control_world(1000);
        start(DSYF_FULL, NULL, 0);
        check(NAME, DSYF_TURNED, hunt(two_win_and_control, side));
        check(NAME ": six attempts", 6, g_control);
        check(NAME ": one pause", 1, g_waits);
        check(NAME ": the finds stay", 2, (long)g_finds);
    }
#undef NAME
}

static enum dsy_try_end never_fits(const struct play *p, uint32_t *ms) {
    (void)ms;
    return p->row ? DSY_TRY_UNFIT : DSY_TRY_LOST;
}

static void strategies_unfit_for_the_path_do_not_end_the_search(void) {
#define NAME "strategies_unfit_for_the_path_do_not_end_the_search"
    start(DSYF_QUICK, NULL, 0);
    check(NAME, DSYF_NONE, hunt(never_fits, 0));
    check(NAME ": each is over after one try", 3 + total(DSYF_QUICK), g_plays);
#undef NAME
}

static enum dsy_try_end control_never_fits(const struct play *p, uint32_t *ms) {
    if (g_best_n >= 3 && !strcmp(p->what, g_best)) return DSY_TRY_UNFIT;
    return two_win_and_control(p, ms);
}

static void a_control_that_never_fits_ends_the_search(void) {
    control_world(0);
    start(DSYF_FULL, NULL, 0);
    check("a_control_that_never_fits_ends_the_search", DSYF_UNSENT, hunt(control_never_fits, 0));
}

static enum dsy_try_end control_does_not_connect(const struct play *p, uint32_t *ms) {
    if (g_best_n >= 3 && !strcmp(p->what, g_best) && g_tick++ < 5) return DSY_TRY_NOCONN;
    return two_win_and_control(p, ms);
}

static void a_control_without_a_connection_is_repeated(void) {
    g_tick = 0;
    control_world(0);
    start(DSYF_FULL, NULL, 0);
    check("a_control_without_a_connection_is_repeated: the end", DSYF_NONE, hunt(control_does_not_connect, 0));
    check("a_control_without_a_connection_is_repeated: no pause", 0, g_waits);
    check("a_control_without_a_connection_is_repeated: then it is played", 1, g_tick > 5 && g_control >= 20);
}

static enum dsy_try_end g_nothing;
static int g_every, g_but;

static enum dsy_try_end some_controls_do_nothing(const struct play *p, uint32_t *ms) {
    if (g_best_n >= 3 && !strcmp(p->what, g_best) && (g_tick++ % g_every == g_every - 1) == g_but) return g_nothing;
    return two_win_and_control(p, ms);
}

static void a_control_that_did_nothing_forgets_no_loss(void) {
#define NAME "a_control_that_did_nothing_forgets_no_loss"
    static const enum dsy_try_end nothing[] = {DSY_TRY_NOCONN, DSY_TRY_UNSENT};
    for (int i = 0; i < 2; i++) {
        g_nothing = nothing[i];
        g_every = 2;
        g_but = 1;
        control_world(1000);
        start(DSYF_FULL, NULL, 0);
        check(NAME ": the end", DSYF_TURNED, hunt(some_controls_do_nothing, 0));
        check(NAME ": six lost", 6, g_control_lost);
        check(NAME ": five that did nothing between them", 11, g_tick);
        check(NAME ": one pause", 1, g_waits);
    }
#undef NAME
}

static void ten_controls_in_a_row_that_cannot_be_sent_are_unsent(void) {
#define NAME "ten_controls_in_a_row_that_cannot_be_sent_are_unsent"
    g_nothing = DSY_TRY_UNSENT;
    g_every = 1000;
    g_but = 0;
    control_world(0);
    start(DSYF_FULL, NULL, 0);
    check(NAME, DSYF_UNSENT, hunt(some_controls_do_nothing, 0));
    check(NAME ": ten", 10, g_tick);
    g_every = 10;
    control_world(2);
    start(DSYF_FULL, NULL, 0);
    check(NAME ": a control that was sent starts the count anew", DSYF_NONE, hunt(some_controls_do_nothing, 0));
    check(NAME ": two of them lost", 2, g_control_lost);
#undef NAME
}

static enum dsy_try_end others_connect_every_other_time(const struct play *p, uint32_t *ms) {
    if (p->row && strcmp(p->what, g_best) && strcmp(p->what, g_slow) && g_tick++ % 2) return DSY_TRY_NOCONN;
    return two_win_and_control(p, ms);
}

static void a_bad_connection_brings_no_control_nearer(void) {
    control_world(0);
    start(DSYF_FULL, NULL, 0);
    check("a_bad_connection_brings_no_control_nearer: the end", DSYF_NONE, hunt(others_connect_every_other_time, 0));
    check("a_bad_connection_brings_no_control_nearer", 0, g_wrong);
    check("a_bad_connection_brings_no_control_nearer: there were controls", 1, g_control >= 20);
}

static void top_up(void) {
    while (next() == 1) continue;
}

static int end_row(size_t row, enum dsy_try_end end, int times) {
    int k = 0;
    while (times > 0 && k < g_live) {
        k = 0;
        while (k < g_live && g_play[k].row != row) k++;
        if (k == g_live) break;
        finish_nth(k, end, 50);
        top_up();
        times--;
    }
    return times;
}

static void after_the_baseline(void) {
    start(DSYF_FULL, NULL, 0);
    top_up();
    end_row(0, DSY_TRY_LOST, 3);
}

static void the_first_end_stays(void) {
#define NAME "the_first_end_stays"
    for (int silent = 0; silent < 2; silent++) {
        after_the_baseline();
        check(NAME ": nine unsent", 0, end_row(1, DSY_TRY_UNSENT, 9));
        if (silent) check(NAME ": ten without a connection", 0, end_row(1, DSY_TRY_NOCONN, 10));
        check(NAME ": the tenth unsent", 0, end_row(2, DSY_TRY_UNSENT, 1));
        check(NAME ": silent, not unsent", silent ? DSYF_SILENT : DSYF_UNSENT, dsyf_hunt_end(g_h));

        after_the_baseline();
        check(NAME ": the family of the first one goes", 0, end_row(2, DSY_TRY_LOST, 1));
        check(NAME ": nine families", 0, end_row(1, DSY_TRY_WON, 27));
        check(NAME ": two of three", 0, end_row(2, DSY_TRY_WON, 2));
        if (silent) check(NAME ": ten without a connection", 0, end_row(1, DSY_TRY_NOCONN, 10));
        check(NAME ": the third", 0, end_row(2, DSY_TRY_WON, 1));
        check(NAME ": the tenth family", 10, found_families(0));
        check(NAME ": silent, not enough", silent ? DSYF_SILENT : DSYF_ENOUGH, dsyf_hunt_end(g_h));
    }
#undef NAME
}

static enum dsy_try_end gone_after_the_baseline(const struct play *p, uint32_t *ms) {
    (void)ms;
    return p->row ? DSY_TRY_NOCONN : DSY_TRY_LOST;
}

static void ten_noconn_in_a_row_is_silent(void) {
    start(DSYF_QUICK, NULL, 0);
    check("ten_noconn_in_a_row_is_silent", DSYF_SILENT, hunt(gone_after_the_baseline, 0));
    check("ten_noconn_in_a_row_is_silent: ten", 13, g_plays);
}

static enum dsy_try_end tenth_connects(const struct play *p, uint32_t *ms) {
    (void)ms;
    return p->row && ++g_tick % 10 ? DSY_TRY_NOCONN : DSY_TRY_LOST;
}

static void one_connection_between_resets_the_count(void) {
    g_tick = 0;
    start(DSYF_QUICK, NULL, 0);
    check("one_connection_between_resets_the_count", DSYF_NONE, hunt(tenth_connects, 0));
    check("one_connection_between_resets_the_count: it went on", 1, g_plays > 500);
}

static enum dsy_try_end every_other_connects(const struct play *p, uint32_t *ms) {
    if (p->row && ++g_tick % 2) return DSY_TRY_NOCONN;
    return ttl_wins(p, ms);
}

static void a_bad_connection_is_not_a_loss(void) {
    g_tick = 0;
    start(DSYF_FULL, NULL, 0);
    check("a_bad_connection_is_not_a_loss: the end", DSYF_ENOUGH, hunt(every_other_connects, 0));
    int clean = 0;
    for (size_t i = 0; i < g_finds; i++) clean += g_find[i].opened >= 2 && g_find[i].opened == g_find[i].tried;
    check("a_bad_connection_is_not_a_loss: ten families", 10, found_families(0));
    check("a_bad_connection_is_not_a_loss", (long)g_finds, clean);
}

static enum dsy_try_end open_anyway(const struct play *p, uint32_t *ms) {
    (void)ms;
    return p->row || p->nth == 3 ? DSY_TRY_WON : DSY_TRY_LOST;
}

static void open_site_ends_it_before_the_first_strategy(void) {
    start(DSYF_QUICK, NULL, 0);
    check("open_site_ends_it_before_the_first_strategy: the end", DSYF_NONE, hunt(open_anyway, 0));
    check("open_site_ends_it_before_the_first_strategy", 3, g_plays);
    check("open_site_ends_it_before_the_first_strategy: no find", 0, (long)g_finds);
}

static enum dsy_try_end never_there(const struct play *p, uint32_t *ms) {
    (void)p;
    (void)ms;
    return DSY_TRY_NOCONN;
}

static void a_site_that_never_connects_is_silent_at_once(void) {
    start(DSYF_QUICK, NULL, 0);
    check("a_site_that_never_connects_is_silent_at_once", DSYF_SILENT, hunt(never_there, 0));
    check("a_site_that_never_connects_is_silent_at_once: three attempts", 3, g_plays);
}

static enum dsy_try_end never_sent(const struct play *p, uint32_t *ms) {
    (void)ms;
    return p->nth == 2 ? DSY_TRY_UNSENT : DSY_TRY_NOCONN;
}

static void a_site_nothing_can_be_sent_to_is_unsent_at_once(void) {
    start(DSYF_QUICK, NULL, 0);
    check("a_site_nothing_can_be_sent_to_is_unsent_at_once", DSYF_UNSENT, hunt(never_sent, 0));
    check("a_site_nothing_can_be_sent_to_is_unsent_at_once: three attempts", 3, g_plays);
}

static void set_run_out_is_none(void) {
    long n = total(DSYF_FULL);
    for (int side = 0; side < 2; side++) {
        start(DSYF_FULL, NULL, 0);
        check("set_run_out_is_none", DSYF_NONE, hunt(all_lost, side));
        check("set_run_out_is_none: each once after the baseline", n + 3, g_plays);
        check("set_run_out_is_none: all counted", n, g_h ? (long)dsyf_hunt_ended(g_h) : -1);
    }
}

static enum dsy_try_end cannot_send(const struct play *p, uint32_t *ms) {
    (void)ms;
    return p->row ? DSY_TRY_UNSENT : DSY_TRY_LOST;
}

static enum dsy_try_end the_fifth_is_sent(const struct play *p, uint32_t *ms) {
    (void)ms;
    return p->row && ++g_tick != 5 ? DSY_TRY_UNSENT : DSY_TRY_LOST;
}

static void ten_unsent_in_a_row_is_unsent(void) {
    start(DSYF_QUICK, NULL, 0);
    check("ten_unsent_in_a_row_is_unsent", DSYF_UNSENT, hunt(cannot_send, 0));
    check("ten_unsent_in_a_row_is_unsent: ten", 13, g_plays);
    g_tick = 0;
    start(DSYF_QUICK, NULL, 0);
    check("ten_unsent_in_a_row_is_unsent: one was sent before", DSYF_UNSENT, hunt(the_fifth_is_sent, 0));
    check("ten_unsent_in_a_row_is_unsent: ten after it", 18, g_plays);
}

static enum dsy_try_end tenth_is_sent(const struct play *p, uint32_t *ms) {
    (void)ms;
    return p->row && ++g_tick % 10 ? DSY_TRY_UNSENT : DSY_TRY_LOST;
}

static void one_that_cannot_be_sent_is_skipped_and_counted(void) {
    long n = total(DSYF_QUICK);
    g_tick = 0;
    start(DSYF_QUICK, NULL, 0);
    check("one_that_cannot_be_sent_is_skipped_and_counted: the end", DSYF_NONE, hunt(tenth_is_sent, 0));
    check("one_that_cannot_be_sent_is_skipped_and_counted: once each", n + 3, g_plays);
    check("one_that_cannot_be_sent_is_skipped_and_counted", n, g_h ? (long)dsyf_hunt_ended(g_h) : -1);
}

int main(void) {
    dsy_files_from(NULL);
    the_urgent_byte_comes_first();
    raw_sets_equal_the_generators();
    raw_full_begins_with_quick();
    no_ident_comes_twice();
    total_is_what_next_gives();
    count_is_the_floor();
    the_quic_set_is_quic_alone();
    the_quic_set_has_105_texts();
    the_quic_set_begins_with_real_first_packets();
    fragments_come_last();
    quic_repeats_and_ttl_numbers_are_one_family();
    no_text_is_over_900_bytes();
    ttl_numbers_are_one_family();
    other_numbers_are_one_family_too();
    families_are_walked_in_turn();
    family_with_a_find_is_left();
    next_leaves_no_allocation_behind();
    ten_finds_are_ten_families();
    known_finds_do_not_end_the_search();
    one_of_three_is_not_a_find();
    two_of_three_is_a_find_and_its_family_goes_on();
    control_replays_the_best_after_100_losses();
    control_without_a_clean_find_is_not_run();
    control_failing_once_then_winning_goes_on();
    control_lost_twice_is_turned();
    strategies_unfit_for_the_path_do_not_end_the_search();
    a_control_that_never_fits_ends_the_search();
    a_control_without_a_connection_is_repeated();
    a_control_that_did_nothing_forgets_no_loss();
    ten_controls_in_a_row_that_cannot_be_sent_are_unsent();
    a_bad_connection_brings_no_control_nearer();
    the_first_end_stays();
    ten_noconn_in_a_row_is_silent();
    one_connection_between_resets_the_count();
    a_bad_connection_is_not_a_loss();
    open_site_ends_it_before_the_first_strategy();
    a_site_that_never_connects_is_silent_at_once();
    a_site_nothing_can_be_sent_to_is_unsent_at_once();
    set_run_out_is_none();
    ten_unsent_in_a_row_is_unsent();
    one_that_cannot_be_sent_is_skipped_and_counted();
    stop();
    forget();
    return unit_done("dsyfindmatch");
}
