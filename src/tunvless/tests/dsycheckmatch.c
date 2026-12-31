#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "unit.h"
#include "../src/desync/dsycheck.h"

enum { MAX_PLAYS = 4096 };

struct play {
    size_t row, site;
};

static struct dsyc_plan *g_p;
static struct play g_live[16];
static int g_nlive, g_plays;

static void start(size_t strategies, size_t sites) {
    free(g_p);
    g_p = dsyc_plan_new(strategies, sites);
    g_nlive = g_plays = 0;
}

static int next(void) {
    struct play n = {99, 99};
    int r = dsyc_plan_next(g_p, &n.row, &n.site);
    g_plays += r == 1;
    if (r == 1 && g_nlive < 16) g_live[g_nlive++] = n;
    return r;
}

static struct play finish(int at, enum dsy_try_end end) {
    struct play n = g_live[at];
    memmove(g_live + at, g_live + at + 1, sizeof *g_live * (size_t)(--g_nlive - at));
    dsyc_plan_done(g_p, n.row, n.site, end);
    return n;
}

static long cell(size_t row, size_t site) {
    unsigned opened = 9, tried = 9;
    enum dsyc_state s = dsyc_plan_state(g_p, row, site, &opened, &tried);
    return (long)s * 100 + (long)opened * 10 + (long)tried;
}

#define CELL(state, opened, tried) ((long)(state) * 100 + (opened) * 10 + (tried))

static int one(enum dsy_try_end end) {
    if (next() != 1) return 0;
    finish(0, end);
    return 1;
}

static void closed_baseline(size_t sites) {
    for (size_t i = 0; i < 3 * sites; i++) one(DSY_TRY_LOST);
}

static int play_out(enum dsy_try_end (*world)(struct play)) {
    int r;
    while ((r = next()) >= 0 && g_plays < MAX_PLAYS) {
        if (r == 1) continue;
        if (!g_nlive) return -1;
        struct play n = g_live[0];
        finish(0, world(n));
    }
    return g_plays;
}

static void baseline_goes_first(void) {
    start(3, 2);
    int early = 0, base = 0;
    for (int i = 0; i < 6; i++) {
        if (next() != 1) break;
        base += g_live[0].row == 0;
        early += g_live[0].row != 0;
        finish(0, DSY_TRY_LOST);
    }
    check("baseline_goes_first: three attempts a site", 6, base);
    check("baseline_goes_first: no strategy among them", 0, early);
    check("baseline_goes_first: the site is closed", CELL(DSYC_END, 0, 3), cell(0, 0));
    check("baseline_goes_first: then a strategy", 1, next());
    check("baseline_goes_first: the first one", 1, (long)g_live[0].row);

    start(1, 1);
    one(DSY_TRY_LOST);
    next();
    next();
    finish(0, DSY_TRY_LOST);
    check("baseline_goes_first: a strategy waits for the last attempt", 0, next());
    check("baseline_goes_first: the site is not told yet", CELL(DSYC_RUN, 0, 2), cell(0, 0));
}

static void open_site_is_not_checked_further(void) {
    start(2, 1);
    one(DSY_TRY_LOST);
    one(DSY_TRY_LOST);
    one(DSY_TRY_WON);
    check("open_site_is_not_checked_further: 1 of 3 is enough", -1, next());
    check("open_site_is_not_checked_further: its numbers", CELL(DSYC_END, 1, 3), cell(0, 0));

    start(2, 1);
    one(DSY_TRY_WON);
    check("open_site_is_not_checked_further: the first win ends it", -1, next());

    start(1, 1);
    next();
    next();
    finish(0, DSY_TRY_WON);
    check("open_site_is_not_checked_further: one is still in flight", 0, next());
    check("open_site_is_not_checked_further: not told while it is", CELL(DSYC_RUN, 1, 1), cell(0, 0));
    finish(0, DSY_TRY_LOST);
    check("open_site_is_not_checked_further: a late loss does not close it", -1, next());
    check("open_site_is_not_checked_further: both count", CELL(DSYC_END, 1, 2), cell(0, 0));
}

static void all_sites_open_finishes_early(void) {
    start(128, 5);
    for (int i = 0; i < 5; i++) one(DSY_TRY_WON);
    check("all_sites_open_finishes_early", -1, next());
    check("all_sites_open_finishes_early: five attempts", 5, g_plays);
}

static void lost_first_attempt_ends_the_cell(void) {
    start(1, 1);
    closed_baseline(1);
    check("lost_first_attempt_ends_the_cell: it is played", 1, next());
    check("lost_first_attempt_ends_the_cell: alone", 0, next());
    finish(0, DSY_TRY_LOST);
    check("lost_first_attempt_ends_the_cell", -1, next());
    check("lost_first_attempt_ends_the_cell: 0 of 1", CELL(DSYC_END, 0, 1), cell(1, 0));
}

static void won_first_attempt_gets_two_more(void) {
    start(1, 1);
    closed_baseline(1);
    one(DSY_TRY_WON);
    check("won_first_attempt_gets_two_more: not over at 1 of 1", CELL(DSYC_RUN, 1, 1), cell(1, 0));
    check("won_first_attempt_gets_two_more: the second", 1, next());
    check("won_first_attempt_gets_two_more: the third", 1, next());
    check("won_first_attempt_gets_two_more: no fourth", 0, next());
    finish(0, DSY_TRY_LOST);
    check("won_first_attempt_gets_two_more: a loss does not stop it", CELL(DSYC_RUN, 1, 2), cell(1, 0));
    finish(0, DSY_TRY_WON);
    check("won_first_attempt_gets_two_more: over", -1, next());
    check("won_first_attempt_gets_two_more: 2 of 3", CELL(DSYC_END, 2, 3), cell(1, 0));
}

static void noconn_is_repeated_and_not_a_loss(void) {
    start(1, 1);
    one(DSY_TRY_NOCONN);
    check("noconn_is_repeated_and_not_a_loss: baseline", CELL(DSYC_RUN, 0, 0), cell(0, 0));
    closed_baseline(1);
    check("noconn_is_repeated_and_not_a_loss: baseline still gets three", CELL(DSYC_END, 0, 3), cell(0, 0));
    one(DSY_TRY_NOCONN);
    one(DSY_TRY_NOCONN);
    check("noconn_is_repeated_and_not_a_loss: nothing counted", CELL(DSYC_RUN, 0, 0), cell(1, 0));
    for (int i = 0; i < 3; i++) one(DSY_TRY_WON);
    check("noconn_is_repeated_and_not_a_loss: 3 of 3", CELL(DSYC_END, 3, 3), cell(1, 0));
}

static void third_noconn_ends_the_cell_as_noconn(void) {
    start(2, 1);
    closed_baseline(1);
    for (int i = 0; i < 3; i++) one(DSY_TRY_NOCONN);
    check("third_noconn_ends_the_cell_as_noconn", CELL(DSYC_NOCONN, 0, 0), cell(1, 0));
    check("third_noconn_ends_the_cell_as_noconn: the next strategy goes on", 1, next());
    check("third_noconn_ends_the_cell_as_noconn: row", 2, (long)g_live[0].row);

    start(1, 1);
    closed_baseline(1);
    one(DSY_TRY_WON);
    one(DSY_TRY_NOCONN);
    one(DSY_TRY_NOCONN);
    check("third_noconn_ends_the_cell_as_noconn: one more after two", 1, next());
    check("third_noconn_ends_the_cell_as_noconn: not two at once", 0, next());
    finish(0, DSY_TRY_NOCONN);
    check("third_noconn_ends_the_cell_as_noconn: over", -1, next());
    check("third_noconn_ends_the_cell_as_noconn: the win stays", CELL(DSYC_NOCONN, 1, 1), cell(1, 0));
}

static void site_that_never_connects_is_silent_and_skipped(void) {
    start(1, 2);
    int other = 0;
    while (g_plays < 100 && next() == 1) {
        struct play n = g_live[0];
        other += n.row == 1 && n.site == 0;
        finish(0, n.site == 0 ? DSY_TRY_NOCONN : DSY_TRY_LOST);
    }
    check("site_that_never_connects_is_silent_and_skipped", CELL(DSYC_NOCONN, 0, 0), cell(0, 0));
    check("site_that_never_connects_is_silent_and_skipped: no strategy there", 0, other);
    check("site_that_never_connects_is_silent_and_skipped: the other site is checked", CELL(DSYC_END, 0, 1), cell(1, 1));
    check("site_that_never_connects_is_silent_and_skipped: 3 + 3 + 1", 7, g_plays);
}

static void unsent_ends_the_cell_as_unsent(void) {
    start(1, 1);
    closed_baseline(1);
    one(DSY_TRY_UNSENT);
    check("unsent_ends_the_cell_as_unsent", CELL(DSYC_UNSENT, 0, 0), cell(1, 0));
    check("unsent_ends_the_cell_as_unsent: it is not repeated", -1, next());

    start(1, 1);
    for (int i = 0; i < 3; i++) one(DSY_TRY_UNSENT);
    check("unsent_ends_the_cell_as_unsent: without a strategy too", CELL(DSYC_UNSENT, 0, 0), cell(0, 0));
}

static void unsent_after_a_win_is_repeated(void) {
    start(1, 1);
    closed_baseline(1);
    one(DSY_TRY_WON);
    one(DSY_TRY_UNSENT);
    check("unsent_after_a_win_is_repeated: the cell goes on", CELL(DSYC_RUN, 1, 1), cell(1, 0));
    one(DSY_TRY_WON);
    one(DSY_TRY_WON);
    check("unsent_after_a_win_is_repeated: 3 of 3", CELL(DSYC_END, 3, 3), cell(1, 0));
    check("unsent_after_a_win_is_repeated: over", -1, next());

    start(1, 1);
    closed_baseline(1);
    one(DSY_TRY_WON);
    one(DSY_TRY_WON);
    one(DSY_TRY_UNSENT);
    one(DSY_TRY_NOCONN);
    check("unsent_after_a_win_is_repeated: counted with the lost connections", CELL(DSYC_RUN, 2, 2), cell(1, 0));
    one(DSY_TRY_UNSENT);
    check("unsent_after_a_win_is_repeated: the third is the last", -1, next());
    check("unsent_after_a_win_is_repeated: the wins stay", CELL(DSYC_NOCONN, 2, 2), cell(1, 0));
}

static void two_in_flight_to_one_site_at_most(void) {
    start(5, 1);
    check("two_in_flight_to_one_site_at_most: baseline", 1, next() == 1 && next() == 1 && next() == 0);
    while (g_nlive) finish(0, DSY_TRY_LOST);
    one(DSY_TRY_LOST);
    check("two_in_flight_to_one_site_at_most: strategies", 1, next() == 1 && next() == 1 && next() == 0);
    check("two_in_flight_to_one_site_at_most: of two rows", 3, (long)(g_live[0].row + g_live[1].row));
}

static void four_in_flight_at_most(void) {
    start(5, 5);
    int n = 0;
    while (n < 10 && next() == 1) n++;
    check("four_in_flight_at_most", 4, n);
    finish(1, DSY_TRY_LOST);
    check("four_in_flight_at_most: one done, one more", 1, next());
    check("four_in_flight_at_most: full again", 0, next());
}

static void a_stopped_attempt_counts_for_nothing(void) {
    start(1, 1);
    next();
    finish(0, DSY_TRY_STOPPED);
    check("a_stopped_attempt_counts_for_nothing", CELL(DSYC_RUN, 0, 0), cell(0, 0));
}

static enum dsy_try_end always_won(struct play n) { return n.row ? DSY_TRY_WON : DSY_TRY_LOST; }
static enum dsy_try_end always_lost(struct play n) { return n.row > 99 ? DSY_TRY_WON : DSY_TRY_LOST; }
static enum dsy_try_end one_wins(struct play n) { return n.row == 2 && n.site == 1 ? DSY_TRY_WON : DSY_TRY_LOST; }

static void total_counts_shrink_when_cells_end(void) {
    start(4, 2);
    check("total_counts_shrink_when_cells_end: all won, (1 + 4) x 2 x 3", 30, play_out(always_won));
    start(4, 2);
    check("total_counts_shrink_when_cells_end: all lost, 2 x 3 + 4 x 2", 14, play_out(always_lost));
    start(4, 2);
    check("total_counts_shrink_when_cells_end: one cell won", 16, play_out(one_wins));
    check("total_counts_shrink_when_cells_end: that cell", CELL(DSYC_END, 3, 3), cell(2, 1));
    check("total_counts_shrink_when_cells_end: beside it", CELL(DSYC_END, 0, 1), cell(2, 0));
}

static void a_column_that_is_off_is_never_played(void) {
#define NAME "a_column_that_is_off_is_never_played"
    start(2, 2);
    dsyc_plan_off(g_p, 1, 1);
    dsyc_plan_off(g_p, 2, 0);
    check(NAME ": two baselines and one cell of each", 8, play_out(always_lost));
    check(NAME ": its own cell is played", CELL(DSYC_END, 0, 1), cell(1, 0));
    start(1, 2);
    dsyc_plan_off(g_p, 0, 1);
    dsyc_plan_off(g_p, 1, 1);
    check(NAME ": nor is a baseline nobody needs", 4, play_out(always_lost));
    start(1, 10);
    check(NAME ": ten columns fit", 40, play_out(always_lost));
#undef NAME
}

static void names_go_into_a_hello_only_when_they_are_names(void) {
#define NAME "names_go_into_a_hello_only_when_they_are_names"
    static const char *const good[] = {"youtube.com", "a", "xn--80ak6aa92e.com", "Rutracker.ORG", "1a.b-c.d"};
    static const char *const bad[] = {"", ".", "a.", ".a", "a..b", "a b", "a\tb", "a_b", "-a.b", "a-.b", "a.-b", "a.b-", "a/b", "a:443", "\xd0\xb0.com", "a\"b", "*"};
    char s[260];
    int ok = 0, no = 0;
    for (size_t i = 0; i < sizeof good / sizeof *good; i++) ok += dsyc_host_ok(good[i]);
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) no += !dsyc_host_ok(bad[i]);
    check(NAME ": good", 5, ok);
    check(NAME ": bad", 17, no);
    memset(s, 'a', sizeof s);
    s[63] = 0;
    check(NAME ": a label of 63", 1, dsyc_host_ok(s));
    s[63] = 'a';
    s[64] = 0;
    check(NAME ": a label of 64", 0, dsyc_host_ok(s));
    for (int i = 0; i < 254; i++) s[i] = i % 32 == 31 ? '.' : 'a';
    s[253] = 0;
    check(NAME ": 253 characters", 1, dsyc_host_ok(s));
    s[253] = 'a';
    s[254] = 0;
    check(NAME ": 254 characters", 0, dsyc_host_ok(s));
#undef NAME
}

static void a_quic_strategy_that_does_not_fit_is_unfit(void) {
#define NAME "a_quic_strategy_that_does_not_fit_is_unfit"
    static const uint8_t here[4] = {127, 0, 0, 1};
    struct dsy_profile p = {.proto = DSY_QUIC, .nstages = 1, .stage = {{.kind = DSY_FAKE, .blob = "0x00", .repeats = 300}}};
    uint32_t ms = 7;
    check(NAME ": 301 packets", DSY_TRY_UNFIT, dsy_try_quic(-1, 0, "q.test", here, 9, 0, &p, &ms));
    p.stage[0].repeats = 1;
    check(NAME ": two are sent, nobody listens", DSY_TRY_LOST, dsy_try_quic(-1, 0, "q.test", here, 9, 0, &p, &ms));
    check(NAME ": the same of a built-in one", DSY_TRY_LOST, dsy_try_quic(-1, 0, "q.test", here, 9, 1, NULL, &ms));
    check(NAME ": without a strategy it is no loss", DSY_TRY_NOCONN, dsy_try_quic(-1, 0, "q.test", here, 9, 0, NULL, &ms));
#undef NAME
}

int main(void) {
    baseline_goes_first();
    open_site_is_not_checked_further();
    all_sites_open_finishes_early();
    lost_first_attempt_ends_the_cell();
    won_first_attempt_gets_two_more();
    noconn_is_repeated_and_not_a_loss();
    third_noconn_ends_the_cell_as_noconn();
    site_that_never_connects_is_silent_and_skipped();
    unsent_ends_the_cell_as_unsent();
    unsent_after_a_win_is_repeated();
    two_in_flight_to_one_site_at_most();
    four_in_flight_at_most();
    a_stopped_attempt_counts_for_nothing();
    total_counts_shrink_when_cells_end();
    a_column_that_is_off_is_never_played();
    names_go_into_a_hello_only_when_they_are_names();
    a_quic_strategy_that_does_not_fit_is_unfit();
    free(g_p);
    return unit_done("dsycheckmatch");
}
