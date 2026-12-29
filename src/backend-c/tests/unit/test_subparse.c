#include "greatest.h"
#include "test_ids.h"

#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include <unistd.h>

#include "firc/subparse.h"
#include "firc/match.h"
#include "firc/log.h"

TEST type_detection(void)
{
    ASSERT_STR_EQ("namespace", firc_sub_detect_type("example.com"));
    ASSERT_STR_EQ("namespace", firc_sub_detect_type("sub.example.net"));
    ASSERT_STR_EQ("subnet", firc_sub_detect_type("10.0.0.0/8"));
    ASSERT_STR_EQ("subnet", firc_sub_detect_type("192.168.1.1"));
    ASSERT_STR_EQ("subnet6", firc_sub_detect_type("fd00::/8"));
    ASSERT_STR_EQ("subnet6", firc_sub_detect_type("2001:db8::1"));
    ASSERT_STR_EQ("wildcard", firc_sub_detect_type("*.example.com"));
    ASSERT_STR_EQ("regex", firc_sub_detect_type("^example\\.com$"));
    ASSERT_STR_EQ("namespace", firc_sub_detect_type("300.1.2.3"));
    PASS();
}

/* Catches: a prefix whose digits overflow int on the multiply and wrap to a valid length. */
TEST a_prefix_too_long_to_count_is_not_a_subnet(void)
{
    ASSERT(strcmp("subnet6", firc_sub_detect_type("::/4294967296")) != 0);
    ASSERT(strcmp("subnet6", firc_sub_detect_type("::/9999999999")) != 0);
    ASSERT(strcmp("subnet6", firc_sub_detect_type("::/2147483648")) != 0);
    ASSERT_STR_EQ("subnet6", firc_sub_detect_type("::/0000000000128"));
    PASS();
}

/* Catches: an underscore label or a trailing dot guessed as an unanchored regex that routes other names. */
TEST a_name_a_list_carries_is_not_guessed_to_be_a_regex(void) {
    ASSERT_STR_EQm("an underscore label is an ordinary name", "namespace",
                   firc_sub_detect_type("_dmarc.example.com"));
    ASSERT_STR_EQm("and so is _acme-challenge", "namespace",
                   firc_sub_detect_type("_acme-challenge.example.com"));
    ASSERT_STR_EQm("a root dot is folded, not promoted", "namespace",
                   firc_sub_detect_type("example.com."));
    PASS();
}

/* Catches: a wildcard such as `a*.` typed as a regex because it happens to compile. */
TEST a_wildcard_that_compiles_as_a_regex_is_still_a_wildcard(void) {
    ASSERT_STR_EQ("wildcard", firc_sub_detect_type("*.example.com"));
    ASSERT_STR_EQ("wildcard", firc_sub_detect_type("a*.example.com"));
    ASSERT_STR_EQ("wildcard", firc_sub_detect_type("a?.example.com"));
    PASS();
}

/* Catches: an unrecognisable line, such as a raw UTF-8 name, promoted to a regex. */
TEST a_line_that_is_nothing_recognisable_is_refused(void) {
    ASSERT_STR_EQm("an IDN as typed cannot be queried at all", "",
                   firc_sub_detect_type("\xd1\x8f\xd0\xbd\xd0\xb4\xd0\xb5\xd0\xba\xd1\x81.com"));
    ASSERT_STR_EQm("a URL is not a name", "", firc_sub_detect_type("https://vk.com"));
    ASSERT_STR_EQ("", firc_sub_detect_type("user@example.com"));
    ASSERT_STR_EQ("regex", firc_sub_detect_type("^example\\.com$"));
    ASSERT_STR_EQ("regex", firc_sub_detect_type("^r[0-9]+\\.example\\.io$"));
    ASSERT_STR_EQm("a class", "regex", firc_sub_detect_type("^r[0-9]\\.example\\.io$"));
    ASSERT_STR_EQm("an alternation inside a group", "regex",
                   firc_sub_detect_type("^(a|b)\\.example\\.com$"));
    ASSERT_STR_EQm("a group", "regex", firc_sub_detect_type("^(a|b)\\.example\\.com$"));
    ASSERT_STR_EQm("a repetition count", "regex", firc_sub_detect_type("^ab{2}\\.example\\.com$"));
    ASSERT_STR_EQm("an escape", "regex", firc_sub_detect_type("^a\\d\\.example\\.com$"));
    PASS();
}

/* Catches: a line like `||example.com^` stored as a regex whose empty branch matches every name. */
TEST a_pattern_that_matches_anything_is_not_a_rule(void) {
    const char *never[] = {
        "^|$",
        "^.*$",
        "^.+$",
        "^a|b\\.example\\.com$",
        "||example.com^",
        "[Adblock Plus 2.0]",
        "^$",
        "^\\d*$",
        "^[a-z]$",
        "^[a-z0-9]+$",
        "^[a-z-]+\\.[a-z]+$",
        "^\\w+\\.\\w+$",
        "^\\w+\\.\\w+\\.\\w+$",
        "^.+\\..+\\..+$",
        "^.+\\..+$",
    };
    for (size_t i = 0; i < sizeof(never) / sizeof(never[0]); i++) {
        ASSERT_STR_EQm(never[i], "", firc_sub_detect_type(never[i]));
    }
    ASSERT_STR_EQ("regex", firc_sub_detect_type("^example\\.com$"));
    ASSERT_STR_EQ("regex", firc_sub_detect_type("^(a|b)\\.example\\.com$"));
    PASS();
}

/* Catches: a line with a PCRE2 control verb such as (*ACCEPT), hidden or not, typed as a regex. */
TEST a_control_verb_is_not_a_rule(void) {
    const char *verbs[] = {
        "^ads(*ACCEPT)$",
        "^vk(*ACCEPT)$",
        "^a(*ACCEPT)b$",
        "^(*ACCEPT)$",
        "^x(*SKIP)y$",
        "^x(*THEN)y$",
    };
    for (size_t i = 0; i < sizeof(verbs) / sizeof(verbs[0]); i++) {
        ASSERT_STR_EQm(verbs[i], "", firc_sub_detect_type(verbs[i]));
    }
    ASSERT_STR_EQm("hidden behind an inline comment", "",
                   firc_sub_detect_type("^ads(?#[)(*ACCEPT)$"));
    ASSERT_STR_EQm("hidden behind a quoted run", "",
                   firc_sub_detect_type("^ads\\Q[\\E(*ACCEPT)$"));

    ASSERT_STR_EQ("regex", firc_sub_detect_type("^(a|b)\\.example\\.com$"));
    ASSERT_STR_EQ("regex", firc_sub_detect_type("^a\\*b\\.example\\.com$"));
    PASS();
}

/* Catches: the usability check run on the bare line, storing a wrapped pattern that never compiles. */
TEST a_pattern_that_only_compiles_unwrapped_is_dropped(void) {
    firc_sub_rules_t rules;
    firc_sub_rules_init(&rules);
    ASSERT_EQ(FIRC_OK, firc_sub_parse_rules("^abc\\Q\\Z\n"
                                            "^(?x)abc #$\n"
                                            "^ok\\.example\\.com$\n",
                                            &rules));
    ASSERT_EQ_FMTm("only the one that survives wrapping", (size_t)1, rules.n, "%zu");
    ASSERT_STR_EQ("\\A(?:^ok\\.example\\.com$)\\z", firc_sub_rules_text(&rules, 0));
    firc_rule_matcher_t *m = firc_rule_matcher_new(FIRC_RULE_REGEX, firc_sub_rules_text(&rules, 0));
    ASSERT(m != NULL);
    ASSERT(firc_rule_matcher_ok(m));
    firc_rule_matcher_free(m);
    firc_sub_rules_free(&rules);
    PASS();
}

TEST derived_regex_is_anchored_by_construction(void) {
    firc_sub_rules_t rules;
    firc_sub_rules_init(&rules);
    ASSERT_EQ(FIRC_OK, firc_sub_parse_rules("^v|q$\n^example\\.com$", &rules));
    ASSERT_EQ(2, (int)rules.n);

    ASSERT_STR_EQ("regex", firc_sub_rules_type(&rules, 0));
    ASSERT_STR_EQm("wrapped, not stored as written", "\\A(?:^v|q$)\\z", firc_sub_rules_text(&rules, 0));
    firc_rule_matcher_t *m = firc_rule_matcher_new(FIRC_RULE_REGEX, firc_sub_rules_text(&rules, 0));
    ASSERT(m != NULL);
    ASSERT_FALSEm("vk.com must not route", firc_rule_matcher_match(m, "vk.com"));
    ASSERT_FALSEm("nor anything ending in q", firc_rule_matcher_match(m, "example.q"));
    ASSERTm("what the line did claim still matches", firc_rule_matcher_match(m, "v"));
    firc_rule_matcher_free(m);

    m = firc_rule_matcher_new(FIRC_RULE_REGEX, firc_sub_rules_text(&rules, 1));
    ASSERT(m != NULL);
    ASSERT(firc_rule_matcher_match(m, "example.com"));
    ASSERT_FALSE(firc_rule_matcher_match(m, "not-example.com"));
    firc_rule_matcher_free(m);

    firc_sub_rules_free(&rules);
    PASS();
}

TEST an_unanchored_line_is_never_called_a_regex(void) {
    ASSERT_STR_EQm("adblock syntax is not a regex", "", firc_sub_detect_type("||example.com^"));
    ASSERT_STR_EQm("nor with options", "",
                   firc_sub_detect_type("||ads.example.com^$third-party"));
    ASSERT_STR_EQm("a bare alternation is not intent", "",
                   firc_sub_detect_type("a|b.example.com"));
    ASSERT_STR_EQ("", firc_sub_detect_type("example.com|"));
    ASSERT_STR_EQm("nor an unanchored class", "", firc_sub_detect_type("r[0-9]\\.example\\.io"));
    ASSERT_STR_EQm("anchored at the head only", "", firc_sub_detect_type("^ads"));
    ASSERT_STR_EQm("anchored at the tail only", "", firc_sub_detect_type("example\\.com$"));
    ASSERT_STR_EQ("regex", firc_sub_detect_type("^example\\.com$"));
    ASSERT_STR_EQ("regex", firc_sub_detect_type("^r[0-9]+\\.example\\.io$"));
    PASS();
}

/* Catches: an untyped line stored with type "", which makes every Save of the group a 400. */
TEST a_line_with_no_type_is_dropped(void) {
    const char *list =
        "example.com\n"
        "0.0.0.0 tracker.example\n"
        "||ads.example.net^\n"
        "https://vk.com\n"
        "aa:bb:cc:dd:ee:ff\n"
        "010.0.0.1\n"
        ":::\n"
        "good.example.org\n";
    firc_sub_rules_t rules;
    firc_sub_rules_init(&rules);
    ASSERT_EQ(FIRC_OK, firc_sub_parse_rules(list, &rules));
    ASSERT_EQ_FMTm("only the names and the hosts line's name", (size_t)3, rules.n, "%zu");
    for (size_t i = 0; i < rules.n; i++) {
        ASSERTm("and every one kept has a type",
                firc_sub_rules_type(&rules, i) != NULL && firc_sub_rules_type(&rules, i)[0] != '\0');
    }
    firc_sub_rules_free(&rules);
    PASS();
}

TEST parse_dedup_and_comments(void)
{
    const char *list =
        "# comment\n"
        "example.com\n"
        "example.com\n"
        "  spaced.example.com  \n"
        "\n"
        "a.com,b.com\r\nc.com";
    firc_sub_rules_t rules;
    firc_sub_rules_init(&rules);
    ASSERT_EQ(FIRC_OK, firc_sub_parse_rules(list, &rules));
    ASSERT_EQ(5u, (unsigned)rules.n);
    ASSERT_STR_EQ("example.com", firc_sub_rules_text(&rules, 0));
    ASSERT_STR_EQ("spaced.example.com", firc_sub_rules_text(&rules, 1));
    ASSERT_STR_EQ("a.com", firc_sub_rules_text(&rules, 2));
    ASSERT_STR_EQ("b.com", firc_sub_rules_text(&rules, 3));
    ASSERT_STR_EQ("c.com", firc_sub_rules_text(&rules, 4));
    for (size_t i = 0; i < rules.n; i++) {
        ASSERT(firc_sub_rules_enable(&rules, i));
        ASSERT_FALSE(firc_id_is_zero(firc_sub_rules_id(&rules, i)));
    }
    firc_sub_rules_free(&rules);
    PASS();
}

TEST is_due_logic(void)
{
    firc_group_list_t *l = firc_group_list_new();
    ASSERT(l != NULL);
    bool enable = true;
    firc_strset(&l->url, "https://example.com/list.txt");
    l->interval = 3600;
    l->last_update = 0;
    l->last_check = 0;
    ASSERT(firc_sub_is_due(enable, l, 1000000));
    l->last_check = 999000;
    ASSERT_FALSE(firc_sub_is_due(enable, l, 1000000));
    ASSERT(firc_sub_is_due(enable, l, 999000 + 3600));
    enable = false;
    ASSERT_FALSE(firc_sub_is_due(enable, l, 999000 + 7200));
    enable = true;
    l->interval = 0;
    ASSERT_FALSE(firc_sub_is_due(enable, l, 999000 + 7200));
    firc_group_list_free(l);
    PASS();
}

/* A list of `n` distinct names, one per line. */
static char *name_list(size_t n) {
    size_t cap = n * 24 + 1;
    char *list = malloc(cap);
    if (list == NULL) { return NULL; }
    size_t at = 0;
    for (size_t i = 0; i < n; i++) {
        at += (size_t)snprintf(list + at, cap - at, "host%07zu.example.com\n", i);
    }
    return list;
}

static double seconds_to_parse(size_t n, size_t *out_rules) {
    char *list = name_list(n);
    if (list == NULL) { return -1.0; }
    struct timespec t0, t1;
    firc_sub_rules_t rules;
    firc_sub_rules_init(&rules);
    clock_gettime(CLOCK_MONOTONIC, &t0);
    firc_err_t err = firc_sub_parse_rules(list, &rules);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    size_t got = rules.n;
    firc_sub_rules_free(&rules);
    free(list);
    if (out_rules != NULL) { *out_rules = got; }
    if (err != FIRC_OK) { return -1.0; }
    return (double)(t1.tv_sec - t0.tv_sec) + (double)(t1.tv_nsec - t0.tv_nsec) / 1e9;
}

static double best_parse(size_t n, int trials) {
    double best = -1.0;
    for (int i = 0; i < trials; i++) {
        size_t got = 0;
        double t = seconds_to_parse(n, &got);
        if (t > 0.0 && got == n && (best < 0.0 || t < best)) { best = t; }
    }
    return best;
}

/* Catches: a quadratic parse, which blocks the loop thread for minutes on a large list. */
TEST a_big_list_does_not_take_the_thread_for_seconds(void) {
    size_t got = 0;
    (void)seconds_to_parse(20000, &got);
    double small = seconds_to_parse(50000, &got);
    ASSERT_EQ_FMTm("every line is a rule", (size_t)50000, got, "%zu");
    double large = seconds_to_parse(200000, &got);
    ASSERT_EQ_FMTm("every line is a rule", (size_t)200000, got, "%zu");
    ASSERT(small > 0.0 && large > 0.0);
    if (large / small >= 8.0 && large < 30.0) {
        small = best_parse(50000, 5);
        large = best_parse(200000, 5);
        ASSERT(small > 0.0 && large > 0.0);
    }
    ASSERTm("four times the lines must not cost sixteen times the time", large / small < 8.0);
    PASS();
}

/* Catches: a regex line split at the comma in `{1,3}` instead of kept whole. */
TEST a_comma_inside_a_repetition_count_is_not_a_separator(void) {
    firc_sub_rules_t rules;
    firc_sub_rules_init(&rules);
    ASSERT_EQ(FIRC_OK, firc_sub_parse_rules("^ads[0-9]{1,3}\\.example\\.com$\n"
                                            "^cdn\\d{2,4}\\.example\\.net$\n"
                                            "a.example.com,b.example.com\n",
                                            &rules));
    ASSERT_EQ_FMTm("two regexes and two names", (size_t)4, rules.n, "%zu");
    ASSERT_STR_EQ("regex", firc_sub_rules_type(&rules, 0));
    ASSERT_STR_EQm("kept whole", "\\A(?:^ads[0-9]{1,3}\\.example\\.com$)\\z",
                   firc_sub_rules_text(&rules, 0));
    ASSERT_STR_EQ("regex", firc_sub_rules_type(&rules, 1));
    ASSERT_STR_EQm("still split when the line is not a rule", "namespace", firc_sub_rules_type(&rules, 2));
    ASSERT_STR_EQ("a.example.com", firc_sub_rules_text(&rules, 2));
    ASSERT_STR_EQ("b.example.com", firc_sub_rules_text(&rules, 3));
    firc_sub_rules_free(&rules);
    PASS();
}

/* Catches: the dropped count counting the pieces of split lines instead of lines. */
TEST the_dropped_count_counts_lines(void) {
    firc_sub_rules_t rules;
    firc_sub_rules_init(&rules);
    size_t dropped = 99;
    ASSERT_EQ(FIRC_OK, firc_sub_parse_rules_counted("bad name,also junk\n"
                                                    "ok.example.com\n",
                                                    &rules, &dropped));
    ASSERT_EQ_FMT((size_t)1, rules.n, "%zu");
    ASSERT_EQ_FMTm("one line was junk, not the two pieces it was cut into", (size_t)1, dropped, "%zu");
    firc_sub_rules_free(&rules);
    PASS();
}

/* Catches: a list line stored unfolded, or two lines that fold alike stored as two rules. */
TEST a_list_line_is_stored_folded_like_a_query(void) {
    firc_sub_rules_t rules;
    firc_sub_rules_init(&rules);
    ASSERT_EQ(FIRC_OK, firc_sub_parse_rules("Google.COM.\n"
                                            "google.com\n"
                                            "*.Example.COM\n"
                                            "^Ads[0-9]+\\.example\\.com$\n",
                                            &rules));
    ASSERT_EQ_FMTm("two forms of one name are one rule", (size_t)3, rules.n, "%zu");
    ASSERT_STR_EQ("google.com", firc_sub_rules_text(&rules, 0));
    ASSERT_STR_EQ("namespace", firc_sub_rules_type(&rules, 0));
    ASSERT_STR_EQ("*.example.com", firc_sub_rules_text(&rules, 1));
    ASSERT_STR_EQ("wildcard", firc_sub_rules_type(&rules, 1));
    ASSERT_STR_EQ("\\A(?:^Ads[0-9]+\\.example\\.com$)\\z", firc_sub_rules_text(&rules, 2));
    firc_sub_rules_free(&rules);
    PASS();
}

/* Catches: a rule's type copied per rule instead of pointing at the one interned word. */
TEST the_type_is_one_word_shared_by_every_rule(void) {
    firc_sub_rules_t rules;
    firc_sub_rules_init(&rules);
    ASSERT_EQ(FIRC_OK, firc_sub_parse_rules("a.example.com\nb.example.com\n", &rules));
    ASSERT_EQ((size_t)2, rules.n);
    ASSERT(firc_sub_rules_type(&rules, 0) == firc_sub_rules_type(&rules, 1));
    ASSERT(firc_sub_rules_type(&rules, 0) == firc_rule_type_intern("namespace"));
    ASSERT_STR_EQ("", firc_rule_type_intern("nonsense"));
    ASSERT_STR_EQ("", firc_rule_type_intern(NULL));
    firc_sub_rules_free(&rules);
    PASS();
}

/* Catches: comments, blanks, repeats or split lines counted as dropped, warning on a clean list. */
TEST an_ordinary_list_is_parsed_without_complaint(void) {
    firc_sub_rules_t rules;
    firc_sub_rules_init(&rules);
    size_t dropped = 99;
    ASSERT_EQ(FIRC_OK, firc_sub_parse_rules_counted("# a comment\n"
                                                    "\n"
                                                    "a.example.com,b.example.com\n"
                                                    "a.example.com\n"
                                                    "^ok\\.example\\.com$\n",
                                                    &rules, &dropped));
    ASSERT_EQ_FMTm("the duplicate collapsed", (size_t)3, rules.n, "%zu");
    ASSERT_EQ_FMTm("and nothing counted as junk", (size_t)0, dropped, "%zu");
    firc_sub_rules_free(&rules);
    PASS();
}

/* Catches: repeated lines in a large list stored more than once. */
TEST duplicates_are_still_collapsed_at_size(void) {
    const size_t N = 20000;
    size_t cap = N * 24 + 1;
    char *list = malloc(cap);
    ASSERT(list != NULL);
    size_t at = 0;
    for (size_t i = 0; i < N; i++) {
        at += (size_t)snprintf(list + at, cap - at, "d%05zu.example.com\n", i % (N / 2));
    }
    firc_sub_rules_t rules;
    firc_sub_rules_init(&rules);
    ASSERT_EQ(FIRC_OK, firc_sub_parse_rules(list, &rules));
    ASSERT_EQ_FMTm("each distinct line once", N / 2, rules.n, "%zu");
    firc_sub_rules_free(&rules);
    free(list);
    PASS();
}

static bool count_progress(void *ud, size_t lines) {
    size_t *calls = ud;
    (*calls)++;
    (void)lines;
    return true;
}

static bool abort_progress(void *ud, size_t lines) {
    (void)ud;
    (void)lines;
    return false;
}

/* Catches: progress reported at the wrong interval, or an aborted parse leaving rules in `out`. */
TEST parse_reports_progress_every_20000_lines_and_can_abort(void) {
    char *list = name_list(45000);
    ASSERT(list != NULL);

    firc_sub_rules_t rs;
    firc_sub_rules_init(&rs);
    size_t calls = 0;
    ASSERT_EQ(FIRC_OK, firc_sub_parse_rules_progress(list, &rs, NULL, count_progress, &calls));
    ASSERT_EQ_FMT((size_t)2, calls, "%zu");
    ASSERT_EQ_FMT((size_t)45000, rs.n, "%zu");
    firc_sub_rules_free(&rs);

    firc_sub_rules_init(&rs);
    ASSERT_EQ(FIRC_ERR_CANCELED,
              firc_sub_parse_rules_progress(list, &rs, NULL, abort_progress, NULL));
    ASSERT_EQ_FMT((size_t)0, rs.n, "%zu");
    firc_sub_rules_free(&rs);

    free(list);
    PASS();
}

/* Catches: a refused or cancelled parse changing a rule set the caller had already filled. */
TEST a_prefilled_out_survives_a_refused_or_cancelled_parse(void) {
    firc_sub_rules_t out;
    firc_sub_rules_init(&out);
    ASSERT_EQ(FIRC_OK, firc_sub_rules_push(&out, "example.com", "namespace", true, test_random_id()));

    firc_sub_parse_stats_t st;
    ASSERT_EQ(FIRC_ERR_INVAL, firc_sub_parse_rules_stats("<!DOCTYPE html>", 15, &out, &st, NULL, NULL));
    ASSERT_EQ_FMT((size_t)1, out.n, "%zu");
    ASSERT_STR_EQ("example.com", firc_sub_rules_text(&out, 0));

    char *list = name_list(45000);
    ASSERT(list != NULL);
    ASSERT_EQ(FIRC_ERR_CANCELED, firc_sub_parse_rules_stats(list, strlen(list), &out, &st, abort_progress, NULL));
    ASSERT_EQ_FMT((size_t)1, out.n, "%zu");
    ASSERT_STR_EQ("example.com", firc_sub_rules_text(&out, 0));
    free(list);

    firc_sub_rules_free(&out);
    PASS();
}

static const char *answer_of(const firc_sub_rules_t *rs, size_t i) {
    const char *a = firc_sub_rules_answer(rs, i);
    return a != NULL ? a : "(none)";
}

TEST a_hosts_line_gives_one_rule_per_name(void) {
    firc_sub_rules_t rules;
    firc_sub_rules_init(&rules);
    size_t dropped = 99;
    ASSERT_EQ(FIRC_OK, firc_sub_parse_rules_counted("162.159.138.232 discord.com updates.discord.com\n", &rules,
                                                    &dropped));
    ASSERT_EQ_FMT((size_t)2, rules.n, "%zu");
    ASSERT_EQ_FMT((size_t)0, dropped, "%zu");
    ASSERT_STR_EQ("discord.com", firc_sub_rules_text(&rules, 0));
    ASSERT_STR_EQ("updates.discord.com", firc_sub_rules_text(&rules, 1));
    for (size_t i = 0; i < rules.n; i++) {
        ASSERT_STR_EQ(FIRC_RULE_DOMAIN, firc_sub_rules_type(&rules, i));
        ASSERT_STR_EQ(FIRC_RULE_DOMAIN, firc_sub_rules_list_type(&rules, i));
        ASSERT_STR_EQ("162.159.138.232", answer_of(&rules, i));
        ASSERT_EQ(NULL, firc_sub_rules_proto(&rules, i));
    }
    firc_sub_rules_free(&rules);
    PASS();
}

TEST two_addresses_for_one_name_are_two_rules(void) {
    firc_sub_rules_t rules;
    firc_sub_rules_init(&rules);
    ASSERT_EQ(FIRC_OK, firc_sub_parse_rules("1.2.3.4 a.example\n5.6.7.8 a.example\n", &rules));
    ASSERT_EQ_FMT((size_t)2, rules.n, "%zu");
    ASSERT_STR_EQ("a.example", firc_sub_rules_text(&rules, 0));
    ASSERT_STR_EQ("1.2.3.4", answer_of(&rules, 0));
    ASSERT_STR_EQ("a.example", firc_sub_rules_text(&rules, 1));
    ASSERT_STR_EQ("5.6.7.8", answer_of(&rules, 1));
    ASSERT_FALSE(firc_id_equal(firc_sub_rules_id(&rules, 0), firc_sub_rules_id(&rules, 1)));
    firc_sub_rules_free(&rules);
    PASS();
}

TEST the_same_pair_twice_is_one_rule(void) {
    firc_sub_rules_t rules;
    firc_sub_rules_init(&rules);
    size_t dropped = 99;
    ASSERT_EQ(FIRC_OK, firc_sub_parse_rules_counted("1.2.3.4 A.Example\n"
                                                    "1.2.3.4\ta.example.\n"
                                                    "2001:DB8::10 a.example\n"
                                                    "2001:db8::0:10 a.example\n"
                                                    "a.example\n",
                                                    &rules, &dropped));
    ASSERT_EQ_FMT((size_t)3, rules.n, "%zu");
    ASSERT_EQ_FMT((size_t)0, dropped, "%zu");
    ASSERT_STR_EQ("1.2.3.4", answer_of(&rules, 0));
    ASSERT_STR_EQ("2001:db8::10", answer_of(&rules, 1));
    ASSERT_STR_EQ("a.example", firc_sub_rules_text(&rules, 2));
    ASSERT_EQ(NULL, firc_sub_rules_answer(&rules, 2));
    firc_sub_rules_free(&rules);
    PASS();
}

TEST a_hosts_line_comment_is_cut(void) {
    firc_sub_rules_t rules;
    firc_sub_rules_init(&rules);
    size_t dropped = 99;
    ASSERT_EQ(FIRC_OK, firc_sub_parse_rules_counted("10.0.0.1 a.lan # nas\n10.0.0.2 b.lan#tv box\n", &rules,
                                                    &dropped));
    ASSERT_EQ_FMT((size_t)2, rules.n, "%zu");
    ASSERT_EQ_FMT((size_t)0, dropped, "%zu");
    ASSERT_STR_EQ("a.lan", firc_sub_rules_text(&rules, 0));
    ASSERT_STR_EQ("10.0.0.1", answer_of(&rules, 0));
    ASSERT_STR_EQ("b.lan", firc_sub_rules_text(&rules, 1));
    ASSERT_STR_EQ("10.0.0.2", answer_of(&rules, 1));
    firc_sub_rules_free(&rules);
    PASS();
}

TEST a_v6_hosts_line_parses(void) {
    firc_sub_rules_t rules;
    firc_sub_rules_init(&rules);
    ASSERT_EQ(FIRC_OK, firc_sub_parse_rules("2001:db8::10 example.org\n::ffff:1.2.3.4 v.example\n", &rules));
    ASSERT_EQ_FMT((size_t)2, rules.n, "%zu");
    ASSERT_STR_EQ("example.org", firc_sub_rules_text(&rules, 0));
    ASSERT_STR_EQ(FIRC_RULE_DOMAIN, firc_sub_rules_type(&rules, 0));
    ASSERT_STR_EQ("2001:db8::10", answer_of(&rules, 0));
    ASSERT_STR_EQ("::ffff:1.2.3.4", answer_of(&rules, 1));
    firc_sub_rules_free(&rules);
    PASS();
}

TEST a_lone_ip_is_still_a_subnet(void) {
    firc_sub_rules_t rules;
    firc_sub_rules_init(&rules);
    size_t dropped = 99;
    ASSERT_EQ(FIRC_OK, firc_sub_parse_rules_counted("10.0.0.1\n  2001:db8::1  \n10.0.0.2 # gateway\n", &rules,
                                                    &dropped));
    ASSERT_EQ_FMT((size_t)2, rules.n, "%zu");
    ASSERT_EQ_FMTm("an address with only a comment is no hosts line", (size_t)1, dropped, "%zu");
    ASSERT_STR_EQ("10.0.0.1", firc_sub_rules_text(&rules, 0));
    ASSERT_STR_EQ(FIRC_RULE_SUBNET, firc_sub_rules_type(&rules, 0));
    ASSERT_EQ(NULL, firc_sub_rules_answer(&rules, 0));
    ASSERT_STR_EQ("2001:db8::1", firc_sub_rules_text(&rules, 1));
    ASSERT_STR_EQ(FIRC_RULE_SUBNET6, firc_sub_rules_type(&rules, 1));
    ASSERT_EQ(NULL, firc_sub_rules_answer(&rules, 1));
    firc_sub_rules_free(&rules);
    PASS();
}

TEST a_bad_name_on_a_hosts_line_is_a_drop(void) {
    firc_sub_rules_t rules;
    firc_sub_rules_init(&rules);
    size_t dropped = 99;
    ASSERT_EQ(FIRC_OK, firc_sub_parse_rules_counted("10.0.0.1 good.lan bad..lan also!bad\n"
                                                    "10.0.0.2 fine.lan\n",
                                                    &rules, &dropped));
    ASSERT_EQ_FMT((size_t)2, rules.n, "%zu");
    ASSERT_STR_EQ("good.lan", firc_sub_rules_text(&rules, 0));
    ASSERT_STR_EQ("fine.lan", firc_sub_rules_text(&rules, 1));
    ASSERT_EQ_FMT((size_t)1, dropped, "%zu");
    firc_sub_rules_free(&rules);
    PASS();
}

TEST localhost_lines_give_no_rule(void) {
    firc_sub_rules_t rules;
    firc_sub_rules_init(&rules);
    size_t dropped = 99;
    ASSERT_EQ(FIRC_OK, firc_sub_parse_rules_counted("127.0.0.1 localhost\n"
                                                    "127.0.0.1 localhost.localdomain LocalHost local\n"
                                                    "255.255.255.255 broadcasthost\n"
                                                    "::1 ip6-localhost ip6-loopback\n"
                                                    "127.0.0.1 localhost nas.lan\n",
                                                    &rules, &dropped));
    ASSERT_EQ_FMT((size_t)1, rules.n, "%zu");
    ASSERT_EQ_FMT((size_t)0, dropped, "%zu");
    ASSERT_STR_EQ("nas.lan", firc_sub_rules_text(&rules, 0));
    ASSERT_STR_EQ("127.0.0.1", answer_of(&rules, 0));
    firc_sub_rules_free(&rules);
    PASS();
}

TEST ip6_header_lines_give_no_rule(void) {
    firc_sub_rules_t rules;
    firc_sub_rules_init(&rules);
    size_t dropped = 99;
    ASSERT_EQ(FIRC_OK, firc_sub_parse_rules_counted("ff00::0 ip6-localnet\n"
                                                    "ff00::0 ip6-mcastprefix\n"
                                                    "ff02::1 ip6-allnodes\n"
                                                    "ff02::2 IP6-AllRouters\n"
                                                    "ff02::3 ip6-allhosts nas6.lan\n",
                                                    &rules, &dropped));
    ASSERT_EQ_FMT((size_t)1, rules.n, "%zu");
    ASSERT_EQ_FMT((size_t)0, dropped, "%zu");
    ASSERT_STR_EQ("nas6.lan", firc_sub_rules_text(&rules, 0));
    ASSERT_STR_EQ("ff02::3", answer_of(&rules, 0));
    firc_sub_rules_free(&rules);
    PASS();
}

TEST a_name_that_only_starts_like_localhost_is_kept(void) {
    firc_sub_rules_t rules;
    firc_sub_rules_init(&rules);
    ASSERT_EQ(FIRC_OK, firc_sub_parse_rules("10.0.0.1 localhost.lan local.lan\n", &rules));
    ASSERT_EQ_FMT((size_t)2, rules.n, "%zu");
    ASSERT_STR_EQ("localhost.lan", firc_sub_rules_text(&rules, 0));
    ASSERT_STR_EQ("local.lan", firc_sub_rules_text(&rules, 1));
    firc_sub_rules_free(&rules);
    PASS();
}

TEST the_same_line_has_the_same_id_in_every_parse(void) {
    static const char first[] = "a.example\n10.0.0.0/8\n1.2.3.4 host.example\n";
    static const char second[] = "new.example\n1.2.3.4 host.example\na.example\n10.0.0.0/8\n";
    firc_sub_rules_t a, b;
    firc_sub_rules_init(&a);
    firc_sub_rules_init(&b);
    ASSERT_EQ(FIRC_OK, firc_sub_parse_rules(first, &a));
    ASSERT_EQ(FIRC_OK, firc_sub_parse_rules(second, &b));
    ASSERT_EQ_FMT((size_t)3, a.n, "%zu");
    ASSERT_EQ_FMT((size_t)4, b.n, "%zu");
    ASSERT(firc_id_equal(a.v[0].id, b.v[2].id));
    ASSERT(firc_id_equal(a.v[1].id, b.v[3].id));
    ASSERT(firc_id_equal(a.v[2].id, b.v[1].id));
    ASSERT_FALSE(firc_id_equal(a.v[0].id, a.v[1].id));
    ASSERT_FALSE(firc_id_equal(b.v[0].id, b.v[2].id));
    firc_sub_rules_free(&a);
    firc_sub_rules_free(&b);
    PASS();
}

TEST ids_stay_unique_past_the_birthday_bound_of_32_bits(void) {
    const size_t n = 300000;
    char *list = name_list(n);
    ASSERT(list != NULL);
    firc_sub_rules_t rs;
    firc_sub_rules_init(&rs);
    ASSERT_EQ(FIRC_OK, firc_sub_parse_rules(list, &rs));
    free(list);
    ASSERT_EQ_FMT(n, rs.n, "%zu");
    firc_id_set_t seen = {NULL, 0, 0};
    size_t twice = 0, zero = 0;
    for (size_t i = 0; i < rs.n; i++) {
        zero += firc_id_is_zero(rs.v[i].id);
        twice += firc_id_set_contains(&seen, rs.v[i].id);
        ASSERT_EQ(FIRC_OK, firc_id_set_add(&seen, rs.v[i].id));
    }
    firc_id_set_free(&seen);
    firc_sub_rules_free(&rs);
    ASSERT_EQ_FMT((size_t)0, twice, "%zu");
    ASSERT_EQ_FMT((size_t)0, zero, "%zu");
    PASS();
}

TEST a_list_repeated_twice_is_the_list_once(void) {
    const size_t n = 300000;
    char *list = name_list(n);
    ASSERT(list != NULL);
    size_t len = strlen(list);
    char *twice = malloc(2 * len + 2);
    ASSERT(twice != NULL);
    memcpy(twice, list, len);
    twice[len] = '\n';
    memcpy(twice + len + 1, list, len + 1);
    firc_sub_rules_t a, b;
    firc_sub_rules_init(&a);
    firc_sub_rules_init(&b);
    ASSERT_EQ(FIRC_OK, firc_sub_parse_rules(list, &a));
    ASSERT_EQ(FIRC_OK, firc_sub_parse_rules(twice, &b));
    free(list);
    free(twice);
    ASSERT_EQ_FMT(n, b.n, "%zu");
    ASSERT_EQ_FMT(a.text_len, b.text_len, "%zu");
    ASSERT_EQ(a.digest, b.digest);
    firc_sub_rules_free(&a);
    firc_sub_rules_free(&b);
    PASS();
}

static uint64_t digest_of(const char *list) {
    firc_sub_rules_t rs;
    firc_sub_rules_init(&rs);
    uint64_t d = firc_sub_parse_rules(list, &rs) == FIRC_OK ? rs.digest : 0;
    firc_sub_rules_free(&rs);
    return d;
}

TEST a_digest_is_of_the_rules_not_of_the_bytes(void) {
    uint64_t want = digest_of("a.example\nb.example\n");
    ASSERT(want != 0);
    ASSERT_EQ(want, digest_of("# dated 2026\nb.example\n\na.example\na.example\n"));
    ASSERT(want != digest_of("a.example\nc.example\n"));
    ASSERT(want != digest_of("a.example\n"));
    ASSERT(want != digest_of("a.example\nb.example\nc.example\n"));
    ASSERT(digest_of("ab.example\nc.example\n") != digest_of("a.example\nbc.example\n"));
    ASSERT(digest_of("1.2.3.4 a.example\n") != digest_of("5.6.7.8 a.example\n"));
    PASS();
}

static uint64_t digest_of_one(const char *type, const char *proto, const char *ports) {
    firc_sub_rules_t rs;
    firc_sub_rules_init(&rs);
    uint64_t d = firc_sub_rules_push_spec(&rs, "10.0.0.0/8", type, true, (firc_id_t){{1, 0, 0, 0}}, proto, ports) == FIRC_OK
                     ? rs.digest
                     : 0;
    firc_sub_rules_free(&rs);
    return d;
}

TEST a_digest_tells_types_protocols_and_ports_apart(void) {
    uint64_t want = digest_of_one(FIRC_RULE_SUBNET, "tcp", "53");
    ASSERT(want != 0);
    ASSERT_EQ(want, digest_of_one(FIRC_RULE_SUBNET, "tcp", "53"));
    ASSERT(want != digest_of_one(FIRC_RULE_SUBNET, "udp", "53"));
    ASSERT(want != digest_of_one(FIRC_RULE_SUBNET, "tcp", "54"));
    ASSERT(want != digest_of_one(FIRC_RULE_SUBNET, "tcp5", "3"));
    ASSERT(want != digest_of_one(FIRC_RULE_DOMAIN, "tcp", "53"));
    ASSERT_EQ(digest_of_one(FIRC_RULE_SUBNET, NULL, NULL), digest_of_one(FIRC_RULE_SUBNET, "", ""));
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    RUN_TEST(type_detection);
    RUN_TEST(a_prefix_too_long_to_count_is_not_a_subnet);
    RUN_TEST(a_name_a_list_carries_is_not_guessed_to_be_a_regex);
    RUN_TEST(a_wildcard_that_compiles_as_a_regex_is_still_a_wildcard);
    RUN_TEST(a_line_that_is_nothing_recognisable_is_refused);
    RUN_TEST(a_pattern_that_matches_anything_is_not_a_rule);
    RUN_TEST(a_control_verb_is_not_a_rule);
    RUN_TEST(a_pattern_that_only_compiles_unwrapped_is_dropped);
    RUN_TEST(derived_regex_is_anchored_by_construction);
    RUN_TEST(an_unanchored_line_is_never_called_a_regex);
    RUN_TEST(a_line_with_no_type_is_dropped);
    RUN_TEST(parse_dedup_and_comments);
    RUN_TEST(a_big_list_does_not_take_the_thread_for_seconds);
    RUN_TEST(a_comma_inside_a_repetition_count_is_not_a_separator);
    RUN_TEST(the_dropped_count_counts_lines);
    RUN_TEST(an_ordinary_list_is_parsed_without_complaint);
    RUN_TEST(a_list_line_is_stored_folded_like_a_query);
    RUN_TEST(the_type_is_one_word_shared_by_every_rule);
    RUN_TEST(duplicates_are_still_collapsed_at_size);
    RUN_TEST(parse_reports_progress_every_20000_lines_and_can_abort);
    RUN_TEST(is_due_logic);
    RUN_TEST(a_prefilled_out_survives_a_refused_or_cancelled_parse);
    RUN_TEST(a_hosts_line_gives_one_rule_per_name);
    RUN_TEST(two_addresses_for_one_name_are_two_rules);
    RUN_TEST(the_same_pair_twice_is_one_rule);
    RUN_TEST(a_hosts_line_comment_is_cut);
    RUN_TEST(a_v6_hosts_line_parses);
    RUN_TEST(a_lone_ip_is_still_a_subnet);
    RUN_TEST(a_bad_name_on_a_hosts_line_is_a_drop);
    RUN_TEST(localhost_lines_give_no_rule);
    RUN_TEST(ip6_header_lines_give_no_rule);
    RUN_TEST(a_name_that_only_starts_like_localhost_is_kept);
    RUN_TEST(the_same_line_has_the_same_id_in_every_parse);
    RUN_TEST(a_list_repeated_twice_is_the_list_once);
    RUN_TEST(ids_stay_unique_past_the_birthday_bound_of_32_bits);
    RUN_TEST(a_digest_is_of_the_rules_not_of_the_bytes);
    RUN_TEST(a_digest_tells_types_protocols_and_ports_apart);
    GREATEST_MAIN_END();
}
