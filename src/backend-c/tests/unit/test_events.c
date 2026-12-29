#include "greatest.h"

#include <stdlib.h>
#include <string.h>

#include "firc/events.h"

static firc_event_t dns_event(const char *name) {
    firc_event_t e;
    memset(&e, 0, sizeof(e));
    e.kind = FIRC_EVENT_DNS;
    e.at = 1000;
    snprintf(e.u.dns.name, sizeof(e.u.dns.name), "%s", name);
    return e;
}

static firc_event_t bypass_event(const char *name) {
    firc_event_t e;
    memset(&e, 0, sizeof(e));
    e.kind = FIRC_EVENT_BYPASS;
    e.at = 1000;
    snprintf(e.u.bypass.name, sizeof(e.u.bypass.name), "%s", name);
    return e;
}

static void fill_runs(unsigned char *p, size_t n, size_t run, size_t gap) {
    for (size_t i = 0; i < n; i++) { p[i] = i % (run + gap) < run ? (unsigned char)(1 + i % 255) : 0; }
}

TEST a_dns_event_comes_back_byte_for_byte(void) {
    static const size_t runs[][2] = {{1, 1}, {1, 2}, {1, 3}, {2, 3}, {1, 254}, {1, 255}, {1, 256}, {255, 3},
                                     {256, 3}, {254, 1}, {1, 0}, {0, 1}, {3, 400}, {400, 4}, {4, 4}, {4, 8}};
    static firc_event_t want[16], got[16];
    firc_event_reset_for_test();
    memset(want, 0, sizeof(want));
    for (size_t i = 0; i < 16; i++) {
        fill_runs((unsigned char *)&want[i].u, sizeof(want[i].u), runs[i][0], runs[i][1]);
        want[i].kind = FIRC_EVENT_DNS;
        want[i].at = -1 - (int64_t)i;
        firc_event_put(&want[i]);
    }
    uint64_t next = 0;
    ASSERT_EQ_FMT((size_t)16, firc_event_read(0, got, 16, &next, NULL), "%zu");
    for (size_t i = 0; i < 16; i++) { ASSERT_MEM_EQ(&want[i], &got[i], sizeof(want[i])); }
    PASS();
}

/* Catches: a seq that does not rise, a cursor that repeats the last event, or kinds mixed up. */
TEST events_come_back_in_order_by_cursor(void) {
    firc_event_reset_for_test();
    firc_event_put_log(FIRC_LOG_INFO, 999, NULL, "started");
    firc_event_t d = dns_event("example.com");
    firc_event_put(&d);

    firc_event_t out[4];
    uint64_t next = 0, dropped = 0;
    ASSERT_EQ_FMT((size_t)2, firc_event_read(0, out, 4, &next, &dropped), "%zu");
    ASSERT_EQ(FIRC_EVENT_LOG, out[0].kind);
    ASSERT_STR_EQ("started", out[0].u.log.text);
    ASSERT_EQ_FMT(999LL, (long long)out[0].at, "%lld");
    ASSERT_EQ(FIRC_EVENT_DNS, out[1].kind);
    ASSERT_STR_EQ("example.com", out[1].u.dns.name);
    ASSERTm("the sequence rises", out[0].seq + 1 == out[1].seq);
    ASSERT_EQ_FMT((unsigned long long)out[1].seq, (unsigned long long)next, "%llu");
    ASSERT_EQ_FMT(0ULL, (unsigned long long)dropped, "%llu");
    ASSERT_EQ_FMTm("nothing new since the cursor", (size_t)0,
                   firc_event_read(next, out, 4, &next, &dropped), "%zu");
    PASS();
}

/* Catches: the dropped count wrong after a wrap, or the oldest kept event not the one after the hole. */
TEST a_reader_that_fell_behind_is_told_how_many_events_it_missed(void) {
    firc_event_reset_for_test();
    for (int i = 0; i < FIRC_EVENTS_RING + 10; i++) {
        char name[32];
        snprintf(name, sizeof(name), "n%d.example", i);
        firc_event_t d = dns_event(name);
        firc_event_put(&d);
    }
    firc_event_t *out = malloc(sizeof(*out) * FIRC_EVENTS_RING);
    ASSERT(out != NULL);
    uint64_t next = 0, dropped = 0;
    size_t n = firc_event_read(1, out, FIRC_EVENTS_RING, &next, &dropped);
    ASSERT_EQ_FMT((size_t)FIRC_EVENTS_RING, n, "%zu");
    ASSERT_EQ_FMTm("seqs 2..10 are gone", 9ULL, (unsigned long long)dropped, "%llu");
    ASSERT_STR_EQ("n10.example", out[0].u.dns.name);
    free(out);
    PASS();
}

/* Catches: a read that ignores `cap`, or a cursor that skips events past it. */
TEST a_page_smaller_than_the_backlog_continues_where_it_stopped(void) {
    firc_event_reset_for_test();
    for (int i = 0; i < 5; i++) { firc_event_put_log(FIRC_LOG_INFO, 1, NULL, "x"); }
    firc_event_t out[2];
    uint64_t next = 0, dropped = 0;
    ASSERT_EQ_FMT((size_t)2, firc_event_read(0, out, 2, &next, &dropped), "%zu");
    ASSERT_EQ_FMT(2ULL, (unsigned long long)next, "%llu");
    ASSERT_EQ_FMT((size_t)2, firc_event_read(next, out, 2, &next, &dropped), "%zu");
    ASSERT_EQ_FMT(3ULL, (unsigned long long)out[0].seq, "%llu");
    ASSERT_EQ_FMT((size_t)1, firc_event_read(next, out, 2, &next, &dropped), "%zu");
    ASSERT_EQ_FMT(5ULL, (unsigned long long)out[0].seq, "%llu");
    PASS();
}

/* Catches: a long text overrunning its slot, or the event dropped instead of cut. */
TEST a_long_text_is_cut_not_dropped(void) {
    firc_event_reset_for_test();
    char big[FIRC_EVENT_TEXT * 2];
    memset(big, 'a', sizeof(big) - 1);
    big[sizeof(big) - 1] = '\0';
    firc_event_put_log(FIRC_LOG_WARN, 1, NULL, big);
    firc_event_t out[1];
    uint64_t next = 0, dropped = 0;
    ASSERT_EQ_FMT((size_t)1, firc_event_read(0, out, 1, &next, &dropped), "%zu");
    ASSERT_EQ_FMT((size_t)FIRC_EVENT_TEXT - 1, strlen(out[0].u.log.text), "%zu");
    PASS();
}

/* Catches: one shared ring, so DNS traffic evicts the daemon's own lines. */
TEST a_log_line_survives_any_number_of_dns_events(void) {
    firc_event_reset_for_test();
    firc_event_put_log(FIRC_LOG_INFO, 1, NULL, "started");
    for (int i = 0; i < 10000; i++) {
        firc_event_t d = dns_event("busy.example");
        firc_event_put(&d);
    }
    firc_event_t *out = malloc(sizeof(*out) * (FIRC_EVENTS_RING + 1));
    ASSERT(out != NULL);
    uint64_t next = 0, dropped = 0;
    size_t n = firc_event_read(0, out, FIRC_EVENTS_RING + 1, &next, &dropped);
    ASSERT_EQ_FMTm("the line and the whole dns ring", (size_t)FIRC_EVENTS_RING + 1, n, "%zu");
    ASSERT_EQ(FIRC_EVENT_LOG, out[0].kind);
    ASSERT_STR_EQ("started", out[0].u.log.text);
    ASSERT_EQ_FMT(1ULL, (unsigned long long)out[0].seq, "%llu");
    ASSERT_EQ_FMTm("the oldest kept dns event follows it", 10001ULL - FIRC_EVENTS_RING + 1,
                   (unsigned long long)out[1].seq, "%llu");
    ASSERT_EQ_FMT(10001ULL, (unsigned long long)next, "%llu");
    free(out);
    PASS();
}

/* Catches: the two rings concatenated instead of merged in seq order. */
TEST both_kinds_come_back_in_one_seq_order(void) {
    firc_event_reset_for_test();
    const char *pattern = "LDDLDLLD";
    for (const char *c = pattern; *c != '\0'; c++) {
        if (*c == 'L') {
            firc_event_put_log(FIRC_LOG_INFO, 1, NULL, "l");
        } else {
            firc_event_t d = dns_event("d");
            firc_event_put(&d);
        }
    }
    firc_event_t out[16];
    uint64_t next = 0, dropped = 0;
    ASSERT_EQ_FMT((size_t)8, firc_event_read(0, out, 16, &next, &dropped), "%zu");
    for (size_t i = 0; i < 8; i++) {
        ASSERT_EQ_FMT((unsigned long long)i + 1, (unsigned long long)out[i].seq, "%llu");
        ASSERT_EQ(pattern[i] == 'L' ? FIRC_EVENT_LOG : FIRC_EVENT_DNS, out[i].kind);
    }
    PASS();
}

/* Catches: a cursor restarting one ring, or skipping the other ring's events between pages. */
TEST pages_continue_across_both_rings(void) {
    firc_event_reset_for_test();
    const char *pattern = "LDDLDLLDDL";
    for (const char *c = pattern; *c != '\0'; c++) {
        if (*c == 'L') {
            firc_event_put_log(FIRC_LOG_INFO, 1, NULL, "l");
        } else {
            firc_event_t d = dns_event("d");
            firc_event_put(&d);
        }
    }
    firc_event_t out[3];
    uint64_t since = 0, next = 0, dropped = 0;
    uint64_t want = 1;
    size_t pages = 0;
    for (;;) {
        size_t n = firc_event_read(since, out, 3, &next, &dropped);
        if (n == 0) { break; }
        pages++;
        ASSERT_EQ_FMT(0ULL, (unsigned long long)dropped, "%llu");
        for (size_t i = 0; i < n; i++) {
            ASSERT_EQ_FMT((unsigned long long)want, (unsigned long long)out[i].seq, "%llu");
            ASSERT_EQ(pattern[want - 1] == 'L' ? FIRC_EVENT_LOG : FIRC_EVENT_DNS, out[i].kind);
            want++;
        }
        ASSERT_EQ_FMT((unsigned long long)out[n - 1].seq, (unsigned long long)next, "%llu");
        since = next;
    }
    ASSERT_EQ_FMT(11ULL, (unsigned long long)want, "%llu");
    ASSERT_EQ_FMT((size_t)4, pages, "%zu");
    PASS();
}

/* Catches: the dropped count taken from one ring's oldest or from the total. */
TEST dropped_counts_exactly_the_missing_seqs_in_a_mixed_wrap(void) {
    firc_event_reset_for_test();
    firc_event_put_log(FIRC_LOG_INFO, 1, NULL, "one");
    firc_event_put_log(FIRC_LOG_INFO, 1, NULL, "two");
    firc_event_put_log(FIRC_LOG_INFO, 1, NULL, "three");
    for (int i = 0; i < FIRC_EVENTS_RING + 5; i++) {
        firc_event_t d = dns_event("d");
        firc_event_put(&d);
    }
    firc_event_t out[4];
    uint64_t next = 0, dropped = 0;
    ASSERT_EQ_FMT((size_t)4, firc_event_read(1, out, 4, &next, &dropped), "%zu");
    ASSERT_EQ_FMT(2ULL, (unsigned long long)out[0].seq, "%llu");
    ASSERT_EQ_FMT(3ULL, (unsigned long long)out[1].seq, "%llu");
    ASSERT_EQ_FMT(9ULL, (unsigned long long)out[2].seq, "%llu");
    ASSERT_EQ_FMT(10ULL, (unsigned long long)out[3].seq, "%llu");
    ASSERT_EQ_FMT(5ULL, (unsigned long long)dropped, "%llu");
    ASSERT_EQ_FMT(10ULL, (unsigned long long)next, "%llu");
    ASSERT_EQ_FMT((size_t)4, firc_event_read(next, out, 4, &next, &dropped), "%zu");
    ASSERT_EQ_FMTm("the hole is told once", 0ULL, (unsigned long long)dropped, "%llu");
    ASSERT_EQ_FMT(11ULL, (unsigned long long)out[0].seq, "%llu");
    PASS();
}

/* Catches: a first read from cursor 0 reporting events lost. */
TEST a_first_read_reports_nothing_dropped(void) {
    firc_event_reset_for_test();
    for (int i = 0; i < FIRC_EVENTS_RING + 50; i++) {
        firc_event_t d = dns_event("d");
        firc_event_put(&d);
    }
    firc_event_t out[1];
    uint64_t next = 0, dropped = 99;
    ASSERT_EQ_FMT((size_t)1, firc_event_read(0, out, 1, &next, &dropped), "%zu");
    ASSERT_EQ_FMT(51ULL, (unsigned long long)out[0].seq, "%llu");
    ASSERT_EQ_FMT(0ULL, (unsigned long long)dropped, "%llu");
    PASS();
}

/* Catches: bypass events routed to a ring of their own. */
TEST a_bypass_event_shares_the_dns_ring_and_its_order(void) {
    firc_event_reset_for_test();
    firc_event_put_log(FIRC_LOG_INFO, 1, NULL, "started");
    firc_event_t d1 = dns_event("first.example");
    firc_event_put(&d1);
    firc_event_t b = bypass_event("bypassed.example");
    firc_event_put(&b);
    firc_event_t d2 = dns_event("second.example");
    firc_event_put(&d2);

    firc_event_t out[4];
    uint64_t next = 0, dropped = 0;
    ASSERT_EQ_FMT((size_t)4, firc_event_read(0, out, 4, &next, &dropped), "%zu");
    ASSERT_EQ(FIRC_EVENT_LOG, out[0].kind);
    ASSERT_EQ(FIRC_EVENT_DNS, out[1].kind);
    ASSERT_STR_EQ("first.example", out[1].u.dns.name);
    ASSERT_EQ(FIRC_EVENT_BYPASS, out[2].kind);
    ASSERT_STR_EQ("bypassed.example", out[2].u.bypass.name);
    ASSERT_EQ(FIRC_EVENT_DNS, out[3].kind);
    ASSERT_STR_EQ("second.example", out[3].u.dns.name);
    for (size_t i = 0; i + 1 < 4; i++) {
        ASSERTm("the sequence rises across kinds", out[i].seq + 1 == out[i + 1].seq);
    }

    firc_event_reset_for_test();
    firc_event_put_log(FIRC_LOG_INFO, 1, NULL, "started");
    firc_event_t first_dns = dns_event("first.example");
    firc_event_put(&first_dns);
    for (int i = 0; i < FIRC_EVENTS_RING; i++) {
        firc_event_t bp = bypass_event("push.example");
        firc_event_put(&bp);
    }
    firc_event_t *out2 = malloc(sizeof(*out2) * (FIRC_EVENTS_RING + 1));
    ASSERT(out2 != NULL);
    uint64_t next2 = 0, dropped2 = 0;
    size_t n2 = firc_event_read(0, out2, FIRC_EVENTS_RING + 1, &next2, &dropped2);
    ASSERT_EQ_FMTm("the log line survives the bypass flood", (size_t)FIRC_EVENTS_RING + 1, n2, "%zu");
    ASSERT_EQ(FIRC_EVENT_LOG, out2[0].kind);
    ASSERT_STR_EQ("started", out2[0].u.log.text);
    for (size_t i = 1; i < n2; i++) {
        ASSERTm("4096 bypass events pushed the earlier dns event out of the shared ring",
                out2[i].kind == FIRC_EVENT_BYPASS);
    }
    free(out2);
    PASS();
}

/* Catches: warnings sharing the debug/info ring, so a burst of lower lines evicts them. */
TEST a_warning_survives_any_number_of_lower_lines(void) {
    firc_event_reset_for_test();
    firc_event_put_log(FIRC_LOG_WARN, 1, NULL, "w");
    firc_event_put_log(FIRC_LOG_ERROR, 1, NULL, "e");
    for (int i = 0; i < 10000; i++) { firc_event_put_log(FIRC_LOG_INFO, 1, NULL, "low"); }
    firc_event_t *out = malloc(sizeof(*out) * (FIRC_EVENTS_LOG_RING + 2));
    ASSERT(out != NULL);
    uint64_t next = 0, dropped = 0;
    size_t n = firc_event_read(0, out, FIRC_EVENTS_LOG_RING + 2, &next, &dropped);
    ASSERT_EQ_FMT((size_t)FIRC_EVENTS_LOG_RING + 2, n, "%zu");
    ASSERT_STR_EQ("w", out[0].u.log.text);
    ASSERT_EQ(FIRC_LOG_WARN, out[0].u.log.level);
    ASSERT_STR_EQ("e", out[1].u.log.text);
    ASSERT_EQ(FIRC_LOG_ERROR, out[1].u.log.level);
    ASSERT_EQ_FMTm("the oldest kept lower line follows them", 10002ULL - FIRC_EVENTS_LOG_RING + 1,
                   (unsigned long long)out[2].seq, "%llu");
    free(out);
    PASS();
}

/* Catches: a warning ring of another size than 256, or warnings that never wrap. */
TEST the_warning_ring_keeps_the_last_256(void) {
    firc_event_reset_for_test();
    ASSERT_EQ(256, FIRC_EVENTS_WARN_RING);
    for (int i = 0; i < 256 + 10; i++) {
        char text[16];
        snprintf(text, sizeof(text), "w%d", i);
        firc_event_put_log(i % 2 ? FIRC_LOG_WARN : FIRC_LOG_ERROR, 1, NULL, text);
    }
    firc_event_t out[300];
    uint64_t next = 0, dropped = 0;
    ASSERT_EQ_FMT((size_t)256, firc_event_read(0, out, 300, &next, &dropped), "%zu");
    ASSERT_STR_EQ("w10", out[0].u.log.text);
    ASSERT_EQ_FMT(11ULL, (unsigned long long)out[0].seq, "%llu");
    ASSERT_STR_EQ("w265", out[255].u.log.text);
    PASS();
}

static void put_by_letter(char c) {
    switch (c) {
    case 'L': firc_event_put_log(FIRC_LOG_INFO, 1, NULL, "l"); break;
    case 'B': firc_event_put_log(FIRC_LOG_DEBUG, 1, NULL, "b"); break;
    case 'W': firc_event_put_log(FIRC_LOG_WARN, 1, NULL, "w"); break;
    case 'E': firc_event_put_log(FIRC_LOG_ERROR, 1, NULL, "e"); break;
    default: {
        firc_event_t d = dns_event("d");
        firc_event_put(&d);
    }
    }
}

static bool is_letter(const firc_event_t *e, char c) {
    switch (c) {
    case 'L': return e->kind == FIRC_EVENT_LOG && e->u.log.level == FIRC_LOG_INFO;
    case 'B': return e->kind == FIRC_EVENT_LOG && e->u.log.level == FIRC_LOG_DEBUG;
    case 'W': return e->kind == FIRC_EVENT_LOG && e->u.log.level == FIRC_LOG_WARN;
    case 'E': return e->kind == FIRC_EVENT_LOG && e->u.log.level == FIRC_LOG_ERROR;
    default: return e->kind == FIRC_EVENT_DNS;
    }
}

/* Catches: a cursor restarting one of the rings, or the pages skipping or repeating an event of another. */
TEST pages_continue_across_every_ring(void) {
    firc_event_reset_for_test();
    const char *pattern = "LWDEBDWLLEDWBD";
    for (const char *c = pattern; *c != '\0'; c++) { put_by_letter(*c); }
    firc_event_t out[3];
    uint64_t since = 0, next = 0, dropped = 0;
    uint64_t want = 1;
    for (;;) {
        size_t n = firc_event_read(since, out, 3, &next, &dropped);
        if (n == 0) { break; }
        ASSERT_EQ_FMT(0ULL, (unsigned long long)dropped, "%llu");
        for (size_t i = 0; i < n; i++) {
            ASSERT_EQ_FMT((unsigned long long)want, (unsigned long long)out[i].seq, "%llu");
            ASSERTm(pattern + want - 1, is_letter(&out[i], pattern[want - 1]));
            want++;
        }
        since = next;
    }
    ASSERT_EQ_FMT((unsigned long long)strlen(pattern) + 1, (unsigned long long)want, "%llu");
    PASS();
}

/* Catches: the dropped count taken from one ring when the warning ring wrapped between two kept lines. */
TEST dropped_counts_the_warnings_the_warning_ring_lost(void) {
    firc_event_reset_for_test();
    firc_event_put_log(FIRC_LOG_INFO, 1, NULL, "one");
    firc_event_put_log(FIRC_LOG_INFO, 1, NULL, "two");
    firc_event_put_log(FIRC_LOG_INFO, 1, NULL, "three");
    for (int i = 0; i < FIRC_EVENTS_WARN_RING + 5; i++) { firc_event_put_log(FIRC_LOG_WARN, 1, NULL, "w"); }
    firc_event_put_log(FIRC_LOG_INFO, 1, NULL, "four");
    firc_event_t out[4];
    uint64_t next = 0, dropped = 0;
    ASSERT_EQ_FMT((size_t)4, firc_event_read(1, out, 4, &next, &dropped), "%zu");
    ASSERT_EQ_FMT(2ULL, (unsigned long long)out[0].seq, "%llu");
    ASSERT_EQ_FMT(3ULL, (unsigned long long)out[1].seq, "%llu");
    ASSERT_EQ_FMT(9ULL, (unsigned long long)out[2].seq, "%llu");
    ASSERT_EQ_FMT(10ULL, (unsigned long long)out[3].seq, "%llu");
    ASSERT_EQ_FMT(5ULL, (unsigned long long)dropped, "%llu");
    firc_event_t *rest = malloc(sizeof(*rest) * FIRC_EVENTS_WARN_RING);
    ASSERT(rest != NULL);
    size_t n = firc_event_read(next, rest, FIRC_EVENTS_WARN_RING, &next, &dropped);
    ASSERT_EQ_FMT((size_t)FIRC_EVENTS_WARN_RING - 1, n, "%zu");
    ASSERT_EQ_FMTm("the hole is told once", 0ULL, (unsigned long long)dropped, "%llu");
    ASSERT_STR_EQ("four", rest[n - 1].u.log.text);
    free(rest);
    PASS();
}

/* Catches: debug lines sharing the info ring, so a debug burst evicts capture and sync lines. */
TEST an_info_line_survives_any_number_of_debug_lines(void) {
    firc_event_reset_for_test();
    ASSERT_EQ(512, FIRC_EVENTS_DEBUG_RING);
    firc_event_put_log(FIRC_LOG_INFO, 1, NULL, "capture started");
    for (int i = 0; i < 10000; i++) { firc_event_put_log(FIRC_LOG_DEBUG, 1, NULL, "pass"); }
    firc_event_t *out = malloc(sizeof(*out) * (FIRC_EVENTS_DEBUG_RING + 1));
    ASSERT(out != NULL);
    uint64_t next = 0, dropped = 0;
    size_t n = firc_event_read(0, out, FIRC_EVENTS_DEBUG_RING + 1, &next, &dropped);
    ASSERT_EQ_FMT((size_t)FIRC_EVENTS_DEBUG_RING + 1, n, "%zu");
    ASSERT_STR_EQ("capture started", out[0].u.log.text);
    ASSERT_EQ(FIRC_LOG_INFO, out[0].u.log.level);
    ASSERT_EQ_FMTm("the oldest kept debug line follows it", 10001ULL - FIRC_EVENTS_DEBUG_RING + 1,
                   (unsigned long long)out[1].seq, "%llu");
    ASSERT_EQ(FIRC_LOG_DEBUG, out[n - 1].u.log.level);
    free(out);
    PASS();
}

SUITE(events) {
    RUN_TEST(a_dns_event_comes_back_byte_for_byte);
    RUN_TEST(events_come_back_in_order_by_cursor);
    RUN_TEST(a_reader_that_fell_behind_is_told_how_many_events_it_missed);
    RUN_TEST(a_page_smaller_than_the_backlog_continues_where_it_stopped);
    RUN_TEST(a_long_text_is_cut_not_dropped);
    RUN_TEST(a_log_line_survives_any_number_of_dns_events);
    RUN_TEST(both_kinds_come_back_in_one_seq_order);
    RUN_TEST(pages_continue_across_both_rings);
    RUN_TEST(dropped_counts_exactly_the_missing_seqs_in_a_mixed_wrap);
    RUN_TEST(a_first_read_reports_nothing_dropped);
    RUN_TEST(a_bypass_event_shares_the_dns_ring_and_its_order);
    RUN_TEST(a_warning_survives_any_number_of_lower_lines);
    RUN_TEST(the_warning_ring_keeps_the_last_256);
    RUN_TEST(pages_continue_across_every_ring);
    RUN_TEST(an_info_line_survives_any_number_of_debug_lines);
    RUN_TEST(dropped_counts_the_warnings_the_warning_ring_lost);
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_SUITE(events);
    GREATEST_MAIN_END();
}
