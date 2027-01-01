#define _GNU_SOURCE /* NOLINT(bugprone-reserved-identifier) */

#include "greatest.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "firc/tuntraffic.h"
#include "tmpdirs.h"

#define SAVE_MS 600000

static char g_dir[64];
static char g_path[96];
static char g_ram[96];
static firc_tuntraffic_t *g_t;

static void setup(void *ud)
{
    (void)ud;
    setenv("TZ", "MSK-3", 1);
    snprintf(g_dir, sizeof g_dir, "/tmp/firc_traffic_XXXXXX");
    if (tmpdirs_make(g_dir) == NULL) {
        abort();
    }
    snprintf(g_path, sizeof g_path, "%s/state/traffic", g_dir);
    snprintf(g_ram, sizeof g_ram, "%s/run/traffic", g_dir);
}

static void teardown(void *ud)
{
    (void)ud;
    firc_tuntraffic_free(g_t);
    g_t = NULL;
    tmpdirs_sweep();
}

static time_t msk(int y, int mo, int d, int h, int mi, int s)
{
    struct tm tm = {.tm_year = y - 1900, .tm_mon = mo - 1, .tm_mday = d, .tm_hour = h, .tm_min = mi, .tm_sec = s};
    return timegm(&tm) - 3 * 3600;
}

static void start(const char *ids)
{
    firc_tunnel_t tun[4];
    memset(tun, 0, sizeof tun);
    firc_tunnels_t all = {0};
    all.t = tun;
    for (; ids[all.n] != 0; all.n++) {
        tun[all.n].id[0] = ids[all.n];
    }
    if (g_t == NULL) {
        g_t = firc_tuntraffic_new(g_path, g_ram, 0);
    }
    firc_tuntraffic_keep(g_t, &all);
}

static void stop(void)
{
    firc_tuntraffic_free(g_t);
    g_t = NULL;
}

static const char *sums(const char *id, time_t now)
{
    static char out[128];
    firc_traffic_t s = firc_tuntraffic_of(g_t, id, now);
    snprintf(out, sizeof out, "day %llu %llu month %llu %llu", (unsigned long long)s.day.rx,
             (unsigned long long)s.day.tx, (unsigned long long)s.month.rx, (unsigned long long)s.month.tx);
    return out;
}

static size_t slurp(char *buf, size_t cap)
{
    FILE *f = fopen(g_path, "re");
    size_t n = f != NULL ? fread(buf, 1, cap - 1, f) : 0;
    if (f != NULL) {
        fclose(f);
    }
    buf[n] = 0;
    return n;
}

static void put(const char *text, size_t n)
{
    char dir[80];
    snprintf(dir, sizeof dir, "%s/state", g_dir);
    mkdir(dir, 0700);
    FILE *f = fopen(g_path, "we");
    if (f != NULL) {
        fwrite(text, 1, n, f);
        fclose(f);
    }
}

static bool appears(int ms)
{
    for (int i = 0; i < ms / 10; i++) {
        if (access(g_path, F_OK) == 0) {
            return true;
        }
        usleep(10000);
    }
    return false;
}

TEST the_first_sample_is_only_a_baseline(void)
{
    time_t now = msk(2026, 12, 10, 12, 0, 0);
    start("a");
    firc_tuntraffic_device(g_t, "a", "opkgtun2", 5000, 700, now);
    ASSERT_STR_EQ("day 0 0 month 0 0", sums("a", now));
    firc_tuntraffic_device(g_t, "a", "opkgtun2", 5300, 750, now + 10);
    ASSERT_STR_EQ("day 300 50 month 300 50", sums("a", now));
    PASS();
}

TEST a_counter_that_went_back_counts_whole_and_the_other_by_its_growth(void)
{
    time_t now = msk(2026, 12, 10, 12, 0, 0);
    start("a");
    firc_tuntraffic_device(g_t, "a", "tunvless0", 5000, 700, now);
    firc_tuntraffic_device(g_t, "a", "tunvless0", 40, 900, now + 10);
    ASSERT_STR_EQ("day 40 200 month 40 200", sums("a", now));
    PASS();
}

TEST a_device_that_was_gone_counts_whole_when_it_is_back(void)
{
    time_t now = msk(2026, 12, 10, 12, 0, 0);
    start("a");
    firc_tuntraffic_device(g_t, "a", "tunvless0", 0, 0, now);
    firc_tuntraffic_device(g_t, "a", "tunvless0", 1000, 100, now + 10);
    firc_tuntraffic_device(g_t, "a", "tunvless0", 0, 0, now + 20);
    firc_tuntraffic_device(g_t, "a", "tunvless0", 1500, 150, now + 30);
    ASSERT_STR_EQ("day 2500 250 month 2500 250", sums("a", now));
    PASS();
}

TEST another_device_of_the_tunnel_starts_with_a_baseline(void)
{
    time_t now = msk(2026, 12, 10, 12, 0, 0);
    start("a");
    firc_tuntraffic_device(g_t, "a", "tunvless0", 100, 10, now);
    firc_tuntraffic_device(g_t, "a", "opkgtun4", 9000, 900, now + 10);
    firc_tuntraffic_device(g_t, "a", "opkgtun4", 9007, 903, now + 20);
    ASSERT_STR_EQ("day 7 3 month 7 3", sums("a", now));
    PASS();
}

TEST two_sources_of_one_tunnel_add_up_and_leave_the_other_tunnel_alone(void)
{
    time_t now = msk(2026, 12, 10, 12, 0, 0);
    start("ab");
    firc_tuntraffic_device(g_t, "a", "tunvless0", 0, 0, now);
    firc_tuntraffic_add(g_t, "a", 1000, 20, now);
    firc_tuntraffic_device(g_t, "a", "tunvless0", 300, 4, now + 10);
    firc_tuntraffic_add(g_t, "a", 5, 1, now + 10);
    firc_tuntraffic_add(g_t, "zz", 77, 77, now + 10);
    ASSERT_STR_EQ("day 1305 25 month 1305 25", sums("a", now));
    ASSERT_STR_EQ("day 0 0 month 0 0", sums("b", now));
    ASSERT_STR_EQ("day 0 0 month 0 0", sums("zz", now));
    PASS();
}

TEST local_midnight_starts_the_day_and_keeps_the_month(void)
{
    start("a");
    firc_tuntraffic_add(g_t, "a", 100, 10, msk(2026, 12, 10, 20, 0, 0));
    ASSERT_STR_EQ("day 100 10 month 100 10", sums("a", msk(2026, 12, 10, 23, 59, 59)));
    ASSERT_STR_EQ("day 0 0 month 100 10", sums("a", msk(2026, 12, 11, 0, 0, 0)));
    firc_tuntraffic_add(g_t, "a", 7, 1, msk(2026, 12, 11, 0, 0, 5));
    ASSERT_STR_EQ("day 7 1 month 107 11", sums("a", msk(2026, 12, 11, 0, 0, 5)));
    PASS();
}

TEST a_new_month_starts_both(void)
{
    start("a");
    firc_tuntraffic_add(g_t, "a", 100, 10, msk(2026, 11, 30, 23, 59, 50));
    firc_tuntraffic_add(g_t, "a", 7, 1, msk(2026, 12, 1, 0, 0, 0));
    ASSERT_STR_EQ("day 7 1 month 7 1", sums("a", msk(2026, 12, 1, 0, 0, 0)));
    ASSERT_STR_EQ("day 0 0 month 0 0", sums("a", msk(2027, 12, 1, 0, 0, 0)));
    PASS();
}

TEST a_clock_that_is_not_set_rolls_nothing(void)
{
    time_t now = msk(2026, 12, 10, 12, 0, 0);
    start("a");
    firc_tuntraffic_add(g_t, "a", 100, 10, now);
    firc_tuntraffic_add(g_t, "a", 7, 1, 30);
    firc_tuntraffic_add(g_t, "a", 2, 2, msk(2025, 12, 31, 23, 59, 59));
    ASSERT_STR_EQ("day 109 13 month 109 13", sums("a", 40));
    ASSERT_STR_EQ("day 109 13 month 109 13", sums("a", now));
    PASS();
}

TEST bytes_before_the_first_set_clock_go_to_the_day_it_shows(void)
{
    time_t now = msk(2026, 12, 10, 12, 0, 0);
    start("a");
    firc_tuntraffic_add(g_t, "a", 100, 10, 30);
    ASSERT_STR_EQ("day 100 10 month 100 10", sums("a", now));
    ASSERT_STR_EQ("day 0 0 month 100 10", sums("a", now + 86400));
    PASS();
}

TEST an_earlier_date_is_believed_after_an_hour_and_not_at_boot(void)
{
    start("a");
    firc_tuntraffic_add(g_t, "a", 100, 10, msk(2026, 12, 10, 12, 0, 0));
    firc_tuntraffic_add(g_t, "a", 1, 1, msk(2026, 10, 12, 10, 45, 0));
    ASSERT_STR_EQ("day 101 11 month 101 11", sums("a", msk(2026, 10, 12, 11, 44, 59)));
    ASSERT_STR_EQ("day 101 11 month 101 11", sums("a", msk(2026, 12, 10, 12, 5, 0)));
    ASSERT_STR_EQ("day 101 11 month 101 11", sums("a", msk(2026, 12, 9, 12, 0, 0)));
    ASSERT_STR_EQ("day 101 11 month 101 11", sums("a", msk(2026, 12, 9, 12, 59, 59)));
    ASSERT_STR_EQ("day 0 0 month 101 11", sums("a", msk(2026, 12, 9, 13, 0, 0)));
    ASSERT_STR_EQ("day 0 0 month 101 11", sums("a", msk(2026, 11, 30, 12, 0, 0)));
    ASSERT_STR_EQ("day 0 0 month 0 0", sums("a", msk(2026, 11, 30, 13, 0, 0)));
    PASS();
}

TEST a_stop_writes_and_the_next_start_goes_on(void)
{
    time_t now = msk(2026, 12, 10, 12, 0, 0);
    start("ab");
    firc_tuntraffic_add(g_t, "a", 90000000000, 10, now);
    firc_tuntraffic_add(g_t, "b", 1, 2, now);
    firc_tuntraffic_device(g_t, "a", "opkgtun2", 400, 40, now);
    stop();
    char text[512];
    slurp(text, sizeof text);
    ASSERT_STR_EQ("{\"day\":20261210,\"tunnels\":[{\"id\":\"a\",\"day\":[90000000000,10],\"month\":[90000000000,10]},"
                  "{\"id\":\"b\",\"day\":[1,2],\"month\":[1,2]}]}\n",
                  text);
    start("ab");
    ASSERT_STR_EQ("day 90000000000 10 month 90000000000 10", sums("a", now));
    firc_tuntraffic_device(g_t, "a", "opkgtun2", 500, 50, now);
    ASSERT_STR_EQ("day 90000000000 10 month 90000000000 10", sums("a", now));
    ASSERT_STR_EQ("day 1 2 month 1 2", sums("b", now));
    PASS();
}

TEST a_start_on_the_next_day_keeps_the_month_only(void)
{
    static const char text[] = "{\"day\":20261210,\"tunnels\":[{\"id\":\"a\",\"day\":[3,4],\"month\":[50,60]}]}";
    put(text, sizeof text - 1);
    start("a");
    ASSERT_STR_EQ("day 3 4 month 50 60", sums("a", 5));
    ASSERT_STR_EQ("day 0 0 month 50 60", sums("a", msk(2026, 12, 11, 8, 0, 0)));
    PASS();
}

TEST a_cut_file_at_any_length_loads_as_empty(void)
{
    static const char text[] = "{\"day\":20261210,\"tunnels\":[{\"id\":\"a\",\"day\":[3,4],\"month\":[50,60]}]}";
    time_t now = msk(2026, 12, 10, 12, 0, 0);
    for (size_t n = 0; n < sizeof text - 1; n++) {
        put(text, n);
        start("a");
        ASSERT_STR_EQ("day 0 0 month 0 0", sums("a", now));
        stop();
    }
    put(text, sizeof text - 1);
    start("a");
    ASSERT_STR_EQ("day 3 4 month 50 60", sums("a", now));
    PASS();
}

TEST a_foreign_file_loads_as_empty(void)
{
    static const char *const text[] = {
        "[]",
        "tunnels: []\n",
        "{\"day\":20261210}",
        "{\"day\":\"20261210\",\"tunnels\":[{\"id\":\"a\",\"day\":[3,4],\"month\":[50,60]}]}",
        "{\"day\":12,\"tunnels\":[{\"id\":\"a\",\"day\":[3,4],\"month\":[50,60]}]}",
        "{\"day\":20261210,\"tunnels\":[{\"id\":\"a\",\"day\":[3,4],\"month\":[50,60]},{\"id\":\"b\",\"day\":[3,4]}]}",
        "{\"day\":20261210,\"tunnels\":[{\"id\":\"a\",\"day\":[-3,4],\"month\":[50,60]}]}",
        "{\"day\":20261210,\"tunnels\":[{\"id\":\"a\",\"day\":[3,4],\"month\":[50,1e300]}]}",
        "{\"day\":20261210,\"tunnels\":[{\"id\":\"a\",\"day\":[3,4],\"month\":[50,60,70]}]}",
        "{\"day\":20261210,\"tunnels\":[{\"id\":\"a\",\"day\":[3,4.5],\"month\":[50,60]}]}",
        "{\"day\":20261210,\"tunnels\":[{\"id\":7,\"day\":[3,4],\"month\":[50,60]},"
        "{\"id\":\"a\",\"day\":[3,4],\"month\":[50,60]}]}",
    };
    for (size_t i = 0; i < sizeof text / sizeof text[0]; i++) {
        put(text[i], strlen(text[i]));
        start("a");
        ASSERT_STR_EQm(text[i], "day 0 0 month 0 0", sums("a", msk(2026, 12, 10, 12, 0, 0)));
        stop();
    }
    PASS();
}

TEST a_deleted_tunnel_loses_its_numbers_here_and_in_the_file(void)
{
    time_t now = msk(2026, 12, 10, 12, 0, 0);
    start("ab");
    firc_tuntraffic_add(g_t, "a", 100, 10, now);
    firc_tuntraffic_add(g_t, "b", 1, 2, now);
    stop();
    start("b");
    ASSERT_STR_EQ("day 1 2 month 1 2", sums("b", now));
    stop();
    char text[512];
    slurp(text, sizeof text);
    ASSERT_STR_EQ("{\"day\":20261210,\"tunnels\":[{\"id\":\"b\",\"day\":[1,2],\"month\":[1,2]}]}\n", text);
    start("ab");
    ASSERT_STR_EQ("day 0 0 month 0 0", sums("a", now));
    PASS();
}

TEST the_file_is_written_every_600_s_at_most_and_only_after_a_change(void)
{
    time_t now = msk(2026, 12, 10, 12, 0, 0);
    start("a");
    firc_tuntraffic_add(g_t, "a", 100, 10, now);
    firc_tuntraffic_save(g_t, SAVE_MS - 1);
    ASSERT_FALSEm("sooner than 600 s after the start", appears(150));
    firc_tuntraffic_save(g_t, SAVE_MS);
    ASSERTm("600 s after the start", appears(3000));
    firc_tuntraffic_flush(g_t);
    unlink(g_path);
    firc_tuntraffic_device(g_t, "a", "tunvless0", 500, 50, now);
    firc_tuntraffic_device(g_t, "a", "tunvless0", 500, 50, now + 10);
    firc_tuntraffic_add(g_t, "a", 0, 0, now);
    firc_tuntraffic_save(g_t, 2 * SAVE_MS);
    ASSERT_FALSEm("nothing changed", appears(150));
    firc_tuntraffic_add(g_t, "a", 1, 0, now);
    firc_tuntraffic_save(g_t, 2 * SAVE_MS + 1);
    ASSERTm("changed", appears(3000));
    firc_tuntraffic_flush(g_t);
    unlink(g_path);
    firc_tuntraffic_add(g_t, "a", 1, 0, now);
    firc_tuntraffic_save(g_t, 3 * SAVE_MS);
    ASSERT_FALSEm("sooner than 600 s after the last write", appears(150));
    firc_tuntraffic_save(g_t, 3 * SAVE_MS + 1);
    ASSERTm("600 s after the last write", appears(3000));
    PASS();
}

TEST switched_off_the_file_moves_to_ram_and_back_with_its_numbers(void)
{
    time_t now = msk(2026, 12, 10, 12, 0, 0);
    start("a");
    firc_tuntraffic_add(g_t, "a", 100, 10, now);
    stop();
    start("a");
    ASSERT_EQ(0, access(g_path, F_OK));
    firc_tuntraffic_place(g_t, false);
    ASSERT_EQ(0, access(g_ram, F_OK));
    ASSERT(access(g_path, F_OK) != 0);
    firc_tuntraffic_add(g_t, "a", 5, 1, now);
    stop();
    ASSERT(access(g_path, F_OK) != 0);
    start("a");
    ASSERT_STR_EQ("day 105 11 month 105 11", sums("a", now));
    firc_tuntraffic_place(g_t, true);
    ASSERT_EQ(0, access(g_path, F_OK));
    ASSERT(access(g_ram, F_OK) != 0);
    stop();
    start("a");
    ASSERT_STR_EQ("day 105 11 month 105 11", sums("a", now));
    PASS();
}

TEST a_place_that_cannot_be_written_leaves_the_old_file(void)
{
    time_t now = msk(2026, 12, 10, 12, 0, 0);
    start("a");
    firc_tuntraffic_add(g_t, "a", 100, 10, now);
    stop();
    char run[80];
    snprintf(run, sizeof run, "%s/run", g_dir);
    FILE *f = fopen(run, "we");
    ASSERT(f != NULL);
    fclose(f);
    start("a");
    firc_tuntraffic_place(g_t, false);
    ASSERT_EQ(0, access(g_path, F_OK));
    firc_tuntraffic_add(g_t, "a", 1, 0, now);
    stop();
    start("a");
    ASSERT_STR_EQ("day 101 10 month 101 10", sums("a", now));
    PASS();
}

TEST an_unchanged_stop_writes_nothing(void)
{
    start("a");
    ASSERT_STR_EQ("day 0 0 month 0 0", sums("a", msk(2026, 12, 10, 12, 0, 0)));
    ASSERT_STR_EQ("day 0 0 month 0 0", sums("a", msk(2026, 12, 11, 12, 0, 0)));
    stop();
    ASSERT_EQ(-1, access(g_path, F_OK));
    ASSERT_EQ(ENOENT, errno);
    PASS();
}

TEST a_failed_write_is_tried_again_without_a_new_change(void)
{
    char dir[80];
    snprintf(dir, sizeof dir, "%s/state", g_dir);
    FILE *f = fopen(dir, "we");
    ASSERT(f != NULL);
    fclose(f);
    start("a");
    firc_tuntraffic_add(g_t, "a", 100, 10, msk(2026, 12, 10, 12, 0, 0));
    firc_tuntraffic_save(g_t, SAVE_MS);
    usleep(150000);
    ASSERT_EQ(0, unlink(dir));
    firc_tuntraffic_save(g_t, 2 * SAVE_MS);
    ASSERT(appears(3000));
    PASS();
}

static void counter(const char *dev, const char *which, const char *text)
{
    char p[160];
    snprintf(p, sizeof p, "%s/%s", g_dir, dev);
    mkdir(p, 0700);
    snprintf(p, sizeof p, "%s/%s/statistics", g_dir, dev);
    mkdir(p, 0700);
    snprintf(p, sizeof p, "%s/%s/statistics/%s", g_dir, dev, which);
    FILE *f = fopen(p, "we");
    if (f != NULL) {
        fputs(text, f);
        fclose(f);
    }
}

TEST counters_tell_a_missing_device_from_one_that_cannot_be_read(void)
{
    uint64_t rx = 1, tx = 1;
    ASSERT_EQ(FIRC_ERR_NOENT, firc_tun_counters(g_dir, "tunvless0", &rx, &tx));
    ASSERT_EQ(0u, (unsigned)rx);
    ASSERT_EQ(0u, (unsigned)tx);
    counter("tunvless0", "rx_bytes", "5000000000\n");
    counter("tunvless0", "tx_bytes", "70\n");
    ASSERT_EQ(FIRC_OK, firc_tun_counters(g_dir, "tunvless0", &rx, &tx));
    ASSERT_EQ_FMT(5000000000ull, (unsigned long long)rx, "%llu");
    ASSERT_EQ_FMT(70ull, (unsigned long long)tx, "%llu");
    counter("tunvless0", "tx_bytes", "");
    firc_err_t err = firc_tun_counters(g_dir, "tunvless0", &rx, &tx);
    ASSERT(err != FIRC_OK && err != FIRC_ERR_NOENT);
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    GREATEST_SET_SETUP_CB(setup, NULL);
    GREATEST_SET_TEARDOWN_CB(teardown, NULL);
    RUN_TEST(the_first_sample_is_only_a_baseline);
    RUN_TEST(a_counter_that_went_back_counts_whole_and_the_other_by_its_growth);
    RUN_TEST(a_device_that_was_gone_counts_whole_when_it_is_back);
    RUN_TEST(another_device_of_the_tunnel_starts_with_a_baseline);
    RUN_TEST(two_sources_of_one_tunnel_add_up_and_leave_the_other_tunnel_alone);
    RUN_TEST(local_midnight_starts_the_day_and_keeps_the_month);
    RUN_TEST(a_new_month_starts_both);
    RUN_TEST(a_clock_that_is_not_set_rolls_nothing);
    RUN_TEST(bytes_before_the_first_set_clock_go_to_the_day_it_shows);
    RUN_TEST(an_earlier_date_is_believed_after_an_hour_and_not_at_boot);
    RUN_TEST(a_stop_writes_and_the_next_start_goes_on);
    RUN_TEST(a_start_on_the_next_day_keeps_the_month_only);
    RUN_TEST(a_cut_file_at_any_length_loads_as_empty);
    RUN_TEST(a_foreign_file_loads_as_empty);
    RUN_TEST(a_deleted_tunnel_loses_its_numbers_here_and_in_the_file);
    RUN_TEST(the_file_is_written_every_600_s_at_most_and_only_after_a_change);
    RUN_TEST(switched_off_the_file_moves_to_ram_and_back_with_its_numbers);
    RUN_TEST(a_place_that_cannot_be_written_leaves_the_old_file);
    RUN_TEST(an_unchanged_stop_writes_nothing);
    RUN_TEST(a_failed_write_is_tried_again_without_a_new_change);
    RUN_TEST(counters_tell_a_missing_device_from_one_that_cannot_be_read);
    GREATEST_MAIN_END();
}
