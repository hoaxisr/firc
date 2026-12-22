#include "greatest.h"

#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "firc/last_run.h"
#include "tmpdirs.h"

static char g_dir[64], g_path[96];

static bool fresh(const char *text) {
    snprintf(g_dir, sizeof(g_dir), "/tmp/firc-lastrun-XXXXXX");
    if (tmpdirs_make(g_dir) == NULL) { return false; }
    snprintf(g_path, sizeof(g_path), "%s/last-run", g_dir);
    if (text == NULL) { return true; }
    FILE *f = fopen(g_path, "w");
    if (f == NULL) { return false; }
    fputs(text, f);
    return fclose(f) == 0;
}

TEST what_is_saved_is_loaded(void) {
    ASSERT(fresh(NULL));
    firc_last_run_t a, b;
    ASSERT_EQ(FIRC_OK, firc_last_run_load(g_path, &a));
    ASSERT_EQ_FMT((size_t)0, a.n, "%zu");
    firc_last_run_add(&a, FIRC_LAST_RUN_PREFIX, "FIRC_");
    firc_last_run_add(&a, FIRC_LAST_RUN_POOL, "198.18.0.0/15");
    ASSERT_EQ(FIRC_OK, firc_last_run_save(g_path, &a));
    ASSERT_EQ(FIRC_OK, firc_last_run_load(g_path, &b));
    ASSERT_EQ_FMT((size_t)2, b.n, "%zu");
    ASSERT_STR_EQ("FIRC_", firc_last_run_value(&b, 0, FIRC_LAST_RUN_PREFIX));
    ASSERT_EQ(NULL, firc_last_run_value(&b, 0, FIRC_LAST_RUN_POOL));
    ASSERT_STR_EQ("198.18.0.0/15", firc_last_run_value(&b, 1, FIRC_LAST_RUN_POOL));
    ASSERT_EQ(NULL, firc_last_run_value(&b, 2, FIRC_LAST_RUN_POOL));
    PASS();
}

TEST a_line_without_a_value_or_an_end_is_dropped(void) {
    ASSERT(fresh("prefix \nnoise\n\nprefix "
                 "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\npool 10.0.0.0/8\nprefix FI"));
    firc_last_run_t a;
    ASSERT_EQ(FIRC_OK, firc_last_run_load(g_path, &a));
    ASSERT_EQ_FMT((size_t)1, a.n, "%zu");
    ASSERT_STR_EQ("10.0.0.0/8", firc_last_run_value(&a, 0, FIRC_LAST_RUN_POOL));
    PASS();
}

TEST a_known_value_moves_and_a_full_list_loses_its_oldest(void) {
    firc_last_run_t a = {0};
    char v[8];
    for (int i = 0; i < FIRC_LAST_RUN_LINES; i++) {
        snprintf(v, sizeof(v), "P%d", i);
        firc_last_run_add(&a, FIRC_LAST_RUN_PREFIX, v);
    }
    firc_last_run_add(&a, FIRC_LAST_RUN_PREFIX, "P1");
    ASSERT_EQ_FMT((size_t)FIRC_LAST_RUN_LINES, a.n, "%zu");
    ASSERT_STR_EQ("P0", firc_last_run_value(&a, 0, FIRC_LAST_RUN_PREFIX));
    firc_last_run_add(&a, FIRC_LAST_RUN_PREFIX, "new");
    ASSERT_EQ_FMT((size_t)FIRC_LAST_RUN_LINES, a.n, "%zu");
    ASSERT_STR_EQ("P2", firc_last_run_value(&a, 0, FIRC_LAST_RUN_PREFIX));
    ASSERT_STR_EQ("P1", firc_last_run_value(&a, FIRC_LAST_RUN_LINES - 2, FIRC_LAST_RUN_PREFIX));
    ASSERT_STR_EQ("new", firc_last_run_value(&a, FIRC_LAST_RUN_LINES - 1, FIRC_LAST_RUN_PREFIX));
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    SET_TEARDOWN(tmpdirs_teardown, NULL);
    RUN_TEST(what_is_saved_is_loaded);
    RUN_TEST(a_line_without_a_value_or_an_end_is_dropped);
    RUN_TEST(a_known_value_moves_and_a_full_list_loses_its_oldest);
    GREATEST_MAIN_END();
}
