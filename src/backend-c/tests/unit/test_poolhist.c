#include "greatest.h"

#include <string.h>

#include "firc/poolhist.h"

/* Catches: a sample taken before the step is out, or the step's own tick skipped. */
TEST a_sample_waits_for_the_step(void) {
    firc_poolhist_t h;
    memset(&h, 0, sizeof(h));
    firc_poolhist_note(&h, 100, 1);
    firc_poolhist_note(&h, 399, 2);
    firc_poolhist_note(&h, 400, 3);
    ASSERT_EQ_FMT((size_t)2, firc_poolhist_count(&h), "%zu");
    ASSERT_EQ_FMT(1u, firc_poolhist_get(&h, 0).entries, "%u");
    ASSERT_EQ_FMT(3u, firc_poolhist_get(&h, 1).entries, "%u");
    PASS();
}

/* Catches: a full ring refusing new samples, or answering them out of order. */
TEST a_full_ring_drops_the_oldest(void) {
    firc_poolhist_t h;
    memset(&h, 0, sizeof(h));
    for (int i = 0; i < 289; i++) { firc_poolhist_note(&h, (int64_t)i * 300, (uint32_t)i); }
    ASSERT_EQ_FMT((size_t)288, firc_poolhist_count(&h), "%zu");
    ASSERT_EQ(300, firc_poolhist_get(&h, 0).at_mono);
    ASSERT_EQ(86400, firc_poolhist_get(&h, 287).at_mono);
    ASSERT_EQ_FMT(288u, firc_poolhist_get(&h, 287).entries, "%u");
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_TEST(a_sample_waits_for_the_step);
    RUN_TEST(a_full_ring_drops_the_oldest);
    GREATEST_MAIN_END();
}
