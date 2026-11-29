#include "firc/poolhist.h"

void firc_poolhist_note(firc_poolhist_t *h, int64_t mono_secs, uint32_t entries) {
    if (h->count != 0) {
        size_t newest = (h->head + h->count - 1) % FIRC_POOLHIST_SLOTS;
        if (mono_secs - h->slot[newest].at_mono < FIRC_POOLHIST_STEP_SECS) { return; }
    }
    h->slot[(h->head + h->count) % FIRC_POOLHIST_SLOTS] = (firc_poolhist_sample_t){mono_secs, entries};
    if (h->count < FIRC_POOLHIST_SLOTS) {
        h->count++;
    } else {
        h->head = (h->head + 1) % FIRC_POOLHIST_SLOTS;
    }
}

size_t firc_poolhist_count(const firc_poolhist_t *h) { return h->count; }

firc_poolhist_sample_t firc_poolhist_get(const firc_poolhist_t *h, size_t i) {
    return h->slot[(h->head + i) % FIRC_POOLHIST_SLOTS];
}
