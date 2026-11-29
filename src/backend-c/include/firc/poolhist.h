#ifndef FIRC_POOLHIST_H
#define FIRC_POOLHIST_H

#include <stddef.h>
#include <stdint.h>

#define FIRC_POOLHIST_SLOTS 288
#define FIRC_POOLHIST_STEP_SECS 300

typedef struct firc_poolhist_sample {
    int64_t at_mono;
    uint32_t entries;
} firc_poolhist_sample_t;

/* A day of pool entry counts; zeroed is empty. */
typedef struct firc_poolhist {
    firc_poolhist_sample_t slot[FIRC_POOLHIST_SLOTS];
    size_t head, count;
} firc_poolhist_t;

/* Records a sample when empty or the step has passed since the newest; the oldest goes when full. */
void firc_poolhist_note(firc_poolhist_t *h, int64_t mono_secs, uint32_t entries);
size_t firc_poolhist_count(const firc_poolhist_t *h);
/* The i-th sample, oldest first; i < firc_poolhist_count(h). */
firc_poolhist_sample_t firc_poolhist_get(const firc_poolhist_t *h, size_t i);

#endif /* FIRC_POOLHIST_H */
