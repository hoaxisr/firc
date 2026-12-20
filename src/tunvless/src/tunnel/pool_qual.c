#include <stddef.h>
#include "pool_qual.h"

static void pl_qsort(uint16_t *a, size_t n) {
    for (size_t i = 1; i < n; i++) {
        uint16_t v = a[i];
        size_t j = i;
        while (j > 0 && a[j - 1] > v) {
            a[j] = a[j - 1];
            j--;
        }
        a[j] = v;
    }
}

void pl_qual_record(struct pl_qual *q, int ok, int delay_ms, uint64_t at,
                    int timeout_ms, int tolerance_ms) {
    if (!q) return;
    if (at) {
        if (at <= q->last_at) return;
        q->last_at = at;
    }
    int tmo = timeout_ms < 1 ? 1 : timeout_ms > 65535 ? 65535 : timeout_ms;
    uint16_t val = (uint16_t)tmo;
    if (ok) {
        int d = delay_ms < 1 ? 1 : delay_ms > tmo ? tmo : delay_ms;
        val = (uint16_t)d;
    }
    int tol = tolerance_ms < 0 ? 0 : tolerance_ms;
    int hard = !ok || (int)val >= tmo / 2;
    double spike = (double)PL_QUAL_SPIKE_FACTOR * q->baseline;
    double floor = q->baseline + 4.0 * (double)tol;
    int bad = hard || (q->baseline > 0.0 && (double)val >= (spike > floor ? spike : floor));
    if (!bad) {
        if (q->baseline == 0.0) q->baseline = (double)val;
        else q->baseline = 0.875 * q->baseline + 0.125 * (double)val;
    }
    q->s[q->next].delay = val;
    q->s[q->next].bad = (uint8_t)bad;
    q->s[q->next].hard = (uint8_t)hard;
    q->next = (uint8_t)((q->next + 1) % PL_QUAL_WIN);
    if (q->count < PL_QUAL_WIN) q->count++;

    int bad_cnt = 0, hard_cnt = 0;
    uint16_t min_d = 65535, max_d = 0;
    for (uint8_t i = 0; i < q->count; i++) {
        if (q->s[i].bad) bad_cnt++;
        if (q->s[i].hard) hard_cnt++;
        if (q->s[i].delay < min_d) min_d = q->s[i].delay;
        if (q->s[i].delay > max_d) max_d = q->s[i].delay;
    }
    if (q->count == PL_QUAL_WIN && bad_cnt == PL_QUAL_WIN && hard_cnt == 0 &&
        (uint32_t)max_d < 2u * (uint32_t)min_d) {
        uint16_t sorted[PL_QUAL_WIN];
        for (uint8_t i = 0; i < PL_QUAL_WIN; i++) sorted[i] = q->s[i].delay;
        pl_qsort(sorted, PL_QUAL_WIN);
        uint32_t med = ((uint32_t)sorted[PL_QUAL_WIN / 2 - 1] + (uint32_t)sorted[PL_QUAL_WIN / 2]) / 2u;
        if ((double)med > q->baseline) {
            q->baseline = (double)med;
            for (uint8_t i = 0; i < PL_QUAL_WIN; i++) q->s[i].bad = 0;
            bad_cnt = 0;
        }
    }
    if (!q->unstable && bad_cnt >= PL_QUAL_DEMOTE) q->unstable = 1;
    else if (q->unstable && bad_cnt == 0 && q->count >= PL_QUAL_DEMOTE) q->unstable = 0;
}

int pl_qual_score(const struct pl_qual *q, int fallback_ms) {
    if (!q || q->count == 0) return fallback_ms;
    if (q->count == 1) {
        if (q->s[0].bad && fallback_ms > 0) return fallback_ms;
        return (int)q->s[0].delay;
    }
    uint16_t sorted[PL_QUAL_WIN];
    for (uint8_t i = 0; i < q->count; i++) sorted[i] = q->s[i].delay;
    pl_qsort(sorted, q->count);
    size_t rem = (size_t)q->count - 1;
    double sum = 0.0;
    for (size_t i = 0; i < rem; i++) sum += (double)sorted[i];
    double mean = sum / (double)rem;
    double dev = 0.0;
    for (size_t i = 0; i < rem; i++) {
        double d = (double)sorted[i] - mean;
        dev += d < 0.0 ? -d : d;
    }
    double mad = dev / (double)rem;
    double val = mean + 2.0 * mad;
    int sc = (int)(val + 0.5);
    if (sc < 1) return 1;
    if (sc > 65535) return 65535;
    return sc;
}

int pl_qual_severely_unstable(const struct pl_qual *q) {
    if (!q || !q->unstable) return 0;
    int hard_cnt = 0;
    for (uint8_t i = 0; i < q->count; i++)
        if (q->s[i].hard) hard_cnt++;
    return hard_cnt >= PL_QUAL_DEMOTE;
}
