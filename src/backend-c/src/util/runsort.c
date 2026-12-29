#include "firc/runsort.h"

#include <stdlib.h>
#include <string.h>

static size_t run_end(const char *v, size_t at, size_t n, size_t size, firc_cmp_fn cmp)
{
    size_t i = at + 1;
    while (i < n && cmp(v + (i - 1) * size, v + i * size) <= 0) { i++; }
    return i < n ? i : n;
}

static void merge(char *out, const char *a, const char *a_end, const char *b, const char *b_end, size_t size,
                  firc_cmp_fn cmp)
{
    while (a < a_end && b < b_end) {
        const char **from = cmp(a, b) <= 0 ? &a : &b;
        memcpy(out, *from, size);
        *from += size;
        out += size;
    }
    memcpy(out, a, (size_t)(a_end - a));
    memcpy(out + (a_end - a), b, (size_t)(b_end - b));
}

void firc_runsort(void *v, size_t n, size_t size, firc_cmp_fn cmp)
{
    char *from = v;
    if (n < 2 || run_end(from, 0, n, size, cmp) == n) { return; }
    char *spare = malloc(n * size), *to = spare;
    if (spare == NULL) {
        qsort(v, n, size, cmp);
        return;
    }
    for (size_t runs = 2; runs > 1;) {
        runs = 0;
        for (size_t at = 0; at < n; runs++) {
            size_t mid = run_end(from, at, n, size, cmp), end = mid < n ? run_end(from, mid, n, size, cmp) : n;
            merge(to + at * size, from + at * size, from + mid * size, from + mid * size, from + end * size, size, cmp);
            at = end;
        }
        char *was = from;
        from = to;
        to = was;
    }
    if (from != v) { memcpy(v, from, n * size); }
    free(spare);
}
