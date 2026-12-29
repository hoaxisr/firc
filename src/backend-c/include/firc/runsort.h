#ifndef FIRC_RUNSORT_H
#define FIRC_RUNSORT_H

#include <stddef.h>

typedef int (*firc_cmp_fn)(const void *a, const void *b);

void firc_runsort(void *v, size_t n, size_t size, firc_cmp_fn cmp);

#endif
