#ifndef FIRC_LAST_RUN_H
#define FIRC_LAST_RUN_H

#include <stddef.h>

#include "firc/err.h"

#define FIRC_LAST_RUN_LINES 16
#define FIRC_LAST_RUN_LINE_MAX 64

#define FIRC_LAST_RUN_PREFIX "prefix "
#define FIRC_LAST_RUN_POOL "pool "

typedef struct {
    char line[FIRC_LAST_RUN_LINES][FIRC_LAST_RUN_LINE_MAX];
    size_t n;
} firc_last_run_t;

/* No file is an empty list. A line of neither kind, or with no value, is dropped. */
firc_err_t firc_last_run_load(const char *path, firc_last_run_t *out);
firc_err_t firc_last_run_save(const char *path, const firc_last_run_t *run);

/* Adds kind and value once, as the newest line; a full list loses its oldest. */
void firc_last_run_add(firc_last_run_t *run, const char *kind, const char *value);
void firc_last_run_drop(firc_last_run_t *run, size_t i);

/* The value of line i when it is of this kind, else NULL. */
const char *firc_last_run_value(const firc_last_run_t *run, size_t i, const char *kind);

#endif
