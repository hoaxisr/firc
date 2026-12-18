#ifndef FIRC_STRATEGY_JSON_STRICT_H
#define FIRC_STRATEGY_JSON_STRICT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <cjson/cJSON.h>

#include "firc/strategy.h"

typedef struct firc_js_doc {
    cJSON *root;
    char *copy;
} firc_js_doc_t;

/* Formats field/why; safe with NULL err. */
void firc_js_error(firc_strategy_error_t *err, const char *field, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));
/* Same as firc_js_error with an explicit structured kind. */
void firc_js_error_kind(firc_strategy_error_t *err, firc_strategy_error_kind_t kind,
                        const char *field, const char *fmt, ...)
    __attribute__((format(printf, 4, 5)));

/*
 * Length/UTF-8/NUL/depth/number-lexeme pre-scan, bounded cJSON parse, full
 * input consumption, and no trailing garbage.  On success root is an object.
 */
firc_err_t firc_js_parse(const char *body, size_t len, firc_js_doc_t *doc,
                         firc_strategy_error_t *err);
void firc_js_free(firc_js_doc_t *doc);

/*
 * Checks every direct child of obj: exact case-sensitive membership in keys,
 * no duplicate keys, no unknown keys.  seen_mask (if non-NULL) receives the
 * bit for every present key; nkeys must be <= 32.
 */
firc_err_t firc_js_object_check(const cJSON *obj, const char *const *keys, size_t nkeys,
                                uint32_t *seen_mask, const char *path, firc_strategy_error_t *err);

/* Exact typed getters; reject null, wrong types, controls, bad UTF-8 and out-of-range ints. */
firc_err_t firc_js_string(const cJSON *item, const char *path, size_t max_len, bool allow_empty,
                          const char **out, firc_strategy_error_t *err);
firc_err_t firc_js_int(const cJSON *item, const char *path, int64_t lo, int64_t hi, int64_t *out,
                       firc_strategy_error_t *err);
firc_err_t firc_js_bool(const cJSON *item, const char *path, bool *out, firc_strategy_error_t *err);

#endif /* FIRC_STRATEGY_JSON_STRICT_H */
