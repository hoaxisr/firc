#include "json_strict.h"

#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "firc/utf8.h"

/*
 * cJSON has one process-global allocator hook pair (cJSON_InitHooks).  An
 * audit of every cJSON consumer in src/backend-c (API/HTTP, crypto/jwt,
 * interfaces, subscriptions, tunnels, update, main, strategy and tests) found
 * no cJSON_InitHooks call, no custom cJSON_Hooks, and no constructor or
 * pre-main code that parses JSON; all consumers used cJSON's default libc
 * malloc/free hooks.  These hooks are installed exactly once here, in a
 * constructor that runs before main (and therefore before any thread or
 * parse), and are never changed again for the process lifetime.
 *
 * Both wrappers delegate directly to libc malloc/free, leaving allocation
 * semantics unchanged for every consumer: memory returned by the hook is
 * still ordinary libc-freeable memory (including cJSON_Print output), and the
 * free wrapper calls libc free, so an object allocated before the hooks were
 * installed would still be freed safely with the matching allocator.  Because
 * the allocator is no longer the exact libc pair, cJSON leaves its internal
 * realloc hook NULL and uses allocate/copy/deallocate for print buffer growth.
 *
 * cjson_alloc_failed is thread-local and is cleared immediately before and
 * immediately after each firc_js_parse, so a failure in another thread or an
 * earlier cJSON call cannot leave stale OOM state.
 */
static _Thread_local bool cjson_alloc_failed;

static void *firc_cjson_alloc(size_t size) {
    void *p = malloc(size);
    if (p == NULL) { cjson_alloc_failed = true; }
    return p;
}

static void firc_cjson_free(void *ptr) {
    free(ptr);
}

static void firc_cjson_install_hooks(void) __attribute__((constructor));

static void firc_cjson_install_hooks(void) {
    cJSON_Hooks hooks;
    hooks.malloc_fn = firc_cjson_alloc;
    hooks.free_fn = firc_cjson_free;
    cJSON_InitHooks(&hooks);
}

void firc_strategy_error_clear(firc_strategy_error_t *err) {
    if (err == NULL) { return; }
    err->kind = FIRC_STRATEGY_ERROR_NONE;
    err->field[0] = '\0';
    err->why[0] = '\0';
}

void firc_strategy_error_set(firc_strategy_error_t *err, firc_strategy_error_kind_t kind,
                             const char *field, const char *why) {
    if (err == NULL) { return; }
    err->kind = kind;
    size_t i = 0;
    if (field != NULL) {
        while (field[i] != '\0' && i + 1u < sizeof err->field) {
            err->field[i] = field[i];
            i++;
        }
    }
    err->field[i] = '\0';
    i = 0;
    if (why != NULL) {
        while (why[i] != '\0' && i + 1u < sizeof err->why) {
            err->why[i] = why[i];
            i++;
        }
    }
    err->why[i] = '\0';
}

const char *firc_strategy_error_kind_str(firc_strategy_error_kind_t kind) {
    switch (kind) {
    case FIRC_STRATEGY_ERROR_NONE: return "none";
    case FIRC_STRATEGY_ERROR_DOC_LIMIT: return "doc_limit";
    case FIRC_STRATEGY_ERROR_SET_LIMIT: return "set_limit";
    case FIRC_STRATEGY_ERROR_DUPLICATE: return "duplicate";
    case FIRC_STRATEGY_ERROR_OTHER: return "other";
    }
    return "unknown";
}

void firc_js_error_kind(firc_strategy_error_t *err, firc_strategy_error_kind_t kind,
                        const char *field, const char *fmt, ...) {
    if (err == NULL) { return; }
    err->kind = kind;
    size_t i = 0;
    if (field != NULL) {
        while (field[i] != '\0' && i + 1u < sizeof err->field) {
            err->field[i] = field[i];
            i++;
        }
    }
    err->field[i] = '\0';
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err->why, sizeof err->why, fmt, ap);
    va_end(ap);
}

void firc_js_error(firc_strategy_error_t *err, const char *field, const char *fmt, ...) {
    if (err == NULL) { return; }
    err->kind = FIRC_STRATEGY_ERROR_DOC_LIMIT;
    size_t i = 0;
    if (field != NULL) {
        while (field[i] != '\0' && i + 1u < sizeof err->field) {
            err->field[i] = field[i];
            i++;
        }
    }
    err->field[i] = '\0';
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err->why, sizeof err->why, fmt, ap);
    va_end(ap);
}

static int hex_digit(unsigned char c) {
    if (c >= '0' && c <= '9') { return (int)(c - '0'); }
    if (c >= 'a' && c <= 'f') { return (int)(c - 'a') + 10; }
    if (c >= 'A' && c <= 'F') { return (int)(c - 'A') + 10; }
    return -1;
}

/*
 * Cheap pass outside strings: bounds nesting depth before cJSON recursion,
 * rejects comments/control whitespace/non-integer number lexemes, and refuses
 * escaped NUL/invalid escapes so cJSON cannot silently truncate a C string.
 */
static firc_err_t prescan(const char *s, size_t len, firc_strategy_error_t *err) {
    if (len >= 3 && (unsigned char)s[0] == 0xef && (unsigned char)s[1] == 0xbb &&
        (unsigned char)s[2] == 0xbf) {
        firc_js_error(err, "document", "UTF-8 BOM is not allowed");
        return FIRC_ERR_INVAL;
    }
    size_t depth = 0;
    bool in_string = false;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (in_string) {
            if (c == '"') {
                in_string = false;
            } else if (c == '\\') {
                if (i + 1 >= len) {
                    firc_js_error(err, "document", "unterminated escape sequence in string");
                    return FIRC_ERR_INVAL;
                }
                unsigned char e = (unsigned char)s[++i];
                if (e == 'u') {
                    if (i + 4 >= len) {
                        firc_js_error(err, "document", "truncated \\u escape in string");
                        return FIRC_ERR_INVAL;
                    }
                    unsigned int v = 0;
                    for (int k = 1; k <= 4; k++) {
                        int d = hex_digit((unsigned char)s[i + (size_t)k]);
                        if (d < 0) {
                            firc_js_error(err, "document", "invalid \\u escape in string");
                            return FIRC_ERR_INVAL;
                        }
                        v = (v << 4) | (unsigned int)d;
                    }
                    if (v == 0) {
                        firc_js_error(err, "document", "escaped NUL (\\u0000) is not allowed");
                        return FIRC_ERR_INVAL;
                    }
                    i += 4;
                } else if (e != '"' && e != '\\' && e != '/' && e != 'b' && e != 'f' && e != 'n' &&
                           e != 'r' && e != 't') {
                    firc_js_error(err, "document", "invalid escape sequence in string");
                    return FIRC_ERR_INVAL;
                }
            } else if (c < 0x20) {
                firc_js_error(err, "document", "unescaped control character in string");
                return FIRC_ERR_INVAL;
            }
            continue;
        }
        if (c == '"') {
            in_string = true;
        } else if (c == '{' || c == '[') {
            depth++;
            if (depth > FIRC_D2_MAX_JSON_DEPTH) {
                firc_js_error(err, "document", "JSON nesting exceeds depth %u",
                              (unsigned)FIRC_D2_MAX_JSON_DEPTH);
                return FIRC_ERR_INVAL;
            }
        } else if (c == '}' || c == ']') {
            if (depth > 0) { depth--; }
        } else if (c == '/' && i + 1 < len && (s[i + 1] == '/' || s[i + 1] == '*')) {
            firc_js_error(err, "document", "comments are not allowed");
            return FIRC_ERR_INVAL;
        } else if (c == '-' || (c >= '0' && c <= '9')) {
            size_t start = i;
            size_t j = i;
            while (j < len) {
                char d = s[j];
                if ((d >= '0' && d <= '9') || d == '-' || d == '+' || d == '.' || d == 'e' || d == 'E') {
                    j++;
                } else {
                    break;
                }
            }
            for (size_t k = start; k < j; k++) {
                if (s[k] == '.' || s[k] == 'e' || s[k] == 'E' || s[k] == '+') {
                    firc_js_error(err, "document", "numbers must be plain integers without fraction or exponent");
                    return FIRC_ERR_INVAL;
                }
            }
            size_t p = start;
            if (s[p] == '-') {
                p++;
                if (p >= j || s[p] < '1' || s[p] > '9') {
                    firc_js_error(err, "document", "leading zero or negative zero is not allowed");
                    return FIRC_ERR_INVAL;
                }
            } else if (s[p] == '0') {
                if (j - p != 1) {
                    firc_js_error(err, "document", "leading zero is not allowed");
                    return FIRC_ERR_INVAL;
                }
            } else if (s[p] < '1' || s[p] > '9') {
                firc_js_error(err, "document", "invalid number token");
                return FIRC_ERR_INVAL;
            }
            for (size_t k = p; k < j; k++) {
                if (s[k] < '0' || s[k] > '9') {
                    firc_js_error(err, "document", "invalid number token");
                    return FIRC_ERR_INVAL;
                }
            }
            i = j - 1;
        } else if (c < 0x20 && c != ' ' && c != '\t' && c != '\r' && c != '\n') {
            firc_js_error(err, "document", "control character outside string");
            return FIRC_ERR_INVAL;
        }
    }
    return FIRC_OK;
}

firc_err_t firc_js_parse(const char *body, size_t len, firc_js_doc_t *doc,
                         firc_strategy_error_t *err) {
    firc_strategy_error_clear(err);
    if (doc == NULL) {
        firc_strategy_error_set(err, FIRC_STRATEGY_ERROR_OTHER, "document",
                                "JSON parse output is null");
        return FIRC_ERR_INVAL;
    }
    doc->root = NULL;
    doc->copy = NULL;
    if (body == NULL) {
        firc_strategy_error_set(err, FIRC_STRATEGY_ERROR_OTHER, "document",
                                "document body is null");
        return FIRC_ERR_INVAL;
    }
    if (len == 0) {
        firc_js_error(err, "document", "empty JSON document");
        return FIRC_ERR_INVAL;
    }
    if (!firc_strategy_limits_serialized_ok(len)) {
        firc_js_error(err, "document", "document exceeds %zu bytes",
                      FIRC_STRATEGY_SERIALIZED_MAX_BYTES);
        return FIRC_ERR_LIMIT;
    }
    if (memchr(body, '\0', len) != NULL) {
        firc_js_error(err, "document", "embedded NUL byte");
        return FIRC_ERR_INVAL;
    }
    char *copy = malloc(len + 1);
    if (copy == NULL) {
        firc_js_error_kind(err, FIRC_STRATEGY_ERROR_OTHER, "document", "%s",
                           firc_err_str(FIRC_ERR_NOMEM));
        return FIRC_ERR_NOMEM;
    }
    memcpy(copy, body, len);
    copy[len] = '\0';
    if (!firc_utf8_valid(copy)) {
        firc_js_error(err, "document", "document is not valid UTF-8");
        free(copy);
        return FIRC_ERR_INVAL;
    }
    firc_err_t scan = prescan(copy, len, err);
    if (scan != FIRC_OK) {
        free(copy);
        return scan;
    }
    const char *end = NULL;
    cjson_alloc_failed = false;
    cJSON *root = cJSON_ParseWithLengthOpts(copy, len + 1, &end, 1);
    bool parse_oom = cjson_alloc_failed;
    cjson_alloc_failed = false;
    if (root == NULL) {
        free(copy);
        if (parse_oom) {
            firc_js_error_kind(err, FIRC_STRATEGY_ERROR_OTHER, "document", "%s",
                               firc_err_str(FIRC_ERR_NOMEM));
            return FIRC_ERR_NOMEM;
        }
        firc_js_error(err, "document", "invalid JSON");
        return FIRC_ERR_INVAL;
    }
    if (end != copy + len) {
        cJSON_Delete(root);
        free(copy);
        firc_js_error(err, "document", "trailing data after JSON value");
        return FIRC_ERR_INVAL;
    }
    if (!cJSON_IsObject(root)) {
        cJSON_Delete(root);
        free(copy);
        firc_js_error(err, "document", "document must be a JSON object");
        return FIRC_ERR_INVAL;
    }
    doc->root = root;
    doc->copy = copy;
    return FIRC_OK;
}

void firc_js_free(firc_js_doc_t *doc) {
    if (doc == NULL) { return; }
    cJSON_Delete(doc->root);
    free(doc->copy);
    doc->root = NULL;
    doc->copy = NULL;
}

firc_err_t firc_js_object_check(const cJSON *obj, const char *const *keys, size_t nkeys,
                                uint32_t *seen_mask, const char *path, firc_strategy_error_t *err) {
    if (nkeys > 32) { return FIRC_ERR_INVAL; }
    if (obj == NULL || !cJSON_IsObject(obj)) {
        firc_js_error(err, path, "must be an object");
        return FIRC_ERR_INVAL;
    }
    uint32_t seen = 0;
    for (const cJSON *child = obj->child; child != NULL; child = child->next) {
        if (child->string == NULL) {
            firc_js_error(err, path, "object key is missing");
            return FIRC_ERR_INVAL;
        }
        size_t found = nkeys;
        for (size_t i = 0; i < nkeys; i++) {
            if (strcmp(child->string, keys[i]) == 0) {
                found = i;
                break;
            }
        }
        if (found == nkeys) {
            firc_js_error(err, path, "unknown field \"%.48s\"", child->string);
            return FIRC_ERR_INVAL;
        }
        uint32_t bit = (uint32_t)1u << found;
        if ((seen & bit) != 0) {
            firc_js_error(err, path, "duplicate field \"%s\"", keys[found]);
            return FIRC_ERR_INVAL;
        }
        if (cJSON_IsNull(child)) {
            firc_js_error(err, path, "field \"%s\" must not be null", keys[found]);
            return FIRC_ERR_INVAL;
        }
        seen |= bit;
    }
    if (seen_mask != NULL) { *seen_mask = seen; }
    return FIRC_OK;
}

firc_err_t firc_js_string(const cJSON *item, const char *path, size_t max_len, bool allow_empty,
                          const char **out, firc_strategy_error_t *err) {
    if (item == NULL) {
        firc_js_error(err, path, "is required");
        return FIRC_ERR_INVAL;
    }
    if (cJSON_IsNull(item)) {
        firc_js_error(err, path, "must not be null");
        return FIRC_ERR_INVAL;
    }
    if (!cJSON_IsString(item) || item->valuestring == NULL) {
        firc_js_error(err, path, "must be a string");
        return FIRC_ERR_INVAL;
    }
    size_t n = strlen(item->valuestring);
    if (n > max_len) {
        firc_js_error(err, path, "string exceeds %zu bytes", max_len);
        return FIRC_ERR_INVAL;
    }
    if (!allow_empty && n == 0) {
        firc_js_error(err, path, "must not be empty");
        return FIRC_ERR_INVAL;
    }
    if (!firc_utf8_valid(item->valuestring)) {
        firc_js_error(err, path, "is not valid UTF-8");
        return FIRC_ERR_INVAL;
    }
    if (firc_text_has_control(item->valuestring)) {
        firc_js_error(err, path, "contains a control character");
        return FIRC_ERR_INVAL;
    }
    if (out != NULL) { *out = item->valuestring; }
    return FIRC_OK;
}

firc_err_t firc_js_int(const cJSON *item, const char *path, int64_t lo, int64_t hi, int64_t *out,
                       firc_strategy_error_t *err) {
    if (item == NULL) {
        firc_js_error(err, path, "is required");
        return FIRC_ERR_INVAL;
    }
    if (cJSON_IsNull(item)) {
        firc_js_error(err, path, "must not be null");
        return FIRC_ERR_INVAL;
    }
    if (!cJSON_IsNumber(item)) {
        firc_js_error(err, path, "must be an integer");
        return FIRC_ERR_INVAL;
    }
    double d = item->valuedouble;
    if (!isfinite(d)) {
        firc_js_error(err, path, "must be a finite integer");
        return FIRC_ERR_INVAL;
    }
    if (d == 0.0 && signbit(d)) {
        firc_js_error(err, path, "negative zero is not allowed");
        return FIRC_ERR_INVAL;
    }
    if (d < (double)lo || d > (double)hi) {
        firc_js_error(err, path, "must be in range %lld..%lld", (long long)lo, (long long)hi);
        return FIRC_ERR_INVAL;
    }
    if (trunc(d) != d) {
        firc_js_error(err, path, "must be an integer");
        return FIRC_ERR_INVAL;
    }
    int64_t v = (int64_t)d;
    if ((double)v != d) {
        firc_js_error(err, path, "integer is not exactly representable");
        return FIRC_ERR_INVAL;
    }
    if (out != NULL) { *out = v; }
    return FIRC_OK;
}

firc_err_t firc_js_bool(const cJSON *item, const char *path, bool *out, firc_strategy_error_t *err) {
    if (item == NULL) {
        firc_js_error(err, path, "is required");
        return FIRC_ERR_INVAL;
    }
    if (cJSON_IsNull(item)) {
        firc_js_error(err, path, "must not be null");
        return FIRC_ERR_INVAL;
    }
    if (!cJSON_IsBool(item)) {
        firc_js_error(err, path, "must be a boolean");
        return FIRC_ERR_INVAL;
    }
    if (out != NULL) { *out = cJSON_IsTrue(item) ? true : false; }
    return FIRC_OK;
}
