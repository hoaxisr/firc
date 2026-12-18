#include "firc/strategy.h"

#include <stddef.h>

/*
 * JSON-free structured error helpers shared by the full fircd strategy stack
 * and the tunvless snapshot decoder (which must not link cJSON/compiler code).
 */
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
