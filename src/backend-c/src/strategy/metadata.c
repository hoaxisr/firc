#include "internal.h"

#include <stdlib.h>
#include <string.h>

#include "firc/utf8.h"

bool firc_strategy_text_valid(const char *s, size_t max_len, bool allow_empty) {
    if (s == NULL) { return false; }
    size_t n = strlen(s);
    if (n > max_len || (!allow_empty && n == 0)) { return false; }
    return firc_utf8_valid(s) && !firc_text_has_control(s);
}

char *firc_strategy_dup_text(const char *s) {
    if (s == NULL) { return NULL; }
    size_t n = strlen(s);
    char *copy = malloc(n + 1u);
    if (copy == NULL) { return NULL; }
    memcpy(copy, s, n + 1u);
    return copy;
}

bool firc_strategy_metadata_valid(const char *name, const char *description,
                                  char *const *tags, size_t n_tags) {
    if (!firc_strategy_text_valid(name, FIRC_STRATEGY_NAME_MAX, false)) { return false; }
    if (!firc_strategy_text_valid(description, FIRC_STRATEGY_DESCRIPTION_MAX, true)) { return false; }
    if (!firc_d2_limits_tags_ok(n_tags)) { return false; }
    if (n_tags > 0 && tags == NULL) { return false; }
    for (size_t i = 0; i < n_tags; i++) {
        if (!firc_strategy_text_valid(tags[i], FIRC_STRATEGY_TAG_MAX, false)) { return false; }
        for (size_t j = 0; j < i; j++) {
            if (strcmp(tags[i], tags[j]) == 0) { return false; }
        }
    }
    return true;
}
