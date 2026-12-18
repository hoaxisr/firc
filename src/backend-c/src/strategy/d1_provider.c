#include "firc/strategy.h"

#include <stddef.h>

/*
 * JSON-free built-in Desync1 descriptor provider.  The table is generated at
 * build time from the real Desync1 sources by tools/gen_d1_descriptors.c; only
 * protocol/slot/digest enter the table (no profile strings or blob bytes).
 * Kept separate from catalog.c so tunvless can link snapshot decode without
 * cJSON or the D2 compiler/catalog.
 */
extern const firc_d1_descriptor_t firc_d1_builtin_descriptors[];
extern const size_t firc_d1_builtin_descriptor_count;

size_t firc_d1_builtin_count(void) {
    return firc_d1_builtin_descriptor_count;
}

const firc_d1_descriptor_t *firc_d1_builtin_at(size_t index) {
    if (index >= firc_d1_builtin_descriptor_count) { return NULL; }
    return &firc_d1_builtin_descriptors[index];
}
