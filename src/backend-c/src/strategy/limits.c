#include "firc/strategy_limits.h"

#include <string.h>

#include "firc/strategy.h"
#include "firc/strategy_snapshot.h"

bool firc_strategy_limits_d1_entries_ok(size_t count) {
    return count <= FIRC_STRATEGY_MAX_D1_ENTRIES;
}

bool firc_strategy_limits_d2_documents_ok(size_t count) {
    return count <= FIRC_STRATEGY_MAX_D2_DOCUMENTS;
}

bool firc_strategy_limits_entries_ok(size_t count) {
    return count <= FIRC_STRATEGY_MAX_ENTRIES;
}

bool firc_strategy_limits_serialized_ok(size_t bytes) {
    return bytes <= FIRC_STRATEGY_SERIALIZED_MAX_BYTES;
}

bool firc_strategy_limits_strategy_resident_ok(size_t bytes) {
    return bytes <= FIRC_D2_STRATEGY_RESIDENT_MAX_BYTES;
}

bool firc_strategy_limits_d2_set_resident_ok(size_t bytes) {
    return bytes <= FIRC_D2_SET_RESIDENT_MAX_BYTES;
}

bool firc_strategy_limits_snapshot_resident_ok(size_t bytes) {
    return bytes <= FIRC_STRATEGY_SNAPSHOT_RESIDENT_MAX_BYTES;
}

bool firc_d2_limits_profiles_ok(size_t count) {
    return count >= 1u && count <= FIRC_D2_MAX_PROFILES;
}

bool firc_d2_limits_stages_ok(size_t count) {
    return count >= 1u && count <= FIRC_D2_MAX_STAGES;
}

bool firc_d2_limits_positions_ok(size_t count) {
    return count <= FIRC_D2_MAX_POS;
}

bool firc_d2_limits_ports_ok(size_t count) {
    return count <= FIRC_D2_MAX_PORT_RANGES;
}

bool firc_d2_limits_assets_ok(size_t count) {
    return count <= FIRC_D2_MAX_ASSETS;
}

bool firc_d2_limits_asset_bytes_ok(size_t bytes) {
    return bytes >= 1u && bytes <= FIRC_D2_MAX_ASSET_BYTES;
}

bool firc_d2_limits_tags_ok(size_t count) {
    return count <= FIRC_STRATEGY_TAGS_MAX;
}

bool firc_d2_limits_canonical_bytes_ok(size_t bytes) {
    return bytes > 0 && bytes <= FIRC_D2_CANONICAL_MAX_BYTES;
}

bool firc_d2_limits_ir_wire_bytes_ok(size_t bytes) {
    return bytes >= 92u && bytes <= FIRC_D2_IR_WIRE_MAX_BYTES;
}

size_t firc_d2_metadata_alloc_bytes(const char *name, const char *description,
                                    char *const *tags, size_t n_tags) {
    size_t total = 0;
    if (name != NULL) { total += strlen(name) + 1u; }
    if (description != NULL) { total += strlen(description) + 1u; }
    if (tags != NULL && n_tags > 0) {
        total += n_tags * sizeof(char *);
        for (size_t i = 0; i < n_tags; i++) {
            if (tags[i] != NULL) { total += strlen(tags[i]) + 1u; }
        }
    }
    return total;
}

size_t firc_strategy_entry_overhead_bytes(void) {
    size_t a = sizeof(firc_strategy_entry_t);
    size_t b = sizeof(firc_snapshot_entry_t);
    return a > b ? a : b;
}

static size_t sat_add(size_t a, size_t b) {
    if (a > SIZE_MAX - b) { return SIZE_MAX; }
    return a + b;
}

static size_t sat_mul(size_t a, size_t b) {
    if (a != 0 && b > SIZE_MAX / a) { return SIZE_MAX; }
    return a * b;
}

size_t firc_d2_strategy_accounted_bytes(size_t metadata_alloc_bytes, size_t canonical_len,
                                        size_t ir_resident_bytes) {
    size_t total = sizeof(firc_d2_strategy_t);
    total = sat_add(total, firc_strategy_entry_overhead_bytes());
    total = sat_add(total, sat_mul(metadata_alloc_bytes, 2u));
    total = sat_add(total, canonical_len);
    total = sat_add(total, ir_resident_bytes);
    return total;
}

size_t firc_d2_set_accounted_bytes(size_t d2_count, size_t strategy_accounted_sum) {
    if (d2_count == 0) { return 0; }
    size_t total = sat_add(strategy_accounted_sum, FIRC_D2_SET_CONTAINER_ACCOUNT_BYTES);
    return total;
}
