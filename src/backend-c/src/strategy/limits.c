#include "firc/strategy_limits.h"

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
