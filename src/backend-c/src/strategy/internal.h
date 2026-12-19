#ifndef FIRC_STRATEGY_INTERNAL_H
#define FIRC_STRATEGY_INTERNAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "firc/strategy.h"
#include "firc/strategy_ir.h"

/* Exact-size text helpers used by metadata, catalog, snapshot and compiler. */
bool firc_strategy_text_valid(const char *s, size_t max_len, bool allow_empty);
char *firc_strategy_dup_text(const char *s);

/* Dynamic compact IR builder (all pools exact contents; final IR is one block). */
typedef struct firc_d2_ir_build {
    uint32_t protocols;
    uint16_t profile_count;
    uint16_t asset_count;
    uint32_t stage_count;
    uint32_t position_count;
    uint32_t port_count;
    uint32_t asset_data_len;
    uint32_t profile_cap;
    uint32_t stage_cap;
    uint32_t position_cap;
    uint32_t port_cap;
    uint32_t asset_cap;
    uint32_t asset_data_cap;
    firc_d2_profile_t *profiles;
    firc_d2_stage_t *stages;
    firc_d2_pos_t *positions;
    firc_d2_port_range_t *ports;
    firc_d2_asset_t *assets;
    uint8_t *asset_data;
} firc_d2_ir_build_t;

void firc_d2_ir_build_init(firc_d2_ir_build_t *build);
void firc_d2_ir_build_free(firc_d2_ir_build_t *build);
firc_err_t firc_d2_ir_build_add_profile(firc_d2_ir_build_t *build, const firc_d2_profile_t *profile);
firc_err_t firc_d2_ir_build_add_stage(firc_d2_ir_build_t *build, const firc_d2_stage_t *stage);
firc_err_t firc_d2_ir_build_add_positions(firc_d2_ir_build_t *build, const firc_d2_pos_t *positions,
                                          uint32_t count, uint32_t *first);
firc_err_t firc_d2_ir_build_add_ports(firc_d2_ir_build_t *build, const firc_d2_port_range_t *ports,
                                      uint32_t count, uint32_t *first);
firc_err_t firc_d2_ir_build_resolve_asset(firc_d2_ir_build_t *build, const uint8_t *data, size_t len,
                                          const uint8_t sha[32], uint32_t *asset_index);
firc_err_t firc_d2_ir_build_finish(const firc_d2_ir_build_t *build, firc_d2_ir_t **out);

/* Internal IR codec helpers used by strategy/snapshot without temp copies. */
size_t firc_d2_ir_wire_encoded_bytes(const firc_d2_ir_t *ir);
firc_err_t firc_d2_ir_encode_into(const firc_d2_ir_t *ir, uint8_t *out, size_t out_cap,
                                  size_t *out_len);
/* Zero-allocation canonical byte comparison; FIRC_OK iff equal, else PROTO. */
firc_err_t firc_d2_ir_canonical_check(const firc_d2_ir_t *ir, const uint8_t *expected,
                                      size_t expected_len, uint8_t digest_out[32]);

#endif /* FIRC_STRATEGY_INTERNAL_H */
