#include "firc/strategy_requirements.h"

#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>

#include "firc/strategy.h"
#include "firc/strategy_limits.h"

static firc_err_t req_fail(char *why, size_t why_cap, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));

static firc_err_t req_fail(char *why, size_t why_cap, const char *fmt, ...) {
    if (why != NULL && why_cap > 0) {
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(why, why_cap, fmt, ap);
        va_end(ap);
    }
    return FIRC_ERR_INVAL;
}

firc_err_t firc_d2_requirements_derive(const firc_d2_ir_t *ir, uint32_t *out,
                                       char *why, size_t why_cap) {
    if (out != NULL) { *out = 0; }
    if (ir == NULL) {
        return req_fail(why, why_cap, "IR is null");
    }
    if (out == NULL) {
        return req_fail(why, why_cap, "requirements output is null");
    }
    if (ir->abi_version != FIRC_D2_IR_ABI_VERSION ||
        ir->schema_version != FIRC_D2_IR_SCHEMA_VERSION) {
        return req_fail(why, why_cap, "unsupported IR ABI/schema");
    }
    if (ir->protocols != FIRC_PROTO_TCP) {
        return req_fail(why, why_cap, "unsupported protocol mask 0x%x", (unsigned)ir->protocols);
    }
    if (!firc_d2_limits_profiles_ok(ir->profile_count)) {
        return req_fail(why, why_cap, "profile count out of range");
    }
    uint32_t requirements = FIRC_D2_REQ_FLOW_STREAM;
    for (uint32_t pi = 0; pi < ir->profile_count; pi++) {
        const firc_d2_profile_t *profile = firc_d2_ir_profile(ir, pi);
        if (profile == NULL) {
            return req_fail(why, why_cap, "profile %u is missing", (unsigned)pi);
        }
        if (profile->network != FIRC_D2_NET_TCP) {
            return req_fail(why, why_cap, "profile %u has unsupported network", (unsigned)pi);
        }
        if (!firc_d2_limits_stages_ok(profile->stage_count)) {
            return req_fail(why, why_cap, "profile %u stage count out of range", (unsigned)pi);
        }
        for (uint32_t si = 0; si < profile->stage_count; si++) {
            const firc_d2_stage_t *stage = firc_d2_ir_stage(ir, pi, si);
            if (stage == NULL) {
                return req_fail(why, why_cap, "profile %u stage %u is missing", (unsigned)pi,
                                (unsigned)si);
            }
            if ((stage->flags & ~FIRC_D2_STAGE_FLAG_MASK) != 0) {
                return req_fail(why, why_cap, "profile %u stage %u has unknown flags 0x%x",
                                (unsigned)pi, (unsigned)si, (unsigned)stage->flags);
            }
            switch (stage->kind) {
            case FIRC_D2_OP_SPLIT:
            case FIRC_D2_OP_TLSREC:
                if (stage->flags != 0) {
                    return req_fail(why, why_cap,
                                    "profile %u stage %u flow-only operation has flags 0x%x",
                                    (unsigned)pi, (unsigned)si, (unsigned)stage->flags);
                }
                break;
            case FIRC_D2_OP_FAKE:
            case FIRC_D2_OP_MULTISPLIT:
            case FIRC_D2_OP_MULTIDISORDER:
                requirements |= FIRC_D2_REQ_RAW_MASK;
                break;
            default:
                return req_fail(why, why_cap, "profile %u stage %u has unsupported operation %u",
                                (unsigned)pi, (unsigned)si, (unsigned)stage->kind);
            }
        }
    }
    *out = requirements & FIRC_D2_REQ_KNOWN_MASK;
    return FIRC_OK;
}

uint32_t firc_d2_requirements(const firc_d2_ir_t *ir) {
    uint32_t req = 0;
    if (firc_d2_requirements_derive(ir, &req, NULL, 0) != FIRC_OK) { return 0; }
    return req;
}

bool firc_strategy_protocol_covers(uint32_t strategy_protocols, uint32_t flow_protocol_bit) {
    if (flow_protocol_bit == 0 || (flow_protocol_bit & (flow_protocol_bit - 1u)) != 0) {
        return false;
    }
    if ((flow_protocol_bit & FIRC_PROTO_KNOWN_MASK) == 0) { return false; }
    return (strategy_protocols & flow_protocol_bit) != 0;
}
