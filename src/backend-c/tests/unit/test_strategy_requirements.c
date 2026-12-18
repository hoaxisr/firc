#include "greatest.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "firc/strategy.h"
#include "firc/strategy_ir.h"
#include "firc/strategy_requirements.h"

static const char SPLIT_DOC[] =
    "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\","
    "\"metadata\":{\"name\":\"Req Split\"},"
    "\"assets\":{},\"definition\":{\"schema\":\"desync2/v1\",\"profiles\":["
    "{\"network\":\"tcp\",\"stages\":[{\"kind\":\"split\",\"pos\":\"1,midsld\"}]}]}}";

static const char TLSREC_SPLIT_DOC[] =
    "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\","
    "\"metadata\":{\"name\":\"Req TLSRec Split\"},"
    "\"assets\":{},\"definition\":{\"schema\":\"desync2/v1\",\"profiles\":["
    "{\"network\":\"tcp\",\"stages\":[{\"kind\":\"tlsrec\",\"pos\":\"1,midsld\"},"
    "{\"kind\":\"split\",\"pos\":\"1,midsld\"}]}]}}";

static const char FAKE_DOC[] =
    "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\","
    "\"metadata\":{\"name\":\"Req Fake\"},"
    "\"assets\":{\"f\":\"hex:1603010001\"},\"definition\":{\"schema\":\"desync2/v1\",\"profiles\":["
    "{\"network\":\"tcp\",\"stages\":[{\"kind\":\"fake\",\"blob\":\"f\"}]}]}}";

static const char MULTISPLIT_DOC[] =
    "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\","
    "\"metadata\":{\"name\":\"Req Multisplit\"},"
    "\"assets\":{},\"definition\":{\"schema\":\"desync2/v1\",\"profiles\":["
    "{\"network\":\"tcp\",\"stages\":[{\"kind\":\"multisplit\",\"pos\":\"1,midsld\"}]}]}}";

static const char MULTIDISORDER_DOC[] =
    "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\","
    "\"metadata\":{\"name\":\"Req Multidisorder\"},"
    "\"assets\":{},\"definition\":{\"schema\":\"desync2/v1\",\"profiles\":["
    "{\"network\":\"tcp\",\"stages\":[{\"kind\":\"multidisorder\",\"pos\":\"1,midsld\"}]}]}}";

static firc_d2_ir_t *compile_ir_copy(const char *doc) {
    firc_d2_strategy_t *strategy = NULL;
    firc_strategy_error_t err;
    if (firc_d2_strategy_compile(doc, strlen(doc), &strategy, &err) != FIRC_OK ||
        strategy == NULL || strategy->ir == NULL) {
        firc_d2_strategy_free(strategy);
        return NULL;
    }
    size_t size = strategy->ir->total_size;
    firc_d2_ir_t *copy = malloc(size);
    if (copy != NULL) { memcpy(copy, strategy->ir, size); }
    firc_d2_strategy_free(strategy);
    return copy;
}

static firc_d2_profile_t *mut_profile(firc_d2_ir_t *ir, uint32_t index) {
    return &((firc_d2_profile_t *)((uint8_t *)ir + ir->profiles_off))[index];
}

static firc_d2_stage_t *mut_stage(firc_d2_ir_t *ir, uint32_t index) {
    return &((firc_d2_stage_t *)((uint8_t *)ir + ir->stages_off))[index];
}

static enum greatest_test_res check_flow_only_ir(firc_d2_ir_t *ir) {
    uint32_t req = 0;
    char why[128] = "";
    ASSERT_EQ(FIRC_OK, firc_d2_requirements_derive(ir, &req, why, sizeof why));
    ASSERT_EQ(FIRC_D2_REQ_FLOW_STREAM, req);
    ASSERT_EQ(0u, req & FIRC_D2_REQ_RAW_MASK);
    ASSERT_EQ(req, firc_d2_requirements(ir));
    PASS();
}

TEST flow_only_strategies_require_flow_stream_only(void) {
    const char *docs[] = {SPLIT_DOC, TLSREC_SPLIT_DOC};
    for (size_t i = 0; i < sizeof docs / sizeof docs[0]; i++) {
        firc_d2_ir_t *ir = compile_ir_copy(docs[i]);
        ASSERT(ir != NULL);
        enum greatest_test_res res = check_flow_only_ir(ir);
        free(ir);
        if (res != GREATEST_TEST_RES_PASS) { return res; }
    }
    PASS();
}

static enum greatest_test_res check_raw_stage_ir(firc_d2_ir_t *ir) {
    uint32_t req = 0;
    char why[128] = "";
    ASSERT_EQ(FIRC_OK, firc_d2_requirements_derive(ir, &req, why, sizeof why));
    ASSERT_EQ(FIRC_D2_REQ_FLOW_STREAM | FIRC_D2_REQ_RAW_IPV4 |
                  FIRC_D2_REQ_TCP_REPAIR_SENDQ | FIRC_D2_REQ_REPAIR_NO_WP,
              req);
    ASSERT_EQ(req, firc_d2_requirements(ir));
    PASS();
}

TEST raw_stage_operations_require_raw_bits(void) {
    const char *docs[] = {FAKE_DOC, MULTISPLIT_DOC, MULTIDISORDER_DOC};
    for (size_t i = 0; i < sizeof docs / sizeof docs[0]; i++) {
        firc_d2_ir_t *ir = compile_ir_copy(docs[i]);
        ASSERT(ir != NULL);
        enum greatest_test_res res = check_raw_stage_ir(ir);
        free(ir);
        if (res != GREATEST_TEST_RES_PASS) { return res; }
    }
    PASS();
}

static enum greatest_test_res check_unsupported_ir(firc_d2_ir_t *ir) {
    uint32_t req = 0xffffffffu;
    char why[128] = "";
    ASSERT_EQ(FIRC_OK, firc_d2_requirements_derive(ir, &req, why, sizeof why));
    ASSERT_EQ(FIRC_D2_REQ_FLOW_STREAM, req);

    /* Unknown operation. */
    firc_d2_stage_t saved_stage = *mut_stage(ir, 0);
    mut_stage(ir, 0)->kind = 99;
    req = 0xffffffffu;
    ASSERT_NEQ(FIRC_OK, firc_d2_requirements_derive(ir, &req, why, sizeof why));
    ASSERT_EQ(0u, req);
    ASSERT(why[0] != '\0');
    ASSERT_EQ(0u, firc_d2_requirements(ir));
    *mut_stage(ir, 0) = saved_stage;

    /* Unknown stage flag on a flow-only operation. */
    mut_stage(ir, 0)->flags = 0x80u;
    ASSERT_NEQ(FIRC_OK, firc_d2_requirements_derive(ir, &req, why, sizeof why));
    ASSERT_EQ(0u, req);
    ASSERT_EQ(0u, firc_d2_requirements(ir));
    mut_stage(ir, 0)->flags = FIRC_D2_STAGE_FLAG_TCP_MD5;
    ASSERT_NEQ(FIRC_OK, firc_d2_requirements_derive(ir, &req, why, sizeof why));
    ASSERT_EQ(0u, firc_d2_requirements(ir));
    mut_stage(ir, 0)->flags = saved_stage.flags;

    /* Unsupported profile network. */
    firc_d2_profile_t saved_profile = *mut_profile(ir, 0);
    mut_profile(ir, 0)->network = 9;
    ASSERT_NEQ(FIRC_OK, firc_d2_requirements_derive(ir, &req, why, sizeof why));
    ASSERT_EQ(0u, req);
    ASSERT_EQ(0u, firc_d2_requirements(ir));
    *mut_profile(ir, 0) = saved_profile;

    /* Unsupported protocol bit / schema / ABI. */
    uint32_t saved_protocols = ir->protocols;
    ir->protocols = FIRC_PROTO_UDP;
    ASSERT_NEQ(FIRC_OK, firc_d2_requirements_derive(ir, &req, why, sizeof why));
    ASSERT_EQ(0u, firc_d2_requirements(ir));
    ir->protocols = saved_protocols;
    uint16_t saved_schema = ir->schema_version;
    ir->schema_version = 2;
    ASSERT_NEQ(FIRC_OK, firc_d2_requirements_derive(ir, &req, why, sizeof why));
    ASSERT_EQ(0u, firc_d2_requirements(ir));
    ir->schema_version = saved_schema;
    uint16_t saved_abi = ir->abi_version;
    ir->abi_version = 2;
    ASSERT_NEQ(FIRC_OK, firc_d2_requirements_derive(ir, &req, why, sizeof why));
    ASSERT_EQ(0u, firc_d2_requirements(ir));
    ir->abi_version = saved_abi;

    /* NULL arguments are safe and produce no requirements. */
    ASSERT_NEQ(FIRC_OK, firc_d2_requirements_derive(NULL, &req, why, sizeof why));
    ASSERT_EQ(0u, req);
    ASSERT_NEQ(FIRC_OK, firc_d2_requirements_derive(ir, NULL, why, sizeof why));
    ASSERT_EQ(0u, firc_d2_requirements(NULL));
    ASSERT_EQ(FIRC_OK, firc_d2_requirements_derive(ir, &req, NULL, 0));
    ASSERT_EQ(FIRC_D2_REQ_FLOW_STREAM, req);
    PASS();
}

TEST unsupported_combinations_are_rejected_safely(void) {
    firc_d2_ir_t *ir = compile_ir_copy(SPLIT_DOC);
    ASSERT(ir != NULL);
    enum greatest_test_res res = check_unsupported_ir(ir);
    free(ir);
    if (res != GREATEST_TEST_RES_PASS) { return res; }
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_TEST(flow_only_strategies_require_flow_stream_only);
    RUN_TEST(raw_stage_operations_require_raw_bits);
    RUN_TEST(unsupported_combinations_are_rejected_safely);
    GREATEST_MAIN_END();
}
