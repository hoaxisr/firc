#include <stdint.h>
#include <stdlib.h>

#include "firc/strategy.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    firc_d2_strategy_t *strategy = NULL;
    firc_strategy_error_t err;
    if (firc_d2_strategy_compile((const char *)data, size, &strategy, &err) != FIRC_OK) {
        return 0;
    }
    char why[96] = "";
    if (firc_d2_strategy_verify(strategy, why, sizeof why) != FIRC_OK) { abort(); }
    uint8_t *encoded = NULL;
    size_t encoded_len = 0;
    if (firc_d2_ir_encode(&strategy->ir, &encoded, &encoded_len) == FIRC_OK) {
        firc_d2_ir_t *decoded = calloc(1, sizeof *decoded);
        if (decoded == NULL) { abort(); }
        if (firc_d2_ir_decode(encoded, encoded_len, decoded, why, sizeof why) != FIRC_OK) {
            abort();
        }
        free(decoded);
        free(encoded);
    }
    firc_d2_strategy_free(strategy);
    return 0;
}
