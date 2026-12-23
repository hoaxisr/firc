#ifndef FIRC_STRATEGIES_API_H
#define FIRC_STRATEGIES_API_H

#include "firc/httpd.h"
#include "firc/tunnels_api.h"

void firc_strategies_register_routes(firc_httpd_t *h, firc_tunnels_ctx_t *ctx);
void firc_strategy_check_register_routes(firc_httpd_t *h, firc_tunnels_ctx_t *ctx);

#endif
