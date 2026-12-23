#ifndef FIRC_API_STRATEGIES_INTERNAL_H
#define FIRC_API_STRATEGIES_INTERNAL_H

#include <stdbool.h>
#include <stddef.h>

#include <cjson/cJSON.h>

#include "dsydesc.h"
#include "firc/httpd.h"

cJSON *add_object(cJSON *a);
bool add_parts(cJSON *o, const struct dsy_part *parts, size_t n);
cJSON *read_body(firc_http_req_t *req, firc_http_res_t *res, const char *field);
void write_refusal(firc_http_res_t *res, int status, const char *error, const char *code, const char *arg,
                   const char *name);

#endif
