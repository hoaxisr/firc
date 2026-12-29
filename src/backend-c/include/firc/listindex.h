#ifndef FIRC_LISTINDEX_H
#define FIRC_LISTINDEX_H

#include "firc/match.h"
#include "firc/models.h"

typedef struct firc_list_index {
    firc_matcher_t *names;
    firc_subnets_t subnets;
} firc_list_index_t;

const firc_list_index_t *firc_list_index(firc_sub_rules_t *rules);
void firc_list_index_drop(firc_sub_rules_t *rules);

firc_err_t firc_group_subnets(const firc_group_t *g, firc_subnets_t *out);
uint64_t firc_group_dscp(const firc_group_t *g);

#endif
