#include "firc/listindex.h"

#include <stdlib.h>
#include <string.h>

#include "firc/hostsval.h"

static bool answers_itself(const firc_sub_rules_t *rules, size_t i)
{
    const char *answer = firc_sub_rules_answer(rules, i);
    return answer != NULL && !firc_rule_answer_is_sink(answer);
}

static firc_err_t names_build(const firc_sub_rules_t *rules, firc_matcher_t **out)
{
    size_t domains = 0, namespaces = 0;
    const uint8_t domain = firc_rule_type_index(FIRC_RULE_DOMAIN), namespace = firc_rule_type_index(FIRC_RULE_NAMESPACE);
    for (size_t i = 0; i < rules->n; i++) {
        if (!firc_sub_rules_enable(rules, i)) { continue; }
        if (answers_itself(rules, i)) { return FIRC_OK; }
        domains += rules->v[i].type == domain;
        namespaces += rules->v[i].type == namespace;
    }
    firc_matcher_t *m = firc_matcher_new();
    if (m == NULL) { return FIRC_ERR_NOMEM; }
    firc_err_t err = firc_matcher_reserve(m, domains, namespaces);
    for (size_t i = 0; err == FIRC_OK && i < rules->n; i++) {
        if (!firc_sub_rules_enable(rules, i)) { continue; }
        err = firc_matcher_add_borrowed(m, firc_sub_rules_type(rules, i), firc_sub_rules_text(rules, i));
        if (err == FIRC_ERR_INVAL) { err = FIRC_OK; }
    }
    if (err != FIRC_OK) {
        firc_matcher_free(m);
        return err;
    }
    *out = m;
    return FIRC_OK;
}

static firc_err_t subnets_build(const firc_sub_rules_t *rules, firc_subnets_t *out)
{
    const uint8_t v4 = firc_rule_type_index(FIRC_RULE_SUBNET), v6 = firc_rule_type_index(FIRC_RULE_SUBNET6);
    firc_subnets_room_t room = {0};
    for (size_t i = 0; i < rules->n; i++) {
        uint8_t type = rules->v[i].type, family = type == v4 ? 4 : type == v6 ? 6 : 0;
        if (family != 0 && firc_sub_rules_enable(rules, i)) {
            firc_subnets_room_for(&room, family, firc_sub_rules_ports(rules, i));
        }
    }
    firc_err_t err = firc_subnets_reserve(out, &room);
    if (err != FIRC_OK) { return err; }
    for (size_t i = 0; room.n4 + room.n6 > 0 && i < rules->n; i++) {
        uint8_t type = rules->v[i].type, family = type == v4 ? 4 : type == v6 ? 6 : 0;
        if (family == 0 || !firc_sub_rules_enable(rules, i)) { continue; }
        firc_subnets_add(out, family, firc_sub_rules_text(rules, i), firc_sub_rules_proto(rules, i),
                         firc_sub_rules_ports(rules, i));
    }
    firc_subnets_sort(out);
    return FIRC_OK;
}

const firc_list_index_t *firc_list_index(firc_sub_rules_t *rules)
{
    if (rules->index != NULL) { return rules->index; }
    firc_list_index_t *ix = calloc(1, sizeof(*ix));
    if (ix == NULL) { return NULL; }
    if (names_build(rules, &ix->names) != FIRC_OK || subnets_build(rules, &ix->subnets) != FIRC_OK) {
        firc_matcher_free(ix->names);
        free(ix);
        return NULL;
    }
    rules->index = ix;
    return ix;
}

void firc_list_index_drop(firc_sub_rules_t *rules)
{
    if (rules->index == NULL) { return; }
    firc_matcher_free(rules->index->names);
    firc_subnets_free(&rules->index->subnets);
    free(rules->index);
    rules->index = NULL;
}

firc_err_t firc_group_subnets(const firc_group_t *g, firc_subnets_t *out)
{
    memset(out, 0, sizeof(*out));
    firc_subnets_room_t room = {0};
    for (size_t i = 0; i < g->n_rules; i++) {
        const firc_rule_t *r = g->rules[i];
        if (r->enable) { firc_subnets_room_for(&room, firc_subnet_family(r->type), r->ports); }
    }
    for (size_t k = 0; k < g->n_lists; k++) {
        const firc_list_index_t *ix = firc_list_index(&g->lists[k]->rules);
        if (ix == NULL) { return FIRC_ERR_NOMEM; }
        room.n4 += ix->subnets.n4;
        room.n6 += ix->subnets.n6;
        room.text += ix->subnets.text_len;
    }
    firc_err_t err = firc_subnets_reserve(out, &room);
    if (err != FIRC_OK) { return err; }
    for (size_t i = 0; i < g->n_rules; i++) {
        const firc_rule_t *r = g->rules[i];
        uint8_t family = r->enable && r->rule != NULL ? firc_subnet_family(r->type) : 0;
        if (family != 0) { firc_subnets_add(out, family, r->rule, r->proto, r->ports); }
    }
    for (size_t k = 0; k < g->n_lists; k++) { firc_subnets_append(out, &firc_list_index(&g->lists[k]->rules)->subnets); }
    firc_subnets_sort(out);
    return FIRC_OK;
}

uint64_t firc_group_dscp(const firc_group_t *g)
{
    uint64_t values = 0;
    for (size_t i = 0; i < g->n_rules; i++) {
        const firc_rule_t *r = g->rules[i];
        uint8_t value = 0;
        if (r->enable && r->type != NULL && strcmp(r->type, FIRC_RULE_DSCP) == 0 && r->rule != NULL &&
            firc_rule_parse_dscp(r->rule, &value)) {
            values |= UINT64_C(1) << value;
        }
    }
    return values;
}
