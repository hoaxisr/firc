#ifndef FIRC_TEST_SUBNETS_UTIL_H
#define FIRC_TEST_SUBNETS_UTIL_H

#include <string.h>

#include "firc/ipset_to_link.h"

static inline firc_err_t link_set_subnets(firc_ipset_to_link_t *l, const firc_ipv4_subnet_t *v4, size_t n4,
                                          const firc_ipv6_subnet_t *v6, size_t n6, bool *changed)
{
    firc_subnets_t s;
    const firc_subnets_room_t room = {n4, n6, 0};
    firc_err_t err = firc_subnets_reserve(&s, &room);
    if (err != FIRC_OK) { return err; }
    if (n4 > 0) { memcpy(s.v4, v4, n4 * sizeof(*v4)); }
    if (n6 > 0) { memcpy(s.v6, v6, n6 * sizeof(*v6)); }
    s.n4 = n4;
    s.n6 = n6;
    firc_subnets_sort(&s);
    firc_ipset_to_link_take_subnets(l, &s, changed);
    firc_subnets_free(&s);
    return FIRC_OK;
}

#endif
