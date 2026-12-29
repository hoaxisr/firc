#ifndef FIRC_SUBNET_H
#define FIRC_SUBNET_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "firc/err.h"

/* a single port fills one of xt_multiport's slots, a range two; written in iptables form, "53,1000:2000" */
#define FIRC_PORTS_MAX_SLOTS 15
#define FIRC_PORTS_STR_MAX 192

typedef struct firc_ipv4_subnet {
    uint8_t addr[4];
    uint8_t cidr;
    uint8_t proto;
    const char *ports;
} firc_ipv4_subnet_t;

typedef struct firc_ipv6_subnet {
    uint8_t addr[16];
    uint8_t cidr;
    uint8_t proto;
    const char *ports;
} firc_ipv6_subnet_t;

static inline const char *firc_ports_text(const char *ports) { return ports != NULL ? ports : ""; }

typedef struct firc_subnets {
    firc_ipv4_subnet_t *v4;
    size_t n4;
    firc_ipv6_subnet_t *v6;
    size_t n6;
    char *text;
    size_t text_len;
} firc_subnets_t;

typedef struct firc_subnets_room {
    size_t n4, n6, text;
} firc_subnets_room_t;

uint8_t firc_subnet_family(const char *type);
void firc_subnets_room_for(firc_subnets_room_t *room, uint8_t family, const char *ports);
firc_err_t firc_subnets_reserve(firc_subnets_t *s, const firc_subnets_room_t *room);
void firc_subnets_add(firc_subnets_t *s, uint8_t family, const char *text, const char *proto, const char *ports);
void firc_subnets_append(firc_subnets_t *s, const firc_subnets_t *from);
void firc_subnets_sort(firc_subnets_t *s);
bool firc_subnets_equal(const firc_subnets_t *a, const firc_subnets_t *b);
void firc_subnets_free(firc_subnets_t *s);

#endif /* FIRC_SUBNET_H */
