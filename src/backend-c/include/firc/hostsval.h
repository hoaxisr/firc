#ifndef FIRC_HOSTSVAL_H
#define FIRC_HOSTSVAL_H

#include <stdbool.h>
#include <stdint.h>

#include "firc/dnswire.h"

typedef enum { FIRC_HOSTS_V4, FIRC_HOSTS_V6, FIRC_HOSTS_CNAME } firc_hosts_kind_t;

typedef struct {
    firc_hosts_kind_t kind;
    uint8_t addr[16];
    char name[FIRC_DNS_MAX_NAME + 1];
} firc_hosts_value_t;

#define FIRC_HOSTS_ANSWER_CAP (FIRC_DNS_MAX_NAME + 1)

bool firc_hosts_value_parse(const char *text, firc_hosts_value_t *out, const char **why);
bool firc_hosts_addr_canon(const char *text, char out[FIRC_HOSTS_ANSWER_CAP], const char **why);

#endif
