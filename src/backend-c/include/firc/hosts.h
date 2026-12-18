#ifndef FIRC_HOSTS_H
#define FIRC_HOSTS_H

#include <stdbool.h>
#include <stdint.h>

#include "firc/dnswire.h"
#include "firc/err.h"

#define FIRC_HOSTS_MAX 8
#define FIRC_HOSTS_CHAIN 8

typedef struct firc_hosts_answer {
    uint8_t n4, n6;
    uint8_t v4[FIRC_HOSTS_MAX][4];
    uint8_t v6[FIRC_HOSTS_MAX][16];
    bool has_cname;
    char cname[FIRC_DNS_MAX_NAME + 1];
} firc_hosts_answer_t;

typedef struct firc_hosts_reply {
    uint8_t n_cname;
    char cname[FIRC_HOSTS_CHAIN][FIRC_DNS_MAX_NAME + 1];
    bool upstream;
    bool servfail;
    bool routed;
    firc_hosts_answer_t final;
} firc_hosts_reply_t;

typedef struct firc_hosts_table firc_hosts_table_t;

firc_hosts_table_t *firc_hosts_table_new(void);
void firc_hosts_table_free(firc_hosts_table_t *t);

firc_err_t firc_hosts_table_add(firc_hosts_table_t *t, const char *type, const char *rule,
                                const char *answer, bool borrow);

bool firc_hosts_table_lookup(const firc_hosts_table_t *t, const char *name,
                             firc_hosts_answer_t *out);

#endif
