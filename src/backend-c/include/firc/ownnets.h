#ifndef FIRC_OWNNETS_H
#define FIRC_OWNNETS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "firc/err.h"
#include "firc/ifaddr.h"
#include "firc/logrep.h"

#define FIRC_OWNNETS_STALE_MS (10u * 60u * 1000u)

typedef struct firc_ownnets {
    uint64_t seen, asked, read_ms;
    bool known, reading, failing;
    firc_logrep_t unread;
} firc_ownnets_t;

uint64_t firc_ownnets_names(const firc_ifaddr_t *addrs, size_t n);

bool firc_ownnets_due(firc_ownnets_t *o, uint64_t names, uint64_t now_ms, bool retry);

bool firc_ownnets_done(firc_ownnets_t *o, firc_err_t err, size_t got, uint64_t now_ms);

#endif
