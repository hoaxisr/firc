#ifndef FIRC_REDIR_H
#define FIRC_REDIR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "firc/err.h"
#include "firc/fakeip.h"
#include "firc/iptables.h"

#define FIRC_REDIR_CHAIN_SUFFIX "REDIR"
#define FIRC_REDIR_INPUT_CHAIN_SUFFIX "REDIRIN"
#define FIRC_REDIR_PORTS "3600:3699"
#define FIRC_REDIR_ACL_CHAIN "_NDM_ACL_IN"
#define FIRC_REDIR_ACL_OUT_CHAIN "_NDM_ACL_OUT"

typedef struct {
    uint32_t mark;
    uint16_t port;
    const char *id;
    bool foreign_fakes;
} firc_redir_group_t;

firc_err_t firc_redir_build_rules(firc_ipt_t *ipt, const char *chain_prefix, const firc_redir_group_t *g, size_t n,
                                  const char (*skip)[16], size_t n_skip, const firc_fakeip_snapshot_t *snap);

firc_err_t firc_redir_build_input(firc_ipt_t *ipt, const char *chain_prefix);

#endif
