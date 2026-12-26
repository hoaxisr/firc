#ifndef FIRC_KTCP_H
#define FIRC_KTCP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "firc/err.h"
#include "firc/fakeip_addr.h"
#include "firc/ipset_to_link.h"

#define FIRC_KTCP_DEVICES 100
#define FIRC_KTCP_NAME_CAP 16
#define FIRC_KTCP_MAP_MAX 65536
#define FIRC_KTCP_CMD_LINES 4096

typedef struct {
    uint32_t seq;
    uint8_t dev;
    uint8_t fake_len;
    uint8_t fake[16];
    uint8_t real_len;
    uint8_t real[16];
} firc_ktcp_pair_t;

typedef struct {
    firc_ktcp_pair_t *v;
    size_t n, cap;
} firc_ktcp_image_t;

firc_err_t firc_ktcp_image_add(firc_ktcp_image_t *im, uint8_t dev, const firc_ip_t *fake, const firc_ip_t *real);

void firc_ktcp_image_sort(firc_ktcp_image_t *im);

void firc_ktcp_image_free(firc_ktcp_image_t *im);

typedef void (*firc_ktcp_diff_fn)(uint8_t dev, const firc_ip_t *fake, const firc_ip_t *real, void *ud);

void firc_ktcp_image_diff(const firc_ktcp_image_t *prev, const firc_ktcp_image_t *next, firc_ktcp_diff_fn fn, void *ud);

typedef struct {
    char *text;
    size_t len;
    size_t *counts;
    size_t n_cmds;
} firc_ktcp_cmds_t;

firc_err_t firc_ktcp_map_cmds(const firc_ktcp_image_t *im, uint8_t dev, bool all, bool v6, firc_ktcp_cmds_t *out);

firc_err_t firc_ktcp_line(firc_ktcp_cmds_t *out, const firc_ip_t *fake, const firc_ip_t *real);

firc_err_t firc_ktcp_close_cmd(const firc_nf_prefix_t *p, size_t n, bool v6, firc_ktcp_cmds_t *out);

void firc_ktcp_cmds_free(firc_ktcp_cmds_t *c);

#endif
