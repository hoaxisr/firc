#ifndef FIRC_TPINS_H
#define FIRC_TPINS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "firc/err.h"
#include "firc/fakeip.h"
#include "firc/ktcp.h"
#include "firc/rulesnap.h"

#define FIRC_PIN_ID_CAP 38

typedef struct {
    char *name;
    char tcp[FIRC_PIN_ID_CAP];
    char quic[FIRC_PIN_ID_CAP];
} firc_pin_row_t;

typedef struct {
    firc_pin_row_t *v;
    size_t n;
    size_t cap;
} firc_pin_table_t;

typedef struct {
    const firc_group_snapshot_t *gs;
    const char *id;
    uint8_t dev;
} firc_pin_group_t;

typedef struct {
    const firc_group_snapshot_t *gs;
    const char *id;
} firc_pin_side_t;

typedef void (*firc_pin_conflict_fn)(void *ud, uint8_t dev, const char *name, const firc_pin_side_t *sides, size_t n,
                                     bool quic);

bool firc_pin_name_ok(const char *name);

firc_err_t firc_pins_build(const firc_fakeip_t *pool, const firc_pin_group_t *groups, size_t n_groups,
                           firc_pin_table_t out[FIRC_KTCP_DEVICES], firc_pin_conflict_fn conflict, void *ud,
                           size_t *walked);

firc_err_t firc_pins_diff(const firc_pin_table_t *old, const firc_pin_table_t *next, firc_ktcp_cmds_t *out);

firc_err_t firc_pins_all(const firc_pin_table_t *t, firc_ktcp_cmds_t *out);

firc_err_t firc_pins_patch(const firc_fakeip_t *pool, const firc_pin_group_t *groups, size_t n_groups, uint8_t dev,
                           const char *const *names, size_t n_names, firc_pin_table_t *t,
                           firc_pin_conflict_fn conflict, void *ud, firc_ktcp_cmds_t *out);

const firc_pin_row_t *firc_pin_table_find(const firc_pin_table_t *t, const char *name);

void firc_pin_table_free(firc_pin_table_t *t);

size_t firc_pins_moved_for_test(void);

#endif
