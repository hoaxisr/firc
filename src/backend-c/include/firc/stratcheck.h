#ifndef FIRC_STRATCHECK_H
#define FIRC_STRATCHECK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dsydesc.h"
#include "dsyuser.h"
#include "firc/doh.h"
#include "firc/err.h"
#include "firc/fakeip.h"
#include "firc/loop.h"

#define FIRC_STRATCHECK_SITES 5
#define FIRC_STRATCHECK_STRATEGIES DSY_SPLIT_MAX
#define FIRC_STRATCHECK_RESOLVERS 2
#define FIRC_STRATCHECK_FINDS 256

typedef enum {
    FIRC_SC_IDLE,
    FIRC_SC_RUNNING,
    FIRC_SC_DONE,
    FIRC_SC_STOPPED,
    FIRC_SC_TIMEOUT,
    FIRC_SC_FAILED,
    FIRC_SC_UPLINK_CHANGED,
    FIRC_SC_STATE_N
} firc_sc_state_t;

typedef enum {
    FIRC_SC_SITE_WAIT,
    FIRC_SC_SITE_CLOSED,
    FIRC_SC_SITE_OPEN,
    FIRC_SC_SITE_SILENT,
    FIRC_SC_SITE_UNSENT,
    FIRC_SC_SITE_NO_ADDRESS,
    FIRC_SC_SITE_NO_DNS,
    FIRC_SC_SITE_N
} firc_sc_site_state_t;

typedef enum {
    FIRC_SC_CELL_WAIT,
    FIRC_SC_CELL_RUN,
    FIRC_SC_CELL_END,
    FIRC_SC_CELL_UNSENT,
    FIRC_SC_CELL_NOCONN,
    FIRC_SC_CELL_N
} firc_sc_cell_state_t;

typedef enum {
    FIRC_SC_END_NONE,
    FIRC_SC_END_ENOUGH,
    FIRC_SC_END_TURNED,
    FIRC_SC_END_SILENT,
    FIRC_SC_END_UNSENT,
    FIRC_SC_END_N
} firc_sc_end_t;

typedef enum { FIRC_SC_QUICK, FIRC_SC_FULL, FIRC_SC_QUIC, FIRC_SC_SET_N } firc_sc_set_t;

typedef struct {
    uint8_t state, opened, tried, played;
} firc_sc_cell_t;

typedef struct {
    char host[254];
    uint8_t addr[4];
    firc_sc_cell_t base[2];
} firc_sc_site_t;

typedef struct {
    int n;
    char id[12];
    bool quic;
    firc_sc_cell_t cell[FIRC_STRATCHECK_SITES];
} firc_sc_row_t;

typedef struct {
    uint32_t id;
    firc_sc_state_t state;
    bool find, plays[2];
    firc_sc_end_t end;
    char tunnel[16];
    unsigned found, done, total, left_s;
    size_t n_sites, n_rows;
    firc_sc_site_t site[FIRC_STRATCHECK_SITES];
    firc_sc_row_t row[FIRC_STRATCHECK_STRATEGIES];
} firc_stratcheck_view_t;

typedef struct {
    char *text;
    struct dsy_part *parts;
    size_t n_parts;
    uint64_t ident;
    unsigned family, opened, tried, ms;
} firc_sc_find_t;

typedef struct {
    uint32_t id;
    char site[254];
    char tunnel[16];
    firc_sc_set_t set;
    size_t n;
    firc_sc_find_t v[FIRC_STRATCHECK_FINDS];
} firc_sc_finds_t;

typedef struct {
    int n;
    const char *text;
    bool quic;
    const char *id;
} firc_sc_strategy_t;

typedef struct {
    const char *binary;
    const char *files;
    const char *strategies;
    uint32_t mark;
    char tunnel[16];
    const char *resolver[FIRC_STRATCHECK_RESOLVERS];
    const firc_fakeip_t *pool;
    uint32_t (*uplink)(void *ud, const char *tunnel);
    void *ud;
} firc_stratcheck_opts_t;

typedef struct firc_stratcheck firc_stratcheck_t;

extern const char *const firc_sc_state_names[FIRC_SC_STATE_N];
extern const char *const firc_sc_site_names[FIRC_SC_SITE_N];
extern const char *const firc_sc_cell_names[FIRC_SC_CELL_N];
extern const char *const firc_sc_end_names[FIRC_SC_END_N];
extern const char *const firc_sc_set_names[FIRC_SC_SET_N];

bool firc_stratcheck_host_ok(const char *host);

firc_stratcheck_t *firc_stratcheck_new(firc_loop_t *loop, firc_doh_t *doh);
void firc_stratcheck_free(firc_stratcheck_t *c);
firc_err_t firc_stratcheck_start(firc_stratcheck_t *c, const firc_stratcheck_opts_t *o, const char *const *sites,
                                 size_t n_sites, const firc_sc_strategy_t *strategies, size_t n, uint32_t *id);
firc_err_t firc_stratcheck_find(firc_stratcheck_t *c, const firc_stratcheck_opts_t *o, const char *site, firc_sc_set_t set,
                                uint32_t *id);
void firc_stratcheck_stop(firc_stratcheck_t *c, uint32_t id);
const firc_stratcheck_view_t *firc_stratcheck_view(firc_stratcheck_t *c);
const firc_sc_finds_t *firc_stratcheck_finds(const firc_stratcheck_t *c);
int64_t firc_stratcheck_deadline_ms(size_t sites, size_t rows);
int64_t firc_stratcheck_find_deadline_ms(unsigned total);
void firc_stratcheck_set_deadlines_for_test(firc_stratcheck_t *c, int64_t first_ms, int64_t counted_ms);

#endif
