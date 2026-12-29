/* Node pool: several nodes active at once, new connections spread over them, each one health
 * checked and replaced from the candidates when it dies. Details in pool.c. */
#ifndef TUNVLESS_POOL_H
#define TUNVLESS_POOL_H
#include <stddef.h>
#include "ckcode.h"
#include "dialer.h"
#include "stack.h"

/* How new connections are spread over the active nodes. A connection stays on its node until it
 * ends. */
enum pool_by {
    POOL_BY_CONNECTION,     /* each new connection: a random live node */
    POOL_BY_SITE,           /* by destination address: a site stays on one node */
    POOL_BY_SITE_CLIENT,    /* by client and destination address */
};

/* "connection", "site", "site-client" (or "site_client"): the enum value, or -1. */
int pool_by_parse(const char *s);
const char *pool_by_name(int by);

enum pool_select {
    POOL_SELECT_ORDER = 0,
    POOL_SELECT_LATENCY = 1,
};

int pool_select_parse(const char *s);

enum pool_bw_strategy {
    POOL_BW_THROUGHPUT = 0,
    POOL_BW_QUALIFY = 1,
};

enum pool_interrupt {
    POOL_INT_DEAD = 0,
    POOL_INT_OFF = 1,
    POOL_INT_DEGRADED = 2,
    POOL_INT_ALL = 3,
};

struct pool_bw_cfg {
    int enabled;
    int strategy;
    int min_mbps;
    int speed_tolerance;
    int interval_s;
    int timeout_s;
    int sample_mib;
    int confirmations;
    int adaptive;
    int selected_interval_s;
    int budget_mib;
    const char *mem_path;
};

#define POOL_BW_DEFAULTS (struct pool_bw_cfg){                                                         \
    .speed_tolerance = 20, .interval_s = 21600, .timeout_s = 10, .sample_mib = 8, .confirmations = 2, \
    .selected_interval_s = 600, .budget_mib = 256 }

struct pool_bw_sample {
    double mbps;
    uint64_t bytes;
    uint64_t took;
    int rate_limited;
    char why[128];
    struct ck ck;
};

int pool_bw_strategy_parse(const char *s);
int pool_interrupt_parse(const char *s);

#define POOL_KINDS 3

struct svc_url;

struct pool_proto {
    const struct dialer_ops *ops;
    const struct dialer_ops *alt[POOL_KINDS - 1];
    unsigned (*kind)(const void *node);
    int (*probe)(const void *node, int timeout_s, char *why, size_t why_n, int *hs, int *ttfb);
    int (*probe6)(const void *node, int timeout_s, char *why, size_t why_n);
    int (*reach)(const void *const *nodes, size_t n, int timeout_ms, char *ok, int *err);
    int (*svc)(const void *node, const struct svc_url *u, int timeout_s, int *status, char *why, size_t why_n);
    int (*bw)(const void *node, const struct pool_bw_cfg *cfg, int (*stop)(void *), void *ud,
              struct pool_bw_sample *out);
    const char *(*name)(const void *node);
};

#define POOL_INTERVAL_S 60
#define POOL_SILENCE_S  20
#define POOL_WALK       8
#define POOL_WALK_DOWN  16
#define POOL_REACH_MS       3000
#define POOL_TOLERANCE_MS   50
#define POOL_IDLE_TIMEOUT_S 1800
#define POOL_LAT_TIMEOUT_S  5
#define POOL_LAT_JOBS       4
#define POOL_LAT_JOBS_MAX   64

struct pool_cfg {
    const struct pool_proto *proto;
    const void *(*node)(int i);
    const int *sel;
    size_t sel_n;
    int first;
    int checked;
    int active;
    int by;
    int select;
    int probe_timeout_s;
    int interval_s;
    int selected_check_interval_s;
    int tolerance_ms;
    int idle_timeout_s;
    int silence_s;
    int failback;
    struct pool_bw_cfg bw;
    uint64_t (*bw_key)(int i);
    int interrupt;
    const int *init_lat;
    int (*v6_changed)(int on);
};

/* Run the tunnel tc over the pool: the stack with the pool's dialer, health checks once the device
 * is up, then ready (may be NULL). Returns the process exit code, as stack_run does. */
int pool_run(const struct tun_cfg *tc, const struct pool_cfg *pc, stack_ready_fn ready, void *arg);

int pool_select(const int *sel, size_t n);

int pool_wake(const int *idx, size_t n);
void pool_first(int c);
void pool_first_lost(int c);
void pool_net(void);

size_t pool_order(const int *sel, size_t n, int *out, size_t k);

void pool_note(int c, int ok);

int pool_flow_open_on(void *sess, int node, const struct flow_key *k, int udp, int quic, const char *host);

int pool_ref_stale(const struct xc_ref *r);

int pool_svc_changed(int interval_s);

int pool_idle_default(int select, int interval_s);

struct pool_lat_res {
    int ok, hs, ttfb, fell;
    char why[256];
    struct ck ck;
};

typedef void (*pool_lat_check_fn)(void *u, size_t k, struct pool_lat_res *r);
typedef void (*pool_lat_done_fn)(void *u, size_t k, const struct pool_lat_res *r);

void pool_lat_start(int *lat, size_t n, int active, size_t jobs, pool_lat_check_fn check, pool_lat_done_fn done,
                    void *u);

int pool_reach_some(const struct pool_proto *p, const void *const *nodes, size_t n, int timeout_ms, char *ok, int *err);

#endif
