/* Node pool: several nodes active at once, new connections spread over them, each one health
 * checked and replaced from the candidates when it dies. Details in pool.c. */
#ifndef TUNVLESS_POOL_H
#define TUNVLESS_POOL_H
#include <stddef.h>
#include "dialer.h"
#include "stack.h"

/* How new connections are spread over the active nodes. A connection stays on its node until it
 * ends. */
enum pool_by {
    POOL_BY_CONNECTION,     /* each new connection: a random live node */
    POOL_BY_SITE,           /* by destination address: a site stays on one node */
    POOL_BY_SITE_CLIENT,    /* by client and destination address */
};

enum pool_select {
    POOL_SELECT_ORDER = 0,
    POOL_SELECT_LATENCY = 1,
};

enum pool_bw_strategy {
    POOL_BW_THROUGHPUT = 0,
    POOL_BW_QUALIFY = 1,
};

/* POOL_INT_DEAD is 0 so zero-initialized pool_cfg keeps default failover reset behavior. */
enum pool_interrupt {
    POOL_INT_DEAD = 0,
    POOL_INT_OFF = 1,
    POOL_INT_DEGRADED = 2,
    POOL_INT_ALL = 3,
};

struct pool_bw_cfg {
    int enabled;
    int strategy;            /* enum pool_bw_strategy */
    int min_mbps;            /* 0..100000 (default 0 for throughput, 50 for qualify) */
    int speed_tolerance;     /* 1..100 percent (default 20) */
    int interval_s;          /* 60..604800 (default 21600) */
    int timeout_s;           /* 1..60 (default 10) */
    int sample_mib;          /* 1..512 (default 32) */
    int confirmations;       /* 1..10 (default 2) */
    int adaptive;
    int selected_interval_s; /* 60..interval_s (default 600) */
};

struct pool_bw_sample {
    double mbps;
    uint64_t bytes;
    int rate_limited;
    char why[128];
};

/* "connection", "site", "site-client" (or "site_client"): the enum value, or -1. */
int pool_by_parse(const char *s);
const char *pool_by_name(int by);
int pool_select_parse(const char *s);
int pool_bw_strategy_parse(const char *s);
int pool_interrupt_parse(const char *s);

/* What the pool needs from the protocol. The dialer's ctx is a node. */
#define POOL_KINDS 3

struct pool_proto {
    const struct dialer_ops *ops;
    const struct dialer_ops *alt[POOL_KINDS - 1];
    unsigned (*kind)(const void *node);
    /* The same check that chose the node at startup: 0 — alive, otherwise why says what failed. */
    int (*probe)(const void *node, int timeout_s, char *why, size_t why_n, int *hs, int *ttfb);
    int (*bw_measure)(const void *node, const struct pool_bw_cfg *cfg,
                      int (*stop)(void *ud), void *ud, struct pool_bw_sample *out);
    int (*probe6)(const void *node, int timeout_s, char *why, size_t why_n);
    int (*reach)(const void *const *nodes, size_t n, int timeout_ms, char *ok, int *err);
    const char *(*name)(const void *node);
};

#define POOL_INTERVAL_S     60
#define POOL_SILENCE_S      20
#define POOL_TOLERANCE_MS   50
#define POOL_IDLE_TIMEOUT_S 1800
#define POOL_LAT_TIMEOUT_S  5
#define POOL_WALK           8
#define POOL_WALK_DOWN      16
#define POOL_REACH_MS       3000

struct pool_cfg {
    const struct pool_proto *proto;
    const void *(*node)(int i);
    const int *sel;         /* candidates (node indexes) in order of preference */
    size_t sel_n;
    int first;              /* the node chosen at startup */
    int checked;            /* first was probed at startup; otherwise it is probed at once */
    int active;             /* how many nodes to keep active, at least 1 */
    int by;                 /* enum pool_by */
    int select;             /* enum pool_select */
    int probe_timeout_s;    /* background probe timeout in s; 0 = 5s latency, 8s order */
    int selected_check_interval_s; /* active slot cadence in latency mode, 0 = interval_s */
    int tolerance_ms;       /* latency switch hysteresis in ms */
    int idle_timeout_s;     /* pause checks after this many idle seconds, 0 = disabled */
    const int *init_lat;    /* optional startup latencies parallel to sel[]: >0 ms, <0 fail, 0 untested */
    struct pool_bw_cfg bw;  /* optional adaptive bandwidth selection */
    int interrupt;          /* enum pool_interrupt */
    int interval_s;         /* health check period of each active node */
    int silence_s;          /* stall threshold on live connections (struct dialer), 0 — none */
    int failback;
    int (*v6_changed)(int on);   /* nonzero — not applied, called again at the next publish while on */
};

/* Run the tunnel tc over the pool: the stack with the pool's dialer, health checks once the device
 * is up, then ready (may be NULL). Returns the process exit code, as stack_run does. */
int pool_run(const struct tun_cfg *tc, const struct pool_cfg *pc, stack_ready_fn ready, void *arg);

int pool_select(const int *sel, size_t n);

int pool_wake(const int *idx, size_t n);

void pool_bw_trigger(void);

size_t pool_order(const int *sel, size_t n, int *out, size_t k);

void pool_note(int c, int ok);

int pool_flow_open_on(void *sess, int node, const struct flow_key *k, int udp, const char *host);

int pool_ref_stale(const struct xc_ref *r);

int pool_reach_some(const struct pool_proto *p, const void *const *nodes, size_t n, int timeout_ms, char *ok, int *err);

#endif
