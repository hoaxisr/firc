#ifndef FIRC_CONNECTIONS_H
#define FIRC_CONNECTIONS_H

#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "firc/conntrack.h"
#include "firc/devices.h"
#include "firc/fakeip.h"
#include "firc/httpd.h"
#include "firc/id.h"
#include "firc/ifaddr.h"
#include "firc/models.h"
#include "firc/recall.h"
#include "firc/tunrun.h"
#include "firc/tunsup.h"

#define FIRC_CONNS_CAP 500
#define FIRC_CONNS_TUNNEL_WAIT_MS 300
#define FIRC_CONNS_FRESH_MS 2000

typedef struct {
    const char *id, *device;
    firc_tun_flow_t *flows;
    size_t n;
} firc_conns_tunnel_t;

typedef struct {
    uint32_t field;
    char id[FIRC_ID_STR_LEN];
    const char *name, *iface;
} firc_conns_group_t;

typedef struct {
    const firc_ct_conn_t *v;
    size_t n;
    const firc_ifaddr_t *locals;
    size_t n_locals;
    const firc_conns_group_t *groups;
    size_t n_groups;
    firc_conns_tunnel_t *tunnels;
    size_t n_tunnels;
    const firc_fakeip_t *pool;
    const firc_recall_t *recall, *seen;
    firc_devsel_device_fn device;
    void *device_ud;
    const firc_tun_node_t *(*node_at)(const void *run, const char *id, int pos);
    const void *run;
    bool all, partial;
    size_t cap;
    int64_t took_ms, at;
} firc_conns_in_t;

struct cJSON *firc_conns_json(const firc_conns_in_t *in);

typedef struct {
    const char *rule, *type;
    const firc_group_list_t *list;
} firc_conns_rule_t;

typedef struct {
    char *text;
    uint8_t type;
    size_t list;
} firc_conns_slow_t;

bool firc_conns_rule_fast(const firc_group_t *g, const char *name, firc_conns_rule_t *out);
firc_err_t firc_conns_slow_rules(const firc_group_t *g, firc_conns_slow_t **out, size_t *n);
size_t firc_conns_slow_match(const firc_conns_slow_t *v, size_t n, const char *name, const atomic_bool *stop);
void firc_conns_slow_free(firc_conns_slow_t *v, size_t n);

struct firc_system_ctx;
void firc_conns_handle(firc_http_req_t *req, firc_http_res_t *res, void *ud);
void firc_conns_rule_handle(firc_http_req_t *req, firc_http_res_t *res, void *ud);
void firc_conns_close(struct firc_system_ctx *ctx);

#endif
