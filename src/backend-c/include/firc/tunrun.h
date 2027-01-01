#ifndef FIRC_TUNRUN_H
#define FIRC_TUNRUN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "firc/err.h"
#include "firc/ifaddr.h"
#include "firc/ktcp.h"
#include "firc/log.h"
#include "firc/loop.h"
#include "firc/mark.h"
#include "firc/opkgtun.h"
#include "firc/tpins.h"
#include "firc/rtnl.h"
#include "firc/tunnels.h"
#include "firc/tunnodes.h"
#include "firc/tunsubs.h"
#include "firc/tunsup.h"
#include "firc/tuntraffic.h"

typedef struct firc_tunrun firc_tunrun_t;

/* Fills wan[i] for link[i] from the firmware's interface roles; false when they cannot be read. */
typedef bool (*firc_tunrun_wan_fn)(const char *const *link, size_t n, bool *wan, void *ud);

typedef struct firc_tunrun_lan {
    const char *const *link;
    size_t n_link;
    firc_tunrun_wan_fn wan_of;
    void *wan_ud;
} firc_tunrun_lan_t;

/* Loop thread only, like every call below: tunvless children are spawned from this thread. lan holds the running
   app.link and wan_of, which reads once, when first needed, which entries are WAN (NULL: none is); copied. NULL leaves
   every inbound outside the LAN. */
firc_tunrun_t *firc_tunrun_new(firc_loop_t *loop, firc_rtnl_t *r, uint32_t start_table, const char *binary,
                               const firc_tunrun_lan_t *lan);

/* True when name is in the running app.link and not a WAN interface: what an inbound's listen is judged by. The
   roles are read through lan.wan_of on the first call, not at start. */
bool firc_tunrun_lan_ok(firc_tunrun_t *t, const char *name);

/* Rebuilds every tunnel's inbound lines from the interfaces as they are now and sends the ones that changed. */
void firc_tunrun_refresh_inbounds(firc_tunrun_t *t);

/* Takes want over (left empty); writes uplinks, then starts, restarts and stops tunvless to match.
   An uplink a child no longer needs is removed only once that child has been reaped. */
firc_err_t firc_tunrun_apply(firc_tunrun_t *t, firc_tunnels_t *want);

typedef struct firc_tunrun_router {
    void (*want)(const firc_opkgtun_want_t *w, size_t n, void *ud);
    size_t (*seen)(firc_opkgtun_seen_t *out, size_t cap, uint32_t *swept, void *ud);
    void (*sweep)(void *ud);
    void (*pass)(void *ud);
    int fd;
    void *ud;
    void (*trip)(const char *name, void *ud);
} firc_tunrun_router_t;

/* Takes a copy of r: the opkgtun<N> records are wanted through it, its fd is watched for their states, and every
   spawn asks first; NULL detaches. */
void firc_tunrun_set_router(firc_tunrun_t *t, const firc_tunrun_router_t *r);

/* The first apply; want is NULL when tunnels.yaml did not load. The router sweeps firc's records no tunnel wants
   only after a good load and a good apply. */
firc_err_t firc_tunrun_start(firc_tunrun_t *t, firc_tunnels_t *want);

/* device went up or down: an opkgtun<N> record is checked again when that is not its tunnel's switch, and every one
   for a NULL device (events were lost). */
void firc_tunrun_link(firc_tunrun_t *t, const char *device, bool up);

/* The OpkgTun record of tunnel id as last seen, PENDING before any; false when id is not configured or its device
   is not opkgtun<N>. */
bool firc_tunrun_router_of(const firc_tunrun_t *t, const char *id, firc_opkgtun_seen_t *out);

/* Takes subscription bodies from subs from the next apply on; NULL detaches. */
void firc_tunrun_set_subs(firc_tunrun_t *t, firc_tunsubs_t *subs);

/* Where a refresh that drops keys of gone nodes, or a switch made in the router, writes the running set; kept, not
   copied; NULL writes nothing and puts the router's switch back. */
void firc_tunrun_set_path(firc_tunrun_t *t, const char *path);
/* The changed() of firc_tunsubs_new, ud the tunrun: rebuilds every node list from the running config and
   sends the new list to the tunnels whose list changed. */
void firc_tunrun_bodies_changed(void *ud);

/* Copies up to cap states, one per configured tunnel in config order, waiting and failed uplinks included. */
size_t firc_tunrun_states(const firc_tunrun_t *t, firc_tun_state_t *out, size_t cap);

/* True when device is a configured tunnel's and that tunnel carries no traffic: any status but UP. */
bool firc_tunrun_device_down(const firc_tunrun_t *t, const char *device);

/* True when device is a configured tunnel's that is starting or waiting for its first nodes; since_ms (monotonic)
   is when that status began. */
bool firc_tunrun_device_starting(const firc_tunrun_t *t, const char *device, int64_t *since_ms);

bool firc_tunrun_is_desync_device(const firc_tunrun_t *t, const char *device);

/* The running configuration; valid until the next apply. */
const firc_tunnels_t *firc_tunrun_config(const firc_tunrun_t *t);

/* Restarts the child of tunnel id even when nothing changed; FIRC_ERR_NOENT unknown, FIRC_ERR_STATE no child. */
firc_err_t firc_tunrun_restart(firc_tunrun_t *t, const char *id);

size_t firc_tunrun_restart_desync(firc_tunrun_t *t);
void firc_tunrun_desync_order(firc_tunrun_t *t);

typedef struct {
    const firc_dsy_own_t *v;
    size_t n;
} firc_tunrun_own_t;

size_t firc_tunrun_desync_own(const firc_tunrun_t *t, firc_tunrun_own_t out[FIRC_TUN_MAX]);

size_t firc_tunrun_desync_snapshot(const firc_tunrun_t *t, const char *id, firc_dsy_entry_t *out, size_t cap);
size_t firc_tunrun_desync_count(const firc_tunrun_t *t, const char *id);
bool firc_tunrun_desync_full(const firc_tunrun_t *t, const char *id);
firc_err_t firc_tunrun_desync_clear(firc_tunrun_t *t, const char *id);
firc_err_t firc_tunrun_desync_ask(firc_tunrun_t *t, const char *id, const char *forget, bool quic, firc_dsy_ask_fn fn,
                                  void *ud);

/* See firc_tunsup_start_seq, firc_tunsup_started and firc_tunsup_updated. */
firc_err_t firc_tunrun_flows_ask(firc_tunrun_t *t, const char *id, int wait_ms, firc_tun_flows_fn fn, void *ud);
const firc_tun_node_t *firc_tunrun_node_at(const firc_tunrun_t *t, const char *id, int pos);
uint64_t firc_tunrun_start_seq(const firc_tunrun_t *t);
uint64_t firc_tunrun_started(const firc_tunrun_t *t, const char *id);
uint64_t firc_tunrun_updated(const firc_tunrun_t *t, const char *id);

/* The node rows last built for tunnel id, links removed; NULL when none were built. */
const firc_tun_nodes_t *firc_tunrun_nodes(const firc_tunrun_t *t, const char *id);

/* True while tunvless reports the node with this key of tunnel id down; since_ms is monotonic. */
bool firc_tunrun_node_down(const firc_tunrun_t *t, const char *id, const char *key, int64_t *since_ms);

/* Forgets that the node with this key of tunnel id was reported down: it answered a probe. */
void firc_tunrun_node_answered(firc_tunrun_t *t, const char *id, const char *key);

/* Sends tunnel id's ready child a wake with these node links, nothing when n is 0. */
void firc_tunrun_wake(firc_tunrun_t *t, const char *id, const char *const *links, size_t n);

bool firc_tunrun_has_child(const firc_tunrun_t *t, const char *id);
firc_err_t firc_tunrun_first(firc_tunrun_t *t, const char *id, const char *key);

/* True while the node with this key of tunnel id is among tunvless's active ones. */
bool firc_tunrun_node_active(const firc_tunrun_t *t, const char *id, const char *key);

/* True while the node with this key of tunnel id is active and tunvless reports IPv6 through it. */
bool firc_tunrun_node_v6(const firc_tunrun_t *t, const char *id, const char *key);

typedef struct {
    bool ok;
    int hs_ms;
    int ttfb_ms;
    int64_t at_ms;
    char why[96];
    char code[24];
    char arg[64];
} firc_tun_check_t;

bool firc_tunrun_node_check(const firc_tunrun_t *t, const char *id, const char *key, firc_tun_check_t *out);
bool firc_tunrun_node_hand(const firc_tunrun_t *t, const char *id, const char *key, firc_tun_check_t *out);

typedef struct {
    double mbps;
    bool admitted;
    int64_t at_ms;
    char why[128];
    char code[24];
    char arg[64];
} firc_tun_speed_t;

bool firc_tunrun_node_speed(const firc_tunrun_t *t, const char *id, const char *key, firc_tun_speed_t *out);

typedef struct {
    bool have;
    bool running;
    char mode[16];
    uint64_t spent;
    int64_t day;
} firc_tun_bw_state_t;

bool firc_tunrun_bandwidth(const firc_tunrun_t *t, const char *id, int64_t wall_s, firc_tun_bw_state_t *out);

/* False when id is not configured; mark is its uplink mark (0 for auto), held while a child runs with it. */
bool firc_tunrun_mark_of(const firc_tunrun_t *t, const char *id, uint32_t *mark, bool *held);

uint64_t firc_tunrun_stamp(const firc_tunrun_t *t);

bool firc_tunrun_fallback_up(const firc_tunrun_t *t, const char *id);

/* Rewrites the default route of every tunnel leaving through ifname, of every tunnel with an uplink when NULL. */
void firc_tunrun_refresh_uplinks(firc_tunrun_t *t, const char *ifname);

/* A network event on iface (NULL: cause unknown) restarts, once events settle, every starved tunnel (see
   firc_tunsup_net_changed); nothing for one of firc's own tunnel devices, nothing once stopped. */
void firc_tunrun_net_event(firc_tunrun_t *t, const char *iface);

/* Stops every child (SIGKILL after grace_ms), then removes every uplink. */
void firc_tunrun_stop(firc_tunrun_t *t, int grace_ms);

void firc_tunrun_free(firc_tunrun_t *t);

typedef struct firc_tunrun_ktcp {
    void (*tunnels)(const uint16_t ports[FIRC_KTCP_DEVICES], const char names[FIRC_KTCP_DEVICES][FIRC_KTCP_NAME_CAP],
                    const bool desync[FIRC_KTCP_DEVICES], const bool v6[FIRC_KTCP_DEVICES], void *ud);
    const firc_ktcp_image_t *(*image)(void *ud);
    bool (*real_of)(uint8_t dev, const firc_ip_t *fake, firc_ip_t *real, void *ud);
    void *ud;
    void (*closed)(uint8_t dev, void *ud);
    void (*ready)(uint8_t dev, void *ud);
    const firc_pin_table_t *(*pins)(uint8_t dev, void *ud);
} firc_tunrun_ktcp_t;

void firc_tunrun_set_ktcp(firc_tunrun_t *t, const firc_tunrun_ktcp_t *k);

typedef void (*firc_tunrun_via_fn)(void *ud, const firc_tun_route_t *v, size_t n);
void firc_tunrun_set_via_listener(firc_tunrun_t *t, firc_tunrun_via_fn fn, void *ud);
void firc_tunrun_set_list_targets(firc_tunrun_t *t, const char (*targets)[22], size_t n);
typedef void (*firc_tunrun_list_again_fn)(void *ud, bool owed);
void firc_tunrun_set_list_again(firc_tunrun_t *t, firc_tunrun_list_again_fn fn, void *ud);
typedef bool (*firc_tunrun_via_busy_fn)(void *ud, uint32_t mark);
void firc_tunrun_set_via_busy(firc_tunrun_t *t, firc_tunrun_via_busy_fn fn, void *ud);
void firc_tunrun_via_idle(firc_tunrun_t *t);
typedef struct firc_tunrun_flows {
    uint32_t n[FIRC_MARK_MAX_GROUPS + 1];
    bool saved4, saved6;
} firc_tunrun_flows_t;
typedef bool (*firc_tunrun_flows_fn)(void *ud, firc_tunrun_flows_t *out);
void firc_tunrun_set_via_flows(firc_tunrun_t *t, firc_tunrun_flows_fn fn, void *ud);
typedef void (*firc_tunrun_local_fn)(void *ud, bool *v4, bool *v6);
void firc_tunrun_set_local_saved(firc_tunrun_t *t, firc_tunrun_local_fn fn, void *ud);

typedef struct firc_tunrun_forgot firc_tunrun_forgot_t;
typedef struct firc_tunrun_via_forget {
    void (*forget)(void *ud, uint32_t mark, firc_tunrun_forgot_t *done);
    void (*forget_all)(void *ud, const uint32_t *marks, size_t n);
    void *ud;
} firc_tunrun_via_forget_t;
void firc_tunrun_set_via_forget(firc_tunrun_t *t, const firc_tunrun_via_forget_t *f);
void firc_tunrun_forgot(firc_tunrun_forgot_t *done);

typedef void (*firc_tunrun_fetch_routes_fn)(bool present, void *ud);
void firc_tunrun_set_fetch_routes(firc_tunrun_t *t, firc_tunrun_fetch_routes_fn fn, void *ud);

/* Sends each ready tunvless with a port the lines of its device that changed from prev to next (both sorted). */
void firc_tunrun_map_pushed(firc_tunrun_t *t, const firc_ktcp_image_t *prev, const firc_ktcp_image_t *next);

void firc_tunrun_pins_pushed(firc_tunrun_t *t, uint8_t dev, const firc_ktcp_cmds_t *c);

bool firc_tunrun_pin_lost(const firc_tunrun_t *t, const char *device, const char *id, bool quic);

void firc_tunrun_pin_lost_for_test(firc_tunrun_t *t, const char *device, const char *id, bool quic);

void firc_tunrun_set_tcp_pool(firc_tunrun_t *t, const firc_ip_t *base, uint8_t len);

void firc_tunrun_set_check_url(firc_tunrun_t *t, const char *url);

typedef void (*firc_tunrun_svc_fn)(void *ud, const char *device, const char *url, int ok);
typedef size_t (*firc_tunrun_svc_src_fn)(void *ud, const char *device, const char **out, size_t cap);

void firc_tunrun_set_svc(firc_tunrun_t *t, const char *device, const char *const *urls, size_t n);
void firc_tunrun_set_svc_interval(firc_tunrun_t *t, int seconds);
int firc_tunrun_svc_state(const firc_tunrun_t *t, const char *device, const char *url);
void firc_tunrun_on_svc(firc_tunrun_t *t, firc_tunrun_svc_fn cb, void *ud);
void firc_tunrun_set_svc_source(firc_tunrun_t *t, firc_tunrun_svc_src_fn fn, void *ud);
void firc_tunrun_svc_refresh(firc_tunrun_t *t);

/* Sends the v4 prefixes of p as close to tunvless<dev> when it is ready with a port; dropped otherwise. Returns the
   commands sent, each acked by one closed() call; 0 when dropped. */
int firc_tunrun_close(firc_tunrun_t *t, uint8_t dev, const firc_nf_prefix_t *p, size_t n);

/* false: the kernel cannot redirect (no REDIRECT or addrtype), so states report tcpPort 0. True by default. */
void firc_tunrun_set_ktcp_usable(firc_tunrun_t *t, bool usable);

/* Redirected bytes tunvless reported for device since fircd started, summed across child restarts. */
bool firc_tunrun_ktcp_bytes(const firc_tunrun_t *t, const char *device, uint64_t *rx, uint64_t *tx);
void firc_tunrun_ktcp_bytes_add_for_test(firc_tunrun_t *t, const char *device, uint32_t rx, uint32_t tx); /* test seam */

void firc_tunrun_set_traffic(firc_tunrun_t *t, const char *disk, const char *ram, const bool *on_disk,
                             const char *sysfs_net);
firc_traffic_t firc_tunrun_traffic(const firc_tunrun_t *t, const char *id);

void firc_tunrun_set_indextoname_for_test(char *(*fn)(unsigned index, char *name));

void firc_tunrun_set_realloc_for_test(void *(*fn)(void *p, size_t n));
void firc_tunrun_set_calloc_for_test(void *(*fn)(size_t n, size_t size));

void firc_tunrun_set_list_max_for_test(firc_tunrun_t *t, size_t bytes); /* test seam: tunvless's stdin limit */
void firc_tunrun_set_via_hold_cap_for_test(firc_tunrun_t *t, int ms);
/* Test seam: one pass of the main-default guard now, on the clock firc_tunrun_set_watch_for_test sets. */
void firc_tunrun_guard_for_test(firc_tunrun_t *t);
/* Test seam: the clock and the period of the check for a tunnel with no working node; returns its timer, 0 none. */
int firc_tunrun_set_watch_for_test(firc_tunrun_t *t, int64_t (*now_ms)(void), int period_ms);

/* The journal line for a node event, without the device (the journal keeps it as the source); false when there is none. */
bool firc_tun_journal_line(const firc_tev_t *ev, char *buf, size_t cap, firc_log_level_t *level);

#endif
