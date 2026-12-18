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
#include "firc/opkgtun.h"
#include "firc/rtnl.h"
#include "firc/tunnels.h"
#include "firc/tunnodes.h"
#include "firc/tunsubs.h"
#include "firc/tunsup.h"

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

/* Borrowed immutable catalog snapshot used for manual strategy checks; NULL when unavailable. */
void firc_tunrun_set_strategies(firc_tunrun_t *t, const firc_snapshot_t *snap);

/* Borrowed host snapshot (decoded view + exact retained PR-1 bytes) for manual Desync2 launches. */
void firc_tunrun_set_strategy_host(firc_tunrun_t *t, const firc_strategy_snapshot_host_t *host);

/* Fills out with the live/last-started child's configuration; false when id has no slot. */
bool firc_tunrun_applied(const firc_tunrun_t *t, const char *id, firc_tun_applied_t *out);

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

/* The running configuration; valid until the next apply. */
const firc_tunnels_t *firc_tunrun_config(const firc_tunrun_t *t);

/* The saved configuration for GET /tunnels and /state: the last saved set when an apply was refused
   (saved, but not applied), otherwise the running configuration. */
const firc_tunnels_t *firc_tunrun_saved(const firc_tunrun_t *t);

/* Records the saved set for readers after an apply was refused (saved, but not applied); copied,
   the caller keeps ownership. */
void firc_tunrun_remember_saved(firc_tunrun_t *t, const firc_tunnels_t *saved);

/* Restarts the child of tunnel id even when nothing changed; FIRC_ERR_NOENT unknown, FIRC_ERR_STATE no child. */
firc_err_t firc_tunrun_restart(firc_tunrun_t *t, const char *id);

size_t firc_tunrun_desync_snapshot(const firc_tunrun_t *t, const char *id, firc_dsy_entry_t *out, size_t cap);
size_t firc_tunrun_desync_count(const firc_tunrun_t *t, const char *id);

typedef enum {
    FIRC_DESYNC_CLEAR_OK = 0,         /* completed: legacy unlink or durable tombstone written; 204 */
    FIRC_DESYNC_CLEAR_QUEUED,         /* policy Auto child: clear <seq> queued; callback fires later */
    FIRC_DESYNC_CLEAR_MANUAL,         /* manual tunnel: 409, no command/files */
    FIRC_DESYNC_CLEAR_BUSY,           /* another policy clear is pending for this tunnel */
    FIRC_DESYNC_CLEAR_NOENT,          /* not configured / not running */
    FIRC_DESYNC_CLEAR_STATE,          /* child starting or stopping */
    FIRC_DESYNC_CLEAR_IO_FAILED,      /* stopped tombstone failed before rename: 500, durabilityUnknown=false */
    FIRC_DESYNC_CLEAR_DURABILITY_UNKNOWN, /* rename done but dir fsync failed: 503, durabilityUnknown=true */
    FIRC_DESYNC_CLEAR_SYS,            /* legacy stopped clear: .desync unlink failed */
    FIRC_DESYNC_CLEAR_ERR             /* legacy clear command could not be sent */
} firc_desync_clear_rc_t;

typedef struct {
    firc_desync_clear_rc_t rc;
    bool durability_unknown;
    char error[FIRC_POLICY_TEXT_MAX + 1]; /* server error text for policy failures, empty otherwise */
} firc_desync_clear_result_t;

/*
 * Starts a desync-memory clear for tunnel id (loop thread).  Legacy Auto keeps
 * the old immediate semantics (clear command or stopped unlink of .desync);
 * Manual returns MANUAL; policy-mode Auto queues a sequenced clear for a live
 * child and calls done later (FIRC_DESYNC_CLEAR_QUEUED), or writes the
 * canonical TOMBSTONE .policy when stopped (never unlinks .policy/.desync)
 * and reports OK/IO_FAILED/DURABILITY_UNKNOWN synchronously.  A queued clear
 * completes through done exactly once unless firc_tunrun_desync_clear_cancel
 * or firc_tunrun_stop/free happens (stop completes it with durabilityUnknown
 * true first).  done == NULL still tracks the pending op and updates the slot.
 */
firc_desync_clear_result_t firc_tunrun_desync_clear_begin(firc_tunrun_t *t, const char *id,
                                                          firc_tun_policy_clear_fn done, void *ud);
/* Cancels a pending policy clear for id without calling its callback. */
void firc_tunrun_desync_clear_cancel(firc_tunrun_t *t, const char *id);
/* True when tunnel id has a child launched in policy-mode Auto (live, starting or terminating). */
bool firc_tunrun_policy_auto_running(const firc_tunrun_t *t, const char *id);
/* Copies tunnel id's optional policy status (small struct, no full state copies). */
bool firc_tunrun_policy_status(const firc_tunrun_t *t, const char *id, firc_tun_policy_status_t *out);

/* Legacy/synchronous clear entry point kept for direct callers/tests: OK when the request was
   queued/accepted (legacy command or stopped unlink/tombstone), INVAL manual, NOENT, STATE,
   SYS legacy unlink failure, IO policy/tombstone/command failure. */
firc_err_t firc_tunrun_desync_clear(firc_tunrun_t *t, const char *id);

/* Test seams: filesystem hooks for the stopped-policy TOMBSTONE writer and clear ack timeout. */
struct firc_policy_fs;
void firc_tunrun_set_policy_fs_for_test(firc_tunrun_t *t, const struct firc_policy_fs *fs);
void firc_tunrun_set_clear_timeout_ms_for_test(firc_tunrun_t *t, uint32_t ms);

/* See firc_tunsup_start_seq, firc_tunsup_started and firc_tunsup_updated. */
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

/* False when id is not configured; mark is its uplink mark (0 for auto), held while a child runs with it. */
bool firc_tunrun_mark_of(const firc_tunrun_t *t, const char *id, uint32_t *mark, bool *held);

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
                    const bool desync[FIRC_KTCP_DEVICES], void *ud);
    const firc_ktcp_image_t *(*image)(void *ud);
    bool (*real_of)(uint8_t dev, const uint8_t fake[4], firc_ip_t *real, void *ud);
    void *ud;
    void (*closed)(uint8_t dev, void *ud);
    void (*ready)(uint8_t dev, void *ud);
} firc_tunrun_ktcp_t;

/* Takes a copy of k and calls its tunnels() with the ports and the configured devices, by N, at once and on every
   change; NULL detaches. */
void firc_tunrun_set_ktcp(firc_tunrun_t *t, const firc_tunrun_ktcp_t *k);

/* Sends each ready tunvless with a port the lines of its device that changed from prev to next (both sorted). */
void firc_tunrun_map_pushed(firc_tunrun_t *t, const firc_ktcp_image_t *prev, const firc_ktcp_image_t *next);

/* Passes base/len as --tcp-pool to kernel-TCP tunnels from their next start; len 0 passes none. */
void firc_tunrun_set_tcp_pool(firc_tunrun_t *t, const uint8_t base[4], uint8_t len);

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

void firc_tunrun_set_indextoname_for_test(char *(*fn)(unsigned index, char *name));

void firc_tunrun_set_list_max_for_test(firc_tunrun_t *t, size_t bytes); /* test seam: tunvless's stdin limit */
/* Test seam: one pass of the main-default guard now, on the clock firc_tunrun_set_watch_for_test sets. */
void firc_tunrun_guard_for_test(firc_tunrun_t *t);
/* Test seam: the clock and the period of the check for a tunnel with no working node; returns its timer, 0 none. */
int firc_tunrun_set_watch_for_test(firc_tunrun_t *t, int64_t (*now_ms)(void), int period_ms);

/* The journal line for a node event, without the device (the journal keeps it as the source); false when there is none. */
bool firc_tun_journal_line(const firc_tev_t *ev, char *buf, size_t cap, firc_log_level_t *level);

#endif
