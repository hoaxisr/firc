#ifndef FIRC_TUNSUP_H
#define FIRC_TUNSUP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "firc/err.h"
#include "firc/loop.h"
#include "firc/strategy_snapshot.h"
#include "firc/strategy_snapshot_host.h"
#include "firc/tunadmit.h"
#include "firc/tunnels.h"
#include "firc/tunproto.h"
#include "firc/tunsnap.h"

typedef enum {
    FIRC_TUN_ST_OFF,
    FIRC_TUN_ST_STARTING,
    FIRC_TUN_ST_UP,
    FIRC_TUN_ST_NO_NODE,
    FIRC_TUN_ST_BACKOFF,
    FIRC_TUN_ST_BAD_CONFIG,
    FIRC_TUN_ST_WAITING,
    FIRC_TUN_ST_UPLINK_DOWN,
    FIRC_TUN_ST_ROUTER
} firc_tun_status_t;

typedef struct {
    uint16_t port;
    char state[16];
    char why[96];
    uint64_t rx, tx;
} firc_tun_ib_state_t;

typedef struct {
    size_t n_active;
    int64_t since_ms;
    firc_tun_status_t status;
    int backoff_s;
    int last_exit;
    bool uplink_ok;
    uint16_t tcp_port;
    char id[16];
    char device[16];
    char why[160];
    char active[8][128];
    firc_tun_ib_state_t ib[FIRC_TUN_MAX_INBOUNDS];
    size_t n_ib;
    /* Optional policy status from the child's last {"type":"policy",...} event; empty/zero = absent. */
    char policy_state[8];
    char policy_error[FIRC_POLICY_TEXT_MAX + 1];
    bool has_policy_durable_gen;
    uint64_t policy_durable_gen;
} firc_tun_state_t;

typedef struct firc_tunsup firc_tunsup_t;

/* ev is the child's event, or NULL when the supervisor itself changed the status (start, exit, stop). */
typedef void (*firc_tun_event_fn)(const firc_tun_state_t *st, const firc_tev_t *ev, void *ud);

/*
 * The configuration a live or last-started child actually runs with, as
 * opposed to the desired saved config.  Filled from per-spawn slot state and
 * never from the desired config: during a restart the old child keeps its
 * mode/strategy until it is reaped and the new child is spawned.
 */
typedef struct {
    bool known;         /* slot exists */
    bool has_child;     /* pid > 0, including a terminating/overlapping child */
    bool live;          /* ready, stdin open, not terminating */
    bool run_cfg_known; /* a successful spawn happened for the tracked run config */
    bool rejected;      /* the last spawn was refused before start; why is in the state */
    firc_strategy_mode_t mode; /* mode of the spawned/run config, not the desired config */
    char strategy[FIRC_STRATEGY_ID_BUF];
} firc_tun_applied_t;

/* Loop thread only, like every call below; children are spawned from this thread. */
firc_tunsup_t *firc_tunsup_new(firc_loop_t *loop, const char *binary, firc_tun_event_fn on_event, void *ud);

/* Borrowed immutable catalog snapshot used for manual tunnel strategy checks; NULL when unavailable. */
void firc_tunsup_set_strategies(firc_tunsup_t *s, const firc_snapshot_t *snap);

/* Borrowed host snapshot: provides both the decoded view and the exact retained PR-1 serialized
   bytes needed to export the inherited snapshot FD for manual Desync2 launches.  NULL clears both. */
void firc_tunsup_set_strategy_host(firc_tunsup_t *s, const firc_strategy_snapshot_host_t *host);

/* Fills out for tunnel id; returns false (out zeroed) when the tunnel has no slot. */
bool firc_tunsup_applied(const firc_tunsup_t *s, const char *id, firc_tun_applied_t *out);

/* Starts, restarts and stops children to match want; marks[i] is the socket mark of want->t[i], 0 for none. */
firc_err_t firc_tunsup_apply(firc_tunsup_t *s, const firc_tunnels_t *want, const uint32_t *marks,
                            const uint32_t *dfb_marks);

/* Copies up to cap states of the configured tunnels; returns how many there are. */
size_t firc_tunsup_states(const firc_tunsup_t *s, firc_tun_state_t *out, size_t cap);

/* SIGTERM to every child, SIGKILL after grace_ms; returns with every child reaped, each tunnel reported OFF. */
void firc_tunsup_stop(firc_tunsup_t *s, int grace_ms);

void firc_tunsup_free(firc_tunsup_t *s);

typedef void (*firc_tun_reap_fn)(const char *id, const char *device, pid_t pid, void *ud);

/* fn runs once child pid of tunnel id, which ran on device, has been reaped, removed tunnels included, before any
   respawn. */
void firc_tunsup_set_on_reap(firc_tunsup_t *s, firc_tun_reap_fn fn, void *ud);

typedef enum { FIRC_TUN_GATE_GO, FIRC_TUN_GATE_WAIT } firc_tun_gate_t;

/* Asked before every spawn of tunnel id on device (index n); WAIT holds the spawn until firc_tunsup_gate_open(gen). */
typedef firc_tun_gate_t (*firc_tun_gate_fn)(const char *id, const char *device, int n, uint32_t gen, void *ud);

/* Every spawn asks fn first; gens come from one counter across the supervisor, so no two waits share one. */
void firc_tunsup_set_gate(firc_tunsup_t *s, firc_tun_gate_fn fn, void *ud);

/* Spawns tunnel id held by the gate under gen, past the gate this once; nothing when the slot changed since. */
void firc_tunsup_gate_open(firc_tunsup_t *s, const char *id, uint32_t gen);

/* True while a child that runs on device is not reaped, retired tunnels included. */
bool firc_tunsup_holds_device(const firc_tunsup_t *s, const char *device);

/* Sets the pool base and prefix length passed as --tcp-pool to kernel-TCP tunnels; len 0 passes none. */
void firc_tunsup_set_tcp_pool(firc_tunsup_t *s, const uint8_t base[4], uint8_t len);

void firc_tunsup_set_check_url(firc_tunsup_t *s, const char *url);

firc_err_t firc_tunsup_set_svc(firc_tunsup_t *s, const char *id, const char *const *urls, size_t n);
void firc_tunsup_set_svc_interval(firc_tunsup_t *s, int seconds);

typedef enum {
    FIRC_TUN_CMD_MAP,
    FIRC_TUN_CMD_CLOSE,
    FIRC_TUN_CMD_INBOUNDS,
    FIRC_TUN_CMD_WAKE,
    FIRC_TUN_CMD_EPOCH,
    FIRC_TUN_CMD_CLEAR,
    FIRC_TUN_CMD_FALLBACK
} firc_tun_cmd_t;

/* Queues text for tunnel id's ready child, written at once when nothing is pending; expect holds the ack
   count of each MAP command (checked), ignored for CLOSE. INBOUNDS and WAKE take the lines only: the verb
   and the closing empty line are added. FIRC_ERR_STATE when no ready child holds stdin. */
firc_err_t firc_tunsup_command(firc_tunsup_t *s, const char *id, firc_tun_cmd_t kind, const char *text, size_t len,
                               const size_t *expect, size_t n_expect);

/* True while tunnel id has a child that reported ready, is not terminating and holds stdin. */
bool firc_tunsup_ready(const firc_tunsup_t *s, const char *id);

/* Sets the uplink_ok the states of tunnel id report. */
void firc_tunsup_set_uplink_ok(firc_tunsup_t *s, const char *id, bool ok);

bool firc_tunsup_has_child(const firc_tunsup_t *s, const char *id);

/* True while a child of tunnel id started with mark is not reaped, retired tunnels included. */
bool firc_tunsup_holds(const firc_tunsup_t *s, const char *id, uint32_t mark);

bool firc_tunsup_holds_dfb(const firc_tunsup_t *s, const char *id, uint32_t mark);

/* Restarts the child of tunnel id even when nothing changed; FIRC_ERR_NOENT unknown, FIRC_ERR_STATE disabled. */
firc_err_t firc_tunsup_restart(firc_tunsup_t *s, const char *id);

/* Restarts every live child that reported no_node in this run and has more than 5 s of its pause left, 30 s after
   its last such restart at the soonest, doubling to 300 s, from 30 s again once a node was held 30 s; a child held
   back by that floor alone is restarted once when it ends, unless it got a node or restarted meanwhile; returns how
   many it restarted. */
size_t firc_tunsup_restart_starved(firc_tunsup_t *s);

/* The network changed: runs firc_tunsup_restart_starved 2 s after the last of a burst of calls. */
void firc_tunsup_net_changed(firc_tunsup_t *s);

/* A counter raised each time a child is (re)started or sent new nodes; started() and updated() are its
   value at id's last start and last node update, 0 never. */
uint64_t firc_tunsup_start_seq(const firc_tunsup_t *s);
uint64_t firc_tunsup_started(const firc_tunsup_t *s, const char *id);
uint64_t firc_tunsup_updated(const firc_tunsup_t *s, const char *id);

#define FIRC_TUN_DSY_KEEP 32

typedef struct {
    char key[FIRC_DSY_KEY_MAX + 1];
    int id; /* D1 legacy slot (0 is the no-op); 0 and never serialized for D2 */
    uint32_t wins, losses;
    int64_t at;
    bool quic;
    bool closed;
    uint8_t via;
    bool learning;
    int64_t retry_at;
    /* X-04 row identity: D2 rows have no legacy slot/id, only engine+strategyId+strategyName. */
    uint8_t engine; /* FIRC_DSY_ENGINE_D1 or FIRC_DSY_ENGINE_D2 */
    bool has_legacy_slot;
    int legacy_slot;
    char strategy_id[FIRC_DSY_STRATEGY_ID_MAX + 1];
    char strategy_name[FIRC_DSY_STRATEGY_NAME_MAX + 1];
} firc_dsy_entry_t;

size_t firc_tunsup_desync_snapshot(const firc_tunsup_t *s, const char *id, firc_dsy_entry_t *out, size_t cap,
                                   int64_t now_s);
size_t firc_tunsup_desync_count(const firc_tunsup_t *s, const char *id);

void firc_tunsup_set_on_settle(firc_tunsup_t *s, void (*fn)(void *ud), void *ud);

void firc_tunsup_set_second_ms_for_test(firc_tunsup_t *s, int ms); /* test seam: length of a backoff second */
/* Test seam: timeout for policy-mode clear acknowledgements; 0 uses CLEAR_TIMEOUT_S * second_ms. */
void firc_tunsup_set_clear_timeout_ms_for_test(firc_tunsup_t *s, uint32_t ms);

/* Result of an asynchronous policy-mode clear of a running Auto child. */
typedef struct {
    bool ok; /* true only after policy_op ok:true (durable temp+fsync+rename+fsync(dir)) */
    bool durability_unknown;
    char error[FIRC_POLICY_TEXT_MAX + 1]; /* server error text, verbatim when from the child */
} firc_policy_op_result_t;

/* Called once on the loop thread if a clear was actually queued (FIRC_OK) and later succeeds,
   fails, times out or the child/stop interrupts it.  Not called after policy_clear_cancel. */
typedef void (*firc_tun_policy_clear_fn)(const char *id, const firc_policy_op_result_t *res, void *ud);

/*
 * Policy-mode Auto clear of a live ready child: queues "clear <seq>\n" on the
 * existing FIFO control stdin (nonblocking, backpressure-safe), allocates the
 * next monotonic per-slot request seq and remembers the pending request.  The
 * matching {"type":"policy_op","op":"clear","seq":N,...} completes it; stale
 * seqs are ignored.  Timeout, child exit and stop complete it as a failure
 * with durability_unknown=true (the child may have renamed before vanishing).
 * FIRC_ERR_AGAIN when another clear is already pending, FIRC_ERR_STATE when
 * the child is not live, FIRC_ERR_IO when the command cannot be queued.
 */
firc_err_t firc_tunsup_policy_clear(firc_tunsup_t *s, const char *id, firc_tun_policy_clear_fn done, void *ud);
/* Forgets a pending clear without calling its callback (client left / API shutdown). */
void firc_tunsup_policy_clear_cancel(firc_tunsup_t *s, const char *id);
/* True when tunnel id's live/last-started child was launched in policy-mode Auto. */
bool firc_tunsup_policy_auto_child(const firc_tunsup_t *s, const char *id);
/* Lightweight copy of tunnel id's optional policy status from its supervisor slot. */
typedef struct {
    char policy_state[8];
    char policy_error[FIRC_POLICY_TEXT_MAX + 1];
    bool has_policy_durable_gen;
    uint64_t policy_durable_gen;
} firc_tun_policy_status_t;
bool firc_tunsup_policy_status(const firc_tunsup_t *s, const char *id, firc_tun_policy_status_t *out);

/* ---- B-4 / manual Desync2 supervisor test seams ------------------------- */
typedef firc_err_t (*firc_tun_export_fd_fn)(const firc_tunsnap_handle_t *handle, const char *fallback_dir,
                                            firc_tunsnap_fd_result_t *out, firc_strategy_error_t *err, void *ud);
void firc_tunsup_set_export_fd_for_test(firc_tunsup_t *s, firc_tun_export_fd_fn fn, void *ud);
void firc_tunsup_set_spawn_fail_for_test(firc_tunsup_t *s, int err);
void firc_tunsup_set_d2_gate_wait_ms_for_test(firc_tunsup_t *s, uint32_t ms);
void firc_tunsup_set_d2_launch_timeout_ms_for_test(firc_tunsup_t *s, uint32_t ms);
void firc_tunsup_set_snapshot_fallback_dir_for_test(firc_tunsup_t *s, const char *dir);
void firc_tunsup_b4_ledger_for_test(const firc_tunsup_t *s, firc_admit_ledger_t *out);
bool firc_tunsup_b4_cache_clean_for_test(const firc_tunsup_t *s);
void firc_tunsup_b4_cache_stats_for_test(const firc_tunsup_t *s, firc_tunsnap_cache_stats_t *out);

#endif
