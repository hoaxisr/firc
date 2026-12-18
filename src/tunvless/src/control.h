#ifndef TUNVLESS_CONTROL_H
#define TUNVLESS_CONTROL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct ctln_ack { size_t lines, count, refused; int next; };

void ctl_init(int enabled);
void ctl_close_inherited_fds(void);
/* Same cleanup, but never closes keep_fd (the inherited D2 snapshot FD). */
void ctl_close_inherited_fds_except(int keep_fd);

/*
 * Manual Desync2 supervisor events (no cJSON): exact single-line JSON on
 * stdout when control output is enabled.
 */
enum ctl_d2_bad_kind {
    CTL_D2_BAD_DOC_LIMIT = 0,
    CTL_D2_BAD_SET_LIMIT,
    CTL_D2_BAD_ADMISSION,
    CTL_D2_BAD_BUSY,
    CTL_D2_BAD_OTHER
};
void ctl_emit_d2_prepared(void);
void ctl_emit_bad_config(enum ctl_d2_bad_kind kind, const char *why);
void ctl_emit_ready(const char *dev, int tcp_port);
void ctl_emit_map(int count);
void ctl_emit_close(int count);
void ctl_emit_miss(const char *fake);
void ctl_emit_bytes(uint32_t rx, uint32_t tx);
void ctl_emit_active(const char *const *names, const int *index, const int *v6, size_t n);
void ctl_emit_node_down(const char *node, int index, const char *why);
void ctl_emit_node_up(const char *node, int index);
struct ck;
void ctl_emit_check(const char *node, int index, int ok, int hs, int ttfb, const char *why, const struct ck *ck);
void ctl_emit_nodes(const struct ctln_ack *a);
void ctl_emit_refused(size_t line, const char *code, const char *why);
void ctl_emit_inbound(unsigned port, const char *state, const char *why);
void ctl_emit_ibytes(unsigned port, uint32_t rx, uint32_t tx);
void ctl_emit_inbounds(const struct ctln_ack *a);
void ctl_emit_pins_full(void);
void ctl_emit_no_node(int retry_s);
void ctl_emit_svc(const char *url, int ok);
void ctl_emit_dsy(const char *host, unsigned id, uint32_t wins, uint32_t losses, uint64_t at, bool quic, bool closed,
                  const char *via, bool learning, uint64_t retry_at, size_t keys);

/*
 * PR-6 policy row form (X-04): D1 rows keep numeric id/legacySlot plus
 * engine/strategyId/strategyName (including D1 no-op slot 0); D2 rows carry
 * engine:"desync2", strategyId/strategyName and NEVER an id or legacySlot
 * key.  Strings are borrowed (not copied by policy) and bounded UTF-8-safely.
 */
struct ctl_dsy_row {
    const char *host;
    const char *engine;      /* "desync1" / "desync2" */
    const uint8_t *strategy_id; /* borrowed opaque ID slice */
    size_t strategy_id_len;
    const char *strategy_name;  /* borrowed immutable name, may be NULL */
    bool has_legacy_slot;    /* true only for D1 */
    int legacy_slot;         /* D1 slot; ignored for D2 */
    uint32_t wins;
    uint32_t losses;
    uint64_t at;
    bool quic;
    bool closed;
    const char *via;
    bool learning;
    uint64_t retry_at;
    size_t keys;
};
void ctl_emit_dsy_row(const struct ctl_dsy_row *row);
void ctl_emit_dsy_reset(size_t keys);

/* Policy/saver status events (PR-6 WP6). */
void ctl_emit_policy(const char *state, const char *path, uint64_t durable_gen,
                     const char *last_save_error);
void ctl_emit_policy_op_clear(uint64_t seq, bool ok, const char *error, const char *error_kind);

size_t ctl_json_str(char *out, size_t cap, const char *s);

#endif
