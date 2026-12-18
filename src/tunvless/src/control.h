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
void ctl_emit_dsy_reset(size_t keys);

size_t ctl_json_str(char *out, size_t cap, const char *s);

#endif
