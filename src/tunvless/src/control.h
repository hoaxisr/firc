#ifndef TUNVLESS_CONTROL_H
#define TUNVLESS_CONTROL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct dial_play;

#define CTL_DSYOWN_LINE 1025

struct dsy_own;
struct ctln_ack { size_t lines, count, refused; int next; };

void ctl_init(int enabled);
void ctl_close_inherited_fds(void);
void ctl_emit_ready(const char *dev, const char *version, int tcp_port, int tcp_port6);
void ctl_emit_map(int count);
void ctl_emit_close(int count);
void ctl_emit_pins(int count);
void ctl_emit_pinlost(const char *id, const char *proto);
void ctl_emit_miss(const char *fake);
void ctl_emit_bytes(uint32_t rx, uint32_t tx);
void ctl_emit_active(const char *const *names, const int *index, const int *v6, size_t n);
void ctl_emit_node_up(const char *node, int index);
struct ck;
void ctl_emit_node_down(const char *node, int index, const char *why, const struct ck *ck);
void ctl_emit_check(const char *node, int index, int ok, int hs, int ttfb, const char *why, const struct ck *ck);
void ctl_emit_check_as(const char *node, int index, int ok, int hs, int ttfb, const char *why, const struct ck *ck,
                       int hand);
void ctl_emit_nodes(const struct ctln_ack *a);
void ctl_emit_refused(size_t line, const char *code, const char *why);
void ctl_emit_inbound(unsigned port, const char *state, const char *why);
void ctl_emit_ibytes(unsigned port, uint32_t rx, uint32_t tx);
void ctl_emit_inbounds(const struct ctln_ack *a);
void ctl_emit_pins_full(void);
void ctl_emit_no_node(int retry_s);
void ctl_emit_svc(const char *url, int ok);
void ctl_emit_dsy(const char *host, const char *id, uint32_t wins, uint32_t losses, uint64_t at, uint64_t seen,
                  bool quic, bool closed, const char *via, bool learning, uint64_t retry_at, size_t keys);
void ctl_emit_dsy_reset(size_t keys);
void ctl_emit_dsy_gone(const char *host, bool quic, size_t keys);
bool ctl_emit_dsyrow(uint32_t req, const char *host, const char *id, uint32_t wins, uint32_t losses, uint64_t at,
                     uint64_t seen, bool quic, bool closed, const char *via, bool learning, uint64_t retry_at);
void ctl_emit_dsyend(uint32_t req, size_t count);
bool ctl_emit_flow(uint32_t req, int udp, const char *src, unsigned sport, const char *dst, unsigned dport,
                   const struct dial_play *p);
void ctl_emit_flowend(uint32_t req, size_t count);
void ctl_emit_dsyown(const char *id, const struct dsy_own *o, char last[CTL_DSYOWN_LINE]);
void ctl_emit_bw(int running, const char *mode, uint64_t spent);
void ctl_emit_bw_node(int index, const char *node, double mbps, uint64_t bytes, int admitted, const char *why,
                      const struct ck *ck, uint64_t age_s);

size_t ctl_json_str(char *out, size_t cap, const char *s);

#endif
