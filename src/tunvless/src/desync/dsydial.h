#ifndef STEER_DSYDIAL_H
#define STEER_DSYDIAL_H
#include <stdint.h>
#include "dialer.h"
#include "stack.h"

extern const struct dialer_ops desync_dialer;

int desync_tunnel_run(const struct tun_cfg *tc, uint32_t mark, uint32_t fallback_mark, const char *mem_path,
                      const char *strategies, stack_ready_fn ready, void *arg);

void desync_tunnel_save(void);
void desync_tunnel_snapshot(void);
void desync_tunnel_epoch(const char *token);
void desync_tunnel_clear(void);
void desync_tunnel_list(uint32_t req);
void desync_tunnel_forget(uint32_t req, int quic, const char *name);
void desync_tunnel_fallback(int up);
void desync_tunnel_order(void);
void desync_tunnel_pins_changed(void);
void desync_tunnel_stop(void);

#endif
