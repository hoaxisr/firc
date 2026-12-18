#ifndef STEER_DSYDIAL_H
#define STEER_DSYDIAL_H
#include <stdint.h>
#include "dialer.h"
#include "stack.h"

extern const struct dialer_ops desync_dialer;

enum dsy_pin_proto { DSY_PIN_TCP = 0, DSY_PIN_QUIC = 1 };
struct dsy_pin { enum dsy_pin_proto proto; uint8_t slot; }; /* slot 0 — no-op */

int desync_tunnel_run(const struct tun_cfg *tc, uint32_t mark, uint32_t fallback_mark, const char *mem_path,
                      const struct dsy_pin *pin, stack_ready_fn ready, void *arg);

/* PR-6 policy auto mode: rt is initialized/loaded/saved by the caller before
 * TUN; the runtime owns borrowed registry views for the process lifetime. */
struct dsypolicy_rt;
int desync_tunnel_run_policy(const struct tun_cfg *tc, uint32_t mark, uint32_t fallback_mark,
                             struct dsypolicy_rt *rt, stack_ready_fn ready, void *arg);

void desync_tunnel_save(void);
void desync_tunnel_snapshot(void);
void desync_tunnel_epoch(const char *token);
void desync_tunnel_clear(void);
void desync_tunnel_clear_seq(uint64_t seq);
void desync_tunnel_fallback(int up);
void desync_tunnel_stop(void);

#endif
