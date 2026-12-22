#ifndef TUNVLESS_BWTEST_H
#define TUNVLESS_BWTEST_H
#include <stdint.h>
#include "urlcheck.h"
#include "pool.h"

extern uint64_t (*bwtest_clock_ns)(void);

int bwtest_http(const struct svc_stream *s, const struct url_parts *u, uint64_t max_bytes,
                uint64_t dl_ms, struct pool_bw_sample *out);

int bwtest_node_with(svc_url_open_fn open_url, const struct vless_node *node, const struct url_parts *u,
                     const struct pool_bw_cfg *cfg, svc_stop_fn stop, void *ud,
                     struct pool_bw_sample *out);

#endif
