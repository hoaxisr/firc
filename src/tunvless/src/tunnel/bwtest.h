/* HTTP(S) Range GET throughput test over pstream and optional TLS 1.3. */
#ifndef TUNVLESS_BWTEST_H
#define TUNVLESS_BWTEST_H
#include <stdint.h>
#include "pstream.h"
#include "urlcheck.h"
#include "pool.h"

int bwtest_http(struct pstream *s, const struct url_parts *u, uint64_t max_bytes,
                uint64_t t0_ns, uint64_t dl_ms, pstream_stop_fn stop, void *ud,
                struct pool_bw_sample *out);

int bwtest_node(const struct vless_node *node, const struct url_parts *u,
                const struct pool_bw_cfg *cfg, pstream_stop_fn stop, void *ud,
                struct pool_bw_sample *out);

#endif
