/* TLS 1.3 stream wrapper over pstream for HTTPS targets. */
#ifndef TUNVLESS_PSTREAM_TLS_H
#define TUNVLESS_PSTREAM_TLS_H
#include <stddef.h>
#include <stdint.h>
#include "pstream.h"
#include "urlcheck.h"

/* Wraps inner in TLS 1.3 with SNI=host (empty for IP literals) and ALPN http/1.1.
 * Takes ownership of inner even on error. TLS 1.3 only; post-handshake KeyUpdate is ignored. */
int pstream_tls_wrap(struct pstream *inner, const char *host, uint64_t dl_ms,
                     pstream_stop_fn stop, void *ud,
                     struct pstream **out, char *why, size_t why_n);

/* Opens a node pstream to u and wraps in TLS 1.3 if u->https. Records after_open_ms before TLS. */
int pstream_open_url(const struct vless_node *node, const struct url_parts *u,
                     uint64_t dl_ms, pstream_stop_fn stop, void *ud,
                     struct pstream **out, int *handshake_ms, uint64_t *after_open_ms,
                     char *why, size_t why_n);

#endif
