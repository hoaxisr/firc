#include <stdio.h>
#include "pstream.h"
#include "vless.h"
#include "transport.h"
#include "ckcode.h"

int pstream_open(const struct vless_node *node, const char *host, uint16_t port,
                 uint64_t dl_ms, pstream_stop_fn stop, void *ud,
                 struct pstream **out, int *handshake_ms, char *why, size_t why_n) {
    *out = NULL;
    if (handshake_ms) *handshake_ms = -1;
    if (why_n) why[0] = 0;
    if (!node || !host || !host[0] || !port) {
        snprintf(why, why_n, "invalid target");
        ck_set(CK_LOCAL, NULL);
        return TR_EIO;
    }
    if (stop && stop(ud)) {
        snprintf(why, why_n, "canceled");
        return PSTREAM_ECANCEL;
    }
    if (node->proto == VLESS_PROTO_HY2)
        return hy2_pstream_open(node, host, port, dl_ms, stop, ud, out, handshake_ms, why, why_n);
    if (node->proto == VLESS_PROTO_TT)
        return tt_pstream_open(node, host, port, dl_ms, stop, ud, out, handshake_ms, why, why_n);
    return vless_pstream_open(node, host, port, dl_ms, stop, ud, out, handshake_ms, why, why_n);
}
