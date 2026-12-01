#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "ttlink.h"

static const char A[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

static int terminated(const char *s, size_t n) { return memchr(s, 0, n) != NULL; }

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!size) { return 0; }
    size_t body = size - 1;
    char *link = malloc(6 + body / 3 * 4 + 5 + body + 1);
    if (!link) { return 0; }
    memcpy(link, "tt://?", 6);
    size_t k = 6;
    if (data[0] & 1) {
        for (size_t i = 1; i < size; i += 3) {
            uint32_t x = (uint32_t)data[i] << 16 | (i + 1 < size ? (uint32_t)data[i + 1] << 8 : 0) |
                         (i + 2 < size ? data[i + 2] : 0);
            size_t left = size - i;
            link[k++] = A[x >> 18 & 63];
            link[k++] = A[x >> 12 & 63];
            if (left > 1) { link[k++] = A[x >> 6 & 63]; }
            if (left > 2) { link[k++] = A[x & 63]; }
        }
    } else {
        memcpy(link + k, data + 1, body);
        k += body;
    }
    link[k] = '\0';
    struct vless_node n;
    memset(&n, 0xA5, sizeof n);
    int rc = tt_link_parse(link, &n);
    if (rc != 0 && rc != 1) { abort(); }
    if (!terminated(n.name, sizeof n.name) || !terminated(n.host, sizeof n.host) ||
        !terminated(n.sni, sizeof n.sni) || !terminated(n.skip_reason, sizeof n.skip_reason)) { abort(); }
    if (rc == 1 && !n.skip_reason[0]) { abort(); }
    if (rc == 0 && (n.skip_reason[0] || !n.host[0] || !n.port || n.proto != VLESS_PROTO_TT || !n.auth ||
                    !n.tt_addrs || !n.vcn)) { abort(); }
    free(link);
    sl_intern_reset();
    return 0;
}
