#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "dsyblob.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const char *const names[] = {"", "a.io", "www.a-longer-name.example.com"};
    struct dsy_hello h, m;
    uint8_t *b, *out;
    size_t cap, n = 0;
    if (size < 2) { return 0; }
    b = malloc(size - 2);
    if (!b) { return 0; }
    memcpy(b, data + 2, size - 2);
    dsy_blob_markers(b, size - 2, &m);
    if (m.has_host && (m.host >= m.host_end || m.host_end > size - 2)) { abort(); }
    if (dsy_hello_parse(b, size - 2, &h) == 1) {
        cap = size + data[1];
        out = malloc(cap);
        if (out && !dsy_blob(&h, "reasm_data", names[data[0] >> 4 & 1 ? 1 + (data[0] >> 5 & 1) : 0], data[0] & 15, out, cap, &n)) {
            if (n > cap) { abort(); }
            dsy_blob_markers(out, n, &m);
            if (h.end == n && !(data[0] & 31) && m.host != h.host && m.has_host && h.has_host) { abort(); }
        }
        free(out);
    }
    free(b);
    return 0;
}
