#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "hpack.h"

static struct hpd g_d;
static struct hpd_scratch g_s;

static void take(void *arg, const unsigned char *name, size_t nl, const unsigned char *value, size_t vl) {
    (void)arg;
    if (nl > HPD_STR || vl > HPD_STR || (nl && !name) || (vl && !value)) { abort(); }
}

static void check_table(void) {
    uint32_t size = 0;
    size_t off = 0;
    for (uint16_t i = 0; i < g_d.n; i++) {
        if (g_d.ent[i].off != off) { abort(); }
        off += (size_t)g_d.ent[i].nl + g_d.ent[i].vl;
        size += (uint32_t)g_d.ent[i].nl + g_d.ent[i].vl + 32;
    }
    if (size != g_d.size || size > g_d.cap || g_d.cap > g_d.max || off > sizeof g_d.data) { abort(); }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) { return 0; }
    static const uint32_t max[4] = { 0, 256, 4096, HPD_MAX };
    hpd_init(&g_d, max[data[0] & 3]);
    const uint8_t *p = data + 1;
    size_t n = size - 1;
    while (n) {
        size_t k = p[0] < n ? (size_t)p[0] + 1 : n;
        if (hpd_block(&g_d, &g_s, p, k, take, NULL) != 0) { hpd_init(&g_d, g_d.max); }
        check_table();
        p += k;
        n -= k;
    }
    return 0;
}
