#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "../src/desync/dsymem.h"
#include "../src/desync/dsystrat.h"

int main(int argc, char **argv) {
    if (argc < 4) return 2;
    const char *path = argv[1];
    const char *sni = argv[2];
    const char *at = getenv("DSY_AT");
    uint64_t now = at ? strtoull(at, NULL, 10) : (uint64_t)time(NULL);
    struct dsy_mem *m = dsymem_new(1024);
    if (!m) return 1;
    const char *strategies = getenv("DSY_STRATEGIES");
    if (strategies && dsystrat_load_dir(strategies) < 0) return 1;
    uint64_t ident[DSY_MEM_MAX];
    int nident = dsystrat_tcp_count();
    for (int i = 0; i < nident; i++) ident[i] = dsystrat_ident(i);
    dsymem_set_idents(m, ident, nident);
    dsymem_load(m, path, now);
    enum dsy_proto proto = DSY_TCP;
    int first = 3;
    if (strcmp(argv[3], "quic") == 0 || strcmp(argv[3], "tcp") == 0) {
        proto = argv[3][0] == 'q' ? DSY_QUIC : DSY_TCP;
        first = 4;
    }
    for (int i = first; i < argc; i++) {
        char spec[32];
        snprintf(spec, sizeof spec, "%s", argv[i]);
        char *sep = strchr(spec, ':');
        int success = 1;
        const char *reason = "seed";
        if (sep) {
            *sep = 0;
            success = sep[1] != 'f';
            reason = sep[1] == 'w' ? "ok" : success ? "seed" : "seedf";
        }
        int id = atoi(spec);
        dsymem_record(m, proto, sni, (uint8_t)id, success, 5, reason, now);
    }
    if (dsymem_save_due(m, path, 1, now, 1) != 0) {
        dsymem_free(m);
        return 1;
    }
    dsymem_free(m);
    return 0;
}
