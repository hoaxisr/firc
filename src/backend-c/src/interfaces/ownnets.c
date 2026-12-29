#include "firc/ownnets.h"

#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

static int name_cmp(const void *a, const void *b) { return strncmp(a, b, 16); }

uint64_t firc_ownnets_names(const firc_ifaddr_t *addrs, size_t n) {
    char (*names)[16] = n > 0 ? calloc(n, 16) : NULL;
    size_t k = 0;
    for (size_t i = 0; names != NULL && i < n; i++) {
        const firc_ifaddr_t *a = &addrs[i];
        if (a->prefix > 0 && a->prefix < (a->family == AF_INET6 ? 128 : 32)) { memcpy(names[k++], a->iface, 16); }
    }
    n = k;
    if (names != NULL) { qsort(names, n, 16, name_cmp); }
    uint64_t h = 14695981039346656037u;
    for (size_t i = 0; names != NULL && i < n; i++) {
        if (i > 0 && name_cmp(names[i], names[i - 1]) == 0) { continue; }
        for (size_t c = 0; c < 16 && names[i][c] != '\0'; c++) { h = (h ^ (uint8_t)names[i][c]) * 1099511628211u; }
        h = (h ^ 0xff) * 1099511628211u;
    }
    free(names);
    return h;
}

bool firc_ownnets_due(firc_ownnets_t *o, uint64_t names, uint64_t now_ms, bool retry) {
    if (o->reading || (o->failing && !retry)) { return false; }
    if (!retry && o->known && names == o->seen && now_ms - o->read_ms < FIRC_OWNNETS_STALE_MS) { return false; }
    o->asked = names;
    o->reading = true;
    return true;
}

bool firc_ownnets_done(firc_ownnets_t *o, firc_err_t err, size_t got, uint64_t now_ms) {
    o->reading = false;
    if (err != FIRC_OK || got == 0) {
        o->failing = true;
        firc_logrep_fail(&o->unread, FIRC_LOG_WARN, NULL,
                         "cannot read the interfaces' security levels: %s; the networks of the router known before "
                         "stay",
                         err != FIRC_OK ? firc_err_str(err) : "the router listed none");
        return false;
    }
    (void)firc_logrep_ok(&o->unread, NULL, "reading the interfaces' security levels");
    o->failing = false;
    o->known = true;
    o->seen = o->asked;
    o->read_ms = now_ms;
    return true;
}
