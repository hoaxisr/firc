#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include "dsycat.h"

void dsycat_begin(struct dsy_cat *c, struct dsy_mem *mem, enum dsy_proto proto, const char *sni, uint64_t now_s) {
    memset(c, 0, sizeof *c);
    c->mem = mem;
    c->proto = proto;
    snprintf(c->sni, sizeof c->sni, "%s", sni ? sni : "");
    for (char *p = c->sni; *p; p++) *p = (char)tolower((unsigned char)*p);
    c->n = dsymem_rank(mem, proto, c->sni, c->order, DSY_MEM_MAX, now_s);
    if (c->n < 0) c->n = 0;
    if (proto == DSY_QUIC) {
        int k = 0;
        for (int i = 0; i < c->n; i++)
            if (c->order[i] <= DSY_QCAT_MAX) c->order[k++] = c->order[i];
        c->n = k;
    }
    c->cur = 0;
    c->probe = dsymem_acquire(mem, proto, c->sni);
    c->attempts = c->probe ? DSYCAT_MAX_ATTEMPTS : 1;
}

void dsycat_pin(struct dsy_cat *c, enum dsy_proto proto, uint8_t slot) {
    memset(c, 0, sizeof *c);
    c->mem = NULL;
    c->proto = proto;
    c->order[0] = slot;
    c->n = 1;
    c->cur = 0;
    c->attempts = 1;
    c->tried = 0;
    c->probe = 0;
}

int dsycat_next(struct dsy_cat *c, struct dsy_profile *out) {
    if (c->tried >= c->attempts || c->cur >= c->n) return 0;
    int id = c->order[c->cur];
    if (id == 0) {
        memset(out, 0, sizeof *out);
        return 1;
    }
    return dsy_golden(id, out) == 0 ? 1 : 0;
}

int dsycat_qnext(struct dsy_cat *c, struct dsy_qprofile *out) {
    if (c->tried >= c->attempts || c->cur >= c->n) return 0;
    int id = c->order[c->cur];
    if (id == 0) {
        memset(out, 0, sizeof *out);
        return 1;
    }
    return dsy_qgolden(id, out) == 0 ? 1 : 0;
}

void dsycat_verdict(struct dsy_cat *c, int success, uint32_t latency_ms, const char *reason, uint64_t now_s) {
    if (c->cur >= c->n) return;
    if (!c->mem) {
        c->cur++;
        return;
    }
    dsymem_record(c->mem, c->proto, c->sni, c->order[c->cur], success, latency_ms, reason, now_s);
    c->cur++;
}

void dsycat_end(struct dsy_cat *c) {
    if (!c->probe) return;
    if (!c->mem) {
        c->probe = 0;
        return;
    }
    dsymem_release(c->mem, c->proto, c->sni);
    c->probe = 0;
}

const char *dsycat_dial_reason(int err) {
    switch (err) {
    case ETIMEDOUT:
        return "timeout";
    case ECONNREFUSED:
    case EHOSTUNREACH:
    case ENETUNREACH:
    case ECONNRESET:
        return "connect";
    default:
        return NULL;
    }
}

void dsycat_front(struct dsy_cat *c, uint8_t id) {
    int at = 0;
    while (at < c->n && c->order[at] != id) at++;
    if (at == c->n) {
        if (c->n < DSY_MEM_MAX) c->n++;
        at = c->n - 1;
    }
    memmove(c->order + 1, c->order, (size_t)at);
    c->order[0] = id;
}
