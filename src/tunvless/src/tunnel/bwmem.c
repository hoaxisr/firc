#include "bwmem.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "atomicfile.h"

#define DAY_S 86400ull
#define HEAD_SIZE 30

static const uint8_t magic[4] = { 'B', 'W', 'V', 'M' };

uint64_t bwmem_key(const char *link, const char *uplink) {
    uint64_t h = 14695981039346656037ull;
    for (; *link && *link != '#'; link++) h = (h ^ (uint8_t)*link) * 1099511628211ull;
    h *= 1099511628211ull;
    for (; *uplink; uplink++) h = (h ^ (uint8_t)*uplink) * 1099511628211ull;
    return h ? h : 1;
}

static uint64_t ref_s(const struct bwmem *m, uint64_t wall_s) {
    uint64_t day = m->day * DAY_S;
    return wall_s > day ? wall_s : day;
}

int bwmem_roll(struct bwmem *m, uint64_t wall_s, int force) {
    uint32_t day = (uint32_t)(wall_s / DAY_S);
    if (day <= m->day && !force) return 0;
    m->day = day;
    m->spent = m->rechecked = 0;
    return 1;
}

const struct bwmem_ent *bwmem_find(const struct bwmem *m, uint64_t key) {
    for (size_t i = 0; key && i < m->n; i++)
        if (m->e[i].key == key) return &m->e[i];
    return NULL;
}

void bwmem_put(struct bwmem *m, const struct bwmem_ent *e, uint64_t now_ms) {
    if (!e->key) return;
    size_t at = 0;
    while (at < m->n && m->e[at].key != e->key) at++;
    if (at == BWMEM_MAX) {
        at = 0;
        for (size_t i = 1; i < m->n; i++)
            if (now_ms - m->e[i].at_ms > now_ms - m->e[at].at_ms) at = i;
    } else if (at == m->n) {
        m->n++;
    }
    m->e[at] = *e;
}

static uint8_t *put(uint8_t *p, uint64_t v, int bytes) {
    for (int i = 0; i < bytes; i++) *p++ = (uint8_t)(v >> (8 * i));
    return p;
}

static uint64_t get(const uint8_t **p, int bytes) {
    uint64_t v = 0;
    for (int i = 0; i < bytes; i++) v |= (uint64_t)*(*p)++ << (8 * i);
    return v;
}

size_t bwmem_encode(const struct bwmem *m, uint64_t spent, uint64_t wall_s, uint64_t now_ms,
                    uint8_t out[BWMEM_FILE_MAX]) {
    uint8_t *p = out;
    uint64_t ref = ref_s(m, wall_s);
    memcpy(p, magic, sizeof magic);
    p = put(p + sizeof magic, 1, 2);
    p = put(p, m->day, 4);
    p = put(p, spent, 8);
    p = put(p, m->rechecked, 8);
    p = put(p, m->n, 4);
    for (size_t i = 0; i < m->n; i++) {
        const struct bwmem_ent *e = &m->e[i];
        uint64_t age_s = (now_ms - e->at_ms) / 1000ull;
        double x10 = e->mbps * 10.0 + 0.5;
        p = put(p, e->key, 8);
        p = put(p, age_s < ref ? ref - age_s : 0, 8);
        p = put(p, x10 >= 4294967295.0 ? UINT32_MAX : x10 > 0 ? (uint32_t)x10 : 0, 4);
        p = put(p, e->flags, 1);
    }
    p = put(p, atomicfile_crc32(out, (size_t)(p - out)), 4);
    return (size_t)(p - out);
}

static int decode(struct bwmem *m, const uint8_t *p, size_t n, uint64_t wall_s, uint64_t now_ms) {
    if (n < HEAD_SIZE + 4 || memcmp(p, magic, sizeof magic)) return -1;
    const uint8_t *end = p + n - 4, *c = end;
    if (get(&c, 4) != atomicfile_crc32(p, n - 4)) return -1;
    p += sizeof magic;
    if (get(&p, 2) != 1) return -1;
    m->day = (uint32_t)get(&p, 4);
    m->spent = get(&p, 8);
    m->rechecked = get(&p, 8);
    if (m->rechecked > m->spent) m->rechecked = m->spent;
    uint64_t ref = ref_s(m, wall_s);
    uint64_t cnt = get(&p, 4);
    if (cnt > BWMEM_MAX || (size_t)(end - p) != cnt * BWMEM_ENT_SIZE) return -1;
    for (uint64_t i = 0; i < cnt; i++) {
        struct bwmem_ent e;
        e.key = get(&p, 8);
        uint64_t at_s = get(&p, 8);
        e.mbps = (double)get(&p, 4) / 10.0;
        e.flags = (uint8_t)get(&p, 1);
        if (at_s > ref + DAY_S) continue;
        e.at_ms = now_ms - (at_s < ref ? ref - at_s : 0) * 1000ull;
        bwmem_put(m, &e, now_ms);
    }
    return 0;
}

int bwmem_load(struct bwmem *m, const char *path, uint64_t wall_s, uint64_t now_ms, uint64_t budget) {
    memset(m, 0, sizeof *m);
    m->day = (uint32_t)(wall_s / DAY_S);
    if (!path) return 0;
    uint8_t *b = NULL;
    size_t n = 0;
    if (atomicfile_read(path, 2 * BWMEM_FILE_MAX, &b, &n) < 0) {
        if (errno == ENOENT) return 0;
    } else {
        int rc = decode(m, b, n, wall_s, now_ms);
        free(b);
        if (rc == 0) {
            bwmem_roll(m, wall_s, 0);
            return 0;
        }
    }
    memset(m, 0, sizeof *m);
    m->day = (uint32_t)(wall_s / DAY_S);
    m->spent = budget;
    return -1;
}
