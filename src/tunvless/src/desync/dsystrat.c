#include "dsystrat.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "dsyqgold.h"
#include "dsyttl.h"

#define USER_BASE (1 + DSY_BUILTIN_N)

static struct dsy_user g_user[DSY_USER_MAX];
static char g_name[DSY_USER_MAX][33];
static int g_n;

static uint64_t builtin_ident(int slot) {
    struct dsy_profile g;
    return dsy_golden(slot, &g) == 0 ? dsy_profile_ident(&g) : 0;
}

static void part_from_built_ins(void) {
    for (int k = 1; g_n && k < USER_BASE; k++) {
        uint64_t built = builtin_ident(k);
        for (int i = 0; i < g_n; i++)
            if (g_user[i].ident == built) g_user[i].ident = ~built;
    }
}

int dsystrat_load_dir(const char *dir) {
    g_n = 0;
    size_t n = dsy_user_scan(dir, g_name, g_user, DSY_USER_MAX);
    if (n == (size_t)-1) return -1;
    g_n = (int)n;
    int err = errno;
    part_from_built_ins();
    errno = err;
    return g_n;
}

int dsystrat_reads_ttl(void) {
    for (int i = 0; i < g_n; i++)
        if (dsyttl_wanted(&g_user[i].prof)) return 1;
    return 0;
}

int dsystrat_count(void) { return USER_BASE + g_n; }

int dsystrat_has(enum dsy_proto p, int slot) {
    if (slot >= USER_BASE) return slot < USER_BASE + g_n && g_user[slot - USER_BASE].prof.proto == p;
    return slot >= 0 && (p == DSY_TCP || slot <= DSY_QCAT_MAX);
}

const struct dsy_profile *dsystrat_quic(int slot) {
    if (slot < USER_BASE) return dsy_qbuiltin(slot);
    return dsystrat_has(DSY_QUIC, slot) ? &g_user[slot - USER_BASE].prof : NULL;
}

int dsystrat_tcp(int slot, struct dsy_profile *out) {
    if (!dsystrat_has(DSY_TCP, slot) || !out) return -1;
    if (slot == 0) {
        memset(out, 0, sizeof *out);
        return 0;
    }
    if (slot < USER_BASE) return dsy_golden(slot, out);
    *out = g_user[slot - USER_BASE].prof;
    return 0;
}

int dsystrat_id(enum dsy_proto p, int slot, char *out, size_t cap) {
    int n;
    if (!out || !dsystrat_has(p, slot)) return -1;
    if (slot == 0)
        n = snprintf(out, cap, "none");
    else if (slot >= USER_BASE)
        n = snprintf(out, cap, "user:%s", g_name[slot - USER_BASE]);
    else if (p == DSY_QUIC)
        n = snprintf(out, cap, "quic:%d", slot);
    else if (slot <= DSY_GOLDEN_N)
        n = snprintf(out, cap, "golden:%d", slot);
    else
        n = snprintf(out, cap, "silver:%d", slot - DSY_GOLDEN_N);
    return n >= 0 && (size_t)n < cap ? 0 : -1;
}

static int number_in(const char *s, int max) {
    int v = 0;
    if (*s < '1' || *s > '9') return -1;
    for (; *s; s++) {
        if (*s < '0' || *s > '9') return -1;
        v = v * 10 + (*s - '0');
        if (v > max) return -1;
    }
    return v;
}

int dsystrat_find(enum dsy_proto p, const char *id) {
    int v;
    if (!id) return -1;
    if (strcmp(id, "none") == 0) return 0;
    if (strncmp(id, "user:", 5) == 0) {
        for (int i = 0; i < g_n; i++)
            if (strcmp(g_name[i], id + 5) == 0) return dsystrat_has(p, USER_BASE + i) ? USER_BASE + i : -1;
        return -1;
    }
    if (p == DSY_QUIC) return strncmp(id, "quic:", 5) == 0 ? number_in(id + 5, DSY_QCAT_MAX) : -1;
    if (strncmp(id, "golden:", 7) == 0) return number_in(id + 7, DSY_GOLDEN_N);
    if (strncmp(id, "silver:", 7) == 0) return (v = number_in(id + 7, DSY_SILVER_N)) < 0 ? -1 : DSY_GOLDEN_N + v;
    return -1;
}

uint64_t dsystrat_ident(int slot) {
    if (slot < 1 || slot >= USER_BASE + g_n) return 0;
    return slot < USER_BASE ? builtin_ident(slot) : g_user[slot - USER_BASE].ident;
}

int dsystrat_order(const char *dir, uint8_t key[DSY_USER_MAX]) {
    struct dsy_order *o = malloc(sizeof *o);
    uint8_t above = 1, below = DSY_ORDER_BELOW;
    memset(key, 0, DSY_USER_MAX);
    if (!o) return -1;
    int r = dsy_order_read(dir, o);
    for (size_t i = 0; r > 0 && i < o->n; i++)
        for (int k = 0; k < g_n; k++)
            if (!strcmp(g_name[k], o->names[i])) key[k] = i < o->above ? above++ : below++;
    free(o);
    return r;
}
