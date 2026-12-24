#include "dsyvoice.h"

#include <string.h>

#include "dsyblob.h"

#define DISCOVERY_LEN 74

static const uint8_t stun_decoy[20] = {0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42, 'v', 'o',
                                       'i',  'c',  'e',  '-',  'c',  'h',  'e',  'c',  'k', '!'};

static const struct {
    const char *name, *blob;
    int repeats;
} table[DSYV_N] = {{"quic_initial:6", "quic_initial", 6},
                   {"quic_initial:11", "quic_initial", 11},
                   {"stun:6", NULL, 6},
                   {"quic_initial:2", "quic_initial", 2},
                   {"none", NULL, 0}};

static uint8_t first[DSYV_STUN + 1];

static int is_stun(const uint8_t *d, size_t n) {
    static const uint8_t cookie[4] = {0x21, 0x12, 0xa4, 0x42};
    return n >= 20 && !(d[0] & 0xc0) && !(d[3] & 3) && !memcmp(d + 4, cookie, 4) && ((size_t)d[2] << 8 | d[3]) <= n - 20;
}

static int is_discovery(const uint8_t *d, size_t n, uint8_t type) {
    return n == DISCOVERY_LEN && d[0] == 0 && d[1] == type && d[2] == 0 && d[3] == DISCOVERY_LEN - 4;
}

enum dsyv_kind dsyv_asks(const uint8_t *d, size_t n) {
    static const uint8_t blank[DISCOVERY_LEN - 10];
    if (n > DSYV_MAX) return DSYV_NONE;
    if (is_discovery(d, n, 1) && !memcmp(d + 8, blank, sizeof blank)) return DSYV_DISCORD;
    return is_stun(d, n) && !(d[0] & 1) && !(d[1] & 0x10) ? DSYV_STUN : DSYV_NONE;
}

void dsyv_id(enum dsyv_kind k, const uint8_t *ask, uint8_t id[DSYV_ID]) {
    memset(id, 0, DSYV_ID);
    if (k == DSYV_DISCORD) memcpy(id, ask + 4, 4);
    else memcpy(id, ask + 8, DSYV_ID);
}

int dsyv_answers(enum dsyv_kind k, const uint8_t id[DSYV_ID], const uint8_t *d, size_t n) {
    if (k == DSYV_DISCORD) return is_discovery(d, n, 2) && !memcmp(d + 4, id, 4);
    return is_stun(d, n) && (d[0] & 1) && !memcmp(d + 8, id, DSYV_ID);
}

const char *dsyv_name(enum dsyv_kind k) { return k == DSYV_DISCORD ? "discord" : "stun"; }

void dsyv_decoy(int at, struct dsyv_decoy *out) {
    const struct dsy_named_blob *b = table[at].blob ? dsy_blob_find(table[at].blob) : NULL;
    out->name = table[at].name;
    out->repeats = table[at].repeats;
    out->d = b ? b->b : stun_decoy;
    out->n = b ? b->n : sizeof stun_decoy;
}

int dsyv_first(enum dsyv_kind k) { return __atomic_load_n(&first[k], __ATOMIC_RELAXED); }

int dsyv_turn(int first, int nth) { return nth ? nth - (nth <= first) : first; }

void dsyv_won(enum dsyv_kind k, int at) { __atomic_store_n(&first[k], (uint8_t)at, __ATOMIC_RELAXED); }
