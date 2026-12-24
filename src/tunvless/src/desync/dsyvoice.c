#include "dsyvoice.h"

#include <string.h>

#include "dsyblob.h"

#define DISCOVERY_LEN 74
#define WG_ASK 148
#define WG_ANSWER 92
#define WG_COOKIE 64

static const uint8_t stun_decoy[20] = {0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42, 'v', 'o',
                                       'i',  'c',  'e',  '-',  'c',  'h',  'e',  'c',  'k', '!'};

static const uint8_t zeros[64];

struct row {
    const char *name;
    const uint8_t *d;
    size_t n;
    int repeats;
};

static const struct row discord[DSYV_N] = {{"zero64:6", zeros, 64, 6},
                                           {"stun:6", stun_decoy, sizeof stun_decoy, 6},
                                           {"quic_initial:6", NULL, 0, 6},
                                           {"quic_initial:11", NULL, 0, 11},
                                           {"none", zeros, 0, 0}};

static const struct row stun[DSYV_N] = {{"quic_initial:6", NULL, 0, 6},
                                         {"quic_initial:11", NULL, 0, 11},
                                         {"stun:6", stun_decoy, sizeof stun_decoy, 6},
                                         {"quic_initial:2", NULL, 0, 2},
                                         {"none", stun_decoy, sizeof stun_decoy, 0}};

static const struct row wireguard[DSYV_N] = {{"zero64:6", zeros, 64, 6},
                                             {"zero4:6", zeros, 4, 6},
                                             {"stun:6", stun_decoy, sizeof stun_decoy, 6},
                                             {"quic_initial:6", NULL, 0, 6},
                                             {"none", zeros, 0, 0}};

static uint8_t first[DSYV_WIREGUARD + 1];

static int is_stun(const uint8_t *d, size_t n) {
    static const uint8_t cookie[4] = {0x21, 0x12, 0xa4, 0x42};
    return n >= 20 && !(d[0] & 0xc0) && !(d[3] & 3) && !memcmp(d + 4, cookie, 4) && ((size_t)d[2] << 8 | d[3]) <= n - 20;
}

static int is_discovery(const uint8_t *d, size_t n, uint8_t type) {
    return n == DISCOVERY_LEN && d[0] == 0 && d[1] == type && d[2] == 0 && d[3] == DISCOVERY_LEN - 4;
}

static int is_wireguard(const uint8_t *d, size_t n, uint8_t type, size_t len) {
    return n == len && d[0] == type && !d[1] && !d[2] && !d[3];
}

enum dsyv_kind dsyv_asks(const uint8_t *d, size_t n) {
    static const uint8_t blank[DISCOVERY_LEN - 10];
    if (n > DSYV_MAX) return DSYV_NONE;
    if (is_discovery(d, n, 1) && !memcmp(d + 8, blank, sizeof blank)) return DSYV_DISCORD;
    if (is_wireguard(d, n, 1, WG_ASK)) return DSYV_WIREGUARD;
    return is_stun(d, n) && !(d[0] & 1) && !(d[1] & 0x10) ? DSYV_STUN : DSYV_NONE;
}

void dsyv_id(enum dsyv_kind k, const uint8_t *ask, uint8_t id[DSYV_ID]) {
    memset(id, 0, DSYV_ID);
    if (k != DSYV_STUN) memcpy(id, ask + 4, 4);
    else memcpy(id, ask + 8, DSYV_ID);
}

int dsyv_answers(enum dsyv_kind k, const uint8_t id[DSYV_ID], const uint8_t *d, size_t n) {
    if (k == DSYV_DISCORD) return is_discovery(d, n, 2) && !memcmp(d + 4, id, 4);
    if (k == DSYV_WIREGUARD)
        return (is_wireguard(d, n, 2, WG_ANSWER) && !memcmp(d + 8, id, 4)) || (is_wireguard(d, n, 3, WG_COOKIE) && !memcmp(d + 4, id, 4));
    return is_stun(d, n) && (d[0] & 1) && !memcmp(d + 8, id, DSYV_ID);
}

const char *dsyv_name(enum dsyv_kind k) {
    return k == DSYV_DISCORD ? "discord" : k == DSYV_STUN ? "stun" : "wireguard";
}

void dsyv_decoy(enum dsyv_kind k, int at, struct dsyv_decoy *out) {
    const struct row *r = &(k == DSYV_DISCORD ? discord : k == DSYV_STUN ? stun : wireguard)[at];
    const struct dsy_named_blob *b = r->d ? NULL : dsy_blob_find("quic_initial");
    out->name = r->name;
    out->repeats = r->repeats;
    out->d = b ? b->b : r->d;
    out->n = b ? b->n : r->n;
}

int dsyv_first(enum dsyv_kind k) { return __atomic_load_n(&first[k], __ATOMIC_RELAXED); }

int dsyv_turn(int first, int nth) { return nth ? nth - (nth <= first) : first; }

void dsyv_won(enum dsyv_kind k, int at) { __atomic_store_n(&first[k], (uint8_t)at, __ATOMIC_RELAXED); }
