#ifndef STEER_DSYVOICE_H
#define STEER_DSYVOICE_H
#include <stddef.h>
#include <stdint.h>

#define DSYV_N 5
#define DSYV_ROUND 3
#define DSYV_MAX 1472
#define DSYV_ID 12

enum dsyv_kind { DSYV_NONE, DSYV_DISCORD, DSYV_STUN, DSYV_WIREGUARD };

struct dsyv_decoy {
    const char *name;
    const uint8_t *d;
    size_t n;
    int repeats;
};

enum dsyv_kind dsyv_asks(const uint8_t *d, size_t n);
void dsyv_id(enum dsyv_kind k, const uint8_t *ask, uint8_t id[DSYV_ID]);
int dsyv_answers(enum dsyv_kind k, const uint8_t id[DSYV_ID], const uint8_t *d, size_t n);
const char *dsyv_name(enum dsyv_kind k);
void dsyv_decoy(enum dsyv_kind k, int at, struct dsyv_decoy *out);
int dsyv_first(enum dsyv_kind k);
int dsyv_turn(int first, int nth);
void dsyv_won(enum dsyv_kind k, int at);

#endif
