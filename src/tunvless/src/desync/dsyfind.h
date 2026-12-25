#ifndef STEER_DSYFIND_H
#define STEER_DSYFIND_H
#include <stddef.h>
#include <stdint.h>

#include "dsycheck.h"
#include "dsyuser.h"

#define DSYF_CATALOGUE_N 103
#define DSYF_TEXT_MAX 900

extern const char *const dsyf_catalogue[DSYF_CATALOGUE_N];

enum dsyf_set { DSYF_QUICK, DSYF_FULL, DSYF_QUIC };

struct dsyf;

struct dsyf *dsyf_open(enum dsyf_set set);
int dsyf_next(struct dsyf *f, char *text, size_t cap, struct dsy_user *u, uint32_t *family);
int dsyf_raw_next(struct dsyf *f, char *text, size_t cap);
void dsyf_leave(struct dsyf *f, uint32_t family);
size_t dsyf_total(const struct dsyf *f);
void dsyf_close(struct dsyf *f);

enum dsyf_end { DSYF_GOES_ON, DSYF_NONE, DSYF_ENOUGH, DSYF_TURNED, DSYF_SILENT, DSYF_UNSENT };

struct dsyf_find {
    const char *text;
    uint32_t number, family, ms;
    unsigned opened, tried;
    int known;
};

struct dsyf_hunt;

struct dsyf_hunt *dsyf_hunt_new(struct dsyf *f, struct dsyc_plan *plan, const uint64_t *known, size_t n);
int dsyf_hunt_next(struct dsyf_hunt *h, uint64_t now_ms, size_t *row, const struct dsy_profile **prof, uint32_t *wait_ms);
int dsyf_hunt_done(struct dsyf_hunt *h, uint64_t now_ms, size_t row, enum dsy_try_end end, uint32_t ms, struct dsyf_find *find);
enum dsyf_end dsyf_hunt_end(const struct dsyf_hunt *h);
size_t dsyf_hunt_ended(const struct dsyf_hunt *h);
void dsyf_hunt_free(struct dsyf_hunt *h);

#endif
