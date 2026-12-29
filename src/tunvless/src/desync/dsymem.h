#ifndef STEER_DSYMEM_H
#define STEER_DSYMEM_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dsyuser.h"

#define DSY_MEM_MAX (1 + DSY_BUILTIN_N + DSY_USER_MAX)
#define DSYMEM_MAX_CONCURRENT 2
#define DSYMEM_TTL_S (24 * 3600)
#define DSYMEM_FROZEN_MAX 5
#define DSY_ORDER_BELOW 128

#define DSYMEM_TOKEN_MAX 15
#define DSYMEM_HOST_MAX 253
#define DSY_OWN_NAMES 32
#define DSY_OWN_MS 2000
#define DSY_OWN_RECOUNT_MS (10 * 60 * 1000)

struct dsy_mem;

struct dsy_top {
    char host[DSYMEM_HOST_MAX + 1];
    uint8_t id;
    uint32_t wins, losses;
    uint64_t at;
    uint64_t seen;
    uint8_t proto;
    bool closed;
};

struct dsy_own {
    uint32_t tried, won;
    int nnames;
    char names[DSY_OWN_NAMES][DSYMEM_HOST_MAX + 1];
};

static inline int dsy_own_due(int changed, uint64_t since_ms) {
    return since_ms >= (changed ? DSY_OWN_MS : DSY_OWN_RECOUNT_MS);
}

struct dsy_mem *dsymem_new(size_t max_entries);
void dsymem_free(struct dsy_mem *m);
bool dsymem_epoch_token(struct dsy_mem *m, const char *token);
void dsymem_token(struct dsy_mem *m, char out[DSYMEM_TOKEN_MAX + 1]);
void dsymem_clear(struct dsy_mem *m);
size_t dsymem_recent(struct dsy_mem *m, struct dsy_top *out, size_t cap, uint64_t now_s);
size_t dsymem_all(struct dsy_mem *m, struct dsy_top *out, size_t cap, uint64_t now_s);
int dsymem_forget(struct dsy_mem *m, enum dsy_proto p, const char *sni);
size_t dsymem_take_changed(struct dsy_mem *m, struct dsy_top *out, size_t cap, uint64_t now_s);
size_t dsymem_keys(struct dsy_mem *m, uint64_t now_s);
void dsymem_owns(struct dsy_mem *m, int first, int n, struct dsy_own *out, uint64_t now_s);
int dsymem_top(struct dsy_mem *m, enum dsy_proto p, const char *sni, struct dsy_top *out, uint64_t now_s);
bool dsy_is_video(const char *host);
int dsymem_rank(struct dsy_mem *m, enum dsy_proto p, const char *sni, uint8_t *order, int cap, uint64_t now_s);
void dsymem_record(struct dsy_mem *m, enum dsy_proto p, const char *sni, uint8_t id, int success,
                   uint32_t latency_ms, const char *reason, uint64_t now_s);
void dsymem_skipped(struct dsy_mem *m, uint8_t id, int unfit, uint64_t now_s);
int dsymem_own_leads(struct dsy_mem *m, const char *sni, uint8_t id, uint64_t now_s);
void dsymem_record_host(struct dsy_mem *m, enum dsy_proto p, const char *sni, uint8_t id, int success,
                        uint32_t latency_ms, const char *reason, uint64_t now_s);
void dsymem_record_learn(struct dsy_mem *m, enum dsy_proto p, const char *sni, uint8_t id, int success,
                         uint32_t latency_ms, const char *reason, uint64_t now_s, int host_only);
void dsymem_froze(struct dsy_mem *m, enum dsy_proto p, const char *sni, uint8_t id, uint64_t now_s);
int dsymem_learned(struct dsy_mem *m, enum dsy_proto p, const char *sni, uint64_t now_s, uint8_t *id);
void dsymem_pin_froze(struct dsy_mem *m, const char *sni, uint8_t id, uint64_t now_s);
bool dsymem_pin_frozen(struct dsy_mem *m, const char *sni, uint8_t id, uint64_t now_s);
bool dsymem_any_frozen(struct dsy_mem *m, enum dsy_proto p, const char *sni, uint64_t now_s);
int dsymem_sweep(struct dsy_mem *m, enum dsy_proto p, const char *sni, int ncat, uint8_t *order, int cap,
                 uint64_t now_s);
int dsymem_peek(struct dsy_mem *m, enum dsy_proto p, const char *sni, uint8_t id, double *score, uint64_t now_s);
size_t dsymem_count(struct dsy_mem *m);
void dsymem_set_idents(struct dsy_mem *m, const uint64_t *ident, int n);
void dsymem_set_order(struct dsy_mem *m, const uint8_t *key);
int dsymem_load(struct dsy_mem *m, const char *path, uint64_t now_s);
int dsymem_save_due(struct dsy_mem *m, const char *path, uint64_t now_monotonic_s, uint64_t now_wall_s,
                    int force);
int dsymem_acquire(struct dsy_mem *m, enum dsy_proto p, const char *sni);
void dsymem_release(struct dsy_mem *m, enum dsy_proto p, const char *sni);
bool dsymem_closed(struct dsy_mem *m, const char *sni, uint64_t now_s);
void dsymem_fb_silent(struct dsy_mem *m, const char *sni, uint64_t now_s);
bool dsymem_fb_silent_on(struct dsy_mem *m, const char *sni);
void dsymem_fb_silent_reset(struct dsy_mem *m);
void dsymem_tell_yields(struct dsy_mem *m, const char *sni, bool yields);
bool dsymem_told_yields(struct dsy_mem *m, const char *sni);
size_t dsymem_told_rows(struct dsy_mem *m, size_t *at, struct dsy_top *out, size_t cap, uint64_t now_s);

#endif
