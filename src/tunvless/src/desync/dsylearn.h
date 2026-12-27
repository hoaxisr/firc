#ifndef STEER_DSYLEARN_H
#define STEER_DSYLEARN_H
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dsygolden.h"
#include "dsymem.h"

#define DSYL_WORKERS 2
#define DSYL_JOBS 16
#define DSYL_BACKOFF_NAMES 128

struct dsyl_bucket {
    uint32_t mt;
    uint64_t last_ms;
};

void dsyl_bucket_init(struct dsyl_bucket *b, uint64_t now_ms);
uint64_t dsyl_bucket_take(struct dsyl_bucket *b, uint64_t now_ms);
int dsyl_bucket_wait(int stop_fd, pthread_mutex_t *mu, struct dsyl_bucket *b);

struct dsyl_bo {
    uint8_t proto;
    uint8_t fails;
    bool lapsed;
    bool tried;
    char name[DSYMEM_HOST_MAX + 1];
    uint64_t until_ms;
};

struct dsyl_backoff {
    struct dsyl_bo v[DSYL_BACKOFF_NAMES];
    int n;
};

int dsyl_backoff_blocked(const struct dsyl_backoff *b, uint8_t proto, const char *name, uint64_t now_ms,
                         uint64_t *until_ms);
void dsyl_backoff_fail(struct dsyl_backoff *b, uint8_t proto, const char *name, uint64_t now_ms, bool tried);
void dsyl_backoff_reset(struct dsyl_backoff *b);
void dsyl_backoff_forget(struct dsyl_backoff *b, uint8_t proto, const char *name);

struct dsyl_job {
    uint8_t proto;
    char name[DSYMEM_HOST_MAX + 1];
    uint8_t addr[4];
    uint16_t port;
    uint8_t tried;
    bool cut;
    uint32_t gen;
    uint32_t no;
};

struct dsyl_queue {
    struct dsyl_job v[DSYL_JOBS];
    int n;
    struct dsyl_job run[DSYL_WORKERS];
    int nrun;
    uint32_t popped;
};

int dsyl_queue_push(struct dsyl_queue *q, const struct dsyl_job *j, struct dsyl_job *out);
struct dsyl_job dsyl_queue_pop(struct dsyl_queue *q);
int dsyl_queue_fresh(const struct dsyl_queue *q);

struct dsy_dialed;
int dsyl_play_bounded(int fd, uint32_t mark, const struct dsy_dialed *at, const uint8_t *hello, size_t n, const struct dsy_profile *prof);

int dsylearn_start(struct dsy_mem *mem, uint32_t mark);
void dsylearn_stop(void);
int dsylearn_submit(enum dsy_proto p, const char *name, const uint8_t addr[4], uint16_t port, uint64_t now_ms);
bool dsylearn_epoch(struct dsy_mem *m, const char *token);
void dsylearn_clear(struct dsy_mem *m);
int dsylearn_forget(struct dsy_mem *m, enum dsy_proto p, const char *name);
void dsylearn_fallback_down(void);

struct dsyl_changed {
    uint8_t proto;
    char name[DSYMEM_HOST_MAX + 1];
};

#define DSYL_RECENT 32

struct dsyl_changes {
    struct dsyl_changed v[DSYL_BACKOFF_NAMES];
    int n;
    bool over;
};

void dsyl_backoff_lapse(struct dsyl_backoff *b, uint64_t now_ms, struct dsyl_changes *c);
void dsyl_changes_add(struct dsyl_changes *c, uint8_t proto, const char *name);
size_t dsyl_changes_take(struct dsyl_changes *c, struct dsyl_changed *out, size_t cap, bool *over);
size_t dsyl_card_rows(struct dsy_mem *m, const struct dsyl_changed *ch, size_t nch, bool over, struct dsy_top *out,
                      size_t cap, size_t mem_cap, uint64_t now_s);
size_t dsylearn_card(struct dsy_mem *m, struct dsy_top *out, size_t cap, size_t mem_cap, uint64_t now_s,
                     uint64_t now_ms);
extern void (*dsyl_card_hook)(void);

int dsylearn_spent(enum dsy_proto p, const char *name, uint64_t now_ms);
int dsylearn_via(enum dsy_proto p, const char *name, uint64_t now_ms, bool *learning, uint64_t *retry_at_wall);
size_t dsylearn_take_changed(struct dsyl_changed *out, size_t cap);

#endif
