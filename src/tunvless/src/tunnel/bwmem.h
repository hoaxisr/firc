#ifndef TUNVLESS_BWMEM_H
#define TUNVLESS_BWMEM_H
#include <stddef.h>
#include <stdint.h>

#define BWMEM_MAX 512
#define BWMEM_ENT_SIZE 21
#define BWMEM_FILE_MAX (30 + BWMEM_MAX * BWMEM_ENT_SIZE + 4)

enum { BWMEM_ADMITTED = 1, BWMEM_FAILED = 2, BWMEM_RATE_LIMITED = 4 };

struct bwmem_ent {
    uint64_t key;
    uint64_t at_ms;
    double mbps;
    uint8_t flags;
};

struct bwmem {
    uint32_t day;
    uint64_t spent, rechecked;
    size_t n;
    struct bwmem_ent e[BWMEM_MAX];
};

uint64_t bwmem_key(const char *link, const char *uplink);
int bwmem_roll(struct bwmem *m, uint64_t wall_s, int force);
void bwmem_put(struct bwmem *m, const struct bwmem_ent *e, uint64_t now_ms);
const struct bwmem_ent *bwmem_find(const struct bwmem *m, uint64_t key);
size_t bwmem_encode(const struct bwmem *m, uint64_t spent, uint64_t wall_s, uint64_t now_ms,
                    uint8_t out[BWMEM_FILE_MAX]);
int bwmem_load(struct bwmem *m, const char *path, uint64_t wall_s, uint64_t now_ms, uint64_t budget);

#endif
