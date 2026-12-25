#ifndef STEER_OOOQ_H
#define STEER_OOOQ_H
#include <stdint.h>
#include <stddef.h>

#define OOO_CONN (1024u * 1024)

struct oooq;

int oooq_put(struct oooq **q, uint32_t exp, uint32_t seq, const unsigned char *d, uint32_t n, int fin);
int oooq_next(const struct oooq *q, uint32_t exp, const unsigned char **d, uint32_t *n, int *fin);
void oooq_drop_to(struct oooq **q, uint32_t exp);
void oooq_free(struct oooq **q);
size_t oooq_sack(const struct oooq *q, const uint32_t dup[2], unsigned char out[36]);
int oooq_stuck(struct oooq *q, uint32_t exp, int64_t now_s);
uint32_t oooq_total(void);

#endif
