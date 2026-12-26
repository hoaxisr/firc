#ifndef TUNVLESS_CTLMAP_H
#define TUNVLESS_CTLMAP_H
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

enum { CM_NONE, CM_REAL, CM_DENIED, CM_PENDING };

struct cm_addr { uint8_t b[16]; };
struct cm_real { uint8_t b[16]; uint8_t v6; };

struct cm_addr cm_v4(uint32_t a_be);
int cm_is_v4(const struct cm_addr *a);
struct cm_real cm_real_of(const struct cm_addr *a);
int cm_parse_prefix(const char *s, struct cm_addr *base, uint8_t *len);
int cm_in_prefixes(const struct cm_addr *a, const struct cm_addr *base, const uint8_t *len, size_t k);

int ctlmap_init(const struct cm_addr *pool4, int len4, const struct cm_addr *pool6, int len6);
int ctlmap_in_pool(const struct cm_addr *a);
int ctlmap_lookup(const struct cm_addr *fake, struct cm_real *real);
int ctlmap_ask(const struct cm_addr *fake);
int ctlmap_answer(const struct cm_addr *fake, struct cm_real *real);
void ctlmap_unask(const struct cm_addr *fake);
int ctlmap_read_cmd(FILE *in, char **line, size_t *cap, int all);
int ctlmap_read_close(FILE *in, char **line, size_t *cap);
size_t ctlmap_take_closes(struct cm_addr *base, uint8_t *len, size_t cap, int *ends);
int ctlmap_wake_fd(void);

#endif
