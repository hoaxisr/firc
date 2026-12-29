#ifndef STEER_DSYSTRAT_H
#define STEER_DSYSTRAT_H
#include <stddef.h>
#include <stdint.h>

#include "dsymem.h"
#include "dsyuser.h"

int dsystrat_load_dir(const char *dir);
int dsystrat_count(void);
int dsystrat_has(enum dsy_proto p, int slot);
int dsystrat_reads_ttl(void);
int dsystrat_tcp(int slot, struct dsy_profile *out);
const struct dsy_profile *dsystrat_quic(int slot);
int dsystrat_id(enum dsy_proto p, int slot, char *out, size_t cap);
int dsystrat_find(enum dsy_proto p, const char *id);
uint64_t dsystrat_ident(int slot);
int dsystrat_order(const char *dir, uint8_t key[DSY_USER_MAX]);

#endif
