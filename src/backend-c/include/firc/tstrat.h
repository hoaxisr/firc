#ifndef FIRC_TSTRAT_H
#define FIRC_TSTRAT_H

#include <stdbool.h>
#include <stddef.h>

enum { FIRC_STRAT_NONE, FIRC_STRAT_GOLDEN, FIRC_STRAT_SILVER, FIRC_STRAT_USER, FIRC_STRAT_QUIC, FIRC_STRAT_KIND_N };

typedef struct {
    char id[48];
    char name[256];
    int kind;
    char *text;
    char note[256];
    char error[160];
} firc_strat_t;

const char *firc_strat_dir(void);
int firc_strat_list(const char *dir, firc_strat_t *out, size_t cap, size_t *n);
void firc_strat_free(firc_strat_t *rows, size_t n);
int firc_strat_add(const char *dir, const char *name, const char *text, char *why, size_t cap);
int firc_strat_remove(const char *dir, const char *name, char *why, size_t cap);
int firc_strat_resolve(const char *dir, const char *id, bool quic, bool *found);

typedef char firc_strat_name_t[33];
int firc_strat_users(const char *dir, firc_strat_name_t **out, size_t *n);
bool firc_strat_known(const char *id, bool quic, firc_strat_name_t *users, size_t n);

#endif
