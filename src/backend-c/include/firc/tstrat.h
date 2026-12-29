#ifndef FIRC_TSTRAT_H
#define FIRC_TSTRAT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dsyblob.h"
#include "dsydesc.h"
#include "dsyuser.h"

enum { FIRC_STRAT_NONE, FIRC_STRAT_GOLDEN, FIRC_STRAT_SILVER, FIRC_STRAT_USER, FIRC_STRAT_QUIC, FIRC_STRAT_KIND_N };

typedef struct {
    char id[48];
    char name[256];
    int kind;
    char *text;
    struct dsy_note notes[DSY_NOTES_MAX];
    struct dsy_part *parts;
    size_t n_parts;
    char error[160];
    char code[24];
    char arg[256];
    bool quic;
} firc_strat_t;

typedef struct {
    char code[24];
    char arg[96];
    char why[256];
    size_t at;
} firc_strat_no_t;

typedef char firc_strat_name_t[33];

typedef struct {
    struct dsy_user_files rows;
    firc_strat_name_t *names;
    struct dsy_user *users;
    size_t n;
} firc_strat_store_t;

typedef struct {
    firc_strat_name_t name;
    bool quic;
} firc_strat_own_t;

typedef struct {
    firc_strat_name_t names[DSY_USER_MAX];
    uint64_t idents[DSY_USER_MAX];
    size_t n;
} firc_strat_plays_t;

typedef struct {
    const char *name;
    const char *text;
} firc_strat_new_t;

typedef struct {
    char name[33];
    char same[40];
    char file[DSY_FILE_NAME_MAX + 1];
    int64_t at;
} firc_strat_about_t;

typedef struct {
    struct dsy_cand *v;
    firc_strat_about_t *about;
    size_t n;
    size_t free, free_quic;
} firc_strat_found_t;

#define FIRC_STRAT_PATH 4096
#define FIRC_STRAT_ADD_MAX ((size_t)512 * 1024)

const char *firc_strat_dir(void);
const char *firc_strat_files_dir(void);
int firc_strat_refuse(firc_strat_no_t *no, int status, struct dsy_code code, const char *arg, const char *fmt, ...)
    __attribute__((format(printf, 5, 6)));
int firc_strat_failed(firc_strat_no_t *no, int err);
int firc_strat_path(char path[FIRC_STRAT_PATH], const char *dir, const char *name);
int firc_strat_paths(char tmp[FIRC_STRAT_PATH], char dst[FIRC_STRAT_PATH], const char *dir, const char *name);
int firc_strat_make_dir(const char *dir);
void firc_strat_sync_dir(const char *dir);
int firc_strat_stage(const char *tmp, const void *data, size_t len);
int firc_strat_store_open(const char *dir, const firc_strat_store_t **out);
void firc_strat_store_close(void);
void firc_strat_store_drop(void);
void firc_strat_end(void);
uint64_t firc_strat_stamp(void);
void firc_strat_plays(const firc_strat_store_t *s, firc_strat_plays_t *out);
bool firc_strat_plays_otherwise(const char *dir, const firc_strat_plays_t *was);
int firc_strat_list(const char *dir, firc_strat_t *out, size_t cap, size_t *n);
void firc_strat_free(firc_strat_t *rows, size_t n);
int firc_strat_parse(const char *dir, const char *text, firc_strat_found_t *out, firc_strat_no_t *no);
int firc_strat_about(const char *dir, const uint64_t *idents, size_t n, firc_strat_about_t *out);
void firc_strat_found_free(firc_strat_found_t *f);
int firc_strat_add_all(const char *dir, const firc_strat_new_t *v, size_t n, firc_strat_no_t *no);
int firc_strat_remove(const char *dir, const char *name, bool *changed, firc_strat_no_t *no);
int firc_strat_order_put(const char *dir, const char *const *names, size_t n, size_t above, firc_strat_no_t *no);
int firc_strat_fault(const char *dir, const char *id, int err, struct dsy_user_files *rows);
int firc_strat_resolve(const char *dir, const char *id, bool quic, bool *found);

int firc_strat_users(const char *dir, firc_strat_own_t **out, size_t *n);
bool firc_strat_known(const char *id, bool quic, const firc_strat_own_t *users, size_t n);

#endif
