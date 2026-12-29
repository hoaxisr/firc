#ifndef STEER_DSYUSER_H
#define STEER_DSYUSER_H
#include <stddef.h>
#include <stdint.h>

#include "dsygolden.h"

#define DSY_USER_TEXT_MAX 16384
#define DSY_USER_MAX 64
#define DSY_USER_QUIC_MAX 21
#define DSY_PASTE_MAX 65536
#define DSY_SPLIT_MAX 128
#define DSY_USER_NAME_RULE "name must match ^[a-z0-9][a-z0-9_-]{0,31}$"
#define DSY_USER_LIMIT_FMT "over the limit of %d"

struct dsy_user {
    struct dsy_profile prof;
    struct dsy_note notes[DSY_NOTES_MAX];
    char why[160];
    char code[24], arg[96];
    uint64_t ident;
};

enum dsy_cand_state { DSY_CAND_OK, DSY_CAND_FILE, DSY_CAND_REFUSED };

struct dsy_cand {
    struct dsy_user u;
    enum dsy_cand_state state;
    int number;
    char *text;
};

int dsy_profile_sane(const struct dsy_profile *p, char *why, size_t cap);
int dsy_user_parse(const char *text, struct dsy_user *out);
int dsy_user_split(const char *text, struct dsy_cand *out, size_t cap, size_t *n);
void dsy_cand_free(struct dsy_cand *v, size_t n);
int dsy_user_name_ok(const char *name);
int dsy_decoy_may_arrive(const struct dsy_profile *p);
struct dsy_user_file {
    char name[256];
    char *text;
    char why[160];
    char code[24], arg[96];
    int index, err;
    uint32_t uses;
    uint8_t proto;
};

struct dsy_user_files {
    struct dsy_user_file *v;
    size_t n;
    int err;
};

size_t dsy_user_scan_files(const char *dir, char names[][33], struct dsy_user *users, size_t cap,
                           struct dsy_user_files *files);
void dsy_builtin_label(int number, char *out, size_t cap);
void dsy_user_files_free(struct dsy_user_files *f);
size_t dsy_user_scan(const char *dir, char names[][33], struct dsy_user *users, size_t cap);

#define DSY_ORDER_FILE ".order"
#define DSY_ORDER_TEXT_MAX 16384
#define DSY_ORDER_NAMES_MAX 256

struct dsy_order {
    char names[DSY_ORDER_NAMES_MAX][33];
    size_t n, above;
};

int dsy_order_parse(const char *text, size_t len, struct dsy_order *o);
int dsy_order_read(const char *dir, struct dsy_order *o);

#endif
