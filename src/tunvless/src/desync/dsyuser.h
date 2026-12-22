#ifndef STEER_DSYUSER_H
#define STEER_DSYUSER_H
#include <stddef.h>
#include <stdint.h>

#include "dsygolden.h"

#define DSY_USER_TEXT_MAX 16384
#define DSY_USER_MAX 32
#define DSY_USER_NAME_RULE "name must match ^[a-z0-9][a-z0-9_-]{0,31}$"
#define DSY_USER_LIMIT_FMT "over the limit of %d"

struct dsy_user {
    struct dsy_profile prof;
    char note[256];
    char why[160];
    char need[DSY_BLOB_NAME];
    uint64_t ident;
};

int dsy_profile_sane(const struct dsy_profile *p, char *why, size_t cap);
int dsy_user_parse(const char *text, struct dsy_user *out);
int dsy_user_name_ok(const char *name);
struct dsy_user_file {
    char name[256];
    char *text;
    char why[160];
    int index;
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

#endif
