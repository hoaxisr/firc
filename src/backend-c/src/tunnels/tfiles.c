#include "firc/tfiles.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "firc/tunproto.h"

#define FILES_FULL ((struct dsy_code){"files_full"})
#define FILE_SHIPPED ((struct dsy_code){"shipped"})
#define FILE_SIZE ((struct dsy_code){"size"})
#define FILE_USED ((struct dsy_code){"used"})
#define FILE_GONE ((struct dsy_code){""})

static int find_users(const firc_strat_store_t *s, size_t file, firc_file_t *f)
{
    f->users = malloc((s->rows.n + 1) * sizeof *f->users);
    if (f->users == NULL)
        return ENOMEM;
    for (size_t i = 0; i < s->rows.n; i++) {
        const struct dsy_user_file *r = &s->rows.v[i];
        if ((r->uses >> file & 1) != 0 && firc_dsy_user_name_ok(r->name))
            memcpy(f->users[f->n_users++], r->name, strlen(r->name) + 1);
    }
    return 0;
}

void firc_files_free(firc_file_t *v, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        free(v[i].users);
        v[i].users = NULL;
        v[i].n_users = 0;
    }
}

int firc_files_list(const char *dir, firc_file_t out[DSY_FILES_MAX], size_t *n, firc_strat_no_t *no)
{
    const char *names[DSY_FILES_MAX];
    char path[FIRC_STRAT_PATH];
    const firc_strat_store_t *s;
    *n = 0;
    memset(no, 0, sizeof *no);
    int err = firc_strat_store_open(dir, &s);
    if (err != 0)
        return firc_strat_failed(no, err);
    size_t listed = dsy_files_list(names, &err);
    for (size_t i = 0; err == 0 && i < listed; i++) {
        struct stat st;
        if (firc_strat_path(path, firc_strat_files_dir(), names[i]) != 0 || lstat(path, &st) != 0)
            continue;
        firc_file_t *f = &out[(*n)++];
        *f = (firc_file_t){.size = (size_t)st.st_size, .at = (int64_t)st.st_mtime};
        memcpy(f->name, names[i], strlen(names[i]) + 1);
        err = find_users(s, i, f);
    }
    firc_strat_store_close();
    if (err != 0) {
        firc_files_free(out, *n);
        *n = 0;
        return firc_strat_failed(no, err);
    }
    return 200;
}

static int refuse_used(const firc_strat_store_t *s, size_t file, const char *name, firc_file_t *used,
                       firc_strat_no_t *no)
{
    if (find_users(s, file, used) != 0)
        return firc_strat_failed(no, ENOMEM);
    return used->n_users > 0 ? firc_strat_refuse(no, 409, FILE_USED, "", "file %s is used", name) : 204;
}

static size_t find_file(const char *name, size_t *n, int *err)
{
    const char *names[DSY_FILES_MAX];
    size_t i = 0;
    *n = dsy_files_list(names, err);
    while (i < *n && strcmp(names[i], name) != 0)
        i++;
    return i;
}

static int may_put(const firc_strat_store_t *s, const char *name, firc_file_t *used, firc_strat_no_t *no)
{
    const char *why;
    size_t n;
    int err;
    size_t i = find_file(name, &n, &err);
    if (err != 0)
        return firc_strat_failed(no, err);
    if (i == n)
        return n < DSY_FILES_MAX ? 204
                                 : firc_strat_refuse(no, 409, FILES_FULL, "", "over the limit of %d files", DSY_FILES_MAX);
    if (dsy_file_error(name, &why) != 0 || why != NULL)
        return 204;
    return refuse_used(s, i, name, used, no);
}

static int replace(const char *name, const uint8_t *data, size_t len)
{
    char tmp[FIRC_STRAT_PATH], dst[FIRC_STRAT_PATH];
    const char *dir = firc_strat_files_dir();
    if (firc_strat_paths(tmp, dst, dir, name) != 0)
        return ENAMETOOLONG;
    int err = firc_strat_make_dir(dir);
    if (err == 0)
        err = firc_strat_stage(tmp, data, len);
    if (err != 0)
        return err;
    if (rename(tmp, dst) != 0) {
        err = errno;
        unlink(tmp);
        return err;
    }
    firc_strat_sync_dir(dir);
    return 0;
}

int firc_files_put(const char *dir, const char *name, const uint8_t *data, size_t len, firc_file_t *used, bool *changed,
                   firc_strat_no_t *no)
{
    const firc_strat_store_t *s;
    firc_strat_plays_t was;
    char size[24];
    memset(used, 0, sizeof *used);
    memset(no, 0, sizeof *no);
    *changed = false;
    if (!dsy_file_name_ok(name))
        return firc_strat_refuse(no, 400, DSY_NO_NAME, name, "not a file name: %.80s", name);
    snprintf(size, sizeof size, "%zu", len);
    if (len == 0 || len > DSY_FILE_MAX)
        return firc_strat_refuse(no, 400, FILE_SIZE, size, "a file is 1 to %d bytes", DSY_FILE_MAX);
    if (dsy_file_shipped(name))
        return firc_strat_refuse(no, 409, FILE_SHIPPED, name, "%s ships with firc", name);
    int err = firc_strat_store_open(dir, &s);
    if (err != 0)
        return firc_strat_failed(no, err);
    firc_strat_plays(s, &was);
    int rc = may_put(s, name, used, no);
    firc_strat_store_close();
    if (rc == 204 && (err = replace(name, data, len)) != 0)
        rc = firc_strat_failed(no, err);
    if (rc == 204)
        *changed = firc_strat_plays_otherwise(dir, &was);
    return rc;
}

static int read_listed(const char *name, uint8_t **out, size_t *len, firc_strat_no_t *no)
{
    const char *why = NULL;
    size_t n;
    int err;
    size_t i = find_file(name, &n, &err);
    if (err != 0)
        return firc_strat_failed(no, err);
    if (i == n)
        return firc_strat_refuse(no, 404, FILE_GONE, "", "no file named %.80s", name);
    const struct dsy_named_blob *b = dsy_blob_find(name);
    if (b == NULL) {
        err = dsy_file_error(name, &why);
        return err != 0 ? firc_strat_failed(no, err)
                        : firc_strat_refuse(no, 404, FILE_GONE, "", "file %.80s cannot be used: %s", name,
                                            why != NULL ? why : "empty");
    }
    *out = malloc(b->n);
    if (*out == NULL)
        return firc_strat_failed(no, ENOMEM);
    memcpy(*out, b->b, b->n);
    *len = b->n;
    return 200;
}

int firc_files_read(const char *dir, const char *name, uint8_t **out, size_t *n, firc_strat_no_t *no)
{
    const firc_strat_store_t *s;
    *out = NULL;
    *n = 0;
    memset(no, 0, sizeof *no);
    int err = firc_strat_store_open(dir, &s);
    if (err != 0)
        return firc_strat_failed(no, err);
    int rc = read_listed(name, out, n, no);
    firc_strat_store_close();
    return rc;
}

static int remove_listed(const firc_strat_store_t *s, const char *name, firc_file_t *used, firc_strat_no_t *no)
{
    char path[FIRC_STRAT_PATH];
    size_t n;
    int err;
    size_t i = find_file(name, &n, &err);
    if (err != 0)
        return firc_strat_failed(no, err);
    if (i == n)
        return firc_strat_refuse(no, 404, FILE_GONE, "", "no file named %.80s", name);
    int rc = refuse_used(s, i, name, used, no);
    if (rc != 204)
        return rc;
    if (firc_strat_path(path, firc_strat_files_dir(), name) != 0)
        return firc_strat_failed(no, ENAMETOOLONG);
    if (unlink(path) != 0)
        return firc_strat_failed(no, errno);
    firc_strat_sync_dir(firc_strat_files_dir());
    return 204;
}

int firc_files_remove(const char *dir, const char *name, firc_file_t *used, bool *changed, firc_strat_no_t *no)
{
    const firc_strat_store_t *s;
    firc_strat_plays_t was;
    memset(used, 0, sizeof *used);
    memset(no, 0, sizeof *no);
    *changed = false;
    int err = firc_strat_store_open(dir, &s);
    if (err != 0)
        return firc_strat_failed(no, err);
    firc_strat_plays(s, &was);
    int rc = remove_listed(s, name, used, no);
    firc_strat_store_close();
    if (rc == 204)
        *changed = firc_strat_plays_otherwise(dir, &was);
    return rc;
}
