#include "firc/tstrat.h"

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "dsyuser.h"
#include "firc/paths.h"
#include "firc/tunproto.h"

#define NAME_RULE DSY_USER_NAME_RULE
#define NOMEM_WHY "out of memory"
#define PATH_CAP 4096
#define NAME_MAX_BYTES 255

const char *firc_strat_dir(void)
{
    const char *p = getenv("FIRC_STRATEGIES_DIR");
    return p != NULL && p[0] != 0 ? p : FIRC_STRATEGIES_DIR;
}

static void say(char *why, size_t cap, const char *msg)
{
    if (why != NULL && cap > 0)
        snprintf(why, cap, "%s", msg);
}

static void say_with(char *why, size_t cap, const char *head, const char *arg)
{
    if (why != NULL && cap > 0)
        snprintf(why, cap, "%s%s", head, arg);
}

static void say_errno(char *why, size_t cap, int err)
{
    say(why, cap, strerror(err));
}

static char *profile_text(const struct dsy_profile *p)
{
    char buf[1100];
    size_t len = 0;
    buf[0] = 0;
    for (int i = 0; i < p->nstages && i < 2; i++) {
        size_t n;
        if (i)
            buf[len++] = '\n';
        n = dsy_stage_canon(&p->stage[i], buf + len, sizeof buf - len);
        len += n;
    }
    return strdup(buf);
}

static int put_builtin(firc_strat_t *r, const char *id, int kind, const struct dsy_profile *p)
{
    memset(r, 0, sizeof *r);
    snprintf(r->id, sizeof r->id, "%s", id);
    r->kind = kind;
    r->text = p != NULL ? profile_text(p) : strdup("");
    return r->text != NULL ? 0 : -1;
}

static int builtins(firc_strat_t *out, size_t cap, size_t *n)
{
    char id[48];
    if (*n >= cap)
        return E2BIG;
    if (put_builtin(&out[*n], "none", FIRC_STRAT_NONE, NULL))
        return ENOMEM;
    (*n)++;
    for (int k = 1; k <= DSY_BUILTIN_N; k++) {
        struct dsy_profile g;
        if (dsy_golden(k, &g))
            continue;
        if (*n >= cap)
            return E2BIG;
        dsy_builtin_label(k, id, sizeof id);
        if (put_builtin(&out[*n], id, k > DSY_GOLDEN_N ? FIRC_STRAT_SILVER : FIRC_STRAT_GOLDEN, &g))
            return ENOMEM;
        (*n)++;
    }
    for (int k = 1; k <= FIRC_DSY_QUIC_N; k++) {
        if (*n >= cap)
            return E2BIG;
        snprintf(id, sizeof id, "quic:%d", k);
        if (put_builtin(&out[*n], id, FIRC_STRAT_QUIC, NULL))
            return ENOMEM;
        (*n)++;
    }
    return 0;
}

static int list_files(firc_strat_t *out, size_t cap, size_t *n, const struct dsy_user *users,
                      struct dsy_user_files *files)
{
    for (size_t i = 0; i < files->n; i++) {
        struct dsy_user_file *f = &files->v[i];
        if (*n >= cap)
            return E2BIG;
        firc_strat_t *r = &out[*n];
        memset(r, 0, sizeof *r);
        r->kind = FIRC_STRAT_USER;
        snprintf(r->name, sizeof r->name, "%s", f->name);
        if (firc_dsy_user_name_ok(f->name))
            snprintf(r->id, sizeof r->id, "user:%.32s", f->name);
        snprintf(r->error, sizeof r->error, "%s", f->why);
        if (f->index >= 0)
            snprintf(r->note, sizeof r->note, "%s", users[f->index].note);
        r->text = f->text != NULL ? f->text : strdup("");
        f->text = NULL;
        if (r->text == NULL)
            return ENOMEM;
        (*n)++;
    }
    return 0;
}

void firc_strat_free(firc_strat_t *rows, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        free(rows[i].text);
        rows[i].text = NULL;
    }
}

int firc_strat_list(const char *dir, firc_strat_t *out, size_t cap, size_t *n)
{
    char (*names)[33] = malloc(DSY_USER_MAX * sizeof *names);
    struct dsy_user *users = malloc(DSY_USER_MAX * sizeof *users);
    struct dsy_user_files files = {0};
    int rc = ENOMEM;
    *n = 0;
    if (names != NULL && users != NULL) {
        rc = builtins(out, cap, n);
        if (rc == 0) {
            if (dsy_user_scan_files(dir, names, users, DSY_USER_MAX, &files) == (size_t)-1)
                rc = ENOMEM;
            else if (files.err != 0 && files.err != ENOENT)
                rc = files.err;
            else
                rc = list_files(out, cap, n, users, &files);
        }
    }
    if (rc != 0) {
        firc_strat_free(out, *n);
        *n = 0;
    }
    dsy_user_files_free(&files);
    free(names);
    free(users);
    return rc;
}

static int path_of(char *path, const char *dir, const char *name)
{
    int n = snprintf(path, PATH_CAP, "%s/%s", dir, name);
    return n < 0 || n >= PATH_CAP ? -1 : 0;
}

static int check_unique(const char *dir, const char *name, const struct dsy_user *u, char *why, size_t cap)
{
    char path[PATH_CAP];
    char (*names)[33];
    struct dsy_user *users;
    struct stat st;
    size_t nvalid;
    int rc = 201;
    if (path_of(path, dir, name)) {
        say(why, cap, "path too long");
        return 500;
    }
    if (lstat(path, &st) == 0) {
        say_with(why, cap, "a strategy already exists: ", name);
        return 409;
    }
    for (int k = 1; k <= DSY_BUILTIN_N; k++) {
        struct dsy_profile g;
        if (!dsy_golden(k, &g) && dsy_profile_ident(&g) == u->ident) {
            char id[24];
            dsy_builtin_label(k, id, sizeof id);
            say_with(why, cap, "same strategy as ", id);
            return 409;
        }
    }
    names = malloc(DSY_USER_MAX * sizeof *names);
    users = malloc(DSY_USER_MAX * sizeof *users);
    if (names == NULL || users == NULL) {
        say(why, cap, NOMEM_WHY);
        rc = 500;
    } else {
        nvalid = dsy_user_scan(dir, names, users, DSY_USER_MAX);
        if (nvalid == (size_t)-1) {
            if (errno == ENOMEM)
                say(why, cap, NOMEM_WHY);
            else
                say_errno(why, cap, errno);
            rc = 500;
        }
        for (size_t i = 0; rc == 201 && i < nvalid; i++) {
            if (users[i].ident == u->ident) {
                char id[40];
                snprintf(id, sizeof id, "user:%s", names[i]);
                say_with(why, cap, "same strategy as ", id);
                rc = 409;
            }
        }
        if (rc == 201 && nvalid >= DSY_USER_MAX) {
            if (why != NULL && cap > 0)
                snprintf(why, cap, DSY_USER_LIMIT_FMT, DSY_USER_MAX);
            rc = 409;
        }
    }
    free(names);
    free(users);
    return rc;
}

static int write_all(int fd, const char *s, size_t len)
{
    while (len) {
        ssize_t w = write(fd, s, len);
        if (w < 0)
            return -1;
        s += w;
        len -= (size_t)w;
    }
    return 0;
}

static int sync_dir(const char *dir)
{
    int fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    int rc;
    if (fd < 0)
        return -1;
    rc = fsync(fd);
    close(fd);
    return rc;
}

static int publish(const char *tmp, const char *dst, const char *name, char *why, size_t cap)
{
    if (link(tmp, dst) != 0) {
        int err = errno;
        unlink(tmp);
        if (err == EEXIST) {
            say_with(why, cap, "a strategy already exists: ", name);
            return 409;
        }
        say_errno(why, cap, err);
        return 500;
    }
    unlink(tmp);
    return 201;
}

static int store(const char *dir, const char *name, const char *text, char *why, size_t cap)
{
    char tmp[PATH_CAP], dst[PATH_CAP], leaf[48];
    int fd, rc;
    if (mkdir(dir, 0755) == 0)
        (void)chmod(dir, 0755);
    else if (errno != EEXIST) {
        say_errno(why, cap, errno);
        return 500;
    }
    snprintf(leaf, sizeof leaf, ".%s.tmp", name);
    if (path_of(tmp, dir, leaf) || path_of(dst, dir, name)) {
        say(why, cap, "path too long");
        return 500;
    }
    if (unlink(tmp) != 0 && errno != ENOENT) {
        say_errno(why, cap, errno);
        return 500;
    }
    fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0) {
        say_errno(why, cap, errno);
        return 500;
    }
    if (fchmod(fd, 0644) || write_all(fd, text, strlen(text)) || fsync(fd)) {
        say_errno(why, cap, errno);
        close(fd);
        unlink(tmp);
        return 500;
    }
    if (close(fd)) {
        say_errno(why, cap, errno);
        unlink(tmp);
        return 500;
    }
    rc = publish(tmp, dst, name, why, cap);
    if (rc == 201)
        (void)sync_dir(dir);
    return rc;
}

int firc_strat_add(const char *dir, const char *name, const char *text, char *why, size_t cap)
{
    struct dsy_user u;
    int r, rc;
    say(why, cap, "");
    if (!firc_dsy_user_name_ok(name)) {
        say(why, cap, NAME_RULE);
        return 400;
    }
    if (strlen(text) > DSY_USER_TEXT_MAX) {
        say(why, cap, "text over the limit of 16384 bytes");
        return 400;
    }
    r = dsy_user_parse(text, &u);
    if (r == -2) {
        say(why, cap, NOMEM_WHY);
        return 500;
    }
    if (r) {
        say(why, cap, u.why);
        return 400;
    }
    rc = check_unique(dir, name, &u, why, cap);
    if (rc != 201)
        return rc;
    return store(dir, name, text, why, cap);
}

static int removable_odd_name(const char *dir, const char *name, char *path, char *why, size_t cap)
{
    struct stat st;
    if (name == NULL || name[0] == 0 || name[0] == '.' || strchr(name, '/') != NULL ||
        strlen(name) > NAME_MAX_BYTES) {
        say(why, cap, NAME_RULE);
        return 400;
    }
    if (path_of(path, dir, name)) {
        say(why, cap, "path too long");
        return 500;
    }
    if (lstat(path, &st) != 0) {
        if (errno == ENOENT || errno == ENOTDIR) {
            say_with(why, cap, "no strategy named ", name);
            return 404;
        }
        say_errno(why, cap, errno);
        return 500;
    }
    if (!S_ISREG(st.st_mode) && !S_ISLNK(st.st_mode)) {
        say(why, cap, "not a regular file");
        return 400;
    }
    return 0;
}

int firc_strat_remove(const char *dir, const char *name, char *why, size_t cap)
{
    char path[PATH_CAP];
    say(why, cap, "");
    if (firc_dsy_user_name_ok(name)) {
        if (path_of(path, dir, name)) {
            say(why, cap, "path too long");
            return 500;
        }
    } else {
        int rc = removable_odd_name(dir, name, path, why, cap);
        if (rc)
            return rc;
    }
    if (unlink(path) == 0)
        return 204;
    if (errno == ENOENT || errno == ENOTDIR) {
        say_with(why, cap, "no strategy named ", name);
        return 404;
    }
    if (errno == EISDIR) {
        say(why, cap, "not a regular file");
        return 400;
    }
    say_errno(why, cap, errno);
    return 500;
}

int firc_strat_users(const char *dir, firc_strat_name_t **out, size_t *n)
{
    firc_strat_name_t *names = malloc(DSY_USER_MAX * sizeof *names);
    size_t got = names != NULL ? dsy_user_scan(dir, names, NULL, DSY_USER_MAX) : (size_t)-1;
    int err = got != (size_t)-1 ? 0 : names != NULL ? errno : ENOMEM;
    *out = NULL;
    *n = 0;
    if (err != 0 || got == 0) {
        free(names);
        return err;
    }
    *out = names;
    *n = got;
    return 0;
}

bool firc_strat_known(const char *id, bool quic, firc_strat_name_t *users, size_t n)
{
    if (!firc_dsy_strategy_ok(id, quic))
        return false;
    if (strncmp(id, "user:", 5) != 0)
        return true;
    for (size_t i = 0; i < n; i++)
        if (strcmp(users[i], id + 5) == 0)
            return true;
    return false;
}

int firc_strat_resolve(const char *dir, const char *id, bool quic, bool *found)
{
    size_t n = 0;
    firc_strat_name_t *users = NULL;
    int err = firc_dsy_strategy_ok(id, quic) && strncmp(id, "user:", 5) == 0 ? firc_strat_users(dir, &users, &n) : 0;
    *found = err == 0 && firc_strat_known(id, quic, users, n);
    free(users);
    return err;
}
