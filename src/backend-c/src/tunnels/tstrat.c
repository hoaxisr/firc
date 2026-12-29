#include "firc/tstrat.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "dsyblob.h"
#include "dsyuser.h"
#include "firc/paths.h"
#include "firc/tunproto.h"

#define NAME_MAX_BYTES 255
#define KEEP_ROWS 64
#define KEEP_AGE_S 3
#define BUILT_N (DSY_BUILTIN_N + 1)

const char *firc_strat_dir(void)
{
    const char *p = getenv("FIRC_STRATEGIES_DIR");
    return p != NULL && p[0] != 0 ? p : FIRC_STRATEGIES_DIR;
}

const char *firc_strat_files_dir(void)
{
    const char *p = getenv("FIRC_STRATEGY_FILES_DIR");
    return p != NULL && p[0] != 0 ? p : FIRC_STRATEGY_FILES_DIR;
}

int firc_strat_path(char path[FIRC_STRAT_PATH], const char *dir, const char *name)
{
    int n = snprintf(path, FIRC_STRAT_PATH, "%s/%s", dir, name);
    return n < 0 || n >= FIRC_STRAT_PATH ? -1 : 0;
}

int firc_strat_paths(char tmp[FIRC_STRAT_PATH], char dst[FIRC_STRAT_PATH], const char *dir, const char *name)
{
    int n = snprintf(tmp, FIRC_STRAT_PATH, "%s/.%s.tmp", dir, name);
    return n < 0 || n >= FIRC_STRAT_PATH ? -1 : firc_strat_path(dst, dir, name);
}

int firc_strat_refuse(firc_strat_no_t *no, int status, struct dsy_code code, const char *arg, const char *fmt, ...)
{
    const struct dsy_say to = {.why = no->why,
                               .code = no->code,
                               .arg = no->arg,
                               .why_cap = sizeof no->why,
                               .code_cap = sizeof no->code,
                               .arg_cap = sizeof no->arg};
    char why[sizeof no->why];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(why, sizeof why, fmt, ap);
    va_end(ap);
    dsy_refuse(code, dsy_about(&to, "%s", arg), "%s", why);
    return status;
}

int firc_strat_failed(firc_strat_no_t *no, int err)
{
    if (err == ENOMEM)
        return firc_strat_refuse(no, 500, DSY_NO_OTHER, "", "out of memory");
    return firc_strat_refuse(no, 500, DSY_NO_IO, "", "%s", strerror(err));
}

static int refuse_taken(firc_strat_no_t *no, const char *name)
{
    return firc_strat_refuse(no, 409, (struct dsy_code){"taken"}, name, "a strategy already exists: %s", name);
}

static char *profile_text(const struct dsy_profile *p)
{
    size_t cap = dsy_profile_canon(p, NULL, 0) + 1;
    char *text = malloc(cap);
    if (text != NULL)
        dsy_profile_canon(p, text, cap);
    return text;
}

static int keep_parts(firc_strat_t *r, const struct dsy_part *parts, size_t n)
{
    r->parts = malloc((n + 1) * sizeof *r->parts);
    if (r->parts == NULL)
        return -1;
    memcpy(r->parts, parts, n * sizeof *r->parts);
    r->n_parts = n;
    return 0;
}

static int put_parts(firc_strat_t *r, const struct dsy_profile *p)
{
    struct dsy_part parts[DSY_PARTS_MAX] = {0};
    return keep_parts(r, parts, (size_t)dsy_describe(p, parts, DSY_PARTS_MAX));
}

static int put_builtin(firc_strat_t *r, const char *id, int kind, const struct dsy_profile *p)
{
    memset(r, 0, sizeof *r);
    snprintf(r->id, sizeof r->id, "%s", id);
    r->kind = kind;
    r->text = p != NULL ? profile_text(p) : strdup("");
    return r->text != NULL && (p == NULL || put_parts(r, p) == 0) ? 0 : -1;
}

static int builtins(firc_strat_t *out, size_t cap, size_t *n)
{
    char id[48];
    if (*n >= cap)
        return E2BIG;
    if (put_builtin(&out[(*n)++], "none", FIRC_STRAT_NONE, NULL))
        return ENOMEM;
    for (int k = 1; k <= DSY_BUILTIN_N; k++) {
        struct dsy_profile g;
        if (dsy_golden(k, &g))
            continue;
        if (*n >= cap)
            return E2BIG;
        dsy_builtin_label(k, id, sizeof id);
        if (put_builtin(&out[(*n)++], id, k > DSY_GOLDEN_N ? FIRC_STRAT_SILVER : FIRC_STRAT_GOLDEN, &g))
            return ENOMEM;
    }
    for (int k = 1; k <= FIRC_DSY_QUIC_N; k++) {
        if (*n >= cap)
            return E2BIG;
        snprintf(id, sizeof id, "quic:%d", k);
        struct dsy_part parts[DSY_PARTS_MAX] = {0};
        struct dsy_qprofile q;
        firc_strat_t *r = &out[(*n)++];
        const struct dsy_profile *whole = dsy_qbuiltin(k);
        if (put_builtin(r, id, FIRC_STRAT_QUIC, NULL) || (whole == NULL && dsy_qgolden(k, &q)) ||
            (whole != NULL ? put_parts(r, whole)
                           : keep_parts(r, parts, (size_t)dsy_qdescribe(&q, parts, DSY_PARTS_MAX))))
            return ENOMEM;
    }
    return 0;
}

typedef struct {
    uint64_t sum;
    size_t n;
    int64_t newest;
} stamp_t;

static struct {
    firc_strat_store_t s;
    stamp_t stamp;
    bool kept;
} last;

void firc_strat_store_drop(void)
{
    dsy_user_files_free(&last.s.rows);
    free(last.s.names);
    free(last.s.users);
    memset(&last, 0, sizeof last);
}

void firc_strat_store_close(void)
{
    if (!last.kept)
        firc_strat_store_drop();
}

void firc_strat_end(void)
{
    firc_strat_store_drop();
    dsy_files_from(NULL);
}

static uint64_t mix(uint64_t h, uint8_t b)
{
    return (h ^ b) * UINT64_C(0x100000001b3);
}

static uint64_t mix_number(uint64_t h, int64_t v)
{
    for (int shift = 0; shift < 64; shift += 8)
        h = mix(h, (uint8_t)((uint64_t)v >> shift));
    return h;
}

static uint64_t mix_name(uint64_t h, const char *name)
{
    for (; *name != '\0'; name++)
        h = mix(h, (uint8_t)*name);
    return h;
}

static bool is_file_of_ours(const char *name)
{
    return dsy_file_name_ok(name) && !dsy_file_shipped(name);
}

static bool is_visible(const char *name)
{
    return name[0] != '.';
}

static void add_stat(stamp_t *out, uint64_t seed, const struct stat *st, const char *name)
{
    const int64_t v[] = {(int64_t)st->st_dev,         (int64_t)st->st_ino,         (int64_t)st->st_mode,
                         (int64_t)st->st_size,        (int64_t)st->st_mtim.tv_sec, (int64_t)st->st_mtim.tv_nsec,
                         (int64_t)st->st_ctim.tv_sec, (int64_t)st->st_ctim.tv_nsec};
    uint64_t h = seed;
    for (size_t i = 0; i < sizeof v / sizeof v[0]; i++)
        h = mix_number(h, v[i]);
    out->sum += mix_name(h, name);
    out->n++;
    if (out->newest < (int64_t)st->st_ctim.tv_sec)
        out->newest = (int64_t)st->st_ctim.tv_sec;
}

static bool stamp_dir(const char *dir, bool (*counts)(const char *name), uint64_t seed, stamp_t *out)
{
    DIR *d = opendir(dir);
    if (d == NULL)
        return errno == ENOENT;
    const struct dirent *e;
    struct stat st;
    bool ok = fstat(dirfd(d), &st) == 0;
    if (ok)
        add_stat(out, seed, &st, "");
    while (ok && (errno = 0, e = readdir(d)) != NULL) {
        if (!counts(e->d_name))
            continue;
        ok = fstatat(dirfd(d), e->d_name, &st, AT_SYMLINK_NOFOLLOW) == 0;
        if (!ok)
            break;
        add_stat(out, seed, &st, e->d_name);
    }
    ok = ok && errno == 0;
    closedir(d);
    return ok;
}

static bool stamp_of(const char *dir, const char *files, stamp_t *out)
{
    memset(out, 0, sizeof *out);
    return stamp_dir(dir, is_visible, UINT64_C(0xcbf29ce484222325), out) &&
           stamp_dir(files, is_file_of_ours, UINT64_C(0x84222325cbf29ce4), out);
}

uint64_t firc_strat_stamp(void)
{
    stamp_t now;
    (void)stamp_of(firc_strat_dir(), firc_strat_files_dir(), &now);
    return now.sum;
}

static bool is_kept(const char *dir, const char *files)
{
    stamp_t now;
    return last.kept && !dsy_files_failed() && stamp_of(dir, files, &now) && now.sum == last.stamp.sum &&
           now.n == last.stamp.n;
}

static bool may_keep(int64_t since)
{
    if (last.s.rows.n > KEEP_ROWS || dsy_files_failed() || since - last.stamp.newest < KEEP_AGE_S)
        return false;
    for (size_t i = 0; i < last.s.rows.n; i++)
        if (last.s.rows.v[i].err != 0)
            return false;
    return true;
}

static int scan(const char *dir, firc_strat_store_t *s)
{
    dsy_files_from(firc_strat_files_dir());
    s->names = malloc(DSY_USER_MAX * sizeof *s->names);
    s->users = malloc(DSY_USER_MAX * sizeof *s->users);
    if (s->names == NULL || s->users == NULL)
        return ENOMEM;
    s->n = dsy_user_scan_files(dir, s->names, s->users, DSY_USER_MAX, &s->rows);
    if (s->n == (size_t)-1)
        return ENOMEM;
    return s->rows.err == ENOENT ? 0 : s->rows.err;
}

int firc_strat_store_open(const char *dir, const firc_strat_store_t **out)
{
    const char *files = firc_strat_files_dir();
    struct timespec now = {0};
    *out = &last.s;
    if (is_kept(dir, files))
        return 0;
    firc_strat_store_drop();
    (void)clock_gettime(CLOCK_REALTIME, &now);
    last.kept = stamp_of(dir, files, &last.stamp);
    int err = scan(dir, &last.s);
    if (err != 0) {
        firc_strat_store_drop();
        return err;
    }
    last.kept = last.kept && may_keep((int64_t)now.tv_sec);
    return 0;
}

void firc_strat_plays(const firc_strat_store_t *s, firc_strat_plays_t *out)
{
    memset(out, 0, sizeof *out);
    out->n = s->n;
    for (size_t i = 0; i < s->n; i++) {
        memcpy(out->names[i], s->names[i], sizeof out->names[i]);
        out->idents[i] = s->users[i].ident;
    }
}

bool firc_strat_plays_otherwise(const char *dir, const firc_strat_plays_t *was)
{
    const firc_strat_store_t *s;
    firc_strat_store_drop();
    if (firc_strat_store_open(dir, &s) != 0)
        return true;
    bool other = s->n != was->n;
    for (size_t i = 0; !other && i < s->n; i++)
        other = strcmp(s->names[i], was->names[i]) != 0 || s->users[i].ident != was->idents[i];
    firc_strat_store_close();
    return other;
}

static const struct dsy_user_file *row_of(const firc_strat_store_t *s, const char *name)
{
    for (size_t i = 0; i < s->rows.n; i++)
        if (strcmp(s->rows.v[i].name, name) == 0)
            return &s->rows.v[i];
    return NULL;
}

static void builtin_idents(uint64_t out[BUILT_N])
{
    for (int k = 1; k <= DSY_BUILTIN_N; k++) {
        struct dsy_profile g;
        out[k - 1] = dsy_golden(k, &g) ? 0 : dsy_profile_ident(&g);
    }
    out[DSY_BUILTIN_N] = dsy_profile_ident(dsy_qbuiltin(FIRC_DSY_QUIC_N));
}

static bool same_as(const firc_strat_store_t *s, const uint64_t built[BUILT_N], uint64_t ident, char *id, size_t cap)
{
    for (int k = 1; k <= DSY_BUILTIN_N; k++) {
        if (built[k - 1] == ident) {
            dsy_builtin_label(k, id, cap);
            return true;
        }
    }
    if (built[DSY_BUILTIN_N] == ident) {
        snprintf(id, cap, "quic:%d", FIRC_DSY_QUIC_N);
        return true;
    }
    for (size_t i = 0; i < s->n; i++) {
        if (s->users[i].ident == ident) {
            snprintf(id, cap, "user:%s", s->names[i]);
            return true;
        }
    }
    return false;
}

static int list_files(firc_strat_t *out, size_t cap, size_t *n, const firc_strat_store_t *s)
{
    for (size_t i = 0; i < s->rows.n; i++) {
        const struct dsy_user_file *f = &s->rows.v[i];
        if (*n >= cap)
            return E2BIG;
        firc_strat_t *r = &out[(*n)++];
        memset(r, 0, sizeof *r);
        r->kind = FIRC_STRAT_USER;
        r->quic = f->proto == DSY_QUIC;
        snprintf(r->name, sizeof r->name, "%s", f->name);
        snprintf(r->error, sizeof r->error, "%s", f->why);
        snprintf(r->code, sizeof r->code, "%s", f->code);
        if (firc_dsy_user_name_ok(f->name)) {
            snprintf(r->id, sizeof r->id, "user:%.32s", f->name);
            snprintf(r->arg, sizeof r->arg, "%s", f->arg);
        } else {
            memcpy(r->arg, r->name, sizeof r->arg);
        }
        r->text = strdup(f->text != NULL ? f->text : "");
        if (r->text == NULL)
            return ENOMEM;
        if (f->index >= 0) {
            memcpy(r->notes, s->users[f->index].notes, sizeof r->notes);
            if (put_parts(r, &s->users[f->index].prof))
                return ENOMEM;
        }
    }
    return 0;
}

void firc_strat_free(firc_strat_t *rows, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        free(rows[i].text);
        free(rows[i].parts);
        rows[i].text = NULL;
        rows[i].parts = NULL;
    }
}

int firc_strat_list(const char *dir, firc_strat_t *out, size_t cap, size_t *n)
{
    const firc_strat_store_t *s;
    *n = 0;
    int rc = firc_strat_store_open(dir, &s);
    if (rc != 0)
        return rc;
    rc = builtins(out, cap, n);
    if (rc == 0)
        rc = list_files(out, cap, n, s);
    if (rc != 0) {
        firc_strat_free(out, *n);
        *n = 0;
    }
    firc_strat_store_close();
    return rc;
}

static void propose_name(const firc_strat_store_t *s, int *k, char *name, size_t cap)
{
    do {
        snprintf(name, cap, "strategy-%d", ++*k);
    } while (row_of(s, name) != NULL);
}

static void tell_file(const struct dsy_profile *p, firc_strat_about_t *a)
{
    for (int i = 0; i < p->nstages; i++) {
        const struct dsy_stage *st = &p->stage[i];
        const char *const names[] = {st->blob, st->pattern, st->fill};
        for (size_t k = 0; k < sizeof names / sizeof *names; k++) {
            char path[FIRC_STRAT_PATH];
            struct stat sb;
            if (!dsy_file_name_ok(names[k]) || dsy_file_shipped(names[k]) ||
                firc_strat_path(path, firc_strat_files_dir(), names[k]) || lstat(path, &sb) != 0)
                continue;
            snprintf(a->file, sizeof a->file, "%s", names[k]);
            a->at = (int64_t)sb.st_mtime;
            return;
        }
    }
}

static size_t quic_of(const firc_strat_store_t *s)
{
    size_t n = 0;
    for (size_t i = 0; i < s->n; i++)
        n += s->users[i].prof.proto == DSY_QUIC;
    return n;
}

static int parse_all(const firc_strat_store_t *s, const char *text, firc_strat_found_t *out, firc_strat_no_t *no)
{
    uint64_t built[BUILT_N];
    int k = 0;
    out->v = malloc(DSY_SPLIT_MAX * sizeof *out->v);
    out->about = calloc(DSY_SPLIT_MAX, sizeof *out->about);
    if (out->v == NULL || out->about == NULL)
        return firc_strat_failed(no, ENOMEM);
    int r = dsy_user_split(text, out->v, DSY_SPLIT_MAX, &out->n);
    if (r == -2)
        return firc_strat_failed(no, ENOMEM);
    if (r != 0) {
        const struct dsy_user *u = &out->v[0].u;
        return firc_strat_refuse(no, 400, (struct dsy_code){u->code}, u->arg, "%s", u->why);
    }
    builtin_idents(built);
    out->free = DSY_USER_MAX - s->n;
    out->free_quic = DSY_USER_QUIC_MAX - quic_of(s);
    if (out->free_quic > out->free)
        out->free_quic = out->free;
    for (size_t i = 0; i < out->n; i++) {
        firc_strat_about_t *a = &out->about[i];
        propose_name(s, &k, a->name, sizeof a->name);
        if (out->v[i].state == DSY_CAND_OK) {
            same_as(s, built, out->v[i].u.ident, a->same, sizeof a->same);
            tell_file(&out->v[i].u.prof, a);
        }
    }
    return 200;
}

int firc_strat_parse(const char *dir, const char *text, firc_strat_found_t *out, firc_strat_no_t *no)
{
    const firc_strat_store_t *s;
    memset(out, 0, sizeof *out);
    memset(no, 0, sizeof *no);
    int err = firc_strat_store_open(dir, &s);
    if (err != 0)
        return firc_strat_failed(no, err);
    int rc = parse_all(s, text, out, no);
    if (rc != 200)
        firc_strat_found_free(out);
    firc_strat_store_close();
    return rc;
}

int firc_strat_about(const char *dir, const uint64_t *idents, size_t n, firc_strat_about_t *out)
{
    const firc_strat_store_t *s;
    uint64_t built[BUILT_N];
    int k = 0, err = firc_strat_store_open(dir, &s);
    if (err != 0)
        return err;
    builtin_idents(built);
    memset(out, 0, n * sizeof *out);
    for (size_t i = 0; i < n; i++)
        if (!same_as(s, built, idents[i], out[i].same, sizeof out[i].same))
            propose_name(s, &k, out[i].name, sizeof out[i].name);
    firc_strat_store_close();
    return 0;
}

void firc_strat_found_free(firc_strat_found_t *f)
{
    if (f->v != NULL)
        dsy_cand_free(f->v, f->n);
    free(f->v);
    free(f->about);
    memset(f, 0, sizeof *f);
}

static int judge(const firc_strat_store_t *s, const uint64_t built[BUILT_N], const firc_strat_new_t *v, size_t at,
                 uint64_t *idents, size_t *quic, firc_strat_no_t *no)
{
    struct dsy_user u;
    char same[40];
    no->at = at;
    if (!firc_dsy_user_name_ok(v[at].name))
        return firc_strat_refuse(no, 400, DSY_NO_NAME, v[at].name, "%s", DSY_USER_NAME_RULE);
    int r = strlen(v[at].text) > DSY_USER_TEXT_MAX ? 1 : dsy_user_parse(v[at].text, &u);
    if (r == 1)
        return firc_strat_refuse(no, 400, DSY_NO_TEXT, "16384", "text over the limit of %d bytes", DSY_USER_TEXT_MAX);
    if (r == -2)
        return firc_strat_failed(no, ENOMEM);
    if (r != 0)
        return firc_strat_refuse(no, strcmp(u.code, DSY_NO_IO.name) == 0 ? 500 : 400, (struct dsy_code){u.code}, u.arg,
                                 "%s", u.why);
    bool taken = row_of(s, v[at].name) != NULL;
    bool twin = same_as(s, built, u.ident, same, sizeof same);
    for (size_t i = 0; i < at; i++) {
        taken = taken || strcmp(v[i].name, v[at].name) == 0;
        if (!twin && idents[i] == u.ident) {
            snprintf(same, sizeof same, "user:%s", v[i].name);
            twin = true;
        }
    }
    if (taken)
        return refuse_taken(no, v[at].name);
    if (twin)
        return firc_strat_refuse(no, 409, DSY_NO_SAME, same, "same strategy as %s", same);
    idents[at] = u.ident;
    *quic += u.prof.proto == DSY_QUIC;
    return 201;
}

static int judge_all(const firc_strat_store_t *s, const firc_strat_new_t *v, size_t n, firc_strat_no_t *no)
{
    uint64_t built[BUILT_N], idents[DSY_USER_MAX] = {0};
    int rc = 201;
    if (s->n + n > DSY_USER_MAX) {
        char over[24];
        snprintf(over, sizeof over, "%zu", s->n + n - DSY_USER_MAX);
        return firc_strat_refuse(no, 409, DSY_NO_ROOM, over, "%s over the limit of %d", over, DSY_USER_MAX);
    }
    builtin_idents(built);
    size_t quic = 0, had = quic_of(s);
    for (size_t i = 0; rc == 201 && i < n; i++)
        rc = judge(s, built, v, i, idents, &quic, no);
    if (rc != 201 || quic == 0 || had + quic <= DSY_USER_QUIC_MAX)
        return rc;
    char over[24];
    snprintf(over, sizeof over, "%zu", had + quic - DSY_USER_QUIC_MAX);
    no->at = n;
    return firc_strat_refuse(no, 409, DSY_NO_QUIC_ROOM, over, "%s over the limit of %d for quic", over, DSY_USER_QUIC_MAX);
}

static int write_all(int fd, const uint8_t *s, size_t len)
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

void firc_strat_sync_dir(const char *dir)
{
    int fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0)
        return;
    (void)fsync(fd);
    close(fd);
}

int firc_strat_stage(const char *tmp, const void *data, size_t len)
{
    if (unlink(tmp) != 0 && errno != ENOENT)
        return errno;
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0)
        return errno;
    int err = fchmod(fd, 0644) || write_all(fd, data, len) || fsync(fd) ? errno : 0;
    if (close(fd) && err == 0)
        err = errno;
    if (err != 0)
        unlink(tmp);
    return err;
}

static void sweep(const char *dir)
{
    DIR *d = opendir(dir);
    const struct dirent *e;
    while (d != NULL && (e = readdir(d)) != NULL) {
        size_t len = strlen(e->d_name);
        if (len > 5 && e->d_name[0] == '.' && strcmp(e->d_name + len - 4, ".tmp") == 0)
            (void)unlinkat(dirfd(d), e->d_name, 0);
    }
    if (d != NULL)
        closedir(d);
}

int firc_strat_make_dir(const char *dir)
{
    if (mkdir(dir, 0755) == 0) {
        (void)chmod(dir, 0755);
        return 0;
    }
    if (errno != EEXIST)
        return errno;
    sweep(dir);
    return 0;
}

static int store(const char *dir, const firc_strat_new_t *v, size_t n, firc_strat_no_t *no)
{
    char tmp[FIRC_STRAT_PATH], dst[FIRC_STRAT_PATH];
    size_t staged = 0, linked = 0;
    no->at = n;
    int err = firc_strat_make_dir(dir);
    for (; err == 0 && staged < n; staged += err == 0) {
        no->at = staged;
        err = firc_strat_paths(tmp, dst, dir, v[staged].name)
                  ? ENAMETOOLONG
                  : firc_strat_stage(tmp, v[staged].text, strlen(v[staged].text));
    }
    for (; err == 0 && linked < n; linked += err == 0) {
        no->at = linked;
        (void)firc_strat_paths(tmp, dst, dir, v[linked].name);
        err = link(tmp, dst) != 0 ? errno : 0;
    }
    for (size_t i = 0; i < staged; i++) {
        (void)firc_strat_paths(tmp, dst, dir, v[i].name);
        unlink(tmp);
        if (err != 0 && i < linked)
            unlink(dst);
    }
    if (linked > 0)
        firc_strat_sync_dir(dir);
    if (err == EEXIST)
        return refuse_taken(no, v[no->at].name);
    return err != 0 ? firc_strat_failed(no, err) : 201;
}

int firc_strat_add_all(const char *dir, const firc_strat_new_t *v, size_t n, firc_strat_no_t *no)
{
    const firc_strat_store_t *s;
    size_t bytes = 0;
    memset(no, 0, sizeof *no);
    no->at = n;
    for (size_t i = 0; i < n; i++)
        bytes += strlen(v[i].text);
    if (bytes > FIRC_STRAT_ADD_MAX)
        return firc_strat_refuse(no, 400, DSY_NO_TEXT, "524288", "the texts are over 524288 bytes together");
    int err = firc_strat_store_open(dir, &s);
    if (err != 0)
        return firc_strat_failed(no, err);
    int rc = judge_all(s, v, n, no);
    firc_strat_store_close();
    if (rc == 201)
        rc = store(dir, v, n, no);
    firc_strat_store_drop();
    return rc;
}

static int order_write(const char *dir, const char *const *names, size_t n, size_t above)
{
    char tmp[FIRC_STRAT_PATH], dst[FIRC_STRAT_PATH];
    if (n == 0) {
        int err = firc_strat_path(dst, dir, DSY_ORDER_FILE) ? ENAMETOOLONG : unlink(dst) == 0 ? 0 : errno;
        if (err == 0)
            firc_strat_sync_dir(dir);
        return err == ENOENT ? 0 : err;
    }
    char *text = malloc(n * 33 + 3);
    size_t len = 0;
    if (text == NULL)
        return ENOMEM;
    for (size_t i = 0; i <= n; i++) {
        if (i == above)
            len += (size_t)sprintf(text + len, "*\n");
        if (i < n)
            len += (size_t)sprintf(text + len, "%.32s\n", names[i]);
    }
    int err = firc_strat_paths(tmp, dst, dir, DSY_ORDER_FILE) ? ENAMETOOLONG : firc_strat_stage(tmp, text, len);
    free(text);
    if (err == 0 && rename(tmp, dst) != 0) {
        err = errno;
        unlink(tmp);
    }
    if (err == 0)
        firc_strat_sync_dir(dir);
    return err;
}

static void order_drop(const char *dir, const char *name)
{
    struct dsy_order *o = calloc(1, sizeof *o);
    const char *names[DSY_ORDER_NAMES_MAX];
    size_t n = 0, above = 0;
    bool named = false;
    if (o == NULL || dsy_order_read(dir, o) != 1) {
        free(o);
        return;
    }
    for (size_t i = 0; i < o->n; i++) {
        if (strcmp(o->names[i], name) == 0) {
            named = true;
            continue;
        }
        above += i < o->above;
        names[n++] = o->names[i];
    }
    if (named)
        (void)order_write(dir, names, n, above);
    free(o);
}

static int order_judge(const firc_strat_store_t *s, const char *const *v, size_t at, firc_strat_no_t *no)
{
    const char *name = v[at];
    if (!dsy_user_name_ok(name))
        return firc_strat_refuse(no, 400, DSY_NO_NAME, name, "%s", DSY_USER_NAME_RULE);
    for (size_t i = 0; i < at; i++)
        if (strcmp(v[i], name) == 0)
            return firc_strat_refuse(no, 400, (struct dsy_code){"twice"}, name, "%s is given twice", name);
    if (row_of(s, name) == NULL)
        return firc_strat_refuse(no, 400, (struct dsy_code){"unknown"}, name, "no strategy named %s", name);
    return 204;
}

int firc_strat_order_put(const char *dir, const char *const *names, size_t n, size_t above, firc_strat_no_t *no)
{
    const firc_strat_store_t *s;
    memset(no, 0, sizeof no[0]);
    if (n > DSY_ORDER_NAMES_MAX)
        return firc_strat_refuse(no, 400, DSY_NO_VALUE, "order", "at most %d names", DSY_ORDER_NAMES_MAX);
    int rc = firc_strat_store_open(dir, &s);
    rc = rc != 0 ? firc_strat_failed(no, rc) : 204;
    for (size_t i = 0; rc == 204 && i < n; i++)
        rc = order_judge(s, names, i, no);
    firc_strat_store_close();
    int err = rc == 204 ? order_write(dir, names, n, above) : 0;
    return err != 0 ? firc_strat_failed(no, err) : rc;
}

int firc_strat_remove(const char *dir, const char *name, bool *changed, firc_strat_no_t *no)
{
    *changed = false;
    char path[FIRC_STRAT_PATH];
    struct stat st;
    memset(no, 0, sizeof *no);
    if (name == NULL || name[0] == 0 || name[0] == '.' || strchr(name, '/') != NULL || strlen(name) > NAME_MAX_BYTES)
        return firc_strat_refuse(no, 400, DSY_NO_NAME, name != NULL ? name : "", "%s", DSY_USER_NAME_RULE);
    int err = firc_strat_path(path, dir, name) ? ENAMETOOLONG : lstat(path, &st) != 0 ? errno : 0;
    if (err == 0 && S_ISDIR(st.st_mode))
        return firc_strat_refuse(no, 400, DSY_NO_OTHER, "", "not a regular file");
    if (err == 0) {
        const firc_strat_store_t *s;
        firc_strat_plays_t was;
        bool known = firc_strat_store_open(dir, &s) == 0;
        if (known) {
            firc_strat_plays(s, &was);
            firc_strat_store_close();
        }
        if (unlink(path) == 0) {
            firc_strat_sync_dir(dir);
            order_drop(dir, name);
            *changed = !known || firc_strat_plays_otherwise(dir, &was);
            return 204;
        }
        err = errno;
    }
    if (err != ENOENT && err != ENOTDIR)
        return firc_strat_failed(no, err);
    return firc_strat_refuse(no, 404, (struct dsy_code){""}, "", "no strategy named %s", name);
}

int firc_strat_users(const char *dir, firc_strat_own_t **out, size_t *n)
{
    const firc_strat_store_t *s;
    *out = NULL;
    *n = 0;
    int err = firc_strat_store_open(dir, &s);
    if (err != 0)
        return err;
    for (size_t i = 0; err == 0 && i < s->rows.n; i++)
        if (firc_dsy_user_name_ok(s->rows.v[i].name))
            err = s->rows.v[i].err;
    if (s->n > 0) {
        *out = malloc(s->n * sizeof **out);
        if (*out != NULL) {
            for (size_t i = 0; i < s->n; i++) {
                memcpy((*out)[i].name, s->names[i], sizeof s->names[i]);
                (*out)[i].quic = s->users[i].prof.proto == DSY_QUIC;
            }
            *n = s->n;
        } else {
            err = ENOMEM;
        }
    }
    firc_strat_store_close();
    return err;
}

bool firc_strat_known(const char *id, bool quic, const firc_strat_own_t *users, size_t n)
{
    if (!firc_dsy_strategy_ok(id, quic))
        return false;
    if (strncmp(id, "user:", 5) != 0)
        return true;
    for (size_t i = 0; i < n; i++)
        if (strcmp(users[i].name, id + 5) == 0)
            return users[i].quic == quic;
    return false;
}

int firc_strat_fault(const char *dir, const char *id, int err, struct dsy_user_files *rows)
{
    char names[DSY_USER_MAX][33];
    if (rows->v == NULL) {
        firc_strat_store_drop();
        dsy_files_from(firc_strat_files_dir());
        if (dsy_user_scan_files(dir, names, NULL, DSY_USER_MAX, rows) == (size_t)-1)
            return ENOMEM;
    }
    for (size_t i = 0; i < rows->n; i++)
        if (strcmp(rows->v[i].name, id + 5) == 0)
            return rows->v[i].index < 0 ? rows->v[i].err : err == ENOMEM ? err : 0;
    return rows->err == ENOENT ? 0 : rows->err;
}

int firc_strat_resolve(const char *dir, const char *id, bool quic, bool *found)
{
    size_t n = 0;
    firc_strat_own_t *users = NULL;
    int err = firc_dsy_strategy_ok(id, quic) && strncmp(id, "user:", 5) == 0 ? firc_strat_users(dir, &users, &n) : 0;
    *found = firc_strat_known(id, quic, users, n);
    free(users);
    if (*found || err == 0)
        return 0;
    struct dsy_user_files rows = {0};
    err = firc_strat_fault(dir, id, err, &rows);
    dsy_user_files_free(&rows);
    return err;
}
