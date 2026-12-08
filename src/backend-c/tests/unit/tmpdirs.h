#ifndef FIRC_TEST_TMPDIRS_H
#define FIRC_TEST_TMPDIRS_H

#include <dirent.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

static char **tmpdirs_list;
static size_t tmpdirs_n;
static int tmpdirs_atexit_set;
static pid_t tmpdirs_owner;

static inline void tmpdirs_remove_in(char *path, size_t len) {
    struct stat st;
    if (lstat(path, &st) != 0) { return; }
    if (!S_ISDIR(st.st_mode)) {
        unlink(path);
        return;
    }
    chmod(path, 0700);
    DIR *d = opendir(path);
    if (d != NULL) {
        struct dirent *e;
        while ((e = readdir(d)) != NULL) {
            if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0) { continue; }
            size_t room = PATH_MAX - len - 2;
            if (strlen(e->d_name) > room) { continue; }
            path[len] = '/';
            strcpy(path + len + 1, e->d_name);
            tmpdirs_remove_in(path, len + 1 + strlen(e->d_name));
            path[len] = '\0';
        }
        closedir(d);
    }
    rmdir(path);
}

static inline void tmpdirs_remove_tree(const char *path) {
    char buf[PATH_MAX];
    size_t len = strlen(path);
    if (len >= sizeof buf) { return; }
    memcpy(buf, path, len + 1);
    tmpdirs_remove_in(buf, len);
}

static inline void tmpdirs_sweep_from(int all) {
    if (tmpdirs_owner != 0 && getpid() != tmpdirs_owner) { return; }
    size_t kept = 0;
    for (size_t i = 0; i < tmpdirs_n; i++) {
        if (!all && tmpdirs_list[i][0] == '+') {
            tmpdirs_list[kept++] = tmpdirs_list[i];
            continue;
        }
        tmpdirs_remove_tree(tmpdirs_list[i] + 1);
        free(tmpdirs_list[i]);
    }
    tmpdirs_n = kept;
    if (kept == 0) {
        free(tmpdirs_list);
        tmpdirs_list = NULL;
    }
}

static inline void tmpdirs_sweep(void) { tmpdirs_sweep_from(0); }

static inline void tmpdirs_sweep_all(void) { tmpdirs_sweep_from(1); }

static inline void tmpdirs_teardown(void *udata) {
    (void)udata;
    tmpdirs_sweep();
}

static inline void tmpdirs_record(const char *path, char kind) {
    char **grown = realloc(tmpdirs_list, (tmpdirs_n + 1) * sizeof(*grown));
    if (grown == NULL) { return; }
    tmpdirs_list = grown;
    size_t len = strlen(path);
    char *entry = malloc(len + 2);
    if (entry == NULL) { return; }
    entry[0] = kind;
    memcpy(entry + 1, path, len + 1);
    tmpdirs_list[tmpdirs_n++] = entry;
    if (!tmpdirs_atexit_set) {
        tmpdirs_atexit_set = 1;
        tmpdirs_owner = getpid();
        atexit(tmpdirs_sweep_all);
    }
}

static inline char *tmpdirs_make(char *tmpl) {
    char *made = mkdtemp(tmpl);
    if (made != NULL) { tmpdirs_record(made, '-'); }
    return made;
}

static inline char *tmpdirs_make_for_run(char *tmpl) {
    char *made = mkdtemp(tmpl);
    if (made != NULL) { tmpdirs_record(made, '+'); }
    return made;
}

static inline int tmpdirs_mkstemp(char *tmpl) {
    int fd = mkstemp(tmpl);
    if (fd >= 0) { tmpdirs_record(tmpl, '-'); }
    return fd;
}

static inline void tmpdirs_track(const char *path) { tmpdirs_record(path, '-'); }

#endif
