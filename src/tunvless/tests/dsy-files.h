#ifndef STEER_TESTS_DSY_FILES_H
#define STEER_TESTS_DSY_FILES_H
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static inline const char *files_path(const char *dir, const char *name) {
    static char path[400];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    return path;
}

static inline void files_put(const char *dir, const char *name, const void *b, size_t n) {
    FILE *f = fopen(files_path(dir, name), "wb");
    if (!f || fwrite(b, 1, n, f) != n || fclose(f)) abort();
}

static inline void files_make(char *dir) {
    strcpy(dir, "/tmp/dsyfilesXXXXXX");
    if (!mkdtemp(dir)) abort();
}

static inline size_t files_of_vectors(const char *dir, const char *text, int *count) {
    const char *blob = strstr(text, "\nblob "), *l = text;
    size_t total = 0, at, n;
    char name[65];
    *count = 0;
    while (blob && (l = strstr(l, "\nfile ")) && sscanf(++l, "file %64s %zu %zu", name, &at, &n) == 3) {
        unsigned char *b = malloc(n + 1);
        for (size_t i = 0; b && i < n; i++) sscanf(blob + 6 + 2 * (at + i), "%2hhx", &b[i]);
        if (!b) abort();
        files_put(dir, name, b, n);
        free(b);
        total += n;
        ++*count;
    }
    return total;
}

static inline void files_drop(const char *dir) {
    char cmd[64];
    snprintf(cmd, sizeof cmd, "rm -rf '%s'", dir);
    if (system(cmd)) abort();
}

#endif
