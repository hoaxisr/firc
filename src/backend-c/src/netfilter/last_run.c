#include "firc/last_run.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "firc/atomic_write.h"

const char *firc_last_run_value(const firc_last_run_t *run, size_t i, const char *kind) {
    size_t n = strlen(kind);
    return i < run->n && strncmp(run->line[i], kind, n) == 0 && run->line[i][n] != '\0' ? run->line[i] + n : NULL;
}

void firc_last_run_drop(firc_last_run_t *run, size_t i) {
    if (i >= run->n) { return; }
    run->n--;
    memmove(run->line[i], run->line[i + 1], (run->n - i) * sizeof(run->line[0]));
}

void firc_last_run_add(firc_last_run_t *run, const char *kind, const char *value) {
    char line[FIRC_LAST_RUN_LINE_MAX];
    if (snprintf(line, sizeof(line), "%s%s", kind, value) >= (int)sizeof(line)) { return; }
    for (size_t i = 0; i < run->n; i++) {
        if (strcmp(run->line[i], line) == 0) {
            firc_last_run_drop(run, i);
            break;
        }
    }
    if (run->n == FIRC_LAST_RUN_LINES) { firc_last_run_drop(run, 0); }
    memcpy(run->line[run->n++], line, sizeof(line));
}

firc_err_t firc_last_run_load(const char *path, firc_last_run_t *out) {
    memset(out, 0, sizeof(*out));
    FILE *f = fopen(path, "re");
    if (f == NULL) { return errno == ENOENT ? FIRC_OK : firc_err_from_errno(errno); }
    char line[FIRC_LAST_RUN_LINE_MAX + 1];
    while (fgets(line, sizeof(line), f) != NULL) {
        size_t n = strcspn(line, "\n");
        if (line[n] != '\n') { continue; }
        line[n] = '\0';
        const char *kinds[2] = {FIRC_LAST_RUN_PREFIX, FIRC_LAST_RUN_POOL};
        for (size_t k = 0; k < 2; k++) {
            size_t len = strlen(kinds[k]);
            if (strncmp(line, kinds[k], len) == 0 && line[len] != '\0') { firc_last_run_add(out, kinds[k], line + len); }
        }
    }
    firc_err_t err = ferror(f) ? FIRC_ERR_IO : FIRC_OK;
    fclose(f);
    return err;
}

firc_err_t firc_last_run_save(const char *path, const firc_last_run_t *run) {
    char text[FIRC_LAST_RUN_LINES * (FIRC_LAST_RUN_LINE_MAX + 1)] = "";
    size_t len = 0;
    for (size_t i = 0; i < run->n; i++) {
        len += (size_t)snprintf(text + len, sizeof(text) - len, "%s\n", run->line[i]);
    }
    return firc_atomic_write(path, text, len);
}
