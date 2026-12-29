#ifndef FIRC_TFILES_H
#define FIRC_TFILES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "firc/tstrat.h"

typedef struct {
    char name[DSY_FILE_NAME_MAX + 1];
    size_t size;
    int64_t at;
    firc_strat_name_t *users;
    size_t n_users;
} firc_file_t;

int firc_files_list(const char *dir, firc_file_t out[DSY_FILES_MAX], size_t *n, firc_strat_no_t *no);
int firc_files_read(const char *dir, const char *name, uint8_t **out, size_t *n, firc_strat_no_t *no);
void firc_files_free(firc_file_t *v, size_t n);
int firc_files_put(const char *dir, const char *name, const uint8_t *data, size_t len, firc_file_t *used, bool *changed,
                   firc_strat_no_t *no);
int firc_files_remove(const char *dir, const char *name, firc_file_t *used, bool *changed, firc_strat_no_t *no);

#endif
