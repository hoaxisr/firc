#ifndef FIRC_DOH_H
#define FIRC_DOH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "firc/err.h"
#include "firc/loop.h"

#define FIRC_DOH_MAX_URLS 64
#define FIRC_DOH_DETACH_MS 10000u

typedef struct firc_doh firc_doh_t;

typedef enum firc_doh_status {
    FIRC_DOH_OK,
    FIRC_DOH_FAILED,
    FIRC_DOH_TIMEOUT,
    FIRC_DOH_MARK_REFUSED,
} firc_doh_status_t;

typedef void (*firc_doh_done_fn)(void *ud, const uint8_t *resp, size_t len, firc_doh_status_t st);

typedef firc_err_t (*firc_doh_query_fn)(void *ud, uint16_t url_id, uint32_t mark, const uint8_t *query, size_t len,
                                        uint32_t timeout_ms, firc_doh_done_fn fn, void *fn_ud, uint64_t *ticket);

typedef struct firc_doh_ops {
    firc_doh_query_fn query;
    void (*cancel)(void *ud, uint64_t ticket);
    void *ud;
} firc_doh_ops_t;

firc_doh_t *firc_doh_new(firc_loop_t *loop);
firc_err_t firc_doh_start(firc_doh_t *d);
void firc_doh_free(firc_doh_t *d);

void firc_doh_intern_begin(firc_doh_t *d);
void firc_doh_intern_keep(firc_doh_t *d, const char *url);
uint16_t firc_doh_intern(firc_doh_t *d, const char *url);
void firc_doh_intern_end(firc_doh_t *d);
const char *firc_doh_url(const firc_doh_t *d, uint16_t id);

firc_err_t firc_doh_query(firc_doh_t *d, uint16_t url_id, uint32_t mark, const uint8_t *query, size_t len,
                          uint32_t timeout_ms, firc_doh_done_fn fn, void *ud, uint64_t *ticket);
void firc_doh_cancel(firc_doh_t *d, uint64_t ticket);
void firc_doh_forget_mark(firc_doh_t *d, uint32_t mark);
typedef void (*firc_doh_forgot_fn)(void *ud);
void firc_doh_forget_mark_then(firc_doh_t *d, uint32_t mark, firc_doh_forgot_fn fn, void *ud);
bool firc_doh_forget_marks_wait(firc_doh_t *d, const uint32_t *marks, size_t n, int timeout_ms);

firc_doh_ops_t firc_doh_ops(firc_doh_t *d);

#endif
