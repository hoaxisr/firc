#ifndef STEER_DSYCHECK_H
#define STEER_DSYCHECK_H
#include <stddef.h>
#include <stdint.h>

#include "dsygolden.h"

#define DSYC_SITE_LIVE 2

enum dsy_try_end { DSY_TRY_WON, DSY_TRY_LOST, DSY_TRY_NOCONN, DSY_TRY_UNSENT, DSY_TRY_UNFIT, DSY_TRY_STOPPED };

enum dsy_try_end dsy_try_tls(int stop_fd, uint32_t mark, const char *host, const uint8_t addr[4], uint16_t port,
                             const struct dsy_profile *prof, uint32_t *ms);

enum dsy_try_end dsy_try_quic(int stop_fd, uint32_t mark, const char *host, const uint8_t addr[4], uint16_t port, int slot,
                              const struct dsy_profile *prof, uint32_t *ms);

enum dsyc_state { DSYC_RUN, DSYC_END, DSYC_UNSENT, DSYC_NOCONN };

struct dsyc_plan;

struct dsyc_plan *dsyc_plan_new(size_t strategies, size_t sites);
void dsyc_plan_row(struct dsyc_plan *p, size_t row, int open);
void dsyc_plan_off(struct dsyc_plan *p, size_t row, size_t site);
int dsyc_plan_next(struct dsyc_plan *p, size_t *row, size_t *site);
void dsyc_plan_done(struct dsyc_plan *p, size_t row, size_t site, enum dsy_try_end end);
enum dsyc_state dsyc_plan_state(const struct dsyc_plan *p, size_t row, size_t site, unsigned *opened, unsigned *tried);

int dsyc_host_ok(const char *host);
int dsyc_run(const char *blobs, const char *strategies, uint32_t mark);

#endif
