#ifndef FIRC_TUNTRAFFIC_H
#define FIRC_TUNTRAFFIC_H

#include <stdbool.h>
#include <stdint.h>
#include <time.h>

#include "firc/err.h"
#include "firc/tunnels.h"

#define FIRC_TUNTRAFFIC_WRITE_MS 600000

typedef struct {
    uint64_t rx, tx;
} firc_traffic_sum_t;

typedef struct {
    firc_traffic_sum_t day, month;
} firc_traffic_t;

typedef struct firc_tuntraffic firc_tuntraffic_t;

firc_tuntraffic_t *firc_tuntraffic_new(const char *disk, const char *ram, int64_t now_ms);
void firc_tuntraffic_free(firc_tuntraffic_t *t);

void firc_tuntraffic_keep(firc_tuntraffic_t *t, const firc_tunnels_t *all);
void firc_tuntraffic_add(firc_tuntraffic_t *t, const char *id, uint64_t rx, uint64_t tx, time_t now);
void firc_tuntraffic_device(firc_tuntraffic_t *t, const char *id, const char *device, uint64_t rx, uint64_t tx,
                            time_t now);
firc_traffic_t firc_tuntraffic_of(firc_tuntraffic_t *t, const char *id, time_t now);

void firc_tuntraffic_save(firc_tuntraffic_t *t, int64_t now_ms);
void firc_tuntraffic_flush(firc_tuntraffic_t *t);
void firc_tuntraffic_place(firc_tuntraffic_t *t, bool on_disk);

firc_err_t firc_tun_counters(const char *sysfs_net, const char *device, uint64_t *rx, uint64_t *tx);

#endif
