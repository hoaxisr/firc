#ifndef FIRC_SPEEDTEST_H
#define FIRC_SPEEDTEST_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "firc/err.h"
#include "firc/loop.h"

#define FIRC_SPEEDTEST_DEV "fircspeed0"
#define FIRC_SPEEDTEST_ADDR "203.0.113.254/32"
#define FIRC_SPEEDTEST_WHY 120

/* True for the test's own device: its coming and going is no network change for the rest of fircd. */
static inline bool firc_speedtest_dev(const char *name)
{
    return name != NULL && strcmp(name, FIRC_SPEEDTEST_DEV) == 0;
}

typedef enum { FIRC_ST_IDLE, FIRC_ST_PREPARING, FIRC_ST_DOWNLOAD, FIRC_ST_UPLOAD, FIRC_ST_FINISHING } firc_st_phase_t;

typedef struct {
    bool ok;
    double mbps;
    char why[FIRC_SPEEDTEST_WHY];
} firc_st_dir_t;

typedef struct {
    char tunnel[16];
    char key[192];
    uint64_t fp;
    int64_t at;
    char server[264];
    char ports[12];
    firc_st_dir_t down, up;
} firc_st_result_t;

typedef struct {
    const char *tunvless, *iperf3;
    const char *tunnel, *key;
    const char *link;
    uint64_t fp;
    uint32_t mark;
    bool insecure;
    const char *ca, *fingerprint;
    const char *check_url;
    int timeout_s;
    const char *host;
    uint16_t port, port_last;
} firc_st_job_t;

typedef struct firc_speedtest firc_speedtest_t;

/* Loop thread only, like every call below. NULL on no memory. */
firc_speedtest_t *firc_speedtest_new(firc_loop_t *loop);

/* Kills every child, waits for them a second at most and frees s; NULL-safe. */
void firc_speedtest_free(firc_speedtest_t *s);

/* Starts one job on ports port..port_last (0: port alone): FIRC_ERR_STATE while another runs or its tunnel is still
   stopping, FIRC_ERR_INVAL for a bad server or an empty link, else the spawn's error. The link goes on stdin only. */
firc_err_t firc_speedtest_start(firc_speedtest_t *s, const firc_st_job_t *j);

/* Ends the running job and keeps nothing of it; nothing when idle. */
void firc_speedtest_cancel(firc_speedtest_t *s);

/* The phase; tunnel and key name the job's node while it is not IDLE. */
firc_st_phase_t firc_speedtest_phase(const firc_speedtest_t *s, const char **tunnel, const char **key);

uint64_t firc_speedtest_stamp(const firc_speedtest_t *s);

/* The kept result of (tunnel, key) measured under fp; NULL for none. */
const firc_st_result_t *firc_speedtest_result(const firc_speedtest_t *s, const char *tunnel, const char *key,
                                              uint64_t fp);

/* The test timings, in ms; tests shorten them. */
void firc_speedtest_set_times_for_test(firc_speedtest_t *s, int prep_ms, int run_ms, int gap_ms, int stop_ms);

/* Where the server's name is looked up (DNS over TCP), and for how long in all, in ms; tests point it at their own. */
void firc_speedtest_set_dns_for_test(firc_speedtest_t *s, const char *dev, const char *const *servers, size_t n,
                                     uint16_t port, int ms);

/* Reads iperf3's -J output: the receiver's rate (end.sum_received) of a run in the asked direction. False with why
   set for an error, a run of the other direction, no data, or text that is not iperf3's JSON (its first line). */
bool firc_speedtest_parse(const char *out, size_t len, bool reverse, double *mbps, char *why, size_t cap);

/* A fingerprint of what the measure depends on: the link and the tunnel's dialling options. */
uint64_t firc_speedtest_fp(const char *link, bool insecure, const char *ca, const char *fingerprint, int uplink,
                           const char *uplink_ref);

#endif
