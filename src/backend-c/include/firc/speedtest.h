#ifndef FIRC_SPEEDTEST_H
#define FIRC_SPEEDTEST_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "firc/err.h"
#include "firc/loop.h"

/* The test's own tunvless device and address: not a tunnel's name (tunvless<N>, opkgtun<N>) nor address (.1-.100). */
#define FIRC_SPEEDTEST_DEV "fircspeed0"
#define FIRC_SPEEDTEST_ADDR "203.0.113.254/32"
#define FIRC_SPEEDTEST_SECONDS 10

/* True for the test's own device: its coming and going is no network change for the rest of fircd. */
static inline bool firc_speedtest_dev(const char *name)
{
    return name != NULL && strcmp(name, FIRC_SPEEDTEST_DEV) == 0;
}
#define FIRC_SPEEDTEST_WHY 120

typedef enum {
    FIRC_ST_IDLE,
    FIRC_ST_PREPARING,
    FIRC_ST_DOWNLOAD,
    FIRC_ST_UPLOAD,
    FIRC_ST_FINISHING
} firc_st_phase_t;

typedef enum { FIRC_ST_DONE, FIRC_ST_PARTIAL, FIRC_ST_FAILED, FIRC_ST_CANCELLED, FIRC_ST_STALE } firc_st_outcome_t;

typedef struct {
    bool ok;
    double mbps;
    char why[FIRC_SPEEDTEST_WHY];
} firc_st_dir_t;

typedef struct {
    char tunnel[16];
    char key[192];
    uint64_t fp;
    int64_t at; /* unix seconds */
    char server[264];
    firc_st_dir_t down, up;
} firc_st_result_t;

typedef struct {
    const char *tunvless, *iperf3;
    const char *tunnel, *key;
    const char *link; /* the node's link: a secret, passed on stdin only and never logged */
    uint64_t fp;
    uint32_t mark;
    bool insecure;
    const char *ca, *fingerprint;
    int timeout_s;
    const char *host;
    uint16_t port;
} firc_st_job_t;

typedef struct firc_speedtest firc_speedtest_t;

/* Asked once a job has measured, before its result is kept: false drops it as STALE (the node changed meanwhile). */
typedef bool (*firc_st_valid_fn)(const char *tunnel, const char *key, uint64_t fp, void *ud);

/* Loop thread only, like every call below. NULL on no memory. */
firc_speedtest_t *firc_speedtest_new(firc_loop_t *loop, firc_st_valid_fn valid, void *ud);

/* Kills and reaps every child at once and frees s; NULL-safe. */
void firc_speedtest_free(firc_speedtest_t *s);

/* Starts one job: FIRC_ERR_STATE while another runs, its tunnel is still being stopped, or iperf3 is being installed;
   FIRC_ERR_AGAIN within 2 s of the last job's end; FIRC_ERR_INVAL for a bad server; else the spawn's error. */
firc_err_t firc_speedtest_start(firc_speedtest_t *s, const firc_st_job_t *j);

/* Ends the running job as CANCELLED; nothing when idle. */
void firc_speedtest_cancel(firc_speedtest_t *s);

/* The phase; tunnel and key name the job's node while it is not IDLE. */
firc_st_phase_t firc_speedtest_phase(const firc_speedtest_t *s, const char **tunnel, const char **key);

/* True with *mbps once the running job has measured its download. */
bool firc_speedtest_down_so_far(const firc_speedtest_t *s, double *mbps);

/* Raised once per finished job; last describes it (why for FAILED, CANCELLED and STALE). */
uint64_t firc_speedtest_last(const firc_speedtest_t *s, firc_st_outcome_t *outcome, const char **tunnel,
                             const char **key, const char **why);

/* The kept result of (tunnel, key) measured under fp; NULL for none. */
const firc_st_result_t *firc_speedtest_result(const firc_speedtest_t *s, const char *tunnel, const char *key,
                                              uint64_t fp);

/* Ends the running job as STALE when valid() no longer holds for its node: the tunnel was edited meanwhile. */
void firc_speedtest_recheck(firc_speedtest_t *s);

/* Drops the results, and cancels the job, of every tunnel keep() answers false for. */
void firc_speedtest_retain(firc_speedtest_t *s, bool (*keep)(const char *tunnel, void *ud), void *ud);

/* Runs `opkg update`, then `opkg install iperf3`: FIRC_ERR_STATE while a job or an install runs. */
firc_err_t firc_speedtest_install(firc_speedtest_t *s, const char *opkg, const char *iperf3);

/* True while an install runs; *why is the last install's failure, "" for none or success. */
bool firc_speedtest_installing(const firc_speedtest_t *s, const char **why);

/* The test timings, in ms; tests shorten them. */
void firc_speedtest_set_times_for_test(firc_speedtest_t *s, int prep_ms, int run_ms, int gap_ms, int stop_ms,
                                       int cooldown_ms);

/* Fills argv (cap >= 20) with `iperf3 -c host -p port -4 -t 10 -P 1 -J --connect-timeout 5000 --bind-dev dev [-R]`;
   port_buf holds the port's text. Returns the count, argv NULL-terminated. */
size_t firc_speedtest_iperf_argv(const char *iperf3, const char *host, uint16_t port, bool reverse, char port_buf[8],
                                 const char **argv, size_t cap);

/* Reads iperf3's -J output: the receiver's rate (end.sum_received) of a run in the asked direction. False with why
   set for an error, a run of the other direction, no data or text that is not iperf3's JSON. */
bool firc_speedtest_parse(const char *out, size_t len, bool reverse, double *mbps, char *why, size_t cap);

/* A fingerprint of what the measure depends on: the link and the tunnel's dialling options. */
uint64_t firc_speedtest_fp(const char *link, bool insecure, const char *ca, const char *fingerprint, int uplink,
                           const char *uplink_ref);

#endif
