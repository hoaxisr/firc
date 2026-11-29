#define _GNU_SOURCE /* NOLINT(bugprone-reserved-identifier) */

/* One node's iperf3 speed, measured through a tunvless of its own: a single-node child on FIRC_SPEEDTEST_DEV with the
 * tunnel's dialling options, and iperf3 bound to that device (SO_BINDTODEVICE). No route, rule or mark is added, so
 * the tunnel that carries traffic is never touched; a socket bound to a device that went away fails instead of
 * leaving through another one, and a single candidate has no other node to fail over to. */

#include "firc/speedtest.h"

#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <cjson/cJSON.h>

#include "firc/log.h"
#include "firc/settings.h"
#include "firc/tunproto.h"

extern char **environ;

#define OUT_MAX ((size_t)256 * 1024) /* iperf3 -J of one 10 s stream is about 15 KB */
#define TAIL_MAX ((size_t)2048)
#define RESULTS_MAX 32
#define REAP_MS 50
#define INSTALL_MS 300000
#define TEXT_OF(x) #x
#define TEXT(x) TEXT_OF(x)
#define SECONDS_TEXT TEXT(FIRC_SPEEDTEST_SECONDS)

typedef struct {
    pid_t pid;
    int fd; /* stdout and stderr, -1 once at EOF */
    char *buf;
    size_t len;
    bool tail;  /* keeps the last TAIL_MAX bytes, else the first OUT_MAX */
    bool trunc;
} child_t;

struct firc_speedtest {
    firc_loop_t *loop;
    firc_st_valid_fn valid;
    void *valid_ud;
    int prep_ms, run_ms, gap_ms, stop_ms, cooldown_ms;

    firc_st_phase_t phase;
    firc_st_result_t cur;
    char *iperf3;
    char host[256];
    uint16_t port;
    child_t tv, ip;
    firc_tun_lines_t lines;
    bool ready, up, cancelled, stale, node_down;
    char tv_why[FIRC_SPEEDTEST_WHY];
    int deadline, tv_poll, ip_poll;
    int64_t ended_ms;

    uint64_t seq;
    firc_st_outcome_t outcome;
    char last_tunnel[16], last_key[192], last_why[FIRC_SPEEDTEST_WHY];

    firc_st_result_t *res;
    size_t n_res;

    child_t op;
    int op_step, op_timer, op_poll;
    char *opkg, *op_iperf3;
    char op_why[FIRC_SPEEDTEST_WHY];
};

static int64_t mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* Control characters become spaces: the text reaches JSON and the journal. */
static void put_why(char *dst, size_t cap, const char *prefix, const char *text, size_t n)
{
    int w = snprintf(dst, cap, "%s", prefix);
    size_t o = w > 0 && (size_t)w < cap ? (size_t)w : 0;
    for (size_t i = 0; i < n && text[i] != 0 && o + 1 < cap; i++) {
        unsigned char c = (unsigned char)text[i];
        dst[o++] = c < 0x20 || c == 0x7f ? ' ' : (char)c;
    }
    dst[o] = 0;
}

static void del_timer(firc_speedtest_t *s, int *id)
{
    if (*id != 0) {
        (void)firc_loop_del_timer(s->loop, *id);
        *id = 0;
    }
}

static bool add_timer(firc_speedtest_t *s, int ms, firc_timer_cb cb, int *id)
{
    del_timer(s, id);
    if (firc_loop_add_timer(s->loop, (uint64_t)(ms > 0 ? ms : 0), 0, cb, s, id) != FIRC_OK) {
        *id = 0;
        return false;
    }
    return true;
}

static void close_fd(firc_speedtest_t *s, child_t *c)
{
    if (c->fd >= 0) {
        (void)firc_loop_del_fd(s->loop, c->fd);
        close(c->fd);
        c->fd = -1;
    }
}

/* SIGKILL and a blocking wait: the child is gone when this returns. */
static void kill_child(firc_speedtest_t *s, child_t *c)
{
    close_fd(s, c);
    if (c->pid > 0) {
        kill(c->pid, SIGKILL);
        while (waitpid(c->pid, NULL, 0) < 0 && errno == EINTR) {
        }
        c->pid = 0;
    }
}

/* True once the child has exited (and is reaped); *status is its wait status, -1 when it cannot be read. */
static bool child_gone(child_t *c, int *status)
{
    if (c->pid <= 0) {
        *status = -1;
        return true;
    }
    int st = 0;
    pid_t r;
    do {
        r = waitpid(c->pid, &st, WNOHANG);
    } while (r < 0 && errno == EINTR);
    if (r == 0) {
        return false;
    }
    *status = r == c->pid ? st : -1;
    c->pid = 0;
    return true;
}

static int exit_code(int status)
{
    return status >= 0 && WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static int set_nonblock(int fd)
{
    int fl = fcntl(fd, F_GETFL, 0);
    return fl < 0 ? -1 : fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

/* argv[0] is run with in (when not NULL) as the whole of its stdin and stdout and stderr on one pipe. in must fit
   the pipe at once (a link is at most 32 KB). Only fds 0-2 are passed: firc opens everything else O_CLOEXEC. */
static int spawn(const char *const *argv, const char *in, size_t in_len, pid_t *pid, int *out_fd)
{
    int ip[2] = {-1, -1};
    int op[2] = {-1, -1};
    int null_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
    int rc = null_fd < 0 ? errno : 0;
    if (rc == 0 && in != NULL && pipe2(ip, O_CLOEXEC | O_NONBLOCK) != 0) {
        rc = errno;
    }
    if (rc == 0 && in != NULL) {
        ssize_t w = write(ip[1], in, in_len);
        rc = w == (ssize_t)in_len ? 0 : w < 0 ? errno : EMSGSIZE;
        close(ip[1]);
        ip[1] = -1;
    }
    if (rc == 0 && pipe2(op, O_CLOEXEC) != 0) {
        rc = errno;
    }
    if (rc == 0 && set_nonblock(op[0]) != 0) {
        rc = errno;
    }
    posix_spawn_file_actions_t fa;
    posix_spawnattr_t attr;
    bool fa_ok = false;
    bool attr_ok = false;
    if (rc == 0) {
        rc = posix_spawn_file_actions_init(&fa);
        fa_ok = rc == 0;
    }
    if (rc == 0) {
        rc = posix_spawn_file_actions_adddup2(&fa, in != NULL ? ip[0] : null_fd, STDIN_FILENO);
    }
    if (rc == 0) {
        rc = posix_spawn_file_actions_adddup2(&fa, op[1], STDOUT_FILENO);
    }
    if (rc == 0) {
        rc = posix_spawn_file_actions_adddup2(&fa, op[1], STDERR_FILENO);
    }
    if (rc == 0) {
        rc = posix_spawnattr_init(&attr);
        attr_ok = rc == 0;
    }
    sigset_t all;
    sigset_t none;
    sigfillset(&all);
    sigemptyset(&none);
    if (rc == 0) {
        rc = posix_spawnattr_setsigdefault(&attr, &all);
    }
    if (rc == 0) {
        rc = posix_spawnattr_setsigmask(&attr, &none);
    }
    if (rc == 0) {
        rc = posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK);
    }
    if (rc == 0) {
        rc = posix_spawnp(pid, argv[0], &fa, &attr, (char *const *)argv, environ);
    }
    if (attr_ok) {
        posix_spawnattr_destroy(&attr);
    }
    if (fa_ok) {
        posix_spawn_file_actions_destroy(&fa);
    }
    int ends[] = {ip[0], op[1], null_fd};
    for (size_t i = 0; i < sizeof ends / sizeof ends[0]; i++) {
        if (ends[i] >= 0) {
            close(ends[i]);
        }
    }
    if (rc != 0) {
        if (op[0] >= 0) {
            close(op[0]);
        }
        return rc;
    }
    *out_fd = op[0];
    return 0;
}

/* Reads what is there into c's buffer; false at EOF or a read error. */
static bool drain(child_t *c)
{
    char tmp[4096];
    for (;;) {
        ssize_t n = read(c->fd, tmp, sizeof tmp);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0 && errno == EAGAIN) {
            return true;
        }
        if (n <= 0) {
            return false;
        }
        size_t k = (size_t)n;
        if (c->tail) {
            if (k >= TAIL_MAX) {
                memcpy(c->buf, tmp + k - TAIL_MAX, TAIL_MAX);
                c->len = TAIL_MAX;
            } else {
                if (c->len + k > TAIL_MAX) {
                    size_t cut = c->len + k - TAIL_MAX;
                    memmove(c->buf, c->buf + cut, c->len - cut);
                    c->len -= cut;
                }
                memcpy(c->buf + c->len, tmp, k);
                c->len += k;
            }
        } else if (c->len + k <= OUT_MAX) {
            memcpy(c->buf + c->len, tmp, k);
            c->len += k;
        } else {
            c->trunc = true;
        }
    }
}

/* ---- pure parts ----------------------------------------------------------------------------------------------- */

size_t firc_speedtest_iperf_argv(const char *iperf3, const char *host, uint16_t port, bool reverse, char port_buf[8],
                                 const char **argv, size_t cap)
{
    snprintf(port_buf, 8, "%u", (unsigned)port);
    const char *v[] = {iperf3, "-c", host, "-p", port_buf, "-4", "-t", SECONDS_TEXT, "-P", "1", "-J",
                       "--connect-timeout", "5000", "--bind-dev", FIRC_SPEEDTEST_DEV, reverse ? "-R" : NULL};
    size_t n = sizeof v / sizeof v[0] - (reverse ? 0 : 1);
    if (cap < n + 1) {
        return 0;
    }
    memcpy(argv, v, n * sizeof *argv);
    argv[n] = NULL;
    return n;
}

static const cJSON *path2(const cJSON *o, const char *a, const char *b)
{
    return cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(o, a), b);
}

static const char *last_line(const char *out, size_t len, size_t *n)
{
    while (len > 0 && (out[len - 1] == '\n' || out[len - 1] == '\r' || out[len - 1] == ' ')) {
        len--;
    }
    size_t from = len;
    while (from > 0 && out[from - 1] != '\n') {
        from--;
    }
    *n = len - from;
    return out + from;
}

bool firc_speedtest_parse(const char *out, size_t len, bool reverse, double *mbps, char *why, size_t cap)
{
    *mbps = 0;
    const char *json = NULL;
    for (size_t i = 0; i < len && json == NULL; i++) {
        if (out[i] == '{' && (i == 0 || out[i - 1] == '\n')) {
            json = out + i;
        }
    }
    cJSON *j = json != NULL ? cJSON_ParseWithLengthOpts(json, len - (size_t)(json - out), NULL, false) : NULL;
    if (j == NULL) {
        size_t n = 0;
        const char *l = last_line(out, len, &n);
        put_why(why, cap, n > 0 ? "iperf3: " : "iperf3 gave no result", l, n);
        return false;
    }
    bool ok = false;
    const cJSON *err = cJSON_GetObjectItemCaseSensitive(j, "error");
    const cJSON *rev = path2(cJSON_GetObjectItemCaseSensitive(j, "start"), "test_start", "reverse");
    const cJSON *sum = path2(j, "end", "sum_received");
    const cJSON *bps = cJSON_GetObjectItemCaseSensitive(sum, "bits_per_second");
    const cJSON *bytes = cJSON_GetObjectItemCaseSensitive(sum, "bytes");
    if (cJSON_IsString(err)) {
        put_why(why, cap, "iperf3: ", err->valuestring, strlen(err->valuestring));
    } else if (!cJSON_IsNumber(rev) || (rev->valuedouble != 0) != reverse) {
        snprintf(why, cap, "iperf3 measured the other direction");
    } else if (!cJSON_IsNumber(bps) || !isfinite(bps->valuedouble) || bps->valuedouble < 0 || !cJSON_IsNumber(bytes)) {
        snprintf(why, cap, "iperf3 gave no total");
    } else if (bytes->valuedouble <= 0) {
        snprintf(why, cap, "no data passed");
    } else {
        *mbps = bps->valuedouble / 1e6;
        why[0] = 0;
        ok = true;
    }
    cJSON_Delete(j);
    return ok;
}

static uint64_t fnv(uint64_t h, const char *s)
{
    const char *p = s != NULL ? s : "";
    do {
        h ^= (unsigned char)*p;
        h *= UINT64_C(0x100000001b3);
    } while (*p++ != 0);
    return h;
}

uint64_t firc_speedtest_fp(const char *link, bool insecure, const char *ca, const char *fingerprint, int uplink,
                           const char *uplink_ref)
{
    char flags[3] = {insecure ? 'i' : '-', (char)('0' + (uplink & 7)), 0};
    uint64_t h = UINT64_C(0xcbf29ce484222325);
    h = fnv(h, link);
    h = fnv(h, flags);
    h = fnv(h, ca);
    h = fnv(h, fingerprint);
    h = fnv(h, uplink_ref);
    return h != 0 ? h : 1;
}

/* ---- the store ------------------------------------------------------------------------------------------------ */

/* Oldest first: a node's new result moves it to the end, and a full store drops the oldest. */
static void keep_result(firc_speedtest_t *s, const firc_st_result_t *r)
{
    if (s->res == NULL) {
        s->res = calloc(RESULTS_MAX, sizeof *s->res);
        if (s->res == NULL) {
            return;
        }
    }
    size_t drop = s->n_res == RESULTS_MAX ? 0 : s->n_res;
    for (size_t i = 0; i < s->n_res; i++) {
        if (strcmp(s->res[i].tunnel, r->tunnel) == 0 && strcmp(s->res[i].key, r->key) == 0) {
            drop = i;
        }
    }
    if (drop < s->n_res) {
        memmove(&s->res[drop], &s->res[drop + 1], (s->n_res - drop - 1) * sizeof *s->res);
        s->n_res--;
    }
    s->res[s->n_res++] = *r;
}

const firc_st_result_t *firc_speedtest_result(const firc_speedtest_t *s, const char *tunnel, const char *key,
                                              uint64_t fp)
{
    for (size_t i = 0; s != NULL && i < s->n_res; i++) {
        const firc_st_result_t *r = &s->res[i];
        if (r->fp == fp && strcmp(r->tunnel, tunnel) == 0 && strcmp(r->key, key) == 0) {
            return r;
        }
    }
    return NULL;
}

/* ---- the job -------------------------------------------------------------------------------------------------- */

static void begin_dir(firc_speedtest_t *s, bool reverse);
static void conclude(firc_speedtest_t *s);
static void deadline_cb(firc_loop_t *loop, void *ud);

static void to_idle(firc_speedtest_t *s)
{
    del_timer(s, &s->deadline);
    del_timer(s, &s->tv_poll);
    del_timer(s, &s->ip_poll);
    s->phase = FIRC_ST_IDLE;
    s->ended_ms = mono_ms();
    free(s->iperf3);
    s->iperf3 = NULL;
}

static void tv_reaped(firc_speedtest_t *s)
{
    if (s->phase == FIRC_ST_FINISHING) {
        to_idle(s);
        return;
    }
    if (s->phase == FIRC_ST_PREPARING) {
        put_why(s->cur.down.why, sizeof s->cur.down.why, "", s->tv_why[0] != 0 ? s->tv_why : "the node did not start",
                FIRC_SPEEDTEST_WHY);
        conclude(s);
        return;
    }
    /* Fail closed: the device went with the child, so iperf3's bound socket cannot leave any other way; stop it.
       In the gap between the directions the phase is already UPLOAD, so the unmeasured upload is the one failed. */
    firc_st_dir_t *d = s->phase == FIRC_ST_DOWNLOAD ? &s->cur.down : &s->cur.up;
    kill_child(s, &s->ip);
    put_why(d->why, sizeof d->why, "the test tunnel stopped: ", s->tv_why[0] != 0 ? s->tv_why : "no reason given",
            FIRC_SPEEDTEST_WHY);
    d->ok = false;
    conclude(s);
}

static void tv_poll_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    firc_speedtest_t *s = ud;
    s->tv_poll = 0;
    int status = 0;
    if (child_gone(&s->tv, &status)) {
        tv_reaped(s);
    } else {
        (void)add_timer(s, REAP_MS, tv_poll_cb, &s->tv_poll);
    }
}

static void tv_line(const char *line, size_t len, void *ud)
{
    firc_speedtest_t *s = ud;
    if (len > 0 && line[0] == '{') {
        firc_tev_t ev;
        firc_tun_event_parse(line, len, &ev);
        if (ev.kind == FIRC_TEV_READY) {
            s->ready = true;
        } else if (ev.kind == FIRC_TEV_ACTIVE && ev.n_active > 0) {
            s->up = true;
        } else if (ev.kind == FIRC_TEV_NODE_DOWN || ev.kind == FIRC_TEV_NO_NODE) {
            put_why(s->tv_why, sizeof s->tv_why, "the node does not answer: ",
                    ev.why[0] != 0 ? ev.why : "no answer", sizeof ev.why);
            s->up = false;
            s->node_down = true;
            if (s->phase == FIRC_ST_PREPARING) {
                memcpy(s->cur.down.why, s->tv_why, sizeof s->tv_why);
                conclude(s);
            }
            return;
        }
        if (s->phase == FIRC_ST_PREPARING && s->ready && s->up) {
            begin_dir(s, true);
        }
        return;
    }
    size_t skip = 0;
    if (firc_tun_err_level(line, len, &skip) >= FIRC_LOG_WARN && skip < len) {
        put_why(s->tv_why, sizeof s->tv_why, "", line + skip, len - skip);
    }
}

static void tv_cb(firc_loop_t *loop, int fd, uint32_t events, void *ud)
{
    (void)loop;
    (void)events;
    firc_speedtest_t *s = ud;
    char buf[4096];
    for (;;) {
        ssize_t n = read(fd, buf, sizeof buf);
        if (n > 0) {
            (void)firc_tun_lines_feed(&s->lines, buf, (size_t)n, tv_line, s);
            if (s->tv.fd < 0) {
                return; /* a line ended the job and closed the pipe */
            }
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0 && errno == EAGAIN) {
            return;
        }
        close_fd(s, &s->tv);
        tv_poll_cb(s->loop, s);
        return;
    }
}

static void ip_done(firc_speedtest_t *s, int status)
{
    bool reverse = s->phase == FIRC_ST_DOWNLOAD;
    firc_st_dir_t *d = reverse ? &s->cur.down : &s->cur.up;
    if (s->ip.trunc) {
        snprintf(d->why, sizeof d->why, "iperf3 said more than %zu KB", OUT_MAX / 1024);
    } else {
        d->ok = firc_speedtest_parse(s->ip.buf, s->ip.len, reverse, &d->mbps, d->why, sizeof d->why);
        if (!d->ok && d->why[0] == 0) {
            snprintf(d->why, sizeof d->why, "iperf3 exited with %d", exit_code(status));
        }
    }
    free(s->ip.buf);
    s->ip.buf = NULL;
    s->ip.len = 0;
    del_timer(s, &s->deadline);
    if (reverse) {
        s->phase = FIRC_ST_UPLOAD;
        /* a public server takes a moment to accept the next test */
        if (!add_timer(s, s->gap_ms, deadline_cb, &s->deadline)) {
            begin_dir(s, false);
        }
        return;
    }
    conclude(s);
}

static void ip_poll_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    firc_speedtest_t *s = ud;
    s->ip_poll = 0;
    int status = 0;
    if (child_gone(&s->ip, &status)) {
        ip_done(s, status);
    } else {
        (void)add_timer(s, REAP_MS, ip_poll_cb, &s->ip_poll);
    }
}

static void ip_cb(firc_loop_t *loop, int fd, uint32_t events, void *ud)
{
    (void)loop;
    (void)fd;
    (void)events;
    firc_speedtest_t *s = ud;
    if (!drain(&s->ip)) {
        close_fd(s, &s->ip);
        ip_poll_cb(s->loop, s);
    }
}

static void deadline_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    firc_speedtest_t *s = ud;
    s->deadline = 0;
    switch (s->phase) {
    case FIRC_ST_PREPARING:
        put_why(s->cur.down.why, sizeof s->cur.down.why, "",
                s->tv_why[0] != 0 ? s->tv_why : "the node did not come up in time", FIRC_SPEEDTEST_WHY);
        conclude(s);
        break;
    case FIRC_ST_DOWNLOAD:
    case FIRC_ST_UPLOAD:
        del_timer(s, &s->ip_poll);
        if (s->ip.fd >= 0) {
            kill_child(s, &s->ip);
            firc_st_dir_t *d = s->phase == FIRC_ST_DOWNLOAD ? &s->cur.down : &s->cur.up;
            snprintf(d->why, sizeof d->why, "iperf3 did not finish in time");
            free(s->ip.buf);
            s->ip.buf = NULL;
            s->ip.len = 0;
            if (s->phase == FIRC_ST_DOWNLOAD) {
                begin_dir(s, false);
            } else {
                conclude(s);
            }
        } else if (s->ip.pid > 0) {
            kill_child(s, &s->ip); /* said all it had to say, then did not exit */
            ip_done(s, -1);
        } else {
            begin_dir(s, false); /* the gap between the directions is over */
        }
        break;
    case FIRC_ST_FINISHING:
        kill_child(s, &s->tv);
        to_idle(s);
        break;
    case FIRC_ST_IDLE:
        break;
    }
}

static void begin_dir(firc_speedtest_t *s, bool reverse)
{
    firc_st_dir_t *d = reverse ? &s->cur.down : &s->cur.up;
    s->phase = reverse ? FIRC_ST_DOWNLOAD : FIRC_ST_UPLOAD;
    const char *argv[24];
    char port[8];
    (void)firc_speedtest_iperf_argv(s->iperf3, s->host, s->port, reverse, port, argv, sizeof argv / sizeof argv[0]);
    s->ip.buf = malloc(OUT_MAX);
    s->ip.len = 0;
    s->ip.tail = false;
    s->ip.trunc = false;
    int rc = s->ip.buf == NULL ? ENOMEM : spawn(argv, NULL, 0, &s->ip.pid, &s->ip.fd);
    if (rc == 0 && firc_loop_add_fd(s->loop, s->ip.fd, EPOLLIN, ip_cb, s) != FIRC_OK) {
        kill_child(s, &s->ip);
        rc = EIO;
    }
    if (rc == 0 && !add_timer(s, s->run_ms, deadline_cb, &s->deadline)) {
        kill_child(s, &s->ip);
        rc = EIO;
    }
    if (rc != 0) {
        s->ip.pid = 0;
        s->ip.fd = -1;
        free(s->ip.buf);
        s->ip.buf = NULL;
        snprintf(d->why, sizeof d->why, "iperf3 not started: %s", strerror(rc));
        if (reverse) {
            begin_dir(s, false);
        } else {
            conclude(s);
        }
    }
}

static void stop_tunnel(firc_speedtest_t *s)
{
    s->phase = FIRC_ST_FINISHING;
    if (s->tv.pid <= 0) {
        close_fd(s, &s->tv);
        to_idle(s);
        return;
    }
    kill(s->tv.pid, SIGTERM);
    if (s->tv.fd < 0) {
        tv_poll_cb(s->loop, s);
        if (s->phase != FIRC_ST_FINISHING) {
            return;
        }
    }
    if (!add_timer(s, s->stop_ms, deadline_cb, &s->deadline)) {
        kill_child(s, &s->tv);
        to_idle(s);
    }
}

static void conclude(firc_speedtest_t *s)
{
    del_timer(s, &s->deadline);
    del_timer(s, &s->ip_poll);
    kill_child(s, &s->ip);
    free(s->ip.buf);
    s->ip.buf = NULL;
    firc_st_result_t *r = &s->cur;
    /* A single node is up before its first check: when it then reported itself down and nothing was measured,
       iperf3's failure is the node's. */
    if (!r->down.ok && !r->up.ok && s->node_down) {
        memcpy(r->down.why, s->tv_why, sizeof r->down.why);
        memcpy(r->up.why, s->tv_why, sizeof r->up.why);
    }
    if (!r->down.ok && !r->up.ok && r->up.why[0] == 0) {
        memcpy(r->up.why, r->down.why, sizeof r->up.why);
    }
    s->outcome = s->stale       ? FIRC_ST_STALE
                 : s->cancelled ? FIRC_ST_CANCELLED
                 : r->down.ok && r->up.ok ? FIRC_ST_DONE
                 : r->down.ok || r->up.ok ? FIRC_ST_PARTIAL
                                          : FIRC_ST_FAILED;
    s->last_why[0] = 0;
    if (s->outcome == FIRC_ST_FAILED) {
        memcpy(s->last_why, r->down.why, sizeof s->last_why);
    }
    if (s->outcome != FIRC_ST_CANCELLED && s->outcome != FIRC_ST_STALE && s->valid != NULL &&
        !s->valid(r->tunnel, r->key, r->fp, s->valid_ud)) {
        s->outcome = FIRC_ST_STALE;
    }
    if (s->outcome == FIRC_ST_STALE) {
        snprintf(s->last_why, sizeof s->last_why, "the node or its tunnel changed during the test");
    }
    if (s->outcome != FIRC_ST_CANCELLED && s->outcome != FIRC_ST_STALE) {
        r->at = (int64_t)time(NULL);
        keep_result(s, r);
    }
    if (s->outcome == FIRC_ST_CANCELLED) {
        snprintf(s->last_why, sizeof s->last_why, "cancelled");
    }
    memcpy(s->last_tunnel, r->tunnel, sizeof s->last_tunnel);
    memcpy(s->last_key, r->key, sizeof s->last_key);
    s->seq++;
    if (s->outcome == FIRC_ST_DONE || s->outcome == FIRC_ST_PARTIAL) {
        FIRC_INFO("speedtest: %s: download %s%.1f, upload %s%.1f Mbit/s via %s", r->tunnel,
                  r->down.ok ? "" : "failed ", r->down.mbps, r->up.ok ? "" : "failed ", r->up.mbps, r->server);
    } else {
        FIRC_INFO("speedtest: %s: %s", r->tunnel, s->last_why);
    }
    stop_tunnel(s);
}

static bool copy_str(char *dst, size_t cap, const char *src)
{
    size_t n = src != NULL ? strlen(src) : 0;
    if (n >= cap) {
        return false;
    }
    memcpy(dst, n > 0 ? src : "", n);
    dst[n] = 0;
    return true;
}

firc_err_t firc_speedtest_start(firc_speedtest_t *s, const firc_st_job_t *j)
{
    if (s->phase != FIRC_ST_IDLE || s->tv.pid > 0 || s->op.buf != NULL) {
        return FIRC_ERR_STATE;
    }
    if (s->ended_ms != 0 && mono_ms() - s->ended_ms < s->cooldown_ms) {
        return FIRC_ERR_AGAIN;
    }
    if (!firc_iperf_host_ok(j->host) || j->port == 0 || j->link == NULL || j->link[0] == 0 ||
        !copy_str(s->host, sizeof s->host, j->host)) {
        return FIRC_ERR_INVAL;
    }
    memset(&s->cur, 0, sizeof s->cur);
    if (!copy_str(s->cur.tunnel, sizeof s->cur.tunnel, j->tunnel) || !copy_str(s->cur.key, sizeof s->cur.key, j->key)) {
        return FIRC_ERR_INVAL;
    }
    s->port = j->port;
    s->cur.fp = j->fp;
    snprintf(s->cur.server, sizeof s->cur.server, "%s:%u", j->host, (unsigned)j->port);
    s->iperf3 = strdup(j->iperf3);
    size_t len = strlen(j->link);
    char *in = s->iperf3 != NULL ? malloc(len + 3) : NULL;
    if (in == NULL) {
        free(s->iperf3);
        s->iperf3 = NULL;
        return FIRC_ERR_NOMEM;
    }
    memcpy(in, j->link, len);
    memcpy(in + len, "\n\n", 3);
    char timeout[16];
    char mark[16];
    snprintf(timeout, sizeof timeout, "%d", j->timeout_s > 0 ? j->timeout_s : 8);
    snprintf(mark, sizeof mark, "0x%x", (unsigned)j->mark);
    const char *argv[24];
    size_t a = 0;
    argv[a++] = j->tunvless;
    argv[a++] = "--control";
    argv[a++] = "--no-retry";
    argv[a++] = "-d";
    argv[a++] = FIRC_SPEEDTEST_DEV;
    argv[a++] = "-a";
    argv[a++] = FIRC_SPEEDTEST_ADDR;
    argv[a++] = "-A";
    argv[a++] = "1";
    argv[a++] = "-t";
    argv[a++] = timeout;
    if (j->mark != 0) {
        argv[a++] = "-m";
        argv[a++] = mark;
    }
    if (j->insecure) {
        argv[a++] = "--insecure";
    }
    if (j->ca != NULL && j->ca[0] != 0) {
        argv[a++] = "--ca";
        argv[a++] = j->ca;
    }
    if (j->fingerprint != NULL && j->fingerprint[0] != 0) {
        argv[a++] = "--fp";
        argv[a++] = j->fingerprint;
    }
    argv[a] = NULL;
    memset(&s->lines, 0, sizeof s->lines);
    s->ready = s->up = s->cancelled = s->stale = s->node_down = false;
    s->tv_why[0] = 0;
    int rc = spawn(argv, in, len + 2, &s->tv.pid, &s->tv.fd);
    free(in);
    if (rc != 0) {
        s->tv.pid = 0;
        s->tv.fd = -1;
        free(s->iperf3);
        s->iperf3 = NULL;
        return firc_err_from_errno(rc);
    }
    s->phase = FIRC_ST_PREPARING;
    if (firc_loop_add_fd(s->loop, s->tv.fd, EPOLLIN, tv_cb, s) != FIRC_OK ||
        !add_timer(s, s->prep_ms, deadline_cb, &s->deadline)) {
        kill_child(s, &s->tv);
        to_idle(s);
        s->ended_ms = 0;
        return FIRC_ERR_SYS;
    }
    FIRC_INFO("speedtest: %s: measuring a node via %s", s->cur.tunnel, s->cur.server);
    return FIRC_OK;
}

void firc_speedtest_cancel(firc_speedtest_t *s)
{
    if (s == NULL || s->phase == FIRC_ST_IDLE || s->phase == FIRC_ST_FINISHING) {
        return;
    }
    s->cancelled = true;
    conclude(s);
}

void firc_speedtest_recheck(firc_speedtest_t *s)
{
    if (s == NULL || s->phase == FIRC_ST_IDLE || s->phase == FIRC_ST_FINISHING || s->valid == NULL ||
        s->valid(s->cur.tunnel, s->cur.key, s->cur.fp, s->valid_ud)) {
        return;
    }
    s->stale = true;
    conclude(s);
}

firc_st_phase_t firc_speedtest_phase(const firc_speedtest_t *s, const char **tunnel, const char **key)
{
    *tunnel = s->cur.tunnel;
    *key = s->cur.key;
    return s->phase;
}

bool firc_speedtest_down_so_far(const firc_speedtest_t *s, double *mbps)
{
    *mbps = s->cur.down.mbps;
    return s->phase != FIRC_ST_IDLE && s->phase != FIRC_ST_FINISHING && s->cur.down.ok;
}

uint64_t firc_speedtest_last(const firc_speedtest_t *s, firc_st_outcome_t *outcome, const char **tunnel,
                             const char **key, const char **why)
{
    *outcome = s->outcome;
    *tunnel = s->last_tunnel;
    *key = s->last_key;
    *why = s->last_why;
    return s->seq;
}

void firc_speedtest_retain(firc_speedtest_t *s, bool (*keep)(const char *tunnel, void *ud), void *ud)
{
    if (s == NULL) {
        return;
    }
    if (s->phase != FIRC_ST_IDLE && s->phase != FIRC_ST_FINISHING && !keep(s->cur.tunnel, ud)) {
        firc_speedtest_cancel(s);
    }
    size_t w = 0;
    for (size_t i = 0; i < s->n_res; i++) {
        if (keep(s->res[i].tunnel, ud)) {
            s->res[w++] = s->res[i];
        }
    }
    s->n_res = w;
}

/* ---- installing iperf3 ---------------------------------------------------------------------------------------- */

static bool said(const char *lower, const char *what)
{
    return strstr(lower, what) != NULL;
}

static void op_judge(firc_speedtest_t *s, int status)
{
    char tail[TAIL_MAX + 1];
    for (size_t i = 0; i < s->op.len; i++) {
        char c = s->op.buf[i];
        tail[i] = c >= 'A' && c <= 'Z' ? (char)(c - 'A' + 'a') : c;
    }
    tail[s->op.len] = 0;
    if (exit_code(status) == 0 && access(s->op_iperf3, X_OK) == 0) {
        s->op_why[0] = 0;
        FIRC_INFO("speedtest: iperf3 installed");
        return;
    }
    if (exit_code(status) == 0) {
        snprintf(s->op_why, sizeof s->op_why, "opkg finished, but iperf3 is not there");
    } else if (said(tail, "no space left") || said(tail, "only have") || said(tail, "insufficient")) {
        snprintf(s->op_why, sizeof s->op_why, "not enough free space for iperf3");
    } else if (said(tail, "could not lock") || said(tail, "opkg.lock")) {
        snprintf(s->op_why, sizeof s->op_why, "another opkg is running; try again later");
    } else if (said(tail, "failed to download") || said(tail, "wget returned") || said(tail, "could not resolve") ||
               said(tail, "download failed") || said(tail, "connection refused") || said(tail, "timed out")) {
        snprintf(s->op_why, sizeof s->op_why, "the Entware repository cannot be reached");
    } else if (said(tail, "unknown package")) {
        snprintf(s->op_why, sizeof s->op_why, "iperf3 is not in the Entware package lists");
    } else {
        size_t n = 0;
        const char *l = last_line(s->op.buf, s->op.len, &n);
        char pre[48];
        snprintf(pre, sizeof pre, "opkg exited with %d: ", exit_code(status));
        put_why(s->op_why, sizeof s->op_why, pre, l, n);
    }
    FIRC_WARN("speedtest: iperf3 not installed: %s", s->op_why);
}

static void op_end(firc_speedtest_t *s)
{
    del_timer(s, &s->op_timer);
    del_timer(s, &s->op_poll);
    free(s->op.buf);
    s->op.buf = NULL;
    s->op.len = 0;
}

static void op_step(firc_speedtest_t *s);

static void op_exited(firc_speedtest_t *s, int status)
{
    if (s->op_step == 0) {
        s->op_step = 1;
        op_step(s); /* a failed update leaves the cached lists, which may still hold iperf3 */
        return;
    }
    op_judge(s, status);
    op_end(s);
}

static void op_poll_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    firc_speedtest_t *s = ud;
    s->op_poll = 0;
    int status = 0;
    if (child_gone(&s->op, &status)) {
        op_exited(s, status);
    } else if (!add_timer(s, REAP_MS, op_poll_cb, &s->op_poll)) {
        kill_child(s, &s->op);
        op_exited(s, -1);
    }
}

static void op_cb(firc_loop_t *loop, int fd, uint32_t events, void *ud)
{
    (void)loop;
    (void)fd;
    (void)events;
    firc_speedtest_t *s = ud;
    if (!drain(&s->op)) {
        close_fd(s, &s->op);
        op_poll_cb(s->loop, s);
    }
}

static void op_timeout_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    firc_speedtest_t *s = ud;
    s->op_timer = 0;
    kill_child(s, &s->op);
    del_timer(s, &s->op_poll);
    snprintf(s->op_why, sizeof s->op_why, "opkg did not finish in time");
    FIRC_WARN("speedtest: iperf3 not installed: %s", s->op_why);
    op_end(s);
}

static void op_step(firc_speedtest_t *s)
{
    const char *update[] = {s->opkg, "update", NULL};
    const char *install[] = {s->opkg, "install", "iperf3", NULL};
    int rc = spawn(s->op_step == 0 ? update : install, NULL, 0, &s->op.pid, &s->op.fd);
    if (rc == 0 && firc_loop_add_fd(s->loop, s->op.fd, EPOLLIN, op_cb, s) != FIRC_OK) {
        kill_child(s, &s->op);
        rc = EIO;
    }
    if (rc == 0 && !add_timer(s, INSTALL_MS, op_timeout_cb, &s->op_timer)) {
        kill_child(s, &s->op);
        rc = EIO;
    }
    if (rc != 0) {
        s->op.pid = 0;
        s->op.fd = -1;
        snprintf(s->op_why, sizeof s->op_why, "opkg not started: %s", strerror(rc));
        op_end(s);
    }
}

firc_err_t firc_speedtest_install(firc_speedtest_t *s, const char *opkg, const char *iperf3)
{
    if (s->phase != FIRC_ST_IDLE || s->op.pid > 0 || s->op.buf != NULL) {
        return FIRC_ERR_STATE;
    }
    char *o = strdup(opkg);
    char *i = strdup(iperf3);
    s->op.buf = malloc(TAIL_MAX + 1);
    if (o == NULL || i == NULL || s->op.buf == NULL) {
        free(o);
        free(i);
        free(s->op.buf);
        s->op.buf = NULL;
        return FIRC_ERR_NOMEM;
    }
    free(s->opkg);
    free(s->op_iperf3);
    s->opkg = o;
    s->op_iperf3 = i;
    s->op.len = 0;
    s->op.tail = true;
    s->op_step = 0;
    s->op_why[0] = 0;
    FIRC_INFO("speedtest: installing iperf3 with opkg");
    op_step(s);
    return FIRC_OK;
}

bool firc_speedtest_installing(const firc_speedtest_t *s, const char **why)
{
    *why = s->op_why;
    return s->op.buf != NULL;
}

/* ---- life ----------------------------------------------------------------------------------------------------- */

firc_speedtest_t *firc_speedtest_new(firc_loop_t *loop, firc_st_valid_fn valid, void *ud)
{
    firc_speedtest_t *s = calloc(1, sizeof *s);
    if (s == NULL) {
        return NULL;
    }
    s->loop = loop;
    s->valid = valid;
    s->valid_ud = ud;
    s->tv.fd = s->ip.fd = s->op.fd = -1;
    firc_speedtest_set_times_for_test(s, 20000, (FIRC_SPEEDTEST_SECONDS + 15) * 1000, 1000, 2000, 2000);
    return s;
}

void firc_speedtest_set_times_for_test(firc_speedtest_t *s, int prep_ms, int run_ms, int gap_ms, int stop_ms,
                                       int cooldown_ms)
{
    s->prep_ms = prep_ms;
    s->run_ms = run_ms;
    s->gap_ms = gap_ms;
    s->stop_ms = stop_ms;
    s->cooldown_ms = cooldown_ms;
}

void firc_speedtest_free(firc_speedtest_t *s)
{
    if (s == NULL) {
        return;
    }
    del_timer(s, &s->deadline);
    del_timer(s, &s->tv_poll);
    del_timer(s, &s->ip_poll);
    del_timer(s, &s->op_timer);
    del_timer(s, &s->op_poll);
    kill_child(s, &s->ip);
    kill_child(s, &s->tv);
    kill_child(s, &s->op);
    free(s->ip.buf);
    free(s->op.buf);
    free(s->iperf3);
    free(s->opkg);
    free(s->op_iperf3);
    free(s->res);
    free(s);
}
