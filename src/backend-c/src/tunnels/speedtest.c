#define _GNU_SOURCE /* NOLINT(bugprone-reserved-identifier) */

#include "firc/speedtest.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <cjson/cJSON.h>

#include "firc/dnswire.h"
#include "firc/log.h"
#include "firc/settings.h"
#include "firc/tunproto.h"

extern char **environ;

#define OUT_MAX ((size_t)256 * 1024)
#define RESULTS_MAX 32
#define REAP_MS 50
#define DEAD_MAX 4
#define DNS_BUF 1024

typedef struct {
    pid_t pid;
    int fd;
    char *buf;
    size_t len;
    bool trunc;
} child_t;

struct firc_speedtest {
    firc_loop_t *loop;
    int prep_ms, run_ms, gap_ms, stop_ms;
    firc_st_phase_t phase;
    firc_st_result_t cur;
    char *iperf3;
    char host[256];
    uint16_t port, port_first, port_last, good;
    unsigned tries;
    bool retry;
    child_t tv, ip;
    firc_tun_lines_t lines;
    bool ready, up, cancelled, node_down;
    char tv_why[FIRC_SPEEDTEST_WHY];
    int deadline, tv_poll, ip_poll, reap_timer;
    pid_t dead[DEAD_MAX];
    size_t n_dead;
    char addr[INET_ADDRSTRLEN];
    char dns_dev[IFNAMSIZ];
    const char *const *dns_servers;
    size_t n_dns, dns_i;
    uint16_t dns_port;
    int dns_ms, dns_fd, dns_timer;
    uint8_t *dns_q;
    size_t dns_qlen, dns_done;
    bool dns_sent;
    uint8_t dns_buf[DNS_BUF];
    firc_st_result_t *res;
    size_t n_res;
    unsigned ended;
};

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

static void reap_cb(firc_loop_t *loop, void *ud);

static void reap(firc_speedtest_t *s)
{
    size_t w = 0;
    for (size_t i = 0; i < s->n_dead; i++) {
        if (waitpid(s->dead[i], NULL, WNOHANG) == 0) {
            s->dead[w++] = s->dead[i];
        }
    }
    s->n_dead = w;
    if (w > 0) {
        (void)add_timer(s, REAP_MS, reap_cb, &s->reap_timer);
    }
}

static void reap_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    firc_speedtest_t *s = ud;
    s->reap_timer = 0;
    reap(s);
}

static void kill_child(firc_speedtest_t *s, child_t *c)
{
    close_fd(s, c);
    if (c->pid > 0) {
        kill(c->pid, SIGKILL);
        if (s->n_dead < DEAD_MAX) {
            s->dead[s->n_dead++] = c->pid;
        }
        c->pid = 0;
        reap(s);
    }
}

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

static int set_nonblock(int fd)
{
    int fl = fcntl(fd, F_GETFL, 0);
    return fl < 0 ? -1 : fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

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

static bool drain(child_t *c)
{
    char tmp[4096];
    for (int i = 0; i < FIRC_TUN_READS; i++) {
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
        if (c->len + k <= OUT_MAX) {
            memcpy(c->buf + c->len, tmp, k);
            c->len += k;
        } else {
            c->trunc = true;
        }
    }
    return true;
}

static const cJSON *path2(const cJSON *o, const char *a, const char *b)
{
    return cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(o, a), b);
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
        while (n < len && out[n] != '\n' && out[n] != '\r') {
            n++;
        }
        put_why(why, cap, n > 0 ? "" : "iperf3 gave no result", out, n);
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

uint64_t firc_speedtest_stamp(const firc_speedtest_t *s)
{
    return s != NULL ? (uint64_t)s->ended << 8 | (uint64_t)s->phase : FIRC_ST_IDLE;
}

static void begin_dir(firc_speedtest_t *s, bool reverse);
static void conclude(firc_speedtest_t *s);
static void deadline_cb(firc_loop_t *loop, void *ud);

static void to_idle(firc_speedtest_t *s)
{
    del_timer(s, &s->deadline);
    del_timer(s, &s->tv_poll);
    del_timer(s, &s->ip_poll);
    s->phase = FIRC_ST_IDLE;
    s->ended++;
    free(s->iperf3);
    s->iperf3 = NULL;
}

static void tv_reaped(firc_speedtest_t *s)
{
    if (s->phase == FIRC_ST_IDLE) {
        return;
    }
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

static const char *const DNS_SERVERS[] = {"1.1.1.1", "8.8.8.8"};

static void dns_close(firc_speedtest_t *s)
{
    del_timer(s, &s->dns_timer);
    if (s->dns_fd >= 0) {
        (void)firc_loop_del_fd(s->loop, s->dns_fd);
        close(s->dns_fd);
        s->dns_fd = -1;
    }
    free(s->dns_q);
    s->dns_q = NULL;
}

static void dns_fail(firc_speedtest_t *s)
{
    dns_close(s);
    snprintf(s->cur.down.why, sizeof s->cur.down.why, "could not resolve %.80s through the node", s->host);
    conclude(s);
}

static bool dns_answer(firc_speedtest_t *s)
{
    firc_dns_msg_t *m = NULL;
    bool ok = false;
    if (firc_dns_msg_parse(s->dns_buf + 2, s->dns_done - 2, &m) == FIRC_OK && (m->flags & 0x000fU) == 0) {
        for (size_t i = 0; i < m->n_answers && !ok; i++) {
            const firc_dns_rr_t *a = &m->answers[i];
            ok = a->rtype == FIRC_DNS_TYPE_A && a->rdata_len == 4 &&
                 inet_ntop(AF_INET, a->rdata, s->addr, sizeof s->addr) != NULL;
        }
    }
    firc_dns_msg_free(m);
    return ok;
}

static void dns_try(firc_speedtest_t *s);

static void dns_cb(firc_loop_t *loop, int fd, uint32_t events, void *ud)
{
    (void)loop;
    (void)events;
    firc_speedtest_t *s = ud;
    if (!s->dns_sent) {
        int err = 0;
        socklen_t el = sizeof err;
        bool up = getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el) == 0 && err == 0;
        ssize_t w = up ? send(fd, s->dns_q + s->dns_done, s->dns_qlen - s->dns_done, MSG_NOSIGNAL) : -1;
        if (!up || (w < 0 && errno != EAGAIN)) {
            dns_try(s);
            return;
        }
        s->dns_done += w > 0 ? (size_t)w : 0;
        if (s->dns_done == s->dns_qlen) {
            s->dns_done = 0;
            s->dns_sent = true;
            (void)firc_loop_mod_fd(s->loop, fd, EPOLLIN);
        }
        return;
    }
    ssize_t n = recv(fd, s->dns_buf + s->dns_done, sizeof s->dns_buf - s->dns_done, 0);
    if (n < 0 && errno == EAGAIN) {
        return;
    }
    s->dns_done += n > 0 ? (size_t)n : 0;
    size_t want = s->dns_done >= 2 ? 2 + ((size_t)s->dns_buf[0] << 8U | (size_t)s->dns_buf[1]) : SIZE_MAX;
    if (n > 0 && s->dns_done < want && s->dns_done < sizeof s->dns_buf) {
        return;
    }
    if (s->dns_done >= want && dns_answer(s)) {
        dns_close(s);
        begin_dir(s, true);
        return;
    }
    dns_try(s);
}

static uint8_t *dns_query(const char *host, size_t *len)
{
    firc_dns_question_t q = {.qtype = FIRC_DNS_TYPE_A, .qclass = FIRC_DNS_CLASS_IN};
    firc_dns_msg_t m = {.id = (uint16_t)getpid(), .flags = FIRC_DNS_FLAG_RD, .questions = &q, .n_questions = 1};
    uint8_t *wire = NULL;
    size_t n = 0;
    if (!firc_dns_name_from_text(host, q.name, &q.name_len) || firc_dns_msg_pack(&m, &wire, &n) != FIRC_OK) {
        return NULL;
    }
    uint8_t *out = malloc(n + 2);
    if (out != NULL) {
        out[0] = (uint8_t)(n >> 8);
        out[1] = (uint8_t)n;
        memcpy(out + 2, wire, n);
        *len = n + 2;
    }
    free(wire);
    return out;
}

static void dns_try(firc_speedtest_t *s)
{
    if (s->dns_fd >= 0) {
        (void)firc_loop_del_fd(s->loop, s->dns_fd);
        close(s->dns_fd);
        s->dns_fd = -1;
    }
    while (s->dns_i < s->n_dns) {
        struct sockaddr_in to;
        memset(&to, 0, sizeof to);
        to.sin_family = AF_INET;
        to.sin_port = htons(s->dns_port);
        int fd = inet_pton(AF_INET, s->dns_servers[s->dns_i++], &to.sin_addr) == 1
                     ? socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0)
                     : -1;
        if (fd >= 0 &&
            setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, s->dns_dev, (socklen_t)strlen(s->dns_dev)) == 0 &&
            (connect(fd, (struct sockaddr *)&to, sizeof to) == 0 || errno == EINPROGRESS) &&
            firc_loop_add_fd(s->loop, fd, EPOLLOUT, dns_cb, s) == FIRC_OK) {
            s->dns_fd = fd;
            s->dns_done = 0;
            s->dns_sent = false;
            return;
        }
        if (fd >= 0) {
            close(fd);
        }
    }
    dns_fail(s);
}

static void dns_timeout_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    firc_speedtest_t *s = ud;
    s->dns_timer = 0;
    dns_fail(s);
}

static void resolve(firc_speedtest_t *s)
{
    struct in_addr a;
    if (inet_pton(AF_INET, s->host, &a) == 1 && inet_ntop(AF_INET, &a, s->addr, sizeof s->addr) != NULL) {
        begin_dir(s, true);
        return;
    }
    del_timer(s, &s->deadline);
    s->dns_i = 0;
    s->dns_q = dns_query(s->host, &s->dns_qlen);
    if (s->dns_q == NULL || !add_timer(s, s->dns_ms, dns_timeout_cb, &s->dns_timer)) {
        dns_fail(s);
        return;
    }
    dns_try(s);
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
            s->node_down = true;
            if (s->phase != FIRC_ST_IDLE && s->phase != FIRC_ST_FINISHING) {
                conclude(s);
            }
            return;
        }
        if (s->phase == FIRC_ST_PREPARING && s->ready && s->up && s->dns_q == NULL) {
            resolve(s);
        }
        return;
    }
    size_t skip = 0;
    if (firc_tun_err_level(line, len, &skip) >= FIRC_LOG_ERROR && skip < len) {
        put_why(s->tv_why, sizeof s->tv_why, "", line + skip, len - skip);
    }
}

static void tv_cb(firc_loop_t *loop, int fd, uint32_t events, void *ud)
{
    (void)loop;
    (void)events;
    firc_speedtest_t *s = ud;
    char buf[4096];
    for (int i = 0; i < FIRC_TUN_READS; i++) {
        ssize_t n = read(fd, buf, sizeof buf);
        if (n > 0) {
            (void)firc_tun_lines_feed(&s->lines, buf, (size_t)n, tv_line, s);
            if (s->tv.fd < 0) {
                return;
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
            snprintf(d->why, sizeof d->why, "iperf3 exited with %d",
                     status >= 0 && WIFEXITED(status) ? WEXITSTATUS(status) : -1);
        }
    }
    free(s->ip.buf);
    s->ip.buf = NULL;
    s->ip.len = 0;
    del_timer(s, &s->deadline);
    bool busy = !d->ok && strstr(d->why, "the server is busy") != NULL;
    if (busy && ++s->tries <= (unsigned)(s->port_last - s->port_first)) {
        s->port = s->port == s->port_last ? s->port_first : (uint16_t)(s->port + 1);
        s->retry = true;
        begin_dir(s, reverse);
        return;
    }
    if (busy) {
        snprintf(d->why, sizeof d->why, "busy");
        FIRC_INFO("speedtest: %s: server busy on all ports %s", s->cur.tunnel, s->cur.ports);
    }
    if (d->ok) {
        s->good = s->port;
        snprintf(s->cur.server, sizeof s->cur.server, "%s:%u", s->host, (unsigned)s->port);
    }
    if (reverse) {
        s->phase = FIRC_ST_UPLOAD;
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
        if (s->ip.pid <= 0) {
            begin_dir(s, false);
            break;
        }
        snprintf(s->phase == FIRC_ST_DOWNLOAD ? s->cur.down.why : s->cur.up.why, FIRC_SPEEDTEST_WHY,
                 "iperf3 did not finish in time");
        conclude(s);
        break;
    case FIRC_ST_FINISHING:
        close_fd(s, &s->tv);
        if (s->tv.pid > 0) {
            kill(s->tv.pid, SIGKILL);
        }
        del_timer(s, &s->tv_poll);
        tv_poll_cb(s->loop, s);
        break;
    case FIRC_ST_IDLE:
        break;
    }
}

static void begin_dir(firc_speedtest_t *s, bool reverse)
{
    firc_st_dir_t *d = reverse ? &s->cur.down : &s->cur.up;
    s->phase = reverse ? FIRC_ST_DOWNLOAD : FIRC_ST_UPLOAD;
    if (!s->retry) {
        s->port = s->good;
        s->tries = 0;
    }
    s->retry = false;
    char port[8];
    snprintf(port, sizeof port, "%u", (unsigned)s->port);
    const char *argv[] = {s->iperf3, "-c", s->addr, "-p", port, "-4", "-t", "10", "-P", "1", "-J",
                          "--connect-timeout", "5000", "--bind-dev", FIRC_SPEEDTEST_DEV, reverse ? "-R" : NULL, NULL};
    s->ip.buf = malloc(OUT_MAX);
    s->ip.len = 0;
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
        conclude(s);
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
        del_timer(s, &s->tv_poll);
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
    dns_close(s);
    del_timer(s, &s->deadline);
    del_timer(s, &s->ip_poll);
    kill_child(s, &s->ip);
    free(s->ip.buf);
    s->ip.buf = NULL;
    firc_st_result_t *r = &s->cur;
    if (s->node_down && !r->down.ok) {
        memcpy(r->down.why, s->tv_why, sizeof r->down.why);
    }
    if (s->node_down && !r->up.ok) {
        memcpy(r->up.why, s->tv_why, sizeof r->up.why);
    }
    if (!r->down.ok && !r->up.ok && r->up.why[0] == 0) {
        memcpy(r->up.why, r->down.why, sizeof r->up.why);
    }
    if (s->cancelled) {
        FIRC_INFO("speedtest: %s: cancelled", r->tunnel);
    } else {
        r->at = (int64_t)time(NULL);
        keep_result(s, r);
        FIRC_INFO("speedtest: %s: download %.1f Mbit/s%s%s, upload %.1f Mbit/s%s%s via %s", r->tunnel, r->down.mbps,
                  r->down.ok ? "" : ", failed: ", r->down.why, r->up.mbps, r->up.ok ? "" : ", failed: ", r->up.why,
                  r->server);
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
    if (s->phase != FIRC_ST_IDLE || s->tv.pid > 0) {
        return FIRC_ERR_STATE;
    }
    uint16_t last = j->port_last != 0 ? j->port_last : j->port;
    if (!firc_iperf_host_ok(j->host) || j->port == 0 || last < j->port || last - j->port >= 64 || j->link == NULL ||
        j->link[0] == 0 ||
        !copy_str(s->host, sizeof s->host, j->host)) {
        return FIRC_ERR_INVAL;
    }
    memset(&s->cur, 0, sizeof s->cur);
    if (!copy_str(s->cur.tunnel, sizeof s->cur.tunnel, j->tunnel) || !copy_str(s->cur.key, sizeof s->cur.key, j->key)) {
        return FIRC_ERR_INVAL;
    }
    s->port = s->port_first = s->good = j->port;
    s->port_last = last;
    s->retry = false;
    s->cur.fp = j->fp;
    snprintf(s->cur.server, sizeof s->cur.server, "%s:%u", j->host, (unsigned)j->port);
    if (last != j->port) {
        snprintf(s->cur.ports, sizeof s->cur.ports, "%u-%u", (unsigned)j->port, (unsigned)last);
    } else {
        snprintf(s->cur.ports, sizeof s->cur.ports, "%u", (unsigned)j->port);
    }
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
    if (j->check_url != NULL && j->check_url[0] != 0) {
        argv[a++] = "--check-url";
        argv[a++] = j->check_url;
    }
    argv[a] = NULL;
    memset(&s->lines, 0, sizeof s->lines);
    s->ready = s->up = s->cancelled = s->node_down = false;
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

firc_st_phase_t firc_speedtest_phase(const firc_speedtest_t *s, const char **tunnel, const char **key)
{
    *tunnel = s->cur.tunnel;
    *key = s->cur.key;
    return s->phase;
}

firc_speedtest_t *firc_speedtest_new(firc_loop_t *loop)
{
    firc_speedtest_t *s = calloc(1, sizeof *s);
    if (s == NULL) {
        return NULL;
    }
    s->loop = loop;
    s->tv.fd = s->ip.fd = s->dns_fd = -1;
    firc_speedtest_set_times_for_test(s, 20000, 25000, 1000, 2000);
    firc_speedtest_set_dns_for_test(s, FIRC_SPEEDTEST_DEV, DNS_SERVERS, 2, 53, 3000);
    return s;
}

void firc_speedtest_set_dns_for_test(firc_speedtest_t *s, const char *dev, const char *const *servers, size_t n,
                                     uint16_t port, int ms)
{
    snprintf(s->dns_dev, sizeof s->dns_dev, "%s", dev);
    s->dns_servers = servers;
    s->n_dns = n;
    s->dns_port = port;
    s->dns_ms = ms;
}

void firc_speedtest_set_times_for_test(firc_speedtest_t *s, int prep_ms, int run_ms, int gap_ms, int stop_ms)
{
    s->prep_ms = prep_ms;
    s->run_ms = run_ms;
    s->gap_ms = gap_ms;
    s->stop_ms = stop_ms;
}

void firc_speedtest_free(firc_speedtest_t *s)
{
    if (s == NULL) {
        return;
    }
    del_timer(s, &s->deadline);
    del_timer(s, &s->tv_poll);
    del_timer(s, &s->ip_poll);
    del_timer(s, &s->reap_timer);
    dns_close(s);
    kill_child(s, &s->ip);
    kill_child(s, &s->tv);
    for (int i = 0; i < 100 && s->n_dead > 0; i++) {
        struct timespec ms10 = {0, 10000000};
        nanosleep(&ms10, NULL);
        reap(s);
    }
    del_timer(s, &s->reap_timer);
    free(s->ip.buf);
    free(s->iperf3);
    free(s->res);
    free(s);
}
