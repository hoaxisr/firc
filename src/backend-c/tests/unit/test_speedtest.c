#define _GNU_SOURCE /* NOLINT(bugprone-reserved-identifier) */
#include "greatest.h"
#include "tmpdirs.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "firc/loop.h"
#include "firc/settings.h"
#include "firc/speedtest.h"

#define TV "tests/unit/fixtures/fake_speed_tunvless.sh"
#define IP "tests/unit/fixtures/fake_iperf3.sh"
#define LINK "vless://00000000-0000-4000-8000-000000000001@a.example.invalid:443?security=none#A"

typedef struct {
    firc_loop_t *loop;
    firc_speedtest_t *st;
    char dir[64];
    char tv_argv[128], tv_pid[128], tv_in[128], ip_argv[128], ip_pids[128];
} fx_t;

static fx_t g_fx;

static int64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void setup(void *ud)
{
    (void)ud;
    memset(&g_fx, 0, sizeof g_fx);
    snprintf(g_fx.dir, sizeof g_fx.dir, "/tmp/firc_speedtest_XXXXXX");
    if (tmpdirs_make(g_fx.dir) == NULL || firc_loop_create(&g_fx.loop) != FIRC_OK) {
        abort();
    }
#define AT(f, name) snprintf(g_fx.f, sizeof g_fx.f, "%s/" name, g_fx.dir)
    AT(tv_argv, "tv_argv");
    AT(tv_pid, "tv_pid");
    AT(tv_in, "tv_in");
    AT(ip_argv, "ip_argv");
    AT(ip_pids, "ip_pids");
#undef AT
    setenv("FAKE_TV_ARGV", g_fx.tv_argv, 1);
    setenv("FAKE_TV_PID", g_fx.tv_pid, 1);
    setenv("FAKE_TV_STDIN", g_fx.tv_in, 1);
    setenv("FAKE_IPERF_ARGV", g_fx.ip_argv, 1);
    setenv("FAKE_IPERF_PIDS", g_fx.ip_pids, 1);
    unsetenv("FAKE_TV_MODE");
    unsetenv("FAKE_IPERF_MODE");
    unsetenv("FAKE_IPERF_UP");
    unsetenv("FAKE_IPERF_BUSY");
    g_fx.st = firc_speedtest_new(g_fx.loop);
    if (g_fx.st == NULL) {
        abort();
    }
    firc_speedtest_set_times_for_test(g_fx.st, 3000, 3000, 20, 1000);
}

static void teardown(void *ud)
{
    (void)ud;
    firc_speedtest_free(g_fx.st);
    firc_loop_destroy(g_fx.loop);
    while (waitpid(-1, NULL, WNOHANG) > 0) {
    }
    tmpdirs_sweep();
}

typedef bool (*pred_fn)(void);

typedef struct {
    int64_t deadline;
    pred_fn until;
} wait_t;

static void tick(firc_loop_t *loop, void *ud)
{
    wait_t *w = ud;
    if ((w->until != NULL && w->until()) || now_ms() >= w->deadline) {
        firc_loop_stop(loop);
    }
}

static void run_until(int ms, pred_fn until)
{
    wait_t w = {now_ms() + ms, until};
    int timer = 0;
    firc_loop_add_timer(g_fx.loop, 10, 10, tick, &w, &timer);
    firc_loop_run(g_fx.loop);
    firc_loop_del_timer(g_fx.loop, timer);
}

static firc_st_phase_t phase(void)
{
    const char *t = NULL;
    const char *k = NULL;
    return firc_speedtest_phase(g_fx.st, &t, &k);
}

static bool idle(void)
{
    return phase() == FIRC_ST_IDLE;
}

static bool downloading(void)
{
    return phase() == FIRC_ST_DOWNLOAD;
}

static size_t slurp(const char *path, char *buf, size_t cap)
{
    buf[0] = 0;
    FILE *f = fopen(path, "re");
    if (f == NULL) {
        return 0;
    }
    size_t n = fread(buf, 1, cap - 1, f);
    buf[n] = 0;
    fclose(f);
    return n;
}

static pid_t first_pid(const char *path)
{
    char buf[256];
    slurp(path, buf, sizeof buf);
    return (pid_t)atoi(buf);
}

static bool children_up(void)
{
    return downloading() && first_pid(g_fx.tv_pid) > 0 && first_pid(g_fx.ip_pids) > 0;
}

static bool gone(pid_t pid)
{
    return pid > 0 && kill(pid, 0) != 0 && errno == ESRCH;
}

static pid_t g_pid;

static bool g_pid_gone(void)
{
    return gone(g_pid);
}

static bool gone_soon(pid_t pid)
{
    g_pid = pid;
    run_until(1000, g_pid_gone);
    return gone(pid);
}

static firc_st_job_t job(void)
{
    firc_st_job_t j = {.tunvless = TV,
                       .iperf3 = IP,
                       .tunnel = "t1",
                       .key = "s1:A",
                       .link = LINK,
                       .fp = 42,
                       .mark = 0x1234,
                       .insecure = true,
                       .ca = "/opt/etc/ca.pem",
                       .fingerprint = "firefox",
                       .timeout_s = 7,
                       .host = "192.0.2.10",
                       .port = 5300};
    return j;
}

static const firc_st_result_t *result(void)
{
    return firc_speedtest_result(g_fx.st, "t1", "s1:A", 42);
}

/* catches: a server name that iperf3 could read as an option or a second argument let through */
TEST only_names_and_ipv4_reach_iperf3_as_its_server(void)
{
    const char *good[] = {"iperf3-vie-at.alwyzon.net", "10.0.0.1", "localhost", "a-b.c9", "x.Y.z"};
    const char *bad[] = {"",          "-R",        "--bind-dev=eth0", "a b",       "a;b", "$(reboot)",   "a..b",
                         "-a.example", "a-.example", "1.2.3.999",       "::1",       "[::1]", "a.example:1", "a/b",
                         "a_b.example", "a\nb",       ".a",              "a."};
    for (size_t i = 0; i < sizeof good / sizeof good[0]; i++) {
        ASSERTm(good[i], firc_iperf_host_ok(good[i]));
    }
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        ASSERT_FALSEm(bad[i], firc_iperf_host_ok(bad[i]));
    }
    char longest[256];
    memset(longest, 'a', sizeof longest);
    for (size_t i = 63; i < 253; i += 64) {
        longest[i] = '.';
    }
    longest[253] = 0;
    ASSERT(firc_iperf_host_ok(longest));
    longest[253] = 'a';
    longest[254] = 0;
    ASSERT_FALSE(firc_iperf_host_ok(longest));
    ASSERT_FALSE(firc_iperf_host_ok(NULL));
    PASS();
}

#define RUN_JSON(rev, bps, bytes)                                                                             \
    "{\n\t\"start\":\t{\"test_start\": {\"protocol\": \"TCP\", \"reverse\": " rev "}},\n\t\"end\":\t{"      \
    "\"sum_sent\": {\"bytes\": 99, \"bits_per_second\": 999000000}, \"sum_received\": {\"bytes\": " bytes  \
    ", \"seconds\": 10.0, \"bits_per_second\": " bps "}}\n}\n"

/* catches: the sender's rate or the other direction taken, or an error or empty output read as a speed */
TEST the_receiver_total_of_the_asked_direction_is_the_speed(void)
{
    double mbps = -1;
    char why[FIRC_SPEEDTEST_WHY];
    const char down[] = "iperf3: warning: something\n" RUN_JSON("1", "218400000", "273000000");
    ASSERT(firc_speedtest_parse(down, strlen(down), true, &mbps, why, sizeof why));
    ASSERT_IN_RANGE(218.4, mbps, 0.001);
    ASSERT_STR_EQ("", why);
    ASSERT_FALSE(firc_speedtest_parse(down, strlen(down), false, &mbps, why, sizeof why));
    ASSERT_STR_EQ("iperf3 measured the other direction", why);

    const char nothing[] = RUN_JSON("1", "0", "0");
    ASSERT_FALSE(firc_speedtest_parse(nothing, strlen(nothing), true, &mbps, why, sizeof why));
    ASSERT_STR_EQ("no data passed", why);

    const char busy[] = "{\"start\": {}, \"end\": {}, \"error\": \"the server is busy running a test.\\ttry again\"}";
    ASSERT_FALSE(firc_speedtest_parse(busy, strlen(busy), true, &mbps, why, sizeof why));
    ASSERT_STR_EQ("iperf3: the server is busy running a test. try again", why);

    ASSERT_FALSE(firc_speedtest_parse("", 0, true, &mbps, why, sizeof why));
    ASSERT_STR_EQ("iperf3 gave no result", why);

    const char no_total[] = "{\"start\": {\"test_start\": {\"reverse\": 0}}, \"end\": {}}";
    ASSERT_FALSE(firc_speedtest_parse(no_total, strlen(no_total), false, &mbps, why, sizeof why));
    ASSERT_STR_EQ("iperf3 gave no total", why);
    ASSERT_EQ(0.0, mbps);
    PASS();
}

TEST a_test_tunnel_carries_the_check_url(void)
{
    firc_st_job_t j = job();
    j.check_url = "http://check.test/gen_204";
    ASSERT_EQ(FIRC_OK, firc_speedtest_start(g_fx.st, &j));
    run_until(8000, idle);
    ASSERT(idle());
    char buf[2048];
    slurp(g_fx.tv_argv, buf, sizeof buf);
    ASSERT_STR_EQ("--control\n--no-retry\n-d\nfircspeed0\n-a\n203.0.113.254/32\n-A\n1\n-t\n7\n-m\n0x1234\n"
                  "--insecure\n--ca\n/opt/etc/ca.pem\n--fp\nfirefox\n--check-url\nhttp://check.test/gen_204\n",
                  buf);
    PASS();
}

/* catches: the link on the command line, tunnel options dropped, iperf3 unbound, directions swapped, children left */
TEST a_test_measures_download_then_upload_through_its_own_tunnel(void)
{
    firc_st_job_t j = job();
    ASSERT_EQ(FIRC_OK, firc_speedtest_start(g_fx.st, &j));
    ASSERT_EQ(FIRC_ST_PREPARING, phase());
    run_until(8000, idle);
    ASSERT(idle());
    const firc_st_result_t *r = result();
    ASSERT(r != NULL);
    ASSERT(r->down.ok && r->up.ok);
    ASSERT_IN_RANGE(218.4, r->down.mbps, 0.001);
    ASSERT_IN_RANGE(184.2, r->up.mbps, 0.001);
    ASSERT_STR_EQ("192.0.2.10:5300", r->server);
    ASSERT(r->at > 0);
    ASSERT_EQ(NULL, firc_speedtest_result(g_fx.st, "t1", "s1:A", 43));

    char buf[2048];
    slurp(g_fx.tv_argv, buf, sizeof buf);
    ASSERT_STR_EQ("--control\n--no-retry\n-d\nfircspeed0\n-a\n203.0.113.254/32\n-A\n1\n-t\n7\n-m\n0x1234\n"
                  "--insecure\n--ca\n/opt/etc/ca.pem\n--fp\nfirefox\n",
                  buf);
    slurp(g_fx.tv_in, buf, sizeof buf);
    ASSERT_STR_EQ(LINK "\n", buf);
    slurp(g_fx.ip_argv, buf, sizeof buf);
    ASSERT_STR_EQ("-c 192.0.2.10 -p 5300 -4 -t 10 -P 1 -J --connect-timeout 5000 --bind-dev fircspeed0 -R\n"
                  "-c 192.0.2.10 -p 5300 -4 -t 10 -P 1 -J --connect-timeout 5000 --bind-dev fircspeed0\n",
                  buf);
    ASSERT(gone_soon(first_pid(g_fx.tv_pid)));
    ASSERT(gone_soon(first_pid(g_fx.ip_pids)));
    PASS();
}

/* catches: iperf3 started while the node does not answer, or the node's failure not kept */
TEST a_node_that_does_not_answer_fails_before_iperf3_runs(void)
{
    setenv("FAKE_TV_MODE", "down", 1);
    firc_st_job_t j = job();
    ASSERT_EQ(FIRC_OK, firc_speedtest_start(g_fx.st, &j));
    run_until(8000, idle);
    char buf[64];
    ASSERT_EQ(0, slurp(g_fx.ip_argv, buf, sizeof buf));
    const firc_st_result_t *r = result();
    ASSERT(r != NULL);
    ASSERT_FALSE(r->down.ok || r->up.ok);
    ASSERT_STR_EQ("the node does not answer: connection refused", r->down.why);
    ASSERT_STR_EQ(r->down.why, r->up.why);
    PASS();
}

/* catches: a node that goes down mid-test waited out to iperf3's deadline, or its reason lost */
TEST a_node_that_goes_down_mid_test_ends_it_at_once(void)
{
    setenv("FAKE_TV_MODE", "later", 1);
    setenv("FAKE_IPERF_MODE", "hang", 1);
    firc_st_job_t j = job();
    int64_t t0 = now_ms();
    ASSERT_EQ(FIRC_OK, firc_speedtest_start(g_fx.st, &j));
    run_until(8000, idle);
    ASSERT(now_ms() - t0 < 2000);
    const firc_st_result_t *r = result();
    ASSERT(r != NULL);
    ASSERT_FALSE(r->down.ok || r->up.ok);
    ASSERT_STR_EQ("the node does not answer: connection reset", r->down.why);
    ASSERT(gone_soon(first_pid(g_fx.ip_pids)));
    PASS();
}

/* catches: iperf3 kept running after its tunnel died, an upload without a tunnel, or a warning given as the reason */
TEST a_tunnel_that_dies_mid_test_stops_iperf3_and_fails_closed(void)
{
    setenv("FAKE_TV_MODE", "die", 1);
    setenv("FAKE_IPERF_MODE", "hang", 1);
    firc_st_job_t j = job();
    ASSERT_EQ(FIRC_OK, firc_speedtest_start(g_fx.st, &j));
    run_until(8000, idle);
    const firc_st_result_t *r = result();
    ASSERT(r != NULL);
    ASSERT_FALSE(r->down.ok || r->up.ok);
    ASSERT_STR_EQ("the test tunnel stopped: no reason given", r->down.why);
    ASSERT(gone_soon(first_pid(g_fx.ip_pids)));
    char buf[512];
    slurp(g_fx.ip_argv, buf, sizeof buf);
    ASSERT(strchr(buf, '\n') == buf + strlen(buf) - 1);
    PASS();
}

/* catches: a cancel that keeps a result or leaves a child, or a tunnel deaf to SIGTERM never killed */
TEST a_cancel_stops_every_child_and_keeps_nothing(void)
{
    setenv("FAKE_TV_MODE", "stubborn", 1);
    setenv("FAKE_IPERF_MODE", "hang", 1);
    firc_speedtest_set_times_for_test(g_fx.st, 3000, 3000, 10, 200);
    firc_st_job_t j = job();
    ASSERT_EQ(FIRC_OK, firc_speedtest_start(g_fx.st, &j));
    run_until(5000, children_up);
    ASSERT(downloading());
    firc_speedtest_cancel(g_fx.st);
    ASSERT_EQ(FIRC_ST_FINISHING, phase());
    ASSERT_EQ(FIRC_ERR_STATE, firc_speedtest_start(g_fx.st, &j));
    run_until(3000, idle);
    ASSERT(idle());
    ASSERT(gone_soon(first_pid(g_fx.ip_pids)));
    ASSERT(gone_soon(first_pid(g_fx.tv_pid)));
    ASSERT_EQ(NULL, result());
    PASS();
}

/* catches: a second test run beside the first (two tunnels on one device), or a bad server or link started */
TEST one_test_at_a_time_and_only_with_a_valid_server(void)
{
    firc_st_job_t j = job();
    ASSERT_EQ(FIRC_OK, firc_speedtest_start(g_fx.st, &j));
    ASSERT_EQ(FIRC_ERR_STATE, firc_speedtest_start(g_fx.st, &j));
    run_until(8000, idle);
    j.host = "-R";
    ASSERT_EQ(FIRC_ERR_INVAL, firc_speedtest_start(g_fx.st, &j));
    j.host = "192.0.2.10";
    j.port = 0;
    ASSERT_EQ(FIRC_ERR_INVAL, firc_speedtest_start(g_fx.st, &j));
    j.port = 5201;
    j.link = "";
    ASSERT_EQ(FIRC_ERR_INVAL, firc_speedtest_start(g_fx.st, &j));
    ASSERT(idle());
    PASS();
}

TEST children_that_never_pause_end_at_the_deadline_too(void)
{
    static const char *const modes[][2] = {{"ok", "chatty"}, {"chatty", "hang"}};
    for (int i = 0; i < 2; i++) {
        setenv("FAKE_TV_MODE", modes[i][0], 1);
        setenv("FAKE_IPERF_MODE", modes[i][1], 1);
        firc_speedtest_set_times_for_test(g_fx.st, 3000, 300, 20, 1000);
        firc_st_job_t j = job();
        int64_t t0 = now_ms();
        ASSERT_EQ(FIRC_OK, firc_speedtest_start(g_fx.st, &j));
        run_until(5000, idle);
        ASSERT(now_ms() - t0 < 2000);
        ASSERT(result() != NULL);
        ASSERT_STR_EQ("iperf3 did not finish in time", result()->down.why);
        ASSERT(gone_soon(first_pid(g_fx.tv_pid)));
    }
    PASS();
}

TEST a_long_answer_of_iperf3_is_read_to_its_end(void)
{
    setenv("FAKE_IPERF_MODE", "long", 1);
    firc_st_job_t j = job();
    ASSERT_EQ(FIRC_OK, firc_speedtest_start(g_fx.st, &j));
    run_until(8000, idle);
    ASSERT(result() != NULL);
    ASSERT(result()->down.ok && result()->up.ok);
    PASS();
}

TEST the_last_words_of_a_dead_tunnel_are_its_reason(void)
{
    setenv("FAKE_TV_MODE", "dielast", 1);
    setenv("FAKE_IPERF_MODE", "hang", 1);
    firc_st_job_t j = job();
    ASSERT_EQ(FIRC_OK, firc_speedtest_start(g_fx.st, &j));
    run_until(8000, idle);
    ASSERT(result() != NULL);
    ASSERT_STR_EQ("the test tunnel stopped: out of memory", result()->down.why);
    PASS();
}

/* catches: the reason an iperf3 refused to run replaced by its usage text, or lost */
TEST an_iperf3_that_cannot_run_says_why(void)
{
    setenv("FAKE_IPERF_MODE", "garbage", 1);
    firc_st_job_t j = job();
    ASSERT_EQ(FIRC_OK, firc_speedtest_start(g_fx.st, &j));
    run_until(8000, idle);
    const firc_st_result_t *r = result();
    ASSERT(r != NULL);
    ASSERT_FALSE(r->down.ok || r->up.ok);
    ASSERT_STR_EQ(IP ": unrecognized option '--bind-dev'", r->down.why);
    PASS();
}

/* catches: a poll timer left behind by the tunnel's stop firing later and overwriting a good result */
TEST a_tunnel_that_closed_its_output_leaves_the_result_alone(void)
{
    setenv("FAKE_TV_MODE", "deaf", 1);
    firc_st_job_t j = job();
    ASSERT_EQ(FIRC_OK, firc_speedtest_start(g_fx.st, &j));
    run_until(8000, idle);
    ASSERT(idle());
    run_until(400, NULL);
    const firc_st_result_t *r = result();
    ASSERT(r != NULL);
    ASSERT(r->down.ok && r->up.ok);
    ASSERT(idle());
    PASS();
}

/* catches: a hung iperf3 holding the test past its deadline, or its children left behind */
TEST a_hung_iperf3_ends_at_its_deadline(void)
{
    setenv("FAKE_IPERF_MODE", "hang", 1);
    firc_speedtest_set_times_for_test(g_fx.st, 3000, 300, 20, 1000);
    firc_st_job_t j = job();
    ASSERT_EQ(FIRC_OK, firc_speedtest_start(g_fx.st, &j));
    run_until(5000, idle);
    const firc_st_result_t *r = result();
    ASSERT(r != NULL);
    ASSERT_FALSE(r->down.ok || r->up.ok);
    ASSERT_STR_EQ("iperf3 did not finish in time", r->down.why);
    ASSERT(gone_soon(first_pid(g_fx.ip_pids)));
    ASSERT(gone_soon(first_pid(g_fx.tv_pid)));
    PASS();
}

/* catches: an upload failure dropping the measured download, or the upload's reason lost */
TEST an_upload_failure_keeps_the_download(void)
{
    setenv("FAKE_IPERF_UP", "garbage", 1);
    firc_st_job_t j = job();
    ASSERT_EQ(FIRC_OK, firc_speedtest_start(g_fx.st, &j));
    run_until(8000, idle);
    const firc_st_result_t *r = result();
    ASSERT(r != NULL);
    ASSERT(r->down.ok);
    ASSERT_IN_RANGE(218.4, r->down.mbps, 0.001);
    ASSERT_FALSE(r->up.ok);
    ASSERT_STR_EQ(IP ": unrecognized option '--bind-dev'", r->up.why);
    PASS();
}

typedef struct {
    int fd;
    const char *mode;
    char asked[64];
} dns_srv_t;

static void *dns_serve(void *ud)
{
    dns_srv_t *d = ud;
    int c = accept(d->fd, NULL, NULL);
    uint8_t q[512];
    ssize_t n = c >= 0 ? recv(c, q, sizeof q, 0) : -1;
    if (n > 14) {
        size_t o = 14;
        size_t w = 0;
        while (o < (size_t)n && q[o] != 0 && w + q[o] + 2 < sizeof d->asked) {
            if (w > 0) {
                d->asked[w++] = '.';
            }
            memcpy(d->asked + w, q + o + 1, q[o]);
            w += q[o];
            o += (size_t)q[o] + 1;
        }
        d->asked[w] = 0;
    }
    if (n > 14 && strcmp(d->mode, "mute") != 0) {
        bool nx = strcmp(d->mode, "nx") == 0;
        uint8_t a[16] = {0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 7};
        size_t len = (size_t)n - 2 + (nx ? 0 : sizeof a);
        q[0] = (uint8_t)(len >> 8);
        q[1] = (uint8_t)len;
        q[4] = 0x81;
        q[5] = nx ? 0x83 : 0x80;
        q[9] = nx ? 0 : 1;
        if (!nx) {
            memcpy(q + n, a, sizeof a);
        }
        (void)send(c, q, len + 2, 0);
    }
    if (strcmp(d->mode, "mute") == 0) {
        struct timespec t = {1, 0};
        nanosleep(&t, NULL);
    }
    if (c >= 0) {
        close(c);
    }
    return NULL;
}

static uint16_t dns_up(dns_srv_t *d, pthread_t *th, const char *mode)
{
    memset(d, 0, sizeof *d);
    d->mode = mode;
    d->fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t al = sizeof a;
    if (bind(d->fd, (struct sockaddr *)&a, sizeof a) != 0 || listen(d->fd, 1) != 0 ||
        getsockname(d->fd, (struct sockaddr *)&a, &al) != 0 || pthread_create(th, NULL, dns_serve, d) != 0) {
        abort();
    }
    return ntohs(a.sin_port);
}

static const firc_st_result_t *resolved_run(const char *dev, const char *mode, dns_srv_t *d)
{
    pthread_t th;
    uint16_t port = dns_up(d, &th, mode);
    static const char *const servers[] = {"127.0.0.1"};
    firc_speedtest_set_dns_for_test(g_fx.st, dev, servers, 1, port, 500);
    firc_st_job_t j = job();
    j.host = "iperf.example.net";
    if (firc_speedtest_start(g_fx.st, &j) != FIRC_OK) {
        abort();
    }
    run_until(8000, idle);
    shutdown(d->fd, SHUT_RDWR);
    pthread_join(th, NULL);
    close(d->fd);
    return result();
}

/* catches: the name looked up off the test device, or the name instead of its address given to iperf3 */
TEST a_server_name_is_resolved_on_the_test_device(void)
{
    dns_srv_t d;
    const firc_st_result_t *r = resolved_run("lo", "a", &d);
    ASSERT_STR_EQ("iperf.example.net", d.asked);
    ASSERT(r != NULL && r->down.ok && r->up.ok);
    ASSERT_STR_EQ("iperf.example.net:5300", r->server);
    char buf[512];
    slurp(g_fx.ip_argv, buf, sizeof buf);
    ASSERT(strncmp(buf, "-c 192.0.2.7 -p 5300 ", 21) == 0);
    PASS();
}

/* catches: a lookup that ignores the device it must be bound to */
TEST a_lookup_that_cannot_bind_to_the_device_fails_the_test(void)
{
    dns_srv_t d;
    const firc_st_result_t *r = resolved_run("nosuchdev9", "a", &d);
    ASSERT(r != NULL);
    ASSERT_FALSE(r->down.ok || r->up.ok);
    ASSERT_STR_EQ("could not resolve iperf.example.net through the node", r->down.why);
    char buf[64];
    ASSERT_EQ(0, slurp(g_fx.ip_argv, buf, sizeof buf));
    PASS();
}

/* catches: a name that does not resolve, or a server that never answers, starting iperf3 or hanging the test */
TEST nxdomain_or_silence_fails_the_test_with_the_reason(void)
{
    dns_srv_t d;
    const firc_st_result_t *r = resolved_run("lo", "nx", &d);
    ASSERT(r != NULL && !r->down.ok);
    ASSERT_STR_EQ("could not resolve iperf.example.net through the node", r->down.why);
    int64_t t0 = now_ms();
    r = resolved_run("lo", "mute", &d);
    ASSERT(now_ms() - t0 < 3000);
    ASSERT(r != NULL && !r->down.ok);
    ASSERT_STR_EQ("could not resolve iperf.example.net through the node", r->down.why);
    char buf[64];
    ASSERT_EQ(0, slurp(g_fx.ip_argv, buf, sizeof buf));
    PASS();
}

/* catches: a port range iperf3serverlist.net writes refused, or a reversed, empty or over-long one accepted */
TEST ports_are_one_port_or_a_range_of_at_most_64(void)
{
    uint16_t a = 0;
    uint16_t b = 0;
    ASSERT(firc_iperf_ports_parse("5201", &a, &b));
    ASSERT_EQ(5201, a);
    ASSERT_EQ(5201, b);
    ASSERT(firc_iperf_ports_parse("5201-5210", &a, &b));
    ASSERT_EQ(5201, a);
    ASSERT_EQ(5210, b);
    ASSERT(firc_iperf_ports_parse("1-64", &a, &b));
    ASSERT(firc_iperf_ports_parse("65535", &a, &b));
    const char *bad[] = {"", "0", "65536", "5210-5201", "1-65", "a", "5201-", "-5201", " 5201", "5201-5210x", "5201 ",
                         "5201--5210", "99999999999"};
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        ASSERT_FALSEm(bad[i], firc_iperf_ports_parse(bad[i], &a, &b));
    }
    ASSERT_FALSE(firc_iperf_ports_parse(NULL, &a, &b));
    PASS();
}

static size_t count_of(const char *hay, const char *needle)
{
    size_t n = 0;
    for (const char *p = strstr(hay, needle); p != NULL; p = strstr(p + 1, needle)) {
        n++;
    }
    return n;
}

/* catches: a busy port failing the test, or the upload not starting from the port that worked */
TEST a_busy_port_moves_on_to_the_next(void)
{
    setenv("FAKE_IPERF_BUSY", "5300", 1);
    firc_st_job_t j = job();
    j.port_last = 5302;
    ASSERT_EQ(FIRC_OK, firc_speedtest_start(g_fx.st, &j));
    run_until(8000, idle);
    const firc_st_result_t *r = result();
    ASSERT(r != NULL && r->down.ok && r->up.ok);
    ASSERT_STR_EQ("192.0.2.10:5301", r->server);
    char buf[2048];
    slurp(g_fx.ip_argv, buf, sizeof buf);
    ASSERT_EQ(3, count_of(buf, "\n"));
    ASSERT_EQ(1, count_of(buf, "-p 5300 "));
    ASSERT_EQ(2, count_of(buf, "-p 5301 "));
    ASSERT(strstr(buf, "-p 5301 -4 -t 10 -P 1 -J --connect-timeout 5000 --bind-dev fircspeed0\n") != NULL);
    PASS();
}

/* catches: a port tried twice or skipped when all are busy, or busy told apart from nothing */
TEST every_port_busy_fails_as_busy_after_one_try_each(void)
{
    setenv("FAKE_IPERF_BUSY", "5300 5301 5302", 1);
    firc_st_job_t j = job();
    j.port_last = 5302;
    ASSERT_EQ(FIRC_OK, firc_speedtest_start(g_fx.st, &j));
    run_until(8000, idle);
    const firc_st_result_t *r = result();
    ASSERT(r != NULL);
    ASSERT_FALSE(r->down.ok || r->up.ok);
    ASSERT_STR_EQ("busy", r->down.why);
    ASSERT_STR_EQ("busy", r->up.why);
    ASSERT_STR_EQ("5300-5302", r->ports);
    char buf[2048];
    slurp(g_fx.ip_argv, buf, sizeof buf);
    ASSERT_EQ(6, count_of(buf, "\n"));
    ASSERT_EQ(2, count_of(buf, "-p 5300 "));
    ASSERT_EQ(2, count_of(buf, "-p 5301 "));
    ASSERT_EQ(2, count_of(buf, "-p 5302 "));
    PASS();
}

/* catches: an iperf3 failure other than busy retried on the next port */
TEST a_failure_other_than_busy_is_not_retried(void)
{
    setenv("FAKE_IPERF_MODE", "garbage", 1);
    firc_st_job_t j = job();
    j.port_last = 5302;
    ASSERT_EQ(FIRC_OK, firc_speedtest_start(g_fx.st, &j));
    run_until(8000, idle);
    char buf[2048];
    slurp(g_fx.ip_argv, buf, sizeof buf);
    ASSERT_EQ(2, count_of(buf, "\n"));
    ASSERT_EQ(0, count_of(buf, "-p 5301 "));
    PASS();
}

/* catches: a stopping daemon leaving a tunnel or iperf3 behind, or zombies */
TEST free_kills_and_reaps_every_child(void)
{
    setenv("FAKE_TV_MODE", "stubborn", 1);
    setenv("FAKE_IPERF_MODE", "hang", 1);
    firc_st_job_t j = job();
    ASSERT_EQ(FIRC_OK, firc_speedtest_start(g_fx.st, &j));
    run_until(5000, children_up);
    pid_t tv = first_pid(g_fx.tv_pid);
    pid_t ip = first_pid(g_fx.ip_pids);
    ASSERT(tv > 0 && ip > 0);
    firc_speedtest_free(g_fx.st);
    g_fx.st = firc_speedtest_new(g_fx.loop);
    ASSERT(gone(tv) && gone(ip));
    ASSERT_EQ(-1, waitpid(tv, NULL, WNOHANG));
    ASSERT_EQ(ECHILD, errno);
    PASS();
}

SUITE(speedtest)
{
    GREATEST_SET_SETUP_CB(setup, NULL);
    GREATEST_SET_TEARDOWN_CB(teardown, NULL);
    RUN_TEST(only_names_and_ipv4_reach_iperf3_as_its_server);
    RUN_TEST(the_receiver_total_of_the_asked_direction_is_the_speed);
    RUN_TEST(a_test_measures_download_then_upload_through_its_own_tunnel);
    RUN_TEST(a_test_tunnel_carries_the_check_url);
    RUN_TEST(a_node_that_does_not_answer_fails_before_iperf3_runs);
    RUN_TEST(a_node_that_goes_down_mid_test_ends_it_at_once);
    RUN_TEST(a_tunnel_that_dies_mid_test_stops_iperf3_and_fails_closed);
    RUN_TEST(a_cancel_stops_every_child_and_keeps_nothing);
    RUN_TEST(one_test_at_a_time_and_only_with_a_valid_server);
    RUN_TEST(children_that_never_pause_end_at_the_deadline_too);
    RUN_TEST(a_long_answer_of_iperf3_is_read_to_its_end);
    RUN_TEST(the_last_words_of_a_dead_tunnel_are_its_reason);
    RUN_TEST(an_iperf3_that_cannot_run_says_why);
    RUN_TEST(a_tunnel_that_closed_its_output_leaves_the_result_alone);
    RUN_TEST(a_hung_iperf3_ends_at_its_deadline);
    RUN_TEST(an_upload_failure_keeps_the_download);
    RUN_TEST(a_server_name_is_resolved_on_the_test_device);
    RUN_TEST(a_lookup_that_cannot_bind_to_the_device_fails_the_test);
    RUN_TEST(nxdomain_or_silence_fails_the_test_with_the_reason);
    RUN_TEST(ports_are_one_port_or_a_range_of_at_most_64);
    RUN_TEST(a_busy_port_moves_on_to_the_next);
    RUN_TEST(every_port_busy_fails_as_busy_after_one_try_each);
    RUN_TEST(a_failure_other_than_busy_is_not_retried);
    RUN_TEST(free_kills_and_reaps_every_child);
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_IGN);
    GREATEST_MAIN_BEGIN();
    RUN_SUITE(speedtest);
    GREATEST_MAIN_END();
}
