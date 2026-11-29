#define _GNU_SOURCE /* NOLINT(bugprone-reserved-identifier) */
#include "greatest.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "firc/loop.h"
#include "firc/settings.h"
#include "firc/speedtest.h"

#define TV "tests/unit/fixtures/fake_speed_tunvless.sh"
#define IP "tests/unit/fixtures/fake_iperf3.sh"
#define OPKG "tests/unit/fixtures/fake_speed_opkg.sh"
#define LINK "vless://00000000-0000-4000-8000-000000000001@a.example.invalid:443?security=none#A"

typedef struct {
    firc_loop_t *loop;
    firc_speedtest_t *st;
    char dir[64];
    char tv_argv[128], tv_pid[128], tv_in[128], ip_argv[128], ip_pids[128], opkg_log[128], iperf3[128];
    bool valid;
    int valid_calls;
} fx_t;

static fx_t g_fx;

static int64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static bool valid_cb(const char *tunnel, const char *key, uint64_t fp, void *ud)
{
    (void)tunnel;
    (void)key;
    (void)fp;
    (void)ud;
    g_fx.valid_calls++;
    return g_fx.valid;
}

static void setup(void *ud)
{
    (void)ud;
    memset(&g_fx, 0, sizeof g_fx);
    snprintf(g_fx.dir, sizeof g_fx.dir, "/tmp/firc_speedtest_XXXXXX");
    if (mkdtemp(g_fx.dir) == NULL || firc_loop_create(&g_fx.loop) != FIRC_OK) {
        abort();
    }
#define AT(f, name) snprintf(g_fx.f, sizeof g_fx.f, "%s/" name, g_fx.dir)
    AT(tv_argv, "tv_argv");
    AT(tv_pid, "tv_pid");
    AT(tv_in, "tv_in");
    AT(ip_argv, "ip_argv");
    AT(ip_pids, "ip_pids");
    AT(opkg_log, "opkg_log");
    AT(iperf3, "iperf3");
#undef AT
    setenv("FAKE_TV_ARGV", g_fx.tv_argv, 1);
    setenv("FAKE_TV_PID", g_fx.tv_pid, 1);
    setenv("FAKE_TV_STDIN", g_fx.tv_in, 1);
    setenv("FAKE_IPERF_ARGV", g_fx.ip_argv, 1);
    setenv("FAKE_IPERF_PIDS", g_fx.ip_pids, 1);
    setenv("FAKE_OPKG_LOG", g_fx.opkg_log, 1);
    setenv("FAKE_IPERF3_PATH", g_fx.iperf3, 1);
    unsetenv("FAKE_TV_MODE");
    unsetenv("FAKE_IPERF_MODE");
    unsetenv("FAKE_IPERF_UP");
    unsetenv("FAKE_OPKG_MODE");
    g_fx.valid = true;
    g_fx.st = firc_speedtest_new(g_fx.loop, valid_cb, NULL);
    if (g_fx.st == NULL) {
        abort();
    }
    firc_speedtest_set_times_for_test(g_fx.st, 3000, 3000, 20, 1000, 0);
}

static void teardown(void *ud)
{
    (void)ud;
    firc_speedtest_free(g_fx.st);
    firc_loop_destroy(g_fx.loop);
    const char *files[] = {g_fx.tv_argv, g_fx.tv_pid, g_fx.tv_in, g_fx.ip_argv, g_fx.ip_pids, g_fx.opkg_log,
                           g_fx.iperf3};
    for (size_t i = 0; i < sizeof files / sizeof files[0]; i++) {
        unlink(files[i]);
    }
    rmdir(g_fx.dir);
    while (waitpid(-1, NULL, WNOHANG) > 0) {
    }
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

static bool idle(void)
{
    const char *t = NULL;
    const char *k = NULL;
    return firc_speedtest_phase(g_fx.st, &t, &k) == FIRC_ST_IDLE;
}

static firc_st_phase_t phase(void)
{
    const char *t = NULL;
    const char *k = NULL;
    return firc_speedtest_phase(g_fx.st, &t, &k);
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

/* A child is gone, reaped by the speed test: neither alive nor a zombie left to this process. */
static bool gone(pid_t pid)
{
    return pid > 0 && kill(pid, 0) != 0 && errno == ESRCH;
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
                       .host = "iperf.example.net",
                       .port = 5300};
    return j;
}

static firc_st_outcome_t last(const char **why)
{
    firc_st_outcome_t o = FIRC_ST_DONE;
    const char *t = NULL;
    const char *k = NULL;
    (void)firc_speedtest_last(g_fx.st, &o, &t, &k, why);
    return o;
}

/* catches: a server name that iperf3 could read as an option or a second argument let through */
TEST only_names_and_ipv4_reach_iperf3_as_its_server(void)
{
    const char *good[] = {"speedtest.fra1.de.leaseweb.net", "10.0.0.1", "localhost", "a-b.c9", "x.Y.z"};
    const char *bad[] = {"",           "-R",           "--bind-dev=eth0", "a b",       "a;b",    "$(reboot)",
                         "a..b",       "-a.example",   "a-.example",      "1.2.3.999", "::1",    "[::1]",
                         "a.example:1", "a/b",         "a_b.example",     "a\nb",      ".a",     "a."};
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

/* catches: a download run without -R, an upload with it, an unbound socket, or a duration other than ten seconds */
TEST iperf3_runs_bound_to_the_test_device_one_stream_ten_seconds(void)
{
    const char *argv[24];
    char port[8];
    size_t n = firc_speedtest_iperf_argv("/opt/bin/iperf3", "iperf.example.net", 5201, true, port, argv, 24);
    char got[512] = "";
    for (size_t i = 0; i < n; i++) {
        strcat(got, argv[i]);
        strcat(got, " ");
    }
    ASSERT_STR_EQ("/opt/bin/iperf3 -c iperf.example.net -p 5201 -4 -t 10 -P 1 -J --connect-timeout 5000 "
                  "--bind-dev fircspeed0 -R ",
                  got);
    ASSERT_EQ(NULL, argv[n]);
    n = firc_speedtest_iperf_argv("iperf3", "10.0.0.1", 9200, false, port, argv, 24);
    ASSERT_STR_EQ("-J", argv[n - 5]);
    ASSERT_STR_EQ("fircspeed0", argv[n - 1]);
    ASSERT_STR_EQ("9200", argv[4]);
    ASSERT_EQ(0, firc_speedtest_iperf_argv("iperf3", "h", 1, true, port, argv, 5));
    PASS();
}

#define RUN_JSON(rev, bps, bytes)                                                                             \
    "{\n\t\"start\":\t{\"test_start\": {\"protocol\": \"TCP\", \"reverse\": " rev "}},\n\t\"end\":\t{"      \
    "\"sum_sent\": {\"bytes\": 99, \"bits_per_second\": 999000000}, \"sum_received\": {\"bytes\": " bytes  \
    ", \"seconds\": 10.0, \"bits_per_second\": " bps "}}\n}\n"

/* catches: the sender's rate taken for the receiver's, a run of the other direction accepted, or an error, empty,
   cut or non-JSON output read as a speed */
TEST the_receiver_total_of_the_asked_direction_is_the_speed(void)
{
    double mbps = -1;
    char why[FIRC_SPEEDTEST_WHY];
    const char down[] = RUN_JSON("1", "218400000", "273000000");
    ASSERT(firc_speedtest_parse(down, strlen(down), true, &mbps, why, sizeof why));
    ASSERT_IN_RANGE(218.4, mbps, 0.001);
    ASSERT_STR_EQ("", why);
    ASSERT_FALSE(firc_speedtest_parse(down, strlen(down), false, &mbps, why, sizeof why));
    ASSERT_STR_EQ("iperf3 measured the other direction", why);
    const char up[] = RUN_JSON("0", "184200000", "230000000");
    ASSERT(firc_speedtest_parse(up, strlen(up), false, &mbps, why, sizeof why));
    ASSERT_IN_RANGE(184.2, mbps, 0.001);

    const char warned[] = "iperf3: warning: something\n" RUN_JSON("0", "1000000", "5");
    ASSERT(firc_speedtest_parse(warned, strlen(warned), false, &mbps, why, sizeof why));
    ASSERT_IN_RANGE(1.0, mbps, 0.001);

    const char nothing[] = RUN_JSON("1", "0", "0");
    ASSERT_FALSE(firc_speedtest_parse(nothing, strlen(nothing), true, &mbps, why, sizeof why));
    ASSERT_STR_EQ("no data passed", why);

    const char busy[] = "{\"start\": {}, \"end\": {}, \"error\": \"the server is busy running a test.\\ttry again\"}";
    ASSERT_FALSE(firc_speedtest_parse(busy, strlen(busy), true, &mbps, why, sizeof why));
    ASSERT_STR_EQ("iperf3: the server is busy running a test. try again", why);

    const char cut[] = "{\n\t\"start\":\t{\"test_start\": {\"reverse\": 1}},\n\t\"end\":\t{\"sum_rec";
    ASSERT_FALSE(firc_speedtest_parse(cut, strlen(cut), true, &mbps, why, sizeof why));
    ASSERT_STR_EQ("iperf3:  \"end\": {\"sum_rec", why); /* control characters become spaces */

    const char text[] = "iperf3: unrecognized option '--bind-dev'\nUsage: iperf3 [-s|-c host]\n";
    ASSERT_FALSE(firc_speedtest_parse(text, strlen(text), true, &mbps, why, sizeof why));
    ASSERT_STR_EQ("iperf3: Usage: iperf3 [-s|-c host]", why);

    ASSERT_FALSE(firc_speedtest_parse("", 0, true, &mbps, why, sizeof why));
    ASSERT_STR_EQ("iperf3 gave no result", why);

    const char no_total[] = "{\"start\": {\"test_start\": {\"reverse\": 0}}, \"end\": {}}";
    ASSERT_FALSE(firc_speedtest_parse(no_total, strlen(no_total), false, &mbps, why, sizeof why));
    ASSERT_STR_EQ("iperf3 gave no total", why);
    ASSERT_EQ(0.0, mbps);
    PASS();
}

/* catches: a fingerprint blind to the link or to any dialling option, so an old result shows for a changed node */
TEST the_fingerprint_follows_the_link_and_every_dialling_option(void)
{
    uint64_t base = firc_speedtest_fp(LINK, false, "", "", 0, "");
    ASSERT_EQ(base, firc_speedtest_fp(LINK, false, "", "", 0, ""));
    ASSERT(base != firc_speedtest_fp(LINK "x", false, "", "", 0, ""));
    ASSERT(base != firc_speedtest_fp(LINK, true, "", "", 0, ""));
    ASSERT(base != firc_speedtest_fp(LINK, false, "/ca.pem", "", 0, ""));
    ASSERT(base != firc_speedtest_fp(LINK, false, "", "chrome", 0, ""));
    ASSERT(base != firc_speedtest_fp(LINK, false, "", "", 1, ""));
    ASSERT(base != firc_speedtest_fp(LINK, false, "", "", 1, "ppp0"));
    ASSERT(firc_speedtest_fp(LINK, false, "ab", "", 0, "") != firc_speedtest_fp(LINK, false, "a", "b", 0, ""));
    PASS();
}

/* catches: the node's link on the command line, the tunnel's options dropped, download and upload swapped, the
   sender's rate kept, or a child left behind */
TEST a_test_measures_download_then_upload_through_its_own_tunnel(void)
{
    firc_st_job_t j = job();
    ASSERT_EQ(FIRC_OK, firc_speedtest_start(g_fx.st, &j));
    ASSERT_EQ(FIRC_ST_PREPARING, phase());
    run_until(8000, idle);
    ASSERT(idle());
    const char *why = NULL;
    ASSERT_EQ(FIRC_ST_DONE, last(&why));
    ASSERT_EQ(1, g_fx.valid_calls);
    const firc_st_result_t *r = firc_speedtest_result(g_fx.st, "t1", "s1:A", 42);
    ASSERT(r != NULL);
    ASSERT(r->down.ok && r->up.ok);
    ASSERT_IN_RANGE(218.4, r->down.mbps, 0.001);
    ASSERT_IN_RANGE(184.2, r->up.mbps, 0.001);
    ASSERT_STR_EQ("iperf.example.net:5300", r->server);
    ASSERT(r->at > 0);
    ASSERT_EQ(NULL, firc_speedtest_result(g_fx.st, "t1", "s1:A", 43));

    char buf[2048];
    slurp(g_fx.tv_argv, buf, sizeof buf);
    ASSERT_STR_EQ("--control\n--no-retry\n-d\nfircspeed0\n-a\n203.0.113.254/32\n-A\n1\n-t\n7\n-m\n0x1234\n"
                  "--insecure\n--ca\n/opt/etc/ca.pem\n--fp\nfirefox\n",
                  buf);
    ASSERT(strstr(buf, "vless://") == NULL);
    slurp(g_fx.tv_in, buf, sizeof buf);
    ASSERT_STR_EQ(LINK "\n", buf);
    slurp(g_fx.ip_argv, buf, sizeof buf);
    ASSERT_STR_EQ("-c iperf.example.net -p 5300 -4 -t 10 -P 1 -J --connect-timeout 5000 --bind-dev fircspeed0 -R\n"
                  "-c iperf.example.net -p 5300 -4 -t 10 -P 1 -J --connect-timeout 5000 --bind-dev fircspeed0\n",
                  buf);
    ASSERT(gone(first_pid(g_fx.tv_pid)));
    ASSERT(gone(first_pid(g_fx.ip_pids)));
    PASS();
}

/* catches: an upload failure discarding the download, or the server's refusal blamed on the node */
TEST one_direction_measured_is_kept_with_the_other_marked_failed(void)
{
    setenv("FAKE_IPERF_UP", "busy", 1);
    firc_st_job_t j = job();
    ASSERT_EQ(FIRC_OK, firc_speedtest_start(g_fx.st, &j));
    run_until(8000, idle);
    const char *why = NULL;
    ASSERT_EQ(FIRC_ST_PARTIAL, last(&why));
    const firc_st_result_t *r = firc_speedtest_result(g_fx.st, "t1", "s1:A", 42);
    ASSERT(r != NULL);
    ASSERT(r->down.ok);
    ASSERT_FALSE(r->up.ok);
    ASSERT_STR_EQ("iperf3: the server is busy running a test. try again later", r->up.why);
    PASS();
}

/* catches: iperf3 started while the node does not answer (its failure blamed on the server), or no failure kept */
TEST a_node_that_does_not_answer_fails_before_iperf3_runs(void)
{
    setenv("FAKE_TV_MODE", "down", 1);
    firc_st_job_t j = job();
    ASSERT_EQ(FIRC_OK, firc_speedtest_start(g_fx.st, &j));
    run_until(8000, idle);
    const char *why = NULL;
    ASSERT_EQ(FIRC_ST_FAILED, last(&why));
    ASSERT_STR_EQ("the node does not answer: connection refused", why);
    char buf[64];
    ASSERT_EQ(0, slurp(g_fx.ip_argv, buf, sizeof buf));
    const firc_st_result_t *r = firc_speedtest_result(g_fx.st, "t1", "s1:A", 42);
    ASSERT(r != NULL);
    ASSERT_FALSE(r->down.ok || r->up.ok);
    ASSERT_STR_EQ(why, r->up.why);
    PASS();
}

/* catches: a tunnel that never came up waited on forever, or its own error line lost */
TEST a_test_tunnel_that_exits_ends_the_test_with_its_reason(void)
{
    setenv("FAKE_TV_MODE", "exit", 1);
    firc_st_job_t j = job();
    ASSERT_EQ(FIRC_OK, firc_speedtest_start(g_fx.st, &j));
    run_until(8000, idle);
    const char *why = NULL;
    ASSERT_EQ(FIRC_ST_FAILED, last(&why));
    ASSERT_STR_EQ("a.example.invalid does not resolve", why);
    PASS();
}

/* catches: iperf3 kept running after its tunnel died (fail open), or the death not reported */
TEST a_tunnel_that_dies_mid_test_stops_iperf3_and_fails_closed(void)
{
    setenv("FAKE_TV_MODE", "die", 1);
    setenv("FAKE_IPERF_MODE", "hang", 1);
    firc_st_job_t j = job();
    ASSERT_EQ(FIRC_OK, firc_speedtest_start(g_fx.st, &j));
    run_until(8000, idle);
    const char *why = NULL;
    ASSERT_EQ(FIRC_ST_FAILED, last(&why));
    ASSERT(strncmp(why, "the test tunnel stopped", 23) == 0);
    ASSERT(gone(first_pid(g_fx.ip_pids)));
    char buf[512];
    slurp(g_fx.ip_argv, buf, sizeof buf);
    ASSERT(strchr(buf, '\n') == buf + strlen(buf) - 1); /* no upload started once the tunnel was gone */
    PASS();
}

/* catches: a hung iperf3 or a tunnel that never says it is up holding the test past its deadline */
TEST hung_children_are_killed_at_their_deadlines(void)
{
    firc_speedtest_set_times_for_test(g_fx.st, 300, 300, 10, 300, 0);
    setenv("FAKE_IPERF_MODE", "hang", 1);
    firc_st_job_t j = job();
    int64_t t0 = now_ms();
    ASSERT_EQ(FIRC_OK, firc_speedtest_start(g_fx.st, &j));
    run_until(5000, idle);
    ASSERT(idle());
    ASSERT(now_ms() - t0 < 2500);
    const char *why = NULL;
    ASSERT_EQ(FIRC_ST_FAILED, last(&why));
    ASSERT_STR_EQ("iperf3 did not finish in time", why);
    char buf[1024];
    slurp(g_fx.ip_pids, buf, sizeof buf);
    char *nl = strchr(buf, '\n');
    ASSERT(nl != NULL);
    ASSERT(gone((pid_t)atoi(buf)) && gone((pid_t)atoi(nl + 1)));

    setenv("FAKE_TV_MODE", "silent", 1);
    ASSERT_EQ(FIRC_OK, firc_speedtest_start(g_fx.st, &j));
    run_until(5000, idle);
    ASSERT_EQ(FIRC_ST_FAILED, last(&why));
    ASSERT_STR_EQ("the node did not come up in time", why);
    ASSERT(gone(first_pid(g_fx.tv_pid)));
    PASS();
}

/* catches: a cancel that keeps a result, leaves a child, or a tunnel deaf to SIGTERM never killed */
TEST a_cancel_stops_every_child_and_keeps_nothing(void)
{
    setenv("FAKE_TV_MODE", "stubborn", 1);
    setenv("FAKE_IPERF_MODE", "hang", 1);
    firc_speedtest_set_times_for_test(g_fx.st, 3000, 3000, 10, 200, 0);
    firc_st_job_t j = job();
    ASSERT_EQ(FIRC_OK, firc_speedtest_start(g_fx.st, &j));
    run_until(5000, downloading);
    ASSERT(downloading());
    firc_speedtest_cancel(g_fx.st);
    ASSERT_EQ(FIRC_ST_FINISHING, phase());
    ASSERT(gone(first_pid(g_fx.ip_pids)));
    ASSERT_EQ(FIRC_ERR_STATE, firc_speedtest_start(g_fx.st, &j)); /* the device is not free yet */
    run_until(3000, idle);
    ASSERT(idle());
    ASSERT(gone(first_pid(g_fx.tv_pid)));
    const char *why = NULL;
    ASSERT_EQ(FIRC_ST_CANCELLED, last(&why));
    ASSERT_STR_EQ("cancelled", why);
    ASSERT_EQ(NULL, firc_speedtest_result(g_fx.st, "t1", "s1:A", 42));
    ASSERT_EQ(0, g_fx.valid_calls);
    PASS();
}

/* catches: a second test run beside the first (two tunnels on one device), or tests started back to back */
TEST one_test_at_a_time_and_none_right_after_the_last(void)
{
    firc_speedtest_set_times_for_test(g_fx.st, 3000, 3000, 20, 1000, 60000);
    firc_st_job_t j = job();
    ASSERT_EQ(FIRC_OK, firc_speedtest_start(g_fx.st, &j));
    ASSERT_EQ(FIRC_ERR_STATE, firc_speedtest_start(g_fx.st, &j));
    run_until(8000, idle);
    ASSERT_EQ(FIRC_ERR_AGAIN, firc_speedtest_start(g_fx.st, &j));
    firc_speedtest_set_times_for_test(g_fx.st, 3000, 3000, 20, 1000, 0);
    j.host = "-R";
    ASSERT_EQ(FIRC_ERR_INVAL, firc_speedtest_start(g_fx.st, &j));
    j.host = "iperf.example.net";
    j.port = 0;
    ASSERT_EQ(FIRC_ERR_INVAL, firc_speedtest_start(g_fx.st, &j));
    j.port = 5201;
    j.link = "";
    ASSERT_EQ(FIRC_ERR_INVAL, firc_speedtest_start(g_fx.st, &j));
    ASSERT(idle());
    PASS();
}

/* catches: a result kept for a node that changed during the test, or an edit mid-test not ending it */
TEST a_node_changed_during_the_test_keeps_no_result(void)
{
    g_fx.valid = false;
    firc_st_job_t j = job();
    ASSERT_EQ(FIRC_OK, firc_speedtest_start(g_fx.st, &j));
    run_until(8000, idle);
    const char *why = NULL;
    ASSERT_EQ(FIRC_ST_STALE, last(&why));
    ASSERT_EQ(NULL, firc_speedtest_result(g_fx.st, "t1", "s1:A", 42));

    setenv("FAKE_IPERF_MODE", "hang", 1);
    g_fx.valid = true;
    ASSERT_EQ(FIRC_OK, firc_speedtest_start(g_fx.st, &j));
    run_until(5000, downloading);
    firc_speedtest_recheck(g_fx.st);
    ASSERT_EQ(FIRC_ST_DOWNLOAD, phase());
    g_fx.valid = false;
    firc_speedtest_recheck(g_fx.st);
    ASSERT_EQ(FIRC_ST_FINISHING, phase());
    run_until(3000, idle);
    ASSERT_EQ(FIRC_ST_STALE, last(&why));
    ASSERT_STR_EQ("the node or its tunnel changed during the test", why);
    PASS();
}

static bool keep_none(const char *tunnel, void *ud)
{
    (void)ud;
    return strcmp(tunnel, "t1") != 0;
}

/* catches: results growing without bound, a newer result not replacing the node's older one, or a removed
   tunnel's results kept */
TEST results_are_bounded_one_per_node_and_go_with_their_tunnel(void)
{
    firc_st_job_t j = job();
    char key[40];
    for (int i = 0; i < 34; i++) {
        snprintf(key, sizeof key, "s1:N%d", i);
        j.key = key;
        ASSERT_EQ(FIRC_OK, firc_speedtest_start(g_fx.st, &j));
        run_until(8000, idle);
        if (i == 20) {
            j.key = "s1:N0";
            ASSERT_EQ(FIRC_OK, firc_speedtest_start(g_fx.st, &j)); /* measured again: now the newest */
            run_until(8000, idle);
        }
    }
    ASSERT(firc_speedtest_result(g_fx.st, "t1", "s1:N0", 42) != NULL);
    ASSERT_EQ(NULL, firc_speedtest_result(g_fx.st, "t1", "s1:N1", 42));
    ASSERT_EQ(NULL, firc_speedtest_result(g_fx.st, "t1", "s1:N2", 42));
    ASSERT(firc_speedtest_result(g_fx.st, "t1", "s1:N3", 42) != NULL);
    ASSERT(firc_speedtest_result(g_fx.st, "t1", "s1:N33", 42) != NULL);
    j.key = "s1:N33";
    j.fp = 7;
    ASSERT_EQ(FIRC_OK, firc_speedtest_start(g_fx.st, &j));
    run_until(8000, idle);
    ASSERT_EQ(NULL, firc_speedtest_result(g_fx.st, "t1", "s1:N33", 42));
    ASSERT(firc_speedtest_result(g_fx.st, "t1", "s1:N33", 7) != NULL);
    firc_speedtest_retain(g_fx.st, keep_none, NULL);
    ASSERT_EQ(NULL, firc_speedtest_result(g_fx.st, "t1", "s1:N3", 42));
    PASS();
}

/* catches: a missing or broken iperf3 failing silently, or crashing the test */
TEST an_iperf3_that_cannot_run_fails_both_directions(void)
{
    firc_st_job_t j = job();
    j.iperf3 = "/nonexistent/iperf3";
    ASSERT_EQ(FIRC_OK, firc_speedtest_start(g_fx.st, &j));
    run_until(8000, idle);
    const char *why = NULL;
    ASSERT_EQ(FIRC_ST_FAILED, last(&why));
    ASSERT(strstr(why, "iperf3") != NULL);

    setenv("FAKE_IPERF_MODE", "garbage", 1);
    j.iperf3 = IP;
    ASSERT_EQ(FIRC_OK, firc_speedtest_start(g_fx.st, &j));
    run_until(8000, idle);
    ASSERT_EQ(FIRC_ST_FAILED, last(&why));
    ASSERT_STR_EQ("iperf3: iperf3: unrecognized option --bind-dev", why);
    PASS();
}

/* catches: a stopping daemon leaving a tunnel or iperf3 behind, or zombies */
TEST free_kills_and_reaps_every_child(void)
{
    setenv("FAKE_TV_MODE", "stubborn", 1);
    setenv("FAKE_IPERF_MODE", "hang", 1);
    firc_st_job_t j = job();
    ASSERT_EQ(FIRC_OK, firc_speedtest_start(g_fx.st, &j));
    run_until(5000, downloading);
    pid_t tv = first_pid(g_fx.tv_pid);
    pid_t ip = first_pid(g_fx.ip_pids);
    ASSERT(tv > 0 && ip > 0);
    firc_speedtest_free(g_fx.st);
    g_fx.st = firc_speedtest_new(g_fx.loop, valid_cb, NULL);
    ASSERT(gone(tv) && gone(ip));
    ASSERT_EQ(-1, waitpid(tv, NULL, WNOHANG));
    ASSERT_EQ(ECHILD, errno);
    PASS();
}

static bool not_installing(void)
{
    const char *why = NULL;
    return !firc_speedtest_installing(g_fx.st, &why);
}

/* catches: the install run with other arguments, success claimed without the binary, or its errors unexplained */
TEST iperf3_installs_with_opkg_and_says_why_not(void)
{
    const char *why = NULL;
    ASSERT_EQ(FIRC_OK, firc_speedtest_install(g_fx.st, OPKG, g_fx.iperf3));
    ASSERT(firc_speedtest_installing(g_fx.st, &why));
    ASSERT_EQ(FIRC_ERR_STATE, firc_speedtest_install(g_fx.st, OPKG, g_fx.iperf3));
    firc_st_job_t j = job();
    ASSERT_EQ(FIRC_ERR_STATE, firc_speedtest_start(g_fx.st, &j));
    run_until(8000, not_installing);
    ASSERT(not_installing());
    (void)firc_speedtest_installing(g_fx.st, &why);
    ASSERT_STR_EQ("", why);
    ASSERT_EQ(0, access(g_fx.iperf3, X_OK));
    char buf[256];
    slurp(g_fx.opkg_log, buf, sizeof buf);
    ASSERT_STR_EQ("update\ninstall iperf3\n", buf);

    static const struct {
        const char *mode, *why;
    } cases[] = {
        {"nospace", "not enough free space for iperf3"},
        {"offline", "the Entware repository cannot be reached"},
        {"quiet", "opkg finished, but iperf3 is not there"},
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        unlink(g_fx.iperf3);
        setenv("FAKE_OPKG_MODE", cases[i].mode, 1);
        ASSERT_EQ(FIRC_OK, firc_speedtest_install(g_fx.st, OPKG, g_fx.iperf3));
        run_until(8000, not_installing);
        (void)firc_speedtest_installing(g_fx.st, &why);
        ASSERT_STR_EQm(cases[i].mode, cases[i].why, why);
    }
    PASS();
}

/* catches: an install left running when the daemon stops */
TEST a_hung_install_is_killed_with_the_daemon(void)
{
    setenv("FAKE_OPKG_MODE", "hold", 1);
    ASSERT_EQ(FIRC_OK, firc_speedtest_install(g_fx.st, OPKG, g_fx.iperf3));
    run_until(300, NULL);
    firc_speedtest_free(g_fx.st);
    g_fx.st = firc_speedtest_new(g_fx.loop, valid_cb, NULL);
    ASSERT_EQ(-1, waitpid(-1, NULL, WNOHANG));
    ASSERT_EQ(ECHILD, errno);
    PASS();
}

SUITE(speedtest)
{
    GREATEST_SET_SETUP_CB(setup, NULL);
    GREATEST_SET_TEARDOWN_CB(teardown, NULL);
    RUN_TEST(only_names_and_ipv4_reach_iperf3_as_its_server);
    RUN_TEST(iperf3_runs_bound_to_the_test_device_one_stream_ten_seconds);
    RUN_TEST(the_receiver_total_of_the_asked_direction_is_the_speed);
    RUN_TEST(the_fingerprint_follows_the_link_and_every_dialling_option);
    RUN_TEST(a_test_measures_download_then_upload_through_its_own_tunnel);
    RUN_TEST(one_direction_measured_is_kept_with_the_other_marked_failed);
    RUN_TEST(a_node_that_does_not_answer_fails_before_iperf3_runs);
    RUN_TEST(a_test_tunnel_that_exits_ends_the_test_with_its_reason);
    RUN_TEST(a_tunnel_that_dies_mid_test_stops_iperf3_and_fails_closed);
    RUN_TEST(hung_children_are_killed_at_their_deadlines);
    RUN_TEST(a_cancel_stops_every_child_and_keeps_nothing);
    RUN_TEST(one_test_at_a_time_and_none_right_after_the_last);
    RUN_TEST(a_node_changed_during_the_test_keeps_no_result);
    RUN_TEST(results_are_bounded_one_per_node_and_go_with_their_tunnel);
    RUN_TEST(an_iperf3_that_cannot_run_fails_both_directions);
    RUN_TEST(free_kills_and_reaps_every_child);
    RUN_TEST(iperf3_installs_with_opkg_and_says_why_not);
    RUN_TEST(a_hung_install_is_killed_with_the_daemon);
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_IGN);
    GREATEST_MAIN_BEGIN();
    RUN_SUITE(speedtest);
    GREATEST_MAIN_END();
}
