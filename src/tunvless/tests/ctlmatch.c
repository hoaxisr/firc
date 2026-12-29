#include "unit.h"
#include "../src/control.h"
#include "ckcode.h"
#include "dsymem.h"
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

static void up_a(void) { ctl_emit_node_up("A", 4); }
static void down_a(void) { ctl_emit_node_down("A", 4, "x", NULL); }
static struct ck g_dk;
static void down_ck(void) { ctl_emit_node_down("A", 4, "x", &g_dk); }
static char g_bad[301];
static void down_bad(void) { ctl_emit_node_down(g_bad, 4, g_bad, &g_dk); }
static void check_bad(void) { ctl_emit_check(g_bad, 4, 0, -1, -1, g_bad, &g_dk); }
static void ready_bad(void) { ctl_emit_ready(g_bad, g_bad, 0, 0); }
static void ack_nodes(void) { ctl_emit_nodes(&(struct ctln_ack){ 5, 3, 1, 7 }); }
static void ack_inbounds(void) { ctl_emit_inbounds(&(struct ctln_ack){ 4, 2, 2, 8 }); }
static void refused_plain(void) { ctl_emit_refused(2, "unusable", "transport kcp is not supported"); }
static void refused_odd(void) { ctl_emit_refused(1, "parse", "a\"b\\c\x01"); }
static char g_long_why[401];
static void refused_long(void) { ctl_emit_refused(4096, "parse", g_long_why); }
static void full(void) { ctl_emit_pins_full(); }
static void ready0(void) { ctl_emit_ready("tv0", "dev", 0, 0); }
static void ready_odd(void) { ctl_emit_ready("t\"v\\0", "dev", 1, 0); }
static void ready3600(void) { ctl_emit_ready("tv0", "dev", 3600, 0); }
static void ready_both(void) { ctl_emit_ready("tv0", "dev", 3600, 3601); }
static void map3(void) { ctl_emit_map(3); }
static void close2(void) { ctl_emit_close(2); }
static void miss1(void) { ctl_emit_miss("198.18.0.1"); }
static void bytes_max(void) { ctl_emit_bytes(4294967295u, 0); }
static char g_long_host[400];
static void dsy_tcp(void) { ctl_emit_dsy("a.example", "golden:7", 3, 1, 1700000000, 1700000600, false, true, NULL, false, 0, 12); }
static void dsy_user(void) { ctl_emit_dsy("a.example", "user:my-cut", 1, 0, 5, 6, false, false, NULL, false, 0, 1); }
static void dsy_quic(void) { ctl_emit_dsy("a.example", "none", 2, 0, 5, 6, true, false, NULL, false, 0, 1); }
static void dsy_closed(void) { ctl_emit_dsy("a.example", "none", 0, 25, 5, 6, true, true, NULL, false, 0, 1); }
static void dsy_novia_learning(void) { ctl_emit_dsy("a.example", "golden:7", 3, 1, 1700000000, 1700000600, false, false, NULL, true, 1700001800, 12); }
static void dsy_via_desync(void) { ctl_emit_dsy("a.example", "golden:7", 3, 1, 9, 10, false, false, "desync", true, 1700001800, 2); }
static void dsy_via_learning(void) { ctl_emit_dsy("a.example", "none", 0, 0, 9, 10, false, false, "fallback", true, 1700001800, 2); }
static void dsy_via_retry(void) { ctl_emit_dsy("a.example", "golden:3", 0, 46, 9, 10, false, false, "fallback", false, 1700001800, 2); }
static void dsy_via_plain(void) { ctl_emit_dsy("a.example", "none", 0, 0, 9, 10, false, false, "fallback", false, 0, 2); }
static void dsy_via_closed(void) { ctl_emit_dsy("a.example", "none", 0, 25, 9, 10, true, true, "fallback", false, 4294967295u, 2); }
static void dsyrow(void) { ctl_emit_dsyrow(7, "a.example", "golden:3", 0, 46, 9, 10, true, true, "fallback", false, 1700001800); }
static void dsyrow_bad_name(void) { ctl_emit_dsyrow(7, g_long_host, "none", 0, 0, 0, 0, false, false, NULL, false, 0); }
static void dsyend(void) { ctl_emit_dsyend(4294967295u, 1024); }
static void dsygone_tcp(void) { ctl_emit_dsy_gone("a.example", false, 811); }
static void dsygone_quic(void) { ctl_emit_dsy_gone("a.example", true, 0); }

#define ROW_FLOOD 600
static int g_row_ok;

static void *row_flood(void *arg) {
    (void)arg;
    int ok = 0;
    for (int i = 0; i < ROW_FLOOD; i++)
        ok += ctl_emit_dsyrow(1, "a.example", "golden:7", 1, 2, 3, 4, false, false, "desync", false, 0);
    g_row_ok = ok;
    return NULL;
}

static void on_usr1(int s) { (void)s; }
static pthread_t g_writer;
static int g_rd;
static char *g_got;

static void *poke_then_drain(void *arg) {
    (void)arg;
    usleep(100000);
    pthread_kill(g_writer, SIGUSR1);
    usleep(100000);
    size_t n = 0;
    ssize_t r;
    while (n < (1u << 20) - 1 && (r = read(g_rd, g_got + n, (1u << 20) - 1 - n)) > 0) n += (size_t)r;
    g_got[n] = 0;
    return NULL;
}

static void a_signal_mid_write_loses_no_line(void) {
    int p[2];
    if (pipe(p) != 0) return;
    struct sigaction sa = { .sa_handler = on_usr1 };
    sigaction(SIGUSR1, &sa, NULL);
    fcntl(p[1], F_SETFL, O_NONBLOCK);
    char fill[4096];
    memset(fill, 'x', sizeof fill);
    while (write(p[1], fill, sizeof fill) > 0) {}
    while (write(p[1], fill, 1) > 0) {}
    fcntl(p[1], F_SETFL, 0);
    int saved = dup(1);
    dup2(p[1], 1);
    close(p[1]);
    g_got = malloc(1u << 20);
    g_rd = p[0];
    g_writer = pthread_self();
    pthread_t t;
    pthread_create(&t, NULL, poke_then_drain, NULL);
    ctl_emit_node_up("A", 4);
    dup2(saved, 1);
    close(saved);
    pthread_join(t, NULL);
    close(p[0]);
    check("a signal while the pipe is full loses no line", 1, strstr(g_got, "{\"type\":\"node_up\",\"node\":\"A\",\"index\":4}\n") != NULL);
    free(g_got);
}

static void a_long_list_leaves_room_in_the_pipe(void) {
    int p[2];
    if (pipe(p) != 0) return;
    int saved = dup(1);
    dup2(p[1], 1);
    pthread_t t;
    pthread_create(&t, NULL, row_flood, NULL);
    int held = 0;
    for (int i = 0, still = 0; i < 500 && still < 20; i++) {
        int was = held;
        usleep(5000);
        ioctl(p[0], FIONREAD, &held);
        still = held && held == was ? still + 1 : 0;
    }
    int parked = held;
    long lines = 0;
    char buf[4096];
    while (lines < ROW_FLOOD) {
        ssize_t n = read(p[0], buf, sizeof buf);
        if (n <= 0) break;
        for (ssize_t i = 0; i < n; i++) lines += buf[i] == '\n';
    }
    pthread_join(t, NULL);
    dup2(saved, 1);
    close(saved);
    close(p[0]);
    close(p[1]);
    check("a_long_list_leaves_room_in_the_pipe: it wrote something", 1, parked >= 4096);
    check("a_long_list_leaves_room_in_the_pipe: and stopped far below 64 KB", 1, parked <= 16384);
    check("a_long_list_leaves_room_in_the_pipe: every row came once it was read", ROW_FLOOD, lines);
    check("a_long_list_leaves_room_in_the_pipe: every row was reported written", ROW_FLOOD, g_row_ok);
}

static void a_reader_that_stopped_ends_the_list(void) {
    int p[2];
    if (pipe(p) != 0) return;
    int saved = dup(1);
    dup2(p[1], 1);
    char junk[16384];
    memset(junk, 'x', sizeof junk);
    ssize_t w = write(p[1], junk, sizeof junk);
    bool ok = ctl_emit_dsyrow(1, "a.example", "none", 0, 0, 0, 0, false, false, NULL, false, 0);
    int held = 0;
    ioctl(p[0], FIONREAD, &held);
    dup2(saved, 1);
    close(saved);
    close(p[0]);
    close(p[1]);
    check("a_reader_that_stopped_ends_the_list: refused", 0, ok);
    check("a_reader_that_stopped_ends_the_list: nothing written", (long)w, held);
}

static struct dsy_own g_own;
static char g_own_last[CTL_DSYOWN_LINE];
static void own_names(int n, size_t len) {
    g_own.nnames = n;
    for (int i = 0; i < n; i++) {
        memset(g_own.names[i], 'a' + i, len);
        g_own.names[i][len] = 0;
    }
}
static void dsyown(void) { ctl_emit_dsyown("user:mine", &g_own, g_own_last); }
static void svc_ok(void) { ctl_emit_svc("https://a.example/p?q=\"x\"", 1); }
static void svc_bad(void) { ctl_emit_svc("http://b.example:8080/", 0); }
static struct ck g_k;
static char g_node[301], g_why[301];
static void check_ok(void) { ctl_emit_check("A", 4, 1, 120, 340, "", NULL); }
static void check_ok_code(void) { ctl_emit_check("A", 4, 1, 120, 340, "", &g_k); }
static void check_fail(void) { ctl_emit_check("A\"q", 5, 0, -1, -1, "timed out", NULL); }
static void check_hand(void) { ctl_emit_check_as("n", 3, 0, -1, -1, "timed out", &g_k, 1); }
static void check_note(void) { ctl_emit_check("B", 0, 1, 7, -1, "u failed (x), 1.1.1.1 answered", NULL); }
static void check_code(void) { ctl_emit_check("n", 3, 0, -1, -1, "the check URL answered 403, not 204", &g_k); }
static void check_big(void) { ctl_emit_check(g_node, 1, 0, -1, -1, g_why, &g_k); }
static void active_v6(void) {
    static const char *const nm[2] = { "A", "B" };
    static const int ix[2] = { 4, 7 }, v6[2] = { 1, 0 };
    ctl_emit_active(nm, ix, v6, 2);
}

static void capture(char *out, size_t cap, void (*f)(void)) {
    int p[2];
    out[0] = 0;
    if (pipe(p) != 0) return;
    int saved = dup(1);
    dup2(p[1], 1);
    f();
    dup2(saved, 1);
    close(saved);
    close(p[1]);
    ssize_t n = read(p[0], out, cap - 1);
    close(p[0]);
    out[n > 0 ? n : 0] = 0;
}

#include <limits.h>
#include <math.h>
static void bw_state_on(void) { ctl_emit_bw(1, "full", 268435456); }
static void bw_state_off(void) { ctl_emit_bw(0, "", 0); }
static void bw_node_ok(void) { ctl_emit_bw_node(2, "N\"1", 123.45, 2097152, 1, "", &g_k, 0); }
static void bw_node_nan(void) { ctl_emit_bw_node(0, "X", (double)NAN, 0, 0, "HTTP status 429", &g_k, 7200); }
static void bw_node_no_ck(void) { ctl_emit_bw_node(0, "X", 0, 0, 0, "failed", NULL, 1); }
static void bw_node_big(void) {
    ctl_emit_bw_node(INT_MIN, g_node, 1e9, UINT64_MAX, 0, g_why, &g_k, UINT64_MAX);
}

int main(void) {
    char b[64];
    check("fits", 1, ctl_json_str(b, sizeof b, "a\"b\\c") > 0);
    check_str("quote and backslash escaped", "\"a\\\"b\\\\c\"", b);
    ctl_json_str(b, sizeof b, "x\ny\x01");
    check_str("control bytes escaped", "\"x\\u000ay\\u0001\"", b);
    char big[200]; memset(big, 'n', sizeof big - 1); big[sizeof big - 1] = 0;
    check("refused when it does not fit", 0, (long)ctl_json_str(b, sizeof b, big));
    char nm[8][101];
    const char *names[8];
    for (int i = 0; i < 8; i++) {
        memset(nm[i], 'a' + i, 100);
        nm[i][100] = 0;
        nm[i][50] = '"';
        names[i] = nm[i];
    }
    int p[2];
    check("pipe", 0, pipe(p));
    int saved = dup(1);
    dup2(p[1], 1);
    ctl_init(1);
    static const int idx[8] = { 0, 1, 2, 3, 4, 5, 6, 1234567 };
    static const int v6[8] = { 1, 1, 1, 1, 1, 1, 1, 1 };
    ctl_emit_active(names, idx, v6, 8);
    dup2(saved, 1);
    close(p[1]);
    char line[2048];
    ssize_t n = read(p[0], line, sizeof line - 1);
    line[n > 0 ? n : 0] = 0;
    check("active line within 1024 bytes", 1, n > 0 && n <= 1024);
    check("active line ends in a newline", '\n', line[n - 1]);
    int found = 0;
    for (int i = 0; i < 8; i++) {
        char key[8] = { (char)('a' + i), (char)('a' + i), (char)('a' + i), 0 };
        found += strstr(line, key) != NULL;
    }
    check("all eight names present", 8, found);
    check("all eight indexes present", 1, strstr(line, "],\"index\":[0,1,2,3,4,5,6,1234567],") != NULL);
    check("all eight v6 flags present", 1,
          strstr(line, ",\"v6\":[true,true,true,true,true,true,true,true]}\n") != NULL);
    char ev[512];
    check_str("svc line passing, url escaped",
              "{\"type\":\"svc\",\"url\":\"https://a.example/p?q=\\\"x\\\"\",\"ok\":true}\n",
              (capture(ev, sizeof ev, svc_ok), ev));
    check_str("svc line failing", "{\"type\":\"svc\",\"url\":\"http://b.example:8080/\",\"ok\":false}\n",
              (capture(ev, sizeof ev, svc_bad), ev));
    check_str("node_up with index", "{\"type\":\"node_up\",\"node\":\"A\",\"index\":4}\n",
              (capture(ev, sizeof ev, up_a), ev));
    check_str("node_down without a known code has none", "{\"type\":\"node_down\",\"node\":\"A\",\"index\":4,\"why\":\"x\"}\n",
              (capture(ev, sizeof ev, down_a), ev));
    ck_fill(&g_dk, CK_TCP_TIMEOUT, NULL);
    check_str("node_down carries the check's code", "{\"type\":\"node_down\",\"node\":\"A\",\"index\":4,\"why\":\"x\",\"code\":\"tcp_timeout\"}\n",
              (capture(ev, sizeof ev, down_ck), ev));
    ck_fill(&g_dk, CK_CHECK_URL, "403");
    check_str("node_down carries the check's code and arg", "{\"type\":\"node_down\",\"node\":\"A\",\"index\":4,\"why\":\"x\",\"code\":\"check_url\",\"arg\":\"403\"}\n",
              (capture(ev, sizeof ev, down_ck), ev));
    {
        static const struct { const char *in, *out, *name; } u8[] = {
            { "a\xff" "b", "\"a\xef\xbf\xbd" "b\"", "a stray byte becomes U+FFFD" },
            { "\xc3\xa9", "\"\xc3\xa9\"", "a valid letter is kept" },
            { "\xf0\x9f\x98\x80", "\"\xf0\x9f\x98\x80\"", "a valid 4-byte letter is kept" },
            { "x\xc3", "\"x\xef\xbf\xbd\"", "a cut letter at the end becomes U+FFFD" },
            { "\xc3x", "\"\xef\xbf\xbd" "x\"", "a lead byte without its tail becomes U+FFFD" },
            { "\xc0\xaf", "\"\xef\xbf\xbd\xef\xbf\xbd\"", "an overlong form is two U+FFFD" },
            { "\xed\xa0\x80", "\"\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\"", "a surrogate is three U+FFFD" },
            { "\xf4\x90\x80\x80", "\"\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\"", "past U+10FFFF is four U+FFFD" },
            { "\xe0\x80\x80", "\"\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\"", "an overlong 3-byte form is three U+FFFD" },
        };
        for (size_t i = 0; i < sizeof u8 / sizeof u8[0]; i++) {
            char o[64];
            ctl_json_str(o, sizeof o, u8[i].in);
            check_str(u8[i].name, u8[i].out, o);
        }
        char o[8];
        check("a U+FFFD that just fits is taken", 7, (long)ctl_json_str(o, 8, "ab\xff"));
        check("a U+FFFD one byte short is refused", 0, (long)ctl_json_str(o, 7, "ab\xff"));
    }
    {
        memset(g_bad, 0xff, 300);
        g_bad[300] = 0;
        ck_fill(&g_dk, CK_QUIC_CLOSED, "\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff");
        void (*fs[])(void) = { down_bad, check_bad, ready_bad };
        static const char *const what[] = { "node_down", "check", "ready" };
        for (int f = 0; f < 3; f++) {
            char l[2048], name[96];
            capture(l, sizeof l, fs[f]);
            size_t ln = strlen(l);
            int rep = 0, raw = 0;
            for (size_t i = 0; i + 2 < ln; i++) rep += !memcmp(l + i, "\xef\xbf\xbd", 3);
            for (size_t i = 0; i < ln; i++) raw += (unsigned char)l[i] == 0xff;
            snprintf(name, sizeof name, "invalid bytes in %s: one line within 1024 bytes", what[f]);
            check(name, 1, ln > 0 && ln <= 1024 && l[ln - 1] == '\n' && memchr(l, '\n', ln - 1) == NULL);
            snprintf(name, sizeof name, "invalid bytes in %s: no raw byte left", what[f]);
            check(name, 0, raw);
            snprintf(name, sizeof name, "invalid bytes in %s: replaced", what[f]);
            check(name, 1, rep >= 90);
        }
    }
    check_str("nodes ack carries lines, count, refused and next",
              "{\"type\":\"nodes\",\"lines\":5,\"count\":3,\"refused\":1,\"next\":7}\n",
              (capture(ev, sizeof ev, ack_nodes), ev));
    check_str("inbounds ack carries lines, count, refused and next",
              "{\"type\":\"inbounds\",\"lines\":4,\"count\":2,\"refused\":2,\"next\":8}\n",
              (capture(ev, sizeof ev, ack_inbounds), ev));
    check_str("refused line with its code and why",
              "{\"type\":\"refused\",\"line\":2,\"code\":\"unusable\",\"why\":\"transport kcp is not supported\"}\n",
              (capture(ev, sizeof ev, refused_plain), ev));
    check_str("refused why escaped",
              "{\"type\":\"refused\",\"line\":1,\"code\":\"parse\",\"why\":\"a\\\"b\\\\c\\u0001\"}\n",
              (capture(ev, sizeof ev, refused_odd), ev));
    {
        for (int i = 0; i < 200; i++) memcpy(g_long_why + 2 * i, "\xc3\xa9", 2);
        g_long_why[400] = 0;
        char want[600] = "{\"type\":\"refused\",\"line\":4096,\"code\":\"parse\",\"why\":\"";
        for (int i = 0; i < 127; i++) strcat(want, "\xc3\xa9");
        strcat(want, "\"}\n");
        char got[1024];
        check_str("refused why of 400 bytes cut to 254 on a letter boundary", want,
                  (capture(got, sizeof got, refused_long), got));
    }
    check_str("pins full", "{\"type\":\"pins_full\"}\n", (capture(ev, sizeof ev, full), ev));
    check_str("ready with port 0", "{\"type\":\"ready\",\"proto\":1,\"version\":\"dev\",\"dev\":\"tv0\",\"tcpPort\":0,\"tcpPort6\":0}\n",
              (capture(ev, sizeof ev, ready0), ev));
    check_str("ready escapes the device", "{\"type\":\"ready\",\"proto\":1,\"version\":\"dev\",\"dev\":\"t\\\"v\\\\0\",\"tcpPort\":1,\"tcpPort6\":0}\n",
              (capture(ev, sizeof ev, ready_odd), ev));
    check_str("ready with a port", "{\"type\":\"ready\",\"proto\":1,\"version\":\"dev\",\"dev\":\"tv0\",\"tcpPort\":3600,\"tcpPort6\":0}\n",
              (capture(ev, sizeof ev, ready3600), ev));
    check_str("ready with both ports", "{\"type\":\"ready\",\"proto\":1,\"version\":\"dev\",\"dev\":\"tv0\",\"tcpPort\":3600,\"tcpPort6\":3601}\n",
              (capture(ev, sizeof ev, ready_both), ev));
    check_str("map ack", "{\"type\":\"map\",\"count\":3}\n", (capture(ev, sizeof ev, map3), ev));
    check_str("close ack", "{\"type\":\"close\",\"count\":2}\n", (capture(ev, sizeof ev, close2), ev));
    check_str("miss", "{\"type\":\"miss\",\"fake\":\"198.18.0.1\"}\n", (capture(ev, sizeof ev, miss1), ev));
    check_str("bytes event", "{\"type\":\"bytes\",\"rx\":4294967295,\"tx\":0}\n", (capture(ev, sizeof ev, bytes_max), ev));
    check_str("dsy tcp row has no proto or closed",
              "{\"type\":\"dsy\",\"key\":\"a.example\",\"id\":\"golden:7\",\"wins\":3,\"losses\":1,\"at\":1700000000,\"seen\":1700000600,\"keys\":12}\n",
              (capture(ev, sizeof ev, dsy_tcp), ev));
    check_str("dsy user row carries the string id",
              "{\"type\":\"dsy\",\"key\":\"a.example\",\"id\":\"user:my-cut\",\"wins\":1,\"losses\":0,\"at\":5,\"seen\":6,\"keys\":1}\n",
              (capture(ev, sizeof ev, dsy_user), ev));
    check_str("dsy quic row says quic",
              "{\"type\":\"dsy\",\"key\":\"a.example\",\"id\":\"none\",\"wins\":2,\"losses\":0,\"at\":5,\"seen\":6,\"proto\":\"quic\",\"keys\":1}\n",
              (capture(ev, sizeof ev, dsy_quic), ev));
    check_str("dsy closed quic row says closed",
              "{\"type\":\"dsy\",\"key\":\"a.example\",\"id\":\"none\",\"wins\":0,\"losses\":25,\"at\":5,\"seen\":6,\"proto\":\"quic\",\"closed\":true,\"keys\":1}\n",
              (capture(ev, sizeof ev, dsy_closed), ev));
    check_str("dsy_line_without_via_is_unchanged",
              "{\"type\":\"dsy\",\"key\":\"a.example\",\"id\":\"golden:7\",\"wins\":3,\"losses\":1,\"at\":1700000000,\"seen\":1700000600,\"keys\":12}\n",
              (capture(ev, sizeof ev, dsy_novia_learning), ev));
    check_str("dsy_line_carries_via_learning_and_retry_at: desync carries neither",
              "{\"type\":\"dsy\",\"key\":\"a.example\",\"id\":\"golden:7\",\"wins\":3,\"losses\":1,\"at\":9,\"seen\":10,\"via\":\"desync\",\"keys\":2}\n",
              (capture(ev, sizeof ev, dsy_via_desync), ev));
    check_str("dsy_line_carries_via_learning_and_retry_at: learning wins over retryAt",
              "{\"type\":\"dsy\",\"key\":\"a.example\",\"id\":\"none\",\"wins\":0,\"losses\":0,\"at\":9,\"seen\":10,\"via\":\"fallback\",\"learning\":true,\"keys\":2}\n",
              (capture(ev, sizeof ev, dsy_via_learning), ev));
    check_str("dsy_line_carries_via_learning_and_retry_at: retryAt",
              "{\"type\":\"dsy\",\"key\":\"a.example\",\"id\":\"golden:3\",\"wins\":0,\"losses\":46,\"at\":9,\"seen\":10,\"via\":\"fallback\",\"retryAt\":1700001800,\"keys\":2}\n",
              (capture(ev, sizeof ev, dsy_via_retry), ev));
    check_str("dsy_line_carries_via_learning_and_retry_at: fallback alone",
              "{\"type\":\"dsy\",\"key\":\"a.example\",\"id\":\"none\",\"wins\":0,\"losses\":0,\"at\":9,\"seen\":10,\"via\":\"fallback\",\"keys\":2}\n",
              (capture(ev, sizeof ev, dsy_via_plain), ev));
    check_str("dsyrow_carries_the_request_and_the_same_row",
              "{\"type\":\"dsyrow\",\"req\":7,\"key\":\"a.example\",\"id\":\"golden:3\",\"wins\":0,\"losses\":46,\"at\":9,\"seen\":10,\"proto\":\"quic\",\"closed\":true,\"via\":\"fallback\",\"retryAt\":1700001800}\n",
              (capture(ev, sizeof ev, dsyrow), ev));
    memset(g_long_host, 'a', sizeof g_long_host - 1);
    check_str("dsyrow_of_an_oversized_name_is_left_out", "", (capture(ev, sizeof ev, dsyrow_bad_name), ev));
    check_str("dsyend_carries_the_request_and_the_count",
              "{\"type\":\"dsyend\",\"req\":4294967295,\"count\":1024}\n", (capture(ev, sizeof ev, dsyend), ev));
    check_str("dsy_gone_names_the_row_and_the_new_total",
              "{\"type\":\"dsy\",\"gone\":true,\"key\":\"a.example\",\"keys\":811}\n",
              (capture(ev, sizeof ev, dsygone_tcp), ev));
    check_str("dsy_gone_says_quic",
              "{\"type\":\"dsy\",\"gone\":true,\"key\":\"a.example\",\"proto\":\"quic\",\"keys\":0}\n",
              (capture(ev, sizeof ev, dsygone_quic), ev));
    a_long_list_leaves_room_in_the_pipe();
    a_signal_mid_write_loses_no_line();
    a_reader_that_stopped_ends_the_list();

    check_str("dsy_line_carries_via_learning_and_retry_at: after closed, before keys",
              "{\"type\":\"dsy\",\"key\":\"a.example\",\"id\":\"none\",\"wins\":0,\"losses\":25,\"at\":9,\"seen\":10,\"proto\":\"quic\",\"closed\":true,\"via\":\"fallback\",\"retryAt\":4294967295,\"keys\":2}\n",
              (capture(ev, sizeof ev, dsy_via_closed), ev));
    g_own.tried = 4;
    g_own.won = 2;
    g_own.nnames = 2;
    strcpy(g_own.names[0], "youtube.com");
    strcpy(g_own.names[1], "discord.com");
    check_str("dsyown line", "{\"type\":\"dsyown\",\"id\":\"user:mine\",\"tried\":4,\"won\":2,\"names\":[\"youtube.com\",\"discord.com\"]}\n",
              (capture(ev, sizeof ev, dsyown), ev));
    check_str("unchanged_stats_are_not_sent", "", (capture(ev, sizeof ev, dsyown), ev));
    g_own.tried = 5;
    check_str("unchanged_stats_are_not_sent: one more try is a change",
              "{\"type\":\"dsyown\",\"id\":\"user:mine\",\"tried\":5,\"won\":2,\"names\":[\"youtube.com\",\"discord.com\"]}\n",
              (capture(ev, sizeof ev, dsyown), ev));
    strcpy(g_own.names[1], "x.com");
    check_str("unchanged_stats_are_not_sent: another name is a change",
              "{\"type\":\"dsyown\",\"id\":\"user:mine\",\"tried\":5,\"won\":2,\"names\":[\"youtube.com\",\"x.com\"]}\n",
              (capture(ev, sizeof ev, dsyown), ev));
    memset(&g_own, 0, sizeof g_own);
    check_str("dsyown with nothing tried", "{\"type\":\"dsyown\",\"id\":\"user:mine\",\"tried\":0,\"won\":0,\"names\":[]}\n",
              (capture(ev, sizeof ev, dsyown), ev));
    {
        char l[4096];
        own_names(5, 253);
        g_own.tried = g_own.won = 4294967295u;
        capture(l, sizeof l, dsyown);
        size_t ln = strlen(l);
        check("long_names_do_not_break_the_line: three of 253 bytes fit", 1,
              strstr(l, "cc\"]}\n") != NULL);
        check("long_names_do_not_break_the_line: one line", 1, ln > 0 && ln <= 1024 && strchr(l, '\n') == l + ln - 1);
        own_names(5, 253);
        strcpy(g_own.names[4], "z.com");
        capture(l, sizeof l, dsyown);
        check("long_names_do_not_break_the_line: a short name after one left out still fits", 1, strstr(l, "cc\",\"z.com\"]}\n") != NULL);
        memset(&g_own, 0, sizeof g_own);
        size_t free_bytes = 1023 - strlen("{\"type\":\"dsyown\",\"id\":\"user:mine\",\"tried\":0,\"won\":0,\"names\":[]}");
        own_names(4, 253);
        size_t rest = free_bytes - 3 * 256 + 1 - 3;
        g_own.names[3][rest] = 0;
        capture(l, sizeof l, dsyown);
        check("long_names_do_not_break_the_line: 1023 bytes and the newline", 1024, (long)strlen(l));
        check("long_names_do_not_break_the_line: with the fourth name", 1, strstr(l, "dd\"]}\n") != NULL);
        own_names(4, 253);
        g_own.names[3][rest + 1] = 0;
        capture(l, sizeof l, dsyown);
        check("long_names_do_not_break_the_line: one byte more and it is left out", 1, strstr(l, "cc\"]}\n") != NULL);
    }
    check_str("active with v6 flags", "{\"type\":\"active\",\"nodes\":[\"A\",\"B\"],\"index\":[4,7],\"v6\":[true,false]}\n",
              (capture(ev, sizeof ev, active_v6), ev));
    check_str("check ok has timings and no why",
              "{\"type\":\"check\",\"node\":\"A\",\"index\":4,\"ok\":true,\"handshake_ms\":120,\"first_byte_ms\":340}\n",
              (capture(ev, sizeof ev, check_ok), ev));
    ck_fill(&g_k, CK_CHECK_URL, "403");
    check_str("check failed carries code then arg",
              "{\"type\":\"check\",\"node\":\"n\",\"index\":3,\"ok\":false,\"handshake_ms\":-1,\"first_byte_ms\":-1,\"why\":\"the check URL answered 403, not 204\",\"code\":\"check_url\",\"arg\":\"403\"}\n",
              (capture(ev, sizeof ev, check_code), ev));
    check_str("check ok carries no code",
              "{\"type\":\"check\",\"node\":\"A\",\"index\":4,\"ok\":true,\"handshake_ms\":120,\"first_byte_ms\":340}\n",
              (capture(ev, sizeof ev, check_ok_code), ev));
    ck_fill(&g_k, CK_TCP_REFUSED, NULL);
    check_str("check failed without an arg has no arg key",
              "{\"type\":\"check\",\"node\":\"n\",\"index\":3,\"ok\":false,\"handshake_ms\":-1,\"first_byte_ms\":-1,\"why\":\"the check URL answered 403, not 204\",\"code\":\"tcp_refused\"}\n",
              (capture(ev, sizeof ev, check_code), ev));
    check_str("a hand check ends with hand true",
              "{\"type\":\"check\",\"node\":\"n\",\"index\":3,\"ok\":false,\"handshake_ms\":-1,\"first_byte_ms\":-1,\"why\":\"timed out\",\"code\":\"tcp_refused\",\"hand\":true}\n",
              (capture(ev, sizeof ev, check_hand), ev));
    check_str("check failed carries why, escapes the name and is other without a ck",
              "{\"type\":\"check\",\"node\":\"A\\\"q\",\"index\":5,\"ok\":false,\"handshake_ms\":-1,\"first_byte_ms\":-1,\"why\":\"timed out\",\"code\":\"other\"}\n",
              (capture(ev, sizeof ev, check_fail), ev));
    memset(g_node, 'n', 300);
    g_node[300] = 0;
    memset(g_why, 'w', 300);
    g_why[300] = 0;
    char q63[64];
    memset(q63, '"', 63);
    q63[63] = 0;
    ck_fill(&g_k, CK_TT_CONNECT_TIMEOUT, q63);
    {
        char big[2048];
        capture(big, sizeof big, check_big);
        size_t bl = strlen(big);
        check("worst check line: one line", 1, bl > 0 && big[bl - 1] == '\n' && memchr(big, '\n', bl - 1) == NULL);
        check("worst check line: under 1024 bytes", 1, bl > 0 && bl < 1024);
        const char *a = strstr(big, ",\"arg\":\"");
        char want[128] = ",\"arg\":\"";
        for (int i = 0; i < 48; i++) strcat(want, "\\\"");
        strcat(want, "\"}\n");
        check_str("worst check line: the arg cut at a whole escaped quote", want, a ? a : "");
        check("worst check line: the code before the arg", 1, strstr(big, ",\"code\":\"tt_connect_timeout\",\"arg\":") != NULL);
    }
    {
        char mix[51];
        memset(mix, '"', 48);
        memcpy(mix + 48, "\xd1\x8f", 2);
        mix[50] = 0;
        ck_fill(&g_k, CK_QUIC_CLOSED, mix);
        char big[2048], want[128] = ",\"arg\":\"";
        capture(big, sizeof big, check_big);
        for (int i = 0; i < 48; i++) strcat(want, "\\\"");
        strcat(want, "\"}\n");
        const char *a = strstr(big, ",\"arg\":");
        check_str("an arg cut drops a whole letter, not half", want, a ? a : "");
    }
    {
        char ya[63];
        for (int i = 0; i < 31; i++) memcpy(ya + 2 * i, "\xd1\x8f", 2);
        ya[62] = 0;
        ck_fill(&g_k, CK_QUIC_CLOSED, ya);
        char big[2048], want[80];
        capture(big, sizeof big, check_big);
        snprintf(want, sizeof want, ",\"arg\":\"%s\"}\n", ya);
        const char *a = strstr(big, ",\"arg\":");
        check_str("an arg of 62 bytes of ya is kept whole", want, a ? a : "");
    }
    check_str("check ok keeps a non-empty why",
              "{\"type\":\"check\",\"node\":\"B\",\"index\":0,\"ok\":true,\"handshake_ms\":7,\"first_byte_ms\":-1,\"why\":\"u failed (x), 1.1.1.1 answered\"}\n",
              (capture(ev, sizeof ev, check_note), ev));
    int high = dup2(0, 200);
    int many = 0;
    for (int i = 0; i < 300; i++) many += dup(0) >= 0;
    check("fds opened", 1, high == 200 && many == 300);
    ctl_close_inherited_fds();
    check("inherited fd closed", -1, fcntl(200, F_GETFD));
    int left = 0;
    for (int fd = 3; fd < 1024; fd++) left += fcntl(fd, F_GETFD) != -1;
    check("no fd above 2 left", 0, left);
    check("stdio kept", 1, fcntl(0, F_GETFD) != -1 && fcntl(1, F_GETFD) != -1 && fcntl(2, F_GETFD) != -1);
    check_str("bw running event", "{\"type\":\"bw\",\"running\":true,\"mode\":\"full\",\"spent\":268435456}\n",
              (capture(ev, sizeof ev, bw_state_on), ev));
    check_str("bw idle event", "{\"type\":\"bw\",\"running\":false,\"mode\":\"\",\"spent\":0}\n",
              (capture(ev, sizeof ev, bw_state_off), ev));
    ck_fill(&g_k, CK_BW_LIMITED, "429");
    check_str("bw_node event", "{\"type\":\"bw_node\",\"index\":2,\"node\":\"N\\\"1\",\"mbps\":123.5,\"bytes\":2097152,\"admitted\":true,\"why\":\"\",\"age\":0}\n",
              (capture(ev, sizeof ev, bw_node_ok), ev));
    check_str("bw_node sanitizes non-finite mbps", "{\"type\":\"bw_node\",\"index\":0,\"node\":\"X\",\"mbps\":0.0,\"bytes\":0,\"admitted\":false,\"why\":\"HTTP status 429\",\"code\":\"bw_limited\",\"arg\":\"429\",\"age\":7200}\n",
              (capture(ev, sizeof ev, bw_node_nan), ev));
    check_str("bw_node failed without a ck is other", "{\"type\":\"bw_node\",\"index\":0,\"node\":\"X\",\"mbps\":0.0,\"bytes\":0,\"admitted\":false,\"why\":\"failed\",\"code\":\"other\",\"age\":1}\n",
              (capture(ev, sizeof ev, bw_node_no_ck), ev));
    ck_fill(&g_k, CK_BW_INCOMPLETE, NULL);
    check("bw_node failed without an arg has no arg key", 1,
          (capture(ev, sizeof ev, bw_node_nan), strstr(ev, ",\"code\":\"bw_incomplete\",\"age\":7200}\n")) != NULL);
    {
        char q63[64], big[2048], want[160] = ",\"code\":\"tt_connect_timeout\",\"arg\":\"";
        memset(q63, '"', 63);
        q63[63] = 0;
        ck_fill(&g_k, CK_TT_CONNECT_TIMEOUT, q63);
        capture(big, sizeof big, bw_node_big);
        size_t bl = strlen(big);
        for (int i = 0; i < 48; i++) strcat(want, "\\\"");
        strcat(want, "\",\"age\":");
        check("worst bw_node line: one line under 1024 bytes", 1,
              bl > 0 && bl < 1024 && big[bl - 1] == '\n' && memchr(big, '\n', bl - 1) == NULL);
        check("worst bw_node line: the arg is cut as in a check", 1, strstr(big, want) != NULL);
    }
    return unit_done("ctlmatch");
}
