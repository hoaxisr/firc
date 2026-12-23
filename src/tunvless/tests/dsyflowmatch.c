#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include "unit.h"
#include "dsy-hello.h"
#include "../src/desync/dsyflow.h"
#include "../src/desync/dsyhello.h"
#include "../src/desync/dsyplan.h"
#include "../src/desync/dsyuser.h"
#include "../src/lib/osrand.h"

#ifndef TCP_REPAIR
#define TCP_REPAIR 19
#endif
#ifndef TCP_REPAIR_WINDOW
#define TCP_REPAIR_WINDOW 29
#endif

#ifndef TCP_TIMESTAMP
#define TCP_TIMESTAMP 24
#endif

#define FD 5
#define RAW 77
#define FRAMES 64
#define OWN_TTL 57

static struct {
    int calls, fail_at, fail_errno, fail_frame, frame_errno, half;
    int repair, raw_open, frames, queued, plain;
    int ts, wscale, no_window, rand_byte, ttl, probes, seen, no_probe, state, write_errno;
    uint32_t mss, cwnd, now, connected, rcv_wnd, rcv_wup, rcv_nxt;
    uint16_t window[FRAMES], id[FRAMES];
    uint32_t tsecr, echoed[FRAMES];
    uint8_t in, hop[FRAMES];
} k;

static int refused(void) {
    if (++k.calls != k.fail_at) return 0;
    errno = k.fail_errno;
    return 1;
}

int os_rand_seed(unsigned char *out, unsigned int n) {
    memset(out, k.rand_byte, n);
    return 0;
}

int __wrap_setsockopt(int fd, int level, int opt, const void *v, socklen_t n) {
    (void)fd;
    (void)n;
    if (refused()) return -1;
    if (level == IPPROTO_IP && opt == IP_TTL) k.ttl = *(const int *)v;
    if (level != IPPROTO_TCP || opt != TCP_REPAIR) return 0;
    if (*(const int *)v == -1 && !k.no_probe) {
        errno = EINVAL;
        return -1;
    }
    k.repair = *(const int *)v == 1;
    if (*(const int *)v == 0) {
        k.probes++;
        k.seen += k.ttl > 1;
    }
    return 0;
}

int __wrap_getsockopt(int fd, int level, int opt, void *v, socklen_t *n) {
    (void)fd;
    if (refused()) return -1;
    if (level == IPPROTO_TCP && opt == TCP_INFO) {
        struct tcp_info *t = v;
        t->tcpi_state = (uint8_t)k.state;
        t->tcpi_options = (uint8_t)k.ts;
        t->tcpi_snd_mss = k.mss;
        t->tcpi_snd_cwnd = k.cwnd;
        t->tcpi_rcv_wscale = (uint8_t)(k.wscale & 15);
    } else if (level == IPPROTO_TCP && opt == TCP_REPAIR_WINDOW) {
        struct tcp_repair_window w = {.rcv_wnd = k.rcv_wnd, .rcv_wup = k.rcv_wup};
        if (k.no_window || k.repair != 1 || *n != sizeof w) {
            errno = ENOPROTOOPT;
            return -1;
        }
        memcpy(v, &w, sizeof w);
    } else if (level == IPPROTO_TCP && opt == TCP_TIMESTAMP) {
        *(uint32_t *)v = k.repair ? 0 : k.now;
    } else {
        *(uint32_t *)v = level == IPPROTO_IP ? (uint32_t)k.ttl : k.rcv_nxt;
    }
    return 0;
}

int __wrap___setsockopt64(int fd, int level, int opt, const void *v, socklen_t n) {
    return __wrap_setsockopt(fd, level, opt, v, n);
}

int __wrap___getsockopt64(int fd, int level, int opt, void *v, socklen_t *n) {
    return __wrap_getsockopt(fd, level, opt, v, n);
}

int __wrap_getsockname(int fd, struct sockaddr *a, socklen_t *n) {
    (void)fd;
    if (refused()) return -1;
    memset(a, 0, *n);
    return 0;
}

int __wrap_getpeername(int fd, struct sockaddr *a, socklen_t *n) { return __wrap_getsockname(fd, a, n); }

int __wrap_socket(int a, int b, int c) {
    (void)a;
    (void)b;
    (void)c;
    if (refused()) return -1;
    k.raw_open++;
    return RAW;
}

int __wrap_close(int fd) {
    if (fd == RAW) k.raw_open--;
    errno = 0;
    return 0;
}

ssize_t __wrap_sendto(int fd, const void *b, size_t n, int f, const struct sockaddr *a, socklen_t l) {
    const uint8_t *p = b;
    (void)fd;
    (void)f;
    (void)a;
    (void)l;
    if (refused()) return -1;
    if (k.frames + 1 == k.fail_frame) {
        errno = k.frame_errno;
        return -1;
    }
    if (k.frames < FRAMES) {
        k.id[k.frames] = (uint16_t)(p[4] << 8 | p[5]);
        k.hop[k.frames] = p[8];
        k.echoed[k.frames] = (uint32_t)p[48] << 24 | (uint32_t)p[49] << 16 | (uint32_t)p[50] << 8 | p[51];
        k.window[k.frames] = (uint16_t)(p[34] << 8 | p[35]);
    }
    k.frames++;
    return (ssize_t)n;
}

ssize_t __wrap_write(int fd, const void *b, size_t n) {
    (void)fd;
    (void)b;
    if (refused()) return -1;
    if (k.write_errno) {
        errno = k.write_errno;
        return -1;
    }
    if (k.half) n /= 2;
    *(k.repair ? &k.queued : &k.plain) += (int)n;
    return (ssize_t)n;
}

static uint8_t flight[20000];
static size_t flight_n;

static void reset(void) {
    memset(&k, 0, sizeof k);
    k.ts = 1;
    k.state = TCP_ESTABLISHED;
    k.ttl = OWN_TTL;
    k.mss = 1448;
    k.cwnd = 10;
    k.now = k.connected = 70000;
    k.rand_byte = 0x41;
    k.wscale = 7;
    k.rcv_wnd = 64256;
    memcpy(flight, dsy_hello_rutracker, sizeof dsy_hello_rutracker);
    flight_n = sizeof dsy_hello_rutracker;
}

static struct dsy_profile parsed(const char *text) {
    struct dsy_user u;
    if (dsy_user_parse(text, &u)) check_str(text, "", u.why);
    return u.prof;
}

static int play(const char *text) {
    struct dsy_profile p = parsed(text);
    errno = 0;
    return dsy_play(FD, 7, &(struct dsy_dialed){.connected = k.connected, .tsecr = k.tsecr, .ttl = k.in}, flight, flight_n, &p);
}

static void grow_hello(size_t pad, int name_last) {
    static const size_t ext = 100;
    size_t sni = name_last ? 22 : 0, rest = 155 - sni, n = ext;
    memcpy(flight, dsy_hello_rutracker, ext);
    memcpy(flight + n, dsy_hello_rutracker + ext + sni, rest);
    n += rest;
    flight[n++] = 0xfe;
    flight[n++] = 0x0d;
    flight[n++] = (uint8_t)(pad >> 8);
    flight[n++] = (uint8_t)pad;
    memset(flight + n, 0x55, pad);
    n += pad;
    memcpy(flight + n, dsy_hello_rutracker + ext, sni);
    n += sni;
    flight[3] = (uint8_t)((n - 5) >> 8);
    flight[4] = (uint8_t)(n - 5);
    flight[7] = (uint8_t)((n - 9) >> 8);
    flight[8] = (uint8_t)(n - 9);
    flight[98] = (uint8_t)((n - ext) >> 8);
    flight[99] = (uint8_t)(n - ext);
    flight_n = n;
}

static void two_records(size_t at) {
    size_t body = sizeof dsy_hello_rutracker - 5;
    memmove(flight + 10 + at, flight + 5 + at, body - at);
    memcpy(flight + 5 + at, flight, 3);
    flight[3] = 0;
    flight[4] = (uint8_t)at;
    flight[8 + at] = 0;
    flight[9 + at] = (uint8_t)(body - at);
    flight_n += 5;
}

static const char split1[] = "--lua-desync=multisplit:pos=1";
static const char hostfake[] = "--lua-desync=hostfakesplit:tcp_md5";
static const char own_name[] = "--lua-desync=fake:blob=reasm_data:tls_mod=sni=a.io:tcp_md5 --lua-desync=multisplit:pos=1";
#define COPY "--lua-desync=fake:blob=reasm_data:tcp_md5 "
static const char five_copies[] = COPY COPY COPY COPY COPY "--lua-desync=multisplit:pos=1";
#undef COPY
static const char overlap[] = "--lua-desync=multidisorder:pos=midsld:seqovl=255";

static void nothing_left(const char *w) {
    check(w, 0, k.frames + k.queued + k.plain + k.raw_open + k.repair);
}

static void an_impossible_plan_is_a_skip(void) {
    const char *w = "an_impossible_plan_is_a_skip";
    reset();
    two_records(60);
    check("an_impossible_plan_is_a_skip: two records play", 0, play(own_name));
    reset();
    grow_hello(8192, 0);
    check("an_impossible_plan_is_a_skip: over 8192 bytes", DSY_ESKIP, play(split1));
    nothing_left(w);
    reset();
    grow_hello(7000, 0);
    check("an_impossible_plan_is_a_skip: over the buffer", DSY_ESKIP, play(five_copies));
    nothing_left(w);
    reset();
    k.mss = 20;
    check("an_impossible_plan_is_a_skip: no room for the option", DSY_ESKIP, play(hostfake));
    nothing_left(w);
    check("skips are told from failures", 1,
          dsy_play_skipped(DSY_ESKIP) && dsy_play_skipped(DSY_ESPOILED) && dsy_play_skipped(DSY_ELATE) && dsy_play_skipped(DSY_ENOHOST) && dsy_play_skipped(DSY_ENOTS) &&
              dsy_play_skipped(DSY_ENOTTL));
    check("a failure and a play are no skips", 0, dsy_play_skipped(-1) || dsy_play_skipped(DSY_ELOCAL) || dsy_play_skipped(0));
}

static void taken_zeros_skip_the_flow(void) {
    const char *w = "taken_zeros_skip_the_flow";
    reset();
    grow_hello(1451, 1);
    check("taken_zeros_skip_the_flow: the hello", 1710, (long)flight_n);
    check(w, DSY_ESPOILED, play(overlap));
    nothing_left(w);
    k.connected = 5000;
    k.now = 90000;
    check("taken_zeros_skip_the_flow: a fresh connection is no better", DSY_ESPOILED, play(overlap));
    reset();
    check("taken_zeros_skip_the_flow: a short hello plays", 0, play(overlap));
}

static void a_loss_is_never_a_skip(void) {
    static const char *const text[] = {
        "--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000:repeats=2 --lua-desync=multisplit:pos=1,midsld",
        "--lua-desync=hostfakesplit:tcp_md5:nodrop",
    };
    static const int errnos[] = {EPERM, EMSGSIZE};
    int skips = 0, late = 0, leaks = 0, lost = 0, steps = 0, first = 0, seen = 0, short_lived = 0;
    for (int s = 0; s < 2; s++)
        for (int e = 0; e < 2; e++)
            for (int at = 1;; at++) {
                reset();
                memset(flight + flight_n, 0x17, 40);
                flight_n += 40;
                k.fail_at = at;
                k.fail_errno = errnos[e];
                int rc = play(text[s]), er = errno, touched = k.frames || k.queued || k.plain;
                if (k.calls < at) break;
                steps++;
                skips += dsy_play_skipped(rc) != 0;
                first += rc == DSY_ESKIP && !touched;
                late += touched && rc && (dsy_play_skipped(rc) || er == EMSGSIZE);
                lost += touched && rc == DSY_ELOCAL;
                leaks += k.raw_open != 0;
                seen += k.seen;
                short_lived += rc != DSY_ELOCAL && k.ttl != OWN_TTL;
            }
    check("a_loss_is_never_a_skip: steps failed", 1, steps > 60);
    check("a_loss_is_never_a_skip: failures after a frame or the hello", 1, lost > 10);
    check("a_loss_is_never_a_skip: none of them a skip or EMSGSIZE", 0, late);
    check("a_loss_is_never_a_skip: the very first frame too long is", 2, first);
    check("a_loss_is_never_a_skip: and nothing else", 2, skips);
    check("a_loss_is_never_a_skip: descriptors left", 0, leaks);
    check("a_loss_is_never_a_skip: window probes seen past the first hop", 0, seen);
    check("a_loss_is_never_a_skip: flows that go on with a TTL of 1", 0, short_lived);
    reset();
    k.fail_frame = 2;
    k.frame_errno = EMSGSIZE;
    check("a_loss_is_never_a_skip: the second frame too long", DSY_ELOCAL, play(split1));
    check("a_loss_is_never_a_skip: its errno", EIO, errno);
    reset();
    k.half = 1;
    check("a_loss_is_never_a_skip: half of the hello queued", -1, play(split1));
    check("a_loss_is_never_a_skip: half, errno", ETIMEDOUT, errno);
}

static void a_failure_is_ours_only_while_the_connection_lives(void) {
#define NAME "a_failure_is_ours_only_while_the_connection_lives"
    static const char text[] = "--lua-desync=hostfakesplit:tcp_md5:nodrop";
    static const int gone[] = {TCP_CLOSE, TCP_CLOSE_WAIT};
    int steps = 0, ours = 0, theirs = 0, kept = 0;
    for (int at = 1;; at++) {
        reset();
        k.fail_at = at;
        k.fail_errno = EACCES;
        int rc = play(text);
        if (k.calls < at) break;
        if (!rc) continue;
        steps++;
        ours += rc == DSY_ELOCAL;
        kept += errno == EACCES;
        for (int i = 0; i < 2; i++) {
            reset();
            k.state = gone[i];
            k.fail_at = at;
            k.fail_errno = EPERM;
            theirs += play(text) == -1;
        }
    }
    check(NAME ": steps failed", 1, steps > 15);
    check(NAME ": every one is ours", steps, ours);
    check(NAME ": the errno stays", 1, kept > 10);
    check(NAME ": none after a reset or a close", 2 * steps, theirs);
    static const int far[] = {EAGAIN, ETIMEDOUT};
    for (int i = 0; i < 2; i++) {
        reset();
        k.write_errno = far[i];
        check(NAME ": a peer that takes nothing is a loss", -1, play(split1));
    }
    reset();
    k.write_errno = ECONNRESET;
    k.state = TCP_CLOSE;
    check(NAME ": a reset before the hello is a loss", -1, play(split1));
#undef NAME
}

static int play_later(const char *text, uint32_t connected, uint32_t now) {
    reset();
    k.connected = connected;
    k.now = now;
    int rc = play(text);
    if (rc) nothing_left(text);
    return rc;
}

static void a_decoy_newer_than_the_connect_is_skipped(void) {
#define OLD "--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000"
#define CUT " --lua-desync=multisplit:pos=1"
    check("a_decoy_newer_than_the_connect_is_skipped: older than it", 0, play_later(OLD CUT, 5000, 5998));
    check("a_decoy_newer_than_the_connect_is_skipped", DSY_ELATE, play_later(OLD CUT, 5000, 5999));
    check("a_decoy_newer_than_the_connect_is_skipped: a clock past zero", 0, play_later(OLD CUT, 0xfffffff0u, 0x10));
    check("a_decoy_newer_than_the_connect_is_skipped: a digest as well", 0, play_later(OLD ":tcp_md5" CUT, 5000, 90000));
    check("a_decoy_newer_than_the_connect_is_skipped: the hello has started", 0, play_later("--lua-desync=tcpseg:pos=0,0 " OLD CUT, 5000, 90000));
    check("a_decoy_newer_than_the_connect_is_skipped: no decoy", 0, play_later(split1, 5000, 90000));
#undef OLD
#undef CUT
    reset();
    check("dsy_clock", 70000, dsy_clock(FD));
    k.fail_at = k.calls + 1;
    check("dsy_clock: no answer", 0, dsy_clock(FD));
}

static int play_in_window(const char *text, uint32_t cwnd) {
    reset();
    grow_hello(7741, 0);
    k.mss = 536;
    k.cwnd = cwnd;
    int rc = play(text);
    if (rc) nothing_left(text);
    return rc;
}

static void a_hello_the_kernel_cannot_send_yet_is_not_sent_ahead(void) {
    reset();
    grow_hello(7741, 0);
    check("a_hello_the_kernel_cannot_send_yet: its size", 8000, (long)flight_n);
    check("a_hello_the_kernel_cannot_send_yet_is_not_sent_ahead", DSY_ESKIP, play_in_window("--lua-desync=multisplit:pos=1:nodrop", 14));
    check("a_hello_the_kernel_cannot_send_yet: 15 segments hold it", 0, play_in_window("--lua-desync=multisplit:pos=1:nodrop", 15));
    check("a_hello_the_kernel_cannot_send_yet: out of order", DSY_ESKIP, play_in_window("--lua-desync=multidisorder:pos=1:nodrop", 14));
    check("a_hello_the_kernel_cannot_send_yet: a part within it", 0, play_in_window("--lua-desync=tcpseg:pos=0,7503", 14));
    check("a_hello_the_kernel_cannot_send_yet: a part past it", DSY_ESKIP, play_in_window("--lua-desync=tcpseg:pos=0,7504", 14));
    check("a_hello_the_kernel_cannot_send_yet: the kernel counts it as sent", 0, play_in_window(split1, 1));
    check("a_hello_the_kernel_cannot_send_yet: decoys alone", 0, play_in_window("--lua-desync=fake:blob=reasm_data:tcp_md5", 1));
}

static void the_window_probe_of_an_old_kernel_dies_at_the_first_hop(void) {
#define NAME "the_window_probe_of_an_old_kernel_dies_at_the_first_hop"
    reset();
    check(NAME ": plays", 0, play(split1));
    check(NAME ": probes sent", 2, k.probes);
    check(NAME ": with a TTL above 1", 0, k.seen);
    check(NAME ": the TTL of the flow is back", OWN_TTL, k.ttl);
    check(NAME ": out of repair mode", 0, k.repair);
    reset();
    k.no_probe = 1;
    check(NAME ": a newer kernel plays", 0, play(split1));
    check(NAME ": a newer kernel sends none", 0, k.probes);
    check(NAME ": a newer kernel is out of repair mode", 0, k.repair);
#undef NAME
}

static long window_with(uint32_t wnd, uint32_t wup, uint32_t nxt, int wscale) {
    reset();
    k.rcv_wnd = wnd;
    k.rcv_wup = wup;
    k.rcv_nxt = nxt;
    k.wscale = wscale;
    play(split1);
    return k.frames == 2 && k.window[0] == k.window[1] ? k.window[0] : -1;
}

static void frames_carry_the_window_of_the_socket(void) {
    check("frames_carry_the_window_of_the_socket: 64256 >> 7", 502, window_with(64256, 0, 0, 7));
    check("frames_carry_the_window_of_the_socket: 200000 rounds up", 1563, window_with(200000, 0, 0, 7));
    check("frames_carry_the_window_of_the_socket: no scaling", 14600, window_with(14600, 0, 0, 0));
    check("frames_carry_the_window_of_the_socket: 65535 is the most", 65535, window_with(4000000, 0, 0, 2));
    check("frames_carry_the_window_of_the_socket: less what came", 484, window_with(64256, 1000, 3304, 7));
    check("frames_carry_the_window_of_the_socket: more came than was open", 0, window_with(1000, 0, 2000, 7));
    reset();
    k.no_window = 1;
    k.rcv_wnd = 200000;
    check("frames_carry_the_window_of_the_socket: old kernel plays", 0, play(split1));
    check("frames_carry_the_window_of_the_socket: old kernel, 502", 502, k.window[0]);
}

static void ids_start_random_and_never_zero(void) {
    reset();
    play(split1);
    check("ids_start_random_and_never_zero: the random bytes", 0x4141, k.id[0]);
    check("ids_start_random_and_never_zero: the next frame", 0x4142, k.id[1]);
    reset();
    k.rand_byte = 0;
    play(split1);
    check("ids_start_random_and_never_zero: zero", 1, k.id[0]);
}

#define AUTO "--lua-desync=fake:blob=fake_default_tls:ip_autottl=-2,3-20"

static int hops_away(uint8_t in, const char *text) {
    reset();
    k.in = in;
    return play(text);
}

static void the_decoy_dies_two_hops_before_the_server(void) {
#define NAME "the_decoy_dies_two_hops_before_the_server"
    static const struct {
        uint8_t in, ttl;
    } far[] = {{56, 6}, {59, 3}, {120, 6}, {240, 13}, {34, 20}};
    for (size_t i = 0; i < sizeof far / sizeof *far; i++) {
        check(NAME, 0, hops_away(far[i].in, AUTO " --lua-desync=multisplit:pos=1"));
        check(NAME ": the decoy", far[i].ttl, k.hop[0]);
        check(NAME ": a part of the hello", OWN_TTL, k.hop[1]);
        check(NAME ": the last one", OWN_TTL, k.hop[k.frames - 1]);
    }
    check(NAME ": before a guess of its own", 0, hops_away(56, AUTO ":ip_ttl=4 --lua-desync=multisplit:pos=1"));
    check(NAME ": the guess is not used", 6, k.hop[0]);
#undef NAME
}

static void no_ttl_falls_back_to_ip_ttl(void) {
    static const uint8_t in[] = {0, 20, 90, 200, 62};
    for (size_t i = 0; i < sizeof in; i++) {
        check("no_ttl_falls_back_to_ip_ttl", 0, hops_away(in[i], AUTO ":ip_ttl=4 --lua-desync=multisplit:pos=1"));
        check("no_ttl_falls_back_to_ip_ttl: the decoy", 4, k.hop[0]);
    }
}

static void no_ttl_and_no_ip_ttl_skips(void) {
#define NAME "no_ttl_and_no_ip_ttl_skips"
    static const uint8_t in[] = {0, 20, 90, 200, 62, 61};
    for (size_t i = 0; i < sizeof in; i++) {
        check(NAME, DSY_ENOTTL, hops_away(in[i], AUTO " --lua-desync=multisplit:pos=1"));
        nothing_left(NAME);
    }
    check(NAME ": one of two decoys is enough", DSY_ENOTTL,
          hops_away(0, "--lua-desync=fake:blob=fake_default_tls:tcp_md5 " AUTO " --lua-desync=multisplit:pos=1"));
    for (int far = 0; far < 2; far++) {
        reset();
        k.in = far ? 56 : 0;
        grow_hello(1451, 1);
        check(far ? NAME ": with a ttl it plays" : NAME ": nor does one behind the hello go as far", far ? 0 : DSY_ENOTTL,
              play("--lua-desync=multisplit:pos=1 " AUTO));
        if (!far) nothing_left(NAME);
    }
    check(NAME ": a part of the hello may", 0, hops_away(0, "--lua-desync=tcpseg:pos=0,-1:ip_autottl=5,3-20 --lua-desync=drop"));
    check(NAME ": an ip_ttl that reaches the server does not help", DSY_ENOTTL,
          hops_away(61, AUTO ":ip_ttl=64 --lua-desync=multisplit:pos=1"));
    check(NAME ": unless something else drops it", 0, hops_away(0, AUTO ":badsum --lua-desync=multisplit:pos=1"));
    check(NAME ": it goes as far as the hello", OWN_TTL, k.hop[0]);
    reset();
    k.in = 56;
    grow_hello(1451, 1);
    check(NAME ": other spoiled plans keep their name", DSY_ESPOILED, play(overlap));
#undef NAME
}

static void tsecr_is_the_servers(void) {
    int right = 0;
    reset();
    k.in = 56;
    k.tsecr = 0x01020304;
    check("tsecr_is_the_servers", 0, play(AUTO ":tcp_md5 --lua-desync=multisplit:pos=1"));
    for (int i = 1; i < k.frames; i++) right += k.echoed[i] == 0x01020304;
    check("tsecr_is_the_servers: each frame", 1, k.frames > 2 && right == k.frames - 1);
    check("tsecr_is_the_servers: beside an MD5 option", 0x01020304, k.echoed[0]);
    reset();
    k.tsecr = 0x01020304;
    play("--lua-desync=fake:blob=fake_default_tls:tcp_md5 --lua-desync=multisplit:pos=1");
    check("tsecr_is_the_servers: a strategy without ip_autottl plays as alone", 0, k.echoed[1]);
}

int main(void) {
    the_decoy_dies_two_hops_before_the_server();
    no_ttl_falls_back_to_ip_ttl();
    no_ttl_and_no_ip_ttl_skips();
    tsecr_is_the_servers();
    a_decoy_newer_than_the_connect_is_skipped();
    a_hello_the_kernel_cannot_send_yet_is_not_sent_ahead();
    an_impossible_plan_is_a_skip();
    taken_zeros_skip_the_flow();
    a_loss_is_never_a_skip();
    a_failure_is_ours_only_while_the_connection_lives();
    frames_carry_the_window_of_the_socket();
    the_window_probe_of_an_old_kernel_dies_at_the_first_hop();
    ids_start_random_and_never_zero();
    return unit_done("dsyflowmatch");
}
