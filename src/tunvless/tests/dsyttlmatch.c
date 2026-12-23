#define _GNU_SOURCE
#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include "unit.h"
#include "../src/desync/dsyttl.h"

static struct dsy_odd held(int delta, int min, int max) {
    return (struct dsy_odd){.delta = (int16_t)delta, .min = (uint8_t)min, .max = (uint8_t)max};
}

static void hop_guess_edges(void) {
    static const struct {
        int in, hops;
    } t[] = {{1, -1},  {32, -1}, {33, 31},  {56, 8},   {63, 1},   {64, 0},   {65, -1},  {96, -1},
             {97, 31}, {128, 0}, {129, -1}, {223, -1}, {224, 31}, {240, 15}, {255, 0},  {0, -1}};
    for (size_t i = 0; i < sizeof t / sizeof *t; i++) {
        char what[64];
        snprintf(what, sizeof what, "hop_guess_edges: an answer with %d", t[i].in);
        struct dsy_odd o = held(1, 1, 255);
        check(what, t[i].hops < 0 ? 0 : t[i].hops + 1, dsyttl_auto((uint8_t)t[i].in, &o));
    }
}

static void delta_that_reaches_the_server_is_no_ttl(void) {
    static const struct {
        const char *what;
        int in, delta, min, max, want;
    } t[] = {
        {"8 hops, two less", 56, -2, 3, 20, 6},
        {"4 hops, two less, raised to the least", 60, -2, 3, 20, 3},
        {"3 hops, the least reaches the server", 61, -2, 3, 20, 0},
        {"2 hops, the least passes the server", 62, -1, 3, 20, 0},
        {"31 hops, cut to the most", 33, -2, 3, 20, 20},
        {"0 hops", 64, -1, 1, 20, 0},
        {"8 hops, as many", 56, 0, 3, 20, 8},
        {"8 hops, five more", 56, 5, 3, 20, 13},
        {"8 hops, the most is short of the server", 56, 5, 3, 7, 0},
    };
    for (size_t i = 0; i < sizeof t / sizeof *t; i++) {
        struct dsy_odd o = held(t[i].delta, t[i].min, t[i].max);
        check(t[i].what, t[i].want, dsyttl_auto((uint8_t)t[i].in, &o));
    }
}

static struct sockaddr_in at(const char *ip, uint16_t port) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port)};
    inet_pton(AF_INET, ip, &a.sin_addr);
    return a;
}

static int serve(const char *ip, uint16_t *port) {
    struct sockaddr_in a = at(ip, 0);
    socklen_t l = sizeof a;
    int s = socket(AF_INET, SOCK_STREAM, 0);
    bind(s, (struct sockaddr *)&a, sizeof a);
    listen(s, 8);
    getsockname(s, (struct sockaddr *)&a, &l);
    *port = ntohs(a.sin_port);
    return s;
}

static void answers_with(int s, int hop) { setsockopt(s, IPPROTO_IP, IP_TTL, &hop, sizeof hop); }

static int dial(uint16_t from, const char *ip, uint16_t port) {
    struct sockaddr_in us = at("127.0.0.1", from), a = at(ip, port);
    int fd = socket(AF_INET, SOCK_STREAM, 0), on = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
    if (bind(fd, (struct sockaddr *)&us, sizeof us) == 0 && connect(fd, (struct sockaddr *)&a, sizeof a) == 0) return fd;
    close(fd);
    return -1;
}

static int own_network(void) {
    struct ifreq r = {.ifr_name = "lo", .ifr_flags = IFF_UP | IFF_RUNNING};
    if (unshare(CLONE_NEWUSER | CLONE_NEWNET) != 0) return -1;
    int fd = socket(AF_INET, SOCK_DGRAM, 0), rc = ioctl(fd, SIOCSIFFLAGS, &r);
    close(fd);
    return rc;
}

static int raw_allowed(void) {
    int fd = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
    if (fd < 0) return 0;
    close(fd);
    return 1;
}

static int marked, early = -1;
static uint16_t shared, elsewhere;
static const char *there;

static int prepare(int fd) {
    marked = fd;
    return 0;
}

static int refuses(int fd) {
    (void)fd;
    return -1;
}

static int dials_first(int fd) {
    (void)fd;
    early = dial(shared, there, elsewhere);
    return early < 0;
}

static const uint8_t lo[4] = {127, 0, 0, 1};

static struct dsy_dialed seen(int raw, int fd) {
    struct dsy_dialed d = {.connected = 5, .ttl = 9, .tsecr = 9};
    dsyttl_read(raw, fd, &d);
    return d;
}

static void the_answer_to_our_connection_is_read(void) {
    uint16_t port;
    int s = serve("127.0.0.1", &port);
    answers_with(s, 57);
    int raw = dsyttl_open(prepare, lo, port);
    check("the raw socket is marked as the connection is", raw, marked);
    int ours = dial(0, "127.0.0.1", port), theirs = accept(s, NULL, NULL);
    struct dsy_dialed d = seen(raw, ours);
    uint32_t clock = 0;
    socklen_t l = sizeof clock;
    getsockopt(theirs, IPPROTO_TCP, TCP_TIMESTAMP, &clock, &l);
    check("the ttl of the answer", 57, d.ttl);
    check("the server's clock, within five seconds", 1, clock - d.tsecr + 5000 < 10000);
    check("the rest is left alone", 5, d.connected);
    check("the raw socket is closed", -1, dup(raw));

    raw = dsyttl_open(prepare, lo, port);
    check("a later packet arrives", 1, write(theirs, "x", 1));
    check("a_later_packet_is_not_the_answer", 0, seen(raw, ours).ttl);
    close(theirs);
    close(ours);

    raw = dsyttl_open(prepare, lo, port);
    int other = dial(0, "127.0.0.1", port);
    answers_with(s, 40);
    ours = dial(0, "127.0.0.1", port);
    check("another_connection_to_the_host_is_not_taken", 40, seen(raw, ours).ttl);
    close(ours);
    close(other);

    raw = dsyttl_open(prepare, lo, port);
    ours = socket(AF_INET, SOCK_STREAM, 0);
    d = seen(raw, ours);
    check("no answer, no ttl", 0, d.ttl);
    check("no answer, no clock", 0, d.tsecr);
    close(ours);

    check("a socket that cannot be marked is not opened", -1, dsyttl_open(refuses, lo, port));
    check("no raw socket, no ttl", 0, seen(-1, -1).ttl);
    close(s);
}

static void an_answer_from_elsewhere_to_the_same_port_is_not_taken(const char *what, const char *ip) {
    uint16_t port;
    int s = serve("127.0.0.1", &port), o = serve(ip, &elsewhere);
    answers_with(s, 57);
    answers_with(o, 40);
    close(serve("127.0.0.1", &shared));
    there = ip;
    int raw = dsyttl_open(dials_first, lo, port), ours = dial(shared, "127.0.0.1", port);
    check("both are up", 1, raw >= 0 && early >= 0 && ours >= 0);
    check(what, 57, seen(raw, ours).ttl);
    close(ours);
    close(early);
    close(o);
    close(s);
}

int main(void) {
    hop_guess_edges();
    delta_that_reaches_the_server_is_no_ttl();
    if (own_network() == 0 || raw_allowed()) {
        the_answer_to_our_connection_is_read();
        an_answer_from_elsewhere_to_the_same_port_is_not_taken("an_answer_from_another_host_is_not_taken", "127.0.0.2");
        an_answer_from_elsewhere_to_the_same_port_is_not_taken("an_answer_from_another_port_is_not_taken", "127.0.0.1");
    } else {
        printf("%-62s skipped (no raw sockets)\n", "the_answer_to_our_connection_is_read:");
    }
    return unit_done("dsyttlmatch");
}
