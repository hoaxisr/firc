#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "unit.h"
#include "../src/desync/dsyblob.h"
#include "../src/desync/dsyudp.h"
#include "../src/desync/dsyuser.h"

static struct dsy_qplan plan;
static uint8_t held_b[2][2048];
static const uint8_t *const held[] = {held_b[0], held_b[1]};
static size_t held_n[2];

static int hold(size_t a, size_t b) {
    held_n[0] = a;
    held_n[1] = b;
    for (size_t i = 0; i < 2; i++)
        for (size_t k = 0; k < held_n[i]; k++) held_b[i][k] = (uint8_t)(0xc3 + i + k * 7 + k / 256);
    return b ? 2 : 1;
}

static uint64_t fnv(const uint8_t *b, size_t n) {
    uint64_t h = 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < n; i++) h = (h ^ b[i]) * 0x100000001b3ULL;
    return h;
}

static struct dsy_profile quic(const char *text) {
    struct dsy_user u;
    char line[600];
    snprintf(line, sizeof line, "--filter-udp=443 %s", text);
    memset(&u, 0, sizeof u);
    if (dsy_user_parse(line, &u) || u.prof.proto != DSY_QUIC) {
        check(text, 0, -1);
        printf("     %s\n", u.why);
    }
    return u.prof;
}

static void packets(char *out, size_t cap) {
    char last[80] = "", one[80];
    size_t at = 0;
    int copies = 0;
    out[0] = 0;
    for (int i = 0; i < plan.nd; i++) {
        const struct dsy_qdgram *d = &plan.d[i];
        for (int half = 0; half < (d->frag ? 2 : 1); half++) {
            if (d->frag) {
                uint8_t b[2048];
                size_t n = dsy_udp_fragment(d, half != d->disorder, inet_addr("10.0.0.1"), inet_addr("10.0.0.2"), htons(40000), htons(443), 101, b);
                snprintf(one, sizeof one, "f%zu,%016llx", n, (unsigned long long)fnv(b, n));
            } else snprintf(one, sizeof one, "d%u,%zu,%016llx", d->ttl, d->n, (unsigned long long)fnv(d->p, d->n));
            if (copies && strcmp(one, last)) {
                at += (size_t)snprintf(out + at, cap - at, "%s*%d ", last, copies);
                copies = 0;
            }
            strcpy(last, one);
            copies += d->rep;
        }
    }
    if (copies) snprintf(out + at, cap - at, "%s*%d", last, copies);
}

static void udp_strategies_match_zapret2(void) {
    FILE *f = fopen("tests/dsy-udp-vectors.txt", "r");
    char line[2000], got[1500];
    int n = 0, wrong = 0;
    if (!f) {
        check("the vectors open", 0, -1);
        return;
    }
    while (fgets(line, sizeof line, f)) {
        char *text = strchr(line, '\t'), *want = text ? strchr(text + 1, '\t') : NULL;
        if (line[0] == '#' || !want) continue;
        *text++ = *want++ = 0;
        want[strcspn(want, "\n")] = 0;
        int two = strcmp(line, "two") == 0, nheld = two ? hold(1200, 1232) : hold(strcmp(line, "one") ? 64 : 1250, 0);
        struct dsy_profile p = quic(text);
        got[0] = 0;
        if (!dsy_udp_plan(&p, held, held_n, nheld, 64, 1500, &plan)) packets(got, sizeof got);
        if (strcmp(want, got) && wrong++ < 5) printf("     %s on %s\n     want %s\n     got  %s\n", text, line, want, got);
        n++;
    }
    fclose(f);
    check("udp_strategies_match_zapret2: vectors", 192, n);
    check("udp_strategies_match_zapret2", 0, wrong);
}

static void datagram_over_the_mtu_is_not_padded(void) {
    struct dsy_profile p = quic("--lua-desync=udplen:increment=8");
    int n = hold(1464, 1465);
    check("padding plans", 0, dsy_udp_plan(&p, held, held_n, n, 64, 1500, &plan));
    check("two datagrams", 2, plan.nd);
    check("padded up to the mtu", 1472, (long)plan.d[0].n);
    check("a byte more stays as it was", 1465, (long)plan.d[1].n);
    check("and is still the client's", DSYQ_WHOLE, plan.d[1].real);
}

static void a_fake_over_the_mtu_does_not_plan(void) {
    struct dsy_profile p = quic("--lua-desync=fake:blob=fake_default_quic");
    int n = hold(1200, 0);
    check("a fake that fits", 0, dsy_udp_plan(&p, held, held_n, n, 64, 1500, &plan));
    size_t blob = plan.d[0].n;
    check("a fake at the mtu", 0, dsy_udp_plan(&p, held, held_n, n, 64, (int)blob + 28, &plan));
    check("a fake over the mtu", -1, dsy_udp_plan(&p, held, held_n, n, 64, (int)blob + 27, &plan));
    check("leaves no plan", 0, plan.nd);
}

static void udplen_keeps_a_datagram_it_would_shrink_to_zero(void) {
    struct dsy_profile p = quic("--lua-desync=udplen:increment=-64:max=65 --lua-desync=fake:blob=stun");
    int n = hold(64, 65);
    check("shrinking plans", 0, dsy_udp_plan(&p, held, held_n, n, 64, 1500, &plan));
    check("the fake goes out once", 3, plan.nd);
    check("64 bytes stay", 64, (long)plan.d[1].n);
    check("65 bytes become one", 1, (long)plan.d[2].n);
    check("a cut datagram is no whole one", DSYQ_CUT, plan.d[2].real);
}

static int plans(const char *text, int nheld) {
    static const uint8_t datagram[DSY_UDP_MSS];
    static const uint8_t *const four[] = {datagram, datagram, datagram, datagram};
    static const size_t full[] = {DSY_UDP_MSS - 8, DSY_UDP_MSS - 8, DSY_UDP_MSS - 8, DSY_UDP_MSS - 8};
    struct dsy_profile p = quic(text);
    return dsy_udp_plan(&p, four, full, nheld, 64, 1500, &plan);
}

static void what_is_accepted_plays_on_four_datagrams(void) {
    static uint8_t big[8192];
    char dir[] = "/tmp/dsyudpXXXXXX", path[64];
    FILE *f = mkdtemp(dir) ? (snprintf(path, sizeof path, "%s/big.bin", dir), fopen(path, "w")) : NULL;
    for (size_t i = 0; i < sizeof big; i++) big[i] = (uint8_t)(i * 7 + i / 256);
    check("a pattern of 8192 bytes", 1, f && fwrite(big, sizeof big, 1, f) == 1 && !fclose(f));
    dsy_files_from(dir);
    for (int n = 1; n <= 4; n++) {
        check("40 copies of each datagram", 0, plans("--lua-desync=send:repeats=40", n));
        check("40 copies: the datagrams", 2 * n, plan.nd);
        check("a long pattern", 0, plans("--lua-desync=udplen:increment=8:pattern=big.bin:pattern_offset=9", n));
        check("a long pattern: the datagrams", n, plan.nd);
        check("a long pattern: on the last one too", 0, plan.nd ? memcmp(plan.d[n - 1].p + DSY_UDP_MSS - 8, big + 9, 8) : -1);
    }
    dsy_files_from(NULL);
    unlink(path);
    rmdir(dir);
}

static int udp_pair(int fd[2]) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t n = sizeof a;
    struct timeval wait = {.tv_sec = 2};
    int one = 1;
    fd[0] = socket(AF_INET, SOCK_DGRAM, 0);
    fd[1] = socket(AF_INET, SOCK_DGRAM, 0);
    return bind(fd[1], (struct sockaddr *)&a, sizeof a) || getsockname(fd[1], (struct sockaddr *)&a, &n) ||
           setsockopt(fd[1], IPPROTO_IP, IP_RECVTTL, &one, sizeof one) || setsockopt(fd[1], SOL_SOCKET, SO_RCVTIMEO, &wait, sizeof wait) ||
           connect(fd[0], (struct sockaddr *)&a, sizeof a);
}

static int heard_ttl(int fd, size_t *n) {
    uint8_t b[2048], control[64];
    struct iovec v = {b, sizeof b};
    struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1, .msg_control = control, .msg_controllen = sizeof control};
    ssize_t got = recvmsg(fd, &m, 0);
    int ttl = -1;
    *n = got < 0 ? 0 : (size_t)got;
    for (struct cmsghdr *c = got < 0 ? NULL : CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c))
        if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_TTL) memcpy(&ttl, CMSG_DATA(c), sizeof ttl);
    return ttl;
}

static int ttl_of(int fd) {
    int ttl = -1;
    socklen_t n = sizeof ttl;
    getsockopt(fd, IPPROTO_IP, IP_TTL, &ttl, &n);
    return ttl;
}

static void a_play_leaves_the_socket_with_its_ttl(void) {
    int fd[2], want[] = {5, 5, 61, 7}, ttl = 61;
    size_t n;
    check("a pair of sockets", 0, udp_pair(fd));
    setsockopt(fd[0], IPPROTO_IP, IP_TTL, &ttl, sizeof ttl);
    plan.nd = 3;
    plan.d[0] = (struct dsy_qdgram){.p = held_b[0], .n = 10, .rep = 2, .ttl = 5};
    plan.d[1] = (struct dsy_qdgram){.p = held_b[0], .n = 20, .rep = 1, .ttl = 61};
    plan.d[2] = (struct dsy_qdgram){.p = held_b[0], .n = 30, .rep = 1, .ttl = 7};
    check("it plays", 0, dsy_udp_send(fd[0], 0, &plan, 61));
    for (int i = 0; i < 4; i++) {
        check("the ttl of each datagram", want[i], heard_ttl(fd[1], &n));
        check("the datagrams in order", i < 2 ? 10 : i * 10, (long)n);
    }
    check("the ttl is back", 61, ttl_of(fd[0]));
    plan.d[1] = (struct dsy_qdgram){.p = held_b[0], .n = DSY_UDP_MSS + 1, .rep = 1, .ttl = 61, .frag = 8};
    check("a fragment that cannot be sent", -1, dsy_udp_send(fd[0], 0, &plan, 61));
    check("the decoys before it went out", 5, heard_ttl(fd[1], &n) == 5 ? heard_ttl(fd[1], &n) : -1);
    check("and the ttl is back", 61, ttl_of(fd[0]));
    n = 0;
    check("nothing after it", 1, recv(fd[1], held_b[1], sizeof held_b[1], MSG_DONTWAIT) < 0);
    close(fd[0]);
    close(fd[1]);
}

int main(void) {
    udp_strategies_match_zapret2();
    datagram_over_the_mtu_is_not_padded();
    a_fake_over_the_mtu_does_not_plan();
    udplen_keeps_a_datagram_it_would_shrink_to_zero();
    what_is_accepted_plays_on_four_datagrams();
    a_play_leaves_the_socket_with_its_ttl();
    return unit_done("dsyudpmatch");
}
