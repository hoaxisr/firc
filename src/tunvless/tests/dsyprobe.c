#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "dsy-hello.h"
#include "../src/desync/dsyblob.h"
#include "../src/desync/dsyflow.h"
#include "../src/desync/dsygolden.h"
#include "../src/desync/dsyhello.h"
#include "../src/lib/osrand.h"

#ifndef DSY_PROBE_TIMEOUT_MS
#define DSY_PROBE_TIMEOUT_MS 6000
#endif

static void randomize_keyshare(uint8_t *b, const struct dsy_hello *h) {
    size_t p = h->extlen + 2;
    while (p + 4 <= h->end) {
        uint16_t type = (uint16_t)((b[p] << 8) | b[p + 1]);
        uint16_t len = (uint16_t)((b[p + 2] << 8) | b[p + 3]);
        size_t body = p + 4;
        if (body + len > h->end) break;
        if (type == 0x0033 && len >= 2) {
            size_t q = body + 2;
            while (q + 4 <= body + len) {
                uint16_t klen = (uint16_t)((b[q + 2] << 8) | b[q + 3]);
                if (q + 4 + klen > body + len) break;
                os_rand_seed(b + q + 4, klen);
                q += 4 + klen;
            }
        }
        p = body + len;
    }
}

static size_t build_hello(const char *sni, uint8_t *out, size_t cap) {
    struct dsy_hello h;
    if (dsy_hello_parse(dsy_hello_rutracker, sizeof dsy_hello_rutracker, &h) != 1) return 0;
    size_t n = 0;
    if (dsy_blob(&h, "reasm_data", sni, out, cap, &n) != 0) return 0;
    os_rand_seed(out + 11, 32);
    struct dsy_hello hh;
    if (dsy_hello_parse(out, n, &hh) == 1) randomize_keyshare(out, &hh);
    return n;
}

static long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

static void run(const char *ip, const char *sni, int number) {
    struct dsy_profile p;
    memset(&p, 0, sizeof p);
    if (number != 0 && dsy_golden(number, &p) != 0) {
        printf("profile %d: bad\n", number);
        return;
    }
    uint8_t flight[512];
    size_t n = build_hello(sni, flight, sizeof flight);
    if (!n) { printf("profile %d: build-fail\n", number); return; }

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { printf("profile %d: connect-fail %d\n", number, errno); return; }
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons(443);
    if (inet_pton(AF_INET, ip, &sa.sin_addr) != 1) {
        printf("profile %d: bad-ip\n", number);
        close(fd);
        return;
    }
    if (connect(fd, (struct sockaddr *)&sa, sizeof sa) < 0) {
        printf("profile %d: connect-fail %d\n", number, errno);
        close(fd);
        return;
    }
    long t0 = now_ms();
    int rc, werr = 0;
    if (number == 0) {
        rc = 0;
        size_t o = 0;
        while (o < n) {
            ssize_t k = write(fd, flight + o, n - o);
            if (k <= 0) { rc = -1; werr = errno; break; }
            o += (size_t)k;
        }
    } else {
        rc = dsy_play(fd, 0, flight, n, &p);
        werr = errno;
    }
    if (rc == DSY_ENOTS) { printf("profile %d: enots\n", number); close(fd); return; }
    if (rc == -2) { printf("profile %d: play-fail\n", number); close(fd); return; }
    if (rc < 0) {
        if (werr == ECONNRESET || werr == EPIPE)
            printf("profile %d: rst %ld\n", number, now_ms() - t0);
        else
            printf("profile %d: connect-fail %d\n", number, werr);
        close(fd);
        return;
    }
    struct pollfd pfd = {fd, POLLIN, 0};
    int pr = poll(&pfd, 1, DSY_PROBE_TIMEOUT_MS);
    if (pr <= 0) { printf("profile %d: timeout\n", number); close(fd); return; }
    uint8_t rbuf[16];
    ssize_t r = read(fd, rbuf, sizeof rbuf);
    long dt = now_ms() - t0;
    if (r < 0) printf("profile %d: rst %ld\n", number, dt);
    else if (r == 0) printf("profile %d: fin %ld\n", number, dt);
    else if (rbuf[0] == 0x16) printf("profile %d: ok serverhello %ld\n", number, dt);
    else if (rbuf[0] == 0x15) printf("profile %d: alert\n", number);
    else printf("profile %d: other 0x%02x\n", number, rbuf[0]);
    close(fd);
}

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "usage: dsyprobe <ipv4> <sni> <profile 0..45|all> [repeat]\n");
        return 2;
    }
    signal(SIGPIPE, SIG_IGN);
    const char *ip = argv[1];
    const char *sni = argv[2];
    int repeat = argc > 4 ? atoi(argv[4]) : 1;
    if (repeat < 1) repeat = 1;

    int lo, hi;
    if (strcmp(argv[3], "all") == 0) { lo = 1; hi = 45; }
    else { lo = hi = atoi(argv[3]); }

    for (int rep = 0; rep < repeat; rep++)
        for (int number = lo; number <= hi; number++)
            run(ip, sni, number);
    return 0;
}
