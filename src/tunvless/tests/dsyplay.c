#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "dsy-hello.h"
#include "../src/desync/dsyflow.h"
#include "../src/desync/dsyhs.h"
#include "../src/desync/dsyuser.h"

#ifndef TCP_REPAIR
#define TCP_REPAIR 19
#endif

int __real_setsockopt(int fd, int level, int opt, const void *v, socklen_t n);

int __wrap_setsockopt(int fd, int level, int opt, const void *v, socklen_t n) {
    if (level == IPPROTO_TCP && opt == TCP_REPAIR && *(const int *)v == -1 && getenv("DSY_OLD_KERNEL")) {
        errno = EINVAL;
        return -1;
    }
    return __real_setsockopt(fd, level, opt, v, n);
}

static size_t build_long(uint8_t *out, size_t cap, size_t pad, int name_last) {
    size_t base = sizeof dsy_hello_rutracker, exts = 100, sni = 22;
    size_t total = base + 4 + pad;
    if (total > cap) return 0;
    memcpy(out, dsy_hello_rutracker, name_last ? exts : base);
    if (name_last) memcpy(out + exts, dsy_hello_rutracker + exts + sni, base - exts - sni);
    size_t o = name_last ? base - sni : base;
    out[o++] = 0x00;
    out[o++] = 0x15;
    out[o++] = (uint8_t)(pad >> 8);
    out[o++] = (uint8_t)(pad & 0xff);
    memset(out + o, name_last ? 0x61 : 0, pad);
    o += pad;
    if (name_last) memcpy(out + o, dsy_hello_rutracker + exts, sni);
    size_t rec = total - 5;
    out[3] = (uint8_t)(rec >> 8);
    out[4] = (uint8_t)(rec & 0xff);
    size_t hs = total - 9;
    out[6] = (uint8_t)(hs >> 16);
    out[7] = (uint8_t)(hs >> 8);
    out[8] = (uint8_t)(hs & 0xff);
    uint16_t ev = (uint16_t)(((out[98] << 8) | out[99]) + 4 + pad);
    out[98] = (uint8_t)(ev >> 8);
    out[99] = (uint8_t)(ev & 0xff);
    return total;
}

static int as_it_is(int fd) {
    (void)fd;
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 5) {
        fprintf(stderr, "usage: dsyplay <ip> <port> <profile|--lua-desync=...> <hello 0 plain|1 long|2 long, name last> [mark]\n");
        return 2;
    }
    const char *ip = argv[1];
    int port = atoi(argv[2]);
    int number = atoi(argv[3]);
    int lng = atoi(argv[4]);
    uint32_t mark = argc > 5 ? (uint32_t)strtoul(argv[5], NULL, 10) : 0;

    struct dsy_profile p;
    memset(&p, 0, sizeof p);
    if (strncmp(argv[3], "--", 2) == 0) {
        struct dsy_user u;
        if (dsy_user_parse(argv[3], &u) != 0) {
            fprintf(stderr, "%s\n", u.why);
            return 2;
        }
        p = u.prof;
        number = -1;
    } else if (number != 0 && dsy_golden(number, &p) != 0) {
        fprintf(stderr, "bad profile %d\n", number);
        return 2;
    }

    uint8_t longbuf[2048];
    const uint8_t *flight = dsy_hello_rutracker;
    size_t n = sizeof dsy_hello_rutracker;
    if (lng) {
        n = build_long(longbuf, sizeof longbuf, lng == 2 ? 1451 : 1541, lng == 2);
        if (!n) return 2;
        flight = longbuf;
    }

    static uint8_t more[131072];
    const char *upload = getenv("DSY_UPLOAD");
    size_t more_n = upload ? (size_t)atoi(upload) : 0;
    if (more_n > sizeof more) return 2;
    for (size_t i = 0; i < more_n; i++) more[i] = (uint8_t)(i ^ i >> 8);

    const char *dump = getenv("DSY_FLIGHT_OUT");
    if (dump) {
        FILE *df = fopen(dump, "wb");
        if (df) { fwrite(flight, 1, n, df); fwrite(more, 1, more_n, df); fclose(df); }
    }

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        printf("connect-fail %d\n", errno);
        return 1;
    }
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    inet_pton(AF_INET, ip, &sa.sin_addr);
    struct dsy_dialed at = {0};
    int ttl = 57;
    socklen_t ttl_n = sizeof ttl;
    if (setsockopt(fd, IPPROTO_IP, IP_TTL, &ttl, sizeof ttl) < 0) return 1;
    const char *dial = getenv("DSY_DIAL_MS");
    int err = 0;
    if (dsy_own_handshake(&p)) err = dsyhs_connect(-1, fd, &p, (const uint8_t *)&sa.sin_addr, (uint16_t)port, as_it_is, dial ? atoi(dial) : 5000, &at);
    else if (connect(fd, (struct sockaddr *)&sa, sizeof sa) < 0) err = errno;
    if (err) {
        printf("connect-fail %d\n", err);
        return 1;
    }
    at.connected = dsy_clock(fd);
    const char *wait = getenv("DSY_WAIT_MS");
    if (wait) usleep((useconds_t)atoi(wait) * 1000);

    int rc;
    if (number == 0) {
        size_t off = 0;
        rc = 0;
        while (off < n) {
            ssize_t k = write(fd, flight + off, n - off);
            if (k <= 0) { rc = -1; break; }
            off += (size_t)k;
        }
    } else {
        rc = dsy_play(fd, mark, &at, flight, n, &p);
    }
    if (getsockopt(fd, IPPROTO_IP, IP_TTL, &ttl, &ttl_n) < 0) return 1;
    printf("ttl=%d\n", ttl);
    if (rc == 0)
        for (size_t off = 0; off < more_n;) {
            ssize_t k = write(fd, more + off, more_n - off);
            if (k <= 0) break;
            off += (size_t)k;
        }
    printf("rc=%d\n", rc);
    fflush(stdout);

    if (rc == 0) {
        const char *want = getenv("DSY_REPLY");
        struct pollfd pfd = {fd, POLLIN, 0};
        ssize_t got = -1, r = 1;
        while (r > 0 && got < (want ? atoi(want) : 1) && poll(&pfd, 1, 6000) > 0) {
            uint8_t rbuf[4096];
            r = read(fd, rbuf, sizeof rbuf);
            if (r >= 0) got = got < 0 ? r : got + r;
        }
        printf("reply=%zd\n", got);
    }
    fflush(stdout);
    close(fd);
    return 0;
}
