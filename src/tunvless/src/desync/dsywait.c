#include "dsywait.h"

#include <errno.h>
#include <poll.h>
#include <time.h>

uint64_t dsyt_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

int dsyt_wait(int stop_fd, int fd, short ev, int ms) {
    struct pollfd p[2] = {{.fd = stop_fd, .events = POLLIN}, {.fd = fd, .events = ev}};
    uint64_t due = dsyt_now_ms() + (uint64_t)(ms > 0 ? ms : 0);
    for (;;) {
        uint64_t now = dsyt_now_ms();
        int left = now >= due ? 0 : (int)(due - now);
        int r = poll(p, fd >= 0 ? 2 : 1, left);
        if (r < 0 && errno == EINTR) continue;
        if (r < 0) return 0;
        if (p[0].revents) return -1;
        if (r > 0 && fd >= 0 && p[1].revents) return 1;
        if (left == 0) return 0;
    }
}
