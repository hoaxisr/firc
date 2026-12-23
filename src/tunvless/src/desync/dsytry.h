#ifndef STEER_DSYTRY_H
#define STEER_DSYTRY_H
#include <stddef.h>
#include <stdint.h>

struct dsyl_hello;
struct dsy_profile;
struct dsy_dialed;

#define DSYT_TRIAL_MS 5000

uint64_t dsyt_now_ms(void);
int dsyt_wait(int stop_fd, int fd, short ev, int ms);
int dsyt_dial(int stop_fd, int udp, const uint8_t addr[4], uint16_t port, int read_ttl, struct dsy_dialed *at, int *fd_out);
int dsyt_send_all(int stop_fd, int fd, const uint8_t *p, size_t n);
int dsyt_reply(int stop_fd, int fd, const struct dsyl_hello *h, const struct dsy_profile *played, const char **reason);

#endif
