#ifndef STEER_DSYWAIT_H
#define STEER_DSYWAIT_H
#include <stdint.h>

uint64_t dsyt_now_ms(void);
int dsyt_wait(int stop_fd, int fd, short ev, int ms);

#endif
