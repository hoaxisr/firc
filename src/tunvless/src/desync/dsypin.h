#ifndef STEER_DSYPIN_H
#define STEER_DSYPIN_H
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

enum { DSYPIN_CLASH = 0xfd, DSYPIN_LOST = 0xfe, DSYPIN_AUTO = 0xff };

int dsypin_read_cmd(FILE *in, char **line, size_t *cap, int all);
int dsypin_lookup(const char *lname, uint8_t *tcp, uint8_t *quic);
size_t dsypin_count(void);

#endif
