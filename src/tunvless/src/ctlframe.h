#ifndef TUNVLESS_CTLFRAME_H
#define TUNVLESS_CTLFRAME_H
#include <stddef.h>
#include <stdio.h>

#define CTLFRAME_LINES 4096

int ctlframe_read(FILE *in, char **line, size_t *cap, const char *what,
                  int (*each)(const char *line, void *ud), void *ud, size_t *bad);

#endif
