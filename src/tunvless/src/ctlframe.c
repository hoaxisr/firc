#define _GNU_SOURCE
#include "ctlframe.h"
#include <sys/types.h>

#define LOG_W "tunvless[warn]: "

int ctlframe_read(FILE *in, char **line, size_t *cap, const char *what,
                  int (*each)(const char *line, void *ud), void *ud, size_t *bad) {
    size_t lineno = 0, nbad = 0;
    int ended = 0;
    ssize_t len;
    while ((len = getline(line, cap, in)) > 0) {
        while (len > 0 && ((*line)[len - 1] == '\n' || (*line)[len - 1] == '\r')) (*line)[--len] = 0;
        if (len == 0) { ended = 1; break; }
        if (!each || ++lineno > CTLFRAME_LINES) continue;
        if (each(*line, ud) != 0) nbad++;
    }
    if (bad) *bad = nbad;
    if (!each) return 0;
    if (!ended) {
        fprintf(stderr, LOG_W "stdin closed in the middle of a %s command — it is dropped\n", what);
        return -1;
    }
    if (lineno > CTLFRAME_LINES)
        fprintf(stderr, LOG_W "a %s command over %d lines — the lines after that are left out\n",
                what, CTLFRAME_LINES);
    return 0;
}
