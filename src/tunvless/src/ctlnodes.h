#ifndef TUNVLESS_CTLNODES_H
#define TUNVLESS_CTLNODES_H
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "control.h"

struct ctln_hooks {
    int (*select)(const int *sel, size_t n);
    void (*ack)(const struct ctln_ack *a);
    void (*pins_full)(void);
    int resolve_ms;
    void (*map_ack)(int count);
    int (*wake)(const int *idx, size_t n);
    void (*epoch)(const char *token);
    void (*clear)(void);
    void (*fallback)(int up);
    void (*refused)(size_t line, const char *code, const char *why);
    int (*svc)(int interval_s, const char *const *urls, size_t n);
    void (*net)(void);
    int (*names_cmd)(FILE *in, char **line, size_t *cap, int all);
    void (*names_ack)(int count);
    void (*list)(uint32_t req);
    void (*forget)(uint32_t req, int quic, const char *name);
    void (*order)(void);
    void (*first)(int idx);
    void (*first_lost)(int idx);
    void (*flows)(uint32_t req);
};

#define CTLN_REFUSED_MAX 4096

struct ctln_ref { const char *code; char why[128]; };

int ctln_take(const char *line, int keyed, int over, struct ctln_ref *r);
int ctln_start(const struct ctln_hooks *h);
void ctln_read(FILE *in);
void ctln_pin_extra(char **hosts, size_t n);
struct ctln_hosts { char **h; size_t n, cap; };
void ctln_want_pin(void *ud, const char *host, uint16_t port);

#endif
