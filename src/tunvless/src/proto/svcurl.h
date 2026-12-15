#ifndef STEER_SVCURL_H
#define STEER_SVCURL_H
#include <stddef.h>
#include <stdint.h>
#include "client.h"

#define SVC_MAX 16

struct svc_url {
    char url[PROBE_URL_MAX + 1];
    struct probe_target t;
    char host[256];
    char path[PROBE_URL_MAX + 1];
};

int probe_url_parse(const char *url, struct probe_target *t, char *host, char *path, char *why, size_t why_n);

int svc_set(const char *const *urls, size_t n, char *why, size_t why_n);
size_t svc_snapshot(struct svc_url *out, size_t cap);
int svc_index(const char *url);
size_t svc_request(const struct probe_target *t, uint8_t *out, size_t cap);
int svc_status(const uint8_t *b, size_t n, int *status);
int svc_pass(int status);
#endif
