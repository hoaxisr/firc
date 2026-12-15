#ifndef STEER_SVCGET_H
#define STEER_SVCGET_H
#include <stddef.h>
#include <stdint.h>

#include "svcurl.h"
#include "tls13.h"

struct svc_stream {
    struct tls13_io io;
    void (*close)(void *u);
    int (*node_failed)(void *u);
    void *u;
};

typedef int (*svc_open_fn)(const struct vless_node *n, const char *host, uint16_t port, int timeout_s,
                           struct svc_stream *out, char *why, size_t why_n);

int svc_get_with(svc_open_fn open, const struct vless_node *n, const struct svc_url *u, int timeout_s, int *status,
                 char *why, size_t why_n);
int svc_get(const struct vless_node *n, const struct svc_url *u, int timeout_s, int *status, char *why, size_t why_n);

int vless_svc_open(const struct vless_node *n, const char *host, uint16_t port, int timeout_s, struct svc_stream *out,
                   char *why, size_t why_n);
int hy2_svc_open(const struct vless_node *n, const char *host, uint16_t port, int timeout_s, struct svc_stream *out,
                 char *why, size_t why_n);
int tt_svc_open(const struct vless_node *n, const char *host, uint16_t port, int timeout_s, struct svc_stream *out,
                char *why, size_t why_n);
#endif
