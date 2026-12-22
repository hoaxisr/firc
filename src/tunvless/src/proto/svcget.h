#ifndef STEER_SVCGET_H
#define STEER_SVCGET_H
#include <stddef.h>
#include <stdint.h>
#include <sys/ioctl.h>

#include "ckcode.h"
#include "svcurl.h"
#include "tls13.h"

#define SVC_ETIMEOUT (-2)
#define SVC_ECANCEL  (-3)

typedef int (*svc_stop_fn)(void *u);

struct svc_stream {
    struct tls13_io io;
    void (*close)(void *u);
    int (*node_failed)(void *u);
    size_t (*unread)(void *u);
    void *u;
    svc_stop_fn stop;
    void *stop_u;
    enum ck_code far;
};

static inline size_t svc_fd_unread(int fd) {
    int n = 0;
    return fd >= 0 && ioctl(fd, FIONREAD, &n) == 0 && n > 0 ? (size_t)n : 0;
}

typedef int (*svc_open_fn)(const struct vless_node *n, const char *host, uint16_t port, int timeout_s,
                           struct svc_stream *out, char *why, size_t why_n);
typedef int (*svc_open_ex_fn)(const struct vless_node *n, const char *host, uint16_t port, uint64_t dl_ms,
                              svc_stop_fn stop, void *stop_u, int *hs_ms, struct svc_stream *out,
                              char *why, size_t why_n);

int svc_get_with(svc_open_fn open, const struct vless_node *n, const struct svc_url *u, int timeout_s, int *status,
                 char *why, size_t why_n);
int svc_get(const struct vless_node *n, const struct svc_url *u, int timeout_s, int *status, char *why, size_t why_n);

int svc_open_url_with(svc_open_ex_fn open, const struct vless_node *n, const char *host, uint16_t port, int https,
                      uint64_t dl_ms, svc_stop_fn stop, void *stop_u, struct svc_stream *out,
                      int *hs_ms, uint64_t *after_open_ms, char *why, size_t why_n);

int vless_svc_open_ex(const struct vless_node *n, const char *host, uint16_t port, uint64_t dl_ms,
                      svc_stop_fn stop, void *stop_u, int *hs_ms, struct svc_stream *out, char *why, size_t why_n);
int hy2_svc_open_ex(const struct vless_node *n, const char *host, uint16_t port, uint64_t dl_ms,
                    svc_stop_fn stop, void *stop_u, int *hs_ms, struct svc_stream *out, char *why, size_t why_n);
int tt_svc_open_ex(const struct vless_node *n, const char *host, uint16_t port, uint64_t dl_ms,
                   svc_stop_fn stop, void *stop_u, int *hs_ms, struct svc_stream *out, char *why, size_t why_n);

int vless_svc_open(const struct vless_node *n, const char *host, uint16_t port, int timeout_s, struct svc_stream *out,
                   char *why, size_t why_n);
int hy2_svc_open(const struct vless_node *n, const char *host, uint16_t port, int timeout_s, struct svc_stream *out,
                 char *why, size_t why_n);
int tt_svc_open(const struct vless_node *n, const char *host, uint16_t port, int timeout_s, struct svc_stream *out,
                char *why, size_t why_n);
#endif
