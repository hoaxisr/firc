#ifndef TUNVLESS_URLCHECK_H
#define TUNVLESS_URLCHECK_H
#include <stddef.h>
#include <stdint.h>
#include "svcget.h"

#define URLCHECK_MAX_URLS   8
#define URLCHECK_PAR        4
#define URLCHECK_MAX_RANGES 16
#define URLCHECK_URL_MAX    512

struct url_parts {
    int https;
    char host[256];
    uint16_t port;
    char path[512];
};

struct status_range {
    uint16_t lo, hi;
};

struct status_spec {
    int any;
    struct status_range r[URLCHECK_MAX_RANGES];
    size_t n;
};

typedef int (*svc_url_open_fn)(const struct vless_node *n, const char *host, uint16_t port, int https,
                               uint64_t dl_ms, svc_stop_fn stop, void *stop_u, struct svc_stream *out,
                               int *hs_ms, uint64_t *after_open_ms, char *why, size_t why_n);

int urlcheck_parse(const char *raw, struct url_parts *out, char *why, size_t why_n);
int url_host_header(const struct url_parts *u, char *out, size_t cap);
int status_spec_parse(const char *s, struct status_spec *out);
int status_spec_match(const struct status_spec *spec, int code);
int url_http_status(const char *line, size_t n);

int urlcheck_http_probe(const struct svc_stream *s, const struct url_parts *u, const struct status_spec *spec,
                        uint64_t dl_ms, int *ttfb_ms, char *why, size_t why_n);

int urlcheck_node_with(svc_url_open_fn open_url, const struct vless_node *node,
                       const struct url_parts *urls, size_t n_urls, const struct status_spec *spec,
                       int timeout_s, svc_stop_fn stop, void *ud,
                       int *handshake_ms, int *ttfb_ms, char *why, size_t why_n);

#endif
