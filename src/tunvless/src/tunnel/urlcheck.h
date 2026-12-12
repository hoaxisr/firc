/* Multi-URL HTTP(S) reachability and latency checks over pstream. */
#ifndef TUNVLESS_URLCHECK_H
#define TUNVLESS_URLCHECK_H
#include <stddef.h>
#include <stdint.h>
#include "pstream.h"

#define URLCHECK_MAX_URLS   8
#define URLCHECK_MAX_RANGES 16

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

int urlcheck_parse(const char *raw, struct url_parts *out, char *why, size_t why_n);
int url_host_header(const struct url_parts *u, char *out, size_t cap);
int status_spec_parse(const char *s, struct status_spec *out);
int status_spec_match(const struct status_spec *spec, int code);
int url_http_status(const char *line, size_t n);

int urlcheck_http_probe(struct pstream *s, const struct url_parts *u, const struct status_spec *spec,
                        uint64_t dl_ms, pstream_stop_fn stop, void *ud,
                        int *ttfb_ms, char *why, size_t why_n);

/* Probes all unique urls in parallel with independent timeout_s budgets and fast-fail cancel. */
int urlcheck_node(const struct vless_node *node, const struct url_parts *urls, size_t n_urls,
                  const struct status_spec *spec, int timeout_s,
                  pstream_stop_fn stop, void *ud,
                  int *handshake_ms, int *ttfb_ms, char *why, size_t why_n);

#endif
