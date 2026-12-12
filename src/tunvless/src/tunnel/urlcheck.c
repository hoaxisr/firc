#define _GNU_SOURCE
#include <arpa/inet.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#include "urlcheck.h"
#include "pstream_tls.h"
#include "ckcode.h"
#include "tstack.h"

static uint64_t uc_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

int urlcheck_parse(const char *raw, struct url_parts *out, char *why, size_t why_n) {
    memset(out, 0, sizeof *out);
    if (why_n) why[0] = 0;
    if (!raw || !raw[0]) {
        snprintf(why, why_n, "empty URL");
        return -1;
    }
    for (const unsigned char *c = (const unsigned char *)raw; *c; c++) {
        if (*c <= 0x20 || *c == 0x7f) {
            snprintf(why, why_n, "URL contains control characters or spaces");
            return -1;
        }
        if (*c == '#') {
            snprintf(why, why_n, "URL must not contain a fragment");
            return -1;
        }
    }
    const char *p = NULL;
    if (!strncasecmp(raw, "https://", 8)) {
        out->https = 1;
        out->port = 443;
        p = raw + 8;
    } else if (!strncasecmp(raw, "http://", 7)) {
        out->https = 0;
        out->port = 80;
        p = raw + 7;
    } else {
        snprintf(why, why_n, "URL must use http:// or https://");
        return -1;
    }
    const char *auth_end = p;
    while (*auth_end && *auth_end != '/' && *auth_end != '?') {
        if (*auth_end == '@') {
            snprintf(why, why_n, "URL must not contain credentials");
            return -1;
        }
        auth_end++;
    }
    if (auth_end == p) {
        snprintf(why, why_n, "URL has no host");
        return -1;
    }
    const char *host_start = p, *host_end = auth_end, *port_str = NULL;
    if (*p == '[') {
        const char *rb = memchr(p + 1, ']', (size_t)(auth_end - (p + 1)));
        if (!rb || rb == p + 1) {
            snprintf(why, why_n, "invalid IPv6 host in URL");
            return -1;
        }
        host_start = p + 1;
        host_end = rb;
        if (rb + 1 < auth_end) {
            if (rb[1] != ':') {
                snprintf(why, why_n, "unexpected characters after IPv6 host");
                return -1;
            }
            port_str = rb + 2;
        }
    } else {
        const char *col = memchr(p, ':', (size_t)(auth_end - p));
        if (col) {
            host_end = col;
            port_str = col + 1;
        }
    }
    size_t hlen = (size_t)(host_end - host_start);
    if (!hlen || hlen >= sizeof out->host) {
        snprintf(why, why_n, "invalid URL host length");
        return -1;
    }
    memcpy(out->host, host_start, hlen);
    out->host[hlen] = 0;
    if (*p == '[') {
        unsigned char ip6[16];
        if (inet_pton(AF_INET6, out->host, ip6) != 1) {
            snprintf(why, why_n, "invalid IPv6 host in URL");
            return -1;
        }
    }
    if (port_str) {
        if (port_str >= auth_end) {
            snprintf(why, why_n, "empty port in URL");
            return -1;
        }
        unsigned long pv = 0;
        for (const char *q = port_str; q < auth_end; q++) {
            if (*q < '0' || *q > '9') {
                snprintf(why, why_n, "invalid port in URL");
                return -1;
            }
            pv = pv * 10 + (unsigned long)(*q - '0');
            if (pv > 65535) {
                snprintf(why, why_n, "port out of range");
                return -1;
            }
        }
        if (pv == 0) {
            snprintf(why, why_n, "port out of range");
            return -1;
        }
        out->port = (uint16_t)pv;
    }
    if (!*auth_end) {
        strcpy(out->path, "/");
    } else if (*auth_end == '?') {
        if (1 + strlen(auth_end) >= sizeof out->path) {
            snprintf(why, why_n, "URL path too long");
            return -1;
        }
        out->path[0] = '/';
        strcpy(out->path + 1, auth_end);
    } else {
        if (strlen(auth_end) >= sizeof out->path) {
            snprintf(why, why_n, "URL path too long");
            return -1;
        }
        strcpy(out->path, auth_end);
    }
    return 0;
}

int url_host_header(const struct url_parts *u, char *out, size_t cap) {
    int v6 = strchr(u->host, ':') != NULL;
    int def = (u->https && u->port == 443) || (!u->https && u->port == 80);
    int n = def
        ? snprintf(out, cap, "%s%s%s", v6 ? "[" : "", u->host, v6 ? "]" : "")
        : snprintf(out, cap, "%s%s%s:%u", v6 ? "[" : "", u->host, v6 ? "]" : "", u->port);
    return n > 0 && (size_t)n < cap ? 0 : -1;
}

static int parse_code(const char *s, size_t n, uint16_t *out) {
    if (n != 3) return -1;
    unsigned v = 0;
    for (size_t i = 0; i < 3; i++) {
        if (s[i] < '0' || s[i] > '9') return -1;
        v = v * 10 + (unsigned)(s[i] - '0');
    }
    if (v < 100 || v > 599) return -1;
    *out = (uint16_t)v;
    return 0;
}

int status_spec_parse(const char *s, struct status_spec *out) {
    memset(out, 0, sizeof *out);
    if (!s || !s[0]) return -1;
    if (!strcmp(s, "*")) {
        out->any = 1;
        return 0;
    }
    const char *p = s;
    while (*p) {
        const char *sep = p;
        while (*sep && *sep != '/' && *sep != ',') sep++;
        size_t len = (size_t)(sep - p);
        if (!len || out->n >= URLCHECK_MAX_RANGES) return -1;
        const char *dash = memchr(p, '-', len);
        uint16_t lo = 0, hi = 0;
        if (dash) {
            if (parse_code(p, (size_t)(dash - p), &lo) != 0 ||
                parse_code(dash + 1, len - (size_t)(dash - p) - 1, &hi) != 0 ||
                lo > hi)
                return -1;
        } else {
            if (parse_code(p, len, &lo) != 0) return -1;
            hi = lo;
        }
        out->r[out->n++] = (struct status_range){ lo, hi };
        p = *sep ? sep + 1 : sep;
        if (*sep && !*p) return -1;
    }
    return out->n > 0 ? 0 : -1;
}

int status_spec_match(const struct status_spec *spec, int code) {
    if (code < 100 || code > 599) return 0;
    if (!spec || spec->any) return 1;
    for (size_t i = 0; i < spec->n; i++)
        if (code >= spec->r[i].lo && code <= spec->r[i].hi) return 1;
    return 0;
}

int url_http_status(const char *line, size_t n) {
    if (n < 12 || strncmp(line, "HTTP/1.", 7) != 0) return -1;
    if (line[7] != '0' && line[7] != '1') return -1;
    if (line[8] != ' ') return -1;
    if (line[9] < '1' || line[9] > '5' || line[10] < '0' || line[10] > '9' ||
        line[11] < '0' || line[11] > '9')
        return -1;
    if (n > 12 && line[12] != ' ' && line[12] != '\r' && line[12] != '\n') return -1;
    return (line[9] - '0') * 100 + (line[10] - '0') * 10 + (line[11] - '0');
}

static void uc_ck_if_empty(enum ck_code code, const char *arg) {
    struct ck cur;
    ck_get(&cur);
    if (cur.code == CK_OTHER) ck_set(code, arg);
}

int urlcheck_http_probe(struct pstream *s, const struct url_parts *u, const struct status_spec *spec,
                        uint64_t dl_ms, pstream_stop_fn stop, void *ud,
                        int *ttfb_ms, char *why, size_t why_n) {
    if (ttfb_ms) *ttfb_ms = -1;
    if (why_n) why[0] = 0;
    char host_hdr[300];
    if (url_host_header(u, host_hdr, sizeof host_hdr) != 0) {
        snprintf(why, why_n, "host header too long");
        uc_ck_if_empty(CK_LOCAL, NULL);
        return -1;
    }
    char req[1024];
    int rn = snprintf(req, sizeof req,
                      "HEAD %s HTTP/1.1\r\nHost: %s\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
                      u->path, host_hdr);
    if (rn <= 0 || (size_t)rn >= sizeof req) {
        snprintf(why, why_n, "request too long");
        uc_ck_if_empty(CK_LOCAL, NULL);
        return -1;
    }
    uint64_t t0 = uc_now_ms();
    int rc = pstream_write(s, (const unsigned char *)req, (size_t)rn, dl_ms, stop, ud);
    if (rc) {
        snprintf(why, why_n, "%s",
                 rc == PSTREAM_ECANCEL ? "canceled"
                 : rc == PSTREAM_ETIMEOUT ? "timeout"
                 : "write failed");
        if (rc == PSTREAM_ETIMEOUT) uc_ck_if_empty(CK_TARGET_NO_DATA, NULL);
        return rc;
    }
    char line[256];
    size_t ln = 0;
    int got_nl = 0;
    while (ln < sizeof(line) - 1) {
        size_t got = 0;
        rc = pstream_read(s, (unsigned char *)line + ln, sizeof(line) - 1 - ln, &got, dl_ms, stop, ud);
        if (rc) {
            snprintf(why, why_n, "%s",
                     rc == PSTREAM_ECANCEL ? "canceled"
                     : rc == PSTREAM_ETIMEOUT ? "timeout"
                     : "read failed");
            if (rc == PSTREAM_ETIMEOUT) uc_ck_if_empty(CK_TARGET_NO_DATA, NULL);
            return rc;
        }
        if (got == 0) break;
        ln += got;
        if (memchr(line, '\n', ln)) { got_nl = 1; break; }
    }
    if (!ln || !got_nl) {
        snprintf(why, why_n, "no HTTP status line");
        uc_ck_if_empty(CK_TARGET_NO_DATA, NULL);
        return -1;
    }
    const char *nl = memchr(line, '\n', ln);
    size_t slen = (size_t)(nl - line);
    if (slen && line[slen - 1] == '\r') slen--;
    int code = url_http_status(line, slen);
    if (code < 0) {
        snprintf(why, why_n, "malformed HTTP response");
        ck_set(CK_CHECK_URL_NOT_HTTP, NULL);
        return -1;
    }
    if (!status_spec_match(spec, code)) {
        snprintf(why, why_n, "unexpected HTTP status %d", code);
        struct ck k;
        ck_fill_int(&k, CK_CHECK_URL, code);
        ck_set(k.code, k.arg);
        return -1;
    }
    uint64_t dt = uc_now_ms() - t0;
    if (ttfb_ms) *ttfb_ms = dt ? (int)dt : 1;
    snprintf(why, why_n, "HTTP %d", code);
    return 0;
}

static int uc_url_eq(const struct url_parts *a, const struct url_parts *b) {
    return a->https == b->https && a->port == b->port &&
           strcasecmp(a->host, b->host) == 0 && strcmp(a->path, b->path) == 0;
}

struct uc_job {
    const struct vless_node *node;
    const struct status_spec *spec;
    uint64_t timeout_ms;
    pstream_stop_fn ext_stop;
    void *ext_ud;
    uint32_t cancel;
    pthread_mutex_t mu;
    int err_rc;
    char err_why[256];
    struct ck err_ck;
};

struct uc_item {
    struct uc_job *job;
    const struct url_parts *u;
    int hs, ttfb, rc;
};

static int uc_stop_cb(void *ud) {
    struct uc_job *j = ud;
    if (__atomic_load_n(&j->cancel, __ATOMIC_ACQUIRE)) return 1;
    if (j->ext_stop && j->ext_stop(j->ext_ud)) {
        __atomic_store_n(&j->cancel, 1, __ATOMIC_RELEASE);
        return 1;
    }
    return 0;
}

static void uc_run_one(struct uc_item *it) {
    struct uc_job *j = it->job;
    ck_clear();
    it->hs = -1;
    it->ttfb = -1;
    uint64_t dl_ms = uc_now_ms() + j->timeout_ms;
    struct pstream *ps = NULL;
    int hs = -1;
    uint64_t after_open = 0;
    char uwhy[160] = "";
    int rc = pstream_open_url(j->node, it->u, dl_ms, uc_stop_cb, j, &ps, &hs, &after_open,
                              uwhy, sizeof uwhy);
    if (rc == 0) {
        rc = urlcheck_http_probe(ps, it->u, j->spec, dl_ms, uc_stop_cb, j, NULL, uwhy, sizeof uwhy);
        pstream_close(ps);
    }
    if (rc == 0) {
        uint64_t now = uc_now_ms();
        int dt = now > after_open ? (int)(now - after_open) : 1;
        it->hs = hs;
        it->ttfb = dt > 0 ? dt : 1;
        it->rc = 0;
        return;
    }
    struct ck cur;
    ck_get(&cur);
    pthread_mutex_lock(&j->mu);
    if (j->err_rc == 0) {
        j->err_rc = rc;
        j->err_ck = cur;
        snprintf(j->err_why, sizeof j->err_why, "%.96s: %.150s",
                 it->u->host, uwhy[0] ? uwhy : "check failed");
    }
    pthread_mutex_unlock(&j->mu);
    __atomic_store_n(&j->cancel, 1, __ATOMIC_RELEASE);
    it->rc = rc;
}

static void *uc_worker(void *arg) {
    uc_run_one(arg);
    return NULL;
}

int urlcheck_node(const struct vless_node *node, const struct url_parts *urls, size_t n_urls,
                  const struct status_spec *spec, int timeout_s,
                  pstream_stop_fn stop, void *ud,
                  int *handshake_ms, int *ttfb_ms, char *why, size_t why_n) {
    if (handshake_ms) *handshake_ms = -1;
    if (ttfb_ms) *ttfb_ms = -1;
    if (why_n) why[0] = 0;
    if (!urls || !n_urls) {
        ck_set(CK_LOCAL, NULL);
        return -1;
    }

    const struct url_parts *uniq[URLCHECK_MAX_URLS];
    size_t uniq_n = 0;
    for (size_t i = 0; i < n_urls && uniq_n < URLCHECK_MAX_URLS; i++) {
        int dup = 0;
        for (size_t k = 0; k < uniq_n; k++)
            if (uc_url_eq(&urls[i], uniq[k])) { dup = 1; break; }
        if (!dup) uniq[uniq_n++] = &urls[i];
    }

    struct uc_job job;
    memset(&job, 0, sizeof job);
    job.node = node;
    job.spec = spec;
    job.timeout_ms = (uint64_t)(timeout_s > 0 ? timeout_s : 8) * 1000u;
    job.ext_stop = stop;
    job.ext_ud = ud;
    pthread_mutex_init(&job.mu, NULL);

    struct uc_item items[URLCHECK_MAX_URLS];
    for (size_t i = 0; i < uniq_n; i++)
        items[i] = (struct uc_item){ .job = &job, .u = uniq[i], .hs = -1, .ttfb = -1, .rc = 0 };

    pthread_t th[URLCHECK_MAX_URLS];
    size_t started = 0;
    int spawn_err = 0;
    if (uniq_n > 1) {
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        tstack_set(&attr, 256 * 1024);
        for (size_t i = 1; i < uniq_n; i++) {
            if (pthread_create(&th[i], &attr, uc_worker, &items[i]) != 0) {
                __atomic_store_n(&job.cancel, 1, __ATOMIC_RELEASE);
                spawn_err = 1;
                break;
            }
            started++;
        }
        pthread_attr_destroy(&attr);
    }

    if (!spawn_err) uc_run_one(&items[0]);
    for (size_t i = 1; i <= started; i++) pthread_join(th[i], NULL);
    pthread_mutex_destroy(&job.mu);

    if (spawn_err) {
        ck_clear();
        ck_set(CK_LOCAL, NULL);
        snprintf(why, why_n, "out of threads");
        return -1;
    }
    if (job.err_rc != 0) {
        ck_clear();
        if (job.err_ck.code != CK_OTHER) ck_set(job.err_ck.code, job.err_ck.arg);
        snprintf(why, why_n, "%s", job.err_why);
        return job.err_rc;
    }

    int worst_hs = -1, worst_ttfb = 0;
    for (size_t i = 0; i < uniq_n; i++) {
        if (items[i].hs > worst_hs) worst_hs = items[i].hs;
        if (items[i].ttfb > worst_ttfb) worst_ttfb = items[i].ttfb;
    }
    if (worst_ttfb < 1) worst_ttfb = 1;
    if (handshake_ms) *handshake_ms = worst_hs;
    if (ttfb_ms) *ttfb_ms = worst_ttfb;
    snprintf(why, why_n, "ok (%zu URL%s, %d ms)", uniq_n, uniq_n == 1 ? "" : "s", worst_ttfb);
    ck_clear();
    return 0;
}
