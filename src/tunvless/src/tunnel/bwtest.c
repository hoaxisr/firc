#define _GNU_SOURCE
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#include "bwtest.h"
#include "pstream_tls.h"
#include "tls13.h"

#define BW_MIN_BYTES (1024ull * 1024ull)
#define BW_HDR_MAX   8192
#define BW_BUF_SIZE  16384

static uint64_t bw_now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static uint64_t bw_now_ms(void) { return bw_now_ns() / 1000000ull; }

static int parse_u64_dec(const char *s, size_t n, uint64_t *out) {
    while (n && (*s == ' ' || *s == '\t')) { s++; n--; }
    while (n && (s[n - 1] == ' ' || s[n - 1] == '\t')) n--;
    if (!n) return -1;
    uint64_t v = 0;
    for (size_t i = 0; i < n; i++) {
        if (s[i] < '0' || s[i] > '9') return -1;
        uint64_t d = (uint64_t)(s[i] - '0');
        if (v > (UINT64_MAX - d) / 10ull) return -1;
        v = v * 10ull + d;
    }
    *out = v;
    return 0;
}

static int has_chunked_token(const char *s, size_t n) {
    for (size_t i = 0; i + 7 <= n; i++) {
        if (!strncasecmp(s + i, "chunked", 7)) {
            int lb = (i == 0 || s[i - 1] == ' ' || s[i - 1] == '\t' || s[i - 1] == ',');
            int rb = (i + 7 == n || s[i + 7] == ' ' || s[i + 7] == '\t' || s[i + 7] == ',');
            if (lb && rb) return 1;
        }
    }
    return 0;
}

static void parse_headers(const char *hdr, size_t len, int *has_cl, uint64_t *cl, int *chunked) {
    *has_cl = 0;
    *cl = 0;
    *chunked = 0;
    const char *p = hdr, *end = hdr + len;
    const char *nl = memchr(p, '\n', (size_t)(end - p));
    if (!nl) return;
    p = nl + 1;
    while (p < end) {
        nl = memchr(p, '\n', (size_t)(end - p));
        const char *le = nl ? nl : end;
        size_t ln = (size_t)(le - p);
        if (ln && p[ln - 1] == '\r') ln--;
        if (ln > 15 && !strncasecmp(p, "Content-Length:", 15)) {
            uint64_t v = 0;
            if (parse_u64_dec(p + 15, ln - 15, &v) == 0) {
                *has_cl = 1;
                *cl = v;
            }
        } else if (ln > 18 && !strncasecmp(p, "Transfer-Encoding:", 18)) {
            if (has_chunked_token(p + 18, ln - 18)) *chunked = 1;
        }
        p = nl ? nl + 1 : end;
    }
}

enum ch_state {
    CH_SIZE, CH_EXT, CH_SIZE_LF, CH_DATA, CH_CR, CH_LF,
    CH_TR_START, CH_TR_LINE, CH_TR_LINE_LF, CH_TR_END_LF, CH_DONE
};

struct ch_dec {
    enum ch_state st;
    uint64_t rem;
    int digits;
};

static int chunk_feed(struct ch_dec *d, const unsigned char *in, size_t n,
                      uint64_t max_bytes, uint64_t *bytes) {
    size_t i = 0;
    while (i < n && d->st != CH_DONE && *bytes < max_bytes) {
        unsigned char c = in[i];
        if (d->st == CH_DATA) {
            uint64_t avail = (uint64_t)(n - i);
            uint64_t cap = max_bytes - *bytes;
            uint64_t step = d->rem < avail ? d->rem : avail;
            if (step > cap) step = cap;
            *bytes += step;
            d->rem -= step;
            i += (size_t)step;
            if (d->rem == 0) d->st = CH_CR;
            continue;
        }
        i++;
        switch (d->st) {
        case CH_SIZE:
            if (c >= '0' && c <= '9') {
                if (d->rem > (UINT64_MAX >> 4)) return -1;
                d->rem = (d->rem << 4) | (uint64_t)(c - '0');
                d->digits = 1;
            } else if (c >= 'a' && c <= 'f') {
                if (d->rem > (UINT64_MAX >> 4)) return -1;
                d->rem = (d->rem << 4) | (uint64_t)(c - 'a' + 10);
                d->digits = 1;
            } else if (c >= 'A' && c <= 'F') {
                if (d->rem > (UINT64_MAX >> 4)) return -1;
                d->rem = (d->rem << 4) | (uint64_t)(c - 'A' + 10);
                d->digits = 1;
            } else if ((c == ';' || c == ' ' || c == '\t') && d->digits) {
                d->st = CH_EXT;
            } else if (c == '\r' && d->digits) {
                d->st = CH_SIZE_LF;
            } else {
                return -1;
            }
            break;
        case CH_EXT:
            if (c == '\r') d->st = CH_SIZE_LF;
            break;
        case CH_SIZE_LF:
            if (c != '\n') return -1;
            d->st = d->rem == 0 ? CH_TR_START : CH_DATA;
            break;
        case CH_CR:
            if (c != '\r') return -1;
            d->st = CH_LF;
            break;
        case CH_LF:
            if (c != '\n') return -1;
            d->st = CH_SIZE;
            d->rem = 0;
            d->digits = 0;
            break;
        case CH_TR_START:
            if (c == '\r') d->st = CH_TR_END_LF;
            else if (c == '\n') return -1;
            else d->st = CH_TR_LINE;
            break;
        case CH_TR_LINE:
            if (c == '\r') d->st = CH_TR_LINE_LF;
            break;
        case CH_TR_LINE_LF:
            if (c != '\n') return -1;
            d->st = CH_TR_START;
            break;
        case CH_TR_END_LF:
            if (c != '\n') return -1;
            d->st = CH_DONE;
            break;
        case CH_DATA:
        case CH_DONE:
            break;
        }
    }
    return 0;
}

int bwtest_http(struct pstream *s, const struct url_parts *u, uint64_t max_bytes,
                uint64_t t0_ns, uint64_t dl_ms, pstream_stop_fn stop, void *ud,
                struct pool_bw_sample *out) {
    memset(out, 0, sizeof *out);
    if (!max_bytes) max_bytes = 32ull * 1024ull * 1024ull;
    char host_hdr[300], req[1024];
    if (url_host_header(u, host_hdr, sizeof host_hdr) != 0) {
        snprintf(out->why, sizeof out->why, "host header too long");
        return -1;
    }
    int rn = snprintf(req, sizeof req,
                      "GET %s HTTP/1.1\r\nHost: %s\r\nRange: bytes=0-%" PRIu64 "\r\n"
                      "Accept-Encoding: identity\r\nConnection: close\r\n\r\n",
                      u->path, host_hdr, max_bytes - 1);
    if (rn <= 0 || (size_t)rn >= sizeof req) {
        snprintf(out->why, sizeof out->why, "request too long");
        return -1;
    }
    int rc = pstream_write(s, (const unsigned char *)req, (size_t)rn, dl_ms, stop, ud);
    if (rc) {
        snprintf(out->why, sizeof out->why, "download request failed");
        return rc;
    }

    unsigned char *hdr = malloc(BW_HDR_MAX);
    unsigned char *buf = malloc(BW_BUF_SIZE);
    if (!hdr || !buf) {
        free(hdr);
        free(buf);
        snprintf(out->why, sizeof out->why, "out of memory");
        return -1;
    }

    size_t hn = 0, hdr_end = 0;
    while (hn < BW_HDR_MAX) {
        size_t got = 0;
        rc = pstream_read(s, hdr + hn, BW_HDR_MAX - hn, &got, dl_ms, stop, ud);
        if (rc) {
            snprintf(out->why, sizeof out->why, "download request failed");
            free(hdr);
            free(buf);
            return rc;
        }
        if (got == 0) break;
        hn += got;
        unsigned char *e = memmem(hdr, hn, "\r\n\r\n", 4);
        if (e) {
            hdr_end = (size_t)(e - hdr) + 4;
            break;
        }
    }
    if (!hdr_end) {
        snprintf(out->why, sizeof out->why, "download request failed");
        free(hdr);
        free(buf);
        return -1;
    }
    const char *nl = memchr((const char *)hdr, '\n', hdr_end);
    size_t slen = nl ? (size_t)(nl - (const char *)hdr) : 0;
    if (slen && hdr[slen - 1] == '\r') slen--;
    int code = url_http_status((const char *)hdr, slen);
    if (code < 0) {
        snprintf(out->why, sizeof out->why, "download request failed");
        free(hdr);
        free(buf);
        return -1;
    }
    if (code != 200 && code != 206) {
        if (code == 429) out->rate_limited = 1;
        snprintf(out->why, sizeof out->why, "HTTP status %d", code);
        free(hdr);
        free(buf);
        return -1;
    }

    int has_cl = 0, chunked = 0;
    uint64_t cl = 0;
    parse_headers((const char *)hdr, hdr_end - 2, &has_cl, &cl, &chunked);
    uint64_t target = (!chunked && has_cl && cl < max_bytes) ? cl : max_bytes;
    uint64_t bytes = 0;
    int hard_err = 0;
    struct ch_dec ch = { .st = CH_SIZE };

    const unsigned char *extra = hdr + hdr_end;
    size_t extra_n = hn - hdr_end;
    if (extra_n) {
        if (chunked) {
            if (chunk_feed(&ch, extra, extra_n, max_bytes, &bytes) != 0) hard_err = 1;
        } else {
            uint64_t take = (uint64_t)extra_n < target ? (uint64_t)extra_n : target;
            bytes += take;
        }
    }

    rc = 0;
    while (!hard_err && bytes < target && (!chunked || ch.st != CH_DONE)) {
        size_t got = 0;
        rc = pstream_read(s, buf, BW_BUF_SIZE, &got, dl_ms, stop, ud);
        if (rc != 0) break;
        if (got == 0) {
            if (chunked && ch.st != CH_DONE) hard_err = 1;
            else if (!chunked && has_cl && bytes < target) hard_err = 1;
            break;
        }
        if (chunked) {
            if (chunk_feed(&ch, buf, got, max_bytes, &bytes) != 0) { hard_err = 1; break; }
        } else {
            uint64_t rem = target - bytes;
            uint64_t take = (uint64_t)got < rem ? (uint64_t)got : rem;
            bytes += take;
        }
    }

    free(hdr);
    free(buf);

    int canceled = (stop && stop(ud)) || rc == PSTREAM_ECANCEL;
    int timed_out = rc == PSTREAM_ETIMEOUT || rc == TLS13_ETIMEOUT;
    if (rc != 0 && !timed_out) hard_err = 1;
    out->bytes = bytes;
    if (canceled || hard_err || bytes < BW_MIN_BYTES) {
        out->mbps = 0.0;
        snprintf(out->why, sizeof out->why, "incomplete download");
        return canceled ? PSTREAM_ECANCEL : -1;
    }
    uint64_t now_ns = bw_now_ns();
    double elapsed = now_ns > t0_ns ? (double)(now_ns - t0_ns) / 1e9 : 1e-6;
    if (elapsed < 1e-6) elapsed = 1e-6;
    out->mbps = ((double)bytes * 8.0) / elapsed / 1e6;
    out->why[0] = 0;
    return 0;
}

int bwtest_node(const struct vless_node *node, const struct url_parts *u,
                const struct pool_bw_cfg *cfg, pstream_stop_fn stop, void *ud,
                struct pool_bw_sample *out) {
    memset(out, 0, sizeof *out);
    if (!node || !u || !cfg) {
        snprintf(out->why, sizeof out->why, "invalid bandwidth config");
        return -1;
    }
    int timeout_s = cfg->timeout_s > 0 ? cfg->timeout_s : 10;
    uint64_t max_bytes = (uint64_t)(cfg->sample_mib > 0 ? cfg->sample_mib : 32) * 1024ull * 1024ull;
    uint64_t t0_ns = bw_now_ns();
    uint64_t dl_ms = bw_now_ms() + (uint64_t)timeout_s * 1000ull;

    struct pstream *ps = NULL;
    char why[96] = "";
    int rc = pstream_open_url(node, u, dl_ms, stop, ud, &ps, NULL, NULL, why, sizeof why);
    if (rc != 0) {
        snprintf(out->why, sizeof out->why, "download request failed: %.96s", why[0] ? why : "connect failed");
        return rc;
    }
    rc = bwtest_http(ps, u, max_bytes, t0_ns, dl_ms, stop, ud, out);
    pstream_close(ps);
    return rc;
}
