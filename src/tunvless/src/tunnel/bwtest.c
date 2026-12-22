#define _GNU_SOURCE
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#include "bwtest.h"

#define BW_MIN_BYTES (1024ull * 1024ull)
#define BW_HDR_MAX   8192
#define BW_BUF_SIZE  16384

static uint64_t bw_mono_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

uint64_t (*bwtest_clock_ns)(void) = bw_mono_ns;

static uint64_t bw_now_ms(void) { return bwtest_clock_ns() / 1000000ull; }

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

static int parse_headers(const char *hdr, size_t len, int *has_cl, uint64_t *cl, int *chunked) {
    *has_cl = 0;
    *cl = 0;
    *chunked = 0;
    const char *p = hdr, *end = hdr + len;
    const char *nl = memchr(p, '\n', (size_t)(end - p));
    if (!nl) return 0;
    p = nl + 1;
    while (p < end) {
        nl = memchr(p, '\n', (size_t)(end - p));
        const char *le = nl ? nl : end;
        size_t ln = (size_t)(le - p);
        if (ln && p[ln - 1] == '\r') ln--;
        if (ln >= 15 && !strncasecmp(p, "Content-Length:", 15)) {
            uint64_t v = 0;
            if (parse_u64_dec(p + 15, ln - 15, &v) != 0) return -1;
            if (*has_cl && *cl != v) return -1;
            *has_cl = 1;
            *cl = v;
        } else if (ln >= 18 && !strncasecmp(p, "Transfer-Encoding:", 18)) {
            const char *v = p + 18;
            size_t vn = ln - 18;
            while (vn && (*v == ' ' || *v == '\t')) { v++; vn--; }
            while (vn && (v[vn - 1] == ' ' || v[vn - 1] == '\t')) vn--;
            if (vn != 7 || strncasecmp(v, "chunked", 7) != 0) return -1;
            *chunked = 1;
        }
        p = nl ? nl + 1 : end;
    }
    return 0;
}

enum ch_state {
    CH_SIZE, CH_BWS, CH_EXT, CH_SIZE_LF, CH_DATA, CH_CR, CH_LF,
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
            } else if (c == ';' && d->digits) {
                d->st = CH_EXT;
            } else if ((c == ' ' || c == '\t') && d->digits) {
                d->st = CH_BWS;
            } else if (c == '\r' && d->digits) {
                d->st = CH_SIZE_LF;
            } else {
                return -1;
            }
            break;
        case CH_BWS:
            if (c == ' ' || c == '\t') break;
            if (c == ';') d->st = CH_EXT;
            else if (c == '\r') d->st = CH_SIZE_LF;
            else return -1;
            break;
        case CH_EXT:
            if (c == '\r') d->st = CH_SIZE_LF;
            else if (c == '\n') return -1;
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
            else if (c == '\n') return -1;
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

static int bw_put_all(const struct svc_stream *s, const unsigned char *buf, size_t n, uint64_t dl_ms) {
    size_t off = 0;
    while (off < n) {
        if (s->stop && s->stop(s->stop_u)) return SVC_ECANCEL;
        if (bw_now_ms() >= dl_ms) return SVC_ETIMEOUT;
        long w = s->io.wr(s->io.u, buf + off, n - off);
        if (w < 0) return (int)w;
        if (w == 0) return -1;
        off += (size_t)w;
    }
    return 0;
}

static int bw_read_some(const struct svc_stream *s, unsigned char *buf, size_t cap,
                        size_t *got, uint64_t *took, uint64_t dl_ms) {
    if (s->stop && s->stop(s->stop_u)) return SVC_ECANCEL;
    if (bw_now_ms() >= dl_ms) return SVC_ETIMEOUT;
    long r = s->io.rd(s->io.u, buf, cap);
    if (r < 0) return (int)r;
    *got = (size_t)r;
    *took += (uint64_t)r;
    return 0;
}

static void bw_fail(struct pool_bw_sample *out, enum ck_code code, const char *why) {
    snprintf(out->why, sizeof out->why, "%s", why);
    ck_fill(&out->ck, code, NULL);
}

static void bw_no_answer(struct pool_bw_sample *out) {
    struct ck node;
    ck_get(&node);
    bw_fail(out, CK_BW_NO_ANSWER, "download request failed");
    if (node.code != CK_OTHER) out->ck = node;
}

int bwtest_http(const struct svc_stream *s, const struct url_parts *u, uint64_t max_bytes,
                uint64_t dl_ms, struct pool_bw_sample *out) {
    memset(out, 0, sizeof *out);
    if (!s || !s->io.rd || !s->io.wr || !u || max_bytes == 0) {
        bw_fail(out, CK_LOCAL, "invalid bandwidth config");
        return -1;
    }
    char host_hdr[272];
    if (url_host_header(u, host_hdr, sizeof host_hdr) != 0) {
        bw_fail(out, CK_LOCAL, "invalid download URL");
        return -1;
    }
    char req[1024];
    int rn = snprintf(req, sizeof req,
                      "GET %s HTTP/1.1\r\n"
                      "Host: %s\r\n"
                      "Range: bytes=0-%" PRIu64 "\r\n"
                      "Accept-Encoding: identity\r\n"
                      "Connection: close\r\n\r\n",
                      u->path, host_hdr, max_bytes - 1);
    if (rn <= 0 || (size_t)rn >= sizeof req) {
        bw_fail(out, CK_LOCAL, "invalid download URL");
        return -1;
    }
    int rc = bw_put_all(s, (const unsigned char *)req, (size_t)rn, dl_ms);
    if (rc) {
        bw_no_answer(out);
        return rc;
    }

    unsigned char *hdr = malloc(BW_HDR_MAX);
    unsigned char *buf = malloc(BW_BUF_SIZE);
    if (!hdr || !buf) {
        free(hdr);
        free(buf);
        bw_fail(out, CK_LOCAL, "out of memory");
        return -1;
    }

    size_t hn = 0, hdr_end = 0;
    while (hn < BW_HDR_MAX) {
        size_t got = 0;
        rc = bw_read_some(s, hdr + hn, BW_HDR_MAX - hn, &got, &out->took, dl_ms);
        if (rc) {
            bw_no_answer(out);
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
        bw_no_answer(out);
        free(hdr);
        free(buf);
        return -1;
    }
    const char *nl = memchr((const char *)hdr, '\n', hdr_end);
    int code = -1;
    if (nl && nl > (const char *)hdr && nl[-1] == '\r') {
        size_t slen = (size_t)(nl - (const char *)hdr) - 1;
        code = url_http_status((const char *)hdr, slen);
    }
    if (code < 0) {
        bw_no_answer(out);
        free(hdr);
        free(buf);
        return -1;
    }
    if (code != 200 && code != 206) {
        if (code == 429) out->rate_limited = 1;
        snprintf(out->why, sizeof out->why, "HTTP status %d", code);
        ck_fill_int(&out->ck, code == 429 ? CK_BW_LIMITED : CK_BW_STATUS, code);
        free(hdr);
        free(buf);
        return -1;
    }

    int has_cl = 0, chunked = 0;
    uint64_t cl = 0;
    if (parse_headers((const char *)hdr, hdr_end - 2, &has_cl, &cl, &chunked) != 0) {
        bw_fail(out, CK_BW_INCOMPLETE, "incomplete download");
        free(hdr);
        free(buf);
        return -1;
    }
    uint64_t target = (!chunked && has_cl && cl < max_bytes) ? cl : max_bytes;
    uint64_t bytes = 0;
    int hard_err = 0;
    struct ch_dec ch = { .st = CH_SIZE };

    const unsigned char *extra = hdr + hdr_end;
    size_t extra_n = hn - hdr_end;
    uint64_t t0_ns = extra_n ? bwtest_clock_ns() : 0;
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
        rc = bw_read_some(s, buf, BW_BUF_SIZE, &got, &out->took, dl_ms);
        if (rc != 0) break;
        if (got == 0) {
            if (chunked && ch.st != CH_DONE) hard_err = 1;
            else if (!chunked && has_cl && bytes < target) hard_err = 1;
            break;
        }
        if (!t0_ns) t0_ns = bwtest_clock_ns();
        if (chunked) {
            if (chunk_feed(&ch, buf, got, max_bytes, &bytes) != 0) { hard_err = 1; break; }
        } else {
            uint64_t rem = target - bytes;
            uint64_t take = (uint64_t)got < rem ? (uint64_t)got : rem;
            bytes += take;
        }
        if (bytes < target && out->took > max_bytes + max_bytes / 64 + BW_HDR_MAX + BW_BUF_SIZE) hard_err = 1;
    }

    free(hdr);
    free(buf);

    int canceled = (s->stop && s->stop(s->stop_u)) || rc == SVC_ECANCEL;
    int timed_out = rc == SVC_ETIMEOUT;
    if (rc != 0 && !timed_out) hard_err = 1;
    out->bytes = bytes;
    if (canceled || hard_err || bytes < BW_MIN_BYTES) {
        out->mbps = 0.0;
        bw_fail(out, CK_BW_INCOMPLETE, "incomplete download");
        return canceled ? SVC_ECANCEL : -1;
    }
    uint64_t now_ns = bwtest_clock_ns();
    double elapsed = now_ns > t0_ns ? (double)(now_ns - t0_ns) / 1e9 : 1e-6;
    if (elapsed < 1e-6) elapsed = 1e-6;
    out->mbps = ((double)bytes * 8.0) / elapsed / 1e6;
    out->why[0] = 0;
    return 0;
}

int bwtest_node_with(svc_url_open_fn open_url, const struct vless_node *node, const struct url_parts *u,
                     const struct pool_bw_cfg *cfg, svc_stop_fn stop, void *ud,
                     struct pool_bw_sample *out) {
    memset(out, 0, sizeof *out);
    if (!open_url || !node || !u || !cfg) {
        bw_fail(out, CK_LOCAL, "invalid bandwidth config");
        return -1;
    }
    uint64_t max_bytes = (uint64_t)cfg->sample_mib * 1024ull * 1024ull;
    uint64_t dl_ms = bw_now_ms() + (uint64_t)cfg->timeout_s * 1000ull;

    struct svc_stream st;
    memset(&st, 0, sizeof st);
    char why[128] = "";
    ck_clear();
    int rc = open_url(node, u->host, u->port, u->https, dl_ms, stop, ud, &st, NULL, NULL, why, sizeof why);
    if (rc != 0) {
        snprintf(out->why, sizeof out->why, "%s", why[0] ? why : "connect failed");
        if (st.far) ck_fill(&out->ck, st.far, NULL);
        else ck_get(&out->ck);
        return rc;
    }
    rc = bwtest_http(&st, u, max_bytes, dl_ms, out);
    if (st.unread) out->took += st.unread(st.u);
    if (st.close) st.close(st.u);
    return rc;
}
