#include "desync2/d2flight.h"

#include <string.h>

#include "firc/strategy_requirements.h"

_Static_assert(sizeof(d2_flow_plan_t) <= D2_PLAN_MAX, "flow plan exceeds D2_PLAN_MAX");

#define HTTP_METHOD_COUNT 9u
#define HTTP_METHOD_MAX_LEN 7u
#define TLS_HS_HDR_LEN 4u
#define RW_RECS_MAX 32u
#define POS_MAX FIRC_D2_MAX_POS

static const char *const http_methods[HTTP_METHOD_COUNT] = {
    "GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "PATCH", "CONNECT", "TRACE"
};

static uint16_t be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t be24(const uint8_t *p) {
    return ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | (uint32_t)p[2];
}

static void put_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xffu);
}

static size_t method_len(unsigned m) {
    const char *s = http_methods[m];
    size_t n = 0;
    while (s[n] != '\0') { n++; }
    return n;
}

/* ------------------------------------------------------------------------- */
/* TLS record reader over a complete raw stream                              */
/* ------------------------------------------------------------------------- */

typedef struct hs_reader {
    const uint8_t *buf;
    size_t raw_end;
    size_t rec_off;  /* current record header offset */
    size_t rec_len;  /* current record payload length */
    size_t pay_pos;  /* next unread byte inside payload */
    size_t hs_pos;   /* total handshake bytes consumed */
    bool loaded;
} hs_reader_t;

static void reader_init(hs_reader_t *r, const uint8_t *buf, size_t raw_end) {
    memset(r, 0, sizeof *r);
    r->buf = buf;
    r->raw_end = raw_end;
}

static bool reader_load(hs_reader_t *r) {
    if (r->loaded && r->pay_pos < r->rec_len) { return true; }
    if (r->loaded) {
        r->rec_off += 5u + r->rec_len;
        r->loaded = false;
    }
    if (r->rec_off > r->raw_end || r->raw_end - r->rec_off < 5u) { return false; }
    const uint8_t *h = r->buf + r->rec_off;
    if (h[0] != 0x16u || h[1] != 0x03u) { return false; }
    uint32_t len = be16(h + 3);
    if (len == 0 || (size_t)len > r->raw_end - (r->rec_off + 5u)) { return false; }
    r->rec_len = (size_t)len;
    r->pay_pos = 0;
    r->loaded = true;
    return true;
}

static bool reader_byte(hs_reader_t *r, uint8_t *out, size_t *raw_off) {
    if (!reader_load(r)) { return false; }
    if (raw_off != NULL) { *raw_off = r->rec_off + 5u + r->pay_pos; }
    if (out != NULL) { *out = r->buf[r->rec_off + 5u + r->pay_pos]; }
    r->pay_pos++;
    r->hs_pos++;
    return true;
}

static bool reader_skip(hs_reader_t *r, size_t n) {
    while (n > 0) {
        if (!reader_load(r)) { return false; }
        size_t avail = r->rec_len - r->pay_pos;
        size_t take = n < avail ? n : avail;
        r->pay_pos += take;
        r->hs_pos += take;
        n -= take;
    }
    return true;
}

static bool reader_raw_at(hs_reader_t *r, size_t *raw_off) {
    if (!reader_load(r)) { return false; }
    *raw_off = r->rec_off + 5u + r->pay_pos;
    return true;
}

static bool reader_u16(hs_reader_t *r, uint16_t *out) {
    uint8_t a = 0, b = 0;
    if (!reader_byte(r, &a, NULL) || !reader_byte(r, &b, NULL)) { return false; }
    *out = (uint16_t)(((uint16_t)a << 8) | (uint16_t)b);
    return true;
}

/* Map a handshake/payload byte offset to its raw stream offset. */
static bool hs_raw_of(const uint8_t *buf, size_t raw_end, size_t hs_idx, size_t *out) {
    size_t rec = 0;
    size_t acc = 0;
    while (raw_end - rec >= 5u) {
        if (buf[rec] != 0x16u || buf[rec + 1] != 0x03u) { return false; }
        size_t rl = be16(buf + rec + 3);
        if (rl == 0 || rl > raw_end - (rec + 5u)) { return false; }
        if (hs_idx >= acc && hs_idx - acc < rl) {
            *out = rec + 5u + (hs_idx - acc);
            return true;
        }
        acc += rl;
        rec += 5u + rl;
    }
    return false;
}

static bool tls_parse_anchors(const uint8_t *buf, size_t record_end, uint32_t hs_len,
                              d2_tls_info_t *info) {
    hs_reader_t r;
    reader_init(&r, buf, record_end);
    uint8_t b = 0;
    uint16_t u = 0;
    uint32_t len24 = 0;
    if (!reader_byte(&r, &b, NULL) || b != 0x01u) { return false; }
    if (!reader_byte(&r, &b, NULL)) { return false; }
    len24 = (uint32_t)b << 16;
    if (!reader_byte(&r, &b, NULL)) { return false; }
    len24 |= (uint32_t)b << 8;
    if (!reader_byte(&r, &b, NULL)) { return false; }
    len24 |= (uint32_t)b;
    if (len24 + TLS_HS_HDR_LEN != hs_len) { return false; }
    if (!reader_skip(&r, 2u + 32u)) { return false; } /* version + random */
    if (!reader_byte(&r, &b, NULL)) { return false; }
    if (!reader_skip(&r, b)) { return false; } /* session id */
    if (!reader_u16(&r, &u)) { return false; }
    if (!reader_skip(&r, u)) { return false; } /* cipher suites */
    if (!reader_byte(&r, &b, NULL)) { return false; }
    if (!reader_skip(&r, b)) { return false; } /* compression methods */
    if (r.hs_pos + 2u > hs_len) { return false; }
    size_t extlen_hs = r.hs_pos;
    size_t extlen_raw = 0;
    if (!reader_raw_at(&r, &extlen_raw)) { return false; }
    if (!reader_u16(&r, &u)) { return false; }
    size_t ext_total = u;
    if (r.hs_pos + ext_total > hs_len) { return false; }
    size_t ext_end = r.hs_pos + ext_total;
    info->hs_extlen = (uint32_t)extlen_hs;
    info->raw_extlen = (uint32_t)extlen_raw;
    while (r.hs_pos + 4u <= ext_end) {
        uint16_t etype = 0, elen = 0;
        if (!reader_u16(&r, &etype) || !reader_u16(&r, &elen)) { return false; }
        size_t q_hs = r.hs_pos;
        if (r.hs_pos + elen > ext_end) { return false; }
        if (etype == 0u && !info->has_host && elen >= 5u) {
            size_t q_raw = 0;
            if (!reader_raw_at(&r, &q_raw)) { return false; }
            uint8_t list_hi = 0, list_lo = 0, name_type = 0, nl_hi = 0, nl_lo = 0;
            if (!reader_byte(&r, &list_hi, NULL) || !reader_byte(&r, &list_lo, NULL) ||
                !reader_byte(&r, &name_type, NULL) || !reader_byte(&r, &nl_hi, NULL) ||
                !reader_byte(&r, &nl_lo, NULL)) {
                return false;
            }
            (void)list_hi;
            (void)list_lo;
            size_t nl = ((size_t)nl_hi << 8) | (size_t)nl_lo;
            if (name_type == 0u && nl > 0 && 5u + nl <= elen) {
                size_t host_hs = r.hs_pos;
                size_t first_raw = 0, last_raw = 0;
                size_t ld = 0, ps = 0, dots = 0;
                for (size_t i = 0; i < nl; i++) {
                    size_t raw = 0;
                    if (!reader_byte(&r, &b, &raw)) { return false; }
                    if (i == 0) { first_raw = raw; }
                    last_raw = raw;
                    if (b == (uint8_t)'.') {
                        if (dots != 0) { ps = ld + 1u; }
                        ld = i;
                        dots++;
                    }
                }
                info->has_host = true;
                info->hs_host = (uint32_t)host_hs;
                info->hs_host_end = (uint32_t)(host_hs + nl);
                info->hs_sniext = (uint32_t)q_hs;
                info->raw_host = (uint32_t)first_raw;
                info->raw_host_end = (uint32_t)(last_raw + 1u);
                info->raw_sniext = (uint32_t)q_raw;
                if (dots != 0) {
                    size_t plen = ld - ps;
                    size_t mid_idx = ps + plen / 2u + (plen == 1u ? 1u : 0u);
                    if (mid_idx < nl) {
                        size_t mid_hs = host_hs + mid_idx;
                        size_t mid_raw = 0;
                        if (hs_raw_of(buf, record_end, mid_hs, &mid_raw)) {
                            info->has_mid = true;
                            info->hs_mid = (uint32_t)mid_hs;
                            info->raw_mid = (uint32_t)mid_raw;
                        }
                    }
                }
                if (!reader_skip(&r, elen - 5u - nl)) { return false; }
            } else {
                if (!reader_skip(&r, elen - 5u)) { return false; }
            }
        } else {
            if (!reader_skip(&r, elen)) { return false; }
        }
    }
    return true;
}

int d2_tls_parse_hello(const uint8_t *buf, size_t len, d2_tls_info_t *out) {
    if (out != NULL) { memset(out, 0, sizeof *out); }
    if (buf == NULL || out == NULL) { return -1; }
    if (len == 0) { return 0; }
    size_t rec_off = 0;
    size_t hs_got = 0;
    uint32_t hs_need = 0;
    uint32_t payload_len = 0;
    uint8_t hdr[TLS_HS_HDR_LEN];
    size_t hdr_got = 0;
    for (;;) {
        if (rec_off > len) { return -1; }
        size_t avail = len - rec_off;
        if (avail < 5u) {
            if (avail >= 1u && buf[rec_off] != 0x16u) { return -1; }
            if (avail >= 2u && buf[rec_off + 1u] != 0x03u) { return -1; }
            return 0;
        }
        const uint8_t *h = buf + rec_off;
        if (h[0] != 0x16u || h[1] != 0x03u) { return -1; }
        uint32_t rl = be16(h + 3);
        if (rl == 0 || (size_t)rl > D2_FLIGHT_MAX - 5u) { return -1; }
        if ((size_t)rl > avail - 5u) { return 0; }
        const uint8_t *pay = h + 5;
        if (hs_got == 0 && pay[0] != 0x01u) { return -1; }
        size_t pi = 0;
        while (hdr_got < TLS_HS_HDR_LEN && pi < rl) {
            hdr[hdr_got++] = pay[pi++];
            if (hdr_got == 1u && hdr[0] != 0x01u) { return -1; }
            if (hdr_got == TLS_HS_HDR_LEN) {
                uint32_t need = TLS_HS_HDR_LEN + be24(hdr + 1);
                if (need > D2_FLIGHT_MAX) { return -1; }
                hs_need = need;
            }
        }
        hs_got += rl;
        payload_len += rl;
        size_t rec_end = rec_off + 5u + rl;
        if (hs_need != 0 && hs_got >= hs_need) {
            out->record_end = (uint32_t)rec_end;
            out->hs_len = hs_need;
            out->payload_len = payload_len;
            if (!tls_parse_anchors(buf, rec_end, hs_need, out)) {
                memset(out, 0, sizeof *out);
                return -1;
            }
            return 1;
        }
        rec_off = rec_end;
        if (rec_off == len) { return 0; }
    }
}

/* ------------------------------------------------------------------------- */
/* HTTP probe and collector                                                  */
/* ------------------------------------------------------------------------- */

int d2_http_probe(const uint8_t *buf, size_t len, size_t *header_len) {
    if (header_len != NULL) { *header_len = 0; }
    if (buf == NULL) { return -1; }
    if (len == 0) { return 0; }
    size_t matched = 0;
    bool plausible = false;
    for (unsigned m = 0; m < HTTP_METHOD_COUNT; m++) {
        size_t ml = method_len(m);
        size_t check = len < ml ? len : ml;
        if (memcmp(buf, http_methods[m], check) == 0) {
            if (len <= ml) {
                plausible = true;
            } else if (buf[ml] == (uint8_t)' ') {
                matched = ml;
                break;
            }
        }
    }
    if (matched == 0) { return plausible ? 0 : -1; }
    size_t start = matched + 1u;
    for (size_t i = start; i + 4u <= len; i++) {
        if (buf[i] == (uint8_t)'\r' && buf[i + 1u] == (uint8_t)'\n' &&
            buf[i + 2u] == (uint8_t)'\r' && buf[i + 3u] == (uint8_t)'\n') {
            if (header_len != NULL) { *header_len = i + 4u; }
            return 1;
        }
    }
    return 0;
}

bool d2_flight_init(d2_flight_collector_t *c, uint8_t *buf, size_t cap) {
    if (c == NULL) { return false; }
    memset(c, 0, sizeof *c);
    if (buf == NULL || cap == 0) { return false; }
    if (cap > D2_FLIGHT_MAX) { cap = D2_FLIGHT_MAX; }
    c->buf = buf;
    c->cap = cap;
    c->status = (uint8_t)D2_FLIGHT_NEED_MORE;
    c->mode = 0;
    c->cand_mask = (uint16_t)((1u << HTTP_METHOD_COUNT) - 1u);
    return true;
}

bool d2_flight_rebind(d2_flight_collector_t *c, uint8_t *buf, size_t cap) {
    if (c == NULL || buf == NULL || cap == 0 || cap > D2_FLIGHT_MAX || c->len > cap) {
        return false;
    }
    c->buf = buf;
    c->cap = cap;
    return true;
}

enum d2_flight_status d2_flight_check_timeout(d2_flight_collector_t *c, uint64_t now_ms) {
    if (c == NULL) { return D2_FLIGHT_NOT_APPLICABLE; }
    if (c->status != (uint8_t)D2_FLIGHT_NEED_MORE) {
        return (enum d2_flight_status)c->status;
    }
    if (c->have_first && now_ms >= c->first_ms &&
        now_ms - c->first_ms >= (uint64_t)D2_COLLECT_TIMEOUT_MS) {
        c->status = (uint8_t)D2_FLIGHT_NOT_APPLICABLE;
    }
    return (enum d2_flight_status)c->status;
}

static enum d2_flight_status flight_fail(d2_flight_collector_t *c) {
    c->status = (uint8_t)D2_FLIGHT_NOT_APPLICABLE;
    return D2_FLIGHT_NOT_APPLICABLE;
}

static enum d2_flight_status flight_parse(d2_flight_collector_t *c) {
    if (c->mode == 0) {
        while (c->detect_pos < c->len) {
            size_t i = c->detect_pos;
            uint8_t b = c->buf[i];
            if (i == 0 && b == 0x16u) {
                c->mode = 1;
                break;
            }
            uint16_t newmask = 0;
            bool space = false;
            for (unsigned m = 0; m < HTTP_METHOD_COUNT; m++) {
                uint16_t bit = (uint16_t)(1u << m);
                if ((c->cand_mask & bit) == 0) { continue; }
                size_t ml = method_len(m);
                if (i < ml) {
                    if (b == (uint8_t)http_methods[m][i]) { newmask |= bit; }
                } else if (i == ml) {
                    if (b == (uint8_t)' ') { space = true; }
                }
            }
            if (space) {
                c->mode = 2;
                c->http_start = i + 1u;
                c->http_scan = c->http_start;
                c->detect_pos = i + 1u;
                c->cand_mask = 0;
                break;
            }
            c->cand_mask = newmask;
            c->detect_pos = i + 1u;
            if (newmask == 0) { return flight_fail(c); }
        }
        if (c->mode == 0) { return D2_FLIGHT_NEED_MORE; }
    }
    if (c->mode == 1) {
        for (;;) {
            size_t off = c->tls_rec_off;
            if (off > c->len) { return flight_fail(c); }
            size_t avail = c->len - off;
            if (avail >= 1u && c->buf[off] != 0x16u) { return flight_fail(c); }
            if (avail >= 2u && c->buf[off + 1u] != 0x03u) { return flight_fail(c); }
            if (avail < 5u) { return D2_FLIGHT_NEED_MORE; }
            uint32_t rl = be16(c->buf + off + 3);
            if (rl == 0 || (size_t)rl > D2_FLIGHT_MAX - 5u) { return flight_fail(c); }
            if ((size_t)rl > avail - 5u) { return D2_FLIGHT_NEED_MORE; }
            const uint8_t *pay = c->buf + off + 5u;
            if (c->tls_hs_got == 0 && pay[0] != 0x01u) { return flight_fail(c); }
            uint32_t pi = 0;
            while (c->tls_hs_hdr_got < TLS_HS_HDR_LEN && pi < rl) {
                c->tls_hs_hdr[c->tls_hs_hdr_got++] = pay[pi++];
                if (c->tls_hs_hdr_got == 1u && c->tls_hs_hdr[0] != 0x01u) {
                    return flight_fail(c);
                }
                if (c->tls_hs_hdr_got == TLS_HS_HDR_LEN) {
                    uint32_t need = TLS_HS_HDR_LEN + be24(c->tls_hs_hdr + 1);
                    if (need > D2_FLIGHT_MAX) { return flight_fail(c); }
                    c->tls_hs_need = need;
                }
            }
            c->tls_hs_got += rl;
            size_t rec_end = off + 5u + rl;
            if (c->tls_hs_need != 0 && c->tls_hs_got >= c->tls_hs_need) {
                d2_tls_info_t ti;
                if (d2_tls_parse_hello(c->buf, rec_end, &ti) != 1 ||
                    ti.record_end != (uint32_t)rec_end || ti.hs_len != c->tls_hs_need) {
                    return flight_fail(c);
                }
                c->tls = ti;
                c->tls_ok = true;
                c->consumed = rec_end;
                c->payload = 1;
                c->status = (uint8_t)D2_FLIGHT_COMPLETE_TLS;
                return D2_FLIGHT_COMPLETE_TLS;
            }
            c->tls_rec_off = rec_end;
            if (rec_end == c->len) { return D2_FLIGHT_NEED_MORE; }
        }
    }
    /* HTTP mode: find CRLFCRLF, keeping a 3-byte overlap between feeds. */
    if (c->http_scan < c->http_start) { c->http_scan = c->http_start; }
    for (size_t i = c->http_scan; i + 4u <= c->len; i++) {
        if (c->buf[i] == (uint8_t)'\r' && c->buf[i + 1u] == (uint8_t)'\n' &&
            c->buf[i + 2u] == (uint8_t)'\r' && c->buf[i + 3u] == (uint8_t)'\n') {
            c->consumed = i + 4u;
            c->payload = 2;
            c->status = (uint8_t)D2_FLIGHT_COMPLETE_HTTP;
            return D2_FLIGHT_COMPLETE_HTTP;
        }
    }
    if (c->len >= 3u) {
        size_t ns = c->len - 3u;
        if (ns < c->http_start) { ns = c->http_start; }
        if (ns > c->http_scan) { c->http_scan = ns; }
    }
    return D2_FLIGHT_NEED_MORE;
}

enum d2_flight_status d2_flight_feed(d2_flight_collector_t *c, const uint8_t *data,
                                     size_t n, uint64_t now_ms) {
    if (c == NULL || c->buf == NULL || c->cap == 0) { return D2_FLIGHT_NOT_APPLICABLE; }
    if (c->status != (uint8_t)D2_FLIGHT_NEED_MORE) {
        return (enum d2_flight_status)c->status;
    }
    enum d2_flight_status ts = d2_flight_check_timeout(c, now_ms);
    if (ts != D2_FLIGHT_NEED_MORE) { return ts; }
    if (n == 0) { return D2_FLIGHT_NEED_MORE; }
    if (data == NULL) { return flight_fail(c); }
    if (n > c->cap - c->len) {
        if (c->cap >= D2_FLIGHT_MAX) {
            c->status = (uint8_t)D2_FLIGHT_NOT_APPLICABLE;
            return D2_FLIGHT_NOT_APPLICABLE;
        }
        return D2_FLIGHT_NO_ROOM;
    }
    memcpy(c->buf + c->len, data, n);
    if (!c->have_first) {
        c->first_ms = now_ms;
        c->have_first = true;
    }
    c->len += n;
    return flight_parse(c);
}

const char *d2_flight_status_name(enum d2_flight_status s) {
    switch (s) {
    case D2_FLIGHT_NEED_MORE: return "need_more";
    case D2_FLIGHT_COMPLETE_TLS: return "complete_tls";
    case D2_FLIGHT_COMPLETE_HTTP: return "complete_http";
    case D2_FLIGHT_NOT_APPLICABLE: return "not_applicable";
    case D2_FLIGHT_NO_ROOM: return "no_room";
    default: return "invalid";
    }
}

bool d2_flight_view(const d2_flight_collector_t *c, d2_flight_view_t *out) {
    if (c == NULL || out == NULL) { return false; }
    memset(out, 0, sizeof *out);
    if (c->status == (uint8_t)D2_FLIGHT_COMPLETE_TLS && c->payload == 1u && c->tls_ok) {
        out->payload_bit = FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO;
        out->data_len = c->len;
        out->flight_len = c->consumed;
        out->tls = c->tls;
        return true;
    }
    if (c->status == (uint8_t)D2_FLIGHT_COMPLETE_HTTP && c->payload == 2u) {
        out->payload_bit = FIRC_D2_PAYLOAD_HTTP_REQ;
        out->data_len = c->len;
        out->flight_len = c->consumed;
        return true;
    }
    return false;
}

/* ------------------------------------------------------------------------- */
/* Anchors, positions and profile selection                                  */
/* ------------------------------------------------------------------------- */

bool d2_tls_anchors_raw(const d2_tls_info_t *tls, d2_anchors_t *out) {
    if (tls == NULL || out == NULL) { return false; }
    memset(out, 0, sizeof *out);
    out->has_host = tls->has_host;
    out->has_mid = tls->has_mid;
    out->extlen = tls->raw_extlen;
    out->host = tls->raw_host;
    out->host_end = tls->raw_host_end;
    out->sniext = tls->raw_sniext;
    out->mid = tls->raw_mid;
    return true;
}

bool d2_tls_anchors_hs(const d2_tls_info_t *tls, d2_anchors_t *out) {
    if (tls == NULL || out == NULL) { return false; }
    memset(out, 0, sizeof *out);
    out->has_host = tls->has_host;
    out->has_mid = tls->has_mid;
    out->extlen = tls->hs_extlen;
    out->host = tls->hs_host;
    out->host_end = tls->hs_host_end;
    out->sniext = tls->hs_sniext;
    out->mid = tls->hs_mid;
    return true;
}

bool d2_pos_resolve_token(uint8_t base, int32_t value, const d2_anchors_t *anchors,
                          size_t coord_len, size_t *out) {
    if (out == NULL) { return false; }
    if (base == FIRC_D2_POS_NUM) {
        int64_t pos = (int64_t)value;
        if (pos < 0) { pos = (int64_t)coord_len + pos; }
        if (pos <= 0 || (uint64_t)pos >= (uint64_t)coord_len) { return false; }
        *out = (size_t)pos;
        return true;
    }
    if (anchors == NULL) { return false; }
    uint32_t base_off = 0;
    switch (base) {
    case FIRC_D2_POS_SNI:
        if (!anchors->has_host || anchors->host == 0) { return false; }
        base_off = anchors->host;
        break;
    case FIRC_D2_POS_MIDSLD:
        if (!anchors->has_mid || anchors->mid == 0) { return false; }
        base_off = anchors->mid;
        break;
    case FIRC_D2_POS_SNIEXT:
        if (!anchors->has_host || anchors->sniext == 0) { return false; }
        base_off = anchors->sniext;
        break;
    case FIRC_D2_POS_ENDHOST:
        if (!anchors->has_host || anchors->host_end == 0) { return false; }
        base_off = anchors->host_end;
        break;
    case FIRC_D2_POS_EXTLEN:
        if (anchors->extlen == 0) { return false; }
        base_off = anchors->extlen;
        break;
    default:
        return false;
    }
    int64_t pos = (int64_t)base_off + (int64_t)value;
    if (pos <= 0 || (uint64_t)pos >= (uint64_t)coord_len) { return false; }
    *out = (size_t)pos;
    return true;
}

const firc_d2_profile_t *d2_select_profile(const firc_d2_ir_t *ir, uint16_t dport,
                                           uint32_t payload_bit) {
    if (ir == NULL) { return NULL; }
    if (payload_bit != FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO &&
        payload_bit != FIRC_D2_PAYLOAD_HTTP_REQ &&
        payload_bit != FIRC_D2_PAYLOAD_UNKNOWN) {
        return NULL;
    }
    for (uint32_t pi = 0; pi < ir->profile_count; pi++) {
        const firc_d2_profile_t *p = firc_d2_ir_profile(ir, pi);
        if (p == NULL || p->network != FIRC_D2_NET_TCP) { continue; }
        bool port_ok = p->port_range_count == 0;
        for (uint32_t ri = 0; !port_ok && ri < p->port_range_count; ri++) {
            const firc_d2_port_range_t *r = firc_d2_ir_port(ir, pi, ri);
            if (r != NULL && dport >= r->first && dport <= r->last) { port_ok = true; }
        }
        if (!port_ok) { continue; }
        if ((p->payload_mask & FIRC_D2_PAYLOAD_ALL) != 0 ||
            (p->payload_mask & payload_bit) != 0) {
            return p;
        }
    }
    return NULL;
}

static size_t sort_unique_cuts(size_t *cuts, size_t n) {
    for (size_t i = 1; i < n; i++) {
        size_t v = cuts[i];
        size_t j = i;
        while (j > 0 && cuts[j - 1] > v) {
            cuts[j] = cuts[j - 1];
            j--;
        }
        cuts[j] = v;
    }
    size_t w = 0;
    for (size_t i = 0; i < n; i++) {
        if (w == 0 || cuts[w - 1] != cuts[i]) { cuts[w++] = cuts[i]; }
    }
    return w;
}

static size_t resolve_stage_cuts(const firc_d2_ir_t *ir, uint32_t pi, uint32_t si,
                                 const d2_anchors_t *anchors, size_t coord_len,
                                 size_t *cuts_out) {
    const firc_d2_stage_t *st = firc_d2_ir_stage(ir, pi, si);
    if (st == NULL) { return 0; }
    uint8_t npos = st->pos_count;
    if (npos > POS_MAX) { npos = POS_MAX; }
    size_t raw[POS_MAX];
    size_t n = 0;
    for (uint8_t k = 0; k < npos; k++) {
        const firc_d2_pos_t *pos = firc_d2_ir_pos(ir, pi, si, k);
        if (pos == NULL) { continue; }
        size_t v = 0;
        if (d2_pos_resolve_token(pos->base, pos->value, anchors, coord_len, &v)) {
            raw[n++] = v;
        }
    }
    n = sort_unique_cuts(raw, n);
    for (size_t i = 0; i < n; i++) { cuts_out[i] = raw[i]; }
    return n;
}

/* ------------------------------------------------------------------------- */
/* Flow plan builder                                                         */
/* ------------------------------------------------------------------------- */

typedef struct plan_builder {
    d2_flow_plan_t *plan;
    size_t input_len;
} plan_builder_t;

static bool pb_add(plan_builder_t *pb, uint32_t offset, uint32_t len, uint16_t delay_ms,
                   uint8_t literal_len, const uint8_t *literal) {
    if (pb == NULL || pb->plan == NULL) { return false; }
    if (len == 0 && literal_len == 0) { return true; }
    if (literal_len > D2_STEP_LITERAL_MAX) { return false; }
    if (len > 0) {
        if ((size_t)offset > pb->input_len || (size_t)len > pb->input_len - (size_t)offset) {
            return false;
        }
    }
    if (pb->plan->step_count >= D2_STEPS_MAX) { return false; }
    d2_step_t *s = &pb->plan->steps[pb->plan->step_count++];
    memset(s, 0, sizeof *s);
    s->offset = offset;
    s->len = len;
    s->delay_ms = delay_ms;
    s->literal_len = literal_len;
    if (literal_len > 0 && literal != NULL) {
        memcpy(s->literal, literal, literal_len);
    }
    return true;
}

typedef struct flow_stage_info {
    bool has_tlsrec;
    bool has_split;
    const firc_d2_stage_t *tlsrec;
    const firc_d2_stage_t *split;
} flow_stage_info_t;

static enum d2_plan_status validate_stage_common(const firc_d2_stage_t *s) {
    if (s == NULL) { return D2_PLAN_INVAL; }
    if (s->pos_count < 1 || s->pos_count > POS_MAX) { return D2_PLAN_UNSUPPORTED; }
    if (s->flags != 0 || s->repeats != 1 || s->seqovl != 0 || s->tcp_seq != 0 ||
        s->tcp_ts != 0 || s->blob_asset != -1 || s->pattern_asset != -1) {
        return D2_PLAN_UNSUPPORTED;
    }
    return D2_PLAN_OK;
}

static enum d2_plan_status validate_profile_flow(const firc_d2_ir_t *ir, uint32_t pi,
                                                 const firc_d2_profile_t *p,
                                                 flow_stage_info_t *out) {
    memset(out, 0, sizeof *out);
    if (p == NULL) { return D2_PLAN_INVAL; }
    if (p->network != FIRC_D2_NET_TCP) { return D2_PLAN_UNSUPPORTED; }
    if (p->payload_mask != FIRC_D2_PAYLOAD_ALL &&
        (p->payload_mask == 0 ||
         (p->payload_mask & ~FIRC_D2_PAYLOAD_NON_ALL_MASK) != 0)) {
        return D2_PLAN_UNSUPPORTED;
    }
    if (p->stage_count < 1 || p->stage_count > 2) { return D2_PLAN_UNSUPPORTED; }
    const firc_d2_stage_t *s0 = firc_d2_ir_stage(ir, pi, 0);
    if (s0 == NULL) { return D2_PLAN_INVAL; }
    if (s0->kind == FIRC_D2_OP_TLSREC) {
        if (validate_stage_common(s0) != D2_PLAN_OK || s0->delay_ms != 0) {
            return D2_PLAN_UNSUPPORTED;
        }
        out->has_tlsrec = true;
        out->tlsrec = s0;
        if (p->stage_count == 2) {
            const firc_d2_stage_t *s1 = firc_d2_ir_stage(ir, pi, 1);
            if (s1 == NULL || s1->kind != FIRC_D2_OP_SPLIT ||
                validate_stage_common(s1) != D2_PLAN_OK) {
                return D2_PLAN_UNSUPPORTED;
            }
            out->has_split = true;
            out->split = s1;
        }
    } else if (s0->kind == FIRC_D2_OP_SPLIT) {
        if (p->stage_count != 1 || validate_stage_common(s0) != D2_PLAN_OK) {
            return D2_PLAN_UNSUPPORTED;
        }
        out->has_split = true;
        out->split = s0;
    } else {
        return D2_PLAN_UNSUPPORTED;
    }
    return D2_PLAN_OK;
}

typedef struct orig_cursor {
    const uint8_t *input;
    size_t flight_len;
    size_t rec_off;
    uint32_t hs_start;
    uint32_t rec_len;
    bool valid;
} orig_cursor_t;

static bool orig_load_record(orig_cursor_t *oc, uint32_t hs_start) {
    if (oc->rec_off > oc->flight_len || oc->flight_len - oc->rec_off < 5u) {
        oc->valid = false;
        return false;
    }
    const uint8_t *h = oc->input + oc->rec_off;
    if (h[0] != 0x16u || h[1] != 0x03u) {
        oc->valid = false;
        return false;
    }
    uint32_t rl = be16(h + 3);
    if (rl == 0 || (size_t)rl > oc->flight_len - (oc->rec_off + 5u)) {
        oc->valid = false;
        return false;
    }
    oc->rec_len = rl;
    oc->hs_start = hs_start;
    return true;
}

static bool orig_cursor_init(orig_cursor_t *oc, const uint8_t *input, size_t flight_len) {
    memset(oc, 0, sizeof *oc);
    oc->input = input;
    oc->flight_len = flight_len;
    oc->rec_off = 0;
    oc->hs_start = 0;
    oc->valid = true;
    return orig_load_record(oc, 0);
}

static bool orig_slice_at(orig_cursor_t *oc, uint32_t hs_pos, uint32_t hs_limit,
                          uint32_t *raw_off, uint32_t *slice_len) {
    if (!oc->valid) { return false; }
    for (;;) {
        uint64_t end = (uint64_t)oc->hs_start + oc->rec_len;
        if ((uint64_t)hs_pos < end) { break; }
        if ((uint64_t)hs_pos > end) { oc->valid = false; return false; }
        size_t next = oc->rec_off + 5u + oc->rec_len;
        if (next >= oc->flight_len) { oc->valid = false; return false; }
        oc->rec_off = next;
        uint32_t next_hs = (uint32_t)end;
        if (!orig_load_record(oc, next_hs)) { return false; }
    }
    if (hs_pos < oc->hs_start) { oc->valid = false; return false; }
    uint32_t inner = hs_pos - oc->hs_start;
    if (inner >= oc->rec_len) { oc->valid = false; return false; }
    uint32_t avail = oc->rec_len - inner;
    uint32_t want = hs_limit - hs_pos;
    if (avail > want) { avail = want; }
    *raw_off = (uint32_t)(oc->rec_off + 5u + inner);
    *slice_len = avail;
    return true;
}

typedef struct rw_rec {
    uint32_t hs_start;
    uint32_t hs_end;
    uint32_t out_off;
    uint8_t hdr[5];
} rw_rec_t;

static bool rw_map_hs(const rw_rec_t *recs, size_t n, uint32_t hs, uint32_t *out) {
    for (size_t i = 0; i < n; i++) {
        if (hs >= recs[i].hs_start && hs < recs[i].hs_end) {
            *out = recs[i].out_off + 5u + (hs - recs[i].hs_start);
            return true;
        }
    }
    return false;
}

static bool map_anchors_rewritten(const d2_tls_info_t *tls, const rw_rec_t *recs, size_t n,
                                  d2_anchors_t *out) {
    memset(out, 0, sizeof *out);
    uint32_t v = 0;
    if (rw_map_hs(recs, n, tls->hs_extlen, &v)) { out->extlen = v; }
    if (!tls->has_host) { return true; }
    uint32_t host = 0, last = 0, sniext = 0;
    if (!rw_map_hs(recs, n, tls->hs_host, &host) ||
        !rw_map_hs(recs, n, tls->hs_sniext, &sniext) ||
        tls->hs_host_end <= tls->hs_host ||
        !rw_map_hs(recs, n, tls->hs_host_end - 1u, &last)) {
        return false;
    }
    out->has_host = true;
    out->host = host;
    out->host_end = last + 1u;
    out->sniext = sniext;
    if (tls->has_mid) {
        uint32_t mid = 0;
        if (!rw_map_hs(recs, n, tls->hs_mid, &mid)) { return false; }
        out->has_mid = true;
        out->mid = mid;
    }
    return true;
}

typedef struct rw_walk {
    const uint8_t *input;
    size_t flight_len;
    const rw_rec_t *recs;
    size_t rec_count;
    size_t ri;
    uint8_t phase;
    uint32_t hs_pos;
    orig_cursor_t oc;
    bool valid;
} rw_walk_t;

typedef struct rw_piece {
    bool literal;
    uint32_t off;
    uint32_t len;
    uint8_t lit[D2_STEP_LITERAL_MAX];
} rw_piece_t;

static bool rw_walk_init(rw_walk_t *w, const uint8_t *input, size_t flight_len,
                         const rw_rec_t *recs, size_t rec_count) {
    memset(w, 0, sizeof *w);
    w->input = input;
    w->flight_len = flight_len;
    w->recs = recs;
    w->rec_count = rec_count;
    w->ri = 0;
    w->phase = 0;
    w->valid = orig_cursor_init(&w->oc, input, flight_len);
    return w->valid;
}

static bool rw_walk_next(rw_walk_t *w, rw_piece_t *out) {
    if (!w->valid) { return false; }
    for (;;) {
        if (w->ri >= w->rec_count) { return false; }
        const rw_rec_t *rec = &w->recs[w->ri];
        if (w->phase == 0) {
            memset(out, 0, sizeof *out);
            out->literal = true;
            out->len = 5;
            memcpy(out->lit, rec->hdr, 5);
            w->phase = 1;
            w->hs_pos = rec->hs_start;
            return true;
        }
        if (w->hs_pos >= rec->hs_end) {
            w->ri++;
            w->phase = 0;
            continue;
        }
        uint32_t raw_off = 0, slice_len = 0;
        if (!orig_slice_at(&w->oc, w->hs_pos, rec->hs_end, &raw_off, &slice_len) ||
            slice_len == 0) {
            w->valid = false;
            return false;
        }
        memset(out, 0, sizeof *out);
        out->literal = false;
        out->off = raw_off;
        out->len = slice_len;
        w->hs_pos += slice_len;
        return true;
    }
}

static enum d2_plan_status build_split_only(const firc_d2_ir_t *ir, uint32_t pi, uint32_t si,
                                            const firc_d2_stage_t *split,
                                            const d2_flight_view_t *flight,
                                            plan_builder_t *pb, uint32_t *rewritten_len,
                                            uint32_t *plan_flags) {
    d2_anchors_t anchors;
    memset(&anchors, 0, sizeof anchors);
    if (flight->payload_bit == FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO) {
        if (!d2_tls_anchors_raw(&flight->tls, &anchors)) { return D2_PLAN_INVAL; }
    }
    size_t cuts[POS_MAX];
    size_t ncuts = resolve_stage_cuts(ir, pi, si, &anchors, flight->flight_len, cuts);
    if (ncuts == 0) { return D2_PLAN_NOT_APPLICABLE; }
    uint32_t prev = 0;
    for (size_t i = 0; i <= ncuts; i++) {
        uint32_t end = i < ncuts ? (uint32_t)cuts[i] : (uint32_t)flight->flight_len;
        uint16_t delay = i > 0 ? split->delay_ms : 0;
        if (end <= prev || !pb_add(pb, prev, end - prev, delay, 0, NULL)) {
            return D2_PLAN_TOO_LARGE;
        }
        prev = end;
    }
    *rewritten_len = (uint32_t)flight->flight_len;
    *plan_flags |= D2_PLAN_FLAG_SPLIT;
    return D2_PLAN_OK;
}

static enum d2_plan_status build_tlsrec_plan(const firc_d2_ir_t *ir, uint32_t pi,
                                             const flow_stage_info_t *stages,
                                             const uint8_t *input,
                                             const d2_flight_view_t *flight,
                                             plan_builder_t *pb, uint32_t *rewritten_len,
                                             uint32_t *plan_flags, bool *zero_cuts) {
    if (zero_cuts != NULL) { *zero_cuts = false; }
    const d2_tls_info_t *tls = &flight->tls;
    if (tls->hs_len < TLS_HS_HDR_LEN || tls->record_end != (uint32_t)flight->flight_len ||
        tls->payload_len < tls->hs_len || tls->payload_len > D2_FLIGHT_MAX) {
        return D2_PLAN_INVAL;
    }
    if (input[0] != 0x16u || input[1] != 0x03u) { return D2_PLAN_INVAL; }
    d2_anchors_t hs_anchors;
    if (!d2_tls_anchors_hs(tls, &hs_anchors)) { return D2_PLAN_INVAL; }
    size_t tls_cuts[POS_MAX];
    size_t ncuts = resolve_stage_cuts(ir, pi, 0, &hs_anchors, tls->hs_len, tls_cuts);
    if (ncuts == 0) {
        if (zero_cuts != NULL) { *zero_cuts = true; }
        return D2_PLAN_NOT_APPLICABLE;
    }

    rw_rec_t recs[RW_RECS_MAX];
    size_t rec_count = 0;
    uint32_t out_total = 0;
    uint32_t seg_start = 0;
    size_t ci = 0;
    while (seg_start < tls->payload_len) {
        uint32_t seg_end = ci < ncuts ? (uint32_t)tls_cuts[ci++] : tls->payload_len;
        if (seg_end > tls->payload_len || seg_end <= seg_start) { return D2_PLAN_INVAL; }
        while (seg_start < seg_end) {
            uint32_t chunk = seg_end - seg_start;
            if (chunk > D2_TLS_RECORD_MAX_PAYLOAD) { chunk = D2_TLS_RECORD_MAX_PAYLOAD; }
            if (rec_count >= RW_RECS_MAX) { return D2_PLAN_TOO_LARGE; }
            rw_rec_t *r = &recs[rec_count++];
            r->hs_start = seg_start;
            r->hs_end = seg_start + chunk;
            r->out_off = out_total;
            r->hdr[0] = 0x16u;
            r->hdr[1] = input[1];
            r->hdr[2] = input[2];
            put_be16(r->hdr + 3, (uint16_t)chunk);
            out_total += 5u + chunk;
            seg_start += chunk;
        }
    }
    if (rec_count == 0) { return D2_PLAN_NOT_APPLICABLE; }

    size_t split_cuts[POS_MAX];
    size_t split_ncuts = 0;
    if (stages->has_split) {
        d2_anchors_t rw_anchors;
        if (!map_anchors_rewritten(tls, recs, rec_count, &rw_anchors)) {
            return D2_PLAN_INVAL;
        }
        split_ncuts = resolve_stage_cuts(ir, pi, 1, &rw_anchors, out_total, split_cuts);
    }

    rw_walk_t walk;
    if (!rw_walk_init(&walk, input, flight->flight_len, recs, rec_count)) {
        return D2_PLAN_INVAL;
    }
    rw_piece_t piece;
    bool have_piece = false;
    uint32_t piece_off = 0;
    uint32_t pos = 0;
    size_t parts = split_ncuts > 0 ? split_ncuts + 1u : 1u;
    for (size_t part = 0; part < parts; part++) {
        uint32_t part_end = split_ncuts > 0
                                ? (part < split_ncuts ? (uint32_t)split_cuts[part] : out_total)
                                : out_total;
        uint16_t delay = (part > 0 && stages->has_split) ? stages->split->delay_ms : 0;
        bool first_step = true;
        while (pos < part_end) {
            if (!have_piece) {
                if (!rw_walk_next(&walk, &piece)) { return D2_PLAN_INVAL; }
                have_piece = true;
                piece_off = 0;
            }
            uint32_t rem_piece = piece.len - piece_off;
            uint32_t rem_part = part_end - pos;
            uint32_t take = rem_piece < rem_part ? rem_piece : rem_part;
            uint16_t d = first_step ? delay : 0;
            bool ok;
            if (piece.literal) {
                uint8_t lit[D2_STEP_LITERAL_MAX];
                memcpy(lit, piece.lit + piece_off, take);
                ok = pb_add(pb, 0, 0, d, (uint8_t)take, lit);
            } else {
                ok = pb_add(pb, piece.off + piece_off, take, d, 0, NULL);
            }
            if (!ok) { return D2_PLAN_TOO_LARGE; }
            first_step = false;
            piece_off += take;
            pos += take;
            if (piece_off == piece.len) { have_piece = false; }
        }
    }
    if (!walk.valid || pos != out_total) { return D2_PLAN_INVAL; }
    *rewritten_len = out_total;
    *plan_flags |= D2_PLAN_FLAG_TLSREC;
    if (stages->has_split && split_ncuts > 0) { *plan_flags |= D2_PLAN_FLAG_SPLIT; }
    return D2_PLAN_OK;
}

enum d2_plan_status d2_plan_build_flow(const firc_d2_ir_t *ir, const uint8_t *input,
                                       size_t input_len, uint16_t dport,
                                       const d2_flight_view_t *flight,
                                       d2_flow_plan_t *plan) {
    if (plan != NULL) { memset(plan, 0, sizeof *plan); }
    if (ir == NULL || input == NULL || flight == NULL || plan == NULL) {
        return D2_PLAN_INVAL;
    }
    if (input_len == 0 || input_len > D2_FLIGHT_MAX || flight->flight_len == 0 ||
        flight->flight_len > input_len || flight->data_len < flight->flight_len) {
        return D2_PLAN_INVAL;
    }
    uint32_t req = 0;
    char why[FIRC_STRATEGY_ERR_WHY_MAX] = "";
    if (firc_d2_requirements_derive(ir, &req, why, sizeof why) != FIRC_OK) {
        return D2_PLAN_UNSUPPORTED;
    }
    /*
     * PR-5 S8 mixed-profile rule: whole-IR raw bits do not reject the flow
     * planner.  The matching profile is selected below; a selected flow-only
     * profile ({split}, {tlsrec}, {tlsrec, split}) is planned normally while a
     * selected profile containing raw stages (pure raw or same-profile
     * flow+raw) is rejected UNSUPPORTED by validate_profile_flow.  Whole-IR
     * raw capability probing/enforcement happens at boot (d2boot).
     */
    if ((req & FIRC_D2_REQ_FLOW_STREAM) == 0) {
        return D2_PLAN_UNSUPPORTED;
    }
    if (flight->payload_bit != FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO &&
        flight->payload_bit != FIRC_D2_PAYLOAD_HTTP_REQ) {
        return D2_PLAN_NOT_APPLICABLE;
    }
    if (flight->payload_bit == FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO) {
        if (flight->tls.record_end != (uint32_t)flight->flight_len ||
            flight->tls.hs_len < TLS_HS_HDR_LEN ||
            flight->tls.payload_len < flight->tls.hs_len) {
            return D2_PLAN_INVAL;
        }
    }
    const firc_d2_profile_t *profile = d2_select_profile(ir, dport, flight->payload_bit);
    if (profile == NULL) { return D2_PLAN_NOT_APPLICABLE; }
    uint32_t pi = 0;
    bool found = false;
    for (uint32_t i = 0; i < ir->profile_count; i++) {
        if (firc_d2_ir_profile(ir, i) == profile) {
            pi = i;
            found = true;
            break;
        }
    }
    if (!found) { return D2_PLAN_INVAL; }
    flow_stage_info_t stages;
    enum d2_plan_status vs = validate_profile_flow(ir, pi, profile, &stages);
    if (vs != D2_PLAN_OK) { return vs; }
    if (stages.has_tlsrec && flight->payload_bit != FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO) {
        return D2_PLAN_NOT_APPLICABLE;
    }
    plan_builder_t pb;
    pb.plan = plan;
    pb.input_len = input_len;
    plan->payload_bit = flight->payload_bit;
    plan->consumed = (uint32_t)flight->flight_len;
    uint32_t rewritten_len = 0;
    uint32_t flags = 0;
    enum d2_plan_status st;
    if (stages.has_tlsrec) {
        bool tlsrec_zero_cuts = false;
        st = build_tlsrec_plan(ir, pi, &stages, input, flight, &pb, &rewritten_len, &flags,
                               &tlsrec_zero_cuts);
        if (st == D2_PLAN_NOT_APPLICABLE && tlsrec_zero_cuts && stages.has_split) {
            /* Zero-cut tlsrec is a no-op rewrite: apply split alone on the
             * original raw flight; split is stage index 1 in [tlsrec, split]. */
            st = build_split_only(ir, pi, 1u, stages.split, flight, &pb, &rewritten_len,
                                  &flags);
        }
    } else {
        st = build_split_only(ir, pi, 0u, stages.split, flight, &pb, &rewritten_len, &flags);
    }
    if (st != D2_PLAN_OK) {
        memset(plan, 0, sizeof *plan);
        return st;
    }
    if (plan->step_count == 0) {
        memset(plan, 0, sizeof *plan);
        return D2_PLAN_NOT_APPLICABLE;
    }
    plan->rewritten_len = rewritten_len;
    plan->flags = flags;
    plan->magic = D2_FLOW_PLAN_MAGIC;
    return D2_PLAN_OK;
}

const char *d2_plan_status_name(enum d2_plan_status s) {
    switch (s) {
    case D2_PLAN_OK: return "ok";
    case D2_PLAN_NOT_APPLICABLE: return "not_applicable";
    case D2_PLAN_UNSUPPORTED: return "unsupported";
    case D2_PLAN_TOO_LARGE: return "too_large";
    case D2_PLAN_INVAL: return "invalid";
    default: return "unknown";
    }
}
