#include <stdlib.h>
#include <string.h>

#include "h1mux.h"
#include "h2mux.h"
#include "tscratch.h"
#include "ua.h"

#define ST_LIVE      H2M_ST_LIVE
#define ST_LOCAL_END H2M_ST_LOCAL_END
#define ST_STATUS    0x04
#define ST_REMOTE_END 0x08
#define ST_KNOWN_LEN 0x10

#define NO_SLOT  UINT16_MAX
#define WIN_MAX  0x7FFFFFFF
#define ST_FIRST 16
#define CAP_PRE  100

#define E_FLOW_CONTROL 3
#define E_NO_ERROR     0
#define E_COMPRESSION  9

#define FRAME_MAX 16777215
#define DATA_KNOWN_MAX 131072
#define PRIO_NONE (-1)
#define PRIO_EXCL 0x100

#define CR_CONN   15728640
#define CR_STREAM 6291456
#define LATE_MS   5000
#define CR_HOLD(w) ((w) / 2 - (w) / 64)

#define FF_CONN    12582912
#define FF_STREAM  6291456
#define FF_SET     131072
#define FF_HOLD(w) ((w) / 3 - 1)
#define BUFIO      4096

static int32_t cr_hold(int32_t w) { return CR_HOLD(w); }
static int32_t ff_hold(int32_t w) { return w < 3 ? 0 : FF_HOLD(w); }

static const uint8_t CR_WEIGHT[8] = { 255, 219, 182, 146, 109, 73, 73, 73 };
static const uint16_t CR_ID[4] = { 0x01, 0x02, 0x04, 0x06 };
static const uint32_t CR_VAL[4] = { 65536, 0, CR_STREAM, 262144 };
const struct h2m_conf H2M_CHROMIUM = {
    .set_id = CR_ID, .set_val = CR_VAL, .set_n = 4, .conn_inc = CR_CONN - 65535, .stream_win = CR_STREAM,
    .hold_conn = CR_HOLD(CR_CONN), .hold_stream = CR_HOLD(CR_STREAM), .hold = cr_hold, .arrival = 1,
    .browser = H2B_CHROMIUM, .frame_in = DEFAULT_MAX_FRAME, .late = 1, .lead = 1, .look = H2L_CHROME, .excl = 1,
    .weight = CR_WEIGHT, .order = &H2W_CHROMIUM, .hpack = { .path = 4 },
};

static const uint8_t FF_WEIGHT[8] = { 41, 21, 21, 21, 21, 21, 21, 21 };
static const uint16_t FF_ID[4] = { 0x01, 0x02, 0x04, 0x05 };
static const uint32_t FF_VAL[4] = { 65536, 0, FF_SET, DEFAULT_MAX_FRAME };
const struct h2m_conf H2M_FIREFOX = {
    .set_id = FF_ID, .set_val = FF_VAL, .set_n = 4, .conn_inc = FF_CONN - 65535, .stream_win = FF_STREAM,
    .hold_conn = FF_HOLD(FF_CONN), .hold_stream = FF_HOLD(FF_STREAM), .hold = ff_hold, .arrival = 1,
    .browser = H2B_FIREFOX, .frame_in = DEFAULT_MAX_FRAME, .first_sid = 3, .stream_set = FF_SET, .data_max = 16000,
    .idle_ms = 58000, .look = H2L_FIREFOX, .weight = FF_WEIGHT, .order = &H2W_FIREFOX,
    .hpack = { .path = 5, .all_paths = 1, .secrets = 1 },
};

const struct h2m_conf *h2m_browser(enum h2_browser b) { return b == H2B_FIREFOX ? &H2M_FIREFOX : &H2M_CHROMIUM; }

static struct h2mux_scratch *scratch(void) {
    return ts_get(TS_H2MUX, sizeof(struct h2mux_scratch));
}

static int die(struct h2m *m, int rc) {
    if (!m->dead) m->dead = rc;
    return m->dead;
}

static int emit(struct h2m *m, unsigned char type, unsigned char flags, uint32_t sid,
                const unsigned char *body, size_t n) {
    struct h2mux_scratch *s = scratch();
    if (!s) return die(m, H2_EIO);
    h2w_frame_hdr(s->frame, (uint32_t)n, type, flags, sid);
    if (n) memcpy(s->frame + 9, body, n);
    int rc = m->cb.out(m->cb.ctx, s->frame, 9 + n, H2M_CTL | H2M_END);
    return rc ? die(m, rc) : 0;
}

static int emit_u32(struct h2m *m, unsigned char type, uint32_t sid, uint32_t v) {
    unsigned char b[4];
    put32(b, v);
    return emit(m, type, 0, sid, b, 4);
}

static int emit_data(struct h2m *m, unsigned char flags, uint32_t sid, const unsigned char *d, size_t n) {
    unsigned char h[9];
    h2w_frame_hdr(h, (uint32_t)n, FR_DATA, flags, sid);
    int rc = m->cb.out(m->cb.ctx, h, 9, n ? 0u : H2M_END);
    if (!rc && n) rc = m->cb.out(m->cb.ctx, d, n, H2M_PAY | H2M_END);
    return rc ? die(m, rc) : 0;
}

static int live(const struct h2m *m, uint16_t slot) {
    return slot < m->st_cap && (m->st[slot].state & ST_LIVE);
}

static uint16_t slot_of(const struct h2m *m, uint32_t sid) {
    if (!sid) return NO_SLOT;
    for (uint16_t i = 0; i < m->st_cap; i++)
        if ((m->st[i].state & ST_LIVE) && m->st[i].sid == sid) return i;
    return NO_SLOT;
}

static uint64_t clock_of(const struct h2m *m) { return m->cb.now_ms ? *m->cb.now_ms : 0; }

uint32_t h2m_in_add(struct h2m_in *f, uint32_t n, uint64_t now_ms) {
    int64_t u = (int64_t)f->unsent + n;
    if (u + f->avail > WIN_MAX) u = (int64_t)WIN_MAX - f->avail;
    f->unsent = (int32_t)u;
    if (!f->hold) {
        if (f->unsent < H2M_MIN_REFRESH && f->unsent < f->avail) return 0;
    } else {
        if (f->unsent <= f->hold && (!f->late || !n || now_ms < f->at + LATE_MS)) return 0;
        f->at = now_ms;
    }
    f->avail += f->unsent;
    f->unsent = 0;
    return (uint32_t)u;
}

static void in_keep(struct h2m_in *f, uint32_t n) {
    int64_t u = (int64_t)f->unsent + n;
    f->unsent = u + f->avail > WIN_MAX ? WIN_MAX - f->avail : (int32_t)u;
}

static void credit_out(struct h2m *m, uint32_t c, uint32_t sid, uint32_t s) {
    unsigned char b[26];
    size_t n = 0;
    if (c) {
        h2w_frame_hdr(b, 4, FR_WINDOW_UPDATE, 0, 0);
        put32(b + 9, c);
        n = 13;
    }
    if (s) {
        h2w_frame_hdr(b + n, 4, FR_WINDOW_UPDATE, 0, sid);
        put32(b + n + 9, s);
        n += 13;
    }
    if (!n) return;
    int rc = m->cb.out(m->cb.ctx, b, n, H2M_CTL | H2M_END);
    if (rc) die(m, rc);
}

static void free_slot(struct h2m *m, uint16_t slot) {
    m->st[slot].state = 0;
    m->open_n--;
    if (m->f_slot != slot) return;
    m->f_slot = NO_SLOT;
    if (m->f_type == FR_DATA && !m->paid) {
        m->paid = 1;
        m->f_drop += m->f_pad + (m->f_left > m->pad_left ? m->f_left - m->pad_left : 0);
        m->f_pad = 0;
    }
}

static void end_stream(struct h2m *m, uint16_t slot, int code) {
    struct h2m_in in = m->st[slot].in;
    in.late = 0;
    free_slot(m, slot);
    m->cb.end(m->cb.ctx, slot, code, &in);
}

static int flow_reset(struct h2m *m, uint16_t slot) {
    int rc = emit_u32(m, FR_RST_STREAM, m->st[slot].sid, E_FLOW_CONTROL);
    end_stream(m, slot, H2_EFLOW);
    return rc;
}

static int remote_end(struct h2m *m, uint16_t slot) {
    int rc = 0;
    if (m->conf->end_data && !(m->st[slot].state & ST_LOCAL_END)) {
        m->st[slot].state |= ST_REMOTE_END;
        struct h2m_in in = m->st[slot].in;
        m->cb.end(m->cb.ctx, slot, 0, &in);
        return 0;
    }
    if (!(m->st[slot].state & ST_LOCAL_END))
        rc = emit_u32(m, FR_RST_STREAM, m->st[slot].sid, E_NO_ERROR);
    end_stream(m, slot, 0);
    return rc;
}

static int grow(struct h2m *m) {
    if (m->st_cap >= H2M_STREAMS) return -1;
    uint16_t cap = (uint16_t)(m->st_cap * 2);
    struct h2m_stream *st = realloc(m->st, cap * sizeof(*st));
    if (!st) return -1;
    memset(st + m->st_cap, 0, (size_t)(cap - m->st_cap) * sizeof(*st));
    m->st = st;
    m->st_cap = cap;
    return 0;
}

int h2m_start_conf(struct h2m *m, const struct h2m_cb *cb, const struct h2m_conf *c) {
    memset(m, 0, sizeof(*m));
    struct h2mux_scratch *s = scratch();
    if (!s) return H2_EIO;
    m->cb = *cb;
    m->conf = c;
    if (c->table) {
        m->dec = malloc(sizeof *m->dec);
        if (!m->dec) return H2_EIO;
        hpd_init(m->dec, c->table);
    }
    m->day = ua_day();
    m->peer_max_frame = DEFAULT_MAX_FRAME;
    hpe_init(&m->enc);
    m->enc.style = c->hpack;
    m->st = calloc(ST_FIRST, sizeof(*m->st));
    if (!m->st) {
        free(m->dec);
        m->dec = NULL;
        return H2_EIO;
    }
    m->st_cap = ST_FIRST;
    m->next_sid = c->first_sid ? c->first_sid : 1;
    m->send_win_conn = m->send_win_top = 65535;
    m->peer_init_win = 65535;
    m->in_conn.avail = 65535 + (int32_t)c->conn_inc;
    m->in_conn.hold = c->hold_conn;
    m->in_conn.late = c->late;
    m->f_slot = NO_SLOT;
    size_t n = h2w_settings_preface(s->frame, sizeof s->frame, c->set_id, c->set_val, c->set_n, c->conn_inc);
    int rc = m->cb.out(m->cb.ctx, s->frame, n, H2M_END);
    return rc ? die(m, rc) : 0;
}

void h2m_free(struct h2m *m) {
    free(m->st);
    m->st = NULL;
    free(m->dec);
    m->dec = NULL;
    free(m->blk);
    m->blk = NULL;
    free(m->h1);
    m->h1 = NULL;
    m->blk_cap = 0;
    m->st_cap = 0;
    m->open_n = 0;
}

uint32_t h2m_cap(const struct h2m *m) {
    if (!m->peer_settings_seen) return CAP_PRE;
    if (!m->peer_max_set || m->peer_max_streams > H2M_STREAMS) return H2M_STREAMS;
    return m->peer_max_streams;
}

uint32_t h2m_header_budget(const struct h2m *m, uint32_t server_max) {
    if (!m->peer_settings_seen || m->h1) return server_max && server_max < 8192 ? server_max : 8192;
    return m->peer_hdr_set ? m->peer_hdr_list : 16384;
}

unsigned h2m_open_n(const struct h2m *m) { return m->open_n; }

static int lead(struct h2m *m) {
    unsigned char id[8] = { 0 };
    if (!m->conf->lead || !m->cb.lead || !m->cb.lead(m->cb.ctx)) return 0;
    put32(id + 4, ++m->lead_n);
    return emit(m, FR_PING, 0, 0, id, 8);
}

static int headers_out(struct h2m *m, const unsigned char *block, size_t bn, int end_stream, int prio) {
    const uint32_t set = m->conf->stream_set, win = (uint32_t)m->conf->stream_win, more = set && win > set ? win - set : 0;
    size_t at = 0, fit = more ? 13 : 0;
    unsigned char type = FR_HEADERS, es = end_stream ? FLAG_END_STREAM : 0;
    do {
        const size_t pn = prio == PRIO_NONE ? 0 : 5, top = m->peer_max_frame - pn;
        size_t k = bn - at < top ? bn - at : top;
        int last = at + k == bn;
        unsigned char h[14];
        h2w_frame_hdr(h, (uint32_t)(k + pn), type,
                      (unsigned char)(es | (last ? FLAG_END_HEADERS : 0) | (pn ? FLAG_PRIORITY : 0)), m->next_sid);
        if (pn) {
            put32(h + 9, prio & PRIO_EXCL ? 0x80000000u : 0);
            h[13] = (unsigned char)prio;
            prio = PRIO_NONE;
        }
        const size_t left = 9 + pn + k < BUFIO ? BUFIO - (9 + pn + k) : 0;
        if (last && fit > left) fit = left;
        int rc = m->cb.out(m->cb.ctx, h, 9 + pn, 0);
        if (!rc) rc = m->cb.out(m->cb.ctx, block + at, k, last && !fit ? H2M_END : 0u);
        if (rc) return die(m, rc);
        at += k;
        type = FR_CONTINUATION;
        es = 0;
    } while (at < bn);
    if (more) {
        unsigned char u[13];
        h2w_frame_hdr(u, 4, FR_WINDOW_UPDATE, 0, m->next_sid);
        put32(u + 9, more);
        int rc = fit ? m->cb.out(m->cb.ctx, u, fit, H2M_END) : 0;
        if (!rc && fit < sizeof u) rc = m->cb.out(m->cb.ctx, u + fit, sizeof u - fit, H2M_END);
        if (rc) return die(m, rc);
    }
    return lead(m);
}

static int open_slot(struct h2m *m, uint16_t *s) {
    if (m->dead) return m->dead;
    if (m->goaway || m->next_sid > WIN_MAX) return H2_ERESET;
    if (m->open_n >= h2m_cap(m)) return H2_EFULL;
    *s = 0;
    while (*s < m->st_cap && (m->st[*s].state & ST_LIVE)) (*s)++;
    if (*s == m->st_cap && grow(m)) return H2_EFULL;
    return scratch() ? 0 : H2_EIO;
}

static int open_block(struct h2m *m, uint16_t s, const struct h2_field *f, size_t n, int end, int prio,
                      uint16_t *slot) {
    struct h2mux_scratch *x = scratch();
    if (hpe_bound(f, n) > H2M_BLOCK_MAX) return H2_ETOOBIG;
    size_t bn = hpe_block(&m->enc, f, n, x->block, sizeof x->block);
    if (!bn || bn > sizeof x->block) return H2_ETOOBIG;
    int rc = headers_out(m, x->block, bn, end, prio);
    if (rc) return rc;
    struct h2m_stream *st = &m->st[s];
    st->sid = m->next_sid;
    st->send_win = m->peer_init_win;
    st->in = (struct h2m_in){ .sid = m->next_sid, .avail = m->conf->stream_win, .hold = m->conf->hold_stream,
                                .late = m->conf->late, .at = clock_of(m) };
    st->state = (uint8_t)(ST_LIVE | (end ? ST_LOCAL_END : 0));
    m->next_sid += 2;
    m->open_n++;
    *slot = s;
    return 0;
}

static const char *field(const struct h2w_list *l, const char *name) {
    for (size_t i = 0; i < l->n; i++)
        if (!strcmp(l->f[i].name, name)) return l->f[i].value;
    return "";
}

int h2m_open(struct h2m *m, const struct h2_req *r, uint16_t *slot) {
    uint16_t s;
    int rc = open_slot(m, &s);
    if (rc) return rc;
    struct h2mux_scratch *x = scratch();
    rc = h2w_fields(r, m->day, m->h1 ? &H2W_CHROMIUM : m->conf->order, &x->list);
    if (rc) return rc;
    if (m->h1) {
        *slot = 0;
        return h1m_open(m, &x->list, r);
    }
    int prio = PRIO_NONE;
    if (m->conf->weight)
        prio = h2w_weight(field(&x->list, "priority"), m->conf->weight) | (m->conf->excl && !m->open_n ? PRIO_EXCL : 0);
    rc = open_block(m, s, x->list.f, x->list.n, r->end_stream, prio, slot);
    if (!rc && r->body_len >= 0) m->st[s].state |= ST_KNOWN_LEN;
    return rc;
}

int h2m_open_fields(struct h2m *m, const struct h2_field *f, size_t n, uint16_t *slot) {
    if (m->h1) return H2_EPROTO;
    uint16_t s;
    int rc = open_slot(m, &s);
    return rc ? rc : open_block(m, s, f, n, 0, PRIO_NONE, slot);
}

int h2m_raise(struct h2m *m, uint16_t slot, uint32_t inc) {
    if (m->dead || m->h1) return m->dead;
    if (!live(m, slot)) return H2_ERESET;
    struct h2m_in *f = &m->st[slot].in;
    if ((int64_t)f->avail + f->unsent + inc > WIN_MAX) inc = (uint32_t)(WIN_MAX - f->avail - f->unsent);
    if (!inc) return 0;
    f->avail += (int32_t)inc;
    credit_out(m, 0, f->sid, inc);
    return m->dead;
}

long h2m_room(const struct h2m *m, uint16_t slot) {
    if (!live(m, slot) || (m->st[slot].state & ST_LOCAL_END)) return 0;
    int32_t w = m->st[slot].send_win < m->send_win_conn ? m->st[slot].send_win : m->send_win_conn;
    return w > 0 ? w : 0;
}

long h2m_conn_room(const struct h2m *m) {
    return m->send_win_conn > 0 ? m->send_win_conn : 0;
}

static uint32_t data_max(const struct h2m *m, const struct h2m_stream *s) {
    if (m->conf->data_max) return m->conf->data_max;
    const uint32_t top = !m->conf->browser ? H2M_SEND_SCRATCH : s->state & ST_KNOWN_LEN ? DATA_KNOWN_MAX : DEFAULT_MAX_FRAME;
    return (m->peer_max_frame < top ? m->peer_max_frame : top) - (m->conf->browser ? 9 : 0);
}

int h2m_send_begin(struct h2m *m, uint16_t slot, size_t n, int end) {
    if (m->dead) return m->dead;
    if (m->h1) return h1m_send_begin(m, n, end);
    if (!live(m, slot)) return H2_ERESET;
    struct h2m_stream *s = &m->st[slot];
    if (s->state & ST_LOCAL_END || m->up_left) return H2_EPROTO;
    if (n > INT32_MAX) return H2_ETOOBIG;
    if (n && ((int32_t)n > s->send_win || (int32_t)n > m->send_win_conn)) return H2_EWINDOW;
    s->send_win -= (int32_t)n;
    m->send_win_conn -= (int32_t)n;
    if (end) s->state |= ST_LOCAL_END;
    m->up_sid = s->sid;
    m->up_left = (uint32_t)n;
    m->up_frame = 0;
    m->up_max = data_max(m, s);
    m->up_end = end ? 1 : 0;
    if (n || !end) return 0;
    int rc = emit_data(m, FLAG_END_STREAM, s->sid, NULL, 0);
    if (s->state & ST_REMOTE_END) free_slot(m, slot);
    return rc;
}

int h2m_send_put(struct h2m *m, const unsigned char *d, size_t k) {
    if (m->dead) return m->dead;
    if (m->h1) return h1m_send_put(m, d, k);
    if (k > m->up_left) return H2_EPROTO;
    while (k) {
        if (!m->up_frame) {
            unsigned char h[9];
            int rc = lead(m);
            if (rc) return rc;
            m->up_frame = m->up_left < m->up_max ? m->up_left : m->up_max;
            int es = m->up_end && m->up_frame == m->up_left;
            h2w_frame_hdr(h, m->up_frame, FR_DATA, es ? FLAG_END_STREAM : 0, m->up_sid);
            rc = m->cb.out(m->cb.ctx, h, 9, 0);
            if (rc) return die(m, rc);
        }
        uint32_t c = k < m->up_frame ? (uint32_t)k : m->up_frame;
        m->up_frame -= c;
        m->up_left -= c;
        int rc = m->cb.out(m->cb.ctx, d, c, H2M_PAY | (m->up_frame ? 0u : H2M_END));
        if (rc) return die(m, rc);
        d += c;
        k -= c;
    }
    if (!m->up_left && m->up_end) {
        uint16_t s = slot_of(m, m->up_sid);
        if (s != NO_SLOT && (m->st[s].state & ST_REMOTE_END)) free_slot(m, s);
    }
    return 0;
}

int h2m_send(struct h2m *m, uint16_t slot, const unsigned char *d, size_t n, int end) {
    int rc = h2m_send_begin(m, slot, n, end);
    return rc || !n ? rc : h2m_send_put(m, d, n);
}

int h2m_reset(struct h2m *m, uint16_t slot, uint32_t code) {
    if (m->dead) return m->dead;
    if (m->h1) return h1m_reset(m);
    if (!live(m, slot)) return H2_ERESET;
    unsigned char b[13];
    h2w_frame_hdr(b, 4, FR_RST_STREAM, 0, m->st[slot].sid);
    put32(b + 9, code);
    int rc = m->cb.out(m->cb.ctx, b, sizeof b, H2M_CTL | H2M_END);
    free_slot(m, slot);
    return rc ? die(m, rc) : 0;
}

static struct h2m_in *inflow(struct h2m *m, uint16_t slot, struct h2m_in *ended) {
    if (live(m, slot)) return &m->st[slot].in;
    return slot == NO_SLOT ? ended : NULL;
}

void h2m_consumed(struct h2m *m, uint16_t slot, struct h2m_in *ended, uint32_t n, int give) {
    if (m->dead || m->h1 || !n) return;
    struct h2m_in *f = inflow(m, slot, ended);
    uint32_t k = n;
    if (f && !give) {
        f->wh += (int32_t)n;
        k = 0;
    } else if (f) {
        k += (uint32_t)f->wh;
        f->wh = 0;
    }
    if (m->conf->arrival) n = 0;
    if (m->hold) {
        in_keep(&m->in_conn, n);
        if (f && k) in_keep(f, k);
        return;
    }
    uint32_t c = n ? h2m_in_add(&m->in_conn, n, clock_of(m)) : 0, s = f && k ? h2m_in_add(f, k, clock_of(m)) : 0;
    credit_out(m, c, f ? f->sid : 0, s);
}

void h2m_conn_refund(struct h2m *m, uint32_t n) {
    if (m->dead || m->h1 || !n || m->conf->arrival) return;
    if (m->hold) {
        in_keep(&m->in_conn, n);
        return;
    }
    credit_out(m, h2m_in_add(&m->in_conn, n, clock_of(m)), 0, 0);
}

uint32_t h2m_stream_flush(struct h2m *m, uint16_t slot, struct h2m_in *ended) {
    struct h2m_in *f = inflow(m, slot, ended);
    if (!f || m->h1) return 0;
    if (m->dead) return (uint32_t)f->unsent;
    in_keep(f, (uint32_t)f->wh);
    f->wh = 0;
    if (m->hold) return (uint32_t)f->unsent;
    credit_out(m, 0, f->sid, h2m_in_add(f, 0, clock_of(m)));
    return (uint32_t)f->unsent;
}

int h2m_ping(struct h2m *m, const unsigned char op[8]) {
    if (m->dead || m->h1) return m->dead;
    int rc = emit(m, FR_PING, 0, 0, op, 8);
    if (rc) return rc;
    memcpy(m->ping_op, op, 8);
    m->ping_out = 1;
    return 0;
}

static int setting(struct h2m *m, const unsigned char *e) {
    unsigned id = ((unsigned)e[0] << 8) | e[1];
    uint32_t v = get32(e + 2);
    if (id == 0x01) {
        hpe_set_max(&m->enc, v);
    } else if (id == 0x05) {
        if (v < DEFAULT_MAX_FRAME || v > FRAME_MAX) return H2_EPROTO;
        m->peer_max_frame = v;
    } else if (id == 0x03) {
        m->peer_max_streams = v;
        m->peer_max_set = 1;
    } else if (id == 0x06) {
        m->peer_hdr_list = v;
        m->peer_hdr_set = 1;
    } else if (id == 0x04) {
        if (v > WIN_MAX) return H2_EFLOW;
        int64_t delta = (int64_t)v - m->peer_init_win;
        for (uint16_t i = 0; i < m->st_cap; i++) {
            if (!(m->st[i].state & ST_LIVE)) continue;
            int64_t w = (int64_t)m->st[i].send_win + delta;
            if (w > WIN_MAX) return H2_EFLOW;
            m->st[i].send_win = (int32_t)w;
        }
        if (delta > 0) m->grew = 1;
        m->peer_init_win = (int32_t)v;
    }
    return 0;
}

static int settings_end(struct h2m *m) {
    if (m->f_flags & FLAG_ACK) return 0;
    m->peer_settings_seen = 1;
    int rc = emit(m, FR_SETTINGS, FLAG_ACK, 0, NULL, 0);
    if (rc || !m->grew) return rc;
    m->grew = 0;
    for (uint16_t i = 0; i < m->st_cap; i++)
        if ((m->st[i].state & (ST_LIVE | ST_LOCAL_END)) == ST_LIVE) m->cb.room(m->cb.ctx, i);
    return 0;
}

static int window_update(struct h2m *m) {
    if (m->ctl_n < 4) return 0;
    uint32_t inc = get32(m->ctl) & 0x7FFFFFFFu;
    if (!inc) return 0;
    if (m->f_sid == 0) {
        if ((int64_t)m->send_win_conn + inc > WIN_MAX) return H2_EFLOW;
        m->send_win_conn += (int32_t)inc;
        if (m->send_win_conn > m->send_win_top) m->send_win_top = m->send_win_conn;
        m->cb.room(m->cb.ctx, NO_SLOT);
        return 0;
    }
    uint16_t s = slot_of(m, m->f_sid);
    if (s == NO_SLOT) return 0;
    if ((int64_t)m->st[s].send_win + inc > WIN_MAX) return flow_reset(m, s);
    m->st[s].send_win += (int32_t)inc;
    if (!(m->st[s].state & ST_LOCAL_END)) m->cb.room(m->cb.ctx, s);
    return 0;
}

static void goaway(struct h2m *m) {
    if (m->ctl_n < 8) return;
    uint32_t last = get32(m->ctl) & 0x7FFFFFFFu;
    uint32_t code = get32(m->ctl + 4);
    m->goaway = 1;
    m->goaway_last = last;
    m->cb.goaway(m->cb.ctx, last, code);
    for (uint16_t i = 0; i < m->st_cap; i++)
        if ((m->st[i].state & ST_LIVE) && m->st[i].sid > last) end_stream(m, i, H2_ERESET);
}

static int frame_begin(struct h2m *m) {
    m->f_len = m->f_left = h2w_frame_len(m->hdr);
    m->f_type = m->hdr[3];
    m->f_flags = m->hdr[4];
    m->f_sid = get32(m->hdr + 5) & 0x7FFFFFFFu;
    m->f_slot = NO_SLOT;
    m->ctl_n = 0;
    if (m->f_len > (m->conf->frame_in ? m->conf->frame_in : H2M_FRAME_IN)) return H2_EPROTO;
    m->pad_wait = m->pad_left = m->skip_left = 0;
    m->peek = m->paid = 0;
    m->f_drop = m->f_pad = 0;
    if (m->cont && (m->f_type != FR_CONTINUATION || m->f_sid != m->cont_sid)) return H2_EPROTO;
    if (!m->cont && m->f_type == FR_CONTINUATION) return H2_EPROTO;
    switch (m->f_type) {
        case FR_DATA:
            m->pad_wait = (m->f_flags & FLAG_PADDED) != 0;
            if (m->pad_wait > m->f_len) return H2_EPROTO;
            if ((int64_t)m->f_len > m->in_conn.avail) return H2_EFLOW;
            m->in_conn.avail -= (int32_t)m->f_len;
            m->f_slot = slot_of(m, m->f_sid);
            if (m->f_slot != NO_SLOT && (m->st[m->f_slot].state & ST_REMOTE_END)) m->f_slot = NO_SLOT;
            if (m->f_slot != NO_SLOT && (int64_t)m->f_len > m->st[m->f_slot].in.avail) {
                uint16_t s = m->f_slot;
                m->f_slot = NO_SLOT;
                int rc = flow_reset(m, s);
                if (rc) return rc;
            }
            if (m->f_slot == NO_SLOT) {
                m->paid = 1;
                m->f_drop = m->f_len;
            } else {
                m->st[m->f_slot].in.avail -= (int32_t)m->f_len;
                if (m->f_flags & FLAG_END_STREAM) m->st[m->f_slot].in.late = 0;
            }
            return 0;
        case FR_HEADERS:
            m->pad_wait = (m->f_flags & FLAG_PADDED) != 0;
            m->skip_left = (m->f_flags & FLAG_PRIORITY) ? 5 : 0;
            if (m->pad_wait + m->skip_left > m->f_len) return H2_EPROTO;
            m->f_slot = slot_of(m, m->f_sid);
            m->peek = !m->dec && m->f_slot != NO_SLOT && !(m->st[m->f_slot].state & ST_STATUS);
            m->blk_n = 0;
            m->blk_sid = m->f_sid;
            if (!(m->f_flags & FLAG_END_HEADERS)) {
                m->cont = 1;
                m->cont_sid = m->f_sid;
                m->cont_end = (m->f_flags & FLAG_END_STREAM) != 0;
            }
            return 0;
        case FR_CONTINUATION:
            m->f_slot = slot_of(m, m->f_sid);
            return 0;
    }
    return 0;
}

static void refund(struct h2m *m, uint16_t s) {
    if (!m->f_len) return;
    uint32_t r = m->conf->arrival ? m->f_len : m->f_drop + m->f_pad, c = 0, k = 0;
    struct h2m_in *f = s != NO_SLOT ? &m->st[s].in : NULL;
    if (m->hold) {
        in_keep(&m->in_conn, r);
        if (f) in_keep(f, m->f_pad);
        return;
    }
    c = h2m_in_add(&m->in_conn, r, clock_of(m));
    if (f) k = h2m_in_add(f, m->f_pad, clock_of(m));
    credit_out(m, c, f ? f->sid : 0, k);
}

static int comp_fail(struct h2m *m) {
    unsigned char b[8] = { 0, 0, 0, 0, 0, 0, 0, E_COMPRESSION };
    emit(m, FR_GOAWAY, 0, 0, b, 8);
    return H2_EPROTO;
}

struct blk_ctx { struct h2m *m; uint16_t slot; };

static void blk_field(void *arg, const unsigned char *name, size_t nl, const unsigned char *v, size_t vl) {
    struct blk_ctx *c = arg;
    if (nl == 7 && !memcmp(name, ":status", 7) && vl == 3 && v[0] >= '1' && v[0] <= '9' && v[1] >= '0' &&
        v[1] <= '9' && v[2] >= '0' && v[2] <= '9' && !c->m->blk_status)
        c->m->blk_status = (v[0] - '0') * 100 + (v[1] - '0') * 10 + (v[2] - '0');
    if (c->slot != NO_SLOT && c->m->cb.field) c->m->cb.field(c->m->cb.ctx, c->slot, name, nl, v, vl);
}

static int block_done(struct h2m *m) {
    struct hpd_scratch *hs = ts_get(TS_HPD, sizeof(struct hpd_scratch));
    if (!hs) return H2_EIO;
    uint16_t s = slot_of(m, m->blk_sid);
    if (s != NO_SLOT && (m->st[s].state & (ST_STATUS | ST_REMOTE_END))) s = NO_SLOT;
    struct blk_ctx c = { m, s };
    m->blk_status = 0;
    if (hpd_block(m->dec, hs, m->blk, m->blk_n, blk_field, &c)) return comp_fail(m);
    m->blk_n = 0;
    if (s == NO_SLOT || !live(m, s)) return 0;
    m->st[s].state |= ST_STATUS;
    m->cb.status(m->cb.ctx, s, m->blk_status ? m->blk_status : -1);
    return 0;
}

static int blk_put(struct h2m *m, const unsigned char *d, size_t n) {
    if (n > HPD_MAX - m->blk_n) return comp_fail(m);
    if (m->blk_n + n > m->blk_cap) {
        uint32_t cap = m->blk_cap ? m->blk_cap : 256;
        while (cap < m->blk_n + n) cap *= 2;
        if (cap > HPD_MAX) cap = HPD_MAX;
        unsigned char *b = realloc(m->blk, cap);
        if (!b) return H2_EIO;
        m->blk = b;
        m->blk_cap = cap;
    }
    memcpy(m->blk + m->blk_n, d, n);
    m->blk_n += (uint32_t)n;
    return 0;
}

static int frame_end(struct h2m *m) {
    uint16_t s = m->f_slot;
    switch (m->f_type) {
        case FR_DATA:
            refund(m, s);
            if (m->dead) return m->dead;
            if ((m->f_flags & FLAG_END_STREAM) && s != NO_SLOT) return remote_end(m, s);
            return 0;
        case FR_HEADERS:
            if (m->dec && (m->f_flags & FLAG_END_HEADERS)) {
                int rc = block_done(m);
                if (rc) return rc;
                s = m->f_slot;
            }
            if (m->peek && s != NO_SLOT) {
                m->st[s].state |= ST_STATUS;
                int st = h2w_status(m->ctl, m->ctl_n);
                m->cb.status(m->cb.ctx, s, st ? st : -1);
                s = m->f_slot;
            }
            if ((m->f_flags & (FLAG_END_HEADERS | FLAG_END_STREAM)) == (FLAG_END_HEADERS | FLAG_END_STREAM) &&
                s != NO_SLOT)
                return remote_end(m, s);
            return 0;
        case FR_CONTINUATION:
            if (!(m->f_flags & FLAG_END_HEADERS)) return 0;
            m->cont = 0;
            if (m->dec) {
                int rc = block_done(m);
                if (rc) return rc;
                s = m->f_slot;
            }
            if (m->cont_end && s != NO_SLOT) return remote_end(m, s);
            return 0;
        case FR_SETTINGS:
            return settings_end(m);
        case FR_PING:
            if (m->f_len != 8) return 0;
            if (!(m->f_flags & FLAG_ACK)) return emit(m, FR_PING, FLAG_ACK, 0, m->ctl, 8);
            if (m->ping_out && memcmp(m->ping_op, m->ctl, 8) == 0) {
                m->ping_out = 0;
                m->cb.ping_ack(m->cb.ctx);
            }
            return 0;
        case FR_WINDOW_UPDATE:
            return window_update(m);
        case FR_RST_STREAM:
            s = slot_of(m, m->f_sid);
            if (m->ctl_n >= 4 && s != NO_SLOT) {
                uint32_t code = get32(m->ctl);
                end_stream(m, s, code ? (int)(code & 0x7FFFFFFFu) : H2_ERESET);
            }
            return 0;
        case FR_GOAWAY:
            goaway(m);
            return 0;
    }
    return 0;
}

static int content(struct h2m *m, const unsigned char *d, size_t n) {
    if (!n) return 0;
    if (m->f_type == FR_DATA) {
        if (m->f_slot != NO_SLOT) m->cb.data(m->cb.ctx, m->f_slot, d, n);
        return 0;
    }
    if (m->dec && (m->f_type == FR_HEADERS || m->f_type == FR_CONTINUATION)) return blk_put(m, d, n);
    if (m->f_type == FR_HEADERS) {
        if (!m->peek) return 0;
    } else if (m->f_type == FR_SETTINGS) {
        if (m->f_flags & FLAG_ACK) return 0;
        for (size_t i = 0; i < n; i++) {
            m->ctl[m->ctl_n++] = d[i];
            if (m->ctl_n < 6) continue;
            m->ctl_n = 0;
            int rc = setting(m, m->ctl);
            if (rc) return rc;
        }
        return 0;
    } else if (m->f_type == FR_CONTINUATION) {
        return 0;
    }
    size_t room = sizeof(m->ctl) - m->ctl_n;
    size_t cp = n < room ? n : room;
    memcpy(m->ctl + m->ctl_n, d, cp);
    m->ctl_n = (uint8_t)(m->ctl_n + cp);
    return 0;
}

static int body(struct h2m *m, const unsigned char *d, size_t n) {
    size_t i = 0;
    while (i < n) {
        if (m->pad_wait) {
            m->pad_wait = 0;
            if ((uint32_t)d[i] + m->skip_left > m->f_left - 1) return H2_EPROTO;
            m->pad_left = d[i];
            i++;
            m->f_left--;
            if (m->f_type == FR_DATA && !m->paid) m->f_pad = (uint32_t)m->pad_left + 1;
            continue;
        }
        if (m->skip_left) {
            size_t k = m->skip_left < n - i ? m->skip_left : n - i;
            m->skip_left = (uint8_t)(m->skip_left - k);
            m->f_left -= (uint32_t)k;
            i += k;
            continue;
        }
        size_t k = n - i;
        size_t want = m->f_left > m->pad_left ? m->f_left - m->pad_left : 0;
        size_t real = k < want ? k : want;
        m->f_left -= (uint32_t)k;
        int rc = content(m, d + i, real);
        if (rc) return rc;
        i += k;
    }
    return 0;
}

int h2m_feed(struct h2m *m, const unsigned char *d, size_t n) {
    if (m->dead) return m->dead;
    if (m->h1) return h1m_feed(m, d, n);
    size_t p = 0;
    while (p < n) {
        int rc;
        if (m->hdr_n < 9) {
            size_t k = 9 - m->hdr_n;
            if (k > n - p) k = n - p;
            memcpy(m->hdr + m->hdr_n, d + p, k);
            m->hdr_n = (uint8_t)(m->hdr_n + k);
            p += k;
            if (m->hdr_n < 9) break;
            rc = frame_begin(m);
        } else {
            size_t k = m->f_left < n - p ? m->f_left : n - p;
            rc = body(m, d + p, k);
            p += k;
        }
        if (!rc && m->hdr_n == 9 && m->f_left == 0) {
            rc = frame_end(m);
            m->hdr_n = 0;
            m->f_slot = NO_SLOT;
        }
        if (rc) return die(m, rc);
        if (m->dead) return m->dead;
    }
    return 0;
}
void h2m_hold(struct h2m *m, int on) {
    if (m->h1) return;
    if (on) {
        m->hold = 1;
        return;
    }
    if (!m->hold) return;
    m->hold = 0;
    if (m->dead) return;
    uint32_t c = h2m_in_add(&m->in_conn, 0, clock_of(m));
    for (uint16_t i = 0; i < m->st_cap && !m->dead; i++) {
        if (!live(m, i)) continue;
        uint32_t k = h2m_in_add(&m->st[i].in, 0, clock_of(m));
        if (!k) continue;
        credit_out(m, c, m->st[i].sid, k);
        c = 0;
    }
    if (!m->dead) credit_out(m, c, 0, 0);
}
