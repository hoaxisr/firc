#ifndef STEER_H2MUX_H
#define STEER_H2MUX_H
#include <stddef.h>
#include <stdint.h>

#include "h2.h"
#include "h2wire.h"
#include "hpack.h"

#define H2M_STREAMS 256
#define H2M_BLOCK_MAX 32768
#define H2M_SEND_SCRATCH 524288

struct h2mux_scratch {
    struct h2w_list list;
    unsigned char frame[9 + DEFAULT_MAX_FRAME];
    unsigned char block[H2M_BLOCK_MAX];
};

#define H2M_CTL 1u
#define H2M_PAY 2u
#define H2M_END 4u

#define H2M_ST_LIVE      0x01
#define H2M_ST_LOCAL_END 0x02

struct h2m_in { uint32_t sid; int32_t avail, unsent, wh, hold; uint8_t late; uint64_t at; };

struct h2m_cb {
    void *ctx;
    int  (*out)(void *ctx, const unsigned char *d, size_t n, unsigned flags);
    void (*data)(void *ctx, uint16_t slot, const unsigned char *d, size_t n);
    void (*status)(void *ctx, uint16_t slot, int status);
    void (*end)(void *ctx, uint16_t slot, int code, const struct h2m_in *in);
    void (*goaway)(void *ctx, uint32_t last_sid, uint32_t code);
    void (*ping_ack)(void *ctx);
    void (*room)(void *ctx, uint16_t slot);
    void (*field)(void *ctx, uint16_t slot, const unsigned char *name, size_t nl, const unsigned char *v,
                  size_t vl);
    int  (*lead)(void *ctx);
    const uint64_t *now_ms;
};

struct h2m_conf {
    const uint16_t *set_id;
    const uint32_t *set_val;
    uint8_t set_n;
    uint32_t conn_inc;
    int32_t stream_win;
    uint32_t table;
    uint8_t end_data;
    int32_t stream_max;
    int32_t hold_conn, hold_stream;
    int32_t (*hold)(int32_t window);
    uint8_t arrival, browser;
    uint32_t frame_in;
    uint32_t first_sid, stream_set, data_max;
    int32_t idle_ms;
    uint8_t late, lead, look, excl;
    const uint8_t *weight;
    const struct h2w_order *order;
    struct hpe_style hpack;
};

extern const struct h2m_conf H2M_CHROMIUM, H2M_FIREFOX;
const struct h2m_conf *h2m_browser(enum h2_browser b);

struct h2m_stream {
    uint32_t sid;
    int32_t send_win;
    struct h2m_in in;
    uint8_t state;
};

struct h2m {
    struct h2m_cb cb;
    struct h2m_stream *st;
    uint16_t st_cap;
    uint16_t open_n;
    uint32_t next_sid;
    int32_t send_win_conn, send_win_top;
    struct h2m_in in_conn;
    int32_t peer_init_win;
    uint32_t peer_max_streams, peer_hdr_list;
    uint8_t peer_max_set, peer_settings_seen, peer_hdr_set;
    uint8_t goaway;
    uint32_t goaway_last;
    int dead;

    unsigned char hdr[9];
    uint8_t hdr_n;
    uint32_t f_len, f_left;
    uint32_t f_sid;
    uint16_t f_slot;
    uint8_t f_type, f_flags;
    uint8_t pad_wait, pad_left, skip_left;
    uint32_t f_drop, f_pad;
    uint8_t peek, paid, grew, hold;
    unsigned char ctl[64];
    uint8_t ctl_n;

    uint8_t cont;
    uint8_t cont_end;
    uint32_t cont_sid;

    unsigned char ping_op[8];
    uint8_t ping_out;

    uint32_t peer_max_frame;
    uint32_t day;
    uint32_t lead_n;
    uint8_t up_end;
    uint32_t up_sid, up_left, up_frame, up_max;
    struct hpe enc;
    const struct h2m_conf *conf;
    struct hpd *dec;
    unsigned char *blk;
    uint32_t blk_n, blk_cap, blk_sid;
    int blk_status;
    struct h1m *h1;
    uint32_t answered;
};

uint32_t h2m_in_add(struct h2m_in *f, uint32_t n, uint64_t now_ms);
int  h2m_start_conf(struct h2m *m, const struct h2m_cb *cb, const struct h2m_conf *c);
int  h2m_open_fields(struct h2m *m, const struct h2_field *f, size_t n, uint16_t *slot);
int  h2m_raise(struct h2m *m, uint16_t slot, uint32_t inc);
int  h2m_feed(struct h2m *m, const unsigned char *d, size_t n);
int  h2m_eof(struct h2m *m);
int  h2m_open(struct h2m *m, const struct h2_req *r, uint16_t *slot);
long h2m_room(const struct h2m *m, uint16_t slot);
long h2m_conn_room(const struct h2m *m);
int  h2m_send(struct h2m *m, uint16_t slot, const unsigned char *d, size_t n, int end);
int  h2m_send_begin(struct h2m *m, uint16_t slot, size_t n, int end);
int  h2m_send_put(struct h2m *m, const unsigned char *d, size_t k);
int  h2m_reset(struct h2m *m, uint16_t slot, uint32_t code);
void h2m_consumed(struct h2m *m, uint16_t slot, struct h2m_in *ended, uint32_t n, int give);
uint32_t h2m_stream_flush(struct h2m *m, uint16_t slot, struct h2m_in *ended);
void h2m_hold(struct h2m *m, int on);
void h2m_conn_refund(struct h2m *m, uint32_t n);
int  h2m_ping(struct h2m *m, const unsigned char op[8]);
uint32_t h2m_cap(const struct h2m *m);
uint32_t h2m_header_budget(const struct h2m *m, uint32_t server_max);
unsigned h2m_open_n(const struct h2m *m);
void h2m_free(struct h2m *m);

#endif
