#if defined(__linux__)
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#endif

#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include "unit.h"
#include "firc/hash.h"
#include "firc/strategy.h"
#include "firc/strategy_ir.h"
#include "firc/strategy_requirements.h"
#include "desync2/d2.h"
#include "desync2/d2caps.h"
#include "desync2/d2flight.h"
#include "desync2/d2pool.h"
#include "desync2/d2raw.h"
#include "desync2/d2registry.h"

#ifndef D2_TEST_FIXTURE_DIR
#define D2_TEST_FIXTURE_DIR "tests/fixtures"
#endif

#ifndef SO_MARK
#define SO_MARK 36
#endif
#ifndef SO_BINDTODEVICE
#define SO_BINDTODEVICE 25
#endif

static void check_ok(const char *what, int cond) {
    check(what, 1, cond ? 1 : 0);
}

/* Frozen golden TLS ClientHello (1 record, SNI www.example.com). */
static const uint8_t HELLO_WWW[82] = {
    0x16,0x03,0x03,0x00,0x4d,0x01,0x00,0x00,0x49,0x03,0x03,
    0xa0,0xa1,0xa2,0xa3,0xa4,0xa5,0xa6,0xa7,0xa8,0xa9,0xaa,0xab,
    0xac,0xad,0xae,0xaf,0xb0,0xb1,0xb2,0xb3,0xb4,0xb5,0xb6,0xb7,
    0xb8,0xb9,0xba,0xbb,0xbc,0xbd,0xbe,0xbf,
    0x00,0x00,0x02,0x13,0x01,0x01,0x00,
    0x00,0x1e,
    0x00,0x00,0x00,0x14,0x00,0x12,0x00,0x00,0x0f,
    0x77,0x77,0x77,0x2e,0x65,0x78,0x61,0x6d,0x70,0x6c,0x65,0x2e,0x63,0x6f,0x6d,
    0x00,0x0b,0x00,0x02,0x01,0x00
};
static const uint8_t HTTP_REQ[] = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
#define HTTP_REQ_LEN (sizeof(HTTP_REQ) - 1u)

/* Independent Python-computed golden frame hex vectors (not derived from C). */
static const char *GOLDEN_PLAIN =
    "4500002b000040003906557bc000020ac6336414303920fb010203040a0b0c0d501801f691cc0000616263";
static const char *GOLDEN_TS =
    "450000390000400007065fbd0a0000010a0000029c4001bb010203040a0b0c0d801801f665cb00000101080affffff000000000068656c6c6f";
static const char *GOLDEN_MD5 =
    "4500003d00004000ff0603a6cb007109cb00710a0001ffffaabbccdd11223344a01801f6de5700001312000102030405060708090a0b0c0d0e0f0101ff";
static const char *GOLDEN_TS_MD5 =
    "45000088000040004006e24cac100001ac10000215b30050123456789abcdef0d01801f6275800000101080a0badf00d000000001312101112131415161718191a1b1c1d1e1f0101000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f";
static const char *GOLDEN_ZERO_PAYLOAD =
    "4500003400004000400626c20a0000010a0000029c4001bb000000050a0b0c0d801801f6a8bc00000101080a000003e800000000";
static const char *GOLDEN_PLAN_FRAME =
    "4500004b0000400040061fa00a0102030a0405069c4101bbffffffeb11223344d01801f6169600000101080a00000000000000001312000102030405060708090a0b0c0d0e0f0101616263";
static const char *GOLDEN_FAKE_FRAME0 =
    "4500004c0000400040061f9f0a0102030a0405069c4101bbffffffeb11223344d01801f64a5900000101080a00000000000000001312000102030405060708090a0b0c0d0e0f010141484f56";

static int hex_equals(const char *hex, const uint8_t *b, size_t n) {
    static const char digits[] = "0123456789abcdef";
    if (strlen(hex) != n * 2u) { return 0; }
    for (size_t i = 0; i < n; i++) {
        if (hex[i * 2u] != digits[b[i] >> 4] || hex[i * 2u + 1u] != digits[b[i] & 0x0fu]) {
            return 0;
        }
    }
    return 1;
}

static uint8_t g_frame_out[2048];
static uint8_t g_frame_ref[2048];

static void check_golden_hex(const char *what, const char *want_hex, const uint8_t *got,
                             size_t n) {
    check_ok(what, hex_equals(want_hex, got, n));
}

/* ---- Independent reference checksum/frame builder (test-only, different code path) ---- */
static uint32_t ref_sum(const uint8_t *p, size_t n) {
    uint32_t total = 0;
    for (size_t i = 0; i < n; i += 2u) {
        uint32_t hi = p[i];
        uint32_t lo = (i + 1u < n) ? p[i + 1u] : 0u;
        total += (hi << 8) | lo;
    }
    return total;
}

static uint16_t ref_finish(uint32_t s) {
    s = (s & 0xffffu) + (s >> 16);
    s = (s & 0xffffu) + (s >> 16);
    return (uint16_t)(~s & 0xffffu);
}

static uint32_t ref_rd32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static void ref_wr16(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void ref_wr32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

/* Reference frame builder written independently from d2raw.c. */
static size_t ref_frame(const d2_raw_frame_in_t *in, uint8_t *out) {
    size_t opt = (in->ts_ok ? 12u : 0u) + (in->md5 ? 20u : 0u);
    size_t total = 40u + opt + in->payload_len;
    memset(out, 0, 40u + opt);
    out[0] = 0x45;
    ref_wr16(out + 2, (uint32_t)total);
    ref_wr16(out + 6, 0x4000);
    out[8] = in->ttl;
    out[9] = 6;
    memcpy(out + 12, in->src, 4);
    memcpy(out + 16, in->dst, 4);
    ref_wr16(out + 10, ref_finish(ref_sum(out, 20)));
    uint8_t *t = out + 20;
    ref_wr16(t, in->sport);
    ref_wr16(t + 2, in->dport);
    ref_wr32(t + 4, in->seq);
    ref_wr32(t + 8, in->ack);
    t[12] = (uint8_t)(((20u + opt) / 4u) << 4);
    t[13] = 0x18;
    ref_wr16(t + 14, 502);
    uint8_t *o = t + 20;
    if (in->ts_ok) {
        o[0] = 1; o[1] = 1; o[2] = 8; o[3] = 10;
        ref_wr32(o + 4, in->tsval);
        o += 12;
    }
    if (in->md5) {
        o[0] = 19; o[1] = 18;
        memcpy(o + 2, in->md5_bytes, 16);
        o[18] = 1; o[19] = 1;
    }
    uint8_t *pl = out + 40u + opt;
    if (in->payload_len > 0) {
        if (in->payload != NULL) { memcpy(pl, in->payload, in->payload_len); }
        else { memset(pl, 0, in->payload_len); }
    }
    uint32_t ph = ref_sum(in->src, 4) + ref_sum(in->dst, 4) + 6u + (uint32_t)(total - 20u);
    ref_wr16(t + 16, ref_finish(ph + ref_sum(t, total - 20u)));
    return total;
}

static int ref_checksums_valid(const uint8_t *f, size_t n) {
    if (n < 40) { return 0; }
    if (ref_finish(ref_sum(f, 20)) != 0x0000u) { return 0; }
    uint32_t ph = ref_sum(f + 12, 8) + 6u + (uint32_t)(n - 20u);
    return ref_finish(ph + ref_sum(f + 20, n - 20u)) == 0x0000u;
}

/* ------------------------------------------------------------------------- */
/* Test IR builder (assets + up to 16 stages)                                */
/* ------------------------------------------------------------------------- */

#define RIR_MAX_PROFILES 4
#define RIR_MAX_STAGES 16
#define RIR_MAX_POS 64
#define RIR_MAX_PORTS 8
#define RIR_MAX_ASSETS 4
#define RIR_ASSET_MAX 4096

typedef struct rir {
    firc_d2_profile_t profiles[RIR_MAX_PROFILES];
    uint32_t nprof;
    firc_d2_stage_t stages[RIR_MAX_STAGES];
    uint32_t nstg;
    firc_d2_pos_t positions[RIR_MAX_POS];
    uint32_t npos;
    firc_d2_port_range_t ports[RIR_MAX_PORTS];
    uint32_t nport;
    firc_d2_asset_t assets[RIR_MAX_ASSETS];
    uint32_t nasset;
    uint8_t asset_data[RIR_ASSET_MAX];
    uint32_t asset_len;
} rir_t;

static void rir_reset(rir_t *r) {
    memset(r, 0, sizeof *r);
}

static void rir_init(rir_t *r) {
    rir_reset(r);
}

static uint32_t rir_asset(rir_t *r, const uint8_t *data, uint32_t len) {
    if (r->nasset >= RIR_MAX_ASSETS || len == 0 || r->asset_len + len > RIR_ASSET_MAX) {
        return UINT32_MAX;
    }
    uint32_t idx = r->nasset++;
    r->assets[idx].offset = r->asset_len;
    r->assets[idx].len = len;
    firc_sha256(data, len, r->assets[idx].sha256);
    memcpy(r->asset_data + r->asset_len, data, len);
    r->asset_len += len;
    return idx;
}

static uint32_t rir_asset_byte(rir_t *r, uint8_t tag, uint32_t len) {
    static uint8_t tmp[RIR_ASSET_MAX];
    if (len > sizeof tmp) { return UINT32_MAX; }
    for (uint32_t i = 0; i < len; i++) { tmp[i] = (uint8_t)(tag + i * 7u); }
    return rir_asset(r, tmp, len);
}

static firc_d2_profile_t *rir_profile(rir_t *r, uint32_t payload_mask) {
    if (r->nprof >= RIR_MAX_PROFILES) { return NULL; }
    firc_d2_profile_t *p = &r->profiles[r->nprof++];
    memset(p, 0, sizeof *p);
    p->network = FIRC_D2_NET_TCP;
    p->payload_mask = payload_mask;
    p->stage_first = r->nstg;
    p->port_first = r->nport;
    return p;
}

static void rir_port(rir_t *r, firc_d2_profile_t *p, uint16_t first, uint16_t last) {
    if (r->nport < RIR_MAX_PORTS) {
        r->ports[r->nport].first = first;
        r->ports[r->nport].last = last;
        r->nport++;
        p->port_range_count++;
    }
}

static firc_d2_stage_t *rir_stage(rir_t *r, firc_d2_profile_t *p, uint8_t kind) {
    if (r->nstg >= RIR_MAX_STAGES) { return NULL; }
    firc_d2_stage_t *s = &r->stages[r->nstg++];
    memset(s, 0, sizeof *s);
    s->kind = kind;
    s->repeats = 1;
    s->blob_asset = -1;
    s->pattern_asset = -1;
    s->pos_first = r->npos;
    p->stage_count++;
    return s;
}

static void rir_pos(rir_t *r, firc_d2_stage_t *s, uint8_t base, int32_t value) {
    if (r->npos < RIR_MAX_POS) {
        r->positions[r->npos].base = base;
        r->positions[r->npos].value = value;
        r->npos++;
        s->pos_count++;
    }
}

static firc_d2_ir_t *rir_finish(const rir_t *r) {
    size_t off = sizeof(firc_d2_ir_t);
    uint32_t profiles_off = (uint32_t)off;
    off += (size_t)r->nprof * sizeof(firc_d2_profile_t);
    uint32_t stages_off = (uint32_t)off;
    off += (size_t)r->nstg * sizeof(firc_d2_stage_t);
    uint32_t positions_off = (uint32_t)off;
    off += (size_t)r->npos * sizeof(firc_d2_pos_t);
    uint32_t ports_off = (uint32_t)off;
    off += (size_t)r->nport * sizeof(firc_d2_port_range_t);
    uint32_t assets_off = (uint32_t)off;
    off += (size_t)r->nasset * sizeof(firc_d2_asset_t);
    uint32_t asset_data_off = (uint32_t)off;
    off += (size_t)r->asset_len;
    uint8_t *raw = calloc(1, off);
    if (raw == NULL) { return NULL; }
    firc_d2_ir_t *ir = (firc_d2_ir_t *)(void *)raw;
    ir->abi_version = FIRC_D2_IR_ABI_VERSION;
    ir->schema_version = FIRC_D2_IR_SCHEMA_VERSION;
    ir->protocols = FIRC_PROTO_TCP;
    ir->profile_count = (uint16_t)r->nprof;
    ir->asset_count = (uint16_t)r->nasset;
    ir->asset_data_len = r->asset_len;
    ir->id_digest[0] = 0x5au;
    ir->total_size = (uint32_t)off;
    ir->stage_count = r->nstg;
    ir->position_count = r->npos;
    ir->port_count = r->nport;
    ir->profiles_off = profiles_off;
    ir->stages_off = stages_off;
    ir->positions_off = positions_off;
    ir->ports_off = ports_off;
    ir->assets_off = assets_off;
    ir->asset_data_off = asset_data_off;
    if (r->nprof > 0) {
        memcpy(raw + profiles_off, r->profiles, (size_t)r->nprof * sizeof(firc_d2_profile_t));
    }
    if (r->nstg > 0) {
        memcpy(raw + stages_off, r->stages, (size_t)r->nstg * sizeof(firc_d2_stage_t));
    }
    if (r->npos > 0) {
        memcpy(raw + positions_off, r->positions, (size_t)r->npos * sizeof(firc_d2_pos_t));
    }
    if (r->nport > 0) {
        memcpy(raw + ports_off, r->ports, (size_t)r->nport * sizeof(firc_d2_port_range_t));
    }
    if (r->nasset > 0) {
        memcpy(raw + assets_off, r->assets, (size_t)r->nasset * sizeof(firc_d2_asset_t));
    }
    if (r->asset_len > 0) { memcpy(raw + asset_data_off, r->asset_data, r->asset_len); }
    return ir;
}

/* Large test fixtures live in BSS so no test function carries a >2 KiB frame. */
static rir_t r;
static rir_t r2;
static d2_raw_plan_t plan;
static d2_raw_plan_t plan2;
static d2_raw_plan_t plan_ts;
static uint8_t frame0[D2_RAW_FRAME_MAX];
static uint8_t frame1[D2_RAW_FRAME_MAX];
static uint8_t frame[D2_RAW_FRAME_MAX];

static void make_tls_view(const uint8_t *buf, size_t len, d2_flight_view_t *v) {
    memset(v, 0, sizeof *v);
    v->payload_bit = FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO;
    v->data_len = len;
    v->flight_len = len;
    if (d2_tls_parse_hello(buf, len, &v->tls) == 1) {
        v->flight_len = (size_t)v->tls.record_end;
    }
}

static void make_http_view(const uint8_t *buf, size_t len, d2_flight_view_t *v) {
    memset(v, 0, sizeof *v);
    v->payload_bit = FIRC_D2_PAYLOAD_HTTP_REQ;
    v->data_len = len;
    v->flight_len = len;
    (void)buf;
}

/* Single-stage consuming multisplit IR helper (positions NUM c1, c2 ...). */
static firc_d2_ir_t *make_simple_multi(uint8_t kind, uint8_t flags, const int32_t *poss,
                                       uint32_t npos, int32_t seqovl, int32_t blob_idx,
                                       int32_t pattern_idx, uint8_t repeats, uint16_t delay,
                                       int32_t tcp_seq, int32_t tcp_ts) {
    rir_init(&r);
    if (blob_idx >= 0) { (void)rir_asset_byte(&r, (uint8_t)blob_idx, 8); }
    if (pattern_idx >= 0) { (void)rir_asset_byte(&r, (uint8_t)pattern_idx, 5); }
    firc_d2_profile_t *p = rir_profile(&r, FIRC_D2_PAYLOAD_ALL);
    firc_d2_stage_t *s = rir_stage(&r, p, kind);
    s->flags = flags;
    s->repeats = repeats;
    s->delay_ms = delay;
    s->seqovl = (uint16_t)seqovl;
    s->blob_asset = blob_idx;
    s->pattern_asset = pattern_idx;
    s->tcp_seq = tcp_seq;
    s->tcp_ts = tcp_ts;
    for (uint32_t i = 0; i < npos; i++) { rir_pos(&r, s, FIRC_D2_POS_NUM, poss[i]); }
    return rir_finish(&r);
}

/* ------------------------------------------------------------------------- */
/* Fake raw syscall ops: attrs, socket/fd quota, repair, write, sendto, recv  */
/* ------------------------------------------------------------------------- */

#define FR_TCP_FD 50
#define FR_FD_LIMIT 260
#define FR_LOG_MAX 512
#define FR_SEND_SLOTS 48

enum fr_log_kind {
    FR_K_SOCKET = 1,
    FR_K_CLOSE,
    FR_K_SETSOCKOPT,
    FR_K_GETSOCKOPT,
    FR_K_GETSOCKNAME,
    FR_K_GETPEERNAME,
    FR_K_SENDTO,
    FR_K_RECV,
    FR_K_WRITE
};

enum fr_send_action_kind {
    FR_SEND_OK = 0,
    FR_SEND_EAGAIN,
    FR_SEND_ENOBUFS,
    FR_SEND_EINTR,
    FR_SEND_SHORT,
    FR_SEND_ERR
};

typedef struct fr_log_entry {
    int kind;
    int fd;
    int level;
    int opt;
    int val;
    int len;
    int ret;
} fr_log_entry_t;

typedef struct fr_send_slot {
    uint8_t bytes[D2_RAW_FRAME_MAX];
    size_t len;
    int flags;
    ssize_t rc;
} fr_send_slot_t;

typedef struct fake_raw {
    int next_fd;
    /* attrs */
    bool fail_getsockname;
    bool fail_getpeername;
    uint8_t local_family;
    uint8_t peer_family;
    bool short_local_len;
    bool short_peer_len;
    uint8_t local_ip[4];
    uint8_t peer_ip[4];
    uint16_t local_port;
    uint16_t peer_port;
    bool fail_mark_get;
    uint32_t mark_val;
    bool fail_binddev_get;
    char binddev_val[16];
    bool binddev_len_override;
    socklen_t binddev_len;
    bool fail_ttl_get;
    int ttl_val;
    int ttl_len;
    bool fail_tcpinfo_get;
    uint8_t tcpinfo_options;
    uint32_t tcpinfo_pmtu;
    int tcpinfo_return_len;
    bool fail_ts_get;
    int ts_val;
    int ts_len;
    /* send buffer */
    int sndbuf_current;
    int sndbuf_get_calls;
    int sndbuf_get_fail_at;
    int sndbuf_set_calls;
    struct { bool fail; int newval; } sndbuf_set_script[8];
    int sndbuf_set_script_count;
    int sndbuf_set_script_idx;
    /* repair */
    int repair_on_calls;
    int repair_queue_set_calls;
    int repair_seq_get_calls;
    int repair_seq_ok_calls;
    bool fail_repair_on;
    int queue_set_fail_at;
    int seq_get_fail_at;
    int seq_return_len;
    bool fail_no_wp;
    bool fail_linger;
    int off_zero_calls;
    int nowp_calls;
    int linger_calls;
    int linger_onoff;
    int linger_linger;
    int last_repair_on_val;
    int last_repair_off_val;
    /* write */
    int write_mode; /* 0 ok, 1 short, 2 zero, 3 EIO, 4 EINTR, 5 ENOSPC */
    int write_calls;
    int last_write_fd;
    size_t last_write_len;
    uint8_t last_write_first;
    /* socket/close */
    bool fail_socket;
    bool fail_hdrincl;
    bool fail_sock_mark;
    bool fail_sock_binddev;
    int socket_errno;
    int socket_calls;
    int last_socket_domain;
    int last_socket_type;
    int last_socket_protocol;
    int close_calls_total;
    int close_by_fd[FR_FD_LIMIT];
    bool double_close;
    /* recv */
    ssize_t recv_rc;
    int recv_errno;
    int recv_calls;
    int recv_flags;
    /* sendto */
    int send_action_idx;
    int send_action_count;
    struct { int kind; int err; } send_script[64];
    int send_calls;
    int send_flags_bad;
    int send_addr_bad;
    uint8_t last_send_ip[4];
    uint16_t last_send_port;
    int last_send_family;
    int send_slots_used;
    fr_send_slot_t send_slots[FR_SEND_SLOTS];
    fr_log_entry_t log[FR_LOG_MAX];
    int log_count;
} fake_raw_t;

static fake_raw_t fr;

static void fr_log(int kind, int fd, int level, int opt, int val, int len, int ret) {
    if (fr.log_count < FR_LOG_MAX) {
        fr_log_entry_t *e = &fr.log[fr.log_count++];
        e->kind = kind;
        e->fd = fd;
        e->level = level;
        e->opt = opt;
        e->val = val;
        e->len = len;
        e->ret = ret;
    }
}

static void fr_reset(void) {
    memset(&fr, 0, sizeof fr);
    fr.next_fd = 200;
    fr.local_family = AF_INET;
    fr.peer_family = AF_INET;
    fr.local_ip[0] = 10; fr.local_ip[1] = 0; fr.local_ip[2] = 0; fr.local_ip[3] = 1;
    fr.peer_ip[0] = 10; fr.peer_ip[1] = 0; fr.peer_ip[2] = 0; fr.peer_ip[3] = 2;
    fr.local_port = 40000;
    fr.peer_port = 443;
    fr.ttl_val = 64;
    fr.ttl_len = 4;
    fr.tcpinfo_options = 0;
    fr.tcpinfo_pmtu = 1500;
    fr.tcpinfo_return_len = 64;
    fr.ts_val = 0;
    fr.ts_len = 4;
    fr.sndbuf_current = 16384;
    fr.seq_return_len = 4;
    fr.recv_rc = -1;
    fr.recv_errno = EAGAIN;
    fr.socket_errno = EPERM;
}

static void fr_push_send(int kind, int err) {
    if (fr.send_action_count < 64) {
        fr.send_script[fr.send_action_count].kind = kind;
        fr.send_script[fr.send_action_count].err = err;
        fr.send_action_count++;
    }
}

static int fr_socket(int domain, int type, int protocol) {
    fr.socket_calls++;
    fr.last_socket_domain = domain;
    fr.last_socket_type = type;
    fr.last_socket_protocol = protocol;
    fr_log(FR_K_SOCKET, -1, 0, 0, type, protocol, 0);
    if (fr.fail_socket) {
        errno = fr.socket_errno;
        return -1;
    }
    int fd = fr.next_fd++;
    if (fd >= FR_FD_LIMIT) {
        errno = EMFILE;
        return -1;
    }
    return fd;
}

static int fr_close(int fd) {
    fr.close_calls_total++;
    if (fd >= 0 && fd < FR_FD_LIMIT) {
        if (fr.close_by_fd[fd] > 0) { fr.double_close = true; }
        fr.close_by_fd[fd]++;
    }
    fr_log(FR_K_CLOSE, fd, 0, 0, 0, 0, 0);
    return 0;
}

static int fr_setsockopt(int fd, int level, int optname, const void *optval, socklen_t optlen) {
    int val = -999;
    if (optval != NULL && optlen >= sizeof(int)) {
        memcpy(&val, optval, sizeof val);
    }
    int ret = 0;
    if (level == SOL_SOCKET && optname == SO_SNDBUF) {
        fr.sndbuf_set_calls++;
        if (fr.sndbuf_set_script_idx < fr.sndbuf_set_script_count) {
            if (fr.sndbuf_set_script[fr.sndbuf_set_script_idx].fail) {
                errno = ENOMEM;
                ret = -1;
            } else {
                fr.sndbuf_current = fr.sndbuf_set_script[fr.sndbuf_set_script_idx].newval;
            }
            fr.sndbuf_set_script_idx++;
        } else if (val > 0) {
            fr.sndbuf_current = val * 2;
        }
    } else if (level == SOL_SOCKET && optname == SO_LINGER) {
        struct linger lg;
        memset(&lg, 0, sizeof lg);
        if (optval != NULL && optlen == (socklen_t)sizeof lg) {
            memcpy(&lg, optval, sizeof lg);
        }
        fr.linger_calls++;
        fr.linger_onoff = (int)lg.l_onoff;
        fr.linger_linger = (int)lg.l_linger;
        if (fr.fail_linger) { errno = EINVAL; ret = -1; }
    } else if (level == IPPROTO_TCP && optname == TCP_REPAIR) {
        if (val == TCP_REPAIR_ON) {
            fr.repair_on_calls++;
            fr.last_repair_on_val = val;
            if (fr.fail_repair_on) { errno = EPERM; ret = -1; }
        } else if (val == TCP_REPAIR_OFF_NO_WP) {
            fr.nowp_calls++;
            fr.last_repair_off_val = val;
            if (fr.fail_no_wp) { errno = EINVAL; ret = -1; }
        } else if (val == TCP_REPAIR_OFF) {
            fr.off_zero_calls++;
        }
    } else if (level == IPPROTO_TCP && optname == TCP_REPAIR_QUEUE) {
        fr.repair_queue_set_calls++;
        if (fr.queue_set_fail_at == fr.repair_queue_set_calls) {
            errno = EINVAL;
            ret = -1;
        }
    } else if (level == IPPROTO_IP && optname == IP_HDRINCL) {
        if (fr.fail_hdrincl) { errno = EPERM; ret = -1; }
    } else if (level == SOL_SOCKET && optname == SO_MARK) {
        if (fr.fail_sock_mark) { errno = EPERM; ret = -1; }
    } else if (level == SOL_SOCKET && optname == SO_BINDTODEVICE) {
        if (fr.fail_sock_binddev) { errno = EPERM; ret = -1; }
    }
    fr_log(FR_K_SETSOCKOPT, fd, level, optname, val, (int)optlen, ret);
    return ret;
}

static int fr_getsockopt(int fd, int level, int optname, void *optval, socklen_t *optlen) {
    int ret = 0;
    int val = -999;
    if (level == SOL_SOCKET && optname == SO_SNDBUF) {
        fr.sndbuf_get_calls++;
        if (fr.sndbuf_get_fail_at == fr.sndbuf_get_calls || optval == NULL || optlen == NULL ||
            *optlen < sizeof(int)) {
            errno = EIO;
            ret = -1;
        } else {
            int v = fr.sndbuf_current;
            memcpy(optval, &v, sizeof v);
            *optlen = (socklen_t)sizeof v;
            val = v;
        }
    } else if (level == SOL_SOCKET && optname == SO_MARK) {
        if (fr.fail_mark_get || optval == NULL || optlen == NULL || *optlen < sizeof(uint32_t)) {
            errno = EPERM;
            ret = -1;
        } else {
            memcpy(optval, &fr.mark_val, sizeof fr.mark_val);
            *optlen = (socklen_t)sizeof fr.mark_val;
            val = (int)fr.mark_val;
        }
    } else if (level == SOL_SOCKET && optname == SO_BINDTODEVICE) {
        if (fr.fail_binddev_get || optval == NULL || optlen == NULL) {
            errno = EPERM;
            ret = -1;
        } else {
            char *out = (char *)optval;
            size_t n = strlen(fr.binddev_val);
            if (n > 15u) { n = 15u; }
            if (n > 0) { memcpy(out, fr.binddev_val, n); out[n] = '\0'; }
            if (n == 0) { out[0] = '\0'; }
            *optlen = fr.binddev_len_override ? fr.binddev_len
                                              : (socklen_t)(n > 0 ? n + 1u : 0u);
            val = (int)n;
        }
    } else if (level == IPPROTO_IP && optname == IP_TTL) {
        if (fr.fail_ttl_get || optval == NULL || optlen == NULL || *optlen < sizeof(int)) {
            errno = EINVAL;
            ret = -1;
        } else {
            int v = fr.ttl_val;
            memcpy(optval, &v, sizeof v);
            *optlen = (socklen_t)fr.ttl_len;
            val = v;
        }
    } else if (level == IPPROTO_TCP && optname == TCP_INFO) {
        if (fr.fail_tcpinfo_get || optval == NULL || optlen == NULL) {
            errno = ENOPROTOOPT;
            ret = -1;
        } else {
            int rlen = fr.tcpinfo_return_len;
            if (rlen < 0) { rlen = 0; }
            if (rlen > 64) { rlen = 64; }
            uint8_t *bytes = (uint8_t *)optval;
            if (*optlen < (socklen_t)rlen) { rlen = (int)*optlen; }
            memset(bytes, 0, (size_t)rlen);
            if (rlen >= 6) { bytes[5] = fr.tcpinfo_options; }
            if (rlen >= 64) { memcpy(bytes + 60, &fr.tcpinfo_pmtu, sizeof fr.tcpinfo_pmtu); }
            *optlen = (socklen_t)rlen;
            val = rlen;
        }
    } else if (level == IPPROTO_TCP && optname == TCP_TIMESTAMP) {
        if (fr.fail_ts_get || optval == NULL || optlen == NULL || *optlen < sizeof(int)) {
            errno = EINVAL;
            ret = -1;
        } else {
            int v = fr.ts_val;
            memcpy(optval, &v, sizeof v);
            *optlen = (socklen_t)fr.ts_len;
            val = v;
        }
    } else if (level == IPPROTO_TCP && optname == TCP_QUEUE_SEQ) {
        fr.repair_seq_get_calls++;
        if (fr.seq_get_fail_at == fr.repair_seq_get_calls || optval == NULL ||
            optlen == NULL || *optlen < sizeof(uint32_t)) {
            errno = EINVAL;
            ret = -1;
        } else {
            uint32_t seq = fr.repair_seq_ok_calls == 0 ? 0x11223344u : 0x55667788u;
            fr.repair_seq_ok_calls++;
            memcpy(optval, &seq, sizeof seq);
            *optlen = (socklen_t)fr.seq_return_len;
            val = (int)seq;
        }
    } else {
        errno = ENOPROTOOPT;
        ret = -1;
    }
    fr_log(FR_K_GETSOCKOPT, fd, level, optname, val,
           optlen != NULL ? (int)*optlen : -1, ret);
    return ret;
}

static int fr_getsockname(int fd, struct sockaddr *addr, socklen_t *len) {
    (void)fd;
    int ret = 0;
    if (fr.fail_getsockname || addr == NULL || len == NULL) {
        errno = EBADF;
        ret = -1;
    } else {
        struct sockaddr_in a;
        memset(&a, 0, sizeof a);
        a.sin_family = fr.local_family;
        memcpy(&a.sin_addr.s_addr, fr.local_ip, 4);
        a.sin_port = htons(fr.local_port);
        socklen_t given = *len;
        socklen_t n = given < (socklen_t)sizeof a ? given : (socklen_t)sizeof a;
        memcpy(addr, &a, n);
        *len = fr.short_local_len ? (socklen_t)(sizeof a - 4u) : (socklen_t)sizeof a;
    }
    fr_log(FR_K_GETSOCKNAME, fd, 0, 0, 0, 0, ret);
    return ret;
}

static int fr_getpeername(int fd, struct sockaddr *addr, socklen_t *len) {
    (void)fd;
    int ret = 0;
    if (fr.fail_getpeername || addr == NULL || len == NULL) {
        errno = ENOTCONN;
        ret = -1;
    } else {
        struct sockaddr_in a;
        memset(&a, 0, sizeof a);
        a.sin_family = fr.peer_family;
        memcpy(&a.sin_addr.s_addr, fr.peer_ip, 4);
        a.sin_port = htons(fr.peer_port);
        socklen_t given = *len;
        socklen_t n = given < (socklen_t)sizeof a ? given : (socklen_t)sizeof a;
        memcpy(addr, &a, n);
        *len = fr.short_peer_len ? (socklen_t)(sizeof a - 4u) : (socklen_t)sizeof a;
    }
    fr_log(FR_K_GETPEERNAME, fd, 0, 0, 0, 0, ret);
    return ret;
}

static ssize_t fr_write(int fd, const void *buf, size_t len) {
    fr.write_calls++;
    fr.last_write_fd = fd;
    fr.last_write_len = len;
    const uint8_t *b = (const uint8_t *)buf;
    fr.last_write_first = (b != NULL && len > 0) ? b[0] : 0;
    ssize_t rc;
    switch (fr.write_mode) {
    case 0: rc = (ssize_t)len; break;
    case 1: rc = len > 0 ? (ssize_t)(len - 1u) : 0; break;
    case 2: rc = 0; break;
    case 3: errno = EIO; rc = -1; break;
    case 4: errno = EINTR; rc = -1; break;
    case 5: errno = ENOSPC; rc = -1; break;
    default: rc = (ssize_t)len; break;
    }
    fr_log(FR_K_WRITE, fd, 0, 0, 0, (int)len, (int)rc);
    return rc;
}

static ssize_t fr_recv(int fd, void *buf, size_t len, int flags) {
    (void)buf;
    (void)len;
    fr.recv_calls++;
    fr.recv_flags = flags;
    if (fr.recv_rc < 0) { errno = fr.recv_errno; }
    fr_log(FR_K_RECV, fd, 0, 0, 0, flags, (int)fr.recv_rc);
    return fr.recv_rc;
}

static ssize_t fr_sendto(int fd, const void *buf, size_t len, int flags,
                         const struct sockaddr *addr, socklen_t addrlen) {
    fr.send_calls++;
    if (flags != MSG_DONTWAIT) { fr.send_flags_bad++; }
    if (addr == NULL || addrlen != (socklen_t)sizeof(struct sockaddr_in)) {
        fr.send_addr_bad++;
    } else {
        const struct sockaddr_in *dst = (const struct sockaddr_in *)(const void *)addr;
        if (dst->sin_family != AF_INET) { fr.send_addr_bad++; }
        memcpy(fr.last_send_ip, &dst->sin_addr.s_addr, 4);
        fr.last_send_port = ntohs(dst->sin_port);
        fr.last_send_family = dst->sin_family;
    }
    if (fr.send_slots_used < FR_SEND_SLOTS) {
        fr_send_slot_t *slot = &fr.send_slots[fr.send_slots_used];
        size_t n = len < sizeof slot->bytes ? len : sizeof slot->bytes;
        if (buf != NULL && n > 0) { memcpy(slot->bytes, buf, n); }
        slot->len = len;
        slot->flags = flags;
        slot->rc = -1;
    }
    int kind = FR_SEND_OK;
    int err = 0;
    if (fr.send_action_idx < fr.send_action_count) {
        kind = fr.send_script[fr.send_action_idx].kind;
        err = fr.send_script[fr.send_action_idx].err;
        fr.send_action_idx++;
    }
    ssize_t rc = (ssize_t)len;
    switch (kind) {
    case FR_SEND_OK: rc = (ssize_t)len; break;
    case FR_SEND_EAGAIN: errno = EAGAIN; rc = -1; break;
    case FR_SEND_ENOBUFS: errno = ENOBUFS; rc = -1; break;
    case FR_SEND_EINTR: errno = EINTR; rc = -1; break;
    case FR_SEND_SHORT: rc = len > 0 ? (ssize_t)(len - 1u) : 0; break;
    case FR_SEND_ERR: errno = err != 0 ? err : EPERM; rc = -1; break;
    default: rc = (ssize_t)len; break;
    }
    if (fr.send_slots_used < FR_SEND_SLOTS) {
        fr.send_slots[fr.send_slots_used].rc = rc;
        fr.send_slots_used++;
    }
    fr_log(FR_K_SENDTO, fd, 0, 0, flags, (int)len, (int)rc);
    return rc;
}

static d2_raw_ops_t fr_ops(void) {
    d2_raw_ops_t ops;
    ops.socket = fr_socket;
    ops.close = fr_close;
    ops.setsockopt = fr_setsockopt;
    ops.getsockopt = fr_getsockopt;
    ops.getsockname = fr_getsockname;
    ops.getpeername = fr_getpeername;
    ops.sendto = fr_sendto;
    ops.recv = fr_recv;
    ops.write = fr_write;
    return ops;
}

static int fr_count_kind(int kind) {
    int n = 0;
    for (int i = 0; i < fr.log_count; i++) {
        if (fr.log[i].kind == kind) { n++; }
    }
    return n;
}

static int fr_index_of_kind(int kind, int nth) {
    int n = 0;
    for (int i = 0; i < fr.log_count; i++) {
        if (fr.log[i].kind == kind) {
            if (n == nth) { return i; }
            n++;
        }
    }
    return -1;
}

/* ------------------------------------------------------------------------- */
/* Frame builder tests                                                       */
/* ------------------------------------------------------------------------- */

static d2_raw_frame_in_t frame_in_make(const uint8_t src[4], const uint8_t dst[4], uint16_t sport,
                                       uint16_t dport, uint32_t seq, uint32_t ack, uint32_t tsval,
                                       uint8_t ttl, bool ts_ok, bool md5, const uint8_t *md5b,
                                       const uint8_t *payload, uint32_t payload_len) {
    d2_raw_frame_in_t in;
    memset(&in, 0, sizeof in);
    memcpy(in.src, src, 4);
    memcpy(in.dst, dst, 4);
    in.sport = sport;
    in.dport = dport;
    in.seq = seq;
    in.ack = ack;
    in.tsval = tsval;
    in.ttl = ttl;
    in.ts_ok = ts_ok ? 1u : 0u;
    in.md5 = md5 ? 1u : 0u;
    if (md5b != NULL) { memcpy(in.md5_bytes, md5b, 16); }
    in.payload = payload;
    in.payload_len = payload_len;
    return in;
}

static void __attribute__((noinline)) test_frame_golden(void) {
    uint8_t *out = g_frame_out;
    uint8_t *ref = g_frame_ref;
    uint8_t s1[4] = {192, 0, 2, 10};
    uint8_t d1[4] = {198, 51, 100, 20};
    d2_raw_frame_in_t in = frame_in_make(s1, d1, 12345, 8443, 0x01020304u, 0x0a0b0c0du, 0u, 57,
                                         false, false, NULL, (const uint8_t *)"abc", 3);
    size_t n = d2_ipv4_tcp_frame(&in, out, sizeof g_frame_out);
    check("golden plain: length 43", 43, (long)n);
    check_golden_hex("golden plain: exact bytes", GOLDEN_PLAIN, out, n);
    check("golden plain: independent checksums", 1, ref_checksums_valid(out, n));
    uint8_t ipcopy[20];
    memcpy(ipcopy, out, 20);
    ipcopy[10] = 0;
    ipcopy[11] = 0;
    check("golden plain: ip csum helper equals reference",
          (long)d2_raw_ipv4_checksum(ipcopy, 20),
          (long)(((uint16_t)out[10] << 8) | out[11]));
    uint8_t tcpcopy[128];
    memcpy(tcpcopy, out + 20, n - 20);
    tcpcopy[16] = 0;
    tcpcopy[17] = 0;
    check("golden plain: tcp csum helper equals reference",
          (long)d2_raw_tcp_checksum(s1, d1, tcpcopy, n - 20),
          (long)(((uint16_t)out[36] << 8) | out[37]));
    check("golden plain: helper over valid header folds to zero", 0,
          (long)d2_raw_ipv4_checksum(out, 20));
    check("golden plain: tcp helper over valid segment folds to zero", 0,
          (long)d2_raw_tcp_checksum(s1, d1, out + 20, n - 20));

    uint8_t s2[4] = {10, 0, 0, 1};
    uint8_t d2[4] = {10, 0, 0, 2};
    in = frame_in_make(s2, d2, 40000, 443, 0x01020304u, 0x0a0b0c0du, 0xffffff00u, 7, true, false,
                       NULL, (const uint8_t *)"hello", 5);
    n = d2_ipv4_tcp_frame(&in, out, sizeof g_frame_out);
    check("golden ts: length 57", 57, (long)n);
    check_golden_hex("golden ts: exact bytes", GOLDEN_TS, out, n);
    check("golden ts: independent checksums", 1, ref_checksums_valid(out, n));
    check("golden ts: ts option bytes", 0x0101080a, ref_rd32(out + 40));
    check("golden ts: tsval", 0xffffff00u, (long)ref_rd32(out + 44));
    check("golden ts: tsecr zero", 0, (long)ref_rd32(out + 48));
    check("golden ts: data offset words", 8, out[32] >> 4);
    check("golden ts: ttl", 7, out[8]);
    check("golden ts: flags PSH|ACK", 0x18, out[33]);
    check("golden ts: window 502", 502, (int)(((uint16_t)out[34] << 8) | out[35]));
    check("golden ts: df set", 0x4000, (int)(((uint16_t)out[6] << 8) | out[7]));
    check("golden ts: ip id zero", 0, (int)(((uint16_t)out[4] << 8) | out[5]));
    check("golden ts: version/ihl", 0x45, out[0]);
    check("golden ts: protocol tcp", 6, out[9]);

    uint8_t s3[4] = {203, 0, 113, 9};
    uint8_t d3[4] = {203, 0, 113, 10};
    uint8_t md5a[16], md5b[16];
    for (int i = 0; i < 16; i++) {
        md5a[i] = (uint8_t)i;
        md5b[i] = (uint8_t)(0xff - i);
    }
    uint8_t ff = 0xff;
    in = frame_in_make(s3, d3, 1, 65535, 0xaabbccddu, 0x11223344u, 0u, 255, false, true, md5a, &ff, 1);
    n = d2_ipv4_tcp_frame(&in, out, sizeof g_frame_out);
    check("golden md5: length 61", 61, (long)n);
    check_golden_hex("golden md5: exact bytes", GOLDEN_MD5, out, n);
    check("golden md5: independent checksums", 1, ref_checksums_valid(out, n));
    check("golden md5: data offset words", 10, out[32] >> 4);
    check("golden md5: option kind 19", 19, out[40]);
    check("golden md5: option len 18", 18, out[41]);
    check("golden md5: option bytes injected", 0, memcmp(out + 42, md5a, 16));
    check("golden md5: NOP pad", 0x0101, (int)(((uint16_t)out[58] << 8) | out[59]));
    check("golden md5: payload byte", 0xff, out[60]);

    uint8_t s4[4] = {172, 16, 0, 1};
    uint8_t d4[4] = {172, 16, 0, 2};
    uint8_t pl4[64];
    for (int i = 0; i < 64; i++) { pl4[i] = (uint8_t)i; }
    for (int i = 0; i < 16; i++) { md5b[i] = (uint8_t)(0x10 + i); }
    in = frame_in_make(s4, d4, 5555, 80, 0x12345678u, 0x9abcdef0u, 0x0badf00du, 64, true, true, md5b,
                       pl4, 64);
    n = d2_ipv4_tcp_frame(&in, out, sizeof g_frame_out);
    check("golden ts+md5: length 136", 136, (long)n);
    check_golden_hex("golden ts+md5: exact bytes", GOLDEN_TS_MD5, out, n);
    check("golden ts+md5: independent checksums", 1, ref_checksums_valid(out, n));
    check("golden ts+md5: data offset words", 13, out[32] >> 4);
    check("golden ts+md5: tsval", 0x0badf00du, (long)ref_rd32(out + 44));
    check("golden ts+md5: md5 kind at 52", 19, out[52]);
    check("golden ts+md5: md5 len at 53", 18, out[53]);

    in = frame_in_make(s2, d2, 40000, 443, 5u, 0x0a0b0c0du, 1000u, 64, true, false, NULL, NULL, 0);
    n = d2_ipv4_tcp_frame(&in, out, sizeof g_frame_out);
    check("golden zero payload: length 52", 52, (long)n);
    check_golden_hex("golden zero payload: exact bytes", GOLDEN_ZERO_PAYLOAD, out, n);
    check("golden zero payload: independent checksums", 1, ref_checksums_valid(out, n));

    /* Frame input with equal fields to the planned fake frame vector. */
    uint8_t s6[4] = {10, 1, 2, 3};
    uint8_t d6[4] = {10, 4, 5, 6};
    for (int i = 0; i < 16; i++) { md5a[i] = (uint8_t)i; }
    in = frame_in_make(s6, d6, 40001, 443, 0xffffffebu, 0x11223344u, 0u, 64, true, true, md5a,
                       (const uint8_t *)"abc", 3);
    n = d2_ipv4_tcp_frame(&in, out, sizeof g_frame_out);
    check("golden plan frame input: length 75", 75, (long)n);
    check_golden_hex("golden plan frame input: exact bytes", GOLDEN_PLAN_FRAME, out, n);

    /* Independent reference builder matches across a deterministic sweep. */
    static uint8_t sweep_payload[D2_RAW_MAX_FRAME_DATA];
    uint32_t lcg = 0x1234567u;
    int sweep_ok = 1;
    int checksum_ok = 1;
    for (int c = 0; c < 96 && sweep_ok; c++) {
        lcg = lcg * 1664525u + 1013904223u;
        uint32_t len = (c == 0) ? 0u : (c == 1) ? 1u : (c == 2) ? 1120u : (lcg % 300u);
        for (uint32_t i = 0; i < len; i++) {
            lcg = lcg * 1664525u + 1013904223u;
            sweep_payload[i] = (uint8_t)(lcg >> 24);
        }
        uint8_t sa[4], da[4];
        for (int i = 0; i < 4; i++) {
            lcg = lcg * 1664525u + 1013904223u;
            sa[i] = (uint8_t)(lcg >> 16);
            lcg = lcg * 1664525u + 1013904223u;
            da[i] = (uint8_t)(lcg >> 8);
        }
        bool ts_ok = (c % 3) != 0;
        bool md5 = (c % 4) == 0;
        uint8_t mb[16];
        for (int i = 0; i < 16; i++) {
            lcg = lcg * 1664525u + 1013904223u;
            mb[i] = (uint8_t)(lcg >> 24);
        }
        uint8_t ttl = (uint8_t)(1u + (uint32_t)(c % 255));
        in = frame_in_make(sa, da, (uint16_t)(1u + (uint32_t)c * 777u), (uint16_t)(65535u - (unsigned)c * 13u),
                           (uint32_t)lcg ^ 0xffff0000u, lcg * 3u, lcg ^ 0x5a5a5a5au, ttl, ts_ok, md5,
                           mb, (len > 0) ? sweep_payload : NULL, len);
        size_t a = d2_ipv4_tcp_frame(&in, out, sizeof g_frame_out);
        size_t b = ref_frame(&in, ref);
        if (a == 0 || b != a || memcmp(out, ref, a) != 0) { sweep_ok = 0; }
        if (!ref_checksums_valid(out, a)) { checksum_ok = 0; }
    }
    check_ok("frame sweep: matches independent reference (96 cases)", sweep_ok);
    check_ok("frame sweep: all checksums verify independently", checksum_ok);
}

static void __attribute__((noinline)) test_frame_edges(void) {
    uint8_t s[4] = {10, 0, 0, 1};
    uint8_t d[4] = {10, 0, 0, 2};
    uint8_t *out = g_frame_out;
    uint8_t *ref = g_frame_ref;
    static uint8_t big[D2_RAW_MAX_FRAME_DATA];
    for (size_t i = 0; i < sizeof big; i++) { big[i] = (uint8_t)(i * 31u + 7u); }
    d2_raw_frame_in_t in = frame_in_make(s, d, 40000, 443, 0xfffffff0u, 0x11223344u, 0xffffffffu,
                                         64, true, true, big, big, D2_RAW_MAX_FRAME_DATA);
    memset(&in.md5_bytes, 0x5a, 16);
    size_t n = d2_ipv4_tcp_frame(&in, out, sizeof g_frame_out);
    check("max frame: length 1192", D2_RAW_FRAME_MAX, (long)n);
    check("max frame: checksums valid", 1, ref_checksums_valid(out, n));
    size_t ref_len = ref_frame(&in, ref);
    check("max frame: matches reference", 1, ref_len == n && memcmp(out, ref, n) == 0);
    check("max frame: fits pmtu 1280 with both options", 1, n <= 1280);
    check("max frame: cap one short rejected", 0, (long)d2_ipv4_tcp_frame(&in, out, n - 1));
    check("max frame: cap exact accepted", (long)n, (long)d2_ipv4_tcp_frame(&in, out, n));

    in.payload_len = D2_RAW_MAX_FRAME_DATA + 1u;
    check("frame: payload > 1120 rejected", 0, (long)d2_ipv4_tcp_frame(&in, out, sizeof g_frame_out));
    in.payload_len = 3;
    in.ttl = 0;
    check("frame: ttl 0 rejected", 0, (long)d2_ipv4_tcp_frame(&in, out, sizeof g_frame_out));
    in.ttl = 1;
    check("frame: ttl 1 accepted", 1, d2_ipv4_tcp_frame(&in, out, sizeof g_frame_out) > 0);
    check("frame: null in rejected", 0, (long)d2_ipv4_tcp_frame(NULL, out, sizeof g_frame_out));
    check("frame: null out rejected", 0, (long)d2_ipv4_tcp_frame(&in, NULL, sizeof g_frame_out));
    check("frame: cap 0 rejected", 0, (long)d2_ipv4_tcp_frame(&in, out, 0));

    /* NULL payload with non-zero length encodes zero bytes. */
    in = frame_in_make(s, d, 1234, 80, 1, 2, 3, 64, false, false, NULL, NULL, 16);
    n = d2_ipv4_tcp_frame(&in, out, sizeof g_frame_out);
    check("frame: null payload zero fill length", 56, (long)n);
    int all_zero = 1;
    for (int i = 0; i < 16; i++) { if (out[40 + i] != 0) { all_zero = 0; } }
    check_ok("frame: null payload encodes zeros", all_zero);
    ref_len = ref_frame(&in, ref);
    check("frame: null payload matches reference", 1, ref_len == n && memcmp(out, ref, n) == 0);
    in.payload_len = 0;
    check("frame: zero payload length 40", 40, (long)d2_ipv4_tcp_frame(&in, out, sizeof g_frame_out));

    /* seq/ack explicit endian write */
    in = frame_in_make(s, d, 0x0102, 0x0304, 0x11223344u, 0x55667788u, 0, 64, false, false, NULL, NULL, 0);
    n = d2_ipv4_tcp_frame(&in, out, sizeof g_frame_out);
    check("frame: dport big endian high", 0x03, out[22]);
    check("frame: dport big endian low", 0x04, out[23]);
    check("frame: seq big endian", 0x11, out[24]);
    check("frame: ack last byte", 0x88, out[31]);
    check_ok("frame: checksums for port/seq edge", ref_checksums_valid(out, n));
}

/* ------------------------------------------------------------------------- */
/* Route attribute inheritance tests                                         */
/* ------------------------------------------------------------------------- */

static void __attribute__((noinline)) test_attrs(void) {
    d2_raw_ops_t ops = fr_ops();
    d2_raw_attrs_t a;
    char why[128];

    /* Success with mark, bind device, TTL, PMTU and timestamps. */
    fr_reset();
    fr.mark_val = 7;
    strcpy(fr.binddev_val, "eth0");
    fr.ttl_val = 57;
    fr.tcpinfo_options = TCPI_OPT_TIMESTAMPS;
    fr.tcpinfo_pmtu = 1400;
    fr.ts_val = 12345;
    memset(&a, 0xAA, sizeof a);
    check("attrs success: rc", D2_RAW_ATTR_OK, d2_raw_attrs_read(&ops, FR_TCP_FD, &a, why, sizeof why));
    check("attrs success: src", 0, memcmp(a.src, "\x0a\x00\x00\x01", 4));
    check("attrs success: dst", 0, memcmp(a.dst, "\x0a\x00\x00\x02", 4));
    check("attrs success: sport host order", 40000, a.sport);
    check("attrs success: dport host order", 443, a.dport);
    check("attrs success: has_mark", 1, a.has_mark ? 1 : 0);
    check("attrs success: mark value", 7, (long)a.mark);
    check("attrs success: has_bind_dev", 1, a.has_bind_dev ? 1 : 0);
    check_str("attrs success: bind_dev", "eth0", a.bind_dev);
    check("attrs success: ttl", 57, a.ttl);
    check("attrs success: ts_ok", 1, a.ts_ok);
    check("attrs success: tsval", 12345, (long)a.tsval);
    check("attrs success: pmtu", 1400, (long)a.pmtu);
    check("attrs success: options byte", TCPI_OPT_TIMESTAMPS, a.tcpi_options);
    /* Frozen getsockopt order: getsockname, getpeername, SO_MARK,
     * SO_BINDTODEVICE, IP_TTL, TCP_INFO, TCP_TIMESTAMP. */
    int order_ok = fr.log_count == 7;
    if (order_ok) {
        order_ok = fr.log[0].kind == FR_K_GETSOCKNAME && fr.log[1].kind == FR_K_GETPEERNAME;
        order_ok = order_ok && fr.log[2].kind == FR_K_GETSOCKOPT && fr.log[2].opt == SO_MARK;
        order_ok = order_ok && fr.log[3].opt == SO_BINDTODEVICE;
        order_ok = order_ok && fr.log[4].opt == IP_TTL;
        order_ok = order_ok && fr.log[5].opt == TCP_INFO;
        order_ok = order_ok && fr.log[6].opt == TCP_TIMESTAMP;
    }
    check_ok("attrs success: exact read-only call order, no mutation", order_ok);
    check("attrs success: no setsockopt/socket calls", 0, fr_count_kind(FR_K_SETSOCKOPT) + fr_count_kind(FR_K_SOCKET));

    /* No mark/device, no timestamps. */
    fr_reset();
    fr.ttl_val = 64;
    fr.tcpinfo_options = 0;
    fr.tcpinfo_pmtu = 0;
    check("attrs no-ts: rc", D2_RAW_ATTR_OK, d2_raw_attrs_read(&ops, FR_TCP_FD, &a, why, sizeof why));
    check("attrs no-ts: no mark", 0, a.has_mark ? 1 : 0);
    check("attrs no-ts: no bind dev", 0, a.has_bind_dev ? 1 : 0);
    check("attrs no-ts: ts_ok false", 0, a.ts_ok);
    check("attrs no-ts: tsval 0", 0, (long)a.tsval);
    check("attrs no-ts: pmtu 0 preserved", 0, (long)a.pmtu);
    check("attrs no-ts: 4 getsockopt calls without TCP_TIMESTAMP", 4,
          fr_count_kind(FR_K_GETSOCKOPT));
    check("attrs no-ts: call count 6", 6, fr.log_count);

    /* Old-kernel short TCP_INFO: options covered, pmtu tail missing. */
    fr_reset();
    fr.ttl_val = 64;
    fr.tcpinfo_options = TCPI_OPT_TIMESTAMPS;
    fr.tcpinfo_pmtu = 1400;
    fr.tcpinfo_return_len = 6;
    fr.ts_val = 99;
    check("attrs short tcp_info(6): rc ok", D2_RAW_ATTR_OK, d2_raw_attrs_read(&ops, FR_TCP_FD, &a, why, sizeof why));
    check("attrs short tcp_info(6): ts_ok", 1, a.ts_ok);
    check("attrs short tcp_info(6): pmtu defaults to 0", 0, (long)a.pmtu);
    check("attrs short tcp_info(6): tsval read", 99, (long)a.tsval);

    fr_reset();
    fr.ttl_val = 64;
    fr.tcpinfo_options = 0;
    fr.tcpinfo_return_len = 12;
    check("attrs short tcp_info(12): rc ok", D2_RAW_ATTR_OK, d2_raw_attrs_read(&ops, FR_TCP_FD, &a, why, sizeof why));
    check("attrs short tcp_info(12): pmtu 0", 0, (long)a.pmtu);

    fr_reset();
    fr.ttl_val = 64;
    fr.tcpinfo_return_len = 5;
    check("attrs tcp_info(5): rejected", D2_RAW_ATTR_ERR_TCP_INFO,
          d2_raw_attrs_read(&ops, FR_TCP_FD, &a, why, sizeof why));
    check("attrs tcp_info(5): output zeroed", 0, (long)a.sport | (long)a.dport | (long)a.ttl);

    /* Failure paths. */
    fr_reset();
    fr.fail_getsockname = true;
    check("attrs: getsockname fail", D2_RAW_ATTR_ERR_IO, d2_raw_attrs_read(&ops, FR_TCP_FD, &a, why, sizeof why));
    fr_reset();
    fr.fail_getpeername = true;
    check("attrs: getpeername fail", D2_RAW_ATTR_ERR_IO, d2_raw_attrs_read(&ops, FR_TCP_FD, &a, why, sizeof why));
    fr_reset();
    fr.local_family = AF_INET6;
    check("attrs: local IPv6 refused", D2_RAW_ATTR_ERR_FAMILY, d2_raw_attrs_read(&ops, FR_TCP_FD, &a, why, sizeof why));
    check("attrs: local IPv6 stops before peer/mark", 1, fr.log_count == 1);
    fr_reset();
    fr.peer_family = AF_INET6;
    check("attrs: peer IPv6 refused", D2_RAW_ATTR_ERR_FAMILY, d2_raw_attrs_read(&ops, FR_TCP_FD, &a, why, sizeof why));
    fr_reset();
    fr.peer_family = 0;
    check("attrs: peer AF_UNSPEC refused", D2_RAW_ATTR_ERR_FAMILY, d2_raw_attrs_read(&ops, FR_TCP_FD, &a, why, sizeof why));
    fr_reset();
    fr.short_local_len = true;
    check("attrs: short sockaddr refused", D2_RAW_ATTR_ERR_FAMILY, d2_raw_attrs_read(&ops, FR_TCP_FD, &a, why, sizeof why));
    fr_reset();
    fr.local_port = 0;
    check("attrs: zero local port refused", D2_RAW_ATTR_ERR_ADDR, d2_raw_attrs_read(&ops, FR_TCP_FD, &a, why, sizeof why));
    fr_reset();
    fr.peer_port = 0;
    check("attrs: zero peer port refused", D2_RAW_ATTR_ERR_ADDR, d2_raw_attrs_read(&ops, FR_TCP_FD, &a, why, sizeof why));
    fr_reset();
    fr.fail_mark_get = true;
    check("attrs: SO_MARK unreadable refused", D2_RAW_ATTR_ERR_MARK, d2_raw_attrs_read(&ops, FR_TCP_FD, &a, why, sizeof why));
    fr_reset();
    fr.fail_binddev_get = true;
    check("attrs: SO_BINDTODEVICE unreadable refused", D2_RAW_ATTR_ERR_BINDDEV, d2_raw_attrs_read(&ops, FR_TCP_FD, &a, why, sizeof why));
    fr_reset();
    fr.fail_ttl_get = true;
    check("attrs: IP_TTL unreadable refused", D2_RAW_ATTR_ERR_TTL, d2_raw_attrs_read(&ops, FR_TCP_FD, &a, why, sizeof why));
    fr_reset();
    fr.ttl_val = 0;
    check("attrs: IP_TTL 0 refused", D2_RAW_ATTR_ERR_TTL, d2_raw_attrs_read(&ops, FR_TCP_FD, &a, why, sizeof why));
    fr_reset();
    fr.ttl_val = 256;
    check("attrs: IP_TTL 256 refused", D2_RAW_ATTR_ERR_TTL, d2_raw_attrs_read(&ops, FR_TCP_FD, &a, why, sizeof why));
    fr_reset();
    fr.ttl_len = 2;
    check("attrs: short IP_TTL refused", D2_RAW_ATTR_ERR_TTL, d2_raw_attrs_read(&ops, FR_TCP_FD, &a, why, sizeof why));
    fr_reset();
    fr.fail_tcpinfo_get = true;
    check("attrs: TCP_INFO fail refused", D2_RAW_ATTR_ERR_TCP_INFO, d2_raw_attrs_read(&ops, FR_TCP_FD, &a, why, sizeof why));
    fr_reset();
    fr.tcpinfo_options = TCPI_OPT_TIMESTAMPS;
    fr.fail_ts_get = true;
    check("attrs: TCP_TIMESTAMP fail refused", D2_RAW_ATTR_ERR_TS, d2_raw_attrs_read(&ops, FR_TCP_FD, &a, why, sizeof why));
    fr_reset();
    fr.tcpinfo_options = TCPI_OPT_TIMESTAMPS;
    fr.ts_len = 2;
    check("attrs: short TCP_TIMESTAMP refused", D2_RAW_ATTR_ERR_TS, d2_raw_attrs_read(&ops, FR_TCP_FD, &a, why, sizeof why));

    /* Invalid arguments. */
    fr_reset();
    check("attrs: invalid fd", D2_RAW_ATTR_ERR_INVAL, d2_raw_attrs_read(&ops, -1, &a, why, sizeof why));
    check("attrs: null out", D2_RAW_ATTR_ERR_INVAL, d2_raw_attrs_read(&ops, FR_TCP_FD, NULL, why, sizeof why));
    d2_raw_ops_t partial = ops;
    partial.getsockopt = NULL;
    check("attrs: missing ops callback", D2_RAW_ATTR_ERR_INVAL, d2_raw_attrs_read(&partial, FR_TCP_FD, &a, why, sizeof why));
    check("attrs: zero syscalls on invalid", 0, fr.log_count);
    check_str("attrs: status name mark", "mark", d2_raw_attr_status_name(D2_RAW_ATTR_ERR_MARK));
    check_str("attrs: status name ts", "timestamp", d2_raw_attr_status_name(D2_RAW_ATTR_ERR_TS));

    /* Address bytes are wire-order independent of host endian: 192.168.1.2 etc. */
    fr_reset();
    uint8_t lip[4] = {192, 168, 1, 2};
    uint8_t pip[4] = {203, 0, 113, 254};
    memcpy(fr.local_ip, lip, 4);
    memcpy(fr.peer_ip, pip, 4);
    fr.local_port = 54321;
    fr.peer_port = 8443;
    check("attrs endian: rc", D2_RAW_ATTR_OK, d2_raw_attrs_read(&ops, FR_TCP_FD, &a, why, sizeof why));
    check("attrs endian: src bytes", 0, memcmp(a.src, lip, 4));
    check("attrs endian: dst bytes", 0, memcmp(a.dst, pip, 4));
    check("attrs endian: sport", 54321, a.sport);
    check("attrs endian: dport", 8443, a.dport);
}

static void __attribute__((noinline)) test_peer_check(void) {
    d2_raw_ops_t ops = fr_ops();
    int err = 0;
    fr_reset();
    fr.recv_rc = -1;
    fr.recv_errno = EAGAIN;
    check("peer: EAGAIN is NONE", D2_RAW_PEER_NONE, d2_raw_peer_check(&ops, FR_TCP_FD, &err));
    check("peer: peek+dontwait flags", MSG_PEEK | MSG_DONTWAIT, fr.recv_flags);
    fr_reset();
    fr.recv_rc = 1;
    check("peer: data", D2_RAW_PEER_DATA, d2_raw_peer_check(&ops, FR_TCP_FD, &err));
    fr_reset();
    fr.recv_rc = 0;
    check("peer: EOF", D2_RAW_PEER_EOF, d2_raw_peer_check(&ops, FR_TCP_FD, &err));
    fr_reset();
    fr.recv_rc = -1;
    fr.recv_errno = ECONNRESET;
    check("peer: error", D2_RAW_PEER_ERR, d2_raw_peer_check(&ops, FR_TCP_FD, &err));
    check("peer: errno reported", ECONNRESET, err);
    check("peer: invalid fd", D2_RAW_PEER_INVAL, d2_raw_peer_check(&ops, -1, &err));
    check_str("peer: status name data", "data", d2_raw_peer_status_name(D2_RAW_PEER_DATA));
    d2_raw_tuple_t tp;
    memset(&tp, 0, sizeof tp);
    d2_raw_attrs_t attrs;
    memset(&attrs, 0, sizeof attrs);
    memcpy(attrs.src, "\x0a\x01\x02\x03", 4);
    memcpy(attrs.dst, "\x0a\x04\x05\x06", 4);
    attrs.sport = 40001;
    attrs.dport = 443;
    attrs.ttl = 64;
    attrs.ts_ok = 1;
    attrs.tsval = 1000;
    d2_raw_tuple_from_attrs(&attrs, 10, 20, &tp);
    check("tuple: src", 0, memcmp(tp.src, attrs.src, 4));
    check("tuple: dst", 0, memcmp(tp.dst, attrs.dst, 4));
    check("tuple: ports", 40001 + 443, tp.sport + tp.dport);
    check("tuple: seq snapshots", 10 + 20, (long)(tp.snd_nxt + tp.rcv_nxt));
    check("tuple: ts", 1000, (long)tp.tsval);
    check("tuple: ts_ok/ttl", 1 + 64, tp.ts_ok + tp.ttl);
}

/* ------------------------------------------------------------------------- */
/* Raw socket + fd quota tests                                               */
/* ------------------------------------------------------------------------- */

static void __attribute__((noinline)) test_raw_sock(void) {
    d2_raw_ops_t ops = fr_ops();
    d2_lease_ledger_t ledger;
    d2_raw_attrs_t attrs;
    d2_raw_sock_t sock;
    char why[128];

    d2_lease_ledger_init(&ledger);
    memset(&attrs, 0, sizeof attrs);
    attrs.ttl = 64;
    attrs.sport = 40000;
    attrs.dport = 443;
    attrs.has_mark = true;
    attrs.mark = 7;
    attrs.has_bind_dev = true;
    strcpy(attrs.bind_dev, "eth0");

    fr_reset();
    check("sock open: ok", D2_RAW_SOCK_OK, d2_raw_sock_open(&ops, &attrs, &ledger, &sock, why, sizeof why));
    check("sock open: fd stored", 1, d2_raw_sock_is_open(&sock) && sock.fd == 200);
    check("sock open: domain AF_INET", AF_INET, fr.last_socket_domain);
    check("sock open: SOCK_RAW bit", SOCK_RAW, fr.last_socket_type & SOCK_RAW);
    check("sock open: protocol IPPROTO_TCP", IPPROTO_TCP, fr.last_socket_protocol);
    check("sock open: ledger fd used", 1, ledger.fds_used);
    check("sock open: token active", 1, sock.token_active ? 1 : 0);
    /* Application order: IP_HDRINCL, SO_MARK, SO_BINDTODEVICE. */
    check("sock open: 3 setsockopt calls", 3, fr_count_kind(FR_K_SETSOCKOPT));
    int i_hdr = fr_index_of_kind(FR_K_SETSOCKOPT, 0);
    int i_mark = fr_index_of_kind(FR_K_SETSOCKOPT, 1);
    int i_dev = fr_index_of_kind(FR_K_SETSOCKOPT, 2);
    check("sock open: IP_HDRINCL args", IPPROTO_IP * 100000 + IP_HDRINCL * 10 + 1,
          fr.log[i_hdr].level * 100000 + fr.log[i_hdr].opt * 10 + fr.log[i_hdr].val / 1);
    check("sock open: SO_MARK value 7", 7, fr.log[i_mark].val);
    check("sock open: SO_MARK level", SOL_SOCKET, fr.log[i_mark].level);
    check("sock open: SO_BINDTODEVICE name len 5", 5, fr.log[i_dev].len);
    check("sock open: SO_BINDTODEVICE level", SOL_SOCKET, fr.log[i_dev].level);

    check("sock close: returns 1 first time", 1, d2_raw_sock_close(&ops, &sock));
    check("sock close: fd closed once", 1, fr.close_calls_total == 1 && fr.close_by_fd[200] == 1);
    check("sock close: token released", 0, ledger.fds_used);
    check("sock close: closed fd marked -1", -1, sock.fd);
    check("sock close: second call returns 0", 0, d2_raw_sock_close(&ops, &sock));
    check("sock close: no double close/release", 1,
          fr.close_calls_total == 1 && !fr.double_close && ledger.fd_release_rejects == 0);

    /* No mark/bind: only IP_HDRINCL applied. */
    fr_reset();
    memset(&attrs, 0, sizeof attrs);
    attrs.ttl = 60;
    attrs.sport = 1234;
    attrs.dport = 80;
    check("sock open plain: ok", D2_RAW_SOCK_OK, d2_raw_sock_open(&ops, &attrs, &ledger, &sock, why, sizeof why));
    check("sock open plain: 1 setsockopt", 1, fr_count_kind(FR_K_SETSOCKOPT));
    check("sock open plain: closed", 1, d2_raw_sock_close(&ops, &sock) == 1);
    check("sock open plain: ledger zero", 0, ledger.fds_used);

    /* Failure injection: every failure closes the fd (if created) and releases the token. */
    struct {
        const char *name;
        enum d2_raw_sock_status want;
        bool fail_socket;
        bool fail_hdrincl;
        bool fail_mark;
        bool fail_dev;
    } fails[] = {
        {"socket fails", D2_RAW_SOCK_ERR_SOCKET, true, false, false, false},
        {"IP_HDRINCL fails", D2_RAW_SOCK_ERR_HDRINCL, false, true, false, false},
        {"SO_MARK fails", D2_RAW_SOCK_ERR_MARK, false, false, true, false},
        {"SO_BINDTODEVICE fails", D2_RAW_SOCK_ERR_BINDDEV, false, false, false, true},
    };
    for (size_t i = 0; i < sizeof fails / sizeof fails[0]; i++) {
        fr_reset();
        d2_lease_ledger_init(&ledger);
        memset(&attrs, 0, sizeof attrs);
        attrs.ttl = 64;
        attrs.sport = 40000;
        attrs.dport = 443;
        attrs.has_mark = true;
        attrs.mark = 5;
        attrs.has_bind_dev = true;
        strcpy(attrs.bind_dev, "eth0");
        fr.fail_socket = fails[i].fail_socket;
        fr.fail_hdrincl = fails[i].fail_hdrincl;
        fr.fail_sock_mark = fails[i].fail_mark;
        fr.fail_sock_binddev = fails[i].fail_dev;
        check("sock fail: expected status", fails[i].want,
              d2_raw_sock_open(&ops, &attrs, &ledger, &sock, why, sizeof why));
        char w[128];
        snprintf(w, sizeof w, "sock fail (%s): out closed, token released", fails[i].name);
        check_ok(w, !d2_raw_sock_is_open(&sock) && !sock.token_active && ledger.fds_used == 0);
        snprintf(w, sizeof w, "sock fail (%s): fd closed exactly once if created", fails[i].name);
        check_ok(w, fails[i].fail_socket ? (fr.close_calls_total == 0)
                                          : (fr.close_calls_total == 1 && !fr.double_close));
    }

    /* FD quota: 8 open, 9th refused before socket(), close one, reacquire. */
    fr_reset();
    d2_lease_ledger_init(&ledger);
    memset(&attrs, 0, sizeof attrs);
    attrs.ttl = 64;
    attrs.sport = 40000;
    attrs.dport = 443;
    d2_raw_sock_t socks[D2_RAW_FDS + 1];
    int all_ok = 1;
    for (unsigned i = 0; i < D2_RAW_FDS; i++) {
        if (d2_raw_sock_open(&ops, &attrs, &ledger, &socks[i], why, sizeof why) != D2_RAW_SOCK_OK) {
            all_ok = 0;
        }
    }
    check_ok("fd quota: 8 raw sockets open", all_ok && ledger.fds_used == D2_RAW_FDS);
    int sockets_before = fr.socket_calls;
    check("fd quota: 9th open returns LIMIT", D2_RAW_SOCK_ERR_LIMIT,
          d2_raw_sock_open(&ops, &attrs, &ledger, &socks[D2_RAW_FDS], why, sizeof why));
    check("fd quota: 9th makes no socket() call", sockets_before, fr.socket_calls);
    check("fd quota: 9th leaves ledger at 8", D2_RAW_FDS, ledger.fds_used);
    check("fd quota: 9th failure counted", 1, ledger.fd_acquire_failures);
    check("fd quota: close one", 1, d2_raw_sock_close(&ops, &socks[3]) == 1);
    check("fd quota: ledger at 7", D2_RAW_FDS - 1, ledger.fds_used);
    check("fd quota: reacquire succeeds", D2_RAW_SOCK_OK,
          d2_raw_sock_open(&ops, &attrs, &ledger, &socks[D2_RAW_FDS], why, sizeof why));
    check("fd quota: ledger at 8 again", D2_RAW_FDS, ledger.fds_used);
    for (unsigned i = 0; i < D2_RAW_FDS; i++) {
        if (i != 3) { check_ok("fd quota: close temp sock", d2_raw_sock_close(&ops, &socks[i]) == 1); }
    }
    check_ok("fd quota: close last", d2_raw_sock_close(&ops, &socks[D2_RAW_FDS]) == 1);
    check("fd quota: ledger zero", 0, ledger.fds_used);
    check("fd quota: no double closes", 0, fr.double_close ? 1 : 0);
    check("fd quota: every created fd closed once", D2_RAW_FDS + 1, fr.close_calls_total);
    check("fd quota: acquire/release exact", 1,
          ledger.fd_acquires == D2_RAW_FDS + 1 && ledger.fd_releases == D2_RAW_FDS + 1 &&
                  ledger.fd_release_rejects == 0);

    /* Invalid arguments. */
    fr_reset();
    d2_lease_ledger_init(&ledger);
    check("sock open invalid: null ops", D2_RAW_SOCK_ERR_INVAL,
          d2_raw_sock_open(NULL, &attrs, &ledger, &sock, why, sizeof why));
    check("sock open invalid: null attrs", D2_RAW_SOCK_ERR_INVAL,
          d2_raw_sock_open(&ops, NULL, &ledger, &sock, why, sizeof why));
    check("sock open invalid: null ledger", D2_RAW_SOCK_ERR_INVAL,
          d2_raw_sock_open(&ops, &attrs, NULL, &sock, why, sizeof why));
    check("sock open invalid: null out", D2_RAW_SOCK_ERR_INVAL,
          d2_raw_sock_open(&ops, &attrs, &ledger, NULL, why, sizeof why));
    d2_raw_attrs_t bad = attrs;
    bad.ttl = 0;
    check("sock open invalid: ttl 0", D2_RAW_SOCK_ERR_INVAL,
          d2_raw_sock_open(&ops, &bad, &ledger, &sock, why, sizeof why));
    check("sock open invalid: no syscalls", 0, fr.log_count);
    check("sock close null returns -1", -1, d2_raw_sock_close(&ops, NULL));
    check("sock is_open null false", 0, d2_raw_sock_is_open(NULL) ? 1 : 0);
    check_str("sock status name limit", "limit", d2_raw_sock_status_name(D2_RAW_SOCK_ERR_LIMIT));
    check_str("sock status name hdrincl", "hdrincl", d2_raw_sock_status_name(D2_RAW_SOCK_ERR_HDRINCL));
}

/* ------------------------------------------------------------------------- */
/* Plan builder tests                                                        */
/* ------------------------------------------------------------------------- */

static uint16_t be16_at(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

/* Verifies one built plan frame against independent expectations. */
static int __attribute__((noinline)) plan_frame_selfcheck(const d2_raw_plan_t *plan, uint32_t idx,
                                const d2_raw_tuple_t *tp, const uint8_t *input,
                                size_t input_len, const firc_d2_ir_t *ir, const uint8_t *md5,
                                char *why, size_t cap) {
    const d2_raw_frame_t *f = &plan->frames[idx];
    uint8_t frame[D2_RAW_FRAME_MAX];
    size_t n = d2_raw_plan_frame(plan, idx, tp, input, input_len, ir, md5, frame, sizeof frame);
    size_t optlen = (tp->ts_ok ? 12u : 0u) + ((f->flags & D2_RAW_FRAME_FLAG_MD5) ? 20u : 0u);
    if (n != 40u + optlen + f->len) { snprintf(why, cap, "f%u len %zu", idx, n); return 0; }
    if (!ref_checksums_valid(frame, n)) { snprintf(why, cap, "f%u checksum", idx); return 0; }
    if (ref_rd32(frame + 24) != tp->snd_nxt + f->seq_off) {
        snprintf(why, cap, "f%u seq", idx);
        return 0;
    }
    if (ref_rd32(frame + 28) != tp->rcv_nxt) { snprintf(why, cap, "f%u ack", idx); return 0; }
    if (frame[8] != tp->ttl || frame[9] != 6 || frame[0] != 0x45) {
        snprintf(why, cap, "f%u ip", idx);
        return 0;
    }
    if (be16_at(frame + 6) != 0x4000u || be16_at(frame + 4) != 0) {
        snprintf(why, cap, "f%u df/id", idx);
        return 0;
    }
    if (be16_at(frame + 2) != (uint16_t)n) { snprintf(why, cap, "f%u total", idx); return 0; }
    if (frame[33] != 0x18 || be16_at(frame + 34) != 502 || be16_at(frame + 38) != 0) {
        snprintf(why, cap, "f%u tcp flags/window", idx);
        return 0;
    }
    if (frame[32] != (uint8_t)(((20u + optlen) / 4u) << 4)) {
        snprintf(why, cap, "f%u data offset", idx);
        return 0;
    }
    size_t at = 40u;
    if (tp->ts_ok) {
        if (frame[40] != 1 || frame[41] != 1 || frame[42] != 8 || frame[43] != 10 ||
            ref_rd32(frame + 44) != tp->tsval + (uint32_t)f->ts_delta ||
            ref_rd32(frame + 48) != 0) {
            snprintf(why, cap, "f%u ts option", idx);
            return 0;
        }
        at += 12u;
    } else if (f->ts_delta != 0) {
        snprintf(why, cap, "f%u ts without negotiation", idx);
        return 0;
    }
    if ((f->flags & D2_RAW_FRAME_FLAG_MD5) != 0) {
        if (md5 == NULL || frame[at] != 19 || frame[at + 1] != 18 ||
            memcmp(frame + at + 2, md5, 16) != 0 || frame[at + 18] != 1 || frame[at + 19] != 1) {
            snprintf(why, cap, "f%u md5 option", idx);
            return 0;
        }
        at += 20u;
    }
    size_t plen = 0;
    const uint8_t *payload = d2_raw_plan_payload(plan, idx, input, input_len, ir, &plen);
    if (plen != f->len) { snprintf(why, cap, "f%u payload len", idx); return 0; }
    if (payload != NULL) {
        if (memcmp(frame + at, payload, plen) != 0) { snprintf(why, cap, "f%u payload", idx); return 0; }
    } else {
        for (size_t i = 0; i < plen; i++) {
            if (frame[at + i] != 0) { snprintf(why, cap, "f%u zero payload", idx); return 0; }
        }
    }
    return 1;
}

static void __attribute__((noinline)) test_plan_basic_golden(void) {
    d2_flight_view_t tv;
    make_tls_view(HELLO_WWW, sizeof HELLO_WWW, &tv);
    check("hello view: parsed", 1, tv.tls.record_end == 82 && tv.tls.has_host && tv.tls.has_mid);
    check("hello anchors: extlen 50", 50, (long)tv.tls.raw_extlen);
    check("hello anchors: sniext 56", 56, (long)tv.tls.raw_sniext);
    check("hello anchors: host 61", 61, (long)tv.tls.raw_host);
    check("hello anchors: midsld 68", 68, (long)tv.tls.raw_mid);
    check("hello anchors: host_end 76", 76, (long)tv.tls.raw_host_end);

    rir_init(&r);
    uint32_t blob = rir_asset_byte(&r, 0x41, 4);
    uint32_t pat = rir_asset_byte(&r, 0x61, 5);
    firc_d2_profile_t *p = rir_profile(&r, FIRC_D2_PAYLOAD_ALL);
    firc_d2_stage_t *f = rir_stage(&r, p, FIRC_D2_OP_FAKE);
    f->blob_asset = (int32_t)blob;
    f->flags = FIRC_D2_STAGE_FLAG_TCP_MD5;
    f->tcp_seq = -5;
    f->tcp_ts = -1000;
    f->repeats = 2;
    f->delay_ms = 7;
    firc_d2_stage_t *m = rir_stage(&r, p, FIRC_D2_OP_MULTISPLIT);
    rir_pos(&r, m, FIRC_D2_POS_NUM, 1);
    rir_pos(&r, m, FIRC_D2_POS_MIDSLD, 0);
    m->seqovl = 5;
    m->pattern_asset = (int32_t)pat;
    m->delay_ms = 9;
    firc_d2_ir_t *ir = rir_finish(&r);
    check_ok("plan basic: ir built", ir != NULL);
    check("plan basic: ir_check OK", D2_RAW_PLAN_OK, d2_raw_ir_check(ir));
    check("plan basic: build OK", D2_RAW_PLAN_OK,
          d2_raw_plan_build(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &tv, 1500, true, &plan));
    check("plan basic: magic", D2_RAW_PLAN_MAGIC, (long)plan.magic);
    check("plan basic: frame_count", 6, (long)plan.frame_count);
    check("plan basic: fake count", 2, (long)plan.fake_count);
    check("plan basic: real count", 4, (long)plan.real_count);
    check("plan basic: consumed", 82, (long)plan.consumed);
    check("plan basic: stream_len", 82, (long)plan.stream_len);
    check("plan basic: pmtu default", 1500, (long)plan.pmtu);
    check("plan basic: chunk default", 1120, (long)plan.chunk_max);
    check("plan basic: payload bit", FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO, (long)plan.payload_bit);
    check("plan basic: profile index", 0, (long)plan.profile_index);
    check("plan basic: flags 0x3f", 0x3fu, (long)plan.flags);
    check("plan basic: meta bytes formula",
          (long)(offsetof(d2_raw_plan_t, frames) + 6u * sizeof(d2_raw_frame_t)),
          (long)plan.meta_bytes);
    check_ok("plan basic: meta within 16 KiB", plan.meta_bytes <= D2_PLAN_MAX);
    check_ok("plan basic: struct within 16 KiB", sizeof(d2_raw_plan_t) <= D2_PLAN_MAX);

    /* Frame-by-frame expected semantics. */
    const struct { uint8_t src, asset, flags; uint32_t off, len, seq_off; uint16_t delay; int32_t ts; }
        exp[6] = {
            {D2_RAW_SRC_ASSET, 0, 0x03, 0, 4, 0xfffffffbu, 0, -1000},
            {D2_RAW_SRC_ASSET, 0, 0x03, 0, 4, 0xfffffffbu, 7, -1000},
            {D2_RAW_SRC_ASSET, 1, 0x00, 0, 5, 0xfffffffbu, 9, 0},
            {D2_RAW_SRC_INPUT, 0, 0x00, 0, 1, 0, 0, 0},
            {D2_RAW_SRC_INPUT, 0, 0x00, 1, 67, 1, 9, 0},
            {D2_RAW_SRC_INPUT, 0, 0x00, 68, 14, 68, 9, 0},
        };
    for (uint32_t i = 0; i < 6; i++) {
        const d2_raw_frame_t *fr = &plan.frames[i];
        char w[96];
        snprintf(w, sizeof w, "plan basic f%u fields", i);
        check_ok(w, fr->src == exp[i].src && fr->asset == exp[i].asset &&
                            fr->flags == exp[i].flags && fr->offset == exp[i].off &&
                            fr->len == exp[i].len && fr->seq_off == exp[i].seq_off &&
                            fr->delay_ms == exp[i].delay && fr->ts_delta == exp[i].ts);
    }
    size_t plen = 0;
    const uint8_t *pp = d2_raw_plan_payload(&plan, 0, HELLO_WWW, sizeof HELLO_WWW, ir, &plen);
    check_ok("plan basic: f0 asset payload", pp != NULL && plen == 4 &&
                                                memcmp(pp, "\x41\x48\x4f\x56", 4) == 0);
    pp = d2_raw_plan_payload(&plan, 2, HELLO_WWW, sizeof HELLO_WWW, ir, &plen);
    check_ok("plan basic: f2 pattern payload", pp != NULL && plen == 5 &&
                                                  memcmp(pp, "\x61\x68\x6f\x76\x7d", 5) == 0);
    pp = d2_raw_plan_payload(&plan, 4, HELLO_WWW, sizeof HELLO_WWW, ir, &plen);
    check_ok("plan basic: f4 input slice", pp == HELLO_WWW + 1 && plen == 67);
    check("plan basic: payload bad index returns null", 1,
          d2_raw_plan_payload(&plan, 6, HELLO_WWW, sizeof HELLO_WWW, ir, &plen) == NULL && plen == 0);

    /* Golden frame bytes for f0 and f1 (repeats are wire retransmissions). */
    d2_raw_tuple_t tp;
    memset(&tp, 0, sizeof tp);
    memcpy(tp.src, "\x0a\x01\x02\x03", 4);
    memcpy(tp.dst, "\x0a\x04\x05\x06", 4);
    tp.sport = 40001;
    tp.dport = 443;
    tp.snd_nxt = 0xfffffff0u;
    tp.rcv_nxt = 0x11223344u;
    tp.tsval = 1000;
    tp.ts_ok = 1;
    tp.ttl = 64;
    uint8_t md5[16];
    for (int i = 0; i < 16; i++) { md5[i] = (uint8_t)i; }
    size_t n0 = d2_raw_plan_frame(&plan, 0, &tp, HELLO_WWW, sizeof HELLO_WWW, ir, md5, frame0,
                                  sizeof frame0);
    check("plan basic: f0 golden length 76", 76, (long)n0);
    check_golden_hex("plan basic: f0 golden exact bytes", GOLDEN_FAKE_FRAME0, frame0, n0);
    size_t n1 = d2_raw_plan_frame(&plan, 1, &tp, HELLO_WWW, sizeof HELLO_WWW, ir, md5, frame1,
                                  sizeof frame1);
    check_ok("plan basic: f1 repeat identical bytes", n1 == n0 && memcmp(frame0, frame1, n0) == 0);

    /* Golden fake frame with TS+MD5 and wrapped seq (scratch vector verified
     * independently in Python; uses pattern asset bytes "AHOV" as payload). */
    rir_init(&r2);
    uint32_t blob2 = rir_asset_byte(&r2, 0x41, 4);
    firc_d2_profile_t *p2 = rir_profile(&r2, FIRC_D2_PAYLOAD_ALL);
    firc_d2_stage_t *f2 = rir_stage(&r2, p2, FIRC_D2_OP_FAKE);
    f2->blob_asset = (int32_t)blob2;
    f2->flags = FIRC_D2_STAGE_FLAG_TCP_MD5;
    f2->tcp_seq = -5;
    f2->tcp_ts = -1000;
    firc_d2_stage_t *m2 = rir_stage(&r2, p2, FIRC_D2_OP_MULTISPLIT);
    rir_pos(&r2, m2, FIRC_D2_POS_NUM, 1);
    firc_d2_ir_t *ir2 = rir_finish(&r2);
    check("plan fake golden: build OK", D2_RAW_PLAN_OK,
          d2_raw_plan_build(ir2, HELLO_WWW, sizeof HELLO_WWW, 443, &tv, 1500, true, &plan2));
    size_t nf = d2_raw_plan_frame(&plan2, 0, &tp, HELLO_WWW, sizeof HELLO_WWW, ir2, md5, frame0,
                                  sizeof frame0);
    check("plan fake golden: length 76", 76, (long)nf);
    check_golden_hex("plan fake golden: exact bytes", GOLDEN_FAKE_FRAME0, frame0, nf);

    /* Aggregate self-check for every frame of the first plan. */
    char why[96] = "";
    int self_ok = 1;
    for (uint32_t i = 0; i < plan.frame_count && self_ok; i++) {
        if (!plan_frame_selfcheck(&plan, i, &tp, HELLO_WWW, sizeof HELLO_WWW, ir, md5, why,
                                  sizeof why)) {
            self_ok = 0;
        }
    }
    check_ok("plan basic: every frame self-consistent", self_ok);
    if (!self_ok) { printf("     selfcheck: %s\n", why); }

    free(ir);
    free(ir2);
}

static void __attribute__((noinline)) test_plan_positions_and_delay_chunks(void) {
    rir_init(&r);
    firc_d2_profile_t *p = rir_profile(&r, FIRC_D2_PAYLOAD_ALL);
    firc_d2_stage_t *m = rir_stage(&r, p, FIRC_D2_OP_MULTISPLIT);
    rir_pos(&r, m, FIRC_D2_POS_NUM, 1);
    rir_pos(&r, m, FIRC_D2_POS_NUM, 50);
    rir_pos(&r, m, FIRC_D2_POS_NUM, -82);  /* resolves to 0 -> dropped */
    rir_pos(&r, m, FIRC_D2_POS_NUM, 82);   /* coordinate end -> dropped */
    rir_pos(&r, m, FIRC_D2_POS_NUM, 200);  /* out of range -> dropped */
    rir_pos(&r, m, FIRC_D2_POS_NUM, -1);   /* 81 */
    rir_pos(&r, m, FIRC_D2_POS_EXTLEN, 2); /* 52 */
    rir_pos(&r, m, FIRC_D2_POS_SNIEXT, -2);/* 54 */
    rir_pos(&r, m, FIRC_D2_POS_SNI, 1);    /* 62 */
    rir_pos(&r, m, FIRC_D2_POS_MIDSLD, 0); /* 68 */
    rir_pos(&r, m, FIRC_D2_POS_ENDHOST, -1); /* 75 */
    firc_d2_ir_t *ir = rir_finish(&r);
    d2_flight_view_t tv;
    make_tls_view(HELLO_WWW, sizeof HELLO_WWW, &tv);
    check("plan positions: build OK", D2_RAW_PLAN_OK,
          d2_raw_plan_build(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &tv, 1500, true, &plan));
    /* Cuts: 1,50,52,54,62,68,75,81 -> 9 pieces (one frame each at chunk 1120). */
    check("plan positions: 9 pieces", 9, (long)plan.frame_count);
    static const uint32_t starts[9] = {0, 1, 50, 52, 54, 62, 68, 75, 81};
    static const uint32_t lens[9] = {1, 49, 2, 2, 8, 6, 7, 6, 1};
    int ok = 1;
    for (uint32_t i = 0; i < 9; i++) {
        if (plan.frames[i].offset != starts[i] || plan.frames[i].len != lens[i] ||
            plan.frames[i].seq_off != starts[i] || plan.frames[i].src != D2_RAW_SRC_INPUT ||
            plan.frames[i].delay_ms != 0) {
            ok = 0;
        }
    }
    check_ok("plan positions: cuts sorted/deduped/dropped as frozen", ok);
    free(ir);

    /* HTTP has no anchors: anchored-only positions yield no frames even with
     * a fake stage -> NON_CONSUMING; numeric positions work. */
    rir_init(&r);
    p = rir_profile(&r, FIRC_D2_PAYLOAD_ALL);
    uint32_t blob = rir_asset_byte(&r, 0x51, 3);
    firc_d2_stage_t *f = rir_stage(&r, p, FIRC_D2_OP_FAKE);
    f->blob_asset = (int32_t)blob;
    m = rir_stage(&r, p, FIRC_D2_OP_MULTISPLIT);
    rir_pos(&r, m, FIRC_D2_POS_SNI, 1);
    rir_pos(&r, m, FIRC_D2_POS_MIDSLD, 0);
    ir = rir_finish(&r);
    d2_flight_view_t hv;
    make_http_view(HTTP_REQ, HTTP_REQ_LEN, &hv);
    check("plan HTTP anchored cuts + fake: NON_CONSUMING", D2_RAW_PLAN_NON_CONSUMING,
          d2_raw_plan_build(ir, HTTP_REQ, HTTP_REQ_LEN, 80, &hv, 1500, true, &plan));
    check("plan HTTP anchored cuts: plan zeroed", 0, (long)plan.frame_count | (long)plan.magic);
    free(ir);

    rir_init(&r);
    p = rir_profile(&r, FIRC_D2_PAYLOAD_ALL);
    m = rir_stage(&r, p, FIRC_D2_OP_MULTISPLIT);
    rir_pos(&r, m, FIRC_D2_POS_NUM, 5);
    ir = rir_finish(&r);
    check("plan HTTP numeric cut: OK", D2_RAW_PLAN_OK,
          d2_raw_plan_build(ir, HTTP_REQ, HTTP_REQ_LEN, 80, &hv, 1500, true, &plan));
    check("plan HTTP numeric cut: 2 frames", 2, (long)plan.frame_count);
    check_ok("plan HTTP numeric cut: pieces [0,5),[5,len)",
              plan.frames[0].offset == 0 && plan.frames[0].len == 5 &&
                  plan.frames[1].offset == 5 && plan.frames[1].len == HTTP_REQ_LEN - 5);
    free(ir);

    /* Delay rule + chunk continuation: pmtu 100 -> chunk 28. Fake repeats=2
     * delay 7; multi repeats=2 delay 9 on cut 1 -> piece0 [0,1) one frame,
     * piece1 [1,82) split 28,28,26 with only first chunk carrying delay. */
    rir_init(&r);
    p = rir_profile(&r, FIRC_D2_PAYLOAD_ALL);
    blob = rir_asset_byte(&r, 0x31, 2);
    f = rir_stage(&r, p, FIRC_D2_OP_FAKE);
    f->blob_asset = (int32_t)blob;
    f->repeats = 2;
    f->delay_ms = 7;
    m = rir_stage(&r, p, FIRC_D2_OP_MULTISPLIT);
    rir_pos(&r, m, FIRC_D2_POS_NUM, 1);
    m->repeats = 2;
    m->delay_ms = 9;
    ir = rir_finish(&r);
    check("plan delay: build OK", D2_RAW_PLAN_OK,
          d2_raw_plan_build(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &tv, 100, true, &plan));
    check("plan delay: chunk 28", 28, (long)plan.chunk_max);
    check("plan delay: pmtu 100", 100, (long)plan.pmtu);
    /* frames: f0 fake delay0 len2; f1 fake delay7 len2;
     * piece0 rep0 f2 delay9 len1; rep1 f3 delay9 len1;
     * piece1 rep0 f4 delay9 len28, f5 0 len28, f6 0 len26;
     * piece1 rep1 f7 delay9 len28, f8 0 len28, f9 0 len26. -> 10 frames */
    check("plan delay: frame count 10", 10, (long)plan.frame_count);
    static const uint16_t exp_delay[10] = {0, 7, 9, 9, 9, 0, 0, 9, 0, 0};
    static const uint16_t exp_len[10] = {2, 2, 1, 1, 28, 28, 25, 28, 28, 25};
    static const uint32_t exp_off[10] = {0, 0, 0, 0, 1, 29, 57, 1, 29, 57};
    int delay_ok = 1;
    for (uint32_t i = 0; i < 10; i++) {
        if (plan.frames[i].delay_ms != exp_delay[i] || plan.frames[i].len != exp_len[i] ||
            plan.frames[i].offset != exp_off[i]) {
            delay_ok = 0;
        }
    }
    check_ok("plan delay: group delay + continuation chunks 0 + repeats", delay_ok);
    check("plan delay: flags HAS_DELAY|HAS_REPEATS", 1,
          ((plan.flags & D2_RAW_PLAN_FLAG_HAS_DELAY) != 0 &&
           (plan.flags & D2_RAW_PLAN_FLAG_HAS_REPEATS) != 0) ? 1 : 0);
    char why[96] = "";
    d2_raw_tuple_t tp;
    memset(&tp, 0, sizeof tp);
    memcpy(tp.src, "\x0a\x00\x00\x01", 4);
    memcpy(tp.dst, "\x0a\x00\x00\x02", 4);
    tp.sport = 40000;
    tp.dport = 443;
    tp.snd_nxt = 0x00001000u;
    tp.rcv_nxt = 0x00002000u;
    tp.tsval = 100;
    tp.ts_ok = 1;
    tp.ttl = 64;
    int all_ok = 1;
    for (uint32_t i = 0; i < plan.frame_count && all_ok; i++) {
        if (!plan_frame_selfcheck(&plan, i, &tp, HELLO_WWW, sizeof HELLO_WWW, ir, NULL, why,
                                  sizeof why)) {
            all_ok = 0;
        }
    }
    check_ok("plan delay: all frames self-consistent", all_ok);
    free(ir);
}

static void __attribute__((noinline)) test_plan_overlap_disorder(void) {
    d2_flight_view_t tv;
    make_tls_view(HELLO_WWW, sizeof HELLO_WWW, &tv);
    const int32_t cut1[1] = {1};
    static const int32_t cuts20_50[2] = {20, 50};

    /* multisplit zero overlap N=3, negative tcp_seq -1, chunk 1120. */
    firc_d2_ir_t *ir = make_simple_multi(FIRC_D2_OP_MULTISPLIT, 0, cut1, 1, 3, -1, -1, 1, 0, -1, 0);
    check("overlap zeros: build OK", D2_RAW_PLAN_OK,
          d2_raw_plan_build(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &tv, 1500, false, &plan));
    /* f0 ZERO len3 seq_off = -1 -3 = 0xfffffffc; f1 input0 len1 seq_off ffffffff; f2 input1 len81 seq_off 0 */
    check("overlap zeros: frame count 3", 3, (long)plan.frame_count);
    check_ok("overlap zeros: f0 zero src", plan.frames[0].src == D2_RAW_SRC_ZERO &&
                                               plan.frames[0].len == 3 &&
                                               plan.frames[0].seq_off == 0xfffffffcu);
    check_ok("overlap zeros: f1 real seq wraps", plan.frames[1].src == D2_RAW_SRC_INPUT &&
                                                    plan.frames[1].offset == 0 &&
                                                    plan.frames[1].seq_off == 0xffffffffu);
    check_ok("overlap zeros: f2 seq_off 0", plan.frames[2].seq_off == 0 && plan.frames[2].offset == 1);
    check("overlap zeros: flags HAS_OVERLAP", D2_RAW_PLAN_FLAG_HAS_OVERLAP,
          (long)(plan.flags & D2_RAW_PLAN_FLAG_HAS_OVERLAP));
    free(ir);

    /* multisplit with pattern asset longer than overlap: uses first N bytes. */
    rir_init(&r);
    firc_d2_profile_t *p = rir_profile(&r, FIRC_D2_PAYLOAD_ALL);
    uint32_t pat = rir_asset_byte(&r, 0x71, 5);
    firc_d2_stage_t *m = rir_stage(&r, p, FIRC_D2_OP_MULTISPLIT);
    rir_pos(&r, m, FIRC_D2_POS_NUM, 1);
    m->seqovl = 3;
    m->pattern_asset = (int32_t)pat;
    ir = rir_finish(&r);
    check("overlap pattern truncated: build OK", D2_RAW_PLAN_OK,
          d2_raw_plan_build(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &tv, 1500, false, &plan));
    check("overlap pattern truncated: 3 frames", 3, (long)plan.frame_count);
    check_ok("overlap pattern truncated: asset off0 len3 seq -3",
              plan.frames[0].src == D2_RAW_SRC_ASSET && plan.frames[0].asset == (uint8_t)pat &&
                  plan.frames[0].offset == 0 && plan.frames[0].len == 3 &&
                  plan.frames[0].seq_off == 0xfffffffdu);
    size_t plen = 0;
    const uint8_t *pp = d2_raw_plan_payload(&plan, 0, HELLO_WWW, sizeof HELLO_WWW, ir, &plen);
    check_ok("overlap pattern truncated: bytes first 3", pp != NULL && plen == 3 &&
                                                             memcmp(pp, "\x71\x78\x7f", 3) == 0);
    free(ir);

    /* multisplit cyclic pattern (len 2, overlap 5) splits at wrap boundary. */
    rir_init(&r);
    p = rir_profile(&r, FIRC_D2_PAYLOAD_ALL);
    pat = rir_asset_byte(&r, 0x21, 2);
    m = rir_stage(&r, p, FIRC_D2_OP_MULTISPLIT);
    rir_pos(&r, m, FIRC_D2_POS_NUM, 1);
    m->seqovl = 5;
    m->pattern_asset = (int32_t)pat;
    ir = rir_finish(&r);
    check("overlap cyclic: build OK", D2_RAW_PLAN_OK,
          d2_raw_plan_build(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &tv, 1500, false, &plan));
    /* overlap frames: len2 off0 seq -5; len2 off0 seq -3; len1 off0 seq -1; then real piece0/1 */
    check("overlap cyclic: 5 frames", 5, (long)plan.frame_count);
    check_ok("overlap cyclic: f0", plan.frames[0].src == D2_RAW_SRC_ASSET && plan.frames[0].len == 2 &&
                                        plan.frames[0].offset == 0 && plan.frames[0].seq_off == 0xfffffffbu);
    check_ok("overlap cyclic: f1", plan.frames[1].len == 2 && plan.frames[1].offset == 0 &&
                                        plan.frames[1].seq_off == 0xfffffffdu);
    check_ok("overlap cyclic: f2", plan.frames[2].len == 1 && plan.frames[2].offset == 0 &&
                                        plan.frames[2].seq_off == 0xffffffffu);
    check_ok("overlap cyclic: f3/f4 real", plan.frames[3].src == D2_RAW_SRC_INPUT &&
                                                plan.frames[3].seq_off == 0 && plan.frames[4].seq_off == 1);
    free(ir);

    /* multidisorder reverse order, modifiers, no overlap when seqovl == cut1. */
    ir = make_simple_multi(FIRC_D2_OP_MULTIDISORDER, FIRC_D2_STAGE_FLAG_TCP_MD5, cuts20_50, 2, 0,
                           -1, -1, 1, 0, 7, 100);
    check("disorder: build OK", D2_RAW_PLAN_OK,
          d2_raw_plan_build(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &tv, 1500, true, &plan));
    check("disorder: 3 frames", 3, (long)plan.frame_count);
    /* P2 [50,82), P1 [20,50), P0 [0,20) with tcp_seq 7, ts 100, md5. */
    check_ok("disorder: P2 frame", plan.frames[0].offset == 50 && plan.frames[0].len == 32 &&
                                        plan.frames[0].seq_off == 57 && plan.frames[0].ts_delta == 100 &&
                                        plan.frames[0].flags == D2_RAW_FRAME_FLAG_MD5);
    check_ok("disorder: P1 frame", plan.frames[1].offset == 20 && plan.frames[1].len == 30 &&
                                        plan.frames[1].seq_off == 27);
    check_ok("disorder: P0 frame", plan.frames[2].offset == 0 && plan.frames[2].len == 20 &&
                                        plan.frames[2].seq_off == 7);
    check("disorder: no overlap flag", 0, (long)(plan.flags & D2_RAW_PLAN_FLAG_HAS_OVERLAP));
    check("disorder: NEEDS_TS|HAS_MD5 flags", D2_RAW_PLAN_FLAG_NEEDS_TS | D2_RAW_PLAN_FLAG_HAS_MD5,
          (long)(plan.flags & (D2_RAW_PLAN_FLAG_NEEDS_TS | D2_RAW_PLAN_FLAG_HAS_MD5)));
    free(ir);

    /* multidisorder seqovl == cut1 (20): D1 condition N < c1 false -> no overlap. */
    ir = make_simple_multi(FIRC_D2_OP_MULTIDISORDER, 0, cuts20_50, 2, 20, -1, -1, 1, 0, 0, 0);
    check("disorder seqovl==c1: build OK", D2_RAW_PLAN_OK,
          d2_raw_plan_build(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &tv, 1500, false, &plan));
    check("disorder seqovl==c1: no overlap, 3 frames", 3, (long)plan.frame_count);
    check("disorder seqovl==c1: no overlap flag", 0, (long)(plan.flags & D2_RAW_PLAN_FLAG_HAS_OVERLAP));
    free(ir);

    /* multidisorder seqovl > cut1: no overlap. */
    ir = make_simple_multi(FIRC_D2_OP_MULTIDISORDER, 0, cuts20_50, 2, 25, -1, -1, 1, 0, 0, 0);
    check("disorder seqovl>c1: build OK", D2_RAW_PLAN_OK,
          d2_raw_plan_build(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &tv, 1500, false, &plan));
    check("disorder seqovl>c1: 3 frames, no overlap", 3, (long)plan.frame_count);
    check("disorder seqovl>c1: no overlap flag", 0, (long)(plan.flags & D2_RAW_PLAN_FLAG_HAS_OVERLAP));
    free(ir);

    /* multidisorder seqovl 3 < cut1 20: overlap prepended to P1 at c1-N=17. */
    ir = make_simple_multi(FIRC_D2_OP_MULTIDISORDER, 0, cuts20_50, 2, 3, -1, -1, 1, 0, 0, 0);
    check("disorder seqovl< c1: build OK", D2_RAW_PLAN_OK,
          d2_raw_plan_build(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &tv, 1500, false, &plan));
    check("disorder seqovl<c1: 4 frames", 4, (long)plan.frame_count);
    /* f0 P2; f1 overlap ZERO len3 seq 17; f2 P1 real [20,50) seq 20; f3 P0 seq 0. */
    check_ok("disorder overlap: f0 P2", plan.frames[0].offset == 50 && plan.frames[0].len == 32);
    check_ok("disorder overlap: f1 zero overlap at 17", plan.frames[1].src == D2_RAW_SRC_ZERO &&
                                                           plan.frames[1].len == 3 &&
                                                           plan.frames[1].seq_off == 17);
    check_ok("disorder overlap: f2 P1 real at 20", plan.frames[2].src == D2_RAW_SRC_INPUT &&
                                                       plan.frames[2].offset == 20 &&
                                                       plan.frames[2].seq_off == 20);
    check_ok("disorder overlap: f3 P0 at 0", plan.frames[3].offset == 0 && plan.frames[3].seq_off == 0);
    free(ir);

    /* multisplit seqovl > cut1 is allowed (overlap N is just sequence prefix). */
    ir = make_simple_multi(FIRC_D2_OP_MULTISPLIT, 0, cuts20_50, 2, 25, -1, -1, 1, 0, 0, 0);
    check("split seqovl>cut1: build OK", D2_RAW_PLAN_OK,
          d2_raw_plan_build(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &tv, 1500, false, &plan));
    /* overlap len 25 (single zero frame) + 3 real pieces = 4 frames; overlap ZERO len25 seq -25. */
    check("split seqovl>cut1: 4 frames", 4, (long)plan.frame_count);
    check_ok("split seqovl>cut1: overlap ZERO len25 seq -25",
              plan.frames[0].src == D2_RAW_SRC_ZERO && plan.frames[0].len == 25 &&
                  plan.frames[0].seq_off == (uint32_t)(0u - 25u));
    free(ir);
}

static void __attribute__((noinline)) test_plan_nodrop_blob_repeats(void) {
    d2_flight_view_t tv;
    make_tls_view(HELLO_WWW, sizeof HELLO_WWW, &tv);
    const int32_t cut1[1] = {1};

    /* Non-consuming chains are rejected and plan zeroed. */
    firc_d2_ir_t *ir = make_simple_multi(FIRC_D2_OP_MULTISPLIT, FIRC_D2_STAGE_FLAG_NODROP, cut1, 1,
                                         0, -1, -1, 1, 0, 0, 0);
    check("nodrop single stage: NON_CONSUMING", D2_RAW_PLAN_NON_CONSUMING,
          d2_raw_plan_build(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &tv, 1500, false, &plan));
    check("nodrop single stage: plan zeroed", 0, (long)plan.frame_count | (long)plan.magic);
    check("nodrop single stage: ir_check NON_CONSUMING", D2_RAW_PLAN_NON_CONSUMING, d2_raw_ir_check(ir));
    free(ir);

    /* fake-only d2_raw.snap-like profile: NON_CONSUMING. */
    rir_init(&r);
    firc_d2_profile_t *p = rir_profile(&r, FIRC_D2_PAYLOAD_ALL);
    uint32_t blob = rir_asset_byte(&r, 0x11, 4);
    firc_d2_stage_t *f = rir_stage(&r, p, FIRC_D2_OP_FAKE);
    f->blob_asset = (int32_t)blob;
    ir = rir_finish(&r);
    check("fake only: NON_CONSUMING", D2_RAW_PLAN_NON_CONSUMING,
          d2_raw_plan_build(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &tv, 1500, false, &plan));
    check("fake only: plan zeroed", 0, (long)plan.frame_count | (long)plan.magic);
    check("fake only: ir_check NON_CONSUMING", D2_RAW_PLAN_NON_CONSUMING, d2_raw_ir_check(ir));
    free(ir);

    /* [multi nodrop, fake]: chain ends without consuming stage -> NON_CONSUMING. */
    rir_init(&r);
    p = rir_profile(&r, FIRC_D2_PAYLOAD_ALL);
    blob = rir_asset_byte(&r, 0x11, 4);
    firc_d2_stage_t *m = rir_stage(&r, p, FIRC_D2_OP_MULTISPLIT);
    rir_pos(&r, m, FIRC_D2_POS_NUM, 1);
    m->flags = FIRC_D2_STAGE_FLAG_NODROP;
    f = rir_stage(&r, p, FIRC_D2_OP_FAKE);
    f->blob_asset = (int32_t)blob;
    ir = rir_finish(&r);
    check("nodrop+fake: NON_CONSUMING", D2_RAW_PLAN_NON_CONSUMING,
          d2_raw_plan_build(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &tv, 1500, false, &plan));
    check("nodrop+fake: plan zeroed", 0, (long)plan.frame_count | (long)plan.magic);
    /* Structurally ir_check sees the NODROP multi and calls it non-consuming. */
    check("nodrop+fake: ir_check NON_CONSUMING", D2_RAW_PLAN_NON_CONSUMING, d2_raw_ir_check(ir));
    free(ir);

    /* [multi consuming, fake]: consuming stage stops chain -> fake skipped. */
    rir_init(&r);
    p = rir_profile(&r, FIRC_D2_PAYLOAD_ALL);
    blob = rir_asset_byte(&r, 0x11, 4);
    m = rir_stage(&r, p, FIRC_D2_OP_MULTISPLIT);
    rir_pos(&r, m, FIRC_D2_POS_NUM, 1);
    f = rir_stage(&r, p, FIRC_D2_OP_FAKE);
    f->blob_asset = (int32_t)blob;
    ir = rir_finish(&r);
    check("consuming+fake: OK", D2_RAW_PLAN_OK,
          d2_raw_plan_build(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &tv, 1500, false, &plan));
    check("consuming+fake: fake skipped, 2 frames", 2, (long)plan.frame_count);
    check("consuming+fake: no fake frames", 0, (long)plan.fake_count);
    /* ir_check: has NODROP-clear multi stage -> structurally consuming OK even though later fake exists. */
    check("consuming+fake: ir_check OK", D2_RAW_PLAN_OK, d2_raw_ir_check(ir));
    free(ir);

    /* [multi nodrop, multi consuming]: frames from both stages; second stops. */
    rir_init(&r);
    p = rir_profile(&r, FIRC_D2_PAYLOAD_ALL);
    m = rir_stage(&r, p, FIRC_D2_OP_MULTISPLIT);
    rir_pos(&r, m, FIRC_D2_POS_NUM, 1);
    m->flags = FIRC_D2_STAGE_FLAG_NODROP;
    firc_d2_stage_t *m2 = rir_stage(&r, p, FIRC_D2_OP_MULTISPLIT);
    rir_pos(&r, m2, FIRC_D2_POS_NUM, 68);
    ir = rir_finish(&r);
    check("nodrop chain: OK", D2_RAW_PLAN_OK,
          d2_raw_plan_build(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &tv, 1500, false, &plan));
    /* stage1 (cut 1) 2 pieces, stage2 (cut 68) 2 pieces -> 4 real frames. */
    check("nodrop chain: 4 frames", 4, (long)plan.frame_count);
    check_ok("nodrop chain: stage1 pieces first",
              plan.frames[0].offset == 0 && plan.frames[0].len == 1 &&
                  plan.frames[1].offset == 1 && plan.frames[1].len == 81);
    check_ok("nodrop chain: stage2 pieces next",
              plan.frames[2].offset == 0 && plan.frames[2].len == 68 &&
                  plan.frames[3].offset == 68 && plan.frames[3].len == 14);
    check("nodrop chain: ir_check OK", D2_RAW_PLAN_OK, d2_raw_ir_check(ir));
    free(ir);

    /* multi* with blob_asset: fake blob part first, then real ranges; repeats
     * apply per logical unit.  Here repeats=2, cut 1, blob 3 bytes. */
    rir_init(&r);
    p = rir_profile(&r, FIRC_D2_PAYLOAD_ALL);
    blob = rir_asset_byte(&r, 0x55, 3);
    m = rir_stage(&r, p, FIRC_D2_OP_MULTISPLIT);
    rir_pos(&r, m, FIRC_D2_POS_NUM, 1);
    m->blob_asset = (int32_t)blob;
    m->repeats = 2;
    m->delay_ms = 4;
    ir = rir_finish(&r);
    check("multi blob: OK", D2_RAW_PLAN_OK,
          d2_raw_plan_build(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &tv, 1500, false, &plan));
    /* units: blob, blob, P0, P0, P1, P1 -> 6 frames. */
    check("multi blob: 6 frames", 6, (long)plan.frame_count);
    check("multi blob: 2 fake frames", 2, (long)plan.fake_count);
    check_ok("multi blob: fake parts first with FAKE flag",
              (plan.frames[0].flags & D2_RAW_FRAME_FLAG_FAKE) != 0 &&
                  (plan.frames[1].flags & D2_RAW_FRAME_FLAG_FAKE) != 0 &&
                  plan.frames[0].src == D2_RAW_SRC_ASSET &&
                  plan.frames[0].asset == (uint8_t)blob && plan.frames[0].len == 3 &&
                  plan.frames[0].delay_ms == 0 && plan.frames[1].delay_ms == 4);
    check_ok("multi blob: real pieces repeated with delay",
              plan.frames[2].src == D2_RAW_SRC_INPUT && plan.frames[2].len == 1 &&
                  plan.frames[2].delay_ms == 4 && plan.frames[3].len == 1 &&
                  plan.frames[3].delay_ms == 4 && plan.frames[4].offset == 1 &&
                  plan.frames[4].delay_ms == 4 && plan.frames[5].offset == 1);
    check("multi blob: HAS_FAKE|HAS_REPEATS", D2_RAW_PLAN_FLAG_HAS_FAKE | D2_RAW_PLAN_FLAG_HAS_REPEATS,
          (long)(plan.flags & (D2_RAW_PLAN_FLAG_HAS_FAKE | D2_RAW_PLAN_FLAG_HAS_REPEATS)));
    free(ir);

    /* multi with blob + nodrop followed by consuming multi. */
    rir_init(&r);
    p = rir_profile(&r, FIRC_D2_PAYLOAD_ALL);
    blob = rir_asset_byte(&r, 0x55, 2);
    m = rir_stage(&r, p, FIRC_D2_OP_MULTISPLIT);
    rir_pos(&r, m, FIRC_D2_POS_NUM, 1);
    m->blob_asset = (int32_t)blob;
    m->flags = FIRC_D2_STAGE_FLAG_NODROP;
    m2 = rir_stage(&r, p, FIRC_D2_OP_MULTISPLIT);
    rir_pos(&r, m2, FIRC_D2_POS_NUM, 68);
    ir = rir_finish(&r);
    check("multi blob+nodrop chain: OK", D2_RAW_PLAN_OK,
          d2_raw_plan_build(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &tv, 1500, false, &plan));
    /* stage0: blob(1) + real(2) = 3; stage1: real(2) = 2 -> 5 frames. */
    check("multi blob+nodrop chain: 5 frames", 5, (long)plan.frame_count);
    check("multi blob+nodrop chain: fake first only", 1, (long)plan.fake_count);
    check_ok("multi blob+nodrop chain: frame order",
              (plan.frames[0].flags & D2_RAW_FRAME_FLAG_FAKE) != 0 &&
                  plan.frames[1].src == D2_RAW_SRC_INPUT && plan.frames[1].len == 1 &&
                  plan.frames[2].src == D2_RAW_SRC_INPUT && plan.frames[2].len == 81 &&
                  plan.frames[3].offset == 0 && plan.frames[3].len == 68 &&
                  plan.frames[4].offset == 68);
    check("multi blob+nodrop chain: ir_check OK", D2_RAW_PLAN_OK, d2_raw_ir_check(ir));
    free(ir);

    /* zero effective cuts: multi without blob alone is NOT_APPLICABLE; with
     * unreachable cuts + fake is NON_CONSUMING; no cuts doesn't stop chain. */
    rir_init(&r);
    p = rir_profile(&r, FIRC_D2_PAYLOAD_ALL);
    m = rir_stage(&r, p, FIRC_D2_OP_MULTISPLIT);
    rir_pos(&r, m, FIRC_D2_POS_NUM, 82); /* coordinate end -> dropped */
    ir = rir_finish(&r);
    check("zero cuts alone: NOT_APPLICABLE", D2_RAW_PLAN_NOT_APPLICABLE,
          d2_raw_plan_build(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &tv, 1500, false, &plan));
    free(ir);

    /* fake after zero-cut consuming-candidate stage: not stopped, but no
     * consuming stage existed -> NON_CONSUMING. */
    rir_init(&r);
    p = rir_profile(&r, FIRC_D2_PAYLOAD_ALL);
    blob = rir_asset_byte(&r, 0x13, 2);
    m = rir_stage(&r, p, FIRC_D2_OP_MULTISPLIT);
    rir_pos(&r, m, FIRC_D2_POS_NUM, 0); /* invalid numeric 0 dropped */
    f = rir_stage(&r, p, FIRC_D2_OP_FAKE);
    f->blob_asset = (int32_t)blob;
    ir = rir_finish(&r);
    check("zero cuts+fake: NON_CONSUMING", D2_RAW_PLAN_NON_CONSUMING,
          d2_raw_plan_build(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &tv, 1500, false, &plan));
    free(ir);
}

static void __attribute__((noinline)) test_plan_fixtures(void) {
    char path[1024];
    snprintf(path, sizeof path, "%s/%s", D2_TEST_FIXTURE_DIR, "d2_raw.snap");
    FILE *f = fopen(path, "rb");
    check_ok("fixture raw: open", f != NULL);
    if (f == NULL) { return; }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    rewind(f);
    uint8_t *raw = NULL;
    long raw_len = sz;
    if (sz > 0) {
        raw = malloc((size_t)sz);
        if (raw != NULL && fread(raw, 1, (size_t)sz, f) != (size_t)sz) { free(raw); raw = NULL; }
    }
    fclose(f);
    check_ok("fixture raw: read", raw != NULL && raw_len > 0);
    if (raw == NULL) { return; }

    firc_strategy_error_t err;
    firc_strategy_error_clear(&err);
    d2_registry_t reg;
    check("fixture raw: load bytes", FIRC_OK,
          d2_registry_load_bytes(raw, (size_t)raw_len, 0, NULL, &reg, &err));
    free(raw);
    static const char RAW_ID[] =
        "d2:bf5c94cbc78edabeda3780588f7ca0eae63220cb7b8723c7365833bb078a8a87";
    d2_entry_view_t view;
    memset(&view, 0, sizeof view);
    check("fixture raw: validate manual id", FIRC_OK,
          d2_registry_validate_manual_id(&reg, RAW_ID, &view, &err));
    check_ok("fixture raw: view ir present", view.ir != NULL);
    if (view.ir != NULL) {
        check("fixture raw: requirements include raw mask", FIRC_D2_REQ_RAW_MASK,
              (long)(view.requirements & FIRC_D2_REQ_RAW_MASK));
        check("fixture raw: ir_check NON_CONSUMING", D2_RAW_PLAN_NON_CONSUMING,
              d2_raw_ir_check(view.ir));
        d2_flight_view_t tv;
        make_tls_view(HELLO_WWW, sizeof HELLO_WWW, &tv);
            check("fixture raw fake-only: plan NON_CONSUMING", D2_RAW_PLAN_NON_CONSUMING,
              d2_raw_plan_build(view.ir, HELLO_WWW, sizeof HELLO_WWW, 443, &tv, 1500, true, &plan));
        check("fixture raw fake-only: plan zeroed", 0, (long)plan.frame_count | (long)plan.magic);
        check_ok("fixture raw: IPv6 passthrough helper true",
                 d2_raw_strategy_passthrough_ipv6(view.ir, true));
        check_ok("fixture raw: IPv4 helper false",
                 !d2_raw_strategy_passthrough_ipv6(view.ir, false));
    }
    d2_registry_free(&reg);

    /* Flow-only fixture: raw builder returns NOT_APPLICABLE; ir_check OK. */
    snprintf(path, sizeof path, "%s/%s", D2_TEST_FIXTURE_DIR, "d2_flow.snap");
    f = fopen(path, "rb");
    check_ok("fixture flow: open", f != NULL);
    if (f == NULL) { return; }
    fseek(f, 0, SEEK_END);
    sz = ftell(f);
    rewind(f);
    uint8_t *flow = NULL;
    long flow_len = sz;
    if (sz > 0) {
        flow = malloc((size_t)sz);
        if (flow != NULL && fread(flow, 1, (size_t)sz, f) != (size_t)sz) {
            free(flow);
            flow = NULL;
        }
    }
    fclose(f);
    check_ok("fixture flow: read", flow != NULL && flow_len > 0);
    if (flow == NULL) { return; }
    firc_strategy_error_clear(&err);
    check("fixture flow: load bytes", FIRC_OK,
          d2_registry_load_bytes(flow, (size_t)flow_len, 0, NULL, &reg, &err));
    free(flow);
    static const char FLOW_ID[] =
        "d2:576731815bd93a9821df09fdc2fe73c71bbe824e2cde85ef33ffba5d960039bd";
    memset(&view, 0, sizeof view);
    check("fixture flow: validate manual id", FIRC_OK,
          d2_registry_validate_manual_id(&reg, FLOW_ID, &view, &err));
    if (view.ir != NULL) {
        check("fixture flow: no raw requirement", 0, (long)(view.requirements & FIRC_D2_REQ_RAW_MASK));
        check("fixture flow: ir_check OK", D2_RAW_PLAN_OK, d2_raw_ir_check(view.ir));
        d2_flight_view_t tv;
        make_tls_view(HELLO_WWW, sizeof HELLO_WWW, &tv);
            check("fixture flow: raw plan NOT_APPLICABLE", D2_RAW_PLAN_NOT_APPLICABLE,
              d2_raw_plan_build(view.ir, HELLO_WWW, sizeof HELLO_WWW, 443, &tv, 1500, true, &plan));
        check_ok("fixture flow: IPv6 passthrough helper false",
                 !d2_raw_strategy_passthrough_ipv6(view.ir, true));
    }
    d2_registry_free(&reg);
}

/* ------------------------------------------------------------------------- */
/* Plan limit / PMTU / NO_TS / invalid tests                                 */
/* ------------------------------------------------------------------------- */

static void __attribute__((noinline)) test_plan_limits_and_errors(void) {
    d2_flight_view_t tv;
    make_tls_view(HELLO_WWW, sizeof HELLO_WWW, &tv);
    d2_flight_view_t hreq;
    make_http_view(HTTP_REQ, HTTP_REQ_LEN, &hreq);

    /* chunk mapping */
    check("chunk: pmtu 0 -> 1120", 1120, d2_raw_chunk_for_pmtu(0));
    check("chunk: pmtu 1500 -> 1120", 1120, d2_raw_chunk_for_pmtu(1500));
    check("chunk: pmtu 1192 -> 1120", 1120, d2_raw_chunk_for_pmtu(1192));
    check("chunk: pmtu 1191 -> 1119", 1119, d2_raw_chunk_for_pmtu(1191));
    check("chunk: pmtu 1000 -> 928", 928, d2_raw_chunk_for_pmtu(1000));
    check("chunk: pmtu 576 -> 504", 504, d2_raw_chunk_for_pmtu(576));
    check("chunk: pmtu 73 -> 1", 1, d2_raw_chunk_for_pmtu(73));
    check("chunk: pmtu 72 -> 0", 0, d2_raw_chunk_for_pmtu(72));
    check("chunk: pmtu 1 -> 0", 0, d2_raw_chunk_for_pmtu(1));
    check("chunk: pmtu huge -> 1120", 1120, d2_raw_chunk_for_pmtu(0xffffffffu));

    /* Frame limit exact 256 vs 257, using pmtu 73 (chunk 1), small 6-byte HTTP flight. */
    rir_init(&r);
    uint32_t blob = rir_asset_byte(&r, 0x10, 250);
    firc_d2_profile_t *p = rir_profile(&r, FIRC_D2_PAYLOAD_ALL);
    firc_d2_stage_t *f = rir_stage(&r, p, FIRC_D2_OP_FAKE);
    f->blob_asset = (int32_t)blob;
    firc_d2_stage_t *m = rir_stage(&r, p, FIRC_D2_OP_MULTISPLIT);
    rir_pos(&r, m, FIRC_D2_POS_NUM, 1);
    firc_d2_ir_t *ir = rir_finish(&r);
    const uint8_t tiny[6] = {'G', 'E', 'T', ' ', '/', ' '};
    d2_flight_view_t hv;
    make_http_view(tiny, sizeof tiny, &hv);
    check("limit 256: build OK", D2_RAW_PLAN_OK,
          d2_raw_plan_build(ir, tiny, sizeof tiny, 80, &hv, 73, false, &plan));
    check("limit 256: frame count exact", 256, (long)plan.frame_count);
    check("limit 256: fake 250 real 6", 250 + 6, (long)(plan.fake_count + plan.real_count));
    check("limit 256: chunk 1", 1, (long)plan.chunk_max);
    check("limit 256: pmtu stored 73", 73, (long)plan.pmtu);
    check_ok("limit 256: meta <= 16KiB", plan.meta_bytes <= D2_PLAN_MAX && plan.meta_bytes > 256u * 8u);
    free(ir);

    rir_init(&r);
    blob = rir_asset_byte(&r, 0x10, 251);
    p = rir_profile(&r, FIRC_D2_PAYLOAD_ALL);
    f = rir_stage(&r, p, FIRC_D2_OP_FAKE);
    f->blob_asset = (int32_t)blob;
    m = rir_stage(&r, p, FIRC_D2_OP_MULTISPLIT);
    rir_pos(&r, m, FIRC_D2_POS_NUM, 1);
    ir = rir_finish(&r);
    check("limit 257: TOO_LARGE", D2_RAW_PLAN_TOO_LARGE,
          d2_raw_plan_build(ir, tiny, sizeof tiny, 80, &hv, 73, false, &plan));
    check("limit 257: plan zeroed", 0, (long)plan.frame_count | (long)plan.magic);
    free(ir);

    /* pmtu <= 72 invalid. */
    ir = make_simple_multi(FIRC_D2_OP_MULTISPLIT, 0, (const int32_t[]){1}, 1, 0, -1, -1, 1, 0, 0, 0);
    check("pmtu 72: INVAL", D2_RAW_PLAN_INVAL,
          d2_raw_plan_build(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &tv, 72, false, &plan));
    check("pmtu 72: plan zeroed", 0, (long)plan.frame_count | (long)plan.magic);
    free(ir);

    /* PMTU chunking with TS+MD5: pmtu 76 -> chunk 4; every frame fits 76 bytes. */
    rir_init(&r);
    blob = rir_asset_byte(&r, 0x10, 16);
    p = rir_profile(&r, FIRC_D2_PAYLOAD_ALL);
    f = rir_stage(&r, p, FIRC_D2_OP_FAKE);
    f->blob_asset = (int32_t)blob;
    f->flags = FIRC_D2_STAGE_FLAG_TCP_MD5;
    m = rir_stage(&r, p, FIRC_D2_OP_MULTISPLIT);
    rir_pos(&r, m, FIRC_D2_POS_NUM, 1);
    m->flags = FIRC_D2_STAGE_FLAG_TCP_MD5;
    ir = rir_finish(&r);
    check("pmtu chunk plan: build OK", D2_RAW_PLAN_OK,
          d2_raw_plan_build(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &tv, 76, true, &plan));
    check("pmtu chunk plan: chunk 4", 4, (long)plan.chunk_max);
    check("pmtu chunk plan: 26 frames", 26, (long)plan.frame_count);
    d2_raw_tuple_t tp;
    memset(&tp, 0, sizeof tp);
    memcpy(tp.src, "\x0a\x00\x00\x01", 4);
    memcpy(tp.dst, "\x0a\x00\x00\x02", 4);
    tp.sport = 40000;
    tp.dport = 443;
    tp.snd_nxt = 0xfffffff0u;
    tp.rcv_nxt = 0x12345678u;
    tp.tsval = 0xfffffff0u;
    tp.ts_ok = 1;
    tp.ttl = 55;
    uint8_t md5[16];
    for (int i = 0; i < 16; i++) { md5[i] = (uint8_t)(0x80 + i); }
    int fit_ok = 1;
    int self_ok = 1;
    char why[96] = "";
    for (uint32_t i = 0; i < plan.frame_count && (fit_ok || self_ok); i++) {
        size_t n = d2_raw_plan_frame(&plan, i, &tp, HELLO_WWW, sizeof HELLO_WWW, ir, md5,
                                     frame, sizeof frame);
        if (n == 0 || n > 76 || be16_at(frame + 2) != n || be16_at(frame + 6) != 0x4000u) {
            fit_ok = 0;
        }
        if (self_ok && !plan_frame_selfcheck(&plan, i, &tp, HELLO_WWW, sizeof HELLO_WWW, ir, md5,
                                             why, sizeof why)) {
            self_ok = 0;
        }
    }
    check_ok("pmtu chunk plan: every frame <= 76 bytes, DF, total len matches", fit_ok);
    check_ok("pmtu chunk plan: every frame self-consistent", self_ok);
    if (!self_ok) { printf("     selfcheck: %s\n", why); }
    free(ir);

    /* NO_TS: tcp_ts modifier requires negotiated timestamps. */
    ir = make_simple_multi(FIRC_D2_OP_MULTISPLIT, 0, (const int32_t[]){1}, 1, 0, -1, -1, 1, 0, 0, -7);
    check("no-ts ts modifier: NO_TS when not negotiated", D2_RAW_PLAN_NO_TS,
          d2_raw_plan_build(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &tv, 1500, false, &plan));
    check("no-ts ts modifier: plan zeroed", 0, (long)plan.frame_count | (long)plan.magic);
    check("no-ts ts modifier: OK when negotiated", D2_RAW_PLAN_OK,
          d2_raw_plan_build(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &tv, 1500, true, &plan));
    check("no-ts ts modifier: NEEDS_TS flag", D2_RAW_PLAN_FLAG_NEEDS_TS,
          (long)(plan.flags & D2_RAW_PLAN_FLAG_NEEDS_TS));
    check_ok("no-ts ts modifier: frame carries ts_delta", plan.frames[0].ts_delta == -7);
    free(ir);

    /* ts_ok false with tcp_ts 0: OK, frames without TS option. */
    ir = make_simple_multi(FIRC_D2_OP_MULTISPLIT, 0, (const int32_t[]){1}, 1, 0, -1, -1, 1, 0, 0, 0);
    check("no-ts no modifier: OK", D2_RAW_PLAN_OK,
          d2_raw_plan_build(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &tv, 1500, false, &plan));
    memset(&tp, 0, sizeof tp);
    memcpy(tp.src, "\x0a\x00\x00\x01", 4);
    memcpy(tp.dst, "\x0a\x00\x00\x02", 4);
    tp.sport = 40000;
    tp.dport = 443;
    tp.snd_nxt = 1;
    tp.rcv_nxt = 2;
    tp.ts_ok = 0;
    tp.ttl = 64;
    size_t nf = d2_raw_plan_frame(&plan, 0, &tp, HELLO_WWW, sizeof HELLO_WWW, ir, NULL, frame,
                                  sizeof frame);
    check("no-ts frame: length excludes TS option", 40 + plan.frames[0].len, (long)nf);
    check("no-ts frame: data offset words 5", 5, frame[32] >> 4);
    check_ok("no-ts frame: checksums valid", ref_checksums_valid(frame, nf));
    /* tuple ts_ok false with non-zero ts_delta frame -> builder returns 0 (safety). */
    plan_ts = plan;
    plan_ts.frames[0].ts_delta = 5;
    check("plan frame: ts_delta without ts_ok rejected", 0,
          (long)d2_raw_plan_frame(&plan_ts, 0, &tp, HELLO_WWW, sizeof HELLO_WWW, ir, NULL, frame,
                                  sizeof frame));
    /* skipped trailing stage with tcp_ts must not trigger NO_TS. */
    free(ir);

    ir = make_simple_multi(FIRC_D2_OP_MULTISPLIT, 0, (const int32_t[]){1}, 1, 0, -1, -1, 1, 0, -1, 0);
    /* tcp_seq -1 wraps */
    check("tcp_seq -1 plan: OK", D2_RAW_PLAN_OK,
          d2_raw_plan_build(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &tv, 1500, false, &plan));
    check_ok("tcp_seq -1: seq_off wraps for piece0", plan.frames[0].seq_off == 0xffffffffu &&
                                                         plan.frames[1].seq_off == 0);
    tp.snd_nxt = 5;
    size_t n0 = d2_raw_plan_frame(&plan, 0, &tp, HELLO_WWW, sizeof HELLO_WWW, ir, NULL, frame0,
                                  sizeof frame0);
    size_t n1 = d2_raw_plan_frame(&plan, 1, &tp, HELLO_WWW, sizeof HELLO_WWW, ir, NULL, frame1,
                                  sizeof frame1);
    check("seq wrap below zero: snd_nxt 5 + -1 -> 4", 4, (long)ref_rd32(frame0 + 24));
    check_ok("seq wrap: next piece at 5", n1 > 0 && ref_rd32(frame1 + 24) == 5);
    check_ok("seq wrap: frames valid", ref_checksums_valid(frame0, n0) && ref_checksums_valid(frame1, n1));
    free(ir);

    /* Invalid arguments. */
    ir = make_simple_multi(FIRC_D2_OP_MULTISPLIT, 0, (const int32_t[]){1}, 1, 0, -1, -1, 1, 0, 0, 0);
    check("plan invalid: null ir", D2_RAW_PLAN_INVAL,
          d2_raw_plan_build(NULL, HELLO_WWW, sizeof HELLO_WWW, 443, &tv, 1500, false, &plan));
    check("plan invalid: null input", D2_RAW_PLAN_INVAL,
          d2_raw_plan_build(ir, NULL, sizeof HELLO_WWW, 443, &tv, 1500, false, &plan));
    check("plan invalid: null flight", D2_RAW_PLAN_INVAL,
          d2_raw_plan_build(ir, HELLO_WWW, sizeof HELLO_WWW, 443, NULL, 1500, false, &plan));
    check("plan invalid: null plan", D2_RAW_PLAN_INVAL,
          d2_raw_plan_build(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &tv, 1500, false, NULL));
    check("plan invalid: input_len 0", D2_RAW_PLAN_INVAL,
          d2_raw_plan_build(ir, HELLO_WWW, 0, 443, &tv, 1500, false, &plan));
    check("plan invalid: input_len > 64KiB", D2_RAW_PLAN_INVAL,
          d2_raw_plan_build(ir, HELLO_WWW, D2_FLIGHT_MAX + 1, 443, &tv, 1500, false, &plan));
    d2_flight_view_t badv = tv;
    badv.flight_len = sizeof HELLO_WWW + 1;
    check("plan invalid: flight_len > input_len", D2_RAW_PLAN_INVAL,
          d2_raw_plan_build(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &badv, 1500, false, &plan));
    badv = tv;
    badv.data_len = 1;
    check("plan invalid: data_len < flight_len", D2_RAW_PLAN_INVAL,
          d2_raw_plan_build(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &badv, 1500, false, &plan));
    badv = tv;
    badv.payload_bit = FIRC_D2_PAYLOAD_UNKNOWN;
    check("plan unknown payload: NOT_APPLICABLE", D2_RAW_PLAN_NOT_APPLICABLE,
          d2_raw_plan_build(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &badv, 1500, false, &plan));
    badv = tv;
    badv.tls.record_end = 81;
    check("plan invalid: tls record_end mismatch", D2_RAW_PLAN_INVAL,
          d2_raw_plan_build(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &badv, 1500, false, &plan));
    badv = tv;
    badv.tls.hs_len = 2;
    check("plan invalid: tls hs_len too small", D2_RAW_PLAN_INVAL,
          d2_raw_plan_build(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &badv, 1500, false, &plan));
    free(ir);

    /* Plan frame builder argument/bounds checks. */
    ir = make_simple_multi(FIRC_D2_OP_MULTISPLIT, 0, (const int32_t[]){1}, 1, 0, -1, -1, 1, 0, 0, 0);
    check("plan frame: build ref plan", D2_RAW_PLAN_OK,
          d2_raw_plan_build(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &tv, 1500, false, &plan));
    check("plan frame: null plan", 0, (long)d2_raw_plan_frame(NULL, 0, &tp, HELLO_WWW, sizeof HELLO_WWW, ir, NULL, frame, sizeof frame));
    check("plan frame: frame idx out of range", 0, (long)d2_raw_plan_frame(&plan, 2, &tp, HELLO_WWW, sizeof HELLO_WWW, ir, NULL, frame, sizeof frame));
    check("plan frame: null tuple", 0, (long)d2_raw_plan_frame(&plan, 0, NULL, HELLO_WWW, sizeof HELLO_WWW, ir, NULL, frame, sizeof frame));
    check("plan frame: short cap", 0, (long)d2_raw_plan_frame(&plan, 0, &tp, HELLO_WWW, sizeof HELLO_WWW, ir, NULL, frame, 10));
    check("plan frame: short input bounds", 0, (long)d2_raw_plan_frame(&plan, 1, &tp, HELLO_WWW, sizeof HELLO_WWW - 1, ir, NULL, frame, sizeof frame));
    check("plan frame: ttl 0 rejected", 0, (long)d2_raw_plan_frame(&plan, 0, &(d2_raw_tuple_t){ .src = {10,0,0,1}, .dst = {10,0,0,2}, .sport = 1, .dport = 2, .ttl = 0 }, HELLO_WWW, sizeof HELLO_WWW, ir, NULL, frame, sizeof frame));
    memset(&plan_ts, 0, sizeof plan_ts);
    check("plan frame: corrupt magic rejected", 0, (long)d2_raw_plan_frame(&plan_ts, 0, &tp, HELLO_WWW, sizeof HELLO_WWW, ir, NULL, frame, sizeof frame));
    free(ir);

    /* Unsupported combinations and invalid stage fields. */
    rir_init(&r);
    blob = rir_asset_byte(&r, 0x10, 4);
    p = rir_profile(&r, FIRC_D2_PAYLOAD_ALL);
    firc_d2_stage_t *tl = rir_stage(&r, p, FIRC_D2_OP_TLSREC);
    rir_pos(&r, tl, FIRC_D2_POS_NUM, 10);
    m = rir_stage(&r, p, FIRC_D2_OP_MULTISPLIT);
    rir_pos(&r, m, FIRC_D2_POS_NUM, 1);
    firc_d2_ir_t *irx = rir_finish(&r);
    check("tlsrec+raw: UNSUPPORTED plan", D2_RAW_PLAN_UNSUPPORTED,
          d2_raw_plan_build(irx, HELLO_WWW, sizeof HELLO_WWW, 443, &tv, 1500, false, &plan));
    check("tlsrec+raw: UNSUPPORTED ir_check", D2_RAW_PLAN_UNSUPPORTED, d2_raw_ir_check(irx));
    free(irx);

    rir_init(&r);
    p = rir_profile(&r, FIRC_D2_PAYLOAD_ALL);
    m = rir_stage(&r, p, FIRC_D2_OP_MULTISPLIT);
    rir_pos(&r, m, FIRC_D2_POS_NUM, 1);
    firc_d2_stage_t *sp = rir_stage(&r, p, FIRC_D2_OP_SPLIT);
    rir_pos(&r, sp, FIRC_D2_POS_NUM, 10);
    irx = rir_finish(&r);
    check("raw+split: UNSUPPORTED plan", D2_RAW_PLAN_UNSUPPORTED,
          d2_raw_plan_build(irx, HELLO_WWW, sizeof HELLO_WWW, 443, &tv, 1500, false, &plan));
    check("raw+split: UNSUPPORTED ir_check", D2_RAW_PLAN_UNSUPPORTED, d2_raw_ir_check(irx));
    free(irx);

    /* Flow-only IR: raw plan NOT_APPLICABLE, ir_check OK, passthrough false. */
    rir_init(&r);
    p = rir_profile(&r, FIRC_D2_PAYLOAD_ALL);
    sp = rir_stage(&r, p, FIRC_D2_OP_SPLIT);
    rir_pos(&r, sp, FIRC_D2_POS_NUM, 10);
    irx = rir_finish(&r);
    check("flow-only: raw plan NOT_APPLICABLE", D2_RAW_PLAN_NOT_APPLICABLE,
          d2_raw_plan_build(irx, HELLO_WWW, sizeof HELLO_WWW, 443, &tv, 1500, false, &plan));
    check("flow-only: ir_check OK", D2_RAW_PLAN_OK, d2_raw_ir_check(irx));
    check_ok("flow-only: IPv6 passthrough helper false", !d2_raw_strategy_passthrough_ipv6(irx, true));
    free(irx);

    /* Unsupported/invalid raw stage field combos. */
    rir_init(&r);
    p = rir_profile(&r, FIRC_D2_PAYLOAD_ALL);
    firc_d2_stage_t *fake = rir_stage(&r, p, FIRC_D2_OP_FAKE);
    fake->blob_asset = (int32_t)blob;
    fake->seqovl = 1; /* fake does not support seqovl */
    irx = rir_finish(&r);
    check("fake with seqovl: UNSUPPORTED", D2_RAW_PLAN_UNSUPPORTED, d2_raw_ir_check(irx));
    check("fake with seqovl: plan UNSUPPORTED", D2_RAW_PLAN_UNSUPPORTED,
          d2_raw_plan_build(irx, HELLO_WWW, sizeof HELLO_WWW, 443, &tv, 1500, false, &plan));
    free(irx);

    rir_init(&r);
    p = rir_profile(&r, FIRC_D2_PAYLOAD_ALL);
    fake = rir_stage(&r, p, FIRC_D2_OP_FAKE); /* missing blob */
    irx = rir_finish(&r);
    check("fake missing blob: UNSUPPORTED", D2_RAW_PLAN_UNSUPPORTED, d2_raw_ir_check(irx));
    free(irx);

    rir_init(&r);
    p = rir_profile(&r, FIRC_D2_PAYLOAD_ALL);
    fake = rir_stage(&r, p, FIRC_D2_OP_FAKE);
    fake->blob_asset = (int32_t)blob;
    rir_pos(&r, fake, FIRC_D2_POS_NUM, 1); /* fake must not have positions */
    irx = rir_finish(&r);
    check("fake with positions: UNSUPPORTED", D2_RAW_PLAN_UNSUPPORTED, d2_raw_ir_check(irx));
    free(irx);

    rir_init(&r);
    p = rir_profile(&r, FIRC_D2_PAYLOAD_ALL);
    m = rir_stage(&r, p, FIRC_D2_OP_MULTISPLIT); /* no positions */
    irx = rir_finish(&r);
    check("multi no positions: UNSUPPORTED", D2_RAW_PLAN_UNSUPPORTED, d2_raw_ir_check(irx));
    check("multi no positions: plan UNSUPPORTED", D2_RAW_PLAN_UNSUPPORTED,
          d2_raw_plan_build(irx, HELLO_WWW, sizeof HELLO_WWW, 443, &tv, 1500, false, &plan));
    free(irx);

    rir_init(&r);
    p = rir_profile(&r, FIRC_D2_PAYLOAD_ALL);
    m = rir_stage(&r, p, FIRC_D2_OP_MULTISPLIT);
    rir_pos(&r, m, FIRC_D2_POS_NUM, 1);
    m->repeats = 0;
    irx = rir_finish(&r);
    check("repeats 0: UNSUPPORTED", D2_RAW_PLAN_UNSUPPORTED, d2_raw_ir_check(irx));
    free(irx);

    rir_init(&r);
    p = rir_profile(&r, FIRC_D2_PAYLOAD_ALL);
    m = rir_stage(&r, p, FIRC_D2_OP_MULTISPLIT);
    rir_pos(&r, m, FIRC_D2_POS_NUM, 1);
    m->delay_ms = (uint16_t)(FIRC_D2_MAX_DELAY_MS + 1u);
    irx = rir_finish(&r);
    check("delay out of range: UNSUPPORTED", D2_RAW_PLAN_UNSUPPORTED, d2_raw_ir_check(irx));
    free(irx);

    irx = make_simple_multi(FIRC_D2_OP_MULTISPLIT, 0, (const int32_t[]){1}, 1, 0, -1, 0, 1, 0, 0, 0);
    check("pattern without seqovl: UNSUPPORTED", D2_RAW_PLAN_UNSUPPORTED, d2_raw_ir_check(irx));
    check("pattern without seqovl: plan UNSUPPORTED", D2_RAW_PLAN_UNSUPPORTED,
          d2_raw_plan_build(irx, HELLO_WWW, sizeof HELLO_WWW, 443, &tv, 1500, false, &plan));
    free(irx);

    /* Profile/port/payload selection order. */
    rir_init(&r);
    blob = rir_asset_byte(&r, 0x10, 4);
    firc_d2_profile_t *p0 = rir_profile(&r, FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO);
    rir_port(&r, p0, 400, 500);
    fake = rir_stage(&r, p0, FIRC_D2_OP_FAKE);
    fake->blob_asset = (int32_t)blob;
    m = rir_stage(&r, p0, FIRC_D2_OP_MULTISPLIT);
    rir_pos(&r, m, FIRC_D2_POS_NUM, 1);
    firc_d2_profile_t *p1 = rir_profile(&r, FIRC_D2_PAYLOAD_ALL);
    firc_d2_stage_t *m1 = rir_stage(&r, p1, FIRC_D2_OP_MULTISPLIT);
    rir_pos(&r, m1, FIRC_D2_POS_NUM, 5);
    irx = rir_finish(&r);
    check("profile select: ir_check OK", D2_RAW_PLAN_OK, d2_raw_ir_check(irx));
    check("profile select: 450 TLS -> profile 0", D2_RAW_PLAN_OK,
          d2_raw_plan_build(irx, HELLO_WWW, sizeof HELLO_WWW, 450, &tv, 1500, false, &plan));
    check("profile select: profile 0 has 3 frames (fake + 2 real)", 3, (long)plan.frame_count);
    check("profile select: profile index 0", 0, (long)plan.profile_index);
    check_ok("profile select: profile0 separates at 1",
              plan.frames[1].len == 1 && plan.frames[2].offset == 1);
    check("profile select: 399 TLS -> profile 1", D2_RAW_PLAN_OK,
          d2_raw_plan_build(irx, HELLO_WWW, sizeof HELLO_WWW, 399, &tv, 1500, false, &plan));
    check("profile select: profile index 1", 1, (long)plan.profile_index);
    check("profile select: 2 frames (no fake in profile 1)", 2, (long)plan.frame_count);
    check_ok("profile select: profile1 separates at 5",
              plan.frames[0].len == 5 && plan.frames[1].offset == 5);
    check("profile select: 450 HTTP skips TLS-only profile 0", D2_RAW_PLAN_OK,
          d2_raw_plan_build(irx, HTTP_REQ, HTTP_REQ_LEN, 450, &hreq, 1500, false, &plan));
    check("profile select: HTTP selected profile index 1", 1, (long)plan.profile_index);
    check("profile select: HTTP cut 5 frames", 2, (long)plan.frame_count);
    check_ok("profile select: HTTP pieces [0,5),[5,len)",
              plan.frames[0].len == 5 && plan.frames[1].offset == 5 &&
                  plan.frames[1].len == HTTP_REQ_LEN - 5);
    check("profile select: unknown payload NOT_APPLICABLE", D2_RAW_PLAN_NOT_APPLICABLE,
          d2_raw_plan_build(irx, HELLO_WWW, sizeof HELLO_WWW, 450, &(d2_flight_view_t){ .payload_bit = FIRC_D2_PAYLOAD_UNKNOWN, .data_len = 82, .flight_len = 82 }, 1500, false, &plan));
    free(irx);

    /* ir_check / helper invalid args and status names. */
    check("ir_check: null INVAL", D2_RAW_PLAN_INVAL, d2_raw_ir_check(NULL));
    check_ok("passthrough: null ir false", !d2_raw_strategy_passthrough_ipv6(NULL, true));
    check_str("plan status: non_consuming", "non_consuming", d2_raw_plan_status_name(D2_RAW_PLAN_NON_CONSUMING));
    check_str("plan status: no_timestamps", "no_timestamps", d2_raw_plan_status_name(D2_RAW_PLAN_NO_TS));
    check_str("plan status: too_large", "too_large", d2_raw_plan_status_name(D2_RAW_PLAN_TOO_LARGE));
}

/* ------------------------------------------------------------------------- */
/* Repair / fixation / queue / abort / lease tests                           */
/* ------------------------------------------------------------------------- */

static void set_test_attrs(d2_raw_attrs_t *a) {
    memset(a, 0, sizeof *a);
    memcpy(a->src, "\x0a\x00\x00\x01", 4);
    memcpy(a->dst, "\x0a\x00\x00\x02", 4);
    a->sport = 40000;
    a->dport = 443;
    a->ttl = 64;
}

static void open_test_raw(const d2_raw_ops_t *ops, d2_lease_ledger_t *ledger,
                          d2_raw_sock_t *sock) {
    d2_raw_attrs_t attrs;
    set_test_attrs(&attrs);
    char why[96];
    (void)d2_raw_sock_open(ops, &attrs, ledger, sock, why, sizeof why);
}

static void test_repair_happy(void) {
    d2_raw_ops_t ops = fr_ops();
    d2_lease_ledger_t ledger;
    d2_repair_t rep;
    d2_raw_sock_t raw;
    char why[96];
    static uint8_t prefix[82];
    for (int i = 0; i < 82; i++) { prefix[i] = (uint8_t)(i + 1); }

    fr_reset();
    d2_lease_ledger_init(&ledger);
    d2_repair_init(&rep, &ledger);
    open_test_raw(&ops, &ledger, &raw);
    check("repair happy: raw fd opened", 1, raw.fd == 200 && ledger.fds_used == 1);
    d2_repair_attach_raw(&rep, &raw);
    fr.log_count = 0; /* ignore the two raw-socket log entries; keep counters */

    fr.sndbuf_current = 32;
    check("repair prepare: OK", D2_REPAIR_OK,
          d2_repair_prepare(&ops, &rep, FR_TCP_FD, 82, why, sizeof why));
    check("repair prepare: phase IN_REPAIR", D2_REPAIR_IN_REPAIR, d2_repair_phase(&rep));
    check("repair prepare: committed", 1, d2_repair_committed(&rep) ? 1 : 0);
    check("repair prepare: in_repair", 1, rep.in_repair ? 1 : 0);
    check("repair prepare: no_wp_exited false", 0, rep.no_wp_exited ? 1 : 0);
    check("repair prepare: snd_nxt snapshot", 0x11223344u, (long)rep.snd_nxt);
    check("repair prepare: rcv_nxt snapshot", 0x55667788u, (long)rep.rcv_nxt);
    check("repair prepare: original sndbuf", 32, rep.original_sndbuf);
    check("repair prepare: sndbuf changed", 1, rep.sndbuf_changed ? 1 : 0);
    check("repair prepare: queue_len", 82, (long)rep.queue_len);
    check("repair prepare: lease active bytes", 82, (long)ledger.bytes_used == 82 &&
                                                         ledger.leases_used == 1 &&
                                                         rep.lease_active ? 82 : 0);
    /* Exact syscall order and arguments for prepare: 8 calls. */
    check("repair prepare: 8 calls", 8, fr.log_count);
    int seq_ok = fr.log_count == 8;
    if (seq_ok) {
        seq_ok = fr.log[0].kind == FR_K_GETSOCKOPT && fr.log[0].opt == SO_SNDBUF &&
                 fr.log[1].kind == FR_K_SETSOCKOPT && fr.log[1].opt == SO_SNDBUF &&
                 fr.log[1].val == 41 && fr.log[1].len == 4 &&
                 fr.log[2].kind == FR_K_GETSOCKOPT && fr.log[2].opt == SO_SNDBUF &&
                 fr.log[3].kind == FR_K_SETSOCKOPT && fr.log[3].opt == TCP_REPAIR &&
                 fr.log[3].val == TCP_REPAIR_ON && fr.log[4].kind == FR_K_SETSOCKOPT &&
                 fr.log[4].opt == TCP_REPAIR_QUEUE && fr.log[4].val == TCP_SEND_QUEUE &&
                 fr.log[5].kind == FR_K_GETSOCKOPT && fr.log[5].opt == TCP_QUEUE_SEQ &&
                 fr.log[6].kind == FR_K_SETSOCKOPT && fr.log[6].opt == TCP_REPAIR_QUEUE &&
                 fr.log[6].val == TCP_RECV_QUEUE && fr.log[7].kind == FR_K_GETSOCKOPT &&
                 fr.log[7].opt == TCP_QUEUE_SEQ && fr.log[7].fd == FR_TCP_FD;
    }
    check_ok("repair prepare: exact order/arguments (lease, SO_SNDBUF, repair ON, queues)", seq_ok);

    check("repair queue: OK", D2_REPAIR_OK,
          d2_repair_queue(&ops, &rep, FR_TCP_FD, prefix, sizeof prefix, why, sizeof why));
    check("repair queue: phase QUEUED", D2_REPAIR_QUEUED, d2_repair_phase(&rep));
    check("repair queue: select SEND then one write", 1,
          fr.log_count == 10 && fr.log[8].kind == FR_K_SETSOCKOPT &&
              fr.log[8].opt == TCP_REPAIR_QUEUE && fr.log[8].val == TCP_SEND_QUEUE &&
              fr.log[9].kind == FR_K_WRITE && fr.log[9].fd == FR_TCP_FD &&
              fr.log[9].len == 82);
    check("repair queue: single full write", 1,
          fr.write_calls == 1 && fr.last_write_len == 82 && fr.last_write_first == prefix[0]);

    check("repair exit: OK", D2_REPAIR_OK,
          d2_repair_exit(&ops, &rep, FR_TCP_FD, why, sizeof why));
    check("repair exit: phase EXITED", D2_REPAIR_EXITED, d2_repair_phase(&rep));
    check("repair exit: NO_WP only, never OFF", 1,
          fr.log_count == 11 && fr.log[10].kind == FR_K_SETSOCKOPT &&
              fr.log[10].opt == TCP_REPAIR && fr.log[10].val == TCP_REPAIR_OFF_NO_WP &&
              fr.nowp_calls == 1 && fr.off_zero_calls == 0 && rep.no_wp_exited &&
              !rep.in_repair);
    check("repair exit: lease still held (relay pending)", 1,
          ledger.bytes_used == 82 && ledger.leases_used == 1 && rep.lease_active);

    /* Restore confirmation releases lease exactly once. */
    bool confirmed = false;
    fr.sndbuf_current = 82; /* effective from prepare */
    check("repair restore: OK", D2_REPAIR_OK,
          d2_repair_restore_sendbuf(&ops, &rep, FR_TCP_FD, &confirmed, why, sizeof why));
    check("repair restore: confirmed", 1, confirmed ? 1 : 0);
    check("repair restore: syscalls set16 + readback32", 1,
          fr.log_count == 13 && fr.log[11].kind == FR_K_SETSOCKOPT &&
              fr.log[11].opt == SO_SNDBUF && fr.log[11].val == 16 &&
              fr.log[12].kind == FR_K_GETSOCKOPT && fr.log[12].opt == SO_SNDBUF &&
              fr.sndbuf_current == 32);
    check("repair restore: lease released once", 1,
          ledger.bytes_used == 0 && ledger.leases_used == 0 && !rep.lease_active &&
              ledger.lease_releases == 1 && ledger.lease_release_rejects == 0);
    check("repair restore: second release false, no underflow", 1,
          !d2_repair_lease_release(&rep) && ledger.bytes_used == 0 && ledger.leases_used == 0);

    check("repair happy: raw close", 1, d2_raw_sock_close(&ops, &raw) == 1);
    check("repair happy: raw fd closed once, tcp untouched", 1,
          fr.close_by_fd[200] == 1 && fr.close_by_fd[FR_TCP_FD] == 0 && !fr.double_close &&
              ledger.fds_used == 0);
    check("repair happy: no linger or TCP close", 0, fr.linger_calls);

    /* Original sndbuf already sufficient: no SO_SNDBUF set; restore confirms
     * without a set and releases lease. */
    fr_reset();
    d2_lease_ledger_init(&ledger);
    d2_repair_init(&rep, &ledger);
    fr.sndbuf_current = 2000;
    check("repair no-change: prepare OK", D2_REPAIR_OK,
          d2_repair_prepare(&ops, &rep, FR_TCP_FD, 82, why, sizeof why));
    check("repair no-change: sndbuf_changed false", 0, rep.sndbuf_changed ? 1 : 0);
    check("repair no-change: no SO_SNDBUF set call", 0, fr.sndbuf_set_calls);
    check("repair no-change: queue OK", D2_REPAIR_OK,
          d2_repair_queue(&ops, &rep, FR_TCP_FD, prefix, sizeof prefix, why, sizeof why));
    check("repair no-change: exit OK", D2_REPAIR_OK,
          d2_repair_exit(&ops, &rep, FR_TCP_FD, why, sizeof why));
    confirmed = false;
    check("repair no-change: restore OK", D2_REPAIR_OK,
          d2_repair_restore_sendbuf(&ops, &rep, FR_TCP_FD, &confirmed, why, sizeof why));
    check("repair no-change: confirmed and lease released without set", 1,
          confirmed && ledger.bytes_used == 0 && ledger.leases_used == 0 && fr.sndbuf_set_calls == 0);

    /* Phase/argument validation never mutates or calls syscalls. */
    fr_reset();
    d2_lease_ledger_init(&ledger);
    d2_repair_init(&rep, &ledger);
    check("repair invalid: prefix 0", D2_REPAIR_ERR_INVAL,
          d2_repair_prepare(&ops, &rep, FR_TCP_FD, 0, why, sizeof why));
    check("repair invalid: prefix > 64KiB", D2_REPAIR_ERR_INVAL,
          d2_repair_prepare(&ops, &rep, FR_TCP_FD, D2_FLIGHT_MAX + 1, why, sizeof why));
    check("repair invalid: tcp fd negative", D2_REPAIR_ERR_INVAL,
          d2_repair_prepare(&ops, &rep, -1, 82, why, sizeof why));
    check("repair invalid: null ops", D2_REPAIR_ERR_INVAL,
          d2_repair_prepare(NULL, &rep, FR_TCP_FD, 82, why, sizeof why));
    check("repair invalid: queue in IDLE", D2_REPAIR_ERR_STATE,
          d2_repair_queue(&ops, &rep, FR_TCP_FD, prefix, sizeof prefix, why, sizeof why));
    check("repair invalid: exit in IDLE", D2_REPAIR_ERR_STATE,
          d2_repair_exit(&ops, &rep, FR_TCP_FD, why, sizeof why));
    check("repair invalid: zero syscalls", 0, fr.log_count);
    fr.sndbuf_current = 2000;
    check("repair state: prepare OK", D2_REPAIR_OK,
          d2_repair_prepare(&ops, &rep, FR_TCP_FD, 82, why, sizeof why));
    check("repair state: wrong queue len is STATE", D2_REPAIR_ERR_STATE,
          d2_repair_queue(&ops, &rep, FR_TCP_FD, prefix, 10, why, sizeof why));
    check("repair state: wrong queue len wrote nothing", 0, fr.write_calls);
    check("repair state: second prepare while IN_REPAIR is STATE", D2_REPAIR_ERR_STATE,
          d2_repair_prepare(&ops, &rep, FR_TCP_FD, 82, why, sizeof why));
    check("repair state: queue len still 82, write not called", 1,
          rep.queue_len == 82 && fr.write_calls == 0 && rep.phase == D2_REPAIR_IN_REPAIR);
    check("repair state: exit before queue is STATE", D2_REPAIR_ERR_STATE,
          d2_repair_exit(&ops, &rep, FR_TCP_FD, why, sizeof why));
    check("repair state: still IN_REPAIR", D2_REPAIR_IN_REPAIR, d2_repair_phase(&rep));
    (void)d2_repair_abort(&ops, &rep, FR_TCP_FD);
}

static void test_repair_clean_failures(void) {
    d2_raw_ops_t ops = fr_ops();
    d2_lease_ledger_t ledger;
    d2_repair_t rep;
    d2_raw_sock_t raw;
    char why[96];
    static uint8_t prefix[82];
    memset(prefix, 0x5a, sizeof prefix);

    /* SO_SNDBUF read fails: clean, no socket mutation, lease released. */
    fr_reset();
    d2_lease_ledger_init(&ledger);
    d2_repair_init(&rep, &ledger);
    open_test_raw(&ops, &ledger, &raw);
    fr.sndbuf_get_fail_at = 1;
    check("clean sndbuf read fail: ATTR", D2_REPAIR_ERR_ATTR,
          d2_repair_prepare(&ops, &rep, FR_TCP_FD, 82, why, sizeof why));
    check("clean sndbuf read fail: idle/clean/lease released", 1,
          rep.phase == D2_REPAIR_IDLE && !rep.committed && !rep.lease_active &&
              ledger.bytes_used == 0 && ledger.leases_used == 0 && fr.sndbuf_set_calls == 0 &&
              fr.repair_on_calls == 0 && fr.close_calls_total == 0 && fr.linger_calls == 0);
    check("clean sndbuf read fail: raw sock still open", 1, d2_raw_sock_is_open(&raw));
    check("clean sndbuf read fail: close raw only", 1,
          d2_raw_sock_close(&ops, &raw) == 1 && fr.close_by_fd[200] == 1 &&
              fr.close_by_fd[FR_TCP_FD] == 0);

    /* SO_SNDBUF increase fails: clean, lease released, no TCP_REPAIR call. */
    fr_reset();
    d2_lease_ledger_init(&ledger);
    d2_repair_init(&rep, &ledger);
    fr.sndbuf_current = 32;
    fr.sndbuf_set_script[0].fail = true;
    fr.sndbuf_set_script_count = 1;
    check("clean sndbuf set fail: ATTR", D2_REPAIR_ERR_ATTR,
          d2_repair_prepare(&ops, &rep, FR_TCP_FD, 82, why, sizeof why));
    check("clean sndbuf set fail: clean state", 1,
          rep.phase == D2_REPAIR_IDLE && !rep.committed && !rep.lease_active &&
              ledger.bytes_used == 0 && ledger.leases_used == 0 && fr.repair_on_calls == 0 &&
              fr.close_calls_total == 0 && !rep.sndbuf_changed);

    /* Read-back < prefix_len: restores original and releases lease cleanly. */
    fr_reset();
    d2_lease_ledger_init(&ledger);
    d2_repair_init(&rep, &ledger);
    fr.sndbuf_current = 32;
    fr.sndbuf_set_script[0].fail = false;
    fr.sndbuf_set_script[0].newval = 40; /* below 82 */
    fr.sndbuf_set_script_count = 1;
    check("clean sndbuf low readback: ATTR", D2_REPAIR_ERR_ATTR,
          d2_repair_prepare(&ops, &rep, FR_TCP_FD, 82, why, sizeof why));
    check("clean sndbuf low readback: restored 32, lease released, no repair", 1,
          rep.phase == D2_REPAIR_IDLE && !rep.committed && !rep.sndbuf_changed &&
              !rep.lease_active && ledger.bytes_used == 0 && fr.sndbuf_set_calls == 2 &&
              fr.sndbuf_current == 32 && fr.repair_on_calls == 0 && fr.close_calls_total == 0);

    /* TCP_REPAIR ON rejected after sndbuf change: restores sndbuf, releases
     * lease, leaves TCP fd open and protocol state untouched. */
    fr_reset();
    d2_lease_ledger_init(&ledger);
    d2_repair_init(&rep, &ledger);
    open_test_raw(&ops, &ledger, &raw);
    d2_repair_attach_raw(&rep, &raw);
    fr.sndbuf_current = 32;
    fr.fail_repair_on = true;
    check("clean repair ON fail: REPAIR_ON", D2_REPAIR_ERR_REPAIR_ON,
          d2_repair_prepare(&ops, &rep, FR_TCP_FD, 82, why, sizeof why));
    check("clean repair ON fail: clean flags/lease", 1,
          rep.phase == D2_REPAIR_IDLE && !rep.committed && !rep.in_repair &&
              !rep.lease_active && rep.original_sndbuf == 32 && !rep.sndbuf_changed &&
              !rep.sndbuf_restore_failed && ledger.bytes_used == 0 && ledger.leases_used == 0 &&
              ledger.lease_acquires == 1 && ledger.lease_releases == 1);
    check("clean repair ON fail: sndbuf restored, TCP not closed/RST, raw untouched", 1,
          fr.sndbuf_set_calls == 2 && fr.sndbuf_current == 32 && fr.repair_on_calls == 1 &&
              fr.nowp_calls == 0 && fr.off_zero_calls == 0 && fr.linger_calls == 0 &&
              fr.close_by_fd[FR_TCP_FD] == 0 && fr.close_by_fd[200] == 0 && raw.fd == 200);
    check("clean repair ON fail: close raw via normal close", 1,
          d2_raw_sock_close(&ops, &raw) == 1 && fr.close_by_fd[200] == 1 &&
              fr.close_by_fd[FR_TCP_FD] == 0);

    /* Restore failure during pre-commit cleanup is recorded, still clean. */
    fr_reset();
    d2_lease_ledger_init(&ledger);
    d2_repair_init(&rep, &ledger);
    fr.sndbuf_current = 32;
    fr.sndbuf_set_script[0].newval = 82;
    fr.sndbuf_set_script[1].fail = true;
    fr.sndbuf_set_script_count = 2;
    fr.fail_repair_on = true;
    check("clean repair ON fail + restore fail: REPAIR_ON", D2_REPAIR_ERR_REPAIR_ON,
          d2_repair_prepare(&ops, &rep, FR_TCP_FD, 82, why, sizeof why));
    check("clean repair ON fail + restore fail: flagged, lease released, idle", 1,
          rep.phase == D2_REPAIR_IDLE && !rep.committed && rep.sndbuf_restore_failed &&
              !rep.lease_active && ledger.bytes_used == 0 && fr.close_by_fd[FR_TCP_FD] == 0);

    /* Committed snapshot failures (failing inside prepare) abort immediately. */
    struct { const char *name; int queue_fail_at; int seq_fail_at; int seq_len; int want_calls; }
        snaps[] = {
            {"send queue select fails", 1, 0, 4, 0},
            {"send seq fails", 0, 1, 4, 1},
            {"recv queue select fails", 2, 0, 4, 1},
            {"recv seq fails", 0, 2, 4, 2},
            {"seq returns short len", 0, 0, 2, 1},
        };
    for (size_t i = 0; i < sizeof snaps / sizeof snaps[0]; i++) {
        fr_reset();
        d2_lease_ledger_init(&ledger);
        d2_repair_init(&rep, &ledger);
        open_test_raw(&ops, &ledger, &raw);
        d2_repair_attach_raw(&rep, &raw);
        fr.sndbuf_current = 2000;
        fr.queue_set_fail_at = snaps[i].queue_fail_at;
        fr.seq_get_fail_at = snaps[i].seq_fail_at;
        fr.seq_return_len = snaps[i].seq_len;
        enum d2_repair_status st = d2_repair_prepare(&ops, &rep, FR_TCP_FD, 82, why, sizeof why);
        char w[128];
        snprintf(w, sizeof w, "snapshot fail (%s): SNAPSHOT", snaps[i].name);
        check(w, D2_REPAIR_ERR_SNAPSHOT, st);
        snprintf(w, sizeof w, "snapshot fail (%s): committed abort closes raw + RST TCP + lease", snaps[i].name);
        check_ok(w, rep.phase == D2_REPAIR_ABORTED && rep.committed && rep.tcp_closed &&
                        !rep.in_repair && !rep.lease_active && ledger.bytes_used == 0 &&
                        ledger.leases_used == 0 && ledger.lease_releases == 1 &&
                        fr.linger_calls == 1 && fr.linger_onoff == 1 && fr.linger_linger == 0 &&
                        fr.close_by_fd[200] == 1 && fr.close_by_fd[FR_TCP_FD] == 1 &&
                        fr.write_calls == 0 && fr.nowp_calls == 0 &&
                        fr.off_zero_calls == 0 && !fr.double_close &&
                        !d2_raw_sock_is_open(&raw) && ledger.fds_used == 0);
        /* attempt abort is idempotent: no double raw/TCP close or lease release */
        d2_raw_attempt_abort(&ops, &rep, &raw, FR_TCP_FD);
        snprintf(w, sizeof w, "snapshot fail (%s): attempt abort idempotent", snaps[i].name);
        check_ok(w, fr.close_by_fd[200] == 1 && fr.close_by_fd[FR_TCP_FD] == 1 &&
                        !fr.double_close && ledger.leases_used == 0 &&
                        ledger.lease_release_rejects == 0 && ledger.fds_used == 0);
        d2_raw_attempt_abort(&ops, &rep, &raw, FR_TCP_FD);
        snprintf(w, sizeof w, "snapshot fail (%s): second abort still idempotent", snaps[i].name);
        check_ok(w, fr.close_by_fd[200] == 1 && fr.close_by_fd[FR_TCP_FD] == 1 &&
                        ledger.lease_release_rejects == 0 && !fr.double_close);
    }

    /* attempt_abort in IDLE closes raw only and never closes TCP. */
    fr_reset();
    d2_lease_ledger_init(&ledger);
    d2_repair_init(&rep, &ledger);
    open_test_raw(&ops, &ledger, &raw);
    d2_raw_attempt_abort(&ops, &rep, &raw, FR_TCP_FD);
    check("attempt abort IDLE: raw closed, TCP untouched, no lease", 1,
          fr.close_by_fd[200] == 1 && fr.close_by_fd[FR_TCP_FD] == 0 && fr.linger_calls == 0 &&
              !d2_raw_sock_is_open(&raw) && ledger.fds_used == 0 && ledger.leases_used == 0);
}

static void test_repair_committed_failures(void) {
    d2_raw_ops_t ops = fr_ops();
    d2_lease_ledger_t ledger;
    d2_repair_t rep;
    d2_raw_sock_t raw;
    char why[96];
    static uint8_t prefix[82];
    for (int i = 0; i < 82; i++) { prefix[i] = (uint8_t)(0x40 + i); }

    /* Prefix queue select fails. */
    fr_reset();
    d2_lease_ledger_init(&ledger);
    d2_repair_init(&rep, &ledger);
    open_test_raw(&ops, &ledger, &raw);
    d2_repair_attach_raw(&rep, &raw);
    fr.sndbuf_current = 2000;
    fr.queue_set_fail_at = 3;
    check("queue sel fail: prepare OK", D2_REPAIR_OK,
          d2_repair_prepare(&ops, &rep, FR_TCP_FD, 82, why, sizeof why));
    check("queue sel fail: QUEUE", D2_REPAIR_ERR_QUEUE,
          d2_repair_queue(&ops, &rep, FR_TCP_FD, prefix, sizeof prefix, why, sizeof why));
    check("queue sel fail: no write, committed abort raw + RST + lease", 1,
          fr.write_calls == 0 && rep.phase == D2_REPAIR_ABORTED && rep.committed &&
              rep.tcp_closed && rep.lease_active == false && ledger.bytes_used == 0 &&
              fr.linger_calls == 1 && fr.linger_onoff == 1 && fr.linger_linger == 0 &&
              fr.close_by_fd[FR_TCP_FD] == 1 && fr.close_by_fd[200] == 1 && !fr.double_close);
    d2_raw_attempt_abort(&ops, &rep, &raw, FR_TCP_FD);
    check("queue sel fail: attempt abort idempotent, no double close", 1,
          fr.close_by_fd[200] == 1 && fr.close_by_fd[FR_TCP_FD] == 1 && !fr.double_close &&
              ledger.leases_used == 0 && ledger.fds_used == 0 && fr.off_zero_calls == 0);

    /* Partial/short/zero/failed/EINTR/ENOSPC queue write: abort, no top-up. */
    struct { const char *name; int mode; } wfails[] = {
        {"short write", 1}, {"zero write", 2}, {"EIO write", 3},
        {"EINTR write", 4}, {"ENOSPC write", 5},
    };
    for (size_t i = 0; i < sizeof wfails / sizeof wfails[0]; i++) {
        fr_reset();
        d2_lease_ledger_init(&ledger);
        d2_repair_init(&rep, &ledger);
        open_test_raw(&ops, &ledger, &raw);
        d2_repair_attach_raw(&rep, &raw);
        fr.sndbuf_current = 2000;
        fr.write_mode = wfails[i].mode;
        check("queue write fail: prepare OK", D2_REPAIR_OK,
              d2_repair_prepare(&ops, &rep, FR_TCP_FD, 82, why, sizeof why));
        char w[128];
        snprintf(w, sizeof w, "queue write fail (%s): QUEUE", wfails[i].name);
        check(w, D2_REPAIR_ERR_QUEUE,
              d2_repair_queue(&ops, &rep, FR_TCP_FD, prefix, sizeof prefix, why, sizeof why));
        snprintf(w, sizeof w, "queue write fail (%s): single write, raw+RST close, lease released", wfails[i].name);
        check_ok(w, fr.write_calls == 1 && rep.phase == D2_REPAIR_ABORTED && rep.tcp_closed &&
                        ledger.bytes_used == 0 && ledger.leases_used == 0 &&
                        fr.linger_calls == 1 && fr.linger_onoff == 1 && fr.linger_linger == 0 &&
                        fr.close_by_fd[FR_TCP_FD] == 1 && fr.close_by_fd[200] == 1 &&
                        fr.off_zero_calls == 0 && fr.nowp_calls == 0 && !fr.double_close);
        d2_raw_attempt_abort(&ops, &rep, &raw, FR_TCP_FD);
        snprintf(w, sizeof w, "queue write fail (%s): attempt abort idempotent", wfails[i].name);
        check_ok(w, fr.close_by_fd[200] == 1 && fr.close_by_fd[FR_TCP_FD] == 1 &&
                        !fr.double_close && ledger.fds_used == 0);
    }

    /* Missing TCP_REPAIR_OFF_NO_WP: never fall back to TCP_REPAIR_OFF (0),
     * abort immediately and never write suffix/original again. */
    fr_reset();
    d2_lease_ledger_init(&ledger);
    d2_repair_init(&rep, &ledger);
    open_test_raw(&ops, &ledger, &raw);
    d2_repair_attach_raw(&rep, &raw);
    fr.sndbuf_current = 32;
    fr.fail_no_wp = true;
    check("no_wp: prepare OK", D2_REPAIR_OK,
          d2_repair_prepare(&ops, &rep, FR_TCP_FD, 82, why, sizeof why));
    check("no_wp: queue OK", D2_REPAIR_OK,
          d2_repair_queue(&ops, &rep, FR_TCP_FD, prefix, sizeof prefix, why, sizeof why));
    int writes_before_exit = fr.write_calls;
    check("no_wp: exit NO_WP fails", D2_REPAIR_ERR_NO_WP,
          d2_repair_exit(&ops, &rep, FR_TCP_FD, why, sizeof why));
    check("no_wp: no ordinary OFF fallback call", 0, fr.off_zero_calls);
    check("no_wp: NO_WP attempted once, then raw+RST close", 1,
          fr.nowp_calls == 1 && rep.phase == D2_REPAIR_ABORTED && rep.committed &&
              rep.tcp_closed && !rep.lease_active && ledger.bytes_used == 0 &&
              ledger.leases_used == 0 && fr.linger_calls == 1 && fr.linger_onoff == 1 &&
              fr.linger_linger == 0 && fr.close_by_fd[FR_TCP_FD] == 1 &&
              fr.close_by_fd[200] == 1 && !fr.double_close && !rep.no_wp_exited);
    check("no_wp: no further write after failed exit", writes_before_exit, fr.write_calls);
    d2_raw_attempt_abort(&ops, &rep, &raw, FR_TCP_FD);
    check("no_wp: attempt abort idempotent", 1,
          fr.close_by_fd[200] == 1 && fr.close_by_fd[FR_TCP_FD] == 1 && !fr.double_close &&
              ledger.fds_used == 0 && ledger.lease_release_rejects == 0);

    /* Explicit abort after EXITED: raw closed, TCP RST, lease released once. */
    fr_reset();
    d2_lease_ledger_init(&ledger);
    d2_repair_init(&rep, &ledger);
    open_test_raw(&ops, &ledger, &raw);
    d2_repair_attach_raw(&rep, &raw);
    fr.sndbuf_current = 2000;
    check("abort exited: prepare OK", D2_REPAIR_OK,
          d2_repair_prepare(&ops, &rep, FR_TCP_FD, 82, why, sizeof why));
    check("abort exited: queue OK", D2_REPAIR_OK,
          d2_repair_queue(&ops, &rep, FR_TCP_FD, prefix, sizeof prefix, why, sizeof why));
    check("abort exited: exit OK", D2_REPAIR_OK,
          d2_repair_exit(&ops, &rep, FR_TCP_FD, why, sizeof why));
    d2_raw_attempt_abort(&ops, &rep, &raw, FR_TCP_FD);
    check("abort exited: raw then RST close, lease released once", 1,
          fr.close_by_fd[200] == 1 && fr.close_by_fd[FR_TCP_FD] == 1 && !fr.double_close &&
              fr.linger_calls == 1 && fr.linger_onoff == 1 && fr.linger_linger == 0 &&
              rep.phase == D2_REPAIR_ABORTED && ledger.bytes_used == 0 && ledger.leases_used == 0 &&
              ledger.lease_releases == 1 && ledger.lease_release_rejects == 0);
    d2_raw_attempt_abort(&ops, &rep, &raw, FR_TCP_FD);
    check("abort exited: second attempt abort idempotent", 1,
          fr.close_by_fd[200] == 1 && fr.close_by_fd[FR_TCP_FD] == 1 && fr.linger_calls == 1 &&
              ledger.lease_releases == 1 && !fr.double_close);

    /* State errors do not mutate. */
    fr_reset();
    d2_lease_ledger_init(&ledger);
    d2_repair_init(&rep, &ledger);
    fr.sndbuf_current = 2000;
    check("queue state: prepare OK", D2_REPAIR_OK,
          d2_repair_prepare(&ops, &rep, FR_TCP_FD, 82, why, sizeof why));
    check("queue state: abort OK", D2_REPAIR_OK, d2_repair_abort(&ops, &rep, FR_TCP_FD));
    check("queue state: queue after abort is STATE", D2_REPAIR_ERR_STATE,
          d2_repair_queue(&ops, &rep, FR_TCP_FD, prefix, sizeof prefix, why, sizeof why));
    check("queue state: exit after abort is STATE", D2_REPAIR_ERR_STATE,
          d2_repair_exit(&ops, &rep, FR_TCP_FD, why, sizeof why));
    check("queue state: no write after abort", 0, fr.write_calls);
}

static void test_repair_lease_lifecycle(void) {
    d2_raw_ops_t ops = fr_ops();
    d2_lease_ledger_t ledger, other;
    d2_repair_t rep;
    d2_raw_sock_t raw;
    d2_raw_lease_t token;
    char why[96];
    static uint8_t prefix[82];
    memset(prefix, 0x77, sizeof prefix);

    /* Restore unconfirmed: lease stays attached; handoff to owner; owner
     * releases on fd close exactly once; foreign release rejected. */
    fr_reset();
    d2_lease_ledger_init(&ledger);
    d2_lease_ledger_init(&other);
    d2_repair_init(&rep, &ledger);
    open_test_raw(&ops, &ledger, &raw);
    fr.sndbuf_current = 32;
    fr.sndbuf_set_script[0].newval = 82; /* prepare set -> 82 */
    fr.sndbuf_set_script[1].newval = 82; /* restore set fails to return to 32 */
    fr.sndbuf_set_script_count = 2;
    check("lease unconfirmed: prepare", D2_REPAIR_OK,
          d2_repair_prepare(&ops, &rep, FR_TCP_FD, 82, why, sizeof why));
    check("lease unconfirmed: queue", D2_REPAIR_OK,
          d2_repair_queue(&ops, &rep, FR_TCP_FD, prefix, sizeof prefix, why, sizeof why));
    check("lease unconfirmed: exit", D2_REPAIR_OK,
          d2_repair_exit(&ops, &rep, FR_TCP_FD, why, sizeof why));
    bool confirmed = true;
    check("lease unconfirmed: restore returns OK unconfirmed", D2_REPAIR_OK,
          d2_repair_restore_sendbuf(&ops, &rep, FR_TCP_FD, &confirmed, why, sizeof why));
    check("lease unconfirmed: confirmed false, lease still held", 1,
          !confirmed && rep.lease_active && rep.sndbuf_changed && ledger.bytes_used == 82 &&
              ledger.leases_used == 1 && ledger.lease_releases == 0);
    check("lease unconfirmed: handoff takes token", 1,
          d2_repair_lease_take(&rep, &token) && !rep.lease_active && token.active &&
              token.bytes == 82);
    check("lease unconfirmed: repair release after take is no-op", 0,
          d2_repair_lease_release(&rep) ? 1 : 0);
    d2_raw_lease_t token_dummy;
    check("lease unconfirmed: second take fails without touching active token", 1,
          !d2_repair_lease_take(&rep, &token_dummy) && !token_dummy.active && token.active);
    /* Need active token for foreign release test: use a second attempt token. */
    d2_repair_t rep2;
    d2_repair_init(&rep2, &ledger);
    fr.sndbuf_current = 2000;
    check("lease foreign: prepare second", D2_REPAIR_OK,
          d2_repair_prepare(&ops, &rep2, 51, 40, why, sizeof why));
    d2_raw_lease_t token2;
    check("lease foreign: take second token", 1, d2_repair_lease_take(&rep2, &token2));
    check("lease foreign: wrong ledger rejected, token intact", 1,
          !d2_raw_lease_release(&other, &token2) && token2.active && other.bytes_used == 0 &&
              other.lease_release_rejects == 1 && ledger.bytes_used == 122 && ledger.leases_used == 2);
    /* Simulate owner closing fd then releasing its token. */
    check("lease foreign: close tcp fd", 1, fr_close(FR_TCP_FD) == 0);
    check("lease foreign: owner release once", 1,
          d2_raw_lease_release(&ledger, &token) && ledger.bytes_used == 40 && ledger.leases_used == 1 &&
              !token.active);
    check("lease foreign: owner double release rejected", 1,
          !d2_raw_lease_release(&ledger, &token) && ledger.bytes_used == 40 &&
              ledger.leases_used == 1 && ledger.lease_release_rejects == 1);
    check("lease foreign: null ledger/token rejected", 1,
          !d2_raw_lease_release(NULL, &token2) && !d2_raw_lease_release(&ledger, NULL) &&
              ledger.bytes_used == 40);
    check("lease foreign: release second token", 1,
          d2_raw_lease_release(&ledger, &token2) && ledger.bytes_used == 0 && ledger.leases_used == 0);
    (void)d2_repair_abort(&ops, &rep2, 51); /* already lease-less; closes TCP fd 51 */
    check("lease foreign: close raw", 1, d2_raw_sock_close(&ops, &raw) == 1);

    /* Restore setsockopt fails: unconfirmed, then release on fd close path
     * via d2_repair_lease_release after owner closes fd. */
    fr_reset();
    d2_lease_ledger_init(&ledger);
    d2_repair_init(&rep, &ledger);
    fr.sndbuf_current = 32;
    fr.sndbuf_set_script[0].newval = 82;
    fr.sndbuf_set_script[1].fail = true;
    fr.sndbuf_set_script_count = 2;
    check("lease restore set fail: prepare", D2_REPAIR_OK,
          d2_repair_prepare(&ops, &rep, FR_TCP_FD, 82, why, sizeof why));
    check("lease restore set fail: queue", D2_REPAIR_OK,
          d2_repair_queue(&ops, &rep, FR_TCP_FD, prefix, sizeof prefix, why, sizeof why));
    check("lease restore set fail: exit", D2_REPAIR_OK,
          d2_repair_exit(&ops, &rep, FR_TCP_FD, why, sizeof why));
    confirmed = true;
    check("lease restore set fail: restore OK unconfirmed", D2_REPAIR_OK,
          d2_repair_restore_sendbuf(&ops, &rep, FR_TCP_FD, &confirmed, why, sizeof why));
    check("lease restore set fail: unconfirmed, still held", 1,
          !confirmed && rep.lease_active && ledger.bytes_used == 82);
    check("lease restore set fail: repair release on fd close", 1,
          d2_repair_lease_release(&rep) && !rep.lease_active && ledger.bytes_used == 0 &&
              ledger.leases_used == 0);
    check("lease restore set fail: double repair release false/no underflow", 1,
          !d2_repair_lease_release(&rep) && ledger.bytes_used == 0 && ledger.leases_used == 0 &&
              ledger.lease_releases == 1);

    /* Restore called in wrong phase is STATE. */
    fr_reset();
    d2_lease_ledger_init(&ledger);
    d2_repair_init(&rep, &ledger);
    check("restore state: IDLE rejected", D2_REPAIR_ERR_STATE,
          d2_repair_restore_sendbuf(&ops, &rep, FR_TCP_FD, &confirmed, why, sizeof why));
}

static void test_repair_budget_limits(void) {
    d2_raw_ops_t ops = fr_ops();
    d2_lease_ledger_t ledger;
    d2_repair_t reps[D2_RAW_LEASES + 1];
    char why[96];
    d2_repair_t rep9;

    /* 8 attempts x 64 KiB prefix = exactly 512 KiB / 8 leases. */
    fr_reset();
    d2_lease_ledger_init(&ledger);
    fr.sndbuf_current = 200000;
    int all_ok = 1;
    for (unsigned i = 0; i < D2_RAW_LEASES; i++) {
        d2_repair_init(&reps[i], &ledger);
        if (d2_repair_prepare(&ops, &reps[i], 50 + (int)i, D2_FLIGHT_MAX, why, sizeof why) != D2_REPAIR_OK) {
            all_ok = 0;
        }
    }
    check_ok("budget: 8 x 64KiB prepares succeed", all_ok);
    check("budget: ledger bytes exact 512KiB", D2_RAW_LEASE_BYTES, (long)ledger.bytes_used);
    check("budget: ledger leases exact 8", D2_RAW_LEASES, (long)ledger.leases_used);
    check("budget: peak bytes 512KiB", D2_RAW_LEASE_BYTES, (long)ledger.peak_bytes);
    int log_before = fr.log_count;
    d2_repair_init(&rep9, &ledger);
    check("budget: 9th prepare LIMIT", D2_REPAIR_ERR_LIMIT,
          d2_repair_prepare(&ops, &rep9, 58, D2_FLIGHT_MAX, why, sizeof why));
    check("budget: 9th rejected before any syscall", log_before, fr.log_count);
    check("budget: 9th clean idle, no lease", 1,
          rep9.phase == D2_REPAIR_IDLE && !rep9.committed && !rep9.lease_active &&
              rep9.lease.bytes == 0 && ledger.bytes_used == D2_RAW_LEASE_BYTES &&
              ledger.leases_used == D2_RAW_LEASES && ledger.lease_acquire_failures == 1);

    /* Release one lease by aborting an EXITED/IN_REPAIR attempt -> slot reusable. */
    check("budget: abort one in-repair attempt", D2_REPAIR_OK,
          d2_repair_abort(&ops, &reps[0], 50));
    check("budget: one lease returned", 1,
          ledger.bytes_used == D2_RAW_LEASE_BYTES - D2_FLIGHT_MAX &&
              ledger.leases_used == D2_RAW_LEASES - 1 && fr.close_by_fd[50] == 1 &&
              fr.linger_calls == 1);
    d2_repair_init(&rep9, &ledger);
    check("budget: 9th prepare now succeeds", D2_REPAIR_OK,
          d2_repair_prepare(&ops, &rep9, 58, D2_FLIGHT_MAX, why, sizeof why));
    check("budget: ledger full again", 1,
          ledger.bytes_used == D2_RAW_LEASE_BYTES && ledger.leases_used == D2_RAW_LEASES);
    /* Cleanup all: abort 1..7 and rep9; reps[0] already aborted. */
    for (unsigned i = 1; i < D2_RAW_LEASES; i++) {
        check("budget: abort attempt", D2_REPAIR_OK, d2_repair_abort(&ops, &reps[i], 50 + (int)i));
    }
    check("budget: abort 9th", D2_REPAIR_OK, d2_repair_abort(&ops, &rep9, 58));
    check("budget: ledger zero after cleanup", 1,
          ledger.bytes_used == 0 && ledger.leases_used == 0 && ledger.lease_acquires == 9 &&
              ledger.lease_releases == 9 && ledger.lease_release_rejects == 0);

    /* Explicit byte-limit boundary with leases_limit raised (512 KiB exact vs +1). */
    fr_reset();
    d2_lease_ledger_init(&ledger);
    ledger.leases_limit = 100; /* test-only override to isolate byte limit */
    fr.sndbuf_current = 200000;
    for (unsigned i = 0; i < 8; i++) {
        d2_repair_init(&reps[i], &ledger);
        check("byte budget: fill 64KiB lease", D2_REPAIR_OK,
              d2_repair_prepare(&ops, &reps[i], 50 + (int)i, D2_FLIGHT_MAX, why, sizeof why));
    }
    check("byte budget: bytes at 512KiB", D2_RAW_LEASE_BYTES, (long)ledger.bytes_used);
    log_before = fr.log_count;
    d2_repair_init(&rep9, &ledger);
    check("byte budget: 1 more byte fails LIMIT", D2_REPAIR_ERR_LIMIT,
          d2_repair_prepare(&ops, &rep9, 58, 1, why, sizeof why));
    check("byte budget: failed request makes no syscalls", log_before, fr.log_count);
    check("byte budget: bytes unchanged 512KiB, lease 8", 1,
          ledger.bytes_used == D2_RAW_LEASE_BYTES && ledger.leases_used == 8 &&
              ledger.lease_acquire_failures == 1 && rep9.phase == D2_REPAIR_IDLE);
    for (unsigned i = 0; i < 8; i++) {
        (void)d2_repair_abort(&ops, &reps[i], 50 + (int)i);
    }
    check("byte budget: ledger zero", 0, (long)ledger.bytes_used | (long)ledger.leases_used);

    /* Lease cleanup when a clean pre-commit failure happens (not leaked). */
    fr_reset();
    d2_lease_ledger_init(&ledger);
    d2_repair_init(&rep9, &ledger);
    fr.sndbuf_get_fail_at = 1;
    check("budget: clean failure releases lease", D2_REPAIR_ERR_ATTR,
          d2_repair_prepare(&ops, &rep9, 50, D2_FLIGHT_MAX, why, sizeof why));
    check("budget: clean failure ledger zero", 1,
          ledger.bytes_used == 0 && ledger.leases_used == 0 && ledger.lease_acquires == 1 &&
              ledger.lease_releases == 1 && ledger.peak_bytes == D2_FLIGHT_MAX);
    check("budget: clean failure phase IDLE", D2_REPAIR_IDLE, d2_repair_phase(&rep9));
    check_str("repair status name no_wp", "no_wp", d2_repair_status_name(D2_REPAIR_ERR_NO_WP));
    check_str("repair phase name exited", "exited", d2_repair_phase_name(D2_REPAIR_EXITED));
}

/* ------------------------------------------------------------------------- */
/* Raw send scheduler tests                                                  */
/* ------------------------------------------------------------------------- */

typedef struct trng {
    int calls;
    int fail_at;
    uint32_t seed;
} trng_t;

static int test_rng_fn(void *ud, uint8_t *out, size_t len) {
    trng_t *t = (trng_t *)ud;
    t->calls++;
    if (t->fail_at != 0 && t->calls == t->fail_at) { return -1; }
    for (size_t i = 0; i < len; i++) { out[i] = (uint8_t)(t->seed++ & 0xffu); }
    return 0;
}

static d2_raw_tuple_t sender_tuple(void) {
    d2_raw_tuple_t tp;
    memset(&tp, 0, sizeof tp);
    memcpy(tp.src, "\x0a\x00\x00\x01", 4);
    memcpy(tp.dst, "\x0a\x00\x00\x02", 4);
    tp.sport = 40000;
    tp.dport = 443;
    tp.snd_nxt = 0x10000000u;
    tp.rcv_nxt = 0x20000000u;
    tp.tsval = 500;
    tp.ts_ok = 1;
    tp.ttl = 64;
    return tp;
}

static void build_sender_simple2(void) {
    d2_flight_view_t tv;
    make_tls_view(HELLO_WWW, sizeof HELLO_WWW, &tv);
    firc_d2_ir_t *ir = make_simple_multi(FIRC_D2_OP_MULTISPLIT, 0, (const int32_t[]){1}, 1, 0,
                                         -1, -1, 1, 0, 0, 0);
    (void)d2_raw_plan_build(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &tv, 1500, true, &plan);
    free(ir);
}

static void build_sender_md5(void) {
    d2_flight_view_t tv;
    make_tls_view(HELLO_WWW, sizeof HELLO_WWW, &tv);
    firc_d2_ir_t *ir = make_simple_multi(FIRC_D2_OP_MULTISPLIT, FIRC_D2_STAGE_FLAG_TCP_MD5,
                                         (const int32_t[]){1}, 1, 0, -1, -1, 1, 0, 0, 0);
    (void)d2_raw_plan_build(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &tv, 1500, true, &plan);
    free(ir);
}

static void build_sender_delay(void) {
    d2_flight_view_t tv;
    make_tls_view(HELLO_WWW, sizeof HELLO_WWW, &tv);
    rir_init(&r);
    firc_d2_profile_t *p = rir_profile(&r, FIRC_D2_PAYLOAD_ALL);
    firc_d2_stage_t *m = rir_stage(&r, p, FIRC_D2_OP_MULTISPLIT);
    rir_pos(&r, m, FIRC_D2_POS_NUM, 1);
    m->delay_ms = 7;
    firc_d2_ir_t *ir = rir_finish(&r);
    (void)d2_raw_plan_build(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &tv, 1500, true, &plan);
    free(ir);
}

static void build_sender_quantum(void) {
    static const uint8_t tiny[6] = {'G', 'E', 'T', ' ', '/', ' '};
    d2_flight_view_t hv;
    make_http_view(tiny, sizeof tiny, &hv);
    rir_init(&r);
    firc_d2_profile_t *p = rir_profile(&r, FIRC_D2_PAYLOAD_ALL);
    firc_d2_stage_t *m = rir_stage(&r, p, FIRC_D2_OP_MULTISPLIT);
    rir_pos(&r, m, FIRC_D2_POS_NUM, 1);
    m->repeats = 5; /* (1 + 5) chunks x 5 repeats = 30 INPUT frames at chunk 1 */
    firc_d2_ir_t *ir = rir_finish(&r);
    (void)d2_raw_plan_build(ir, tiny, sizeof tiny, 80, &hv, 73, false, &plan);
    free(ir);
}

static void test_sender_quantum_and_golden(void) {
    d2_raw_ops_t ops = fr_ops();
    d2_raw_sender_t s;
    d2_raw_tuple_t tp = sender_tuple();

    /* Golden scheduler frames: two real frames with wrapped seq, TS option
     * and per-frame MD5 bytes generated once from the injected RNG. */
    build_sender_md5();
    check("sender md5: plan 2 frames", 2, (long)plan.frame_count);
    fr_reset();
    trng_t trng;
    memset(&trng, 0, sizeof trng);
    d2_raw_sender_init(&s, 0, 1000, test_rng_fn, &trng);
    check("sender md5: step OK", D2_RAW_SEND_OK,
          d2_raw_send_step(&s, &ops, 200, &plan, &tp, HELLO_WWW, sizeof HELLO_WWW, NULL, 0,
                           frame0, sizeof frame0));
    check("sender md5: frames_sent/send_calls 2", 1, s.frames_sent == 2 && s.send_calls == 2);
    check("sender md5: rng called once per frame", 1, trng.calls == 2 && s.md5_calls == 2);
    check("sender md5: md5 cache cleared", 1, s.md5_frame == UINT32_MAX);
    check("sender md5: no retries", 1, s.retries == 0 && s.eintr_count == 0 &&
                                         s.eagain_count == 0 && s.enobufs_count == 0);
    int nms = 99;
    (void)d2_raw_sender_next_ms(&s, 0, &nms);
    check("sender md5: done next_ms -2", -2, nms);
    check("sender md5: fr slots 2", 2, fr.send_slots_used);
    check("sender md5: MSG_DONTWAIT on all sendto", 1, fr.send_flags_bad == 0 &&
                                                        fr.send_slots[0].flags == MSG_DONTWAIT &&
                                                        fr.send_slots[1].flags == MSG_DONTWAIT);
    check_ok("sender md5: sendto peer sockaddr_in matches tuple dst/dport",
             fr.send_addr_bad == 0 && fr.last_send_family == AF_INET &&
                 fr.last_send_port == 443 &&
                 memcmp(fr.last_send_ip, "\x0a\x00\x00\x02", 4) == 0);
    check("sender md5: frame lengths 73 and 153", 1,
          fr.send_slots[0].len == 73 && fr.send_slots[1].len == 153);
    check("sender md5: frame0 md5 bytes 00..0f", 1,
          memcmp(fr.send_slots[0].bytes + 54, "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f", 16) == 0);
    check("sender md5: frame1 md5 bytes 10..1f", 1,
          memcmp(fr.send_slots[1].bytes + 54, "\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f", 16) == 0);
    check_ok("sender md5: frame checksums valid",
              ref_checksums_valid(fr.send_slots[0].bytes, fr.send_slots[0].len) &&
                  ref_checksums_valid(fr.send_slots[1].bytes, fr.send_slots[1].len));
    check_ok("sender md5: seq/ack/ts/ttl/payload",
              ref_rd32(fr.send_slots[0].bytes + 24) == 0x10000000u &&
                  ref_rd32(fr.send_slots[1].bytes + 24) == 0x10000001u &&
                  ref_rd32(fr.send_slots[0].bytes + 28) == 0x20000000u &&
                  ref_rd32(fr.send_slots[0].bytes + 44) == 500 &&
                  fr.send_slots[0].bytes[8] == 64 && fr.send_slots[0].bytes[72] == HELLO_WWW[0] &&
                  memcmp(fr.send_slots[1].bytes + 72, HELLO_WWW + 1, 81) == 0);
    check("sender md5: calling step after OK is a no-op", D2_RAW_SEND_OK,
          d2_raw_send_step(&s, &ops, 200, &plan, &tp, HELLO_WWW, sizeof HELLO_WWW, NULL, 5,
                           frame0, sizeof frame0));
    check("sender md5: still 2 sendto calls", 2, fr.send_calls);

    /* Quantum <=16 frames per pass on a 30-frame plan; MORE then OK. */
    build_sender_quantum();
    check("sender quantum: plan 30 frames", 30, (long)plan.frame_count);
    static const uint8_t tiny[6] = {'G', 'E', 'T', ' ', '/', ' '};
    fr_reset();
    d2_raw_sender_init(&s, 0, 1000, NULL, NULL);
    int qnext = 99;
    check_ok("sender quantum: next_ms before first step 0",
             d2_raw_sender_next_ms(&s, 0, &qnext) == D2_OK);
    check("sender quantum: initial next_ms 0", 0, qnext);
    check("sender quantum: pass 1 returns MORE", D2_RAW_SEND_MORE,
          d2_raw_send_step(&s, &ops, 200, &plan, &tp, tiny, sizeof tiny, NULL, 0, frame0,
                           sizeof frame0));
    check("sender quantum: pass 1 sends 16 frames", 1,
          fr.send_calls == 16 && s.frames_sent == 16 && s.frame_idx == 16);
    check_ok("sender quantum: MORE next_ms 0",
             d2_raw_sender_next_ms(&s, 0, &qnext) == D2_OK && qnext == 0);
    check("sender quantum: pass 2 returns OK", D2_RAW_SEND_OK,
          d2_raw_send_step(&s, &ops, 200, &plan, &tp, tiny, sizeof tiny, NULL, 0, frame0,
                           sizeof frame0));
    check("sender quantum: total 30 frames in 30 calls", 1,
          fr.send_calls == 30 && s.frames_sent == 30 && s.frame_idx == 30);
    int every_ok = 1;
    for (int i = 0; i < 30; i++) {
        if (fr.send_slots[i].rc != 53 || fr.send_slots[i].len != 53) { every_ok = 0; }
    }
    check_ok("sender quantum: every frame ok, 53 bytes (TS+1)", every_ok);
    check_ok("sender quantum: next_ms -2 after done",
             d2_raw_sender_next_ms(&s, 0, &qnext) == D2_OK && qnext == -2);
    check("sender quantum: MSG_DONTWAIT all", 0, fr.send_flags_bad);
}

static void test_sender_retries(void) {
    d2_raw_ops_t ops = fr_ops();
    d2_raw_sender_t s;
    d2_raw_tuple_t tp = sender_tuple();
    int nms = 0;

    /* EAGAIN with MD5: retry bytes (including random option) stay identical
     * across retries; no sendto before absolute due; backoff resets on success. */
    build_sender_md5();
    fr_reset();
    fr_push_send(FR_SEND_EAGAIN, 0);
    trng_t trng;
    memset(&trng, 0, sizeof trng);
    d2_raw_sender_init(&s, 0, 1000, test_rng_fn, &trng);
    check("retry EAGAIN: WAIT", D2_RAW_SEND_WAIT,
          d2_raw_send_step(&s, &ops, 200, &plan, &tp, HELLO_WWW, sizeof HELLO_WWW, NULL, 0,
                           frame0, sizeof frame0));
    check("retry EAGAIN: state after first EAGAIN", 1,
          s.send_calls == 1 && s.frames_sent == 0 && s.retries == 1 && s.eagain_count == 1 &&
              s.enobufs_count == 0 && s.backoff_ms == D2_RAW_RETRY_MIN_MS &&
              s.retry_at_ms == D2_RAW_RETRY_MIN_MS && trng.calls == 1 &&
              s.md5_frame == 0 && fr.send_calls == 1);
    check_ok("retry EAGAIN: next_ms at due-0 is 10",
             d2_raw_sender_next_ms(&s, 0, &nms) == D2_OK && nms == 10);
    check("retry EAGAIN: step at +5 WAIT no sendto", D2_RAW_SEND_WAIT,
          d2_raw_send_step(&s, &ops, 200, &plan, &tp, HELLO_WWW, sizeof HELLO_WWW, NULL, 5,
                           frame0, sizeof frame0));
    check("retry EAGAIN: still 1 sendto call at +5", 1, fr.send_calls);
    check("retry EAGAIN: next_ms at +5 is 5", 5,
          d2_raw_sender_next_ms(&s, 5, &nms) == D2_OK ? nms : -1);
    check("retry EAGAIN: step at +9 WAIT no sendto", D2_RAW_SEND_WAIT,
          d2_raw_send_step(&s, &ops, 200, &plan, &tp, HELLO_WWW, sizeof HELLO_WWW, NULL, 9,
                           frame0, sizeof frame0));
    check("retry EAGAIN: still 1 sendto at +9", 1, fr.send_calls);
    check("retry EAGAIN: step at due +10 sends both frames OK", D2_RAW_SEND_OK,
          d2_raw_send_step(&s, &ops, 200, &plan, &tp, HELLO_WWW, sizeof HELLO_WWW, NULL, 10,
                           frame0, sizeof frame0));
    check("retry EAGAIN: final state", 1,
          s.send_calls == 3 && s.frames_sent == 2 && s.retries == 1 && s.eagain_count == 1 &&
              s.backoff_ms == 0 && s.retry_at_ms == 0 && trng.calls == 2 && s.md5_frame == UINT32_MAX);
    check("retry EAGAIN: slot0 (EAGAIN) == slot1 (success) identical bytes", 1,
          fr.send_slots_used == 3 && fr.send_slots[0].len == 73 &&
              memcmp(fr.send_slots[0].bytes, fr.send_slots[1].bytes, 73) == 0 &&
              fr.send_slots[0].rc == -1 && fr.send_slots[1].rc == 73);
    check("retry EAGAIN: rng not re-invoked for retried frame", 1,
          memcmp(fr.send_slots[0].bytes + 54, "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f", 16) == 0);
    check("retry EAGAIN: MSG_DONTWAIT on retries", 0, fr.send_flags_bad);

    /* ENOBUFS backoff progression: 10,20,40,80,100,100 (capped), no spin. */
    build_sender_simple2();
    fr_reset();
    for (int i = 0; i < 6; i++) { fr_push_send(FR_SEND_ENOBUFS, 0); }
    d2_raw_sender_init(&s, 0, 1000, NULL, NULL);
    static const uint64_t times[6] = {0, 10, 30, 70, 150, 250};
    static const uint32_t dues[6] = {10, 30, 70, 150, 250, 350};
    static const uint32_t backs[6] = {10, 20, 40, 80, 100, 100};
    static const uint64_t probes[6] = {5, 25, 60, 140, 240, 340};
    int prog_ok = 1;
    for (int i = 0; i < 6; i++) {
        if (d2_raw_send_step(&s, &ops, 200, &plan, &tp, HELLO_WWW, sizeof HELLO_WWW, NULL,
                             times[i], frame0, sizeof frame0) != D2_RAW_SEND_WAIT) {
            prog_ok = 0;
        }
        if (s.backoff_ms != backs[i] || s.retry_at_ms != dues[i] || s.retries != (uint32_t)(i + 1) ||
            s.enobufs_count != (uint32_t)(i + 1) || s.frames_sent != 0) {
            prog_ok = 0;
        }
        if (d2_raw_sender_next_ms(&s, times[i], &nms) != D2_OK || nms != (int)backs[i]) { prog_ok = 0; }
        uint32_t calls_before = (uint32_t)fr.send_calls;
        if (d2_raw_send_step(&s, &ops, 200, &plan, &tp, HELLO_WWW, sizeof HELLO_WWW, NULL,
                             probes[i], frame0, sizeof frame0) != D2_RAW_SEND_WAIT) {
            prog_ok = 0;
        }
        if ((uint32_t)fr.send_calls != calls_before) { prog_ok = 0; } /* no spin before due */
    }
    check_ok("retry ENOBUFS: capped backoff 10..100, absolute dues, no spin", prog_ok);
    check("retry ENOBUFS: 6 sendto attempts so far", 6, fr.send_calls);
    check("retry ENOBUFS: due +350 sends both frames OK", D2_RAW_SEND_OK,
          d2_raw_send_step(&s, &ops, 200, &plan, &tp, HELLO_WWW, sizeof HELLO_WWW, NULL, 350,
                           frame0, sizeof frame0));
    check("retry ENOBUFS: recovered state resets backoff", 1,
          s.frames_sent == 2 && s.send_calls == 8 && s.retries == 6 && s.enobufs_count == 6 &&
              s.eagain_count == 0 && s.backoff_ms == 0 && s.retry_at_ms == 0 &&
              fr.send_calls == 8 && fr.send_slots_used == 8 &&
              fr.send_slots[0].len == fr.send_slots[6].len &&
              memcmp(fr.send_slots[0].bytes, fr.send_slots[6].bytes, fr.send_slots[0].len) == 0);

    /* EINTR: immediate retry, same frame only, not counted as a sent frame. */
    fr_reset();
    fr_push_send(FR_SEND_EINTR, 0);
    fr_push_send(FR_SEND_EINTR, 0);
    fr_push_send(FR_SEND_EINTR, 0);
    d2_raw_sender_init(&s, 0, 1000, NULL, NULL);
    check("EINTR: step retries and succeeds OK", D2_RAW_SEND_OK,
          d2_raw_send_step(&s, &ops, 200, &plan, &tp, HELLO_WWW, sizeof HELLO_WWW, NULL, 0,
                           frame0, sizeof frame0));
    check("EINTR: 5 calls for 2 frames, 3 EINTR, no backoff", 1,
          fr.send_calls == 5 && s.send_calls == 5 && s.frames_sent == 2 && s.eintr_count == 3 &&
              s.retries == 0 && s.backoff_ms == 0 && s.retry_at_ms == 0 && s.terminal_status == 0);
    check("EINTR: slots 0..2 failed, 3/4 frames valid", 1,
          fr.send_slots_used == 5 && fr.send_slots[0].rc == -1 && fr.send_slots[1].rc == -1 &&
              fr.send_slots[2].rc == -1 && fr.send_slots[3].rc == 53 && fr.send_slots[4].rc == 133 &&
              memcmp(fr.send_slots[0].bytes, fr.send_slots[3].bytes, 53) == 0);

    /* Bounded EINTR: never loops forever. */
    fr_reset();
    for (int i = 0; i < 20; i++) { fr_push_send(FR_SEND_EINTR, 0); }
    d2_raw_sender_init(&s, 0, 1000, NULL, NULL);
    check("EINTR cap: LOCAL_ERROR", D2_RAW_SEND_LOCAL_ERROR,
          d2_raw_send_step(&s, &ops, 200, &plan, &tp, HELLO_WWW, sizeof HELLO_WWW, NULL, 0,
                           frame0, sizeof frame0));
    check("EINTR cap: 17 tries, last_errno EINTR, sticky", 1,
          fr.send_calls == 17 && s.send_calls == 17 && s.eintr_count == 17 && s.frames_sent == 0 &&
              s.last_errno == EINTR && s.terminal_status == D2_RAW_SEND_LOCAL_ERROR);
    check("EINTR cap: second step sticky, no sendto", D2_RAW_SEND_LOCAL_ERROR,
          d2_raw_send_step(&s, &ops, 200, &plan, &tp, HELLO_WWW, sizeof HELLO_WWW, NULL, 0,
                           frame0, sizeof frame0));
    check("EINTR cap: still 17 sendto calls", 17, fr.send_calls);

    /* Other errno classification: local vs transport, sticky, no retry. */
    struct { int err; enum d2_raw_send_status want; } errs[] = {
        {EPERM, D2_RAW_SEND_LOCAL_ERROR},
        {EACCES, D2_RAW_SEND_LOCAL_ERROR},
        {EMSGSIZE, D2_RAW_SEND_LOCAL_ERROR},
        {EINVAL, D2_RAW_SEND_LOCAL_ERROR},
        {ENODEV, D2_RAW_SEND_LOCAL_ERROR},
        {ENXIO, D2_RAW_SEND_LOCAL_ERROR},
        {ENETDOWN, D2_RAW_SEND_TRANSPORT_ERROR},
        {ECONNRESET, D2_RAW_SEND_TRANSPORT_ERROR},
        {EPIPE, D2_RAW_SEND_TRANSPORT_ERROR},
        {ETIMEDOUT, D2_RAW_SEND_TRANSPORT_ERROR},
        {ECONNABORTED, D2_RAW_SEND_TRANSPORT_ERROR},
        {ENOTCONN, D2_RAW_SEND_TRANSPORT_ERROR},
        {EHOSTUNREACH, D2_RAW_SEND_TRANSPORT_ERROR},
        {ENETUNREACH, D2_RAW_SEND_TRANSPORT_ERROR},
        {EHOSTDOWN, D2_RAW_SEND_TRANSPORT_ERROR},
        {ECONNREFUSED, D2_RAW_SEND_TRANSPORT_ERROR},
    };
    int cls_ok = 1;
    for (size_t i = 0; i < sizeof errs / sizeof errs[0]; i++) {
        fr_reset();
        fr_push_send(FR_SEND_ERR, errs[i].err);
        d2_raw_sender_init(&s, 0, 1000, NULL, NULL);
        enum d2_raw_send_status got = d2_raw_send_step(&s, &ops, 200, &plan, &tp, HELLO_WWW,
                                                       sizeof HELLO_WWW, NULL, 0, frame0,
                                                       sizeof frame0);
        if (got != errs[i].want || s.last_errno != errs[i].err ||
            s.terminal_status != (int)errs[i].want || s.frames_sent != 0 || s.retries != 0 ||
            fr.send_calls != 1) {
            cls_ok = 0;
        }
        if (d2_raw_send_step(&s, &ops, 200, &plan, &tp, HELLO_WWW, sizeof HELLO_WWW, NULL, 0,
                             frame0, sizeof frame0) != errs[i].want ||
            fr.send_calls != 1) {
            cls_ok = 0;
        }
        if (d2_raw_sender_next_ms(&s, 0, &nms) != D2_OK || nms != -2) { cls_ok = 0; }
    }
    check_ok("errno classification: local vs transport, sticky, no retry", cls_ok);

    /* Short sendto is a local error, never retried. */
    fr_reset();
    fr_push_send(FR_SEND_SHORT, 0);
    d2_raw_sender_init(&s, 0, 1000, NULL, NULL);
    check("short sendto: LOCAL_ERROR", D2_RAW_SEND_LOCAL_ERROR,
          d2_raw_send_step(&s, &ops, 200, &plan, &tp, HELLO_WWW, sizeof HELLO_WWW, NULL, 0,
                           frame0, sizeof frame0));
    check("short sendto: EMSGSIZE, one call, no frame progress", 1,
          s.last_errno == EMSGSIZE && fr.send_calls == 1 && s.frames_sent == 0 &&
              s.retries == 0 && s.terminal_status == D2_RAW_SEND_LOCAL_ERROR);
}

static void test_sender_deadline_delay_rng(void) {
    d2_raw_ops_t ops = fr_ops();
    d2_raw_sender_t s;
    d2_raw_tuple_t tp = sender_tuple();
    int nms = 0;

    /* Deadline during backoff wait: no sendto at/after deadline. */
    build_sender_simple2();
    fr_reset();
    fr_push_send(FR_SEND_EAGAIN, 0);
    d2_raw_sender_init(&s, 0, 100, NULL, NULL);
    check("deadline: WAIT at 0", D2_RAW_SEND_WAIT,
          d2_raw_send_step(&s, &ops, 200, &plan, &tp, HELLO_WWW, sizeof HELLO_WWW, NULL, 0,
                           frame0, sizeof frame0));
    check("deadline: step at 5 WAIT no new sendto", D2_RAW_SEND_WAIT,
          d2_raw_send_step(&s, &ops, 200, &plan, &tp, HELLO_WWW, sizeof HELLO_WWW, NULL, 5,
                           frame0, sizeof frame0));
    check("deadline: still 1 sendto at 5", 1, fr.send_calls);
    check("deadline: step at exactly 100 returns DEADLINE without sendto", D2_RAW_SEND_DEADLINE,
          d2_raw_send_step(&s, &ops, 200, &plan, &tp, HELLO_WWW, sizeof HELLO_WWW, NULL, 100,
                           frame0, sizeof frame0));
    check("deadline: no sendto at deadline, terminal sticky", 1,
          fr.send_calls == 1 && s.terminal_status == D2_RAW_SEND_DEADLINE && s.frames_sent == 0);
    check_ok("deadline: next_ms -2",
             d2_raw_sender_next_ms(&s, 100, &nms) == D2_OK && nms == -2);
    check("deadline: second step at 100 still DEADLINE, no sendto", D2_RAW_SEND_DEADLINE,
          d2_raw_send_step(&s, &ops, 200, &plan, &tp, HELLO_WWW, sizeof HELLO_WWW, NULL, 100,
                           frame0, sizeof frame0));
    check("deadline: sendto calls remain 1", 1, fr.send_calls);

    /* Exact boundary before any send: now == deadline -> DEADLINE, zero calls. */
    fr_reset();
    d2_raw_sender_init(&s, 10, 10, NULL, NULL);
    check("deadline: now==deadline before first frame", D2_RAW_SEND_DEADLINE,
          d2_raw_send_step(&s, &ops, 200, &plan, &tp, HELLO_WWW, sizeof HELLO_WWW, NULL, 10,
                           frame0, sizeof frame0));
    check("deadline: zero sendto calls", 0, fr.send_calls);

    /* Deadline between quantum passes: no more sends after deadline. */
    build_sender_quantum();
    static const uint8_t tiny[6] = {'G', 'E', 'T', ' ', '/', ' '};
    fr_reset();
    d2_raw_sender_init(&s, 0, 5, NULL, NULL);
    check("deadline quantum: pass 1 MORE", D2_RAW_SEND_MORE,
          d2_raw_send_step(&s, &ops, 200, &plan, &tp, tiny, sizeof tiny, NULL, 0, frame0,
                           sizeof frame0));
    check("deadline quantum: 16 frames sent", 16, fr.send_calls);
    check("deadline quantum: step at 5 DEADLINE", D2_RAW_SEND_DEADLINE,
          d2_raw_send_step(&s, &ops, 200, &plan, &tp, tiny, sizeof tiny, NULL, 5, frame0,
                           sizeof frame0));
    check("deadline quantum: no sendto after deadline", 16, fr.send_calls);

    /* Completed before deadline stays OK even if called later. */
    build_sender_simple2();
    fr_reset();
    d2_raw_sender_init(&s, 0, 10, NULL, NULL);
    check("deadline done: step at 0 OK", D2_RAW_SEND_OK,
          d2_raw_send_step(&s, &ops, 200, &plan, &tp, HELLO_WWW, sizeof HELLO_WWW, NULL, 0,
                           frame0, sizeof frame0));
    check("deadline done: later call at 100 still OK", D2_RAW_SEND_OK,
          d2_raw_send_step(&s, &ops, 200, &plan, &tp, HELLO_WWW, sizeof HELLO_WWW, NULL, 100,
                           frame0, sizeof frame0));
    check("deadline done: no extra sendto", 2, fr.send_calls);

    /* Delay honored through absolute ready times (no sleep, no syscall). */
    build_sender_delay();
    fr_reset();
    d2_raw_sender_init(&s, 0, 1000, NULL, NULL);
    check("sender delay: step at 0 sends frame0 then WAIT", D2_RAW_SEND_WAIT,
          d2_raw_send_step(&s, &ops, 200, &plan, &tp, HELLO_WWW, sizeof HELLO_WWW, NULL, 0,
                           frame0, sizeof frame0));
    check("sender delay: 1 frame sent, 1 call", 1, s.frames_sent == 1 && fr.send_calls == 1 &&
                                                      s.not_before_ms == 7 && s.backoff_ms == 0);
    check("sender delay: next_ms at 0 is 7", 7,
          d2_raw_sender_next_ms(&s, 0, &nms) == D2_OK ? nms : -1);
    check("sender delay: step at 3 WAIT no send", D2_RAW_SEND_WAIT,
          d2_raw_send_step(&s, &ops, 200, &plan, &tp, HELLO_WWW, sizeof HELLO_WWW, NULL, 3,
                           frame0, sizeof frame0));
    check("sender delay: still 1 call at 3", 1, fr.send_calls);
    check("sender delay: next_ms at 3 is 4", 4,
          d2_raw_sender_next_ms(&s, 3, &nms) == D2_OK ? nms : -1);
    check("sender delay: step at 6 WAIT no send", D2_RAW_SEND_WAIT,
          d2_raw_send_step(&s, &ops, 200, &plan, &tp, HELLO_WWW, sizeof HELLO_WWW, NULL, 6,
                           frame0, sizeof frame0));
    check("sender delay: still 1 call at 6", 1, fr.send_calls);
    check("sender delay: step at 7 sends frame1 OK", D2_RAW_SEND_OK,
          d2_raw_send_step(&s, &ops, 200, &plan, &tp, HELLO_WWW, sizeof HELLO_WWW, NULL, 7,
                           frame0, sizeof frame0));
    check("sender delay: 2 frames, 2 calls", 1, s.frames_sent == 2 && fr.send_calls == 2 &&
                                                   s.backoff_ms == 0 && fr.send_slots_used == 2);

    /* Delay + EAGAIN: after delay satisfied, retry backoff is added; bytes stable. */
    fr_reset();
    fr_push_send(FR_SEND_OK, 0);
    fr_push_send(FR_SEND_EAGAIN, 0);
    fr_push_send(FR_SEND_OK, 0);
    d2_raw_sender_init(&s, 0, 1000, NULL, NULL);
    check("sender delay+eagain: t0 sends frame0 WAIT", D2_RAW_SEND_WAIT,
          d2_raw_send_step(&s, &ops, 200, &plan, &tp, HELLO_WWW, sizeof HELLO_WWW, NULL, 0,
                           frame0, sizeof frame0));
    check("sender delay+eagain: t7 EAGAIN WAIT due17", D2_RAW_SEND_WAIT,
          d2_raw_send_step(&s, &ops, 200, &plan, &tp, HELLO_WWW, sizeof HELLO_WWW, NULL, 7,
                           frame0, sizeof frame0));
    check("sender delay+eagain: state due17", 1,
          s.frames_sent == 1 && s.retries == 1 && s.eagain_count == 1 && s.retry_at_ms == 17 &&
              s.backoff_ms == 10 && s.not_before_ms == 7 && fr.send_calls == 2);
    check("sender delay+eagain: t16 WAIT no send", D2_RAW_SEND_WAIT,
          d2_raw_send_step(&s, &ops, 200, &plan, &tp, HELLO_WWW, sizeof HELLO_WWW, NULL, 16,
                           frame0, sizeof frame0));
    check("sender delay+eagain: still 2 calls at 16", 2, fr.send_calls);
    check("sender delay+eagain: t17 sends frame1 OK", D2_RAW_SEND_OK,
          d2_raw_send_step(&s, &ops, 200, &plan, &tp, HELLO_WWW, sizeof HELLO_WWW, NULL, 17,
                           frame0, sizeof frame0));
    check("sender delay+eagain: final state/bytes", 1,
          s.frames_sent == 2 && s.send_calls == 3 && fr.send_calls == 3 && s.retries == 1 &&
              s.retry_at_ms == 0 && s.backoff_ms == 0 && fr.send_slots_used == 3 &&
              fr.send_slots[1].len == fr.send_slots[2].len &&
              memcmp(fr.send_slots[1].bytes, fr.send_slots[2].bytes, fr.send_slots[1].len) == 0);

    /* Delay capped by deadline in next_ms; deadline wins before frame1. */
    fr_reset();
    d2_raw_sender_init(&s, 0, 5, NULL, NULL);
    check("sender deadline+delay: t0 sends frame0 WAIT", D2_RAW_SEND_WAIT,
          d2_raw_send_step(&s, &ops, 200, &plan, &tp, HELLO_WWW, sizeof HELLO_WWW, NULL, 0,
                           frame0, sizeof frame0));
    check("sender deadline+delay: next_ms at 0 capped at deadline 5", 5,
          d2_raw_sender_next_ms(&s, 0, &nms) == D2_OK ? nms : -1);
    check("sender deadline+delay: t5 DEADLINE no second send", D2_RAW_SEND_DEADLINE,
          d2_raw_send_step(&s, &ops, 200, &plan, &tp, HELLO_WWW, sizeof HELLO_WWW, NULL, 5,
                           frame0, sizeof frame0));
    check("sender deadline+delay: 1 call, 1 frame", 1, fr.send_calls == 1 && s.frames_sent == 1);

    /* RNG failure and missing RNG for MD5 plan. */
    build_sender_md5();
    fr_reset();
    trng_t trng;
    memset(&trng, 0, sizeof trng);
    trng.fail_at = 1;
    d2_raw_sender_init(&s, 0, 1000, test_rng_fn, &trng);
    check("sender rng fail: LOCAL_ERROR", D2_RAW_SEND_LOCAL_ERROR,
          d2_raw_send_step(&s, &ops, 200, &plan, &tp, HELLO_WWW, sizeof HELLO_WWW, NULL, 0,
                           frame0, sizeof frame0));
    check("sender rng fail: no sendto, EIO, terminal", 1,
          fr.send_calls == 0 && trng.calls == 1 && s.last_errno == EIO && s.frames_sent == 0 &&
              s.terminal_status == D2_RAW_SEND_LOCAL_ERROR);
    fr_reset();
    d2_raw_sender_init(&s, 0, 1000, NULL, NULL);
    check("sender rng null for md5 plan: INVAL", D2_RAW_SEND_INVAL,
          d2_raw_send_step(&s, &ops, 200, &plan, &tp, HELLO_WWW, sizeof HELLO_WWW, NULL, 0,
                           frame0, sizeof frame0));
    check("sender rng null: no sendto", 0, fr.send_calls);
    check("sender rng null: no frame progress", 0, (long)s.frames_sent | s.terminal_status);
}

static void test_sender_invalid(void) {
    d2_raw_ops_t ops = fr_ops();
    d2_raw_sender_t s;
    d2_raw_tuple_t tp = sender_tuple();
    int nms = 0;
    build_sender_simple2();
    fr_reset();
    d2_raw_sender_init(&s, 0, 1000, NULL, NULL);
    check("sender invalid: null s", D2_RAW_SEND_INVAL,
          d2_raw_send_step(NULL, &ops, 200, &plan, &tp, HELLO_WWW, sizeof HELLO_WWW, NULL, 0, frame0, sizeof frame0));
    check("sender invalid: null ops", D2_RAW_SEND_INVAL,
          d2_raw_send_step(&s, NULL, 200, &plan, &tp, HELLO_WWW, sizeof HELLO_WWW, NULL, 0, frame0, sizeof frame0));
    d2_raw_ops_t no_send = ops;
    no_send.sendto = NULL;
    check("sender invalid: missing sendto", D2_RAW_SEND_INVAL,
          d2_raw_send_step(&s, &no_send, 200, &plan, &tp, HELLO_WWW, sizeof HELLO_WWW, NULL, 0,
                           frame0, sizeof frame0));
    check("sender invalid: null plan", D2_RAW_SEND_INVAL,
          d2_raw_send_step(&s, &ops, 200, NULL, &tp, HELLO_WWW, sizeof HELLO_WWW, NULL, 0, frame0, sizeof frame0));
    check("sender invalid: null tuple", D2_RAW_SEND_INVAL,
          d2_raw_send_step(&s, &ops, 200, &plan, NULL, HELLO_WWW, sizeof HELLO_WWW, NULL, 0, frame0, sizeof frame0));
    check("sender invalid: null input", D2_RAW_SEND_INVAL,
          d2_raw_send_step(&s, &ops, 200, &plan, &tp, NULL, 82, NULL, 0, frame0, sizeof frame0));
    check("sender invalid: input len 0", D2_RAW_SEND_INVAL,
          d2_raw_send_step(&s, &ops, 200, &plan, &tp, HELLO_WWW, 0, NULL, 0, frame0, sizeof frame0));
    check("sender invalid: null frame buffer", D2_RAW_SEND_INVAL,
          d2_raw_send_step(&s, &ops, 200, &plan, &tp, HELLO_WWW, sizeof HELLO_WWW, NULL, 0, NULL, 0));
    check("sender invalid: frame cap too small", D2_RAW_SEND_INVAL,
          d2_raw_send_step(&s, &ops, 200, &plan, &tp, HELLO_WWW, sizeof HELLO_WWW, NULL, 0, frame0, 100));
    check("sender invalid: raw fd negative", D2_RAW_SEND_INVAL,
          d2_raw_send_step(&s, &ops, -1, &plan, &tp, HELLO_WWW, sizeof HELLO_WWW, NULL, 0, frame0, sizeof frame0));
    check("sender invalid: zero magic plan", D2_RAW_SEND_INVAL,
          d2_raw_send_step(&s, &ops, 200, &plan_ts, &tp, HELLO_WWW, sizeof HELLO_WWW, NULL, 0, frame0, sizeof frame0));
    d2_raw_tuple_t badtp = tp;
    badtp.ttl = 0;
    check("sender invalid: tuple ttl 0", D2_RAW_SEND_INVAL,
          d2_raw_send_step(&s, &ops, 200, &plan, &badtp, HELLO_WWW, sizeof HELLO_WWW, NULL, 0, frame0, sizeof frame0));
    check("sender invalid: no syscalls for invalid args", 0, fr.send_calls);
    check("sender next_ms: null s", D2_ERR_INVAL, d2_raw_sender_next_ms(NULL, 0, &nms));
    check("sender next_ms: null out", D2_ERR_INVAL, d2_raw_sender_next_ms(&s, 0, NULL));
    check_ok("sender next_ms: fresh sender not started returns 0",
             d2_raw_sender_next_ms(&s, 0, &nms) == D2_OK && nms == 0);
    check_str("send status: transport_error", "transport_error",
              d2_raw_send_status_name(D2_RAW_SEND_TRANSPORT_ERROR));
    check_str("send status: deadline", "deadline", d2_raw_send_status_name(D2_RAW_SEND_DEADLINE));
}

static void __attribute__((noinline)) test_fake_attempt_seam(void) {
    /* Fake-I/O end-to-end seam for S8: attrs -> plan -> lazy raw socket ->
     * repair fixate/queue/exit -> sender -> raw close -> lease handoff ->
     * owner fd-close release.  No real privileges or network are used. */
    d2_raw_ops_t ops = fr_ops();
    d2_lease_ledger_t ledger;
    d2_raw_attrs_t attrs;
    d2_raw_sock_t raw;
    d2_repair_t rep;
    d2_raw_sender_t sender;
    d2_raw_tuple_t tp;
    d2_raw_lease_t token;
    char why[96];
    fr_reset();
    fr.mark_val = 7;
    strcpy(fr.binddev_val, "eth0");
    fr.ttl_val = 57;
    fr.tcpinfo_options = TCPI_OPT_TIMESTAMPS;
    fr.tcpinfo_pmtu = 576;
    fr.ts_val = 500;
    fr.sndbuf_current = 32;
    d2_lease_ledger_init(&ledger);
    check("seam: attrs read OK", D2_RAW_ATTR_OK,
          d2_raw_attrs_read(&ops, FR_TCP_FD, &attrs, why, sizeof why));
    check("seam: attrs fields", 1,
          attrs.ttl == 57 && attrs.ts_ok && attrs.tsval == 500 && attrs.pmtu == 576 &&
              attrs.has_mark && attrs.mark == 7 && attrs.has_bind_dev &&
              strcmp(attrs.bind_dev, "eth0") == 0 && attrs.sport == 40000 && attrs.dport == 443);

    /* Plan built with the inherited pmtu/ts_ok and a consuming MD5 stage. */
    d2_flight_view_t tv;
    make_tls_view(HELLO_WWW, sizeof HELLO_WWW, &tv);
    firc_d2_ir_t *ir = make_simple_multi(FIRC_D2_OP_MULTISPLIT, FIRC_D2_STAGE_FLAG_TCP_MD5,
                                         (const int32_t[]){1}, 1, 0, -1, -1, 1, 0, 0, 0);
    check("seam: plan OK with attrs pmtu/ts", D2_RAW_PLAN_OK,
          d2_raw_plan_build(ir, HELLO_WWW, sizeof HELLO_WWW, 443, &tv, attrs.pmtu,
                            attrs.ts_ok != 0, &plan));
    check("seam: plan chunk 504 (pmtu 576 - 72)", 504, (long)plan.chunk_max);
    check("seam: plan 2 frames", 2, (long)plan.frame_count);
    free(ir);

    check("seam: raw sock open OK", D2_RAW_SOCK_OK,
          d2_raw_sock_open(&ops, &attrs, &ledger, &raw, why, sizeof why));
    check("seam: raw fd 200, ledger 1 fd", 1, raw.fd == 200 && ledger.fds_used == 1);
    d2_repair_init(&rep, &ledger);
    d2_repair_attach_raw(&rep, &raw);
    check("seam: prepare OK", D2_REPAIR_OK,
          d2_repair_prepare(&ops, &rep, FR_TCP_FD, plan.consumed, why, sizeof why));
    check("seam: queue original prefix OK", D2_REPAIR_OK,
          d2_repair_queue(&ops, &rep, FR_TCP_FD, HELLO_WWW, plan.consumed, why, sizeof why));
    check("seam: exit NO_WP OK", D2_REPAIR_OK,
          d2_repair_exit(&ops, &rep, FR_TCP_FD, why, sizeof why));
    check("seam: snapshots/lease", 1,
          rep.snd_nxt == 0x11223344u && rep.rcv_nxt == 0x55667788u &&
              ledger.bytes_used == plan.consumed && ledger.leases_used == 1 && rep.no_wp_exited);
    d2_raw_tuple_from_attrs(&attrs, rep.snd_nxt, rep.rcv_nxt, &tp);
    check("seam: tuple from attrs + snapshots", 1,
          tp.ttl == 57 && tp.ts_ok == 1 && tp.tsval == 500 && tp.snd_nxt == 0x11223344u &&
              tp.rcv_nxt == 0x55667788u && memcmp(tp.dst, "\x0a\x00\x00\x02", 4) == 0);

    trng_t trng;
    memset(&trng, 0, sizeof trng);
    d2_raw_sender_init(&sender, 0, 1000, test_rng_fn, &trng);
    fr.send_slots_used = 0;
    fr.send_calls = 0;
    check("seam: sender step OK", D2_RAW_SEND_OK,
          d2_raw_send_step(&sender, &ops, raw.fd, &plan, &tp, HELLO_WWW, sizeof HELLO_WWW, NULL,
                           0, frame0, sizeof frame0));
    check("seam: 2 frames sent, rng 2", 1,
          fr.send_slots_used == 2 && fr.send_calls == 2 && trng.calls == 2 && sender.frames_sent == 2);
    check("seam: frame0 valid with repair seq/attrs ts/ttl/md5",
          1, fr.send_slots[0].rc == 73 && fr.send_slots[0].len == 73 &&
              ref_checksums_valid(fr.send_slots[0].bytes, 73) &&
              ref_rd32(fr.send_slots[0].bytes + 24) == 0x11223344u &&
              ref_rd32(fr.send_slots[1].bytes + 24) == 0x11223345u &&
              ref_rd32(fr.send_slots[0].bytes + 28) == 0x55667788u &&
              ref_rd32(fr.send_slots[0].bytes + 44) == 500 &&
              fr.send_slots[0].bytes[8] == 57 && fr.send_slots[0].bytes[72] == HELLO_WWW[0] &&
              memcmp(fr.send_slots[1].bytes + 72, HELLO_WWW + 1, 81) == 0 &&
              memcmp(fr.send_slots[0].bytes + 54, "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f", 16) == 0);
    check_ok("seam: sendto msg_dontwait + peer sockaddr",
             fr.send_flags_bad == 0 && fr.send_addr_bad == 0 && fr.last_send_family == AF_INET &&
                 fr.last_send_port == 443 && memcmp(fr.last_send_ip, "\x0a\x00\x00\x02", 4) == 0);

    /* Raw fd closed before relay; lease token handed to owner; owner closes
     * TCP fd and releases the lease exactly once. */
    check("seam: raw sock closed before relay", 1,
          d2_raw_sock_close(&ops, &raw) == 1 && !d2_raw_sock_is_open(&raw) &&
              fr.close_by_fd[200] == 1 && ledger.fds_used == 0 && ledger.bytes_used == plan.consumed);
    check("seam: lease handed to owner", 1,
          d2_repair_lease_take(&rep, &token) && token.active && !rep.lease_active &&
              !d2_repair_lease_release(&rep));
    check("seam: owner closes TCP fd", 0, fr_close(FR_TCP_FD));
    check("seam: owner releases lease on fd close", 1,
          d2_raw_lease_release(&ledger, &token) && ledger.bytes_used == 0 &&
              ledger.leases_used == 0 && ledger.lease_releases == 1 && !token.active);
    check("seam: double owner release rejected", 1,
          !d2_raw_lease_release(&ledger, &token) && ledger.bytes_used == 0 &&
              ledger.lease_release_rejects == 1);
    check("seam: no raw/TCP double close and no abortive linger", 1,
          !fr.double_close && fr.close_by_fd[200] == 1 && fr.close_by_fd[FR_TCP_FD] == 1 &&
              fr.linger_calls == 0 && rep.phase == D2_REPAIR_EXITED && rep.no_wp_exited);
    check("seam: ledger zero fd/lease", 1,
          ledger.fds_used == 0 && ledger.fd_acquires == 1 && ledger.fd_releases == 1 &&
              ledger.lease_acquires == 1 && ledger.lease_releases == 1);
}

int main(void) {
    test_fake_attempt_seam();
    test_frame_golden();
    test_frame_edges();
    test_attrs();
    test_peer_check();
    test_raw_sock();
    test_plan_basic_golden();
    test_plan_positions_and_delay_chunks();
    test_plan_overlap_disorder();
    test_plan_nodrop_blob_repeats();
    test_plan_fixtures();
    test_plan_limits_and_errors();
    test_repair_happy();
    test_repair_clean_failures();
    test_repair_committed_failures();
    test_repair_lease_lifecycle();
    test_repair_budget_limits();
    test_sender_quantum_and_golden();
    test_sender_retries();
    test_sender_deadline_delay_rng();
    test_sender_invalid();
    return unit_done("d2rawmatch");
}
