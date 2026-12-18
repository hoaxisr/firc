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
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "desync2/d2raw.h"

#ifndef SO_MARK
#define SO_MARK 36
#endif
#ifndef SO_BINDTODEVICE
#define SO_BINDTODEVICE 25
#endif
#ifndef SOCK_NONBLOCK
#define SOCK_NONBLOCK 0
#endif
#ifndef SOCK_CLOEXEC
#define SOCK_CLOEXEC 0
#endif

/* ------------------------------------------------------------------------- */
/* Real system table: Linux syscalls; ENOSYS stub on non-Linux hosts.        */
/* ------------------------------------------------------------------------- */

#if defined(__linux__)

static int raw_sys_socket(int domain, int type, int protocol) {
    return socket(domain, type, protocol);
}

static int raw_sys_close(int fd) {
    return close(fd);
}

static int raw_sys_setsockopt(int fd, int level, int optname, const void *optval,
                              socklen_t optlen) {
    return setsockopt(fd, level, optname, optval, optlen);
}

static int raw_sys_getsockopt(int fd, int level, int optname, void *optval, socklen_t *optlen) {
    return getsockopt(fd, level, optname, optval, optlen);
}

static int raw_sys_getsockname(int fd, struct sockaddr *addr, socklen_t *len) {
    return getsockname(fd, addr, len);
}

static int raw_sys_getpeername(int fd, struct sockaddr *addr, socklen_t *len) {
    return getpeername(fd, addr, len);
}

static ssize_t raw_sys_sendto(int fd, const void *buf, size_t len, int flags,
                              const struct sockaddr *addr, socklen_t addrlen) {
    return sendto(fd, buf, len, flags, addr, addrlen);
}

static ssize_t raw_sys_recv(int fd, void *buf, size_t len, int flags) {
    return recv(fd, buf, len, flags);
}

static ssize_t raw_sys_write(int fd, const void *buf, size_t len) {
    return write(fd, buf, len);
}

#else /* !__linux__ */

static int raw_stub_int(void) {
    errno = ENOSYS;
    return -1;
}

static int raw_stub_socket(int domain, int type, int protocol) {
    (void)domain;
    (void)type;
    (void)protocol;
    return raw_stub_int();
}

static int raw_stub_close(int fd) {
    (void)fd;
    return raw_stub_int();
}

static int raw_stub_setsockopt(int fd, int level, int optname, const void *optval,
                               socklen_t optlen) {
    (void)fd;
    (void)level;
    (void)optname;
    (void)optval;
    (void)optlen;
    return raw_stub_int();
}

static int raw_stub_getsockopt(int fd, int level, int optname, void *optval, socklen_t *optlen) {
    (void)fd;
    (void)level;
    (void)optname;
    (void)optval;
    (void)optlen;
    return raw_stub_int();
}

static int raw_stub_getsockname(int fd, struct sockaddr *addr, socklen_t *len) {
    (void)fd;
    (void)addr;
    (void)len;
    return raw_stub_int();
}

static int raw_stub_getpeername(int fd, struct sockaddr *addr, socklen_t *len) {
    (void)fd;
    (void)addr;
    (void)len;
    return raw_stub_int();
}

static ssize_t raw_stub_sendto(int fd, const void *buf, size_t len, int flags,
                               const struct sockaddr *addr, socklen_t addrlen) {
    (void)fd;
    (void)buf;
    (void)len;
    (void)flags;
    (void)addr;
    (void)addrlen;
    errno = ENOSYS;
    return -1;
}

static ssize_t raw_stub_recv(int fd, void *buf, size_t len, int flags) {
    (void)fd;
    (void)buf;
    (void)len;
    (void)flags;
    errno = ENOSYS;
    return -1;
}

static ssize_t raw_stub_write(int fd, const void *buf, size_t len) {
    (void)fd;
    (void)buf;
    (void)len;
    errno = ENOSYS;
    return -1;
}

#endif /* __linux__ */

const d2_raw_ops_t d2_raw_ops_sys = {
#if defined(__linux__)
    .socket = raw_sys_socket,
    .close = raw_sys_close,
    .setsockopt = raw_sys_setsockopt,
    .getsockopt = raw_sys_getsockopt,
    .getsockname = raw_sys_getsockname,
    .getpeername = raw_sys_getpeername,
    .sendto = raw_sys_sendto,
    .recv = raw_sys_recv,
    .write = raw_sys_write,
#else
    .socket = raw_stub_socket,
    .close = raw_stub_close,
    .setsockopt = raw_stub_setsockopt,
    .getsockopt = raw_stub_getsockopt,
    .getsockname = raw_stub_getsockname,
    .getpeername = raw_stub_getpeername,
    .sendto = raw_stub_sendto,
    .recv = raw_stub_recv,
    .write = raw_stub_write,
#endif
};

/* ------------------------------------------------------------------------- */
/* Explicit byte helpers, checksum and IPv4/TCP frame builder                */
/* ------------------------------------------------------------------------- */

static void put16be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void put32be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint32_t sum16_bytes(const uint8_t *b, size_t n, uint32_t sum) {
    size_t i = 0;
    for (; i + 1u < n; i += 2u) {
        sum += ((uint32_t)b[i] << 8) | (uint32_t)b[i + 1u];
    }
    if ((n & 1u) != 0) { sum += (uint32_t)b[n - 1u] << 8; }
    return sum;
}

static uint16_t sum16_fold(uint32_t sum) {
    while ((sum >> 16) != 0) {
        sum = (sum & 0xffffu) + (sum >> 16);
    }
    return (uint16_t)~sum;
}

uint16_t d2_raw_ipv4_checksum(const uint8_t *hdr, size_t len) {
    if (hdr == NULL) { return 0; }
    return sum16_fold(sum16_bytes(hdr, len, 0));
}

uint16_t d2_raw_tcp_checksum(const uint8_t src[4], const uint8_t dst[4],
                             const uint8_t *tcp, size_t len) {
    if (src == NULL || dst == NULL || tcp == NULL) { return 0; }
    if (len > 65535u) { return 0; } /* 16-bit pseudo-header length field */
    uint32_t sum = 0;
    sum = sum16_bytes(src, 4u, sum);
    sum = sum16_bytes(dst, 4u, sum);
    sum += 6u; /* IPPROTO_TCP */
    sum += (uint32_t)len;
    sum = sum16_bytes(tcp, len, sum);
    return sum16_fold(sum);
}

size_t d2_ipv4_tcp_frame(const d2_raw_frame_in_t *in, uint8_t *out, size_t cap) {
    if (in == NULL || out == NULL) { return 0; }
    if (in->ttl == 0 || in->payload_len > D2_RAW_MAX_FRAME_DATA) { return 0; }
    size_t optlen = 0;
    if (in->ts_ok != 0) { optlen += D2_RAW_TS_OPT_LEN; }
    if (in->md5 != 0) { optlen += D2_RAW_MD5_OPT_LEN; }
    size_t hdr_len = (size_t)D2_RAW_IPV4_HDR_LEN + (size_t)D2_RAW_TCP_HDR_LEN + optlen;
    size_t total = hdr_len + (size_t)in->payload_len;
    if (total > 0xffffu || cap < total) { return 0; }

    memset(out, 0, hdr_len);

    /* IPv4 header (20 bytes, no IP options). */
    uint8_t *ip = out;
    ip[0] = 0x45u; /* version 4, IHL 5 */
    ip[1] = 0x00u; /* TOS */
    put16be(ip + 2, (uint32_t)total);
    put16be(ip + 4, 0u);      /* IP ID 0 */
    put16be(ip + 6, 0x4000u); /* DF, no fragment offset */
    ip[8] = in->ttl;
    ip[9] = 6u; /* TCP */
    put16be(ip + 10, 0u); /* checksum placeholder */
    for (size_t i = 0; i < 4u; i++) {
        ip[12u + i] = in->src[i];
        ip[16u + i] = in->dst[i];
    }
    put16be(ip + 10, d2_raw_ipv4_checksum(ip, D2_RAW_IPV4_HDR_LEN));

    /* TCP header + options. */
    uint8_t *tcp = out + D2_RAW_IPV4_HDR_LEN;
    put16be(tcp + 0, (uint32_t)in->sport);
    put16be(tcp + 2, (uint32_t)in->dport);
    put32be(tcp + 4, in->seq);
    put32be(tcp + 8, in->ack);
    tcp[12] = (uint8_t)((((uint32_t)D2_RAW_TCP_HDR_LEN + (uint32_t)optlen) / 4u) << 4);
    tcp[13] = (uint8_t)D2_RAW_TCP_FLAGS; /* PSH|ACK */
    put16be(tcp + 14, D2_RAW_WINDOW);
    put16be(tcp + 16, 0u); /* checksum placeholder */
    put16be(tcp + 18, 0u); /* urgent pointer */

    uint8_t *opt = tcp + D2_RAW_TCP_HDR_LEN;
    if (in->ts_ok != 0) {
        opt[0] = 1u; /* NOP */
        opt[1] = 1u; /* NOP */
        opt[2] = 8u; /* kind timestamp */
        opt[3] = 10u;
        put32be(opt + 4, in->tsval);
        put32be(opt + 8, 0u); /* TSecr 0 (matches D1 frame pattern) */
        opt += D2_RAW_TS_OPT_LEN;
    }
    if (in->md5 != 0) {
        opt[0] = 19u; /* kind TCP-MD5 (decoy option, not TCP_MD5SIG) */
        opt[1] = 18u;
        for (size_t i = 0; i < 16u; i++) { opt[2u + i] = in->md5_bytes[i]; }
        opt[18] = 1u; /* NOP */
        opt[19] = 1u; /* NOP */
    }

    uint8_t *payload = out + hdr_len;
    if (in->payload_len > 0) {
        if (in->payload != NULL) {
            memcpy(payload, in->payload, (size_t)in->payload_len);
        } else {
            memset(payload, 0, (size_t)in->payload_len);
        }
    }
    size_t tcp_len = total - (size_t)D2_RAW_IPV4_HDR_LEN;
    put16be(tcp + 16, d2_raw_tcp_checksum(ip + 12, ip + 16, tcp, tcp_len));
    return total;
}

static const uint8_t *resolve_payload(const d2_raw_plan_t *plan, uint32_t frame_idx,
                                      const uint8_t *input, size_t input_len,
                                      const firc_d2_ir_t *ir, size_t *len_out) {
    if (len_out != NULL) { *len_out = 0; }
    if (plan == NULL || plan->magic != D2_RAW_PLAN_MAGIC || frame_idx >= plan->frame_count ||
        plan->frame_count > D2_STEPS_MAX) {
        return NULL;
    }
    if (len_out == NULL) { return NULL; }
    const d2_raw_frame_t *f = &plan->frames[frame_idx];
    if (f->len == 0 || f->len > D2_RAW_MAX_FRAME_DATA) { return NULL; }
    switch (f->src) {
    case D2_RAW_SRC_INPUT:
        if (input == NULL || (size_t)f->offset > input_len ||
            (size_t)f->len > input_len - (size_t)f->offset) {
            return NULL;
        }
        *len_out = (size_t)f->len;
        return input + f->offset;
    case D2_RAW_SRC_ASSET: {
        if (ir == NULL || f->asset >= ir->asset_count) { return NULL; }
        const firc_d2_asset_t *a = firc_d2_ir_asset(ir, f->asset);
        const uint8_t *data = firc_d2_ir_asset_data(ir);
        if (a == NULL || data == NULL || a->offset > ir->asset_data_len ||
            a->len > ir->asset_data_len - a->offset || (size_t)f->offset > (size_t)a->len ||
            (size_t)f->len > (size_t)a->len - (size_t)f->offset) {
            return NULL;
        }
        *len_out = (size_t)f->len;
        return data + a->offset + f->offset;
    }
    case D2_RAW_SRC_ZERO:
        *len_out = (size_t)f->len;
        return NULL;
    default:
        return NULL;
    }
}

const uint8_t *d2_raw_plan_payload(const d2_raw_plan_t *plan, uint32_t frame_idx,
                                   const uint8_t *input, size_t input_len,
                                   const firc_d2_ir_t *ir, size_t *len_out) {
    return resolve_payload(plan, frame_idx, input, input_len, ir, len_out);
}

size_t d2_raw_plan_frame(const d2_raw_plan_t *plan, uint32_t frame_idx,
                         const d2_raw_tuple_t *tuple, const uint8_t *input,
                         size_t input_len, const firc_d2_ir_t *ir,
                         const uint8_t *md5_bytes, uint8_t *out, size_t cap) {
    if (plan == NULL || tuple == NULL || out == NULL || cap == 0) { return 0; }
    if (plan->magic != D2_RAW_PLAN_MAGIC || frame_idx >= plan->frame_count ||
        plan->frame_count > D2_STEPS_MAX) {
        return 0;
    }
    const d2_raw_frame_t *f = &plan->frames[frame_idx];
    if (f->len == 0 || f->len > D2_RAW_MAX_FRAME_DATA) { return 0; }
    if (tuple->ttl == 0) { return 0; }
    if (!tuple->ts_ok && f->ts_delta != 0) { return 0; }
    bool md5 = (f->flags & D2_RAW_FRAME_FLAG_MD5) != 0;
    if (md5 && md5_bytes == NULL) { return 0; }

    size_t plen = 0;
    const uint8_t *payload = resolve_payload(plan, frame_idx, input, input_len, ir, &plen);
    if (plen == 0) { return 0; }

    d2_raw_frame_in_t in;
    memset(&in, 0, sizeof in);
    for (size_t i = 0; i < 4u; i++) {
        in.src[i] = tuple->src[i];
        in.dst[i] = tuple->dst[i];
    }
    in.sport = tuple->sport;
    in.dport = tuple->dport;
    in.seq = tuple->snd_nxt + f->seq_off;
    in.ack = tuple->rcv_nxt;
    in.tsval = tuple->tsval + (uint32_t)f->ts_delta;
    in.ttl = tuple->ttl;
    in.ts_ok = tuple->ts_ok ? 1u : 0u;
    in.md5 = md5 ? 1u : 0u;
    if (md5) { memcpy(in.md5_bytes, md5_bytes, sizeof in.md5_bytes); }
    in.payload = payload; /* NULL encodes ZERO source */
    in.payload_len = (uint32_t)plen;
    return d2_ipv4_tcp_frame(&in, out, cap);
}

/* ------------------------------------------------------------------------- */
/* Pure raw plan builder                                                     */
/* ------------------------------------------------------------------------- */

#define RAW_POS_MAX 16u

static bool asset_ok(const firc_d2_ir_t *ir, int32_t idx, uint32_t *len_out) {
    if (ir == NULL || idx < 0 || (uint32_t)idx >= (uint32_t)ir->asset_count) { return false; }
    const firc_d2_asset_t *a = firc_d2_ir_asset(ir, (uint32_t)idx);
    if (a == NULL || a->len == 0) { return false; }
    if (len_out != NULL) { *len_out = a->len; }
    return true;
}

uint16_t d2_raw_chunk_for_pmtu(uint32_t pmtu) {
    uint32_t eff = pmtu == 0 ? D2_RAW_DEFAULT_PMTU : pmtu;
    if (eff <= (uint32_t)D2_RAW_MAX_HDR_LEN) { return 0; }
    uint32_t chunk = eff - (uint32_t)D2_RAW_MAX_HDR_LEN;
    if (chunk > D2_RAW_MAX_FRAME_DATA) { chunk = D2_RAW_MAX_FRAME_DATA; }
    return (uint16_t)chunk;
}

static size_t sort_unique_cuts(size_t *cuts, size_t n) {
    for (size_t i = 1; i < n; i++) {
        size_t v = cuts[i];
        size_t j = i;
        while (j > 0 && cuts[j - 1u] > v) {
            cuts[j] = cuts[j - 1u];
            j--;
        }
        cuts[j] = v;
    }
    size_t w = 0;
    for (size_t i = 0; i < n; i++) {
        if (w == 0 || cuts[w - 1u] != cuts[i]) { cuts[w++] = cuts[i]; }
    }
    return w;
}

static size_t resolve_raw_cuts(const firc_d2_ir_t *ir, uint32_t pi, uint32_t si,
                               const d2_anchors_t *anchors, size_t coord_len,
                               size_t cuts_out[RAW_POS_MAX]) {
    const firc_d2_stage_t *st = firc_d2_ir_stage(ir, pi, si);
    if (st == NULL || st->pos_count > RAW_POS_MAX) { return 0; }
    size_t raw[RAW_POS_MAX];
    size_t n = 0;
    for (uint32_t k = 0; k < (uint32_t)st->pos_count; k++) {
        const firc_d2_pos_t *pos = firc_d2_ir_pos(ir, pi, si, k);
        if (pos == NULL) { continue; }
        size_t v = 0;
        if (d2_pos_resolve_token(pos->base, pos->value, anchors, coord_len, &v)) {
            if (v > 0 && v < coord_len) { raw[n++] = v; }
        }
    }
    n = sort_unique_cuts(raw, n);
    for (size_t i = 0; i < n; i++) { cuts_out[i] = raw[i]; }
    return n;
}

static bool validate_raw_stage(const firc_d2_ir_t *ir, const firc_d2_stage_t *st) {
    if (ir == NULL || st == NULL) { return false; }
    if ((st->flags & ~FIRC_D2_STAGE_FLAG_MASK) != 0) { return false; }
    if (st->repeats < 1 || st->repeats > FIRC_D2_MAX_REPEATS) { return false; }
    if (st->delay_ms > FIRC_D2_MAX_DELAY_MS) { return false; }
    if (st->blob_asset < -1 || st->blob_asset >= (int32_t)ir->asset_count) { return false; }
    if (st->pattern_asset < -1 || st->pattern_asset >= (int32_t)ir->asset_count) {
        return false;
    }
    if (st->blob_asset >= 0 && !asset_ok(ir, st->blob_asset, NULL)) { return false; }
    if (st->pattern_asset >= 0 && !asset_ok(ir, st->pattern_asset, NULL)) { return false; }
    if (st->pos_count > FIRC_D2_MAX_POS) { return false; }
    switch (st->kind) {
    case FIRC_D2_OP_FAKE:
        if (st->pos_count != 0 || st->blob_asset < 0 || st->pattern_asset != -1 ||
            st->seqovl != 0 || (st->flags & FIRC_D2_STAGE_FLAG_NODROP) != 0) {
            return false;
        }
        return true;
    case FIRC_D2_OP_MULTISPLIT:
    case FIRC_D2_OP_MULTIDISORDER:
        if (st->pos_count < 1 || st->pos_count > FIRC_D2_MAX_POS) { return false; }
        if (st->seqovl == 0 && st->pattern_asset != -1) { return false; }
        return true;
    default:
        return false;
    }
}

enum d2_raw_plan_status d2_raw_ir_check(const firc_d2_ir_t *ir) {
    if (ir == NULL) { return D2_RAW_PLAN_INVAL; }
    uint32_t req = 0;
    if (firc_d2_requirements_derive(ir, &req, NULL, 0) != FIRC_OK) { return D2_RAW_PLAN_INVAL; }
    if ((req & FIRC_D2_REQ_RAW_MASK) == 0) { return D2_RAW_PLAN_OK; }
    bool saw_non_consuming = false;
    for (uint32_t pi = 0; pi < (uint32_t)ir->profile_count; pi++) {
        const firc_d2_profile_t *p = firc_d2_ir_profile(ir, pi);
        if (p == NULL) { return D2_RAW_PLAN_INVAL; }
        bool raw_present = false;
        bool flow_present = false;
        bool has_consuming = false;
        for (uint32_t si = 0; si < (uint32_t)p->stage_count; si++) {
            const firc_d2_stage_t *st = firc_d2_ir_stage(ir, pi, si);
            if (st == NULL) { return D2_RAW_PLAN_INVAL; }
            if (st->kind == FIRC_D2_OP_TLSREC || st->kind == FIRC_D2_OP_SPLIT) {
                flow_present = true;
                continue;
            }
            raw_present = true;
            if (!validate_raw_stage(ir, st)) { return D2_RAW_PLAN_UNSUPPORTED; }
            if ((st->kind == FIRC_D2_OP_MULTISPLIT || st->kind == FIRC_D2_OP_MULTIDISORDER) &&
                (st->flags & FIRC_D2_STAGE_FLAG_NODROP) == 0) {
                has_consuming = true;
            }
        }
        if (!raw_present) { continue; }
        if (flow_present) { return D2_RAW_PLAN_UNSUPPORTED; }
        if (!has_consuming) { saw_non_consuming = true; }
    }
    return saw_non_consuming ? D2_RAW_PLAN_NON_CONSUMING : D2_RAW_PLAN_OK;
}

bool d2_raw_strategy_passthrough_ipv6(const firc_d2_ir_t *ir, bool flow_ipv6) {
    if (ir == NULL || !flow_ipv6) { return false; }
    uint32_t req = 0;
    if (firc_d2_requirements_derive(ir, &req, NULL, 0) != FIRC_OK) { return false; }
    return (req & FIRC_D2_REQ_RAW_MASK) != 0;
}

typedef struct raw_plan_builder {
    d2_raw_plan_t *plan;
    const firc_d2_ir_t *ir;
    const uint8_t *input;
    size_t input_len;
    uint32_t consumed;
    uint16_t chunk_max;
    bool ts_ok;
    enum d2_raw_plan_status err;
} raw_plan_builder_t;

static bool pb_add(raw_plan_builder_t *pb, uint8_t src, uint8_t asset, uint32_t offset,
                   uint32_t len, uint32_t seq_off, uint16_t delay_ms, int32_t ts_delta,
                   uint8_t flags) {
    if (pb->err != D2_RAW_PLAN_OK) { return false; }
    if (len == 0 || len > (uint32_t)pb->chunk_max || len > D2_RAW_MAX_FRAME_DATA) {
        pb->err = D2_RAW_PLAN_INVAL;
        return false;
    }
    if (ts_delta != 0 && !pb->ts_ok) {
        pb->err = D2_RAW_PLAN_NO_TS;
        return false;
    }
    if (pb->plan->frame_count >= D2_STEPS_MAX) {
        pb->err = D2_RAW_PLAN_TOO_LARGE;
        return false;
    }
    if (src == D2_RAW_SRC_INPUT) {
        if ((uint64_t)offset + (uint64_t)len > (uint64_t)pb->consumed) {
            pb->err = D2_RAW_PLAN_INVAL;
            return false;
        }
    } else if (src == D2_RAW_SRC_ASSET) {
        uint32_t alen = 0;
        if (!asset_ok(pb->ir, (int32_t)asset, &alen) || (uint64_t)offset + (uint64_t)len > alen) {
            pb->err = D2_RAW_PLAN_INVAL;
            return false;
        }
    } else if (src != D2_RAW_SRC_ZERO) {
        pb->err = D2_RAW_PLAN_INVAL;
        return false;
    }

    d2_raw_frame_t *f = &pb->plan->frames[pb->plan->frame_count++];
    memset(f, 0, sizeof *f);
    f->offset = offset;
    f->seq_off = seq_off;
    f->len = (uint16_t)len;
    f->delay_ms = delay_ms;
    f->ts_delta = ts_delta;
    f->src = src;
    f->flags = flags;
    f->asset = src == D2_RAW_SRC_ASSET ? asset : 0u;

    if ((flags & D2_RAW_FRAME_FLAG_FAKE) != 0) {
        pb->plan->fake_count++;
        pb->plan->flags |= D2_RAW_PLAN_FLAG_HAS_FAKE;
    } else {
        pb->plan->real_count++;
    }
    if ((flags & D2_RAW_FRAME_FLAG_MD5) != 0) { pb->plan->flags |= D2_RAW_PLAN_FLAG_HAS_MD5; }
    if (delay_ms != 0) { pb->plan->flags |= D2_RAW_PLAN_FLAG_HAS_DELAY; }
    if (ts_delta != 0) { pb->plan->flags |= D2_RAW_PLAN_FLAG_NEEDS_TS; }
    return true;
}

static uint32_t seq_off_for(const firc_d2_stage_t *st, int64_t stream_off, uint32_t rel) {
    return (uint32_t)st->tcp_seq + (uint32_t)stream_off + rel;
}

/* Emit one chunked asset blob (fake payload whole asset; offset starts at 0). */
static bool emit_asset_blob(raw_plan_builder_t *pb, const firc_d2_stage_t *st,
                            int32_t asset_idx, uint16_t first_delay) {
    uint32_t alen = 0;
    if (!asset_ok(pb->ir, asset_idx, &alen)) {
        pb->err = D2_RAW_PLAN_INVAL;
        return false;
    }
    uint8_t flags = D2_RAW_FRAME_FLAG_FAKE;
    if ((st->flags & FIRC_D2_STAGE_FLAG_TCP_MD5) != 0) { flags |= D2_RAW_FRAME_FLAG_MD5; }
    uint32_t off = 0;
    uint16_t delay = first_delay;
    while (off < alen) {
        uint32_t len = alen - off;
        if (len > (uint32_t)pb->chunk_max) { len = (uint32_t)pb->chunk_max; }
        if (!pb_add(pb, D2_RAW_SRC_ASSET, (uint8_t)asset_idx, off, len,
                    (uint32_t)st->tcp_seq + off, delay, st->tcp_ts, flags)) {
            return false;
        }
        delay = 0;
        off += len;
    }
    return true;
}

/* Emit N overlap bytes (pattern asset cyclic, or zeros) starting at seq_off base. */
static bool emit_overlap(raw_plan_builder_t *pb, const firc_d2_stage_t *st,
                         int64_t stream_off, uint32_t ovl, uint16_t first_delay,
                         bool *emitted) {
    if (ovl == 0) { return true; }
    uint8_t flags = 0;
    if ((st->flags & FIRC_D2_STAGE_FLAG_TCP_MD5) != 0) { flags |= D2_RAW_FRAME_FLAG_MD5; }
    uint16_t delay = first_delay;
    if (st->pattern_asset >= 0) {
        uint32_t pat_len = 0;
        if (!asset_ok(pb->ir, st->pattern_asset, &pat_len)) {
            pb->err = D2_RAW_PLAN_INVAL;
            return false;
        }
        uint32_t written = 0;
        while (written < ovl) {
            uint32_t pat_off = written % pat_len;
            uint32_t pat_avail = pat_len - pat_off;
            uint32_t rem = ovl - written;
            uint32_t len = rem < pat_avail ? rem : pat_avail;
            if (len > (uint32_t)pb->chunk_max) { len = (uint32_t)pb->chunk_max; }
            if (!pb_add(pb, D2_RAW_SRC_ASSET, (uint8_t)st->pattern_asset, pat_off, len,
                        seq_off_for(st, stream_off, written), delay, st->tcp_ts, flags)) {
                return false;
            }
            if (emitted != NULL) { *emitted = true; }
            delay = 0;
            written += len;
        }
        return true;
    }
    uint32_t written = 0;
    while (written < ovl) {
        uint32_t len = ovl - written;
        if (len > (uint32_t)pb->chunk_max) { len = (uint32_t)pb->chunk_max; }
        if (!pb_add(pb, D2_RAW_SRC_ZERO, 0, 0, len, seq_off_for(st, stream_off, written),
                    delay, st->tcp_ts, flags)) {
            return false;
        }
        if (emitted != NULL) { *emitted = true; }
        delay = 0;
        written += len;
    }
    return true;
}

/* Emit real input range [start,end). */
static bool emit_real(raw_plan_builder_t *pb, const firc_d2_stage_t *st, uint32_t start,
                      uint32_t end, uint16_t first_delay, bool *emitted) {
    if (end <= start) { return true; }
    uint8_t flags = 0;
    if ((st->flags & FIRC_D2_STAGE_FLAG_TCP_MD5) != 0) { flags |= D2_RAW_FRAME_FLAG_MD5; }
    uint32_t pos = start;
    uint16_t delay = first_delay;
    while (pos < end) {
        uint32_t len = end - pos;
        if (len > (uint32_t)pb->chunk_max) { len = (uint32_t)pb->chunk_max; }
        if (!pb_add(pb, D2_RAW_SRC_INPUT, 0, pos, len, (uint32_t)st->tcp_seq + pos, delay,
                    st->tcp_ts, flags)) {
            return false;
        }
        if (emitted != NULL) { *emitted = true; }
        delay = 0;
        pos += len;
    }
    return true;
}

static enum d2_raw_plan_status emit_raw_stage(raw_plan_builder_t *pb, uint32_t pi, uint32_t si,
                                              const firc_d2_stage_t *st,
                                              const d2_anchors_t *anchors, bool *consumed_out,
                                              bool *stop_out) {
    *consumed_out = false;
    *stop_out = false;
    uint32_t before = pb->plan->frame_count;
    uint32_t repeats = (uint32_t)st->repeats;
    if (st->kind == FIRC_D2_OP_FAKE) {
        for (uint32_t rep = 0; rep < repeats && pb->err == D2_RAW_PLAN_OK; rep++) {
            uint16_t gd = (pb->plan->frame_count > 0) ? st->delay_ms : 0u;
            (void)emit_asset_blob(pb, st, st->blob_asset, gd);
        }
    } else {
        size_t cuts[RAW_POS_MAX];
        size_t nc = resolve_raw_cuts(pb->ir, pi, si, anchors, (size_t)pb->consumed, cuts);
        if (st->blob_asset >= 0) {
            for (uint32_t rep = 0; rep < repeats && pb->err == D2_RAW_PLAN_OK; rep++) {
                uint16_t gd = (pb->plan->frame_count > 0) ? st->delay_ms : 0u;
                (void)emit_asset_blob(pb, st, st->blob_asset, gd);
            }
        }
        if (nc > 0 && pb->err == D2_RAW_PLAN_OK) {
            *consumed_out = (st->flags & FIRC_D2_STAGE_FLAG_NODROP) == 0;
            size_t pieces = nc + 1u;
            for (size_t step = 0; step < pieces && pb->err == D2_RAW_PLAN_OK; step++) {
                size_t i = st->kind == FIRC_D2_OP_MULTIDISORDER ? pieces - 1u - step : step;
                uint32_t start = i == 0 ? 0u : (uint32_t)cuts[i - 1u];
                uint32_t end = i < nc ? (uint32_t)cuts[i] : pb->consumed;
                bool has_ovl = false;
                uint32_t ovl = 0;
                int64_t stream_off = (int64_t)start;
                if (st->seqovl > 0) {
                    if (st->kind == FIRC_D2_OP_MULTISPLIT && i == 0) {
                        has_ovl = true;
                        ovl = st->seqovl;
                        stream_off = (int64_t)start - (int64_t)ovl;
                    } else if (st->kind == FIRC_D2_OP_MULTIDISORDER && i == 1 &&
                               (uint32_t)st->seqovl < (uint32_t)cuts[0]) {
                        has_ovl = true;
                        ovl = st->seqovl;
                        stream_off = (int64_t)start - (int64_t)ovl;
                    }
                }
                for (uint32_t rep = 0; rep < repeats && pb->err == D2_RAW_PLAN_OK; rep++) {
                    uint16_t gd = (pb->plan->frame_count > 0) ? st->delay_ms : 0u;
                    bool emitted = false;
                    if (has_ovl) {
                        if (!emit_overlap(pb, st, stream_off, ovl, gd, &emitted)) { break; }
                        pb->plan->flags |= D2_RAW_PLAN_FLAG_HAS_OVERLAP;
                    }
                    if (!emit_real(pb, st, start, end, emitted ? 0u : gd, &emitted)) { break; }
                }
            }
            *stop_out = *consumed_out;
        }
    }
    if (pb->err == D2_RAW_PLAN_OK && repeats > 1 && pb->plan->frame_count > before) {
        pb->plan->flags |= D2_RAW_PLAN_FLAG_HAS_REPEATS;
    }
    return pb->err;
}

enum d2_raw_plan_status d2_raw_plan_build(const firc_d2_ir_t *ir, const uint8_t *input,
                                          size_t input_len, uint16_t dport,
                                          const d2_flight_view_t *flight, uint32_t pmtu,
                                          bool ts_ok, d2_raw_plan_t *plan) {
    if (plan != NULL) { memset(plan, 0, sizeof *plan); }
    if (ir == NULL || input == NULL || flight == NULL || plan == NULL) {
        return D2_RAW_PLAN_INVAL;
    }
    if (input_len == 0 || input_len > D2_FLIGHT_MAX || flight->flight_len == 0 ||
        flight->flight_len > input_len || flight->data_len < flight->flight_len ||
        flight->flight_len > D2_FLIGHT_MAX) {
        return D2_RAW_PLAN_INVAL;
    }
    uint32_t req = 0;
    char why[FIRC_STRATEGY_ERR_WHY_MAX] = "";
    if (firc_d2_requirements_derive(ir, &req, why, sizeof why) != FIRC_OK) {
        return D2_RAW_PLAN_UNSUPPORTED;
    }
    if ((req & FIRC_D2_REQ_RAW_MASK) == 0) { return D2_RAW_PLAN_NOT_APPLICABLE; }
    if (flight->payload_bit != FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO &&
        flight->payload_bit != FIRC_D2_PAYLOAD_HTTP_REQ) {
        return D2_RAW_PLAN_NOT_APPLICABLE;
    }

    /* Select the matching profile first (PR-4 rule): a mixed IR may select a
     * flow-only profile, which is clean NOT_APPLICABLE for the raw builder. */
    const firc_d2_profile_t *profile = d2_select_profile(ir, dport, flight->payload_bit);
    if (profile == NULL) { return D2_RAW_PLAN_NOT_APPLICABLE; }
    uint32_t pi = 0;
    bool found = false;
    for (uint32_t i = 0; i < (uint32_t)ir->profile_count; i++) {
        if (firc_d2_ir_profile(ir, i) == profile) {
            pi = i;
            found = true;
            break;
        }
    }
    if (!found || profile->stage_count < 1 || profile->stage_count > FIRC_D2_MAX_STAGES) {
        return D2_RAW_PLAN_INVAL;
    }
    bool has_flow_stage = false;
    bool has_raw_stage = false;
    for (uint32_t si = 0; si < (uint32_t)profile->stage_count; si++) {
        const firc_d2_stage_t *st = firc_d2_ir_stage(ir, pi, si);
        if (st == NULL) { return D2_RAW_PLAN_INVAL; }
        if (st->kind == FIRC_D2_OP_TLSREC || st->kind == FIRC_D2_OP_SPLIT) {
            has_flow_stage = true;
        } else {
            has_raw_stage = true;
        }
    }
    if (has_flow_stage && !has_raw_stage) {
        memset(plan, 0, sizeof *plan);
        return D2_RAW_PLAN_NOT_APPLICABLE;
    }
    if (has_flow_stage && has_raw_stage) {
        memset(plan, 0, sizeof *plan);
        return D2_RAW_PLAN_UNSUPPORTED;
    }

    /* Selected profile is raw-only: validate every stage before emitting. */
    for (uint32_t si = 0; si < (uint32_t)profile->stage_count; si++) {
        const firc_d2_stage_t *st = firc_d2_ir_stage(ir, pi, si);
        if (st == NULL) {
            memset(plan, 0, sizeof *plan);
            return D2_RAW_PLAN_INVAL;
        }
        if (!validate_raw_stage(ir, st)) {
            memset(plan, 0, sizeof *plan);
            return D2_RAW_PLAN_UNSUPPORTED;
        }
    }

    if (flight->payload_bit == FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO) {
        if (flight->tls.record_end != (uint32_t)flight->flight_len ||
            flight->tls.hs_len < 4u || flight->tls.payload_len < flight->tls.hs_len) {
            return D2_RAW_PLAN_INVAL;
        }
    }
    uint32_t eff_pmtu = pmtu == 0 ? D2_RAW_DEFAULT_PMTU : pmtu;
    uint16_t chunk = d2_raw_chunk_for_pmtu(pmtu);
    if (chunk == 0) { return D2_RAW_PLAN_INVAL; }

    raw_plan_builder_t pb;
    memset(&pb, 0, sizeof pb);
    pb.plan = plan;
    pb.ir = ir;
    pb.input = input;
    pb.input_len = input_len;
    pb.consumed = (uint32_t)flight->flight_len;
    pb.chunk_max = chunk;
    pb.ts_ok = ts_ok;
    pb.err = D2_RAW_PLAN_OK;

    d2_anchors_t anchors;
    memset(&anchors, 0, sizeof anchors);
    if (flight->payload_bit == FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO) {
        if (!d2_tls_anchors_raw(&flight->tls, &anchors)) { return D2_RAW_PLAN_INVAL; }
    }

    plan->payload_bit = flight->payload_bit;
    plan->profile_index = pi;
    plan->consumed = pb.consumed;
    plan->stream_len = pb.consumed;
    plan->pmtu = eff_pmtu;
    plan->chunk_max = chunk;

    bool consuming_stage = false;
    for (uint32_t si = 0; si < (uint32_t)profile->stage_count; si++) {
        const firc_d2_stage_t *st = firc_d2_ir_stage(ir, pi, si);
        if (st == NULL) { pb.err = D2_RAW_PLAN_INVAL; break; }
        bool stage_consumed = false;
        bool stage_stop = false;
        enum d2_raw_plan_status st_err =
            emit_raw_stage(&pb, pi, si, st, &anchors, &stage_consumed, &stage_stop);
        if (st_err != D2_RAW_PLAN_OK) {
            pb.err = st_err;
            break;
        }
        if (stage_consumed) { consuming_stage = true; }
        if (stage_stop) { break; }
    }
    if (pb.err != D2_RAW_PLAN_OK) {
        memset(plan, 0, sizeof *plan);
        return pb.err;
    }
    if (plan->frame_count == 0) {
        memset(plan, 0, sizeof *plan);
        return D2_RAW_PLAN_NOT_APPLICABLE;
    }
    if (!consuming_stage) {
        memset(plan, 0, sizeof *plan);
        return D2_RAW_PLAN_NON_CONSUMING;
    }
    plan->meta_bytes = (uint32_t)(offsetof(d2_raw_plan_t, frames) +
                                  (size_t)plan->frame_count * sizeof(d2_raw_frame_t));
    if (plan->meta_bytes > D2_PLAN_MAX) {
        memset(plan, 0, sizeof *plan);
        return D2_RAW_PLAN_TOO_LARGE;
    }
    plan->magic = D2_RAW_PLAN_MAGIC;
    return D2_RAW_PLAN_OK;
}

const char *d2_raw_plan_status_name(enum d2_raw_plan_status s) {
    switch (s) {
    case D2_RAW_PLAN_OK: return "ok";
    case D2_RAW_PLAN_NOT_APPLICABLE: return "not_applicable";
    case D2_RAW_PLAN_UNSUPPORTED: return "unsupported";
    case D2_RAW_PLAN_TOO_LARGE: return "too_large";
    case D2_RAW_PLAN_INVAL: return "invalid";
    case D2_RAW_PLAN_NON_CONSUMING: return "non_consuming";
    case D2_RAW_PLAN_NO_TS: return "no_timestamps";
    default: return "unknown";
    }
}

/* ------------------------------------------------------------------------- */
/* Route attribute inheritance                                               */
/* ------------------------------------------------------------------------- */

static bool raw_ops_valid(const d2_raw_ops_t *ops) {
    if (ops == NULL || ops->socket == NULL || ops->close == NULL || ops->setsockopt == NULL ||
        ops->getsockopt == NULL || ops->getsockname == NULL || ops->getpeername == NULL ||
        ops->sendto == NULL || ops->recv == NULL || ops->write == NULL) {
        return false;
    }
    return true;
}

static void set_why(char *why, size_t cap, const char *msg) {
    if (why == NULL || cap == 0) { return; }
    size_t i = 0;
    if (msg != NULL) {
        while (msg[i] != '\0' && i + 1u < cap) {
            why[i] = msg[i];
            i++;
        }
    }
    why[i] = '\0';
}

static enum d2_raw_attr_status attr_fail(d2_raw_attrs_t *out, char *why, size_t cap,
                                         const char *msg, enum d2_raw_attr_status st) {
    if (out != NULL) { memset(out, 0, sizeof *out); }
    set_why(why, cap, msg);
    return st;
}

#if defined(__linux__)
static bool read_tcp_info_fields(const d2_raw_ops_t *ops, int fd, uint8_t *options_out,
                                 uint32_t *pmtu_out) {
    struct tcp_info ti;
    memset(&ti, 0, sizeof ti);
    socklen_t len = (socklen_t)sizeof ti;
    if (ops->getsockopt(fd, IPPROTO_TCP, TCP_INFO, &ti, &len) != 0) { return false; }
    if ((size_t)len < offsetof(struct tcp_info, tcpi_options) + 1u) { return false; }
    *options_out = (uint8_t)ti.tcpi_options;
    if ((size_t)len >= offsetof(struct tcp_info, tcpi_pmtu) + sizeof ti.tcpi_pmtu) {
        *pmtu_out = (uint32_t)ti.tcpi_pmtu;
    } else {
        *pmtu_out = 0; /* old kernel without the pmtu tail: use default */
    }
    return true;
}
#else
/* Portable Linux tcp_info prefix through tcpi_pmtu (options at byte 5, pmtu at
 * offset 60); used on non-Linux hosts so fake-ops tests exercise the same
 * returned-length rules without the host's own struct tcp_info layout. */
typedef struct d2_tcp_info_prefix {
    uint8_t lead[8]; /* state, ca_state, retransmits, probes, backoff, options, wscale, pad */
    uint32_t rto;
    uint32_t ato;
    uint32_t snd_mss;
    uint32_t rcv_mss;
    uint32_t unacked;
    uint32_t sacked;
    uint32_t lost;
    uint32_t retrans;
    uint32_t fackets;
    uint32_t last_data_sent;
    uint32_t last_ack_sent;
    uint32_t last_data_recv;
    uint32_t last_ack_recv;
    uint32_t pmtu;
} d2_tcp_info_prefix_t;

_Static_assert(offsetof(d2_tcp_info_prefix_t, lead) == 0u &&
                   offsetof(d2_tcp_info_prefix_t, pmtu) == 60u,
               "tcp_info prefix offsets must match long-standing Linux ABI");

static bool read_tcp_info_fields(const d2_raw_ops_t *ops, int fd, uint8_t *options_out,
                                 uint32_t *pmtu_out) {
    d2_tcp_info_prefix_t ti;
    memset(&ti, 0, sizeof ti);
    socklen_t len = (socklen_t)sizeof ti;
    if (ops->getsockopt(fd, IPPROTO_TCP, TCP_INFO, &ti, &len) != 0) { return false; }
    if ((size_t)len < 6u) { return false; }
    *options_out = ti.lead[5];
    if ((size_t)len >= offsetof(d2_tcp_info_prefix_t, pmtu) + sizeof ti.pmtu) {
        *pmtu_out = ti.pmtu;
    } else {
        *pmtu_out = 0;
    }
    return true;
}
#endif

static bool read_sndbuf(const d2_raw_ops_t *ops, int fd, int *out) {
    int v = 0;
    socklen_t len = (socklen_t)sizeof v;
    if (ops->getsockopt(fd, SOL_SOCKET, SO_SNDBUF, &v, &len) != 0 ||
        len != (socklen_t)sizeof v) {
        return false;
    }
    *out = v;
    return true;
}

static bool set_sndbuf(const d2_raw_ops_t *ops, int fd, int req) {
    return ops->setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &req, (socklen_t)sizeof req) == 0;
}

static int sndbuf_request_ceil(int effective) {
    return effective / 2 + (effective & 1);
}

enum d2_raw_attr_status d2_raw_attrs_read(const d2_raw_ops_t *ops, int tcp_fd,
                                          d2_raw_attrs_t *out, char *why, size_t why_cap) {
    if (out != NULL) { memset(out, 0, sizeof *out); }
    set_why(why, why_cap, "");
    if (out == NULL || tcp_fd < 0 || !raw_ops_valid(ops)) {
        return attr_fail(out, why, why_cap, "invalid attributes request",
                         D2_RAW_ATTR_ERR_INVAL);
    }

    struct sockaddr_in local;
    memset(&local, 0, sizeof local);
    socklen_t sl = (socklen_t)sizeof local;
    if (ops->getsockname(tcp_fd, (struct sockaddr *)&local, &sl) != 0) {
        return attr_fail(out, why, why_cap, "getsockname failed", D2_RAW_ATTR_ERR_IO);
    }
    if (sl < (socklen_t)sizeof local || local.sin_family != AF_INET) {
        return attr_fail(out, why, why_cap, "local socket family is not AF_INET",
                         D2_RAW_ATTR_ERR_FAMILY);
    }
    struct sockaddr_in peer;
    memset(&peer, 0, sizeof peer);
    sl = (socklen_t)sizeof peer;
    if (ops->getpeername(tcp_fd, (struct sockaddr *)&peer, &sl) != 0) {
        return attr_fail(out, why, why_cap, "getpeername failed", D2_RAW_ATTR_ERR_IO);
    }
    if (sl < (socklen_t)sizeof peer || peer.sin_family != AF_INET) {
        return attr_fail(out, why, why_cap, "peer socket family is not AF_INET",
                         D2_RAW_ATTR_ERR_FAMILY);
    }

    memcpy(out->src, &local.sin_addr.s_addr, 4u);
    memcpy(out->dst, &peer.sin_addr.s_addr, 4u);
    out->sport = ntohs(local.sin_port);
    out->dport = ntohs(peer.sin_port);
    if (out->sport == 0 || out->dport == 0) {
        return attr_fail(out, why, why_cap, "zero socket port", D2_RAW_ATTR_ERR_ADDR);
    }

    uint32_t mark = 0;
    socklen_t ml = (socklen_t)sizeof mark;
    if (ops->getsockopt(tcp_fd, SOL_SOCKET, SO_MARK, &mark, &ml) != 0 ||
        ml != (socklen_t)sizeof mark) {
        return attr_fail(out, why, why_cap, "SO_MARK unreadable", D2_RAW_ATTR_ERR_MARK);
    }
    out->has_mark = mark != 0;
    out->mark = mark;

    char dev[D2_RAW_BIND_DEV_MAX];
    memset(dev, 0, sizeof dev);
    socklen_t dl = (socklen_t)sizeof dev;
    if (ops->getsockopt(tcp_fd, SOL_SOCKET, SO_BINDTODEVICE, dev, &dl) != 0 ||
        dl > (socklen_t)sizeof dev) {
        return attr_fail(out, why, why_cap, "SO_BINDTODEVICE unreadable",
                         D2_RAW_ATTR_ERR_BINDDEV);
    }
    dev[sizeof dev - 1u] = '\0';
    if (dev[0] != '\0') {
        size_t n = strnlen(dev, sizeof dev - 1u);
        if (n == 0 || n >= D2_RAW_BIND_DEV_MAX) {
            return attr_fail(out, why, why_cap, "invalid bound device name",
                             D2_RAW_ATTR_ERR_BINDDEV);
        }
        memcpy(out->bind_dev, dev, n);
        out->bind_dev[n] = '\0';
        out->has_bind_dev = true;
    } else {
        out->has_bind_dev = false;
    }

    int ttl = 0;
    socklen_t tl = (socklen_t)sizeof ttl;
    if (ops->getsockopt(tcp_fd, IPPROTO_IP, IP_TTL, &ttl, &tl) != 0 ||
        tl != (socklen_t)sizeof ttl) {
        return attr_fail(out, why, why_cap, "IP_TTL unreadable", D2_RAW_ATTR_ERR_TTL);
    }
    if (ttl < 1 || ttl > 255) {
        return attr_fail(out, why, why_cap, "IP_TTL out of range", D2_RAW_ATTR_ERR_TTL);
    }
    out->ttl = (uint8_t)ttl;

    uint8_t options = 0;
    uint32_t pmtu = 0;
    if (!read_tcp_info_fields(ops, tcp_fd, &options, &pmtu)) {
        return attr_fail(out, why, why_cap, "TCP_INFO unreadable or too short",
                         D2_RAW_ATTR_ERR_TCP_INFO);
    }
    out->tcpi_options = options;
    out->pmtu = pmtu;
    bool ts_ok = (options & (uint8_t)TCPI_OPT_TIMESTAMPS) != 0;
    out->ts_ok = ts_ok ? 1u : 0u;
    out->tsval = 0;
    if (ts_ok) {
        int tv = 0;
        socklen_t vl = (socklen_t)sizeof tv;
        if (ops->getsockopt(tcp_fd, IPPROTO_TCP, TCP_TIMESTAMP, &tv, &vl) != 0 ||
            vl != (socklen_t)sizeof tv) {
            return attr_fail(out, why, why_cap, "TCP_TIMESTAMP unreadable",
                             D2_RAW_ATTR_ERR_TS);
        }
        out->tsval = (uint32_t)tv;
    }
    return D2_RAW_ATTR_OK;
}

const char *d2_raw_attr_status_name(enum d2_raw_attr_status s) {
    switch (s) {
    case D2_RAW_ATTR_OK: return "ok";
    case D2_RAW_ATTR_ERR_INVAL: return "invalid";
    case D2_RAW_ATTR_ERR_IO: return "io";
    case D2_RAW_ATTR_ERR_FAMILY: return "family";
    case D2_RAW_ATTR_ERR_ADDR: return "addr";
    case D2_RAW_ATTR_ERR_MARK: return "mark";
    case D2_RAW_ATTR_ERR_BINDDEV: return "binddev";
    case D2_RAW_ATTR_ERR_TTL: return "ttl";
    case D2_RAW_ATTR_ERR_TCP_INFO: return "tcp_info";
    case D2_RAW_ATTR_ERR_TS: return "timestamp";
    default: return "unknown";
    }
}

void d2_raw_tuple_from_attrs(const d2_raw_attrs_t *attrs, uint32_t snd_nxt,
                             uint32_t rcv_nxt, d2_raw_tuple_t *out) {
    if (out == NULL) { return; }
    memset(out, 0, sizeof *out);
    if (attrs == NULL) { return; }
    for (size_t i = 0; i < 4u; i++) {
        out->src[i] = attrs->src[i];
        out->dst[i] = attrs->dst[i];
    }
    out->sport = attrs->sport;
    out->dport = attrs->dport;
    out->snd_nxt = snd_nxt;
    out->rcv_nxt = rcv_nxt;
    out->tsval = attrs->tsval;
    out->ts_ok = attrs->ts_ok;
    out->ttl = attrs->ttl;
}

enum d2_raw_peer_status d2_raw_peer_check(const d2_raw_ops_t *ops, int tcp_fd, int *err_out) {
    if (err_out != NULL) { *err_out = 0; }
    if (ops == NULL || ops->recv == NULL || tcp_fd < 0) { return D2_RAW_PEER_INVAL; }
    uint8_t byte = 0;
    errno = 0;
    ssize_t n = ops->recv(tcp_fd, &byte, 1u, MSG_PEEK | MSG_DONTWAIT);
    if (n > 0) { return D2_RAW_PEER_DATA; }
    if (n == 0) { return D2_RAW_PEER_EOF; }
    int e = errno;
    if (e == EAGAIN || e == EWOULDBLOCK) { return D2_RAW_PEER_NONE; }
    if (err_out != NULL) { *err_out = e; }
    return D2_RAW_PEER_ERR;
}

const char *d2_raw_peer_status_name(enum d2_raw_peer_status s) {
    switch (s) {
    case D2_RAW_PEER_NONE: return "none";
    case D2_RAW_PEER_DATA: return "data";
    case D2_RAW_PEER_EOF: return "eof";
    case D2_RAW_PEER_ERR: return "error";
    case D2_RAW_PEER_INVAL: return "invalid";
    default: return "unknown";
    }
}

/* ------------------------------------------------------------------------- */
/* Lazy raw socket + fd quota                                                */
/* ------------------------------------------------------------------------- */

static void raw_sock_cleanup(const d2_raw_ops_t *ops, d2_raw_sock_t *s) {
    if (s == NULL) { return; }
    if (s->fd >= 0) {
        (void)ops->close(s->fd);
        s->fd = -1;
    }
    if (s->token_active && s->ledger != NULL) {
        (void)d2_fd_quota_release(s->ledger, &s->token);
        s->token_active = false;
    }
}

enum d2_raw_sock_status d2_raw_sock_open(const d2_raw_ops_t *ops,
                                         const d2_raw_attrs_t *attrs,
                                         d2_lease_ledger_t *ledger, d2_raw_sock_t *out,
                                         char *why, size_t why_cap) {
    if (out != NULL) {
        memset(out, 0, sizeof *out);
        out->fd = -1;
    }
    set_why(why, why_cap, "");
    if (out == NULL || attrs == NULL || ledger == NULL || !raw_ops_valid(ops)) {
        set_why(why, why_cap, "invalid raw socket arguments");
        return D2_RAW_SOCK_ERR_INVAL;
    }
    if (attrs->ttl == 0 || attrs->sport == 0 || attrs->dport == 0) {
        set_why(why, why_cap, "invalid inherited attributes");
        return D2_RAW_SOCK_ERR_INVAL;
    }
    if (!d2_fd_quota_acquire(ledger, &out->token)) {
        set_why(why, why_cap, "raw fd quota exhausted");
        return D2_RAW_SOCK_ERR_LIMIT;
    }
    out->ledger = ledger;
    out->token_active = true;

    int fd = ops->socket(AF_INET, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_TCP);
    if (fd < 0) {
        raw_sock_cleanup(ops, out);
        set_why(why, why_cap, "raw socket creation failed");
        return D2_RAW_SOCK_ERR_SOCKET;
    }
    out->fd = fd;

    int one = 1;
    if (ops->setsockopt(fd, IPPROTO_IP, IP_HDRINCL, &one, (socklen_t)sizeof one) != 0) {
        raw_sock_cleanup(ops, out);
        set_why(why, why_cap, "IP_HDRINCL rejected");
        return D2_RAW_SOCK_ERR_HDRINCL;
    }
    if (attrs->has_mark) {
        uint32_t mark = attrs->mark;
        if (ops->setsockopt(fd, SOL_SOCKET, SO_MARK, &mark, (socklen_t)sizeof mark) != 0) {
            raw_sock_cleanup(ops, out);
            set_why(why, why_cap, "SO_MARK inheritance failed");
            return D2_RAW_SOCK_ERR_MARK;
        }
    }
    if (attrs->has_bind_dev) {
        size_t n = strnlen(attrs->bind_dev, D2_RAW_BIND_DEV_MAX);
        if (n == 0 || n >= D2_RAW_BIND_DEV_MAX) {
            raw_sock_cleanup(ops, out);
            set_why(why, why_cap, "invalid bind device name");
            return D2_RAW_SOCK_ERR_BINDDEV;
        }
        if (ops->setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, attrs->bind_dev,
                            (socklen_t)(n + 1u)) != 0) {
            raw_sock_cleanup(ops, out);
            set_why(why, why_cap, "SO_BINDTODEVICE inheritance failed");
            return D2_RAW_SOCK_ERR_BINDDEV;
        }
    }
    return D2_RAW_SOCK_OK;
}

const char *d2_raw_sock_status_name(enum d2_raw_sock_status s) {
    switch (s) {
    case D2_RAW_SOCK_OK: return "ok";
    case D2_RAW_SOCK_ERR_INVAL: return "invalid";
    case D2_RAW_SOCK_ERR_LIMIT: return "limit";
    case D2_RAW_SOCK_ERR_SOCKET: return "socket";
    case D2_RAW_SOCK_ERR_HDRINCL: return "hdrincl";
    case D2_RAW_SOCK_ERR_MARK: return "mark";
    case D2_RAW_SOCK_ERR_BINDDEV: return "binddev";
    default: return "unknown";
    }
}

int d2_raw_sock_close(const d2_raw_ops_t *ops, d2_raw_sock_t *sock) {
    if (sock == NULL) { return -1; }
    if (ops == NULL || ops->close == NULL) {
        if (sock->fd < 0 && !sock->token_active) { return 0; }
        return -1;
    }
    int closed = 0;
    if (sock->fd >= 0) {
        (void)ops->close(sock->fd);
        sock->fd = -1;
        closed = 1;
    }
    if (sock->token_active && sock->ledger != NULL) {
        if (d2_fd_quota_release(sock->ledger, &sock->token)) { closed = 1; }
        sock->token_active = false;
    }
    return closed;
}

bool d2_raw_sock_is_open(const d2_raw_sock_t *sock) {
    return sock != NULL && sock->fd >= 0;
}

/* ------------------------------------------------------------------------- */
/* TCP_REPAIR fixation, queue, abort and lease lifecycle                     */
/* ------------------------------------------------------------------------- */

void d2_repair_init(d2_repair_t *r, d2_lease_ledger_t *ledger) {
    if (r == NULL) { return; }
    memset(r, 0, sizeof *r);
    r->magic = D2_REPAIR_MAGIC;
    r->ledger = ledger;
    r->phase = D2_REPAIR_IDLE;
}

void d2_repair_attach_raw(d2_repair_t *r, d2_raw_sock_t *raw) {
    if (r == NULL || r->magic != D2_REPAIR_MAGIC) { return; }
    r->raw = raw;
}

bool d2_repair_committed(const d2_repair_t *r) {
    return r != NULL && r->magic == D2_REPAIR_MAGIC && r->committed;
}

bool d2_repair_sndbuf_unconfirmed(const d2_repair_t *r) {
    return r != NULL && r->magic == D2_REPAIR_MAGIC && r->sndbuf_changed &&
           r->sndbuf_restore_failed;
}

enum d2_repair_phase d2_repair_phase(const d2_repair_t *r) {
    if (r == NULL || r->magic != D2_REPAIR_MAGIC) { return D2_REPAIR_IDLE; }
    return r->phase;
}

const char *d2_repair_phase_name(enum d2_repair_phase p) {
    switch (p) {
    case D2_REPAIR_IDLE: return "idle";
    case D2_REPAIR_IN_REPAIR: return "in_repair";
    case D2_REPAIR_QUEUED: return "queued";
    case D2_REPAIR_EXITED: return "exited";
    case D2_REPAIR_ABORTED: return "aborted";
    case D2_REPAIR_SNDBUF_UNCONFIRMED: return "sndbuf_unconfirmed";
    default: return "unknown";
    }
}

const char *d2_repair_status_name(enum d2_repair_status s) {
    switch (s) {
    case D2_REPAIR_OK: return "ok";
    case D2_REPAIR_ERR_INVAL: return "invalid";
    case D2_REPAIR_ERR_STATE: return "state";
    case D2_REPAIR_ERR_LIMIT: return "limit";
    case D2_REPAIR_ERR_ATTR: return "attr";
    case D2_REPAIR_ERR_REPAIR_ON: return "repair_on";
    case D2_REPAIR_ERR_SNAPSHOT: return "snapshot";
    case D2_REPAIR_ERR_QUEUE: return "queue";
    case D2_REPAIR_ERR_NO_WP: return "no_wp";
    default: return "unknown";
    }
}

static bool repair_valid(const d2_repair_t *r) {
    return r != NULL && r->magic == D2_REPAIR_MAGIC;
}

/* Abortive close of tcp_fd only; records tcp_closed so lease release is
 * permitted (the kernel has released any queued/send-buffer state). */
static void repair_close_tcp_abortively(const d2_raw_ops_t *ops, d2_repair_t *r, int tcp_fd) {
    if (r == NULL || r->tcp_closed || tcp_fd < 0) { return; }
    struct linger lg;
    lg.l_onoff = 1;
    lg.l_linger = 0;
    (void)ops->setsockopt(tcp_fd, SOL_SOCKET, SO_LINGER, &lg, (socklen_t)sizeof lg);
    (void)ops->close(tcp_fd);
    r->tcp_closed = true;
}

/* Abortive close (attached raw fd first, then RST TCP) + lease release;
 * idempotent via raw/phase/tcp_closed flags.  Only called after the TCP fd is
 * closed (tcp_closed true or valid tcp_fd supplied), never in IDLE. */
static void repair_abort_tcp(const d2_raw_ops_t *ops, d2_repair_t *r, int tcp_fd) {
    if (r == NULL) { return; }
    if (r->raw != NULL) { (void)d2_raw_sock_close(ops, r->raw); }
    if (r->phase != D2_REPAIR_ABORTED) {
        repair_close_tcp_abortively(ops, r, tcp_fd);
        r->in_repair = false;
        r->phase = D2_REPAIR_ABORTED;
    }
    r->sndbuf_changed = false;
    r->sndbuf_restore_failed = false;
    if (r->lease_active) {
        if (d2_lease_release(r->ledger, &r->lease)) { r->lease_active = false; }
    }
}

bool d2_repair_lease_release(d2_repair_t *r) {
    if (!repair_valid(r) || !r->lease_active || r->ledger == NULL) { return false; }
    if (!d2_lease_release(r->ledger, &r->lease)) { return false; }
    r->lease_active = false;
    return true;
}

bool d2_repair_lease_take(d2_repair_t *r, d2_raw_lease_t *token_out) {
    if (token_out != NULL) { memset(token_out, 0, sizeof *token_out); }
    if (!repair_valid(r) || token_out == NULL || !r->lease_active) { return false; }
    if (r->phase != D2_REPAIR_EXITED && r->phase != D2_REPAIR_SNDBUF_UNCONFIRMED) {
        return false;
    }
    *token_out = r->lease;
    memset(&r->lease, 0, sizeof r->lease);
    r->lease_active = false;
    return true;
}

bool d2_raw_lease_release(d2_lease_ledger_t *ledger, d2_raw_lease_t *token) {
    if (ledger == NULL || token == NULL) { return false; }
    return d2_lease_release(ledger, token);
}

/*
 * Pre-commit SO_SNDBUF restore with read-back confirmation (same rule as
 * d2_repair_restore_sendbuf).  Returns true only when the effective read-back
 * equals original_sndbuf.  On false, sndbuf_changed stays true and
 * sndbuf_restore_failed is set; the lease is NOT touched here (caller keeps
 * it held/accounted).
 */
static bool precommit_sndbuf_restore(const d2_raw_ops_t *ops, d2_repair_t *r, int tcp_fd) {
    if (r == NULL) { return true; }
    if (!r->sndbuf_changed) {
        r->sndbuf_restore_failed = false;
        return true;
    }
    int rq = sndbuf_request_ceil(r->original_sndbuf);
    if (!set_sndbuf(ops, tcp_fd, rq)) {
        r->sndbuf_restore_failed = true;
        return false;
    }
    int readback = 0;
    if (!read_sndbuf(ops, tcp_fd, &readback) || readback != r->original_sndbuf) {
        r->sndbuf_restore_failed = true;
        return false;
    }
    r->sndbuf_changed = false;
    r->sndbuf_restore_failed = false;
    return true;
}

enum d2_repair_status d2_repair_prepare(const d2_raw_ops_t *ops, d2_repair_t *r, int tcp_fd,
                                        size_t prefix_len, char *why, size_t why_cap) {
    set_why(why, why_cap, "");
    if (!repair_valid(r) || r->ledger == NULL || !raw_ops_valid(ops) || tcp_fd < 0 ||
        prefix_len < 1u || prefix_len > D2_FLIGHT_MAX) {
        set_why(why, why_cap, "invalid prepare arguments");
        return D2_REPAIR_ERR_INVAL;
    }
    if (r->phase != D2_REPAIR_IDLE || r->committed || r->lease_active) {
        set_why(why, why_cap, "repair state is not idle");
        return D2_REPAIR_ERR_STATE;
    }

    /* 1. Lease budget BEFORE touching the socket. */
    if (!d2_lease_acquire(r->ledger, prefix_len, &r->lease)) {
        set_why(why, why_cap, "raw lease budget exhausted");
        return D2_REPAIR_ERR_LIMIT;
    }
    r->lease_active = true;
    r->queue_len = prefix_len;
    r->original_sndbuf = 0;
    r->sndbuf_changed = false;
    r->sndbuf_restore_failed = false;

    /* 2. Read/reserve/increase send buffer. */
    int original = 0;
    if (!read_sndbuf(ops, tcp_fd, &original) || original <= 0) {
        (void)d2_repair_lease_release(r);
        r->queue_len = 0;
        set_why(why, why_cap, "SO_SNDBUF read failed");
        return D2_REPAIR_ERR_ATTR;
    }
    r->original_sndbuf = original;
    if ((uint64_t)original < (uint64_t)prefix_len) {
        int req = sndbuf_request_ceil((int)prefix_len);
        if (!set_sndbuf(ops, tcp_fd, req)) {
            (void)d2_repair_lease_release(r);
            r->queue_len = 0;
            set_why(why, why_cap, "SO_SNDBUF increase failed");
            return D2_REPAIR_ERR_ATTR;
        }
        r->sndbuf_changed = true;
        int effective = 0;
        if (!read_sndbuf(ops, tcp_fd, &effective) || (uint64_t)effective < (uint64_t)prefix_len) {
            if (precommit_sndbuf_restore(ops, r, tcp_fd)) {
                (void)d2_repair_lease_release(r);
                r->queue_len = 0;
                set_why(why, why_cap,
                        "SO_SNDBUF increase not confirmed; original restored");
                return D2_REPAIR_ERR_ATTR;
            }
            r->phase = D2_REPAIR_SNDBUF_UNCONFIRMED;
            set_why(why, why_cap,
                    "SO_SNDBUF increase not confirmed; restore unconfirmed, lease held");
            return D2_REPAIR_ERR_ATTR;
        }
    }

    /* 3. Enter TCP_REPAIR ON: commit boundary. */
    int on = TCP_REPAIR_ON;
    if (ops->setsockopt(tcp_fd, IPPROTO_TCP, TCP_REPAIR, &on, (socklen_t)sizeof on) != 0) {
        if (precommit_sndbuf_restore(ops, r, tcp_fd)) {
            (void)d2_repair_lease_release(r);
            r->queue_len = 0;
            set_why(why, why_cap, "TCP_REPAIR ON rejected; original SO_SNDBUF restored");
            return D2_REPAIR_ERR_REPAIR_ON;
        }
        r->phase = D2_REPAIR_SNDBUF_UNCONFIRMED;
        set_why(why, why_cap,
                "TCP_REPAIR ON rejected; SO_SNDBUF restore unconfirmed, lease held");
        return D2_REPAIR_ERR_REPAIR_ON;
    }
    r->committed = true;
    r->in_repair = true;
    r->phase = D2_REPAIR_IN_REPAIR;

    /* 4. Snapshot SEND then RECV queue sequences before queueing. */
    int qsend = TCP_SEND_QUEUE;
    uint32_t seq = 0;
    socklen_t slen = (socklen_t)sizeof seq;
    if (ops->setsockopt(tcp_fd, IPPROTO_TCP, TCP_REPAIR_QUEUE, &qsend,
                        (socklen_t)sizeof qsend) != 0 ||
        ops->getsockopt(tcp_fd, IPPROTO_TCP, TCP_QUEUE_SEQ, &seq, &slen) != 0 ||
        slen != (socklen_t)sizeof seq) {
        repair_abort_tcp(ops, r, tcp_fd);
        set_why(why, why_cap, "SEND queue sequence snapshot failed");
        return D2_REPAIR_ERR_SNAPSHOT;
    }
    r->snd_nxt = seq;
    int qrecv = TCP_RECV_QUEUE;
    seq = 0;
    slen = (socklen_t)sizeof seq;
    if (ops->setsockopt(tcp_fd, IPPROTO_TCP, TCP_REPAIR_QUEUE, &qrecv,
                        (socklen_t)sizeof qrecv) != 0 ||
        ops->getsockopt(tcp_fd, IPPROTO_TCP, TCP_QUEUE_SEQ, &seq, &slen) != 0 ||
        slen != (socklen_t)sizeof seq) {
        repair_abort_tcp(ops, r, tcp_fd);
        set_why(why, why_cap, "RECV queue sequence snapshot failed");
        return D2_REPAIR_ERR_SNAPSHOT;
    }
    r->rcv_nxt = seq;
    return D2_REPAIR_OK;
}

enum d2_repair_status d2_repair_queue(const d2_raw_ops_t *ops, d2_repair_t *r, int tcp_fd,
                                      const uint8_t *prefix, size_t prefix_len, char *why,
                                      size_t why_cap) {
    set_why(why, why_cap, "");
    if (!repair_valid(r) || !raw_ops_valid(ops) || tcp_fd < 0 || prefix == NULL) {
        set_why(why, why_cap, "invalid queue arguments");
        return D2_REPAIR_ERR_INVAL;
    }
    if (r->phase != D2_REPAIR_IN_REPAIR || prefix_len != r->queue_len) {
        set_why(why, why_cap, "queue called outside IN_REPAIR or wrong length");
        return D2_REPAIR_ERR_STATE;
    }
    int qsend = TCP_SEND_QUEUE;
    if (ops->setsockopt(tcp_fd, IPPROTO_TCP, TCP_REPAIR_QUEUE, &qsend,
                        (socklen_t)sizeof qsend) != 0) {
        repair_abort_tcp(ops, r, tcp_fd);
        set_why(why, why_cap, "SEND repair queue selection failed");
        return D2_REPAIR_ERR_QUEUE;
    }
    ssize_t wrote = ops->write(tcp_fd, prefix, prefix_len);
    if (wrote != (ssize_t)prefix_len) {
        repair_abort_tcp(ops, r, tcp_fd);
        set_why(why, why_cap, "repair prefix queue write incomplete or failed");
        return D2_REPAIR_ERR_QUEUE;
    }
    r->phase = D2_REPAIR_QUEUED;
    return D2_REPAIR_OK;
}

enum d2_repair_status d2_repair_exit(const d2_raw_ops_t *ops, d2_repair_t *r, int tcp_fd,
                                     char *why, size_t why_cap) {
    set_why(why, why_cap, "");
    if (!repair_valid(r) || !raw_ops_valid(ops) || tcp_fd < 0) {
        set_why(why, why_cap, "invalid exit arguments");
        return D2_REPAIR_ERR_INVAL;
    }
    if (r->phase != D2_REPAIR_QUEUED) {
        set_why(why, why_cap, "exit called before prefix was queued");
        return D2_REPAIR_ERR_STATE;
    }
    int off_no_wp = TCP_REPAIR_OFF_NO_WP;
    if (ops->setsockopt(tcp_fd, IPPROTO_TCP, TCP_REPAIR, &off_no_wp,
                        (socklen_t)sizeof off_no_wp) != 0) {
        /* Never fall back to ordinary TCP_REPAIR_OFF (window probe). */
        repair_abort_tcp(ops, r, tcp_fd);
        set_why(why, why_cap, "TCP_REPAIR_OFF_NO_WP exit rejected");
        return D2_REPAIR_ERR_NO_WP;
    }
    r->in_repair = false;
    r->no_wp_exited = true;
    r->phase = D2_REPAIR_EXITED;
    return D2_REPAIR_OK;
}

enum d2_repair_status d2_repair_abort(const d2_raw_ops_t *ops, d2_repair_t *r, int tcp_fd) {
    if (!repair_valid(r) || !raw_ops_valid(ops)) { return D2_REPAIR_ERR_INVAL; }
    if (r->phase == D2_REPAIR_IDLE) {
        /* Never release a held lease/changed sndbuf while the TCP fd may
         * still be open: an inconsistent IDLE is reported as STATE. */
        if (r->lease_active || r->sndbuf_changed || r->sndbuf_restore_failed) {
            return D2_REPAIR_ERR_STATE;
        }
        r->queue_len = 0;
        return D2_REPAIR_OK;
    }
    if (r->phase == D2_REPAIR_ABORTED) { return D2_REPAIR_OK; }
    if (r->phase == D2_REPAIR_SNDBUF_UNCONFIRMED) {
        /* Pre-commit restore was unconfirmed.  Closing the TCP fd releases the
         * kernel send buffer, which then permits releasing the lease; without
         * a closed fd/valid tcp_fd no release is allowed. */
        if (!r->tcp_closed && tcp_fd < 0) { return D2_REPAIR_ERR_STATE; }
        if (r->raw != NULL) { (void)d2_raw_sock_close(ops, r->raw); }
        repair_close_tcp_abortively(ops, r, tcp_fd);
        if (r->lease_active) {
            if (d2_lease_release(r->ledger, &r->lease)) { r->lease_active = false; }
        }
        r->sndbuf_changed = false;
        r->sndbuf_restore_failed = false;
        r->queue_len = 0;
        r->in_repair = false;
        r->phase = D2_REPAIR_ABORTED;
        return D2_REPAIR_OK;
    }
    /* Committed phases: never release while the TCP fd is still open. */
    if (!r->tcp_closed && tcp_fd < 0) { return D2_REPAIR_ERR_STATE; }
    repair_abort_tcp(ops, r, tcp_fd);
    return D2_REPAIR_OK;
}

void d2_raw_attempt_abort(const d2_raw_ops_t *ops, d2_repair_t *repair,
                          d2_raw_sock_t *raw, int tcp_fd) {
    if (ops == NULL) { return; }
    if (raw != NULL) { (void)d2_raw_sock_close(ops, raw); }
    if (repair != NULL && repair_valid(repair)) {
        (void)d2_repair_abort(ops, repair, tcp_fd);
    }
}

enum d2_repair_status d2_repair_restore_sendbuf(const d2_raw_ops_t *ops, d2_repair_t *r,
                                                int tcp_fd, bool *confirmed, char *why,
                                                size_t why_cap) {
    if (confirmed != NULL) { *confirmed = false; }
    set_why(why, why_cap, "");
    if (!repair_valid(r) || !raw_ops_valid(ops) || tcp_fd < 0 || confirmed == NULL) {
        set_why(why, why_cap, "invalid restore arguments");
        return D2_REPAIR_ERR_INVAL;
    }
    if (r->phase != D2_REPAIR_EXITED && r->phase != D2_REPAIR_SNDBUF_UNCONFIRMED) {
        set_why(why, why_cap, "restore requires EXITED or SNDBUF_UNCONFIRMED state");
        return D2_REPAIR_ERR_STATE;
    }
    bool precommit = r->phase == D2_REPAIR_SNDBUF_UNCONFIRMED;
    if (!r->sndbuf_changed) {
        *confirmed = true;
        r->sndbuf_restore_failed = false;
        if (precommit) {
            r->phase = D2_REPAIR_IDLE;
            r->queue_len = 0;
        }
        (void)d2_repair_lease_release(r);
        set_why(why, why_cap, "send buffer unchanged");
        return D2_REPAIR_OK;
    }
    int req = sndbuf_request_ceil(r->original_sndbuf);
    if (!set_sndbuf(ops, tcp_fd, req)) {
        r->sndbuf_restore_failed = true;
        set_why(why, why_cap, "SO_SNDBUF restore rejected");
        return D2_REPAIR_OK;
    }
    int readback = 0;
    if (!read_sndbuf(ops, tcp_fd, &readback) || readback != r->original_sndbuf) {
        r->sndbuf_restore_failed = true;
        set_why(why, why_cap, "SO_SNDBUF restore not confirmed");
        return D2_REPAIR_OK;
    }
    r->sndbuf_changed = false;
    r->sndbuf_restore_failed = false;
    if (precommit) {
        r->phase = D2_REPAIR_IDLE;
        r->queue_len = 0;
    }
    *confirmed = true;
    (void)d2_repair_lease_release(r);
    set_why(why, why_cap, "send buffer restored");
    return D2_REPAIR_OK;
}

/* ------------------------------------------------------------------------- */
/* Raw send scheduler                                                        */
/* ------------------------------------------------------------------------- */

static uint64_t sat_add_u64(uint64_t a, uint64_t b) {
    if (a > UINT64_MAX - b) { return UINT64_MAX; }
    return a + b;
}

static bool raw_transport_errno(int e) {
    switch (e) {
    case ECONNRESET:
    case EPIPE:
    case ETIMEDOUT:
    case ECONNABORTED:
    case ENOTCONN:
    case EHOSTUNREACH:
    case ENETUNREACH:
    case ENETDOWN:
    case EHOSTDOWN:
    case ECONNREFUSED:
        return true;
    default:
        return false;
    }
}

void d2_raw_sender_init(d2_raw_sender_t *s, uint64_t now_ms, uint64_t deadline_ms,
                        d2_raw_rng_fn rng, void *rng_ud) {
    if (s == NULL) { return; }
    memset(s, 0, sizeof *s);
    s->deadline_ms = deadline_ms;
    s->not_before_ms = now_ms;
    s->retry_at_ms = 0;
    s->backoff_ms = 0;
    s->md5_frame = UINT32_MAX;
    s->rng = rng;
    s->rng_ud = rng_ud;
}

enum d2_raw_send_status d2_raw_send_step(d2_raw_sender_t *s, const d2_raw_ops_t *ops,
                                         int raw_fd, const d2_raw_plan_t *plan,
                                         const d2_raw_tuple_t *tuple, const uint8_t *input,
                                         size_t input_len, const firc_d2_ir_t *ir,
                                         uint64_t now_ms, uint8_t *frame_buf,
                                         size_t frame_cap) {
    if (s == NULL || ops == NULL || ops->sendto == NULL || plan == NULL || tuple == NULL ||
        input == NULL || input_len == 0 || frame_buf == NULL || frame_cap < D2_RAW_FRAME_MAX ||
        raw_fd < 0) {
        return D2_RAW_SEND_INVAL;
    }
    if (plan->magic != D2_RAW_PLAN_MAGIC || plan->frame_count == 0 ||
        plan->frame_count > D2_STEPS_MAX || tuple->ttl == 0) {
        return D2_RAW_SEND_INVAL;
    }
    if (s->terminal_status != 0) { return (enum d2_raw_send_status)s->terminal_status; }
    s->frame_total = plan->frame_count;
    if (s->frame_idx >= plan->frame_count) { return D2_RAW_SEND_OK; }
    if (now_ms >= s->deadline_ms) {
        s->terminal_status = (int)D2_RAW_SEND_DEADLINE;
        return D2_RAW_SEND_DEADLINE;
    }
    if (s->rng == NULL && (plan->flags & D2_RAW_PLAN_FLAG_HAS_MD5) != 0) {
        return D2_RAW_SEND_INVAL;
    }

    uint64_t ready = s->not_before_ms > s->retry_at_ms ? s->not_before_ms : s->retry_at_ms;
    if (now_ms < ready) { return D2_RAW_SEND_WAIT; }

    uint32_t sent_this_pass = 0;
    while (sent_this_pass < D2_QUANTUM_FRAMES && s->frame_idx < plan->frame_count) {
        ready = s->not_before_ms > s->retry_at_ms ? s->not_before_ms : s->retry_at_ms;
        if (now_ms < ready) { return D2_RAW_SEND_WAIT; }
        uint32_t idx = s->frame_idx;
        const d2_raw_frame_t *f = &plan->frames[idx];
        bool md5 = (f->flags & D2_RAW_FRAME_FLAG_MD5) != 0;
        if (md5) {
            if (s->rng == NULL) { return D2_RAW_SEND_INVAL; }
            if (s->md5_frame != idx) {
                memset(s->md5, 0, sizeof s->md5);
                int rrc = s->rng(s->rng_ud, s->md5, (size_t)sizeof s->md5);
                s->md5_calls++;
                if (rrc != 0) {
                    s->last_errno = EIO;
                    s->terminal_status = (int)D2_RAW_SEND_LOCAL_ERROR;
                    return D2_RAW_SEND_LOCAL_ERROR;
                }
                s->md5_frame = idx;
            }
        }
        size_t flen = d2_raw_plan_frame(plan, idx, tuple, input, input_len, ir,
                                        md5 ? s->md5 : NULL, frame_buf, frame_cap);
        if (flen == 0) { return D2_RAW_SEND_INVAL; }

        struct sockaddr_in dst;
        memset(&dst, 0, sizeof dst);
        dst.sin_family = AF_INET;
        memcpy(&dst.sin_addr.s_addr, tuple->dst, 4u);
        dst.sin_port = htons(tuple->dport);
        ssize_t n = -1;
        unsigned eintr = 0;
        for (;;) {
            errno = 0;
            s->send_calls++;
            n = ops->sendto(raw_fd, frame_buf, flen, MSG_DONTWAIT,
                            (const struct sockaddr *)&dst, (socklen_t)sizeof dst);
            if (n >= 0) { break; }
            int e = errno;
            if (e == EINTR) {
                s->eintr_count++;
                if (eintr < D2_RAW_EINTR_RETRIES) {
                    eintr++;
                    continue;
                }
                s->last_errno = EINTR;
                s->terminal_status = (int)D2_RAW_SEND_LOCAL_ERROR;
                return D2_RAW_SEND_LOCAL_ERROR;
            }
            if (e == EAGAIN || e == EWOULDBLOCK || e == ENOBUFS) {
                uint32_t prev = s->backoff_ms;
                uint32_t next;
                if (prev == 0) {
                    next = D2_RAW_RETRY_MIN_MS;
                } else if (prev >= D2_RAW_RETRY_MAX_MS / 2u) {
                    next = D2_RAW_RETRY_MAX_MS;
                } else {
                    next = prev * 2u;
                }
                if (next > D2_RAW_RETRY_MAX_MS) { next = D2_RAW_RETRY_MAX_MS; }
                s->backoff_ms = next;
                s->retry_at_ms = sat_add_u64(now_ms, (uint64_t)next);
                s->retries++;
                if (e == ENOBUFS) {
                    s->enobufs_count++;
                } else {
                    s->eagain_count++;
                }
                return D2_RAW_SEND_WAIT;
            }
            s->last_errno = e;
            if (raw_transport_errno(e)) {
                s->terminal_status = (int)D2_RAW_SEND_TRANSPORT_ERROR;
                return D2_RAW_SEND_TRANSPORT_ERROR;
            }
            s->terminal_status = (int)D2_RAW_SEND_LOCAL_ERROR;
            return D2_RAW_SEND_LOCAL_ERROR;
        }
        if (n != (ssize_t)flen) {
            s->last_errno = EMSGSIZE;
            s->terminal_status = (int)D2_RAW_SEND_LOCAL_ERROR;
            return D2_RAW_SEND_LOCAL_ERROR;
        }
        s->frames_sent++;
        s->frame_idx++;
        s->backoff_ms = 0;
        s->retry_at_ms = 0;
        s->md5_frame = UINT32_MAX;
        sent_this_pass++;
        if (s->frame_idx < plan->frame_count) {
            s->not_before_ms = sat_add_u64(now_ms, (uint64_t)plan->frames[s->frame_idx].delay_ms);
        }
    }
    if (s->frame_idx >= plan->frame_count) { return D2_RAW_SEND_OK; }
    return D2_RAW_SEND_MORE;
}

int d2_raw_sender_next_ms(const d2_raw_sender_t *s, uint64_t now_ms, int *next_ms) {
    if (s == NULL || next_ms == NULL) { return D2_ERR_INVAL; }
    if (s->terminal_status != 0) {
        *next_ms = -2;
        return D2_OK;
    }
    if (s->frame_total != 0 && s->frame_idx >= s->frame_total) {
        *next_ms = -2;
        return D2_OK;
    }
    if (s->frame_total == 0) {
        *next_ms = 0;
        return D2_OK;
    }
    uint64_t ready = s->not_before_ms > s->retry_at_ms ? s->not_before_ms : s->retry_at_ms;
    uint64_t wake = ready < s->deadline_ms ? ready : s->deadline_ms;
    if (wake <= now_ms) {
        *next_ms = 0;
        return D2_OK;
    }
    uint64_t wait = wake - now_ms;
    if (wait > (uint64_t)INT_MAX) { wait = (uint64_t)INT_MAX; }
    *next_ms = (int)wait;
    return D2_OK;
}

const char *d2_raw_send_status_name(enum d2_raw_send_status s) {
    switch (s) {
    case D2_RAW_SEND_OK: return "ok";
    case D2_RAW_SEND_MORE: return "more";
    case D2_RAW_SEND_WAIT: return "wait";
    case D2_RAW_SEND_DEADLINE: return "deadline";
    case D2_RAW_SEND_LOCAL_ERROR: return "local_error";
    case D2_RAW_SEND_TRANSPORT_ERROR: return "transport_error";
    case D2_RAW_SEND_INVAL: return "invalid";
    default: return "unknown";
    }
}
