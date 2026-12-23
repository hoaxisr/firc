#include "dsyttl.h"

#include <errno.h>
#include <linux/filter.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define SYN_ACK 0x12

int dsyttl_wanted(const struct dsy_profile *p) {
    for (int i = 0; i < p->nstages; i++)
        if (p->stage[i].odd.min) return 1;
    return 0;
}

static int hops_of(uint8_t in) {
    if (in > 223) return 255 - in;
    if (in > 96 && in <= 128) return 128 - in;
    if (in > 32 && in <= 64) return 64 - in;
    return -1;
}

uint8_t dsyttl_auto(uint8_t in, const struct dsy_odd *o) {
    int hops = hops_of(in), ttl = hops + o->delta;
    if (hops < 0) return 0;
    if (ttl < o->min) ttl = o->min;
    if (ttl > o->max) ttl = o->max;
    return (o->delta < 0) == (ttl < hops) ? (uint8_t)ttl : 0;
}

static int is_decoy(const struct dsy_plan *plan, const struct dsy_pkt *k, const struct dsy_hello *h) {
    return k->off > h->end || k->len > h->end - k->off || memcmp(plan->buf + k->data, h->b + k->off, k->len) != 0;
}

int dsyttl_settle(struct dsy_plan *plan, const struct dsy_hello *h, uint8_t in) {
    int unknown = 0;
    for (int i = 0; i < plan->n; i++) {
        const struct dsy_pkt *k = &plan->pkt[i];
        struct dsy_odd *o = &plan->pkt[i].odd;
        uint8_t ttl = o->min ? dsyttl_auto(in, o) : 0;
        if (ttl) {
            o->ttl = ttl;
        } else if (o->min) {
            o->min = 0;
            unknown = 1;
            if (dsy_pkt_bare(k) && is_decoy(plan, k, h)) return -1;
        }
    }
    return unknown;
}

int dsyttl_open(int (*prepare)(int fd), const uint8_t addr[4], uint16_t port) {
    struct sock_filter f[] = {
        BPF_STMT(BPF_LDX | BPF_B | BPF_MSH, 0),
        BPF_STMT(BPF_LD | BPF_H | BPF_IND, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, port, 0, 4),
        BPF_STMT(BPF_LD | BPF_B | BPF_IND, 13),
        BPF_STMT(BPF_ALU | BPF_AND | BPF_K, SYN_ACK),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYN_ACK, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, 128),
        BPF_STMT(BPF_RET | BPF_K, 0),
    };
    struct sock_fprog prog = {sizeof f / sizeof *f, f};
    struct sockaddr_in peer = {.sin_family = AF_INET};
    int fd = socket(AF_INET, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, IPPROTO_TCP);
    if (fd < 0) return -1;
    memcpy(&peer.sin_addr, addr, 4);
    if (prepare(fd) || setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof prog) ||
        connect(fd, (const struct sockaddr *)&peer, sizeof peer)) {
        int e = errno;
        close(fd);
        errno = e;
        return -1;
    }
    return fd;
}

static uint32_t clock_in(const uint8_t *o, size_t n) {
    for (size_t i = 0; i < n && o[i];) {
        if (o[i] == 1) {
            i++;
            continue;
        }
        if (i + 1 >= n || o[i + 1] < 2 || o[i + 1] > n - i) return 0;
        if (o[i] == 8 && o[i + 1] == 10)
            return (uint32_t)o[i + 2] << 24 | (uint32_t)o[i + 3] << 16 | (uint32_t)o[i + 4] << 8 | o[i + 5];
        i += o[i + 1];
    }
    return 0;
}

void dsyttl_read(int raw, int fd, struct dsy_dialed *out) {
    struct sockaddr_in us = {0}, peer = {0};
    socklen_t l = sizeof us, pl = sizeof peer;
    uint8_t b[128];
    ssize_t n;
    out->ttl = 0;
    out->tsecr = 0;
    if (raw < 0) return;
    if (getsockname(fd, (struct sockaddr *)&us, &l) || getpeername(fd, (struct sockaddr *)&peer, &pl)) us.sin_port = 0;
    while (us.sin_port && !out->ttl && (n = recv(raw, b, sizeof b, 0)) > 0) {
        size_t ip = (size_t)(b[0] & 15) * 4, end;
        if (n < 20 || (size_t)n < ip + 20 || memcmp(b + 12, &peer.sin_addr, 4) || memcmp(b + ip, &peer.sin_port, 2) ||
            memcmp(b + ip + 2, &us.sin_port, 2) || (b[ip + 13] & SYN_ACK) != SYN_ACK)
            continue;
        end = ip + (size_t)(b[ip + 12] >> 4) * 4;
        if (end > (size_t)n) end = (size_t)n;
        out->ttl = b[8];
        out->tsecr = end > ip + 20 ? clock_in(b + ip + 20, end - ip - 20) : 0;
    }
    close(raw);
}
