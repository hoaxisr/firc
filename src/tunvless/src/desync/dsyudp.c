#define _GNU_SOURCE
#include "dsyudp.h"

#include <errno.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "../lib/osrand.h"
#include "dsyblob.h"
#include "dsyplan.h"

#ifndef IP_NODEFRAG
#define IP_NODEFRAG 22
#endif

struct udp_work {
    struct dsy_qplan *out;
    size_t used, frames, bytes;
    size_t fill_at[DSY_STAGES], fill_n[DSY_STAGES];
    int sock_ttl, of;
};

static int push(struct udp_work *w, const struct dsy_stage *s, const uint8_t *p, size_t n, enum dsy_qreal real) {
    struct dsy_qplan *out = w->out;
    struct dsy_qdgram d = {.p = p, .n = n, .rep = 1, .ttl = (uint8_t)w->sock_ttl, .of = (uint8_t)w->of, .real = real};
    if (s) {
        d.rep = s->repeats;
        if (s->odd.ttl) d.ttl = s->odd.ttl;
        if (s->frag && s->frag < 8 + n) {
            d.frag = s->frag;
            d.disorder = s->frag_disorder;
        }
    }
    w->frames += (size_t)d.rep << (d.frag != 0);
    w->bytes += (size_t)d.rep * n;
    if (out->nd == DSYQ_DGRAMS_MAX || w->frames > DSY_FRAMES_MAX || w->bytes > DSY_BYTES_MAX) return -1;
    out->d[out->nd++] = d;
    return 0;
}

static int read_blob(struct udp_work *w, const char *name, const char *sni, uint8_t mods, size_t *n) {
    int r = dsy_blob(NULL, name, sni, mods, w->out->store + w->used, sizeof w->out->store - w->used, n);
    return r == DSY_BLOB_ROOM ? DSY_UDP_NOROOM : r || !*n ? -1 : 0;
}

static int grow(struct udp_work *w, const struct dsy_stage *s, int at, const uint8_t **cur, size_t *n) {
    size_t more = (size_t)s->grow;
    uint8_t *store = w->out->store, *to;
    if (s->fill[0] && !w->fill_n[at]) {
        int r = read_blob(w, s->fill, s->fill_sni, s->fill_mods, &w->fill_n[at]);
        if (r) return r;
        w->fill_at[at] = w->used;
        w->used += w->fill_n[at];
    }
    if (sizeof w->out->store - w->used < *n + more) return DSY_UDP_NOROOM;
    to = store + w->used;
    memcpy(to, *cur, *n);
    for (size_t i = 0; i < more; i++) to[*n + i] = w->fill_n[at] ? store[w->fill_at[at] + (s->skip + i) % w->fill_n[at]] : 0;
    w->used += *n + more;
    *cur = to;
    *n += more;
    return 0;
}

static int resize(struct udp_work *w, const struct dsy_stage *s, int at, size_t cap, const uint8_t **cur, size_t *n, enum dsy_qreal *real) {
    if (*n < s->min || (s->max && *n > s->max)) return 0;
    if (s->grow > 0) return *n + (size_t)s->grow > cap ? 0 : grow(w, s, at, cur, n);
    if (!s->grow || *n <= (size_t)-s->grow) return 0;
    *n -= (size_t)-s->grow;
    *real = DSYQ_CUT;
    return 0;
}

static uint32_t position(char mode, int datagram, uint32_t bytes) {
    return mode == 'b' ? bytes : mode == 'n' || mode == 'd' ? (uint32_t)datagram + 1 : 0;
}

int dsy_udp_in_range(const struct dsy_range *r, int datagram, uint32_t low, uint32_t high) {
    if (r->from == 'x' || r->to == 'x') return 0;
    if (r->from != 'a' && position(r->from, datagram, high) < r->first) return 0;
    return r->to == 'a' || (uint64_t)position(r->to, datagram, low) + r->below <= r->last;
}

static int fake(struct udp_work *w, const struct dsy_stage *s, size_t cap) {
    size_t len;
    int r = read_blob(w, s->blob, s->sni, s->mods, &len);
    if (!r) r = len > cap || push(w, s, w->out->store + w->used, len, DSYQ_FAKE) ? -1 : 0;
    if (!r) w->used += len;
    return r;
}

int dsy_udp_plan(const struct dsy_profile *p, const uint8_t *const *held, const size_t *held_n, int nheld, int sock_ttl, int mtu,
                 struct dsy_qplan *out) {
    struct udp_work w = {.out = out, .sock_ttl = sock_ttl};
    size_t cap = mtu > 28 ? (size_t)mtu - 28 : 0;
    uint32_t bytes = 0;
    out->nd = 0;
    if (nheld < 1 || nheld > DSYQ_HELD_MAX) return -1;
    for (int j = 0; j < nheld; j++) {
        const uint8_t *cur = held[j];
        size_t n = held_n[j];
        enum dsy_qreal real = DSYQ_WHOLE;
        int dropped = 0, bad = 0;
        w.of = j;
        w.frames = w.bytes = 0;
        bytes += (uint32_t)n;
        for (int i = 0; i < p->nstages && !bad; i++) {
            const struct dsy_stage *s = &p->stage[i];
            if (s->out.from && !dsy_udp_in_range(&s->out, j, bytes, bytes)) continue;
            switch (s->kind) {
            case DSY_FAKE:
                if (!j) bad = fake(&w, s, cap);
                break;
            case DSY_UDPLEN: bad = resize(&w, s, i, cap, &cur, &n, &real); break;
            case DSY_SEND: bad = push(&w, s, cur, n, real); break;
            case DSY_DROP: dropped = 1; break;
            default: break;
            }
        }
        if (!bad && !dropped) bad = push(&w, NULL, cur, n, real);
        if (bad) {
            out->nd = 0;
            return bad;
        }
    }
    return 0;
}

static uint32_t sum16(uint32_t sum, const uint8_t *p, size_t n) {
    for (size_t i = 0; i + 1 < n; i += 2) sum += (uint32_t)p[i] << 8 | p[i + 1];
    return n & 1 ? sum + ((uint32_t)p[n - 1] << 8) : sum;
}

static uint16_t fold(uint32_t sum) {
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return (uint16_t)~sum;
}

static void wr16(uint8_t *p, size_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

size_t dsy_udp_fragment(const struct dsy_qdgram *d, int second, uint32_t saddr, uint32_t daddr, uint16_t sport, uint16_t dport,
                        uint16_t id, uint8_t *out) {
    size_t udp = 8 + d->n, from = second ? d->frag : 0, len = second ? udp - d->frag : d->frag;
    uint8_t head[8], pseudo[12] = {0};
    memcpy(head, &sport, 2);
    memcpy(head + 2, &dport, 2);
    wr16(head + 4, udp);
    wr16(head + 6, 0);
    memcpy(pseudo, &saddr, 4);
    memcpy(pseudo + 4, &daddr, 4);
    pseudo[9] = IPPROTO_UDP;
    wr16(pseudo + 10, udp);
    uint16_t check = fold(sum16(sum16(sum16(0, pseudo, sizeof pseudo), head, sizeof head), d->p, d->n));
    wr16(head + 6, check ? check : 0xffff);
    memset(out, 0, 20);
    out[0] = 0x45;
    wr16(out + 2, 20 + len);
    wr16(out + 4, id);
    wr16(out + 6, second ? d->frag / 8u : 0x2000u);
    out[8] = d->ttl;
    out[9] = IPPROTO_UDP;
    memcpy(out + 12, &saddr, 4);
    memcpy(out + 16, &daddr, 4);
    wr16(out + 10, fold(sum16(0, out, 20)));
    if (second) {
        memcpy(out + 20, d->p + (from - 8), len);
    } else {
        memcpy(out + 20, head, 8);
        memcpy(out + 28, d->p, len - 8);
    }
    return 20 + len;
}

static int raw_open(uint32_t mark) {
    int one = 1, fd = socket(AF_INET, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, IPPROTO_RAW);
    if (fd < 0) return -1;
    if ((mark && setsockopt(fd, SOL_SOCKET, SO_MARK, &mark, sizeof mark) < 0) ||
        setsockopt(fd, IPPROTO_IP, IP_NODEFRAG, &one, sizeof one) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int send_fragments(int fd, int raw, const struct dsy_qdgram *d) {
    struct sockaddr_in from, to;
    socklen_t a = sizeof from, b = sizeof to;
    uint8_t frame[20 + 8 + DSY_UDP_MSS];
    uint16_t id = 0;
    if (d->n > DSY_UDP_MSS || getsockname(fd, (struct sockaddr *)&from, &a) != 0 || getpeername(fd, (struct sockaddr *)&to, &b) != 0 ||
        os_rand_seed((unsigned char *)&id, sizeof id) != 0)
        return -1;
    if (!id) id = 1;
    for (int k = 0; k < 2; k++) {
        size_t n = dsy_udp_fragment(d, k != d->disorder, from.sin_addr.s_addr, to.sin_addr.s_addr, from.sin_port, to.sin_port, id, frame);
        for (int r = 0; r < d->rep; r++)
            if (sendto(raw, frame, n, MSG_NOSIGNAL, (const struct sockaddr *)&to, sizeof to) != (ssize_t)n) return -1;
    }
    return 0;
}

static int set_ttl(int fd, int ttl) { return setsockopt(fd, IPPROTO_IP, IP_TTL, &ttl, sizeof ttl); }

int dsy_udp_send(int fd, uint32_t mark, const struct dsy_qplan *plan, int sock_ttl) {
    int cur = sock_ttl, err = 0, raw = -1;
    for (int i = 0; i < plan->nd && !err; i++) {
        const struct dsy_qdgram *d = &plan->d[i];
        if (d->frag) {
            if (raw < 0) raw = raw_open(mark);
            err = raw < 0 || send_fragments(fd, raw, d);
            continue;
        }
        if (d->ttl != cur) {
            err = set_ttl(fd, d->ttl) != 0;
            if (err) break;
            cur = d->ttl;
        }
        for (int r = 0; r < d->rep && !err; r++) err = send(fd, d->p, d->n, MSG_NOSIGNAL) != (ssize_t)d->n;
    }
    if (raw >= 0) close(raw);
    if (cur != sock_ttl && set_ttl(fd, sock_ttl) != 0) return -2;
    return err ? -1 : 0;
}
