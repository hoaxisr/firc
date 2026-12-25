#include <stdlib.h>
#include <string.h>

#include "oooq.h"

#define OOO_ALL (4u * 1024 * 1024)
#define OOO_SEGS 2048u
#define OOO_COST 64u

struct seg {
    struct seg *next;
    uint32_t seq;
    uint32_t n;
    int fin;
    unsigned char d[];
};

struct oooq {
    struct seg *head;
    struct seg *tail;
    uint32_t count;
    uint32_t newest;
    uint32_t at;
    int64_t since;
    int timed;
};

static __thread uint32_t total;

static void release(struct oooq *q, struct seg *s) {
    q->count--;
    total -= s->n + OOO_COST;
    free(s);
}

static void evict_tail(struct oooq *q) {
    struct seg *t = q->tail, *p = NULL, *s;
    for (s = q->head; s != t; s = s->next) p = s;
    if (p) p->next = NULL; else q->head = NULL;
    q->tail = p;
    release(q, t);
}

static int ins(struct oooq *q, struct seg **link, uint32_t seq, const unsigned char *d, uint32_t n, int fin) {
    struct seg *s, *t;
    uint32_t cost = n + OOO_COST;
    if (q->count >= OOO_SEGS || total + cost > OOO_ALL) {
        uint32_t b = 0, c = 0;
        for (t = *link; t; t = t->next)
            if ((int32_t)(t->seq - seq) > 0) {
                b += t->n + OOO_COST;
                c++;
            }
        if (total - b + cost > OOO_ALL || q->count - c >= OOO_SEGS) return 0;
    }
    s = malloc(sizeof *s + n);
    if (!s) return 0;
    while (q->count >= OOO_SEGS || total + cost > OOO_ALL) evict_tail(q);
    s->seq = seq;
    s->n = n;
    s->fin = fin;
    if (n) memcpy(s->d, d, n);
    s->next = *link;
    *link = s;
    if (!s->next) q->tail = s;
    q->count++;
    total += cost;
    if (n) q->newest = seq;
    return 1;
}

int oooq_put(struct oooq **q, uint32_t exp, uint32_t seq, const unsigned char *d, uint32_t n, int fin) {
    uint32_t end = seq + n, cur = (int32_t)(seq - exp) < 0 ? exp : seq;
    int32_t span = (int32_t)(end - exp);
    int finset = 0, held = n && (int32_t)(seq - exp) >= 0;
    struct oooq *h;
    struct seg **link, *s;
    if (span < 0 || (uint32_t)span > OOO_CONN || (span == 0 && !fin)) return 0;
    h = *q;
    if (!h) {
        h = calloc(1, sizeof *h);
        if (!h) return 0;
        *q = h;
    }
    link = &h->head;
    if (h->tail && (int32_t)(cur - (h->tail->seq + h->tail->n)) >= 0) link = &h->tail->next;
    while ((int32_t)(end - cur) > 0) {
        s = *link;
        if (!s || (int32_t)(s->seq - cur) > 0) {
            uint32_t pe = (s && (int32_t)(s->seq - end) < 0) ? s->seq : end;
            held = 0;
            if (!ins(h, link, cur, d + (cur - seq), pe - cur, fin && pe == end)) goto out;
            finset = fin && pe == end;
            cur = pe;
            link = &(*link)->next;
        } else {
            if ((int32_t)(s->seq + s->n - cur) > 0) cur = s->seq + s->n;
            link = &s->next;
        }
    }
    if (fin && !finset) {
        if (h->tail && h->tail->seq + h->tail->n == end) {
            h->tail->fin = 1;
        } else {
            link = &h->head;
            for (; (s = *link) && (int32_t)(s->seq - end) < 0; link = &s->next) {
                if ((int32_t)(s->seq + s->n - end) > 0) goto out;
                if (s->seq + s->n == end) {
                    s->fin = 1;
                    goto out;
                }
            }
            if (s && s->seq == end && !s->n) goto out;
            ins(h, link, end, NULL, 0, 1);
        }
    }
out:
    if (held) h->newest = seq;
    if (!h->head) {
        free(h);
        *q = NULL;
    }
    return held;
}

int oooq_next(const struct oooq *q, uint32_t exp, const unsigned char **d, uint32_t *n, int *fin) {
    const struct seg *s;
    if (!q) return 0;
    for (s = q->head; s; s = s->next) {
        int32_t rem = (int32_t)(s->seq + s->n - exp);
        uint32_t skip;
        if (rem < 0 || (rem == 0 && !s->fin)) continue;
        if ((int32_t)(s->seq - exp) > 0) return 0;
        skip = exp - s->seq;
        *d = s->d + skip;
        *n = s->n - skip;
        *fin = s->fin;
        return 1;
    }
    return 0;
}

void oooq_drop_to(struct oooq **q, uint32_t exp) {
    struct oooq *h = *q;
    struct seg *s;
    if (!h) return;
    while ((s = h->head)) {
        int32_t rem = (int32_t)(s->seq + s->n - exp);
        if (rem > 0 || (rem == 0 && s->fin)) break;
        h->head = s->next;
        release(h, s);
    }
    if (!h->head) {
        free(h);
        *q = NULL;
    }
}

void oooq_free(struct oooq **q) {
    struct oooq *h = *q;
    struct seg *s;
    if (!h) return;
    while ((s = h->head)) {
        h->head = s->next;
        release(h, s);
    }
    free(h);
    *q = NULL;
}

static unsigned char *put32(unsigned char *p, uint32_t v) {
    *p++ = (unsigned char)(v >> 24);
    *p++ = (unsigned char)(v >> 16);
    *p++ = (unsigned char)(v >> 8);
    *p++ = (unsigned char)v;
    return p;
}

size_t oooq_sack(const struct oooq *q, const uint32_t dup[2], unsigned char out[36]) {
    struct { uint32_t l, r; } a[4], nb = {0, 0};
    uint32_t l = 0, r = 0;
    int open = 0, m = 0, hn = 0, k = 0, i;
    const struct seg *s;
    unsigned char *p = out + 4;
    if (dup) {
        p = put32(put32(p, dup[0]), dup[1]);
        k++;
    }
    for (s = q ? q->head : NULL;; s = s->next) {
        if (s && !s->n) continue;
        if (s && open && s->seq == r) {
            r += s->n;
            continue;
        }
        if (open) {
            if ((int32_t)(q->newest - l) >= 0 && (int32_t)(r - q->newest) > 0) {
                nb.l = l;
                nb.r = r;
                hn = 1;
            } else if (m < 4) {
                a[m].l = l;
                a[m++].r = r;
            }
        }
        if (!s) break;
        l = s->seq;
        r = l + s->n;
        open = 1;
    }
    if (hn) {
        p = put32(put32(p, nb.l), nb.r);
        k++;
    }
    for (i = 0; i < m && k < 4; i++, k++) p = put32(put32(p, a[i].l), a[i].r);
    if (!k) return 0;
    out[0] = 1;
    out[1] = 1;
    out[2] = 5;
    out[3] = (unsigned char)(2 + 8 * k);
    return (size_t)(p - out);
}

int oooq_stuck(struct oooq *q, uint32_t exp, int64_t now_s) {
    if (!q) return 0;
    if (!q->timed || q->at != exp) {
        q->timed = 1;
        q->at = exp;
        q->since = now_s;
    }
    return now_s - q->since >= 5;
}

uint32_t oooq_total(void) {
    return total;
}
