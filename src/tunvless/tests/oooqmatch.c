#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "../src/tunnel/oooq.h"

static int fails;
static volatile int fail_in = -1;

void *__real_malloc(size_t);
void *__real_calloc(size_t, size_t);

void *__wrap_malloc(size_t n) {
    if (fail_in == 0) return NULL;
    if (fail_in > 0) fail_in--;
    return __real_malloc(n);
}

void *__wrap_calloc(size_t a, size_t b) {
    if (fail_in == 0) return NULL;
    if (fail_in > 0) fail_in--;
    return __real_calloc(a, b);
}

static void check(int ok, const char *what) {
    printf("%-62s %s\n", what, ok ? "ok" : "FAIL");
    if (!ok) fails++;
}

static unsigned char pat(uint32_t seq) {
    return (unsigned char)(seq % 251u);
}

static unsigned char *mk(uint32_t seq, uint32_t n) {
    unsigned char *b = malloc(n ? n : 1);
    for (uint32_t i = 0; i < n; i++) b[i] = pat(seq + i);
    return b;
}

static int put(struct oooq **q, uint32_t exp, uint32_t seq, uint32_t n, int fin) {
    int armed = fail_in;
    unsigned char *b;
    int r;
    fail_in = -1;
    b = mk(seq, n);
    fail_in = armed;
    r = oooq_put(q, exp, seq, b, n, fin);
    fail_in = -1;
    free(b);
    return r;
}

static int piece_ok(const struct oooq *q, uint32_t exp, uint32_t want, int fin) {
    const unsigned char *d = NULL;
    uint32_t n = 0;
    int f = -1;
    if (!oooq_next(q, exp, &d, &n, &f) || n != want || f != fin) return 0;
    for (uint32_t i = 0; i < n; i++)
        if (d[i] != pat(exp + i)) return 0;
    return 1;
}

static int gather(struct oooq **q, uint32_t exp, uint32_t want, int *fin) {
    uint32_t got = 0;
    const unsigned char *d;
    uint32_t n;
    int f;
    *fin = 0;
    while (oooq_next(*q, exp, &d, &n, &f)) {
        for (uint32_t i = 0; i < n; i++)
            if (d[i] != pat(exp + i)) return -1;
        got += n;
        exp += n;
        if (f) *fin = 1;
        oooq_drop_to(q, exp);
        if (!n) break;
    }
    return got == want ? 0 : -2;
}

static void t_gap_then_fill(void) {
    struct oooq *q = NULL;
    const unsigned char *d;
    uint32_t n;
    int f;
    put(&q, 1000, 1100, 100, 0);
    put(&q, 1000, 1300, 100, 0);
    check(!oooq_next(q, 1000, &d, &n, &f), "gap: nothing at the hole");
    check(piece_ok(q, 1100, 100, 0), "gap: first piece at 1100");
    oooq_drop_to(&q, 1200);
    check(!oooq_next(q, 1200, &d, &n, &f), "gap: nothing at 1200 after drop");
    check(piece_ok(q, 1300, 100, 0), "gap: second piece at 1300");
    oooq_drop_to(&q, 1400);
    check(q == NULL && oooq_total() == 0, "gap: emptied queue is freed and accounted");
}

static void t_overlaps(void) {
    struct oooq *q = NULL;
    int fin;
    put(&q, 1000, 1200, 100, 0);
    put(&q, 1000, 1100, 300, 0);
    check(gather(&q, 1100, 300, &fin) == 0, "overlap: 300 bytes exactly once in order");
    check(q == NULL && oooq_total() == 0, "overlap: nothing left");
    put(&q, 1000, 1200, 100, 0);
    put(&q, 1000, 1400, 100, 0);
    put(&q, 1000, 1100, 500, 0);
    check(gather(&q, 1100, 500, &fin) == 0, "overlap: one segment fills three gaps");
    put(&q, 1000, 1100, 100, 0);
    uint32_t t = oooq_total();
    put(&q, 1000, 1120, 30, 0);
    put(&q, 1000, 1100, 100, 0);
    check(oooq_total() == t && t == 164, "overlap: repeat inside stored data stores nothing");
    put(&q, 1000, 1050, 100, 0);
    check(gather(&q, 1100, 100, &fin) == 0 && oooq_total() == 0, "overlap: trimmed front of a segment before exp");
    oooq_free(&q);
}

static void t_mid_piece(void) {
    struct oooq *q = NULL;
    put(&q, 1000, 1100, 100, 0);
    check(piece_ok(q, 1150, 50, 0), "mid: 50 bytes from the middle");
    oooq_free(&q);
}

static void t_fin(void) {
    struct oooq *q = NULL;
    put(&q, 1000, 1200, 100, 1);
    put(&q, 1000, 1100, 100, 0);
    check(piece_ok(q, 1100, 100, 0), "fin: not on the first piece");
    check(piece_ok(q, 1200, 100, 1), "fin: on the piece ending at 1300");
    oooq_free(&q);
    put(&q, 1000, 1100, 100, 0);
    put(&q, 1000, 1100, 100, 1);
    check(piece_ok(q, 1100, 100, 1), "fin: repeat of a stored segment adds the fin");
    oooq_free(&q);
    put(&q, 1000, 1100, 100, 0);
    put(&q, 1000, 1200, 0, 1);
    oooq_drop_to(&q, 1200);
    check(piece_ok(q, 1200, 0, 1), "fin: bare fin after stored data survives drop to it");
    oooq_free(&q);
}

static void t_fin_bare(void) {
    struct oooq *q = NULL;
    const unsigned char *d;
    uint32_t n = 7;
    int f = 0;
    put(&q, 1000, 1500, 0, 1);
    check(oooq_next(q, 1500, &d, &n, &f) && n == 0 && f == 1, "fin bare: reported with no data");
    check(!oooq_next(q, 1000, &d, &n, &f), "fin bare: not at the hole before it");
    oooq_free(&q);
    put(&q, 1000, 1500, 0, 0);
    check(q == NULL, "fin bare: no fin and no data stores nothing");
}

static void t_wrap(void) {
    struct oooq *q = NULL;
    const unsigned char *d;
    uint32_t n;
    int f, fin;
    put(&q, 0xFFFFFF00u, 0xFFFFFF80u, 0x100, 0);
    put(&q, 0xFFFFFF00u, 0x100u, 0x100, 0);
    check(!oooq_next(q, 0xFFFFFF00u, &d, &n, &f), "wrap: hole before the crossing segment");
    check(piece_ok(q, 0xFFFFFF80u, 0x100, 0), "wrap: segment crossing zero");
    oooq_drop_to(&q, 0x80u);
    check(!oooq_next(q, 0x80u, &d, &n, &f), "wrap: hole after zero");
    check(piece_ok(q, 0x100u, 0x100, 0), "wrap: segment after zero");
    oooq_free(&q);
    put(&q, 0xFFFFFF00u, 0xFFFFFF80u, 0x100, 0);
    put(&q, 0xFFFFFF00u, 0x100u, 0x100, 0);
    put(&q, 0xFFFFFF00u, 0xFFFFFF40u, 0x240, 0);
    check(gather(&q, 0xFFFFFF40u, 0x2C0, &fin) == 0, "wrap: one segment fills gaps across zero");
    check(oooq_total() == 0, "wrap: accounting back to zero");
    put(&q, 0xFFFFFF00u, 0xFFFFFF80u, 0x100, 0);
    put(&q, 0xFFFFFF00u, 0xFFFFFF00u, 0x80, 0);
    check(gather(&q, 0xFFFFFF00u, 0x180, &fin) == 0, "wrap: fill ahead of a segment that crosses zero");
}

static void t_bounds(void) {
    struct oooq *q = NULL, *qs[5] = {0};
    unsigned char *big = mk(1100, OOO_CONN);
    uint32_t farthest0 = 1000 + 100 + 1000 * 1047, k, i, s;
    const unsigned char *d;
    uint32_t n;
    int f;
    oooq_put(&q, 1000, 1100, big, OOO_CONN - 100, 0);
    check(q != NULL && oooq_total() == OOO_CONN - 100 + 64, "bounds: segment ending exactly OOO_CONN past exp is stored");
    oooq_free(&q);
    oooq_put(&q, 1000, 1100, big, OOO_CONN - 99, 0);
    check(q == NULL && oooq_total() == 0, "bounds: one byte further is refused");
    free(big);
    for (i = 0; i < 2100; i++) put(&q, 1000, 1001 + 2 * i, 1, 0);
    check(oooq_total() == 2048u * 65u, "bounds: 2048 segments and no more");
    put(&q, 1000, 1002, 1, 0);
    check(oooq_total() == 2048u * 65u && !oooq_next(q, 1000, &d, &n, &f), "bounds: nearer segment replaces the farthest at the count limit");
    oooq_drop_to(&q, 1002);
    check(piece_ok(q, 1002, 1, 0), "bounds: the nearer segment is there");
    oooq_drop_to(&q, 1001 + 2 * 2047);
    check(q == NULL, "bounds: the farthest was evicted");
    for (s = 0; s < 5; s++) {
        uint32_t exp = 1000 + s * 0x1000000u;
        for (k = 0; k < 1100; k++) {
            put(&qs[s], exp, exp + 100 + 1000 * k, 1000, 0);
        }
    }
    check(oooq_total() <= 4u * 1024 * 1024 && oooq_total() > 4u * 1024 * 1024 - 2000, "bounds: thread total stays within 4 MiB and is used");
    check(qs[4] == NULL, "bounds: a queue that gets nothing is not allocated");
    {
        uint32_t before = oooq_total();
        put(&qs[0], 1000, 1010, 1, 0);
        check(oooq_total() == before - 1064 + 65, "bounds: front segment evicts the connection's farthest");
        check(piece_ok(qs[0], 1010, 1, 0), "bounds: front segment is stored");
        put(&qs[0], 1000, farthest0 + 5, 1, 0);
        check(oooq_total() == before - 1064 + 65 + 65, "bounds: append after an eviction lands behind the new tail");
        oooq_drop_to(&qs[0], farthest0 + 5);
        check(piece_ok(qs[0], farthest0 + 5, 1, 0), "bounds: the appended segment is linked");
    }
    for (s = 0; s < 5; s++) oooq_free(&qs[s]);
    check(oooq_total() == 0, "bounds: freeing all returns the total to 0");
}

static void t_sack(void) {
    struct oooq *q = NULL;
    unsigned char o[36];
    static const unsigned char three[] = {1, 1, 5, 26,
        0, 0, 5, 20, 0, 0, 5, 120,
        0, 0, 4, 76, 0, 0, 4, 176,
        0, 0, 5, 220, 0, 0, 6, 64};
    static const unsigned char adj[] = {1, 1, 5, 10, 0, 0, 4, 76, 0, 0, 5, 20};
    size_t sz;
    check(oooq_sack(NULL, NULL, o) == 0, "sack: empty queue gives nothing");
    put(&q, 1000, 1100, 100, 0);
    put(&q, 1000, 1500, 100, 0);
    put(&q, 1000, 1300, 100, 0);
    sz = oooq_sack(q, NULL, o);
    check(sz == sizeof three && memcmp(o, three, sz) == 0, "sack: newest block first, then the rest by sequence");
    oooq_free(&q);
    for (uint32_t i = 0; i < 6; i++) put(&q, 1000, 1100 + 200 * i, 100, 0);
    sz = oooq_sack(q, NULL, o);
    check(sz == 36 && o[3] == 34, "sack: six runs give four blocks");
    check(o[4] == 0 && o[5] == 0 && o[6] == 8 && o[7] == 0x34 && o[11] == 0x98, "sack: the newest of six is the first block");
    check(o[12] == 0 && o[14] == 4 && o[15] == 76 && o[20] == 0 && o[22] == 5 && o[23] == 20, "sack: the others follow by sequence");
    oooq_free(&q);
    put(&q, 1000, 1100, 100, 0);
    put(&q, 1000, 1200, 100, 0);
    sz = oooq_sack(q, NULL, o);
    check(sz == 12 && memcmp(o, adj, sz) == 0, "sack: adjacent segments are one block");
    put(&q, 1000, 1150, 50, 0);
    sz = oooq_sack(q, NULL, o);
    check(sz == 12 && memcmp(o, adj, sz) == 0, "sack: a repeat in the only block changes nothing");
    oooq_free(&q);
    put(&q, 1000, 1300, 0, 1);
    check(oooq_sack(q, NULL, o) == 0, "sack: a bare fin is no block");
    oooq_free(&q);
    for (uint32_t i = 0; i < 5; i++) put(&q, 1000, 1100 + 200 * i, 100, 0);
    put(&q, 1000, 2100, 0, 1);
    sz = oooq_sack(q, NULL, o);
    check(sz == 36 && o[4] == 0 && o[6] == 7 && o[7] == 0x6C && o[10] == 7 && o[11] == 0xD0, "sack: a bare fin does not take the newest place");
    oooq_free(&q);
}

static void t_dsack(void) {
    struct oooq *q = NULL;
    unsigned char o[36];
    static const uint32_t raw[2] = {0x01020304u, 0x0102FEFFu}, old[2] = {800, 900}, in[2] = {1520, 1560};
    static const unsigned char alone[] = {1, 1, 5, 10, 1, 2, 3, 4, 1, 2, 0xFE, 0xFF};
    static const unsigned char below[] = {1, 1, 5, 26,
        0, 0, 3, 32, 0, 0, 3, 132,
        0, 0, 5, 220, 0, 0, 6, 64,
        0, 0, 5, 20, 0, 0, 5, 120};
    static const unsigned char inside[] = {1, 1, 5, 34,
        0, 0, 5, 240, 0, 0, 6, 24,
        0, 0, 5, 220, 0, 0, 6, 64,
        0, 0, 4, 76, 0, 0, 4, 176,
        0, 0, 5, 20, 0, 0, 5, 120};
    static const unsigned char after[] = {1, 1, 5, 34,
        0, 0, 5, 220, 0, 0, 6, 64,
        0, 0, 4, 76, 0, 0, 4, 176,
        0, 0, 5, 20, 0, 0, 5, 120,
        0, 0, 6, 164, 0, 0, 7, 8};
    size_t sz = oooq_sack(NULL, raw, o);
    check(sz == sizeof alone && memcmp(o, alone, sizeof alone) == 0, "dsack: no queue, the repeat alone");
    put(&q, 1000, 1300, 100, 0);
    put(&q, 1000, 1500, 100, 0);
    sz = oooq_sack(q, old, o);
    check(sz == sizeof below && memcmp(o, below, sizeof below) == 0, "dsack: a repeat below the ACK, then the queue's blocks");
    put(&q, 1000, 1100, 100, 0);
    put(&q, 1000, 1700, 100, 0);
    check(put(&q, 1000, 1520, 40, 0) == 1, "dsack: a repeat inside a queued block is reported");
    sz = oooq_sack(q, in, o);
    check(sz == 36 && memcmp(o, inside, 36) == 0, "dsack: the repeat, the block that holds it, two others");
    sz = oooq_sack(q, NULL, o);
    check(sz == 36 && memcmp(o, after, 36) == 0, "dsack: without a repeat four blocks, the repeated one first");
    oooq_free(&q);
}

static void t_stuck(void) {
    struct oooq *q = NULL;
    check(!oooq_stuck(NULL, 1000, 50), "stuck: no queue is never stuck");
    put(&q, 1000, 1100, 100, 0);
    check(!oooq_stuck(q, 1000, 50) && !oooq_stuck(q, 1000, 54), "stuck: 4 s at one number, not yet");
    put(&q, 1000, 1300, 100, 0);
    check(oooq_stuck(q, 1000, 55), "stuck: 5 s at one number, new segments past the hole or not");
    check(!oooq_stuck(q, 1050, 55) && !oooq_stuck(q, 1050, 59), "stuck: the number moved, the count starts again");
    check(oooq_stuck(q, 1050, 60), "stuck: 5 s at the new number");
    oooq_free(&q);
    put(&q, 0, 100, 100, 0);
    check(!oooq_stuck(q, 0, 1000) && oooq_stuck(q, 0, 1005), "stuck: number 0 counts from the first look");
    oooq_free(&q);
}

static void t_put_repeat(void) {
    struct oooq *q = NULL;
    uint32_t t;
    check(put(&q, 1000, 1100, 100, 0) == 0, "repeat: a new segment is not one");
    check(put(&q, 1000, 1150, 100, 0) == 0 && put(&q, 1000, 1050, 100, 0) == 0, "repeat: nor is one with new bytes behind or in front");
    t = oooq_total();
    check(t == 200 + 3 * 64, "repeat: 200 bytes in three adjacent pieces");
    check(put(&q, 1000, 1110, 20, 0) == 1 && put(&q, 1000, 1100, 100, 0) == 1, "repeat: inside one piece and a whole one");
    check(put(&q, 1000, 1080, 40, 0) == 1 && put(&q, 1000, 1050, 200, 0) == 1, "repeat: across two and all three adjacent pieces");
    check(oooq_total() == t, "repeat: nothing is stored");
    oooq_drop_to(&q, 1100);
    check(put(&q, 1100, 1060, 100, 0) == 0, "repeat: not with bytes below the expected number");
    oooq_free(&q);
    put(&q, 1000, 1100, 100, 0);
    put(&q, 1000, 1300, 100, 0);
    fail_in = 0;
    check(put(&q, 1000, 1100, 300, 0) == 0 && oooq_total() == 328, "repeat: not when the piece in the gap finds no memory");
    check(put(&q, 1000, 1100, 300, 0) == 0 && put(&q, 1000, 1100, 300, 0) == 1, "repeat: across a gap only once the gap is filled");
    check(put(&q, 1000, 1400, 0, 1) == 0 && put(&q, 1000, 1400, 0, 1) == 0, "repeat: a fin without data is not one");
    oooq_free(&q);
    put(&q, 1000, 1100, 100, 0);
    check(put(&q, 1000, 1100, 100, 1) == 1 && piece_ok(q, 1100, 100, 1), "repeat: with a new fin it is one and the fin is kept");
    oooq_free(&q);
    check(oooq_total() == 0, "repeat: accounting back to zero");
}

static void t_fin_edges(void) {
    struct oooq *q = NULL;
    uint32_t t;
    const unsigned char *d;
    uint32_t n;
    int f;
    put(&q, 1000, 1600, 1, 0);
    put(&q, 1000, 1500, 0, 1);
    t = oooq_total();
    put(&q, 1000, 1500, 0, 1);
    put(&q, 1000, 1500, 0, 1);
    check(t == 65 + 64 && oooq_total() == t, "fin edges: a repeated bare fin is stored once");
    oooq_free(&q);
    put(&q, 1000, 1400, 200, 0);
    t = oooq_total();
    put(&q, 1000, 1500, 0, 1);
    check(oooq_total() == t, "fin edges: a fin inside stored data is refused");
    put(&q, 1000, 1500, 50, 0);
    check(oooq_total() == t && piece_ok(q, 1400, 200, 0), "fin edges: data after a refused inner fin stores nothing new");
    oooq_free(&q);
    put(&q, 1000, 1500, 0, 1);
    put(&q, 1000, 1500, 50, 0);
    check(oooq_total() == 64 + 114, "fin edges: data past a stored fin is stored");
    check(oooq_next(q, 1500, &d, &n, &f) && n == 0 && f == 1, "fin edges: the fin is read before the data past it");
    oooq_free(&q);
    put(&q, 1000, 1500, 0, 1);
    put(&q, 1000, 1600, 0, 1);
    check(oooq_total() == 128 && piece_ok(q, 1500, 0, 1), "fin edges: two different fins are both held");
    oooq_drop_to(&q, 1500);
    check(oooq_total() == 128, "fin edges: drop keeps a fin at exp");
    oooq_free(&q);
    check(oooq_total() == 0, "fin edges: accounting back to zero");
}

static void t_evict_enough(void) {
    struct oooq *a[4] = {0}, *b = NULL;
    uint32_t i, k, before;
    for (i = 0; i < 4; i++) {
        uint32_t exp = 1000 + i * 0x1000000u;
        for (k = 0; k < (i == 3 ? 797u : 1100u); k++) put(&a[i], exp, exp + 100 + 1000 * k, 1000, 0);
    }
    check(oooq_total() == 4193224u, "evict enough: setup leaves 1080 bytes of room");
    for (i = 0; i < 5; i++) put(&b, 1000, 20000 + 10 * i, 1, 0);
    before = oooq_total();
    check(before == 4193224u + 325, "evict enough: far tiny segments are stored");
    put(&b, 1000, 1010, 5000, 0);
    check(oooq_total() == before, "evict enough: a segment that cannot fit evicts nothing");
    oooq_drop_to(&b, 20040);
    check(piece_ok(b, 20040, 1, 0), "evict enough: the far segments are still there");
    oooq_free(&b);
    for (i = 0; i < 4; i++) oooq_free(&a[i]);
    check(oooq_total() == 0, "evict enough: freed");
}

static void t_evict_in_gaps(void) {
    struct oooq *q = NULL;
    uint32_t i;
    int fin;
    for (i = 0; i < 2048; i++) put(&q, 1000, 1100 + 2 * i, 1, 0);
    put(&q, 1000, 1100, 11, 0);
    check(oooq_total() == 2048u * 65u, "evict gaps: count stays at the limit");
    oooq_drop_to(&q, 1100 + 2 * 2042);
    check(piece_ok(q, 1100 + 2 * 2042, 1, 0), "evict gaps: the nearest of the farthest survive");
    oooq_drop_to(&q, 1100 + 2 * 2042 + 1);
    check(q == NULL, "evict gaps: five farthest were evicted");
    for (i = 0; i < 2048; i++) put(&q, 1000, 1100 + 2 * i, 1, 0);
    put(&q, 1000, 1100, 11, 0);
    check(gather(&q, 1100, 11, &fin) == 0, "evict gaps: the gaps are filled with the right bytes");
    oooq_free(&q);
}

static void t_malloc_failure(void) {
    struct oooq *q = NULL;
    uint32_t i, t;
    fail_in = 0;
    put(&q, 1000, 1100, 100, 0);
    fail_in = -1;
    check(q == NULL && oooq_total() == 0, "malloc: header failure stores nothing");
    fail_in = 1;
    put(&q, 1000, 1100, 100, 0);
    fail_in = -1;
    check(q == NULL && oooq_total() == 0, "malloc: segment failure frees the new header");
    put(&q, 1000, 1200, 100, 0);
    t = oooq_total();
    fail_in = 1;
    put(&q, 1000, 1100, 400, 0);
    fail_in = -1;
    check(oooq_total() == t + 100 + 64 && piece_ok(q, 1100, 100, 0), "malloc: the pieces before a failure stay");
    oooq_free(&q);
    for (i = 0; i < 2048; i++) put(&q, 1000, 1100 + 2 * i, 1, 0);
    fail_in = 0;
    put(&q, 1000, 1101, 1, 0);
    fail_in = -1;
    check(oooq_total() == 2048u * 65u, "malloc: a failed allocation evicts nothing");
    oooq_drop_to(&q, 1100 + 2 * 2047);
    check(piece_ok(q, 1100 + 2 * 2047, 1, 0), "malloc: the farthest is still there");
    oooq_free(&q);
}

int main(void) {
    t_gap_then_fill();
    t_overlaps();
    t_mid_piece();
    t_fin();
    t_fin_bare();
    t_wrap();
    t_bounds();
    t_sack();
    t_dsack();
    t_stuck();
    t_put_repeat();
    t_fin_edges();
    t_evict_enough();
    t_evict_in_gaps();
    t_malloc_failure();
    printf("%s\n", fails ? "FAILED" : "all ok");
    return fails ? 1 : 0;
}
