#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "unit.h"
#include "desync2/d2.h"
#include "desync2/d2pool.h"

static void check_ok(const char *what, int cond) {
    check(what, 1, cond ? 1 : 0);
}

static void fill_pattern(void *p, size_t n, uint8_t seed) {
    uint8_t *b = (uint8_t *)p;
    for (size_t i = 0; i < n; i++) { b[i] = (uint8_t)(seed + i * 13u); }
}

static int pattern_ok(const void *p, size_t n, uint8_t seed) {
    const uint8_t *b = (const uint8_t *)p;
    if (b == NULL) { return 0; }
    for (size_t i = 0; i < n; i++) {
        if (b[i] != (uint8_t)(seed + i * 13u)) { return 0; }
    }
    return 1;
}

int main(void) {
    check("D2_FLIGHT_MAX", 65536, D2_FLIGHT_MAX);
    check("D2_PLAN_MAX", 16384, D2_PLAN_MAX);
    check("D2_STEPS_MAX", 256, D2_STEPS_MAX);
    check("D2_POOL_BYTES", 1048576, D2_POOL_BYTES);
    check("D2_RAW_LEASE_BYTES", 524288, D2_RAW_LEASE_BYTES);
    check("D2_RAW_LEASES", 8, D2_RAW_LEASES);
    check("D2_RAW_FDS", 8, D2_RAW_FDS);
    check("D2_QUANTUM_BYTES", 32768, D2_QUANTUM_BYTES);
    check("D2_QUANTUM_FRAMES", 16, D2_QUANTUM_FRAMES);
    check("D2_ADMIT_WAIT_MS", 1000, D2_ADMIT_WAIT_MS);

    uint8_t *arena = malloc(D2_POOL_BYTES);
    check_ok("arena", arena != NULL);
    if (arena == NULL) { return unit_done("d2poolmatch"); }
    memset(arena, 0xa5, D2_POOL_BYTES);

    d2_pool_t pool;
    check("init null pool", D2_ERR_INVAL, d2_pool_init(NULL, arena, 4096));
    check("init null arena", D2_ERR_INVAL, d2_pool_init(&pool, NULL, 4096));
    check("init zero", D2_ERR_INVAL, d2_pool_init(&pool, arena, 0));
    check("init over max", D2_ERR_INVAL, d2_pool_init(&pool, arena, D2_POOL_BYTES + 1));
    check("init tiny", D2_ERR_INVAL, d2_pool_init(&pool, arena, 8));
    check("init 1MiB", D2_OK, d2_pool_init(&pool, arena, D2_POOL_BYTES));
    d2_pool_stats_t st;
    check_ok("stats valid", d2_pool_get_stats(&pool, &st));
    check("capacity 1MiB", D2_POOL_BYTES, (long)(st.capacity));
    check("pool initially free", (long)(st.capacity), (long)(st.free_bytes));
    check("pool used zero", 0, (long)(st.used_bytes));
    check("pool free accessor", D2_POOL_BYTES, (long)(d2_pool_free_bytes(&pool)));

    /* Basic raw alloc/release and exact-once accounting. */
    void *a = d2_pool_alloc(&pool, 100);
    void *b = d2_pool_alloc(&pool, 4096);
    void *c = d2_pool_alloc(&pool, 77);
    check_ok("alloc a,b,c", a != NULL && b != NULL && c != NULL);
    if (a == NULL || b == NULL || c == NULL) { return unit_done("d2poolmatch"); }
    check_ok("alignment a", ((uintptr_t)a % _Alignof(max_align_t)) == 0);
    check_ok("alignment b", ((uintptr_t)b % _Alignof(max_align_t)) == 0);
    check_ok("alignment c", ((uintptr_t)c % _Alignof(max_align_t)) == 0);
    fill_pattern(a, 100, 1);
    fill_pattern(b, 4096, 2);
    fill_pattern(c, 77, 3);
    check("three live blocks", 3, pool.live_blocks);
    check_ok("used bounded", pool.used_bytes > 100u + 4096u + 77u &&
                                pool.used_bytes <= pool.capacity);
    check_ok("peak >= used", pool.peak_bytes >= pool.used_bytes);
    check_ok("patterns intact", pattern_ok(a, 100, 1) && pattern_ok(b, 4096, 2) &&
                                    pattern_ok(c, 77, 3));
    check_ok("free a", d2_pool_release(&pool, a));
    check_ok("double free a rejected", !d2_pool_release(&pool, a));
    check_ok("foreign ptr rejected", !d2_pool_release(&pool, arena + 12345));
    check_ok("null release rejected", !d2_pool_release(&pool, NULL));
    check("two live blocks", 2, pool.live_blocks);
    check_ok("patterns after free", pattern_ok(b, 4096, 2) && pattern_ok(c, 77, 3));
    check_ok("free b,c", d2_pool_release(&pool, b) && d2_pool_release(&pool, c));
    check("all blocks released", 0, pool.live_blocks);
    check("used zero after release", 0, (long)(pool.used_bytes));
    check("free equals capacity", (long)(st.capacity), (long)(pool.capacity - pool.used_bytes));
    check_ok("release rejects counted", pool.release_rejects >= 3u);
    check_ok("alloc/release counters", pool.alloc_calls >= 3u && pool.release_calls >= 3u);
    check("alloc zero rejected", 1, d2_pool_alloc(&pool, 0) == NULL ? 1 : 0);
    check("alloc over capacity rejected", 1,
          d2_pool_alloc(&pool, D2_POOL_BYTES + 1u) == NULL ? 1 : 0);
    check("used still zero", 0, (long)(pool.used_bytes));

    /* Fragmentation and coalescing. */
    void *p1 = d2_pool_alloc(&pool, 100000);
    void *p2 = d2_pool_alloc(&pool, 100000);
    void *p3 = d2_pool_alloc(&pool, 100000);
    check_ok("three big allocs", p1 && p2 && p3);
    check_ok("free middle", d2_pool_release(&pool, p2));
    void *p4 = d2_pool_alloc(&pool, 50000);
    check_ok("reuse freed middle", p4 != NULL && p4 >= p2 &&
                                       (uint8_t *)p4 < (uint8_t *)p2 + 100000 + 64);
    check_ok("free p1 p3 p4", d2_pool_release(&pool, p1) && d2_pool_release(&pool, p3) &&
                                  d2_pool_release(&pool, p4));
    check("used zero after coalesce", 0, (long)(pool.used_bytes));
    void *big = d2_pool_alloc(&pool, 900000);
    check_ok("coalesced arena fits 900k", big != NULL);
    check_ok("release big", d2_pool_release(&pool, big));

    /* Quota limit, atomic rejection and exact-once release. */
    d2_quota_t q1, q2;
    d2_quota_init(&q1, &pool, D2_FLIGHT_MAX);
    d2_quota_init(&q2, &pool, 8192);
    void *qa = d2_quota_alloc(&q1, 40000);
    check_ok("q1 alloc 40000", qa != NULL);
    size_t used_before = pool.used_bytes;
    void *qb = d2_quota_alloc(&q1, 30000);
    check_ok("q1 over-limit rejected", qb == NULL);
    check("q1 used unchanged on reject", 40000, (long)(q1.used_bytes));
    check("pool used unchanged on reject", (long)(used_before), (long)(pool.used_bytes));
    check("q1 quota alloc_failures", 1, (long)(q1.alloc_failures));
    void *qc = d2_quota_alloc(&q1, D2_FLIGHT_MAX - 40000u);
    check_ok("q1 exact remaining fits", qc != NULL);
    check("q1 used exact limit", D2_FLIGHT_MAX, (long)(q1.used_bytes));
    check_ok("q1 peak exact limit", q1.peak_bytes == D2_FLIGHT_MAX);
    check_ok("quota ptr rejected by raw release", !d2_pool_release(&pool, qa));
    check_ok("wrong quota release rejected", !d2_quota_release(&q2, qa));
    check_ok("q1 release qa", d2_quota_release(&q1, qa));
    check_ok("q1 double release rejected", !d2_quota_release(&q1, qa));
    check_ok("q1 release qc", d2_quota_release(&q1, qc));
    check("q1 used zero", 0, (long)(q1.used_bytes));
    check_ok("q1 reject counters", q1.release_rejects >= 1u);
    d2_quota_stats_t qs;
    check_ok("quota stats", d2_quota_get_stats(&q1, &qs));
    check("quota stats limit", D2_FLIGHT_MAX, (long)(qs.limit));
    check("quota stats used", 0, (long)(qs.used_bytes));

    /* Pool exhaustion with test-overridden smaller pool and two quotas. */
    uint8_t *small_arena = malloc(8192);
    check_ok("small arena", small_arena != NULL);
    d2_pool_t small;
    check("small pool init", D2_OK, d2_pool_init(&small, small_arena, 8192));
    d2_quota_t sq1, sq2;
    d2_quota_init(&sq1, &small, 65536);
    d2_quota_init(&sq2, &small, 65536);
    void *s1 = d2_quota_alloc(&sq1, 4096);
    check_ok("small pool first 4096", s1 != NULL);
    check("small quota used 4096", 4096, (long)(sq1.used_bytes));
    size_t small_used = small.used_bytes;
    void *s2 = d2_quota_alloc(&sq2, 4096);
    check_ok("small pool second 4096 rejected (header overhead)", s2 == NULL);
    check("sq2 used unchanged", 0, (long)(sq2.used_bytes));
    check("small pool used unchanged", (long)(small_used), (long)(small.used_bytes));
    check_ok("release s1", d2_quota_release(&sq1, s1));
    check("small pool empty", 0, (long)(small.used_bytes));
    d2_pool_destroy(&small);
    free(small_arena);

    /* Quota growth copies data, keeps accounting exact, failures leave old intact. */
    uint8_t *garena = malloc(16384);
    check_ok("grow arena", garena != NULL);
    d2_pool_t gpool;
    check("grow pool init", D2_OK, d2_pool_init(&gpool, garena, 16384));
    d2_quota_t gq, blockers;
    d2_quota_init(&gq, &gpool, D2_FLIGHT_MAX);
    d2_quota_init(&blockers, &gpool, D2_POOL_BYTES);
    void *g = d2_quota_grow(&gq, NULL, 100, 0);
    check_ok("grow initial", g != NULL);
    if (g != NULL) { fill_pattern(g, 100, 9); }
    void *g2 = d2_quota_grow(&gq, g, 1000, 100);
    check_ok("grow to 1000", g2 != NULL && g2 != g);
    check_ok("grow copied bytes", g2 != NULL && pattern_ok(g2, 100, 9));
    check("gq used 1000", 1000, (long)(gq.used_bytes));
    check("gq grow calls", 2, (long)(gq.grow_calls));
    check("grow initial call counted", 1, (long)(gq.alloc_calls));
    /* Fill remaining pool with another quota so a further grow cannot allocate. */
    size_t free_now = d2_pool_free_bytes(&gpool);
    size_t block_payload = free_now > 512u ? free_now - 512u : 0;
    void *block = d2_quota_alloc(&blockers, block_payload);
    check_ok("blocker takes remaining pool", block != NULL);
    size_t gq_used_before = gq.used_bytes;
    size_t pool_used_before = gpool.used_bytes;
    uint64_t grow_fail_before = gq.grow_failures;
    void *g3 = d2_quota_grow(&gq, g2, 4000, 1000);
    check_ok("grow fails when pool full", g3 == NULL);
    check("failed grow leaves gq used", (long)(gq_used_before), (long)(gq.used_bytes));
    check("failed grow leaves pool used", (long)(pool_used_before), (long)(gpool.used_bytes));
    check("failed grow leaves old contents", 1, pattern_ok(g2, 100, 9));
    check("grow failure counter", 1, (long)(gq.grow_failures - grow_fail_before));
    check_ok("release blocker", d2_quota_release(&blockers, block));
    void *g4 = d2_quota_grow(&gq, g2, 4000, 1000);
    check_ok("grow succeeds after space", g4 != NULL && pattern_ok(g4, 100, 9));
    check_ok("grow over quota rejected",
             d2_quota_grow(&gq, g4, D2_FLIGHT_MAX + 1u, 1000) == NULL);
    check_ok("release grown", d2_quota_release(&gq, g4));
    check("gq used zero", 0, (long)(gq.used_bytes));
    check("gpool used zero", 0, (long)(gpool.used_bytes));
    d2_pool_destroy(&gpool);
    free(garena);

    /* Full 1MiB pool can hold 15 x 64KiB raw blocks (headers included). */
    void *blocks[16] = {0};
    unsigned nblocks = 0;
    for (; nblocks < 16; nblocks++) {
        blocks[nblocks] = d2_pool_alloc(&pool, D2_FLIGHT_MAX);
        if (blocks[nblocks] == NULL) { break; }
    }
    check("1MiB pool holds 15 x 64KiB with headers", 15, nblocks);
    check("16th allocation failed", 1, blocks[15] == NULL);
    for (unsigned i = 0; i < nblocks; i++) {
        check_ok("release 64k block", d2_pool_release(&pool, blocks[i]));
    }
    check("pool empty after 64k blocks", 0, (long)(pool.used_bytes));
    d2_pool_destroy(&pool);
    free(arena);

    /* Raw lease/fd ledger: atomic acquire, limits 512 KiB / 8 / 8, exact once. */
    d2_lease_ledger_t ledger;
    d2_lease_ledger_init(&ledger);
    check("lease bytes limit", D2_RAW_LEASE_BYTES, (long)(ledger.bytes_limit));
    check("lease count limit", D2_RAW_LEASES, (long)(ledger.leases_limit));
    check("fd count limit", D2_RAW_FDS, ledger.fds_limit);
    d2_raw_lease_t leases[D2_RAW_LEASES];
    bool all_ok = true;
    for (unsigned i = 0; i < D2_RAW_LEASES; i++) {
        all_ok = all_ok && d2_lease_acquire(&ledger, D2_RAW_LEASE_BYTES / D2_RAW_LEASES, &leases[i]);
    }
    check_ok("8 raw leases exactly 512KiB", all_ok);
    check("bytes used exact", D2_RAW_LEASE_BYTES, (long)(ledger.bytes_used));
    check("leases used exact", D2_RAW_LEASES, ledger.leases_used);
    d2_raw_lease_t extra;
    check_ok("9th raw lease rejected", !d2_lease_acquire(&ledger, 1, &extra));
    check("reject leaves bytes", D2_RAW_LEASE_BYTES, (long)(ledger.bytes_used));
    check("reject leaves count", D2_RAW_LEASES, ledger.leases_used);
    check_ok("release one lease", d2_lease_release(&ledger, &leases[0]));
    check_ok("double release rejected", !d2_lease_release(&ledger, &leases[0]));
    check("bytes after release", D2_RAW_LEASE_BYTES - D2_RAW_LEASE_BYTES / D2_RAW_LEASES,
          (long)(ledger.bytes_used));
    check_ok("exact slot reacquire", d2_lease_acquire(&ledger, D2_RAW_LEASE_BYTES / D2_RAW_LEASES,
                                                      &extra));
    check_ok("over bytes rejected", !d2_lease_acquire(&ledger, 1, &(d2_raw_lease_t){0}));
    d2_lease_ledger_t other;
    d2_lease_ledger_init(&other);
    check_ok("foreign ledger release rejected", !d2_lease_release(&other, &extra));
    for (unsigned i = 1; i < D2_RAW_LEASES; i++) {
        check_ok("release remaining lease", d2_lease_release(&ledger, &leases[i]));
    }
    check_ok("release extra lease", d2_lease_release(&ledger, &extra));
    check("lease bytes zero", 0, (long)(ledger.bytes_used));
    check("lease count zero", 0, ledger.leases_used);
    check_ok("zero-byte lease rejected", !d2_lease_acquire(&ledger, 0, &extra));
    check_ok("oversize lease rejected", !d2_lease_acquire(&ledger, D2_RAW_LEASE_BYTES + 1u, &extra));

    d2_raw_fd_token_t fds[D2_RAW_FDS];
    all_ok = true;
    for (unsigned i = 0; i < D2_RAW_FDS; i++) {
        all_ok = all_ok && d2_fd_quota_acquire(&ledger, &fds[i]);
    }
    check_ok("8 raw fds acquired", all_ok);
    check("fds used exact", D2_RAW_FDS, ledger.fds_used);
    d2_raw_fd_token_t fextra;
    check_ok("9th raw fd rejected", !d2_fd_quota_acquire(&ledger, &fextra));
    check("fd reject unchanged", D2_RAW_FDS, ledger.fds_used);
    check_ok("release fd", d2_fd_quota_release(&ledger, &fds[0]));
    check_ok("double fd release rejected", !d2_fd_quota_release(&ledger, &fds[0]));
    check_ok("foreign fd release rejected", !d2_fd_quota_release(&other, &fds[1]));
    check_ok("fd reacquire", d2_fd_quota_acquire(&ledger, &fextra));
    for (unsigned i = 1; i < D2_RAW_FDS; i++) {
        check_ok("release remaining fd", d2_fd_quota_release(&ledger, &fds[i]));
    }
    check_ok("release extra fd", d2_fd_quota_release(&ledger, &fextra));
    check("fd used zero", 0, ledger.fds_used);
    check_ok("ledger counters", ledger.lease_acquires == 9u && ledger.fd_acquires == 9u &&
                                    ledger.lease_release_rejects == 1u &&
                                    ledger.fd_release_rejects == 1u &&
                                    other.lease_release_rejects == 1u &&
                                    other.fd_release_rejects == 1u);

    return unit_done("d2poolmatch");
}
