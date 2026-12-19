#include "desync2/d2probe.h"

#include <errno.h>
#include <poll.h>
#include <string.h>
#include <unistd.h>

#include "dsylprobe.h"

#define D2PROBE_REPLY_MAX 6u

static void pr_copy_reason(struct pol_result *out, const char *reason) {
    if (out == NULL) { return; }
    memset(out->reason, 0, sizeof out->reason);
    if (reason == NULL || reason[0] == '\0') { return; }
    size_t n = strlen(reason);
    if (n >= sizeof out->reason) { n = sizeof out->reason - 1u; }
    memcpy(out->reason, reason, n);
    out->reason[n] = '\0';
}

static void pr_result(struct pol_result *out, uint8_t outcome, const char *reason,
                      uint32_t latency_ms, uint8_t mutated) {
    if (out == NULL) { return; }
    memset(out, 0, sizeof *out);
    out->outcome = outcome;
    out->mutated = mutated;
    out->retry_scope = (uint8_t)POL_RETRY_NONE;
    out->latency_ms = latency_ms;
    if (outcome != POL_NOT_APPLICABLE) { pr_copy_reason(out, reason); }
}

static uint64_t pr_sat_add(uint64_t now, uint32_t delta) {
    if (now > UINT64_MAX - (uint64_t)delta) { return UINT64_MAX; }
    return now + (uint64_t)delta;
}

static uint32_t pr_latency(uint64_t now, uint64_t t0) {
    uint64_t d = now > t0 ? now - t0 : 0u;
    return d > UINT32_MAX ? UINT32_MAX : (uint32_t)d;
}

static void pr_close_io(const d2_io_ops_t *io, int fd) {
    if (fd < 0) { return; }
    if (io != NULL && io->close != NULL) { (void)io->close(fd); }
    else { (void)close(fd); }
}

static void pr_lock(const struct d2probe_cfg *cfg) {
    if (cfg->hooks != NULL && cfg->hooks->lock != NULL) { cfg->hooks->lock(cfg->hooks->ud); }
}

static void pr_unlock(const struct d2probe_cfg *cfg) {
    if (cfg->hooks != NULL && cfg->hooks->unlock != NULL) { cfg->hooks->unlock(cfg->hooks->ud); }
}

static uint64_t pr_now(const struct d2probe_cfg *cfg) {
    if (cfg->hooks == NULL || cfg->hooks->now_ms == NULL) { return 0u; }
    return cfg->hooks->now_ms(cfg->hooks->ud);
}

static int pr_stale(const struct d2probe_cfg *cfg) {
    if (cfg->hooks == NULL || cfg->hooks->stale == NULL) { return 0; }
    return cfg->hooks->stale(cfg->hooks->ud) ? 1 : 0;
}

static int pr_wait(const struct d2probe_cfg *cfg, int fd, short events, int ms) {
    if (cfg->hooks == NULL || cfg->hooks->wait == NULL) { return -1; }
    return cfg->hooks->wait(cfg->hooks->ud, fd, events, ms);
}

int d2probe_execute(const struct d2probe_cfg *cfg, const uint8_t *hello, size_t hello_len,
                    struct pol_result *out) {
    if (out == NULL) {
        if (cfg != NULL && cfg->io != NULL && cfg->fd >= 0) { pr_close_io(cfg->io, cfg->fd); }
        return -1;
    }
    memset(out, 0, sizeof *out);
    if (cfg == NULL || hello == NULL || hello_len == 0u || hello_len > D2PROBE_HELLO_MAX ||
        cfg->ir == NULL || cfg->fd < 0 || cfg->io == NULL || cfg->io->close == NULL ||
        cfg->io->send == NULL || cfg->io->recv == NULL || cfg->io->shutdown == NULL ||
        cfg->io->setsockopt == NULL || cfg->pool == NULL || cfg->hooks == NULL ||
        cfg->hooks->lock == NULL || cfg->hooks->unlock == NULL ||
        cfg->hooks->now_ms == NULL || cfg->hooks->wait == NULL) {
        if (cfg != NULL) { pr_close_io(cfg->io, cfg->fd); }
        pr_result(out, (uint8_t)POL_LOCAL_ERROR, "local", 0u, 0u);
        return -1;
    }

    const uint64_t t0 = pr_now(cfg);
    const uint64_t deadline = pr_sat_add(t0, cfg->timeout_ms);
    d2_attempt_t *att = NULL;

    pr_lock(cfg);
    void *mem = d2_pool_alloc(cfg->pool, sizeof(d2_attempt_t));
    pr_unlock(cfg);
    if (mem == NULL) {
        pr_close_io(cfg->io, cfg->fd);
        pr_result(out, (uint8_t)POL_LOCAL_ERROR, "local", pr_latency(pr_now(cfg), t0), 0u);
        return 0;
    }
    att = (d2_attempt_t *)mem;

    d2_attempt_cfg_t acfg;
    memset(&acfg, 0, sizeof acfg);
    acfg.fd = cfg->fd;
    acfg.io = cfg->io;
    acfg.pool = cfg->pool;
    acfg.ir = cfg->ir;
    acfg.dport = cfg->dport;
    acfg.ipv6 = false;
    acfg.raw_ops = cfg->raw_ops;
    acfg.raw_ledger = cfg->raw_ledger;
    acfg.rng = cfg->rng;
    acfg.rng_ud = cfg->rng_ud;
    pr_lock(cfg);
    int open_rc = d2_attempt_open(att, &acfg);
    pr_unlock(cfg);
    if (open_rc != D2_OK) {
        pr_lock(cfg);
        (void)d2_pool_release(cfg->pool, mem);
        pr_unlock(cfg);
        pr_close_io(cfg->io, cfg->fd);
        pr_result(out, (uint8_t)POL_LOCAL_ERROR, "local", pr_latency(pr_now(cfg), t0), 0u);
        return 0;
    }

    pr_lock(cfg);
    enum d2_send_result sr = d2_attempt_send(att, hello, hello_len, pr_now(cfg));
    enum d2_attempt_result res = d2_attempt_peek_result(att);
    pr_unlock(cfg);
    if (sr == D2_SEND_AGAIN || sr == D2_SEND_INVAL) { res = D2_RESULT_NONE; }

    /* Drive the engine until terminal, stale/stop, deadline or engine error. */
    int cancel_reason = 0; /* 1 stop, 2 stale, 3 deadline, 4 engine error */
    if (sr == D2_SEND_AGAIN || sr == D2_SEND_INVAL) {
        cancel_reason = 4;
    } else {
        for (;;) {
            if (res != D2_RESULT_NONE) { break; }
            if (pr_stale(cfg)) { cancel_reason = 2; break; }
            uint64_t now = pr_now(cfg);
            if (now >= deadline) { cancel_reason = 3; break; }
            int next = -2;
            pr_lock(cfg);
            int drc = d2_attempt_due(att, now, &next);
            res = d2_attempt_peek_result(att);
            pr_unlock(cfg);
            if (drc != D2_OK) { cancel_reason = 4; break; }
            if (res != D2_RESULT_NONE) { break; }
            if (next < 0) { cancel_reason = 4; break; }
            uint64_t left = deadline > now ? deadline - now : 0u;
            if (left == 0u) { cancel_reason = 3; break; }
            int wait_ms = next > 0 ? next : 1;
            if ((uint64_t)wait_ms > left) { wait_ms = (int)left; }
            if (wait_ms < 1) { wait_ms = 1; }
            short ev = next == 0 ? POLLOUT : 0;
            int wfd = next == 0 ? cfg->fd : -1;
            int wr = pr_wait(cfg, wfd, ev, wait_ms);
            if (wr == -1) { cancel_reason = 1; break; }
            if (wr == -2) { cancel_reason = 2; break; }
            if (wr < -2) { cancel_reason = 4; break; }
        }
    }

    if (cancel_reason != 0) {
        int committed = 0;
        pr_lock(cfg);
        if (res == D2_RESULT_NONE) {
            enum d2_phase ph = d2_attempt_phase(att);
            committed = (ph == D2_PHASE_COMMITTED || ph == D2_PHASE_RELAY) ? 1 : 0;
            (void)d2_attempt_cancel(att, pr_now(cfg));
        }
        res = d2_attempt_peek_result(att);
        int close_rc = d2_attempt_close(att, pr_now(cfg));
        if (close_rc == D2_OK) { (void)d2_pool_release(cfg->pool, att); }
        pr_unlock(cfg);
        if (cancel_reason == 1 || cancel_reason == 2) { return 1; }
        if (cancel_reason == 3) {
            if (committed) {
                pr_result(out, (uint8_t)POL_TRANSPORT_FAIL, "timeout",
                          pr_latency(pr_now(cfg), t0), 1u);
            } else {
                pr_result(out, (uint8_t)POL_LOCAL_ERROR, "timeout",
                          pr_latency(pr_now(cfg), t0), 0u);
            }
        } else {
            pr_result(out, (uint8_t)POL_LOCAL_ERROR, "local",
                      pr_latency(pr_now(cfg), t0), committed ? 1u : 0u);
        }
        return 0;
    }

    /* Terminal engine result: release attempt/pool, then classify. */
    if (res == D2_RESULT_APPLIED) {
        d2_raw_lease_t lease;
        memset(&lease, 0, sizeof lease);
        int lease_active = 0;
        int defer_pool_release = 0;
        pr_lock(cfg);
        if (d2_attempt_raw_lease_active(att)) {
            if (d2_attempt_take_raw_lease(att, &lease)) { lease_active = 1; }
        }
        int close_rc = d2_attempt_close(att, pr_now(cfg));
        if (close_rc == D2_OK) {
            /* With a per-attempt local ledger (cfg->raw_ledger == NULL) the
             * active token's owner lives inside the attempt block: keep the
             * block alive until after the fd close and lease release. */
            if (lease_active && lease.owner == &att->local_raw_ledger) {
                defer_pool_release = 1;
            } else {
                (void)d2_pool_release(cfg->pool, att);
            }
        }
        pr_unlock(cfg);

        /* APPLIED returned the pristine relay fd to the probe owner.  Wait for
         * the server reply on this separate connection; no user bytes sent. */
        uint8_t buf[D2PROBE_REPLY_MAX];
        size_t got = 0;
        int verdict = 0;
        const char *reason = "ok";
        int cancelled = 0;
        for (;;) {
            if (pr_stale(cfg)) { cancelled = 1; break; }
            uint64_t now = pr_now(cfg);
            if (now >= deadline) { verdict = -1; reason = "silent"; break; }
            errno = 0;
            ssize_t r = cfg->io->recv(cfg->fd, buf + got, sizeof buf - got, 0);
            if (r > 0) {
                got += (size_t)r;
                int v = dsyl_tls_verdict(buf, got, &reason);
                if (v != 0) { verdict = v; break; }
                if (got >= sizeof buf) { verdict = -1; reason = "bad"; break; }
                continue;
            }
            if (r == 0) { verdict = -1; reason = "rst"; break; }
            if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                verdict = -1;
                reason = "rst";
                break;
            }
            uint64_t left = deadline > now ? deadline - now : 0u;
            if (left == 0u) { verdict = -1; reason = "silent"; break; }
            int wait_ms = left > 200u ? 200 : (int)left;
            int wr = pr_wait(cfg, cfg->fd, POLLIN, wait_ms);
            if (wr < 0) { cancelled = 1; break; }
        }
        uint32_t lat = pr_latency(pr_now(cfg), t0);
        /* Close the TCP fd strictly before releasing a handed-off raw lease. */
        pr_close_io(cfg->io, cfg->fd);
        if (lease_active) {
            d2_lease_ledger_t *owner = lease.owner != NULL ? lease.owner : cfg->raw_ledger;
            if (owner != NULL) {
                pr_lock(cfg);
                (void)d2_raw_lease_release(owner, &lease);
                pr_unlock(cfg);
            }
        }
        if (defer_pool_release) {
            pr_lock(cfg);
            (void)d2_pool_release(cfg->pool, att);
            pr_unlock(cfg);
        }
        if (cancelled) { return 1; }
        if (verdict > 0) {
            pr_result(out, (uint8_t)POL_WIN, "ok", lat, 1u);
        } else {
            pr_result(out, (uint8_t)POL_TRANSPORT_FAIL, reason, lat, 1u);
        }
        return 0;
    }

    int owned_fd = -1;
    int close_rc;
    pr_lock(cfg);
    if (res == D2_RESULT_NOT_APPLICABLE || res == D2_RESULT_LOCAL_ERROR_CLEAN ||
        res == D2_RESULT_APPLIED) {
        owned_fd = cfg->fd; /* pristine fd returned to owner on clean results */
    }
    close_rc = d2_attempt_close(att, pr_now(cfg));
    if (close_rc == D2_OK) { (void)d2_pool_release(cfg->pool, att); }
    pr_unlock(cfg);
    if (owned_fd >= 0) { pr_close_io(cfg->io, owned_fd); }
    uint32_t lat = pr_latency(pr_now(cfg), t0);
    switch (res) {
    case D2_RESULT_NOT_APPLICABLE:
        pr_result(out, (uint8_t)POL_NOT_APPLICABLE, "", 0u, 0u);
        return 0;
    case D2_RESULT_LOCAL_ERROR_CLEAN:
        pr_result(out, (uint8_t)POL_LOCAL_ERROR, "local", lat, 0u);
        return 0;
    case D2_RESULT_LOCAL_ABORT:
        pr_result(out, (uint8_t)POL_LOCAL_ERROR, "local", lat, 1u);
        return 0;
    case D2_RESULT_TRANSPORT_FAILURE:
        pr_result(out, (uint8_t)POL_TRANSPORT_FAIL, "rst", lat, 1u);
        return 0;
    case D2_RESULT_CANCELLED:
    default:
        memset(out, 0, sizeof *out);
        return 1;
    }
}
