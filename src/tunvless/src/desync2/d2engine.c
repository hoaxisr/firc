#include "desync2/d2engine.h"

#include <errno.h>
#include <limits.h>
#include <string.h>
#include <sys/socket.h>

static uint64_t sat_add_ms(uint64_t now, uint64_t delta) {
    if (now > UINT64_MAX - delta) { return UINT64_MAX; }
    return now + delta;
}

static int ms_until(uint64_t deadline, uint64_t now, bool *zero) {
    *zero = false;
    if (now >= deadline) {
        *zero = true;
        return 0;
    }
    uint64_t d = deadline - now;
    if (d > (uint64_t)INT_MAX) { d = (uint64_t)INT_MAX; }
    return (int)d;
}

static bool is_transport_errno(int e) {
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

bool d2_attempt_transition_allowed(enum d2_phase from, enum d2_phase to) {
    switch (from) {
    case D2_PHASE_OPEN:
        return to == D2_PHASE_COLLECTING;
    case D2_PHASE_COLLECTING:
        return to == D2_PHASE_PLANNING;
    case D2_PHASE_PLANNING:
        return to == D2_PHASE_READY_TO_COMMIT;
    case D2_PHASE_READY_TO_COMMIT:
        return to == D2_PHASE_COMMITTED;
    case D2_PHASE_COMMITTED:
        return to == D2_PHASE_RELAY;
    default:
        return false;
    }
}

bool d2_attempt_result_allowed(enum d2_phase phase, enum d2_attempt_result result) {
    switch (result) {
    case D2_RESULT_NOT_APPLICABLE:
    case D2_RESULT_LOCAL_ERROR_CLEAN:
        return phase == D2_PHASE_OPEN || phase == D2_PHASE_COLLECTING ||
               phase == D2_PHASE_PLANNING || phase == D2_PHASE_READY_TO_COMMIT;
    case D2_RESULT_LOCAL_ABORT:
    case D2_RESULT_TRANSPORT_FAILURE:
        return phase == D2_PHASE_COMMITTED;
    case D2_RESULT_APPLIED:
        return phase == D2_PHASE_COMMITTED || phase == D2_PHASE_RELAY;
    case D2_RESULT_CANCELLED:
        return phase == D2_PHASE_OPEN || phase == D2_PHASE_COLLECTING ||
               phase == D2_PHASE_PLANNING || phase == D2_PHASE_READY_TO_COMMIT ||
               phase == D2_PHASE_COMMITTED;
    case D2_RESULT_NONE:
    default:
        return false;
    }
}

static bool attempt_valid(const d2_attempt_t *att) {
    return att != NULL && att->magic == D2_ATTEMPT_MAGIC;
}

static bool set_phase(d2_attempt_t *att, enum d2_phase to) {
    if (!d2_attempt_transition_allowed(att->phase, to)) { return false; }
    att->phase = to;
    return true;
}

static bool set_result(d2_attempt_t *att, enum d2_attempt_result r) {
    if (att->result != D2_RESULT_NONE) { return false; }
    if (!d2_attempt_result_allowed(att->phase, r)) { return false; }
    att->result = r;
    return true;
}

static void release_plan_block(d2_attempt_t *att) {
    if (att->plan != NULL) {
        (void)d2_quota_release(&att->plan_q, att->plan);
        att->plan = NULL;
    }
    att->plan_wait = false;
}

static void release_data_block(d2_attempt_t *att) {
    if (att->buf != NULL) {
        (void)d2_quota_release(&att->data_q, att->buf);
        att->buf = NULL;
    }
    att->buf_cap = 0;
    att->accepted_len = 0;
    att->owned_data_pending = false;
}

static void finish_clean(d2_attempt_t *att, enum d2_attempt_result r) {
    if (att->result != D2_RESULT_NONE) { return; }
    release_plan_block(att);
    if (att->buf != NULL) {
        if (att->accepted_len > 0) {
            att->owned_data_pending = true;
        } else {
            release_data_block(att);
        }
    }
    att->fd_active = false; /* fd is pristine and returned to owner */
    att->plan_wait = false;
    att->delay_armed = false;
    att->fin_pending = false;
    (void)set_result(att, r);
}

static void abort_close_fd(d2_attempt_t *att, bool abortive) {
    if (att->fd_active && att->fd >= 0) {
        if (abortive && att->io != NULL && att->io->setsockopt != NULL) {
            struct linger lg;
            lg.l_onoff = 1;
            lg.l_linger = 0;
            (void)att->io->setsockopt(att->fd, SOL_SOCKET, SO_LINGER, &lg, (socklen_t)sizeof lg);
        }
        if (att->io != NULL && att->io->close != NULL) {
            (void)att->io->close(att->fd);
        }
        att->fd = -1;
    }
    att->fd_active = false;
}

static void handle_commit_error(d2_attempt_t *att, int err) {
    if (att->result != D2_RESULT_NONE) { return; }
    enum d2_attempt_result r = is_transport_errno(err) ? D2_RESULT_TRANSPORT_FAILURE
                                                       : D2_RESULT_LOCAL_ABORT;
    abort_close_fd(att, true);
    release_plan_block(att);
    release_data_block(att);
    att->delay_armed = false;
    att->fin_pending = false;
    att->plan_wait = false;
    (void)set_result(att, r);
}

static void arm_step_delay(d2_attempt_t *att, uint64_t now_ms) {
    att->delay_armed = false;
    if (att->plan != NULL && att->step_idx < att->plan->step_count) {
        uint16_t d = att->plan->steps[att->step_idx].delay_ms;
        if (d > 0) {
            att->delay_armed = true;
            att->delay_until_ms = sat_add_ms(now_ms, (uint64_t)d);
        }
    }
}

static void advance_step(d2_attempt_t *att, uint64_t now_ms) {
    att->step_idx++;
    att->step_lit_off = 0;
    att->step_input_off = 0;
    arm_step_delay(att, now_ms);
}

static void plan_wait_now(d2_attempt_t *att, uint64_t now_ms) {
    if (now_ms >= att->admit_deadline_ms) {
        finish_clean(att, D2_RESULT_LOCAL_ERROR_CLEAN);
        return;
    }
    att->plan_wait = true;
    uint64_t r = sat_add_ms(now_ms, (uint64_t)D2_ADMIT_RETRY_MS);
    if (r > att->admit_deadline_ms) { r = att->admit_deadline_ms; }
    att->retry_at_ms = r;
}

static void try_plan(d2_attempt_t *att, uint64_t now_ms) {
    if (att->phase != D2_PHASE_PLANNING || att->result != D2_RESULT_NONE) { return; }
    if (att->plan == NULL) {
        void *mem = d2_quota_alloc(&att->plan_q, sizeof(d2_flow_plan_t));
        if (mem == NULL) {
            plan_wait_now(att, now_ms);
            return;
        }
        att->plan = (d2_flow_plan_t *)mem;
        enum d2_plan_status ps = d2_plan_build_flow(att->ir, att->buf, att->accepted_len,
                                                    att->dport, &att->flight_view, att->plan);
        if (ps != D2_PLAN_OK) {
            release_plan_block(att);
            if (ps == D2_PLAN_NOT_APPLICABLE) {
                finish_clean(att, D2_RESULT_NOT_APPLICABLE);
            } else {
                finish_clean(att, D2_RESULT_LOCAL_ERROR_CLEAN);
            }
            return;
        }
    }
    if (att->buf_cap < D2_FLIGHT_MAX) {
        void *nb = d2_quota_grow(&att->data_q, att->buf, D2_FLIGHT_MAX, att->accepted_len);
        if (nb == NULL) {
            plan_wait_now(att, now_ms);
            return;
        }
        att->buf = (uint8_t *)nb;
        att->buf_cap = D2_FLIGHT_MAX;
    }
    if (!set_phase(att, D2_PHASE_READY_TO_COMMIT)) {
        finish_clean(att, D2_RESULT_LOCAL_ERROR_CLEAN);
        return;
    }
    att->plan_wait = false;
}

static int do_shutdown(d2_attempt_t *att, int *err_out) {
    if (att->io == NULL || att->io->shutdown == NULL || att->fd < 0) {
        *err_out = EINVAL;
        return -1;
    }
    for (unsigned i = 0; i < D2_ATTEMPT_EINTR_RETRIES; i++) {
        int rc = att->io->shutdown(att->fd, SHUT_WR);
        if (rc == 0) { return 0; }
        int e = errno;
        if (e == EINTR) { continue; }
        *err_out = e != 0 ? e : EIO;
        return -1;
    }
    *err_out = EINTR;
    return -1;
}

static void finalize_applied(d2_attempt_t *att) {
    if (att->fin_pending && !att->fin_done) {
        int err = 0;
        if (do_shutdown(att, &err) != 0) {
            handle_commit_error(att, err);
            return;
        }
        att->fin_done = true;
    }
    release_plan_block(att);
    release_data_block(att);
    if (!set_phase(att, D2_PHASE_RELAY)) {
        handle_commit_error(att, EIO);
        return;
    }
    att->fd_active = false;
    att->delay_armed = false;
    att->plan_wait = false;
    (void)set_result(att, D2_RESULT_APPLIED);
}

typedef struct send_outcome {
    size_t wrote;
    bool again;
    int err;
} send_outcome_t;

static send_outcome_t do_send_some(d2_attempt_t *att, const uint8_t *p, size_t n) {
    send_outcome_t out;
    memset(&out, 0, sizeof out);
    if (att->io == NULL || att->io->send == NULL || att->fd < 0) {
        out.err = EINVAL;
        return out;
    }
    for (unsigned i = 0; i < D2_ATTEMPT_EINTR_RETRIES; i++) {
        errno = 0;
        ssize_t k = att->io->send(att->fd, p, n, 0);
        if (k > 0) {
            if ((size_t)k > n) {
                out.err = EIO;
                return out;
            }
            out.wrote = (size_t)k;
            return out;
        }
        if (k == 0) {
            out.again = true;
            return out;
        }
        int e = errno;
        if (e == EINTR) { continue; }
        if (e == EAGAIN || e == EWOULDBLOCK) {
            out.again = true;
            return out;
        }
        out.err = e != 0 ? e : EIO;
        return out;
    }
    /* Exhausted EINTR retries: temporary no-progress (not an error, no resend). */
    out.again = true;
    return out;
}

static bool write_complete(const d2_attempt_t *att) {
    if (att->plan == NULL || att->step_idx < att->plan->step_count) { return false; }
    size_t consumed = (size_t)att->plan->consumed;
    if (consumed > att->accepted_len) { return false; }
    return (size_t)att->suffix_sent == att->accepted_len - consumed;
}

static void write_pass(d2_attempt_t *att, uint64_t now_ms) {
    size_t quantum = 0;
    while (quantum < D2_QUANTUM_BYTES) {
        if (att->result != D2_RESULT_NONE) { return; }
        if (att->delay_armed) {
            if (now_ms < att->delay_until_ms) { return; }
            att->delay_armed = false;
        }
        const uint8_t *src = NULL;
        size_t avail = 0;
        uint8_t kind = 0; /* 1 literal, 2 input step, 3 suffix */
        d2_step_t *st = NULL;
        if (att->plan != NULL && att->step_idx < att->plan->step_count) {
            st = &att->plan->steps[att->step_idx];
            if (att->step_lit_off < st->literal_len) {
                src = st->literal + att->step_lit_off;
                avail = (size_t)st->literal_len - att->step_lit_off;
                kind = 1;
            } else if (att->step_input_off < st->len) {
                if ((size_t)st->offset > att->accepted_len ||
                    (size_t)st->len > att->accepted_len - (size_t)st->offset) {
                    handle_commit_error(att, EIO);
                    return;
                }
                src = att->buf + st->offset + att->step_input_off;
                avail = (size_t)st->len - att->step_input_off;
                kind = 2;
            } else {
                advance_step(att, now_ms);
                continue;
            }
        } else if (att->plan != NULL) {
            size_t consumed = (size_t)att->plan->consumed;
            if (consumed > att->accepted_len) {
                handle_commit_error(att, EIO);
                return;
            }
            size_t total = att->accepted_len - consumed;
            if ((size_t)att->suffix_sent < total) {
                src = att->buf + consumed + att->suffix_sent;
                avail = total - att->suffix_sent;
                kind = 3;
            } else {
                finalize_applied(att);
                return;
            }
        } else {
            handle_commit_error(att, EIO);
            return;
        }
        size_t qrem = D2_QUANTUM_BYTES - quantum;
        size_t send_len = avail < qrem ? avail : qrem;
        if (send_len == 0) {
            if (kind == 1 || kind == 2) { advance_step(att, now_ms); continue; }
            return;
        }
        send_outcome_t o = do_send_some(att, src, send_len);
        if (o.wrote > 0) {
            size_t w = o.wrote;
            quantum += w;
            if (kind == 1) {
                att->step_lit_off += (uint32_t)w;
                if (st != NULL && att->step_lit_off >= st->literal_len &&
                    att->step_input_off >= st->len) {
                    advance_step(att, now_ms);
                }
            } else if (kind == 2) {
                att->step_input_off += (uint32_t)w;
                if (st != NULL && att->step_lit_off >= st->literal_len &&
                    att->step_input_off >= st->len) {
                    advance_step(att, now_ms);
                }
            } else {
                att->suffix_sent += (uint32_t)w;
            }
            continue;
        }
        if (o.again) { return; }
        handle_commit_error(att, o.err);
        return;
    }
    if (att->result == D2_RESULT_NONE && write_complete(att)) {
        finalize_applied(att);
    }
}

static enum d2_send_result handle_feed(d2_attempt_t *att, enum d2_flight_status st,
                                       uint64_t now_ms) {
    switch (st) {
    case D2_FLIGHT_NEED_MORE:
        return D2_SEND_OK;
    case D2_FLIGHT_COMPLETE_TLS:
    case D2_FLIGHT_COMPLETE_HTTP:
        if (!d2_flight_view(&att->col, &att->flight_view) ||
            !set_phase(att, D2_PHASE_PLANNING)) {
            finish_clean(att, D2_RESULT_LOCAL_ERROR_CLEAN);
            return D2_SEND_FATAL;
        }
        try_plan(att, now_ms);
        return att->result != D2_RESULT_NONE ? D2_SEND_FATAL : D2_SEND_OK;
    case D2_FLIGHT_NOT_APPLICABLE:
        finish_clean(att, D2_RESULT_NOT_APPLICABLE);
        return D2_SEND_FATAL;
    case D2_FLIGHT_NO_ROOM:
    default:
        return D2_SEND_AGAIN;
    }
}

int d2_attempt_open(d2_attempt_t *att, const d2_attempt_cfg_t *cfg) {
    if (att == NULL) { return D2_ERR_INVAL; }
    memset(att, 0, sizeof *att);
    if (cfg == NULL || cfg->fd < 0 || cfg->io == NULL || cfg->io->send == NULL ||
        cfg->io->recv == NULL || cfg->io->close == NULL || cfg->io->shutdown == NULL ||
        cfg->io->setsockopt == NULL || cfg->pool == NULL || cfg->ir == NULL) {
        return D2_ERR_INVAL;
    }
    d2_pool_stats_t ps;
    if (!d2_pool_get_stats(cfg->pool, &ps)) { return D2_ERR_INVAL; }
    att->magic = D2_ATTEMPT_MAGIC;
    att->fd = cfg->fd;
    att->io = cfg->io;
    att->pool = cfg->pool;
    att->ir = cfg->ir;
    att->dport = cfg->dport;
    att->ipv6 = cfg->ipv6;
    att->phase = D2_PHASE_OPEN;
    att->result = D2_RESULT_NONE;
    att->fd_active = true;
    d2_quota_init(&att->data_q, cfg->pool, D2_FLIGHT_MAX);
    d2_quota_init(&att->plan_q, cfg->pool, D2_PLAN_MAX);
    return D2_OK;
}

enum d2_send_result d2_attempt_send(d2_attempt_t *att, const uint8_t *data, size_t n,
                                    uint64_t now_ms) {
    if (!attempt_valid(att) || (n > 0 && data == NULL)) { return D2_SEND_INVAL; }
    if (att->closed || att->result != D2_RESULT_NONE || att->phase == D2_PHASE_RELAY) {
        return D2_SEND_INVAL;
    }
    if (att->phase == D2_PHASE_COLLECTING && now_ms >= att->collect_deadline_ms) {
        finish_clean(att, D2_RESULT_NOT_APPLICABLE);
        return D2_SEND_FATAL;
    }
    if (att->phase == D2_PHASE_PLANNING && att->plan_wait) {
        if (now_ms >= att->admit_deadline_ms) {
            finish_clean(att, D2_RESULT_LOCAL_ERROR_CLEAN);
            return D2_SEND_FATAL;
        }
        if (now_ms >= att->retry_at_ms) {
            try_plan(att, now_ms);
            if (att->result != D2_RESULT_NONE) { return D2_SEND_FATAL; }
        }
    }
    switch (att->phase) {
    case D2_PHASE_OPEN: {
        if (n == 0) {
            finish_clean(att, D2_RESULT_NOT_APPLICABLE);
            return D2_SEND_FATAL;
        }
        if (n > D2_FLIGHT_MAX) {
            finish_clean(att, D2_RESULT_NOT_APPLICABLE);
            return D2_SEND_FATAL;
        }
        void *nb = d2_quota_grow(&att->data_q, NULL, n, 0);
        if (nb == NULL) {
            finish_clean(att, D2_RESULT_LOCAL_ERROR_CLEAN);
            return D2_SEND_FATAL;
        }
        att->buf = (uint8_t *)nb;
        att->buf_cap = n;
        att->accepted_len = 0;
        att->data_started = true;
        if (!d2_flight_init(&att->col, att->buf, att->buf_cap)) {
            finish_clean(att, D2_RESULT_LOCAL_ERROR_CLEAN);
            return D2_SEND_FATAL;
        }
        att->first_ms = now_ms;
        att->collect_deadline_ms = sat_add_ms(now_ms, (uint64_t)D2_COLLECT_TIMEOUT_MS);
        att->admit_deadline_ms = sat_add_ms(now_ms, (uint64_t)D2_ADMIT_WAIT_MS);
        if (!set_phase(att, D2_PHASE_COLLECTING)) {
            finish_clean(att, D2_RESULT_LOCAL_ERROR_CLEAN);
            return D2_SEND_FATAL;
        }
        enum d2_flight_status st = d2_flight_feed(&att->col, data, n, now_ms);
        att->accepted_len = att->col.len;
        return handle_feed(att, st, now_ms);
    }
    case D2_PHASE_COLLECTING: {
        if (n == 0) { return D2_SEND_OK; }
        if (n > D2_FLIGHT_MAX - att->accepted_len) {
            finish_clean(att, D2_RESULT_NOT_APPLICABLE);
            return D2_SEND_FATAL;
        }
        size_t need = att->accepted_len + n;
        if (need > att->buf_cap) {
            size_t newcap = att->buf_cap == 0 ? need : att->buf_cap;
            while (newcap < need) {
                size_t dbl = newcap > D2_FLIGHT_MAX / 2u ? D2_FLIGHT_MAX : newcap * 2u;
                if (dbl <= newcap) { newcap = D2_FLIGHT_MAX; break; }
                newcap = dbl;
            }
            if (newcap > D2_FLIGHT_MAX) { newcap = D2_FLIGHT_MAX; }
            if (newcap < need) { newcap = need; }
            void *nb = d2_quota_grow(&att->data_q, att->buf, newcap, att->accepted_len);
            if (nb == NULL) { return D2_SEND_AGAIN; }
            att->buf = (uint8_t *)nb;
            att->buf_cap = newcap;
            if (!d2_flight_rebind(&att->col, att->buf, att->buf_cap)) {
                finish_clean(att, D2_RESULT_LOCAL_ERROR_CLEAN);
                return D2_SEND_FATAL;
            }
        }
        enum d2_flight_status st = d2_flight_feed(&att->col, data, n, now_ms);
        att->accepted_len = att->col.len;
        return handle_feed(att, st, now_ms);
    }
    case D2_PHASE_PLANNING:
    case D2_PHASE_READY_TO_COMMIT:
    case D2_PHASE_COMMITTED: {
        if (n == 0) { return D2_SEND_OK; }
        if (n > D2_FLIGHT_MAX - att->accepted_len) { return D2_SEND_AGAIN; }
        size_t need = att->accepted_len + n;
        if (need > att->buf_cap) {
            if (att->phase == D2_PHASE_COMMITTED) { return D2_SEND_AGAIN; }
            size_t newcap = att->buf_cap == 0 ? need : att->buf_cap;
            while (newcap < need) {
                size_t dbl = newcap > D2_FLIGHT_MAX / 2u ? D2_FLIGHT_MAX : newcap * 2u;
                if (dbl <= newcap) { newcap = D2_FLIGHT_MAX; break; }
                newcap = dbl;
            }
            if (newcap > D2_FLIGHT_MAX) { newcap = D2_FLIGHT_MAX; }
            if (newcap < need) { newcap = need; }
            void *nb = d2_quota_grow(&att->data_q, att->buf, newcap, att->accepted_len);
            if (nb == NULL) { return D2_SEND_AGAIN; }
            att->buf = (uint8_t *)nb;
            att->buf_cap = newcap;
        }
        memcpy(att->buf + att->accepted_len, data, n);
        att->accepted_len += n;
        return D2_SEND_OK;
    }
    default:
        return D2_SEND_INVAL;
    }
}

int d2_attempt_step(d2_attempt_t *att, uint64_t now_ms) {
    if (!attempt_valid(att)) { return D2_ERR_INVAL; }
    if (att->closed || att->result != D2_RESULT_NONE) { return D2_ERR_STATE; }
    switch (att->phase) {
    case D2_PHASE_OPEN:
        return D2_OK;
    case D2_PHASE_COLLECTING:
        if (now_ms >= att->collect_deadline_ms) {
            finish_clean(att, D2_RESULT_NOT_APPLICABLE);
        }
        return D2_OK;
    case D2_PHASE_PLANNING:
        if (att->plan_wait && now_ms >= att->admit_deadline_ms) {
            finish_clean(att, D2_RESULT_LOCAL_ERROR_CLEAN);
            return D2_OK;
        }
        if (att->plan_wait && now_ms >= att->retry_at_ms) {
            try_plan(att, now_ms);
        } else if (!att->plan_wait) {
            try_plan(att, now_ms);
        }
        return D2_OK;
    case D2_PHASE_READY_TO_COMMIT:
        if (!set_phase(att, D2_PHASE_COMMITTED)) { return D2_ERR_STATE; }
        att->committed = true;
        arm_step_delay(att, now_ms);
        write_pass(att, now_ms);
        return D2_OK;
    case D2_PHASE_COMMITTED:
        write_pass(att, now_ms);
        return D2_OK;
    case D2_PHASE_RELAY:
    default:
        return D2_ERR_STATE;
    }
}

int d2_attempt_due(d2_attempt_t *att, uint64_t now_ms, int *next_ms) {
    if (next_ms == NULL) { return D2_ERR_INVAL; }
    *next_ms = -2;
    if (!attempt_valid(att)) { return D2_ERR_INVAL; }
    if (att->closed || att->result != D2_RESULT_NONE || att->phase == D2_PHASE_OPEN) {
        return D2_OK;
    }
    int rc = d2_attempt_step(att, now_ms);
    if (rc != D2_OK) { return rc; }
    if (att->result != D2_RESULT_NONE) { return D2_OK; }
    switch (att->phase) {
    case D2_PHASE_COLLECTING: {
        bool zero = false;
        int d = ms_until(att->collect_deadline_ms, now_ms, &zero);
        if (zero) { d = 1; }
        *next_ms = d;
        return D2_OK;
    }
    case D2_PHASE_PLANNING: {
        if (att->plan_wait) {
            uint64_t wake = att->retry_at_ms < att->admit_deadline_ms ? att->retry_at_ms
                                                                      : att->admit_deadline_ms;
            bool zero = false;
            int d = ms_until(wake, now_ms, &zero);
            if (zero) { d = 1; }
            *next_ms = d;
        } else {
            *next_ms = 0;
        }
        return D2_OK;
    }
    case D2_PHASE_READY_TO_COMMIT:
        *next_ms = 0;
        return D2_OK;
    case D2_PHASE_COMMITTED: {
        if (att->delay_armed && att->delay_until_ms > now_ms) {
            bool zero = false;
            int d = ms_until(att->delay_until_ms, now_ms, &zero);
            *next_ms = zero ? 1 : d;
        } else {
            *next_ms = 0;
        }
        return D2_OK;
    }
    case D2_PHASE_RELAY:
    default:
        *next_ms = -2;
        return D2_OK;
    }
}

int d2_attempt_finish(d2_attempt_t *att, uint64_t now_ms) {
    (void)now_ms;
    if (!attempt_valid(att)) { return D2_ERR_INVAL; }
    if (att->closed) { return D2_ERR_STATE; }
    if (att->result == D2_RESULT_APPLIED) {
        if (att->fin_done) { return D2_OK; }
        int err = 0;
        if (do_shutdown(att, &err) != 0) {
            errno = err;
            return D2_ERR_IO;
        }
        att->fin_done = true;
        return D2_OK;
    }
    if (att->result != D2_RESULT_NONE) {
        if (att->result == D2_RESULT_NOT_APPLICABLE ||
            att->result == D2_RESULT_LOCAL_ERROR_CLEAN) {
            return D2_OK;
        }
        return D2_ERR_STATE;
    }
    if (att->phase == D2_PHASE_COMMITTED) {
        att->fin_pending = true;
        return D2_OK;
    }
    /* Before commit: do not start the strategy; clean passthrough with accepted bytes. */
    finish_clean(att, D2_RESULT_NOT_APPLICABLE);
    return D2_OK;
}

int d2_attempt_cancel(d2_attempt_t *att, uint64_t now_ms) {
    (void)now_ms;
    if (!attempt_valid(att)) { return D2_ERR_INVAL; }
    if (att->closed) { return D2_OK; }
    if (att->result != D2_RESULT_NONE) { return D2_ERR_STATE; }
    bool abortive = att->phase == D2_PHASE_COMMITTED;
    abort_close_fd(att, abortive);
    release_plan_block(att);
    release_data_block(att);
    att->delay_armed = false;
    att->fin_pending = false;
    att->plan_wait = false;
    (void)set_result(att, D2_RESULT_CANCELLED);
    return D2_OK;
}

int d2_attempt_close(d2_attempt_t *att, uint64_t now_ms) {
    if (!attempt_valid(att)) { return D2_ERR_INVAL; }
    if (att->closed) { return D2_OK; }
    if (att->result == D2_RESULT_NONE) {
        (void)d2_attempt_cancel(att, now_ms);
        att->closed = true;
        return D2_OK;
    }
    if (att->result == D2_RESULT_APPLIED || att->result == D2_RESULT_NOT_APPLICABLE ||
        att->result == D2_RESULT_LOCAL_ERROR_CLEAN) {
        if (att->owned_data_pending) { (void)d2_attempt_owned_bytes_release(att); }
        release_plan_block(att);
        if (att->buf != NULL) { release_data_block(att); }
        att->closed = true;
        return D2_OK;
    }
    release_plan_block(att);
    release_data_block(att);
    att->closed = true;
    return D2_OK;
}

int d2_attempt_result(d2_attempt_t *att, enum d2_attempt_result *out) {
    if (!attempt_valid(att) || out == NULL) { return D2_ERR_INVAL; }
    if (att->result == D2_RESULT_NONE) { return D2_ERR_STATE; }
    if (att->result_delivered) { return D2_ERR_NOENT; }
    *out = att->result;
    att->result_delivered = true;
    return D2_OK;
}

enum d2_attempt_result d2_attempt_peek_result(const d2_attempt_t *att) {
    if (!attempt_valid(att)) { return D2_RESULT_NONE; }
    return att->result;
}

const char *d2_attempt_result_name(enum d2_attempt_result r) {
    switch (r) {
    case D2_RESULT_NONE: return "none";
    case D2_RESULT_NOT_APPLICABLE: return "not_applicable";
    case D2_RESULT_LOCAL_ERROR_CLEAN: return "local_error_clean";
    case D2_RESULT_APPLIED: return "applied";
    case D2_RESULT_LOCAL_ABORT: return "local_abort";
    case D2_RESULT_TRANSPORT_FAILURE: return "transport_failure";
    case D2_RESULT_CANCELLED: return "cancelled";
    default: return "unknown";
    }
}

enum d2_phase d2_attempt_phase(const d2_attempt_t *att) {
    if (!attempt_valid(att)) { return D2_PHASE_OPEN; }
    return att->phase;
}

int d2_attempt_fd(const d2_attempt_t *att) {
    if (!attempt_valid(att)) { return -1; }
    return att->fd;
}

const uint8_t *d2_attempt_owned_bytes(const d2_attempt_t *att, size_t *len) {
    if (len != NULL) { *len = 0; }
    if (!attempt_valid(att) || !att->owned_data_pending || att->buf == NULL) { return NULL; }
    if (len != NULL) { *len = att->accepted_len; }
    return att->buf;
}

bool d2_attempt_owned_bytes_release(d2_attempt_t *att) {
    if (!attempt_valid(att) || !att->owned_data_pending || att->buf == NULL) { return false; }
    bool ok = d2_quota_release(&att->data_q, att->buf);
    att->buf = NULL;
    att->buf_cap = 0;
    att->accepted_len = 0;
    att->owned_data_pending = false;
    return ok;
}

ssize_t d2_attempt_relay_send(d2_attempt_t *att, const void *data, size_t len) {
    if (!attempt_valid(att) || att->closed || att->phase != D2_PHASE_RELAY ||
        att->result != D2_RESULT_APPLIED || att->fd < 0 || att->io == NULL ||
        att->io->send == NULL || (len > 0 && data == NULL)) {
        errno = EINVAL;
        return -1;
    }
    return att->io->send(att->fd, data, len, 0);
}

ssize_t d2_attempt_relay_recv(d2_attempt_t *att, void *buf, size_t cap) {
    if (!attempt_valid(att) || att->closed || att->phase != D2_PHASE_RELAY ||
        att->result != D2_RESULT_APPLIED || att->fd < 0 || att->io == NULL ||
        att->io->recv == NULL || (cap > 0 && buf == NULL)) {
        errno = EINVAL;
        return -1;
    }
    return att->io->recv(att->fd, buf, cap, 0);
}
