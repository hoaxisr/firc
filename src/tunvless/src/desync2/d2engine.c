#include "desync2/d2engine.h"

#include <errno.h>
#include <limits.h>
#include <string.h>
#include <sys/socket.h>

#include "osrand.h"

#define D2_RAW_STAGE_NONE 0u
#define D2_RAW_STAGE_FRAMES 1u
#define D2_RAW_STAGE_SUFFIX 2u

static int default_raw_rng(void *ud, uint8_t *out, size_t len) {
    (void)ud;
    if (out == NULL || len == 0 || len > 1024u) { return -1; }
    return os_rand_seed(out, (unsigned int)len) == 0 ? 0 : -1;
}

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
    if (att->raw_plan != NULL) {
        (void)d2_quota_release(&att->plan_q, att->raw_plan);
        att->raw_plan = NULL;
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

static bool ir_requires_raw(const firc_d2_ir_t *ir) {
    if (ir == NULL) { return false; }
    uint32_t req = 0;
    if (firc_d2_requirements_derive(ir, &req, NULL, 0) != FIRC_OK) { return false; }
    return (req & FIRC_D2_REQ_RAW_MASK) != 0;
}

/* 0 = unsupported/unknown/mixed same-profile, 1 = flow-only, 2 = raw-only. */
static int classify_selected_profile(const firc_d2_ir_t *ir, const firc_d2_profile_t *profile) {
    if (ir == NULL || profile == NULL) { return 0; }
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
        return 0;
    }
    bool flow = false;
    bool raw = false;
    for (uint32_t si = 0; si < (uint32_t)profile->stage_count; si++) {
        const firc_d2_stage_t *st = firc_d2_ir_stage(ir, pi, si);
        if (st == NULL) { return 0; }
        switch (st->kind) {
        case FIRC_D2_OP_SPLIT:
        case FIRC_D2_OP_TLSREC:
            flow = true;
            break;
        case FIRC_D2_OP_FAKE:
        case FIRC_D2_OP_MULTISPLIT:
        case FIRC_D2_OP_MULTIDISORDER:
            raw = true;
            break;
        default:
            return 0;
        }
    }
    if (flow && raw) { return 0; }
    if (raw) { return 2; }
    if (flow) { return 1; }
    return 0;
}

static void try_plan_raw(d2_attempt_t *att, uint64_t now_ms) {
    if (att->raw_plan == NULL) {
        void *mem = d2_quota_alloc(&att->plan_q, sizeof(d2_raw_plan_t));
        if (mem == NULL) {
            plan_wait_now(att, now_ms);
            return;
        }
        att->raw_plan = (d2_raw_plan_t *)mem;
    }
    char why[FIRC_STRATEGY_ERR_WHY_MAX];
    why[0] = '\0';
    enum d2_raw_attr_status as =
        d2_raw_attrs_read(att->raw_ops, att->fd, &att->raw_attrs, why, sizeof why);
    if (as != D2_RAW_ATTR_OK) {
        release_plan_block(att);
        finish_clean(att, D2_RESULT_LOCAL_ERROR_CLEAN);
        return;
    }
    enum d2_raw_plan_status ps =
        d2_raw_plan_build(att->ir, att->buf, att->accepted_len, att->dport,
                          &att->flight_view, att->raw_attrs.pmtu, att->raw_attrs.ts_ok != 0,
                          att->raw_plan);
    if (ps != D2_RAW_PLAN_OK) {
        release_plan_block(att);
        if (ps == D2_RAW_PLAN_NOT_APPLICABLE || ps == D2_RAW_PLAN_NO_TS) {
            finish_clean(att, D2_RESULT_NOT_APPLICABLE);
        } else {
            finish_clean(att, D2_RESULT_LOCAL_ERROR_CLEAN);
        }
        return;
    }
    if (att->raw_plan->magic != D2_RAW_PLAN_MAGIC || att->raw_plan->consumed == 0 ||
        att->raw_plan->consumed > att->accepted_len ||
        att->raw_plan->consumed != att->flight_view.flight_len) {
        release_plan_block(att);
        finish_clean(att, D2_RESULT_LOCAL_ERROR_CLEAN);
        return;
    }
    int perr = 0;
    enum d2_raw_peer_status psc = d2_raw_peer_check(att->raw_ops, att->fd, &perr);
    if (psc == D2_RAW_PEER_DATA || psc == D2_RAW_PEER_EOF) {
        release_plan_block(att);
        finish_clean(att, D2_RESULT_NOT_APPLICABLE);
        return;
    }
    if (psc != D2_RAW_PEER_NONE) {
        release_plan_block(att);
        finish_clean(att, D2_RESULT_LOCAL_ERROR_CLEAN);
        return;
    }
    if (att->buf_cap < D2_FLIGHT_MAX) {
        void *nb = d2_quota_grow(&att->data_q, att->buf, D2_FLIGHT_MAX, att->accepted_len);
        if (nb == NULL) {
            /* Retry attrs/plan/peer from scratch after the bounded admission wait. */
            release_plan_block(att);
            plan_wait_now(att, now_ms);
            return;
        }
        att->buf = (uint8_t *)nb;
        att->buf_cap = D2_FLIGHT_MAX;
    }
    if (!set_phase(att, D2_PHASE_READY_TO_COMMIT)) {
        release_plan_block(att);
        finish_clean(att, D2_RESULT_LOCAL_ERROR_CLEAN);
        return;
    }
    att->plan_wait = false;
}

static void try_plan(d2_attempt_t *att, uint64_t now_ms) {
    if (att->phase != D2_PHASE_PLANNING || att->result != D2_RESULT_NONE) { return; }
    if (d2_raw_strategy_passthrough_ipv6(att->ir, att->ipv6)) {
        /* Whole-IR raw strategy on IPv6: clean passthrough before any raw work. */
        release_plan_block(att);
        finish_clean(att, D2_RESULT_NOT_APPLICABLE);
        return;
    }
    if (att->path == D2_PATH_NONE) {
        if (ir_requires_raw(att->ir)) {
            if (d2_raw_ir_check(att->ir) != D2_RAW_PLAN_OK) {
                finish_clean(att, D2_RESULT_LOCAL_ERROR_CLEAN);
                return;
            }
            const firc_d2_profile_t *prof =
                d2_select_profile(att->ir, att->dport, att->flight_view.payload_bit);
            if (prof == NULL) {
                finish_clean(att, D2_RESULT_NOT_APPLICABLE);
                return;
            }
            int kind = classify_selected_profile(att->ir, prof);
            if (kind == 2) {
                att->path = D2_PATH_RAW;
            } else if (kind == 1) {
                att->path = D2_PATH_FLOW;
            } else {
                finish_clean(att, D2_RESULT_LOCAL_ERROR_CLEAN);
                return;
            }
        } else {
            att->path = D2_PATH_FLOW;
        }
    }
    if (att->path == D2_PATH_RAW) {
        try_plan_raw(att, now_ms);
        return;
    }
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

/* ------------------------------------------------------------------------- */
/* PR-5 S8 raw path helpers                                                  */
/* ------------------------------------------------------------------------- */

static void raw_abort_committed(d2_attempt_t *att, enum d2_attempt_result r) {
    if (att->result != D2_RESULT_NONE) { return; }
    int fd = (att->fd_active && att->fd >= 0) ? att->fd : -1;
    if (att->raw_ops != NULL) {
        d2_raw_attempt_abort(att->raw_ops, &att->repair, &att->raw_sock, fd);
    }
    bool repair_closed = (att->repair.magic == D2_REPAIR_MAGIC && att->repair.tcp_closed);
    if (att->fd_active && att->fd >= 0 && !repair_closed) {
        abort_close_fd(att, true);
    } else {
        att->fd = -1;
        att->fd_active = false;
    }
    release_plan_block(att);
    release_data_block(att);
    att->delay_armed = false;
    att->fin_pending = false;
    att->plan_wait = false;
    att->raw_stage = D2_RAW_STAGE_NONE;
    att->raw_lease_held = false;
    (void)set_result(att, r);
}

static void raw_finalize_applied(d2_attempt_t *att) {
    if (att->result != D2_RESULT_NONE) { return; }
    if (att->fin_pending && !att->fin_done) {
        int err = 0;
        if (do_shutdown(att, &err) != 0) {
            raw_abort_committed(att, is_transport_errno(err) ? D2_RESULT_TRANSPORT_FAILURE
                                                             : D2_RESULT_LOCAL_ABORT);
            return;
        }
        att->fin_done = true;
    }
    char why[FIRC_STRATEGY_ERR_WHY_MAX];
    why[0] = '\0';
    bool confirmed = false;
    (void)d2_repair_restore_sendbuf(att->raw_ops, &att->repair, att->fd, &confirmed, why,
                                    sizeof why);
    /* Move any still-active (unconfirmed restore) lease token to the attempt. */
    bool have_token = d2_repair_lease_take(&att->repair, &att->raw_lease_token);
    if (!set_phase(att, D2_PHASE_RELAY)) {
        /* Unreachable from COMMITTED in the transition table; fail safe. */
        if (have_token) {
            att->repair.lease = att->raw_lease_token;
            att->repair.lease_active = true;
            memset(&att->raw_lease_token, 0, sizeof att->raw_lease_token);
        }
        raw_abort_committed(att, D2_RESULT_LOCAL_ABORT);
        return;
    }
    att->raw_lease_held = have_token;
    if (!have_token) { memset(&att->raw_lease_token, 0, sizeof att->raw_lease_token); }
    release_plan_block(att);
    release_data_block(att);
    att->fd_active = false;
    att->delay_armed = false;
    att->plan_wait = false;
    att->raw_stage = D2_RAW_STAGE_NONE;
    (void)set_result(att, D2_RESULT_APPLIED);
}

static void raw_committed_pass(d2_attempt_t *att, uint64_t now_ms) {
    if (att->result != D2_RESULT_NONE) { return; }
    if (att->raw_stage == D2_RAW_STAGE_FRAMES) {
        if (att->raw_plan == NULL || att->raw_sock.fd < 0) {
            raw_abort_committed(att, D2_RESULT_LOCAL_ABORT);
            return;
        }
        enum d2_raw_send_status ss =
            d2_raw_send_step(&att->raw_sender, att->raw_ops, att->raw_sock.fd, att->raw_plan,
                             &att->raw_tuple, att->buf, att->accepted_len, att->ir, now_ms,
                             att->raw_frame, sizeof att->raw_frame);
        if (ss == D2_RAW_SEND_MORE || ss == D2_RAW_SEND_WAIT) { return; }
        if (ss == D2_RAW_SEND_TRANSPORT_ERROR) {
            raw_abort_committed(att, D2_RESULT_TRANSPORT_FAILURE);
            return;
        }
        if (ss != D2_RAW_SEND_OK) {
            /* DEADLINE, LOCAL_ERROR, INVAL: never clean/passthrough after commit. */
            raw_abort_committed(att, D2_RESULT_LOCAL_ABORT);
            return;
        }
        /* All plan frames are sent: close the raw fd before the normal suffix. */
        if (d2_raw_sock_close(att->raw_ops, &att->raw_sock) < 0) {
            raw_abort_committed(att, D2_RESULT_LOCAL_ABORT);
            return;
        }
        att->raw_stage = D2_RAW_STAGE_SUFFIX;
    }
    if (att->raw_stage == D2_RAW_STAGE_SUFFIX) {
        if (att->raw_plan == NULL) {
            raw_abort_committed(att, D2_RESULT_LOCAL_ABORT);
            return;
        }
        size_t consumed = (size_t)att->raw_plan->consumed;
        if (consumed > att->accepted_len) {
            raw_abort_committed(att, D2_RESULT_LOCAL_ABORT);
            return;
        }
        size_t quantum = 0;
        while (quantum < D2_QUANTUM_BYTES) {
            size_t total = att->accepted_len - consumed;
            if ((size_t)att->suffix_sent >= total) {
                raw_finalize_applied(att);
                return;
            }
            size_t off = consumed + (size_t)att->suffix_sent;
            size_t avail = total - (size_t)att->suffix_sent;
            size_t qrem = D2_QUANTUM_BYTES - quantum;
            size_t send_len = avail < qrem ? avail : qrem;
            if (send_len == 0) { return; }
            send_outcome_t o = do_send_some(att, att->buf + off, send_len);
            if (o.wrote > 0) {
                quantum += o.wrote;
                att->suffix_sent += (uint32_t)o.wrote;
                continue;
            }
            if (o.again) { return; }
            raw_abort_committed(att, is_transport_errno(o.err) ? D2_RESULT_TRANSPORT_FAILURE
                                                               : D2_RESULT_LOCAL_ABORT);
            return;
        }
    }
}

static void raw_commit_begin(d2_attempt_t *att, uint64_t now_ms) {
    if (att->raw_plan == NULL || att->raw_plan->magic != D2_RAW_PLAN_MAGIC ||
        att->raw_plan->consumed == 0 || att->raw_plan->consumed > att->accepted_len ||
        (size_t)att->raw_plan->consumed > D2_FLIGHT_MAX) {
        finish_clean(att, D2_RESULT_LOCAL_ERROR_CLEAN);
        return;
    }
    char why[FIRC_STRATEGY_ERR_WHY_MAX];
    why[0] = '\0';
    enum d2_raw_sock_status os =
        d2_raw_sock_open(att->raw_ops, &att->raw_attrs, att->raw_ledger, &att->raw_sock, why,
                         sizeof why);
    if (os != D2_RAW_SOCK_OK) {
        /* Failed open already closed any fd and released the fd token. */
        (void)d2_raw_sock_close(att->raw_ops, &att->raw_sock);
        finish_clean(att, D2_RESULT_LOCAL_ERROR_CLEAN);
        return;
    }
    d2_repair_init(&att->repair, att->raw_ledger);
    d2_repair_attach_raw(&att->repair, &att->raw_sock);
    why[0] = '\0';
    enum d2_repair_status rs = d2_repair_prepare(att->raw_ops, &att->repair, att->fd,
                                                 (size_t)att->raw_plan->consumed, why,
                                                 sizeof why);
    if (rs != D2_REPAIR_OK) {
        enum d2_repair_phase ph = d2_repair_phase(&att->repair);
        bool unsafe = d2_repair_committed(&att->repair) || ph != D2_REPAIR_IDLE ||
                      att->repair.lease_active;
        if (!unsafe) {
            /* Clean pre-commit refusal: close raw socket (fd token), never TCP fd. */
            d2_raw_attempt_abort(att->raw_ops, &att->repair, &att->raw_sock, att->fd);
            finish_clean(att, D2_RESULT_LOCAL_ERROR_CLEAN);
            return;
        }
        /* SNDBUF_UNCONFIRMED or committed error: no clean rollback is safe. */
        if (!set_phase(att, D2_PHASE_COMMITTED)) { att->phase = D2_PHASE_COMMITTED; }
        att->committed = true;
        raw_abort_committed(att, D2_RESULT_LOCAL_ABORT);
        return;
    }
    if (!set_phase(att, D2_PHASE_COMMITTED)) {
        /* Defensive: prepare already crossed the commit boundary. */
        att->phase = D2_PHASE_COMMITTED;
        att->committed = true;
        raw_abort_committed(att, D2_RESULT_LOCAL_ABORT);
        return;
    }
    att->committed = true;
    why[0] = '\0';
    rs = d2_repair_queue(att->raw_ops, &att->repair, att->fd, att->buf,
                         (size_t)att->raw_plan->consumed, why, sizeof why);
    if (rs != D2_REPAIR_OK) {
        raw_abort_committed(att, D2_RESULT_LOCAL_ABORT);
        return;
    }
    why[0] = '\0';
    rs = d2_repair_exit(att->raw_ops, &att->repair, att->fd, why, sizeof why);
    if (rs != D2_REPAIR_OK) {
        raw_abort_committed(att, D2_RESULT_LOCAL_ABORT);
        return;
    }
    d2_raw_tuple_from_attrs(&att->raw_attrs, att->repair.snd_nxt, att->repair.rcv_nxt,
                            &att->raw_tuple);
    uint64_t deadline = sat_add_ms(now_ms, (uint64_t)D2_RAW_ATTEMPT_DEADLINE_MS);
    d2_raw_sender_init(&att->raw_sender, now_ms, deadline, att->rng, att->rng_ud);
    att->raw_stage = D2_RAW_STAGE_FRAMES;
    raw_committed_pass(att, now_ms);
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
    att->path = D2_PATH_NONE;
    att->raw_stage = D2_RAW_STAGE_NONE;
    att->raw_sock.fd = -1;
    att->raw_ops = cfg->raw_ops != NULL ? cfg->raw_ops : &d2_raw_ops_sys;
    if (cfg->raw_ledger != NULL) {
        att->raw_ledger = cfg->raw_ledger;
    } else {
        d2_lease_ledger_init(&att->local_raw_ledger);
        att->raw_ledger = &att->local_raw_ledger;
    }
    att->rng = cfg->rng != NULL ? cfg->rng : default_raw_rng;
    att->rng_ud = cfg->rng != NULL ? cfg->rng_ud : NULL;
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
        if (!att->plan_wait || now_ms >= att->retry_at_ms) {
            try_plan(att, now_ms);
        }
        return D2_OK;
    case D2_PHASE_READY_TO_COMMIT:
        if (att->path == D2_PATH_RAW) {
            raw_commit_begin(att, now_ms);
            return D2_OK;
        }
        if (!set_phase(att, D2_PHASE_COMMITTED)) { return D2_ERR_STATE; }
        att->committed = true;
        arm_step_delay(att, now_ms);
        write_pass(att, now_ms);
        return D2_OK;
    case D2_PHASE_COMMITTED:
        if (att->path == D2_PATH_RAW) {
            raw_committed_pass(att, now_ms);
        } else {
            write_pass(att, now_ms);
        }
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
        if (att->path == D2_PATH_RAW) {
            if (att->raw_stage == D2_RAW_STAGE_FRAMES) {
                int nms = 0;
                if (d2_raw_sender_next_ms(&att->raw_sender, now_ms, &nms) != D2_OK || nms < 0) {
                    nms = 0;
                }
                *next_ms = nms;
            } else {
                *next_ms = 0;
            }
            return D2_OK;
        }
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
    if (att->phase == D2_PHASE_COMMITTED && att->path == D2_PATH_RAW) {
        raw_abort_committed(att, D2_RESULT_CANCELLED);
        return D2_OK;
    }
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
    if (att->result == D2_RESULT_APPLIED && att->raw_lease_held) {
        /* Owner must take the active raw lease token before closing the attempt. */
        return D2_ERR_STATE;
    }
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

bool d2_attempt_raw_lease_active(const d2_attempt_t *att) {
    return attempt_valid(att) && att->raw_lease_held;
}

bool d2_attempt_take_raw_lease(d2_attempt_t *att, d2_raw_lease_t *out) {
    if (out != NULL) { memset(out, 0, sizeof *out); }
    if (!attempt_valid(att) || out == NULL || att->result != D2_RESULT_APPLIED ||
        !att->raw_lease_held) {
        return false;
    }
    *out = att->raw_lease_token;
    memset(&att->raw_lease_token, 0, sizeof att->raw_lease_token);
    att->raw_lease_held = false;
    return true;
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
