#include "dsyadapter_d1.h"

#include <errno.h>
#include <stddef.h>
#include <string.h>

#include "dsyflow.h"

static void ad1_copy_reason(struct pol_result *out, const char *reason) {
    if (out == NULL) { return; }
    memset(out->reason, 0, sizeof out->reason);
    if (reason == NULL || reason[0] == '\0') { return; }
    size_t n = strlen(reason);
    if (n >= sizeof out->reason) { n = sizeof out->reason - 1u; }
    memcpy(out->reason, reason, n);
    out->reason[n] = '\0';
}

static void ad1_zero(struct pol_result *out) {
    if (out != NULL) { memset(out, 0, sizeof *out); }
}

void dsy_ad1_result_win(struct pol_result *out, uint32_t latency_ms) {
    if (out == NULL) { return; }
    ad1_zero(out);
    out->outcome = (uint8_t)POL_WIN;
    out->mutated = 1u;
    out->retry_scope = (uint8_t)POL_RETRY_NONE;
    out->latency_ms = latency_ms;
    ad1_copy_reason(out, "ok");
}

void dsy_ad1_result_loss(struct pol_result *out, const char *reason, uint32_t latency_ms,
                         uint8_t mutated, uint8_t retry_scope) {
    if (out == NULL) { return; }
    ad1_zero(out);
    out->outcome = (uint8_t)POL_TRANSPORT_FAIL;
    out->mutated = mutated;
    out->retry_scope = retry_scope;
    out->latency_ms = latency_ms;
    ad1_copy_reason(out, reason != NULL && reason[0] != '\0' ? reason : "bad");
}

void dsy_ad1_result_na(struct pol_result *out) {
    if (out == NULL) { return; }
    ad1_zero(out);
    out->outcome = (uint8_t)POL_NOT_APPLICABLE;
    out->mutated = 0u;
    out->retry_scope = (uint8_t)POL_RETRY_NONE;
}

void dsy_ad1_result_local(struct pol_result *out, const char *reason, uint8_t mutated,
                          uint8_t retry_scope) {
    if (out == NULL) { return; }
    ad1_zero(out);
    out->outcome = (uint8_t)POL_LOCAL_ERROR;
    out->mutated = mutated;
    out->retry_scope = retry_scope;
    ad1_copy_reason(out, reason != NULL && reason[0] != '\0' ? reason : "local");
}

void dsy_ad1_result_play_fail(struct pol_result *out) {
    dsy_ad1_result_loss(out, "play", 0u, 1u, (uint8_t)POL_RETRY_NONE);
}

int dsy_ad1_play_is_skip(int rc, int err) {
    if (rc == -2 || rc == DSY_ENOTS) { return 1; }
    if (rc == -1 && err == EMSGSIZE) { return 1; }
    return 0;
}

enum dsy_ad1_play_class dsy_ad1_play_map(int rc, int err, struct pol_result *out) {
    if (rc == 0) { return DSY_AD1_PLAY_OK; }
    if (dsy_ad1_play_is_skip(rc, err)) {
        dsy_ad1_result_na(out);
        return DSY_AD1_PLAY_SKIP;
    }
    dsy_ad1_result_play_fail(out);
    return DSY_AD1_PLAY_FAIL;
}

void dsy_ad1_tcp_first_byte(unsigned char first_byte, uint32_t latency_ms, struct pol_result *out) {
    if (first_byte == 0x15u) {
        dsy_ad1_result_loss(out, "alert", latency_ms, 1u, (uint8_t)POL_RETRY_NONE);
    } else {
        dsy_ad1_result_win(out, latency_ms);
    }
}

void dsy_ad1_read_fail(const char *reason, uint32_t latency_ms, struct pol_result *out) {
    dsy_ad1_result_loss(out, reason, latency_ms, 1u, (uint8_t)POL_RETRY_NONE);
}

int dsy_ad1_tls_reply_map(int verdict, const char *reason, uint32_t latency_ms,
                          struct pol_result *out) {
    if (verdict > 0) {
        dsy_ad1_result_win(out, latency_ms);
        return 1;
    }
    if (verdict < 0) {
        dsy_ad1_result_loss(out, reason, latency_ms, 1u, (uint8_t)POL_RETRY_NONE);
        return -1;
    }
    ad1_zero(out);
    return 0;
}

const char *dsy_ad1_dial_reason(int err) {
    switch (err) {
    case ETIMEDOUT:
        return "timeout";
    case ECONNREFUSED:
    case EHOSTUNREACH:
    case ENETUNREACH:
    case ECONNRESET:
        return "connect";
    default:
        return NULL;
    }
}
