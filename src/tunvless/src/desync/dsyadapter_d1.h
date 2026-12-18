#ifndef TUNVLESS_DSYADAPTER_D1_H
#define TUNVLESS_DSYADAPTER_D1_H

#include <stdint.h>

#include "dsypolicy.h"

/*
 * Desync1 policy adapter classification helpers (PR-6 WP3).
 *
 * The legacy D1 engine (dsy_golden/dsy_play/dsy_play_bounded/dsy_qgolden/
 * dsyq_plan/dsy_qsend/dsyl_tls_hello/dsyq_server_answer) is never modified.
 * This adapter maps its existing return codes and reply observations onto the
 * shared pol_result contract while preserving the frozen D1 classification
 * exactly (POLICY §6 / map §2.5):
 *   - skip codes (-2, DSY_ENOTS, rc==-1 && errno==EMSGSIZE) -> NOT_APPLICABLE,
 *     mutated=0, no statistics;
 *   - any other rc==-1 / play failure -> TRANSPORT_FAIL reason "play"
 *     (D1 compatibility exception), mutated=1, retry_scope NONE;
 *   - win -> WIN reason "ok", mutated=1;
 *   - D1 local dial failure with no network reason stays outside strategy
 *     verdicts (caller returns won=-1 in learner / plain host loss in live);
 *   - fallback flow win/loss never produces a strategy verdict.
 */

enum dsy_ad1_play_class {
    DSY_AD1_PLAY_OK = 0,   /* rc == 0: strategy applied, wait for reply */
    DSY_AD1_PLAY_SKIP = 1, /* NOT_APPLICABLE (unmutated skip) */
    DSY_AD1_PLAY_FAIL = 2  /* TRANSPORT_FAIL reason "play" */
};

void dsy_ad1_result_win(struct pol_result *out, uint32_t latency_ms);
void dsy_ad1_result_loss(struct pol_result *out, const char *reason, uint32_t latency_ms,
                         uint8_t mutated, uint8_t retry_scope);
void dsy_ad1_result_na(struct pol_result *out);
void dsy_ad1_result_local(struct pol_result *out, const char *reason, uint8_t mutated,
                          uint8_t retry_scope);
void dsy_ad1_result_play_fail(struct pol_result *out);

/* Map dsy_play()/dsyl_play_bounded() rc/errno; fills *out when not OK. */
enum dsy_ad1_play_class dsy_ad1_play_map(int rc, int err, struct pol_result *out);
int dsy_ad1_play_is_skip(int rc, int err);

/* Live TCP first reply byte: 0x15 is a TLS alert loss, anything else is win. */
void dsy_ad1_tcp_first_byte(unsigned char first_byte, uint32_t latency_ms, struct pol_result *out);
void dsy_ad1_read_fail(const char *reason, uint32_t latency_ms, struct pol_result *out);

/* Probe reply: dsyl_tls_verdict() result (1 win, -1 loss, 0 need more bytes). */
int dsy_ad1_tls_reply_map(int verdict, const char *reason, uint32_t latency_ms,
                          struct pol_result *out);

/* Network connect failure reason or NULL for local errors (same mapping as
 * legacy dsycat_dial_reason). */
const char *dsy_ad1_dial_reason(int err);

#endif
