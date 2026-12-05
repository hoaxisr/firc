#include <stdio.h>
#include "unit.h"
#include "../src/desync/dsydsm.h"

static void cell(const char *name, enum dsy_st st, int left, enum dsy_ev ev,
                 enum dsy_act act, enum dsy_st nst, int nleft) {
    struct dsy_fsm f = { st, left };
    enum dsy_act a = dsy_fsm_step(&f, ev);
    char buf[96];
    snprintf(buf, sizeof buf, "%s act", name);
    check(buf, act, a);
    snprintf(buf, sizeof buf, "%s st", name);
    check(buf, nst, f.st);
    snprintf(buf, sizeof buf, "%s left", name);
    check(buf, nleft, f.attempts_left);
}

int main(void) {
    cell("hold_bytes_holds", DSY_HOLD, 3, DSY_EV_BYTES, DSY_ACT_HOLD, DSY_HOLD, 3);
    cell("hold_hello_ok_plays", DSY_HOLD, 3, DSY_EV_HELLO_OK, DSY_ACT_PLAY, DSY_PLAYED, 3);
    cell("hold_hello_cap_passes", DSY_HOLD, 3, DSY_EV_HELLO_CAP, DSY_ACT_PASSTHRU, DSY_PASS, 3);
    cell("hold_hello_timeout_passes", DSY_HOLD, 3, DSY_EV_HELLO_TIMEOUT, DSY_ACT_PASSTHRU, DSY_PASS, 3);
    cell("hold_nontls_passes", DSY_HOLD, 3, DSY_EV_NONTLS, DSY_ACT_PASSTHRU, DSY_PASS, 3);
    cell("hold_nosni_passes", DSY_HOLD, 3, DSY_EV_NOSNI, DSY_ACT_PASSTHRU, DSY_PASS, 3);
    cell("hold_srv_data_passes", DSY_HOLD, 3, DSY_EV_SRV_DATA, DSY_ACT_PASSTHRU, DSY_PASS, 3);
    cell("hold_srv_alert_passes", DSY_HOLD, 3, DSY_EV_SRV_ALERT, DSY_ACT_PASSTHRU, DSY_PASS, 3);
    cell("hold_read_err_resets", DSY_HOLD, 3, DSY_EV_READ_ERR, DSY_ACT_FAIL_RESET, DSY_DONE, 3);
    cell("hold_play_fail_resets", DSY_HOLD, 3, DSY_EV_PLAY_FAIL, DSY_ACT_FAIL_RESET, DSY_DONE, 3);
    cell("hold_deadline_passes", DSY_HOLD, 3, DSY_EV_DEADLINE, DSY_ACT_PASSTHRU, DSY_PASS, 3);

    cell("played_srv_data_wins", DSY_PLAYED, 3, DSY_EV_SRV_DATA, DSY_ACT_WIN, DSY_DONE, 3);
    cell("played_srv_data_wins_last", DSY_PLAYED, 1, DSY_EV_SRV_DATA, DSY_ACT_WIN, DSY_DONE, 1);
    cell("played_srv_alert_seals", DSY_PLAYED, 3, DSY_EV_SRV_ALERT, DSY_ACT_SEAL_PASS, DSY_SEALED, 3);
    cell("played_srv_alert_seals_last", DSY_PLAYED, 1, DSY_EV_SRV_ALERT, DSY_ACT_SEAL_PASS, DSY_SEALED, 1);
    cell("played_read_err_retries", DSY_PLAYED, 3, DSY_EV_READ_ERR, DSY_ACT_RETRY, DSY_HOLD, 2);
    cell("played_play_fail_retries", DSY_PLAYED, 3, DSY_EV_PLAY_FAIL, DSY_ACT_RETRY, DSY_HOLD, 2);
    cell("played_deadline_retries", DSY_PLAYED, 3, DSY_EV_DEADLINE, DSY_ACT_RETRY, DSY_HOLD, 2);
    cell("played_read_err_retries_at_2", DSY_PLAYED, 2, DSY_EV_READ_ERR, DSY_ACT_RETRY, DSY_HOLD, 1);
    cell("played_read_err_last_resets", DSY_PLAYED, 1, DSY_EV_READ_ERR, DSY_ACT_FAIL_RESET, DSY_DONE, 1);
    cell("played_play_fail_last_resets", DSY_PLAYED, 1, DSY_EV_PLAY_FAIL, DSY_ACT_FAIL_RESET, DSY_DONE, 1);
    cell("played_deadline_last_resets", DSY_PLAYED, 1, DSY_EV_DEADLINE, DSY_ACT_FAIL_RESET, DSY_DONE, 1);
    cell("played_bytes_holds", DSY_PLAYED, 3, DSY_EV_BYTES, DSY_ACT_HOLD, DSY_PLAYED, 3);
    cell("played_hello_ok_holds", DSY_PLAYED, 3, DSY_EV_HELLO_OK, DSY_ACT_HOLD, DSY_PLAYED, 3);
    cell("played_nontls_holds", DSY_PLAYED, 3, DSY_EV_NONTLS, DSY_ACT_HOLD, DSY_PLAYED, 3);

    cell("sealed_read_err_records_passes_no_reset", DSY_SEALED, 3, DSY_EV_READ_ERR, DSY_ACT_PASSTHRU, DSY_DONE, 3);
    cell("sealed_play_fail_records_passes_no_reset", DSY_SEALED, 3, DSY_EV_PLAY_FAIL, DSY_ACT_PASSTHRU, DSY_DONE, 3);
    cell("sealed_deadline_records_passes_no_reset", DSY_SEALED, 3, DSY_EV_DEADLINE, DSY_ACT_PASSTHRU, DSY_DONE, 3);
    cell("sealed_srv_data_stays", DSY_SEALED, 3, DSY_EV_SRV_DATA, DSY_ACT_HOLD, DSY_SEALED, 3);
    cell("sealed_bytes_stays", DSY_SEALED, 3, DSY_EV_BYTES, DSY_ACT_HOLD, DSY_SEALED, 3);

    cell("played_hello_cap_holds", DSY_PLAYED, 3, DSY_EV_HELLO_CAP, DSY_ACT_HOLD, DSY_PLAYED, 3);
    cell("played_hello_timeout_holds", DSY_PLAYED, 3, DSY_EV_HELLO_TIMEOUT, DSY_ACT_HOLD, DSY_PLAYED, 3);
    cell("played_nosni_holds", DSY_PLAYED, 3, DSY_EV_NOSNI, DSY_ACT_HOLD, DSY_PLAYED, 3);
    cell("played_zero_left_read_err_resets", DSY_PLAYED, 0, DSY_EV_READ_ERR, DSY_ACT_FAIL_RESET, DSY_DONE, 0);

    cell("pass_bytes_stays", DSY_PASS, 3, DSY_EV_BYTES, DSY_ACT_PASSTHRU, DSY_PASS, 3);
    cell("pass_srv_data_stays", DSY_PASS, 3, DSY_EV_SRV_DATA, DSY_ACT_PASSTHRU, DSY_PASS, 3);
    cell("pass_read_err_stays", DSY_PASS, 3, DSY_EV_READ_ERR, DSY_ACT_PASSTHRU, DSY_PASS, 3);
    cell("pass_hello_ok_stays", DSY_PASS, 3, DSY_EV_HELLO_OK, DSY_ACT_PASSTHRU, DSY_PASS, 3);
    cell("pass_deadline_stays", DSY_PASS, 3, DSY_EV_DEADLINE, DSY_ACT_PASSTHRU, DSY_PASS, 3);
    cell("done_bytes_passes", DSY_DONE, 3, DSY_EV_BYTES, DSY_ACT_PASSTHRU, DSY_DONE, 3);
    cell("done_srv_data_passes", DSY_DONE, 3, DSY_EV_SRV_DATA, DSY_ACT_PASSTHRU, DSY_DONE, 3);
    cell("done_read_err_passes", DSY_DONE, 3, DSY_EV_READ_ERR, DSY_ACT_PASSTHRU, DSY_DONE, 3);
    cell("done_deadline_passes", DSY_DONE, 3, DSY_EV_DEADLINE, DSY_ACT_PASSTHRU, DSY_DONE, 3);
    cell("done_hello_ok_passes", DSY_DONE, 3, DSY_EV_HELLO_OK, DSY_ACT_PASSTHRU, DSY_DONE, 3);

    struct dsy_fsm f = { DSY_HOLD, 3 };
    check("walk hello", DSY_ACT_PLAY, dsy_fsm_step(&f, DSY_EV_HELLO_OK));
    check("walk retry1", DSY_ACT_RETRY, dsy_fsm_step(&f, DSY_EV_READ_ERR));
    check("walk hello2", DSY_ACT_PLAY, dsy_fsm_step(&f, DSY_EV_HELLO_OK));
    check("walk retry2", DSY_ACT_RETRY, dsy_fsm_step(&f, DSY_EV_DEADLINE));
    check("walk hello3", DSY_ACT_PLAY, dsy_fsm_step(&f, DSY_EV_HELLO_OK));
    check("walk exhausted", DSY_ACT_FAIL_RESET, dsy_fsm_step(&f, DSY_EV_PLAY_FAIL));
    check("walk done", DSY_DONE, f.st);
    check("walk left", 1, f.attempts_left);
    return unit_done("dsydsmmatch");
}
