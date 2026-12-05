#ifndef STEER_DSYDSM_H
#define STEER_DSYDSM_H

enum dsy_st { DSY_HOLD, DSY_PLAYED, DSY_SEALED, DSY_PASS, DSY_DONE };

enum dsy_ev {
    DSY_EV_BYTES,
    DSY_EV_HELLO_OK,
    DSY_EV_HELLO_CAP,
    DSY_EV_HELLO_TIMEOUT,
    DSY_EV_NONTLS,
    DSY_EV_NOSNI,
    DSY_EV_SRV_DATA,
    DSY_EV_SRV_ALERT,
    DSY_EV_READ_ERR,
    DSY_EV_PLAY_FAIL,
    DSY_EV_DEADLINE
};

enum dsy_act {
    DSY_ACT_HOLD,
    DSY_ACT_PLAY,
    DSY_ACT_PASSTHRU,
    DSY_ACT_WIN,
    DSY_ACT_SEAL_PASS,
    DSY_ACT_RETRY,
    DSY_ACT_FAIL_RESET
};

struct dsy_fsm {
    enum dsy_st st;
    int attempts_left;
};

enum dsy_act dsy_fsm_step(struct dsy_fsm *f, enum dsy_ev ev);

#endif
