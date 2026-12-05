#include "dsydsm.h"

static enum dsy_act hold_step(struct dsy_fsm *f, enum dsy_ev ev) {
    switch (ev) {
    case DSY_EV_BYTES:
        return DSY_ACT_HOLD;
    case DSY_EV_HELLO_OK:
        f->st = DSY_PLAYED;
        return DSY_ACT_PLAY;
    case DSY_EV_READ_ERR:
    case DSY_EV_PLAY_FAIL:
        f->st = DSY_DONE;
        return DSY_ACT_FAIL_RESET;
    default:
        f->st = DSY_PASS;
        return DSY_ACT_PASSTHRU;
    }
}

static enum dsy_act played_step(struct dsy_fsm *f, enum dsy_ev ev) {
    switch (ev) {
    case DSY_EV_SRV_DATA:
        f->st = DSY_DONE;
        return DSY_ACT_WIN;
    case DSY_EV_SRV_ALERT:
        f->st = DSY_SEALED;
        return DSY_ACT_SEAL_PASS;
    case DSY_EV_READ_ERR:
    case DSY_EV_PLAY_FAIL:
    case DSY_EV_DEADLINE:
        if (f->attempts_left > 1) {
            f->attempts_left--;
            f->st = DSY_HOLD;
            return DSY_ACT_RETRY;
        }
        f->st = DSY_DONE;
        return DSY_ACT_FAIL_RESET;
    default:
        return DSY_ACT_HOLD;
    }
}

static enum dsy_act sealed_step(struct dsy_fsm *f, enum dsy_ev ev) {
    if (ev == DSY_EV_READ_ERR || ev == DSY_EV_PLAY_FAIL || ev == DSY_EV_DEADLINE) {
        f->st = DSY_DONE;
        return DSY_ACT_PASSTHRU;
    }
    return DSY_ACT_HOLD;
}

enum dsy_act dsy_fsm_step(struct dsy_fsm *f, enum dsy_ev ev) {
    switch (f->st) {
    case DSY_HOLD:
        return hold_step(f, ev);
    case DSY_PLAYED:
        return played_step(f, ev);
    case DSY_SEALED:
        return sealed_step(f, ev);
    case DSY_PASS:
        return DSY_ACT_PASSTHRU;
    case DSY_DONE:
        break;
    }
    return DSY_ACT_PASSTHRU;
}
