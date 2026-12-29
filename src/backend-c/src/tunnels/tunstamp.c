#include "firc/tunstamp.h"

#include "firc/stamp.h"

uint64_t firc_tunstamp_state(uint64_t h, const firc_tun_state_t *st)
{
    h = firc_stamp_num(h, (uint64_t)st->status);
    h = firc_stamp_num(h, (uint64_t)st->since_ms);
    h = firc_stamp_num(h, (uint64_t)st->last_exit);
    h = firc_stamp_num(h, st->tcp_port);
    h = firc_stamp_num(h, st->uplink_ok);
    h = firc_stamp_str(h, st->why);
    h = firc_stamp_num(h, st->n_active);
    for (size_t i = 0; i < st->n_active && i < sizeof st->active / sizeof st->active[0]; i++) {
        h = firc_stamp_str(h, st->active[i]);
    }
    h = firc_stamp_num(h, st->n_ib);
    for (size_t i = 0; i < st->n_ib; i++) {
        h = firc_stamp_num(h, st->ib[i].port);
        h = firc_stamp_str(h, st->ib[i].state);
        h = firc_stamp_str(h, st->ib[i].why);
    }
    return h;
}

uint64_t firc_tunstamp_router(uint64_t h, const firc_opkgtun_seen_t *r)
{
    h = firc_stamp_num(h, (uint64_t)r->state);
    h = firc_stamp_num(h, r->saved);
    h = firc_stamp_str(h, r->error);
    h = firc_stamp_num(h, (uint64_t)r->policies);
    return firc_stamp_str(h, r->pol_error);
}

uint64_t firc_tunstamp_node(uint64_t h, const firc_tun_node_t *r)
{
    h = firc_stamp_str(h, r->key);
    h = firc_stamp_str(h, r->name);
    h = firc_stamp_str(h, r->source);
    h = firc_stamp_str(h, r->skip_reason);
    h = firc_stamp_num(h, r->is_new);
    h = firc_stamp_num(h, r->excluded);
    return firc_stamp_num(h, r->over_cap);
}

uint64_t firc_tunstamp_check(uint64_t h, const firc_tun_check_t *c)
{
    h = firc_stamp_num(h, c->ok);
    h = firc_stamp_text(h, c->why);
    h = firc_stamp_str(h, c->code);
    return firc_stamp_text(h, c->arg);
}

uint64_t firc_tunstamp_speed(uint64_t h, const firc_tun_speed_t *s)
{
    h = firc_stamp_bytes(h, &s->mbps, sizeof s->mbps);
    h = firc_stamp_num(h, s->admitted);
    h = firc_stamp_text(h, s->why);
    h = firc_stamp_str(h, s->code);
    return firc_stamp_text(h, s->arg);
}

uint64_t firc_tunstamp_bw(uint64_t h, const firc_tun_bw_state_t *b)
{
    h = firc_stamp_num(h, b->have);
    h = firc_stamp_num(h, b->running);
    return firc_stamp_str(h, b->mode);
}

uint64_t firc_tunstamp_sub(uint64_t h, const firc_tun_sub_state_t *s)
{
    h = firc_stamp_num(h, (uint64_t)s->last_ok_ms);
    h = firc_stamp_num(h, (uint64_t)s->last_try_ms);
    h = firc_stamp_str(h, s->error);
    h = firc_stamp_num(h, s->nodes);
    return firc_stamp_num(h, s->fetching);
}
