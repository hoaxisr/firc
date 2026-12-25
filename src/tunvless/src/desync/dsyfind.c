#include "dsyfind.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define COUNT(a) (sizeof(a) / sizeof *(a))
#define FOOLS 25
#define QUICK_FOOLS 13
#define HOSTS 6
#define QUICK_HOSTS 2
#define QUICK_FAKES 2

#define FINDS_ENOUGH 10
#define LOSSES_MAX 100
#define DEAF_MAX 10
#define UNSENT_MAX 10
#define CONTROL_TRIES 3
#define CONTROL_PAUSE_MS 30000

enum { URGENT = 2, MADE_CUTS = 18, MADE_FAKES = 125, MADE_HOSTS = 300, MADE_FAKES_CUTS = 2250, MADE_FAKED = 400, MADE_ODD = 10, MADE_REPEATS = 8 };
enum {
    MADE_N = MADE_CUTS + MADE_FAKES + MADE_HOSTS + MADE_FAKES_CUTS + MADE_FAKED + MADE_ODD + MADE_REPEATS,
    RAW_N = URGENT + DSYF_CATALOGUE_N + MADE_N,
};
enum { QUIC_DECOYS = 84, QUIC_LINES = 12, QUIC_FRAGMENTS = 9, QUIC_N = QUIC_DECOYS + QUIC_LINES + QUIC_FRAGMENTS };

static const char *const cutters[] = {"multisplit", "multidisorder"};
static const char *const fakers[] = {"fakedsplit", "fakeddisorder"};
static const char *const cuts[] = {"2", "1", "sniext+1", "sniext+4", "host+1", "midsld", "1,midsld", "1,midsld,1220",
                                   "1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1"};
static const char *const fooling[] = {"tcp_md5", "badsum", "tcp_seq=-3000", "tcp_seq=1000000", "tcp_ack=-66000:tcp_ts_up",
                                      "tcp_ts=-1000", "tcp_flags_unset=ACK", "tcp_flags_set=SYN"};
static const char *const fakes[] = {
    "fake:blob=fake_default_tls:$",
    "fake:blob=0x00000000:$",
    "fake:blob=0x00000000:$ fake:blob=fake_default_tls:$:tls_mod=rnd,dupsid",
    "multisplit:blob=fake_default_tls:$:pos=2:nodrop",
    "fake:blob=fake_default_tls:$:tls_mod=rnd,dupsid,padencap",
};
static const char *const hosts[HOSTS] = {"", "midhost=midsld:", "nofake1:", "nofake2:", "nofake1:midhost=midsld:", "nofake2:midhost=midsld:"};
static const char *const urgent[URGENT] = {"oob:urp=midsld", "oob:urp=b"};
static const char *const odd[] = {
    "tcpseg:pos=0,-1:seqovl=1 drop",
    "multisplit:pos=10:seqovl=1",
    "multisplit:pos=10,sniext+1:seqovl=1",
    "multisplit:pos=10,sniext+4:seqovl=1",
    "multisplit:pos=10,midsld:seqovl=1",
    "multidisorder:pos=2:seqovl=1",
    "multidisorder:pos=sniext+1:seqovl=sniext",
    "multidisorder:pos=sniext+4:seqovl=sniext+3",
    "multidisorder:pos=midsld:seqovl=midsld-1",
    "multidisorder:pos=2,midsld:seqovl=1",
};
static const char *const quic_packets[] = {
    "quic_initial",
    "quic_initial2",
    "quic_initial4",
    "quic_initial7",
    "quic_initial8",
    "quic_initial_facebook_com",
    "quic_initial_facebook_com_quiche",
    "quic_initial_rr1---sn-xguxaxjvh-n8me_googlevideo_com_kyber_1",
    "quic_initial_rr1---sn-xguxaxjvh-n8me_googlevideo_com_kyber_2",
    "quic_initial_rr2---sn-gvnuxaxjvh-o8ge_googlevideo_com",
    "quic_initial_rutracker_org",
    "quic_initial_rutracker_org_kyber_1",
    "quic_initial_rutracker_org_kyber_2",
    "quic_initial_vk_com",
};
static const char *const quic_decoys[] = {"repeats=6",          "repeats=2",          "repeats=11",
                                          "repeats=6:ip_ttl=4", "repeats=6:ip_ttl=7", "repeats=6 udplen:increment=8"};
static const char *const quic_lines[] = {
    "fake:blob=fake_default_quic:repeats=6",
    "fake:blob=fake_default_quic:repeats=11",
    "fake:blob=fake_default_quic:repeats=2",
    "fake:blob=fake_default_quic:repeats=4",
    "fake:blob=fake_default_quic:repeats=5",
    "fake:blob=fake_default_quic:repeats=10",
    "fake:blob=fake_default_quic:repeats=16",
    "fake:blob=fake_default_quic:repeats=20",
    "fake:blob=0x00000000000000000000000000000000:repeats=6",
    "fake:blob=fake_default_quic:repeats=6 udplen:increment=2",
    "udplen:increment=2",
    "udplen:increment=8",
};
static const int quic_fragments[] = {8, 16, 32, 64, 88};

_Static_assert(MADE_CUTS == COUNT(cutters) * COUNT(cuts), "cuts");
_Static_assert(MADE_FAKES == FOOLS * COUNT(fakes), "fakes");
_Static_assert(MADE_HOSTS == FOOLS * 2 * HOSTS, "hosts");
_Static_assert(MADE_FAKES_CUTS == MADE_CUTS * MADE_FAKES, "fakes before cuts");
_Static_assert(MADE_FAKED == COUNT(fakers) * (COUNT(cuts) - 1) * FOOLS, "faked cuts");
_Static_assert(MADE_ODD == COUNT(odd), "odd ones");
_Static_assert(QUIC_DECOYS == COUNT(quic_packets) * COUNT(quic_decoys), "quic decoys");
_Static_assert(QUIC_LINES == COUNT(quic_lines), "quic lines");
_Static_assert(QUIC_FRAGMENTS == 2 * COUNT(quic_fragments) - 1, "quic fragments");

struct item {
    uint16_t raw, turn, family;
};

struct family {
    uint64_t hash;
    uint16_t turns, left;
    uint8_t over;
};

struct dsyf {
    enum dsyf_set set;
    size_t parts, raw_n, raw_at, n, at, total, families;
    struct family *family;
    struct item item[];
};

static size_t digit(size_t *i, size_t base) {
    size_t d = *i % base;
    *i /= base;
    return d;
}

static void fool_name(size_t i, char out[32]) {
    if (i < COUNT(fooling)) snprintf(out, 32, "%s", fooling[i]);
    else if (i < QUICK_FOOLS) snprintf(out, 32, "ip_autottl=-%zu,3-20", i - COUNT(fooling) + 1);
    else snprintf(out, 32, "ip_ttl=%zu", i - QUICK_FOOLS + 1);
}

static int make_stages(size_t i, char *out, size_t cap, char fool[32]) {
    size_t f, v, p;
    if (i < URGENT) {
        snprintf(out, cap, "%s", urgent[i]);
        return 1;
    }
    i -= URGENT;
    if (i < DSYF_CATALOGUE_N) {
        snprintf(out, cap, "%s", dsyf_catalogue[i]);
        return 1;
    }
    i -= DSYF_CATALOGUE_N;
    if (i < MADE_CUTS) {
        p = digit(&i, COUNT(cuts));
        snprintf(out, cap, "%s:pos=%s", cutters[i], cuts[p]);
        return 1;
    }
    i -= MADE_CUTS;
    if (i < MADE_FAKES) {
        v = digit(&i, COUNT(fakes));
        fool_name(i, fool);
        snprintf(out, cap, "%s", fakes[v]);
        return i < QUICK_FOOLS;
    }
    i -= MADE_FAKES;
    if (i < MADE_HOSTS) {
        v = digit(&i, HOSTS);
        p = digit(&i, 2);
        fool_name(i, fool);
        snprintf(out, cap, "hostfakesplit:%s%s$", p ? "disorder_after:" : "", hosts[v]);
        return i < QUICK_FOOLS && !p && v < QUICK_HOSTS;
    }
    i -= MADE_HOSTS;
    if (i < MADE_FAKES_CUTS) {
        v = digit(&i, COUNT(fakes));
        f = digit(&i, FOOLS);
        p = digit(&i, COUNT(cuts));
        fool_name(f, fool);
        snprintf(out, cap, "%s %s:pos=%s", fakes[v], cutters[i], cuts[p]);
        return f < QUICK_FOOLS && v < QUICK_FAKES && (p == 0 || p == 5 || p == 6);
    }
    i -= MADE_FAKES_CUTS;
    if (i < MADE_FAKED) {
        f = digit(&i, FOOLS);
        p = digit(&i, COUNT(cuts) - 1);
        fool_name(f, fool);
        snprintf(out, cap, "%s:pos=%s:$", fakers[i], cuts[p == 7 ? 8 : p]);
        return 0;
    }
    i -= MADE_FAKED;
    if (i < MADE_ODD) {
        snprintf(out, cap, "%s", odd[i]);
        return 1;
    }
    i -= MADE_ODD;
    static const int repeats[] = {1, 20, 100, 260};
    snprintf(out, cap, "tcpseg:pos=%s:ip_id=rnd:repeats=%d", i % 2 ? "0,midsld" : "0,1", repeats[i / 2]);
    return 0;
}

static int make_quic(size_t i, char *out, size_t cap) {
    if (i < QUIC_DECOYS) {
        size_t p = digit(&i, COUNT(quic_packets));
        snprintf(out, cap, "fake:blob=%s:%s", quic_packets[p], quic_decoys[i]);
        return 1;
    }
    i -= QUIC_DECOYS;
    if (i < QUIC_LINES) {
        snprintf(out, cap, "%s", quic_lines[i]);
        return 1;
    }
    i -= QUIC_LINES;
    snprintf(out, cap, "%ssend:ipfrag:ipfrag_pos_udp=%d drop", i < COUNT(quic_fragments) ? "" : "fake:blob=fake_default_quic:repeats=20 ",
             quic_fragments[i % COUNT(quic_fragments)]);
    return 0;
}

static int is_urgent(const struct dsyf *f, size_t raw) { return f->set != DSYF_QUIC && raw < URGENT; }

static int make(const struct dsyf *f, size_t i, char *out, size_t cap) {
    char stages[DSYF_TEXT_MAX], fool[32] = "";
    int first = f->set == DSYF_QUIC ? make_quic(i, stages, sizeof stages) : make_stages(i, stages, sizeof stages, fool);
    size_t n = (size_t)snprintf(out, cap, "%s", f->set == DSYF_QUIC ? "--filter-udp=443 " : is_urgent(f, i) ? "--in-range=-s1 " : "");
    for (const char *p = stages; *p; p++) {
        char one[2] = {*p, 0};
        const char *add = *p == '$' ? fool : one;
        if (p == stages || *p == ' ') n += (size_t)snprintf(out + n, cap - n, "%s--lua-desync=", *p == ' ' ? " " : "");
        if (n < cap && *p != ' ') n += (size_t)snprintf(out + n, cap - n, "%s", add);
        if (n >= cap) break;
    }
    return first;
}

static int raw_step(struct dsyf *f, char *text, size_t cap, size_t *raw) {
    while (f->raw_at < f->parts * f->raw_n) {
        size_t i = f->raw_at++;
        *raw = i % f->raw_n;
        if (make(f, *raw, text, cap) == (i < f->raw_n)) return 1;
    }
    return 0;
}

int dsyf_raw_next(struct dsyf *f, char *text, size_t cap) {
    size_t raw;
    return raw_step(f, text, cap, &raw);
}

static uint64_t family_hash(const struct dsy_profile *p) {
    struct dsy_profile f = *p;
    for (int i = 0; i < f.nstages; i++) {
        struct dsy_stage *s = &f.stage[i];
        s->pos[0] = s->urp[0] = 0;
        if (strcmp(s->seqovl, "0")) snprintf(s->seqovl, sizeof s->seqovl, "%s", s->seqovl[0] ? "1" : "");
        s->repeats = 1;
        s->frag = s->frag != 0;
        s->grow = (int16_t)((s->grow > 0) - (s->grow < 0));
        s->tcp_seq = s->tcp_seq != 0;
        s->tcp_ts = s->tcp_ts != 0;
        s->odd.ack = s->odd.ack != 0;
        s->odd.ttl = s->odd.ttl != 0;
        if (s->odd.min) s->odd.delta = -1;
    }
    return dsy_profile_ident(&f);
}

static size_t family_of(struct dsyf *f, uint64_t hash) {
    size_t k = 0;
    while (k < f->families && f->family[k].hash != hash) k++;
    if (k == f->families) f->family[f->families++] = (struct family){.hash = hash};
    return k;
}

static int in_turn(const void *a, const void *b) {
    const struct item *x = a, *y = b;
    if (x->turn != y->turn) return x->turn < y->turn ? -1 : 1;
    if (x->family != y->family) return x->family < y->family ? -1 : 1;
    return x->raw < y->raw ? -1 : 1;
}

static void sort_out(struct dsyf *f, uint64_t *idents, struct dsy_user *u) {
    char text[DSYF_TEXT_MAX + 1];
    size_t raw, part = 0;
    while (raw_step(f, text, sizeof text, &raw)) {
        size_t k = 0;
        if (f->raw_at > f->raw_n && !part) {
            part = f->n;
            for (size_t i = 0; i < f->families; i++) f->family[i].turns = 0;
        }
        if (dsy_user_parse(text, u)) continue;
        while (k < f->n && idents[k] != u->ident) k++;
        if (k < f->n) continue;
        idents[f->n] = u->ident;
        k = family_of(f, family_hash(&u->prof));
        f->item[f->n++] = (struct item){(uint16_t)raw, is_urgent(f, raw) ? 0 : f->family[k].turns++, (uint16_t)k};
        f->family[k].left++;
    }
    if (!part) part = f->n;
    qsort(f->item, part, sizeof *f->item, in_turn);
    qsort(f->item + part, f->n - part, sizeof *f->item, in_turn);
    f->total = f->n;
    f->raw_at = 0;
}

struct dsyf *dsyf_open(enum dsyf_set set) {
    size_t raw_n = set == DSYF_QUIC ? QUIC_N : RAW_N;
    struct dsyf *f = calloc(1, sizeof *f + raw_n * sizeof *f->item);
    struct dsy_user *u = malloc(sizeof *u);
    uint64_t *idents = malloc(raw_n * sizeof *idents);
    struct family *fit = NULL;
    if (f) f->family = malloc(raw_n * sizeof *f->family);
    if (f && f->family && u && idents) {
        f->set = set;
        f->parts = set == DSYF_QUICK ? 1 : 2;
        f->raw_n = raw_n;
        sort_out(f, idents, u);
        fit = realloc(f->family, (f->families + 1) * sizeof *f->family);
        if (fit) f->family = fit;
    } else {
        dsyf_close(f);
        f = NULL;
    }
    free(idents);
    free(u);
    return f;
}

int dsyf_next(struct dsyf *f, char *text, size_t cap, struct dsy_user *u, uint32_t *family) {
    while (f->at < f->n) {
        const struct item *it = &f->item[f->at++];
        if (f->family[it->family].over) continue;
        f->family[it->family].left--;
        make(f, it->raw, text, cap);
        *family = it->family;
        if (dsy_user_parse(text, u) == 0) return 1;
        f->total--;
    }
    return 0;
}

void dsyf_leave(struct dsyf *f, uint32_t family) {
    struct family *k = &f->family[family];
    if (!k->over) f->total -= k->left;
    k->over = 1;
}

size_t dsyf_total(const struct dsyf *f) { return f->total; }

void dsyf_close(struct dsyf *f) {
    if (f) free(f->family);
    free(f);
}

struct slot {
    struct dsy_user u;
    char text[DSYF_TEXT_MAX + 1];
    uint32_t family, ms;
    int busy;
};

struct dsyf_hunt {
    struct dsyf *f;
    struct dsyc_plan *plan;
    const uint64_t *known;
    size_t n_known, ended, families;
    uint32_t family[FINDS_ENOUGH], finds, best_ms;
    uint64_t resume_ms;
    unsigned losses, deaf, unsent, control_lost;
    int has_best, control;
    enum dsyf_end end;
    struct dsy_profile best;
    struct slot slot[DSYC_SITE_LIVE];
};

struct dsyf_hunt *dsyf_hunt_new(struct dsyf *f, struct dsyc_plan *plan, const uint64_t *known, size_t n) {
    struct dsyf_hunt *h = calloc(1, sizeof *h);
    if (!h) return NULL;
    h->f = f;
    h->plan = plan;
    h->known = known;
    h->n_known = n;
    for (size_t row = 1; row <= DSYC_SITE_LIVE; row++) dsyc_plan_row(plan, row, 0);
    return h;
}

void dsyf_hunt_free(struct dsyf_hunt *h) { free(h); }

enum dsyf_end dsyf_hunt_end(const struct dsyf_hunt *h) { return h->end; }

size_t dsyf_hunt_ended(const struct dsyf_hunt *h) { return h->ended; }

static void take_slot(struct dsyf_hunt *h, size_t k) {
    h->slot[k].busy = 1;
    h->slot[k].ms = 0;
    dsyc_plan_row(h->plan, k + 1, 1);
}

static void free_slot(struct dsyf_hunt *h, size_t k) {
    h->slot[k].busy = 0;
    dsyc_plan_row(h->plan, k + 1, 0);
}

static void fill(struct dsyf_hunt *h, uint64_t now, uint32_t *wait) {
    if (h->control || (h->has_best && h->losses >= LOSSES_MAX)) {
        if (h->slot[0].busy || h->slot[1].busy) return;
        if (now < h->resume_ms) {
            *wait = (uint32_t)(h->resume_ms - now);
            return;
        }
        h->control = 1;
        h->slot[0].u.prof = h->best;
        take_slot(h, 0);
        return;
    }
    for (size_t k = 0; k < DSYC_SITE_LIVE; k++) {
        struct slot *s = &h->slot[k];
        if (!s->busy && dsyf_next(h->f, s->text, sizeof s->text, &s->u, &s->family)) take_slot(h, k);
    }
}

int dsyf_hunt_next(struct dsyf_hunt *h, uint64_t now_ms, size_t *row, const struct dsy_profile **prof, uint32_t *wait_ms) {
    unsigned opened, tried;
    size_t site;
    int r;
    *wait_ms = 0;
    if (h->end) return -1;
    if (dsyc_plan_state(h->plan, 0, 0, &opened, &tried) == DSYC_END && !opened) fill(h, now_ms, wait_ms);
    if (*wait_ms) return 0;
    r = dsyc_plan_next(h->plan, row, &site);
    if (r < 0) h->end = DSYF_NONE;
    if (r > 0) *prof = *row ? &h->slot[*row - 1].u.prof : NULL;
    return r;
}

static void end_with(struct dsyf_hunt *h, enum dsyf_end end) {
    if (!h->end) h->end = end;
}

static void count_unsent(struct dsyf_hunt *h) {
    if (++h->unsent == UNSENT_MAX) end_with(h, DSYF_UNSENT);
}

static void control_done(struct dsyf_hunt *h, uint64_t now, enum dsy_try_end end) {
    free_slot(h, 0);
    if (end == DSY_TRY_UNSENT || end == DSY_TRY_UNFIT) count_unsent(h);
    if (end == DSY_TRY_NOCONN || end == DSY_TRY_UNSENT || end == DSY_TRY_UNFIT) return;
    if (end != DSY_TRY_LOST) {
        h->control = 0;
        h->losses = h->control_lost = 0;
    } else if (++h->control_lost == CONTROL_TRIES) {
        h->resume_ms = now + CONTROL_PAUSE_MS;
    } else if (h->control_lost == 2 * CONTROL_TRIES) {
        end_with(h, DSYF_TURNED);
    }
}

static int is_known(const struct dsyf_hunt *h, uint64_t ident) {
    for (size_t i = 0; i < h->n_known; i++)
        if (h->known[i] == ident) return 1;
    return 0;
}

static void count_family(struct dsyf_hunt *h, uint32_t family) {
    size_t i = 0;
    while (i < h->families && h->family[i] != family) i++;
    if (i < h->families || i == FINDS_ENOUGH) return;
    h->family[h->families++] = family;
    if (h->families == FINDS_ENOUGH) end_with(h, DSYF_ENOUGH);
}

static int is_find(struct dsyf_hunt *h, const struct slot *s, unsigned opened, unsigned tried, struct dsyf_find *find) {
    uint32_t ms = opened ? s->ms / opened : 0;
    if (opened < 2) return 0;
    *find = (struct dsyf_find){s->text, ++h->finds, s->family, ms, opened, tried, is_known(h, s->u.ident)};
    if (!find->known) count_family(h, s->family);
    if (opened < 3) return 1;
    dsyf_leave(h->f, s->family);
    if (!h->has_best || ms < h->best_ms) {
        h->has_best = 1;
        h->best_ms = ms;
        h->best = s->u.prof;
    }
    return 1;
}

int dsyf_hunt_done(struct dsyf_hunt *h, uint64_t now_ms, size_t row, enum dsy_try_end end, uint32_t ms, struct dsyf_find *find) {
    unsigned opened, tried;
    enum dsyc_state state;
    int found;
    dsyc_plan_done(h->plan, row, 0, end);
    if (end == DSY_TRY_STOPPED) return 0;
    state = dsyc_plan_state(h->plan, row, 0, &opened, &tried);
    h->deaf = end == DSY_TRY_NOCONN ? h->deaf + 1 : 0;
    if (h->deaf == DEAF_MAX || (!row && state == DSYC_NOCONN)) end_with(h, DSYF_SILENT);
    if (!row && state == DSYC_UNSENT) end_with(h, DSYF_UNSENT);
    if (!row) return 0;
    if (end == DSY_TRY_WON || end == DSY_TRY_LOST) h->unsent = 0;
    if (h->control) {
        control_done(h, now_ms, end);
        return 0;
    }
    struct slot *s = &h->slot[row - 1];
    if (end == DSY_TRY_WON) {
        h->losses = 0;
        s->ms += ms;
    }
    h->losses += end == DSY_TRY_LOST;
    if (state == DSYC_RUN) return 0;
    if (state == DSYC_UNSENT && end != DSY_TRY_UNFIT) count_unsent(h);
    h->ended++;
    found = is_find(h, s, opened, tried, find);
    free_slot(h, row - 1);
    return found;
}
