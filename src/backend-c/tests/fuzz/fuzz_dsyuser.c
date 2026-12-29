#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "dsydesc.h"
#include "dsyuser.h"

static struct dsy_cand cand[DSY_SPLIT_MAX + 1];

static int terminated(const char *s, size_t n) { return memchr(s, 0, n) != NULL; }

static void described(const struct dsy_profile *p) {
    struct dsy_part part[DSY_PARTS_MAX];
    int n = dsy_describe(p, part, DSY_PARTS_MAX);
    if (n < p->nstages || n > DSY_PARTS_MAX) { abort(); }
    for (int i = 0; i < n; i++) {
        if (!terminated(part[i].kind, sizeof part[i].kind) || !terminated(part[i].arg, sizeof part[i].arg)) { abort(); }
    }
}

static void told(const struct dsy_note *note) {
    static const char *const codes[] = {"every_name", "any_port", "auto", "split_numbers", "other_packets", "never_runs", "first_only",
                                        "skip_payload", "skip_range", "skip_blob", "zero_blob", "init_ignored", "one_marker", "no_effect",
                                        "ignored", "rest_ignored", "section_skipped", "syn", "badsum", "ttl", "full_ttl", "more"};
    size_t n = 0, known = sizeof codes / sizeof *codes;
    for (; n < DSY_NOTES_MAX && note[n].code; n++) {
        size_t k = 0;
        while (k < known && strcmp(codes[k], note[n].code)) { k++; }
        if (k == known || !terminated(note[n].arg, sizeof note[n].arg)) { abort(); }
        if (k == known - 1 && (n != DSY_NOTES_MAX - 1 || atoi(note[n].arg) < 2)) { abort(); }
        for (size_t i = 0; i < n; i++) {
            if (!strcmp(note[i].code, note[n].code) && !strcmp(note[i].arg, note[n].arg)) { abort(); }
        }
    }
    for (; n < DSY_NOTES_MAX; n++) {
        if (note[n].code) { abort(); }
    }
}

static void sound(const struct dsy_user *u, int ok) {
    char why[160];
    told(u->notes);
    if (!terminated(u->why, sizeof u->why)) { abort(); }
    if (!terminated(u->code, sizeof u->code) || !terminated(u->arg, sizeof u->arg)) { abort(); }
    if (!ok) {
        if (!u->why[0] || !u->code[0] || u->prof.nstages || u->ident) { abort(); }
        return;
    }
    if (u->why[0] || u->code[0] || u->arg[0] || u->prof.nstages < 1 || u->prof.nstages > DSY_STAGES) { abort(); }
    if (u->ident != dsy_profile_ident(&u->prof) || dsy_profile_sane(&u->prof, why, sizeof why) != 0) { abort(); }
    described(&u->prof);
}

static void one(const char *text, size_t cap) {
    struct dsy_user u;
    memset(&u, 0xA5, sizeof u);
    int rc = dsy_user_parse(text, &u);
    if (rc != 0 && rc != -1) { abort(); }
    sound(&u, rc == 0);
    if (rc == 0 && (cap != 1 || cand[0].state != DSY_CAND_OK || cand[0].u.ident != u.ident)) { abort(); }
}

static struct dsy_order order;

static void ordered(const uint8_t *data, size_t size) {
    int rc = dsy_order_parse((const char *)data, size, &order);
    if ((rc != 0 && rc != -1) || order.above > order.n || order.n > DSY_ORDER_NAMES_MAX || (rc && order.n)) { abort(); }
    for (size_t i = 0; i < order.n; i++) {
        if (!dsy_user_name_ok(order.names[i])) { abort(); }
        for (size_t k = 0; k < i; k++) {
            if (!strcmp(order.names[k], order.names[i])) { abort(); }
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char *text = malloc(size + 1);
    size_t cap = size % 8 ? DSY_SPLIT_MAX : 3, n = 0;
    struct dsy_user u;
    if (!text) { return 0; }
    ordered(data, size);
    memcpy(text, data, size);
    text[size] = '\0';
    memset(cand, 0xA5, sizeof *cand);
    cand[cap].number = 77;
    int rc, whole = dsy_user_split(text, cand, cap, &n);
    if ((whole != 0 && whole != -1) || n < 1 || n > cap || (whole && n != 1) || cand[cap].number != 77) { abort(); }
    for (size_t i = 0; i < n; i++) {
        int ok = cand[i].state == DSY_CAND_OK, refused = cand[i].state == DSY_CAND_REFUSED;
        sound(&cand[i].u, ok);
        if (whole && (cand[i].text || ok)) { abort(); }
        if (whole) { continue; }
        if (cand[i].number != (int)i + 1 || !cand[i].text) { abort(); }
        if (strlen(cand[i].text) > (refused ? 1024 : DSY_USER_TEXT_MAX)) { abort(); }
        if (refused) { continue; }
        rc = dsy_user_parse(cand[i].text, &u);
        if (ok ? rc || u.ident != cand[i].u.ident : rc != -1 || !strcmp(u.code, "several")) { abort(); }
    }
    one(text, whole ? 0 : n);
    dsy_cand_free(cand, n);
    free(text);
    return 0;
}
