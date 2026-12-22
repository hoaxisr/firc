#include "dsyuser.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "dsyblob.h"
#include "dsyhello.h"
#include "dsyplan.h"

static const char lua_desync[] = "--lua-desync=";

struct section {
    int udp, tcp, tcphit, l7, l7tls;
    int seen, nst;
    char own[96];
    char *st[2];
    char sn[320];
    size_t sn_len;
};

struct ctx {
    int number;
    int plskip, plempty;
    char pl[49];
    struct section cur;
    int taken, taken_n, any_stage;
    char *st[2];
    char *init;
    size_t init_len;
    char *note;
    size_t note_cap;
    char *why;
    size_t why_cap;
};

static void say(char *buf, size_t cap, const char *fmt, ...) {
    va_list ap;
    if (!cap) return;
    va_start(ap, fmt);
    vsnprintf(buf, cap, fmt, ap);
    va_end(ap);
}

static void note_add(struct ctx *c, const char *fmt, ...) {
    char line[96];
    size_t have = strlen(c->note), sep = have ? 2 : 0, n;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(line, sizeof line, fmt, ap);
    va_end(ap);
    n = strlen(line);
    if (have + sep + n >= c->note_cap) return;
    if (sep) memcpy(c->note + have, "; ", 2);
    memcpy(c->note + have + sep, line, n + 1);
}

static int starts(const char *s, const char *prefix) { return strncmp(s, prefix, strlen(prefix)) == 0; }

static int list_has(const char *list, const char *name) {
    size_t n = strlen(name);
    while (*list) {
        const char *end = strchr(list, ',');
        size_t len = end ? (size_t)(end - list) : strlen(list);
        if (len == n && !memcmp(list, name, n)) return 1;
        if (!end) break;
        list = end + 1;
    }
    return 0;
}

static void stage_note_save(struct ctx *c) {
    struct section *s = &c->cur;
    char line[96];
    int n = snprintf(line, sizeof line, "stage %d skipped: payload %s", s->seen, c->pl);
    if (n < 0 || (size_t)n >= sizeof line || s->sn_len + (size_t)n + 1 > sizeof s->sn) return;
    memcpy(s->sn + s->sn_len, line, (size_t)n + 1);
    s->sn_len += (size_t)n + 1;
}

static void section_free(struct section *s) {
    free(s->st[0]);
    free(s->st[1]);
    memset(s, 0, sizeof *s);
}

static void stage_notes_flush(struct ctx *c) {
    struct section *s = &c->cur;
    char *line = s->sn;
    while (line < s->sn + s->sn_len) {
        note_add(c, "%s", line);
        line += strlen(line) + 1;
    }
}

static int section_end(struct ctx *c) {
    struct section *s = &c->cur;
    int other = c->taken || (s->tcp && !s->tcphit) || (s->l7 && !s->l7tls);
    if (!s->seen) {
        section_free(s);
        return 0;
    }
    if (s->own[0] && !other && (s->tcp || !s->udp)) {
        say(c->why, c->why_cap, "%s", s->own);
        section_free(s);
        return -1;
    }
    if (s->udp && !s->tcp) {
        note_add(c, "udp section skipped");
    } else if (!s->nst || other) {
        if (!other) stage_notes_flush(c);
        note_add(c, "section %d skipped", c->number);
    } else {
        stage_notes_flush(c);
        c->taken = 1;
        c->taken_n = s->nst;
        c->st[0] = s->st[0];
        c->st[1] = s->st[1];
        s->st[0] = s->st[1] = NULL;
    }
    section_free(s);
    return 0;
}

static int init_add(struct ctx *c, const char *v) {
    size_t n = strlen(v);
    char *grown = realloc(c->init, c->init_len + n + 2);
    if (!grown) return -2;
    c->init = grown;
    if (c->init_len) c->init[c->init_len++] = '\n';
    memcpy(c->init + c->init_len, v, n + 1);
    c->init_len += n;
    return 0;
}

static int port_value(const char **p, long *out) {
    char *end;
    long v;
    if (**p < '0' || **p > '9') return -1;
    v = strtol(*p, &end, 10);
    if (v > 65535) return -1;
    *p = end;
    *out = v;
    return 0;
}

static int tcp_holds_443(const char *v) {
    int hit = 0;
    for (;;) {
        int neg = 0;
        long lo = 1, hi = 65535;
        if (*v == '*' && (v[1] == ',' || !v[1])) {
            v++;
        } else {
            if (*v == '~') {
                neg = 1;
                v++;
            }
            if (port_value(&v, &lo)) return -1;
            hi = lo;
            if (*v == '-') {
                v++;
                if (port_value(&v, &hi) || hi < lo) return -1;
            }
        }
        if (hi && ((lo <= 443 && 443 <= hi) != neg)) hit = 1;
        if (!*v) break;
        if (*v != ',') return -1;
        v++;
    }
    return hit;
}

static int token(struct ctx *c, const char *t) {
    const char *eq = strchr(t, '=');
    const char *v = eq ? eq + 1 : "";
    int klen = eq ? (int)(eq - t) : (int)strlen(t);
    if (!strcmp(t, "--new")) {
        if (section_end(c)) return -1;
        c->number++;
        c->plskip = 0;
        return 0;
    }
    if (starts(t, lua_desync)) {
        c->any_stage = 1;
        c->cur.seen++;
        if (c->plskip) {
            stage_note_save(c);
            if (c->plempty && !c->cur.own[0])
                say(c->cur.own, sizeof c->cur.own, "stage %d: --payload=%s is not supported", c->cur.seen, c->pl);
            return 0;
        }
        if (c->cur.nst < 2) {
            size_t n = strlen(t) + 1;
            c->cur.st[c->cur.nst] = malloc(n);
            if (!c->cur.st[c->cur.nst]) return -2;
            memcpy(c->cur.st[c->cur.nst], t, n);
        }
        c->cur.nst++;
        return 0;
    }
    if (starts(t, "--lua-init=")) return init_add(c, v);
    if (starts(t, "--filter-tcp=")) {
        int holds = tcp_holds_443(v);
        if (holds < 0) {
            say(c->why, c->why_cap, "%.64s: not a port list", t);
            return -1;
        }
        c->cur.tcp = 1;
        if (holds) c->cur.tcphit = 1;
    } else if (starts(t, "--filter-udp=")) c->cur.udp = 1;
    else if (starts(t, "--filter-l7=")) {
        c->cur.l7 = 1;
        if (list_has(v, "tls")) c->cur.l7tls = 1;
    } else if (starts(t, "--payload=")) {
        c->plempty = list_has(v, "empty");
        c->plskip = !list_has(v, "tls_client_hello") && !list_has(v, "all") && !list_has(v, "known");
        snprintf(c->pl, sizeof c->pl, "%s", v);
    } else if (starts(t, "--out-range=")) {
        return 0;
    } else if (starts(t, "--hostlist") || starts(t, "--ipset")) {
        note_add(c, "%.*s: applies to every name", klen > 48 ? 48 : klen, t);
    } else if (starts(t, "--")) {
        note_add(c, "%.*s ignored", klen > 48 ? 48 : klen, t);
    } else {
        note_add(c, "%.48s ignored", t);
    }
    return 0;
}

static int is_space(char ch) { return ch == ' ' || ch == '\t' || ch == '\n' || ch == '\v' || ch == '\f'; }

static int split(struct ctx *c, char *s) {
    char *save = NULL;
    for (char *t = strtok_r(s, " \t\n\v\f", &save); t; t = strtok_r(NULL, " \t\n\v\f", &save)) {
        int r = token(c, t);
        if (r) return r;
    }
    return 0;
}

static int tokenize(struct ctx *c, const char *in, size_t n) {
    char *tok = malloc(n + 1);
    size_t i = 0;
    int r = 0;
    if (!tok) return -2;
    while (i < n && !r) {
        size_t k = 0, closed = 0;
        char q = 0, first;
        int spaced = 0, firstq = 0;
        while (i < n && is_space(in[i])) i++;
        if (i >= n) break;
        first = in[i];
        while (i < n && (q || !is_space(in[i]))) {
            char ch = in[i++];
            if (q) {
                if (ch == q) {
                    q = 0;
                    if (!firstq) {
                        firstq = 1;
                        closed = i;
                    }
                    continue;
                }
                if (is_space(ch)) spaced = 1;
                tok[k++] = ch;
            } else if (ch == '"' || ch == '\'') {
                q = ch;
            } else {
                tok[k++] = ch;
            }
        }
        if (q) {
            say(c->why, c->why_cap, "unclosed %s quote", q == '"' ? "double" : "single");
            r = -1;
            break;
        }
        tok[k] = 0;
        if (!k) continue;
        if (spaced && (first == '"' || first == '\'') && closed == i) r = split(c, tok);
        else r = token(c, tok);
    }
    free(tok);
    return r;
}

static char *clean(const char *text) {
    size_t n = strlen(text), k = 0;
    char *out = malloc(n + 1);
    if (!out) return NULL;
    for (size_t i = 0; i < n; i++)
        if (text[i] != '\r') out[k++] = text[i];
    out[k] = 0;
    n = k;
    k = 0;
    for (size_t i = 0; i < n; i++) {
        if (out[i] == '\\' && i + 1 < n && out[i + 1] == '\n') {
            i++;
            continue;
        }
        out[k++] = out[i];
    }
    out[k] = 0;
    return out;
}

static void param_reason(const char *arg, size_t n, const char *init, int number, char *why, size_t cap) {
    char sni[sizeof ((struct dsy_stage *)0)->sni];
    if (n == 23 && !memcmp(arg, "blob=public_tls_pattern", 23)) {
        int r = dsy_init_sni(init, sni, sizeof sni);
        const char *what = r == DSY_INIT_LONG   ? "the sni of --lua-init is over 63 characters"
                           : r == DSY_INIT_FORM ? "this --lua-init form of public_tls_pattern is not supported"
                                                : "blob=public_tls_pattern without a --lua-init that sets it";
        say(why, cap, "stage %d: %s", number, what);
    } else if (n > 75 && !memcmp(arg, "tls_mod=sni=", 12)) {
        say(why, cap, "stage %d: the sni of tls_mod= is over 63 characters", number);
    } else if (n > 36 && !memcmp(arg, "host=", 5)) {
        say(why, cap, "stage %d: host= is over 31 characters", number);
    } else {
        say(why, cap, "stage %d: %.*s is not supported", number, n > 60 ? 60 : (int)n, arg);
    }
}

static int culprit(const char *st, const char *init, int number, char *why, size_t cap) {
    const char *body = st + sizeof lua_desync - 1;
    const char *colon = strchr(body, ':');
    size_t klen = colon ? (size_t)(colon - body) : strlen(body);
    char *probe = malloc(strlen(st) + 1);
    struct dsy_stage s;
    if (!probe) {
        say(why, cap, "out of memory");
        return -2;
    }
    memcpy(probe, st, sizeof lua_desync - 1 + klen);
    probe[sizeof lua_desync - 1 + klen] = 0;
    if (dsy_parse_stage(probe, init, &s)) {
        say(why, cap, "stage %d: %.*s is not supported", number, klen > 60 ? 60 : (int)klen, body);
        free(probe);
        return -1;
    }
    for (const char *p = colon; p; p = strchr(p + 1, ':')) {
        const char *end = strchr(p + 1, ':');
        size_t plen = end ? (size_t)(end - p - 1) : strlen(p + 1);
        size_t at = sizeof lua_desync - 1 + klen;
        if (!plen) {
            say(why, cap, "stage %d: empty parameter", number);
            free(probe);
            return -1;
        }
        memcpy(probe + at, p, plen + 1);
        probe[at + plen + 1] = 0;
        if (dsy_parse_stage(probe, init, &s)) {
            param_reason(p + 1, plen, init, number, why, cap);
            free(probe);
            return -1;
        }
    }
    say(why, cap, "stage %d refused", number);
    free(probe);
    return -1;
}

static const char *twice(const char *st, size_t *klen) {
    const char *body = st + sizeof lua_desync - 1;
    for (const char *p = strchr(body, ':'); p; p = strchr(p + 1, ':')) {
        size_t n = strcspn(p + 1, "=:");
        if (!n) continue;
        for (const char *q = strchr(body, ':'); q != p; q = strchr(q + 1, ':'))
            if (strcspn(q + 1, "=:") == n && !memcmp(q + 1, p + 1, n)) {
                *klen = n;
                return p + 1;
            }
    }
    return NULL;
}

static const char *param(const char *st, const char *key) {
    size_t n = strlen(key);
    for (const char *p = strchr(st, ':'); p; p = strchr(p + 1, ':'))
        if (!strncmp(p + 1, key, n)) return p + 1;
    return NULL;
}

static int stages(struct ctx *c, struct dsy_profile *p) {
    memset(p, 0, sizeof *p);
    if (c->taken_n > 2) {
        say(c->why, c->why_cap, "%d stages, at most 2", c->taken_n);
        return -1;
    }
    for (int i = 0; i < c->taken_n; i++) {
        const char *rep;
        size_t klen;
        if ((rep = twice(c->st[i], &klen))) {
            say(c->why, c->why_cap, "stage %d: %.*s given twice", i + 1, klen > 40 ? 40 : (int)klen, rep);
            return -1;
        }
        if (dsy_parse_stage(c->st[i], c->init, &p->stage[i])) return culprit(c->st[i], c->init, i + 1, c->why, c->why_cap);
        rep = param(c->st[i], "repeats=");
        if (rep && !p->stage[i].repeats) {
            const char *end = strchr(rep, ':');
            int len = end ? (int)(end - rep) : (int)strlen(rep);
            say(c->why, c->why_cap, "stage %d: %.*s out of 1..16", i + 1, len > 40 ? 40 : len, rep);
            return -1;
        }
    }
    p->nstages = (uint8_t)c->taken_n;
    return dsy_profile_sane(p, c->why, c->why_cap);
}

int dsy_user_parse(const char *text, struct dsy_user *out) {
    struct ctx c;
    struct dsy_profile p;
    char *txt;
    int r;
    if (!out) return -1;
    memset(out, 0, sizeof *out);
    if (!text) {
        say(out->why, sizeof out->why, "no %s", lua_desync);
        return -1;
    }
    txt = clean(text);
    if (!txt) {
        say(out->why, sizeof out->why, "out of memory");
        return -2;
    }
    memset(&c, 0, sizeof c);
    c.number = 1;
    c.note = out->note;
    c.note_cap = sizeof out->note;
    c.why = out->why;
    c.why_cap = sizeof out->why;
    r = tokenize(&c, txt, strlen(txt));
    if (!r) r = section_end(&c);
    if (!r) {
        if (!c.taken) {
            say(out->why, sizeof out->why, c.any_stage ? "no tls section" : "no %s", lua_desync);
            r = -1;
        } else {
            r = stages(&c, &p);
        }
    }
    if (r == -2) say(out->why, sizeof out->why, "out of memory");
    if (!r) {
        out->prof = p;
        out->ident = dsy_profile_ident(&p);
    }
    section_free(&c.cur);
    free(c.st[0]);
    free(c.st[1]);
    free(c.init);
    free(txt);
    return r;
}

static int dropping(const struct dsy_stage *s) { return s->kind != DSY_FAKE && !s->nodrop; }

static int numeric_pos(const char *pos) {
    while (*pos) {
        size_t n = strcspn(pos, ","), digits = strspn(pos, "0123456789"), lead = strspn(pos, "0");
        if (n && digits == n && lead < n) return 1;
        pos += n;
        if (*pos) pos++;
    }
    return 0;
}

static int plan_cuts(const struct dsy_profile *p, char *why, size_t cap) {
    struct dsy_hello h;
    struct dsy_plan *plan;
    int real = 0, lost, r;
    if (dsy_hello_parse(dsy_fake_default_tls, dsy_fake_default_tls_len, &h) != 1) {
        say(why, cap, "out of memory");
        return -2;
    }
    plan = malloc(sizeof *plan);
    if (!plan) {
        say(why, cap, "out of memory");
        return -2;
    }
    r = dsy_plan_build(&h, p, plan);
    for (int i = 0; !r && i < plan->n; i++) real += !plan->pkt[i].fake;
    lost = !r && plan->dropped && dsy_plan_covered_at(plan, &h) < 0;
    free(plan);
    if (r) {
        say(why, cap, "no plan on the reference hello");
        return -1;
    }
    if (lost) {
        say(why, cap, "the hello is dropped and never sent: a decoy split needs nodrop");
        return -1;
    }
    if (real >= 2) return 0;
    for (int i = 0; i < p->nstages; i++)
        if ((p->stage[i].kind == DSY_MULTISPLIT || p->stage[i].kind == DSY_MULTIDISORDER) && numeric_pos(p->stage[i].pos))
            return 0;
    for (int i = p->nstages - 1; i >= 0; i--) {
        const struct dsy_stage *s = &p->stage[i];
        if (s->kind == DSY_MULTISPLIT || s->kind == DSY_MULTIDISORDER) {
            say(why, cap, "pos=%.60s: no cut on the reference hello", s->pos);
            return -1;
        }
    }
    say(why, cap, "no cut on the reference hello");
    return -1;
}

int dsy_profile_sane(const struct dsy_profile *p, char *why, size_t cap) {
    if (!p || p->nstages < 1 || p->nstages > 2) {
        say(why, cap, "%d stages, 1 or 2 expected", p ? p->nstages : 0);
        return -1;
    }
    for (int i = 0; i < p->nstages; i++) {
        const struct dsy_stage *s = &p->stage[i];
        int decoy = s->kind == DSY_FAKE || s->kind == DSY_HOSTFAKESPLIT || s->blob[0];
        if (s->kind < DSY_FAKE || s->kind > DSY_HOSTFAKESPLIT) {
            say(why, cap, "stage %d: unknown kind", i + 1);
            return -1;
        }
        if (s->blob[0] && strcmp(s->blob, "fake_default_tls") && strcmp(s->blob, "reasm_data")) {
            say(why, cap, "stage %d: blob=%.24s is not served", i + 1, s->blob);
            return -1;
        }
        if (s->kind == DSY_FAKE && !s->blob[0]) {
            say(why, cap, "stage %d: fake without blob=", i + 1);
            return -1;
        }
        if (s->kind == DSY_HOSTFAKESPLIT && !strcmp(s->blob, "fake_default_tls")) {
            say(why, cap, "stage %d: blob=fake_default_tls would reach the server as data", i + 1);
            return -1;
        }
        if (decoy && !s->tcp_ts && !s->tcp_seq && !s->tcp_md5) {
            say(why, cap, "stage %d: decoy without tcp_ts, tcp_seq or tcp_md5", i + 1);
            return -1;
        }
        if (decoy && s->tcp_ts > -2 && !s->tcp_seq && !s->tcp_md5) {
            say(why, cap, "stage %d: tcp_ts=%ld is not older than the real segments", i + 1, (long)s->tcp_ts);
            return -1;
        }
        if (!decoy && (s->tcp_ts || s->tcp_seq || s->tcp_md5)) {
            say(why, cap, "stage %d: %s would hit the real segments", i + 1,
                s->tcp_ts ? "tcp_ts" : s->tcp_seq ? "tcp_seq" : "tcp_md5");
            return -1;
        }
        if (s->repeats > 16) {
            say(why, cap, "stage %d: repeats=%u out of 1..16", i + 1, (unsigned)s->repeats);
            return -1;
        }
        if (i && dropping(&p->stage[i - 1])) {
            say(why, cap, "stage %d after a dropping stage", i + 1);
            return -1;
        }
    }
    return plan_cuts(p, why, cap);
}

int dsy_user_name_ok(const char *name) {
    size_t n;
    if (!name) return 0;
    n = strlen(name);
    if (n < 1 || n > 32) return 0;
    for (size_t i = 0; i < n; i++) {
        char ch = name[i];
        int ok = (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || (i && (ch == '_' || ch == '-'));
        if (!ok) return 0;
    }
    return 1;
}

static int load(int dfd, const char *name, struct dsy_user *u, char *why, size_t cap, char **text) {
    struct stat st;
    char *buf;
    size_t have = 0;
    int fd = openat(dfd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    int r = -1;
    if (text) *text = NULL;
    if (fd < 0) {
        say(why, cap, "%s", errno == ELOOP ? "not a regular file" : strerror(errno));
        return -1;
    }
    if (fstat(fd, &st) || !S_ISREG(st.st_mode)) {
        close(fd);
        say(why, cap, "not a regular file");
        return -1;
    }
    if (st.st_size > DSY_USER_TEXT_MAX) {
        close(fd);
        say(why, cap, "text over the limit of %d bytes", DSY_USER_TEXT_MAX);
        return -1;
    }
    buf = malloc(DSY_USER_TEXT_MAX + 1);
    if (!buf) r = -2;
    else {
        for (;;) {
            ssize_t got = read(fd, buf + have, DSY_USER_TEXT_MAX + 1 - have);
            if (got <= 0) {
                if (!got) r = 0;
                else say(why, cap, "%s", strerror(errno));
                break;
            }
            have += (size_t)got;
            if (have > DSY_USER_TEXT_MAX) {
                say(why, cap, "text over the limit of %d bytes", DSY_USER_TEXT_MAX);
                break;
            }
        }
        if (!r) {
            buf[have] = 0;
            if (text) {
                *text = strdup(buf);
                if (!*text) r = -2;
            }
            if (!r) {
                r = dsy_user_parse(buf, u);
                if (r == -1) say(why, cap, "%s", u->why);
            }
        }
        free(buf);
    }
    close(fd);
    return r;
}

void dsy_builtin_label(int number, char *out, size_t cap) {
    int silver = number > DSY_GOLDEN_N;
    snprintf(out, cap, silver ? "silver:%d" : "golden:%d", silver ? number - DSY_GOLDEN_N : number);
}

static int by_name(const void *a, const void *b) { return strcmp(a, b); }

void dsy_user_files_free(struct dsy_user_files *f) {
    if (!f) return;
    for (size_t i = 0; i < f->n; i++) free(f->v[i].text);
    free(f->v);
    f->v = NULL;
    f->n = 0;
}

static int file_push(struct dsy_user_files *f, size_t *room, const char *name, char *text, const char *why, int index) {
    struct dsy_user_file *e;
    if (f->n == *room) {
        size_t want = *room ? *room * 2 : 16;
        struct dsy_user_file *grown = realloc(f->v, want * sizeof *grown);
        if (!grown) return -1;
        f->v = grown;
        *room = want;
    }
    e = &f->v[f->n++];
    memset(e, 0, sizeof *e);
    snprintf(e->name, sizeof e->name, "%s", name);
    snprintf(e->why, sizeof e->why, "%s", why);
    e->text = text;
    e->index = index;
    return 0;
}

size_t dsy_user_scan_files(const char *dir, char names[][33], struct dsy_user *users, size_t cap,
                           struct dsy_user_files *files) {
    DIR *d;
    struct dirent *e;
    char (*all)[256] = NULL;
    uint64_t *seen = NULL;
    int bnum[DSY_BUILTIN_N];
    size_t nb = 0;
    size_t n = 0, room = 0, nseen = 0, out = 0, frooms = 0;
    int oom = 0;
    if (files) {
        files->v = NULL;
        files->n = 0;
        files->err = 0;
    }
    if (!dir || !names || !cap) return 0;
    d = opendir(dir);
    if (!d) {
        if (files) files->err = errno;
        return files || errno == ENOENT ? 0 : (size_t)-1;
    }
    while (!oom && (e = readdir(d))) {
        if (e->d_name[0] == '.') continue;
        if (!files && !dsy_user_name_ok(e->d_name)) continue;
        if (n == room) {
            size_t want = room ? room * 2 : 64;
            char (*grown)[256] = realloc(all, want * sizeof *all);
            if (!grown) {
                oom = 1;
                break;
            }
            all = grown;
            room = want;
        }
        memcpy(all[n++], e->d_name, strlen(e->d_name) + 1);
    }
    if (!oom) seen = malloc((DSY_BUILTIN_N + cap) * sizeof *seen);
    if (!seen) oom = 1;
    if (!oom) {
        struct dsy_profile g;
        struct dsy_user u;
        if (n) qsort(all, n, sizeof *all, by_name);
        for (int k = 1; k <= DSY_BUILTIN_N; k++)
            if (!dsy_golden(k, &g)) {
                bnum[nb] = g.number;
                seen[nseen++] = dsy_profile_ident(&g);
                nb++;
            }
        for (size_t i = 0; i < n && (files || out < cap); i++) {
            size_t j = 0;
            char why[160] = "", *text = NULL;
            int r = load(dirfd(d), all[i], &u, why, sizeof why, files ? &text : NULL);
            if (r == -2) {
                free(text);
                oom = 1;
                break;
            }
            if (!dsy_user_name_ok(all[i])) {
                if (files && file_push(files, &frooms, all[i], text, DSY_USER_NAME_RULE, -1)) {
                    free(text);
                    oom = 1;
                    break;
                }
                continue;
            }
            if (!r) {
                while (j < nseen && seen[j] != u.ident) j++;
                if (j < nseen) {
                    r = -1;
                    if (j < nb) {
                        char label[24];
                        dsy_builtin_label(bnum[j], label, sizeof label);
                        say(why, sizeof why, "same strategy as %s", label);
                    } else
                        say(why, sizeof why, "same strategy as user:%s", names[j - nb]);
                } else if (out >= cap) {
                    r = -1;
                    say(why, sizeof why, DSY_USER_LIMIT_FMT, (int)cap);
                }
            }
            if (!r) {
                seen[nseen++] = u.ident;
                if (users) users[out] = u;
                memcpy(names[out], all[i], strlen(all[i]) + 1);
                if (files && file_push(files, &frooms, all[i], text, "", (int)out)) {
                    free(text);
                    oom = 1;
                    break;
                }
                out++;
            } else if (files && file_push(files, &frooms, all[i], text, why, -1)) {
                free(text);
                oom = 1;
                break;
            }
        }
    }
    free(seen);
    free(all);
    closedir(d);
    if (oom && files) dsy_user_files_free(files);
    if (oom) errno = ENOMEM;
    return oom ? (size_t)-1 : out;
}

size_t dsy_user_scan(const char *dir, char names[][33], struct dsy_user *users, size_t cap) {
    return dsy_user_scan_files(dir, names, users, cap, NULL);
}
