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
#include "dsyudp.h"

#define REFERENCE_MSS 1448
#define REFERENCE_MIN 250
#define REFERENCE_MAX 1800

#define STAGES_READ 64
#define WORDS_MAX 8192
#define PARAMS_MAX 32768
#define COMPARED_MAX 65536
#define REFUSED_TEXT_MAX 1024

enum kind {
    O_WORD,
    O_REST,
    O_BREAK,
    O_NEW,
    O_IDLE,
    O_IMPORT,
    O_STAGE,
    O_INIT,
    O_BLOB,
    O_TCP,
    O_UDP,
    O_PROTO,
    O_L3,
    O_L7,
    O_PAYLOAD,
    O_OUT,
    O_IN,
    O_LIST,
    O_IGNORED,
    O_OLD,
    O_UNKNOWN,
    O_SEVERAL,
    O_NO_VALUE_TAKEN,
    O_VALUE_MISSING,
};

struct token {
    char *s;
    uint32_t from, to, shown;
    uint8_t inner, nl, keep;
};

struct opt {
    const char *typed, *v;
    uint32_t tok, vtok, line;
    enum kind kind;
    uint8_t nl;
};

struct stage {
    const struct opt *o, *payload, *out, *in;
    size_t def[DSY_STAGE_DEFS];
    int number, ndef;
    uint32_t params;
    uint8_t rotation, hello, tls, own, ranged, syn, ack, quic, late;
};

struct section {
    size_t first, last, st, nst, rot, qrot, line;
    const struct opt *tcp, *udp, *proto, *l3, *l7, *old;
    int ports, uports, ipv4, tls, http, quic, idle, verdict, whole, side;
    uint64_t numbers;
};

struct job {
    size_t sec;
    int which;
};

struct refusal {
    char code[24], arg[96], why[160];
};

struct scope {
    struct refusal no;
    struct dsy_notes notes;
    size_t bad, taken, ndefs;
};

struct paste {
    const char *text;
    char *clean, *words;
    uint32_t *at;
    size_t n;
    struct token *tok;
    struct opt *opt;
    struct stage *st;
    struct section *sec;
    size_t ntok, rtok, nopt, ropt, nst, rst, nsec, rsec, joined, want, njob, entered, noted, work;
    int rest, stages, old, conf, list, nl;
    struct dsy_defs defs;
    struct job job[DSY_SPLIT_MAX];
    struct scope now;
    struct dsy_notes skipped, of_section;
};

struct name {
    const char *s;
    size_t n;
    char takes;
};

static const char known[] =
    "debug?dry-run!intercept?interpreter!fuzz=version!comment?qnum=bind-fix4!bind-fix6!daemon!chdir?pidfile=user=uid="
    "ctrack-timeouts=ctrack-disable?payload-disable?server?ipcache-lifetime=ipcache-hostname?fastpath-workaround=reasm-disable?"
    "fwmark=writable?blob=lua-init=lua-gc=hostlist=hostlist-domains=hostlist-exclude=hostlist-exclude-domains=hostlist-auto="
    "hostlist-auto-fail-threshold=hostlist-auto-fail-time=hostlist-auto-retrans-threshold=hostlist-auto-retrans-maxseq="
    "hostlist-auto-retrans-reset?hostlist-auto-incoming-maxseq=hostlist-auto-udp-in=hostlist-auto-udp-out=hostlist-auto-debug="
    "new?skip!name=template?import=cookie=filter-l3=filter-tcp=filter-udp=filter-icmp=filter-ipp=filter-l7=filter-ssid="
    "filter-ssid-neg?filter-applist=filter-applist-neg?filter-app-status=filter-mark=ipset=ipset-ip=ipset-exclude="
    "ipset-exclude-ip=payload=in-range=out-range=lua-desync=";
static const char elsewhere[] =
    "port=sockarg=wf-iface=wf-l3=wf-tcp-in=wf-tcp-out=wf-udp-in=wf-udp-out=wf-tcp-empty?wf-icmp-in=wf-icmp-out=wf-ipp-in="
    "wf-ipp-out=wf-raw=wf-raw-part=wf-raw-filter=wf-filter-lan=wf-filter-loopback=wf-priority=wf-save=wf-dup-check?"
    "ssid-filter=ssid-filter-neg?nlm-filter=nlm-filter-neg?nlm-list?applist=";
static const char protocols[] = "all,unknown,known,http,tls,dtls,quic,wireguard,dht,discord,stun,xmpp,dns,mtproto,bt,utp_bt";
static const char payloads[] =
    "all,unknown,empty,known,ipv4,ipv6,icmp,http_req,http_reply,tls_client_hello,tls_server_hello,dtls_client_hello,"
    "dtls_server_hello,quic_initial,wireguard_initiation,wireguard_response,wireguard_cookie,wireguard_keepalive,wireguard_data,"
    "dht,discord_ip_discovery,stun,xmpp_stream,xmpp_starttls,xmpp_proceed,xmpp_features,dns_query,dns_response,"
    "mtproto_initial,bt_handshake,utp_bt_handshake";

static const struct {
    const char *name;
    enum kind kind;
} read_options[] = {{"new", O_NEW},          {"skip", O_IDLE},        {"template", O_IDLE},     {"import", O_IMPORT},
                    {"lua-desync", O_STAGE}, {"lua-init", O_INIT},    {"blob", O_BLOB},         {"filter-tcp", O_TCP},
                    {"filter-udp", O_UDP},   {"filter-icmp", O_PROTO}, {"filter-ipp", O_PROTO}, {"filter-l3", O_L3},
                    {"filter-l7", O_L7},     {"payload", O_PAYLOAD},  {"out-range", O_OUT},     {"in-range", O_IN}};

static int room(void **v, size_t n, size_t *have, size_t size) {
    size_t want = *have ? *have * 2 : 32;
    void *grown;
    if (n < *have) return 0;
    grown = realloc(*v, want * size);
    if (!grown) return -2;
    *v = grown;
    *have = want;
    return 0;
}

static int is_space(char ch) { return ch == ' ' || ch == '\t' || ch == '\n' || ch == '\v' || ch == '\f'; }

static int find(const char *list, const char *typed, size_t n, struct name *out) {
    int found = 0;
    for (const char *p = list; *p;) {
        size_t len = 0;
        while (p[len] != '=' && p[len] != '?' && p[len] != '!') len++;
        if (len >= n && !memcmp(p, typed, n)) {
            *out = (struct name){p, len, p[len]};
            if (len == n) return 1;
            found++;
        }
        p += len + 1;
    }
    return found;
}

static int option_name(const char *typed, struct name *out) {
    const char *name = typed + 1 + (typed[1] == '-');
    size_t n = strcspn(name, "= \t\n\v\f");
    int found = find(known, name, n, out);
    if (found) return found;
    return find(elsewhere, name, n, out) && out->n == n;
}

static enum kind kind_of(const struct name *o) {
    for (size_t i = 0; i < sizeof read_options / sizeof *read_options; i++)
        if (strlen(read_options[i].name) == o->n && !memcmp(o->s, read_options[i].name, o->n)) return read_options[i].kind;
    return !strncmp(o->s, "hostlist", 8) || !strncmp(o->s, "ipset", 5) ? O_LIST : O_IGNORED;
}

static int is_blank(char ch) { return is_space(ch) || ch == '`'; }

static int starts_a_word(const char *s, size_t k) { return !k || is_blank(s[k - 1]) || s[k - 1] == '"' || s[k - 1] == '\''; }

static int is_long_dash(const char *s) {
    return (!strncmp(s, "\xe2\x80\x93", 3) || !strncmp(s, "\xe2\x80\x94", 3)) && s[3] >= 'a' && s[3] <= 'z';
}

static int clean(struct paste *c) {
    const char *in = c->text;
    size_t n = strlen(in), k = 0;
    int line_start = 1;
    char *out = c->clean = malloc(n + 1);
    c->at = malloc((n + 1) * sizeof *c->at);
    if (!out || !c->at) return -2;
    for (size_t i = 0; i < n;) {
        int nbsp = !strncmp(in + i, "\xc2\xa0", 2);
        char ch = nbsp ? ' ' : in[i];
        if (ch == '\r') {
            i++;
            continue;
        }
        if (!strncmp(in + i, "\xef\xbb\xbf", 3)) {
            i += 3;
            continue;
        }
        if (line_start && ch == '#') {
            i += strcspn(in + i, "\n");
            continue;
        }
        c->at[k] = (uint32_t)i;
        if (is_long_dash(in + i) && starts_a_word(out, k)) {
            c->at[k + 1] = (uint32_t)i;
            out[k++] = '-';
            out[k++] = '-';
            i += 3;
            line_start = 0;
            continue;
        }
        if (ch == '\n' && k && out[k - 1] == '\\') k--;
        else out[k++] = ch;
        line_start = ch == '\n' || (line_start && is_space(ch));
        i += nbsp ? 2 : 1;
    }
    out[k] = 0;
    c->n = k;
    return 0;
}

static int add_opt(struct paste *c, const struct opt *o) {
    if (room((void **)&c->opt, c->nopt, &c->ropt, sizeof *c->opt)) return -2;
    c->opt[c->nopt++] = *o;
    return 0;
}

static int boundary(struct paste *c) {
    if (c->want) c->opt[c->want - 1].kind = O_VALUE_MISSING;
    c->want = 0;
    c->rest = 0;
    return add_opt(c, &(struct opt){.kind = O_BREAK});
}

static int too_many_words(const struct dsy_say *to) {
    return dsy_refuse(DSY_NO_TEXT, dsy_about(to, "%d", WORDS_MAX), "more than %d words", WORDS_MAX);
}

static int token(struct paste *c, const struct token *t, const struct dsy_say *to) {
    struct opt o = {.typed = t->s, .tok = (uint32_t)c->ntok, .vtok = (uint32_t)c->ntok};
    const char *before = c->ntok ? c->tok[c->ntok - 1].s : "";
    const char *v = strchr(t->s, '=');
    struct name known_as;
    int found;
    if (room((void **)&c->tok, c->ntok, &c->rtok, sizeof *c->tok)) return -2;
    if (c->ntok == WORDS_MAX) return too_many_words(to);
    c->tok[c->ntok] = *t;
    if (!strcmp(before, "\\") || !strcmp(before, "^")) c->tok[c->ntok].nl = 0;
    c->nl |= c->tok[c->ntok++].nl;
    if (c->rest) return 0;
    if (c->want) {
        c->opt[c->want - 1].v = t->s;
        c->opt[c->want - 1].vtok = o.tok;
        c->want = 0;
        return 0;
    }
    if (!strcmp(t->s, "--")) {
        c->rest = 1;
        o.kind = O_REST;
    } else if (*t->s == '-' && t->s[1]) {
        o.v = v ? v + 1 : NULL;
        found = option_name(t->s, &known_as);
        if (found > 1) o.kind = O_SEVERAL;
        else if (!found) o.kind = strncmp(t->s + 1 + (t->s[1] == '-'), "dpi-desync", 10) ? O_UNKNOWN : O_OLD;
        else if (v && known_as.takes == '!') o.kind = O_NO_VALUE_TAKEN;
        else o.kind = kind_of(&known_as);
        c->want = found == 1 && !v && known_as.takes == '=' ? c->nopt + 1 : 0;
        c->old |= o.kind == O_OLD;
        c->stages |= o.kind == O_STAGE;
    }
    o.nl = (uint8_t)c->nl;
    c->nl = 0;
    return add_opt(c, &o);
}

static int option_starts(const char *s, int lua) {
    struct name o;
    return s[0] == '-' && ((s[1] == '-' && !lua) || option_name(s, &o) == 1);
}

static int split(struct paste *c, char *s, int nl, const struct dsy_say *to) {
    for (;;) {
        const char *typed, *v;
        char *end, *next, was;
        size_t dashes;
        int init, lua, r;
        for (; is_space(*s); s++) nl |= *s == '\n';
        if (!*s) return 0;
        typed = c->want ? c->opt[c->want - 1].typed : s;
        dashes = strspn(typed, "-");
        init = dashes && !strncmp(typed + dashes, "lua-i", 5);
        v = c->want ? s : s + strcspn(s, "= \t\n\v\f");
        lua = init || (dashes && !strncmp(typed + dashes, "lua-d", 5) && !strncmp(v + (*v == '='), "luaexec", 7));
        for (end = s;; end = next) {
            while (*end && !is_space(*end)) end++;
            for (next = end; is_space(*next);) next++;
            if (++c->joined > WORDS_MAX) return too_many_words(to);
            if (!lua || !*next || !memchr(s, '=', (size_t)(end - s)) || option_starts(next, init)) break;
        }
        was = *end;
        *end = 0;
        r = token(c, &(struct token){.s = s, .inner = 1, .nl = (uint8_t)nl}, to);
        if (r || !was) return r;
        nl = was == '\n';
        s = end + 1;
    }
}

static size_t variable(const char *s) {
    size_t n = strspn(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_0123456789");
    if (!n || strchr("0123456789", *s)) return 0;
    n += s[n] == '+';
    return s[n] == '=' && (s[n + 1] == '"' || s[n + 1] == '\'') ? n + 1 : 0;
}

static size_t line_end(const char *in, size_t i, int *bare) {
    for (*bare = 1; in[i] && in[i] != '\n'; i++)
        if (in[i] == '-' && starts_a_word(in, i) && (in[i + 1] == '-' || (in[i + 1] >= 'a' && in[i + 1] <= 'z'))) *bare = 0;
    return i;
}

static int is_letter(char ch) { return (uint8_t)ch >= 0x80 || ((ch | 0x20) >= 'a' && (ch | 0x20) <= 'z'); }

static int tokenize(struct paste *c, const struct dsy_say *to) {
    const char *in = c->clean;
    size_t i = 0, n = c->n, plain = 0, line = 0;
    char *tok = malloc(n + 1);
    int r = 0, nl = 0, hash = 0, bare = 0;
    if (!tok) return -2;
    c->words = tok;
    while (!r) {
        size_t k = 0, closed = 0, start, var;
        char q = 0;
        int spaced = 0, ended = 0, literal = 0, whole;
        for (; i < n && is_blank(in[i]); i++) nl |= in[i] == '\n';
        if (i >= n) break;
        if (i >= line) line = line_end(in, i, &bare);
        hash = in[i] == '#' || (hash && !nl);
        start = i;
        var = c->want ? 0 : variable(in + i);
        while (i < n && !ended && (q || !is_blank(in[i]))) {
            char ch = in[i++];
            if (hash && !q && i > plain && (ch == '"' || ch == '\'')) {
                if (i > line) line = line_end(in, i, &bare);
                if (!memchr(in + i, ch, line - i)) plain = line;
            }
            if (q) {
                if (ch == q) {
                    q = 0;
                    if (!closed) closed = i;
                    continue;
                }
                if (is_space(ch) && in[i] == '-') spaced = 1;
                if (q == '"' && ch == '\\' && in[i] && strchr("\"\\$`", in[i])) ch = in[i++];
                tok[k++] = ch;
            } else if ((ch == '"' || ch == '\'') && i > plain &&
                       !(ch == '\'' && bare && !c->want && k && *tok != '-' && is_letter(in[i - 2]))) {
                q = ch;
            } else if (var && ch == ';') {
                ended = 1;
            } else {
                literal |= ch == '"' || ch == '\'';
                tok[k++] = ch;
            }
        }
        if (q)
            return dsy_refuse(DSY_NO_OTHER, dsy_about(to, "%.*s", (int)strcspn(in + start, " \t\n\v\f"), in + start),
                              "unclosed %s quote", q == '"' ? "double" : "single");
        tok[k] = 0;
        whole = closed == i - (size_t)ended && (in[start + var] == '"' || in[start + var] == '\'');
        if (var && whole) {
            c->conf = 1;
            r = boundary(c);
            if (!r) r = split(c, tok + var, nl, to);
            if (!r) r = boundary(c);
        } else if (spaced && whole && !c->want) {
            r = split(c, tok, nl, to);
        } else if (k || c->want) {
            r = token(c, &(struct token){.s = tok, .from = c->at[start], .to = c->at[i - 1] + 1, .inner = (uint8_t)literal, .nl = (uint8_t)nl}, to);
        } else {
            continue;
        }
        nl = 0;
        tok += k + 1;
    }
    return r ? r : boundary(c);
}

static const struct dsy_say *about(const struct dsy_say *to, const struct opt *o) {
    int n = (int)strcspn(o->typed, "=");
    return o->v ? dsy_about(to, "%.*s=%s", n, o->typed, o->v) : dsy_about(to, "%.*s", n, o->typed);
}

static const struct dsy_say *about_name(const struct dsy_say *to, const struct opt *o) {
    return dsy_about(to, "%.*s", (int)strcspn(o->typed, "="), o->typed);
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

enum { PORT_443 = 1, PORT_80 = 2, PORT_OTHER = 4 };

static int ports(const char *v) {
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
        if (hi) {
            if ((lo <= 443 && 443 <= hi) != neg) hit |= PORT_443;
            if ((lo <= 80 && 80 <= hi) != neg) hit |= PORT_80;
            if (neg ? lo > 1 || hi < 65535 : lo != hi || (lo != 80 && lo != 443)) hit |= PORT_OTHER;
        }
        if (!*v) break;
        if (*v != ',') return -1;
        v++;
    }
    return hit;
}

static int names(const struct opt *o, const char *option, const char *all, const struct dsy_say *to) {
    for (const char *list = o->v;;) {
        size_t n = strcspn(list, ",");
        if (!n) return dsy_refuse(DSY_NO_VALUE, about(to, o), "--%s: an empty name", option);
        if (!dsy_list_has(all, list, n))
            return dsy_refuse(DSY_NO_VALUE, about(to, o), "--%s: unknown name %.*s", option, n > 60 ? 60 : (int)n, list);
        if (!list[n] || (n == 3 && !memcmp(list, "all", 3))) return 0;
        list += n + 1;
    }
}

static int bound(const char *p, char *mode, uint32_t *v) {
    unsigned long read;
    *mode = *p;
    *v = 0;
    if (*p == 'a' || *p == 'x') return 0;
    if (!*p || !strchr("ndspb", *p) || p[1] < '0' || p[1] > '9') return -1;
    read = strtoul(p + 1, NULL, 10);
    *v = read > UINT32_MAX ? UINT32_MAX : (uint32_t)read;
    return 0;
}

static int range_read(const char *p, struct dsy_range *r) {
    *r = (struct dsy_range){.from = 'a', .to = 'a'};
    if (*p != '-' && *p != '<') {
        const char *sign = strchr(p, '-');
        if (bound(p, &r->from, &r->first)) return -1;
        if (r->from == 'x') return 0;
        if (!sign) sign = strchr(p, '<');
        if (!sign) return r->from == 'a' ? 0 : -1;
        p = sign;
    }
    r->below = *p == '<';
    return p[1] ? bound(p + 1, &r->to, &r->last) : 0;
}

static int range_holds(const struct dsy_range *r, const char *packet) {
    static const char modes[] = "ndspb";
    static const struct {
        const char *packet;
        unsigned long low[5], high[5];
    } first[] = {{"syn", {1, 0, 0, 0, 0}, {1, 0, 0, 0, 0}},
                 {"ack", {2, 0, 1, 1, 0}, {2, 0, 1, 1, 0}},
                 {"hello", {3, 1, 1, REFERENCE_MIN + 1, REFERENCE_MIN}, {3, 1, 1, REFERENCE_MSS + 1, REFERENCE_MSS}}};
    int i = 0;
    while (strcmp(first[i].packet, packet)) i++;
    if (r->from == 'x' || r->to == 'x') return 0;
    if (r->from != 'a' && first[i].high[strchr(modes, r->from) - modes] < r->first) return 0;
    return r->to == 'a' || first[i].low[strchr(modes, r->to) - modes] + (unsigned long)r->below <= r->last;
}

static int meets_datagrams(const struct dsy_range *r, int every) {
    enum { LEAST = 1200 };
    int met = 0;
    for (int i = 0; i < DSYQ_HELD_MAX; i++) {
        uint32_t low = LEAST * ((uint32_t)i + 1), high = DSY_UDP_MSS * ((uint32_t)i + 1);
        met += dsy_udp_in_range(r, i, every ? high : low, every ? low : high);
    }
    return every ? met == DSYQ_HELD_MAX : met > 0;
}

static int is_rotation(const char *call) {
    size_t n = strcspn(call, ":");
    return (n == 8 && !memcmp(call, "circular", 8)) || (n == 5 && !memcmp(call, "learn", 5));
}

static int number_of(const char *call) {
    const char *v;
    size_t n;
    int got = 0;
    if (!dsy_stage_arg(call, "strategy", &v, &n)) return 0;
    for (size_t i = 0; i < n; i++) {
        if (v[i] < '0' || v[i] > '9') return -1;
        got = got * 10 + (v[i] - '0');
        if (got > 64) return -1;
    }
    return got ? got : -1;
}

static int holds_answers(const char *payload) {
    static const char *const names[] = {"all", "known", "unknown", "empty", "tls_server_hello", "http_reply"};
    for (size_t i = 0; i < sizeof names / sizeof *names; i++)
        if (dsy_list_has(payload, names[i], strlen(names[i]))) return 1;
    return 0;
}

static int ends_a_section(const struct paste *c, size_t i, size_t first) {
    return c->opt[i].kind == O_NEW || c->opt[i].kind == O_BREAK || (c->list && c->opt[i].nl && i > first);
}

static int is_filter(const struct opt *o) { return o->kind >= O_TCP && o->kind <= O_PAYLOAD; }

static int repeats(const struct paste *c, size_t from, size_t to, size_t *left) {
    for (size_t i = from; i < to; i++)
        for (size_t k = 0; is_filter(&c->opt[i]) && k < c->nopt && *left; k++, --*left)
            if ((k < from || k >= to) && c->opt[k].kind == c->opt[i].kind && !strcmp(c->opt[k].v, c->opt[i].v)) return 1;
    return 0;
}

static int is_list(const struct paste *c, size_t first, size_t last, int excerpt) {
    size_t full = 0, lines = 0, filtered = 0, left = COMPARED_MAX;
    for (size_t i = first, end; i < last; i = end) {
        size_t stages = 0, options = 0, filters = 0;
        for (end = i; end < last && (end == i || !c->opt[end].nl); end++) {
            const struct opt *o = &c->opt[end];
            if (o->kind == O_BREAK || (excerpt && !c->tok[o->tok].keep)) continue;
            if (o->kind == O_NEW || (o->kind == O_STAGE && is_rotation(o->v))) return 0;
            options += o->kind != O_WORD && o->kind != O_BLOB && o->kind != O_INIT;
            stages += o->kind == O_STAGE;
            filters += is_filter(o);
        }
        if (options && !stages) return 0;
        lines += stages > 0;
        filtered += filters > 0;
        if (full < 2) full += stages > 1 || (filters && (excerpt || repeats(c, i, end, &left)));
    }
    return full > 1 && (!filtered || filtered == lines);
}

static int survey(struct paste *c, size_t first, struct section *s) {
    struct stage now = {.hello = 1, .own = 1, .quic = 1, .syn = 1, .ack = 1};
    int answers = 1;
    size_t i = first;
    *s = (struct section){.first = first, .st = c->nst, .rot = SIZE_MAX, .qrot = SIZE_MAX};
    for (; i < c->nopt && !ends_a_section(c, i, first); i++) {
        const struct opt *o = &c->opt[i];
        struct dsy_range range;
        int own;
        switch (o->kind) {
        case O_IDLE: s->idle = 1; break;
        case O_OLD:
            if (!s->old) s->old = o;
            break;
        case O_PAYLOAD:
            now.payload = o;
            now.quic = (uint8_t)dsy_payload_is_hello(DSY_QUIC, o->v, &own);
            now.hello = (uint8_t)dsy_payload_is_hello(DSY_TCP, o->v, &own);
            now.own = (uint8_t)own;
            answers = holds_answers(o->v);
            break;
        case O_OUT:
            now.out = o;
            if (range_read(o->v, &range)) break;
            now.ranged = !range_holds(&range, "hello");
            now.late = !meets_datagrams(&range, 0);
            now.syn = (uint8_t)range_holds(&range, "syn");
            now.ack = (uint8_t)range_holds(&range, "ack");
            break;
        case O_IN:
            range_read(o->v, &range);
            now.in = range.from == 'x' || range.to == 'x' ? NULL : o;
            break;
        case O_STAGE:
            if (room((void **)&c->st, c->nst, &c->rst, sizeof *c->st)) return -2;
            c->st[c->nst] = now;
            c->st[c->nst].o = o;
            c->st[c->nst].number = number_of(o->v);
            c->st[c->nst].tls = now.hello;
            for (const char *p = o->v; (p = strchr(p, ':')); p++) c->st[c->nst].params++;
            c->st[c->nst].rotation = (uint8_t)is_rotation(o->v);
            if (!answers || !now.in || !dsy_stage_takes_answers(o->v)) c->st[c->nst].in = NULL;
            if (c->st[c->nst].rotation && s->rot == SIZE_MAX && now.hello && !now.ranged) s->rot = c->nst;
            if (c->st[c->nst].rotation && s->qrot == SIZE_MAX && now.quic && !now.late) s->qrot = c->nst;
            c->nst++;
            break;
        default: break;
        }
    }
    s->last = i;
    s->nst = c->nst;
    return 0;
}

static int read_option(struct section *s, const struct opt *o, const struct dsy_say *to) {
    struct dsy_range r;
    int got;
    switch (o->kind) {
    case O_UNKNOWN: return dsy_refuse(DSY_NO_ARGUMENT, about_name(to, o), "%.48s: not an option of nfqws2", o->typed);
    case O_SEVERAL: return dsy_refuse(DSY_NO_ARGUMENT, about_name(to, o), "%.48s: the start of several options", o->typed);
    case O_NO_VALUE_TAKEN: return dsy_refuse(DSY_NO_VALUE, about(to, o), "%.60s takes no value", o->typed);
    case O_VALUE_MISSING: return dsy_refuse(DSY_NO_VALUE, about(to, o), "%.60s needs a value", o->typed);
    case O_IMPORT: return dsy_refuse(DSY_NO_ARGUMENT, about_name(to, o), "--import=%.60s is not supported", o->v);
    case O_TCP:
    case O_UDP:
        got = ports(o->v);
        if (got < 0)
            return dsy_refuse(DSY_NO_VALUE, about(to, o), "--filter-%s=%.51s: not a port list", o->kind == O_TCP ? "tcp" : "udp",
                              o->v);
        *(o->kind == O_TCP ? &s->tcp : &s->udp) = o;
        *(o->kind == O_TCP ? &s->ports : &s->uports) |= got;
        return 0;
    case O_PROTO: s->proto = o; return 0;
    case O_L3:
        s->l3 = o;
        s->ipv4 |= dsy_list_has(o->v, "ipv4", 4);
        return names(o, "filter-l3", "ipv4,ipv6", to);
    case O_L7:
        s->l7 = o;
        got = dsy_list_has(o->v, "all", 3) || dsy_list_has(o->v, "known", 5);
        s->tls = got || dsy_list_has(o->v, "tls", 3);
        s->http = got || dsy_list_has(o->v, "http", 4);
        s->quic = got || dsy_list_has(o->v, "quic", 4);
        return names(o, "filter-l7", protocols, to);
    case O_PAYLOAD:
        if (*o->v == '~')
            return dsy_refuse(DSY_NO_VALUE, about(to, o), "--payload=%.50s: nfqws2 takes ~ only in a stage's own payload=", o->v);
        return names(o, "payload", payloads, to);
    case O_OUT:
    case O_IN:
        return !range_read(o->v, &r) ? 0
                                     : dsy_refuse(DSY_NO_VALUE, about(to, o), "--%s-range=%.60s: not a packet range",
                                                  o->kind == O_OUT ? "out" : "in", o->v);
    default: return 0;
    }
}

static int refuse_nfqws1(const struct opt *o, const struct dsy_say *to) {
    return dsy_refuse(DSY_NO_NFQWS1, about_name(to, o), "%.40s: an nfqws1 strategy, nfqws2 takes --lua-desync=", o->typed);
}

static int belongs(const struct paste *c, const struct section *s, size_t i, int which) {
    int no = c->st[i].number;
    if (which < 0 || s->whole) return 1;
    if (s->rot != SIZE_MAX) return i < s->rot || (i > s->rot && no == which);
    return !which || !no || no == which;
}

static int plays_quic(const struct paste *c, const struct section *s, int which) {
    int hello = 0, quic = 0, udp = 0, tcp = 0;
    if (s->udp && s->uports & PORT_443 && s->l7 && s->quic && !s->tls) return 1;
    if (s->tcp || s->proto) return 0;
    if (s->udp) return s->uports & PORT_443 && (!s->l7 || s->quic);
    if (s->l7) return s->quic && !s->tls;
    for (size_t i = s->st; i < s->nst; i++) {
        const struct stage *st = &c->st[i];
        const char *v;
        char own[64];
        size_t n;
        int is_hello = st->tls, is_quic = st->quic, unused, proto = st->rotation ? 0 : dsy_call_proto(st->o->v);
        if (!belongs(c, s, i, which)) continue;
        if (strncmp(st->o->v, "send:", 5) && dsy_stage_arg(st->o->v, "payload", &v, &n) && n < sizeof own) {
            memcpy(own, v, n);
            own[n] = 0;
            is_hello &= dsy_payload_is_hello(DSY_TCP, own, &unused);
            is_quic &= dsy_payload_is_hello(DSY_QUIC, own, &unused);
        }
        hello |= is_hello;
        quic |= is_quic;
        udp |= proto > 0;
        tcp |= proto < 0;
    }
    return quic && (hello ? udp && !tcp : udp || !tcp);
}

static void take_quic(struct paste *c, struct section *s) {
    for (size_t i = s->st; i < s->nst; i++) {
        c->st[i].hello = c->st[i].quic;
        c->st[i].ranged = c->st[i].late;
        c->st[i].own = c->st[i].syn = c->st[i].ack = 0;
    }
    s->rot = s->qrot;
}

static int judge(const struct paste *c, struct section *s, const struct dsy_say *to) {
    const struct dsy_say quiet = {0};
    const struct opt *o;
    int bad = 0;
    for (size_t i = s->first; i < s->last; i++) bad |= read_option(s, &c->opt[i], bad || s->old ? &quiet : to) != 0;
    if (!s->side) s->side = plays_quic(c, s, -1) ? 1 : -1;
    if (s->old) return refuse_nfqws1(s->old, to);
    if (bad) return -1;
    if (s->l3 && !s->ipv4)
        return dsy_refuse(DSY_NO_ARGUMENT, about(to, s->l3), "for ipv6 alone, firc plays strategies over ipv4");
    if (s->side > 0) return 1;
    o = s->tcp ? NULL : s->udp ? s->udp : s->proto;
    if (o) return dsy_refuse(DSY_NO_ARGUMENT, about(to, o), "for other traffic than tls");
    if (s->l7 && !s->tls)
        return dsy_refuse(s->http ? DSY_NO_HTTP : DSY_NO_TLS, about(to, s->l7), "for %s",
                          s->http ? "http" : "other traffic than tls");
    if (!s->tcp || s->ports & (PORT_443 | PORT_OTHER)) return 0;
    return dsy_refuse(s->ports ? DSY_NO_HTTP : DSY_NO_TLS, about(to, s->tcp),
                      s->ports ? "for http" : "a port list without a port");
}

static int group(const struct paste *c, struct section *s, const struct dsy_say *to) {
    int rotates = s->rot != SIZE_MAX, missing = 1, covered = 0;
    if (!rotates)
        for (size_t i = s->st; i < s->nst; i++) s->whole |= c->st[i].rotation;
    if (s->whole) return 0;
    for (size_t i = rotates ? s->rot + 1 : s->st; i < s->nst; i++) {
        const struct stage *st = &c->st[i];
        const char *v;
        size_t n;
        if (!st->number) continue;
        dsy_stage_arg(st->o->v, "strategy", &v, &n);
        if (n > 60) n = 60;
        if (st->number < 0)
            return dsy_refuse(DSY_NO_NUMBER, dsy_about(to, "strategy=%.*s", (int)n, v),
                              "strategy=%.*s: a number from 1 to 64 expected", (int)n, v);
        s->numbers |= UINT64_C(1) << (st->number - 1);
        covered |= st->hello;
    }
    if (!rotates) return 0;
    while (missing <= 64 && s->numbers >> (missing - 1) & 1) missing++;
    if (!s->numbers || (missing <= 64 && s->numbers >> (missing - 1)))
        return dsy_refuse(DSY_NO_GAP, dsy_about(to, "%d", missing),
                          "no stage with strategy=%d, the numbers go from 1 without a gap", missing);
    s->whole = !covered && *c->st[s->rot].o->v == 'l';
    if (s->whole) s->numbers = 0;
    return 0;
}

static void drop_number(struct token *t, const char *call) {
    char *from = t->s + (call - t->s), *to = from;
    for (int first = 1;; first = 0) {
        size_t n = strcspn(from, ":");
        if (first || n < 8 || memcmp(from, "strategy", 8) || (n > 8 && from[8] != '=')) {
            if (!first) *to++ = ':';
            memmove(to, from, n);
            to += n;
        }
        from += n;
        if (!*from++) break;
    }
    *to = 0;
    t->inner = 1;
}

static void add_job(struct paste *c, int which) {
    if (c->njob < DSY_SPLIT_MAX) c->job[c->njob] = (struct job){c->nsec, which};
    c->njob++;
}

static int find_jobs(struct paste *c) {
    const struct dsy_say quiet = {0}, skipped = {.notes = &c->skipped};
    int number = 0;
    for (size_t first = 0; first < c->nopt;) {
        size_t had = c->njob;
        struct section s;
        if (survey(c, first, &s)) return -2;
        number += s.last > first;
        if (s.idle && s.nst > s.st) dsy_note(&skipped, DSY_NOTE_SECTION_SKIPPED, "%d", number);
        if (!s.idle && (s.nst > s.st || s.old)) {
            s.verdict = judge(c, &s, &quiet);
            if (s.verdict > 0) take_quic(c, &s);
            if (s.verdict >= 0 && group(c, &s, &quiet)) s.verdict = -1;
            if (s.verdict < 0 || !s.numbers) add_job(c, s.verdict < 0 ? -1 : 0);
            for (int no = 1; s.verdict >= 0 && no <= 64; no++)
                if (s.numbers >> (no - 1) & 1) add_job(c, no);
        }
        for (size_t i = s.first; c->list && s.nst > s.st && i < s.last; i++) {
            c->opt[i].line = (uint32_t)s.first + 1;
            if (c->opt[i].kind == O_BLOB || c->opt[i].kind == O_INIT) s.line = c->opt[i].line;
        }
        for (size_t i = s.st; s.verdict >= 0 && s.rot != SIZE_MAX && i < s.rot; i++)
            if (c->st[i].number) drop_number(&c->tok[c->st[i].o->vtok], c->st[i].o->v);
        first = s.last + (s.last < c->nopt && (c->opt[s.last].kind == O_NEW || c->opt[s.last].kind == O_BREAK));
        if (c->njob == had || had >= DSY_SPLIT_MAX) {
            c->nst = s.st;
            continue;
        }
        if (room((void **)&c->sec, c->nsec, &c->rsec, sizeof *c->sec)) return -2;
        c->sec[c->nsec++] = s;
    }
    return 0;
}

static int numeric_pos(const char *pos) {
    while (*pos) {
        size_t n = strcspn(pos, ","), digits = strspn(pos, "0123456789"), lead = strspn(pos, "0");
        if (n && digits == n && lead < n) return 1;
        pos += n;
        if (*pos) pos++;
    }
    return 0;
}

struct reference {
    uint8_t b[REFERENCE_MAX];
    struct dsy_hello h;
    struct dsy_profile p;
    struct dsy_plan plan;
};

static void wr16(uint8_t *p, size_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static int reference_hello(struct reference *r, size_t n) {
    enum { RANDOM = 11, EXTENSIONS = 114, AFTER_NAME = 142 };
    size_t whole = sizeof dsy_fake_default_tls;
    memset(r->b, 0xa5, n);
    memcpy(r->b, dsy_fake_default_tls, n == whole ? n : AFTER_NAME);
    memset(r->b + RANDOM, 0xa5, 32);
    if (n != whole) {
        wr16(r->b + 3, n - 5);
        wr16(r->b + 7, n - 9);
        wr16(r->b + EXTENSIONS, n - EXTENSIONS - 2);
        wr16(r->b + AFTER_NAME, 21);
        wr16(r->b + AFTER_NAME + 2, n - AFTER_NAME - 4);
    }
    return dsy_hello_parse(r->b, n, &r->h) == 1;
}

static const uint16_t reference_sizes[] = {sizeof dsy_fake_default_tls, REFERENCE_MIN, REFERENCE_MAX};
#define REFERENCES (sizeof reference_sizes / sizeof *reference_sizes)

static int out_of_memory(const struct dsy_say *to) {
    dsy_refuse(DSY_NO_OTHER, to, "out of memory");
    return -2;
}

static void lift_doubtful(struct dsy_odd *o) { o->badsum = o->ttl = o->min = 0; }

static int refuse_kept(const struct dsy_profile *p, int stage, const struct dsy_say *to) {
    struct reference *r = malloc(sizeof *r);
    long seq = p->stage[stage].tcp_seq, instead = -seq;
    int parsed = 1;
    if (!r) return out_of_memory(to);
    r->p = *p;
    r->p.stage[stage].tcp_seq = (int32_t)-seq;
    lift_doubtful(&r->p.stage[stage].odd);
    for (size_t i = 0; parsed && i < REFERENCES; i++) {
        struct dsy_delivery got = {0};
        parsed = reference_hello(r, reference_sizes[i]);
        if (!parsed || dsy_plan_build(&r->h, &r->p, &r->plan)) continue;
        dsy_plan_deliver(&r->plan, &r->h, REFERENCE_MSS, 1, 0, &got);
        if (got.skip == DSY_SKIP_SPOILED && got.stage <= stage + 1) instead = -10000;
    }
    free(r);
    if (!parsed) return out_of_memory(to);
    return dsy_refuse(DSY_NO_BREAKS, dsy_about(to, "tcp_seq=%ld", seq),
                      "tcp_seq=%ld: the server keeps the decoy, an upload past %ld bytes is corrupted; use tcp_seq=%ld", seq, seq,
                      instead);
}

static int refuse_break(const struct dsy_profile *p, const int *at, const struct dsy_delivery *got, size_t end,
                        struct dsy_say *to) {
    const struct dsy_stage *s = p->stage;
    int split = 0;
    switch (got->skip) {
    case DSY_SKIP_SEGMENTS: return dsy_refuse(DSY_NO_OTHER, to, "more than %d segments for one hello", DSY_PKTS_MAX);
    case DSY_SKIP_BUFFER: return dsy_refuse(DSY_NO_OTHER, to, "more than %d KB of decoys for one hello", DSY_BUF / 1024);
    case DSY_SKIP_FRAMES:
        return dsy_refuse(DSY_NO_OTHER, to, "more than %d packets or %d KB for one hello", DSY_FRAMES_MAX, DSY_BYTES_MAX / 1024);
    case DSY_SKIP_LOST:
        for (int i = 0; i < p->nstages; i++)
            split |= s[i].blob[0] && !s[i].nodrop && s[i].kind != DSY_FAKE && s[i].kind != DSY_TCPSEG;
        return dsy_refuse(DSY_NO_BREAKS, dsy_about(to, split ? "nodrop" : "drop"), "the hello is dropped and never sent%s",
                          split ? ": a decoy split needs nodrop" : "");
    default: break;
    }
    s += got->stage - 1;
    to->stage = at[got->stage - 1];
    if (s->kind == DSY_OOB)
        return dsy_refuse(DSY_NO_BREAKS, dsy_about(to, "oob"), "oob sends the whole hello, a part of it was sent before");
    if (s->blob[0] && (s->tcp_ts || s->tcp_seq || s->tcp_md5 || dsy_odd_name(&s->odd)) &&
        (s->kind == DSY_HOSTFAKESPLIT || s->kind == DSY_FAKEDSPLIT || s->kind == DSY_FAKEDDISORDER))
        return dsy_refuse(DSY_NO_BREAKS, dsy_about(to, "blob=%.80s", s->blob), "blob=%.40s would reach the server as data",
                          s->blob);
    if (got->bare && !s->blob[0] && s->seqovl[0])
        return dsy_refuse(DSY_NO_BREAKS, dsy_about(to, "seqovl=%s", s->seqovl),
                          "seqovl=%s: its fill would reach the server as data", s->seqovl);
    if (s->tcp_ts > 1)
        return dsy_refuse(DSY_NO_BREAKS, dsy_about(to, "tcp_ts=%ld", (long)s->tcp_ts),
                          "tcp_ts=%ld is newer than the hello, the server drops what comes after it", (long)s->tcp_ts);
    if (s->tcp_seq > 0) return refuse_kept(p, got->stage - 1, to);
    if (s->tcp_seq < 0)
        return dsy_refuse(DSY_NO_BREAKS, dsy_about(to, "tcp_seq=%ld", (long)s->tcp_seq),
                          "tcp_seq=%ld: the end of the decoy would reach the server as data", (long)s->tcp_seq);
    if (dsy_odd_dropped(&(struct dsy_odd){.ack = s->odd.ack}))
        return dsy_refuse(DSY_NO_BREAKS, dsy_about(to, "tcp_ack=%ld", (long)s->odd.ack),
                          "tcp_ack=%ld after a part of the hello: the server may read the decoy; add tcp_ts_up",
                          (long)s->odd.ack);
    if (s->odd.ack)
        return dsy_refuse(
            DSY_NO_BREAKS, dsy_about(to, "tcp_ack=%ld", (long)s->odd.ack),
            "tcp_ack=%ld: so small a step back is valid and the server reads the decoy; use tcp_ack=-66000:tcp_ts_up",
            (long)s->odd.ack);
    if (s->odd.min)
        return dsy_refuse(DSY_NO_BREAKS, dsy_about(to, "ip_autottl=%d,%d-%d", s->odd.delta, s->odd.min, s->odd.max),
                          "ip_autottl=%d,%d-%d reaches the server, which would read the decoy; the first number must be below 0",
                          s->odd.delta, s->odd.min, s->odd.max);
    if (s->odd.ttl)
        return dsy_refuse(DSY_NO_BREAKS, dsy_about(to, "ip_ttl=%d", s->odd.ttl),
                          "ip_ttl=%d reaches the server, which would read the decoy", s->odd.ttl);
    if (s->odd.set & DSY_URG)
        return dsy_refuse(DSY_NO_BREAKS, dsy_about(to, "tcp_flags_set=URG"),
                          "tcp_flags_set=URG: the server reads the decoy without a byte; add tcp_ts, tcp_seq or tcp_md5");
    return dsy_refuse(DSY_NO_BREAKS, dsy_about(to, "blob=%.80s", s->blob),
                      "a decoy %s the hello needs tcp_ts, tcp_seq or tcp_md5", got->at < end ? "ahead of" : "longer than");
}

static int refuse_nothing(const struct dsy_profile *p, const int *at, struct dsy_say *to) {
    for (int i = 0; i < p->nstages; i++) {
        const struct dsy_stage *s = &p->stage[i];
        to->stage = at[i];
        if (s->kind == DSY_HOSTFAKESPLIT)
            return dsy_refuse(DSY_NO_VALUE, dsy_about(to, "blob=%.80s", s->blob), "blob=%.40s has no host name to split at",
                              s->blob);
    }
    to->stage = 0;
    return dsy_refuse(DSY_NO_VALUE, dsy_about(to, "pos=%.60s", p->stage[0].pos), "pos=%.60s: no cut on the reference hello",
                      p->stage[0].pos);
}

static uint8_t fixed_mods(uint8_t mods, const char *blob) {
    return strcmp(blob, "reasm_data") ? (uint8_t)(mods & ~DSY_RND) : mods;
}

static int changes_the_hello(const struct dsy_profile *p, const int *at, struct dsy_say *to) {
    struct reference *r = malloc(sizeof *r);
    struct dsy_delivery got = {.skip = DSY_SKIP_SYSTEM}, first = {0};
    size_t end = 0;
    int acts = 0;
    if (r) r->p = *p;
    for (int i = 0; r && i < p->nstages; i++) {
        struct dsy_stage *s = &r->p.stage[i];
        s->mods = fixed_mods(s->mods, s->blob);
        s->pattern_mods = fixed_mods(s->pattern_mods, s->pattern);
        s->fill_mods = fixed_mods(s->fill_mods, s->fill);
    }
    for (size_t i = 0; r && !acts && i < REFERENCES; i++) {
        int rc;
        got.skip = DSY_SKIP_SYSTEM;
        if (!reference_hello(r, reference_sizes[i])) break;
        rc = dsy_plan_build(&r->h, &r->p, &r->plan);
        if (rc) got = (struct dsy_delivery){.skip = r->plan.skip};
        else rc = dsy_plan_deliver(&r->plan, &r->h, REFERENCE_MSS, 1, 0, &got);
        if (got.skip == DSY_SKIP_SYSTEM) break;
        acts = !rc && (r->plan.n || dsy_own_handshake(&r->p));
        if (!rc || end) continue;
        first = got;
        end = reference_sizes[i];
    }
    free(r);
    if (got.skip == DSY_SKIP_SYSTEM) return out_of_memory(to);
    if (acts) return 0;
    if (end) return refuse_break(p, at, &first, end, to);
    for (int i = 0; i < p->nstages; i++)
        if (numeric_pos(p->stage[i].pos)) return 0;
    return refuse_nothing(p, at, to);
}

static int dropped_by_all(const struct dsy_stage *s) {
    struct dsy_odd o = s->odd;
    lift_doubtful(&o);
    return s->tcp_ts < -1 || s->tcp_md5 || dsy_odd_dropped(&o);
}

static int out_of_window(const struct dsy_stage *s) {
    enum { LONGEST_DECOY = DSY_FILE_MAX + 1024 };
    return s->tcp_seq <= -LONGEST_DECOY || s->tcp_seq >= DSY_SERVER_WINDOW;
}

int dsy_decoy_may_arrive(const struct dsy_profile *p) {
    for (int i = 0; i < p->nstages; i++) {
        const struct dsy_stage *s = &p->stage[i];
        if (s->kind == DSY_SYNDATA && !dsy_warms(p) && strncmp(s->blob, "0x", 2)) return 1;
        if (dsy_in_handshake(s)) continue;
        if ((s->odd.badsum || s->odd.ttl || s->odd.min) && !dropped_by_all(s) && !out_of_window(s)) return 1;
    }
    return 0;
}

static int has_other_protection(const struct dsy_profile *p, int stage, const int *at) {
    struct dsy_say quiet = {0};
    struct dsy_profile q = *p;
    q.stage[stage].odd.badsum = q.stage[stage].odd.ttl = 0;
    return !changes_the_hello(&q, at, &quiet);
}

static void warn(const struct dsy_profile *p, const int *at, const struct dsy_say *to) {
    int badsum = 0, ttl = 0;
    unsigned left = (1u << p->nstages) - 1;
    for (int i = 0; i < p->nstages; i++)
        if (dsy_in_handshake(&p->stage[i])) left &= ~(1u << i);
    while (left) {
        const struct dsy_stage *s;
        int far = -1, near;
        for (int i = 0; i < p->nstages; i++)
            if (left >> i & 1 && (far < 0 || p->stage[i].odd.ttl > p->stage[far].odd.ttl)) far = i;
        left &= ~(1u << far);
        s = &p->stage[far];
        if (s->odd.set & DSY_SYN) dsy_note(to, DSY_NOTE_SYN, "%s", "");
        near = !ttl && dsy_odd_dropped(&(struct dsy_odd){.ttl = s->odd.ttl});
        if (!(s->odd.badsum && !badsum) && !near) continue;
        if (has_other_protection(p, far, at)) continue;
        badsum |= s->odd.badsum;
        if (near) ttl = s->odd.ttl;
    }
    if (badsum) dsy_note(to, DSY_NOTE_BADSUM, "%s", "");
    if (ttl) dsy_note(to, DSY_NOTE_TTL, "%d", ttl);
}

static int fits_the_handshake(const struct dsy_stage *s, const struct dsy_say *to) {
    enum { DATA_MAX = 1400, REPEATS_MAX = 20 };
    const struct dsy_odd *o = &s->odd;
    const char *hit = s->tcp_seq ? "tcp_seq" : s->tcp_ts && s->kind != DSY_PKTMOD ? "tcp_ts" : o->ack ? "tcp_ack" : o->set ? "tcp_flags_set" : o->unset ? "tcp_flags_unset" : NULL;
    uint8_t *data;
    size_t n = 0;
    int rc;
    if (s->kind == DSY_WSSIZE)
        return s->wsize || (s->scaled && !s->warm) ? 0 : dsy_refuse(DSY_NO_VALUE, dsy_about(to, "wsize="), "wssize without wsize=");
    if (s->kind == DSY_PKTMOD && (!o->ttl || hit || s->tcp_ts || s->tcp_md5 || s->ts_up || o->badsum || o->min))
        return dsy_refuse(DSY_NO_HANDSHAKE, dsy_about(to, "pktmod"), "pktmod changes only the ip_ttl of the handshake's ACK");
    if (o->min) return dsy_refuse(DSY_NO_HANDSHAKE, dsy_about(to, "ip_autottl"), "ip_autottl: the distance is not known before the first answer");
    if (s->repeats > REPEATS_MAX) return dsy_refuse(DSY_NO_HANDSHAKE, dsy_about(to, "repeats"), "repeats=%u on the SYN, %d at most", s->repeats, REPEATS_MAX);
    if (hit) return dsy_refuse(DSY_NO_BREAKS, dsy_about(to, "%s", hit), "%s on the SYN: the router would refuse the answer to it", hit);
    if (s->kind != DSY_SYNDATA) return 0;
    data = malloc(DSY_BLOB_MAX);
    if (!data) return out_of_memory(to);
    rc = dsy_blob(NULL, s->blob, s->sni, s->mods, data, DSY_BLOB_MAX, &n);
    free(data);
    if (!rc && n && n <= DATA_MAX) return 0;
    return dsy_refuse(DSY_NO_VALUE, dsy_about(to, "blob=%.80s", s->blob), "blob=%.60s: %zu bytes, one SYN takes 1 to %d", s->blob, n, DATA_MAX);
}

static int sane(const struct dsy_profile *p, const int *at, struct dsy_say *to) {
    int r;
    if (!p || p->nstages < 1 || p->nstages > DSY_STAGES)
        return dsy_refuse(DSY_NO_STAGES, dsy_about(to, "%d", DSY_STAGES), "%d stages, 1 to %d expected", p ? p->nstages : 0,
                          DSY_STAGES);
    for (int i = 0; i < p->nstages; i++) {
        const struct dsy_stage *s = &p->stage[i];
        struct dsy_odd odd;
        int fin;
        to->stage = at[i];
        if (dsy_in_handshake(s)) {
            r = fits_the_handshake(s, to);
            if (r) return r;
            continue;
        }
        if (s->kind < DSY_FAKE || (s->kind > DSY_DROP && s->kind != DSY_OOB)) return dsy_refuse(DSY_NO_FUNCTION, to, "unknown kind");
        if (s->kind == DSY_FAKE && !s->blob[0]) return dsy_refuse(DSY_NO_VALUE, dsy_about(to, "blob="), "fake without blob=");
        if ((s->kind == DSY_MULTISPLIT || s->kind == DSY_MULTIDISORDER || s->kind == DSY_OOB) && !s->blob[0] &&
            (s->tcp_ts || s->tcp_seq || s->tcp_md5 || dsy_odd_name(&s->odd))) {
            const char *hit = s->tcp_ts ? "tcp_ts" : s->tcp_seq ? "tcp_seq" : s->tcp_md5 ? "tcp_md5" : dsy_odd_name(&s->odd);
            return dsy_refuse(DSY_NO_BREAKS, dsy_about(to, "%s", hit), "%s would hit the real segments", hit);
        }
        fin = s->odd.set & DSY_FIN && !(s->odd.set & DSY_SYN) && (s->odd.set & DSY_ACK || !(s->odd.unset & DSY_ACK));
        if (fin || s->odd.set & DSY_RST)
            return dsy_refuse(DSY_NO_BREAKS, dsy_about(to, "tcp_flags_set=%s", fin ? "FIN" : "RST"),
                              "tcp_flags_set=%s: a router on the way would close the connection", fin ? "FIN" : "RST");
        odd = s->odd;
        if (s->tcp_ts > 0) odd.unset = 0;
        if (s->tcp_ts > -2 && s->tcp_ts && !s->tcp_seq && !s->tcp_md5 && !dsy_odd_dropped(&odd))
            return dsy_refuse(DSY_NO_BREAKS, dsy_about(to, "tcp_ts=%ld", (long)s->tcp_ts),
                              "tcp_ts=%ld is not older than the real segments", (long)s->tcp_ts);
        if (s->tcp_seq > 0 && s->tcp_seq < DSY_SERVER_WINDOW && !dropped_by_all(s)) return refuse_kept(p, i, to);
    }
    to->stage = 0;
    r = changes_the_hello(p, at, to);
    if (!r) warn(p, at, to);
    return r;
}

static int udp_sane(const struct dsy_profile *p, const int *at, struct dsy_say *to) {
    size_t sizes[4 + 2 * DSY_STAGES] = {1200, 1250, 1350, DSY_UDP_MSS}, nsizes = 4;
    static const uint8_t datagram[DSY_UDP_MSS] = {0xc3};
    static const uint8_t *const held[DSYQ_HELD_MAX] = {datagram, datagram, datagram, datagram};
    struct dsy_qplan *plan = malloc(sizeof *plan);
    uint8_t *blob = malloc(DSY_BLOB_MAX);
    int changed = 0, rc = plan && blob ? 0 : out_of_memory(to);
    for (int i = 0; !rc && i < p->nstages; i++) {
        const struct dsy_stage *s = &p->stage[i];
        size_t n = 0;
        to->stage = at[i];
        if (s->min > 1200 && s->min < DSY_UDP_MSS) sizes[nsizes++] = s->min;
        if (s->max > 1200 && s->max < DSY_UDP_MSS) sizes[nsizes++] = s->max;
        if (s->kind != DSY_FAKE) continue;
        if (!s->blob[0]) rc = dsy_refuse(DSY_NO_VALUE, dsy_about(to, "blob="), "fake without blob=");
        else if (dsy_blob(NULL, s->blob, s->sni, s->mods, blob, DSY_BLOB_MAX, &n) || !n || n > DSY_UDP_MSS)
            rc = dsy_refuse(DSY_NO_VALUE, dsy_about(to, "blob=%.80s", s->blob), "blob=%.60s: %zu bytes, one datagram takes 1 to %d",
                            s->blob, n, DSY_UDP_MSS);
    }
    to->stage = 0;
    for (size_t k = 0; !rc && k < nsizes; k++) {
        const size_t held_n[DSYQ_HELD_MAX] = {sizes[k], sizes[k], sizes[k], sizes[k]};
        int whole = 0, near = 0, cut = 0, all = (1 << DSYQ_HELD_MAX) - 1;
        int r = dsy_udp_plan(p, held, held_n, DSYQ_HELD_MAX, 64, DSY_UDP_MSS + 28, plan);
        if (r == DSY_UDP_NOROOM)
            rc = dsy_refuse(DSY_NO_OTHER, to, "more than %zu KB of decoys and padding for one hello", sizeof plan->store / 1024);
        else if (r)
            rc = dsy_refuse(DSY_NO_OTHER, to, "more than %d packets or %d KB for one datagram", DSY_FRAMES_MAX, DSY_BYTES_MAX / 1024);
        if (rc) break;
        for (int i = 0; i < plan->nd; i++) {
            const struct dsy_qdgram *d = &plan->d[i];
            int lost = dsy_odd_dropped(&(struct dsy_odd){.ttl = d->ttl == 64 ? 0 : d->ttl});
            if (d->real == DSYQ_WHOLE && !lost) whole |= 1 << d->of;
            cut |= d->real == DSYQ_CUT;
            if (d->real == DSYQ_WHOLE && lost) near = d->ttl;
            changed |= d->real != DSYQ_WHOLE || d->rep > 1 || d->frag || d->n != sizes[k] || d->ttl != 64;
        }
        changed |= plan->nd != DSYQ_HELD_MAX;
        if (whole == all) continue;
        if (near) rc = dsy_refuse(DSY_NO_BREAKS, dsy_about(to, "ip_ttl=%d", near), "ip_ttl=%d: the first packet does not reach the server", near);
        else if (cut) rc = dsy_refuse(DSY_NO_BREAKS, dsy_about(to, "increment"), "udplen cuts the first packet, the server cannot read it");
        else rc = dsy_refuse(DSY_NO_BREAKS, dsy_about(to, "drop"), "the first packet is dropped and never sent");
    }
    if (!rc && !changed) rc = dsy_refuse(DSY_NO_VALUE, to, "changes nothing in the first packet");
    free(blob);
    free(plan);
    return rc;
}

int dsy_profile_sane(const struct dsy_profile *p, char *why, size_t cap) {
    static const int at[DSY_STAGES] = {1, 2, 3, 4, 5, 6, 7, 8};
    struct dsy_say to = {.why = why, .why_cap = cap};
    return p && p->proto == DSY_QUIC ? udp_sane(p, at, &to) : sane(p, at, &to);
}

static int nothing_acts(enum dsy_proto proto, const struct opt *left, const struct dsy_say *to) {
    char own[64] = "";
    const char *list = own, *v;
    size_t n;
    if (left && left->kind == O_PAYLOAD) list = left->v;
    if (left && left->kind == O_STAGE && dsy_stage_arg(left->v, "payload", &v, &n) && n < sizeof own) memcpy(own, v, n);
    if (*own) dsy_about(to, "payload=%s", own);
    else if (left && left->kind != O_STAGE) about(to, left);
    else if (left && proto == DSY_QUIC) dsy_about(to, "%.*s", (int)strcspn(left->v, ":"), left->v);
    if (proto == DSY_QUIC) return dsy_refuse(DSY_NO_QUIC, to, "no stage acts on the quic initial");
    return dsy_refuse(dsy_list_has(list, "http_req", 8) ? DSY_NO_HTTP : DSY_NO_TLS, to, "no stage acts on the tls hello");
}

static int too_many(struct dsy_say *to) {
    to->stage = 0;
    return dsy_refuse(DSY_NO_STAGES, dsy_about(to, "%d", DSY_STAGES), "more than %d stages", DSY_STAGES);
}

static void note_section(const struct paste *c, const struct section *s, const struct dsy_say *to) {
    int rotates = s->rot != SIZE_MAX, only = s->whole || !(s->numbers & (s->numbers - 1));
    size_t k = s->st;
    if (s->tcp && !(s->ports & PORT_443)) dsy_note(to, DSY_NOTE_ANY_PORT, "%s", s->tcp->v);
    if (!rotates && !only) dsy_note(to, DSY_NOTE_SPLIT_NUMBERS, "%s", "");
    for (size_t i = s->first; i < s->last; i++) {
        const struct opt *o = &c->opt[i];
        int shown = (int)strcspn(o->typed, "=");
        struct dsy_range range;
        switch (o->kind) {
        case O_WORD: dsy_note(to, DSY_NOTE_IGNORED, "%s", o->typed); break;
        case O_REST: dsy_note(to, DSY_NOTE_REST_IGNORED, "%s", ""); break;
        case O_IGNORED: dsy_note(to, DSY_NOTE_IGNORED, "%.*s", shown, o->typed); break;
        case O_LIST: dsy_note(to, DSY_NOTE_EVERY_NAME, "%.*s", shown, o->typed); break;
        case O_OUT:
            range_read(o->v, &range);
            if (strcmp(o->v, "a") && (s->verdict > 0 ? meets_datagrams(&range, 1) : range_holds(&range, "hello")))
                dsy_note(to, DSY_NOTE_FIRST_ONLY, "%s", o->v);
            break;
        case O_IN:
            range_read(o->v, &range);
            if (range.from != 'x' && range.to != 'x')
                dsy_note(to, rotates ? DSY_NOTE_AUTO : DSY_NOTE_IGNORED, "--in-range=%s", o->v);
            break;
        case O_STAGE:
            if (k == s->rot) dsy_note(to, DSY_NOTE_AUTO, "%s", o->v);
            else if (c->st[k].rotation && k < s->rot) dsy_note(to, DSY_NOTE_OTHER_PACKETS, "%s", o->v);
            else if (rotates && !s->whole && k > s->rot && !c->st[k].number)
                dsy_note(to, DSY_NOTE_NEVER_RUNS, "%s", o->v);
            k++;
            break;
        default: break;
        }
    }
}

static int plays(const struct paste *c, const struct section *s, size_t i, int which) {
    return belongs(c, s, i, which) && !(c->st[i].rotation && (s->rot == SIZE_MAX || i <= s->rot));
}

static int opens(const struct stage *st, const struct dsy_say *to) {
    static const char *const names[] = {"syndata", "wssize", "oob", "send", "pktmod"};
    enum { SYNDATA, WSSIZE, OOB, SEND, PKTMOD, NONE };
    int syn = st->own && st->syn, ack = st->own && st->ack, hello = st->hello && !st->ranged, i = 0, fits;
    const char *call = st->o->v;
    const struct opt *why = st->out ? st->out : st->payload;
    while (i < NONE && (strlen(names[i]) != strcspn(call, ":") || strncmp(call, names[i], strlen(names[i])))) i++;
    if (i == NONE || (!syn && !ack && !hello)) return 0;
    if (hello && i >= SEND) return dsy_refuse(DSY_NO_FUNCTION, dsy_about(to, "%s", names[i]), "%s is not supported on the hello", names[i]);
    fits = i == SYNDATA ? syn : i == SEND ? syn && !ack : i == PKTMOD ? ack && !syn : syn && ack && hello;
    if (fits) return 1;
    return dsy_refuse(DSY_NO_HANDSHAKE, about(to, why), "%s with %.60s is not supported", names[i], why->typed);
}

static int play(struct paste *c, const struct section *s, int which, struct dsy_say *to, struct dsy_profile *p) {
    const struct opt *left = NULL;
    enum dsy_proto proto = s->verdict > 0 ? DSY_QUIC : DSY_TCP;
    int at[DSY_STAGES], n = 0, count = 0;
    for (size_t i = s->st; i < s->nst; i++) {
        const struct stage *st = &c->st[i];
        struct dsy_stage one;
        int r, opening;
        if (!plays(c, s, i, which)) continue;
        to->stage = ++count;
        if (count > STAGES_READ) return too_many(to);
        if (st->in)
            return dsy_refuse(DSY_NO_INCOMING, about(to, st->in), "--in-range=%.60s is not supported", st->in->v);
        opening = proto == DSY_TCP ? opens(st, to) : 0;
        if (opening < 0) return -1;
        if (!opening && (!st->hello || st->ranged)) {
            const struct opt *why = st->hello ? st->out : st->payload;
            if (st->own && (!st->ranged || st->syn || st->ack))
                return dsy_refuse(DSY_NO_HANDSHAKE, about(to, why), "--%s=%.60s is not supported",
                                  st->hello ? "out-range" : "payload", why->v);
            dsy_note(to, st->hello ? DSY_NOTE_SKIP_RANGE : DSY_NOTE_SKIP_PAYLOAD, "%s", why->v);
            if (!left) left = why;
            continue;
        }
        r = dsy_parse_stage(&c->defs, proto, st->o->v, &one, to);
        if (r < 0) return r;
        if (r) {
            if (!left) left = st->o;
            continue;
        }
        if (n == DSY_STAGES) return too_many(to);
        if (proto == DSY_QUIC && st->out) {
            struct dsy_range range;
            range_read(st->out->v, &range);
            if (!meets_datagrams(&range, 1)) one.out = range;
        }
        p->stage[n] = one;
        at[n++] = count;
    }
    to->stage = 0;
    if (!n) return nothing_acts(proto, left, to);
    p->nstages = (uint8_t)n;
    p->proto = (uint8_t)proto;
    return proto == DSY_QUIC ? udp_sane(p, at, to) : sane(p, at, to);
}

static struct dsy_say into(struct dsy_user *u, struct dsy_notes *notes) {
    return (struct dsy_say){0, u->why, u->code, u->arg, sizeof u->why, sizeof u->code, sizeof u->arg, notes};
}

static uint8_t proto_of(const struct section *s) { return s->side > 0 ? DSY_QUIC : DSY_TCP; }

static int build(struct paste *c, const struct job *job, struct dsy_user *u) {
    struct section *s = &c->sec[job->sec];
    struct dsy_notes notes = c->now.notes;
    struct dsy_say to = into(u, &notes);
    int r;
    u->prof.proto = proto_of(s);
    if (s->verdict < 0) return judge(c, s, &to) < 0 ? -1 : group(c, s, &to);
    if (c->now.no.code[0]) {
        memcpy(u->code, c->now.no.code, sizeof u->code);
        memcpy(u->arg, c->now.no.arg, sizeof u->arg);
        memcpy(u->why, c->now.no.why, sizeof u->why);
        return -1;
    }
    if (c->noted != job->sec + 1) {
        note_section(c, s, &to);
        c->of_section = notes;
        c->noted = job->sec + 1;
    }
    notes = c->of_section;
    r = play(c, s, job->which, &to, &u->prof);
    c->defs.n = c->now.ndefs;
    if (r) u->prof = (struct dsy_profile){.proto = proto_of(s)};
    else u->ident = dsy_profile_ident(&u->prof);
    dsy_notes_tell(&notes, u->notes);
    return r;
}

static int is_plain(const char *s) { return *s && !s[strcspn(s, " \t\n\v\f\"'\\$`")]; }

static size_t quoted(const char *s, char *out) {
    char q = strchr(s, '\'') ? '"' : '\'';
    size_t n = 2;
    if (out) *out++ = q;
    for (; *s; s++, n++) {
        if (q == '"' && strchr("\"\\$`", *s)) {
            if (out) *out++ = '\\';
            n++;
        }
        if (out) *out++ = *s;
    }
    if (out) *out = q;
    return n;
}

static void keep(struct paste *c, const struct opt *o) { c->tok[o->tok].keep = c->tok[o->vtok].keep = 1; }

static const char *lost_filter(const struct paste *c, const struct job *job) {
    const struct section *s = &c->sec[job->sec];
    if (s->verdict < 0 || (plays_quic(c, s, job->which) ? 1 : -1) == s->side) return "";
    return s->side > 0 ? "--filter-l7=quic" : "--filter-l7=tls";
}

static size_t choose(struct paste *c, const struct job *job) {
    const struct section *s = &c->sec[job->sec];
    size_t open[O_IN - O_PAYLOAD + 1] = {0}, st = s->st, n = strlen(lost_filter(c, job));
    int marked = 0;
    for (size_t i = 0; i < c->ntok; i++) c->tok[i].keep = 0;
    for (size_t i = 0; i < c->defs.n; i++) c->defs.v[i].used = 0;
    for (size_t i = s->first; i < s->last; i++) {
        const struct opt *o = &c->opt[i];
        if (o->kind >= O_PAYLOAD && o->kind <= O_IN && job->which >= 0) {
            open[o->kind - O_PAYLOAD] = i + 1;
        } else if (o->kind == O_STAGE) {
            const struct stage *stage = &c->st[st++];
            if (!belongs(c, s, st - 1, job->which)) continue;
            for (size_t k = 0; k < sizeof open / sizeof *open; k++) {
                if (open[k]) keep(c, &c->opt[open[k] - 1]);
                open[k] = 0;
            }
            keep(c, o);
            for (int k = 0; marked < STAGES_READ && k < stage->ndef; k++)
                if (stage->def[k] < c->defs.n) c->defs.v[stage->def[k]].used = 1;
            marked++;
        } else if (o->kind != O_WORD && o->kind != O_REST && o->kind != O_IGNORED && o->kind != O_INIT && o->kind != O_BLOB) {
            keep(c, o);
        }
    }
    if (c->now.no.code[0]) {
        keep(c, &c->opt[c->now.bad]);
        if (c->now.taken < c->defs.n) c->defs.v[c->now.taken].used = 1;
    }
    dsy_defs_close(&c->defs);
    for (size_t i = 0; i < c->defs.n; i++)
        if (c->defs.v[i].used) keep(c, &c->opt[c->defs.v[i].src]);
    for (size_t i = 0; i < c->ntok; i++) {
        struct token *t = &c->tok[i];
        if (!t->keep) continue;
        if (!t->shown) t->shown = !t->inner ? t->to - t->from : (uint32_t)(is_plain(t->s) ? strlen(t->s) : quoted(t->s, NULL));
        n += (n != 0) + t->shown;
    }
    return n;
}

static char *excerpt(const struct paste *c, const struct job *job, size_t size, size_t limit) {
    const struct section *s = &c->sec[job->sec];
    int nl = 0, flat = is_list(c, s->first, s->last, 1);
    char *text = malloc((size < limit ? size : limit) + 1), *out = text;
    if (!text) return NULL;
    out = stpcpy(out, lost_filter(c, job));
    nl = out > text;
    for (size_t i = 0; i < c->ntok; i++) {
        const struct token *t = &c->tok[i];
        nl |= t->nl;
        if (!t->keep) continue;
        if ((size_t)(out - text) + (out > text) + t->shown > limit) break;
        if (out > text) {
            *out = nl && !flat && out[-1] != '\\' ? '\n' : ' ';
            out++;
        }
        nl = 0;
        if (!t->inner) memcpy(out, c->text + t->from, t->shown);
        else if (is_plain(t->s)) memcpy(out, t->s, t->shown);
        else quoted(t->s, out);
        out += t->shown;
    }
    *out = 0;
    return text;
}

static int spend(struct paste *c, size_t work, const struct dsy_say *to) {
    c->work += work;
    if (c->work <= PARAMS_MAX) return 0;
    return dsy_refuse(DSY_NO_TEXT, dsy_about(to, "%d", PARAMS_MAX), "more than %d parameters in all its strategies", PARAMS_MAX);
}

static int define_all(struct paste *c, size_t line, const struct dsy_say *split) {
    struct refusal *no = &c->now.no;
    const struct dsy_say to = {0, no->why, no->code, no->arg, sizeof no->why, sizeof no->code, sizeof no->arg, &c->now.notes};
    const struct dsy_say quiet = {0};
    static const enum kind order[] = {O_BLOB, O_INIT};
    for (size_t k = 0; k < sizeof order / sizeof *order; k++)
        for (size_t i = 0; i < c->nopt; i++) {
            const struct opt *o = &c->opt[i];
            const struct dsy_say *heard = no->code[0] ? &quiet : &to;
            size_t was = c->defs.n, look = 1 + was / 64;
            int r;
            if (o->kind != order[k] || (o->line && o->line != line)) continue;
            if (spend(c, look + (k ? strlen(o->v) / 8 : 3 + strlen(o->v) / 64), split)) return -1;
            c->defs.src = i;
            r = k ? dsy_define_lua(&c->defs, o->v, 0, heard) : dsy_define_blob(&c->defs, o->v, heard);
            if (r == -2) return -2;
            if (r == DSY_DEFS_FULL)
                return dsy_refuse(DSY_NO_TEXT, dsy_about(split, "%d", DSY_DEFS), "more than %d blobs and lua names", DSY_DEFS);
            if (k && spend(c, c->defs.n - was, split)) return -1;
            if (!r || heard == &quiet) continue;
            c->now.bad = i;
            c->now.taken = k ? c->defs.n : dsy_def_find(&c->defs, o->v, strcspn(o->v, ":"));
            if (c->now.taken == c->defs.n) c->now.taken = SIZE_MAX;
        }
    c->now.ndefs = c->defs.n;
    return 0;
}

static int enter(struct paste *c, size_t sec, const struct dsy_say *split) {
    size_t line = c->sec[sec].line;
    if (c->entered == line + 1) return 0;
    c->entered = line + 1;
    c->now = (struct scope){.notes = c->skipped};
    c->defs.n = 0;
    return define_all(c, line, split);
}

static int count_params(struct paste *c, const struct dsy_say *to) {
    for (size_t i = 0; i < c->njob && i < DSY_SPLIT_MAX; i++) {
        const struct section *s = &c->sec[c->job[i].sec];
        int again = i && c->job[i - 1].sec == c->job[i].sec, r = enter(c, c->job[i].sec, to);
        size_t all = 0;
        if (r) return r;
        for (size_t k = s->st; !again && k < s->nst; k++) c->st[k].ndef = dsy_stage_uses(&c->defs, c->st[k].o->v, c->st[k].def);
        for (size_t k = s->st; s->verdict >= 0 && k < s->nst; k++)
            if (plays(c, s, k, c->job[i].which)) all += c->st[k].params + (size_t)c->st[k].ndef * (c->defs.n / 16);
        if (spend(c, all, to)) return -1;
    }
    c->work = 0;
    return 0;
}

static int no_jobs(const struct paste *c, const struct dsy_say *to) {
    struct section s = {0};
    for (size_t i = 0; i < c->nopt; i++)
        if (c->opt[i].kind != O_STAGE && read_option(&s, &c->opt[i], to)) return -1;
    return dsy_refuse(DSY_NO_TLS, to, c->stages ? "no tls section" : "no --lua-desync=");
}

static int read_paste(struct paste *c, const char *text, const struct dsy_say *to) {
    int r;
    memset(c, 0, sizeof *c);
    c->text = text ? text : "";
    if (strlen(c->text) > DSY_PASTE_MAX)
        return dsy_refuse(DSY_NO_TEXT, dsy_about(to, "%d", DSY_PASTE_MAX), "text over the limit of %d bytes", DSY_PASTE_MAX);
    r = clean(c);
    if (!r) r = tokenize(c, to);
    if (r) return r;
    if (c->old && !c->stages) {
        size_t i = 0;
        while (c->opt[i].kind != O_OLD) i++;
        return refuse_nfqws1(&c->opt[i], to);
    }
    c->list = !c->conf && is_list(c, 0, c->nopt, 0);
    if (find_jobs(c)) return -2;
    if (!c->njob) return no_jobs(c, to);
    if (c->njob > 1) memset(&c->skipped, 0, sizeof c->skipped);
    return count_params(c, to);
}

static int leave(struct paste *c, struct dsy_user *u, int r) {
    free(c->clean);
    free(c->at);
    free(c->words);
    free(c->tok);
    free(c->opt);
    free(c->st);
    free(c->sec);
    free(c->defs.v);
    if (r != -2) return r;
    memset(u, 0, sizeof *u);
    return out_of_memory(
        &(const struct dsy_say){.why = u->why, .code = u->code, .why_cap = sizeof u->why, .code_cap = sizeof u->code});
}

static int refuse_text(const struct dsy_say *to) {
    return dsy_refuse(DSY_NO_TEXT, dsy_about(to, "%d", DSY_USER_TEXT_MAX), "text over the limit of %d bytes", DSY_USER_TEXT_MAX);
}

int dsy_user_parse(const char *text, struct dsy_user *out) {
    struct paste c;
    struct dsy_say to;
    int r;
    if (!out) return -1;
    memset(out, 0, sizeof *out);
    to = into(out, NULL);
    r = read_paste(&c, text, &to);
    out->prof.proto = r ? DSY_TCP : DSY_QUIC;
    for (size_t i = 0; !r && i < c.nsec; i++)
        if (c.sec[i].side < 0) out->prof.proto = DSY_TCP;
    if (!r && strlen(c.text) > DSY_USER_TEXT_MAX) r = refuse_text(&to);
    if (!r && c.njob > 1)
        r = dsy_refuse(DSY_NO_SEVERAL, dsy_about(&to, "%zu", c.njob), "holds %zu strategies, add it in the WebUI", c.njob);
    if (!r) r = build(&c, c.job, out);
    return leave(&c, out, r);
}

static int candidate(struct paste *c, size_t k, struct dsy_cand *all) {
    struct dsy_cand *v = &all[k];
    const struct job *job = &c->job[k];
    const struct dsy_say to = into(&v->u, NULL);
    size_t size, typed = strlen(c->text);
    int alone = c->njob == 1 && typed <= DSY_USER_TEXT_MAX, r;
    memset(v, 0, sizeof *v);
    v->u.prof.proto = proto_of(&c->sec[job->sec]);
    r = enter(c, job->sec, &to);
    if (r) return r;
    size = choose(c, job);
    v->number = (int)k + 1;
    r = !alone && size > DSY_USER_TEXT_MAX ? refuse_text(&to) : build(c, job, &v->u);
    if (r == -2) return r;
    if (r)
        v->state = !strcmp(v->u.code, DSY_NO_FILE.name) ? DSY_CAND_FILE : DSY_CAND_REFUSED;
    for (size_t i = 0; !r && i < k; i++)
        if (all[i].u.ident == v->u.ident) {
            r = dsy_refuse(DSY_NO_SAME, dsy_about(&to, "%d", all[i].number), "same strategy as number %d of this text",
                           all[i].number);
            v->state = DSY_CAND_REFUSED;
            v->u.prof = (struct dsy_profile){.proto = v->u.prof.proto};
            v->u.ident = 0;
        }
    if (alone && (v->state != DSY_CAND_REFUSED || typed <= REFUSED_TEXT_MAX)) {
        v->text = malloc(typed + 1);
        if (v->text) memcpy(v->text, c->text, typed + 1);
    } else {
        v->text = excerpt(c, job, size, v->state == DSY_CAND_REFUSED ? REFUSED_TEXT_MAX : DSY_USER_TEXT_MAX);
    }
    return v->text ? 0 : -2;
}

void dsy_cand_free(struct dsy_cand *v, size_t n) {
    for (size_t i = 0; i < n; i++) {
        free(v[i].text);
        v[i].text = NULL;
    }
}

int dsy_user_split(const char *text, struct dsy_cand *out, size_t cap, size_t *n) {
    size_t most = cap < DSY_SPLIT_MAX ? cap : DSY_SPLIT_MAX, k = 0;
    struct paste c;
    struct dsy_say to;
    int r;
    *n = 0;
    if (!cap) return -1;
    memset(out, 0, sizeof *out);
    to = into(&out->u, NULL);
    r = read_paste(&c, text, &to);
    if (!r && c.njob > most) r = dsy_refuse(DSY_NO_TEXT, dsy_about(&to, "%zu", most), "more than %zu strategies", most);
    for (; !r && k < c.njob; k++) r = candidate(&c, k, out);
    if (r == -2) {
        dsy_cand_free(out, k);
        memset(out, 0, sizeof *out);
    }
    if (r) out->state = DSY_CAND_REFUSED;
    *n = r ? 1 : k;
    return leave(&c, &out->u, r);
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

static int unread(int err, const struct dsy_say *to) {
    dsy_refuse(DSY_NO_IO, to, "could not read the strategy: %s", strerror(err));
    return err;
}

static int load(int dfd, const char *name, struct dsy_user *u, char **text, int *err) {
    const struct dsy_say to = into(u, NULL);
    struct stat st;
    const char *limit;
    char *buf;
    size_t have = 0;
    int fd = openat(dfd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    int r = -1;
    if (text) *text = NULL;
    *err = 0;
    memset(u, 0, sizeof *u);
    if (fd < 0 && errno != ELOOP && errno != ENXIO) {
        *err = unread(errno, &to);
        if (*err == ENOENT) *err = 0;
        return -1;
    }
    if (fd >= 0 && fstat(fd, &st)) {
        *err = unread(errno, &to);
        close(fd);
        return -1;
    }
    if (fd < 0 || !S_ISREG(st.st_mode)) {
        if (fd >= 0) close(fd);
        return dsy_refuse(DSY_NO_OTHER, &to, "not a regular file");
    }
    if (st.st_size > DSY_USER_TEXT_MAX) {
        close(fd);
        return refuse_text(&to);
    }
    buf = malloc(DSY_USER_TEXT_MAX + 1);
    if (!buf) r = -2;
    else {
        for (;;) {
            ssize_t got = read(fd, buf + have, DSY_USER_TEXT_MAX + 1 - have);
            if (got <= 0) {
                if (!got) r = 0;
                else *err = unread(errno, &to);
                break;
            }
            have += (size_t)got;
            if (have > DSY_USER_TEXT_MAX) {
                refuse_text(&to);
                break;
            }
        }
        if (!r) {
            buf[have] = 0;
            if (strlen(buf) < have) r = dsy_refuse(DSY_NO_OTHER, &to, "a zero byte in the text");
        }
        if (!r) {
            if (text) {
                *text = strdup(buf);
                if (!*text) r = -2;
            }
            if (!r) {
                r = dsy_user_parse(buf, u);
                if (r == -1 && !strcmp(u->code, DSY_NO_IO.name)) *err = dsy_file_error(u->arg, &limit);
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

static int file_push(struct dsy_user_files *f, size_t *room, const char *name, char *text, const struct dsy_user *u,
                     int index, int err, uint32_t uses) {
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
    if (index < 0) {
        memcpy(e->why, u->why, sizeof e->why);
        memcpy(e->code, u->code, sizeof e->code);
        memcpy(e->arg, u->arg, sizeof e->arg);
    }
    e->proto = u->prof.proto;
    e->text = text;
    e->index = index;
    e->err = err;
    e->uses = uses;
    return 0;
}

size_t dsy_user_scan_files(const char *dir, char names[][33], struct dsy_user *users, size_t cap,
                           struct dsy_user_files *files) {
    DIR *d;
    struct dirent *e;
    char (*all)[256] = NULL;
    uint64_t *seen = NULL;
    size_t n = 0, room = 0, nseen = 0, out = 0, frooms = 0, late = 0, quic = 0;
    int oom = 0, err = 0;
    if (files) {
        files->v = NULL;
        files->n = 0;
        files->err = 0;
    }
    if (!dir || !names || !cap) {
        errno = 0;
        return 0;
    }
    d = opendir(dir);
    if (!d) {
        if (files) files->err = errno;
        if (!files && errno != ENOENT) return (size_t)-1;
        errno = 0;
        return 0;
    }
    while (!oom && (errno = 0, e = readdir(d))) {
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
    if (!oom) err = errno;
    if (files) files->err = err;
    if (!oom) seen = malloc(cap * sizeof *seen);
    if (!seen) oom = 1;
    if (!oom) {
        struct dsy_user u;
        if (n) qsort(all, n, sizeof *all, by_name);
        dsy_files_asked();
        for (size_t i = 0; !oom && i < n && (files || out < cap); i++) {
            const struct dsy_say to = into(&u, NULL);
            char *text = NULL;
            int failed, index = -1, r = load(dirfd(d), all[i], &u, files ? &text : NULL, &failed);
            uint32_t uses = dsy_files_asked();
            if (!err) err = failed;
            if (r != -2 && !dsy_user_name_ok(all[i])) {
                r = dsy_refuse(DSY_NO_NAME, dsy_about(&to, "%s", all[i]), "%s", DSY_USER_NAME_RULE);
            } else if (!r) {
                size_t j = 0;
                while (j < nseen && seen[j] != u.ident) j++;
                if (j < nseen) {
                    char same[40];
                    snprintf(same, sizeof same, "user:%s", names[j]);
                    r = dsy_refuse(DSY_NO_SAME, dsy_about(&to, "%s", same), "same strategy as %s", same);
                } else if (out >= cap) {
                    r = dsy_refuse(DSY_NO_ROOM, dsy_about(&to, "%zu", ++late), DSY_USER_LIMIT_FMT, (int)cap);
                } else if (u.prof.proto == DSY_QUIC && ++quic > DSY_USER_QUIC_MAX) {
                    r = dsy_refuse(DSY_NO_QUIC_ROOM, dsy_about(&to, "%zu", quic - DSY_USER_QUIC_MAX), DSY_USER_LIMIT_FMT " for quic",
                                   DSY_USER_QUIC_MAX);
                }
            }
            if (!r) {
                seen[nseen++] = u.ident;
                if (users) users[out] = u;
                memcpy(names[out], all[i], strlen(all[i]) + 1);
                index = (int)out++;
            }
            if (r == -2 || (files && file_push(files, &frooms, all[i], text, &u, index, failed, uses))) {
                free(text);
                oom = 1;
            }
        }
    }
    free(seen);
    free(all);
    closedir(d);
    if (oom && files) dsy_user_files_free(files);
    errno = oom ? ENOMEM : err;
    return oom ? (size_t)-1 : out;
}

size_t dsy_user_scan(const char *dir, char names[][33], struct dsy_user *users, size_t cap) {
    return dsy_user_scan_files(dir, names, users, cap, NULL);
}

static int order_line(const char *s, size_t n, struct dsy_order *o, int *star) {
    char name[33];
    if (n == 1 && *s == '*') {
        if ((*star)++) return -1;
        o->above = o->n;
        return 0;
    }
    if (!n) return 0;
    if (n > 32 || o->n == DSY_ORDER_NAMES_MAX) return -1;
    memcpy(name, s, n);
    name[n] = 0;
    if (strlen(name) != n || !dsy_user_name_ok(name)) return -1;
    for (size_t i = 0; i < o->n; i++)
        if (!strcmp(o->names[i], name)) return -1;
    memcpy(o->names[o->n++], name, n + 1);
    return 0;
}

int dsy_order_parse(const char *text, size_t len, struct dsy_order *o) {
    int star = 0, rc = len > DSY_ORDER_TEXT_MAX ? -1 : 0;
    o->n = o->above = 0;
    for (size_t at = 0; !rc && at < len;) {
        const char *nl = memchr(text + at, '\n', len - at);
        size_t end = nl ? (size_t)(nl - text) : len, n = end - at;
        if (n && text[end - 1] == '\r') n--;
        rc = order_line(text + at, n, o, &star);
        at = end + 1;
    }
    if (rc) o->n = 0;
    if (rc || !star) o->above = o->n;
    return rc;
}

int dsy_order_read(const char *dir, struct dsy_order *o) {
    char path[4096];
    struct stat st;
    char *buf = NULL;
    size_t have = 0;
    int err = 0, rc = -1;
    o->n = o->above = 0;
    if (!dir) return 0;
    if (snprintf(path, sizeof path, "%s/" DSY_ORDER_FILE, dir) >= (int)sizeof path) {
        errno = ENAMETOOLONG;
        return -1;
    }
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return errno == ENOENT ? 0 : -1;
    if (fstat(fd, &st)) err = errno;
    else if (!S_ISREG(st.st_mode)) err = EINVAL;
    else if (!(buf = malloc(DSY_ORDER_TEXT_MAX + 1))) err = ENOMEM;
    while (!err) {
        ssize_t got = read(fd, buf + have, DSY_ORDER_TEXT_MAX + 1 - have);
        if (got < 0 && errno == EINTR) continue;
        if (got < 0) err = errno;
        if (got <= 0) break;
        have += (size_t)got;
        if (have > DSY_ORDER_TEXT_MAX) err = EFBIG;
    }
    if (!err && dsy_order_parse(buf, have, o)) err = EINVAL;
    free(buf);
    close(fd);
    if (err) errno = err;
    else rc = o->n > 0;
    return rc;
}
