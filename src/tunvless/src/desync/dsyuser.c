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

#define REFERENCE_MSS 1448
#define REFERENCE_MIN 250
#define REFERENCE_MAX 1800

struct section {
    int seen, tcp, tcphit, udp, other, ipv4, ipv6, l7, l7tls, idle;
    const char *import;
    char own[96];
};

struct name {
    const char *s;
    size_t n;
    char takes;
};

struct item {
    const char *text;
    int at;
};

struct items {
    struct item *v;
    size_t n;
};

struct range {
    char from, to;
    unsigned long first, last;
    int below;
};

struct ctx {
    char *words;
    const char *want;
    int rest;
    int number;
    const char *payload, *range;
    int plskip, plempty, rgskip, rgearly;
    struct section cur;
    size_t said, unsaid, taken_n;
    int taken, any_stage;
    struct items stages, inits;
    struct dsy_defs defs;
    struct dsy_notes notes;
    struct dsy_say say;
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

static void say(char *buf, size_t cap, const char *fmt, ...) {
    va_list ap;
    if (!cap) return;
    va_start(ap, fmt);
    vsnprintf(buf, cap, fmt, ap);
    va_end(ap);
}

static int push(struct items *l, const char *text, int at) {
    struct item *grown = realloc(l->v, (l->n + 1) * sizeof *grown);
    if (!grown) return -2;
    l->v = grown;
    l->v[l->n++] = (struct item){text, at};
    return 0;
}

static int section_end(struct ctx *c, int last) {
    struct section *s = &c->cur;
    int other = c->taken || s->idle || (s->ipv6 && !s->ipv4) || (s->l7 && !s->l7tls) || (s->tcp ? !s->tcphit : s->udp || s->other);
    if (!other && s->import) return dsy_refuse(&c->say, "--import=%.60s is not supported", s->import);
    if (!other && s->own[0]) return dsy_refuse(&c->say, "%s", s->own);
    if (other) {
        c->notes.len[0] = c->said;
        c->notes.lost[0] = c->unsaid;
    }
    if (s->seen && s->udp && !s->tcp) {
        dsy_note(&c->say, 1, "udp section skipped");
    } else if (s->seen && other) {
        dsy_note(&c->say, 1, "section %d skipped", c->number);
    } else if (!other && !c->stages.n && !(last && !c->any_stage)) {
        return dsy_refuse(&c->say, "section %d takes the tls traffic and changes nothing in the hello", c->number);
    } else if (s->seen) {
        c->taken = 1;
        c->taken_n = c->stages.n;
    }
    c->stages.n = c->taken_n;
    c->said = c->notes.len[0];
    c->unsaid = c->notes.lost[0];
    memset(s, 0, sizeof *s);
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

static int names(struct ctx *c, const char *option, const char *list, const char *known) {
    for (;;) {
        size_t n = strcspn(list, ",");
        if (!n) return dsy_refuse(&c->say, "--%s: an empty name", option);
        if (!dsy_list_has(known, list, n)) return dsy_refuse(&c->say, "--%s: unknown name %.*s", option, n > 60 ? 60 : (int)n, list);
        if (!list[n] || (n == 3 && !memcmp(list, "all", 3))) return 0;
        list += n + 1;
    }
}

static int bound(const char *p, char *mode, unsigned long *v) {
    *mode = *p;
    *v = 0;
    if (*p == 'a' || *p == 'x') return 0;
    if (!*p || !strchr("ndspb", *p) || p[1] < '0' || p[1] > '9') return -1;
    *v = strtoul(p + 1, NULL, 10);
    return 0;
}

static int range_read(const char *p, struct range *r) {
    *r = (struct range){.from = 'a', .to = 'a'};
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

static int range_holds(const struct range *r, const char *packet) {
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

static int out_range(struct ctx *c, const char *v) {
    struct range r;
    if (range_read(v, &r)) return dsy_refuse(&c->say, "--out-range=%.60s: not a packet range", v);
    c->range = v;
    c->rgskip = !range_holds(&r, "hello");
    c->rgearly = range_holds(&r, "syn") || range_holds(&r, "ack");
    if (!c->rgskip && strcmp(v, "a")) dsy_note(&c->say, 0, "--out-range=%.40s: only the hello is changed", v);
    return 0;
}

static void section_start(struct ctx *c) {
    c->number++;
    c->plskip = c->rgskip = 0;
    c->plempty = 1;
}

static int stage(struct ctx *c, const char *call) {
    struct section *s = &c->cur;
    const char *option = c->plskip ? "payload" : "out-range", *v = c->plskip ? c->payload : c->range;
    c->any_stage = 1;
    s->seen++;
    if (!c->plskip && !c->rgskip) return push(&c->stages, call, s->seen);
    if (c->plempty && (c->rgskip ? c->rgearly : c->plskip) && !s->own[0])
        say(s->own, sizeof s->own, "stage %d: --%s=%.60s is not supported", s->seen, option, v);
    dsy_note(&c->say, 0, c->plskip ? "stage %d skipped: payload %.48s" : "stage %d skipped: --out-range=%.40s", s->seen, v);
    return 0;
}

static int find(const char *list, const char *typed, size_t n, struct name *out) {
    int found = 0;
    for (const char *p = list; *p;) {
        size_t len = strcspn(p, "=?!");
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

static int option(struct ctx *c, const char *typed, const struct name *o, const char *v) {
    struct section *s = &c->cur;
    int shown = (int)strcspn(typed, "=");
    if (shown > 48) shown = 48;
#define IS(word) (o->n == sizeof word - 1 && !memcmp(o->s, word, o->n))
    if (IS("new")) {
        int r = section_end(c, 0);
        section_start(c);
        return r;
    }
    if (IS("skip") || IS("template")) s->idle = 1;
    else if (IS("import")) s->import = v;
    else if (IS("lua-desync")) return stage(c, v);
    else if (IS("lua-init")) return push(&c->inits, v, 0);
    else if (IS("blob")) return dsy_define_blob(&c->defs, v, &c->say);
    else if (IS("out-range")) return out_range(c, v);
    else if (IS("filter-tcp")) {
        int holds = tcp_holds_443(v);
        if (holds < 0) return dsy_refuse(&c->say, "--filter-tcp=%.51s: not a port list", v);
        s->tcp = 1;
        s->tcphit |= holds;
    } else if (IS("filter-udp")) s->udp = 1;
    else if (IS("filter-icmp") || IS("filter-ipp")) s->other = 1;
    else if (IS("filter-l3")) {
        s->ipv4 |= dsy_list_has(v, "ipv4", 4);
        s->ipv6 = 1;
        return names(c, "filter-l3", v, "ipv4,ipv6");
    } else if (IS("filter-l7")) {
        s->l7 = 1;
        s->l7tls = dsy_list_has(v, "all", 3) || dsy_list_has(v, "known", 5) || dsy_list_has(v, "tls", 3);
        return names(c, "filter-l7", v, protocols);
    } else if (IS("payload")) {
        if (*v == '~') return dsy_refuse(&c->say, "--payload=%.50s: nfqws2 takes ~ only in a stage's own payload=", v);
        c->payload = v;
        c->plskip = !dsy_payload_is_hello(v, &c->plempty);
        return names(c, "payload", v, payloads);
    } else if (!strncmp(o->s, "hostlist", 8) || !strncmp(o->s, "ipset", 5)) {
        dsy_note(&c->say, 0, "%.*s: applies to every name", shown, typed);
    } else {
        dsy_note(&c->say, 1, "%.*s ignored", shown, typed);
    }
#undef IS
    return 0;
}

static int token(struct ctx *c, const char *t) {
    const char *typed = c->want ? c->want : t, *v = c->want ? t : strchr(t, '=');
    struct name o;
    int found;
    if (c->rest) return 0;
    if (c->want) {
        c->want = NULL;
        option_name(typed, &o);
        return option(c, typed, &o, v);
    }
    if (*t != '-' || !t[1]) {
        dsy_note(&c->say, 1, "%.48s ignored", t);
        return 0;
    }
    if (!strcmp(t, "--")) {
        c->rest = 1;
        dsy_note(&c->say, 1, "everything after -- ignored");
        return 0;
    }
    found = option_name(t, &o);
    if (found != 1) return dsy_refuse(&c->say, "%.48s: %s", t, found ? "the start of several options" : "not an option of nfqws2");
    if (v && o.takes == '!') return dsy_refuse(&c->say, "%.60s takes no value", t);
    if (!v && o.takes == '=') {
        c->want = t;
        return 0;
    }
    return option(c, t, &o, v ? v + 1 : NULL);
}

static int is_space(char ch) { return ch == ' ' || ch == '\t' || ch == '\n' || ch == '\v' || ch == '\f'; }

static int option_starts(const char *s, int lua) {
    struct name o;
    return s[0] == '-' && ((s[1] == '-' && !lua) || option_name(s, &o) == 1);
}

static int split(struct ctx *c, char *s) {
    while (*s) {
        const char *typed = c->want ? c->want : s;
        char *end = s, *next;
        struct name o;
        int r, whole, lua = *typed == '-' && option_name(typed, &o) == 1 && o.n == 8 && !memcmp(o.s, "lua-init", 8);
        do {
            while (*end && !is_space(*end)) end++;
            whole = memchr(s, '=', (size_t)(end - s)) != NULL;
            next = end;
            while (is_space(*next)) next++;
        } while (whole && *next && !option_starts(next, lua) && (end = next));
        *end = 0;
        r = *s ? token(c, s) : 0;
        if (r) return r;
        s = next;
    }
    return 0;
}

static int tokenize(struct ctx *c, const char *in, size_t n) {
    char *tok = malloc(n + 1);
    size_t i = 0;
    int r = 0;
    if (!tok) return -2;
    c->words = tok;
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
                if (is_space(ch) && in[i] == '-') spaced = 1;
                if (q == '"' && ch == '\\' && in[i] && strchr("\"\\$`", in[i])) ch = in[i++];
                tok[k++] = ch;
            } else if (ch == '"' || ch == '\'') {
                q = ch;
            } else {
                tok[k++] = ch;
            }
        }
        if (q) {
            r = dsy_refuse(&c->say, "unclosed %s quote", q == '"' ? "double" : "single");
            break;
        }
        tok[k] = 0;
        if (!k) continue;
        if (spaced && !c->want && (first == '"' || first == '\'') && closed == i) r = split(c, tok);
        else r = token(c, tok);
        tok += k + 1;
    }
    if (!r && c->want) r = dsy_refuse(&c->say, "%.60s needs a value", c->want);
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
    dsy_refuse(to, "out of memory");
    return -2;
}

static int refuse_kept(const struct dsy_profile *p, int stage, const struct dsy_say *to) {
    struct reference *r = malloc(sizeof *r);
    long seq = p->stage[stage].tcp_seq, instead = -seq;
    int parsed = 1;
    if (!r) return out_of_memory(to);
    r->p = *p;
    r->p.stage[stage].tcp_seq = (int32_t)-seq;
    r->p.stage[stage].odd.badsum = r->p.stage[stage].odd.ttl = 0;
    for (size_t i = 0; parsed && i < REFERENCES; i++) {
        struct dsy_delivery got = {0};
        parsed = reference_hello(r, reference_sizes[i]);
        if (!parsed || dsy_plan_build(&r->h, &r->p, &r->plan)) continue;
        dsy_plan_deliver(&r->plan, &r->h, REFERENCE_MSS, 1, 0, &got);
        if (got.skip == DSY_SKIP_SPOILED && got.stage <= stage + 1) instead = -10000;
    }
    free(r);
    if (!parsed) return out_of_memory(to);
    return dsy_refuse(to, "tcp_seq=%ld: the server keeps the decoy, an upload past %ld bytes is corrupted; use tcp_seq=%ld", seq, seq,
                      instead);
}

static int refuse_break(const struct dsy_profile *p, const int *at, const struct dsy_delivery *got, size_t end,
                        struct dsy_say *to) {
    const struct dsy_stage *s = p->stage;
    int split = 0;
    switch (got->skip) {
    case DSY_SKIP_SEGMENTS: return dsy_refuse(to, "more than %d segments for one hello", DSY_PKTS_MAX);
    case DSY_SKIP_BUFFER: return dsy_refuse(to, "more than %d KB of decoys for one hello", DSY_BUF / 1024);
    case DSY_SKIP_FRAMES:
        return dsy_refuse(to, "more than %d packets or %d KB for one hello", DSY_FRAMES_MAX, DSY_BYTES_MAX / 1024);
    case DSY_SKIP_LOST:
        for (int i = 0; i < p->nstages; i++) split |= s[i].blob[0] && !s[i].nodrop && s[i].kind != DSY_FAKE && s[i].kind != DSY_TCPSEG;
        return dsy_refuse(to, "the hello is dropped and never sent%s", split ? ": a decoy split needs nodrop" : "");
    default: break;
    }
    s += got->stage - 1;
    to->stage = at[got->stage - 1];
    if (s->blob[0] && (s->tcp_ts || s->tcp_seq || s->tcp_md5 || dsy_odd_name(&s->odd)) &&
        (s->kind == DSY_HOSTFAKESPLIT || s->kind == DSY_FAKEDSPLIT || s->kind == DSY_FAKEDDISORDER))
        return dsy_refuse(to, "blob=%.40s would reach the server as data", s->blob);
    if (got->bare && !s->blob[0] && s->seqovl[0]) return dsy_refuse(to, "seqovl=%s: its fill would reach the server as data", s->seqovl);
    if (s->tcp_ts > 1) return dsy_refuse(to, "tcp_ts=%ld is newer than the hello, the server drops what comes after it", (long)s->tcp_ts);
    if (s->tcp_seq > 0) return refuse_kept(p, got->stage - 1, to);
    if (s->tcp_seq < 0) return dsy_refuse(to, "tcp_seq=%ld: the end of the decoy would reach the server as data", (long)s->tcp_seq);
    if (dsy_odd_dropped(&(struct dsy_odd){.ack = s->odd.ack}))
        return dsy_refuse(to, "tcp_ack=%ld after a part of the hello: the server may read the decoy; add tcp_ts_up", (long)s->odd.ack);
    if (s->odd.ack)
        return dsy_refuse(to, "tcp_ack=%ld: so small a step back is valid and the server reads the decoy; use tcp_ack=-66000:tcp_ts_up",
                          (long)s->odd.ack);
    if (s->odd.ttl) return dsy_refuse(to, "ip_ttl=%d reaches the server, which would read the decoy", s->odd.ttl);
    if (s->odd.set & DSY_URG)
        return dsy_refuse(to, "tcp_flags_set=URG: the server reads the decoy without a byte; add tcp_ts, tcp_seq or tcp_md5");
    return dsy_refuse(to, "a decoy %s the hello needs tcp_ts, tcp_seq or tcp_md5", got->at < end ? "ahead of" : "longer than");
}

static int refuse_nothing(const struct dsy_profile *p, const int *at, struct dsy_say *to) {
    for (int i = 0; i < p->nstages; i++) {
        const struct dsy_stage *s = &p->stage[i];
        to->stage = at[i];
        if (s->kind == DSY_HOSTFAKESPLIT) return dsy_refuse(to, "blob=%.40s has no host name to split at", s->blob);
    }
    to->stage = 0;
    return dsy_refuse(to, "pos=%.60s: no cut on the reference hello", p->stage[0].pos);
}

static int changes_the_hello(const struct dsy_profile *p, const int *at, struct dsy_say *to) {
    struct reference *r = malloc(sizeof *r);
    struct dsy_delivery got = {.skip = DSY_SKIP_SYSTEM}, first = {0};
    size_t end = 0;
    int acts = 0;
    for (size_t i = 0; r && !acts && i < REFERENCES; i++) {
        int rc;
        got.skip = DSY_SKIP_SYSTEM;
        if (!reference_hello(r, reference_sizes[i])) break;
        rc = dsy_plan_build(&r->h, p, &r->plan);
        if (rc) got = (struct dsy_delivery){.skip = r->plan.skip};
        else rc = dsy_plan_deliver(&r->plan, &r->h, REFERENCE_MSS, 1, 0, &got);
        if (got.skip == DSY_SKIP_SYSTEM) break;
        acts = !rc && r->plan.n;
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
    o.badsum = o.ttl = 0;
    return s->tcp_ts < -1 || s->tcp_md5 || dsy_odd_dropped(&o);
}

static int has_other_protection(const struct dsy_profile *p, int stage, const int *at) {
    struct dsy_say quiet = {0};
    struct dsy_profile q = *p;
    q.stage[stage].odd.badsum = q.stage[stage].odd.ttl = 0;
    return !changes_the_hello(&q, at, &quiet);
}

static void warn(const struct dsy_profile *p, const int *at, const struct dsy_say *to) {
    for (int i = 0; i < p->nstages; i++) {
        const struct dsy_stage *s = &p->stage[i];
        int alone = (s->odd.badsum || s->odd.ttl) && !has_other_protection(p, i, at);
        if (alone && s->odd.badsum) dsy_note(to, 0, "badsum: some large sites take the decoy for data");
        if (s->odd.set & DSY_SYN) dsy_note(to, 0, "tcp_flags_set=SYN: some large sites reset the connection");
        if (alone && dsy_odd_dropped(&(struct dsy_odd){.ttl = s->odd.ttl}))
            dsy_note(to, 0, "ip_ttl=%d: only for a server farther away than that", s->odd.ttl);
    }
}

static int sane(const struct dsy_profile *p, const int *at, struct dsy_say *to) {
    int r;
    if (!p || p->nstages < 1 || p->nstages > DSY_STAGES)
        return dsy_refuse(to, "%d stages, 1 to %d expected", p ? p->nstages : 0, DSY_STAGES);
    for (int i = 0; i < p->nstages; i++) {
        const struct dsy_stage *s = &p->stage[i];
        struct dsy_odd odd;
        int fin;
        to->stage = at[i];
        if (s->kind < DSY_FAKE || s->kind > DSY_DROP) return dsy_refuse(to, "unknown kind");
        if (s->kind == DSY_FAKE && !s->blob[0]) return dsy_refuse(to, "fake without blob=");
        if ((s->kind == DSY_MULTISPLIT || s->kind == DSY_MULTIDISORDER) && !s->blob[0] &&
            (s->tcp_ts || s->tcp_seq || s->tcp_md5 || dsy_odd_name(&s->odd)))
            return dsy_refuse(to, "%s would hit the real segments",
                              s->tcp_ts ? "tcp_ts" : s->tcp_seq ? "tcp_seq" : s->tcp_md5 ? "tcp_md5" : dsy_odd_name(&s->odd));
        fin = s->odd.set & DSY_FIN && !(s->odd.set & DSY_SYN) && (s->odd.set & DSY_ACK || !(s->odd.unset & DSY_ACK));
        if (fin || s->odd.set & DSY_RST)
            return dsy_refuse(to, "tcp_flags_set=%s: a router on the way would close the connection", fin ? "FIN" : "RST");
        odd = s->odd;
        if (s->tcp_ts > 0) odd.unset = 0;
        if (s->tcp_ts > -2 && s->tcp_ts && !s->tcp_seq && !s->tcp_md5 && !dsy_odd_dropped(&odd))
            return dsy_refuse(to, "tcp_ts=%ld is not older than the real segments", (long)s->tcp_ts);
        if (s->tcp_seq > 0 && s->tcp_seq < DSY_SERVER_WINDOW && !dropped_by_all(s)) return refuse_kept(p, i, to);
    }
    to->stage = 0;
    r = changes_the_hello(p, at, to);
    if (!r) warn(p, at, to);
    return r;
}

int dsy_profile_sane(const struct dsy_profile *p, char *why, size_t cap) {
    static const int at[DSY_STAGES] = {1, 2, 3, 4, 5, 6, 7, 8};
    struct dsy_say to = {.why = why, .why_cap = cap};
    return sane(p, at, &to);
}

static int stages(struct ctx *c, struct dsy_profile *p) {
    int at[DSY_STAGES], n = 0, r;
    memset(p, 0, sizeof *p);
    for (size_t i = 0; i < c->inits.n; i++) {
        r = dsy_define_lua(&c->defs, c->inits.v[i].text, 0, &c->say);
        if (r) return r;
    }
    for (size_t i = 0; i < c->taken_n; i++) {
        struct dsy_stage one;
        c->say.stage = c->stages.v[i].at;
        r = dsy_parse_stage(&c->defs, c->stages.v[i].text, &one, &c->say);
        if (r < 0) return r;
        if (r) continue;
        if (n < DSY_STAGES) {
            p->stage[n] = one;
            at[n] = c->say.stage;
        }
        n++;
    }
    c->say.stage = 0;
    if (!n) return dsy_refuse(&c->say, "no stage acts on the tls hello");
    if (n > DSY_STAGES) return dsy_refuse(&c->say, "%d stages, at most %d", n, DSY_STAGES);
    p->nstages = (uint8_t)n;
    return sane(p, at, &c->say);
}

int dsy_user_parse(const char *text, struct dsy_user *out) {
    struct ctx c;
    struct dsy_profile p;
    char *txt;
    int r;
    if (!out) return -1;
    memset(out, 0, sizeof *out);
    if (!text) {
        say(out->why, sizeof out->why, "no --lua-desync=");
        return -1;
    }
    txt = clean(text);
    if (!txt) {
        say(out->why, sizeof out->why, "out of memory");
        return -2;
    }
    memset(&c, 0, sizeof c);
    section_start(&c);
    c.say = (struct dsy_say){0, out->why, out->need, sizeof out->why, sizeof out->need, &c.notes};
    r = tokenize(&c, txt, strlen(txt));
    if (!r) r = section_end(&c, 1);
    if (!r) {
        if (!c.taken) {
            say(out->why, sizeof out->why, "%s", c.any_stage ? "no tls section" : "no --lua-desync=");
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
    dsy_notes_join(&c.notes, out->note, sizeof out->note);
    free(c.stages.v);
    free(c.inits.v);
    free(c.defs.v);
    free(c.words);
    free(txt);
    return r;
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
            if (dsy_golden(k, &g)) {
                oom = 1;
            } else {
                bnum[nb++] = g.number;
                seen[nseen++] = dsy_profile_ident(&g);
            }
        for (size_t i = 0; !oom && i < n && (files || out < cap); i++) {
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
