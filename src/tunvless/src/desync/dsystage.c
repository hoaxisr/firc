#include "dsystage.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "dsyblob.h"

#define BLOB_MAX 16384
#define BIT(kind) (1u << (kind))

enum {
    FAKED = BIT(DSY_FAKEDSPLIT) | BIT(DSY_FAKEDDISORDER),
    SPLITS = BIT(DSY_MULTISPLIT) | BIT(DSY_MULTIDISORDER) | FAKED,
    CUTS = SPLITS | BIT(DSY_TCPSEG),
    DROPPERS = SPLITS | BIT(DSY_HOSTFAKESPLIT),
    SENDERS = DROPPERS | BIT(DSY_TCPSEG) | BIT(DSY_FAKE),
    ANY = SENDERS | BIT(DSY_DROP),
};

enum key {
    K_REFUSED,
    K_BLOB,
    K_OPTIONAL,
    K_TLS_MOD,
    K_POS,
    K_HOST,
    K_SEQOVL,
    K_PATTERN,
    K_FILL,
    K_MIDHOST,
    K_DISORDER_AFTER,
    K_NOFAKE1,
    K_NOFAKE2,
    K_NOFAKE3,
    K_NOFAKE4,
    K_NODROP,
    K_REPEATS,
    K_TCP_TS,
    K_TCP_SEQ,
    K_TCP_MD5,
    K_TS_UP,
    K_IP_ID,
    K_IP_ID_CONN,
    K_TCP_ACK,
    K_FLAGS_SET,
    K_FLAGS_UNSET,
    K_BADSUM,
    K_IP_TTL,
    K_PAYLOAD,
    K_DIR,
};

static const char *const kinds[] = {"",           "fake",          "multisplit", "multidisorder", "hostfakesplit",
                                    "fakedsplit", "fakeddisorder", "tcpseg",     "drop"};

static const struct {
    const char *name;
    unsigned kinds;
    enum key key;
} keys[] = {
    {"blob", SENDERS, K_BLOB},
    {"optional", SENDERS, K_OPTIONAL},
    {"tls_mod", BIT(DSY_FAKE), K_TLS_MOD},
    {"pos", CUTS, K_POS},
    {"host", BIT(DSY_HOSTFAKESPLIT), K_HOST},
    {"seqovl", CUTS, K_SEQOVL},
    {"seqovl_pattern", CUTS, K_PATTERN},
    {"pattern", FAKED, K_FILL},
    {"nodrop", DROPPERS, K_NODROP},
    {"repeats", SENDERS, K_REPEATS},
    {"tcp_ts", SENDERS, K_TCP_TS},
    {"tcp_seq", SENDERS, K_TCP_SEQ},
    {"tcp_md5", SENDERS, K_TCP_MD5},
    {"tcp_ts_up", SENDERS, K_TS_UP},
    {"ip_id", SENDERS, K_IP_ID},
    {"ip_id_conn", SENDERS, K_IP_ID_CONN},
    {"payload", ANY, K_PAYLOAD},
    {"dir", ANY, K_DIR},
    {"midhost", BIT(DSY_HOSTFAKESPLIT), K_MIDHOST},
    {"disorder_after", BIT(DSY_HOSTFAKESPLIT), K_DISORDER_AFTER},
    {"nofake1", FAKED | BIT(DSY_HOSTFAKESPLIT), K_NOFAKE1},
    {"nofake2", FAKED | BIT(DSY_HOSTFAKESPLIT), K_NOFAKE2},
    {"nofake3", FAKED, K_NOFAKE3},
    {"nofake4", FAKED, K_NOFAKE4},
    {"tcp_ack", SENDERS, K_TCP_ACK},
    {"tcp_flags_set", SENDERS, K_FLAGS_SET},
    {"tcp_flags_unset", SENDERS, K_FLAGS_UNSET},
    {"tcp_nop_del", SENDERS, K_REFUSED},
    {"badsum", SENDERS, K_BADSUM},
    {"ip_ttl", SENDERS, K_IP_TTL},
    {"ip_autottl", SENDERS, K_REFUSED},
    {"fool", SENDERS, K_REFUSED},
    {"ipfrag", SENDERS & ~(FAKED | BIT(DSY_HOSTFAKESPLIT)), K_REFUSED},
};

#define KEYS (sizeof keys / sizeof *keys)

struct arg {
    const char *key, *v;
    size_t klen, n, len;
};

static int is(const char *s, size_t n, const char *word) { return strlen(word) == n && !memcmp(s, word, n); }

static int put(char *dst, size_t cap, const char *s, size_t n) {
    if (n >= cap) return -1;
    memcpy(dst, s, n);
    dst[n] = 0;
    return 0;
}

static void whole_characters(char *s) {
    char *to = s;
    while (*s) {
        unsigned char c = (unsigned char)*s;
        size_t want = c < 0x80 ? 1 : c < 0xc2 ? 0 : c < 0xe0 ? 2 : c < 0xf0 ? 3 : c < 0xf5 ? 4 : 0, n = 1;
        while (n < want && ((unsigned char)s[n] & 0xc0) == 0x80) n++;
        if (n == want) {
            memmove(to, s, n);
            to += n;
        }
        s += n;
    }
    *to = 0;
}

int dsy_refuse(const struct dsy_say *to, const char *fmt, ...) {
    char head[24] = "", text[160];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(text, sizeof text, fmt, ap);
    va_end(ap);
    if (to->stage) snprintf(head, sizeof head, "stage %d: ", to->stage);
    if (!to->why_cap) return -1;
    snprintf(to->why, to->why_cap, "%s%s", head, text);
    whole_characters(to->why);
    return -1;
}

void dsy_note(const struct dsy_say *to, int minor, const char *fmt, ...) {
    struct dsy_notes *all = to->notes;
    char line[96];
    size_t n;
    va_list ap;
    if (!all) return;
    va_start(ap, fmt);
    vsnprintf(line, sizeof line, fmt, ap);
    va_end(ap);
    whole_characters(line);
    n = strlen(line) + 1;
    for (size_t i = 0; i < all->len[minor]; i += strlen(all->line[minor] + i) + 1)
        if (!strcmp(all->line[minor] + i, line)) return;
    if (all->len[minor] + n > sizeof all->line[minor]) {
        all->lost[minor]++;
        return;
    }
    memcpy(all->line[minor] + all->len[minor], line, n);
    all->len[minor] += n;
}

static int join(const struct dsy_notes *notes, char *out, size_t cap) {
    int lost = (int)(notes->lost[0] + notes->lost[1]);
    size_t have = 0;
    out[0] = 0;
    for (int k = 0; k < 2; k++)
        for (size_t i = 0; i < notes->len[k]; i += strlen(notes->line[k] + i) + 1) {
            const char *line = notes->line[k] + i;
            if (have + (have ? 2 : 0) + strlen(line) >= cap) lost++;
            else have += (size_t)snprintf(out + have, cap - have, "%s%s", have ? "; " : "", line);
        }
    return lost;
}

void dsy_notes_join(const struct dsy_notes *notes, char *out, size_t cap) {
    char more[24];
    int lost = join(notes, out, cap);
    if (!lost) return;
    lost = join(notes, out, cap - (sizeof "; and 9999 more" - 1));
    snprintf(more, sizeof more, "; and %d more", lost);
    strncat(out, more, cap - strlen(out) - 1);
}

static int not_supported(const struct dsy_say *to, const struct arg *a) {
    return dsy_refuse(to, "%.*s is not supported", a->len > 60 ? 60 : (int)a->len, a->key);
}

static int num(const char *s, size_t n, long lo, long hi, long *out) {
    char buf[16];
    char *end;
    if (n == 0 || n >= sizeof buf || !strchr("+-0123456789", *s)) return -1;
    memcpy(buf, s, n);
    buf[n] = 0;
    errno = 0;
    *out = strtol(buf, &end, 10);
    return errno || *end || *out < lo || *out > hi ? -1 : 0;
}

static int marker_ok(const char *s, size_t n) {
    static const char *const names[] = {"host",   "endhost", "sld",    "midsld",
                                        "endsld", "sniext",  "extlen", "method"};
    size_t name = 0;
    long v;
    if (!num(s, n, -32768, 32767, &v)) return 1;
    while (name < n && s[name] != '+' && s[name] != '-') name++;
    for (size_t i = 0; i < sizeof names / sizeof *names; i++)
        if (is(s, name, names[i])) return name == n || !num(s + name, n - name, -32768, 32767, &v);
    return 0;
}

static int markers_ok(const char *s, size_t n) {
    for (;;) {
        const char *end = memchr(s, ',', n);
        size_t len = end ? (size_t)(end - s) : n;
        if (!marker_ok(s, len)) return 0;
        if (!end) return 1;
        s += len + 1;
        n -= len + 1;
    }
}

static int one_marker(char *out, size_t cap, const struct arg *a, const struct dsy_say *to) {
    const char *end = memchr(a->v, ',', a->n);
    size_t n = end ? (size_t)(end - a->v) : a->n;
    if (!marker_ok(a->v, n) || (end && strcspn(a->v, "+-0123456789") >= n) || put(out, cap, a->v, n))
        return not_supported(to, a);
    if (end) dsy_note(to, 1, "stage %d: %.*s: only the first marker counts", to->stage, a->len > 40 ? 40 : (int)a->len, a->key);
    return 0;
}

static int hex_ok(const char *s, size_t n, const struct dsy_say *to) {
    int show = n > 60 ? 60 : (int)n;
    if (n == 2) return dsy_refuse(to, "%.*s: no bytes after 0x", show, s);
    if (n % 2) return dsy_refuse(to, "%.*s: an odd number of hex digits", show, s);
    if (2 + strspn(s + 2, "0123456789abcdefABCDEF") < n) return dsy_refuse(to, "%.*s: not hex", show, s);
    return 0;
}

static void put_hex(char *out, const char *s, size_t n) {
    if (n / 2 - 1 > DSY_HEX_MAX) {
        snprintf(out, DSY_BLOB_NAME, "!%.16s...: over %d bytes", s, DSY_HEX_MAX);
        return;
    }
    for (size_t i = 0; i < n; i++) out[i] = s[i] >= 'A' && s[i] <= 'F' ? (char)(s[i] + 32) : s[i];
    out[n] = 0;
}

static int lookup(const struct dsy_defs *d, const char *name, size_t n, struct dsy_def *out, const struct dsy_say *to) {
    const struct dsy_def *found = NULL;
    memset(out, 0, sizeof *out);
    if (!n) return dsy_refuse(to, "an empty blob name");
    if (n >= 2 && !memcmp(name, "0x", 2)) {
        if (hex_ok(name, n, to)) return -1;
        put_hex(out->blob, name, n);
        return out->blob[0] == '!' ? dsy_refuse(to, "%s", out->blob + 1) : 0;
    }
    for (size_t i = 0; i < d->n; i++)
        if (is(name, n, d->v[i].name) && (!found || d->v[i].live >= found->live)) found = &d->v[i];
    if (found && found->blob[0] == '!') return dsy_refuse(to, "%s", found->blob + 1);
    if (found) *out = *found;
    else if (put(out->blob, sizeof out->blob, name, n)) return dsy_refuse(to, "%.60s: the blob name is too long", name);
    if (found && out->blob[0] != '@') return 0;
    if (!found && (!strcmp(out->blob, "reasm_data") || dsy_blob_find(out->blob))) return 0;
    if (found) memmove(out->blob, out->blob + 1, strlen(out->blob));
    return 1;
}

static int missing(const struct dsy_say *to, const char *file) {
    if (!strcmp(file, "public_tls_pattern")) return dsy_refuse(to, "blob=%s without a --lua-init that sets it", file);
    if (to->need_cap) snprintf(to->need, to->need_cap, "%s", file);
    return dsy_refuse(to, "needs the file %.95s", file);
}

static int merge_mods(struct dsy_def *b, const char *list, size_t n, const struct dsy_say *to) {
    char sni[sizeof b->sni] = "";
    uint8_t mods = 0;
    while (n) {
        const char *end = memchr(list, ',', n);
        size_t len = end ? (size_t)(end - list) : n;
        if (is(list, len, "rnd")) mods |= DSY_RND;
        else if (is(list, len, "rndsni")) mods |= DSY_RNDSNI;
        else if (is(list, len, "dupsid")) mods |= DSY_DUPSID;
        else if (is(list, len, "padencap")) mods |= DSY_PADENCAP;
        else if (len > 4 && !memcmp(list, "sni=", 4) && list[4] != '%') {
            if (put(sni, sizeof sni, list + 4, len - 4))
                return dsy_refuse(to, "tls_mod=%.*s: the name is over %d characters", 40, list, (int)sizeof sni - 1);
        } else if (!is(list, len, "none") && len) {
            return dsy_refuse(to, "tls_mod=%.*s is not supported", len > 40 ? 40 : (int)len, list);
        }
        if (!end) break;
        list += len + 1;
        n -= len + 1;
    }
    if (b->live && (sni[0] || mods)) return dsy_refuse(to, "tls_mod on a blob made by luaexec is not supported");
    if (sni[0] || mods) b->share = 0;
    if (sni[0]) {
        memcpy(b->sni, sni, sizeof sni);
        b->mods &= (uint8_t)~DSY_RNDSNI;
    }
    b->mods |= mods;
    return 0;
}

static int define(struct dsy_defs *d, const char *name, size_t n, struct dsy_def *def, const struct dsy_say *to) {
    struct dsy_def *grown;
    size_t ok = 0;
    while (ok < n && strchr("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_0123456789", name[ok])) ok++;
    if (!n || ok < n || strchr("0123456789", *name) || put(def->name, sizeof def->name, name, n))
        return dsy_refuse(to, "%.*s: not a blob name", n > 40 ? 40 : (int)n, name);
    grown = realloc(d->v, (d->n + 1) * sizeof *grown);
    if (!grown) return -2;
    d->v = grown;
    def->share = d->n < UINT8_MAX ? (uint8_t)(d->n + 1) : 0;
    d->v[d->n++] = *def;
    return 0;
}

static int one_of(const char *s, size_t n, const char *const *words) {
    for (; *words; words++)
        if (is(s, n, *words)) return 1;
    return 0;
}

static int known_name(const struct dsy_defs *d, const char *s, size_t n) {
    for (size_t i = 0; i < d->n; i++)
        if (is(s, n, d->v[i].name)) return 1;
    return 0;
}

int dsy_define_blob(struct dsy_defs *d, const char *value, const struct dsy_say *to) {
    static const char *const served[] = {"fake_default_tls", "fake_default_http", "fake_default_quic", NULL};
    struct dsy_def def;
    const char *v = strchr(value, ':'), *base;
    size_t name_n, n;
    memset(&def, 0, sizeof def);
    if (!v) return dsy_refuse(to, "--blob=%.60s: a name and a value expected", value);
    name_n = (size_t)(v++ - value);
    if (known_name(d, value, name_n) || one_of(value, name_n, served))
        return dsy_refuse(to, "--blob=%.*s: the name is taken", name_n > 60 ? 60 : (int)name_n, value);
    if (!strncmp(v, "0x", 2)) {
        if (hex_ok(v, strlen(v), to)) return -1;
        put_hex(def.blob, v, strlen(v));
        return define(d, value, name_n, &def, to);
    }
    if (*v == '+') {
        snprintf(def.blob, sizeof def.blob, "!--blob=%.60s is not supported", value);
        return define(d, value, name_n, &def, to);
    }
    base = strrchr(v, '/');
    base = base ? base + 1 : v + (*v == '@');
    n = strlen(base);
    if (!n || n + 2 > sizeof def.blob) return dsy_refuse(to, "--blob=%.60s: not a file name", value);
    memcpy(def.blob, base, n + 1);
    if (n > 4 && !strcmp(base + n - 4, ".bin")) def.blob[n - 4] = 0;
    if (!dsy_blob_find(def.blob)) {
        def.blob[0] = '@';
        memcpy(def.blob + 1, base, n + 1);
    }
    return define(d, value, name_n, &def, to);
}

static int skip(const char **p, const char *word) {
    size_t n = strlen(word);
    *p += strspn(*p, " ");
    if (strncmp(*p, word, n)) return 0;
    *p += n;
    *p += strspn(*p, " ");
    return 1;
}

static size_t word(const char **p, const char **at) {
    *at = *p;
    *p += strspn(*p, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_0123456789");
    return (size_t)(*p - *at);
}

static const char *mod_call(const char *p, int live, const char **name, size_t *name_n, const char **base, size_t *base_n,
                    const char **list, size_t *list_n, int *payload) {
    char quote[2] = "";
    int sure;
    if (live && !skip(&p, "desync.")) return NULL;
    if (!(*name_n = word(&p, name)) || !skip(&p, "=")) return NULL;
    sure = skip(&p, "assert(");
    if (!skip(&p, "tls_mod(") || !(*base_n = word(&p, base)) || !skip(&p, ",")) return NULL;
    if (*p == '\'' || *p == '"') *quote = *p++;
    *list = p;
    *list_n = strcspn(p, *quote ? quote : ")");
    if (!*quote) {
        const char *cut = strstr(p, ",desync.");
        if (cut && (size_t)(cut - p) < *list_n) *list_n = (size_t)(cut - p);
    }
    p += *list_n;
    if (*quote && !skip(&p, quote)) return NULL;
    *payload = skip(&p, ",") && skip(&p, "desync.reasm_data");
    if ((*payload && !live) || !skip(&p, ")")) return NULL;
    if (sure) {
        if (skip(&p, ",")) p += strcspn(p, ")");
        if (!skip(&p, ")")) return NULL;
    }
    return p;
}

static int no_lua(const struct dsy_say *to, const char *code) { return dsy_refuse(to, "Lua code is not run: %.80s", code); }

static int define_mod(struct dsy_defs *d, const char *code, int live, const char **end, const struct dsy_say *to) {
    const char *name, *base, *list;
    size_t name_n, base_n, list_n;
    int payload, r;
    struct dsy_def def;
    *end = mod_call(code, live, &name, &name_n, &base, &base_n, &list, &list_n, &payload);
    if (!*end || (live && **end)) return 1;
    r = lookup(d, base, base_n, &def, to);
    if (r) return r < 0 ? -1 : missing(to, def.blob);
    if (merge_mods(&def, list, list_n, to)) return -1;
    if (!payload) def.mods &= (uint8_t)~(DSY_DUPSID | DSY_PADENCAP);
    def.live = (uint8_t)live;
    return define(d, name, name_n, &def, to);
}

static int unread(struct dsy_defs *d, const char *name, size_t n, const struct dsy_say *to) {
    struct dsy_def odd = {0};
    snprintf(odd.blob, sizeof odd.blob, "!this --lua-init form of %.*s is not supported", n > 40 ? 40 : (int)n, name);
    return define(d, name, n, &odd, to);
}

static const char *string_end(const char *p) {
    char quote = *p++;
    while (*p && *p != quote) p += *p == '\\' && p[1] ? 2 : 1;
    return *p ? p + 1 : NULL;
}

static int drop_comments(char *p) {
    char *to = p;
    while (*p) {
        size_t n = 1;
        if (*p == '\'' || *p == '"') {
            const char *end = string_end(p);
            if (!end) return -1;
            n = (size_t)(end - p);
        } else if (p[0] == '-' && p[1] == '-') {
            const char *end = strncmp(p + 2, "[[", 2) ? strchr(p, '\n') : strstr(p, "]]");
            if (p[2] == '[' && (!end || p[3] == '=')) return -1;
            p = end ? p + (end - p) + (*end == ']' ? 2 : 0) : p + strlen(p);
            continue;
        }
        memmove(to, p, n);
        to += n;
        p += n;
    }
    *to = 0;
    return 0;
}

static int plain_assignments(struct dsy_defs *d, const char *code, const struct dsy_say *to) {
    for (const char *p = code + strspn(code, " \t\n;"); *p; p += strspn(p, " \t\n;")) {
        const char *name, *end, *value;
        size_t n = word(&p, &name);
        int r;
        p += strspn(p, " \t\n");
        if (*p != '=') return 1;
        r = define_mod(d, name, 0, &end, to);
        if (r < 0) return r;
        if (!r) {
            p = end;
            continue;
        }
        p++;
        p += strspn(p, " \t\n");
        if (*p == '\'' || *p == '"') p = string_end(p);
        else word(&p, &value);
        r = unread(d, name, n, to);
        if (r) return r;
    }
    return 0;
}

static int other_code(struct dsy_defs *d, const char *code, const struct dsy_say *to) {
    static const char *const calls[] = {"tls_mod", "assert", "if", "and", "or", "not", NULL};
    static const char *const never[] = {"local", "function", "return", "goto", NULL};
    int depth = 0, r;
    for (const char *p = code; *p;) {
        const char *w, *q;
        size_t n;
        if (*p == '\'' || *p == '"') {
            p = string_end(p);
            continue;
        }
        n = word(&p, &w);
        if (!n) {
            depth += *p == '(' ? 1 : *p == ')' ? -1 : 0;
            p++;
            continue;
        }
        q = p + strspn(p, " \n");
        if (*w >= '0' && *w <= '9') continue;
        if (one_of(w, n, never) || (*q && strchr("([{'\"", *q) && !one_of(w, n, calls)) || (*q && strchr(".:[", *q) && q[1] != '.') ||
            (*q == ',' && !depth))
            return no_lua(to, code);
        if (*q != '=' || q[1] == '=') continue;
        r = unread(d, w, n, to);
        if (r) return r;
    }
    return 0;
}

static int define_init(struct dsy_defs *d, const char *typed, const struct dsy_say *to) {
    size_t was = d->n;
    char *code = malloc(strlen(typed) + 1);
    int r;
    if (!code) return -2;
    memcpy(code, typed, strlen(typed) + 1);
    r = drop_comments(code) ? no_lua(to, typed) : plain_assignments(d, code, to);
    if (r > 0) r = other_code(d, code, to);
    for (size_t i = was; !r && i < d->n; i++)
        for (size_t k = 1; k < sizeof kinds / sizeof *kinds; k++)
            if (!strcmp(d->v[i].name, kinds[k])) r = no_lua(to, typed);
    free(code);
    return r;
}

int dsy_define_lua(struct dsy_defs *d, const char *code, int live, const struct dsy_say *to) {
    const char *end;
    int r;
    if (!live && *code == '@') {
        const char *file = strrchr(code, '/');
        file = file ? file + 1 : code + 1;
        if (strncmp(file, "zapret-", 7)) dsy_note(to, 0, "--lua-init=%.60s ignored", file);
        return 0;
    }
    if (!live) return define_init(d, code, to);
    r = define_mod(d, code, 1, &end, to);
    return r > 0 ? no_lua(to, code) : r;
}

int dsy_list_has(const char *list, const char *name, size_t n) {
    for (;;) {
        size_t len = strcspn(list, ",");
        if (len == n && !memcmp(list, name, n)) return 1;
        if (!list[len]) return 0;
        list += len + 1;
    }
}

static int listed(const char *list, const char *name) { return dsy_list_has(list, name, strlen(name)); }

int dsy_payload_is_hello(const char *list, int *own) {
    int neg = *list == '~', all, hello;
    list += neg;
    all = listed(list, "all");
    hello = neg != (all || listed(list, "tls_client_hello") || listed(list, "known"));
    *own = neg != (all || listed(list, "empty"));
    return hello;
}

static int blob_length(const struct dsy_defs *d, const struct arg *a, const struct dsy_say *to, long *out) {
    int minus = a->v[0] == '-', r;
    uint8_t *buf;
    struct dsy_hello ref;
    struct dsy_def def;
    size_t n;
    r = lookup(d, a->v + 1 + minus, a->n - 1 - (size_t)minus, &def, to);
    if (r) return r < 0 ? -1 : missing(to, def.blob);
    if (!strcmp(def.blob, "reasm_data")) return not_supported(to, a);
    buf = malloc(BLOB_MAX);
    if (!buf) return -2;
    r = dsy_hello_parse(dsy_fake_default_tls, sizeof dsy_fake_default_tls, &ref) != 1 ||
        dsy_blob(&ref, def.blob, def.sni, def.mods, buf, BLOB_MAX, &n);
    free(buf);
    if (r) return -2;
    *out = minus ? -(long)n : (long)n;
    return 0;
}

static int set_seqovl(const struct dsy_defs *d, struct dsy_stage *s, const struct arg *a, const struct dsy_say *to) {
    int hash = a->n > 1 && (a->v[0] == '#' || (a->v[0] == '-' && a->v[1] == '#'));
    int by_marker = s->kind == DSY_MULTIDISORDER || s->kind == DSY_FAKEDDISORDER;
    long v = 0;
    if (hash) {
        int r = blob_length(d, a, to, &v);
        if (r) return r;
    } else if (num(a->v, a->n, -65535, 65535, &v)) {
        if (by_marker) return one_marker(s->seqovl, sizeof s->seqovl, a, to);
        if (marker_ok(a->v, a->n))
            return dsy_refuse(to, "%.*s: %s takes a number here", a->len > 60 ? 60 : (int)a->len, a->key, kinds[s->kind]);
        return not_supported(to, a);
    }
    if (v < 0 && !by_marker) v = 0;
    snprintf(s->seqovl, sizeof s->seqovl, "%ld", v);
    return 0;
}

static int set_number(const struct arg *a, int32_t *out, const struct dsy_say *to) {
    long v;
    if (!a->n) return dsy_refuse(to, "%.*s needs a number", (int)a->klen, a->key);
    if (num(a->v, a->n, -2147483647L, 2147483647L, &v)) return not_supported(to, a);
    *out = (int32_t)v;
    return 0;
}

struct later {
    struct arg blob, pattern, fill, mods;
    int optional, conn;
};

static int set_pos(struct dsy_stage *s, const struct arg *a, const struct dsy_say *to) {
    const char *second = memchr(a->v, ',', a->n);
    if (FAKED & BIT(s->kind)) return one_marker(s->pos, sizeof s->pos, a, to);
    if (!markers_ok(a->v, a->n) || put(s->pos, sizeof s->pos, a->v, a->n)) return not_supported(to, a);
    if (s->kind == DSY_TCPSEG && (!second || memchr(second + 1, ',', a->n - (size_t)(second + 1 - a->v))))
        return dsy_refuse(to, "%.*s: tcpseg takes two markers", a->len > 60 ? 60 : (int)a->len, a->key);
    return 0;
}

static const char *const ip_ids[] = {"seq", "", "none", "rnd", "zero"};

static int set_ip_id(struct dsy_stage *s, const struct arg *a, const struct dsy_say *to) {
    for (uint8_t i = 0; i < sizeof ip_ids / sizeof *ip_ids; i++)
        if (a->n && is(a->v, a->n, ip_ids[i])) {
            s->ip_id = i;
            return 0;
        }
    return not_supported(to, a);
}

static const struct {
    const char *name;
    uint8_t bit;
} flags[] = {{"FIN", DSY_FIN}, {"SYN", DSY_SYN}, {"RST", DSY_RST}, {"PSH", DSY_PSH}, {"PUSH", DSY_PSH},
             {"ACK", DSY_ACK}, {"URG", DSY_URG}, {"ECE", DSY_ECE}, {"CWR", DSY_CWR}};

static int set_flags(const struct arg *a, uint8_t *out, const struct dsy_say *to) {
    for (const char *p = a->v, *end = a->v + a->n; p < end;) {
        size_t n = 0, i = 0;
        while (p + n < end && p[n] != ',') n++;
        while (i < sizeof flags / sizeof *flags && (strlen(flags[i].name) != n || strncasecmp(p, flags[i].name, n))) i++;
        if (n && i == sizeof flags / sizeof *flags)
            return dsy_refuse(to, "%.*s: %.*s is not a flag, one of FIN SYN RST PSH ACK URG ECE CWR", a->len > 48 ? 48 : (int)a->len, a->key,
                              n > 16 ? 16 : (int)n, p);
        if (n) *out |= flags[i].bit;
        p += n + 1;
    }
    return 0;
}

static int payload_arg(const struct arg *a, const struct dsy_say *to) {
    char list[64];
    int own;
    if (put(list, sizeof list, a->v, a->n)) return not_supported(to, a);
    if (dsy_payload_is_hello(list, &own)) return 0;
    if (own) return not_supported(to, a);
    dsy_note(to, 0, "stage %d skipped: payload %s", to->stage, list);
    return 1;
}

static int set(const struct dsy_defs *d, struct dsy_stage *s, enum key key, const struct arg *a, struct later *l,
               const struct dsy_say *to) {
    long v;
    if (a->n && key != K_SEQOVL && (strchr("%#\\", a->v[0]) || (a->n > 1 && a->v[0] == '-' && a->v[1] == '#')))
        return not_supported(to, a);
    switch (key) {
    case K_REFUSED: return not_supported(to, a);
    case K_BLOB: l->blob = *a; break;
    case K_PATTERN: l->pattern = *a; break;
    case K_TLS_MOD: l->mods = *a; break;
    case K_OPTIONAL: l->optional = 1; break;
    case K_NODROP: s->nodrop = 1; break;
    case K_TS_UP: s->ts_up = 1; break;
    case K_IP_ID: return set_ip_id(s, a, to);
    case K_IP_ID_CONN: l->conn = 1; break;
    case K_FILL: l->fill = *a; break;
    case K_NOFAKE1:
    case K_NOFAKE2:
    case K_NOFAKE3:
    case K_NOFAKE4: s->nofake |= (uint8_t)BIT(key - K_NOFAKE1); break;
    case K_POS: return set_pos(s, a, to);
    case K_MIDHOST: return one_marker(s->midhost, sizeof s->midhost, a, to);
    case K_DISORDER_AFTER:
        if (a->n) return one_marker(s->disorder_after, sizeof s->disorder_after, a, to);
        memcpy(s->disorder_after, "-1", 3);
        break;
    case K_HOST:
        if (put(s->host, sizeof s->host, a->v, a->n))
            return dsy_refuse(to, "host= is over %d characters", (int)sizeof s->host - 1);
        break;
    case K_SEQOVL: return set_seqovl(d, s, a, to);
    case K_REPEATS:
        if (num(a->v, a->n, 1, DSY_REPEATS_MAX, &v))
            return dsy_refuse(to, "%.*s out of 1..%d", a->len > 40 ? 40 : (int)a->len, a->key, DSY_REPEATS_MAX);
        s->repeats = (uint16_t)v;
        break;
    case K_TCP_TS: return set_number(a, &s->tcp_ts, to);
    case K_TCP_SEQ: return set_number(a, &s->tcp_seq, to);
    case K_TCP_MD5:
        if (a->n) return not_supported(to, a);
        s->tcp_md5 = 1;
        break;
    case K_TCP_ACK: return set_number(a, &s->odd.ack, to);
    case K_FLAGS_SET: return set_flags(a, &s->odd.set, to);
    case K_FLAGS_UNSET: return set_flags(a, &s->odd.unset, to);
    case K_BADSUM: s->odd.badsum = 1; break;
    case K_IP_TTL:
        if (num(a->v, a->n, 1, 255, &v)) return dsy_refuse(to, "%.*s out of 1..255", a->len > 40 ? 40 : (int)a->len, a->key);
        s->odd.ttl = (uint8_t)v;
        break;
    case K_PAYLOAD: return payload_arg(a, to);
    case K_DIR:
        if (is(a->v, a->n, "in")) return not_supported(to, a);
        break;
    }
    return 0;
}

static int resolve(const struct dsy_defs *d, struct dsy_stage *s, const struct later *l, const struct dsy_say *to) {
    struct dsy_def b;
    if (l->blob.key) {
        int r = lookup(d, l->blob.v, l->blob.n, &b, to);
        if (r < 0) return -1;
        if (r) {
            if (!l->optional) return missing(to, b.blob);
            dsy_note(to, 0, "stage %d skipped: no blob %.40s", to->stage, b.blob);
            return 1;
        }
        if (l->mods.key && merge_mods(&b, l->mods.v, l->mods.n, to)) return -1;
        memcpy(s->blob, b.blob, sizeof s->blob);
        memcpy(s->sni, b.sni, sizeof s->sni);
        s->mods = b.mods;
        s->share = b.share;
    }
    if (l->pattern.key && s->seqovl[0] && strcmp(s->seqovl, "0")) {
        int r = lookup(d, l->pattern.v, l->pattern.n, &b, to);
        if (r < 0) return -1;
        if (r) {
            if (!l->optional) return missing(to, b.blob);
            dsy_note(to, 0, "stage %d: no blob %.40s, zeros in its place", to->stage, b.blob);
        } else {
            memcpy(s->pattern, b.blob, sizeof s->pattern);
            memcpy(s->pattern_sni, b.sni, sizeof s->pattern_sni);
            s->pattern_mods = b.mods;
            s->pattern_share = b.share;
        }
    }
    if (l->fill.key) {
        int r = lookup(d, l->fill.v, l->fill.n, &b, to);
        if (r) return r < 0 ? -1 : missing(to, b.blob);
        memcpy(s->fill, b.blob, sizeof s->fill);
        memcpy(s->fill_sni, b.sni, sizeof s->fill_sni);
        s->fill_mods = b.mods;
        s->fill_share = b.share;
    }
    return 0;
}

static const char *next(const char *p, struct arg *a) {
    const char *eq;
    a->key = p;
    a->len = strcspn(p, ":");
    eq = memchr(p, '=', a->len);
    a->klen = eq ? (size_t)(eq - p) : a->len;
    a->v = p + a->klen + (eq != NULL);
    a->n = a->len - a->klen - (eq != NULL);
    return p + a->len;
}

static int is_name(const char *s, size_t n) {
    const char *at;
    return n && !strchr("0123456789", *s) && word(&s, &at) >= n;
}

int dsy_parse_stage(struct dsy_defs *d, const char *call, struct dsy_stage *s, const struct dsy_say *to) {
    const char *p;
    struct later l;
    struct arg a;
    uint64_t seen = 0;
    int lua, r;
    memset(s, 0, sizeof *s);
    memset(&l, 0, sizeof l);
    if (strstr(call, "\\:")) return dsy_refuse(to, "\\: is not supported");
    p = next(call, &a);
    lua = is(a.key, a.len, "luaexec");
    for (unsigned k = 1; k < sizeof kinds / sizeof *kinds; k++)
        if (is(a.key, a.len, kinds[k])) s->kind = (enum dsy_kind)k;
    if (!a.len) return dsy_refuse(to, "--lua-desync= names no function");
    if (!s->kind && !lua) return not_supported(to, &a);
    while (*p && p[1]) {
        size_t i = 0;
        p = next(p + 1, &a);
        if (!a.len) return dsy_refuse(to, "an empty parameter");
        if (!is_name(a.key, a.klen)) return dsy_refuse(to, "%.*s: not a parameter name", a.len > 60 ? 60 : (int)a.len, a.key);
        if (lua) {
            char code[256];
            if (!is(a.key, a.klen, "code")) continue;
            if (put(code, sizeof code, a.v, a.n)) return no_lua(to, a.v);
            r = dsy_define_lua(d, code, 1, to);
            if (r) return r;
            continue;
        }
        while (i < KEYS && !is(a.key, a.klen, keys[i].name)) i++;
        if (i == KEYS || !(keys[i].kinds & BIT(s->kind))) {
            dsy_note(to, 1, "stage %d: %.*s has no effect", to->stage, a.klen > 40 ? 40 : (int)a.klen, a.key);
            continue;
        }
        if (seen >> i & 1) return dsy_refuse(to, "%s given twice", keys[i].name);
        seen |= UINT64_C(1) << i;
        r = set(d, s, keys[i].key, &a, &l, to);
        if (r) return r;
    }
    if (lua) return 1;
    if (SPLITS & BIT(s->kind) && !s->pos[0]) memcpy(s->pos, "2", 2);
    if (s->kind == DSY_TCPSEG && !s->pos[0]) return dsy_refuse(to, "tcpseg without pos=");
    if (l.conn && s->ip_id == DSY_ID_SEQ) s->ip_id = DSY_ID_CONN;
    return resolve(d, s, &l, to);
}

struct sink {
    char *out;
    size_t cap, n;
    uint64_t h;
    int ident;
};

static void add(struct sink *k, const void *s, size_t n) {
    const uint8_t *b = s;
    for (size_t i = 0; i < n; i++) {
        k->h = (k->h ^ b[i]) * 0x100000001b3ULL;
        if (k->n + 1 < k->cap) k->out[k->n] = (char)b[i];
        k->n++;
    }
}

static void add_text(struct sink *k, const char *key, const char *v) {
    add(k, key, strlen(key));
    add(k, v, strlen(v));
}

static void add_num(struct sink *k, const char *key, long v) {
    char b[24];
    snprintf(b, sizeof b, "%ld", v);
    add_text(k, key, b);
}

static void add_blob(struct sink *k, const char *key, const char *name) {
    const struct dsy_named_blob *b = k->ident ? dsy_blob_find(name) : NULL;
    if (k->ident && !strncmp(name, "0x", 2)) {
        uint8_t raw[DSY_HEX_MAX];
        size_t n;
        add(k, key, strlen(key));
        if (!dsy_blob(NULL, name, "", 0, raw, sizeof raw, &n)) add(k, raw, n);
        return;
    }
    if (!b || b->b == dsy_fake_default_tls) {
        add_text(k, key, b ? "fake_default_tls" : name);
        return;
    }
    add(k, key, strlen(key));
    add(k, b->b, b->n);
}

static void add_mods(struct sink *k, const char *key, uint8_t mods) {
    static const char *const names[] = {"rnd", "rndsni", "dupsid", "padencap"};
    const char *sep = "";
    if (!mods) return;
    add(k, key, strlen(key));
    for (int i = 0; i < 4; i++)
        if (mods >> i & 1) {
            add_text(k, sep, names[i]);
            sep = ",";
        }
}

static void add_stage(struct sink *k, const struct dsy_stage *s) {
    add_text(k, "", kinds[s->kind]);
    add_blob(k, ":blob=", s->blob);
    add_text(k, ":sni=", s->sni);
    add_text(k, ":pos=", s->pos);
    add_text(k, ":host=", s->host);
    add_num(k, ":tcp_seq=", s->tcp_seq);
    add_num(k, ":tcp_ts=", s->tcp_ts);
    add_num(k, ":tcp_md5=", s->tcp_md5);
    add_num(k, ":nodrop=", s->nodrop);
    add_text(k, ":seqovl=", s->seqovl[0] ? s->seqovl : "0");
    add_num(k, ":repeats=", s->repeats ? s->repeats : 1);
    add_mods(k, ":tls_mod=", s->mods);
    if (s->pattern[0]) add_blob(k, ":seqovl_pattern=", s->pattern);
    if (s->pattern_sni[0]) add_text(k, ":pattern_sni=", s->pattern_sni);
    add_mods(k, ":pattern_tls_mod=", s->pattern_mods);
    if (s->ts_up) add_text(k, ":tcp_ts_up", "");
    if (s->fill[0]) add_blob(k, ":pattern=", s->fill);
    if (s->fill_sni[0]) add_text(k, ":fill_sni=", s->fill_sni);
    add_mods(k, ":fill_tls_mod=", s->fill_mods);
    if (s->midhost[0]) add_text(k, ":midhost=", s->midhost);
    if (s->disorder_after[0]) add_text(k, ":disorder_after=", s->disorder_after);
    if (s->ip_id == DSY_ID_CONN) add_text(k, ":ip_id_conn", "");
    else if (s->ip_id) add_text(k, ":ip_id=", ip_ids[s->ip_id]);
    if (s->nofake) add_num(k, ":nofake=", s->nofake);
    if (s->odd.badsum) add_text(k, ":badsum", "");
    if (s->odd.ack) add_num(k, ":tcp_ack=", s->odd.ack);
    if (s->odd.set) add_num(k, ":tcp_flags_set=", s->odd.set);
    if (s->odd.unset) add_num(k, ":tcp_flags_unset=", s->odd.unset);
    if (s->odd.ttl) add_num(k, ":ip_ttl=", s->odd.ttl);
}

static int drawn(const struct dsy_profile *p, int i) {
    const struct dsy_stage *s = &p->stage[i / 3];
    const uint8_t share[] = {s->share, s->pattern_share, s->fill_share}, mods[] = {s->mods, s->pattern_mods, s->fill_mods};
    return mods[i % 3] & (DSY_RND | DSY_RNDSNI) ? share[i % 3] : 0;
}

static void add_shared(struct sink *k, const struct dsy_profile *p) {
    for (int i = 0; i < 3 * p->nstages; i++)
        for (int j = 0; j < i; j++)
            if (drawn(p, i) && drawn(p, i) == drawn(p, j)) {
                add_num(k, "\nshared ", j);
                add_num(k, " ", i);
                break;
            }
}

static void add_profile(struct sink *k, const struct dsy_profile *p) {
    k->h = 0xcbf29ce484222325ULL;
    for (int i = 0; i < p->nstages; i++) {
        if (i) add(k, "\n", 1);
        add_stage(k, &p->stage[i]);
    }
    add_shared(k, p);
}

static size_t finish(struct sink *k) {
    if (k->cap) k->out[k->n < k->cap ? k->n : k->cap - 1] = 0;
    return k->n;
}

size_t dsy_stage_canon(const struct dsy_stage *s, char *out, size_t cap) {
    struct sink k = {out, cap, 0, 0, 0};
    add_stage(&k, s);
    return finish(&k);
}

size_t dsy_profile_canon(const struct dsy_profile *p, char *out, size_t cap) {
    struct sink k = {out, cap, 0, 0, 0};
    add_profile(&k, p);
    return finish(&k);
}

uint64_t dsy_profile_ident(const struct dsy_profile *p) {
    struct sink k = {.ident = 1};
    add_profile(&k, p);
    return k.h;
}
