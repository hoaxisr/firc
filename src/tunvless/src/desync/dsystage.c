#define _GNU_SOURCE
#include "dsystage.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "dsyblob.h"

#define BIT(kind) (1u << (kind))

enum {
    FAKED = BIT(DSY_FAKEDSPLIT) | BIT(DSY_FAKEDDISORDER),
    SPLITS = BIT(DSY_MULTISPLIT) | BIT(DSY_MULTIDISORDER) | FAKED,
    CUTS = SPLITS | BIT(DSY_TCPSEG),
    DROPPERS = SPLITS | BIT(DSY_HOSTFAKESPLIT),
    SENDERS = DROPPERS | BIT(DSY_TCPSEG) | BIT(DSY_FAKE),
    ON_HELLO = SENDERS | BIT(DSY_DROP),
    OPENERS = BIT(DSY_SYNDATA) | BIT(DSY_SEND),
    FOOLED = SENDERS | OPENERS | BIT(DSY_OOB) | BIT(DSY_PKTMOD),
    NUMBERED = SENDERS | BIT(DSY_SEND) | BIT(DSY_OOB),
    ANY = ON_HELLO | OPENERS | BIT(DSY_WSSIZE) | BIT(DSY_OOB) | BIT(DSY_PKTMOD),
    UDP_SENDERS = BIT(DSY_FAKE) | BIT(DSY_SEND),
    UDP_ANY = UDP_SENDERS | BIT(DSY_DROP) | BIT(DSY_UDPLEN),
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
    K_AUTOTTL,
    K_PAYLOAD,
    K_DIR,
    K_TAG,
    K_FRAG,
    K_FRAG_POS,
    K_FRAG_DISORDER,
    K_INCREMENT,
    K_MIN,
    K_MAX,
    K_FILL_OFFSET,
    K_WSIZE,
    K_SCALE,
    K_WARM,
    K_URP,
    K_CHAR,
    K_BYTE,
};

static const char *const kinds[] = {"",           "fake",          "multisplit", "multidisorder", "hostfakesplit",
                                    "fakedsplit", "fakeddisorder", "tcpseg",     "drop",          "send",
                                    "udplen",     "syndata",       "wssize",     "oob",           "pktmod"};

struct known {
    const char *name;
    unsigned kinds;
    enum key key;
};

static const struct known keys[] = {
    {"blob", SENDERS | BIT(DSY_SYNDATA), K_BLOB},
    {"optional", SENDERS, K_OPTIONAL},
    {"tls_mod", BIT(DSY_FAKE) | BIT(DSY_SYNDATA), K_TLS_MOD},
    {"pos", CUTS, K_POS},
    {"host", BIT(DSY_HOSTFAKESPLIT), K_HOST},
    {"seqovl", CUTS, K_SEQOVL},
    {"seqovl_pattern", CUTS, K_PATTERN},
    {"pattern", FAKED, K_FILL},
    {"nodrop", DROPPERS, K_NODROP},
    {"repeats", SENDERS | OPENERS | BIT(DSY_OOB), K_REPEATS},
    {"tcp_ts", FOOLED, K_TCP_TS},
    {"tcp_seq", FOOLED, K_TCP_SEQ},
    {"tcp_md5", FOOLED, K_TCP_MD5},
    {"tcp_ts_up", FOOLED, K_TS_UP},
    {"ip_id", NUMBERED, K_IP_ID},
    {"ip_id_conn", NUMBERED, K_IP_ID_CONN},
    {"payload", ON_HELLO, K_PAYLOAD},
    {"dir", ANY, K_DIR},
    {"midhost", BIT(DSY_HOSTFAKESPLIT), K_MIDHOST},
    {"disorder_after", BIT(DSY_HOSTFAKESPLIT), K_DISORDER_AFTER},
    {"nofake1", FAKED | BIT(DSY_HOSTFAKESPLIT), K_NOFAKE1},
    {"nofake2", FAKED | BIT(DSY_HOSTFAKESPLIT), K_NOFAKE2},
    {"nofake3", FAKED, K_NOFAKE3},
    {"nofake4", FAKED, K_NOFAKE4},
    {"tcp_ack", FOOLED, K_TCP_ACK},
    {"tcp_flags_set", FOOLED, K_FLAGS_SET},
    {"tcp_flags_unset", FOOLED, K_FLAGS_UNSET},
    {"tcp_nop_del", FOOLED, K_REFUSED},
    {"badsum", FOOLED, K_BADSUM},
    {"ip_ttl", FOOLED, K_IP_TTL},
    {"ip_autottl", FOOLED, K_AUTOTTL},
    {"fool", FOOLED, K_REFUSED},
    {"ipfrag", (SENDERS & ~(FAKED | BIT(DSY_HOSTFAKESPLIT))) | OPENERS | BIT(DSY_OOB), K_REFUSED},
    {"delay", BIT(DSY_SEND), K_REFUSED},
    {"wsize", BIT(DSY_WSSIZE), K_WSIZE},
    {"scale", BIT(DSY_WSSIZE), K_SCALE},
    {"warm", BIT(DSY_WSSIZE), K_WARM},
    {"forced_cutoff", BIT(DSY_WSSIZE), K_REFUSED},
    {"urp", BIT(DSY_OOB), K_URP},
    {"char", BIT(DSY_OOB), K_CHAR},
    {"byte", BIT(DSY_OOB), K_BYTE},
    {"strategy", ANY, K_TAG},
    {"final", ANY, K_TAG},
    {0},
};

static const struct known udp_keys[] = {
    {"blob", BIT(DSY_FAKE), K_BLOB},
    {"optional", BIT(DSY_FAKE), K_OPTIONAL},
    {"tls_mod", BIT(DSY_FAKE), K_TLS_MOD},
    {"repeats", UDP_SENDERS, K_REPEATS},
    {"ip_ttl", UDP_SENDERS, K_IP_TTL},
    {"ip_autottl", UDP_SENDERS, K_AUTOTTL},
    {"badsum", UDP_SENDERS, K_REFUSED},
    {"fool", UDP_SENDERS, K_REFUSED},
    {"delay", BIT(DSY_SEND), K_REFUSED},
    {"ipfrag", UDP_SENDERS, K_FRAG},
    {"ipfrag_pos_udp", UDP_SENDERS, K_FRAG_POS},
    {"ipfrag_disorder", UDP_SENDERS, K_FRAG_DISORDER},
    {"increment", BIT(DSY_UDPLEN), K_INCREMENT},
    {"min", BIT(DSY_UDPLEN), K_MIN},
    {"max", BIT(DSY_UDPLEN), K_MAX},
    {"pattern", BIT(DSY_UDPLEN), K_FILL},
    {"pattern_offset", BIT(DSY_UDPLEN), K_FILL_OFFSET},
    {"payload", UDP_ANY & ~BIT(DSY_SEND), K_PAYLOAD},
    {"dir", UDP_ANY, K_DIR},
    {"strategy", UDP_ANY, K_TAG},
    {"final", UDP_ANY, K_TAG},
    {0},
};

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
        unsigned char c = (unsigned char)*s, next = (unsigned char)s[1];
        size_t want = c < 0x80 ? 1 : c < 0xc2 ? 0 : c < 0xe0 ? 2 : c < 0xf0 ? 3 : c < 0xf5 ? 4 : 0, n = 1;
        if ((c == 0xe0 && next < 0xa0) || (c == 0xed && next > 0x9f) || (c == 0xf0 && next < 0x90) || (c == 0xf4 && next > 0x8f)) want = 0;
        while (n < want && ((unsigned char)s[n] & 0xc0) == 0x80) n++;
        if (n == want) {
            memmove(to, s, n);
            to += n;
        }
        s += n;
    }
    *to = 0;
}

int dsy_refuse(struct dsy_code code, const struct dsy_say *to, const char *fmt, ...) {
    char head[24] = "", text[160];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(text, sizeof text, fmt, ap);
    va_end(ap);
    if (to->stage) snprintf(head, sizeof head, "stage %d: ", to->stage);
    if (to->code_cap) snprintf(to->code, to->code_cap, "%s", code.name);
    if (!to->why_cap) return -1;
    snprintf(to->why, to->why_cap, "%s%s", head, text);
    whole_characters(to->why);
    return -1;
}

const struct dsy_say *dsy_about(const struct dsy_say *to, const char *fmt, ...) {
    va_list ap;
    if (!to->arg_cap) return to;
    va_start(ap, fmt);
    vsnprintf(to->arg, to->arg_cap, fmt, ap);
    va_end(ap);
    whole_characters(to->arg);
    return to;
}

static void leave_out(struct dsy_notes *all, const struct dsy_note *one) {
    uint32_t h = 2166136261u;
    size_t held = all->lost < DSY_NOTES_LOST ? all->lost : DSY_NOTES_LOST;
    for (const char *s = one->code; *s; s++) h = (h ^ (uint8_t)*s) * 16777619u;
    for (const char *s = one->arg; *s; s++) h = (h ^ (uint8_t)*s) * 16777619u;
    for (size_t i = 0; i < held; i++)
        if (all->left_out[i] == h) return;
    if (held < DSY_NOTES_LOST) all->left_out[held] = h;
    all->lost++;
}

void dsy_note(const struct dsy_say *to, struct dsy_note_code code, const char *fmt, ...) {
    struct dsy_notes *all = to->notes;
    struct dsy_note one = {.code = code.name};
    size_t at;
    va_list ap;
    if (!all) return;
    va_start(ap, fmt);
    vsnprintf(one.arg, sizeof one.arg, fmt, ap);
    va_end(ap);
    if (one.arg[0]) {
        whole_characters(one.arg);
        if (!one.arg[0]) return;
    }
    for (size_t i = 0; i < all->n; i++)
        if (!strcmp(all->v[i].code, one.code) && !strcmp(all->v[i].arg, one.arg)) return;
    if (all->n == DSY_NOTES_MAX) {
        if (code.rank >= all->rank[all->n - 1]) {
            leave_out(all, &one);
            return;
        }
        leave_out(all, &all->v[--all->n]);
    }
    for (at = all->n++; at && all->rank[at - 1] > code.rank; at--) {
        all->v[at] = all->v[at - 1];
        all->rank[at] = all->rank[at - 1];
    }
    all->v[at] = one;
    all->rank[at] = code.rank;
}

void dsy_notes_tell(const struct dsy_notes *notes, struct dsy_note out[DSY_NOTES_MAX]) {
    struct dsy_note *last = &out[DSY_NOTES_MAX - 1];
    memcpy(out, notes->v, sizeof notes->v);
    if (!notes->lost) return;
    last->code = DSY_NOTE_MORE.name;
    snprintf(last->arg, sizeof last->arg, "%zu", notes->lost + 1);
}

static const struct dsy_say *about(const struct dsy_say *to, const struct arg *a) {
    return dsy_about(to, "%.*s", a->len > 95 ? 95 : (int)a->len, a->key);
}

static int bad_value(const struct dsy_say *to, const struct arg *a) {
    return dsy_refuse(DSY_NO_VALUE, about(to, a), "%.*s is not supported", a->len > 60 ? 60 : (int)a->len, a->key);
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
        return bad_value(to, a);
    if (end) dsy_note(to, DSY_NOTE_ONE_MARKER, "%.*s", (int)a->len, a->key);
    return 0;
}

static int hex_ok(const char *s, size_t n, const struct dsy_say *to) {
    int show = n > 60 ? 60 : (int)n;
    const char *why = NULL;
    if (n == 2) why = "no bytes after 0x";
    else if (n % 2) why = "an odd number of hex digits";
    else if (2 + strspn(s + 2, "0123456789abcdefABCDEF") < n) why = "not hex";
    return why ? dsy_refuse(DSY_NO_VALUE, dsy_about(to, "%.*s", show, s), "%.*s: %s", show, s, why) : 0;
}

enum { READ, LONG_HEX, FILE_OFFSET, INIT_FORM };

static void put_hex(struct dsy_def *def, const char *s, size_t n) {
    if (n / 2 - 1 > DSY_HEX_MAX) {
        def->unread = LONG_HEX;
        snprintf(def->blob, sizeof def->blob, "%.16s", s);
        return;
    }
    for (size_t i = 0; i < n; i++) def->blob[i] = s[i] >= 'A' && s[i] <= 'F' ? (char)(s[i] + 32) : s[i];
    def->blob[n] = 0;
}

static int refuse_unread(const struct dsy_say *to, const struct dsy_def *def) {
    if (def->unread == LONG_HEX)
        return dsy_refuse(DSY_NO_HEX, dsy_about(to, "%.95s", def->blob), "%s...: over %d bytes", def->blob, DSY_HEX_MAX);
    if (def->unread == FILE_OFFSET)
        return dsy_refuse(DSY_NO_VALUE, dsy_about(to, "--blob=%.80s", def->blob), "--blob=%.60s is not supported", def->blob);
    return dsy_refuse(DSY_NO_ARGUMENT, dsy_about(to, "--lua-init"), "this --lua-init form of %.40s is not supported", def->name);
}

size_t dsy_def_find(const struct dsy_defs *d, const char *name, size_t n) {
    size_t found = d->n;
    for (size_t i = 0; i < d->n; i++)
        if (is(name, n, d->v[i].name) && (found == d->n || d->v[i].live >= d->v[found].live)) found = i;
    return found;
}

static int lookup(const struct dsy_defs *d, const char *name, size_t n, struct dsy_def *out, const struct dsy_say *to) {
    const struct dsy_named_blob *b;
    size_t at;
    memset(out, 0, sizeof *out);
    out->base = SIZE_MAX;
    if (!n) return dsy_refuse(DSY_NO_VALUE, dsy_about(to, "blob="), "an empty blob name");
    if (n >= 2 && !memcmp(name, "0x", 2)) {
        if (hex_ok(name, n, to)) return -1;
        put_hex(out, name, n);
        return out->unread ? refuse_unread(to, out) : 0;
    }
    at = dsy_def_find(d, name, n);
    if (at < d->n) {
        *out = d->v[at];
        out->base = at;
        if (out->unread) return refuse_unread(to, out);
        if (out->blob[0] != '@') return 0;
        memmove(out->blob, out->blob + 1, strlen(out->blob));
        return 1;
    }
    if (put(out->blob, sizeof out->blob, name, n))
        return dsy_refuse(DSY_NO_VALUE, dsy_about(to, "%.95s", name), "%.60s: the blob name is too long", name);
    if (!strcmp(out->blob, "reasm_data")) return 0;
    b = dsy_blob_find(out->blob);
    if (b) snprintf(out->blob, sizeof out->blob, "%s", b->name);
    return !b;
}

static int missing(const struct dsy_say *to, const char *file) {
    const char *why, *means = !strcmp(file, "reasm_data")  ? "this name means the client's own hello"
                              : !strncmp(file, "0x", 2)    ? "a name that begins with 0x means bytes in hex"
                                                           : NULL;
    int err = dsy_file_error(file, &why);
    if (means) return dsy_refuse(DSY_NO_VALUE, dsy_about(to, "%.95s", file), "%.40s: %s, a file cannot have it", file, means);
    if (!dsy_file_name_ok(file))
        return dsy_refuse(DSY_NO_VALUE, dsy_about(to, "%.95s", file),
                          "%.40s: a file name is 1 to %d of A-Z a-z 0-9 . _ - and does not start with .", file,
                          DSY_FILE_NAME_MAX);
    if (err == ENOMEM) return -2;
    if (err)
        return dsy_refuse(DSY_NO_IO, dsy_about(to, "%.95s", file), "could not read the file %.64s: %s", file, strerror(err));
    if (!strcmp(file, "public_tls_pattern"))
        return dsy_refuse(DSY_NO_VALUE, dsy_about(to, "blob=%s", file), "blob=%s without a --lua-init that sets it", file);
    if (why) return dsy_refuse(DSY_NO_FILE, dsy_about(to, "%.95s", file), "the file %.64s %s", file, why);
    return dsy_refuse(DSY_NO_FILE, dsy_about(to, "%.95s", file), "needs the file %.95s", file);
}

static int may_skip(const char *file) {
    const char *why;
    return !dsy_file_error(file, &why);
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
                return dsy_refuse(DSY_NO_VALUE, dsy_about(to, "tls_mod=%.*s", len > 80 ? 80 : (int)len, list),
                                  "tls_mod=%.*s: the name is over %d characters", 40, list, (int)sizeof sni - 1);
        } else if (!is(list, len, "none") && len) {
            return dsy_refuse(DSY_NO_VALUE, dsy_about(to, "tls_mod=%.*s", len > 80 ? 80 : (int)len, list),
                              "tls_mod=%.*s is not supported", len > 40 ? 40 : (int)len, list);
        }
        if (!end) break;
        list += len + 1;
        n -= len + 1;
    }
    if (b->live && (sni[0] || mods))
        return dsy_refuse(DSY_NO_ARGUMENT, dsy_about(to, "tls_mod"), "tls_mod on a blob made by luaexec is not supported");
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
        return dsy_refuse(DSY_NO_VALUE, dsy_about(to, "%.*s", n > 95 ? 95 : (int)n, name), "%.*s: not a blob name",
                          n > 40 ? 40 : (int)n, name);
    if (!def->live && d->n == DSY_DEFS) return DSY_DEFS_FULL;
    grown = realloc(d->v, (d->n + 1) * sizeof *grown);
    if (!grown) return -2;
    d->v = grown;
    def->share = d->n < UINT16_MAX ? (uint16_t)(d->n + 1) : 0;
    def->src = d->src;
    d->v[d->n++] = *def;
    return 0;
}

static int one_of(const char *s, size_t n, const char *const *words) {
    for (; *words; words++)
        if (is(s, n, *words)) return 1;
    return 0;
}

static const char *base_name(const char *path) {
    const char *base = path;
    for (; *path; path++)
        if (*path == '/' || *path == '\\') base = path + 1;
    return base;
}

int dsy_define_blob(struct dsy_defs *d, const char *value, const struct dsy_say *to) {
    static const char *const served[] = {"fake_default_tls", "fake_default_http", "fake_default_quic", NULL};
    struct dsy_def def = {.base = SIZE_MAX};
    const struct dsy_named_blob *b;
    const char *v = strchr(value, ':'), *base;
    size_t name_n, n;
    if (!v)
        return dsy_refuse(DSY_NO_VALUE, dsy_about(to, "--blob=%.80s", value), "--blob=%.60s: a name and a value expected", value);
    name_n = (size_t)(v++ - value);
    if (dsy_def_find(d, value, name_n) < d->n || one_of(value, name_n, served))
        return dsy_refuse(DSY_NO_VALUE, dsy_about(to, "--blob=%.*s", name_n > 80 ? 80 : (int)name_n, value),
                          "--blob=%.*s: the name is taken", name_n > 60 ? 60 : (int)name_n, value);
    if (!strncmp(v, "0x", 2)) {
        if (hex_ok(v, strlen(v), to)) return -1;
        put_hex(&def, v, strlen(v));
        return define(d, value, name_n, &def, to);
    }
    if (*v == '+') {
        def.unread = FILE_OFFSET;
        snprintf(def.blob, sizeof def.blob, "%s", value);
        return define(d, value, name_n, &def, to);
    }
    base = base_name(v + (*v == '@'));
    n = strlen(base);
    if (!n || n + 2 > sizeof def.blob)
        return dsy_refuse(DSY_NO_VALUE, dsy_about(to, "--blob=%.80s", value), "--blob=%.60s: not a file name", value);
    b = dsy_blob_find(base);
    snprintf(def.blob, sizeof def.blob, "%s%s", b ? "" : "@", b ? b->name : base);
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

static int no_lua(const struct dsy_say *to, const char *code, int live) {
    return dsy_refuse(live ? DSY_NO_FUNCTION : DSY_NO_ARGUMENT, dsy_about(to, "%s", live ? "luaexec" : "--lua-init"),
                      "Lua code is not run: %.80s", code);
}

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
    struct dsy_def odd = {.base = SIZE_MAX, .unread = INIT_FORM};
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
        if (one_of(w, n, never) || (*q && strchr("([{'\"", *q) && !one_of(w, n, calls)) ||
            (*q && strchr(".:[", *q) && q[1] != '.') || (*q == ',' && !depth))
            return no_lua(to, code, 0);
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
    r = drop_comments(code) ? no_lua(to, typed, 0) : plain_assignments(d, code, to);
    if (r > 0) r = other_code(d, code, to);
    for (size_t i = was; !r && i < d->n; i++)
        for (size_t k = 1; k < sizeof kinds / sizeof *kinds; k++)
            if (!strcmp(d->v[i].name, kinds[k])) r = no_lua(to, typed, 0);
    free(code);
    return r;
}

int dsy_define_lua(struct dsy_defs *d, const char *code, int live, const struct dsy_say *to) {
    const char *end;
    int r;
    if (!live && *code == '@') {
        const char *file = base_name(code + 1);
        if (*file && strncmp(file, "zapret-", 7)) dsy_note(to, DSY_NOTE_INIT_IGNORED, "%s", file);
        return 0;
    }
    if (!live) return define_init(d, code, to);
    r = define_mod(d, code, 1, &end, to);
    return r > 0 ? no_lua(to, code, 1) : r;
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

int dsy_payload_is_hello(enum dsy_proto proto, const char *list, int *own) {
    int neg = *list == '~', all, hello;
    list += neg;
    all = listed(list, "all");
    hello = neg != (all || listed(list, proto == DSY_QUIC ? "quic_initial" : "tls_client_hello") || listed(list, "known"));
    *own = proto == DSY_TCP && neg != (all || listed(list, "empty"));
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
    if (!strcmp(def.blob, "reasm_data")) return bad_value(to, a);
    buf = malloc(DSY_BLOB_MAX);
    if (!buf) return -2;
    r = dsy_hello_parse(dsy_fake_default_tls, sizeof dsy_fake_default_tls, &ref) != 1 ||
        dsy_blob(&ref, def.blob, def.sni, def.mods, buf, DSY_BLOB_MAX, &n);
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
            return dsy_refuse(DSY_NO_VALUE, about(to, a), "%.*s: %s takes a number here", a->len > 60 ? 60 : (int)a->len, a->key,
                              kinds[s->kind]);
        return bad_value(to, a);
    }
    if (v < 0 && !by_marker) v = 0;
    snprintf(s->seqovl, sizeof s->seqovl, "%ld", v);
    return 0;
}

static int set_number(const struct arg *a, int32_t *out, const struct dsy_say *to) {
    long v;
    if (!a->n) return dsy_refuse(DSY_NO_VALUE, about(to, a), "%.*s needs a number", (int)a->klen, a->key);
    if (num(a->v, a->n, -2147483647L, 2147483647L, &v)) return bad_value(to, a);
    *out = (int32_t)v;
    return 0;
}

struct later {
    struct arg blob, pattern, fill, mods;
    int optional, conn, frag, letter;
    enum dsy_proto proto;
};

static int set_pos(struct dsy_stage *s, const struct arg *a, const struct dsy_say *to) {
    const char *second = memchr(a->v, ',', a->n);
    if (FAKED & BIT(s->kind)) return one_marker(s->pos, sizeof s->pos, a, to);
    if (!markers_ok(a->v, a->n) || put(s->pos, sizeof s->pos, a->v, a->n)) return bad_value(to, a);
    if (s->kind == DSY_TCPSEG && (!second || memchr(second + 1, ',', a->n - (size_t)(second + 1 - a->v))))
        return dsy_refuse(DSY_NO_VALUE, about(to, a), "%.*s: tcpseg takes two markers", a->len > 60 ? 60 : (int)a->len, a->key);
    return 0;
}

static const char *const ip_ids[] = {"seq", "", "none", "rnd", "zero"};

static int set_ip_id(struct dsy_stage *s, const struct arg *a, const struct dsy_say *to) {
    for (uint8_t i = 0; i < sizeof ip_ids / sizeof *ip_ids; i++)
        if (a->n && is(a->v, a->n, ip_ids[i])) {
            s->ip_id = i;
            return 0;
        }
    return bad_value(to, a);
}

static const struct {
    const char *name;
    uint8_t bit;
} flags[] = {{"FIN", DSY_FIN}, {"SYN", DSY_SYN}, {"RST", DSY_RST}, {"PSH", DSY_PSH}, {"PUSH", DSY_PSH},
             {"ACK", DSY_ACK}, {"URG", DSY_URG}, {"ECE", DSY_ECE}, {"CWR", DSY_CWR}};

static int set_autottl(struct dsy_stage *s, const struct arg *a, const struct dsy_say *to) {
    const char *end = a->v + a->n, *min = a->n ? memchr(a->v, ',', a->n) : NULL;
    const char *max = min ? memchr(min + 1, '-', (size_t)(end - min - 1)) : NULL;
    long delta, lo, hi;
    if (!max || min[1] == '+' || max[1] == '+' || num(a->v, (size_t)(min - a->v), -255, 255, &delta) || num(min + 1, (size_t)(max - min - 1), 1, 255, &lo) ||
        num(max + 1, (size_t)(end - max - 1), lo, 255, &hi))
        return dsy_refuse(DSY_NO_VALUE, about(to, a), "%.*s: takes delta,min-max as in -2,3-20", a->len > 60 ? 60 : (int)a->len, a->key);
    s->odd.delta = (int16_t)delta;
    s->odd.min = (uint8_t)lo;
    s->odd.max = (uint8_t)hi;
    return 0;
}

static int set_flags(const struct arg *a, uint8_t *out, const struct dsy_say *to) {
    for (const char *p = a->v, *end = a->v + a->n; p < end;) {
        size_t n = 0, i = 0;
        while (p + n < end && p[n] != ',') n++;
        while (i < sizeof flags / sizeof *flags && (strlen(flags[i].name) != n || strncasecmp(p, flags[i].name, n))) i++;
        if (n && i == sizeof flags / sizeof *flags)
            return dsy_refuse(DSY_NO_VALUE, about(to, a), "%.*s: %.*s is not a flag, one of FIN SYN RST PSH ACK URG ECE CWR",
                              a->len > 48 ? 48 : (int)a->len, a->key, n > 16 ? 16 : (int)n, p);
        if (n) *out |= flags[i].bit;
        p += n + 1;
    }
    return 0;
}

static int payload_arg(enum dsy_proto proto, const struct arg *a, const struct dsy_say *to) {
    char list[64];
    int own;
    if (put(list, sizeof list, a->v, a->n)) return bad_value(to, a);
    if (dsy_payload_is_hello(proto, list, &own)) return 0;
    if (own) return dsy_refuse(DSY_NO_HANDSHAKE, about(to, a), "%.*s is not supported", a->len > 60 ? 60 : (int)a->len, a->key);
    dsy_note(to, DSY_NOTE_SKIP_PAYLOAD, "%s", list);
    return 1;
}

static int set_frag_pos(struct dsy_stage *s, const struct arg *a, const struct dsy_say *to) {
    long v;
    if (num(a->v, a->n, 8, 1472, &v) || v % 8)
        return dsy_refuse(DSY_NO_VALUE, about(to, a), "%.*s: takes a multiple of 8 from 8 to 1472", a->len > 60 ? 60 : (int)a->len, a->key);
    s->frag = (uint16_t)v;
    return 0;
}

static int set_size(const struct arg *a, long lowest, uint16_t *out, const struct dsy_say *to) {
    long v;
    if (num(a->v, a->n, lowest, UINT16_MAX, &v)) return bad_value(to, a);
    *out = (uint16_t)v;
    return 0;
}

static int set(const struct dsy_defs *d, struct dsy_stage *s, const struct known *known, const struct arg *a, struct later *l,
               const struct dsy_say *to) {
    enum key key = known->key;
    long v;
    if (a->n && key != K_SEQOVL && (strchr("%#\\", a->v[0]) || (a->n > 1 && a->v[0] == '-' && a->v[1] == '#')))
        return bad_value(to, a);
    switch (key) {
    case K_REFUSED:
        return dsy_refuse(DSY_NO_ARGUMENT, dsy_about(to, "%.*s", (int)a->klen, a->key), "%.*s is not supported",
                          a->len > 60 ? 60 : (int)a->len, a->key);
    case K_TAG: break;
    case K_BLOB: l->blob = *a; break;
    case K_PATTERN: l->pattern = *a; break;
    case K_TLS_MOD: l->mods = *a; break;
    case K_OPTIONAL: l->optional = 1; break;
    case K_NODROP: s->nodrop = 1; break;
    case K_WARM: s->warm = 1; break;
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
            return dsy_refuse(DSY_NO_VALUE, about(to, a), "host= is over %d characters", (int)sizeof s->host - 1);
        break;
    case K_SEQOVL: return set_seqovl(d, s, a, to);
    case K_REPEATS:
        if (num(a->v, a->n, 1, DSY_REPEATS_MAX, &v))
            return dsy_refuse(DSY_NO_VALUE, about(to, a), "%.*s out of 1..%d", a->len > 40 ? 40 : (int)a->len, a->key,
                              DSY_REPEATS_MAX);
        s->repeats = (uint16_t)v;
        break;
    case K_TCP_TS: return set_number(a, &s->tcp_ts, to);
    case K_TCP_SEQ: return set_number(a, &s->tcp_seq, to);
    case K_TCP_MD5:
        if (a->n) return bad_value(to, a);
        s->tcp_md5 = 1;
        break;
    case K_TCP_ACK: return set_number(a, &s->odd.ack, to);
    case K_FLAGS_SET: return set_flags(a, &s->odd.set, to);
    case K_FLAGS_UNSET: return set_flags(a, &s->odd.unset, to);
    case K_BADSUM: s->odd.badsum = 1; break;
    case K_IP_TTL:
        if (num(a->v, a->n, 1, 255, &v))
            return dsy_refuse(DSY_NO_VALUE, about(to, a), "%.*s out of 1..255", a->len > 40 ? 40 : (int)a->len, a->key);
        s->odd.ttl = (uint8_t)v;
        break;
    case K_AUTOTTL: return set_autottl(s, a, to);
    case K_PAYLOAD: return payload_arg(l->proto, a, to);
    case K_DIR: break;
    case K_FRAG:
        if (a->n && !is(a->v, a->n, "ipfrag2")) return bad_value(to, a);
        l->frag = 1;
        break;
    case K_FRAG_POS: return set_frag_pos(s, a, to);
    case K_FRAG_DISORDER: s->frag_disorder = 1; break;
    case K_INCREMENT:
        if (num(a->v, a->n, -1472, 1472, &v)) return bad_value(to, a);
        s->grow = (int16_t)v;
        break;
    case K_MIN: return set_size(a, 0, &s->min, to);
    case K_MAX: return set_size(a, 1, &s->max, to);
    case K_FILL_OFFSET: return set_size(a, 0, &s->skip, to);
    case K_WSIZE: return set_size(a, 1, &s->wsize, to);
    case K_SCALE:
        if (num(a->v, a->n, 0, 14, &v)) return bad_value(to, a);
        s->scale = (uint8_t)v;
        s->scaled = 1;
        break;
    case K_URP:
        if (!is(a->v, a->n, "b") && !is(a->v, a->n, "e")) return one_marker(s->urp, sizeof s->urp, a, to);
        put(s->urp, sizeof s->urp, a->v, a->n);
        break;
    case K_CHAR:
        if (a->n != 1) return bad_value(to, a);
        s->oob = (uint8_t)a->v[0];
        l->letter = 1;
        break;
    case K_BYTE:
        if (num(a->v, a->n, 0, 255, &v)) return bad_value(to, a);
        if (!l->letter) s->oob = (uint8_t)v;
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
            if (!l->optional || !may_skip(b.blob)) return missing(to, b.blob);
            dsy_note(to, DSY_NOTE_SKIP_BLOB, "%s", b.blob);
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
            if (!l->optional || !may_skip(b.blob)) return missing(to, b.blob);
            dsy_note(to, DSY_NOTE_ZERO_BLOB, "%s", b.blob);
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

int dsy_stage_arg(const char *call, const char *key, const char **v, size_t *n) {
    struct arg a;
    const char *p = next(call, &a);
    while (*p) {
        p = next(p + 1, &a);
        if (!is(a.key, a.klen, key)) continue;
        *v = a.v;
        *n = a.n;
        return 1;
    }
    return 0;
}

static int called(const char *call, const char *const *names) { return one_of(call, strcspn(call, ":"), names); }

int dsy_stage_takes_answers(const char *call) {
    static const char *const both[] = {"drop", "send", "pktmod", NULL};
    const char *v;
    size_t n;
    return dsy_stage_arg(call, "dir", &v, &n) ? !is(v, n, "out") : called(call, both);
}

int dsy_stage_uses(const struct dsy_defs *d, const char *call, size_t at[DSY_STAGE_DEFS]) {
    static const char *const names[] = {"blob", "pattern", "seqovl_pattern", "seqovl"}, *const lua[] = {"luaexec", NULL};
    const char *v, *name, *list;
    size_t n, name_n, list_n;
    int found = 0, payload;
    if (called(call, lua)) {
        if (!dsy_stage_arg(call, "code", &v, &n) || !mod_call(v, 1, &name, &name_n, &v, &n, &list, &list_n, &payload)) return 0;
        at[0] = dsy_def_find(d, v, n);
        return 1;
    }
    for (size_t i = 0; i < DSY_STAGE_DEFS; i++) {
        if (!dsy_stage_arg(call, names[i], &v, &n)) continue;
        if (i == 3) {
            size_t minus = n && *v == '-';
            if (n <= minus || v[minus] != '#') continue;
            v += minus + 1;
            n -= minus + 1;
        }
        at[found++] = dsy_def_find(d, v, n);
    }
    return found;
}

void dsy_defs_close(struct dsy_defs *d) {
    for (size_t end = d->n, first; end; end = first) {
        int used = 0;
        for (first = end; first && d->v[first - 1].src == d->v[end - 1].src; first--) used |= d->v[first - 1].used;
        for (size_t k = first; used && k < end; k++) {
            d->v[k].used = 1;
            if (d->v[k].base < d->n) d->v[d->v[k].base].used = 1;
        }
    }
}

static int refuse_function(const struct arg *a, const char *call, const struct dsy_say *to) {
    static const char *const answers[] = {"synack_split", "wsize", NULL}, *const opening[] = {"synack", NULL};
    struct dsy_code code = called(call, answers) ? DSY_NO_INCOMING : called(call, opening) ? DSY_NO_HANDSHAKE : DSY_NO_FUNCTION;
    return dsy_refuse(code, about(to, a), "%.*s is not supported", a->len > 60 ? 60 : (int)a->len, a->key);
}

int dsy_call_proto(const char *call) {
    static const char *const grows[] = {"udplen", NULL}, *const either[] = {"fake", "send", "drop", "luaexec", NULL};
    const char *v;
    size_t n;
    if (called(call, grows) || dsy_stage_arg(call, "ipfrag_pos_udp", &v, &n)) return 1;
    if (!called(call, either) || strstr(call, ":tcp_") || strstr(call, ":badsum")) return -1;
    return dsy_stage_arg(call, "blob", &v, &n) && memmem(v, n, "quic", 4) != NULL;
}

static void finish_udp(struct dsy_stage *s, const struct later *l, int grown, const struct dsy_say *to) {
    if (s->kind == DSY_UDPLEN && !grown) s->grow = 2;
    if (!s->repeats) s->repeats = 1;
    if (!l->frag) s->frag = s->frag_disorder = 0;
    else if (!s->frag) s->frag = 8;
    if (!s->odd.min) return;
    dsy_note(to, DSY_NOTE_FULL_TTL, "ip_autottl=%d,%d-%d", s->odd.delta, s->odd.min, s->odd.max);
    s->odd.delta = 0;
    s->odd.min = s->odd.max = 0;
}

static void leave_hello_mods(uint8_t *mods, const struct dsy_say *to) {
    if (*mods & DSY_DUPSID) dsy_note(to, DSY_NOTE_NO_EFFECT, "dupsid");
    if (*mods & DSY_PADENCAP) dsy_note(to, DSY_NOTE_NO_EFFECT, "padencap");
    *mods &= (uint8_t)~(DSY_DUPSID | DSY_PADENCAP);
}

int dsy_parse_stage(struct dsy_defs *d, enum dsy_proto proto, const char *call, struct dsy_stage *s, const struct dsy_say *to) {
    const struct known *known = proto == DSY_QUIC ? udp_keys : keys;
    unsigned kinds_here = proto == DSY_QUIC ? (unsigned)UDP_ANY : (unsigned)ANY;
    const char *p, *dir;
    struct later l;
    struct arg a;
    uint64_t seen = 0;
    size_t dir_n;
    int lua, r, grown = 0;
    memset(s, 0, sizeof *s);
    memset(&l, 0, sizeof l);
    l.proto = proto;
    if (strstr(call, "\\:")) return dsy_refuse(DSY_NO_VALUE, dsy_about(to, "\\:"), "\\: is not supported");
    p = next(call, &a);
    lua = is(a.key, a.len, "luaexec");
    for (unsigned k = 1; k < sizeof kinds / sizeof *kinds; k++)
        if (is(a.key, a.len, kinds[k])) s->kind = (enum dsy_kind)k;
    if (!a.len) return dsy_refuse(DSY_NO_FUNCTION, dsy_about(to, "--lua-desync="), "--lua-desync= names no function");
    if (dsy_stage_arg(call, "dir", &dir, &dir_n) && is(dir, dir_n, "in"))
        return dsy_refuse(DSY_NO_INCOMING, dsy_about(to, "dir=in"), "dir=in is not supported");
    if (proto == DSY_QUIC && s->kind && !(kinds_here & BIT(s->kind))) {
        dsy_note(to, DSY_NOTE_NO_EFFECT, "%s", kinds[s->kind]);
        return 1;
    }
    if (!(kinds_here & BIT(s->kind)) && !lua) return refuse_function(&a, call, to);
    while (*p && p[1]) {
        size_t i = 0;
        p = next(p + 1, &a);
        if (!a.len) return dsy_refuse(DSY_NO_VALUE, dsy_about(to, "::"), "an empty parameter");
        if (!is_name(a.key, a.klen))
            return dsy_refuse(DSY_NO_VALUE, about(to, &a), "%.*s: not a parameter name", a.len > 60 ? 60 : (int)a.len, a.key);
        if (lua) {
            char code[256];
            if (!is(a.key, a.klen, "code")) continue;
            if (seen++) return dsy_refuse(DSY_NO_VALUE, dsy_about(to, "code"), "code given twice");
            if (put(code, sizeof code, a.v, a.n)) return no_lua(to, a.v, 1);
            r = dsy_define_lua(d, code, 1, to);
            if (r) return r;
            continue;
        }
        while (known[i].name && !is(a.key, a.klen, known[i].name)) i++;
        if (!known[i].name || !(known[i].kinds & BIT(s->kind))) {
            dsy_note(to, DSY_NOTE_NO_EFFECT, "%.*s", (int)a.klen, a.key);
            continue;
        }
        if (seen >> i & 1) return dsy_refuse(DSY_NO_VALUE, dsy_about(to, "%s", known[i].name), "%s given twice", known[i].name);
        seen |= UINT64_C(1) << i;
        r = set(d, s, &known[i], &a, &l, to);
        grown |= known[i].key == K_INCREMENT;
        if (r) return r;
    }
    if (lua) return 1;
    if (SPLITS & BIT(s->kind) && !s->pos[0]) memcpy(s->pos, "2", 2);
    if (s->kind == DSY_TCPSEG && !s->pos[0]) return dsy_refuse(DSY_NO_VALUE, dsy_about(to, "pos="), "tcpseg without pos=");
    if (l.conn && s->ip_id == DSY_ID_SEQ) s->ip_id = DSY_ID_CONN;
    if (proto == DSY_QUIC) finish_udp(s, &l, grown, to);
    if (s->kind == DSY_OOB && !s->urp[0]) memcpy(s->urp, "b", 2);
    if (s->kind == DSY_SYNDATA && !l.blob.key) memcpy(s->blob, "0x00000000000000000000000000000000", 35);
    r = resolve(d, s, &l, to);
    if (!r && (proto == DSY_QUIC || s->kind == DSY_SYNDATA)) {
        leave_hello_mods(&s->mods, to);
        leave_hello_mods(&s->fill_mods, to);
    }
    return r;
}

struct sink {
    char *out;
    size_t cap, n;
    uint64_t h;
    int ident;
};

static void add(struct sink *k, const void *s, size_t n) {
    const uint8_t *b = s;
    size_t left = k->n + 1 < k->cap ? k->cap - k->n - 1 : 0;
    uint64_t h = k->h;
    for (size_t i = 0; i < n; i++) h = (h ^ b[i]) * 0x100000001b3ULL;
    k->h = h;
    if (left) memcpy(k->out + k->n, s, n < left ? n : left);
    k->n += n;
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
    if (!b) {
        add_text(k, key, name);
        return;
    }
    if (b->n == sizeof dsy_fake_default_tls && !memcmp(b->b, dsy_fake_default_tls, b->n)) {
        add_text(k, key, "fake_default_tls");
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
    if (s->odd.min) {
        char v[24];
        snprintf(v, sizeof v, "%d,%d-%d", s->odd.delta, s->odd.min, s->odd.max);
        add_text(k, ":ip_autottl=", v);
    }
    if (s->frag) add_num(k, ":ipfrag_pos_udp=", s->frag);
    if (s->frag_disorder) add_text(k, ":ipfrag_disorder", "");
    if (s->grow) add_num(k, ":increment=", s->grow);
    if (s->min) add_num(k, ":min=", s->min);
    if (s->max) add_num(k, ":max=", s->max);
    if (s->skip) add_num(k, ":pattern_offset=", s->skip);
    if (s->wsize) add_num(k, ":wsize=", s->wsize);
    if (s->scaled) add_num(k, ":scale=", s->scale);
    if (s->warm) add_text(k, ":warm", "");
    if (s->urp[0]) add_text(k, ":urp=", s->urp);
    if (s->oob) add_num(k, ":byte=", s->oob);
    if (s->out.from) {
        char v[32];
        snprintf(v, sizeof v, "%c%lu%c%c%lu", s->out.from, (unsigned long)s->out.first, s->out.below ? '<' : '-', s->out.to,
                 (unsigned long)s->out.last);
        add_text(k, ":out_range=", v);
    }
}

static int drawn(const struct dsy_profile *p, int i) {
    const struct dsy_stage *s = &p->stage[i / 3];
    const uint16_t share[] = {s->share, s->pattern_share, s->fill_share};
    const uint8_t mods[] = {s->mods, s->pattern_mods, s->fill_mods};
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
    if (p->proto == DSY_QUIC) add(k, "quic\n", 5);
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
