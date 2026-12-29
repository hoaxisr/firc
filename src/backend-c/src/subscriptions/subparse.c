#define PCRE2_CODE_UNIT_WIDTH 8

#include "firc/subparse.h"

#include "subparse_internal.h"

#include "firc/hostsval.h"
#include "firc/match.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <stdio.h>
#include <pcre2.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

static int parse_dec(const char *s, size_t len)
{
    if (len == 0) {
        return -1;
    }
    int n = 0;
    for (size_t i = 0; i < len; i++) {
        if (s[i] < '0' || s[i] > '9') {
            return -1;
        }
        int d = s[i] - '0';
        if (n > (999999999 - d) / 10) {
            return -1;
        }
        n = n * 10 + d;
    }
    return n;
}

/* ^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/(\d{1,2}))?$ with octets 0..255 and prefix 0..32 */
static bool is_valid_subnet(const char *p)
{
    const char *s = p;
    for (int octet = 0; octet < 4; octet++) {
        const char *start = s;
        while (*s >= '0' && *s <= '9') {
            s++;
        }
        size_t dlen = (size_t)(s - start);
        if (dlen < 1 || dlen > 3) {
            return false;
        }
        int v = parse_dec(start, dlen);
        if (v < 0 || v > 255) {
            return false;
        }
        if (octet < 3) {
            if (*s != '.') {
                return false;
            }
            s++;
        }
    }
    if (*s == '/') {
        s++;
        const char *start = s;
        while (*s >= '0' && *s <= '9') {
            s++;
        }
        size_t dlen = (size_t)(s - start);
        if (dlen < 1 || dlen > 2) {
            return false;
        }
        int v = parse_dec(start, dlen);
        if (v < 0 || v > 32) {
            return false;
        }
    }
    return *s == '\0';
}

static bool is_valid_ipv6_chars(const char *ip)
{
    if (strchr(ip, ':') == NULL) {
        return false;
    }
    for (const char *p = ip; *p != '\0'; p++) {
        char c = *p;
        if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
            (c >= 'A' && c <= 'F') || c == ':') {
            continue;
        }
        return false;
    }
    return true;
}

static bool is_valid_subnet6(const char *p)
{
    const char *slash = strchr(p, '/');
    if (slash == NULL) {
        return is_valid_ipv6_chars(p);
    }
    if (strchr(slash + 1, '/') != NULL) {
        return false;
    }
    int prefix = parse_dec(slash + 1, strlen(slash + 1));
    if (prefix < 0 || prefix > 128) {
        return false;
    }
    char head[256];
    size_t head_len = (size_t)(slash - p);
    if (head_len >= sizeof(head)) {
        return false;
    }
    memcpy(head, p, head_len);
    head[head_len] = '\0';
    return is_valid_ipv6_chars(head);
}

static bool is_valid_regex_checked(const char *p, bool *oom)
{
    int errcode = 0;
    PCRE2_SIZE erroff = 0;
    pcre2_code *code =
        pcre2_compile((PCRE2_SPTR)p, PCRE2_ZERO_TERMINATED,
                      PCRE2_UTF | PCRE2_UCP, &errcode, &erroff, NULL);
    if (code == NULL) {
        /* compile failure and OOM share the same NULL; NOMEMORY/HEAPLIMIT are the machine's fault */
        if (errcode == PCRE2_ERROR_NOMEMORY || errcode == PCRE2_ERROR_HEAPLIMIT) { *oom = true; }
        return false;
    }
    pcre2_code_free(code);
    return true;
}

/* tests the actual property (matches strings no rule may); a syntactic proxy is always beatable */
static bool matches_things_no_rule_may_match(const char *p, bool *oom)
{
    /* one control per label depth 1-6: a catch-all varies on depth, and sampling breadth always loses */
    static const char *const controls[] = {
        "",
        "a",
        "qx7vnb2mklda",
        "qx7vnb2mkl.example",
        "qx7vnb2mkl.example.invalid",
        "qx7vnb2mkl.example.invalid.test",
        "qx7vnb2mkl.example.invalid.test.local",
        "qx7vnb2mkl.example.invalid.test.local.onion",
        "totally-unrelated.example",
    };
    firc_rule_matcher_t *m = firc_rule_matcher_new(FIRC_RULE_REGEX, p);
    if (m == NULL) {
        /* not "matches everything" -- "could not tell"; read as a refusal it drops a good rule and miscounts it */
        *oom = true;
        return true;
    }
    bool bad = false;
    for (size_t i = 0; i < sizeof(controls) / sizeof(controls[0]) && !bad; i++) {
        if (firc_rule_matcher_match(m, controls[i])) { bad = true; }
    }
    firc_rule_matcher_free(m);
    return bad;
}

/* anchors are a decent signal of "written as a regex" but not a safety property; that's the function above's job */
static bool written_as_a_regex(const char *p)
{
    size_t n = strlen(p);
    bool head = p[0] == '^' || (n >= 2 && p[0] == '\\' && p[1] == 'A');
    bool tail = (n >= 1 && p[n - 1] == '$') ||
                (n >= 2 && p[n - 2] == '\\' && (p[n - 1] == 'z' || p[n - 1] == 'Z'));
    return n >= 2 && head && tail;
}

/* crude substring test for "(*": a PCRE2-aware scanner missed (?#...) / \Q...\E and let a verb through */
static bool has_a_control_verb(const char *p)
{
    return strstr(p, "(*") != NULL;
}

static char *anchored_copy(const char *p)
{
    size_t n = strlen(p) + 9; /* \A(?: + ... + )\z + NUL */
    char *out = malloc(n);
    if (out != NULL) {
        snprintf(out, n, "\\A(?:%s)\\z", p);
    }
    return out;
}

const char *firc_sub_detect_type(const char *pattern)
{
    bool ignored = false;
    return firc_sub_detect_type_checked(pattern, &ignored);
}

const char *firc_sub_detect_type_checked(const char *pattern, bool *oom)
{
    *oom = false;
    /* callers already trim; re-trimming here is harmless */
    if (is_valid_subnet6(pattern)) {
        return FIRC_RULE_SUBNET6;
    }
    if (is_valid_subnet(pattern)) {
        return FIRC_RULE_SUBNET;
    }
    /* the daemon's own name grammar, not a separate one -- a looser one let valid names fall into an unanchored regex */
    if (firc_rule_name_pattern_is_usable(pattern, false, NULL)) {
        /* namespace and domain share a validator; namespace is checked first, so a plain domain detects as namespace */
        return FIRC_RULE_NAMESPACE;
    }
    /* checked before regex: `a*.example.com` compiles as a regex but is plainly meant as a wildcard */
    if (firc_rule_name_pattern_is_usable(pattern, true, NULL)) {
        return FIRC_RULE_WILDCARD;
    }
    if (written_as_a_regex(pattern) && !has_a_control_verb(pattern) &&
        is_valid_regex_checked(pattern, oom) && !matches_things_no_rule_may_match(pattern, oom)) {
        return FIRC_RULE_REGEX;
    }
    /* refused rather than guessed; the caller drops it (an earlier version stored it anyway with no type) */
    return "";
}

typedef struct id_slot {
    uint32_t id;
    uint32_t at;
} id_slot_t;

typedef struct id_table {
    id_slot_t *slots;
    size_t cap;
    size_t len;
} id_table_t;

static id_slot_t *slot_of(const id_table_t *t, uint32_t id)
{
    size_t i = (id * 0x9E3779B1u) & (t->cap - 1);
    while (t->slots[i].id != 0 && t->slots[i].id != id) { i = (i + 1) & (t->cap - 1); }
    return &t->slots[i];
}

static firc_err_t id_table_room(id_table_t *t)
{
    if (t->len * 4 < t->cap * 3) { return FIRC_OK; }
    id_table_t grown = {.cap = t->cap == 0 ? 64 : t->cap * 2, .len = t->len};
    grown.slots = calloc(grown.cap, sizeof(*grown.slots));
    if (grown.slots == NULL) { return FIRC_ERR_NOMEM; }
    for (size_t i = 0; i < t->cap; i++) {
        if (t->slots[i].id != 0) { *slot_of(&grown, t->slots[i].id) = t->slots[i]; }
    }
    free(t->slots);
    *t = grown;
    return FIRC_OK;
}

static size_t end_of(const firc_sub_rules_t *rs, size_t i)
{
    return i + 1 < rs->n ? rs->v[i + 1].off : rs->text_len;
}

static bool same_rule(const firc_sub_rules_t *rs, size_t i, size_t j)
{
    const firc_sub_rule_ref_t *a = &rs->v[i], *b = &rs->v[j];
    size_t len = end_of(rs, i) - a->off;
    return a->type == b->type && a->flags == b->flags && len == end_of(rs, j) - b->off &&
           memcmp(rs->text + a->off, rs->text + b->off, len) == 0;
}

/* ASCII whitespace only; unicode spaces aren't expected in subscription lists */
char *firc_sub_trim(char *s)
{
    while (*s != '\0' && isspace((unsigned char)*s)) {
        s++;
    }
    size_t len = strlen(s);
    while (len > 0 && isspace((unsigned char)s[len - 1])) {
        s[--len] = '\0';
    }
    return s;
}

static firc_err_t name_last(id_table_t *t, firc_sub_rules_t *rs, uint64_t hash, bool *repeat)
{
    firc_err_t err = id_table_room(t);
    if (err != FIRC_OK) { return err; }
    const uint32_t last = (uint32_t)(rs->n - 1);
    for (;;) {
        hash = hash * UINT64_C(0x5851f42d4c957f2d) + 1u;
        uint32_t id = (uint32_t)(hash >> 32);
        if (id == 0) { continue; }
        id_slot_t *slot = slot_of(t, id);
        if (slot->id == 0) {
            *slot = (id_slot_t){.id = id, .at = last};
            t->len++;
            rs->v[last].id = (firc_id_t){{(uint8_t)(id >> 24), (uint8_t)(id >> 16), (uint8_t)(id >> 8), (uint8_t)id}};
            return FIRC_OK;
        }
        if (same_rule(rs, slot->at, last)) {
            *repeat = true;
            return FIRC_OK;
        }
    }
}

struct firc_sub_sink {
    firc_sub_rules_t *out;
    id_table_t *ids;
};

static firc_err_t sink_take(firc_sub_sink_t *s, char *piece, const char *type, const char *proto,
                            const char *ports, const char *answer, bool *took)
{
    *took = false;
    /* only a guessed line (type==NULL) gets trim-and-skip-# treatment; a typed empty value is a drop, not a no-op */
    char *line = piece;
    if (type == NULL) {
        line = firc_sub_trim(piece);
        if (*line == '\0' || line[0] == '#') {
            *took = true; /* nothing to take and nothing wrong: not a drop */
            return FIRC_OK;
        }
    } else if (*line == '\0') {
        return FIRC_OK; /* *took stays false: a drop */
    }
    /* three outcomes: rule, not-a-rule, or couldn't-tell; reading OOM as "not a rule" drops a good rule and miscounts it */
    char *wrapped = NULL;
    const char *t = type; /* the given type, or the guess below; never NULL after this block */
    if (t == NULL) {
        bool oom = false;
        t = firc_sub_detect_type_checked(line, &oom);
        if (oom) { return FIRC_ERR_NOMEM; }
        if (strcmp(t, FIRC_RULE_REGEX) == 0) {
            if ((wrapped = anchored_copy(line)) == NULL) { return FIRC_ERR_NOMEM; }
        } else {
            /* folded so the matcher can read stored text directly; a subnet is folded too since overrides key on it */
            firc_rule_fold_name(line);
        }
    } else if (strcmp(t, FIRC_RULE_REGEX) != 0) {
        /* a type the list named is taken, not guessed -- the guesser calls every plain name a namespace */
        firc_rule_fold_name(line);
    }
    const char *text = wrapped != NULL ? wrapped : line;
    /* typed isn't usable by itself (looser checks here); re-checked on the WRAPPED text, since the wrap isn't total */
    if (t[0] != '\0') {
        const char *why = NULL;
        if (!firc_rule_spec_is_usable(t, text, proto, ports, &why)) {
            if (why == firc_rule_why_nomem) {
                free(wrapped);
                return FIRC_ERR_NOMEM;
            }
            t = "";
        }
    }
    if (t[0] == '\0') {
        free(wrapped);
        return FIRC_OK; /* took nothing; the caller decides if that is a drop */
    }
    static const firc_id_t none = {{0, 0, 0, 0}};
    firc_sub_rules_t *out = s->out;
    const size_t n = out->n, text_len = out->text_len;
    const uint64_t digest = out->digest;
    bool repeat = false;
    firc_err_t err = answer != NULL ? firc_sub_rules_push_answer(out, text, t, true, none, answer)
                                    : firc_sub_rules_push_spec(out, text, t, true, none, proto, ports);
    if (err == FIRC_OK) { err = name_last(s->ids, out, out->digest - digest, &repeat); }
    if (repeat) {
        out->n = n;
        out->text_len = text_len;
        out->digest = digest;
    }
    *took = err == FIRC_OK;
    free(wrapped);
    return err;
}

firc_err_t firc_sub_sink_take(firc_sub_sink_t *s, char *piece, const char *type, const char *proto,
                              const char *ports, bool *took)
{
    return sink_take(s, piece, type, proto, ports, NULL, took);
}

static bool hosts_line_skips(const char *name)
{
    static const char *const skipped[] = {"localhost",    "localhost.localdomain", "broadcasthost",   "local",
                                          "ip6-localhost", "ip6-loopback",         "ip6-localnet",    "ip6-mcastprefix",
                                          "ip6-allnodes",  "ip6-allrouters",       "ip6-allhosts"};
    for (size_t i = 0; i < sizeof(skipped) / sizeof(skipped[0]); i++) {
        if (strcasecmp(name, skipped[i]) == 0) { return true; }
    }
    return false;
}

static firc_err_t hosts_line(firc_sub_sink_t *sink, char *raw, bool *hosts, bool *took)
{
    *hosts = false;
    char *p = raw + strspn(raw, " \t");
    size_t n = strcspn(p, " \t");
    char first[INET6_ADDRSTRLEN];
    uint8_t addr[16];
    if (n == 0 || n >= sizeof(first)) { return FIRC_OK; }
    memcpy(first, p, n);
    first[n] = '\0';
    int family = inet_pton(AF_INET, first, addr) == 1 ? AF_INET : inet_pton(AF_INET6, first, addr) == 1 ? AF_INET6 : 0;
    char *rest = p + n;
    rest += strspn(rest, " \t");
    if (family == 0 || *rest == '\0' || *rest == '#') { return FIRC_OK; }
    *hosts = true;
    char answer[INET6_ADDRSTRLEN];
    if (inet_ntop(family, addr, answer, sizeof(answer)) == NULL) { return FIRC_OK; }
    rest[strcspn(rest, "#")] = '\0';
    bool bad = false;
    char *save = NULL;
    for (char *name = strtok_r(rest, " \t", &save); name != NULL; name = strtok_r(NULL, " \t", &save)) {
        if (hosts_line_skips(name)) { continue; }
        bool one = false;
        firc_err_t err = sink_take(sink, name, FIRC_RULE_DOMAIN, NULL, NULL, answer, &one);
        if (err != FIRC_OK) { return err; }
        bad = bad || !one;
    }
    *took = !bad;
    return FIRC_OK;
}

firc_err_t firc_sub_parse_rules(const char *list, firc_sub_rules_t *out)
{
    return firc_sub_parse_rules_counted(list, out, NULL);
}

firc_err_t firc_sub_parse_rules_counted(const char *list, firc_sub_rules_t *out, size_t *out_dropped)
{
    return firc_sub_parse_rules_progress(list, out, out_dropped, NULL, NULL);
}

static firc_err_t parse_line(char *raw, firc_sub_sink_t *sink, size_t *dropped)
{
    bool took = false;
    bool typed = false;
    firc_err_t err = hosts_line(sink, raw, &typed, &took);
    if (err != FIRC_OK) { return err; }
    if (!typed) { err = firc_sub_typed_line(sink, raw, &typed, &took); }
    if (err != FIRC_OK) { return err; }
    if (!typed) {
        err = firc_sub_sink_take(sink, raw, NULL, NULL, NULL, &took);
        if (err != FIRC_OK) { return err; }
    }
    if (!took && !typed && strchr(raw, ',') != NULL) {
        char *save = NULL;
        for (char *piece = strtok_r(raw, ",", &save); piece != NULL; piece = strtok_r(NULL, ",", &save)) {
            bool one = false;
            err = firc_sub_sink_take(sink, piece, NULL, NULL, NULL, &one);
            if (err != FIRC_OK) { return err; }
            took = took || one;
        }
    }
    if (!took) { (*dropped)++; }
    return FIRC_OK;
}

static firc_err_t parse_lines(const char *text, firc_sub_sink_t *sink, size_t *dropped,
                              firc_sub_parse_progress_fn progress, void *ud)
{
    char line[512];
    char *large = NULL;
    size_t capacity = sizeof(line);
    size_t lines = 0;
    firc_err_t err = FIRC_OK;
    for (;;) {
        while (*text == '\n' || *text == '\r') { text++; }
        if (*text == '\0') { break; }
        size_t len = strcspn(text, "\n\r");
        char *raw = line;
        if (len >= sizeof(line)) {
            if (len >= capacity) {
                free(large);
                capacity = len + 1;
                large = malloc(capacity);
                if (large == NULL) {
                    err = FIRC_ERR_NOMEM;
                    break;
                }
            }
            raw = large;
        }
        memcpy(raw, text, len);
        raw[len] = '\0';
        text += len;
        err = parse_line(raw, sink, dropped);
        if (err != FIRC_OK) { break; }

        lines++;
        if (progress != NULL && (lines % FIRC_SUB_PARSE_PROGRESS_LINES) == 0 && !progress(ud, lines)) {
            err = FIRC_ERR_CANCELED;
            break;
        }
    }
    free(large);
    return err;
}

firc_err_t firc_sub_parse_rules_stats(const char *list, size_t len, firc_sub_rules_t *out,
                                      firc_sub_parse_stats_t *st, firc_sub_parse_progress_fn progress, void *ud)
{
    memset(st, 0, sizeof(*st));
    bool srs = firc_sub_body_is_srs(list, len);
    const char *p = list;
    if ((unsigned char)p[0] == 0xEF && (unsigned char)p[1] == 0xBB && (unsigned char)p[2] == 0xBF) { p += 3; }
    while (*p != '\0' && isspace((unsigned char)*p)) { p++; }
    /* no list line starts with '<': refused as an HTML page rather than silently parsed as empty */
    if (*p == '<') {
        st->why = "got an HTML page, not a list; for GitHub use the raw file URL";
        return FIRC_ERR_INVAL;
    }

    firc_sub_rules_t rs;
    firc_sub_rules_init(&rs);
    id_table_t ids = {NULL, 0, 0};
    firc_sub_sink_t sink = {&rs, &ids};

    firc_err_t err;
    if (srs) {
        err = firc_sub_parse_srs(list, len, &sink, st, progress, ud);
    } else if (*p == '{') {
        err = firc_sub_parse_singbox(p, &sink, st, progress, ud);
    } else {
        err = parse_lines(p, &sink, &st->dropped, progress, ud);
    }

    free(ids.slots);
    if (err != FIRC_OK) {
        firc_sub_rules_free(&rs);
        return err;
    }
    /* The arena is final from here: the matcher will borrow from it. */
    firc_sub_rules_shrink(&rs);
    firc_sub_rules_move(out, &rs);
    return FIRC_OK;
}

firc_err_t firc_sub_parse_rules_progress(const char *list, firc_sub_rules_t *out, size_t *out_dropped,
                                         firc_sub_parse_progress_fn progress, void *ud)
{
    firc_sub_parse_stats_t st;
    firc_err_t err = firc_sub_parse_rules_stats(list, strlen(list), out, &st, progress, ud);
    if (out_dropped != NULL) { *out_dropped = err == FIRC_OK ? st.dropped : 0; }
    return err;
}

bool firc_sub_is_due(bool enable, const firc_group_list_t *l, int64_t now_unix)
{
    if (!enable || l == NULL || l->url == NULL || l->url[0] == '\0') {
        return false;
    }
    /* a first fetch is not an update: interval:0 only stops the timer, never the initial fetch */
    if (l->last_check == 0) {
        return true;
    }
    if ((!l->has_body_hash || l->cached_at != 0) && l->failed_fetches > 0) {
        unsigned shift = l->failed_fetches > 7 ? 6u : (unsigned)l->failed_fetches - 1u;
        uint64_t delay = 60u << shift;
        if (delay > 3600u) {
            delay = 3600u;
        }
        if ((uint64_t)now_unix >= (uint64_t)l->last_check + delay) {
            return true;
        }
    }
    if (l->interval == 0) {
        return false;
    }
    /* asks last_check, not "has it any rules": a list that parses to nothing would otherwise be due again every minute */
    if ((uint64_t)now_unix < (uint64_t)l->last_check + (uint64_t)l->interval) {
        return false;
    }
    return true;
}
