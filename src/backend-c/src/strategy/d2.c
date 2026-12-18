#include "firc/strategy.h"

#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <cjson/cJSON.h>

#include "firc/hash.h"
#include "firc/utf8.h"
#include "internal.h"
#include "json_strict.h"

#define D2_POS_SPEC_MAX 1024u
#define D2_PORT_SPEC_MAX 32u

typedef struct d2_asset_in {
    char name[FIRC_STRATEGY_ASSET_NAME_MAX + 1u];
    uint8_t *data;
    size_t len;
    uint8_t sha256[32];
} d2_asset_in_t;

static void path_append(char *out, size_t cap, size_t *n, const char *s) {
    if (out == NULL || cap == 0 || s == NULL) { return; }
    while (*s != '\0' && *n + 1u < cap) {
        out[*n] = *s;
        (*n)++;
        s++;
    }
}

static void path_append_uint(char *out, size_t cap, size_t *n, unsigned value) {
    char tmp[16];
    size_t t = 0;
    do {
        tmp[t++] = (char)('0' + (value % 10u));
        value /= 10u;
    } while (value != 0 && t < sizeof tmp);
    while (t > 0 && *n + 1u < cap) {
        out[*n] = tmp[--t];
        (*n)++;
    }
}

static void path_finish(char *out, size_t cap, size_t n) {
    if (cap > 0) { out[n] = '\0'; }
}

static void join_path(char *out, size_t cap, const char *base, const char *field) {
    size_t n = 0;
    path_append(out, cap, &n, base);
    if (n + 1u < cap) { out[n++] = '.'; }
    path_append(out, cap, &n, field);
    path_finish(out, cap, n);
}

static void path_asset_name(char *out, size_t cap, const char *name) {
    size_t n = 0;
    path_append(out, cap, &n, "assets.");
    path_append(out, cap, &n, name);
    path_finish(out, cap, n);
}

static void path_index(char *out, size_t cap, const char *base, unsigned index) {
    size_t n = 0;
    path_append(out, cap, &n, base);
    if (n + 1u < cap) { out[n++] = '['; }
    path_append_uint(out, cap, &n, index);
    if (n + 1u < cap) { out[n++] = ']'; }
    path_finish(out, cap, n);
}

static void path_field_index(char *out, size_t cap, const char *base, const char *field,
                             unsigned index) {
    size_t n = 0;
    path_append(out, cap, &n, base);
    if (n + 1u < cap) { out[n++] = '.'; }
    path_append(out, cap, &n, field);
    if (n + 1u < cap) { out[n++] = '['; }
    path_append_uint(out, cap, &n, index);
    if (n + 1u < cap) { out[n++] = ']'; }
    path_finish(out, cap, n);
}

static void why_copy(char *why, size_t cap, const char *msg) {
    if (why == NULL || cap == 0) { return; }
    size_t i = 0;
    while (msg[i] != '\0' && i + 1u < cap) {
        why[i] = msg[i];
        i++;
    }
    why[i] = '\0';
}

static void free_tags(char **tags, size_t n) {
    if (tags == NULL) { return; }
    for (size_t i = 0; i < n; i++) { free(tags[i]); }
    free(tags);
}

static void free_asset_inputs(d2_asset_in_t *assets, size_t n) {
    if (assets == NULL) { return; }
    for (size_t i = 0; i < n; i++) { free(assets[i].data); }
    free(assets);
}

static bool asset_name_ok(const char *s) {
    size_t n = strlen(s);
    if (n < 1 || n > FIRC_STRATEGY_ASSET_NAME_MAX) { return false; }
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        bool alnum = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
        if (i == 0) {
            if (!alnum) { return false; }
        } else if (!alnum && c != '_' && c != '-' && c != '.') {
            return false;
        }
    }
    return true;
}

static int hex_nibble(unsigned char c) {
    if (c >= '0' && c <= '9') { return (int)(c - '0'); }
    if (c >= 'a' && c <= 'f') { return (int)(c - 'a') + 10; }
    if (c >= 'A' && c <= 'F') { return (int)(c - 'A') + 10; }
    return -1;
}

static bool b64_char(char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
           c == '+' || c == '/';
}

static firc_err_t decode_asset_value(const char *value, const char *path, uint8_t **out,
                                     size_t *out_len, firc_strategy_error_t *err) {
    *out = NULL;
    *out_len = 0;
    if (strncmp(value, "hex:", 4) == 0) {
        const char *rest = value + 4;
        size_t rl = strlen(rest);
        if (rl < 2 || (rl % 2u) != 0) {
            firc_js_error(err, path, "hex asset must have a non-empty even number of digits");
            return FIRC_ERR_INVAL;
        }
        size_t n = rl / 2u;
        if (!firc_d2_limits_asset_bytes_ok(n)) {
            firc_js_error(err, path, "asset exceeds %u bytes", (unsigned)FIRC_D2_MAX_ASSET_BYTES);
            return FIRC_ERR_LIMIT;
        }
        uint8_t *buf = malloc(n);
        if (buf == NULL) {
            firc_js_error_kind(err, FIRC_STRATEGY_ERROR_OTHER, path, "%s",
                           firc_err_str(FIRC_ERR_NOMEM));
            return FIRC_ERR_NOMEM;
        }
        for (size_t i = 0; i < n; i++) {
            int hi = hex_nibble((unsigned char)rest[i * 2u]);
            int lo = hex_nibble((unsigned char)rest[i * 2u + 1u]);
            if (hi < 0 || lo < 0) {
                free(buf);
                firc_js_error(err, path, "hex asset contains a non-hex digit");
                return FIRC_ERR_INVAL;
            }
            buf[i] = (uint8_t)((hi << 4) | lo);
        }
        *out = buf;
        *out_len = n;
        return FIRC_OK;
    }
    if (strncmp(value, "base64:", 7) == 0) {
        const char *rest = value + 7;
        size_t rl = strlen(rest);
        if (rl < 4 || (rl % 4u) != 0) {
            firc_js_error(err, path, "base64 asset must be non-empty, padded and a multiple of 4");
            return FIRC_ERR_INVAL;
        }
        size_t pad = 0;
        if (rest[rl - 1u] == '=') {
            pad = 1;
            if (rest[rl - 2u] == '=') { pad = 2; }
        }
        for (size_t i = 0; i < rl - pad; i++) {
            if (!b64_char(rest[i])) {
                firc_js_error(err, path, "base64 asset contains an invalid character");
                return FIRC_ERR_INVAL;
            }
        }
        for (size_t i = rl - pad; i < rl; i++) {
            if (rest[i] != '=') {
                firc_js_error(err, path, "base64 padding is misplaced");
                return FIRC_ERR_INVAL;
            }
        }
        size_t est = (rl / 4u) * 3u - pad;
        if (est == 0) {
            firc_js_error(err, path, "asset must not be empty");
            return FIRC_ERR_INVAL;
        }
        if (!firc_d2_limits_asset_bytes_ok(est)) {
            firc_js_error(err, path, "asset exceeds %u bytes", (unsigned)FIRC_D2_MAX_ASSET_BYTES);
            return FIRC_ERR_LIMIT;
        }
        uint8_t *buf = malloc(est);
        if (buf == NULL) {
            firc_js_error_kind(err, FIRC_STRATEGY_ERROR_OTHER, path, "%s",
                           firc_err_str(FIRC_ERR_NOMEM));
            return FIRC_ERR_NOMEM;
        }
        size_t decoded = 0;
        if (firc_base64_decode(rest, rl, buf, est, &decoded) != 0 || decoded != est) {
            free(buf);
            firc_js_error(err, path, "invalid base64 asset");
            return FIRC_ERR_INVAL;
        }
        size_t elen = firc_base64_encoded_len(decoded);
        char *canon = malloc(elen + 1u);
        if (canon == NULL) {
            free(buf);
            firc_js_error_kind(err, FIRC_STRATEGY_ERROR_OTHER, path, "%s",
                           firc_err_str(FIRC_ERR_NOMEM));
            return FIRC_ERR_NOMEM;
        }
        firc_base64_encode(buf, decoded, canon);
        bool same = strlen(canon) == rl && memcmp(canon, rest, rl) == 0;
        free(canon);
        if (!same) {
            free(buf);
            firc_js_error(err, path, "base64 asset is not canonical (padding or unused bits)");
            return FIRC_ERR_INVAL;
        }
        *out = buf;
        *out_len = decoded;
        return FIRC_OK;
    }
    firc_js_error(err, path, "asset must be self-contained base64: or hex: data; paths are not allowed");
    return FIRC_ERR_INVAL;
}

static firc_err_t parse_assets(const cJSON *obj, d2_asset_in_t **out_assets, size_t *out_count,
                               size_t *out_total, firc_strategy_error_t *err) {
    *out_assets = NULL;
    *out_count = 0;
    *out_total = 0;
    if (obj == NULL || !cJSON_IsObject(obj)) {
        firc_js_error(err, "assets", "must be an object");
        return FIRC_ERR_INVAL;
    }
    size_t capacity = 0;
    firc_err_t r = FIRC_OK;
    for (const cJSON *child = obj->child; child != NULL; child = child->next) {
        if (child->string == NULL || !asset_name_ok(child->string)) {
            firc_js_error(err, "assets", "invalid asset name");
            r = FIRC_ERR_INVAL;
            goto fail;
        }
        for (size_t i = 0; i < capacity; i++) {
            if (strcmp((*out_assets)[i].name, child->string) == 0) {
                firc_js_error(err, "assets", "duplicate asset \"%.32s\"", child->string);
                r = FIRC_ERR_INVAL;
                goto fail;
            }
        }
        if (!firc_d2_limits_assets_ok(capacity + 1u)) {
            firc_js_error(err, "assets", "more than %u assets", (unsigned)FIRC_D2_MAX_ASSETS);
            r = FIRC_ERR_LIMIT;
            goto fail;
        }
        char path[FIRC_STRATEGY_ERR_FIELD_MAX];
        path_asset_name(path, sizeof path, child->string);
        const char *value = NULL;
        r = firc_js_string(child, path, FIRC_STRATEGY_SERIALIZED_MAX_BYTES, false, &value, err);
        if (r != FIRC_OK) { goto fail; }
        uint8_t *data = NULL;
        size_t n = 0;
        r = decode_asset_value(value, path, &data, &n, err);
        if (r != FIRC_OK) { goto fail; }
        d2_asset_in_t *grown = realloc(*out_assets, (capacity + 1u) * sizeof(*grown));
        if (grown == NULL) {
            free(data);
            firc_js_error_kind(err, FIRC_STRATEGY_ERROR_OTHER, path, "%s",
                           firc_err_str(FIRC_ERR_NOMEM));
            r = FIRC_ERR_NOMEM;
            goto fail;
        }
        *out_assets = grown;
        d2_asset_in_t *a = &grown[capacity];
        memset(a, 0, sizeof *a);
        memcpy(a->name, child->string, strlen(child->string) + 1u);
        a->data = data;
        a->len = n;
        firc_sha256(data, n, a->sha256);
        *out_total += n;
        capacity++;
    }
    *out_count = capacity;
    return FIRC_OK;
fail:
    free_asset_inputs(*out_assets, capacity);
    *out_assets = NULL;
    return r;
}

static const d2_asset_in_t *find_asset(const d2_asset_in_t *assets, size_t n, const char *name) {
    for (size_t i = 0; i < n; i++) {
        if (strcmp(assets[i].name, name) == 0) { return &assets[i]; }
    }
    return NULL;
}

static firc_err_t builder_error(firc_strategy_error_t *err, const char *path, firc_err_t r) {
    if (r == FIRC_ERR_NOMEM) {
        firc_js_error_kind(err, FIRC_STRATEGY_ERROR_OTHER, path, "%s",
                           firc_err_str(FIRC_ERR_NOMEM));
    } else if (r == FIRC_ERR_LIMIT) {
        firc_js_error(err, path, "strategy resident resource limit exceeded");
    } else if (r != FIRC_OK) {
        firc_js_error(err, path, "invalid IR content");
    }
    return r;
}

static firc_err_t resolve_asset_ref(const char *name, const d2_asset_in_t *assets, size_t n_assets,
                                    firc_d2_ir_build_t *ir, int32_t *out_idx, const char *path,
                                    firc_strategy_error_t *err) {
    const d2_asset_in_t *a = find_asset(assets, n_assets, name);
    if (a == NULL) {
        firc_js_error(err, path, "unknown asset \"%.32s\"", name);
        return FIRC_ERR_INVAL;
    }
    uint32_t index = 0;
    firc_err_t r = firc_d2_ir_build_resolve_asset(ir, a->data, a->len, a->sha256, &index);
    if (r != FIRC_OK) { return builder_error(err, path, r); }
    *out_idx = (int32_t)index;
    return FIRC_OK;
}

static bool pos_less(const firc_d2_pos_t *a, const firc_d2_pos_t *b) {
    if (a->base != b->base) { return a->base < b->base; }
    return a->value < b->value;
}

static bool parse_uint_slice(const char *s, size_t n, uint32_t max, uint32_t *out) {
    if (n == 0 || n > 10) { return false; }
    if (s[0] == '0' && n != 1) { return false; }
    uint32_t v = 0;
    for (size_t i = 0; i < n; i++) {
        if (s[i] < '0' || s[i] > '9') { return false; }
        uint32_t d = (uint32_t)(s[i] - '0');
        if (d > max || v > (max - d) / 10u) { return false; }
        v = v * 10u + d;
    }
    *out = v;
    return true;
}

static bool parse_pos_token(const char *tok, size_t len, firc_d2_pos_t *out) {
    if (len == 0 || len > 64) { return false; }
    memset(out, 0, sizeof *out);
    if (tok[0] == '-' || (tok[0] >= '0' && tok[0] <= '9')) {
        bool neg = tok[0] == '-';
        size_t p = neg ? 1 : 0;
        if (p >= len) { return false; }
        if (tok[p] == '0') { return false; }
        uint32_t v = 0;
        if (!parse_uint_slice(tok + p, len - p, (uint32_t)FIRC_D2_MAX_POS_VALUE, &v) || v == 0) {
            return false;
        }
        out->base = FIRC_D2_POS_NUM;
        out->value = neg ? -(int32_t)v : (int32_t)v;
        return true;
    }
    static const struct {
        const char *name;
        uint8_t base;
    } bases[] = {
        {"endhost", FIRC_D2_POS_ENDHOST},
        {"midsld", FIRC_D2_POS_MIDSLD},
        {"sniext", FIRC_D2_POS_SNIEXT},
        {"extlen", FIRC_D2_POS_EXTLEN},
        {"host", FIRC_D2_POS_SNI},
        {"sni", FIRC_D2_POS_SNI}
    };
    for (size_t i = 0; i < sizeof bases / sizeof bases[0]; i++) {
        size_t bl = strlen(bases[i].name);
        if (len < bl || memcmp(tok, bases[i].name, bl) != 0) { continue; }
        int32_t delta = 0;
        if (len != bl) {
            if (len < bl + 2u || (tok[bl] != '+' && tok[bl] != '-')) { continue; }
            uint32_t v = 0;
            if (tok[bl + 1u] == '0') { return false; }
            if (!parse_uint_slice(tok + bl + 1u, len - bl - 1u, (uint32_t)FIRC_D2_MAX_POS_VALUE, &v) ||
                v == 0) {
                return false;
            }
            delta = tok[bl] == '-' ? -(int32_t)v : (int32_t)v;
        }
        out->base = bases[i].base;
        out->value = delta;
        return true;
    }
    return false;
}

static firc_err_t parse_positions(const char *spec, firc_d2_pos_t *out, uint8_t *count_out,
                                  const char *path, firc_strategy_error_t *err) {
    firc_d2_pos_t parsed[FIRC_D2_MAX_POS];
    memset(parsed, 0, sizeof parsed);
    size_t raw_count = 0;
    const char *p = spec;
    for (;;) {
        const char *comma = strchr(p, ',');
        size_t len = comma != NULL ? (size_t)(comma - p) : strlen(p);
        if (len == 0) {
            firc_js_error(err, path, "empty position token");
            return FIRC_ERR_INVAL;
        }
        if (!firc_d2_limits_positions_ok(raw_count + 1u)) {
            firc_js_error(err, path, "more than %u positions", (unsigned)FIRC_D2_MAX_POS);
            return FIRC_ERR_INVAL;
        }
        if (!parse_pos_token(p, len, &parsed[raw_count])) {
            firc_js_error(err, path, "invalid position token \"%.32s\"", p);
            return FIRC_ERR_INVAL;
        }
        raw_count++;
        if (comma == NULL) { break; }
        p = comma + 1;
        if (*p == '\0') {
            firc_js_error(err, path, "trailing comma in position list");
            return FIRC_ERR_INVAL;
        }
    }
    for (size_t i = 1; i < raw_count; i++) {
        firc_d2_pos_t key = parsed[i];
        size_t j = i;
        while (j > 0 && pos_less(&key, &parsed[j - 1])) {
            parsed[j] = parsed[j - 1];
            j--;
        }
        parsed[j] = key;
    }
    size_t unique = 0;
    for (size_t i = 0; i < raw_count; i++) {
        if (unique > 0 && parsed[unique - 1].base == parsed[i].base &&
            parsed[unique - 1].value == parsed[i].value) {
            continue;
        }
        parsed[unique++] = parsed[i];
    }
    memset(out, 0, sizeof(firc_d2_pos_t) * FIRC_D2_MAX_POS);
    for (size_t i = 0; i < unique && i < FIRC_D2_MAX_POS; i++) { out[i] = parsed[i]; }
    *count_out = (uint8_t)unique;
    return FIRC_OK;
}

static firc_err_t parse_ports(const cJSON *arr, firc_d2_port_range_t *out, uint16_t *count_out,
                              const char *path, firc_strategy_error_t *err) {
    if (!cJSON_IsArray(arr)) {
        firc_js_error(err, path, "must be an array of port ranges");
        return FIRC_ERR_INVAL;
    }
    int asz = cJSON_GetArraySize(arr);
    if (asz < 1 || !firc_d2_limits_ports_ok((size_t)asz)) {
        firc_js_error(err, path, "must contain 1..%u port ranges",
                      (unsigned)FIRC_D2_MAX_PORT_RANGES);
        return FIRC_ERR_INVAL;
    }
    firc_d2_port_range_t tmp[FIRC_D2_MAX_PORT_RANGES];
    int idx = 0;
    const cJSON *it;
    cJSON_ArrayForEach(it, arr) {
        char ipath[FIRC_STRATEGY_ERR_FIELD_MAX];
        path_index(ipath, sizeof ipath, path, (unsigned)idx);
        const char *spec = NULL;
        firc_err_t r = firc_js_string(it, ipath, D2_PORT_SPEC_MAX, false, &spec, err);
        if (r != FIRC_OK) { return r; }
        const char *dash = strchr(spec, '-');
        if (dash != NULL && strchr(dash + 1, '-') != NULL) {
            firc_js_error(err, ipath, "invalid port range");
            return FIRC_ERR_INVAL;
        }
        uint32_t first = 0, last = 0;
        if (dash == NULL) {
            if (!parse_uint_slice(spec, strlen(spec), 65535u, &first) || first < 1) {
                firc_js_error(err, ipath, "invalid port number");
                return FIRC_ERR_INVAL;
            }
            last = first;
        } else {
            size_t al = (size_t)(dash - spec);
            size_t bl = strlen(dash + 1);
            if (!parse_uint_slice(spec, al, 65535u, &first) || first < 1 ||
                !parse_uint_slice(dash + 1, bl, 65535u, &last) || last < first) {
                firc_js_error(err, ipath, "invalid port range");
                return FIRC_ERR_INVAL;
            }
        }
        tmp[idx].first = (uint16_t)first;
        tmp[idx].last = (uint16_t)last;
        idx++;
    }
    for (int i = 1; i < idx; i++) {
        firc_d2_port_range_t key = tmp[i];
        int j = i;
        while (j > 0 && (tmp[j - 1].first > key.first ||
                         (tmp[j - 1].first == key.first && tmp[j - 1].last > key.last))) {
            tmp[j] = tmp[j - 1];
            j--;
        }
        tmp[j] = key;
    }
    size_t merged = 0;
    for (int i = 0; i < idx; i++) {
        if (merged > 0 &&
            (uint32_t)tmp[i].first <= (uint32_t)tmp[merged - 1].last + 1u) {
            if (tmp[i].last > tmp[merged - 1].last) { tmp[merged - 1].last = tmp[i].last; }
        } else {
            tmp[merged++] = tmp[i];
        }
    }
    if (merged == 1 && tmp[0].first == 1 && tmp[0].last == 65535) {
        *count_out = 0;
        return FIRC_OK;
    }
    *count_out = (uint16_t)merged;
    for (size_t i = 0; i < merged && i < FIRC_D2_MAX_PORT_RANGES; i++) { out[i] = tmp[i]; }
    return FIRC_OK;
}

static firc_err_t parse_payload(const cJSON *arr, uint32_t *payload_mask, const char *path,
                                firc_strategy_error_t *err) {
    if (!cJSON_IsArray(arr)) {
        firc_js_error(err, path, "must be an array of payload filters");
        return FIRC_ERR_INVAL;
    }
    int asz = cJSON_GetArraySize(arr);
    if (asz < 1 || asz > 4) {
        firc_js_error(err, path, "must contain 1..4 payload filters");
        return FIRC_ERR_INVAL;
    }
    uint32_t mask = 0;
    int idx = 0;
    const cJSON *it;
    cJSON_ArrayForEach(it, arr) {
        char ipath[FIRC_STRATEGY_ERR_FIELD_MAX];
        path_index(ipath, sizeof ipath, path, (unsigned)idx);
        const char *value = NULL;
        firc_err_t r = firc_js_string(it, ipath, 24, false, &value, err);
        if (r != FIRC_OK) { return r; }
        uint32_t bit;
        if (strcmp(value, "all") == 0) {
            bit = FIRC_D2_PAYLOAD_ALL;
        } else if (strcmp(value, "tls_client_hello") == 0) {
            bit = FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO;
        } else if (strcmp(value, "http_req") == 0) {
            bit = FIRC_D2_PAYLOAD_HTTP_REQ;
        } else if (strcmp(value, "unknown") == 0) {
            bit = FIRC_D2_PAYLOAD_UNKNOWN;
        } else {
            firc_js_error(err, ipath, "unsupported payload filter \"%.24s\"", value);
            return FIRC_ERR_INVAL;
        }
        if ((mask & bit) != 0) {
            firc_js_error(err, ipath, "duplicate payload filter");
            return FIRC_ERR_INVAL;
        }
        mask |= bit;
        idx++;
    }
    if ((mask & FIRC_D2_PAYLOAD_ALL) != 0 && mask != FIRC_D2_PAYLOAD_ALL) {
        firc_js_error(err, path, "payload \"all\" cannot be combined with other filters");
        return FIRC_ERR_INVAL;
    }
    *payload_mask = mask;
    return FIRC_OK;
}

static int stage_kind_from_name(const char *name) {
    if (strcmp(name, "split") == 0) { return FIRC_D2_OP_SPLIT; }
    if (strcmp(name, "tlsrec") == 0) { return FIRC_D2_OP_TLSREC; }
    if (strcmp(name, "fake") == 0) { return FIRC_D2_OP_FAKE; }
    if (strcmp(name, "multisplit") == 0) { return FIRC_D2_OP_MULTISPLIT; }
    if (strcmp(name, "multidisorder") == 0) { return FIRC_D2_OP_MULTIDISORDER; }
    return 0;
}

static firc_err_t parse_stage(const cJSON *obj, unsigned si, unsigned stage_count, const char *path,
                              firc_d2_stage_t *s, firc_d2_ir_build_t *ir, const d2_asset_in_t *assets,
                              size_t n_assets, firc_strategy_error_t *err) {
    if (!cJSON_IsObject(obj)) {
        firc_js_error(err, path, "must be an object");
        return FIRC_ERR_INVAL;
    }
    const cJSON *kind_item = NULL;
    int kind_count = 0;
    for (const cJSON *ch = obj->child; ch != NULL; ch = ch->next) {
        if (ch->string != NULL && strcmp(ch->string, "kind") == 0) {
            kind_item = ch;
            kind_count++;
        }
    }
    if (kind_count == 0) {
        firc_js_error(err, path, "field \"kind\" is required");
        return FIRC_ERR_INVAL;
    }
    if (kind_count > 1) {
        firc_js_error(err, path, "duplicate field \"kind\"");
        return FIRC_ERR_INVAL;
    }
    char kpath[FIRC_STRATEGY_ERR_FIELD_MAX];
    join_path(kpath, sizeof kpath, path, "kind");
    const char *kind_name = NULL;
    firc_err_t r = firc_js_string(kind_item, kpath, 16, false, &kind_name, err);
    if (r != FIRC_OK) { return r; }
    int kind = stage_kind_from_name(kind_name);
    if (kind == 0) {
        firc_js_error(err, kpath, "unsupported operation \"%.32s\"", kind_name);
        return FIRC_ERR_INVAL;
    }
    static const char *const keys_fake[] = {"kind", "delay", "repeats", "tcp_seq", "tcp_ts",
                                             "tcp_md5", "blob"};
    static const char *const keys_split[] = {"kind", "delay", "pos"};
    static const char *const keys_tlsrec[] = {"kind", "pos"};
    static const char *const keys_multi[] = {"kind", "delay", "repeats", "tcp_seq", "tcp_ts",
                                              "tcp_md5", "blob", "nodrop", "seqovl", "seqovl_pattern",
                                              "pos"};
    const char *const *allowed;
    size_t n_allowed;
    if (kind == FIRC_D2_OP_FAKE) {
        allowed = keys_fake;
        n_allowed = sizeof keys_fake / sizeof keys_fake[0];
    } else if (kind == FIRC_D2_OP_SPLIT) {
        allowed = keys_split;
        n_allowed = sizeof keys_split / sizeof keys_split[0];
    } else if (kind == FIRC_D2_OP_TLSREC) {
        allowed = keys_tlsrec;
        n_allowed = sizeof keys_tlsrec / sizeof keys_tlsrec[0];
    } else {
        allowed = keys_multi;
        n_allowed = sizeof keys_multi / sizeof keys_multi[0];
    }
    r = firc_js_object_check(obj, allowed, n_allowed, NULL, path, err);
    if (r != FIRC_OK) { return r; }

    memset(s, 0, sizeof *s);
    firc_d2_pos_t positions[FIRC_D2_MAX_POS];
    memset(positions, 0, sizeof positions);
    uint8_t pos_count = 0;
    s->kind = (uint8_t)kind;
    s->repeats = (uint8_t)FIRC_D2_DEFAULT_REPEATS;
    s->blob_asset = -1;
    s->pattern_asset = -1;

    char fpath[FIRC_STRATEGY_ERR_FIELD_MAX];
    const cJSON *it = NULL;

    it = cJSON_GetObjectItemCaseSensitive(obj, "delay");
    if (it != NULL) {
        join_path(fpath, sizeof fpath, path, "delay");
        int64_t v = 0;
        r = firc_js_int(it, fpath, 0, (int64_t)FIRC_D2_MAX_DELAY_MS, &v, err);
        if (r != FIRC_OK) { return r; }
        s->delay_ms = (uint16_t)v;
    }
    it = cJSON_GetObjectItemCaseSensitive(obj, "repeats");
    if (it != NULL) {
        join_path(fpath, sizeof fpath, path, "repeats");
        int64_t v = 0;
        r = firc_js_int(it, fpath, 0, (int64_t)FIRC_D2_MAX_REPEATS, &v, err);
        if (r != FIRC_OK) { return r; }
        s->repeats = (uint8_t)(v == 0 ? 1 : v);
    }
    it = cJSON_GetObjectItemCaseSensitive(obj, "tcp_seq");
    if (it != NULL) {
        join_path(fpath, sizeof fpath, path, "tcp_seq");
        int64_t v = 0;
        r = firc_js_int(it, fpath, (int64_t)INT32_MIN, (int64_t)INT32_MAX, &v, err);
        if (r != FIRC_OK) { return r; }
        s->tcp_seq = (int32_t)v;
    }
    it = cJSON_GetObjectItemCaseSensitive(obj, "tcp_ts");
    if (it != NULL) {
        join_path(fpath, sizeof fpath, path, "tcp_ts");
        int64_t v = 0;
        r = firc_js_int(it, fpath, (int64_t)INT32_MIN, (int64_t)INT32_MAX, &v, err);
        if (r != FIRC_OK) { return r; }
        s->tcp_ts = (int32_t)v;
    }
    it = cJSON_GetObjectItemCaseSensitive(obj, "tcp_md5");
    if (it != NULL) {
        join_path(fpath, sizeof fpath, path, "tcp_md5");
        bool b = false;
        r = firc_js_bool(it, fpath, &b, err);
        if (r != FIRC_OK) { return r; }
        if (b) { s->flags |= FIRC_D2_STAGE_FLAG_TCP_MD5; }
    }
    it = cJSON_GetObjectItemCaseSensitive(obj, "nodrop");
    if (it != NULL) {
        join_path(fpath, sizeof fpath, path, "nodrop");
        bool b = false;
        r = firc_js_bool(it, fpath, &b, err);
        if (r != FIRC_OK) { return r; }
        if (b) { s->flags |= FIRC_D2_STAGE_FLAG_NODROP; }
    }
    it = cJSON_GetObjectItemCaseSensitive(obj, "seqovl");
    if (it != NULL) {
        join_path(fpath, sizeof fpath, path, "seqovl");
        int64_t v = 0;
        r = firc_js_int(it, fpath, 0, 65535, &v, err);
        if (r != FIRC_OK) { return r; }
        s->seqovl = (uint16_t)v;
    }
    it = cJSON_GetObjectItemCaseSensitive(obj, "blob");
    if (it == NULL && kind == FIRC_D2_OP_FAKE) {
        join_path(fpath, sizeof fpath, path, "blob");
        firc_js_error(err, fpath, "blob is required for fake");
        return FIRC_ERR_INVAL;
    }
    if (it != NULL) {
        join_path(fpath, sizeof fpath, path, "blob");
        const char *name = NULL;
        r = firc_js_string(it, fpath, FIRC_STRATEGY_ASSET_NAME_MAX, false, &name, err);
        if (r != FIRC_OK) { return r; }
        r = resolve_asset_ref(name, assets, n_assets, ir, &s->blob_asset, fpath, err);
        if (r != FIRC_OK) { return r; }
    }
    it = cJSON_GetObjectItemCaseSensitive(obj, "seqovl_pattern");
    if (it != NULL) {
        join_path(fpath, sizeof fpath, path, "seqovl_pattern");
        if (s->seqovl == 0) {
            firc_js_error(err, fpath, "seqovl_pattern requires seqovl");
            return FIRC_ERR_INVAL;
        }
        const char *name = NULL;
        r = firc_js_string(it, fpath, FIRC_STRATEGY_ASSET_NAME_MAX, false, &name, err);
        if (r != FIRC_OK) { return r; }
        r = resolve_asset_ref(name, assets, n_assets, ir, &s->pattern_asset, fpath, err);
        if (r != FIRC_OK) { return r; }
    }
    it = cJSON_GetObjectItemCaseSensitive(obj, "pos");
    if (it == NULL && kind != FIRC_D2_OP_FAKE) {
        join_path(fpath, sizeof fpath, path, "pos");
        firc_js_error(err, fpath, "pos is required for this operation");
        return FIRC_ERR_INVAL;
    }
    if (it != NULL) {
        join_path(fpath, sizeof fpath, path, "pos");
        const char *pos = NULL;
        r = firc_js_string(it, fpath, D2_POS_SPEC_MAX, false, &pos, err);
        if (r != FIRC_OK) { return r; }
        r = parse_positions(pos, positions, &pos_count, fpath, err);
        if (r != FIRC_OK) { return r; }
    }
    s->pos_count = pos_count;
    if (kind == FIRC_D2_OP_TLSREC && si != 0) {
        firc_js_error(err, path, "tlsrec must be the first stage");
        return FIRC_ERR_INVAL;
    }
    if (kind == FIRC_D2_OP_SPLIT && si + 1u != stage_count) {
        firc_js_error(err, path, "split must be the last stage");
        return FIRC_ERR_INVAL;
    }
    r = firc_d2_ir_build_add_positions(ir, positions, pos_count, &s->pos_first);
    if (r != FIRC_OK) { return builder_error(err, path, r); }
    return FIRC_OK;
}

static firc_err_t parse_profile(const cJSON *obj, unsigned pi, firc_d2_ir_build_t *ir,
                                const d2_asset_in_t *assets, size_t n_assets,
                                firc_strategy_error_t *err) {
    char path[FIRC_STRATEGY_ERR_FIELD_MAX];
    path_field_index(path, sizeof path, "definition", "profiles", pi);
    static const char *const keys[] = {"network", "ports", "payload", "stages"};
    firc_err_t r = firc_js_object_check(obj, keys, sizeof keys / sizeof keys[0], NULL, path, err);
    if (r != FIRC_OK) { return r; }
    firc_d2_profile_t prof;
    memset(&prof, 0, sizeof prof);
    prof.network = FIRC_D2_NET_TCP;
    prof.payload_mask = FIRC_D2_PAYLOAD_ALL;
    char fpath[FIRC_STRATEGY_ERR_FIELD_MAX];
    join_path(fpath, sizeof fpath, path, "network");
    const char *network = NULL;
    const cJSON *net_item = cJSON_GetObjectItemCaseSensitive(obj, "network");
    r = firc_js_string(net_item, fpath, 16, false, &network, err);
    if (r != FIRC_OK) { return r; }
    if (strcmp(network, "tcp") != 0) {
        firc_js_error(err, fpath, "unsupported network \"%.16s\" (v1 supports tcp)", network);
        return FIRC_ERR_INVAL;
    }
    firc_d2_port_range_t ports[FIRC_D2_MAX_PORT_RANGES];
    memset(ports, 0, sizeof ports);
    uint16_t port_count = 0;
    const cJSON *ports_item = cJSON_GetObjectItemCaseSensitive(obj, "ports");
    if (ports_item != NULL) {
        join_path(fpath, sizeof fpath, path, "ports");
        r = parse_ports(ports_item, ports, &port_count, fpath, err);
        if (r != FIRC_OK) { return r; }
    }
    uint32_t port_first = 0;
    r = firc_d2_ir_build_add_ports(ir, ports, port_count, &port_first);
    if (r != FIRC_OK) { return builder_error(err, path, r); }
    prof.port_range_count = port_count;
    prof.port_first = port_first;
    const cJSON *payload = cJSON_GetObjectItemCaseSensitive(obj, "payload");
    if (payload != NULL) {
        join_path(fpath, sizeof fpath, path, "payload");
        r = parse_payload(payload, &prof.payload_mask, fpath, err);
        if (r != FIRC_OK) { return r; }
    }
    join_path(fpath, sizeof fpath, path, "stages");
    const cJSON *stages = cJSON_GetObjectItemCaseSensitive(obj, "stages");
    if (!cJSON_IsArray(stages)) {
        firc_js_error(err, fpath, "is required and must be an array");
        return FIRC_ERR_INVAL;
    }
    int nstages = cJSON_GetArraySize(stages);
    if (!firc_d2_limits_stages_ok((size_t)nstages)) {
        firc_js_error(err, fpath, "must contain 1..%u stages", (unsigned)FIRC_D2_MAX_STAGES);
        return FIRC_ERR_INVAL;
    }
    prof.stage_count = (uint8_t)nstages;
    prof.stage_first = ir->stage_count;
    const cJSON *stage;
    unsigned si = 0;
    cJSON_ArrayForEach(stage, stages) {
        char spath[FIRC_STRATEGY_ERR_FIELD_MAX];
        path_field_index(spath, sizeof spath, path, "stages", si);
        firc_d2_stage_t parsed_stage;
        memset(&parsed_stage, 0, sizeof parsed_stage);
        r = parse_stage(stage, si, (unsigned)nstages, spath, &parsed_stage, ir, assets, n_assets,
                        err);
        if (r != FIRC_OK) { return r; }
        r = firc_d2_ir_build_add_stage(ir, &parsed_stage);
        if (r != FIRC_OK) { return builder_error(err, spath, r); }
        si++;
    }
    r = firc_d2_ir_build_add_profile(ir, &prof);
    if (r != FIRC_OK) { return builder_error(err, path, r); }
    return FIRC_OK;
}

static firc_err_t parse_definition(const cJSON *obj, firc_d2_ir_build_t *ir,
                                   const d2_asset_in_t *assets, size_t n_assets,
                                   firc_strategy_error_t *err) {
    static const char *const keys[] = {"schema", "profiles"};
    firc_err_t r = firc_js_object_check(obj, keys, sizeof keys / sizeof keys[0], NULL, "definition", err);
    if (r != FIRC_OK) { return r; }
    const cJSON *schema_item = cJSON_GetObjectItemCaseSensitive(obj, "schema");
    const char *schema = NULL;
    r = firc_js_string(schema_item, "definition.schema", 32, false, &schema, err);
    if (r != FIRC_OK) { return r; }
    if (strcmp(schema, FIRC_D2_SCHEMA) != 0) {
        firc_js_error(err, "definition.schema", "must be \"%s\"", FIRC_D2_SCHEMA);
        return FIRC_ERR_INVAL;
    }
    const cJSON *profiles = cJSON_GetObjectItemCaseSensitive(obj, "profiles");
    if (!cJSON_IsArray(profiles)) {
        firc_js_error(err, "definition.profiles", "is required and must be an array");
        return FIRC_ERR_INVAL;
    }
    int nprofiles = cJSON_GetArraySize(profiles);
    if (!firc_d2_limits_profiles_ok((size_t)nprofiles)) {
        firc_js_error(err, "definition.profiles", "must contain 1..%u profiles",
                      (unsigned)FIRC_D2_MAX_PROFILES);
        return FIRC_ERR_INVAL;
    }
    const cJSON *profile;
    unsigned pi = 0;
    cJSON_ArrayForEach(profile, profiles) {
        r = parse_profile(profile, pi, ir, assets, n_assets, err);
        if (r != FIRC_OK) { return r; }
        pi++;
    }
    ir->protocols = FIRC_PROTO_TCP;
    return FIRC_OK;
}

static firc_err_t parse_metadata(const cJSON *obj, char **name_out, char **desc_out,
                                 size_t *n_tags_out, char ***tags_out, firc_strategy_error_t *err) {
    static const char *const keys[] = {"name", "description", "tags"};
    uint32_t seen = 0;
    firc_err_t r = firc_js_object_check(obj, keys, sizeof keys / sizeof keys[0], &seen, "metadata", err);
    if (r != FIRC_OK) { return r; }
    if (!(seen & 1u)) {
        firc_js_error(err, "metadata.name", "is required");
        return FIRC_ERR_INVAL;
    }
    const char *name = NULL;
    r = firc_js_string(cJSON_GetObjectItemCaseSensitive(obj, "name"), "metadata.name",
                       FIRC_STRATEGY_NAME_MAX, false, &name, err);
    if (r != FIRC_OK) { return r; }
    const char *desc = "";
    const cJSON *desc_item = cJSON_GetObjectItemCaseSensitive(obj, "description");
    if (desc_item != NULL) {
        r = firc_js_string(desc_item, "metadata.description", FIRC_STRATEGY_DESCRIPTION_MAX, true, &desc,
                           err);
        if (r != FIRC_OK) { return r; }
    }
    char **tags = NULL;
    size_t n_tags = 0;
    const cJSON *tags_item = cJSON_GetObjectItemCaseSensitive(obj, "tags");
    if (tags_item != NULL) {
        if (!cJSON_IsArray(tags_item)) {
            firc_js_error(err, "metadata.tags", "must be an array of strings");
            return FIRC_ERR_INVAL;
        }
        int asz = cJSON_GetArraySize(tags_item);
        if (!firc_d2_limits_tags_ok((size_t)asz)) {
            firc_js_error(err, "metadata.tags", "more than %u tags", (unsigned)FIRC_STRATEGY_TAGS_MAX);
            return FIRC_ERR_INVAL;
        }
        if (asz > 0) {
            tags = calloc((size_t)asz, sizeof(char *));
            if (tags == NULL) {
                firc_js_error_kind(err, FIRC_STRATEGY_ERROR_OTHER, "metadata.tags", "%s",
                                   firc_err_str(FIRC_ERR_NOMEM));
                return FIRC_ERR_NOMEM;
            }
        }
        int idx = 0;
        const cJSON *it;
        cJSON_ArrayForEach(it, tags_item) {
            char ipath[FIRC_STRATEGY_ERR_FIELD_MAX];
            path_field_index(ipath, sizeof ipath, "metadata", "tags", (unsigned)idx);
            const char *tag = NULL;
            r = firc_js_string(it, ipath, FIRC_STRATEGY_TAG_MAX, false, &tag, err);
            if (r != FIRC_OK) {
                free_tags(tags, n_tags);
                return r;
            }
            for (size_t j = 0; j < n_tags; j++) {
                if (strcmp(tags[j], tag) == 0) {
                    firc_js_error(err, ipath, "duplicate tag \"%.32s\"", tag);
                    free_tags(tags, n_tags);
                    return FIRC_ERR_INVAL;
                }
            }
            if (tags == NULL || n_tags >= (size_t)asz) {
                firc_js_error(err, ipath, "invalid tag array");
                free_tags(tags, n_tags);
                return FIRC_ERR_INVAL;
            }
            tags[n_tags] = firc_strategy_dup_text(tag);
            if (tags[n_tags] == NULL) {
                firc_js_error_kind(err, FIRC_STRATEGY_ERROR_OTHER, ipath, "%s",
                                   firc_err_str(FIRC_ERR_NOMEM));
                free_tags(tags, n_tags);
                return FIRC_ERR_NOMEM;
            }
            n_tags++;
            idx++;
        }
    }
    *name_out = firc_strategy_dup_text(name);
    *desc_out = firc_strategy_dup_text(desc);
    if (*name_out == NULL || *desc_out == NULL) {
        free(*name_out);
        free(*desc_out);
        free_tags(tags, n_tags);
        *name_out = NULL;
        *desc_out = NULL;
        firc_js_error_kind(err, FIRC_STRATEGY_ERROR_OTHER, "metadata", "%s",
                           firc_err_str(FIRC_ERR_NOMEM));
        return FIRC_ERR_NOMEM;
    }
    if (!firc_strategy_metadata_valid(*name_out, *desc_out, (char *const *)tags, n_tags)) {
        free(*name_out);
        free(*desc_out);
        free_tags(tags, n_tags);
        *name_out = NULL;
        *desc_out = NULL;
        firc_js_error(err, "metadata", "invalid metadata");
        return FIRC_ERR_INVAL;
    }
    *n_tags_out = n_tags;
    *tags_out = tags;
    return FIRC_OK;
}

static void format_id(char out[FIRC_STRATEGY_ID_BUF], const char *prefix, const uint8_t digest[32]) {
    static const char hex[] = "0123456789abcdef";
    memcpy(out, prefix, 3);
    for (unsigned i = 0; i < 32; i++) {
        out[3 + i * 2u] = hex[digest[i] >> 4];
        out[4 + i * 2u] = hex[digest[i] & 0x0fu];
    }
    out[FIRC_STRATEGY_ID_LEN] = '\0';
}

firc_err_t firc_d2_strategy_compile(const char *body, size_t len, firc_d2_strategy_t **out,
                                    firc_strategy_error_t *err) {
    firc_strategy_error_clear(err);
    if (out == NULL) {
        firc_strategy_error_set(err, FIRC_STRATEGY_ERROR_OTHER, "document",
                                "compile output is null");
        return FIRC_ERR_INVAL;
    }
    *out = NULL;
    firc_js_doc_t doc = {0};
    firc_d2_ir_build_t build;
    firc_d2_ir_build_init(&build);
    char *name = NULL, *description = NULL;
    size_t n_tags = 0;
    char **tags = NULL;
    d2_asset_in_t *assets = NULL;
    size_t n_assets = 0;
    uint8_t *canonical = NULL;
    firc_d2_ir_t *ir = NULL;
    firc_d2_strategy_t *strategy = NULL;
    firc_err_t r = firc_js_parse(body, len, &doc, err);
    if (r != FIRC_OK) { goto fail; }
    static const char *const top_keys[] = {"format", "engine", "metadata", "assets", "definition"};
    uint32_t seen = 0;
    r = firc_js_object_check(doc.root, top_keys, sizeof top_keys / sizeof top_keys[0], &seen,
                             "document", err);
    if (r != FIRC_OK) { goto fail; }
    for (size_t i = 0; i < sizeof top_keys / sizeof top_keys[0]; i++) {
        if ((seen & ((uint32_t)1u << i)) == 0) {
            firc_js_error(err, top_keys[i], "is required");
            r = FIRC_ERR_INVAL;
            goto fail;
        }
    }
    const char *format = NULL, *engine = NULL;
    r = firc_js_string(cJSON_GetObjectItemCaseSensitive(doc.root, "format"), "format", 64, false,
                       &format, err);
    if (r != FIRC_OK) { goto fail; }
    if (strcmp(format, FIRC_STRATEGY_FORMAT) != 0) {
        firc_js_error(err, "format", "must be \"%s\"", FIRC_STRATEGY_FORMAT);
        r = FIRC_ERR_INVAL;
        goto fail;
    }
    r = firc_js_string(cJSON_GetObjectItemCaseSensitive(doc.root, "engine"), "engine", 64, false,
                       &engine, err);
    if (r != FIRC_OK) { goto fail; }
    if (strcmp(engine, FIRC_STRATEGY_ENGINE_DESYNC2) != 0) {
        firc_js_error(err, "engine", "must be \"%s\"", FIRC_STRATEGY_ENGINE_DESYNC2);
        r = FIRC_ERR_INVAL;
        goto fail;
    }
    r = parse_metadata(cJSON_GetObjectItemCaseSensitive(doc.root, "metadata"), &name, &description,
                       &n_tags, &tags, err);
    if (r != FIRC_OK) { goto fail; }
    size_t meta_bytes = firc_d2_metadata_alloc_bytes(name, description, tags, n_tags);
    if (!firc_strategy_limits_strategy_resident_ok(
            firc_d2_strategy_accounted_bytes(meta_bytes, 0u, 0u))) {
        firc_js_error(err, "metadata", "strategy resident accounting exceeds %zu bytes",
                      FIRC_D2_STRATEGY_RESIDENT_MAX_BYTES);
        r = FIRC_ERR_LIMIT;
        goto fail;
    }
    size_t total_assets = 0;
    r = parse_assets(cJSON_GetObjectItemCaseSensitive(doc.root, "assets"), &assets, &n_assets,
                     &total_assets, err);
    if (r != FIRC_OK) { goto fail; }
    (void)total_assets;
    r = parse_definition(cJSON_GetObjectItemCaseSensitive(doc.root, "definition"), &build, assets,
                         n_assets, err);
    free_asset_inputs(assets, n_assets);
    assets = NULL;
    n_assets = 0;
    if (r != FIRC_OK) { goto fail; }
    r = firc_d2_ir_build_finish(&build, &ir);
    firc_d2_ir_build_free(&build);
    if (r != FIRC_OK) {
        if (r == FIRC_ERR_NOMEM) {
            firc_js_error_kind(err, FIRC_STRATEGY_ERROR_OTHER, "strategy", "%s",
                               firc_err_str(FIRC_ERR_NOMEM));
        } else {
            firc_js_error(err, "strategy", "strategy resident allocation exceeds %zu bytes",
                          FIRC_D2_STRATEGY_RESIDENT_MAX_BYTES);
        }
        goto fail;
    }
    uint8_t digest[32];
    size_t canonical_len = 0;
    /* Zero-allocation validation + digest/length preflight before allocating
     * canonical bytes or the strategy object. */
    r = firc_d2_ir_canonicalize(ir, digest, NULL, &canonical_len);
    if (r != FIRC_OK) {
        if (err != NULL && err->field[0] == '\0') {
            firc_js_error_kind(err,
                               r == FIRC_ERR_NOMEM ? FIRC_STRATEGY_ERROR_OTHER
                                                   : FIRC_STRATEGY_ERROR_DOC_LIMIT,
                               "definition", "%s",
                               r == FIRC_ERR_NOMEM ? "out of memory"
                                                   : "invalid strategy definition");
        }
        goto fail;
    }
    if (canonical_len == 0 || !firc_d2_limits_canonical_bytes_ok(canonical_len) ||
        !firc_strategy_limits_serialized_ok(canonical_len)) {
        firc_js_error(err, "strategy", "canonical definition exceeds serialized limit");
        r = FIRC_ERR_LIMIT;
        goto fail;
    }
    size_t predicted = firc_d2_strategy_accounted_bytes(meta_bytes, canonical_len,
                                                        firc_d2_ir_resident_bytes(ir));
    if (!firc_strategy_limits_strategy_resident_ok(predicted)) {
        firc_js_error(err, "strategy", "resident allocation %zu exceeds %zu bytes", predicted,
                      FIRC_D2_STRATEGY_RESIDENT_MAX_BYTES);
        r = FIRC_ERR_LIMIT;
        goto fail;
    }
    memcpy(ir->id_digest, digest, sizeof ir->id_digest);
    char why[96] = "";
    r = firc_d2_ir_validate(ir, why, sizeof why);
    if (r != FIRC_OK) {
        firc_js_error(err, "definition", "IR validation failed: %s", why);
        goto fail;
    }
    r = firc_d2_ir_canonicalize(ir, digest, &canonical, &canonical_len);
    if (r != FIRC_OK || canonical == NULL) {
        free(canonical);
        canonical = NULL;
        firc_js_error_kind(err,
                           r == FIRC_ERR_NOMEM ? FIRC_STRATEGY_ERROR_OTHER
                                               : FIRC_STRATEGY_ERROR_DOC_LIMIT,
                           "definition", "%s",
                           r == FIRC_ERR_NOMEM ? "out of memory"
                                               : "invalid strategy definition");
        goto fail;
    }
    strategy = calloc(1, sizeof *strategy);
    if (strategy == NULL) {
        firc_js_error_kind(err, FIRC_STRATEGY_ERROR_OTHER, "document", "%s",
                           firc_err_str(FIRC_ERR_NOMEM));
        r = FIRC_ERR_NOMEM;
        goto fail;
    }
    format_id(strategy->id, FIRC_STRATEGY_ID_PREFIX_D2, digest);
    memcpy(strategy->id_digest, digest, sizeof strategy->id_digest);
    strategy->protocols = ir->protocols;
    strategy->name = name;
    name = NULL;
    strategy->description = description;
    description = NULL;
    strategy->n_tags = n_tags;
    strategy->tags = tags;
    tags = NULL;
    n_tags = 0;
    strategy->canonical = canonical;
    canonical = NULL;
    strategy->canonical_len = canonical_len;
    strategy->ir = ir;
    ir = NULL;
    size_t resident = firc_d2_strategy_resident_bytes(strategy);
    if (!firc_strategy_limits_strategy_resident_ok(resident)) {
        firc_js_error(err, "strategy", "resident allocation %zu exceeds %zu bytes", resident,
                      FIRC_D2_STRATEGY_RESIDENT_MAX_BYTES);
        r = FIRC_ERR_LIMIT;
        goto fail;
    }
    firc_js_free(&doc);
    firc_d2_ir_build_free(&build);
    *out = strategy;
    return FIRC_OK;
fail:
    firc_js_free(&doc);
    firc_d2_ir_build_free(&build);
    free_asset_inputs(assets, n_assets);
    free(name);
    free(description);
    free_tags(tags, n_tags);
    free(canonical);
    firc_d2_ir_free(ir);
    firc_d2_strategy_free(strategy);
    return r;
}

firc_err_t firc_d2_strategy_verify(const firc_d2_strategy_t *strategy, char *why, size_t why_cap) {
    if (strategy == NULL) {
        why_copy(why, why_cap, "strategy is null");
        return FIRC_ERR_INVAL;
    }
    char local_why[128] = "";
    char *why_buf = why != NULL && why_cap > 0 ? why : local_why;
    size_t why_len = why != NULL && why_cap > 0 ? why_cap : sizeof local_why;

    if (!firc_strategy_metadata_valid(strategy->name, strategy->description,
                                      (char *const *)strategy->tags, strategy->n_tags)) {
        why_copy(why_buf, why_len, "metadata is invalid");
        return FIRC_ERR_PROTO;
    }
    if (strategy->ir == NULL) {
        why_copy(why_buf, why_len, "IR is missing");
        return FIRC_ERR_PROTO;
    }
    char want_id[FIRC_STRATEGY_ID_BUF];
    format_id(want_id, FIRC_STRATEGY_ID_PREFIX_D2, strategy->id_digest);
    if (memcmp(want_id, strategy->id, sizeof want_id) != 0) {
        why_copy(why_buf, why_len, "id string does not match digest");
        return FIRC_ERR_PROTO;
    }
    if (strategy->protocols != strategy->ir->protocols) {
        why_copy(why_buf, why_len, "protocol mask does not match IR");
        return FIRC_ERR_PROTO;
    }
    if (strategy->canonical == NULL || strategy->canonical_len == 0 ||
        !firc_d2_limits_canonical_bytes_ok(strategy->canonical_len)) {
        why_copy(why_buf, why_len, "canonical bytes do not match IR");
        return FIRC_ERR_PROTO;
    }
    uint8_t digest[32];
    firc_err_t r = firc_d2_ir_canonical_check(strategy->ir, strategy->canonical,
                                              strategy->canonical_len, digest);
    if (r != FIRC_OK) {
        if (r == FIRC_ERR_PROTO) {
            why_copy(why_buf, why_len, "canonical bytes do not match IR");
        } else if (r == FIRC_ERR_NOMEM) {
            why_copy(why_buf, why_len, "out of memory");
        } else {
            why_copy(why_buf, why_len, "IR does not validate");
        }
        return r == FIRC_ERR_NOMEM ? FIRC_ERR_NOMEM : FIRC_ERR_PROTO;
    }
    if (memcmp(digest, strategy->id_digest, sizeof digest) != 0 ||
        memcmp(digest, strategy->ir->id_digest, sizeof digest) != 0) {
        why_copy(why_buf, why_len, "canonical digest does not match id");
        return FIRC_ERR_PROTO;
    }
    size_t resident = firc_d2_strategy_resident_bytes(strategy);
    if (!firc_strategy_limits_strategy_resident_ok(resident)) {
        why_copy(why_buf, why_len, "strategy exceeds resident limit");
        return FIRC_ERR_PROTO;
    }
    return FIRC_OK;
}

size_t firc_d2_strategy_resident_bytes(const firc_d2_strategy_t *strategy) {
    if (strategy == NULL) { return 0; }
    size_t metadata = firc_d2_metadata_alloc_bytes(strategy->name, strategy->description,
                                                   strategy->tags, strategy->n_tags);
    size_t canonical = strategy->canonical != NULL ? strategy->canonical_len : 0u;
    return firc_d2_strategy_accounted_bytes(metadata, canonical,
                                            firc_d2_ir_resident_bytes(strategy->ir));
}

void firc_d2_strategy_free(firc_d2_strategy_t *strategy) {
    if (strategy == NULL) { return; }
    free(strategy->name);
    free(strategy->description);
    free_tags(strategy->tags, strategy->n_tags);
    free(strategy->canonical);
    firc_d2_ir_free(strategy->ir);
    free(strategy);
}
