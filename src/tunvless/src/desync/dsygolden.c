#include "dsygolden.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct row {
    uint8_t family;
    const char *stage0;
    const char *stage1;
    const char *init;
};

static const struct row rows[DSY_BUILTIN_N] = {
    {1, "--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000:repeats=1", "--lua-desync=multisplit:pos=1,midsld", NULL},
    {1, "--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000:repeats=1", "--lua-desync=multisplit:pos=1,midsld,1220", NULL},
    {1, "--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000:repeats=1", "--lua-desync=multisplit:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1", NULL},
    {1, "--lua-desync=fake:blob=public_tls_pattern:tcp_ts=-1000:repeats=1", "--lua-desync=multisplit:pos=1,midsld", "public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=dl.google.com'),'experimental TLS SNI failed')"},
    {1, "--lua-desync=fake:blob=public_tls_pattern:tcp_ts=-1000:repeats=1", "--lua-desync=multisplit:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1", "public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=dl.google.com'),'experimental TLS SNI failed')"},
    {1, "--lua-desync=fake:blob=public_tls_pattern:tcp_seq=1000000:repeats=1", "--lua-desync=multisplit:pos=1,midsld", "public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=dl.google.com'),'experimental TLS SNI failed')"},
    {1, "--lua-desync=fake:blob=public_tls_pattern:tcp_ts=-1000:repeats=1", "--lua-desync=multisplit:pos=1,midsld", "public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=open.spotify.com'),'experimental TLS SNI failed')"},
    {1, "--lua-desync=fake:blob=public_tls_pattern:tcp_ts=-1000:repeats=1", "--lua-desync=multisplit:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1", "public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=open.spotify.com'),'experimental TLS SNI failed')"},
    {1, "--lua-desync=fake:blob=public_tls_pattern:tcp_seq=1000000:repeats=1", "--lua-desync=multisplit:pos=1,midsld", "public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=open.spotify.com'),'experimental TLS SNI failed')"},
    {1, "--lua-desync=fake:blob=public_tls_pattern:tcp_seq=1000000:repeats=1", "--lua-desync=multisplit:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1", "public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=open.spotify.com'),'experimental TLS SNI failed')"},
    {1, "--lua-desync=fake:blob=public_tls_pattern:tcp_seq=1000000:repeats=1", "--lua-desync=multisplit:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1", "public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=dl.google.com'),'experimental TLS SNI failed')"},
    {1, "--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000:tcp_seq=1000000:repeats=1", "--lua-desync=multisplit:pos=1,midsld", NULL},
    {1, "--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000:tcp_seq=1000000:repeats=1", "--lua-desync=multisplit:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1", NULL},
    {2, "--lua-desync=multisplit:blob=fake_default_tls:tcp_ts=-1000:pos=2:nodrop:repeats=1", "--lua-desync=multisplit:pos=1,midsld", NULL},
    {2, "--lua-desync=multisplit:blob=fake_default_tls:tcp_ts=-1000:pos=2:nodrop:repeats=1", "--lua-desync=multisplit:pos=1,midsld,1220", NULL},
    {2, "--lua-desync=multisplit:blob=fake_default_tls:tcp_ts=-1000:pos=2:nodrop:repeats=1", "--lua-desync=multisplit:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1", NULL},
    {2, "--lua-desync=multisplit:blob=public_tls_pattern:tcp_ts=-1000:pos=2:nodrop:repeats=1", "--lua-desync=multisplit:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1", "public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=dl.google.com'),'experimental TLS SNI failed')"},
    {2, "--lua-desync=multisplit:blob=public_tls_pattern:tcp_ts=-1000:pos=2:nodrop:repeats=1", "--lua-desync=multisplit:pos=1,midsld", "public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=open.spotify.com'),'experimental TLS SNI failed')"},
    {2, "--lua-desync=multisplit:blob=public_tls_pattern:tcp_ts=-1000:pos=2:nodrop:repeats=1", "--lua-desync=multisplit:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1", "public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=open.spotify.com'),'experimental TLS SNI failed')"},
    {2, "--lua-desync=multisplit:blob=public_tls_pattern:tcp_ts=-1000:pos=2:nodrop:repeats=1", "--lua-desync=multisplit:pos=1,midsld", "public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=dl.google.com'),'experimental TLS SNI failed')"},
    {3, "--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000:repeats=1", "--lua-desync=multidisorder:pos=2,midsld:seqovl=1", NULL},
    {4, "--lua-desync=hostfakesplit:host=google.com:tcp_ts=-1000:repeats=1", NULL, NULL},
    {4, "--lua-desync=hostfakesplit:host=google.com:tcp_md5:repeats=1", NULL, NULL},
    {4, "--lua-desync=hostfakesplit:host=4pda.to:tcp_ts=-1000:repeats=1", NULL, NULL},
    {4, "--lua-desync=hostfakesplit:host=vk.com:tcp_ts=-1000:repeats=1", NULL, NULL},
    {4, "--lua-desync=hostfakesplit:host=vk.com:tcp_md5:repeats=1", NULL, NULL},
    {4, "--lua-desync=hostfakesplit:host=w3.org:tcp_md5:repeats=1", NULL, NULL},
    {4, "--lua-desync=hostfakesplit:host=icloud.com:tcp_ts=-1000:repeats=1", NULL, NULL},
    {4, "--lua-desync=hostfakesplit:host=yandex.ru:tcp_ts=-1000:repeats=1", NULL, NULL},
    {4, "--lua-desync=hostfakesplit:host=yandex.ru:tcp_md5:repeats=1", NULL, NULL},
    {4, "--lua-desync=hostfakesplit:host=w3.org:tcp_ts=-1000:repeats=1", NULL, NULL},
    {4, "--lua-desync=hostfakesplit:host=icloud.com:tcp_md5:repeats=1", NULL, NULL},
    {5, "--lua-desync=fake:blob=reasm_data:tls_mod=sni=google.com:tcp_ts=-1000:repeats=1", "--lua-desync=multisplit:pos=1,midsld", NULL},
    {5, "--lua-desync=fake:blob=reasm_data:tls_mod=sni=google.com:tcp_ts=-1000:repeats=1", "--lua-desync=multisplit:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1", NULL},
    {5, "--lua-desync=fake:blob=reasm_data:tls_mod=sni=4pda.to:tcp_ts=-1000:repeats=1", "--lua-desync=multisplit:pos=1,midsld", NULL},
    {5, "--lua-desync=fake:blob=reasm_data:tls_mod=sni=4pda.to:tcp_ts=-1000:repeats=1", "--lua-desync=multisplit:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1", NULL},
    {5, "--lua-desync=fake:blob=reasm_data:tls_mod=sni=vk.com:tcp_ts=-1000:repeats=1", "--lua-desync=multisplit:pos=1,midsld", NULL},
    {5, "--lua-desync=fake:blob=reasm_data:tls_mod=sni=vk.com:tcp_ts=-1000:repeats=1", "--lua-desync=multisplit:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1", NULL},
    {5, "--lua-desync=fake:blob=reasm_data:tls_mod=sni=w3.org:tcp_ts=-1000:repeats=1", "--lua-desync=multisplit:pos=1,midsld", NULL},
    {5, "--lua-desync=fake:blob=reasm_data:tls_mod=sni=w3.org:tcp_ts=-1000:repeats=1", "--lua-desync=multisplit:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1", NULL},
    {5, "--lua-desync=fake:blob=reasm_data:tls_mod=sni=yandex.ru:tcp_ts=-1000:repeats=1", "--lua-desync=multisplit:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1", NULL},
    {5, "--lua-desync=fake:blob=reasm_data:tls_mod=sni=www.microsoft.com:tcp_ts=-1000:repeats=1", "--lua-desync=multisplit:pos=1,midsld", NULL},
    {5, "--lua-desync=fake:blob=reasm_data:tls_mod=sni=yandex.ru:tcp_ts=-1000:repeats=1", "--lua-desync=multisplit:pos=1,midsld", NULL},
    {5, "--lua-desync=fake:blob=reasm_data:tls_mod=sni=icloud.com:tcp_ts=-1000:repeats=1", "--lua-desync=multisplit:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1", NULL},
    {5, "--lua-desync=fake:blob=reasm_data:tls_mod=sni=www.microsoft.com:tcp_ts=-1000:repeats=1", "--lua-desync=multisplit:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1", NULL},
    {6, "--lua-desync=fake:blob=public_tls_pattern:tcp_ts=-1000:repeats=1", "--lua-desync=multisplit:pos=1,midsld", "public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=max.ru'),'experimental TLS SNI failed')"},
    {7, "--lua-desync=multisplit:blob=public_tls_pattern:tcp_seq=1000000:pos=2:nodrop:repeats=1", "--lua-desync=multisplit:pos=1,midsld", "public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=dl.google.com'),'experimental TLS SNI failed')"},
    {9, "--lua-desync=hostfakesplit:host=9e1ca.test:tcp_ts=-1000:repeats=1", NULL, NULL},
    {10, "--lua-desync=fake:blob=reasm_data:tls_mod=sni=9e1ca.test:tcp_ts=-1000:repeats=1", "--lua-desync=multisplit:pos=1,midsld", NULL},
    {6, "--lua-desync=fake:blob=public_tls_pattern:tcp_seq=1000000:repeats=1", "--lua-desync=multisplit:pos=1,midsld", "public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=max.ru'),'experimental TLS SNI failed')"},
    {7, "--lua-desync=multisplit:blob=public_tls_pattern:tcp_seq=1000000:pos=2:nodrop:repeats=1", "--lua-desync=multisplit:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1", "public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=dl.google.com'),'experimental TLS SNI failed')"},
    {9, "--lua-desync=hostfakesplit:host=google.com:tcp_seq=1000000:repeats=1", NULL, NULL},
    {10, "--lua-desync=fake:blob=reasm_data:tls_mod=sni=9e1ca.test:tcp_ts=-1000:repeats=1", "--lua-desync=multisplit:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1", NULL},
    {6, "--lua-desync=fake:blob=public_tls_pattern:tcp_ts=-1000:repeats=1", "--lua-desync=multisplit:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1", "public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=max.ru'),'experimental TLS SNI failed')"},
    {7, "--lua-desync=multisplit:blob=public_tls_pattern:tcp_ts=-1000:pos=2:nodrop:repeats=1", "--lua-desync=multisplit:pos=1,midsld", "public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=max.ru'),'experimental TLS SNI failed')"},
    {9, "--lua-desync=hostfakesplit:host=9e1ca.test:tcp_seq=1000000:repeats=1", NULL, NULL},
    {10, "--lua-desync=fake:blob=reasm_data:tls_mod=sni=google.com:tcp_seq=1000000:repeats=1", "--lua-desync=multisplit:pos=1,midsld", NULL},
    {6, "--lua-desync=fake:blob=public_tls_pattern:tcp_seq=1000000:repeats=1", "--lua-desync=multisplit:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1", "public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=max.ru'),'experimental TLS SNI failed')"},
    {7, "--lua-desync=multisplit:blob=public_tls_pattern:tcp_seq=1000000:pos=2:nodrop:repeats=1", "--lua-desync=multisplit:pos=1,midsld", "public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=max.ru'),'experimental TLS SNI failed')"},
    {9, "--lua-desync=hostfakesplit:host=9e1ca.test:tcp_md5:repeats=1", NULL, NULL},
    {10, "--lua-desync=fake:blob=reasm_data:tls_mod=sni=9e1ca.test:tcp_seq=1000000:repeats=1", "--lua-desync=multisplit:pos=1,midsld", NULL},
};

static int put(char *dst, size_t cap, const char *s, size_t n) {
    if (n >= cap) return -1;
    memcpy(dst, s, n);
    dst[n] = 0;
    return 0;
}

static int num(const char *s, size_t n, long lo, long hi, long *out) {
    char buf[16];
    char *end;
    if (n == 0 || n >= sizeof buf) return -1;
    memcpy(buf, s, n);
    buf[n] = 0;
    errno = 0;
    *out = strtol(buf, &end, 10);
    if (errno || *end || *out < lo || *out > hi) return -1;
    return 0;
}

static int put_sni(char *sni, size_t cap, const char *s, size_t n) {
    if (n == 0 || *s == '%' || memchr(s, ',', n)) return -1;
    return put(sni, cap, s, n);
}

static int in_word(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '.';
}

int dsy_init_sni(const char *init, char *sni, size_t cap) {
    static const char name[] = "public_tls_pattern", tag[] = "tls_mod(fake_default_tls,'sni=";
    int found = DSY_INIT_NONE;
    for (const char *p = init; p && (p = strstr(p, name));) {
        int part = p > init && in_word(p[-1]);
        size_t n;
        p += sizeof name - 1;
        p += strspn(p, " ");
        if (part || *p != '=' || p[1] == '=') continue;
        p++;
        p += strspn(p, " ");
        if (!strncmp(p, "assert(", 7)) {
            p += 7;
            p += strspn(p, " ");
        }
        if (strncmp(p, tag, sizeof tag - 1)) return DSY_INIT_FORM;
        p += sizeof tag - 1;
        n = strcspn(p, "'\n");
        if (p[n] != '\'' || p[n + 1] != ')' || p[n + 2] == '.') return DSY_INIT_FORM;
        if (n >= cap) return DSY_INIT_LONG;
        if (put_sni(sni, cap, p, n)) return DSY_INIT_FORM;
        found = 0;
    }
    return found;
}

static int pos_ok(const char *list) {
    static const char *const names[] = {"host", "endhost", "midsld", "sniext", "extlen", "method"};
    for (;; list++) {
        size_t n = strcspn(list, ","), name = strcspn(list, "+-0123456789,");
        size_t i = 0;
        long v;
        while (name && i < sizeof names / sizeof *names && (strlen(names[i]) != name || memcmp(names[i], list, name))) i++;
        if (i == sizeof names / sizeof *names) return 0;
        if (name == 0 || name < n) {
            if (name && list[name] != '+' && list[name] != '-') return 0;
            if (num(list + name, n - name, -32768, 32767, &v)) return 0;
        }
        list += n;
        if (!*list) return 1;
    }
}

int dsy_parse_stage(const char *arg, const char *init, struct dsy_stage *s) {
    static const char prefix[] = "--lua-desync=";
    const char *p, *end;
    int first = 1;
    int use_init = 0;
    long v;
    memset(s, 0, sizeof *s);
    if (!arg || strncmp(arg, prefix, sizeof prefix - 1)) return -1;
    p = arg + sizeof prefix - 1;
    while (*p) {
        const char *eq;
        size_t klen, vlen;
        end = strchr(p, ':');
        if (!end) end = p + strlen(p);
        eq = memchr(p, '=', (size_t)(end - p));
        klen = eq ? (size_t)(eq - p) : (size_t)(end - p);
        vlen = eq ? (size_t)(end - eq - 1) : 0;
        if (first) {
            if (!eq && klen == 4 && !memcmp(p, "fake", 4)) s->kind = DSY_FAKE;
            else if (!eq && klen == 10 && !memcmp(p, "multisplit", 10)) s->kind = DSY_MULTISPLIT;
            else if (!eq && klen == 13 && !memcmp(p, "multidisorder", 13)) s->kind = DSY_MULTIDISORDER;
            else if (!eq && klen == 13 && !memcmp(p, "hostfakesplit", 13)) s->kind = DSY_HOSTFAKESPLIT;
            else return -1;
            first = 0;
        } else if (klen == 4 && !memcmp(p, "blob", 4) && eq) {
            if (vlen == 18 && !memcmp(eq + 1, "public_tls_pattern", 18)) {
                use_init = 1;
                if (put(s->blob, sizeof s->blob, "fake_default_tls", 16)) return -1;
            } else if (put(s->blob, sizeof s->blob, eq + 1, vlen)) return -1;
        } else if (klen == 7 && !memcmp(p, "tls_mod", 7) && eq) {
            if (vlen < 5 || memcmp(eq + 1, "sni=", 4)) return -1;
            if (put_sni(s->sni, sizeof s->sni, eq + 5, vlen - 4)) return -1;
        } else if (klen == 3 && !memcmp(p, "pos", 3) && eq) {
            if (put(s->pos, sizeof s->pos, eq + 1, vlen) || !pos_ok(s->pos)) return -1;
        } else if (klen == 4 && !memcmp(p, "host", 4) && eq) {
            if (put(s->host, sizeof s->host, eq + 1, vlen)) return -1;
        } else if (klen == 6 && !memcmp(p, "tcp_ts", 6) && eq) {
            if (num(eq + 1, vlen, -2147483647L, 2147483647L, &v)) return -1;
            s->tcp_ts = (int32_t)v;
        } else if (klen == 7 && !memcmp(p, "tcp_seq", 7) && eq) {
            if (num(eq + 1, vlen, -2147483647L, 2147483647L, &v)) return -1;
            s->tcp_seq = (int32_t)v;
        } else if (klen == 7 && !memcmp(p, "tcp_md5", 7) && !eq) {
            s->tcp_md5 = 1;
        } else if (klen == 6 && !memcmp(p, "nodrop", 6) && !eq) {
            s->nodrop = 1;
        } else if (klen == 6 && !memcmp(p, "seqovl", 6) && eq) {
            if (num(eq + 1, vlen, 0, 255, &v)) return -1;
            s->seqovl = (uint8_t)v;
        } else if (klen == 7 && !memcmp(p, "repeats", 7) && eq) {
            if (num(eq + 1, vlen, 0, 16, &v)) return -1;
            s->repeats = (uint8_t)v;
        } else {
            return -1;
        }
        p = *end ? end + 1 : end;
    }
    if (first) return -1;
    if (s->kind != DSY_FAKE) s->sni[0] = 0;
    if (use_init) {
        char sni[sizeof s->sni] = "";
        if (dsy_init_sni(init, sni, sizeof sni)) return -1;
        if (!s->sni[0]) memcpy(s->sni, sni, sizeof sni);
    }
    return 0;
}

int dsy_golden(int number, struct dsy_profile *p) {
    const struct row *r;
    struct dsy_profile out;
    if (number < 1 || number > DSY_BUILTIN_N || !p) return -1;
    r = &rows[number - 1];
    memset(&out, 0, sizeof out);
    out.number = number;
    out.family = r->family;
    if (dsy_parse_stage(r->stage0, r->init, &out.stage[0])) return -1;
    out.nstages = 1;
    if (r->stage1) {
        if (dsy_parse_stage(r->stage1, r->init, &out.stage[1])) return -1;
        out.nstages = 2;
    }
    *p = out;
    return 0;
}

size_t dsy_stage_canon(const struct dsy_stage *s, char *out, size_t cap) {
    static const char *const kinds[] = {"", "fake", "multisplit", "multidisorder", "hostfakesplit"};
    const char *kind = s->kind >= DSY_FAKE && s->kind <= DSY_HOSTFAKESPLIT ? kinds[s->kind] : "";
    int n = snprintf(out, cap, "%s:blob=%.*s:sni=%.*s:pos=%.*s:host=%.*s:tcp_seq=%ld:tcp_ts=%ld:tcp_md5=%u:nodrop=%u:seqovl=%u:repeats=%u",
                     kind, (int)sizeof s->blob, s->blob, (int)sizeof s->sni, s->sni, (int)sizeof s->pos, s->pos,
                     (int)sizeof s->host, s->host, (long)s->tcp_seq, (long)s->tcp_ts, (unsigned)s->tcp_md5,
                     (unsigned)s->nodrop, (unsigned)s->seqovl, (unsigned)(s->repeats ? s->repeats : 1));
    if (n < 0 || (size_t)n >= cap) {
        if (cap) out[0] = 0;
        return 0;
    }
    return (size_t)n;
}

uint64_t dsy_profile_ident(const struct dsy_profile *p) {
    char buf[512];
    uint64_t h = 0xcbf29ce484222325ULL;
    for (int i = 0; i < p->nstages && i < 2; i++) {
        size_t n = dsy_stage_canon(&p->stage[i], buf, sizeof buf);
        if (i) {
            h ^= (uint8_t)'\n';
            h *= 0x100000001b3ULL;
        }
        for (size_t k = 0; k < n; k++) {
            h ^= (uint8_t)buf[k];
            h *= 0x100000001b3ULL;
        }
    }
    return h;
}
