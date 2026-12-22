#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "unit.h"
#include "dsy-hello.h"
#include "../src/desync/dsyhello.h"
#include "../src/desync/dsyblob.h"
#include "../src/desync/dsygolden.h"
#include "../src/desync/dsyuser.h"

static void check_has(const char *what, const char *needle, const char *hay) {
    int ok = strstr(hay, needle) != NULL;
    printf("%-62s %s\n", what, ok ? "ok" : "FAIL");
    if (ok) {
        unit_pass++;
        return;
    }
    unit_fail++;
    printf("     want in: \"%s\"\n     got:     \"%s\"\n", needle, hay);
}

static void check_u64(const char *what, uint64_t want, uint64_t got) {
    printf("%-62s %s\n", what, want == got ? "ok" : "FAIL");
    if (want == got) {
        unit_pass++;
        return;
    }
    unit_fail++;
    printf("     want: %016llx\n     got:  %016llx\n", (unsigned long long)want, (unsigned long long)got);
}

static long fail_at = -1, allocs;
void *__real_malloc(size_t n);
void *__real_realloc(void *p, size_t n);
void *__wrap_malloc(size_t n);
void *__wrap_realloc(void *p, size_t n);

void *__wrap_malloc(size_t n) {
    if (fail_at >= 0 && allocs++ == fail_at) return NULL;
    return __real_malloc(n);
}

void *__wrap_realloc(void *p, size_t n) {
    if (fail_at >= 0 && allocs++ == fail_at) return NULL;
    return __real_realloc(p, n);
}

static uint64_t fnv(const char *s) {
    uint64_t h = 0xcbf29ce484222325ULL;
    for (; *s; s++) {
        h ^= (uint8_t)*s;
        h *= 0x100000001b3ULL;
    }
    return h;
}

static int parse(const char *text, struct dsy_user *u) {
    memset(u, 0xa5, sizeof *u);
    return dsy_user_parse(text, u);
}

static void every_golden_row_is_sane(void) {
    struct dsy_profile p;
    char why[160];
    int bad = 0;
    for (int n = 1; n <= DSY_GOLDEN_N; n++) {
        why[0] = 0;
        if (dsy_golden(n, &p) || dsy_profile_sane(&p, why, sizeof why)) {
            printf("     golden %d: %s\n", n, why);
            bad++;
        }
    }
    check("golden rows count 45", 45, DSY_GOLDEN_N);
    check("every golden row is sane", 0, bad);
}

static void canon_text_is_fixed(void) {
    struct dsy_profile p;
    char out[400];
    dsy_golden(1, &p);
    check("canon s0 length",
          (long)strlen("fake:blob=fake_default_tls:sni=:pos=:host=:tcp_seq=0:tcp_ts=-1000:tcp_md5=0:nodrop=0:seqovl=0:repeats=1"),
          (long)dsy_stage_canon(&p.stage[0], out, sizeof out));
    check_str("canon s0", "fake:blob=fake_default_tls:sni=:pos=:host=:tcp_seq=0:tcp_ts=-1000:tcp_md5=0:nodrop=0:seqovl=0:repeats=1", out);
    dsy_stage_canon(&p.stage[1], out, sizeof out);
    check_str("canon s1 absent repeats reads 1", "multisplit:blob=:sni=:pos=1,midsld:host=:tcp_seq=0:tcp_ts=0:tcp_md5=0:nodrop=0:seqovl=0:repeats=1", out);
    check("canon too small", 0, (long)dsy_stage_canon(&p.stage[1], out, 20));
    dsy_golden(14, &p);
    dsy_stage_canon(&p.stage[0], out, sizeof out);
    check_str("canon g14 s0", "multisplit:blob=fake_default_tls:sni=:pos=2:host=:tcp_seq=0:tcp_ts=-1000:tcp_md5=0:nodrop=1:seqovl=0:repeats=1", out);
    dsy_golden(21, &p);
    dsy_stage_canon(&p.stage[1], out, sizeof out);
    check_str("canon g21 s1", "multidisorder:blob=:sni=:pos=2,midsld:host=:tcp_seq=0:tcp_ts=0:tcp_md5=0:nodrop=0:seqovl=1:repeats=1", out);
    dsy_golden(23, &p);
    dsy_stage_canon(&p.stage[0], out, sizeof out);
    check_str("canon g23 s0", "hostfakesplit:blob=:sni=:pos=:host=google.com:tcp_seq=0:tcp_ts=0:tcp_md5=1:nodrop=0:seqovl=0:repeats=1", out);
    dsy_golden(4, &p);
    dsy_stage_canon(&p.stage[0], out, sizeof out);
    check_str("canon g4 s0", "fake:blob=fake_default_tls:sni=dl.google.com:pos=:host=:tcp_seq=0:tcp_ts=-1000:tcp_md5=0:nodrop=0:seqovl=0:repeats=1", out);
    dsy_golden(12, &p);
    dsy_stage_canon(&p.stage[0], out, sizeof out);
    check_str("canon g12 s0", "fake:blob=fake_default_tls:sni=:pos=:host=:tcp_seq=1000000:tcp_ts=-1000:tcp_md5=0:nodrop=0:seqovl=0:repeats=1", out);
}

static void ident_is_fnv_over_joined_canon(void) {
    struct dsy_profile p;
    dsy_golden(1, &p);
    check_u64("golden 1 ident",
          fnv("fake:blob=fake_default_tls:sni=:pos=:host=:tcp_seq=0:tcp_ts=-1000:tcp_md5=0:nodrop=0:seqovl=0:repeats=1\n"
                    "multisplit:blob=:sni=:pos=1,midsld:host=:tcp_seq=0:tcp_ts=0:tcp_md5=0:nodrop=0:seqovl=0:repeats=1"),
          dsy_profile_ident(&p));
    p.number = 99;
    p.family = 9;
    check_u64("ident ignores number and family",
          fnv("fake:blob=fake_default_tls:sni=:pos=:host=:tcp_seq=0:tcp_ts=-1000:tcp_md5=0:nodrop=0:seqovl=0:repeats=1\n"
                    "multisplit:blob=:sni=:pos=1,midsld:host=:tcp_seq=0:tcp_ts=0:tcp_md5=0:nodrop=0:seqovl=0:repeats=1"),
          dsy_profile_ident(&p));
    dsy_golden(22, &p);
    check_u64("golden 22 ident one stage",
          fnv("hostfakesplit:blob=:sni=:pos=:host=google.com:tcp_seq=0:tcp_ts=-1000:tcp_md5=0:nodrop=0:seqovl=0:repeats=1"),
          dsy_profile_ident(&p));
}

static void parse_stage_is_exported(void) {
    struct dsy_stage s;
    check("stage parses", 0, dsy_parse_stage("--lua-desync=multisplit:pos=1,midsld:seqovl=3", NULL, &s));
    check("stage kind", DSY_MULTISPLIT, s.kind);
    check("stage seqovl", 3, s.seqovl);
    check("stage without prefix refused", -1, dsy_parse_stage("multisplit:pos=1", NULL, &s));
}

static void a_skipped_section_does_not_name_its_skipped_stages(void) {
    struct dsy_user u;
    check("l7 section with a skipped payload stage", 0,
          parse("--filter-l7=http --payload=http_req --lua-desync=multisplit:pos=5 --new --filter-l7=tls "
                "--lua-desync=multisplit:pos=2",
                &u));
    check_str("l7 section noted without its stage", "section 1 skipped", u.note);
}

static void forum_paste_takes_the_tls_section(void) {
    struct dsy_user u;
    int r = parse("--filter-udp=443 --payload=quic_initial --lua-desync=fake:blob=fake_default_tls:repeats=6 --new "
                  "--filter-tcp=443 --filter-l7=tls --payload=tls_client_hello "
                  "--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000:repeats=1 --lua-desync=multisplit:pos=1,midsld",
                  &u);
    check("forum paste accepted", 0, r);
    check("forum paste stages", 2, u.prof.nstages);
    check("forum s0 kind", DSY_FAKE, u.prof.stage[0].kind);
    check("forum s0 ts", -1000, u.prof.stage[0].tcp_ts);
    check("forum s0 repeats", 1, u.prof.stage[0].repeats);
    check("forum s1 kind", DSY_MULTISPLIT, u.prof.stage[1].kind);
    check_str("forum s1 pos", "1,midsld", u.prof.stage[1].pos);
    check_str("forum note is the udp section alone", "udp section skipped", u.note);
    check_str("forum why empty", "", u.why);
    check_u64("forum ident is the profile's", dsy_profile_ident(&u.prof), u.ident);
    check("forum number 0", 0, u.prof.number);
    struct dsy_profile g;
    dsy_golden(1, &g);
    check_u64("forum paste is golden 1", dsy_profile_ident(&g), u.ident);
}

static void plain_line_has_an_empty_note(void) {
    struct dsy_user u;
    check("plain line accepted", 0, parse("--lua-desync=multisplit:pos=1,midsld", &u));
    check_str("plain line note", "", u.note);
    check("plain line one stage", 1, u.prof.nstages);
}

static void quoting_crlf_and_continuations(void) {
    struct dsy_user u;
    check("quoted crlf continuation", 0, parse("\"--lua-desync=multisplit:pos=1,midsld\" \\\r\n", &u));
    check_str("quoted crlf pos", "1,midsld", u.prof.stage[0].pos);
    check_str("quoted crlf note", "", u.note);
    check("continuation between stages", 0,
          parse("--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000 \\\r\n  '--lua-desync=multisplit:pos=1,midsld'\r\n", &u));
    check("continuation stages", 2, u.prof.nstages);
    check_str("continuation s1 pos", "1,midsld", u.prof.stage[1].pos);
    check("whole line in double quotes", 0, parse("\"--filter-tcp=443 --lua-desync=multisplit:pos=2,midsld\"", &u));
    check_str("whole line pos", "2,midsld", u.prof.stage[0].pos);
    check_str("whole line note", "", u.note);
    check("whole line in single quotes", 0, parse("'--new --lua-desync=multisplit:pos=3'", &u));
    check_str("single whole line pos", "3", u.prof.stage[0].pos);
    check("quote mid token", 0, parse("--lua-desync=\"multisplit:pos=1,midsld\"", &u));
    check_str("quote mid token pos", "1,midsld", u.prof.stage[0].pos);
    check("tabs and newlines separate", 0, parse("\t--lua-desync=fake:blob=fake_default_tls:tcp_md5\n\n--lua-desync=multidisorder:pos=1\n", &u));
    check("tabs stages", 2, u.prof.nstages);
    check("whole quoted line keeps nested quotes", 0,
          parse("\"--lua-init=public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=x.com'),'e') "
                "--lua-desync=fake:blob=public_tls_pattern:tcp_ts=-1000 --lua-desync=multisplit:pos=1\"", &u));
    check_str("whole quoted line sni", "x.com", u.prof.stage[0].sni);
    check("whole quoted line with a lone quote", 0, parse("\"--x='a b --lua-desync=multisplit:pos=1\"", &u));
    check_has("lone quote option named", "--x ignored", u.note);
    check_str("lone quote pos", "1", u.prof.stage[0].pos);
    check("unclosed quote refused", -1, parse("\"--lua-desync=multisplit:pos=1", &u));
    check_has("unclosed quote why", "quote", u.why);
}

static const char init_line[] = "--lua-init=\"public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=x.com'),'e')\"";

static void quoted_lua_init_keeps_the_sni(void) {
    struct dsy_user u;
    char text[512];
    snprintf(text, sizeof text, "%s --lua-desync=fake:blob=public_tls_pattern:tcp_ts=-1000:repeats=1 --lua-desync=multisplit:pos=1", init_line);
    check("init accepted", 0, parse(text, &u));
    check_str("init sni", "x.com", u.prof.stage[0].sni);
    check_str("init blob", "fake_default_tls", u.prof.stage[0].blob);
    check_str("init note", "", u.note);
    snprintf(text, sizeof text, "--lua-init=@zapret-lib.lua %s --lua-desync=fake:blob=public_tls_pattern:tcp_ts=-1000:repeats=1 --lua-desync=multisplit:pos=1", init_line);
    check("init after a lib init", 0, parse(text, &u));
    check_str("init after lib sni", "x.com", u.prof.stage[0].sni);
    snprintf(text, sizeof text, "--lua-desync=fake:blob=public_tls_pattern:tcp_ts=-1000:repeats=1 --lua-desync=multisplit:pos=1 %s", init_line);
    check("init after the stage", 0, parse(text, &u));
    check_str("init after the stage sni", "x.com", u.prof.stage[0].sni);
    check("init with spaces", 0,
          parse("--lua-init=\"public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=y.org'),'experimental TLS SNI failed')\" "
                "--lua-desync=fake:blob=public_tls_pattern:tcp_ts=-1000 --lua-desync=multisplit:pos=1", &u));
    check_str("init with spaces sni", "y.org", u.prof.stage[0].sni);
    check("no init refused", -1, parse("--lua-desync=fake:blob=public_tls_pattern:tcp_ts=-1000:repeats=1", &u));
    check_has("no init why", "public_tls_pattern", u.why);
}

static void same_struct_same_ident(void) {
    struct dsy_user a, b;
    char text[512];
    snprintf(text, sizeof text, "%s --lua-desync=fake:blob=public_tls_pattern:tcp_ts=-1000:repeats=1 --lua-desync=multisplit:pos=1", init_line);
    check("pattern parses", 0, parse(text, &a));
    check("tls_mod parses", 0, parse("--lua-desync=fake:blob=fake_default_tls:tls_mod=sni=x.com:tcp_ts=-1000:repeats=1 --lua-desync=multisplit:pos=1", &b));
    check("pattern and tls_mod same ident", 1, a.ident == b.ident);
    check("ts first parses", 0, parse("--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000:repeats=1 --lua-desync=multisplit:pos=1", &a));
    check("repeats first parses", 0, parse("--lua-desync=fake:blob=fake_default_tls:repeats=1:tcp_ts=-1000 --lua-desync=multisplit:pos=1", &b));
    check("parameter order same ident", 1, a.ident == b.ident);
    check("other value parses", 0, parse("--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1001:repeats=1 --lua-desync=multisplit:pos=1", &b));
    check("other value other ident", 0, a.ident == b.ident);
    struct dsy_profile p, q;
    memset(&p, 0, sizeof p);
    p.nstages = 2;
    dsy_parse_stage("--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000", NULL, &p.stage[0]);
    dsy_parse_stage("--lua-desync=multisplit:pos=1", NULL, &p.stage[1]);
    q = p;
    q.stage[0] = p.stage[1];
    q.stage[1] = p.stage[0];
    check("swapped stages other ident", 0, dsy_profile_ident(&p) == dsy_profile_ident(&q));
}

static void hostlist_is_applied_to_every_name(void) {
    struct dsy_user u;
    check("hostlist accepted", 0, parse("--hostlist=/x.txt --lua-desync=multisplit:pos=1", &u));
    check_has("hostlist note", "every name", u.note);
    check_has("hostlist note names it", "--hostlist", u.note);
    check("ipset accepted", 0, parse("--ipset=/y.txt --lua-desync=multisplit:pos=1", &u));
    check_has("ipset note", "every name", u.note);
}

static void second_tls_section_is_reported(void) {
    struct dsy_user u;
    check("two tcp sections", 0,
          parse("--filter-tcp=443 --lua-desync=multisplit:pos=1,midsld --new --filter-tcp=443 --lua-desync=multisplit:pos=2", &u));
    check_str("first section taken", "1,midsld", u.prof.stage[0].pos);
    check_has("second section noted", "section 2 skipped", u.note);
    check("http section first", 0,
          parse("--filter-tcp=80 --filter-l7=http --lua-desync=multisplit:pos=5 --new --filter-l7=tls --lua-desync=multisplit:pos=2", &u));
    check_str("tls section after http", "2", u.prof.stage[0].pos);
    check_has("http section noted", "section 1 skipped", u.note);
    check("http payload first", 0,
          parse("--payload=http_req --lua-desync=multisplit:pos=5 --new --payload=tls_client_hello,http_req --lua-desync=multisplit:pos=2", &u));
    check_str("tls payload after http", "2", u.prof.stage[0].pos);
    check("payload all taken", 0, parse("--payload=all --lua-desync=multisplit:pos=4", &u));
    check_str("payload all pos", "4", u.prof.stage[0].pos);
    check("l7 list with tls taken", 0, parse("--filter-l7=http,tls --lua-desync=multisplit:pos=6", &u));
    check_str("l7 list pos", "6", u.prof.stage[0].pos);
    check("l7 tlsx is not tls", -1, parse("--filter-l7=tlsx --lua-desync=multisplit:pos=6", &u));
    check("udp only refused", -1, parse("--filter-udp=443 --lua-desync=fake:blob=fake_default_tls:repeats=6", &u));
    check_has("udp only why", "tls", u.why);
}

static void payload_filters_the_stages_after_it(void) {
    struct dsy_user u, one;
    check("manual profile accepted", 0,
          parse("--filter-tcp=80,443 --filter-l7=http,tls --out-range=-s34228 --payload=tls_client_hello "
                "--lua-desync=fake:blob=fake_default_tls:tcp_md5 --lua-desync=multidisorder:pos=1,midsld "
                "--payload=http_req --lua-desync=fake:blob=fake_default_http:tcp_md5 "
                "--lua-desync=multisplit:pos=method+2",
                &u));
    check("manual profile keeps the two tls stages", 2, u.prof.nstages);
    check("manual s0 kind", DSY_FAKE, u.prof.stage[0].kind);
    check("manual s0 md5", 1, u.prof.stage[0].tcp_md5);
    check("manual s1 kind", DSY_MULTIDISORDER, u.prof.stage[1].kind);
    check_str("manual s1 pos", "1,midsld", u.prof.stage[1].pos);
    check_has("manual stage 3 named", "stage 3 skipped: payload http_req", u.note);
    check_has("manual stage 4 named", "stage 4 skipped: payload http_req", u.note);
    check("http stage before the tls one", 0,
          parse("--payload=http_req --lua-desync=multisplit:pos=2:nodrop --payload=tls_client_hello "
                "--lua-desync=multisplit:pos=1,midsld",
                &u));
    check("http stage left out", 1, u.prof.nstages);
    check_str("tls stage kept", "1,midsld", u.prof.stage[0].pos);
    check("tls stage not nodrop", 0, u.prof.stage[0].nodrop);
    check_has("http stage named", "stage 1 skipped: payload http_req", u.note);
    check("one stage alone", 0, parse("--lua-desync=multisplit:pos=1,midsld", &one));
    check_u64("same strategy as the tls stage alone", one.ident, u.ident);
    check("payload after the last stage", 0, parse("--lua-desync=multisplit:pos=3 --payload=http_req", &u));
    check_str("payload after the last stage pos", "3", u.prof.stage[0].pos);
    check("known holds tls", 0, parse("--payload=known --lua-desync=multisplit:pos=4", &u));
    check_str("known pos", "4", u.prof.stage[0].pos);
    check("new profile resets the payload", 0,
          parse("--payload=http_req --lua-desync=multisplit:pos=5 --new --lua-desync=multisplit:pos=2", &u));
    check_str("new profile stage taken", "2", u.prof.stage[0].pos);
    check_has("new profile first stage named", "stage 1 skipped: payload http_req", u.note);
    check_has("new profile first section named", "section 1 skipped", u.note);
    check("only http stages refused", -1, parse("--payload=http_req,quic_initial --lua-desync=multisplit:pos=5", &u));
    check_has("only http stages why", "no tls section", u.why);
}

static void daemon_options_are_ignored_and_named(void) {
    struct dsy_user u;
    check("daemon options accepted", 0, parse("nfqws2 --qnum=200 --fwmark=0x40000000 --lua-desync=multisplit:pos=1,midsld", &u));
    check_has("nfqws2 named", "nfqws2 ignored", u.note);
    check_has("qnum named", "--qnum ignored", u.note);
    check_has("fwmark named", "--fwmark ignored", u.note);
    check_str("daemon options pos", "1,midsld", u.prof.stage[0].pos);
    char text[4096];
    size_t k = 0;
    for (int i = 0; i < 100; i++) k += (size_t)snprintf(text + k, sizeof text - k, "--option-number-%03d=1 ", i);
    snprintf(text + k, sizeof text - k, "--lua-desync=multisplit:pos=1");
    check("many ignored options accepted", 0, parse(text, &u));
    check("note bounded", 1, strlen(u.note) < sizeof u.note);
    check_has("note starts with the first", "--option-number-000 ignored", u.note);
}

static void refused(const char *what, const char *text, const char *token) {
    struct dsy_user u;
    char name[96];
    snprintf(name, sizeof name, "%s refused", what);
    check(name, -1, parse(text, &u));
    snprintf(name, sizeof name, "%s why", what);
    check_has(name, token, u.why);
    snprintf(name, sizeof name, "%s leaves no stages", what);
    check(name, 0, u.prof.nstages);
}

static void tcp_filter_must_hold_443(void) {
    struct dsy_user u;
    check("port 80 section skipped", 0,
          parse("--filter-tcp=80 --lua-desync=multisplit:pos=5 --new --filter-tcp=443 --lua-desync=multisplit:pos=2", &u));
    check_str("443 section taken", "2", u.prof.stage[0].pos);
    check_has("port 80 noted", "section 1 skipped", u.note);
    check("list holding 443", 0, parse("--filter-tcp=80,443 --lua-desync=multisplit:pos=3", &u));
    check_str("list pos", "3", u.prof.stage[0].pos);
    check("range holding 443", 0, parse("--filter-tcp=400-500 --lua-desync=multisplit:pos=4", &u));
    check_str("range pos", "4", u.prof.stage[0].pos);
    check("star holds 443", 0, parse("--filter-tcp=* --lua-desync=multisplit:pos=6", &u));
    check_str("star pos", "6", u.prof.stage[0].pos);
    check("negated 80 holds 443", 0, parse("--filter-tcp=~80 --lua-desync=multisplit:pos=7", &u));
    check_str("negated pos", "7", u.prof.stage[0].pos);
    check("negated 443 holds nothing", -1, parse("--filter-tcp=~443 --lua-desync=multisplit:pos=7", &u));
    check("80 then negated 443 holds nothing", -1, parse("--filter-tcp=80,~443 --lua-desync=multisplit:pos=7", &u));
    check("negated 80 then 443 holds", 0, parse("--filter-tcp=~80,443 --lua-desync=multisplit:pos=8", &u));
    check_str("negated 80 then 443 pos", "8", u.prof.stage[0].pos);
    check("80 then star holds", 0, parse("--filter-tcp=80,* --lua-desync=multisplit:pos=9", &u));
    check_str("80 then star pos", "9", u.prof.stage[0].pos);
    check("negated range holds 443", 0, parse("--filter-tcp=~1-100 --lua-desync=multisplit:pos=2", &u));
    check("negated range around 443", -1, parse("--filter-tcp=~400-500 --lua-desync=multisplit:pos=2", &u));
    check("port zero holds nothing", -1, parse("--filter-tcp=0 --lua-desync=multisplit:pos=5", &u));
    check("negated zero holds nothing", -1, parse("--filter-tcp=~0 --lua-desync=multisplit:pos=5", &u));
    check("zero then 443 holds", 0, parse("--filter-tcp=0,443 --lua-desync=multisplit:pos=3", &u));
    check("repeated filters are ored", 0, parse("--filter-tcp=80 --filter-tcp=443 --lua-desync=multisplit:pos=3", &u));
    check_str("repeated filters pos", "3", u.prof.stage[0].pos);
    check("repeated filters none hold", -1, parse("--filter-tcp=80 --filter-tcp=8443 --lua-desync=multisplit:pos=3", &u));
    check("port 80 alone", -1, parse("--filter-tcp=80 --lua-desync=multisplit:pos=5", &u));
    check_str("port 80 alone why", "no tls section", u.why);
    check("range below 443", -1, parse("--filter-tcp=80-442 --lua-desync=multisplit:pos=5", &u));
    check("range above 443", -1, parse("--filter-tcp=444-500 --lua-desync=multisplit:pos=5", &u));
    refused("letters in port list", "--filter-tcp=80,abc --lua-desync=multisplit:pos=5", "--filter-tcp=80,abc");
    refused("empty port list", "--filter-tcp= --lua-desync=multisplit:pos=5", "--filter-tcp=");
    refused("empty list item", "--filter-tcp=80,,443 --lua-desync=multisplit:pos=5", "--filter-tcp=80,,443");
    refused("reversed range", "--filter-tcp=500-400 --lua-desync=multisplit:pos=5", "--filter-tcp=500-400");
    refused("port 65536", "--filter-tcp=65536 --lua-desync=multisplit:pos=5", "--filter-tcp=65536");
    refused("negated star", "--filter-tcp=~* --lua-desync=multisplit:pos=5", "--filter-tcp=~*");
    refused("star in a range", "--filter-tcp=*-5 --lua-desync=multisplit:pos=5", "--filter-tcp=*-5");
    refused("trailing comma", "--filter-tcp=443, --lua-desync=multisplit:pos=5", "--filter-tcp=443,");
}

static void refusals_name_the_token(void) {
    refused("ip_autottl", "--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000:ip_autottl=-2", "ip_autottl=-2");
    refused("fakedsplit", "--lua-desync=fakedsplit:pos=1:tcp_ts=-1000", "fakedsplit");
    refused("blob 0x", "--lua-desync=fake:blob=0x00000000:tcp_ts=-1000 --lua-desync=multisplit:pos=1", "0x00000000");
    refused("fake without fooling", "--lua-desync=fake:blob=fake_default_tls:repeats=1 --lua-desync=multisplit:pos=1", "tcp_ts");
    refused("hostfakesplit without fooling", "--lua-desync=hostfakesplit:host=a.com", "tcp_ts");
    refused("decoy multisplit without fooling", "--lua-desync=multisplit:blob=fake_default_tls:pos=2:nodrop --lua-desync=multisplit:pos=1", "tcp_ts");
    refused("fake without blob", "--lua-desync=fake:tcp_ts=-1000 --lua-desync=multisplit:pos=1", "blob");
    refused("fooling on real segments", "--lua-desync=multisplit:pos=1:tcp_seq=5", "tcp_seq");
    refused("md5 on real segments", "--lua-desync=multidisorder:pos=1:tcp_md5", "tcp_md5");
    refused("repeats 17", "--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000:repeats=17 --lua-desync=multisplit:pos=1", "repeats=17");
    refused("repeats 0", "--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000:repeats=0 --lua-desync=multisplit:pos=1", "repeats=0");
    refused("three stages",
            "--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000 --lua-desync=fake:blob=fake_default_tls:tcp_md5 --lua-desync=multisplit:pos=1",
            "3 stages");
    refused("five stages",
            "--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000 --lua-desync=fake:blob=fake_default_tls:tcp_md5 --lua-desync=multisplit:pos=1 --lua-desync=multisplit:pos=2 --lua-desync=multisplit:pos=3",
            "5 stages");
    refused("no cut", "--lua-desync=multisplit:pos=midsld+9999", "pos=midsld+9999");
    refused("no cut on markers", "--lua-desync=multisplit:pos=0,midsld+9999,-9999", "pos=0,midsld+9999,-9999");
    refused("repeats twice", "--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000:repeats=0:repeats=2 --lua-desync=multisplit:pos=1",
            "repeats given twice");
    refused("tcp_md5 twice", "--lua-desync=fake:blob=fake_default_tls:tcp_md5:tcp_md5 --lua-desync=multisplit:pos=1",
            "tcp_md5 given twice");
    refused("fake only cuts nothing", "--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000", "cut");
    refused("after dropping", "--lua-desync=multisplit:pos=1 --lua-desync=multisplit:pos=2", "dropping");
    refused("empty", "", "--lua-desync=");
    refused("blank", " \r\n\t", "--lua-desync=");
    refused("no lua-desync", "nfqws2 --qnum=200", "--lua-desync=");
    struct dsy_user u;
    check("NULL text refused", -1, dsy_user_parse(NULL, &u));
}

static void what_zapret2_reads_otherwise_is_refused(void) {
    refused("unknown marker", "--lua-desync=multisplit:pos=1,hostname", "pos=1,hostname");
    refused("sni is no marker", "--lua-desync=multisplit:pos=1,sni", "pos=1,sni");
    refused("sld marker", "--lua-desync=multisplit:pos=1,sld", "pos=1,sld");
    refused("endsld marker", "--lua-desync=multisplit:pos=1,endsld+1", "pos=1,endsld+1");
    refused("empty marker", "--lua-desync=multisplit:pos=1,", "pos=1,");
    refused("marker without a number", "--lua-desync=multisplit:pos=1,host+", "pos=1,host+");
    refused("marker over 16 bits", "--lua-desync=multisplit:pos=1,32768", "pos=1,32768");
    refused("tls_mod list", "--lua-desync=fake:blob=fake_default_tls:tls_mod=sni=a.com,rnd:tcp_md5 --lua-desync=multisplit:pos=1",
            "tls_mod=sni=a.com,rnd");
    refused("tls_mod sni variable", "--lua-desync=fake:blob=fake_default_tls:tls_mod=sni=%x:tcp_md5 --lua-desync=multisplit:pos=1",
            "tls_mod=sni=%x");
    refused("init tls_mod list", "\"--lua-init=public_tls_pattern=tls_mod(fake_default_tls,'sni=a.com,rnd')\" "
            "--lua-desync=fake:blob=public_tls_pattern:tcp_md5 --lua-desync=multisplit:pos=1", "public_tls_pattern");
    refused("init of another name", "\"--lua-init=other=tls_mod(fake_default_tls,'sni=a.com')\" "
            "--lua-desync=fake:blob=public_tls_pattern:tcp_md5 --lua-desync=multisplit:pos=1", "public_tls_pattern");
    refused("hostfakesplit of a decoy", "--lua-desync=hostfakesplit:blob=fake_default_tls:tcp_md5", "blob=fake_default_tls");
    refused("hello dropped and never sent", "--lua-desync=multisplit:blob=fake_default_tls:tcp_md5:pos=2", "nodrop");
}

static void markers_zapret2_knows_are_accepted(void) {
    static const char *const pos[] = {"host", "endhost-1", "midsld+1", "sniext+1", "extlen", "1,method+2", "-1", "1,-32768", "+3"};
    for (size_t i = 0; i < sizeof pos / sizeof *pos; i++) {
        struct dsy_user u;
        char text[80];
        snprintf(text, sizeof text, "--lua-desync=multisplit:pos=%s", pos[i]);
        check(text, 0, parse(text, &u));
    }
}

static void stage_name_wins_over_the_init_name(void) {
    struct dsy_user u;
    check("init and stage names", 0,
          parse("\"--lua-init=public_tls_pattern=tls_mod(fake_default_tls,'sni=init.com')\" "
                "--lua-desync=fake:blob=public_tls_pattern:tls_mod=sni=stage.com:tcp_md5 --lua-desync=multisplit:pos=1", &u));
    check_str("the stage's name is the last one written", "stage.com", u.prof.stage[0].sni);
    check("init name, stage without the right to one", 0,
          parse("\"--lua-init=public_tls_pattern=tls_mod(fake_default_tls,'sni=init.com')\" "
                "--lua-desync=multisplit:blob=public_tls_pattern:tls_mod=sni=stage.com:tcp_md5:pos=2:nodrop --lua-desync=multisplit:pos=1", &u));
    check_str("the init name stays", "init.com", u.prof.stage[0].sni);
}

static void an_init_is_read_as_one_assignment(void) {
    static const char stage[] = "--lua-desync=fake:blob=public_tls_pattern:tcp_md5 --lua-desync=multisplit:pos=1";
    static const struct {
        const char *init, *sni, *why;
    } row[] = {
        {"--lua-init=\"public_tls_pattern=tls_mod(fake_default_tls,'sni=a.com,rnd')\"", NULL, "--lua-init form"},
        {"--lua-init=\"public_tls_pattern=fake_default_tls;other=tls_mod(fake_default_tls,'sni=x.com')\"", NULL, "--lua-init form"},
        {"--lua-init=\"if public_tls_pattern==nil then public_tls_pattern=tls_mod(fake_default_tls,'sni=a.com') end\"", "a.com", NULL},
        {"--lua-init=\"public_tls_pattern=tls_mod(fake_default_tls,'sni=a.com') assert(#public_tls_pattern==677)\"", "a.com", NULL},
        {"--lua-init=\"public_tls_pattern=tls_mod(fake_default_tls,'sni=a.com')\" --lua-init=public_tls_pattern_2=1", "a.com", NULL},
        {"--lua-init=\"public_tls_pattern=tls_mod(fake_default_tls,'sni=a.com')\" --lua-init=my_public_tls_pattern=1", "a.com", NULL},
        {"--lua-init=\"public_tls_pattern=tls_mod(fake_default_tls,'sni=a.com')\" "
         "--lua-init=\"public_tls_pattern=tls_mod(public_tls_pattern,'rnd')\"", NULL, "--lua-init form"},
        {"--lua-init=\"public_tls_pattern=tls_mod(tls_mod(fake_default_tls,'sni=a.com'),'rnd')\"", NULL, "--lua-init form"},
        {"--lua-init=\"public_tls_pattern=tls_mod(fake_default_tls,'sni=a.com',x)\"", NULL, "--lua-init form"},
        {"--lua-init=\"public_tls_pattern=tls_mod(fake_default_tls,'sni=a.com')..x\"", NULL, "--lua-init form"},
        {"--lua-init=\"public_tls_pattern = assert( tls_mod(fake_default_tls,'sni=a.com'),'e')\"", "a.com", NULL},
        {"--lua-init=\"public_tls_pattern=tls_mod(fake_default_tls,'sni=a.com')\" "
         "--lua-init=\"public_tls_pattern=tls_mod(fake_default_tls,'sni=b.com')\"", "b.com", NULL},
        {"--lua-init=\"public_tls_pattern=tls_mod(fake_default_tls,'sni="
         "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa')\"", NULL, "over 63 characters"},
        {"--lua-init=\"other=1\"", NULL, "without a --lua-init"},
        {"", NULL, "without a --lua-init"},
    };
    for (size_t i = 0; i < sizeof row / sizeof *row; i++) {
        struct dsy_user u;
        char text[400];
        snprintf(text, sizeof text, "%s %s", row[i].init, stage);
        check(row[i].init, row[i].sni ? 0 : -1, parse(text, &u));
        if (row[i].sni) check_str("init name", row[i].sni, u.prof.stage[0].sni);
        else check_has("init reason", row[i].why, u.why);
    }
}

static void a_name_too_long_is_called_so(void) {
#define N32 "abcdefghijklmnopqrstuvwxyz012345"
    struct dsy_user u;
    check("tls_mod name of 63", 0,
          parse("--lua-desync=fake:blob=fake_default_tls:tls_mod=sni=" N32 "abcdefghijklmnopqrstuvwxyz01234:tcp_md5 --lua-desync=multisplit:pos=1", &u));
    check("its length", 63, (long)strlen(u.prof.stage[0].sni));
    refused("tls_mod name of 64", "--lua-desync=fake:blob=fake_default_tls:tls_mod=sni=" N32 N32 ":tcp_md5 --lua-desync=multisplit:pos=1",
            "over 63 characters");
    refused("host of 32", "--lua-desync=hostfakesplit:host=" N32 ":tcp_md5", "over 31 characters");
#undef N32
}

static void a_decoy_not_older_is_refused(void) {
    static const char *const bad[] = {"5", "-1", "1", "2147483647"};
    struct dsy_user u;
    char text[160];
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
        snprintf(text, sizeof text, "--lua-desync=fake:blob=fake_default_tls:tcp_ts=%s --lua-desync=multisplit:pos=1", bad[i]);
        refused(text, text, "is not older");
    }
    refused("hostfakesplit", "--lua-desync=hostfakesplit:tcp_ts=-1", "tcp_ts=-1 is not older");
    check("two ticks older", 0, parse("--lua-desync=fake:blob=fake_default_tls:tcp_ts=-2 --lua-desync=multisplit:pos=1", &u));
    check("newer with a digest", 0, parse("--lua-desync=fake:blob=fake_default_tls:tcp_ts=5:tcp_md5 --lua-desync=multisplit:pos=1", &u));
    check("newer with a sequence", 0,
          parse("--lua-desync=fake:blob=fake_default_tls:tcp_ts=5:tcp_seq=1000000 --lua-desync=multisplit:pos=1", &u));
}

static void a_long_payload_list_is_read_whole(void) {
    refused("empty at the end of a long list",
            "--payload=http_req,http_reply,quic_initial,stun,discord_ip_discovery,empty --lua-desync=multisplit:pos=2",
            "--payload=http_req");
    refused("no empty in it",
            "--payload=http_req,http_reply,quic_initial,stun,discord_ip_discovery,wireguard_initiation --lua-desync=multisplit:pos=2",
            "no tls section");
    refused("a cut word is no empty",
            "--payload=http_req,http_reply,quic_initial,stun,dht,empty_ack --lua-desync=multisplit:pos=2",
            "no tls section");
}

static void own_flow_stages(void) {
    struct dsy_user u;
    refused("payload empty", "--payload=empty --lua-desync=multisplit:pos=2 --payload=all --lua-desync=multisplit:pos=1",
            "stage 1: --payload=empty is not supported");
    refused("payload empty alone", "--payload=http_req,empty --lua-desync=multisplit:pos=2", "--payload=http_req,empty");
    check("empty beside the hello", 0, parse("--payload=empty,tls_client_hello --lua-desync=multisplit:pos=2", &u));
    check("empty in a udp section", 0,
          parse("--filter-udp=443 --payload=empty --lua-desync=multisplit:pos=2 --new --lua-desync=multisplit:pos=1", &u));
    check("empty in a port 80 section", 0,
          parse("--filter-tcp=80 --payload=empty --lua-desync=multisplit:pos=2 --new --lua-desync=multisplit:pos=1", &u));
    check("empty after the section taken", 0,
          parse("--lua-desync=multisplit:pos=1 --new --payload=empty --lua-desync=multisplit:pos=2", &u));
}

static void numeric_position_cuts_any_longer_hello(void) {
    struct dsy_user u;
    check("pos 1000 accepted", 0, parse("--lua-desync=multisplit:pos=1000", &u));
    check_str("pos 1000 kept", "1000", u.prof.stage[0].pos);
    check("pos 32767 accepted", 0, parse("--lua-desync=multidisorder:pos=midsld+9999,32767", &u));
    check("pos 0 alone refused", -1, parse("--lua-desync=multisplit:pos=0", &u));
    check("pos 000 alone refused", -1, parse("--lua-desync=multisplit:pos=000", &u));
}

static void allocation_failure_is_reported(void) {
    static const char text[] = "nfqws2 --hostlist=/x.txt \"--lua-init=public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=x.com'),'e')\" "
                               "--filter-udp=443 --lua-desync=fake:blob=fake_default_tls:repeats=6 --new "
                               "--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000 --lua-desync=multisplit:pos=1,midsld";
    struct dsy_user u;
    struct dsy_profile g;
    long k, oom = 0;
    int bad = 0, r = -1;
    dsy_golden(1, &g);
    g.stage[0].repeats = 0;
    for (k = 0;; k++) {
        allocs = 0;
        fail_at = k;
        r = dsy_user_parse(text, &u);
        fail_at = -1;
        if (allocs <= k) break;
        if (r == -2) oom++;
        else if (r != 0 || u.ident != dsy_profile_ident(&g)) bad++;
    }
    check("parse under a failed allocation is -2 or the right answer", 0, bad);
    check("parse reports most failed allocations", 1, oom >= k - 1 && oom > 3);
    check("parse succeeds without failures", 0, r);
    check_u64("parse without failures gives the expected ident", dsy_profile_ident(&g), u.ident);
    allocs = 0;
    fail_at = 0;
    r = dsy_user_parse("--lua-desync=fakedsplit:pos=1", &u);
    fail_at = -1;
    check("culprit search reports -2", -2, r);
    check_str("out of memory why", "out of memory", u.why);
}

static void blob_names_served_are_pinned(void) {
    struct dsy_hello h;
    uint8_t out[4096];
    size_t n;
    dsy_hello_parse(dsy_hello_rutracker, sizeof dsy_hello_rutracker, &h);
    check("dsy_blob serves fake_default_tls", 0, dsy_blob(&h, "fake_default_tls", NULL, out, sizeof out, &n));
    check("dsy_blob serves reasm_data", 0, dsy_blob(&h, "reasm_data", NULL, out, sizeof out, &n));
    check("dsy_blob refuses public_tls_pattern", -1, dsy_blob(&h, "public_tls_pattern", NULL, out, sizeof out, &n));
    check("dsy_blob refuses fake_default_quic", -1, dsy_blob(&h, "fake_default_quic", NULL, out, sizeof out, &n));
    check("dsy_blob refuses 0x00000000", -1, dsy_blob(&h, "0x00000000", NULL, out, sizeof out, &n));
    struct dsy_user u;
    check("user reasm_data accepted", 0, parse("--lua-desync=fake:blob=reasm_data:tls_mod=sni=a.com:tcp_ts=-1000 --lua-desync=multisplit:pos=1", &u));
    check_str("user reasm_data blob", "reasm_data", u.prof.stage[0].blob);
    check("user fake_default_quic refused", -1, parse("--lua-desync=fake:blob=fake_default_quic:tcp_ts=-1000 --lua-desync=multisplit:pos=1", &u));
    check_has("user fake_default_quic why", "fake_default_quic", u.why);
}

static void names(void) {
    check("name a", 1, dsy_user_name_ok("a"));
    check("name ok-1_x", 1, dsy_user_name_ok("ok-1_x"));
    check("name 9", 1, dsy_user_name_ok("9"));
    check("name 32 chars", 1, dsy_user_name_ok("abcdefghijklmnopqrstuvwxyz012345"));
    check("name .x", 0, dsy_user_name_ok(".x"));
    check("name -x", 0, dsy_user_name_ok("-x"));
    check("name _x", 0, dsy_user_name_ok("_x"));
    check("name A", 0, dsy_user_name_ok("A"));
    check("name a b", 0, dsy_user_name_ok("a b"));
    check("name cyrillic", 0, dsy_user_name_ok("\xd0\xb0\xd0\xb1"));
    check("name 33 chars", 0, dsy_user_name_ok("abcdefghijklmnopqrstuvwxyz0123456"));
    check("name x.tmp", 0, dsy_user_name_ok("x.tmp"));
    check("name empty", 0, dsy_user_name_ok(""));
    check("name slash", 0, dsy_user_name_ok("a/b"));
    check("name NULL", 0, dsy_user_name_ok(NULL));
}

static void put(const char *dir, const char *name, const char *text) {
    char path[256];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    FILE *f = fopen(path, "w");
    if (!f) return;
    fputs(text, f);
    fclose(f);
}

static void scan_takes_the_first_32_valid(void) {
    char dir[] = "/tmp/dsyuserXXXXXX";
    char names[40][33];
    char want[40][33];
    char name[16], text[128], path[300];
    int nw = 0;
    if (!mkdtemp(dir)) {
        check("mkdtemp", 0, -1);
        return;
    }
    for (int i = 33; i >= 0; i--) {
        snprintf(name, sizeof name, "s%02d", i);
        if (i == 2) put(dir, name, "--lua-desync=fakedsplit:pos=1");
        else if (i == 10) put(dir, name, "--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000:repeats=1 --lua-desync=multisplit:pos=1,midsld");
        else {
            snprintf(text, sizeof text, "--lua-desync=multisplit:pos=1,%d", 10 + i);
            put(dir, name, text);
        }
    }
    put(dir, ".s99.tmp", "--lua-desync=multisplit:pos=1,99");
    put(dir, "S50", "--lua-desync=multisplit:pos=1,98");
    snprintf(path, sizeof path, "%s/s00a", dir);
    mkdir(path, 0700);
    put(dir, ".outside", "--lua-desync=multisplit:pos=1,97");
    snprintf(path, sizeof path, "%s/s00b", dir);
    if (symlink(".outside", path)) check("symlink", 0, -1);
    for (int i = 0; i < 34; i++)
        if (i != 2 && i != 10) snprintf(want[nw++], 33, "s%02d", i);
    memset(names, 0, sizeof names);
    size_t n = dsy_user_scan(dir, names, NULL, 32);
    check("scan count", 32, (long)n);
    int same = n == 32;
    for (int i = 0; same && i < 32; i++)
        if (strcmp(names[i], want[i])) same = 0;
    check("scan names in order without the bad two", 1, same);
    memset(names, 0, sizeof names);
    n = dsy_user_scan(dir, names, NULL, 5);
    check("scan cap 5", 5, (long)n);
    check_str("scan cap 5 first", "s00", names[0]);
    check_str("scan cap 5 skips s02", "s03", names[2]);
    check_str("scan cap 5 last", "s05", names[4]);
    {
        struct dsy_user us[5], ref;
        memset(us, 0, sizeof us);
        n = dsy_user_scan(dir, names, us, 5);
        check("scan hands back users", 5, (long)n);
        check_str("scan user 0 is s00", "1,10", us[0].prof.stage[0].pos);
        check_str("scan user 2 is s03", "1,13", us[2].prof.stage[0].pos);
        check("scan user 2 parsed", 0, dsy_user_parse("--lua-desync=multisplit:pos=1,13", &ref));
        check("scan user 2 ident", 1, us[2].ident == ref.ident);
        check_str("scan user 4 is s05", "1,15", us[4].prof.stage[0].pos);
    }
    put(dir, "s01b", "--lua-desync=multisplit:pos=1,11");
    put(dir, "s005", "--lua-desync=multisplit:pos=1,11");
    memset(names, 0, sizeof names);
    n = dsy_user_scan(dir, names, NULL, 40);
    check("scan duplicate of an earlier file dropped", 32, (long)n);
    check_str("scan earlier copy wins", "s005", names[1]);
    check_str("scan later original gone", "s03", names[2]);
    {
        long k, oom = 0;
        int bad = 0;
        size_t got = 0;
        char full[40][33];
        memcpy(full, names, sizeof full);
        for (k = 0;; k++) {
            allocs = 0;
            fail_at = k;
            memset(names, 0, sizeof names);
            errno = 0;
            got = dsy_user_scan(dir, names, NULL, 40);
            fail_at = -1;
            if (allocs <= k) break;
            if (got == (size_t)-1) {
                oom++;
                if (errno != ENOMEM) bad++;
            } else {
                int same = got == 32;
                for (int z = 0; same && z < 32; z++) same = !strcmp(names[z], full[z]);
                if (!same) bad++;
            }
        }
        check("scan under a failed allocation is -1 with ENOMEM or the full list", 0, bad);
        check("scan reports most failed allocations", 1, oom >= k - 1 && oom > 34);
        check("scan without failures", 32, (long)got);
    }
    check("scan missing dir", 0, (long)dsy_user_scan("/nonexistent/dsyuser", names, NULL, 32));
    snprintf(path, sizeof path, "%s/s00", dir);
    errno = 0;
    check("scan of a file in place of the dir fails", -1, (long)dsy_user_scan(path, names, NULL, 32));
    check("scan of a file in place of the dir says why", ENOTDIR, errno);
    snprintf(path, sizeof path, "rm -rf '%s'", dir);
    if (system(path) != 0) check("cleanup", 0, -1);
}

static void scan_skips_a_silver_duplicate(void) {
    char dir[] = "/tmp/dsyuserXXXXXX";
    char names[4][33];
    char path[300];
    if (!mkdtemp(dir)) {
        check("mkdtemp", 0, -1);
        return;
    }
    put(dir, "a-silver", "--lua-desync=fake:blob=public_tls_pattern:tcp_ts=-1000:repeats=1 --lua-desync=multisplit:pos=1,midsld --lua-init=\"public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=max.ru'),'experimental TLS SNI failed')\"");
    put(dir, "b-own", "--lua-desync=multisplit:pos=1,77");
    memset(names, 0, sizeof names);
    struct dsy_user_files f;
    size_t n = dsy_user_scan_files(dir, names, NULL, 4, &f);
    check("files rows for the silver case", 2, (long)f.n);
    if (f.n == 2) check("silver duplicate named by its own label", 1, strncmp(f.v[0].why, "same strategy as silver:", 24) == 0);
    dsy_user_files_free(&f);
    n = dsy_user_scan(dir, names, NULL, 4);
    check("scan skips a file equal to a Silver row", 1, (long)n);
    check_str("scan keeps the other file", "b-own", names[0]);
    snprintf(path, sizeof path, "rm -rf '%s'", dir);
    if (system(path) != 0) check("cleanup", 0, -1);
}

static void scan_files_reports_every_verdict(void) {
    char dir[] = "/tmp/dsyuserXXXXXX";
    char names[3][33];
    char path[300];
    struct dsy_user_files f;
    const char *g1 = "--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000:repeats=1 --lua-desync=multisplit:pos=1,midsld";
    if (!mkdtemp(dir)) {
        check("mkdtemp", 0, -1);
        return;
    }
    put(dir, "a-ok", "--lua-desync=multisplit:pos=1,71");
    put(dir, "b-bad", "--lua-desync=fakedsplit:pos=1");
    put(dir, "c-dupg", g1);
    put(dir, "d-dupu", "--lua-desync=multisplit:pos=1,71");
    put(dir, "e-ok", "--lua-desync=multisplit:pos=1,72");
    put(dir, "f-ok", "--lua-desync=multisplit:pos=1,73");
    put(dir, "g-late", "--lua-desync=multisplit:pos=1,74");
    put(dir, "H", "--lua-desync=multisplit:pos=1,75");
    put(dir, ".hidden", "--lua-desync=multisplit:pos=1,76");
    snprintf(path, sizeof path, "%s/z-link", dir);
    if (symlink("/etc/hostname", path)) check("symlink", 0, -1);
    memset(names, 0, sizeof names);
    size_t n = dsy_user_scan_files(dir, names, NULL, 3, &f);
    check("files count of valid", 3, (long)n);
    check("files rows without dotfile", 9, (long)f.n);
    if (f.n == 9) {
        check_str("row 0 name", "H", f.v[0].name);
        check("row 0 refused by name", -1, f.v[0].index);
        check_str("row 0 text kept", "--lua-desync=multisplit:pos=1,75", f.v[0].text);
        check_str("row 1 name", "a-ok", f.v[1].name);
        check("row 1 valid index", 0, f.v[1].index);
        check_str("row 1 no reason", "", f.v[1].why);
        check("row 2 refused", -1, f.v[2].index);
        check_str("row 2 reason", "stage 1: fakedsplit is not supported", f.v[2].why);
        check_str("row 2 text kept", "--lua-desync=fakedsplit:pos=1", f.v[2].text);
        check_str("row 3 reason", "same strategy as golden:1", f.v[3].why);
        check_str("row 4 reason", "same strategy as user:a-ok", f.v[4].why);
        check("row 5 valid index", 1, f.v[5].index);
        check("row 6 valid index", 2, f.v[6].index);
        check_str("row 7 name", "g-late", f.v[7].name);
        check_str("row 7 reason", "over the limit of 3", f.v[7].why);
        check_str("row 8 name", "z-link", f.v[8].name);
        check_str("row 8 reason", "not a regular file", f.v[8].why);
        check("row 8 no text", 1, f.v[8].text == NULL);
    }
    dsy_user_files_free(&f);
    check("files freed", 0, (long)f.n);
    check("no error for a readable dir", 0, f.err);
    dsy_user_scan_files("/nonexistent/dsyuser", names, NULL, 3, &f);
    check("missing dir reports ENOENT", ENOENT, f.err);
    snprintf(path, sizeof path, "%s/a-ok", dir);
    dsy_user_scan_files(path, names, NULL, 3, &f);
    check("a file as dir reports ENOTDIR", ENOTDIR, f.err);
    {
        char label[24];
        dsy_builtin_label(1, label, sizeof label);
        check_str("label golden 1", "golden:1", label);
        dsy_builtin_label(45, label, sizeof label);
        check_str("label golden 45", "golden:45", label);
        dsy_builtin_label(46, label, sizeof label);
        check_str("label silver 1", "silver:1", label);
        dsy_builtin_label(61, label, sizeof label);
        check_str("label silver 16", "silver:16", label);
    }
    snprintf(path, sizeof path, "rm -rf '%s'", dir);
    if (system(path) != 0) check("cleanup", 0, -1);
}

int main(void) {
    every_golden_row_is_sane();
    scan_files_reports_every_verdict();
    canon_text_is_fixed();
    ident_is_fnv_over_joined_canon();
    parse_stage_is_exported();
    forum_paste_takes_the_tls_section();
    a_skipped_section_does_not_name_its_skipped_stages();
    plain_line_has_an_empty_note();
    quoting_crlf_and_continuations();
    quoted_lua_init_keeps_the_sni();
    same_struct_same_ident();
    hostlist_is_applied_to_every_name();
    second_tls_section_is_reported();
    payload_filters_the_stages_after_it();
    tcp_filter_must_hold_443();
    daemon_options_are_ignored_and_named();
    refusals_name_the_token();
    blob_names_served_are_pinned();
    numeric_position_cuts_any_longer_hello();
    what_zapret2_reads_otherwise_is_refused();
    markers_zapret2_knows_are_accepted();
    stage_name_wins_over_the_init_name();
    an_init_is_read_as_one_assignment();
    a_name_too_long_is_called_so();
    a_decoy_not_older_is_refused();
    a_long_payload_list_is_read_whole();
    own_flow_stages();
    allocation_failure_is_reported();
    names();
    scan_takes_the_first_32_valid();
    scan_skips_a_silver_duplicate();
    return unit_done("dsyusermatch");
}
