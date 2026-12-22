#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "unit.h"
#include "dsy-stage.h"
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
    long full = (long)strlen(out);
    check("canon too small gives the full length", full, (long)dsy_stage_canon(&p.stage[1], out, 20));
    check_str("canon too small cuts", "multisplit:blob=:sn", out);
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
    check("stage parses", 0, dsy_test_stage("--lua-desync=multisplit:pos=1,midsld:seqovl=3", NULL, &s));
    check("stage kind", DSY_MULTISPLIT, s.kind);
    check_str("stage seqovl", "3", s.seqovl);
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
    check("whole line in single quotes", 0, parse("'--qnum=1 --lua-desync=multisplit:pos=3'", &u));
    check_str("single whole line pos", "3", u.prof.stage[0].pos);
    check("quote mid token", 0, parse("--lua-desync=\"multisplit:pos=1,midsld\"", &u));
    check_str("quote mid token pos", "1,midsld", u.prof.stage[0].pos);
    check("tabs and newlines separate", 0, parse("\t--lua-desync=fake:blob=fake_default_tls:tcp_md5\n\n--lua-desync=multidisorder:pos=1\n", &u));
    check("tabs stages", 2, u.prof.nstages);
    check("whole quoted line keeps nested quotes", 0,
          parse("\"--lua-init=public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=x.com'),'e') "
                "--lua-desync=fake:blob=public_tls_pattern:tcp_ts=-1000 --lua-desync=multisplit:pos=1\"", &u));
    check_str("whole quoted line sni", "x.com", u.prof.stage[0].sni);
    check("whole quoted line with a lone quote", 0, parse("\"--comment='a b --lua-desync=multisplit:pos=1\"", &u));
    check_has("lone quote option named", "--comment ignored", u.note);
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
    dsy_test_stage("--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000", NULL, &p.stage[0]);
    dsy_test_stage("--lua-desync=multisplit:pos=1", NULL, &p.stage[1]);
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
          parse("--filter-tcp=80 --payload=http_req --lua-desync=multisplit:pos=5 --new --payload=tls_client_hello,http_req --lua-desync=multisplit:pos=2", &u));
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
          parse("--filter-tcp=80 --payload=http_req --lua-desync=multisplit:pos=5 --new --lua-desync=multisplit:pos=2", &u));
    check_str("new profile stage taken", "2", u.prof.stage[0].pos);
    check_str("new profile first section named", "section 1 skipped", u.note);
    check("only http stages refused", -1, parse("--payload=http_req,quic_initial --lua-desync=multisplit:pos=5", &u));
    check_str("only http stages why", "section 1 takes the tls traffic and changes nothing in the hello", u.why);
}

static void daemon_options_are_ignored_and_named(void) {
    struct dsy_user u;
    check("daemon options accepted", 0, parse("nfqws2 --qnum=200 --fwmark=0x40000000 --lua-desync=multisplit:pos=1,midsld", &u));
    check_has("nfqws2 named", "nfqws2 ignored", u.note);
    check_has("qnum named", "--qnum ignored", u.note);
    check_has("fwmark named", "--fwmark ignored", u.note);
    check_str("daemon options pos", "1,midsld", u.prof.stage[0].pos);
    static const char *const many[] = {
        "--pidfile", "--user", "--uid", "--ctrack-timeouts", "--ctrack-disable", "--payload-disable", "--server", "--ipcache-lifetime",
        "--ipcache-hostname", "--fastpath-workaround", "--reasm-disable", "--writable", "--lua-gc", "--name", "--cookie", "--filter-ssid",
        "--filter-mark", "--in-range", "--wf-tcp-out", "--wf-raw-part"};
    char text[4096];
    size_t k = 0;
    for (int i = 0; i < 100; i++) k += (size_t)snprintf(text + k, sizeof text - k, "%s=1 ", many[i % 20]);
    snprintf(text + k, sizeof text - k, "--lua-desync=multisplit:pos=1");
    check("many ignored options accepted", 0, parse(text, &u));
    check("note bounded", 1, strlen(u.note) < sizeof u.note);
    check_has("note starts with the first", "--pidfile ignored; --user ignored; ", u.note);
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
    refused("oob", "--lua-desync=oob:urp=midsld:tcp_ts=-1000", "stage 1: oob is not supported");
    refused("fake without fooling", "--lua-desync=fake:blob=fake_default_tls:repeats=1 --lua-desync=multisplit:pos=1", "tcp_ts");
    refused("hostfakesplit without fooling", "--lua-desync=hostfakesplit:host=a.com", "tcp_ts");
    refused("decoy multisplit without fooling", "--lua-desync=multisplit:blob=fake_default_tls:pos=2:nodrop --lua-desync=multisplit:pos=1", "tcp_ts");
    refused("fake without blob", "--lua-desync=fake:tcp_ts=-1000 --lua-desync=multisplit:pos=1", "blob");
    refused("fooling on real segments", "--lua-desync=multisplit:pos=1:tcp_seq=5", "tcp_seq");
    refused("md5 on real segments", "--lua-desync=multidisorder:pos=1:tcp_md5", "tcp_md5");
    refused("repeats 261", "--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000:repeats=261 --lua-desync=multisplit:pos=1", "repeats=261");
    refused("repeats 0", "--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000:repeats=0 --lua-desync=multisplit:pos=1", "repeats=0");
    refused("no cut", "--lua-desync=multisplit:pos=midsld+9999", "pos=midsld+9999");
    refused("no cut on markers", "--lua-desync=multisplit:pos=0,midsld+9999,-9999", "pos=0,midsld+9999,-9999");
    refused("repeats twice", "--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000:repeats=2:repeats=0 --lua-desync=multisplit:pos=1",
            "repeats given twice");
    refused("tcp_md5 twice", "--lua-desync=fake:blob=fake_default_tls:tcp_md5:tcp_md5 --lua-desync=multisplit:pos=1",
            "tcp_md5 given twice");
    refused("early_unfooled_fake_is_refused", "--lua-desync=fake:blob=fake_default_tls --lua-desync=multisplit:pos=1", "stage 1: ");
    refused("strategy_that_does_nothing_is_refused", "--lua-desync=multisplit:pos=method+2", "pos=method+2");
    refused("empty", "", "--lua-desync=");
    refused("blank", " \r\n\t", "--lua-desync=");
    refused("no lua-desync", "nfqws2 --qnum=200", "--lua-desync=");
    struct dsy_user u;
    check("NULL text refused", -1, dsy_user_parse(NULL, &u));
}

static void every_stage_is_kept(void) {
    struct dsy_user u;
    char text[1024];
    size_t n = 0;
    check("a fake alone", 0, parse("--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000", &u));
    check("a split after a split", 0, parse("--lua-desync=multisplit:pos=1 --lua-desync=multisplit:pos=2", &u));
    check("a split after a split: stages", 2, u.prof.nstages);
    check("190 repeats", 0, parse("--lua-desync=fake:blob=fake_default_tls:tcp_md5:repeats=190 --lua-desync=multisplit:pos=1", &u));
    check("190 repeats: the count", 190, u.prof.stage[0].repeats);
    for (int i = 0; i < 8; i++) n += (size_t)snprintf(text + n, sizeof text - n, "--lua-desync=multisplit:pos=%d ", i + 1);
    check("eight stages", 0, parse(text, &u));
    check("eight stages: the count", 8, u.prof.nstages);
    check_str("eight stages: the last", "8", u.prof.stage[7].pos);
    snprintf(text + n, sizeof text - n, "--lua-desync=multisplit:pos=9");
    refused("ninth_stage_is_refused", text, "9 stages, at most 8");
}

static void an_unfooled_decoy_is_allowed_behind_the_hello(void) {
    struct dsy_user u;
    check("unfooled fake after the split", 0, parse("--lua-desync=multisplit:pos=1 --lua-desync=fake:blob=fake_default_tls", &u));
    refused("unfooled fake before the split", "--lua-desync=fake:blob=fake_default_tls --lua-desync=multisplit:pos=1", "stage 1: ");
    refused("unfooled fake after a nodrop decoy split",
            "--lua-desync=multisplit:blob=fake_default_tls:tcp_md5:pos=2:nodrop --lua-desync=fake:blob=fake_default_tls "
            "--lua-desync=multisplit:pos=1", "stage 2: ");
    refused("too many packets", "--lua-desync=multisplit:pos=1:repeats=151", "300 packets");
    check("an overlap that ends with the segment before it", 0,
          parse("--lua-desync=fakeddisorder:pos=1447:seqovl=1400:nofake1:nofake2:nofake3:nofake4 --lua-desync=fake:blob=stun", &u));
}

static void a_strategy_no_hello_survives_is_refused(void) {
    static const struct { int seq, instead; } kept[] = {{1, -10000}, {679, -10000}, {680, -680}, {10000, -10000}, {65536, -65536}, {367655, -367655}, {999999, -999999}};
    struct dsy_user u;
    for (size_t i = 0; i < sizeof kept / sizeof *kept; i++) {
        char text[160], why[160];
        snprintf(text, sizeof text, "--lua-desync=fake:blob=fake_default_tls:tcp_seq=%d --lua-desync=multisplit:pos=1", kept[i].seq);
        snprintf(why, sizeof why, "stage 1: tcp_seq=%d: the server keeps the decoy, an upload past %d bytes is corrupted; use tcp_seq=%d",
                 kept[i].seq, kept[i].seq, kept[i].instead);
        refused("server_keeps_a_decoy_ahead", text, why);
        snprintf(text, sizeof text, "--lua-desync=fake:blob=fake_default_tls:tcp_seq=%d --lua-desync=multisplit:pos=1", kept[i].instead);
        check("the advice is accepted", 0, parse(text, &u));
        snprintf(text, sizeof text, "--lua-desync=fake:blob=fake_default_tls:tcp_seq=%d:tcp_ts=-1000 --lua-desync=multisplit:pos=1", kept[i].seq);
        check("a decoy ahead with an old timestamp", 0, parse(text, &u));
        snprintf(text, sizeof text, "--lua-desync=fake:blob=fake_default_tls:tcp_seq=%d:tcp_md5 --lua-desync=multisplit:pos=1", kept[i].seq);
        check("a decoy ahead with a digest", 0, parse(text, &u));
    }
    check("a decoy past the window", 0, parse("--lua-desync=fake:blob=fake_default_tls:tcp_seq=1000000 --lua-desync=multisplit:pos=1", &u));
    refused("a name kept ahead", "--lua-desync=hostfakesplit:tcp_seq=3", "use tcp_seq=-10000");
    refused("the second decoy kept", "--lua-desync=fake:blob=stun:tcp_md5 --lua-desync=fake:blob=0x4142:tcp_seq=2 --lua-desync=multisplit:pos=1",
            "stage 2: tcp_seq=2: the server keeps the decoy, an upload past 2 bytes is corrupted; use tcp_seq=-2");
    refused("the second decoy kept, too long to move below", "--lua-desync=fake:blob=stun:tcp_md5 --lua-desync=fake:blob=fake_default_tls:tcp_seq=679 --lua-desync=multisplit:pos=1",
            "stage 2: tcp_seq=679: the server keeps the decoy, an upload past 679 bytes is corrupted; use tcp_seq=-10000");
    refused("a decoy one tick newer is no newer", "--lua-desync=fake:blob=fake_default_tls:tcp_seq=-5:tcp_ts=1 --lua-desync=multisplit:pos=1",
            "stage 1: tcp_seq=-5: the end of the decoy would reach the server as data");
    refused("the decoy of a stage with a fill", "--lua-desync=fakeddisorder:pos=2:seqovl=1:tcp_seq=-1",
            "stage 1: tcp_seq=-1: the end of the decoy would reach the server as data");
    refused("the advice does not answer for a later stage",
            "--lua-desync=fake:blob=fake_default_tls:tcp_seq=2000 --lua-desync=fake:blob=fake_default_tls:tcp_seq=-5 --lua-desync=multisplit:pos=1",
            "stage 1: tcp_seq=2000: the server keeps the decoy, an upload past 2000 bytes is corrupted; use tcp_seq=-2000");
    refused("the end of a decoy", "--lua-desync=fake:blob=fake_default_tls:tcp_seq=-100 --lua-desync=multisplit:pos=1",
            "stage 1: tcp_seq=-100: the end of the decoy would reach the server as data");
    refused("a fill the server reads", "--lua-desync=tcpseg:pos=100,-1:seqovl=150",
            "stage 1: seqovl=150: its fill would reach the server as data");
    refused("a fill of zeros the server reads", "--lua-desync=tcpseg:pos=1450,1500:seqovl=5",
            "stage 1: seqovl=5: its fill would reach the server as data");
    refused("kept once the hello is read", "--lua-desync=multisplit:pos=1 --lua-desync=fake:blob=0x41:tcp_seq=999999",
            "stage 2: tcp_seq=999999: the server keeps the decoy, an upload past 999999 bytes is corrupted; use tcp_seq=-999999");
    refused("a decoy longer than the hello", "--lua-desync=multisplit:pos=1 --lua-desync=fake:blob=0x41:tcp_seq=2000",
            "stage 2: tcp_seq=2000: the server keeps the decoy, an upload past 2000 bytes is corrupted; use tcp_seq=-2000");
    refused("over 64 segments", "--lua-desync=multisplit:pos=1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23:nodrop "
            "--lua-desync=multisplit:pos=1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23:nodrop "
            "--lua-desync=multisplit:pos=1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23", "more than 64 segments");
    refused("no name in the blob", "--lua-desync=hostfakesplit:blob=stun:tcp_md5", "stage 1: blob=stun has no host name to split at");
    refused("a lone drop", "--lua-desync=drop", "the hello is dropped and never sent");
    check("a lone drop: no hint of a split", -1, parse("--lua-desync=drop", &u));
    check("a lone drop: no hint of a split", 1, strstr(u.why, "nodrop") == NULL);
    check("a cut only a long hello has", 0, parse("--lua-desync=multisplit:pos=-700", &u));
}

static void what_zapret2_reads_otherwise_is_refused(void) {
    refused("unknown marker", "--lua-desync=multisplit:pos=1,hostname", "pos=1,hostname");
    refused("sni is no marker", "--lua-desync=multisplit:pos=1,sni", "pos=1,sni");
    refused("empty marker", "--lua-desync=multisplit:pos=1,", "pos=1,");
    refused("marker without a number", "--lua-desync=multisplit:pos=1,host+", "pos=1,host+");
    refused("marker over 16 bits", "--lua-desync=multisplit:pos=1,32768", "pos=1,32768");
    refused("tls_mod sni variable", "--lua-desync=fake:blob=fake_default_tls:tls_mod=sni=%x:tcp_md5 --lua-desync=multisplit:pos=1",
            "tls_mod=sni=%x");
    refused("init of another name", "\"--lua-init=other=tls_mod(fake_default_tls,'sni=a.com')\" "
            "--lua-desync=fake:blob=public_tls_pattern:tcp_md5 --lua-desync=multisplit:pos=1", "public_tls_pattern");
    refused("hostfakesplit of a decoy", "--lua-desync=hostfakesplit:blob=fake_default_tls:tcp_md5", "blob=fake_default_tls");
    refused("hello dropped and never sent", "--lua-desync=multisplit:blob=fake_default_tls:tcp_md5:pos=2", "nodrop");
}

static void markers_zapret2_knows_are_accepted(void) {
    static const char *const pos[] = {"host", "endhost-1", "midsld+1", "sniext+1", "extlen", "1,sld", "1,endsld+1", "1,method+2", "-1", "1,-32768", "+3"};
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
        int mods;
    } row[] = {
        {"--lua-init=\"public_tls_pattern=tls_mod(fake_default_tls,'sni=a.com,rnd')\"", "a.com", NULL, DSY_RND},
        {"--lua-init=\"public_tls_pattern=fake_default_tls;other=tls_mod(fake_default_tls,'sni=x.com')\"", NULL, "--lua-init form", 0},
        {"--lua-init=\"if public_tls_pattern==nil then public_tls_pattern=tls_mod(fake_default_tls,'sni=a.com') end\"", NULL, "--lua-init form", 0},
        {"--lua-init=\"public_tls_pattern=tls_mod(fake_default_tls,'sni=a.com') assert(#public_tls_pattern==677)\"", NULL, "--lua-init form", 0},
        {"'--lua-init=-- public_tls_pattern=tls_mod(fake_default_tls,\"sni=a.com\")'", NULL, "without a --lua-init", 0},
        {"'--lua-init=if false then public_tls_pattern=tls_mod(fake_default_tls,\"sni=a.com\") end'", NULL, "--lua-init form", 0},
        {"'--lua-init=x=1 --[[ public_tls_pattern=tls_mod(fake_default_tls,\"rnd\") ]] public_tls_pattern=tls_mod(fake_default_tls,\"sni=a.com\")'", "a.com", NULL, 0},
        {"'--lua-init=x=1 --[[ public_tls_pattern=1'", NULL, "Lua code is not run", 0},
        {"'--lua-init=--[=[\npublic_tls_pattern=tls_mod(fake_default_tls,\"sni=a.com\")\n]=]'", NULL, "Lua code is not run", 0},
        {"'--lua-init=public_tls_pattern=tls_mod(fake_default_tls,\"sni=a.com\") -- it is\n y = \"it\\\"s\"; z=nil'", "a.com", NULL, 0},
        {"'--lua-init=public_tls_pattern=tls_mod(fake_default_tls,\"sni=a.com\") y=1 y=1+2'", NULL, "--lua-init form", 0},
        {"'--lua-init=public_tls_pattern=tls_mod(fake_default_tls,\"sni=a.com\") y=not y'", NULL, "--lua-init form", 0},
        {"'--lua-init=x=\"y'", NULL, "Lua code is not run", 0},
        {"--lua-init=\"public_tls_pattern=tls_mod(fake_default_tls,'sni=a.com')\" --lua-init=public_tls_pattern_2=1", "a.com", NULL, 0},
        {"--lua-init=\"public_tls_pattern=tls_mod(fake_default_tls,'sni=a.com')\" --lua-init=my_public_tls_pattern=1", "a.com", NULL, 0},
        {"--lua-init=\"public_tls_pattern=tls_mod(fake_default_tls,'sni=a.com')\" "
         "--lua-init=\"public_tls_pattern=tls_mod(public_tls_pattern,'rnd')\"", "a.com", NULL, DSY_RND},
        {"--lua-init=\"public_tls_pattern=tls_mod(tls_mod(fake_default_tls,'sni=a.com'),'rnd')\"", NULL, "--lua-init form", 0},
        {"--lua-init=\"public_tls_pattern=tls_mod(fake_default_tls,'sni=a.com',x)\"", NULL, "--lua-init form", 0},
        {"--lua-init=\"public_tls_pattern=tls_mod(fake_default_tls,'sni=a.com')..x\"", NULL, "--lua-init form", 0},
        {"--lua-init=\"public_tls_pattern = assert( tls_mod(fake_default_tls,'sni=a.com'),'e')\"", "a.com", NULL, 0},
        {"--lua-init=\"public_tls_pattern=tls_mod(fake_default_tls,'sni=a.com')\" "
         "--lua-init=\"public_tls_pattern=tls_mod(fake_default_tls,'sni=b.com')\"", "b.com", NULL, 0},
        {"--lua-init=\"public_tls_pattern=tls_mod(fake_default_tls,'sni="
         "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa')\"", NULL, "over 63 characters", 0},
        {"--lua-init=\"other=1\"", NULL, "without a --lua-init", 0},
        {"", NULL, "without a --lua-init", 0},
        {"--lua-init=\"public_tls_pattern=fake_default_tls\"", NULL, "--lua-init form", 0},
        {"--lua-init=\"public_tls_pattern=tls_mod(fake_default_tls,'sni=a.com') or x\"", NULL, "--lua-init form", 0},
        {"--lua-init=\"public_tls_pattern=tls_mod(fake_default_tls,'sni=a.com')\" "
         "--lua-init=\"if 1==2 then public_tls_pattern=tls_mod(fake_default_tls,'sni=b.com') end\"", NULL, "--lua-init form", 0},
        {"--lua-init=\"local public_tls_pattern=tls_mod(fake_default_tls,'sni=a.com')\"", NULL, "Lua code is not run", 0},
        {"--lua-init=\"fake=multisplit\"", NULL, "Lua code is not run", 0},
        {"--lua-init=\"desync.x=1\"", NULL, "Lua code is not run", 0},
        {"--lua-init=\"dofile 'x'\"", NULL, "Lua code is not run", 0},
        {"--lua-init=\"a,public_tls_pattern=1,2\"", NULL, "Lua code is not run", 0},
    };
    for (size_t i = 0; i < sizeof row / sizeof *row; i++) {
        struct dsy_user u;
        char text[400];
        snprintf(text, sizeof text, "%s %s", row[i].init, stage);
        check(row[i].init, row[i].sni ? 0 : -1, parse(text, &u));
        if (row[i].sni) check("init mods", row[i].mods, u.prof.stage[0].mods);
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
    refused("host of 64", "--lua-desync=hostfakesplit:host=" N32 N32 ":tcp_md5", "host= is over 63 characters");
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
            "section 1 takes the tls traffic");
    refused("a cut word is no empty",
            "--payload=http_req,http_reply,quic_initial,stun,dht,empty_ack --lua-desync=multisplit:pos=2",
            "unknown name empty_ack");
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
    r = dsy_user_parse("--lua-desync=oob:urp=1", &u);
    fail_at = -1;
    check("a refusal under a failed allocation reports -2", -2, r);
    check_str("out of memory why", "out of memory", u.why);
}

static void blob_names_served_are_pinned(void) {
    struct dsy_hello h;
    uint8_t out[4096];
    size_t n;
    dsy_hello_parse(dsy_hello_rutracker, sizeof dsy_hello_rutracker, &h);
    check("dsy_blob serves fake_default_tls", 0, dsy_blob(&h, "fake_default_tls", "", 0, out, sizeof out, &n));
    check("dsy_blob serves reasm_data", 0, dsy_blob(&h, "reasm_data", "", 0, out, sizeof out, &n));
    check("dsy_blob refuses public_tls_pattern", DSY_BLOB_SYSTEM, dsy_blob(&h, "public_tls_pattern", "", 0, out, sizeof out, &n));
    struct dsy_user u;
    check("user reasm_data accepted", 0, parse("--lua-desync=fake:blob=reasm_data:tls_mod=sni=a.com:tcp_ts=-1000 --lua-desync=multisplit:pos=1", &u));
    check_str("user reasm_data blob", "reasm_data", u.prof.stage[0].blob);
}

#define SPLIT " --lua-desync=multisplit:pos=1"

static struct dsy_user parsed(const char *what, const char *text) {
    struct dsy_user u;
    check(what, 0, parse(text, &u));
    if (u.why[0]) printf("     %s\n", u.why);
    return u;
}

static void blob_files_are_found_by_base_name(void) {
    static const char *const where[] = {"@/opt/etc/nfqws2/blobs/tls_clienthello_vk_com.bin", "@tls_clienthello_vk_com.bin",
                                        "@/opt/zapret2/files/fake/tls_clienthello_vk_com.bin", "@../x/tls_clienthello_vk_com"};
    char text[300];
    for (size_t i = 0; i < sizeof where / sizeof *where; i++) {
        struct dsy_user u;
        snprintf(text, sizeof text, "--blob=vk:%s --lua-desync=fake:blob=vk:tcp_md5" SPLIT, where[i]);
        u = parsed(where[i], text);
        check_str("blob_files_are_found_by_base_name", "tls_clienthello_vk_com", u.prof.stage[0].blob);
        check_str("a shipped file is not needed", "", u.need);
    }
}

static void a_file_not_shipped_is_named(void) {
    struct dsy_user u;
    refused("a_file_not_shipped_is_named", "--blob=my:@/opt/x/my_tls.bin --lua-desync=fake:blob=my:tcp_md5" SPLIT,
            "stage 1: needs the file my_tls.bin");
    parse("--blob=my:@/opt/x/my_tls.bin --lua-desync=fake:blob=my:tcp_md5" SPLIT, &u);
    check_str("the field holds the bare file name", "my_tls.bin", u.need);
    parse("--lua-desync=fake:blob=tls_max:tcp_md5" SPLIT, &u);
    check_str("a name without a definition", "tls_max", u.need);
    check_str("a name without a definition: why", "stage 1: needs the file tls_max", u.why);
    parse("--lua-desync=fake:blob=0x0:tcp_md5" SPLIT, &u);
    check_str("other refusals leave the field empty", "", u.need);
    parse("--blob=my:@/x/my.bin --lua-desync=multisplit:pos=1:seqovl=5:seqovl_pattern=my", &u);
    check_str("a pattern needs its file too", "my.bin", u.need);
    parse("--blob=my:@/x/my.bin --lua-desync=multidisorder:pos=1:seqovl=#my", &u);
    check_str("a length needs its file too", "my.bin", u.need);
    u = parsed("a definition nobody uses needs nothing", "--blob=my:@/x/my.bin --lua-desync=multisplit:pos=1");
    refused("a definition without a value", "--blob=my --lua-desync=multisplit:pos=1", "--blob=my");
}

static void optional_blob_skips_its_stage(void) {
    struct dsy_user u = parsed("optional blob", "--lua-desync=fake:blob=tls_max:optional:tcp_md5" SPLIT);
    check("optional blob: stages", 1, u.prof.nstages);
    check_str("optional blob: note", "stage 1 skipped: no blob tls_max", u.note);
    u = parsed("optional pattern", "--lua-desync=multisplit:pos=1:seqovl=5:seqovl_pattern=tls_max:optional");
    check_str("optional pattern: zeros", "", u.prof.stage[0].pattern);
    check_str("optional pattern: note", "stage 1: no blob tls_max, zeros in its place", u.note);
}

static void hex_blobs(void) {
    char text[300], big[98];
    struct dsy_user u = parsed("hex blob", "--lua-desync=fake:blob=0x00AbFf:tcp_md5" SPLIT);
    check_str("hex blob in lower case", "0x00abff", u.prof.stage[0].blob);
    u = parsed("defined hex blob", "--blob=z:0x00ABFF --lua-desync=fake:blob=z:tcp_md5" SPLIT);
    check_str("defined hex blob in place", "0x00abff", u.prof.stage[0].blob);
    refused("odd hex", "--lua-desync=fake:blob=0x001:tcp_md5" SPLIT, "0x001: an odd number");
    refused("empty hex", "--lua-desync=fake:blob=0x:tcp_md5" SPLIT, "0x: no bytes");
    refused("not hex", "--lua-desync=fake:blob=0x0g:tcp_md5" SPLIT, "0x0g: not hex");
    refused("odd defined hex", "--blob=z:0x001 --lua-desync=fake:blob=z:tcp_md5" SPLIT, "0x001: an odd number");
    memset(big, '1', 96);
    big[94] = 0;
    snprintf(text, sizeof text, "--lua-desync=fake:blob=0x%s:tcp_md5" SPLIT, big);
    parsed("47 bytes of hex", text);
    big[94] = '1';
    big[96] = 0;
    snprintf(text, sizeof text, "--lua-desync=fake:blob=0x%s:tcp_md5" SPLIT, big);
    refused("hex_over_47_bytes_is_refused", text, "over 47 bytes");
}

static void hash_name_is_the_blob_length(void) {
    struct dsy_user u = parsed("#name", "--lua-desync=multidisorder:pos=900:seqovl=#fake_default_tls --lua-desync=multisplit:pos=1");
    check_str("hash_name_is_the_blob_length", "680", u.prof.stage[0].seqovl);
    u = parsed("#name of a made blob", "\"--lua-init=pat=tls_mod(fake_default_tls,'sni=a.com')\" "
               "--lua-desync=multisplit:pos=1:seqovl=#pat:seqovl_pattern=pat");
    check_str("#name of a made blob", "668", u.prof.stage[0].seqovl);
    check_str("the made blob is the pattern", "a.com", u.prof.stage[0].pattern_sni);
    u = parsed("-#name", "--lua-desync=multisplit:pos=1:seqovl=-#stun");
    check_str("a negative overlap is none", "0", u.prof.stage[0].seqovl);
    refused("#reasm_data", "--lua-desync=multisplit:pos=1:seqovl=#reasm_data", "seqovl=#reasm_data");
    refused("#name in a position", "--lua-desync=multisplit:pos=#stun", "pos=#stun");
    refused("%name", "--lua-desync=fake:blob=%x:tcp_md5" SPLIT, "blob=%x");
}

static void seqovl_marker_only_where_zapret2_reads_one(void) {
    struct dsy_user u = parsed("marker on multidisorder", "--lua-desync=multidisorder:pos=1,midsld:seqovl=midsld-1");
    check_str("marker on multidisorder is kept", "midsld-1", u.prof.stage[0].seqovl);
    refused("marker on multisplit", "--lua-desync=multisplit:pos=midsld:seqovl=midsld-1", "multisplit takes a number here");
}

static void tls_mod_lists(void) {
    struct dsy_user u = parsed("tls_mod list", "--lua-desync=fake:blob=fake_default_tls:tls_mod=rnd,sni=a.com,dupsid,padencap:tcp_md5" SPLIT);
    check("tls_mod list: mods", DSY_RND | DSY_DUPSID | DSY_PADENCAP, u.prof.stage[0].mods);
    check_str("tls_mod list: name", "a.com", u.prof.stage[0].sni);
    u = parsed("init drops what needs the hello", "\"--lua-init=pat=tls_mod(fake_default_tls,'rnd,dupsid,padencap,rndsni')\" "
               "--lua-desync=fake:blob=pat:tcp_md5" SPLIT);
    check("init drops what needs the hello: mods", DSY_RND | DSY_RNDSNI, u.prof.stage[0].mods);
    u = parsed("luaexec keeps it", "\"--lua-desync=luaexec:code=desync.pat=tls_mod(fake_default_tls,'rnd,dupsid',desync.reasm_data)\" "
               "--lua-desync=fake:blob=pat:tcp_md5" SPLIT);
    check("luaexec keeps it: mods", DSY_RND | DSY_DUPSID, u.prof.stage[0].mods);
    check("luaexec is no stage", 2, u.prof.nstages);
    refused("unknown tls_mod", "--lua-desync=fake:blob=fake_default_tls:tls_mod=rnd,foo:tcp_md5" SPLIT, "stage 1: tls_mod=foo is not supported");
    refused("tls_mod over a luaexec blob", "\"--lua-desync=luaexec:code=desync.pat=tls_mod(fake_default_tls,'rnd',desync.reasm_data)\" "
            "--lua-desync=fake:blob=pat:tls_mod=sni=a.com:tcp_md5" SPLIT, "made by luaexec");
}

static void free_lua_is_refused_by_name(void) {
    struct dsy_user u;
    refused("free_lua_is_refused_by_name", "\"--lua-init=os.execute('x')\" --lua-desync=multisplit:pos=1", "Lua code is not run: os.execute('x')");
    refused("free luaexec", "--lua-desync=luaexec:code=desync.x=1 --lua-desync=multisplit:pos=1", "stage 1: Lua code is not run: desync.x=1");
    refused("lua behind a known call", "\"--lua-init=a=tls_mod(fake_default_tls,'rnd');b()\" --lua-desync=multisplit:pos=1", "Lua code is not run");
    u = parsed("a script of one's own", "--lua-init=@/opt/my.lua --lua-init=@/opt/zapret-antidpi.lua --lua-desync=multisplit:pos=1");
    check_str("a script of one's own: note", "--lua-init=my.lua ignored", u.note);
}

static void stage_payload_argument_and_negation(void) {
    struct dsy_user u = parsed("payload=~http_req", "--lua-desync=fake:blob=stun:tcp_md5:payload=~http_req" SPLIT);
    check("payload=~http_req acts on the hello", 2, u.prof.nstages);
    u = parsed("payload=~tls_client_hello", "--lua-desync=fake:blob=stun:tcp_md5:payload=~tls_client_hello,empty" SPLIT);
    check("payload=~tls_client_hello does not", 1, u.prof.nstages);
    check_str("payload=~tls_client_hello: note", "stage 1 skipped: payload ~tls_client_hello,empty", u.note);
    u = parsed("payload=http_req", "--lua-desync=fake:blob=stun:tcp_md5:payload=http_req" SPLIT);
    check("payload=http_req does not", 1, u.prof.nstages);
    refused("payload=empty", "--lua-desync=fake:blob=stun:tcp_md5:payload=empty" SPLIT, "payload=empty");
    refused("--payload=~x", "--payload=~http_req --lua-desync=multisplit:pos=1", "--payload=~http_req: nfqws2 takes ~ only");
}

static void what_is_read_but_not_run_is_refused_by_name(void) {
    refused("tcp_nop_del_is_refused_by_name", "--lua-desync=fake:blob=stun:tcp_md5:tcp_nop_del" SPLIT, "stage 1: tcp_nop_del is not supported");
    refused("tcp_flags_set", "--lua-desync=fake:blob=stun:tcp_md5" SPLIT " --lua-desync=multisplit:pos=2:tcp_flags_set=FIN", "stage 3: tcp_flags_set would hit the real segments");
}

#define DECOY "--lua-desync=fake:blob=fake_default_tls:"

static void odd_options_are_read(void) {
    static const struct {
        const char *arg;
        struct dsy_odd want;
        const char *canon, *note;
    } row[] = {
        {"badsum", {.badsum = 1}, ":badsum", "badsum: some large sites take the decoy for data"},
        {"badsum=0", {.badsum = 1}, ":badsum", "badsum: some large sites take the decoy for data"},
        {"tcp_ack=-66000", {.ack = -66000}, ":tcp_ack=-66000", ""},
        {"tcp_ack=+5", {.ack = 5}, ":tcp_ack=5", ""},
        {"tcp_flags_unset=ACK", {.unset = 0x10}, ":tcp_flags_unset=16", ""},
        {"tcp_flags_set=SYN", {.set = 2}, ":tcp_flags_set=2", "tcp_flags_set=SYN: some large sites reset the connection"},
        {"tcp_flags_set=syn,Fin,,push,urg,ece,cwr:tcp_flags_unset=psh,rst", {.set = 0xeb, .unset = 0x0c},
         ":tcp_flags_set=235:tcp_flags_unset=12", "tcp_flags_set=SYN: some large sites reset the connection"},
        {"ip_ttl=4", {.ttl = 4}, ":ip_ttl=4", "ip_ttl=4: only for a server farther away than that"},
        {"ip_ttl=4:tcp_md5", {.ttl = 4}, ":ip_ttl=4", ""},
        {"ip_ttl=255:tcp_md5", {.ttl = 255}, ":ip_ttl=255", ""},
        {"tcp_ack=-1:tcp_flags_set=PSH:tcp_md5", {.ack = -1, .set = 8}, ":tcp_ack=-1:tcp_flags_set=8", ""},
        {"ip_ttl=4:badsum", {.badsum = 1, .ttl = 4}, ":badsum:ip_ttl=4",
         "badsum: some large sites take the decoy for data; ip_ttl=4: only for a server farther away than that"},
        {"ip_ttl=4:tcp_seq=1000000", {.ttl = 4}, ":ip_ttl=4", ""},
        {"badsum:tcp_ts=-600000", {.badsum = 1}, ":badsum", ""},
        {"badsum:tcp_md5", {.badsum = 1}, ":badsum", ""},
        {"badsum:tcp_ack=-66000", {.badsum = 1, .ack = -66000}, ":badsum:tcp_ack=-66000", ""},
        {"badsum:tcp_seq=1000000", {.badsum = 1}, ":badsum", ""},
        {"ip_ttl=70:badsum", {.badsum = 1, .ttl = 70}, ":badsum:ip_ttl=70", "badsum: some large sites take the decoy for data"},
        {"ip_ttl=63:badsum", {.badsum = 1, .ttl = 63}, ":badsum:ip_ttl=63",
         "badsum: some large sites take the decoy for data; ip_ttl=63: only for a server farther away than that"},
        {"tcp_seq=5000:tcp_ack=-66000", {.ack = -66000}, ":tcp_ack=-66000", ""},
        {"tcp_ts=-1:tcp_flags_unset=ACK", {.unset = 0x10}, ":tcp_flags_unset=16", ""},
        {"tcp_ts=100000:tcp_flags_unset=ACK:tcp_flags_set=SYN", {.set = 2, .unset = 0x10}, ":tcp_flags_set=2:tcp_flags_unset=16",
         "tcp_flags_set=SYN: some large sites reset the connection"},
        {"tcp_md5:tcp_flags_set=URG", {.set = 0x20}, ":tcp_flags_set=32", ""},
    };
    uint64_t id[sizeof row / sizeof *row];
    for (size_t i = 0; i < sizeof row / sizeof *row; i++) {
        char text[300], canon[600], w[120];
        const struct dsy_odd *got;
        int same = 0;
        struct dsy_user u;
        snprintf(text, sizeof text, DECOY "%s" SPLIT, row[i].arg);
        u = parsed(row[i].arg, text);
        got = &u.prof.stage[0].odd;
        snprintf(w, sizeof w, "%s: its fields", row[i].arg);
        check(w, 1, got->ack == row[i].want.ack && got->badsum == row[i].want.badsum && got->set == row[i].want.set &&
              got->unset == row[i].want.unset && got->ttl == row[i].want.ttl);
        snprintf(w, sizeof w, "%s: its note", row[i].arg);
        check_str(w, row[i].note, u.note);
        dsy_stage_canon(&u.prof.stage[0], canon, sizeof canon);
        snprintf(w, sizeof w, "%s: its text", row[i].arg);
        check_has(w, row[i].canon, canon);
        id[i] = u.ident;
        for (size_t j = 0; j < i; j++) same += id[j] == id[i];
        snprintf(w, sizeof w, "%s: another identity", row[i].arg);
        check(w, i == 1, same);
    }
}

static void odd_options_that_do_not_help_are_refused(void) {
    static const struct {
        const char *arg, *why;
    } row[] = {
        {"tcp_ack=-65536", "stage 1: tcp_ack=-65536: so small a step back is valid and the server reads the decoy; use tcp_ack=-66000:tcp_ts_up"},
        {"tcp_ack", "stage 1: tcp_ack needs a number"},
        {"tcp_ack=x", "stage 1: tcp_ack=x is not supported"},
        {"tcp_ack=2147483648", "stage 1: tcp_ack=2147483648 is not supported"},
        {"ip_ttl=64", "stage 1: ip_ttl=64 reaches the server, which would read the decoy"},
        {"ip_ttl=0", "stage 1: ip_ttl=0 out of 1..255"},
        {"ip_ttl=256", "stage 1: ip_ttl=256 out of 1..255"},
        {"ip_ttl", "stage 1: ip_ttl out of 1..255"},
        {"tcp_flags_set=0x02", "stage 1: tcp_flags_set=0x02: 0x02 is not a flag, one of FIN SYN RST PSH ACK URG ECE CWR"},
        {"tcp_flags_unset=ACK,X", "stage 1: tcp_flags_unset=ACK,X: X is not a flag"},
        {"tcp_flags_unset=AC", "AC is not a flag"},
        {"tcp_flags_unset=ACKS", "ACKS is not a flag"},
        {"tcp_flags_set=RST:tcp_md5", "stage 1: tcp_flags_set=RST: a router on the way would close the connection"},
        {"tcp_flags_set=SYN,RST", "tcp_flags_set=RST: a router on the way would close the connection"},
        {"tcp_flags_set=FIN:tcp_md5", "stage 1: tcp_flags_set=FIN: a router on the way would close the connection"},
        {"tcp_flags_set=ACK,FIN:tcp_flags_unset=ACK:tcp_md5", "tcp_flags_set=FIN: a router on the way would close the connection"},
        {"tcp_flags_set=PSH,ECE", "stage 1: a decoy ahead of the hello needs tcp_ts, tcp_seq or tcp_md5"},
        {"tcp_flags_set", "stage 1: a decoy ahead of the hello needs tcp_ts, tcp_seq or tcp_md5"},
        {"tcp_ack=0", "stage 1: a decoy ahead of the hello needs tcp_ts, tcp_seq or tcp_md5"},
        {"badsum:tcp_seq=5000", "stage 1: tcp_seq=5000: the server keeps the decoy, an upload past 5000 bytes is corrupted; use tcp_seq=-5000"},
        {"badsum:tcp_seq=500", "stage 1: tcp_seq=500: the server keeps the decoy, an upload past 500 bytes is corrupted; use tcp_seq=-10000"},
        {"ip_ttl=4:tcp_seq=500", "stage 1: tcp_seq=500: the server keeps the decoy, an upload past 500 bytes is corrupted; use tcp_seq=-10000"},
        {"tcp_seq=680:tcp_ts=-1", "stage 1: tcp_seq=680: the server keeps the decoy"},
        {"ip_ttl=4:tcp_seq=5000", "stage 1: tcp_seq=5000: the server keeps the decoy"},
        {"badsum:badsum", "stage 1: badsum given twice"},
        {"tcp_ts=1:tcp_flags_unset=ACK", "stage 1: tcp_ts=1 is not older than the real segments"},
        {"tcp_ts=100000:tcp_flags_unset=ACK", "stage 1: tcp_ts=100000 is not older than the real segments"},
        {"tcp_flags_set=URG", "stage 1: tcp_flags_set=URG: the server reads the decoy without a byte; add tcp_ts, tcp_seq or tcp_md5"},
        {"tcp_nop_del:badsum", "stage 1: tcp_nop_del is not supported"},
    };
    struct dsy_user u;
    for (size_t i = 0; i < sizeof row / sizeof *row; i++) {
        char text[300];
        snprintf(text, sizeof text, DECOY "%s" SPLIT, row[i].arg);
        refused(row[i].arg, text, row[i].why);
    }
    refused("tcp_ack after a part of the hello", "--lua-desync=hostfakesplit:tcp_ack=-66000",
            "stage 1: tcp_ack=-66000 after a part of the hello: the server may read the decoy; add tcp_ts_up");
    parsed("tcp_ack after a part of the hello, the timestamp moved", "--lua-desync=hostfakesplit:tcp_ack=-66000:tcp_ts_up");
    u = parsed("badsum with a tcp_ack the server may take", "--lua-desync=hostfakesplit:badsum:ip_ttl=4:tcp_ack=-66000");
    check_str("badsum with a tcp_ack the server may take: note",
              "badsum: some large sites take the decoy for data; ip_ttl=4: only for a server farther away than that", u.note);
    u = parsed("badsum with a tcp_ack the server drops", "--lua-desync=hostfakesplit:badsum:ip_ttl=4:tcp_ack=-66000:tcp_ts_up");
    check_str("badsum with a tcp_ack the server drops: note", "", u.note);
    parsed("tcp_ack ahead of every part", "--lua-desync=fakeddisorder:pos=midsld:tcp_ack=-66000");
    refused("tcp_ack between the parts", "--lua-desync=fakedsplit:pos=midsld:tcp_ack=-66000", "add tcp_ts_up");
    refused("a fill beside a decoy the server reads", "--lua-desync=fakedsplit:pos=5:seqovl=4:tcp_ack=-1", "stage 1: tcp_ack=-1: so small");
    refused("a decoy blob of odd pieces", "--lua-desync=hostfakesplit:blob=fake_default_tls:badsum", "stage 1: blob=fake_default_tls would reach");
    refused("a copy of the hello with an old tcp_ack", "--lua-desync=fake:blob=reasm_data:tcp_ack=-1 --lua-desync=fake:blob=0x616263",
            "stage 1: tcp_ack=-1: so small");
    refused("a piece of the hello with an old tcp_ack", "--lua-desync=tcpseg:pos=0,-1:tcp_ack=-1 --lua-desync=fake:blob=0x616263",
            "stage 1: tcp_ack=-1: so small");
    refused("a copy of the hello with URG", "--lua-desync=fake:blob=reasm_data:tcp_flags_set=URG,ACK", "stage 1: tcp_flags_set=URG: the server");
    refused("a split copy of the hello with URG", "--lua-desync=multisplit:blob=reasm_data:pos=host+1:tcp_flags_set=URG",
            "stage 1: tcp_flags_set=URG: the server");
    u = parsed("badsum in the second stage", "--lua-desync=fake:blob=fake_default_tls:tcp_md5 " DECOY "badsum" SPLIT);
    check_str("badsum in the second stage: note", "badsum: some large sites take the decoy for data", u.note);
    parse("--lua-desync=hostfakesplit:blob=fake_default_tls:badsum", &u);
    check_str("a refused strategy carries no note of its decoy", "", u.note);
    parsed("FIN without ACK", DECOY "tcp_flags_set=FIN:tcp_flags_unset=ACK" SPLIT);
}

static void odd_fields_on_real_segments_are_refused(void) {
    static const char *const args[] = {"badsum", "tcp_ack=5", "tcp_flags_set=SYN", "tcp_flags_unset=ACK", "ip_ttl=4"};
    for (size_t i = 0; i < sizeof args / sizeof *args; i++) {
        char text[200], why[120];
        snprintf(text, sizeof text, "--lua-desync=%s:pos=1:%s", i & 1 ? "multidisorder" : "multisplit", args[i]);
        snprintf(why, sizeof why, "stage 1: %.*s would hit the real segments", (int)strcspn(args[i], "="), args[i]);
        refused(args[i], text, why);
    }
    refused("a dropped hello of odd pieces", "--lua-desync=tcpseg:pos=0,-1:badsum --lua-desync=drop", "the hello is dropped and never sent");
}

static void odd_fields_of_a_piece_are_read(void) {
    struct dsy_user u = parsed("odd fields of a piece", "--lua-desync=tcpseg:pos=0,midsld:tcp_ack=-66000:badsum:tcp_flags_set=PSH:"
                               "tcp_flags_unset=URG:ip_ttl=4" SPLIT);
    const struct dsy_odd *got = &u.prof.stage[0].odd;
    check("odd fields of a piece: kind", DSY_TCPSEG, u.prof.stage[0].kind);
    check("odd fields of a piece: tcp_ack", -66000, got->ack);
    check("odd fields of a piece: badsum", 1, got->badsum);
    check("odd fields of a piece: tcp_flags_set", 8, got->set);
    check("odd fields of a piece: tcp_flags_unset", 0x20, got->unset);
    check("odd fields of a piece: ip_ttl", 4, got->ttl);
}

static void an_argument_nobody_reads_is_noted(void) {
    struct dsy_user u = parsed("midhost on multisplit", "--lua-desync=multisplit:pos=1:midhost=midsld");
    check_str("an_argument_nobody_reads_is_noted", "stage 1: midhost has no effect", u.note);
}

static void drop_without_coverage_is_refused(void) {
    struct dsy_user u;
    refused("drop_without_coverage_is_refused", "--lua-desync=drop", "the hello is dropped and never sent");
    refused("drop_without_coverage_is_refused: a part", "--lua-desync=tcpseg:pos=0,1 --lua-desync=drop", "never sent");
    refused("drop_without_coverage_is_refused: fooled", "--lua-desync=tcpseg:pos=0,-1:tcp_md5 --lua-desync=drop", "never sent");
    u = parsed("the whole hello and drop", "--lua-desync=tcpseg:pos=0,-1:seqovl=1 --lua-desync=drop:payload=tls_client_hello:dir=any");
    check_str("the whole hello and drop: note", "", u.note);
    refused("drop of what comes in", "--lua-desync=drop:dir=in", "dir=in");
}

static void split_shapes_are_read(void) {
    struct dsy_user u = parsed("first of a list", "--lua-desync=fakedsplit:pos=1,midsld:tcp_md5");
    check_str("first of a list: kept", "1", u.prof.stage[0].pos);
    check_str("first of a list: note", "stage 1: pos=1,midsld: only the first marker counts", u.note);
    u = parsed("two_hundred_sixty_repeats", "--lua-desync=tcpseg:pos=0,1:repeats=260");
    check("two_hundred_sixty_repeats", 260, u.prof.stage[0].repeats);
    refused("a list zapret2 cannot read", "--lua-desync=fakedsplit:pos=midsld,1:tcp_md5", "pos=midsld,1");
    refused("one end of a range", "--lua-desync=tcpseg:pos=1", "pos=1: tcpseg takes two markers");
    refused("three ends of a range", "--lua-desync=tcpseg:pos=1,2,3", "pos=1,2,3: tcpseg takes two markers");
    refused("a range without ends", "--lua-desync=tcpseg:tcp_md5", "stage 1: tcpseg without pos=");
    refused("unfooled fake parts", "--lua-desync=fakedsplit:pos=1", "needs tcp_ts, tcp_seq or tcp_md5");
    refused("midhost of an unknown marker", "--lua-desync=hostfakesplit:midhost=mid:tcp_md5", "midhost=mid");
    parse("--lua-desync=fakedsplit:pattern=my:tcp_md5", &u);
    check_str("a pattern of fake parts needs its file", "my", u.need);
    parsed("no fake part needs no fooling", "--lua-desync=fakeddisorder:pos=1:nofake1:nofake2:nofake3:nofake4");
}

static void identity_follows_the_content(void) {
    static const char form[] = "--lua-desync=fake:blob=%s:tcp_md5" SPLIT;
    static const struct { const char *a, *b; int same; } c[] = {
        {"stun", "stun1", 1},
        {"tls_clienthello3", "fake_default_tls", 1},
        {"stun", "stun2", 0},
        {"zero_256", "zero_512", 0},
        {"0x00ff", "0x00FF", 1},
        {"stun:tls_mod=rnd", "stun", 0},
    };
    for (size_t i = 0; i < sizeof c / sizeof *c; i++) {
        char a[200], b[200], w[96];
        struct dsy_user x, y;
        snprintf(a, sizeof a, form, c[i].a);
        snprintf(b, sizeof b, form, c[i].b);
        parse(a, &x);
        parse(b, &y);
        snprintf(w, sizeof w, "identity_follows_the_content: %s and %s", c[i].a, c[i].b);
        check(w, c[i].same, x.ident == y.ident);
    }
}

static void ident_of_shipped_blobs_on_disk(void) {
    struct dsy_user u = parsed("a line of shipped blobs", "--lua-desync=fake:blob=tls_clienthello_vk_com:tls_mod=rnd,dupsid:tcp_md5"
            " --lua-desync=multisplit:pos=1:seqovl=#stun:seqovl_pattern=stun:tcp_ts_up");
    check_u64("ident_of_shipped_blobs_on_disk", 0xcdfab5676e66d214ULL, u.ident);
}

static void every_new_argument_is_in_the_identity(void) {
    static const char *const args[] = {"seqovl=5", "seqovl=5:seqovl_pattern=stun", "seqovl=5:seqovl_pattern=fake_default_tls",
                                       "seqovl=5:seqovl_pattern=a", "seqovl=5:seqovl_pattern=b", "tcp_ts_up", ""};
    uint64_t id[sizeof args / sizeof *args];
    int same = 0;
    for (size_t i = 0; i < sizeof args / sizeof *args; i++) {
        char text[400];
        struct dsy_user u;
        snprintf(text, sizeof text, "\"--lua-init=a=tls_mod(fake_default_tls,'sni=a.com')\" \"--lua-init=b=tls_mod(fake_default_tls,'rnd')\" "
                 "--lua-desync=multisplit:pos=1:%s", *args[i] ? args[i] : "repeats=1");
        check(args[i], 0, parse(text, &u));
        id[i] = u.ident;
        for (size_t j = 0; j < i; j++) same += id[j] == id[i];
    }
    check("every_new_argument_is_in_the_identity", 0, same);
}

static void every_shape_argument_is_in_the_identity(void) {
    static const char *const args[] = {
        "hostfakesplit:tcp_md5", "hostfakesplit:tcp_md5:midhost=midsld", "hostfakesplit:tcp_md5:disorder_after",
        "hostfakesplit:tcp_md5:disorder_after=endhost+1", "hostfakesplit:tcp_md5:nofake1", "hostfakesplit:tcp_md5:nofake2",
        "fakedsplit:tcp_md5", "fakeddisorder:tcp_md5", "fakedsplit:tcp_md5:nofake3", "fakedsplit:tcp_md5:pattern=stun",
        "fakedsplit:tcp_md5:pattern=fake_default_tls", "fakedsplit:tcp_md5:pattern=a", "fakedsplit:tcp_md5:pattern=b", "fakedsplit:tcp_md5:seqovl=5:seqovl_pattern=stun",
    };
    uint64_t id[sizeof args / sizeof *args];
    int same = 0;
    for (size_t i = 0; i < sizeof args / sizeof *args; i++) {
        char text[400];
        struct dsy_user u;
        snprintf(text, sizeof text, "\"--lua-init=a=tls_mod(fake_default_tls,'sni=a.com')\" \"--lua-init=b=tls_mod(fake_default_tls,'rnd')\" "
                 "--lua-desync=%s", args[i]);
        check(args[i], 0, parse(text, &u));
        id[i] = u.ident;
        for (size_t j = 0; j < i; j++) same += id[j] == id[i];
    }
    check("every_shape_argument_is_in_the_identity", 0, same);
}

static void one_quoted_line_is_split_at_options_only(void) {
    struct dsy_user u = parsed("a quoted lua-init with spaces", "\"--lua-init=pat=assert(tls_mod(fake_default_tls,'sni=a.com'),'a long text')\" "
                               "--lua-desync=fake:blob=pat:tcp_md5" SPLIT);
    check_str("a quoted lua-init with spaces: name", "a.com", u.prof.stage[0].sni);
    u = parsed("the same inside a quoted line", "\"--lua-init=pat=assert(tls_mod(fake_default_tls,'sni=a.com'),'a long text') "
               "--lua-desync=fake:blob=pat:tcp_md5" SPLIT "\"");
    check_str("the same inside a quoted line: name", "a.com", u.prof.stage[0].sni);
    check_str("the same inside a quoted line: note", "", u.note);
}

static void options_are_read_the_way_getopt_reads_them(void) {
    static const char *const same[] = {
        "--filter-tcp 443 --payload tls_client_hello --lua-desync multisplit:pos=2",
        "-filter-tcp=443 -payload=tls_client_hello -lua-desync=multisplit:pos=2",
        "-filter-tcp 443 -lua-desync multisplit:pos=2",
        "--qnum 200 --filter-tcp 80 --lua-desync fake:blob=stun --new --filter-l7 tls --lua-desync multisplit:pos=2",
        "\"--filter-tcp 443 --lua-desync multisplit:pos=2\"",
        "\"-filter-tcp=443 -lua-desync=multisplit:pos=2\"",
        "\"-filter-tcp=80 -lua-desync=multisplit:pos=5 -new --lua-init=a=assert(tls_mod(fake_default_tls,'rnd'),'x -text') -lua-desync=multisplit:pos=2\"",
        "--filter-tcp=80 --lua-desync=multisplit:pos=5 --new=youtube --lua-desync=multisplit:pos=2",
        "--lua-desync=multisplit:pos=2 -- --lua-desync=multisplit:pos=5",
    };
    struct dsy_user u;
    for (size_t i = 0; i < sizeof same / sizeof *same; i++) {
        u = parsed(same[i], same[i]);
        check("options_are_read_the_way_getopt_reads_them: stages", 1, u.prof.nstages);
        check_str("options_are_read_the_way_getopt_reads_them: pos", "2", u.prof.stage[0].pos);
    }
    u = parsed("a separate value of an ignored option", "-qnum 200 --hostlist /x.txt --lua-desync=multisplit:pos=2 -- tail");
    check_str("a separate value of an ignored option: note", "--hostlist: applies to every name; -qnum ignored; everything after -- ignored", u.note);
    u = parsed("separate blob and init", "--blob z:0x00ff \"--lua-init\" \"pat=assert(tls_mod(fake_default_tls,'sni=a.com'),'a --text')\" "
               "--lua-desync fake:blob=z:tcp_md5 --lua-desync fake:blob=pat:tcp_md5" SPLIT);
    check_str("separate blob", "0x00ff", u.prof.stage[0].blob);
    check_str("separate init", "a.com", u.prof.stage[1].sni);
    refused("a value left out", "--lua-desync=multisplit:pos=2 --payload", "--payload needs a value");
    refused("a value nobody expects", "--skip=1 --lua-desync=multisplit:pos=2", "--skip=1 takes no value");
}

static void sections_nfqws2_never_runs(void) {
    static const char *const first[] = {"--skip", "--template", "--template=tpl", "--filter-l3=ipv6", "--filter-l7=http", "--filter-l7=unknown",
                                        "--filter-l7=tls --filter-l7=http", "--filter-udp=443", "--filter-icmp=8", "--filter-ipp=50"};
    static const char *const ours[] = {"--filter-l3=ipv4", "--filter-l3=ipv6 --filter-l3=ipv4", "--filter-l3=ipv4 --filter-l3=ipv6", "--filter-l3=ipv4,ipv6", "--filter-l7=all",
                                       "--filter-l7=known", "--filter-l7=http --filter-l7=tls", "--filter-l7=http,all",
                                       "--filter-udp=443 --filter-tcp=443", "--filter-icmp=8 --filter-tcp=443"};
    char text[200];
    struct dsy_user u;
    for (size_t i = 0; i < sizeof first / sizeof *first; i++) {
        snprintf(text, sizeof text, "%s --hostlist=/x --lua-desync=multisplit:pos=5 --new --lua-desync=multisplit:pos=2", first[i]);
        u = parsed(first[i], text);
        check_str("sections_nfqws2_never_runs", "2", u.prof.stage[0].pos);
        check_has("sections_nfqws2_never_runs: note", "section", u.note);
        check("a section not run says nothing of its names", 1, strstr(u.note, "every name") == NULL);
    }
    for (size_t i = 0; i < sizeof ours / sizeof *ours; i++) {
        snprintf(text, sizeof text, "%s --lua-desync=multisplit:pos=5 --new --lua-desync=multisplit:pos=2", ours[i]);
        u = parsed(ours[i], text);
        check_str("a section that holds tls over ipv4", "5", u.prof.stage[0].pos);
    }
    u = parsed("skip ends with its section", "--skip --lua-desync=oob:urp=1 --new --lua-desync=multisplit:pos=2 --new --skip --payload=empty --lua-desync=x");
    check("skip ends with its section: stages", 1, u.prof.nstages);
    refused("import", "--template=t --lua-desync=multisplit:pos=5 --new --import=t", "--import=t is not supported");
    refused("import beside a stage", "--import t --lua-desync=multisplit:pos=2", "--import=t is not supported");
    parsed("import where it does not matter", "--lua-desync=multisplit:pos=2 --new --import=t --lua-desync=multisplit:pos=5");
    parsed("import for udp", "--filter-udp=443 --import=t --new --lua-desync=multisplit:pos=2");
}

static void words_nfqws2_does_not_know_stop_it(void) {
    refused("unknown payload", "--payload=tls_client_helo --lua-desync=multisplit:pos=2", "--payload: unknown name tls_client_helo");
    refused("unknown payload after a known one", "--payload=tls_client_hello,http --lua-desync=multisplit:pos=2", "--payload: unknown name http");
    refused("a payload list with an empty name", "--payload=tls_client_hello, --lua-desync=multisplit:pos=2", "--payload: an empty name");
    refused("unknown protocol", "--filter-l7=tls,https --lua-desync=multisplit:pos=2", "--filter-l7: unknown name https");
    refused("unknown family", "--filter-l3=ip4 --lua-desync=multisplit:pos=2", "--filter-l3: unknown name ip4");
    parsed("nothing is read after all", "--payload=all,foo --filter-l7=http,all,foo --lua-desync=multisplit:pos=2");
    refused("a bad range", "--out-range=d1 --lua-desync=multisplit:pos=2", "--out-range=d1: not a packet range");
    refused("a range of no mode", "--out-range=5-7 --lua-desync=multisplit:pos=2", "--out-range=5-7: not a packet range");
    refused("a range with a bad end", "--out-range=a-q5 --lua-desync=multisplit:pos=2", "--out-range=a-q5: not a packet range");
    refused("a range without a number", "--out-range=-d --lua-desync=multisplit:pos=2", "--out-range=-d: not a packet range");
    refused("a parameter named 1", "--lua-desync=multisplit:pos=2:1=5", "stage 1: 1=5: not a parameter name");
    refused("an empty parameter", "--lua-desync=multisplit::pos=2", "stage 1: an empty parameter");
    refused("a parameter without a name", "--lua-desync=multisplit:=2", "stage 1: =2: not a parameter name");
    refused("a colon in a value", "--lua-desync=hostfakesplit:host=a\\:b:tcp_md5", "stage 1: \\: is not supported");
    parsed("a colon at the end", "--lua-desync=multisplit:pos=2:");
    refused("an empty blob name", "--lua-desync=fake:blob=:tcp_md5" SPLIT, "stage 1: an empty blob name");
    refused("an empty pattern name", "--lua-desync=multisplit:pos=1:seqovl=5:seqovl_pattern=", "stage 1: an empty blob name");
}

static void out_range_decides_whether_a_stage_runs(void) {
    static const char *const never[] = {"x", "s1<d1", "<s1", "d2-", "n4-", "s2-d10", "b1449-", "p1450-", "-n2", "-d0", "<d1", "a-x"};
    static const char *const runs[] = {"-d10", "-s34228", "-n3", "-d1", "d1-", "n3-n3", "a-d5", "s1-", "-s1", "b1448-", "p1449-", "-b250", "-p251", "a<d2", "a-d5x"};
    char text[200], note[80];
    struct dsy_user u;
    for (size_t i = 0; i < sizeof never / sizeof *never; i++) {
        snprintf(text, sizeof text, "--payload=tls_client_hello '--out-range=%s' --lua-desync=multisplit:pos=5 --out-range=a" SPLIT, never[i]);
        u = parsed(never[i], text);
        check("out_range_decides_whether_a_stage_runs: not on the hello", 1, u.prof.nstages);
        snprintf(note, sizeof note, "stage 1 skipped: --out-range=%s", never[i]);
        check_str("out_range_decides_whether_a_stage_runs: note", note, u.note);
    }
    for (size_t i = 0; i < sizeof runs / sizeof *runs; i++) {
        snprintf(text, sizeof text, "'--out-range=%s' --lua-desync=multisplit:pos=5", runs[i]);
        u = parsed(runs[i], text);
        snprintf(note, sizeof note, "--out-range=%s: only the hello is changed", runs[i]);
        check_str("a range that holds the hello", note, u.note);
    }
    u = parsed("a stage of empty packets that never runs", "--payload=empty --out-range=x --lua-desync=multisplit:pos=5 --out-range=a --payload=all" SPLIT);
    check("a stage of empty packets that never runs: stages", 1, u.prof.nstages);
    u = parsed("the range of a section not run", "--filter-udp=443 --out-range=-d5 --lua-desync=fake:blob=stun --new --lua-desync=multisplit:pos=1");
    check_str("the range of a section not run: note", "udp section skipped", u.note);
    check_str("the whole range needs no note", "", parsed("the whole range", "--out-range=a --lua-desync=multisplit:pos=5").note);
    u = parsed("a new section resets the range", "--filter-tcp=80 --out-range=x --lua-desync=multisplit:pos=5 --new --lua-desync=multisplit:pos=2");
    check_str("a new section resets the range", "2", u.prof.stage[0].pos);
    refused("a stage run before the hello", "'--out-range=<s1' --lua-desync=multisplit:pos=5 --out-range=a" SPLIT,
            "stage 1: --out-range=<s1 is not supported");
    refused("one byte short of the smallest hello", "--out-range=-b249 --lua-desync=multisplit:pos=5 --out-range=a" SPLIT, "stage 1: --out-range=-b249 is not supported");
    refused("one byte short of the smallest hello, counted from one", "--out-range=-p250 --lua-desync=multisplit:pos=5 --out-range=a" SPLIT,
            "stage 1: --out-range=-p250 is not supported");
    refused("a stage run on the empty ack", "--payload=empty,tls_client_hello '--out-range=s1<d1' --lua-desync=multisplit:pos=5 --out-range=a" SPLIT,
            "stage 1: --out-range=s1<d1 is not supported");
}

static void as_many_blobs_as_the_text_holds(void) {
    char text[8000];
    size_t k = 0;
    struct dsy_user u;
    for (int i = 0; i < 40; i++) k += (size_t)snprintf(text + k, sizeof text - k, "--blob=b%d:0x%02x ", i, i);
    snprintf(text + k, sizeof text - k, "--lua-desync=fake:blob=b39:tcp_md5" SPLIT);
    u = parsed("as_many_blobs_as_the_text_holds", text);
    check_str("the fortieth blob", "0x27", u.prof.stage[0].blob);
    k = 0;
    for (int i = 0; i < 300; i++) k += (size_t)snprintf(text + k, sizeof text - k, "--lua-init=a%d=1 ", i);
    k -= 1;
    snprintf(text + k, sizeof text - k, " \"--lua-init=pat=tls_mod(fake_default_tls,'rnd')\" --lua-desync=fake:blob=pat:tcp_md5" SPLIT);
    u = parsed("a random blob after 300 names", text);
    check("a random blob after 300 names: no place shared", 0, u.prof.stage[0].share);
}

static void a_blob_is_defined_once(void) {
    char text[600], big[200];
    struct dsy_user u;
    refused("a_blob_is_defined_once", "--blob=a:0x00 --blob=a:0x01 --lua-desync=multisplit:pos=1", "--blob=a: the name is taken");
    refused("a name nfqws2 has already", "--blob=fake_default_quic:0x00 --lua-desync=multisplit:pos=1", "--blob=fake_default_quic: the name is taken");
    refused("a blob name that starts with a digit", "--blob=1a:0x00 --lua-desync=multisplit:pos=1", "1a: not a blob name");
    u = parsed("the last init wins", "--blob=a:0x00 \"--lua-init=a=tls_mod(fake_default_tls,'sni=a.com')\" --lua-desync=fake:blob=a:tcp_md5" SPLIT);
    check_str("the last init wins: name", "a.com", u.prof.stage[0].sni);
    u = parsed("a file without @", "--blob=vk:/opt/x/tls_clienthello_vk_com.bin --lua-desync=fake:blob=vk:tcp_md5" SPLIT);
    check_str("a file without @: blob", "tls_clienthello_vk_com", u.prof.stage[0].blob);
    u = parsed("a bare file", "--blob=vk:tls_clienthello_vk_com.bin --lua-desync=fake:blob=vk:tcp_md5" SPLIT);
    check_str("a bare file: blob", "tls_clienthello_vk_com", u.prof.stage[0].blob);
    refused("no file at all", "--blob=vk: --lua-desync=multisplit:pos=1", "--blob=vk:: not a file name");
    memset(big, 'a', 98);
    big[98] = 0;
    snprintf(text, sizeof text, "--blob=long:0x%s --blob=off:+5@/x/stun.bin --lua-desync=multisplit:pos=1", big);
    parsed("definitions nobody uses", text);
    snprintf(text, sizeof text, "--blob=long:0x%s --lua-desync=fake:blob=long:tcp_md5" SPLIT, big);
    refused("a long definition in use", text, "stage 1: 0xaaaaaaaaaaaaaa...: over 47 bytes");
    big[97] = 0;
    snprintf(text, sizeof text, "--blob=long:0x%s --lua-desync=multisplit:pos=1", big);
    refused("an odd long definition", text, "an odd number of hex digits");
    refused("an offset in use", "--blob=off:+5@/x/stun.bin --lua-desync=fake:blob=off:tcp_md5" SPLIT, "stage 1: --blob=off:+5@/x/stun.bin is not supported");
}

static void only_stages_that_act_are_counted(void) {
    char text[1200];
    size_t k = 0;
    struct dsy_user u;
    k += (size_t)snprintf(text, sizeof text, "\"--lua-desync=luaexec:code=desync.pat=tls_mod(fake_default_tls,'rnd',desync.reasm_data)\" "
                          "--lua-desync=fake:blob=pat:tcp_md5 --lua-desync=fake:blob=stun:tcp_md5:payload=http_req ");
    for (int i = 0; i < 7; i++) k += (size_t)snprintf(text + k, sizeof text - k, "--lua-desync=multisplit:pos=%d ", i + 1);
    u = parsed("only_stages_that_act_are_counted", text);
    check("only_stages_that_act_are_counted: stages", 8, u.prof.nstages);
    snprintf(text + k, sizeof text - k, "--lua-desync=multisplit:pos=9");
    refused("the ninth that acts", text, "9 stages, at most 8");
}

static void a_refusal_counts_the_stages_as_written(void) {
    refused("a skipped payload before it", "--payload=http_req --lua-desync=multisplit:pos=5 --payload=tls_client_hello --lua-desync=multisplit:pos=1 "
            "--lua-desync=fake:blob=stun:fool=x", "stage 3: fool=x is not supported");
    refused("a stage skipped by its own payload", "--lua-desync=fake:blob=stun:tcp_md5:payload=http_req --lua-desync=fake:blob=fake_default_tls" SPLIT,
            "stage 2: a decoy ahead of the hello");
    refused("a missing optional blob before it", "--lua-desync=fake:blob=nofile:optional --lua-desync=fake:blob=stun:tcp_ts=-1" SPLIT,
            "stage 2: tcp_ts=-1 is not older");
}

static void what_no_test_held_is_refused_by_name(void) {
    char text[600], code[300];
    struct dsy_user u;
    refused("fool", "--lua-desync=fake:blob=stun:fool=my_fool" SPLIT, "stage 1: fool=my_fool is not supported");
    refused("tcp_md5=value", "--lua-desync=fake:blob=stun:tcp_md5=1" SPLIT, "stage 1: tcp_md5=1 is not supported");
    refused("-#name in a position", "--lua-desync=multisplit:pos=-#stun", "stage 1: pos=-#stun is not supported");
    memset(code, 'a', 270);
    code[270] = 0;
    snprintf(text, sizeof text, "--lua-desync=luaexec:code=%s --lua-desync=multisplit:pos=1", code);
    refused("a too long luaexec", text, "stage 1: Lua code is not run: aaaa");
    u = parsed("tcp_seq as far as 32 bits", "--lua-desync=fake:blob=stun:tcp_seq=2147483647" SPLIT);
    check("tcp_seq as far as 32 bits: kept", 2147483647, u.prof.stage[0].tcp_seq);
    u = parsed("tcp_ts as far as 32 bits", "--lua-desync=fake:blob=stun:tcp_ts=-2147483647" SPLIT);
    check("tcp_ts as far as 32 bits: kept", -2147483647L, u.prof.stage[0].tcp_ts);
    refused("tcp_seq over 32 bits", "--lua-desync=fake:blob=stun:tcp_seq=2147483648" SPLIT, "tcp_seq=2147483648 is not supported");
    u = parsed("a stage name over an init's random one", "\"--lua-init=pat=tls_mod(fake_default_tls,'rnd,rndsni')\" "
               "--lua-desync=fake:blob=pat:tls_mod=sni=a.com:tcp_md5" SPLIT);
    check("a stage name over an init's random one: mods", DSY_RND, u.prof.stage[0].mods);
    u = parsed("a negative overlap of multidisorder", "--lua-desync=multidisorder:pos=1,midsld:seqovl=-5");
    check_str("a negative overlap of multidisorder counts from the end", "-5", u.prof.stage[0].seqovl);
}

static void double_quotes_in_tls_mod(void) {
    struct dsy_user u = parsed("double_quotes_in_tls_mod", "'--lua-init=pat=tls_mod(fake_default_tls,\"rnd,sni=a.com\")' "
                               "--lua-desync=multisplit:pos=1:seqovl=#pat:seqovl_pattern=pat");
    check_str("double quotes in tls_mod", "a.com", u.prof.stage[0].pattern_sni);
    check_str("double quotes in tls_mod: length", "668", u.prof.stage[0].seqovl);
}

static void the_first_section_that_matches_is_the_only_one(void) {
    static const char why[] = "section 1 takes the tls traffic and changes nothing in the hello";
    refused("nothing for the hello in it", "--filter-tcp=443 --payload=http_req --lua-desync=multisplit:pos=9 --new --filter-tcp=443" SPLIT, why);
    refused("no stage in it", "--filter-tcp=443 --new --filter-tcp=443" SPLIT, why);
    refused("nothing in it", "--qnum=200 --new" SPLIT, why);
    refused("no packet for its stages", "--filter-tcp=443 --out-range=x --lua-desync=multisplit:pos=9 --new --filter-tcp=443" SPLIT, why);
    refused("the second that is reached", "--filter-tcp=80 --lua-desync=multisplit:pos=9 --new --filter-l7=tls --new" SPLIT,
            "section 2 takes the tls traffic and changes nothing in the hello");
    refused("no stage at all", "--filter-tcp=443", "no --lua-desync=");
    refused("no section for tls", "--filter-tcp=80 --lua-desync=multisplit:pos=9", "no tls section");
    parsed("an empty one after it", "--lua-desync=multisplit:pos=1 --new --filter-tcp=443 --new");
    check_str("ports add up", "5", parsed("ports add up", "--filter-tcp=443 --filter-tcp=80 --lua-desync=multisplit:pos=5 --new" SPLIT).prof.stage[0].pos);
}

static void an_option_may_be_cut_short(void) {
    static const char *const same[] = {"--lua-des=multisplit:pos=2", "--lua-d multisplit:pos=2", "-lua-des=multisplit:pos=2",
                                       "--filter-t=80 --lua-desync=multisplit:pos=5 --ne --lua-desync=multisplit:pos=2",
                                       "--ski --lua-desync=multisplit:pos=5 --ne=a --lua-desync=multisplit:pos=2",
                                       "\"--filter-t=443 --lua-des=multisplit:pos=2\"", "--wf-tcp-out=443 --lua-desync=multisplit:pos=2",
                                       "--hostlist-auto=/x --lua-desync=multisplit:pos=2"};
    for (size_t i = 0; i < sizeof same / sizeof *same; i++) check_str(same[i], "2", parsed(same[i], same[i]).prof.stage[0].pos);
    refused("the start of two", "--payl=http_req --lua-desync=multisplit:pos=5", "--payl=http_req: the start of several options");
    refused("the start of many", "-f=1 --lua-desync=multisplit:pos=5", "-f=1: the start of several options");
    refused("not an option", "--payloads=all --lua-desync=multisplit:pos=5", "--payloads=all: not an option of nfqws2");
    refused("not an option in a section not run", "--filter-tcp=80 --dpi-desync=fake --lua-desync=multisplit:pos=5 --new" SPLIT,
            "--dpi-desync=fake: not an option of nfqws2");
    refused("an option of another system cut short", "--wf-tcp-o=443 --lua-desync=multisplit:pos=5", "--wf-tcp-o=443: not an option of nfqws2");
    refused("no value for daemon", "--daemon=1 --lua-desync=multisplit:pos=5", "--daemon=1 takes no value");
}

static void stages_that_share_a_random_blob_are_not_two(void) {
    static const char pair[] = "%s --lua-desync=fake:blob=%s:tcp_md5 --lua-desync=fake:blob=%s:tcp_md5" SPLIT;
    static const struct { const char *init, *a, *b; } row[] = {
        {"", "fake_default_tls:tls_mod=rnd,rndsni", "fake_default_tls:tls_mod=rnd,rndsni"},
        {"'--lua-init=r=tls_mod(fake_default_tls,\"rnd,rndsni\")'", "r", "r"},
        {"'--lua-init=r=tls_mod(fake_default_tls,\"rnd,rndsni\") q=tls_mod(fake_default_tls,\"rnd,rndsni\")'", "r", "q"},
        {"'--lua-init=x=1 r=tls_mod(fake_default_tls,\"rnd,rndsni\")'", "r", "r"},
        {"'--lua-init=s=tls_mod(fake_default_tls,\"sni=a.com\")'", "s", "s"},
        {"", "fake_default_tls:tls_mod=sni=a.com", "fake_default_tls:tls_mod=sni=a.com"},
    };
    uint64_t id[6];
    char text[400];
    for (int i = 0; i < 6; i++) {
        snprintf(text, sizeof text, pair, row[i].init, row[i].a, row[i].b);
        id[i] = parsed(text, text).ident;
    }
    check_u64("two draws keep their identity", 0x1cd7f83be3390bc5ULL, id[0]);
    check("one draw is another strategy", 0, id[0] == id[1]);
    check_u64("two names, two draws", id[0], id[2]);
    check_u64("the place of the definition does not matter", id[1], id[3]);
    check_u64("nothing random, nothing shared", id[5], id[4]);
    snprintf(text, sizeof text, "%s --lua-desync=fake:blob=r:tcp_md5 --lua-desync=fake:blob=r:tcp_md5 --lua-desync=fake:blob=q:tcp_md5" SPLIT, row[2].init);
    id[0] = parsed(text, text).ident;
    snprintf(text, sizeof text, "%s --lua-desync=fake:blob=r:tcp_md5 --lua-desync=fake:blob=q:tcp_md5 --lua-desync=fake:blob=q:tcp_md5" SPLIT, row[2].init);
    id[1] = parsed(text, text).ident;
    check("which of them share", 0, id[0] == id[1]);
    snprintf(text, sizeof text, "%s --lua-desync=fake:blob=r:tcp_md5 --lua-desync=fake:blob=q:tcp_md5 --lua-desync=fake:blob=r:tcp_md5" SPLIT, row[2].init);
    check("with which it shares", 0, id[1] == parsed(text, text).ident);
    snprintf(text, sizeof text, "%s --lua-desync=multisplit:pos=1:seqovl=5:seqovl_pattern=r:nodrop --lua-desync=fakedsplit:pattern=r:tcp_md5", row[1].init);
    id[0] = parsed(text, text).ident;
    snprintf(text, sizeof text, "%s --lua-desync=multisplit:pos=1:seqovl=5:seqovl_pattern=r:nodrop --lua-desync=fakedsplit:pattern=q:tcp_md5", row[2].init);
    check("a pattern shares as well", 0, id[0] == parsed(text, text).ident);
}

static void a_comment_in_quotes_is_no_option(void) {
    struct dsy_user u = parsed("a comment in quotes", "\"--lua-init=pat=tls_mod(fake_default_tls,'sni=a.com') -- it is\" --lua-desync=fake:blob=pat:tcp_md5" SPLIT);
    check_str("a_comment_in_quotes_is_no_option", "a.com", u.prof.stage[0].sni);
    check_str("a_comment_in_quotes_is_no_option: note", "", u.note);
    u = parsed("a comment without a space", "\"--lua-init=pat=tls_mod(fake_default_tls,'sni=a.com') --was=1 -x\" --lua-desync=fake:blob=pat:tcp_md5" SPLIT);
    check_str("a comment without a space: note", "", u.note);
    u = parsed("a comment inside a quoted line", "\"--lua-init pat=tls_mod(fake_default_tls,'sni=a.com') -- it is --lua-desync=fake:blob=pat:tcp_md5" SPLIT "\"");
    check("a comment inside a quoted line: stages", 2, u.prof.nstages);
    u = parsed("the end of options in a quoted line", "\"--lua-desync=multisplit:pos=1 -- tail\"");
    check_str("the end of options in a quoted line: note", "everything after -- ignored", u.note);
}

static void a_backslash_in_double_quotes(void) {
    static const char init[] = "\"--lua-init=pat=tls_mod(fake_default_tls,\\\"sni=a.com\\\")\" --lua-desync=fake:blob=pat:tcp_md5" SPLIT;
    check_str("a_backslash_in_double_quotes", "a.com", parsed("a_backslash_in_double_quotes", init).prof.stage[0].sni);
    refused("a backslash of a backslash", "\"--lua-desync=multisplit:pos=\\\\1\"", "stage 1: pos=\\1 is not supported");
    refused("a backslash of nothing", "\"--lua-desync=multisplit:pos=\\1\"", "stage 1: pos=\\1 is not supported");
    refused("a backslash in single quotes", "'--lua-desync=multisplit:pos=\\\\1'", "stage 1: pos=\\\\1 is not supported");
    refused("a backslash at the end", "\"--lua-desync=multisplit:pos=1\\\"", "unclosed double quote");
}

static void values_that_mean_something_else_are_refused(void) {
    refused("no function", "--lua-desync=", "stage 1: --lua-desync= names no function");
    refused("no function before a parameter", "--lua-desync=:pos=1", "stage 1: --lua-desync= names no function");
    refused("a hash in a position", "--lua-desync=multisplit:pos=#stun", "stage 1: pos=#stun is not supported");
    refused("a hash in a host", "--lua-desync=hostfakesplit:host=#stun:tcp_md5", "stage 1: host=#stun is not supported");
    refused("a percent in a host", "--lua-desync=hostfakesplit:host=%stun:tcp_md5", "stage 1: host=%stun is not supported");
    refused("a minus hash in a number", "--lua-desync=fake:blob=stun:tcp_seq=-#stun" SPLIT, "stage 1: tcp_seq=-#stun is not supported");
    refused("a backslash in a name", "--lua-desync=fake:blob=\\stun:tcp_md5" SPLIT, "stage 1: blob=\\stun is not supported");
    refused("tcp_ts of letters", "--lua-desync=fake:blob=stun:tcp_ts=old" SPLIT, "stage 1: tcp_ts=old is not supported");
    refused("tcp_ts with a tail", "--lua-desync=fake:blob=stun:tcp_ts=-5x" SPLIT, "stage 1: tcp_ts=-5x is not supported");
    refused("tcp_seq in hex", "--lua-desync=fake:blob=stun:tcp_seq=0x10" SPLIT, "stage 1: tcp_seq=0x10 is not supported");
    refused("tcp_seq without a number", "--lua-desync=fake:blob=stun:tcp_seq" SPLIT, "stage 1: tcp_seq needs a number");
    refused("a decoy longer than the hello", "--lua-desync=multisplit:pos=1:nodrop --lua-desync=fake:blob=0x41:tcp_ts=5:tcp_seq=1000", "stage 2: tcp_seq=1000: ");
    refused("longer, not ahead", "--lua-desync=multisplit:pos=1 --lua-desync=fake:blob=reasm_data:tls_mod=sni=a.rather.long.name.example.com",
            "stage 2: a decoy longer than the hello needs tcp_ts, tcp_seq or tcp_md5");
    check_str("a parameter before the code", "a.com",
              parsed("a parameter before the code", "\"--lua-desync=luaexec:x=1:code=desync.c=tls_mod(fake_default_tls,'sni=a.com')\" --lua-desync=fake:blob=c:tcp_md5" SPLIT)
                  .prof.stage[0].sni);
    check_u64("a random id wins over one per connection", parsed("ip_id=rnd", "--lua-desync=multisplit:pos=1:ip_id=rnd").ident,
              parsed("ip_id=rnd:ip_id_conn", "--lua-desync=multisplit:pos=1:ip_id=rnd:ip_id_conn").ident);
    check("one id per connection is another strategy", 0, parsed("ip_id_conn", "--lua-desync=multisplit:pos=1:ip_id_conn").ident ==
              parsed("ip_id=rnd", "--lua-desync=multisplit:pos=1:ip_id=rnd").ident);
    refused("a decoy that ends where the hello starts", "--lua-desync=fake:blob=fake_default_tls:tcp_seq=-680:tcp_ts=100000" SPLIT,
            "stage 1: tcp_ts=100000 is newer than the hello, the server drops what comes after it");
    parsed("a decoy that ends a byte before it", "--lua-desync=fake:blob=fake_default_tls:tcp_seq=-681:tcp_ts=100000" SPLIT);
    refused("a fill of a stage that shifts its decoys", "--lua-desync=fakeddisorder:pos=1786:seqovl=1449:tcp_seq=-10000",
            "stage 1: seqovl=1449: its fill would reach the server as data");
}

static void notes_that_matter_come_first(void) {
    char text[2000];
    size_t k = 0;
    struct dsy_user u;
    static const char *const lists[] = {"hostlist-domains", "hostlist-exclude", "hostlist-exclude-domains", "hostlist-auto",
                                        "hostlist-auto-fail-threshold", "hostlist-auto-fail-time", "hostlist-auto-retrans-threshold",
                                        "hostlist-auto-retrans-maxseq", "hostlist-auto-incoming-maxseq"};
    static const char *const other[] = {"pidfile", "user", "uid", "ctrack-timeouts", "server", "ipcache-lifetime", "writable", "lua-gc", "name", "cookie",
                                        "filter-ssid", "filter-mark", "in-range", "wf-raw", "wf-save", "applist", "port", "chdir", "debug", "comment"};
    for (int i = 0; i < 20; i++) k += (size_t)snprintf(text + k, sizeof text - k, "--%s=x ", other[i]);
    snprintf(text + k, sizeof text - k, "--hostlist=/x --hostlist=/y --payload=http_req --lua-desync=multisplit:pos=2 "
             "--payload=all --lua-desync=multisplit:pos=1");
    u = parsed("notes_that_matter_come_first", text);
    check("notes_that_matter_come_first", 0,
          strncmp(u.note, "--hostlist: applies to every name; stage 1 skipped: payload http_req; --pidfile ignored; ", 89));
    check_has("the notes left out are counted", "; --writable ignored; --lua-gc ignored; and 12 more", u.note);
    k = 0;
    for (int i = 0; i < 9; i++) k += (size_t)snprintf(text + k, sizeof text - k, "--%s=x ", lists[i]);
    snprintf(text + k, sizeof text - k, "--filter-udp=443 --lua-desync=fake:blob=stun --new --lua-desync=multisplit:pos=1");
    check_str("notes of a section not run are not counted", "udp section skipped", parsed("notes of a section not run", text).note);
    k = 0;
    for (int i = 0; i < 9; i++) k += (size_t)snprintf(text + k, sizeof text - k, "--%s=x ", lists[i]);
    snprintf(text + k, sizeof text - k, "--qnum=1 --lua-desync=multisplit:pos=1");
    u = parsed("over a buffer of those that matter", text);
    check_has("over a buffer of those that matter: count", "; --hostlist-auto-fail-threshold: applies to every name; and 5 more", u.note);
}

static int whole_text(const char *s) {
    while (*s) {
        unsigned char c = (unsigned char)*s;
        int n = c < 0x80 ? 0 : c >= 0xf0 ? 3 : c >= 0xe0 ? 2 : c >= 0xc0 ? 1 : -1;
        if (n < 0) return 0;
        for (s++; n; n--, s++)
            if (((unsigned char)*s & 0xc0) != 0x80) return 0;
    }
    return 1;
}

static void a_character_is_not_cut(void) {
#define YA8 "\xd1\x8f\xd1\x8f\xd1\x8f\xd1\x8f\xd1\x8f\xd1\x8f\xd1\x8f\xd1\x8f"
#define YA32 YA8 YA8 YA8 YA8
    static const char *const text[] = {
        "--lua-desync=multisplit:pos=1:a" YA32 "=1",       "--lua-desync=multisplit:pos=1:" YA32 "=1",
        "--a" YA32 "=1 --lua-desync=multisplit:pos=1",    "a" YA32 " --lua-desync=multisplit:pos=1",
        "--payload=a" YA32 " --lua-desync=multisplit:pos=1", "--blob=q:@/" YA32 YA8 "a.bin --lua-desync=fake:blob=q:tcp_md5" SPLIT,
        "--lua-desync=multisplit:pos=1:ab\xf0\x9f\x98=1",
    };
    for (size_t i = 0; i < sizeof text / sizeof *text; i++) {
        struct dsy_user u;
        parse(text[i], &u);
        check("a_character_is_not_cut: something is said", 1, u.note[0] || u.why[0]);
        check("a_character_is_not_cut: reason", 1, whole_text(u.why));
        check("a_character_is_not_cut: note", 1, whole_text(u.note));
    }
}

static void one_blob_two_spellings_one_identity(void) {
    static const struct { const char *a, *b; } same[] = {
        {"--lua-desync=fake:blob=tls_alert:tcp_md5" SPLIT, "--lua-desync=fake:blob=0x15030100020228:tcp_md5" SPLIT},
        {"--lua-desync=multisplit:pos=1:seqovl_pattern=stun", "--lua-desync=multisplit:pos=1"},
        {"--lua-desync=multisplit:pos=1:seqovl=0:seqovl_pattern=nofile", "--lua-desync=multisplit:pos=1"},
    };
    for (size_t i = 0; i < sizeof same / sizeof *same; i++) {
        struct dsy_user a = parsed(same[i].a, same[i].a), b = parsed(same[i].b, same[i].b);
        check_u64("one_blob_two_spellings_one_identity", b.ident, a.ident);
    }
}

static void a_decoy_kept_under_a_failed_allocation(void) {
    struct dsy_user u;
    int wrong = 0;
    long k;
    for (k = 0;; k++) {
        int r;
        allocs = 0;
        fail_at = k;
        r = dsy_user_parse("--lua-desync=fake:blob=stun:tcp_seq=5" SPLIT, &u);
        fail_at = -1;
        if (allocs <= k) break;
        wrong += r != -2;
    }
    check("a_decoy_kept_under_a_failed_allocation", 0, wrong);
    check("a decoy kept: every place that allocates was tried", 1, k >= 8);
}

static void a_length_under_a_failed_allocation_is_no_refusal(void) {
    static const char text[] = "--blob=a:0x0011 --lua-init=b=1 \"--lua-desync=luaexec:code=desync.c=tls_mod(fake_default_tls,'rnd')\" "
                               "--lua-desync=multidisorder:pos=900:seqovl=#a:seqovl_pattern=c --lua-desync=multisplit:pos=1";
    struct dsy_user u;
    int wrong = 0;
    long k;
    for (k = 0;; k++) {
        int r;
        allocs = 0;
        fail_at = k;
        r = dsy_user_parse(text, &u);
        fail_at = -1;
        if (allocs <= k) break;
        wrong += r != -2;
    }
    check("a_length_under_a_failed_allocation_is_no_refusal", 0, wrong);
    check("every place that allocates was tried", 1, k >= 9);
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
        if (i == 2) put(dir, name, "--lua-desync=oob:urp=1");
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
    put(dir, "b-bad", "--lua-desync=oob:urp=1");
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
        check_str("row 2 reason", "stage 1: oob is not supported", f.v[2].why);
        check_str("row 2 text kept", "--lua-desync=oob:urp=1", f.v[2].text);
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
    every_stage_is_kept();
    an_unfooled_decoy_is_allowed_behind_the_hello();
    a_strategy_no_hello_survives_is_refused();
    what_zapret2_reads_otherwise_is_refused();
    markers_zapret2_knows_are_accepted();
    stage_name_wins_over_the_init_name();
    an_init_is_read_as_one_assignment();
    a_name_too_long_is_called_so();
    a_decoy_not_older_is_refused();
    a_long_payload_list_is_read_whole();
    own_flow_stages();
    allocation_failure_is_reported();
    blob_files_are_found_by_base_name();
    a_file_not_shipped_is_named();
    optional_blob_skips_its_stage();
    hex_blobs();
    hash_name_is_the_blob_length();
    seqovl_marker_only_where_zapret2_reads_one();
    tls_mod_lists();
    free_lua_is_refused_by_name();
    stage_payload_argument_and_negation();
    what_is_read_but_not_run_is_refused_by_name();
    odd_options_are_read();
    odd_options_that_do_not_help_are_refused();
    odd_fields_on_real_segments_are_refused();
    odd_fields_of_a_piece_are_read();
    an_argument_nobody_reads_is_noted();
    drop_without_coverage_is_refused();
    split_shapes_are_read();
    identity_follows_the_content();
    ident_of_shipped_blobs_on_disk();
    every_new_argument_is_in_the_identity();
    every_shape_argument_is_in_the_identity();
    one_quoted_line_is_split_at_options_only();
    options_are_read_the_way_getopt_reads_them();
    sections_nfqws2_never_runs();
    words_nfqws2_does_not_know_stop_it();
    out_range_decides_whether_a_stage_runs();
    as_many_blobs_as_the_text_holds();
    a_blob_is_defined_once();
    only_stages_that_act_are_counted();
    a_refusal_counts_the_stages_as_written();
    what_no_test_held_is_refused_by_name();
    double_quotes_in_tls_mod();
    the_first_section_that_matches_is_the_only_one();
    an_option_may_be_cut_short();
    stages_that_share_a_random_blob_are_not_two();
    a_comment_in_quotes_is_no_option();
    a_backslash_in_double_quotes();
    values_that_mean_something_else_are_refused();
    notes_that_matter_come_first();
    a_character_is_not_cut();
    one_blob_two_spellings_one_identity();
    a_decoy_kept_under_a_failed_allocation();
    a_length_under_a_failed_allocation_is_no_refusal();
    names();
    scan_takes_the_first_32_valid();
    scan_skips_a_silver_duplicate();
    return unit_done("dsyusermatch");
}
