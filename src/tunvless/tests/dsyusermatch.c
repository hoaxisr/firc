#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include "unit.h"
#include "dsy-files.h"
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

static const char *said(const struct dsy_user *u) {
    static char out[DSY_NOTES_MAX * 100];
    size_t at = 0;
    out[0] = 0;
    for (int i = 0; i < DSY_NOTES_MAX && u->notes[i].code; i++)
        at += (size_t)snprintf(out + at, sizeof out - at, "%s%s%s%s", i ? "; " : "", u->notes[i].code, u->notes[i].arg[0] ? " " : "",
                               u->notes[i].arg);
    return out;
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

static struct dsy_cand cand[DSY_SPLIT_MAX + 1];
static size_t ncand;

static int split(const char *text) {
    dsy_cand_free(cand, ncand);
    memset(cand, 0xa5, sizeof cand);
    return dsy_user_split(text, cand, DSY_SPLIT_MAX, &ncand);
}

static int holds(const char *what, const char *text, size_t n) {
    char name[120];
    int r = split(text);
    snprintf(name, sizeof name, "%s: split", what);
    check(name, 0, r);
    snprintf(name, sizeof name, "%s: candidates", what);
    check(name, (long)n, (long)ncand);
    if (!r && ncand == n) return 1;
    if (r) printf("     %s\n", cand[0].u.why);
    return 0;
}

static void state(const char *what, size_t k, enum dsy_cand_state want, const char *code, const char *arg) {
    char name[120];
    if (k >= ncand) return;
    snprintf(name, sizeof name, "%s: %zu state", what, k + 1);
    check(name, want, cand[k].state);
    snprintf(name, sizeof name, "%s: %zu code", what, k + 1);
    check_str(name, code, cand[k].u.code);
    snprintf(name, sizeof name, "%s: %zu arg", what, k + 1);
    check_str(name, arg, cand[k].u.arg);
    if (want != DSY_CAND_OK) {
        snprintf(name, sizeof name, "%s: %zu holds no strategy", what, k + 1);
        check(name, 1, !cand[k].u.prof.nstages && !cand[k].u.ident && cand[k].u.why[0]);
    }
    snprintf(name, sizeof name, "%s: %zu number", what, k + 1);
    check(name, (long)k + 1, cand[k].number);
}

static void shape(const char *what, const struct dsy_user *u, const char *want) {
    static const char *const kinds[] = {"?", "fake", "multisplit", "multidisorder", "hostfakesplit", "fakedsplit", "fakeddisorder", "tcpseg", "drop", "send", "udplen", "syndata", "wssize", "oob", "pktmod"};
    char got[600] = "";
    size_t k = 0;
    for (int i = 0; i < u->prof.nstages; i++) {
        const struct dsy_stage *t = &u->prof.stage[i];
        k += (size_t)snprintf(got + k, sizeof got - k, "%s%s %s", i ? "; " : "", kinds[t->kind], t->pos[0] ? t->pos : t->blob);
    }
    check_str(what, want, got);
}

static void taken(const char *what, const char *text, const char *want) {
    char name[120];
    size_t ok = 0, at = 0;
    split(text);
    for (size_t k = 0; k < ncand; k++)
        if (cand[k].state == DSY_CAND_OK && !ok++) at = k;
    snprintf(name, sizeof name, "%s: one to take", what);
    check(name, 1, (long)ok);
    if (ok) shape(what, &cand[at].u, want);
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

static void forum_paste_gives_a_quic_and_a_tls_candidate(void) {
    struct dsy_profile g;
    if (!holds("forum paste",
               "--filter-udp=443 --payload=quic_initial --lua-desync=fake:blob=fake_default_tls:repeats=6 --new "
               "--filter-tcp=443 --filter-l7=tls --payload=tls_client_hello "
               "--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000:repeats=1 --lua-desync=multisplit:pos=1,midsld",
               2))
        return;
    state("forum paste", 0, DSY_CAND_OK, "", "");
    check("forum paste: the first is for quic", DSY_QUIC, cand[0].u.prof.proto);
    shape("forum paste: quic stages", &cand[0].u, "fake fake_default_tls");
    check("forum paste: quic repeats", 6, cand[0].u.prof.stage[0].repeats);
    check("forum paste: the second is for tls", DSY_TCP, cand[1].u.prof.proto);
    state("forum paste", 1, DSY_CAND_OK, "", "");
    shape("forum paste: stages", &cand[1].u, "fake fake_default_tls; multisplit 1,midsld");
    check("forum s0 ts", -1000, cand[1].u.prof.stage[0].tcp_ts);
    check("forum s0 repeats", 1, cand[1].u.prof.stage[0].repeats);
    check_str("forum note", "", said(&cand[1].u));
    check_str("forum why empty", "", cand[1].u.why);
    check("forum number 0", 0, cand[1].u.prof.number);
    dsy_golden(1, &g);
    check_u64("forum paste is golden 1", dsy_profile_ident(&g), cand[1].u.ident);
}

static void plain_line_has_an_empty_note(void) {
    struct dsy_user u;
    check("plain line accepted", 0, parse("--lua-desync=multisplit:pos=1,midsld", &u));
    check_str("plain line note", "", said(&u));
    check("plain line one stage", 1, u.prof.nstages);
}

static void quoting_crlf_and_continuations(void) {
    struct dsy_user u;
    check("quoted crlf continuation", 0, parse("\"--lua-desync=multisplit:pos=1,midsld\" \\\r\n", &u));
    check_str("quoted crlf pos", "1,midsld", u.prof.stage[0].pos);
    check_str("quoted crlf note", "", said(&u));
    check("continuation between stages", 0,
          parse("--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000 \\\r\n  '--lua-desync=multisplit:pos=1,midsld'\r\n", &u));
    check("continuation stages", 2, u.prof.nstages);
    check_str("continuation s1 pos", "1,midsld", u.prof.stage[1].pos);
    check("whole line in double quotes", 0, parse("\"--filter-tcp=443 --lua-desync=multisplit:pos=2,midsld\"", &u));
    check_str("whole line pos", "2,midsld", u.prof.stage[0].pos);
    check_str("whole line note", "", said(&u));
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
    check_str("lone quote option named", "ignored --comment; ignored b", said(&u));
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
    check_str("init note", "", said(&u));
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
    check_str("hostlist note", "every_name --hostlist", said(&u));
    check("ipset accepted", 0, parse("--ipset=/y.txt --lua-desync=multisplit:pos=1", &u));
    check_str("ipset note", "every_name --ipset", said(&u));
}

static void the_protocol_filter_is_read(void) {
    struct dsy_user u;
    check("payload all taken", 0, parse("--payload=all --lua-desync=multisplit:pos=4", &u));
    check_str("payload all pos", "4", u.prof.stage[0].pos);
    check("l7 list with tls taken", 0, parse("--filter-l7=http,tls --lua-desync=multisplit:pos=6", &u));
    check_str("l7 list pos", "6", u.prof.stage[0].pos);
    check("l7 tlsx is not tls", -1, parse("--filter-l7=tlsx --lua-desync=multisplit:pos=6", &u));
    check("udp only taken", 0, parse("--filter-udp=443 --lua-desync=fake:blob=fake_default_tls:repeats=6", &u));
    check("udp only is for quic", DSY_QUIC, u.prof.proto);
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
    check_str("two stages left out for one reason are named once", "first_only -s34228; skip_payload http_req", said(&u));
    check("http stage before the tls one", 0,
          parse("--payload=http_req --lua-desync=multisplit:pos=2:nodrop --payload=tls_client_hello "
                "--lua-desync=multisplit:pos=1,midsld",
                &u));
    check("http stage left out", 1, u.prof.nstages);
    check_str("tls stage kept", "1,midsld", u.prof.stage[0].pos);
    check("tls stage not nodrop", 0, u.prof.stage[0].nodrop);
    check_str("http stage named", "skip_payload http_req", said(&u));
    check("one stage alone", 0, parse("--lua-desync=multisplit:pos=1,midsld", &one));
    check_u64("same strategy as the tls stage alone", one.ident, u.ident);
    check("payload after the last stage", 0, parse("--lua-desync=multisplit:pos=3 --payload=http_req", &u));
    check_str("payload after the last stage pos", "3", u.prof.stage[0].pos);
    check("known holds tls", 0, parse("--payload=known --lua-desync=multisplit:pos=4", &u));
    check_str("known pos", "4", u.prof.stage[0].pos);
    taken("new profile resets the payload", "--filter-tcp=80 --payload=http_req --lua-desync=multisplit:pos=5 --new --lua-desync=multisplit:pos=2",
          "multisplit 2");
    check("only http stages refused", -1, parse("--payload=http_req,stun --lua-desync=multisplit:pos=5", &u));
    check_str("only http stages why", "no stage acts on the tls hello", u.why);
    check_str("only http stages code", "http", u.code);
    check_str("only http stages arg", "--payload=http_req,stun", u.arg);
}

static void daemon_options_are_ignored_and_named(void) {
    struct dsy_user u;
    check("daemon options accepted", 0, parse("nfqws2 --qnum=200 --fwmark=0x40000000 --lua-desync=multisplit:pos=1,midsld", &u));
    check_str("each is named", "ignored nfqws2; ignored --qnum; ignored --fwmark", said(&u));
    check_str("daemon options pos", "1,midsld", u.prof.stage[0].pos);
    static const char *const many[] = {
        "--pidfile", "--user", "--uid", "--ctrack-timeouts", "--ctrack-disable", "--payload-disable", "--server", "--ipcache-lifetime",
        "--ipcache-hostname", "--fastpath-workaround", "--reasm-disable", "--writable", "--lua-gc", "--name", "--cookie", "--filter-ssid",
        "--filter-mark", "--wf-tcp-in", "--wf-tcp-out", "--wf-raw-part"};
    char text[4096];
    size_t k = 0;
    for (int i = 0; i < 100; i++) k += (size_t)snprintf(text + k, sizeof text - k, "%s=1 ", many[i % 20]);
    snprintf(text + k, sizeof text - k, "--lua-desync=multisplit:pos=1");
    check("many ignored options accepted", 0, parse(text, &u));
    check_str("the first seven and the number of the others",
              "ignored --pidfile; ignored --user; ignored --uid; ignored --ctrack-timeouts; ignored --ctrack-disable; "
              "ignored --payload-disable; ignored --server; more 13", said(&u));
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
    taken("443 section taken", "--filter-tcp=80 --lua-desync=multisplit:pos=5 --new --filter-tcp=443 --lua-desync=multisplit:pos=2", "multisplit 2");
    check("list holding 443", 0, parse("--filter-tcp=80,443 --lua-desync=multisplit:pos=3", &u));
    check_str("list pos", "3", u.prof.stage[0].pos);
    check("range holding 443", 0, parse("--filter-tcp=400-500 --lua-desync=multisplit:pos=4", &u));
    check_str("range pos", "4", u.prof.stage[0].pos);
    check("star holds 443", 0, parse("--filter-tcp=* --lua-desync=multisplit:pos=6", &u));
    check_str("star pos", "6", u.prof.stage[0].pos);
    check("negated 80 holds 443", 0, parse("--filter-tcp=~80 --lua-desync=multisplit:pos=7", &u));
    check_str("negated pos", "7", u.prof.stage[0].pos);
    check("every port but 443 is taken", 0, parse("--filter-tcp=~443 --lua-desync=multisplit:pos=7", &u));
    check("80 then every port but 443 is taken", 0, parse("--filter-tcp=80,~443 --lua-desync=multisplit:pos=7", &u));
    check("negated 80 then 443 holds", 0, parse("--filter-tcp=~80,443 --lua-desync=multisplit:pos=8", &u));
    check_str("negated 80 then 443 pos", "8", u.prof.stage[0].pos);
    check("80 then star holds", 0, parse("--filter-tcp=80,* --lua-desync=multisplit:pos=9", &u));
    check_str("80 then star pos", "9", u.prof.stage[0].pos);
    check("negated range holds 443", 0, parse("--filter-tcp=~1-100 --lua-desync=multisplit:pos=2", &u));
    check("negated range around 443 is taken", 0, parse("--filter-tcp=~400-500 --lua-desync=multisplit:pos=2", &u));
    check("port zero holds nothing", -1, parse("--filter-tcp=0 --lua-desync=multisplit:pos=5", &u));
    check("negated zero holds nothing", -1, parse("--filter-tcp=~0 --lua-desync=multisplit:pos=5", &u));
    check("zero then 443 holds", 0, parse("--filter-tcp=0,443 --lua-desync=multisplit:pos=3", &u));
    check("repeated filters are ored", 0, parse("--filter-tcp=80 --filter-tcp=443 --lua-desync=multisplit:pos=3", &u));
    check_str("repeated filters pos", "3", u.prof.stage[0].pos);
    check("repeated filters with 8443 are taken", 0, parse("--filter-tcp=80 --filter-tcp=8443 --lua-desync=multisplit:pos=3", &u));
    check("port 80 alone", -1, parse("--filter-tcp=80 --lua-desync=multisplit:pos=5", &u));
    check_str("port 80 alone why", "for http", u.why);
    check("range below 443 is taken", 0, parse("--filter-tcp=80-442 --lua-desync=multisplit:pos=5", &u));
    check("range above 443 is taken", 0, parse("--filter-tcp=444-500 --lua-desync=multisplit:pos=5", &u));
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
    refused("tcp_nop_del", "--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000:tcp_nop_del", "tcp_nop_del");
    refused("rst", "--lua-desync=rst:urp=midsld:tcp_ts=-1000", "stage 1: rst is not supported");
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
    refused("ninth_stage_is_refused", text, "more than 8 stages");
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
            "no stage acts on the tls hello");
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
    taken("empty in a udp section", "--filter-udp=443 --payload=empty --lua-desync=multisplit:pos=2 --new --lua-desync=multisplit:pos=1", "multisplit 1");
    taken("empty in a port 80 section", "--filter-tcp=80 --payload=empty --lua-desync=multisplit:pos=2 --new --lua-desync=multisplit:pos=1", "multisplit 1");
    taken("empty after the section taken", "--lua-desync=multisplit:pos=1 --new --payload=empty --lua-desync=multisplit:pos=2", "multisplit 1");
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
    r = dsy_user_parse("--lua-desync=rst:urp=1", &u);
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

static const char *noted(const char *text) {
    struct dsy_user u = parsed(text, text);
    return said(&u);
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
        check_str("a shipped file is not needed", "", u.code);
    }
}

static void a_file_not_shipped_is_named(void) {
    struct dsy_user u;
    refused("a_file_not_shipped_is_named", "--blob=my:@/opt/x/my_tls.bin --lua-desync=fake:blob=my:tcp_md5" SPLIT,
            "stage 1: needs the file my_tls.bin");
    parse("--blob=my:@/opt/x/my_tls.bin --lua-desync=fake:blob=my:tcp_md5" SPLIT, &u);
    check_str("a file not shipped: code", "file", u.code);
    check_str("the field holds the bare file name", "my_tls.bin", u.arg);
    parse("--lua-desync=fake:blob=tls_max:tcp_md5" SPLIT, &u);
    check_str("a name without a definition", "tls_max", u.arg);
    check_str("a name without a definition: why", "stage 1: needs the file tls_max", u.why);
    parse("--lua-desync=fake:blob=0x0:tcp_md5" SPLIT, &u);
    check_str("another refusal has another code", "value", u.code);
    parse("--blob=my:@/x/my.bin --lua-desync=multisplit:pos=1:seqovl=5:seqovl_pattern=my", &u);
    check_str("a pattern needs its file too", "my.bin", u.arg);
    parse("--blob=my:@/x/my.bin --lua-desync=multidisorder:pos=1:seqovl=#my", &u);
    check_str("a length needs its file too", "my.bin", u.arg);
    u = parsed("a definition nobody uses needs nothing", "--blob=my:@/x/my.bin --lua-desync=multisplit:pos=1");
    refused("a definition without a value", "--blob=my --lua-desync=multisplit:pos=1", "--blob=my");
}

#define GOOGLE "--blob=x:@/opt/etc/nfqws2/tls_clienthello_google_com.bin "
#define OWN_FAKE "--lua-desync=fake:blob=x:tcp_md5" SPLIT

static void file_is_found_by_the_base_name_of_its_path(void) {
    char dir[32];
    struct dsy_user u;
    files_make(dir);
    files_put(dir, "tls_clienthello_google_com.bin", dsy_hello_rutracker, sizeof dsy_hello_rutracker);
    refused("before the file is there", GOOGLE OWN_FAKE, "stage 1: needs the file tls_clienthello_google_com.bin");
    dsy_files_from(dir);
    u = parsed("unix path", GOOGLE OWN_FAKE);
    check_str("the stage plays the file", "tls_clienthello_google_com.bin", u.prof.stage[0].blob);
    u = parsed("windows path", "--blob=x:@C:\\x\\tls_clienthello_google_com.bin " OWN_FAKE);
    check_str("windows path: the same file", "tls_clienthello_google_com.bin", u.prof.stage[0].blob);
    refused("the alias is no file", "--lua-desync=fake:blob=x:tcp_md5" SPLIT, "stage 1: needs the file x");
    check("split", 0, split(GOOGLE OWN_FAKE));
    check("a candidate that can run", DSY_CAND_OK, cand[0].state);
    files_drop(dir);
    dsy_files_from(dir);
    check("split without the file", 0, split(GOOGLE OWN_FAKE));
    check("a candidate that needs a file", DSY_CAND_FILE, cand[0].state);
    check_str("the file it needs", "tls_clienthello_google_com.bin", cand[0].u.arg);
    dsy_files_from(NULL);
}

static uint64_t ident_of(const char *text) {
    struct dsy_user u;
    return parse(text, &u) ? 0 : u.ident;
}

static void refusal_of(const char *what, const char *text, const char *code, const char *arg, const char *why) {
    struct dsy_user u;
    check(what, -1, parse(text, &u));
    check_str(what, code, u.code);
    check_str(what, arg, u.arg);
    check_str(what, why, u.why);
}

static void file_that_is_there_and_unfit_says_why(void) {
    static uint8_t big[8193];
    char dir[32];
    files_make(dir);
    files_put(dir, "big.bin", big, sizeof big);
    files_put(dir, "empty.bin", big, 0);
    check("symlink", 0, symlink("big.bin", files_path(dir, "link.bin")));
    dsy_files_from(dir);
    refusal_of("8193 bytes", "--blob=x:@/a/big.bin " OWN_FAKE, "file", "big.bin", "stage 1: the file big.bin is over 8192 bytes");
    refusal_of("no bytes", "--blob=x:@/a/empty.bin " OWN_FAKE, "file", "empty.bin", "stage 1: the file empty.bin is empty");
    refusal_of("a symlink", "--blob=x:@/a/link.bin " OWN_FAKE, "file", "link.bin",
               "stage 1: the file link.bin is not a regular file");
    refusal_of("no file", "--blob=x:@/a/none.bin " OWN_FAKE, "file", "none.bin", "stage 1: needs the file none.bin");
    files_drop(dir);
    dsy_files_from(NULL);
}

static void file_that_cannot_be_read_is_not_missing(void) {
    static const char *const where[] = {
        "--blob=x:@/a/own.bin " OWN_FAKE,
        "--blob=x:@/a/own.bin --lua-desync=fake:blob=x:optional:tcp_md5" SPLIT,
        "--blob=x:@/a/own.bin --lua-desync=multisplit:pos=1:seqovl=5:seqovl_pattern=x",
        "--blob=x:@/a/own.bin --lua-desync=multisplit:pos=1:seqovl=5:seqovl_pattern=x:optional",
        "--blob=x:@/a/own.bin --lua-desync=fakedsplit:pos=1:pattern=x:tcp_md5",
        "--blob=x:@/a/own.bin --lua-desync=multisplit:pos=1:seqovl=#x",
        "--blob=x:@/a/own.bin \"--lua-init=y=tls_mod(x,'rnd')\" --lua-desync=fake:blob=y:tcp_md5" SPLIT,
    };
    char dir[32], file[64];
    files_make(dir);
    files_put(dir, "own.bin", "abc", 3);
    snprintf(file, sizeof file, "%s/own.bin", dir);
    dsy_files_from(file);
    for (size_t i = 0; i < sizeof where / sizeof *where; i++) {
        struct dsy_user u;
        check(where[i], -1, parse(where[i], &u));
        check_str(where[i], "io", u.code);
        check_str(where[i], "own.bin", u.arg);
        check_has(where[i], "could not read the file own.bin: Not a directory", u.why);
    }
    check("split", 0, split(where[0]));
    check("a candidate that cannot be judged", DSY_CAND_REFUSED, cand[0].state);
    files_drop(dir);
    dsy_files_from(NULL);
}

static void file_without_memory_for_it_is_not_missing(void) {
    static const char *const where[] = {
        "--blob=x:@/a/own.bin " OWN_FAKE,
        "--blob=x:@/a/own.bin --lua-desync=fake:blob=x:optional:tcp_md5" SPLIT,
        "--blob=x:@/a/own.bin --lua-desync=multisplit:pos=1:seqovl=5:seqovl_pattern=x",
        "--blob=x:@/a/own.bin --lua-desync=fakedsplit:pos=1:pattern=x:tcp_md5",
        "--blob=x:@/a/own.bin --lua-desync=multisplit:pos=1:seqovl=#x",
        "--blob=x:@/a/own.bin \"--lua-init=y=tls_mod(x,'rnd')\" --lua-desync=fake:blob=y:tcp_md5" SPLIT,
        "--lua-desync=fake:blob=own.bin:tcp_md5" SPLIT,
    };
    char dir[32];
    files_make(dir);
    files_put(dir, "own.bin", "abc", 3);
    for (size_t i = 0; i < sizeof where / sizeof *where; i++) {
        struct dsy_user u;
        uint64_t ident;
        int wrong = 0, r;
        long k;
        dsy_files_from(dir);
        ident = ident_of(where[i]);
        check(where[i], 1, ident != 0);
        for (k = 0;; k++) {
            dsy_files_from(dir);
            allocs = 0;
            fail_at = k;
            r = dsy_user_parse(where[i], &u);
            fail_at = -1;
            if (allocs <= k) break;
            wrong += r == -1 || (!r && u.ident != ident);
        }
        check(where[i], 0, wrong);
    }
    files_drop(dir);
    dsy_files_from(NULL);
}

static void name_alone_is_found_too(void) {
    char dir[32];
    struct dsy_user u;
    files_make(dir);
    files_put(dir, "tls_max", "abc", 3);
    dsy_files_from(dir);
    u = parsed("a name alone", "--lua-desync=fake:blob=tls_max:tcp_md5" SPLIT);
    check_str("a name alone", "tls_max", u.prof.stage[0].blob);
    u = parsed("its length", "--lua-desync=multisplit:pos=10:seqovl=#tls_max:seqovl_pattern=tls_max");
    check_str("its length", "3", u.prof.stage[0].seqovl);
    check_str("its bytes as the fill", "tls_max", u.prof.stage[0].pattern);
    u = parsed("a shipped file by its full name", "--lua-desync=fake:blob=tls_clienthello_vk_com.bin:tcp_md5" SPLIT);
    check_str("a shipped file by its full name", "tls_clienthello_vk_com", u.prof.stage[0].blob);
    files_drop(dir);
    dsy_files_from(NULL);
}

static void alias_lives_only_in_its_paste(void) {
    char dir[32];
    uint64_t a, b;
    files_make(dir);
    files_put(dir, "one.bin", "abc", 3);
    files_put(dir, "two.bin", "abd", 3);
    files_put(dir, "three.bin", "abc", 3);
    dsy_files_from(dir);
    a = ident_of("--blob=x:@one.bin " OWN_FAKE);
    b = ident_of("--blob=x:@two.bin " OWN_FAKE);
    check("both run", 1, a && b);
    check("one alias, two files, two strategies", 1, a != b);
    check_u64("two aliases, equal bytes, one strategy", a, ident_of("--blob=y:@three.bin --lua-desync=fake:blob=y:tcp_md5" SPLIT));
    files_drop(dir);
    dsy_files_from(NULL);
}

static void ident_changes_with_one_byte_of_the_file(void) {
    static uint8_t bytes[8192];
    char dir[32];
    uint64_t was;
    files_make(dir);
    memset(bytes, 'a', sizeof bytes);
    files_put(dir, "own.bin", bytes, sizeof bytes);
    dsy_files_from(dir);
    was = ident_of("--blob=x:@own.bin " OWN_FAKE);
    check("a file of 8192 bytes runs", 1, was != 0);
    bytes[sizeof bytes - 1] ^= 1;
    files_put(dir, "own.bin", bytes, sizeof bytes);
    check_u64("until the next start it is the file as read", was, ident_of("--blob=x:@own.bin " OWN_FAKE));
    dsy_files_from(dir);
    check("then it is another strategy", 1, ident_of("--blob=x:@own.bin " OWN_FAKE) != was && ident_of("--blob=x:@own.bin " OWN_FAKE));
    files_drop(dir);
    dsy_files_from(NULL);
}

static void shipped_bytes_under_an_own_name_are_the_shipped_strategy(void) {
    uint8_t more[sizeof dsy_fake_default_tls + 1] = {0};
    char dir[32];
    files_make(dir);
    memcpy(more, dsy_fake_default_tls, sizeof dsy_fake_default_tls);
    files_put(dir, "more.bin", more, sizeof more);
    files_put(dir, "own.bin", dsy_fake_default_tls, sizeof dsy_fake_default_tls);
    files_put(dir, "vk.bin", dsy_blob_find("tls_clienthello_vk_com")->b, 517);
    dsy_files_from(dir);
    check_u64("the default hello", ident_of("--lua-desync=fake:blob=fake_default_tls:tcp_md5" SPLIT), ident_of("--blob=x:@own.bin " OWN_FAKE));
    check("the default hello and a byte is another", 1, ident_of("--blob=x:@more.bin " OWN_FAKE) != ident_of("--blob=x:@own.bin " OWN_FAKE));
    check_u64("another", ident_of("--lua-desync=fake:blob=tls_clienthello_vk_com:tcp_md5" SPLIT), ident_of("--blob=x:@vk.bin " OWN_FAKE));
    files_drop(dir);
    dsy_files_from(NULL);
}

static void file_that_cannot_be_uploaded_is_not_asked_for(void) {
    struct dsy_user u;
    refused("a name with a blank", "'--blob=x:@/x/my hello.bin' " OWN_FAKE,
            "stage 1: my hello.bin: a file name is 1 to 64 of A-Z a-z 0-9 . _ - and does not start with .");
    parse("'--blob=x:@/x/my hello.bin' " OWN_FAKE, &u);
    check_str("a name with a blank: code", "value", u.code);
    check_str("a name with a blank: arg", "my hello.bin", u.arg);
    parse("--blob=x:@/x/.bin " OWN_FAKE, &u);
    check_str("a hidden file: code", "value", u.code);
    refusal_of("the name of the client's hello", "--blob=x:@/x/reasm_data " OWN_FAKE, "value", "reasm_data",
               "stage 1: reasm_data: this name means the client's own hello, a file cannot have it");
    refusal_of("a name like bytes in hex", "--blob=x:@/x/0x16.bin " OWN_FAKE, "value", "0x16.bin",
               "stage 1: 0x16.bin: a name that begins with 0x means bytes in hex, a file cannot have it");
    u = parsed("nobody uses it", "'--blob=x:@/x/my hello.bin' --lua-desync=multisplit:pos=1");
}

static void optional_blob_skips_its_stage(void) {
    struct dsy_user u = parsed("optional blob", "--lua-desync=fake:blob=tls_max:optional:tcp_md5" SPLIT);
    check("optional blob: stages", 1, u.prof.nstages);
    check_str("optional blob: note", "skip_blob tls_max", said(&u));
    u = parsed("optional pattern", "--lua-desync=multisplit:pos=1:seqovl=5:seqovl_pattern=tls_max:optional");
    check_str("optional pattern: zeros", "", u.prof.stage[0].pattern);
    check_str("optional pattern: note", "zero_blob tls_max", said(&u));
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
    check_str("a script of one's own: note", "init_ignored my.lua", said(&u));
}

static void stage_payload_argument_and_negation(void) {
    struct dsy_user u = parsed("payload=~http_req", "--lua-desync=fake:blob=stun:tcp_md5:payload=~http_req" SPLIT);
    check("payload=~http_req acts on the hello", 2, u.prof.nstages);
    u = parsed("payload=~tls_client_hello", "--lua-desync=fake:blob=stun:tcp_md5:payload=~tls_client_hello,empty" SPLIT);
    check("payload=~tls_client_hello does not", 1, u.prof.nstages);
    check_str("payload=~tls_client_hello: note", "skip_payload ~tls_client_hello,empty", said(&u));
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
        {"badsum", {.badsum = 1}, ":badsum", "badsum"},
        {"badsum=0", {.badsum = 1}, ":badsum", "badsum"},
        {"tcp_ack=-66000", {.ack = -66000}, ":tcp_ack=-66000", ""},
        {"tcp_ack=+5", {.ack = 5}, ":tcp_ack=5", ""},
        {"tcp_flags_unset=ACK", {.unset = 0x10}, ":tcp_flags_unset=16", ""},
        {"tcp_flags_set=SYN", {.set = 2}, ":tcp_flags_set=2", "syn"},
        {"tcp_flags_set=syn,Fin,,push,urg,ece,cwr:tcp_flags_unset=psh,rst", {.set = 0xeb, .unset = 0x0c},
         ":tcp_flags_set=235:tcp_flags_unset=12", "syn"},
        {"ip_ttl=4", {.ttl = 4}, ":ip_ttl=4", "ttl 4"},
        {"ip_ttl=4:tcp_md5", {.ttl = 4}, ":ip_ttl=4", ""},
        {"ip_ttl=255:tcp_md5", {.ttl = 255}, ":ip_ttl=255", ""},
        {"tcp_ack=-1:tcp_flags_set=PSH:tcp_md5", {.ack = -1, .set = 8}, ":tcp_ack=-1:tcp_flags_set=8", ""},
        {"ip_ttl=4:badsum", {.badsum = 1, .ttl = 4}, ":badsum:ip_ttl=4",
         "badsum; ttl 4"},
        {"ip_ttl=4:tcp_seq=1000000", {.ttl = 4}, ":ip_ttl=4", ""},
        {"badsum:tcp_ts=-600000", {.badsum = 1}, ":badsum", ""},
        {"badsum:tcp_md5", {.badsum = 1}, ":badsum", ""},
        {"badsum:tcp_ack=-66000", {.badsum = 1, .ack = -66000}, ":badsum:tcp_ack=-66000", ""},
        {"badsum:tcp_seq=1000000", {.badsum = 1}, ":badsum", ""},
        {"ip_ttl=70:badsum", {.badsum = 1, .ttl = 70}, ":badsum:ip_ttl=70", "badsum"},
        {"ip_ttl=63:badsum", {.badsum = 1, .ttl = 63}, ":badsum:ip_ttl=63",
         "badsum; ttl 63"},
        {"tcp_seq=5000:tcp_ack=-66000", {.ack = -66000}, ":tcp_ack=-66000", ""},
        {"tcp_ts=-1:tcp_flags_unset=ACK", {.unset = 0x10}, ":tcp_flags_unset=16", ""},
        {"tcp_ts=100000:tcp_flags_unset=ACK:tcp_flags_set=SYN", {.set = 2, .unset = 0x10}, ":tcp_flags_set=2:tcp_flags_unset=16",
         "syn"},
        {"tcp_md5:tcp_flags_set=URG", {.set = 0x20}, ":tcp_flags_set=32", ""},
        {"ip_autottl=-2,3-20", {.delta = -2, .min = 3, .max = 20}, ":ip_autottl=-2,3-20", ""},
        {"ip_autottl=-1,3-20", {.delta = -1, .min = 3, .max = 20}, ":ip_autottl=-1,3-20", ""},
        {"ip_autottl=-2,5-5:ip_ttl=4", {.delta = -2, .min = 5, .max = 5, .ttl = 4}, ":ip_ttl=4:ip_autottl=-2,5-5", ""},
        {"ip_autottl=-2,3-20:badsum", {.delta = -2, .min = 3, .max = 20, .badsum = 1}, ":badsum:ip_autottl=-2,3-20", ""},
        {"ip_autottl=+5,3-255:tcp_md5", {.delta = 5, .min = 3, .max = 255}, ":ip_autottl=5,3-255", ""},
        {"ip_autottl=-255,1-1", {.delta = -255, .min = 1, .max = 1}, ":ip_autottl=-255,1-1", ""},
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
              got->unset == row[i].want.unset && got->ttl == row[i].want.ttl && got->delta == row[i].want.delta &&
              got->min == row[i].want.min && got->max == row[i].want.max);
        snprintf(w, sizeof w, "%s: its note", row[i].arg);
        check_str(w, row[i].note, said(&u));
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
        {"ip_autottl=0,3-20", "stage 1: ip_autottl=0,3-20 reaches the server, which would read the decoy; the first number must be below 0"},
        {"ip_autottl=2,3-20:ip_ttl=4", "stage 1: ip_autottl=2,3-20 reaches the server"},
        {"ip_autottl=-2,3-20:tcp_seq=500", "stage 1: tcp_seq=500: the server keeps the decoy, an upload past 500 bytes is corrupted; use tcp_seq=-10000"},
        {"ip_autottl", "stage 1: ip_autottl: takes delta,min-max as in -2,3-20"},
        {"ip_autottl=-2", "stage 1: ip_autottl=-2: takes delta,min-max as in -2,3-20"},
        {"ip_autottl=-2,3", "stage 1: ip_autottl=-2,3: takes delta,min-max"},
        {"ip_autottl=-2,20-3", "stage 1: ip_autottl=-2,20-3: takes delta,min-max"},
        {"ip_autottl=-2,0-20", "stage 1: ip_autottl=-2,0-20: takes delta,min-max"},
        {"ip_autottl=-2,+3-20", "stage 1: ip_autottl=-2,+3-20: takes delta,min-max"},
        {"ip_autottl=-2,3-+20", "stage 1: ip_autottl=-2,3-+20: takes delta,min-max"},
        {"ip_autottl=-2,3-256", "stage 1: ip_autottl=-2,3-256: takes delta,min-max"},
        {"ip_autottl=-256,3-20", "stage 1: ip_autottl=-256,3-20: takes delta,min-max"},
        {"ip_autottl=,3-20", "stage 1: ip_autottl=,3-20: takes delta,min-max"},
        {"ip_autottl=-2,3-20x", "stage 1: ip_autottl=-2,3-20x: takes delta,min-max"},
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
              "badsum; ttl 4", said(&u));
    u = parsed("badsum with a tcp_ack the server drops", "--lua-desync=hostfakesplit:badsum:ip_ttl=4:tcp_ack=-66000:tcp_ts_up");
    check_str("badsum with a tcp_ack the server drops: note", "", said(&u));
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
    check_str("badsum in the second stage: note", "badsum", said(&u));
    parse("--lua-desync=hostfakesplit:blob=fake_default_tls:badsum", &u);
    check_str("a refused strategy carries no note of its decoy", "", said(&u));
    parsed("FIN without ACK", DECOY "tcp_flags_set=FIN:tcp_flags_unset=ACK" SPLIT);
}

static void odd_fields_on_real_segments_are_refused(void) {
    static const char *const args[] = {"badsum", "tcp_ack=5", "tcp_flags_set=SYN", "tcp_flags_unset=ACK", "ip_ttl=4", "ip_autottl=-2,3-20"};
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
    check_str("an_argument_nobody_reads_is_noted", "no_effect midhost", said(&u));
}

static void drop_without_coverage_is_refused(void) {
    struct dsy_user u;
    refused("drop_without_coverage_is_refused", "--lua-desync=drop", "the hello is dropped and never sent");
    refused("drop_without_coverage_is_refused: a part", "--lua-desync=tcpseg:pos=0,1 --lua-desync=drop", "never sent");
    refused("drop_without_coverage_is_refused: fooled", "--lua-desync=tcpseg:pos=0,-1:tcp_md5 --lua-desync=drop", "never sent");
    u = parsed("the whole hello and drop", "--lua-desync=tcpseg:pos=0,-1:seqovl=1 --lua-desync=drop:payload=tls_client_hello:dir=any");
    check_str("the whole hello and drop: note", "", said(&u));
    refused("drop of what comes in", "--lua-desync=drop:dir=in", "dir=in");
}

static void split_shapes_are_read(void) {
    struct dsy_user u = parsed("first of a list", "--lua-desync=fakedsplit:pos=1,midsld:tcp_md5");
    check_str("first of a list: kept", "1", u.prof.stage[0].pos);
    check_str("first of a list: note", "one_marker pos=1,midsld", said(&u));
    u = parsed("two_hundred_sixty_repeats", "--lua-desync=tcpseg:pos=0,1:repeats=260");
    check("two_hundred_sixty_repeats", 260, u.prof.stage[0].repeats);
    refused("a list zapret2 cannot read", "--lua-desync=fakedsplit:pos=midsld,1:tcp_md5", "pos=midsld,1");
    refused("one end of a range", "--lua-desync=tcpseg:pos=1", "pos=1: tcpseg takes two markers");
    refused("three ends of a range", "--lua-desync=tcpseg:pos=1,2,3", "pos=1,2,3: tcpseg takes two markers");
    refused("a range without ends", "--lua-desync=tcpseg:tcp_md5", "stage 1: tcpseg without pos=");
    refused("unfooled fake parts", "--lua-desync=fakedsplit:pos=1", "needs tcp_ts, tcp_seq or tcp_md5");
    refused("midhost of an unknown marker", "--lua-desync=hostfakesplit:midhost=mid:tcp_md5", "midhost=mid");
    parse("--lua-desync=fakedsplit:pattern=my:tcp_md5", &u);
    check_str("a pattern of fake parts needs its file", "my", u.arg);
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
    check_str("the same inside a quoted line: note", "", said(&u));
}

static void options_are_read_the_way_getopt_reads_them(void) {
    static const char *const same[] = {
        "--filter-tcp 443 --payload tls_client_hello --lua-desync multisplit:pos=2",
        "-filter-tcp=443 -payload=tls_client_hello -lua-desync=multisplit:pos=2",
        "-filter-tcp 443 -lua-desync multisplit:pos=2",
        "\"--filter-tcp 443 --lua-desync multisplit:pos=2\"",
        "\"-filter-tcp=443 -lua-desync=multisplit:pos=2\"",
        "\"-filter-tcp=80 -new --lua-init=a=assert(tls_mod(fake_default_tls,'rnd'),'x -text') -lua-desync=multisplit:pos=2\"",
        "--filter-tcp=80 --new=youtube --lua-desync=multisplit:pos=2",
        "--lua-desync=multisplit:pos=2 -- --lua-desync=multisplit:pos=5",
    };
    struct dsy_user u;
    for (size_t i = 0; i < sizeof same / sizeof *same; i++) {
        u = parsed(same[i], same[i]);
        check("options_are_read_the_way_getopt_reads_them: stages", 1, u.prof.nstages);
        check_str("options_are_read_the_way_getopt_reads_them: pos", "2", u.prof.stage[0].pos);
    }
    u = parsed("a separate value of an ignored option", "-qnum 200 --hostlist /x.txt --lua-desync=multisplit:pos=2 -- tail");
    check_str("a separate value of an ignored option: note", "every_name --hostlist; ignored -qnum; rest_ignored", said(&u));
    u = parsed("separate blob and init", "--blob z:0x00ff \"--lua-init\" \"pat=assert(tls_mod(fake_default_tls,'sni=a.com'),'a --text')\" "
               "--lua-desync fake:blob=z:tcp_md5 --lua-desync fake:blob=pat:tcp_md5" SPLIT);
    check_str("separate blob", "0x00ff", u.prof.stage[0].blob);
    check_str("separate init", "a.com", u.prof.stage[1].sni);
    refused("a value left out", "--lua-desync=multisplit:pos=2 --payload", "--payload needs a value");
    refused("a value nobody expects", "--skip=1 --lua-desync=multisplit:pos=2", "--skip=1 takes no value");
}

static void a_section_for_other_traffic_is_no_tls_strategy(void) {
    static const struct {
        const char *filter;
        enum dsy_cand_state state;
        const char *code, *arg;
    } other[] = {{"--filter-l3=ipv6", DSY_CAND_REFUSED, "argument", "--filter-l3=ipv6"},
                 {"--filter-l7=http", DSY_CAND_REFUSED, "http", "--filter-l7=http"},
                 {"--filter-l7=unknown", DSY_CAND_REFUSED, "no_tls", "--filter-l7=unknown"},
                 {"--filter-l7=tls --filter-l7=http", DSY_CAND_REFUSED, "http", "--filter-l7=http"},
                 {"--filter-udp=443", DSY_CAND_REFUSED, "no_quic", "multisplit"},
                 {"--filter-l7=quic", DSY_CAND_REFUSED, "no_quic", "multisplit"},
                 {"--filter-udp=443 --filter-l7=stun", DSY_CAND_REFUSED, "argument", "--filter-udp=443"},
                 {"--filter-udp 5000", DSY_CAND_REFUSED, "argument", "--filter-udp=5000"},
                 {"--filter-icmp=8", DSY_CAND_REFUSED, "argument", "--filter-icmp=8"},
                 {"--filter-ipp=50", DSY_CAND_REFUSED, "argument", "--filter-ipp=50"},
                 {"--filter-tcp=0", DSY_CAND_REFUSED, "no_tls", "--filter-tcp=0"}};
    static const char *const ours[] = {"--filter-l3=ipv4", "--filter-l3=ipv6 --filter-l3=ipv4", "--filter-l3=ipv4 --filter-l3=ipv6", "--filter-l3=ipv4,ipv6", "--filter-l7=all",
                                       "--filter-l7=known", "--filter-l7=http --filter-l7=tls", "--filter-l7=http,all",
                                       "--filter-udp=443 --filter-tcp=443", "--filter-icmp=8 --filter-tcp=443"};
    static const char *const idle[] = {"--skip", "--template", "--template=tpl"};
    char text[200];
    struct dsy_user u;
    for (size_t i = 0; i < sizeof other / sizeof *other; i++) {
        snprintf(text, sizeof text, "%s --hostlist=/x --lua-desync=multisplit:pos=5 --new --lua-desync=multisplit:pos=2", other[i].filter);
        if (!holds(other[i].filter, text, 2)) continue;
        state(other[i].filter, 0, other[i].state, other[i].code, other[i].arg);
        shape("a_section_for_other_traffic_is_no_tls_strategy", &cand[1].u, "multisplit 2");
        check_str("a_section_for_other_traffic_is_no_tls_strategy: note", "", said(&cand[1].u));
    }
    for (size_t i = 0; i < sizeof ours / sizeof *ours; i++) {
        snprintf(text, sizeof text, "%s --lua-desync=multisplit:pos=5", ours[i]);
        shape("a section that holds tls over ipv4", &(struct dsy_user){.prof = parsed(ours[i], text).prof}, "multisplit 5");
    }
    for (size_t i = 0; i < sizeof idle / sizeof *idle; i++) {
        snprintf(text, sizeof text, "%s --hostlist=/x --lua-desync=rst:urp=1 --new --lua-desync=multisplit:pos=2", idle[i]);
        u = parsed(idle[i], text);
        shape("a section nfqws2 never runs is no candidate", &u, "multisplit 2");
        check_str("a section nfqws2 never runs is no candidate: note", "section_skipped 1", said(&u));
    }
    if (holds("a section nfqws2 never runs beside two", "--skip --lua-desync=rst --new --lua-desync=multisplit:pos=1 --new --lua-desync=multisplit:pos=2", 2))
        check_str("a section nfqws2 never runs beside two: note", "", said(&cand[1].u));
    u = parsed("skip ends with its section", "--skip --lua-desync=rst:urp=1 --new --lua-desync=multisplit:pos=2 --new --skip --payload=empty --lua-desync=x");
    shape("skip ends with its section: stages", &u, "multisplit 2");
    refused("import", "--template=t --lua-desync=multisplit:pos=5 --new --import=t", "--import=t is not supported");
    refused("import beside a stage", "--import t --lua-desync=multisplit:pos=2", "--import=t is not supported");
    taken("import in another section", "--lua-desync=multisplit:pos=2 --new --import=t --lua-desync=multisplit:pos=5", "multisplit 2");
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
        snprintf(note, sizeof note, "skip_range %s", never[i]);
        check_str("out_range_decides_whether_a_stage_runs: note", note, said(&u));
    }
    for (size_t i = 0; i < sizeof runs / sizeof *runs; i++) {
        snprintf(text, sizeof text, "'--out-range=%s' --lua-desync=multisplit:pos=5", runs[i]);
        u = parsed(runs[i], text);
        snprintf(note, sizeof note, "first_only %s", runs[i]);
        check_str("a range that holds the hello", note, said(&u));
    }
    u = parsed("a stage of empty packets that never runs", "--payload=empty --out-range=x --lua-desync=multisplit:pos=5 --out-range=a --payload=all" SPLIT);
    check("a stage of empty packets that never runs: stages", 1, u.prof.nstages);
    check_str("the whole range needs no note", "", noted("--out-range=a --lua-desync=multisplit:pos=5"));
    taken("a new section resets the range", "--filter-tcp=80 --out-range=x --lua-desync=multisplit:pos=5 --new --lua-desync=multisplit:pos=2", "multisplit 2");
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
    check("a random blob after 300 names: its place", 301, u.prof.stage[0].share);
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
    refused("the ninth that acts", text, "more than 8 stages");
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

static void an_option_may_be_cut_short(void) {
    static const char *const same[] = {"--lua-des=multisplit:pos=2", "--lua-d multisplit:pos=2", "-lua-des=multisplit:pos=2",
                                       "--filter-t=80 --ne --lua-desync=multisplit:pos=2",
                                       "--ski --lua-desync=multisplit:pos=5 --ne=a --lua-desync=multisplit:pos=2",
                                       "\"--filter-t=443 --lua-des=multisplit:pos=2\"", "--wf-tcp-out=443 --lua-desync=multisplit:pos=2",
                                       "--hostlist-auto=/x --lua-desync=multisplit:pos=2"};
    for (size_t i = 0; i < sizeof same / sizeof *same; i++) check_str(same[i], "2", parsed(same[i], same[i]).prof.stage[0].pos);
    refused("the start of two", "--payl=http_req --lua-desync=multisplit:pos=5", "--payl=http_req: the start of several options");
    refused("the start of many", "-f=1 --lua-desync=multisplit:pos=5", "-f=1: the start of several options");
    refused("not an option", "--payloads=all --lua-desync=multisplit:pos=5", "--payloads=all: not an option of nfqws2");
    taken("not an option in another section", "--filter-tcp=80 --payloads=all --lua-desync=multisplit:pos=5 --new" SPLIT, "multisplit 1");
    refused("not an option without a stage", "--filter-tcp=443 --payloads=all", "--payloads=all: not an option of nfqws2");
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
    check_str("a_comment_in_quotes_is_no_option: note", "", said(&u));
    u = parsed("a comment without a space", "\"--lua-init=pat=tls_mod(fake_default_tls,'sni=a.com') --was=1 -x\" --lua-desync=fake:blob=pat:tcp_md5" SPLIT);
    check_str("a comment without a space: note", "", said(&u));
    u = parsed("a comment inside a quoted line", "\"--lua-init pat=tls_mod(fake_default_tls,'sni=a.com') -- it is --lua-desync=fake:blob=pat:tcp_md5" SPLIT "\"");
    check("a comment inside a quoted line: stages", 2, u.prof.nstages);
    u = parsed("the end of options in a quoted line", "\"--lua-desync=multisplit:pos=1 -- tail\"");
    check_str("the end of options in a quoted line: note", "rest_ignored", said(&u));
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

static void every_note_has_its_code(void) {
#define PLAIN "--lua-desync=multisplit:pos=1"
    static const struct {
        const char *text, *want;
    } row[] = {
        {"--ipset=/y.txt " PLAIN, "every_name --ipset"},
        {"--filter-tcp=8443 " PLAIN, "any_port 8443"},
        {"--lua-desync=circular:fails=2 " PLAIN ":strategy=1", "auto circular:fails=2"},
        {"--in-range=a --lua-desync=circular --in-range=x " PLAIN ":strategy=1", "auto --in-range=a; auto circular"},
        {PLAIN ":strategy=1 --lua-desync=multisplit:pos=2:strategy=2", "split_numbers"},
        {"--ipset=/y " PLAIN ":strategy=1 --lua-desync=multisplit:pos=2:strategy=2", "split_numbers; every_name --ipset"},
        {"--payload=http_req --lua-desync=circular --payload=all --lua-desync=circular " PLAIN ":strategy=1", "other_packets circular; auto circular"},
        {"--lua-desync=circular " PLAIN ":strategy=1 --lua-desync=multisplit:pos=9", "auto circular; never_runs multisplit:pos=9"},
        {"--out-range=-d10 " PLAIN, "first_only -d10"},
        {"--payload=http_req --lua-desync=multisplit:pos=2 --payload=all " PLAIN, "skip_payload http_req"},
        {"--lua-desync=multisplit:pos=2:payload=http_req " PLAIN, "skip_payload http_req"},
        {"--out-range=x --lua-desync=multisplit:pos=2 --out-range=a " PLAIN, "skip_range x"},
        {"--lua-desync=fake:blob=none.bin:optional:tcp_md5 " PLAIN, "skip_blob none.bin"},
        {PLAIN ":seqovl=5:seqovl_pattern=none.bin:optional", "zero_blob none.bin"},
        {"--lua-init=@/opt/my.lua " PLAIN, "init_ignored my.lua"},
        {"--lua-desync=fakedsplit:pos=2,5:tcp_md5", "one_marker pos=2,5"},
        {PLAIN ":midhost=midsld", "no_effect midhost"},
        {"nfqws2 --qnum=200 " PLAIN, "ignored nfqws2; ignored --qnum"},
        {PLAIN " -- tail", "rest_ignored"},
        {"--skip --lua-desync=drop --new " PLAIN, "section_skipped 1"},
        {"--lua-desync=fake:blob=stun:tcp_md5:tcp_flags_set=SYN " PLAIN, "syn"},
        {"--lua-desync=fake:blob=stun:badsum " PLAIN, "badsum"},
        {"--lua-desync=fake:blob=stun:ip_ttl=4 " PLAIN, "ttl 4"},
    };
    char text[200], want[200];
    int first, minor;
    for (size_t i = 0; i < sizeof row / sizeof *row; i++) {
        check(row[i].text, 0, split(row[i].text));
        check_str(row[i].text, row[i].want, said(&cand[0].u));
        first = strstr("syn badsum ttl", cand[0].u.notes[0].code) != NULL;
        if (strncmp(row[i].text, "--skip", 6)) {
            snprintf(text, sizeof text, first ? "--ipset=/y %s" : "--lua-desync=fake:blob=stun:badsum %s", row[i].text);
            snprintf(want, sizeof want, first ? "%s; every_name --ipset" : "badsum; %s", row[i].want);
            check(text, 0, split(text));
            check_str(text, want, said(&cand[0].u));
            check(row[i].text, 0, split(row[i].text));
        }
        if (ncand > 1 || strstr(row[i].text, " -- ")) continue;
        minor = strstr("ignored one_marker no_effect section_skipped", cand[0].u.notes[0].code) != NULL;
        snprintf(text, sizeof text, minor ? "%s --payload=http_req --lua-desync=drop" : "--skip --lua-desync=drop --new %s", row[i].text);
        snprintf(want, sizeof want, minor ? "skip_payload http_req; %s" : "%s; section_skipped 1", row[i].want);
        check(text, 0, split(text));
        check_str(text, want, said(&cand[0].u));
    }
}

static void what_is_said_twice_is_counted_once(void) {
    static const char *const ten[] = {"uid", "user", "name", "port", "chdir", "debug", "cookie", "writable", "lua-gc", "comment"};
    static const char late[] = "--hostlist=/x --uid=2 --lua-gc=3 " PLAIN;
    char text[4000];
    size_t k = 0;
    struct dsy_user u;
    for (int i = 0; i < 100; i++) k += (size_t)snprintf(text + k, sizeof text - k, "--%s=%d ", ten[i % 10], i);
    snprintf(text + k, sizeof text - k, "%s", late);
    u = parsed("what_is_said_twice_is_counted_once", text);
    check_str("what_is_said_twice_is_counted_once",
              "every_name --hostlist; ignored --uid; ignored --user; ignored --name; ignored --port; ignored --chdir; ignored --debug; more 4", said(&u));
    k = 0;
    for (int i = 0; i < 300; i++) k += (size_t)snprintf(text + k, sizeof text - k, "word%d ", i);
    snprintf(text + k, sizeof text - k, PLAIN);
    u = parsed("300 words", text);
    check_str("nine words", "ignored a; ignored b; ignored c; ignored d; ignored e; ignored f; ignored g; more 2", noted("a b c d e f g h i " PLAIN));
    check_str("300 words", "ignored word0; ignored word1; ignored word2; ignored word3; ignored word4; ignored word5; ignored word6; more 293", said(&u));
}

static void notes_that_matter_come_first(void) {
    char text[2000];
    size_t k = 0;
    struct dsy_user u;
    static const char *const lists[] = {"hostlist-domains", "hostlist-exclude", "hostlist-exclude-domains", "hostlist-auto",
                                        "hostlist-auto-fail-threshold", "hostlist-auto-fail-time", "hostlist-auto-retrans-threshold",
                                        "hostlist-auto-retrans-maxseq", "hostlist-auto-incoming-maxseq"};
    static const char *const other[] = {"pidfile", "user", "uid", "ctrack-timeouts", "server", "ipcache-lifetime", "writable", "lua-gc", "name", "cookie",
                                        "filter-ssid", "filter-mark", "wf-l3", "wf-raw", "wf-save", "applist", "port", "chdir", "debug", "comment"};
    for (int i = 0; i < 20; i++) k += (size_t)snprintf(text + k, sizeof text - k, "--%s=x ", other[i]);
    snprintf(text + k, sizeof text - k, "--hostlist=/x --hostlist=/y --payload=http_req --lua-desync=multisplit:pos=2 "
             "--payload=all --lua-desync=multisplit:pos=1");
    u = parsed("notes_that_matter_come_first", text);
    check_str("notes_that_matter_come_first",
              "every_name --hostlist; skip_payload http_req; ignored --pidfile; ignored --user; ignored --uid; "
              "ignored --ctrack-timeouts; ignored --server; more 15", said(&u));
    k = 0;
    for (int i = 0; i < 9; i++) k += (size_t)snprintf(text + k, sizeof text - k, "--%s=x ", lists[i]);
    snprintf(text + k, sizeof text - k, "--qnum=1 --lua-desync=multisplit:pos=1");
    u = parsed("over a buffer of those that matter", text);
    check_str("nine of those that matter",
              "every_name --hostlist-domains; every_name --hostlist-exclude; every_name --hostlist-exclude-domains; "
              "every_name --hostlist-auto; every_name --hostlist-auto-fail-threshold; every_name --hostlist-auto-fail-time; "
              "every_name --hostlist-auto-retrans-threshold; more 3", said(&u));
    k = 0;
    for (int i = 0; i < 8; i++) k += (size_t)snprintf(text + k, sizeof text - k, "--%s=x ", lists[i]);
    snprintf(text + k, sizeof text - k, "--lua-desync=fake:blob=stun:badsum --lua-desync=fake:blob=stun:ip_ttl=3 --lua-desync=multisplit:pos=1");
    u = parsed("what can break a site after eight others", text);
    check_str("what can break a site stands before eight others",
              "badsum; ttl 3; every_name --hostlist-domains; every_name --hostlist-exclude; every_name --hostlist-exclude-domains; "
              "every_name --hostlist-auto; every_name --hostlist-auto-fail-threshold; more 3", said(&u));
    k = 0;
    for (int i = 0; i < 8; i++) k += (size_t)snprintf(text + k, sizeof text - k, "--%s=x ", other[i]);
    snprintf(text + k, sizeof text - k, "--lua-desync=multisplit:pos=1");
    u = parsed("eight fit", text);
    check_str("eight are told whole",
              "ignored --pidfile; ignored --user; ignored --uid; ignored --ctrack-timeouts; ignored --server; "
              "ignored --ipcache-lifetime; ignored --writable; ignored --lua-gc", said(&u));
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
        check("a_character_is_not_cut: something is said", 1, said(&u)[0] || u.why[0]);
        check("a_character_is_not_cut: reason", 1, whole_text(u.why));
        check("a_character_is_not_cut: note", 1, whole_text(said(&u)));
    }
    check("an argument is cut at a character", 70,
          (long)strlen(parsed("35 letters fit in 71 bytes", "\"" YA32 YA32 "\" --lua-desync=multisplit:pos=1").notes[0].arg));
}

static void bytes_that_are_no_character_are_not_told(void) {
    static const struct { const char *text, *note; } row[] = {
        {"\xed\xa0\x80z --lua-desync=multisplit:pos=1", "ignored z"},
        {"\xf4\x90\x80\x80y --lua-desync=multisplit:pos=1", "ignored y"},
        {"\xe0\x80\x80x --lua-desync=multisplit:pos=1", "ignored x"},
        {"\xf0\x80\x80\x80w --lua-desync=multisplit:pos=1", "ignored w"},
        {"\xed\x9f\xbf --lua-desync=multisplit:pos=1", "ignored \xed\x9f\xbf"},
        {"\xf4\x8f\xbf\xbf --lua-desync=multisplit:pos=1", "ignored \xf4\x8f\xbf\xbf"},
        {"\xe0\xa0\x80 --lua-desync=multisplit:pos=1", "ignored \xe0\xa0\x80"},
        {"\xf0\x90\x80\x80 --lua-desync=multisplit:pos=1", "ignored \xf0\x90\x80\x80"},
        {"\xed\xa0\x80 --lua-desync=multisplit:pos=1", ""},
        {"--lua-init=@a/b/ --lua-desync=multisplit:pos=1", ""},
    };
    for (size_t i = 0; i < sizeof row / sizeof *row; i++) {
        struct dsy_user u = parsed("bytes_that_are_no_character_are_not_told", row[i].text);
        check_str("bytes_that_are_no_character_are_not_told", row[i].note, said(&u));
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

static void render_order(const struct dsy_order *o, char *out, size_t cap) {
    size_t at = 0;
    out[0] = 0;
    for (size_t i = 0; i <= o->n && at < cap; i++) {
        if (i == o->above) at += (size_t)snprintf(out + at, cap - at, "|");
        if (i < o->n) at += (size_t)snprintf(out + at, cap - at, "%s%s", o->names[i], i + 1 < o->n && i + 1 != o->above ? "," : "");
    }
}

static void order_text(const char *what, const char *text, size_t len, int rc, const char *want) {
    static struct dsy_order o;
    char got[512], label[128];
    memset(&o, 0x5a, sizeof o);
    snprintf(label, sizeof label, "order %s: parsed", what);
    check(label, rc, dsy_order_parse(text, len, &o));
    if (rc) return;
    render_order(&o, got, sizeof got);
    snprintf(label, sizeof label, "order %s: names", what);
    check_str(label, want, got);
}

#define ORDER_TEXT(what, lit, rc, want) order_text(what, lit, sizeof lit - 1, rc, want)

static void an_order_is_one_name_per_line_and_a_star(void) {
    ORDER_TEXT("above and below", "a\n*\nb\n", 0, "a|b");
    ORDER_TEXT("crlf", "b\r\na\r\n*\r\n", 0, "b,a|");
    ORDER_TEXT("no star is all above", "a\nb", 0, "a,b|");
    ORDER_TEXT("empty lines", "\n\na\n\n*\n\n", 0, "a|");
    ORDER_TEXT("a star alone", "*\n", 0, "|");
    ORDER_TEXT("an empty file", "", 0, "|");
    ORDER_TEXT("all below", "*\nx-1\ny_2\n", 0, "|x-1,y_2");
    ORDER_TEXT("32 characters", "abcdefghijklmnopqrstuvwxyz012345\n", 0, "abcdefghijklmnopqrstuvwxyz012345|");
    ORDER_TEXT("two stars", "a\n*\n*\n", -1, "");
    ORDER_TEXT("a repeated name", "a\nb\na\n", -1, "");
    ORDER_TEXT("a name on both sides", "a\n*\na\n", -1, "");
    ORDER_TEXT("a capital", "A\n", -1, "");
    ORDER_TEXT("33 characters", "abcdefghijklmnopqrstuvwxyz0123456\n", -1, "");
    ORDER_TEXT("a space inside", "a b\n", -1, "");
    ORDER_TEXT("a space before", " a\n", -1, "");
    ORDER_TEXT("a lone cr inside", "a\rb\n", -1, "");
    ORDER_TEXT("a zero byte", "a\n\0b\n", -1, "");
    ORDER_TEXT("a zero byte after a name", "a\0\n", -1, "");
    ORDER_TEXT("a dot file", ".order\n", -1, "");
    ORDER_TEXT("two stars on a line", "**\n", -1, "");
}

#undef ORDER_TEXT

static void an_order_has_room_for_256_names_in_16384_bytes(void) {
    static char text[DSY_ORDER_TEXT_MAX + 2];
    static struct dsy_order o;
    size_t at = 0;
    for (int i = 0; i < 256; i++) at += (size_t)snprintf(text + at, sizeof text - at, "n%d\n", i);
    check("order 256 names: taken", 0, dsy_order_parse(text, at, &o));
    check("order 256 names: all of them", 256, (long)o.n);
    check_str("order 256 names: the last", "n255", o.names[255]);
    at += (size_t)snprintf(text + at, sizeof text - at, "n256\n");
    check("order 257 names: refused", -1, dsy_order_parse(text, at, &o));
    memset(text, '\n', sizeof text);
    check("order 16384 bytes: taken", 0, dsy_order_parse(text, DSY_ORDER_TEXT_MAX, &o));
    check("order 16385 bytes: refused", -1, dsy_order_parse(text, DSY_ORDER_TEXT_MAX + 1, &o));
}

static void an_order_is_read_from_the_strategies_directory(void) {
    char dir[] = "/tmp/dsyorderXXXXXX", path[64], got[64];
    static struct dsy_order o;
    static char big[DSY_ORDER_TEXT_MAX + 1];
    if (!mkdtemp(dir)) {
        check("order read: mkdtemp", 0, -1);
        return;
    }
    snprintf(path, sizeof path, "%s/.order", dir);
    check("order read: no directory given", 0, dsy_order_read(NULL, &o));
    check("order read: no file", 0, dsy_order_read(dir, &o));
    put(dir, ".order", "k\n*\nj\n");
    check("order read: a file", 1, dsy_order_read(dir, &o));
    render_order(&o, got, sizeof got);
    check_str("order read: its names", "k|j", got);
    put(dir, ".order", "*\n");
    check("order read: a star alone is no order", 0, dsy_order_read(dir, &o));
    put(dir, ".order", "");
    check("order read: an empty file is no order", 0, dsy_order_read(dir, &o));
    put(dir, ".order", "k\nk\n");
    check("order read: a file that is no order", -1, dsy_order_read(dir, &o));
    memset(big, '\n', sizeof big);
    FILE *f = fopen(path, "w");
    if (f) {
        fwrite(big, 1, sizeof big, f);
        fclose(f);
    }
    check("order read: over 16384 bytes", -1, dsy_order_read(dir, &o));
    unlink(path);
    put(dir, "real", "k\n");
    if (symlink("real", path)) check("order read: symlink", 0, -1);
    check("order read: a link is not followed", -1, dsy_order_read(dir, &o));
    unlink(path);
    mkdir(path, 0755);
    check("order read: a directory", -1, dsy_order_read(dir, &o));
    rmdir(path);
    if (mkfifo(path, 0644)) check("order read: mkfifo", 0, -1);
    check("order read: a fifo", -1, dsy_order_read(dir, &o));
    unlink(path);
    snprintf(path, sizeof path, "%s/real", dir);
    unlink(path);
    rmdir(dir);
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
        if (i == 2) put(dir, name, "--lua-desync=rst:urp=1");
        else if (i == 10) put(dir, name, "--lua-desync=multisplit:pos=1,19");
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

static void scan_keeps_a_file_equal_to_a_built_in(void) {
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
    if (f.n == 2) check("a file equal to a Silver row has its place", 0, f.v[0].index);
    if (f.n == 2) check_str("a file equal to a Silver row is not refused", "", f.v[0].why);
    dsy_user_files_free(&f);
    n = dsy_user_scan(dir, names, NULL, 4);
    check("scan keeps a file equal to a Silver row", 2, (long)n);
    check_str("scan keeps the other file", "b-own", names[1]);
    snprintf(path, sizeof path, "rm -rf '%s'", dir);
    if (system(path) != 0) check("cleanup", 0, -1);
}

static void scan_rows_count_past_the_limit_and_name_the_long_text(void) {
    char dir[] = "/tmp/dsyuserXXXXXX";
    char names[1][33], path[300], text[64];
    struct dsy_user_files f;
    char *big = malloc(16386);
    if (!mkdtemp(dir) || !big) {
        check("mkdtemp", 0, -1);
        free(big);
        return;
    }
    memset(big, ' ', 16385);
    big[16385] = 0;
    for (int i = 0; i < 3; i++) {
        char name[8];
        snprintf(name, sizeof name, "s%d", i);
        snprintf(text, sizeof text, "--lua-desync=multisplit:pos=1,%d", 71 + i);
        put(dir, name, text);
    }
    put(dir, "t-long", big);
    free(big);
    dsy_user_scan_files(dir, names, NULL, 1, &f);
    check("rows of the limit case", 4, (long)f.n);
    if (f.n == 4) {
        check_str("first past the limit", "room", f.v[1].code);
        check_str("is one too many", "1", f.v[1].arg);
        check_str("second past the limit", "room", f.v[2].code);
        check_str("is two too many", "2", f.v[2].arg);
        check_str("a long file", "text_long", f.v[3].code);
        check_str("a long file names the limit", "16384", f.v[3].arg);
        check_str("a long file in words", "text over the limit of 16384 bytes", f.v[3].why);
    }
    dsy_user_files_free(&f);
    snprintf(path, sizeof path, "rm -rf '%s'", dir);
    if (system(path) != 0) check("cleanup", 0, -1);
}

static void scan_rows_tell_the_files_they_ask_for(void) {
    static const struct {
        const char *name, *text;
        unsigned uses;
    } t[] = {
        {"a", "--lua-desync=multisplit:pos=1,71", 0},
        {"b", "--lua-desync=fake:blob=two.bin:tcp_md5 --lua-desync=multisplit:pos=2", 4},
        {"c", "--blob=x:@one.bin --blob=y:@two.bin --lua-desync=fake:blob=x:tcp_md5 --lua-desync=multisplit:seqovl=5:seqovl_pattern=y:pos=9", 6},
        {"d", "--lua-desync=fake:blob=bad.bin:tcp_md5 --lua-desync=multisplit:pos=2", 1},
        {"f", "--lua-desync=fake:blob=one.bin:tcp_md5 --lua-desync=fake:blob=gone.bin:tcp_md5 --lua-desync=multisplit:pos=3", 2},
        {"g", "--lua-desync=fake:blob=tls_clienthello_vk_com:tcp_md5 --lua-desync=multisplit:pos=2", 0},
    };
    char dir[] = "/tmp/dsyuserXXXXXX", blobs[32], names[8][33];
    struct dsy_user_files f;
    if (!mkdtemp(dir)) {
        check("mkdtemp", 0, -1);
        return;
    }
    files_make(blobs);
    files_put(blobs, "bad.bin", "", 0);
    files_put(blobs, "one.bin", "1", 1);
    files_put(blobs, "two.bin", "2", 1);
    for (size_t i = 0; i < sizeof t / sizeof *t; i++) put(dir, t[i].name, t[i].text);
    dsy_files_from(blobs);
    dsy_blob_find("bad.bin");
    dsy_user_scan_files(dir, names, NULL, 8, &f);
    check("a row for each", sizeof t / sizeof *t, (long)f.n);
    for (size_t i = 0; i < f.n && i < sizeof t / sizeof *t; i++) check(t[i].text, t[i].uses, f.v[i].uses);
    dsy_user_files_free(&f);
    dsy_files_from(NULL);
    files_drop(blobs);
    for (size_t i = 0; i < sizeof t / sizeof *t; i++) unlink(files_path(dir, t[i].name));
    rmdir(dir);
}

static void scan_files_reports_every_verdict(void) {
    char dir[] = "/tmp/dsyuserXXXXXX";
    char names[3][33];
    char path[300];
    struct dsy_user_files f;
    if (!mkdtemp(dir)) {
        check("mkdtemp", 0, -1);
        return;
    }
    put(dir, "a-ok", "--lua-desync=multisplit:pos=1,71");
    put(dir, "b-bad", "--lua-desync=rst:urp=1");
    put(dir, "c-dupu", "--lua-desync=multisplit:pos=1,71");
    put(dir, "d-dupu", "--lua-desync=multisplit:pos=1,71");
    put(dir, "e-ok", "--lua-desync=multisplit:pos=1,72");
    put(dir, "f-ok", "--lua-desync=multisplit:pos=1,73");
    put(dir, "g-late", "--lua-desync=multisplit:pos=1,74");
    put(dir, "H", "--lua-desync=multisplit:pos=1,75");
    snprintf(path, sizeof path, "%s/n-zero", dir);
    {
        static const char zero[] = "--lua-desync=multisplit:pos=1,78\0--lua-desync=rst";
        FILE *z = fopen(path, "w");
        if (z) {
            fwrite(zero, 1, sizeof zero - 1, z);
            fclose(z);
        }
    }
    put(dir, ".hidden", "--lua-desync=multisplit:pos=1,76");
    snprintf(path, sizeof path, "%s/z-link", dir);
    if (symlink("/etc/hostname", path)) check("symlink", 0, -1);
    memset(names, 0, sizeof names);
    size_t n = dsy_user_scan_files(dir, names, NULL, 3, &f);
    check("files count of valid", 3, (long)n);
    check("files rows without dotfile", 10, (long)f.n);
    if (f.n == 10) {
        check_str("row 0 name", "H", f.v[0].name);
        check("row 0 refused by name", -1, f.v[0].index);
        check_str("row 0 text kept", "--lua-desync=multisplit:pos=1,75", f.v[0].text);
        check_str("row 1 name", "a-ok", f.v[1].name);
        check("row 1 valid index", 0, f.v[1].index);
        check_str("row 1 no reason", "", f.v[1].why);
        check("row 2 refused", -1, f.v[2].index);
        check_str("row 2 reason", "stage 1: rst is not supported", f.v[2].why);
        check_str("row 2 text kept", "--lua-desync=rst:urp=1", f.v[2].text);
        check_str("row 3 reason", "same strategy as user:a-ok", f.v[3].why);
        check_str("row 4 reason", "same strategy as user:a-ok", f.v[4].why);
        check("row 5 valid index", 1, f.v[5].index);
        check("row 6 valid index", 2, f.v[6].index);
        check_str("row 7 name", "g-late", f.v[7].name);
        check_str("row 7 reason", "over the limit of 3", f.v[7].why);
        check_str("a file with a zero byte: name", "n-zero", f.v[8].name);
        check_str("a file with a zero byte: reason", "a zero byte in the text", f.v[8].why);
        check_str("row 9 name", "z-link", f.v[9].name);
        check_str("row 9 reason", "not a regular file", f.v[9].why);
        check("row 9 no text", 1, f.v[9].text == NULL);
        static const char *const codes[][2] = {{"name", "H"},          {"", ""},     {"function", "rst"}, {"same", "user:a-ok"},
                                               {"same", "user:a-ok"},  {"", ""},     {"", ""},            {"room", "1"},
                                               {"other", ""},          {"other", ""}};
        for (int i = 0; i < 10; i++) {
            check_str("row code", codes[i][0], f.v[i].code);
            check_str("row arg", codes[i][1], f.v[i].arg);
        }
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

static const char mockup[] = "--filter-tcp=443 --filter-l7=tls --hostlist=/opt/etc/nfqws2/user.list\n"
                             "--lua-desync=fake:blob=tls_google:tcp_md5:repeats=6 --lua-desync=multisplit:pos=1,midsld\n"
                             "--new\n"
                             "--lua-desync=fake:blob=tls_sochi:badsum --lua-desync=multidisorder:pos=2\n";

static char *slurp(const char *path) {
    FILE *f = fopen(path, "r");
    char *text = NULL;
    long n;
    if (!f) return NULL;
    if (!fseek(f, 0, SEEK_END) && (n = ftell(f)) >= 0 && !fseek(f, 0, SEEK_SET) && (text = malloc((size_t)n + 1)))
        text[fread(text, 1, (size_t)n, f)] = 0;
    fclose(f);
    return text;
}

static char *paste_named(const char *name) {
    char head[60], *text = slurp("tests/dsy-pastes.txt"), *at, *end;
    snprintf(head, sizeof head, "=== %s\n", name);
    at = text ? strstr(text, head) : NULL;
    if (!at) {
        check(name, 0, -1);
        free(text);
        return NULL;
    }
    at += strlen(head);
    end = strstr(at, "\n=== ");
    if (end) end[1] = 0;
    memmove(text, at, strlen(at) + 1);
    return text;
}

static void new_gives_one_candidate_per_tls_section(void) {
    char *text = paste_named("mockup");
    if (!text) return;
    check_str("the mockup's paste is in the file", mockup, text);
    if (holds("new_gives_one_candidate_per_tls_section", text, 2)) {
        state("mockup", 0, DSY_CAND_FILE, "file", "tls_google");
        state("mockup", 1, DSY_CAND_FILE, "file", "tls_sochi");
        check_str("the first section's text",
                  "--filter-tcp=443 --filter-l7=tls --hostlist=/opt/etc/nfqws2/user.list\n"
                  "--lua-desync=fake:blob=tls_google:tcp_md5:repeats=6 --lua-desync=multisplit:pos=1,midsld",
                  cand[0].text);
        check_str("the second section's text", "--lua-desync=fake:blob=tls_sochi:badsum --lua-desync=multidisorder:pos=2", cand[1].text);
    }
    free(text);
}

static void circular_gives_one_per_number(void) {
    static const char *const want[] = {"fake stun2; fake tls_clienthello2; multisplit 1", "fake tls_clienthello; multisplit 1", "",
                                       "fake 0x00000000; multisplit 1,midsld", "hostfakesplit ; hostfakesplit "};
    char *text = paste_named("nfqws2-keenetic");
    if (!text) return;
    if (holds("circular_gives_one_per_number", text, 5))
        for (size_t k = 0; k < 5; k++) {
            if (k == 2) state("stock", k, DSY_CAND_REFUSED, "breaks", "tcp_seq=10000");
            else state("stock", k, DSY_CAND_OK, "", "");
            shape("stock: stages", &cand[k].u, want[k]);
            check("no other number in the text", 1, !strstr(cand[k].text, k ? "strategy=1" : "strategy=2") && !strstr(cand[k].text, "circular"));
        }
    free(text);
    text = paste_named("zapret2 circular");
    if (!text) return;
    if (holds("the manual's circular", text, 2)) {
        shape("the manual's circular: 1", &cand[0].u, "fake fake_default_tls");
        shape("the manual's circular: 2", &cand[1].u, "multidisorder 2");
        check_str("the rotation is named", "badsum; first_only -s34228; auto --in-range=-s5556; auto circular; skip_payload http_req", said(&cand[0].u));
    }
    free(text);
}

static void learn_is_read_like_circular(void) {
    uint64_t id[5] = {0};
    char *text = paste_named("nfqws2-keenetic"), *at;
    if (!text) return;
    if (!split(text) && ncand == 5)
        for (size_t k = 0; k < 5; k++) id[k] = cand[k].u.ident;
    at = strstr(text, "circular:");
    check("the stock rotation is found", 1, at != NULL);
    if (at) {
        memcpy(at, "learn:x=:", 9);
        if (holds("learn_is_read_like_circular", text, 5))
            for (size_t k = 0; k < 5; k++) check_u64("learn_is_read_like_circular", id[k], cand[k].u.ident);
    }
    free(text);
    text = paste_named("learn");
    if (!text) return;
    if (holds("a learn paste", text, 2)) {
        shape("a learn paste: 1", &cand[0].u, "fake stun; multisplit 1");
        shape("a learn paste: 2", &cand[1].u, "fake stun; multidisorder midsld");
        check_str("a learn paste: note", "auto learn:fails=2", said(&cand[1].u));
    }
    free(text);
}

static void unnumbered_before_circular_runs_in_all(void) {
    static const char text[] = "--lua-desync=fake:blob=stun:tcp_md5 --lua-desync=circular --lua-desync=multisplit:pos=3:strategy=1 "
                               "--lua-desync=multisplit:pos=9 --lua-desync=multidisorder:pos=4:strategy=2:final";
    if (!holds("unnumbered_before_circular_runs_in_all", text, 2)) return;
    shape("unnumbered_before_circular_runs_in_all: 1", &cand[0].u, "fake stun; multisplit 3");
    shape("unnumbered_before_circular_runs_in_all: 2", &cand[1].u, "fake stun; multidisorder 4");
    check_str("unnumbered_after_is_left_out: text", "--lua-desync=fake:blob=stun:tcp_md5 --lua-desync=multidisorder:pos=4:strategy=2:final", cand[1].text);
    check_str("unnumbered_after_is_left_out: note", "auto circular; never_runs multisplit:pos=9", said(&cand[1].u));
}

static void numbers_without_a_rotation(void) {
    struct dsy_user u;
    if (holds("numbers_without_a_rotation", "--lua-desync=multisplit:pos=1:strategy=2 --lua-desync=fake:blob=stun:tcp_md5 --lua-desync=multisplit:pos=2:strategy=7", 2)) {
        shape("numbers_without_a_rotation: 2", &cand[0].u, "multisplit 1; fake stun");
        shape("numbers_without_a_rotation: 7", &cand[1].u, "fake stun; multisplit 2");
        check_str("numbers_without_a_rotation: note", "split_numbers", said(&cand[1].u));
    }
    u = parsed("one number is one strategy", "--lua-desync=fake:blob=stun:tcp_md5 --lua-desync=multisplit:pos=2:strategy=7");
    shape("one number is one strategy: stages", &u, "fake stun; multisplit 2");
    check_str("one number is one strategy: note", "", said(&u));
}

static void gap_and_bad_numbers(void) {
    static const struct { const char *text, *code, *arg; } row[] = {
        {"--lua-desync=circular --lua-desync=multisplit:pos=1:strategy=1 --lua-desync=multisplit:pos=2:strategy=3", "gap", "2"},
        {"--lua-desync=circular --lua-desync=multisplit:pos=1:strategy=2", "gap", "1"},
        {"--lua-desync=circular --lua-desync=multisplit:pos=1", "gap", "1"},
        {"--lua-desync=circular --lua-desync=multisplit:pos=1:strategy=65", "number", "strategy=65"},
        {"--lua-desync=circular --lua-desync=multisplit:pos=1:strategy=0", "number", "strategy=0"},
        {"--lua-desync=circular --lua-desync=multisplit:pos=1:strategy=-1", "number", "strategy=-1"},
        {"--lua-desync=circular --lua-desync=multisplit:pos=1:strategy=4294967297", "number", "strategy=4294967297"},
        {"--lua-desync=circular --lua-desync=multisplit:pos=1:strategy", "number", "strategy="},
        {"--lua-desync=multisplit:pos=1:strategy=x", "number", "strategy=x"},
        {"--lua-desync=multisplit:pos=1:strategy=1a", "number", "strategy=1a"},
    };
    char text[4000];
    size_t n = 0;
    for (size_t i = 0; i < sizeof row / sizeof *row; i++)
        if (holds("gap_and_bad_numbers", row[i].text, 1)) state(row[i].text, 0, DSY_CAND_REFUSED, row[i].code, row[i].arg);
    n += (size_t)snprintf(text, sizeof text, "--lua-desync=circular");
    for (int i = 64; i; i--) n += (size_t)snprintf(text + n, sizeof text - n, " --lua-desync=multisplit:pos=%d:strategy=%d", i, i);
    if (holds("sixty-four numbers, the last first", text, 64)) shape("sixty-four numbers: the last", &cand[63].u, "multisplit 64");
}

static void one_strategy_keeps_its_bytes(void) {
    static const char text[] = "\xef\xbb\xbf# mine\r\nNFQWS_ARGS=\"--qnum=200  --blob=unused:0x00\r\n\t--lua-desync=multisplit:pos=1\" \r\n\r\n";
    if (!holds("one_strategy_keeps_its_bytes", text, 1)) return;
    state("one_strategy_keeps_its_bytes", 0, DSY_CAND_OK, "", "");
    check_str("one_strategy_keeps_its_bytes: text", text, cand[0].text);
    if (holds("a refused one keeps them too", "  --lua-desync=rst:urp=1 # x\n", 1)) check_str("a refused one keeps them too: text", "  --lua-desync=rst:urp=1 # x\n", cand[0].text);
}

static size_t same_after_a_cut(const char *what, const char *text) {
    size_t bad = 0;
    for (size_t k = 0; k < ncand; k++) {
        struct dsy_user u;
        int r = parse(cand[k].text, &u), same;
        if (cand[k].state == DSY_CAND_OK) same = !r && u.ident == cand[k].u.ident;
        else same = !strcmp(cand[k].u.code, "same") ? !r : r == -1 && !strcmp(u.code, cand[k].u.code) && !strcmp(u.arg, cand[k].u.arg);
        if (same) continue;
        bad++;
        printf("     %s, %zu of\n%s\n     cut as\n%s\n     %s %s %s, was %s %s\n", what, k + 1, text, cand[k].text, u.code, u.arg, u.why, cand[k].u.code,
               cand[k].u.arg);
    }
    return bad;
}

static void every_excerpt_parses_to_the_same_ident(void) {
    static const char *const names[] = {"nfqws2-keenetic", "mockup", "zapret2 circular", "learn", "zapret2 winws2"};
    char *all = slurp("tests/dsy-vectors.txt"), *save = NULL, dir[32];
    size_t rows = 0, bad = 0;
    int nfile;
    files_make(dir);
    if (all) files_of_vectors(dir, all, &nfile);
    for (size_t i = 0; i < sizeof names / sizeof *names; i++) {
        char *text = paste_named(names[i]);
        if (!text) continue;
        check(names[i], 0, split(text));
        check("every_excerpt_parses_to_the_same_ident: pastes", 0, (long)same_after_a_cut(names[i], text));
        free(text);
    }
    check("the vectors are read", 1, all != NULL);
    dsy_files_from(dir);
    for (char *line = all ? strtok_r(all, "\n", &save) : NULL; line; line = strtok_r(NULL, "\n", &save)) {
        char *text = line, *two;
        struct dsy_user u;
        if (strncmp(line, "strategy ", 9)) continue;
        for (int i = 0; i < 3; i++) text = strchr(text, ' ') + 1;
        rows++;
        two = malloc(strlen(text) + 80);
        if (!two) break;
        for (int conf = 0; conf < 1 + !strchr(text, '"'); conf++) {
            sprintf(two, conf ? "NFQWS_ARGS=\"%s --new --lua-desync=multisplit:pos=777\"" : "%s --new --lua-desync=multisplit:pos=777", text);
            if (parse(text, &u) || split(two) || ncand != 2 || cand[0].state != DSY_CAND_OK || cand[0].u.ident != u.ident || !strcmp(cand[0].text, two)) {
                bad++;
                printf("     not cut: %s\n", two);
            } else {
                bad += same_after_a_cut("vector", two);
            }
        }
        free(two);
    }
    free(all);
    dsy_files_from(NULL);
    files_drop(dir);
    check("every_excerpt_parses_to_the_same_ident: vectors", 0, (long)bad);
    check("every_excerpt_parses_to_the_same_ident: enough of them", 1, rows > 300);
}

static void a_cut_strategy_keeps_its_protocol(void) {
    static const char what[] = "a_cut_strategy_keeps_its_protocol";
    static const char lines[] = "--lua-desync=fake:blob=fake_default_quic:strategy=1\n--lua-desync=fake:blob=stun:strategy=2";
    if (!holds(what, lines, 2)) return;
    check("the whole paste is for quic", DSY_QUIC, cand[1].u.prof.proto);
    check("each parses to itself", 0, (long)same_after_a_cut(what, lines));
    check_str("one that says quic itself is left as typed", "--lua-desync=fake:blob=fake_default_quic:strategy=1", cand[0].text);
    check_str("the other gets a filter", "--filter-l7=quic\n--lua-desync=fake:blob=stun:strategy=2", cand[1].text);
}

static void excerpt_keeps_the_blob_lines_its_stages_use(void) {
    if (holds("excerpt_keeps_the_blob_lines_its_stages_use",
              "--qnum=200 --blob=a:0x0102 --blob=b:0x03 --blob=c:0x04 --filter-tcp=443 --payload=http_req --payload=all --lua-desync=fake:blob=b:tcp_md5 "
              "--lua-desync=multisplit:pos=1:seqovl=5:seqovl_pattern=c --out-range=-d3 --new --lua-desync=fake:blob=a:tcp_md5 --lua-desync=multidisorder:pos=2:seqovl=#d "
              "--blob=d:0x0506",
              2)) {
        check_str("excerpt: b and c",
                  "--blob=b:0x03 --blob=c:0x04 --filter-tcp=443 --payload=all --lua-desync=fake:blob=b:tcp_md5 "
                  "--lua-desync=multisplit:pos=1:seqovl=5:seqovl_pattern=c",
                  cand[0].text);
        check_str("excerpt: a and d", "--blob=a:0x0102 --lua-desync=fake:blob=a:tcp_md5 --lua-desync=multidisorder:pos=2:seqovl=#d --blob=d:0x0506", cand[1].text);
    }
    if (holds("excerpt: a blob made of a blob",
              "--blob h:@x/tls_clienthello.bin --blob=z:0x00 '--lua-init=p=tls_mod(h,\"sni=a.com\")' --lua-init=n=1 --lua-desync=fakedsplit:pattern=p:tcp_md5 --new "
              "\"--lua-desync=luaexec:code=desync.q=tls_mod(p,'rnd',desync.reasm_data)\" --lua-desync=fake:blob=q:tcp_md5" SPLIT,
              2)) {
        check_str("excerpt: a blob made of a blob",
                  "--blob h:@x/tls_clienthello.bin '--lua-init=p=tls_mod(h,\"sni=a.com\")' --lua-desync=fakedsplit:pattern=p:tcp_md5", cand[0].text);
        check_str("excerpt: a blob made in a stage",
                  "--blob h:@x/tls_clienthello.bin '--lua-init=p=tls_mod(h,\"sni=a.com\")' "
                  "\"--lua-desync=luaexec:code=desync.q=tls_mod(p,'rnd',desync.reasm_data)\" --lua-desync=fake:blob=q:tcp_md5" SPLIT,
                  cand[1].text);
    }
    if (holds("excerpt out of a conf value",
              "A=\"--lua-init=p=assert(tls_mod(fake_default_tls,'sni=a.com'),'a b') --lua-desync=fake:blob=p:tcp_md5\"\nB='" SPLIT "'", 2))
        check_str("excerpt out of a conf value: quoted anew", "\"--lua-init=p=assert(tls_mod(fake_default_tls,'sni=a.com'),'a b')\" --lua-desync=fake:blob=p:tcp_md5",
                  cand[0].text);
}

static void a_backslash_at_a_token_end_joins_nothing(void) {
    if (!holds("a_backslash_at_a_token_end_joins_nothing", "--hostlist=C:\\x\\ \n--lua-desync=multisplit:pos=1\n--new --lua-desync=multisplit:pos=2", 2)) return;
    check_str("a_backslash_at_a_token_end_joins_nothing", "--hostlist=C:\\x\\ --lua-desync=multisplit:pos=1", cand[0].text);
}

static void a_rotation_with_a_number_is_no_stage(void) {
    if (!holds("a_rotation_with_a_number_is_no_stage", "--lua-desync=circular:strategy=1 --lua-desync=multisplit:pos=1:strategy=1", 1)) return;
    state("a_rotation_with_a_number_is_no_stage", 0, DSY_CAND_OK, "", "");
}

static void a_shared_blob_past_300_definitions_keeps_its_ident(void) {
    static const char use[] = "--lua-desync=fake:blob=r:tcp_md5 --lua-desync=fake:blob=r:tcp_md5" SPLIT;
    char text[9000];
    size_t k = 0;
    for (int i = 0; i < 300; i++) k += (size_t)snprintf(text + k, sizeof text - k, "--blob=b%d:0x00 ", i);
    snprintf(text + k, sizeof text - k, "'--lua-init=r=tls_mod(fake_default_tls,\"rnd\")' %s --new --lua-desync=multisplit:pos=2", use);
    if (!holds("a_shared_blob_past_300_definitions_keeps_its_ident", text, 2)) return;
    snprintf(text, sizeof text, "'--lua-init=r=tls_mod(fake_default_tls,\"rnd\")' %s", use);
    check_str("a shared blob past 300 definitions: text", text, cand[0].text);
    check_u64("a_shared_blob_past_300_definitions_keeps_its_ident", parsed("the same alone", text).ident, cand[0].u.ident);
}

static void line_starting_with_hash_is_a_comment(void) {
    struct dsy_user u = parsed("line_starting_with_hash_is_a_comment",
                               "# --lua-desync=rst \"\n--lua-desync=fake:blob=stun:tcp_md5 \\\n  \t# 'two\n--lua-desync=multisplit:pos=1 # --new --tail\n");
    shape("line_starting_with_hash_is_a_comment: stages", &u, "fake stun; multisplit 1");
    u = parsed("a comment inside a quoted value", "ARGS=\"--lua-desync=fake:blob=stun:tcp_md5\n # it's \"x\"\n --lua-desync=multisplit:pos=1\"");
    shape("a comment inside a quoted value: stages", &u, "fake stun; multisplit 1");
    u = parsed("hash_inside_a_value_stays", "\"--lua-init=pat=tls_mod(fake_default_tls,'sni=a.com')\" --lua-desync=multisplit:pos=1:seqovl=#pat:seqovl_pattern=pat");
    check_str("hash_inside_a_value_stays", "668", u.prof.stage[0].seqovl);
    parse("--lua-desync=multisplit:pos=1:seqovl=5:seqovl_pattern=#pat", &u);
    check_str("hash_inside_a_value_stays: arg", "seqovl_pattern=#pat", u.arg);
}

static const char typed_form[] = "--filter-tcp=443 --lua-desync=fake:blob=stun:tcp_md5 --lua-desync=multisplit:pos=1,midsld";

static void conf_quotes_and_backslashes(void) {
    static const char *const forms[] = {
        "NFQWS_ARGS=\"--filter-tcp=443 \\\n  --lua-desync=fake:blob=stun:tcp_md5 \\\n  --lua-desync=multisplit:pos=1,midsld\"\n",
        "NFQWS_ARGS='--filter-tcp=443 --lua-desync=fake:blob=stun:tcp_md5 --lua-desync=multisplit:pos=1,midsld'",
        "LOG_LEVEL=0\nMODE=\"--hostlist=/x\"\nNFQWS_ARGS=\"$MODE --filter-tcp=443 --lua-desync=fake:blob=stun:tcp_md5 --lua-desync=multisplit:pos=1,midsld\"\nE=\"\"\n",
        "--filter-tcp=443 --lua-desync=fake:blob=stun:tcp_md5 --lua-desync=multi\\\nsplit:pos=1,midsld",
        "--filter-tcp=443 --lua-desync=fake:blob=stun:tcp_md5 --lua-desync=multisplit:pos=1,mid\\\\\nsld",
        "--filter-tcp=443 ^\r\n --lua-desync=fake:blob=stun:tcp_md5 ^\r\n --lua-desync=multisplit:pos=1,midsld",
    };
    uint64_t want = parsed("the typed form", typed_form).ident;
    for (size_t i = 0; i < sizeof forms / sizeof *forms; i++) {
        struct dsy_user u;
        if (i == 4) {
            refused("two backslashes at a line's end leave none", forms[i], "sld");
            continue;
        }
        u = parsed(forms[i], forms[i]);
        check_u64("conf_quotes_and_backslashes", want, u.ident);
    }
    if (holds("each conf value is a section of its own", "A=\"--filter-udp=443 --lua-desync=fake:blob=stun\"\nB=\"--payload\"\nC=\"--lua-desync=multisplit:pos=3\"", 2)) {
        shape("each conf value is a section of its own: quic", &cand[0].u, "fake stun");
        shape("each conf value is a section of its own", &cand[1].u, "multisplit 3");
    }
}

static void crlf_nbsp_and_long_dash(void) {
    static const char *const forms[] = {
        "\xe2\x80\x94" "filter-tcp=443 \xe2\x80\x94lua-desync=fake:blob=stun:tcp_md5 \xe2\x80\x93lua-desync=multisplit:pos=1,midsld",
        "--filter-tcp=443\xc2\xa0--lua-desync=fake:blob=stun:tcp_md5\xc2\xa0\xc2\xa0--lua-desync=multisplit:pos=1,midsld\xc2\xa0",
        "--filter-tcp=443\r\n--lua-desync=fake:blob=stun:tcp_md5\r\n--lua-desync=multisplit:pos=1,midsld\r\n",
        "\xef\xbb\xbf\"\xe2\x80\x94" "filter-tcp=443 \xe2\x80\x94lua-desync=fake:blob=stun:tcp_md5 \xe2\x80\x94lua-desync=multisplit:pos=1,midsld\"",
    };
    uint64_t want = parsed("the typed form", typed_form).ident;
    for (size_t i = 0; i < sizeof forms / sizeof *forms; i++) check_u64("crlf_nbsp_and_long_dash", want, parsed(forms[i], forms[i]).ident);
    if (holds("a long dash before new", "--lua-desync=multisplit:pos=1 \xe2\x80\x93new \xe2\x80\x94lua-desync=multisplit:pos=2", 2)) {
        shape("a long dash before new: 2", &cand[1].u, "multisplit 2");
        check("its text parses again", 0, (long)same_after_a_cut("long dash", ""));
    }
    refused("a dash inside a value stays", "--lua-desync=multisplit:pos=1\xe2\x80\x93midsld", "pos=1\xe2\x80\x93midsld is not supported");
}

static void an_open_quote_refuses_the_paste(void) {
    static const char *const open[] = {"--lua-desync=multisplit:pos=1 --new --lua-desync='multisplit:pos=2", "A=\"--lua-desync=multisplit:pos=1", "\"", "'", "a\"b'"};
    for (size_t i = 0; i < sizeof open / sizeof *open; i++) {
        check(open[i], -1, split(open[i]));
        check("an_open_quote_refuses_the_paste: one row", 1, (long)ncand);
        check_str("an_open_quote_refuses_the_paste", "other", cand[0].u.code);
        check_has("an_open_quote_refuses_the_paste: why", "unclosed", cand[0].u.why);
        check("an_open_quote_refuses_the_paste: no text", 1, cand[0].text == NULL && cand[0].state == DSY_CAND_REFUSED);
    }
}

static void nothing_to_split(void) {
    static const struct { const char *text, *code, *arg; } row[] = {
        {"--filter-tcp=443 --dpi-desync=fake,multidisorder --dpi-desync-split-pos=1", "nfqws1", "--dpi-desync"},
        {"NFQWS_ARGS=\"--filter-tcp=443 --dpi-desync=fake\"", "nfqws1", "--dpi-desync"},
        {"", "no_tls", ""},
        {"just some words", "no_tls", ""},
        {"--skip --lua-desync=multisplit:pos=1", "no_tls", ""},
        {"--filter-tcp=443 --fielter=1", "argument", "--fielter"},
        {"--filter-tcp=x", "value", "--filter-tcp=x"},
        {"--lua-desync", "value", "--lua-desync"},
    };
    for (size_t i = 0; i < sizeof row / sizeof *row; i++) {
        check(row[i].text, -1, split(row[i].text));
        check("nothing_to_split: one row", 1, (long)ncand);
        check_str("nothing_to_split: code", row[i].code, cand[0].u.code);
        check_str("nothing_to_split: arg", row[i].arg, cand[0].u.arg);
        check("nothing_to_split: why", 1, cand[0].u.why[0] != 0);
    }
    check("no text at all", -1, split(NULL));
    check("no place at all", -1, dsy_user_split("--lua-desync=multisplit:pos=1", cand, 0, &ncand));
    check("no place at all: rows", 0, (long)ncand);
    if (holds("nfqws1_is_named beside nfqws2", "--lua-desync=multisplit:pos=1 --new --dpi-desync=fake", 2)) state("nfqws1_is_named", 1, DSY_CAND_REFUSED, "nfqws1", "--dpi-desync");
}

#define UDP "--filter-udp=443 --lua-desync="

static void quic_section_gives_a_quic_strategy(void) {
    static const char stock[] =
        "NFQWS_ARGS_QUIC=\"--filter-udp=443 --filter-l7=quic,discord,stun,wireguard,dht --blob=quic_initial:@/opt/etc/nfqws2/blobs/quic_initial.bin "
        "--payload=stun,discord_ip_discovery --lua-desync=fake:blob=0x00000000000000000000000000000000:repeats=2 --payload=all "
        "--in-range=a --lua-desync=circular:fails=2:time=300:udp_out=4:udp_in=1:nld=2 --in-range=x --payload=quic_initial "
        "--lua-desync=fake:blob=quic_initial:repeats=11:strategy=1 --lua-desync=send:ipfrag:ipfrag_pos_udp=88:dir=out:strategy=2 "
        "--lua-desync=drop:strategy=2\"";
    if (!holds("quic_section_gives_a_quic_strategy", stock, 2)) return;
    for (size_t i = 0; i < 2; i++) {
        state("quic_section_gives_a_quic_strategy", i, DSY_CAND_OK, "", "");
        check("quic_section_gives_a_quic_strategy: protocol", DSY_QUIC, cand[i].u.prof.proto);
        check("quic_section_gives_a_quic_strategy: the stun stage is named", 1, strstr(said(&cand[i].u), "stun,discord_ip_discovery") != NULL);
    }
    shape("quic_section_gives_a_quic_strategy: 1", &cand[0].u, "fake quic_initial");
    shape("quic_section_gives_a_quic_strategy: 2", &cand[1].u, "send ; drop ");
    check("quic_section_gives_a_quic_strategy: the cut", 88, cand[1].u.prof.stage[0].frag);
}

static void stages_alone_tell_their_protocol(void) {
    static const struct { const char *text; int proto; } row[] = {
        {"--payload=quic_initial --lua-desync=fake:blob=stun", DSY_QUIC},
        {"--lua-desync=fake:blob=fake_default_quic:repeats=6", DSY_QUIC},
        {"--lua-desync=fake:blob=quic_initial --lua-desync=udplen:increment=2", DSY_QUIC},
        {"--lua-desync=udplen:increment=8", DSY_QUIC},
        {"--lua-desync=send:ipfrag:ipfrag_pos_udp=16 --lua-desync=drop", DSY_QUIC},
        {"--lua-desync=fake:blob=stun:payload=quic_initial", DSY_QUIC},
        {"--lua-desync=fake:blob=fake_default_quic:tcp_md5 --lua-desync=multisplit:pos=1", DSY_TCP},
        {"--filter-tcp=443 --lua-desync=fake:blob=fake_default_quic:tcp_md5" SPLIT, DSY_TCP},
        {"--payload=tls_client_hello,quic_initial --lua-desync=multisplit:pos=1", DSY_TCP},
    };
    for (size_t i = 0; i < sizeof row / sizeof *row; i++) check(row[i].text, row[i].proto, parsed(row[i].text, row[i].text).prof.proto);
}

static void unfooled_quic_fake_is_accepted(void) {
    struct dsy_user u = parsed("unfooled_quic_fake_is_accepted", UDP "fake:blob=fake_default_tls");
    shape("unfooled_quic_fake_is_accepted", &u, "fake fake_default_tls");
    check_str("unfooled_quic_fake_is_accepted: no note", "", said(&u));
}

static void autottl_before_an_answer_is_a_note(void) {
    struct dsy_user u = parsed("autottl_before_an_answer_is_a_note", UDP "fake:blob=stun:repeats=6:ip_autottl=-2,3-20"),
                    plain = parsed("the same without it", UDP "fake:blob=stun:repeats=6");
    check_str("autottl_before_an_answer_is_a_note", "full_ttl ip_autottl=-2,3-20", said(&u));
    check("autottl_before_an_answer_is_a_note: no ttl", 0, u.prof.stage[0].odd.ttl);
    check_u64("autottl_before_an_answer_is_a_note: the same strategy", plain.ident, u.ident);
}

static void udplen_min_max_and_negative(void) {
    struct dsy_stage s = parsed("udplen defaults", UDP "udplen").prof.stage[0];
    check("udplen grows by 2", 2, s.grow);
    s = parsed("udplen in full", UDP "udplen:increment=16:min=100:max=1300:pattern=0x0102:pattern_offset=1").prof.stage[0];
    check("udplen increment", 16, s.grow);
    check("udplen min", 100, s.min);
    check("udplen max", 1300, s.max);
    check("udplen offset", 1, s.skip);
    check_str("udplen pattern", "0x0102", s.fill);
    s = parsed("udplen shrinks what is no hello", UDP "udplen:increment=-8:max=500 --lua-desync=fake:blob=stun").prof.stage[0];
    check("udplen negative", -8, s.grow);
    refused("udplen shrinks the hello", UDP "udplen:increment=-8", "udplen cuts the first packet");
    refused("udplen shrinks one size of a hello", UDP "udplen:increment=-8:min=1232:max=1232 --lua-desync=fake:blob=stun", "udplen cuts the first packet");
    refused("udplen changes no hello", UDP "udplen:increment=8:max=500", "changes nothing in the first packet");
    refused("udplen by nothing", UDP "udplen:increment=0", "changes nothing in the first packet");
    refused("udplen over a datagram", UDP "udplen:increment=1473", "increment=1473");
    parsed("udplen of the shortest hello", UDP "udplen:increment=8:max=1200");
}

static void what_no_quic_hello_survives_is_refused(void) {
    refused("quic: dropped", UDP "fake:blob=stun --lua-desync=drop", "the first packet is dropped and never sent");
    refused("quic: a real packet that dies", UDP "send:ip_ttl=3 --lua-desync=drop", "ip_ttl=3: the first packet does not reach the server");
    refused("quic: a cut that is no multiple of 8", UDP "send:ipfrag:ipfrag_pos_udp=12 --lua-desync=drop", "ipfrag_pos_udp=12");
    refused("quic: a cut at 0", UDP "send:ipfrag:ipfrag_pos_udp=0 --lua-desync=drop", "ipfrag_pos_udp=0");
    refused("quic: a wrong checksum", UDP "fake:blob=stun:badsum", "badsum");
    refused("quic: another way to cut", UDP "send:ipfrag=mine --lua-desync=drop", "ipfrag=mine");
    refused("quic: a decoy over a datagram", UDP "fake:blob=reasm_data", "blob=reasm_data");
    refused("quic: too many copies", UDP "fake:blob=stun:repeats=260 --lua-desync=fake:blob=stun:repeats=260", "more than 300 packets");
    check_str("quic: a tls function is left out", "no_effect multisplit", said(&(struct dsy_user[]){parsed("quic: beside a decoy", UDP "multisplit:pos=1 --lua-desync=fake:blob=stun")}[0]));
}

static void a_quic_decoy_takes_nothing_from_a_tls_hello(void) {
    static const char *const live = "--filter-udp=443 \"--lua-desync=luaexec:code=desync.x=tls_mod(fake_default_tls,'%s',desync.reasm_data)\" --lua-desync=%s";
    static const struct {
        const char *mods, *stage, *said;
        uint8_t left;
    } row[] = {{"dupsid", "fake:blob=x", "no_effect dupsid", 0},
               {"padencap", "fake:blob=x", "no_effect padencap", 0},
               {"rnd,dupsid,padencap", "fake:blob=x", "no_effect dupsid; no_effect padencap", DSY_RND},
               {"padencap", "udplen:increment=8:pattern=x", "no_effect padencap", 0}};
    struct dsy_user u;
    char text[300];
    for (size_t i = 0; i < sizeof row / sizeof *row; i++) {
        snprintf(text, sizeof text, live, row[i].mods, row[i].stage);
        u = parsed(text, text);
        check_str(row[i].mods, row[i].said, said(&u));
        check(row[i].mods, row[i].left, u.prof.stage[0].mods | u.prof.stage[0].fill_mods);
        check("split", 0, split(text));
        check("split state", DSY_CAND_OK, cand[0].state);
    }
    u = parsed("tls_mod of the stage", UDP "fake:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=vk.com");
    check("tls_mod of the stage", DSY_RND, u.prof.stage[0].mods);
    check_str("tls_mod of the stage: the name", "vk.com", u.prof.stage[0].sni);
}

static void out_range_of_a_quic_stage(void) {
    static const char *const always[] = {"a", "-n4", "-d10", "<n5", "n1-", "d1-d8", "-b5888", "b1200-", "-s0", "-p0"},
                             *const some[] = {"-n1", "<n2", "n2-", "n4-", "-b5887", "b1201-", "-b1200", "n2-n3"},
                             *const never[] = {"x", "-x", "n5-", "<n1", "b5889-", "-b1199", "s1-", "<s0"};
    uint64_t plain = parsed("no range", UDP "fake:blob=stun --lua-desync=udplen:increment=8").ident;
    char text[200], note[60];
    for (size_t i = 0; i < sizeof always / sizeof *always; i++) {
        struct dsy_user u;
        snprintf(text, sizeof text, "--filter-udp=443 --lua-desync=fake:blob=stun --out-range=%s --lua-desync=udplen:increment=8", always[i]);
        u = parsed(text, text);
        check_u64(text, plain, u.ident);
        snprintf(note, sizeof note, "first_only %s", always[i]);
        check_str(text, i ? note : "", said(&u));
    }
    for (size_t i = 0; i < sizeof some / sizeof *some; i++) {
        struct dsy_user u;
        snprintf(text, sizeof text, "--filter-udp=443 --lua-desync=fake:blob=stun --out-range=%s --lua-desync=udplen:increment=8", some[i]);
        u = parsed(text, text);
        check(text, 1, u.ident != plain);
        check(text, 1, u.prof.stage[1].out.from != 0);
        check_str(text, "", said(&u));
    }
    check("two ranges are two strategies", 1,
          parsed("-n1", "--filter-udp=443 --out-range=-n1 --lua-desync=udplen:increment=8").ident !=
              parsed("-n2", "--filter-udp=443 --out-range=-n2 --lua-desync=udplen:increment=8").ident);
    for (size_t i = 0; i < sizeof never / sizeof *never; i++) {
        snprintf(text, sizeof text, "--filter-udp=443 --out-range=%s --lua-desync=udplen:increment=8", never[i]);
        if (!holds(text, text, 1)) continue;
        snprintf(note, sizeof note, "--out-range=%s", never[i]);
        state(text, 0, DSY_CAND_REFUSED, "no_quic", note);
    }
    refused("the second datagram dropped", "--filter-udp=443 --lua-desync=fake:blob=stun --out-range=n2- --lua-desync=drop", "the first packet is dropped");
    refused("the second datagram cut", "--filter-udp=443 --lua-desync=fake:blob=stun --out-range=n2- --lua-desync=udplen:increment=-8", "udplen cuts the first packet");
}

static void send_has_no_payload_of_its_own(void) {
    struct dsy_user u = parsed("send_has_no_payload_of_its_own", UDP "send:ipfrag:payload=tls_client_hello --lua-desync=drop");
    shape("send_has_no_payload_of_its_own", &u, "send ; drop ");
    check_str("send_has_no_payload_of_its_own: note", "no_effect payload", said(&u));
    check("send_has_no_payload_of_its_own: no filter either", DSY_QUIC,
          parsed("without a filter", "--payload=quic_initial --lua-desync=send:ipfrag:payload=tls_client_hello --lua-desync=drop").prof.proto);
}

static void a_refused_quic_section_says_why(void) {
    static const struct { const char *text, *code, *arg; } row[] = {
        {UDP "fake:blob=stun:strategy=99", "number", "strategy=99"},
        {UDP "circular --lua-desync=fake:blob=stun:strategy=2", "gap", "1"},
        {UDP "circular --lua-desync=fake:blob=stun", "gap", "1"},
        {UDP "learn --lua-desync=fake:blob=stun", "gap", "1"},
        {"--lua-desync=fake:blob=stun:tcp_md5:strategy=99" SPLIT, "number", "strategy=99"},
    };
    for (size_t i = 0; i < sizeof row / sizeof *row; i++) {
        if (!holds(row[i].text, row[i].text, 1)) continue;
        state(row[i].text, 0, DSY_CAND_REFUSED, row[i].code, row[i].arg);
        check(row[i].text, i < 4 ? DSY_QUIC : DSY_TCP, cand[0].u.prof.proto);
    }
}

static void a_refused_text_keeps_its_protocol(void) {
    static const struct { const char *text; int proto; } row[] = {
        {"--filter-udp=443 --filter-l7=quic --nosuch --lua-desync=fake:blob=stun", DSY_QUIC},
        {"--nosuch --filter-udp=443 --lua-desync=fake:blob=stun", DSY_QUIC},
        {"--filter-udp=443 --blob=a:0xzz --lua-desync=fake:blob=a", DSY_QUIC},
        {"--filter-udp=443 --payload=~quic_initial --lua-desync=fake:blob=stun", DSY_QUIC},
        {"--filter-udp=443 --filter-l3=ipv6 --lua-desync=fake:blob=stun", DSY_QUIC},
        {"--payload=quic_initial --lua-desync=fake:blob=stun:strategy=99", DSY_QUIC},
        {"--filter-udp=443 --lua-desync=fake:blob=stun --new --filter-udp=443 --lua-desync=udplen:increment=8", DSY_QUIC},
        {"--filter-udp=443 --lua-desync=fake:blob=stun --new --lua-desync=multisplit:pos=1", DSY_TCP},
        {"--filter-tcp=443 --nosuch --lua-desync=multisplit:pos=1", DSY_TCP},
        {"--nosuch --lua-desync=multisplit:pos=1", DSY_TCP},
        {"--filter-l3=ipv6 --lua-desync=multisplit:pos=1", DSY_TCP},
    };
    struct dsy_user u;
    for (size_t i = 0; i < sizeof row / sizeof *row; i++) {
        check(row[i].text, -1, parse(row[i].text, &u));
        check(row[i].text, row[i].proto, u.prof.proto);
        if (split(row[i].text) || ncand != 1) continue;
        check(row[i].text, DSY_CAND_REFUSED, cand[0].state);
        check(row[i].text, row[i].proto, cand[0].u.prof.proto);
    }
}

static void a_plan_over_the_store_names_the_store(void) {
    static const uint8_t big[8192] = {1};
    char dir[32];
    files_make(dir);
    files_put(dir, "one.bin", big, sizeof big);
    dsy_files_from(dir);
    parsed("one long pattern", UDP "udplen:increment=8:pattern=one.bin");
    parsed("two long patterns", UDP "udplen:increment=1:pattern=one.bin --lua-desync=udplen:increment=1:pattern=one.bin");
    refused("three long patterns", UDP "udplen:increment=1:pattern=one.bin --lua-desync=udplen:increment=1:pattern=one.bin --lua-desync=udplen:increment=1:pattern=one.bin",
            "more than 32 KB of decoys and padding");
    files_drop(dir);
    dsy_files_from(NULL);
    parsed("40 copies of a datagram", UDP "send:repeats=40");
    refused("100 copies of a datagram", UDP "send:repeats=100", "more than 300 packets or 128 KB for one datagram");
}

static void quic_and_tls_strategies_never_are_the_same(void) {
    char why[160] = "";
    struct dsy_user own = parsed("a quic decoy", UDP "fake:blob=stun");
    check("a quic strategy is judged by the rules of its protocol", 0, dsy_profile_sane(&own.prof, why, sizeof why));
    check_str("with nothing to say", "", why);
    check("a decoy alone for quic is not the one for tls", 1,
          parsed("for quic", UDP "drop:payload=http_req --lua-desync=fake:blob=stun:repeats=2").ident != parsed("for tls", "--lua-desync=fake:blob=stun:tcp_md5:repeats=2" SPLIT).ident);
    check("a cut elsewhere is another strategy", 1,
          parsed("cut at 8", UDP "send:ipfrag --lua-desync=drop").ident != parsed("cut at 16", UDP "send:ipfrag:ipfrag_pos_udp=16 --lua-desync=drop").ident);
    check_u64("the default cut is the same as 8", parsed("cut at none", UDP "send:ipfrag --lua-desync=drop").ident,
              parsed("cut at 8", UDP "send:ipfrag:ipfrag_pos_udp=8 --lua-desync=drop").ident);
}

static void ports_of_a_section(void) {
    if (holds("port_8443_is_taken_with_a_note", "--filter-tcp=8443,2053 --lua-desync=multisplit:pos=1", 1)) {
        state("port_8443_is_taken_with_a_note", 0, DSY_CAND_OK, "", "");
        check_str("port_8443_is_taken_with_a_note", "any_port 8443,2053", said(&cand[0].u));
    }
    if (holds("port_80_is_http", "--filter-tcp=80 --lua-desync=multisplit:pos=1", 1)) state("port_80_is_http", 0, DSY_CAND_REFUSED, "http", "--filter-tcp=80");
    check_str("443 among others needs no note", "", noted("--filter-tcp=8443,443 --lua-desync=multisplit:pos=1"));
    if (holds("udp_443_section_is_quic", "--filter-udp=443 --filter-l7=quic --payload=quic_initial --lua-desync=fake:blob=quic_initial:repeats=11", 1))
        shape("udp_443_section_is_quic", &cand[0].u, "fake quic_initial");
    if (holds("udp_443_rotation", "--filter-udp=443 --lua-desync=circular --lua-desync=fake:blob=stun:strategy=1 --lua-desync=send:ipfrag:strategy=2 --lua-desync=drop:strategy=2", 2)) {
        state("udp_443_rotation", 1, DSY_CAND_OK, "", "");
        shape("udp_443_rotation", &cand[1].u, "send ; drop ");
        check_str("udp_443_rotation: text", "--filter-udp=443 --lua-desync=send:ipfrag:strategy=2 --lua-desync=drop:strategy=2", cand[1].text);
    }
    if (holds("udp_stun_is_refused", "--filter-udp=3478 --filter-l7=stun --lua-desync=fake:blob=stun", 1))
        state("udp_stun_is_refused", 0, DSY_CAND_REFUSED, "argument", "--filter-udp=3478");
}

#define ON_SYN "--payload=empty '--out-range=<s1' --lua-desync="
#define ON_ACK "--payload=empty '--out-range=s1<d1' --lua-desync="
#define THEN " --payload=all --out-range=a"

static void every_code_names_its_token(void) {
    static const struct { const char *text, *code, *arg; } row[] = {
        {"--lua-desync=synack_split:mode=syn" SPLIT, "incoming", "synack_split"},
        {"--lua-desync=wsize:wsize=1" SPLIT, "incoming", "wsize"},
        {"--lua-desync=drop:dir=in" SPLIT, "incoming", "dir=in"},
        {"--in-range=-s5556 --lua-desync=drop --in-range=x" SPLIT, "incoming", "--in-range=-s5556"},
        {"--in-range=a --payload=tls_server_hello --lua-desync=fake:blob=stun:dir=any --payload=all --in-range=x" SPLIT, "incoming", "--in-range=a"},
        {"--lua-desync=synack" SPLIT, "handshake", "synack"},
        {"--payload=empty --lua-desync=fake:blob=stun --payload=all" SPLIT, "handshake", "--payload=empty"},
        {"--lua-desync=fake:blob=stun:payload=empty" SPLIT, "handshake", "payload=empty"},
        {"'--out-range=<s1' --lua-desync=fake:blob=stun --out-range=a" SPLIT, "handshake", "--out-range=<s1"},
        {"--payload=empty --lua-desync=send:tcp_md5 --payload=all" SPLIT, "handshake", "--payload=empty"},
        {"--payload=empty --lua-desync=pktmod:ip_ttl=1 --payload=all" SPLIT, "handshake", "--payload=empty"},
        {"--payload=empty --lua-desync=wssize:wsize=1 --payload=all" SPLIT, "handshake", "--payload=empty"},
        {"'--out-range=<s1' --lua-desync=oob --out-range=a" SPLIT, "handshake", "--out-range=<s1"},
        {ON_ACK "syndata" THEN SPLIT, "handshake", "--out-range=s1<d1"},
        {ON_ACK "send:tcp_md5" THEN SPLIT, "handshake", "--out-range=s1<d1"},
        {ON_SYN "pktmod:ip_ttl=1" THEN SPLIT, "handshake", "--out-range=<s1"},
        {ON_ACK "pktmod" THEN SPLIT, "handshake", "pktmod"},
        {ON_ACK "pktmod:ip_ttl=1:tcp_md5" THEN SPLIT, "handshake", "pktmod"},
        {ON_SYN "send:ip_autottl=-1,3-20" THEN SPLIT, "handshake", "ip_autottl"},
        {"--lua-desync=send:tcp_md5" SPLIT, "function", "send"},
        {"--lua-desync=syndata:repeats=21" SPLIT, "handshake", "repeats"},
        {ON_SYN "send:tcp_md5:repeats=21" THEN SPLIT, "handshake", "repeats"},
        {"--lua-desync=pktmod:ip_ttl=1" SPLIT, "function", "pktmod"},
        {"--lua-desync=" SPLIT, "function", "--lua-desync="},
        {"--lua-desync=luaexec:code=desync.x=1" SPLIT, "function", "luaexec"},
        {"--lua-desync=fake:blob=stun:tcp_md5:tcp_nop_del" SPLIT, "argument", "tcp_nop_del"},
        {"--lua-desync=fake:blob=stun:fool=my_fool" SPLIT, "argument", "fool"},
        {"--lua-desync=fake:blob=stun:ipfrag" SPLIT, "argument", "ipfrag"},
        {ON_SYN "send:delay=5" THEN SPLIT, "argument", "delay"},
        {"--lua-desync=wssize:wsize=1:forced_cutoff=tls_client_hello" SPLIT, "argument", "forced_cutoff"},
        {"--lua-desync=syndata:ipfrag" SPLIT, "argument", "ipfrag"},
        {"--payloads=x" SPLIT, "argument", "--payloads"},
        {"--payl=x" SPLIT, "argument", "--payl"},
        {"--import=t" SPLIT, "argument", "--import"},
        {"\"--lua-init=os.execute('x')\"" SPLIT, "argument", "--lua-init"},
        {"--lua-desync=fake:blob=my:tcp_md5" SPLIT, "file", "my"},
        {"--blob=my:@/opt/x/my_tls.bin --lua-desync=fake:blob=my:tcp_md5" SPLIT, "file", "my_tls.bin"},
        {"--blob=my:@C:\\x\\my_tls.bin --lua-desync=fake:blob=my:tcp_md5" SPLIT, "file", "my_tls.bin"},
        {"--dpi-desync=fake" SPLIT, "nfqws1", "--dpi-desync"},
        {"--lua-desync=fake:blob=fake_default_tls:tcp_seq=10000" SPLIT, "breaks", "tcp_seq=10000"},
        {"--lua-desync=fake:blob=stun" SPLIT, "breaks", "blob=stun"},
        {"--lua-desync=fake:blob=stun:tcp_md5:tcp_flags_set=RST" SPLIT, "breaks", "tcp_flags_set=RST"},
        {"--lua-desync=fake:blob=stun:tcp_ts=5" SPLIT, "breaks", "tcp_ts=5"},
        {"--lua-desync=fake:blob=stun:ip_ttl=64" SPLIT, "breaks", "ip_ttl=64"},
        {"--lua-desync=fake:blob=stun:ip_autottl=+1,3-20" SPLIT, "breaks", "ip_autottl=1,3-20"},
        {"--lua-desync=fake:blob=stun:tcp_md5:ip_autottl=-2" SPLIT, "value", "ip_autottl=-2"},
        {"--lua-desync=fake:blob=stun:tcp_ack=5:tcp_flags_set=PSH --lua-desync=multisplit:pos=1:badsum", "breaks", "badsum"},
        {ON_SYN "send:tcp_seq=5" THEN SPLIT, "breaks", "tcp_seq"},
        {"--lua-desync=syndata:tcp_flags_set=RST" SPLIT, "breaks", "tcp_flags_set"},
        {"--lua-desync=syndata:tcp_flags_unset=SYN" SPLIT, "breaks", "tcp_flags_unset"},
        {"--lua-desync=syndata:tcp_ts=-1000" SPLIT, "breaks", "tcp_ts"},
        {"--lua-desync=syndata:tcp_ack=1" SPLIT, "breaks", "tcp_ack"},
        {"--lua-desync=oob:tcp_md5", "breaks", "tcp_md5"},
        {"--lua-desync=fake:blob=stun:tcp_md5 --lua-desync=multisplit:pos=2:nodrop --lua-desync=oob", "breaks", "oob"},
        {"--lua-desync=drop", "breaks", "drop"},
        {"--lua-desync=multisplit:blob=stun:pos=2:tcp_md5", "breaks", "nodrop"},
        {"--lua-desync=tcpseg:pos=100,-1:seqovl=150", "breaks", "seqovl=150"},
        {"--payload=tls_server_hello --lua-desync=multisplit:pos=1", "no_tls", "--payload=tls_server_hello"},
        {"--lua-desync=multisplit:pos=1:payload=stun", "no_tls", "payload=stun"},
        {"--out-range=x --lua-desync=multisplit:pos=1", "no_tls", "--out-range=x"},
        {"--filter-udp=443 --payload=tls_client_hello --lua-desync=fake:blob=stun", "no_quic", "--payload=tls_client_hello"},
        {"--payload=http_req --lua-desync=fake:blob=stun", "http", "--payload=http_req"},
        {"--lua-desync=fake:blob=stun:payload=http_req", "http", "payload=http_req"},
        {"--lua-desync=circular --lua-desync=multisplit:strategy=2", "gap", "1"},
        {"--lua-desync=circular --lua-desync=multisplit:strategy=65", "number", "strategy=65"},
        {SPLIT SPLIT SPLIT SPLIT SPLIT SPLIT SPLIT SPLIT SPLIT, "stages", "8"},
        {"--lua-desync=fake:tcp_md5:blob=0x000102030405060708090a0b0c0d0e0f000102030405060708090a0b0c0d0e0f000102030405060708090a0b0c0d0e0f" SPLIT,
         "hex_long", "0x00010203040506"},
        {"--lua-desync=multisplit:pos=here", "value", "pos=here"},
        {"--lua-desync=fake:blob=stun:tcp_md5:repeats=0" SPLIT, "value", "repeats=0"},
        {"--lua-desync=multisplit:pos=midsld+9999", "value", "pos=midsld+9999"},
        {"--lua-desync=fake:tcp_md5" SPLIT, "value", "blob="},
        {"--lua-desync=wssize" SPLIT, "value", "wsize="},
        {"--lua-desync=wssize:wsize=0" SPLIT, "value", "wsize=0"},
        {"--lua-desync=wssize:warm" SPLIT, "value", "wsize="},
        {"--lua-desync=wssize:scale=1:warm" SPLIT, "value", "wsize="},
        {"--lua-desync=wssize:wsize=1:scale=15" SPLIT, "value", "scale=15"},
        {"--lua-desync=oob:char=ab", "value", "char=ab"},
        {"--lua-desync=oob:byte=256", "value", "byte=256"},
        {"--lua-desync=oob:urp=bb", "value", "urp=bb"},
        {"--lua-desync=syndata:blob=tls_clienthello_vk_com_kyber" SPLIT, "value", "blob=tls_clienthello_vk_com_kyber"},
        {"--blob=x --lua-desync=multisplit:pos=1", "value", "--blob=x"},
        {"--in-range=q --lua-desync=multisplit:pos=1", "value", "--in-range=q"},
        {"--payload=what --lua-desync=multisplit:pos=1", "value", "--payload=what"},
        {"\"--lua-desync=luaexec:code=desync.x=tls_mod(fake_default_tls,'rnd'):code=desync.y=tls_mod(fake_default_tls,'rnd')\"" SPLIT, "value", "code"},
        {"--lua-desync=multisplit:pos=1:repeats=151", "other", ""},
    };
    static const char *const all[] = {"incoming", "handshake", "function", "argument", "file",   "nfqws1", "breaks",   "no_tls", "no_quic",
                                      "http",     "gap",       "number",   "stages",   "hex_long", "value",  "text_long", "other", "same", "several"};
    size_t used = 0;
    for (size_t i = 0; i < sizeof row / sizeof *row; i++) {
        enum dsy_cand_state want = !strcmp(row[i].code, "file") ? DSY_CAND_FILE : DSY_CAND_REFUSED;
        struct dsy_user u;
        if (holds(row[i].text, row[i].text, 1)) state(row[i].text, 0, want, row[i].code, row[i].arg);
        check(row[i].text, -1, parse(row[i].text, &u));
        check_str("the same code alone", row[i].code, u.code);
        check_str("the same arg alone", row[i].arg, u.arg);
    }
    for (size_t k = 0; k < sizeof all / sizeof *all; k++)
        for (size_t i = 0; i < sizeof row / sizeof *row; i++)
            if (!strcmp(row[i].code, all[k])) {
                used++;
                break;
            }
    check("every code but text_long, same and several is in the table", 16, (long)used);
}

static void a_stage_that_never_sees_an_answer_is_no_incoming(void) {
    shape("a stage of outgoing packets alone", &(struct dsy_user){.prof = parsed("in-range over a split", "--in-range=a --lua-desync=multisplit:pos=1").prof}, "multisplit 1");
    shape("a drop of the hello alone", &(struct dsy_user){.prof = parsed("in-range over a hello", "--in-range=a --payload=tls_client_hello --lua-desync=tcpseg:pos=0,-1:seqovl=1 --lua-desync=drop").prof},
          "tcpseg 0,-1; drop ");
}

static void handshake_words_are_read(void) {
    struct dsy_user u = parsed("syndata alone", "--lua-desync=syndata");
    check_str("syndata brings sixteen zeros", "0x00000000000000000000000000000000", u.prof.stage[0].blob);
    check("syndata alone is the only stage", 1, u.prof.nstages);
    shape("syndata on the SYN alone", &(struct dsy_user){.prof = parsed("on the SYN", ON_SYN "syndata:blob=0x1603" THEN SPLIT).prof}, "syndata 0x1603; multisplit 1");
    shape("syndata among empty packets", &(struct dsy_user){.prof = parsed("empty", "--payload=empty --lua-desync=syndata:blob=0x1603 --payload=all" SPLIT).prof},
          "syndata 0x1603; multisplit 1");
    u = parsed("wssize", "--lua-desync=wssize:wsize=1:scale=6" SPLIT);
    check("wssize window", 1, u.prof.stage[0].wsize);
    check("wssize scale", 6, u.prof.stage[0].scale);
    check("wssize scale was given", 1, u.prof.stage[0].scaled);
    u = parsed("wssize without a scale", "--lua-desync=wssize:wsize=1" SPLIT);
    check("no scale was given", 0, u.prof.stage[0].scaled);
    u = parsed("wssize warm", "--lua-desync=wssize:wsize=1:scale=1:warm" SPLIT);
    check("warm is set", 1, u.prof.stage[0].warm);
    check("warm keeps the window", 1, u.prof.stage[0].wsize);
    check("warm keeps the scale", 1, u.prof.stage[0].scale);
    check("warm needs no scale", 1, parsed("wssize warm alone", "--lua-desync=wssize:wsize=1:warm" SPLIT).prof.stage[0].warm);
    check("warm is not set by default", 0, parsed("wssize cold", "--lua-desync=wssize:wsize=1:scale=1" SPLIT).prof.stage[0].warm);
    check("warm is in the identity", 1,
          parsed("cold", "--lua-desync=wssize:wsize=1:scale=1").ident != parsed("warm", "--lua-desync=wssize:wsize=1:scale=1:warm").ident);
    check_str("warm on another stage has a note", "no_effect warm", noted("--lua-desync=multisplit:pos=1:warm" SPLIT));
    check("warm on another stage is not set", 0, parsed("multisplit warm", "--lua-desync=multisplit:pos=1:warm" SPLIT).prof.stage[0].warm);
    check("warm on another stage is not in the identity", 1,
          parsed("plain", "--lua-desync=multisplit:pos=1" SPLIT).ident == parsed("warm", "--lua-desync=multisplit:pos=1:warm" SPLIT).ident);
    u = parsed("wssize without a window", "--lua-desync=wssize:scale=6" SPLIT);
    check("no window", 0, u.prof.stage[0].wsize);
    check("its scale", 6, u.prof.stage[0].scale);
    check("syndata twenty times", 20, parsed("syndata", "--lua-desync=syndata:repeats=20" SPLIT).prof.stage[0].repeats);
    check_u64("ip_id does nothing on syndata", parsed("plain", "--lua-desync=syndata" SPLIT).ident,
              parsed("ip_id", "--lua-desync=syndata:ip_id=zero" SPLIT).ident);
    check("ip_id counts on send", 1, parsed("plain", ON_SYN "send:tcp_md5" THEN SPLIT).ident != parsed("ip_id", ON_SYN "send:tcp_md5:ip_id=zero" THEN SPLIT).ident);
    u = parsed("send", ON_SYN "send:tcp_md5:repeats=2" THEN SPLIT);
    shape("a second SYN", &u, "send ; multisplit 1");
    check("a second SYN twice", 2, u.prof.stage[0].repeats);
    u = parsed("pktmod", ON_ACK "pktmod:ip_ttl=3" THEN SPLIT);
    shape("the ACK", &u, "pktmod ; multisplit 1");
    check("the ACK's ttl", 3, u.prof.stage[0].odd.ttl);
    u = parsed("oob", "--in-range=-s1 --lua-desync=oob:urp=midsld:char=X:byte=7");
    check_str("oob marker", "midsld", u.prof.stage[0].urp);
    check("char stands over byte", 'X', u.prof.stage[0].oob);
    u = parsed("oob alone", "--lua-desync=oob");
    check_str("oob starts before the hello", "b", u.prof.stage[0].urp);
    check_str("ip_id on syndata has a note", "no_effect ip_id", noted("--lua-desync=syndata:ip_id=zero" SPLIT));
    check_str("ip_id_conn on pktmod has a note", "no_effect ip_id_conn", noted(ON_ACK "pktmod:ip_ttl=1:ip_id_conn" THEN SPLIT));
    check_str("a hidden ACK needs no note", "", noted(ON_ACK "pktmod:ip_ttl=1" THEN SPLIT));
    check("words of the handshake are in the identity", 1,
          parsed("ttl 1", ON_ACK "pktmod:ip_ttl=1" THEN SPLIT).ident != parsed("ttl 2", ON_ACK "pktmod:ip_ttl=2" THEN SPLIT).ident &&
              parsed("w 1", "--lua-desync=wssize:wsize=1").ident != parsed("w 2", "--lua-desync=wssize:wsize=2").ident &&
              parsed("s none", "--lua-desync=wssize:wsize=1").ident != parsed("s 0", "--lua-desync=wssize:wsize=1:scale=0").ident &&
              parsed("urp b", "--lua-desync=oob").ident != parsed("urp e", "--lua-desync=oob:urp=e").ident &&
              parsed("byte 0", "--lua-desync=oob").ident != parsed("byte 1", "--lua-desync=oob:byte=1").ident);
    check_u64("the default marker is the same as b", parsed("urp none", "--lua-desync=oob").ident, parsed("urp b", "--lua-desync=oob:urp=b").ident);
}

static void one_stage_refuses_its_candidate_alone(void) {
    if (!holds("one_stage_refuses_its_candidate_alone", "--lua-desync=multisplit:pos=1 --new --lua-desync=synack --lua-desync=multisplit:pos=2 --new --lua-desync=multisplit:pos=3", 3)) return;
    state("one_stage_refuses_its_candidate_alone", 0, DSY_CAND_OK, "", "");
    state("one_stage_refuses_its_candidate_alone", 1, DSY_CAND_REFUSED, "handshake", "synack");
    check_str("one_stage_refuses_its_candidate_alone: text", "--lua-desync=synack --lua-desync=multisplit:pos=2", cand[1].text);
    state("one_stage_refuses_its_candidate_alone", 2, DSY_CAND_OK, "", "");
}

static void a_bad_definition_refuses_every_candidate(void) {
    if (!holds("a_bad_definition_refuses_every_candidate",
               "--blob=a:0x0 --blob=b:0x00 --blob=c:0xz --lua-desync=multisplit:pos=1 --new --filter-udp=443 --lua-desync=fake:blob=stun --new "
               "--lua-desync=fake:blob=b:tcp_md5" SPLIT,
               3))
        return;
    state("a_bad_definition_refuses_every_candidate", 0, DSY_CAND_REFUSED, "value", "0x0");
    state("a_bad_definition_refuses_every_candidate", 1, DSY_CAND_REFUSED, "value", "0x0");
    state("a_bad_definition_refuses_every_candidate", 2, DSY_CAND_REFUSED, "value", "0x0");
    check_str("a_bad_definition_refuses_every_candidate: it is in the text", "--blob=a:0x0 --lua-desync=multisplit:pos=1", cand[0].text);
    check_str("a_bad_definition_refuses_every_candidate: so are those after it",
              "--blob=a:0x0 --blob=b:0x00 --lua-desync=fake:blob=b:tcp_md5" SPLIT, cand[2].text);
}

static void equal_candidate_is_same(void) {
    if (!holds("equal_candidate_is_same",
               "--lua-desync=multisplit:pos=1 --new --hostlist=/x --lua-desync=multisplit:pos=1 --new --lua-desync=rst --new --lua-desync=multisplit:pos=2 --new "
               "--lua-desync=multisplit:pos=2:strategy=3",
               5))
        return;
    state("equal_candidate_is_same", 0, DSY_CAND_OK, "", "");
    state("equal_candidate_is_same", 1, DSY_CAND_REFUSED, "same", "1");
    state("equal_candidate_is_same", 3, DSY_CAND_OK, "", "");
    state("equal_candidate_is_same", 4, DSY_CAND_REFUSED, "same", "4");
}

static void several_are_refused_as_one_strategy(void) {
    struct dsy_user u;
    refused("several_are_refused_as_one_strategy", "--lua-desync=multisplit:pos=1 --new --lua-desync=multisplit:pos=2 --new --lua-desync=rst",
            "holds 3 strategies, add it in the WebUI");
    parse("--lua-desync=multisplit:pos=1 --new --lua-desync=multisplit:pos=2", &u);
    check_str("several_are_refused_as_one_strategy: code", "several", u.code);
    check_str("several_are_refused_as_one_strategy: arg", "2", u.arg);
}

static void untouched_from(const char *what, size_t from) {
    static struct dsy_cand fresh;
    int bad = 0;
    memset(&fresh, 0xa5, sizeof fresh);
    for (size_t k = from; k <= DSY_SPLIT_MAX; k++) bad += memcmp(&cand[k], &fresh, sizeof fresh) != 0;
    check(what, 0, bad);
}

static void candidate_129_is_an_error(void) {
    char text[8000];
    size_t k = 0;
    for (int i = 1; i <= 128; i++) k += (size_t)snprintf(text + k, sizeof text - k, "%s--lua-desync=multisplit:pos=%d", i > 1 ? " --new " : "", i);
    if (holds("128 candidates", text, 128)) shape("128 candidates: the last", &cand[127].u, "multisplit 128");
    untouched_from("128 candidates: nothing written past them", 128);
    snprintf(text + k, sizeof text - k, " --new --lua-desync=multisplit:pos=129");
    check("candidate_129_is_an_error", -1, split(text));
    check("candidate_129_is_an_error: one row", 1, (long)ncand);
    check_str("candidate_129_is_an_error: code", "text_long", cand[0].u.code);
    check_str("candidate_129_is_an_error: arg", "128", cand[0].u.arg);
    untouched_from("candidate_129_is_an_error: nothing written past the row", 1);
    dsy_cand_free(cand, ncand);
    memset(cand, 0xa5, sizeof cand);
    check("three for two places", -1, dsy_user_split("--lua-desync=drop --new --lua-desync=drop --new --lua-desync=drop", cand, 2, &ncand));
    check_str("three for two places: code", "text_long", cand[0].u.code);
    untouched_from("three for two places: nothing written past the row", 1);
}

static void paste_over_64k_is_an_error(void) {
    static const char stage[] = "--lua-desync=multisplit:pos=1", long_list[] = "--hostlist-domains=";
    static char text[DSY_PASTE_MAX + 2];
    struct dsy_user u;
    memset(text, ' ', sizeof text);
    memcpy(text + DSY_PASTE_MAX - (sizeof stage - 1), stage, sizeof stage);
    if (holds("a token that ends at 64 KB", text, 1)) {
        shape("a token that ends at 64 KB", &cand[0].u, "multisplit 1");
        check_str("a text over 16 KB is cut", stage, cand[0].text);
    }
    memset(text, ' ', sizeof text);
    memcpy(text + DSY_PASTE_MAX + 1 - (sizeof stage - 1), stage, sizeof stage);
    check("paste_over_64k_is_an_error", -1, split(text));
    check_str("paste_over_64k_is_an_error: code", "text_long", cand[0].u.code);
    check_str("paste_over_64k_is_an_error: arg", "65536", cand[0].u.arg);
    untouched_from("paste_over_64k_is_an_error: nothing written past the row", 1);
    check("paste_over_64k_is_an_error: one strategy", -1, parse(text, &u));
    memset(text, 'a', sizeof text);
    memcpy(text, stage, sizeof stage - 1);
    text[sizeof stage - 1] = ' ';
    memcpy(text + sizeof stage, long_list, sizeof long_list - 1);
    text[DSY_USER_TEXT_MAX] = 0;
    if (holds("16 KB in one strategy", text, 1)) check("16 KB in one strategy: kept whole", DSY_USER_TEXT_MAX, (long)strlen(cand[0].text));
    text[DSY_USER_TEXT_MAX] = 'a';
    text[DSY_USER_TEXT_MAX + 1] = 0;
    if (holds("a strategy over 16 KB", text, 1)) state("a strategy over 16 KB", 0, DSY_CAND_REFUSED, "text_long", "16384");
}

static void split_under_a_failed_allocation(void) {
    static const char *const texts[] = {
        "--blob=a:0x0102 \"--lua-init=p=tls_mod(fake_default_tls,'rnd')\" --lua-desync=fake:blob=p:tcp_md5 --lua-desync=multidisorder:pos=1:seqovl=#a --new "
        "A=\"--filter-udp=443 --lua-desync=fake:blob=stun\" --new --lua-desync=rst --new --lua-desync=multisplit:pos=2",
        "--lua-desync=multisplit:pos=2"};
    static const size_t want[] = {4, 1};
    static const long places[] = {12, 7};
    for (size_t t = 0; t < 2; t++) {
        long k;
        int wrong = 0;
        for (k = 0;; k++) {
            int r;
            allocs = 0;
            fail_at = k;
            r = split(texts[t]);
            fail_at = -1;
            if (allocs <= k) break;
            wrong += r != -2 || ncand != 1 || strcmp(cand[0].u.why, "out of memory") || cand[0].text;
        }
        check("split_under_a_failed_allocation", 0, wrong);
        check("split_under_a_failed_allocation: every place was tried", 1, k >= places[t]);
        check("split without a failure", (long)want[t], (long)ncand);
    }
}

static size_t print(char *out, const char *form, ...) __attribute__((format(printf, 2, 3)));

static size_t print(char *out, const char *form, ...) {
    va_list ap;
    int n;
    va_start(ap, form);
    n = vsprintf(out, form, ap);
    va_end(ap);
    return (size_t)n;
}

static size_t times(char *out, size_t n, const char *piece) {
    size_t len = strlen(piece);
    for (size_t i = 0; i < n; i++) memcpy(out + i * len, piece, len);
    out[n * len] = 0;
    return n * len;
}

static size_t rotation(char *out, const char *stage) {
    size_t n = print(out, " --lua-desync=circular");
    for (int i = 1; i <= 64; i++) n += print(out + n, " --lua-desync=%s:strategy=%d", stage, i);
    return n;
}

static void too_much(const char *what, const char *text, const char *limit) {
    struct timespec from, to;
    clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &from);
    check(what, -1, split(text));
    clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &to);
    check("too much to read: under 3 s of processor time", 1, to.tv_sec - from.tv_sec < 3);
    check("too much to read: one row", 1, (long)ncand);
    check_str("too much to read: code", "text_long", cand[0].u.code);
    check_str("too much to read: arg", limit, cand[0].u.arg);
    check("too much to read: no text", 1, !cand[0].text);
}

static void a_paste_that_takes_a_minute_is_refused(void) {
    static char text[DSY_PASTE_MAX + 1];
    size_t n = print(text, "'--lua-init=");
    n += times(text + n, 14000, "a=1;");
    n += print(text + n, "'");
    n += rotation(text + n, "fake:blob=a:tcp_md5");
    n += print(text + n, " --new");
    rotation(text + n, "fake:blob=a:tcp_md5");
    too_much("14000 assignments and 128 candidates", text, "512");
    n = print(text, "'--lua-init=");
    n += times(text + n, 7000, "a=1;");
    n += print(text + n, "' --lua-desync=luaexec:code=");
    n += times(text + n, 14500, "b,");
    n += rotation(text + n, "drop");
    n += print(text + n, " --new");
    rotation(text + n, "drop");
    too_much("a code of 14500 words", text, "512");
    n = print(text, "'--lua-init=");
    n += times(text + n, 6000, "a=1;");
    n += print(text + n, "'");
    for (int i = 0; i < 63; i++) {
        n += print(text + n, " --lua-desync=fake");
        n += times(text + n, 57, ":blob=b");
    }
    rotation(text + n, "drop");
    too_much("3600 names of blobs", text, "512");
}

static void at_most_512_definitions(void) {
    static char text[20000];
    size_t n = 0;
    for (int i = 0; i < 512; i++) n += print(text + n, "%s=1;", i ? "a" : "'--lua-init=a");
    n += print(text + n, "'");
    print(text + n, " \"--lua-desync=luaexec:code=desync.q=tls_mod(fake_default_tls,'rnd',desync.reasm_data)\" --lua-desync=fake:blob=q:tcp_md5" SPLIT);
    if (holds("512 definitions and one in a stage", text, 1)) state("512 definitions and one in a stage", 0, DSY_CAND_OK, "", "");
    print(text + n, " --lua-init=b=1" SPLIT);
    too_much("at_most_512_definitions", text, "512");
    n = 0;
    for (int i = 0; i < 513; i++) n += print(text + n, "--blob=b%d:0x00 ", i);
    print(text + n, SPLIT);
    too_much("513 blobs", text, "512");
}

static void at_most_8192_words(void) {
    static char text[3 * 8192 + 100];
    size_t n = times(text, 8191, "a ");
    print(text + n, SPLIT);
    if (holds("8192 words", text, 1)) state("8192 words", 0, DSY_CAND_OK, "", "");
    n = times(text, 8192, "a ");
    print(text + n, SPLIT);
    too_much("at_most_8192_words", text, "8192");
    n = print(text, "'--lua-init=a=1 ");
    n += times(text + n, 8192, "-x ");
    print(text + n, "'" SPLIT);
    too_much("8193 words of one init", text, "8192");
}

static void at_most_32768_parameters_in_all_candidates(void) {
    static char text[8000];
    size_t n = print(text, "--lua-desync=fake:blob=stun:tcp_md5");
    n += times(text + n, 512 - 4, ":a");
    rotation(text + n, "multisplit:pos=1");
    if (holds("510 shared parameters and 2 of its own", text, 64)) state("510 shared parameters and 2 of its own", 0, DSY_CAND_OK, "", "");
    n += print(text + n, ":a");
    rotation(text + n, "multisplit:pos=1");
    too_much("at_most_32768_parameters_in_all_candidates", text, "32768");
}

static void every_definition_read_is_counted(void) {
    static const struct { const char *what; int names; const char *piece; size_t times; const char *line; int lines; } row[] = {
        {"a name of the program 3200 times over 500 names", 500, "--blob=stun:0x00 ", 3200, "\n--lua-desync=drop --lua-desync=x", 64},
        {"a taken name read by 127 lines", 250, "--blob=a0:0x00 ", 500, "\n--blob=my:0x01 --lua-desync=drop --lua-desync=x", 127},
        {"half a byte read by 127 lines", 0, "--blob=z:0x0 ", 500, "\n--blob=my:0x01 --lua-desync=drop --lua-desync=x", 127},
        {"a file not there read by 127 lines", 0, "--blob=x:@missing.bin ", 500, "\n--blob=my:0x01 --lua-desync=drop --lua-desync=x", 127},
        {"500 names read by 127 lines", 500, "", 0, "\n--lua-init=q=1 --lua-desync=drop --lua-desync=x", 127},
        {"lua that is not run read by 127 lines", 0, "--lua-init=a.b=1 ", 500, "\n--lua-init=q=1 --lua-desync=drop --lua-desync=x", 127},
        {"a long lua read by 127 lines", 0, "--lua-init=x+1+1+1+1+1+1+1+1+1+1+1+1+1+1+1+1+1+1+1+1+1+1+1+1+1+1+1+1+1+1+1+1 ", 100, "\n--blob=my:0x01 --lua-desync=drop --lua-desync=x", 127},
    };
    static char text[DSY_PASTE_MAX + 1];
    size_t n;
    for (size_t i = 0; i < sizeof row / sizeof *row; i++) {
        n = 0;
        for (int k = 0; k < row[i].names; k++) n += print(text + n, "--blob=a%d:0x00 ", k);
        n += times(text + n, row[i].times, row[i].piece);
        times(text + n, (size_t)row[i].lines, row[i].line);
        too_much(row[i].what, text, "32768");
    }
    n = print(text, "--blob=a:0x");
    n += times(text + n, 15000, "00");
    times(text + n, 127, "\n--blob=my:0x01 --lua-desync=drop --lua-desync=x");
    too_much("a blob of 15000 bytes read by 127 lines", text, "32768");
    n = print(text, "'--lua-init=");
    n += times(text + n, 300, "a=1;");
    n += print(text + n, "'");
    times(text + n, 127, "\n--blob=my:0x01 --lua-desync=drop --lua-desync=x");
    too_much("300 names of one lua read by 127 lines", text, "32768");
    n = 0;
    for (int k = 0; k < 40; k++) n += print(text + n, "--blob=a%d:@file%d.bin ", k, k);
    times(text + n, 120, "\n--blob=my:0x01 --lua-desync=drop --lua-desync=x");
    holds("40 names read by 120 lines", text, 120);
    for (int k = 40; k < 500; k++) n += print(text + n, "--blob=a%d:@file%d.bin ", k, k);
    times(text + n, 128, "\n--lua-desync=drop --lua-desync=x");
    holds("500 names read once for 128 lines", text, 128);
}

static void a_rotation_of_another_payload_is_not_the_tls_one(void) {
    static const char http[] = "--payload=http_req --lua-desync=circular --lua-desync=fake:blob=fake_default_http:tcp_md5:strategy=1";
    char text[600];
    struct dsy_user u;
    snprintf(text, sizeof text, "%s --payload=tls_client_hello --lua-desync=fake:blob=stun:tcp_md5 --lua-desync=circular "
             "--lua-desync=multisplit:pos=1:strategy=1 --lua-desync=multisplit:pos=3:strategy=2", http);
    if (holds("two rotations, one for each payload", text, 2)) {
        shape("two rotations: 1", &cand[0].u, "fake stun; multisplit 1");
        shape("two rotations: 2", &cand[1].u, "fake stun; multisplit 3");
        check_str("two rotations: note", "other_packets circular; auto circular; skip_payload http_req", said(&cand[1].u));
        check("two rotations: read again", 0, (long)same_after_a_cut("two rotations", text));
    }
    snprintf(text, sizeof text, "%s --lua-desync=multisplit:pos=2:strategy=2 --payload=tls_client_hello --lua-desync=fake:blob=stun:tcp_md5" SPLIT, http);
    u = parsed("a rotation of http alone", text);
    shape("a rotation of http alone", &u, "fake stun; multisplit 1");
    check_str("a rotation of http alone: note",
              "other_packets circular; skip_payload http_req", said(&u));
    snprintf(text, sizeof text, "%s --lua-desync=multisplit:pos=2:strategy=4 --payload=tls_client_hello --lua-desync=fake:blob=stun:tcp_md5:strategy=1 "
             "--lua-desync=multisplit:pos=1:strategy=2 --new --lua-desync=multisplit:pos=9", http);
    if (holds("numbers no rotation reads", text, 2)) {
        shape("numbers no rotation reads", &cand[0].u, "fake stun; multisplit 1");
        check("numbers no rotation reads: read again", 0, (long)same_after_a_cut("numbers no rotation reads", text));
    }
    u = parsed("a rotation out of range", "--out-range=x --lua-desync=circular --out-range=a --lua-desync=multisplit:pos=1:strategy=2");
    shape("a rotation out of range", &u, "multisplit 1");
}

static void learn_without_a_tls_number_plays_everything(void) {
    static const char text[] = "--lua-desync=learn --payload=http_req --lua-desync=multisplit:pos=3:strategy=1 --lua-desync=multisplit:pos=3:strategy=2 "
                               "--payload=tls_client_hello --lua-desync=multisplit:pos=1 --new --lua-desync=multisplit:pos=9";
    if (holds("learn_without_a_tls_number_plays_everything", text, 2)) {
        shape("learn_without_a_tls_number_plays_everything", &cand[0].u, "multisplit 1");
        check("learn without a tls number: read again", 0, (long)same_after_a_cut("learn", text));
    }
    if (holds("numbers ahead of learn", "--lua-desync=fake:blob=stun:tcp_md5:strategy=1 --lua-desync=multisplit:pos=1:strategy=2 --lua-desync=learn --payload=http_req "
              "--lua-desync=multisplit:pos=3:strategy=1 --new --lua-desync=drop", 2)) {
        shape("numbers ahead of learn", &cand[0].u, "fake stun; multisplit 1");
        check_str("numbers ahead of learn: text", "--lua-desync=fake:blob=stun:tcp_md5 --lua-desync=multisplit:pos=1 --lua-desync=learn --payload=http_req "
                  "--lua-desync=multisplit:pos=3:strategy=1", cand[0].text);
        check_str("numbers ahead of learn: note", "auto learn; skip_payload http_req", said(&cand[0].u));
    }
    if (holds("circular does not", "--lua-desync=circular --payload=http_req --lua-desync=multisplit:pos=3:strategy=1 --payload=tls_client_hello" SPLIT, 1))
        state("circular does not", 0, DSY_CAND_REFUSED, "http", "--payload=http_req");
    if (holds("learn with a gap", "--lua-desync=learn --payload=http_req --lua-desync=multisplit:pos=3:strategy=2 --payload=tls_client_hello" SPLIT, 1))
        state("learn with a gap", 0, DSY_CAND_REFUSED, "gap", "1");
}

static void learn_drops_no_number_in_silence(void) {
    if (holds("a number learn never sends", "--lua-desync=learn --payload=empty --lua-desync=multisplit:pos=3:strategy=1 --payload=tls_client_hello" SPLIT, 1))
        state("a number learn never sends", 0, DSY_CAND_REFUSED, "handshake", "--payload=empty");
    if (holds("only numbers of http", "--lua-desync=learn --payload=http_req --lua-desync=multisplit:pos=3:strategy=1 --new" SPLIT, 2)) {
        state("only numbers of http", 0, DSY_CAND_REFUSED, "http", "--payload=http_req");
        check_str("only numbers of http: text", "--lua-desync=learn --payload=http_req --lua-desync=multisplit:pos=3:strategy=1", cand[0].text);
        state("only numbers of http", 1, DSY_CAND_OK, "", "");
    }
}

static void a_number_ahead_of_the_rotation_runs_in_all(void) {
    static const char text[] = "'--lua-desync=fake:strategy=3:blob=stun:tcp_md5:strategy=x' --lua-desync=circular --lua-desync=multisplit:pos=3:strategy=1 "
                               "--lua-desync=multisplit:pos=4:strategy=2";
    if (!holds("a_number_ahead_of_the_rotation_runs_in_all", text, 2)) return;
    shape("a_number_ahead_of_the_rotation_runs_in_all: 1", &cand[0].u, "fake stun; multisplit 3");
    shape("a_number_ahead_of_the_rotation_runs_in_all: 2", &cand[1].u, "fake stun; multisplit 4");
    check_str("a number ahead of the rotation: text", "--lua-desync=fake:blob=stun:tcp_md5 --lua-desync=multisplit:pos=4:strategy=2", cand[1].text);
    check("a number ahead of the rotation: read again", 0, (long)same_after_a_cut("a number ahead", text));
}

static void only_the_number_leaves_its_stage(void) {
    if (holds("a name that starts like it", "--lua-desync=fake:strategyx=1:blob=stun:tcp_md5:strategy=1 --lua-desync=circular --lua-desync=multisplit:pos=3:strategy=1 --new --lua-desync=drop", 2))
        check_str("only_the_number_leaves_its_stage", "--lua-desync=fake:strategyx=1:blob=stun:tcp_md5 --lua-desync=multisplit:pos=3:strategy=1", cand[0].text);
    if (holds("a function of that name", "--lua-desync=strategy:strategy=1 --lua-desync=circular --lua-desync=multisplit:pos=3:strategy=1", 1))
        state("a function of that name", 0, DSY_CAND_REFUSED, "function", "strategy");
}

static void a_taken_name_is_shown_with_its_first_owner(void) {
    if (!holds("a_taken_name", "--blob=x:0x00 --lua-desync=multisplit:pos=1 --new --blob=x:0x01 --lua-desync=multisplit:pos=2", 2)) return;
    state("a_taken_name", 1, DSY_CAND_REFUSED, "value", "--blob=x");
    check_str("a_taken_name_is_shown_with_its_first_owner", "--blob=x:0x00 --blob=x:0x01 --lua-desync=multisplit:pos=2", cand[1].text);
}

static void notes_stay_with_their_section(void) {
    if (holds("notes_stay_with_their_section", "--hostlist=/x --lua-desync=multisplit:pos=1 --new --lua-desync=multisplit:pos=2", 2)) {
        check_str("notes_stay_with_their_section: 1", "every_name --hostlist", said(&cand[0].u));
        check_str("notes_stay_with_their_section: 2", "", said(&cand[1].u));
    }
    check_str("an empty section has no number", "section_skipped 1", noted("A=\"--skip --lua-desync=drop\"\nB=\"--lua-desync=multisplit:pos=1\""));
}

static void other_ways_to_set_a_variable(void) {
    if (holds("a value added to", "NFQWS_ARGS+=\" --new --lua-desync=multisplit:pos=1\"\nA=\"--lua-desync=multisplit:pos=2\"", 2)) {
        shape("a value added to: 1", &cand[0].u, "multisplit 1");
        shape("a value added to: 2", &cand[1].u, "multisplit 2");
    }
    if (holds("a semicolon after a value", "NFQWS_ARGS=\"--filter-tcp=443 --lua-desync=multisplit:pos=1\"; B=1; A='--lua-desync=multisplit:pos=2';C=\"--lua-desync=multisplit:pos=3\"", 3)) {
        shape("a semicolon after a value: 1", &cand[0].u, "multisplit 1");
        shape("a semicolon after a value: 3", &cand[2].u, "multisplit 3");
    }
    refused("a semicolon in a stage stays", "--lua-desync=\"multisplit:pos=1\";x", "pos=1;x");
}

static void quic_behind_both_port_filters(void) {
    if (holds("quic_behind_both_port_filters", "--filter-tcp=443 --filter-udp=443 --filter-l7=quic --lua-desync=fake:blob=stun", 1))
        state("quic_behind_both_port_filters", 0, DSY_CAND_OK, "", "");
    if (holds("tls and quic behind both", "--filter-tcp=443 --filter-udp=443 --filter-l7=tls,quic --lua-desync=multisplit:pos=1", 1))
        state("tls and quic behind both", 0, DSY_CAND_OK, "", "");
    if (holds("quic of another udp port", "--filter-tcp=443 --filter-udp=50000 --filter-l7=quic --lua-desync=fake:blob=stun", 1))
        state("quic of another udp port", 0, DSY_CAND_REFUSED, "no_tls", "--filter-l7=quic");
}

static void an_apostrophe_in_a_comment_opens_nothing(void) {
    struct dsy_user u = parsed("a comment behind a stage", "--filter-tcp=443 --lua-desync=multisplit:pos=1 # don't touch");
    shape("an_apostrophe_in_a_comment_opens_nothing", &u, "multisplit 1");
    u = parsed("quotes on the lines after it", "--lua-desync=fake:blob=stun:tcp_md5 #don't \"x\n'--lua-desync=multisplit:pos=1' # it's \"x");
    shape("quotes on the lines after it", &u, "fake stun; multisplit 1");
    u = parsed("a quote over two lines after it", "--lua-desync=fake:blob=stun:tcp_md5 # x\n'--lua-desync=multisplit:pos=1\n--filter-tcp=443'");
    shape("a quote over two lines after it", &u, "fake stun; multisplit 1");
    check("an apostrophe ahead of an option opens a quote", -1, split("it's\ndon't --lua-desync=multisplit:pos=1"));
    check("a hash inside a word is no comment", -1, split("--lua-desync=multisplit:pos=1:seqovl=#a 'b"));
}

static void a_quote_read_as_a_letter_is_quoted_in_the_candidate(void) {
    struct dsy_user u;
    if (!holds("a lone quote in a comment line", "--filter-tcp=443 # --lua-desync=multisplit:pos=1:x=\"a\n--new --lua-desync=multisplit:pos=2", 2)) return;
    state("a lone quote in a comment line", 0, DSY_CAND_OK, "", "");
    check_str("a lone quote in a comment line: text", "--filter-tcp=443 '--lua-desync=multisplit:pos=1:x=\"a'", cand[0].text);
    check("a lone quote in a comment line: the text is read again", 0, dsy_user_parse(cand[0].text, &u));
    check("a lone quote in a comment line: as the same strategy", 1, u.ident == cand[0].u.ident);
}

static void every_state_keeps_to_16_kb(void) {
    static const char *const stages[] = {"--lua-desync=multisplit:pos=1", "--lua-desync=fake:blob=my:tcp_md5", "--filter-udp=443 --lua-desync=fake:blob=stun"};
    static const enum dsy_cand_state want[] = {DSY_CAND_OK, DSY_CAND_FILE, DSY_CAND_OK};
    static char text[2 * DSY_USER_TEXT_MAX];
    for (size_t i = 0; i < 3; i++) {
        size_t n = print(text, "%s --hostlist-domains=", stages[i]);
        memset(text + n, 'a', DSY_USER_TEXT_MAX - n);
        strcpy(text + DSY_USER_TEXT_MAX, " --new --lua-desync=drop");
        if (holds("a text of 16 KB", text, 2)) {
            check("a text of 16 KB: state", want[i], cand[0].state);
            check("a text of 16 KB: whole", DSY_USER_TEXT_MAX, (long)strlen(cand[0].text));
        }
        strcpy(text + DSY_USER_TEXT_MAX, "a --new --lua-desync=drop");
        if (!holds("every_state_keeps_to_16_kb", text, 2)) continue;
        state("every_state_keeps_to_16_kb", 0, DSY_CAND_REFUSED, "text_long", "16384");
        check_str("every_state_keeps_to_16_kb: text", stages[i], cand[0].text);
        text[DSY_USER_TEXT_MAX + 1] = 0;
        refused("16 KB and a byte alone", text, "text over the limit of 16384 bytes");
    }
}

static void a_refused_text_is_cut_at_1_kb(void) {
    static const char stage[] = "--lua-desync=rst:urp=1";
    char text[3000], word[1100];
    size_t n = 0;
    for (int i = 0; i < 20; i++) n += print(text + n, "--hostlist=/%.*s ", 87, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    print(text + n, "%s --new --lua-desync=multisplit:pos=1", stage);
    if (holds("twenty words of 99 bytes", text, 2)) {
        state("twenty words of 99 bytes", 0, DSY_CAND_REFUSED, "function", "rst");
        check("a_refused_text_is_cut_at_1_kb: ten of them", 10 * 100 - 1, (long)strlen(cand[0].text));
        check("a_refused_text_is_cut_at_1_kb: the first ones", 0, strncmp(cand[0].text, text, 999));
    }
    print(text + n, "%s", stage);
    if (holds("a lone one", text, 1)) check("a lone one: ten of them", 999, (long)strlen(cand[0].text));
    for (size_t over = 0; over < 2; over++) {
        memset(word, 'a', sizeof word);
        memcpy(word, "--hostlist=", 11);
        word[1024 - sizeof stage + over] = 0;
        print(text, "%s %s --new --lua-desync=multisplit:pos=1", stage, word);
        if (holds("1024 bytes", text, 2)) check("1024 bytes are kept, 1025 are not", over ? sizeof stage - 1 : 1024, (long)strlen(cand[0].text));
    }
}

#define FILTERS_10(n) " --filter-tcp=" #n "0 --filter-tcp=" #n "1 --filter-tcp=" #n "2 --filter-tcp=" #n "3 --filter-tcp=" #n "4" \
                      " --filter-tcp=" #n "5 --filter-tcp=" #n "6 --filter-tcp=" #n "7 --filter-tcp=" #n "8 --filter-tcp=" #n "9"
#define FILTERS_100(n) FILTERS_10(n##0) FILTERS_10(n##1) FILTERS_10(n##2) FILTERS_10(n##3) FILTERS_10(n##4) \
                       FILTERS_10(n##5) FILTERS_10(n##6) FILTERS_10(n##7) FILTERS_10(n##8) FILTERS_10(n##9)

static void a_line_of_two_stages_is_a_strategy(void) {
    static const struct { const char *what, *text, *first; size_t n; } row[] = {
        {"two and two", "--lua-desync=fake:blob=stun:tcp_md5" SPLIT "\n--lua-desync=fake:blob=stun:tcp_md5 --lua-desync=multisplit:pos=2", "fake stun; multisplit 1", 2},
        {"a line of one among them", "--lua-desync=multisplit:pos=3\n\n--lua-desync=fake:blob=stun:tcp_md5" SPLIT "\n--lua-desync=fake:blob=stun:tcp_md5 --lua-desync=multisplit:pos=2\n", "multisplit 3", 3},
        {"bare stages line by line", "--lua-desync=fake:blob=stun:tcp_md5\n--lua-desync=fake:blob=stun1:tcp_md5\n--lua-desync=multisplit:pos=1", "fake stun; fake stun1; multisplit 1", 1},
        {"one line of two", "--lua-desync=fake:blob=stun:tcp_md5\n--lua-desync=fake:blob=stun1:tcp_md5" SPLIT, "fake stun; fake stun1; multisplit 1", 1},
        {"one payload on each line", "--payload=tls_client_hello --lua-desync=multisplit:pos=1\n--payload=tls_client_hello --lua-desync=multisplit:pos=2", "multisplit 1", 2},
        {"one port on each line", "--filter-tcp=443 --lua-desync=multisplit:pos=1\n--filter-tcp=443 --lua-desync=multisplit:pos=2", "multisplit 1", 2},
        {"two payloads", "--payload=tls_client_hello --lua-desync=fake:blob=stun:tcp_md5\n--payload=all --lua-desync=multisplit:pos=2", "fake stun; multisplit 2", 1},
        {"the same words, another option", "--filter-tcp=443 --lua-desync=fake:blob=stun:tcp_md5\n--filter-udp=443 --lua-desync=multisplit:pos=2", "fake stun; multisplit 2", 1},
        {"a line without a stage", "--filter-tcp=443\n--lua-desync=fake:blob=stun:tcp_md5" SPLIT "\n--lua-desync=fake:blob=stun1:tcp_md5 --lua-desync=multisplit:pos=2",
         "fake stun; multisplit 1; fake stun1; multisplit 2", 1},
        {"names above the lines", "1. first\n--lua-desync=fake:blob=stun:tcp_md5" SPLIT "\n2. second:\n  --lua-desync=fake:blob=stun1:tcp_md5" SPLIT, "fake stun; multisplit 1", 2},
        {"quoted lines", "'--lua-desync=fake:blob=stun:tcp_md5" SPLIT "'\n\"--lua-desync=fake:blob=stun1:tcp_md5" SPLIT "\"", "fake stun; multisplit 1", 2},
        {"a backslash goes on", "--lua-desync=fake:blob=stun:tcp_md5" SPLIT " \\\n--lua-desync=fake:blob=stun1:tcp_md5 --lua-desync=multisplit:pos=2",
         "fake stun; multisplit 1; fake stun1; multisplit 2", 1},
        {"a backslash and a blank go on", "--lua-desync=fake:blob=stun:tcp_md5" SPLIT " \\ \n--lua-desync=fake:blob=stun1:tcp_md5 --lua-desync=multisplit:pos=2",
         "fake stun; multisplit 1; fake stun1; multisplit 2", 1},
        {"a backslash ahead of the second stage", "--filter-l7=tls --lua-desync=fake:blob=stun:tcp_md5:strategy=2 \\ \n" SPLIT ":strategy=2 --lua-desync=drop:strategy=3 --filter-l7=tls",
         "fake stun; multisplit 1", 2},
        {"a conf value is one", "A=\"--lua-desync=fake:blob=stun:tcp_md5" SPLIT "\n--lua-desync=fake:blob=stun1:tcp_md5 --lua-desync=multisplit:pos=2\"",
         "fake stun; multisplit 1; fake stun1; multisplit 2", 1},
        {"new divides, lines do not", "--lua-desync=fake:blob=stun:tcp_md5" SPLIT "\n--lua-desync=fake:blob=stun1:tcp_md5 --lua-desync=multisplit:pos=2\n--new\n--lua-desync=multisplit:pos=9",
         "fake stun; multisplit 1; fake stun1; multisplit 2", 2},
        {"a rotation is one", "--lua-desync=fake:blob=stun:tcp_md5 --lua-desync=circular\n--lua-desync=fake:blob=stun1:tcp_md5:strategy=1 --lua-desync=multisplit:pos=2:strategy=1",
         "fake stun; fake stun1; multisplit 2", 1},
        {"a filter ahead of a wrapped one", "--filter-tcp=443 --filter-l7=tls --payload=tls_client_hello --lua-desync=fake:blob=stun:tcp_md5" SPLIT
         "\n--lua-desync=fake:blob=stun1:tcp_md5 --lua-desync=multisplit:pos=2", "fake stun; multisplit 1; fake stun1; multisplit 2", 1},
        {"a filter on the last line alone", "--lua-desync=fake:blob=stun:tcp_md5" SPLIT "\n--payload=tls_client_hello --lua-desync=fake:blob=stun1:tcp_md5 --lua-desync=multisplit:pos=2",
         "fake stun; multisplit 1; fake stun1; multisplit 2", 1},
        {"a filter on two lines of three", "--filter-tcp=443 --lua-desync=multisplit:pos=1\n--filter-tcp=443 --lua-desync=multisplit:pos=2\n--lua-desync=drop:payload=http_req",
         "multisplit 1; multisplit 2", 1},
        {"one hundred filters compared", FILTERS_100(1) " --filter-tcp=443 --lua-desync=multisplit:pos=1\n" FILTERS_100(2) " --filter-tcp=443 --lua-desync=multisplit:pos=2",
         "multisplit 1", 2},
        {"lines in backticks", "`--lua-desync=fake:blob=stun:tcp_md5" SPLIT "`\n- `--lua-desync=fake:blob=stun1:tcp_md5" SPLIT "`", "fake stun; multisplit 1", 2},
        {"a block in backticks", "```sh\n--lua-desync=fake:blob=stun:tcp_md5\n" SPLIT "\n```", "fake stun; multisplit 1", 1},
        {"a stage in backticks", "use `--lua-desync=multisplit:pos=1`", "multisplit 1", 1},
        {"an apostrophe in a name", "A) don't use\n--lua-desync=fake:blob=stun:tcp_md5" SPLIT "\nB) \xd0\xb1'\xd1\x94\n--lua-desync=fake:blob=stun1:tcp_md5" SPLIT,
         "fake stun; multisplit 1", 2},
        {"names above lines with a filter", "1. first\n--filter-tcp=443 --lua-desync=multisplit:pos=1\n2. second\n--filter-tcp=443 --lua-desync=multisplit:pos=2", "multisplit 1", 2},
        {"a value on a line of its own", "--payload\ntls'_client_hello'" SPLIT "\n--payload\ntls'_client_hello'\n" SPLIT, "multisplit 1; multisplit 1", 1},
        {"dashes in quotes", "\"-\"\"-\"payload=tls'_client_hello'\n" SPLIT, "multisplit 1", 1},
        {"a conf value opened at a line's end", "it's\nA='\n--lua-desync=multisplit:pos=1\n'", "multisplit 1", 1},
        {"a quote opened under a name", "it's\n'--lua-desync=fake:blob=stun:tcp_md5\n--lua-desync=multisplit:pos=1'", "fake stun; multisplit 1", 1},
        {"a line that goes on in a list", "--lua-desync=fake:blob=stun:tcp_md5 --lua-desync=fake:blob=stun1:tcp_md5 \\ \n--lua-desync=multisplit:pos=1 --lua-desync=multisplit:pos=2\n"
         "--lua-desync=fake:blob=stun:tcp_md5" SPLIT, "fake stun; fake stun1; multisplit 1; multisplit 2", 2},
    };
    for (size_t i = 0; i < sizeof row / sizeof *row; i++) {
        if (!holds(row[i].what, row[i].text, row[i].n)) continue;
        shape(row[i].what, &cand[0].u, row[i].first);
        check("a line of two stages: read again", 0, (long)same_after_a_cut(row[i].what, row[i].text));
    }
}

static void lines_past_65536_comparisons_are_one_text(void) {
    static char text[30000];
    size_t n = 0;
    for (int line = 0; line < 2; line++) {
        for (int i = 0; i < 400; i++) n += print(text + n, "--filter-tcp=%d ", 1000 * (line + 1) + i);
        n += print(text + n, "--filter-tcp=443 --lua-desync=multisplit:pos=%d\n", line + 1);
    }
    if (holds("lines_past_65536_comparisons_are_one_text", text, 1)) shape("lines_past_65536_comparisons_are_one_text", &cand[0].u, "multisplit 1; multisplit 2");
}

static void a_line_of_definitions_is_for_all_lines(void) {
    static const char lines[] = "--lua-desync=fake:blob=my:tcp_md5 --lua-desync=multisplit:pos=1\n--lua-desync=fake:blob=my:tcp_md5 --lua-desync=multisplit:pos=2";
    char text[400];
    snprintf(text, sizeof text, "--blob=my:0x0102 '--lua-init=q=tls_mod(fake_default_tls,\"rnd\")'\n%s", lines);
    if (holds("definitions ahead of the lines", text, 2)) {
        shape("definitions ahead of the lines: 1", &cand[0].u, "fake 0x0102; multisplit 1");
        shape("definitions ahead of the lines: 2", &cand[1].u, "fake 0x0102; multisplit 2");
        check_str("definitions ahead of the lines: text", "--blob=my:0x0102\n--lua-desync=fake:blob=my:tcp_md5 --lua-desync=multisplit:pos=2", cand[1].text);
        check("definitions ahead of the lines: read again", 0, (long)same_after_a_cut("definitions ahead", text));
    }
    snprintf(text, sizeof text, "%s\n--blob=my:0x0102\n", lines);
    if (holds("definitions behind the lines", text, 2)) shape("definitions behind the lines", &cand[0].u, "fake 0x0102; multisplit 1");
    snprintf(text, sizeof text, "--blob=my:0x0102 --blob=my:0x03\n%s", lines);
    if (holds("a bad line of definitions", text, 2)) {
        state("a bad line of definitions", 0, DSY_CAND_REFUSED, "value", "--blob=my");
        state("a bad line of definitions", 1, DSY_CAND_REFUSED, "value", "--blob=my");
    }
}

static void a_definition_in_a_line_is_for_that_line(void) {
    static const char use[] = "--lua-desync=fake:blob=my:tcp_md5 --lua-desync=multisplit:pos=1";
    char text[600];
    snprintf(text, sizeof text, "--blob=my:0x0102 %s\n--blob=my:0x0102 %s --lua-desync=drop:payload=http_req\n--blob=my:0x0304 %s", use, use, use);
    if (holds("one name on each line", text, 3)) {
        shape("one name on each line: 1", &cand[0].u, "fake 0x0102; multisplit 1");
        state("one name on each line", 1, DSY_CAND_REFUSED, "same", "1");
        shape("one name on each line: 3", &cand[2].u, "fake 0x0304; multisplit 1");
        check("one name on each line: read again", 0, (long)same_after_a_cut("one name on each line", text));
    }
    snprintf(text, sizeof text, "%s\n--blob=my:0x0102 %s\n%s", use, use, use);
    if (holds("a name of another line", text, 3)) {
        state("a name of another line", 0, DSY_CAND_FILE, "file", "my");
        state("a name of another line", 1, DSY_CAND_OK, "", "");
        state("a name of another line", 2, DSY_CAND_FILE, "file", "my");
    }
    snprintf(text, sizeof text, "--blob=my:0x0102\n--blob=my:0x0304 --lua-init=@x.lua %s\n%s", use, use);
    if (holds("a name of all lines taken by one", text, 2)) {
        state("a name of all lines taken by one", 0, DSY_CAND_REFUSED, "value", "--blob=my");
        state("a name of all lines taken by one", 1, DSY_CAND_OK, "", "");
        check_str("a name of all lines taken by one: note", "", said(&cand[1].u));
    }
    snprintf(text, sizeof text, "\"--lua-init=q=tls_mod(my,'sni=a.com')\"\n%s\n--blob=my:0x0102 %s", use, use);
    if (holds("a name of one line in an init of all", text, 2)) {
        state("a name of one line in an init of all", 0, DSY_CAND_FILE, "file", "my");
        state("a name of one line in an init of all", 1, DSY_CAND_OK, "", "");
    }
}

static void a_name_made_by_a_stage_ends_with_its_strategy(void) {
    if (!holds("a_name_made_by_a_stage_ends_with_its_strategy",
               "'--lua-desync=luaexec:code=desync.q=tls_mod(fake_default_tls,\"rnd\",desync.reasm_data)' --lua-desync=fake:blob=q:tcp_md5 --lua-desync=multisplit:pos=1 "
               "--new --lua-desync=fake:blob=q:tcp_md5 --lua-desync=multisplit:pos=2", 2)) return;
    state("a_name_made_by_a_stage_ends_with_its_strategy", 0, DSY_CAND_OK, "", "");
    state("a_name_made_by_a_stage_ends_with_its_strategy", 1, DSY_CAND_FILE, "file", "q");
}

static void a_copy_of_the_hello_with_a_new_random_is_data(void) {
    static const struct { const char *stage, *arg; } row[] = {
        {"fake:blob=reasm_data:tls_mod=rnd", "blob=reasm_data"},
        {"fake:blob=reasm_data:tls_mod=rnd,dupsid", "blob=reasm_data"},
        {"fake:blob=reasm_data:tls_mod=rnd:ip_ttl=64", "ip_ttl=64"},
        {"fakedsplit:pos=20:pattern=q:ip_ttl=64", "ip_ttl=64"},
        {"tcpseg:pos=20,-1:seqovl=20:seqovl_pattern=q", "seqovl=20"},
    };
    struct dsy_user u;
    char text[300];
    for (size_t i = 0; i < sizeof row / sizeof *row; i++) {
        snprintf(text, sizeof text, "\"--lua-init=q=tls_mod(reasm_data,'rnd')\" --lua-desync=%s" SPLIT, row[i].stage);
        if (holds(row[i].stage, text, 1)) state(row[i].stage, 0, DSY_CAND_REFUSED, "breaks", row[i].arg);
    }
    u = parsed("a new random of badsum", "--lua-desync=fake:blob=reasm_data:tls_mod=rnd:badsum" SPLIT);
    check_str("a new random of badsum: note", "badsum", said(&u));
    u = parsed("a new random of low ttl", "--lua-desync=fake:blob=reasm_data:tls_mod=rnd:ip_ttl=4" SPLIT);
    check_str("a new random of low ttl: note", "ttl 4", said(&u));
    u = parsed("the hello itself", "--lua-desync=fake:blob=reasm_data" SPLIT);
    check_str("the hello itself: note", "", said(&u));
}

static void the_catalogue_line_by_line(void) {
    char *text = paste_named("nfqws2-strategies"), *line, *end;
    int text_wrong = 0, state_wrong = 0, ok = 0;
    if (!text) return;
    if (holds("the_catalogue_line_by_line", text, 105)) {
        line = text;
        for (size_t k = 0; k < 105; k++, line = end + 1) {
            struct dsy_user u;
            int r;
            end = strchr(line, '\n');
            *end = 0;
            r = parse(line, &u);
            text_wrong += strcmp(line, cand[k].text) != 0;
            ok += !r;
            state_wrong += r ? strcmp(u.code, cand[k].u.code) != 0 : cand[k].state != DSY_CAND_OK || u.ident != cand[k].u.ident;
        }
    }
    check("the_catalogue_line_by_line: each text is its line", 0, text_wrong);
    check("the_catalogue_line_by_line: each reads as its line alone", 0, state_wrong);
    check("the_catalogue_line_by_line: most of them play", 1, ok > 80);
    free(text);
}

static void more_sections_than_places(void) {
    static char text[DSY_PASTE_MAX + 1];
    struct dsy_cand many[1];
    size_t n;
    times(text, 2700, "--lua-desync=drop --new ");
    check("2700 sections", -1, split(text));
    check_str("2700 sections: arg", "128", cand[0].u.arg);
    times(text, 129, "--lua-desync=drop --new ");
    dsy_cand_free(cand, ncand);
    memset(cand, 0xa5, sizeof cand);
    check("a cap over 128", -1, dsy_user_split(text, cand, 200, &ncand));
    check_str("a cap over 128: arg", "128", cand[0].u.arg);
    check("no place at all", -1, dsy_user_split(text, many, 0, &n));
    check("no place at all: no row", 0, (long)n);
}

static void an_excerpt_keeps_what_its_stages_need(void) {
    if (holds("ranges in force", "--out-range=x --lua-desync=multisplit:pos=9 --out-range=a --in-range=x --lua-desync=multisplit:pos=1 --out-range=x --new --lua-desync=drop", 2))
        check_str("ranges in force", "--out-range=x --lua-desync=multisplit:pos=9 --out-range=a --in-range=x --lua-desync=multisplit:pos=1", cand[0].text);
    if (holds("both quotes in a conf value", "A=\"--lua-init=p=assert(tls_mod(fake_default_tls,'sni=a.com'),\\\"x\\\") --lua-desync=fake:blob=p:tcp_md5\" B='" SPLIT "'", 2)) {
        check_str("both quotes in a conf value", "\"--lua-init=p=assert(tls_mod(fake_default_tls,'sni=a.com'),\\\"x\\\")\" --lua-desync=fake:blob=p:tcp_md5", cand[0].text);
        check("both quotes in a conf value: read again", 0, (long)same_after_a_cut("both quotes", ""));
    }
    if (holds("one name of an init of two", "--blob=h:@x/tls_clienthello.bin '--lua-init=p=tls_mod(h,\"rnd\");r=tls_mod(fake_default_tls,\"rnd\")' --lua-desync=fake:blob=r:tcp_md5" SPLIT " --new --lua-desync=drop", 2))
        check_str("one name of an init of two", "--blob=h:@x/tls_clienthello.bin '--lua-init=p=tls_mod(h,\"rnd\");r=tls_mod(fake_default_tls,\"rnd\")' --lua-desync=fake:blob=r:tcp_md5" SPLIT,
                  cand[0].text);
    if (holds("the other name of it", "--blob=h:@x/tls_clienthello.bin '--lua-init=p=tls_mod(h,\"rnd\");r=tls_mod(fake_default_tls,\"rnd\")' --lua-desync=fake:blob=p:tcp_md5" SPLIT " --new --lua-desync=drop", 2))
        check_str("the other name of it", "--blob=h:@x/tls_clienthello.bin '--lua-init=p=tls_mod(h,\"rnd\");r=tls_mod(fake_default_tls,\"rnd\")' --lua-desync=fake:blob=p:tcp_md5" SPLIT,
                  cand[0].text);
    if (holds("a negative length", "--blob=b:0x0102 --lua-desync=multidisorder:pos=5:seqovl=-#b --new --lua-desync=drop", 2))
        check_str("a negative length", "--blob=b:0x0102 --lua-desync=multidisorder:pos=5:seqovl=-#b", cand[0].text);
    if (holds("a word of a code is no blob", "--blob=rnd:0x00 \"--lua-desync=luaexec:code=desync.q=tls_mod(fake_default_tls,'rnd',desync.reasm_data)\" --lua-desync=fake:blob=q:tcp_md5" SPLIT " --new --lua-desync=drop", 2))
        check_str("a word of a code is no blob", "\"--lua-desync=luaexec:code=desync.q=tls_mod(fake_default_tls,'rnd',desync.reasm_data)\" --lua-desync=fake:blob=q:tcp_md5" SPLIT, cand[0].text);
    if (holds("a gap beside another section", "--lua-desync=circular --lua-desync=multisplit:pos=1:strategy=1 --lua-desync=multisplit:pos=2 --lua-desync=multisplit:pos=3:strategy=3 --payload=all --new --lua-desync=drop", 2)) {
        state("a gap beside another section", 0, DSY_CAND_REFUSED, "gap", "2");
        check_str("a gap beside another section", "--lua-desync=circular --lua-desync=multisplit:pos=1:strategy=1 --lua-desync=multisplit:pos=2 --lua-desync=multisplit:pos=3:strategy=3 --payload=all",
                  cand[0].text);
    }
}

static void every_answer_a_stage_would_take_is_incoming(void) {
    static const char *const lists[] = {"all", "known", "unknown", "empty", "tls_server_hello", "http_reply", "stun,http_reply"};
    for (size_t i = 0; i < sizeof lists / sizeof *lists; i++) {
        char text[200];
        struct dsy_user u;
        snprintf(text, sizeof text, "--in-range=a --payload=%s --lua-desync=drop --in-range=x --payload=all" SPLIT, lists[i]);
        parse(text, &u);
        check_str(lists[i], "incoming", u.code);
    }
}

static void a_value_ends_what_two_dashes_began(void) {
    struct dsy_user u = parsed("a_value_ends_what_two_dashes_began", "A=\"--qnum=1 -- x\"\nB=\"--lua-desync=multisplit:pos=1\"");
    shape("a_value_ends_what_two_dashes_began", &u, "multisplit 1");
}

static void the_farthest_ttl_is_noted(void) {
    struct dsy_user u = parsed("two decoys of low ttl", "--lua-desync=fake:blob=stun:ip_ttl=3 --lua-desync=fake:blob=stun1:ip_ttl=5 --lua-desync=fake:blob=stun2:ip_ttl=9:tcp_md5" SPLIT);
    check_str("the_farthest_ttl_is_noted", "ttl 5", said(&u));
    u = parsed("one of badsum, one of low ttl", "--lua-desync=fake:blob=stun:badsum:ip_ttl=70 --lua-desync=fake:blob=stun1:ip_ttl=3" SPLIT);
    check_str("one of badsum, one of low ttl", "badsum; ttl 3", said(&u));
}

static void a_hello_takes_300_packets(void) {
    struct dsy_user u;
    check("a_hello_takes_300_packets: 2 parts 150 times", 0, parse("--lua-desync=multisplit:pos=1:repeats=150", &u));
    refused("a_hello_takes_300_packets: 151 times", "--lua-desync=multisplit:pos=1:repeats=151", "more than 300 packets");
}

static void a_warm_up_leaves_its_syn_data_behind(void) {
    static const char syn[] = "--lua-desync=syndata:blob=fake_default_tls", split[] = " --lua-desync=multisplit:pos=1",
                      warm[] = "--lua-desync=wssize:wsize=1:scale=1:warm ", decoy[] = " --lua-desync=fake:blob=fake_default_tls:badsum";
    char text[256];
    struct dsy_user u;
    snprintf(text, sizeof text, "%s%s", syn, split);
    u = parsed("syndata", text);
    check("a hello in the SYN may be answered", 1, dsy_decoy_may_arrive(&u.prof));
    snprintf(text, sizeof text, "%s%s%s", warm, syn, split);
    u = parsed("syndata of a warm-up", text);
    check("the warm-up threw it away", 0, dsy_decoy_may_arrive(&u.prof));
    snprintf(text, sizeof text, "%s%s%s", warm, syn, decoy);
    u = parsed("a decoy after a warm-up", text);
    check("a decoy of the second connection may be answered", 1, dsy_decoy_may_arrive(&u.prof));
}

int main(void) {
    new_gives_one_candidate_per_tls_section();
    circular_gives_one_per_number();
    learn_is_read_like_circular();
    unnumbered_before_circular_runs_in_all();
    numbers_without_a_rotation();
    gap_and_bad_numbers();
    one_strategy_keeps_its_bytes();
    every_excerpt_parses_to_the_same_ident();
    a_cut_strategy_keeps_its_protocol();
    excerpt_keeps_the_blob_lines_its_stages_use();
    a_backslash_at_a_token_end_joins_nothing();
    a_rotation_with_a_number_is_no_stage();
    a_shared_blob_past_300_definitions_keeps_its_ident();
    line_starting_with_hash_is_a_comment();
    conf_quotes_and_backslashes();
    crlf_nbsp_and_long_dash();
    an_open_quote_refuses_the_paste();
    nothing_to_split();
    quic_section_gives_a_quic_strategy();
    stages_alone_tell_their_protocol();
    unfooled_quic_fake_is_accepted();
    autottl_before_an_answer_is_a_note();
    udplen_min_max_and_negative();
    what_no_quic_hello_survives_is_refused();
    a_quic_decoy_takes_nothing_from_a_tls_hello();
    out_range_of_a_quic_stage();
    send_has_no_payload_of_its_own();
    a_refused_quic_section_says_why();
    a_refused_text_keeps_its_protocol();
    a_plan_over_the_store_names_the_store();
    quic_and_tls_strategies_never_are_the_same();
    ports_of_a_section();
    every_code_names_its_token();
    a_stage_that_never_sees_an_answer_is_no_incoming();
    handshake_words_are_read();
    one_stage_refuses_its_candidate_alone();
    a_bad_definition_refuses_every_candidate();
    equal_candidate_is_same();
    several_are_refused_as_one_strategy();
    candidate_129_is_an_error();
    paste_over_64k_is_an_error();
    split_under_a_failed_allocation();
    a_paste_that_takes_a_minute_is_refused();
    at_most_512_definitions();
    at_most_8192_words();
    at_most_32768_parameters_in_all_candidates();
    every_definition_read_is_counted();
    a_rotation_of_another_payload_is_not_the_tls_one();
    learn_without_a_tls_number_plays_everything();
    learn_drops_no_number_in_silence();
    a_number_ahead_of_the_rotation_runs_in_all();
    only_the_number_leaves_its_stage();
    a_taken_name_is_shown_with_its_first_owner();
    notes_stay_with_their_section();
    other_ways_to_set_a_variable();
    quic_behind_both_port_filters();
    an_apostrophe_in_a_comment_opens_nothing();
    a_quote_read_as_a_letter_is_quoted_in_the_candidate();
    every_state_keeps_to_16_kb();
    a_refused_text_is_cut_at_1_kb();
    a_line_of_two_stages_is_a_strategy();
    lines_past_65536_comparisons_are_one_text();
    a_line_of_definitions_is_for_all_lines();
    a_definition_in_a_line_is_for_that_line();
    a_name_made_by_a_stage_ends_with_its_strategy();
    a_copy_of_the_hello_with_a_new_random_is_data();
    the_catalogue_line_by_line();
    more_sections_than_places();
    an_excerpt_keeps_what_its_stages_need();
    every_answer_a_stage_would_take_is_incoming();
    a_value_ends_what_two_dashes_began();
    a_hello_takes_300_packets();
    the_farthest_ttl_is_noted();
    every_golden_row_is_sane();
    scan_rows_tell_the_files_they_ask_for();
    scan_files_reports_every_verdict();
    scan_rows_count_past_the_limit_and_name_the_long_text();
    canon_text_is_fixed();
    ident_is_fnv_over_joined_canon();
    parse_stage_is_exported();
    forum_paste_gives_a_quic_and_a_tls_candidate();
    plain_line_has_an_empty_note();
    quoting_crlf_and_continuations();
    quoted_lua_init_keeps_the_sni();
    same_struct_same_ident();
    hostlist_is_applied_to_every_name();
    the_protocol_filter_is_read();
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
    file_is_found_by_the_base_name_of_its_path();
    file_that_is_there_and_unfit_says_why();
    file_that_cannot_be_read_is_not_missing();
    file_without_memory_for_it_is_not_missing();
    name_alone_is_found_too();
    alias_lives_only_in_its_paste();
    ident_changes_with_one_byte_of_the_file();
    shipped_bytes_under_an_own_name_are_the_shipped_strategy();
    file_that_cannot_be_uploaded_is_not_asked_for();
    every_new_argument_is_in_the_identity();
    every_shape_argument_is_in_the_identity();
    one_quoted_line_is_split_at_options_only();
    options_are_read_the_way_getopt_reads_them();
    a_section_for_other_traffic_is_no_tls_strategy();
    words_nfqws2_does_not_know_stop_it();
    out_range_decides_whether_a_stage_runs();
    as_many_blobs_as_the_text_holds();
    a_blob_is_defined_once();
    only_stages_that_act_are_counted();
    a_refusal_counts_the_stages_as_written();
    what_no_test_held_is_refused_by_name();
    double_quotes_in_tls_mod();
    an_option_may_be_cut_short();
    stages_that_share_a_random_blob_are_not_two();
    a_comment_in_quotes_is_no_option();
    a_backslash_in_double_quotes();
    values_that_mean_something_else_are_refused();
    every_note_has_its_code();
    what_is_said_twice_is_counted_once();
    notes_that_matter_come_first();
    a_character_is_not_cut();
    bytes_that_are_no_character_are_not_told();
    one_blob_two_spellings_one_identity();
    a_decoy_kept_under_a_failed_allocation();
    a_length_under_a_failed_allocation_is_no_refusal();
    a_warm_up_leaves_its_syn_data_behind();
    names();
    scan_takes_the_first_32_valid();
    scan_keeps_a_file_equal_to_a_built_in();
    an_order_is_one_name_per_line_and_a_star();
    an_order_has_room_for_256_names_in_16384_bytes();
    an_order_is_read_from_the_strategies_directory();
    dsy_cand_free(cand, ncand);
    return unit_done("dsyusermatch");
}
