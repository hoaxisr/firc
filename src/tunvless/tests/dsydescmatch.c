#include <stdio.h>
#include <string.h>

#include "unit.h"
#include "dsy-files.h"
#include "../src/desync/dsyblob.h"
#include "../src/desync/dsydesc.h"
#include "../src/desync/dsyuser.h"

#define HELLO "--filter-tcp=443 --payload=tls_client_hello "
#define QHELLO "--filter-udp=443 --payload=quic_initial "
#define GOOGLE "--blob=tls_google:@/opt/etc/nfqws2/tls_clienthello_www_google_com.bin "

static struct dsy_part part[DSY_PARTS_MAX];

static const char *joined(int n) {
    static char out[DSY_PARTS_MAX * 120];
    size_t at = 0;
    out[0] = 0;
    for (int i = 0; i < n; i++)
        at += (size_t)snprintf(out + at, sizeof out - at, "%s%s(%s)", i ? " " : "", part[i].kind, part[i].arg);
    return out;
}

static const char *words(const char *text) {
    static struct dsy_user u;
    memset(part, 0xa5, sizeof part);
    if (dsy_user_parse(text, &u)) return u.why;
    return joined(dsy_describe(&u.prof, part, DSY_PARTS_MAX));
}

static void fake_names_the_site_it_shows(void) {
    check_str("the file's own name", "fake(www.google.com) split(2)",
              words(HELLO GOOGLE "--lua-desync=fake:blob=tls_google:tcp_md5 --lua-desync=multisplit:pos=2"));
    check_str("sni= wins over the file", "fake(vk.com)",
              words(HELLO GOOGLE "--lua-desync=fake:blob=tls_google:tls_mod=rnd,sni=vk.com,dupsid:tcp_md5"));
    check_str("sni= of a copy of the hello", "fake(vk.com)",
              words(HELLO "--lua-desync=fake:blob=reasm_data:tls_mod=sni=vk.com,padencap:tcp_md5"));
    check_str("sni= of an own lua blob", "fake(max.ru)",
              words(HELLO "--lua-init=x=tls_mod(fake_default_tls,'sni=max.ru') --lua-desync=fake:blob=x:tcp_md5"));
}

static void fake_without_a_hello_has_no_site(void) {
    check_str("zeros", "fake()", words(HELLO "--lua-desync=fake:blob=zero_256:tcp_md5"));
    check_str("bytes in hex", "fake()", words(HELLO "--lua-desync=fake:blob=0x1603:tcp_md5"));
    check_str("an http request", "fake()", words(HELLO "--lua-desync=fake:blob=fake_default_http:tcp_md5"));
    check_str("sni= does nothing to zeros", "fake()",
              words(HELLO "--lua-desync=fake:blob=zero_256:tls_mod=sni=vk.com:tcp_md5"));
}

static void mod_that_zapret2_does_not_apply_renames_nothing(void) {
    check_str("a hello shorter than its record", "fake(iana.org)",
              words(HELLO "--lua-desync=fake:blob=tls_clienthello_iana_org_bigsize:tls_mod=sni=vk.com:tcp_md5"));
}

static void fake_of_a_site_known_only_later_names_none(void) {
    check_str("a random name", "fake()", words(HELLO GOOGLE "--lua-desync=fake:blob=tls_google:tls_mod=rndsni:tcp_md5"));
    check_str("a copy of the client's hello", "fake()", words(HELLO "--lua-desync=fake:blob=reasm_data:tcp_md5"));
}

static void split_lists_positions(void) {
    check_str("split", "split(1,midsld)", words(HELLO "--lua-desync=multisplit:pos=1,midsld"));
    check_str("without pos= it is 2, as in zapret2", "split(2)", words(HELLO "--lua-desync=multisplit"));
    check_str("disorder", "disorder(host+1,-5)", words(HELLO "--lua-desync=multidisorder:pos=host+1,-5"));
    check_str("fakedsplit", "fakedsplit(midsld)", words(HELLO "--lua-desync=fakedsplit:pos=midsld:tcp_md5"));
    check_str("fakeddisorder", "fakeddisorder(sniext+1)", words(HELLO "--lua-desync=fakeddisorder:pos=sniext+1:tcp_md5"));
}

static void a_cut_of_a_plain_http_request_is_not_told(void) {
    check_str("alone it cuts nothing", "fake() split(1,midsld)",
              words(HELLO "--lua-desync=fake:blob=0x00000000:tcp_md5 --lua-desync=multisplit:pos=method+2 "
                          "--lua-desync=multisplit:pos=1,midsld"));
    check_str("with fakes too", "fakeddisorder(1)",
              words(HELLO "--lua-desync=fakedsplit:pos=method:tcp_md5 --lua-desync=fakeddisorder:pos=1:tcp_md5"));
    check_str("an overlap goes with its cut", "fake() split(2)",
              words(HELLO "--lua-desync=fake:blob=0x00000000:tcp_md5 --lua-desync=multisplit:pos=method+2:seqovl=5 "
                          "--lua-desync=multisplit:pos=2"));
    check_str("the other cuts stay", "disorder(1,midsld)", words(HELLO "--lua-desync=multidisorder:pos=1,method+2,midsld"));
}

static void seqovl_adds_an_overlap_part(void) {
    check_str("a number", "split(10) overlap(5)", words(HELLO "--lua-desync=multisplit:pos=10:seqovl=5"));
    check_str("a marker", "disorder(midsld) overlap(midsld-1)",
              words(HELLO "--lua-desync=multidisorder:pos=midsld:seqovl=midsld-1"));
    check_str("the length of a file", "split(10) overlap(64)", words(HELLO "--lua-desync=multisplit:pos=10:seqovl=#zero64"));
    check_str("with fakes", "fakedsplit(10) overlap(3)", words(HELLO "--lua-desync=fakedsplit:pos=10:seqovl=3:tcp_md5"));
    check_str("0 is none", "split(10)", words(HELLO "--lua-desync=multisplit:pos=10:seqovl=0"));
}

static void overlap_that_reaches_the_cut_is_not_claimed(void) {
    check_str("before the cut", "disorder(5) overlap(4)", words(HELLO "--lua-desync=multidisorder:pos=5:seqovl=4"));
    check_str("at the cut", "disorder(5)", words(HELLO "--lua-desync=multidisorder:pos=5:seqovl=5"));
    check_str("behind it", "disorder(2)", words(HELLO "--lua-desync=multidisorder:pos=2:seqovl=5"));
    check_str("the first cut counts", "disorder(midsld,1)", words(HELLO "--lua-desync=multidisorder:pos=midsld,1:seqovl=5"));
    check_str("one cut with fakes", "fakeddisorder(2)", words(HELLO "--lua-desync=fakeddisorder:pos=2:seqovl=7:tcp_md5"));
    check_str("before that cut", "fakeddisorder(8) overlap(7)",
              words(HELLO "--lua-desync=fakeddisorder:pos=8:seqovl=7:tcp_md5"));
    check_str("a split overlaps with any length", "split(2) overlap(5)", words(HELLO "--lua-desync=multisplit:pos=2:seqovl=5"));
    check_str("a decoy without a name has no marker", "fake() disorder(5)",
              words(HELLO "--lua-desync=multidisorder:blob=zero_256:pos=5:seqovl=host-200:nodrop:tcp_md5"));
    check_str("a number is a place in any decoy", "fake() disorder(5) overlap(4)",
              words(HELLO "--lua-desync=multidisorder:blob=zero_256:pos=5:seqovl=4:nodrop:tcp_md5"));
    check_str("a cut only a longer hello has", "disorder(5000) overlap(4)",
              words(HELLO "--lua-desync=multidisorder:pos=5000:seqovl=4"));
}

static void hostfake_names_the_fake_site(void) {
    check_str("host=", "hostfake(google.com)", words(HELLO "--lua-desync=hostfakesplit:host=google.com:tcp_md5"));
    check_str("without host= it is random", "hostfake()", words(HELLO "--lua-desync=hostfakesplit:tcp_md5"));
    check_str("only what a host name can show", "hostfake(a\?\?.io)",
              words(HELLO "--lua-desync=hostfakesplit:host=a\xd1\x8f.io:tcp_md5"));
}

static void split_of_a_decoy_says_there_is_a_decoy(void) {
    check_str("a split decoy", "fake(www.google.com) split(2) split(1,midsld)",
              words(HELLO GOOGLE "--lua-desync=multisplit:blob=tls_google:pos=2:nodrop:tcp_md5 "
                                 "--lua-desync=multisplit:pos=1,midsld"));
    check_str("the hello itself as a blob is no decoy", "split(2)",
              words(HELLO "--lua-desync=multisplit:blob=reasm_data:pos=2"));
    check_str("a copy with another name is one", "fake(vk.com) split(2)",
              words(HELLO "--lua-init=x=tls_mod(reasm_data,'sni=vk.com') --lua-desync=multisplit:blob=x:pos=2:nodrop:tcp_md5"));
    check_str("a copy with another key is one", "fake() split(2)",
              words(HELLO "--lua-init=x=tls_mod(reasm_data,'rnd') --lua-desync=multisplit:blob=x:pos=2:nodrop:tcp_md5"));
}

static void stage_with_every_fake_off_is_a_plain_cut(void) {
    check_str("fakedsplit", "split(5)",
              words(HELLO "--lua-desync=fakedsplit:pos=5:tcp_md5:nofake1:nofake2:nofake3:nofake4"));
    check_str("fakeddisorder", "disorder(5)",
              words(HELLO "--lua-desync=fakeddisorder:pos=5:tcp_md5:nofake1:nofake2:nofake3:nofake4"));
    check_str("one fake left", "fakedsplit(5)", words(HELLO "--lua-desync=fakedsplit:pos=5:tcp_md5:nofake1:nofake2:nofake3"));
    check_str("hostfakesplit", "split(host,endhost)", words(HELLO "--lua-desync=hostfakesplit:tcp_md5:nofake1:nofake2"));
    check_str("hostfakesplit with a cut in the name", "split(host,midsld,endhost)",
              words(HELLO "--lua-desync=hostfakesplit:midhost=midsld:tcp_md5:nofake1:nofake2"));
    check_str("a cut outside the name is not made", "split(host,endhost)",
              words(HELLO "--lua-desync=hostfakesplit:midhost=endhost:tcp_md5:nofake1:nofake2"));
    check_str("hostfakesplit that changes the order", "raw(hostfakesplit)",
              words(HELLO "--lua-desync=hostfakesplit:disorder_after:midhost=midsld:tcp_md5:nofake1:nofake2"));
    check_str("an order that stays", "split(host,endhost)",
              words(HELLO "--lua-desync=hostfakesplit:disorder_after=endhost:tcp_md5:nofake1:nofake2"));
    check_str("one fake name left", "hostfake(a.io)", words(HELLO "--lua-desync=hostfakesplit:host=a.io:tcp_md5:nofake1"));
}

static void stage_without_a_word_is_raw(void) {
    check_str("tcpseg and drop", "raw(tcpseg) overlap(1) raw(drop)",
              words(HELLO "--lua-desync=tcpseg:pos=0,-1:seqovl=1 --lua-desync=drop"));
}

static void handshake_tricks_have_words(void) {
    check_str("data in the SYN, whatever it is", "syndata() disorder(1)",
              words("--lua-desync=syndata:blob=fake_default_tls --lua-desync=multidisorder:pos=1"));
    check_str("a second SYN", "split(1) syncopy()",
              words("--lua-desync=multisplit:pos=1 --payload=empty '--out-range=<s1' --lua-desync=send:tcp_md5"
                    " --payload=all --out-range=a"));
    check_str("the hidden ACK", "split(1) ackhide()",
              words("--lua-desync=multisplit:pos=1 --payload=empty '--out-range=s1<d1' --lua-desync=pktmod:ip_ttl=1"));
    check_str("the small window", "window()", words("--lua-desync=wssize:wsize=1:scale=6"));
    check_str("the warm-up", "warm()", words("--lua-desync=wssize:wsize=1:scale=1:warm"));
    check_str("the urgent byte", "urgent()", words("--lua-desync=oob"));
}

static void parts_follow_stage_order(void) {
    check_str("one after another", "fake(www.google.com) hostfake(ya.ru) disorder(2) overlap(1)",
              words(HELLO GOOGLE "--lua-desync=fake:blob=tls_google:tcp_md5 "
                                 "--lua-desync=hostfakesplit:host=ya.ru:tcp_md5:nodrop "
                                 "--lua-desync=multidisorder:pos=2:seqovl=1"));
}

static void every_golden_and_silver_row_has_a_part_other_than_raw(void) {
    struct dsy_profile g;
    int silent = 0;
    for (int k = 1; k <= DSY_BUILTIN_N; k++) {
        int n = dsy_golden(k, &g) ? 0 : dsy_describe(&g, part, DSY_PARTS_MAX), worded = 0;
        for (int i = 0; i < n; i++) worded |= strcmp(part[i].kind, "raw") != 0;
        silent += !worded;
    }
    check("rows without words", 0, silent);
    dsy_golden(33, &g);
    check_str("golden:33", "fake(google.com) split(1,midsld)", joined(dsy_describe(&g, part, DSY_PARTS_MAX)));
    dsy_golden(63, &g);
    check_str("silver:18", "warm() disorder(1,midsld)", joined(dsy_describe(&g, part, DSY_PARTS_MAX)));
    dsy_golden(47, &g);
    check_str("silver:2", "fake(dl.google.com) split(2) split(1,midsld)", joined(dsy_describe(&g, part, DSY_PARTS_MAX)));
}

static void every_quic_row_says_what_it_does(void) {
    static const char *const want[DSY_QROWS] = {
        "noise(1,1)",
        "noise(2,2)",
        "noise(3,3)",
        "noise(4,4)",
        "noise(6,1)",
        "noise(1,1) reaches()",
        "noise(2,1) reaches()",
        "fake(www.google.com)",
        "fake(www.google.com) times(2)",
        "fake(www.google.com) times(4)",
        "pad(64)",
        "pad(256)",
        "split(sni+1)",
        "split(midsld)",
        "split(sni+1,endhost-1)",
        "reverse()",
        "hostlast()",
        "split(sni+1) reverse()",
        "split(midsld) hostlast()",
        "noise(2,2) split(sni+1)",
        "noise(2,2) pad(256)",
        "noise(4,4) split(midsld)",
        "fake(www.google.com) times(2) split(sni+1)",
        "fake(www.google.com) times(2) reverse()",
    };
    for (int k = 1; k <= DSY_QROWS; k++) {
        struct dsy_qprofile q;
        char id[16];
        snprintf(id, sizeof id, "quic:%d", k);
        memset(part, 0xa5, sizeof part);
        check_str(id, want[k - 1], dsy_qgolden(k, &q) ? "no row" : joined(dsy_qdescribe(&q, part, DSY_PARTS_MAX)));
    }
}

static void user_quic_strategy_says_what_it_does(void) {
    check_str("junk several times and a longer packet", "fake() times(6) pad(8)",
              words(QHELLO "--lua-desync=fake:blob=stun:repeats=6 --lua-desync=udplen:increment=8"));
    check_str("a packet cut shorter", "raw(send) pad(-3)",
              words(QHELLO "--lua-desync=send --lua-desync=udplen:increment=-3"));
    check_str("the drop after the fragments is not told", "frag(88)",
              words(QHELLO "--lua-desync=send:ipfrag:ipfrag_pos_udp=88 --lua-desync=drop"));
    check_str("fragments cut at 8 unless told, the last one first", "fragback(8)",
              words(QHELLO "--lua-desync=send:ipfrag:ipfrag_disorder --lua-desync=drop"));
    check_str("a whole copy sent twice", "raw(send) times(2)", words(QHELLO "--lua-desync=send:repeats=2"));
}

static void longest_position_list_is_whole(void) {
    static const char list[] = "sniext+10000,sniext+10001,sniext+10002,sniext+10003,sniext+10004,sniext+10005,sniext+10006,host";
    char text[256], want[128];
    snprintf(text, sizeof text, HELLO "--lua-desync=multisplit:pos=%s", list);
    snprintf(want, sizeof want, "split(%s)", list);
    check("as long as a stage can hold", 95, (long)strlen(list));
    check_str("95 characters", want, words(text));
}

static void no_more_parts_than_asked_for(void) {
    struct dsy_user u;
    check("parse", 0, dsy_user_parse(HELLO GOOGLE "--lua-desync=fake:blob=tls_google:tcp_md5 --lua-desync=multisplit:pos=2", &u));
    memset(part, 0xa5, sizeof part);
    check("room for one", 1, dsy_describe(&u.prof, part, 1));
    check_str("the first", "fake", part[0].kind);
    check("nothing after it", 0xa5, (uint8_t)part[1].kind[0]);
}

static void eight_stages_of_three_parts_fit(void) {
    struct dsy_profile p = {.nstages = DSY_STAGES};
    for (int i = 0; i < DSY_STAGES; i++)
        p.stage[i] = (struct dsy_stage){.kind = DSY_MULTISPLIT, .blob = "zero64", .pos = "2", .seqovl = "1"};
    check("24 parts", 24, dsy_describe(&p, part, DSY_PARTS_MAX));
}

static size_t hello_of(uint8_t *b, const char *name, size_t n) {
    size_t ext = 9 + n, body = 43 + ext;
    memset(b, 0, 9 + body);
    memcpy(b, "\x16\x03\x01", 3);
    b[3] = (uint8_t)((4 + body) >> 8);
    b[4] = (uint8_t)(4 + body);
    b[5] = 1;
    b[7] = (uint8_t)(body >> 8);
    b[8] = (uint8_t)body;
    b[9] = b[10] = 3;
    b[45] = 2;
    b[48] = 1;
    b[50] = (uint8_t)(ext >> 8);
    b[51] = (uint8_t)ext;
    b[54] = (uint8_t)((5 + n) >> 8);
    b[55] = (uint8_t)(5 + n);
    b[56] = (uint8_t)((3 + n) >> 8);
    b[57] = (uint8_t)(3 + n);
    b[59] = (uint8_t)(n >> 8);
    b[60] = (uint8_t)n;
    memcpy(b + 61, name, n);
    return 61 + n;
}

static void site_of_an_uploaded_hello(void) {
    char dir[32], name[201], want[120];
    uint8_t b[400];
    files_make(dir);
    memset(name, 'a', 200);
    files_put(dir, "short.bin", b, hello_of(b, "my.example", 10));
    files_put(dir, "long.bin", b, hello_of(b, name, 200));
    files_put(dir, "odd.bin", b, hello_of(b, "a\0<\xff\n.io", 8));
    dsy_files_from(dir);
    check_str("its name", "fake(my.example)", words(HELLO "--blob=x:@short.bin --lua-desync=fake:blob=x:tcp_md5"));
    check_str("sni= in it", "fake(vk.com)", words(HELLO "--blob=x:@short.bin --lua-desync=fake:blob=x:tls_mod=sni=vk.com:tcp_md5"));
    snprintf(want, sizeof want, "fake(%.95s)", name);
    check_str("200 letters are cut to 95", want, words(HELLO "--blob=x:@long.bin --lua-desync=fake:blob=x:tcp_md5"));
    check_str("bytes that are no text", "fake(a?<??.io)", words(HELLO "--blob=x:@odd.bin --lua-desync=fake:blob=x:tcp_md5"));
    files_drop(dir);
    dsy_files_from(NULL);
}

static void mods_that_do_not_apply_leave_the_old_name(void) {
    char dir[32];
    uint8_t b[400];
    size_t n = hello_of(b, "my.example", 10);
    files_make(dir);
    memcpy(b + n, "\x00\x15\x00\x00\x00\x17\x00\x00", 8);
    b[4] = (uint8_t)(b[4] + 8);
    b[8] = (uint8_t)(b[8] + 8);
    b[51] = (uint8_t)(b[51] + 8);
    files_put(dir, "own.bin", b, n + 8);
    dsy_files_from(dir);
    check_str("padencap with the padding in the middle", "fake(my.example)",
              words(HELLO "--blob=x:@own.bin --lua-desync=fake:blob=x:tls_mod=sni=vk.com,padencap:tcp_md5"));
    check_str("the same file without padencap", "fake(vk.com)",
              words(HELLO "--blob=x:@own.bin --lua-desync=fake:blob=x:tls_mod=sni=vk.com:tcp_md5"));
    files_drop(dir);
    dsy_files_from(NULL);
}

int main(void) {
    fake_names_the_site_it_shows();
    fake_without_a_hello_has_no_site();
    mod_that_zapret2_does_not_apply_renames_nothing();
    fake_of_a_site_known_only_later_names_none();
    split_lists_positions();
    a_cut_of_a_plain_http_request_is_not_told();
    seqovl_adds_an_overlap_part();
    overlap_that_reaches_the_cut_is_not_claimed();
    hostfake_names_the_fake_site();
    split_of_a_decoy_says_there_is_a_decoy();
    stage_with_every_fake_off_is_a_plain_cut();
    stage_without_a_word_is_raw();
    handshake_tricks_have_words();
    parts_follow_stage_order();
    every_golden_and_silver_row_has_a_part_other_than_raw();
    every_quic_row_says_what_it_does();
    user_quic_strategy_says_what_it_does();
    longest_position_list_is_whole();
    no_more_parts_than_asked_for();
    eight_stages_of_three_parts_fit();
    site_of_an_uploaded_hello();
    mods_that_do_not_apply_leave_the_old_name();
    return unit_done("dsydescmatch");
}
