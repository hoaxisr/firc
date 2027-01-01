#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ckcode.h"
#include "transport.h"
#include "vless.h"
#include "reality.h"
#include "ech.h"
#include "certverify.h"
#include "xconn.h"
#include "hy2node.h"
#include "unit.h"


static int g_h1, g_h2, g_vc;

int __wrap_tr_h1_last_status(void) { return g_h1; }
int __wrap_h2_last_status(void) { return g_h2; }
int __wrap_tls13_verify_code(void) { return g_vc; }

static const char *const NAMES[] = {
    "other", "dns", "tcp_refused", "tcp_unreachable", "tcp_timeout", "tls_timeout", "tls_closed", "cert_chain",
    "cert_pin", "decoy", "upgrade_status", "upgrade_timeout", "upgrade", "h2_refused", "h2_status", "venc_keys",
    "vless_no_data", "hy2_no_answer", "hy2_auth", "hy2_auth_timeout", "quic_closed", "tt_auth",
    "tt_connect_timeout", "target_unreachable", "target_no_data", "check_url", "check_url_not_http",
    "check_url_no_tls", "closed", "bad_link", "unproven", "tls", "h2", "finalmask", "venc", "quic", "local",
    "bw_status", "bw_limited", "bw_no_answer", "bw_incomplete", "bw_failed", "bw_tls", "service",
};

static struct vless_node g_reality, g_tls;

static void row(const char *what, int rc, const struct vless_node *n, const char *code, const char *arg) {
    struct ck k;
    memset(&k, 0x5a, sizeof k);
    transport_ck(rc, n, &k);
    char w[128];
    snprintf(w, sizeof w, "%s: code", what);
    check_str(w, code, ck_name(k.code));
    snprintf(w, sizeof w, "%s: arg", what);
    check_str(w, arg, k.arg);
}

static void names_follow_the_table(void) {
    check("44 names", 44, (long)(sizeof NAMES / sizeof NAMES[0]));
    check("CK_N is 44", 44, CK_N);
    for (int i = 0; i < CK_N; i++) {
        char w[64];
        snprintf(w, sizeof w, "name %d", i);
        check_str(w, NAMES[i], ck_name(i));
    }
    check_str("an unknown code is other", "other", ck_name(99));
    check_str("the count itself is other", "other", ck_name(CK_N));
    check_str("a negative code is other", "other", ck_name(-1));
}

static void transport_codes_follow_the_table(void) {
    row("TR_EDNS", TR_EDNS, NULL, "dns", "");
    row("TR_ESOCK", TR_ESOCK, NULL, "local", "");
    row("TR_ECONNECT", TR_ECONNECT, NULL, "other", "");
    row("TR_ECONNTIMEOUT", TR_ECONNTIMEOUT, NULL, "tcp_timeout", "");
    row("TR_ECONNREFUSED", TR_ECONNREFUSED, NULL, "tcp_refused", "");
    row("TR_EUNREACH", TR_EUNREACH, NULL, "tcp_unreachable", "");
    row("TR_ENONODE", TR_ENONODE, NULL, "other", "");
    row("TR_EIO", TR_EIO, NULL, "other", "");
    row("TR_EMASK", TR_EMASK, NULL, "finalmask", "");
    row("TR_ECLOSED", TR_ECLOSED, NULL, "closed", "");
    row("TR_EPINFULL", TR_EPINFULL, NULL, "local", "");
    row("TR_ENOH2", TR_ENOH2, NULL, "h2_refused", "");
    row("TR_EGRPC", TR_EGRPC, NULL, "h2", "");
    row("TR_ENOH1", TR_ENOH1, NULL, "tls", "");
    g_h1 = 404;
    row("TR_EUPSTATUS 404", TR_EUPSTATUS, NULL, "upgrade_status", "404");
    g_h1 = 0;
    row("TR_EUPSTATUS without a status", TR_EUPSTATUS, NULL, "upgrade_status", "");
    row("TR_ENOUPGRADE", TR_ENOUPGRADE, NULL, "upgrade", "");
    row("TR_EWSACCEPT", TR_EWSACCEPT, NULL, "upgrade", "");
    row("TR_EUPTIMEOUT", TR_EUPTIMEOUT, NULL, "upgrade_timeout", "");
    row("TR_EUPTOOBIG", TR_EUPTOOBIG, NULL, "upgrade", "");
    row("TR_EWSFRAME", TR_EWSFRAME, NULL, "upgrade", "");
    row("TR_EWSCLOSE", TR_EWSCLOSE, NULL, "closed", "");
    row("TR_EVENC", TR_EVENC, NULL, "venc", "");
    row("TR_EVENCAUTH", TR_EVENCAUTH, NULL, "venc_keys", "");
    row("TR_EVENC0RTT", TR_EVENC0RTT, NULL, "venc", "");
    row("H2_EIO", H2_EIO, NULL, "h2", "");
    row("H2_EPROTO", H2_EPROTO, NULL, "h2", "");
    g_h2 = 404;
    row("H2_EGRPCST", H2_EGRPCST, NULL, "h2", "");
    row("H2_ESTATUS 404", H2_ESTATUS, NULL, "h2_status", "404");
    g_h2 = 0;
    row("H2_ESTATUS without a status", H2_ESTATUS, NULL, "h2_status", "");
    g_h2 = -1;
    row("H2_ESTATUS with status -1", H2_ESTATUS, NULL, "h2_status", "");
    g_h2 = 0;
    row("H2_ERESET", H2_ERESET, NULL, "h2", "");
    row("H2_ETOOBIG", H2_ETOOBIG, NULL, "h2", "");
    row("H2_EWINDOW", H2_EWINDOW, NULL, "h2", "");
    row("H2_EFULL", H2_EFULL, NULL, "h2", "");
    row("H2_EFLOW", H2_EFLOW, NULL, "h2", "");
    row("HY2_ENOADDR is H2_EFULL here", HY2_ENOADDR, NULL, "h2", "");
    row("XC_EPING", XC_EPING, NULL, "h2", "");
    row("XC_EGOAWAY", XC_EGOAWAY, NULL, "h2", "");
    row("XC_EREFUSED", XC_EREFUSED, NULL, "h2", "");
    row("REALITY_EBADKEY", REALITY_EBADKEY, NULL, "bad_link", "pbk/sid");
    row("REALITY_ECRYPTO", REALITY_ECRYPTO, NULL, "local", "");
    row("REALITY_ETOOBIG", REALITY_ETOOBIG, NULL, "local", "");
    row("TLS13_EAUTH", TLS13_EAUTH, NULL, "tls", "");
    row("TLS13_EFINISHED", TLS13_EFINISHED, NULL, "tls", "");
    row("TLS13_ENOKEYSHARE", TLS13_ENOKEYSHARE, NULL, "tls", "");
    row("TLS13_EBADSUITE", TLS13_EBADSUITE, NULL, "tls", "");
    row("TLS13_EBADREC", TLS13_EBADREC, NULL, "tls", "");
    row("TLS13_EGROUP", TLS13_EGROUP, NULL, "tls", "");
    row("TLS13_EHRR", TLS13_EHRR, NULL, "tls", "");
    row("TLS13_EALERT", TLS13_EALERT, NULL, "tls", "");
    row("TLS13_ETOOBIG", TLS13_ETOOBIG, NULL, "tls", "");
    row("TLS13_ECRYPTO", TLS13_ECRYPTO, NULL, "tls", "");
    row("TLS13_ESTATE", TLS13_ESTATE, NULL, "tls", "");
    row("TLS13_EECH", TLS13_EECH, NULL, "bad_link", "ech");
    row("ECH_EPARSE", ECH_EPARSE, NULL, "bad_link", "ech");
    row("ECH_ENOCONFIG", ECH_ENOCONFIG, NULL, "bad_link", "ech");
    row("ECH_ECRYPTO", ECH_ECRYPTO, NULL, "local", "");
    row("ECH_ETOOBIG", ECH_ETOOBIG, NULL, "local", "");
    row("TLS13_ECLOSED", TLS13_ECLOSED, NULL, "tls_closed", "");
    row("TLS13_EIO", TLS13_EIO, NULL, "tls_closed", "");
    row("TLS13_ETIMEOUT", TLS13_ETIMEOUT, NULL, "tls_timeout", "");
    row("unknown rc", -999, NULL, "other", "");
    row("rc 0", 0, NULL, "other", "");
}

static void cert_codes_follow_the_verify_reason(void) {
    g_vc = CERTV_ENOTREALITY;
    row("ECERT not reality on a reality node", TLS13_ECERT, &g_reality, "decoy", "");
    row("ECERT not reality on a tls node", TLS13_ECERT, &g_tls, "other", "");
    row("ECERT not reality without a node", TLS13_ECERT, NULL, "other", "");
    g_vc = CERTV_ECHAIN;
    row("ECERT chain", TLS13_ECERT, &g_tls, "cert_chain", "");
    g_vc = CERTV_EPIN;
    row("ECERT pin", TLS13_ECERT, &g_tls, "cert_pin", "");
    g_vc = CERTV_EPQ;
    row("ECERT pq", TLS13_ECERT, &g_reality, "cert_pin", "");
    g_vc = CERTV_ENOROOTS;
    row("ECERT no roots", TLS13_ECERT, &g_tls, "local", "");
    g_vc = CERTV_ELINKCA;
    row("ECERT link ca", TLS13_ECERT, &g_tls, "bad_link", "ca");
    g_vc = CERTV_ESIG;
    row("ECERT signature", TLS13_ECERT, &g_tls, "tls", "");
    g_vc = CERTV_EPARSE;
    row("ECERT parse", TLS13_ECERT, &g_tls, "tls", "");
    g_vc = 0;
    row("ECERT without a verify code", TLS13_ECERT, &g_reality, "tls", "");
}

static void the_slot_keeps_the_last_set(void) {
    struct ck k;
    ck_clear();
    ck_get(&k);
    check_str("cleared slot: other", "other", ck_name(k.code));
    check_str("cleared slot: no arg", "", k.arg);
    ck_set(CK_TLS_TIMEOUT, NULL);
    ck_set(CK_CHECK_URL, "403");
    ck_get(&k);
    check_str("last set wins: code", "check_url", ck_name(k.code));
    check_str("last set wins: arg", "403", k.arg);
    ck_set(CK_TCP_REFUSED, NULL);
    ck_get(&k);
    check_str("a set without arg drops the old arg", "", k.arg);
    char ya[71];
    for (int i = 0; i < 35; i++) memcpy(ya + 2 * i, "\xd1\x8f", 2);
    ya[70] = 0;
    ck_set(CK_QUIC_CLOSED, ya);
    ck_get(&k);
    check("70 bytes of ya cut to 62", 62, (long)strlen(k.arg));
    check_mem("the cut keeps whole letters", ya, k.arg, 62);
    char a63[64];
    memset(a63, 'a', 63);
    a63[63] = 0;
    ck_set(CK_BAD_LINK, a63);
    ck_get(&k);
    check("63 ascii bytes kept", 63, (long)strlen(k.arg));
    char a66[67];
    memset(a66, 'b', 66);
    a66[66] = 0;
    ck_set(CK_BAD_LINK, a66);
    ck_get(&k);
    check("66 ascii bytes cut to 63", 63, (long)strlen(k.arg));
    ck_fill_int(&k, CK_HY2_AUTH, 404);
    check_str("an int arg", "404", k.arg);
    ck_fill_int(&k, CK_H2_STATUS, 0);
    check_str("an int arg of 0 is none", "", k.arg);
}

static int op_tls_timeout(const void *node, int timeout_s, char *why, size_t n, int *hs, int *ttfb) {
    (void)node; (void)timeout_s; (void)hs; (void)ttfb;
    snprintf(why, n, "node did not answer the ClientHello (timeout)");
    ck_set(CK_TLS_TIMEOUT, NULL);
    return TLS13_ETIMEOUT;
}

static int op_silent_fail(const void *node, int timeout_s, char *why, size_t n, int *hs, int *ttfb) {
    (void)node; (void)timeout_s; (void)hs; (void)ttfb;
    snprintf(why, n, "something");
    return TR_EIO;
}

static int op_pass_after_code(const void *node, int timeout_s, char *why, size_t n, int *hs, int *ttfb) {
    (void)node; (void)timeout_s;
    ck_set(CK_CHECK_URL, "200");
    snprintf(why, n, "u failed (x), 1.1.1.1 answered");
    *hs = 12;
    *ttfb = 34;
    return 0;
}

static void the_wrapper_clears_and_reads(void) {
    char why[128];
    int hs = -1, ttfb = -1;
    struct ck k;
    memset(&k, 0x5a, sizeof k);
    int rc = ck_probe(op_tls_timeout, NULL, 1, why, sizeof why, &hs, &ttfb, &k);
    check("tls timeout: rc passes through", TLS13_ETIMEOUT, rc);
    check_str("tls timeout: code", "tls_timeout", ck_name(k.code));
    check_str("tls timeout: no arg", "", k.arg);
    rc = ck_probe(op_silent_fail, NULL, 1, why, sizeof why, &hs, &ttfb, &k);
    check("silent fail: rc", TR_EIO, rc);
    check_str("silent fail after tls timeout: other", "other", ck_name(k.code));
    ck_fill(&k, CK_DNS, "x");
    rc = ck_probe(op_pass_after_code, NULL, 1, why, sizeof why, &hs, &ttfb, &k);
    check("pass: rc 0", 0, rc);
    check("pass: empty code", CK_OTHER, k.code);
    check_str("pass: empty arg", "", k.arg);
    check("pass: hs through", 12, hs);
    check("pass: ttfb through", 34, ttfb);
    check_str("pass: why through", "u failed (x), 1.1.1.1 answered", why);
}

static void an_arg_is_valid_utf8(void) {
    struct ck k;
    ck_fill(&k, CK_QUIC_CLOSED, "a\xff" "b\x80" "c");
    check_str("a stray byte and a lone continuation become ?", "a?b?c", k.arg);
    ck_fill(&k, CK_QUIC_CLOSED, "x\xd1");
    check_str("a sequence cut short becomes ?", "x?", k.arg);
    ck_fill(&k, CK_QUIC_CLOSED, "\xd1" "a");
    check_str("a lead without its continuation becomes ?", "?a", k.arg);
    ck_fill(&k, CK_QUIC_CLOSED, "\xd1\x8f\xe2\x82\xac\xf0\x9f\x98\x80");
    check_str("valid two, three and four byte letters kept", "\xd1\x8f\xe2\x82\xac\xf0\x9f\x98\x80", k.arg);
    ck_fill(&k, CK_QUIC_CLOSED, "\xc0\xaf\xf8\x88");
    check_str("bytes that never lead a letter become ?", "????", k.arg);
    char mix[80];
    memset(mix, 'm', 62);
    memcpy(mix + 62, "\xd1\x8f", 3);
    ck_fill(&k, CK_QUIC_CLOSED, mix);
    check("a letter past 63 bytes is dropped whole", 62, (long)strlen(k.arg));
    memset(mix, 'm', 62);
    mix[62] = '\xff';
    mix[63] = 'z';
    mix[64] = 0;
    ck_fill(&k, CK_QUIC_CLOSED, mix);
    check("a stray byte at the cut takes its place", 63, (long)strlen(k.arg));
    check("  as ?", '?', k.arg[62]);
}

int main(void) {
    snprintf(g_reality.security, sizeof g_reality.security, "reality");
    snprintf(g_tls.security, sizeof g_tls.security, "tls");
    names_follow_the_table();
    transport_codes_follow_the_table();
    cert_codes_follow_the_verify_reason();
    the_slot_keeps_the_last_set();
    the_wrapper_clears_and_reads();
    an_arg_is_valid_utf8();
    return unit_done("ckmatch");
}
