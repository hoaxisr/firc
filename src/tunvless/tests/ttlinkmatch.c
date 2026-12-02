#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include "vlink.h"
#include <string.h>

#include "unit.h"
#include "ttlink.h"
#include "sublink.h"
#include "ttlink-vectors.h"

static int is_ip(const char *h) {
    unsigned char b[16];
    return inet_pton(AF_INET, h, b) == 1 || inet_pton(AF_INET6, h, b) == 1;
}

static int addr_ok(const char *a, char *host, size_t hcap, unsigned *port) {
    if (!a[0] || a[0] == '|') return 0;
    const char *colon;
    char h[256];
    if (a[0] == '[') {
        const char *rb = strchr(a, ']');
        if (!rb || rb[1] != ':') return 0;
        snprintf(h, sizeof h, "%.*s", (int)(rb - a - 1), a + 1);
        colon = rb + 1;
    } else {
        colon = strrchr(a, ':');
        if (!colon) return 0;
        snprintf(h, sizeof h, "%.*s", (int)(colon - a), a);
    }
    if (!h[0]) return 0;
    const char *p = colon + 1;
    if (!*p || strspn(p, "0123456789") != strlen(p) || strlen(p) > 5) return 0;
    unsigned long v = strtoul(p, NULL, 10);
    if (v < 1 || v > 65535) return 0;
    if (sl_host_leads_nowhere(h)) return 0;
    snprintf(host, hcap, "%s", h);
    *port = (unsigned)v;
    return 1;
}

struct want {
    const char *reason;
    char host[256], addrs[1024], sni[256], vcn[256], name[256], auth[512];
    unsigned port;
};

static void expect(const struct ttv *v, struct want *w) {
    memset(w, 0, sizeof *w);
    char first[256] = "", rest[1024] = "";
    const char *a = v->addresses ? v->addresses : "";
    while (*a) {
        const char *e = strchr(a, '\n');
        size_t n = e ? (size_t)(e - a) : strlen(a);
        char one[256], h[256];
        unsigned port = 0;
        snprintf(one, sizeof one, "%.*s", (int)n, a);
        if (addr_ok(one, h, sizeof h, &port)) {
            if (!first[0]) { snprintf(first, sizeof first, "%s", h); w->port = port; }
            size_t l = strlen(rest);
            snprintf(rest + l, sizeof rest - l, "%s%s", l ? "\n" : "", one);
        }
        if (!e) break;
        a = e + 1;
    }
    const char *host = v->hostname ? v->hostname : "";
    const char *bar = strchr(host, '|');
    char sni_part[256], vcn_part[256];
    snprintf(sni_part, sizeof sni_part, "%.*s", bar ? (int)(bar - host) : (int)strlen(host), host);
    snprintf(vcn_part, sizeof vcn_part, "%s", bar ? bar + 1 : host);
    int csni = v->custom_sni && v->custom_sni[0];
    const char *sni = csni ? v->custom_sni : sni_part;
    if (v->upstream == 2) { w->reason = TT_H3; return; }
    if (v->sub && (!host[0] || !v->username || !v->username[0] || !v->password || !v->password[0] ||
                   !v->addresses || !v->addresses[0])) { w->reason = TT_SUB; return; }
    if (v->nul) { w->reason = TT_NUL; return; }
    if (v->crp && v->crp[strlen(v->crp) - 1] == '/') { w->reason = TT_MASK; return; }
    if (bar && csni) { w->reason = TT_PIPE; return; }
    if (strlen(sni) > 127 || strlen(vcn_part) > 127) { w->reason = TT_LONG; return; }
    if (strchr(vcn_part, ',') || vcn_part[0] == ' ' || (vcn_part[0] && vcn_part[strlen(vcn_part) - 1] == ' ')) {
        w->reason = TT_NAME;
        return;
    }
    if (is_ip(sni)) { w->reason = TT_SNI_IP; return; }
    if (!first[0]) { w->reason = TT_NOADDR; return; }
    snprintf(w->host, sizeof w->host, "%s", first);
    snprintf(w->addrs, sizeof w->addrs, "%s", rest);
    snprintf(w->sni, sizeof w->sni, "%s", sni);
    snprintf(w->vcn, sizeof w->vcn, "%s", vcn_part);
    if (v->name) snprintf(w->name, sizeof w->name, "%s", v->name);
    else snprintf(w->name, sizeof w->name, "TrustTunnel (%s)", host);
    snprintf(w->auth, sizeof w->auth, "%s:%s", v->username, v->password);
}

static const char *or_empty(const char *s) { return s ? s : ""; }

static void one(size_t i, const struct ttv *v) {
    struct vless_node n;
    memset(&n, 0xA5, sizeof n);
    int rc = tt_link_parse(v->link, &n);
    char what[128];
    int is_tt = !strncmp(v->link, "tt://", 5);
    snprintf(what, sizeof what, "vector %zu: %s", i, is_tt ? "tt link" : "not a tt link");
    if (!is_tt) { check(what, -1, rc); return; }
    check_str("vector: host is a string", "", memchr(n.host, 0, sizeof n.host) ? "" : "unterminated");
    check_str("vector: name is a string", "", memchr(n.name, 0, sizeof n.name) ? "" : "unterminated");
    if (!v->ok) {
        snprintf(what, sizeof what, "vector %zu: refused as the official decoder (%s)", i, v->err);
        check(what, 1, rc);
        check(what, 1, n.skip_reason[0] != 0);
        return;
    }
    struct want w;
    expect(v, &w);
    if (w.reason) {
        snprintf(what, sizeof what, "vector %zu: refused as a listed difference", i);
        check(what, 1, rc);
        check_str(what, w.reason, n.skip_reason);
        return;
    }
    snprintf(what, sizeof what, "vector %zu: decoded", i);
    check(what, 0, rc);
    if (rc) { printf("     reason: %s\n", n.skip_reason); return; }
    check("decoded: protocol", VLESS_PROTO_TT, n.proto);
    check_str("decoded: security", "tls", n.security);
    check_str("decoded: host", w.host, n.host);
    check("decoded: port", w.port, n.port);
    check_str("decoded: addresses", w.addrs, or_empty(n.tt_addrs));
    check_str("decoded: sni", w.sni, n.sni);
    check("decoded: custom sni present", v->custom_sni != NULL, n.tt_sni_set);
    check_str("decoded: verification name", w.vcn, or_empty(n.vcn));
    check_str("decoded: name", w.name, n.name);
    check("decoded: name present", v->name != NULL, n.tt_name_set);
    check_str("decoded: auth", w.auth, or_empty(n.auth));
    check("decoded: username length", (long)strlen(v->username), n.tt_ulen);
    check("decoded: tls_profile byte", v->profile < 0 ? 0xFF : v->profile, n.tt_prof);
    check_str("decoded: fp", v->profile < 0 ? "" : v->profile == 3 ? "firefox" : "chrome", n.fp);
    check("decoded: skip_verification", v->skip, n.allow_insecure);
    check("decoded: has_ipv6", v->has_ipv6, n.tt_v6);
    check("decoded: anti_dpi", v->anti_dpi, n.tt_antidpi);
    check_str("decoded: certificate", or_empty(v->cert), or_empty(n.tt_ca));
    check_str("decoded: client_random prefix", or_empty(v->crp), or_empty(n.tt_crp));
    check_str("decoded: client_random key", or_empty(v->crk), or_empty(n.tt_crk));
    check_str("decoded: skip reason", "", n.skip_reason);
    char *b = tt_link_build(&n);
    char lk[VLESS_LINK_MAX];
    snprintf(what, sizeof what, "vector %zu: the node's link is the TrustTunnel link", i);
    check_str(what, b ? b : "(none)", vless_node_link(&n, lk, sizeof lk) && b && !strcmp(lk, b) ? b : lk);
    if (v->enc) {
        snprintf(what, sizeof what, "vector %zu: encodes as the official encoder", i);
        check_str(what, v->enc, b && !strcmp(b, v->enc) ? v->enc : or_empty(b));
    }
    struct vless_node r;
    memset(&r, 0x5A, sizeof r);
    snprintf(what, sizeof what, "vector %zu: the built link parses back", i);
    check(what, 0, b ? tt_link_parse(b, &r) : -9);
    free(b);
    check_str("round trip: host", n.host, r.host);
    check("round trip: port", n.port, r.port);
    check_str("round trip: addresses", or_empty(n.tt_addrs), or_empty(r.tt_addrs));
    check_str("round trip: sni", n.sni, r.sni);
    check("round trip: custom sni present", n.tt_sni_set, r.tt_sni_set);
    check_str("round trip: verification name", or_empty(n.vcn), or_empty(r.vcn));
    check_str("round trip: name", n.name, r.name);
    check("round trip: name present", n.tt_name_set, r.tt_name_set);
    check_str("round trip: auth", or_empty(n.auth), or_empty(r.auth));
    check("round trip: username length", n.tt_ulen, r.tt_ulen);
    check("round trip: tls_profile", n.tt_prof, r.tt_prof);
    check("round trip: skip_verification", n.allow_insecure, r.allow_insecure);
    check("round trip: has_ipv6", n.tt_v6, r.tt_v6);
    check("round trip: anti_dpi", n.tt_antidpi, r.tt_antidpi);
    check_str("round trip: certificate", or_empty(n.tt_ca), or_empty(r.tt_ca));
    check_str("round trip: client_random prefix", or_empty(n.tt_crp), or_empty(r.tt_crp));
    check_str("round trip: client_random key", or_empty(n.tt_crk), or_empty(r.tt_crk));
}

int main(void) {
    for (size_t i = 0; i < sizeof TTV / sizeof TTV[0]; i++) one(i, &TTV[i]);
    return unit_done("ttlinkmatch");
}
