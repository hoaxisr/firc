#define _GNU_SOURCE
#include "unit.h"
#include "../src/proto/vless/vldial.c"

static void fnv_gid(const unsigned char *in, size_t n, unsigned char gid[8]) {
    uint64_t h = 1469598103934665603ULL;
    for (size_t i = 0; i < n; i++) { h ^= in[i]; h *= 1099511628211ULL; }
    h ^= h >> 32;
    for (int i = 0; i < 8; i++) gid[i] = (unsigned char)(h >> (56 - 8 * i));
}

static struct flow_key key6(unsigned char first, unsigned char last) {
    struct flow_key k;
    memset(&k, 0, sizeof k);
    k.v6 = 1;
    k.proto = 17;
    k.src.b[0] = first;
    k.src.b[1] = 0x0d;
    k.src.b[15] = last;
    k.dst.b[0] = 0x20; k.dst.b[1] = 0x01; k.dst.b[2] = 0x0d; k.dst.b[3] = 0xb8;
    k.dst.b[15] = 0x07;
    k.sport = 5000;
    k.dport = 443;
    return k;
}

static struct vl_sess g_s;
static struct vless_node g_node;
static int g_sp[2];

static void sess_up(const char *flow, const struct flow_key *k) {
    memset(&g_s, 0, sizeof g_s);
    memset(&g_node, 0, sizeof g_node);
    snprintf(g_node.name, sizeof g_node.name, "n");
    snprintf(g_node.uuid, sizeof g_node.uuid, "11111111-2222-3333-4444-555555555555");
    snprintf(g_node.flow, sizeof g_node.flow, "%s", flow);
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, g_sp)) abort();
    g_s.t.fr = &tr_tcp;
    g_s.t.link.fd = g_sp[0];
    g_s.t.link.plain = 1;
    if (vless_dialer.flow_open(&g_node, &g_s, k, 1, 0)) abort();
}

static size_t sess_wire(unsigned char *out, size_t cap) {
    ssize_t r = recv(g_sp[1], out, cap, MSG_DONTWAIT);
    return r < 0 ? 0 : (size_t)r;
}

static void sess_down(void) {
    close(g_sp[0]);
    close(g_sp[1]);
}

struct seen {
    int has;
    uint8_t v6;
    uint16_t port;
    unsigned char a[16];
    unsigned char dg[8];
    size_t n;
    int tail_zero;
};
static struct seen g_seen[16];
static unsigned g_seen_n;

static int note(void *arg, const unsigned char *p, size_t n) {
    (void)arg;
    struct seen *e = &g_seen[g_seen_n++];
    memset(e, 0, sizeof *e);
    memset(e->a, 0xaa, sizeof e->a);
    e->has = vless_dialer.sender(&g_s, (union fk_addr *)e->a, &e->v6, &e->port);
    e->tail_zero = 1;
    if (e->has && !e->v6)
        for (int i = 4; i < 16; i++) if (e->a[i]) e->tail_zero = 0;
    e->n = n < sizeof e->dg ? n : sizeof e->dg;
    memcpy(e->dg, p, e->n);
    return 0;
}

static size_t frame(unsigned char *out, const char *meta_hex, const char *data) {
    size_t ml = strlen(meta_hex) / 2, dl = strlen(data), o = 0;
    out[o++] = (unsigned char)(ml >> 8);
    out[o++] = (unsigned char)ml;
    for (size_t i = 0; i < ml; i++) {
        unsigned v;
        sscanf(meta_hex + 2 * i, "%2x", &v);
        out[o++] = (unsigned char)v;
    }
    out[o++] = (unsigned char)(dl >> 8);
    out[o++] = (unsigned char)dl;
    memcpy(out + o, data, dl);
    return o + dl;
}

static void feed_cut(const unsigned char *st, size_t n, size_t cut) {
    memset(&g_s, 0, sizeof g_s);
    g_s.xudp = 1;
    g_s.established = 1;
    g_seen_n = 0;
    if (cut) vless_dialer.deliver(&g_node, &g_s, 1, st, cut, note, NULL);
    vless_dialer.deliver(&g_node, &g_s, 1, st + cut, n - cut, note, NULL);
}

static void a_domain_sender_is_the_first_destination(void) {
    static const unsigned char dg[5] = { 0, 3, 'a', 'b', 'c' };
    static const struct { const char *meta; int has; unsigned port; const char *what; } rows[] = {
        { "00000201" "02" "1388" "02" "03616263", 1, 5000, "the port asked" },
        { "00000201" "02" "1770" "02" "03616263", 1, 6000, "a port of the frame's own" },
        { "00000201" "02" "1388" "02" "04616263", 0, 0, "a name longer than the frame" },
        { "00000201" "02" "1388" "02", 0, 0, "no name length" },
        { "00000201" "01" "1388" "02" "03616263", 0, 0, "network TCP" },
        { "00000201" "02" "1388" "04" "03616263", 0, 0, "an unknown address type" },
        { "00000201", 0, 0, "no address" },
    };
    for (int v6 = 0; v6 < 2; v6++) {
        struct flow_key k = key6(0xfd, 1);
        if (!v6) {
            memset(&k, 0, sizeof k);
            k.proto = 17;
            memcpy(k.src.b, "\xc0\x00\x02\x01", 4);
            memcpy(k.dst.b, "\xcb\x00\x71\x05", 4);
            k.sport = 5000;
        }
        k.shared = 1;
        k.dport = 5000;
        const char *first = v6 ? "20010db8000000000000000000000007" : "cb007105";
        unsigned char st[64] = { 0, 0 };
        size_t n;
        char what[128];
        sess_up("", &k);
        n = 2 + frame(st + 2, rows[0].meta, "x");
        g_seen_n = 0;
        vless_dialer.deliver(&g_node, &g_s, 1, st, n, note, NULL);
        check("a domain sender before any New: none", 1, g_seen_n == 1 && !g_seen[0].has);
        check("a domain sender: first send", SEND_OK, vless_dialer.send(&g_node, &g_s, &k, 1, dg, 5));
        k.dst.b[3] ^= 1;
        k.dport = 7000;
        check("a domain sender: second send", SEND_OK, vless_dialer.send(&g_node, &g_s, &k, 1, dg, 5));
        for (size_t i = 0; i < sizeof rows / sizeof rows[0]; i++) {
            g_seen_n = 0;
            n = frame(st, rows[i].meta, "x");
            vless_dialer.deliver(&g_node, &g_s, 1, st, n, note, NULL);
            const struct seen *e = &g_seen[0];
            snprintf(what, sizeof what, "a domain sender, IPv%d, %s: named", v6 ? 6 : 4, rows[i].what);
            check(what, 1, g_seen_n == 1 && e->has == rows[i].has);
            if (!rows[i].has || !e->has) continue;
            snprintf(what, sizeof what, "a domain sender, IPv%d, %s: address of the New frame", v6 ? 6 : 4, rows[i].what);
            check_hex(what, first, e->a, v6 ? 16 : 4);
            snprintf(what, sizeof what, "a domain sender, IPv%d, %s: family and port", v6 ? 6 : 4, rows[i].what);
            check(what, 1, e->v6 == v6 && e->port == rows[i].port && e->tail_zero);
        }
        vless_dialer.clear(&g_s);
        g_s.xudp = 1;
        g_s.established = 1;
        g_seen_n = 0;
        n = frame(st, rows[0].meta, "x");
        vless_dialer.deliver(&g_node, &g_s, 1, st, n, note, NULL);
        check("a domain sender after the session was cleared: none", 1, g_seen_n == 1 && !g_seen[0].has);
        g_s.t.link.fd = g_sp[0];
        g_s.new_has = 1;
        if (vless_dialer.flow_open(&g_node, &g_s, &k, 1, 0)) abort();
        g_s.established = 1;
        g_seen_n = 0;
        vless_dialer.deliver(&g_node, &g_s, 1, st, n, note, NULL);
        check("a domain sender in a flow opened anew: none", 1, g_seen_n == 1 && !g_seen[0].has);
        sess_down();
    }
}

static void gid_tests(const struct flow_key *k4, const struct flow_key *k6);

static void a_name_goes_in_the_new_frame(const struct flow_key *k4) {
    static const unsigned char dg[5] = { 0, 3, 'a', 'b', 'c' };
    struct flow_key k = *k4;
    k.shared = 0;
    memset(&k.dst, 0, sizeof k.dst);
    unsigned char w[600], a[8], b[8];
    size_t n = xudp_frames(&k, "a.bc", 1, dg, sizeof dg, w, sizeof w);
    check("name, New: length", 2 + 21 + 2 + 3, (long)n);
    check_hex("name, New: meta before the GlobalID", "0015" "0000" "010102" "01bb" "02" "04612e6263", w, 15);
    check_hex("name, New: the datagram", "0003616263", w + 23, 5);
    xudp_gid(&k, "a.bc", a);
    check_mem("name, New: the GlobalID", a, w + 15, 8);
    xudp_gid(&k, "a.bd", b);
    check("two names from one port: two GlobalIDs", 1, memcmp(a, b, 8) != 0);
    n = xudp_frames(&k, "a.bc", 0, dg, sizeof dg, w, sizeof w);
    check("name, Keep: length", 2 + 4 + 5, (long)n);
    check_hex("name, Keep: no address", "0004" "0000" "0201" "0003616263", w, 11);
    char big[256];
    memset(big, 'h', 255);
    big[255] = 0;
    n = xudp_frames(&k, big, 1, dg, sizeof dg, w, sizeof w);
    check("a name of 255: length", 2 + 272 + 5, (long)n);
    check_hex("a name of 255: head", "0110" "0000" "010102" "01bb" "02" "ff68", w, 12);
    check_hex("a name of 255: the datagram", "0003616263", w + 274, 5);

    sess_up("", &k);
    check("a plain node: set_host", 0, vless_dialer.set_host(&g_s, "a.bc"));
    check("a plain node: send", SEND_OK, vless_dialer.send(&g_node, &g_s, &k, 1, dg, 5));
    n = sess_wire(w, sizeof w);
    check("a plain node: command 2, header 27 + datagram 5", 32, (long)n);
    check_hex("a plain node: command, port, name, datagram", "02" "01bb" "02" "04612e6263" "0003616263", w + 18, 14);
    sess_down();
}

int main(void) {
    static const unsigned char dg[5] = { 0, 3, 'a', 'b', 'c' };
    unsigned char out[128];
    unsigned char a[8], b[8], want[8];
    struct flow_key k6 = key6(0xfd, 1);
    k6.shared = 1;
    struct flow_key k4;
    memset(&k4, 0, sizeof k4);
    k4.proto = 17;
    k4.src.b[0] = 192; k4.src.b[1] = 0; k4.src.b[2] = 2; k4.src.b[3] = 1;
    k4.dst.b[0] = 198; k4.dst.b[1] = 51; k4.dst.b[2] = 100; k4.dst.b[3] = 7;
    k4.sport = 5000;
    k4.dport = 443;
    k4.shared = 1;

    size_t n = xudp_frames(&k6, "", 1, dg, sizeof dg, out, sizeof out);
    check("v6 New frame: total length", 2 + 32 + 2 + 3, (long)n);
    check_hex("v6 New frame: meta before the GlobalID",
              "0020" "0000" "010102" "01bb" "03" "20010db8000000000000000000000007", out, 26);
    check_hex("v6 New frame: datagram after the GlobalID", "0003616263", out + 34, 5);

    xudp_gid(&k6, "", want);
    check_mem("v6 New frame: GlobalID is the key's", want, out + 26, 8);

    n = xudp_frames(&k4, "", 1, dg, sizeof dg, out, sizeof out);
    check("v4 New frame: total length unchanged", 2 + 20 + 2 + 3, (long)n);
    check_hex("v4 New frame: meta before the GlobalID",
              "0014" "0000" "010102" "01bb" "01" "c6336407", out, 14);
    check_hex("v4 New frame: datagram after the GlobalID", "0003616263", out + 14 + 8, 5);

    unsigned char in4[16 + 6], in6[16 + 16 + 2];
    memcpy(in4, g_xudp_key, 16);
    memcpy(in4 + 16, k4.src.b, 4);
    in4[20] = 5000 >> 8; in4[21] = 5000 & 0xff;
    fnv_gid(in4, sizeof in4, want);
    xudp_gid(&k4, "", a);
    check_mem("v4 GlobalID: key, 4 source bytes, source port", want, a, 8);

    memcpy(in6, g_xudp_key, 16);
    memcpy(in6 + 16, k6.src.b, 16);
    in6[32] = 5000 >> 8; in6[33] = 5000 & 0xff;
    fnv_gid(in6, sizeof in6, want);
    xudp_gid(&k6, "", a);
    check_mem("v6 GlobalID: key, 16 source bytes, source port", want, a, 8);

    static const unsigned char pos[] = { 0, 4, 8, 15 };
    for (size_t i = 0; i < sizeof pos; i++) {
        struct flow_key o = k6;
        char what[64];
        o.src.b[pos[i]] ^= 0x80;
        xudp_gid(&k6, "", a);
        xudp_gid(&o, "", b);
        snprintf(what, sizeof what, "v6 GlobalID differs when source byte %u differs", pos[i]);
        check(what, 1, memcmp(a, b, 8) != 0);
    }

    struct flow_key o = k6;
    o.sport++;
    xudp_gid(&k6, "", a);
    xudp_gid(&o, "", b);
    check("v6 GlobalID differs when the source port differs", 1, memcmp(a, b, 8) != 0);

    struct flow_key m = k4;
    memset(m.src.b + 4, 0, 12);
    m.v6 = 1;
    xudp_gid(&k4, "", a);
    xudp_gid(&m, "", b);
    check("v4 and v6 keys with the same first 4 bytes differ", 1, memcmp(a, b, 8) != 0);

    {
        struct flow_key sh = k4;
        sh.dst.b[3] = 1; sh.dst.b[0] = 192; sh.dst.b[1] = 0; sh.dst.b[2] = 2;
        sh.dport = 1000;
        unsigned char w[96];
        sess_up("", &sh);
        static const unsigned char one[5] = { 0, 3, 'a', 'b', 'c' };
        check("shared: first send ok", SEND_OK, vless_dialer.send(&g_node, &g_s, &sh, 1, one, 5));
        sh.dst.b[3] = 2;
        sh.dport = 2000;
        check("shared: second send ok", SEND_OK, vless_dialer.send(&g_node, &g_s, &sh, 1, one, 5));
        size_t wn = sess_wire(w, sizeof w);
        check("shared: wire length 19 + (2+20+2+3) + (2+12+2+3)", 19 + 27 + 19, (long)wn);
        check_hex("a plain node shares through Mux: request header",
                  "00" "11111111222233334444555555555555" "00" "03", w, 19);
        check_hex("shared: New names the first destination",
                  "0014" "0000" "0101" "02" "03e8" "01" "c0000201", w + 19, 14);
        check_hex("shared: New carries the data", "0003616263", w + 19 + 22, 5);
        check_hex("keep_names_its_destination (through send)",
                  "000c" "0000" "0201" "02" "07d0" "01" "c0000202" "0003616263", w + 19 + 27, 19);
        check("a plain node shared: session is XUDP", 1, g_s.xudp);
        sess_down();
    }
    {
        struct flow_key sh = k4;
        unsigned char o2[64];
        sh.dst.b[0] = 192; sh.dst.b[1] = 0; sh.dst.b[2] = 2; sh.dst.b[3] = 2;
        sh.dport = 2000;
        size_t n2 = xudp_frames(&sh, "", 0, dg, sizeof dg, o2, sizeof o2);
        check("keep_names_its_destination: length", 14 + 5, (long)n2);
        check_hex("keep_names_its_destination: Keep frame",
                  "000c" "0000" "0201" "02" "07d0" "01" "c0000202" "0003616263", o2, 19);
        sh.v6 = 1;
        memset(sh.dst.b, 0, 16);
        sh.dst.b[0] = 0x20; sh.dst.b[1] = 0x01; sh.dst.b[15] = 7;
        sh.dport = 443;
        n2 = xudp_frames(&sh, "", 0, dg, sizeof dg, o2, sizeof o2);
        check("keep v6: length", 2 + 24 + 5, (long)n2);
        check_hex("keep v6: Keep frame",
                  "0018" "0000" "0201" "02" "01bb" "03" "20010000000000000000000000000007" "0003616263",
                  o2, 31);
        struct flow_key un = k4;
        un.shared = 0;
        n2 = xudp_frames(&un, "", 0, dg, sizeof dg, o2, sizeof o2);
        check("unshared Keep has no address: length", 2 + 4 + 5, (long)n2);
        check_hex("unshared Keep has no address", "0004" "0000" "0201" "0003616263", o2, 11);
    }
    {
        unsigned char st[512];
        size_t n4 = 0;
        n4 += frame(st + n4, "00000201" "02" "1f90" "01" "c6336407", "a4");
        n4 += frame(st + n4, "00000201" "02" "01bb" "03" "20010db8000000000000000000000007", "a6");
        n4 += frame(st + n4, "00000201" "02" "0050" "03" "00000000000000000000ffffc6336408", "am");
        n4 += frame(st + n4, "00000201", "no");
        n4 += frame(st + n4, "00000201" "02" "0050" "02" "03616263", "dm");
        n4 += frame(st + n4, "00000201" "02" "0050" "01" "c633", "sh");
        n4 += frame(st + n4, "00000201" "02" "0050" "03" "2001", "s6");
        n4 += frame(st + n4, "00000201" "01" "0050" "01" "c6336407", "tc");
        n4 += frame(st + n4, "00000401" "02" "0050" "01" "c6336407", "ka");
        n4 += frame(st + n4, "000002" "01", "xx");
        static const struct { int has; unsigned v6; unsigned port; const char *a; const char *dg; } want[] = {
            { 1, 0, 0x1f90, "c6336407", "a4" },
            { 1, 1, 0x01bb, "20010db8000000000000000000000007", "a6" },
            { 1, 0, 0x0050, "c6336408", "am" },
            { 0, 0, 0, NULL, "no" },
            { 0, 0, 0, NULL, "dm" },
            { 0, 0, 0, NULL, "sh" },
            { 0, 0, 0, NULL, "s6" },
            { 0, 0, 0, NULL, "tc" },
            { 0, 0, 0, NULL, "xx" },
        };
        for (size_t cut = 0; cut <= n4; cut++) {
            char what[96];
            feed_cut(st, n4, cut);
            snprintf(what, sizeof what, "the_sender_is_read_from_keep: cut at %zu, all datagrams", cut);
            int ok = g_seen_n == 9;
            for (unsigned i = 0; ok && i < 9; i++) {
                const struct seen *e = &g_seen[i];
                ok = e->has == want[i].has && !memcmp(e->dg, want[i].dg, 2) && e->tail_zero;
                if (ok && e->has) {
                    unsigned char exp[16];
                    size_t al = want[i].v6 ? 16 : 4;
                    for (size_t j = 0; j < al; j++) {
                        unsigned v;
                        sscanf(want[i].a + 2 * j, "%2x", &v);
                        exp[j] = (unsigned char)v;
                    }
                    ok = e->v6 == want[i].v6 && e->port == want[i].port && !memcmp(e->a, exp, al);
                }
            }
            check(what, 1, ok);
        }
    }
    {
        unsigned char st[128];
        size_t n4 = 0;
        n4 += frame(st + n4, "00000201" "02" "1f90" "01" "c6336407", "a4");
        n4 += frame(st + n4, "00000201", "no");
        feed_cut(st, n4, 0);
        check("a_sender_does_not_stick: two datagrams", 2, g_seen_n);
        check("a_sender_does_not_stick: first named", 1, g_seen[0].has);
        check("a_sender_does_not_stick: second none", 0, g_seen[1].has);
        check("a_sender_does_not_stick: none after the stream", 0,
              vless_dialer.sender(&g_s, &(union fk_addr){ 0 }, &(uint8_t){ 0 }, &(uint16_t){ 0 }));
    }
    {
        static const unsigned char dg2[5] = { 0, 3, 'a', 'b', 'c' };
        struct flow_key pk = k4;
        pk.shared = 0;
        unsigned char w[96];
        sess_up("", &pk);
        check("unshared plain: not XUDP", 0, g_s.xudp);
        check("unshared plain: send ok", SEND_OK, vless_dialer.send(&g_node, &g_s, &pk, 1, dg2, 5));
        size_t wn = sess_wire(w, sizeof w);
        check("unshared plain: command 2, header 26 + datagram 5", 31, (long)wn);
        check("unshared plain: command byte", 2, w[18]);
        check_hex("unshared plain: datagram after the header", "0003616263", w + 26, 5);
        unsigned char rsp[16] = { 0, 0, 0, 3, 'x', 'y', 'z' };
        g_seen_n = 0;
        check("unshared plain: deliver ok", 0,
              vless_dialer.deliver(&g_node, &g_s, 1, rsp, 7, note, NULL));
        check("unshared plain: one datagram", 1, g_seen_n);
        check_hex("unshared plain: datagram", "78797a", g_seen[0].dg, 3);
        check("unshared plain: no sender", 0, g_seen[0].has);
        sess_down();
    }
    {
        struct flow_key sh = k4;
        sess_up("", &sh);
        unsigned char rsp[64], sn = 0;
        rsp[sn++] = 0; rsp[sn++] = 0;
        sn += (unsigned char)frame(rsp + sn, "00000201" "02" "0035" "01" "08080808", "ans");
        g_seen_n = 0;
        check("a plain node shares: answers parsed as XUDP", 0,
              vless_dialer.deliver(&g_node, &g_s, 1, rsp, sn, note, NULL));
        check("a plain node shares: one datagram", 1, g_seen_n);
        check_hex("a plain node shares: datagram", "616e73", g_seen[0].dg, 3);
        check("a plain node shares: sender named", 1, g_seen[0].has);
        check("a plain node shares: sender port", 0x35, g_seen[0].port);
        check_hex("a plain node shares: sender address", "08080808", g_seen[0].a, 4);
        sess_down();
    }
    {
        struct flow_key un = k4;
        un.shared = 0;
        sess_up("xtls-rprx-vision", &un);
        check("an unshared flow to a flow node is XUDP", 1, g_s.xudp);
        sess_down();
    }
    a_domain_sender_is_the_first_destination();
    gid_tests(&k4, &k6);
    a_name_goes_in_the_new_frame(&k4);

    return unit_done("xudpmatch");
}

static void gid_tests(const struct flow_key *k4, const struct flow_key *k6) {
    unsigned char a[8], b[8], want[8];
    struct flow_key s4 = *k4, d4 = *k4, d6 = *k6;
    s4.dst.b[3] ^= 1;
    s4.dport = 80;
    xudp_gid(k4, "", a);
    xudp_gid(&s4, "", b);
    check("one_source_one_global_id_when_shared", 0, memcmp(a, b, 8));

    d4.shared = 0;
    d6.shared = 0;
    unsigned char in4[16 + 6 + 6], in6[16 + 18 + 18];
    memcpy(in4, g_xudp_key, 16);
    memcpy(in4 + 16, d4.src.b, 4);
    in4[20] = 5000 >> 8; in4[21] = 5000 & 0xff;
    memcpy(in4 + 22, d4.dst.b, 4);
    in4[26] = 443 >> 8; in4[27] = 443 & 0xff;
    fnv_gid(in4, sizeof in4, want);
    xudp_gid(&d4, "", a);
    check_mem("not shared v4: key, source, port, destination, port", want, a, 8);
    memcpy(in6, g_xudp_key, 16);
    memcpy(in6 + 16, d6.src.b, 16);
    in6[32] = 5000 >> 8; in6[33] = 5000 & 0xff;
    memcpy(in6 + 34, d6.dst.b, 16);
    in6[50] = 443 >> 8; in6[51] = 443 & 0xff;
    fnv_gid(in6, sizeof in6, want);
    xudp_gid(&d6, "", a);
    check_mem("not shared v6: key, source, port, destination, port", want, a, 8);

    struct flow_key o = d4;
    o.dport = 444;
    xudp_gid(&d4, "", a);
    xudp_gid(&o, "", b);
    check("each_destination_its_own_when_not: port", 1, memcmp(a, b, 8) != 0);
    o = d4;
    o.dst.b[3] ^= 1;
    xudp_gid(&o, "", b);
    check("each_destination_its_own_when_not: address", 1, memcmp(a, b, 8) != 0);
    o = d4;
    xudp_gid(&o, "", b);
    check("not shared: same source and destination, same id", 0, memcmp(a, b, 8));
}
