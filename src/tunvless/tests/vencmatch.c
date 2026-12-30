#include "unit.h"

#include "../src/proto/transport/trvenc.c"

struct wire {
    unsigned char up[16384], down[16384];
    size_t up_n, down_n, down_at, chunk;
    unsigned writes;
    int closed_window, end;
};
static struct wire g_w;

static int w_write(struct transport *t, const unsigned char *d, size_t n) {
    (void)t;
    if (g_w.closed_window) {
        g_w.closed_window--;
        return H2_EWINDOW;
    }
    memcpy(g_w.up + g_w.up_n, d, n);
    g_w.up_n += n;
    g_w.writes++;
    return 0;
}

static int w_read(struct transport *t, unsigned char *d, size_t cap, size_t *got) {
    (void)t;
    *got = 0;
    size_t n = g_w.down_n - g_w.down_at;
    if (!n) return g_w.end;
    if (g_w.chunk && n > g_w.chunk) n = g_w.chunk;
    if (n > cap) n = cap;
    memcpy(d, g_w.down + g_w.down_at, n);
    g_w.down_at += n;
    *got = n;
    return 0;
}

static const struct transport_ops WIRE = { .name = "wire", .write = w_write, .read = w_read };

static void b64(const unsigned char *d, size_t n, char *o) {
    static const char al[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    for (size_t bit = 0; bit < n * 8; bit += 6) {
        unsigned v = (unsigned)d[bit / 8] << 8 | (bit / 8 + 1 < n ? d[bit / 8 + 1] : 0);
        *o++ = al[(v >> (10 - bit % 8)) & 63];
    }
    *o = '\0';
}

struct srv {
    unsigned char priv[32], pub[32], united[96];
    struct v_aead nfs, wr, rd;
    size_t pad_n;
    char enc[256];
};
static struct srv g_s;

#define PAD "100-60-60.100-30-30.100-40-40"
#define HELLO1 (16 + 32 + 1250 + 60)

static void srv_new(const char *rtt) {
    memset(&g_w, 0, sizeof g_w);
    va_free(&g_s.nfs);
    va_free(&g_s.wr);
    va_free(&g_s.rd);
    memset(&g_s, 0, sizeof g_s);
    for (int i = 0; i < 32; i++) g_s.priv[i] = (unsigned char)(i + 1);
    xc_x25519_public(g_s.priv, g_s.pub);
    char key[64];
    b64(g_s.pub, 32, key);
    snprintf(g_s.enc, sizeof g_s.enc, "mlkem768x25519plus.native.%s." PAD ".%s", rtt, key);
}

static int srv_reads_hello(void) {
    unsigned char nfs[32], *p = g_w.up + 48, len[2];
    if (g_w.up_n != HELLO1 + 40 || x25519_shared_ext(g_s.priv, g_w.up + 16, nfs)) return -1;
    va_init(&g_s.nfs, g_w.up, 16, nfs, 32, xc_cpu_has_aes());
    memcpy(len, p, 2);
    if (va_open(&g_s.nfs, NULL, NULL, 0, len, 2, p + 2) || len[0] != 4 || len[1] != 0xd0) return -2;
    p += 18;
    if (va_open(&g_s.nfs, NULL, NULL, 0, p, 1216, p + 1216)) return -3;
    unsigned char rnd[SC_MLKEM768_RND] = { 7 }, *ans = g_w.down, eph[32] = { 9 };
    if (sc_mlkem768_encaps(ans, g_s.united, p, rnd)) return -4;
    xc_x25519_public(eph, ans + 1088);
    if (x25519_shared_ext(eph, p + 1184, g_s.united + 32)) return -5;
    memcpy(g_s.united + 64, nfs, 32);
    va_init(&g_s.wr, ans, 1120, g_s.united, 96, xc_cpu_has_aes());
    va_init(&g_s.rd, p, 1216, g_s.united, 96, xc_cpu_has_aes());
    va_seal(&g_s.nfs, MAX_NONCE, NULL, 0, ans, 1120, ans + 1120);
    unsigned char *q = p + 1232;
    memcpy(len, q, 2);
    if (va_open(&g_s.nfs, NULL, NULL, 0, len, 2, q + 2) || len[0] != 0 || len[1] != 82) return -6;
    if (va_open(&g_s.nfs, NULL, NULL, 0, q + 18, 66, q + 84)) return -7;
    unsigned char *tk = ans + 1136;
    memset(tk, 5, 16);
    tk[0] = 1;
    tk[1] = 0;
    va_seal(&g_s.wr, NULL, NULL, 0, tk, 16, tk + 16);
    unsigned char *pl = tk + 32;
    pl[0] = 0;
    pl[1] = 20;
    va_seal(&g_s.wr, NULL, NULL, 0, pl, 2, pl + 2);
    memset(pl + 18, 0, 4);
    va_seal(&g_s.wr, NULL, NULL, 0, pl + 18, 4, pl + 22);
    unsigned char *rec = pl + 38;
    static const unsigned char H[5] = { 23, 3, 3, 0, 18 };
    memcpy(rec, H, 5);
    memcpy(rec + 5, "ok", 2);
    va_seal(&g_s.wr, NULL, H, 5, rec + 5, 2, rec + 7);
    g_w.down_n = (size_t)(rec + 23 - ans);
    return 0;
}

static struct transport g_t;
static struct tr_node g_n;

static int start(void) {
    memset(&g_t, 0, sizeof g_t);
    g_t.fr = &WIRE;
    g_n = (struct tr_node){ .encryption = g_s.enc, .host = "h", .sni = "s", .http_host = "", .path = "/", .port = 1, .service = "" };
    return tr_venc_start(&g_t, &g_n);
}

static int g_next;
static int step(uint64_t now) { return tr_venc_step(&g_t, now, &g_next); }

static void t_steps(void) {
    srv_new("1rtt");
    check("steps: start says in progress", 1, start());
    check("steps: start writes nothing", 0, (long)g_w.up_n);
    g_w.closed_window = 2;
    check("steps: a closed window", 1, step(1000));
    check("steps:   asks for room", VENC_NEEDS_ROOM, g_next);
    check("steps:   again", 1, step(1001));
    check("steps:   nothing written", 0, (long)g_w.up_n);
    check("steps: the first piece", 1, step(1010));
    check("steps:   its length", HELLO1, (long)g_w.up_n);
    check("steps:   the gap is left", 30, g_next);
    check("steps: inside the gap", 1, step(1030));
    check("steps:   what is left of it", 10, g_next);
    check("steps:   still one write", 1, (long)g_w.writes);
    g_w.closed_window = 1;
    check("steps: the window closes on the second piece", 1, step(1040));
    check("steps:   asks for room", VENC_NEEDS_ROOM, g_next);
    check("steps: the second piece", 1, step(1041));
    check("steps:   both are out", HELLO1 + 40, (long)g_w.up_n);
    check("steps:   now it waits for data", VENC_NEEDS_DATA, g_next);
    check("steps: the server takes the hello", 0, srv_reads_hello());
    size_t whole = g_w.down_n;
    int rc = 1;
    unsigned early = 0;
    for (g_w.down_n = 1; g_w.down_n < 1136 + 32 + 18; g_w.down_n++) early += step(1050) != 1;
    check("steps: an answer in single bytes", 0, early);
    check("steps:   still a handshake", 1, g_t.enc && g_t.enc->hs != NULL);
    rc = step(1051);
    check("steps: the last byte ends it", 0, rc);
    check("steps:   its secrets are gone", 1, g_t.enc && !g_t.enc->hs);
    g_w.down_n = whole;
    unsigned char b[64];
    size_t got = 0;
    check("steps: a record of the server", 0, tr_venc_read(&g_t, b, sizeof b, &got));
    check("steps:   its bytes", 1, got == 2 && !memcmp(b, "ok", 2));
    g_w.up_n = 0;
    check("steps: a record of ours", 0, tr_venc_write(&g_t, (const unsigned char *)"hi", 2));
    check("steps:   opens at the server", 0,
          g_w.up_n == 23 ? va_open(&g_s.rd, NULL, g_w.up, 5, g_w.up + 5, 2, g_w.up + 7) : -1);
    check("steps:   its bytes", 0, memcmp(g_w.up + 5, "hi", 2));
    tr_venc_close(&g_t);
}

static int to_answer(const char *rtt) {
    srv_new(rtt);
    if (start() != 1 || step(0) != 1 || step(30) != 1) return -99;
    return srv_reads_hello();
}

static void t_failures(void) {
    check("failures: hello", 0, to_answer("1rtt"));
    g_w.down[3] ^= 1;
    check("failures: an answer that does not open", TR_EVENC, step(40));
    check("failures:   nothing is left", 1, g_t.enc == NULL);
    check_str("failures:   the reason", "cannot decrypt the server answer (wrong relay key?)", tr_venc_reason());
    check("failures: hello", 0, to_answer("1rtt"));
    g_w.down[1136] ^= 1;
    check("failures: a ticket that does not open", TR_EVENCAUTH, step(40));
    check("failures:   nothing is left", 1, g_t.enc == NULL);
    check("failures: hello", 0, to_answer("1rtt"));
    g_w.down[1168] ^= 1;
    check("failures: a padding length that does not open", TR_EVENCAUTH, step(40));
    check("failures: hello", 0, to_answer("1rtt"));
    g_w.down_n = 500;
    g_w.end = TR_ECLOSED;
    check("failures: the link ends in the answer", TR_ECLOSED, step(40));
    check("failures:   nothing is left", 1, g_t.enc == NULL);
    srv_new("1rtt");
    check("failures: start", 1, start());
    check("failures: out of time", TR_EVENC, tr_venc_timeout(&g_t));
    check_str("failures:   the reason", "the server did not answer the handshake", tr_venc_reason());
    check("failures:   nothing is left", 1, g_t.enc == NULL);
    srv_new("1rtt");
    check("failures: start", 1, start());
    transport_close(&g_t);
    check("failures: closed in the middle", 1, g_t.enc == NULL);
}

static void t_ticket(void) {
    check("ticket: hello", 0, to_answer("0rtt"));
    check("ticket: a full handshake brings one", 0, step(40));
    tr_venc_close(&g_t);
    g_w.up_n = 0;
    check("ticket: the next start is done at once", 0, start());
    check("ticket:   without a byte", 0, (long)g_w.up_n);
    check("ticket:   and no handshake", 1, g_t.enc && !g_t.enc->hs);
    check("ticket: the first record", 0, tr_venc_write(&g_t, (const unsigned char *)"hi", 2));
    check("ticket:   carries it", 16 + 32 + 18 + 32 + 23, (long)g_w.up_n);
    tr_venc_close(&g_t);
}

int main(void) {
    t_steps();
    t_failures();
    t_ticket();
    va_free(&g_s.nfs);
    va_free(&g_s.wr);
    va_free(&g_s.rd);
    return unit_done("vencmatch");
}
