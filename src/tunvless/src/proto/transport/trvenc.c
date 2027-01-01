/* VLESS encryption (mlkem768x25519plus), client side: an X25519 + ML-KEM-768 handshake and AEAD
 * records over a ready transport. A byte-exact port of Xray-core proxy/vless/encryption
 * (client.go, common.go, xor.go).
 *
 * WHERE IT SITS. Between the transport (tcp/ws/grpc/xhttp... over none/tls/reality) and the
 * VLESS header: in Xray it is `conn = encryption.Handshake(conn)` before the request is written,
 * and the request, the response and the Vision frames all travel inside this layer's records.
 * Same here: transport_open calls tr_venc_open after opening the transport, and transport_write
 * and transport_read then go through this file. The transport itself knows nothing of
 * encryption.
 *
 * ON THE WIRE (1-RTT).
 *   client: iv(16) ‖ relay... ‖ AEAD(length 1232) ‖ AEAD(ML-KEM ek ‖ X25519 pub) ‖ padding;
 *   server: AEAD(ML-KEM ct ‖ X25519 pub) ‖ AEAD(ticket) ‖ AEAD(padding length) ‖ padding;
 * then records: 23 3 3 <length 2> ‖ AEAD(data, aad = header), up to 8192 data bytes per record.
 *
 * KEYS. The relay is a chain of "pre-shared" exchanges with keys of the server known in advance
 * (nfsKey); they give the handshake AEAD. A second, ephemeral exchange (pfsKey = ML-KEM ss ‖
 * X25519 ss) gives forward secrecy. The record keys are blake3.DeriveKey(context, pfsKey ‖
 * nfsKey), and each direction's context is the message that created it (the two differ in
 * length, so the keys differ). The record cipher is AES-256-GCM with hardware AES, otherwise
 * ChaCha20-Poly1305: the client chooses, the server tries both on the first message.
 *
 * MODES. xorpub masks the X25519 key and the ML-KEM ciphertext in the relay with an AES-CTR
 * keystream (key: DeriveKey("VLESS", relay key)). random also masks the five-byte record headers
 * both ways (Xray's XorConn): the stream looks random.
 *
 * 0-RTT. The server issues a ticket (16 bytes, the first two its lifetime in seconds); a client
 * that declared 0rtt resumes with it on the next connection without ML-KEM, sending iv ‖ relay ‖
 * AEAD(ticket) together with the first record. An expired ticket, or one the server forgot, gets
 * noise back: the ticket is dropped and the connection fails with TR_EVENC0RTT (the next one does
 * a full handshake), as in Xray ("new handshake needed").
 *
 * DOES NOT BLOCK THE LOOP. The handshake runs in a connector thread and waits with poll; records
 * are read in the tunnel loop without waiting: no whole record yet means "0 bytes" (a valid
 * outcome, as with HTTP/2).
 *
 * WRITE ROLLBACK. A transport over HTTP/2 may return H2_EWINDOW ("window closed, nothing sent"),
 * and the caller repeats THE SAME bytes. So the write state (nonce counter, header keystream)
 * advances only after a successful send; otherwise the retry would carry a wrong nonce and the
 * server would close the stream. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#include <poll.h>
#include <pthread.h>

#include "transport.h"
#include "reality.h"
#include "vencp.h"
#include "tscratch.h"
#include "xconn.h"

#define REC_MAX_DATA 8192              /* data per sent record (Xray: no extra copy at the peer) */
#define REC_MAX_LEN  16640             /* max record body length accepted on receive */
#define REC_MIN_LEN  17
/* Raw input: a whole record of the largest accepted size plus room for one transport read,
 * which needs TRANSPORT_MIN_READ_CAP free (raw_fill). */
#define RBUF_CAP     (5 + REC_MAX_LEN + (16384 + 16) + 16)

static const unsigned char MAX_NONCE[12] = { 255,255,255,255,255,255,255,255,255,255,255,255 };

static __thread const char *g_reason = "";
const char *tr_venc_reason(void) { return g_reason; }
static int fail(int rc, const char *why) {
    g_reason = why;
    return rc;
}

/* ---- AEAD and keystream -------------------------------------------------------------------- */

struct v_aead {
    struct sc_aead k;
    unsigned char nonce[12];       /* the last one used (like Xray's AEAD.Nonce) */
    int ok;
};

static void nonce_inc(unsigned char n[12]) {
    for (int i = 11; i >= 0; i--)
        if (++n[i] != 0) break;
}

static void va_free(struct v_aead *a) {
    if (a->ok) sc_aead_free(&a->k);
    a->ok = 0;
}

/* NewAEAD(ctx, key, useAES): the key is blake3.DeriveKey(k, string(ctx), key). */
static int va_init(struct v_aead *a, const void *ctx, size_t ctx_n, const void *key, size_t key_n,
                   int use_aes) {
    unsigned char k[32];
    va_free(a);
    sc_blake3_derive_key(k, 32, ctx, ctx_n, key, key_n);
    memset(a->nonce, 0, 12);
    int rc = sc_aead_setkey(&a->k, use_aes ? SC_AES256_GCM : SC_CHACHA20_POLY1305, k);
    memset(k, 0, sizeof k);
    a->ok = rc == 0;
    return rc;
}

/* Seal/Open like Xray's AEAD wrapper: with nonce == NULL the counter grows BEFORE use, so the
 * first record goes with nonce 1; Xray passes MaxNonce explicitly (the server's relay answer). */
static int va_seal(struct v_aead *a, const unsigned char *fixed, const void *aad, size_t aad_n,
                   unsigned char *buf, size_t n, unsigned char tag[16]) {
    unsigned char nn[12];
    if (fixed) memcpy(nn, fixed, 12); else { nonce_inc(a->nonce); memcpy(nn, a->nonce, 12); }
    return sc_aead_seal(&a->k, nn, aad, aad_n, buf, n, tag);
}
static int va_open(struct v_aead *a, const unsigned char *fixed, const void *aad, size_t aad_n,
                   unsigned char *buf, size_t n, const unsigned char tag[16]) {
    unsigned char nn[12];
    if (fixed) memcpy(nn, fixed, 12); else { nonce_inc(a->nonce); memcpy(nn, a->nonce, 12); }
    return sc_aead_open(&a->k, nn, aad, aad_n, buf, n, tag);
}

/* NewCTR(key, iv): AES-256-CTR, the key is blake3.DeriveKey(k, "VLESS", key) ("so the key is not
 * used as is"), iv is the whole initial counter block. */
static int ctr_new(struct sc_aesctr *c, const void *key, size_t key_n, const unsigned char iv[16]) {
    unsigned char k[32];
    sc_blake3_derive_key(k, 32, "VLESS", 5, key, key_n);
    int rc = sc_aesctr_init(c, k, iv);
    memset(k, 0, sizeof k);
    return rc;
}

#define TICKETS 256
static struct ticket {
    int used;
    unsigned char id[32];
    time_t expire;
    unsigned char pfs[64];
    unsigned char ticket[16];
} g_tk[TICKETS];
static pthread_mutex_t g_tk_mu = PTHREAD_MUTEX_INITIALIZER;

static void tk_id_of(const struct tr_node *n, unsigned char id[32]) {
    const char *at[] = { n->host, n->sni, n->http_host, n->path, n->service };
    unsigned char next[32];
    sc_blake3_hash(id, n->encryption, strlen(n->encryption));
    for (size_t i = 0; i < sizeof at / sizeof *at; i++) {
        sc_blake3_derive_key(next, 32, at[i], at[i] ? strlen(at[i]) : 0, id, 32);
        memcpy(id, next, 32);
    }
    sc_blake3_derive_key(next, 32, &n->port, sizeof n->port, id, 32);
    memcpy(id, next, 32);
}

static int tk_get(const unsigned char id[32], unsigned char pfs[64], unsigned char tk[16]) {
    int ok = 0;
    pthread_mutex_lock(&g_tk_mu);
    for (int i = 0; i < TICKETS; i++)
        if (g_tk[i].used && !memcmp(g_tk[i].id, id, 32)) {
            if (time(NULL) < g_tk[i].expire) {
                memcpy(pfs, g_tk[i].pfs, 64);
                memcpy(tk, g_tk[i].ticket, 16);
                ok = 1;
            }
            break;
        }
    pthread_mutex_unlock(&g_tk_mu);
    return ok;
}

static void tk_put(const unsigned char id[32], const unsigned char pfs[64], const unsigned char tk[16],
                   unsigned seconds) {
    pthread_mutex_lock(&g_tk_mu);
    int slot = 0;
    for (int i = 0; i < TICKETS; i++) {
        if (g_tk[i].used && !memcmp(g_tk[i].id, id, 32)) {
            slot = i;
            break;
        }
        if (g_tk[i].expire < g_tk[slot].expire) slot = i;
    }
    g_tk[slot].used = 1;
    memcpy(g_tk[slot].id, id, 32);
    g_tk[slot].expire = time(NULL) + (time_t)seconds;
    memcpy(g_tk[slot].pfs, pfs, 64);
    memcpy(g_tk[slot].ticket, tk, 16);
    pthread_mutex_unlock(&g_tk_mu);
}

/* The server rejected the ticket: expire it only if it is still the one we used (another
 * connection may have got a new one by now). */
static void tk_expire(const unsigned char id[32], const unsigned char pfs[64]) {
    pthread_mutex_lock(&g_tk_mu);
    for (int i = 0; i < TICKETS; i++)
        if (g_tk[i].used && !memcmp(g_tk[i].id, id, 32) && !memcmp(g_tk[i].pfs, pfs, 64))
            g_tk[i].expire = 0;
    pthread_mutex_unlock(&g_tk_mu);
}

/* ---- connection state ---------------------------------------------------------------------- */

enum { RS_PAD = 0, RS_RAND, RS_REC };

struct venc {
    int use_aes, xor2, zero_rtt_try;
    unsigned char united[96];
    struct v_aead wr, rd;
    unsigned char tk_id[32];
    unsigned char tk_pfs[64];              /* pfsKey of the ticket in use (for tk_expire) */
    /* Receive. */
    int rs;                                /* RS_PAD, RS_RAND, RS_REC */
    size_t peer_pad;                       /* RS_PAD: server padding length with the tag */
    unsigned char *padbuf;                 /* padding is collected whole: AEAD checks it */
    size_t padbuf_n;
    unsigned char *rbuf;                   /* raw input */
    size_t rlen, rcap;
    size_t pl_off, pl_len;                 /* decrypted, not yet returned (inside rbuf) */
    size_t pl_rec;                         /* bytes of rbuf taken by this plaintext's record */
    int hdr_done;                          /* the current record's header is unmasked */
    int first_rec;                         /* 0-RTT: the first record not yet received */
    /* random mode keystream (XorConn): the next record's header mask is computed ahead, so a
     * write rollback does not move the keystream. */
    struct sc_aesctr out_ctr, in_ctr;
    int have_out_ctr, have_in_ctr;
    size_t raw_skip, raw_hdr_n;
    unsigned char raw_hdr[5];
    unsigned char out_mask[5];
    /* Send. */
    unsigned char *prewrite;               /* 0-RTT: iv ‖ relay ‖ ticket, sent with record 1 */
    size_t prewrite_n;
    struct venc_hs *hs;
};

enum { HS_HELLO, HS_ANSWER, HS_TICKET, HS_PADLEN };

struct venc_hs {
    uint8_t stage, zero_rtt;
    unsigned char *hello;
    size_t hello_n, off, lens[VENC_MAX_PAD], nl, ng, i;
    unsigned gaps[VENC_MAX_PAD];
    uint64_t at_ms;
    struct v_aead nfs_a;
    unsigned char iv[16], nfs[32], xpriv[32], pfs_key[64], ticket[16];
    unsigned char pfs_pub[1184 + 32], mlk_dk[SC_MLKEM768_DK];
};

static void hs_free(struct venc_hs *h) {
    if (!h) return;
    va_free(&h->nfs_a);
    free(h->hello);
    sc_wipe(h, sizeof *h);
    free(h);
}

static void enc_free(struct venc *e) {
    if (!e) return;
    va_free(&e->wr);
    va_free(&e->rd);
    if (e->have_out_ctr) sc_aesctr_free(&e->out_ctr);
    if (e->have_in_ctr) sc_aesctr_free(&e->in_ctr);
    memset(e->united, 0, sizeof e->united);
    free(e->rbuf);
    free(e->padbuf);
    free(e->prewrite);
    hs_free(e->hs);
    free(e);
}

static void out_mask_next(struct venc *e) {
    if (!e->xor2) return;
    static const unsigned char z[5] = {0};
    sc_aesctr_xor(&e->out_ctr, z, e->out_mask, 5);
}

/* ---- raw transport I/O ---------------------------------------------------------------------- */

static int raw_fill(struct transport *t, struct venc *e, size_t need) {
    while (e->rlen < need) {
        if (e->rcap - e->rlen < TRANSPORT_MIN_READ_CAP) return TR_EVENC;
        size_t got = 0;
        int rc = t->fr->read(t, e->rbuf + e->rlen, e->rcap - e->rlen, &got);
        if (rc) return rc;
        if (!got) return 0;
        e->rlen += got;
    }
    return 0;
}

/* Unmask the next record's header as soon as its five bytes are in the input: right after the
 * previous record is returned, not at the next read. tr_venc_pending must know whether a WHOLE
 * record is in the input, and a masked header has no readable length. Otherwise a record that
 * arrived in one segment with the previous one would sit untouched while the socket is silent,
 * i.e. forever (found in runs against Xray: one 1 MB exchange in ten stalled at the end). */
static void hdr_prepare(struct venc *e) {
    if (e->hdr_done || e->rs != RS_REC || e->rlen < 5) return;
    if (e->xor2) sc_aesctr_xor(&e->in_ctr, e->rbuf, e->rbuf, 5);
    e->hdr_done = 1;
}

static void rb_drop(struct venc *e, size_t n) {
    if (n >= e->rlen) { e->rlen = 0; return; }
    memmove(e->rbuf, e->rbuf + n, e->rlen - n);
    e->rlen -= n;
}

/* crypto.RandBetween(from, to): [from, to); a difference of 0 or 1 gives from. */
static int64_t rand_between(int64_t from, int64_t to) {
    if (from > to) { int64_t x = from; from = to; to = x; }
    int64_t d = to - from;
    if (d == 0 || d == 1) return from;
    uint64_t r = 0;
    if (xc_random((unsigned char *)&r, sizeof r) != 0) return from;
    return from + (int64_t)(r % (uint64_t)d);
}

/* ---- handshake ------------------------------------------------------------------------------ */

static const uint16_t DEF_LENS[2][3] = { { 100, 111, 1111 }, { 50, 0, 3333 } };
static const uint16_t DEF_GAPS[1][3] = { { 75, 0, 111 } };

/* CreatPadding: padding chunk lengths and the pauses between writes. */
static size_t make_padding(const struct venc_cfg *c, size_t lens[VENC_MAX_PAD], unsigned gaps[VENC_MAX_PAD],
                           size_t *nl, size_t *ng) {
    const uint16_t (*pl)[3] = c->npad_lens ? (const uint16_t (*)[3])c->lens : DEF_LENS;
    size_t npl = c->npad_lens ? c->npad_lens : 2;
    const uint16_t (*pg)[3] = c->npad_lens ? (const uint16_t (*)[3])c->gaps : DEF_GAPS;
    size_t npg = c->npad_lens ? c->npad_gaps : 1;
    size_t total = 0;
    for (size_t i = 0; i < npl; i++) {
        size_t l = 0;
        if (pl[i][0] >= rand_between(0, 100)) l = (size_t)rand_between(pl[i][1], pl[i][2]);
        lens[i] = l;
        total += l;
    }
    for (size_t i = 0; i < npg; i++) {
        unsigned g = 0;
        if (pg[i][0] >= rand_between(0, 100)) g = (unsigned)rand_between(pg[i][1], pg[i][2]);
        gaps[i] = g;
    }
    *nl = npl;
    *ng = npg;
    return total;
}

static int b64url_key(const char *s, size_t n, unsigned char *out, size_t cap) {
    char tmp[1700];
    if (n >= sizeof tmp) return -1;
    memcpy(tmp, s, n);
    tmp[n] = '\0';
    return xc_b64url_decode(tmp, out, cap);
}

static int relays(struct venc_hs *h, const struct venc_cfg *c, unsigned char *rel, unsigned char (*keys)[1184],
                  const size_t *klen, unsigned char (*h32)[32]) {
    struct sc_aesctr last;
    int have = 0, rc = 0;
    memset(&last, 0, sizeof last);
    for (unsigned j = 0; j < c->nkeys; j++) {
        size_t index = 32;
        if (klen[j] == 32) {
            unsigned char pub[32];
            if (xc_x25519_keypair(h->xpriv, pub) != 0) { rc = TR_EIO; break; }
            memcpy(rel, pub, 32);
            if (x25519_shared_ext(h->xpriv, keys[j], h->nfs) != 0) { rc = fail(TR_EVENC, "invalid X25519 relay key"); break; }
        } else {
            unsigned char rnd[SC_MLKEM768_RND];
            if (xc_random(rnd, sizeof rnd) != 0) { rc = TR_EIO; break; }
            if (sc_mlkem768_encaps(rel, h->nfs, keys[j], rnd) != 0) { rc = fail(TR_EVENC, "invalid ML-KEM relay key"); break; }
            index = 1088;
        }
        if (c->xor_mode > 0) {
            struct sc_aesctr mask;
            if (ctr_new(&mask, keys[j], klen[j], h->iv) != 0) { rc = TR_EIO; break; }
            sc_aesctr_xor(&mask, rel, rel, index);
            sc_aesctr_free(&mask);
        }
        if (have) {
            sc_aesctr_xor(&last, rel, rel, 32);
            sc_aesctr_free(&last);
            have = 0;
        }
        if (j + 1u == c->nkeys) break;
        if (ctr_new(&last, h->nfs, 32, h->iv) != 0) { rc = TR_EIO; break; }
        have = 1;
        memcpy(rel + index, h32[j + 1], 32);
        sc_aesctr_xor(&last, rel + index, rel + index, 32);
        rel += index + 32;
    }
    if (have) sc_aesctr_free(&last);
    return rc;
}

static int resume(struct venc *e, struct venc_hs *h, size_t head_n, const unsigned char pfs[64],
                  const unsigned char ticket[16]) {
    memcpy(e->united, pfs, 64);
    memcpy(e->united + 64, h->nfs, 32);
    unsigned char *p = h->hello + head_n;
    p[0] = 0;
    p[1] = 32;
    va_seal(&h->nfs_a, NULL, NULL, 0, p, 2, p + 2);
    memcpy(p + 18, ticket, 16);
    va_seal(&h->nfs_a, NULL, NULL, 0, p + 18, 16, p + 34);
    e->prewrite_n = head_n + 18 + 32;
    e->prewrite = malloc(e->prewrite_n);
    if (!e->prewrite) return TR_EIO;
    memcpy(e->prewrite, h->hello, e->prewrite_n);
    if (va_init(&e->wr, p + 18, 32, e->united, 96, e->use_aes) != 0) return TR_EIO;
    e->rs = RS_RAND;
    e->first_rec = 1;
    e->zero_rtt_try = 1;
    memcpy(e->tk_pfs, pfs, 64);
    if (!e->xor2) return 0;
    if (ctr_new(&e->out_ctr, e->united, 96, h->iv) != 0) return TR_EIO;
    e->have_out_ctr = 1;
    out_mask_next(e);
    return 0;
}

#define PFS_N (18 + 1184 + 32 + 16)

static int full(struct venc_hs *h, size_t head_n, size_t pad_n) {
    unsigned char *pfs = h->hello + head_n;
    pfs[0] = (unsigned char)((PFS_N - 18) >> 8);
    pfs[1] = (unsigned char)(PFS_N - 18);
    va_seal(&h->nfs_a, NULL, NULL, 0, pfs, 2, pfs + 2);
    unsigned char seed[SC_MLKEM768_SEED];
    if (xc_random(seed, sizeof seed) != 0 || xc_x25519_keypair(h->xpriv, h->pfs_pub + 1184) != 0 ||
        sc_mlkem768_keygen(h->pfs_pub, h->mlk_dk, seed) != 0)
        return TR_EIO;
    sc_wipe(seed, sizeof seed);
    memcpy(pfs + 18, h->pfs_pub, sizeof h->pfs_pub);
    va_seal(&h->nfs_a, NULL, NULL, 0, pfs + 18, sizeof h->pfs_pub, pfs + 18 + sizeof h->pfs_pub);
    unsigned char *pad = pfs + PFS_N;
    if (pad_n) {
        pad[0] = (unsigned char)((pad_n - 18) >> 8);
        pad[1] = (unsigned char)(pad_n - 18);
        va_seal(&h->nfs_a, NULL, NULL, 0, pad, 2, pad + 2);
        va_seal(&h->nfs_a, NULL, NULL, 0, pad + 18, pad_n - 34, pad + pad_n - 16);
    }
    h->lens[0] += head_n + PFS_N;
    return 0;
}

static int prepare(struct venc *e, struct venc_hs *h, const struct venc_cfg *c, const struct tr_node *node) {
    unsigned char (*keys)[1184] = malloc(sizeof(unsigned char[VENC_MAX_KEYS][1184]));
    if (!keys) return TR_EIO;
    int rc = 0;
    size_t klen[VENC_MAX_KEYS], head_n = 16;
    unsigned char h32[VENC_MAX_KEYS][32], pfs[64], ticket[16];
    for (unsigned j = 0; j < c->nkeys && !rc; j++) {
        int kl = b64url_key(c->key[j], c->key_len[j], keys[j], 1184);
        if (kl != 32 && kl != 1184) {
            rc = fail(TR_EVENC, "a key in the encryption string does not parse");
            break;
        }
        klen[j] = (size_t)kl;
        sc_blake3_hash(h32[j], keys[j], klen[j]);
        head_n += (kl == 32 ? 32 : 1088) + (j ? 32 : 0);
    }
    tk_id_of(node, e->tk_id);
    const int zrtt = !rc && c->zero_rtt && tk_get(e->tk_id, pfs, ticket);
    if (!rc && getenv("STEER_VENC_TRACE"))
        fprintf(stderr, "tunvless[debug] venc: %s, mode %s, %u keys, cipher %s\n",
                zrtt ? "0-RTT with ticket" : "full handshake",
                c->xor_mode == 2 ? "random" : c->xor_mode == 1 ? "xorpub" : "native", c->nkeys,
                e->use_aes ? "AES-256-GCM" : "ChaCha20-Poly1305");
    size_t pad_n = rc || zrtt ? 0 : make_padding(c, h->lens, h->gaps, &h->nl, &h->ng);
    if (!rc) {
        h->hello_n = head_n + (zrtt ? 18 + 32 : PFS_N + pad_n);
        h->hello = calloc(1, h->hello_n + 1);
        if (!h->hello || xc_random(h->iv, 16) != 0) rc = TR_EIO;
    }
    if (!rc) {
        memcpy(h->hello, h->iv, 16);
        rc = relays(h, c, h->hello + 16, keys, klen, h32);
    }
    if (!rc && va_init(&h->nfs_a, h->iv, 16, h->nfs, 32, e->use_aes) != 0) rc = TR_EIO;
    if (!rc) rc = zrtt ? resume(e, h, head_n, pfs, ticket) : full(h, head_n, pad_n);
    free(keys);
    return rc ? rc : !zrtt;
}

int tr_venc_start(struct transport *t, const struct tr_node *node) {
    struct venc_cfg c;
    const char *why = "";
    if (vencp_parse(node->encryption, &c, &why) != 0) return fail(TR_EVENC, why);
    struct venc *e = calloc(1, sizeof *e);
    if (!e) return TR_EIO;
    e->rcap = RBUF_CAP;
    e->rbuf = malloc(e->rcap);
    e->hs = calloc(1, sizeof *e->hs);
    e->use_aes = xc_cpu_has_aes();
    e->xor2 = c.xor_mode == 2;
    int rc = TR_EIO;
    if (e->rbuf && e->hs) {
        e->hs->zero_rtt = c.zero_rtt;
        rc = prepare(e, e->hs, &c, node);
    }
    if (rc < 0) {
        enc_free(e);
        return rc;
    }
    if (!rc) {
        hs_free(e->hs);
        e->hs = NULL;
    }
    t->enc = e;
    t->enc_direct = 0;
    return rc;
}

static int hs_hello(struct transport *t, struct venc_hs *h, uint64_t now, int *next_ms) {
    while (h->i < h->nl) {
        if (now < h->at_ms) {
            *next_ms = (int)(h->at_ms - now);
            return 1;
        }
        size_t l = h->lens[h->i];
        if (l > h->hello_n - h->off) return fail(TR_EVENC, "padding chunks do not add up");
        int rc = l ? t->fr->write(t, h->hello + h->off, l) : 0;
        if (rc == H2_EWINDOW) {
            *next_ms = VENC_NEEDS_ROOM;
            return 1;
        }
        if (rc) return rc;
        h->off += l;
        h->at_ms = now + (h->i < h->ng ? h->gaps[h->i] : 0);
        h->i++;
    }
    return h->off == h->hello_n ? 0 : fail(TR_EVENC, "padding chunks do not add up");
}

static int hs_answer(struct venc *e) {
    struct venc_hs *h = e->hs;
    if (va_open(&h->nfs_a, MAX_NONCE, NULL, 0, e->rbuf, 1088 + 32, e->rbuf + 1088 + 32) != 0)
        return fail(TR_EVENC, "cannot decrypt the server answer (wrong relay key?)");
    if (sc_mlkem768_decaps(h->pfs_key, h->mlk_dk, e->rbuf) != 0 ||
        x25519_shared_ext(h->xpriv, e->rbuf + 1088, h->pfs_key + 32) != 0)
        return fail(TR_EVENC, "key exchange failed");
    memcpy(e->united, h->pfs_key, 64);
    memcpy(e->united + 64, h->nfs, 32);
    if (va_init(&e->wr, h->pfs_pub, sizeof h->pfs_pub, e->united, 96, e->use_aes) != 0 ||
        va_init(&e->rd, e->rbuf, 1088 + 32, e->united, 96, e->use_aes) != 0)
        return TR_EIO;
    rb_drop(e, 1088 + 32 + 16);
    return 0;
}

static int hs_ticket(struct venc *e) {
    struct venc_hs *h = e->hs;
    memcpy(h->ticket, e->rbuf, 16);
    if (va_open(&e->rd, NULL, NULL, 0, h->ticket, 16, e->rbuf + 16) != 0)
        return fail(TR_EVENCAUTH, "server ticket failed authentication");
    rb_drop(e, 32);
    unsigned secs = ((unsigned)h->ticket[0] << 8) | h->ticket[1];
    if (h->zero_rtt && secs > 0) tk_put(e->tk_id, h->pfs_key, h->ticket, secs);
    return 0;
}

static int hs_padlen(struct venc *e) {
    struct venc_hs *h = e->hs;
    unsigned char lb[2];
    memcpy(lb, e->rbuf, 2);
    if (va_open(&e->rd, NULL, NULL, 0, lb, 2, e->rbuf + 2) != 0)
        return fail(TR_EVENCAUTH, "server padding length failed authentication");
    rb_drop(e, 18);
    e->peer_pad = ((size_t)lb[0] << 8) | lb[1];
    if (e->peer_pad < 16) return fail(TR_EVENC, "server padding is shorter than the AEAD tag");
    e->rs = RS_PAD;
    if (!e->xor2) return 0;
    if (ctr_new(&e->out_ctr, e->united, 96, h->iv) != 0) return TR_EIO;
    e->have_out_ctr = 1;
    if (ctr_new(&e->in_ctr, e->united, 96, h->ticket) != 0) return TR_EIO;
    e->have_in_ctr = 1;
    out_mask_next(e);
    return 0;
}

int tr_venc_step(struct transport *t, uint64_t now_ms, int *next_ms) {
    static const size_t need[] = { [HS_ANSWER] = 1088 + 32 + 16, [HS_TICKET] = 32, [HS_PADLEN] = 18 };
    static int (*const run[])(struct venc *) = { [HS_ANSWER] = hs_answer, [HS_TICKET] = hs_ticket, [HS_PADLEN] = hs_padlen };
    struct venc *e = t->enc;
    struct venc_hs *h = e->hs;
    int rc = 0;
    *next_ms = VENC_NEEDS_DATA;
    if (h->stage == HS_HELLO) {
        rc = hs_hello(t, h, now_ms, next_ms);
        if (rc > 0) return rc;
        h->stage = HS_ANSWER;
    }
    while (!rc && h->stage <= HS_PADLEN) {
        rc = raw_fill(t, e, need[h->stage]);
        if (!rc && e->rlen < need[h->stage]) return 1;
        if (!rc) rc = run[h->stage++](e);
    }
    if (rc) {
        tr_venc_close(t);
        return rc;
    }
    hs_free(h);
    e->hs = NULL;
    return 0;
}

int tr_venc_timeout(struct transport *t) {
    tr_venc_close(t);
    return fail(TR_EVENC, "the server did not answer the handshake");
}

int tr_venc_open(struct transport *t, const struct tr_node *node, int timeout_s) {
    const uint64_t end = tr_mono_ms() + (uint64_t)(timeout_s > 0 ? timeout_s : 10) * 1000;
    int next, rc = tr_venc_start(t, node);
    while (rc > 0) {
        uint64_t now = tr_mono_ms();
        rc = tr_venc_step(t, now, &next);
        if (rc <= 0) break;
        if (now >= end) return tr_venc_timeout(t);
        int left = end - now < 1000 ? (int)(end - now) : 1000;
        if (next >= 0) {
            poll(NULL, 0, next < left ? next : left);
        } else if (next == VENC_NEEDS_ROOM) {
            rc = transport_h2(t) ? 1 : H2_EWINDOW;
            if (rc < 0 || xconn_wait_io(t->xh.priv[0], left)) {
                tr_venc_close(t);
                return rc < 0 ? rc : TR_EIO;
            }
        } else if (!transport_has_data(t)) {
            struct pollfd p = { .fd = transport_fd(t), .events = POLLIN };
            if (poll(&p, 1, left) < 0 && errno != EINTR) {
                tr_venc_close(t);
                return TR_EIO;
            }
        }
    }
    return rc;
}

/* ---- records -------------------------------------------------------------------------------- */

struct venc_scratch { unsigned char obuf[5 + REC_MAX_DATA + 16]; };

int tr_venc_write(struct transport *t, const unsigned char *d, size_t n) {
    struct venc *e = t->enc;
    struct venc_scratch *s = ts_get(TS_VENC, sizeof(struct venc_scratch));
    if (!s) return TR_EIO;
    unsigned char *obuf = s->obuf;
    size_t done = 0;
    while (done < n) {
        size_t ch = n - done > REC_MAX_DATA ? REC_MAX_DATA : n - done;
        /* nonce and key are tentative: committed only after the send. */
        const int rekey = !memcmp(e->wr.nonce, MAX_NONCE, 12);
        unsigned char nn[12];
        memcpy(nn, e->wr.nonce, 12);
        nonce_inc(nn);
        unsigned char hdr[5] = { 23, 3, 3, (unsigned char)((ch + 16) >> 8), (unsigned char)(ch + 16) };
        memcpy(obuf, hdr, 5);
        memcpy(obuf + 5, d + done, ch);
        if (sc_aead_seal(&e->wr.k, nn, hdr, 5, obuf + 5, ch, obuf + 5 + ch) != 0) return TR_EVENCAUTH;
        size_t rec_n = 5 + ch + 16;
        unsigned char *send = obuf;
        size_t send_n = rec_n;
        unsigned char *big = NULL;
        if (e->prewrite) {                  /* iv ‖ relay ‖ ticket go with the first record */
            big = malloc(e->prewrite_n + rec_n);
            if (!big) return TR_EIO;
            memcpy(big, e->prewrite, e->prewrite_n);
            memcpy(big + e->prewrite_n, obuf, rec_n);
            send = big;
            send_n = e->prewrite_n + rec_n;
        }
        if (e->xor2) for (int i = 0; i < 5; i++) send[send_n - rec_n + (size_t)i] ^= e->out_mask[i];
        int rc = t->fr->write(t, send, send_n);
        if (rc) {
            free(big);
            /* send holds a masked header, but the state has not moved and obuf is rebuilt on
             * the retry, so nothing is spoiled. After a partial send (done > 0) a retry of the
             * same bytes would repeat the chunks already sent, so that is a hard failure. */
            return done ? TR_EIO : rc;
        }
        free(big);
        /* Sent: commit. */
        if (e->prewrite) { free(e->prewrite); e->prewrite = NULL; e->prewrite_n = 0; }
        memcpy(e->wr.nonce, nn, 12);
        out_mask_next(e);
        if (rekey) {
            /* A record whose nonce wrapped past the maximum is the last under this key: the
             * next key derives from the record itself (context: header ‖ ciphertext ‖ tag, the
             * header unmasked). */
            unsigned char plainrec[5 + REC_MAX_DATA + 16];
            memcpy(plainrec, obuf, rec_n);
            memcpy(plainrec, hdr, 5);
            if (va_init(&e->wr, plainrec, rec_n, e->united, 96, e->use_aes) != 0) return TR_EIO;
        }
        done += ch;
    }
    return 0;
}

static int body_len(const unsigned char h[5]) {
    return h[0] == 23 && h[1] == 3 && h[2] == 3 ? (h[3] << 8) | h[4] : 0;
}

static int hdr_len(const unsigned char h[5]) {
    int l = body_len(h);
    return (l < REC_MIN_LEN || l > REC_MAX_LEN) ? 0 : l;
}

static void raw_unmask(struct venc *e, unsigned char *d, size_t n) {
    for (;;) {
        size_t k = e->raw_skip < n ? e->raw_skip : n;
        e->raw_skip -= k;
        d += k;
        n -= k;
        if (!n) return;
        k = 5 - e->raw_hdr_n < n ? 5 - e->raw_hdr_n : n;
        sc_aesctr_xor(&e->in_ctr, d, d, k);
        memcpy(e->raw_hdr + e->raw_hdr_n, d, k);
        e->raw_hdr_n += k;
        d += k;
        n -= k;
        if (e->raw_hdr_n < 5) return;
        e->raw_hdr_n = 0;
        e->raw_skip = (size_t)body_len(e->raw_hdr);
    }
}

static int raw_read(struct transport *t, unsigned char *d, size_t cap, size_t *got) {
    struct venc *e = t->enc;
    if (e->hdr_done) {
        e->raw_skip = 5 + (size_t)body_len(e->rbuf);
        e->hdr_done = 0;
    }
    if (e->rlen) {
        *got = e->rlen < cap ? e->rlen : cap;
        memcpy(d, e->rbuf, *got);
        rb_drop(e, *got);
    } else {
        int rc = t->fr->read(t, d, cap, got);
        if (rc) return rc;
    }
    if (e->xor2) raw_unmask(e, d, *got);
    return 0;
}

int tr_venc_read(struct transport *t, unsigned char *d, size_t cap, size_t *got) {
    struct venc *e = t->enc;
    *got = 0;
    if (!cap) return 0;
    for (;;) {
        /* 1. Decrypted data not yet returned. */
        if (e->pl_len) {
            size_t k = e->pl_len < cap ? e->pl_len : cap;
            memcpy(d, e->rbuf + e->pl_off, k);
            e->pl_off += k;
            e->pl_len -= k;
            *got = k;
            if (!e->pl_len) { rb_drop(e, e->pl_rec); e->pl_rec = 0; e->hdr_done = 0; hdr_prepare(e); }
            return 0;
        }
        if (t->enc_direct) return raw_read(t, d, cap, got);
        /* 2. Preambles: the server's random 16 bytes (0-RTT) or its padding (1-RTT). */
        if (e->rs == RS_RAND) {
            int rc = raw_fill(t, e, 16);
            if (rc) return rc;
            if (e->rlen < 16) return 0;
            if (va_init(&e->rd, e->rbuf, 16, e->united, 96, e->use_aes) != 0) return TR_EIO;
            if (e->xor2) {
                if (ctr_new(&e->in_ctr, e->united, 96, e->rbuf) != 0) return TR_EIO;
                e->have_in_ctr = 1;
            }
            rb_drop(e, 16);
            e->rs = RS_REC;
            continue;
        }
        if (e->rs == RS_PAD) {
            if (!e->padbuf) { e->padbuf = malloc(e->peer_pad); e->padbuf_n = 0; if (!e->padbuf) return TR_EIO; }
            while (e->padbuf_n < e->peer_pad) {
                if (!e->rlen) {
                    int rc = raw_fill(t, e, 1);
                    if (rc) return rc;
                    if (!e->rlen) return 0;
                }
                size_t take = e->peer_pad - e->padbuf_n;
                if (take > e->rlen) take = e->rlen;
                memcpy(e->padbuf + e->padbuf_n, e->rbuf, take);
                e->padbuf_n += take;
                rb_drop(e, take);
            }
            if (va_open(&e->rd, NULL, NULL, 0, e->padbuf, e->peer_pad - 16, e->padbuf + e->peer_pad - 16) != 0)
                return fail(TR_EVENCAUTH, "server padding failed authentication");
            free(e->padbuf);
            e->padbuf = NULL;
            e->rs = RS_REC;
            continue;
        }
        /* 3. A record: header, body, decryption. */
        int rc = raw_fill(t, e, 5);
        if (rc) return rc;
        if (e->rlen < 5) return 0;
        hdr_prepare(e);
        int l = hdr_len(e->rbuf);
        if (!l) {
            if (e->first_rec && e->zero_rtt_try) {
                tk_expire(e->tk_id, e->tk_pfs);
                return fail(TR_EVENC0RTT, "0-RTT ticket rejected, next connect: full handshake");
            }
            return fail(TR_EVENC, "invalid record header");
        }
        rc = raw_fill(t, e, 5 + (size_t)l);
        if (rc) return rc;
        if (e->rlen < 5 + (size_t)l) return 0;
        unsigned char hdr[5];
        memcpy(hdr, e->rbuf, 5);
        const int rekey = !memcmp(e->rd.nonce, MAX_NONCE, 12);
        unsigned char nn[12];
        memcpy(nn, e->rd.nonce, 12);
        nonce_inc(nn);
        /* A record whose nonce wrapped past the maximum is the last under this key: the next key
         * derives from the record itself (header ‖ ciphertext ‖ tag, header unmasked). Copy it
         * before opening: the body is decrypted in place. */
        unsigned char *rk = NULL;
        if (rekey) {
            rk = malloc(5 + (size_t)l);
            if (!rk) return TR_EIO;
            memcpy(rk, e->rbuf, 5 + (size_t)l);
        }
        if (sc_aead_open(&e->rd.k, nn, hdr, 5, e->rbuf + 5, (size_t)l - 16, e->rbuf + 5 + l - 16) != 0) {
            free(rk);
            return fail(TR_EVENCAUTH, "cannot decrypt a record (keys out of sync)");
        }
        memcpy(e->rd.nonce, nn, 12);
        e->first_rec = 0;
        if (rk) {
            int krc = va_init(&e->rd, rk, 5 + (size_t)l, e->united, 96, e->use_aes);
            free(rk);
            if (krc != 0) return TR_EIO;
        }
        e->pl_off = 5;
        e->pl_len = (size_t)l - 16;
        e->pl_rec = 5 + (size_t)l;
        if (!e->pl_len) { rb_drop(e, e->pl_rec); e->pl_rec = 0; e->hdr_done = 0; hdr_prepare(e); continue; }
    }
}

int tr_venc_pending(const struct transport *t) {
    const struct venc *e = t->enc;
    if (!e) return 0;
    if (e->pl_len) return 1;
    if (t->enc_direct) return e->rlen > 0;
    /* A whole record is already in the input: no socket event will come for it. */
    if (e->rs == RS_REC && e->rlen >= 5 && e->hdr_done) {
        int l = hdr_len(e->rbuf);
        return l && e->rlen >= 5 + (size_t)l;
    }
    return 0;
}

void tr_venc_close(struct transport *t) {
    enc_free(t->enc);
    t->enc = NULL;
}
