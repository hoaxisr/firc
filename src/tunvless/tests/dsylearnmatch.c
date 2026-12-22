#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <sched.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "unit.h"
#include "../src/desync/dsyflow.h"
#include "../src/desync/dsylearn.h"
#include "../src/desync/dsylprobe.h"
#include "../src/desync/dsyquic.h"
#include "../src/desync/dsymem.h"
#include "../src/desync/dsygolden.h"
#include "../src/desync/dsystrat.h"
#include "sockmark.h"

struct ext {
    uint16_t type;
    const uint8_t *body;
    size_t n;
};

static int exts_of(const uint8_t *h, size_t n, struct ext *out, int cap) {
    if (n < 5 + 4 + 2 + 32 + 1 || h[0] != 0x16 || h[5] != 0x01) return -1;
    size_t p = 5 + 4 + 2 + 32;
    p += 1 + h[p];
    if (p + 2 > n) return -1;
    p += 2 + ((size_t)h[p] << 8 | h[p + 1]);
    if (p + 1 > n) return -1;
    p += 1 + h[p];
    if (p + 2 > n) return -1;
    size_t end = p + 2 + ((size_t)h[p] << 8 | h[p + 1]);
    p += 2;
    if (end > n) return -1;
    int k = 0;
    while (p + 4 <= end && k < cap) {
        out[k].type = (uint16_t)(h[p] << 8 | h[p + 1]);
        out[k].n = (size_t)h[p + 2] << 8 | h[p + 3];
        out[k].body = h + p + 4;
        p += 4 + out[k].n;
        if (p > end) return -1;
        k++;
    }
    return k;
}

static const struct ext *find_ext(const struct ext *e, int n, uint16_t type) {
    for (int i = 0; i < n; i++)
        if (e[i].type == type) return &e[i];
    return NULL;
}

static void tls_probe_has_no_psk_no_early_data_no_ticket(void) {
    uint8_t h[4096];
    size_t n = 0;
    check("tls_probe: builds", 0, dsyl_tls_hello("blocked.example.com", h, sizeof h, &n));
    check("tls_probe: at least 1700 bytes", 1, n >= 1700);
    check("tls_probe: one record holds the whole hello", (long)n, 5 + ((long)h[3] << 8 | h[4]));
    struct ext e[64];
    int k = exts_of(h, n, e, 64);
    check("tls_probe: extensions parse", 1, k > 10);
    check("tls_probe: no pre_shared_key", 0, find_ext(e, k, 0x0029) != NULL);
    check("tls_probe: no early_data", 0, find_ext(e, k, 0x002a) != NULL);
    const struct ext *t = find_ext(e, k, 0x0023);
    check("tls_probe: session_ticket present", 1, t != NULL);
    check("tls_probe: session_ticket empty", 0, t ? (long)t->n : -1);
    const struct ext *a = find_ext(e, k, 0x0010);
    static const uint8_t alpn[] = {0x00, 0x0c, 0x02, 'h', '2', 0x08, 'h', 't', 't', 'p', '/', '1', '.', '1'};
    check("tls_probe: alpn length", (long)sizeof alpn, a ? (long)a->n : -1);
    if (a && a->n == sizeof alpn) check_mem("tls_probe: alpn h2,http/1.1", alpn, a->body, sizeof alpn);
    const struct ext *s = find_ext(e, k, 0x0000);
    static const char name[] = "blocked.example.com";
    check("tls_probe: sni length", (long)(5 + strlen(name)), s ? (long)s->n : -1);
    if (s && s->n == 5 + strlen(name)) {
        check("tls_probe: sni is a host_name", 0, s->body[2]);
        check_mem("tls_probe: sni is the name", name, s->body + 5, strlen(name));
    }
    uint8_t small[512];
    check("tls_probe: a small buffer fails", -1, dsyl_tls_hello("blocked.example.com", small, sizeof small, &n));
}

static void two_probes_differ_in_random_and_keys(void) {
    uint8_t a[4096], b[4096];
    size_t na = 0, nb = 0;
    check("two_probes: first builds", 0, dsyl_tls_hello("x.test", a, sizeof a, &na));
    check("two_probes: second builds", 0, dsyl_tls_hello("x.test", b, sizeof b, &nb));
    check("two_probes: randoms differ", 1, memcmp(a + 11, b + 11, 32) != 0);
    check("two_probes: session ids differ", 1, memcmp(a + 44, b + 44, 32) != 0);
    struct ext ea[64], eb[64];
    int ka = exts_of(a, na, ea, 64), kb = exts_of(b, nb, eb, 64);
    const struct ext *sa = find_ext(ea, ka, 0x0033), *sb = find_ext(eb, kb, 0x0033);
    check("two_probes: both carry key_share", 1, sa && sb);
    check("two_probes: key shares of one size", 1, sa && sb && sa->n == sb->n && sa->n > 1200);
    if (sa && sb && sa->n == sb->n) {
        check("two_probes: x25519 shares differ", 1, memcmp(sa->body + sa->n - 32, sb->body + sb->n - 32, 32) != 0);
        check("two_probes: ml-kem shares differ", 1, memcmp(sa->body + 12, sb->body + 12, 64) != 0);
    }
}

static void tls_verdict_reads_serverhello_alert_and_short(void) {
    const char *r = "";
    uint8_t hello[80] = {0x16, 0x03, 0x01, 0x00, 0x4b, 0x01, 0x00, 0x00, 0x47, 0x03, 0x03};
    uint8_t sh[80] = {0x16, 0x03, 0x03, 0x00, 0x4b, 0x02, 0x00, 0x00, 0x47, 0x03, 0x03};
    static const uint8_t al[] = {0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28};
    static const uint8_t ee[] = {0x16, 0x03, 0x03, 0x00, 0x7a, 0x08, 0x00};
    static const uint8_t ht[] = {'H', 'T', 'T', 'P', '/', '1'};
    static const uint8_t v2[] = {0x16, 0x02, 0x03, 0x00, 0x7a, 0x02};
    hello[43] = sh[43] = 32;
    memset(hello + 44, 0x5a, 32);
    memset(sh + 44, 0x5a, 32);
    sh[76] = 0x13;
    check("tls_verdict: a ServerHello wins", 1, dsyl_tls_verdict(hello, sizeof hello, sh, sizeof sh, &r));
    check("tls_verdict: six bytes of a ServerHello need more", 0, dsyl_tls_verdict(hello, sizeof hello, sh, 6, &r));
    check("tls_verdict: five bytes need more", 0, dsyl_tls_verdict(hello, sizeof hello, sh, 5, &r));
    check("tls_verdict: nothing needs more", 0, dsyl_tls_verdict(hello, sizeof hello, sh, 0, &r));
    r = "";
    sh[50] ^= 1;
    check("tls_verdict: an answer to the decoy loses", -1, dsyl_tls_verdict(hello, sizeof hello, sh, sizeof sh, &r));
    check_str("tls_verdict: an answer to the decoy names it", "decoy", r);
    r = "";
    check("tls_verdict: an alert loses", -1, dsyl_tls_verdict(hello, sizeof hello, al, sizeof al, &r));
    check_str("tls_verdict: an alert names alert", "alert", r);
    r = "";
    check("tls_verdict: another handshake message loses", -1, dsyl_tls_verdict(hello, sizeof hello, ee, sizeof ee, &r));
    check_str("tls_verdict: another handshake message is bad", "bad", r);
    r = "";
    check("tls_verdict: plain text loses", -1, dsyl_tls_verdict(hello, sizeof hello, ht, sizeof ht, &r));
    check_str("tls_verdict: plain text is bad", "bad", r);
    r = "";
    check("tls_verdict: a wrong major version loses", -1, dsyl_tls_verdict(hello, sizeof hello, v2, sizeof v2, &r));
    check_str("tls_verdict: a wrong major version is bad", "bad", r);
}

struct onstack {
    int rc;
    size_t n;
};

static void *build_on_stack(void *arg) {
    struct onstack *o = arg;
    uint8_t h[4096];
    o->rc = dsyl_tls_hello("stack.test", h, sizeof h, &o->n);
    return NULL;
}

static void probe_builds_on_a_128k_stack(void) {
    pthread_attr_t a;
    pthread_attr_init(&a);
    check("probe_on_128k: stack size accepted", 0, pthread_attr_setstacksize(&a, 128 * 1024));
    struct onstack o = {-9, 0};
    pthread_t t;
    int rc = pthread_create(&t, &a, build_on_stack, &o);
    check("probe_on_128k: thread starts", 0, rc);
    if (rc == 0) pthread_join(t, NULL);
    pthread_attr_destroy(&a);
    check("probe_on_128k: builds", 0, o.rc);
    check("probe_on_128k: full size", 1, o.n >= 1700);
}


struct qprobe {
    struct dsy_qinit qi;
    uint8_t out[2][1200];
    size_t out_n[2];
    uint8_t rec[4096 + 5];
    size_t rec_n;
    int opened;
};

static int qprobe_build(const char *sni, struct qprobe *p) {
    memset(p, 0, sizeof *p);
    if (dsyl_quic_initials(sni, &p->qi, p->out, p->out_n) != 0) return -1;
    struct dsy_qcrypto *c = calloc(1, sizeof *c);
    if (!c) return -1;
    int last = -1;
    for (int i = 0; i < 2; i++) {
        struct dsy_qinit q;
        uint8_t plain[1200];
        size_t pl = 0;
        uint64_t pn = 9;
        if (p->out_n[i] != 1200 || dsyq_parse(p->out[i], p->out_n[i], &q) != 0 ||
            dsyq_open(&q, p->out[i], p->out_n[i], plain, sizeof plain, &pl, &pn) != 0 || pn != (uint64_t)i)
            break;
        last = dsyq_crypto_add(c, plain, pl);
        if (i == 0 && last != 0) break;
        p->opened = i + 1;
    }
    if (p->opened == 2 && last == 1) {
        size_t hn = 4 + (size_t)c->ch_len;
        p->rec[0] = 0x16;
        p->rec[1] = 0x03;
        p->rec[2] = 0x01;
        p->rec[3] = (uint8_t)(hn >> 8);
        p->rec[4] = (uint8_t)hn;
        memcpy(p->rec + 5, c->buf, hn);
        p->rec_n = 5 + hn;
    }
    free(c);
    return 0;
}

static void probe_initials_open_and_reassemble_to_the_hello(void) {
    struct qprobe *p = calloc(1, sizeof *p), *p2 = calloc(1, sizeof *p2);
    check("quic_probe: builds", 0, qprobe_build("blocked.example.com", p));
    check("quic_probe: first datagram is 1200", 1200, (long)p->out_n[0]);
    check("quic_probe: second datagram is 1200", 1200, (long)p->out_n[1]);
    check("quic_probe: version 1", (long)DSYQ_V1, (long)p->qi.version);
    check("quic_probe: dcid of 8", 8, p->qi.dcid_len);
    check("quic_probe: scid of 8", 8, p->qi.scid_len);
    for (int i = 0; i < 2; i++) {
        struct dsy_qinit q;
        char what[64];
        snprintf(what, sizeof what, "quic_probe: datagram %d parses", i);
        check(what, 0, dsyq_parse(p->out[i], p->out_n[i], &q));
        snprintf(what, sizeof what, "quic_probe: datagram %d is one initial", i);
        check(what, 1200, (long)q.pkt_len);
        snprintf(what, sizeof what, "quic_probe: datagram %d carries the dcid", i);
        check(what, 1, q.dcid_len == 8 && memcmp(q.dcid, p->qi.dcid, 8) == 0);
        snprintf(what, sizeof what, "quic_probe: datagram %d carries the scid", i);
        check(what, 1, q.scid_len == 8 && memcmp(q.scid, p->qi.scid, 8) == 0);
        snprintf(what, sizeof what, "quic_probe: datagram %d has no token", i);
        check(what, 0, (long)q.token_len);
        snprintf(what, sizeof what, "quic_probe: datagram %d keys are the probe's", i);
        check(what, 1, memcmp(q.key, p->qi.key, 16) == 0 && memcmp(q.iv, p->qi.iv, 12) == 0);
    }
    check("quic_probe: both open, pn 0 then 1, hello split over them", 2, p->opened);
    check("quic_probe: the hello reassembles", 1, p->rec_n > 0);
    check("quic_probe: the hello is at least 1700 bytes", 1, p->rec_n >= 5 + 1700);
    struct ext e[64];
    int k = exts_of(p->rec, p->rec_n, e, 64);
    check("quic_probe: extensions parse", 1, k > 10);
    const struct ext *sn = find_ext(e, k, 0x0000);
    static const char name[] = "blocked.example.com";
    check("quic_probe: sni length", (long)(5 + strlen(name)), sn ? (long)sn->n : -1);
    if (sn && sn->n == 5 + strlen(name)) check_mem("quic_probe: sni is the name", name, sn->body + 5, strlen(name));
    check("quic_probe: no pre_shared_key", 0, find_ext(e, k, 0x0029) != NULL);
    check("quic_probe: no early_data", 0, find_ext(e, k, 0x002a) != NULL);
    const struct ext *ks = find_ext(e, k, 0x0033);
    check("quic_probe: post-quantum key share", 1, ks && ks->n > 1200);
    check("quic_probe: second builds", 0, qprobe_build("blocked.example.com", p2));
    check("quic_probe: dcids differ", 1, memcmp(p->qi.dcid, p2->qi.dcid, 8) != 0);
    check("quic_probe: scids differ", 1, memcmp(p->qi.scid, p2->qi.scid, 8) != 0);
    free(p);
    free(p2);
}

static int tp_find(const uint8_t *b, size_t n, uint64_t want, const uint8_t **val, size_t *vn, int *dup) {
    size_t p = 0;
    int found = 0;
    *dup = 0;
    uint64_t seen[64];
    int ns = 0;
    while (p < n) {
        uint64_t f[2];
        for (int j = 0; j < 2; j++) {
            if (p >= n) return -1;
            size_t len = (size_t)1 << (b[p] >> 6);
            if (n - p < len) return -1;
            f[j] = b[p] & 0x3f;
            for (size_t i = 1; i < len; i++) f[j] = f[j] << 8 | b[p + i];
            p += len;
        }
        if (f[1] > n - p) return -1;
        for (int i = 0; i < ns; i++) *dup += seen[i] == f[0];
        if (ns < 64) seen[ns++] = f[0];
        if (f[0] == want) {
            found++;
            *val = b + p;
            *vn = (size_t)f[1];
        }
        p += (size_t)f[1];
    }
    return found;
}

static void probe_tp_carry_the_scid_and_session_id_is_empty(void) {
    struct qprobe *p = calloc(1, sizeof *p);
    check("quic_tp: builds", 0, qprobe_build("tp.example.com", p));
    check("quic_tp: the hello reassembles", 1, p->rec_n > 5 + 4 + 2 + 32 + 1);
    if (p->rec_n > 5 + 4 + 2 + 32 + 1) check("quic_tp: legacy_session_id is empty", 0, p->rec[5 + 4 + 2 + 32]);
    struct ext e[64];
    int k = exts_of(p->rec, p->rec_n, e, 64);
    const struct ext *tp = find_ext(e, k, 0x0039);
    check("quic_tp: quic_transport_parameters present", 1, tp != NULL);
    if (tp) {
        const uint8_t *v = NULL;
        size_t vn = 0;
        int dup = 0;
        check("quic_tp: one initial_source_connection_id", 1, tp_find(tp->body, tp->n, 0x0f, &v, &vn, &dup));
        check("quic_tp: no parameter repeats", 0, dup);
        check("quic_tp: initial_source_connection_id is 8 bytes", 8, (long)vn);
        if (v && vn == 8) check_mem("quic_tp: initial_source_connection_id is the scid", p->qi.scid, v, 8);
        check("quic_tp: no original_destination_connection_id", 0, tp_find(tp->body, tp->n, 0x00, &v, &vn, &dup));
        check("quic_tp: no stateless_reset_token", 0, tp_find(tp->body, tp->n, 0x02, &v, &vn, &dup));
        check("quic_tp: initial_max_data offered", 1, tp_find(tp->body, tp->n, 0x04, &v, &vn, &dup));
        check("quic_tp: initial_max_streams_bidi offered", 1, tp_find(tp->body, tp->n, 0x08, &v, &vn, &dup));
    }
    free(p);
}

static void quic_probe_offers_tls13_only(void) {
    struct qprobe *p = calloc(1, sizeof *p);
    check("quic_tls13: builds", 0, qprobe_build("v.example.com", p));
    struct ext e[64];
    int k = exts_of(p->rec, p->rec_n, e, 64);
    const struct ext *sv = find_ext(e, k, 0x002b);
    check("quic_tls13: supported_versions present", 1, sv != NULL);
    int has13 = 0, has12 = 0;
    if (sv)
        for (size_t i = 1; i + 1 < sv->n; i += 2) {
            unsigned v = (unsigned)sv->body[i] << 8 | sv->body[i + 1];
            has13 += v == 0x0304;
            has12 += v <= 0x0303;
        }
    check("quic_tls13: offers 1.3", 1, has13);
    check("quic_tls13: offers nothing older", 0, has12);
    free(p);
}

static void quic_probe_alpn_is_h3_only(void) {
    struct qprobe *p = calloc(1, sizeof *p);
    check("quic_alpn: builds", 0, qprobe_build("a.example.com", p));
    struct ext e[64];
    int k = exts_of(p->rec, p->rec_n, e, 64);
    static const uint8_t h3[] = {0x00, 0x03, 0x02, 'h', '3'};
    const struct ext *a = find_ext(e, k, 0x0010);
    check("quic_alpn: alpn length", (long)sizeof h3, a ? (long)a->n : -1);
    if (a && a->n == sizeof h3) check_mem("quic_alpn: alpn is h3 alone", h3, a->body, sizeof h3);
    const struct ext *s = find_ext(e, k, 0x44cd);
    check("quic_alpn: alps length", (long)sizeof h3, s ? (long)s->n : -1);
    if (s && s->n == sizeof h3) check_mem("quic_alpn: alps is h3 alone", h3, s->body, sizeof h3);
    free(p);
}

static void quic_probe_fits_a_253_char_name(void) {
    char name[254];
    memset(name, 'a', 253);
    name[63] = name[127] = name[191] = '.';
    name[253] = 0;
    struct qprobe *p = calloc(1, sizeof *p);
    check("quic_253: builds", 0, qprobe_build(name, p));
    check("quic_253: both datagrams open in order", 2, p->opened);
    check("quic_253: the hello reassembles", 1, p->rec_n > 0);
    check("quic_253: the hello fits two initials", 1, p->rec_n > 0 && p->rec_n - 5 <= 1150 + 1149);
    struct ext e[64];
    int k = exts_of(p->rec, p->rec_n, e, 64);
    const struct ext *sn = find_ext(e, k, 0x0000);
    check("quic_253: sni length", 5 + 253, sn ? (long)sn->n : -1);
    if (sn && sn->n == 5 + 253) check_mem("quic_253: sni is the name", name, sn->body + 5, 253);
    free(p);
}

static void *quic_on_stack(void *arg) {
    struct onstack *o = arg;
    struct dsy_qinit qi;
    uint8_t out[2][1200];
    size_t out_n[2] = {0, 0};
    o->rc = dsyl_quic_initials("stack.test", &qi, out, out_n);
    o->n = out_n[0] + out_n[1];
    return NULL;
}

static void quic_probe_builds_on_a_128k_stack(void) {
    pthread_attr_t a;
    pthread_attr_init(&a);
    check("quic_on_128k: stack size accepted", 0, pthread_attr_setstacksize(&a, 128 * 1024));
    struct onstack o = {-9, 0};
    pthread_t t;
    int rc = pthread_create(&t, &a, quic_on_stack, &o);
    check("quic_on_128k: thread starts", 0, rc);
    if (rc == 0) pthread_join(t, NULL);
    pthread_attr_destroy(&a);
    check("quic_on_128k: builds", 0, o.rc);
    check("quic_on_128k: two full datagrams", 2400, (long)o.n);
}

static void bucket_starts_with_8_then_4_per_second(void) {
    struct dsyl_bucket b;
    dsyl_bucket_init(&b, 0);
    int free8 = 0;
    for (int i = 0; i < 8; i++) free8 += dsyl_bucket_take(&b, 0) == 0;
    check("bucket: eight takes at t=0 are free", 8, free8);
    check("bucket: the ninth at t=0 waits 250 ms", 250, (long)dsyl_bucket_take(&b, 0));
    check("bucket: waiting does not take", 250, (long)dsyl_bucket_take(&b, 0));
    int free4 = 0;
    for (int i = 0; i < 4; i++) free4 += dsyl_bucket_take(&b, 1000) == 0;
    check("bucket: four more at t=1000", 4, free4);
    check("bucket: the fifth at t=1000 waits 250 ms", 250, (long)dsyl_bucket_take(&b, 1000));
    check("bucket: t=1100 still waits 150 ms", 150, (long)dsyl_bucket_take(&b, 1100));
    check("bucket: t=1250 is free", 0, (long)dsyl_bucket_take(&b, 1250));
    check("bucket: t=1300 waits 200 ms", 200, (long)dsyl_bucket_take(&b, 1300));
}

static void bucket_never_exceeds_burst_after_idle(void) {
    struct dsyl_bucket b;
    dsyl_bucket_init(&b, 5000);
    for (int i = 0; i < 8; i++) dsyl_bucket_take(&b, 5000);
    int n = 0;
    for (int i = 0; i < 20; i++) n += dsyl_bucket_take(&b, 5000 + 3600000) == 0;
    check("bucket: an idle hour refills eight, not more", 8, n);
    check("bucket: then waits 250 ms", 250, (long)dsyl_bucket_take(&b, 5000 + 3600000));
    struct dsyl_bucket c;
    dsyl_bucket_init(&c, 7000);
    n = 0;
    for (int i = 0; i < 20; i++) n += dsyl_bucket_take(&c, 7000 + 3600000) == 0;
    check("bucket: a fresh bucket after an idle hour holds eight", 8, n);
}

static struct dsyl_backoff g_bo;

static void backoff_expires_after_30_min(void) {
    dsyl_backoff_reset(&g_bo);
    uint64_t until = 0;
    check("backoff: an unknown name is free", 0, dsyl_backoff_blocked(&g_bo, DSY_TCP, "a.test", 1000, &until));
    dsyl_backoff_fail(&g_bo, DSY_TCP, "a.test", 1000);
    check("backoff: blocked at 1 799 999 ms", 1, dsyl_backoff_blocked(&g_bo, DSY_TCP, "a.test", 1000 + 1799999, &until));
    check("backoff: until is 1 800 000 ms after the fail", 1000 + 1800000, (long)until);
    check("backoff: free at 1 800 000 ms", 0, dsyl_backoff_blocked(&g_bo, DSY_TCP, "a.test", 1000 + 1800000, &until));
    check("backoff: another name is free", 0, dsyl_backoff_blocked(&g_bo, DSY_TCP, "b.test", 2000, &until));
    check("backoff: the other proto of the name is free", 0,
          dsyl_backoff_blocked(&g_bo, DSY_QUIC, "a.test", 2000, &until));
}

static void backoff_doubles_to_8_h(void) {
    dsyl_backoff_reset(&g_bo);
    static const long dur_s[] = {1800, 3600, 7200, 14400, 28800, 28800};
    uint64_t t = 0, until = 0;
    for (int i = 0; i < 6; i++) {
        dsyl_backoff_fail(&g_bo, DSY_TCP, "d.test", t);
        char what[80];
        snprintf(what, sizeof what, "backoff: fail %d blocks %ld s", i + 1, dur_s[i]);
        int b = dsyl_backoff_blocked(&g_bo, DSY_TCP, "d.test", t, &until);
        check(what, (long)(t / 1000 + (uint64_t)dur_s[i]), b ? (long)(until / 1000) : -1);
        snprintf(what, sizeof what, "backoff: fail %d still blocks 1 ms before", i + 1);
        check(what, 1, dsyl_backoff_blocked(&g_bo, DSY_TCP, "d.test", until - 1, &until));
        t += (uint64_t)dur_s[i] * 1000;
    }
    dsyl_backoff_reset(&g_bo);
    dsyl_backoff_fail(&g_bo, DSY_TCP, "d.test", t);
    dsyl_backoff_blocked(&g_bo, DSY_TCP, "d.test", t, &until);
    check("backoff: after a reset the first fail is 1800 s again", 1800000, (long)(until - t));
}

static void backoff_table_evicts_the_soonest(void) {
    dsyl_backoff_reset(&g_bo);
    char name[32];
    uint64_t until = 0;
    for (int i = 0; i < DSYL_BACKOFF_NAMES; i++) {
        snprintf(name, sizeof name, "n%d.test", i);
        dsyl_backoff_fail(&g_bo, DSY_TCP, name, i == 5 ? 0 : 10000);
    }
    dsyl_backoff_fail(&g_bo, DSY_TCP, "late.test", 20000);
    check("backoff: a full table takes a new name", 1, dsyl_backoff_blocked(&g_bo, DSY_TCP, "late.test", 20000, &until));
    check("backoff: the soonest expiring name made room", 0,
          dsyl_backoff_blocked(&g_bo, DSY_TCP, "n5.test", 20000, &until));
    check("backoff: the others stay", 1, dsyl_backoff_blocked(&g_bo, DSY_TCP, "n4.test", 20000, &until));
}

static struct dsyl_job job_of(uint8_t proto, const char *name) {
    struct dsyl_job j;
    memset(&j, 0, sizeof j);
    j.proto = proto;
    snprintf(j.name, sizeof j.name, "%s", name);
    j.port = 443;
    return j;
}

static void queue_dedupes_by_proto_and_name(void) {
    static struct dsyl_queue q;
    memset(&q, 0, sizeof q);
    struct dsyl_job a = job_of(DSY_TCP, "a.test"), aq = job_of(DSY_QUIC, "a.test"), b = job_of(DSY_TCP, "b.test");
    check("queue: a new job queues", 1, dsyl_queue_push(&q, &a));
    check("queue: the same proto and name is a duplicate", 0, dsyl_queue_push(&q, &a));
    check("queue: QUIC of the same name queues", 1, dsyl_queue_push(&q, &aq));
    check("queue: another name queues", 1, dsyl_queue_push(&q, &b));
    check("queue: three queued", 3, q.n);
    q.run[0] = job_of(DSY_TCP, "c.test");
    q.nrun = 1;
    struct dsyl_job c = job_of(DSY_TCP, "c.test"), cq = job_of(DSY_QUIC, "c.test");
    check("queue: a running name is a duplicate", 0, dsyl_queue_push(&q, &c));
    check("queue: the other proto of a running name queues", 1, dsyl_queue_push(&q, &cq));
    check("queue: oldest first", 0, strcmp(q.v[0].name, "a.test"));
}

static void queue_full_at_16(void) {
    static struct dsyl_queue q;
    memset(&q, 0, sizeof q);
    char name[32];
    int ok = 0;
    for (int i = 0; i < 16; i++) {
        snprintf(name, sizeof name, "q%d.test", i);
        struct dsyl_job j = job_of(DSY_TCP, name);
        ok += dsyl_queue_push(&q, &j) == 1;
    }
    check("queue: sixteen queue", 16, ok);
    struct dsyl_job x = job_of(DSY_TCP, "x.test"), d = job_of(DSY_TCP, "q3.test");
    check("queue: the seventeenth is refused", -1, dsyl_queue_push(&q, &x));
    check("queue: a duplicate of a queued name is still a duplicate", 0, dsyl_queue_push(&q, &d));
    check("queue: holds sixteen", 16, q.n);
}

static const uint8_t LO[4] = {127, 0, 0, 1};

static uint16_t closed_port(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    bind(fd, (struct sockaddr *)&a, sizeof a);
    socklen_t l = sizeof a;
    getsockname(fd, (struct sockaddr *)&a, &l);
    close(fd);
    return ntohs(a.sin_port);
}

static uint64_t mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

#define WAITS 1200

static uint64_t wall_s(void) { return (uint64_t)time(NULL); }

static void sleep_ms(int ms) {
    struct timespec ts = {ms / 1000, (long)(ms % 1000) * 1000000L};
    nanosleep(&ts, NULL);
}

static int wait_ended(const char *name) {
    bool learning = true;
    uint64_t retry;
    for (int i = 0; i < WAITS; i++) {
        dsylearn_via(DSY_TCP, name, mono_ms(), &learning, &retry);
        if (!learning) return 1;
        sleep_ms(50);
    }
    return 0;
}

static int wait_score(struct dsy_mem *m, const char *name, double want) {
    for (int i = 0; i < WAITS; i++) {
        double sc = 0;
        if (dsymem_peek(m, DSY_TCP, name, 0, &sc, wall_s()) == 0 && sc > want - 1e-6 && sc < want + 1e-6) return 1;
        sleep_ms(50);
    }
    return 0;
}

static void submit_after_stop_is_a_noop(void) {
    struct dsy_mem *m = dsymem_new(64);
    uint16_t port = closed_port();
    check("submit_after_stop: the learner starts", 0, dsylearn_start(m, 0));
    check("submit_after_stop: a running learner queues", 1, dsylearn_submit(DSY_TCP, "s1.test", LO, port, mono_ms()));
    dsylearn_stop();
    check("submit_after_stop: a stopped learner queues nothing", 0,
          dsylearn_submit(DSY_TCP, "s2.test", LO, port, mono_ms()));
    sleep_ms(200);
    double sc = 0;
    dsymem_peek(m, DSY_TCP, "s2.test", 0, &sc, wall_s());
    check("submit_after_stop: nothing dialed for it", 1, sc > 0.49 && sc < 0.51);
    dsymem_free(m);
}

static void backoff_resets_on_epoch_clear_and_fallback_down(void) {
    struct dsy_mem *m = dsymem_new(64);
    dsymem_epoch_token(m, "r1");
    uint16_t port = closed_port();
    check("backoff_resets: the learner starts", 0, dsylearn_start(m, 0));
    check("backoff_resets: the first sweep queues", 1, dsylearn_submit(DSY_TCP, "r.test", LO, port, mono_ms()));
    check("backoff_resets: two refused dials end the sweep", 1, wait_score(m, "r.test", 0.25));
    check("r.test: its sweep ends", 1, wait_ended("r.test"));
    check("backoff_resets: the empty sweep blocks the name", 0, dsylearn_submit(DSY_TCP, "r.test", LO, port, mono_ms()));
    check("backoff_resets: another name still queues", 1, dsylearn_submit(DSY_TCP, "r2.test", LO, port, mono_ms()));
    check("backoff_resets: a new route token bumps the epoch", 1, dsylearn_epoch(m, "r2"));
    check("backoff_resets: an epoch change lifts the block", 1, dsylearn_submit(DSY_TCP, "r.test", LO, port, mono_ms()));
    check("backoff_resets: the second sweep ends", 1, wait_score(m, "r.test", 0.25));
    check("r.test: its sweep ends", 1, wait_ended("r.test"));
    check("backoff_resets: blocked again", 0, dsylearn_submit(DSY_TCP, "r.test", LO, port, mono_ms()));
    check("backoff_resets: the same token is no epoch change", 0, dsylearn_epoch(m, "r2"));
    check("backoff_resets: no change keeps the block", 0, dsylearn_submit(DSY_TCP, "r.test", LO, port, mono_ms()));
    dsylearn_clear(m);
    check("backoff_resets: a clear lifts the block", 1, dsylearn_submit(DSY_TCP, "r.test", LO, port, mono_ms()));
    check("backoff_resets: the third sweep ends", 1, wait_score(m, "r.test", 0.25));
    check("r.test: its sweep ends", 1, wait_ended("r.test"));
    check("backoff_resets: blocked a third time", 0, dsylearn_submit(DSY_TCP, "r.test", LO, port, mono_ms()));
    dsylearn_fallback_down();
    check("backoff_resets: a fallback down lifts the block", 1, dsylearn_submit(DSY_TCP, "r.test", LO, port, mono_ms()));
    dsylearn_stop();
    dsymem_free(m);
}

static pthread_mutex_t g_gmu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_gcv = PTHREAD_COND_INITIALIZER;
static int g_gate_open, g_held;

static void *answer(void *arg) {
    int c = (int)(intptr_t)arg;
    uint8_t buf[8192];
    size_t got = 0;
    while (got < 5 || (got < 5u + (size_t)(buf[3] << 8 | buf[4]) && got < sizeof buf)) {
        ssize_t r = recv(c, buf + got, sizeof buf - got, 0);
        if (r <= 0) break;
        got += (size_t)r;
    }
    pthread_mutex_lock(&g_gmu);
    g_held++;
    pthread_cond_broadcast(&g_gcv);
    while (!g_gate_open) pthread_cond_wait(&g_gcv, &g_gmu);
    pthread_mutex_unlock(&g_gmu);
    uint8_t sh[80] = {0x16, 0x03, 0x03, 0x00, 0x4b, 0x02, 0x00, 0x00, 0x47, 0x03, 0x03};
    memcpy(sh + 43, buf + 43, 33);
    sh[76] = 0x13;
    send(c, sh, sizeof sh, MSG_NOSIGNAL);
    sleep_ms(100);
    close(c);
    return NULL;
}

static void *listener(void *arg) {
    int s = (int)(intptr_t)arg;
    for (;;) {
        int c = accept(s, NULL, NULL);
        if (c < 0) return NULL;
        pthread_t t;
        pthread_create(&t, NULL, answer, (void *)(intptr_t)c);
        pthread_detach(t);
    }
}

static int wait_held(int n) {
    pthread_mutex_lock(&g_gmu);
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += 60;
    while (g_held < n)
        if (pthread_cond_timedwait(&g_gcv, &g_gmu, &ts) != 0) break;
    int ok = g_held >= n;
    pthread_mutex_unlock(&g_gmu);
    return ok;
}

static void gate(int open) {
    pthread_mutex_lock(&g_gmu);
    g_gate_open = open;
    if (!open) g_held = 0;
    pthread_cond_broadcast(&g_gcv);
    pthread_mutex_unlock(&g_gmu);
}

static int wait_learned(struct dsy_mem *m, const char *name) {
    uint8_t id;
    for (int i = 0; i < WAITS; i++) {
        if (dsymem_learned(m, DSY_TCP, name, wall_s(), &id)) return 1;
        sleep_ms(50);
    }
    return 0;
}

static int learned(struct dsy_mem *m, const char *name) {
    uint8_t id;
    return dsymem_learned(m, DSY_TCP, name, wall_s(), &id);
}

static uint16_t start_listener(int *sfd) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    bind(s, (struct sockaddr *)&a, sizeof a);
    socklen_t l = sizeof a;
    getsockname(s, (struct sockaddr *)&a, &l);
    listen(s, 16);
    pthread_t lt;
    pthread_create(&lt, NULL, listener, (void *)(intptr_t)s);
    pthread_detach(lt);
    *sfd = s;
    return ntohs(a.sin_port);
}

static void stop_listener(int s) {
    shutdown(s, SHUT_RDWR);
    close(s);
}

static void epoch_and_clear_bump_the_generation_and_drop_the_queue(void) {
    int s;
    uint16_t port = start_listener(&s);

    struct dsy_mem *m = dsymem_new(64);
    dsymem_epoch_token(m, "g1");
    check("generation: the learner starts", 0, dsylearn_start(m, 0));
    gate(0);
    check("generation: A queues", 1, dsylearn_submit(DSY_TCP, "a.test", LO, port, mono_ms()));
    check("generation: B queues", 1, dsylearn_submit(DSY_TCP, "b.test", LO, port, mono_ms()));
    check("generation: both workers wait on the server", 1, wait_held(2));
    check("generation: C queues behind them", 1, dsylearn_submit(DSY_TCP, "c.test", LO, port, mono_ms()));
    check("generation: D queues behind them", 1, dsylearn_submit(DSY_TCP, "d.test", LO, port, mono_ms()));
    check("generation: C again is a duplicate", 0, dsylearn_submit(DSY_TCP, "c.test", LO, port, mono_ms()));
    check("generation: a new route token", 1, dsylearn_epoch(m, "g2"));
    check("generation: the epoch change dropped C", 1, dsylearn_submit(DSY_TCP, "c.test", LO, port, mono_ms()));
    gate(1);
    check("generation: C, queued after the change, is learned", 1, wait_learned(m, "c.test"));
    sleep_ms(300);
    check("generation: A's answer after the change is dropped", 0, learned(m, "a.test"));
    check("generation: B's answer after the change is dropped", 0, learned(m, "b.test"));
    check("generation: D, dropped from the queue, never ran", 0, learned(m, "d.test"));

    gate(0);
    check("generation: E queues", 1, dsylearn_submit(DSY_TCP, "e.test", LO, port, mono_ms()));
    check("generation: F queues", 1, dsylearn_submit(DSY_TCP, "f.test", LO, port, mono_ms()));
    check("generation: both workers wait again", 1, wait_held(2));
    check("generation: G queues behind them", 1, dsylearn_submit(DSY_TCP, "g.test", LO, port, mono_ms()));
    dsylearn_clear(m);
    check("generation: the clear dropped G", 1, dsylearn_submit(DSY_TCP, "g.test", LO, port, mono_ms()));
    check("generation: the clear dropped C's win", 0, learned(m, "c.test"));
    gate(1);
    check("generation: G, queued after the clear, is learned", 1, wait_learned(m, "g.test"));
    sleep_ms(300);
    check("generation: E's answer after the clear is dropped", 0, learned(m, "e.test"));
    check("generation: F's answer after the clear is dropped", 0, learned(m, "f.test"));
    dsylearn_stop();
    dsymem_free(m);
    stop_listener(s);
}

static int changed_has(const struct dsyl_changed *c, size_t n, uint8_t proto, const char *name) {
    int k = 0;
    for (size_t i = 0; i < n; i++) k += c[i].proto == proto && strcmp(c[i].name, name) == 0;
    return k;
}

static void via_follows_the_queue_the_sweep_and_the_backoff(void) {
    static struct dsyl_changed c[DSYL_BACKOFF_NAMES];
    int s;
    uint16_t port = start_listener(&s);
    struct dsy_mem *m = dsymem_new(64);
    dsymem_epoch_token(m, "v1");
    check("via: the learner starts", 0, dsylearn_start(m, 0));
    dsylearn_take_changed(c, DSYL_BACKOFF_NAMES);
    gate(0);
    bool learning = false;
    uint64_t retry = 1;
    check("via: nothing known", 0, dsylearn_via(DSY_TCP, "a.test", mono_ms(), &learning, &retry));
    check("via: nothing known is neither learning nor waiting", 1, !learning && retry == 0);
    dsylearn_submit(DSY_TCP, "a.test", LO, port, mono_ms());
    dsylearn_submit(DSY_TCP, "b.test", LO, port, mono_ms());
    check("via: both workers wait on the server", 1, wait_held(2));
    dsylearn_submit(DSY_TCP, "c.test", LO, port, mono_ms());
    check("via: a running sweep", 1, dsylearn_via(DSY_TCP, "a.test", mono_ms(), &learning, &retry));
    check("via: a running sweep is learning", 1, learning && retry == 0);
    learning = false;
    check("via: a queued sweep", 1, dsylearn_via(DSY_TCP, "c.test", mono_ms(), &learning, &retry));
    check("via: a queued sweep is learning", 1, learning);
    check("via: quic of the name is not", 0, dsylearn_via(DSY_QUIC, "a.test", mono_ms(), &learning, &retry));
    check("via: and says so", 0, learning);
    size_t n = dsylearn_take_changed(c, DSYL_BACKOFF_NAMES);
    check("via: three queued names changed", 3, (long)n);
    check("via: each once", 3, changed_has(c, n, DSY_TCP, "a.test") + changed_has(c, n, DSY_TCP, "b.test") +
                                   changed_has(c, n, DSY_TCP, "c.test"));
    check("via: a take empties the changes", 0, (long)dsylearn_take_changed(c, DSYL_BACKOFF_NAMES));
    gate(1);
    check("via: c is learned", 1, wait_learned(m, "c.test"));
    check("via: every sweep ends", 3, wait_ended("a.test") + wait_ended("b.test") + wait_ended("c.test"));
    check("via: an ended sweep is not learning", 0, dsylearn_via(DSY_TCP, "c.test", mono_ms(), &learning, &retry));
    n = dsylearn_take_changed(c, DSYL_BACKOFF_NAMES);
    check("via: every ended sweep changed", 3, changed_has(c, n, DSY_TCP, "a.test") + changed_has(c, n, DSY_TCP, "b.test") +
                                               changed_has(c, n, DSY_TCP, "c.test"));
    uint16_t shut = closed_port();
    dsylearn_submit(DSY_TCP, "r.test", LO, shut, mono_ms());
    check("via: the refused sweep ends", 1, wait_score(m, "r.test", 0.25));
    check("r.test: its sweep ends", 1, wait_ended("r.test"));
    uint64_t now = wall_s();
    check("via: an empty sweep", 1, dsylearn_via(DSY_TCP, "r.test", mono_ms(), &learning, &retry));
    check("via: waits, not learning", 0, learning);
    check("via: retryAt within 1800 s of now", 1, retry >= now + 1795 && retry <= now + 1805);
    n = dsylearn_take_changed(c, DSYL_BACKOFF_NAMES);
    check("via: the empty sweep changed", 1, changed_has(c, n, DSY_TCP, "r.test"));
    dsylearn_fallback_down();
    check("via: a fallback down lifts the wait", 0, dsylearn_via(DSY_TCP, "r.test", mono_ms(), &learning, &retry));
    check("via: no retryAt", 0, (long)retry);
    n = dsylearn_take_changed(c, DSYL_BACKOFF_NAMES);
    check("via: the lifted wait changed", 1, changed_has(c, n, DSY_TCP, "r.test"));
    dsylearn_stop();
    dsymem_free(m);
    stop_listener(s);
}

static void a_clear_or_epoch_drops_the_changes(void) {
    static struct dsyl_changed c[DSYL_BACKOFF_NAMES];
    struct dsy_mem *m = dsymem_new(64);
    dsymem_epoch_token(m, "c1");
    uint16_t port = closed_port();
    check("changes: the learner starts", 0, dsylearn_start(m, 0));
    dsylearn_submit(DSY_TCP, "k.test", LO, port, mono_ms());
    dsylearn_clear(m);
    check("changes: a clear drops them", 0, (long)dsylearn_take_changed(c, DSYL_BACKOFF_NAMES));
    dsylearn_submit(DSY_TCP, "e.test", LO, port, mono_ms());
    dsylearn_epoch(m, "c2");
    check("changes: an epoch change drops them", 0, (long)dsylearn_take_changed(c, DSYL_BACKOFF_NAMES));
    dsylearn_stop();
    dsymem_free(m);
}

static void changes_overflow_sets_a_flag_the_take_clears(void) {
    static struct dsyl_changes c;
    static struct dsyl_changed out[DSYL_BACKOFF_NAMES + 8];
    memset(&c, 0, sizeof c);
    char name[32];
    for (int i = 0; i < DSYL_BACKOFF_NAMES; i++) {
        snprintf(name, sizeof name, "n%d.test", i);
        dsyl_changes_add(&c, DSY_TCP, name);
    }
    check("overflow: 128 names fit", DSYL_BACKOFF_NAMES, c.n);
    check("overflow: not yet over", 0, c.over);
    dsyl_changes_add(&c, DSY_TCP, "n5.test");
    check("overflow: a listed name is no overflow", 0, c.over);
    dsyl_changes_add(&c, DSY_QUIC, "n5.test");
    check("overflow: the 129th name sets the flag", 1, c.over);
    check("overflow: and is not listed", DSYL_BACKOFF_NAMES, c.n);
    bool over = false;
    check("overflow: the take returns the 128", DSYL_BACKOFF_NAMES,
          (long)dsyl_changes_take(&c, out, DSYL_BACKOFF_NAMES + 8, &over));
    check("overflow: and reports the flag", 1, over);
    check("overflow: the next take is empty", 0, (long)dsyl_changes_take(&c, out, DSYL_BACKOFF_NAMES + 8, &over));
    check("overflow: and the flag is clear", 0, over);
}

static int has_row(const struct dsy_top *t, size_t n, const char *host) {
    int k = 0;
    for (size_t i = 0; i < n; i++) k += strcmp(t[i].host, host) == 0;
    return k;
}

static void card_rows_after_overflow_add_the_recent_rows(void) {
    static struct dsy_top rows[64];
    struct dsy_mem *m = dsymem_new(64);
    dsymem_epoch_token(m, "o1");
    uint64_t now = wall_s();
    dsymem_record(m, DSY_TCP, "a.test", 1, 0, 0, "reset", now);
    dsymem_record(m, DSY_TCP, "b.test", 2, 1, 5, "ok", now);
    dsymem_take_changed(m, rows, 64, now);
    check("card overflow: nothing changed, nothing listed", 0, (long)dsyl_card_rows(m, NULL, 0, false, rows, 64, 16, now));
    dsymem_record(m, DSY_TCP, "c.test", 3, 0, 0, "reset", now);
    size_t n = dsyl_card_rows(m, NULL, 0, true, rows, 64, 16, now);
    check("card overflow: the changed row and the recent ones", 3, (long)n);
    check("card overflow: each once", 3, has_row(rows, n, "a.test") + has_row(rows, n, "b.test") + has_row(rows, n, "c.test"));
    check("card overflow: without the flag only changes", 0, (long)dsyl_card_rows(m, NULL, 0, false, rows, 64, 16, now));
    dsymem_free(m);
}

static uint16_t g_hook_port;

static void submit_x(void) { dsylearn_submit(DSY_TCP, "x.test", LO, g_hook_port, mono_ms()); }

static void card_takes_learner_changes_before_memory(void) {
    static struct dsy_top rows[256];
    int s;
    g_hook_port = start_listener(&s);
    struct dsy_mem *m = dsymem_new(64);
    dsymem_epoch_token(m, "h1");
    check("card order: the learner starts", 0, dsylearn_start(m, 0));
    gate(0);
    dsylearn_submit(DSY_TCP, "a.test", LO, g_hook_port, mono_ms());
    dsylearn_submit(DSY_TCP, "b.test", LO, g_hook_port, mono_ms());
    check("card order: both workers wait on the server", 1, wait_held(2));
    dsylearn_card(m, rows, 256, 64, wall_s());
    dsymem_record(m, DSY_TCP, "x.test", 4, 0, 0, "reset", wall_s());
    dsyl_card_hook = submit_x;
    size_t n = dsylearn_card(m, rows, 256, 64, wall_s());
    dsyl_card_hook = NULL;
    check("card order: the memory row is emitted", 1, has_row(rows, n, "x.test"));
    n = dsylearn_card(m, rows, 256, 64, wall_s());
    check("card order: a learner change made during the take reaches the next tick", 1, has_row(rows, n, "x.test"));
    gate(1);
    dsylearn_stop();
    dsymem_free(m);
    stop_listener(s);
}

static void backoff_forget_restarts_the_doubling(void) {
    dsyl_backoff_reset(&g_bo);
    uint64_t until = 0;
    dsyl_backoff_fail(&g_bo, DSY_TCP, "f.test", 0);
    dsyl_backoff_fail(&g_bo, DSY_TCP, "o.test", 0);
    dsyl_backoff_forget(&g_bo, DSY_TCP, "f.test");
    check("backoff_forget: a forgotten name is free at once", 0, dsyl_backoff_blocked(&g_bo, DSY_TCP, "f.test", 1, &until));
    check("backoff_forget: another name keeps its block", 1, dsyl_backoff_blocked(&g_bo, DSY_TCP, "o.test", 1, &until));
    dsyl_backoff_fail(&g_bo, DSY_TCP, "f.test", 1800000);
    dsyl_backoff_blocked(&g_bo, DSY_TCP, "f.test", 1800000, &until);
    check("backoff_forget: fail, forget, fail blocks 1800 s again", 1800000, (long)(until - 1800000));
    dsyl_backoff_fail(&g_bo, DSY_QUIC, "f.test", 0);
    dsyl_backoff_forget(&g_bo, DSY_TCP, "f.test");
    check("backoff_forget: forgetting TCP keeps the QUIC block", 1, dsyl_backoff_blocked(&g_bo, DSY_QUIC, "f.test", 1, &until));
}

static void queue_ignores_a_running_job_of_an_old_generation(void) {
    static struct dsyl_queue q;
    memset(&q, 0, sizeof q);
    q.run[0] = job_of(DSY_TCP, "old.test");
    q.run[0].gen = 4;
    q.nrun = 1;
    struct dsyl_job j = job_of(DSY_TCP, "old.test");
    j.gen = 4;
    check("queue_old_generation: a running job of this generation is a duplicate", 0, dsyl_queue_push(&q, &j));
    j.gen = 5;
    check("queue_old_generation: a running job of an old generation does not dedupe", 1, dsyl_queue_push(&q, &j));
}

static void a_win_forgets_the_backoff(void) {
    int s;
    uint16_t open_port = start_listener(&s);
    uint16_t shut = closed_port();
    gate(1);
    struct dsy_mem *m = dsymem_new(64);
    dsymem_record_learn(m, DSY_TCP, "w.test", 0, 1, 5, "ok", wall_s(), 0);
    check("win_forgets: the learner starts", 0, dsylearn_start(m, 0));
    check("win_forgets: the first sweep queues", 1, dsylearn_submit(DSY_TCP, "w.test", LO, shut, mono_ms()));
    check("win_forgets: two refusals end it", 1, wait_score(m, "w.test", 2.0 / 5.0));
    check("w.test: its sweep ends", 1, wait_ended("w.test"));
    check("win_forgets: the name is blocked", 0, dsylearn_submit(DSY_TCP, "w.test", LO, open_port, mono_ms()));
    check("win_forgets: past the block a sweep queues", 1,
          dsylearn_submit(DSY_TCP, "w.test", LO, open_port, mono_ms() + 1800001));
    check("win_forgets: and wins", 1, wait_learned(m, "w.test"));
    check("w.test: its sweep ends", 1, wait_ended("w.test"));
    check("win_forgets: a sweep after the win queues", 1,
          dsylearn_submit(DSY_TCP, "w.test", LO, shut, mono_ms() + 1800001));
    check("win_forgets: and ends on two refusals", 1, wait_score(m, "w.test", 3.0 / 8.0));
    check("w.test: its sweep ends", 1, wait_ended("w.test"));
    check("win_forgets: the next block is 1800 s, not 3600 s", 1,
          dsylearn_submit(DSY_TCP, "w.test", LO, shut, mono_ms() + 1800000 + 1000));
    dsylearn_stop();
    dsymem_free(m);
    stop_listener(s);
}

static int so_mark_refused(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    uint32_t mk = 0x1234;
    int r = setsockopt(fd, SOL_SOCKET, SO_MARK, &mk, sizeof mk);
    close(fd);
    return r != 0;
}

static void a_local_failure_neither_backs_off_nor_records(void) {
    if (!so_mark_refused()) {
        printf("%-62s skipped (SO_MARK allowed here)\n", "local_failure:");
        return;
    }
    struct dsy_mem *m = dsymem_new(64);
    uint16_t port = closed_port();
    transport_set_sock_mark(0x1234);
    check("local_failure: the learner starts", 0, dsylearn_start(m, 0));
    check("local_failure: a sweep queues", 1, dsylearn_submit(DSY_TCP, "loc.test", LO, port, mono_ms()));
    check("loc.test: its sweep ends", 1, wait_ended("loc.test"));
    check("local_failure: the name is not backed off", 1, dsylearn_submit(DSY_TCP, "loc.test", LO, port, mono_ms()));
    check("loc.test: its sweep ends", 1, wait_ended("loc.test"));
    double sc = 0;
    dsymem_peek(m, DSY_TCP, "loc.test", 0, &sc, wall_s());
    check("local_failure: nothing is recorded", 1, sc > 0.49 && sc < 0.51);
    dsylearn_stop();
    transport_set_sock_mark(0);
    dsymem_free(m);
}

static int learner_threads(void) {
    DIR *d = opendir("/proc/self/task");
    if (!d) return -1;
    int n = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] == '.') continue;
        char path[300], comm[32] = "";
        snprintf(path, sizeof path, "/proc/self/task/%s/comm", e->d_name);
        FILE *f = fopen(path, "r");
        if (!f) continue;
        if (fgets(comm, sizeof comm, f) && strcmp(comm, "dsylearn\n") == 0) n++;
        fclose(f);
    }
    closedir(d);
    return n;
}

static int learner_threads_after(int want, uint64_t ms) {
    uint64_t end = mono_ms() + ms;
    int n = learner_threads();
    while (n != want && mono_ms() < end) {
        usleep(10000);
        n = learner_threads();
    }
    return n;
}

static void stop_leaves_no_learner_thread(void) {
    int s;
    uint16_t port = start_listener(&s);
    struct dsy_mem *m = dsymem_new(64);
    gate(0);
    check("stop_threads: the learner starts", 0, dsylearn_start(m, 0));
    dsylearn_submit(DSY_TCP, "h1.test", LO, port, mono_ms());
    dsylearn_submit(DSY_TCP, "h2.test", LO, port, mono_ms());
    check("stop_threads: both workers wait on the server", 1, wait_held(2));
    check("stop_threads: two learner threads run", 2, learner_threads_after(2, 60000));
    uint64_t t0 = mono_ms();
    dsylearn_stop();
    uint64_t took = mono_ms() - t0;
    check("stop_threads: stop does not wait for the answer", 1, took < 4000);
    check("stop_threads: no learner thread is left", 0, learner_threads_after(0, 60000));
    dsylearn_stop();
    check("stop_threads: a second stop is harmless", 0, learner_threads_after(0, 60000));
    gate(1);
    dsymem_free(m);
    stop_listener(s);
}

static int lo_up(void) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq r;
    memset(&r, 0, sizeof r);
    snprintf(r.ifr_name, sizeof r.ifr_name, "lo");
    int rc = ioctl(fd, SIOCGIFFLAGS, &r);
    r.ifr_flags |= IFF_UP;
    if (rc == 0) rc = ioctl(fd, SIOCSIFFLAGS, &r);
    close(fd);
    return rc;
}

static int bounded_play_child(void) {
    if (unshare(CLONE_NEWUSER | CLONE_NEWNET) != 0) return 77;
    if (lo_up() != 0) return 77;
    alarm(60);
    int small = 1;
    int ls = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(ls, SOL_SOCKET, SO_RCVBUF, &small, sizeof small);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    if (bind(ls, (struct sockaddr *)&a, sizeof a) != 0 || listen(ls, 1) != 0) return 77;
    socklen_t l = sizeof a;
    getsockname(ls, (struct sockaddr *)&a, &l);
    int c = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(c, SOL_SOCKET, SO_SNDBUF, &small, sizeof small);
    if (connect(c, (struct sockaddr *)&a, sizeof a) != 0) return 77;
    int srv = accept(ls, NULL, NULL);
    if (srv < 0) return 77;
    fcntl(c, F_SETFL, fcntl(c, F_GETFL, 0) | O_NONBLOCK);
    static uint8_t junk[65536];
    for (int i = 0; i < 4096; i++) {
        ssize_t w = send(c, junk, sizeof junk, MSG_NOSIGNAL);
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
        if (w < 0) return 3;
    }
    uint8_t hello[4096];
    size_t hn = 0;
    if (dsyl_tls_hello("full.test", hello, sizeof hello, &hn) != 0) return 4;
    struct dsy_profile prof;
    if (dsy_golden(1, &prof) != 0) return 5;
    uint64_t t0 = mono_ms();
    int rc = dsyl_play_bounded(c, 0, dsy_clock(c), hello, hn, &prof);
    uint64_t took = mono_ms() - t0;
    printf("     bounded play: rc %d after %llu ms\n", rc, (unsigned long long)took);
    if (rc != -1) return 6;
    if (took < 900) return 7;
    return 0;
}

static void bounded_play_gives_up_after_1s(void) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        int rc = bounded_play_child();
        fflush(stdout);
        _exit(rc);
    }
    int st = 0;
    waitpid(pid, &st, 0);
    if (WIFEXITED(st) && WEXITSTATUS(st) == 77) {
        printf("%-62s skipped (no user namespace)\n", "bounded_play:");
        return;
    }
    check("bounded_play: a send to a full peer fails after 0.9 s or more", 0,
          WIFEXITED(st) ? WEXITSTATUS(st) : 100 + (WIFSIGNALED(st) ? WTERMSIG(st) : 0));
}

static int row_of(struct dsy_mem *m, const char *name, struct dsy_top *out) {
    struct dsy_top t[8];
    size_t n = dsymem_recent(m, t, 8, wall_s());
    for (size_t i = 0; i < n; i++)
        if (strcmp(t[i].host, name) == 0) {
            *out = t[i];
            return 1;
        }
    return 0;
}

static int user_slot_child(const char *text, int last, int wins) {
    if (unshare(CLONE_NEWUSER | CLONE_NEWNET) != 0) return 77;
    if (lo_up() != 0) return 77;
    alarm(120);
    char dir[] = "/tmp/dsylearnXXXXXX";
    char path[300];
    if (!mkdtemp(dir)) return 3;
    snprintf(path, sizeof path, "%s/seven", dir);
    FILE *f = fopen(path, "w");
    if (!f) return 3;
    fputs(text, f);
    fclose(f);
    int loaded = dsystrat_load_dir(dir);
    unlink(path);
    rmdir(dir);
    if (loaded != 1) return 4;
    int s;
    uint16_t port = start_listener(&s);
    gate(1);
    struct dsy_mem *m = dsymem_new(64);
    dsymem_record_learn(m, DSY_TCP, "us.test", 62, 1, 6000, "ok", wall_s(), 0);
    uint64_t at = wall_s();
    double before = 0, after = -1;
    if (dsymem_peek(m, DSY_TCP, "us.test", 62, &before, at) != 0) return 5;
    if (dsylearn_start(m, 0) != 0) return 5;
    if (dsylearn_submit(DSY_TCP, "us.test", LO, port, mono_ms()) != 1) return 6;
    struct dsy_top t;
    memset(&t, 0, sizeof t);
    for (int i = 0; i < WAITS && !(row_of(m, "us.test", &t) && t.id == last && (int)t.wins == wins); i++) sleep_ms(50);
    dsylearn_stop();
    dsymem_peek(m, DSY_TCP, "us.test", 62, &after, at);
    dsymem_free(m);
    stop_listener(s);
    if (t.id != last) return 7;
    if ((int)t.wins != wins) return 8;
    if (t.losses != 0) return 9;
    if (last != 62 && before != after) return 10;
    return 0;
}

static void user_slot(const char *what, const char *text, int last, int wins) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        int rc = user_slot_child(text, last, wins);
        fflush(stdout);
        _exit(rc);
    }
    int st = 0;
    waitpid(pid, &st, 0);
    if (WIFEXITED(st) && WEXITSTATUS(st) == 77) {
        printf("%-62s skipped (no user namespace)\n", what);
        return;
    }
    check(what, 0, WIFEXITED(st) ? WEXITSTATUS(st) : 100 + (WIFSIGNALED(st) ? WTERMSIG(st) : 0));
}

static void learner_plays_a_user_slot(void) {
    user_slot("user_slot: the sweep plays slot 62 first and it wins again", "--lua-desync=multisplit:pos=7", 62, 2);
    user_slot("user_slot: a decoy older than the connect is played", "--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000 --lua-desync=multisplit:pos=7", 62, 2);
    user_slot("overflow_is_a_skip_not_a_loss: the learner goes on to the plain hello", "--lua-desync=multisplit:pos=1:repeats=150", 0, 1);
    user_slot("user_slot: a strategy skipped for this hello records no loss", "--lua-desync=multidisorder:pos=-1:seqovl=600", 0, 1);
}

int main(void) {
    tls_probe_has_no_psk_no_early_data_no_ticket();
    two_probes_differ_in_random_and_keys();
    tls_verdict_reads_serverhello_alert_and_short();
    probe_builds_on_a_128k_stack();
    probe_initials_open_and_reassemble_to_the_hello();
    probe_tp_carry_the_scid_and_session_id_is_empty();
    quic_probe_offers_tls13_only();
    quic_probe_alpn_is_h3_only();
    quic_probe_fits_a_253_char_name();
    quic_probe_builds_on_a_128k_stack();
    bucket_starts_with_8_then_4_per_second();
    bucket_never_exceeds_burst_after_idle();
    backoff_expires_after_30_min();
    backoff_doubles_to_8_h();
    backoff_table_evicts_the_soonest();
    queue_dedupes_by_proto_and_name();
    queue_full_at_16();
    submit_after_stop_is_a_noop();
    backoff_resets_on_epoch_clear_and_fallback_down();
    epoch_and_clear_bump_the_generation_and_drop_the_queue();
    backoff_forget_restarts_the_doubling();
    queue_ignores_a_running_job_of_an_old_generation();
    a_win_forgets_the_backoff();
    a_local_failure_neither_backs_off_nor_records();
    stop_leaves_no_learner_thread();
    bounded_play_gives_up_after_1s();
    via_follows_the_queue_the_sweep_and_the_backoff();
    a_clear_or_epoch_drops_the_changes();
    changes_overflow_sets_a_flag_the_take_clears();
    card_rows_after_overflow_add_the_recent_rows();
    card_takes_learner_changes_before_memory();
    learner_plays_a_user_slot();
    return unit_done("dsylearnmatch");
}
