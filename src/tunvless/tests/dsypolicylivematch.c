#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "unit.h"
#include "dsy-hello.h"
#include "../src/desync/dsypolicy.h"
#undef POLICY_HOSTKEY_MAX
#undef POLICY_FORMAT_MAX_STATS
#undef POLICY_SNAPSHOT_CAP
#include "../src/desync/dsypolicy_io.h"
#include "../src/desync/dsypolicy_rt.h"
#include "../src/desync/dsydial.h"
#include "../src/desync/dsylearn.h"
#include "../src/desync/dsymem.h"
#include "../src/desync2/d2policy_adapter.h"
#include "../src/desync2/d2registry.h"
#include "../src/control.h"
#include "../src/lib/scrypto.h"
#include "firc/policy_file.h"

#ifndef D2_TEST_FIXTURE_DIR
#define D2_TEST_FIXTURE_DIR "tests/fixtures"
#endif

/* ---- learner stubs (runtime + dsydial legacy references) ----------------- */

int dsylearn_start(struct dsy_mem *mem, uint32_t mark) { (void)mem; (void)mark; return 0; }
void dsylearn_stop(void) {}
int dsylearn_submit(enum dsy_proto p, const char *name, const uint8_t addr[4], uint16_t port,
                    uint64_t now_ms) {
    (void)p; (void)name; (void)addr; (void)port; (void)now_ms;
    return 0;
}
bool dsylearn_epoch(struct dsy_mem *m, const char *token) { (void)m; (void)token; return false; }
void dsylearn_clear(struct dsy_mem *m) { (void)m; }
void dsylearn_fallback_down(void) {}
int dsylearn_via(enum dsy_proto p, const char *name, uint64_t now_ms, bool *learning,
                 uint64_t *retry_at_wall) {
    (void)p; (void)name; (void)now_ms;
    if (learning) *learning = false;
    if (retry_at_wall) *retry_at_wall = 0;
    return 0;
}
size_t dsylearn_take_changed(struct dsyl_changed *out, size_t cap) {
    (void)out; (void)cap;
    return 0;
}
size_t dsylearn_card(struct dsy_mem *m, struct dsy_top *out, size_t cap, size_t mem_cap,
                     uint64_t now_s) {
    (void)m; (void)out; (void)cap; (void)mem_cap; (void)now_s;
    return 0;
}
int dsylearn_start_provider(const struct dsyl_provider *prov, uint32_t mark) {
    (void)prov; (void)mark;
    return 0;
}
int dsylearn_configure_provider(const struct dsyl_provider *prov, uint32_t mark) {
    (void)prov; (void)mark;
    return 0;
}
int dsylearn_submit_probe(enum dsy_proto p, const char *name, const uint8_t addr[4],
                          uint16_t port, uint64_t now_ms) {
    (void)p; (void)name; (void)addr; (void)port; (void)now_ms;
    return 0;
}
int dsylearn_policy_epoch(int (*bump)(void *ud), void *ud) {
    return bump ? bump(ud) : 0;
}
int dsylearn_policy_clear(int (*wipe)(void *ud), void *ud) {
    return wipe ? wipe(ud) : -1;
}

int tr_sock_prepare(int fd) { (void)fd; return 0; }

int dsyl_tls_verdict(const uint8_t *p, size_t n, const char **reason) {
    if (n < 6) return 0;
    if (p[0] == 0x16 && p[1] == 0x03 && p[5] == 0x02) return 1;
    *reason = p[0] == 0x15 ? "alert" : "bad";
    return -1;
}

/* QUIC crypto stubs: this test drives TCP slot 0 only; dsyquic.o links
 * against the wolfSSL-backed scrypto normally provided by the full build. */
size_t sc_aead_key_len(enum sc_aead_alg a) { (void)a; return 16; }
int sc_aead_setkey(struct sc_aead *k, enum sc_aead_alg a, const unsigned char *key) {
    (void)k; (void)a; (void)key;
    return -1;
}
void sc_aead_free(struct sc_aead *k) { (void)k; }
int sc_aead_seal(struct sc_aead *k, const unsigned char nonce[12], const void *aad, size_t aad_n,
                 unsigned char *buf, size_t n, unsigned char tag[16]) {
    (void)k; (void)nonce; (void)aad; (void)aad_n; (void)buf; (void)n; (void)tag;
    return -1;
}
int sc_aead_open(struct sc_aead *k, const unsigned char nonce[12], const void *aad, size_t aad_n,
                 unsigned char *buf, size_t n, const unsigned char tag[16]) {
    (void)k; (void)nonce; (void)aad; (void)aad_n; (void)buf; (void)n; (void)tag;
    return -1;
}
void sc_wipe(void *p, size_t n) { if (p) memset(p, 0, n); }
int sc_hkdf_extract(enum sc_hash h, const void *salt, size_t salt_n, const void *ikm, size_t ikm_n,
                    unsigned char *prk) {
    (void)h; (void)salt; (void)salt_n; (void)ikm; (void)ikm_n; (void)prk;
    return -1;
}
int sc_hkdf_expand(enum sc_hash h, const void *prk, size_t prk_n, const void *info, size_t info_n,
                   unsigned char *out, size_t out_n) {
    (void)h; (void)prk; (void)prk_n; (void)info; (void)info_n; (void)out; (void)out_n;
    return -1;
}
int sc_aes_block(const unsigned char *key, size_t key_n, int decrypt, const unsigned char in[16],
                 unsigned char out[16]) {
    (void)key; (void)key_n; (void)decrypt; (void)in; (void)out;
    return -1;
}

/* ---- stack_run stub: drive the dialer directly against loopback ---------- */

static uint8_t *read_fixture(const char *name, size_t *len_out) {
    char path[512];
    snprintf(path, sizeof path, "%s/%s", D2_TEST_FIXTURE_DIR, name);
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long sz = ftell(f);
    if (sz < 0 || fseek(f, 0, SEEK_SET) != 0) { fclose(f); return NULL; }
    uint8_t *b = malloc((size_t)sz + 1u);
    if (!b) { fclose(f); return NULL; }
    size_t n = fread(b, 1u, (size_t)sz, f);
    fclose(f);
    if (n != (size_t)sz) { free(b); return NULL; }
    *len_out = n;
    return b;
}

static int make_listener(uint16_t *port_out) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = 0;
    if (bind(fd, (struct sockaddr *)&a, sizeof a) != 0 || listen(fd, 8) != 0) {
        close(fd);
        return -1;
    }
    socklen_t sl = sizeof a;
    if (getsockname(fd, (struct sockaddr *)&a, &sl) != 0) {
        close(fd);
        return -1;
    }
    *port_out = ntohs(a.sin_port);
    return fd;
}

static void set_flow_key(struct flow_key *k, uint16_t port) {
    memset(k, 0, sizeof *k);
    k->dst.b[0] = 127;
    k->dst.b[3] = 1;
    k->sport = 40000;
    k->dport = port;
    k->proto = 6;
    k->v6 = 0;
}

static struct dsypolicy_rt *g_live_rt;

int stack_run(const struct tun_cfg *tc, const struct dialer *d, stack_ready_fn ready, void *arg);
int stack_run(const struct tun_cfg *tc, const struct dialer *d, stack_ready_fn ready, void *arg) {
    (void)tc;
    (void)ready;
    (void)arg;
    if (d == NULL || d->ops == NULL) return 1;
    const struct dialer_ops *ops = d->ops;
    const void *ctx = d->ctx;
    uint16_t port = 0;
    int lfd = make_listener(&port);
    check("live listener", 1, lfd >= 0);
    if (lfd < 0) return 1;
    size_t sess_sz = ops->sess_size;
    check("live sess_size sane", 1, sess_sz > 0 && sess_sz < 4096);
    void *sess = calloc(1, sess_sz);
    void *dst = calloc(1, sess_sz);
    check("live sessions alloc", 1, sess != NULL && dst != NULL);
    struct flow_key k;
    set_flow_key(&k, port);

    /* Flow 1: plain no-op slot 0 wins on first server bytes -> win recorded. */
    check("flow1 open", 0, ops->flow_open(ctx, sess, &k, 0, 0));
    check("flow1 connect", 0, ops->connect(ctx, sess, 2));
    int cfd = accept(lfd, NULL, NULL);
    check("flow1 accepted", 1, cfd >= 0);
    check("flow1 send hello", SEND_OK,
          ops->send(ctx, sess, &k, 0, dsy_hello_rutracker, sizeof dsy_hello_rutracker));
    uint8_t hbuf[512];
    size_t hn = 0;
    while (cfd >= 0 && hn < sizeof dsy_hello_rutracker) {
        ssize_t r = recv(cfd, hbuf + hn, sizeof hbuf - hn, 0);
        if (r <= 0) break;
        hn += (size_t)r;
    }
    check("flow1 server received original flight", (long)sizeof dsy_hello_rutracker, (long)hn);
    if (hn == sizeof dsy_hello_rutracker)
        check("flow1 flight bytes identical", 1,
              memcmp(hbuf, dsy_hello_rutracker, hn) == 0);
    struct pol_ctx *pol = dsypolicy_rt_pol(g_live_rt);
    struct pol_accounting acc;
    memset(&acc, 0, sizeof acc);
    if (pol) pol_accounting(pol, &acc);
    check("flow1 stream lease active before verdict/take", 1, (long)acc.leases);
    static const uint8_t srv_hello[] = { 0x16, 0x03, 0x03, 0x00, 0x02, 0x02, 0x00 };
    if (cfd >= 0) (void)send(cfd, srv_hello, sizeof srv_hello, 0);
    unsigned char rbuf[256];
    const unsigned char *rdata = NULL;
    size_t rgot = 0;
    int rrc = 0;
    for (int tries = 0; tries < 100; tries++) {
        rrc = ops->read(sess, rbuf, sizeof rbuf, &rdata, &rgot);
        if (rrc != 0 || rgot > 0) break;
        struct timespec ts = { 0, 5 * 1000 * 1000 };
        nanosleep(&ts, NULL);
    }
    check("flow1 read server hello ok", 0, rrc);
    check("flow1 read got bytes", (long)sizeof srv_hello, (long)rgot);
    check("flow1 read data payload matches", 1, rgot == sizeof srv_hello && rdata != NULL &&
                                                  memcmp(rdata, srv_hello, rgot) == 0);
    if (pol) {
        struct pol_mem_row rows[8];
        size_t rn = pol_card_rows(pol, rows, 8, 8, (uint64_t)time(NULL));
        int saw = 0;
        for (size_t i = 0; i < rn; i++) {
            if (strcmp(rows[i].host, "rutracker.org") == 0 && rows[i].proto == 0 &&
                rows[i].engine == 1 && rows[i].has_legacy_slot == 1 &&
                rows[i].legacy_slot == 0 && rows[i].wins == 1 && rows[i].losses == 0) {
                saw = 1;
            }
        }
        check("flow1 policy recorded D1 slot0 win row", 1, saw);
    }
    ops->take(dst, sess);
    memset(&acc, 0, sizeof acc);
    if (pol) pol_accounting(pol, &acc);
    check("flow1 take releases policy stream lease", 0, (long)acc.leases);
    ops->close(dst);
    ops->close(sess);
    if (cfd >= 0) close(cfd);

    /* Flow 2: server alert 0x15 classifies as alert loss (D1 compatibility). */
    void *sess2 = calloc(1, sess_sz);
    check("flow2 session alloc", 1, sess2 != NULL);
    check("flow2 open", 0, ops->flow_open(ctx, sess2, &k, 0, 0));
    check("flow2 connect", 0, ops->connect(ctx, sess2, 2));
    cfd = accept(lfd, NULL, NULL);
    check("flow2 accepted", 1, cfd >= 0);
    check("flow2 send hello", SEND_OK,
          ops->send(ctx, sess2, &k, 0, dsy_hello_rutracker, sizeof dsy_hello_rutracker));
    hn = 0;
    while (cfd >= 0 && hn < sizeof dsy_hello_rutracker) {
        ssize_t r = recv(cfd, hbuf + hn, sizeof hbuf - hn, 0);
        if (r <= 0) break;
        hn += (size_t)r;
    }
    static const uint8_t srv_alert[] = { 0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28 };
    if (cfd >= 0) (void)send(cfd, srv_alert, sizeof srv_alert, 0);
    rgot = 0;
    for (int tries = 0; tries < 100; tries++) {
        rrc = ops->read(sess2, rbuf, sizeof rbuf, &rdata, &rgot);
        if (rrc != 0 || rgot > 0) break;
        struct timespec ts = { 0, 5 * 1000 * 1000 };
        nanosleep(&ts, NULL);
    }
    check("flow2 alert read got bytes", (long)sizeof srv_alert, (long)rgot);
    if (pol) {
        struct pol_mem_row rows[8];
        size_t rn = pol_card_rows(pol, rows, 8, 8, (uint64_t)time(NULL));
        int saw = 0;
        for (size_t i = 0; i < rn; i++) {
            if (strcmp(rows[i].host, "rutracker.org") == 0 && rows[i].wins == 1 &&
                rows[i].losses == 1) {
                saw = 1;
            }
        }
        check("flow2 alert recorded loss (wins 1 losses 1)", 1, saw);
    }
    ops->close(sess2);
    memset(&acc, 0, sizeof acc);
    if (pol) pol_accounting(pol, &acc);
    check("flow2 close releases policy stream lease", 0, (long)acc.leases);
    if (cfd >= 0) close(cfd);

    free(sess);
    free(dst);
    free(sess2);
    close(lfd);
    return 0;
}

int main(void) {
    ctl_init(0);
    size_t len = 0;
    uint8_t *bytes = read_fixture("d2_flow.snap", &len);
    check("live fixture read", 1, bytes != NULL);
    if (!bytes) return 1;
    d2_registry_t reg;
    memset(&reg, 0, sizeof reg);
    firc_strategy_error_t err;
    check("live registry load", FIRC_OK,
          d2_registry_load_bytes(bytes, len, D2_REGISTRY_GRANT_NONE, NULL, &reg, &err));
    free(bytes);
    char dir[] = "/tmp/dsypollivXXXXXX";
    check("live mkdtemp", 1, mkdtemp(dir) != NULL);
    char ppath[512], lpath[512];
    snprintf(ppath, sizeof ppath, "%s/t.policy", dir);
    snprintf(lpath, sizeof lpath, "%s/t.desync", dir);
    char why[256] = "";
    struct dsypolicy_rt *rt = NULL;
    int rc = dsypolicy_rt_init(&rt, ppath, lpath, &reg, 0, 0, 0, why, sizeof why);
    check("live policy init", 0, rc);
    if (rc != 0) printf("  why: %s\n", why);
    if (rc == 0) {
        g_live_rt = rt;
        struct tun_cfg tc;
        memset(&tc, 0, sizeof tc);
        int run_rc = desync_tunnel_run_policy(&tc, 0, 0, rt, NULL, NULL);
        check("live run_policy returned", 0, run_rc);
        dsypolicy_rt_shutdown(rt);
        dsypolicy_rt_free(rt);
        g_live_rt = NULL;
        /* After shutdown final save the win/loss entry is durable in .policy. */
        pol_io_read_opts_t ropts;
        memset(&ropts, 0, sizeof ropts);
        pol_io_doc_t doc;
        memset(&doc, 0, sizeof doc);
        char rwhy[128] = "";
        check("live final policy read", POL_IO_READ_OK,
              pol_io_read_file(ppath, &ropts, &doc, rwhy, sizeof rwhy));
        int found = 0;
        for (uint32_t i = 0; i < doc.entries_n; i++) {
            if (strcmp(doc.entries[i].key, "host:rutracker.org|route:") == 0 && doc.entries[i].stats_n >= 1) {
                for (uint16_t k = 0; k < doc.entries[i].stats_n; k++) {
                    if (doc.entries[i].stats[k].s == 1 && doc.entries[i].stats[k].n == 2 &&
                        strcmp(doc.entries[i].stats[k].reason, "alert") == 0) {
                        found = 1;
                    }
                }
            }
        }
        check("live final save persisted win+alert stats", 1, found);
        pol_io_doc_free(&doc);
    }
    d2_registry_free(&reg);
    const char *names[] = { "t.policy", "t.desync" };
    for (size_t i = 0; i < 2; i++) {
        char p[512];
        snprintf(p, sizeof p, "%s/%s", dir, names[i]);
        unlink(p);
    }
    rmdir(dir);
    return unit_done("dsypolicylivematch");
}
