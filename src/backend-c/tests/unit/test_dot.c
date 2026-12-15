#include "greatest.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include "firc/dnswire.h"
#include "firc/dot.h"
#include "firc/loop.h"

static void nap_ms(int ms)
{
    struct timespec t = {ms / 1000, (long)(ms % 1000) * 1000000L};
    nanosleep(&t, NULL);
}

static size_t make_query(uint8_t *buf, size_t cap, uint16_t qid, const char *qname)
{
    if (cap < FIRC_DNS_HEADER_LEN + 64u) { return 0; }
    memset(buf, 0, FIRC_DNS_HEADER_LEN);
    buf[0] = (uint8_t)(qid >> 8);
    buf[1] = (uint8_t)(qid & 0xffu);
    buf[2] = 0x01; /* RD */
    buf[5] = 1;    /* QDCOUNT = 1 */
    uint8_t wire[FIRC_DNS_MAX_NAME + 1];
    size_t wlen = 0;
    if (!firc_dns_name_from_text(qname, wire, &wlen)) { return 0; }
    if (FIRC_DNS_HEADER_LEN + wlen + 4u > cap) { return 0; }
    memcpy(buf + FIRC_DNS_HEADER_LEN, wire, wlen);
    size_t pos = FIRC_DNS_HEADER_LEN + wlen;
    buf[pos++] = 0;
    buf[pos++] = 1; /* TYPE A */
    buf[pos++] = 0;
    buf[pos++] = 1; /* CLASS IN */
    return pos;
}

typedef struct {
    EVP_PKEY *ca_key;
    X509 *ca_cert;
    EVP_PKEY *leaf_key;
    X509 *leaf_cert;
    char ca_path[128];
} pki_bundle_t;

static EVP_PKEY *gen_ec_key(void)
{
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    if (pctx == NULL) { return NULL; }
    EVP_PKEY *pkey = NULL;
    if (EVP_PKEY_keygen_init(pctx) == 1 &&
        EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx, NID_X9_62_prime256v1) == 1) {
        (void)EVP_PKEY_keygen(pctx, &pkey);
    }
    EVP_PKEY_CTX_free(pctx);
    return pkey;
}

static bool add_x509_ext(X509 *issuer, X509 *subj, int nid, const char *val)
{
    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, issuer, subj, NULL, NULL, 0);
    char copy[256];
    snprintf(copy, sizeof(copy), "%s", val);
    X509_EXTENSION *ext = X509V3_EXT_conf_nid(NULL, &ctx, nid, copy);
    if (ext == NULL) { return false; }
    int ok = X509_add_ext(subj, ext, -1);
    X509_EXTENSION_free(ext);
    return ok == 1;
}

static bool pki_init(pki_bundle_t *b, const char *san, long serial)
{
    memset(b, 0, sizeof(*b));
    b->ca_key = gen_ec_key();
    b->leaf_key = gen_ec_key();
    b->ca_cert = X509_new();
    b->leaf_cert = X509_new();
    if (!b->ca_key || !b->leaf_key || !b->ca_cert || !b->leaf_cert) { return false; }

    X509_set_version(b->ca_cert, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(b->ca_cert), serial);
    X509_gmtime_adj(X509_get_notBefore(b->ca_cert), -60);
    X509_gmtime_adj(X509_get_notAfter(b->ca_cert), 86400);
    X509_set_pubkey(b->ca_cert, b->ca_key);
    X509_NAME *cn = X509_get_subject_name(b->ca_cert);
    X509_NAME_add_entry_by_txt(cn, "CN", MBSTRING_ASC, (const unsigned char *)"FIRC Test CA", -1, -1, 0);
    X509_set_issuer_name(b->ca_cert, cn);
    if (!add_x509_ext(b->ca_cert, b->ca_cert, NID_basic_constraints, "critical,CA:TRUE") ||
        !add_x509_ext(b->ca_cert, b->ca_cert, NID_key_usage, "critical,keyCertSign,cRLSign")) {
        return false;
    }
    if (X509_sign(b->ca_cert, b->ca_key, EVP_sha256()) == 0) { return false; }

    X509_set_version(b->leaf_cert, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(b->leaf_cert), serial + 1);
    X509_gmtime_adj(X509_get_notBefore(b->leaf_cert), -60);
    X509_gmtime_adj(X509_get_notAfter(b->leaf_cert), 86400);
    X509_set_pubkey(b->leaf_cert, b->leaf_key);
    X509_NAME *ln = X509_get_subject_name(b->leaf_cert);
    X509_NAME_add_entry_by_txt(ln, "CN", MBSTRING_ASC, (const unsigned char *)"dot.test", -1, -1, 0);
    X509_set_issuer_name(b->leaf_cert, cn);
    if (!add_x509_ext(b->ca_cert, b->leaf_cert, NID_basic_constraints, "critical,CA:FALSE") ||
        !add_x509_ext(b->ca_cert, b->leaf_cert, NID_ext_key_usage, "serverAuth") ||
        (san != NULL && !add_x509_ext(b->ca_cert, b->leaf_cert, NID_subject_alt_name, san))) {
        return false;
    }
    if (X509_sign(b->leaf_cert, b->ca_key, EVP_sha256()) == 0) { return false; }

    snprintf(b->ca_path, sizeof(b->ca_path), "/tmp/firc-dot-ca-XXXXXX");
    int fd = mkstemp(b->ca_path);
    if (fd < 0) { return false; }
    FILE *fp = fdopen(fd, "w");
    if (fp == NULL) {
        close(fd);
        return false;
    }
    int ok = PEM_write_X509(fp, b->ca_cert);
    fclose(fp);
    return ok == 1;
}

static void pki_free(pki_bundle_t *b)
{
    if (b->ca_path[0] != '\0') { unlink(b->ca_path); }
    X509_free(b->leaf_cert);
    X509_free(b->ca_cert);
    EVP_PKEY_free(b->leaf_key);
    EVP_PKEY_free(b->ca_key);
    memset(b, 0, sizeof(*b));
}

typedef enum {
    SRV_NORMAL = 0,
    SRV_SILENT,
    SRV_TLS12_ONLY,
} srv_mode_t;

typedef struct dot_srv dot_srv_t;

typedef struct {
    pthread_t thr;
    int fd;
    dot_srv_t *s;
} srv_conn_t;

#define SRV_MAX_CONNS 16

struct dot_srv {
    int lfd;
    uint16_t port;
    SSL_CTX *ctx;
    pthread_t acceptor;
    _Atomic bool stop;
    _Atomic int accepts;
    _Atomic int handshakes;
    _Atomic int resumed;
    _Atomic int queries;
    _Atomic bool close_after_one;
    _Atomic bool eof_on_next_read;
    _Atomic int delay_ms;
    srv_mode_t mode;
    pthread_mutex_t mu;
    char last_sni[128];
    int n_conns;
    srv_conn_t conns[SRV_MAX_CONNS];
};

static bool srv_read_exact(SSL *ssl, dot_srv_t *s, uint8_t *buf, size_t n)
{
    size_t got = 0;
    while (got < n && !atomic_load(&s->stop)) {
        int r = SSL_read(ssl, buf + got, (int)(n - got));
        if (r > 0) {
            got += (size_t)r;
            continue;
        }
        int err = SSL_get_error(ssl, r);
        if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
            nap_ms(2);
            continue;
        }
        return false;
    }
    return got == n;
}

static void *srv_conn_main(void *arg)
{
    srv_conn_t *c = arg;
    dot_srv_t *s = c->s;
    SSL *ssl = SSL_new(s->ctx);
    if (ssl == NULL) {
        close(c->fd);
        return NULL;
    }
    SSL_set_fd(ssl, c->fd);
    if (SSL_accept(ssl) != 1) {
        SSL_free(ssl);
        close(c->fd);
        return NULL;
    }
    atomic_fetch_add(&s->handshakes, 1);
    if (SSL_session_reused(ssl) == 1) { atomic_fetch_add(&s->resumed, 1); }

    const char *sni = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
    pthread_mutex_lock(&s->mu);
    snprintf(s->last_sni, sizeof(s->last_sni), "%s", sni != NULL ? sni : "");
    pthread_mutex_unlock(&s->mu);

    uint8_t len_hdr[2];
    uint8_t q[4096];
    uint8_t resp[4096];
    while (!atomic_load(&s->stop)) {
        if (!srv_read_exact(ssl, s, len_hdr, 2u)) { break; }
        uint16_t flen = (uint16_t)(((uint16_t)len_hdr[0] << 8) | len_hdr[1]);
        if (flen == 0 || flen > sizeof(q)) { break; }
        if (!srv_read_exact(ssl, s, q, flen)) { break; }
        atomic_fetch_add(&s->queries, 1);

        if (atomic_exchange(&s->eof_on_next_read, false)) {
            (void)SSL_shutdown(ssl);
            break;
        }
        if (s->mode == SRV_SILENT) {
            while (!atomic_load(&s->stop)) { nap_ms(10); }
            break;
        }
        int delay = atomic_load(&s->delay_ms);
        if (delay > 0) { nap_ms(delay); }

        if (flen >= FIRC_DNS_HEADER_LEN && flen + 16u <= sizeof(resp)) {
            memcpy(resp, q, flen);
            resp[2] |= 0x81u; /* QR=1, RD */
            resp[3] |= 0x80u; /* RA=1 */
            resp[6] = 0;
            resp[7] = 1; /* ANCOUNT=1 */
            size_t p = flen;
            resp[p++] = 0xc0u;
            resp[p++] = 0x0cu; /* pointer to QNAME */
            resp[p++] = 0;
            resp[p++] = 1; /* TYPE A */
            resp[p++] = 0;
            resp[p++] = 1; /* CLASS IN */
            resp[p++] = 0;
            resp[p++] = 0;
            resp[p++] = 0;
            resp[p++] = 60; /* TTL 60 */
            resp[p++] = 0;
            resp[p++] = 4;
            resp[p++] = 203;
            resp[p++] = 0;
            resp[p++] = 113;
            resp[p++] = (uint8_t)(flen > FIRC_DNS_HEADER_LEN + 1u ? q[FIRC_DNS_HEADER_LEN + 1u] : 1u);

            uint8_t out_hdr[2] = {(uint8_t)(p >> 8), (uint8_t)(p & 0xffu)};
            (void)SSL_write(ssl, out_hdr, 2);
            (void)SSL_write(ssl, resp, (int)p);
        }
        if (atomic_load(&s->close_after_one)) {
            nap_ms(5); /* allow TLS 1.3 NewSessionTicket flush */
            (void)SSL_shutdown(ssl);
            break;
        }
    }

    SSL_free(ssl);
    close(c->fd);
    return NULL;
}

static void *srv_accept_main(void *arg)
{
    dot_srv_t *s = arg;
    while (!atomic_load(&s->stop)) {
        struct pollfd pfd = {.fd = s->lfd, .events = POLLIN};
        int r = poll(&pfd, 1, 25);
        if (r <= 0) { continue; }
        int cfd = accept(s->lfd, NULL, NULL);
        if (cfd < 0) { continue; }
        atomic_fetch_add(&s->accepts, 1);
        pthread_mutex_lock(&s->mu);
        if (s->n_conns < SRV_MAX_CONNS) {
            srv_conn_t *c = &s->conns[s->n_conns++];
            c->fd = cfd;
            c->s = s;
            pthread_create(&c->thr, NULL, srv_conn_main, c);
            cfd = -1;
        }
        pthread_mutex_unlock(&s->mu);
        if (cfd >= 0) { close(cfd); }
    }
    return NULL;
}

static bool srv_start(dot_srv_t *s, const pki_bundle_t *pki, srv_mode_t mode)
{
    memset(s, 0, sizeof(*s));
    s->mode = mode;
    pthread_mutex_init(&s->mu, NULL);
    s->ctx = SSL_CTX_new(TLS_server_method());
    if (s->ctx == NULL) { return false; }
    SSL_CTX_set_min_proto_version(s->ctx, TLS1_2_VERSION);
    if (mode == SRV_TLS12_ONLY) { SSL_CTX_set_max_proto_version(s->ctx, TLS1_2_VERSION); }
    static const unsigned char sid_ctx[] = "firc-dot-test";
    SSL_CTX_set_session_id_context(s->ctx, sid_ctx, sizeof(sid_ctx));
    SSL_CTX_set_session_cache_mode(s->ctx, SSL_SESS_CACHE_SERVER);
    if (SSL_CTX_use_certificate(s->ctx, pki->leaf_cert) != 1 ||
        SSL_CTX_use_PrivateKey(s->ctx, pki->leaf_key) != 1) {
        SSL_CTX_free(s->ctx);
        return false;
    }

    s->lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (s->lfd < 0) { return false; }
    int one = 1;
    setsockopt(s->lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sin = {0};
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    if (bind(s->lfd, (struct sockaddr *)&sin, sizeof(sin)) != 0 || listen(s->lfd, 16) != 0) {
        close(s->lfd);
        return false;
    }
    socklen_t slen = sizeof(sin);
    if (getsockname(s->lfd, (struct sockaddr *)&sin, &slen) != 0) {
        close(s->lfd);
        return false;
    }
    s->port = ntohs(sin.sin_port);
    pthread_create(&s->acceptor, NULL, srv_accept_main, s);
    return true;
}

static void srv_stop(dot_srv_t *s)
{
    atomic_store(&s->stop, true);
    if (s->lfd >= 0) { close(s->lfd); }
    pthread_join(s->acceptor, NULL);
    for (int i = 0; i < s->n_conns; i++) {
        shutdown(s->conns[i].fd, SHUT_RDWR);
        pthread_join(s->conns[i].thr, NULL);
    }
    SSL_CTX_free(s->ctx);
    pthread_mutex_destroy(&s->mu);
}

typedef struct {
    firc_loop_t *loop;
    _Atomic int pending;
    _Atomic int ok;
    firc_dot_status_t st;
    uint16_t got_id;
    uint8_t got_octet;
    uint8_t expected_first_char;
} query_res_t;

static void on_q_done(void *ud, const uint8_t *resp, size_t len, firc_dot_status_t st)
{
    query_res_t *r = ud;
    r->st = st;
    if (st == FIRC_DOT_OK && resp != NULL && len >= FIRC_DNS_HEADER_LEN + 4u) {
        r->got_id = (uint16_t)(((uint16_t)resp[0] << 8) | resp[1]);
        r->got_octet = resp[len - 1u];
        atomic_fetch_add(&r->ok, 1);
    }
    if (atomic_fetch_sub(&r->pending, 1) == 1 && r->loop != NULL) { firc_loop_stop(r->loop); }
}

static uint64_t elapsed_since_ms(const struct timespec *start)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    int64_t ns = (int64_t)(now.tv_sec - start->tv_sec) * 1000000000LL + (int64_t)(now.tv_nsec - start->tv_nsec);
    return ns > 0 ? (uint64_t)(ns / 1000000LL) : 0u;
}

static firc_loop_t *make_loop(void)
{
    firc_loop_t *loop = NULL;
    return firc_loop_create(&loop) == FIRC_OK ? loop : NULL;
}

static void stop_timer_cb(firc_loop_t *loop, void *ud)
{
    (void)ud;
    firc_loop_stop(loop);
}

static void run_loop_for_ms(firc_loop_t *loop, uint64_t ms)
{
    int tid = 0;
    (void)firc_loop_add_timer(loop, ms, 0, stop_timer_cb, NULL, &tid);
    (void)firc_loop_run(loop);
    if (tid > 0) { (void)firc_loop_del_timer(loop, tid); }
}

static void run_until_done(firc_loop_t *loop, _Atomic int *pending, uint64_t limit_ms)
{
    struct timespec start;
    clock_gettime(CLOCK_MONOTONIC, &start);
    while (atomic_load(pending) > 0) {
        if (elapsed_since_ms(&start) >= limit_ms) { break; }
        run_loop_for_ms(loop, 20);
    }
}

TEST lazy_startup_has_no_thread_or_ctx_until_first_intern(void)
{
    firc_loop_t *loop = make_loop();
    firc_dot_t *d = firc_dot_new(loop);
    ASSERT(d != NULL);
    ASSERT_FALSE(firc_dot_is_started(d));
    ASSERT_EQ((uint16_t)0, firc_dot_intern(d, "https://dns.example/dns-query"));
    firc_dot_forget_mark(d, 0x10001u);
    ASSERT_FALSE(firc_dot_is_started(d));

    uint16_t id = firc_dot_intern(d, "tls://1.1.1.1");
    ASSERT(id != 0);
    ASSERT(firc_dot_is_started(d));
    ASSERT_STR_EQ("tls://1.1.1.1", firc_dot_url(d, id));

    firc_dot_intern_begin(d);
    firc_dot_intern_end(d);
    ASSERT_EQ(NULL, firc_dot_url(d, id));

    firc_dot_free(d);
    firc_loop_destroy(loop);
    PASS();
}

TEST ip_literal_reuses_persistent_tls_connection(void)
{
    pki_bundle_t pki;
    ASSERT(pki_init(&pki, "IP:127.0.0.1,DNS:dot.test", 100));
    dot_srv_t srv;
    ASSERT(srv_start(&srv, &pki, SRV_NORMAL));

    firc_loop_t *loop = make_loop();
    firc_dot_t *d = firc_dot_new(loop);
    ASSERT_EQ(FIRC_OK, firc_dot_set_ca_file(d, pki.ca_path));

    char url[128];
    snprintf(url, sizeof(url), "tls://127.0.0.1:%u", (unsigned)srv.port);
    uint16_t id = firc_dot_intern(d, url);
    ASSERT(id != 0);

    for (uint16_t i = 0; i < 5; i++) {
        uint8_t q[128];
        size_t ql = make_query(q, sizeof(q), (uint16_t)(0x1200u + i), "alpha.test");
        query_res_t res = {.loop = loop};
        atomic_init(&res.pending, 1);
        uint64_t tk = 0;
        ASSERT_EQ(FIRC_OK, firc_dot_query(d, id, 0, q, ql, 2000, on_q_done, &res, &tk));
        run_until_done(loop, &res.pending, 3000);
        ASSERT_EQ(0, atomic_load(&res.pending));
        ASSERT_EQ(FIRC_DOT_OK, res.st);
        ASSERT_EQ((uint16_t)(0x1200u + i), res.got_id);
        ASSERT_EQ((uint8_t)'a', res.got_octet);
    }
    ASSERT_EQ(1, atomic_load(&srv.accepts));
    ASSERT_EQ(5, atomic_load(&srv.queries));

    firc_dot_free(d);
    firc_loop_destroy(loop);
    srv_stop(&srv);
    pki_free(&pki);
    PASS();
}

TEST ip_with_sni_sends_sni_and_verifies_host(void)
{
    pki_bundle_t pki;
    ASSERT(pki_init(&pki, "DNS:dot.test", 200));
    dot_srv_t srv;
    ASSERT(srv_start(&srv, &pki, SRV_NORMAL));

    firc_loop_t *loop = make_loop();
    firc_dot_t *d = firc_dot_new(loop);
    ASSERT_EQ(FIRC_OK, firc_dot_set_ca_file(d, pki.ca_path));

    char url[128];
    snprintf(url, sizeof(url), "tls://127.0.0.1:%u#dot.test", (unsigned)srv.port);
    uint16_t id = firc_dot_intern(d, url);
    ASSERT(id != 0);

    uint8_t q[128];
    size_t ql = make_query(q, sizeof(q), 0x7777u, "beta.test");
    query_res_t res = {.loop = loop};
    atomic_init(&res.pending, 1);
    uint64_t tk = 0;
    ASSERT_EQ(FIRC_OK, firc_dot_query(d, id, 0, q, ql, 2000, on_q_done, &res, &tk));
    run_until_done(loop, &res.pending, 3000);
    ASSERT_EQ(FIRC_DOT_OK, res.st);
    pthread_mutex_lock(&srv.mu);
    ASSERT_STR_EQ("dot.test", srv.last_sni);
    pthread_mutex_unlock(&srv.mu);

    firc_dot_free(d);
    firc_loop_destroy(loop);
    srv_stop(&srv);
    pki_free(&pki);
    PASS();
}

TEST pipelining_handles_parallel_queries_with_colliding_ids(void)
{
    pki_bundle_t pki;
    ASSERT(pki_init(&pki, "IP:127.0.0.1,DNS:dot.test", 300));
    dot_srv_t srv;
    ASSERT(srv_start(&srv, &pki, SRV_NORMAL));

    firc_loop_t *loop = make_loop();
    firc_dot_t *d = firc_dot_new(loop);
    ASSERT_EQ(FIRC_OK, firc_dot_set_ca_file(d, pki.ca_path));

    char url[128];
    snprintf(url, sizeof(url), "tls://127.0.0.1:%u", (unsigned)srv.port);
    uint16_t id = firc_dot_intern(d, url);
    ASSERT(id != 0);

    #define N_PIPE 24
    query_res_t res[N_PIPE];
    _Atomic int all_pending;
    atomic_init(&all_pending, N_PIPE);
    for (int i = 0; i < N_PIPE; i++) {
        memset(&res[i], 0, sizeof(res[i]));
        res[i].expected_first_char = (uint8_t)('a' + (i % 26));
        res[i].loop = loop;
        atomic_init(&res[i].pending, 1);
    }
    /* Wrapper counting total completion via individual callbacks then draining loop */
    for (int i = 0; i < N_PIPE; i++) {
        char qname[32];
        snprintf(qname, sizeof(qname), "%c%02d.pipe.test", (char)('a' + (i % 26)), i);
        uint8_t q[128];
        size_t ql = make_query(q, sizeof(q), (uint16_t)(0x4242u), qname);
        uint64_t tk = 0;
        ASSERT_EQ(FIRC_OK, firc_dot_query(d, id, 0, q, ql, 3000, on_q_done, &res[i], &tk));
        res[i].loop = NULL; /* do not stop loop early on first one */
    }
    struct timespec start;
    clock_gettime(CLOCK_MONOTONIC, &start);
    for (;;) {
        int left = 0;
        for (int i = 0; i < N_PIPE; i++) { left += atomic_load(&res[i].pending); }
        if (left == 0) { break; }
        if (elapsed_since_ms(&start) > 4000u) { break; }
        run_loop_for_ms(loop, 20);
    }
    (void)all_pending;
    for (int i = 0; i < N_PIPE; i++) {
        ASSERT_EQ(0, atomic_load(&res[i].pending));
        ASSERT_EQ(FIRC_DOT_OK, res[i].st);
        ASSERT_EQ((uint16_t)0x4242u, res[i].got_id);
        ASSERT_EQ(res[i].expected_first_char, res[i].got_octet);
    }
    ASSERT_EQ(1, atomic_load(&srv.accepts));
    ASSERT_EQ(N_PIPE, atomic_load(&srv.queries));
    #undef N_PIPE

    firc_dot_free(d);
    firc_loop_destroy(loop);
    srv_stop(&srv);
    pki_free(&pki);
    PASS();
}

static enum greatest_test_res check_session_resumption(srv_mode_t mode)
{
    pki_bundle_t pki;
    ASSERT(pki_init(&pki, "IP:127.0.0.1,DNS:dot.test", 400));
    dot_srv_t srv;
    ASSERT(srv_start(&srv, &pki, mode));
    atomic_store(&srv.close_after_one, true);

    firc_loop_t *loop = make_loop();
    firc_dot_t *d = firc_dot_new(loop);
    ASSERT_EQ(FIRC_OK, firc_dot_set_ca_file(d, pki.ca_path));

    char url[128];
    snprintf(url, sizeof(url), "tls://127.0.0.1:%u", (unsigned)srv.port);
    uint16_t id = firc_dot_intern(d, url);
    ASSERT(id != 0);

    for (int k = 0; k < 2; k++) {
        uint8_t q[128];
        size_t ql = make_query(q, sizeof(q), (uint16_t)(0x5100u + (unsigned)k), "resume.test");
        query_res_t res = {.loop = loop};
        atomic_init(&res.pending, 1);
        uint64_t tk = 0;
        ASSERT_EQ(FIRC_OK, firc_dot_query(d, id, 0x100u, q, ql, 3000, on_q_done, &res, &tk));
        run_until_done(loop, &res.pending, 3000);
        ASSERT_EQ(FIRC_DOT_OK, res.st);
        nap_ms(20);
    }
    ASSERT_EQ(2, atomic_load(&srv.accepts));
    ASSERT_EQ(1, atomic_load(&srv.resumed));

    firc_dot_free(d);
    firc_loop_destroy(loop);
    srv_stop(&srv);
    pki_free(&pki);
    PASS();
}

TEST tls13_and_tls12_session_resumption_work(void)
{
    CHECK_CALL(check_session_resumption(SRV_NORMAL));
    CHECK_CALL(check_session_resumption(SRV_TLS12_ONLY));
    PASS();
}

TEST strict_cert_verification_fails_closed(void)
{
    pki_bundle_t pki;
    ASSERT(pki_init(&pki, "DNS:dot.test", 500)); /* Note: NO IP:127.0.0.1 SAN */
    dot_srv_t srv;
    ASSERT(srv_start(&srv, &pki, SRV_NORMAL));

    firc_loop_t *loop = make_loop();
    firc_dot_t *d = firc_dot_new(loop);
    ASSERT_EQ(FIRC_OK, firc_dot_set_ca_file(d, pki.ca_path));

    /* 1. Wrong SNI host must fail */
    char url_bad_sni[128];
    snprintf(url_bad_sni, sizeof(url_bad_sni), "tls://127.0.0.1:%u#evil.test", (unsigned)srv.port);
    uint16_t id1 = firc_dot_intern(d, url_bad_sni);
    ASSERT(id1 != 0);
    uint8_t q[128];
    size_t ql = make_query(q, sizeof(q), 0x8001u, "fail.test");
    query_res_t res = {.loop = loop};
    atomic_init(&res.pending, 1);
    uint64_t tk = 0;
    ASSERT_EQ(FIRC_OK, firc_dot_query(d, id1, 0, q, ql, 2000, on_q_done, &res, &tk));
    run_until_done(loop, &res.pending, 3000);
    ASSERT_EQ(FIRC_DOT_NET, res.st);

    /* 2. IP literal without IP SAN must fail */
    char url_no_ip_san[128];
    snprintf(url_no_ip_san, sizeof(url_no_ip_san), "tls://127.0.0.1:%u", (unsigned)srv.port);
    uint16_t id2 = firc_dot_intern(d, url_no_ip_san);
    ASSERT(id2 != 0);
    atomic_init(&res.pending, 1);
    ASSERT_EQ(FIRC_OK, firc_dot_query(d, id2, 0, q, ql, 2000, on_q_done, &res, &tk));
    run_until_done(loop, &res.pending, 3000);
    ASSERT_EQ(FIRC_DOT_NET, res.st);

    /* 3. Untrusted CA must fail */
    pki_bundle_t other_ca;
    ASSERT(pki_init(&other_ca, "DNS:other.test", 600));
    firc_dot_t *d2 = firc_dot_new(loop);
    ASSERT_EQ(FIRC_OK, firc_dot_set_ca_file(d2, other_ca.ca_path));
    char url_good_sni[128];
    snprintf(url_good_sni, sizeof(url_good_sni), "tls://127.0.0.1:%u#dot.test", (unsigned)srv.port);
    uint16_t id3 = firc_dot_intern(d2, url_good_sni);
    ASSERT(id3 != 0);
    atomic_init(&res.pending, 1);
    ASSERT_EQ(FIRC_OK, firc_dot_query(d2, id3, 0, q, ql, 2000, on_q_done, &res, &tk));
    run_until_done(loop, &res.pending, 3000);
    ASSERT_EQ(FIRC_DOT_NET, res.st);
    firc_dot_free(d2);
    pki_free(&other_ca);

    /* 4. Missing CA file fails closed at intern */
    firc_dot_t *d3 = firc_dot_new(loop);
    ASSERT_EQ(FIRC_OK, firc_dot_set_ca_file(d3, "/tmp/definitely-missing-ca-bundle-firc.pem"));
    ASSERT_EQ((uint16_t)0, firc_dot_intern(d3, url_good_sni));
    firc_dot_free(d3);

    firc_dot_free(d);
    firc_loop_destroy(loop);
    srv_stop(&srv);
    pki_free(&pki);
    PASS();
}

typedef struct {
    _Atomic uint32_t last_mark;
    _Atomic int mark_calls;
    _Atomic uint32_t refuse_mark;
} mark_hook_t;

static int test_sock_open(void *ud, int family, int type)
{
    (void)ud;
    return socket(family, type, 0);
}

static int test_sock_set_mark(void *ud, int fd, uint32_t mark)
{
    (void)fd;
    mark_hook_t *m = ud;
    atomic_fetch_add(&m->mark_calls, 1);
    atomic_store(&m->last_mark, mark);
    if (mark == atomic_load(&m->refuse_mark)) {
        errno = EPERM;
        return -1;
    }
    return 0;
}

TEST mark_isolation_forget_mark_and_mark_refused(void)
{
    pki_bundle_t pki;
    ASSERT(pki_init(&pki, "IP:127.0.0.1", 700));
    dot_srv_t srv;
    ASSERT(srv_start(&srv, &pki, SRV_NORMAL));

    mark_hook_t mh = {0};
    atomic_init(&mh.refuse_mark, 0x30u);

    firc_loop_t *loop = make_loop();
    firc_dot_t *d = firc_dot_new(loop);
    ASSERT_EQ(FIRC_OK, firc_dot_set_ca_file(d, pki.ca_path));
    firc_dot_sock_ops_t sops = {.open = test_sock_open, .set_mark = test_sock_set_mark, .ud = &mh};
    firc_dot_set_sock_ops(d, &sops);

    char url[128];
    snprintf(url, sizeof(url), "tls://127.0.0.1:%u", (unsigned)srv.port);
    uint16_t id = firc_dot_intern(d, url);
    ASSERT(id != 0);

    uint8_t q[128];
    size_t ql = make_query(q, sizeof(q), 0x9001u, "mark.test");
    query_res_t res = {.loop = loop};
    uint64_t tk = 0;

    /* Two distinct marks get two separate connections */
    atomic_init(&res.pending, 1);
    ASSERT_EQ(FIRC_OK, firc_dot_query(d, id, 0x10u, q, ql, 2000, on_q_done, &res, &tk));
    run_until_done(loop, &res.pending, 3000);
    ASSERT_EQ(FIRC_DOT_OK, res.st);
    ASSERT_EQ(0x10u, atomic_load(&mh.last_mark));

    atomic_init(&res.pending, 1);
    ASSERT_EQ(FIRC_OK, firc_dot_query(d, id, 0x20u, q, ql, 2000, on_q_done, &res, &tk));
    run_until_done(loop, &res.pending, 3000);
    ASSERT_EQ(FIRC_DOT_OK, res.st);
    ASSERT_EQ(0x20u, atomic_load(&mh.last_mark));
    ASSERT_EQ(2, atomic_load(&srv.accepts));

    /* Forgetting 0x10 drops only 0x10's connection; 0x20 still reuses its conn */
    firc_dot_forget_mark(d, 0x10u);
    nap_ms(20);
    atomic_init(&res.pending, 1);
    ASSERT_EQ(FIRC_OK, firc_dot_query(d, id, 0x20u, q, ql, 2000, on_q_done, &res, &tk));
    run_until_done(loop, &res.pending, 3000);
    ASSERT_EQ(FIRC_DOT_OK, res.st);
    ASSERT_EQ(2, atomic_load(&srv.accepts));

    atomic_init(&res.pending, 1);
    ASSERT_EQ(FIRC_OK, firc_dot_query(d, id, 0x10u, q, ql, 2000, on_q_done, &res, &tk));
    run_until_done(loop, &res.pending, 3000);
    ASSERT_EQ(FIRC_DOT_OK, res.st);
    ASSERT_EQ(3, atomic_load(&srv.accepts));

    /* Refused mark propagates FIRC_DOT_MARK_REFUSED */
    atomic_init(&res.pending, 1);
    ASSERT_EQ(FIRC_OK, firc_dot_query(d, id, 0x30u, q, ql, 2000, on_q_done, &res, &tk));
    run_until_done(loop, &res.pending, 3000);
    ASSERT_EQ(FIRC_DOT_MARK_REFUSED, res.st);

    firc_dot_free(d);
    firc_loop_destroy(loop);
    srv_stop(&srv);
    pki_free(&pki);
    PASS();
}

typedef struct {
    _Atomic int calls;
} boot_hook_t;

static bool boot_sink_resolver(void *ud, const char *host, firc_dot_resolve_done_fn done, void *done_ud)
{
    (void)host;
    boot_hook_t *bh = ud;
    atomic_fetch_add(&bh->calls, 1);
    firc_ip_t ips[3] = {
        {{0, 0, 0, 0}, 4},
        {{127, 0, 0, 1}, 4},
        {{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, 16},
    };
    done(done_ud, ips, 3, 60);
    return true;
}

TEST bootstrap_coalesces_concurrent_queries_and_filters_sinks(void)
{
    pki_bundle_t pki;
    ASSERT(pki_init(&pki, "DNS:boot.test", 800));
    dot_srv_t srv;
    ASSERT(srv_start(&srv, &pki, SRV_NORMAL));

    boot_hook_t bh = {0};
    firc_loop_t *loop = make_loop();
    firc_dot_t *d = firc_dot_new(loop);
    ASSERT_EQ(FIRC_OK, firc_dot_set_ca_file(d, pki.ca_path));
    firc_dot_set_resolver(d, boot_sink_resolver, &bh);

    char url[128];
    snprintf(url, sizeof(url), "tls://boot.test:%u", (unsigned)srv.port);
    uint16_t id = firc_dot_intern(d, url);
    ASSERT(id != 0);

    query_res_t res[4];
    for (int i = 0; i < 4; i++) {
        memset(&res[i], 0, sizeof(res[i]));
        atomic_init(&res[i].pending, 1);
        uint8_t q[128];
        size_t ql = make_query(q, sizeof(q), (uint16_t)(0xa000u + (unsigned)i), "coalesce.test");
        uint64_t tk = 0;
        ASSERT_EQ(FIRC_OK, firc_dot_query(d, id, 0, q, ql, 2000, on_q_done, &res[i], &tk));
    }
    for (int iter = 0; iter < 50; iter++) {
        int left = 0;
        for (int i = 0; i < 4; i++) { left += atomic_load(&res[i].pending); }
        if (left == 0) { break; }
        run_loop_for_ms(loop, 20);
    }
    for (int i = 0; i < 4; i++) {
        ASSERT_EQ(0, atomic_load(&res[i].pending));
        ASSERT_EQ(FIRC_DOT_NET, res[i].st);
    }
    ASSERT_EQ(1, atomic_load(&bh.calls));
    ASSERT_EQ(0, atomic_load(&srv.accepts));

    firc_dot_free(d);
    firc_loop_destroy(loop);
    srv_stop(&srv);
    pki_free(&pki);
    PASS();
}

TEST eof_on_reused_connection_retries_once(void)
{
    pki_bundle_t pki;
    ASSERT(pki_init(&pki, "IP:127.0.0.1", 900));
    dot_srv_t srv;
    ASSERT(srv_start(&srv, &pki, SRV_NORMAL));

    firc_loop_t *loop = make_loop();
    firc_dot_t *d = firc_dot_new(loop);
    ASSERT_EQ(FIRC_OK, firc_dot_set_ca_file(d, pki.ca_path));

    char url[128];
    snprintf(url, sizeof(url), "tls://127.0.0.1:%u", (unsigned)srv.port);
    uint16_t id = firc_dot_intern(d, url);
    ASSERT(id != 0);

    uint8_t q[128];
    size_t ql = make_query(q, sizeof(q), 0xb001u, "first.test");
    query_res_t res = {.loop = loop};
    atomic_init(&res.pending, 1);
    uint64_t tk = 0;
    ASSERT_EQ(FIRC_OK, firc_dot_query(d, id, 0, q, ql, 2000, on_q_done, &res, &tk));
    run_until_done(loop, &res.pending, 3000);
    ASSERT_EQ(FIRC_DOT_OK, res.st);
    ASSERT_EQ(1, atomic_load(&srv.accepts));

    atomic_store(&srv.eof_on_next_read, true);
    ql = make_query(q, sizeof(q), 0xb002u, "second.test");
    atomic_init(&res.pending, 1);
    ASSERT_EQ(FIRC_OK, firc_dot_query(d, id, 0, q, ql, 2000, on_q_done, &res, &tk));
    run_until_done(loop, &res.pending, 3000);
    ASSERT_EQ(FIRC_DOT_OK, res.st);
    ASSERT_EQ((uint16_t)0xb002u, res.got_id);
    ASSERT_EQ(2, atomic_load(&srv.accepts));

    firc_dot_free(d);
    firc_loop_destroy(loop);
    srv_stop(&srv);
    pki_free(&pki);
    PASS();
}

TEST timeout_cancel_and_safe_teardown_while_loop_alive(void)
{
    pki_bundle_t pki;
    ASSERT(pki_init(&pki, "IP:127.0.0.1", 1000));
    dot_srv_t srv;
    ASSERT(srv_start(&srv, &pki, SRV_SILENT));

    firc_loop_t *loop = make_loop();
    firc_dot_t *d = firc_dot_new(loop);
    ASSERT_EQ(FIRC_OK, firc_dot_set_ca_file(d, pki.ca_path));

    char url[128];
    snprintf(url, sizeof(url), "tls://127.0.0.1:%u", (unsigned)srv.port);
    uint16_t id = firc_dot_intern(d, url);
    ASSERT(id != 0);

    /* Timeout test */
    uint8_t q[128];
    size_t ql = make_query(q, sizeof(q), 0xc001u, "slow.test");
    query_res_t res = {.loop = loop};
    atomic_init(&res.pending, 1);
    uint64_t tk = 0;
    ASSERT_EQ(FIRC_OK, firc_dot_query(d, id, 0, q, ql, 80, on_q_done, &res, &tk));
    run_until_done(loop, &res.pending, 2000);
    ASSERT_EQ(0, atomic_load(&res.pending));
    ASSERT_EQ(FIRC_DOT_TIMEOUT, res.st);

    /* Cancel + free while worker has an in-flight request and loop still runs */
    query_res_t cancelled = {.loop = NULL};
    atomic_init(&cancelled.pending, 1);
    uint64_t tk2 = 0;
    ASSERT_EQ(FIRC_OK, firc_dot_query(d, id, 0, q, ql, 1500, on_q_done, &cancelled, &tk2));
    firc_dot_cancel(d, tk2);
    firc_dot_free(d);
    run_loop_for_ms(loop, 50);
    ASSERT_EQ(1, atomic_load(&cancelled.pending)); /* cancelled callback never fired */

    firc_loop_destroy(loop);
    srv_stop(&srv);
    pki_free(&pki);
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    RUN_TEST(lazy_startup_has_no_thread_or_ctx_until_first_intern);
    RUN_TEST(ip_literal_reuses_persistent_tls_connection);
    RUN_TEST(ip_with_sni_sends_sni_and_verifies_host);
    RUN_TEST(pipelining_handles_parallel_queries_with_colliding_ids);
    RUN_TEST(tls13_and_tls12_session_resumption_work);
    RUN_TEST(strict_cert_verification_fails_closed);
    RUN_TEST(mark_isolation_forget_mark_and_mark_refused);
    RUN_TEST(bootstrap_coalesces_concurrent_queries_and_filters_sinks);
    RUN_TEST(eof_on_reused_connection_retries_once);
    RUN_TEST(timeout_cancel_and_safe_teardown_while_loop_alive);
    GREATEST_MAIN_END();
}
