#include "greatest.h"

#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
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
#include "firc/resolver_addr.h"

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
    buf[2] = 0x01;
    buf[5] = 1;
    uint8_t wire[FIRC_DNS_MAX_NAME + 1];
    size_t wlen = 0;
    if (!firc_dns_name_from_text(qname, wire, &wlen)) { return 0; }
    if (FIRC_DNS_HEADER_LEN + wlen + 4u > cap) { return 0; }
    memcpy(buf + FIRC_DNS_HEADER_LEN, wire, wlen);
    size_t pos = FIRC_DNS_HEADER_LEN + wlen;
    buf[pos++] = 0;
    buf[pos++] = 1;
    buf[pos++] = 0;
    buf[pos++] = 1;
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

static X509_NAME *make_cn_name(const char *cn_text)
{
    X509_NAME *name = X509_NAME_new();
    if (name == NULL) { return NULL; }
    if (X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)cn_text, -1, -1, 0) != 1) {
        X509_NAME_free(name);
        return NULL;
    }
    return name;
}

static bool pki_init(pki_bundle_t *b, const char *san, long serial)
{
    memset(b, 0, sizeof(*b));
    b->ca_key = gen_ec_key();
    b->leaf_key = gen_ec_key();
    b->ca_cert = X509_new();
    b->leaf_cert = X509_new();
    if (!b->ca_key || !b->leaf_key || !b->ca_cert || !b->leaf_cert) { return false; }

    X509_NAME *cn = make_cn_name("FIRC Test CA");
    X509_NAME *ln = make_cn_name("dot.test");
    if (cn == NULL || ln == NULL) {
        X509_NAME_free(cn);
        X509_NAME_free(ln);
        return false;
    }

    X509_set_version(b->ca_cert, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(b->ca_cert), serial);
    X509_gmtime_adj(X509_get_notBefore(b->ca_cert), -60);
    X509_gmtime_adj(X509_get_notAfter(b->ca_cert), 86400);
    X509_set_pubkey(b->ca_cert, b->ca_key);
    X509_set_subject_name(b->ca_cert, cn);
    X509_set_issuer_name(b->ca_cert, cn);
    if (!add_x509_ext(b->ca_cert, b->ca_cert, NID_basic_constraints, "critical,CA:TRUE") ||
        !add_x509_ext(b->ca_cert, b->ca_cert, NID_key_usage, "critical,keyCertSign,cRLSign") ||
        X509_sign(b->ca_cert, b->ca_key, EVP_sha256()) == 0) {
        X509_NAME_free(cn);
        X509_NAME_free(ln);
        return false;
    }

    X509_set_version(b->leaf_cert, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(b->leaf_cert), serial + 1);
    X509_gmtime_adj(X509_get_notBefore(b->leaf_cert), -60);
    X509_gmtime_adj(X509_get_notAfter(b->leaf_cert), 86400);
    X509_set_pubkey(b->leaf_cert, b->leaf_key);
    X509_set_subject_name(b->leaf_cert, ln);
    X509_set_issuer_name(b->leaf_cert, cn);
    X509_NAME_free(cn);
    X509_NAME_free(ln);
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
    int conn_idx;
    dot_srv_t *s;
} srv_conn_t;

#define SRV_MAX_CONNS 64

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
    _Atomic int silent_after_on_first;
    _Atomic int drop_nth_on_first;
    _Atomic int rst_after_reply_on_first;
    _Atomic int rst_every_n;
    _Atomic int handshake_delay_on_second_ms;
    _Atomic int pause_reads_ms;
    _Atomic bool fragment_responses;
    _Atomic bool count_batch_reads;
    _Atomic int max_frames_in_one_read;
    _Atomic int second_query_delay_on_first_ms;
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

static void srv_send_dns_reply(SSL *ssl, dot_srv_t *s, const uint8_t *q, uint16_t flen)
{
    uint8_t resp[4096];
    if (flen < FIRC_DNS_HEADER_LEN || flen + 16u > sizeof(resp)) { return; }
    memcpy(resp, q, flen);
    resp[2] |= 0x81u;
    resp[3] |= 0x80u;
    resp[6] = 0;
    resp[7] = 1;
    size_t p = flen;
    resp[p++] = 0xc0u;
    resp[p++] = 0x0cu;
    resp[p++] = 0;
    resp[p++] = 1;
    resp[p++] = 0;
    resp[p++] = 1;
    resp[p++] = 0;
    resp[p++] = 0;
    resp[p++] = 0;
    resp[p++] = 60;
    resp[p++] = 0;
    resp[p++] = 4;
    resp[p++] = 203;
    resp[p++] = 0;
    resp[p++] = 113;
    resp[p++] = (uint8_t)(flen > FIRC_DNS_HEADER_LEN + 1u ? q[FIRC_DNS_HEADER_LEN + 1u] : 1u);

    uint8_t frame[4098];
    frame[0] = (uint8_t)(p >> 8);
    frame[1] = (uint8_t)(p & 0xffu);
    memcpy(frame + 2, resp, p);
    size_t total = p + 2u;

    if (atomic_load(&s->fragment_responses)) {
        size_t off = 0;
        while (off < total && !atomic_load(&s->stop)) {
            size_t chunk = total - off > 3u ? 3u : total - off;
            int w = SSL_write(ssl, frame + off, (int)chunk);
            if (w <= 0) { break; }
            off += (size_t)w;
            nap_ms(1);
        }
    } else {
        (void)SSL_write(ssl, frame, (int)total);
    }
}

static void srv_send_rst(int fd)
{
    struct linger lg = {.l_onoff = 1, .l_linger = 0};
    (void)setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
}

static void *srv_conn_main(void *arg)
{
    srv_conn_t *c = arg;
    dot_srv_t *s = c->s;
    if (c->conn_idx == 1) {
        int hs_delay = atomic_load(&s->handshake_delay_on_second_ms);
        if (hs_delay > 0) { nap_ms(hs_delay); }
    }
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

    int pause_ms = atomic_load(&s->pause_reads_ms);
    if (pause_ms > 0) { nap_ms(pause_ms); }

    if (atomic_load(&s->count_batch_reads)) {
        uint8_t buf[16384];
        size_t len = 0;
        while (!atomic_load(&s->stop)) {
            int r = SSL_read(ssl, buf + len, (int)(sizeof(buf) - len));
            if (r <= 0) {
                int err = SSL_get_error(ssl, r);
                if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
                    nap_ms(2);
                    continue;
                }
                break;
            }
            len += (size_t)r;
            int frames = 0;
            size_t off = 0;
            while (len - off >= 2u) {
                uint16_t flen = (uint16_t)(((uint16_t)buf[off] << 8) | buf[off + 1u]);
                if (flen == 0 || len - off < 2u + (size_t)flen) { break; }
                frames++;
                atomic_fetch_add(&s->queries, 1);
                srv_send_dns_reply(ssl, s, buf + off + 2u, flen);
                off += 2u + (size_t)flen;
            }
            int prev = atomic_load(&s->max_frames_in_one_read);
            while (frames > prev && !atomic_compare_exchange_weak(&s->max_frames_in_one_read, &prev, frames)) {}
            if (off > 0) {
                size_t rem = len - off;
                if (rem > 0) { memmove(buf, buf + off, rem); }
                len = rem;
            }
        }
        SSL_free(ssl);
        close(c->fd);
        return NULL;
    }

    uint8_t len_hdr[2];
    uint8_t q[4096];
    int conn_q = 0;
    while (!atomic_load(&s->stop)) {
        if (!srv_read_exact(ssl, s, len_hdr, 2u)) { break; }
        uint16_t flen = (uint16_t)(((uint16_t)len_hdr[0] << 8) | len_hdr[1]);
        if (flen == 0 || flen > sizeof(q)) { break; }
        if (!srv_read_exact(ssl, s, q, flen)) { break; }
        conn_q++;
        int total_q = atomic_fetch_add(&s->queries, 1) + 1;

        if (atomic_exchange(&s->eof_on_next_read, false)) {
            (void)SSL_shutdown(ssl);
            break;
        }
        if (s->mode == SRV_SILENT) {
            while (!atomic_load(&s->stop)) { nap_ms(10); }
            break;
        }
        int silent_after = atomic_load(&s->silent_after_on_first);
        if (c->conn_idx == 0 && silent_after > 0 && conn_q > silent_after) {
            while (!atomic_load(&s->stop)) { nap_ms(10); }
            break;
        }
        int drop_nth = atomic_load(&s->drop_nth_on_first);
        if (c->conn_idx == 0 && drop_nth > 0 && conn_q == drop_nth) {
            continue;
        }
        if (c->conn_idx == 0 && conn_q == 2) {
            int d2 = atomic_load(&s->second_query_delay_on_first_ms);
            if (d2 > 0) { nap_ms(d2); }
        }
        int delay = atomic_load(&s->delay_ms);
        if (delay > 0) { nap_ms(delay); }

        srv_send_dns_reply(ssl, s, q, flen);

        int rst_after = atomic_load(&s->rst_after_reply_on_first);
        if (c->conn_idx == 0 && rst_after > 0 && conn_q == rst_after) {
            srv_send_rst(c->fd);
            break;
        }
        int rst_n = atomic_load(&s->rst_every_n);
        if (rst_n > 0 && (total_q % rst_n) == 0) {
            srv_send_rst(c->fd);
            break;
        }
        if (atomic_load(&s->close_after_one)) {
            nap_ms(5);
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
        int cidx = atomic_fetch_add(&s->accepts, 1);
        pthread_mutex_lock(&s->mu);
        if (s->n_conns < SRV_MAX_CONNS) {
            srv_conn_t *c = &s->conns[s->n_conns++];
            c->fd = cfd;
            c->conn_idx = cidx;
            c->s = s;
            pthread_create(&c->thr, NULL, srv_conn_main, c);
            cfd = -1;
        }
        pthread_mutex_unlock(&s->mu);
        if (cfd >= 0) { close(cfd); }
    }
    return NULL;
}

static bool srv_start_on(dot_srv_t *s, const pki_bundle_t *pki, srv_mode_t mode, uint32_t bind_addr_be)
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
    sin.sin_addr.s_addr = bind_addr_be;
    sin.sin_port = 0;
    if (bind(s->lfd, (struct sockaddr *)&sin, sizeof(sin)) != 0 || listen(s->lfd, 32) != 0) {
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

static bool srv_start(dot_srv_t *s, const pki_bundle_t *pki, srv_mode_t mode)
{
    return srv_start_on(s, pki, mode, htonl(INADDR_LOOPBACK));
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
    _Atomic int calls;
    _Atomic int ok;
    firc_dot_status_t st;
    uint16_t got_id;
    uint8_t got_octet;
    uint8_t expected_first_char;
} query_res_t;

static void on_q_done(void *ud, const uint8_t *resp, size_t len, firc_dot_status_t st)
{
    query_res_t *r = ud;
    atomic_fetch_add(&r->calls, 1);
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

static bool find_local_non_sink_v4(firc_ip_t *out, uint32_t *be_out)
{
    struct ifaddrs *ifas = NULL;
    if (getifaddrs(&ifas) != 0) { return false; }
    bool found = false;
    for (struct ifaddrs *ifa = ifas; ifa != NULL; ifa = ifa->ifa_next) {
        if (ifa->ifa_addr == NULL || ifa->ifa_addr->sa_family != AF_INET) { continue; }
        struct sockaddr_in *sin = (struct sockaddr_in *)ifa->ifa_addr;
        firc_ip_t ip = {0};
        ip.len = 4;
        memcpy(ip.b, &sin->sin_addr.s_addr, 4);
        if (!firc_resolver_ip_is_sink(&ip)) {
            *out = ip;
            *be_out = sin->sin_addr.s_addr;
            found = true;
            break;
        }
    }
    freeifaddrs(ifas);
    return found;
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
    for (int i = 0; i < N_PIPE; i++) {
        memset(&res[i], 0, sizeof(res[i]));
        res[i].expected_first_char = (uint8_t)('a' + (i % 26));
        res[i].loop = NULL;
        atomic_init(&res[i].pending, 1);
    }
    for (int i = 0; i < N_PIPE; i++) {
        char qname[32];
        snprintf(qname, sizeof(qname), "%c%02d.pipe.test", (char)('a' + (i % 26)), i);
        uint8_t q[128];
        size_t ql = make_query(q, sizeof(q), (uint16_t)(0x4242u), qname);
        uint64_t tk = 0;
        ASSERT_EQ(FIRC_OK, firc_dot_query(d, id, 0, q, ql, 3000, on_q_done, &res[i], &tk));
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
    for (int i = 0; i < N_PIPE; i++) {
        ASSERT_EQ(0, atomic_load(&res[i].pending));
        ASSERT_EQ(1, atomic_load(&res[i].calls));
        ASSERT_EQ(FIRC_DOT_OK, res[i].st);
        ASSERT_EQ((uint16_t)0x4242u, res[i].got_id);
        ASSERT_EQ(res[i].expected_first_char, res[i].got_octet);
    }
    int accepts = atomic_load(&srv.accepts);
    ASSERT(accepts >= 1 && accepts <= 4);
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
        ASSERT_EQ(FIRC_OK, firc_dot_query(d, id, 0, q, ql, 3000, on_q_done, &res, &tk));
        run_until_done(loop, &res.pending, 3000);
        ASSERT_EQ(FIRC_DOT_OK, res.st);
        nap_ms(50);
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
    ASSERT(pki_init(&pki, "DNS:dot.test", 500));
    dot_srv_t srv;
    ASSERT(srv_start(&srv, &pki, SRV_NORMAL));

    firc_loop_t *loop = make_loop();
    firc_dot_t *d = firc_dot_new(loop);
    ASSERT_EQ(FIRC_OK, firc_dot_set_ca_file(d, pki.ca_path));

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

    char url_no_ip_san[128];
    snprintf(url_no_ip_san, sizeof(url_no_ip_san), "tls://127.0.0.1:%u", (unsigned)srv.port);
    uint16_t id2 = firc_dot_intern(d, url_no_ip_san);
    ASSERT(id2 != 0);
    atomic_init(&res.pending, 1);
    ASSERT_EQ(FIRC_OK, firc_dot_query(d, id2, 0, q, ql, 2000, on_q_done, &res, &tk));
    run_until_done(loop, &res.pending, 3000);
    ASSERT_EQ(FIRC_DOT_NET, res.st);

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
    _Atomic int sndbuf_size;
} mark_hook_t;

static int test_sock_open(void *ud, int family, int type)
{
    mark_hook_t *m = ud;
    int fd = socket(family, type, 0);
    if (fd >= 0 && m != NULL) {
        int sb = atomic_load(&m->sndbuf_size);
        if (sb > 0) { (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sb, sizeof(sb)); }
    }
    return fd;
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
    _Atomic bool fail_now;
    _Atomic bool return_false;
    firc_ip_t ip;
    uint32_t ttl_s;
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

static bool boot_dynamic_resolver(void *ud, const char *host, firc_dot_resolve_done_fn done, void *done_ud)
{
    (void)host;
    boot_hook_t *bh = ud;
    atomic_fetch_add(&bh->calls, 1);
    if (atomic_load(&bh->return_false)) { return false; }
    if (atomic_load(&bh->fail_now)) {
        done(done_ud, NULL, 0, 0);
        return true;
    }
    done(done_ud, &bh->ip, 1, bh->ttl_s);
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

    uint8_t q[128];
    size_t ql = make_query(q, sizeof(q), 0xc001u, "slow.test");
    query_res_t res = {.loop = loop};
    atomic_init(&res.pending, 1);
    uint64_t tk = 0;
    struct timespec t0;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    ASSERT_EQ(FIRC_OK, firc_dot_query(d, id, 0, q, ql, 250, on_q_done, &res, &tk));
    run_until_done(loop, &res.pending, 2000);
    uint64_t dt = elapsed_since_ms(&t0);
    ASSERT_EQ(0, atomic_load(&res.pending));
    ASSERT_EQ(1, atomic_load(&res.calls));
    ASSERT_EQ(FIRC_DOT_TIMEOUT, res.st);
    ASSERT(dt < 600u);

    query_res_t cancelled = {.loop = NULL};
    atomic_init(&cancelled.pending, 1);
    uint64_t tk2 = 0;
    ASSERT_EQ(FIRC_OK, firc_dot_query(d, id, 0, q, ql, 1500, on_q_done, &cancelled, &tk2));
    firc_dot_cancel(d, tk2);
    firc_dot_free(d);
    run_loop_for_ms(loop, 50);
    ASSERT_EQ(1, atomic_load(&cancelled.pending));

    firc_loop_destroy(loop);
    srv_stop(&srv);
    pki_free(&pki);
    PASS();
}

TEST silent_connection_drains_and_opens_replacement(void)
{
    pki_bundle_t pki;
    ASSERT(pki_init(&pki, "IP:127.0.0.1", 1100));
    dot_srv_t srv;
    ASSERT(srv_start(&srv, &pki, SRV_NORMAL));
    atomic_store(&srv.silent_after_on_first, 10);

    firc_loop_t *loop = make_loop();
    firc_dot_t *d = firc_dot_new(loop);
    ASSERT_EQ(FIRC_OK, firc_dot_set_ca_file(d, pki.ca_path));

    char url[128];
    snprintf(url, sizeof(url), "tls://127.0.0.1:%u", (unsigned)srv.port);
    uint16_t id = firc_dot_intern(d, url);
    ASSERT(id != 0);

    for (int i = 0; i < 10; i++) {
        uint8_t q[128];
        size_t ql = make_query(q, sizeof(q), (uint16_t)(0xd000u + (unsigned)i), "warm.test");
        query_res_t res = {.loop = loop};
        atomic_init(&res.pending, 1);
        uint64_t tk = 0;
        ASSERT_EQ(FIRC_OK, firc_dot_query(d, id, 0, q, ql, 800, on_q_done, &res, &tk));
        run_until_done(loop, &res.pending, 2000);
        ASSERT_EQ(FIRC_DOT_OK, res.st);
    }
    ASSERT_EQ(1, atomic_load(&srv.accepts));

    {
        uint8_t q[128];
        size_t ql = make_query(q, sizeof(q), 0xd0ffu, "dead.test");
        query_res_t res = {.loop = loop};
        atomic_init(&res.pending, 1);
        uint64_t tk = 0;
        ASSERT_EQ(FIRC_OK, firc_dot_query(d, id, 0, q, ql, 80, on_q_done, &res, &tk));
        run_until_done(loop, &res.pending, 1000);
        ASSERT_EQ(FIRC_DOT_TIMEOUT, res.st);
    }

    for (int round = 0; round < 5; round++) {
        uint8_t q[128];
        size_t ql = make_query(q, sizeof(q), (uint16_t)(0xd100u + (unsigned)round), "after.test");
        query_res_t res = {.loop = loop};
        atomic_init(&res.pending, 1);
        uint64_t tk = 0;
        ASSERT_EQ(FIRC_OK, firc_dot_query(d, id, 0, q, ql, 800, on_q_done, &res, &tk));
        run_until_done(loop, &res.pending, 2000);
        ASSERT_EQ(FIRC_DOT_OK, res.st);
        ASSERT_EQ(1, atomic_load(&res.calls));
    }
    ASSERT_EQ(2, atomic_load(&srv.accepts));

    firc_dot_free(d);
    firc_loop_destroy(loop);
    srv_stop(&srv);
    pki_free(&pki);
    PASS();
}

TEST draining_conn_answers_other_inflight_then_closes(void)
{
    pki_bundle_t pki;
    ASSERT(pki_init(&pki, "IP:127.0.0.1", 1150));
    dot_srv_t srv;
    ASSERT(srv_start(&srv, &pki, SRV_NORMAL));
    atomic_store(&srv.drop_nth_on_first, 1);
    atomic_store(&srv.second_query_delay_on_first_ms, 220);

    firc_loop_t *loop = make_loop();
    firc_dot_t *d = firc_dot_new(loop);
    ASSERT_EQ(FIRC_OK, firc_dot_set_ca_file(d, pki.ca_path));

    char url[128];
    snprintf(url, sizeof(url), "tls://127.0.0.1:%u", (unsigned)srv.port);
    uint16_t id = firc_dot_intern(d, url);
    ASSERT(id != 0);

    uint8_t q1[128], q2[128], q3[128];
    size_t l1 = make_query(q1, sizeof(q1), 0xd201u, "first.test");
    size_t l2 = make_query(q2, sizeof(q2), 0xd202u, "second.test");
    size_t l3 = make_query(q3, sizeof(q3), 0xd203u, "third.test");

    query_res_t r1 = {.loop = NULL}, r2 = {.loop = NULL}, r3 = {.loop = loop};
    atomic_init(&r1.pending, 1);
    atomic_init(&r2.pending, 1);
    atomic_init(&r3.pending, 1);
    uint64_t tk1 = 0, tk2 = 0, tk3 = 0;

    ASSERT_EQ(FIRC_OK, firc_dot_query(d, id, 0, q1, l1, 80, on_q_done, &r1, &tk1));
    ASSERT_EQ(FIRC_OK, firc_dot_query(d, id, 0, q2, l2, 2000, on_q_done, &r2, &tk2));

    struct timespec start;
    clock_gettime(CLOCK_MONOTONIC, &start);
    while ((atomic_load(&r1.pending) > 0 || atomic_load(&r2.pending) > 0) && elapsed_since_ms(&start) < 3000u) {
        run_loop_for_ms(loop, 20);
    }
    ASSERT_EQ(FIRC_DOT_TIMEOUT, r1.st);
    ASSERT_EQ(FIRC_DOT_OK, r2.st);
    ASSERT_EQ(1, atomic_load(&srv.accepts));

    ASSERT_EQ(FIRC_OK, firc_dot_query(d, id, 0, q3, l3, 2000, on_q_done, &r3, &tk3));
    run_until_done(loop, &r3.pending, 2000);
    ASSERT_EQ(FIRC_DOT_OK, r3.st);
    ASSERT_EQ(2, atomic_load(&srv.accepts));

    firc_dot_free(d);
    firc_loop_destroy(loop);
    srv_stop(&srv);
    pki_free(&pki);
    PASS();
}

TEST selective_drop_recovers_via_retry_on_another_connection(void)
{
    pki_bundle_t pki;
    ASSERT(pki_init(&pki, "IP:127.0.0.1", 1200));
    dot_srv_t srv;
    ASSERT(srv_start(&srv, &pki, SRV_NORMAL));
    atomic_store(&srv.drop_nth_on_first, 2);

    firc_loop_t *loop = make_loop();
    firc_dot_t *d = firc_dot_new(loop);
    ASSERT_EQ(FIRC_OK, firc_dot_set_ca_file(d, pki.ca_path));

    char url[128];
    snprintf(url, sizeof(url), "tls://127.0.0.1:%u", (unsigned)srv.port);
    uint16_t id = firc_dot_intern(d, url);
    ASSERT(id != 0);

    for (int i = 0; i < 4; i++) {
        uint8_t q[128];
        size_t ql = make_query(q, sizeof(q), (uint16_t)(0xe000u + (unsigned)i), "drop.test");
        query_res_t res = {.loop = loop};
        atomic_init(&res.pending, 1);
        uint64_t tk = 0;
        ASSERT_EQ(FIRC_OK, firc_dot_query(d, id, 0, q, ql, 900, on_q_done, &res, &tk));
        run_until_done(loop, &res.pending, 2000);
        ASSERT_EQ(FIRC_DOT_OK, res.st);
        ASSERT_EQ(1, atomic_load(&res.calls));
    }
    ASSERT(atomic_load(&srv.accepts) >= 2);

    firc_dot_free(d);
    firc_loop_destroy(loop);
    srv_stop(&srv);
    pki_free(&pki);
    PASS();
}

TEST rst_after_read_with_queued_waiters_has_no_uaf(void)
{
    pki_bundle_t pki;
    ASSERT(pki_init(&pki, "IP:127.0.0.1", 1300));
    dot_srv_t srv;
    ASSERT(srv_start(&srv, &pki, SRV_NORMAL));
    atomic_store(&srv.rst_after_reply_on_first, 1);

    firc_loop_t *loop = make_loop();
    firc_dot_t *d = firc_dot_new(loop);
    ASSERT_EQ(FIRC_OK, firc_dot_set_ca_file(d, pki.ca_path));

    char url[128];
    snprintf(url, sizeof(url), "tls://127.0.0.1:%u", (unsigned)srv.port);
    uint16_t id = firc_dot_intern(d, url);
    ASSERT(id != 0);

    #define N_BURST 80
    query_res_t res[N_BURST];
    for (int i = 0; i < N_BURST; i++) {
        memset(&res[i], 0, sizeof(res[i]));
        atomic_init(&res[i].pending, 1);
        uint8_t q[128];
        size_t ql = make_query(q, sizeof(q), (uint16_t)(0xe100u + (unsigned)i), "rst.test");
        uint64_t tk = 0;
        ASSERT_EQ(FIRC_OK, firc_dot_query(d, id, 0, q, ql, 3000, on_q_done, &res[i], &tk));
    }
    struct timespec start;
    clock_gettime(CLOCK_MONOTONIC, &start);
    for (;;) {
        int left = 0;
        for (int i = 0; i < N_BURST; i++) { left += atomic_load(&res[i].pending); }
        if (left == 0 || elapsed_since_ms(&start) > 4000u) { break; }
        run_loop_for_ms(loop, 20);
    }
    int ok_cnt = 0;
    for (int i = 0; i < N_BURST; i++) {
        ASSERT_EQ(0, atomic_load(&res[i].pending));
        ASSERT_EQ(1, atomic_load(&res[i].calls));
        if (res[i].st == FIRC_DOT_OK) { ok_cnt++; }
    }
    ASSERT(ok_cnt > 0);
    #undef N_BURST

    firc_dot_free(d);
    firc_loop_destroy(loop);
    srv_stop(&srv);
    pki_free(&pki);
    PASS();
}

TEST bootstrap_ttl_expiry_keeps_ready_connection_serving(void)
{
    firc_ip_t local_ip = {0};
    uint32_t be = 0;
    if (!find_local_non_sink_v4(&local_ip, &be)) { SKIP(); }

    pki_bundle_t pki;
    ASSERT(pki_init(&pki, "DNS:boot.test", 1400));
    dot_srv_t srv;
    ASSERT(srv_start_on(&srv, &pki, SRV_NORMAL, be));

    boot_hook_t bh = {.ip = local_ip, .ttl_s = 1};
    firc_loop_t *loop = make_loop();
    firc_dot_t *d = firc_dot_new(loop);
    ASSERT_EQ(FIRC_OK, firc_dot_set_ca_file(d, pki.ca_path));
    firc_dot_set_resolver(d, boot_dynamic_resolver, &bh);

    char url[128];
    snprintf(url, sizeof(url), "tls://boot.test:%u", (unsigned)srv.port);
    uint16_t id = firc_dot_intern(d, url);
    ASSERT(id != 0);

    uint8_t q[128];
    size_t ql = make_query(q, sizeof(q), 0xe201u, "ttl.test");
    query_res_t res = {.loop = loop};
    atomic_init(&res.pending, 1);
    uint64_t tk = 0;
    ASSERT_EQ(FIRC_OK, firc_dot_query(d, id, 0, q, ql, 2000, on_q_done, &res, &tk));
    run_until_done(loop, &res.pending, 3000);
    ASSERT_EQ(FIRC_DOT_OK, res.st);
    ASSERT_EQ(1, atomic_load(&srv.accepts));

    atomic_store(&bh.fail_now, true);
    nap_ms(1150);

    for (int i = 0; i < 6; i++) {
        ql = make_query(q, sizeof(q), (uint16_t)(0xe210u + (unsigned)i), "afterttl.test");
        atomic_init(&res.pending, 1);
        ASSERT_EQ(FIRC_OK, firc_dot_query(d, id, 0, q, ql, 2000, on_q_done, &res, &tk));
        run_until_done(loop, &res.pending, 3000);
        ASSERT_EQ(FIRC_DOT_OK, res.st);
    }
    ASSERT_EQ(1, atomic_load(&srv.accepts));
    ASSERT_EQ(1, atomic_load(&bh.calls));

    firc_dot_free(d);
    firc_loop_destroy(loop);
    srv_stop(&srv);
    pki_free(&pki);
    PASS();
}

TEST slow_handshake_survives_waiter_timeout_and_preserves_session(void)
{
    pki_bundle_t pki;
    ASSERT(pki_init(&pki, "IP:127.0.0.1", 1500));
    dot_srv_t srv;
    ASSERT(srv_start(&srv, &pki, SRV_NORMAL));
    atomic_store(&srv.close_after_one, true);
    atomic_store(&srv.handshake_delay_on_second_ms, 350);

    firc_loop_t *loop = make_loop();
    firc_dot_t *d = firc_dot_new(loop);
    ASSERT_EQ(FIRC_OK, firc_dot_set_ca_file(d, pki.ca_path));

    char url[128];
    snprintf(url, sizeof(url), "tls://127.0.0.1:%u", (unsigned)srv.port);
    uint16_t id = firc_dot_intern(d, url);
    ASSERT(id != 0);

    uint8_t q[128];
    size_t ql = make_query(q, sizeof(q), 0xe301u, "seed.test");
    query_res_t res = {.loop = loop};
    atomic_init(&res.pending, 1);
    uint64_t tk = 0;
    ASSERT_EQ(FIRC_OK, firc_dot_query(d, id, 0, q, ql, 2000, on_q_done, &res, &tk));
    run_until_done(loop, &res.pending, 3000);
    ASSERT_EQ(FIRC_DOT_OK, res.st);
    nap_ms(50);

    atomic_store(&srv.close_after_one, false);
    ql = make_query(q, sizeof(q), 0xe302u, "short.test");
    atomic_init(&res.pending, 1);
    ASSERT_EQ(FIRC_OK, firc_dot_query(d, id, 0, q, ql, 120, on_q_done, &res, &tk));
    run_until_done(loop, &res.pending, 1000);
    ASSERT_EQ(FIRC_DOT_TIMEOUT, res.st);

    nap_ms(400);
    ASSERT_EQ(2, atomic_load(&srv.handshakes));
    ASSERT_EQ(1, atomic_load(&srv.resumed));

    ql = make_query(q, sizeof(q), 0xe303u, "reuse.test");
    atomic_init(&res.pending, 1);
    ASSERT_EQ(FIRC_OK, firc_dot_query(d, id, 0, q, ql, 2000, on_q_done, &res, &tk));
    run_until_done(loop, &res.pending, 2000);
    ASSERT_EQ(FIRC_DOT_OK, res.st);
    ASSERT_EQ(2, atomic_load(&srv.accepts));

    firc_dot_free(d);
    firc_loop_destroy(loop);
    srv_stop(&srv);
    pki_free(&pki);
    PASS();
}

TEST write_batching_coalesces_burst_frames(void)
{
    pki_bundle_t pki;
    ASSERT(pki_init(&pki, "IP:127.0.0.1", 1600));
    dot_srv_t srv;
    ASSERT(srv_start(&srv, &pki, SRV_NORMAL));
    atomic_store(&srv.count_batch_reads, true);

    firc_loop_t *loop = make_loop();
    firc_dot_t *d = firc_dot_new(loop);
    ASSERT_EQ(FIRC_OK, firc_dot_set_ca_file(d, pki.ca_path));

    char url[128];
    snprintf(url, sizeof(url), "tls://127.0.0.1:%u", (unsigned)srv.port);
    uint16_t id = firc_dot_intern(d, url);
    ASSERT(id != 0);

    uint8_t q0[128];
    size_t l0 = make_query(q0, sizeof(q0), 0xe400u, "warm.test");
    query_res_t r0 = {.loop = loop};
    atomic_init(&r0.pending, 1);
    uint64_t tk0 = 0;
    ASSERT_EQ(FIRC_OK, firc_dot_query(d, id, 0, q0, l0, 2000, on_q_done, &r0, &tk0));
    run_until_done(loop, &r0.pending, 2000);
    ASSERT_EQ(FIRC_DOT_OK, r0.st);

    #define N_BATCH 8
    query_res_t res[N_BATCH];
    for (int i = 0; i < N_BATCH; i++) {
        memset(&res[i], 0, sizeof(res[i]));
        atomic_init(&res[i].pending, 1);
        uint8_t q[128];
        size_t ql = make_query(q, sizeof(q), (uint16_t)(0xe410u + (unsigned)i), "batch.test");
        uint64_t tk = 0;
        ASSERT_EQ(FIRC_OK, firc_dot_query(d, id, 0, q, ql, 2000, on_q_done, &res[i], &tk));
    }
    struct timespec start;
    clock_gettime(CLOCK_MONOTONIC, &start);
    for (;;) {
        int left = 0;
        for (int i = 0; i < N_BATCH; i++) { left += atomic_load(&res[i].pending); }
        if (left == 0 || elapsed_since_ms(&start) > 3000u) { break; }
        run_loop_for_ms(loop, 20);
    }
    for (int i = 0; i < N_BATCH; i++) { ASSERT_EQ(FIRC_DOT_OK, res[i].st); }
    ASSERT(atomic_load(&srv.max_frames_in_one_read) >= 2);
    #undef N_BATCH

    firc_dot_free(d);
    firc_loop_destroy(loop);
    srv_stop(&srv);
    pki_free(&pki);
    PASS();
}

TEST backpressure_and_fragmented_frames_complete_cleanly(void)
{
    pki_bundle_t pki;
    ASSERT(pki_init(&pki, "IP:127.0.0.1", 1700));
    dot_srv_t srv;
    ASSERT(srv_start(&srv, &pki, SRV_NORMAL));
    atomic_store(&srv.pause_reads_ms, 80);
    atomic_store(&srv.fragment_responses, true);

    mark_hook_t mh = {0};
    atomic_init(&mh.sndbuf_size, 4096);

    firc_loop_t *loop = make_loop();
    firc_dot_t *d = firc_dot_new(loop);
    ASSERT_EQ(FIRC_OK, firc_dot_set_ca_file(d, pki.ca_path));
    firc_dot_sock_ops_t sops = {.open = test_sock_open, .set_mark = test_sock_set_mark, .ud = &mh};
    firc_dot_set_sock_ops(d, &sops);

    char url[128];
    snprintf(url, sizeof(url), "tls://127.0.0.1:%u", (unsigned)srv.port);
    uint16_t id = firc_dot_intern(d, url);
    ASSERT(id != 0);

    #define N_BP 20
    query_res_t res[N_BP];
    for (int i = 0; i < N_BP; i++) {
        memset(&res[i], 0, sizeof(res[i]));
        atomic_init(&res[i].pending, 1);
        uint8_t q[512];
        size_t ql = make_query(q, sizeof(q), (uint16_t)(0xe500u + (unsigned)i),
                               "a1234567890.b1234567890.c1234567890.backpressure.test");
        uint64_t tk = 0;
        ASSERT_EQ(FIRC_OK, firc_dot_query(d, id, 0, q, ql, 4000, on_q_done, &res[i], &tk));
    }
    struct timespec start;
    clock_gettime(CLOCK_MONOTONIC, &start);
    for (;;) {
        int left = 0;
        for (int i = 0; i < N_BP; i++) { left += atomic_load(&res[i].pending); }
        if (left == 0 || elapsed_since_ms(&start) > 5000u) { break; }
        run_loop_for_ms(loop, 20);
    }
    for (int i = 0; i < N_BP; i++) {
        ASSERT_EQ(0, atomic_load(&res[i].pending));
        ASSERT_EQ(FIRC_DOT_OK, res[i].st);
    }
    #undef N_BP

    firc_dot_free(d);
    firc_loop_destroy(loop);
    srv_stop(&srv);
    pki_free(&pki);
    PASS();
}

TEST rapid_rst_churn_handles_stale_epoll_events_safely(void)
{
    pki_bundle_t pki;
    ASSERT(pki_init(&pki, "IP:127.0.0.1", 1800));
    dot_srv_t srv;
    ASSERT(srv_start(&srv, &pki, SRV_NORMAL));
    atomic_store(&srv.rst_every_n, 2);

    firc_loop_t *loop = make_loop();
    firc_dot_t *d = firc_dot_new(loop);
    ASSERT_EQ(FIRC_OK, firc_dot_set_ca_file(d, pki.ca_path));

    char url[128];
    snprintf(url, sizeof(url), "tls://127.0.0.1:%u", (unsigned)srv.port);
    uint16_t id = firc_dot_intern(d, url);
    ASSERT(id != 0);

    for (int i = 0; i < 16; i++) {
        uint8_t q[128];
        size_t ql = make_query(q, sizeof(q), (uint16_t)(0xe600u + (unsigned)i), "churn.test");
        query_res_t res = {.loop = loop};
        atomic_init(&res.pending, 1);
        uint64_t tk = 0;
        ASSERT_EQ(FIRC_OK, firc_dot_query(d, id, 0, q, ql, 2000, on_q_done, &res, &tk));
        run_until_done(loop, &res.pending, 2000);
        ASSERT_EQ(FIRC_DOT_OK, res.st);
    }
    ASSERT(atomic_load(&srv.accepts) >= 8);

    firc_dot_free(d);
    firc_loop_destroy(loop);
    srv_stop(&srv);
    pki_free(&pki);
    PASS();
}

TEST bootstrap_sync_failure_does_not_wedge_resolving(void)
{
    firc_ip_t local_ip = {0};
    uint32_t be = 0;
    if (!find_local_non_sink_v4(&local_ip, &be)) { SKIP(); }

    pki_bundle_t pki;
    ASSERT(pki_init(&pki, "DNS:recover.test", 1900));
    dot_srv_t srv;
    ASSERT(srv_start_on(&srv, &pki, SRV_NORMAL, be));

    boot_hook_t bh = {.ip = local_ip, .ttl_s = 60};
    atomic_init(&bh.return_false, true);

    firc_loop_t *loop = make_loop();
    firc_dot_t *d = firc_dot_new(loop);
    ASSERT_EQ(FIRC_OK, firc_dot_set_ca_file(d, pki.ca_path));
    firc_dot_set_resolver(d, boot_dynamic_resolver, &bh);

    char url[128];
    snprintf(url, sizeof(url), "tls://recover.test:%u", (unsigned)srv.port);
    uint16_t id = firc_dot_intern(d, url);
    ASSERT(id != 0);

    uint8_t q[128];
    size_t ql = make_query(q, sizeof(q), 0xe701u, "first.test");
    query_res_t res = {.loop = loop};
    atomic_init(&res.pending, 1);
    uint64_t tk = 0;
    ASSERT_EQ(FIRC_OK, firc_dot_query(d, id, 0, q, ql, 2000, on_q_done, &res, &tk));
    run_until_done(loop, &res.pending, 2000);
    ASSERT_EQ(FIRC_DOT_NET, res.st);
    ASSERT_EQ(1, atomic_load(&bh.calls));

    atomic_store(&bh.return_false, false);
    nap_ms(5150);
    ql = make_query(q, sizeof(q), 0xe702u, "second.test");
    atomic_init(&res.pending, 1);
    ASSERT_EQ(FIRC_OK, firc_dot_query(d, id, 0, q, ql, 2000, on_q_done, &res, &tk));
    run_until_done(loop, &res.pending, 3000);
    ASSERT_EQ(FIRC_DOT_OK, res.st);
    ASSERT_EQ(2, atomic_load(&bh.calls));
    ASSERT_EQ(1, atomic_load(&srv.accepts));

    firc_dot_free(d);
    firc_loop_destroy(loop);
    srv_stop(&srv);
    pki_free(&pki);
    PASS();
}

TEST cancelled_query_on_silent_conn_still_drains_at_deadline(void)
{
    pki_bundle_t pki;
    ASSERT(pki_init(&pki, "IP:127.0.0.1", 1950));
    dot_srv_t srv;
    ASSERT(srv_start(&srv, &pki, SRV_NORMAL));
    atomic_store(&srv.silent_after_on_first, 1);

    firc_loop_t *loop = make_loop();
    firc_dot_t *d = firc_dot_new(loop);
    ASSERT_EQ(FIRC_OK, firc_dot_set_ca_file(d, pki.ca_path));

    char url[128];
    snprintf(url, sizeof(url), "tls://127.0.0.1:%u", (unsigned)srv.port);
    uint16_t id = firc_dot_intern(d, url);
    ASSERT(id != 0);

    uint8_t q[128];
    size_t ql = make_query(q, sizeof(q), 0xe801u, "warm.test");
    query_res_t res = {.loop = loop};
    atomic_init(&res.pending, 1);
    uint64_t tk = 0;
    ASSERT_EQ(FIRC_OK, firc_dot_query(d, id, 0, q, ql, 2000, on_q_done, &res, &tk));
    run_until_done(loop, &res.pending, 2000);
    ASSERT_EQ(FIRC_DOT_OK, res.st);
    ASSERT_EQ(1, atomic_load(&srv.accepts));

    query_res_t cancelled = {.loop = NULL};
    atomic_init(&cancelled.pending, 1);
    uint64_t tk2 = 0;
    ql = make_query(q, sizeof(q), 0xe802u, "silentcancel.test");
    ASSERT_EQ(FIRC_OK, firc_dot_query(d, id, 0, q, ql, 80, on_q_done, &cancelled, &tk2));
    nap_ms(20);
    firc_dot_cancel(d, tk2);
    run_loop_for_ms(loop, 120);
    ASSERT_EQ(1, atomic_load(&cancelled.pending));

    ql = make_query(q, sizeof(q), 0xe803u, "aftercancel.test");
    atomic_init(&res.pending, 1);
    ASSERT_EQ(FIRC_OK, firc_dot_query(d, id, 0, q, ql, 80, on_q_done, &res, &tk));
    run_until_done(loop, &res.pending, 1000);
    ASSERT_EQ(FIRC_DOT_OK, res.st);
    ASSERT_EQ(2, atomic_load(&srv.accepts));

    firc_dot_free(d);
    firc_loop_destroy(loop);
    srv_stop(&srv);
    pki_free(&pki);
    PASS();
}

TEST draining_with_active_inflight_dispatches_waiters_immediately(void)
{
    pki_bundle_t pki;
    ASSERT(pki_init(&pki, "IP:127.0.0.1", 1980));
    dot_srv_t srv;
    ASSERT(srv_start(&srv, &pki, SRV_NORMAL));
    atomic_store(&srv.silent_after_on_first, 1);

    firc_loop_t *loop = make_loop();
    firc_dot_t *d = firc_dot_new(loop);
    ASSERT_EQ(FIRC_OK, firc_dot_set_ca_file(d, pki.ca_path));

    char url[128];
    snprintf(url, sizeof(url), "tls://127.0.0.1:%u", (unsigned)srv.port);
    uint16_t id = firc_dot_intern(d, url);
    ASSERT(id != 0);

    uint8_t q[128];
    size_t ql = make_query(q, sizeof(q), 0xe900u, "warm.test");
    query_res_t r0 = {.loop = loop};
    atomic_init(&r0.pending, 1);
    uint64_t tk = 0;
    ASSERT_EQ(FIRC_OK, firc_dot_query(d, id, 0, q, ql, 2000, on_q_done, &r0, &tk));
    run_until_done(loop, &r0.pending, 2000);
    ASSERT_EQ(FIRC_DOT_OK, r0.st);

    query_res_t r_short = {.loop = NULL};
    atomic_init(&r_short.pending, 1);
    ql = make_query(q, sizeof(q), 0xe901u, "short.test");
    ASSERT_EQ(FIRC_OK, firc_dot_query(d, id, 0, q, ql, 80, on_q_done, &r_short, &tk));

    query_res_t r_long[3];
    for (int i = 0; i < 3; i++) {
        memset(&r_long[i], 0, sizeof(r_long[i]));
        atomic_init(&r_long[i].pending, 1);
        ql = make_query(q, sizeof(q), (uint16_t)(0xe910u + (unsigned)i), "long.test");
        ASSERT_EQ(FIRC_OK, firc_dot_query(d, id, 0, q, ql, 2000, on_q_done, &r_long[i], &tk));
    }

    run_until_done(loop, &r_short.pending, 1000);
    ASSERT_EQ(FIRC_DOT_TIMEOUT, r_short.st);

    query_res_t r_next = {.loop = loop};
    atomic_init(&r_next.pending, 1);
    ql = make_query(q, sizeof(q), 0xe9ffu, "next.test");
    struct timespec t0;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    ASSERT_EQ(FIRC_OK, firc_dot_query(d, id, 0, q, ql, 500, on_q_done, &r_next, &tk));
    run_until_done(loop, &r_next.pending, 1000);
    ASSERT_EQ(FIRC_DOT_OK, r_next.st);
    ASSERT(elapsed_since_ms(&t0) < 400u);
    ASSERT(atomic_load(&srv.accepts) >= 2);

    firc_dot_free(d);
    firc_loop_destroy(loop);
    srv_stop(&srv);
    pki_free(&pki);
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_IGN);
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
    RUN_TEST(silent_connection_drains_and_opens_replacement);
    RUN_TEST(draining_conn_answers_other_inflight_then_closes);
    RUN_TEST(selective_drop_recovers_via_retry_on_another_connection);
    RUN_TEST(rst_after_read_with_queued_waiters_has_no_uaf);
    RUN_TEST(bootstrap_ttl_expiry_keeps_ready_connection_serving);
    RUN_TEST(slow_handshake_survives_waiter_timeout_and_preserves_session);
    RUN_TEST(write_batching_coalesces_burst_frames);
    RUN_TEST(backpressure_and_fragmented_frames_complete_cleanly);
    RUN_TEST(rapid_rst_churn_handles_stale_epoll_events_safely);
    RUN_TEST(bootstrap_sync_failure_does_not_wedge_resolving);
    RUN_TEST(cancelled_query_on_silent_conn_still_drains_at_deadline);
    RUN_TEST(draining_with_active_inflight_dispatches_waiters_immediately);
    GREATEST_MAIN_END();
}
