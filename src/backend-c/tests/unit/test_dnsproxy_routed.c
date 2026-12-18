#include "greatest.h"

#include "dnsproxy_fixture.h"

#define NSRV_LOG 32

typedef struct {
    int ufd, tfd;
    uint16_t port;
    uint8_t id;
    pthread_t th;
    _Atomic int stop;
    _Atomic int received;
    _Atomic int tc;
    _Atomic int rcode;
    _Atomic int hold;
    _Atomic int no_a;
    _Atomic uint32_t a_ip;
    _Atomic int tcp_received;
    pthread_mutex_t mu;
    char names[NSRV_LOG][300];
    uint16_t types[NSRV_LOG];
    int n;
} nsrv_t;

static size_t nsrv_answer(nsrv_t *s, const uint8_t *q, size_t qlen, uint8_t *a, bool udp) {
    size_t qd_end = 0;
    int qt = query_type(q, qlen, &qd_end);
    if (qt < 0) { return 0; }
    pthread_mutex_lock(&s->mu);
    if (s->n < NSRV_LOG) {
        if (firc_dns_name_to_string(q + 12, qd_end - 16, s->names[s->n], sizeof(s->names[0]), NULL) != FIRC_OK) {
            s->names[s->n][0] = '\0';
        }
        s->types[s->n] = (uint16_t)qt;
        s->n++;
    }
    pthread_mutex_unlock(&s->mu);
    atomic_fetch_add(&s->received, 1);
    while (atomic_load(&s->hold) && !atomic_load(&s->stop)) {
        struct timespec ts = {.tv_sec = 0, .tv_nsec = 5 * 1000000L};
        nanosleep(&ts, NULL);
    }
    memcpy(a, q, qd_end);
    int rc = atomic_load(&s->rcode);
    a[2] = 0x81;
    a[3] = (uint8_t)(0x80 | (rc & 0x0f));
    memset(a + 6, 0, 6);
    size_t p = qd_end;
    if (udp && atomic_load(&s->tc)) {
        a[2] |= 0x02;
        return p;
    }
    if (rc != 0) { return p; }
    if (qt == FIRC_DNS_TYPE_A && !atomic_load(&s->no_a)) {
        uint32_t v = atomic_load(&s->a_ip);
        const uint8_t ip[4] = {v != 0 ? (uint8_t)(v >> 24) : 10, v != 0 ? (uint8_t)(v >> 16) : 9,
                               v != 0 ? (uint8_t)(v >> 8) : s->id, v != 0 ? (uint8_t)v : 1};
        a[7] = 1;
        p = hup_put_rr(a, p, q + 12, qd_end - 16, FIRC_DNS_TYPE_A, 600, ip, 4);
    } else if (qt == FIRC_DNS_TYPE_AAAA) {
        const uint8_t ip[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, s->id};
        a[7] = 1;
        p = hup_put_rr(a, p, q + 12, qd_end - 16, FIRC_DNS_TYPE_AAAA, 600, ip, 16);
    }
    return p;
}

static void nsrv_tcp(nsrv_t *s, int c) {
    struct timeval tv = {.tv_sec = 2, .tv_usec = 0};
    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    uint8_t hdr[2], q[512], a[1024];
    if (recv(c, hdr, 2, MSG_WAITALL) != 2) { return; }
    size_t want = ((size_t)hdr[0] << 8) | hdr[1];
    if (want > sizeof(q) || recv(c, q, want, MSG_WAITALL) != (ssize_t)want) { return; }
    atomic_fetch_add(&s->tcp_received, 1);
    size_t alen = nsrv_answer(s, q, want, a + 2, false);
    if (alen == 0) { return; }
    a[0] = (uint8_t)(alen >> 8);
    a[1] = (uint8_t)alen;
    (void)send(c, a, alen + 2, MSG_NOSIGNAL);
}

static void *nsrv_serve(void *arg) {
    nsrv_t *s = arg;
    while (!atomic_load(&s->stop)) {
        struct pollfd pf[2] = {{.fd = s->ufd, .events = POLLIN}, {.fd = s->tfd, .events = POLLIN}};
        if (poll(pf, 2, 50) <= 0) { continue; }
        if (pf[0].revents & POLLIN) {
            uint8_t q[512], a[1024];
            struct sockaddr_storage from;
            socklen_t fl = sizeof(from);
            ssize_t n = recvfrom(s->ufd, q, sizeof(q), 0, (struct sockaddr *)&from, &fl);
            if (n > 12) {
                size_t alen = nsrv_answer(s, q, (size_t)n, a, true);
                if (alen > 0) { sendto(s->ufd, a, alen, 0, (struct sockaddr *)&from, fl); }
            }
        }
        if (pf[1].revents & POLLIN) {
            int c = accept(s->tfd, NULL, NULL);
            if (c >= 0) {
                nsrv_tcp(s, c);
                close(c);
            }
        }
    }
    return NULL;
}

static bool nsrv_bind(nsrv_t *s) {
    for (int attempt = 0; attempt < 32; attempt++) {
        s->ufd = socket(AF_INET, SOCK_DGRAM, 0);
        s->tfd = socket(AF_INET, SOCK_STREAM, 0);
        int one = 1;
        setsockopt(s->tfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        uint16_t again = 0;
        if (s->ufd >= 0 && s->tfd >= 0 && bind_loopback(s->ufd, 0, &s->port) &&
            bind_loopback(s->tfd, s->port, &again) && listen(s->tfd, 8) == 0) {
            return true;
        }
        if (s->ufd >= 0) { close(s->ufd); }
        if (s->tfd >= 0) { close(s->tfd); }
    }
    return false;
}

static bool nsrv_start(nsrv_t *s, uint8_t id) {
    memset(s, 0, sizeof(*s));
    s->id = id;
    pthread_mutex_init(&s->mu, NULL);
    if (!nsrv_bind(s)) { return false; }
    if (pthread_create(&s->th, NULL, nsrv_serve, s) != 0) {
        close(s->ufd);
        close(s->tfd);
        return false;
    }
    return true;
}

static void nsrv_stop(nsrv_t *s) {
    atomic_store(&s->stop, 1);
    pthread_join(s->th, NULL);
    close(s->ufd);
    close(s->tfd);
    pthread_mutex_destroy(&s->mu);
}

static int nsrv_asked(nsrv_t *s, const char *name, uint16_t qtype) {
    int c = 0;
    pthread_mutex_lock(&s->mu);
    for (int i = 0; i < s->n; i++) {
        if (strcmp(s->names[i], name) == 0 && s->types[i] == qtype) { c++; }
    }
    pthread_mutex_unlock(&s->mu);
    return c;
}

#define RA_MARK_R 0x40010000u
#define RA_MARK_X 0x40020000u

typedef struct {
    firc_config_t cfg;
    firc_fakeip_t *pool;
    firc_dns_pipeline_t *pl;
    firc_resolve_router_t *router;
    nsrv_t grp, common;
    live_t lv;
} rafx_t;

static void ra_chain(firc_group_t *g, const char *head, char tag, int hops, const char *last) {
    char from[128], to[128];
    snprintf(from, sizeof(from), "%s", head);
    for (int i = 1; i <= hops; i++) {
        memset(to, tag, 60);
        to[60] = (char)('0' + i);
        snprintf(to + 61, sizeof(to) - 61, ".example.com");
        hosts_rule(g, from, to);
        memcpy(from, to, sizeof(from));
    }
    hosts_rule(g, from, last);
}

static firc_resolver_addr_t ra_resolver(uint16_t port) {
    firc_resolver_addr_t a;
    memset(&a, 0, sizeof(a));
    a.ip.len = 4;
    a.ip.b[0] = 127;
    a.ip.b[3] = 1;
    a.port = port;
    return a;
}

static void ra_publish(rafx_t *fx) {
    static firc_resolver_addr_t fw[1];
    fw[0] = ra_resolver(fx->grp.port);
    firc_resolve_input_t in[2] = {
        {.group = fx->cfg.groups[0], .mark = RA_MARK_R, .v6_route = true, .firmware = fw, .n_firmware = 1},
        {.group = fx->cfg.groups[1], .mark = RA_MARK_X, .v6_route = true, .ktcp = true, .firmware = fw, .n_firmware = 1},
    };
    firc_resolve_table_t t;
    if (firc_resolve_table_build(in, 2, NULL, &t) == FIRC_OK) { firc_resolve_router_publish(fx->router, &t); }
}

static bool g_ra_fallback_off;

static bool rafx_up_with(rafx_t *fx, bool publish, size_t max_names, bool cache) {
    memset(fx, 0, sizeof(*fx));
    if (firc_config_init_defaults(&fx->cfg) != FIRC_OK) { return false; }
    firc_group_t *r = firc_group_new();
    firc_strset(&r->name, "r");
    firc_strset(&r->iface, "nwg0");
    r->enable = true;
    r->cloudflare = true;
    r->resolve.fallback = !g_ra_fallback_off;
    g_ra_fallback_off = false;
    r->id.b[3] = 7;
    hosts_rule(r, "pin.example.com", "10.8.0.5");
    hosts_rule(r, "pin.example.com", "2001:db8:8::5");
    hosts_rule(r, "alias.example.com", "target.example.net");
    hosts_rule(r, "sixr.example.com", "2001:db8:6::7");
    hosts_rule(r, "cf.example.com", "104.16.0.1");
    hosts_rule(r, "inpool.example.com", "198.18.200.7");
    hosts_rule(r, "mixed.example.com", "198.18.200.7");
    hosts_rule(r, "mixed.example.com", "10.8.0.6");
    ra_chain(r, "long.example.com", 'l', 8, "10.8.0.9");
    firc_config_add_group(&fx->cfg, r);
    firc_group_t *x = firc_group_new();
    firc_strset(&x->name, "x");
    firc_strset(&x->iface, "nwg1");
    x->enable = true;
    x->id.b[3] = 8;
    hosts_rule(x, "six.example.com", "2001:db8:6::6");
    ra_chain(x, "lx.example.com", 'y', 7, "gone.example.net");
    firc_config_add_group(&fx->cfg, x);
    firc_fakeip_cfg_t c;
    memset(&c, 0, sizeof(c));
    c.v4.base.len = 4;
    c.v4.base.b[0] = 198;
    c.v4.base.b[1] = 18;
    c.v4.pool_cidr = 15;
    c.v4.chunk_cidr = 24;
    c.v6.base.len = 16;
    const uint8_t v6base[6] = {0xfd, 0x37, 0x9a, 0x5c, 0xbe, 0x10};
    memcpy(c.v6.base.b, v6base, sizeof(v6base));
    c.v6.pool_cidr = 48;
    c.v6.chunk_cidr = 64;
    c.max_names = max_names;
    c.idle_secs = 86400;
    c.clamp_secs = 300;
    if (firc_fakeip_new(&c, &fx->pool) != FIRC_OK) { return false; }
    fx->pl = firc_dns_pipeline_create();
    fx->router = firc_resolve_router_new(fx->pl);
    if (fx->pl == NULL || fx->router == NULL) { return false; }
    firc_dns_pipeline_set_snapshot(fx->pl, firc_ruleset_snapshot_build(&fx->cfg));
    firc_dns_pipeline_set_pool(fx->pl, fx->pool, 300);
    firc_dns_pipeline_set_v6_fn(fx->pl, firc_resolve_router_carries_v6, fx->router);
    firc_dns_pipeline_set_cross_fn(fx->pl, firc_resolve_router_cross_v6, fx->router);
    if (!nsrv_start(&fx->grp, 1)) { return false; }
    if (!nsrv_start(&fx->common, 2)) { return false; }
    if (publish) { ra_publish(fx); }
    rec_reset();
    g_live_ops = &REC_OPS;
    g_live_router = fx->router;
    g_live_pipe = fx->pl;
    g_pipe_cross = true;
    g_live_pool = fx->pool;
    g_live_clamp = 300;
    g_live_cache = cache;
    g_live_upstream_port = fx->common.port;
    return live_start(&fx->lv);
}

static bool rafx_up(rafx_t *fx, bool publish) {
    return rafx_up_with(fx, publish, 0, false);
}

static void rafx_down(rafx_t *fx) {
    g_ra_fallback_off = false;
    live_stop(&fx->lv);
    nsrv_stop(&fx->grp);
    nsrv_stop(&fx->common);
    firc_resolve_router_free(fx->router);
    firc_dns_pipeline_destroy(fx->pl);
    firc_fakeip_free(fx->pool);
    firc_config_clear(&fx->cfg);
}

static size_t ra_query(uint8_t *q, uint16_t id, const char *name, uint16_t qtype) {
    memset(q, 0, 12);
    q[0] = (uint8_t)(id >> 8);
    q[1] = (uint8_t)id;
    q[2] = 0x01;
    q[5] = 1;
    size_t wl = 0;
    if (!firc_dns_name_from_text(name, q + 12, &wl)) { return 0; }
    size_t p = 12 + wl;
    q[p++] = (uint8_t)(qtype >> 8);
    q[p++] = (uint8_t)qtype;
    q[p++] = 0;
    q[p++] = 1;
    return p;
}

static int ra_udp_send(uint16_t port, uint16_t id, const char *name, uint16_t qtype, int wait_ms) {
    int c = socket(AF_INET, SOCK_DGRAM, 0);
    if (c < 0) { return -1; }
    struct timeval tv = {.tv_sec = wait_ms / 1000, .tv_usec = (wait_ms % 1000) * 1000};
    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    struct sockaddr_in pa;
    memset(&pa, 0, sizeof(pa));
    pa.sin_family = AF_INET;
    pa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    pa.sin_port = htons(port);
    uint8_t q[512];
    size_t qlen = ra_query(q, id, name, qtype);
    if (qlen == 0 || sendto(c, q, qlen, 0, (struct sockaddr *)&pa, sizeof(pa)) != (ssize_t)qlen) {
        close(c);
        return -1;
    }
    return c;
}

static firc_dns_msg_t *ra_udp_read(int c, size_t *len_out) {
    uint8_t r[4096];
    ssize_t n = c >= 0 ? recv(c, r, sizeof(r), 0) : -1;
    if (c >= 0) { close(c); }
    firc_dns_msg_t *m = NULL;
    if (n <= 0 || firc_dns_msg_parse(r, (size_t)n, &m) != FIRC_OK) { return NULL; }
    if (len_out != NULL) { *len_out = (size_t)n; }
    return m;
}

static firc_dns_msg_t *ra_ask_tcp(uint16_t port, uint16_t id, const char *name, uint16_t qtype) {
    uint8_t q[512];
    size_t qlen = ra_query(q, id, name, qtype);
    int c = qlen > 0 ? tcp_open(port) : -1;
    if (c < 0) { return NULL; }
    uint8_t framed[514];
    framed[0] = (uint8_t)(qlen >> 8);
    framed[1] = (uint8_t)qlen;
    memcpy(framed + 2, q, qlen);
    uint8_t hdr[2], r[4096];
    ssize_t n = -1;
    if (send(c, framed, qlen + 2, MSG_NOSIGNAL) == (ssize_t)(qlen + 2) && recv(c, hdr, 2, MSG_WAITALL) == 2) {
        size_t want = ((size_t)hdr[0] << 8) | hdr[1];
        n = want <= sizeof(r) ? recv(c, r, want, MSG_WAITALL) : -1;
        if (n != (ssize_t)want) { n = -1; }
    }
    close(c);
    firc_dns_msg_t *m = NULL;
    if (n <= 0 || firc_dns_msg_parse(r, (size_t)n, &m) != FIRC_OK) { return NULL; }
    return m;
}

static firc_dns_msg_t *ra_ask(rafx_t *fx, uint16_t id, const char *name, uint16_t qtype, bool tcp) {
    if (tcp) { return ra_ask_tcp(fx->lv.proxy_port, id, name, qtype); }
    return ra_udp_read(ra_udp_send(fx->lv.proxy_port, id, name, qtype, 3000), NULL);
}

static const firc_dns_rr_t *ra_only(const firc_dns_msg_t *m, uint16_t type) {
    const firc_dns_rr_t *got = NULL;
    for (size_t i = 0; i < m->n_answers; i++) {
        if (m->answers[i].rtype != type) { continue; }
        if (got != NULL) { return NULL; }
        got = &m->answers[i];
    }
    return got;
}

typedef struct {
    firc_ip_t fake;
    char gid[FIRC_ID_STR_LEN];
    firc_ip_t real;
    int hits;
} ra_pair_t;

static void ra_find_pair(void *ud, const char *qname, const char *group_id, const firc_ip_t *fake,
                         const firc_ip_t *real) {
    ra_pair_t *w = ud;
    (void)qname;
    if (real == NULL || fake->len != w->fake.len || memcmp(fake->b, w->fake.b, fake->len) != 0) { return; }
    snprintf(w->gid, sizeof(w->gid), "%s", group_id);
    w->real = *real;
    w->hits++;
}

static bool ra_behind(rafx_t *fx, const firc_dns_rr_t *rr, uint8_t group, const char *real_text) {
    if (rr == NULL) { return false; }
    ra_pair_t w;
    memset(&w, 0, sizeof(w));
    memcpy(w.fake.b, rr->rdata, rr->rdata_len);
    w.fake.len = (uint8_t)rr->rdata_len;
    const char *gid4 = NULL;
    if (w.fake.len == 4 && firc_fakeip_pair_of(fx->pool, &w.fake, &gid4, &w.real)) {
        snprintf(w.gid, sizeof(w.gid), "%s", gid4);
        w.hits = 1;
    } else if (w.fake.len == 16) {
        firc_fakeip_walk(fx->pool, ra_find_pair, &w);
    }
    firc_id_t want = {{0, 0, 0, group}};
    char want_id[FIRC_ID_STR_LEN];
    firc_id_format(want, want_id);
    firc_ip_t expect = {{0}, 0};
    expect.len = strchr(real_text, ':') != NULL ? 16 : 4;
    if (inet_pton(expect.len == 16 ? AF_INET6 : AF_INET, real_text, expect.b) != 1) { return false; }
    return w.hits == 1 && strcmp(w.gid, want_id) == 0 && w.real.len == expect.len &&
           memcmp(w.real.b, expect.b, expect.len) == 0;
}

static bool ra_in_pool(const firc_dns_rr_t *rr) {
    if (rr == NULL) { return false; }
    if (rr->rdata_len == 4) { return rr->rdata[0] == 198 && (rr->rdata[1] & 0xfe) == 18; }
    static const uint8_t v6base[6] = {0xfd, 0x37, 0x9a, 0x5c, 0xbe, 0x10};
    return rr->rdata_len == 16 && memcmp(rr->rdata, v6base, 6) == 0;
}

static int ra_resolvers_asked(rafx_t *fx) {
    return atomic_load(&fx->grp.received) + atomic_load(&fx->common.received);
}

TEST an_answered_a_gets_a_fake_of_its_group(void) {
    rafx_t fx;
    ASSERT(rafx_up(&fx, true));
    for (int tcp = 0; tcp < 2; tcp++) {
        firc_dns_msg_t *m = ra_ask(&fx, (uint16_t)(0x7a01 + tcp), "pin.example.com", FIRC_DNS_TYPE_A, tcp != 0);
        ASSERT(m != NULL);
        ASSERT_EQ(0u, m->flags & 0x000fu);
        ASSERT_EQ_FMT((size_t)1, m->n_answers, "%zu");
        const firc_dns_rr_t *a = ra_only(m, FIRC_DNS_TYPE_A);
        ASSERT(ra_in_pool(a));
        ASSERT(ra_behind(&fx, a, 7, "10.8.0.5"));
        firc_dns_msg_free(m);
    }
    ASSERT_EQ(0, ra_resolvers_asked(&fx));
    ASSERT_EQ(1, atomic_load(&g_pipe_answered));
    ASSERT_EQ(0, atomic_load(&g_answered_calls));
    ASSERT_EQ((uint64_t)0, inflight_settled(fx.lv.proxy, 0));
    rafx_down(&fx);
    PASS();
}

TEST an_answered_aaaa_is_routed_under_drop_aaaa(void) {
    rafx_t fx;
    ASSERT(rafx_up(&fx, true));
    firc_dnsproxy_set_disable_drop_aaaa(fx.lv.proxy, false);
    firc_dns_msg_t *m = ra_ask(&fx, 0x7a03, "pin.example.com", FIRC_DNS_TYPE_AAAA, false);
    ASSERT(m != NULL);
    ASSERT_EQ(0u, m->flags & 0x000fu);
    const firc_dns_rr_t *aaaa = ra_only(m, FIRC_DNS_TYPE_AAAA);
    ASSERT(ra_in_pool(aaaa));
    ASSERT(ra_behind(&fx, aaaa, 7, "2001:db8:8::5"));
    firc_dns_msg_free(m);
    ASSERT_EQ(0, ra_resolvers_asked(&fx));
    rafx_down(&fx);
    PASS();
}

TEST a_routed_cname_target_is_asked_of_the_group_resolver(void) {
    rafx_t fx;
    ASSERT(rafx_up(&fx, true));
    firc_dns_msg_t *m = ra_ask(&fx, 0x7a04, "alias.example.com", FIRC_DNS_TYPE_A, false);
    ASSERT(m != NULL);
    ASSERT_EQ(0u, m->flags & 0x000fu);
    ASSERT_EQ_FMT((size_t)1, m->n_answers, "%zu");
    const firc_dns_rr_t *a = ra_only(m, FIRC_DNS_TYPE_A);
    static const uint8_t alias_wire[] = "\005alias\007example\003com";
    ASSERT(a != NULL);
    ASSERT_EQ(sizeof(alias_wire), a->name_len);
    ASSERT_MEM_EQ(alias_wire, a->name, sizeof(alias_wire));
    ASSERT(ra_behind(&fx, a, 7, "10.9.1.1"));
    firc_dns_msg_free(m);
    ASSERT_EQ(1, nsrv_asked(&fx.grp, "target.example.net.", FIRC_DNS_TYPE_A));
    ASSERT_EQ(1, atomic_load(&fx.grp.received));
    ASSERT_EQ(0, atomic_load(&fx.common.received));
    ASSERT_EQ(RA_MARK_R, atomic_load(&g_rec.last_mark));
    rafx_down(&fx);
    PASS();
}

TEST a_routed_target_lookup_keeps_aaaa(void) {
    rafx_t fx;
    ASSERT(rafx_up(&fx, true));
    firc_dns_msg_t *m = ra_ask(&fx, 0x7a05, "alias.example.com", FIRC_DNS_TYPE_AAAA, false);
    ASSERT(m != NULL);
    const firc_dns_rr_t *aaaa = ra_only(m, FIRC_DNS_TYPE_AAAA);
    ASSERT(ra_in_pool(aaaa));
    ASSERT(ra_behind(&fx, aaaa, 7, "2001:db8::1"));
    firc_dns_msg_free(m);
    ASSERT_EQ(1, nsrv_asked(&fx.grp, "target.example.net.", FIRC_DNS_TYPE_AAAA));
    rafx_down(&fx);
    PASS();
}

TEST a_routed_target_lookup_keeps_aaaa_over_tc(void) {
    rafx_t fx;
    ASSERT(rafx_up(&fx, true));
    atomic_store(&fx.grp.tc, 1);
    firc_dns_msg_t *m = ra_ask(&fx, 0x7a06, "alias.example.com", FIRC_DNS_TYPE_AAAA, false);
    ASSERT(m != NULL);
    const firc_dns_rr_t *aaaa = ra_only(m, FIRC_DNS_TYPE_AAAA);
    ASSERT(ra_in_pool(aaaa));
    ASSERT(ra_behind(&fx, aaaa, 7, "2001:db8::1"));
    firc_dns_msg_free(m);
    ASSERT_EQ(1, atomic_load(&fx.grp.tcp_received));
    ASSERT_EQ(2, nsrv_asked(&fx.grp, "target.example.net.", FIRC_DNS_TYPE_AAAA));
    ASSERT_EQ(0, atomic_load(&fx.common.received));
    rafx_down(&fx);
    PASS();
}

TEST a_routed_target_answered_from_the_cache_is_still_a_fake(void) {
    rafx_t fx;
    ASSERT(rafx_up_with(&fx, true, 0, true));
    uint8_t first[4] = {0};
    for (int i = 0; i < 2; i++) {
        firc_dns_msg_t *m = ra_ask(&fx, (uint16_t)(0x7a07 + i), "alias.example.com", FIRC_DNS_TYPE_A, false);
        ASSERT(m != NULL);
        const firc_dns_rr_t *a = ra_only(m, FIRC_DNS_TYPE_A);
        ASSERT(ra_in_pool(a));
        ASSERT(ra_behind(&fx, a, 7, "10.9.1.1"));
        if (i == 0) {
            memcpy(first, a->rdata, 4);
        } else {
            ASSERT_MEM_EQ(first, a->rdata, 4);
        }
        firc_dns_msg_free(m);
    }
    ASSERT_EQ((int)FIRC_DNS_RESOLVER_CACHE, atomic_load(&g_pipe_resolver));
    ASSERT_EQ(1, atomic_load(&fx.grp.received));
    ASSERT_EQ(0, atomic_load(&fx.common.received));
    ASSERT_EQ((uint64_t)0, inflight_settled(fx.lv.proxy, 0));
    rafx_down(&fx);
    PASS();
}

TEST a_routed_target_of_a_down_group_asks_the_common_upstream(void) {
    rafx_t fx;
    ASSERT(rafx_up(&fx, false));
    firc_dns_msg_t *m = ra_ask(&fx, 0x7a09, "alias.example.com", FIRC_DNS_TYPE_AAAA, false);
    ASSERT(m != NULL);
    firc_dns_msg_free(m);
    m = ra_ask(&fx, 0x7a0a, "alias.example.com", FIRC_DNS_TYPE_A, false);
    ASSERT(m != NULL);
    const firc_dns_rr_t *a = ra_only(m, FIRC_DNS_TYPE_A);
    ASSERT(ra_in_pool(a));
    ASSERT(ra_behind(&fx, a, 7, "10.9.2.1"));
    firc_dns_msg_free(m);
    ASSERT_EQ(1, nsrv_asked(&fx.common, "target.example.net.", FIRC_DNS_TYPE_A));
    ASSERT_EQ(1, nsrv_asked(&fx.common, "target.example.net.", FIRC_DNS_TYPE_AAAA));
    ASSERT_EQ(0, atomic_load(&fx.grp.received));
    ASSERT_EQ(0, atomic_load(&g_rec.marks));
    rafx_down(&fx);
    PASS();
}

TEST an_answered_name_of_a_down_group_gets_a_fake_not_the_real(void) {
    rafx_t fx;
    ASSERT(rafx_up(&fx, false));
    firc_dns_msg_t *m = ra_ask(&fx, 0x7a0b, "pin.example.com", FIRC_DNS_TYPE_A, false);
    ASSERT(m != NULL);
    ASSERT_EQ(0u, m->flags & 0x000fu);
    ASSERT_EQ_FMT((size_t)1, m->n_answers, "%zu");
    const firc_dns_rr_t *a = ra_only(m, FIRC_DNS_TYPE_A);
    ASSERT(ra_in_pool(a));
    ASSERT(ra_behind(&fx, a, 7, "10.8.0.5"));
    firc_dns_msg_free(m);
    ASSERT_EQ(0, ra_resolvers_asked(&fx));
    rafx_down(&fx);
    PASS();
}

TEST an_answered_name_is_held_for_dnat(void) {
    rafx_t fx;
    ASSERT(rafx_up(&fx, true));
    int c = ra_udp_send(fx.lv.proxy_port, 0x7a0c, "pin.example.com", FIRC_DNS_TYPE_A, 3000);
    ASSERT(c >= 0);
    wait_held(fx.lv.proxy, 1);
    ASSERT_EQ((size_t)1, firc_dnsproxy_held(fx.lv.proxy));
    firc_dns_msg_t *m = ra_udp_read(c, NULL);
    ASSERT(m != NULL);
    ASSERT(ra_behind(&fx, ra_only(m, FIRC_DNS_TYPE_A), 7, "10.8.0.5"));
    firc_dns_msg_free(m);
    ASSERT_EQ((size_t)0, firc_dnsproxy_held(fx.lv.proxy));
    rafx_down(&fx);
    PASS();
}

TEST an_answered_name_is_never_asked_itself(void) {
    rafx_t fx;
    ASSERT(rafx_up(&fx, true));
    const uint16_t types[] = {FIRC_DNS_TYPE_A, FIRC_DNS_TYPE_AAAA, FIRC_DNS_TYPE_MX, FIRC_DNS_TYPE_HTTPS};
    for (size_t i = 0; i < 4; i++) {
        firc_dns_msg_t *m = ra_ask(&fx, (uint16_t)(0x7a10 + i), "pin.example.com", types[i], false);
        ASSERT(m != NULL);
        firc_dns_msg_free(m);
    }
    ASSERT_EQ(0, ra_resolvers_asked(&fx));
    ASSERT_EQ(0, atomic_load(&g_rec.opens));
    rafx_down(&fx);
    PASS();
}

TEST an_answered_mx_is_nodata_journalled_passed(void) {
    rafx_t fx;
    ASSERT(rafx_up(&fx, true));
    firc_dns_msg_t *m = ra_ask(&fx, 0x7a14, "pin.example.com", FIRC_DNS_TYPE_MX, false);
    ASSERT(m != NULL);
    ASSERT_EQ(0u, m->flags & 0x000fu);
    ASSERT_EQ_FMT((size_t)0, m->n_answers, "%zu");
    firc_dns_msg_free(m);
    ASSERT_EQ(1, atomic_load(&g_answered_calls));
    ASSERT_EQ((int)FIRC_DNS_PASSED, atomic_load(&g_answered_why));
    ASSERT_EQ((int)FIRC_DNS_RESOLVER_LOCAL, atomic_load(&g_answered_resolver));
    ASSERT_EQ(0, atomic_load(&g_pipe_calls));
    ASSERT_EQ(1, atomic_load(&g_tally_n));
    ASSERT_EQ(7, g_tallies[0].owner);
    rafx_down(&fx);
    PASS();
}

TEST an_answered_a_with_only_aaaa_takes_the_cross_path(void) {
    rafx_t fx;
    ASSERT(rafx_up(&fx, true));
    firc_dns_msg_t *m = ra_ask(&fx, 0x7a15, "six.example.com", FIRC_DNS_TYPE_A, false);
    ASSERT(m != NULL);
    ASSERT_EQ(0u, m->flags & 0x000fu);
    ASSERT_EQ_FMT((size_t)1, m->n_answers, "%zu");
    const firc_dns_rr_t *a = ra_only(m, FIRC_DNS_TYPE_A);
    ASSERT(ra_in_pool(a));
    ASSERT(ra_behind(&fx, a, 8, "2001:db8:6::6"));
    firc_dns_msg_free(m);
    ASSERT_EQ(1, atomic_load(&g_cross_calls));
    ASSERT_EQ((int)FIRC_DNS_RESOLVER_LOCAL, atomic_load(&g_cross_resolver));

    m = ra_ask(&fx, 0x7a16, "sixr.example.com", FIRC_DNS_TYPE_A, false);
    ASSERT(m != NULL);
    ASSERT_EQ(0u, m->flags & 0x000fu);
    ASSERT_EQ_FMT((size_t)0, m->n_answers, "%zu");
    firc_dns_msg_free(m);
    ASSERT_EQ(2, atomic_load(&g_cross_calls));
    m = ra_ask(&fx, 0x7a25, "six.example.com", FIRC_DNS_TYPE_AAAA, false);
    ASSERT(m != NULL);
    ASSERT(ra_behind(&fx, ra_only(m, FIRC_DNS_TYPE_AAAA), 8, "2001:db8:6::6"));
    firc_dns_msg_free(m);
    ASSERT_EQ(2, atomic_load(&g_cross_calls));
    ASSERT_EQ(0, ra_resolvers_asked(&fx));
    rafx_down(&fx);

    ASSERT(rafx_up(&fx, true));
    live_stop(&fx.lv);
    g_live_ops = &REC_OPS;
    g_live_router = fx.router;
    g_live_pipe = fx.pl;
    g_live_upstream_port = fx.common.port;
    ASSERT(live_start(&fx.lv));
    m = ra_ask(&fx, 0x7a17, "six.example.com", FIRC_DNS_TYPE_A, false);
    ASSERT(m != NULL);
    ASSERT_EQ(0u, m->flags & 0x000fu);
    ASSERT(ra_only(m, FIRC_DNS_TYPE_AAAA) == NULL);
    ASSERT(ra_only(m, FIRC_DNS_TYPE_A) == NULL);
    firc_dns_msg_free(m);
    ASSERT_EQ(0, atomic_load(&g_cross_calls));
    ASSERT_EQ(0, ra_resolvers_asked(&fx));
    rafx_down(&fx);
    PASS();
}

typedef struct {
    rafx_t *fx;
    firc_config_t cfg;
    _Atomic int done;
} ra_swap_t;

static void ra_swap_on_loop(firc_loop_t *loop, void *ud) {
    (void)loop;
    ra_swap_t *s = ud;
    firc_dns_pipeline_set_snapshot(s->fx->pl, firc_ruleset_snapshot_build(&s->cfg));
    atomic_store(&s->done, 1);
}

TEST a_swap_during_the_target_lookup_never_leaks_the_real(void) {
    rafx_t fx;
    ASSERT(rafx_up(&fx, true));
    atomic_store(&fx.grp.hold, 1);
    int c = ra_udp_send(fx.lv.proxy_port, 0x7a18, "alias.example.com", FIRC_DNS_TYPE_A, 3000);
    ASSERT(c >= 0);
    for (int i = 0; i < 200 && atomic_load(&fx.grp.received) < 1; i++) {
        struct timespec ts = {.tv_sec = 0, .tv_nsec = 5 * 1000000L};
        nanosleep(&ts, NULL);
    }
    ra_swap_t sw;
    memset(&sw, 0, sizeof(sw));
    sw.fx = &fx;
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&sw.cfg));
    ASSERT_EQ(FIRC_OK, firc_loop_post(fx.lv.loop, ra_swap_on_loop, &sw));
    for (int i = 0; i < 200 && !atomic_load(&sw.done); i++) {
        struct timespec ts = {.tv_sec = 0, .tv_nsec = 5 * 1000000L};
        nanosleep(&ts, NULL);
    }
    ASSERT(atomic_load(&sw.done));
    atomic_store(&fx.grp.hold, 0);
    size_t len = 0;
    firc_dns_msg_t *m = ra_udp_read(c, &len);
    ASSERT(m != NULL);
    ASSERT_EQ(2u, m->flags & 0x000fu);
    ASSERT_EQ_FMT((size_t)0, m->n_answers, "%zu");
    firc_dns_msg_free(m);
    ASSERT_EQ(0, atomic_load(&fx.common.received));
    firc_config_clear(&sw.cfg);
    rafx_down(&fx);
    PASS();
}

static _Atomic int g_ra_unmatched;
static _Atomic int g_ra_unmatched_real;

static void ra_unmatched(void *ud, const firc_ip_t *client, const char *name, const firc_ip_t *reals, size_t n_reals) {
    (void)ud;
    (void)client;
    (void)name;
    atomic_fetch_add(&g_ra_unmatched, 1);
    for (size_t i = 0; i < n_reals; i++) {
        if (reals[i].len == 4 && reals[i].b[0] == 10 && reals[i].b[1] == 9) { atomic_fetch_add(&g_ra_unmatched_real, 1); }
    }
}

static int ra_dns_events(const char *name) {
    firc_event_t ev[256];
    uint64_t next = 0, dropped = 0;
    size_t n = firc_event_read(0, ev, 256, &next, &dropped);
    int c = 0;
    for (size_t i = 0; i < n; i++) {
        if (ev[i].kind == FIRC_EVENT_DNS && strcmp(ev[i].u.dns.name, name) == 0) { c++; }
    }
    return c;
}

static bool ra_dns_event_servfail(const char *name) {
    firc_event_t ev[256];
    uint64_t next = 0, dropped = 0;
    size_t n = firc_event_read(0, ev, 256, &next, &dropped);
    for (size_t i = 0; i < n; i++) {
        if (ev[i].kind == FIRC_EVENT_DNS && strcmp(ev[i].u.dns.name, name) == 0) {
            return ev[i].u.dns.rcode == 2 && ev[i].u.dns.decision == (uint8_t)FIRC_DNS_PASSED && ev[i].u.dns.n_reals == 0;
        }
    }
    return false;
}

static firc_group_t *ra_swap_group(ra_swap_t *sw, uint8_t id, const char *rule) {
    firc_group_t *g = firc_group_new();
    firc_strset(&g->name, "o");
    firc_strset(&g->iface, "nwg0");
    g->enable = true;
    g->id.b[3] = id;
    hosts_rule(g, rule, NULL);
    firc_config_add_group(&sw->cfg, g);
    return g;
}

static firc_dns_pipeline_t *g_ra_note_pipe;
static _Atomic int g_ra_note_set;

static void ra_note_answered(void *ud, const firc_dns_msg_t *query, const uint8_t *resp, size_t rlen,
                             const firc_ip_t *client, firc_dns_decision_t why, firc_dns_resolver_t resolver) {
    (void)ud;
    firc_dns_pipeline_note_answered(g_ra_note_pipe, query, resp, rlen, client, why, resolver);
}

static void ra_journal_on_loop(firc_loop_t *loop, void *ud) {
    (void)loop;
    rafx_t *fx = ud;
    g_ra_note_pipe = fx->pl;
    firc_dnsproxy_set_answered(fx->lv.proxy, ra_note_answered, NULL);
    atomic_store(&g_ra_note_set, 1);
}

static bool ra_journalled(rafx_t *fx) {
    atomic_store(&g_ra_note_set, 0);
    if (firc_loop_post(fx->lv.loop, ra_journal_on_loop, fx) != FIRC_OK) { return false; }
    for (int i = 0; i < 200 && !atomic_load(&g_ra_note_set); i++) {
        struct timespec ts = {.tv_sec = 0, .tv_nsec = 5 * 1000000L};
        nanosleep(&ts, NULL);
    }
    firc_event_reset_for_test();
    return atomic_load(&g_ra_note_set) != 0;
}

static int ra_swap_during_lookup(rafx_t *fx, ra_swap_t *sw, uint16_t id) {
    if (!ra_journalled(fx)) { return -4; }
    atomic_store(&g_ra_unmatched, 0);
    atomic_store(&g_ra_unmatched_real, 0);
    firc_dns_pipeline_set_unmatched_fn(fx->pl, ra_unmatched, NULL);
    atomic_store(&fx->grp.hold, 1);
    int c = ra_udp_send(fx->lv.proxy_port, id, "alias.example.com", FIRC_DNS_TYPE_A, 3000);
    if (c < 0) { return -2; }
    for (int i = 0; i < 200 && atomic_load(&fx->grp.received) < 1; i++) {
        struct timespec ts = {.tv_sec = 0, .tv_nsec = 5 * 1000000L};
        nanosleep(&ts, NULL);
    }
    sw->fx = fx;
    if (firc_loop_post(fx->lv.loop, ra_swap_on_loop, sw) != FIRC_OK) { return -3; }
    for (int i = 0; i < 200 && !atomic_load(&sw->done); i++) {
        struct timespec ts = {.tv_sec = 0, .tv_nsec = 5 * 1000000L};
        nanosleep(&ts, NULL);
    }
    atomic_store(&fx->grp.hold, 0);
    firc_dns_msg_t *m = ra_udp_read(c, NULL);
    int rcode = m != NULL && atomic_load(&sw->done) ? (int)(m->flags & 0x000fu) : -1;
    firc_dns_msg_free(m);
    return rcode;
}

TEST a_swap_to_an_unmatched_name_runs_the_pipeline_once(void) {
    rafx_t fx;
    ASSERT(rafx_up(&fx, true));
    ra_swap_t sw;
    memset(&sw, 0, sizeof(sw));
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&sw.cfg));
    ra_swap_group(&sw, 9, "other.example.com");
    ASSERT_EQ(2, ra_swap_during_lookup(&fx, &sw, 0x7a29));
    ASSERT_EQ(1, atomic_load(&g_pipe_calls));
    ASSERT_EQ(1, ra_dns_events("alias.example.com"));
    ASSERT(ra_dns_event_servfail("alias.example.com"));
    ASSERT_EQ(0, atomic_load(&g_ra_unmatched_real));
    firc_config_clear(&sw.cfg);
    rafx_down(&fx);
    PASS();
}

TEST a_swap_to_an_uncovered_owner_runs_the_pipeline_once(void) {
    rafx_t fx;
    ASSERT(rafx_up(&fx, true));
    ra_swap_t sw;
    memset(&sw, 0, sizeof(sw));
    ASSERT_EQ(FIRC_OK, firc_config_init_defaults(&sw.cfg));
    firc_group_t *r = ra_swap_group(&sw, 7, "alias.example.com");
    r->devices.deny = calloc(1, sizeof(char *));
    ASSERT(r->devices.deny != NULL);
    r->devices.deny[0] = strdup("127.0.0.1");
    r->devices.n_deny = 1;
    ra_swap_group(&sw, 9, "other.example.com");
    ASSERT_EQ(2, ra_swap_during_lookup(&fx, &sw, 0x7a2a));
    ASSERT_EQ(1, atomic_load(&g_pipe_calls));
    ASSERT_EQ(1, ra_dns_events("alias.example.com"));
    ASSERT(ra_dns_event_servfail("alias.example.com"));
    ASSERT_EQ(0, atomic_load(&g_ra_unmatched_real));
    firc_config_clear(&sw.cfg);
    rafx_down(&fx);
    PASS();
}

TEST an_exhausted_group_answers_the_blackhole(void) {
    rafx_t fx;
    ASSERT(rafx_up_with(&fx, true, 1, false));
    firc_dns_msg_t *m = ra_ask(&fx, 0x7a19, "pin.example.com", FIRC_DNS_TYPE_A, false);
    ASSERT(m != NULL);
    firc_dns_msg_free(m);
    m = ra_ask(&fx, 0x7a1a, "mixed.example.com", FIRC_DNS_TYPE_A, false);
    ASSERT(m != NULL);
    ASSERT_EQ(0u, m->flags & 0x000fu);
    ASSERT_EQ_FMT((size_t)1, m->n_answers, "%zu");
    char gid[FIRC_ID_STR_LEN];
    firc_id_format(fx.cfg.groups[0]->id, gid);
    firc_ip_t blackhole = {{0}, 0};
    ASSERT_EQ(FIRC_ERR_LIMIT, firc_fakeip_get(fx.pool, "third.example.com", gid, (int64_t)time(NULL), &blackhole, NULL));
    ASSERT_EQ(FIRC_DNS_TYPE_A, m->answers[0].rtype);
    ASSERT_MEM_EQ(blackhole.b, m->answers[0].rdata, 4);
    firc_dns_msg_free(m);
    ASSERT_EQ(0, ra_resolvers_asked(&fx));
    rafx_down(&fx);
    PASS();
}

typedef struct {
    firc_ip_t fake;
    int kind;
} ra_kind_t;

static void ra_probe_kind(void *ud, const char *group_id, unsigned family, const firc_ip_t *fake, const firc_ip_t *real,
                          unsigned kind) {
    ra_kind_t *k = ud;
    (void)group_id;
    (void)family;
    (void)real;
    if (fake->len == k->fake.len && memcmp(fake->b, k->fake.b, fake->len) == 0) { k->kind = (int)kind; }
}

TEST an_answered_cloudflare_address_gets_a_plain_fake(void) {
    rafx_t fx;
    ASSERT(rafx_up(&fx, true));
    firc_dns_msg_t *m = ra_ask(&fx, 0x7a1b, "cf.example.com", FIRC_DNS_TYPE_A, false);
    ASSERT(m != NULL);
    const firc_dns_rr_t *a = ra_only(m, FIRC_DNS_TYPE_A);
    ASSERT(ra_behind(&fx, a, 7, "104.16.0.1"));
    ra_kind_t k = {{{0}, 4}, -1};
    memcpy(k.fake.b, a->rdata, 4);
    firc_dns_msg_free(m);
    firc_fakeip_snapshot_t *s = firc_fakeip_snapshot_take(fx.pool);
    firc_fakeip_snapshot_walk_kind(s, ra_probe_kind, &k);
    firc_fakeip_snapshot_free(s);
    ASSERT_EQ_FMT((int)FIRC_FAKEIP_KIND_PLAIN, k.kind, "%d");
    rafx_down(&fx);
    PASS();
}

typedef struct {
    int pool_reals;
    int other_reals;
} ra_reals_t;

static void ra_count_reals(void *ud, const char *qname, const char *group_id, const firc_ip_t *fake,
                           const firc_ip_t *real) {
    ra_reals_t *r = ud;
    (void)qname;
    (void)group_id;
    (void)fake;
    if (real == NULL) { return; }
    if (real->len == 4 && real->b[0] == 198 && real->b[1] == 18) {
        r->pool_reals++;
    } else {
        r->other_reals++;
    }
}

TEST an_answer_inside_the_pool_gets_no_mapping(void) {
    rafx_t fx;
    ASSERT(rafx_up(&fx, true));
    ASSERT(ra_journalled(&fx));
    int c = ra_udp_send(fx.lv.proxy_port, 0x7a1c, "inpool.example.com", FIRC_DNS_TYPE_A, 700);
    ASSERT(c >= 0);
    firc_dns_msg_t *m = ra_udp_read(c, NULL);
    ASSERT(m != NULL);
    ASSERT_EQ(2u, m->flags & 0x000fu);
    ASSERT_EQ_FMT((size_t)0, m->n_answers, "%zu");
    firc_dns_msg_free(m);
    ASSERT_EQ(1, ra_dns_events("inpool.example.com"));
    ASSERT(ra_dns_event_servfail("inpool.example.com"));
    m = ra_ask(&fx, 0x7a1d, "mixed.example.com", FIRC_DNS_TYPE_A, false);
    ASSERT(m != NULL);
    ASSERT_EQ_FMT((size_t)1, m->n_answers, "%zu");
    ASSERT(ra_behind(&fx, ra_only(m, FIRC_DNS_TYPE_A), 7, "10.8.0.6"));
    firc_dns_msg_free(m);
    ra_reals_t r = {0, 0};
    firc_fakeip_walk(fx.pool, ra_count_reals, &r);
    ASSERT_EQ(0, r.pool_reals);
    ASSERT_EQ(1, r.other_reals);
    ASSERT_EQ(0, ra_resolvers_asked(&fx));
    rafx_down(&fx);
    PASS();
}

static int ra_target_reply(rafx_t *fx, uint16_t id, uint32_t real, ra_reals_t *mapped) {
    atomic_store(&fx->grp.a_ip, real);
    atomic_store(&fx->common.a_ip, real);
    int c = ra_udp_send(fx->lv.proxy_port, id, "alias.example.com", FIRC_DNS_TYPE_A, 700);
    if (c < 0) { return -2; }
    firc_dns_msg_t *m = ra_udp_read(c, NULL);
    int rcode = m != NULL ? (int)(m->flags & 0x000fu) : -1;
    firc_dns_msg_free(m);
    firc_fakeip_walk(fx->pool, ra_count_reals, mapped);
    return rcode;
}

TEST a_routed_target_with_only_sink_addresses_is_servfail(void) {
    rafx_t fx;
    ASSERT(rafx_up(&fx, true));
    ASSERT(ra_journalled(&fx));
    ra_reals_t r = {0, 0};
    ASSERT_EQ(2, ra_target_reply(&fx, 0x7a27, 0x7f000001u, &r));
    ASSERT_EQ(1, atomic_load(&g_pipe_calls));
    ASSERT_EQ((int)FIRC_DNS_DROP, atomic_load(&g_pipe_verdict));
    ASSERT_EQ(1, ra_dns_events("alias.example.com"));
    ASSERT(ra_dns_event_servfail("alias.example.com"));
    ASSERT_EQ(1, nsrv_asked(&fx.grp, "target.example.net.", FIRC_DNS_TYPE_A));
    ASSERT_EQ(0, r.other_reals);
    rafx_down(&fx);
    PASS();
}

TEST a_routed_target_with_only_pool_addresses_is_servfail(void) {
    rafx_t fx;
    ASSERT(rafx_up(&fx, true));
    ASSERT(ra_journalled(&fx));
    ra_reals_t r = {0, 0};
    ASSERT_EQ(2, ra_target_reply(&fx, 0x7a28, 0xc612c807u, &r));
    ASSERT_EQ(1, atomic_load(&g_pipe_calls));
    ASSERT_EQ((int)FIRC_DNS_DROP, atomic_load(&g_pipe_verdict));
    ASSERT_EQ(1, ra_dns_events("alias.example.com"));
    ASSERT(ra_dns_event_servfail("alias.example.com"));
    ASSERT_EQ(1, nsrv_asked(&fx.grp, "target.example.net.", FIRC_DNS_TYPE_A));
    ASSERT_EQ(0, r.pool_reals);
    rafx_down(&fx);
    PASS();
}

static bool ra_failed_route(void *ud, const firc_dns_msg_t *query, const firc_ip_t *client,
                            firc_dnsproxy_route_t *out) {
    (void)ud;
    (void)query;
    (void)client;
    memset(out, 0, sizeof(*out));
    out->group_id.b[3] = 7;
    out->owner.b[3] = 7;
    out->servfail = true;
    return true;
}

static _Atomic int g_ra_failed_set;

static void ra_failed_on_loop(firc_loop_t *loop, void *ud) {
    (void)loop;
    rafx_t *fx = ud;
    firc_dnsproxy_set_router(fx->lv.proxy, ra_failed_route, NULL);
    atomic_store(&g_ra_failed_set, 1);
}

TEST a_claimed_failure_is_servfail_and_asks_no_one(void) {
    rafx_t fx;
    ASSERT(rafx_up(&fx, true));
    ASSERT(ra_journalled(&fx));
    atomic_store(&g_ra_failed_set, 0);
    ASSERT_EQ(FIRC_OK, firc_loop_post(fx.lv.loop, ra_failed_on_loop, &fx));
    for (int i = 0; i < 200 && !atomic_load(&g_ra_failed_set); i++) {
        struct timespec ts = {.tv_sec = 0, .tv_nsec = 5 * 1000000L};
        nanosleep(&ts, NULL);
    }
    ASSERT(atomic_load(&g_ra_failed_set));
    const uint16_t types[] = {FIRC_DNS_TYPE_A, FIRC_DNS_TYPE_AAAA, FIRC_DNS_TYPE_MX};
    for (size_t i = 0; i < 3; i++) {
        firc_dns_msg_t *m = ra_ask(&fx, (uint16_t)(0x7a40 + i), "pin.example.com", types[i], false);
        ASSERT(m != NULL);
        ASSERT_EQ(2u, m->flags & 0x000fu);
        ASSERT_EQ_FMT((size_t)0, m->n_answers, "%zu");
        firc_dns_msg_free(m);
    }
    ASSERT_EQ(3, ra_dns_events("pin.example.com"));
    ASSERT(ra_dns_event_servfail("pin.example.com"));
    ASSERT_EQ(0, ra_resolvers_asked(&fx));
    ASSERT_EQ(0, atomic_load(&fx.common.received));
    ASSERT_EQ(0, atomic_load(&g_pipe_calls));
    rafx_down(&fx);
    PASS();
}

TEST a_failed_routed_target_lookup_is_servfail(void) {
    rafx_t fx;
    ASSERT(rafx_up(&fx, true));
    atomic_store(&fx.grp.rcode, 2);
    atomic_store(&fx.common.rcode, 2);
    firc_dns_msg_t *m = ra_ask(&fx, 0x7a1e, "alias.example.com", FIRC_DNS_TYPE_A, false);
    ASSERT(m != NULL);
    ASSERT_EQ(2u, m->flags & 0x000fu);
    ASSERT_EQ_FMT((size_t)0, m->n_answers, "%zu");
    firc_dns_msg_free(m);
    ASSERT_EQ(1, atomic_load(&fx.grp.received));
    ASSERT_EQ(1, atomic_load(&fx.common.received));
    ASSERT_EQ(1, atomic_load(&g_answered_calls));
    ASSERT_EQ((int)FIRC_DNS_PASSED, atomic_load(&g_answered_why));
    ASSERT_EQ(0, atomic_load(&g_pipe_calls));
    rafx_down(&fx);
    PASS();
}

TEST a_routed_target_nxdomain_keeps_its_rcode_and_chain(void) {
    rafx_t fx;
    ASSERT(rafx_up(&fx, true));
    atomic_store(&fx.grp.rcode, 3);
    firc_dns_msg_t *m = ra_ask(&fx, 0x7a26, "alias.example.com", FIRC_DNS_TYPE_A, false);
    ASSERT(m != NULL);
    ASSERT_EQ(3u, m->flags & 0x000fu);
    ASSERT_EQ_FMT((size_t)1, m->n_answers, "%zu");
    ASSERT_EQ(FIRC_DNS_TYPE_CNAME, m->answers[0].rtype);
    firc_dns_msg_free(m);
    ASSERT_EQ(1, atomic_load(&g_pipe_calls));
    ASSERT_EQ(0, atomic_load(&fx.common.received));
    rafx_down(&fx);
    PASS();
}

TEST a_long_routed_chain_over_udp_is_truncated(void) {
    rafx_t fx;
    ASSERT(rafx_up(&fx, true));
    atomic_store(&fx.grp.no_a, 1);
    size_t len = 0;
    firc_dns_msg_t *m = ra_udp_read(ra_udp_send(fx.lv.proxy_port, 0x7a1f, "lx.example.com", FIRC_DNS_TYPE_A, 3000),
                                    &len);
    ASSERT(m != NULL);
    ASSERT(m->flags & FIRC_DNS_FLAG_TC);
    ASSERT_EQ_FMT((size_t)0, m->n_answers, "%zu");
    ASSERT(len <= 512);
    firc_dns_msg_free(m);
    ASSERT_EQ(1, nsrv_asked(&fx.grp, "gone.example.net.", FIRC_DNS_TYPE_A));
    ASSERT_EQ(0, nsrv_asked(&fx.grp, "gone.example.net.", FIRC_DNS_TYPE_AAAA));
    ASSERT_EQ(0, atomic_load(&g_cross_calls));

    m = ra_ask(&fx, 0x7a20, "lx.example.com", FIRC_DNS_TYPE_A, true);
    ASSERT(m != NULL);
    ASSERT_FALSE(m->flags & FIRC_DNS_FLAG_TC);
    ASSERT_EQ_FMT((size_t)8, m->n_answers, "%zu");
    ASSERT(ra_only(m, FIRC_DNS_TYPE_A) == NULL);
    firc_dns_msg_free(m);

    m = ra_udp_read(ra_udp_send(fx.lv.proxy_port, 0x7a21, "long.example.com", FIRC_DNS_TYPE_A, 3000), &len);
    ASSERT(m != NULL);
    ASSERT_FALSE(m->flags & FIRC_DNS_FLAG_TC);
    ASSERT_EQ_FMT((size_t)1, m->n_answers, "%zu");
    ASSERT(ra_behind(&fx, ra_only(m, FIRC_DNS_TYPE_A), 7, "10.8.0.9"));
    firc_dns_msg_free(m);
    rafx_down(&fx);
    PASS();
}

TEST the_resolver_passed_is_local_or_the_lookups(void) {
    rafx_t fx;
    ASSERT(rafx_up(&fx, true));
    firc_dns_msg_t *m = ra_ask(&fx, 0x7a22, "pin.example.com", FIRC_DNS_TYPE_A, false);
    ASSERT(m != NULL);
    firc_dns_msg_free(m);
    ASSERT_EQ((int)FIRC_DNS_RESOLVER_LOCAL, atomic_load(&g_pipe_resolver));
    m = ra_ask(&fx, 0x7a23, "alias.example.com", FIRC_DNS_TYPE_A, false);
    ASSERT(m != NULL);
    firc_dns_msg_free(m);
    ASSERT_EQ((int)FIRC_DNS_RESOLVER_GROUP, atomic_load(&g_pipe_resolver));
    rafx_down(&fx);

    ASSERT(rafx_up(&fx, false));
    m = ra_ask(&fx, 0x7a24, "alias.example.com", FIRC_DNS_TYPE_A, false);
    ASSERT(m != NULL);
    firc_dns_msg_free(m);
    ASSERT_EQ((int)FIRC_DNS_RESOLVER_UPSTREAM, atomic_load(&g_pipe_resolver));
    ASSERT_EQ(1, atomic_load(&g_pipe_answered));
    rafx_down(&fx);
    PASS();
}

TEST a_no_fallback_cname_answer_with_an_unusable_route_is_servfail(void) {
    rafx_t fx;
    g_ra_fallback_off = true;
    ASSERT(rafx_up(&fx, false));
    for (int tcp = 0; tcp < 2; tcp++) {
        firc_dns_msg_t *m = ra_ask(&fx, (uint16_t)(0x7b01 + tcp), "alias.example.com", FIRC_DNS_TYPE_A, tcp != 0);
        ASSERT(m != NULL);
        ASSERT_EQ(2u, m->flags & 0x000fu);
        ASSERT_EQ_FMT((size_t)0, m->n_answers, "%zu");
        firc_dns_msg_free(m);
    }
    firc_dns_msg_t *m = ra_ask(&fx, 0x7b03, "pin.example.com", FIRC_DNS_TYPE_A, false);
    ASSERT(m != NULL);
    ASSERT_EQ(0u, m->flags & 0x000fu);
    ASSERT(ra_behind(&fx, ra_only(m, FIRC_DNS_TYPE_A), 7, "10.8.0.5"));
    firc_dns_msg_free(m);
    ASSERT_EQ(0, ra_resolvers_asked(&fx));
    rafx_down(&fx);

    g_ra_fallback_off = true;
    ASSERT(rafx_up(&fx, true));
    atomic_store(&fx.grp.rcode, 2);
    m = ra_ask(&fx, 0x7b04, "alias.example.com", FIRC_DNS_TYPE_A, false);
    ASSERT(m != NULL);
    ASSERT_EQ(2u, m->flags & 0x000fu);
    firc_dns_msg_free(m);
    ASSERT_EQ(1, atomic_load(&fx.grp.received));
    ASSERT_EQ(0, atomic_load(&fx.common.received));
    rafx_down(&fx);
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    RUN_TEST(an_answered_a_gets_a_fake_of_its_group);
    RUN_TEST(an_answered_aaaa_is_routed_under_drop_aaaa);
    RUN_TEST(a_routed_cname_target_is_asked_of_the_group_resolver);
    RUN_TEST(a_routed_target_lookup_keeps_aaaa);
    RUN_TEST(a_routed_target_lookup_keeps_aaaa_over_tc);
    RUN_TEST(a_routed_target_answered_from_the_cache_is_still_a_fake);
    RUN_TEST(a_routed_target_of_a_down_group_asks_the_common_upstream);
    RUN_TEST(an_answered_name_of_a_down_group_gets_a_fake_not_the_real);
    RUN_TEST(an_answered_name_is_held_for_dnat);
    RUN_TEST(an_answered_name_is_never_asked_itself);
    RUN_TEST(an_answered_mx_is_nodata_journalled_passed);
    RUN_TEST(an_answered_a_with_only_aaaa_takes_the_cross_path);
    RUN_TEST(a_swap_during_the_target_lookup_never_leaks_the_real);
    RUN_TEST(a_swap_to_an_unmatched_name_runs_the_pipeline_once);
    RUN_TEST(a_swap_to_an_uncovered_owner_runs_the_pipeline_once);
    RUN_TEST(an_exhausted_group_answers_the_blackhole);
    RUN_TEST(an_answered_cloudflare_address_gets_a_plain_fake);
    RUN_TEST(an_answer_inside_the_pool_gets_no_mapping);
    RUN_TEST(a_routed_target_with_only_sink_addresses_is_servfail);
    RUN_TEST(a_routed_target_with_only_pool_addresses_is_servfail);
    RUN_TEST(a_failed_routed_target_lookup_is_servfail);
    RUN_TEST(a_claimed_failure_is_servfail_and_asks_no_one);
    RUN_TEST(a_routed_target_nxdomain_keeps_its_rcode_and_chain);
    RUN_TEST(a_long_routed_chain_over_udp_is_truncated);
    RUN_TEST(the_resolver_passed_is_local_or_the_lookups);
    RUN_TEST(a_no_fallback_cname_answer_with_an_unusable_route_is_servfail);
    GREATEST_MAIN_END();
}
