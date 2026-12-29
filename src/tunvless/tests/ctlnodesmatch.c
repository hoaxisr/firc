#define _GNU_SOURCE
#include "unit.h"
#include "sub-pq-samples.h"
#include "../src/proto/transport/trdial.c"
#include "../src/ctlnodes.h"
#include "../src/ctlmap.h"
#include "nodes.h"
#include "vless.h"
#include "vlink.h"
#include "../src/proto/svcurl.h"
#include "ttlink.h"
#include <pthread.h>
#include <stdlib.h>
#include <time.h>

#define UUID "b831381d-6324-4d53-ad4f-8cda48b30811"
#define PBK "K4ALTVxNnrDTywBj_Stb5bomQ21QlSWOlGGT44n9Nng"

static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_cv = PTHREAD_COND_INITIALIZER;
static int g_release[10], g_holding[10];

static int g_six_resolves, g_dlpin_resolves;

static unsigned fake_resolve(const char *host, struct tr_ip out[ADDR_MAX]) {
    if (!strncmp(host, "bad", 3)) return 0;
    if (!strncmp(host, "dlpin", 5)) __atomic_add_fetch(&g_dlpin_resolves, 1, __ATOMIC_RELAXED);
    if (!strncmp(host, "six", 3)) {
        __atomic_add_fetch(&g_six_resolves, 1, __ATOMIC_RELAXED);
        memset(&out[0], 0, sizeof out[0]);
        out[0].b[0] = 0x20;
        out[0].b[1] = 0x01;
        out[0].b[2] = 0x0d;
        out[0].b[3] = 0xb8;
        out[0].b[15] = 0x01;
        out[0].v6 = 1;
        return 1;
    }
    if (!strncmp(host, "hold", 4)) {
        int k = host[4] - '0';
        pthread_mutex_lock(&g_mu);
        g_holding[k] = 1;
        pthread_cond_broadcast(&g_cv);
        while (!g_release[k]) pthread_cond_wait(&g_cv, &g_mu);
        pthread_mutex_unlock(&g_mu);
    }
    memset(&out[0], 0, sizeof out[0]);
    out[0].b[0] = 0x0a;
    out[0].b[3] = 0x01;
    return 1;
}

static void release(int k) {
    pthread_mutex_lock(&g_mu);
    g_release[k] = 1;
    pthread_cond_broadcast(&g_cv);
    pthread_mutex_unlock(&g_mu);
}

struct pub { int n; int c[8]; };
static struct pub g_pub[32];
static int g_pub_n, g_acks[32], g_ack_n, g_full, g_map_acks[4], g_map_ack_n;
static int64_t g_ack_ms[32];

static int64_t ms_now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static int on_select(const int *sel, size_t n) {
    pthread_mutex_lock(&g_mu);
    if (g_pub_n < 32) {
        g_pub[g_pub_n].n = (int)n;
        for (size_t i = 0; i < n && i < 8; i++) g_pub[g_pub_n].c[i] = sel[i];
        g_pub_n++;
    }
    pthread_cond_broadcast(&g_cv);
    pthread_mutex_unlock(&g_mu);
    return 0;
}

static struct ctln_ack g_ack_full[32];
static int g_seq, g_ack_seq[32];

static void on_ack(const struct ctln_ack *a) {
    pthread_mutex_lock(&g_mu);
    if (g_ack_n < 32) {
        g_ack_ms[g_ack_n] = ms_now();
        g_ack_full[g_ack_n] = *a;
        g_ack_seq[g_ack_n] = ++g_seq;
        g_acks[g_ack_n++] = (int)a->count;
    }
    pthread_cond_broadcast(&g_cv);
    pthread_mutex_unlock(&g_mu);
}

static size_t g_ref_line[16];
static char g_ref_code[16][16], g_ref_why[16][128];
static int g_ref_seq[16], g_ref_n;

static void on_refused(size_t line, const char *code, const char *why) {
    pthread_mutex_lock(&g_mu);
    if (g_ref_n < 16) {
        g_ref_line[g_ref_n] = line;
        snprintf(g_ref_code[g_ref_n], sizeof g_ref_code[0], "%s", code);
        snprintf(g_ref_why[g_ref_n], sizeof g_ref_why[0], "%s", why);
        g_ref_seq[g_ref_n] = ++g_seq;
    }
    g_ref_n++;
    pthread_cond_broadcast(&g_cv);
    pthread_mutex_unlock(&g_mu);
}

static int ref_is(int k, size_t line, const char *code, const char *why) {
    return k < 16 && g_ref_line[k] == line && !strcmp(g_ref_code[k], code) && !strcmp(g_ref_why[k], why);
}

static void on_map_ack(int count) {
    pthread_mutex_lock(&g_mu);
    if (g_map_ack_n < 4) g_map_acks[g_map_ack_n++] = count;
    pthread_cond_broadcast(&g_cv);
    pthread_mutex_unlock(&g_mu);
}

static int g_wake_calls, g_wake_idx[8];
static size_t g_wake_n;
static int on_wake(const int *idx, size_t n) {
    pthread_mutex_lock(&g_mu);
    g_wake_calls++;
    g_wake_n = n;
    for (size_t i = 0; i < n && i < 8; i++) g_wake_idx[i] = idx[i];
    pthread_mutex_unlock(&g_mu);
    return 0;
}

static int g_first_calls, g_first_idx[64], g_lost_calls, g_lost_idx;
static void on_first(int idx) {
    pthread_mutex_lock(&g_mu);
    if (g_first_calls < 64) g_first_idx[g_first_calls] = idx;
    g_first_calls++;
    pthread_mutex_unlock(&g_mu);
}

static void on_first_lost(int idx) {
    pthread_mutex_lock(&g_mu);
    g_lost_idx = idx;
    g_lost_calls++;
    pthread_mutex_unlock(&g_mu);
}

static int firsts_of(int mark, int v) {
    int n = 0;
    pthread_mutex_lock(&g_mu);
    for (int k = mark; k < g_first_calls && k < 64; k++) n += g_first_idx[k] == v;
    pthread_mutex_unlock(&g_mu);
    return n;
}

static int idx_link(char *l) {
    size_t n = strlen(l);
    l[n - 1] = 0;
    int i = nodes_find(l);
    l[n - 1] = '\n';
    return i;
}

static char g_epochs[8][32];
static int g_epoch_n, g_clear_n;

static void on_epoch(const char *token) {
    pthread_mutex_lock(&g_mu);
    if (g_epoch_n < 8) snprintf(g_epochs[g_epoch_n++], sizeof g_epochs[0], "%s", token);
    pthread_mutex_unlock(&g_mu);
}

static void on_clear(void) {
    pthread_mutex_lock(&g_mu);
    g_clear_n++;
    pthread_mutex_unlock(&g_mu);
}

static int g_net_n, g_order_n;

static void on_order(void) {
    pthread_mutex_lock(&g_mu);
    g_order_n++;
    pthread_mutex_unlock(&g_mu);
}

static void on_net(void) {
    pthread_mutex_lock(&g_mu);
    g_net_n++;
    pthread_mutex_unlock(&g_mu);
}

static int g_fallback_n, g_fallback_ups[8];

static void on_fallback(int up) {
    pthread_mutex_lock(&g_mu);
    if (g_fallback_n < 8) g_fallback_ups[g_fallback_n] = up;
    g_fallback_n++;
    pthread_mutex_unlock(&g_mu);
}

static char g_mem_cmds[8][64];
static int g_mem_cmd_n;

static void on_mem_cmd(const char *text) {
    pthread_mutex_lock(&g_mu);
    if (g_mem_cmd_n < 8) snprintf(g_mem_cmds[g_mem_cmd_n], sizeof g_mem_cmds[0], "%s", text);
    g_mem_cmd_n++;
    pthread_mutex_unlock(&g_mu);
}

static void on_list(uint32_t req) {
    char t[64];
    snprintf(t, sizeof t, "list %lu", (unsigned long)req);
    on_mem_cmd(t);
}

static void on_forget(uint32_t req, int quic, const char *name) {
    char t[64];
    snprintf(t, sizeof t, "forget %lu %d %s", (unsigned long)req, quic, name);
    on_mem_cmd(t);
}

static int g_names_all[8], g_names_n, g_names_acks[8], g_names_ack_n;

static int on_names_cmd(FILE *in, char **line, size_t *cap, int all) {
    ssize_t len;
    while ((len = getline(line, cap, in)) > 0 && (*line)[0] != '\n') {}
    if (g_names_n < 8) g_names_all[g_names_n] = all;
    static const int ret[3] = { 3, 2, -1 };
    return ret[g_names_n++ % 3];
}

static void on_names_ack(int count) {
    if (g_names_ack_n < 8) g_names_acks[g_names_ack_n++] = count;
}

static int count_in(const char *hay, const char *needle) {
    int n = 0;
    for (const char *q = hay; (q = strstr(q, needle)) != NULL; q++) n++;
    return n;
}

static void on_full(void) {
    pthread_mutex_lock(&g_mu);
    g_full++;
    pthread_mutex_unlock(&g_mu);
}

static int g_svc_calls, g_svc_interval, g_svc_rc;
static size_t g_svc_n;
static char g_svc_urls[20][64];
static int on_svc(int interval_s, const char *const *urls, size_t n) {
    char why[128];
    pthread_mutex_lock(&g_mu);
    g_svc_interval = interval_s;
    g_svc_n = n;
    for (size_t i = 0; i < n && i < 20; i++) snprintf(g_svc_urls[i], sizeof g_svc_urls[i], "%s", urls[i]);
    g_svc_rc = svc_set(urls, n, why, sizeof why);
    g_svc_calls++;
    pthread_cond_broadcast(&g_cv);
    pthread_mutex_unlock(&g_mu);
    return g_svc_rc;
}

static int wait_for(int *counter, int want, int ms) {
    struct timespec dl;
    clock_gettime(CLOCK_REALTIME, &dl);
    dl.tv_sec += ms / 1000;
    dl.tv_nsec += (long)(ms % 1000) * 1000000L;
    if (dl.tv_nsec >= 1000000000L) { dl.tv_sec++; dl.tv_nsec -= 1000000000L; }
    pthread_mutex_lock(&g_mu);
    while (*counter < want)
        if (pthread_cond_timedwait(&g_cv, &g_mu, &dl) != 0) break;
    int got = *counter;
    pthread_mutex_unlock(&g_mu);
    return got;
}

static void settle(void) {
    struct timespec ts = { 0, 300000000 };
    nanosleep(&ts, NULL);
}

static int g_wfd = -1;
static void *reader(void *arg) {
    ctln_read(arg);
    return NULL;
}

static void put(const char *s) {
    if (write(g_wfd, s, strlen(s)) != (ssize_t)strlen(s)) abort();
}

static void link_of(char *out, size_t n, const char *host, const char *name) {
    snprintf(out, n, "vless://" UUID "@%s:443?security=none&type=tcp#%s\n", host, name);
}

static void link_dl(char *out, size_t n, const char *host, const char *dl_host) {
    snprintf(out, n,
             "vless://" UUID "@%s:443?security=none&type=xhttp&path=%%2Fx&extra=%%7B%%22downloadSettings%%22%%3A%%7B"
             "%%22address%%22%%3A%%22%s%%22%%2C%%22port%%22%%3A443%%2C%%22network%%22%%3A%%22xhttp%%22%%7D%%7D#%s\n",
             host, dl_host, dl_host);
}

static void cmd_dl(const char *host, const char *dl_host) {
    char l[512], buf[600] = "nodes\n";
    link_dl(l, sizeof l, host, dl_host);
    strcat(buf, l);
    strcat(buf, "\n");
    put(buf);
}

static int idx_dl(const char *host, const char *dl_host) {
    char l[512];
    link_dl(l, sizeof l, host, dl_host);
    l[strlen(l) - 1] = 0;
    return nodes_find(l);
}

static void cmd(const char *const *hosts, int n) {
    char buf[4096] = "nodes\n", l[256];
    for (int i = 0; i < n; i++) {
        link_of(l, sizeof l, hosts[i], hosts[i]);
        strcat(buf, l);
    }
    strcat(buf, "\n");
    put(buf);
}


static int idx_of(const char *host) {
    char l[256];
    link_of(l, sizeof l, host, host);
    l[strlen(l) - 1] = 0;
    return nodes_find(l);
}

static void tt_link_of(char *out, size_t n, const char *addrs) {
    struct vless_node v;
    memset(&v, 0, sizeof v);
    v.proto = VLESS_PROTO_TT;
    v.auth = "u:p";
    v.tt_ulen = 1;
    snprintf(v.sni, sizeof v.sni, "%s", "vpn.example.invalid");
    v.vcn = "vpn.example.invalid";
    v.tt_addrs = addrs;
    v.tt_prof = 0xFF;
    v.tt_v6 = 1;
    char *l = tt_link_build(&v);
    snprintf(out, n, "%s", l ? l : "");
    free(l);
}

static int pub_is(int k, int n, const int *c) {
    pthread_mutex_lock(&g_mu);
    int ok = k < g_pub_n && g_pub[k].n == n;
    for (int i = 0; ok && i < n; i++) ok = g_pub[k].c[i] == c[i];
    pthread_mutex_unlock(&g_mu);
    return ok;
}

static void read_text(const char *text, char *err, size_t errcap) {
    char path[] = "/tmp/ctlnodespins-XXXXXX";
    int efd = mkstemp(path);
    unlink(path);
    int saved = dup(2);
    dup2(efd, 2);
    FILE *f = fmemopen((void *)text, strlen(text), "r");
    ctln_read(f);
    fclose(f);
    fflush(stderr);
    dup2(saved, 2);
    close(saved);
    ssize_t k = pread(efd, err, errcap - 1, 0);
    err[k > 0 ? k : 0] = 0;
    close(efd);
}

static void pins_verbs_reach_the_hook(void) {
    static const char text[] = "pinall\na.test tcp=golden:1\n\nclear\npins\nb.test -\n\nclear\n";
    char err[1024];
    int clears = g_clear_n;
    read_text(text, err, sizeof err);
    check("pins_verbs_reach_the_hook: two calls", 2, g_names_n);
    check("pins_verbs_reach_the_hook: pinall passes all", 1, g_names_all[0]);
    check("pins_verbs_reach_the_hook: pins passes not all", 0, g_names_all[1]);
    check("pins_verbs_reach_the_hook: two acks", 2, g_names_ack_n);
    check("pins_verbs_reach_the_hook: first ack is the count", 3, g_names_acks[0]);
    check("pins_verbs_reach_the_hook: second ack is the count", 2, g_names_acks[1]);
    check("pins_verbs_reach_the_hook: nothing unknown", 0, count_in(err, "unknown command"));
    check("pins_verbs_reach_the_hook: the verbs between still read", 2, g_clear_n - clears);
    static const char cut[] = "pins\nb.test -\n";
    read_text(cut, err, sizeof err);
    check("pins_verbs_reach_the_hook: the cut command reached the hook", 3, g_names_n);
    check("pins_verbs_reach_the_hook: no ack after a cut command", 2, g_names_ack_n);
}

static void t_ctlnodes_treats_bwtest_as_unknown(void) {
    char err[1024];
    int clears = g_clear_n;
    read_text("bwtest\nclear\n", err, sizeof err);
    check("ctlnodes_treats_bwtest_as_unknown: refused once", 1, count_in(err, "unknown command"));
    check("ctlnodes_treats_bwtest_as_unknown: the next command still runs", 1, g_clear_n - clears);
}

int main(void) {
    g_resolve = fake_resolve;
    nodes_init(sizeof(struct vless_node));
    transport_pin_host("pinned1");
    transport_pin_host("pinned2");
    transport_pin_host("six1");
    transport_pin_host("dlpin1");
    struct cm_addr pool = cm_v4(htonl(0xc6120000u)), fake1 = cm_v4(htonl(0xc6120001u)), fake3 = cm_v4(htonl(0xc6120003u));
    ctlmap_init(&pool, 15, &(struct cm_addr){ { 0 } }, 0);
    static const struct ctln_hooks h = { on_select, on_ack, on_full, 2000, on_map_ack, on_wake, on_epoch, on_clear, on_fallback, on_refused, on_svc, on_net, on_names_cmd, on_names_ack, on_list, on_forget, on_order, on_first, on_first_lost, NULL };
    check("resolver thread started", 0, ctln_start(&h));
    int p[2];
    if (pipe(p) != 0) return 2;
    g_wfd = p[1];
    FILE *in = fdopen(p[0], "r");
    pthread_t rt;
    pthread_create(&rt, NULL, reader, in);

    put("map\n198.18.0.1 1.2.3.4\n198.18.0.2 -\n\nclose\n198.18.0.0/24\n\nmapall\n198.18.0.3 1.2.3.4\n\n");
    cmd((const char *[]){ "hold1", "bad1" }, 2);
    check("ack: one per command, with the usable count", 2, wait_for(&g_ack_n, 1, 1000) == 1 ? g_acks[0] : -1);
    struct cm_addr cb[2];
    uint8_t cl[2];
    check("map and mapall acked apart from nodes", 1,
          wait_for(&g_map_ack_n, 2, 1000) == 2 && g_map_acks[0] == 2 && g_map_acks[1] == 1);
    struct cm_real real;
    check("mapall read as mapall", 1, ctlmap_lookup(&fake1, &real) == CM_NONE &&
          ctlmap_lookup(&fake3, &real) == CM_REAL);
    check("close posted, not acked", 1,
          ctlmap_take_closes(cb, cl, 2, NULL) == 1 && !memcmp(&cb[0], &pool, sizeof pool) && cl[0] == 120);
    put("epoch eth3\nepoch a/b\nepoch \xc3\xa9th\nepoch e\x01h\nepoch abcdefghijklmno\n"
        "epoch abcdefghijklmnop\nepoch\nepoch \nepoch a b\nclear\nclear x\nnet\nnetx\norder\norder x\norders\nmap\n198.18.0.4 1.2.3.4\n\n");
    check("verbs read in order before the next map", 3, wait_for(&g_map_ack_n, 3, 1000));
    pthread_mutex_lock(&g_mu);
    check("epoch verb: two tokens passed", 2, g_epoch_n);
    check_str("epoch verb: a plain token", "eth3", g_epochs[0]);
    check_str("epoch verb: 15 bytes accepted", "abcdefghijklmno", g_epochs[1]);
    check("clear verb: exactly one clear", 1, g_clear_n);
    check("order verb: exactly one order", 1, g_order_n);
    check("the_net_line_calls_the_net_hook_once", 1, g_net_n);
    check("the_net_line_calls_no_wake_hook", 0, g_wake_calls);
    pthread_mutex_unlock(&g_mu);
    char fpath[] = "/tmp/ctlnodesf-XXXXXX";
    int fo = mkstemp(fpath);
    if (fo < 0) return 2;
    unlink(fpath);
    int sf = dup(2);
    dup2(fo, 2);
    put("list 1\nforget 4294967295 tcp a.test\nforget 3 quic b.test\n"
        "list\nlist 0\nlist -1\nlist 4294967296\nlist 1 2\nlist 1x\n"
        "forget 3 udp b.test\nforget 3 tcp\nforget 3 tcp \nforget 3 tcp a b\nforget tcp a.test\nforget 0 tcp a.test\n");
    put("fallback up\nfallback down\nfallback sideways\nfallback\nfallback up \nFallback down\n"
        "map\n198.18.0.6 1.2.3.4\n\n");
    int fmaps = wait_for(&g_map_ack_n, 4, 1000);
    fflush(stderr);
    dup2(sf, 2);
    close(sf);
    char fout[4096];
    ssize_t fl = pread(fo, fout, sizeof fout - 1, 0);
    fout[fl > 0 ? fl : 0] = 0;
    close(fo);
    pthread_mutex_lock(&g_mu);
    check("fallback_verbs_reach_the_hook: read in order before the map", 4, fmaps);
    check("fallback_verbs_reach_the_hook: two exact verbs", 2, g_fallback_n);
    check("fallback_verbs_reach_the_hook: up passes 1", 1, g_fallback_ups[0]);
    check("fallback_verbs_reach_the_hook: down passes 0", 0, g_fallback_ups[1]);
    check("inexact fallback, list and forget lines warned", 16, count_in(fout, "unknown command"));
    check("memory_verbs_reach_the_hooks: three exact verbs", 3, g_mem_cmd_n);
    check_str("memory_verbs_reach_the_hooks: list", "list 1", g_mem_cmds[0]);
    check_str("memory_verbs_reach_the_hooks: forget tcp", "forget 4294967295 0 a.test", g_mem_cmds[1]);
    check_str("memory_verbs_reach_the_hooks: forget quic", "forget 3 1 b.test", g_mem_cmds[2]);
    pthread_mutex_unlock(&g_mu);
    settle();
    /* catches: an empty or partial set published before any of its nodes resolves */
    check("nothing pinned yet: nothing published", 0, g_pub_n);
    release(1);
    wait_for(&g_pub_n, 1, 2000);
    settle();
    int a1 = idx_of("hold1");
    /* catches: the resolved node not published, or published twice */
    check("published once the node resolves", 1, g_pub_n == 1 && pub_is(0, 1, &a1));

    cmd((const char *[]){ "bad2", "bad3" }, 2);
    wait_for(&g_pub_n, 2, 2000);
    /* catches: a command whose names all fail leaving the old set active */
    check("nothing resolves: the empty set is published", 1, pub_is(1, 0, NULL));

    cmd((const char *[]){ "pinned1", "hold2", "hold3" }, 3);
    wait_for(&g_pub_n, 3, 2000);
    int p1 = idx_of("pinned1"), h2 = idx_of("hold2"), h3 = idx_of("hold3");
    /* catches: pinned nodes waiting for the new names */
    check("pinned nodes are published first", 1, pub_is(2, 1, &p1));
    release(3);
    wait_for(&g_pub_n, 4, 2000);
    release(2);
    wait_for(&g_pub_n, 5, 2000);
    /* catches: a resolved host not republished, or the order taken from resolution */
    check("each resolved host republishes, in command order", 1,
          pub_is(3, 2, (int[]){ p1, h3 }) && pub_is(4, 3, (int[]){ p1, h2, h3 }));

    char tl[512], tb[600];
    tt_link_of(tl, sizeof tl, "bad6:443\nhold7:443");
    snprintf(tb, sizeof tb, "nodes\n%s\n\n", tl);
    int tpubs = g_pub_n;
    put(tb);
    wait_for(&g_holding[7], 1, 1000);
    check("a TrustTunnel node's second address is pinned too", 1, g_holding[7]);
    release(7);
    wait_for(&g_pub_n, tpubs + 1, 2000);
    int ti = nodes_find(tl);
    check("a TrustTunnel node is published once any of its addresses resolves", 1, ti >= 0 && pub_is(tpubs, 1, &ti));

    int pubs = g_pub_n, acks = g_ack_n;
    int64_t t0 = ms_now();
    cmd((const char *[]){ "hold4" }, 1);
    wait_for(&g_holding[4], 1, 1000);
    cmd((const char *[]){ "pinned2" }, 1);
    wait_for(&g_ack_n, acks + 2, 1000);
    /* catches: an ack waiting behind the previous command's resolution */
    check("two commands back to back: both acks at once", 1,
          g_ack_n == acks + 2 && g_ack_ms[acks + 1] - t0 < 500);
    wait_for(&g_pub_n, pubs + 1, 1500);
    int pp2 = idx_of("pinned2");
    /* catches: the newer set waiting for the older one's names */
    check("the newer set is published while the older one resolves", 1, pub_is(pubs, 1, &pp2));
    release(4);
    settle();
    /* catches: a superseded command published after the newer one */
    check("the superseded set is never published", pubs + 1, g_pub_n);

    pubs = g_pub_n;
    int six_before = g_six_resolves;
    cmd((const char *[]){ "pinned1", "six1", "hold5" }, 3);
    wait_for(&g_pub_n, pubs + 1, 2000);
    settle();
    int s1 = idx_of("six1"), h5 = idx_of("hold5");
    check("an IPv6-only pin is published with the other pinned nodes", 1,
          g_pub_n == pubs + 1 && pub_is(pubs, 2, (int[]){ p1, s1 }));
    release(5);
    wait_for(&g_pub_n, pubs + 2, 2000);
    check("an IPv6-only pin then the resolved node", 1, pub_is(pubs + 1, 3, (int[]){ p1, s1, h5 }));
    check("an IPv6-only pin is not resolved again", six_before, g_six_resolves);

    pubs = g_pub_n;
    char ep[] = "/tmp/ctlnodese-XXXXXX";
    int efd = mkstemp(ep), se = dup(2);
    unlink(ep);
    dup2(efd, 2);
    cmd_dl("pinned2", "bad5");
    wait_for(&g_pub_n, pubs + 1, 2000);
    fflush(stderr);
    dup2(se, 2);
    close(se);
    char err[1024];
    ssize_t ek = pread(efd, err, sizeof err - 1, 0);
    err[ek > 0 ? ek : 0] = 0;
    close(efd);
    /* catches: the download host never pinned, or a node published when only its main host resolves */
    check("a download host that does not resolve: the empty set", 1, pub_is(pubs, 0, NULL));
    check("a download host that does not resolve: named", 1,
          strstr(err, "bad5 does not resolve — left out of the candidates") != NULL);

    pubs = g_pub_n;
    cmd_dl("pinned2", "hold6");
    settle();
    /* catches: the download host never pinned, or a node published when only its main host resolves */
    check("a download host resolving: nothing published", pubs, g_pub_n);
    release(6);
    wait_for(&g_pub_n, pubs + 1, 2000);
    int d6 = idx_dl("pinned2", "hold6");
    check("a download host resolved: the node published", 1, d6 >= 0 && pub_is(pubs, 1, &d6));

    pubs = g_pub_n;
    int dl_before = g_dlpin_resolves;
    cmd_dl("pinned2", "dlpin1");
    wait_for(&g_pub_n, pubs + 1, 1000);
    settle();
    int d1 = idx_dl("pinned2", "dlpin1");
    /* catches: the download host never pinned, or a node published when only its main host resolves */
    check("a pinned download host: published at once", 1, d1 >= 0 && g_pub_n == pubs + 1 && pub_is(pubs, 1, &d1));
    check("a pinned download host: not resolved again", dl_before, g_dlpin_resolves);

    acks = g_ack_n;
    pubs = g_pub_n;
    size_t bcap = 256 * 8192;
    char *big = malloc(bcap);
    size_t bo = (size_t)snprintf(big, bcap, "nodes\n");
    for (int i = 0; i < 256; i++)
        bo += (size_t)snprintf(big + bo, bcap - bo,
                               "vless://" UUID "@pinned1:443?type=xhttp&security=reality&pbk=" PBK "&sid=01&sni=m.example"
                               "&path=%%2Fxp&pqv=%s&encryption=%s&extra=%%7B%%22downloadSettings%%22%%3A%%7B%%22address%%22"
                               "%%3A%%22pinned2%%22%%2C%%22port%%22%%3A443%%2C%%22network%%22%%3A%%22xhttp%%22%%2C%%22security"
                               "%%22%%3A%%22reality%%22%%2C%%22realitySettings%%22%%3A%%7B%%22serverName%%22%%3A%%22rs.example"
                               "%%22%%2C%%22fingerprint%%22%%3A%%22chrome%%22%%2C%%22publicKey%%22%%3A%%22" PBK "%%22%%2C"
                               "%%22shortId%%22%%3A%%22ab%%22%%2C%%22mldsa65Verify%%22%%3A%%22%s%%22%%7D%%7D%%7D#pq%d\n",
                               PQV_KEY, ENC_MLKEM, PQV_KEY, i);
    bo += (size_t)snprintf(big + bo, bcap - bo, "\n");
    put(big);
    free(big);
    wait_for(&g_ack_n, acks + 1, 20000);
    wait_for(&g_pub_n, pubs + 1, 5000);
    /* catches: the nodes command still cut at 1 MiB */
    check("nodes_with_two_pqv_fit: 256 lines over 1 MiB, all taken", 1,
          bo > (1u << 20) && g_ack_n == acks + 1 && g_acks[acks] == 256 && g_pub_n == pubs + 1 && g_pub[pubs].n == 256);

    acks = g_ack_n;
    int refs = g_ref_n, n0 = nodes_count();
    {
        char ra[256], rc[256], rbuf[2048];
        link_of(ra, sizeof ra, "pinned1", "rfa");
        link_of(rc, sizeof rc, "pinned2", "rfc");
        snprintf(rbuf, sizeof rbuf, "nodes\n%sgarbage-line\n%svless://" UUID "@pinned1:443?security=none&type=kcp#rfu\n%s\n",
                 ra, ra, rc);
        put(rbuf);
    }
    wait_for(&g_ack_n, acks + 1, 2000);
    pthread_mutex_lock(&g_mu);
    check("refused_lines_are_told_before_the_ack: two refusals", refs + 2, g_ref_n);
    check("refused_lines_are_told_before_the_ack: a garbage line is parse on line 2", 1,
          ref_is(refs, 2, "parse", "not a vless://, hysteria2:// or tt:// link"));
    check("refused_lines_are_told_before_the_ack: an unusable link is line 4 with its reason", 1,
          ref_is(refs + 1, 4, "unusable", "transport kcp is not supported"));
    check("refused_lines_are_told_before_the_ack: the ack counts lines, links, refusals and the table", 1,
          g_ack_n == acks + 1 && g_ack_full[acks].lines == 5 && g_ack_full[acks].count == 2 &&
              g_ack_full[acks].refused == 2 && g_ack_full[acks].next == n0 + 2);
    check("refused_lines_are_told_before_the_ack: both refusals before the ack", 1,
          g_ref_n == refs + 2 && g_ref_seq[refs + 1] < g_ack_seq[acks] && g_ref_seq[refs] < g_ref_seq[refs + 1]);
    pthread_mutex_unlock(&g_mu);
    settle();

    acks = g_ack_n;
    refs = g_ref_n;
    n0 = nodes_count();
    {
        char tl[256];
        link_of(tl, sizeof tl, "pinned1", "toolong");
        size_t len = strlen(tl), fit = VLESS_CTL_NODES_MAX / len, lines = fit + 3;
        size_t tcap = len * lines + 16;
        char *tb = malloc(tcap);
        size_t to = (size_t)snprintf(tb, tcap, "nodes\n");
        for (size_t i = 0; i < lines; i++) to += (size_t)snprintf(tb + to, tcap - to, "%s", tl);
        snprintf(tb + to, tcap - to, "\n");
        put(tb);
        free(tb);
        wait_for(&g_ack_n, acks + 1, 20000);
        pthread_mutex_lock(&g_mu);
        check("lines_past_the_cap_are_too_long: one refusal per line past the cap", refs + 3, g_ref_n);
        check("lines_past_the_cap_are_too_long: numbered from the first line past it", 1,
              ref_is(refs, fit + 1, "too_long", "past the node list's 4194304 bytes") &&
                  ref_is(refs + 1, fit + 2, "too_long", "past the node list's 4194304 bytes") &&
                  ref_is(refs + 2, fit + 3, "too_long", "past the node list's 4194304 bytes"));
        check("lines_past_the_cap_are_too_long: the ack", 1,
              g_ack_n == acks + 1 && g_ack_full[acks].lines == lines && g_ack_full[acks].count == 1 &&
                  g_ack_full[acks].refused == 3 && g_ack_full[acks].next == n0 + 1);
        pthread_mutex_unlock(&g_mu);
    }
    settle();

    acks = g_ack_n;
    refs = g_ref_n;
    n0 = nodes_count();
    {
        size_t gcap = 6 + 4100 * 2 + 2;
        char *gb = malloc(gcap);
        size_t go = (size_t)snprintf(gb, gcap, "nodes\n");
        for (int i = 0; i < 4100; i++) go += (size_t)snprintf(gb + go, gcap - go, "x\n");
        snprintf(gb + go, gcap - go, "\n");
        put(gb);
        free(gb);
        wait_for(&g_ack_n, acks + 1, 20000);
        pthread_mutex_lock(&g_mu);
        check("refusals_past_4096_are_counted_not_told: 4096 events", refs + 4096, g_ref_n);
        check("refusals_past_4096_are_counted_not_told: the ack counts all 4100", 1,
              g_ack_n == acks + 1 && g_ack_full[acks].lines == 4100 && g_ack_full[acks].count == 0 &&
                  g_ack_full[acks].refused == 4100 && g_ack_full[acks].next == n0);
        pthread_mutex_unlock(&g_mu);
    }
    settle();

    acks = g_ack_n;
    char w0[256], w1[256], wx[256], wbuf[2048];
    link_of(w0, sizeof w0, "pinned1", "wake0");
    link_of(w1, sizeof w1, "pinned1", "wake1");
    link_of(wx, sizeof wx, "pinned1", "wakex");
    snprintf(wbuf, sizeof wbuf, "nodes\n%s%s\nwake\n%s%s\nnodes\n%s\n", w0, w1, w1, wx, w0);
    put(wbuf);
    wait_for(&g_ack_n, acks + 2, 2000);
    w1[strlen(w1) - 1] = 0;
    int i1 = nodes_find(w1);
    w1[strlen(w1)] = '\n';
    /* catches: a wake read as a node list or the other way round, an unknown link passed as -1, or the empty line not ending it */
    check("t_wake_reads_links", 1,
          i1 >= 0 && g_ack_n == acks + 2 && g_acks[acks] == 2 && g_acks[acks + 1] == 1 && g_wake_calls == 1 &&
              g_wake_n == 1 && g_wake_idx[0] == i1);
    settle();

    acks = g_ack_n;
    char f0[256], f1[256], fb[256], fh8[256], fh9[256], fbuf[4096];
    link_of(f0, sizeof f0, "pinned1", "first0");
    link_of(f1, sizeof f1, "pinned1", "first1");
    link_of(fb, sizeof fb, "badf", "firstb");
    link_of(fh8, sizeof fh8, "hold8", "firsth8");
    link_of(fh9, sizeof fh9, "hold9", "firsth9");
    int mark = g_first_calls;
    snprintf(fbuf, sizeof fbuf, "nodes\n%s%s\n", f1, f0);
    put(fbuf);
    wait_for(&g_ack_n, acks + 1, 2000);
    settle();
    int i0 = idx_link(f0), j1 = idx_link(f1);
    snprintf(fbuf, sizeof fbuf, "first\n%s\nfirst\n%s\nfirst\n%s%s\nfirst\n%s\n", f1, wx, f0, f1, f0);
    put(fbuf);
    settle();
    check("t_first_reads_the_link_first_in_the_list", 1,
          i0 >= 0 && j1 >= 0 && firsts_of(mark, j1) == 1 && firsts_of(mark, i0) == 0);

    mark = g_first_calls;
    snprintf(fbuf, sizeof fbuf, "nodes\n%s%s\nfirst\n%s\n", f0, fh8, f0);
    put(fbuf);
    settle();
    int waited = firsts_of(mark, i0) == 0;
    release(8);
    settle();
    check("t_first_waits_for_the_list_in_flight", 1, waited && firsts_of(mark, i0) == 1);

    mark = g_first_calls;
    int lost9 = g_lost_calls;
    snprintf(fbuf, sizeof fbuf, "nodes\n%s%s\nfirst\n%s\nnodes\n%s%s\n", f0, fh9, f0, f1, fh9);
    put(fbuf);
    settle();
    release(9);
    settle();
    check("t_first_cancelled_by_another_node_on_top", 1, firsts_of(mark, i0) == 0 && firsts_of(mark, -1) >= 1 && g_lost_calls == lost9);

    mark = g_first_calls;
    int lost = g_lost_calls;
    snprintf(fbuf, sizeof fbuf, "nodes\n%s%s\nfirst\n%s\n", fb, f1, fb);
    put(fbuf);
    settle();
    int ib = idx_link(fb);
    pthread_mutex_lock(&g_mu);
    int lost_once = ib >= 0 && g_lost_calls == lost + 1 && g_lost_idx == ib;
    pthread_mutex_unlock(&g_mu);
    snprintf(fbuf, sizeof fbuf, "nodes\n%s\nnodes\n%s%s\n", f1, fb, f1);
    put(fbuf);
    settle();
    check("t_first_unresolved_is_lost_once_and_never_taken", 1,
          lost_once && g_lost_calls == lost + 1 && firsts_of(mark, ib) == 0);
    settle();

    pubs = g_pub_n;
    acks = g_ack_n;
    char l[256];
    link_of(l, sizeof l, "pinned1", "eof");
    put("nodes\n");
    put(l);
    for (int i = 0; i < PIN_MAX; i++) {
        char hh[16];
        snprintf(hh, sizeof hh, "fill%d", i);
        transport_pin_host(hh);
    }
    close(g_wfd);
    pthread_join(rt, NULL);
    settle();
    /* catches: a command cut by EOF applied as if complete */
    check("a command cut by EOF: no ack, nothing published", 1, g_ack_n == acks && g_pub_n == pubs);

    if (pipe(p) != 0) return 2;
    g_wfd = p[1];
    in = fdopen(p[0], "r");
    pthread_create(&rt, NULL, reader, in);
    cmd((const char *[]){ "new1", "new2" }, 2);
    wait_for(&g_pub_n, pubs + 1, 2000);
    cmd((const char *[]){ "new3" }, 1);
    wait_for(&g_pub_n, pubs + 2, 2000);
    /* catches: a full pin table reported as names that do not resolve, or reported every time */
    check("pin table full: reported once", 1, g_full);
    check("pin table full: the node is left out", 1, pub_is(pubs, 0, NULL));
    close(g_wfd);
    pthread_join(rt, NULL);

    if (pipe(p) != 0) return 2;
    g_wfd = p[1];
    in = fdopen(p[0], "r");
    pthread_create(&rt, NULL, reader, in);
    acks = g_ack_n;
    int wakes0 = g_wake_calls;
    size_t ocap = VLESS_CTL_NODES_MAX + 8192;
    char *over = malloc(ocap);
    size_t oo = (size_t)snprintf(over, ocap, "wake\n");
    while (oo < VLESS_CTL_NODES_MAX + 1) oo += (size_t)snprintf(over + oo, ocap - oo, "%s", wx);
    oo += (size_t)snprintf(over + oo, ocap - oo, "%s\nnodes\n%s\n", w1, w0);
    char ep2[] = "/tmp/ctlnodeso-XXXXXX";
    int eo = mkstemp(ep2);
    unlink(ep2);
    int se2 = dup(2);
    dup2(eo, 2);
    put(over);
    free(over);
    wait_for(&g_ack_n, acks + 1, 20000);
    fflush(stderr);
    dup2(se2, 2);
    close(se2);
    char oe[4096];
    ssize_t ok2 = pread(eo, oe, sizeof oe - 1, 0);
    oe[ok2 > 0 ? ok2 : 0] = 0;
    close(eo);
    int warned = 0;
    for (const char *q = oe; (q = strstr(q, "wake over")) != NULL; q++) warned++;
    /* catches: a wake read without the size cap, its lines past the cap taken, or the warning repeated */
    check("t_wake_over_cap", 1,
          g_ack_n == acks + 1 && g_wake_calls == wakes0 + 1 && g_wake_n == 0 && warned == 1);
    settle();
    char sb[2048];
    int sc = g_svc_calls;
    put("svc 600\nhttps://a.example/x\nhttp://b.example/y\n\n");
    wait_for(&g_svc_calls, sc + 1, 2000);
    struct svc_url snap[SVC_MAX];
    size_t sn = svc_snapshot(snap, SVC_MAX);
    check("svc_block_sets", 1,
          g_svc_calls == sc + 1 && g_svc_interval == 600 && g_svc_n == 2 && g_svc_rc == 0 &&
              !strcmp(g_svc_urls[0], "https://a.example/x") && !strcmp(g_svc_urls[1], "http://b.example/y") &&
              sn == 2 && !strcmp(snap[0].url, "https://a.example/x") && !strcmp(snap[1].url, "http://b.example/y"));
    sc = g_svc_calls;
    put("svc 900\n\n");
    wait_for(&g_svc_calls, sc + 1, 2000);
    check("svc_block_empty_clears", 1,
          g_svc_calls == sc + 1 && g_svc_interval == 900 && g_svc_n == 0 && svc_snapshot(snap, SVC_MAX) == 0);
    sc = g_svc_calls;
    put("svc 300\nhttps://keep.example/\n\n");
    wait_for(&g_svc_calls, sc + 1, 2000);
    sc = g_svc_calls;
    size_t so = (size_t)snprintf(sb, sizeof sb, "svc 300\n");
    for (int i = 0; i < 17; i++) so += (size_t)snprintf(sb + so, sizeof sb - so, "https://h%d.example/\n", i);
    snprintf(sb + so, sizeof sb - so, "\n");
    put(sb);
    wait_for(&g_svc_calls, sc + 1, 2000);
    sn = svc_snapshot(snap, SVC_MAX);
    check("svc_block_17_refused_keeps_old", 1,
          g_svc_calls == sc + 1 && g_svc_n == 17 && g_svc_rc != 0 && sn == 1 &&
              !strcmp(snap[0].url, "https://keep.example/"));
    sc = g_svc_calls;
    put("svc 300\nhttps://a.example/\nftp://bad.example/\n\n");
    wait_for(&g_svc_calls, sc + 1, 2000);
    sn = svc_snapshot(snap, SVC_MAX);
    check("svc_block_bad_url_refused", 1,
          g_svc_calls == sc + 1 && g_svc_rc != 0 && sn == 1 && !strcmp(snap[0].url, "https://keep.example/"));
    sc = g_svc_calls;
    put("svc 299\nhttps://a.example/\n\nsvc 86401\nhttps://a.example/\n\nsvc abc\n\nsvc 3000\nhttps://ok.example/\n\n");
    wait_for(&g_svc_calls, sc + 1, 2000);
    settle();
    sn = svc_snapshot(snap, SVC_MAX);
    check("svc_block_interval_out_of_range_refused", 1,
          g_svc_calls == sc + 1 && g_svc_interval == 3000 && g_svc_n == 1 && sn == 1 &&
              !strcmp(snap[0].url, "https://ok.example/"));

    sc = g_svc_calls;
    put("svc\nhttps://nonum.example/\n\nsvc 3000\nhttps://ok.example/\n\n");
    wait_for(&g_svc_calls, sc + 1, 2000);
    settle();
    sn = svc_snapshot(snap, SVC_MAX);
    check("svc_block_no_number_refused_and_consumed", 1,
          g_svc_calls == sc + 1 && g_svc_interval == 3000 && g_svc_n == 1 && sn == 1 &&
              !strcmp(snap[0].url, "https://ok.example/"));
    sc = g_svc_calls;
    char longu[PROBE_URL_MAX + 64];
    memset(longu, 'a', sizeof longu);
    memcpy(longu, "https://", 8);
    longu[sizeof longu - 1] = 0;
    snprintf(sb, sizeof sb, "svc 3000\n%s\n\nsvc 3100\nhttps://after.example/\n\n", longu);
    put(sb);
    wait_for(&g_svc_calls, sc + 1, 2000);
    settle();
    sn = svc_snapshot(snap, SVC_MAX);
    check("svc_block_long_line_refused", 1,
          g_svc_calls == sc + 1 && g_svc_interval == 3100 && sn == 1 && !strcmp(snap[0].url, "https://after.example/"));

    settle();
    int wakes = g_wake_calls;
    snprintf(wbuf, sizeof wbuf, "wake\n%s", w1);
    put(wbuf);
    close(g_wfd);
    pthread_join(rt, NULL);
    check("t_wake_cut_by_eof", wakes, g_wake_calls);
    pins_verbs_reach_the_hook();
    t_ctlnodes_treats_bwtest_as_unknown();
    {
        int q[2];
        if (pipe(q) != 0) return 2;
        FILE *qin = fdopen(q[0], "r");
        int before = g_svc_calls;
        if (write(q[1], "svc 600\nhttps://cut.example/\n", 30) != 30) abort();
        close(q[1]);
        ctln_read(qin);
        fclose(qin);
        struct svc_url sn2[SVC_MAX];
        size_t m = svc_snapshot(sn2, SVC_MAX);
        check("svc_block_cut_by_eof", 1,
              g_svc_calls == before && m == 1 && !strcmp(sn2[0].url, "https://after.example/"));
    }
    return unit_done("ctlnodesmatch");
}
