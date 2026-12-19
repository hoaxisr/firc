#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "unit.h"
#include "../src/desync/dsypolicy.h"
#undef POLICY_HOSTKEY_MAX
#undef POLICY_FORMAT_MAX_STATS
#undef POLICY_SNAPSHOT_CAP
#include "../src/desync/dsypolicy_io.h"
#include "../src/desync/dsypolicy_rt.h"
#include "../src/desync/dsylearn.h"
#include "../src/desync/dsymem.h"
#include "../src/desync/dsyadapter_d1.h"
#include "../src/desync/dsycat.h"
#include "../src/desync/dsygolden.h"
#include "../src/desync/dsyqgold.h"
#include "../src/desync/dsylprobe.h"
#include "../src/desync/dsyqplay.h"
#include "../src/desync/dsyquic.h"
#include "../src/desync2/d2policy_adapter.h"
#include "../src/desync2/d2registry.h"
#include "../src/control.h"

#ifndef D2_TEST_FIXTURE_DIR
#define D2_TEST_FIXTURE_DIR "tests/fixtures"
#endif

/* ---- engine / TLS probe stubs: exercise the real dsylearn.c provider path -- */

int tr_sock_prepare(int fd) { (void)fd; return 0; }

/* Deterministic minimal ClientHello bytes for the learner probe. */
int dsyl_tls_hello(const char *sni, uint8_t *out, size_t cap, size_t *out_len) {
    (void)sni;
    static const uint8_t hello[] = { 0x16, 0x03, 0x01, 0x00, 0x04, 0x01, 0x00, 0x00 };
    if (cap < sizeof hello) return -1;
    memcpy(out, hello, sizeof hello);
    *out_len = sizeof hello;
    return 0;
}
int dsyl_tls_verdict(const uint8_t *p, size_t n, const char **reason) {
    if (n < 6) return 0;
    if (p[0] == 0x16 && p[1] == 0x03 && p[5] == 0x02) return 1;
    *reason = p[0] == 0x15 ? "alert" : "bad";
    return -1;
}
int dsyl_quic_initials(const char *sni, struct dsy_qinit *qi, uint8_t out[2][1200],
                       size_t out_n[2]) {
    (void)sni; (void)qi; (void)out; (void)out_n;
    return -1;
}
int dsy_golden(int number, struct dsy_profile *p) {
    (void)number; (void)p;
    return -1; /* slot >0 never reached in this slot-0 probe test */
}
int dsy_play(int fd, uint32_t mark, const uint8_t *flight, size_t n, const struct dsy_profile *p) {
    (void)fd; (void)mark; (void)flight; (void)n; (void)p;
    return -1;
}
int dsy_qgolden(int id, struct dsy_qprofile *out) { (void)id; (void)out; return -1; }
int dsyq_plan(const struct dsy_qprofile *pr, const uint8_t *const *held, const size_t *held_n,
              int nheld, int sock_ttl, int mtu, struct dsy_qplan *out) {
    (void)pr; (void)held; (void)held_n; (void)nheld; (void)sock_ttl; (void)mtu; (void)out;
    return -1;
}
int dsyq_server_answer(const struct dsy_qinit *probe, const uint8_t *d, size_t n) {
    (void)probe; (void)d; (void)n;
    return 0;
}

/* ---- helpers ------------------------------------------------------------- */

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

static uint64_t mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static int count_threads_named(const char *name) {
    DIR *d = opendir("/proc/self/task");
    if (!d) return -1;
    int count = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] < '0' || e->d_name[0] > '9') continue;
        char p[512], comm[64];
        snprintf(p, sizeof p, "/proc/self/task/%s/comm", e->d_name);
        FILE *f = fopen(p, "r");
        if (!f) continue;
        if (fgets(comm, sizeof comm, f) != NULL) {
            size_t n = strlen(comm);
            while (n > 0 && (comm[n - 1] == '\n' || comm[n - 1] == '\r')) comm[--n] = 0;
            if (strcmp(comm, name) == 0) count++;
        }
        fclose(f);
    }
    closedir(d);
    return count;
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
    if (bind(fd, (struct sockaddr *)&a, sizeof a) != 0 || listen(fd, 4) != 0) {
        close(fd);
        return -1;
    }
    socklen_t sl = sizeof a;
    if (getsockname(fd, (struct sockaddr *)&a, &sl) != 0) { close(fd); return -1; }
    *port_out = ntohs(a.sin_port);
    return fd;
}

static int accept_timeout(int lfd, int ms) {
    struct pollfd pfd;
    pfd.fd = lfd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    int r = poll(&pfd, 1, ms);
    if (r <= 0) return -1;
    return accept(lfd, NULL, NULL);
}

int main(void) {
    ctl_init(0);
    size_t len = 0;
    uint8_t *bytes = read_fixture("d2_flow.snap", &len);
    check("learner fixture read", 1, bytes != NULL);
    if (!bytes) return 1;
    d2_registry_t reg;
    memset(&reg, 0, sizeof reg);
    firc_strategy_error_t err;
    check("learner registry load", FIRC_OK,
          d2_registry_load_bytes(bytes, len, D2_REGISTRY_GRANT_NONE, NULL, &reg, &err));
    free(bytes);
    char dir[] = "/tmp/dsypollrnXXXXXX";
    check("learner mkdtemp", 1, mkdtemp(dir) != NULL);
    char ppath[512], lpath[512];
    snprintf(ppath, sizeof ppath, "%s/t.policy", dir);
    snprintf(lpath, sizeof lpath, "%s/t.desync", dir);
    char why[256] = "";
    struct dsypolicy_rt *rt = NULL;
    int rc = dsypolicy_rt_init(&rt, ppath, lpath, &reg, 0, 0, 0, why, sizeof why);
    check("learner policy init", 0, rc);
    if (rc != 0) { printf("  why: %s\n", why); d2_registry_free(&reg); return 1; }
    struct pol_ctx *pol = dsypolicy_rt_pol(rt);
    check("learner policy mixed fixture has probeable D2", 1, pol_needs_probe_worker(pol));

    uint16_t port = 0;
    int lfd = make_listener(&port);
    check("learner listener", 1, lfd >= 0);
    check("learner provider start", 0, dsypolicy_rt_learner_start(rt, 0));
    int nthr = 0;
    for (int tries = 0; tries < 200; tries++) {
        nthr = count_threads_named("dsylearn");
        if (nthr == 2) break;
        struct timespec ts = { 0, 5 * 1000 * 1000 };
        nanosleep(&ts, NULL);
    }
    check("learner two dsylearn workers started", 2, nthr);

    uint8_t addr[4] = { 127, 0, 0, 1 };
    uint64_t now = mono_ms();
    check("learner submit probe job", 1, dsylearn_submit(DSY_TCP, "probe.example.com", addr, port, now));
    bool learning0 = false;
    uint64_t retry0 = 0;
    int via0 = dsylearn_via(DSY_TCP, "probe.example.com", mono_ms(), &learning0, &retry0);
    check("learner via reports learning right after submit", 1, via0 == 1 && learning0);

    /* The mixed fixture now offers the probeable D2 intro candidate first;
     * its stub hello does not parse as a strategy flight so it returns clean
     * NOT_APPLICABLE without sending on the wire, then the sweep continues
     * to D1 slot 0 on a fresh connection. */
    int cfd = accept_timeout(lfd, 3000);
    check("learner probe connected", 1, cfd >= 0);
    if (cfd >= 0) {
        uint8_t buf[64];
        size_t got = 0;
        for (int tries = 0; tries < 100 && got < 8; tries++) {
            ssize_t r = recv(cfd, buf + got, sizeof buf - got, 0);
            if (r > 0) got += (size_t)r;
            else if (r == 0) break;
            else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) break;
            struct timespec ts = { 0, 5 * 1000 * 1000 };
            nanosleep(&ts, NULL);
        }
        if (got == 0) {
            close(cfd);
            cfd = accept_timeout(lfd, 3000);
            check("learner D1 probe connected after clean D2 skip", 1, cfd >= 0);
            got = 0;
            if (cfd >= 0) {
                for (int tries = 0; tries < 100 && got < 8; tries++) {
                    ssize_t r = recv(cfd, buf + got, sizeof buf - got, 0);
                    if (r > 0) got += (size_t)r;
                    else if (r == 0) break;
                    else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) break;
                    struct timespec ts = { 0, 5 * 1000 * 1000 };
                    nanosleep(&ts, NULL);
                }
            }
        }
        check("learner probe sent control hello (no user bytes)", 8, (long)got);
        static const uint8_t srv[] = { 0x16, 0x03, 0x03, 0x00, 0x02, 0x02, 0x00 };
        if (cfd >= 0) {
            check("learner probe reply sent", (long)sizeof srv, (long)send(cfd, srv, sizeof srv, 0));
            close(cfd);
        }
    }
    /* Wait for worker completion: via false once run[] drops the job, then
     * the completion changed event is ready. */
    bool learning1 = true;
    int via1 = 1;
    for (int tries = 0; tries < 400; tries++) {
        via1 = dsylearn_via(DSY_TCP, "probe.example.com", mono_ms(), &learning1, &retry0);
        if (via1 == 0) break;
        struct timespec ts = { 0, 5 * 1000 * 1000 };
        nanosleep(&ts, NULL);
    }
    check("learner via clears after probe win", 0, via1);
    struct dsyl_changed ch[4];
    size_t changed_n = dsylearn_take_changed(ch, 4);
    check("learner probe produced changed event", 1, changed_n >= 1);
    if (changed_n >= 1) {
        int found = 0;
        for (size_t i = 0; i < changed_n; i++) {
            if (ch[i].proto == DSY_TCP && strcmp(ch[i].name, "probe.example.com") == 0) found = 1;
        }
        check("learner changed host/proto tcp", 1, found);
    }

    struct pol_mem_row rows[8];
    size_t rn = pol_card_rows(pol, rows, 8, 8, (uint64_t)time(NULL));
    int saw_probe = 0;
    for (size_t i = 0; i < rn; i++) {
        if (strcmp(rows[i].host, "probe.example.com") == 0 && rows[i].engine == POL_ENGINE_D1 &&
            rows[i].legacy_slot == 0 && rows[i].wins == 1 && rows[i].losses == 0) {
            saw_probe = 1;
        }
    }
    check("provider probe_verdict recorded win in policy D1 slot0", 1, saw_probe);

    /* Epoch/clear wrappers with live learner threads. */
    char t1[POLICY_TOKEN_MAX + 1];
    dsypolicy_rt_epoch(rt, "tok1");
    check("learner epoch token applied", 0, strcmp(pol_token(pol, t1), "tok1"));
    dsypolicy_rt_clear(rt, 5);
    check("learner clear wiped policy entries", 0,
          (long)pol_card_rows(pol, rows, 8, 8, (uint64_t)time(NULL)));
    check("learner thread count still 2 after epoch/clear", 2, count_threads_named("dsylearn"));
    dsypolicy_rt_shutdown(rt);
    check("learner shutdown stops dsylearn threads", 0, count_threads_named("dsylearn"));
    dsypolicy_rt_free(rt);
    if (lfd >= 0) close(lfd);
    d2_registry_free(&reg);
    const char *names[] = { "t.policy", "t.desync" };
    for (size_t i = 0; i < 2; i++) {
        char p[512];
        snprintf(p, sizeof p, "%s/%s", dir, names[i]);
        unlink(p);
    }
    rmdir(dir);
    return unit_done("dsypolicylearnmatch");
}
