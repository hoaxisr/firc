/* tunvless: a TUN device whose TCP and UDP traffic goes to a VLESS server.
 *
 * Everything here is the command line around four pieces: the nodes (vless:// links, or files of
 * links or Xray / sing-box / Clash configs — proto/vless/sub.c), the stack that turns the device's
 * packets into flows (tunnel/stack.c), the node pool that keeps one or more of the nodes active and
 * replaces a dead one (tunnel/pool.c), and the VLESS dialer that carries each flow to its node
 * (proto/vless/vldial.c). The process lives as long as the device: a signal ends both, and the
 * kernel removes the device and every route into it when the process exits.
 *
 * Exit codes: 2 — the command line or the node is wrong (restarting will not help); 1 — the
 * tunnel did not come up or stopped carrying traffic; 0 — stopped by SIGINT, SIGTERM or SIGHUP.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <getopt.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <sys/prctl.h>
#include <sys/resource.h>

#include "vless.h"
#include "vlink.h"
#include "client.h"
#include "hy2check.h"
#include "hy2dial.h"
#include "hy2node.h"
#include "ttdial.h"
#include "svcget.h"
#include "vldial.h"
#include "stack.h"
#include "pool.h"
#include "svcurl.h"
#include "urlcheck.h"
#include "bwtest.h"
#include "ifcfg.h"
#include "transport.h"
#include "roots.h"
#include "control.h"
#include "nodes.h"
#include "ctlinb.h"
#include "ctlnodes.h"
#include "ctlmap.h"
#include "tstack.h"
#include "dsydial.h"
#include "dsypin.h"

#ifndef TUNVLESS_VERSION
#define TUNVLESS_VERSION "dev"
#endif

#define LOG_W "tunvless[warn]: "
#define LOG_I "tunvless[info]: "
#define LOG_E "tunvless[error]: "

#define ROUTES_MAX 64
#define RETRY_MAX_S 60
#define ACTIVE_MAX 64
#define CTL_ACTIVE_MAX 8
#define CTL_RESOLVE_MS 5000

struct route { uint32_t dst; int prefix; };

static struct {
    char **sources;
    int sources_n;
    int *want;
    size_t want_n, want_cap;
    int active, by, interval_s;
    int list, probe, no_probe, no_retry, insecure, control, jobs, desync;
    const char *desync_mem;
    const char *desync_strategies;
    const char *ca;
    const char *fp;
    const char *bind_dev;
    uint32_t mark;
    uint32_t fallback_mark;
    int fallback_mark_set;
    uint32_t table;
    int silence_s, timeout_s, timeout_set, failback;
    int select, select_set, selected_check_interval_s, tolerance_ms, idle_timeout_s, idle_timeout_set;
    const char *bw_url_raw;
    struct url_parts bw_url;
    struct pool_bw_cfg bw;
    int bw_min_set, bw_sel_iv_set, bw_any_set;
    int interrupt, interrupt_set;
    const char *check_urls_raw[URLCHECK_MAX_URLS];
    struct url_parts check_urls[URLCHECK_MAX_URLS];
    size_t check_urls_n;
    int check_url_strict;
    struct status_spec check_status;
    int check_status_set;
    struct tun_cfg tc;
    struct route routes[ROUTES_MAX];
    int routes_n;
} g = {
    .active = 1,
    .by = POOL_BY_CONNECTION,
    .interval_s = POOL_INTERVAL_S,
    .silence_s = POOL_SILENCE_S,
    .timeout_s = 8,
    .select = POOL_SELECT_ORDER,
    .tolerance_ms = POOL_TOLERANCE_MS,
    .interrupt = POOL_INT_DEAD,
    .tc = { .dev = "tunvless0", .prefix = 32 },
};

static int g_links_only;        /* every source was a link, none a file */
static int *g_sel;              /* candidates: --node, or every node */
static size_t g_sel_n;
static int *g_init_lat;

static void usage(FILE *f) {
    fprintf(f,
"Usage: tunvless [options] <vless://link | hysteria2://link | tt://link | file | ->...\n"
"       tunvless --control [options]    nodes on stdin (one link per line, an empty line\n"
"                                       ends them), events as JSON lines on stdout\n"
"                                       then \"nodes\", links and an empty line replace\n"
"                                       them without recreating the device\n"
"\n"
"Creates a TUN device and carries its TCP and UDP traffic to VLESS servers\n"
"(Reality, TLS or none; tcp, grpc, xhttp, ws or httpupgrade; Vision; VLESS encryption)\n"
"or to Hysteria2 servers (QUIC; Salamander).\n"
"\n"
"The nodes (every source adds its nodes, numbered from 0 in order, as --list shows):\n"
"  vless://...            a VLESS link; hysteria2://... or hy2://... a Hysteria2 link; tt://... a TrustTunnel link\n"
"  file                   vless://, hysteria2://, hy2:// or tt:// links (plain or base64), or an Xray, sing-box or\n"
"                         Clash config with VLESS or Hysteria2 outbounds\n"
"  -                      links on stdin, one per line (an empty line ends them)\n"
"  -n, --node N[,N...]    candidates, in order of preference; repeatable; default: every\n"
"                         node. A single one is used without a probe at startup\n"
"  -l, --list             print the usable nodes and exit\n"
"  -p, --probe            check the candidates and exit\n"
"  -j, --jobs N           with --probe, check N candidates at once (default 1, at most 64)\n"
"      --no-probe         start with the first candidate without checking it\n"
"      --insecure         accept allowInsecure nodes; do not verify certificates of\n"
"                         security=tls nodes\n"
"      --ca FILE          trusted roots (PEM) for security=tls\n"
"      --fp NAME          chrome or firefox: the browser every node's TLS Hello\n"
"                         imitates (default: the link's fp, firefox there, else chrome)\n"
"      --check-url URL    check nodes by asking this http:// or https:// URL through them\n"
"                         (repeatable up to 8; default: 1.1.1.1, 8.8.8.8)\n"
"      --check-status S   accepted HTTP status codes for --check-url (*, 204, 200-299)\n"
"\n"
"The device:\n"
"  -d, --dev NAME         device name (default tunvless0)\n"
"  -a, --addr CIDR        device address (default 203.0.113.1/32)\n"
"  -r, --route CIDR       route CIDR into the device once it is up; repeatable;\n"
"                         \"default\" means 0.0.0.0/1 and 128.0.0.0/1\n"
"  -T, --table N          routing table for --route (default main)\n"
"      --tcp-port P       accept redirected TCP on port P (0.0.0.0) inside the loop\n"
"      --desync           no nodes: dial each flow's real address straight out of the WAN\n"
"      --desync-mem FILE  with --desync, where the adaptive memory is kept\n"
"      --desync-strategies DIR\n"
"                         with --desync, the user strategies to try after the built-in ones\n"
"      --desync-fallback-mark N\n"
"                         with --desync, SO_MARK on sockets to the fallback (not 0)\n"
"      --tcp-pool CIDR    the fake address pool: a destination in it is mapped to its\n"
"                         real address by the map commands on stdin\n"
"\n"
"Failover (the first candidate that answers is active at startup; a dead active node\n"
"is replaced by the next candidate that answers, without a restart):\n"
"  -A, --active N         keep N nodes active at once and spread new connections over\n"
"                         them (default 1, at most %d)\n"
"      --by MODE          how connections are spread: connection (each to a random\n"
"                         active node), site (by destination address), site-client\n"
"                         (by client and destination); default connection\n"
"      --interval S       health check period of each active node (default %d)\n"
"      --select MODE      node selection mode: order (default) or latency\n"
"      --selected-check-interval S\n"
"                         with --select latency, check active nodes every S seconds (0 = off)\n"
"      --tolerance MS     with --select latency, switch margin in ms (default %d)\n"
"      --idle-timeout S   pause background checks after S idle seconds\n"
"                         (0 = off; default 0, 1800 with --select latency)\n"
"      --bw-url URL       HTTP(S) download URL for bandwidth selection\n"
"      --bw-strategy M    throughput (default) or qualify\n"
"      --bw-min-mbps N    minimum Mbps (0..10000; 0 = off in throughput, default 50 in qualify)\n"
"      --bw-speed-tolerance P\n"
"                         throughput corridor percent (1..100, default 20)\n"
"      --bw-interval S    full bandwidth sweep interval (300..86400, default 21600)\n"
"      --bw-timeout S     per-node download timeout (1..60, default 10)\n"
"      --bw-sample-mib M  max MiB downloaded per node (1..256, default 32)\n"
"      --bw-confirmations N\n"
"                         consecutive probes to admit/demote (1..5, default 2)\n"
"      --bw-adaptive      recheck active nodes and recover on speed drop\n"
"      --bw-selected-interval S\n"
"                         active-node recheck period (60..bw-interval, default 600)\n"
"      --interrupt MODE   connection reset policy on node switch: off, dead (default),\n"
"                         degraded, or all\n"
"\n"
"Keeping the tunnel's own connections out of the tunnel (without either, a --route\n"
"that covers a candidate's server gets a host route to it through its current gateway):\n"
"  -m, --mark N           SO_MARK on sockets to the server\n"
"  -b, --bind-dev IFACE   send sockets to the server out of IFACE (SO_BINDTODEVICE)\n"
"\n"
"Other:\n"
"  -t, --timeout S        probe timeout in seconds (default 8; 5, 1..60, and pool\n"
"                         checks with --select latency)\n"
"      --silence S        reset a connection whose server stays silent for S seconds\n"
"                         (default 20, 0 — never)\n"
"      --failback         move a connection back to a higher node of the order once it\n"
"                         answers again\n"
"      --no-retry         exit when no candidate resolves or none answers at startup,\n"
"                         instead of retrying\n"
"  -V, --version\n"
"  -h, --help\n", ACTIVE_MAX, POOL_INTERVAL_S, POOL_TOLERANCE_MS);
}

static int parse_uint(const char *s, uint32_t *out) {
    char *end;
    errno = 0;
    unsigned long v = strtoul(s, &end, 0);
    if (!*s || *end || errno || v > 0xffffffffUL) return -1;
    *out = (uint32_t)v;
    return 0;
}

static int add_route(const char *s) {
    if (!strcmp(s, "default")) return add_route("0.0.0.0/1") || add_route("128.0.0.0/1");
    if (g.routes_n >= ROUTES_MAX) {
        fprintf(stderr, "tunvless: more than %d routes\n", ROUTES_MAX);
        return -1;
    }
    struct route *r = &g.routes[g.routes_n];
    if (ifcfg_parse_cidr(s, &r->dst, &r->prefix) != 0) {
        fprintf(stderr, "tunvless: %s is not an IPv4 prefix\n", s);
        return -1;
    }
    g.routes_n++;
    return 0;
}

/* --node "3", "3,5,7"; repeatable, so the list is appended to. */
static int add_nodes(const char *s) {
    char *end;
    for (;;) {
        errno = 0;
        unsigned long v = strtoul(s, &end, 10);
        if (end == s || errno || v > 1000000 || (*end && *end != ',')) return -1;
        if (g.want_n == g.want_cap) {
            size_t cap = g.want_cap ? g.want_cap * 2 : 8;
            int *w = realloc(g.want, cap * sizeof(*w));
            if (!w) return -1;
            g.want = w;
            g.want_cap = cap;
        }
        g.want[g.want_n++] = (int)v;
        if (!*end) return 0;
        s = end + 1;
    }
}

static int parse_pool(const char *s) {
    const char *sl = strchr(s, '/');
    if (!sl || !sl[1] || strlen(sl + 1) > 2 || strspn(sl + 1, "0123456789") != strlen(sl + 1))
        return -1;
    if (ifcfg_parse_cidr(s, &g.tc.tcp_pool_be, &g.tc.tcp_pool_len) != 0) return -1;
    return g.tc.tcp_pool_len ? 0 : -1;
}

static void raise_nofile(void) {
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) != 0 || rl.rlim_cur >= rl.rlim_max) return;
    unsigned long was = (unsigned long)rl.rlim_cur;
    rl.rlim_cur = rl.rlim_max;
    if (setrlimit(RLIMIT_NOFILE, &rl) != 0)
        fprintf(stderr, LOG_W "the open file limit stays at %lu: %s\n", was, strerror(errno));
}

enum { OPT_NO_PROBE = 256, OPT_INSECURE, OPT_CA, OPT_SILENCE, OPT_NO_RETRY, OPT_BY, OPT_INTERVAL, OPT_CONTROL,
       OPT_TCP_PORT, OPT_TCP_POOL, OPT_FP, OPT_FAILBACK, OPT_DESYNC, OPT_DESYNC_MEM, OPT_DESYNC_STRATEGIES,
       OPT_DESYNC_FALLBACK_MARK, OPT_CHECK_URL, OPT_CHECK_STATUS, OPT_SELECT,
       OPT_SELECTED_CHECK_INTERVAL, OPT_TOLERANCE, OPT_IDLE_TIMEOUT,
       OPT_BW_URL, OPT_BW_STRATEGY, OPT_BW_MIN_MBPS, OPT_BW_SPEED_TOL, OPT_BW_INTERVAL,
       OPT_BW_TIMEOUT, OPT_BW_SAMPLE_MIB, OPT_BW_CONFIRMATIONS, OPT_BW_ADAPTIVE,
       OPT_BW_SEL_INTERVAL, OPT_INTERRUPT };

static int parse_args(int argc, char **argv) {
    static const struct option opts[] = {
        { "node",     required_argument, NULL, 'n' },
        { "list",     no_argument,       NULL, 'l' },
        { "probe",    no_argument,       NULL, 'p' },
        { "jobs",     required_argument, NULL, 'j' },
        { "no-probe", no_argument,       NULL, OPT_NO_PROBE },
        { "insecure", no_argument,       NULL, OPT_INSECURE },
        { "ca",       required_argument, NULL, OPT_CA },
        { "fp",       required_argument, NULL, OPT_FP },
        { "dev",      required_argument, NULL, 'd' },
        { "addr",     required_argument, NULL, 'a' },
        { "route",    required_argument, NULL, 'r' },
        { "table",    required_argument, NULL, 'T' },
        { "mark",     required_argument, NULL, 'm' },
        { "bind-dev", required_argument, NULL, 'b' },
        { "timeout",  required_argument, NULL, 't' },
        { "silence",  required_argument, NULL, OPT_SILENCE },
        { "failback", no_argument,       NULL, OPT_FAILBACK },
        { "no-retry", no_argument,       NULL, OPT_NO_RETRY },
        { "active",   required_argument, NULL, 'A' },
        { "by",       required_argument, NULL, OPT_BY },
        { "interval", required_argument, NULL, OPT_INTERVAL },
        { "control",  no_argument,       NULL, OPT_CONTROL },
        { "tcp-port", required_argument, NULL, OPT_TCP_PORT },
        { "tcp-pool", required_argument, NULL, OPT_TCP_POOL },
        { "desync",   no_argument,       NULL, OPT_DESYNC },
        { "desync-mem", required_argument, NULL, OPT_DESYNC_MEM },
        { "desync-strategies", required_argument, NULL, OPT_DESYNC_STRATEGIES },
        { "desync-fallback-mark", required_argument, NULL, OPT_DESYNC_FALLBACK_MARK },
        { "check-url", required_argument, NULL, OPT_CHECK_URL },
        { "check-status", required_argument, NULL, OPT_CHECK_STATUS },
        { "select",   required_argument, NULL, OPT_SELECT },
        { "selected-check-interval", required_argument, NULL, OPT_SELECTED_CHECK_INTERVAL },
        { "tolerance", required_argument, NULL, OPT_TOLERANCE },
        { "idle-timeout", required_argument, NULL, OPT_IDLE_TIMEOUT },
        { "bw-url", required_argument, NULL, OPT_BW_URL },
        { "bw-strategy", required_argument, NULL, OPT_BW_STRATEGY },
        { "bw-min-mbps", required_argument, NULL, OPT_BW_MIN_MBPS },
        { "bw-speed-tolerance", required_argument, NULL, OPT_BW_SPEED_TOL },
        { "bw-interval", required_argument, NULL, OPT_BW_INTERVAL },
        { "bw-timeout", required_argument, NULL, OPT_BW_TIMEOUT },
        { "bw-sample-mib", required_argument, NULL, OPT_BW_SAMPLE_MIB },
        { "bw-confirmations", required_argument, NULL, OPT_BW_CONFIRMATIONS },
        { "bw-adaptive", no_argument, NULL, OPT_BW_ADAPTIVE },
        { "bw-selected-interval", required_argument, NULL, OPT_BW_SEL_INTERVAL },
        { "interrupt", required_argument, NULL, OPT_INTERRUPT },
        { "version",  no_argument,       NULL, 'V' },
        { "help",     no_argument,       NULL, 'h' },
        { NULL, 0, NULL, 0 },
    };
    const char *addr = "203.0.113.1/32";
    uint32_t v;
    int c;
    while ((c = getopt_long(argc, argv, "n:lpj:d:a:r:T:m:b:t:A:Vh", opts, NULL)) != -1) {
        switch (c) {
        case 'n': if (add_nodes(optarg) != 0) goto bad; break;
        case 'l': g.list = 1; break;
        case 'p': g.probe = 1; break;
        case 'j':
            if (parse_uint(optarg, &v) != 0 || v == 0 || v > 64) goto bad;
            g.jobs = (int)v;
            break;
        case OPT_NO_PROBE: g.no_probe = 1; break;
        case OPT_INSECURE: g.insecure = 1; break;
        case OPT_CA: g.ca = optarg; break;
        case OPT_FP:
            if (strcmp(optarg, "chrome") && strcmp(optarg, "firefox")) {
                fprintf(stderr, LOG_E "--fp is chrome or firefox\n");
                return 2;
            }
            g.fp = optarg;
            break;
        case 'd':
            if (!optarg[0] || strlen(optarg) >= IFNAMSIZ) {
                fprintf(stderr, LOG_E "device name must be 1..%d characters\n", IFNAMSIZ - 1);
                return 2;
            }
            g.tc.dev = optarg;
            break;
        case 'a': addr = optarg; break;
        case 'r': if (add_route(optarg) != 0) return 2; break;
        case 'T': if (parse_uint(optarg, &g.table) != 0) goto bad; break;
        case 'm': if (parse_uint(optarg, &g.mark) != 0) goto bad; break;
        case 'b':
            if (!optarg[0] || strlen(optarg) >= IFNAMSIZ) goto bad;
            g.bind_dev = optarg;
            break;
        case 't':
            if (parse_uint(optarg, &v) != 0 || v == 0 || v > 600) goto bad;
            g.timeout_s = (int)v;
            g.timeout_set = 1;
            break;
        case OPT_SILENCE:
            if (parse_uint(optarg, &v) != 0 || v > 3600) goto bad;
            g.silence_s = (int)v;
            break;
        case OPT_FAILBACK: g.failback = 1; break;
        case OPT_NO_RETRY: g.no_retry = 1; break;
        case 'A':
            if (parse_uint(optarg, &v) != 0 || v == 0 || v > ACTIVE_MAX) goto bad;
            g.active = (int)v;
            break;
        case OPT_BY:
            if ((g.by = pool_by_parse(optarg)) < 0) goto bad;
            break;
        case OPT_INTERVAL:
            if (parse_uint(optarg, &v) != 0 || v < 5 || v > 86400) goto bad;
            g.interval_s = (int)v;
            break;
        case OPT_CONTROL: g.control = 1; break;
        case OPT_DESYNC: g.desync = 1; break;
        case OPT_DESYNC_MEM: g.desync_mem = optarg; break;
        case OPT_DESYNC_STRATEGIES: g.desync_strategies = optarg; break;
        case OPT_DESYNC_FALLBACK_MARK:
            if (optarg[0] < '0' || optarg[0] > '9' || parse_uint(optarg, &g.fallback_mark) != 0) goto bad;
            g.fallback_mark_set = 1;
            break;
        case OPT_CHECK_URL:
            if (g.check_urls_n >= URLCHECK_MAX_URLS) {
                fprintf(stderr, LOG_E "at most %d --check-url values\n", URLCHECK_MAX_URLS);
                return 2;
            }
            g.check_urls_raw[g.check_urls_n++] = optarg;
            break;
        case OPT_CHECK_STATUS:
            if (status_spec_parse(optarg, &g.check_status) != 0) {
                fprintf(stderr, LOG_E "bad --check-status value: %s\n", optarg);
                return 2;
            }
            g.check_status_set = 1;
            break;
        case OPT_SELECT:
            if ((g.select = pool_select_parse(optarg)) < 0) {
                fprintf(stderr, LOG_E "--select is order or latency\n");
                return 2;
            }
            g.select_set = 1;
            break;
        case OPT_SELECTED_CHECK_INTERVAL:
            if (parse_uint(optarg, &v) != 0 || v > 86400) goto bad;
            g.selected_check_interval_s = (int)v;
            break;
        case OPT_TOLERANCE:
            if (parse_uint(optarg, &v) != 0 || v > 10000) goto bad;
            g.tolerance_ms = (int)v;
            break;
        case OPT_IDLE_TIMEOUT:
            if (parse_uint(optarg, &v) != 0 || v > 86400) goto bad;
            g.idle_timeout_s = (int)v;
            g.idle_timeout_set = 1;
            break;
        case OPT_BW_URL:
            g.bw_url_raw = optarg;
            g.bw_any_set = 1;
            break;
        case OPT_BW_STRATEGY:
            if ((g.bw.strategy = pool_bw_strategy_parse(optarg)) < 0) goto bad;
            g.bw_any_set = 1;
            break;
        case OPT_BW_MIN_MBPS:
            if (parse_uint(optarg, &v) != 0 || v > 10000) goto bad;
            g.bw.min_mbps = (int)v;
            g.bw_min_set = 1;
            g.bw_any_set = 1;
            break;
        case OPT_BW_SPEED_TOL:
            if (parse_uint(optarg, &v) != 0 || v == 0 || v > 100) goto bad;
            g.bw.speed_tolerance = (int)v;
            g.bw_any_set = 1;
            break;
        case OPT_BW_INTERVAL:
            if (parse_uint(optarg, &v) != 0 || v < 300 || v > 86400) goto bad;
            g.bw.interval_s = (int)v;
            g.bw_any_set = 1;
            break;
        case OPT_BW_TIMEOUT:
            if (parse_uint(optarg, &v) != 0 || v == 0 || v > 60) goto bad;
            g.bw.timeout_s = (int)v;
            g.bw_any_set = 1;
            break;
        case OPT_BW_SAMPLE_MIB:
            if (parse_uint(optarg, &v) != 0 || v == 0 || v > 256) goto bad;
            g.bw.sample_mib = (int)v;
            g.bw_any_set = 1;
            break;
        case OPT_BW_CONFIRMATIONS:
            if (parse_uint(optarg, &v) != 0 || v == 0 || v > 5) goto bad;
            g.bw.confirmations = (int)v;
            g.bw_any_set = 1;
            break;
        case OPT_BW_ADAPTIVE:
            g.bw.adaptive = 1;
            g.bw_any_set = 1;
            break;
        case OPT_BW_SEL_INTERVAL:
            if (parse_uint(optarg, &v) != 0 || v < 60 || v > 86400) goto bad;
            g.bw.selected_interval_s = (int)v;
            g.bw_sel_iv_set = 1;
            g.bw_any_set = 1;
            break;
        case OPT_INTERRUPT:
            if ((g.interrupt = pool_interrupt_parse(optarg)) < 0) goto bad;
            g.interrupt_set = 1;
            break;
        case OPT_TCP_PORT:
            if (parse_uint(optarg, &v) != 0 || v == 0 || v > 65535) goto bad;
            g.tc.tcp_port = (int)v;
            break;
        case OPT_TCP_POOL:
            if (parse_pool(optarg) != 0) goto bad;
            break;
        case 'V': printf("tunvless %s\n", TUNVLESS_VERSION); exit(0);
        case 'h': usage(stdout); exit(0);
        default: usage(stderr); return 2;
        }
    }
    if (g.fallback_mark_set && !g.desync) {
        fprintf(stderr, LOG_E "--desync-fallback-mark needs --desync\n");
        return 2;
    }
    if (g.desync_strategies && !g.desync) {
        fprintf(stderr, LOG_E "--desync-strategies needs --desync\n");
        return 2;
    }
    if (g.fallback_mark_set && !g.fallback_mark) {
        fprintf(stderr, LOG_E "--desync-fallback-mark must not be 0\n");
        return 2;
    }
    if (g.check_status_set && !g.check_urls_n) {
        fprintf(stderr, LOG_E "--check-status needs --check-url\n");
        return 2;
    }
    if (g.bw_any_set && !g.bw_url_raw) {
        fprintf(stderr, LOG_E "--bw-* options need --bw-url\n");
        return 2;
    }
    if (g.bw_url_raw) {
        char why[128];
        if (urlcheck_parse(g.bw_url_raw, &g.bw_url, why, sizeof why) != 0) {
            fprintf(stderr, LOG_E "--bw-url: %s\n", why);
            return 2;
        }
        if (g.select_set && g.select == POOL_SELECT_ORDER) {
            fprintf(stderr, LOG_E "--bw-url does not combine with --select order\n");
            return 2;
        }
        g.select = POOL_SELECT_LATENCY;
        g.bw.enabled = 1;
        if (g.bw.speed_tolerance <= 0) g.bw.speed_tolerance = 20;
        if (g.bw.interval_s <= 0) g.bw.interval_s = 21600;
        if (g.bw.timeout_s <= 0) g.bw.timeout_s = 10;
        if (g.bw.sample_mib <= 0) g.bw.sample_mib = 32;
        if (g.bw.confirmations <= 0) g.bw.confirmations = 2;
        if (g.bw.selected_interval_s <= 0) g.bw.selected_interval_s = 600;
        if (g.bw.strategy == POOL_BW_QUALIFY) {
            if (!g.bw_min_set) g.bw.min_mbps = 50;
            else if (g.bw.min_mbps < 1) {
                fprintf(stderr, LOG_E "--bw-min-mbps with qualify must be at least 1\n");
                return 2;
            }
        }
        if ((g.bw.adaptive || g.bw_sel_iv_set) && g.bw.selected_interval_s > g.bw.interval_s) {
            fprintf(stderr, LOG_E "--bw-selected-interval must be at most --bw-interval\n");
            return 2;
        }
    }
    if (g.select == POOL_SELECT_LATENCY) {
        if (!g.timeout_set) g.timeout_s = POOL_LAT_TIMEOUT_S;
        else if (g.timeout_s > 60) {
            fprintf(stderr, LOG_E "--timeout with --select latency must be 1..60\n");
            return 2;
        }
        if (!g.idle_timeout_set) g.idle_timeout_s = POOL_IDLE_TIMEOUT_S;
        if (g.failback) {
            fprintf(stderr, LOG_E "--failback does not combine with --select latency\n");
            return 2;
        }
        if (g.selected_check_interval_s >= g.interval_s) {
            fprintf(stderr, LOG_E "--selected-check-interval must be less than --interval\n");
            return 2;
        }
    } else {
        if (g.selected_check_interval_s != 0) {
            fprintf(stderr, LOG_E "--selected-check-interval needs --select latency\n");
            return 2;
        }
        if (g.tolerance_ms != POOL_TOLERANCE_MS) {
            fprintf(stderr, LOG_E "--tolerance needs --select latency\n");
            return 2;
        }
    }
    if (g.idle_timeout_s > 0 && g.idle_timeout_s < g.interval_s) {
        fprintf(stderr, LOG_E "--idle-timeout must be 0 or at least --interval\n");
        return 2;
    }
    if (g.check_urls_n > 0) {
        int single_legacy = g.check_urls_n == 1 && !g.check_status_set &&
                            strlen(g.check_urls_raw[0]) <= 256;
        const char *sc = single_legacy ? strstr(g.check_urls_raw[0], "://") : NULL;
        if (single_legacy && !(sc && sc[3] == '[')) {
            char why[96];
            if (probe_url_set(g.check_urls_raw[0], why, sizeof why) != 0) {
                fprintf(stderr, LOG_E "--check-url: %s\n", why);
                return 2;
            }
        } else {
            for (size_t i = 0; i < g.check_urls_n; i++) {
                char why[128];
                if (urlcheck_parse(g.check_urls_raw[i], &g.check_urls[i], why, sizeof why) != 0) {
                    fprintf(stderr, LOG_E "--check-url: %s\n", why);
                    return 2;
                }
            }
            g.check_url_strict = 1;
            if (!g.check_status_set) g.check_status.any = 1;
        }
    }
    if (g.desync) {
        if (optind < argc || g.want_n || g.list || g.probe) {
            fprintf(stderr, LOG_E "--desync takes no nodes\n");
            return 2;
        }
        if (g.check_urls_n > 0 || g.check_status_set || g.select == POOL_SELECT_LATENCY ||
            g.selected_check_interval_s != 0 || g.tolerance_ms != POOL_TOLERANCE_MS ||
            g.idle_timeout_set || g.bw_any_set || g.interrupt_set || probe_url()) {
            fprintf(stderr, LOG_E "--desync has no nodes to check: selection and check options do not apply\n");
            return 2;
        }
    } else if (g.control) {
        if (optind < argc) {
            fprintf(stderr, LOG_E "--control takes nodes on stdin, not as arguments\n");
            return 2;
        }
        if (g.list || g.probe) {
            fprintf(stderr, LOG_E "--control does not combine with --list or --probe\n");
            return 2;
        }
        if (g.active > CTL_ACTIVE_MAX) {
            fprintf(stderr, LOG_E "--control allows at most %d active nodes\n", CTL_ACTIVE_MAX);
            return 2;
        }
    } else if (optind >= argc) { usage(stderr); return 2; }
    g.sources = argv + optind;
    g.sources_n = argc - optind;
    if (ifcfg_parse_cidr(addr, &g.tc.addr, &g.tc.prefix) != 0) {
        fprintf(stderr, LOG_E "--addr %s is not an IPv4 address\n", addr);
        return 2;
    }
    unsigned char a6[16];
    ifcfg_addr6_of(g.tc.addr, a6);
    tt_udp_source(g.tc.addr, a6);
    return 0;
bad:
    fprintf(stderr, LOG_E "bad option value: %s\n", optarg);
    return 2;
}

/* ---- the nodes ------------------------------------------------------------------------ */

static const struct vless_node *vnode(int i) { return node_at(i); }

static int append_nodes(const struct vless_node *n, size_t cnt, const char *key) {
    for (size_t i = 0; i < cnt; i++)
        if (nodes_add(&n[i], key) < 0) {
            fprintf(stderr, LOG_E "no room for %zu nodes\n", (size_t)nodes_count() + cnt - i);
            return 1;
        }
    return 0;
}

static int load_link(const char *src) {
    struct vless_node n;
    memset(&n, 0, sizeof(n));
    int r = vless_parse_url(src, &n);
    if (r < 0) {
        fprintf(stderr, "tunvless: not a vless://, hysteria2:// or tt:// link: %.64s\n", src);
        return 2;
    }
    if (r > 0) {
        fprintf(stderr, "tunvless: link %s cannot be used: %s\n", n.name, n.skip_reason);
        return 2;
    }
    return append_nodes(&n, 1, NULL);
}

static int load_file(const char *src) {
    struct vless_sub_stats st;
    size_t cnt = 0;
    struct vless_node *n = vless_load_sub(src, &cnt, &st);
    if (!n) {
        fprintf(stderr, "tunvless: %s cannot be read\n", src);
        return 2;
    }
    if (cnt == 0 || st.skipped)
        fprintf(stderr, "%s%s: %zu usable nodes (skipped %zu, other protocols %zu)\n",
                cnt ? LOG_I : LOG_W, src, cnt, st.skipped, st.foreign);
    for (size_t i = 0; i < st.reasons_n; i++)
        fprintf(stderr, "%s  %s — %zu node(s)%s%s\n", cnt ? LOG_I : LOG_W, st.reasons[i].reason,
                st.reasons[i].count, st.reasons[i].example[0] ? ", e.g. " : "",
                st.reasons[i].example);
    int rc = append_nodes(n, cnt, NULL);
    free(n);
    return rc;
}

static int load_stdin_nodes(void) {
    char *line = NULL;
    size_t cap = 0, total = 0, lineno = 0, refused = 0;
    int n0 = nodes_count();
    ssize_t len;
    while ((len = getline(&line, &cap, stdin)) > 0) {
        total += (size_t)len;
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) line[--len] = 0;
        if (len == 0) break;
        lineno++;
        struct ctln_ref r;
        if (ctln_take(line, g.control, total > VLESS_CTL_NODES_MAX, &r) >= 0) continue;
        if (g.control) {
            if (refused++ < CTLN_REFUSED_MAX) ctl_emit_refused(lineno, r.code, r.why);
        } else if (!strcmp(r.code, "unusable")) {
            fprintf(stderr, LOG_W "line %zu: link cannot be used: %s\n", lineno, r.why);
        } else {
            fprintf(stderr, LOG_W "line %zu: %s\n", lineno, r.why);
        }
    }
    free(line);
    if (g.control) ctl_emit_nodes(&(struct ctln_ack){ lineno, (size_t)(nodes_count() - n0), refused, nodes_count() });
    return 0;
}

/* Every source, then the candidates: --node in its order (repeats dropped), or every node. */
static int load_nodes(void) {
    g_links_only = 1;
    nodes_init(sizeof(struct vless_node));
    if (g.control) {
        int rc = load_stdin_nodes();
        if (rc) return rc;
    }
    for (int i = 0; i < g.sources_n && !g.control; i++) {
        const char *src = g.sources[i];
        int link = vless_link_scheme(src) != 0, in = !strcmp(src, "-");
        if (!link && !in) g_links_only = 0;
        int rc = in ? load_stdin_nodes() : link ? load_link(src) : load_file(src);
        if (rc) return rc;
    }
    int cnt = nodes_count();
    if (!cnt) {
        fprintf(stderr, LOG_E "no usable node\n");
        return 2;
    }
    g_sel = calloc(g.want_n ? g.want_n : (size_t)cnt, sizeof(*g_sel));
    if (!g_sel) return 1;
    if (!g.want_n) {
        for (int i = 0; i < cnt; i++) g_sel[g_sel_n++] = i;
        return 0;
    }
    for (size_t i = 0; i < g.want_n; i++) {
        int n = g.want[i], dup = 0;
        if (n >= cnt) {
            fprintf(stderr, "tunvless: there is no node %d (usable nodes: %d)\n", n, cnt);
            return 2;
        }
        for (size_t j = 0; j < g_sel_n && !dup; j++) dup = g_sel[j] == n;
        if (!dup) g_sel[g_sel_n++] = n;
    }
    return 0;
}

static const char *field(const char *s, char *out, size_t n) {
    size_t o = 0;
    for (; *s && o + 1 < n; s++) {
        unsigned char c = (unsigned char)*s;
        out[o++] = c < 0x20 || c == 0x7f ? ' ' : (char)c;
    }
    out[o] = 0;
    return out;
}

static int cmd_list(void) {
    for (int i = 0; i < nodes_count(); i++) {
        const struct vless_node *n = vnode(i);
        char nm[sizeof n->name], h[sizeof n->host], t[sizeof n->type], sc[sizeof n->security];
        int hy2 = n->proto == VLESS_PROTO_HY2;
        printf("%d\t%s\t%s:%u\t%s/%s%s%s%s\n", i, field(n->name, nm, sizeof nm), field(n->host, h, sizeof h), n->port,
               hy2 ? "hysteria2" : n->proto == VLESS_PROTO_TT ? "trusttunnel" : field(n->type, t, sizeof t),
               field(n->security, sc, sizeof sc),
               n->flow[0] ? " vision" : "", n->encryption ? " encryption" : "",
               hy2 && !strcmp(n->obfs, "salamander") ? " salamander" : "");
    }
    return 0;
}

static int svc_open_url(const struct vless_node *n, const char *host, uint16_t port, int https,
                        uint64_t dl_ms, svc_stop_fn stop, void *stop_u, struct svc_stream *out,
                        int *hs_ms, uint64_t *after_open_ms, char *why, size_t why_n) {
    svc_open_ex_fn open = n->proto == VLESS_PROTO_HY2 ? hy2_svc_open_ex
                        : n->proto == VLESS_PROTO_TT ? tt_svc_open_ex
                        : vless_svc_open_ex;
    return svc_open_url_with(open, n, host, port, https, dl_ms, stop, stop_u, out,
                             hs_ms, after_open_ms, why, why_n);
}

static int node_probe(const struct vless_node *v, int timeout_s, char *why, size_t why_n, int *hs, int *ttfb) {
    probe_fell_back_clear();
    if (g.check_url_strict)
        return urlcheck_node_with(svc_open_url, v, g.check_urls, g.check_urls_n, &g.check_status,
                                  timeout_s, NULL, NULL, hs, ttfb, why, why_n);
    if (v->proto == VLESS_PROTO_HY2) return hy2_probe_timed(v, timeout_s, why, why_n, hs, ttfb);
    if (v->proto == VLESS_PROTO_TT) return tt_probe_timed(v, timeout_s, why, why_n, hs, ttfb);
    return vless_probe_timed(v, timeout_s, why, why_n, hs, ttfb);
}

int svc_get(const struct vless_node *n, const struct svc_url *u, int timeout_s, int *status, char *why, size_t why_n) {
    svc_open_fn open = n->proto == VLESS_PROTO_HY2 ? hy2_svc_open : n->proto == VLESS_PROTO_TT ? tt_svc_open : vless_svc_open;
    return svc_get_with(open, n, u, timeout_s, status, why, why_n);
}

static int node_probe_op(const void *v, int timeout_s, char *why, size_t why_n, int *hs, int *ttfb) {
    return node_probe(v, timeout_s, why, why_n, hs, ttfb);
}

static int node_probe6(const struct vless_node *v, int timeout_s, char *why, size_t why_n) {
    if (v->proto == VLESS_PROTO_HY2) return hy2_probe6(v, timeout_s, why, why_n);
    if (v->proto == VLESS_PROTO_TT) return tt_probe6(v, timeout_s, why, why_n);
    return vless_probe6(v, timeout_s, why, why_n);
}

static pthread_mutex_t g_probe_mu = PTHREAD_MUTEX_INITIALIZER;
static size_t g_probe_next;
static int g_probe_found;

static void probe_one(size_t k) {
    int i = g_sel[k];
    char why[256] = "";
    int hs = -1, ttfb = -1;
    struct ck pk;
    int rc = ck_probe(node_probe_op, vnode(i), g.timeout_s, why, sizeof(why), &hs, &ttfb, &pk);
    char nm[sizeof vnode(i)->name], wy[sizeof why], ar[sizeof pk.arg];
    field(vnode(i)->name, nm, sizeof nm);
    pthread_mutex_lock(&g_probe_mu);
    if (rc == 0) {
        g_probe_found = 1;
        if (probe_fell_back())
            printf("%d\t%s\tok\thandshake %d ms, first byte %d ms; %s\n", i, nm, hs, ttfb, field(why, wy, sizeof wy));
        else printf("%d\t%s\tok\thandshake %d ms, first byte %d ms\n", i, nm, hs, ttfb);
    } else {
        printf("%d\t%s\tfailed\t%s\t%s\t%s\n", i, nm, ck_name(pk.code), field(pk.arg, ar, sizeof ar),
               field(why, wy, sizeof wy));
    }
    fflush(stdout);
    pthread_mutex_unlock(&g_probe_mu);
}

static void *probe_worker(void *arg) {
    (void)arg;
    for (;;) {
        pthread_mutex_lock(&g_probe_mu);
        size_t k = g_probe_next++;
        pthread_mutex_unlock(&g_probe_mu);
        if (k >= g_sel_n) return NULL;
        probe_one(k);
    }
}

static void run_workers(size_t want, void *(*fn)(void *), void *arg) {
    if (want < 1) want = 1;
    if (want > 64) want = 64;
    pthread_t t[64];
    size_t made = 0;
    pthread_attr_t a;
    pthread_attr_init(&a);
    tstack_set(&a, 256 * 1024);
    while (made + 1 < want && pthread_create(&t[made], &a, fn, arg) == 0) made++;
    pthread_attr_destroy(&a);
    fn(arg);
    for (size_t k = 0; k < made; k++) pthread_join(t[k], NULL);
}

/* --probe: the same check as at startup, with timings. */
static int cmd_probe(void) {
    size_t want = g.jobs > 1 ? (size_t)g.jobs : 1;
    if (want > g_sel_n) want = g_sel_n;
    run_workers(want, probe_worker, NULL);
    return g_probe_found ? 0 : 1;
}

/* Wait before the next attempt: 5 s, doubling up to a minute. 0 — do not retry. */
static int retry_wait(unsigned *step, const char *what) {
    if (g.no_retry) return 0;
    fprintf(stderr, LOG_I "%s — next attempt in %u s\n", what, *step);
    ctl_emit_no_node((int)*step);
    sleep(*step);
    *step = *step * 2 > RETRY_MAX_S ? RETRY_MAX_S : *step * 2;
    return 1;
}

/* A single candidate named by the person (one --node, or one link and nothing else) is used
 * without a probe at startup; the pool checks it as soon as the device is up. */
static int named(void) {
    return g_sel_n == 1 && (g.want_n || g_links_only);
}

/* Resolve every candidate's names once, before any route points into the device (trdial.c says
 * why). A candidate whose name or download name does not resolve is left out: the pool could not reach it later
 * without a DNS query that may itself go into the tunnel. -1 — none resolves. */
static void pin_any(void *ud, const char *host, uint16_t port) {
    (void)port;
    int *rc = ud, r = transport_pin_host(host);
    if (r > 0 ? *rc <= 0 : r == TR_EPINFULL && *rc == TR_EDNS) *rc = r;
}

static int pin_candidates(void) {
    unsigned step = 5;
    char *ok = calloc(g_sel_n, 1);
    const char **bad = calloc(g_sel_n, sizeof(*bad));
    if (!ok || !bad) {
        free(ok);
        free(bad);
        return -1;
    }
    for (;;) {
        size_t n_ok = 0;
        const char *failed = NULL;
        for (size_t k = 0; k < g_sel_n; k++) {
            const struct vless_node *n = vnode(g_sel[k]), *d = vless_dl(n);
            const char *h = n->host;
            int rc = TR_EDNS;
            if (n->tt_addrs) vless_node_hosts(n, pin_any, &rc);
            else rc = transport_pin_host(h);
            if (rc > 0 && d) {
                h = d->host;
                rc = transport_pin_host(h);
            }
            ok[k] = rc > 0 ? 1 : rc == TR_EPINFULL ? 2 : 0;
            bad[k] = h;
            if (ok[k] == 1) n_ok++;
            else failed = h;
        }
        if (n_ok) {
            size_t w = 0;
            for (size_t k = 0; k < g_sel_n; k++) {
                if (ok[k] != 1) {
                    const struct vless_node *n = vnode(g_sel[k]);
                    if (ok[k] == 2)
                        fprintf(stderr, LOG_W "node %s: the pin table is full — left out of the "
                                        "candidates\n", n->name);
                    else
                        fprintf(stderr, LOG_W "node %s: %s does not resolve — left out of the "
                                        "candidates\n", n->name, bad[k]);
                    continue;
                }
                g_sel[w++] = g_sel[k];
            }
            g_sel_n = w;
            free(ok);
            free(bad);
            return 0;
        }
        char what[192];
        if (g_sel_n == 1) snprintf(what, sizeof(what), "%s does not resolve", failed);
        else snprintf(what, sizeof(what), "no candidate's name resolves (%s, ...)", failed);
        if (!retry_wait(&step, what)) {
            fprintf(stderr, LOG_E "%s\n", what);
            free(ok);
            free(bad);
            return -1;
        }
    }
}

struct reach_ent { char host[128]; uint16_t port; size_t node; };
struct reachset { struct reach_ent *e; size_t n, cap, node; };

static void reach_add(void *ud, const char *host, uint16_t port) {
    struct reachset *s = ud;
    if (s->n == s->cap) {
        size_t cap = s->cap ? s->cap * 2 : 16;
        struct reach_ent *e = realloc(s->e, cap * sizeof *e);
        if (!e) return;
        s->e = e;
        s->cap = cap;
    }
    struct reach_ent *e = &s->e[s->n++];
    snprintf(e->host, sizeof e->host, "%s", host);
    e->port = port;
    e->node = s->node;
}

static int pool_reach(const void *const *nodes, size_t n, int timeout_ms, char *ok, int *err) {
    struct reachset s = { 0 };
    for (size_t k = 0; k < n; k++) {
        const struct vless_node *v = nodes[k];
        s.node = k;
        if (v->tt_addrs) vless_node_hosts(v, reach_add, &s);
        else reach_add(&s, v->host, v->port);
    }
    size_t m = s.n ? s.n : 1;
    const char **h = malloc(m * sizeof *h);
    uint16_t *p = malloc(m * sizeof *p);
    char *eok = malloc(m);
    int *eerr = malloc(m * sizeof *eerr);
    int rc = -1;
    if (h && p && eok && eerr) {
        for (size_t i = 0; i < s.n; i++) { h[i] = s.e[i].host; p[i] = s.e[i].port; }
        rc = tr_reach(h, p, s.n, timeout_ms, eok, eerr);
        memset(ok, 0, n);
        for (size_t k = 0; k < n; k++) err[k] = TR_EDNS;
        for (size_t i = s.n; i-- > 0;) {
            size_t k = s.e[i].node;
            if (eok[i]) { ok[k] = 1; err[k] = 0; }
            else if (!ok[k]) err[k] = eerr[i];
        }
        if (rc >= 0) {
            rc = 0;
            for (size_t k = 0; k < n; k++) rc += ok[k];
        }
    }
    free(h);
    free(p);
    free(eok);
    free(eerr);
    free(s.e);
    return rc;
}

/* The pool's view of a node. */
static int pool_probe(const void *node, int timeout_s, char *why, size_t why_n, int *hs, int *ttfb) {
    const struct vless_node *v = node;
    if (g.check_url_strict) {
        probe_fell_back_clear();
        return urlcheck_node_with(svc_open_url, v, g.check_urls, g.check_urls_n, &g.check_status,
                                  timeout_s, NULL, NULL, hs, ttfb, why, why_n);
    }
    if (v->proto == VLESS_PROTO_TT && g.select != POOL_SELECT_LATENCY) {
        int rc = tt_probe_ping(v, 0, timeout_s, why, why_n, hs);
        if (rc == 0 && why_n) why[0] = 0;
        return rc;
    }
    int rc;
    if (v->proto == VLESS_PROTO_TT) {
        probe_fell_back_clear();
        rc = tt_probe_live(v, timeout_s, why, why_n, hs, ttfb);
    } else {
        rc = node_probe(node, timeout_s, why, why_n, hs, ttfb);
    }
    int fell = rc == 0 && probe_fell_back();
    if (rc == 0 && probe_url() && probe_warn_due(v->name, fell))
        fprintf(stderr, LOG_W "node %s: %s\n", v->name, why);
    if (rc == 0 && !fell && why_n) why[0] = 0;
    return rc;
}
static int pool_probe6(const void *node, int timeout_s, char *why, size_t why_n) {
    const struct vless_node *v = node;
    if (v->proto == VLESS_PROTO_TT) return tt_probe_ping(v, 1, timeout_s, why, why_n, NULL);
    return node_probe6(node, timeout_s, why, why_n);
}
static int pool_svc(const void *node, const struct svc_url *u, int timeout_s, int *status, char *why, size_t why_n) {
    return svc_get(node, u, timeout_s, status, why, why_n);
}
static int pool_bw_node(const void *node, const struct pool_bw_cfg *cfg, int (*stop)(void *), void *ud,
                        struct pool_bw_sample *out) {
    return bwtest_node_with(svc_open_url, node, &g.bw_url, cfg, stop, ud, out);
}
static const char *pool_name(const void *node) {
    return ((const struct vless_node *)node)->name;
}
static unsigned node_kind(const void *node) {
    uint8_t p = ((const struct vless_node *)node)->proto;
    return p == VLESS_PROTO_HY2 ? 1 : p == VLESS_PROTO_TT ? 2 : 0;
}

static const struct pool_proto g_proto = {
    .ops = &vless_dialer, .alt = {&hy2_dialer, &tt_dialer}, .kind = node_kind,
    .probe = pool_probe, .probe6 = pool_probe6, .reach = pool_reach, .svc = pool_svc,
    .bw = pool_bw_node, .name = pool_name,
};

static int probe_walk(const int *c, size_t n) {
    const void *nd[POOL_WALK_DOWN] = { 0 };
    char ok[POOL_WALK_DOWN];
    int err[POOL_WALK_DOWN] = { 0 };
    for (size_t k = 0; k < n; k++) nd[k] = vnode(c[k]);
    if (pool_reach_some(&g_proto, nd, n, POOL_REACH_MS, ok, err) < 0) memset(ok, 1, sizeof ok);
    for (size_t k = 0; k < n; k++) {
        const struct vless_node *v = vnode(c[k]);
        if (!ok[k]) {
            pool_note(c[k], 0);
            const char *t = tr_dial_strerror(err[k]);
            struct ck dk;
            tr_dial_ck(err[k], &dk);
            fprintf(stderr, LOG_I "%s — %s\n", v->name, t ? t : "no TCP answer");
            ctl_emit_check(v->name, c[k], 0, -1, -1, t ? t : "no TCP answer", &dk);
            continue;
        }
        char why[256] = "";
        int hs = -1, ttfb = -1;
        struct ck pk;
        int rc = ck_probe(node_probe_op, v, g.timeout_s, why, sizeof(why), &hs, &ttfb, &pk);
        pool_note(c[k], rc == 0);
        ctl_emit_check(v->name, c[k], rc == 0, rc == 0 ? hs : -1, rc == 0 ? ttfb : -1,
                       rc != 0 || probe_fell_back() ? why : "", &pk);
        if (rc == 0) {
            fprintf(stderr, LOG_I "chose %s (%s)\n", v->name, why);
            return c[k];
        }
        fprintf(stderr, LOG_I "%s — %s\n", v->name, why);
    }
    return -1;
}

struct lat_work {
    pthread_mutex_t mu;
    size_t next;
    int *lat;
};

static void *lat_worker(void *arg) {
    struct lat_work *w = arg;
    for (;;) {
        pthread_mutex_lock(&w->mu);
        size_t k = w->next++;
        pthread_mutex_unlock(&w->mu);
        if (k >= g_sel_n) return NULL;
        if (w->lat[k] < 0) continue;
        int c = g_sel[k];
        const struct vless_node *v = vnode(c);
        char why[256] = "";
        int hs = -1, ttfb = -1;
        struct ck pk;
        int rc = ck_probe(pool_probe, v, g.timeout_s, why, sizeof why, &hs, &ttfb, &pk);
        pool_note(c, rc == 0);
        ctl_emit_check(v->name, c, rc == 0, rc == 0 ? hs : -1, rc == 0 ? ttfb : -1,
                       rc != 0 || probe_fell_back() ? why : "", &pk);
        if (rc == 0) w->lat[k] = ttfb > 0 ? ttfb : 1;
        else {
            w->lat[k] = -1;
            pthread_mutex_lock(&w->mu);
            fprintf(stderr, LOG_I "%s - %s\n", v->name, why);
            pthread_mutex_unlock(&w->mu);
        }
    }
}

static int choose_node_latency(int *checked) {
    *checked = 0;
    if (named() || g.no_probe) return g_sel[0];
    g_init_lat = calloc(g_sel_n, sizeof *g_init_lat);
    if (!g_init_lat) return -1;
    int reach_ms = g.timeout_s * 1000 < POOL_REACH_MS ? g.timeout_s * 1000 : POOL_REACH_MS;
    size_t jobs = g.jobs > 0 ? (size_t)g.jobs : 10;
    if (jobs > g_sel_n) jobs = g_sel_n;
    unsigned step = 5;
    for (;;) {
        memset(g_init_lat, 0, g_sel_n * sizeof *g_init_lat);
        for (size_t at = 0; at < g_sel_n; at += POOL_WALK_DOWN) {
            size_t m = g_sel_n - at < POOL_WALK_DOWN ? g_sel_n - at : POOL_WALK_DOWN;
            const void *nd[POOL_WALK_DOWN] = { 0 };
            char ok[POOL_WALK_DOWN];
            int err[POOL_WALK_DOWN] = { 0 };
            for (size_t k = 0; k < m; k++) nd[k] = vnode(g_sel[at + k]);
            if (pool_reach_some(&g_proto, nd, m, reach_ms, ok, err) < 0) memset(ok, 1, sizeof ok);
            for (size_t k = 0; k < m; k++) {
                if (ok[k]) continue;
                int c = g_sel[at + k];
                const struct vless_node *v = vnode(c);
                g_init_lat[at + k] = -1;
                pool_note(c, 0);
                const char *t = tr_dial_strerror(err[k]);
                struct ck dk;
                tr_dial_ck(err[k], &dk);
                fprintf(stderr, LOG_I "%s - %s\n", v->name, t ? t : "no TCP answer");
                ctl_emit_check(v->name, c, 0, -1, -1, t ? t : "no TCP answer", &dk);
            }
        }
        struct lat_work w = { .mu = PTHREAD_MUTEX_INITIALIZER, .next = 0, .lat = g_init_lat };
        run_workers(jobs, lat_worker, &w);
        pthread_mutex_destroy(&w.mu);
        int best_k = -1;
        for (size_t k = 0; k < g_sel_n; k++) {
            if (g_init_lat[k] <= 0) continue;
            if (best_k < 0 || g_init_lat[k] < g_init_lat[best_k]) best_k = (int)k;
        }
        if (best_k >= 0) {
            int c = g_sel[best_k];
            fprintf(stderr, LOG_I "chose %s (%d ms)\n", vnode(c)->name, g_init_lat[best_k]);
            *checked = 1;
            return c;
        }
        if (!retry_wait(&step, "no node answered")) {
            free(g_init_lat);
            g_init_lat = NULL;
            return -1;
        }
    }
}

/* The node to bring the device up with: a named one, or with --no-probe the first candidate, as it
 * is; otherwise the first candidate that answers a probe. -1 — none. *checked — it was probed. */
static int choose_node(int *checked) {
    if (g.select == POOL_SELECT_LATENCY) return choose_node_latency(checked);
    *checked = 0;
    if (named() || g.no_probe) return g_sel[0];
    unsigned step = 5;
    for (size_t at = 0; at < g_sel_n; at += POOL_WALK_DOWN) {
        size_t m = g_sel_n - at < POOL_WALK_DOWN ? g_sel_n - at : POOL_WALK_DOWN;
        int c = probe_walk(g_sel + at, m);
        if (c >= 0) {
            *checked = 1;
            return c;
        }
    }
    for (;;) {
        if (!retry_wait(&step, "no node answered")) return -1;
        int out[POOL_WALK_DOWN];
        int c = probe_walk(out, pool_order(g_sel, g_sel_n, out, POOL_WALK_DOWN));
        if (c >= 0) {
            *checked = 1;
            return c;
        }
    }
}

/* ---- routes --------------------------------------------------------------------------- */

/* Host routes added for the servers (keep_server_out). Unlike the routes into the device, they go
 * through a real interface and would outlive the process, so they are removed on the way out. */
static struct kept { uint32_t dst, gw; unsigned oif; } *g_kept;
static int g_kept_n, g_kept_cap;
static pthread_mutex_t g_kept_mu = PTHREAD_MUTEX_INITIALIZER;

static void kept_remove(void) {
    pthread_mutex_lock(&g_kept_mu);
    for (int i = 0; i < g_kept_n; i++)
        ifcfg_route_unvia(g_kept[i].dst, g_kept[i].gw, g_kept[i].oif, g.table);
    g_kept_n = 0;
    pthread_mutex_unlock(&g_kept_mu);
}

static int covered(uint32_t a, const struct route *r) {
    uint32_t mask = r->prefix ? htonl(~0u << (32 - r->prefix)) : 0;
    return (a & mask) == (r->dst & mask);
}

struct addrset { uint32_t *a; int n, cap; };

static void add_server(void *ud, const char *host, uint16_t port) {
    (void)port;
    struct addrset *s = ud;
    uint32_t a[16];
    int an = transport_pinned_addrs(host, a, 16);
    for (int i = 0; i < an; i++) {
        int dup = 0;
        for (int j = 0; j < s->n && !dup; j++) dup = s->a[j] == a[i];
        if (dup) continue;
        if (s->n == s->cap) {
            int cap = s->cap ? s->cap * 2 : 16;
            uint32_t *p = realloc(s->a, (size_t)cap * sizeof(*p));
            if (!p) return;
            s->a = p;
            s->cap = cap;
        }
        s->a[s->n++] = a[i];
    }
}

/* Server addresses of every candidate, each once: the pool may move to any of them. */
static int server_addrs(uint32_t **out) {
    struct addrset s = { 0 };
    for (size_t k = 0; k < g_sel_n; k++) vless_node_hosts(vnode(g_sel[k]), add_server, &s);
    *out = s.a;
    return s.n;
}

/* Add a host route and record it, under one lock: a stop in between would otherwise leave it. */
static int kept_add(uint32_t dst, uint32_t gw, unsigned oif) {
    int rc = 0;
    pthread_mutex_lock(&g_kept_mu);
    if (g_kept_n == g_kept_cap) {
        int cap = g_kept_cap ? g_kept_cap * 2 : 16;
        struct kept *p = realloc(g_kept, (size_t)cap * sizeof(*p));
        if (p) { g_kept = p; g_kept_cap = cap; }
        else rc = -ENOMEM;
    }
    if (rc == 0) rc = ifcfg_route_via(dst, gw, oif, g.table);
    if (rc == 0) g_kept[g_kept_n++] = (struct kept){ dst, gw, oif };
    pthread_mutex_unlock(&g_kept_mu);
    return rc;
}

/* Without --mark and --bind-dev, sockets to the servers follow the routing table, so a route that
 * covers a server would send the tunnel's own connections into the tunnel. Such addresses keep the
 * route they have now, as a host route next to ours. */
static void keep_server_out(void) {
    uint32_t *addrs;
    int k = server_addrs(&addrs);
    for (int i = 0; i < k; i++) {
        int hit = 0;
        for (int j = 0; j < g.routes_n && !hit; j++) hit = covered(addrs[i], &g.routes[j]);
        if (!hit) continue;
        char a[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &addrs[i], a, sizeof(a));
        uint32_t gw;
        unsigned oif;
        int rc = ifcfg_route_get(addrs[i], &gw, &oif);
        if (rc == 1) continue;                  /* an address of this machine */
        if (rc == 0) rc = kept_add(addrs[i], gw, oif);
        /* The table already has a host route for the server (the person's own): it stands, and it
         * is not ours to remove. */
        if (rc == -EEXIST) {
            fprintf(stderr, LOG_I "server %s already has a host route — left as it is\n", a);
            continue;
        }
        if (rc != 0)
            fprintf(stderr, LOG_W "server %s is covered by --route, and its own route was not kept "
                            "(%s) — use --bind-dev or --mark\n", a, strerror(-rc));
        else
            fprintf(stderr, LOG_I "server %s keeps its route outside the tunnel\n", a);
    }
    free(addrs);
}

static void *ctl_thread(void *arg) {
    (void)arg;
    ctln_read(stdin);
    return NULL;
}

static int ctl_svc(int interval_s, const char *const *urls, size_t n) {
    char why[128];
    if (svc_set(urls, n, why, sizeof why)) {
        fprintf(stderr, LOG_W "service URLs refused: %s\n", why);
        return -1;
    }
    if (pool_svc_changed(interval_s)) {
        fprintf(stderr, LOG_W "service URLs set but the pool did not take the change\n");
        return -1;
    }
    return 0;
}

static void ctl_start(void) {
    static const struct ctln_hooks h = {
        .select = pool_select, .ack = ctl_emit_nodes, .pins_full = ctl_emit_pins_full,
        .resolve_ms = CTL_RESOLVE_MS, .map_ack = ctl_emit_map, .wake = pool_wake, .net = pool_net,
        .refused = ctl_emit_refused, .svc = ctl_svc, .bwtest = pool_bw_trigger,
    };
    int err = ctln_start(&h);
    pthread_attr_t a;
    pthread_attr_init(&a);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    pthread_t t;
    if (!err) err = pthread_create(&t, &a, ctl_thread, NULL);
    pthread_attr_destroy(&a);
    if (err) fprintf(stderr, LOG_W "no stdin thread (%s) — nodes cannot be replaced\n", strerror(err));
}

static int noop_select(const int *sel, size_t n) {
    (void)sel;
    (void)n;
    return 0;
}

static void noop_ack(const struct ctln_ack *a) { (void)a; }

static void ctl_start_map(void) {
    static const struct ctln_hooks h = {
        .select = noop_select, .ack = noop_ack, .resolve_ms = CTL_RESOLVE_MS, .map_ack = ctl_emit_map,
        .epoch = desync_tunnel_epoch, .clear = desync_tunnel_clear, .fallback = desync_tunnel_fallback,
        .names_cmd = dsypin_read_cmd, .names_ack = ctl_emit_pins,
    };
    int err = ctln_start(&h);
    pthread_attr_t a;
    pthread_attr_init(&a);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    pthread_t t;
    if (!err) err = pthread_create(&t, &a, ctl_thread, NULL);
    pthread_attr_destroy(&a);
    if (err) fprintf(stderr, LOG_W "no stdin thread (%s) — maps cannot be pushed\n", strerror(err));
}

static void on_ready(void *arg, const char *dev) {
    (void)arg;
    if (g.routes_n && !g.mark && !g.bind_dev) keep_server_out();
    int ok = 0;
    for (int i = 0; i < g.routes_n; i++) {
        int rc = ifcfg_route_add(dev, g.routes[i].dst, g.routes[i].prefix, g.table);
        char a[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &g.routes[i].dst, a, sizeof(a));
        if (rc != 0)
            fprintf(stderr, LOG_W "route %s/%d into %s not added: %s\n", a, g.routes[i].prefix,
                    dev, strerror(-rc));
        else
            ok++;
    }
    if (g.routes_n)
        fprintf(stderr, LOG_I "%s: %d of %d routes added%s\n", dev, ok, g.routes_n,
                g.table ? " (table set with --table)" : "");
    ctl_emit_ready(dev, stack_tcp_port());
    if (g.control) ctl_start();
}

static int on_v6(int on) {
    unsigned char a6[16];
    char s[INET6_ADDRSTRLEN];
    ifcfg_addr6_of(g.tc.addr, a6);
    inet_ntop(AF_INET6, a6, s, sizeof s);
    unsigned ifindex = if_nametoindex(g.tc.dev);
    int rc = ifindex ? ifcfg_addr6_set((int)ifindex, a6, on) : -errno;
    if (rc)
        fprintf(stderr, LOG_W "%s: IPv6 address %s/128 not %s: %s\n", g.tc.dev, s, on ? "added" : "removed",
                strerror(-rc));
    else
        fprintf(stderr, LOG_I "%s: IPv6 address %s/128 %s\n", g.tc.dev, s, on ? "added" : "removed");
    return rc;
}

/* ---- stopping ------------------------------------------------------------------------- */

/* SIGINT, SIGTERM and SIGHUP are blocked in every thread (the stack's threads inherit the mask) and
 * taken by this one: it removes the server's host routes and ends the process. The device and the
 * routes into it go with the process. */
static sigset_t g_stop_set;

static void (*g_stop_hook)(void);

static void *stop_waiter(void *arg) {
    (void)arg;
    int sig = 0;
    if (sigwait(&g_stop_set, &sig) != 0) return NULL;
    fprintf(stderr, LOG_I "signal %d: stopping\n", sig);
    stack_stop(200);
    if (g_stop_hook) g_stop_hook();
    kept_remove();
    _exit(0);
}

static void stop_on_signals(void) {
    sigemptyset(&g_stop_set);
    sigaddset(&g_stop_set, SIGINT);
    sigaddset(&g_stop_set, SIGTERM);
    sigaddset(&g_stop_set, SIGHUP);
    pthread_sigmask(SIG_BLOCK, &g_stop_set, NULL);
    pthread_t t;
    if (pthread_create(&t, NULL, stop_waiter, NULL) == 0) {
        pthread_detach(t);
    } else {
        /* No thread to take them: leave the signals to their default action. */
        pthread_sigmask(SIG_UNBLOCK, &g_stop_set, NULL);
    }
}

static void desync_ready(void *arg, const char *dev) {
    (void)arg;
    ctl_emit_ready(dev, stack_tcp_port());
    desync_tunnel_snapshot();
    if (g.control) ctl_start_map();
}

static int run_desync(void) {
    g_stop_hook = desync_tunnel_stop;
    stop_on_signals();
    fprintf(stderr, LOG_I "tunvless %s\n", TUNVLESS_VERSION);
    int rc = desync_tunnel_run(&g.tc, g.mark, g.fallback_mark, g.desync_mem, g.desync_strategies, desync_ready, NULL);
    kept_remove();
    return rc;
}

int main(int argc, char **argv) {
    /* A write to a socket the server has already closed must be an error, not the end of the
     * process (and of every other connection with it). */
    signal(SIGPIPE, SIG_IGN);
    int rc = parse_args(argc, argv);
    if (rc) return rc;
    raise_nofile();
    ctl_init(g.control);
    if (g.control) {
        ctl_close_inherited_fds();
        prctl(PR_SET_PDEATHSIG, SIGTERM);
        if (getppid() == 1) _exit(1);
    }
    ctlmap_init(g.tc.tcp_pool_be, g.tc.tcp_pool_len);
    if (ctlinb_init() != 0)
        fprintf(stderr, LOG_E "no eventfd for inbounds (%s) — inbound ports stay closed\n", strerror(errno));

    /* Before the nodes are parsed: whether allowInsecure nodes are usable depends on it. */
    vless_set_insecure(g.insecure);
    vless_set_fp(g.fp);
    if (g.ca) tls_set_cert_roots(g.ca);
    /* Before the first connection, so probes go the way the tunnel will. */
    transport_set_sock_mark(g.mark);
    transport_set_bind_dev(g.bind_dev);
    const char *nb = getenv("TUNVLESS_NO_BATCH");
    hy2_no_batch = nb && !strcmp(nb, "1");
    char budgets[200];
    hy2_budget_init("/proc/meminfo", budgets, sizeof budgets);

    if (g.desync) return run_desync();
    rc = load_nodes();
    if (rc) return rc;
    if (g.list) return cmd_list();
    if (g.probe) return cmd_probe();

    stop_on_signals();
    fprintf(stderr, LOG_I "tunvless %s\n", TUNVLESS_VERSION);
    if (hy2_no_batch) fprintf(stderr, LOG_I "UDP batching off\n");
    fprintf(stderr, LOG_I "%s\n", budgets);
    if (g.insecure)
        fprintf(stderr, LOG_W "--insecure: certificates of security=tls nodes are NOT verified\n");
    if (pin_candidates() != 0) {
        ctl_emit_no_node(0);
        return 1;
    }
    int checked;
    int first = choose_node(&checked);
    if (first < 0) {
        fprintf(stderr, LOG_E "no node answered\n");
        ctl_emit_no_node(0);
        return 1;
    }
    struct pool_cfg pc = {
        .proto = &g_proto,
        .node = node_at,
        .sel = g_sel,
        .sel_n = g_sel_n,
        .first = first,
        .checked = checked,
        .active = g.active,
        .by = g.by,
        .interval_s = g.interval_s,
        .silence_s = g.silence_s,
        .failback = g.failback,
        .select = g.select,
        .probe_timeout_s = g.select == POOL_SELECT_LATENCY ? g.timeout_s : 0,
        .selected_check_interval_s = g.selected_check_interval_s,
        .tolerance_ms = g.tolerance_ms,
        .idle_timeout_s = g.idle_timeout_s,
        .bw = g.bw,
        .interrupt = g.interrupt,
        .init_lat = checked && g.select == POOL_SELECT_LATENCY ? g_init_lat : NULL,
        .v6_changed = on_v6,
    };
    rc = vless_tunnel_run(&g.tc, &pc, on_ready, NULL);
    free(g_init_lat);
    g_init_lat = NULL;
    kept_remove();
    return rc;
}
