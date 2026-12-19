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
#include "dsypolicy_rt.h"
#include "desync2/d2boot.h"
#include "desync2/d2dial.h"
#include "desync2/d2policy_adapter.h"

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
    int *want;                  /* --node: candidates in order of preference */
    size_t want_n, want_cap;
    int active, by, interval_s;
    int list, probe, no_probe, no_retry, insecure, control, jobs, desync;
    const char *desync_mem;
    const char *desync_policy;
    int desync_pin_set;
    struct dsy_pin desync_pin;
    const char *desync2_id;
    int desync2_snapshot_fd;
    int desync2_snapshot_fd_set;
    int desync2_reserve_set;
    size_t desync2_reserve;
    int desync2_await_start;
    const char *ca;
    const char *fp;
    const char *bind_dev;
    uint32_t mark;
    uint32_t fallback_mark;
    int fallback_mark_set;
    uint32_t table;
    int silence_s, timeout_s, failback;
    struct tun_cfg tc;
    struct route routes[ROUTES_MAX];
    int routes_n;
} g = {
    .active = 1,
    .by = POOL_BY_CONNECTION,
    .interval_s = POOL_INTERVAL_S,
    .silence_s = POOL_SILENCE_S,
    .timeout_s = 8,
    .tc = { .dev = "tunvless0", .prefix = 32 },
};

static int g_links_only;        /* every source was a link, none a file */
static int *g_sel;              /* candidates: --node, or every node */
static size_t g_sel_n;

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
"                         (a 204 for http, a TLS answer for https; default: 1.1.1.1, 8.8.8.8)\n"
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
"      --desync-policy FILE\n"
"                         with --desync, non-production policy auto mode using the\n"
"                         PR-1 snapshot FD (198) and durable .policy memory\n"
"      --desync-pin PROTO:SLOT\n"
"                         with --desync, one fixed built-in strategy/no-op:\n"
"                         tcp:0..45 or quic:0..24; no memory, no learning;\n"
"                         0 = explicit no-op\n"
"      --desync2-id ID    with --desync, one manual Desync2 strategy\n"
"                         (d2: + 64 lowercase hex) from the inherited snapshot\n"
"      --desync2-snapshot-fd N\n"
"                         with --desync2-id, inherited snapshot FD (internal)\n"
"      --desync2-reserve N\n"
"                         optional granted registry reservation bytes (internal)\n"
"      --desync2-await-start\n"
"                         with --desync2-id or --desync-policy and --control,\n"
"                         emit d2_prepared and wait for d2start on stdin before\n"
"                         TUN setup (internal)\n"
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
"\n"
"Keeping the tunnel's own connections out of the tunnel (without either, a --route\n"
"that covers a candidate's server gets a host route to it through its current gateway):\n"
"  -m, --mark N           SO_MARK on sockets to the server\n"
"  -b, --bind-dev IFACE   send sockets to the server out of IFACE (SO_BINDTODEVICE)\n"
"\n"
"Other:\n"
"  -t, --timeout S        probe timeout at startup and for --probe, seconds (default 8)\n"
"      --silence S        reset a connection whose server stays silent for S seconds\n"
"                         (default 20, 0 — never)\n"
"      --failback         move a connection back to a higher node of the order once it\n"
"                         answers again\n"
"      --no-retry         exit when no candidate resolves or none answers at startup,\n"
"                         instead of retrying\n"
"  -V, --version\n"
"  -h, --help\n", ACTIVE_MAX, POOL_INTERVAL_S);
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
       OPT_TCP_PORT, OPT_TCP_POOL, OPT_FP, OPT_FAILBACK, OPT_DESYNC, OPT_DESYNC_MEM,
       OPT_DESYNC_PIN, OPT_DESYNC_FALLBACK_MARK, OPT_CHECK_URL,
       OPT_DESYNC_POLICY, OPT_DESYNC2_ID, OPT_DESYNC2_SNAPSHOT_FD, OPT_DESYNC2_RESERVE,
       OPT_DESYNC2_AWAIT_START };

static int parse_desync_pin(const char *s, struct dsy_pin *out) {
    const char *p;
    enum dsy_pin_proto proto;
    unsigned max;
    unsigned long v = 0;
    if (!strncmp(s, "tcp:", 4)) {
        proto = DSY_PIN_TCP;
        p = s + 4;
        max = 45;
    } else if (!strncmp(s, "quic:", 5)) {
        proto = DSY_PIN_QUIC;
        p = s + 5;
        max = 24;
    } else {
        return -1;
    }
    if (!*p || (p[0] == '0' && p[1])) return -1;
    for (; *p; p++) {
        if (*p < '0' || *p > '9') return -1;
        v = v * 10 + (unsigned long)(*p - '0');
        if (v > max) return -1;
    }
    out->proto = proto;
    out->slot = (uint8_t)v;
    return 0;
}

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
        { "desync-policy", required_argument, NULL, OPT_DESYNC_POLICY },
        { "desync-pin", required_argument, NULL, OPT_DESYNC_PIN },
        { "desync2-id", required_argument, NULL, OPT_DESYNC2_ID },
        { "desync2-snapshot-fd", required_argument, NULL, OPT_DESYNC2_SNAPSHOT_FD },
        { "desync2-reserve", required_argument, NULL, OPT_DESYNC2_RESERVE },
        { "desync2-await-start", no_argument, NULL, OPT_DESYNC2_AWAIT_START },
        { "desync-fallback-mark", required_argument, NULL, OPT_DESYNC_FALLBACK_MARK },
        { "check-url", required_argument, NULL, OPT_CHECK_URL },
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
        case OPT_DESYNC_POLICY:
            if (g.desync_policy != NULL) {
                fprintf(stderr, LOG_E "duplicate --desync-policy\n");
                return 2;
            }
            if (optarg[0] == '\0') {
                fprintf(stderr, LOG_E "--desync-policy needs a path\n");
                return 2;
            }
            g.desync_policy = optarg;
            break;
        case OPT_DESYNC_PIN:
            if (parse_desync_pin(optarg, &g.desync_pin) != 0) {
                fprintf(stderr, LOG_E "--desync-pin must be tcp:0..45 or quic:0..24\n");
                return 2;
            }
            g.desync_pin_set = 1;
            break;
        case OPT_DESYNC2_ID:
            if (g.desync2_id != NULL) {
                fprintf(stderr, LOG_E "duplicate --desync2-id\n");
                return 2;
            }
            if (!d2_boot_id_syntax(optarg)) {
                fprintf(stderr, LOG_E "--desync2-id must be d2: followed by 64 lowercase hex digits\n");
                return 2;
            }
            g.desync2_id = optarg;
            break;
        case OPT_DESYNC2_SNAPSHOT_FD:
            if (g.desync2_snapshot_fd_set) {
                fprintf(stderr, LOG_E "duplicate --desync2-snapshot-fd\n");
                return 2;
            }
            if (!d2_boot_parse_snapshot_fd(optarg, &g.desync2_snapshot_fd)) {
                fprintf(stderr, LOG_E "--desync2-snapshot-fd must be a decimal fd > 2\n");
                return 2;
            }
            g.desync2_snapshot_fd_set = 1;
            break;
        case OPT_DESYNC2_RESERVE:
            if (g.desync2_reserve_set) {
                fprintf(stderr, LOG_E "duplicate --desync2-reserve\n");
                return 2;
            }
            if (!d2_boot_parse_reserve(optarg, &g.desync2_reserve)) {
                fprintf(stderr, LOG_E "bad option value: %s\n", optarg);
                return 2;
            }
            g.desync2_reserve_set = 1;
            break;
        case OPT_DESYNC2_AWAIT_START:
            g.desync2_await_start = 1;
            break;
        case OPT_DESYNC_FALLBACK_MARK:
            if (optarg[0] < '0' || optarg[0] > '9' || parse_uint(optarg, &g.fallback_mark) != 0) goto bad;
            g.fallback_mark_set = 1;
            break;
        case OPT_CHECK_URL: {
            char why[96];
            if (probe_url_set(optarg, why, sizeof why) != 0) {
                fprintf(stderr, LOG_E "--check-url: %s\n", why);
                return 2;
            }
            break;
        }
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
    if (g.desync_pin_set && !g.desync) {
        fprintf(stderr, LOG_E "--desync-pin needs --desync\n");
        return 2;
    }
    if (g.desync_pin_set && g.desync_mem) {
        fprintf(stderr, LOG_E "--desync-pin cannot be used with --desync-mem\n");
        return 2;
    }
    if (g.desync_policy != NULL) {
        if (!g.desync) {
            fprintf(stderr, LOG_E "--desync-policy needs --desync\n");
            return 2;
        }
        if (g.desync2_id != NULL) {
            fprintf(stderr, LOG_E "--desync-policy cannot be used with --desync2-id\n");
            return 2;
        }
        if (g.desync_pin_set) {
            fprintf(stderr, LOG_E "--desync-policy cannot be used with --desync-pin\n");
            return 2;
        }
        if (!g.desync2_snapshot_fd_set) {
            fprintf(stderr, LOG_E "--desync-policy needs --desync2-snapshot-fd\n");
            return 2;
        }
    }
    if (g.fallback_mark_set && !g.desync) {
        fprintf(stderr, LOG_E "--desync-fallback-mark needs --desync\n");
        return 2;
    }
    if (g.fallback_mark_set && !g.fallback_mark) {
        fprintf(stderr, LOG_E "--desync-fallback-mark must not be 0\n");
        return 2;
    }
    if (g.desync2_id != NULL) {
        if (!g.desync) {
            fprintf(stderr, LOG_E "--desync2-id needs --desync\n");
            return 2;
        }
        if (g.desync_mem) {
            fprintf(stderr, LOG_E "--desync2-id cannot be used with --desync-mem\n");
            return 2;
        }
        if (g.desync_pin_set) {
            fprintf(stderr, LOG_E "--desync2-id cannot be used with --desync-pin\n");
            return 2;
        }
        if (!g.desync2_snapshot_fd_set) {
            fprintf(stderr, LOG_E "--desync2-id needs --desync2-snapshot-fd\n");
            return 2;
        }
    } else if (g.desync_policy == NULL) {
        if (g.desync2_snapshot_fd_set) {
            fprintf(stderr, LOG_E "--desync2-snapshot-fd needs --desync2-id or --desync-policy\n");
            return 2;
        }
        if (g.desync2_reserve_set) {
            fprintf(stderr, LOG_E "--desync2-reserve needs --desync2-id or --desync-policy\n");
            return 2;
        }
        if (g.desync2_await_start) {
            fprintf(stderr, LOG_E "--desync2-await-start needs --desync2-id or --desync-policy\n");
            return 2;
        }
    }
    if (g.desync2_await_start && !g.control) {
        fprintf(stderr, LOG_E "--desync2-await-start needs --control\n");
        return 2;
    }
    if (g.desync) {
        if (optind < argc || g.want_n || g.list || g.probe) {
            fprintf(stderr, LOG_E "--desync takes no nodes\n");
            return 2;
        }
        if (probe_url()) {
            fprintf(stderr, LOG_E "--desync has no nodes to check: --check-url does not apply\n");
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

static int node_probe(const struct vless_node *v, int timeout_s, char *why, size_t why_n, int *hs, int *ttfb) {
    probe_fell_back_clear();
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

/* --probe: the same check as at startup, with timings. */
static int cmd_probe(void) {
    size_t want = g.jobs > 1 ? (size_t)g.jobs : 1;
    if (want > g_sel_n) want = g_sel_n;
    pthread_t t[64];
    size_t made = 0;
    pthread_attr_t a;
    pthread_attr_init(&a);
    tstack_set(&a, 256 * 1024);
    while (made + 1 < want && pthread_create(&t[made], &a, probe_worker, NULL) == 0) made++;
    pthread_attr_destroy(&a);
    probe_worker(NULL);
    for (size_t k = 0; k < made; k++) pthread_join(t[k], NULL);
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
    if (v->proto == VLESS_PROTO_TT) {
        int rc = tt_probe_ping(v, 0, timeout_s, why, why_n, hs);
        if (rc == 0 && why_n) why[0] = 0;
        return rc;
    }
    int rc = node_probe(node, timeout_s, why, why_n, hs, ttfb);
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
static const char *pool_name(const void *node) {
    return ((const struct vless_node *)node)->name;
}
static unsigned node_kind(const void *node) {
    uint8_t p = ((const struct vless_node *)node)->proto;
    return p == VLESS_PROTO_HY2 ? 1 : p == VLESS_PROTO_TT ? 2 : 0;
}

static const struct pool_proto g_proto = {
    .ops = &vless_dialer, .alt = {&hy2_dialer, &tt_dialer}, .kind = node_kind,
    .probe = pool_probe, .probe6 = pool_probe6, .reach = pool_reach, .svc = pool_svc, .name = pool_name,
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

/* The node to bring the device up with: a named one, or with --no-probe the first candidate, as it
 * is; otherwise the first candidate that answers a probe. -1 — none. *checked — it was probed. */
static int choose_node(int *checked) {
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
        int out[POOL_WALK_DOWN] = {0};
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
        .resolve_ms = CTL_RESOLVE_MS, .map_ack = ctl_emit_map, .wake = pool_wake, .refused = ctl_emit_refused, .svc = ctl_svc,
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

/* Manual D2 map reader: no D1 desync memory/epoch/fallback hooks. */
static void ctl_start_map_d2(void) {
    static const struct ctln_hooks h = {
        .select = noop_select, .ack = noop_ack, .resolve_ms = CTL_RESOLVE_MS, .map_ack = ctl_emit_map,
    };
    int err = ctln_start(&h);
    pthread_attr_t a;
    pthread_attr_init(&a);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    pthread_t t;
    if (!err) { err = pthread_create(&t, &a, ctl_thread, NULL); }
    pthread_attr_destroy(&a);
    if (err) { fprintf(stderr, LOG_W "no stdin thread (%s) — maps cannot be pushed\n", strerror(err)); }
}

/* Policy auto map/control reader: clear requires an explicit decimal seq. */
static void ctl_start_map_policy(void) {
    ctlnodes_set_clear_seq_hook(desync_tunnel_clear_seq);
    static const struct ctln_hooks h = {
        .select = noop_select, .ack = noop_ack, .resolve_ms = CTL_RESOLVE_MS, .map_ack = ctl_emit_map,
        .epoch = desync_tunnel_epoch, .fallback = desync_tunnel_fallback,
    };
    int err = ctln_start(&h);
    pthread_attr_t a;
    pthread_attr_init(&a);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    pthread_t t;
    if (!err) { err = pthread_create(&t, &a, ctl_thread, NULL); }
    pthread_attr_destroy(&a);
    if (err) { fprintf(stderr, LOG_W "no stdin thread (%s) — maps cannot be pushed\n", strerror(err)); }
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

static void (*g_stop_begin)(void);
static void (*g_stop_hook)(void);

static void *stop_waiter(void *arg) {
    (void)arg;
    int sig = 0;
    if (sigwait(&g_stop_set, &sig) != 0) return NULL;
    fprintf(stderr, LOG_I "signal %d: stopping\n", sig);
    if (g_stop_begin) g_stop_begin();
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
    int rc = desync_tunnel_run(&g.tc, g.mark, g.fallback_mark, g.desync_mem,
                               g.desync_pin_set ? &g.desync_pin : NULL, desync_ready, NULL);
    kept_remove();
    return rc;
}

/* ---- manual Desync2 (flow + raw, PR-4/PR-5) ------------------------------------------- */

static pthread_mutex_t g_d2_life_mu = PTHREAD_MUTEX_INITIALIZER;
static d2_boot_t g_d2_boot;
static d2dial_ctx_t g_d2_dctx;
static int g_d2_live;
static int g_d2_signal_stop;

static void d2_set_live(int live) {
    pthread_mutex_lock(&g_d2_life_mu);
    g_d2_live = live;
    pthread_mutex_unlock(&g_d2_life_mu);
}

/* Only one thread may take ownership of ctx/pool/registry and destroy them. */
static void d2_release_all(void) {
    int live;
    pthread_mutex_lock(&g_d2_life_mu);
    live = g_d2_live;
    g_d2_live = 0;
    pthread_mutex_unlock(&g_d2_life_mu);
    if (!live) { return; }
    d2dial_ctx_destroy(&g_d2_dctx);
    d2_boot_free(&g_d2_boot);
}

/*
 * stop_waiter runs after stack_stop()'s bounded wait, not after connector
 * threads are joined; destroying ctx/pool/registry here could race worker or
 * connector threads.  Claim ownership (so main's return cleanup cannot free
 * concurrently), skip destruction and let _exit release the process.
 */
static void d2_stop_hook(void) {
    pthread_mutex_lock(&g_d2_life_mu);
    g_d2_signal_stop = 1;
    g_d2_live = 0;
    pthread_mutex_unlock(&g_d2_life_mu);
}

static void d2_close_snapshot_fd(void) {
    if (g.desync2_snapshot_fd_set) {
        close(g.desync2_snapshot_fd);
        g.desync2_snapshot_fd_set = 0;
    }
}

static enum ctl_d2_bad_kind d2_bad_kind(const firc_strategy_error_t *err) {
    if (err->kind == FIRC_STRATEGY_ERROR_DOC_LIMIT) { return CTL_D2_BAD_DOC_LIMIT; }
    if (err->kind == FIRC_STRATEGY_ERROR_SET_LIMIT) { return CTL_D2_BAD_SET_LIMIT; }
    return CTL_D2_BAD_OTHER;
}

static void desync2_ready(void *arg, const char *dev) {
    (void)arg;
    ctl_emit_ready(dev, stack_tcp_port());
    if (g.control) { ctl_start_map_d2(); }
}

static int run_desync2(void) {
    int rc;
    int snap_fd = g.desync2_snapshot_fd;
    g.desync2_snapshot_fd_set = 0; /* d2_boot_load closes it on every outcome */
    firc_strategy_error_t err;
    firc_strategy_error_clear(&err);
    firc_err_t fr = d2_boot_load(snap_fd, g.desync2_reserve_set != 0, g.desync2_reserve,
                                 g.desync2_id, &g_d2_boot, &err);
    if (fr != FIRC_OK) {
        const char *why = err.why[0] ? err.why
                                     : (fr == FIRC_ERR_LIMIT ? "Desync2 snapshot limit exceeded"
                                                             : "Desync2 startup refused");
        ctl_emit_bad_config(d2_bad_kind(&err), why);
        fprintf(stderr, LOG_E "desync2: %s\n", why);
        return 2;
    }
    if (d2dial_ctx_init(&g_d2_dctx, &g_d2_boot.pool, g_d2_boot.view.ir, &d2_io_sys,
                        tr_sock_prepare, NULL) != 0) {
        ctl_emit_bad_config(CTL_D2_BAD_OTHER, "cannot initialize Desync2 dialer");
        fprintf(stderr, LOG_E "desync2: cannot initialize dialer\n");
        d2_boot_free(&g_d2_boot);
        return 2;
    }
    g_d2_signal_stop = 0;
    d2_set_live(1);
    if (g.desync2_await_start) {
        ctl_emit_d2_prepared();
        if (d2_boot_await_start(STDIN_FILENO) != 0) {
            ctl_emit_bad_config(CTL_D2_BAD_OTHER,
                                "Desync2 start handshake aborted or refused before d2start");
            fprintf(stderr, LOG_E "desync2: start handshake failed\n");
            d2_release_all();
            return 2;
        }
    }
    g_stop_hook = d2_stop_hook;
    stop_on_signals();
    fprintf(stderr, LOG_I "tunvless %s\n", TUNVLESS_VERSION);
    struct dialer d;
    memset(&d, 0, sizeof d);
    d.ops = &desync_dialer2;
    d.ctx = &g_d2_dctx;
    d.silence_s = g.silence_s;
    rc = stack_run(&g.tc, &d, desync2_ready, NULL);
    int sig_stop;
    pthread_mutex_lock(&g_d2_life_mu);
    sig_stop = g_d2_signal_stop;
    pthread_mutex_unlock(&g_d2_life_mu);
    /* Normal return means stack_run joined its worker loops (and waited for
     * connector jobs); a signal stop exits via stop_waiter without freeing
     * under still-unwinding threads. */
    if (!sig_stop) { d2_release_all(); }
    kept_remove();
    return rc;
}

/* ---- policy auto (non-production --desync-policy, PR-6) -------------------------------- */

static void policy_ready(void *arg, const char *dev) {
    (void)arg;
    ctl_emit_ready(dev, stack_tcp_port());
    desync_tunnel_snapshot();
    if (g.control) ctl_start_map_policy();
}

/*
 * Policy Auto teardown ownership: stop_waiter runs after stack_stop() and may
 * run dsypolicy_rt_shutdown() while stack_run() is returning in the main
 * thread.  Only one side owns teardown/free: if a signal began the stop, main
 * never frees rt/registry and waits for _exit(0) after the waiter's final
 * flush; if main is already tearing down, the waiter waits for main_done
 * before _exit(0).  This prevents free-under-shutdown races.
 */
static pthread_mutex_t g_pol_life_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_pol_life_cv = PTHREAD_COND_INITIALIZER;
static int g_pol_signal_stop;
static int g_pol_main_teardown;
static int g_pol_main_done;

static void policy_stop_begin(void) {
    pthread_mutex_lock(&g_pol_life_mu);
    if (!g_pol_main_teardown) { g_pol_signal_stop = 1; }
    pthread_mutex_unlock(&g_pol_life_mu);
}

static void policy_stop_hook(void) {
    pthread_mutex_lock(&g_pol_life_mu);
    int owned = g_pol_signal_stop && !g_pol_main_teardown;
    while (g_pol_main_teardown && !g_pol_main_done) {
        (void)pthread_cond_wait(&g_pol_life_cv, &g_pol_life_mu);
    }
    pthread_mutex_unlock(&g_pol_life_mu);
    if (owned) { desync_tunnel_stop(); }
}

static int run_desync_policy(void) {
    int rc;
    int snap_fd = g.desync2_snapshot_fd;
    g.desync2_snapshot_fd_set = 0; /* closed on every outcome */
    firc_strategy_error_t err;
    firc_strategy_error_clear(&err);
    d2_registry_t reg;
    memset(&reg, 0, sizeof reg);
    firc_err_t fr = d2policy_registry_load_fd(snap_fd, g.desync2_reserve_set != 0,
                                              g.desync2_reserve, NULL, &reg, &err);
    if (fr != FIRC_OK) {
        const char *why = err.why[0] ? err.why
                                     : (fr == FIRC_ERR_LIMIT ? "Desync2 snapshot limit exceeded"
                                                             : "Desync2 snapshot refused");
        ctl_emit_bad_config(d2_bad_kind(&err), why);
        fprintf(stderr, LOG_E "desync policy snapshot: %s\n", why);
        return 2;
    }
    struct dsypolicy_rt *rt = NULL;
    char why[256] = "";
    if (dsypolicy_rt_init(&rt, g.desync_policy, g.desync_mem, &reg, g.fallback_mark, 0, 0, why,
                          sizeof why) != 0) {
        const char *msg = why[0] ? why : "Desync2 policy startup failed";
        ctl_emit_bad_config(CTL_D2_BAD_OTHER, msg);
        fprintf(stderr, LOG_E "desync policy: %s\n", msg);
        d2_registry_free(&reg);
        return 2;
    }
    dsypolicy_rt_emit_policy(rt);
    if (g.desync2_await_start) {
        ctl_emit_d2_prepared();
        if (d2_boot_await_start(STDIN_FILENO) != 0) {
            ctl_emit_bad_config(CTL_D2_BAD_OTHER,
                                "Desync2 start handshake aborted or refused before d2start");
            fprintf(stderr, LOG_E "desync policy: start handshake failed\n");
            dsypolicy_rt_shutdown(rt);
            dsypolicy_rt_free(rt);
            d2_registry_free(&reg);
            return 2;
        }
    }
    pthread_mutex_lock(&g_pol_life_mu);
    g_pol_signal_stop = 0;
    g_pol_main_teardown = 0;
    g_pol_main_done = 0;
    pthread_mutex_unlock(&g_pol_life_mu);
    g_stop_begin = policy_stop_begin;
    g_stop_hook = policy_stop_hook;
    stop_on_signals();
    fprintf(stderr, LOG_I "tunvless %s\n", TUNVLESS_VERSION);
    rc = desync_tunnel_run_policy(&g.tc, g.mark, g.fallback_mark, rt, policy_ready, NULL);
    pthread_mutex_lock(&g_pol_life_mu);
    int sig_stop = g_pol_signal_stop;
    if (!sig_stop) { g_pol_main_teardown = 1; }
    pthread_mutex_unlock(&g_pol_life_mu);
    if (sig_stop) {
        /* stop_waiter owns final shutdown and calls _exit(0); never free
         * under it. */
        pthread_mutex_lock(&g_pol_life_mu);
        while (g_pol_signal_stop) {
            (void)pthread_cond_wait(&g_pol_life_cv, &g_pol_life_mu);
        }
        pthread_mutex_unlock(&g_pol_life_mu);
    }
    dsypolicy_rt_shutdown(rt);
    dsypolicy_rt_free(rt);
    d2_registry_free(&reg);
    kept_remove();
    pthread_mutex_lock(&g_pol_life_mu);
    g_pol_main_done = 1;
    pthread_cond_broadcast(&g_pol_life_cv);
    pthread_mutex_unlock(&g_pol_life_mu);
    return rc;
}

int main(int argc, char **argv) {
    /* A write to a socket the server has already closed must be an error, not the end of the
     * process (and of every other connection with it). */
    signal(SIGPIPE, SIG_IGN);
    int rc = parse_args(argc, argv);
    if (rc) {
        d2_close_snapshot_fd();
        return rc;
    }
    raise_nofile();
    ctl_init(g.control);
    if (g.control) {
        if (g.desync2_snapshot_fd_set) { ctl_close_inherited_fds_except(g.desync2_snapshot_fd); }
        else { ctl_close_inherited_fds(); }
        prctl(PR_SET_PDEATHSIG, SIGTERM);
        if (getppid() == 1) {
            d2_close_snapshot_fd();
            _exit(1);
        }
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

    if (g.desync2_id) { return run_desync2(); }
    if (g.desync_policy) { return run_desync_policy(); }
    if (g.desync) { return run_desync(); }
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
        .v6_changed = on_v6,
    };
    rc = vless_tunnel_run(&g.tc, &pc, on_ready, NULL);
    kept_remove();
    return rc;
}
