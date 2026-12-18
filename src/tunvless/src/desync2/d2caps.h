#ifndef TUNVLESS_DESYNC2_D2CAPS_H
#define TUNVLESS_DESYNC2_D2CAPS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

#include "firc/strategy_requirements.h"

/*
 * Runtime capability probe for tunvless (PR-4/5 plan §4.4, ENGINE §6.1).
 *
 * This module is the ONLY source of truth for runtime raw/repair capabilities
 * and is called only by tunvless before TUN/ready.  fircd must never include or
 * call it; static catalog compatibility is derived from PR-1 IR requirements
 * without sockets, privileges or probes.
 *
 * The probe checks actual kernel behaviour, never header versions or uname:
 *   1. AF_INET/SOCK_RAW/IPPROTO_TCP + IP_HDRINCL on a temporary raw socket
 *      (CAP_NET_RAW and IPv4 raw API), closed immediately;
 *   2. an ephemeral loopback TCP connected pair: sets TCP_REPAIR ON, selects
 *      the SEND repair queue and reads TCP_QUEUE_SEQ, then exits with
 *      TCP_REPAIR_OFF_NO_WP (-1).  Ordinary TCP_REPAIR_OFF (0) is never used as
 *      a fallback or treated as success: on old kernels it emits a window
 *      probe.  If NO_WP fails, the probe sockets are simply closed.
 *
 * Every probe socket is private to the probe and closed on every outcome via
 * the injected ops; no raw fd is retained or exposed in d2_caps_t, and no
 * user socket is touched.  The probe logic is platform-neutral and unit-tested
 * with fake ops on all hosts; the real d2_caps_sys table is implemented on
 * Linux and is a clean ENOSYS stub elsewhere (probe then reports no raw caps).
 *
 * Probe once per process through d2_caps_process_once() (startup thread,
 * before TUN); hot re-probing is neither performed nor provided.
 */

/* Linux TCP socket option values.  Kept local and portable when old libc
 * headers omit them; values match the Linux ABI (tcp.h / asm-generic). */
#ifndef TCP_REPAIR
#define TCP_REPAIR 19
#endif
#ifndef TCP_REPAIR_QUEUE
#define TCP_REPAIR_QUEUE 20
#endif
#ifndef TCP_QUEUE_SEQ
#define TCP_QUEUE_SEQ 21
#endif
#ifndef TCP_REPAIR_OPTIONS
#define TCP_REPAIR_OPTIONS 22
#endif
#ifndef TCP_TIMESTAMP
#define TCP_TIMESTAMP 24
#endif
#ifndef TCP_INFO
#define TCP_INFO 11
#endif
#ifndef TCP_REPAIR_ON
#define TCP_REPAIR_ON 1
#endif
#ifndef TCP_REPAIR_OFF
#define TCP_REPAIR_OFF 0
#endif
#ifndef TCP_REPAIR_OFF_NO_WP
#define TCP_REPAIR_OFF_NO_WP (-1)
#endif
#ifndef D2_TCP_SEND_QUEUE
#define D2_TCP_SEND_QUEUE 2
#endif
#ifndef D2_TCP_RECV_QUEUE
#define D2_TCP_RECV_QUEUE 1
#endif
#ifndef TCPI_OPT_TIMESTAMPS
#define TCPI_OPT_TIMESTAMPS 1
#endif

/* Capability bits share the PR-1 requirement bit values so matching is a
 * single mask test; FLOW_STREAM is always present in a probed result. */
#define D2_CAP_FLOW_STREAM FIRC_D2_REQ_FLOW_STREAM
#define D2_CAP_RAW_IPV4 FIRC_D2_REQ_RAW_IPV4
#define D2_CAP_TCP_REPAIR_SENDQ FIRC_D2_REQ_TCP_REPAIR_SENDQ
#define D2_CAP_REPAIR_NO_WP FIRC_D2_REQ_REPAIR_NO_WP
#define D2_CAP_RAW_MASK FIRC_D2_REQ_RAW_MASK
#define D2_CAP_KNOWN_MASK FIRC_D2_REQ_KNOWN_MASK

/*
 * Immutable probe result (small bitmask; contains no fd and no pointer).
 * A strategy requiring raw is usable iff d2_caps_raw_usable(caps) is true,
 * i.e. RAW_IPV4 && TCP_REPAIR_SENDQ && REPAIR_NO_WP; the RAW_IPV4 bit is only
 * set after a successful AF_INET raw socket + IP_HDRINCL probe, so it also
 * certifies IPv4 family support.
 */
typedef struct d2_caps {
    uint32_t bits;          /* D2_CAP_* / FIRC_D2_REQ_* bits */
    bool probed;            /* d2_caps_probe completed */
    bool raw_socket_ok;     /* diagnostic: step 1 raw socket + IP_HDRINCL */
    bool repair_on_ok;      /* diagnostic: TCP_REPAIR ON succeeded */
    bool repair_sendq_ok;   /* diagnostic: SEND queue select + QUEUE_SEQ read */
    bool repair_no_wp_ok;   /* diagnostic: TCP_REPAIR_OFF_NO_WP exit succeeded */
} d2_caps_t;

_Static_assert(sizeof(d2_caps_t) <= 16u, "d2_caps must stay a tiny immutable bitmask");

/*
 * Injectable syscall seam for fake-I/O tests.  Callbacks follow POSIX
 * signatures; all must be non-NULL in a table passed to d2_caps_probe().
 */
typedef struct d2_caps_ops {
    int (*socket)(int domain, int type, int protocol);
    int (*setsockopt)(int fd, int level, int optname, const void *optval, socklen_t optlen);
    int (*getsockopt)(int fd, int level, int optname, void *optval, socklen_t *optlen);
    int (*bind)(int fd, const struct sockaddr *addr, socklen_t len);
    int (*listen)(int fd, int backlog);
    int (*accept)(int fd, struct sockaddr *addr, socklen_t *len);
    int (*connect)(int fd, const struct sockaddr *addr, socklen_t len);
    int (*getsockname)(int fd, struct sockaddr *addr, socklen_t *len);
    int (*close)(int fd);
} d2_caps_ops_t;

/* Production table: Linux syscalls, or ENOSYS stubs on non-Linux hosts. */
extern const d2_caps_ops_t d2_caps_sys;

/*
 * Runs both probe steps with `ops` and fills *out (zeroed first).  Returns 0
 * on completion even when capabilities are absent; D2_ERR_INVAL for NULL
 * args/missing callbacks (out zeroed when non-NULL).  Every fd created via
 * ops->socket is closed via ops->close on every path.  No caching: callers
 * that need once-per-process semantics use d2_caps_process_once().
 */
int d2_caps_probe(const d2_caps_ops_t *ops, d2_caps_t *out);

/*
 * Probes at most once per process and returns a pointer to the cached
 * immutable result (or NULL when ops is NULL / invalid).  Subsequent calls
 * ignore `ops`, never probe again and return the same pointer.  Call from the
 * single startup thread before TUN/ready; not reentrant, no hot re-probe.
 */
const d2_caps_t *d2_caps_process_once(const d2_caps_ops_t *ops);

/* Bits of `req` (FIRC_D2_REQ_* mask) not covered by `caps`. */
uint32_t d2_caps_missing_bits(const d2_caps_t *caps, uint32_t req);

/*
 * True iff caps is non-NULL, req is non-zero and contains only known
 * FIRC_D2_REQ_* bits, and every requested bit is present in caps.
 */
bool d2_caps_satisfy(const d2_caps_t *caps, uint32_t req);

/* Raw IPv4 + TCP repair send queue + NO_WP exit are all available. */
bool d2_caps_raw_usable(const d2_caps_t *caps);

/* Stable lower-case name of a single capability bit ("raw_ipv4", ...). */
const char *d2_cap_bit_name(uint32_t bit);

/*
 * Formats a stable missing-capability reason into why (never NULL-terminated
 * out of bounds; truncation is silent).  Returns true when all required bits
 * are present (why receives "ok"), false otherwise with e.g.
 * "missing capabilities: raw_ipv4,tcp_repair_sendq,repair_no_wp".
 * Unknown requirement bits are reported as "unsupported requirements 0x..".
 */
bool d2_caps_missing_reason(const d2_caps_t *caps, uint32_t req, char *why, size_t cap);

#endif /* TUNVLESS_DESYNC2_D2CAPS_H */
