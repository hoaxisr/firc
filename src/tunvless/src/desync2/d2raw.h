#ifndef TUNVLESS_DESYNC2_D2RAW_H
#define TUNVLESS_DESYNC2_D2RAW_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/types.h>

#include "firc/strategy_ir.h"
#include "firc/strategy_requirements.h"
#include "desync2/d2.h"
#include "desync2/d2caps.h"
#include "desync2/d2flight.h"
#include "desync2/d2pool.h"

/*
 * Desync2 raw IPv4/TCP core (PR-4/5 S7): pure raw plan builder, byte-exact
 * IPv4/TCP frame builder + checksum, route attribute inheritance, lazy raw
 * socket/fd quota, TCP_REPAIR fixation/queue/abort helpers, raw send retry
 * scheduling and raw lease lifecycle seams for S8.
 *
 * This module executes no strategy by itself.  PR-5 S8 wires it into
 * d2engine/d2dial (raw plan/attrs/peer/repair/sender/abort) and d2boot
 * (d2_raw_ir_check + d2caps); flow-only strategies stay in
 * d2flight/d2engine untouched.
 *
 * ---------------------------------------------------------------------------
 * FROZEN RAW PLAN SEMANTICS (G10 assumptions derived from PR-1 IR + ENGINE)
 * ---------------------------------------------------------------------------
 * The PR-1 schema/design freeze the raw operations but not every edge of
 * seqovl/nodrop/blob/delay placement (PR-4/5 plan G10).  The following rules
 * are frozen here and exercised byte-for-byte by tests/d2rawmatch.c.  Anything
 * outside them is rejected cleanly before commit (UNSUPPORTED / INVAL /
 * NON_CONSUMING / TOO_LARGE / NO_TS); no profile is silently skipped.
 *
 * 1. Supported profile shapes: an IR may contain multiple TCP profiles
 *    (PR-1 allows up to 32).  Profiles are classified per profile, not per IR:
 *      - flow-only profiles contain only {tlsrec, split}; d2raw leaves them to
 *        d2flight/d2engine unchanged and returns NOT_APPLICABLE when such a
 *        profile is selected (d2_raw_ir_check accepts them as OK);
 *      - raw profiles contain only raw stages {fake, multisplit,
 *        multidisorder} (1..16 stages);
 *      - a single profile mixing flow-only stages and raw stages is rejected
 *        UNSUPPORTED.  `tlsrec` and `split` combined with a raw stage in the
 *        SAME profile have no defined raw contract: the byte-stream replacement
 *        length differs from the original repair-queue prefix length
 *        (`consumed`) and the plan model has no rewritten TLS header store.
 *        (Known PR-5/S8 scope gap: ENGINE task 5.5 mentions tlsrec before raw
 *        operations; this S7 raw core deliberately rejects it rather than
 *        guessing and does not claim task 5.5 complete.)
 *    Mixed IRs (flow-only profiles plus raw-consuming profiles) are allowed:
 *    whole-IR requirements include raw if ANY profile has raw stages, so
 *    runtime raw caps are still required for a raw-required IR, while
 *    selecting a flow-only profile returns NOT_APPLICABLE here and S8 routes
 *    that profile to the flow planner.  d2_raw_ir_check returns OK for a
 *    mixed flow-only + raw-consuming IR, UNSUPPORTED for any raw profile mixed
 *    with flow stages or with invalid raw fields, and NON_CONSUMING if any raw
 *    profile structurally lacks a consuming stage.
 *
 * 2. Profile selection is the PR-4 rule: first TCP profile in document order
 *    whose port ranges contain dport (count 0 = all) and whose payload mask
 *    contains ALL or the classified payload bit (TLS_CLIENT_HELLO / HTTP_REQ).
 *    The replaced stream is the original first-flight prefix `input[0 ..
 *    flight->flight_len)`; `plan.consumed == flight_len` is the exact repair
 *    send-queue prefix length, and normal suffix starts at `consumed`.
 *
 * 3. Positions resolve in stream coordinates (0..flight_len): numeric tokens
 *    are absolute (>0) or negative relative to flight_len; TLS anchors use the
 *    raw ClientHello anchors from d2_tls_anchors_raw (SNI/MIDSLD/SNIEXT/
 *    ENDHOST/EXTLEN + delta); HTTP has no anchors so anchored tokens are
 *    unresolved and skipped.  Cuts equal to 0, equal to flight_len or out of
 *    range are dropped; remaining cuts are sorted ascending and deduplicated
 *    by PR-1's canonical sorted position order.  A stage with zero effective
 *    cuts emits no real range frames.
 *
 * 4. Frame payloads reference sources without copying: `INPUT` slices of the
 *    caller's flight buffer, `ASSET` slices of immutable PR-1 assets, or
 *    `ZERO` fill (seqovl without a pattern asset).  A frame never spans two
 *    sources; contiguous source runs are chunked at PMTU chunk_max and at
 *    cyclic pattern wrap boundaries.  chunk_max = min(D2_RAW_CHUNK_MAX=1120,
 *    pmtu - D2_RAW_MAX_HDR_LEN=72); pmtu 0 means 1500; pmtu <= 72 is INVAL.
 *    Payload bytes per frame are therefore <= pmtu - max headers even with
 *    both TCP timestamp (12 B) and MD5 (20 B) options; IP fragmentation is
 *    never used (DF=1, ID=0 on every frame).
 *
 * 5. Stage emission order is chain order; a stage without `NODROP` that
 *    resolves >=1 cut is the consuming stage and stops the chain (later stages
 *    are not emitted).  A multi* stage with `NODROP` continues the chain; a
 *    stage with zero effective cuts is a no-op for consumption and continues.
 *    `fake` never consumes.  If any emitted stage has `tcp_ts != 0` while
 *    timestamps are not negotiated (ts_ok false) the plan fails NO_TS.  A
 *    plan with zero frames is NOT_APPLICABLE.  A plan with frames but no
 *    consuming stage (e.g. fake-only or a chain of only NODROP/non-consuming
 *    stages) is rejected NON_CONSUMING per plan §4.4 / ENGINE §6.3; the
 *    caller must not mutate the socket for it.  d2_raw_ir_check() rejects a
 *    raw profile that structurally can never consume at startup.
 *
 * 6. Emission groups and repeats: for `fake` (or a multi* stage's optional
 *    `blob_asset` fake part) each repeat copy of the blob is one group; for a
 *    multi* real piece each repeat copy of that piece (overlap prefix + real
 *    range) is one group.  For a stage with `blob_asset`, repeats are applied
 *    per logical unit in this order: [fake blob part (if any)] then real
 *    pieces in operation order, each unit repeated `repeats` times
 *    consecutively with identical seq/ts offsets (wire retransmission, not
 *    duplicated stream bytes).  Fake frames are never placed in the repair
 *    queue.
 *
 * 7. `blob_asset` on multi* is an optional fake part: its entire asset is
 *    emitted first as FAKE frames with seq_off = tcp_seq + chunk_offset, then
 *    the real ranges are emitted.  `fake` frames are always sourced from the
 *    stage's `blob_asset` chunked from offset 0; their fake sequence range is
 *    base + tcp_seq + chunk_offset.
 *
 * 8. multisplit emits real ranges ascending: P0=[0,c1), P1=[c1,c2), ...,
 *    Pn=[cn,len).  If seqovl=N>0, P0 is prefixed with N overlap bytes so its
 *    sequence range starts at snd_nxt + tcp_seq - N; the overlap payload is
 *    the pattern asset cycled from offset 0 when `pattern_asset >= 0`, else N
 *    zero bytes.  multidisorder emits the same ranges in reverse order
 *    (Pn..P0); its overlap follows the D1 cut rule: if N>0 and N < c1 (the
 *    first cut) P1 (the [c1,c2-or-len) range) is prefixed with N overlap bytes
 *    starting at sequence offset c1 - N; otherwise no overlap bytes are
 *    emitted.  Overlap frames are real (non-FAKE) frames; they carry the
 *    stage's md5/ts modifiers and count as part of the replacement range.
 *
 * 9. Modifiers: `repeats` (1..16) duplicates frames in place with identical
 *    seq/ts offsets; `tcp_seq` (int32) and `tcp_ts` (int32) are added modulo
 *    2^32 (uint32 arithmetic, wrap-safe) to the frame sequence and timestamp
 *    value; `tcp_md5` adds the 20-byte decoy option (kind 19 len 18 + 16
 *    injected random bytes + NOP,NOP) to every frame of the stage (fake and
 *    real); `blob_asset`/`pattern_asset` reference PR-1 assets without copy.
 *
 * 10. Delay: each stage's `delay_ms` is the gap before every emission group
 *     after the very first emitted group of the whole plan; the first frame
 *     of each such group carries delay_ms, its continuation frames carry 0,
 *     and the first group of the whole plan always carries 0 (a delay never
 *     sleeps before any send and chunking a group is atomic).  Thus a fake
 *     stage with repeats=3 and delay=10 delays between sends of its repeats,
 *     and a following stage's first frame waits that stage's own delay_ms
 *     after the previous frame completed.  The send scheduler implements
 *     delay as an absolute monotonic deadline counted against the attempt
 *     deadline; no sleep or blocking call exists.
 *
 * 11. Frame wire format (d2_ipv4_tcp_frame): IPv4 header 20 bytes with no IP
 *     options, version/IHL 0x45, TOS 0, total length, IP ID 0, DF set
 *     (0x4000), fragment offset 0, TTL from inherited IP_TTL, protocol 6,
 *     valid IPv4 header checksum, inherited source/destination addresses;
 *     TCP header 20 bytes + options: inherited source/destination ports,
 *     seq, ack = repair RECV queue snapshot seq (rcv_nxt), data offset words,
 *     flags PSH|ACK (0x18), window D2_RAW_WINDOW=502, valid TCP checksum over
 *     the pseudo-header + TCP segment, urgent pointer 0; options in order:
 *     TS {NOP,NOP,kind 8,len 10, TSval = base + ts_delta mod 2^32, TSecr 0}
 *     only when timestamps are negotiated, then MD5 {kind 19,len 18, 16
 *     random bytes, NOP,NOP} only when the frame has D2_RAW_FRAME_FLAG_MD5.
 *     All multi-byte fields are written with explicit byte stores (network
 *     order); no struct casts, packed structs, VLAs or floating point are
 *     used.  Frame length = 40 + options + payload, payload <= 1120.
 *
 * 12. Route attributes (d2_raw_attrs_read, order): getsockname, getpeername
 *     (both must be AF_INET with non-zero ports; never substitute a family),
 *     SO_MARK (must be readable; value 0 = unset, otherwise inherited),
 *     SO_BINDTODEVICE (must be readable; empty = unbound), IP_TTL (must be
 *     readable and 1..255; never defaulted to 64), TCP_INFO (zeroed struct,
 *     full size passed, returned length checked; tcpi_options long-standing
 *     at offset 5 and tcpi_pmtu at offset 60; a short old-kernel result that
 *     covers options but not pmtu yields pmtu 0 -> default 1500; shorter than
 *     the options byte is an error), and TCP_TIMESTAMP (only when
 *     TCPI_OPT_TIMESTAMPS is set; must succeed with a 4-byte value).  Any
 *     unreadable/invalid attribute is a clean pre-commit refusal.
 *
 * 13. Fixation/repair (d2_repair_*): acquire a d2pool lease of `prefix_len`
 *     bytes (1..D2_FLIGHT_MAX; sent-buffer budget 512 KiB and 8 leases), read
 *     SO_SNDBUF; if effective value < prefix_len request ceil(prefix_len/2)
 *     (Linux doubles SO_SNDBUF) and verify the read-back is >= prefix_len;
 *     then enter TCP_REPAIR ON (commit boundary), select SEND queue and read
 *     TCP_QUEUE_SEQ (snd_nxt), select RECV queue and read TCP_QUEUE_SEQ
 *     (rcv_nxt).  Any failure before TCP_REPAIR ON attempts to restore
 *     SO_SNDBUF when changed; restoration is confirmed ONLY when the
 *     read-back effective value equals original_sndbuf (same rule as
 *     d2_repair_restore_sendbuf).  On confirmed restoration (or when SO_SNDBUF
 *     was never changed) the lease is released, queue_len is cleared, phase
 *     stays IDLE, and the structured error (ATTR/REPAIR_ON) is a clean
 *     refusal: TCP fd open and protocol state untouched.  If restoration
 *     cannot be confirmed (setsockopt/read-back failure or odd original value
 *     that cannot round-trip), the call returns the same structured error
 *     (ATTR/REPAIR_ON) but leaves the state in phase SNDBUF_UNCONFIRMED with
 *     committed=false, sndbuf_changed=true, sndbuf_restore_failed=true,
 *     lease_active=true and the TCP fd still open.  The caller MUST then
 *     either retry d2_repair_restore_sendbuf (confirmed retry moves to IDLE
 *     and releases the lease) or terminate the attempt by closing the TCP fd
 *     (d2_repair_abort/d2_raw_attempt_abort with the open tcp_fd, or owner
 *     handoff d2_repair_lease_take + close + d2_raw_lease_release).  After
 *     TCP_REPAIR ON succeeds any error immediately aborts: close attached raw
 *     socket, SO_LINGER {1,0}, close(TCP fd), release lease, phase ABORTED.
 *     d2_repair_queue selects SEND queue and performs ONE write of the whole
 *     prefix; a short/failed write aborts immediately (never tops up partial
 *     queue as normal data, never retries).  d2_repair_exit sets TCP_REPAIR to
 *     TCP_REPAIR_OFF_NO_WP (-1) only; failure aborts and TCP_REPAIR_OFF (0) is
 *     never attempted.  Raw socket is opened lazily before fixation and
 *     closed before relay/abort; it is never exposed to the stack or added to
 *     epoll.
 *
 * 14. Lease lifecycle: the lease is acquired before SO_SNDBUF/repair and
 *     remains active through fixation and relay until either the original
 *     SO_SNDBUF is confirmed restored (read-back effective value equals
 *     original_sndbuf) or the TCP fd is closed.  A restore that is not
 *     confirmed (in EXITED or pre-commit SNDBUF_UNCONFIRMED) keeps
 *     sndbuf_changed=true, sets sndbuf_restore_failed=true and leaves the
 *     lease active/accounted; it never frees the lease merely because the
 *     userspace plan is discarded.  In EXITED/APPLIED the repair-held token
 *     is transferred with d2_repair_lease_take() to the owning session, which
 *     releases it exactly once after closing the TCP fd with
 *     d2_raw_lease_release(); in SNDBUF_UNCONFIRMED the same handoff is
 *     allowed so the owner can close the fd and release.  d2_repair_abort
 *     never releases a held lease while the TCP fd remains open: in IDLE with
 *     a held lease/changed sndbuf it returns STATE without mutation; in
 *     SNDBUF_UNCONFIRMED it either closes tcp_fd (with attached raw fd) and
 *     then releases, or returns STATE if tcp_fd is negative and not already
 *     closed.  Double/foreign releases are rejected by the d2pool ledger
 *     without underflow.
 *
 * 15. Raw send scheduler (d2_raw_send_step): builds one frame per successful
 *     sendto(..., MSG_DONTWAIT) from the plan, up to D2_QUANTUM_FRAMES=16
 *     frames per call (returns MORE if frames remain).  EAGAIN/EWOULDBLOCK/
 *     ENOBUFS schedules a bounded exponential retry via absolute
 *     `retry_at_ms` (10,20,40,80,100,100.. ms capped at 100) without calling
 *     sendto again before it is due and without spinning; a successful send
 *     resets backoff.  EINTR retries the same sendto immediately up to 16
 *     times per frame attempt (the 17th consecutive EINTR fails LOCAL_ERROR;
 *     the retry budget resets when the next frame starts).  The
 *     caller-supplied absolute deadline_ms is checked
 *     before any send; expiry returns DEADLINE (no syscall after deadline).
 *     A short sendto return (0 <= n < frame length) is a local error and is
 *     never retried.  Other errno values are classified local vs transport
 *     (same transport list as d2engine).  MD5 option bytes are generated once
 *     per frame through the injected rng (stable across retries) and freshly
 *     for each next frame.  All terminal statuses are sticky; the raw fd is
 *     never added to epoll and no function in this module sleeps or blocks.
 *
 * S8 engine seam (wired in d2engine.c): for a raw-required IR, check
 * d2_raw_strategy_passthrough_ipv6(ir, flow_ipv6) first (true => clean
 * not_applicable passthrough before any attrs/socket work).  On IPv4 the
 * engine classifies the SELECTED profile itself instead of inferring from
 * d2_raw_plan_build's NOT_APPLICABLE status (audit: status alone is
 * ambiguous): selected flow-only profile => d2flight flow planner; selected
 * raw profile => raw path.  d2_raw_ir_check is run first for any raw-required
 * IR (NON_CONSUMING/UNSUPPORTED/INVAL => clean LOCAL_ERROR_CLEAN before attrs).
 * For a selected raw profile the engine reads attrs while the TCP socket is
 * pristine, builds the plan with attrs.pmtu and attrs.ts_ok (NOT_APPLICABLE or
 * NO_TS => clean not_applicable passthrough; UNSUPPORTED/TOO_LARGE/INVAL =>
 * clean local_error_clean), checks peer unread data with d2_raw_peer_check
 * (DATA/EOF => clean not_applicable; ERR => clean local_error_clean), grows
 * the flight buffer, then only at commit: opens the lazy raw socket (fd
 * quota), attaches it to repair, runs prepare (LIMIT/ATTR/REPAIR_ON with
 * phase IDLE/confirmed restore => close raw socket and clean local_error_clean;
 * SNDBUF_UNCONFIRMED or committed SNAPSHOT error => abort wrapper and
 * local_abort), queues the original prefix, exits via NO_WP, drives
 * d2_raw_send_step via due using d2_raw_sender_next_ms (raw fd not in epoll),
 * closes the raw socket before the suffix, writes suffix bytes normally,
 * restores SO_SNDBUF and moves any still-active lease token to the owner
 * (d2_attempt_take_raw_lease); committed errors call d2_raw_attempt_abort
 * (closes raw fd, abortive TCP close, lease release) and never send original
 * or suffix bytes again; engine maps DEADLINE/LOCAL to local_abort and
 * TRANSPORT to transport_failure.
 */

#define D2_RAW_PLAN_MAGIC 0x44325250u     /* "D2RP" */
#define D2_REPAIR_MAGIC 0x44325252u       /* "D2RR" */
#define D2_RAW_MAX_FRAME_DATA 1120u
#define D2_RAW_IPV4_HDR_LEN 20u
#define D2_RAW_TCP_HDR_LEN 20u
#define D2_RAW_TS_OPT_LEN 12u
#define D2_RAW_MD5_OPT_LEN 20u
#define D2_RAW_MAX_OPT_LEN (D2_RAW_TS_OPT_LEN + D2_RAW_MD5_OPT_LEN)
#define D2_RAW_MAX_HDR_LEN (D2_RAW_IPV4_HDR_LEN + D2_RAW_TCP_HDR_LEN + D2_RAW_MAX_OPT_LEN)
#define D2_RAW_FRAME_MAX (D2_RAW_MAX_HDR_LEN + D2_RAW_MAX_FRAME_DATA)
#define D2_RAW_DEFAULT_PMTU 1500u
#define D2_RAW_WINDOW 502u
#define D2_RAW_TCP_FLAGS 0x18u /* PSH|ACK */
#define D2_RAW_BIND_DEV_MAX 16u
#define D2_RAW_RETRY_MIN_MS 10u
#define D2_RAW_RETRY_MAX_MS 100u
#define D2_RAW_EINTR_RETRIES 16u

#define D2_RAW_PLAN_FLAG_NEEDS_TS 0x01u
#define D2_RAW_PLAN_FLAG_HAS_FAKE 0x02u
#define D2_RAW_PLAN_FLAG_HAS_MD5 0x04u
#define D2_RAW_PLAN_FLAG_HAS_DELAY 0x08u
#define D2_RAW_PLAN_FLAG_HAS_OVERLAP 0x10u
#define D2_RAW_PLAN_FLAG_HAS_REPEATS 0x20u

#define D2_RAW_FRAME_FLAG_FAKE 0x01u
#define D2_RAW_FRAME_FLAG_MD5 0x02u

/* ------------------------------------------------------------------------- */
/* Pure IPv4/TCP frame builder and checksum                                  */
/* ------------------------------------------------------------------------- */

/*
 * Explicit frame input.  Addresses are wire-order IPv4 bytes (a.b.c.d) and
 * ports are host-order numbers written big-endian.  payload == NULL with
 * payload_len > 0 encodes zero bytes (used for seqovl without pattern asset).
 * md5_bytes are used only when md5 != 0 (16 decoy bytes, injected by caller).
 */
typedef struct d2_raw_frame_in {
    uint8_t src[4];
    uint8_t dst[4];
    uint16_t sport;
    uint16_t dport;
    uint32_t seq;
    uint32_t ack;
    uint32_t tsval;
    uint8_t ttl;
    uint8_t ts_ok;
    uint8_t md5;
    uint8_t reserved;
    uint8_t md5_bytes[16];
    const uint8_t *payload;
    uint32_t payload_len;
} d2_raw_frame_in_t;

/*
 * Builds one IPv4+TCP frame into out[0..cap).  Returns total frame length, or
 * 0 on invalid input/small cap (ttl 0, payload_len > 1120, cap too small,
 * out NULL).  Writes every header/option/checksum byte explicitly.
 */
size_t d2_ipv4_tcp_frame(const d2_raw_frame_in_t *in, uint8_t *out, size_t cap);

/* Network-order IPv4 header checksum over len bytes (standard 16-bit fold). */
uint16_t d2_raw_ipv4_checksum(const uint8_t *hdr, size_t len);
/*
 * Network-order TCP checksum over pseudo-header {src,dst,0,6,tcp_len}+
 * tcp[0..len).  The IPv4 pseudo-header length field is 16-bit; len must be
 * <= 65535, otherwise 0 is returned without reading tcp.  Raw frames have
 * len <= 1192 so the guard is only an API safety boundary.
 */
uint16_t d2_raw_tcp_checksum(const uint8_t src[4], const uint8_t dst[4],
                             const uint8_t *tcp, size_t len);

/* ------------------------------------------------------------------------- */
/* Raw plan (built entirely before mutation; references input/assets)        */
/* ------------------------------------------------------------------------- */

enum d2_raw_plan_status {
    D2_RAW_PLAN_OK = 0,
    D2_RAW_PLAN_NOT_APPLICABLE = 1, /* flow-only IR / no matching profile / zero frames */
    D2_RAW_PLAN_UNSUPPORTED = 2,    /* raw with tlsrec/split or unsupported combo */
    D2_RAW_PLAN_TOO_LARGE = 3,      /* > D2_STEPS_MAX frames */
    D2_RAW_PLAN_INVAL = 4,          /* bad args / malformed input / pmtu */
    D2_RAW_PLAN_NON_CONSUMING = 5,  /* frames exist but no consuming stage */
    D2_RAW_PLAN_NO_TS = 6           /* tcp_ts requires negotiated timestamps */
};

enum d2_raw_frame_src {
    D2_RAW_SRC_INPUT = 1,
    D2_RAW_SRC_ASSET = 2,
    D2_RAW_SRC_ZERO = 3
};

typedef struct d2_raw_frame {
    uint32_t offset;   /* input offset, asset-data offset, or 0 (ZERO) */
    uint32_t seq_off;  /* uint32 added mod 2^32 to tuple->snd_nxt */
    uint16_t len;      /* payload bytes, 1..chunk_max */
    uint16_t delay_ms; /* gap before this frame (0 except first frame of a group) */
    int32_t ts_delta;  /* added mod 2^32 to tuple->tsval */
    uint8_t src;       /* enum d2_raw_frame_src */
    uint8_t flags;     /* D2_RAW_FRAME_FLAG_* */
    uint8_t asset;     /* asset index for ASSET source, else 0 */
    uint8_t reserved;
} d2_raw_frame_t;

typedef struct d2_raw_plan {
    uint32_t magic;        /* D2_RAW_PLAN_MAGIC */
    uint32_t frame_count;  /* 1..D2_STEPS_MAX */
    uint32_t consumed;     /* original flight prefix length = repair queue len */
    uint32_t stream_len;   /* coordinate length of replaced stream */
    uint32_t fake_count;
    uint32_t real_count;
    uint32_t payload_bit;  /* FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO or HTTP_REQ */
    uint32_t flags;        /* D2_RAW_PLAN_FLAG_* */
    uint32_t pmtu;         /* effective PMTU used (default 1500 when input was 0) */
    uint32_t profile_index;
    uint32_t meta_bytes;   /* header + frame_count * sizeof(frame) <= D2_PLAN_MAX */
    uint16_t chunk_max;    /* effective per-frame payload limit <= 1120 */
    uint16_t reserved;
    d2_raw_frame_t frames[D2_STEPS_MAX];
} d2_raw_plan_t;

_Static_assert(sizeof(d2_raw_plan_t) <= D2_PLAN_MAX, "raw plan must fit 16 KiB plan limit");

/* Effective per-frame payload chunk for a raw TCP_INFO pmtu (0 -> default 1500);
 * returns 0 when pmtu <= D2_RAW_MAX_HDR_LEN (invalid). */
uint16_t d2_raw_chunk_for_pmtu(uint32_t pmtu);

/*
 * Pure raw plan builder (no socket calls, no clock, no allocation, no payload
 * copy).  `input` holds the caller's flight bytes; `flight` is the PR-4
 * classified view; `dport` is the host-order destination port; `pmtu` is the
 * raw TCP_INFO tcpi_pmtu (0 => 1500); `ts_ok` says TCP timestamps were
 * negotiated.  On any non-OK status *plan is zeroed.  `input` may be NULL
 * only when input_len == 0 (which is INVAL).
 *
 * Profile policy: the matching profile is selected first with the PR-4 rule
 * (document order / network / port / payload mask).  If the selected profile
 * has only flow stages (tlsrec/split) the builder returns NOT_APPLICABLE
 * (clean; S8 may route it to d2flight) even when another profile makes the
 * whole IR raw-required.  A selected profile mixing flow and raw stages
 * returns UNSUPPORTED.  Raw-only profiles proceed to raw plan emission.
 */
enum d2_raw_plan_status d2_raw_plan_build(const firc_d2_ir_t *ir, const uint8_t *input,
                                          size_t input_len, uint16_t dport,
                                          const d2_flight_view_t *flight, uint32_t pmtu,
                                          bool ts_ok, d2_raw_plan_t *plan);

/*
 * Startup/pre-commit structural check of a decoded IR: returns OK when the IR
 * has no raw stages (flow-only profiles are accepted and left to the flow
 * engine) or a mixed IR has flow-only profiles plus raw profiles that are all
 * structurally supported and consuming; UNSUPPORTED for a raw profile mixed
 * with tlsrec/split in the same profile or malformed raw stage fields;
 * NON_CONSUMING for any raw profile that can never consume (e.g. fake-only);
 * INVAL for NULL / requirements derivation failure.
 */
enum d2_raw_plan_status d2_raw_ir_check(const firc_d2_ir_t *ir);

/*
 * Flow-family applicability helper for S8: true iff flow_ipv6 is true and the
 * WHOLE-IR requirements include raw bits (any raw profile makes the strategy
 * raw-required for capability probing), meaning the flow must take clean
 * not_applicable passthrough before any attrs/plan/socket mutation.  Flow-only
 * IRs and IPv4 flows return false.  For a mixed flow-only+raw IR on IPv4 the
 * S8 engine classifies the selected profile itself (d2_select_profile) and
 * routes flow-only profiles to the flow planner / raw profiles to d2raw; the
 * helper itself remains whole-IR requirement-based (IPv6 mixed IRs passthrough).
 */
bool d2_raw_strategy_passthrough_ipv6(const firc_d2_ir_t *ir, bool flow_ipv6);

const char *d2_raw_plan_status_name(enum d2_raw_plan_status s);

/*
 * Resolves frame payload bounds-checked: INPUT -> input + offset, ASSET ->
 * asset_data + asset.offset + offset, ZERO -> returns NULL (caller encodes
 * zero bytes).  Returns NULL on invalid arguments/indices and sets *len_out=0;
 * on success sets *len_out = frame->len.
 */
const uint8_t *d2_raw_plan_payload(const d2_raw_plan_t *plan, uint32_t frame_idx,
                                   const uint8_t *input, size_t input_len,
                                   const firc_d2_ir_t *ir, size_t *len_out);

/*
 * Repair-session tuple for frame construction.  src/dst are wire-order IPv4
 * bytes; sport/dport host-order ports; snd_nxt/rcv_nxt are the repair queue
 * snapshots taken before queueing the original prefix; tsval is the base
 * TCP_TIMESTAMP value and ts_ok says timestamps were negotiated; ttl is the
 * inherited IP_TTL (1..255).
 */
typedef struct d2_raw_tuple {
    uint8_t src[4];
    uint8_t dst[4];
    uint16_t sport;
    uint16_t dport;
    uint32_t snd_nxt;
    uint32_t rcv_nxt;
    uint32_t tsval;
    uint8_t ts_ok;
    uint8_t ttl;
} d2_raw_tuple_t;

/*
 * Builds plan frame `frame_idx` for `tuple`: seq = snd_nxt + seq_off (mod
 * 2^32), ack = rcv_nxt, tsval = tuple->tsval + ts_delta (mod 2^32; rejected
 * when ts_delta != 0 and !tuple->ts_ok), TTL = tuple->ttl, TS option iff
 * tuple->ts_ok, MD5 option iff frame->flags & MD5 using md5_bytes (16 bytes,
 * required then).  Returns frame length or 0 on invalid input/bounds/cap.
 */
size_t d2_raw_plan_frame(const d2_raw_plan_t *plan, uint32_t frame_idx,
                         const d2_raw_tuple_t *tuple, const uint8_t *input,
                         size_t input_len, const firc_d2_ir_t *ir,
                         const uint8_t *md5_bytes, uint8_t *out, size_t cap);

/* ------------------------------------------------------------------------- */
/* Route attribute inheritance and raw socket (injectable syscall ops)       */
/* ------------------------------------------------------------------------- */

/*
 * Injectable raw syscall table.  Production d2_raw_ops_sys is Linux syscalls
 * (socket/close/setsockopt/getsockopt/getsockname/getpeername/sendto/recv/
 * write) and an ENOSYS stub table on non-Linux hosts.  sendto is called by
 * the scheduler with MSG_DONTWAIT and the peer IPv4 sockaddr_in derived from
 * tuple->dst/dport (required by Linux raw sockets); recv only with
 * MSG_PEEK|MSG_DONTWAIT.
 */
typedef struct d2_raw_ops {
    int (*socket)(int domain, int type, int protocol);
    int (*close)(int fd);
    int (*setsockopt)(int fd, int level, int optname, const void *optval, socklen_t optlen);
    int (*getsockopt)(int fd, int level, int optname, void *optval, socklen_t *optlen);
    int (*getsockname)(int fd, struct sockaddr *addr, socklen_t *len);
    int (*getpeername)(int fd, struct sockaddr *addr, socklen_t *len);
    ssize_t (*sendto)(int fd, const void *buf, size_t len, int flags,
                      const struct sockaddr *addr, socklen_t addrlen);
    ssize_t (*recv)(int fd, void *buf, size_t len, int flags);
    ssize_t (*write)(int fd, const void *buf, size_t len);
} d2_raw_ops_t;

extern const d2_raw_ops_t d2_raw_ops_sys;

/*
 * Route attributes inherited from the live TCP socket before repair.
 * `src`/`dst` are wire-order IPv4 bytes; ports are host-order.
 */
typedef struct d2_raw_attrs {
    uint8_t src[4];
    uint8_t dst[4];
    uint16_t sport;
    uint16_t dport;
    uint8_t ttl;          /* IP_TTL, 1..255 */
    uint8_t ts_ok;        /* TCPI_OPT_TIMESTAMPS negotiated */
    uint8_t tcpi_options; /* raw TCP_INFO options byte (diagnostic) */
    bool has_mark;
    uint32_t mark;        /* SO_MARK value; 0 when unset/not inherited */
    bool has_bind_dev;
    char bind_dev[D2_RAW_BIND_DEV_MAX]; /* NUL-terminated when has_bind_dev */
    uint32_t tsval;       /* TCP_TIMESTAMP base; 0 when !ts_ok */
    uint32_t pmtu;        /* raw tcpi_pmtu; 0 means unknown/default 1500 */
} d2_raw_attrs_t;

enum d2_raw_attr_status {
    D2_RAW_ATTR_OK = 0,
    D2_RAW_ATTR_ERR_INVAL = 1,
    D2_RAW_ATTR_ERR_IO = 2,
    D2_RAW_ATTR_ERR_FAMILY = 3,
    D2_RAW_ATTR_ERR_ADDR = 4,
    D2_RAW_ATTR_ERR_MARK = 5,
    D2_RAW_ATTR_ERR_BINDDEV = 6,
    D2_RAW_ATTR_ERR_TTL = 7,
    D2_RAW_ATTR_ERR_TCP_INFO = 8,
    D2_RAW_ATTR_ERR_TS = 9
};

/*
 * Reads and validates all inherited attributes from tcp_fd (read-only; no
 * socket mutation).  *out is zeroed first; on failure *out is zeroed.  Exact
 * getsockopt/getsockname/getpeername order is frozen in the header comment
 * (getsockname, getpeername, SO_MARK, SO_BINDTODEVICE, IP_TTL, TCP_INFO,
 * TCP_TIMESTAMP conditional).  Never substitutes family/mark/device/TTL.
 */
enum d2_raw_attr_status d2_raw_attrs_read(const d2_raw_ops_t *ops, int tcp_fd,
                                          d2_raw_attrs_t *out, char *why, size_t why_cap);
const char *d2_raw_attr_status_name(enum d2_raw_attr_status s);

/* Builds a frame-construction tuple from inherited attrs + repair seq snapshots. */
void d2_raw_tuple_from_attrs(const d2_raw_attrs_t *attrs, uint32_t snd_nxt,
                             uint32_t rcv_nxt, d2_raw_tuple_t *out);

/*
 * Nonblocking pre-commit peer check using recv(MSG_PEEK|MSG_DONTWAIT): returns
 * NONE when no unread bytes are pending (EAGAIN/EWOULDBLOCK), DATA when >0
 * bytes arrived, EOF when the peer already closed, ERR for other errors
 * (errno in *err_out when non-NULL), INVAL for bad arguments.
 */
enum d2_raw_peer_status {
    D2_RAW_PEER_NONE = 0,
    D2_RAW_PEER_DATA = 1,
    D2_RAW_PEER_EOF = 2,
    D2_RAW_PEER_ERR = 3,
    D2_RAW_PEER_INVAL = 4
};
enum d2_raw_peer_status d2_raw_peer_check(const d2_raw_ops_t *ops, int tcp_fd, int *err_out);
const char *d2_raw_peer_status_name(enum d2_raw_peer_status s);

/*
 * Lazy raw socket owning one fd quota token (D2_RAW_FDS=8 process cap).
 * No API exposes the raw fd to dialer_ops/epoll; it lives only in this handle
 * for sendto/close inside the raw attempt.
 */
typedef struct d2_raw_sock {
    int fd;                    /* -1 when not open */
    d2_lease_ledger_t *ledger; /* ledger that owns the fd token */
    d2_raw_fd_token_t token;
    bool token_active;
} d2_raw_sock_t;

enum d2_raw_sock_status {
    D2_RAW_SOCK_OK = 0,
    D2_RAW_SOCK_ERR_INVAL = 1,
    D2_RAW_SOCK_ERR_LIMIT = 2,   /* 8-fd ledger quota exhausted; no socket() */
    D2_RAW_SOCK_ERR_SOCKET = 3,
    D2_RAW_SOCK_ERR_HDRINCL = 4,
    D2_RAW_SOCK_ERR_MARK = 5,
    D2_RAW_SOCK_ERR_BINDDEV = 6
};

/*
 * Opens the raw socket lazily: acquires an fd quota token, creates
 * AF_INET/SOCK_RAW|SOCK_NONBLOCK|SOCK_CLOEXEC/IPPROTO_TCP, sets IP_HDRINCL=1,
 * applies SO_MARK (when attrs->has_mark) and SO_BINDTODEVICE (when
 * attrs->has_bind_dev).  Any failure closes the fd, releases the token and
 * leaves out closed.  Call only at committed-ready before fixation when the
 * plan is valid; the attrs must come from d2_raw_attrs_read on the TCP socket.
 */
enum d2_raw_sock_status d2_raw_sock_open(const d2_raw_ops_t *ops,
                                         const d2_raw_attrs_t *attrs,
                                         d2_lease_ledger_t *ledger, d2_raw_sock_t *out,
                                         char *why, size_t why_cap);
const char *d2_raw_sock_status_name(enum d2_raw_sock_status s);
/* Closes the raw fd and releases the fd token exactly once; returns 1 when
 * something was closed/released, 0 if already closed, -1 on invalid args. */
int d2_raw_sock_close(const d2_raw_ops_t *ops, d2_raw_sock_t *sock);
bool d2_raw_sock_is_open(const d2_raw_sock_t *sock);

/* ------------------------------------------------------------------------- */
/* TCP_REPAIR fixation, queue, abort and raw lease lifecycle                 */
/* ------------------------------------------------------------------------- */

enum d2_repair_phase {
    D2_REPAIR_IDLE = 0,      /* untouched; no lease held */
    D2_REPAIR_IN_REPAIR = 1, /* TCP_REPAIR ON; committed; before prefix queue */
    D2_REPAIR_QUEUED = 2,    /* whole prefix written to repair send queue */
    D2_REPAIR_EXITED = 3,    /* exited with NO_WP; raw frames may be sent */
    D2_REPAIR_ABORTED = 4,   /* abortively closed; terminal */
    D2_REPAIR_SNDBUF_UNCONFIRMED = 5 /* pre-commit: restore unconfirmed, TCP
                                        fd open, lease still held; retry
                                        restore or close fd + release */
};

enum d2_repair_status {
    D2_REPAIR_OK = 0,
    D2_REPAIR_ERR_INVAL = 1,
    D2_REPAIR_ERR_STATE = 2,
    D2_REPAIR_ERR_LIMIT = 3,     /* clean: lease budget exhausted; no socket mutation */
    D2_REPAIR_ERR_ATTR = 4,      /* clean when phase IDLE (sndbuf read/increase/verify
                                    failed and restore confirmed/no change); if restore is
                                    unconfirmed phase is SNDBUF_UNCONFIRMED (not clean:
                                    fd open, lease still held until retry/abort) */
    D2_REPAIR_ERR_REPAIR_ON = 5, /* clean when phase IDLE (TCP_REPAIR ON failed; sndbuf
                                    restored, lease released); SNDBUF_UNCONFIRMED if the
                                    pre-commit restore could not be confirmed (same
                                    unsafe/no-clean-rollback rule as ERR_ATTR) */
    D2_REPAIR_ERR_SNAPSHOT = 6,  /* committed: queue select/seq snapshot failed; aborted */
    D2_REPAIR_ERR_QUEUE = 7,     /* committed: queue select/write short/failed; aborted */
    D2_REPAIR_ERR_NO_WP = 8      /* committed: NO_WP exit failed; aborted; no OFF fallback */
};

typedef struct d2_repair {
    uint32_t magic;
    d2_lease_ledger_t *ledger;
    d2_raw_sock_t *raw; /* optional attached raw socket closed on committed abort */
    enum d2_repair_phase phase;
    int original_sndbuf;        /* effective SO_SNDBUF read before any change */
    size_t queue_len;           /* prefix_len == lease bytes */
    uint32_t snd_nxt;           /* SEND TCP_QUEUE_SEQ snapshot before queueing */
    uint32_t rcv_nxt;           /* RECV TCP_QUEUE_SEQ snapshot before queueing */
    d2_raw_lease_t lease;
    bool sndbuf_changed;        /* D2 increased SO_SNDBUF and owns the lease */
    bool lease_active;          /* repair state still owns the token */
    bool committed;             /* TCP_REPAIR ON succeeded at least once */
    bool in_repair;             /* TCP_REPAIR currently ON */
    bool no_wp_exited;          /* exited via TCP_REPAIR_OFF_NO_WP */
    bool tcp_closed;            /* this state already abortively closed tcp_fd */
    bool sndbuf_restore_failed; /* last SO_SNDBUF restore attempt was unconfirmed */
} d2_repair_t;

void d2_repair_init(d2_repair_t *r, d2_lease_ledger_t *ledger);
/*
 * Optionally attaches the attempt's raw socket to the repair state so that
 * every committed abort performed inside d2_repair_prepare/queue/exit or
 * d2_repair_abort closes the raw fd (releasing its fd token) before the
 * abortive TCP close + lease release.  Clean pre-commit failures never close
 * the attached raw socket.  d2_raw_attempt_abort remains idempotent and safe
 * with or without attachment.
 */
void d2_repair_attach_raw(d2_repair_t *r, d2_raw_sock_t *raw);
bool d2_repair_committed(const d2_repair_t *r);
/* True when an SO_SNDBUF change exists and the last restore attempt was not
 * confirmed (sndbuf_changed && sndbuf_restore_failed); lease stays held. */
bool d2_repair_sndbuf_unconfirmed(const d2_repair_t *r);
enum d2_repair_phase d2_repair_phase(const d2_repair_t *r);
const char *d2_repair_phase_name(enum d2_repair_phase p);
const char *d2_repair_status_name(enum d2_repair_status s);

/*
 * Pre-commit preparation + fixation entry:
 *   lease(prefix_len) [clean LIMIT] -> SO_SNDBUF read/increase/verify [ATTR]
 *   -> TCP_REPAIR ON [REPAIR_ON] -> SEND queue seq snapshot [committed
 *   SNAPSHOT, aborted] -> RECV queue seq snapshot [committed SNAPSHOT,
 *   aborted].
 * Pre-commit failures (ATTR/REPAIR_ON) are clean IDLE with lease released
 * ONLY when SO_SNDBUF restoration is confirmed by read-back equality with
 * original_sndbuf (or no change was made).  If restoration is unconfirmed,
 * the same structured error is returned with phase SNDBUF_UNCONFIRMED,
 * committed=false, sndbuf_changed=true, sndbuf_restore_failed=true,
 * lease_active=true and tcp_fd open: caller must retry
 * d2_repair_restore_sendbuf or close the fd and release via abort/owner
 * handoff.  On committed SNAPSHOT failure the helper closes attached raw fd,
 * SO_LINGER {1,0} + close(tcp_fd), releases lease, phase ABORTED,
 * tcp_closed=true before returning.
 */
enum d2_repair_status d2_repair_prepare(const d2_raw_ops_t *ops, d2_repair_t *r, int tcp_fd,
                                        size_t prefix_len, char *why, size_t why_cap);

/*
 * Requires phase IN_REPAIR and prefix_len == r->queue_len.  Selects SEND
 * repair queue and performs exactly one write of the full original prefix; a
 * failed/short write aborts immediately (SO_LINGER {1,0} + close(tcp_fd),
 * lease released, phase ABORTED) and returns ERR_QUEUE.  Never retries or
 * tops up partial queue as normal data.
 */
enum d2_repair_status d2_repair_queue(const d2_raw_ops_t *ops, d2_repair_t *r, int tcp_fd,
                                      const uint8_t *prefix, size_t prefix_len, char *why,
                                      size_t why_cap);

/*
 * Requires phase QUEUED.  Exits repair ONLY with TCP_REPAIR_OFF_NO_WP (-1).
 * Failure aborts (SO_LINGER {1,0} + close(tcp_fd), lease released, phase
 * ABORTED) and returns ERR_NO_WP; ordinary TCP_REPAIR_OFF is never attempted.
 */
enum d2_repair_status d2_repair_exit(const d2_raw_ops_t *ops, d2_repair_t *r, int tcp_fd,
                                     char *why, size_t why_cap);

/*
 * Aborts a committed fixation: closes an attached raw socket (if any),
 * SO_LINGER {1,0}, close(tcp_fd), releases the lease if still held, phase
 * ABORTED.  Idempotent: a second call (or a state already aborted by
 * prepare/queue/exit) does not close/release twice.  In SNDBUF_UNCONFIRMED it
 * closes attached raw fd + tcp_fd abortively and then releases the lease
 * (phase ABORTED, sndbuf flags cleared); if tcp_fd < 0 and not already closed
 * it returns STATE without releasing or mutating anything.  In IDLE it is a
 * no-op returning OK when no lease/sndbuf change is held; an inconsistent
 * IDLE with held lease/sndbuf change returns STATE without releasing.  In
 * committed phases a negative tcp_fd with tcp_closed=false also returns STATE
 * without releasing the lease (caller must close fd and use owner release).
 */
enum d2_repair_status d2_repair_abort(const d2_raw_ops_t *ops, d2_repair_t *r, int tcp_fd);

/*
 * Attempt-level abort wrapper for S8: closes the raw socket (if open, fd
 * token released) and, when repair is committed/exited/queued/in-repair OR
 * in pre-commit SNDBUF_UNCONFIRMED (restore unconfirmed, lease held), performs
 * the abortive TCP close + lease release via d2_repair_abort.  Safe and
 * idempotent after helper-detected committed errors; in IDLE it closes only
 * the raw socket and never closes the TCP fd.
 */
void d2_raw_attempt_abort(const d2_raw_ops_t *ops, d2_repair_t *repair,
                          d2_raw_sock_t *raw, int tcp_fd);

/*
 * Attempts to restore the original SO_SNDBUF after phase EXITED or
 * SNDBUF_UNCONFIRMED (pre-commit retry).  If sndbuf_changed is false,
 * *confirmed = true (original unchanged).  Otherwise sets SO_SNDBUF back to
 * the request that yields the original effective value and confirms ONLY with
 * a getsockopt read-back equal to original_sndbuf.  When confirmed: clears
 * sndbuf_changed/sndbuf_restore_failed, moves SNDBUF_UNCONFIRMED -> IDLE
 * (EXITED stays EXITED), clears queue_len when returning to IDLE, and releases
 * the repair-held lease exactly once.  When
 * not confirmed: sndbuf_changed stays true, sndbuf_restore_failed is set, the
 * lease remains active/accounted, phase is unchanged, and *confirmed=false;
 * TCP fd is not closed.  Returns OK or INVAL/STATE (no mutation on error).
 */
enum d2_repair_status d2_repair_restore_sendbuf(const d2_raw_ops_t *ops, d2_repair_t *r,
                                                int tcp_fd, bool *confirmed, char *why,
                                                size_t why_cap);

/*
 * Moves the repair-held lease token to the owner; r loses it.  Allowed only in
 * EXITED (after APPLIED handoff to relay owner) or SNDBUF_UNCONFIRMED (owner
 * takes the attached lease, closes the TCP fd and releases via
 * d2_raw_lease_release).  Returns false and zeroes token_out in other phases.
 */
bool d2_repair_lease_take(d2_repair_t *r, d2_raw_lease_t *token_out);
/*
 * Releases the repair-held lease exactly once.  Internal abort/restore paths
 * call this only after confirmed restore or after closing the TCP fd.  An S8
 * caller using it directly MUST have closed tcp_fd first (confirmation cannot
 * be observed here); otherwise use d2_repair_lease_take + close +
 * d2_raw_lease_release or d2_repair_abort/d2_raw_attempt_abort with the open
 * tcp_fd.  Returns false when no lease is held.
 */
bool d2_repair_lease_release(d2_repair_t *r);
/*
 * Owner-side lease release after TCP fd close (or after confirmed restore):
 * frees the token exactly once.  Double/foreign release returns false without
 * changing ledger totals (d2pool ledger reject counter increments).
 */
bool d2_raw_lease_release(d2_lease_ledger_t *ledger, d2_raw_lease_t *token);

/* ------------------------------------------------------------------------- */
/* Raw send scheduler (nonblocking, due/deadline driven, no epoll)           */
/* ------------------------------------------------------------------------- */

typedef int (*d2_raw_rng_fn)(void *ud, uint8_t *out, size_t len); /* 0 on success */

enum d2_raw_send_status {
    D2_RAW_SEND_OK = 0,              /* all plan frames sent */
    D2_RAW_SEND_MORE = 1,            /* quantum exhausted; frames remain, ready now */
    D2_RAW_SEND_WAIT = 2,            /* delayed/backoff; retry at not_before/retry_at */
    D2_RAW_SEND_DEADLINE = 3,        /* attempt deadline expired before completion */
    D2_RAW_SEND_LOCAL_ERROR = 4,     /* local syscall/rng/short-send error */
    D2_RAW_SEND_TRANSPORT_ERROR = 5, /* network reset/timeout/route transport error */
    D2_RAW_SEND_INVAL = 6            /* bad arguments/plan/tuple/buffer/cap/rng */
};

typedef struct d2_raw_sender {
    uint32_t frame_idx;      /* frames fully sent so far */
    uint32_t frame_total;    /* plan frame_count observed by the last step (0 before first) */
    uint32_t frames_sent;
    uint32_t retries;        /* EAGAIN/ENOBUFS scheduled retries */
    uint32_t eagain_count;
    uint32_t enobufs_count;
    uint32_t eintr_count;
    uint32_t send_calls;     /* sendto invocations (including EINTR/EAGAIN) */
    uint32_t md5_calls;      /* rng invocations */
    uint32_t md5_frame;      /* frame index whose md5 bytes are cached, or UINT32_MAX */
    int last_errno;          /* errno of last LOCAL/TRANSPORT error, else 0 */
    int terminal_status;     /* sticky D2_RAW_SEND_* terminal status, 0 if active */
    uint64_t deadline_ms;    /* absolute attempt deadline */
    uint64_t not_before_ms;  /* absolute ready time for current frame (delay) */
    uint64_t retry_at_ms;    /* absolute backoff retry time for current frame */
    uint32_t backoff_ms;     /* current capped backoff, 0 when not backing off */
    d2_raw_rng_fn rng;
    void *rng_ud;
    uint8_t md5[16];         /* cached option bytes for md5_frame */
} d2_raw_sender_t;

/* Initializes sender at absolute now_ms for absolute deadline_ms. */
void d2_raw_sender_init(d2_raw_sender_t *s, uint64_t now_ms, uint64_t deadline_ms,
                        d2_raw_rng_fn rng, void *rng_ud);

/*
 * Sends at most D2_QUANTUM_FRAMES (16) frames from plan->frames[frame_idx].
 * frame_buf/frame_cap is caller scratch (>= D2_RAW_FRAME_MAX, e.g. 1192 bytes
 * in a pool/static object; never a large stack frame).  Returns OK when all
 * frames are sent, MORE if the quantum was exhausted with frames left, WAIT
 * when delayed/backing off (retry_at_ms / not_before_ms), DEADLINE when the
 * deadline passed before completion, LOCAL_ERROR / TRANSPORT_ERROR on failure
 * (sticky), INVAL on bad arguments/state.  Never sleeps, never blocks, never
 * calls sendto before retry_at_ms/not_before_ms or at/after deadline.
 */
enum d2_raw_send_status d2_raw_send_step(d2_raw_sender_t *s, const d2_raw_ops_t *ops,
                                         int raw_fd, const d2_raw_plan_t *plan,
                                         const d2_raw_tuple_t *tuple, const uint8_t *input,
                                         size_t input_len, const firc_d2_ir_t *ir,
                                         uint64_t now_ms, uint8_t *frame_buf,
                                         size_t frame_cap);

/*
 * Computes next timer hint for owner due():
 *   *next_ms == 0  : ready now (call d2_raw_send_step again; raw fd not in epoll)
 *   *next_ms > 0   : earliest delay/backoff/deadline wake in that many ms
 *   *next_ms == -2 : terminal (OK or failed/deadline); nothing will wait
 * Returns 0 on success, D2_ERR_INVAL for bad arguments.
 */
int d2_raw_sender_next_ms(const d2_raw_sender_t *s, uint64_t now_ms, int *next_ms);
const char *d2_raw_send_status_name(enum d2_raw_send_status s);

#endif /* TUNVLESS_DESYNC2_D2RAW_H */
