#ifndef TUNVLESS_DESYNC2_D2FLIGHT_H
#define TUNVLESS_DESYNC2_D2FLIGHT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "firc/strategy_ir.h"
#include "desync2/d2.h"

/*
 * Pure first-flight collection, classification and immutable flow-plan
 * construction (PR-4/5 S3).  This module performs no socket calls, no
 * waiting, no timers and no heap allocation; the clock is passed in by the
 * owner.  Plan steps reference offsets in the caller's input buffer and tiny
 * literal TLS record headers only; payload bytes are never copied.
 *
 * G10 frozen semantics (PR-4 flow-only; documented assumptions):
 *
 * 1. Collection window is D2_COLLECT_TIMEOUT_MS (250 ms) from the first
 *    accepted byte; reaching it without a complete TLS ClientHello / HTTP
 *    header returns NOT_APPLICABLE (clean passthrough).
 * 2. A TLS first flight starts with TLS handshake records (content type 0x16,
 *    version major 0x03, non-zero length).  Handshake payload bytes are
 *    reassembled across records; the first handshake byte must be 0x01 and the
 *    3-byte handshake length must be <= D2_FLIGHT_MAX - 4.  Completion occurs
 *    at the end of the TLS record that contains the last ClientHello byte;
 *    the consumed flight covers that whole record (record_end).  Trailing
 *    payload bytes in the completing record after the ClientHello message are
 *    part of the consumed TLS flight: tlsrec preserves them after the handshake
 *    bytes in the last rewritten record (bytes-preserving framing change).
 *    Only accepted bytes after record_end are suffix bytes sent unchanged
 *    after the flight, never transformed.
 * 3. TLS anchors follow the proven D0/D1 ClientHello walk (dsyhello.c):
 *      raw_extlen  = raw stream offset of the 2-byte extensions-length field;
 *      raw_host    = raw offset of the first SNI host_name byte;
 *      raw_host_end= raw offset one past the last host_name byte;
 *      raw_sniext  = raw offset of the server_name_list length (first byte of
 *                    the SNI extension data, after its 4-byte extension header);
 *      raw_mid     = raw offset of the 'midsld' byte using the exact D1
 *                    formula (dsyhello.c: label between the last two dots,
 *                    ps + plen/2 + (plen == 1)); unresolved without a dot.
 *    "host" is normalized to SNI by PR-1; this module consumes FIRC_D2_POS_SNI.
 *    hs_* anchors are the same fields in reassembled handshake-payload
 *    coordinates (excluding 5-byte TLS record headers).
 * 4. Positions:
 *      - split over the original stream resolves numeric offsets
 *        (positive absolute, negative relative to coordinate end) and TLS raw
 *        anchors in the raw TLS byte stream (including record headers), which
 *        matches D1/dsy_cuts semantics; HTTP has no anchors (anchors skipped).
 *      - tlsrec resolves cuts in reassembled ClientHello handshake coordinates
 *        (hs_len bytes, excluding TLS record headers; negative positions are
 *        relative to hs_len, and the completing record's payload tail bytes
 *        after hs_len stay in the last new record, included in payload_len).
 *        Cuts rewrite the TLS record framing:
 *        each new record has content type 0x16 and the major/minor version
 *        bytes of the original first TLS record, with a 2-byte big-endian
 *        payload length; record payloads are the handshake bytes between cuts,
 *        additionally capped at 16384 bytes per record.  Concatenated new
 *        record payloads equal the original reassembled handshake bytes.
 *      - a split stage after tlsrec resolves its positions in the rewritten
 *        raw stream coordinate (new record headers included).  TLS anchors are
 *        recomputed against the new record layout (mapped through the rewritten
 *        record table), never reusing stale pre-rewrite raw offsets.
 *    Cut rules for every operation: anchored tokens whose anchor is unresolved
 *    are skipped; 0, coordinate end and out-of-range cuts are dropped; cuts are
 *    sorted ascending and deduplicated; integer arithmetic is overflow-checked.
 *    A position set yielding zero effective cuts has no effect: not_applicable
 *    for a split-only profile; a zero-cut tlsrec stage is a no-op rewrite, so
 *    in [tlsrec, split] the split stage alone applies to the original raw
 *    flight (raw TLS anchors, split-only flags, consumed=rewritten_len=
 *    flight_len, split delay/parts), while a tlsrec-only profile returns
 *    not_applicable and zero cuts in both stages yields not_applicable.  When
 *    tlsrec has cuts, a zero-cut split after it adds no stage/flag/delay and
 *    tlsrec still applies.
 * 5. HTTP: plausible method prefixes are the case-sensitive list GET, POST,
 *    HEAD, PUT, DELETE, OPTIONS, PATCH, CONNECT, TRACE followed by a single
 *    space; collection waits for "\r\n\r\n" in the header bytes.  Unknown or
 *    non-matching streams return NOT_APPLICABLE immediately after the
 *    distinguishing byte and are never held.  UNKNOWN payload matching exists
 *    in d2_select_profile only for explicitly classified unknown flows and is
 *    not produced by this collector.
 * 6. Profile selection is the first profile in document order whose network
 *    is TCP, whose port ranges contain dport (port_range_count == 0 matches all
 *    ports), and whose payload mask contains FIRC_D2_PAYLOAD_ALL or the flow's
 *    payload bit.
 * 7. Delay: split stage delay_ms is the gap between consecutive parts of that
 *    stage; it is attached to the first step of every part after the first and
 *    implemented by the engine as an absolute deadline (no sleep).  tlsrec
 *    has no delay.  Bytes beyond the classified flight (suffix) are not part
 *    of the plan steps; the engine writes them unchanged after the plan.
 * 8. Flow planner boundary (PR-4 + PR-5 S8 mixed profiles): the matching
 *    profile is selected first (rule 6).  If no profile matches or the payload
 *    is not TLS/HTTP => D2_PLAN_NOT_APPLICABLE.  If the selected profile has
 *    only flow-supported stages ({split}, {tlsrec}, {tlsrec, split}) it is
 *    planned even when another profile in the same IR requires raw (the
 *    whole-IR raw capability requirement was checked at boot and S8 routes
 *    raw profiles to the raw engine).  A selected profile with raw stages
 *    (pure raw, or same-profile flow+raw such as tlsrec+multisplit) or any
 *    stage combination outside {split}, {tlsrec}, {tlsrec, split} is rejected
 *    before commit with D2_PLAN_UNSUPPORTED; steps/metadata beyond
 *    D2_STEPS_MAX / D2_PLAN_MAX are rejected with D2_PLAN_TOO_LARGE.  All are
 *    clean pre-commit results.
 */

#define D2_FLOW_PLAN_MAGIC 0x4432504Cu /* "D2PL" */
#define D2_TLS_RECORD_MAX_PAYLOAD 16384u

enum d2_flight_status {
    D2_FLIGHT_NEED_MORE = 0,
    D2_FLIGHT_COMPLETE_TLS = 1,
    D2_FLIGHT_COMPLETE_HTTP = 2,
    D2_FLIGHT_NOT_APPLICABLE = 3,
    D2_FLIGHT_NO_ROOM = 4
};

typedef struct d2_tls_info {
    bool has_host;
    bool has_mid;
    uint32_t record_end; /* raw bytes through the record completing ClientHello */
    uint32_t hs_len;     /* ClientHello handshake message bytes (4 + 24-bit len) */
    uint32_t payload_len;/* reassembled payload bytes of records through record_end */
    uint32_t raw_extlen;
    uint32_t raw_host;
    uint32_t raw_host_end;
    uint32_t raw_sniext;
    uint32_t raw_mid;
    uint32_t hs_extlen;
    uint32_t hs_host;
    uint32_t hs_host_end;
    uint32_t hs_sniext;
    uint32_t hs_mid;
} d2_tls_info_t;

typedef struct d2_anchors {
    bool has_host;
    bool has_mid;
    uint32_t extlen;
    uint32_t host;
    uint32_t host_end;
    uint32_t sniext;
    uint32_t mid;
} d2_anchors_t;

typedef struct d2_flight_collector {
    uint8_t *buf;
    size_t cap;
    size_t len;
    uint8_t status;      /* enum d2_flight_status (MORE/complete/not_applicable) */
    uint8_t mode;        /* 0 detect, 1 TLS, 2 HTTP */
    uint8_t payload;     /* 0 none, 1 TLS, 2 HTTP */
    uint8_t tls_hs_hdr_got;
    uint8_t tls_hs_hdr[4];
    size_t consumed;
    uint64_t first_ms;
    bool have_first;
    size_t detect_pos;
    uint16_t cand_mask;
    size_t http_start;
    size_t http_scan;
    size_t tls_rec_off;
    uint32_t tls_hs_got;
    uint32_t tls_hs_need;
    d2_tls_info_t tls;
    bool tls_ok;
} d2_flight_collector_t;

typedef struct d2_flight_view {
    uint32_t payload_bit; /* FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO / HTTP_REQ */
    size_t data_len;      /* total bytes present in the collected buffer */
    size_t flight_len;    /* classified prefix length (consumed) */
    d2_tls_info_t tls;    /* valid when payload_bit == TLS */
} d2_flight_view_t;

typedef struct d2_step {
    uint32_t offset;      /* input buffer offset for payload bytes */
    uint32_t len;         /* input payload bytes emitted by this step */
    uint16_t delay_ms;    /* absolute-delay gap before this step */
    uint8_t literal_len;  /* 0..D2_STEP_LITERAL_MAX prefix literal bytes */
    uint8_t literal[D2_STEP_LITERAL_MAX];
} d2_step_t;

typedef struct d2_flow_plan {
    uint32_t magic;
    uint32_t step_count;
    uint32_t consumed;      /* flight prefix transformed; suffix starts here */
    uint32_t rewritten_len; /* output length of the transformed flight */
    uint32_t payload_bit;
    uint32_t flags;
    d2_step_t steps[D2_STEPS_MAX];
} d2_flow_plan_t;

#define D2_PLAN_FLAG_TLSREC 0x01u
#define D2_PLAN_FLAG_SPLIT 0x02u

enum d2_plan_status {
    D2_PLAN_OK = 0,
    D2_PLAN_NOT_APPLICABLE = 1,
    D2_PLAN_UNSUPPORTED = 2,
    D2_PLAN_TOO_LARGE = 3,
    D2_PLAN_INVAL = 4
};

/* Collector.  cap must be 1..D2_FLIGHT_MAX; feed copies accepted bytes. */
bool d2_flight_init(d2_flight_collector_t *c, uint8_t *buf, size_t cap);
bool d2_flight_rebind(d2_flight_collector_t *c, uint8_t *buf, size_t cap);
enum d2_flight_status d2_flight_feed(d2_flight_collector_t *c, const uint8_t *data,
                                     size_t n, uint64_t now_ms);
enum d2_flight_status d2_flight_check_timeout(d2_flight_collector_t *c, uint64_t now_ms);
const char *d2_flight_status_name(enum d2_flight_status s);
bool d2_flight_view(const d2_flight_collector_t *c, d2_flight_view_t *out);

/* Standalone pure parsers (0 = need more, 1 = complete, -1 = malformed). */
int d2_tls_parse_hello(const uint8_t *buf, size_t len, d2_tls_info_t *out);
int d2_http_probe(const uint8_t *buf, size_t len, size_t *header_len);

bool d2_tls_anchors_raw(const d2_tls_info_t *tls, d2_anchors_t *out);
bool d2_tls_anchors_hs(const d2_tls_info_t *tls, d2_anchors_t *out);
bool d2_pos_resolve_token(uint8_t base, int32_t value, const d2_anchors_t *anchors,
                          size_t coord_len, size_t *out);

/* Profile selection and immutable flow-only plan construction. */
const firc_d2_profile_t *d2_select_profile(const firc_d2_ir_t *ir, uint16_t dport,
                                           uint32_t payload_bit);
enum d2_plan_status d2_plan_build_flow(const firc_d2_ir_t *ir, const uint8_t *input,
                                       size_t input_len, uint16_t dport,
                                       const d2_flight_view_t *flight,
                                       d2_flow_plan_t *plan);
const char *d2_plan_status_name(enum d2_plan_status s);

#endif /* TUNVLESS_DESYNC2_D2FLIGHT_H */
