#ifndef FIRC_TUNPROTO_H
#define FIRC_TUNPROTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "firc/log.h"
#include "firc/strategy.h"

#define FIRC_TUN_LINE_MAX 1024
#define FIRC_DSY_KEY_MAX 253
#define FIRC_DSY_ID_MAX 45
#define FIRC_DSY_VIA_NONE 0
#define FIRC_DSY_VIA_DESYNC 1
#define FIRC_DSY_VIA_FALLBACK 2
#define FIRC_TUN_SVC_URL_MAX 256
#define FIRC_TUN_SVC_MAX 16
/* X-04 row identity: D1 keeps its numeric legacy slot, D2 never has one. */
#define FIRC_DSY_ENGINE_D1 1
#define FIRC_DSY_ENGINE_D2 2
#define FIRC_DSY_STRATEGY_ID_MAX FIRC_STRATEGY_ID_LEN
#define FIRC_DSY_STRATEGY_NAME_MAX FIRC_STRATEGY_NAME_MAX
/* Bounded policy/clear status text carried by policy/policy_op events. */
#define FIRC_POLICY_TEXT_MAX 240u

typedef struct {
    char buf[FIRC_TUN_LINE_MAX];
    size_t len;
    bool dropping;
} firc_tun_lines_t;

typedef void (*firc_tun_line_fn)(const char *line, size_t len, void *ud);

/* Splits a byte stream into lines; returns how many oversize lines were dropped in this call. */
size_t firc_tun_lines_feed(firc_tun_lines_t *l, const char *data, size_t n, firc_tun_line_fn fn, void *ud);

/* Level of a tunvless stderr line from its leading tunvless[<level>] tag, INFO without one;
   *skip is where the text after the tag starts, 0 when there is none. */
firc_log_level_t firc_tun_err_level(const char *line, size_t len, size_t *skip);

typedef enum {
    FIRC_TEV_READY,
    FIRC_TEV_ACTIVE,
    FIRC_TEV_NODE_DOWN,
    FIRC_TEV_NODE_UP,
    FIRC_TEV_NO_NODE,
    FIRC_TEV_NODES,
    FIRC_TEV_PINS_FULL,
    FIRC_TEV_MAP,
    FIRC_TEV_CLOSE,
    FIRC_TEV_MISS,
    FIRC_TEV_BYTES,
    FIRC_TEV_INBOUND,
    FIRC_TEV_IBYTES,
    FIRC_TEV_INBOUNDS,
    FIRC_TEV_DSY,
    FIRC_TEV_CHECK,
    FIRC_TEV_REFUSED,
    FIRC_TEV_SVC,
    FIRC_TEV_BAD,
    FIRC_TEV_D2_PREPARED,
    FIRC_TEV_BAD_CONFIG,
    FIRC_TEV_POLICY,
    FIRC_TEV_POLICY_OP
} firc_tev_kind_t;

/* index and active_index are tunvless's node numbers, -1 when absent; pos and active_pos are the
   positions in the list last given for the tunnel, filled by tunsup, -1 when unknown. For a map ack,
   tunsup fills expect with the line count sent and sets drift when count differs from it. */
typedef struct {
    firc_tev_kind_t kind;
    char dev[16];
    char node[128];
    char why[160];
    int retry_s;
    int count;
    int lines;
    int refused;
    int next;
    int line;
    int index;
    int pos;
    char active[8][128];
    int active_index[8];
    int active_pos[8];
    bool active_v6[8];
    size_t n_active;
    uint16_t tcp_port;
    uint16_t ib_port;
    char istate[16];
    uint32_t rx, tx;
    uint8_t fake[4];
    int expect;
    bool drift;
    bool check_ok;
    int hs_ms;
    int ttfb_ms;
    char code[24];
    char arg[64];
    bool dsy_reset;
    bool dsy_quic;
    bool dsy_closed;
    int dsy_id;
    bool dsy_has_keys;
    uint8_t dsy_engine; /* FIRC_DSY_ENGINE_D1 for legacy rows without engine */
    bool dsy_has_legacy_slot;
    int dsy_legacy_slot;
    char dsy_strategy_id[FIRC_DSY_STRATEGY_ID_MAX + 1];
    char dsy_strategy_name[FIRC_DSY_STRATEGY_NAME_MAX + 1];
    uint32_t dsy_keys;
    uint8_t dsy_via;
    bool dsy_learning;
    int64_t retry_at;
    uint32_t wins, losses;
    int64_t at;
    char key[FIRC_DSY_KEY_MAX + 1];
    char svc_url[FIRC_TUN_SVC_URL_MAX + 1];
    bool svc_ok;
    /* Structured startup refusal from a Desync2 child:
       {"type":"bad_config","kind":"doc_limit"|"set_limit"|"admission"|"busy"|"other","why":"..."} */
    char bad_kind[16];
    /* {"type":"policy","state":"active"|"error"|"manual","path":"...","durableGen":N,"lastSaveError":"..."} */
    char policy_state[8];
    char policy_error[FIRC_POLICY_TEXT_MAX + 1];
    bool policy_has_error;
    bool policy_has_durable_gen;
    uint64_t policy_durable_gen;
    /* {"type":"policy_op","op":"clear","seq":N,"ok":true|false,"error":"...","errorKind":"..."} */
    char policy_op[8];
    uint64_t policy_op_seq;
    bool policy_op_ok;
    char policy_op_error[FIRC_POLICY_TEXT_MAX + 1];
    char policy_op_error_kind[20]; /* io_failed | durability_unknown | other | "" */
} firc_tev_t;

/* Parses one line; kind is FIRC_TEV_BAD when it is malformed. Never reads past len. */
void firc_tun_event_parse(const char *line, size_t len, firc_tev_t *out);

bool firc_tun_code_ok(const char *s);

#endif
