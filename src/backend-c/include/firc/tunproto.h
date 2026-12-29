#ifndef FIRC_TUNPROTO_H
#define FIRC_TUNPROTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dsyuser.h"
#include "firc/fakeip_addr.h"
#include "firc/log.h"

#define FIRC_TUN_LINE_MAX 1024
#define FIRC_TUN_READS 4
#define FIRC_DSY_KEY_MAX 253
#define FIRC_DSY_STRATEGY_MAX 37
#define FIRC_DSY_VIA_NONE 0
#define FIRC_DSY_VIA_DESYNC 1
#define FIRC_DSY_VIA_FALLBACK 2
#define FIRC_DSY_OWN_MAX DSY_USER_MAX
#define FIRC_DSY_OWN_NAMES 32
#define FIRC_TUN_SVC_URL_MAX 256
#define FIRC_TUN_SVC_MAX 16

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
    FIRC_TEV_DSYROW,
    FIRC_TEV_DSYEND,
    FIRC_TEV_DSYOWN,
    FIRC_TEV_CHECK,
    FIRC_TEV_REFUSED,
    FIRC_TEV_SVC,
    FIRC_TEV_PINS,
    FIRC_TEV_PINLOST,
    FIRC_TEV_BW,
    FIRC_TEV_BW_NODE,
    FIRC_TEV_FLOWEND,
    FIRC_TEV_BAD
} firc_tev_kind_t;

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
    uint16_t tcp_port6;
    uint16_t ib_port;
    char istate[16];
    uint32_t rx, tx;
    firc_ip_t fake;
    int expect;
    bool drift;
    bool check_ok;
    bool check_hand;
    int hs_ms;
    int ttfb_ms;
    char code[24];
    char arg[64];
    uint32_t req;
    bool dsy_reset;
    bool dsy_gone;
    bool dsy_quic;
    bool dsy_closed;
    char dsy_strategy[FIRC_DSY_STRATEGY_MAX + 1];
    uint32_t dsy_keys;
    uint8_t dsy_via;
    bool dsy_learning;
    int64_t retry_at;
    uint32_t wins, losses;
    int64_t at, seen;
    char key[FIRC_DSY_KEY_MAX + 1];
    uint32_t own_tried, own_won;
    size_t n_own_names;
    char own_names[FIRC_TUN_LINE_MAX];
    char svc_url[FIRC_TUN_SVC_URL_MAX + 1];
    bool svc_ok;
    char pin_id[FIRC_DSY_STRATEGY_MAX + 1];
    bool pin_quic;
    bool bw_running;
    char bw_mode[16];
    double bw_mbps;
    uint64_t bw_bytes;
    bool bw_admitted;
    uint32_t bw_age_s;
    uint64_t bw_spent;
} firc_tev_t;

void firc_tun_event_parse(const char *line, size_t len, firc_tev_t *out);

typedef struct {
    bool udp, fallback;
    firc_ip_t src, dst;
    uint16_t sport, dport;
    int index, pos;
    char strategy[FIRC_DSY_STRATEGY_MAX + 1];
} firc_tun_flow_t;

bool firc_tun_flow_parse(const char *line, size_t len, uint32_t *req, firc_tun_flow_t *out);

bool firc_tun_code_ok(const char *s);
#define FIRC_DSY_QUIC_N 25

bool firc_dsy_key_ok(const char *key);
bool firc_dsy_strategy_ok(const char *id, bool quic);
bool firc_dsy_user_name_ok(const char *name);

#endif
