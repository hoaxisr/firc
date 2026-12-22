#ifndef STEER_DSYSTAGE_H
#define STEER_DSYSTAGE_H
#include <stddef.h>
#include <stdint.h>

#define DSY_STAGES 8
#define DSY_REPEATS_MAX 260
#define DSY_HEX_MAX 47
#define DSY_BLOB_NAME 100
#define DSY_NOTES 256

enum dsy_kind {
    DSY_FAKE = 1,
    DSY_MULTISPLIT,
    DSY_MULTIDISORDER,
    DSY_HOSTFAKESPLIT,
    DSY_FAKEDSPLIT,
    DSY_FAKEDDISORDER,
    DSY_TCPSEG,
    DSY_DROP,
};

enum dsy_ip_id { DSY_ID_SEQ, DSY_ID_CONN, DSY_ID_NONE, DSY_ID_RND, DSY_ID_ZERO };

enum { DSY_FIN = 1, DSY_SYN = 2, DSY_RST = 4, DSY_PSH = 8, DSY_ACK = 16, DSY_URG = 32, DSY_ECE = 64, DSY_CWR = 128 };

struct dsy_odd {
    int32_t ack;
    uint8_t badsum, set, unset, ttl;
};

struct dsy_stage {
    enum dsy_kind kind;
    char blob[DSY_BLOB_NAME];
    char sni[64];
    char pos[96];
    char host[64];
    char seqovl[32];
    char pattern[DSY_BLOB_NAME];
    char pattern_sni[64];
    char fill[DSY_BLOB_NAME];
    char fill_sni[64];
    char midhost[32];
    char disorder_after[32];
    int32_t tcp_seq, tcp_ts;
    struct dsy_odd odd;
    uint16_t repeats;
    uint8_t mods, pattern_mods, fill_mods;
    uint8_t share, pattern_share, fill_share;
    uint8_t tcp_md5, ts_up, nodrop, nofake, ip_id;
};

struct dsy_profile {
    int number;
    uint8_t family;
    uint8_t nstages;
    struct dsy_stage stage[DSY_STAGES];
};

struct dsy_def {
    char name[DSY_BLOB_NAME];
    char blob[DSY_BLOB_NAME];
    char sni[64];
    uint8_t mods, live, share;
};

struct dsy_defs {
    struct dsy_def *v;
    size_t n;
};

struct dsy_notes {
    char line[2][DSY_NOTES];
    size_t len[2];
    size_t lost[2];
};

struct dsy_say {
    int stage;
    char *why, *need;
    size_t why_cap, need_cap;
    struct dsy_notes *notes;
};

int dsy_refuse(const struct dsy_say *to, const char *fmt, ...);
void dsy_note(const struct dsy_say *to, int minor, const char *fmt, ...);
void dsy_notes_join(const struct dsy_notes *notes, char *out, size_t cap);
int dsy_list_has(const char *list, const char *name, size_t n);
int dsy_define_blob(struct dsy_defs *d, const char *value, const struct dsy_say *to);
int dsy_define_lua(struct dsy_defs *d, const char *code, int live, const struct dsy_say *to);
int dsy_payload_is_hello(const char *list, int *own);
int dsy_parse_stage(struct dsy_defs *d, const char *call, struct dsy_stage *s, const struct dsy_say *to);
size_t dsy_stage_canon(const struct dsy_stage *s, char *out, size_t cap);
size_t dsy_profile_canon(const struct dsy_profile *p, char *out, size_t cap);
uint64_t dsy_profile_ident(const struct dsy_profile *p);

#endif
