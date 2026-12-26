#ifndef STEER_DSYSTAGE_H
#define STEER_DSYSTAGE_H
#include <stddef.h>
#include <stdint.h>

#define DSY_STAGES 8
#define DSY_REPEATS_MAX 260
#define DSY_HEX_MAX 47
#define DSY_BLOB_NAME 100
#define DSY_NOTES_MAX 8
#define DSY_NOTES_LOST 64
#define DSY_DEFS 512
#define DSY_DEFS_FULL (-3)
#define DSY_STAGE_DEFS 4

enum dsy_proto { DSY_TCP = 0, DSY_QUIC = 1 };

enum dsy_kind {
    DSY_FAKE = 1,
    DSY_MULTISPLIT,
    DSY_MULTIDISORDER,
    DSY_HOSTFAKESPLIT,
    DSY_FAKEDSPLIT,
    DSY_FAKEDDISORDER,
    DSY_TCPSEG,
    DSY_DROP,
    DSY_SEND,
    DSY_UDPLEN,
    DSY_SYNDATA,
    DSY_WSSIZE,
    DSY_OOB,
    DSY_PKTMOD,
};

enum dsy_ip_id { DSY_ID_SEQ, DSY_ID_CONN, DSY_ID_NONE, DSY_ID_RND, DSY_ID_ZERO };

enum { DSY_FIN = 1, DSY_SYN = 2, DSY_RST = 4, DSY_PSH = 8, DSY_ACK = 16, DSY_URG = 32, DSY_ECE = 64, DSY_CWR = 128 };

struct dsy_odd {
    int32_t ack;
    int16_t delta;
    uint8_t badsum, set, unset, ttl, min, max;
};

struct dsy_range {
    char from, to;
    uint8_t below;
    uint32_t first, last;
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
    uint16_t share, pattern_share, fill_share;
    uint8_t mods, pattern_mods, fill_mods;
    uint8_t tcp_md5, ts_up, nodrop, nofake, ip_id;
    uint8_t frag_disorder;
    uint16_t frag, min, max, skip;
    int16_t grow;
    uint16_t wsize;
    uint8_t scale, scaled, oob, warm;
    char urp[32];
    struct dsy_range out;
};

struct dsy_profile {
    int number;
    uint8_t family;
    uint8_t proto;
    uint8_t nstages;
    struct dsy_stage stage[DSY_STAGES];
};

struct dsy_def {
    char name[DSY_BLOB_NAME];
    char blob[DSY_BLOB_NAME];
    char sni[64];
    size_t src, base;
    uint16_t share;
    uint8_t mods, live, unread, used;
};

struct dsy_defs {
    struct dsy_def *v;
    size_t n, src;
};

struct dsy_note {
    const char *code;
    char arg[72];
};

struct dsy_notes {
    struct dsy_note v[DSY_NOTES_MAX];
    uint8_t rank[DSY_NOTES_MAX];
    size_t n, lost;
    uint32_t left_out[DSY_NOTES_LOST];
};

struct dsy_say {
    int stage;
    char *why, *code, *arg;
    size_t why_cap, code_cap, arg_cap;
    struct dsy_notes *notes;
};

struct dsy_code {
    const char *name;
};

struct dsy_note_code {
    const char *name;
    uint8_t rank;
};

#define DSY_NOTE_EVERY_NAME ((struct dsy_note_code){"every_name", 1})
#define DSY_NOTE_ANY_PORT ((struct dsy_note_code){"any_port", 1})
#define DSY_NOTE_AUTO ((struct dsy_note_code){"auto", 1})
#define DSY_NOTE_SPLIT_NUMBERS ((struct dsy_note_code){"split_numbers", 1})
#define DSY_NOTE_OTHER_PACKETS ((struct dsy_note_code){"other_packets", 1})
#define DSY_NOTE_NEVER_RUNS ((struct dsy_note_code){"never_runs", 1})
#define DSY_NOTE_FIRST_ONLY ((struct dsy_note_code){"first_only", 1})
#define DSY_NOTE_SKIP_PAYLOAD ((struct dsy_note_code){"skip_payload", 1})
#define DSY_NOTE_SKIP_RANGE ((struct dsy_note_code){"skip_range", 1})
#define DSY_NOTE_SKIP_BLOB ((struct dsy_note_code){"skip_blob", 1})
#define DSY_NOTE_ZERO_BLOB ((struct dsy_note_code){"zero_blob", 1})
#define DSY_NOTE_INIT_IGNORED ((struct dsy_note_code){"init_ignored", 1})
#define DSY_NOTE_ONE_MARKER ((struct dsy_note_code){"one_marker", 2})
#define DSY_NOTE_NO_EFFECT ((struct dsy_note_code){"no_effect", 2})
#define DSY_NOTE_IGNORED ((struct dsy_note_code){"ignored", 2})
#define DSY_NOTE_REST_IGNORED ((struct dsy_note_code){"rest_ignored", 2})
#define DSY_NOTE_SECTION_SKIPPED ((struct dsy_note_code){"section_skipped", 2})
#define DSY_NOTE_SYN ((struct dsy_note_code){"syn", 0})
#define DSY_NOTE_BADSUM ((struct dsy_note_code){"badsum", 0})
#define DSY_NOTE_TTL ((struct dsy_note_code){"ttl", 0})
#define DSY_NOTE_FULL_TTL ((struct dsy_note_code){"full_ttl", 1})
#define DSY_NOTE_MORE ((struct dsy_note_code){"more", 2})

#define DSY_NO_INCOMING ((struct dsy_code){"incoming"})
#define DSY_NO_HANDSHAKE ((struct dsy_code){"handshake"})
#define DSY_NO_FUNCTION ((struct dsy_code){"function"})
#define DSY_NO_ARGUMENT ((struct dsy_code){"argument"})
#define DSY_NO_FILE ((struct dsy_code){"file"})
#define DSY_NO_IO ((struct dsy_code){"io"})
#define DSY_NO_NFQWS1 ((struct dsy_code){"nfqws1"})
#define DSY_NO_BREAKS ((struct dsy_code){"breaks"})
#define DSY_NO_TLS ((struct dsy_code){"no_tls"})
#define DSY_NO_HTTP ((struct dsy_code){"http"})
#define DSY_NO_QUIC ((struct dsy_code){"no_quic"})
#define DSY_NO_GAP ((struct dsy_code){"gap"})
#define DSY_NO_NUMBER ((struct dsy_code){"number"})
#define DSY_NO_STAGES ((struct dsy_code){"stages"})
#define DSY_NO_HEX ((struct dsy_code){"hex_long"})
#define DSY_NO_VALUE ((struct dsy_code){"value"})
#define DSY_NO_TEXT ((struct dsy_code){"text_long"})
#define DSY_NO_SAME ((struct dsy_code){"same"})
#define DSY_NO_SEVERAL ((struct dsy_code){"several"})
#define DSY_NO_NAME ((struct dsy_code){"name"})
#define DSY_NO_ROOM ((struct dsy_code){"room"})
#define DSY_NO_QUIC_ROOM ((struct dsy_code){"quic_room"})
#define DSY_NO_OTHER ((struct dsy_code){"other"})

int dsy_refuse(struct dsy_code code, const struct dsy_say *to, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
const struct dsy_say *dsy_about(const struct dsy_say *to, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
void dsy_note(const struct dsy_say *to, struct dsy_note_code code, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
void dsy_notes_tell(const struct dsy_notes *notes, struct dsy_note out[DSY_NOTES_MAX]);
int dsy_list_has(const char *list, const char *name, size_t n);
int dsy_define_blob(struct dsy_defs *d, const char *value, const struct dsy_say *to);
int dsy_define_lua(struct dsy_defs *d, const char *code, int live, const struct dsy_say *to);
int dsy_payload_is_hello(enum dsy_proto proto, const char *list, int *own);
int dsy_stage_arg(const char *call, const char *key, const char **v, size_t *n);
int dsy_stage_takes_answers(const char *call);
size_t dsy_def_find(const struct dsy_defs *d, const char *name, size_t n);
int dsy_stage_uses(const struct dsy_defs *d, const char *call, size_t at[DSY_STAGE_DEFS]);
void dsy_defs_close(struct dsy_defs *d);
int dsy_parse_stage(struct dsy_defs *d, enum dsy_proto proto, const char *call, struct dsy_stage *s, const struct dsy_say *to);
int dsy_call_proto(const char *call);
size_t dsy_stage_canon(const struct dsy_stage *s, char *out, size_t cap);
size_t dsy_profile_canon(const struct dsy_profile *p, char *out, size_t cap);
uint64_t dsy_profile_ident(const struct dsy_profile *p);

#endif
