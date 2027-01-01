#ifndef STEER_H2_H
#define STEER_H2_H
#include <stdint.h>
#include <stddef.h>

#define H2_EIO      (-50)
#define H2_EPROTO   (-51)
#define H2_ESTATUS  (-52)
#define H2_ERESET   (-53)
#define H2_ETOOBIG  (-54)
#define H2_EWINDOW  (-55)
#define H2_EFULL    (-60)
#define H2_EFLOW    (-61)
#define H2_EGRPCST  (-67)

#define H2_MIN_READ_CAP (16384 + 16)

struct h2_field { const char *name; const char *value; };

enum h2_browser { H2B_NONE, H2B_CHROMIUM, H2B_FIREFOX };

enum h2_look { H2L_CHROME, H2L_EDGE, H2L_FIREFOX, H2L_SAFARI, H2L_CURL, H2L_GOLANG, H2L_NONE };

struct h2_req {
    const char *authority, *path, *content_type;
    const char *method;
    const struct h2_field *fields;
    size_t fields_n;
    int end_stream, look;
    int64_t body_len;
    uint8_t packet, plain, no_encoding;
};

const char *h2_strerror(int rc);
void h2_note_end(int rc, int status);
int h2_last_status(void);

#endif
