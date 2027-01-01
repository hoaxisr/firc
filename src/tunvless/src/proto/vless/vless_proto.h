/* VLESS: the request header and the response. The format is described in vless_proto.c. */
#ifndef STEER_VLESS_PROTO_H
#define STEER_VLESS_PROTO_H
#include <stdint.h>
#include <stddef.h>

#define VLESS_EAGAIN (-1)   /* not enough data yet, read more */
#define VLESS_EPROTO (-2)   /* not a VLESS response: most likely Reality did not accept us */

enum vless_cmd { VLESS_CMD_TCP = 1, VLESS_CMD_UDP = 2, VLESS_CMD_MUX = 3 };
enum { VLESS_ADDR_IPV4 = 1, VLESS_ADDR_DOMAIN = 2, VLESS_ADDR_IPV6 = 3 };

enum {
    VLESS_UUID_HEX     =  1,
    VLESS_UUID_DERIVED =  2,
    VLESS_UUID_EMPTY   = -1,
    VLESS_UUID_GAP     = -2,
    VLESS_UUID_TOOLONG = -3,
    VLESS_UUID_NOTHEX  = -4,
    VLESS_UUID_ROUTE   = -5
};

int vless_uuid_form(const char *s);
int vless_uuid_parse(const char *s, unsigned char out[16]);

/* ip: 4 or 16 bytes (ip_len), used when host is empty.
 * flow: the flow name (xtls-rprx-vision), or NULL or "" for plain VLESS. */
size_t vless_build_request(const unsigned char uuid[16], enum vless_cmd cmd,
                           const char *host, const unsigned char *ip, int ip_len,
                           uint16_t port, const char *flow,
                           unsigned char *out, size_t cap);

int vless_parse_response(const unsigned char *buf, size_t n, size_t *skip);

#endif
