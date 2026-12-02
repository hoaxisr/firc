#ifndef STEER_TTLINK_H
#define STEER_TTLINK_H
#include "vless.h"

#define TT_BAD "TrustTunnel link: "
#define TT_H3 "TrustTunnel over HTTP/3 is not supported"
#define TT_SUB "TrustTunnel subscription links are not supported"
#define TT_SNI_IP "TrustTunnel needs a host name or custom SNI"
#define TT_PIPE "TrustTunnel: host name with | and a custom SNI"
#define TT_NAME "TrustTunnel: host name with a comma or blanks"
#define TT_LONG "TrustTunnel: host name or SNI longer than 127 bytes"
#define TT_NOADDR "TrustTunnel: no usable address"
#define TT_MASK "TrustTunnel: client_random mask is empty"
#define TT_NUL "TrustTunnel: NUL byte in a string"
#define TT_CERT "TrustTunnel: certificate chain too long"
#define TT_FULL "too many distinct keys"
#define TT_CRLONG "TrustTunnel: client_random prefix longer than 32 bytes"
#define TT_CERT_MAX 16
#define TT_CERT_BYTES 16384

int tt_link_parse(const char *url, struct vless_node *n);
char *tt_link_build(const struct vless_node *n);

#endif
