#ifndef FIRC_FETCHVIA_H
#define FIRC_FETCHVIA_H

#include <stdbool.h>

#define FIRC_FETCH_VIA_CAP 22
#define FIRC_TUNNEL_ID_CAP 16

typedef enum { FIRC_VIA_WAN, FIRC_VIA_GROUP, FIRC_VIA_TUNNEL, FIRC_VIA_IFACE } firc_via_kind_t;

bool firc_fetch_via_parse(const char *s, firc_via_kind_t *kind);
bool firc_tunnel_id_reserved(const char *id);
bool firc_tunnel_id_ok(const char *s);
bool firc_route_ref_ok(const char *s);
const char *firc_fetch_via_iface(const char *s);

#endif
