#include "firc/fetchvia.h"

#include <string.h>
#include <strings.h>

#include "firc/ifacename.h"

bool firc_tunnel_id_ok(const char *s)
{
    if (s[0] == '\0') {
        return false;
    }
    for (; *s != '\0'; s++) {
        unsigned char ch = (unsigned char)*s;
        bool ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
                  ch == '_' || ch == '-';
        if (!ok) {
            return false;
        }
    }
    return true;
}

bool firc_tunnel_id_reserved(const char *id)
{
    return strcasecmp(id, "wan") == 0 || strcasecmp(id, "group") == 0;
}

const char *firc_fetch_via_iface(const char *s)
{
    return strncmp(s, "iface:", 6) == 0 ? s + 6 : NULL;
}

bool firc_route_ref_ok(const char *s)
{
    return s[0] == '\0' || (firc_tunnel_id_ok(s) && strlen(s) < FIRC_TUNNEL_ID_CAP) ||
           (firc_fetch_via_iface(s) != NULL && firc_is_interface_name(firc_fetch_via_iface(s)));
}

bool firc_fetch_via_parse(const char *s, firc_via_kind_t *kind)
{
    if (strcmp(s, "wan") == 0) {
        *kind = FIRC_VIA_WAN;
    } else if (strcmp(s, "group") == 0) {
        *kind = FIRC_VIA_GROUP;
    } else if (s[0] == '\0' || strcasecmp(s, "wan") == 0 || strcasecmp(s, "group") == 0 || !firc_route_ref_ok(s)) {
        return false;
    } else {
        *kind = firc_fetch_via_iface(s) != NULL ? FIRC_VIA_IFACE : FIRC_VIA_TUNNEL;
    }
    return true;
}
