#include "firc/subnet.h"

#include <stdlib.h>
#include <string.h>

#include "firc/match.h"
#include "firc/runsort.h"

uint8_t firc_subnet_family(const char *type)
{
    if (type == NULL) { return 0; }
    return strcmp(type, FIRC_RULE_SUBNET) == 0 ? 4 : strcmp(type, FIRC_RULE_SUBNET6) == 0 ? 6 : 0;
}

void firc_subnets_room_for(firc_subnets_room_t *room, uint8_t family, const char *ports)
{
    room->n4 += family == 4;
    room->n6 += family == 6;
    if (family != 0 && ports != NULL && ports[0] != '\0') { room->text += strlen(ports) + 1; }
}

firc_err_t firc_subnets_reserve(firc_subnets_t *s, const firc_subnets_room_t *room)
{
    memset(s, 0, sizeof(*s));
    s->v4 = room->n4 > 0 ? malloc(room->n4 * sizeof(*s->v4)) : NULL;
    s->v6 = room->n6 > 0 ? malloc(room->n6 * sizeof(*s->v6)) : NULL;
    s->text = room->text > 0 ? malloc(room->text) : NULL;
    if ((room->n4 > 0 && s->v4 == NULL) || (room->n6 > 0 && s->v6 == NULL) || (room->text > 0 && s->text == NULL)) {
        firc_subnets_free(s);
        return FIRC_ERR_NOMEM;
    }
    return FIRC_OK;
}

void firc_subnets_add(firc_subnets_t *s, uint8_t family, const char *text, const char *proto, const char *ports)
{
    char buf[FIRC_PORTS_STR_MAX];
    uint8_t p = 0;
    if (!firc_rule_parse_proto(proto, &p) || !firc_rule_parse_ports(ports, buf, sizeof(buf)) ||
        (p == 0 && buf[0] != '\0')) {
        return;
    }
    const char **slot = NULL;
    if (family == 4) {
        firc_ipv4_subnet_t *e = &s->v4[s->n4];
        if (!firc_rule_parse_subnet4(text, e)) { return; }
        e->proto = p;
        slot = &e->ports;
        s->n4++;
    } else {
        firc_ipv6_subnet_t *e = &s->v6[s->n6];
        if (!firc_rule_parse_subnet6(text, e)) { return; }
        e->proto = p;
        slot = &e->ports;
        s->n6++;
    }
    if (buf[0] == '\0') { return; }
    size_t len = strlen(buf) + 1;
    *slot = memcpy(s->text + s->text_len, buf, len);
    s->text_len += len;
}

void firc_subnets_append(firc_subnets_t *s, const firc_subnets_t *from)
{
    if (from->n4 > 0) { memcpy(&s->v4[s->n4], from->v4, from->n4 * sizeof(*s->v4)); }
    if (from->n6 > 0) { memcpy(&s->v6[s->n6], from->v6, from->n6 * sizeof(*s->v6)); }
    if (from->text_len > 0) {
        char *at = memcpy(s->text + s->text_len, from->text, from->text_len);
        for (size_t i = s->n4; i < s->n4 + from->n4; i++) {
            if (s->v4[i].ports != NULL) { s->v4[i].ports = at + (s->v4[i].ports - from->text); }
        }
        for (size_t i = s->n6; i < s->n6 + from->n6; i++) {
            if (s->v6[i].ports != NULL) { s->v6[i].ports = at + (s->v6[i].ports - from->text); }
        }
        s->text_len += from->text_len;
    }
    s->n4 += from->n4;
    s->n6 += from->n6;
}

static int spec_cmp(uint8_t proto_a, const char *a, uint8_t proto_b, const char *b)
{
    if (proto_a != proto_b) { return proto_a < proto_b ? -1 : 1; }
    return a == b ? 0 : strcmp(firc_ports_text(a), firc_ports_text(b));
}

static int cmp4(const void *pa, const void *pb)
{
    const firc_ipv4_subnet_t *a = pa, *b = pb;
    if (a->cidr != b->cidr) { return a->cidr < b->cidr ? -1 : 1; }
    int c = memcmp(a->addr, b->addr, sizeof(a->addr));
    return c != 0 ? c : spec_cmp(a->proto, a->ports, b->proto, b->ports);
}

static int cmp6(const void *pa, const void *pb)
{
    const firc_ipv6_subnet_t *a = pa, *b = pb;
    if (a->cidr != b->cidr) { return a->cidr < b->cidr ? -1 : 1; }
    int c = memcmp(a->addr, b->addr, sizeof(a->addr));
    return c != 0 ? c : spec_cmp(a->proto, a->ports, b->proto, b->ports);
}

void firc_subnets_sort(firc_subnets_t *s)
{
    firc_runsort(s->v4, s->n4, sizeof(*s->v4), cmp4);
    firc_runsort(s->v6, s->n6, sizeof(*s->v6), cmp6);
    size_t k = 0;
    for (size_t i = 0; i < s->n4; i++) {
        if (k == 0 || cmp4(&s->v4[k - 1], &s->v4[i]) != 0) { s->v4[k++] = s->v4[i]; }
    }
    s->n4 = k;
    k = 0;
    for (size_t i = 0; i < s->n6; i++) {
        if (k == 0 || cmp6(&s->v6[k - 1], &s->v6[i]) != 0) { s->v6[k++] = s->v6[i]; }
    }
    s->n6 = k;
}

bool firc_subnets_equal(const firc_subnets_t *a, const firc_subnets_t *b)
{
    if (a->n4 != b->n4 || a->n6 != b->n6) { return false; }
    for (size_t i = 0; i < a->n4; i++) {
        if (cmp4(&a->v4[i], &b->v4[i]) != 0) { return false; }
    }
    for (size_t i = 0; i < a->n6; i++) {
        if (cmp6(&a->v6[i], &b->v6[i]) != 0) { return false; }
    }
    return true;
}

void firc_subnets_free(firc_subnets_t *s)
{
    free(s->v4);
    free(s->v6);
    free(s->text);
    memset(s, 0, sizeof(*s));
}
