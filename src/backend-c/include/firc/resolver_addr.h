#ifndef FIRC_RESOLVER_ADDR_H
#define FIRC_RESOLVER_ADDR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

#include "firc/fakeip_addr.h"

#define FIRC_RESOLVER_DEFAULT_PORT 53
#define FIRC_DOT_DEFAULT_PORT 853
#define FIRC_RESOLVER_ADDR_STRLEN 56

#define FIRC_RESOLVE_MAX_SERVERS 4
#define FIRC_RESOLVER_URL_MAX 255
#define FIRC_DOT_SNI_MAX 253

typedef struct firc_resolver_addr {
    firc_ip_t ip;
    uint16_t port; /* host order */
    bool doh;
    bool dot;
} firc_resolver_addr_t;

typedef struct firc_dot_spec {
    char host[FIRC_RESOLVER_URL_MAX + 1]; /* unbracketed host or IP text */
    firc_ip_t literal_ip;                 /* len 4/16 when host is an IP literal, else 0 */
    uint16_t port;                        /* 1..65535, defaults to FIRC_DOT_DEFAULT_PORT */
    char sni[FIRC_DOT_SNI_MAX + 1];       /* empty when no #sni fragment is present */
} firc_dot_spec_t;

typedef enum {
    FIRC_RESOLVER_ADDR_OK = 0,
    FIRC_RESOLVER_ADDR_SYNTAX,
    FIRC_RESOLVER_ADDR_PORT,
    FIRC_RESOLVER_ADDR_SINK,
    FIRC_RESOLVER_ADDR_MAPPED,
} firc_resolver_addr_res_t;

/* An address literal: addr, addr:port, [v6] or [v6]:port. */
firc_resolver_addr_res_t firc_resolver_addr_parse(const char *s, firc_resolver_addr_t *out);

/* The phrase that follows the quoted value in an error sentence. */
const char *firc_resolver_addr_why(firc_resolver_addr_res_t r);

/* 0.0.0.0, 127.0.0.0/8, :: or ::1 (v4-mapped too); the pool is not checked. */
bool firc_resolver_ip_is_sink(const firc_ip_t *ip);

typedef enum {
    FIRC_RESOLVER_LIST_OK = 0,
    FIRC_RESOLVER_LIST_EMPTY,
    FIRC_RESOLVER_LIST_TOO_MANY,
    FIRC_RESOLVER_LIST_DUPLICATE,
    FIRC_RESOLVER_LIST_ADDR,
    FIRC_RESOLVER_LIST_URL,
} firc_resolver_list_res_t;

typedef struct firc_resolver_list {
    firc_resolver_addr_t servers[FIRC_RESOLVE_MAX_SERVERS];
    char urls[FIRC_RESOLVE_MAX_SERVERS][FIRC_RESOLVER_URL_MAX + 1];
    size_t n;
} firc_resolver_list_t;

/* 1..FIRC_RESOLVE_MAX_SERVERS literals separated by commas, blanks around each ignored.
   On failure why (may be NULL) gets the quoted bad entry or value and the reason. */
firc_resolver_list_res_t firc_resolver_list_parse(const char *s, firc_resolver_list_t *out, char *why,
                                                  size_t why_cap);

/* IP literal host extracted from a DoH/DoT URL (https://[ip]/... or tls://ip[:port][#sni]). */
bool firc_resolver_url_literal(const char *url, firc_ip_t *ip);

/* Parses a validated tls://host[:port][#sni] DoT address. */
bool firc_resolver_dot_parse(const char *url, firc_dot_spec_t *out);

void firc_resolver_addr_sockaddr(const firc_resolver_addr_t *a, struct sockaddr_storage *ss,
                                 socklen_t *len);

/* Shortest text that parses back. strlen, or 0 when it did not fit (buf ""). */
size_t firc_resolver_addr_format(const firc_resolver_addr_t *a, char *buf, size_t cap);

#endif
