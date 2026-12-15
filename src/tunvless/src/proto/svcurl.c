#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <pthread.h>
#include <arpa/inet.h>

#include "svcurl.h"

static int refuse(char *why, size_t why_n, const char *what) {
    if (why_n) snprintf(why, why_n, "%s", what);
    return -1;
}

static int host_char(unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' ||
           c == '_';
}

int probe_url_parse(const char *url, struct probe_target *t, char *host, char *path, char *why, size_t why_n) {
    if (!url) return refuse(why, why_n, "no check URL");
    size_t len = strlen(url);
    if (len > PROBE_URL_MAX) return refuse(why, why_n, "the check URL is longer than 256 characters");
    for (size_t i = 0; i < len; i++)
        if ((unsigned char)url[i] <= 0x20 || (unsigned char)url[i] >= 0x7f)
            return refuse(why, why_n, "the check URL has a space or a non-ASCII character");
    int tls;
    size_t at;
    if (!strncasecmp(url, "http://", 7)) { tls = 0; at = 7; }
    else if (!strncasecmp(url, "https://", 8)) { tls = 1; at = 8; }
    else return refuse(why, why_n, "the check URL is not http:// or https://");
    size_t auth = strcspn(url + at, "/?#");
    size_t hl = strcspn(url + at, ":/?#");
    if (!hl) return refuse(why, why_n, "the check URL has no host");
    for (size_t i = 0; i < hl; i++)
        if (!host_char((unsigned char)url[at + i])) return refuse(why, why_n, "the check URL host is not a name");
    unsigned long port = tls ? 443 : 80;
    if (hl < auth) {
        size_t pl = auth - hl - 1;
        if (!pl || pl > 5) return refuse(why, why_n, "the check URL port is not 1..65535");
        port = 0;
        for (size_t i = 0; i < pl; i++) {
            char c = url[at + hl + 1 + i];
            if (c < '0' || c > '9') return refuse(why, why_n, "the check URL port is not 1..65535");
            port = port * 10 + (unsigned long)(c - '0');
        }
        if (!port || port > 65535) return refuse(why, why_n, "the check URL port is not 1..65535");
    }
    const char *rest = url + at + auth;
    size_t rl = strcspn(rest, "#");
    memcpy(host, url + at, hl);
    host[hl] = 0;
    size_t pp = 0;
    if (rl == 0 || rest[0] != '/') path[pp++] = '/';
    memcpy(path + pp, rest, rl);
    path[pp + rl] = 0;
    memset(t, 0, sizeof *t);
    if (inet_pton(AF_INET, host, t->ip) == 1) t->ip_len = 4;
    t->host = host;
    t->port = (uint16_t)port;
    t->path = path;
    t->tls = tls;
    t->url = 1;
    return 0;
}

static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static struct svc_url g_set[SVC_MAX];
static size_t g_n;

int svc_set(const char *const *urls, size_t n, char *why, size_t why_n) {
    if (n > SVC_MAX) return refuse(why, why_n, "more than 16 service URLs");
    struct svc_url fresh[SVC_MAX];
    for (size_t i = 0; i < n; i++) {
        struct svc_url *s = &fresh[i];
        if (probe_url_parse(urls[i], &s->t, s->host, s->path, why, why_n)) return -1;
        s->t.host = s->host;
        s->t.path = s->path;
        snprintf(s->url, sizeof s->url, "%s", urls[i]);
    }
    pthread_mutex_lock(&g_mu);
    memcpy(g_set, fresh, n * sizeof fresh[0]);
    g_n = n;
    pthread_mutex_unlock(&g_mu);
    return 0;
}

size_t svc_snapshot(struct svc_url *out, size_t cap) {
    pthread_mutex_lock(&g_mu);
    size_t n = g_n < cap ? g_n : cap;
    memcpy(out, g_set, n * sizeof g_set[0]);
    pthread_mutex_unlock(&g_mu);
    for (size_t i = 0; i < n; i++) {
        out[i].t.host = out[i].host;
        out[i].t.path = out[i].path;
    }
    return n;
}

int svc_index(const char *url) {
    int at = -1;
    if (!url) return -1;
    pthread_mutex_lock(&g_mu);
    for (size_t i = 0; i < g_n; i++)
        if (!strcmp(g_set[i].url, url)) { at = (int)i; break; }
    pthread_mutex_unlock(&g_mu);
    return at;
}

size_t svc_request(const struct probe_target *t, uint8_t *out, size_t cap) {
    int dflt = t->tls ? 443 : 80;
    char port[8] = "";
    if (t->port != dflt) snprintf(port, sizeof port, ":%u", (unsigned)t->port);
    char tmp[PROBE_URL_MAX * 2 + 160];
    int n = snprintf(tmp, sizeof tmp,
                     "GET %s HTTP/1.1\r\nHost: %s%s\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n",
                     t->path ? t->path : "/", t->host, port);
    if (n <= 0 || (size_t)n >= sizeof tmp || (size_t)n > cap) return 0;
    memcpy(out, tmp, (size_t)n);
    return (size_t)n;
}

int svc_status(const uint8_t *b, size_t n, int *status) {
    static const char pre[] = "HTTP/1.";
    size_t m = n < 7 ? n : 7;
    if (memcmp(b, pre, m)) return -1;
    if (n < 8) return 0;
    if (b[7] != '0' && b[7] != '1') return -1;
    if (n < 9) return 0;
    if (b[8] != ' ') return -1;
    int v = 0;
    for (size_t i = 9; i < 12; i++) {
        if (n <= i) return 0;
        if (b[i] < '0' || b[i] > '9') return -1;
        v = v * 10 + (b[i] - '0');
    }
    if (n < 13) return 0;
    if (b[12] != ' ' && b[12] != '\r') return -1;
    *status = v;
    return 1;
}

int svc_pass(int status) { return status >= 100 && status < 400; }
