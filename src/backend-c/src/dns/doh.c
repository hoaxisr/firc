#include "firc/doh.h"

#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#include <curl/curl.h>

#include "firc/log.h"
#include "firc/sub_sock.h"

#define DOH_MIN_MSG 12u
#define DOH_MAX_MSG 65535u
#define DOH_BUSY_WAIT_MS 1000
#define DOH_REPOST_WAIT_MS 50
#define DOH_CTYPE "application/dns-message"
#define DOH_SLOT_BITS 6u
#define DOH_GEN_MAX 1023u

_Static_assert(FIRC_DOH_MAX_URLS == 1u << DOH_SLOT_BITS, "a URL id is a slot and a generation");

typedef struct live {
    uint64_t ticket;
    firc_doh_done_fn fn;
    void *ud;
} live_t;

typedef struct tickets {
    atomic_uint refs;
    live_t *v;
    size_t n, cap;
} tickets_t;

typedef struct result {
    struct result *next;
    tickets_t *t;
    uint64_t ticket;
    firc_doh_status_t st;
    size_t len;
    uint8_t data[];
} result_t;

typedef enum { CMD_QUERY, CMD_FORGET, CMD_FORGET_URL } cmd_kind_t;

typedef struct cmd {
    struct cmd *next;
    cmd_kind_t kind;
    result_t *spare;
    uint64_t ticket;
    const char *url;
    uint32_t mark;
    firc_doh_forgot_fn forgot;
    void *forgot_ud;
    uint64_t deadline_ms;
    uint64_t cap_ms;
    uint8_t id[2];
    size_t len;
    uint8_t body[];
} cmd_t;

typedef struct share {
    struct share *next;
    uint32_t mark;
    char *url;
    CURLSH *sh;
    size_t users;
    bool retired;
} share_t;

typedef struct waiter {
    struct waiter *next;
    uint32_t mark;
    firc_doh_forgot_fn fn;
    void *ud;
} waiter_t;

typedef struct xfer {
    struct xfer *next, *prev;
    CURL *easy;
    cmd_t *cmd;
    share_t *share;
    firc_sub_sock_t sock;
    bool reported;
    bool over;
    size_t len, cap;
    uint8_t *buf;
} xfer_t;

typedef struct url_slot {
    char *url;
    uint16_t gen;
    bool kept;
} url_slot_t;

struct firc_doh {
    firc_loop_t *loop;
    CURLM *multi;
    struct curl_slist *hdrs;
    tickets_t *live;
    uint64_t next_ticket;
    url_slot_t urls[FIRC_DOH_MAX_URLS];
    bool round;
    pthread_t thread;
    bool started;
    pthread_mutex_t mu;
    cmd_t *head, *tail;
    bool stop;
    xfer_t *xfers;
    share_t *shares;
    waiter_t *waiters;
    result_t *pend;
    result_t **pend_tail;
};

static uint64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static size_t tickets_find(const tickets_t *t, uint64_t ticket)
{
    size_t lo = 0, hi = t->n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (t->v[mid].ticket < ticket) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return lo < t->n && t->v[lo].ticket == ticket ? lo : SIZE_MAX;
}

static firc_err_t tickets_add(tickets_t *t, uint64_t ticket, firc_doh_done_fn fn, void *ud)
{
    if (t->n == t->cap) {
        size_t cap = t->cap == 0 ? 16 : t->cap * 2;
        live_t *v = realloc(t->v, cap * sizeof *v);
        if (v == NULL) {
            return FIRC_ERR_NOMEM;
        }
        t->v = v;
        t->cap = cap;
    }
    t->v[t->n++] = (live_t){.ticket = ticket, .fn = fn, .ud = ud};
    return FIRC_OK;
}

static void tickets_erase(tickets_t *t, size_t i)
{
    memmove(&t->v[i], &t->v[i + 1], (t->n - i - 1) * sizeof t->v[0]);
    t->n--;
}

static void tickets_unref(tickets_t *t)
{
    if (atomic_fetch_sub(&t->refs, 1) == 1) {
        free(t->v);
        free(t);
    }
}

static void result_free(result_t *r)
{
    tickets_unref(r->t);
    free(r);
}

static void drop_result(void *ud) { result_free(ud); }

static void on_result(firc_loop_t *loop, void *ud)
{
    (void)loop;
    result_t *r = ud;
    size_t i = tickets_find(r->t, r->ticket);
    if (i != SIZE_MAX) {
        live_t l = r->t->v[i];
        tickets_erase(r->t, i);
        bool ok = r->st == FIRC_DOH_OK;
        l.fn(l.ud, ok ? r->data : NULL, ok ? r->len : 0, r->st);
    }
    result_free(r);
}

static result_t *result_new(firc_doh_t *d, uint64_t ticket, const uint8_t *data, size_t len, firc_doh_status_t st)
{
    result_t *r = malloc(sizeof *r + len);
    if (r == NULL) {
        return NULL;
    }
    r->next = NULL;
    r->t = d->live;
    atomic_fetch_add(&r->t->refs, 1);
    r->ticket = ticket;
    r->st = st;
    r->len = len;
    if (len > 0) {
        memcpy(r->data, data, len);
    }
    return r;
}

static void flush_pend(firc_doh_t *d)
{
    while (d->pend != NULL) {
        result_t *r = d->pend;
        result_t *next = r->next;
        if (firc_loop_post_with_drop(d->loop, on_result, r, drop_result) != FIRC_OK) {
            return;
        }
        d->pend = next;
        if (next == NULL) {
            d->pend_tail = &d->pend;
        }
    }
}

static void cmd_free(cmd_t *c)
{
    if (c->spare != NULL) {
        result_free(c->spare);
    }
    free(c);
}

static void report_cmd(firc_doh_t *d, cmd_t *c, const uint8_t *data, size_t len, firc_doh_status_t st)
{
    result_t *r = data != NULL ? result_new(d, c->ticket, data, len, st) : NULL;
    if (r == NULL) {
        if (data != NULL) {
            firc_log(FIRC_LOG_WARN, "doh: out of memory, a DoH answer is reported as a failure");
            st = FIRC_DOH_FAILED;
        }
        r = c->spare;
        c->spare = NULL;
        if (r == NULL) {
            return;
        }
        r->st = st;
    }
    *d->pend_tail = r;
    d->pend_tail = &r->next;
    flush_pend(d);
}

static void report(firc_doh_t *d, xfer_t *x, const uint8_t *data, size_t len, firc_doh_status_t st)
{
    x->reported = true;
    report_cmd(d, x->cmd, data, len, st);
}

static bool mark_held(const firc_doh_t *d, uint32_t mark)
{
    for (const share_t *s = d->shares; s != NULL; s = s->next) {
        if (s->mark == mark) {
            return true;
        }
    }
    return false;
}

static void waiters_fire(firc_doh_t *d)
{
    waiter_t **p = &d->waiters;
    while (*p != NULL) {
        waiter_t *w = *p;
        if (mark_held(d, w->mark)) {
            p = &w->next;
            continue;
        }
        *p = w->next;
        w->fn(w->ud);
        free(w);
    }
}

static void share_destroy(firc_doh_t *d, share_t *s)
{
    for (share_t **p = &d->shares; *p != NULL; p = &(*p)->next) {
        if (*p == s) {
            *p = s->next;
            break;
        }
    }
    curl_share_cleanup(s->sh);
    free(s->url);
    free(s);
    waiters_fire(d);
}

static void forgot_wait(firc_doh_t *d, const cmd_t *c)
{
    if (c->forgot == NULL) {
        return;
    }
    waiter_t *w = mark_held(d, c->mark) ? calloc(1, sizeof *w) : NULL;
    if (w == NULL) {
        c->forgot(c->forgot_ud);
        return;
    }
    *w = (waiter_t){.next = d->waiters, .mark = c->mark, .fn = c->forgot, .ud = c->forgot_ud};
    d->waiters = w;
}

static share_t *share_for(firc_doh_t *d, uint32_t mark, const char *url)
{
    for (share_t *s = d->shares; s != NULL; s = s->next) {
        if (s->mark == mark && strcmp(s->url, url) == 0 && !s->retired) {
            return s;
        }
    }
    share_t *s = calloc(1, sizeof *s);
    if (s == NULL) {
        return NULL;
    }
    s->url = strdup(url);
    s->sh = s->url != NULL ? curl_share_init() : NULL;
    if (s->sh == NULL || curl_share_setopt(s->sh, CURLSHOPT_SHARE, CURL_LOCK_DATA_CONNECT) != CURLSHE_OK) {
        curl_share_cleanup(s->sh);
        free(s->url);
        free(s);
        return NULL;
    }
    s->mark = mark;
    s->next = d->shares;
    d->shares = s;
    return s;
}

static void retire(firc_doh_t *d, const cmd_t *c)
{
    share_t *s = d->shares;
    while (s != NULL) {
        share_t *next = s->next;
        bool hit = c->kind == CMD_FORGET ? s->mark == c->mark : strcmp(s->url, c->url) == 0;
        if (hit && !s->retired) {
            s->retired = true;
            if (s->users == 0) {
                share_destroy(d, s);
            }
        }
        s = next;
    }
}

static size_t write_cb(char *ptr, size_t size, size_t nmemb, void *ud)
{
    xfer_t *x = ud;
    size_t n = size * nmemb;
    if (n > DOH_MAX_MSG - x->len) {
        x->over = true;
        return 0;
    }
    if (x->len + n > x->cap) {
        size_t cap = x->cap == 0 ? 512 : x->cap;
        while (cap < x->len + n) {
            cap *= 2;
        }
        uint8_t *b = realloc(x->buf, cap);
        if (b == NULL) {
            x->over = true;
            return 0;
        }
        x->buf = b;
        x->cap = cap;
    }
    memcpy(x->buf + x->len, ptr, n);
    x->len += n;
    return n;
}

static void xfer_free(firc_doh_t *d, xfer_t *x)
{
    if (x->prev != NULL) {
        x->prev->next = x->next;
    } else {
        d->xfers = x->next;
    }
    if (x->next != NULL) {
        x->next->prev = x->prev;
    }
    if (x->easy != NULL) {
        curl_multi_remove_handle(d->multi, x->easy);
        curl_easy_cleanup(x->easy);
    }
    if (x->share != NULL) {
        x->share->users--;
        if (x->share->retired && x->share->users == 0) {
            share_destroy(d, x->share);
        }
    }
    free(x->buf);
    cmd_free(x->cmd);
    free(x);
}

static bool start_xfer(firc_doh_t *d, cmd_t *c, uint64_t now)
{
    xfer_t *x = calloc(1, sizeof *x);
    if (x == NULL) {
        return false;
    }
    x->cmd = c;
    x->next = d->xfers;
    if (d->xfers != NULL) {
        d->xfers->prev = x;
    }
    d->xfers = x;
    x->share = share_for(d, c->mark, c->url);
    if (x->share != NULL) {
        x->share->users++;
    }
    x->easy = x->share != NULL ? curl_easy_init() : NULL;
    if (x->easy == NULL) {
        report(d, x, NULL, 0, FIRC_DOH_FAILED);
        xfer_free(d, x);
        return true;
    }
    x->sock.mark = c->mark;
    long cap_ms = c->cap_ms > now ? (long)(c->cap_ms - now) : 1;
    CURL *e = x->easy;
    curl_easy_setopt(e, CURLOPT_URL, c->url);
    curl_easy_setopt(e, CURLOPT_POSTFIELDS, (const char *)c->body);
    curl_easy_setopt(e, CURLOPT_POSTFIELDSIZE, (long)c->len);
    curl_easy_setopt(e, CURLOPT_HTTPHEADER, d->hdrs);
    curl_easy_setopt(e, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(e, CURLOPT_PROXY, "");
    curl_easy_setopt(e, CURLOPT_SHARE, x->share->sh);
    curl_easy_setopt(e, CURLOPT_PIPEWAIT, 1L);
    curl_easy_setopt(e, CURLOPT_TIMEOUT_MS, cap_ms);
    curl_easy_setopt(e, CURLOPT_WRITEFUNCTION, write_cb);
    curl_easy_setopt(e, CURLOPT_WRITEDATA, x);
    curl_easy_setopt(e, CURLOPT_SOCKOPTFUNCTION, firc_sub_sock_cb);
    curl_easy_setopt(e, CURLOPT_SOCKOPTDATA, &x->sock);
    curl_easy_setopt(e, CURLOPT_PRIVATE, x);
    if (curl_multi_add_handle(d->multi, e) != CURLM_OK) {
        curl_easy_cleanup(e);
        x->easy = NULL;
        report(d, x, NULL, 0, FIRC_DOH_FAILED);
        xfer_free(d, x);
    }
    return true;
}

static bool answer_ok(xfer_t *x, CURLcode rc)
{
    long status = 0;
    char *ct = NULL;
    if (rc != CURLE_OK || x->over || x->len < DOH_MIN_MSG) {
        return false;
    }
    curl_easy_getinfo(x->easy, CURLINFO_RESPONSE_CODE, &status);
    curl_easy_getinfo(x->easy, CURLINFO_CONTENT_TYPE, &ct);
    size_t n = strlen(DOH_CTYPE);
    return status == 200 && ct != NULL && strncasecmp(ct, DOH_CTYPE, n) == 0 &&
           (ct[n] == '\0' || ct[n] == ';' || ct[n] == ' ');
}

static void finish(firc_doh_t *d, xfer_t *x, CURLcode rc)
{
    /* libcurl keeps an HTTP/2 connection whose stream timed out */
    if (rc == CURLE_OPERATION_TIMEDOUT) {
        x->share->retired = true;
    }
    if (!x->reported) {
        if (answer_ok(x, rc)) {
            x->buf[0] = x->cmd->id[0];
            x->buf[1] = x->cmd->id[1];
            report(d, x, x->buf, x->len, FIRC_DOH_OK);
        } else if (x->sock.mark_refused) {
            report(d, x, NULL, 0, FIRC_DOH_MARK_REFUSED);
        } else {
            report(d, x, NULL, 0, rc == CURLE_OPERATION_TIMEDOUT ? FIRC_DOH_TIMEOUT : FIRC_DOH_FAILED);
        }
    }
    xfer_free(d, x);
}

static void harvest(firc_doh_t *d)
{
    CURLMsg *m;
    int left;
    while ((m = curl_multi_info_read(d->multi, &left)) != NULL) {
        if (m->msg != CURLMSG_DONE) {
            continue;
        }
        char *p = NULL;
        curl_easy_getinfo(m->easy_handle, CURLINFO_PRIVATE, &p);
        if (p != NULL) {
            finish(d, (xfer_t *)p, m->data.result);
        }
    }
}

static int expire(firc_doh_t *d, uint64_t now)
{
    uint64_t wait = d->xfers != NULL ? DOH_BUSY_WAIT_MS : INT_MAX;
    for (xfer_t *x = d->xfers; x != NULL; x = x->next) {
        if (x->reported) {
            continue;
        }
        if (now >= x->cmd->deadline_ms) {
            report(d, x, NULL, 0, FIRC_DOH_TIMEOUT);
        } else if (x->cmd->deadline_ms - now < wait) {
            wait = x->cmd->deadline_ms - now;
        }
    }
    return (int)wait;
}

static void end_mark(firc_doh_t *d, uint32_t mark)
{
    xfer_t *x = d->xfers;
    while (x != NULL) {
        xfer_t *next = x->next;
        if (x->cmd->mark == mark) {
            if (!x->reported) {
                report(d, x, NULL, 0, FIRC_DOH_FAILED);
            }
            xfer_free(d, x);
        }
        x = next;
    }
}

static void apply(firc_doh_t *d, cmd_t *c, uint64_t now)
{
    while (c != NULL) {
        cmd_t *next = c->next;
        c->next = NULL;
        if (c->kind != CMD_QUERY) {
            retire(d, c);
            if (c->kind == CMD_FORGET && c->forgot != NULL) {
                end_mark(d, c->mark);
            }
            forgot_wait(d, c);
            cmd_free(c);
        } else if (!start_xfer(d, c, now)) {
            firc_log(FIRC_LOG_WARN, "doh: out of memory, a DoH query failed");
            report_cmd(d, c, NULL, 0, FIRC_DOH_FAILED);
            cmd_free(c);
        }
        c = next;
    }
}

static void free_cmds(cmd_t *c)
{
    while (c != NULL) {
        cmd_t *next = c->next;
        cmd_free(c);
        c = next;
    }
}

static void *worker_main(void *ud)
{
    firc_doh_t *d = ud;
    for (;;) {
        pthread_mutex_lock(&d->mu);
        bool stop = d->stop;
        cmd_t *c = stop ? NULL : d->head;
        if (!stop) {
            d->head = d->tail = NULL;
        }
        pthread_mutex_unlock(&d->mu);
        if (stop) {
            return NULL;
        }
        apply(d, c, now_ms());
        int running = 0;
        curl_multi_perform(d->multi, &running);
        harvest(d);
        int wait = expire(d, now_ms());
        flush_pend(d);
        if (d->pend != NULL && wait > DOH_REPOST_WAIT_MS) {
            wait = DOH_REPOST_WAIT_MS;
        }
        curl_multi_poll(d->multi, NULL, 0, wait, NULL);
    }
}

static void enqueue(firc_doh_t *d, cmd_t *c)
{
    pthread_mutex_lock(&d->mu);
    if (d->tail != NULL) {
        d->tail->next = c;
    } else {
        d->head = c;
    }
    d->tail = c;
    pthread_mutex_unlock(&d->mu);
    curl_multi_wakeup(d->multi);
}

firc_doh_t *firc_doh_new(firc_loop_t *loop)
{
    firc_doh_t *d = calloc(1, sizeof *d);
    if (d == NULL) {
        return NULL;
    }
    d->loop = loop;
    d->next_ticket = 1;
    d->pend_tail = &d->pend;
    pthread_mutex_init(&d->mu, NULL);
    d->live = calloc(1, sizeof *d->live);
    if (d->live != NULL) {
        atomic_init(&d->live->refs, 1);
    }
    d->multi = curl_multi_init();
    struct curl_slist *h = curl_slist_append(NULL, "Content-Type: " DOH_CTYPE);
    struct curl_slist *h2 = h != NULL ? curl_slist_append(h, "Accept: " DOH_CTYPE) : NULL;
    d->hdrs = h2 != NULL ? h2 : h;
    if (d->live == NULL || d->multi == NULL || h2 == NULL) {
        firc_doh_free(d);
        return NULL;
    }
    curl_multi_setopt(d->multi, CURLMOPT_PIPELINING, (long)CURLPIPE_MULTIPLEX);
    return d;
}

firc_err_t firc_doh_start(firc_doh_t *d)
{
    if (d == NULL) {
        return FIRC_ERR_INVAL;
    }
    if (d->started) {
        return FIRC_ERR_STATE;
    }
    const curl_version_info_data *v = curl_version_info(CURLVERSION_NOW);
    if (v->version_num < 0x074400) {
        firc_log(FIRC_LOG_ERROR, "doh: libcurl %s is older than 7.68, DoH is off", v->version);
        return FIRC_ERR_NOSYS;
    }
    if ((v->features & CURL_VERSION_ASYNCHDNS) == 0) {
        firc_log(FIRC_LOG_WARN, "doh: libcurl resolves names synchronously, a slow lookup stalls every DoH query");
    }
    if (pthread_create(&d->thread, NULL, worker_main, d) != 0) {
        return FIRC_ERR_SYS;
    }
    d->started = true;
    return FIRC_OK;
}

void firc_doh_free(firc_doh_t *d)
{
    if (d == NULL) {
        return;
    }
    if (d->started) {
        pthread_mutex_lock(&d->mu);
        d->stop = true;
        pthread_mutex_unlock(&d->mu);
        curl_multi_wakeup(d->multi);
        pthread_join(d->thread, NULL);
    }
    while (d->xfers != NULL) {
        xfer_free(d, d->xfers);
    }
    while (d->shares != NULL) {
        share_destroy(d, d->shares);
    }
    for (cmd_t *c = d->head; c != NULL; c = c->next) {
        forgot_wait(d, c);
    }
    while (d->pend != NULL) {
        result_t *r = d->pend;
        d->pend = r->next;
        result_free(r);
    }
    free_cmds(d->head);
    if (d->live != NULL) {
        d->live->n = 0;
        tickets_unref(d->live);
    }
    if (d->multi != NULL) {
        curl_multi_cleanup(d->multi);
    }
    curl_slist_free_all(d->hdrs);
    for (size_t i = 0; i < FIRC_DOH_MAX_URLS; i++) {
        free(d->urls[i].url);
    }
    pthread_mutex_destroy(&d->mu);
    free(d);
}

static uint16_t slot_id(const firc_doh_t *d, size_t i)
{
    return (uint16_t)((unsigned)d->urls[i].gen << DOH_SLOT_BITS | (unsigned)i);
}

static void slot_release(firc_doh_t *d, size_t i)
{
    size_t n = strlen(d->urls[i].url) + 1;
    cmd_t *c = calloc(1, sizeof *c + n);
    if (c != NULL) {
        c->kind = CMD_FORGET_URL;
        memcpy(c->body, d->urls[i].url, n);
        c->url = (const char *)c->body;
        enqueue(d, c);
    } else {
        firc_log(FIRC_LOG_WARN, "doh: out of memory, %s keeps its DoH connections", d->urls[i].url);
    }
    free(d->urls[i].url);
    d->urls[i].url = NULL;
    d->urls[i].kept = false;
}

void firc_doh_intern_begin(firc_doh_t *d)
{
    if (d == NULL) {
        return;
    }
    d->round = true;
    for (size_t i = 0; i < FIRC_DOH_MAX_URLS; i++) {
        d->urls[i].kept = false;
    }
}

void firc_doh_intern_end(firc_doh_t *d)
{
    if (d == NULL) {
        return;
    }
    for (size_t i = 0; i < FIRC_DOH_MAX_URLS; i++) {
        if (d->urls[i].url != NULL && !d->urls[i].kept) {
            slot_release(d, i);
        }
    }
    d->round = false;
}

void firc_doh_intern_keep(firc_doh_t *d, const char *url)
{
    if (d == NULL || url == NULL || !d->round) {
        return;
    }
    for (size_t i = 0; i < FIRC_DOH_MAX_URLS; i++) {
        if (d->urls[i].url != NULL && strcmp(d->urls[i].url, url) == 0) {
            d->urls[i].kept = true;
            return;
        }
    }
}

uint16_t firc_doh_intern(firc_doh_t *d, const char *url)
{
    if (d == NULL || url == NULL) {
        return 0;
    }
    size_t free_at = FIRC_DOH_MAX_URLS, stale_at = FIRC_DOH_MAX_URLS;
    for (size_t i = 0; i < FIRC_DOH_MAX_URLS; i++) {
        url_slot_t *u = &d->urls[i];
        if (u->url == NULL) {
            free_at = free_at < i ? free_at : i;
        } else if (strcmp(u->url, url) == 0) {
            u->kept = true;
            return slot_id(d, i);
        } else if (d->round && !u->kept && stale_at == FIRC_DOH_MAX_URLS) {
            stale_at = i;
        }
    }
    size_t at = free_at < FIRC_DOH_MAX_URLS ? free_at : stale_at;
    if (at == FIRC_DOH_MAX_URLS) {
        return 0;
    }
    char *copy = strdup(url);
    if (copy == NULL) {
        return 0;
    }
    if (d->urls[at].url != NULL) {
        slot_release(d, at);
    }
    d->urls[at].url = copy;
    d->urls[at].gen = (uint16_t)(d->urls[at].gen % DOH_GEN_MAX + 1u);
    d->urls[at].kept = true;
    return slot_id(d, at);
}

const char *firc_doh_url(const firc_doh_t *d, uint16_t id)
{
    size_t i = id & (FIRC_DOH_MAX_URLS - 1u);
    if (d == NULL || d->urls[i].url == NULL || d->urls[i].gen != id >> DOH_SLOT_BITS) {
        return NULL;
    }
    return d->urls[i].url;
}

firc_err_t firc_doh_query(firc_doh_t *d, uint16_t url_id, uint32_t mark, const uint8_t *query, size_t len,
                          uint32_t timeout_ms, firc_doh_done_fn fn, void *ud, uint64_t *ticket)
{
    const char *url = firc_doh_url(d, url_id);
    if (url == NULL || query == NULL || fn == NULL || len < DOH_MIN_MSG || len > DOH_MAX_MSG ||
        timeout_ms == 0) {
        return FIRC_ERR_INVAL;
    }
    size_t url_len = strlen(url) + 1;
    cmd_t *c = malloc(sizeof *c + len + url_len);
    if (c == NULL) {
        return FIRC_ERR_NOMEM;
    }
    uint64_t now = now_ms();
    *c = (cmd_t){
        .kind = CMD_QUERY,
        .ticket = d->next_ticket,
        .mark = mark,
        .deadline_ms = now + (timeout_ms < FIRC_DOH_DETACH_MS ? timeout_ms : FIRC_DOH_DETACH_MS),
        .cap_ms = now + FIRC_DOH_DETACH_MS,
        .id = {query[0], query[1]},
        .len = len,
    };
    memcpy(c->body, query, len);
    memcpy(c->body + len, url, url_len);
    c->url = (const char *)c->body + len;
    c->body[0] = 0;
    c->body[1] = 0;
    c->spare = result_new(d, c->ticket, NULL, 0, FIRC_DOH_FAILED);
    if (c->spare == NULL || tickets_add(d->live, c->ticket, fn, ud) != FIRC_OK) {
        cmd_free(c);
        return FIRC_ERR_NOMEM;
    }
    d->next_ticket++;
    if (ticket != NULL) {
        *ticket = c->ticket;
    }
    enqueue(d, c);
    return FIRC_OK;
}

void firc_doh_cancel(firc_doh_t *d, uint64_t ticket)
{
    if (d == NULL) {
        return;
    }
    size_t i = tickets_find(d->live, ticket);
    if (i != SIZE_MAX) {
        tickets_erase(d->live, i);
    }
}

void firc_doh_forget_mark_then(firc_doh_t *d, uint32_t mark, firc_doh_forgot_fn fn, void *ud)
{
    if (d == NULL || (!d->started && fn != NULL)) {
        if (fn != NULL) {
            fn(ud);
        }
        return;
    }
    cmd_t *c = calloc(1, sizeof *c);
    if (c == NULL) {
        firc_log(FIRC_LOG_WARN, "doh: out of memory, mark %u keeps its DoH connections", (unsigned)mark);
        if (fn != NULL) {
            fn(ud);
        }
        return;
    }
    c->kind = CMD_FORGET;
    c->mark = mark;
    c->forgot = fn;
    c->forgot_ud = ud;
    enqueue(d, c);
}

void firc_doh_forget_mark(firc_doh_t *d, uint32_t mark) { firc_doh_forget_mark_then(d, mark, NULL, NULL); }

typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    size_t pending;
    size_t refs;
} forget_wait_t;

static void forget_wait_unref(forget_wait_t *w)
{
    pthread_mutex_lock(&w->mu);
    bool last = --w->refs == 0;
    pthread_mutex_unlock(&w->mu);
    if (last) {
        pthread_cond_destroy(&w->cv);
        pthread_mutex_destroy(&w->mu);
        free(w);
    }
}

static void forget_wait_done(void *ud)
{
    forget_wait_t *w = ud;
    pthread_mutex_lock(&w->mu);
    if (--w->pending == 0) {
        pthread_cond_broadcast(&w->cv);
    }
    pthread_mutex_unlock(&w->mu);
    forget_wait_unref(w);
}

bool firc_doh_forget_marks_wait(firc_doh_t *d, const uint32_t *marks, size_t n, int timeout_ms)
{
    if (n == 0) {
        return true;
    }
    forget_wait_t *w = calloc(1, sizeof *w);
    if (w == NULL) {
        for (size_t i = 0; i < n; i++) {
            firc_doh_forget_mark(d, marks[i]);
        }
        return false;
    }
    pthread_condattr_t ca;
    pthread_condattr_init(&ca);
    pthread_condattr_setclock(&ca, CLOCK_MONOTONIC);
    pthread_mutex_init(&w->mu, NULL);
    pthread_cond_init(&w->cv, &ca);
    pthread_condattr_destroy(&ca);
    w->pending = n;
    w->refs = n + 1;
    for (size_t i = 0; i < n; i++) {
        firc_doh_forget_mark_then(d, marks[i], forget_wait_done, w);
    }
    struct timespec until;
    clock_gettime(CLOCK_MONOTONIC, &until);
    until.tv_sec += timeout_ms / 1000;
    until.tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
    if (until.tv_nsec >= 1000000000L) {
        until.tv_sec++;
        until.tv_nsec -= 1000000000L;
    }
    pthread_mutex_lock(&w->mu);
    while (w->pending > 0 && pthread_cond_timedwait(&w->cv, &w->mu, &until) == 0) {
    }
    bool done = w->pending == 0;
    pthread_mutex_unlock(&w->mu);
    forget_wait_unref(w);
    return done;
}

static firc_err_t ops_query(void *ud, uint16_t url_id, uint32_t mark, const uint8_t *query, size_t len,
                            uint32_t timeout_ms, firc_doh_done_fn fn, void *fn_ud, uint64_t *ticket)
{
    return firc_doh_query(ud, url_id, mark, query, len, timeout_ms, fn, fn_ud, ticket);
}

static void ops_cancel(void *ud, uint64_t ticket) { firc_doh_cancel(ud, ticket); }

firc_doh_ops_t firc_doh_ops(firc_doh_t *d)
{
    return (firc_doh_ops_t){.query = ops_query, .cancel = ops_cancel, .ud = d};
}
