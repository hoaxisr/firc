#include "firc/mark.h"
#include "firc/rtnl.h"
#include "firc/log.h"
#include "firc/logrep.h"
#include "firc/nlattr_iter.h"

#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <libmnl/libmnl.h>
#include <linux/fib_rules.h>
#include <linux/if.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define FIRC_RTNL_RECVBUF 8192

typedef struct {
    char owner[48];
    uint32_t field;
} field_hint_t;

typedef struct {
    int family;
    uint32_t mark, mask, table, priority;
    char iif[IFNAMSIZ];
    bool seen;
} kept_rule_t;

struct firc_rtnl {
    struct mnl_socket *nl; /* NULL when opened over a caller's fd */
    int fd;
    uint32_t seq;
    field_hint_t hints[FIRC_MARK_MAX_GROUPS];
    size_t n_hints;
    firc_rtnl_fields_fn on_fields;
    void *on_fields_ud;
    firc_lograte_t defaults_dropped;
    kept_rule_t *rules;
    size_t n_rules, cap_rules;
    firc_lograte_t rules_gone;
};

static uint32_t hint_for(const firc_rtnl_t *r, const char *owner) {
    if (owner == NULL) { return 0; }
    for (size_t i = 0; i < r->n_hints; i++) {
        if (strcmp(r->hints[i].owner, owner) == 0) { return r->hints[i].field; }
    }
    return 0;
}

static bool remember_hint(firc_rtnl_t *r, const char *owner, uint32_t field) {
    if (owner == NULL || strlen(owner) >= sizeof(r->hints[0].owner)) { return false; }
    for (size_t i = 0; i < r->n_hints; i++) {
        if (strcmp(r->hints[i].owner, owner) == 0) {
            bool changed = r->hints[i].field != field;
            r->hints[i].field = field;
            return changed;
        }
    }
    if (r->n_hints == FIRC_MARK_MAX_GROUPS) { return false; }
    snprintf(r->hints[r->n_hints].owner, sizeof(r->hints[0].owner), "%s", owner);
    r->hints[r->n_hints].field = field;
    r->n_hints++;
    return true;
}

static void hand_fields(const firc_rtnl_t *r, firc_rtnl_fields_fn fn, void *ud) {
    if (fn == NULL) { return; }
    firc_rtnl_field_t v[FIRC_MARK_MAX_GROUPS];
    for (size_t i = 0; i < r->n_hints; i++) {
        v[i].owner = r->hints[i].owner;
        v[i].field = r->hints[i].field;
    }
    fn(ud, v, r->n_hints);
}

static void notify_fields(const firc_rtnl_t *r) {
    hand_fields(r, r->on_fields, r->on_fields_ud);
}

firc_rtnl_t *firc_rtnl_open(void) {
    firc_rtnl_t *r = calloc(1, sizeof(*r));
    if (!r) { return NULL; }
    r->nl = mnl_socket_open2(NETLINK_ROUTE, SOCK_CLOEXEC);
    if (!r->nl) {
        free(r);
        return NULL;
    }
    if (mnl_socket_bind(r->nl, 0, MNL_SOCKET_AUTOPID) < 0) {
        mnl_socket_close(r->nl);
        free(r);
        return NULL;
    }
    r->fd = mnl_socket_get_fd(r->nl);
    return r;
}

firc_rtnl_t *firc_rtnl_open_fd(int fd) {
    firc_rtnl_t *r = calloc(1, sizeof(*r));
    if (!r) { return NULL; }
    r->fd = fd;
    return r;
}

void firc_rtnl_close(firc_rtnl_t *r) {
    if (!r) { return; }
    if (r->nl) {
        mnl_socket_close(r->nl);
    } else {
        close(r->fd);
    }
    free(r->rules);
    free(r);
}

static bool payload_at_least(const struct nlmsghdr *h, size_t n) {
    return mnl_nlmsg_get_payload_len(h) >= n;
}

/* An abandoned dump blocks the socket's next dump until its DONE is read. */
static void drain_dump(firc_rtnl_t *r, uint32_t seq) {
    uint8_t buf[FIRC_RTNL_RECVBUF];
    for (int guard = 0; guard < 65536; guard++) {
        struct pollfd pfd = {.fd = r->fd, .events = POLLIN};
        if (poll(&pfd, 1, 200) <= 0) { return; }
        ssize_t ret = recv(r->fd, buf, sizeof(buf), MSG_TRUNC | MSG_DONTWAIT);
        if (ret <= 0) { return; }
        int len = (int)ret;
        if ((size_t)ret > sizeof(buf)) { len = (int)sizeof(buf); }
        struct nlmsghdr *h = (struct nlmsghdr *)buf;
        while (mnl_nlmsg_ok(h, len)) {
            if (h->nlmsg_seq == seq && (h->nlmsg_type == NLMSG_DONE || h->nlmsg_type == NLMSG_ERROR)) { return; }
            h = mnl_nlmsg_next(h, &len);
        }
    }
}

static firc_err_t nl_execute(firc_rtnl_t *r, struct nlmsghdr *nlh, int *out_code,
                          void (*msg_cb)(const struct nlmsghdr *, void *), void *cb_ud) {
    *out_code = 0;
    if (send(r->fd, nlh, nlh->nlmsg_len, 0) < 0) { return firc_err_from_errno(errno); }

    const uint32_t seq = nlh->nlmsg_seq;
    const bool dump = (nlh->nlmsg_flags & NLM_F_DUMP) == NLM_F_DUMP;
    const bool acked = dump || (nlh->nlmsg_flags & NLM_F_ACK) != 0;
    uint8_t buf[FIRC_RTNL_RECVBUF];
    bool torn = false;
    for (;;) {
        /* MSG_TRUNC: an oversized reply is an error, never a shortened dump. */
        ssize_t ret = recv(r->fd, buf, sizeof(buf), MSG_TRUNC);
        if (ret < 0 && errno == EINTR) { continue; }
        if (ret < 0) { return firc_err_from_errno(errno); }
        if ((size_t)ret > sizeof(buf)) {
            if (dump) { drain_dump(r, seq); }
            return FIRC_ERR_LIMIT;
        }
        /* EOF (only a test peer sends one) must not read as success. */
        if (ret == 0) { return FIRC_ERR_IO; }

        int len = (int)ret;
        struct nlmsghdr *h = (struct nlmsghdr *)buf;
        bool done = false, ours = false;
        while (mnl_nlmsg_ok(h, len)) {
            /* Other seqs are leftovers; an ACKed request or a dump ends at our error or DONE. */
            if (h->nlmsg_seq != seq) {
                h = mnl_nlmsg_next(h, &len);
                continue;
            }
            ours = true;
            if (h->nlmsg_flags & NLM_F_DUMP_INTR) { torn = true; }
            if (h->nlmsg_type == NLMSG_ERROR) {
                if (!payload_at_least(h, sizeof(struct nlmsgerr))) {
                    if (dump) { drain_dump(r, seq); }
                    return FIRC_ERR_PROTO;
                }
                struct nlmsgerr *e = (struct nlmsgerr *)mnl_nlmsg_get_payload(h);
                *out_code = e->error < 0 ? -e->error : e->error;
                done = true;
                break;
            }
            if (h->nlmsg_type == NLMSG_DONE) {
                if (!payload_at_least(h, sizeof(int))) { return FIRC_ERR_PROTO; }
                int status;
                memcpy(&status, mnl_nlmsg_get_payload(h), sizeof(status));
                *out_code = status < 0 ? -status : 0;
                done = true;
                break;
            }
            if (msg_cb) { msg_cb(h, cb_ud); }
            h = mnl_nlmsg_next(h, &len);
        }
        if (done) { break; }
        if (!acked && ours) { break; }
    }
    return torn ? FIRC_ERR_AGAIN : FIRC_OK;
}

static struct nlmsghdr *put_rule_header(uint8_t *buf, uint16_t type, uint16_t flags, uint32_t seq,
                                        int family, uint32_t table) {
    struct nlmsghdr *nlh = mnl_nlmsg_put_header(buf);
    nlh->nlmsg_type = type;
    nlh->nlmsg_flags = flags;
    nlh->nlmsg_seq = seq;

    struct fib_rule_hdr *frh = mnl_nlmsg_put_extra_header(nlh, sizeof(*frh));
    memset(frh, 0, sizeof(*frh));
    frh->family = (uint8_t)family;
    frh->table = table < 256 ? (uint8_t)table : RT_TABLE_UNSPEC;
    frh->action = (type == RTM_NEWRULE) ? FR_ACT_TO_TBL : FR_ACT_UNSPEC;
    return nlh;
}

struct nlmsghdr *firc_rtnl_build_rule(void *buf, bool add, uint32_t seq, int family, uint32_t mark,
                                      uint32_t mask, uint32_t table, uint32_t priority) {
    if (buf == NULL) { return NULL; }
    uint16_t flags = add ? (uint16_t)(NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK)
                         : (uint16_t)(NLM_F_REQUEST | NLM_F_ACK);
    struct nlmsghdr *nlh = put_rule_header((uint8_t *)buf, add ? RTM_NEWRULE : RTM_DELRULE, flags,
                                           seq, family, table);
    mnl_attr_put_u32(nlh, FRA_FWMARK, mark);
    mnl_attr_put_u32(nlh, FRA_FWMASK, mask);
    mnl_attr_put_u32(nlh, FRA_PRIORITY, priority);
    if (table >= 256) { mnl_attr_put_u32(nlh, FRA_TABLE, table); }
    return nlh;
}

static bool same_rule(const kept_rule_t *a, const kept_rule_t *b) {
    return a->family == b->family && a->mark == b->mark && a->mask == b->mask && a->table == b->table &&
           a->priority == b->priority && strcmp(a->iif, b->iif) == 0;
}

static kept_rule_t kept_rule(int family, uint32_t mark, uint32_t mask, uint32_t table, uint32_t priority,
                             const char *iif) {
    kept_rule_t k = {.family = family, .mark = mark, .mask = mask, .table = table, .priority = priority};
    if (iif != NULL) { snprintf(k.iif, sizeof(k.iif), "%s", iif); }
    return k;
}

static bool rules_room(firc_rtnl_t *r) {
    if (r->n_rules < r->cap_rules) { return true; }
    size_t cap = r->cap_rules != 0 ? r->cap_rules * 2 : 16;
    kept_rule_t *v = realloc(r->rules, cap * sizeof(*v));
    if (v == NULL) { return false; }
    r->rules = v;
    r->cap_rules = cap;
    return true;
}

static void forget_rule(firc_rtnl_t *r, const kept_rule_t *k) {
    for (size_t i = 0; i < r->n_rules; i++) {
        if (!same_rule(&r->rules[i], k)) { continue; }
        r->rules[i] = r->rules[--r->n_rules];
        return;
    }
}

static firc_err_t rule_send(firc_rtnl_t *r, const kept_rule_t *k) {
    uint8_t buf[FIRC_RTNL_REQBUF];
    memset(buf, 0, sizeof(buf));
    struct nlmsghdr *nlh =
        firc_rtnl_build_rule(buf, true, ++r->seq, k->family, k->mark, k->mask, k->table, k->priority);
    if (k->iif[0] != '\0') {
        mnl_attr_put_strz(nlh, FRA_IIFNAME, k->iif);
        mnl_attr_put_u32(nlh, FIRC_FRA_SUPPRESS_PREFIXLEN, 0);
    }

    int code = 0;
    firc_err_t err = nl_execute(r, nlh, &code, NULL, NULL);
    if (err != FIRC_OK) { return err; }
    if (code == 0) { return FIRC_OK; }
    return firc_err_from_errno(code);
}

static firc_err_t rule_add(firc_rtnl_t *r, int family, uint32_t mark, uint32_t mask,
                           uint32_t table, uint32_t priority, const char *reply_iif) {
    if (!rules_room(r)) { return FIRC_ERR_NOMEM; }
    kept_rule_t k = kept_rule(family, mark, mask, table, priority, reply_iif);
    firc_err_t err = rule_send(r, &k);
    if (err == FIRC_OK) {
        forget_rule(r, &k);
        r->rules[r->n_rules++] = k;
    }
    return err;
}

firc_err_t firc_rtnl_rule_add(firc_rtnl_t *r, int family, uint32_t mark, uint32_t mask,
                              uint32_t table, uint32_t priority) {
    return rule_add(r, family, mark, mask, table, priority, NULL);
}

firc_err_t firc_rtnl_rule_add_reply(firc_rtnl_t *r, int family, uint32_t mark, uint32_t mask,
                                    const char *iif, uint32_t table, uint32_t priority) {
    if (iif == NULL || iif[0] == '\0' || strlen(iif) >= IFNAMSIZ) { return FIRC_ERR_INVAL; }
    return rule_add(r, family, mark, mask, table, priority, iif);
}

firc_err_t firc_rtnl_rule_del_reply(firc_rtnl_t *r, int family, uint32_t mark, uint32_t mask, const char *iif,
                                    uint32_t table, uint32_t priority) {
    if (iif == NULL || iif[0] == '\0' || strlen(iif) >= IFNAMSIZ) { return FIRC_ERR_INVAL; }
    const kept_rule_t k = kept_rule(family, mark, mask, table, priority, iif);
    forget_rule(r, &k);
    uint8_t buf[FIRC_RTNL_REQBUF];
    memset(buf, 0, sizeof(buf));
    struct nlmsghdr *nlh = firc_rtnl_build_rule(buf, false, ++r->seq, family, mark, mask, table, priority);
    mnl_attr_put_strz(nlh, FRA_IIFNAME, iif);
    int code = 0;
    firc_err_t err = nl_execute(r, nlh, &code, NULL, NULL);
    if (err != FIRC_OK) { return err; }
    if (code == 0 || code == ENOENT) { return FIRC_OK; }
    return firc_err_from_errno(code);
}

firc_err_t firc_rtnl_rule_del(firc_rtnl_t *r, int family, uint32_t mark, uint32_t mask,
                              uint32_t table, uint32_t priority) {
    const kept_rule_t k = kept_rule(family, mark, mask, table, priority, NULL);
    forget_rule(r, &k);
    uint8_t buf[FIRC_RTNL_REQBUF];
    memset(buf, 0, sizeof(buf));
    struct nlmsghdr *nlh =
        firc_rtnl_build_rule(buf, false, ++r->seq, family, mark, mask, table, priority);

    int code = 0;
    firc_err_t err = nl_execute(r, nlh, &code, NULL, NULL);
    if (err != FIRC_OK) { return err; }
    if (code == 0 || code == ENOENT) { return FIRC_OK; }
    return firc_err_from_errno(code);
}

static firc_err_t occupant_of(firc_rtnl_t *r, int family, uint32_t table, uint32_t priority, const uint8_t *dst,
                              uint8_t prefix_len, bool *found, bool *ours, uint8_t *rtm_type);

static struct nlmsghdr *put_route_header(uint8_t *buf, uint16_t type, uint16_t flags, uint32_t seq,
                                         int family, uint32_t table, uint8_t rtm_type) {
    struct nlmsghdr *nlh = mnl_nlmsg_put_header(buf);
    nlh->nlmsg_type = type;
    nlh->nlmsg_flags = flags;
    nlh->nlmsg_seq = seq;

    struct rtmsg *rtm = mnl_nlmsg_put_extra_header(nlh, sizeof(*rtm));
    memset(rtm, 0, sizeof(*rtm));
    rtm->rtm_family = (uint8_t)family;
    rtm->rtm_table = table < 256 ? (uint8_t)table : RT_TABLE_UNSPEC;
    rtm->rtm_protocol = FIRC_RTPROT;
    rtm->rtm_scope = RT_SCOPE_UNIVERSE;
    rtm->rtm_type = rtm_type;
    return nlh;
}

firc_err_t firc_rtnl_route_add_reject(firc_rtnl_t *r, int family, uint32_t table, uint32_t priority,
                                     uint8_t rtm_type) {
    uint8_t buf[FIRC_RTNL_REQBUF];
    memset(buf, 0, sizeof(buf));
    struct nlmsghdr *nlh = put_route_header(
        buf, RTM_NEWROUTE, NLM_F_REQUEST | NLM_F_CREATE | NLM_F_REPLACE | NLM_F_ACK, ++r->seq, family,
        table, rtm_type);
    if (table >= 256) { mnl_attr_put_u32(nlh, RTA_TABLE, table); }
    mnl_attr_put_u32(nlh, RTA_PRIORITY, priority);

    int code = 0;
    firc_err_t err = nl_execute(r, nlh, &code, NULL, NULL);
    if (err != FIRC_OK) { return err; }
    if (code == 0) { return FIRC_OK; }
    return firc_err_from_errno(code);
}

firc_err_t firc_rtnl_route_del_reject(firc_rtnl_t *r, int family, uint32_t table, uint32_t priority,
                                     uint8_t rtm_type) {
    uint8_t buf[FIRC_RTNL_REQBUF];
    memset(buf, 0, sizeof(buf));
    struct nlmsghdr *nlh = put_route_header(buf, RTM_DELROUTE, NLM_F_REQUEST | NLM_F_ACK, ++r->seq,
                                            family, table, rtm_type);
    if (table >= 256) { mnl_attr_put_u32(nlh, RTA_TABLE, table); }
    mnl_attr_put_u32(nlh, RTA_PRIORITY, priority);

    int code = 0;
    firc_err_t err = nl_execute(r, nlh, &code, NULL, NULL);
    if (err != FIRC_OK) { return err; }
    if (code == 0 || code == ESRCH) { return FIRC_OK; }
    return firc_err_from_errno(code);
}

struct nlmsghdr *firc_rtnl_build_unreachable(void *buf, bool add, uint32_t seq, int family,
                                             uint32_t table, uint32_t priority,
                                             const uint8_t *dst, uint8_t prefix_len) {
    if (buf == NULL || dst == NULL) { return NULL; }
    size_t addr_len = (family == AF_INET) ? 4u : (family == AF_INET6 ? 16u : 0u);
    if (addr_len == 0 || prefix_len > addr_len * 8u) { return NULL; }

    uint16_t flags = add ? (uint16_t)(NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK)
                         : (uint16_t)(NLM_F_REQUEST | NLM_F_ACK);
    struct nlmsghdr *nlh = put_route_header((uint8_t *)buf, add ? RTM_NEWROUTE : RTM_DELROUTE,
                                            flags, seq, family, table, RTN_UNREACHABLE);
    /* Without dst_len and RTA_DST the request names the table's default route. */
    struct rtmsg *rtm = (struct rtmsg *)mnl_nlmsg_get_payload(nlh);
    rtm->rtm_dst_len = prefix_len;
    if (table >= 256) { mnl_attr_put_u32(nlh, RTA_TABLE, table); }
    mnl_attr_put_u32(nlh, RTA_PRIORITY, priority);
    mnl_attr_put(nlh, RTA_DST, addr_len, dst);
    return nlh;
}

firc_err_t firc_rtnl_route_add_unreachable(firc_rtnl_t *r, int family, uint32_t table,
                                           uint32_t priority, const uint8_t *dst,
                                           uint8_t prefix_len) {
    uint8_t buf[FIRC_RTNL_REQBUF];
    memset(buf, 0, sizeof(buf));
    struct nlmsghdr *nlh =
        firc_rtnl_build_unreachable(buf, true, ++r->seq, family, table, priority, dst, prefix_len);
    if (nlh == NULL) { return FIRC_ERR_INVAL; }

    int code = 0;
    firc_err_t err = nl_execute(r, nlh, &code, NULL, NULL);
    if (err != FIRC_OK) { return err; }
    if (code == 0) { return FIRC_OK; }
    if (code == EEXIST) {
        /* EEXIST: ours is adopted, an untagged reject replaced, a forwarding route refused. */
        bool found = false, ours = false;
        uint8_t type = RTN_UNSPEC;
        firc_err_t oerr = occupant_of(r, family, table, priority, dst, prefix_len, &found, &ours, &type);
        if (oerr != FIRC_OK) { return oerr; }
        bool rejecting = type == RTN_UNREACHABLE || type == RTN_BLACKHOLE || type == RTN_PROHIBIT;
        if (found && rejecting && ours) { return FIRC_OK; }
        if (found && !rejecting) {
            FIRC_WARN("a forwarding route holds the pool prefix at metric %u in table %u: the pool would be "
                      "routed, not rejected", priority, table);
            return FIRC_ERR_EXIST;
        }
        /* Gone in between: one more exclusive try; a second EEXIST fails. */
        memset(buf, 0, sizeof(buf));
        nlh = firc_rtnl_build_unreachable(buf, true, ++r->seq, family, table, priority, dst, prefix_len);
        if (nlh == NULL) { return FIRC_ERR_INVAL; }
        if (found) { nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_REPLACE | NLM_F_ACK; }
        err = nl_execute(r, nlh, &code, NULL, NULL);
        if (err != FIRC_OK) { return err; }
        if (code == 0) { return FIRC_OK; }
        if (code == EEXIST) {
            if (found) {
                FIRC_WARN("the reject route at the pool prefix, metric %u, table %u could not be replaced", priority,
                          table);
            } else {
                FIRC_WARN("the pool prefix at metric %u in table %u is held by a route the dump does not show; not "
                          "taken as ours", priority, table);
            }
            return FIRC_ERR_EXIST;
        }
        return firc_err_from_errno(code);
    }
    return firc_err_from_errno(code);
}

firc_err_t firc_rtnl_route_del_unreachable(firc_rtnl_t *r, int family, uint32_t table,
                                           uint32_t priority, const uint8_t *dst,
                                           uint8_t prefix_len) {
    uint8_t buf[FIRC_RTNL_REQBUF];
    memset(buf, 0, sizeof(buf));
    struct nlmsghdr *nlh =
        firc_rtnl_build_unreachable(buf, false, ++r->seq, family, table, priority, dst, prefix_len);
    if (nlh == NULL) { return FIRC_ERR_INVAL; }

    int code = 0;
    firc_err_t err = nl_execute(r, nlh, &code, NULL, NULL);
    if (err != FIRC_OK) { return err; }
    if (code == 0 || code == ESRCH || code == ENOENT) { return FIRC_OK; }
    return firc_err_from_errno(code);
}

firc_err_t firc_rtnl_route_add_iface(firc_rtnl_t *r, int family, uint32_t table, uint32_t priority,
                                 int oif, const uint8_t *gw, uint8_t gw_len, bool *unavailable) {
    *unavailable = false;
    uint8_t buf[FIRC_RTNL_REQBUF];
    memset(buf, 0, sizeof(buf));
    struct nlmsghdr *nlh = put_route_header(
        buf, RTM_NEWROUTE, NLM_F_REQUEST | NLM_F_CREATE | NLM_F_REPLACE | NLM_F_ACK, ++r->seq, family,
        table, RTN_UNICAST);
    if (table >= 256) { mnl_attr_put_u32(nlh, RTA_TABLE, table); }
    mnl_attr_put_u32(nlh, RTA_PRIORITY, priority);
    mnl_attr_put_u32(nlh, RTA_OIF, (uint32_t)oif);
    if (gw && gw_len > 0) { mnl_attr_put(nlh, RTA_GATEWAY, gw_len, gw); }

    int code = 0;
    firc_err_t err = nl_execute(r, nlh, &code, NULL, NULL);
    if (err != FIRC_OK) { return err; }
    if (code == ENODEV || code == ENETDOWN) {
        *unavailable = true;
        return FIRC_OK;
    }
    if (code == 0) { return FIRC_OK; }
    return firc_err_from_errno(code);
}

firc_err_t firc_rtnl_route_del_iface(firc_rtnl_t *r, int family, uint32_t table, uint32_t priority,
                                 int oif, const uint8_t *gw, uint8_t gw_len) {
    uint8_t buf[FIRC_RTNL_REQBUF];
    memset(buf, 0, sizeof(buf));
    struct nlmsghdr *nlh = put_route_header(buf, RTM_DELROUTE, NLM_F_REQUEST | NLM_F_ACK, ++r->seq,
                                            family, table, RTN_UNICAST);
    if (table >= 256) { mnl_attr_put_u32(nlh, RTA_TABLE, table); }
    mnl_attr_put_u32(nlh, RTA_PRIORITY, priority);
    mnl_attr_put_u32(nlh, RTA_OIF, (uint32_t)oif);
    if (gw && gw_len > 0) { mnl_attr_put(nlh, RTA_GATEWAY, gw_len, gw); }

    int code = 0;
    firc_err_t err = nl_execute(r, nlh, &code, NULL, NULL);
    if (err != FIRC_OK) { return err; }
    if (code == 0 || code == ESRCH) { return FIRC_OK; }
    return firc_err_from_errno(code);
}

#define FIRC_RTNL_DUMP_TRIES 3

typedef void (*dump_begin_fn)(void *ud, bool retry);

static firc_err_t dump_family(firc_rtnl_t *r, uint16_t msg_type, int family,
                            void (*cb)(const struct nlmsghdr *, void *), void *ud, dump_begin_fn begin) {
    firc_err_t err = FIRC_ERR_AGAIN;
    for (int attempt = 0; attempt < FIRC_RTNL_DUMP_TRIES && err == FIRC_ERR_AGAIN; attempt++) {
        if (begin != NULL) { begin(ud, attempt > 0); }
        uint8_t buf[FIRC_RTNL_REQBUF];
        memset(buf, 0, sizeof(buf));
        struct nlmsghdr *nlh = mnl_nlmsg_put_header(buf);
        nlh->nlmsg_type = msg_type;
        nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_DUMP;
        nlh->nlmsg_seq = ++r->seq;

        if (msg_type == RTM_GETRULE) {
            struct fib_rule_hdr *frh = mnl_nlmsg_put_extra_header(nlh, sizeof(*frh));
            memset(frh, 0, sizeof(*frh));
            frh->family = (uint8_t)family;
        } else if (msg_type == RTM_GETADDR) {
            struct ifaddrmsg *ifa = mnl_nlmsg_put_extra_header(nlh, sizeof(*ifa));
            memset(ifa, 0, sizeof(*ifa));
            ifa->ifa_family = (uint8_t)family;
        } else {
            struct rtmsg *rtm = mnl_nlmsg_put_extra_header(nlh, sizeof(*rtm));
            memset(rtm, 0, sizeof(*rtm));
            rtm->rtm_family = (uint8_t)family;
        }

        int code = 0;
        err = nl_execute(r, nlh, &code, cb, ud);
        if (err == FIRC_OK && code != 0) { err = firc_err_from_errno(code); }
    }
    return err;
}

typedef struct {
    firc_rtnl_t *r;
    int family;
} kept_ctx_t;

static void kept_begin(void *ud, bool retry) {
    (void)retry;
    const kept_ctx_t *ctx = ud;
    for (size_t i = 0; i < ctx->r->n_rules; i++) {
        if (ctx->r->rules[i].family == ctx->family) { ctx->r->rules[i].seen = false; }
    }
}

static void kept_scan_cb(const struct nlmsghdr *h, void *ud) {
    const kept_ctx_t *ctx = ud;
    if (h->nlmsg_type != RTM_NEWRULE || !payload_at_least(h, sizeof(struct fib_rule_hdr))) { return; }
    const struct fib_rule_hdr *frh = mnl_nlmsg_get_payload(h);
    if (frh->action != FR_ACT_TO_TBL) { return; }
    kept_rule_t k = {.family = ctx->family, .table = frh->table};
    firc_nlattr_iter_t it;
    const struct nlattr *a;
    if (!firc_nlattr_iter_init_nlmsg(&it, h, sizeof(struct fib_rule_hdr))) { return; }
    while (firc_nlattr_iter_next(&it, &a)) {
        uint16_t t = mnl_attr_get_type(a), len = mnl_attr_get_payload_len(a);
        if (t == FRA_IIFNAME) {
            snprintf(k.iif, sizeof(k.iif), "%.*s", (int)len, (const char *)mnl_attr_get_payload(a));
        } else if (len != 4) {
            continue;
        } else if (t == FRA_FWMARK) {
            k.mark = mnl_attr_get_u32(a);
        } else if (t == FRA_FWMASK) {
            k.mask = mnl_attr_get_u32(a);
        } else if (t == FRA_PRIORITY) {
            k.priority = mnl_attr_get_u32(a);
        } else if (t == FRA_TABLE) {
            k.table = mnl_attr_get_u32(a);
        }
    }
    for (size_t i = 0; i < ctx->r->n_rules; i++) {
        if (same_rule(&ctx->r->rules[i], &k)) { ctx->r->rules[i].seen = true; }
    }
}

firc_err_t firc_rtnl_put_back_rules(firc_rtnl_t *r, size_t *restored) {
    *restored = 0;
    if (r->n_rules == 0) { return FIRC_OK; }
    static const int fams[2] = {AF_INET, AF_INET6};
    firc_err_t err = FIRC_OK;
    for (size_t f = 0; f < 2; f++) {
        kept_ctx_t ctx = {.r = r, .family = fams[f]};
        firc_err_t e = dump_family(r, RTM_GETRULE, fams[f], kept_scan_cb, &ctx, kept_begin);
        bool known = e == FIRC_OK;
        for (size_t i = 0; known && i < r->n_rules; i++) {
            if (r->rules[i].family != fams[f] || r->rules[i].seen) { continue; }
            firc_err_t sent = rule_send(r, &r->rules[i]);
            if (sent == FIRC_OK) { (*restored)++; }
            if (sent != FIRC_OK && sent != FIRC_ERR_EXIST) { e = sent; }
        }
        if (err == FIRC_OK) { err = e; }
    }
    if (*restored > 0) {
        firc_lograte_say(&r->rules_gone, 60000, FIRC_LOG_WARN, NULL,
                         "something removed ip rules of firc, put back: %zu", *restored);
    }
    return err;
}

typedef struct link_ctx {
    bool found;
    unsigned flags;
} link_ctx_t;

static void link_msg_cb(const struct nlmsghdr *h, void *ud) {
    link_ctx_t *ctx = ud;
    if (h->nlmsg_type != RTM_NEWLINK || !payload_at_least(h, sizeof(struct ifinfomsg))) { return; }
    const struct ifinfomsg *ifi = mnl_nlmsg_get_payload(h);
    ctx->found = true;
    ctx->flags = ifi->ifi_flags;
}

static unsigned (*g_nametoindex)(const char *) = if_nametoindex;

void firc_rtnl_set_nametoindex_for_test(unsigned (*fn)(const char *name)) {
    g_nametoindex = fn != NULL ? fn : if_nametoindex;
}

firc_err_t firc_rtnl_link_by_name(firc_rtnl_t *r, const char *name, firc_link_info_t *out, bool *found) {
    *found = false;
    memset(out, 0, sizeof(*out));

    unsigned idx = g_nametoindex(name);
    if (idx == 0) { return FIRC_OK; }

    uint8_t buf[FIRC_RTNL_REQBUF];
    memset(buf, 0, sizeof(buf));
    struct nlmsghdr *nlh = mnl_nlmsg_put_header(buf);
    nlh->nlmsg_type = RTM_GETLINK;
    /* No NLM_F_ACK: this single-reply path would leave the ACK queued for the next request. */
    nlh->nlmsg_flags = NLM_F_REQUEST;
    nlh->nlmsg_seq = ++r->seq;
    struct ifinfomsg *ifi = mnl_nlmsg_put_extra_header(nlh, sizeof(*ifi));
    memset(ifi, 0, sizeof(*ifi));
    ifi->ifi_index = (int)idx;

    link_ctx_t ctx = {0};
    int code = 0;
    firc_err_t err = nl_execute(r, nlh, &code, link_msg_cb, &ctx);
    if (err != FIRC_OK) { return err; }
    if (code != 0 && code != ENODEV) { return firc_err_from_errno(code); }
    if (!ctx.found) { return FIRC_OK; }

    out->ifindex = (int)idx;
    out->up = (ctx.flags & IFF_UP) != 0;
    out->carrier = (ctx.flags & IFF_LOWER_UP) != 0;
    out->point_to_point = (ctx.flags & IFF_POINTOPOINT) != 0;
    *found = true;
    return FIRC_OK;
}

typedef struct {
    char *name;
    bool found;
} link_name_ctx_t;

static void link_name_cb(const struct nlmsghdr *h, void *ud) {
    link_name_ctx_t *ctx = ud;
    if (h->nlmsg_type != RTM_NEWLINK || !payload_at_least(h, sizeof(struct ifinfomsg))) { return; }
    firc_nlattr_iter_t it;
    const struct nlattr *attr;
    if (!firc_nlattr_iter_init_nlmsg(&it, h, sizeof(struct ifinfomsg))) { return; }
    while (firc_nlattr_iter_next(&it, &attr)) {
        if (mnl_attr_get_type(attr) != IFLA_IFNAME) { continue; }
        size_t len = mnl_attr_get_payload_len(attr);
        const char *p = mnl_attr_get_payload(attr);
        if (len == 0 || len > IF_NAMESIZE || memchr(p, 0, len) == NULL) { return; }
        memcpy(ctx->name, p, len);
        ctx->found = true;
        return;
    }
}

firc_err_t firc_rtnl_link_name(firc_rtnl_t *r, int ifindex, char name[IF_NAMESIZE], bool *found) {
    *found = false;
    uint8_t buf[FIRC_RTNL_REQBUF];
    memset(buf, 0, sizeof(buf));
    struct nlmsghdr *nlh = mnl_nlmsg_put_header(buf);
    nlh->nlmsg_type = RTM_GETLINK;
    nlh->nlmsg_flags = NLM_F_REQUEST;
    nlh->nlmsg_seq = ++r->seq;
    struct ifinfomsg *ifi = mnl_nlmsg_put_extra_header(nlh, sizeof(*ifi));
    memset(ifi, 0, sizeof(*ifi));
    ifi->ifi_index = ifindex;

    link_name_ctx_t ctx = {name, false};
    int code = 0;
    firc_err_t err = nl_execute(r, nlh, &code, link_name_cb, &ctx);
    if (err != FIRC_OK) { return err; }
    if (code != 0 && code != ENODEV) { return firc_err_from_errno(code); }
    *found = ctx.found;
    return FIRC_OK;
}

typedef struct {
    int *oifs;
    size_t cap;
    size_t n;
    size_t base;
    bool dropped_base;
    bool routed;
    bool all;
    bool dropped;
} defaults_ctx_t;

bool firc_rtnl_default_counts(uint8_t rtm_type, uint8_t protocol) {
    return rtm_type == RTN_UNICAST && protocol != FIRC_RTPROT;
}

static void default_oif(defaults_ctx_t *ctx, int oif) {
    if (ctx->all) {
        for (size_t i = 0; i < ctx->n; i++) {
            if (ctx->oifs[i] == oif) { return; }
        }
        if (ctx->n >= ctx->cap) {
            ctx->dropped = true;
            return;
        }
    }
    if (ctx->n < ctx->cap) { ctx->oifs[ctx->n] = oif; }
    ctx->n++;
}

static void defaults_cb(const struct nlmsghdr *h, void *ud) {
    defaults_ctx_t *ctx = ud;
    if (h->nlmsg_type != RTM_NEWROUTE || !payload_at_least(h, sizeof(struct rtmsg))) { return; }
    const struct rtmsg *rtm = mnl_nlmsg_get_payload(h);
    if ((!ctx->all && rtm->rtm_family != AF_INET) || rtm->rtm_dst_len != 0) { return; }
    if (ctx->routed && !firc_rtnl_default_counts(rtm->rtm_type, rtm->rtm_protocol)) { return; }
    uint32_t table = rtm->rtm_table;
    int oif = 0;
    const struct nlattr *multi = NULL;
    firc_nlattr_iter_t it;
    const struct nlattr *attr;
    if (!firc_nlattr_iter_init_nlmsg(&it, h, sizeof(struct rtmsg))) { return; }
    while (firc_nlattr_iter_next(&it, &attr)) {
        uint16_t type = mnl_attr_get_type(attr);
        if (type == RTA_TABLE && mnl_attr_get_payload_len(attr) == 4) {
            table = *(const uint32_t *)mnl_attr_get_payload(attr);
        } else if (type == RTA_OIF && mnl_attr_get_payload_len(attr) == 4) {
            oif = (int)*(const uint32_t *)mnl_attr_get_payload(attr);
        } else if (type == RTA_MULTIPATH) {
            multi = attr;
        }
    }
    if (!ctx->all && table != RT_TABLE_MAIN) { return; }
    if (oif > 0) { default_oif(ctx, oif); }
    if (multi == NULL) { return; }
    const struct rtnexthop *nh = mnl_attr_get_payload(multi);
    size_t left = mnl_attr_get_payload_len(multi);
    while (left >= sizeof(*nh) && nh->rtnh_len >= sizeof(*nh) && (size_t)nh->rtnh_len <= left) {
        if (nh->rtnh_ifindex > 0) { default_oif(ctx, nh->rtnh_ifindex); }
        size_t step = (size_t)RTNH_ALIGN(nh->rtnh_len);
        if (step == 0 || step > left) { break; }
        left -= step;
        nh = (const struct rtnexthop *)(const void *)((const char *)nh + step);
    }
}

static void defaults_begin(void *ud, bool retry) {
    defaults_ctx_t *ctx = ud;
    if (retry) {
        ctx->n = ctx->base;
        ctx->dropped = ctx->dropped_base;
    }
}

static firc_err_t main_defaults(firc_rtnl_t *r, int *oifs, size_t cap, size_t *n, bool routed) {
    defaults_ctx_t ctx = {.oifs = oifs, .cap = cap, .routed = routed};
    firc_err_t err = dump_family(r, RTM_GETROUTE, AF_INET, defaults_cb, &ctx, defaults_begin);
    *n = err == FIRC_OK ? ctx.n : 0;
    return err;
}

firc_err_t firc_rtnl_default_oifs(firc_rtnl_t *r, int *oifs, size_t cap, size_t *n) {
    defaults_ctx_t ctx = {.oifs = oifs, .cap = cap, .routed = true, .all = true};
    *n = 0;
    firc_err_t err = dump_family(r, RTM_GETROUTE, AF_INET, defaults_cb, &ctx, defaults_begin);
    if (err != FIRC_OK) { return err; }
    ctx.base = ctx.n;
    ctx.dropped_base = ctx.dropped;
    err = dump_family(r, RTM_GETROUTE, AF_INET6, defaults_cb, &ctx, defaults_begin);
    if (err != FIRC_OK) { return err; }
    if (ctx.dropped) {
        firc_lograte_say(&r->defaults_dropped, 600000, FIRC_LOG_WARN, NULL,
                         "default routes name more than %zu devices, the rest are not read", cap);
    }
    *n = ctx.n;
    return FIRC_OK;
}

firc_err_t firc_rtnl_main_defaults(firc_rtnl_t *r, int *oifs, size_t cap, size_t *n) {
    return main_defaults(r, oifs, cap, n, false);
}

firc_err_t firc_rtnl_main_routed_defaults(firc_rtnl_t *r, int *oifs, size_t cap, size_t *n) {
    return main_defaults(r, oifs, cap, n, true);
}

typedef struct gw_ctx {
    int want_oif;
    bool found;
    bool saw_gatewayless;
    bool in_main;
    uint32_t priority; /* metric */
    uint8_t gw[16];
    uint8_t gw_len;
} gw_ctx_t;

/* IPv4 ECMP keeps next hops only in RTA_MULTIPATH, none at the top level. */
static bool multipath_gw(const struct nlattr *attr, int want_oif, uint8_t *gw, uint8_t *gw_len) {
    const void *p = mnl_attr_get_payload(attr);
    size_t left = mnl_attr_get_payload_len(attr);
    const struct rtnexthop *nh = p;
    while (left >= sizeof(*nh) && nh->rtnh_len >= sizeof(*nh) && (size_t)nh->rtnh_len <= left) {
        if (nh->rtnh_ifindex == want_oif) {
            const struct nlattr *a = (const struct nlattr *)(const void *)((const char *)nh + sizeof(*nh));
            int alen = (int)(nh->rtnh_len - sizeof(*nh));
            while (mnl_attr_ok(a, alen)) {
                uint16_t len = mnl_attr_get_payload_len(a);
                if (mnl_attr_get_type(a) == RTA_GATEWAY && (len == 4 || len == 16)) {
                    memcpy(gw, mnl_attr_get_payload(a), len);
                    *gw_len = (uint8_t)len;
                    return true;
                }
                int step = (int)MNL_ALIGN(a->nla_len);
                if (step <= 0) { break; }
                alen -= step;
                a = (const struct nlattr *)(const void *)((const char *)a + step);
            }
        }
        size_t step = (size_t)RTNH_ALIGN(nh->rtnh_len);
        if (step == 0 || step > left) { break; }
        left -= step;
        nh = (const struct rtnexthop *)(const void *)((const char *)nh + step);
    }
    return false;
}

/* Dump order is no ranking: every default is compared, main first, then lowest metric; ours are skipped. */
static void gw_msg_cb(const struct nlmsghdr *h, void *ud) {
    gw_ctx_t *ctx = ud;
    if (h->nlmsg_type != RTM_NEWROUTE) { return; }
    if (!payload_at_least(h, sizeof(struct rtmsg))) { return; }
    const struct rtmsg *rtm = mnl_nlmsg_get_payload(h);
    if (rtm->rtm_protocol == FIRC_RTPROT) { return; }
    if (rtm->rtm_dst_len != 0 || rtm->rtm_type != RTN_UNICAST) { return; }

    int oif = -1;
    uint8_t gw[16] = {0};
    uint8_t gwlen = 0;
    uint32_t table = rtm->rtm_table, priority = 0;

    firc_nlattr_iter_t attr_it;
    const struct nlattr *attr;
    if (!firc_nlattr_iter_init_nlmsg(&attr_it, h, sizeof(struct rtmsg))) { return; }
    while (firc_nlattr_iter_next(&attr_it, &attr)) {
        switch (mnl_attr_get_type(attr)) {
        case RTA_OIF:
            if (mnl_attr_get_payload_len(attr) == 4) {
                oif = (int)*(const uint32_t *)mnl_attr_get_payload(attr);
            }
            break;
        case RTA_GATEWAY: {
            uint16_t len = mnl_attr_get_payload_len(attr);
            if (len == 4 || len == 16) {
                memcpy(gw, mnl_attr_get_payload(attr), len);
                gwlen = (uint8_t)len;
            }
            break;
        }
        case RTA_TABLE:
            if (mnl_attr_get_payload_len(attr) == 4) { table = *(const uint32_t *)mnl_attr_get_payload(attr); }
            break;
        case RTA_PRIORITY:
            if (mnl_attr_get_payload_len(attr) == 4) { priority = *(const uint32_t *)mnl_attr_get_payload(attr); }
            break;
        case RTA_MULTIPATH:
            if (multipath_gw(attr, ctx->want_oif, gw, &gwlen)) { oif = ctx->want_oif; }
            break;
        default:
            break;
        }
    }
    if (oif != ctx->want_oif) { return; }
    if (gwlen == 0) {
        ctx->saw_gatewayless = true;
        return;
    }

    bool in_main = table == RT_TABLE_MAIN;
    bool better = !ctx->found || (in_main && !ctx->in_main) || (in_main == ctx->in_main && priority < ctx->priority);
    if (!better) { return; }
    memcpy(ctx->gw, gw, gwlen);
    ctx->gw_len = gwlen;
    ctx->in_main = in_main;
    ctx->priority = priority;
    ctx->found = true;
}

firc_err_t firc_rtnl_gateway_for_iface(firc_rtnl_t *r, int family, int ifindex, bool *found, uint8_t *gw,
                                       uint8_t *gw_len) {
    bool ignored = false;
    return firc_rtnl_gateway_for_iface2(r, family, ifindex, found, gw, gw_len, &ignored);
}

static void gw_begin(void *ud, bool retry) {
    gw_ctx_t *ctx = ud;
    if (retry) { *ctx = (gw_ctx_t){.want_oif = ctx->want_oif}; }
}

firc_err_t firc_rtnl_gateway_for_iface2(firc_rtnl_t *r, int family, int ifindex, bool *found, uint8_t *gw,
                                        uint8_t *gw_len, bool *gatewayless) {
    *found = false;
    *gatewayless = false;
    gw_ctx_t ctx = {.want_oif = ifindex};
    firc_err_t err = dump_family(r, RTM_GETROUTE, family, gw_msg_cb, &ctx, gw_begin);
    if (err != FIRC_OK) { return err; }

    if (ctx.found) {
        memcpy(gw, ctx.gw, ctx.gw_len);
        *gw_len = ctx.gw_len;
        *found = true;
    } else {
        *gatewayless = ctx.saw_gatewayless;
    }
    return FIRC_OK;
}

typedef struct used_set {
    uint32_t *vals;
    size_t n, cap;
} used_set_t;

static bool used_set_contains(const used_set_t *s, uint32_t v) {
    for (size_t i = 0; i < s->n; i++) {
        if (s->vals[i] == v) { return true; }
    }
    return false;
}

static void used_set_add(used_set_t *s, uint32_t v) {
    if (used_set_contains(s, v)) { return; }
    if (s->n + 1 > s->cap) {
        size_t newcap = s->cap == 0 ? 32 : s->cap * 2;
        uint32_t *tmp = realloc(s->vals, newcap * sizeof(*tmp));
        if (!tmp) { return; }
        s->vals = tmp;
        s->cap = newcap;
    }
    s->vals[s->n++] = v;
}

typedef struct scan_ctx {
    used_set_t marks;
    used_set_t tables;
} scan_ctx_t;

static void rule_scan_cb(const struct nlmsghdr *h, void *ud) {
    scan_ctx_t *ctx = ud;
    if (h->nlmsg_type != RTM_NEWRULE || !payload_at_least(h, sizeof(struct fib_rule_hdr))) { return; }
    const struct fib_rule_hdr *frh = mnl_nlmsg_get_payload(h);
    used_set_add(&ctx->tables, frh->table);

    firc_nlattr_iter_t attr_it;
    const struct nlattr *attr;
    if (!firc_nlattr_iter_init_nlmsg(&attr_it, h, sizeof(struct fib_rule_hdr))) { return; }
    while (firc_nlattr_iter_next(&attr_it, &attr)) {
        uint16_t type = mnl_attr_get_type(attr);
        if (type == FRA_FWMARK && mnl_attr_get_payload_len(attr) == 4) {
            used_set_add(&ctx->marks, *(const uint32_t *)mnl_attr_get_payload(attr));
        } else if (type == FRA_TABLE && mnl_attr_get_payload_len(attr) == 4) {
            used_set_add(&ctx->tables, *(const uint32_t *)mnl_attr_get_payload(attr));
        }
    }
}

static void route_scan_cb(const struct nlmsghdr *h, void *ud) {
    scan_ctx_t *ctx = ud;
    if (h->nlmsg_type != RTM_NEWROUTE || !payload_at_least(h, sizeof(struct rtmsg))) { return; }
    const struct rtmsg *rtm = mnl_nlmsg_get_payload(h);
    used_set_add(&ctx->tables, rtm->rtm_table);

    firc_nlattr_iter_t attr_it;
    const struct nlattr *attr;
    if (!firc_nlattr_iter_init_nlmsg(&attr_it, h, sizeof(struct rtmsg))) { return; }
    while (firc_nlattr_iter_next(&attr_it, &attr)) {
        if (mnl_attr_get_type(attr) == RTA_TABLE && mnl_attr_get_payload_len(attr) == 4) {
            used_set_add(&ctx->tables, *(const uint32_t *)mnl_attr_get_payload(attr));
        }
    }
}

typedef struct v6_addr_ctx {
    int ifindex;
    bool found;
} v6_addr_ctx_t;

static void v6_addr_cb(const struct nlmsghdr *h, void *ud) {
    v6_addr_ctx_t *ctx = ud;
    if (h->nlmsg_type != RTM_NEWADDR || !payload_at_least(h, sizeof(struct ifaddrmsg))) { return; }
    const struct ifaddrmsg *ifa = mnl_nlmsg_get_payload(h);
    if (ifa->ifa_family != AF_INET6 || (int)ifa->ifa_index != ctx->ifindex) { return; }
    if (ifa->ifa_scope != RT_SCOPE_UNIVERSE) { return; }
    if ((ifa->ifa_flags & (IFA_F_TENTATIVE | IFA_F_DADFAILED)) != 0) { return; }
    ctx->found = true;
}

static void v6_addr_begin(void *ud, bool retry) {
    (void)retry;
    ((v6_addr_ctx_t *)ud)->found = false;
}

firc_err_t firc_rtnl_iface_carries_v6(firc_rtnl_t *r, int ifindex, bool *carries) {
    *carries = false;
    v6_addr_ctx_t ctx = {.ifindex = ifindex};
    firc_err_t err = dump_family(r, RTM_GETADDR, AF_INET6, v6_addr_cb, &ctx, v6_addr_begin);
    if (err != FIRC_OK) { return err; }
    if (ctx.found) {
        *carries = true;
        return FIRC_OK;
    }
    bool found = false, gatewayless = false;
    uint8_t gw[16];
    uint8_t gw_len = 0;
    err = firc_rtnl_gateway_for_iface2(r, AF_INET6, ifindex, &found, gw, &gw_len, &gatewayless);
    if (err != FIRC_OK) { return err; }
    *carries = found || gatewayless;
    return FIRC_OK;
}

typedef struct stale_rule {
    int family;
    uint32_t mark, mask, table, priority;
} stale_rule_t;

typedef struct stale_ctx {
    stale_rule_t *v;
    size_t n, cap, base;
    int family;
    bool guards;
    bool oom, base_oom;
} stale_ctx_t;

static void stale_scan_cb(const struct nlmsghdr *h, void *ud) {
    stale_ctx_t *ctx = ud;
    if (h->nlmsg_type != RTM_NEWRULE || !payload_at_least(h, sizeof(struct fib_rule_hdr))) { return; }
    const struct fib_rule_hdr *frh = mnl_nlmsg_get_payload(h);

    uint32_t mark = 0, mask = 0, priority = 0, table = frh->table;
    bool have_mask = false, have_priority = false;

    firc_nlattr_iter_t it;
    const struct nlattr *a;
    if (!firc_nlattr_iter_init_nlmsg(&it, h, sizeof(struct fib_rule_hdr))) { return; }
    while (firc_nlattr_iter_next(&it, &a)) {
        uint16_t t = mnl_attr_get_type(a);
        if (mnl_attr_get_payload_len(a) != 4) { continue; }
        uint32_t v = *(const uint32_t *)mnl_attr_get_payload(a);
        if (t == FRA_FWMARK) {
            mark = v;
        } else if (t == FRA_FWMASK) {
            mask = v;
            have_mask = true;
        } else if (t == FRA_PRIORITY) {
            priority = v;
            have_priority = true;
        } else if (t == FRA_TABLE) {
            table = v;
        }
    }

    if (!have_mask || !have_priority) { return; }
    bool guard = mask == FIRC_MARK_WRITE_MASK && priority == FIRC_RULE_PRIORITY_GUARD;
    bool route = mask == FIRC_MARK_GROUP_MASK &&
                 (priority == FIRC_RULE_PRIORITY || priority == FIRC_RULE_PRIORITY_REPLY ||
                  priority == FIRC_RULE_PRIORITY_TUNNEL);
    if (ctx->guards ? !guard : !route) { return; }

    if (ctx->n == ctx->cap) {
        size_t cap = ctx->cap ? ctx->cap * 2 : 8;
        stale_rule_t *v = realloc(ctx->v, cap * sizeof(*v));
        if (v == NULL) {
            ctx->oom = true;
            return;
        }
        ctx->v = v;
        ctx->cap = cap;
    }
    ctx->v[ctx->n++] = (stale_rule_t){ctx->family, mark, mask, table, priority};
}

static void stale_begin(void *ud, bool retry) {
    stale_ctx_t *ctx = ud;
    if (retry) {
        ctx->n = ctx->base;
        ctx->oom = ctx->base_oom;
    } else {
        ctx->base = ctx->n;
        ctx->base_oom = ctx->oom;
    }
}

static firc_err_t flush_stale_tables(firc_rtnl_t *r, const stale_ctx_t *ctx, const bool *gone);

firc_err_t firc_rtnl_clean_stale_rules(firc_rtnl_t *r, size_t *removed) {
    if (removed != NULL) { *removed = 0; }
    if (r == NULL) { return FIRC_ERR_INVAL; }

    stale_ctx_t ctx = {0};
    firc_err_t err = FIRC_OK;
    const int fams[2] = {AF_INET, AF_INET6};
    for (size_t i = 0; i < 2 && err == FIRC_OK; i++) {
        ctx.family = fams[i];
        err = dump_family(r, RTM_GETRULE, fams[i], stale_scan_cb, &ctx, stale_begin);
    }
    if (err == FIRC_OK && ctx.oom) { err = FIRC_ERR_NOMEM; }

    bool *gone = NULL;
    if (err == FIRC_OK && ctx.n > 0) {
        gone = calloc(ctx.n, sizeof(*gone));
        if (gone == NULL) { err = FIRC_ERR_NOMEM; }
    }
    if (err == FIRC_OK) {
        bool any_table = false;
        for (size_t i = 0; i < ctx.n; i++) {
            const stale_rule_t *sr = &ctx.v[i];
            firc_err_t e = firc_rtnl_rule_del(r, sr->family, sr->mark, sr->mask, sr->table,
                                              sr->priority);
            if (e != FIRC_OK) {
                err = e;
                continue;
            }
            gone[i] = true;
            any_table = any_table || sr->priority != FIRC_RULE_PRIORITY_REPLY;
            if (removed != NULL) { (*removed)++; }
        }
        if (any_table) {
            firc_err_t e = flush_stale_tables(r, &ctx, gone);
            if (err == FIRC_OK) { err = e; }
        }
    }
    free(gone);
    free(ctx.v);
    return err;
}

firc_err_t firc_rtnl_drop_guards(firc_rtnl_t *r) {
    if (r == NULL) { return FIRC_ERR_INVAL; }
    stale_ctx_t ctx = {.family = AF_INET, .guards = true};
    firc_err_t err = dump_family(r, RTM_GETRULE, AF_INET, stale_scan_cb, &ctx, stale_begin);
    if (err == FIRC_OK && ctx.oom) { err = FIRC_ERR_NOMEM; }
    for (size_t i = 0; i < ctx.n; i++) {
        const stale_rule_t *g = &ctx.v[i];
        firc_err_t e = firc_rtnl_rule_del(r, AF_INET, g->mark, g->mask, g->table, g->priority);
        if (e != FIRC_OK) { err = e; }
    }
    free(ctx.v);
    return err;
}

typedef struct {
    int family;
    uint32_t table, priority, oif; /* oif 0: none reported */
    uint8_t rtm_type, protocol, scope, dst_len;
    uint8_t dst[16];
    uint8_t gw_len; /* 0: no gateway */
    uint8_t gw[16];
} seen_route_t;

typedef struct {
    seen_route_t *v;
    size_t n, cap, base;
    bool oom, base_oom;
} routes_ctx_t;

static void routes_begin(void *ud, bool retry) {
    routes_ctx_t *ctx = ud;
    if (retry) {
        ctx->n = ctx->base;
        ctx->oom = ctx->base_oom;
    } else {
        ctx->base = ctx->n;
        ctx->base_oom = ctx->oom;
    }
}

static void push_route(routes_ctx_t *ctx, const seen_route_t *o) {
    if (ctx->n == ctx->cap) {
        size_t cap = ctx->cap ? ctx->cap * 2 : 16;
        seen_route_t *v = realloc(ctx->v, cap * sizeof(*v));
        if (v == NULL) {
            ctx->oom = true;
            return;
        }
        ctx->v = v;
        ctx->cap = cap;
    }
    ctx->v[ctx->n++] = *o;
}

static void routes_scan_cb(const struct nlmsghdr *h, void *ud) {
    routes_ctx_t *ctx = ud;
    if (h->nlmsg_type != RTM_NEWROUTE || !payload_at_least(h, sizeof(struct rtmsg))) { return; }
    const struct rtmsg *rtm = mnl_nlmsg_get_payload(h);
    size_t addr_len = rtm->rtm_family == AF_INET ? 4 : rtm->rtm_family == AF_INET6 ? 16 : 0;
    if (addr_len == 0) { return; }

    seen_route_t o;
    memset(&o, 0, sizeof(o));
    o.family = rtm->rtm_family;
    o.table = rtm->rtm_table;
    o.rtm_type = rtm->rtm_type;
    o.protocol = rtm->rtm_protocol;
    o.scope = rtm->rtm_scope;
    o.dst_len = rtm->rtm_dst_len;
    firc_nlattr_iter_t it;
    const struct nlattr *a;
    if (!firc_nlattr_iter_init_nlmsg(&it, h, sizeof(struct rtmsg))) { return; }
    while (firc_nlattr_iter_next(&it, &a)) {
        uint16_t t = mnl_attr_get_type(a);
        uint16_t len = mnl_attr_get_payload_len(a);
        if (t == RTA_TABLE && len == 4) {
            o.table = *(const uint32_t *)mnl_attr_get_payload(a);
        } else if (t == RTA_PRIORITY && len == 4) {
            o.priority = *(const uint32_t *)mnl_attr_get_payload(a);
        } else if (t == RTA_DST && len == addr_len) {
            memcpy(o.dst, mnl_attr_get_payload(a), addr_len);
        } else if (t == RTA_OIF && len == 4) {
            o.oif = *(const uint32_t *)mnl_attr_get_payload(a);
        } else if (t == RTA_GATEWAY && len == addr_len) {
            memcpy(o.gw, mnl_attr_get_payload(a), addr_len);
            o.gw_len = (uint8_t)addr_len;
        }
    }
    push_route(ctx, &o);
}

static firc_err_t dump_routes(firc_rtnl_t *r, routes_ctx_t *ctx) {
    firc_err_t err = dump_family(r, RTM_GETROUTE, AF_INET, routes_scan_cb, ctx, routes_begin);
    if (err == FIRC_OK) { err = dump_family(r, RTM_GETROUTE, AF_INET6, routes_scan_cb, ctx, routes_begin); }
    if (err == FIRC_OK && ctx->oom) { err = FIRC_ERR_NOMEM; }
    return err;
}

static bool leaves_as_main_does(const routes_ctx_t *routes, uint32_t table) {
    for (size_t i = 0; i < routes->n; i++) {
        const seen_route_t *g = &routes->v[i];
        if (g->table != table || g->dst_len != 0 || g->oif == 0) { continue; }
        for (size_t j = 0; j < routes->n; j++) {
            const seen_route_t *m = &routes->v[j];
            if (m->table == RT_TABLE_MAIN && m->dst_len == 0 && m->oif == g->oif) { return true; }
        }
    }
    return false;
}

firc_err_t firc_rtnl_guard_groups(firc_rtnl_t *r) {
    if (r == NULL) { return FIRC_ERR_INVAL; }
    stale_ctx_t ctx = {.family = AF_INET};
    firc_err_t err = dump_family(r, RTM_GETRULE, AF_INET, stale_scan_cb, &ctx, stale_begin);
    routes_ctx_t routes = {0};
    if (err == FIRC_OK) { err = dump_family(r, RTM_GETROUTE, AF_INET, routes_scan_cb, &routes, routes_begin); }
    if (err == FIRC_OK && (ctx.oom || routes.oom)) { err = FIRC_ERR_NOMEM; }
    for (size_t i = 0; i < ctx.n; i++) {
        if (ctx.v[i].priority != FIRC_RULE_PRIORITY || leaves_as_main_does(&routes, ctx.v[i].table)) { continue; }
        uint8_t buf[FIRC_RTNL_REQBUF];
        memset(buf, 0, sizeof(buf));
        struct nlmsghdr *nlh = firc_rtnl_build_rule(buf, true, ++r->seq, AF_INET, ctx.v[i].mark | FIRC_MARK_HANDLED,
                                                    FIRC_MARK_WRITE_MASK, RT_TABLE_UNSPEC, FIRC_RULE_PRIORITY_GUARD);
        ((struct fib_rule_hdr *)mnl_nlmsg_get_payload(nlh))->action = FR_ACT_BLACKHOLE;
        int code = 0;
        firc_err_t e = nl_execute(r, nlh, &code, NULL, NULL);
        if (e == FIRC_OK && code != 0 && code != EEXIST) { e = firc_err_from_errno(code); }
        if (e != FIRC_OK) { err = e; }
    }
    free(ctx.v);
    free(routes.v);
    return err;
}

/* Names type, scope and next hop: an IPv6 delete otherwise takes the first route at the key. */
static firc_err_t del_seen_route(firc_rtnl_t *r, const seen_route_t *o, bool *deleted) {
    *deleted = false;
    uint8_t buf[FIRC_RTNL_REQBUF];
    memset(buf, 0, sizeof(buf));
    struct nlmsghdr *nlh = put_route_header(buf, RTM_DELROUTE, NLM_F_REQUEST | NLM_F_ACK, ++r->seq, o->family,
                                            o->table, o->rtm_type);
    struct rtmsg *rtm = mnl_nlmsg_get_payload(nlh);
    rtm->rtm_dst_len = o->dst_len;
    rtm->rtm_scope = o->scope; /* IPv4 matches the scope on a delete: as dumped, or nothing matches */
    rtm->rtm_protocol = o->protocol;
    if (o->table >= 256) { mnl_attr_put_u32(nlh, RTA_TABLE, o->table); }
    mnl_attr_put_u32(nlh, RTA_PRIORITY, o->priority);
    if (o->dst_len != 0) { mnl_attr_put(nlh, RTA_DST, o->family == AF_INET ? 4 : 16, o->dst); }
    if (o->oif != 0) { mnl_attr_put_u32(nlh, RTA_OIF, o->oif); }
    if (o->gw_len != 0) { mnl_attr_put(nlh, RTA_GATEWAY, o->gw_len, o->gw); }
    int code = 0;
    firc_err_t err = nl_execute(r, nlh, &code, NULL, NULL);
    if (err != FIRC_OK) { return err; }
    if (code == 0) {
        *deleted = true;
        return FIRC_OK;
    }
    if (code == ESRCH || code == ENOENT) { return FIRC_OK; }
    return firc_err_from_errno(code);
}

static firc_err_t flush_stale_tables(firc_rtnl_t *r, const stale_ctx_t *ctx, const bool *gone) {
    routes_ctx_t routes = {0};
    firc_err_t err = dump_routes(r, &routes);
    size_t n = err == FIRC_OK ? routes.n : 0;
    for (size_t i = 0; i < n; i++) {
        const seen_route_t *o = &routes.v[i];
        if (o->protocol != FIRC_RTPROT) { continue; }
        bool stale = false;
        for (size_t j = 0; j < ctx->n && !stale; j++) {
            const stale_rule_t *sr = &ctx->v[j];
            stale = gone[j] && sr->priority != FIRC_RULE_PRIORITY_REPLY && sr->family == o->family &&
                    sr->table == o->table;
        }
        if (!stale) { continue; }
        bool deleted = false;
        firc_err_t e = del_seen_route(r, o, &deleted);
        if (e != FIRC_OK) { err = e; }
    }
    free(routes.v);
    return err;
}

static bool is_pool_route(const seen_route_t *o) {
    return o->protocol == FIRC_RTPROT && o->rtm_type == RTN_UNREACHABLE && o->table == RT_TABLE_MAIN;
}

static bool copies_a_pool_route(const routes_ctx_t *pools, const seen_route_t *c) {
    if (c->protocol != RTPROT_BOOT || c->rtm_type != RTN_UNREACHABLE || c->table == RT_TABLE_MAIN) { return false; }
    for (size_t i = 0; i < pools->n; i++) {
        const seen_route_t *o = &pools->v[i];
        if (o->family == c->family && o->priority == c->priority && o->dst_len == c->dst_len &&
            memcmp(o->dst, c->dst, sizeof(o->dst)) == 0) {
            return true;
        }
    }
    return false;
}

typedef enum { PURGE_COPIES, PURGE_POOL, PURGE_TAGGED } purge_what_t;

static firc_err_t purge_routes(firc_rtnl_t *r, const routes_ctx_t *seen, const routes_ctx_t *pools, purge_what_t what,
                               size_t *removed) {
    firc_err_t err = FIRC_OK;
    for (size_t i = 0; i < seen->n; i++) {
        const seen_route_t *o = &seen->v[i];
        bool pool = is_pool_route(o);
        bool take = what == PURGE_COPIES ? copies_a_pool_route(pools, o)
                    : what == PURGE_POOL ? pool
                                         : o->protocol == FIRC_RTPROT && !pool;
        if (!take) { continue; }
        bool deleted = false;
        firc_err_t e = del_seen_route(r, o, &deleted);
        if (e != FIRC_OK) {
            err = e;
        } else if (deleted) {
            (*removed)++;
        }
    }
    return err;
}

firc_err_t firc_rtnl_purge_tagged_routes(firc_rtnl_t *r, const firc_rtnl_pool_t *pools, size_t n_pools,
                                         size_t *removed, size_t *left) {
    size_t gone = 0, stay = 0;
    if (removed != NULL) { *removed = 0; }
    if (left != NULL) { *left = 0; }
    if (r == NULL) { return FIRC_ERR_INVAL; }
    routes_ctx_t ours = {0}, known = {0};
    for (size_t i = 0; i < n_pools; i++) {
        seen_route_t o = {.family = pools[i].base.len == 4 ? AF_INET : AF_INET6, .priority = pools[i].metric,
                          .dst_len = pools[i].prefix_len};
        memcpy(o.dst, pools[i].base.b, pools[i].base.len);
        push_route(&known, &o);
    }
    firc_err_t err = dump_routes(r, &ours);
    for (size_t i = 0; i < ours.n; i++) {
        if (is_pool_route(&ours.v[i])) { push_route(&known, &ours.v[i]); }
    }
    if (err == FIRC_OK && known.oom) { err = FIRC_ERR_NOMEM; }
    if (err == FIRC_OK) {
        firc_err_t copies = purge_routes(r, &ours, &known, PURGE_COPIES, &gone);
        err = purge_routes(r, &ours, &known, PURGE_TAGGED, &gone);
        firc_err_t pool = copies == FIRC_OK ? purge_routes(r, &ours, &known, PURGE_POOL, &gone) : copies;
        if (err == FIRC_OK) { err = pool; }
    }
    size_t late;
    do {
        late = 0;
        stay = 0;
        routes_ctx_t after = {0};
        firc_err_t e = dump_routes(r, &after);
        if (e == FIRC_OK && err == FIRC_OK) { e = purge_routes(r, &after, &known, PURGE_COPIES, &late); }
        if (err == FIRC_OK) { err = e; }
        for (size_t i = 0; i < after.n; i++) { stay += after.v[i].protocol == FIRC_RTPROT; }
        free(after.v);
        gone += late;
    } while (late > 0);
    free(ours.v);
    free(known.v);
    if (removed != NULL) { *removed = gone; }
    if (left != NULL) { *left = stay; }
    return err;
}

/* Any tagged route makes the key ours; any forwarding route makes it forwarding. */
static firc_err_t occupant_of(firc_rtnl_t *r, int family, uint32_t table, uint32_t priority, const uint8_t *dst,
                              uint8_t prefix_len, bool *found, bool *ours, uint8_t *rtm_type) {
    *found = false;
    *ours = false;
    *rtm_type = RTN_UNSPEC;
    routes_ctx_t ctx = {0};
    firc_err_t err = dump_family(r, RTM_GETROUTE, family, routes_scan_cb, &ctx, routes_begin);
    if (err == FIRC_OK && ctx.oom) { err = FIRC_ERR_NOMEM; }
    if (err == FIRC_OK) {
        size_t addr_len = family == AF_INET ? 4 : 16;
        for (size_t i = 0; i < ctx.n; i++) {
            const seen_route_t *o = &ctx.v[i];
            if (o->table != table || o->priority != priority || o->dst_len != prefix_len ||
                memcmp(o->dst, dst, addr_len) != 0) {
                continue;
            }
            bool forwards = o->rtm_type != RTN_UNREACHABLE && o->rtm_type != RTN_BLACKHOLE &&
                            o->rtm_type != RTN_PROHIBIT;
            if (!*found || forwards) { *rtm_type = o->rtm_type; }
            *found = true;
            if (o->protocol == FIRC_RTPROT) { *ours = true; }
        }
    }
    free(ctx.v);
    return err;
}

void firc_rtnl_forget_mark_field(firc_rtnl_t *r, const char *owner) {
    if (r == NULL || owner == NULL) { return; }
    for (size_t i = 0; i < r->n_hints; i++) {
        if (strcmp(r->hints[i].owner, owner) != 0) { continue; }
        r->hints[i] = r->hints[--r->n_hints];
        notify_fields(r);
        return;
    }
}

firc_err_t firc_rtnl_alloc_mark_field(firc_rtnl_t *r, uint32_t *out_field) {
    return firc_rtnl_alloc_mark_field_for(r, NULL, out_field);
}

firc_err_t firc_rtnl_alloc_mark_field_for(firc_rtnl_t *r, const char *owner, uint32_t *out_field) {
    scan_ctx_t ctx = {0};

    firc_err_t err = dump_family(r, RTM_GETRULE, AF_INET, rule_scan_cb, &ctx, NULL);
    if (err == FIRC_OK) { err = dump_family(r, RTM_GETRULE, AF_INET6, rule_scan_cb, &ctx, NULL); }

    if (err == FIRC_OK) {
        /* Only the group field of an existing rule's mark counts. */
        bool taken[FIRC_MARK_MAX_GROUPS + 1] = {false};
        uint32_t want = hint_for(r, owner);
        for (size_t i = 0; i < ctx.marks.n; i++) {
            uint32_t f = (ctx.marks.vals[i] & FIRC_MARK_GROUP_MASK) >> FIRC_MARK_GROUP_SHIFT;
            if (f >= 1 && f <= FIRC_MARK_MAX_GROUPS && f != want) { taken[f] = true; }
        }
        /* Every other owner's field is reserved, live or not, so an added group cannot take it. */
        for (size_t i = 0; i < r->n_hints; i++) {
            uint32_t h = r->hints[i].field;
            if (owner != NULL && strcmp(r->hints[i].owner, owner) == 0) { continue; }
            if (h >= 1 && h <= FIRC_MARK_MAX_GROUPS) { taken[h] = true; }
        }

        uint32_t f = 0;
        if (want >= 1 && want <= FIRC_MARK_MAX_GROUPS && !taken[want]) {
            f = want;
        } else {
            for (f = 1; f <= FIRC_MARK_MAX_GROUPS; f++) {
                if (!taken[f]) { break; }
            }
        }
        /* Refused, never wrapped: a wrapped field shares another group's interface. */
        if (f > FIRC_MARK_MAX_GROUPS) {
            err = FIRC_ERR_LIMIT;
        } else {
            *out_field = f;
            if (remember_hint(r, owner, f)) { notify_fields(r); }
        }
    }

    free(ctx.marks.vals);
    free(ctx.tables.vals);
    return err;
}

firc_err_t firc_rtnl_alloc_mark_table(firc_rtnl_t *r, uint32_t start_idx, uint32_t *out_idx) {
    scan_ctx_t ctx = {0};
    used_set_add(&ctx.tables, RT_TABLE_UNSPEC);
    used_set_add(&ctx.tables, 253);
    used_set_add(&ctx.tables, 254);
    used_set_add(&ctx.tables, 255);

    firc_err_t err = dump_family(r, RTM_GETRULE, AF_INET, rule_scan_cb, &ctx, NULL);
    if (err == FIRC_OK) { err = dump_family(r, RTM_GETRULE, AF_INET6, rule_scan_cb, &ctx, NULL); }
    if (err == FIRC_OK) { err = dump_family(r, RTM_GETROUTE, AF_INET, route_scan_cb, &ctx, NULL); }
    if (err == FIRC_OK) { err = dump_family(r, RTM_GETROUTE, AF_INET6, route_scan_cb, &ctx, NULL); }

    if (err == FIRC_OK) {
        uint32_t idx;
        for (idx = start_idx; idx < FIRC_RTNL_TABLE_END; idx++) {
            if (!used_set_contains(&ctx.tables, idx) && !used_set_contains(&ctx.marks, idx)) {
                break;
            }
        }
        *out_idx = idx;
    }

    free(ctx.marks.vals);
    free(ctx.tables.vals);
    return err;
}

firc_err_t firc_rtnl_seed_mark_field(firc_rtnl_t *r, const char *owner, uint32_t field) {
    if (r == NULL || owner == NULL || strlen(owner) >= sizeof(r->hints[0].owner)) { return FIRC_ERR_INVAL; }
    if (field < 1 || field > FIRC_MARK_MAX_GROUPS) { return FIRC_ERR_INVAL; }
    for (size_t i = 0; i < r->n_hints; i++) {
        if (r->hints[i].field == field || strcmp(r->hints[i].owner, owner) == 0) { return FIRC_ERR_EXIST; }
    }
    if (r->n_hints == FIRC_MARK_MAX_GROUPS) { return FIRC_ERR_LIMIT; }
    snprintf(r->hints[r->n_hints].owner, sizeof(r->hints[0].owner), "%s", owner);
    r->hints[r->n_hints].field = field;
    r->n_hints++;
    return FIRC_OK;
}

void firc_rtnl_watch_mark_fields(firc_rtnl_t *r, firc_rtnl_fields_fn fn, void *ud) {
    if (r == NULL) { return; }
    r->on_fields = fn;
    r->on_fields_ud = ud;
}

void firc_rtnl_fields_now(const firc_rtnl_t *r, firc_rtnl_fields_fn fn, void *ud) {
    if (r != NULL) { hand_fields(r, fn, ud); }
}
