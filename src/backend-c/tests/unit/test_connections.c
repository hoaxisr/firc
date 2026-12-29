#include "greatest.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>

#include <cjson/cJSON.h>

#include "firc/connections.h"
#include "firc/fakeip.h"
#include "firc/mark.h"
#include "firc/models.h"
#include "firc/recall.h"

static firc_ip_t ip(const char *s) {
    firc_ip_t a = {.len = strchr(s, ':') ? 16 : 4};
    inet_pton(a.len == 16 ? AF_INET6 : AF_INET, s, a.b);
    return a;
}

static firc_ct_conn_t conn(uint32_t id, uint8_t proto, const char *src, uint16_t sport, const char *dst,
                           uint16_t dport, const char *rsrc, uint16_t rsport, const char *rdst, uint16_t rdport,
                           uint32_t mark) {
    firc_ct_conn_t c = {.id = id, .mark = mark, .proto = proto, .sport = sport, .dport = dport,
                        .reply_sport = rsport, .reply_dport = rdport};
    firc_ip_t a = ip(src), b = ip(dst), x = ip(rsrc), y = ip(rdst);
    c.family = a.len == 4 ? AF_INET : AF_INET6;
    memcpy(c.src, a.b, a.len);
    memcpy(c.dst, b.b, b.len);
    memcpy(c.reply_src, x.b, x.len);
    memcpy(c.reply_dst, y.b, y.len);
    return c;
}

static firc_ct_conn_t counted(firc_ct_conn_t c, uint64_t up, uint64_t down) {
    c.counted = true;
    c.up = up;
    c.down = down;
    return c;
}

static firc_tun_flow_t flow(bool udp, const char *src, uint16_t sport, const char *dst, uint16_t dport, int pos,
                            bool fallback, const char *strategy) {
    firc_tun_flow_t f = {.udp = udp, .src = ip(src), .sport = sport, .dst = ip(dst), .dport = dport, .pos = pos,
                         .fallback = fallback};
    snprintf(f.strategy, sizeof f.strategy, "%s", strategy);
    return f;
}

static firc_ifaddr_t local(const char *s, bool peer) {
    firc_ip_t a = ip(s);
    firc_ifaddr_t l = {.family = a.len == 4 ? AF_INET : AF_INET6, .peer = peer};
    memcpy(l.addr, a.b, a.len);
    return l;
}

static size_t device(const firc_ip_t *client, firc_ip_t *out, size_t cap, firc_mac_t *mac, void *ud) {
    (void)out;
    (void)cap;
    (void)ud;
    firc_ip_t known = ip("192.168.1.10");
    if (client->len == 4 && memcmp(client->b, known.b, 4) == 0) { firc_mac_parse("50:ff:20:00:00:01", mac); }
    return 0;
}

static firc_tun_node_t g_node[2] = {{.key = "k0", .name = "Node Z"}, {.key = "k1", .name = "Node A"}};

static const firc_tun_node_t *node_at(const void *run, const char *id, int pos) {
    (void)run;
    return strcmp(id, "t1") == 0 && pos >= 0 && pos < 2 ? &g_node[pos] : NULL;
}

#define VIDEO "\"group\":{\"id\":\"0000000b\",\"name\":\"video\"},\"interface\":\"tun0\""
#define MEDIA "\"group\":{\"id\":\"0000000a\",\"name\":\"media\"},\"interface\":\"nwg0\""
#define RUTUBE "\"group\":{\"id\":\"0000000c\",\"name\":\"rutube\"},\"interface\":\"dsd0\""

static const char *const ROW_A = "{\"id\":11,\"proto\":\"tcp\",\"family\":4,\"client\":\"192.168.1.10\",\"port\":50001,"
    "\"mac\":\"50:ff:20:00:00:01\",\"dstPort\":443,\"real\":\"93.184.216.34\",\"fake\":\"198.18.0.1\",\"name\":\"example.com\"," VIDEO
    ",\"tunnel\":{\"id\":\"t1\",\"node\":{\"key\":\"k0\",\"name\":\"Node Z\"}},\"up\":1000,\"down\":9000}";
static const char *const ROW_B = "{\"id\":12,\"proto\":\"udp\",\"family\":4,\"client\":\"192.168.1.20\",\"port\":40000,"
    "\"dstPort\":443,\"real\":\"93.184.216.34\",\"fake\":\"198.18.0.1\",\"name\":\"example.com\"," VIDEO
    ",\"tunnel\":{\"id\":\"t1\",\"node\":{\"key\":\"k1\",\"name\":\"Node A\"}},\"up\":50,\"down\":70}";
static const char *const ROW_C = "{\"id\":13,\"proto\":\"tcp\",\"family\":4,\"client\":\"192.168.1.30\",\"port\":51000,"
    "\"dstPort\":443,\"real\":\"2.2.2.2\",\"name\":\"two.example\"," RUTUBE ",\"tunnel\":{\"id\":\"t2\",\"strategy\":\"golden:7\"}}";
static const char *const ROW_C_UNTOLD = "{\"id\":13,\"proto\":\"tcp\",\"family\":4,\"client\":\"192.168.1.30\","
    "\"port\":51000,\"dstPort\":443,\"real\":\"2.2.2.2\",\"name\":\"two.example\"," RUTUBE ",\"tunnel\":{\"id\":\"t2\"}}";
static const char *const ROW_D = "{\"id\":14,\"proto\":\"tcp\",\"family\":4,\"client\":\"192.168.1.31\",\"port\":51001,"
    "\"dstPort\":443,\"real\":\"2.2.2.2\",\"name\":\"two.example\"," RUTUBE ",\"tunnel\":{\"id\":\"t2\",\"fallback\":true}}";
static const char *const ROW_E = "{\"id\":15,\"proto\":\"tcp\",\"family\":4,\"client\":\"192.168.1.40\",\"port\":52000,"
    "\"dstPort\":443,\"real\":\"1.1.1.1\",\"name\":\"one.example\"," MEDIA "}";
static const char *const ROW_F = "{\"id\":16,\"proto\":\"tcp\",\"family\":4,\"client\":\"192.168.1.50\",\"port\":53000,"
    "\"dstPort\":80,\"real\":\"3.3.3.3\",\"name\":\"three.example\",\"up\":300,\"down\":0}";
static const char *const ROW_G = "{\"id\":17,\"proto\":\"udp\",\"family\":4,\"client\":\"192.168.1.51\",\"port\":5000,"
    "\"dstPort\":5000,\"real\":\"4.4.4.4\"}";
static const char *const ROW_H = "{\"id\":18,\"proto\":\"tcp\",\"family\":6,\"client\":\"fd00::10\",\"port\":50100,"
    "\"dstPort\":443,\"real\":\"2001:db8::7\"," MEDIA "}";

typedef struct {
    firc_fakeip_t *pool;
    firc_recall_t *recall;
    firc_ct_conn_t v[11];
    firc_ifaddr_t locals[4];
    firc_conns_group_t groups[3];
    firc_tun_flow_t f1[2], f2[2];
    firc_conns_tunnel_t tunnels[2];
    firc_conns_in_t in;
} fx_t;

static bool fx_up(fx_t *x, bool all, size_t cap) {
    memset(x, 0, sizeof *x);
    firc_fakeip_cfg_t c = {0};
    c.v4.base = ip("198.18.0.0");
    c.v4.pool_cidr = 15;
    c.v4.chunk_cidr = 24;
    c.v6.base = ip("fd37:9a5c:be10::");
    c.v6.pool_cidr = 48;
    c.v6.chunk_cidr = 64;
    c.max_names = 64;
    c.idle_secs = 86400;
    c.clamp_secs = 300;
    firc_ip_t f4 = {0}, f6 = {0};
    firc_ip_t real = ip("93.184.216.34");
    if (firc_fakeip_new(&c, &x->pool) != FIRC_OK ||
        firc_fakeip_get(x->pool, "example.com", "0000000b", 1000, &f4, &f6) != FIRC_OK ||
        firc_fakeip_set_real(x->pool, "example.com", "0000000b", &real) != FIRC_OK) {
        return false;
    }
    x->recall = firc_recall_new(16, 16, 3600);
    firc_ip_t one = ip("1.1.1.1"), two = ip("2.2.2.2"), three = ip("3.3.3.3");
    firc_recall_real(x->recall, &one, "one.example", "0000000a", 1000);
    firc_recall_real(x->recall, &two, "two.example", "0000000c", 1000);
    firc_recall_real(x->recall, &three, "three.example", "00000000", 1000);
    const uint32_t h = FIRC_MARK_HANDLED;
    x->v[0] = conn(19, IPPROTO_TCP, "10.0.0.2", 40001, "5.5.5.5", 443, "5.5.5.5", 443, "10.0.0.2", 40001, 0);
    x->v[1] = conn(16, IPPROTO_TCP, "192.168.1.50", 53000, "3.3.3.3", 80, "3.3.3.3", 80, "10.0.0.2", 53000, 0);
    x->v[1] = counted(x->v[1], 300, 0);
    x->v[2] = conn(13, IPPROTO_TCP, "192.168.1.30", 51000, "2.2.2.2", 443, "192.168.1.1", 3601, "192.168.1.30", 51000,
                   h | firc_mark_group_value(3));
    x->v[3] = conn(12, IPPROTO_UDP, "192.168.1.20", 40000, "198.18.0.1", 443, "93.184.216.34", 443, "203.0.113.2",
                   61000, h | firc_mark_group_value(2));
    x->v[3] = counted(x->v[3], 50, 70);
    x->v[4] = conn(20, IPPROTO_TCP, "192.168.1.10", 50002, "192.168.1.1", 80, "192.168.1.1", 80, "192.168.1.10", 50002,
                   0);
    x->v[5] = conn(18, IPPROTO_TCP, "fd00::10", 50100, "2001:db8::7", 443, "2001:db8::7", 443, "fd00::10", 50100,
                   h | firc_mark_group_value(1));
    x->v[6] = conn(14, IPPROTO_TCP, "192.168.1.31", 51001, "2.2.2.2", 443, "192.168.1.1", 3601, "192.168.1.31", 51001,
                   h | firc_mark_group_value(3));
    x->v[7] = conn(11, IPPROTO_TCP, "192.168.1.10", 50001, "198.18.0.1", 443, "192.168.1.1", 3600, "192.168.1.10",
                   50001, h | firc_mark_group_value(2));
    x->v[7] = counted(x->v[7], 1000, 9000);
    x->v[8] = conn(17, IPPROTO_UDP, "192.168.1.51", 5000, "4.4.4.4", 5000, "4.4.4.4", 5000, "10.0.0.2", 5000, 0);
    x->v[9] = conn(15, IPPROTO_TCP, "192.168.1.40", 52000, "1.1.1.1", 443, "1.1.1.1", 443, "10.0.0.2", 52000,
                   h | firc_mark_group_value(1));
    x->v[10] = conn(21, IPPROTO_TCP, "127.0.0.1", 40100, "127.0.0.1", 79, "127.0.0.1", 79, "127.0.0.1", 40100, 0);
    x->locals[0] = local("192.168.1.1", false);
    x->locals[1] = local("203.0.113.2", false);
    x->locals[2] = local("192.168.1.40", true);
    x->locals[3] = local("10.0.0.2", false);
    x->groups[0] = (firc_conns_group_t){.field = firc_mark_group_value(1), .id = "0000000a", .name = "media", .iface = "nwg0"};
    x->groups[1] = (firc_conns_group_t){.field = firc_mark_group_value(2), .id = "0000000b", .name = "video", .iface = "tun0"};
    x->groups[2] = (firc_conns_group_t){.field = firc_mark_group_value(3), .id = "0000000c", .name = "rutube", .iface = "dsd0"};
    x->f1[0] = flow(true, "203.0.113.2", 61000, "93.184.216.34", 443, 1, false, "");
    x->f1[1] = flow(false, "192.168.1.10", 50001, "198.18.0.1", 443, 0, false, "");
    x->f2[0] = flow(false, "192.168.1.31", 51001, "2.2.2.2", 443, -1, true, "");
    x->f2[1] = flow(false, "192.168.1.30", 51000, "2.2.2.2", 443, -1, false, "golden:7");
    x->tunnels[0] = (firc_conns_tunnel_t){.id = "t1", .device = "tun0", .flows = x->f1, .n = 2};
    x->tunnels[1] = (firc_conns_tunnel_t){.id = "t2", .device = "dsd0", .flows = x->f2, .n = 2};
    x->in = (firc_conns_in_t){.v = x->v, .n = 11, .locals = x->locals, .n_locals = 4, .groups = x->groups,
                              .n_groups = 3, .tunnels = x->tunnels, .n_tunnels = 2, .pool = x->pool,
                              .recall = x->recall, .device = device, .node_at = node_at, .all = all, .cap = cap, .took_ms = 42,
                              .at = 987654};
    return true;
}

static void fx_down(fx_t *x) {
    firc_fakeip_free(x->pool);
    firc_recall_free(x->recall);
}

static char *row(cJSON *out, int i) {
    return cJSON_PrintUnformatted(cJSON_GetArrayItem(cJSON_GetObjectItemCaseSensitive(out, "connections"), i));
}

static int num(cJSON *out, const char *key) {
    return (int)cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(out, key));
}

#define ROW_IS(want, out, i)                                                                                           \
    do {                                                                                                               \
        char *got_ = row(out, i);                                                                                      \
        ASSERT_STR_EQ(want, got_ != NULL ? got_ : "");                                                                 \
        free(got_);                                                                                                    \
    } while (0)

TEST firc_rows_come_busiest_first_and_say_what_carries_them(void) {
    static fx_t x;
    ASSERT(fx_up(&x, false, FIRC_CONNS_CAP));
    cJSON *out = firc_conns_json(&x.in);
    ASSERT(out != NULL);
    ASSERT_EQ(6, num(out, "firc"));
    ASSERT_EQ(2, num(out, "past"));
    ASSERT_EQ(6, num(out, "shown"));
    ASSERT_EQ(42, num(out, "tookMs"));
    ASSERT_EQ(987654, num(out, "at"));
    ASSERT_EQ(NULL, cJSON_GetObjectItemCaseSensitive(out, "partial"));
    ASSERT_EQ(6, cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(out, "connections")));
    ROW_IS(ROW_A, out, 0);
    ROW_IS(ROW_B, out, 1);
    ROW_IS(ROW_C, out, 2);
    ROW_IS(ROW_D, out, 3);
    ROW_IS(ROW_E, out, 4);
    ROW_IS(ROW_H, out, 5);
    cJSON_Delete(out);
    fx_down(&x);
    PASS();
}

TEST all_rows_take_in_past_firc_and_leave_the_router_s_own_out(void) {
    static fx_t x;
    ASSERT(fx_up(&x, true, FIRC_CONNS_CAP));
    cJSON *out = firc_conns_json(&x.in);
    ASSERT(out != NULL);
    ASSERT_EQ(6, num(out, "firc"));
    ASSERT_EQ(2, num(out, "past"));
    ASSERT_EQ(8, num(out, "shown"));
    ROW_IS(ROW_A, out, 0);
    ROW_IS(ROW_F, out, 1);
    ROW_IS(ROW_B, out, 2);
    ROW_IS(ROW_C, out, 3);
    ROW_IS(ROW_D, out, 4);
    ROW_IS(ROW_E, out, 5);
    ROW_IS(ROW_G, out, 6);
    ROW_IS(ROW_H, out, 7);
    cJSON_Delete(out);
    fx_down(&x);
    PASS();
}

TEST a_name_the_device_was_given_goes_before_the_recall(void) {
    static fx_t x;
    ASSERT(fx_up(&x, true, FIRC_CONNS_CAP));
    firc_recall_t *seen = firc_recall_new(16, 1, 3600);
    firc_ip_t three = ip("3.3.3.3"), four = ip("4.4.4.4");
    firc_recall_real(seen, &three, "seen.example", NULL, 1000);
    firc_recall_real(seen, &four, "direct.example", NULL, 1000);
    x.in.seen = seen;
    cJSON *out = firc_conns_json(&x.in);
    ASSERT(out != NULL);
    const char *at[8] = {0};
    for (int i = 0; i < 8; i++) {
        at[i] = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(
            cJSON_GetArrayItem(cJSON_GetObjectItemCaseSensitive(out, "connections"), i), "name"));
    }
    ASSERT_STR_EQ("example.com", at[0]);
    ASSERT_STR_EQ("seen.example", at[1]);
    ASSERT_STR_EQ("two.example", at[3]);
    ASSERT_STR_EQ("direct.example", at[6]);
    cJSON_Delete(out);
    firc_recall_free(seen);
    fx_down(&x);
    PASS();
}

TEST the_cap_keeps_the_busiest_and_the_totals_stay_whole(void) {
    static fx_t x;
    ASSERT(fx_up(&x, true, 2));
    x.in.partial = true;
    cJSON *out = firc_conns_json(&x.in);
    ASSERT(out != NULL);
    ASSERT(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(out, "partial")));
    ASSERT_EQ(6, num(out, "firc"));
    ASSERT_EQ(2, num(out, "past"));
    ASSERT_EQ(2, num(out, "shown"));
    ASSERT_EQ(2, cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(out, "connections")));
    ROW_IS(ROW_A, out, 0);
    ROW_IS(ROW_F, out, 1);
    cJSON_Delete(out);
    fx_down(&x);
    PASS();
}

TEST one_read_answers_both_scopes_whole(void) {
    static fx_t x;
    ASSERT(fx_up(&x, false, FIRC_CONNS_CAP));
    cJSON *firc = firc_conns_json(&x.in);
    ASSERT(firc != NULL);
    cJSON_Delete(firc);
    x.in.all = true;
    cJSON *out = firc_conns_json(&x.in);
    ASSERT(out != NULL);
    ASSERT_EQ(6, num(out, "firc"));
    ASSERT_EQ(2, num(out, "past"));
    ASSERT_EQ(8, num(out, "shown"));
    ROW_IS(ROW_A, out, 0);
    ROW_IS(ROW_F, out, 1);
    ROW_IS(ROW_B, out, 2);
    ROW_IS(ROW_C, out, 3);
    ROW_IS(ROW_D, out, 4);
    ROW_IS(ROW_E, out, 5);
    ROW_IS(ROW_G, out, 6);
    ROW_IS(ROW_H, out, 7);
    cJSON_Delete(out);
    fx_down(&x);
    PASS();
}

TEST one_source_port_to_two_peers_names_each_peer_s_node(void) {
    static fx_t x;
    ASSERT(fx_up(&x, false, FIRC_CONNS_CAP));
    const uint32_t video = FIRC_MARK_HANDLED | firc_mark_group_value(2);
    firc_ct_conn_t v[2] = {
        counted(conn(31, IPPROTO_UDP, "192.168.1.60", 3478, "7.7.7.7", 3478, "7.7.7.7", 3478, "203.0.113.2", 62000,
                     video), 500, 500),
        counted(conn(32, IPPROTO_UDP, "192.168.1.60", 3478, "8.8.4.4", 3478, "8.8.4.4", 3478, "203.0.113.2", 62000,
                     video), 100, 100)};
    x.f1[0] = flow(true, "203.0.113.2", 62000, "8.8.4.4", 3478, 1, false, "");
    x.f1[1] = flow(true, "203.0.113.2", 62000, "7.7.7.7", 3478, 0, false, "");
    x.in.v = v;
    x.in.n = 2;
    cJSON *out = firc_conns_json(&x.in);
    ASSERT(out != NULL);
    ASSERT_EQ(2, num(out, "firc"));
    ROW_IS("{\"id\":31,\"proto\":\"udp\",\"family\":4,\"client\":\"192.168.1.60\",\"port\":3478,\"dstPort\":3478,"
           "\"real\":\"7.7.7.7\"," VIDEO ",\"tunnel\":{\"id\":\"t1\",\"node\":{\"key\":\"k0\",\"name\":\"Node Z\"}},"
           "\"up\":500,\"down\":500}",
           out, 0);
    ROW_IS("{\"id\":32,\"proto\":\"udp\",\"family\":4,\"client\":\"192.168.1.60\",\"port\":3478,\"dstPort\":3478,"
           "\"real\":\"8.8.4.4\"," VIDEO ",\"tunnel\":{\"id\":\"t1\",\"node\":{\"key\":\"k1\",\"name\":\"Node A\"}},"
           "\"up\":100,\"down\":100}",
           out, 1);
    cJSON_Delete(out);
    fx_down(&x);
    PASS();
}

TEST a_tunnel_that_told_nothing_gives_only_its_id(void) {
    static fx_t x;
    ASSERT(fx_up(&x, false, FIRC_CONNS_CAP));
    x.tunnels[1].n = 0;
    cJSON *out = firc_conns_json(&x.in);
    ASSERT(out != NULL);
    ROW_IS(ROW_C_UNTOLD, out, 2);
    cJSON_Delete(out);
    fx_down(&x);
    PASS();
}

static firc_rule_t *hand(const char *type, const char *text) {
    firc_rule_t *r = firc_rule_new();
    if (r == NULL) { return NULL; }
    r->type = strdup(type);
    r->rule = strdup(text);
    r->enable = true;
    (void)firc_id_random(&r->id);
    return r;
}

static firc_group_list_t *list_of(firc_group_t *g, const char *url) {
    firc_group_list_t *l = firc_group_list_new();
    if (l == NULL) { return NULL; }
    if (firc_strset(&l->url, url) != FIRC_OK || firc_id_random(&l->id) != FIRC_OK ||
        firc_group_add_list(g, l) != FIRC_OK) {
        firc_group_list_free(l);
        return NULL;
    }
    return l;
}

static firc_group_t *rule_group(void) {
    firc_group_t *g = firc_group_new();
    firc_group_list_t *l1 = g != NULL ? list_of(g, "https://a.example/1") : NULL;
    firc_group_list_t *l2 = l1 != NULL ? list_of(g, "https://a.example/2") : NULL;
    firc_id_t id = {0};
    if (l2 == NULL || firc_group_add_rule(g, hand("subnet", "10.0.0.0/8")) != FIRC_OK ||
        firc_group_add_rule(g, hand("domain", "hand.example")) != FIRC_OK ||
        firc_sub_rules_push(&l1->rules, "off.example", "domain", false, id) != FIRC_OK ||
        firc_sub_rules_push(&l1->rules, "*.cdn?.example", "wildcard", true, id) != FIRC_OK ||
        firc_sub_rules_push(&l1->rules, "video.example", "namespace", true, id) != FIRC_OK ||
        firc_sub_rules_push(&l2->rules, "^stream[0-9]+\\.example$", "regex", true, id) != FIRC_OK ||
        firc_sub_rules_push(&l2->rules, "late.example", "namespace", true, id) != FIRC_OK) {
        firc_group_free(g);
        return NULL;
    }
    return g;
}

TEST the_cheap_rules_name_the_hand_rule_or_the_list_that_matched(void) {
    firc_group_t *g = rule_group();
    ASSERT(g != NULL);
    firc_conns_rule_t r = {0};
    ASSERT(firc_conns_rule_fast(g, "hand.example", &r));
    ASSERT_STR_EQ("hand.example", r.rule);
    ASSERT_STR_EQ("domain", r.type);
    ASSERT_EQ(NULL, r.list);
    ASSERT(firc_conns_rule_fast(g, "a.video.example", &r));
    ASSERT_STR_EQ("video.example", r.rule);
    ASSERT_STR_EQ("namespace", r.type);
    ASSERT_EQ(g->lists[0], r.list);
    ASSERT(firc_conns_rule_fast(g, "late.example", &r));
    ASSERT_EQ(g->lists[1], r.list);
    ASSERT_FALSE(firc_conns_rule_fast(g, "off.example", &r));
    ASSERT_FALSE(firc_conns_rule_fast(g, "xvideo.example", &r));
    ASSERT_FALSE(firc_conns_rule_fast(g, "10.0.0.1", &r));
    ASSERT_FALSE(firc_conns_rule_fast(g, "x.cdn1.example", &r));
    firc_group_free(g);
    PASS();
}

TEST the_dear_rules_are_matched_from_a_copy_in_list_order(void) {
    firc_group_t *g = rule_group();
    ASSERT(g != NULL);
    firc_conns_slow_t *v = NULL;
    size_t n = 0;
    ASSERT_EQ(FIRC_OK, firc_conns_slow_rules(g, &v, &n));
    ASSERT_EQ_FMT((size_t)2, n, "%zu");
    firc_group_free(g);
    atomic_bool stop;
    atomic_init(&stop, false);
    ASSERT_EQ_FMT((size_t)0, firc_conns_slow_match(v, n, "x.cdn1.example", &stop), "%zu");
    ASSERT_STR_EQ("*.cdn?.example", v[0].text);
    ASSERT_STR_EQ("wildcard", firc_rule_type_name(v[0].type));
    ASSERT_EQ_FMT((size_t)0, v[0].list, "%zu");
    ASSERT_EQ_FMT((size_t)1, firc_conns_slow_match(v, n, "stream42.example", &stop), "%zu");
    ASSERT_STR_EQ("regex", firc_rule_type_name(v[1].type));
    ASSERT_EQ_FMT((size_t)1, v[1].list, "%zu");
    ASSERT_EQ_FMT((size_t)2, firc_conns_slow_match(v, n, "off.example", &stop), "%zu");
    atomic_store(&stop, true);
    ASSERT_EQ_FMT((size_t)2, firc_conns_slow_match(v, n, "stream42.example", &stop), "%zu");
    firc_conns_slow_free(v, n);
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_TEST(firc_rows_come_busiest_first_and_say_what_carries_them);
    RUN_TEST(all_rows_take_in_past_firc_and_leave_the_router_s_own_out);
    RUN_TEST(a_name_the_device_was_given_goes_before_the_recall);
    RUN_TEST(the_cap_keeps_the_busiest_and_the_totals_stay_whole);
    RUN_TEST(one_read_answers_both_scopes_whole);
    RUN_TEST(one_source_port_to_two_peers_names_each_peer_s_node);
    RUN_TEST(a_tunnel_that_told_nothing_gives_only_its_id);
    RUN_TEST(the_cheap_rules_name_the_hand_rule_or_the_list_that_matched);
    RUN_TEST(the_dear_rules_are_matched_from_a_copy_in_list_order);
    GREATEST_MAIN_END();
}
