#include "greatest.h"
#include "firc/tunproto.h"
#include "firc/log.h"
#include <string.h>

typedef struct {
    int n;
    char line[4][FIRC_TUN_LINE_MAX];
    size_t len[4];
} got_t;

static void collect(const char *line, size_t len, void *ud)
{
    got_t *g = ud;
    if (g->n < 4) {
        memcpy(g->line[g->n], line, len);
        g->line[g->n][len] = 0;
        g->len[g->n] = len;
    }
    g->n++;
}

static size_t feed(firc_tun_lines_t *l, got_t *g, const char *s, size_t n)
{
    return firc_tun_lines_feed(l, s, n, collect, g);
}

static firc_tev_t parse(const char *s)
{
    firc_tev_t e;
    memset(&e, 0xAA, sizeof(e));
    firc_tun_event_parse(s, strlen(s), &e);
    return e;
}

TEST two_lines_one_call(void)
{
    /* catches: only the first line of a read handled */
    firc_tun_lines_t l = {0};
    got_t g = {0};
    ASSERT_EQ(0, feed(&l, &g, "a\nb\n", 4));
    ASSERT_EQ(2, g.n);
    ASSERT_STR_EQ("a", g.line[0]);
    ASSERT_STR_EQ("b", g.line[1]);
    PASS();
}

TEST line_split_across_reads(void)
{
    /* catches: a line split across reads delivered as two */
    firc_tun_lines_t l = {0};
    got_t g = {0};
    feed(&l, &g, "ab", 2);
    ASSERT_EQ(0, g.n);
    feed(&l, &g, "c\n", 2);
    ASSERT_EQ(1, g.n);
    ASSERT_STR_EQ("abc", g.line[0]);
    PASS();
}

TEST oversize_line_dropped_not_split(void)
{
    /* catches: an oversize line delivered truncated or split in two */
    firc_tun_lines_t l = {0};
    got_t g = {0};
    char big[1500];
    memset(big, 'x', sizeof(big));
    size_t d = feed(&l, &g, big, sizeof(big));
    d += feed(&l, &g, "\nok\n", 4);
    ASSERT_EQ(1, d);
    ASSERT_EQ(1, g.n);
    ASSERT_STR_EQ("ok", g.line[0]);
    PASS();
}

TEST max_length_line_kept_and_next_oversize_dropped(void)
{
    /* catches: an off-by-one at the line limit */
    firc_tun_lines_t l = {0};
    got_t g = {0};
    char b[FIRC_TUN_LINE_MAX + 2];
    memset(b, 'y', FIRC_TUN_LINE_MAX - 1);
    b[FIRC_TUN_LINE_MAX - 1] = '\n';
    ASSERT_EQ(0, feed(&l, &g, b, FIRC_TUN_LINE_MAX));
    ASSERT_EQ(1, g.n);
    ASSERT_EQ(FIRC_TUN_LINE_MAX - 1, g.len[0]);
    memset(b, 'z', FIRC_TUN_LINE_MAX);
    b[FIRC_TUN_LINE_MAX] = '\n';
    ASSERT_EQ(1, feed(&l, &g, b, FIRC_TUN_LINE_MAX + 1));
    ASSERT_EQ(1, g.n);
    PASS();
}

TEST embedded_nul_keeps_full_len(void)
{
    /* catches: strlen used on a line */
    firc_tun_lines_t l = {0};
    got_t g = {0};
    feed(&l, &g, "a\0b\n", 4);
    ASSERT_EQ(1, g.n);
    ASSERT_EQ(3, g.len[0]);
    PASS();
}

TEST parse_active(void)
{
    /* catches: active names not copied in order */
    firc_tev_t e = parse("{\"type\":\"active\",\"nodes\":[\"A\",\"B\"]}");
    ASSERT_EQ(FIRC_TEV_ACTIVE, e.kind);
    ASSERT_EQ(2, e.n_active);
    ASSERT_STR_EQ("A", e.active[0]);
    ASSERT_STR_EQ("B", e.active[1]);
    PASS();
}

TEST parse_ready(void)
{
    /* catches: dev not copied */
    firc_tev_t e = parse("{\"type\":\"ready\",\"dev\":\"tunvless0\"}");
    ASSERT_EQ(FIRC_TEV_READY, e.kind);
    ASSERT_STR_EQ("tunvless0", e.dev);
    PASS();
}

TEST parse_node_down(void)
{
    /* catches: node or why swapped or dropped */
    firc_tev_t e = parse("{\"type\":\"node_down\",\"node\":\"NL-3\",\"why\":\"timeout\"}");
    ASSERT_EQ(FIRC_TEV_NODE_DOWN, e.kind);
    ASSERT_STR_EQ("NL-3", e.node);
    ASSERT_STR_EQ("timeout", e.why);
    PASS();
}

TEST parse_node_up(void)
{
    /* catches: node_up not recognised */
    firc_tev_t e = parse("{\"type\":\"node_up\",\"node\":\"NL-3\"}");
    ASSERT_EQ(FIRC_TEV_NODE_UP, e.kind);
    ASSERT_STR_EQ("NL-3", e.node);
    PASS();
}

TEST parse_no_node(void)
{
    /* catches: retry not read */
    firc_tev_t e = parse("{\"type\":\"no_node\",\"retry\":60}");
    ASSERT_EQ(FIRC_TEV_NO_NODE, e.kind);
    ASSERT_EQ(60, e.retry_s);
    PASS();
}

TEST retry_out_of_range_is_bad(void)
{
    /* catches: a negative, huge or mistyped retry accepted */
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"no_node\",\"retry\":-1}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"no_node\",\"retry\":86401}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"no_node\",\"retry\":\"60\"}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"no_node\"}").kind);
    ASSERT_EQ(FIRC_TEV_NO_NODE, parse("{\"type\":\"no_node\",\"retry\":0}").kind);
    ASSERT_EQ(86400, parse("{\"type\":\"no_node\",\"retry\":86400}").retry_s);
    PASS();
}

TEST why_truncated_to_fit(void)
{
    /* catches: an over-long why rejected or overflowing its buffer */
    char s[400];
    char w[201];
    memset(w, 'w', 200);
    w[200] = 0;
    snprintf(s, sizeof(s), "{\"type\":\"node_down\",\"node\":\"N\",\"why\":\"%s\"}", w);
    firc_tev_t e = parse(s);
    ASSERT_EQ(FIRC_TEV_NODE_DOWN, e.kind);
    ASSERT_EQ(159, strlen(e.why));
    ASSERT_EQ('w', e.why[158]);
    PASS();
}

TEST long_node_and_dev_truncated(void)
{
    /* catches: an over-long node or dev rejected or overflowing */
    char s[400];
    char w[201];
    memset(w, 'n', 200);
    w[200] = 0;
    snprintf(s, sizeof(s), "{\"type\":\"node_up\",\"node\":\"%s\"}", w);
    firc_tev_t e = parse(s);
    ASSERT_EQ(FIRC_TEV_NODE_UP, e.kind);
    ASSERT_EQ(127, strlen(e.node));
    snprintf(s, sizeof(s), "{\"type\":\"ready\",\"dev\":\"%s\"}", w);
    e = parse(s);
    ASSERT_EQ(FIRC_TEV_READY, e.kind);
    ASSERT_EQ(15, strlen(e.dev));
    PASS();
}

TEST malformed_lines_are_bad(void)
{
    /* catches: a malformed child line crashing or half-filling the event */
    ASSERT_EQ(FIRC_TEV_BAD, parse("not json").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("[]").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"active\",\"nodes\":\"A\"}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"active\",\"nodes\":[1]}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"zzz\"}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":5}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"ready\"}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"node_down\",\"node\":\"N\"}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"node_up\"}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"node_up\",\"node\":\"N\"} x").kind);
    PASS();
}

TEST nine_active_names_is_bad_eight_ok(void)
{
    /* catches: a ninth name overflowing the array or the limit off by one */
    ASSERT_EQ(FIRC_TEV_BAD,
              parse("{\"type\":\"active\",\"nodes\":[\"1\",\"2\",\"3\",\"4\",\"5\",\"6\",\"7\",\"8\",\"9\"]}").kind);
    firc_tev_t e = parse("{\"type\":\"active\",\"nodes\":[\"1\",\"2\",\"3\",\"4\",\"5\",\"6\",\"7\",\"8\"]}");
    ASSERT_EQ(FIRC_TEV_ACTIVE, e.kind);
    ASSERT_EQ(8, e.n_active);
    ASSERT_STR_EQ("8", e.active[7]);
    PASS();
}

TEST parse_nodes_ack_and_pins_full(void)
{
    firc_tev_t e = parse("{\"type\":\"nodes\",\"lines\":5,\"count\":3,\"refused\":1,\"next\":7}");
    ASSERT_EQ(FIRC_TEV_NODES, e.kind);
    ASSERT_EQ(5, e.lines);
    ASSERT_EQ(3, e.count);
    ASSERT_EQ(1, e.refused);
    ASSERT_EQ(7, e.next);
    ASSERT_EQ(FIRC_TEV_NODES, parse("{\"type\":\"nodes\",\"lines\":0,\"count\":0,\"refused\":0,\"next\":0}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"nodes\",\"count\":3}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"nodes\"}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"nodes\",\"count\":3,\"refused\":1,\"next\":7}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"nodes\",\"lines\":5,\"refused\":1,\"next\":7}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"nodes\",\"lines\":5,\"count\":3,\"next\":7}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"nodes\",\"lines\":5,\"count\":3,\"refused\":1}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"nodes\",\"lines\":5,\"count\":-1,\"refused\":1,\"next\":7}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"nodes\",\"lines\":5,\"count\":3,\"refused\":1,\"next\":-1}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"nodes\",\"lines\":5.5,\"count\":3,\"refused\":1,\"next\":7}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"nodes\",\"lines\":5,\"count\":3,\"refused\":\"1\",\"next\":7}").kind);
    ASSERT_EQ(FIRC_TEV_PINS_FULL, parse("{\"type\":\"pins_full\"}").kind);
    PASS();
}

TEST parse_pins_ack_and_pinlost(void)
{
    firc_tev_t e = parse("{\"type\":\"pins\",\"count\":4096}");
    ASSERT_EQ(FIRC_TEV_PINS, e.kind);
    ASSERT_EQ(4096, e.count);
    ASSERT_EQ(FIRC_TEV_PINS, parse("{\"type\":\"pins\",\"count\":0}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"pins\"}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"pins\",\"count\":-1}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"pins\",\"count\":1.5}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"pins\",\"count\":\"3\"}").kind);
    e = parse("{\"type\":\"pinlost\",\"id\":\"user:gone\",\"proto\":\"tcp\"}");
    ASSERT_EQ(FIRC_TEV_PINLOST, e.kind);
    ASSERT_STR_EQ("user:gone", e.pin_id);
    ASSERT_FALSE(e.pin_quic);
    e = parse("{\"type\":\"pinlost\",\"id\":\"quic:3\",\"proto\":\"quic\"}");
    ASSERT_EQ(FIRC_TEV_PINLOST, e.kind);
    ASSERT_STR_EQ("quic:3", e.pin_id);
    ASSERT(e.pin_quic);
    e = parse("{\"type\":\"pinlost\",\"id\":\"user:abcdefghijklmnopqrstuvwxyz012345\",\"proto\":\"tcp\"}");
    ASSERT_EQ(FIRC_TEV_PINLOST, e.kind);
    ASSERT_STR_EQ("user:abcdefghijklmnopqrstuvwxyz012345", e.pin_id);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"pinlost\",\"id\":\"user:gone\",\"proto\":\"udp\"}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"pinlost\",\"id\":\"user:gone\"}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"pinlost\",\"proto\":\"tcp\"}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"pinlost\",\"id\":7,\"proto\":\"tcp\"}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"pinlost\",\"id\":\"quic:3\",\"proto\":\"tcp\"}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"pinlost\",\"id\":\"golden:3\",\"proto\":\"quic\"}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"pinlost\",\"id\":\"golden:99\",\"proto\":\"tcp\"}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"pinlost\",\"id\":\"user:Bad\",\"proto\":\"tcp\"}").kind);
    ASSERT_EQ(FIRC_TEV_BAD,
              parse("{\"type\":\"pinlost\",\"id\":\"user:abcdefghijklmnopqrstuvwxyz0123456\",\"proto\":\"tcp\"}").kind);
    PASS();
}

TEST a_refused_line_carries_its_number_code_and_why(void)
{
    firc_tev_t e = parse("{\"type\":\"refused\",\"line\":2,\"code\":\"unusable\",\"why\":\"transport kcp is not supported\"}");
    ASSERT_EQ(FIRC_TEV_REFUSED, e.kind);
    ASSERT_EQ(2, e.line);
    ASSERT_STR_EQ("unusable", e.code);
    ASSERT_STR_EQ("transport kcp is not supported", e.why);
    PASS();
}

TEST a_refused_line_needs_a_line_from_one_a_code_and_a_why(void)
{
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"refused\",\"line\":0,\"code\":\"parse\",\"why\":\"x\"}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"refused\",\"code\":\"parse\",\"why\":\"x\"}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"refused\",\"line\":1.5,\"code\":\"parse\",\"why\":\"x\"}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"refused\",\"line\":\"1\",\"code\":\"parse\",\"why\":\"x\"}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"refused\",\"line\":1,\"why\":\"x\"}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"refused\",\"line\":1,\"code\":\"parse\"}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"refused\",\"line\":1,\"code\":\"parse\",\"why\":3}").kind);
    firc_tev_t e = parse("{\"type\":\"refused\",\"line\":1,\"code\":\"parse\",\"why\":\"\"}");
    ASSERT_EQ(FIRC_TEV_REFUSED, e.kind);
    ASSERT_EQ(1, e.line);
    PASS();
}

TEST a_bad_refusal_code_is_other(void)
{
    firc_tev_t e = parse("{\"type\":\"refused\",\"line\":3,\"code\":\"Too-Long\",\"why\":\"x\"}");
    ASSERT_EQ(FIRC_TEV_REFUSED, e.kind);
    ASSERT_STR_EQ("other", e.code);
    e = parse("{\"type\":\"refused\",\"line\":3,\"code\":\"abcdefghijklmnopqrstuvwx\",\"why\":\"x\"}");
    ASSERT_STR_EQ("other", e.code);
    e = parse("{\"type\":\"refused\",\"line\":3,\"code\":\"abcdefghijklmnopqrstuvw\",\"why\":\"x\"}");
    ASSERT_STR_EQ("abcdefghijklmnopqrstuvw", e.code);
    PASS();
}

TEST a_long_refusal_why_is_cut_on_a_letter(void)
{
    char line[600], why[300] = "a";
    for (int i = 0; i < 60; i++)
        strcat(why, "\xd1\x8f");
    snprintf(line, sizeof line, "{\"type\":\"refused\",\"line\":1,\"code\":\"parse\",\"why\":\"%s\"}", why);
    firc_tev_t e = parse(line);
    ASSERT_EQ(FIRC_TEV_REFUSED, e.kind);
    ASSERT_EQ(95u, strlen(e.why));
    ASSERT_EQ(0, memcmp(why, e.why, 95));
    why[1] = 0;
    for (int i = 0; i < 60; i++)
        strcat(why, "\xd1\x8f" "b");
    snprintf(line, sizeof line, "{\"type\":\"refused\",\"line\":1,\"code\":\"parse\",\"why\":\"%s\"}", why);
    e = parse(line);
    ASSERT_EQ(94u, strlen(e.why));
    PASS();
}

TEST parse_index_next_to_names(void)
{
    /* catches: the index dropped, swapped between nodes, or a missing index read as node 0 */
    firc_tev_t e = parse("{\"type\":\"node_down\",\"node\":\"N\",\"index\":7,\"why\":\"t\"}");
    ASSERT_EQ(FIRC_TEV_NODE_DOWN, e.kind);
    ASSERT_EQ(7, e.index);
    ASSERT_EQ(-1, e.pos);
    e = parse("{\"type\":\"node_up\",\"node\":\"N\",\"index\":0}");
    ASSERT_EQ(0, e.index);
    e = parse("{\"type\":\"node_up\",\"node\":\"N\"}");
    ASSERT_EQ(FIRC_TEV_NODE_UP, e.kind);
    ASSERT_EQ(-1, e.index);
    e = parse("{\"type\":\"active\",\"nodes\":[\"A\",\"B\"],\"index\":[4,2]}");
    ASSERT_EQ(FIRC_TEV_ACTIVE, e.kind);
    ASSERT_EQ(4, e.active_index[0]);
    ASSERT_EQ(2, e.active_index[1]);
    ASSERT_EQ(-1, e.active_pos[0]);
    e = parse("{\"type\":\"active\",\"nodes\":[\"A\"]}");
    ASSERT_EQ(-1, e.active_index[0]);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"node_up\",\"node\":\"N\",\"index\":-1}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"node_up\",\"node\":\"N\",\"index\":\"1\"}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"active\",\"nodes\":[\"A\",\"B\"],\"index\":[1]}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"active\",\"nodes\":[\"A\"],\"index\":[\"1\"]}").kind);
    PASS();
}

TEST active_v6_flags_stay_aligned_with_the_names(void)
{
    firc_tev_t e = parse("{\"type\":\"active\",\"nodes\":[\"A\",\"B\",\"C\"],\"index\":[0,1,2],\"v6\":[false,true,false]}");
    ASSERT_EQ(FIRC_TEV_ACTIVE, e.kind);
    ASSERT(!e.active_v6[0]);
    ASSERT(e.active_v6[1]);
    ASSERT(!e.active_v6[2]);
    e = parse("{\"type\":\"active\",\"nodes\":[\"A\",\"B\"]}");
    ASSERT_EQ(FIRC_TEV_ACTIVE, e.kind);
    ASSERT(!e.active_v6[0] && !e.active_v6[1]);
    PASS();
}

TEST a_v6_array_of_another_length_is_ignored_whole(void)
{
    firc_tev_t e = parse("{\"type\":\"active\",\"nodes\":[\"A\",\"B\"],\"v6\":[true]}");
    ASSERT_EQ(FIRC_TEV_ACTIVE, e.kind);
    ASSERT(!e.active_v6[0] && !e.active_v6[1]);
    e = parse("{\"type\":\"active\",\"nodes\":[\"A\"],\"v6\":[true,true]}");
    ASSERT_EQ(FIRC_TEV_ACTIVE, e.kind);
    ASSERT(!e.active_v6[0] && !e.active_v6[1]);
    e = parse("{\"type\":\"active\",\"nodes\":[\"A\",\"B\"],\"v6\":[true,1]}");
    ASSERT_EQ(FIRC_TEV_ACTIVE, e.kind);
    ASSERT(!e.active_v6[0] && !e.active_v6[1]);
    PASS();
}

TEST an_empty_active_list_is_no_live_node(void)
{
    /* catches: the empty active list tunvless sends when its last node dies read as malformed */
    firc_tev_t e = parse("{\"type\":\"active\",\"nodes\":[],\"index\":[]}");
    ASSERT_EQ(FIRC_TEV_ACTIVE, e.kind);
    ASSERT_EQ(0, e.n_active);
    PASS();
}

TEST embedded_nul_does_not_read_past_len(void)
{
    /* catches: the parser reading past len */
    char s[] = "{\"type\":\"ready\",\"dev\":\"x\"}\0{\"type\":\"ready\",\"dev\":\"y\"}";
    firc_tev_t e;
    firc_tun_event_parse(s, 5, &e);
    ASSERT_EQ(FIRC_TEV_BAD, e.kind);
    firc_tun_event_parse(s, sizeof(s) - 1, &e);
    ASSERT_EQ(FIRC_TEV_BAD, e.kind);
    PASS();
}

TEST ready_carries_tcp_port_and_absent_reads_as_zero(void)
{
    /* catches: the tcpPort key misspelt, the port not stored, or an absent port left unset */
    firc_tev_t e = parse("{\"type\":\"ready\",\"dev\":\"tunvless3\",\"tcpPort\":3603}");
    ASSERT_EQ(FIRC_TEV_READY, e.kind);
    ASSERT_STR_EQ("tunvless3", e.dev);
    ASSERT_EQ(3603, e.tcp_port);
    e = parse("{\"type\":\"ready\",\"dev\":\"tunvless3\",\"tcpPort\":65535}");
    ASSERT_EQ(FIRC_TEV_READY, e.kind);
    ASSERT_EQ(65535, e.tcp_port);
    e = parse("{\"type\":\"ready\",\"dev\":\"tunvless3\",\"tcpPort\":0}");
    ASSERT_EQ(FIRC_TEV_READY, e.kind);
    ASSERT_EQ(0, e.tcp_port);
    e = parse("{\"type\":\"ready\",\"dev\":\"tunvless3\"}");
    ASSERT_EQ(FIRC_TEV_READY, e.kind);
    ASSERT_EQ(0, e.tcp_port);
    PASS();
}

TEST a_bad_tcp_port_is_bad(void)
{
    /* catches: a negative, oversize, fractional or mistyped port accepted or wrapped into 16 bits */
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"ready\",\"dev\":\"t\",\"tcpPort\":-1}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"ready\",\"dev\":\"t\",\"tcpPort\":65536}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"ready\",\"dev\":\"t\",\"tcpPort\":3600.5}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"ready\",\"dev\":\"t\",\"tcpPort\":\"3600\"}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"ready\",\"dev\":\"t\",\"tcpPort\":null}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"ready\",\"dev\":\"t\",\"tcpPort\":true}").kind);
    PASS();
}

TEST ready_carries_the_ipv6_port_beside_the_ipv4_one(void)
{
    firc_tev_t e = parse("{\"type\":\"ready\",\"dev\":\"tunvless3\",\"tcpPort\":3603,\"tcpPort6\":3604}");
    ASSERT_EQ(FIRC_TEV_READY, e.kind);
    ASSERT_EQ(3603, e.tcp_port);
    ASSERT_EQ(3604, e.tcp_port6);
    e = parse("{\"type\":\"ready\",\"dev\":\"tunvless3\",\"tcpPort\":3603,\"tcpPort6\":0}");
    ASSERT_EQ(3603, e.tcp_port);
    ASSERT_EQ(0, e.tcp_port6);
    e = parse("{\"type\":\"ready\",\"dev\":\"tunvless3\",\"tcpPort\":3603}");
    ASSERT_EQ(FIRC_TEV_READY, e.kind);
    ASSERT_EQ(0, e.tcp_port6);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"ready\",\"dev\":\"t\",\"tcpPort\":3603,\"tcpPort6\":65536}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"ready\",\"dev\":\"t\",\"tcpPort\":3603,\"tcpPort6\":\"3603\"}").kind);
    PASS();
}

TEST map_and_close_carry_counts(void)
{
    /* catches: the map or close ack unrecognised, its count not read, or a bad count accepted */
    firc_tev_t e = parse("{\"type\":\"map\",\"count\":4096}");
    ASSERT_EQ(FIRC_TEV_MAP, e.kind);
    ASSERT_EQ(4096, e.count);
    e = parse("{\"type\":\"close\",\"count\":2}");
    ASSERT_EQ(FIRC_TEV_CLOSE, e.kind);
    ASSERT_EQ(2, e.count);
    e = parse("{\"type\":\"map\",\"count\":0}");
    ASSERT_EQ(FIRC_TEV_MAP, e.kind);
    ASSERT_EQ(0, e.count);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"map\"}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"map\",\"count\":-1}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"close\"}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"close\",\"count\":\"2\"}").kind);
    PASS();
}

TEST bytes_carry_two_u32_counts(void)
{
    /* catches: the bytes event unrecognised, rx and tx swapped, the top of the u32 range refused, or a negative, fractional, oversize or missing count accepted */
    firc_tev_t e = parse("{\"type\":\"bytes\",\"rx\":4294967295,\"tx\":7}");
    ASSERT_EQ(FIRC_TEV_BYTES, e.kind);
    ASSERT_EQ(4294967295u, e.rx);
    ASSERT_EQ(7u, e.tx);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"bytes\",\"rx\":4294967296,\"tx\":0}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"bytes\",\"rx\":-1,\"tx\":0}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"bytes\",\"rx\":1.5,\"tx\":0}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"bytes\",\"rx\":1}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"bytes\",\"rx\":\"1\",\"tx\":0}").kind);
    PASS();
}

TEST inbound_event_parses(void)
{
    /* catches: the inbound event unrecognised, port or state or why dropped, a missing why not read as empty, or an unknown state accepted */
    firc_tev_t e = parse("{\"type\":\"inbound\",\"port\":1081,\"state\":\"busy\",\"why\":\"Address in use\"}");
    ASSERT_EQ(FIRC_TEV_INBOUND, e.kind);
    ASSERT_EQ(1081, e.ib_port);
    ASSERT_STR_EQ("busy", e.istate);
    ASSERT_STR_EQ("Address in use", e.why);
    e = parse("{\"type\":\"inbound\",\"port\":65535,\"state\":\"no-node\"}");
    ASSERT_EQ(FIRC_TEV_INBOUND, e.kind);
    ASSERT_EQ(65535, e.ib_port);
    ASSERT_STR_EQ("no-node", e.istate);
    ASSERT_STR_EQ("", e.why);
    ASSERT_EQ(FIRC_TEV_INBOUND, parse("{\"type\":\"inbound\",\"port\":1,\"state\":\"up\"}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"inbound\",\"port\":1,\"state\":\"x\"}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"inbound\",\"port\":1,\"state\":\"UP\"}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"inbound\",\"port\":1}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"inbound\",\"port\":1,\"state\":\"up\",\"why\":5}").kind);
    PASS();
}

TEST inbound_port_must_be_1_to_65535(void)
{
    /* catches: port 0, 65536, a fraction, a negative or a string accepted, or a missing port left as 0 */
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"inbound\",\"port\":0,\"state\":\"up\"}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"inbound\",\"port\":65536,\"state\":\"up\"}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"inbound\",\"port\":1.5,\"state\":\"up\"}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"inbound\",\"port\":-1,\"state\":\"up\"}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"inbound\",\"port\":\"80\",\"state\":\"up\"}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"inbound\",\"state\":\"up\"}").kind);
    PASS();
}

TEST inbound_why_is_cut_to_its_field(void)
{
    /* catches: an overlong why overrunning the field or the event refused instead of truncated */
    char line[512];
    char why[300];
    memset(why, 'w', sizeof why);
    why[sizeof why - 1] = 0;
    snprintf(line, sizeof line, "{\"type\":\"inbound\",\"port\":9,\"state\":\"up\",\"why\":\"%s\"}", why);
    firc_tev_t e = parse(line);
    ASSERT_EQ(FIRC_TEV_INBOUND, e.kind);
    ASSERT_EQ(159u, strlen(e.why));
    PASS();
}

TEST ibytes_parse_like_bytes(void)
{
    /* catches: the ibytes event unrecognised, rx and tx swapped, port lost, the u32 top refused, or a bad count or port accepted */
    firc_tev_t e = parse("{\"type\":\"ibytes\",\"port\":3128,\"rx\":4294967295,\"tx\":7}");
    ASSERT_EQ(FIRC_TEV_IBYTES, e.kind);
    ASSERT_EQ(3128, e.ib_port);
    ASSERT_EQ(4294967295u, e.rx);
    ASSERT_EQ(7u, e.tx);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"ibytes\",\"port\":1,\"rx\":4294967296,\"tx\":0}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"ibytes\",\"port\":1,\"rx\":-1,\"tx\":0}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"ibytes\",\"port\":1,\"rx\":1}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"ibytes\",\"port\":0,\"rx\":1,\"tx\":1}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"ibytes\",\"rx\":1,\"tx\":1}").kind);
    PASS();
}

TEST inbounds_ack_has_count(void)
{
    firc_tev_t e = parse("{\"type\":\"inbounds\",\"lines\":4,\"count\":2,\"refused\":2,\"next\":8}");
    ASSERT_EQ(FIRC_TEV_INBOUNDS, e.kind);
    ASSERT_EQ(4, e.lines);
    ASSERT_EQ(2, e.count);
    ASSERT_EQ(2, e.refused);
    ASSERT_EQ(8, e.next);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"inbounds\",\"count\":3}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"inbounds\"}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"inbounds\",\"lines\":-1,\"count\":2,\"refused\":2,\"next\":8}").kind);
    PASS();
}

TEST tunproto_parses_dsy(void)
{
    firc_tev_t e = parse("{\"type\":\"dsy\",\"key\":\"www.example.com\",\"id\":\"golden:45\",\"wins\":7,\"losses\":2,\"at\":1764806400,\"keys\":12}");
    ASSERT_EQ(FIRC_TEV_DSY, e.kind);
    ASSERT_FALSE(e.dsy_reset);
    ASSERT_STR_EQ("www.example.com", e.key);
    ASSERT_STR_EQ("golden:45", e.dsy_strategy);
    ASSERT_EQ(7u, e.wins);
    ASSERT_EQ(2u, e.losses);
    ASSERT_EQ(1764806400, e.at);
    ASSERT_EQ(12u, e.dsy_keys);
    e = parse("{\"type\":\"dsy\",\"key\":\"a-0.b\",\"id\":\"none\",\"wins\":0,\"losses\":4294967295,\"at\":0,\"keys\":4294967295}");
    ASSERT_EQ(FIRC_TEV_DSY, e.kind);
    ASSERT_STR_EQ("a-0.b", e.key);
    ASSERT_STR_EQ("none", e.dsy_strategy);
    ASSERT_EQ(0u, e.wins);
    ASSERT_EQ(4294967295u, e.losses);
    ASSERT_EQ(0, e.at);
    ASSERT_EQ(4294967295u, e.dsy_keys);
    char line[600];
    char key[254];
    memset(key, 'a', 253);
    key[253] = 0;
    snprintf(line, sizeof line, "{\"type\":\"dsy\",\"key\":\"%s\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"at\":5,\"keys\":1}", key);
    e = parse(line);
    ASSERT_EQ(FIRC_TEV_DSY, e.kind);
    ASSERT_STR_EQ(key, e.key);
    PASS();
}

TEST dsy_user_name_ok_follows_the_name_rule(void)
{
    ASSERT(firc_dsy_user_name_ok("a"));
    ASSERT(firc_dsy_user_name_ok("0"));
    ASSERT(firc_dsy_user_name_ok("a-"));
    ASSERT(firc_dsy_user_name_ok("a_b-9"));
    ASSERT(firc_dsy_user_name_ok("abcdefghijklmnopqrstuvwxyz012345"));
    ASSERT_FALSE(firc_dsy_user_name_ok(NULL));
    ASSERT_FALSE(firc_dsy_user_name_ok(""));
    ASSERT_FALSE(firc_dsy_user_name_ok("abcdefghijklmnopqrstuvwxyz0123456"));
    ASSERT_FALSE(firc_dsy_user_name_ok("-a"));
    ASSERT_FALSE(firc_dsy_user_name_ok("_a"));
    ASSERT_FALSE(firc_dsy_user_name_ok("Ab"));
    ASSERT_FALSE(firc_dsy_user_name_ok("a b"));
    ASSERT_FALSE(firc_dsy_user_name_ok("a.b"));
    ASSERT_FALSE(firc_dsy_user_name_ok("\xd0\xb0"));
    PASS();
}

TEST parse_dsy_reads_string_ids(void)
{
    static const struct {
        const char *id;
        const char *proto;
    } good[] = {
        {"none", "tcp"},          {"golden:1", "tcp"},  {"golden:45", "tcp"}, {"silver:1", "tcp"},
        {"silver:20", "tcp"},     {"user:x", "tcp"},    {"user:a0_-z", "tcp"},
        {"user:abcdefghijklmnopqrstuvwxyz012345", "tcp"},
        {"none", "quic"},         {"quic:1", "quic"},   {"quic:3", "quic"},   {"quic:24", "quic"},
        {"user:x", "quic"},
    };
    char line[400];
    for (size_t i = 0; i < sizeof good / sizeof good[0]; i++) {
        snprintf(line, sizeof line,
                 "{\"type\":\"dsy\",\"key\":\"s.example\",\"id\":\"%s\",\"wins\":1,\"losses\":0,\"at\":5,\"proto\":\"%s\","
                 "\"keys\":1}",
                 good[i].id, good[i].proto);
        firc_tev_t e = parse(line);
        ASSERT_EQ_FMTm(line, FIRC_TEV_DSY, e.kind, "%d");
        ASSERT_STR_EQm(line, good[i].id, e.dsy_strategy);
    }
    static const struct {
        const char *id;
        const char *proto;
    } bad[] = {
        {"golden:0", "tcp"},  {"golden:46", "tcp"}, {"golden:01", "tcp"}, {"golden:+1", "tcp"},
        {"golden:", "tcp"},   {"golden:1x", "tcp"}, {"silver:0", "tcp"},  {"silver:21", "tcp"},
        {"user:", "tcp"},     {"user:Ab", "tcp"},   {"user:-a", "tcp"},   {"user:a.b", "tcp"},
        {"user:abcdefghijklmnopqrstuvwxyz0123456", "tcp"},
        {"quic:3", "tcp"},    {"Golden:1", "tcp"},  {"bronze:1", "tcp"},  {"", "tcp"},
        {"golden:99999999999", "tcp"},
        {"quic:0", "quic"},   {"quic:26", "quic"},  {"quic:03", "quic"},  {"golden:1", "quic"},
        {"user:X", "quic"},   {"silver:1", "quic"},
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        snprintf(line, sizeof line,
                 "{\"type\":\"dsy\",\"key\":\"s.example\",\"id\":\"%s\",\"wins\":1,\"losses\":0,\"at\":5,\"proto\":\"%s\","
                 "\"keys\":1}",
                 bad[i].id, bad[i].proto);
        ASSERT_EQ_FMTm(line, FIRC_TEV_BAD, parse(line).kind, "%d");
    }
    ASSERT_EQ(FIRC_TEV_BAD,
              parse("{\"type\":\"dsy\",\"key\":\"s.example\",\"id\":7,\"wins\":1,\"losses\":0,\"at\":5,\"keys\":1}").kind);
    ASSERT_EQ(FIRC_TEV_BAD,
              parse("{\"type\":\"dsy\",\"key\":\"s.example\",\"wins\":1,\"losses\":0,\"at\":5,\"keys\":1}").kind);
    PASS();
}

TEST a_list_row_reads_as_an_event_row_with_a_request(void)
{
    firc_tev_t e = parse("{\"type\":\"dsyrow\",\"req\":7,\"key\":\"q.example\",\"id\":\"quic:3\",\"wins\":4,\"losses\":25,"
                         "\"at\":9,\"seen\":11,\"proto\":\"quic\",\"closed\":true,\"via\":\"fallback\",\"retryAt\":70}");
    ASSERT_EQ(FIRC_TEV_DSYROW, e.kind);
    ASSERT_EQ(7u, e.req);
    ASSERT_STR_EQ("q.example", e.key);
    ASSERT_STR_EQ("quic:3", e.dsy_strategy);
    ASSERT_EQ(4u, e.wins);
    ASSERT_EQ(25u, e.losses);
    ASSERT_EQ(9, e.at);
    ASSERT_EQ(11, e.seen);
    ASSERT(e.dsy_quic);
    ASSERT(e.dsy_closed);
    ASSERT_EQ(FIRC_DSY_VIA_FALLBACK, e.dsy_via);
    ASSERT_EQ(70, e.retry_at);
    static const char *const bad[] = {
        "{\"type\":\"dsyrow\",\"key\":\"a\",\"id\":\"none\",\"wins\":1,\"losses\":0,\"at\":5}",
        "{\"type\":\"dsyrow\",\"req\":0,\"key\":\"a\",\"id\":\"none\",\"wins\":1,\"losses\":0,\"at\":5}",
        "{\"type\":\"dsyrow\",\"req\":-1,\"key\":\"a\",\"id\":\"none\",\"wins\":1,\"losses\":0,\"at\":5}",
        "{\"type\":\"dsyrow\",\"req\":1,\"key\":\"A\",\"id\":\"none\",\"wins\":1,\"losses\":0,\"at\":5}",
        "{\"type\":\"dsyrow\",\"req\":1,\"key\":\"a\\u0000b\",\"id\":\"none\",\"wins\":1,\"losses\":0,\"at\":5}",
        "{\"type\":\"dsyrow\",\"req\":1,\"key\":\"a\",\"id\":\"quic:3\",\"wins\":1,\"losses\":0,\"at\":5}",
        "{\"type\":\"dsyrow\",\"req\":1,\"key\":\"a\",\"id\":\"none\",\"wins\":1,\"losses\":0}",
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        ASSERT_EQ_FMTm(bad[i], FIRC_TEV_BAD, parse(bad[i]).kind, "%d");
    }
    PASS();
}

TEST a_list_end_reads_the_request_and_the_count(void)
{
    firc_tev_t e = parse("{\"type\":\"dsyend\",\"req\":4294967295,\"count\":1024}");
    ASSERT_EQ(FIRC_TEV_DSYEND, e.kind);
    ASSERT_EQ(4294967295u, e.req);
    ASSERT_EQ(1024, e.count);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"dsyend\",\"req\":1}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"dsyend\",\"count\":1}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"dsyend\",\"req\":0,\"count\":1}").kind);
    PASS();
}

static bool flow(const char *line, uint32_t *req, firc_tun_flow_t *f)
{
    return firc_tun_flow_parse(line, strlen(line), req, f);
}

TEST a_flow_line_names_the_client_the_destination_and_what_it_plays(void)
{
    uint32_t req = 0;
    firc_tun_flow_t f;
    ASSERT(flow("flow 7 tcp 192.168.1.10 50001 198.18.0.5 443 node 3", &req, &f));
    ASSERT_EQ(7u, req);
    ASSERT(!f.udp);
    const uint8_t src[4] = {192, 168, 1, 10}, dst[4] = {198, 18, 0, 5};
    ASSERT_EQ(4, f.src.len);
    ASSERT_MEM_EQ(src, f.src.b, 4);
    ASSERT_EQ(4, f.dst.len);
    ASSERT_MEM_EQ(dst, f.dst.b, 4);
    ASSERT_EQ(50001, f.sport);
    ASSERT_EQ(443, f.dport);
    ASSERT_EQ(3, f.index);
    ASSERT(!f.fallback);
    ASSERT_STR_EQ("", f.strategy);
    ASSERT(flow("flow 8 udp fd00::2 4433 2001:db8::7 443 strategy quic:3", &req, &f));
    ASSERT_EQ(8u, req);
    ASSERT(f.udp);
    ASSERT_EQ(16, f.src.len);
    ASSERT_EQ(0xfd, f.src.b[0]);
    ASSERT_EQ(2, f.src.b[15]);
    ASSERT_EQ(7, f.dst.b[15]);
    ASSERT_EQ(-1, f.index);
    ASSERT_STR_EQ("quic:3", f.strategy);
    ASSERT(flow("flow 9 tcp 10.0.0.1 1 10.0.0.2 0 fallback", &req, &f));
    ASSERT(f.fallback);
    ASSERT_EQ(-1, f.index);
    PASS();
}

TEST a_flow_line_that_plays_nothing_known_is_bad(void)
{
    uint32_t req = 0;
    firc_tun_flow_t f;
    ASSERT(!flow("flow 7 tcp 10.0.0.1 1 10.0.0.2 443", &req, &f));
    ASSERT(!flow("flow 7 tcp 10.0.0.1 1 10.0.0.2 443 strategy golden:46", &req, &f));
    ASSERT(!flow("flow 7 udp 10.0.0.1 1 10.0.0.2 443 strategy golden:3", &req, &f));
    ASSERT(!flow("flow 7 tcp 10.0.0.1 1 10.0.0.2 443 direct", &req, &f));
    ASSERT(!flow("flow 7 icmp 10.0.0.1 1 10.0.0.2 443 node 0", &req, &f));
    ASSERT(!flow("flow 7 tcp host 1 10.0.0.2 443 node 0", &req, &f));
    ASSERT(!flow("flow 7 tcp 10.0.0.1 1 fd00::1 443 node 0", &req, &f));
    ASSERT(!flow("flow 7 tcp 10.0.0.1 0 10.0.0.2 443 node 0", &req, &f));
    ASSERT(!flow("flow 7 tcp 10.0.0.1 1 10.0.0.2 65536 node 0", &req, &f));
    ASSERT(!flow("flow 0 tcp 10.0.0.1 1 10.0.0.2 443 node 0", &req, &f));
    ASSERT(!flow("flow 7 tcp 10.0.0.1 1 10.0.0.2 443 node 0 extra", &req, &f));
    ASSERT(!flow("flow 7 tcp 10.0.0.1 -1 10.0.0.2 443 node 0", &req, &f));
    PASS();
}

TEST a_flow_list_end_reads_the_request_and_the_count(void)
{
    firc_tev_t e = parse("{\"type\":\"flowend\",\"req\":9,\"count\":4096}");
    ASSERT_EQ(FIRC_TEV_FLOWEND, e.kind);
    ASSERT_EQ(9u, e.req);
    ASSERT_EQ(4096, e.count);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"flowend\",\"req\":9}").kind);
    PASS();
}

TEST a_gone_row_names_the_host_the_protocol_and_the_total(void)
{
    firc_tev_t e = parse("{\"type\":\"dsy\",\"gone\":true,\"key\":\"a.example\",\"proto\":\"quic\",\"keys\":811}");
    ASSERT_EQ(FIRC_TEV_DSY, e.kind);
    ASSERT(e.dsy_gone);
    ASSERT(e.dsy_quic);
    ASSERT_STR_EQ("a.example", e.key);
    ASSERT_EQ(811u, e.dsy_keys);
    e = parse("{\"type\":\"dsy\",\"gone\":true,\"key\":\"a.example\",\"keys\":0}");
    ASSERT_EQ(FIRC_TEV_DSY, e.kind);
    ASSERT_FALSE(e.dsy_quic);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"dsy\",\"gone\":true,\"keys\":1}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"dsy\",\"gone\":true,\"key\":\"a.example\"}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"dsy\",\"gone\":false,\"key\":\"a.example\",\"keys\":1}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"dsy\",\"gone\":true,\"key\":\"a.example\",\"proto\":\"udp\",\"keys\":1}").kind);
    PASS();
}

TEST parse_dsy_reads_proto_and_closed(void)
{
    firc_tev_t e = parse("{\"type\":\"dsy\",\"key\":\"q.example\",\"id\":\"none\",\"wins\":0,\"losses\":25,\"at\":9,\"proto\":\"quic\",\"closed\":true,\"keys\":3}");
    ASSERT_EQ(FIRC_TEV_DSY, e.kind);
    ASSERT_STR_EQ("q.example", e.key);
    ASSERT_STR_EQ("none", e.dsy_strategy);
    ASSERT_EQ(0u, e.wins);
    ASSERT_EQ(25u, e.losses);
    ASSERT(e.dsy_quic);
    ASSERT(e.dsy_closed);
    e = parse("{\"type\":\"dsy\",\"key\":\"q.example\",\"id\":\"quic:3\",\"wins\":2,\"losses\":0,\"at\":9,\"proto\":\"quic\",\"closed\":false,\"keys\":3}");
    ASSERT_EQ(FIRC_TEV_DSY, e.kind);
    ASSERT(e.dsy_quic);
    ASSERT_FALSE(e.dsy_closed);
    e = parse("{\"type\":\"dsy\",\"key\":\"q.example\",\"id\":\"golden:3\",\"wins\":2,\"losses\":0,\"at\":9,\"proto\":\"tcp\",\"keys\":3}");
    ASSERT_EQ(FIRC_TEV_DSY, e.kind);
    ASSERT_FALSE(e.dsy_quic);
    static const char *const bad[] = {
        "{\"type\":\"dsy\",\"key\":\"a\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"at\":5,\"proto\":\"udp\",\"keys\":1}",
        "{\"type\":\"dsy\",\"key\":\"a\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"at\":5,\"proto\":\"QUIC\",\"keys\":1}",
        "{\"type\":\"dsy\",\"key\":\"a\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"at\":5,\"proto\":\"\",\"keys\":1}",
        "{\"type\":\"dsy\",\"key\":\"a\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"at\":5,\"proto\":1,\"keys\":1}",
        "{\"type\":\"dsy\",\"key\":\"a\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"at\":5,\"proto\":null,\"keys\":1}",
        "{\"type\":\"dsy\",\"key\":\"a\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"at\":5,\"closed\":true,\"keys\":1}",
        "{\"type\":\"dsy\",\"key\":\"a\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"at\":5,\"proto\":\"tcp\",\"closed\":true,\"keys\":1}",
        "{\"type\":\"dsy\",\"key\":\"a\",\"id\":\"quic:1\",\"wins\":1,\"losses\":0,\"at\":5,\"proto\":\"quic\",\"closed\":1,\"keys\":1}",
        "{\"type\":\"dsy\",\"key\":\"a\",\"id\":\"quic:1\",\"wins\":1,\"losses\":0,\"at\":5,\"proto\":\"quic\",\"closed\":\"true\",\"keys\":1}",
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        e = parse(bad[i]);
        ASSERT_EQ_FMTm(bad[i], FIRC_TEV_BAD, e.kind, "%d");
        ASSERT_FALSEm(bad[i], e.dsy_quic);
        ASSERT_FALSEm(bad[i], e.dsy_closed);
    }
    PASS();
}

TEST parse_dsy_reads_seen(void)
{
    firc_tev_t e = parse("{\"type\":\"dsy\",\"key\":\"s.example\",\"id\":\"golden:3\",\"wins\":2,\"losses\":0,\"at\":9,\"seen\":4294967295,\"keys\":3}");
    ASSERT_EQ(FIRC_TEV_DSY, e.kind);
    ASSERT_EQ(9, e.at);
    ASSERT_EQ(4294967295LL, e.seen);
    e = parse("{\"type\":\"dsy\",\"key\":\"s.example\",\"id\":\"golden:3\",\"wins\":2,\"losses\":0,\"at\":9,\"keys\":3}");
    ASSERT_EQ(FIRC_TEV_DSY, e.kind);
    ASSERT_EQ(0, e.seen);
    ASSERT_EQ(FIRC_TEV_BAD,
              parse("{\"type\":\"dsy\",\"key\":\"s.example\",\"id\":\"golden:3\",\"wins\":2,\"losses\":0,\"at\":9,\"seen\":\"9\",\"keys\":3}").kind);
    PASS();
}

TEST parse_dsy_reads_via_learning_retry_at(void)
{
    firc_tev_t e = parse("{\"type\":\"dsy\",\"key\":\"v.example\",\"id\":\"golden:3\",\"wins\":2,\"losses\":0,\"at\":9,\"via\":\"desync\",\"keys\":3}");
    ASSERT_EQ(FIRC_TEV_DSY, e.kind);
    ASSERT_EQ(FIRC_DSY_VIA_DESYNC, e.dsy_via);
    ASSERT_FALSE(e.dsy_learning);
    ASSERT_EQ(0, e.retry_at);
    e = parse("{\"type\":\"dsy\",\"key\":\"v.example\",\"id\":\"none\",\"wins\":0,\"losses\":0,\"at\":9,\"via\":\"fallback\",\"learning\":true,\"keys\":3}");
    ASSERT_EQ(FIRC_TEV_DSY, e.kind);
    ASSERT_EQ(FIRC_DSY_VIA_FALLBACK, e.dsy_via);
    ASSERT(e.dsy_learning);
    ASSERT_EQ(0, e.retry_at);
    e = parse("{\"type\":\"dsy\",\"key\":\"v.example\",\"id\":\"none\",\"wins\":0,\"losses\":25,\"at\":9,\"proto\":\"quic\",\"closed\":true,"
              "\"via\":\"fallback\",\"retryAt\":4294967295,\"keys\":3}");
    ASSERT_EQ(FIRC_TEV_DSY, e.kind);
    ASSERT_EQ(FIRC_DSY_VIA_FALLBACK, e.dsy_via);
    ASSERT_FALSE(e.dsy_learning);
    ASSERT_EQ(4294967295LL, e.retry_at);
    ASSERT(e.dsy_closed);
    e = parse("{\"type\":\"dsy\",\"key\":\"v.example\",\"id\":\"none\",\"wins\":0,\"losses\":0,\"at\":9,\"via\":\"fallback\",\"learning\":false,\"keys\":3}");
    ASSERT_EQ(FIRC_TEV_DSY, e.kind);
    ASSERT_EQ(FIRC_DSY_VIA_FALLBACK, e.dsy_via);
    ASSERT_FALSE(e.dsy_learning);
    e = parse("{\"type\":\"dsy\",\"key\":\"v.example\",\"id\":\"golden:5\",\"wins\":2,\"losses\":1,\"at\":9,\"keys\":3}");
    ASSERT_EQ(FIRC_TEV_DSY, e.kind);
    ASSERT_EQ(FIRC_DSY_VIA_NONE, e.dsy_via);
    static const char *const bad[] = {
        "{\"type\":\"dsy\",\"key\":\"a\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"at\":5,\"via\":\"wan\",\"keys\":1}",
        "{\"type\":\"dsy\",\"key\":\"a\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"at\":5,\"via\":\"Desync\",\"keys\":1}",
        "{\"type\":\"dsy\",\"key\":\"a\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"at\":5,\"via\":1,\"keys\":1}",
        "{\"type\":\"dsy\",\"key\":\"a\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"at\":5,\"via\":null,\"keys\":1}",
        "{\"type\":\"dsy\",\"key\":\"a\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"at\":5,\"via\":\"fallback\",\"learning\":1,\"keys\":1}",
        "{\"type\":\"dsy\",\"key\":\"a\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"at\":5,\"via\":\"fallback\",\"learning\":\"true\",\"keys\":1}",
        "{\"type\":\"dsy\",\"key\":\"a\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"at\":5,\"via\":\"fallback\",\"retryAt\":-1,\"keys\":1}",
        "{\"type\":\"dsy\",\"key\":\"a\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"at\":5,\"via\":\"fallback\",\"retryAt\":4294967296,\"keys\":1}",
        "{\"type\":\"dsy\",\"key\":\"a\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"at\":5,\"via\":\"fallback\",\"retryAt\":1.5,\"keys\":1}",
        "{\"type\":\"dsy\",\"key\":\"a\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"at\":5,\"via\":\"fallback\",\"retryAt\":\"9\",\"keys\":1}",
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        e = parse(bad[i]);
        ASSERT_EQ_FMTm(bad[i], FIRC_TEV_BAD, e.kind, "%d");
    }
    PASS();
}

TEST parse_dsy_refuses_learning_without_fallback(void)
{
    static const char *const bad[] = {
        "{\"type\":\"dsy\",\"key\":\"a\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"at\":5,\"learning\":true,\"keys\":1}",
        "{\"type\":\"dsy\",\"key\":\"a\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"at\":5,\"retryAt\":9,\"keys\":1}",
        "{\"type\":\"dsy\",\"key\":\"a\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"at\":5,\"via\":\"desync\",\"learning\":true,\"keys\":1}",
        "{\"type\":\"dsy\",\"key\":\"a\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"at\":5,\"via\":\"desync\",\"retryAt\":9,\"keys\":1}",
        "{\"type\":\"dsy\",\"key\":\"a\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"at\":5,\"learning\":false,\"keys\":1}",
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        firc_tev_t e = parse(bad[i]);
        ASSERT_EQ_FMTm(bad[i], FIRC_TEV_BAD, e.kind, "%d");
    }
    PASS();
}

TEST parse_dsy_defaults_tcp_open(void)
{
    firc_tev_t e = parse("{\"type\":\"dsy\",\"key\":\"t.example\",\"id\":\"golden:5\",\"wins\":2,\"losses\":1,\"at\":9,\"keys\":3}");
    ASSERT_EQ(FIRC_TEV_DSY, e.kind);
    ASSERT_FALSE(e.dsy_quic);
    ASSERT_FALSE(e.dsy_closed);
    e = parse("{\"type\":\"dsy\",\"reset\":true,\"keys\":0}");
    ASSERT_EQ(FIRC_TEV_DSY, e.kind);
    ASSERT_FALSE(e.dsy_quic);
    ASSERT_FALSE(e.dsy_closed);
    PASS();
}

TEST tunproto_parses_dsy_reset(void)
{
    firc_tev_t e = parse("{\"type\":\"dsy\",\"reset\":true,\"keys\":7}");
    ASSERT_EQ(FIRC_TEV_DSY, e.kind);
    ASSERT(e.dsy_reset);
    ASSERT_STR_EQ("", e.key);
    ASSERT_EQ(7u, e.dsy_keys);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"dsy\",\"reset\":false,\"keys\":0}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"dsy\",\"reset\":1,\"keys\":0}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"dsy\",\"reset\":true}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"dsy\",\"reset\":true,\"keys\":-1}").kind);
    PASS();
}

TEST tunproto_rejects_bad_dsy(void)
{
    static const char *const bad[] = {
        "{\"type\":\"dsy\"}",
        "{\"type\":\"dsy\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"at\":5,\"keys\":1}",
        "{\"type\":\"dsy\",\"key\":\"\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"at\":5,\"keys\":1}",
        "{\"type\":\"dsy\",\"key\":5,\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"at\":5,\"keys\":1}",
        "{\"type\":\"dsy\",\"key\":\"a\",\"wins\":1,\"losses\":0,\"at\":5,\"keys\":1}",
        "{\"type\":\"dsy\",\"key\":\"a\",\"id\":\"golden:1\",\"losses\":0,\"at\":5,\"keys\":1}",
        "{\"type\":\"dsy\",\"key\":\"a\",\"id\":\"golden:1\",\"wins\":1,\"at\":5,\"keys\":1}",
        "{\"type\":\"dsy\",\"key\":\"a\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"keys\":1}",
        "{\"type\":\"dsy\",\"key\":\"a\",\"id\":\"golden:46\",\"wins\":1,\"losses\":0,\"at\":5,\"keys\":1}",
        "{\"type\":\"dsy\",\"key\":\"a\",\"id\":-1,\"wins\":1,\"losses\":0,\"at\":5,\"keys\":1}",
        "{\"type\":\"dsy\",\"key\":\"a\",\"id\":\"golden:1\".5,\"wins\":1,\"losses\":0,\"at\":5,\"keys\":1}",
        "{\"type\":\"dsy\",\"key\":\"a\",\"id\":\"golden:1\",\"wins\":-1,\"losses\":0,\"at\":5,\"keys\":1}",
        "{\"type\":\"dsy\",\"key\":\"a\",\"id\":\"golden:1\",\"wins\":4294967296,\"losses\":0,\"at\":5,\"keys\":1}",
        "{\"type\":\"dsy\",\"key\":\"a\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0.5,\"at\":5,\"keys\":1}",
        "{\"type\":\"dsy\",\"key\":\"a\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"at\":-1,\"keys\":1}",
        "{\"type\":\"dsy\",\"key\":\"a\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"at\":\"5\",\"keys\":1}",
        "{\"type\":\"dsy\",\"key\":\"A.example\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"at\":5,\"keys\":1}",
        "{\"type\":\"dsy\",\"key\":\"a b\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"at\":5,\"keys\":1}",
        "{\"type\":\"dsy\",\"key\":\"a\\\"b\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"at\":5,\"keys\":1}",
        "{\"type\":\"dsy\",\"key\":\"a\\u0001b\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"at\":5,\"keys\":1}",
        "{\"type\":\"dsy\",\"key\":\"a\\nb\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"at\":5,\"keys\":1}",
        "{\"type\":\"dsy\",\"key\":\"caf\xc3\xa9\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"at\":5,\"keys\":1}",
        "{\"type\":\"dsy\",\"key\":\"a_b\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"at\":5,\"keys\":1}",
        "{\"type\":\"dsy\",\"key\":\"a:b\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"at\":5,\"keys\":1}",
        "{\"type\":\"dsy\",\"key\":\"a\\u0000B\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"at\":5,\"keys\":1}",
        "{\"type\":\"dsy\",\"key\":\"a\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"at\":5}",
        "{\"type\":\"dsy\",\"key\":\"a\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"at\":5,\"keys\":-1}",
        "{\"type\":\"dsy\",\"key\":\"a\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"at\":5,\"keys\":1.5}",
        "{\"type\":\"dsy\",\"key\":\"a\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"at\":5,\"keys\":4294967296}",
        "{\"type\":\"dsy\",\"key\":\"a\\u0000b\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"at\":5,\"keys\":1}",
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        firc_tev_t e = parse(bad[i]);
        ASSERT_EQ_FMTm(bad[i], FIRC_TEV_BAD, e.kind, "%d");
        ASSERT_STR_EQm(bad[i], "", e.key);
    }
    char line[600];
    char key[255];
    memset(key, 'a', 254);
    key[254] = 0;
    snprintf(line, sizeof line, "{\"type\":\"dsy\",\"key\":\"%s\",\"id\":\"golden:1\",\"wins\":1,\"losses\":0,\"at\":5,\"keys\":1}", key);
    ASSERT_EQ(FIRC_TEV_BAD, parse(line).kind);
    PASS();
}

TEST tunproto_parses_dsyown(void)
{
    firc_tev_t e = parse("{\"type\":\"dsyown\",\"id\":\"user:mine\",\"tried\":4,\"won\":2,\"names\":[\"youtube.com\",\"a-0.b\"]}");
    ASSERT_EQ(FIRC_TEV_DSYOWN, e.kind);
    ASSERT_STR_EQ("user:mine", e.dsy_strategy);
    ASSERT_EQ(4u, e.own_tried);
    ASSERT_EQ(2u, e.own_won);
    ASSERT_EQ(2, e.n_own_names);
    ASSERT_STR_EQ("youtube.com", e.own_names);
    ASSERT_STR_EQ("a-0.b", e.own_names + 12);
    e = parse("{\"type\":\"dsyown\",\"id\":\"user:0\",\"tried\":4294967295,\"won\":4294967295,\"names\":[]}");
    ASSERT_EQ(FIRC_TEV_DSYOWN, e.kind);
    ASSERT_EQ(4294967295u, e.own_won);
    ASSERT_EQ(0, e.n_own_names);
    char line[1100];
    int n = snprintf(line, sizeof line, "{\"type\":\"dsyown\",\"id\":\"user:mine\",\"tried\":40,\"won\":40,\"names\":[");
    for (int i = 0; i < 32; i++) {
        n += snprintf(line + n, sizeof line - (size_t)n, "%s\"n%d.com\"", i > 0 ? "," : "", 10 + i);
    }
    snprintf(line + n, sizeof line - (size_t)n, "]}");
    e = parse(line);
    ASSERT_EQ(FIRC_TEV_DSYOWN, e.kind);
    ASSERT_EQ(32, e.n_own_names);
    ASSERT_STR_EQ("n41.com", e.own_names + 31 * 8);
    snprintf(line + n, sizeof line - (size_t)n, ",\"n42.com\"]}");
    ASSERT_EQ(FIRC_TEV_BAD, parse(line).kind);
    PASS();
}

TEST tunproto_rejects_bad_dsyown(void)
{
    static const char *const bad[] = {
        "{\"type\":\"dsyown\"}",
        "{\"type\":\"dsyown\",\"tried\":1,\"won\":1,\"names\":[]}",
        "{\"type\":\"dsyown\",\"id\":7,\"tried\":1,\"won\":1,\"names\":[]}",
        "{\"type\":\"dsyown\",\"id\":\"none\",\"tried\":1,\"won\":1,\"names\":[]}",
        "{\"type\":\"dsyown\",\"id\":\"golden:1\",\"tried\":1,\"won\":1,\"names\":[]}",
        "{\"type\":\"dsyown\",\"id\":\"user:\",\"tried\":1,\"won\":1,\"names\":[]}",
        "{\"type\":\"dsyown\",\"id\":\"user:Mine\",\"tried\":1,\"won\":1,\"names\":[]}",
        "{\"type\":\"dsyown\",\"id\":\"user:abcdefghijklmnopqrstuvwxyz0123456\",\"tried\":1,\"won\":1,\"names\":[]}",
        "{\"type\":\"dsyown\",\"id\":\"user:a\",\"won\":0,\"names\":[]}",
        "{\"type\":\"dsyown\",\"id\":\"user:a\",\"tried\":1,\"names\":[]}",
        "{\"type\":\"dsyown\",\"id\":\"user:a\",\"tried\":1,\"won\":1}",
        "{\"type\":\"dsyown\",\"id\":\"user:a\",\"tried\":-1,\"won\":0,\"names\":[]}",
        "{\"type\":\"dsyown\",\"id\":\"user:a\",\"tried\":1.5,\"won\":1,\"names\":[]}",
        "{\"type\":\"dsyown\",\"id\":\"user:a\",\"tried\":4294967296,\"won\":1,\"names\":[]}",
        "{\"type\":\"dsyown\",\"id\":\"user:a\",\"tried\":1,\"won\":\"1\",\"names\":[]}",
        "{\"type\":\"dsyown\",\"id\":\"user:a\",\"tried\":1,\"won\":2,\"names\":[]}",
        "{\"type\":\"dsyown\",\"id\":\"user:a\",\"tried\":2,\"won\":1,\"names\":[\"a\",\"b\"]}",
        "{\"type\":\"dsyown\",\"id\":\"user:a\",\"tried\":1,\"won\":1,\"names\":\"a\"}",
        "{\"type\":\"dsyown\",\"id\":\"user:a\",\"tried\":1,\"won\":1,\"names\":{\"0\":\"a\"}}",
        "{\"type\":\"dsyown\",\"id\":\"user:a\",\"tried\":1,\"won\":1,\"names\":[1]}",
        "{\"type\":\"dsyown\",\"id\":\"user:a\",\"tried\":1,\"won\":1,\"names\":[null]}",
        "{\"type\":\"dsyown\",\"id\":\"user:a\",\"tried\":1,\"won\":1,\"names\":[\"\"]}",
        "{\"type\":\"dsyown\",\"id\":\"user:a\",\"tried\":1,\"won\":1,\"names\":[\"A.com\"]}",
        "{\"type\":\"dsyown\",\"id\":\"user:a\",\"tried\":2,\"won\":2,\"names\":[\"a.com\",\"b c\"]}",
        "{\"type\":\"dsyown\",\"id\":\"user:a\",\"tried\":1,\"won\":1,\"names\":[\"a\\u0000b\"]}",
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        firc_tev_t e = parse(bad[i]);
        ASSERT_EQ_FMTm(bad[i], FIRC_TEV_BAD, e.kind, "%d");
        ASSERT_EQm(bad[i], 0, e.n_own_names);
    }
    char line[600];
    char key[255];
    memset(key, 'a', 254);
    key[254] = 0;
    snprintf(line, sizeof line, "{\"type\":\"dsyown\",\"id\":\"user:a\",\"tried\":1,\"won\":1,\"names\":[\"%s\"]}", key);
    ASSERT_EQ(FIRC_TEV_BAD, parse(line).kind);
    key[253] = 0;
    snprintf(line, sizeof line, "{\"type\":\"dsyown\",\"id\":\"user:a\",\"tried\":1,\"won\":1,\"names\":[\"%s\"]}", key);
    ASSERT_EQ(FIRC_TEV_DSYOWN, parse(line).kind);
    PASS();
}

TEST miss_carries_a_fake_of_either_family(void)
{
    firc_tev_t e = parse("{\"type\":\"miss\",\"fake\":\"198.18.11.7\"}");
    ASSERT_EQ(FIRC_TEV_MISS, e.kind);
    ASSERT_EQ(198, e.fake.b[0]);
    ASSERT_EQ(18, e.fake.b[1]);
    ASSERT_EQ(11, e.fake.b[2]);
    ASSERT_EQ(7, e.fake.b[3]);
    ASSERT_EQ(4, e.fake.len);
    e = parse("{\"type\":\"miss\",\"fake\":\"fd37:9a5c:be10::102\"}");
    ASSERT_EQ(FIRC_TEV_MISS, e.kind);
    ASSERT_EQ(16, e.fake.len);
    static const uint8_t want[16] = {0xfd, 0x37, 0x9a, 0x5c, 0xbe, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2};
    ASSERT_MEM_EQ(want, e.fake.b, 16);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"miss\",\"fake\":\"fd37::1::2\"}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"miss\",\"fake\":\"198.18.11\"}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"miss\",\"fake\":\"198.18.11.256\"}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"miss\",\"fake\":\"x\"}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"miss\",\"fake\":\"\"}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"miss\",\"fake\":3322088199}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"miss\"}").kind);
    PASS();
}

static const char *rest_of(const char *s, firc_log_level_t *got)
{
    size_t skip = 99;
    *got = firc_tun_err_level(s, strlen(s), &skip);
    return skip <= strlen(s) ? s + skip : NULL;
}

TEST each_tag_gives_its_level_and_is_cut(void)
{
    /* catches: a tag mapped to the wrong level, left in the relayed text, or a sub-tag cut with it */
    static const struct {
        const char *line;
        firc_log_level_t level;
        const char *text;
    } cases[] = {
        {"tunvless[debug] tun: rx 40", FIRC_LOG_DEBUG, "tun: rx 40"},
        {"tunvless[info]: up", FIRC_LOG_INFO, "up"},
        {"tunvless[warn]: bad option", FIRC_LOG_WARN, "bad option"},
        {"tunvless[warn] tunnel: device x was not created", FIRC_LOG_WARN, "tunnel: device x was not created"},
        {"tunvless[error]: no usable node", FIRC_LOG_ERROR, "no usable node"},
        {"tunvless[error]:no space", FIRC_LOG_ERROR, "no space"},
        {"tunvless[error]:", FIRC_LOG_ERROR, ""},
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        firc_log_level_t got;
        const char *rest = rest_of(cases[i].line, &got);
        ASSERT_EQm(cases[i].line, cases[i].level, got);
        ASSERTm(cases[i].line, rest != NULL);
        ASSERT_STR_EQm(cases[i].line, cases[i].text, rest);
    }
    PASS();
}

TEST anything_but_a_whole_tag_is_info_and_kept(void)
{
    /* catches: a prefix of a tag, an unknown level or an untagged line taken as a level, or cut */
    static const char *const lines[] = {
        "tunvless[warn]ing: not a warn tag",
        "tunvless[warn]",
        "tunvless[fatal]: no such level",
        "tunvless[trace] tun: gone",
        "tunvless[Error]: case matters",
        "tunvless: more than 64 routes",
        "tun-stats[0]: 1.0 MB/s",
        " tunvless[warn]: indented",
        "",
    };
    for (size_t i = 0; i < sizeof lines / sizeof lines[0]; i++) {
        firc_log_level_t got;
        const char *rest = rest_of(lines[i], &got);
        ASSERT_EQm(lines[i], FIRC_LOG_INFO, got);
        ASSERT_STR_EQm(lines[i], lines[i], rest);
    }
    PASS();
}

TEST the_tag_is_read_within_len(void)
{
    /* catches: the tag matched past len, where the line has already ended */
    const char s[] = "tunvless[warn]: x";
    size_t skip = 99;
    ASSERT_EQ(FIRC_LOG_INFO, firc_tun_err_level(s, 14, &skip));
    ASSERT_EQ((size_t)0, skip);
    ASSERT_EQ(FIRC_LOG_WARN, firc_tun_err_level(s, 15, &skip));
    ASSERT_EQ((size_t)15, skip);
    PASS();
}

TEST a_check_event_carries_verdict_timings_and_index(void)
{
    firc_tev_t e = parse("{\"type\":\"check\",\"node\":\"NL-3\",\"index\":5,\"ok\":true,\"handshake_ms\":120,"
                         "\"first_byte_ms\":340}");
    ASSERT_EQ(FIRC_TEV_CHECK, e.kind);
    ASSERT_STR_EQ("NL-3", e.node);
    ASSERT_EQ(5, e.index);
    ASSERT_EQ(-1, e.pos);
    ASSERT(e.check_ok);
    ASSERT_EQ(120, e.hs_ms);
    ASSERT_EQ(340, e.ttfb_ms);
    ASSERT_STR_EQ("", e.why);
    PASS();
}

TEST a_failed_check_keeps_its_reason_and_unmeasured_timings(void)
{
    firc_tev_t e = parse("{\"type\":\"check\",\"node\":\"N\",\"index\":0,\"ok\":false,\"handshake_ms\":-1,"
                         "\"first_byte_ms\":-1,\"why\":\"timed out\"}");
    ASSERT_EQ(FIRC_TEV_CHECK, e.kind);
    ASSERT_FALSE(e.check_ok);
    ASSERT_EQ(-1, e.hs_ms);
    ASSERT_EQ(-1, e.ttfb_ms);
    ASSERT_STR_EQ("timed out", e.why);
    PASS();
}

TEST a_failed_check_carries_its_code_and_arg(void)
{
    firc_tev_t e = parse("{\"type\":\"check\",\"node\":\"n\",\"index\":3,\"ok\":false,\"handshake_ms\":-1,"
                         "\"first_byte_ms\":-1,\"why\":\"the check URL answered 403, not 204\",\"code\":\"check_url\","
                         "\"arg\":\"403\"}");
    ASSERT_EQ(FIRC_TEV_CHECK, e.kind);
    ASSERT_STR_EQ("check_url", e.code);
    ASSERT_STR_EQ("403", e.arg);
    e = parse("{\"type\":\"check\",\"node\":\"n\",\"ok\":false,\"why\":\"x\"}");
    ASSERT_EQ(FIRC_TEV_CHECK, e.kind);
    ASSERT_STR_EQ("", e.code);
    ASSERT_STR_EQ("", e.arg);
    e = parse("{\"type\":\"check\",\"node\":\"n\",\"ok\":false,\"code\":\"abcdefghijklmnopqrstuvw\"}");
    ASSERT_EQ(FIRC_TEV_CHECK, e.kind);
    ASSERT_STR_EQ("abcdefghijklmnopqrstuvw", e.code);
    e = parse("{\"type\":\"check\",\"node\":\"n\",\"ok\":false,\"code\":\"tcp_refused0\"}");
    ASSERT_STR_EQ("tcp_refused0", e.code);
    PASS();
}

TEST a_bad_check_code_is_other_and_a_bad_arg_absent(void)
{
    const char *bad[] = {"\"\"", "\"Dns\"", "\"tcp-refused\"", "\"a b\"", "\"abcdefghijklmnopqrstuvwx\"", "7", "null"};
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        char line[256];
        snprintf(line, sizeof line,
                 "{\"type\":\"check\",\"node\":\"n\",\"ok\":false,\"why\":\"w\",\"code\":%s,\"arg\":\"9\"}", bad[i]);
        firc_tev_t e = parse(line);
        ASSERT_EQ(FIRC_TEV_CHECK, e.kind);
        ASSERT_STR_EQ("other", e.code);
        ASSERT_STR_EQ("9", e.arg);
        ASSERT_STR_EQ("w", e.why);
    }
    const char *args[] = {"403", "null", "[1]", "{}", "true"};
    for (size_t i = 0; i < sizeof args / sizeof args[0]; i++) {
        char line[256];
        snprintf(line, sizeof line, "{\"type\":\"check\",\"node\":\"n\",\"ok\":false,\"code\":\"dns\",\"arg\":%s}",
                 args[i]);
        firc_tev_t e = parse(line);
        ASSERT_EQ(FIRC_TEV_CHECK, e.kind);
        ASSERT_STR_EQ("dns", e.code);
        ASSERT_STR_EQ("", e.arg);
    }
    PASS();
}

TEST a_failed_measurement_carries_its_code_and_arg_as_a_check_does(void)
{
#define BW_NODE "{\"type\":\"bw_node\",\"node\":\"n\",\"mbps\":0,\"bytes\":0,\"admitted\":false,\"age\":0,"
    firc_tev_t e = parse(BW_NODE "\"why\":\"HTTP status 404\",\"code\":\"bw_status\",\"arg\":\"404\"}");
    ASSERT_EQ(FIRC_TEV_BW_NODE, e.kind);
    ASSERT_STR_EQ("HTTP status 404", e.why);
    ASSERT_STR_EQ("bw_status", e.code);
    ASSERT_STR_EQ("404", e.arg);
    e = parse(BW_NODE "\"why\":\"\"}");
    ASSERT_EQ(FIRC_TEV_BW_NODE, e.kind);
    ASSERT_STR_EQ("", e.code);
    ASSERT_STR_EQ("", e.arg);
    e = parse(BW_NODE "\"why\":\"w\",\"code\":\"Bad Code\",\"arg\":7}");
    ASSERT_EQ(FIRC_TEV_BW_NODE, e.kind);
    ASSERT_STR_EQ("other", e.code);
    ASSERT_STR_EQ("", e.arg);
#undef BW_NODE
    PASS();
}

TEST a_long_check_arg_is_cut_on_a_letter(void)
{
    char line[512], arg[200] = "";
    for (int i = 0; i < 40; i++)
        strcat(arg, "\xd1\x8f");
    snprintf(line, sizeof line, "{\"type\":\"check\",\"node\":\"n\",\"ok\":false,\"code\":\"quic_closed\",\"arg\":\"%s\"}",
             arg);
    firc_tev_t e = parse(line);
    ASSERT_EQ(FIRC_TEV_CHECK, e.kind);
    ASSERT_EQ(62u, strlen(e.arg));
    ASSERT_EQ(0, memcmp(arg, e.arg, 62));
    memset(arg, 'a', 70);
    arg[70] = 0;
    snprintf(line, sizeof line, "{\"type\":\"check\",\"node\":\"n\",\"ok\":false,\"code\":\"quic_closed\",\"arg\":\"%s\"}",
             arg);
    e = parse(line);
    ASSERT_EQ(63u, strlen(e.arg));
    PASS();
}

TEST a_check_without_timings_or_index_reads_them_unset(void)
{
    firc_tev_t e = parse("{\"type\":\"check\",\"node\":\"N\",\"ok\":true,\"later\":[1,2]}");
    ASSERT_EQ(FIRC_TEV_CHECK, e.kind);
    ASSERT_EQ(-1, e.index);
    ASSERT_EQ(-1, e.hs_ms);
    ASSERT_EQ(-1, e.ttfb_ms);
    ASSERT(e.check_ok);
    PASS();
}

TEST a_malformed_check_is_bad(void)
{
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"check\",\"node\":\"N\",\"handshake_ms\":1}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"check\",\"node\":\"N\",\"ok\":1}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"check\",\"ok\":true}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"check\",\"node\":\"N\",\"ok\":true,\"handshake_ms\":-2}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"check\",\"node\":\"N\",\"ok\":true,\"first_byte_ms\":1.5}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"check\",\"node\":\"N\",\"ok\":true,\"handshake_ms\":\"3\"}").kind);
    ASSERT_EQ(FIRC_TEV_BAD,
              parse("{\"type\":\"check\",\"node\":\"N\",\"ok\":true,\"handshake_ms\":3600001}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"check\",\"node\":\"N\",\"ok\":false,\"why\":7}").kind);
    ASSERT_EQ(FIRC_TEV_CHECK,
              parse("{\"type\":\"check\",\"node\":\"N\",\"ok\":true,\"handshake_ms\":3600000}").kind);
    PASS();
}

TEST tunproto_svc_event(void)
{
    firc_tev_t e = parse("{\"type\":\"svc\",\"url\":\"https://chatgpt.com/\",\"ok\":true}");
    ASSERT_EQ(FIRC_TEV_SVC, e.kind);
    ASSERT_STR_EQ("https://chatgpt.com/", e.svc_url);
    ASSERT(e.svc_ok);
    e = parse("{\"type\":\"svc\",\"url\":\"http://a.test:8080/x\",\"ok\":false}");
    ASSERT_EQ(FIRC_TEV_SVC, e.kind);
    ASSERT_STR_EQ("http://a.test:8080/x", e.svc_url);
    ASSERT_FALSE(e.svc_ok);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"svc\",\"ok\":true}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"svc\",\"url\":\"https://a.test/\"}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"svc\",\"url\":7,\"ok\":true}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"svc\",\"url\":\"https://a.test/\",\"ok\":1}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"svc\",\"url\":\"https://a.test/\\u0000x\",\"ok\":true}").kind);
    PASS();
}

TEST tunproto_svc_url_past_its_buffer_is_bad(void)
{
    char url[300];
    memcpy(url, "https://a.test/", 15);
    memset(url + 15, 'p', 257 - 15);
    url[257] = 0;
    char line[400];
    snprintf(line, sizeof line, "{\"type\":\"svc\",\"url\":\"%s\",\"ok\":true}", url);
    ASSERT_EQ(FIRC_TEV_BAD, parse(line).kind);
    url[256] = 0;
    snprintf(line, sizeof line, "{\"type\":\"svc\",\"url\":\"%s\",\"ok\":true}", url);
    firc_tev_t e = parse(line);
    ASSERT_EQ(FIRC_TEV_SVC, e.kind);
    ASSERT_STR_EQ(url, e.svc_url);
    PASS();
}

TEST tunproto_bw_events(void)
{
    firc_tev_t e = parse("{\"type\":\"bw\",\"running\":true,\"mode\":\"recovery\",\"spent\":268435456}");
    ASSERT_EQ(FIRC_TEV_BW, e.kind);
    ASSERT(e.bw_running);
    ASSERT_STR_EQ("recovery", e.bw_mode);
    ASSERT_EQ((uint64_t)268435456, e.bw_spent);
    e = parse("{\"type\":\"bw\",\"running\":false,\"mode\":\"\",\"spent\":0}");
    ASSERT_EQ(FIRC_TEV_BW, e.kind);
    ASSERT_FALSE(e.bw_running);
    ASSERT_STR_EQ("", e.bw_mode);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"bw\",\"running\":\"yes\",\"mode\":\"full\",\"spent\":0}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"bw\",\"running\":true,\"spent\":0}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"bw\",\"running\":true,\"mode\":\"0123456789abcdef\",\"spent\":0}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"bw\",\"running\":true,\"mode\":\"a\\u0000b\"}").kind);

    e = parse("{\"type\":\"bw_node\",\"index\":3,\"node\":\"NL-1\",\"mbps\":123.5,\"bytes\":4194304,\"admitted\":true,\"why\":\"\",\"age\":4294967295}");
    ASSERT_EQ(FIRC_TEV_BW_NODE, e.kind);
    ASSERT_EQ(3, e.index);
    ASSERT_STR_EQ("NL-1", e.node);
    ASSERT(e.bw_mbps > 123.4 && e.bw_mbps < 123.6);
    ASSERT_EQ((uint64_t)4194304, e.bw_bytes);
    ASSERT_EQ(4294967295u, e.bw_age_s);
    ASSERT(e.bw_admitted);
    ASSERT_STR_EQ("", e.why);
    e = parse("{\"type\":\"bw_node\",\"node\":\"DE-1\",\"mbps\":0,\"bytes\":0,\"admitted\":false,\"why\":\"HTTP 429\",\"age\":0}");
    ASSERT_EQ(FIRC_TEV_BW_NODE, e.kind);
    ASSERT_EQ(-1, e.index);
    ASSERT_STR_EQ("HTTP 429", e.why);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"bw_node\",\"node\":\"A\",\"mbps\":-1,\"bytes\":0,\"admitted\":false,\"age\":0}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"bw_node\",\"node\":\"A\",\"mbps\":1000000001,\"bytes\":0,\"admitted\":false,\"age\":0}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"bw_node\",\"node\":\"A\",\"mbps\":10,\"bytes\":-1,\"admitted\":false,\"age\":0}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"bw_node\",\"node\":\"A\",\"mbps\":10,\"bytes\":1000000000000001,\"admitted\":false,\"age\":0}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"bw_node\",\"node\":\"A\",\"mbps\":10,\"bytes\":1.5,\"admitted\":false,\"age\":0}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"bw_node\",\"node\":\"A\",\"mbps\":10,\"bytes\":0,\"admitted\":1,\"age\":0}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"bw_node\",\"node\":\"A\",\"mbps\":10,\"bytes\":0,\"admitted\":false,\"why\":null,\"age\":0}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"bw_node\",\"node\":\"A\\u0000B\",\"mbps\":10,\"bytes\":0,\"admitted\":false,\"age\":0}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"bw_node\",\"node\":\"A\",\"mbps\":10,\"bytes\":0,\"admitted\":false,\"why\":\"x\\u0000y\",\"age\":0}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"bw\",\"running\":true,\"mode\":\"full\"}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"bw\",\"running\":true,\"mode\":\"full\",\"spent\":-1}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"bw_node\",\"node\":\"A\",\"mbps\":10,\"bytes\":0,\"admitted\":false}").kind);
    ASSERT_EQ(FIRC_TEV_BAD, parse("{\"type\":\"bw_node\",\"node\":\"A\",\"mbps\":10,\"bytes\":0,\"admitted\":false,\"age\":4294967296}").kind);
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    RUN_TEST(two_lines_one_call);
    RUN_TEST(line_split_across_reads);
    RUN_TEST(oversize_line_dropped_not_split);
    RUN_TEST(max_length_line_kept_and_next_oversize_dropped);
    RUN_TEST(embedded_nul_keeps_full_len);
    RUN_TEST(parse_active);
    RUN_TEST(parse_ready);
    RUN_TEST(parse_node_down);
    RUN_TEST(parse_node_up);
    RUN_TEST(parse_no_node);
    RUN_TEST(retry_out_of_range_is_bad);
    RUN_TEST(why_truncated_to_fit);
    RUN_TEST(long_node_and_dev_truncated);
    RUN_TEST(malformed_lines_are_bad);
    RUN_TEST(nine_active_names_is_bad_eight_ok);
    RUN_TEST(embedded_nul_does_not_read_past_len);
    RUN_TEST(parse_nodes_ack_and_pins_full);
    RUN_TEST(parse_pins_ack_and_pinlost);
    RUN_TEST(a_refused_line_carries_its_number_code_and_why);
    RUN_TEST(a_refused_line_needs_a_line_from_one_a_code_and_a_why);
    RUN_TEST(a_bad_refusal_code_is_other);
    RUN_TEST(a_long_refusal_why_is_cut_on_a_letter);
    RUN_TEST(parse_index_next_to_names);
    RUN_TEST(a_check_event_carries_verdict_timings_and_index);
    RUN_TEST(a_failed_check_keeps_its_reason_and_unmeasured_timings);
    RUN_TEST(a_failed_check_carries_its_code_and_arg);
    RUN_TEST(a_bad_check_code_is_other_and_a_bad_arg_absent);
    RUN_TEST(a_failed_measurement_carries_its_code_and_arg_as_a_check_does);
    RUN_TEST(a_long_check_arg_is_cut_on_a_letter);
    RUN_TEST(a_check_without_timings_or_index_reads_them_unset);
    RUN_TEST(tunproto_svc_event);
    RUN_TEST(tunproto_svc_url_past_its_buffer_is_bad);
    RUN_TEST(tunproto_bw_events);
    RUN_TEST(a_malformed_check_is_bad);
    RUN_TEST(active_v6_flags_stay_aligned_with_the_names);
    RUN_TEST(a_v6_array_of_another_length_is_ignored_whole);
    RUN_TEST(an_empty_active_list_is_no_live_node);
    RUN_TEST(ready_carries_tcp_port_and_absent_reads_as_zero);
    RUN_TEST(a_bad_tcp_port_is_bad);
    RUN_TEST(ready_carries_the_ipv6_port_beside_the_ipv4_one);
    RUN_TEST(map_and_close_carry_counts);
    RUN_TEST(bytes_carry_two_u32_counts);
    RUN_TEST(inbound_event_parses);
    RUN_TEST(inbound_port_must_be_1_to_65535);
    RUN_TEST(inbound_why_is_cut_to_its_field);
    RUN_TEST(ibytes_parse_like_bytes);
    RUN_TEST(inbounds_ack_has_count);
    RUN_TEST(miss_carries_a_fake_of_either_family);
    RUN_TEST(tunproto_parses_dsy);
    RUN_TEST(dsy_user_name_ok_follows_the_name_rule);
    RUN_TEST(parse_dsy_reads_string_ids);
    RUN_TEST(tunproto_parses_dsy_reset);
    RUN_TEST(parse_dsy_reads_proto_and_closed);
    RUN_TEST(a_list_row_reads_as_an_event_row_with_a_request);
    RUN_TEST(a_list_end_reads_the_request_and_the_count);
    RUN_TEST(a_flow_line_names_the_client_the_destination_and_what_it_plays);
    RUN_TEST(a_flow_line_that_plays_nothing_known_is_bad);
    RUN_TEST(a_flow_list_end_reads_the_request_and_the_count);
    RUN_TEST(a_gone_row_names_the_host_the_protocol_and_the_total);
    RUN_TEST(parse_dsy_defaults_tcp_open);
    RUN_TEST(parse_dsy_reads_seen);
    RUN_TEST(parse_dsy_reads_via_learning_retry_at);
    RUN_TEST(parse_dsy_refuses_learning_without_fallback);
    RUN_TEST(tunproto_rejects_bad_dsy);
    RUN_TEST(tunproto_parses_dsyown);
    RUN_TEST(tunproto_rejects_bad_dsyown);
    RUN_TEST(each_tag_gives_its_level_and_is_cut);
    RUN_TEST(anything_but_a_whole_tag_is_info_and_kept);
    RUN_TEST(the_tag_is_read_within_len);
    GREATEST_MAIN_END();
}
