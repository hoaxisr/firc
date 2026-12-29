#include "greatest.h"

#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "firc/autolist.h"
#include "firc/autolistcand.h"
#include "firc/changes.h"
#include "firc/stamp.h"
#include "firc/tunstamp.h"

typedef struct {
    const char *name;
    size_t at;
    bool counts;
} field_t;

typedef uint64_t (*stamp_fn)(const void *v);

#define IN(T, f) {#f, offsetof(T, f), true}
#define NUM(T, f) {#f, offsetof(T, f) + (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__ ? sizeof((T){0}.f) - 1 : 0), true}
#define OUT(T, f) {#f, offsetof(T, f), false}
#define WRONG(stamp, base, fields) wrong(stamp, &(base), sizeof(base), fields, sizeof(fields) / sizeof((fields)[0]))

static const char *wrong(stamp_fn stamp, const void *base, size_t size, const field_t *f, size_t n)
{
    unsigned char *v = malloc(size);
    memcpy(v, base, size);
    uint64_t was = stamp(v);
    const char *bad = stamp(v) == was ? NULL : "the same value twice";
    for (size_t i = 0; bad == NULL && i < n; i++) {
        v[f[i].at] ^= 1;
        if ((stamp(v) != was) != f[i].counts) {
            bad = f[i].name;
        }
        v[f[i].at] ^= 1;
    }
    free(v);
    return bad;
}

static uint64_t text(const char *s) { return firc_stamp_text(FIRC_STAMP_START, s); }

TEST a_text_keeps_its_value_when_only_a_time_or_a_size_moves(void)
{
    static const char *const same[][2] = {
        {"Operation timed out after 5001 milliseconds with 0 bytes received",
         "Operation timed out after 4998 milliseconds with 517 bytes received"},
        {"Failed to connect to a.example port 443 after 21 ms: Could not connect",
         "Failed to connect to a.example port 443 after 1034 ms: Could not connect"},
        {"timed out with 0 out of 900 bytes received", "timed out with 12 out of 70000 bytes received"},
        {"not ready within 5 s", "not ready within 10 s"},
        {"no answer in 5s", "no answer in 12s"},
        {"slow for 1 seconds", "slow for 30 seconds"},
        {"1 byte", "2 byte"},
    };
    for (size_t i = 0; i < sizeof same / sizeof same[0]; i++) {
        ASSERT_EQm(same[i][0], text(same[i][0]), text(same[i][1]));
    }
    PASS();
}

TEST a_text_moves_with_any_other_number_or_word(void)
{
    static const char *const other[][2] = {
        {"HTTP 502", "HTTP 403"},
        {"answered 404", "answered 405"},
        {"connect to 192.0.2.1 port 443", "connect to 192.0.2.2 port 443"},
        {"connect to 192.0.2.1 port 443", "connect to 192.0.2.1 port 444"},
        {"502 servers", "503 servers"},
        {"error 5 msg", "error 6 msg"},
        {"timed out after 5 ms", "refused after 5 ms"},
        {"timed out", "timed ou"},
        {"", "x"},
    };
    for (size_t i = 0; i < sizeof other / sizeof other[0]; i++) {
        ASSERTm(other[i][0], text(other[i][0]) != text(other[i][1]));
    }
    ASSERTm("two texts in a row keep their border",
            firc_stamp_text(text("ab"), "c") != firc_stamp_text(text("a"), "bc"));
    PASS();
}

static uint64_t state(const void *v) { return firc_tunstamp_state(FIRC_STAMP_START, v); }

TEST the_state_of_a_tunnel(void)
{
    static const field_t f[] = {
        IN(firc_tun_state_t, status),    IN(firc_tun_state_t, since_ms),    IN(firc_tun_state_t, last_exit),
        IN(firc_tun_state_t, tcp_port),  IN(firc_tun_state_t, uplink_ok),   IN(firc_tun_state_t, why),
        NUM(firc_tun_state_t, n_active),  IN(firc_tun_state_t, active[0]),   IN(firc_tun_state_t, active[1]),
        NUM(firc_tun_state_t, n_ib),      IN(firc_tun_state_t, ib[0].port),  IN(firc_tun_state_t, ib[1].port),
        IN(firc_tun_state_t, ib[1].state), IN(firc_tun_state_t, ib[1].why), OUT(firc_tun_state_t, ib[1].rx),
        OUT(firc_tun_state_t, ib[1].tx), OUT(firc_tun_state_t, backoff_s),  OUT(firc_tun_state_t, active[4]),
    };
    firc_tun_state_t v = {.n_active = 2, .n_ib = 2, .why = "w", .active = {"a", "b"}};
    strcpy(v.ib[1].state, "up");
    strcpy(v.ib[1].why, "w");
    ASSERT_EQ(NULL, WRONG(state, v, f));
    PASS();
}

static uint64_t router(const void *v) { return firc_tunstamp_router(FIRC_STAMP_START, v); }

TEST what_the_router_says_of_a_tunnel(void)
{
    static const field_t f[] = {
        IN(firc_opkgtun_seen_t, state),      IN(firc_opkgtun_seen_t, saved),       IN(firc_opkgtun_seen_t, error),
        IN(firc_opkgtun_seen_t, policies),   IN(firc_opkgtun_seen_t, pol_error),   OUT(firc_opkgtun_seen_t, name),
        OUT(firc_opkgtun_seen_t, rechecked), OUT(firc_opkgtun_seen_t, turned),     OUT(firc_opkgtun_seen_t, toggled),
        OUT(firc_opkgtun_seen_t, router_up), OUT(firc_opkgtun_seen_t, removing),   OUT(firc_opkgtun_seen_t, route),
        OUT(firc_opkgtun_seen_t, route_reads), OUT(firc_opkgtun_seen_t, route_adds),
    };
    firc_opkgtun_seen_t v = {.name = "OpkgTun1", .error = "e", .pol_error = "p"};
    ASSERT_EQ(NULL, WRONG(router, v, f));
    PASS();
}

static uint64_t node(const void *v) { return firc_tunstamp_node(FIRC_STAMP_START, v); }

TEST a_node_row(void)
{
    static const field_t f[] = {
        IN(firc_tun_node_t, key),         IN(firc_tun_node_t, name),     IN(firc_tun_node_t, source),
        IN(firc_tun_node_t, is_new),      IN(firc_tun_node_t, excluded), IN(firc_tun_node_t, over_cap),
        IN(firc_tun_node_t, skip_reason), OUT(firc_tun_node_t, link_len),
    };
    firc_tun_node_t v = {.key = "k", .name = "n", .source = "s", .skip_reason = "r"};
    ASSERT_EQ(NULL, WRONG(node, v, f));
    PASS();
}

static uint64_t check(const void *v) { return firc_tunstamp_check(FIRC_STAMP_START, v); }

TEST the_check_of_a_node(void)
{
    static const field_t f[] = {
        IN(firc_tun_check_t, ok),     IN(firc_tun_check_t, why),      IN(firc_tun_check_t, code),
        IN(firc_tun_check_t, arg),    OUT(firc_tun_check_t, hs_ms),   OUT(firc_tun_check_t, ttfb_ms),
        OUT(firc_tun_check_t, at_ms),
    };
    firc_tun_check_t v = {.why = "HTTP 502", .code = "c", .arg = "a"};
    ASSERT_EQ(NULL, WRONG(check, v, f));
    firc_tun_check_t a = {.why = "no answer in 10 s", .arg = "300 bytes"};
    firc_tun_check_t b = {.why = "no answer in 15 s", .arg = "301 bytes"};
    ASSERT_EQ(check(&a), check(&b));
    PASS();
}

static uint64_t speed(const void *v) { return firc_tunstamp_speed(FIRC_STAMP_START, v); }

TEST the_speed_of_a_node(void)
{
    static const field_t f[] = {
        IN(firc_tun_speed_t, mbps), IN(firc_tun_speed_t, admitted), IN(firc_tun_speed_t, why),
        IN(firc_tun_speed_t, code), IN(firc_tun_speed_t, arg),      OUT(firc_tun_speed_t, at_ms),
    };
    firc_tun_speed_t v = {.mbps = 12.5, .why = "HTTP 502", .code = "c", .arg = "a"};
    ASSERT_EQ(NULL, WRONG(speed, v, f));
    firc_tun_speed_t a = {.why = "stalled after 10 bytes", .arg = "5 s"};
    firc_tun_speed_t b = {.why = "stalled after 900 bytes", .arg = "7 s"};
    ASSERT_EQ(speed(&a), speed(&b));
    PASS();
}

static uint64_t bw(const void *v) { return firc_tunstamp_bw(FIRC_STAMP_START, v); }

TEST the_speed_measurement_of_a_tunnel(void)
{
    static const field_t f[] = {
        IN(firc_tun_bw_state_t, have),   IN(firc_tun_bw_state_t, running), IN(firc_tun_bw_state_t, mode),
        OUT(firc_tun_bw_state_t, spent), OUT(firc_tun_bw_state_t, day),
    };
    firc_tun_bw_state_t v = {.mode = "m"};
    ASSERT_EQ(NULL, WRONG(bw, v, f));
    PASS();
}

static uint64_t sub(const void *v) { return firc_tunstamp_sub(FIRC_STAMP_START, v); }

TEST a_subscription(void)
{
    static const field_t f[] = {
        IN(firc_tun_sub_state_t, last_ok_ms), IN(firc_tun_sub_state_t, last_try_ms), IN(firc_tun_sub_state_t, error),
        IN(firc_tun_sub_state_t, fetching),   IN(firc_tun_sub_state_t, nodes),       OUT(firc_tun_sub_state_t, url_hash),
        OUT(firc_tun_sub_state_t, info),
    };
    firc_tun_sub_state_t v = {.url_hash = "u", .error = "e"};
    ASSERT_EQ(NULL, WRONG(sub, v, f));
    PASS();
}

static uint64_t resolver(const void *v) { return firc_changes_resolver(FIRC_STAMP_START, v); }

TEST the_resolver_of_a_group(void)
{
    static const field_t f[] = {
        IN(firc_app_resolver_info_t, source),
        NUM(firc_app_resolver_info_t, n_servers),
        IN(firc_app_resolver_info_t, servers[1].ip.b[3]),
        IN(firc_app_resolver_info_t, servers[1].port),
        IN(firc_app_resolver_info_t, urls[1]),
        IN(firc_app_resolver_info_t, health.has_last),
        IN(firc_app_resolver_info_t, health.reason),
        IN(firc_app_resolver_info_t, health.resting),
        OUT(firc_app_resolver_info_t, urls[2]),
        OUT(firc_app_resolver_info_t, health.total),
        OUT(firc_app_resolver_info_t, health.fallbacks),
        OUT(firc_app_resolver_info_t, health.last_ago_ms),
        OUT(firc_app_resolver_info_t, health.since_ago_ms),
        OUT(firc_app_resolver_info_t, wall_s),
    };
    firc_app_resolver_info_t v = {.n_servers = 2, .health = {.has_last = true, .reason = 2}};
    v.servers[0].ip.len = v.servers[1].ip.len = 4;
    ASSERT_EQ(NULL, WRONG(resolver, v, f));
    static const field_t stale[] = {OUT(firc_app_resolver_info_t, health.reason)};
    v.health.has_last = false;
    ASSERT_EQ(NULL, WRONG(resolver, v, stale));
    PASS();
}

static uint64_t strategy_check(const void *v) { return firc_changes_check(FIRC_STAMP_START, v); }

TEST a_strategy_check(void)
{
    static const field_t f[] = {
        IN(firc_stratcheck_view_t, id),
        IN(firc_stratcheck_view_t, state),
        IN(firc_stratcheck_view_t, end),
        IN(firc_stratcheck_view_t, found),
        IN(firc_stratcheck_view_t, done),
        IN(firc_stratcheck_view_t, site[1].base[0].state),
        IN(firc_stratcheck_view_t, site[1].base[1].opened),
        IN(firc_stratcheck_view_t, row[1].cell[0].state),
        IN(firc_stratcheck_view_t, row[1].cell[1].tried),
        OUT(firc_stratcheck_view_t, left_s),
        OUT(firc_stratcheck_view_t, site[1].host),
        OUT(firc_stratcheck_view_t, site[2].base[0].state),
        OUT(firc_stratcheck_view_t, row[2].cell[0].state),
    };
    static firc_stratcheck_view_t v = {.id = 4, .n_sites = 2, .n_rows = 2};
    ASSERT_EQ(NULL, WRONG(strategy_check, v, f));
    PASS();
}

static uint64_t listen_of(const void *v) { return firc_changes_listen(FIRC_STAMP_START, v, "busy"); }

TEST the_dns_port(void)
{
    static const field_t f[] = {
        IN(firc_dnsproxy_listen_t, listening),    IN(firc_dnsproxy_listen_t, type),
        IN(firc_dnsproxy_listen_t, held),         IN(firc_dnsproxy_listen_t, holder.name),
        IN(firc_dnsproxy_listen_t, holder.pid),   OUT(firc_dnsproxy_listen_t, busy),
        OUT(firc_dnsproxy_listen_t, port),
    };
    firc_dnsproxy_listen_t v = {.type = 2, .held = true, .holder = {.pid = 40, .name = "other"}};
    ASSERT_EQ(NULL, WRONG(listen_of, v, f));
    ASSERT(firc_changes_listen(FIRC_STAMP_START, &v, "busy") != firc_changes_listen(FIRC_STAMP_START, &v, "denied"));
    static const field_t open[] = {OUT(firc_dnsproxy_listen_t, type), OUT(firc_dnsproxy_listen_t, held)};
    v.listening = true;
    ASSERT_EQ(NULL, WRONG(listen_of, v, open));
    ASSERT_EQ(listen_of(&v), firc_changes_listen(FIRC_STAMP_START, &v, "an old error"));
    PASS();
}

static uint64_t cand(const void *v) { return firc_al_cand_stamp(v); }

TEST a_name_the_automatic_list_found(void)
{
    static const field_t f[] = {
        IN(firc_al_cand_t, domain),   IN(firc_al_cand_t, host),     IN(firc_al_cand_t, why),
        IN(firc_al_cand_t, state),    IN(firc_al_cand_t, by_domain), OUT(firc_al_cand_t, notes),
        OUT(firc_al_cand_t, fails),   OUT(firc_al_cand_t, clients), OUT(firc_al_cand_t, n_clients),
        OUT(firc_al_cand_t, last_at),
    };
    firc_al_cand_t v = {.domain = "d", .host = "h"};
    ASSERT_EQ(NULL, WRONG(cand, v, f));
    PASS();
}

static uint64_t addr(const void *v) { return firc_autolist_addr_stamp(v); }

TEST an_address_the_automatic_list_found(void)
{
    static const field_t failed[] = {
        IN(firc_autolist_addr_t, server.b),   IN(firc_autolist_addr_t, port),       IN(firc_autolist_addr_t, proto),
        IN(firc_autolist_addr_t, name),       IN(firc_autolist_addr_t, outcome),    IN(firc_autolist_addr_t, why),
        OUT(firc_autolist_addr_t, how),       OUT(firc_autolist_addr_t, group),     OUT(firc_autolist_addr_t, fails),
        OUT(firc_autolist_addr_t, first_at),  OUT(firc_autolist_addr_t, last_at),   OUT(firc_autolist_addr_t, n_clients),
        OUT(firc_autolist_addr_t, clients),
    };
    static const field_t bypass[] = {
        IN(firc_autolist_addr_t, how), IN(firc_autolist_addr_t, group), OUT(firc_autolist_addr_t, why),
        IN(firc_autolist_addr_t, server.b), IN(firc_autolist_addr_t, outcome),
    };
    firc_autolist_addr_t v = {.server = {.len = 4}, .name = "n", .group = "0a", .why = 2, .how = 1};
    ASSERT_EQ(NULL, WRONG(addr, v, failed));
    v.outcome = FIRC_AL_OUTCOME_BYPASS;
    ASSERT_EQ(NULL, WRONG(addr, v, bypass));
    PASS();
}

SUITE(stamps)
{
    RUN_TEST(a_text_keeps_its_value_when_only_a_time_or_a_size_moves);
    RUN_TEST(a_text_moves_with_any_other_number_or_word);
    RUN_TEST(the_state_of_a_tunnel);
    RUN_TEST(what_the_router_says_of_a_tunnel);
    RUN_TEST(a_node_row);
    RUN_TEST(the_check_of_a_node);
    RUN_TEST(the_speed_of_a_node);
    RUN_TEST(the_speed_measurement_of_a_tunnel);
    RUN_TEST(a_subscription);
    RUN_TEST(the_resolver_of_a_group);
    RUN_TEST(a_strategy_check);
    RUN_TEST(the_dns_port);
    RUN_TEST(a_name_the_automatic_list_found);
    RUN_TEST(an_address_the_automatic_list_found);
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    RUN_SUITE(stamps);
    GREATEST_MAIN_END();
}
