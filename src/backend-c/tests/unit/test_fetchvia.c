#include "greatest.h"

#include <string.h>

#include "firc/fetchvia.h"

TEST the_four_kinds_parse(void) {
    static const struct {
        const char *s;
        firc_via_kind_t kind;
    } ok[] = {
        {"wan", FIRC_VIA_WAN},
        {"group", FIRC_VIA_GROUP},
        {"tunnel1", FIRC_VIA_TUNNEL},
        {"a_b-C9", FIRC_VIA_TUNNEL},
        {"abcdefghijklmno", FIRC_VIA_TUNNEL},
        {"iface:Wireguard0", FIRC_VIA_IFACE},
        {"iface:abcdefghijklmno", FIRC_VIA_IFACE},
    };
    for (size_t i = 0; i < sizeof ok / sizeof ok[0]; i++) {
        firc_via_kind_t kind = (firc_via_kind_t)-1;
        ASSERTm(ok[i].s, firc_fetch_via_parse(ok[i].s, &kind));
        ASSERT_EQ_FMTm(ok[i].s, (int)ok[i].kind, (int)kind, "%d");
    }
    PASS();
}

TEST empty_upper_case_and_bad_names_are_refused(void) {
    static const char *const bad[] = {
        "",
        "WAN",
        "Group",
        "iface:",
        "iface:a b",
        "iface:abcdefghijklmnop",
        "tun/1",
        "tun:1",
        "abcdefghijklmnop",
        "abcdefghijklmnopqrstuv",
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        firc_via_kind_t kind = FIRC_VIA_WAN;
        ASSERT_FALSEm(bad[i], firc_fetch_via_parse(bad[i], &kind));
    }
    ASSERT_EQ(22, (int)strlen("abcdefghijklmnopqrstuv"));
    ASSERT_EQ(22, FIRC_FETCH_VIA_CAP);
    PASS();
}

TEST only_wan_and_group_in_any_case_are_reserved(void) {
    static const char *const reserved[] = {"wan", "group", "Wan", "WAN", "Group", "gROUP"};
    for (size_t i = 0; i < sizeof reserved / sizeof reserved[0]; i++) {
        ASSERTm(reserved[i], firc_tunnel_id_reserved(reserved[i]));
    }
    static const char *const free_ids[] = {"groups", "grou", "wan0", "awan", "tunnel1", ""};
    for (size_t i = 0; i < sizeof free_ids / sizeof free_ids[0]; i++) {
        ASSERT_FALSEm(free_ids[i], firc_tunnel_id_reserved(free_ids[i]));
    }
    PASS();
}

TEST a_route_ref_is_empty_a_tunnel_id_or_an_interface(void) {
    ASSERT(firc_route_ref_ok(""));
    ASSERT(firc_route_ref_ok("tunnel1"));
    ASSERT(firc_route_ref_ok("iface:PPPoE0"));
    ASSERT_FALSE(firc_route_ref_ok("iface:"));
    ASSERT_FALSE(firc_route_ref_ok("tun/1"));
    ASSERT_FALSE(firc_route_ref_ok("abcdefghijklmnop"));
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_TEST(the_four_kinds_parse);
    RUN_TEST(empty_upper_case_and_bad_names_are_refused);
    RUN_TEST(only_wan_and_group_in_any_case_are_reserved);
    RUN_TEST(a_route_ref_is_empty_a_tunnel_id_or_an_interface);
    GREATEST_MAIN_END();
}
