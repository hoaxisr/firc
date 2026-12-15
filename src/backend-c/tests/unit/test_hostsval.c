#include "greatest.h"

#include <string.h>

#include "firc/hostsval.h"

TEST an_ipv4_answer_is_a(void)
{
    firc_hosts_value_t v;
    const char *why = NULL;
    ASSERT(firc_hosts_value_parse("192.168.1.10", &v, &why));
    ASSERT_EQ(FIRC_HOSTS_V4, v.kind);
    static const uint8_t want[4] = {192, 168, 1, 10};
    ASSERT_MEM_EQ(want, v.addr, 4);
    PASS();
}

TEST an_ipv6_answer_is_aaaa(void)
{
    firc_hosts_value_t v;
    const char *why = NULL;
    ASSERT(firc_hosts_value_parse("2001:db8::10", &v, &why));
    ASSERT_EQ(FIRC_HOSTS_V6, v.kind);
    static const uint8_t want[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x10};
    ASSERT_MEM_EQ(want, v.addr, 16);
    PASS();
}

TEST a_v4_mapped_answer_is_aaaa(void)
{
    firc_hosts_value_t v;
    const char *why = NULL;
    ASSERT(firc_hosts_value_parse("::ffff:192.0.2.1", &v, &why));
    ASSERT_EQ(FIRC_HOSTS_V6, v.kind);
    static const uint8_t want[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 1};
    ASSERT_MEM_EQ(want, v.addr, 16);
    PASS();
}

TEST a_name_answer_is_cname_folded(void)
{
    firc_hosts_value_t v;
    const char *why = NULL;
    ASSERT(firc_hosts_value_parse("NAS.Lan.", &v, &why));
    ASSERT_EQ(FIRC_HOSTS_CNAME, v.kind);
    ASSERT_STR_EQ("nas.lan", v.name);
    PASS();
}

TEST an_empty_or_spaced_answer_is_refused(void)
{
    static const char *const bad[] = {"", " ", "\t", " 192.0.2.1", "192.0.2.1 ", "nas lan", "nas\tlan", " nas.lan"};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        firc_hosts_value_t v;
        const char *why = NULL;
        ASSERT_FALSEm(bad[i], firc_hosts_value_parse(bad[i], &v, &why));
        ASSERTm(bad[i], why != NULL);
    }
    firc_hosts_value_t v;
    const char *why = NULL;
    ASSERT_FALSE(firc_hosts_value_parse(NULL, &v, &why));
    ASSERT(why != NULL);
    PASS();
}

TEST a_name_the_domain_rule_refuses_is_refused(void)
{
    static const char *const bad[] = {"nas..lan", ".nas.lan", "nas.lan..", "n*s.lan", "nas!.lan", "1.2.3.4/32"};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        firc_hosts_value_t v;
        const char *why = NULL;
        ASSERT_FALSEm(bad[i], firc_hosts_value_parse(bad[i], &v, &why));
        ASSERTm(bad[i], why != NULL);
    }
    PASS();
}

TEST a_name_ending_in_an_all_digit_label_is_refused(void)
{
    static const char *const bad[] = {"192.168.1.010", "10.0.0.1.", "host.123", "7", "999.999.999.999"};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        firc_hosts_value_t v;
        const char *why = NULL;
        ASSERT_FALSEm(bad[i], firc_hosts_value_parse(bad[i], &v, &why));
        ASSERTm(bad[i], why != NULL);
    }
    static const char *const good[] = {"1.lan", "123.4a", "a1", "host-1.x9"};
    for (size_t i = 0; i < sizeof(good) / sizeof(good[0]); i++) {
        firc_hosts_value_t v;
        const char *why = NULL;
        ASSERTm(good[i], firc_hosts_value_parse(good[i], &v, &why));
        ASSERT_EQm(good[i], FIRC_HOSTS_CNAME, v.kind);
    }
    PASS();
}

TEST a_name_of_253_characters_fits(void)
{
    char text[254];
    memset(text, 'a', sizeof(text) - 1);
    text[253] = '\0';
    for (size_t i = 63; i < 253; i += 64) { text[i] = '.'; }
    firc_hosts_value_t v;
    const char *why = NULL;
    ASSERT(firc_hosts_value_parse(text, &v, &why));
    ASSERT_EQ(FIRC_HOSTS_CNAME, v.kind);
    ASSERT_STR_EQ(text, v.name);
    PASS();
}

TEST an_address_is_written_canonical_and_a_name_is_refused(void)
{
    char out[FIRC_HOSTS_ANSWER_CAP];
    const char *why = NULL;
    ASSERT(firc_hosts_addr_canon("2001:DB8::0:10", out, &why));
    ASSERT_STR_EQ("2001:db8::10", out);
    ASSERT(firc_hosts_addr_canon("::FFFF:1.2.3.4", out, &why));
    ASSERT_STR_EQ("::ffff:1.2.3.4", out);
    ASSERT(firc_hosts_addr_canon("10.0.0.1", out, &why));
    ASSERT_STR_EQ("10.0.0.1", out);
    why = NULL;
    ASSERT_FALSE(firc_hosts_addr_canon("target.example", out, &why));
    ASSERT(why != NULL);
    why = NULL;
    ASSERT_FALSE(firc_hosts_addr_canon("not an answer", out, &why));
    ASSERT(why != NULL);
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    RUN_TEST(an_ipv4_answer_is_a);
    RUN_TEST(an_ipv6_answer_is_aaaa);
    RUN_TEST(a_v4_mapped_answer_is_aaaa);
    RUN_TEST(a_name_answer_is_cname_folded);
    RUN_TEST(an_empty_or_spaced_answer_is_refused);
    RUN_TEST(a_name_the_domain_rule_refuses_is_refused);
    RUN_TEST(a_name_ending_in_an_all_digit_label_is_refused);
    RUN_TEST(a_name_of_253_characters_fits);
    RUN_TEST(an_address_is_written_canonical_and_a_name_is_refused);
    GREATEST_MAIN_END();
}
