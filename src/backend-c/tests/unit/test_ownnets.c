#include "greatest.h"

#include <fcntl.h>
#include <string.h>
#include <unistd.h>

#include "firc/log.h"
#include "firc/ownnets.h"

#define MIN10 (10u * 60u * 1000u)

static firc_ifaddr_t addr(const char *iface, uint8_t last, uint8_t prefix)
{
    firc_ifaddr_t a = {.family = 2, .prefix = prefix, .addr = {10, 0, 0, last}};
    snprintf(a.iface, sizeof(a.iface), "%s", iface);
    return a;
}

TEST the_names_ignore_addresses_order_and_repeats(void)
{
    firc_ifaddr_t one[] = {addr("br0", 1, 24), addr("nwg0", 1, 24)};
    firc_ifaddr_t moved[] = {addr("nwg0", 9, 16), addr("br0", 7, 24), addr("br0", 8, 25)};
    firc_ifaddr_t more[] = {addr("br0", 1, 24), addr("nwg0", 1, 24), addr("nwg5", 1, 24)};
    firc_ifaddr_t fewer[] = {addr("br0", 1, 24)};
    uint64_t a = firc_ownnets_names(one, 2);
    ASSERT_EQ(a, firc_ownnets_names(moved, 3));
    ASSERT(a != firc_ownnets_names(more, 3));
    ASSERT(a != firc_ownnets_names(fewer, 1));
    ASSERT(firc_ownnets_names(fewer, 1) != firc_ownnets_names(NULL, 0));
    PASS();
}

TEST clients_of_the_router_s_vpn_server_leave_the_names_alone(void)
{
    firc_ifaddr_t one[] = {addr("br0", 1, 24), addr("nwg0", 1, 24)};
    firc_ifaddr_t client[] = {addr("br0", 1, 24), addr("ppp1", 1, 32), addr("ppp1", 9, 32), addr("nwg0", 1, 24),
                              addr("l2tp2", 3, 0)};
    client[2].peer = true;
    firc_ifaddr_t six = addr("sstp0", 1, 128);
    six.family = 10;
    firc_ifaddr_t with_six[] = {addr("br0", 1, 24), addr("nwg0", 1, 24), six};
    uint64_t a = firc_ownnets_names(one, 2);
    ASSERT_EQ(a, firc_ownnets_names(client, 5));
    ASSERT_EQ(a, firc_ownnets_names(with_six, 3));
    with_six[2].prefix = 64;
    ASSERT(a != firc_ownnets_names(with_six, 3));
    PASS();
}

TEST a_read_is_asked_at_first_and_again_when_the_names_move(void)
{
    firc_ownnets_t o = {0};
    ASSERT(firc_ownnets_due(&o, 7, 1000, false));
    ASSERT_FALSE(firc_ownnets_due(&o, 8, 1001, false));
    ASSERT(firc_ownnets_done(&o, FIRC_OK, 3, 1500));
    ASSERT_FALSE(firc_ownnets_due(&o, 7, 2000, false));
    ASSERT(firc_ownnets_due(&o, 8, 2000, false));
    ASSERT(firc_ownnets_done(&o, FIRC_OK, 3, 2500));
    ASSERT_FALSE(firc_ownnets_due(&o, 8, 2500 + MIN10 - 1, false));
    ASSERT(firc_ownnets_due(&o, 8, 2500 + MIN10, false));
    PASS();
}

TEST a_failed_or_empty_read_waits_for_the_retry(void)
{
    firc_ownnets_t o = {0};
    ASSERT(firc_ownnets_due(&o, 7, 1000, false));
    ASSERT_FALSE(firc_ownnets_done(&o, FIRC_ERR_UPSTREAM, 0, 1100));
    ASSERT_FALSE(firc_ownnets_due(&o, 8, 1200, false));
    ASSERT(firc_ownnets_due(&o, 8, 6100, true));
    ASSERT_FALSE(firc_ownnets_due(&o, 8, 6101, true));
    ASSERT_FALSE(firc_ownnets_done(&o, FIRC_OK, 0, 6200));
    ASSERT(firc_ownnets_due(&o, 8, 11200, true));
    ASSERT(firc_ownnets_done(&o, FIRC_OK, 2, 11300));
    ASSERT_FALSE(firc_ownnets_due(&o, 8, 11400, false));
    ASSERT(firc_ownnets_due(&o, 9, 11400, false));
    ASSERT_FALSE(firc_ownnets_done(&o, FIRC_ERR_TIMEOUT, 0, 11500));
    ASSERT_FALSE(firc_ownnets_due(&o, 9, 11600 + MIN10, false));
    PASS();
}

static int g_pipe[2];
static char g_log[8192];

static const char *drain(void)
{
    ssize_t n = read(g_pipe[0], g_log, sizeof(g_log) - 1);
    g_log[n > 0 ? n : 0] = '\0';
    return g_log;
}

static int count(const char *hay, const char *needle)
{
    int n = 0;
    for (const char *at = strstr(hay, needle); at != NULL; at = strstr(at + 1, needle)) { n++; }
    return n;
}

TEST a_failing_read_is_said_once_and_again_after_it_recovered(void)
{
    ASSERT_EQ(0, pipe(g_pipe));
    fcntl(g_pipe[0], F_SETFL, O_NONBLOCK);
    firc_log_set_output_floor(FIRC_LOG_INFO);
    firc_log_set_fd(g_pipe[1]);
    firc_ownnets_t o = {0};
    for (int i = 0; i < 3; i++) {
        (void)firc_ownnets_due(&o, 7, 1000, true);
        (void)firc_ownnets_done(&o, FIRC_ERR_UPSTREAM, 0, 1000);
    }
    const char *log = drain();
    int first = count(log, "WRN");
    (void)firc_ownnets_due(&o, 7, 1000, true);
    (void)firc_ownnets_done(&o, FIRC_OK, 1, 1000);
    int recovered = count(drain(), "recovered");
    (void)firc_ownnets_due(&o, 8, 1000, false);
    (void)firc_ownnets_done(&o, FIRC_ERR_UPSTREAM, 0, 1000);
    int again = count(drain(), "WRN");
    firc_log_set_fd(STDOUT_FILENO);
    firc_log_set_output_floor(FIRC_LOG_DEBUG);
    close(g_pipe[0]);
    close(g_pipe[1]);
    ASSERT_EQ(1, first);
    ASSERT_EQ(1, recovered);
    ASSERT_EQ(1, again);
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    RUN_TEST(the_names_ignore_addresses_order_and_repeats);
    RUN_TEST(clients_of_the_router_s_vpn_server_leave_the_names_alone);
    RUN_TEST(a_read_is_asked_at_first_and_again_when_the_names_move);
    RUN_TEST(a_failed_or_empty_read_waits_for_the_retry);
    RUN_TEST(a_failing_read_is_said_once_and_again_after_it_recovered);
    GREATEST_MAIN_END();
}
