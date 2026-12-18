#include <errno.h>
#include <string.h>

#include "unit.h"
#include "../src/desync/dsyadapter_d1.h"
#include "../src/desync/dsyflow.h"

static void check_reason(struct pol_result *r, const char *want) {
    check_str("adapter reason", want, r->reason);
}

static void test_result_helpers(void) {
    struct pol_result r;
    memset(&r, 0xff, sizeof r);
    dsy_ad1_result_win(&r, 321);
    check("win outcome", POL_WIN, r.outcome);
    check("win mutated", 1, r.mutated);
    check("win retry none", POL_RETRY_NONE, r.retry_scope);
    check("win latency", 321, r.latency_ms);
    check_reason(&r, "ok");

    memset(&r, 0xff, sizeof r);
    dsy_ad1_result_loss(&r, "alert", 9, 1, POL_RETRY_NONE);
    check("loss outcome", POL_TRANSPORT_FAIL, r.outcome);
    check("loss mutated", 1, r.mutated);
    check("loss retry", POL_RETRY_NONE, r.retry_scope);
    check("loss latency", 9, r.latency_ms);
    check_reason(&r, "alert");

    dsy_ad1_result_loss(&r, NULL, 0, 0, POL_RETRY_NEW_CONN_FLIGHT);
    check("loss null reason -> bad", 0, strcmp(r.reason, "bad"));
    check("loss retry propagation", POL_RETRY_NEW_CONN_FLIGHT, r.retry_scope);

    char longr[64];
    memset(longr, 'x', sizeof longr);
    longr[63] = 0;
    dsy_ad1_result_loss(&r, longr, 0, 1, POL_RETRY_NONE);
    check("loss reason truncated 23", 23, (long)strlen(r.reason));

    memset(&r, 0xff, sizeof r);
    dsy_ad1_result_na(&r);
    check("na outcome", POL_NOT_APPLICABLE, r.outcome);
    check("na mutated clear", 0, r.mutated);
    check("na retry none", POL_RETRY_NONE, r.retry_scope);
    check("na latency clear", 0, r.latency_ms);
    check_reason(&r, "");

    memset(&r, 0xff, sizeof r);
    dsy_ad1_result_local(&r, "enomem", 1, POL_RETRY_NONE);
    check("local outcome", POL_LOCAL_ERROR, r.outcome);
    check("local mutated", 1, r.mutated);
    check_reason(&r, "enomem");

    memset(&r, 0xff, sizeof r);
    dsy_ad1_result_play_fail(&r);
    check("play fail outcome", POL_TRANSPORT_FAIL, r.outcome);
    check("play fail mutated", 1, r.mutated);
    check_reason(&r, "play");
}

static void test_play_map(void) {
    struct pol_result r;
    check("rc 0 is armed", DSY_AD1_PLAY_OK, dsy_ad1_play_map(0, EPERM, &r));
    check("rc 0 not skip", 0, dsy_ad1_play_is_skip(0, 0));

    memset(&r, 0xff, sizeof r);
    check("rc -2 skip", DSY_AD1_PLAY_SKIP, dsy_ad1_play_map(-2, 0, &r));
    check("rc -2 -> NA", POL_NOT_APPLICABLE, r.outcome);
    check("rc -2 unmutated", 0, r.mutated);
    check_reason(&r, "");

    memset(&r, 0xff, sizeof r);
    check("DSY_ENOTS skip", DSY_AD1_PLAY_SKIP, dsy_ad1_play_map(DSY_ENOTS, 0, &r));
    check("DSY_ENOTS -> NA", POL_NOT_APPLICABLE, r.outcome);

    memset(&r, 0xff, sizeof r);
    check("rc -1 EMSGSIZE skip", DSY_AD1_PLAY_SKIP, dsy_ad1_play_map(-1, EMSGSIZE, &r));
    check("EMSGSIZE -> NA", POL_NOT_APPLICABLE, r.outcome);

    int errs[] = { EPERM, EINVAL, EIO, ETIMEDOUT, ENOBUFS };
    for (size_t i = 0; i < sizeof errs / sizeof errs[0]; i++) {
        memset(&r, 0xff, sizeof r);
        check("rc -1 other is fail", DSY_AD1_PLAY_FAIL, dsy_ad1_play_map(-1, errs[i], &r));
        check("play fail outcome", POL_TRANSPORT_FAIL, r.outcome);
        check("play fail mutated", 1, r.mutated);
        check("play fail retry none", POL_RETRY_NONE, r.retry_scope);
        check_reason(&r, "play");
    }
    memset(&r, 0xff, sizeof r);
    check("positive rc fail", DSY_AD1_PLAY_FAIL, dsy_ad1_play_map(1, 0, &r));
    check("positive rc loss", POL_TRANSPORT_FAIL, r.outcome);
}

static void test_observations(void) {
    struct pol_result r;
    memset(&r, 0xff, sizeof r);
    dsy_ad1_tcp_first_byte(0x15, 77, &r);
    check("tcp alert outcome", POL_TRANSPORT_FAIL, r.outcome);
    check("tcp alert mutated", 1, r.mutated);
    check("tcp alert latency", 77, r.latency_ms);
    check_reason(&r, "alert");

    memset(&r, 0xff, sizeof r);
    dsy_ad1_tcp_first_byte(0x16, 5, &r);
    check("tcp data outcome", POL_WIN, r.outcome);
    check("tcp data latency", 5, r.latency_ms);
    check_reason(&r, "ok");

    const char *reasons[] = { "rst", "deadline", "icmp", "silent" };
    for (size_t i = 0; i < 4; i++) {
        memset(&r, 0xff, sizeof r);
        dsy_ad1_read_fail(reasons[i], 12, &r);
        check("read fail outcome", POL_TRANSPORT_FAIL, r.outcome);
        check("read fail mutated", 1, r.mutated);
        check_reason(&r, reasons[i]);
    }

    memset(&r, 0xff, sizeof r);
    check("tls verdict 1", 1, dsy_ad1_tls_reply_map(1, "ok", 33, &r));
    check("tls verdict win", POL_WIN, r.outcome);
    check_reason(&r, "ok");
    memset(&r, 0xff, sizeof r);
    check("tls verdict -1 alert", -1, dsy_ad1_tls_reply_map(-1, "alert", 44, &r));
    check("tls verdict loss", POL_TRANSPORT_FAIL, r.outcome);
    check_reason(&r, "alert");
    memset(&r, 0xff, sizeof r);
    check("tls verdict 0 waiting", 0, dsy_ad1_tls_reply_map(0, NULL, 55, &r));
    check("tls verdict 0 zeroed", 1, r.outcome == 0 && r.latency_ms == 0 && r.reason[0] == 0);
}

static void test_dial_reason(void) {
    check("dial ETIMEDOUT", 0, strcmp(dsy_ad1_dial_reason(ETIMEDOUT), "timeout"));
    check("dial ECONNREFUSED", 0, strcmp(dsy_ad1_dial_reason(ECONNREFUSED), "connect"));
    check("dial EHOSTUNREACH", 0, strcmp(dsy_ad1_dial_reason(EHOSTUNREACH), "connect"));
    check("dial ENETUNREACH", 0, strcmp(dsy_ad1_dial_reason(ENETUNREACH), "connect"));
    check("dial ECONNRESET", 0, strcmp(dsy_ad1_dial_reason(ECONNRESET), "connect"));
    check("dial EPERM local", 1, dsy_ad1_dial_reason(EPERM) == NULL);
    check("dial EMFILE local", 1, dsy_ad1_dial_reason(EMFILE) == NULL);
}

int main(void) {
    test_result_helpers();
    test_play_map();
    test_observations();
    test_dial_reason();
    return unit_done("dsyadapter_d1match");
}
