#include <stdint.h>
#include <string.h>
#include <unistd.h>

#include "unit.h"
#include "../src/control.h"

static void capture(char *out, size_t cap, void (*f)(void)) {
    int p[2];
    out[0] = 0;
    if (cap == 0 || pipe(p) != 0) return;
    int saved = dup(1);
    if (saved < 0) { close(p[0]); close(p[1]); return; }
    dup2(p[1], 1);
    f();
    dup2(saved, 1);
    close(saved);
    close(p[1]);
    ssize_t n = read(p[0], out, cap - 1);
    close(p[0]);
    out[n > 0 ? n : 0] = 0;
}

static const char D1_ID[] = "d1:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
static const char D2_ID[] = "d2:576731815bd93a9821df09fdc2fe73c71bbe824e2cde85ef33ffba5d960039bd";

static void emit_d1_slot0(void) {
    struct ctl_dsy_row r;
    memset(&r, 0, sizeof r);
    r.host = "example.com";
    r.engine = "desync1";
    r.strategy_id = (const uint8_t *)D1_ID;
    r.strategy_id_len = strlen(D1_ID);
    r.strategy_name = "None (TCP)";
    r.has_legacy_slot = true;
    r.legacy_slot = 0;
    r.wins = 2;
    r.losses = 1;
    r.at = 123;
    r.quic = false;
    r.closed = false;
    r.keys = 5;
    ctl_emit_dsy_row(&r);
}

static void emit_d1_quic_closed(void) {
    struct ctl_dsy_row r;
    memset(&r, 0, sizeof r);
    r.host = "q.example";
    r.engine = "desync1";
    r.strategy_id = (const uint8_t *)D1_ID;
    r.strategy_id_len = strlen(D1_ID);
    r.strategy_name = "Golden #7";
    r.has_legacy_slot = true;
    r.legacy_slot = 7;
    r.wins = 0;
    r.losses = 25;
    r.at = 99;
    r.quic = true;
    r.closed = true;
    r.via = "fallback";
    r.learning = true;
    r.keys = 12;
    ctl_emit_dsy_row(&r);
}

static void emit_d1_via_retry(void) {
    struct ctl_dsy_row r;
    memset(&r, 0, sizeof r);
    r.host = "r.example";
    r.engine = "desync1";
    r.strategy_id = (const uint8_t *)D1_ID;
    r.strategy_id_len = strlen(D1_ID);
    r.strategy_name = "Golden #3";
    r.has_legacy_slot = true;
    r.legacy_slot = 3;
    r.wins = 0;
    r.losses = 4;
    r.at = 9;
    r.quic = false;
    r.via = "fallback";
    r.retry_at = 1700001800u;
    r.keys = 2;
    ctl_emit_dsy_row(&r);
}

static void emit_d2(void) {
    struct ctl_dsy_row r;
    memset(&r, 0, sizeof r);
    r.host = "d2.example";
    r.engine = "desync2";
    r.strategy_id = (const uint8_t *)D2_ID;
    r.strategy_id_len = strlen(D2_ID);
    r.strategy_name = "Split TLS record";
    r.wins = 2;
    r.losses = 1;
    r.at = 555;
    r.quic = false;
    r.closed = false;
    r.keys = 7;
    ctl_emit_dsy_row(&r);
}

static void emit_d2_escape(void) {
    struct ctl_dsy_row r;
    memset(&r, 0, sizeof r);
    r.host = "e.example";
    r.engine = "desync2";
    r.strategy_id = (const uint8_t *)D2_ID;
    r.strategy_id_len = strlen(D2_ID);
    r.strategy_name = "a\"b\\c\n\x01";
    r.wins = 1;
    r.losses = 0;
    r.at = 1;
    r.closed = false;
    r.keys = 1;
    ctl_emit_dsy_row(&r);
}

static char g_big_name[400];
static char g_big_utf8[500];
static void emit_d2_long(void) {
    struct ctl_dsy_row r;
    memset(&r, 0, sizeof r);
    r.host = "long.example";
    r.engine = "desync2";
    r.strategy_id = (const uint8_t *)D2_ID;
    r.strategy_id_len = strlen(D2_ID);
    r.strategy_name = g_big_name;
    r.wins = 0;
    r.losses = 1;
    r.at = 2;
    r.closed = false;
    r.keys = 1;
    ctl_emit_dsy_row(&r);
}

static void emit_d2_utf8(void) {
    struct ctl_dsy_row r;
    memset(&r, 0, sizeof r);
    r.host = "utf.example";
    r.engine = "desync2";
    r.strategy_id = (const uint8_t *)D2_ID;
    r.strategy_id_len = strlen(D2_ID);
    r.strategy_name = g_big_utf8;
    r.wins = 0;
    r.losses = 1;
    r.at = 2;
    r.closed = false;
    r.keys = 1;
    ctl_emit_dsy_row(&r);
}

static void emit_d2_with_legacy_slot(void) {
    struct ctl_dsy_row r;
    memset(&r, 0, sizeof r);
    r.host = "bad.example";
    r.engine = "desync2";
    r.strategy_id = (const uint8_t *)D2_ID;
    r.strategy_id_len = strlen(D2_ID);
    r.strategy_name = "Bad";
    r.has_legacy_slot = true;
    r.legacy_slot = 0;
    ctl_emit_dsy_row(&r);
}

static void emit_d2_no_id(void) {
    struct ctl_dsy_row r;
    memset(&r, 0, sizeof r);
    r.host = "bad.example";
    r.engine = "desync2";
    r.strategy_name = "Bad";
    ctl_emit_dsy_row(&r);
}

static void emit_d1_bad_slot(void) {
    struct ctl_dsy_row r;
    memset(&r, 0, sizeof r);
    r.host = "bad.example";
    r.engine = "desync1";
    r.strategy_id = (const uint8_t *)D1_ID;
    r.strategy_id_len = strlen(D1_ID);
    r.strategy_name = "Bad";
    r.has_legacy_slot = true;
    r.legacy_slot = 46;
    ctl_emit_dsy_row(&r);
}

static void emit_d1_slot0_quic(void) {
    struct ctl_dsy_row r;
    memset(&r, 0, sizeof r);
    r.host = "q0.example";
    r.engine = "desync1";
    r.strategy_id = (const uint8_t *)D1_ID;
    r.strategy_id_len = strlen(D1_ID);
    r.strategy_name = "None (QUIC)";
    r.has_legacy_slot = true;
    r.legacy_slot = 0;
    r.quic = true;
    r.closed = false;
    ctl_emit_dsy_row(&r);
}

static void emit_policy_active(void) {
    ctl_emit_policy("active", "/tmp/a.policy", 4, "");
}

static void emit_policy_error(void) {
    ctl_emit_policy("error", "/tmp/a\"b\\c.policy", 9, "POLICY_IO_FAILED: disk \"full\"\n");
}

static void emit_policy_manual(void) {
    ctl_emit_policy("manual", "", 0, "");
}

static void emit_policy_op_ok(void) {
    ctl_emit_policy_op_clear(42, true, "", "other");
}

static void emit_policy_op_failed(void) {
    ctl_emit_policy_op_clear(43, false, "POLICY_IO_FAILED: temp open failed", "io_failed");
}

static void emit_policy_op_unknown(void) {
    ctl_emit_policy_op_clear(44, false, "POLICY_IO_DURABILITY_UNKNOWN: dir fsync \"x\"", "durability_unknown");
}

static void emit_policy_op_unknown_kind(void) {
    ctl_emit_policy_op_clear(45, false, "x", "weird-kind\"");
}

static char g_long_path[500];
static void emit_policy_long(void) {
    ctl_emit_policy("active", g_long_path, 123, g_big_name);
}

int main(void) {
    ctl_init(1);
    char ev[4096];

    capture(ev, sizeof ev, emit_d1_slot0);
    check_str("D1 slot0 row exact JSON",
              "{\"type\":\"dsy\",\"key\":\"example.com\",\"id\":0,\"legacySlot\":0,"
              "\"engine\":\"desync1\",\"strategyId\":\"d1:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\""
              ",\"strategyName\":\"None (TCP)\",\"wins\":2,\"losses\":1,\"at\":123,"
              "\"proto\":\"tcp\",\"closed\":false,\"keys\":5}\n", ev);

    capture(ev, sizeof ev, emit_d1_quic_closed);
    check_str("D1 QUIC closed/fallback learning row exact JSON",
              "{\"type\":\"dsy\",\"key\":\"q.example\",\"id\":7,\"legacySlot\":7,"
              "\"engine\":\"desync1\",\"strategyId\":\"d1:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\""
              ",\"strategyName\":\"Golden #7\",\"wins\":0,\"losses\":25,\"at\":99,"
              "\"proto\":\"quic\",\"closed\":true,\"via\":\"fallback\",\"learning\":true,\"keys\":12}\n", ev);

    capture(ev, sizeof ev, emit_d1_via_retry);
    check_str("D1 fallback retryAt row exact JSON",
              "{\"type\":\"dsy\",\"key\":\"r.example\",\"id\":3,\"legacySlot\":3,"
              "\"engine\":\"desync1\",\"strategyId\":\"d1:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\""
              ",\"strategyName\":\"Golden #3\",\"wins\":0,\"losses\":4,\"at\":9,"
              "\"proto\":\"tcp\",\"closed\":false,\"via\":\"fallback\",\"retryAt\":1700001800,\"keys\":2}\n", ev);

    capture(ev, sizeof ev, emit_d2);
    check_str("D2 row exact JSON no id",
              "{\"type\":\"dsy\",\"key\":\"d2.example\",\"engine\":\"desync2\","
              "\"strategyId\":\"d2:576731815bd93a9821df09fdc2fe73c71bbe824e2cde85ef33ffba5d960039bd\","
              "\"strategyName\":\"Split TLS record\",\"wins\":2,\"losses\":1,\"at\":555,"
              "\"proto\":\"tcp\",\"closed\":false,\"keys\":7}\n", ev);
    check("D2 row has no id key", 0, strstr(ev, "\"id\"") != NULL);
    check("D2 row has no legacySlot", 0, strstr(ev, "legacySlot") != NULL);

    capture(ev, sizeof ev, emit_d2_escape);
    check("D2 escaping quote/backslash/newline/ctrl", 1,
          strstr(ev, "\"strategyName\":\"a\\\"b\\\\c\\u000a\\u0001\"") != NULL);
    check("D2 escape one line", 1, strchr(ev, '\n') != NULL && strchr(ev, '\n') == strrchr(ev, '\n'));

    capture(ev, sizeof ev, emit_d1_slot0_quic);
    check_str("D1 QUIC slot0 exact JSON",
              "{\"type\":\"dsy\",\"key\":\"q0.example\",\"id\":0,\"legacySlot\":0,"
              "\"engine\":\"desync1\",\"strategyId\":\"d1:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\""
              ",\"strategyName\":\"None (QUIC)\",\"wins\":0,\"losses\":0,\"at\":0,"
              "\"proto\":\"quic\",\"closed\":false,\"keys\":0}\n", ev);

    capture(ev, sizeof ev, emit_d2_with_legacy_slot);
    check("D2 with legacy slot suppressed", 0, (long)strlen(ev));
    capture(ev, sizeof ev, emit_d2_no_id);
    check("D2 missing id suppressed (never id:0)", 0, (long)strlen(ev));
    capture(ev, sizeof ev, emit_d1_bad_slot);
    check("D1 bad slot suppressed", 0, (long)strlen(ev));

    memset(g_big_name, 'a', sizeof g_big_name - 1);
    g_big_name[sizeof g_big_name - 1] = 0;
    capture(ev, sizeof ev, emit_d2_long);
    check("long name row bounded <=1024 incl newline", 1, strlen(ev) > 0 && strlen(ev) < 1024);
    check("long name row still has D2 identity", 1,
          strstr(ev, "\"engine\":\"desync2\"") != NULL && strstr(ev, "\"id\"") == NULL);

    /* UTF-8 safe truncation: 200 x U+00E9 = 400 bytes; truncated to <=255
     * bytes at a codepoint boundary (254 bytes = 127 copies). */
    for (size_t i = 0; i < 200; i++) {
        g_big_utf8[2 * i] = (char)0xc3;
        g_big_utf8[2 * i + 1] = (char)0xa9;
    }
    g_big_utf8[400] = 0;
    capture(ev, sizeof ev, emit_d2_utf8);
    char want_prefix[64];
    snprintf(want_prefix, sizeof want_prefix, "\"strategyName\":\"");
    const char *p = strstr(ev, want_prefix);
    check("utf8 row has strategyName", 1, p != NULL);
    if (p) {
        p += strlen(want_prefix);
        size_t k = 0;
        while (p[2 * k] == (char)0xc3 && p[2 * k + 1] == (char)0xa9) k++;
        check("utf8 truncated whole codepoints", 1, k > 0 && k <= 127);
        check("utf8 truncation ends at quote", 1, p[2 * k] == '"');
    }

    capture(ev, sizeof ev, emit_policy_active);
    check_str("policy active exact JSON",
              "{\"type\":\"policy\",\"state\":\"active\",\"path\":\"/tmp/a.policy\","
              "\"durableGen\":4,\"lastSaveError\":\"\"}\n", ev);
    capture(ev, sizeof ev, emit_policy_error);
    check_str("policy error escaped JSON",
              "{\"type\":\"policy\",\"state\":\"error\",\"path\":\"/tmp/a\\\"b\\\\c.policy\","
              "\"durableGen\":9,\"lastSaveError\":\"POLICY_IO_FAILED: disk \\\"full\\\"\\u000a\"}\n", ev);
    capture(ev, sizeof ev, emit_policy_manual);
    check_str("policy manual exact JSON",
              "{\"type\":\"policy\",\"state\":\"manual\",\"path\":\"\",\"durableGen\":0,"
              "\"lastSaveError\":\"\"}\n", ev);

    capture(ev, sizeof ev, emit_policy_op_ok);
    check_str("policy_op clear ok exact JSON",
              "{\"type\":\"policy_op\",\"op\":\"clear\",\"seq\":42,\"ok\":true,"
              "\"error\":\"\",\"errorKind\":\"other\"}\n", ev);
    capture(ev, sizeof ev, emit_policy_op_failed);
    check_str("policy_op io_failed exact JSON",
              "{\"type\":\"policy_op\",\"op\":\"clear\",\"seq\":43,\"ok\":false,"
              "\"error\":\"POLICY_IO_FAILED: temp open failed\",\"errorKind\":\"io_failed\"}\n", ev);
    capture(ev, sizeof ev, emit_policy_op_unknown);
    check_str("policy_op durability_unknown exact JSON",
              "{\"type\":\"policy_op\",\"op\":\"clear\",\"seq\":44,\"ok\":false,"
              "\"error\":\"POLICY_IO_DURABILITY_UNKNOWN: dir fsync \\\"x\\\"\","
              "\"errorKind\":\"durability_unknown\"}\n", ev);
    capture(ev, sizeof ev, emit_policy_op_unknown_kind);
    check("unknown errorKind falls back to other", 1,
          strstr(ev, "\"errorKind\":\"other\"") != NULL && strstr(ev, "weird") == NULL);

    memset(g_long_path, 'p', sizeof g_long_path - 1);
    g_long_path[sizeof g_long_path - 1] = 0;
    capture(ev, sizeof ev, emit_policy_long);
    check("long policy path/error bounded one line", 1,
          strlen(ev) > 0 && strlen(ev) < 1024 && strchr(ev, '\n') == strrchr(ev, '\n'));

    ctl_init(0);
    capture(ev, sizeof ev, emit_d2);
    check("control disabled emits nothing", 0, (long)strlen(ev));

    return unit_done("dsypolicyctlmatch");
}
