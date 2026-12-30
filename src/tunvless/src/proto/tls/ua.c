#include <stdio.h>
#include <time.h>

#include "ua.h"

#define CHROME_FROM   153
#define CHROME_DAY    20704
#define FIREFOX_FROM  155
#define FIREFOX_DAY   20697
#define CURL_DAY      19436
#define SAFARI_YDAY   274

uint32_t ua_day(void) {
    time_t t = time(NULL);
    return t > 0 ? (uint32_t)((uint64_t)t / 86400) : 0;
}

static int two_week(int from, int32_t since) {
    return from + (since > 17 ? (since - 17) / 16 : 0);
}

static int leap(int y) { return y % 4 == 0 && (y % 100 != 0 || y % 400 == 0); }

static void safari_version(int32_t day, int *major, int *minor) {
    static const uint8_t of[25] = { 0, 0, 0, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 4, 4, 4, 5, 5, 5, 5, 5, 6, 6, 6, 6 };
    int y = 2026;
    int32_t jan1 = 20454;
    while (day >= jan1 + 365 + leap(y)) jan1 += 365 + leap(y++);
    int32_t split = jan1 + SAFARI_YDAY + leap(y);
    if (day < split) {
        y--;
        split -= 365 + leap(y + 1);
    }
    *major = y - 1999;
    *minor = of[(day - split) / 15];
}

static void brands(char *out, size_t cap, int major, const char *fork) {
    static const char mark[] = " (:-./);=?_";
    static const char *const ver[3] = { "8", "99", "24" };
    static const uint8_t order[6][3] = { { 0, 1, 2 }, { 0, 2, 1 }, { 1, 0, 2 }, { 1, 2, 0 }, { 2, 0, 1 }, { 2, 1, 0 } };
    char b[3][40];
    const uint8_t *o = order[major % 6];
    snprintf(b[o[0]], sizeof b[0], "\"Not%cA%cBrand\";v=\"%s\"", mark[major % 11], mark[(major + 1) % 11], ver[major % 3]);
    snprintf(b[o[1]], sizeof b[0], "\"Chromium\";v=\"%d\"", major);
    snprintf(b[o[2]], sizeof b[0], "\"%s\";v=\"%d\"", fork, major);
    snprintf(out, cap, "%s, %s, %s", b[0], b[1], b[2]);
}

const struct ua_set *ua_get(uint32_t day) {
    static _Thread_local struct ua_set u;
    static _Thread_local uint32_t u_day;
    if (day < UA_DAY_FLOOR) day = UA_DAY_FLOOR;
    if (day == u_day) return &u;
    int32_t d = (int32_t)day;
    int c = two_week(CHROME_FROM, d - CHROME_DAY), f = two_week(FIREFOX_FROM, d - FIREFOX_DAY), sa, sb;
    safari_version(d, &sa, &sb);
    snprintf(u.chrome, sizeof u.chrome,
             "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
             "Chrome/%d.0.0.0 Safari/537.36", c);
    snprintf(u.edge, sizeof u.edge, "%s Edg/%d.0.0.0", u.chrome, c);
    brands(u.ch_chrome, sizeof u.ch_chrome, c, "Google Chrome");
    brands(u.ch_edge, sizeof u.ch_edge, c, "Microsoft Edge");
    snprintf(u.firefox, sizeof u.firefox,
             "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:%d.0) Gecko/20100101 Firefox/%d.0", f, f);
    snprintf(u.safari, sizeof u.safari,
             "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) "
             "Version/%d.%d Safari/605.1.15", sa, sb);
    snprintf(u.curl, sizeof u.curl, "curl/8.%d.0", (d - CURL_DAY - 101) / 57);
    u_day = day;
    return &u;
}
