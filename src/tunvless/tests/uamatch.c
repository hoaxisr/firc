#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ua.h"

static int g_fails;

static void same(const char *what, const char *want, const char *got) {
    int ok = !strcmp(want, got);
    printf("%-64s %s\n", what, ok ? "ok" : "FAIL");
    if (!ok) printf("  want %s\n  got  %s\n", want, got);
    g_fails += !ok;
}

static void yes(const char *what, int ok) {
    printf("%-64s %s\n", what, ok ? "ok" : "FAIL");
    g_fails += !ok;
}

static int num(const char *s, const char *after) {
    const char *p = strstr(s, after);
    return p ? atoi(p + strlen(after)) : -1;
}

static void t_day_2026_12_30(void) {
    const struct ua_set *u = ua_get(20817);
    same("2026-12-30: Chrome 159", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
         "Chrome/159.0.0.0 Safari/537.36", u->chrome);
    same("2026-12-30: Chrome's brands",
         "\"Google Chrome\";v=\"159\", \"Not/A)Brand\";v=\"8\", \"Chromium\";v=\"159\"", u->ch_chrome);
    same("2026-12-30: Edge 159 behind a space", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
         "(KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0", u->edge);
    same("2026-12-30: Edge's brands",
         "\"Microsoft Edge\";v=\"159\", \"Not/A)Brand\";v=\"8\", \"Chromium\";v=\"159\"", u->ch_edge);
    same("2026-12-30: Firefox 161",
         "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:161.0) Gecko/20100101 Firefox/161.0", u->firefox);
    same("2026-12-30: Safari 27.1", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
         "(KHTML, like Gecko) Version/27.1 Safari/605.1.15", u->safari);
    same("2026-12-30: curl 8.22.0", "curl/8.22.0", u->curl);
}

static void t_a_past_clock_claims_the_floor(void) {
    struct ua_set a = *ua_get(20817);
    ua_get(30000);
    yes("day 0 gives the floor's versions", !memcmp(&a, ua_get(0), sizeof a));
    ua_get(30000);
    yes("the day before the floor too", !memcmp(&a, ua_get(20816), sizeof a));
    ua_get(30000);
    yes("2026-11-30: Safari 27.1, the version of 1 December", strstr(ua_get(20787)->safari, "Version/27.1 ") != NULL);
}

static void t_brands_of_six_versions(void) {
    static const struct { uint32_t day; const char *want; } B[] = {
        { 20833, "\"Chromium\";v=\"160\", \"Google Chrome\";v=\"160\", \"Not)A;Brand\";v=\"99\"" },
        { 20849, "\"Google Chrome\";v=\"161\", \"Chromium\";v=\"161\", \"Not;A=Brand\";v=\"24\"" },
        { 20865, "\"Not=A?Brand\";v=\"8\", \"Chromium\";v=\"162\", \"Google Chrome\";v=\"162\"" },
        { 20881, "\"Not?A_Brand\";v=\"99\", \"Google Chrome\";v=\"163\", \"Chromium\";v=\"163\"" },
        { 20897, "\"Chromium\";v=\"164\", \"Not_A Brand\";v=\"24\", \"Google Chrome\";v=\"164\"" },
        { 20913, "\"Google Chrome\";v=\"165\", \"Not A(Brand\";v=\"8\", \"Chromium\";v=\"165\"" },
    };
    for (size_t i = 0; i < sizeof B / sizeof *B; i++) {
        char what[64];
        snprintf(what, sizeof what, "brands of Chrome %zu, day %u", 160 + i, B[i].day);
        same(what, B[i].want, ua_get(B[i].day)->ch_chrome);
    }
    yes("one day earlier it is still 159", num(ua_get(20832)->chrome, "Chrome/") == 159);
}

static void t_safari_turns_on_2_october(void) {
    yes("2027-10-01: 27.6", strstr(ua_get(21092)->safari, "Version/27.6 ") != NULL);
    yes("2027-10-02: 28.0", strstr(ua_get(21093)->safari, "Version/28.0 ") != NULL);
    yes("2028-10-01, a leap year: 28.6", strstr(ua_get(21458)->safari, "Version/28.6 ") != NULL);
    yes("2028-10-02: 29.0", strstr(ua_get(21459)->safari, "Version/29.0 ") != NULL);
    yes("2027-11-16, 45 days on: 28.1", strstr(ua_get(21138)->safari, "Version/28.1 ") != NULL);
    yes("2027-11-15: 28.0", strstr(ua_get(21137)->safari, "Version/28.0 ") != NULL);
}

static void t_no_version_goes_down(void) {
    int c = 0, f = 0, s = 0, k = 0, ok = 1;
    for (uint32_t d = 20817; d < 24817; d++) {
        const struct ua_set *u = ua_get(d);
        const char *p = strstr(u->safari, "Version/");
        int c2 = num(u->chrome, "Chrome/"), f2 = num(u->firefox, "Firefox/"), k2 = num(u->curl, "curl/8.");
        int s2 = p ? atoi(p + 8) * 10 + atoi(strchr(p, '.') + 1) : 0;
        ok &= c2 >= c && c2 <= c + (c ? 1 : 999) && f2 >= f && s2 >= s && k2 >= k;
        ok &= num(u->ch_chrome, "\"Chromium\";v=\"") == c2 && num(u->edge, "Edg/") == c2;
        c = c2; f = f2; s = s2; k = k2;
    }
    yes("4000 days on: no version goes down, one Chrome in every field", ok);
}

int main(void) {
    t_day_2026_12_30();
    t_a_past_clock_claims_the_floor();
    t_brands_of_six_versions();
    t_safari_turns_on_2_october();
    t_no_version_goes_down();
    puts(g_fails ? "\nSOME CHECKS FAILED" : "\nall checks passed");
    return g_fails != 0;
}
