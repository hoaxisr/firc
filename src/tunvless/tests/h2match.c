#include <stdio.h>
#include <string.h>

#include "h2wire.h"
#include "hpackread.h"

#define NELEM(a) (sizeof(a) / sizeof((a)[0]))

static int fails;

static void check(const char *what, int want, int got) {
    printf("%-58s %s\n", what, want == got ? "ok" : "FAIL");
    if (want != got) fails++;
}

static struct hr_block g_blk;

#define T_DAY 20817

static struct h2w_list g_gl;
static const struct h2w_order *g_order = &H2W_CHROMIUM;

static void go_req(const struct h2_req *r) {
    if (h2w_fields(r, T_DAY, g_order, &g_gl)) g_gl.n = 0;
    g_blk.n = 0;
    for (size_t i = 0; i < g_gl.n && i < HR_MAX; i++) {
        snprintf(g_blk.f[i].name, sizeof g_blk.f[i].name, "%s", g_gl.f[i].name);
        snprintf(g_blk.f[i].value, sizeof g_blk.f[i].value, "%s", g_gl.f[i].value);
        g_blk.n++;
    }
}

static void t_req_fields_lowercase(void) {
    const struct h2_field fl[] = { { "X-A", "1" }, { "cookie", "s=2" } };
    struct h2_req r = { .authority = "a", .path = "/p", .method = "POST",
                        .fields = fl, .fields_n = 2 };
    go_req(&r);
    check("browser request with fields: listed", 1, g_blk.n > 0);
    check("sec-fetch-dest present", 1, hr_find(&g_blk, "sec-fetch-dest") > 0);
    check("first field lowercased", 0, strcmp(g_blk.f[hr_find(&g_blk, "x-a")].value, "1"));
    check("second field value", 0, strcmp(g_blk.f[hr_find(&g_blk, "cookie")].value, "s=2"));
    check("accept-language present", 1, hr_find(&g_blk, "accept-language") > 0);
    check("no upper-case X-A", -1, hr_find(&g_blk, "X-A"));
    check("no referer unless given", -1, hr_find(&g_blk, "referer"));
}

static void t_list_size_browser_matches_decoded_block(void) {
    const struct h2_field fl[] = { { "X-Pad", "abc" }, { "referer", "https://a/p" } };
    struct h2_req r = { .authority = "a", .path = "/p", .content_type = "application/grpc",
                        .method = "PATCH", .fields = fl, .fields_n = 2 };
    go_req(&r);
    size_t want = 0;
    for (size_t i = 0; i < g_blk.n; i++)
        want += strlen(g_blk.f[i].name) + strlen(g_blk.f[i].value) + 32;
    check("browser list size: 22 fields listed", 22, (int)g_blk.n);
    check("browser list size equals the listed fields", (int)want, (int)h2w_list_size(&r, T_DAY, g_order));
}

static int count_named(const struct hr_block *b, const char *name) {
    int k = 0;
    for (size_t i = 0; i < b->n; i++) k += strcmp(b->f[i].name, name) == 0;
    return k;
}

static size_t decoded_size(const struct hr_block *b) {
    size_t s = 0;
    for (size_t i = 0; i < b->n; i++) s += strlen(b->f[i].name) + strlen(b->f[i].value) + 32;
    return s;
}

static void t_user_fields_join_the_look(void) {
    const struct h2_field fl[] = { { "X-A", "1" }, { "referer", "https://a/p" } };
    struct h2_req r = { .authority = "a", .path = "/p", .method = "GET", .end_stream = 1,
                        .fields = fl, .fields_n = 2 };
    go_req(&r);
    check("user fields: x-a present", 1, hr_find(&g_blk, "x-a") >= 4);
    check("user fields: the look present", 1, hr_find(&g_blk, "sec-ch-ua") >= 4);
    check("user fields: referer present", 1, hr_find(&g_blk, "referer") >= 4);
    check("user fields: list size equals the listed fields", (int)decoded_size(&g_blk),
          (int)h2w_list_size(&r, T_DAY, g_order));
}

static void t_field_named_like_a_look_field_replaces_it(void) {
    const struct h2_field fl[] = { { "Accept", "text/html" }, { "Pragma", "p" } };
    struct h2_req r = { .authority = "a", .path = "/p", .method = "GET", .end_stream = 1,
                        .fields = fl, .fields_n = 2 };
    go_req(&r);
    check("replace: one accept", 1, count_named(&g_blk, "accept"));
    check("replace: accept is ours", 0,
          strcmp(g_blk.f[hr_find(&g_blk, "accept")].value, "text/html"));
    check("replace: one pragma (a tail field)", 1, count_named(&g_blk, "pragma"));
    check("replace: pragma is ours", 0, strcmp(g_blk.f[hr_find(&g_blk, "pragma")].value, "p"));
    check("replace: the rest of the look stays", 1, hr_find(&g_blk, "sec-fetch-dest") > 0);
    check("replace: list size equals the listed fields", (int)decoded_size(&g_blk),
          (int)h2w_list_size(&r, T_DAY, g_order));
}

static int has_value(const char *name, const char *value) {
    for (size_t i = 0; i < g_blk.n; i++)
        if (!strcmp(g_blk.f[i].name, name) && !strcmp(g_blk.f[i].value, value)) return 1;
    return 0;
}

static void t_look_keeps_its_identity_fields_over_ours(void) {
    const struct h2_field fl[] = { { "Accept-Language", "ru" }, { "Sec-Fetch-Mode", "navigate" },
                                   { "DNT", "0" }, { "sec-ch-ua", "x" }, { "X-A", "1" } };
    struct h2_req r = { .authority = "a", .path = "/p", .method = "GET", .end_stream = 1,
                        .fields = fl, .fields_n = 5 };
    go_req(&r);
    check("identity: one accept-language", 1, count_named(&g_blk, "accept-language"));
    check("identity: accept-language is the look's", 0,
          strcmp(g_blk.f[hr_find(&g_blk, "accept-language")].value, "en-US,en;q=0.9"));
    check("identity: one sec-fetch-mode", 1, count_named(&g_blk, "sec-fetch-mode"));
    check("identity: sec-fetch-mode is cors", 0,
          strcmp(g_blk.f[hr_find(&g_blk, "sec-fetch-mode")].value, "cors"));
    check("identity: header[\"DNT\"] beside Header.Add's Dnt, two dnt", 2, count_named(&g_blk, "dnt"));
    check("identity: header[\"DNT\"] beside Header.Add's Dnt, 0 and 1", 1, has_value("dnt", "0") && has_value("dnt", "1"));
    check("identity: header[\"Sec-CH-UA\"] beside Header.Add's Sec-Ch-Ua, two sec-ch-ua", 2,
          count_named(&g_blk, "sec-ch-ua"));
    check("identity: header[\"Sec-CH-UA\"] beside Header.Add's Sec-Ch-Ua, x among them", 1, has_value("sec-ch-ua", "x"));
    check("identity: an unrelated field stays", 0, strcmp(g_blk.f[hr_find(&g_blk, "x-a")].value, "1"));
    check("identity: list size equals the listed fields", (int)decoded_size(&g_blk),
          (int)h2w_list_size(&r, T_DAY, g_order));
}

static void t_no_look_sends_only_the_fields(void) {
    const struct h2_field fl[] = { { "User-Agent", "MyApp/1" }, { "referer", "r" } };
    struct h2_req r = { .authority = "a", .path = "/p", .method = "GET", .end_stream = 1,
                        .fields = fl, .fields_n = 2, .look = H2L_NONE };
    go_req(&r);
    check("no look: four pseudo-headers, two fields and accept-encoding", 7, (int)g_blk.n);
    check("no look: user-agent is ours", 0,
          strcmp(g_blk.f[hr_find(&g_blk, "user-agent")].value, "MyApp/1"));
    check("no look: no sec-ch-ua", -1, hr_find(&g_blk, "sec-ch-ua"));
    check("no look: no pragma", -1, hr_find(&g_blk, "pragma"));
    check("no look: list size equals the listed fields", (int)decoded_size(&g_blk),
          (int)h2w_list_size(&r, T_DAY, g_order));
}

static const char *gval(const char *name) {
    int i = hr_find(&g_blk, name);
    return i < 0 ? NULL : g_blk.f[i].value;
}

static int gis(const char *name, const char *value) {
    const char *v = gval(name);
    return v && strcmp(v, value) == 0 && count_named(&g_blk, name) == 1;
}

/* catches: a cookie value sent as one field where Go splits it per cookie-pair */
static void t_go_cookie_split(void) {
    char v[] = "a=1; b=2;  c=3;;d=4;";
    const struct h2_field fl[] = { { "Cookie", v }, { "x-z", "q" } };
    struct h2_req r = { .authority = "a", .path = "/p", .method = "GET", .end_stream = 1,
                        .fields = fl, .fields_n = 2, .look = H2L_NONE };
    check("cookie split: listed", 0, h2w_fields(&r, T_DAY, g_order, &g_gl));
    memset(v, 'z', sizeof v - 1);
    const char *want[] = { "a=1", "b=2", "c=3", "", "d=4" };
    size_t at = 0;
    while (at < g_gl.n && strcmp(g_gl.f[at].name, "cookie")) at++;
    check("cookie split: twelve fields", 12, (int)g_gl.n);
    for (size_t i = 0; i < 5; i++)
        check("cookie split: pair in order, spaces after ; stripped", 1,
              at + i < g_gl.n && !strcmp(g_gl.f[at + i].name, "cookie") && !strcmp(g_gl.f[at + i].value, want[i]));
    const struct h2_field one[] = { { "cookie", "s=2" } };
    r.fields = one;
    r.fields_n = 1;
    check("cookie split: a single pair listed", 0, h2w_fields(&r, T_DAY, g_order, &g_gl));
    check("cookie split: a single pair stays one field", 7, (int)g_gl.n);
    char big[2100];
    memset(big, 'k', sizeof big - 1);
    big[sizeof big - 1] = '\0';
    big[2090] = ';';
    const struct h2_field over[] = { { "cookie", big } };
    r.fields = over;
    check("cookie split: pairs past the copy room refused", H2_ETOOBIG, h2w_fields(&r, T_DAY, g_order, &g_gl));
}

static void t_go_fields_look(void) {
    const struct h2_field fl[] = { { "referer", "https://a/p" }, { "Connection", "keep-alive" },
                                   { "Keep-Alive", "5" } };
    struct h2_req r = { .authority = "a", .path = "/p", .method = "GET", .end_stream = 1,
                        .fields = fl, .fields_n = 3 };
    /* catches: a look field lost or changed with the order, or a connection header Go drops sent */
    go_req(&r);
    check("go look: 4 pseudo, 13 look, referer, accept-encoding", 19, (int)g_blk.n);
    check("go look: :scheme https", 1, gis(":scheme", "https"));
    check("go look: gzip", 1, gis("accept-encoding", "gzip"));
    check("go look: sec-ch-ua", 1, gis("sec-ch-ua",
          "\"Google Chrome\";v=\"159\", \"Not/A)Brand\";v=\"8\", \"Chromium\";v=\"159\""));
    check("go look: sec-ch-ua-mobile", 1, gis("sec-ch-ua-mobile", "?0"));
    check("go look: sec-ch-ua-platform", 1, gis("sec-ch-ua-platform", "\"Windows\""));
    check("go look: dnt", 1, gis("dnt", "1"));
    check("go look: user-agent", 1, gis("user-agent",
          "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
          "Chrome/159.0.0.0 Safari/537.36"));
    check("go look: accept", 1, gis("accept", "*/*"));
    check("go look: sec-fetch-site", 1, gis("sec-fetch-site", "same-origin"));
    check("go look: sec-fetch-mode", 1, gis("sec-fetch-mode", "cors"));
    check("go look: sec-fetch-dest", 1, gis("sec-fetch-dest", "empty"));
    check("go look: accept-language", 1, gis("accept-language", "en-US,en;q=0.9"));
    check("go look: priority", 1, gis("priority", "u=1, i"));
    check("go look: cache-control", 1, gis("cache-control", "no-cache"));
    check("go look: pragma", 1, gis("pragma", "no-cache"));
    check("go look: referer", 1, gis("referer", "https://a/p"));
    check("go look: no connection", -1, hr_find(&g_blk, "connection"));
    check("go look: no keep-alive", -1, hr_find(&g_blk, "keep-alive"));
}

static void t_go_default_ua(void) {
    const char *go = "Go-http-client/2.0";
    const struct h2_field xk[] = { { "X-K", "v" } };
    const struct h2_field gl[] = { { "User-Agent", "golang" } };
    const struct h2_field em[] = { { "User-Agent", "" } };
    const struct h2_field foo[] = { { "User-Agent", "Foo" } };
    struct h2_req r = { .authority = "a", .path = "/p", .method = "GET", .end_stream = 1,
                        .fields = xk, .fields_n = 1, .look = H2L_GOLANG };
    /* catches: the default UA missing, placed before accept-encoding or content-length, sent beside an empty or look user-agent, or left out of the budget */
    go_req(&r);
    check("default ua: golang GET, 7 fields", 7, (int)g_blk.n);
    check("default ua: golang GET, accept-encoding sixth", 1,
          g_blk.n == 7 && !strcmp(g_blk.f[5].name, "accept-encoding") && !strcmp(g_blk.f[5].value, "gzip"));
    check("default ua: golang GET, Go's user-agent last", 1,
          g_blk.n == 7 && !strcmp(g_blk.f[6].name, "user-agent") && !strcmp(g_blk.f[6].value, go));
    check("default ua: golang GET, size", (int)decoded_size(&g_blk), (int)h2w_list_size(&r, T_DAY, g_order));
    r.method = "POST";
    r.end_stream = 0;
    r.body_len = 10;
    go_req(&r);
    check("default ua: golang POST, 8 fields", 8, (int)g_blk.n);
    check("default ua: golang POST, content-length fifth", 1,
          g_blk.n == 8 && !strcmp(g_blk.f[4].name, "content-length") && !strcmp(g_blk.f[4].value, "10"));
    check("default ua: golang POST, accept-encoding seventh", 1,
          g_blk.n == 8 && !strcmp(g_blk.f[6].name, "accept-encoding"));
    check("default ua: golang POST, Go's user-agent last", 1,
          g_blk.n == 8 && !strcmp(g_blk.f[7].name, "user-agent") && !strcmp(g_blk.f[7].value, go));
    check("default ua: golang POST, size", (int)decoded_size(&g_blk), (int)h2w_list_size(&r, T_DAY, g_order));
    r.method = "GET";
    r.end_stream = 1;
    r.body_len = 0;
    r.fields = gl;
    go_req(&r);
    check("default ua: golang word dropped, Go's user-agent once", 1, gis("user-agent", go));
    check("default ua: golang word, size", (int)decoded_size(&g_blk), (int)h2w_list_size(&r, T_DAY, g_order));
    r.fields = em;
    r.look = H2L_NONE;
    go_req(&r);
    check("default ua: empty user-agent sends none", -1, hr_find(&g_blk, "user-agent"));
    check("default ua: empty user-agent, 5 fields", 5, (int)g_blk.n);
    check("default ua: empty user-agent, size", (int)decoded_size(&g_blk), (int)h2w_list_size(&r, T_DAY, g_order));
    r.fields = foo;
    go_req(&r);
    check("default ua: literal user-agent once", 1, gis("user-agent", "Foo"));
    check("default ua: literal, size", (int)decoded_size(&g_blk), (int)h2w_list_size(&r, T_DAY, g_order));
    r.fields = xk;
    r.look = H2L_CHROME;
    go_req(&r);
    check("default ua: chrome look's user-agent once", 1, gis("user-agent",
          "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
          "Chrome/159.0.0.0 Safari/537.36"));
    check("default ua: chrome, size", (int)decoded_size(&g_blk), (int)h2w_list_size(&r, T_DAY, g_order));
}

#define T_CHROME_UA "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) " \
    "Chrome/159.0.0.0 Safari/537.36"
#define T_FIREFOX_UA "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:161.0) Gecko/20100101 Firefox/161.0"
#define T_SAFARI_UA "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 " \
    "(KHTML, like Gecko) Version/27.1 Safari/605.1.15"

static void look_req(int look, const struct h2_field *fl, size_t n) {
    struct h2_req r = { .authority = "a", .path = "/p", .method = "GET", .end_stream = 1,
                        .fields = fl, .fields_n = n, .look = look };
    go_req(&r);
    check("look: list size equals the listed fields", (int)decoded_size(&g_blk), (int)h2w_list_size(&r, T_DAY, g_order));
}

static void t_go_fields_edge(void) {
    /* catches: edge sent as Chrome, or Edge's brands out of getGreasedChUa's order */
    look_req(H2L_EDGE, NULL, 0);
    check("edge: 4 pseudo, 13 look, accept-encoding", 18, (int)g_blk.n);
    check("edge: user-agent", 1, gis("user-agent", T_CHROME_UA " Edg/159.0.0.0"));
    check("edge: sec-ch-ua", 1, gis("sec-ch-ua",
          "\"Microsoft Edge\";v=\"159\", \"Not/A)Brand\";v=\"8\", \"Chromium\";v=\"159\""));
    check("edge: sec-ch-ua-mobile", 1, gis("sec-ch-ua-mobile", "?0"));
    check("edge: sec-ch-ua-platform", 1, gis("sec-ch-ua-platform", "\"Windows\""));
    check("edge: dnt", 1, gis("dnt", "1"));
    check("edge: accept", 1, gis("accept", "*/*"));
    check("edge: sec-fetch-site", 1, gis("sec-fetch-site", "same-origin"));
    check("edge: sec-fetch-mode", 1, gis("sec-fetch-mode", "cors"));
    check("edge: sec-fetch-dest", 1, gis("sec-fetch-dest", "empty"));
    check("edge: accept-language", 1, gis("accept-language", "en-US,en;q=0.9"));
    check("edge: priority", 1, gis("priority", "u=1, i"));
    check("edge: cache-control", 1, gis("cache-control", "no-cache"));
    check("edge: pragma", 1, gis("pragma", "no-cache"));
}

static void t_go_fields_firefox(void) {
    look_req(H2L_FIREFOX, NULL, 0);
    check("firefox: 4 pseudo, 8 look, accept-encoding", 13, (int)g_blk.n);
    check("firefox: user-agent", 1, gis("user-agent", T_FIREFOX_UA));
    check("firefox: no dnt", -1, hr_find(&g_blk, "dnt"));
    check("firefox: accept-language", 1, gis("accept-language", "en-US,en;q=0.9"));
    check("firefox: sec-fetch-mode", 1, gis("sec-fetch-mode", "cors"));
    check("firefox: sec-fetch-dest", 1, gis("sec-fetch-dest", "empty"));
    check("firefox: sec-fetch-site", 1, gis("sec-fetch-site", "same-origin"));
    check("firefox: no priority", -1, hr_find(&g_blk, "priority"));
    check("firefox: cache-control", 1, gis("cache-control", "no-cache"));
    check("firefox: pragma", 1, gis("pragma", "no-cache"));
    check("firefox: accept", 1, gis("accept", "*/*"));
    check("firefox: accept-encoding", 1, gis("accept-encoding", "gzip"));
    check("firefox: no sec-ch-ua", -1, hr_find(&g_blk, "sec-ch-ua"));
    check("firefox: no sec-ch-ua-mobile", -1, hr_find(&g_blk, "sec-ch-ua-mobile"));
    check("firefox: no sec-ch-ua-platform", -1, hr_find(&g_blk, "sec-ch-ua-platform"));
}

static void t_go_fields_safari(void) {
    /* catches: dnt sent for safari, or the ws variant's Sec-Fetch-Dest websocket used for fetch */
    look_req(H2L_SAFARI, NULL, 0);
    check("safari: 4 pseudo, 9 look, accept-encoding", 14, (int)g_blk.n);
    check("safari: user-agent", 1, gis("user-agent", T_SAFARI_UA));
    check("safari: accept-language", 1, gis("accept-language", "en-US,en;q=0.9"));
    check("safari: sec-fetch-mode", 1, gis("sec-fetch-mode", "cors"));
    check("safari: sec-fetch-dest", 1, gis("sec-fetch-dest", "empty"));
    check("safari: sec-fetch-site", 1, gis("sec-fetch-site", "same-origin"));
    check("safari: priority", 1, gis("priority", "u=3, i"));
    check("safari: cache-control", 1, gis("cache-control", "no-cache"));
    check("safari: pragma", 1, gis("pragma", "no-cache"));
    check("safari: accept", 1, gis("accept", "*/*"));
    check("safari: no dnt", -1, hr_find(&g_blk, "dnt"));
    check("safari: no sec-ch-ua", -1, hr_find(&g_blk, "sec-ch-ua"));
    check("safari: no sec-ch-ua-mobile", -1, hr_find(&g_blk, "sec-ch-ua-mobile"));
    check("safari: no sec-ch-ua-platform", -1, hr_find(&g_blk, "sec-ch-ua-platform"));
}

static void t_go_fields_curl(void) {
    /* catches: the fetch variant applied to curl */
    look_req(H2L_CURL, NULL, 0);
    check("curl: 4 pseudo, user-agent, accept-encoding", 6, (int)g_blk.n);
    check("curl: user-agent fifth", 1, g_blk.n == 6 && !strcmp(g_blk.f[4].name, "user-agent") &&
          !strcmp(g_blk.f[4].value, "curl/8.22.0"));
    check("curl: accept-encoding last", 1, g_blk.n == 6 && !strcmp(g_blk.f[5].name, "accept-encoding") &&
          !strcmp(g_blk.f[5].value, "gzip"));
    check("curl: no accept", -1, hr_find(&g_blk, "accept"));
    check("curl: no sec-fetch-mode", -1, hr_find(&g_blk, "sec-fetch-mode"));
    check("curl: no priority", -1, hr_find(&g_blk, "priority"));
}

static void t_go_fields_soft_per_look(void) {
    const struct h2_field pr[] = { { "Priority", "u=0" } };
    const struct h2_field al[] = { { "Accept-Language", "ru" } };
    look_req(H2L_FIREFOX, pr, 1);
    check("firefox: a priority of our own goes, once", 1, gis("priority", "u=0"));
    look_req(H2L_FIREFOX, al, 1);
    check("firefox forced: accept-language is the look's, once", 1, gis("accept-language", "en-US,en;q=0.9"));
}

static void t_look_exact_keys(void) {
    const struct h2_field ch[] = { { "DNT", "0" }, { "sec-ch-ua", "x" }, { "Sec-CH-UA-Platform", "\"Linux\"" } };
    const struct h2_field dnt[] = { { "DNT", "0" } };
    const struct h2_field ed[] = { { "DNT", "0" }, { "sec-ch-ua-mobile", "?1" } };
    const struct h2_field cu[] = { { "sec-ch-ua", "x" } };
    const struct h2_field lit[] = { { "User-Agent", "A" }, { "DNT", "0" } };
    /* catches: an exact-key look field still replacing the custom one, or a custom field dropped for a look that has no such field */
    look_req(H2L_CHROME, ch, 3);
    check("exact keys chrome: two dnt", 2, count_named(&g_blk, "dnt"));
    check("exact keys chrome: dnt 0 and 1", 1, has_value("dnt", "0") && has_value("dnt", "1"));
    check("exact keys chrome: two sec-ch-ua", 2, count_named(&g_blk, "sec-ch-ua"));
    check("exact keys chrome: sec-ch-ua x and Chrome's", 1, has_value("sec-ch-ua", "x") &&
          has_value("sec-ch-ua", "\"Google Chrome\";v=\"159\", \"Not/A)Brand\";v=\"8\", \"Chromium\";v=\"159\""));
    check("exact keys chrome: two sec-ch-ua-platform", 2, count_named(&g_blk, "sec-ch-ua-platform"));
    check("exact keys chrome: platform Linux and Windows", 1, has_value("sec-ch-ua-platform", "\"Linux\"") &&
          has_value("sec-ch-ua-platform", "\"Windows\""));
    look_req(H2L_EDGE, ed, 2);
    check("exact keys edge: two dnt", 2, count_named(&g_blk, "dnt"));
    check("exact keys edge: dnt 0 and 1", 1, has_value("dnt", "0") && has_value("dnt", "1"));
    check("exact keys edge: two sec-ch-ua-mobile", 2, count_named(&g_blk, "sec-ch-ua-mobile"));
    check("exact keys edge: mobile ?1 and ?0", 1, has_value("sec-ch-ua-mobile", "?1") &&
          has_value("sec-ch-ua-mobile", "?0"));
    look_req(H2L_CHROME, ed, 2);
    check("exact keys chrome: two sec-ch-ua-mobile", 2, count_named(&g_blk, "sec-ch-ua-mobile"));
    look_req(H2L_FIREFOX, dnt, 1);
    check("exact keys firefox: one dnt, ours", 1, gis("dnt", "0"));
    look_req(H2L_CURL, dnt, 1);
    check("exact keys curl: one dnt, ours", 1, gis("dnt", "0"));
    look_req(H2L_GOLANG, cu, 1);
    check("exact keys golang: one sec-ch-ua, ours", 1, gis("sec-ch-ua", "x"));
    look_req(H2L_NONE, lit, 2);
    check("exact keys literal: one dnt, ours", 1, gis("dnt", "0"));
}

static void t_look_soft_empty(void) {
    const struct h2_field em[] = { { "Priority", "" }, { "Accept", "" } };
    const struct h2_field ac[] = { { "Accept", "text/html" } };
    /* catches: an empty custom value taken as set, sending an empty field Xray replaces */
    look_req(H2L_CHROME, em, 2);
    check("soft empty: one priority, the look's", 1, gis("priority", "u=1, i"));
    check("soft empty: one accept, the look's", 1, gis("accept", "*/*"));
    look_req(H2L_CHROME, ac, 1);
    check("soft set: one accept, ours", 1, gis("accept", "text/html"));
}

static void t_go_fields_dropped(void) {
    const struct h2_field fl[] = { { "Host", "h" }, { "Content-Length", "9" }, { "Proxy-Connection", "x" },
                                   { "Transfer-Encoding", "chunked" }, { "Upgrade", "h2c" },
                                   { "User-Agent", "A/1" }, { "user-agent", "B/2" }, { "X-K", "v" } };
    const struct h2_field fe[] = { { "User-Agent", "" }, { "User-Agent", "C/3" } };
    struct h2_req r = { .authority = "a", .path = "/p", .method = "GET", .end_stream = 1,
                        .fields = fl, .fields_n = 8, .look = H2L_NONE };
    /* catches: a field Go drops sent, a second user-agent kept, or an empty one sent */
    go_req(&r);
    check("go drops: pseudo, user-agent, x-k, accept-encoding", 7, (int)g_blk.n);
    check("go drops: the first user-agent only", 1, gis("user-agent", "A/1"));
    check("go drops: x-k kept", 1, gis("x-k", "v"));
    check("go drops: no host", -1, hr_find(&g_blk, "host"));
    check("go drops: no user content-length", -1, hr_find(&g_blk, "content-length"));
    r.fields = fe;
    r.fields_n = 2;
    go_req(&r);
    check("go drops: an empty first user-agent drops both", -1, hr_find(&g_blk, "user-agent"));
    check("go drops: pseudo and accept-encoding", 5, (int)g_blk.n);
}

static void order_is(const char *what, const char *want) {
    static char got[4096];
    size_t n = 0;
    got[0] = 0;
    for (size_t i = 0; i < g_gl.n && n < sizeof got; i++)
        n += (size_t)snprintf(got + n, sizeof got - n, "%s%s", i ? " " : "", g_gl.f[i].name);
    if (strcmp(got, want)) printf("%s\n want: %s\n got:  %s\n", what, want, got);
    check(what, 0, strcmp(got, want) != 0);
}

#define T_PSEUDO ":method :authority :scheme :path "

static void t_chromium_order(void) {
    const struct h2_field ref[] = { { "Referer", "r" }, { "Cookie", "a=1;b=2" } };
    const struct h2_field own[] = { { "x-own", "1" }, { "X-Data-2", "1" }, { "x-_", "1" }, { "x-data-10", "1" },
                                    { "x-a", "1" }, { "X-OWN", "2" }, { "Sec-Fetch-User", "?1" }, { "Origin", "o" } };
    const struct h2_field dnt[] = { { "DNT", "0" } };
    struct h2_req r = { .authority = "a", .path = "/p", .method = "GET", .end_stream = 1, .fields = ref,
                        .fields_n = 2, .look = H2L_CHROME };
    go_req(&r);
    order_is("order: chrome GET", T_PSEUDO "pragma cache-control sec-ch-ua-platform user-agent sec-ch-ua dnt "
             "sec-ch-ua-mobile accept sec-fetch-site sec-fetch-mode sec-fetch-dest referer accept-encoding "
             "accept-language cookie cookie priority");
    r.look = H2L_FIREFOX;
    go_req(&r);
    order_is("order: firefox GET", T_PSEUDO "pragma cache-control user-agent accept sec-fetch-site "
             "sec-fetch-mode sec-fetch-dest referer accept-encoding accept-language cookie cookie");
    r.look = H2L_GOLANG;
    go_req(&r);
    order_is("order: golang GET", T_PSEUDO "referer accept-encoding cookie cookie user-agent");
    r.method = "POST";
    r.end_stream = 0;
    r.fields_n = 0;
    r.body_len = 5;
    r.look = H2L_SAFARI;
    go_req(&r);
    order_is("order: safari POST with a length", T_PSEUDO "content-length pragma cache-control user-agent accept "
             "sec-fetch-site sec-fetch-mode sec-fetch-dest accept-encoding accept-language priority");
    r.look = H2L_CURL;
    go_req(&r);
    order_is("order: curl POST with a length", T_PSEUDO "content-length user-agent accept-encoding");
    r.body_len = -1;
    r.content_type = "application/grpc";
    r.look = H2L_EDGE;
    go_req(&r);
    order_is("order: edge streamed POST", T_PSEUDO "pragma cache-control sec-ch-ua-platform user-agent sec-ch-ua dnt "
             "content-type sec-ch-ua-mobile accept sec-fetch-site sec-fetch-mode sec-fetch-dest accept-encoding "
             "accept-language priority");
    r.content_type = NULL;
    r.look = H2L_CURL;
    r.fields = own;
    r.fields_n = 8;
    go_req(&r);
    order_is("order: others after cache-control, by Go's spelling", T_PSEUDO "sec-fetch-user x-a x-data-10 x-data-2 "
             "x-own x-own x-_ user-agent origin accept-encoding");
    check("order: a repeated name keeps its order", 1, g_gl.n == 14 && !strcmp(g_gl.f[8].value, "1") &&
          !strcmp(g_gl.f[9].value, "2"));
    r.look = H2L_CHROME;
    r.fields = dnt;
    r.fields_n = 1;
    go_req(&r);
    size_t at = 0;
    while (at < g_gl.n && strcmp(g_gl.f[at].name, "dnt")) at++;
    check("order: the look's DNT before the user's", 1, at + 1 < g_gl.n && !strcmp(g_gl.f[at].value, "1") &&
          !strcmp(g_gl.f[at + 1].name, "dnt") && !strcmp(g_gl.f[at + 1].value, "0"));
}

static void names_are(const char *what, const char *const *want, size_t n) {
    char t[96];
    snprintf(t, sizeof t, "%s: %zu fields", what, n);
    check(t, (int)n, (int)g_gl.n);
    for (size_t i = 0; i < n && i < g_gl.n; i++) {
        snprintf(t, sizeof t, "%s: %zu is %s", what, i, want[i]);
        check(t, 0, strcmp(want[i], g_gl.f[i].name));
    }
}

static void t_firefox_order(void) {
    static const char *const in[] = {
        "Pragma", "Sec-Fetch-Site", "Cookie", "X-Own", "Origin", "User-Agent", "Cache-Control", "Authorization",
        "Sec-Fetch-Dest", "Accept-Language", "Content-Type", "Referer", "Accept", "Sec-Fetch-Mode", "TE",
    };
    static const char *const want[] = {
        ":method", ":path", ":authority", ":scheme", "user-agent", "accept", "accept-language", "accept-encoding",
        "referer", "x-own", "content-type", "authorization", "content-length", "origin", "cookie", "sec-fetch-dest",
        "sec-fetch-mode", "sec-fetch-site", "pragma", "cache-control", "te",
    };
    static const char *const go[] = {
        ":method", ":path", ":authority", ":scheme", "accept-encoding", "content-length", "te", "user-agent",
    };
    struct h2_field f[NELEM(in)];
    for (size_t i = 0; i < NELEM(in); i++) f[i] = (struct h2_field){ in[i], "v" };
    struct h2_req r = { .authority = "a", .path = "/x?y", .method = "POST", .fields = f, .fields_n = NELEM(in),
                        .look = H2L_NONE, .body_len = 5 };
    g_order = &H2W_FIREFOX;
    go_req(&r);
    names_are("firefox order", want, NELEM(want));
    check("firefox order: te is its own, not the user's", 1, gis("te", "trailers"));
    check("firefox order: content-length", 1, gis("content-length", "5"));
    r.fields_n = 0;
    r.look = H2L_GOLANG;
    go_req(&r);
    names_are("firefox order, golang", go, NELEM(go));
    int with = (int)h2w_list_size(&r, T_DAY, g_order);
    g_order = &H2W_CHROMIUM;
    check("firefox list size: te costs 2 + 8 + 32", 42, with - (int)h2w_list_size(&r, T_DAY, g_order));
    r.fields = f;
    r.fields_n = NELEM(in);
    go_req(&r);
    check("chromium order: the user's te stays", 1, gis("te", "v"));
}

static void t_priority_weight(void) {
    static const uint8_t w[8] = { 255, 219, 182, 146, 109, 73, 73, 73 };
    static const struct { const char *p; int w; } k[] = {
        { "", 219 }, { "v", 219 }, { "u=1, i", 219 }, { "u=0, i", 255 }, { "u=2", 182 }, { "u=3, i", 146 },
        { "u=4", 109 }, { "u=5", 73 }, { "u=6", 73 }, { "u=7", 73 }, { "u=8", 219 }, { "u=9", 219 }, { "u=-1", 219 },
        { "u=1.5", 219 }, { "u=0.0", 219 }, { "u=\"0\"", 219 }, { "u", 219 }, { "u=2, u=4", 109 }, { "u=2, u=9", 182 },
        { "i, u=3", 146 }, { "i=?0,u=3", 146 }, { "a=\"u=0, \\\"\";q=1;z, u=5", 73 }, { "u=0;x=1", 255 }, { "u=0;=", 219 },
        { "u=0, !, u=5", 255 }, { "u=", 219 }, { "U=0", 219 }, { "u=0,", 255 }, { "uu=0", 219 }, { " u=0", 219 },
        { "u=0 , i", 255 }, { "u=07", 73 },
    };
    for (size_t i = 0; i < sizeof k / sizeof k[0]; i++) {
        char what[80];
        snprintf(what, sizeof what, "weight of \"%s\"", k[i].p);
        check(what, k[i].w, h2w_weight(k[i].p, w));
    }
}

static const char *go_cl(const char *method, int64_t body_len) {
    struct h2_req r = { .authority = "a", .path = "/p", .method = method, .look = H2L_NONE, .body_len = body_len };
    go_req(&r);
    return gval("content-length");
}

static void t_content_length_rule(void) {
    /* catches: content-length sent for an unknown or empty GET body, or missing for an empty POST, PUT or PATCH */
    check("content-length: GET 0 none", 1, go_cl("GET", 0) == NULL);
    check("content-length: GET 5", 1, go_cl("GET", 5) && !strcmp(go_cl("GET", 5), "5"));
    check("content-length: POST 0", 1, go_cl("POST", 0) && !strcmp(go_cl("POST", 0), "0"));
    check("content-length: PUT 0", 1, go_cl("PUT", 0) && !strcmp(go_cl("PUT", 0), "0"));
    check("content-length: PATCH 0", 1, go_cl("PATCH", 0) && !strcmp(go_cl("PATCH", 0), "0"));
    check("content-length: POST unknown none", 1, go_cl("POST", -1) == NULL);
    check("content-length: POST 1000000", 1, go_cl("POST", 1000000) && !strcmp(go_cl("POST", 1000000), "1000000"));
    go_cl("POST", 1000000);
    check("content-length: before accept-encoding", 1,
          g_blk.n >= 3 && !strcmp(g_blk.f[g_blk.n - 3].name, "content-length") &&
          !strcmp(g_blk.f[g_blk.n - 2].name, "accept-encoding"));
}

static void t_gzip_rule(void) {
    const struct h2_field ae[] = { { "Accept-Encoding", "br" }, { "x-a", "1" } };
    const struct h2_field rg[] = { { "Range", "bytes=0-" } };
    struct h2_req r = { .authority = "a", .path = "/p", .method = "GET", .look = H2L_NONE,
                        .fields = ae, .fields_n = 2 };
    /* catches: gzip asked beside a user Accept-Encoding, a range, or a HEAD, or not last otherwise */
    go_req(&r);
    check("gzip: user accept-encoding kept alone", 1, gis("accept-encoding", "br"));
    check("gzip: user accept-encoding among the units", 1, hr_find(&g_blk, "accept-encoding") >= 4);
    r.fields = rg;
    r.fields_n = 1;
    go_req(&r);
    check("gzip: none with a range", -1, hr_find(&g_blk, "accept-encoding"));
    check("gzip: the range kept", 1, gis("range", "bytes=0-"));
    r.fields_n = 0;
    r.method = "HEAD";
    go_req(&r);
    check("gzip: none for HEAD", -1, hr_find(&g_blk, "accept-encoding"));
    r.method = "GET";
    go_req(&r);
    check("gzip: otherwise before Go's user-agent", 1, g_blk.n == 6 && !strcmp(g_blk.f[4].name, "accept-encoding") &&
          !strcmp(g_blk.f[4].value, "gzip"));
}

static void t_list_size_go(void) {
    const struct h2_field fl[] = { { "referer", "r" } };
    struct h2_req r = { .authority = "a", .path = "/p", .method = "POST", .fields = fl, .fields_n = 1,
                        .body_len = 1000000 };
    /* catches: the list size leaving out content-length or accept-encoding, or counting a dropped field */
    check("list size go: packet POST, 1017 + 53 + 51", 1121, (int)h2w_list_size(&r, T_DAY, g_order));
    r.body_len = -1;
    check("list size go: unknown body, 1017 + 51", 1068, (int)h2w_list_size(&r, T_DAY, g_order));
    r.body_len = 0;
    check("list size go: empty POST body, 1017 + 47 + 51", 1115, (int)h2w_list_size(&r, T_DAY, g_order));
}

static void t_status_huffman(void) {
    static const unsigned char st502[] = { 0x6C, 0x02 }, st5a0[] = { 0x6E, 0x10, 0x7F }, st200[] = { 0x10, 0x01 },
                               st200z[] = { 0x10, 0x00 };
    check("status in Huffman: 502", 502, status_huff(st502, 2));
    check("status in Huffman: 200", 200, status_huff(st200, 2));
    check("status in Huffman: 5A0 is none", -1, status_huff(st5a0, 3));
    check("status in Huffman: padded with zeros is none", -1, status_huff(st200z, 2));
}

int main(void) {
    t_go_fields_look();
    t_go_cookie_split();
    t_go_fields_dropped();
    t_go_default_ua();
    t_go_fields_edge();
    t_go_fields_firefox();
    t_go_fields_safari();
    t_go_fields_curl();
    t_go_fields_soft_per_look();
    t_look_exact_keys();
    t_look_soft_empty();
    t_chromium_order();
    t_firefox_order();
    t_priority_weight();
    t_content_length_rule();
    t_gzip_rule();
    t_list_size_go();
    t_user_fields_join_the_look();
    t_field_named_like_a_look_field_replaces_it();
    t_look_keeps_its_identity_fields_over_ours();
    t_no_look_sends_only_the_fields();
    t_req_fields_lowercase();
    t_list_size_browser_matches_decoded_block();
    t_status_huffman();
    printf("\n%s\n", fails ? "SOME CHECKS FAILED" : "all checks passed");
    return fails ? 1 : 0;
}
