#include "greatest.h"
#include "tmpdirs.h"
#include "firc/log.h"
#include "firc/tunnels.h"
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static const char ONE[] =
    "tunnels:\n"
    "  - id: 3f9a1c2b\n"
    "    device: tunvless0\n"
    "    enable: true\n"
    "    uplink: iface:ppp0\n"
    "    sources:\n"
    "      - link: \"vless://u@h:443?security=none#my-vps\"\n"
    "    active: 2\n"
    "    by: site\n"
    "    interval: 60s\n"
    "    silence: 20s\n"
    "    advanced: { timeout: 8s, insecure: false, ca: \"\" }\n";

#define LINK "      - link: \"vless://u@h:443#a\"\n"

static void tun_text(char *out, size_t cap, const char *id, const char *device, const char *uplink,
                     const char *active, const char *by, const char *sources)
{
    snprintf(out, cap,
             "  - id: %s\n    device: %s\n    uplink: %s\n    active: %s\n    by: %s\n"
             "    sources:\n%s",
             id, device, uplink, active, by, sources);
}

static int refused(const char *doc, const char *where, const char *why)
{
    firc_tunnels_t t = {0};
    firc_tun_err_t e = {0};
    firc_err_t r = firc_tunnels_load_buffer(&t, doc, strlen(doc), &e);
    int ok = r != FIRC_OK && strcmp(e.where, where) == 0 && strstr(e.why, why) != NULL;
    if (!ok) {
        fprintf(stderr, "got r=%d where=\"%s\" why=\"%s\"\n", (int)r, e.where, e.why);
    }
    firc_tunnels_free(&t);
    return ok;
}

static int refused_one(const char *id, const char *device, const char *uplink, const char *active,
                       const char *by, const char *sources, const char *where, const char *why)
{
    char doc[2048] = "tunnels:\n";
    tun_text(doc + strlen(doc), sizeof doc - strlen(doc), id, device, uplink, active, by, sources);
    return refused(doc, where, why);
}

static int with_extra(const char *extra, const char *where, const char *why)
{
    char doc[2048];
    snprintf(doc, sizeof doc, "tunnels:\n  - id: a1\n    device: tunvless0\n    sources:\n" LINK "%s", extra);
    return refused(doc, where, why);
}

static int loads_extra(const char *extra)
{
    char doc[2048];
    snprintf(doc, sizeof doc, "tunnels:\n  - id: a1\n    device: tunvless0\n    sources:\n" LINK "%s", extra);
    firc_tunnels_t t = {0};
    firc_tun_err_t e = {0};
    int ok = firc_tunnels_load_buffer(&t, doc, strlen(doc), &e) == FIRC_OK;
    firc_tunnels_free(&t);
    return ok;
}

static const char SAME_LINK[] =
    "tunnels:\n  - id: x1\n    device: tunvless0\n    active: 1\n    enable: true\n    sources:\n      - link: \"vless://u@h:443#a\"\n";
static const char SAME_SUB[] =
    "tunnels:\n  - id: x1\n    device: tunvless0\n    active: 1\n    sources:\n"
    "      - subscription: { name: P, url: \"http://s.example/x\", interval: 1h }\n";

static int same_after_in(const char *base, const char *from, const char *to)
{
    char a[2048], b[2048];
    snprintf(a, sizeof a, "%s", base);
    snprintf(b, sizeof b, "%s", a);
    char *p = strstr(b, from);
    if (p == NULL) {
        return -1;
    }
    char out[2048];
    size_t pre = (size_t)(p - b);
    snprintf(out, sizeof out, "%.*s%s%s", (int)pre, b, to, p + strlen(from));
    firc_tunnels_t ta = {0}, tb = {0};
    firc_tun_err_t e = {0};
    if (firc_tunnels_load_buffer(&ta, a, strlen(a), &e) != FIRC_OK ||
        firc_tunnels_load_buffer(&tb, out, strlen(out), &e) != FIRC_OK) {
        return -1;
    }
    int r = (firc_tunnel_same_argv(&ta.t[0], &tb.t[0]) ? 1 : 0) + (firc_tunnel_same_nodes(&ta.t[0], &tb.t[0]) ? 2 : 0);
    firc_tunnels_free(&ta);
    firc_tunnels_free(&tb);
    return r;
}

static int same_after(const char *from, const char *to)
{
    return same_after_in(SAME_LINK, from, to);
}

/* catches: a field read into the wrong member or a duration unit ignored */
TEST loads_every_field(void) {
    firc_tunnels_t t = {0}; firc_tun_err_t e = {0};
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_buffer(&t, ONE, sizeof ONE - 1, &e));
    ASSERT_EQ(1u, t.n);
    ASSERT_STR_EQ("tunvless0", t.t[0].device);
    ASSERT_EQ(FIRC_UPLINK_IFACE, t.t[0].uplink);
    ASSERT_STR_EQ("ppp0", t.t[0].uplink_ref);
    ASSERT_EQ(1u, t.t[0].n_src);
    ASSERT_EQ(FIRC_TUN_SRC_LINK, t.t[0].src[0].kind);
    ASSERT_STR_EQ("vless://u@h:443?security=none#my-vps", t.t[0].src[0].link);
    ASSERT_EQ(2, t.t[0].active);
    ASSERT_STR_EQ("site", t.t[0].by);
    ASSERT_EQ(60, t.t[0].interval_s);
    ASSERT_EQ(20, t.t[0].silence_s);
    ASSERT_EQ(8, t.t[0].timeout_s);
    firc_tunnels_free(&t);
    PASS();
}

/* catches: save dropping or reordering a field so a restart sees a different tunnel */
TEST save_then_load_is_the_same_tunnel(void) {
    firc_tunnels_t a = {0}, b = {0}; firc_tun_err_t e = {0};
    char path[] = "/tmp/tconfig-XXXXXX";
    int fd = tmpdirs_mkstemp(path); close(fd);
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_buffer(&a, ONE, sizeof ONE - 1, &e));
    ASSERT_EQ(FIRC_OK, firc_tunnels_save_file(&a, path));
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_file(&b, path, &e));
    ASSERT(firc_tunnel_same_argv(&a.t[0], &b.t[0]) && firc_tunnel_same_nodes(&a.t[0], &b.t[0]));
    firc_tunnels_free(&a); firc_tunnels_free(&b);
    PASS();
}

static int warnings_loading(const char *path, mode_t mode, char *log, size_t cap) {
    chmod(path, mode);
    char logpath[] = "/tmp/tconfig-log-XXXXXX";
    int fd = tmpdirs_mkstemp(logpath);
    firc_log_set_fd(fd);
    firc_tunnels_t t = {0}; firc_tun_err_t e = {0};
    firc_err_t r = firc_tunnels_load_file(&t, path, &e);
    firc_log_set_fd(STDOUT_FILENO);
    firc_tunnels_free(&t);
    ssize_t n = pread(fd, log, cap - 1, 0);
    log[n > 0 ? n : 0] = 0;
    close(fd);
    if (r != FIRC_OK) { return -1; }
    int c = 0;
    for (const char *p = strstr(log, "chmod 600"); p != NULL; p = strstr(p + 1, "chmod 600")) { c++; }
    return c;
}

/* catches: a tunnels.yaml others can read loaded silently, or a private one warned about or refused */
TEST a_file_others_can_read_is_warned_about_once(void) {
    firc_tunnels_t a = {0}; firc_tun_err_t e = {0};
    char path[] = "/tmp/tconfig-XXXXXX";
    int fd = tmpdirs_mkstemp(path); close(fd);
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_buffer(&a, ONE, sizeof ONE - 1, &e));
    ASSERT_EQ(FIRC_OK, firc_tunnels_save_file(&a, path));
    firc_tunnels_free(&a);
    char log[1024];
    ASSERT_EQ(1, warnings_loading(path, 0644, log, sizeof log));
    ASSERT(strstr(log, path) != NULL);
    ASSERT(strstr(log, "644") != NULL);
    ASSERT_EQ(1, warnings_loading(path, 0640, log, sizeof log));
    ASSERT_EQ(0, warnings_loading(path, 0600, log, sizeof log));
    ASSERT_STR_EQ("", log);
    PASS();
}

/* catches: a missing file treated as an error and fircd refusing to start */
TEST a_missing_file_is_no_tunnels(void) {
    firc_tunnels_t t = {0}; firc_tun_err_t e = {0};
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_file(&t, "/nonexistent/tunnels.yaml", &e));
    ASSERT_EQ(0u, t.n);
    PASS();
}

/* catches: links readable by every user on the router */
TEST the_saved_file_is_mode_0600(void) {
    firc_tunnels_t a = {0}; firc_tun_err_t e = {0};
    char path[] = "/tmp/tconfig-XXXXXX";
    int fd = tmpdirs_mkstemp(path); fchmod(fd, 0644); close(fd);
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_buffer(&a, ONE, sizeof ONE - 1, &e));
    ASSERT_EQ(FIRC_OK, firc_tunnels_save_file(&a, path));
    struct stat st;
    ASSERT_EQ(0, stat(path, &st));
    ASSERT_EQ(0600, st.st_mode & 0777);
    firc_tunnels_free(&a);
    PASS();
}

/* catches: a link with characters YAML would reinterpret coming back altered */
TEST a_link_with_yaml_syntax_survives_save_and_load(void) {
    static const char doc[] =
        "tunnels:\n"
        "  - id: q1\n"
        "    device: tunvless1\n"
        "    sources:\n"
        "      - link: \"vless://u@h:443?a=b&c=d#n:\\\"x\\\"#y\"\n";
    firc_tunnels_t a = {0}, b = {0}; firc_tun_err_t e = {0};
    char path[] = "/tmp/tconfig-XXXXXX";
    int fd = tmpdirs_mkstemp(path); close(fd);
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_buffer(&a, doc, sizeof doc - 1, &e));
    ASSERT_EQ(FIRC_OK, firc_tunnels_save_file(&a, path));
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_file(&b, path, &e));
    ASSERT_STR_EQ("vless://u@h:443?a=b&c=d#n:\"x\"#y", b.t[0].src[0].link);
    firc_tunnels_free(&a); firc_tunnels_free(&b);
    PASS();
}

/* catches: a second tunnel on the same device accepted */
TEST a_device_used_twice_is_refused(void) {
    char doc[2048] = "tunnels:\n";
    tun_text(doc + strlen(doc), sizeof doc - strlen(doc), "a1", "tunvless0", "auto", "1", "site", LINK);
    tun_text(doc + strlen(doc), sizeof doc - strlen(doc), "b1", "tunvless0", "auto", "1", "site", LINK);
    ASSERT(refused(doc, "tunnels[1].device", "used twice"));
    PASS();
}

/* catches: tunvless0 and opkgtun0 both accepted, sharing one device number */
TEST an_opkgtun_device_shares_the_tunvless_numbers(void) {
    char doc[2048] = "tunnels:\n";
    tun_text(doc + strlen(doc), sizeof doc - strlen(doc), "a1", "tunvless0", "auto", "1", "site", LINK);
    tun_text(doc + strlen(doc), sizeof doc - strlen(doc), "b1", "opkgtun0", "auto", "1", "site", LINK);
    ASSERT(refused(doc, "tunnels[1].device", "used twice"));
    ASSERT(refused_one("a1", "opkgtun100", "auto", "1", "site", LINK, "tunnels[0].device",
                       "opkgtun<N> needs N 0..16, the router's limit for OpkgTun"));
    PASS();
}

/* catches: a tunnel device that could collide with a Keenetic interface */
TEST a_device_outside_tunvless_is_refused(void) {
    ASSERT(refused_one("a1", "br0", "auto", "1", "site", LINK, "tunnels[0].device", "must start with tunvless"));
    PASS();
}

/* catches: a tunnel device with a suffix that is not a number below 100 */
TEST a_tunvless_suffix_that_is_not_a_small_number_is_refused(void) {
    ASSERT(refused_one("a1", "tunvless100", "auto", "1", "site", LINK, "tunnels[0].device", "N 0..99"));
    ASSERT(refused_one("a1", "tunvlessx", "auto", "1", "site", LINK, "tunnels[0].device", "N 0..99"));
    PASS();
}

TEST a_tunnel_named_wan_or_group_refuses_the_file(void) {
    ASSERT(refused_one("wan", "tunvless0", "auto", "1", "site", LINK, "tunnels[0].id", "wan and group are reserved"));
    ASSERT(refused_one("group", "tunvless0", "auto", "1", "site", LINK, "tunnels[0].id", "wan and group are reserved"));
    ASSERT(refused_one("Wan", "tunvless0", "auto", "1", "site", LINK, "tunnels[0].id", "wan and group are reserved"));
    ASSERT(refused_one("GROUP", "tunvless0", "auto", "1", "site", LINK, "tunnels[0].id", "wan and group are reserved"));
    char doc[2048] = "tunnels:\n";
    tun_text(doc + strlen(doc), sizeof doc - strlen(doc), "wan0", "tunvless0", "auto", "1", "site", LINK);
    tun_text(doc + strlen(doc), sizeof doc - strlen(doc), "groups", "tunvless1", "auto", "1", "site", LINK);
    firc_tunnels_t t = {0};
    firc_tun_err_t e = {0};
    ASSERT_EQm(e.why, FIRC_OK, firc_tunnels_load_buffer(&t, doc, strlen(doc), &e));
    firc_tunnels_free(&t);
    PASS();
}

/* catches: a tunnel routed through itself */
TEST an_uplink_through_itself_is_refused(void) {
    ASSERT(refused_one("3f9a1c2b", "tunvless0", "tunnel:3f9a1c2b", "1", "site", LINK, "tunnels[0].uplink", "itself"));
    PASS();
}

/* catches: two tunnels chained into each other, an uplink that never ends */
TEST an_uplink_cycle_is_refused(void) {
    char doc[2048] = "tunnels:\n";
    tun_text(doc + strlen(doc), sizeof doc - strlen(doc), "aa", "tunvless0", "tunnel:bb", "1", "site", LINK);
    tun_text(doc + strlen(doc), sizeof doc - strlen(doc), "bb", "tunvless1", "tunnel:aa", "1", "site", LINK);
    ASSERT(refused(doc, "tunnels[1].uplink", "cycle"));
    PASS();
}

/* catches: an uplink naming a tunnel that does not exist */
TEST an_uplink_to_an_unknown_tunnel_is_refused(void) {
    ASSERT(refused_one("aa", "tunvless0", "tunnel:zz", "1", "site", LINK, "tunnels[0].uplink", "no tunnel"));
    PASS();
}

/* catches: an active count of zero accepted */
TEST active_zero_is_refused(void) {
    ASSERT(refused_one("a1", "tunvless0", "auto", "0", "site", LINK, "tunnels[0].active", "1..8"));
    PASS();
}

/* catches: an active count above the 8 the event struct holds */
TEST active_nine_is_refused(void) {
    ASSERT(refused_one("a1", "tunvless0", "auto", "9", "site", LINK, "tunnels[0].active", "1..8"));
    PASS();
}

/* catches: an unknown distribution mode passed through to tunvless */
TEST an_unknown_by_is_refused(void) {
    ASSERT(refused_one("a1", "tunvless0", "auto", "1", "random", LINK, "tunnels[0].by", "connection"));
    PASS();
}

static const char FULL[] =
    "tunnels:\n"
    "  - id: s1\n"
    "    device: tunvless2\n"
    "    sources:\n"
    "      - id: 0a1b2c3d\n"
    "        link: \"vless://u@h:443#mine\"\n"
    "      - id: deadbeef\n"
    "        subscription: { name: Provider A, url: \"https://sub.example/x?t=1\", interval: 6h }\n"
    "      - id: 00ff00ff\n"
    "        subscription: { name: b_2.x-y, url: \"http://s2.example\", interval: 0s }\n"
    "    filter: \"NL|Netherlands\"\n"
    "    order: [\"deadbeef:NL-1\", \"0a1b2c3d:mine\"]\n"
    "    exclude: [\"deadbeef:NL-2%3Ax#2\"]\n";

static int check_full(const firc_tunnel_t *t)
{
    return t->n_src == 3 && strcmp(t->src[0].id, "0a1b2c3d") == 0 && t->src[0].kind == FIRC_TUN_SRC_LINK &&
           strcmp(t->src[0].link, "vless://u@h:443#mine") == 0 && strcmp(t->src[1].id, "deadbeef") == 0 &&
           t->src[1].kind == FIRC_TUN_SRC_SUB && strcmp(t->src[1].sub.name, "Provider A") == 0 &&
           strcmp(t->src[1].sub.url, "https://sub.example/x?t=1") == 0 && t->src[1].sub.interval_s == 21600 &&
           strcmp(t->src[2].id, "00ff00ff") == 0 && strcmp(t->src[2].sub.name, "b_2.x-y") == 0 &&
           strcmp(t->src[2].sub.url, "http://s2.example") == 0 && t->src[2].sub.interval_s == 0 &&
           t->filter != NULL && strcmp(t->filter, "NL|Netherlands") == 0 && t->n_order == 2 &&
           strcmp(t->order[0], "deadbeef:NL-1") == 0 && strcmp(t->order[1], "0a1b2c3d:mine") == 0 &&
           t->n_exclude == 1 && strcmp(t->exclude[0], "deadbeef:NL-2%3Ax#2") == 0;
}

/* catches: a subscription, a source id, the filter, order or exclude lost or altered by load or save */
TEST subscriptions_filter_order_exclude_survive_save_and_load(void) {
    firc_tunnels_t a = {0}, b = {0}; firc_tun_err_t e = {0};
    char path[] = "/tmp/tconfig-XXXXXX";
    int fd = tmpdirs_mkstemp(path); close(fd);
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_buffer(&a, FULL, sizeof FULL - 1, &e));
    ASSERT(check_full(&a.t[0]));
    ASSERT_EQ(FIRC_OK, firc_tunnels_save_file(&a, path));
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_file(&b, path, &e));
    ASSERT(check_full(&b.t[0]));
    firc_tunnels_free(&a); firc_tunnels_free(&b);
    PASS();
}

static int ids_of(const char *sources, char out[][9], size_t n)
{
    char doc[2048];
    snprintf(doc, sizeof doc, "tunnels:\n  - id: a1\n    device: tunvless0\n    sources:\n%s", sources);
    firc_tunnels_t t = {0}; firc_tun_err_t e = {0};
    if (firc_tunnels_load_buffer(&t, doc, strlen(doc), &e) != FIRC_OK || t.t[0].n_src != n) {
        firc_tunnels_free(&t);
        return 0;
    }
    for (size_t i = 0; i < n; i++) {
        memcpy(out[i], t.t[0].src[i].id, 9);
    }
    firc_tunnels_free(&t);
    return 1;
}

/* catches: an id-less source given a new id on every load, which orphans its order and exclude keys */
TEST a_source_without_an_id_gets_one_derived_from_it(void) {
    char a[2][9], b[2][9];
    const char *src = LINK "      - subscription: { name: P, url: \"https://x.example\" }\n";
    ASSERT(ids_of(src, a, 2));
    ASSERT(ids_of(src, b, 2));
    ASSERT_STR_EQ("1d4b90d8", a[0]);
    ASSERT_STR_EQ("218cfca4", a[1]);
    ASSERT_STR_EQ(a[0], b[0]);
    ASSERT_STR_EQ(a[1], b[1]);
    PASS();
}

/* catches: two identical links given one id, or a derived id taking one written in the file */
TEST a_derived_id_steps_past_one_already_taken(void) {
    char a[2][9];
    ASSERT(ids_of(LINK LINK, a, 2));
    ASSERT_STR_EQ("1d4b90d8", a[0]);
    ASSERT_STR_EQ("15822221", a[1]);
    ASSERT(ids_of(LINK "      - id: 1d4b90d8\n        link: \"vless://u@h:443#b\"\n", a, 2));
    ASSERT_STR_EQ("15822221", a[0]);
    ASSERT_STR_EQ("1d4b90d8", a[1]);
    PASS();
}

/* catches: a refresh interval default other than 6h */
TEST a_subscription_without_an_interval_refreshes_every_6h(void) {
    static const char doc[] = "tunnels:\n  - id: a1\n    device: tunvless0\n    sources:\n"
                              "      - subscription: { name: P, url: \"https://x.example\" }\n";
    firc_tunnels_t t = {0}; firc_tun_err_t e = {0};
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_buffer(&t, doc, sizeof doc - 1, &e));
    ASSERT_EQ(21600, t.t[0].src[0].sub.interval_s);
    firc_tunnels_free(&t);
    PASS();
}

/* catches: a source id that is not 8 hex digits, or one used twice, accepted */
TEST a_bad_or_repeated_source_id_is_refused(void) {
    ASSERT(refused_one("a1", "tunvless0", "auto", "1", "site", "      - id: 0A1B2C3D\n        link: \"vless://u@h:1#a\"\n",
                       "tunnels[0].sources[0].id", "8 hex"));
    ASSERT(refused_one("a1", "tunvless0", "auto", "1", "site", "      - id: abc\n        link: \"vless://u@h:1#a\"\n",
                       "tunnels[0].sources[0].id", "8 hex"));
    ASSERT(refused_one("a1", "tunvless0", "auto", "1", "site",
                       "      - id: 0a1b2c3d\n        link: \"vless://u@h:1#a\"\n"
                       "      - id: 0a1b2c3d\n        link: \"vless://u@h:1#b\"\n",
                       "tunnels[0].sources[1].id", "used twice"));
    PASS();
}

/* catches: a subscription URL that is not http(s), has whitespace or is over 2048 bytes accepted */
TEST a_bad_subscription_url_is_refused(void) {
    const char *where = "tunnels[0].sources[0].subscription.url";
    ASSERT(refused_one("a1", "tunvless0", "auto", "1", "site",
                       "      - subscription: { name: P, url: \"ftp://x.example\" }\n", where, "http"));
    ASSERT(refused_one("a1", "tunvless0", "auto", "1", "site",
                       "      - subscription: { name: P, url: \"https://x.example/a b\" }\n", where, "http"));
    ASSERT(refused_one("a1", "tunvless0", "auto", "1", "site",
                       "      - subscription: { name: P, url: \"https://\" }\n", where, "http"));
    char src[2400];
    char longurl[2100] = "https://x.example/";
    while (strlen(longurl) < 2049) { strcat(longurl, "a"); }
    snprintf(src, sizeof src, "      - subscription: { name: P, url: \"%s\" }\n", longurl);
    char doc[4096] = "tunnels:\n";
    tun_text(doc + strlen(doc), sizeof doc - strlen(doc), "a1", "tunvless0", "auto", "1", "site", src);
    ASSERT(refused(doc, where, "2048"));
    longurl[2048] = 0;
    snprintf(src, sizeof src, "      - subscription: { name: P, url: \"%s\" }\n", longurl);
    snprintf(doc, sizeof doc, "tunnels:\n");
    tun_text(doc + strlen(doc), sizeof doc - strlen(doc), "a1", "tunvless0", "auto", "1", "site", src);
    firc_tunnels_t t = {0}; firc_tun_err_t e = {0};
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_buffer(&t, doc, strlen(doc), &e));
    firc_tunnels_free(&t);
    PASS();
}

static int sub_interval(const char *iv)
{
    char src[256], doc[1024] = "tunnels:\n";
    snprintf(src, sizeof src, "      - subscription: { name: P, url: \"https://x.example\", interval: %s }\n", iv);
    tun_text(doc + strlen(doc), sizeof doc - strlen(doc), "a1", "tunvless0", "auto", "1", "site", src);
    firc_tunnels_t t = {0}; firc_tun_err_t e = {0};
    int r = firc_tunnels_load_buffer(&t, doc, strlen(doc), &e) == FIRC_OK ? t.t[0].src[0].sub.interval_s : -1;
    if (r < 0 && (strcmp(e.where, "tunnels[0].sources[0].subscription.interval") != 0 || strstr(e.why, "10m") == NULL)) {
        r = -2;
    }
    firc_tunnels_free(&t);
    return r;
}

/* catches: a refresh interval outside 0 or 10m..7d accepted, or a bound refused */
TEST a_subscription_interval_outside_its_bounds_is_refused(void) {
    ASSERT_EQ(0, sub_interval("0s"));
    ASSERT_EQ(600, sub_interval("10m"));
    ASSERT_EQ(604800, sub_interval("168h"));
    ASSERT_EQ(-1, sub_interval("599s"));
    ASSERT_EQ(-1, sub_interval("1s"));
    ASSERT_EQ(-1, sub_interval("604801s"));
    ASSERT_EQ(-1, sub_interval("600.5s"));
    ASSERT_EQ(5400, sub_interval("1.5h"));
    PASS();
}

/* catches: a subscription name that is empty, too long, has odd characters or repeats accepted */
TEST a_bad_or_repeated_subscription_name_is_refused(void) {
    const char *where = "tunnels[0].sources[0].subscription.name";
    ASSERT(refused_one("a1", "tunvless0", "auto", "1", "site",
                       "      - subscription: { name: \"\", url: \"https://x.example\" }\n", where, "1..63"));
    ASSERT(refused_one("a1", "tunvless0", "auto", "1", "site",
                       "      - subscription: { name: \"a/b\", url: \"https://x.example\" }\n", where, "1..63"));
    ASSERT(refused_one("a1", "tunvless0", "auto", "1", "site",
                       "      - subscription: { name: \"a:b\", url: \"https://x.example\" }\n", where, "1..63"));
    char src[256];
    snprintf(src, sizeof src, "      - subscription: { name: %064d, url: \"https://x.example\" }\n", 7);
    ASSERT(refused_one("a1", "tunvless0", "auto", "1", "site", src, where, "1..63"));
    ASSERT(refused_one("a1", "tunvless0", "auto", "1", "site",
                       "      - subscription: { name: P, url: \"https://x.example\" }\n"
                       "      - subscription: { name: P, url: \"https://y.example\" }\n",
                       "tunnels[0].sources[1].subscription.name", "used twice"));
    PASS();
}

/* catches: a file source or an unknown key inside a subscription silently ignored */
TEST an_unknown_source_kind_or_subscription_key_is_refused(void) {
    ASSERT(refused_one("a1", "tunvless0", "auto", "1", "site", "      - file: /tmp/x\n",
                       "tunnels[0].sources[0]", "link: or subscription:"));
    ASSERT(refused_one("a1", "tunvless0", "auto", "1", "site",
                       "      - link: \"vless://u@h:1#a\"\n        subscription: { name: P, url: \"https://x.example\" }\n",
                       "tunnels[0].sources[0]", "link: or subscription:"));
    ASSERT(refused_one("a1", "tunvless0", "auto", "1", "site",
                       "      - subscription: { name: P, url: \"https://x.example\", every: 6h }\n",
                       "tunnels[0].sources[0].subscription.every", "unknown key"));
    ASSERT(refused_one("a1", "tunvless0", "auto", "1", "site",
                       "      - subscription: { url: \"https://x.example\" }\n",
                       "tunnels[0].sources[0].subscription.name", "required"));
    PASS();
}

/* catches: a tunnel whose only source is a subscription refused as having no source */
TEST a_subscription_alone_is_a_source(void) {
    static const char doc[] = "tunnels:\n  - id: a1\n    device: tunvless0\n    sources:\n"
                              "      - subscription: { name: P, url: \"https://x.example\" }\n";
    firc_tunnels_t t = {0}; firc_tun_err_t e = {0};
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_buffer(&t, doc, sizeof doc - 1, &e));
    firc_tunnels_free(&t);
    PASS();
}

/* catches: a non-vless link handed to tunvless */
TEST a_link_that_is_not_vless_is_refused(void) {
    ASSERT(refused_one("a1", "tunvless0", "auto", "1", "site", "      - link: \"vmess://abc\"\n",
                       "tunnels[0].sources[0]", "must be one vless://, hysteria2://, hy2:// or tt:// link without whitespace"));
    PASS();
}

TEST a_tt_link_is_a_source(void) {
    char doc[4096] = "tunnels:\n";
    tun_text(doc + strlen(doc), sizeof doc - strlen(doc), "a1", "tunvless0", "auto", "1", "site",
             "      - link: \"tt://?AAECARN2cG4uZXhhbXBsZS5pbnZhbGlkBQRkZW1vBglwYXNzOndvcmQCDzE5Mi4wLjIuMTA6ODQ0MwhBezCCAXcwggEdoAMCAQICFGIfe_r_sBn-dfTXCocoofHDhbn0MAoGCCqGSM49BAMCMB4xHDAaBgNVBAMME3Zwbi5leGFtcGxlLmludmFsaWQwHhcNMjYxMjAxMDAwMDAwWhcNMjcxMjAxMDAwMDAwWjAeMRwwGgYDVQQDDBN2cG4uZXhhbXBsZS5pbnZhbGlkMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEtYotayiyhTNLOcmqKNlFmbHmJH3J0i3hzamDIiHZq3ejjK3vlTmOpFiVH6sc6doy_4fcAX5mmZo098DAF6zbJaM5MDcwNQYDVR0RBC4wLIITdnBuLmV4YW1wbGUuaW52YWxpZIIVKi52cG4uZXhhbXBsZS5pbnZhbGlkMAoGCCqGSM49BAMCA0gAMEUCIEzYaoMEShLHrlUJjii2l1iJYcLKIeuTORpBn41utQOJAiEA4xcl_Mur46jE6K0cW8M_nWmeGcdozZqlQbiCxWN8hbI\"\n");
    firc_tunnels_t t = {0};
    firc_tun_err_t e = {0};
    ASSERT(firc_tunnels_load_buffer(&t, doc, strlen(doc), &e) == FIRC_OK);
    ASSERT_STR_EQ("tt://?AAECARN2cG4uZXhhbXBsZS5pbnZhbGlkBQRkZW1vBglwYXNzOndvcmQCDzE5Mi4wLjIuMTA6ODQ0MwhBezCCAXcwggEdoAMCAQICFGIfe_r_sBn-dfTXCocoofHDhbn0MAoGCCqGSM49BAMCMB4xHDAaBgNVBAMME3Zwbi5leGFtcGxlLmludmFsaWQwHhcNMjYxMjAxMDAwMDAwWhcNMjcxMjAxMDAwMDAwWjAeMRwwGgYDVQQDDBN2cG4uZXhhbXBsZS5pbnZhbGlkMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEtYotayiyhTNLOcmqKNlFmbHmJH3J0i3hzamDIiHZq3ejjK3vlTmOpFiVH6sc6doy_4fcAX5mmZo098DAF6zbJaM5MDcwNQYDVR0RBC4wLIITdnBuLmV4YW1wbGUuaW52YWxpZIIVKi52cG4uZXhhbXBsZS5pbnZhbGlkMAoGCCqGSM49BAMCA0gAMEUCIEzYaoMEShLHrlUJjii2l1iJYcLKIeuTORpBn41utQOJAiEA4xcl_Mur46jE6K0cW8M_nWmeGcdozZqlQbiCxWN8hbI", t.t[0].src[0].link);
    firc_tunnels_free(&t);
    ASSERT(refused_one("a1", "tunvless0", "auto", "1", "site", "      - link: \"tt://\"\n",
                       "tunnels[0].sources[0]", "must be one vless://, hysteria2://, hy2:// or tt:// link without whitespace"));
    PASS();
}

/* catches: a hysteria2 link refused as a source, or a bare scheme or a space accepted */
TEST a_hysteria2_link_is_a_source(void) {
    char doc[2048] = "tunnels:\n";
    tun_text(doc + strlen(doc), sizeof doc - strlen(doc), "a1", "tunvless0", "auto", "1", "site",
             "      - link: \"hysteria2://pw@h:443#A\"\n      - link: \"hy2://pw@h#A\"\n");
    firc_tunnels_t t = {0};
    firc_tun_err_t e = {0};
    ASSERT(firc_tunnels_load_buffer(&t, doc, strlen(doc), &e) == FIRC_OK);
    ASSERT_STR_EQ("hysteria2://pw@h:443#A", t.t[0].src[0].link);
    ASSERT_STR_EQ("hy2://pw@h#A", t.t[0].src[1].link);
    firc_tunnels_free(&t);
    ASSERT(refused_one("a1", "tunvless0", "auto", "1", "site", "      - link: \"hysteria2://\"\n",
                       "tunnels[0].sources[0]", "must be one vless://, hysteria2://, hy2:// or tt:// link without whitespace"));
    ASSERT(refused_one("a1", "tunvless0", "auto", "1", "site", "      - link: \"hysteria2://p w@h\"\n",
                       "tunnels[0].sources[0]", "must be one vless://, hysteria2://, hy2:// or tt:// link without whitespace"));
    PASS();
}

/* catches: a link with a newline that would split into two stdin lines */
TEST a_link_with_a_newline_is_refused(void) {
    ASSERT(refused_one("a1", "tunvless0", "auto", "1", "site",
                       "      - link: \"vless://u@h:443\\nvless://x\"\n", "tunnels[0].sources[0]", "vless://"));
    PASS();
}

TEST a_negative_filter_that_does_not_compile_is_refused(void) {
    ASSERT(with_extra("    filterNot: \"NL(\"\n", "tunnels[0].filterNot", "regular expression"));
    ASSERT(with_extra("    filterNot: [a]\n", "tunnels[0].filterNot", "regular expression"));
    ASSERT(loads_extra("    filterNot: \"^(nl|de)-[0-9]+$\"\n"));
    PASS();
}

TEST a_negative_filter_survives_load_and_save(void) {
    char doc[2048];
    snprintf(doc, sizeof doc, "tunnels:\n  - id: a1\n    device: tunvless0\n    sources:\n" LINK "    filterNot: \"RU|KZ\"\n");
    firc_tunnels_t a = {0}, b = {0};
    firc_tun_err_t e = {0};
    char path[] = "/tmp/tconfig-XXXXXX";
    int fd = tmpdirs_mkstemp(path); close(fd);
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_buffer(&a, doc, strlen(doc), &e));
    ASSERT(a.t[0].filter_not != NULL && strcmp(a.t[0].filter_not, "RU|KZ") == 0 && a.t[0].filter == NULL);
    ASSERT_EQ(FIRC_OK, firc_tunnels_save_file(&a, path));
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_file(&b, path, &e));
    ASSERT(b.t[0].filter_not != NULL && strcmp(b.t[0].filter_not, "RU|KZ") == 0 && b.t[0].filter == NULL);
    firc_tunnels_free(&a); firc_tunnels_free(&b);
    PASS();
}

/* catches: a filter that is not a valid regular expression saved and failing at every rebuild */
TEST a_filter_that_does_not_compile_is_refused(void) {
    ASSERT(with_extra("    filter: \"NL(\"\n", "tunnels[0].filter", "regular expression"));
    ASSERT(with_extra("    filter: [a]\n", "tunnels[0].filter", "regular expression"));
    ASSERT(loads_extra("    filter: \"^(nl|de)-[0-9]+$\"\n"));
    PASS();
}

/* catches: an order or exclude entry over 191 bytes or not a string accepted */
TEST a_long_order_or_exclude_key_is_refused(void) {
    char extra[512], key[200];
    memset(key, 'k', 192);
    key[192] = 0;
    snprintf(extra, sizeof extra, "    order: [\"ok\", \"%s\"]\n", key);
    ASSERT(with_extra(extra, "tunnels[0].order[1]", "191"));
    snprintf(extra, sizeof extra, "    exclude: [\"%s\"]\n", key);
    ASSERT(with_extra(extra, "tunnels[0].exclude[0]", "191"));
    ASSERT(with_extra("    order: \"a\"\n", "tunnels[0].order", "list"));
    key[191] = 0;
    snprintf(extra, sizeof extra, "    order: [\"%s\"]\n", key);
    ASSERT(loads_extra(extra));
    PASS();
}

/* catches: a filter edit restarting tunvless although the links it is sent stay the same */
TEST same_run_ignores_filter_order_and_exclude(void) {
    static const char base[] = "tunnels:\n  - id: x1\n    device: tunvless0\n    active: 1\n    enable: true\n"
                               "    sources:\n      - id: 0000000a\n        link: \"vless://u@h:443#a\"\n";
    ASSERT_EQ(3, same_after_in(base, "active: 1",
                               "active: 1\n    filter: x\n    order: [\"0000000a:a\"]\n    exclude: [\"0000000a:b\"]"));
    PASS();
}

/* catches: keys of a deleted source kept in order or exclude, or the key of a node gone from a source that is still there dropped */
TEST order_and_exclude_lose_only_keys_of_deleted_sources(void) {
    static const char doc[] = "tunnels:\n  - id: a1\n    device: tunvless0\n"
                              "    order: [\"bbbbbbbb:X\", \"aaaaaaaa:Gone\", \"loose\"]\n"
                              "    exclude: [\"aaaaaaaa:Z\", \"bbbbbbbb:Y\"]\n"
                              "    sources:\n      - id: aaaaaaaa\n        link: \"vless://u@h:443#A\"\n";
    firc_tunnels_t t = {0}; firc_tun_err_t e = {0};
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_buffer(&t, doc, sizeof doc - 1, &e));
    ASSERT_EQ(1u, t.t[0].n_order);
    ASSERT_STR_EQ("aaaaaaaa:Gone", t.t[0].order[0]);
    ASSERT_EQ(1u, t.t[0].n_exclude);
    ASSERT_STR_EQ("aaaaaaaa:Z", t.t[0].exclude[0]);
    firc_tunnels_free(&t);
    PASS();
}

static int save_and_reload(const char *doc, firc_tunnels_t *b, char *file, size_t cap)
{
    firc_tunnels_t a = {0};
    firc_tun_err_t e = {0};
    char path[] = "/tmp/tconfig-XXXXXX";
    int fd = tmpdirs_mkstemp(path);
    close(fd);
    int ok = firc_tunnels_load_buffer(&a, doc, strlen(doc), &e) == FIRC_OK && firc_tunnels_save_file(&a, path) == FIRC_OK &&
             firc_tunnels_load_file(b, path, &e) == FIRC_OK;
    FILE *f = fopen(path, "r");
    size_t n = f != NULL ? fread(file, 1, cap - 1, f) : 0;
    file[n] = '\0';
    if (f != NULL) {
        fclose(f);
    }
    firc_tunnels_free(&a);
    return ok;
}

/* catches: a description dropped, cut or altered by YAML quoting on save and load */
TEST a_description_survives_save_and_load(void) {
    static const char doc[] =
        "tunnels:\n  - id: a1\n    device: tunvless0\n    description: \"\xd0\x9f\xd0\xa0\xd0\x90\xd0\x92-1: \\\"x\\\" #y\"\n"
        "    sources:\n" LINK;
    firc_tunnels_t b = {0};
    char file[4096];
    ASSERT(save_and_reload(doc, &b, file, sizeof file));
    ASSERT_STR_EQ("\xd0\x9f\xd0\xa0\xd0\x90\xd0\x92-1: \"x\" #y", b.t[0].description);
    firc_tunnels_free(&b);
    PASS();
}

/* catches: an absent description loaded as something, or written back as an empty key */
TEST no_description_is_empty_and_not_written(void) {
    firc_tunnels_t b = {0};
    char file[4096];
    ASSERT(save_and_reload(ONE, &b, file, sizeof file));
    ASSERT_STR_EQ("", b.t[0].description);
    ASSERT(strstr(file, "description") == NULL);
    firc_tunnels_free(&b);
    PASS();
}

#define SUB_WITH(h)                                                                                 \
    "tunnels:\n  - id: a1\n    device: tunvless0\n    sources:\n"                                   \
    "      - subscription: { name: P, url: \"http://s.example/x\", headers: " h " }\n"
#define HDR_WHERE "tunnels[0].sources[0].subscription.headers"

/* Catches: headers dropped, reordered or changed by a load and a save, or written as plain keys a YAML indicator breaks. */
TEST subscription_headers_survive_save_and_load(void) {
    firc_tunnels_t b = {0};
    char file[4096];
    ASSERT(save_and_reload(SUB_WITH("{ X-HWID: \"\", user-agent: \"sing-box/1.12.0\", \"%x\": \"a: b\" }"), &b, file,
                           sizeof file));
    const firc_tun_sub_t *s = &b.t[0].src[0].sub;
    ASSERT_EQ_FMT((size_t)3, s->n_headers, "%zu");
    ASSERT_STR_EQ("X-HWID", s->headers[0].name);
    ASSERT_STR_EQ("", s->headers[0].value);
    ASSERT_STR_EQ("user-agent", s->headers[1].name);
    ASSERT_STR_EQ("sing-box/1.12.0", s->headers[1].value);
    ASSERT_STR_EQ("%x", s->headers[2].name);
    ASSERT_STR_EQ("a: b", s->headers[2].value);
    ASSERT(strstr(file, "      headers:\n        \"X-HWID\": \"\"\n") != NULL);
    firc_tunnels_free(&b);
    PASS();
}

/* Catches: a file without headers refused, given some, or written back with an empty headers block. */
TEST a_subscription_without_headers_loads_and_writes_none(void) {
    firc_tunnels_t b = {0};
    char file[4096];
    ASSERT(save_and_reload(SAME_SUB, &b, file, sizeof file));
    ASSERT_EQ_FMT((size_t)0, b.t[0].src[0].sub.n_headers, "%zu");
    ASSERT_EQ(NULL, b.t[0].src[0].sub.headers);
    ASSERT_EQ(NULL, strstr(file, "headers"));
    firc_tunnels_free(&b);
    PASS();
}

/* Catches: a header the checker refuses loaded from the file, a repeat in another case taken, more than 16 taken, or the value echoed in the error. */
TEST a_bad_subscription_header_is_refused_without_its_value(void) {
    ASSERT(refused(SUB_WITH("{ \"X Bad\": \"1\" }"), HDR_WHERE, "a header name is 1..64"));
    ASSERT(refused(SUB_WITH("{ Host: evil.example }"), HDR_WHERE, "Host: set by the fetch itself, not by hand"));
    ASSERT(refused(SUB_WITH("{ x-hwid: \"\", X-HWID: \"1\" }"), HDR_WHERE, "X-HWID: given twice"));
    ASSERT(refused(SUB_WITH("[ X-HWID ]"), HDR_WHERE, "must be a mapping of header names to values"));
    ASSERT(refused(SUB_WITH("{ X-Token: \"tok\\ts3cr3t\" }"), HDR_WHERE,
                   "X-Token: a header value is up to 512 bytes without control characters"));
    char doc[2048];
    snprintf(doc, sizeof doc, "%s", SUB_WITH("{ X-Token: \"tok\\ts3cr3t\" }"));
    firc_tunnels_t t = {0};
    firc_tun_err_t e = {0};
    ASSERT_EQ(FIRC_ERR_INVAL, firc_tunnels_load_buffer(&t, doc, strlen(doc), &e));
    ASSERT_EQ(NULL, strstr(e.why, "s3cr3t"));
    ASSERT_EQ(NULL, strstr(e.where, "s3cr3t"));
    firc_tunnels_free(&t);
    char many[1024] = "{ ";
    for (int i = 0; i < 17; i++) {
        char one[24];
        snprintf(one, sizeof one, "%sX-%d: v", i > 0 ? ", " : "", i);
        strcat(many, one);
    }
    strcat(many, " }");
    char doc17[2048];
    snprintf(doc17, sizeof doc17, SUB_WITH("%s"), many);
    ASSERT(refused(doc17, HDR_WHERE, "at most 16 headers"));
    char *cut = strstr(many, ", X-16: v");
    ASSERT(cut != NULL);
    snprintf(cut, sizeof many - (size_t)(cut - many), " }");
    char doc16[2048];
    snprintf(doc16, sizeof doc16, SUB_WITH("%s"), many);
    firc_tunnels_t ok = {0};
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_buffer(&ok, doc16, strlen(doc16), NULL));
    ASSERT_EQ_FMT((size_t)16, ok.t[0].src[0].sub.n_headers, "%zu");
    firc_tunnels_free(&ok);
    PASS();
}

TEST the_headers_signature_tells_sets_apart(void) {
    firc_tunnels_t a = {0}, b = {0}, c = {0};
    const char *da = SUB_WITH("{ X-A: \"1\" }");
    const char *db = SUB_WITH("{ X-A: \"2\" }");
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_buffer(&a, da, strlen(da), NULL));
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_buffer(&b, db, strlen(db), NULL));
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_buffer(&c, da, strlen(da), NULL));
    uint64_t sa = firc_tun_sub_sig(&a.t[0].src[0].sub);
    ASSERT(sa != 0);
    ASSERT(sa != firc_tun_sub_sig(&b.t[0].src[0].sub));
    ASSERT(sa == firc_tun_sub_sig(&c.t[0].src[0].sub));
    firc_tunnels_free(&a);
    firc_tunnels_free(&b);
    firc_tunnels_free(&c);
    firc_tunnels_t d = {0};
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_buffer(&d, SAME_SUB, strlen(SAME_SUB), NULL));
    ASSERT(firc_tun_sub_sig(&d.t[0].src[0].sub) == 0);
    firc_tunnels_free(&d);
    PASS();
}

/* catches: the 63-byte limit counted in characters, off by one, or a description over it accepted */
TEST a_description_over_63_bytes_is_refused(void) {
    char extra[256];
    char cyr[80] = "";
    for (int i = 0; i < 31; i++) {
        strcat(cyr, "\xd0\x9f");
    }
    snprintf(extra, sizeof extra, "    description: \"%s1\"\n", cyr);
    ASSERT(loads_extra(extra));
    snprintf(extra, sizeof extra, "    description: \"%s\xd0\x9f\"\n", cyr);
    ASSERT(with_extra(extra, "tunnels[0].description", "63 bytes"));
    snprintf(extra, sizeof extra, "    description: \"%s12\"\n", cyr);
    ASSERT(with_extra(extra, "tunnels[0].description", "63 bytes"));
    PASS();
}

/* catches: a tab, newline, DEL or C1 control character in a description accepted */
TEST a_description_with_a_control_character_is_refused(void) {
    static const char *const bad[] = {"a\\tb", "a\\nb", "\\x01", "a\\x7f", "a\\u009b"};
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        char extra[128];
        snprintf(extra, sizeof extra, "    description: \"%s\"\n", bad[i]);
        ASSERTm(bad[i], with_extra(extra, "tunnels[0].description", "control"));
    }
    ASSERT(loads_extra("    description: \"a b\"\n"));
    PASS();
}

/* catches: a description edit restarting tunvless or resending its nodes */
TEST same_run_ignores_the_description(void) {
    ASSERT_EQ(3, same_after("active: 1", "active: 1\n    description: x"));
    PASS();
}

static void n_tunnels(char *doc, size_t cap, int n)
{
    snprintf(doc, cap, "tunnels:\n");
    for (int i = 0; i < n; i++) {
        char id[8], dev[16];
        snprintf(id, sizeof id, "t%d", i);
        snprintf(dev, sizeof dev, "tunvless%d", i);
        tun_text(doc + strlen(doc), cap - strlen(doc), id, dev, "auto", "1", "site", LINK);
    }
}

/* catches: the tunnel cap left below sixteen */
TEST sixteen_tunnels_load(void) {
    char doc[32768];
    n_tunnels(doc, sizeof doc, 16);
    firc_tunnels_t t = {0};
    firc_tun_err_t e = {0};
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_buffer(&t, doc, strlen(doc), &e));
    ASSERT_EQ(16, (int)t.n);
    firc_tunnels_free(&t);
    PASS();
}

/* catches: a seventeenth tunnel accepted past the cap */
TEST seventeen_tunnels_are_refused(void) {
    char doc[32768];
    n_tunnels(doc, sizeof doc, 17);
    ASSERT(refused(doc, "tunnels[16]", "at most 16 tunnels"));
    PASS();
}

/* catches: a change that needs a restart being skipped (active), or read as a node change */
TEST same_run_is_false_when_only_active_differs(void) {
    ASSERT_EQ(2, same_after("active: 1", "active: 2"));
    PASS();
}

/* catches: a change that needs a restart being skipped (enable), or read as a node change */
TEST same_run_is_false_when_only_enable_differs(void) {
    ASSERT_EQ(2, same_after("enable: true", "enable: false"));
    PASS();
}

/* catches: a changed link read as a restart, or not seen as a node change */
TEST same_run_is_false_when_a_link_differs(void) {
    ASSERT_EQ(1, same_after("#a\"", "#b\""));
    PASS();
}

/* catches: a subscription's name or interval read as a change of what tunvless runs with */
TEST a_subscription_name_or_interval_changes_nothing_sent(void) {
    ASSERT_EQ(3, same_after_in(SAME_SUB, "name: P", "name: Q"));
    ASSERT_EQ(3, same_after_in(SAME_SUB, "interval: 1h", "interval: 2h"));
    ASSERT_EQ(1, same_after_in(SAME_SUB, "s.example/x", "s.example/y"));
    PASS();
}

/* catches: an argv-affecting field left out of the restart check */
TEST every_argv_field_is_a_restart(void) {
    ASSERT_EQ(2, same_after("active: 1", "active: 1\n    by: site"));
    ASSERT_EQ(2, same_after("active: 1", "active: 1\n    interval: 61s"));
    ASSERT_EQ(2, same_after("active: 1", "active: 1\n    silence: 21s"));
    ASSERT_EQ(2, same_after("active: 1", "active: 1\n    advanced: { timeout: 9s }"));
    ASSERT_EQ(2, same_after("active: 1", "active: 1\n    advanced: { insecure: true }"));
    ASSERT_EQ(2, same_after("active: 1", "active: 1\n    advanced: { ca: /x.pem }"));
    ASSERT_EQ(2, same_after("active: 1", "active: 1\n    uplink: iface:ppp0"));
    ASSERT_EQ(2, same_after("tunvless0", "tunvless1"));
    PASS();
}

/* catches: every apply restarting a tunnel that did not change */
TEST same_run_is_true_for_two_loads_of_one_document(void) {
    ASSERT_EQ(3, same_after("active: 1", "active: 1"));
    PASS();
}

/* catches: a default that differs from tunvless's own (spec: by connection) */
TEST a_minimal_tunnel_gets_every_default(void) {
    static const char doc[] = "tunnels:\n  - id: a1\n    device: tunvless3\n    sources:\n" LINK;
    firc_tunnels_t t = {0}; firc_tun_err_t e = {0};
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_buffer(&t, doc, sizeof doc - 1, &e));
    ASSERT(t.t[0].enable);
    ASSERT_EQ(FIRC_UPLINK_AUTO, t.t[0].uplink);
    ASSERT_EQ(1, t.t[0].active);
    ASSERT_STR_EQ("connection", t.t[0].by);
    ASSERT_EQ(60, t.t[0].interval_s);
    ASSERT_EQ(20, t.t[0].silence_s);
    ASSERT_EQ(8, t.t[0].timeout_s);
    ASSERT(!t.t[0].insecure);
    ASSERT_STR_EQ("", t.t[0].ca);
    firc_tunnels_free(&t);
    PASS();
}

/* catches: a timeout outside 1..600 s saved and tunvless then exiting 2 */
TEST timeout_outside_tunvless_bounds_is_refused(void) {
    ASSERT(with_extra("    advanced: { timeout: 0s }\n", "tunnels[0].advanced.timeout", "1s..600s"));
    ASSERT(with_extra("    advanced: { timeout: 601s }\n", "tunnels[0].advanced.timeout", "1s..600s"));
    ASSERT(loads_extra("    advanced: { timeout: 1s }\n"));
    ASSERT(loads_extra("    advanced: { timeout: 600s }\n"));
    PASS();
}

/* catches: a silence outside 0..3600 s accepted, or silence 0 refused */
TEST silence_outside_tunvless_bounds_is_refused(void) {
    ASSERT(with_extra("    silence: 3601s\n", "tunnels[0].silence", "0s..1h"));
    ASSERT(with_extra("    silence: -1s\n", "tunnels[0].silence", "0s..1h"));
    ASSERT(loads_extra("    silence: 0s\n"));
    ASSERT(loads_extra("    silence: 3600s\n"));
    PASS();
}

/* catches: an interval outside 5..86400 s accepted */
TEST interval_outside_tunvless_bounds_is_refused(void) {
    ASSERT(with_extra("    interval: 4s\n", "tunnels[0].interval", "5s..24h"));
    ASSERT(with_extra("    interval: 86401s\n", "tunnels[0].interval", "5s..24h"));
    ASSERT(loads_extra("    interval: 5s\n"));
    ASSERT(loads_extra("    interval: 24h\n"));
    PASS();
}

/* catches: a fractional duration truncated silently */
TEST a_fractional_duration_is_refused(void) {
    ASSERT(with_extra("    silence: 1500ms\n", "tunnels[0].silence", "whole seconds"));
    PASS();
}

/* catches: a second sources key overwriting the first and leaking its links */
TEST a_key_given_twice_is_refused(void) {
    ASSERT(with_extra("    sources:\n" LINK, "tunnels[0].sources", "twice"));
    ASSERT(with_extra("    advanced: { insecure: true, insecure: false }\n", "tunnels[0].advanced.insecure", "twice"));
    PASS();
}

/* catches: a typo in a key silently ignored */
TEST an_unknown_key_is_refused(void) {
    ASSERT(with_extra("    actve: 2\n", "tunnels[0].actve", "unknown key"));
    PASS();
}

/* catches: a key holding a link echoed into the error text */
TEST an_unknown_key_that_is_a_link_is_not_echoed(void) {
    static const char doc[] =
        "tunnels:\n  - id: a1\n    device: tunvless0\n    sources:\n" LINK
        "    \"vless://11111111-2222-3333-4444-555555555555@h:443\": 1\n";
    firc_tunnels_t t = {0}; firc_tun_err_t e = {0};
    ASSERT(firc_tunnels_load_buffer(&t, doc, sizeof doc - 1, &e) != FIRC_OK);
    ASSERT_STR_EQ("tunnels[0]", e.where);
    ASSERT_STR_EQ("unknown key", e.why);
    ASSERT(strstr(e.where, "1111") == NULL && strstr(e.why, "1111") == NULL);
    PASS();
}

/* catches: two tunnels with the same id accepted */
TEST a_duplicate_id_is_refused(void) {
    char doc[2048] = "tunnels:\n";
    tun_text(doc + strlen(doc), sizeof doc - strlen(doc), "a1", "tunvless0", "auto", "1", "site", LINK);
    tun_text(doc + strlen(doc), sizeof doc - strlen(doc), "a1", "tunvless1", "auto", "1", "site", LINK);
    ASSERT(refused(doc, "tunnels[1].id", "twice"));
    PASS();
}

/* catches: an id with characters outside letters, digits, - and _ */
TEST an_id_with_odd_characters_is_refused(void) {
    ASSERT(refused_one("a b", "tunvless0", "auto", "1", "site", LINK, "tunnels[0].id", "letters"));
    ASSERT(refused_one("a:b", "tunvless0", "auto", "1", "site", LINK, "tunnels[0].id", "letters"));
    PASS();
}

/* catches: enable read as true for a value that is not a bool */
TEST an_enable_that_is_not_a_bool_is_refused(void) {
    ASSERT(with_extra("    enable: yes\n", "tunnels[0].enable", "true or false"));
    PASS();
}

/* catches: routerPolicies accepted on a tunvless device, or refused on an opkgtun one */
TEST router_policies_need_an_opkg_device(void) {
    ASSERT(with_extra("    routerPolicies: true\n", "tunnels[0].routerPolicies", "routerPolicies needs an opkgtun<N> device"));
    ASSERT(loads_extra("    routerPolicies: false\n"));
    static const char opkg[] = "tunnels:\n  - id: a1\n    device: opkgtun3\n    routerPolicies: true\n    sources:\n" LINK;
    firc_tunnels_t t = {0};
    firc_tun_err_t e = {0};
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_buffer(&t, opkg, sizeof opkg - 1, &e));
    ASSERT(t.t[0].router_policies);
    firc_tunnels_free(&t);
    ASSERT(with_extra("    routerPolicies: yes\n", "tunnels[0].routerPolicies", "true or false"));
    PASS();
}

/* catches: the switch on by default, lost on save, or written when off */
TEST router_policies_default_off_and_round_trip(void) {
    static const char off[] = "tunnels:\n  - id: a1\n    device: opkgtun3\n    sources:\n" LINK;
    static const char on[] = "tunnels:\n  - id: a1\n    device: opkgtun3\n    routerPolicies: true\n    sources:\n" LINK;
    firc_tunnels_t b = {0};
    char file[4096];
    ASSERT(save_and_reload(off, &b, file, sizeof file));
    ASSERT_FALSE(b.t[0].router_policies);
    ASSERT(strstr(file, "routerPolicies") == NULL);
    firc_tunnels_free(&b);
    ASSERT(save_and_reload(on, &b, file, sizeof file));
    ASSERT(b.t[0].router_policies);
    ASSERT(strstr(file, "\n  routerPolicies: true\n") != NULL);
    firc_tunnels_free(&b);
    PASS();
}

TEST opkg_health_round_trips_when_inactive(void) {
    static const char doc[] =
        "tunnels:\n  - id: a\n    device: opkgtun3\n    opkgHealth: true\n    opkgHealthDelay: 0s\n    sources:\n" LINK
        "  - id: b\n    device: opkgtun4\n    desync: true\n    routerPolicies: true\n    opkgHealth: true\n    opkgHealthDelay: 1h\n";
    firc_tunnels_t t = {0};
    char file[4096];
    ASSERT(save_and_reload(doc, &t, file, sizeof file));
    ASSERT_EQ(2u, t.n);
    ASSERT(t.t[0].opkg_health && t.t[1].opkg_health);
    ASSERT_EQ(0, t.t[0].opkg_health_delay_s);
    ASSERT_EQ(3600, t.t[1].opkg_health_delay_s);
    ASSERT(strstr(file, "\n  opkgHealth: true\n") != NULL);
    ASSERT(strstr(file, "\n  opkgHealthDelay: 0s\n") != NULL);
    ASSERT(strstr(file, "\n  opkgHealthDelay: 3600s\n") != NULL);
    firc_tunnels_free(&t);
    PASS();
}

TEST opkg_health_needs_a_boolean_and_an_opkg_device(void) {
    ASSERT(refused("tunnels: [{id: a, device: opkgtun3, enable: false, opkgHealth: 'true'}]",
                   "tunnels[0].opkgHealth", "true or false"));
    ASSERT(with_extra("    opkgHealth: null\n", "tunnels[0].opkgHealth", "true or false"));
    ASSERT(with_extra("    opkgHealth: yes\n", "tunnels[0].opkgHealth", "true or false"));
    ASSERT(with_extra("    opkgHealth: false\n", "tunnels[0].opkgHealth", "needs an opkgtun"));
    ASSERT(with_extra("    opkgHealthDelay: 30s\n", "tunnels[0].opkgHealthDelay", "needs an opkgtun"));
    PASS();
}

TEST opkg_health_delay_requires_whole_seconds_in_range(void) {
    static const char *const bad[] = {"-1s", "3601s", "1.5s", "30", "null", "false", "[]"};
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        char doc[256];
        snprintf(doc, sizeof doc, "tunnels: [{id: a, device: opkgtun3, enable: false, opkgHealthDelay: %s}]", bad[i]);
        ASSERTm(bad[i], refused(doc, "tunnels[0].opkgHealthDelay", "whole seconds"));
    }
    PASS();
}

TEST opkg_health_defaults_off_for_existing_files(void) {
    static const char legacy[] = "tunnels:\n  - id: a1\n    device: opkgtun3\n    sources:\n" LINK;
    firc_tunnels_t t = {0};
    char file[4096];
    ASSERT(save_and_reload(legacy, &t, file, sizeof file));
    ASSERT_FALSE(t.t[0].opkg_health);
    ASSERT_EQ(30, t.t[0].opkg_health_delay_s);
    ASSERT_EQ(NULL, strstr(file, "opkgHealth"));
    firc_tunnels_free(&t);
    PASS();
}

/* catches: a flip of the switch read as an argv change, which would restart the child */
TEST router_policies_do_not_change_the_argv(void) {
    static const char base[] = "tunnels:\n  - id: x1\n    device: opkgtun3\n    active: 1\n    sources:\n" LINK;
    ASSERT_EQ(3, same_after_in(base, "active: 1", "active: 1\n    routerPolicies: true"));
    ASSERT_EQ(3, same_after_in(base, "active: 1", "active: 1\n    opkgHealth: true\n    opkgHealthDelay: 2m"));
    PASS();
}

/* catches: a wrong key name, a non-bool coerced, or save leaving kernelTcp out */
TEST kernel_tcp_loads_saves_and_refuses_a_non_bool(void) {
    static const char on[] = "tunnels:\n  - id: a1\n    device: tunvless0\n    sources:\n" LINK
                             "    advanced: { kernelTcp: true }\n";
    firc_tunnels_t b = {0};
    char file[4096];
    ASSERT(save_and_reload(on, &b, file, sizeof file));
    ASSERT(b.t[0].kernel_tcp);
    ASSERT(strstr(file, "\n    kernelTcp: true\n") != NULL);
    firc_tunnels_free(&b);
    ASSERT(save_and_reload(ONE, &b, file, sizeof file));
    ASSERT(!b.t[0].kernel_tcp);
    ASSERT(strstr(file, "\n    kernelTcp: false\n") != NULL);
    firc_tunnels_free(&b);
    ASSERT(with_extra("    advanced: { kernelTcp: yes }\n", "tunnels[0].advanced.kernelTcp", "true or false"));
    ASSERT(with_extra("    advanced: { kernelTcp: 1 }\n", "tunnels[0].advanced.kernelTcp", "true or false"));
    ASSERT(with_extra("    advanced: { kerneltcp: true }\n", "tunnels[0].advanced.kerneltcp", "unknown key"));
    PASS();
}

/* catches: same_argv ignoring kernelTcp, so a toggle neither restarts the child nor gives it a port */
TEST kernel_tcp_is_argv_affecting(void) {
    ASSERT_EQ(2, same_after("active: 1", "active: 1\n    advanced: { kernelTcp: true }"));
    ASSERT_EQ(3, same_after("active: 1", "active: 1\n    advanced: { kernelTcp: false }"));
    PASS();
}

/* catches: failback off by default, a non-bool coerced, or save dropping the key */
TEST failback_defaults_on_loads_saves_and_refuses_a_non_bool(void) {
    static const char off[] = "tunnels:\n  - id: a1\n    device: tunvless0\n    failback: false\n    sources:\n" LINK;
    static const char on[] = "tunnels:\n  - id: a1\n    device: tunvless0\n    failback: true\n    sources:\n" LINK;
    firc_tunnels_t b = {0};
    char file[4096];
    ASSERT(save_and_reload(ONE, &b, file, sizeof file));
    ASSERT(b.t[0].failback);
    ASSERT(strstr(file, "\n  failback: true\n") != NULL);
    firc_tunnels_free(&b);
    ASSERT(save_and_reload(off, &b, file, sizeof file));
    ASSERT(!b.t[0].failback);
    ASSERT(strstr(file, "\n  failback: false\n") != NULL);
    firc_tunnels_free(&b);
    ASSERT(save_and_reload(on, &b, file, sizeof file));
    ASSERT(b.t[0].failback);
    firc_tunnels_free(&b);
    ASSERT(with_extra("    failback: yes\n", "tunnels[0].failback", "true or false"));
    ASSERT(with_extra("    failback: 1\n", "tunnels[0].failback", "true or false"));
    PASS();
}

#define DESYNC_DOC "tunnels:\n  - id: d1\n    device: tunvless0\n    desync: true\n"
#define DESYNC_OFF_DOC "tunnels:\n  - id: d1\n    device: tunvless0\n    enable: false\n    desync: true\n"

static int saved_text(firc_tunnels_t *t, char *file, size_t cap)
{
    char path[] = "/tmp/tconfig-XXXXXX";
    int fd = tmpdirs_mkstemp(path);
    if (fd < 0) {
        return 0;
    }
    int ok = close(fd) == 0 && firc_tunnels_save_file(t, path) == FIRC_OK;
    FILE *f = fopen(path, "r");
    if (ok && f != NULL) {
        size_t n = fread(file, 1, cap - 1, f);
        file[n] = '\0';
    } else {
        ok = 0;
    }
    if (f != NULL) {
        fclose(f);
    }
    return ok;
}

TEST desync_parses_and_emits(void) {
    firc_tunnels_t a = {0}, b = {0};
    firc_tun_err_t e = {0};
    char file[4096] = {0};
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_buffer(&a, DESYNC_DOC, sizeof DESYNC_DOC - 1, &e));
    ASSERT(a.t[0].desync);
    ASSERT_EQ(0u, a.t[0].n_src);
    ASSERT(saved_text(&a, file, sizeof file));
    ASSERT(strstr(file, "\n  desync: true\n") != NULL);
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_buffer(&b, file, strlen(file), &e));
    ASSERT(b.t[0].desync);
    firc_tunnels_free(&a);
    firc_tunnels_free(&b);
    PASS();
}

TEST desync_default_false_emitted(void) {
    firc_tunnels_t a = {0};
    firc_tun_err_t e = {0};
    char file[4096] = {0};
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_buffer(&a, SAME_LINK, strlen(SAME_LINK), &e));
    ASSERT(!a.t[0].desync);
    ASSERT(saved_text(&a, file, sizeof file));
    ASSERT(strstr(file, "\n  desync: false\n") != NULL);
    ASSERT(strstr(file, "desync: true") == NULL);
    firc_tunnels_free(&a);
    PASS();
}

TEST desync_must_be_a_bool(void) {
    ASSERT(refused("tunnels:\n  - id: d1\n    device: tunvless0\n    desync: yes\n", "tunnels[0].desync", "true or false"));
    PASS();
}

TEST desync_rejects_sources(void) {
    ASSERT(refused("tunnels:\n  - id: d1\n    device: tunvless0\n    desync: true\n    sources:\n" LINK,
                   "tunnels[0].sources", "a desync tunnel has no sources"));
    PASS();
}

TEST desync_rejects_inbounds(void) {
    ASSERT(refused("tunnels:\n  - id: d1\n    device: tunvless0\n    desync: true\n    inbounds:\n"
                   "      - { port: 1080, listen: br0, node: \"0000000a:A\" }\n",
                   "tunnels[0].inbounds", "a desync tunnel has no inbounds"));
    PASS();
}

TEST desync_on_opkgtun_with_router_policies_loads(void) {
    static const char doc[] = "tunnels:\n  - id: d1\n    device: opkgtun0\n    desync: true\n    routerPolicies: true\n";
    firc_tunnels_t a = {0};
    firc_tun_err_t e = {0};
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_buffer(&a, doc, sizeof doc - 1, &e));
    ASSERT(a.t[0].desync);
    ASSERT(a.t[0].router_policies);
    ASSERT_STR_EQ("opkgtun0", a.t[0].device);
    firc_tunnels_free(&a);
    PASS();
}

TEST desync_rejects_own_tunnel_uplink(void) {
    ASSERT(refused("tunnels:\n  - id: s1\n    device: tunvless1\n    sources:\n" LINK
                   "  - id: d1\n    device: tunvless0\n    desync: true\n    uplink: tunnel:s1\n",
                   "tunnels[1].uplink", "a desync tunnel cannot use a tunnel as its uplink"));
    PASS();
}

TEST desync_rejects_as_other_uplink(void) {
    ASSERT(refused("tunnels:\n  - id: d1\n    device: tunvless0\n    desync: true\n"
                   "  - id: s1\n    device: tunvless1\n    uplink: tunnel:d1\n    sources:\n" LINK,
                   "tunnels[1].uplink", "a desync tunnel cannot be an uplink"));
    PASS();
}

TEST desync_with_an_interface_uplink_loads_and_round_trips(void) {
    static const char doc[] = "tunnels:\n  - id: d1\n    device: tunvless0\n    desync: true\n    uplink: iface:ppp0\n";
    firc_tunnels_t a = {0}, b = {0};
    firc_tun_err_t e = {0};
    char file[4096] = {0};
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_buffer(&a, doc, sizeof doc - 1, &e));
    ASSERT(a.t[0].desync && a.t[0].enable);
    ASSERT_EQ(FIRC_UPLINK_IFACE, a.t[0].uplink);
    ASSERT_STR_EQ("ppp0", a.t[0].uplink_ref);
    ASSERT(saved_text(&a, file, sizeof file));
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_buffer(&b, file, strlen(file), &e));
    ASSERT(b.t[0].desync && b.t[0].uplink == FIRC_UPLINK_IFACE && strcmp(b.t[0].uplink_ref, "ppp0") == 0);
    ASSERT(firc_tunnel_same_argv(&a.t[0], &b.t[0]));
    firc_tunnels_free(&a);
    firc_tunnels_free(&b);
    PASS();
}

TEST an_interface_uplink_naming_a_desync_device_is_refused(void) {
    ASSERT(refused("tunnels:\n  - id: d1\n    device: tunvless0\n    desync: true\n"
                   "  - id: s1\n    device: tunvless1\n    uplink: iface:tunvless0\n    sources:\n" LINK,
                   "tunnels[1].uplink", "use tunnel:<id> to chain tunnels"));
    PASS();
}

static int read_whole(const char *path, char *out, size_t cap)
{
    FILE *f = fopen(path, "r");
    if (f == NULL) {
        return 0;
    }
    size_t n = fread(out, 1, cap - 1, f);
    out[n] = '\0';
    fclose(f);
    return 1;
}

TEST fixtures_gain_only_desync_false(void) {
    static const char *const names[] = {"tunnels-01-full", "tunnels-02-defaults", "tunnels-03-empty", "tunnels-04-bad-url",
                                        "tunnels-05-cycle", "tunnels-06-headers", "tunnels-07-header-host",
                                        "tunnels-08-inbounds"};
    size_t loaded = 0;
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
        static char in[256], gold[256], golden[16384], emitted[16384];
        snprintf(in, sizeof in, "tests/differential/fixtures/tunnels/%s.yaml", names[i]);
        snprintf(gold, sizeof gold, "tests/differential/golden/tunnels-fixtures/%s.golden.yaml", names[i]);
        ASSERTm(gold, read_whole(gold, golden, sizeof golden));
        firc_tunnels_t t = {0};
        firc_tun_err_t e = {0};
        if (firc_tunnels_load_file(&t, in, &e) != FIRC_OK) {
            ASSERTm(names[i], strstr(golden, "desync") == NULL);
            firc_tunnels_free(&t);
            continue;
        }
        loaded++;
        ASSERTm(names[i], saved_text(&t, emitted, sizeof emitted));
        ASSERT_STR_EQm(names[i], golden, emitted);
        size_t lines = 0;
        for (const char *p = golden; (p = strstr(p, "desync")) != NULL; p++) {
            ASSERTm(names[i], p - golden >= 2 && strncmp(p - 2, "  desync: false\n", 16) == 0);
            lines++;
        }
        ASSERT_EQm(names[i], t.n, lines);
        ASSERTm(names[i], strstr(emitted, "desyncFallback") == NULL);
        firc_tunnels_free(&t);
    }
    ASSERT(loaded >= 5);
    PASS();
}

#define FB_D "tunnels:\n  - id: d\n    device: tunvless0\n    enable: false\n    desync: true\n"
#define FB_V "  - id: v\n    device: tunvless1\n    enable: false\n"
#define FB_W "  - id: w\n    device: tunvless2\n    enable: false\n"

static int fallback_roundtrip(const char *doc, const char *want)
{
    firc_tunnels_t t = {0}, again = {0};
    firc_tun_err_t e = {0};
    static char emitted[4096];
    int ok = firc_tunnels_load_buffer(&t, doc, strlen(doc), &e) == FIRC_OK && strcmp(t.t[0].desync_fallback, want) == 0 &&
             saved_text(&t, emitted, sizeof emitted) && strstr(emitted, "desyncFallback") != NULL &&
             firc_tunnels_load_buffer(&again, emitted, strlen(emitted), &e) == FIRC_OK &&
             strcmp(again.t[0].desync_fallback, want) == 0;
    firc_tunnels_free(&t);
    firc_tunnels_free(&again);
    return ok;
}

TEST desync_fallback_parses_and_emits_both_forms(void) {
    ASSERT(fallback_roundtrip(FB_D "    desyncFallback: v\n" FB_V, "v"));
    ASSERT(fallback_roundtrip(FB_D "    desyncFallback: \"iface:eth3\"\n" FB_V, "iface:eth3"));
    PASS();
}

TEST desync_fallback_absent_emits_nothing(void) {
    firc_tunnels_t t = {0};
    firc_tun_err_t e = {0};
    static char emitted[4096];
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_buffer(&t, FB_D FB_V, sizeof FB_D FB_V - 1, &e));
    ASSERT_STR_EQ("", t.t[0].desync_fallback);
    ASSERT(saved_text(&t, emitted, sizeof emitted));
    ASSERT(strstr(emitted, "desyncFallback") == NULL);
    firc_tunnels_free(&t);
    PASS();
}

TEST desync_fallback_on_an_ordinary_tunnel_is_refused(void) {
    ASSERT(refused("tunnels:\n  - id: v\n    device: tunvless1\n    enable: false\n    desyncFallback: w\n" FB_W,
                   "tunnels[0].desyncFallback", "only a desync tunnel has a fallback"));
    PASS();
}

TEST a_malformed_desync_fallback_is_refused(void) {
    ASSERT(refused(FB_D "    desyncFallback: \"x:y\"\n" FB_V, "tunnels[0].desyncFallback",
                   "a tunnel id, iface:<name> or empty"));
    ASSERT(refused(FB_D "    desyncFallback: \"iface:\"\n" FB_V, "tunnels[0].desyncFallback",
                   "a tunnel id, iface:<name> or empty"));
    PASS();
}

TEST a_desync_fallback_must_be_an_ordinary_tunnel(void) {
    ASSERT(refused(FB_D "    desyncFallback: d\n" FB_V, "tunnels[0].desyncFallback",
                   "a desync fallback must be an ordinary tunnel"));
    ASSERT(refused(FB_D "    desyncFallback: e\n  - id: e\n    device: tunvless1\n    enable: false\n    desync: true\n",
                   "tunnels[0].desyncFallback", "a desync fallback must be an ordinary tunnel"));
    PASS();
}

TEST a_desync_fallback_naming_no_tunnel_is_refused(void) {
    ASSERT(refused(FB_D "    desyncFallback: zz\n" FB_V, "tunnels[0].desyncFallback",
                   "tunnel zz is the fallback of desync tunnel d"));
    PASS();
}

TEST a_desync_fallback_on_a_tunnel_device_is_refused(void) {
    ASSERT(refused(FB_D "    desyncFallback: \"iface:tunvless1\"\n" FB_V, "tunnels[0].desyncFallback",
                   "use the tunnel id, not its device"));
    PASS();
}

TEST a_desync_fallback_cannot_be_the_tunnels_own_uplink(void) {
    ASSERT(refused(FB_D "    uplink: \"iface:eth3\"\n    desyncFallback: \"iface:eth3\"\n" FB_V,
                   "tunnels[0].desyncFallback", "the fallback cannot be the tunnel's own uplink"));
    PASS();
}

TEST a_desync_fallback_iface_is_not_confused_with_a_non_iface_uplink(void) {
    ASSERT(fallback_roundtrip(FB_D "    uplink: auto\n    desyncFallback: \"iface:eth3\"\n" FB_V, "iface:eth3"));
    PASS();
}

#define VIA_SUB(fv) "      - subscription: { name: P, url: \"http://s.example/x\", fetchVia: " fv " }\n"
#define VIA_A "tunnels:\n  - id: a1\n    device: tunvless0\n    sources:\n"
#define VIA_B "  - id: b2\n    device: tunvless1\n    sources:\n" LINK
#define VIA_D "  - id: d\n    device: tunvless2\n    enable: false\n    desync: true\n"
#define VIA_WHERE "tunnels[0].sources[0].subscription.fetchVia"

static int via_roundtrip(const char *doc, size_t ti, size_t si, const char *want)
{
    firc_tunnels_t t = {0}, again = {0};
    firc_tun_err_t e = {0};
    static char emitted[4096];
    int ok = firc_tunnels_load_buffer(&t, doc, strlen(doc), &e) == FIRC_OK &&
             strcmp(t.t[ti].src[si].sub.fetch_via, want) == 0 && saved_text(&t, emitted, sizeof emitted) &&
             strstr(emitted, "fetchVia") != NULL && firc_tunnels_load_buffer(&again, emitted, strlen(emitted), &e) == FIRC_OK &&
             strcmp(again.t[ti].src[si].sub.fetch_via, want) == 0;
    if (!ok) {
        fprintf(stderr, "where=\"%s\" why=\"%s\"\n", e.where, e.why);
    }
    firc_tunnels_free(&t);
    firc_tunnels_free(&again);
    return ok;
}

static int via_loads(const char *doc)
{
    firc_tunnels_t t = {0};
    firc_tun_err_t e = {0};
    int ok = firc_tunnels_load_buffer(&t, doc, strlen(doc), &e) == FIRC_OK;
    if (!ok) {
        fprintf(stderr, "where=\"%s\" why=\"%s\"\n", e.where, e.why);
    }
    firc_tunnels_free(&t);
    return ok;
}

TEST fetch_via_parses_and_emits_both_forms(void) {
    ASSERT(via_roundtrip(VIA_A VIA_SUB("b2") VIA_B, 0, 0, "b2"));
    ASSERT(via_roundtrip(VIA_A VIA_SUB("\"iface:eth3\"") VIA_B, 0, 0, "iface:eth3"));
    ASSERT(via_roundtrip(VIA_A LINK VIA_SUB("b2") VIA_B, 0, 1, "b2"));
    PASS();
}

TEST the_longest_iface_fetch_via_round_trips(void) {
    ASSERT(via_roundtrip(VIA_A VIA_SUB("\"iface:abcdefghijklmno\"") VIA_B, 0, 0, "iface:abcdefghijklmno"));
    ASSERT(refused(VIA_A VIA_SUB("\"iface:abcdefghijklmnop\"") VIA_B, VIA_WHERE, "wan, a tunnel id, iface:<name> or empty"));
    ASSERT(refused(VIA_A VIA_SUB("abcdefghijklmnop") VIA_B, VIA_WHERE, "wan, a tunnel id, iface:<name> or empty"));
    PASS();
}

TEST fetch_via_after_headers_round_trips_apart_from_them(void) {
    firc_tunnels_t t = {0}, again = {0};
    firc_tun_err_t e = {0};
    static char emitted[4096];
    const char *doc = VIA_A "      - subscription: { name: P, url: \"http://s.example/x\", headers: { X-A: \"1\" }, "
                            "fetchVia: b2 }\n" VIA_B;
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_buffer(&t, doc, strlen(doc), &e));
    ASSERT(saved_text(&t, emitted, sizeof emitted));
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_buffer(&again, emitted, strlen(emitted), &e));
    ASSERT_STR_EQ("b2", again.t[0].src[0].sub.fetch_via);
    ASSERT_EQ_FMT((size_t)1, again.t[0].src[0].sub.n_headers, "%zu");
    firc_tunnels_free(&t);
    firc_tunnels_free(&again);
    PASS();
}

TEST fetch_via_absent_emits_nothing(void) {
    firc_tunnels_t t = {0};
    firc_tun_err_t e = {0};
    static char emitted[4096];
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_buffer(&t, SAME_SUB, strlen(SAME_SUB), &e));
    ASSERT_STR_EQ("", t.t[0].src[0].sub.fetch_via);
    ASSERT(saved_text(&t, emitted, sizeof emitted));
    ASSERT(strstr(emitted, "fetchVia") == NULL);
    firc_tunnels_free(&t);
    PASS();
}

TEST fetch_via_empty_loads_as_the_uplink(void) {
    firc_tunnels_t t = {0};
    firc_tun_err_t e = {0};
    static char emitted[4096];
    const char *doc = VIA_A VIA_SUB("\"\"") VIA_B;
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_buffer(&t, doc, strlen(doc), &e));
    ASSERT_STR_EQ("", t.t[0].src[0].sub.fetch_via);
    ASSERT(saved_text(&t, emitted, sizeof emitted));
    ASSERT(strstr(emitted, "fetchVia") == NULL);
    firc_tunnels_free(&t);
    PASS();
}

TEST router_fetch_round_trips_without_a_tunnel_named_wan(void) {
    ASSERT(via_roundtrip(VIA_A VIA_SUB("wan"), 0, 0, "wan"));
    ASSERT(refused(VIA_A VIA_SUB("WAN"), VIA_WHERE, "subscription P of tunnel a1 fetches through tunnel WAN"));
    ASSERT(refused(VIA_A VIA_SUB("group"), VIA_WHERE, "subscription P of tunnel a1 fetches through tunnel group"));
    PASS();
}

TEST a_malformed_fetch_via_is_refused(void) {
    ASSERT(refused(VIA_A VIA_SUB("\"x:y\"") VIA_B, VIA_WHERE, "wan, a tunnel id, iface:<name> or empty"));
    ASSERT(refused(VIA_A VIA_SUB("\"iface:\"") VIA_B, VIA_WHERE, "wan, a tunnel id, iface:<name> or empty"));
    ASSERT(refused(VIA_A VIA_SUB("[b2]") VIA_B, VIA_WHERE, "wan, a tunnel id, iface:<name> or empty"));
    ASSERT(refused(VIA_A LINK VIA_SUB("\"x:y\"") VIA_B, "tunnels[0].sources[1].subscription.fetchVia",
                   "wan, a tunnel id, iface:<name> or empty"));
    PASS();
}

TEST a_fetch_via_on_a_tunnel_device_is_refused(void) {
    ASSERT(refused(VIA_A VIA_SUB("\"iface:tunvless1\"") VIA_B, VIA_WHERE, "use the tunnel id, not its device"));
    ASSERT(refused(VIA_A VIA_SUB("\"iface:tunvless0\"") VIA_B, VIA_WHERE, "use the tunnel id, not its device"));
    PASS();
}

TEST a_fetch_via_naming_no_tunnel_is_refused(void) {
    ASSERT(refused(VIA_A VIA_SUB("zz") VIA_B, VIA_WHERE, "subscription P of tunnel a1 fetches through tunnel zz"));
    ASSERT(refused("tunnels:\n" VIA_B "      - subscription: { name: Q, url: \"http://s.example/y\", fetchVia: zz }\n",
                   "tunnels[0].sources[1].subscription.fetchVia",
                   "subscription Q of tunnel b2 fetches through tunnel zz"));
    PASS();
}

TEST a_tunnel_may_fetch_through_itself(void) {
    ASSERT(via_roundtrip(VIA_A VIA_SUB("a1") VIA_B, 0, 0, "a1"));
    PASS();
}

TEST fetch_via_loops_load(void) {
    ASSERT(via_loads(VIA_A VIA_SUB("b2") VIA_B
                     "      - subscription: { name: Q, url: \"http://s.example/y\", fetchVia: a1 }\n"));
    ASSERT(via_loads("tunnels:\n  - id: a1\n    device: tunvless0\n    uplink: tunnel:b2\n    sources:\n" LINK VIA_B
                     "      - subscription: { name: Q, url: \"http://s.example/y\", fetchVia: a1 }\n"));
    PASS();
}

TEST a_fetch_via_to_a_desync_or_disabled_tunnel_loads(void) {
    ASSERT(via_roundtrip(VIA_A VIA_SUB("d") VIA_B VIA_D, 0, 0, "d"));
    ASSERT(via_roundtrip(VIA_A VIA_SUB("b2") "  - id: b2\n    device: tunvless1\n    enable: false\n    sources:\n" LINK, 0,
                         0, "b2"));
    PASS();
}

static uint64_t sig_of(const char *doc)
{
    firc_tunnels_t t = {0};
    uint64_t v = 1;
    if (firc_tunnels_load_buffer(&t, doc, strlen(doc), NULL) == FIRC_OK) {
        v = firc_tun_sub_sig(&t.t[0].src[0].sub);
    }
    firc_tunnels_free(&t);
    return v;
}

TEST the_sub_sig_of_a_plain_sub_stays_zero(void) {
    ASSERT_EQ_FMT((uint64_t)0, sig_of(SAME_SUB), "%" PRIx64);
    ASSERT_EQ_FMT((uint64_t)0, sig_of(VIA_A VIA_SUB("\"\"") VIA_B), "%" PRIx64);
    PASS();
}

TEST the_sub_sig_of_headers_only_is_unchanged(void) {
    ASSERT_EQ_FMT((uint64_t)0x73241dba72d8f33aull, sig_of(SUB_WITH("{ X-A: \"1\" }")), "%" PRIx64);
    PASS();
}

TEST the_sub_sig_tells_a_fetch_via_apart(void) {
    ASSERT_EQ_FMT((uint64_t)0xba3bb12ad365108eull,
                  sig_of("tunnels:\n  - id: a1\n    device: tunvless0\n    sources:\n"
                         "      - subscription: { name: P, url: \"http://s.example/x\", fetchVia: v }\n"
                         "  - id: v\n    device: tunvless1\n    sources:\n" LINK),
                  "%" PRIx64);
    ASSERT_EQ_FMT((uint64_t)0xfe8eeb74eb6ad89full,
                  sig_of("tunnels:\n  - id: a1\n    device: tunvless0\n    sources:\n"
                         "      - subscription: { name: P, url: \"http://s.example/x\", headers: { X-A: \"1\" }, fetchVia: v }\n"
                         "  - id: v\n    device: tunvless1\n    sources:\n" LINK),
                  "%" PRIx64);
    ASSERT_EQ_FMT((uint64_t)0xec2daaac57d420f3ull, sig_of(VIA_A VIA_SUB("\"iface:eth3\"") VIA_B), "%" PRIx64);
    PASS();
}

TEST a_fetch_via_change_keeps_the_process(void) {
    ASSERT_EQ(3, same_after_in(VIA_A VIA_SUB("b2") VIA_B, "fetchVia: b2", "fetchVia: a1"));
    ASSERT_EQ(3, same_after_in(VIA_A VIA_SUB("b2") VIA_B, ", fetchVia: b2", ""));
    PASS();
}

TEST desync_fallback_target_change_keeps_argv(void) {
    ASSERT_EQ(3, same_after_in(FB_D "    desyncFallback: v\n" FB_V FB_W, "desyncFallback: v", "desyncFallback: w"));
    PASS();
}

TEST desync_flip_changes_argv(void) {
    ASSERT_EQ(3, same_after_in(DESYNC_OFF_DOC, "desync: true", "desync: true"));
    ASSERT_EQ(2, same_after_in(DESYNC_OFF_DOC, "desync: true", "desync: false"));
    PASS();
}

#define DESYNC_ON_DOC "tunnels:\n  - id: d1\n    device: tunvless0\n    desync: true\n"

TEST a_desync_tunnel_ignores_node_settings(void) {
    static const char *const extra[] = {
        "desync: true\n    active: 3",
        "desync: true\n    by: site",
        "desync: true\n    interval: 90s",
        "desync: true\n    silence: 40s",
        "desync: true\n    failback: true",
        "desync: true\n    filter: \"x\"",
        "desync: true\n    advanced: { timeout: 9s }",
        "desync: true\n    advanced: { insecure: true }",
        "desync: true\n    advanced: { ca: \"/tmp/ca.pem\" }",
        "desync: true\n    advanced: { fingerprint: firefox }",
    };
    for (size_t i = 0; i < sizeof extra / sizeof extra[0]; i++) {
        ASSERT_EQ_FMTm(extra[i], 3, same_after_in(DESYNC_ON_DOC, "desync: true", extra[i]), "%d");
    }
    ASSERT_EQ(2, same_after_in(DESYNC_ON_DOC, "desync: true", "desync: true\n    uplink: iface:ppp0"));
    ASSERT_EQ(2, same_after_in(DESYNC_ON_DOC, "desync: true", "desync: true\n    advanced: { kernelTcp: true }"));
    PASS();
}

/* catches: same_argv ignoring failback, so a toggle does not restart the child */
TEST failback_is_argv_affecting(void) {
    ASSERT_EQ(2, same_after("active: 1", "active: 1\n    failback: false"));
    ASSERT_EQ(3, same_after("active: 1", "active: 1\n    failback: true"));
    PASS();
}

/* catches: a fingerprint read into the wrong member, dropped by save, or a non-empty default */
TEST fingerprint_loads_saves_and_defaults_empty(void) {
    static const char ff[] = "tunnels:\n  - id: a1\n    device: tunvless0\n    sources:\n" LINK
                             "    advanced: { fingerprint: firefox }\n";
    firc_tunnels_t b = {0};
    char file[4096];
    ASSERT(save_and_reload(ff, &b, file, sizeof file));
    ASSERT_STR_EQ("firefox", b.t[0].fingerprint);
    ASSERT(strstr(file, "\n    ca: \"\"\n    fingerprint: \"firefox\"\n    kernelTcp: false\n") != NULL);
    firc_tunnels_free(&b);
    ASSERT(save_and_reload(ONE, &b, file, sizeof file));
    ASSERT_STR_EQ("", b.t[0].fingerprint);
    ASSERT(strstr(file, "\n    fingerprint: \"\"\n") != NULL);
    firc_tunnels_free(&b);
    ASSERT(loads_extra("    advanced: { fingerprint: chrome }\n"));
    ASSERT(loads_extra("    advanced: { fingerprint: \"\" }\n"));
    PASS();
}

/* catches: any string passed to tunvless as a fingerprint, which then exits 2 */
TEST fingerprint_safari_is_refused(void) {
    static const char why[] = "chrome or firefox, or empty for the link's";
    ASSERT(with_extra("    advanced: { fingerprint: safari }\n", "tunnels[0].advanced.fingerprint", why));
    ASSERT(with_extra("    advanced: { fingerprint: Firefox }\n", "tunnels[0].advanced.fingerprint", why));
    ASSERT(with_extra("    advanced: { fingerprint: firefox1 }\n", "tunnels[0].advanced.fingerprint", why));
    ASSERT(with_extra("    advanced: { fingerprint: [firefox] }\n", "tunnels[0].advanced.fingerprint", why));
    PASS();
}

/* catches: same_argv ignoring the fingerprint, so a change never reaches the running child */
TEST a_fingerprint_change_restarts(void) {
    ASSERT_EQ(2, same_after("active: 1", "active: 1\n    advanced: { fingerprint: firefox }"));
    ASSERT_EQ(3, same_after("active: 1", "active: 1\n    advanced: { fingerprint: \"\" }"));
    PASS();
}

#define INB_HEAD "tunnels:\n  - id: a1\n    device: tunvless0\n    sources:\n" LINK "    inbounds:\n"
#define INB_P0 "tunnels[0].inbounds[0].port"

static int inb_refused(const char *items, const char *where, const char *why)
{
    char doc[4096];
    snprintf(doc, sizeof doc, INB_HEAD "%s", items);
    return refused(doc, where, why);
}

/* catches: an inbound field read into the wrong member, dropped by save, or emitted in another order */
TEST inbounds_load_and_save_back(void) {
    static const char doc[] = INB_HEAD
        "      - { port: 1081, listen: br0, node: \"0000000c:NL 1\", user: alice, password: \"s3cr:et\" }\n"
        "      - { port: 1082, listen: br1, node: \"0000000c:DE\" }\n";
    firc_tunnels_t b = {0};
    char file[4096];
    ASSERT(save_and_reload(doc, &b, file, sizeof file));
    ASSERT_EQ_FMT((size_t)2, b.t[0].n_inb, "%zu");
    ASSERT_EQ(1081, b.t[0].inb[0].port);
    ASSERT_STR_EQ("br0", b.t[0].inb[0].listen);
    ASSERT_STR_EQ("0000000c:NL 1", b.t[0].inb[0].node);
    ASSERT_STR_EQ("alice", b.t[0].inb[0].user);
    ASSERT_STR_EQ("s3cr:et", b.t[0].inb[0].password);
    ASSERT_EQ(1082, b.t[0].inb[1].port);
    ASSERT_STR_EQ("br1", b.t[0].inb[1].listen);
    ASSERT_STR_EQ("0000000c:DE", b.t[0].inb[1].node);
    ASSERT_STR_EQ("", b.t[0].inb[1].user);
    ASSERT_STR_EQ("", b.t[0].inb[1].password);
    const char *adv = strstr(file, "  advanced:");
    const char *inb = strstr(file, "  inbounds:");
    ASSERT(adv != NULL && inb != NULL && adv < inb);
    ASSERT(strstr(file, "  inbounds:\n  - port: 1081\n") != NULL);
    ASSERT(strstr(file, "    listen: \"br0\"\n    node: \"0000000c:NL 1\"\n    user: \"alice\"\n    password: \"s3cr:et\"\n  - port: 1082\n    listen: \"br1\"\n    node: \"0000000c:DE\"\n") != NULL);
    firc_tunnels_free(&b);
    PASS();
}

/* catches: a tunnel without inbounds written back with an empty inbounds key */
TEST no_inbounds_are_not_written(void) {
    firc_tunnels_t b = {0};
    char file[4096];
    ASSERT(save_and_reload(ONE, &b, file, sizeof file));
    ASSERT_EQ_FMT((size_t)0, b.t[0].n_inb, "%zu");
    ASSERT(strstr(file, "inbounds") == NULL);
    firc_tunnels_free(&b);
    PASS();
}

/* catches: a port bound check off by one, or a zero or non-number port accepted */
TEST inbound_port_out_of_range(void) {
    ASSERT(inb_refused("      - { port: 0, listen: br0, node: n }\n", INB_P0, "1..65535"));
    ASSERT(inb_refused("      - { port: 65536, listen: br0, node: n }\n", INB_P0, "1..65535"));
    ASSERT(inb_refused("      - { port: -1, listen: br0, node: n }\n", INB_P0, "1..65535"));
    ASSERT(inb_refused("      - { port: x, listen: br0, node: n }\n", INB_P0, "1..65535"));
    ASSERT(inb_refused("      - { listen: br0, node: n }\n", INB_P0, "1..65535"));
    firc_tunnels_t t = {0};
    static const char ok[] = INB_HEAD "      - { port: 65535, listen: br0, node: n }\n      - { port: 1, listen: br0, node: n }\n";
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_buffer(&t, ok, strlen(ok), NULL));
    firc_tunnels_free(&t);
    PASS();
}

/* catches: listen taking 0.0.0.0, an IP literal or a missing key, which would bind off the LAN */
TEST inbound_listen_any_refused(void) {
    const char *w = "tunnels[0].inbounds[0].listen";
    ASSERT(inb_refused("      - { port: 1081, listen: 0.0.0.0, node: n }\n", w, "an interface name"));
    ASSERT(inb_refused("      - { port: 1081, listen: 192.168.1.1, node: n }\n", w, "an interface name"));
    ASSERT(inb_refused("      - { port: 1081, listen: \"::1\", node: n }\n", w, "an interface name"));
    ASSERT(inb_refused("      - { port: 1081, listen: \"a b\", node: n }\n", w, "an interface name"));
    ASSERT(inb_refused("      - { port: 1081, node: n }\n", w, "an interface name"));
    PASS();
}

/* catches: a user without a password (or the reverse) accepted */
TEST inbound_user_without_password(void) {
    const char *w = "tunnels[0].inbounds[0].user";
    ASSERT(inb_refused("      - { port: 1081, listen: br0, node: n, user: a }\n", w, "both or neither"));
    ASSERT(inb_refused("      - { port: 1081, listen: br0, node: n, password: a }\n", w, "both or neither"));
    ASSERT(inb_refused("      - { port: 1081, listen: br0, node: n, user: a, password: \"\" }\n", w, "both or neither"));
    PASS();
}

/* catches: the 255-byte RFC 1929 limit off by one, or a longer field truncated silently */
TEST inbound_user_over_255(void) {
    char items[1200];
    char u255[256], u256[257];
    memset(u255, 'u', 255); u255[255] = '\0';
    memset(u256, 'u', 256); u256[256] = '\0';
    snprintf(items, sizeof items, "      - { port: 1081, listen: br0, node: n, user: %s, password: p }\n", u256);
    ASSERT(inb_refused(items, "tunnels[0].inbounds[0].user", "1..255"));
    snprintf(items, sizeof items, "      - { port: 1081, listen: br0, node: n, user: u, password: %s }\n", u256);
    ASSERT(inb_refused(items, "tunnels[0].inbounds[0].password", "1..255"));
    snprintf(items, sizeof items, INB_HEAD "      - { port: 1081, listen: br0, node: n, user: %s, password: %s }\n", u255, u255);
    firc_tunnels_t t = {0};
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_buffer(&t, items, strlen(items), NULL));
    ASSERT_EQ_FMT((size_t)255, strlen(t.t[0].inb[0].password), "%zu");
    firc_tunnels_free(&t);
    PASS();
}

/* catches: a control byte in a credential reaching the protocol line */
TEST inbound_password_with_newline(void) {
    ASSERT(inb_refused("      - { port: 1081, listen: br0, node: n, user: a, password: \"x\\ny\" }\n",
                       "tunnels[0].inbounds[0].password", "control"));
    ASSERT(inb_refused("      - { port: 1081, listen: br0, node: n, user: \"a\\x01\", password: p }\n",
                       "tunnels[0].inbounds[0].user", "control"));
    ASSERT(inb_refused("      - { port: 1081, listen: br0, node: n, user: a, password: \"x\\x7fy\" }\n",
                       "tunnels[0].inbounds[0].password", "control"));
    PASS();
}

/* catches: an inbound with no node or an empty or over-long one accepted */
TEST inbound_node_required(void) {
    const char *w = "tunnels[0].inbounds[0].node";
    ASSERT(inb_refused("      - { port: 1081, listen: br0 }\n", w, "required"));
    ASSERT(inb_refused("      - { port: 1081, listen: br0, node: \"\" }\n", w, "required"));
    char items[400], key[200];
    memset(key, 'k', 192); key[192] = '\0';
    snprintf(items, sizeof items, "      - { port: 1081, listen: br0, node: %s }\n", key);
    ASSERT(inb_refused(items, w, "1..191"));
    PASS();
}

/* catches: a ':' in the user, which Basic auth cannot carry */
TEST inbound_user_with_colon(void) {
    ASSERT(inb_refused("      - { port: 1081, listen: br0, node: n, user: \"a:b\", password: p }\n",
                       "tunnels[0].inbounds[0].user", "':'"));
    PASS();
}

/* catches: the same port twice on one listen accepted, in one tunnel or across tunnels, or refused on another listen */
TEST inbound_port_twice_on_one_listen(void) {
    static const char two[] =
        "tunnels:\n"
        "  - id: a1\n    device: tunvless0\n    sources:\n" LINK
        "    inbounds:\n      - { port: 1081, listen: br0, node: n }\n"
        "  - id: b1\n    device: tunvless1\n    sources:\n" LINK
        "    inbounds:\n      - { port: 1081, listen: br0, node: n }\n";
    ASSERT(refused(two, "tunnels[1].inbounds[0].port", "used twice"));
    ASSERT(inb_refused("      - { port: 1081, listen: br0, node: n }\n      - { port: 1082, listen: br0, node: n }\n"
                       "      - { port: 1081, listen: br0, node: n }\n",
                       "tunnels[0].inbounds[2].port", "used twice"));
    static const char other[] =
        "tunnels:\n"
        "  - id: a1\n    device: tunvless0\n    sources:\n" LINK
        "    inbounds:\n      - { port: 1081, listen: br0, node: n }\n"
        "  - id: b1\n    device: tunvless1\n    sources:\n" LINK
        "    inbounds:\n      - { port: 1081, listen: br1, node: n }\n";
    firc_tunnels_t t = {0};
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_buffer(&t, other, strlen(other), NULL));
    firc_tunnels_free(&t);
    PASS();
}

/* catches: one port on two listens of one tunnel accepted, whose events tunvless names by port alone */
TEST inbound_port_twice_in_one_tunnel(void) {
    ASSERT(inb_refused("      - { port: 1081, listen: br0, node: n }\n      - { port: 1082, listen: br0, node: n }\n"
                       "      - { port: 1081, listen: br1, node: n }\n",
                       "tunnels[0].inbounds[2].port", "used twice in this tunnel"));
    PASS();
}

/* catches: a port in 3600..3699 taken from the kernel TCP redirect, or the range edges off by one */
TEST inbound_port_in_kernel_range(void) {
    ASSERT(inb_refused("      - { port: 3600, listen: br0, node: n }\n", INB_P0, "firc's own"));
    ASSERT(inb_refused("      - { port: 3699, listen: br0, node: n }\n", INB_P0, "firc's own"));
    firc_tunnels_t t = {0};
    static const char ok[] = INB_HEAD "      - { port: 3599, listen: br0, node: n }\n      - { port: 3700, listen: br0, node: n }\n";
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_buffer(&t, ok, strlen(ok), NULL));
    firc_tunnels_free(&t);
    PASS();
}

/* catches: the per-tunnel cap missing, which would overflow the fixed array, or off by one */
TEST seventeen_inbounds_refused(void) {
    char items[2048] = "";
    for (int i = 0; i < 17; i++) {
        size_t n = strlen(items);
        snprintf(items + n, sizeof items - n, "      - { port: %d, listen: br0, node: n }\n", 2000 + i);
    }
    ASSERT(inb_refused(items, "tunnels[0].inbounds", "at most 16"));
    char doc[4096];
    *strrchr(items, '\n') = '\0';
    *(strrchr(items, '\n') + 1) = '\0';
    snprintf(doc, sizeof doc, INB_HEAD "%s", items);
    firc_tunnels_t t = {0};
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_buffer(&t, doc, strlen(doc), NULL));
    ASSERT_EQ_FMT((size_t)16, t.t[0].n_inb, "%zu");
    firc_tunnels_free(&t);
    PASS();
}

/* catches: a non-list inbounds, or an unknown key in an item, silently ignored */
TEST inbounds_shape_is_checked(void) {
    ASSERT(with_extra("    inbounds: 5\n", "tunnels[0].inbounds", "must be a list"));
    ASSERT(with_extra("    inbounds:\n      - 5\n", "tunnels[0].inbounds[0]", "must be a mapping"));
    ASSERT(with_extra("    inbounds:\n      - { port: 1081, listen: br0, node: n, color: red }\n",
                      "tunnels[0].inbounds[0].color", "unknown key"));
    ASSERT(with_extra("    inbounds:\n      - { port: 1081, port: 1082, listen: br0, node: n }\n",
                      "tunnels[0].inbounds[0].port", "given twice"));
    ASSERT(loads_extra("    inbounds: []\n"));
    PASS();
}

/* catches: an inbound change restarting the child or resending nodes */
TEST inbounds_change_nothing_sent_and_no_restart(void) {
    static const char base[] =
        "tunnels:\n  - id: x1\n    device: tunvless0\n    active: 1\n    sources:\n      - link: \"vless://u@h:443#a\"\n"
        "    inbounds:\n      - { port: 1081, listen: br0, node: n }\n";
    ASSERT_EQ(3, same_after_in(base, "port: 1081", "port: 1090"));
    ASSERT_EQ(3, same_after_in(base, "listen: br0", "listen: br1"));
    ASSERT_EQ(3, same_after_in(base, "node: n", "node: m, user: a, password: b"));
    ASSERT_EQ(3, same_after_in(base, "    inbounds:\n      - { port: 1081, listen: br0, node: n }\n", ""));
    PASS();
}

static uint16_t port_of(const char *device, bool enable, bool kernel_tcp)
{
    firc_tunnel_t t = {0};
    snprintf(t.device, sizeof t.device, "%s", device);
    t.enable = enable;
    t.kernel_tcp = kernel_tcp;
    return firc_tunnel_tcp_port(&t);
}

/* catches: an off-by-one in the port, a port for a disabled tunnel, or one without kernelTcp */
TEST the_tcp_port_is_3600_plus_the_device_number(void) {
    ASSERT_EQ(3600, FIRC_TUNNEL_TCP_PORT_BASE);
    ASSERT_EQ(3600, port_of("tunvless0", true, true));
    ASSERT_EQ(3607, port_of("tunvless7", true, true));
    ASSERT_EQ(3642, port_of("tunvless42", true, true));
    ASSERT_EQ(3699, port_of("tunvless99", true, true));
    ASSERT_EQ(0, port_of("tunvless5", false, true));
    ASSERT_EQ(0, port_of("tunvless5", true, false));
    PASS();
}

/* catches: +8, the tunvless stem's length, which gives 3552 and 3602 */
TEST an_opkg_tunnel_s_kernel_tcp_port_is_3600_plus_n(void) {
    ASSERT_EQ(3603, port_of("opkgtun3", true, true));
    ASSERT_EQ(3612, port_of("opkgtun12", true, true));
    ASSERT_EQ(3616, port_of("opkgtun16", true, true));
    ASSERT_EQ(3642, port_of("tunvless42", true, true));
    PASS();
}

/* catches: a link with whitespace splitting into two stdin lines */
TEST a_link_with_whitespace_is_refused(void) {
    ASSERT(refused_one("a1", "tunvless0", "auto", "1", "site", "      - link: \"vless://u@h:443#a b\"\n",
                       "tunnels[0].sources[0]", "whitespace"));
    PASS();
}

static int loads(const char *doc)
{
    firc_tunnels_t t = {0};
    firc_tun_err_t e = {0};
    int ok = firc_tunnels_load_buffer(&t, doc, strlen(doc), &e) == FIRC_OK;
    if (!ok) {
        fprintf(stderr, "refused where=\"%s\" why=\"%s\"\n", e.where, e.why);
    }
    firc_tunnels_free(&t);
    return ok;
}

/* catches: an uplink refused for its stem, so another program's opkgtun cannot carry a tunnel */
TEST an_uplink_through_a_foreign_opkgtun_is_allowed(void) {
    char doc[2048] = "tunnels:\n";
    tun_text(doc + strlen(doc), sizeof doc - strlen(doc), "a1", "tunvless0", "iface:opkgtun10", "1", "site", LINK);
    ASSERT(loads(doc));
    PASS();
}

/* catches: an iface uplink onto another tunnel's device bypassing the cycle check */
TEST an_uplink_through_a_configured_device_is_refused(void) {
    char doc[2048] = "tunnels:\n";
    tun_text(doc + strlen(doc), sizeof doc - strlen(doc), "a1", "tunvless0", "iface:opkgtun3", "1", "site", LINK);
    tun_text(doc + strlen(doc), sizeof doc - strlen(doc), "b1", "opkgtun3", "auto", "1", "site", LINK);
    ASSERT(refused(doc, "tunnels[0].uplink", "use tunnel:<id> to chain tunnels"));
    char back[2048] = "tunnels:\n";
    tun_text(back + strlen(back), sizeof back - strlen(back), "a1", "tunvless0", "auto", "1", "site", LINK);
    tun_text(back + strlen(back), sizeof back - strlen(back), "b1", "opkgtun3", "iface:tunvless0", "1", "site", LINK);
    ASSERT(refused(back, "tunnels[1].uplink", "use tunnel:<id> to chain tunnels"));
    PASS();
}

/* catches: the PR's single 0..99 bound for both stems, or the opkgtun bound put on tunvless */
TEST an_opkg_device_above_16_is_refused(void) {
    ASSERT(refused_one("a1", "opkgtun17", "auto", "1", "site", LINK, "tunnels[0].device",
                       "opkgtun<N> needs N 0..16, the router's limit for OpkgTun"));
    char doc[2048] = "tunnels:\n";
    tun_text(doc + strlen(doc), sizeof doc - strlen(doc), "a1", "opkgtun16", "auto", "1", "site", LINK);
    ASSERT(loads(doc));
    char tv[2048] = "tunnels:\n";
    tun_text(tv + strlen(tv), sizeof tv - strlen(tv), "a1", "tunvless17", "auto", "1", "site", LINK);
    ASSERT(loads(tv));
    PASS();
}

/* catches: an enabled tunnel with no node accepted, or a disabled empty one refused */
TEST an_enabled_tunnel_without_sources_is_refused(void) {
    static const char on[] = "tunnels:\n  - id: a1\n    device: tunvless0\n    sources: []\n";
    static const char off[] = "tunnels:\n  - id: a1\n    device: tunvless0\n    enable: false\n    sources: []\n";
    ASSERT(refused(on, "tunnels[0].sources", "at least one source"));
    firc_tunnels_t t = {0}; firc_tun_err_t e = {0};
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_buffer(&t, off, sizeof off - 1, &e));
    ASSERT_EQ(1u, t.n);
    firc_tunnels_free(&t);
    PASS();
}

TEST node_selection_defaults_and_round_trip(void) {
    firc_tunnels_t a = {0}, b = {0};
    firc_tun_err_t e = {0};
    char file[4096] = {0};
    ASSERT(save_and_reload(ONE, &a, file, sizeof file));
    ASSERT_STR_EQ("order", a.t[0].select);
    ASSERT_EQ(0u, a.t[0].n_check_urls);
    ASSERT_STR_EQ("", a.t[0].check_status);
    ASSERT_EQ(0, a.t[0].selected_check_interval_s);
    ASSERT_EQ(50, a.t[0].tolerance_ms);
    ASSERT(!a.t[0].idle_timeout_set);
    ASSERT_EQ(0, a.t[0].idle_timeout_s);
    ASSERT_EQ(8, a.t[0].timeout_s);
    ASSERT(a.t[0].failback);
    ASSERT(strstr(file, "select:") == NULL);
    ASSERT(strstr(file, "checkUrls") == NULL);
    ASSERT(strstr(file, "checkStatus") == NULL);
    ASSERT(strstr(file, "selectedCheckInterval") == NULL);
    ASSERT(strstr(file, "tolerance") == NULL);
    ASSERT(strstr(file, "idleTimeout") == NULL);
    firc_tunnels_free(&a);

    static const char lat[] =
        "tunnels:\n  - id: a1\n    device: tunvless0\n    select: latency\n"
        "    sources:\n" LINK;
    ASSERT(save_and_reload(lat, &a, file, sizeof file));
    ASSERT_STR_EQ("latency", a.t[0].select);
    ASSERT(!a.t[0].failback);
    ASSERT_EQ(5, a.t[0].timeout_s);
    ASSERT(!a.t[0].idle_timeout_set);
    ASSERT_EQ(1800, a.t[0].idle_timeout_s);
    ASSERT(strstr(file, "idleTimeout") == NULL);
    ASSERT(strstr(file, "timeout: 5s") != NULL);
    firc_tunnels_free(&a);

    static const char full[] =
        "tunnels:\n  - id: a1\n    device: tunvless0\n    select: latency\n"
        "    checkUrls:\n      - \"https://a.test/\"\n      - \"http://[::1]:8080/ok?x=1\"\n"
        "    checkStatus: \"200-299,302/404\"\n    selectedCheckInterval: 15s\n"
        "    tolerance: 80\n    idleTimeout: 0s\n    advanced: { timeout: 8s }\n"
        "    sources:\n" LINK;
    ASSERT(save_and_reload(full, &b, file, sizeof file));
    ASSERT_EQ(2u, b.t[0].n_check_urls);
    ASSERT_STR_EQ("https://a.test/", b.t[0].check_urls[0]);
    ASSERT_STR_EQ("http://[::1]:8080/ok?x=1", b.t[0].check_urls[1]);
    ASSERT_STR_EQ("200-299,302/404", b.t[0].check_status);
    ASSERT_EQ(15, b.t[0].selected_check_interval_s);
    ASSERT_EQ(80, b.t[0].tolerance_ms);
    ASSERT(b.t[0].idle_timeout_set);
    ASSERT_EQ(0, b.t[0].idle_timeout_s);
    ASSERT_EQ(8, b.t[0].timeout_s);
    ASSERT(strstr(file, "idleTimeout: 0s") != NULL);
    ASSERT(strstr(file, "timeout: 8s") != NULL);
    firc_tunnels_free(&b);

    static const char star[] =
        "tunnels:\n  - id: a1\n    device: tunvless0\n"
        "    checkUrls: [\"http://example.com/\"]\n    checkStatus: \"*\"\n"
        "    idleTimeout: 120s\n    sources:\n" LINK;
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_buffer(&a, star, sizeof star - 1, &e));
    ASSERT_STR_EQ("*", a.t[0].check_status);
    ASSERT(a.t[0].idle_timeout_set && a.t[0].idle_timeout_s == 120);
    firc_tunnels_free(&a);
    PASS();
}

TEST latency_with_a_long_interval_derives_idle_from_it(void) {
    static const char doc[] =
        "tunnels:\n  - id: a1\n    device: tunvless0\n    select: latency\n"
        "    interval: 3600s\n    sources:\n" LINK;
    firc_tunnels_t a = {0};
    char file[4096];
    ASSERT(save_and_reload(doc, &a, file, sizeof file));
    ASSERT_EQ(3600, a.t[0].interval_s);
    ASSERT(!a.t[0].idle_timeout_set);
    ASSERT_EQ(3600, a.t[0].idle_timeout_s);
    ASSERT(strstr(file, "idleTimeout") == NULL);
    firc_tunnels_free(&a);
    PASS();
}

TEST an_explicit_idle_below_interval_names_idle_timeout(void) {
    ASSERT(with_extra("    select: latency\n    interval: 3600s\n    idleTimeout: 1800s\n",
                      "tunnels[0].idleTimeout", "at least interval"));
    PASS();
}

TEST node_selection_validation_and_desync_refusals(void) {
    ASSERT(with_extra("    select: fastest\n", "tunnels[0].select", "order or latency"));
    ASSERT(with_extra("    select: latency\n    failback: true\n", "tunnels[0].failback", "select: latency"));
    ASSERT(with_extra("    select: latency\n    advanced: { timeout: 61s }\n",
                      "tunnels[0].advanced.timeout", "1s..60s"));
    ASSERT(with_extra("    select: latency\n    selectedCheckInterval: 60s\n",
                      "tunnels[0].selectedCheckInterval", "less than interval"));
    ASSERT(with_extra("    selectedCheckInterval: 15s\n",
                      "tunnels[0].selectedCheckInterval", "requires select: latency"));
    ASSERT(with_extra("    tolerance: 80\n", "tunnels[0].tolerance", "requires select: latency"));
    ASSERT(with_extra("    idleTimeout: 30s\n", "tunnels[0].idleTimeout", "at least interval"));
    ASSERT(with_extra("    checkStatus: \"204\"\n", "tunnels[0].checkStatus", "requires checkUrls"));
    ASSERT(with_extra("    checkUrls: [\"http://a.test/\"]\n    checkStatus: \"999\"\n",
                      "tunnels[0].checkStatus", "100..599"));
    ASSERT(with_extra("    checkUrls: [\"http://a.test/\"]\n    checkStatus: \"299-200\"\n",
                      "tunnels[0].checkStatus", "100..599"));
    ASSERT(with_extra("    checkUrls: [\"http://a.test/\"]\n    checkStatus: \"200,\"\n",
                      "tunnels[0].checkStatus", "100..599"));
    ASSERT(with_extra("    checkUrls: [\"http://a.test/\"]\n    checkStatus: \" 200\"\n",
                      "tunnels[0].checkStatus", "100..599"));
    ASSERT(with_extra("    checkUrls: [\"ftp://a.test/\"]\n",
                      "tunnels[0].checkUrls[0]", "http:// or https://"));
    ASSERT(with_extra("    checkUrls: [\"http://u:p@a.test/\"]\n",
                      "tunnels[0].checkUrls[0]", "credentials"));
    ASSERT(with_extra("    checkUrls: [\"http://a.test/#frag\"]\n",
                      "tunnels[0].checkUrls[0]", "fragment"));
    ASSERT(with_extra("    checkUrls: [\"http://[::1/\"]\n",
                      "tunnels[0].checkUrls[0]", "http:// or https://"));
    ASSERT(with_extra("    checkUrls: [\"http://a.test:0/\"]\n",
                      "tunnels[0].checkUrls[0]", "http:// or https://"));
    ASSERT(with_extra("    checkUrls: [\"http://a.test:65536/\"]\n",
                      "tunnels[0].checkUrls[0]", "http:// or https://"));
    ASSERT(with_extra("    checkUrls: [\"http://a.test:000080/\"]\n",
                      "tunnels[0].checkUrls[0]", "http:// or https://"));
    ASSERT(with_extra("    checkUrls: [\"http://a!b.test/\"]\n",
                      "tunnels[0].checkUrls[0]", "http:// or https://"));
    ASSERT(with_extra("    checkUrls: [\"http://a.test/\xc3\xa9\"]\n",
                      "tunnels[0].checkUrls[0]", "http:// or https://"));
    ASSERT(with_extra("    checkUrls: [\"http://a.test/\", \"ftp://bad.test/\"]\n",
                      "tunnels[0].checkUrls[1]", "http:// or https://"));
    ASSERT(with_extra("    checkUrls: [\"http://a.test/\"]\n"
                      "    checkStatus: \"200,201,202,203,204,205,206,207,208,226,300,301,302,303,304,307,308\"\n",
                      "tunnels[0].checkStatus", "100..599"));
    ASSERT(loads_extra("    checkUrls: [\"http://a.test/\"]\n"
                       "    checkStatus: \"200-299,300-399,400-499,500-599,200-299,300-399,400-499,500-599\"\n"));
    ASSERT(with_extra("    checkUrls: [\"http://a.test/\"]\n"
                      "    checkStatus: \"200-299,300-399,400-499,500-599,200-299,300-399,400-499,500-5991\"\n",
                      "tunnels[0].checkStatus", "100..599"));
    ASSERT(with_extra("    tolerance: -1\n", "tunnels[0].tolerance", "0..10000"));
    ASSERT(with_extra("    tolerance: 10001\n", "tunnels[0].tolerance", "0..10000"));
    ASSERT(with_extra("    idleTimeout: 86401s\n", "tunnels[0].idleTimeout", "0s or whole seconds"));
    ASSERT(with_extra("    checkUrls: [\"http://1\",\"http://2\",\"http://3\",\"http://4\",\"http://5\","
                      "\"http://6\",\"http://7\",\"http://8\",\"http://9\"]\n",
                      "tunnels[0].checkUrls", "at most 8"));
    char long_url[600];
    snprintf(long_url, sizeof long_url, "    checkUrls: [\"http://a.test/%0499d\"]\n", 0);
    ASSERT(with_extra(long_url, "tunnels[0].checkUrls[0]", "512 bytes"));
    char ok512[600];
    snprintf(ok512, sizeof ok512, "    checkUrls: [\"http://a.test/%0498d\"]\n", 0);
    ASSERT(loads_extra(ok512));

    ASSERT(refused(DESYNC_DOC "    select: latency\n", "tunnels[0].select", "no node selection"));
    ASSERT(refused(DESYNC_DOC "    checkUrls: [\"http://a.test/\"]\n", "tunnels[0].checkUrls", "no node checks"));
    ASSERT(refused(DESYNC_DOC "    checkUrls: []\n    checkStatus: \"204\"\n",
                   "tunnels[0].checkStatus", "no node checks"));
    ASSERT(refused(DESYNC_DOC "    selectedCheckInterval: 10s\n",
                   "tunnels[0].selectedCheckInterval", "no node selection"));
    ASSERT(refused(DESYNC_DOC "    tolerance: 80\n", "tunnels[0].tolerance", "no node selection"));
    ASSERT(refused(DESYNC_DOC "    idleTimeout: 0s\n", "tunnels[0].idleTimeout", "no node checks"));
    PASS();
}

TEST node_selection_fields_affect_argv(void) {
    static const char base[] =
        "tunnels:\n  - id: x1\n    device: tunvless0\n    active: 1\n    select: latency\n"
        "    checkUrls: [\"https://a.test/\"]\n    checkStatus: \"204\"\n"
        "    selectedCheckInterval: 15s\n    tolerance: 50\n"
        "    sources:\n      - link: \"vless://u@h:443#a\"\n";
    ASSERT_EQ(2, same_after("active: 1", "active: 1\n    select: latency"));
    ASSERT_EQ(2, same_after_in(base, "https://a.test/", "https://b.test/"));
    ASSERT_EQ(2, same_after_in(base, "checkStatus: \"204\"", "checkStatus: \"200-299\""));
    ASSERT_EQ(2, same_after_in(base, "selectedCheckInterval: 15s", "selectedCheckInterval: 20s"));
    ASSERT_EQ(2, same_after_in(base, "tolerance: 50", "tolerance: 80"));
    ASSERT_EQ(2, same_after_in(base, "tolerance: 50", "tolerance: 50\n    idleTimeout: 1800s"));
    ASSERT_EQ(2, same_after_in(base, "tolerance: 50", "tolerance: 50\n    idleTimeout: 0s"));
    ASSERT_EQ(3, same_after_in(base, "tolerance: 50", "tolerance: 50"));
    PASS();
}

TEST bandwidth_and_interrupt_round_trip(void) {
    static const char doc[] =
        "tunnels:\n"
        "  - id: bw1\n"
        "    device: tunvless0\n"
        "    interrupt: degraded\n"
        "    bandwidth:\n"
        "      url: \"https://cdn.test/probe.bin\"\n"
        "    sources:\n"
        "      - link: \"vless://u@h:443#a\"\n";
    firc_tunnels_t ts = {0};
    firc_tun_err_t err = {0};
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_buffer(&ts, doc, strlen(doc), &err));
    ASSERT_STR_EQ("latency", ts.t[0].select);
    ASSERT_FALSE(ts.t[0].failback);
    ASSERT_EQ(5, ts.t[0].timeout_s);
    ASSERT_EQ(1800, ts.t[0].idle_timeout_s);
    ASSERT_STR_EQ("degraded", ts.t[0].interrupt);
    ASSERT_STR_EQ("https://cdn.test/probe.bin", ts.t[0].bw.url);
    ASSERT_STR_EQ("throughput", ts.t[0].bw.strategy);
    ASSERT_FALSE(ts.t[0].bw.min_set);
    ASSERT_EQ(0, ts.t[0].bw.min_mbps);
    ASSERT_EQ(20, ts.t[0].bw.speed_tolerance);
    ASSERT_EQ(21600, ts.t[0].bw.interval_s);
    ASSERT_EQ(10, ts.t[0].bw.timeout_s);
    ASSERT_EQ(8, ts.t[0].bw.sample_mib);
    ASSERT_EQ(2, ts.t[0].bw.confirmations);
    ASSERT_FALSE(ts.t[0].bw.adaptive);
    ASSERT_FALSE(ts.t[0].bw.sel_iv_set);
    ASSERT_EQ(600, ts.t[0].bw.selected_interval_s);

    char p[] = "/tmp/tconfig-bw-XXXXXX";
    int fd = tmpdirs_mkstemp(p);
    ASSERT(fd >= 0);
    close(fd);
    ASSERT_EQ(FIRC_OK, firc_tunnels_save_file(&ts, p));
    firc_tunnels_t back = {0};
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_file(&back, p, &err));
    ASSERT(firc_tunnel_same_argv(&ts.t[0], &back.t[0]));
    ASSERT_STR_EQ("degraded", back.t[0].interrupt);
    ASSERT_STR_EQ("https://cdn.test/probe.bin", back.t[0].bw.url);
    ASSERT_FALSE(back.t[0].bw.min_set);
    ASSERT_FALSE(back.t[0].bw.sel_iv_set);
    firc_tunnels_free(&ts);
    firc_tunnels_free(&back);

    static const char qdoc[] =
        "tunnels:\n"
        "  - id: bw2\n"
        "    device: tunvless1\n"
        "    interrupt: all\n"
        "    bandwidth:\n"
        "      url: \"http://cdn.test/file\"\n"
        "      strategy: qualify\n"
        "      speedTolerance: 15\n"
        "      interval: 1h\n"
        "      timeout: 15s\n"
        "      sampleMiB: 8\n"
        "      confirmations: 3\n"
        "      adaptive: true\n"
        "      selectedInterval: 5m\n"
        "    sources:\n"
        "      - link: \"vless://u@h:443#a\"\n";
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_buffer(&ts, qdoc, strlen(qdoc), &err));
    ASSERT_STR_EQ("qualify", ts.t[0].bw.strategy);
    ASSERT_FALSE(ts.t[0].bw.min_set);
    ASSERT_EQ(50, ts.t[0].bw.min_mbps);
    ASSERT_EQ(15, ts.t[0].bw.speed_tolerance);
    ASSERT_EQ(3600, ts.t[0].bw.interval_s);
    ASSERT_EQ(15, ts.t[0].bw.timeout_s);
    ASSERT_EQ(8, ts.t[0].bw.sample_mib);
    ASSERT_EQ(3, ts.t[0].bw.confirmations);
    ASSERT(ts.t[0].bw.adaptive);
    ASSERT(ts.t[0].bw.sel_iv_set);
    ASSERT_EQ(300, ts.t[0].bw.selected_interval_s);
    ASSERT_EQ(FIRC_OK, firc_tunnels_save_file(&ts, p));
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_file(&back, p, &err));
    ASSERT(firc_tunnel_same_argv(&ts.t[0], &back.t[0]));
    firc_tunnels_free(&ts);
    firc_tunnels_free(&back);

    static const char bare[] =
        "tunnels:\n"
        "  - id: b0\n"
        "    device: tunvless0\n"
        "    bandwidth: { url: \"\" }\n"
        "    sources:\n"
        "      - link: \"vless://u@h:443#a\"\n";
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_buffer(&ts, bare, strlen(bare), &err));
    ASSERT_STR_EQ("dead", ts.t[0].interrupt);
    ASSERT_EQ(NULL, ts.t[0].bw.url);
    ASSERT_STR_EQ("order", ts.t[0].select);
    char saved[4096];
    ASSERT(saved_text(&ts, saved, sizeof saved));
    ASSERT(strstr(saved, "interrupt:") == NULL);
    ASSERT(strstr(saved, "bandwidth:") == NULL);
    firc_tunnels_free(&ts);
    PASS();
}

TEST bandwidth_and_interrupt_validation_and_argv(void) {
    ASSERT(with_extra("    interrupt: bogus\n", "tunnels[0].interrupt", "off, dead, degraded or all"));
    ASSERT(with_extra("    bandwidth: { strategy: qualify }\n", "tunnels[0].bandwidth", "requires url"));
    ASSERT(with_extra("    bandwidth: { url: \"\", minMbps: 50 }\n", "tunnels[0].bandwidth", "requires url"));
    ASSERT(with_extra("    bandwidth: { url: \"ftp://cdn.test/f\" }\n", "tunnels[0].bandwidth.url", "http:// or https://"));
    ASSERT(with_extra("    select: order\n    bandwidth: { url: \"http://cdn.test/f\" }\n",
                      "tunnels[0].bandwidth", "select: order"));
    ASSERT(with_extra("    bandwidth: { url: \"http://cdn.test/f\", failback: true }\n",
                      "tunnels[0].bandwidth.failback", "unknown key"));
    ASSERT(with_extra("    failback: true\n    bandwidth: { url: \"http://cdn.test/f\" }\n",
                      "tunnels[0].failback", "select: latency"));
    ASSERT(with_extra("    bandwidth: { url: \"http://cdn.test/f\", strategy: fast }\n",
                      "tunnels[0].bandwidth.strategy", "throughput or qualify"));
    ASSERT(with_extra("    bandwidth: { url: \"http://cdn.test/f\", strategy: qualify, minMbps: 0 }\n",
                      "tunnels[0].bandwidth.minMbps", "1..10000"));
    ASSERT(with_extra("    bandwidth: { url: \"http://cdn.test/f\", minMbps: 10001 }\n",
                      "tunnels[0].bandwidth.minMbps", "0..10000"));
    ASSERT(with_extra("    bandwidth: { url: \"http://cdn.test/f\", speedTolerance: 0 }\n",
                      "tunnels[0].bandwidth.speedTolerance", "1..100"));
    ASSERT(with_extra("    bandwidth: { url: \"http://cdn.test/f\", speedTolerance: 101 }\n",
                      "tunnels[0].bandwidth.speedTolerance", "1..100"));
    ASSERT(with_extra("    bandwidth: { url: \"http://cdn.test/f\", interval: 299s }\n",
                      "tunnels[0].bandwidth.interval", "5m..24h"));
    ASSERT(with_extra("    bandwidth: { url: \"http://cdn.test/f\", timeout: 61s }\n",
                      "tunnels[0].bandwidth.timeout", "1s..60s"));
    ASSERT(with_extra("    bandwidth: { url: \"http://cdn.test/f\", sampleMiB: 257 }\n",
                      "tunnels[0].bandwidth.sampleMiB", "1..256"));
    ASSERT(with_extra("    bandwidth: { url: \"http://cdn.test/f\", confirmations: 6 }\n",
                      "tunnels[0].bandwidth.confirmations", "1..5"));
    ASSERT(with_extra("    bandwidth: { url: \"http://cdn.test/f\", interval: 5m, selectedInterval: 6m }\n",
                      "tunnels[0].bandwidth.selectedInterval", "bandwidth.interval"));
    ASSERT(loads_extra("    bandwidth: { url: \"http://cdn.test/f\", interval: 5m, adaptive: false }\n"));
    ASSERT(with_extra("    bandwidth: { url: \"http://cdn.test/f\" }\n    advanced: { timeout: 61s }\n",
                      "tunnels[0].advanced.timeout", "1s..60s"));
    ASSERT(loads_extra("    bandwidth: { url: \"http://cdn.test/f\" }\n    interval: 1h\n"));
    ASSERT(with_extra("    bandwidth: { url: \"http://cdn.test/f\" }\n    interval: 1h\n    idleTimeout: 30m\n",
                      "tunnels[0].idleTimeout", "at least interval"));
    {
        static const char dbw[] = DESYNC_DOC "    bandwidth: { url: \"\" }\n";
        firc_tunnels_t dt = {0};
        firc_tun_err_t de = {0};
        ASSERT_EQ(FIRC_OK, firc_tunnels_load_buffer(&dt, dbw, strlen(dbw), &de));
        ASSERT_EQ(NULL, dt.t[0].bw.url);
        firc_tunnels_free(&dt);
    }
    ASSERT(refused(DESYNC_DOC "    interrupt: off\n", "tunnels[0].interrupt", "no node selection"));
    ASSERT(refused(DESYNC_DOC "    bandwidth: { url: \"http://cdn.test/f\" }\n",
                   "tunnels[0].bandwidth", "no node selection"));

    static const char base[] =
        "tunnels:\n  - id: x1\n    device: tunvless0\n    interrupt: dead\n"
        "    bandwidth:\n      url: \"http://cdn.test/a\"\n      strategy: throughput\n"
        "      speedTolerance: 20\n      interval: 6h\n      timeout: 10s\n"
        "      sampleMiB: 32\n      confirmations: 2\n      adaptive: false\n"
        "    sources:\n      - link: \"vless://u@h:443#a\"\n";
    ASSERT_EQ(2, same_after_in(base, "interrupt: dead", "interrupt: degraded"));
    ASSERT_EQ(2, same_after_in(base, "http://cdn.test/a", "http://cdn.test/b"));
    ASSERT_EQ(2, same_after_in(base, "strategy: throughput", "strategy: qualify"));
    ASSERT_EQ(2, same_after_in(base, "interval: 6h", "interval: 3h"));
    ASSERT_EQ(2, same_after_in(base, "timeout: 10s", "timeout: 15s"));
    ASSERT_EQ(2, same_after_in(base, "speedTolerance: 20", "speedTolerance: 25"));
    ASSERT_EQ(2, same_after_in(base, "sampleMiB: 32", "sampleMiB: 8"));
    ASSERT_EQ(2, same_after_in(base, "confirmations: 2", "confirmations: 3"));
    ASSERT_EQ(2, same_after_in(base, "adaptive: false", "adaptive: true"));
    ASSERT_EQ(2, same_after_in(base, "adaptive: false", "adaptive: false\n      minMbps: 0"));
    ASSERT_EQ(2, same_after_in(base, "adaptive: false", "adaptive: false\n      selectedInterval: 10m"));
    static const char base_opt[] =
        "tunnels:\n  - id: x1\n    device: tunvless0\n    interrupt: dead\n"
        "    bandwidth:\n      url: \"http://cdn.test/a\"\n      minMbps: 0\n      selectedInterval: 10m\n"
        "    sources:\n      - link: \"vless://u@h:443#a\"\n";
    ASSERT_EQ(2, same_after_in(base_opt, "minMbps: 0", "minMbps: 1"));
    ASSERT_EQ(2, same_after_in(base_opt, "selectedInterval: 10m", "selectedInterval: 5m"));
    ASSERT_EQ(3, same_after_in(base, "adaptive: false", "adaptive: false"));
    PASS();
}

#define BW_ONLY(keys) "tunnels:\n  - id: b\n    device: tunvless0\n    bandwidth: { url: \"http://cdn.test/f\"" keys " }\n" \
                      "    sources:\n      - link: \"vless://u@h:443#a\"\n"

TEST bandwidth_budget_defaults_to_256_and_refuses_below_the_sample(void) {
    firc_tunnels_t ts = {0};
    firc_tun_err_t err = {0};
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_buffer(&ts, BW_ONLY(""), strlen(BW_ONLY("")), &err));
    ASSERT_EQ(8, ts.t[0].bw.sample_mib);
    ASSERT_EQ(256, ts.t[0].bw.budget_mib);
    firc_tunnels_free(&ts);
    static const char own[] = BW_ONLY(", sampleMiB: 64, budgetMiB: 64");
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_buffer(&ts, own, strlen(own), &err));
    char saved[4096];
    ASSERT(saved_text(&ts, saved, sizeof saved));
    ASSERT(strstr(saved, "budgetMiB: 64") != NULL);
    firc_tunnels_free(&ts);
    ASSERT(loads_extra("    bandwidth: { url: \"http://cdn.test/f\", budgetMiB: 8 }\n"));
    ASSERT(loads_extra("    bandwidth: { url: \"http://cdn.test/f\", budgetMiB: 16384 }\n"));
    ASSERT(loads_extra("    bandwidth: { url: \"http://cdn.test/f\", sampleMiB: 256 }\n"));
    ASSERT(with_extra("    bandwidth: { url: \"http://cdn.test/f\", budgetMiB: 7 }\n",
                      "tunnels[0].bandwidth.budgetMiB", "8..16384"));
    ASSERT(with_extra("    bandwidth: { url: \"http://cdn.test/f\", budgetMiB: 16385 }\n",
                      "tunnels[0].bandwidth.budgetMiB", "8..16384"));
    ASSERT(with_extra("    bandwidth: { url: \"http://cdn.test/f\", sampleMiB: 64, budgetMiB: 63 }\n",
                      "tunnels[0].bandwidth.budgetMiB", "bandwidth.sampleMiB"));
    ASSERT(with_extra("    bandwidth: { budgetMiB: 64 }\n", "tunnels[0].bandwidth", "requires url"));
    static const char base[] = BW_ONLY(", budgetMiB: 256");
    ASSERT_EQ(2, same_after_in(base, "budgetMiB: 256", "budgetMiB: 512"));
    PASS();
}

TEST an_unset_selected_interval_follows_a_short_sweep_interval(void) {
    firc_tunnels_t ts = {0};
    firc_tun_err_t err = {0};
    static const char doc[] = BW_ONLY(", interval: 5m, adaptive: true");
    ASSERT_EQ(FIRC_OK, firc_tunnels_load_buffer(&ts, doc, strlen(doc), &err));
    ASSERT_EQ(300, ts.t[0].bw.selected_interval_s);
    ASSERT_FALSE(ts.t[0].bw.sel_iv_set);
    firc_tunnels_free(&ts);
    ASSERT(with_extra("    bandwidth: { url: \"http://cdn.test/f\", interval: 5m, adaptive: true, selectedInterval: 10m }\n",
                      "tunnels[0].bandwidth.selectedInterval", "bandwidth.interval"));
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    GREATEST_SET_TEARDOWN_CB(tmpdirs_teardown, NULL);
    RUN_TEST(loads_every_field);
    RUN_TEST(desync_parses_and_emits);
    RUN_TEST(desync_default_false_emitted);
    RUN_TEST(desync_must_be_a_bool);
    RUN_TEST(desync_rejects_sources);
    RUN_TEST(desync_rejects_inbounds);
    RUN_TEST(desync_on_opkgtun_with_router_policies_loads);
    RUN_TEST(desync_rejects_own_tunnel_uplink);
    RUN_TEST(desync_rejects_as_other_uplink);
    RUN_TEST(desync_flip_changes_argv);
    RUN_TEST(desync_with_an_interface_uplink_loads_and_round_trips);
    RUN_TEST(an_interface_uplink_naming_a_desync_device_is_refused);
    RUN_TEST(fixtures_gain_only_desync_false);
    RUN_TEST(desync_fallback_parses_and_emits_both_forms);
    RUN_TEST(desync_fallback_absent_emits_nothing);
    RUN_TEST(desync_fallback_on_an_ordinary_tunnel_is_refused);
    RUN_TEST(a_malformed_desync_fallback_is_refused);
    RUN_TEST(a_desync_fallback_must_be_an_ordinary_tunnel);
    RUN_TEST(a_desync_fallback_naming_no_tunnel_is_refused);
    RUN_TEST(fetch_via_parses_and_emits_both_forms);
    RUN_TEST(fetch_via_absent_emits_nothing);
    RUN_TEST(fetch_via_empty_loads_as_the_uplink);
    RUN_TEST(router_fetch_round_trips_without_a_tunnel_named_wan);
    RUN_TEST(a_malformed_fetch_via_is_refused);
    RUN_TEST(the_longest_iface_fetch_via_round_trips);
    RUN_TEST(fetch_via_after_headers_round_trips_apart_from_them);
    RUN_TEST(a_fetch_via_on_a_tunnel_device_is_refused);
    RUN_TEST(a_fetch_via_naming_no_tunnel_is_refused);
    RUN_TEST(a_tunnel_may_fetch_through_itself);
    RUN_TEST(fetch_via_loops_load);
    RUN_TEST(a_fetch_via_to_a_desync_or_disabled_tunnel_loads);
    RUN_TEST(the_sub_sig_of_a_plain_sub_stays_zero);
    RUN_TEST(the_sub_sig_of_headers_only_is_unchanged);
    RUN_TEST(the_sub_sig_tells_a_fetch_via_apart);
    RUN_TEST(a_fetch_via_change_keeps_the_process);
    RUN_TEST(a_desync_fallback_on_a_tunnel_device_is_refused);
    RUN_TEST(a_desync_fallback_cannot_be_the_tunnels_own_uplink);
    RUN_TEST(a_desync_fallback_iface_is_not_confused_with_a_non_iface_uplink);
    RUN_TEST(desync_fallback_target_change_keeps_argv);
    RUN_TEST(save_then_load_is_the_same_tunnel);
    RUN_TEST(a_file_others_can_read_is_warned_about_once);
    RUN_TEST(a_missing_file_is_no_tunnels);
    RUN_TEST(the_saved_file_is_mode_0600);
    RUN_TEST(a_link_with_yaml_syntax_survives_save_and_load);
    RUN_TEST(a_device_used_twice_is_refused);
    RUN_TEST(an_opkgtun_device_shares_the_tunvless_numbers);
    RUN_TEST(a_device_outside_tunvless_is_refused);
    RUN_TEST(a_tunvless_suffix_that_is_not_a_small_number_is_refused);
    RUN_TEST(a_tunnel_named_wan_or_group_refuses_the_file);
    RUN_TEST(an_uplink_through_itself_is_refused);
    RUN_TEST(an_uplink_cycle_is_refused);
    RUN_TEST(an_uplink_to_an_unknown_tunnel_is_refused);
    RUN_TEST(active_zero_is_refused);
    RUN_TEST(active_nine_is_refused);
    RUN_TEST(an_unknown_by_is_refused);
    RUN_TEST(subscriptions_filter_order_exclude_survive_save_and_load);
    RUN_TEST(a_source_without_an_id_gets_one_derived_from_it);
    RUN_TEST(a_derived_id_steps_past_one_already_taken);
    RUN_TEST(a_subscription_without_an_interval_refreshes_every_6h);
    RUN_TEST(a_bad_or_repeated_source_id_is_refused);
    RUN_TEST(a_bad_subscription_url_is_refused);
    RUN_TEST(a_subscription_interval_outside_its_bounds_is_refused);
    RUN_TEST(a_bad_or_repeated_subscription_name_is_refused);
    RUN_TEST(an_unknown_source_kind_or_subscription_key_is_refused);
    RUN_TEST(a_subscription_alone_is_a_source);
    RUN_TEST(a_link_that_is_not_vless_is_refused);
    RUN_TEST(a_hysteria2_link_is_a_source);
    RUN_TEST(a_tt_link_is_a_source);
    RUN_TEST(a_link_with_a_newline_is_refused);
    RUN_TEST(a_filter_that_does_not_compile_is_refused);
    RUN_TEST(a_negative_filter_that_does_not_compile_is_refused);
    RUN_TEST(a_negative_filter_survives_load_and_save);
    RUN_TEST(a_long_order_or_exclude_key_is_refused);
    RUN_TEST(same_run_ignores_filter_order_and_exclude);
    RUN_TEST(order_and_exclude_lose_only_keys_of_deleted_sources);
    RUN_TEST(sixteen_tunnels_load);
    RUN_TEST(seventeen_tunnels_are_refused);
    RUN_TEST(a_description_survives_save_and_load);
    RUN_TEST(no_description_is_empty_and_not_written);
    RUN_TEST(subscription_headers_survive_save_and_load);
    RUN_TEST(a_subscription_without_headers_loads_and_writes_none);
    RUN_TEST(a_bad_subscription_header_is_refused_without_its_value);
    RUN_TEST(the_headers_signature_tells_sets_apart);
    RUN_TEST(a_description_over_63_bytes_is_refused);
    RUN_TEST(a_description_with_a_control_character_is_refused);
    RUN_TEST(same_run_ignores_the_description);
    RUN_TEST(same_run_is_false_when_only_active_differs);
    RUN_TEST(same_run_is_false_when_only_enable_differs);
    RUN_TEST(same_run_is_false_when_a_link_differs);
    RUN_TEST(same_run_is_true_for_two_loads_of_one_document);
    RUN_TEST(a_subscription_name_or_interval_changes_nothing_sent);
    RUN_TEST(every_argv_field_is_a_restart);
    RUN_TEST(a_minimal_tunnel_gets_every_default);
    RUN_TEST(timeout_outside_tunvless_bounds_is_refused);
    RUN_TEST(silence_outside_tunvless_bounds_is_refused);
    RUN_TEST(interval_outside_tunvless_bounds_is_refused);
    RUN_TEST(a_fractional_duration_is_refused);
    RUN_TEST(a_key_given_twice_is_refused);
    RUN_TEST(an_unknown_key_is_refused);
    RUN_TEST(an_unknown_key_that_is_a_link_is_not_echoed);
    RUN_TEST(a_duplicate_id_is_refused);
    RUN_TEST(an_id_with_odd_characters_is_refused);
    RUN_TEST(an_enable_that_is_not_a_bool_is_refused);
    RUN_TEST(a_link_with_whitespace_is_refused);
    RUN_TEST(an_uplink_through_a_foreign_opkgtun_is_allowed);
    RUN_TEST(an_uplink_through_a_configured_device_is_refused);
    RUN_TEST(an_opkg_device_above_16_is_refused);
    RUN_TEST(an_enabled_tunnel_without_sources_is_refused);
    RUN_TEST(kernel_tcp_loads_saves_and_refuses_a_non_bool);
    RUN_TEST(kernel_tcp_is_argv_affecting);
    RUN_TEST(failback_defaults_on_loads_saves_and_refuses_a_non_bool);
    RUN_TEST(failback_is_argv_affecting);
    RUN_TEST(a_desync_tunnel_ignores_node_settings);
    RUN_TEST(fingerprint_loads_saves_and_defaults_empty);
    RUN_TEST(fingerprint_safari_is_refused);
    RUN_TEST(a_fingerprint_change_restarts);
    RUN_TEST(the_tcp_port_is_3600_plus_the_device_number);
    RUN_TEST(an_opkg_tunnel_s_kernel_tcp_port_is_3600_plus_n);
    RUN_TEST(inbounds_load_and_save_back);
    RUN_TEST(no_inbounds_are_not_written);
    RUN_TEST(inbound_port_out_of_range);
    RUN_TEST(inbound_listen_any_refused);
    RUN_TEST(inbound_user_without_password);
    RUN_TEST(inbound_user_over_255);
    RUN_TEST(inbound_password_with_newline);
    RUN_TEST(inbound_node_required);
    RUN_TEST(inbound_user_with_colon);
    RUN_TEST(inbound_port_twice_on_one_listen);
    RUN_TEST(inbound_port_twice_in_one_tunnel);
    RUN_TEST(inbound_port_in_kernel_range);
    RUN_TEST(seventeen_inbounds_refused);
    RUN_TEST(inbounds_shape_is_checked);
    RUN_TEST(inbounds_change_nothing_sent_and_no_restart);
    RUN_TEST(router_policies_need_an_opkg_device);
    RUN_TEST(router_policies_default_off_and_round_trip);
    RUN_TEST(opkg_health_round_trips_when_inactive);
    RUN_TEST(opkg_health_needs_a_boolean_and_an_opkg_device);
    RUN_TEST(opkg_health_delay_requires_whole_seconds_in_range);
    RUN_TEST(opkg_health_defaults_off_for_existing_files);
    RUN_TEST(router_policies_do_not_change_the_argv);
    RUN_TEST(node_selection_defaults_and_round_trip);
    RUN_TEST(node_selection_validation_and_desync_refusals);
    RUN_TEST(latency_with_a_long_interval_derives_idle_from_it);
    RUN_TEST(an_explicit_idle_below_interval_names_idle_timeout);
    RUN_TEST(node_selection_fields_affect_argv);
    RUN_TEST(bandwidth_and_interrupt_round_trip);
    RUN_TEST(bandwidth_and_interrupt_validation_and_argv);
    RUN_TEST(bandwidth_budget_defaults_to_256_and_refuses_below_the_sample);
    RUN_TEST(an_unset_selected_interval_follows_a_short_sweep_interval);
    GREATEST_MAIN_END();
}
