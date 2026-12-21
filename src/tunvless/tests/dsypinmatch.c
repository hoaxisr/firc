#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "unit.h"
#include "../src/desync/dsypin.h"
#include "../src/desync/dsystrat.h"

static char g_lost[1024];

int dsystrat_find(enum dsy_proto p, const char *id) {
    (void)p;
    if (!strcmp(id, "none")) return 0;
    if (!strcmp(id, "user:seven")) return 62;
    int n;
    char tail;
    if (sscanf(id, "golden:%d%c", &n, &tail) == 1 || sscanf(id, "quic:%d%c", &n, &tail) == 1) return n;
    return -1;
}

void ctl_emit_pinlost(const char *id, const char *proto) {
    size_t used = strlen(g_lost);
    snprintf(g_lost + used, sizeof g_lost - used, "{\"type\":\"pinlost\",\"id\":\"%s\",\"proto\":\"%s\"}\n", id, proto);
}

static char g_err[4096];

static int feed(const char *body, int all) {
    char path[] = "/tmp/dsypinmatch-XXXXXX";
    int efd = mkstemp(path);
    unlink(path);
    int saved = dup(2);
    dup2(efd, 2);
    FILE *f = fmemopen((void *)body, strlen(body), "r");
    char *line = NULL;
    size_t cap = 0;
    int n = dsypin_read_cmd(f, &line, &cap, all);
    free(line);
    fclose(f);
    fflush(stderr);
    dup2(saved, 2);
    close(saved);
    ssize_t k = pread(efd, g_err, sizeof g_err - 1, 0);
    g_err[k > 0 ? k : 0] = 0;
    close(efd);
    return n;
}

static int look(const char *name, int *tcp, int *quic) {
    uint8_t t = 0, q = 0;
    int r = dsypin_lookup(name, &t, &q);
    *tcp = t;
    *quic = q;
    return r;
}

static void a_line_is_found_by_exact_name(void) {
    int t, q;
    check("exact: one line taken", 1, feed("cut7.test tcp=user:seven quic=quic:1\n\n", 1));
    check("exact: found", 1, look("cut7.test", &t, &q));
    check("exact: tcp slot", 62, t);
    check("exact: quic slot", 1, q);
    check("exact: a subdomain is not found", 0, look("www.cut7.test", &t, &q));
    check("exact: a prefix is not found", 0, look("cut7.tes", &t, &q));
    check("exact: the lookup folds case", 1, look("CUT7.Test", &t, &q));
}

static void an_unset_proto_is_auto(void) {
    int t, q;
    check("auto: one line taken", 1, feed("q.test quic=quic:2\n\n", 1));
    check("auto: found", 1, look("q.test", &t, &q));
    check("auto: tcp unset", DSYPIN_AUTO, t);
    check("auto: quic slot", 2, q);
}

static void pins_changes_and_forgets(void) {
    int t, q;
    feed("keep.test tcp=golden:9\nq.test quic=quic:2\n\n", 1);
    check("pins: two names before", 2, (int)dsypin_count());
    check("pins: change taken", 1, feed("q.test tcp=golden:3\n\n", 0));
    check("pins: a changed name is not a new one", 2, (int)dsypin_count());
    look("q.test", &t, &q);
    check("pins: tcp replaced", 3, t);
    check("pins: the unnamed proto becomes auto", DSYPIN_AUTO, q);
    check("pins: forget taken", 1, feed("q.test -\n\n", 0));
    check("pins: forgotten", 0, look("q.test", &t, &q));
    check("pins: the count follows the forget", 1, (int)dsypin_count());
    check("pins: a new name taken", 1, feed("n.test tcp=golden:4\n\n", 0));
    check("pins: the count follows the add", 2, (int)dsypin_count());
    check("pins: other names kept", 1, look("keep.test", &t, &q));
    check("pins: the kept tcp slot", 9, t);
}

static void pinall_replaces(void) {
    int t, q;
    feed("a.test tcp=golden:1\nb.test tcp=golden:2\n\n", 1);
    check("pinall: count of two", 2, (int)dsypin_count());
    check("pinall: one other name", 1, feed("c.test tcp=golden:3\n\n", 1));
    check("pinall: first gone", 0, look("a.test", &t, &q));
    check("pinall: second gone", 0, look("b.test", &t, &q));
    check("pinall: the new one found", 1, look("c.test", &t, &q));
    check("pinall: count of one", 1, (int)dsypin_count());
    check("pinall: a forget line counts as taken", 1, feed("d.test -\n\n", 1));
    check("pinall: and stores nothing", 0, (int)dsypin_count());
    feed("c.test tcp=golden:3\n\n", 1);
    check("pinall: empty takes nothing", 0, feed("\n", 1));
    check("pinall: empty clears", 0, (int)dsypin_count());
    check("pinall: the cleared name is gone", 0, look("c.test", &t, &q));
}

static void a_forget_after_a_line_in_pinall_removes_it(void) {
    int t, q;
    check("pinall forget: all three lines taken", 3, feed("a.test tcp=golden:1\nb.test tcp=golden:2\na.test -\n\n", 1));
    check("pinall forget: the forgotten name is gone", 0, look("a.test", &t, &q));
    check("pinall forget: the other stays", 1, look("b.test", &t, &q));
    check("pinall forget: count of one", 1, (int)dsypin_count());
    check("pinall forget: a line after a forget comes back", 3, feed("a.test -\na.test tcp=golden:5\nc.test -\n\n", 1));
    check("pinall forget: and is found", 1, look("a.test", &t, &q));
    check("pinall forget: with its slot", 5, t);
}

static void an_unloaded_id_is_lost_and_reported_once(void) {
    int t, q;
    g_lost[0] = 0;
    check("lost: two lines taken", 2, feed("x.test tcp=user:gone\ny.test tcp=user:gone\n\n", 1));
    look("x.test", &t, &q);
    check("lost: first is lost", DSYPIN_LOST, t);
    look("y.test", &t, &q);
    check("lost: second is lost", DSYPIN_LOST, t);
    check_str("lost: one event", "{\"type\":\"pinlost\",\"id\":\"user:gone\",\"proto\":\"tcp\"}\n", g_lost);
    feed("z.test tcp=user:gone quic=user:gone\n\n", 0);
    check_str("lost: once per proto and id", "{\"type\":\"pinlost\",\"id\":\"user:gone\",\"proto\":\"tcp\"}\n"
              "{\"type\":\"pinlost\",\"id\":\"user:gone\",\"proto\":\"quic\"}\n", g_lost);
}

static void the_conflict_mark_is_a_clash_without_an_event(void) {
    int t, q;
    g_lost[0] = 0;
    check("mark: taken", 1, feed("x.test tcp=!\n\n", 1));
    look("x.test", &t, &q);
    check("mark: a clash", DSYPIN_CLASH, t);
    check("mark: the other proto is auto", DSYPIN_AUTO, q);
    check_str("mark: no event", "", g_lost);
}

static void malformed_lines_are_left_out(void) {
    char name254[300];
    memset(name254, 'a', 254);
    memcpy(name254 + 254, " tcp=golden:1\n\n", 16);
    char body[700];
    snprintf(body, sizeof body,
             "Cut7.test tcp=golden:1\nx.test\nx.test quic=quic:1 tcp=golden:1\n"
             "x.test tcp=golden:1 tcp=golden:2\nx.test tcp=\nx.test speed=1\n%s", name254);
    check("malformed: none taken", 0, feed(body, 1));
    check("malformed: counted", 1, strstr(g_err, "7 malformed lines left out") != NULL);
    check("malformed: one warn", 1, strstr(g_err, "tunvless[warn]") == g_err && strstr(g_err + 1, "tunvless[warn]") == NULL);
    check("malformed: nothing stored", 0, (int)dsypin_count());
}

static void a_command_cut_by_eof_is_dropped(void) {
    feed("old.test tcp=golden:1\n\n", 1);
    check("eof: dropped", -1, feed("new.test tcp=golden:2\n", 1));
    check("eof: the table is untouched", 1, (int)dsypin_count());
    int t, q;
    check("eof: the old name stays", 1, look("old.test", &t, &q));
    check("eof: warned", 1, strstr(g_err, "closed in the middle of a pinall command") != NULL);
}

static void lines_over_4096_are_left_out(void) {
    size_t cap = 4100 * 24;
    char *body = malloc(cap);
    size_t used = 0;
    for (int i = 0; i < 4097; i++) used += (size_t)snprintf(body + used, cap - used, "h%d.test tcp=golden:1\n", i);
    snprintf(body + used, cap - used, "\n");
    check("4096: taken", 4096, feed(body, 1));
    check("4096: stored", 4096, (int)dsypin_count());
    int t, q;
    check("4096: the 4097th is left out", 0, look("h4096.test", &t, &q));
    check("4096: the 4096th is kept", 1, look("h4095.test", &t, &q));
    check("4096: warned", 1, strstr(g_err, "the lines after that are left out") != NULL);
    free(body);
}

static void an_applied_command_says_its_rows(void) {
    feed("a.test tcp=golden:1\nb.test tcp=golden:2\nc.test tcp=golden:3\n\n", 1);
    check_str("rows: pinall", "tunvless[debug]: pinall applied, rows: 3\n", g_err);
    feed("a.test -\nd.test tcp=golden:4\nb.test -\n\n", 0);
    check_str("rows: pins", "tunvless[debug]: pins applied, rows: 2\n", g_err);
    check("rows: a cut command is dropped", -1, feed("e.test tcp=golden:5\n", 0));
    check("rows: and says nothing", 0, strstr(g_err, "applied") != NULL);
}

int main(void) {
    a_line_is_found_by_exact_name();
    an_unset_proto_is_auto();
    pins_changes_and_forgets();
    pinall_replaces();
    a_forget_after_a_line_in_pinall_removes_it();
    an_unloaded_id_is_lost_and_reported_once();
    the_conflict_mark_is_a_clash_without_an_event();
    an_applied_command_says_its_rows();
    malformed_lines_are_left_out();
    a_command_cut_by_eof_is_dropped();
    lines_over_4096_are_left_out();
    return unit_done("dsypinmatch");
}
