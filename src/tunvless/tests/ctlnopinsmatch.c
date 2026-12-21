#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "unit.h"
#include "../src/proto/transport/trdial.c"
#include "../src/ctlnodes.h"

static int g_svc_calls, g_clears;

static int on_select(const int *sel, size_t n) {
    (void)sel;
    (void)n;
    return 0;
}

static void on_ack(const struct ctln_ack *a) { (void)a; }

static int on_svc(int interval_s, const char *const *urls, size_t n) {
    (void)interval_s;
    (void)urls;
    (void)n;
    g_svc_calls++;
    return 0;
}

static void on_clear(void) { g_clears++; }

static char g_err[4096];

static void read_text(const char *text) {
    char path[] = "/tmp/ctlnopins-XXXXXX";
    int efd = mkstemp(path);
    unlink(path);
    int saved = dup(2);
    dup2(efd, 2);
    FILE *f = fmemopen((void *)text, strlen(text), "r");
    ctln_read(f);
    fclose(f);
    fflush(stderr);
    dup2(saved, 2);
    close(saved);
    ssize_t k = pread(efd, g_err, sizeof g_err - 1, 0);
    g_err[k > 0 ? k : 0] = 0;
    close(efd);
}

static int count_in(const char *hay, const char *needle) {
    int n = 0;
    for (const char *q = hay; (q = strstr(q, needle)) != NULL; q++) n++;
    return n;
}

int main(void) {
    static const struct ctln_hooks h = { .select = on_select, .ack = on_ack, .resolve_ms = 2000, .svc = on_svc, .clear = on_clear };
    check("started", 0, ctln_start(&h));
    read_text("pinall\nsvc 600\nhttps://x.example/\n\nclear\npins\nclear\nb.test -\n\nclear\n");
    check("no_pins_hook: one unknown command warn per verb", 2, count_in(g_err, "unknown command"));
    check("no_pins_hook: a body line named svc never reaches the svc verb", 0, g_svc_calls);
    check("no_pins_hook: the bodies are consumed, the verbs outside them are read", 2, g_clears);
    read_text("pins\nb.test -\n");
    check("no_pins_hook: a body cut by eof is not read as commands", 1, count_in(g_err, "unknown command"));
    return unit_done("ctlnopinsmatch");
}
