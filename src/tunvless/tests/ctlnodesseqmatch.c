#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "unit.h"
#include "ctlnodes.h"

static int g_clear, g_epoch, g_up, g_down;
static uint64_t g_seq[8];
static int g_seq_n;
static char g_tok[32];

static int on_select(const int *sel, size_t n) { (void)sel; (void)n; return 0; }
static void on_ack(const struct ctln_ack *a) { (void)a; }
static void on_pins_full(void) {}
static void on_map_ack(int count) { (void)count; }
static int on_wake(const int *idx, size_t n) { (void)idx; (void)n; return 0; }
static void on_epoch(const char *token) {
    g_epoch++;
    snprintf(g_tok, sizeof g_tok, "%s", token);
}
static void on_clear(void) { g_clear++; }
static void on_fallback(int up) {
    if (up) g_up++;
    else g_down++;
}
static void on_refused(size_t line, const char *code, const char *why) {
    (void)line; (void)code; (void)why;
}
static int on_svc(int interval_s, const char *const *urls, size_t n) {
    (void)interval_s; (void)urls; (void)n;
    return 0;
}
static void on_clear_seq(uint64_t seq) {
    if (g_seq_n < 8) g_seq[g_seq_n++] = seq;
}

static void feed(const char *text) {
    FILE *f = fmemopen((void *)text, strlen(text), "r");
    if (!f) return;
    ctln_read(f);
    fclose(f);
}

int main(void) {
    struct ctln_hooks h = { on_select, on_ack, on_pins_full, 2000, on_map_ack, on_wake,
                            on_epoch, on_clear, on_fallback, on_refused, on_svc };
    memset(&g_clear, 0, sizeof g_clear);
    (void)h;
    /* ctln_read uses the hooks copied by ctln_start; this test checks only
     * the parser's seq hook, which is independent of the resolver thread. */
    ctlnodes_set_clear_seq_hook(on_clear_seq);
    feed("clear\n"
         "clear 42\n"
         "clear 0\n"
         "clear 18446744073709551615\n"
         "clear 18446744073709551616\n"
         "clear -1\n"
         "clear +2\n"
         "clear 2x\n"
         "clear \n"
         "clear 007\n"
         "clear 8\n");
    check("clear seq hook parses strict decimal", 5, g_seq_n);
    check("clear seq 42", 42, (long)g_seq[0]);
    check("clear seq 0", 0, (long)g_seq[1]);
    check("clear seq UINT64_MAX", 1, g_seq[2] == UINT64_MAX);
    check("clear seq leading zeros accepted", 7, (long)g_seq[3]);
    check("clear seq after reset continues", 8, (long)g_seq[4]);
    ctlnodes_set_clear_seq_hook(NULL);
    feed("clear 99\n");
    check("clear seq hook NULL ignores", 5, g_seq_n);
    (void)on_clear;
    (void)on_epoch;
    (void)on_fallback;
    (void)g_tok;
    return unit_done("ctlnodesseqmatch");
}
