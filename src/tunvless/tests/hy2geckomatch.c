#include <malloc.h>
#include <stdlib.h>
#include <string.h>

#include "hy2gecko.h"
#include "osrand.h"
#include "gecko-vec.h"
#include "unit.h"

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

void *__real_malloc(size_t n);
void __real_free(void *p);
int __real_os_rand_seed(unsigned char *out, unsigned int n);
static size_t g_live, g_peak;
static int g_no_rand;

void *__wrap_malloc(size_t n) {
    void *p = __real_malloc(n);
    if (p) g_live += malloc_usable_size(p) + sizeof(size_t);
    if (g_live > g_peak) g_peak = g_live;
    return p;
}

void __wrap_free(void *p) {
    if (p) g_live -= malloc_usable_size(p) + sizeof(size_t);
    __real_free(p);
}

int __wrap_os_rand_seed(unsigned char *out, unsigned int n) {
    return g_no_rand ? -1 : __real_os_rand_seed(out, n);
}

static struct hy2_salamander g_sal;
static struct hy2_gecko_rx g_rx;
static uint8_t g_pkt[4096];

static void packet(size_t n) {
    for (size_t i = 0; i < n; i++) g_pkt[i] = (uint8_t)(i * 7 + 3);
    g_pkt[0] = 0xc3;
}

static size_t feed(uint64_t now, const uint8_t *d, size_t n, uint8_t *out, size_t cap) {
    static uint8_t in[65536];
    size_t m = hy2_salamander_unwrap(&g_sal, in, d, n);
    return m ? hy2_gecko_accept(&g_rx, now, in, m, out, cap) : 0;
}

static void reassemble(const char *what, const unsigned char *all, const unsigned short *len, size_t parts, size_t want) {
    char b[128];
    const unsigned char *at[8];
    size_t off = 0;
    for (size_t i = 0; i < parts; i++) { at[i] = all + off; off += len[i]; }
    packet(want);
    for (int back = 0; back < 2; back++) {
        uint8_t out[4096];
        size_t early = 0, got = 0;
        for (size_t k = 0; k < parts; k++) {
            size_t i = back ? parts - 1 - k : k;
            got = feed(1000, at[i], len[i], out, sizeof out);
            if (k + 1 < parts) early += got;
        }
        snprintf(b, sizeof b, "%s%s: nothing before the last part", what, back ? " reversed" : "");
        check(b, 0, (long)early);
        snprintf(b, sizeof b, "%s%s: the length", what, back ? " reversed" : "");
        check(b, (long)want, (long)got);
        snprintf(b, sizeof b, "%s%s: the bytes", what, back ? " reversed" : "");
        check(b, 0, got == want ? memcmp(out, g_pkt, want) : -1);
        snprintf(b, sizeof b, "%s%s: no message stays open", what, back ? " reversed" : "");
        check(b, 0, (long)g_rx.open);
    }
}

static void xrays_datagrams_reassemble_to_the_packet(void) {
    reassemble("1250 at 512-1200", gk_1250_std, gk_1250_std_len, COUNT(gk_1250_std_len), 1250);
    reassemble("1250 at 100-900", gk_1250_100_900, gk_1250_100_900_len, COUNT(gk_1250_100_900_len), 1250);
    reassemble("300 at 512-1200", gk_300_std, gk_300_std_len, COUNT(gk_300_std_len), 300);
    reassemble("300 at 100-900", gk_300_100_900, gk_300_100_900_len, COUNT(gk_300_100_900_len), 300);
}

static void a_frame_has_the_references_bytes(void) {
    uint8_t out[32], want[] = { 0x80, 0xfe, 0x67, 0x01, 0x02 };
    memset(out, 0xee, sizeof out);
    uint8_t big[5 + 258 + 3];
    memset(big, 0xee, sizeof big);
    check("frame: length", 266, (long)hy2_gecko_frame(big, sizeof big, 0xfe, 6, 7, 258, (const uint8_t *)"abc", 3));
    check_mem("frame: header", want, big, 5);
    check("frame: the padding is left to the caller", 0xee, big[5]);
    check("frame: the last padding byte", 0xee, big[262]);
    check_mem("frame: chunk after the padding", "abc", big + 263, 3);
    check("frame: one byte short of room", 0, (long)hy2_gecko_frame(big, 265, 0xfe, 6, 7, 258, (const uint8_t *)"abc", 3));
    check("frame: a total of 1", 0, (long)hy2_gecko_frame(out, sizeof out, 1, 0, 1, 0, (const uint8_t *)"abc", 3));
    check("frame: a total of 9", 0, (long)hy2_gecko_frame(out, sizeof out, 1, 0, 9, 0, (const uint8_t *)"abc", 3));
    check("frame: an index past the total", 0, (long)hy2_gecko_frame(out, sizeof out, 1, 2, 2, 0, (const uint8_t *)"abc", 3));
}

static void cut_round(const char *what, size_t n, uint16_t lo, uint16_t hi) {
    static struct hy2_gecko g;
    static uint8_t dst[8 * 2100];
    char b[128];
    memset(&g, 0, sizeof g);
    g.min = lo;
    g.max = hi;
    packet(n);
    unsigned seen = 0, bad_total = 0, bad_size = 0, bad_chunk = 0, bad_header = 0, bad_id = 0, same_salt = 0, plain_pad = 0;
    size_t least = 65535, most = 0;
    for (unsigned round = 0; round < 400; round++) {
        size_t lens[8], cnt = hy2_gecko_cut(&g, &g_sal, g_pkt, n, dst, sizeof dst, lens), off = 0, src = 0;
        if (cnt < 2 || cnt > 8) { bad_total++; continue; }
        seen |= 1u << cnt;
        size_t each = n / cnt;
        const uint8_t *salt = NULL;
        for (size_t i = 0; i < cnt; i++) {
            uint8_t p[4096];
            size_t m = hy2_salamander_unwrap(&g_sal, p, dst + off, lens[i]);
            size_t chunk = i + 1 < cnt ? each : n - each * (cnt - 1);
            size_t floor = 13 + chunk > lo ? 13 + chunk : lo;
            size_t ceil = floor > hi ? floor : hi;
            if (lens[i] < floor || lens[i] > ceil) bad_size++;
            if (lens[i] < least) least = lens[i];
            if (lens[i] > most) most = lens[i];
            if (m + 8 != lens[i] || p[0] != 0x80 || p[2] != (i << 4 | cnt) || (size_t)(p[3] << 8 | p[4]) + 5 + chunk != m) bad_header++;
            else if (memcmp(p + m - chunk, g_pkt + src, chunk) != 0) bad_chunk++;
            if (p[1] != (uint8_t)(round + 1)) bad_id++;
            if (salt && !memcmp(salt, dst + off, 8)) same_salt++;
            size_t pad = m - 5 - chunk, zero = 0;
            for (size_t k = 0; k < pad; k++) zero += p[5 + k] == 0;
            if (pad >= 64 && zero > pad / 4) plain_pad++;
            salt = dst + off;
            off += lens[i];
            src += chunk;
        }
    }
    snprintf(b, sizeof b, "%s: every count from 2 to 8 and no other", what);
    check(b, 0x1fc, bad_total ? -1 : (long)seen);
    snprintf(b, sizeof b, "%s: sizes outside the range", what);
    check(b, 0, bad_size);
    snprintf(b, sizeof b, "%s: headers off", what);
    check(b, 0, bad_header);
    snprintf(b, sizeof b, "%s: chunks off", what);
    check(b, 0, bad_chunk);
    snprintf(b, sizeof b, "%s: message ids off", what);
    check(b, 0, bad_id);
    snprintf(b, sizeof b, "%s: two parts under one salt", what);
    check(b, 0, same_salt);
    snprintf(b, sizeof b, "%s: padding that is not random", what);
    check(b, 0, plain_pad);
    snprintf(b, sizeof b, "%s: the sizes reach both ends", what);
    check(b, 1, least <= lo + (size_t)(hi - lo) / 8 && most >= hi - (size_t)(hi - lo) / 8);
}

static void a_1250_byte_long_packet_is_cut_as_xray_cuts(void) {
    cut_round("cut 1250 at 512-1200", 1250, 512, 1200);
    cut_round("cut 1250 at 100-900", 1250, 100, 900);
    static struct hy2_gecko g = { .min = 100, .max = 200 };
    static uint8_t dst[8 * 2100];
    size_t lens[8], cnt = 0;
    packet(1250);
    for (int i = 0; i < 1000 && cnt != 2; i++) cnt = hy2_gecko_cut(&g, &g_sal, g_pkt, 1250, dst, sizeof dst, lens);
    check("cut past the largest size: two parts", 2, (long)cnt);
    check("cut past the largest size: no padding", 638, (long)lens[0]);
    check("cut past the largest size: no padding on the last", 638, (long)lens[1]);
}

static void a_cut_that_cannot_be_written_writes_nothing(void) {
    struct hy2_gecko g = { .min = 512, .max = 1200 };
    static uint8_t dst[8 * 2100];
    size_t lens[8];
    packet(1250);
    check("cut without room", 0, (long)hy2_gecko_cut(&g, &g_sal, g_pkt, 1250, dst, 1275, lens));
    g_no_rand = 1;
    check("cut without randomness", 0, (long)hy2_gecko_cut(&g, &g_sal, g_pkt, 1250, dst, sizeof dst, lens));
    g_no_rand = 0;
}

static size_t part(uint64_t now, uint8_t msg, unsigned idx, unsigned total, const char *s, uint8_t *out) {
    uint8_t f[4096];
    size_t n = strlen(s);
    f[0] = 0x80;
    f[1] = msg;
    f[2] = (uint8_t)(idx << 4 | total);
    f[3] = f[4] = 0;
    memcpy(f + 5, s, n);
    return hy2_gecko_accept(&g_rx, now, f, 5 + n, out, 4096);
}

static void a_duplicate_chunk_is_dropped(void) {
    uint8_t out[4096];
    check("duplicate: the first", 0, (long)part(1, 9, 0, 2, "aa", out));
    check("duplicate: the same index again", 0, (long)part(1, 9, 0, 2, "zz", out));
    check("duplicate: the rest completes it", 4, (long)part(1, 9, 1, 2, "bb", out));
    check_mem("duplicate: the first copy is used", "aabb", out, 4);
}

static void an_empty_chunk_counts(void) {
    uint8_t out[4096];
    check("empty chunk: held", 0, (long)part(1, 10, 0, 2, "", out));
    check("empty chunk: completes", 2, (long)part(1, 10, 1, 2, "ok", out));
    check_mem("empty chunk: the bytes", "ok", out, 2);
}

static void a_ninth_open_message_is_refused(void) {
    uint8_t out[4096];
    for (unsigned i = 0; i < 9; i++) (void)part(5, (uint8_t)i, 0, 2, "aa", out);
    check("nine messages: eight are open", 8, (long)g_rx.open);
    check("nine messages: the ninth was refused", 0, (long)part(5, 8, 1, 2, "bb", out));
    check("nine messages: the first is whole", 4, (long)part(5, 0, 1, 2, "bb", out));
    check("nine messages: a place is free again", 0, (long)part(5, 8, 0, 2, "cc", out));
    check("nine messages: and works", 4, (long)part(5, 8, 1, 2, "dd", out));
    hy2_gecko_clear(&g_rx);
    check("cleared: none open", 0, (long)g_rx.open);
}

static void a_message_older_than_8_s_is_forgotten(void) {
    uint8_t out[4096];
    (void)part(1000, 1, 0, 2, "aa", out);
    check("7999 ms: still whole", 4, (long)part(8999, 1, 1, 2, "bb", out));
    (void)part(1000, 1, 0, 2, "aa", out);
    check("8000 ms: forgotten", 0, (long)part(9000, 1, 1, 2, "bb", out));
    check("8000 ms: the late part opened a new one", 1, (long)g_rx.open);
    hy2_gecko_expire(&g_rx, 16999);
    check("expire: 7999 ms later it stays", 1, (long)g_rx.open);
    hy2_gecko_expire(&g_rx, 17000);
    check("expire: 8000 ms later it goes", 0, (long)g_rx.open);
}

static void a_total_of_1_or_9_is_refused(void) {
    uint8_t out[4096];
    check("total 1", 0, (long)part(1, 1, 0, 1, "aa", out));
    check("total 0", 0, (long)part(1, 1, 0, 0, "aa", out));
    for (unsigned i = 0; i < 9; i++) (void)part(1, 2, i, 9, "aa", out);
    check("an index past the total", 0, (long)part(1, 3, 2, 2, "aa", out));
    check("none of them opened a message", 0, (long)g_rx.open);
}

static void a_changed_total_is_dropped(void) {
    uint8_t out[4096];
    (void)part(1, 4, 0, 2, "aa", out);
    check("changed total: dropped", 0, (long)part(1, 4, 1, 3, "zz", out));
    check("changed total: the message goes on", 4, (long)part(1, 4, 1, 2, "bb", out));
    check_mem("changed total: its bytes", "aabb", out, 4);
}

static void a_broken_frame_is_dropped(void) {
    uint8_t out[64], f[7] = { 0x80, 1, 0x02, 0, 0, 'a', 'b' };
    check("four bytes", 0, (long)hy2_gecko_accept(&g_rx, 1, f, 4, out, sizeof out));
    f[4] = 3;
    check("padding past the end", 0, (long)hy2_gecko_accept(&g_rx, 1, f, 7, out, sizeof out));
    f[4] = 0;
    f[0] = 0x40;
    check("no fragment bit", 0, (long)hy2_gecko_accept(&g_rx, 1, f, 7, out, sizeof out));
    check("broken frames open nothing", 0, (long)g_rx.open);
    f[0] = 0xff;
    f[4] = 2;
    (void)hy2_gecko_accept(&g_rx, 1, f, 7, out, sizeof out);
    f[2] = 0x12;
    f[4] = 1;
    check("the low bits of the marker mean nothing", 1, (long)hy2_gecko_accept(&g_rx, 1, f, 7, out, sizeof out));
    check("only the bytes after the padding", 'b', out[0]);
}

static void a_hostile_sender_cannot_grow_the_memory(void) {
    static uint8_t f[65536], out[65536];
    memset(f, 0x55, sizeof f);
    f[0] = 0x80;
    f[3] = f[4] = 0;
    size_t base = g_live, whole = 0;
    g_peak = g_live;
    for (unsigned msg = 0; msg < 256; msg++)
        for (unsigned i = 0; i < 7; i++) {
            f[1] = (uint8_t)msg;
            f[2] = (uint8_t)(i << 4 | 8);
            whole += hy2_gecko_accept(&g_rx, 1, f, i % 2 ? 5 + 2048 : sizeof f, out, sizeof out);
            whole += hy2_gecko_accept(&g_rx, 1, f, 5 + 292, out, sizeof out);
        }
    check("hostile: no message", 0, (long)whole);
    check("hostile: eight open", 8, (long)g_rx.open);
    check("hostile: the memory stays under 20000 bytes", 1, g_peak - base < 20000);
    printf("     peak: %zu\n", g_peak - base);
    hy2_gecko_expire(&g_rx, 8001);
    check("hostile: all given back after 8 s", (long)base, (long)g_live);
}

static void a_message_may_be_2048_bytes_and_no_more(void) {
    static uint8_t f[4096], out[4096];
    for (int over = 0; over < 2; over++) {
        f[0] = 0x80;
        f[1] = 7;
        f[2] = 0x02;
        f[3] = f[4] = 0;
        (void)hy2_gecko_accept(&g_rx, 1, f, 5 + 1024, out, sizeof out);
        f[2] = 0x12;
        check(over ? "2049 bytes" : "2048 bytes", over ? 0 : 2048,
              (long)hy2_gecko_accept(&g_rx, 1, f, 5 + 1024 + (size_t)over, out, sizeof out));
        hy2_gecko_clear(&g_rx);
    }
    (void)hy2_gecko_accept(&g_rx, 1, f, 5 + 1024, out, sizeof out);
    f[2] = 0x02;
    check("no room for the whole", 0, (long)hy2_gecko_accept(&g_rx, 1, f, 5 + 1024, out, 2047));
    check("no room for the whole: nothing stays open", 0, (long)g_rx.open);
}

int main(void) {
    hy2_salamander_init(&g_sal, "p4ssw0rd");
    a_frame_has_the_references_bytes();
    size_t base = g_live;
    xrays_datagrams_reassemble_to_the_packet();
    a_1250_byte_long_packet_is_cut_as_xray_cuts();
    a_cut_that_cannot_be_written_writes_nothing();
    a_duplicate_chunk_is_dropped();
    an_empty_chunk_counts();
    a_ninth_open_message_is_refused();
    a_message_older_than_8_s_is_forgotten();
    a_total_of_1_or_9_is_refused();
    a_changed_total_is_dropped();
    a_broken_frame_is_dropped();
    a_message_may_be_2048_bytes_and_no_more();
    a_hostile_sender_cannot_grow_the_memory();
    check("nothing is left allocated", (long)base, (long)g_live);
    return unit_done("hy2geckomatch");
}
