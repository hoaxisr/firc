#include <stdlib.h>
#include <sys/stat.h>

#include "unit.h"
#include "../src/lib/atomicfile.h"
#include "../src/tunnel/bwmem.h"

#define DAY 20000u
#define WALL ((uint64_t)DAY * 86400u)
#define MONO 5000000ull
#define BUDGET 1000ull

static char g_dir[] = "/tmp/bwmemmatch-XXXXXX";
static char g_path[64];
static struct bwmem g_m, g_l;

static const uint8_t one_file[55] = {
    0x42, 0x57, 0x56, 0x4d, 0x01, 0x00, 0x20, 0x4e, 0x00, 0x00, 0x05, 0x04, 0x03, 0x02, 0x01, 0x00,
    0x00, 0x00, 0x05, 0x04, 0x03, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x88, 0x77,
    0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0xa8, 0x2d, 0xff, 0x66, 0x00, 0x00, 0x00, 0x00, 0xd5, 0x07,
    0x00, 0x00, 0x05, 0xe2, 0xff, 0x7f, 0x21,
};

static void fill(uint64_t at_ms) {
    memset(&g_m, 0, sizeof g_m);
    g_m.day = DAY;
    g_m.spent = 0x0102030405ull;
    g_m.rechecked = 0x02030405ull;
    bwmem_put(&g_m, &(struct bwmem_ent){ 0x1122334455667788ull, at_ms, 200.5, BWMEM_ADMITTED | BWMEM_RATE_LIMITED }, MONO);
}

static void save(uint64_t wall_s) {
    uint8_t b[BWMEM_FILE_MAX];
    size_t n = bwmem_encode(&g_m, g_m.spent, wall_s, MONO, b);
    check("save", 0, atomicfile_write(g_path, b, n));
}

static void the_file_is_little_endian_on_every_target(void) {
    uint8_t b[BWMEM_FILE_MAX];
    fill(MONO - 600000);
    size_t n = bwmem_encode(&g_m, g_m.spent, WALL, MONO, b);
    check("layout: size", (long)sizeof one_file, (long)n);
    check("layout: bytes", 0, memcmp(b, one_file, sizeof one_file));
}

static void a_file_round_trips_verdicts_and_budget(void) {
    check("write", 0, atomicfile_write(g_path, one_file, sizeof one_file));
    check("round trip: loads", 0, bwmem_load(&g_l, g_path, WALL, MONO, BUDGET));
    check("round trip: day", DAY, g_l.day);
    check("round trip: spent", 1, g_l.spent == 0x0102030405ull && g_l.rechecked == 0x02030405ull);
    const struct bwmem_ent *e = bwmem_find(&g_l, 0x1122334455667788ull);
    check("round trip: entry", 1, e && e->mbps == 200.5 && e->flags == (BWMEM_ADMITTED | BWMEM_RATE_LIMITED));
    check("round trip: age kept", 1, e && e->at_ms == MONO - 600000);
}

static void a_verdict_older_than_the_uptime_keeps_its_age(void) {
    fill(MONO - 600000);
    save(WALL);
    check("reboot: loads", 0, bwmem_load(&g_l, g_path, WALL, 1000, BUDGET));
    const struct bwmem_ent *e = bwmem_find(&g_l, 0x1122334455667788ull);
    check("reboot: 600 s old at 1 s of uptime", 1, e && 1000 - e->at_ms == 600000);
}

static void a_bad_crc_loads_empty_with_the_budget_spent(void) {
    uint8_t b[sizeof one_file];
    memcpy(b, one_file, sizeof b);
    b[40] ^= 1;
    atomicfile_write(g_path, b, sizeof b);
    check("bad crc: refused", -1, bwmem_load(&g_l, g_path, WALL, MONO, BUDGET));
    check("bad crc: no verdicts", 0, (long)g_l.n);
    check("bad crc: budget spent today", 1, g_l.spent == BUDGET && g_l.day == DAY);
}

static void a_short_file_loads_empty_with_the_budget_spent(void) {
    atomicfile_write(g_path, one_file, 20);
    check("short: refused", -1, bwmem_load(&g_l, g_path, WALL, MONO, BUDGET));
    check("short: budget spent", 1, g_l.spent == BUDGET);
}

static void a_file_that_cannot_be_read_counts_as_spent(void) {
    check("dir: refused", -1, bwmem_load(&g_l, g_dir, WALL, MONO, BUDGET));
    check("dir: budget spent", 1, g_l.spent == BUDGET);
}

static void a_missing_file_is_fresh(void) {
    unlink(g_path);
    check("missing: fresh", 0, bwmem_load(&g_l, g_path, WALL, MONO, BUDGET));
    check("missing: empty", 1, g_l.n == 0 && g_l.spent == 0 && g_l.day == DAY);
}

static void the_key_ignores_the_name_and_follows_the_uplink(void) {
    uint64_t k = bwmem_key("vless://id@h:443?type=tcp#a", "wg0");
    check("key: FNV-1a 64 of link, 0, uplink", 1, k == 0xfb9d0ac35d565927ull);
    check("key: a renamed node", 1, k == bwmem_key("vless://id@h:443?type=tcp#other", "wg0"));
    check("key: another uplink", 1, k != bwmem_key("vless://id@h:443?type=tcp#a", "wg1"));
    check("key: another node", 1, k != bwmem_key("vless://id@h:444?type=tcp#a", "wg0"));
    check("key: link and uplink do not run together", 1, bwmem_key("ab", "c") != bwmem_key("a", "bc"));
}

static void a_greater_day_resets_spent(void) {
    fill(MONO);
    save(WALL);
    check("next day: loads", 0, bwmem_load(&g_l, g_path, WALL + 86400, MONO, BUDGET));
    check("next day: nothing spent", 1, g_l.spent == 0 && g_l.rechecked == 0 && g_l.day == DAY + 1);
    check("next day: the verdict stays", 1, (long)g_l.n);
}

static void an_earlier_day_never_resets_spent(void) {
    fill(MONO);
    save(WALL);
    check("clock back: loads", 0, bwmem_load(&g_l, g_path, WALL - 1, MONO, BUDGET));
    check("clock back: still spent", 1, g_l.spent == 0x0102030405ull && g_l.day == DAY);
    check("clock back: same day never rolls", 0, bwmem_roll(&g_l, WALL + 86399, 0));
}

static void a_future_stamp_counts_as_age_zero_and_a_far_future_one_is_dropped(void) {
    fill(MONO);
    bwmem_put(&g_m, &(struct bwmem_ent){ 7, MONO - 86400000ull, 1.0, 0 }, MONO);
    save(WALL + 2 * 86400);
    bwmem_load(&g_l, g_path, WALL, MONO, BUDGET);
    const struct bwmem_ent *e = bwmem_find(&g_l, 7);
    check("future: a day ahead is age zero", 1, e && e->at_ms == MONO);
    check("future: more than a day ahead is dropped", 1, !bwmem_find(&g_l, 0x1122334455667788ull));
}

static void a_clock_behind_the_file_keeps_its_verdicts(void) {
    fill(MONO - 600000);
    bwmem_put(&g_m, &(struct bwmem_ent){ 7, MONO - 172800000ull, 1.0, 0 }, MONO);
    save(WALL + 50000);
    check("no clock: loads", 0, bwmem_load(&g_l, g_path, 100, MONO, BUDGET));
    const struct bwmem_ent *a = bwmem_find(&g_l, 0x1122334455667788ull), *b = bwmem_find(&g_l, 7);
    check("no clock: a verdict of the file's day is new", 1, a && a->at_ms == MONO);
    check("no clock: an older one is as old as that day's start tells", 1, b && MONO - b->at_ms == 122800000ull);
    check("no clock: still spent", 1, g_l.spent == 0x0102030405ull && g_l.day == DAY);
}

static void a_file_written_by_a_clock_behind_its_day_keeps_its_verdicts(void) {
    fill(MONO - 600000);
    save(100);
    check("written with no clock: loads", 0, bwmem_load(&g_l, g_path, WALL + 3600, MONO, BUDGET));
    const struct bwmem_ent *e = bwmem_find(&g_l, 0x1122334455667788ull);
    check("written with no clock: aged from its day's start", 1, e && MONO - e->at_ms == 4200000ull);
}

static void a_forced_roll_takes_the_clocks_day(void) {
    fill(MONO);
    g_m.rechecked = 7;
    check("forced: a day ahead of the clock does not roll by itself", 0, bwmem_roll(&g_m, WALL - 864000, 0));
    check("forced: rolls", 1, bwmem_roll(&g_m, WALL - 864000, 1));
    check("forced: the clock's day, nothing spent", 1, g_m.day == DAY - 10 && g_m.spent == 0 && g_m.rechecked == 0);
}

static void the_recheck_share_is_never_more_than_the_spending(void) {
    fill(MONO);
    g_m.rechecked = g_m.spent + 1;
    save(WALL);
    check("share: loads", 0, bwmem_load(&g_l, g_path, WALL, MONO, BUDGET));
    check("share: held to the spending", 1, g_l.rechecked == g_l.spent);
}

static void a_full_memory_forgets_its_oldest_verdict(void) {
    memset(&g_m, 0, sizeof g_m);
    for (uint64_t k = 1; k <= BWMEM_MAX; k++)
        bwmem_put(&g_m, &(struct bwmem_ent){ k, MONO - (k == 40 ? 9000 : k), 1.0, 0 }, MONO);
    bwmem_put(&g_m, &(struct bwmem_ent){ 9999, MONO, 1.0, 0 }, MONO);
    check("full: size", BWMEM_MAX, (long)g_m.n);
    check("full: the oldest went", 1, !bwmem_find(&g_m, 40) && bwmem_find(&g_m, 9999) && bwmem_find(&g_m, 1));
    g_m.day = DAY;
    save(WALL);
    check("full: loads", 0, bwmem_load(&g_l, g_path, WALL, MONO, BUDGET));
    check("full: every verdict is back", BWMEM_MAX, (long)g_l.n);
}

static void a_node_without_a_key_is_not_kept(void) {
    memset(&g_m, 0, sizeof g_m);
    bwmem_put(&g_m, &(struct bwmem_ent){ 0, MONO, 1.0, 0 }, MONO);
    check("no key: not kept", 1, g_m.n == 0 && !bwmem_find(&g_m, 0));
}

int main(void) {
    if (!mkdtemp(g_dir)) return 1;
    snprintf(g_path, sizeof g_path, "%s/a.bw", g_dir);
    the_file_is_little_endian_on_every_target();
    a_file_round_trips_verdicts_and_budget();
    a_verdict_older_than_the_uptime_keeps_its_age();
    a_bad_crc_loads_empty_with_the_budget_spent();
    a_short_file_loads_empty_with_the_budget_spent();
    a_file_that_cannot_be_read_counts_as_spent();
    a_missing_file_is_fresh();
    the_key_ignores_the_name_and_follows_the_uplink();
    a_greater_day_resets_spent();
    an_earlier_day_never_resets_spent();
    a_future_stamp_counts_as_age_zero_and_a_far_future_one_is_dropped();
    a_clock_behind_the_file_keeps_its_verdicts();
    a_file_written_by_a_clock_behind_its_day_keeps_its_verdicts();
    a_forced_roll_takes_the_clocks_day();
    the_recheck_share_is_never_more_than_the_spending();
    a_full_memory_forgets_its_oldest_verdict();
    a_node_without_a_key_is_not_kept();
    unlink(g_path);
    rmdir(g_dir);
    return unit_done("bwmemmatch");
}
