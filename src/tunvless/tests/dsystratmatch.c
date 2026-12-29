#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "unit.h"
#include "dsy-files.h"
#include "../src/desync/dsyblob.h"
#include "../src/desync/dsystrat.h"

#define WITH_FILE "--blob=x:@/a/own.bin --lua-desync=fake:blob=x:tcp_md5 --lua-desync=multisplit:pos=2"

static int reads_fail;
ssize_t __real_read(int fd, void *b, size_t n);
ssize_t __wrap_read(int fd, void *b, size_t n);

ssize_t __wrap_read(int fd, void *b, size_t n) {
    if (!reads_fail) return __real_read(fd, b, n);
    errno = EIO;
    return -1;
}

static int names_left = -1;
struct dirent *__real_readdir(DIR *d);
struct dirent *__wrap_readdir(DIR *d);

struct dirent *__wrap_readdir(DIR *d) {
    if (names_left < 0) return __real_readdir(d);
    if (names_left-- > 0) return __real_readdir(d);
    names_left = 0;
    errno = EIO;
    return NULL;
}

static void put(const char *dir, const char *name, const char *text) {
    char path[256];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    FILE *f = fopen(path, "w");
    if (!f) return;
    fputs(text, f);
    fclose(f);
}

static void drop(const char *dir) {
    char cmd[300];
    snprintf(cmd, sizeof cmd, "rm -rf '%s'", dir);
    if (system(cmd) != 0) check("cleanup", 0, -1);
}

static const char *id_of(enum dsy_proto p, int slot) {
    static char out[64];
    if (dsystrat_id(p, slot, out, sizeof out) != 0) return "<refused>";
    return out;
}

static int two_users(char *dir) {
    if (!mkdtemp(dir)) return -1;
    put(dir, "beta-2", "--lua-desync=multisplit:pos=1,9");
    put(dir, "alpha", "--lua-desync=multisplit:pos=7");
    put(dir, "Upper", "--lua-desync=multisplit:pos=3");
    put(dir, "broken", "--lua-desync=rst:urp=1");
    return 0;
}

static void ids_of_every_kind(void) {
    char dir[] = "/tmp/dsystratXXXXXX";
    if (two_users(dir)) {
        check("mkdtemp", 0, -1);
        return;
    }
    check("load two users", 2, dsystrat_load_dir(dir));
    check("strategies of both protocols", 68, dsystrat_count());
    check_str("tcp 0", "none", id_of(DSY_TCP, 0));
    check_str("tcp 1", "golden:1", id_of(DSY_TCP, 1));
    check_str("tcp 45", "golden:45", id_of(DSY_TCP, 45));
    check_str("tcp 46", "silver:1", id_of(DSY_TCP, 46));
    check_str("tcp 61", "silver:16", id_of(DSY_TCP, 61));
    check_str("tcp 62", "silver:17", id_of(DSY_TCP, 62));
    check_str("tcp 63", "silver:18", id_of(DSY_TCP, 63));
    check_str("tcp 64", "silver:19", id_of(DSY_TCP, 64));
    check_str("tcp 65", "silver:20", id_of(DSY_TCP, 65));
    check_str("tcp 66", "user:alpha", id_of(DSY_TCP, 66));
    check_str("tcp 67", "user:beta-2", id_of(DSY_TCP, 67));
    check_str("tcp 68", "<refused>", id_of(DSY_TCP, 68));
    check_str("tcp -1", "<refused>", id_of(DSY_TCP, -1));
    check_str("quic 0", "none", id_of(DSY_QUIC, 0));
    check_str("quic 1", "quic:1", id_of(DSY_QUIC, 1));
    check_str("quic 24", "quic:24", id_of(DSY_QUIC, 24));
    check_str("quic 25", "quic:25", id_of(DSY_QUIC, 25));
    check_str("quic 26", "<refused>", id_of(DSY_QUIC, 26));
    char small[9];
    check("an id longer than the buffer is refused", -1, dsystrat_id(DSY_TCP, 45, small, sizeof small));
    check("an id that fits exactly", 0, dsystrat_id(DSY_TCP, 9, small, sizeof small));
    check_str("the exact fit", "golden:9", small);

    check("find none", 0, dsystrat_find(DSY_TCP, "none"));
    check("find golden:1", 1, dsystrat_find(DSY_TCP, "golden:1"));
    check("find golden:45", 45, dsystrat_find(DSY_TCP, "golden:45"));
    check("find silver:1", 46, dsystrat_find(DSY_TCP, "silver:1"));
    check("find silver:16", 61, dsystrat_find(DSY_TCP, "silver:16"));
    check("find silver:17", 62, dsystrat_find(DSY_TCP, "silver:17"));
    check("find silver:18", 63, dsystrat_find(DSY_TCP, "silver:18"));
    check("find silver:19", 64, dsystrat_find(DSY_TCP, "silver:19"));
    check("find silver:20", 65, dsystrat_find(DSY_TCP, "silver:20"));
    check("find user:alpha", 66, dsystrat_find(DSY_TCP, "user:alpha"));
    check("find user:beta-2", 67, dsystrat_find(DSY_TCP, "user:beta-2"));
    const char *bad_tcp[] = {"golden:0", "golden:46", "golden:01", "golden:+1", "golden:", "golden:1x",
                             "silver:0", "silver:21", "user:gamma", "user:", "user:Upper", "user:broken",
                             "Golden:1", "quic:1", "none ", "", "golden:4294967297"};
    for (size_t i = 0; i < sizeof bad_tcp / sizeof bad_tcp[0]; i++) {
        char what[80];
        snprintf(what, sizeof what, "tcp refuses \"%s\"", bad_tcp[i]);
        check(what, -1, dsystrat_find(DSY_TCP, bad_tcp[i]));
    }
    check("tcp refuses NULL", -1, dsystrat_find(DSY_TCP, NULL));
    check("find quic none", 0, dsystrat_find(DSY_QUIC, "none"));
    check("find quic:1", 1, dsystrat_find(DSY_QUIC, "quic:1"));
    check("find quic:25", 25, dsystrat_find(DSY_QUIC, "quic:25"));
    const char *bad_quic[] = {"quic:0", "quic:26", "quic:03", "golden:1", "user:alpha", "silver:1"};
    for (size_t i = 0; i < sizeof bad_quic / sizeof bad_quic[0]; i++) {
        char what[80];
        snprintf(what, sizeof what, "quic refuses \"%s\"", bad_quic[i]);
        check(what, -1, dsystrat_find(DSY_QUIC, bad_quic[i]));
    }
    drop(dir);
}

static void profiles_by_slot(void) {
    char dir[] = "/tmp/dsystratXXXXXX";
    if (two_users(dir)) {
        check("mkdtemp", 0, -1);
        return;
    }
    dsystrat_load_dir(dir);
    struct dsy_profile p, g;
    memset(&p, 0x5a, sizeof p);
    check("slot 0 plays", 0, dsystrat_tcp(0, &p));
    check("slot 0 has no stage", 0, p.nstages);
    check("slot 0 number", 0, p.number);
    check("slot 46 plays", 0, dsystrat_tcp(46, &p));
    dsy_golden(46, &g);
    check_mem("slot 46 is Silver 1", &g, &p, sizeof g);
    check("slot 63 plays", 0, dsystrat_tcp(63, &p));
    check("slot 63 number", 63, p.number);
    check("slot 63 two stages", 2, p.nstages);
    check("slot 63 starts by wssize", DSY_WSSIZE, p.stage[0].kind);
    check("slot 63 warms", 1, p.stage[0].warm);
    check("slot 63 then multidisorder", DSY_MULTIDISORDER, p.stage[1].kind);
    check("slot 66 plays", 0, dsystrat_tcp(66, &p));
    check("slot 66 one stage", 1, p.nstages);
    check("slot 66 multisplit", DSY_MULTISPLIT, p.stage[0].kind);
    check_str("slot 66 cuts at 7", "7", p.stage[0].pos);
    check("slot 67 plays", 0, dsystrat_tcp(67, &p));
    check_str("slot 67 cuts at 1 and 9", "1,9", p.stage[0].pos);
    check("slot 68 is refused", -1, dsystrat_tcp(68, &p));
    check("slot -1 is refused", -1, dsystrat_tcp(-1, &p));
    drop(dir);
}

static void a_reload_replaces_the_users(void) {
    char dir[] = "/tmp/dsystratXXXXXX";
    struct dsy_profile p;
    if (two_users(dir)) {
        check("mkdtemp", 0, -1);
        return;
    }
    dsystrat_load_dir(dir);
    char path[300];
    snprintf(path, sizeof path, "%s/alpha", dir);
    unlink(path);
    check("reload one user", 1, dsystrat_load_dir(dir));
    check("reload count", 67, dsystrat_count());
    check_str("reload slot 66", "user:beta-2", id_of(DSY_TCP, 66));
    check_str("reload slot 67 gone", "<refused>", id_of(DSY_TCP, 67));
    check("reload slot 67 does not play", -1, dsystrat_tcp(67, &p));
    check("reload find alpha", -1, dsystrat_find(DSY_TCP, "user:alpha"));
    check("missing dir loads none", 0, dsystrat_load_dir("/nonexistent/dsystrat"));
    check("missing dir count", 66, dsystrat_count());
    check("missing dir slot 66 does not play", -1, dsystrat_tcp(66, &p));
    check("NULL dir loads none", 0, dsystrat_load_dir(NULL));
    char file[300];
    snprintf(file, sizeof file, "%s/beta-2", dir);
    check("reload before a failed read", 1, dsystrat_load_dir(dir));
    errno = 0;
    check("a file in place of the dir is not read", -1, dsystrat_load_dir(file));
    check("a file in place of the dir says why", ENOTDIR, errno);
    check("a dir not read leaves the built-ins only", 66, dsystrat_count());
    drop(dir);
}

static void the_last_quic_row_is_a_decoy_for_google(void) {
    char text[256];
    const struct dsy_profile *p = dsystrat_quic(25);
    check("google: a whole profile", 1, p != NULL);
    if (!p) return;
    dsy_profile_canon(p, text, sizeof text);
    check_str("google: what it plays", "quic\nfake:blob=quic_initial:sni=:pos=:host=:tcp_seq=0:tcp_ts=0:tcp_md5=0:nodrop=0:seqovl=0:repeats=6", text);
}

static void quic_files_are_quic_strategies(void) {
    char dir[] = "/tmp/dsystratXXXXXX";
    struct dsy_profile p;
    if (two_users(dir)) {
        check("mkdtemp", 0, -1);
        return;
    }
    put(dir, "better", "--filter-udp=443 --lua-desync=fake:blob=stun:repeats=6");
    check("quic files: three strategies", 3, dsystrat_load_dir(dir));
    check_str("quic files: the id", "user:better", id_of(DSY_QUIC, 68));
    check_str("quic files: no tls id", "<refused>", id_of(DSY_TCP, 68));
    check_str("quic files: a tls file has no quic id", "<refused>", id_of(DSY_QUIC, 66));
    check("quic files: found for quic", 68, dsystrat_find(DSY_QUIC, "user:better"));
    check("quic files: not found for tls", -1, dsystrat_find(DSY_TCP, "user:better"));
    check("quic files: a tls file is not found for quic", -1, dsystrat_find(DSY_QUIC, "user:alpha"));
    check("quic files: nothing to play on tls", -1, dsystrat_tcp(68, &p));
    check("quic files: the profile", 6, dsystrat_quic(68) ? dsystrat_quic(68)->stage[0].repeats : -1);
    check("quic files: no profile of a tls file", 1, dsystrat_quic(66) == NULL && dsystrat_quic(24) == NULL && dsystrat_quic(69) == NULL);
    drop(dir);
}

static void at_most_21_quic_files(void) {
    char dir[] = "/tmp/dsystratXXXXXX";
    char name[16], text[80];
    if (!mkdtemp(dir)) {
        check("mkdtemp", 0, -1);
        return;
    }
    for (int i = 0; i < 22; i++) {
        snprintf(name, sizeof name, "q%02d", i);
        snprintf(text, sizeof text, "--filter-udp=443 --lua-desync=udplen:increment=%d", 1 + i);
        put(dir, name, text);
    }
    put(dir, "tls", "--lua-desync=multisplit:pos=1");
    check("22 quic files and one of tls load 22", 22, dsystrat_load_dir(dir));
    check("the 21st is in", 86, dsystrat_find(DSY_QUIC, "user:q20"));
    check("the 22nd is not", -1, dsystrat_find(DSY_QUIC, "user:q21"));
    check("the tls one behind it is", 87, dsystrat_find(DSY_TCP, "user:tls"));
    drop(dir);
}

static void at_most_64_users(void) {
    char dir[] = "/tmp/dsystratXXXXXX";
    char name[16], text[64];
    if (!mkdtemp(dir)) {
        check("mkdtemp", 0, -1);
        return;
    }
    for (int i = 0; i < 65; i++) {
        snprintf(name, sizeof name, "s%02d", i);
        snprintf(text, sizeof text, "--lua-desync=multisplit:pos=1,%d", 10 + i);
        put(dir, name, text);
    }
    check("65 files load 64", 64, dsystrat_load_dir(dir));
    check("the count is the memory size", DSY_MEM_MAX, dsystrat_count());
    check("memory size", 130, DSY_MEM_MAX);
    check_str("slot 129", "user:s63", id_of(DSY_TCP, 129));
    check("find s64", -1, dsystrat_find(DSY_TCP, "user:s64"));
    drop(dir);
}

static void idents(void) {
    char dir[] = "/tmp/dsystratXXXXXX";
    if (two_users(dir)) {
        check("mkdtemp", 0, -1);
        return;
    }
    dsystrat_load_dir(dir);
    struct dsy_user u;
    struct dsy_profile g;
    check("parse alpha", 0, dsy_user_parse("--lua-desync=multisplit:pos=7", &u));
    check("user ident is its parse ident", 1, dsystrat_ident(66) == u.ident);
    dsy_golden(1, &g);
    check("golden ident", 1, dsystrat_ident(1) == dsy_profile_ident(&g));
    dsy_golden(61, &g);
    check("silver ident", 1, dsystrat_ident(61) == dsy_profile_ident(&g));
    check("none has no ident", 1, dsystrat_ident(0) == 0);
    check("past the users no ident", 1, dsystrat_ident(68) == 0);
    int distinct = 1;
    for (int a = 1; a < 68; a++)
        for (int b = a + 1; b < 68; b++)
            if (dsystrat_ident(a) == dsystrat_ident(b) || dsystrat_ident(a) == 0) distinct = 0;
    check("every slot ident differs", 1, distinct);
    drop(dir);
}

static void an_own_file_that_became_a_built_in_is_kept(void) {
    char dir[] = "/tmp/dsystratXXXXXX";
    struct dsy_profile p;
    if (!mkdtemp(dir)) {
        check("mkdtemp", 0, -1);
        return;
    }
    put(dir, "cut", "--lua-desync=multidisorder:pos=1,midsld");
    put(dir, "copy", "--lua-desync=multidisorder:pos=1,midsld");
    check("became built-in: one of the two files loads", 1, dsystrat_load_dir(dir));
    check("became built-in: its id is still found", 66, dsystrat_find(DSY_TCP, "user:copy"));
    check("became built-in: it plays", 0, dsystrat_tcp(66, &p));
    check_str("became built-in: what it plays", "1,midsld", p.stage[0].pos);
    check("became built-in: its ident is not that of silver:20", 1, dsystrat_ident(66) != dsystrat_ident(65));
    check("became built-in: it has an ident", 1, dsystrat_ident(66) != 0);
    drop(dir);
}

static void strategy_with_a_file_loads_when_the_file_is_there(void) {
    char dir[32], files[32];
    struct dsy_user u;
    files_make(dir);
    files_make(files);
    put(dir, "own", WITH_FILE);
    put(dir, "plain", "--lua-desync=multisplit:pos=7");
    check("without the file", 1, dsystrat_load_dir(dir));
    check("without the file: find", -1, dsystrat_find(DSY_TCP, "user:own"));
    files_put(files, "own.bin", "abc", 3);
    dsy_files_from(files);
    check("with the file", 2, dsystrat_load_dir(dir));
    check("with the file: find", 66, dsystrat_find(DSY_TCP, "user:own"));
    check("parse", 0, dsy_user_parse("--lua-desync=fake:blob=0x616263:tcp_md5 --lua-desync=multisplit:pos=2", &u));
    check("the identity is that of the bytes", 1, dsystrat_ident(66) == u.ident);
    dsy_files_from(NULL);
    files_drop(dir);
    files_drop(files);
}

static int load_errno(const char *dir) {
    errno = E2BIG;
    return dsystrat_load_dir(dir) < 0 ? -1 : errno;
}

static void unreadable_files_directory_is_an_error_not_no_files(void) {
    char dir[32], files[32], file[64];
    files_make(dir);
    files_make(files);
    put(dir, "own", WITH_FILE);
    put(dir, "plain", "--lua-desync=multisplit:pos=7");
    files_put(files, "own.bin", "abc", 3);
    snprintf(file, sizeof file, "%s/own.bin", files);
    dsy_files_from(file);
    check("a file in place of the directory", ENOTDIR, load_errno(dir));
    check("what can run is loaded", 66, dsystrat_find(DSY_TCP, "user:plain"));
    check("what cannot be judged is not", -1, dsystrat_find(DSY_TCP, "user:own"));
    dsy_files_from(files);
    check("the directory", 0, load_errno(dir));
    check("both are loaded", 67, dsystrat_find(DSY_TCP, "user:plain"));
    unlink(file);
    dsy_files_from(files);
    check("a missing file is no error", 0, load_errno(dir));
    files_put(files, "own.bin", "", 0);
    dsy_files_from(files);
    check("an empty file is no error", 0, load_errno(dir));
    dsy_files_from(NULL);
    files_drop(dir);
    files_drop(files);
}

static void strategy_that_cannot_be_read_is_an_error(void) {
    struct dsy_user_files rows;
    char dir[32], names[32][33];
    files_make(dir);
    put(dir, "plain", "--lua-desync=multisplit:pos=7");
    check("symlink", 0, symlink("plain", files_path(dir, "link")));
    put(dir, "wrong", "--lua-desync=rst:urp=1");
    check("a refused text and a symlink are none", 0, load_errno(dir));
    reads_fail = 1;
    check("a failed read", EIO, load_errno(dir));
    check("the rows", 0, (long)dsy_user_scan_files(dir, names, NULL, 32, &rows));
    check("all three", 3, (long)rows.n);
    if (rows.n == 3) {
        check_str("a symlink is no file", "not a regular file", rows.v[0].why);
        check_str("the row says what failed", "could not read the strategy: Input/output error", rows.v[1].why);
        check("a symlink is no read error", 0, rows.v[0].err);
        check("the row keeps its own error", EIO, rows.v[1].err);
    }
    dsy_user_files_free(&rows);
    reads_fail = 0;
    names_left = 0;
    check("names that cannot be listed", EIO, load_errno(dir));
    names_left = 0;
    check("nor by the list of rows", 0, (long)dsy_user_scan_files(dir, names, NULL, 32, &rows));
    check("which says so", EIO, rows.err);
    dsy_user_files_free(&rows);
    names_left = -1;
    check("nothing is loaded", -1, dsystrat_find(DSY_TCP, "user:plain"));
    check("no directory given", 0, load_errno(NULL));
    check("a missing directory", 0, load_errno("/nonexistent/dsyuser"));
    files_drop(dir);
}

static void no_socket_without_autottl(void) {
    char dir[] = "/tmp/dsystratXXXXXX";
    if (!mkdtemp(dir)) return;
    put(dir, "a", "--lua-desync=fake:blob=stun:ip_ttl=4 --lua-desync=multisplit:pos=1");
    dsystrat_load_dir(dir);
    check("no_socket_without_autottl", 0, dsystrat_reads_ttl());
    put(dir, "b", "--lua-desync=multisplit:pos=1 --lua-desync=fake:blob=stun:ip_autottl=-2,3-20");
    dsystrat_load_dir(dir);
    check("no_socket_without_autottl: one of two wants it", 1, dsystrat_reads_ttl());
    drop(dir);
    dsystrat_load_dir(dir);
    check("no_socket_without_autottl: a reload forgets it", 0, dsystrat_reads_ttl());
}

static void an_order_names_slots_by_their_files(void) {
    char dir[] = "/tmp/dsystratXXXXXX";
    uint8_t key[DSY_USER_MAX];
    if (two_users(dir)) {
        check("mkdtemp", 0, -1);
        return;
    }
    check("order: no file", 0, dsystrat_order(dir, key));
    put(dir, ".order", "broken\nbeta-2\n*\ngone\nalpha\n");
    check("order: the file is no strategy", 2, dsystrat_load_dir(dir));
    memset(key, 0x77, sizeof key);
    check("order: read", 1, dsystrat_order(dir, key));
    check("order: alpha below", DSY_ORDER_BELOW, key[0]);
    check("order: beta-2 the first above", 1, key[1]);
    check("order: no slot past the files", 0, key[2]);
    put(dir, ".order", "alpha\n*\n*\n");
    check("order: refused", -1, dsystrat_order(dir, key));
    check("order: refused says why", EINVAL, errno);
    check("order: no directory", 0, dsystrat_order(NULL, key));
    drop(dir);
}

int main(void) {
    no_socket_without_autottl();
    ids_of_every_kind();
    profiles_by_slot();
    a_reload_replaces_the_users();
    the_last_quic_row_is_a_decoy_for_google();
    quic_files_are_quic_strategies();
    at_most_21_quic_files();
    at_most_64_users();
    idents();
    an_own_file_that_became_a_built_in_is_kept();
    strategy_with_a_file_loads_when_the_file_is_there();
    unreadable_files_directory_is_an_error_not_no_files();
    strategy_that_cannot_be_read_is_an_error();
    an_order_names_slots_by_their_files();
    return unit_done("dsystratmatch");
}
