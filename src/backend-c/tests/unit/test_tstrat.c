#include "greatest.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "firc/tstrat.h"
#include "../../../tunvless/src/desync/dsyuser.h"

#define G1 "--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000:repeats=1 --lua-desync=multisplit:pos=1,midsld"
#define OK_A "--lua-desync=multisplit:pos=1,99"
#define OK_B "--lua-desync=multisplit:pos=1,98"
#define BAD_ARG "--lua-desync=fake:blob=fake_default_tls:tcp_nop_del:tcp_ts=-1000"

static char root[64];
static char dir[96];
static char blobs[96];
static firc_strat_t rows[256];
static size_t nrows;

static void rmtree(const char *p)
{
    DIR *d = opendir(p);
    struct dirent *e;
    chmod(p, 0755);
    if (d) {
        while ((e = readdir(d))) {
            char sub[512];
            if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
                continue;
            snprintf(sub, sizeof sub, "%s/%s", p, e->d_name);
            if (unlink(sub))
                rmtree(sub);
        }
        closedir(d);
    }
    rmdir(p);
}

static void setup_cb(void *ud)
{
    (void)ud;
    snprintf(root, sizeof root, "/tmp/tstratXXXXXX");
    if (!mkdtemp(root))
        abort();
    snprintf(dir, sizeof dir, "%s/strategies", root);
    snprintf(blobs, sizeof blobs, "%s/blobs", root);
    setenv("FIRC_STRATEGY_FILES_DIR", blobs, 1);
    nrows = 0;
}

static int g_links_left = -1, g_syncs_left = -1, g_dir_syncs, g_scans, g_later;
static time_t g_stopped;
static bool g_passing;
static const char *g_copied_meanwhile;

static void teardown_cb(void *ud)
{
    (void)ud;
    firc_strat_free(rows, nrows);
    nrows = 0;
    g_links_left = g_syncs_left = -1;
    g_dir_syncs = g_scans = g_later = 0;
    g_stopped = 0;
    g_copied_meanwhile = NULL;
    g_passing = false;
    firc_strat_end();
    unsetenv("FIRC_STRATEGY_FILES_DIR");
    rmtree(root);
}

static size_t list(void)
{
    firc_strat_free(rows, nrows);
    nrows = 0;
    if (firc_strat_list(dir, rows, 256, &nrows))
        return (size_t)-1;
    return nrows;
}

static void put(const char *name, const char *text)
{
    char path[256];
    FILE *f;
    mkdir(dir, 0755);
    snprintf(path, sizeof path, "%s/%s", dir, name);
    f = fopen(path, "w");
    fputs(text, f);
    fclose(f);
}

static bool resolves(const char *d, const char *id, bool quic)
{
    bool found = false;
    return firc_strat_resolve(d, id, quic, &found) == 0 && found;
}

static firc_strat_no_t no;
static bool g_changed;

static int told(int status, char *why, size_t cap)
{
    snprintf(why, cap, "%.*s", (int)cap - 1, no.why);
    return status;
}

static int add(const char *d, const char *name, const char *text, char *why, size_t cap)
{
    const firc_strat_new_t one = {name, text};
    return told(firc_strat_add_all(d, &one, 1, &no), why, cap);
}

static int del(const char *d, const char *name, char *why, size_t cap)
{
    return told(firc_strat_remove(d, name, &g_changed, &no), why, cap);
}

static void put_blob(const char *name, const char *bytes);
static void drop_blob(const char *name);

int __real_link(const char *from, const char *to);
int __wrap_link(const char *from, const char *to);
int __real_fsync(int fd);
int __wrap_fsync(int fd);

int __real_clock_gettime(clockid_t id, struct timespec *t);
int __wrap_clock_gettime(clockid_t id, struct timespec *t);
size_t __real_dsy_user_scan_files(const char *d, char names[][33], struct dsy_user *users, size_t cap,
                                  struct dsy_user_files *files);
size_t __wrap_dsy_user_scan_files(const char *d, char names[][33], struct dsy_user *users, size_t cap,
                                  struct dsy_user_files *files);

int __wrap_clock_gettime(clockid_t id, struct timespec *t)
{
    int rc = __real_clock_gettime(id, t);
    if (g_stopped != 0)
        t->tv_sec = g_stopped;
    t->tv_sec += g_later;
    return rc;
}

size_t __wrap_dsy_user_scan_files(const char *d, char names[][33], struct dsy_user *users, size_t cap,
                                  struct dsy_user_files *files)
{
    g_scans++;
    if (!g_passing)
        return __real_dsy_user_scan_files(d, names, users, cap, files);
    g_passing = false;
    put("ghost", OK_B);
    put_blob("own.bin", "abc");
    size_t n = __real_dsy_user_scan_files(d, names, users, cap, files);
    char path[256];
    snprintf(path, sizeof path, "%s/ghost", dir);
    unlink(path);
    drop_blob("own.bin");
    return n;
}

int __wrap_link(const char *from, const char *to)
{
    if (g_copied_meanwhile != NULL && strcmp(strrchr(to, '/') + 1, g_copied_meanwhile) == 0)
        put(g_copied_meanwhile, "copy");
    if (g_links_left == 0) {
        errno = EIO;
        return -1;
    }
    if (g_links_left > 0)
        g_links_left--;
    return __real_link(from, to);
}

int __wrap_fsync(int fd)
{
    if (g_syncs_left == 0) {
        errno = ENOSPC;
        return -1;
    }
    if (g_syncs_left > 0)
        g_syncs_left--;
    struct stat st;
    if (fstat(fd, &st) == 0 && S_ISDIR(st.st_mode))
        g_dir_syncs++;
    return __real_fsync(fd);
}

static size_t nfiles(void)
{
    size_t n = 0;
    DIR *d = opendir(dir);
    struct dirent *e;
    if (!d)
        return 0;
    while ((e = readdir(d)))
        if (strcmp(e->d_name, ".") && strcmp(e->d_name, ".."))
            n++;
    closedir(d);
    return n;
}

static const firc_strat_t *find(const char *id)
{
    for (size_t i = 0; i < nrows; i++)
        if (!strcmp(rows[i].id, id))
            return &rows[i];
    return NULL;
}

static const firc_strat_t *by_name(const char *name)
{
    for (size_t i = 0; i < nrows; i++)
        if (rows[i].kind == 3 && !strcmp(rows[i].name, name))
            return &rows[i];
    return NULL;
}

TEST missing_dir_lists_builtins_only(void)
{
    ASSERT_EQ(1 + 45 + 20 + 25, list());
    ASSERT_STR_EQ("none", rows[0].id);
    ASSERT_EQ(0, rows[0].kind);
    ASSERT_STR_EQ("golden:1", rows[1].id);
    ASSERT_EQ(1, rows[1].kind);
    ASSERT_STR_EQ("golden:45", rows[45].id);
    ASSERT_STR_EQ("silver:1", rows[46].id);
    ASSERT_EQ(2, rows[46].kind);
    ASSERT_STR_EQ("silver:17", rows[62].id);
    ASSERT_EQ(1, (int)rows[62].n_parts);
    ASSERT_STR_EQ("silver:18", rows[63].id);
    ASSERT_EQ(2, rows[63].kind);
    ASSERT_EQ(2, (int)rows[63].n_parts);
    ASSERT_STR_EQ("warm", rows[63].parts[0].kind);
    ASSERT_STR_EQ("disorder", rows[63].parts[1].kind);
    ASSERT_STR_EQ("silver:19", rows[64].id);
    ASSERT_EQ(2, (int)rows[64].n_parts);
    ASSERT_STR_EQ("fake", rows[64].parts[0].kind);
    ASSERT_STR_EQ("disorder", rows[64].parts[1].kind);
    ASSERT_STR_EQ("silver:20", rows[65].id);
    ASSERT_EQ(1, (int)rows[65].n_parts);
    ASSERT_STR_EQ("disorder", rows[65].parts[0].kind);
    ASSERT_STR_EQ("1,midsld", rows[65].parts[0].arg);
    ASSERT_STR_EQ("quic:1", rows[66].id);
    ASSERT_EQ(4, rows[66].kind);
    ASSERT_STR_EQ("quic:24", rows[89].id);
    ASSERT_EQ(3, (int)rows[89].n_parts);
    ASSERT_STR_EQ("fake", rows[89].parts[0].kind);
    ASSERT_STR_EQ("www.google.com", rows[89].parts[0].arg);
    ASSERT_STR_EQ("times", rows[89].parts[1].kind);
    ASSERT_STR_EQ("2", rows[89].parts[1].arg);
    ASSERT_STR_EQ("reverse", rows[89].parts[2].kind);
    ASSERT_STR_EQ("", rows[89].text);
    ASSERT_STR_EQ("quic:25", rows[90].id);
    ASSERT_EQ(4, rows[90].kind);
    ASSERT_EQ(2, (int)rows[90].n_parts);
    ASSERT_STR_EQ("fake", rows[90].parts[0].kind);
    ASSERT_STR_EQ("", rows[90].parts[0].arg);
    ASSERT_STR_EQ("times", rows[90].parts[1].kind);
    ASSERT_STR_EQ("6", rows[90].parts[1].arg);
    ASSERT_STR_EQ("", rows[90].text);
    ASSERT_STR_EQ("fake:blob=fake_default_tls:sni=:pos=:host=:tcp_seq=0:tcp_ts=-1000:tcp_md5=0:nodrop=0:seqovl=0:repeats=1\n"
                  "multisplit:blob=:sni=:pos=1,midsld:host=:tcp_seq=0:tcp_ts=0:tcp_md5=0:nodrop=0:seqovl=0:repeats=1",
                  rows[1].text);
    ASSERT_STR_EQ("", rows[0].text);
    ASSERT(!rows[1].error[0]);
    PASS();
}

TEST missing_dir_remove_is_404(void)
{
    char why[160];
    ASSERT_EQ(404, del(dir, "x", why, sizeof why));
    PASS();
}

TEST first_add_creates_dir_0755_and_file_0644_under_a_strict_umask(void)
{
    char why[160];
    struct stat st;
    char path[256];
    mode_t old = umask(077);
    int rc = add(dir, "x", OK_A, why, sizeof why);
    umask(old);
    ASSERT_EQ(201, rc);
    ASSERT_EQ(0, stat(dir, &st));
    ASSERT_EQ(0755, st.st_mode & 0777);
    snprintf(path, sizeof path, "%s/x", dir);
    ASSERT_EQ(0, stat(path, &st));
    ASSERT_EQ(0644, st.st_mode & 0777);
    ASSERT_EQ(1, nfiles());
    PASS();
}

TEST add_list_remove_round_trip_keeps_the_pasted_text(void)
{
    char why[160];
    const char *paste = "# note\r\n  --lua-desync=multisplit:pos=1,99  \r\n";
    ASSERT_EQ(201, add(dir, "x", paste, why, sizeof why));
    ASSERT_EQ(91 + 1, list());
    const firc_strat_t *u = find("user:x");
    ASSERT(u);
    ASSERT_EQ(3, u->kind);
    ASSERT_STR_EQ("x", u->name);
    ASSERT(!u->error[0]);
    ASSERT_STR_EQ(paste, u->text);
    ASSERT_EQ(204, del(dir, "x", why, sizeof why));
    ASSERT_EQ(91, list());
    ASSERT_EQ(404, del(dir, "x", why, sizeof why));
    PASS();
}

TEST bad_names_are_400_on_add_and_touch_nothing(void)
{
    static const char *const bad[] = {"../x", "a/b", "..", ".x", "X", "Ab", "", "-x", "_x", "a b", "\xd0\xb0",
                                      "abcdefghijklmnopqrstuvwxyz0123456", "x.tmp"};
    char why[160];
    struct stat st;
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
        why[0] = 0;
        ASSERT_EQ(400, add(dir, bad[i], OK_A, why, sizeof why));
        ASSERT(strstr(why, "^[a-z0-9][a-z0-9_-]{0,31}$"));
    }
    ASSERT_EQ(-1, stat(dir, &st));
    PASS();
}

TEST remove_refuses_path_like_names_and_never_leaves_the_dir(void)
{
    static const char *const bad[] = {"../outside", "a/b", "..", ".", ".x", ""};
    char why[160], esc[256];
    snprintf(esc, sizeof esc, "%s/outside", root);
    FILE *f = fopen(esc, "w");
    fputs("keep", f);
    fclose(f);
    put("keep", OK_A);
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++)
        ASSERT_EQ(400, del(dir, bad[i], why, sizeof why));
    ASSERT_EQ(0, access(esc, F_OK));
    ASSERT_EQ(1, nfiles());
    PASS();
}

TEST bad_name_does_not_create_outside_file(void)
{
    char why[160], esc[256];
    snprintf(esc, sizeof esc, "%s/escape", root);
    ASSERT_EQ(400, add(dir, "../escape", OK_A, why, sizeof why));
    ASSERT_EQ(-1, access(esc, F_OK));
    PASS();
}

TEST name_of_32_chars_is_accepted_and_33_is_not(void)
{
    char why[160];
    ASSERT_EQ(201, add(dir, "a2345678901234567890123456789012", OK_A, why, sizeof why));
    ASSERT_EQ(400, add(dir, "a23456789012345678901234567890123", OK_B, why, sizeof why));
    PASS();
}

TEST text_of_exactly_16384_bytes_is_accepted_and_one_more_is_not(void)
{
    char why[160];
    char *big = malloc(16384 + 2);
    memset(big, ' ', 16384 + 1);
    big[16385] = 0;
    memcpy(big, OK_A, strlen(OK_A));
    ASSERT_EQ(400, add(dir, "x", big, why, sizeof why));
    ASSERT(strstr(why, "16384"));
    ASSERT_EQ(0, nfiles());
    big[16384] = 0;
    ASSERT_EQ(201, add(dir, "x", big, why, sizeof why));
    ASSERT_EQ(1, nfiles());
    free(big);
    PASS();
}

TEST ident_of_shipped_blobs_is_the_one_tunvless_keeps(void)
{
    struct dsy_user u;
    ASSERT_EQ(0, dsy_user_parse("--lua-desync=fake:blob=tls_clienthello_vk_com:tls_mod=rnd,dupsid:tcp_md5"
                                " --lua-desync=multisplit:pos=1:seqovl=#stun:seqovl_pattern=stun:tcp_ts_up",
                                &u));
    ASSERT(u.ident == 0xcdfab5676e66d214ULL);
    PASS();
}

TEST parse_refusal_names_the_parameter(void)
{
    char why[160] = "";
    ASSERT_EQ(400, add(dir, "x", BAD_ARG, why, sizeof why));
    ASSERT(strstr(why, "tcp_nop_del"));
    ASSERT_EQ(0, nfiles());
    PASS();
}

TEST duplicate_of_golden_is_409_naming_it(void)
{
    char why[160] = "";
    ASSERT_EQ(409, add(dir, "mine", G1, why, sizeof why));
    ASSERT(strstr(why, "golden:1"));
    ASSERT_EQ(0, nfiles());
    PASS();
}

TEST duplicate_of_silver_is_409_naming_it(void)
{
    char why[160] = "";
    ASSERT_EQ(409, add(dir, "mine",
                                  "--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000:repeats=1 --lua-desync=multisplit:pos=1,midsld,1220", why,
                                  sizeof why));
    ASSERT(strstr(why, "golden:2"));
    PASS();
}

TEST duplicate_of_user_ident_is_409_and_same_name_is_409(void)
{
    char why[160] = "";
    ASSERT_EQ(201, add(dir, "a", OK_A, why, sizeof why));
    ASSERT_EQ(409, add(dir, "b", OK_A, why, sizeof why));
    ASSERT(strstr(why, "user:a"));
    ASSERT_EQ(409, add(dir, "a", OK_B, why, sizeof why));
    ASSERT_EQ(1, nfiles());
    PASS();
}

TEST add_refuses_a_name_held_by_a_dangling_symlink(void)
{
    char why[160] = "", path[256], tmp[256];
    mkdir(dir, 0755);
    snprintf(path, sizeof path, "%s/x", dir);
    snprintf(tmp, sizeof tmp, "%s/.x.tmp", dir);
    ASSERT_EQ(0, symlink("/nonexistent", path));
    ASSERT_EQ(409, add(dir, "x", OK_A, why, sizeof why));
    ASSERT(why[0]);
    ASSERT_EQ(-1, access(tmp, F_OK));
    PASS();
}

TEST stale_temp_file_is_replaced_by_the_next_add(void)
{
    char why[160] = "";
    put(".x.tmp", "junk");
    ASSERT_EQ(201, add(dir, "x", OK_A, why, sizeof why));
    ASSERT_EQ(1, nfiles());
    PASS();
}

TEST list_skips_dotfiles(void)
{
    put(".x.tmp", "junk");
    put(".hidden", OK_A);
    ASSERT_EQ(91, list());
    PASS();
}

TEST sixty_fifth_is_409(void)
{
    char why[160] = "", name[16], text[96];
    for (int i = 0; i < 64; i++) {
        snprintf(name, sizeof name, "s%02d", i);
        snprintf(text, sizeof text, "--lua-desync=multisplit:pos=1,%d", 200 + i);
        ASSERT_EQ(201, add(dir, name, text, why, sizeof why));
    }
    ASSERT_EQ(409, add(dir, "s99", "--lua-desync=multisplit:pos=1,300", why, sizeof why));
    ASSERT_STR_EQ("1 over the limit of 64", why);
    ASSERT_STR_EQ("room", no.code);
    ASSERT_STR_EQ("1", no.arg);
    ASSERT_EQ(64, nfiles());
    PASS();
}

TEST hand_copied_files_are_listed_with_their_own_error_and_text(void)
{
    put("good", OK_A);
    put("broken", BAD_ARG);
    put("Upper", OK_B);
    put("dupg", G1);
    put("later", OK_A);
    ASSERT_EQ(91 + 5, list());
    const firc_strat_t *g = find("user:good");
    const firc_strat_t *b = find("user:broken");
    const firc_strat_t *d = find("user:dupg");
    const firc_strat_t *twice = find("user:later");
    const firc_strat_t *up = by_name("Upper");
    ASSERT(g && b && d && twice && up);
    ASSERT_STR_EQ("same strategy as user:good", twice->error);
    ASSERT(!g->error[0]);
    ASSERT_STR_EQ(OK_A, g->text);
    ASSERT(strstr(b->error, "tcp_nop_del"));
    ASSERT_STR_EQ(BAD_ARG, b->text);
    ASSERT(!d->error[0]);
    ASSERT(resolves(dir, "user:dupg", false));
    ASSERT_STR_EQ(G1, d->text);
    ASSERT_STR_EQ("", up->id);
    ASSERT(strstr(up->error, "^[a-z0-9][a-z0-9_-]{0,31}$"));
    ASSERT_STR_EQ(OK_B, up->text);
    PASS();
}

TEST long_hand_copied_name_is_shown_whole_and_removable(void)
{
    char name[201], why[160];
    memset(name, 'a', 200);
    name[200] = 0;
    put(name, OK_A);
    ASSERT_EQ(91 + 1, list());
    ASSERT(by_name(name));
    ASSERT_STR_EQ("", by_name(name)->id);
    ASSERT_EQ(204, del(dir, name, why, sizeof why));
    ASSERT_EQ(0, nfiles());
    PASS();
}

TEST bad_named_file_can_be_removed_by_its_name(void)
{
    char why[160];
    put("Upper", OK_B);
    ASSERT_EQ(404, del(dir, "Nope", why, sizeof why));
    ASSERT_EQ(204, del(dir, "Upper", why, sizeof why));
    ASSERT_EQ(0, nfiles());
    PASS();
}

TEST file_past_the_limit_carries_the_limit_reason(void)
{
    char name[16], text[96];
    for (int i = 0; i < 65; i++) {
        snprintf(name, sizeof name, "s%02d", i);
        snprintf(text, sizeof text, "--lua-desync=multisplit:pos=1,%d", 200 + i);
        put(name, text);
    }
    ASSERT_EQ(91 + 65, list());
    ASSERT(!find("user:s63")->error[0]);
    ASSERT_STR_EQ("over the limit of 64", find("user:s64")->error);
    PASS();
}

TEST symlink_to_a_file_outside_is_an_error_row_never_followed(void)
{
    char outside[256], path[256];
    snprintf(outside, sizeof outside, "%s/outside", root);
    FILE *f = fopen(outside, "w");
    fputs(OK_B, f);
    fclose(f);
    mkdir(dir, 0755);
    snprintf(path, sizeof path, "%s/link", dir);
    ASSERT_EQ(0, symlink(outside, path));
    ASSERT_EQ(91 + 1, list());
    ASSERT_STR_EQ("not a regular file", find("user:link")->error);
    ASSERT_STR_EQ("", find("user:link")->text);
    ASSERT(!resolves(dir, "user:link", false));
    PASS();
}

TEST unwritable_dir_is_500_with_errno_and_no_temp_left(void)
{
    char why[160] = "";
    if (geteuid() == 0)
        SKIP();
    mkdir(dir, 0755);
    chmod(dir, 0555);
    ASSERT_EQ(500, add(dir, "x", OK_A, why, sizeof why));
    ASSERT(strstr(why, strerror(EACCES)));
    ASSERT_EQ(0, nfiles());
    PASS();
}

TEST unreadable_dir_refuses_an_add_with_errno_and_writes_nothing(void)
{
    char why[160] = "";
    if (geteuid() == 0)
        SKIP();
    mkdir(dir, 0755);
    chmod(dir, 0300);
    ASSERT_EQ(500, add(dir, "x", OK_A, why, sizeof why));
    ASSERT_STR_EQ(strerror(EACCES), why);
    chmod(dir, 0755);
    ASSERT_EQ(0, nfiles());
    PASS();
}

TEST dir_that_cannot_be_created_is_500_with_errno(void)
{
    char why[160] = "", deep[200];
    snprintf(deep, sizeof deep, "%s/no/such/strategies", root);
    ASSERT_EQ(500, add(deep, "x", OK_A, why, sizeof why));
    ASSERT(strstr(why, strerror(ENOENT)));
    PASS();
}

TEST list_with_too_small_a_cap_reports_instead_of_dropping_rows(void)
{
    size_t n = 0;
    put("a", OK_A);
    put("b", OK_B);
    ASSERT_EQ(E2BIG, firc_strat_list(dir, rows, 92, &n));
    ASSERT_EQ(0, n);
    ASSERT_EQ(E2BIG, firc_strat_list(dir, rows, 10, &n));
    ASSERT_EQ(0, n);
    ASSERT_EQ(0, firc_strat_list(dir, rows, 93, &n));
    ASSERT_EQ(93, n);
    nrows = n;
    PASS();
}

TEST unreadable_dir_is_an_error_not_a_builtins_only_list(void)
{
    size_t n = 0;
    if (geteuid() == 0)
        SKIP();
    mkdir(dir, 0755);
    chmod(dir, 0);
    ASSERT_EQ(EACCES, firc_strat_list(dir, rows, 256, &n));
    ASSERT_EQ(0, n);
    PASS();
}

TEST dir_given_as_a_file_is_an_error(void)
{
    size_t n = 0;
    put("x", OK_A);
    char path[256];
    snprintf(path, sizeof path, "%s/x", dir);
    ASSERT_EQ(ENOTDIR, firc_strat_list(path, rows, 256, &n));
    PASS();
}

TEST removing_a_directory_with_a_valid_name_is_400(void)
{
    char why[160] = "", path[256];
    mkdir(dir, 0755);
    snprintf(path, sizeof path, "%s/sub", dir);
    ASSERT_EQ(0, mkdir(path, 0755));
    ASSERT_EQ(400, del(dir, "sub", why, sizeof why));
    ASSERT_STR_EQ("not a regular file", why);
    ASSERT_EQ(0, access(path, F_OK));
    PASS();
}

TEST resolve_accepts_valid_ids_only(void)
{
    char why[160];
    ASSERT_EQ(201, add(dir, "x", OK_A, why, sizeof why));
    put("bad", BAD_ARG);
    ASSERT(resolves(dir, "golden:1", false));
    ASSERT(resolves(dir, "silver:20", false));
    ASSERT(resolves(dir, "user:x", false));
    ASSERT(resolves(dir, "quic:25", true));
    ASSERT(resolves(dir, "none", false));
    ASSERT(resolves(dir, "none", true));
    ASSERT(!resolves(dir, "silver:21", false));
    ASSERT(!resolves(dir, "golden:46", false));
    ASSERT(!resolves(dir, "quic:26", true));
    ASSERT(!resolves(dir, "quic:1", false));
    ASSERT(!resolves(dir, "golden:1", true));
    ASSERT(!resolves(dir, "user:y", false));
    ASSERT(!resolves(dir, "user:bad", false));
    ASSERT(!resolves(dir, "user:../x", false));
    ASSERT(!resolves(dir, NULL, false));
    PASS();
}

#define QUIC_A "--filter-udp=443 --lua-desync=fake:blob=stun:repeats=6"

TEST a_strategy_resolves_for_its_own_protocol_alone(void)
{
    put("q", QUIC_A);
    put("t", OK_A);
    ASSERT(resolves(dir, "user:q", true));
    ASSERT(!resolves(dir, "user:q", false));
    ASSERT(resolves(dir, "user:t", false));
    ASSERT(!resolves(dir, "user:t", true));
    ASSERT_EQ(91 + 2, list());
    ASSERT(find("user:q")->quic);
    ASSERT(!find("user:t")->quic);
    PASS();
}

TEST users_lists_the_valid_names_and_known_reads_them(void)
{
    char why[160];
    ASSERT_EQ(201, add(dir, "x", OK_A, why, sizeof why));
    ASSERT_EQ(201, add(dir, "a1", OK_B, why, sizeof why));
    put("bad", BAD_ARG);
    size_t n = 9;
    firc_strat_own_t *users = NULL;
    ASSERT_EQ(0, firc_strat_users(dir, &users, &n));
    ASSERT(users != NULL);
    ASSERT_EQ(2u, (unsigned)n);
    ASSERT_STR_EQ("a1", users[0].name);
    ASSERT_STR_EQ("x", users[1].name);
    ASSERT(firc_strat_known("user:x", false, users, n));
    ASSERT(firc_strat_known("user:a1", false, users, n));
    ASSERT(!firc_strat_known("user:bad", false, users, n));
    ASSERT(!firc_strat_known("user:x", true, users, n));
    ASSERT(!firc_strat_known("user:x", false, users, 1));
    ASSERT(firc_strat_known("golden:45", false, NULL, 0));
    ASSERT(firc_strat_known("quic:1", true, NULL, 0));
    ASSERT(!firc_strat_known("golden:46", false, NULL, 0));
    ASSERT(!firc_strat_known("user:x", false, NULL, 0));
    ASSERT(!firc_strat_known(NULL, false, users, n));
    free(users);
    n = 9;
    ASSERT_EQ(0, firc_strat_users("/nonexistent/firc-strat", &users, &n));
    ASSERT_EQ(NULL, users);
    ASSERT_EQ(0u, (unsigned)n);
    PASS();
}

TEST users_of_a_dir_that_cannot_be_read_say_why(void)
{
    char why[160], path[256];
    bool found = true;
    ASSERT_EQ(201, add(dir, "x", OK_A, why, sizeof why));
    snprintf(path, sizeof path, "%s/x", dir);
    size_t n = 9;
    firc_strat_own_t *users = NULL;
    ASSERT_EQ(ENOTDIR, firc_strat_users(path, &users, &n));
    ASSERT_EQ(NULL, users);
    ASSERT_EQ(0u, (unsigned)n);
    ASSERT_EQ(ENOTDIR, firc_strat_resolve(path, "user:x", false, &found));
    ASSERT_FALSE(found);
    ASSERT_EQ(0, firc_strat_resolve(path, "golden:1", false, &found));
    ASSERT(found);
    PASS();
}

TEST resolve_with_missing_dir_keeps_builtins(void)
{
    ASSERT(resolves(dir, "golden:45", false));
    ASSERT(!resolves(dir, "user:x", false));
    PASS();
}

#define WITH_FILE "--blob=x:@/opt/etc/nfqws2/own.bin --lua-desync=fake:blob=x:tcp_md5 --lua-desync=multisplit:pos=2"

static void put_blob(const char *name, const char *bytes)
{
    char path[256];
    FILE *f;
    mkdir(blobs, 0755);
    snprintf(path, sizeof path, "%s/%s", blobs, name);
    f = fopen(path, "w");
    fputs(bytes, f);
    fclose(f);
}

static void drop_blob(const char *name)
{
    char path[256];
    snprintf(path, sizeof path, "%s/%s", blobs, name);
    unlink(path);
}

TEST add_needs_the_file_a_strategy_names(void)
{
    char why[160];
    ASSERT_EQ(400, add(dir, "x", WITH_FILE, why, sizeof why));
    ASSERT_STR_EQ("stage 1: needs the file own.bin", why);
    put_blob("own.bin", "abc");
    ASSERT_EQ(201, add(dir, "x", WITH_FILE, why, sizeof why));
    drop_blob("own.bin");
    ASSERT_EQ(400, add(dir, "y", WITH_FILE, why, sizeof why));
    PASS();
}

TEST unreadable_files_directory_is_an_error_not_no_files(void)
{
    char why[160], path[256];
    size_t n = 0;
    bool found = true;
    firc_strat_own_t *users = NULL;
    put("x", WITH_FILE);
    put("plain", OK_A);
    put_blob("own.bin", "abc");
    snprintf(path, sizeof path, "%s/own.bin", blobs);
    setenv("FIRC_STRATEGY_FILES_DIR", path, 1);
    ASSERT_EQ(91 + 2, list());
    ASSERT_STR_EQ("stage 1: could not read the file own.bin: Not a directory", find("user:x")->error);
    ASSERT_STR_EQ("", find("user:plain")->error);
    ASSERT_EQ(ENOTDIR, firc_strat_users(dir, &users, &n));
    ASSERT_EQ(1u, (unsigned)n);
    ASSERT_STR_EQ("plain", users[0].name);
    free(users);
    ASSERT_EQ(ENOTDIR, firc_strat_resolve(dir, "user:x", false, &found));
    ASSERT_FALSE(found);
    ASSERT_EQ(0, firc_strat_resolve(dir, "user:plain", false, &found));
    ASSERT(found);
    ASSERT_EQ(0, firc_strat_resolve(dir, "user:gone", false, &found));
    ASSERT_FALSE(found);
    ASSERT_EQ(500, add(dir, "y", WITH_FILE, why, sizeof why));
    ASSERT_STR_EQ("stage 1: could not read the file own.bin: Not a directory", why);
    ASSERT_EQ(201, add(dir, "z", OK_B, why, sizeof why));
    PASS();
}

TEST refused_strategy_is_not_blamed_on_another_ones_read_error(void)
{
    char why[160], path[256];
    bool found = true;
    struct dsy_user_files read = {0};
    put("bad", BAD_ARG);
    put("plain", OK_A);
    put("same", OK_A);
    put("zbad", BAD_ARG);
    put("x", WITH_FILE);
    put_blob("own.bin", "abc");
    snprintf(path, sizeof path, "%s/own.bin", blobs);
    setenv("FIRC_STRATEGY_FILES_DIR", path, 1);
    ASSERT_EQ(ENOTDIR, firc_strat_resolve(dir, "user:x", false, &found));
    ASSERT_FALSE(found);
    ASSERT_EQ(0, firc_strat_resolve(dir, "user:bad", false, &found));
    ASSERT_FALSE(found);
    ASSERT_EQ(0, firc_strat_resolve(dir, "user:zbad", false, &found));
    ASSERT_FALSE(found);
    ASSERT_EQ(0, firc_strat_resolve(dir, "user:same", false, &found));
    ASSERT_FALSE(found);
    ASSERT_EQ(400, add(dir, "y", BAD_ARG, why, sizeof why));
    ASSERT_EQ(ENOTDIR, firc_strat_resolve(path, "user:bad", false, &found));
    ASSERT_EQ(ENOMEM, firc_strat_fault(dir, "user:plain", ENOMEM, &read));
    ASSERT_EQ(0, firc_strat_fault(dir, "user:plain", EIO, &read));
    ASSERT_EQ(0, firc_strat_fault(dir, "user:bad", ENOMEM, &read));
    dsy_user_files_free(&read);
    ASSERT_EQ(0, firc_strat_fault("/nonexistent/tstrat", "user:bad", EIO, &read));
    PASS();
}

TEST pin_of_a_strategy_with_an_uploaded_file_resolves(void)
{
    put("x", WITH_FILE);
    ASSERT(!resolves(dir, "user:x", false));
    put_blob("own.bin", "abc");
    ASSERT(resolves(dir, "user:x", false));
    drop_blob("own.bin");
    ASSERT(!resolves(dir, "user:x", false));
    PASS();
}

TEST file_removed_by_hand_makes_the_row_need_it(void)
{
    put("x", WITH_FILE);
    put_blob("own.bin", "abc");
    ASSERT(list() != (size_t)-1);
    ASSERT_STR_EQ("", find("user:x")->error);
    drop_blob("own.bin");
    ASSERT(list() != (size_t)-1);
    ASSERT_STR_EQ("stage 1: needs the file own.bin", find("user:x")->error);
    ASSERT_STR_EQ(WITH_FILE, find("user:x")->text);
    put_blob("own.bin", "abc");
    ASSERT(list() != (size_t)-1);
    ASSERT_STR_EQ("", find("user:x")->error);
    PASS();
}

TEST file_changed_by_hand_is_read_again(void)
{
    char why[160];
    put_blob("own.bin", "abc");
    ASSERT_EQ(201, add(dir, "x", WITH_FILE, why, sizeof why));
    ASSERT_EQ(409, add(dir, "y", WITH_FILE, why, sizeof why));
    ASSERT_STR_EQ("same strategy as user:x", why);
    ASSERT_EQ(409, add(dir, "y", "--lua-desync=fake:blob=0x616263:tcp_md5 --lua-desync=multisplit:pos=2", why,
                                  sizeof why));
    put_blob("own.bin", "abd");
    ASSERT_EQ(201, add(dir, "y", "--lua-desync=fake:blob=0x616263:tcp_md5 --lua-desync=multisplit:pos=2", why,
                                  sizeof why));
    PASS();
}

TEST all_or_nothing(void)
{
    const firc_strat_new_t v[] = {{"a", OK_A}, {"b", OK_B}, {"mine", "--lua-desync=multisplit:pos=1,97"}};
    put("mine", "--lua-desync=multisplit:pos=1,96");
    ASSERT_EQ(409, firc_strat_add_all(dir, v, 3, &no));
    ASSERT_STR_EQ("taken", no.code);
    ASSERT_STR_EQ("mine", no.arg);
    ASSERT_EQ(2u, (unsigned)no.at);
    ASSERT_EQ(1, nfiles());
    ASSERT_EQ(201, firc_strat_add_all(dir, v, 2, &no));
    ASSERT_EQ(3, nfiles());
    ASSERT_EQ(91 + 3, list());
    ASSERT_STR_EQ(OK_A, find("user:a")->text);
    ASSERT_STR_EQ(OK_B, find("user:b")->text);
    PASS();
}

TEST write_error_removes_what_this_call_wrote(void)
{
    const firc_strat_new_t v[] = {{"a", OK_A}, {"b", OK_B}, {"c", "--lua-desync=multisplit:pos=1,97"}};
    put("old", "--lua-desync=multisplit:pos=1,96");
    g_links_left = 2;
    ASSERT_EQ(500, firc_strat_add_all(dir, v, 3, &no));
    ASSERT_STR_EQ("io", no.code);
    ASSERT_STR_EQ(strerror(EIO), no.why);
    ASSERT_EQ(2u, (unsigned)no.at);
    ASSERT_EQ(1, nfiles());
    g_links_left = -1;
    g_syncs_left = 1;
    ASSERT_EQ(500, firc_strat_add_all(dir, v, 3, &no));
    ASSERT_STR_EQ("io", no.code);
    ASSERT_STR_EQ(strerror(ENOSPC), no.why);
    ASSERT_EQ(1u, (unsigned)no.at);
    ASSERT_EQ(1, nfiles());
    g_syncs_left = -1;
    ASSERT_EQ(91 + 1, list());
    ASSERT(find("user:old"));
    ASSERT_EQ(201, firc_strat_add_all(dir, v, 3, &no));
    PASS();
}

TEST a_copy_by_hand_during_an_add_wins(void)
{
    const firc_strat_new_t v[] = {{"a", OK_A}, {"b", OK_B}, {"c", "--lua-desync=multisplit:pos=1,97"}};
    g_copied_meanwhile = "b";
    ASSERT_EQ(409, firc_strat_add_all(dir, v, 3, &no));
    ASSERT_STR_EQ("taken", no.code);
    ASSERT_STR_EQ("b", no.arg);
    ASSERT_EQ(1u, (unsigned)no.at);
    ASSERT_EQ(1, nfiles());
    list();
    ASSERT_STR_EQ("copy", by_name("b")->text);
    PASS();
}

TEST an_add_and_a_delete_reach_the_disk(void)
{
    const firc_strat_new_t v[] = {{"a", OK_A}, {"b", OK_B}};
    char why[160];
    ASSERT_EQ(201, firc_strat_add_all(dir, v, 2, &no));
    ASSERT_EQ(1, g_dir_syncs);
    ASSERT_EQ(204, del(dir, "a", why, sizeof why));
    ASSERT_EQ(2, g_dir_syncs);
    PASS();
}

TEST a_delete_tells_whether_something_plays_differently(void)
{
    char why[160];
    put("a", OK_A);
    put("b", "--payload=tls_client_hello " OK_A);
    put("c", BAD_ARG);
    ASSERT_EQ(204, del(dir, "c", why, sizeof why));
    ASSERT_FALSE(g_changed);
    ASSERT_EQ(204, del(dir, "b", why, sizeof why));
    ASSERT_FALSE(g_changed);
    put("b", "--payload=tls_client_hello " OK_A);
    ASSERT_EQ(204, del(dir, "a", why, sizeof why));
    ASSERT(g_changed);
    ASSERT_EQ(404, del(dir, "a", why, sizeof why));
    ASSERT_FALSE(g_changed);
    PASS();
}

TEST temp_files_of_a_crash_go_with_the_next_add(void)
{
    char why[160], path[256];
    put(".old.tmp", OK_A);
    put(".tmp", "x");
    put(".keepme", "x");
    snprintf(path, sizeof path, "%s/.dir.tmp", dir);
    ASSERT_EQ(0, mkdir(path, 0755));
    ASSERT_EQ(201, add(dir, "x", OK_B, why, sizeof why));
    ASSERT_EQ(4, nfiles());
    snprintf(path, sizeof path, "%s/.old.tmp", dir);
    ASSERT_EQ(-1, access(path, F_OK));
    PASS();
}

TEST equal_ones_in_one_call_are_refused_naming_both(void)
{
    const firc_strat_new_t same[] = {{"a", OK_A}, {"b", OK_B}, {"c", "--payload=tls_client_hello " OK_A}};
    const firc_strat_new_t name[] = {{"a", OK_A}, {"a", OK_A}};
    ASSERT_EQ(409, firc_strat_add_all(dir, same, 3, &no));
    ASSERT_STR_EQ("same", no.code);
    ASSERT_STR_EQ("user:a", no.arg);
    ASSERT_EQ(2u, (unsigned)no.at);
    ASSERT_EQ(409, firc_strat_add_all(dir, name, 2, &no));
    ASSERT_STR_EQ("taken", no.code);
    ASSERT_STR_EQ("a", no.arg);
    ASSERT_EQ(1u, (unsigned)no.at);
    ASSERT_EQ(0, nfiles());
    PASS();
}

static void fill(int from, int to)
{
    char name[16], text[96];
    for (int i = from; i < to; i++) {
        snprintf(name, sizeof name, "s%02d", i);
        snprintf(text, sizeof text, "--lua-desync=multisplit:pos=1,%d", 200 + i);
        put(name, text);
    }
}

TEST free_slots_too_few_is_room_with_the_count(void)
{
    const firc_strat_new_t v[] = {{"a", OK_A},
                                  {"b", OK_B},
                                  {"c", "--lua-desync=multisplit:pos=1,97"},
                                  {"d", "--lua-desync=multisplit:pos=1,96"}};
    fill(0, 62);
    put("broken", BAD_ARG);
    put("Upper", "--lua-desync=multisplit:pos=1,95");
    ASSERT_EQ(409, firc_strat_add_all(dir, v, 4, &no));
    ASSERT_STR_EQ("room", no.code);
    ASSERT_STR_EQ("2", no.arg);
    ASSERT_EQ(4u, (unsigned)no.at);
    ASSERT_EQ(64, nfiles());
    ASSERT_EQ(201, firc_strat_add_all(dir, v, 2, &no));
    ASSERT_EQ(66, nfiles());
    PASS();
}

TEST texts_over_512k_together_are_text_long(void)
{
    static firc_strat_new_t v[33];
    char *big = malloc(16385);
    memset(big, ' ', 16384);
    big[16384] = 0;
    for (int i = 0; i < 32; i++)
        v[i] = (firc_strat_new_t){"x", big};
    v[32] = (firc_strat_new_t){"y", " "};
    int over = firc_strat_add_all(dir, v, 33, &no);
    firc_strat_no_t first = no;
    int fits = firc_strat_add_all(dir, v, 32, &no);
    free(big);
    ASSERT_EQ(400, over);
    ASSERT_STR_EQ("text_long", first.code);
    ASSERT_STR_EQ("524288", first.arg);
    ASSERT_EQ(33u, (unsigned)first.at);
    ASSERT_EQ(400, fits);
    ASSERT_STR_EQ("no_tls", no.code);
    PASS();
}

TEST every_refusal_of_an_add_has_its_code(void)
{
    static const struct {
        const char *name, *text;
        int status;
        const char *code, *arg;
    } t[] = {
        {"Bad", OK_A, 400, "name", "Bad"},
        {"x", BAD_ARG, 400, "argument", "tcp_nop_del"},
        {"x", "hello", 400, "no_tls", ""},
        {"x", OK_A " --new " OK_B, 400, "several", "2"},
        {"x", "--blob=x:@/a/own.bin --lua-desync=fake:blob=x", 400, "file", "own.bin"},
        {"x", G1, 409, "same", "golden:1"},
        {"held", OK_A, 409, "taken", "held"},
        {"x", OK_B, 409, "same", "user:held"},
    };
    char *big = malloc(16386);
    put("held", OK_B);
    for (size_t i = 0; i < sizeof t / sizeof *t; i++) {
        const firc_strat_new_t one = {t[i].name, t[i].text};
        ASSERT_EQ_FMT(t[i].status, firc_strat_add_all(dir, &one, 1, &no), "%d");
        ASSERT_STR_EQ(t[i].code, no.code);
        ASSERT_STR_EQ(t[i].arg, no.arg);
        ASSERT(no.why[0]);
        ASSERT_EQ(0u, (unsigned)no.at);
    }
    memset(big, ' ', 16385);
    big[16385] = 0;
    const firc_strat_new_t one = {"x", big};
    int rc = firc_strat_add_all(dir, &one, 1, &no);
    free(big);
    ASSERT_EQ(400, rc);
    ASSERT_STR_EQ("text_long", no.code);
    ASSERT_STR_EQ("16384", no.arg);
    ASSERT_EQ(1, nfiles());
    PASS();
}

TEST a_cut_argument_ends_with_a_whole_letter(void)
{
    char name[121];
    for (int i = 0; i < 60; i++)
        memcpy(name + 2 * i, "\xd0\xb6", 2);
    name[120] = 0;
    const firc_strat_new_t one = {name, OK_A};
    ASSERT_EQ(400, firc_strat_add_all(dir, &one, 1, &no));
    ASSERT_EQ(94u, (unsigned)strlen(no.arg));
    ASSERT_EQ(0, strncmp(name, no.arg, 94));
    PASS();
}

TEST file_copied_by_hand_with_two_strategies_says_use_the_webui(void)
{
    put("two", OK_A "\n--new\n" OK_B);
    ASSERT_EQ(91 + 1, list());
    const firc_strat_t *r = find("user:two");
    ASSERT_STR_EQ("holds 2 strategies, add it in the WebUI", r->error);
    ASSERT_STR_EQ("several", r->code);
    ASSERT_STR_EQ("2", r->arg);
    PASS();
}

TEST rows_tell_their_parts_and_their_refusal(void)
{
    char name[201];
    memset(name, 'b', 200);
    name[200] = 0;
    put("two", "--lua-desync=fake:blob=tls_clienthello_vk_com:tcp_md5 --lua-desync=multidisorder:pos=2,midsld");
    put("ttl", BAD_ARG);
    put(name, OK_A);
    ASSERT_EQ(91 + 3, list());
    const firc_strat_t *r = find("user:two");
    ASSERT_EQ(2u, (unsigned)r->n_parts);
    ASSERT_STR_EQ("fake", r->parts[0].kind);
    ASSERT_STR_EQ("vk.com", r->parts[0].arg);
    ASSERT_STR_EQ("disorder", r->parts[1].kind);
    ASSERT_STR_EQ("2,midsld", r->parts[1].arg);
    ASSERT_STR_EQ("", r->code);
    r = find("user:ttl");
    ASSERT_EQ(0u, (unsigned)r->n_parts);
    ASSERT_STR_EQ("argument", r->code);
    ASSERT_STR_EQ("tcp_nop_del", r->arg);
    ASSERT_STR_EQ("name", by_name(name)->code);
    ASSERT_STR_EQ(name, by_name(name)->arg);
    r = find("golden:1");
    ASSERT_EQ(2u, (unsigned)r->n_parts);
    ASSERT_STR_EQ("www.microsoft.com", r->parts[0].arg);
    ASSERT_STR_EQ("split", r->parts[1].kind);
    ASSERT_STR_EQ("1,midsld", r->parts[1].arg);
    ASSERT_EQ(0u, (unsigned)find("none")->n_parts);
    ASSERT_EQ(1u, (unsigned)find("quic:1")->n_parts);
    PASS();
}

static firc_strat_found_t found;

static int split(const char *text)
{
    firc_strat_found_free(&found);
    return firc_strat_parse(dir, text, &found, &no);
}

TEST the_22nd_quic_strategy_has_no_room(void)
{
    char text[21][96], name[21][8], why[160];
    firc_strat_new_t v[22];
    for (int i = 0; i < 21; i++) {
        snprintf(text[i], sizeof text[i], "--filter-udp=443 --lua-desync=udplen:increment=%d", i + 1);
        snprintf(name[i], sizeof name[i], "q%d", i);
        v[i] = (firc_strat_new_t){name[i], text[i]};
    }
    v[21] = (firc_strat_new_t){"t", OK_A};
    put("q", "--filter-udp=443 --lua-desync=udplen:increment=30");
    ASSERT_EQ(409, firc_strat_add_all(dir, v, 22, &no));
    ASSERT_STR_EQ("quic_room", no.code);
    ASSERT_STR_EQ("1", no.arg);
    ASSERT_STR_EQ("1 over the limit of 21 for quic", no.why);
    ASSERT_EQ(22u, (unsigned)no.at);
    ASSERT_EQ(1, nfiles());
    ASSERT_EQ(201, firc_strat_add_all(dir, v + 1, 21, &no));
    ASSERT_EQ(201, add(dir, "t2", OK_B, why, sizeof why));
    ASSERT_EQ(200, split(OK_A));
    ASSERT_EQ(0u, (unsigned)found.free_quic);
    ASSERT_EQ(41u, (unsigned)found.free);
    firc_strat_found_free(&found);
    put("q90", "--filter-udp=443 --lua-desync=udplen:increment=31");
    put("q91", "--filter-udp=443 --lua-desync=udplen:increment=32");
    ASSERT_EQ(91 + 25, list());
    ASSERT_STR_EQ("quic_room", find("user:q91")->code);
    ASSERT_STR_EQ("2", find("user:q91")->arg);
    ASSERT(find("user:q91")->quic);
    ASSERT(!resolves(dir, "user:q91", true));
    ASSERT_STR_EQ("", find("user:t2")->code);
    PASS();
}

TEST proposed_names_take_the_first_free_numbers(void)
{
    put("strategy-1", OK_A);
    put("strategy-3", BAD_ARG);
    ASSERT_EQ(200, split("--lua-desync=multisplit:pos=1,71 --new --lua-desync=rst --new --lua-desync=multisplit:pos=1,72"));
    ASSERT_EQ(3u, (unsigned)found.n);
    ASSERT_STR_EQ("strategy-2", found.about[0].name);
    ASSERT_STR_EQ("strategy-4", found.about[1].name);
    ASSERT_STR_EQ("strategy-5", found.about[2].name);
    ASSERT_EQ(63u, (unsigned)found.free);
    ASSERT_EQ(2, nfiles());
    firc_strat_found_free(&found);
    PASS();
}

TEST parse_knows_the_built_in_and_the_saved_ones(void)
{
    put("mine", OK_A);
    ASSERT_EQ(200, split(G1 " --new " OK_A " --new " OK_B " --new " OK_A " --new --lua-desync=rst"));
    ASSERT_EQ(5u, (unsigned)found.n);
    ASSERT_STR_EQ("golden:1", found.about[0].same);
    ASSERT_STR_EQ("user:mine", found.about[1].same);
    ASSERT_STR_EQ("", found.about[2].same);
    ASSERT_STR_EQ("", found.about[3].same);
    ASSERT_STR_EQ("same", found.v[3].u.code);
    ASSERT_STR_EQ("", found.about[4].same);
    firc_strat_found_free(&found);
    PASS();
}

TEST parse_knows_the_built_in_quic_decoy(void)
{
    ASSERT_EQ(200, split("--filter-udp=443 --lua-desync=fake:blob=quic_initial:repeats=6"
                         " --new --filter-udp=443 --lua-desync=fake:blob=quic_initial:repeats=7"));
    ASSERT_EQ(2u, (unsigned)found.n);
    ASSERT_STR_EQ("quic:25", found.about[0].same);
    ASSERT_STR_EQ("", found.about[1].same);
    firc_strat_found_free(&found);
    PASS();
}

TEST parse_of_nothing_is_refused_whole(void)
{
    char *big = malloc(65538);
    memset(big, ' ', 65537);
    big[65537] = 0;
    int rc = split(big);
    free(big);
    ASSERT_EQ(400, rc);
    ASSERT_STR_EQ("text_long", no.code);
    ASSERT_STR_EQ("65536", no.arg);
    ASSERT_EQ(400, split("hello"));
    ASSERT_STR_EQ("no_tls", no.code);
    ASSERT_EQ(400, split(""));
    ASSERT_STR_EQ("no_tls", no.code);
    ASSERT_EQ(400, split("--dpi-desync=fake"));
    ASSERT_STR_EQ("nfqws1", no.code);
    ASSERT_EQ(0u, (unsigned)found.n);
    ASSERT_EQ(NULL, found.v);
    PASS();
}

TEST parse_needs_the_strategies_directory(void)
{
    char path[256];
    put("x", OK_A);
    snprintf(path, sizeof path, "%s/x", dir);
    ASSERT_EQ(500, firc_strat_parse(path, OK_B, &found, &no));
    ASSERT_STR_EQ("io", no.code);
    ASSERT_STR_EQ(strerror(ENOTDIR), no.why);
    PASS();
}

TEST parse_tells_the_uploaded_file_and_its_date(void)
{
    struct timespec when[2] = {{1700000000, 0}, {1700000000, 0}};
    char path[256];
    ASSERT_EQ(200, split(WITH_FILE));
    ASSERT_EQ(DSY_CAND_FILE, found.v[0].state);
    ASSERT_STR_EQ("own.bin", found.v[0].u.arg);
    ASSERT_STR_EQ("", found.about[0].file);
    put_blob("own.bin", "abc");
    put_blob("stun", "abc");
    snprintf(path, sizeof path, "%s/own.bin", blobs);
    ASSERT_EQ(0, utimensat(AT_FDCWD, path, when, 0));
    ASSERT_EQ(200, split(WITH_FILE " --new --blob=y:@own.bin --lua-desync=multisplit:seqovl=5:seqovl_pattern=y:pos=9"
                                   " --new --lua-desync=fake:blob=stun:tcp_md5 --lua-desync=multisplit:pos=2"));
    ASSERT_EQ(3u, (unsigned)found.n);
    ASSERT_STR_EQ("own.bin", found.about[0].file);
    ASSERT_EQ(1700000000, (long)found.about[0].at);
    ASSERT_STR_EQ("own.bin", found.about[1].file);
    ASSERT_STR_EQ("", found.about[2].file);
    setenv("FIRC_STRATEGY_FILES_DIR", path, 1);
    ASSERT_EQ(200, split(WITH_FILE));
    ASSERT_STR_EQ("io", found.v[0].u.code);
    ASSERT_STR_EQ("", found.about[0].file);
    firc_strat_found_free(&found);
    PASS();
}

static void next_tick(void)
{
    nanosleep(&(struct timespec){0, 20000000}, NULL);
}

static int scans(void)
{
    int n = g_scans;
    g_scans = 0;
    return n;
}

TEST unchanged_directories_are_read_once(void)
{
    size_t n = 0;
    firc_strat_own_t *users = NULL;
    bool known = false;
    put("a", WITH_FILE);
    put("b", BAD_ARG);
    put_blob("own.bin", "abc");
    g_later = 10;
    for (int i = 0; i < 2; i++) {
        ASSERT_EQ(91 + 2, list());
        ASSERT_STR_EQ(WITH_FILE, find("user:a")->text);
        ASSERT_EQ(2u, (unsigned)find("user:a")->n_parts);
        ASSERT_STR_EQ("argument", find("user:b")->code);
        ASSERT_EQ(200, split(WITH_FILE " --new " OK_A));
        ASSERT_STR_EQ("user:a", found.about[0].same);
        ASSERT_STR_EQ("", found.about[1].same);
        firc_strat_found_free(&found);
        ASSERT_EQ(0, firc_strat_users(dir, &users, &n));
        ASSERT_EQ(1u, (unsigned)n);
        free(users);
        ASSERT_EQ(0, firc_strat_resolve(dir, "user:a", false, &known));
        ASSERT(known);
    }
    ASSERT_EQ(1, scans());
    firc_strat_end();
    ASSERT_EQ(91 + 2, list());
    ASSERT_EQ(1, scans());
    PASS();
}

TEST each_change_by_hand_is_seen(void)
{
    char path[256], to[256], other[96];
    struct stat st;
    put("a", "--lua-desync=multisplit:pos=1,70");
    put("f", WITH_FILE);
    mkdir(blobs, 0755);
    g_later = 10;
    ASSERT_EQ(91 + 2, list());
    ASSERT_EQ(91 + 2, list());
    ASSERT_EQ(1, scans());
    next_tick();

    snprintf(path, sizeof path, "%s/a", dir);
    ASSERT_EQ(0, lstat(path, &st));
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    ASSERT_EQ(32, write(fd, "--lua-desync=multisplit:pos=1,71", 32));
    ASSERT_EQ(0, futimens(fd, (struct timespec[2]){st.st_atim, st.st_mtim}));
    close(fd);
    list();
    ASSERT_STR_EQ("--lua-desync=multisplit:pos=1,71", find("user:a")->text);

    put("b", OK_B);
    ASSERT_EQ(91 + 3, list());
    snprintf(to, sizeof to, "%s/z", dir);
    ASSERT_EQ(0, rename(path, to));
    ASSERT_EQ(91 + 3, list());
    ASSERT(find("user:z"));
    ASSERT_EQ(0, unlink(to));
    ASSERT_EQ(91 + 2, list());

    put_blob("own.bin", "abc");
    list();
    ASSERT_STR_EQ("", find("user:f")->code);
    put_blob("own.bin", "");
    list();
    ASSERT_STR_EQ("file", find("user:f")->code);
    drop_blob("own.bin");
    list();
    ASSERT_STR_EQ("stage 1: needs the file own.bin", find("user:f")->error);

    snprintf(other, sizeof other, "%s/other", root);
    size_t n = 0;
    firc_strat_free(rows, nrows);
    nrows = 0;
    ASSERT_EQ(0, firc_strat_list(other, rows, 256, &n));
    nrows = n;
    ASSERT_EQ(91u, (unsigned)n);
    PASS();
}

TEST files_that_live_only_during_a_scan_are_gone_at_the_next(void)
{
    put("a", OK_A);
    put("f", WITH_FILE);
    mkdir(blobs, 0755);
    g_later = 10;
    next_tick();
    g_passing = true;
    ASSERT_EQ(91 + 3, list());
    ASSERT_STR_EQ("", find("user:f")->code);
    ASSERT_EQ(91 + 2, list());
    ASSERT_STR_EQ("file", find("user:f")->code);
    PASS();
}

TEST a_fresh_change_is_read_again_until_it_is_old_enough(void)
{
    char path[256];
    struct stat st;
    put("a", OK_A);
    put_blob("own.bin", "abc");
    snprintf(path, sizeof path, "%s/own.bin", blobs);
    ASSERT_EQ(0, lstat(path, &st));
    g_stopped = st.st_ctim.tv_sec;
    list();
    list();
    ASSERT_EQ(2, scans());
    g_later = 2;
    list();
    list();
    ASSERT_EQ(2, scans());
    g_later = -100;
    list();
    list();
    ASSERT_EQ(2, scans());
    g_later = 3;
    list();
    list();
    ASSERT_EQ(1, scans());
    PASS();
}

TEST quic_places_are_never_more_than_all_places(void)
{
    fill(0, 63);
    ASSERT_EQ(200, split(OK_A));
    ASSERT_EQ(1u, (unsigned)found.free);
    ASSERT_EQ(1u, (unsigned)found.free_quic);
    firc_strat_found_free(&found);
    PASS();
}

TEST a_refused_quic_file_is_still_for_quic(void)
{
    put("broken", "--filter-udp=443 --nosuch --lua-desync=fake:blob=stun");
    put("two", "--filter-udp=443 --lua-desync=fake:blob=stun --new --filter-udp=443 --lua-desync=udplen:increment=8");
    put("tls", "--nosuch --lua-desync=multisplit:pos=1");
    ASSERT_EQ(91 + 3, list());
    ASSERT_STR_EQ("argument", find("user:broken")->code);
    ASSERT(find("user:broken")->quic);
    ASSERT_STR_EQ("several", find("user:two")->code);
    ASSERT(find("user:two")->quic);
    ASSERT_FALSE(find("user:tls")->quic);
    PASS();
}

TEST a_scan_with_a_read_error_is_not_kept(void)
{
    char path[256];
    if (geteuid() == 0)
        SKIP();
    put("a", OK_A);
    put_blob("own.bin", "abc");
    snprintf(path, sizeof path, "%s/own.bin", blobs);
    chmod(path, 0);
    g_later = 10;
    list();
    ASSERT_EQ(200, split(WITH_FILE));
    ASSERT_STR_EQ("io", found.v[0].u.code);
    ASSERT_EQ(1, scans());
    list();
    ASSERT_EQ(1, scans());
    snprintf(path, sizeof path, "%s/a", dir);
    chmod(path, 0);
    list();
    list();
    ASSERT_EQ(2, scans());
    firc_strat_found_free(&found);
    PASS();
}

TEST a_crowd_of_files_is_not_kept(void)
{
    char path[256];
    fill(0, 65);
    g_later = 10;
    list();
    list();
    ASSERT_EQ(2, scans());
    snprintf(path, sizeof path, "%s/s64", dir);
    unlink(path);
    list();
    list();
    ASSERT_EQ(1, scans());
    PASS();
}

TEST files_dir_is_the_default_without_the_env_and_follows_it(void)
{
    unsetenv("FIRC_STRATEGY_FILES_DIR");
    ASSERT_STR_EQ("/etc/firc/blobs", firc_strat_files_dir());
    setenv("FIRC_STRATEGY_FILES_DIR", "/tmp/blobs-elsewhere", 1);
    ASSERT_STR_EQ("/tmp/blobs-elsewhere", firc_strat_files_dir());
    PASS();
}

TEST strat_dir_is_the_default_without_the_env(void)
{
    unsetenv("FIRC_STRATEGIES_DIR");
    ASSERT_STR_EQ("/etc/firc/strategies", firc_strat_dir());
    PASS();
}

TEST strat_dir_follows_the_env(void)
{
    setenv("FIRC_STRATEGIES_DIR", "/tmp/strat-elsewhere", 1);
    ASSERT_STR_EQ("/tmp/strat-elsewhere", firc_strat_dir());
    unsetenv("FIRC_STRATEGIES_DIR");
    PASS();
}

static const char *order_file(void)
{
    static char text[512];
    char path[256];
    snprintf(path, sizeof path, "%s/.order", dir);
    FILE *f = fopen(path, "r");
    if (f == NULL)
        return "<none>";
    size_t n = fread(text, 1, sizeof text - 1, f);
    fclose(f);
    text[n] = 0;
    return text;
}

static void put_order_file(const char *text)
{
    char path[256];
    snprintf(path, sizeof path, "%s/.order", dir);
    FILE *f = fopen(path, "w");
    fputs(text, f);
    fclose(f);
}

static int order(const char *const *above, size_t na, const char *const *below, size_t nb)
{
    const char *all[8];
    memset(&no, 0, sizeof no);
    for (size_t i = 0; i < na + nb; i++)
        all[i] = i < na ? above[i] : below[i - na];
    return firc_strat_order_put(dir, all, na + nb, na, &no);
}

TEST an_order_is_written_as_lines_around_a_star(void)
{
    char path[256];
    struct stat st;
    put("a", OK_A);
    put("b", OK_B);
    put("broken", BAD_ARG);
    ASSERT_EQ(204, order((const char *const[]){"broken", "a"}, 2, (const char *const[]){"b"}, 1));
    ASSERT_STR_EQ("broken\na\n*\nb\n", order_file());
    snprintf(path, sizeof path, "%s/.order", dir);
    ASSERT_EQ(0, stat(path, &st));
    ASSERT_EQ(0644, st.st_mode & 07777);
    ASSERT_EQ(204, order(NULL, 0, (const char *const[]){"a"}, 1));
    ASSERT_STR_EQ("*\na\n", order_file());
    ASSERT_EQ(204, order((const char *const[]){"b"}, 1, NULL, 0));
    ASSERT_STR_EQ("b\n*\n", order_file());
    snprintf(path, sizeof path, "%s/..order.tmp", dir);
    ASSERT_EQ(-1, access(path, F_OK));
    ASSERT_EQ(204, order(NULL, 0, NULL, 0));
    ASSERT_STR_EQ("<none>", order_file());
    ASSERT_EQ(204, order(NULL, 0, NULL, 0));
    PASS();
}

TEST an_order_takes_only_the_names_the_list_gives(void)
{
    put("a", OK_A);
    put("b", OK_B);
    put("Bad", OK_A);
    ASSERT_EQ(204, order((const char *const[]){"b"}, 1, (const char *const[]){"a"}, 1));
    ASSERT_EQ(400, order((const char *const[]){"Bad"}, 1, NULL, 0));
    ASSERT_STR_EQ("name", no.code);
    ASSERT_STR_EQ("Bad", no.arg);
    ASSERT_STR_EQ("name must match ^[a-z0-9][a-z0-9_-]{0,31}$", no.why);
    ASSERT_EQ(400, order((const char *const[]){"b", "a"}, 2, (const char *const[]){"a"}, 1));
    ASSERT_STR_EQ("twice", no.code);
    ASSERT_STR_EQ("a", no.arg);
    ASSERT_STR_EQ("a is given twice", no.why);
    ASSERT_EQ(400, order((const char *const[]){"b", "zz"}, 2, NULL, 0));
    ASSERT_STR_EQ("unknown", no.code);
    ASSERT_STR_EQ("zz", no.arg);
    ASSERT_STR_EQ("no strategy named zz", no.why);
    ASSERT_EQ(400, order(NULL, 0, (const char *const[]){".order"}, 1));
    ASSERT_STR_EQ("name", no.code);
    ASSERT_STR_EQ("b\n*\na\n", order_file());
    PASS();
}

TEST a_failed_write_keeps_the_old_order(void)
{
    char path[256];
    put("a", OK_A);
    put("b", OK_B);
    ASSERT_EQ(204, order((const char *const[]){"a"}, 1, (const char *const[]){"b"}, 1));
    snprintf(path, sizeof path, "%s/..order.tmp", dir);
    ASSERT_EQ(0, mkdir(path, 0755));
    snprintf(path, sizeof path, "%s/..order.tmp/x", dir);
    FILE *f = fopen(path, "w");
    ASSERT(f != NULL);
    fclose(f);
    ASSERT_EQ(500, order((const char *const[]){"b"}, 1, NULL, 0));
    ASSERT_STR_EQ("io", no.code);
    ASSERT_STR_EQ("a\n*\nb\n", order_file());
    PASS();
}

TEST a_failed_rename_leaves_no_temp_behind(void)
{
    char path[256];
    put("a", OK_A);
    snprintf(path, sizeof path, "%s/.order", dir);
    ASSERT_EQ(0, mkdir(path, 0755));
    snprintf(path, sizeof path, "%s/.order/x", dir);
    FILE *f = fopen(path, "w");
    ASSERT(f != NULL);
    fclose(f);
    ASSERT_EQ(500, order((const char *const[]){"a"}, 1, NULL, 0));
    ASSERT_STR_EQ("io", no.code);
    snprintf(path, sizeof path, "%s/..order.tmp", dir);
    ASSERT_EQ(-1, access(path, F_OK));
    PASS();
}

TEST deleting_a_strategy_drops_its_line(void)
{
    char why[256];
    put("a", OK_A);
    put("b", OK_B);
    put("c", G1);
    ASSERT_EQ(204, order((const char *const[]){"c", "a"}, 2, (const char *const[]){"b"}, 1));
    ASSERT_EQ(204, del(dir, "a", why, sizeof why));
    ASSERT_STR_EQ("c\n*\nb\n", order_file());
    ASSERT_EQ(204, del(dir, "b", why, sizeof why));
    ASSERT_STR_EQ("c\n*\n", order_file());
    put("d", OK_A);
    put_order_file("d\nd\n");
    ASSERT_EQ(204, del(dir, "d", why, sizeof why));
    ASSERT_STR_EQ("d\nd\n", order_file());
    put_order_file("c\r\n");
    ASSERT_EQ(204, del(dir, "c", why, sizeof why));
    ASSERT_STR_EQ("<none>", order_file());
    PASS();
}

TEST the_order_file_is_no_strategy(void)
{
    put("a", OK_A);
    size_t before = list();
    ASSERT(before != (size_t)-1);
    ASSERT_EQ(204, order((const char *const[]){"a"}, 1, NULL, 0));
    firc_strat_store_drop();
    ASSERT_EQ(before, list());
    ASSERT(by_name("a") != NULL);
    ASSERT_EQ(NULL, by_name(".order"));
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    GREATEST_SET_SETUP_CB(setup_cb, NULL);
    GREATEST_SET_TEARDOWN_CB(teardown_cb, NULL);
    RUN_TEST(missing_dir_lists_builtins_only);
    RUN_TEST(missing_dir_remove_is_404);
    RUN_TEST(first_add_creates_dir_0755_and_file_0644_under_a_strict_umask);
    RUN_TEST(add_list_remove_round_trip_keeps_the_pasted_text);
    RUN_TEST(bad_names_are_400_on_add_and_touch_nothing);
    RUN_TEST(remove_refuses_path_like_names_and_never_leaves_the_dir);
    RUN_TEST(bad_name_does_not_create_outside_file);
    RUN_TEST(name_of_32_chars_is_accepted_and_33_is_not);
    RUN_TEST(text_of_exactly_16384_bytes_is_accepted_and_one_more_is_not);
    RUN_TEST(ident_of_shipped_blobs_is_the_one_tunvless_keeps);
    RUN_TEST(parse_refusal_names_the_parameter);
    RUN_TEST(duplicate_of_golden_is_409_naming_it);
    RUN_TEST(duplicate_of_silver_is_409_naming_it);
    RUN_TEST(duplicate_of_user_ident_is_409_and_same_name_is_409);
    RUN_TEST(add_refuses_a_name_held_by_a_dangling_symlink);
    RUN_TEST(stale_temp_file_is_replaced_by_the_next_add);
    RUN_TEST(list_skips_dotfiles);
    RUN_TEST(sixty_fifth_is_409);
    RUN_TEST(hand_copied_files_are_listed_with_their_own_error_and_text);
    RUN_TEST(long_hand_copied_name_is_shown_whole_and_removable);
    RUN_TEST(bad_named_file_can_be_removed_by_its_name);
    RUN_TEST(file_past_the_limit_carries_the_limit_reason);
    RUN_TEST(symlink_to_a_file_outside_is_an_error_row_never_followed);
    RUN_TEST(unwritable_dir_is_500_with_errno_and_no_temp_left);
    RUN_TEST(unreadable_dir_refuses_an_add_with_errno_and_writes_nothing);
    RUN_TEST(dir_that_cannot_be_created_is_500_with_errno);
    RUN_TEST(list_with_too_small_a_cap_reports_instead_of_dropping_rows);
    RUN_TEST(unreadable_dir_is_an_error_not_a_builtins_only_list);
    RUN_TEST(dir_given_as_a_file_is_an_error);
    RUN_TEST(removing_a_directory_with_a_valid_name_is_400);
    RUN_TEST(resolve_accepts_valid_ids_only);
    RUN_TEST(resolve_with_missing_dir_keeps_builtins);
    RUN_TEST(a_strategy_resolves_for_its_own_protocol_alone);
    RUN_TEST(the_22nd_quic_strategy_has_no_room);
    RUN_TEST(users_lists_the_valid_names_and_known_reads_them);
    RUN_TEST(users_of_a_dir_that_cannot_be_read_say_why);
    RUN_TEST(add_needs_the_file_a_strategy_names);
    RUN_TEST(unreadable_files_directory_is_an_error_not_no_files);
    RUN_TEST(refused_strategy_is_not_blamed_on_another_ones_read_error);
    RUN_TEST(pin_of_a_strategy_with_an_uploaded_file_resolves);
    RUN_TEST(file_removed_by_hand_makes_the_row_need_it);
    RUN_TEST(file_changed_by_hand_is_read_again);
    RUN_TEST(files_dir_is_the_default_without_the_env_and_follows_it);
    RUN_TEST(strat_dir_is_the_default_without_the_env);
    RUN_TEST(strat_dir_follows_the_env);
    RUN_TEST(all_or_nothing);
    RUN_TEST(write_error_removes_what_this_call_wrote);
    RUN_TEST(equal_ones_in_one_call_are_refused_naming_both);
    RUN_TEST(free_slots_too_few_is_room_with_the_count);
    RUN_TEST(texts_over_512k_together_are_text_long);
    RUN_TEST(every_refusal_of_an_add_has_its_code);
    RUN_TEST(a_cut_argument_ends_with_a_whole_letter);
    RUN_TEST(file_copied_by_hand_with_two_strategies_says_use_the_webui);
    RUN_TEST(rows_tell_their_parts_and_their_refusal);
    RUN_TEST(proposed_names_take_the_first_free_numbers);
    RUN_TEST(parse_knows_the_built_in_and_the_saved_ones);
    RUN_TEST(parse_knows_the_built_in_quic_decoy);
    RUN_TEST(parse_of_nothing_is_refused_whole);
    RUN_TEST(parse_needs_the_strategies_directory);
    RUN_TEST(parse_tells_the_uploaded_file_and_its_date);
    RUN_TEST(a_copy_by_hand_during_an_add_wins);
    RUN_TEST(an_add_and_a_delete_reach_the_disk);
    RUN_TEST(a_delete_tells_whether_something_plays_differently);
    RUN_TEST(temp_files_of_a_crash_go_with_the_next_add);
    RUN_TEST(unchanged_directories_are_read_once);
    RUN_TEST(each_change_by_hand_is_seen);
    RUN_TEST(a_fresh_change_is_read_again_until_it_is_old_enough);
    RUN_TEST(files_that_live_only_during_a_scan_are_gone_at_the_next);
    RUN_TEST(quic_places_are_never_more_than_all_places);
    RUN_TEST(a_refused_quic_file_is_still_for_quic);
    RUN_TEST(a_scan_with_a_read_error_is_not_kept);
    RUN_TEST(a_crowd_of_files_is_not_kept);
    RUN_TEST(an_order_is_written_as_lines_around_a_star);
    RUN_TEST(an_order_takes_only_the_names_the_list_gives);
    RUN_TEST(a_failed_write_keeps_the_old_order);
    RUN_TEST(a_failed_rename_leaves_no_temp_behind);
    RUN_TEST(deleting_a_strategy_drops_its_line);
    RUN_TEST(the_order_file_is_no_strategy);
    GREATEST_MAIN_END();
}
