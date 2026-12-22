#include "greatest.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "firc/tstrat.h"
#include "../../../tunvless/src/desync/dsyuser.h"

#define G1 "--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000:repeats=1 --lua-desync=multisplit:pos=1,midsld"
#define OK_A "--lua-desync=multisplit:pos=1,99"
#define OK_B "--lua-desync=multisplit:pos=1,98"
#define BAD_AUTOTTL "--lua-desync=fake:blob=fake_default_tls:ip_autottl=-2,3-20:tcp_ts=-1000"

static char root[64];
static char dir[96];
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
    nrows = 0;
}

static void teardown_cb(void *ud)
{
    (void)ud;
    firc_strat_free(rows, nrows);
    nrows = 0;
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
    ASSERT_EQ(1 + 45 + 16 + 24, list());
    ASSERT_STR_EQ("none", rows[0].id);
    ASSERT_EQ(0, rows[0].kind);
    ASSERT_STR_EQ("golden:1", rows[1].id);
    ASSERT_EQ(1, rows[1].kind);
    ASSERT_STR_EQ("golden:45", rows[45].id);
    ASSERT_STR_EQ("silver:1", rows[46].id);
    ASSERT_EQ(2, rows[46].kind);
    ASSERT_STR_EQ("silver:16", rows[61].id);
    ASSERT_STR_EQ("quic:1", rows[62].id);
    ASSERT_EQ(4, rows[62].kind);
    ASSERT_STR_EQ("quic:24", rows[85].id);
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
    ASSERT_EQ(404, firc_strat_remove(dir, "x", why, sizeof why));
    PASS();
}

TEST first_add_creates_dir_0755_and_file_0644_under_a_strict_umask(void)
{
    char why[160];
    struct stat st;
    char path[256];
    mode_t old = umask(077);
    int rc = firc_strat_add(dir, "x", OK_A, why, sizeof why);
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
    ASSERT_EQ(201, firc_strat_add(dir, "x", paste, why, sizeof why));
    ASSERT_EQ(86 + 1, list());
    const firc_strat_t *u = find("user:x");
    ASSERT(u);
    ASSERT_EQ(3, u->kind);
    ASSERT_STR_EQ("x", u->name);
    ASSERT(!u->error[0]);
    ASSERT_STR_EQ(paste, u->text);
    ASSERT_EQ(204, firc_strat_remove(dir, "x", why, sizeof why));
    ASSERT_EQ(86, list());
    ASSERT_EQ(404, firc_strat_remove(dir, "x", why, sizeof why));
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
        ASSERT_EQ(400, firc_strat_add(dir, bad[i], OK_A, why, sizeof why));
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
        ASSERT_EQ(400, firc_strat_remove(dir, bad[i], why, sizeof why));
    ASSERT_EQ(0, access(esc, F_OK));
    ASSERT_EQ(1, nfiles());
    PASS();
}

TEST bad_name_does_not_create_outside_file(void)
{
    char why[160], esc[256];
    snprintf(esc, sizeof esc, "%s/escape", root);
    ASSERT_EQ(400, firc_strat_add(dir, "../escape", OK_A, why, sizeof why));
    ASSERT_EQ(-1, access(esc, F_OK));
    PASS();
}

TEST name_of_32_chars_is_accepted_and_33_is_not(void)
{
    char why[160];
    ASSERT_EQ(201, firc_strat_add(dir, "a2345678901234567890123456789012", OK_A, why, sizeof why));
    ASSERT_EQ(400, firc_strat_add(dir, "a23456789012345678901234567890123", OK_B, why, sizeof why));
    PASS();
}

TEST text_of_exactly_16384_bytes_is_accepted_and_one_more_is_not(void)
{
    char why[160];
    char *big = malloc(16384 + 2);
    memset(big, ' ', 16384 + 1);
    big[16385] = 0;
    memcpy(big, OK_A, strlen(OK_A));
    ASSERT_EQ(400, firc_strat_add(dir, "x", big, why, sizeof why));
    ASSERT(strstr(why, "16384"));
    ASSERT_EQ(0, nfiles());
    big[16384] = 0;
    ASSERT_EQ(201, firc_strat_add(dir, "x", big, why, sizeof why));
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
    ASSERT_EQ(400, firc_strat_add(dir, "x", BAD_AUTOTTL, why, sizeof why));
    ASSERT(strstr(why, "ip_autottl"));
    ASSERT_EQ(0, nfiles());
    PASS();
}

TEST duplicate_of_golden_is_409_naming_it(void)
{
    char why[160] = "";
    ASSERT_EQ(409, firc_strat_add(dir, "mine", G1, why, sizeof why));
    ASSERT(strstr(why, "golden:1"));
    ASSERT_EQ(0, nfiles());
    PASS();
}

TEST duplicate_of_silver_is_409_naming_it(void)
{
    char why[160] = "";
    ASSERT_EQ(409, firc_strat_add(dir, "mine",
                                  "--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000:repeats=1 --lua-desync=multisplit:pos=1,midsld,1220", why,
                                  sizeof why));
    ASSERT(strstr(why, "golden:2"));
    PASS();
}

TEST duplicate_of_user_ident_is_409_and_same_name_is_409(void)
{
    char why[160] = "";
    ASSERT_EQ(201, firc_strat_add(dir, "a", OK_A, why, sizeof why));
    ASSERT_EQ(409, firc_strat_add(dir, "b", OK_A, why, sizeof why));
    ASSERT(strstr(why, "user:a"));
    ASSERT_EQ(409, firc_strat_add(dir, "a", OK_B, why, sizeof why));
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
    ASSERT_EQ(409, firc_strat_add(dir, "x", OK_A, why, sizeof why));
    ASSERT(why[0]);
    ASSERT_EQ(-1, access(tmp, F_OK));
    PASS();
}

TEST stale_temp_file_is_replaced_by_the_next_add(void)
{
    char why[160] = "";
    put(".x.tmp", "junk");
    ASSERT_EQ(201, firc_strat_add(dir, "x", OK_A, why, sizeof why));
    ASSERT_EQ(1, nfiles());
    PASS();
}

TEST list_skips_dotfiles(void)
{
    put(".x.tmp", "junk");
    put(".hidden", OK_A);
    ASSERT_EQ(86, list());
    PASS();
}

TEST thirty_third_is_409(void)
{
    char why[160] = "", name[16], text[96];
    for (int i = 0; i < 32; i++) {
        snprintf(name, sizeof name, "s%02d", i);
        snprintf(text, sizeof text, "--lua-desync=multisplit:pos=1,%d", 200 + i);
        ASSERT_EQ(201, firc_strat_add(dir, name, text, why, sizeof why));
    }
    ASSERT_EQ(409, firc_strat_add(dir, "s99", "--lua-desync=multisplit:pos=1,300", why, sizeof why));
    ASSERT_STR_EQ("over the limit of 32", why);
    ASSERT_EQ(32, nfiles());
    PASS();
}

TEST hand_copied_files_are_listed_with_their_own_error_and_text(void)
{
    put("good", OK_A);
    put("broken", BAD_AUTOTTL);
    put("Upper", OK_B);
    put("dupg", G1);
    ASSERT_EQ(86 + 4, list());
    const firc_strat_t *g = find("user:good");
    const firc_strat_t *b = find("user:broken");
    const firc_strat_t *d = find("user:dupg");
    const firc_strat_t *up = by_name("Upper");
    ASSERT(g && b && d && up);
    ASSERT(!g->error[0]);
    ASSERT_STR_EQ(OK_A, g->text);
    ASSERT(strstr(b->error, "ip_autottl"));
    ASSERT_STR_EQ(BAD_AUTOTTL, b->text);
    ASSERT(strstr(d->error, "golden:1"));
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
    ASSERT_EQ(86 + 1, list());
    ASSERT(by_name(name));
    ASSERT_STR_EQ("", by_name(name)->id);
    ASSERT_EQ(204, firc_strat_remove(dir, name, why, sizeof why));
    ASSERT_EQ(0, nfiles());
    PASS();
}

TEST bad_named_file_can_be_removed_by_its_name(void)
{
    char why[160];
    put("Upper", OK_B);
    ASSERT_EQ(404, firc_strat_remove(dir, "Nope", why, sizeof why));
    ASSERT_EQ(204, firc_strat_remove(dir, "Upper", why, sizeof why));
    ASSERT_EQ(0, nfiles());
    PASS();
}

TEST file_past_the_limit_carries_the_limit_reason(void)
{
    char name[16], text[96];
    for (int i = 0; i < 33; i++) {
        snprintf(name, sizeof name, "s%02d", i);
        snprintf(text, sizeof text, "--lua-desync=multisplit:pos=1,%d", 200 + i);
        put(name, text);
    }
    ASSERT_EQ(86 + 33, list());
    ASSERT(!find("user:s31")->error[0]);
    ASSERT_STR_EQ("over the limit of 32", find("user:s32")->error);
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
    ASSERT_EQ(86 + 1, list());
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
    ASSERT_EQ(500, firc_strat_add(dir, "x", OK_A, why, sizeof why));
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
    ASSERT_EQ(500, firc_strat_add(dir, "x", OK_A, why, sizeof why));
    ASSERT_STR_EQ(strerror(EACCES), why);
    chmod(dir, 0755);
    ASSERT_EQ(0, nfiles());
    PASS();
}

TEST dir_that_cannot_be_created_is_500_with_errno(void)
{
    char why[160] = "", deep[200];
    snprintf(deep, sizeof deep, "%s/no/such/strategies", root);
    ASSERT_EQ(500, firc_strat_add(deep, "x", OK_A, why, sizeof why));
    ASSERT(strstr(why, strerror(ENOENT)));
    PASS();
}

TEST list_with_too_small_a_cap_reports_instead_of_dropping_rows(void)
{
    size_t n = 0;
    put("a", OK_A);
    put("b", OK_B);
    ASSERT_EQ(E2BIG, firc_strat_list(dir, rows, 87, &n));
    ASSERT_EQ(0, n);
    ASSERT_EQ(E2BIG, firc_strat_list(dir, rows, 10, &n));
    ASSERT_EQ(0, n);
    ASSERT_EQ(0, firc_strat_list(dir, rows, 88, &n));
    ASSERT_EQ(88, n);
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
    ASSERT_EQ(400, firc_strat_remove(dir, "sub", why, sizeof why));
    ASSERT_STR_EQ("not a regular file", why);
    ASSERT_EQ(0, access(path, F_OK));
    PASS();
}

TEST resolve_accepts_valid_ids_only(void)
{
    char why[160];
    ASSERT_EQ(201, firc_strat_add(dir, "x", OK_A, why, sizeof why));
    put("bad", BAD_AUTOTTL);
    ASSERT(resolves(dir, "golden:1", false));
    ASSERT(resolves(dir, "silver:16", false));
    ASSERT(resolves(dir, "user:x", false));
    ASSERT(resolves(dir, "quic:24", true));
    ASSERT(resolves(dir, "none", false));
    ASSERT(resolves(dir, "none", true));
    ASSERT(!resolves(dir, "silver:17", false));
    ASSERT(!resolves(dir, "golden:46", false));
    ASSERT(!resolves(dir, "quic:25", true));
    ASSERT(!resolves(dir, "quic:1", false));
    ASSERT(!resolves(dir, "golden:1", true));
    ASSERT(!resolves(dir, "user:y", false));
    ASSERT(!resolves(dir, "user:bad", false));
    ASSERT(!resolves(dir, "user:../x", false));
    ASSERT(!resolves(dir, NULL, false));
    PASS();
}

TEST users_lists_the_valid_names_and_known_reads_them(void)
{
    char why[160];
    ASSERT_EQ(201, firc_strat_add(dir, "x", OK_A, why, sizeof why));
    ASSERT_EQ(201, firc_strat_add(dir, "a1", OK_B, why, sizeof why));
    put("bad", BAD_AUTOTTL);
    size_t n = 9;
    firc_strat_name_t *users = NULL;
    ASSERT_EQ(0, firc_strat_users(dir, &users, &n));
    ASSERT(users != NULL);
    ASSERT_EQ(2u, (unsigned)n);
    ASSERT_STR_EQ("a1", users[0]);
    ASSERT_STR_EQ("x", users[1]);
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
    ASSERT_EQ(201, firc_strat_add(dir, "x", OK_A, why, sizeof why));
    snprintf(path, sizeof path, "%s/x", dir);
    size_t n = 9;
    firc_strat_name_t *users = NULL;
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
    RUN_TEST(thirty_third_is_409);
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
    RUN_TEST(users_lists_the_valid_names_and_known_reads_them);
    RUN_TEST(users_of_a_dir_that_cannot_be_read_say_why);
    RUN_TEST(strat_dir_is_the_default_without_the_env);
    RUN_TEST(strat_dir_follows_the_env);
    GREATEST_MAIN_END();
}
