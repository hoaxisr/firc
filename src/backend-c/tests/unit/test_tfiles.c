#include "greatest.h"
#include "tmpdirs.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "firc/tfiles.h"

#define PLAYS(file) "--lua-desync=fake:blob=" file ":tcp_md5 --lua-desync=multisplit:pos=2"
#define OK_A "--lua-desync=multisplit:pos=1,99"

static char root[64], strats[96], blobs[96];
static firc_file_t files[DSY_FILES_MAX], held;
static size_t n_files;
static bool changed;
static firc_strat_no_t no;

static int g_rename_fails, g_fsync_fails, g_dir_syncs;
static char g_seen[64];
static mode_t g_seen_mode;

int __real_rename(const char *from, const char *to);
int __wrap_rename(const char *from, const char *to);
int __real_fsync(int fd);
int __wrap_fsync(int fd);

static void slurp(const char *path, char *buf, size_t cap)
{
    FILE *f = fopen(path, "r");
    size_t n = f != NULL ? fread(buf, 1, cap - 1, f) : 0;
    buf[n] = 0;
    if (f != NULL)
        fclose(f);
}

int __wrap_rename(const char *from, const char *to)
{
    struct stat st = {0};
    slurp(from, g_seen, sizeof g_seen);
    lstat(from, &st);
    g_seen_mode = st.st_mode;
    if (g_rename_fails) {
        errno = EIO;
        return -1;
    }
    return __real_rename(from, to);
}

int __wrap_fsync(int fd)
{
    struct stat st;
    if (g_fsync_fails) {
        errno = ENOSPC;
        return -1;
    }
    if (fstat(fd, &st) == 0 && S_ISDIR(st.st_mode))
        g_dir_syncs++;
    return __real_fsync(fd);
}

static void setup_cb(void *ud)
{
    (void)ud;
    snprintf(root, sizeof root, "/tmp/tfilesXXXXXX");
    if (tmpdirs_make(root) == NULL)
        abort();
    snprintf(strats, sizeof strats, "%s/strategies", root);
    snprintf(blobs, sizeof blobs, "%s/blobs", root);
    setenv("FIRC_STRATEGY_FILES_DIR", blobs, 1);
    g_rename_fails = g_fsync_fails = g_dir_syncs = 0;
}

static void teardown_cb(void *ud)
{
    (void)ud;
    firc_files_free(files, n_files);
    firc_files_free(&held, 1);
    memset(&held, 0, sizeof held);
    n_files = 0;
    unsetenv("FIRC_STRATEGY_FILES_DIR");
    tmpdirs_sweep();
}

static const char *at(const char *dir, const char *name)
{
    static char path[400];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    return path;
}

static void by_hand(const char *dir, const char *name, const char *text)
{
    mkdir(dir, 0755);
    FILE *f = fopen(at(dir, name), "w");
    if (f == NULL)
        abort();
    fputs(text, f);
    fclose(f);
}

static int put_n(const char *name, const void *data, size_t len)
{
    firc_files_free(&held, 1);
    return firc_files_put(strats, name, data, len, &held, &changed, &no);
}

static int put(const char *name, const char *text)
{
    return put_n(name, text, strlen(text));
}

static int del(const char *name)
{
    firc_files_free(&held, 1);
    return firc_files_remove(strats, name, &held, &changed, &no);
}

static int list(void)
{
    firc_files_free(files, n_files);
    n_files = 0;
    return firc_files_list(strats, files, &n_files, &no);
}

static bool holds(const char *name, const char *want)
{
    char got[64];
    slurp(at(blobs, name), got, sizeof got);
    return access(at(blobs, name), F_OK) == 0 && strcmp(got, want) == 0;
}

static int entries(const char *dir)
{
    int n = 0;
    DIR *d = opendir(dir);
    while (d != NULL && readdir(d) != NULL)
        n++;
    if (d != NULL)
        closedir(d);
    return d != NULL ? n - 2 : -1;
}

static bool refused(const char *code, const char *arg)
{
    if (strcmp(no.code, code) == 0 && strcmp(no.arg, arg) == 0)
        return true;
    fprintf(stderr, "code %s arg %s: %s\n", no.code, no.arg, no.why);
    return false;
}

static bool users_are(const firc_file_t *f, const char *want)
{
    char got[256] = "";
    for (size_t i = 0; i < f->n_users; i++)
        snprintf(got + strlen(got), sizeof got - strlen(got), "%s ", f->users[i]);
    if (strcmp(got, want) == 0)
        return true;
    fprintf(stderr, "users \"%s\", want \"%s\"\n", got, want);
    return false;
}

TEST put_is_atomic_and_0644(void)
{
    struct stat st;
    mode_t old = umask(077);
    int rc = put_n("own.bin", "a\0b", 3);
    umask(old);
    ASSERT_EQ(204, rc);
    ASSERT_EQ(0, lstat(at(blobs, "own.bin"), &st));
    ASSERT_EQ_FMT(0100644u, (unsigned)st.st_mode, "%o");
    ASSERT_EQ_FMT(3u, (unsigned)st.st_size, "%u");
    ASSERT_EQ(0, lstat(blobs, &st));
    ASSERT_EQ_FMT(040755u, (unsigned)st.st_mode, "%o");
    ASSERT_EQ(1, g_dir_syncs);
    ASSERT_EQ(204, put("own.bin", "second"));
    ASSERT_STR_EQ("second", g_seen);
    ASSERT_EQ_FMT(0100644u, (unsigned)g_seen_mode, "%o");
    ASSERT(holds("own.bin", "second"));
    g_rename_fails = 1;
    ASSERT_EQ(500, put("own.bin", "third"));
    ASSERT(refused("io", ""));
    ASSERT_STR_EQ(strerror(EIO), no.why);
    ASSERT_EQ(1, entries(blobs));
    g_rename_fails = 0;
    g_fsync_fails = 1;
    ASSERT_EQ(500, put("own.bin", "fourth"));
    ASSERT_STR_EQ(strerror(ENOSPC), no.why);
    ASSERT(holds("own.bin", "second"));
    ASSERT_EQ(1, entries(blobs));
    PASS();
}

TEST a_symlink_is_replaced_and_not_followed(void)
{
    by_hand(root, "outside", "keep");
    mkdir(blobs, 0755);
    ASSERT_EQ(0, symlink("../outside", at(blobs, "own.bin")));
    ASSERT_EQ(204, put("own.bin", "new"));
    ASSERT(holds("own.bin", "new"));
    char got[64];
    slurp(at(root, "outside"), got, sizeof got);
    ASSERT_STR_EQ("keep", got);
    PASS();
}

TEST shipped_name_is_409(void)
{
    ASSERT_EQ(409, put("tls_clienthello_vk_com.bin", "x"));
    ASSERT(refused("shipped", "tls_clienthello_vk_com.bin"));
    ASSERT_EQ(409, put("tls_clienthello_vk_com", "x"));
    ASSERT(refused("shipped", "tls_clienthello_vk_com"));
    ASSERT_EQ(-1, access(blobs, F_OK));
    PASS();
}

TEST bad_name_is_400(void)
{
    static const char *const bad[] = {
        "../x", ".x", "", "a b", "0xff", "reasm_data",
        "a2345678901234567890123456789012345678901234567890123456789012345"};
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
        ASSERT_EQ(400, put(bad[i], "x"));
        ASSERT(refused("name", bad[i]));
    }
    ASSERT_EQ(-1, access(blobs, F_OK));
    ASSERT_EQ(-1, access(at(root, "x"), F_OK));
    ASSERT_EQ(204, put("A234567890123456789012345678901234567890123456789012345678901.-_", "x"));
    PASS();
}

TEST empty_and_8193_bytes_are_400(void)
{
    static char big[8193];
    ASSERT_EQ(400, put_n("own.bin", big, 0));
    ASSERT(refused("size", "0"));
    ASSERT_EQ(400, put_n("own.bin", big, 8193));
    ASSERT(refused("size", "8193"));
    ASSERT_EQ(-1, access(blobs, F_OK));
    ASSERT_EQ(204, put_n("own.bin", big, 8192));
    ASSERT_EQ(204, put_n("one.bin", big, 1));
    PASS();
}

TEST the_33rd_is_409(void)
{
    char name[16];
    for (int i = 0; i < 32; i++) {
        snprintf(name, sizeof name, "f%d", i);
        ASSERT_EQ(204, put(name, "x"));
    }
    by_hand(blobs, "tls_clienthello_vk_com.bin", "x");
    ASSERT_EQ(409, put("g", "x"));
    ASSERT(refused("files_full", ""));
    ASSERT_EQ(-1, access(at(blobs, "g"), F_OK));
    ASSERT_EQ(204, put("f7", "y"));
    ASSERT(holds("f7", "y"));
    ASSERT_EQ(204, del("f8"));
    ASSERT_EQ(204, put("g", "x"));
    PASS();
}

TEST put_over_a_used_file_is_409_naming_users(void)
{
    ASSERT_EQ(204, put("own.bin", "abc"));
    ASSERT_EQ(204, put("other.bin", "abc"));
    by_hand(strats, "b", PLAYS("own.bin"));
    by_hand(strats, "a", "--blob=x:@/opt/own.bin --lua-desync=fake:blob=x:tcp_md5 --lua-desync=multisplit:pos=3");
    by_hand(strats, "c", PLAYS("other.bin"));
    by_hand(strats, "Bad", PLAYS("own.bin"));
    ASSERT_EQ(409, put("own.bin", "new"));
    ASSERT(refused("used", ""));
    ASSERT(users_are(&held, "a b "));
    ASSERT(holds("own.bin", "abc"));
    ASSERT_FALSE(changed);
    PASS();
}

TEST delete_of_a_used_file_is_409(void)
{
    ASSERT_EQ(204, put("own.bin", "abc"));
    by_hand(strats, "a", PLAYS("own.bin"));
    ASSERT_EQ(409, del("own.bin"));
    ASSERT(refused("used", ""));
    ASSERT(users_are(&held, "a "));
    ASSERT(holds("own.bin", "abc"));
    unlink(at(strats, "a"));
    g_dir_syncs = 0;
    ASSERT_EQ(204, del("own.bin"));
    ASSERT_FALSE(changed);
    ASSERT_EQ(1, g_dir_syncs);
    ASSERT_EQ(0, entries(blobs));
    PASS();
}

TEST delete_of_what_is_not_listed_is_404(void)
{
    by_hand(root, "x", "keep");
    by_hand(blobs, ".x", "keep");
    by_hand(blobs, "tls_clienthello_vk_com.bin", "keep");
    static const char *const names[] = {"gone.bin", "../x", ".x", "", "tls_clienthello_vk_com.bin"};
    for (size_t i = 0; i < sizeof names / sizeof *names; i++) {
        ASSERT_EQ(404, del(names[i]));
        ASSERT_STR_EQ("", no.code);
    }
    ASSERT_EQ(0, access(at(root, "x"), F_OK));
    ASSERT_EQ(2, entries(blobs));
    PASS();
}

TEST a_strategy_refused_for_its_file_counts_as_a_user(void)
{
    by_hand(blobs, "empty.bin", "");
    by_hand(blobs, "own.bin", "abc");
    by_hand(strats, "a", PLAYS("empty.bin"));
    by_hand(strats, "b", "--lua-desync=fake:blob=own.bin:tcp_md5 --lua-desync=fake:blob=gone.bin:tcp_md5"
                         " --lua-desync=multisplit:pos=2");
    ASSERT_EQ(200, list());
    ASSERT_EQ_FMT((size_t)2, n_files, "%zu");
    ASSERT(users_are(&files[0], "a "));
    ASSERT(users_are(&files[1], "b "));
    ASSERT_EQ(409, del("empty.bin"));
    ASSERT_EQ(409, del("own.bin"));
    ASSERT_EQ(409, put("own.bin", "new"));
    ASSERT(users_are(&held, "b "));
    PASS();
}

TEST a_file_no_strategy_can_play_is_replaced_though_named(void)
{
    by_hand(blobs, "empty.bin", "");
    by_hand(strats, "a", PLAYS("empty.bin"));
    ASSERT_EQ(204, put("empty.bin", "abc"));
    ASSERT(changed);
    ASSERT_EQ(409, put("empty.bin", "abcd"));
    PASS();
}

TEST only_a_put_that_revives_a_strategy_changes_what_plays(void)
{
    by_hand(strats, "a", PLAYS("own.bin"));
    by_hand(strats, "z", OK_A);
    ASSERT_EQ(204, put("free.bin", "abc"));
    ASSERT_FALSE(changed);
    ASSERT_EQ(204, put("own.bin", "abc"));
    ASSERT(changed);
    ASSERT_EQ(204, put("free.bin", "abcd"));
    ASSERT_FALSE(changed);
    ASSERT_EQ(204, del("free.bin"));
    ASSERT_FALSE(changed);
    PASS();
}

TEST a_file_a_strategy_could_do_without_changes_what_plays(void)
{
    by_hand(strats, "opt", "--lua-desync=fake:blob=own.bin:optional:tcp_md5 --lua-desync=multisplit:pos=2");
    ASSERT_EQ(204, put("free.bin", "abc"));
    ASSERT_FALSE(changed);
    ASSERT_EQ(204, put("own.bin", "abc"));
    ASSERT(changed);
    PASS();
}

TEST temp_files_of_a_crash_go_with_the_next_put(void)
{
    by_hand(blobs, ".old.bin.tmp", "x");
    by_hand(blobs, ".keepme", "x");
    by_hand(blobs, "mine.tmp", "x");
    ASSERT_EQ(204, put("own.bin", "abc"));
    ASSERT_EQ(-1, access(at(blobs, ".old.bin.tmp"), F_OK));
    ASSERT_EQ(3, entries(blobs));
    PASS();
}

TEST a_revived_strategy_that_pushes_another_out_changes_what_plays(void)
{
    by_hand(strats, "a", PLAYS("own.bin"));
    for (int i = 0; i < 32; i++) {
        char name[16], text[64];
        snprintf(name, sizeof name, "s%02d", i);
        snprintf(text, sizeof text, "--lua-desync=multisplit:pos=1,%d", 200 + i);
        by_hand(strats, name, text);
    }
    ASSERT_EQ(204, put("own.bin", "abc"));
    ASSERT(changed);
    PASS();
}

TEST files_are_listed_with_size_date_and_users(void)
{
    ASSERT_EQ(200, list());
    ASSERT_EQ_FMT((size_t)0, n_files, "%zu");
    time_t before = time(NULL);
    ASSERT_EQ(204, put("own.bin", "abc"));
    ASSERT_EQ(204, put("a.bin", "abcd"));
    by_hand(blobs, ".tmp", "x");
    by_hand(strats, "s", PLAYS("own.bin"));
    ASSERT_EQ(200, list());
    ASSERT_EQ_FMT((size_t)2, n_files, "%zu");
    ASSERT_STR_EQ("a.bin", files[0].name);
    ASSERT_EQ_FMT((size_t)4, files[0].size, "%zu");
    ASSERT(files[0].at >= before - 1 && files[0].at <= time(NULL));
    ASSERT(users_are(&files[0], ""));
    ASSERT_STR_EQ("own.bin", files[1].name);
    ASSERT(users_are(&files[1], "s "));
    PASS();
}

TEST a_directory_that_cannot_be_read_is_500(void)
{
    by_hand(root, "blobs", "a file");
    ASSERT_EQ(500, list());
    ASSERT(refused("io", ""));
    ASSERT_STR_EQ(strerror(ENOTDIR), no.why);
    ASSERT_EQ(500, put("own.bin", "x"));
    ASSERT_EQ(500, del("own.bin"));
    unlink(blobs);
    by_hand(root, "strategies", "a file");
    ASSERT_EQ(500, list());
    ASSERT_EQ(500, put("own.bin", "x"));
    ASSERT_EQ(-1, access(blobs, F_OK));
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    GREATEST_SET_SETUP_CB(setup_cb, NULL);
    GREATEST_SET_TEARDOWN_CB(teardown_cb, NULL);
    RUN_TEST(put_is_atomic_and_0644);
    RUN_TEST(a_symlink_is_replaced_and_not_followed);
    RUN_TEST(shipped_name_is_409);
    RUN_TEST(bad_name_is_400);
    RUN_TEST(empty_and_8193_bytes_are_400);
    RUN_TEST(the_33rd_is_409);
    RUN_TEST(put_over_a_used_file_is_409_naming_users);
    RUN_TEST(delete_of_a_used_file_is_409);
    RUN_TEST(delete_of_what_is_not_listed_is_404);
    RUN_TEST(a_strategy_refused_for_its_file_counts_as_a_user);
    RUN_TEST(a_file_no_strategy_can_play_is_replaced_though_named);
    RUN_TEST(only_a_put_that_revives_a_strategy_changes_what_plays);
    RUN_TEST(a_revived_strategy_that_pushes_another_out_changes_what_plays);
    RUN_TEST(files_are_listed_with_size_date_and_users);
    RUN_TEST(a_directory_that_cannot_be_read_is_500);
    RUN_TEST(a_file_a_strategy_could_do_without_changes_what_plays);
    RUN_TEST(temp_files_of_a_crash_go_with_the_next_put);
    GREATEST_MAIN_END();
}
