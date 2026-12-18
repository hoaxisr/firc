#define _GNU_SOURCE /* NOLINT(bugprone-reserved-identifier): O_DIRECTORY/O_CLOEXEC */

#include "greatest.h"
#include "tmpdirs.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "firc/policy_file.h"
#include "../../src/tunnels/tunpolicy.h"

/* Independently computed canonical minimal TOMBSTONE (POLICY §7.2). */
static const uint8_t TOMB[FIRC_POLICY_TOMBSTONE_FILE_SIZE] = {
    0x44, 0x53, 0x50, 0x4c, /* "DSPL" */
    0x01, 0x00,             /* version 1 */
    0x03, 0x00,             /* TOMBSTONE | CLEARED */
    0x00,                   /* token_len 0 */
    0x00, 0x00,             /* baseline_n 0 */
    0x00, 0x00, 0x00, 0x00, /* entries_n 0 */
    0x00, 0x00, 0x00, 0x00, /* intro_n 0 */
    0x22, 0xb7, 0xba, 0xc7, /* CRC32 (0xc7bab722 LE) */
};

static uint32_t test_crc(const uint8_t *p, size_t n)
{
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; i++) {
        c ^= p[i];
        for (int k = 0; k < 8; k++) {
            c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1u)));
        }
    }
    return ~c;
}

struct tfs {
    int fail_open;
    int err_open;
    int fail_write;
    int err_write;
    int fail_write_at; /* -1 never, else fail when writes >= value */
    int fail_write_zero;
    int fail_fsync;
    int err_fsync;
    int fail_close;
    int err_close;
    int fail_rename;
    int err_rename;
    int fail_unlink;
    int err_unlink;
    int fail_open_dir;
    int err_open_dir;
    int fail_fsync_dir;
    int err_fsync_dir;
    int fail_close_dir;

    int opens, writes, fsyncs, closes, renames, unlinks, dir_opens, dir_fsyncs, dir_closes;
    int temp_created, temp_unlinked, temp_renamed;
    int open_fds;
    char tmp_path[512];
    char dir_path[512];
    int temp_fd;
    int dir_fd;
    int flags_seen;
    mode_t mode_seen;
    int tmp_flags;
    int dir_flags;
    const char *target;
    int target_opened;
    int target_renamed;
};

static int t_open(void *ud, const char *path, int flags, mode_t mode)
{
    struct tfs *t = ud;
    if ((flags & O_DIRECTORY) != 0) {
        t->dir_opens++;
        t->dir_flags = flags;
        snprintf(t->dir_path, sizeof t->dir_path, "%s", path);
        if (t->fail_open_dir) {
            errno = t->err_open_dir;
            return -1;
        }
        int fd = open(path, flags, mode);
        if (fd >= 0) {
            t->dir_fd = fd;
            t->open_fds++;
        }
        return fd;
    }
    t->opens++;
    t->flags_seen = flags;
    t->tmp_flags = flags;
    t->mode_seen = mode;
    snprintf(t->tmp_path, sizeof t->tmp_path, "%s", path);
    if (t->target != NULL && strcmp(path, t->target) == 0) {
        t->target_opened = 1;
    }
    if (t->fail_open) {
        errno = t->err_open;
        return -1;
    }
    int fd = open(path, flags, mode);
    if (fd >= 0) {
        t->temp_fd = fd;
        t->open_fds++;
        t->temp_created = 1;
    }
    return fd;
}

static ssize_t t_write(void *ud, int fd, const void *buf, size_t n)
{
    struct tfs *t = ud;
    if (t->fail_write || (t->fail_write_at >= 0 && t->writes >= t->fail_write_at)) {
        errno = t->err_write;
        return -1;
    }
    t->writes++;
    if (t->fail_write_zero) {
        return 0;
    }
    return write(fd, buf, n);
}

static int t_fsync(void *ud, int fd)
{
    struct tfs *t = ud;
    if (t->dir_fd >= 0 && fd == t->dir_fd) {
        t->dir_fsyncs++;
        if (t->fail_fsync_dir) {
            errno = t->err_fsync_dir;
            return -1;
        }
        return fsync(fd);
    }
    t->fsyncs++;
    if (t->fail_fsync) {
        errno = t->err_fsync;
        return -1;
    }
    return fsync(fd);
}

static int t_close(void *ud, int fd)
{
    struct tfs *t = ud;
    if (t->dir_fd >= 0 && fd == t->dir_fd) {
        t->dir_closes++;
        int rc = close(fd);
        if (rc == 0) {
            t->open_fds--;
        }
        t->dir_fd = -1;
        if (t->fail_close_dir) {
            errno = EIO;
            return -1;
        }
        return rc;
    }
    t->closes++;
    int rc = close(fd);
    if (rc == 0) {
        t->open_fds--;
    }
    if (t->temp_fd >= 0 && fd == t->temp_fd) {
        t->temp_fd = -1;
    }
    if (t->fail_close) {
        errno = t->err_close;
        return -1;
    }
    return rc;
}

static int t_rename(void *ud, const char *from, const char *to)
{
    struct tfs *t = ud;
    t->renames++;
    if (t->fail_rename) {
        errno = t->err_rename;
        return -1;
    }
    int rc = rename(from, to);
    if (rc == 0) {
        t->temp_renamed = 1;
        if (t->target != NULL && strcmp(to, t->target) == 0) {
            t->target_renamed = 1;
        }
    }
    return rc;
}

static int t_unlink(void *ud, const char *path)
{
    struct tfs *t = ud;
    t->unlinks++;
    if (t->fail_unlink) {
        errno = t->err_unlink;
        return -1;
    }
    if (strcmp(path, t->tmp_path) == 0) {
        t->temp_unlinked = 1;
    }
    return unlink(path);
}

static void tfs_reset(struct tfs *t, const char *target)
{
    memset(t, 0, sizeof *t);
    t->fail_write_at = -1;
    t->temp_fd = -1;
    t->dir_fd = -1;
    t->target = target;
}

static void tfs_ops(struct tfs *t, firc_policy_fs_t *fs)
{
    memset(fs, 0, sizeof *fs);
    fs->ud = t;
    fs->open = t_open;
    fs->write = t_write;
    fs->fsync = t_fsync;
    fs->close = t_close;
    fs->rename = t_rename;
    fs->unlink = t_unlink;
}

static int read_all(const char *path, void *out, size_t cap)
{
    FILE *f = fopen(path, "rb");
    if (f == NULL) {
        return -1;
    }
    size_t n = fread(out, 1, cap, f);
    fclose(f);
    return (int)n;
}

static void put_file(const char *path, const void *data, size_t n)
{
    FILE *f = fopen(path, "wb");
    if (f == NULL) {
        return;
    }
    fwrite(data, 1, n, f);
    fclose(f);
}

static int count_tmp_files(const char *dir, const char *base)
{
    DIR *d = opendir(dir);
    if (d == NULL) {
        return -1;
    }
    int n = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (strncmp(e->d_name, base, strlen(base)) == 0 && strstr(e->d_name, ".tmp.") != NULL) {
            n++;
        }
    }
    closedir(d);
    return n;
}

static int make_dir_path(char *dir, size_t cap, char *target, size_t tcap)
{
    char tmpl[] = "/tmp/firc_policy_XXXXXX";
    char *d = mkdtemp(tmpl);
    if (d == NULL) {
        return -1;
    }
    tmpdirs_record(d, 'd');
    snprintf(dir, cap, "%s", d);
    snprintf(target, tcap, "%s/t.policy", dir);
    return 0;
}

TEST tombstone_bytes_and_crc_are_golden(void)
{
    uint8_t out[FIRC_POLICY_TOMBSTONE_FILE_SIZE];
    ASSERT_EQ(23, (int)FIRC_POLICY_TOMBSTONE_FILE_SIZE);
    ASSERT_EQ(23, (int)firc_policy_tombstone_encode(out));
    ASSERT_MEM_EQ(TOMB, out, sizeof TOMB);
    ASSERT_EQ(0xc7bab722u, firc_policy_crc32(out, 19));
    ASSERT_EQ(test_crc(out, 19), firc_policy_crc32(out, 19));
    ASSERT_EQ(0x4c505344u, (uint32_t)out[0] | (uint32_t)out[1] << 8 | (uint32_t)out[2] << 16 |
                               (uint32_t)out[3] << 24);
    ASSERT_EQ(1, (int)out[4]);
    ASSERT_EQ(FIRC_POLICY_FLAG_TOMBSTONE | FIRC_POLICY_FLAG_CLEARED, (int)out[6]);
    ASSERT_EQ(0, (int)out[8]);
    ASSERT_EQ(0, (int)out[10]);
    PASS();
}

TEST tombstone_success_real_fs(void)
{
    char dir[PATH_MAX], target[PATH_MAX];
    ASSERT_EQ(0, make_dir_path(dir, sizeof dir, target, sizeof target));
    put_file(target, "old", 3);
    firc_policy_io_result_t out = FIRC_POLICY_IO_FAILED;
    char why[128];
    snprintf(why, sizeof why, "stale");
    ASSERT_EQ(FIRC_POLICY_IO_OK, firc_policy_write_tombstone(target, &out, why, sizeof why));
    ASSERT_EQ(FIRC_POLICY_IO_OK, out);
    ASSERT_STR_EQ("", why);
    uint8_t buf[64];
    ASSERT_EQ(23, read_all(target, buf, sizeof buf));
    ASSERT_MEM_EQ(TOMB, buf, 23);
    struct stat st;
    ASSERT_EQ(0, stat(target, &st));
    ASSERT_EQ(0600, (int)(st.st_mode & 0777));
    ASSERT_EQ(0, count_tmp_files(dir, "t.policy"));
    /* out/why optional */
    ASSERT_EQ(FIRC_POLICY_IO_OK, firc_policy_write_tombstone(target, NULL, NULL, 0));
    PASS();
}

TEST tombstone_ops_order_and_flags(void)
{
    char dir[PATH_MAX], target[PATH_MAX];
    ASSERT_EQ(0, make_dir_path(dir, sizeof dir, target, sizeof target));
    put_file(target, "old", 3);
    struct tfs t;
    tfs_reset(&t, target);
    firc_policy_fs_t fs;
    tfs_ops(&t, &fs);
    firc_policy_io_result_t out = FIRC_POLICY_IO_FAILED;
    char why[128];
    ASSERT_EQ(FIRC_POLICY_IO_OK, firc_policy_write_tombstone_ops(target, &fs, &out, why, sizeof why));
    ASSERT_EQ(FIRC_POLICY_IO_OK, out);
    ASSERT_EQ(1, t.opens);
    ASSERT_EQ(1, t.temp_created);
    ASSERT_EQ(1, t.temp_renamed);
    ASSERT_EQ(0, t.temp_unlinked);
    ASSERT_EQ(0, t.unlinks);
    ASSERT_EQ(1, t.renames);
    ASSERT_EQ(1, t.dir_opens);
    ASSERT_EQ(1, t.dir_fsyncs);
    ASSERT_EQ(1, t.dir_closes);
    ASSERT_EQ(0, t.target_opened);
    ASSERT_EQ(1, t.target_renamed);
    ASSERT_EQ(0, t.open_fds);
    ASSERT((t.tmp_flags & O_CREAT) != 0);
    ASSERT((t.tmp_flags & O_EXCL) != 0);
    ASSERT((t.tmp_flags & O_CLOEXEC) != 0);
    ASSERT_EQ(O_WRONLY, t.tmp_flags & (O_WRONLY | O_RDWR | O_RDONLY));
    ASSERT_EQ(0600, (int)(t.mode_seen & 0777));
    /* temp name is <path>.tmp.<pid>.<tid> */
    char expect_prefix[PATH_MAX + 32];
    snprintf(expect_prefix, sizeof expect_prefix, "%s.tmp.%ld.", target, (long)getpid());
    ASSERT_EQ(0, strncmp(t.tmp_path, expect_prefix, strlen(expect_prefix)));
    ASSERT(strlen(t.tmp_path) > strlen(expect_prefix));
    for (const char *p = t.tmp_path + strlen(expect_prefix); *p != '\0'; p++) {
        ASSERT(*p >= '0' && *p <= '9');
    }
    /* dir open is O_RDONLY|O_DIRECTORY|O_CLOEXEC and never the target */
    ASSERT((t.dir_flags & O_DIRECTORY) != 0);
    ASSERT((t.dir_flags & O_CLOEXEC) != 0);
    ASSERT((t.dir_flags & (O_WRONLY | O_RDWR)) == 0);
    ASSERT_STR_EQ(dir, t.dir_path);
    uint8_t buf[64];
    ASSERT_EQ(23, read_all(target, buf, sizeof buf));
    ASSERT_MEM_EQ(TOMB, buf, 23);
    PASS();
}

struct fault_case {
    const char *name;
    int field; /* 0 open, 1 write, 2 fsync, 3 close, 4 rename, 5 write-zero */
    int err;
};

TEST tombstone_pre_rename_faults_preserve_old_file(void)
{
    static const struct fault_case cases[] = {
        { "open EACCES", 0, EACCES },  { "open EMFILE", 0, EMFILE },   { "open ENOSPC", 0, ENOSPC },
        { "write ENOSPC", 1, ENOSPC }, { "write EIO", 1, EIO },        { "fsync EIO", 2, EIO },
        { "close EIO", 3, EIO },       { "rename EIO", 4, EIO },       { "rename ENOSPC", 4, ENOSPC },
        { "write returns 0", 5, 0 },
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        char dir[PATH_MAX], target[PATH_MAX];
        ASSERT_EQ(0, make_dir_path(dir, sizeof dir, target, sizeof target));
        const char old[] = "OLD-CONTENT";
        put_file(target, old, sizeof old);
        struct tfs t;
        tfs_reset(&t, target);
        if (cases[i].field == 0) {
            t.fail_open = 1;
            t.err_open = cases[i].err;
        } else if (cases[i].field == 1) {
            t.fail_write = 1;
            t.err_write = cases[i].err;
        } else if (cases[i].field == 2) {
            t.fail_fsync = 1;
            t.err_fsync = cases[i].err;
        } else if (cases[i].field == 3) {
            t.fail_close = 1;
            t.err_close = cases[i].err;
        } else if (cases[i].field == 4) {
            t.fail_rename = 1;
            t.err_rename = cases[i].err;
        } else {
            t.fail_write_zero = 1;
        }
        firc_policy_fs_t fs;
        tfs_ops(&t, &fs);
        firc_policy_io_result_t out = FIRC_POLICY_IO_OK;
        char why[160] = { 0 };
        firc_policy_io_result_t res = firc_policy_write_tombstone_ops(target, &fs, &out, why, sizeof why);
        ASSERT_EQ(FIRC_POLICY_IO_FAILED, res);
        ASSERT_EQ(FIRC_POLICY_IO_FAILED, out);
        ASSERT(strlen(why) > 0);
        char buf[64];
        ASSERT_EQ((int)sizeof old, read_all(target, buf, sizeof buf));
        ASSERT_MEM_EQ(old, buf, sizeof old);
        ASSERT_EQ(0, count_tmp_files(dir, "t.policy"));
        ASSERT_EQ(0, t.dir_fsyncs);
        ASSERT_EQ(0, t.temp_renamed);
        ASSERT_EQ(0, t.target_renamed);
        ASSERT_EQ(cases[i].field == 4 ? 1 : 0, t.renames);
        ASSERT_EQ(0, t.open_fds);
        if (cases[i].field == 0) {
            ASSERT_EQ(0, t.temp_created);
            ASSERT_EQ(0, t.unlinks);
        } else {
            ASSERT_EQ(1, t.temp_created);
            ASSERT(t.temp_unlinked);
            ASSERT_EQ(1, t.unlinks);
        }
        if (cases[i].field == 1 || cases[i].field == 2 || cases[i].field == 5) {
            ASSERT_EQ(1, t.closes);
        }
    }
    PASS();
}

TEST tombstone_write_failure_on_second_write_cleans_temp(void)
{
    char dir[PATH_MAX], target[PATH_MAX];
    ASSERT_EQ(0, make_dir_path(dir, sizeof dir, target, sizeof target));
    put_file(target, "OLD", 3);
    struct tfs t;
    tfs_reset(&t, target);
    t.fail_write_at = 0; /* fail first write */
    firc_policy_fs_t fs;
    tfs_ops(&t, &fs);
    char why[128];
    ASSERT_EQ(FIRC_POLICY_IO_FAILED, firc_policy_write_tombstone_ops(target, &fs, NULL, why, sizeof why));
    ASSERT(t.temp_unlinked && t.open_fds == 0);
    /* success */
    tfs_reset(&t, target);
    tfs_ops(&t, &fs);
    ASSERT_EQ(FIRC_POLICY_IO_OK, firc_policy_write_tombstone_ops(target, &fs, NULL, why, sizeof why));
    ASSERT_EQ(1, t.temp_renamed);
    PASS();
}

TEST tombstone_post_rename_dir_fsync_durability_unknown(void)
{
    char dir[PATH_MAX], target[PATH_MAX];
    ASSERT_EQ(0, make_dir_path(dir, sizeof dir, target, sizeof target));
    put_file(target, "OLD-CONTENT", 11);
    struct tfs t;
    tfs_reset(&t, target);
    t.fail_fsync_dir = 1;
    t.err_fsync_dir = EIO;
    firc_policy_fs_t fs;
    tfs_ops(&t, &fs);
    firc_policy_io_result_t out = FIRC_POLICY_IO_OK;
    char why[160] = { 0 };
    ASSERT_EQ(FIRC_POLICY_IO_DURABILITY_UNKNOWN,
              firc_policy_write_tombstone_ops(target, &fs, &out, why, sizeof why));
    ASSERT_EQ(FIRC_POLICY_IO_DURABILITY_UNKNOWN, out);
    ASSERT(strstr(why, "durability unknown") != NULL);
    /* New file is visible at path: valid tombstone, old inode replaced. */
    uint8_t buf[64];
    ASSERT_EQ(23, read_all(target, buf, sizeof buf));
    ASSERT_MEM_EQ(TOMB, buf, 23);
    ASSERT_EQ(0, count_tmp_files(dir, "t.policy"));
    /* No unlink / rename-back / delete of the new file. */
    ASSERT_EQ(0, t.unlinks);
    ASSERT_EQ(1, t.renames);
    ASSERT(t.target_renamed);
    ASSERT_EQ(0, t.temp_unlinked);
    ASSERT_EQ(0, t.open_fds);
    /* Retry repeats the full cycle and succeeds once dir fsync works. */
    t.fail_fsync_dir = 0;
    out = FIRC_POLICY_IO_FAILED;
    ASSERT_EQ(FIRC_POLICY_IO_OK, firc_policy_write_tombstone_ops(target, &fs, &out, why, sizeof why));
    ASSERT_EQ(FIRC_POLICY_IO_OK, out);
    ASSERT_STR_EQ("", why);
    ASSERT_EQ(2, t.renames);
    ASSERT_EQ(0, count_tmp_files(dir, "t.policy"));
    ASSERT_EQ(23, read_all(target, buf, sizeof buf));
    ASSERT_MEM_EQ(TOMB, buf, 23);
    PASS();
}

TEST tombstone_post_rename_dir_open_and_close(void)
{
    char dir[PATH_MAX], target[PATH_MAX];
    ASSERT_EQ(0, make_dir_path(dir, sizeof dir, target, sizeof target));
    put_file(target, "OLD", 3);
    struct tfs t;
    tfs_reset(&t, target);
    t.fail_open_dir = 1;
    t.err_open_dir = EACCES;
    firc_policy_fs_t fs;
    tfs_ops(&t, &fs);
    char why[160] = { 0 };
    ASSERT_EQ(FIRC_POLICY_IO_DURABILITY_UNKNOWN,
              firc_policy_write_tombstone_ops(target, &fs, NULL, why, sizeof why));
    ASSERT(strstr(why, "durability unknown") != NULL);
    uint8_t buf[64];
    ASSERT_EQ(23, read_all(target, buf, sizeof buf));
    ASSERT_MEM_EQ(TOMB, buf, 23);
    ASSERT_EQ(0, t.unlinks);
    ASSERT(t.temp_renamed);
    ASSERT_EQ(0, t.open_fds);

    /* close(dir) failure after a successful dir fsync does not undo durability. */
    tfs_reset(&t, target);
    t.fail_close_dir = 1;
    tfs_ops(&t, &fs);
    ASSERT_EQ(FIRC_POLICY_IO_OK, firc_policy_write_tombstone_ops(target, &fs, NULL, why, sizeof why));
    ASSERT_EQ(0, t.open_fds);
    ASSERT_EQ(1, t.dir_fsyncs);
    PASS();
}

TEST tombstone_invalid_paths_no_io(void)
{
    struct tfs t;
    tfs_reset(&t, NULL);
    firc_policy_fs_t fs;
    tfs_ops(&t, &fs);
    firc_policy_io_result_t out = FIRC_POLICY_IO_OK;
    char why[128];
    ASSERT_EQ(FIRC_POLICY_IO_INVAL, firc_policy_write_tombstone_ops(NULL, &fs, &out, why, sizeof why));
    ASSERT_EQ(FIRC_POLICY_IO_INVAL, out);
    ASSERT(strlen(why) > 0);
    ASSERT_EQ(FIRC_POLICY_IO_INVAL, firc_policy_write_tombstone_ops("", &fs, &out, why, sizeof why));
    char big[5000];
    memset(big, 'a', sizeof big - 1);
    big[sizeof big - 1] = '\0';
    ASSERT_EQ(FIRC_POLICY_IO_INVAL, firc_policy_write_tombstone_ops(big, &fs, &out, why, sizeof why));
    ASSERT_EQ(0, t.opens + t.dir_opens + t.renames + t.unlinks);
    /* public wrapper validates too, optional why/out */
    ASSERT_EQ(FIRC_POLICY_IO_INVAL, firc_policy_write_tombstone(NULL, NULL, NULL, 0));
    ASSERT_EQ(FIRC_POLICY_IO_INVAL, firc_policy_write_tombstone("", NULL, NULL, 0));
    PASS();
}

TEST tombstone_real_fs_readonly_dir_and_retry(void)
{
    if (geteuid() == 0) {
        PASS();
    }
    char dir[PATH_MAX], target[PATH_MAX];
    ASSERT_EQ(0, make_dir_path(dir, sizeof dir, target, sizeof target));
    const char old[] = "OLD-REAL";
    put_file(target, old, sizeof old);
    ASSERT_EQ(0, chmod(dir, 0500));
    char why[160] = { 0 };
    firc_policy_io_result_t out = FIRC_POLICY_IO_OK;
    firc_policy_io_result_t res = firc_policy_write_tombstone(target, &out, why, sizeof why);
    int saved = errno;
    ASSERT_EQ(0, chmod(dir, 0700));
    ASSERT_EQ(FIRC_POLICY_IO_FAILED, res);
    ASSERT_EQ(FIRC_POLICY_IO_FAILED, out);
    ASSERT(strlen(why) > 0);
    ASSERT(saved != 0);
    uint8_t buf[64];
    ASSERT_EQ((int)sizeof old, read_all(target, buf, sizeof buf));
    ASSERT_MEM_EQ(old, buf, sizeof old);
    ASSERT_EQ(0, count_tmp_files(dir, "t.policy"));
    /* retry now succeeds */
    ASSERT_EQ(FIRC_POLICY_IO_OK, firc_policy_write_tombstone(target, &out, why, sizeof why));
    ASSERT_EQ(23, read_all(target, buf, sizeof buf));
    ASSERT_MEM_EQ(TOMB, buf, 23);
    PASS();
}

TEST tombstone_repeated_no_fd_leak(void)
{
    char dir[PATH_MAX], target[PATH_MAX];
    ASSERT_EQ(0, make_dir_path(dir, sizeof dir, target, sizeof target));
    char why[128];
    for (int i = 0; i < 16; i++) {
        ASSERT_EQ(FIRC_POLICY_IO_OK, firc_policy_write_tombstone(target, NULL, why, sizeof why));
    }
    ASSERT_EQ(0, count_tmp_files(dir, "t.policy"));
#ifdef __linux__
    DIR *fd_dir = opendir("/proc/self/fd");
    if (fd_dir != NULL) {
        int before = 0;
        while (readdir(fd_dir) != NULL) {
            before++;
        }
        closedir(fd_dir);
        for (int i = 0; i < 16; i++) {
            ASSERT_EQ(FIRC_POLICY_IO_OK, firc_policy_write_tombstone(target, NULL, why, sizeof why));
        }
        fd_dir = opendir("/proc/self/fd");
        ASSERT(fd_dir != NULL);
        int after = 0;
        while (readdir(fd_dir) != NULL) {
            after++;
        }
        closedir(fd_dir);
        ASSERT_EQ(before, after);
    }
#endif
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    GREATEST_SET_TEARDOWN_CB(tmpdirs_teardown, NULL);
    RUN_TEST(tombstone_bytes_and_crc_are_golden);
    RUN_TEST(tombstone_success_real_fs);
    RUN_TEST(tombstone_ops_order_and_flags);
    RUN_TEST(tombstone_pre_rename_faults_preserve_old_file);
    RUN_TEST(tombstone_write_failure_on_second_write_cleans_temp);
    RUN_TEST(tombstone_post_rename_dir_fsync_durability_unknown);
    RUN_TEST(tombstone_post_rename_dir_open_and_close);
    RUN_TEST(tombstone_invalid_paths_no_io);
    RUN_TEST(tombstone_real_fs_readonly_dir_and_retry);
    RUN_TEST(tombstone_repeated_no_fd_leak);
    GREATEST_MAIN_END();
}
