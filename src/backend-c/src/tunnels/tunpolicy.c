#define _GNU_SOURCE /* NOLINT(bugprone-reserved-identifier): syscall()/gettid()/O_CLOEXEC/O_DIRECTORY */

#include "tunpolicy.h"

#include <errno.h>
#include <fcntl.h>
#include <libgen.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#if defined(__linux__)
#include <sys/syscall.h>
#elif defined(__APPLE__)
#include <stdint.h>
#endif

#define POLICY_PATH_MAX 4096
#define POLICY_TMP_EXTRA 64

static uint32_t crc_update(uint32_t c, const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        c ^= p[i];
        for (int k = 0; k < 8; k++) {
            c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1u)));
        }
    }
    return c;
}

uint32_t firc_policy_crc32(const uint8_t *data, size_t len)
{
    if (data == NULL) {
        return 0;
    }
    return ~crc_update(0xFFFFFFFFu, data, len);
}

static void put_u16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

static void put_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

size_t firc_policy_tombstone_encode(uint8_t out[FIRC_POLICY_TOMBSTONE_FILE_SIZE])
{
    uint8_t *p = out;
    memcpy(p, FIRC_POLICY_MAGIC, FIRC_POLICY_MAGIC_LEN);
    p += FIRC_POLICY_MAGIC_LEN;
    put_u16(p, (uint16_t)FIRC_POLICY_VERSION);
    p += 2;
    put_u16(p, (uint16_t)(FIRC_POLICY_FLAG_TOMBSTONE | FIRC_POLICY_FLAG_CLEARED));
    p += 2;
    *p++ = 0; /* token_len */
    put_u16(p, 0); /* baseline_n */
    p += 2;
    put_u32(p, 0); /* entries_n */
    p += 4;
    put_u32(p, 0); /* intro_n */
    p += 4;
    uint32_t crc = firc_policy_crc32(out, (size_t)(p - out));
    put_u32(p, crc);
    return FIRC_POLICY_TOMBSTONE_FILE_SIZE;
}

static unsigned long policy_tid(void)
{
#if defined(__linux__)
    return (unsigned long)syscall(SYS_gettid);
#else
    return (unsigned long)(uintptr_t)pthread_self();
#endif
}

static int sys_open(void *ud, const char *path, int flags, mode_t mode)
{
    (void)ud;
    return open(path, flags, mode);
}

static ssize_t sys_write(void *ud, int fd, const void *buf, size_t n)
{
    (void)ud;
    return write(fd, buf, n);
}

static int sys_fsync(void *ud, int fd)
{
    (void)ud;
    return fsync(fd);
}

static int sys_close(void *ud, int fd)
{
    (void)ud;
    return close(fd);
}

static int sys_rename(void *ud, const char *from, const char *to)
{
    (void)ud;
    return rename(from, to);
}

static int sys_unlink(void *ud, const char *path)
{
    (void)ud;
    return unlink(path);
}

const firc_policy_fs_t firc_policy_fs_sys = {
    .ud = NULL,
    .open = sys_open,
    .write = sys_write,
    .fsync = sys_fsync,
    .close = sys_close,
    .rename = sys_rename,
    .unlink = sys_unlink,
};

static void why_clear(char *why, size_t cap)
{
    if (why != NULL && cap > 0) {
        why[0] = '\0';
    }
}

static void why_set(char *why, size_t cap, const char *msg, int err)
{
    if (why == NULL || cap == 0) {
        return;
    }
    if (err != 0) {
        snprintf(why, cap, "%s (errno=%d)", msg, err);
    } else {
        snprintf(why, cap, "%s", msg);
    }
}

static void why_append(char *why, size_t cap, const char *msg, int err)
{
    if (why == NULL || cap == 0) {
        return;
    }
    size_t n = strlen(why);
    if (n + 1 >= cap) {
        return;
    }
    int w;
    if (err != 0) {
        w = snprintf(why + n, cap - n, "; %s (errno=%d)", msg, err);
    } else {
        w = snprintf(why + n, cap - n, "; %s", msg);
    }
    (void)w;
}

firc_policy_io_result_t firc_policy_write_tombstone_ops(const char *path, const firc_policy_fs_t *fs,
                                                        firc_policy_io_result_t *out, char *why,
                                                        size_t why_cap)
{
    firc_policy_io_result_t result = FIRC_POLICY_IO_FAILED;
    why_clear(why, why_cap);
    if (out != NULL) {
        *out = FIRC_POLICY_IO_FAILED;
    }
    if (fs == NULL) {
        fs = &firc_policy_fs_sys;
    }
    if (path == NULL || path[0] == '\0' || strlen(path) >= POLICY_PATH_MAX) {
        why_set(why, why_cap, "invalid policy path", 0);
        result = FIRC_POLICY_IO_INVAL;
        goto done;
    }
    char tmp[POLICY_PATH_MAX + POLICY_TMP_EXTRA];
    int tn = snprintf(tmp, sizeof tmp, "%s.tmp.%ld.%lu", path, (long)getpid(), policy_tid());
    if (tn < 0 || (size_t)tn >= sizeof tmp) {
        why_set(why, why_cap, "invalid policy path: temp name too long", 0);
        result = FIRC_POLICY_IO_INVAL;
        goto done;
    }
    uint8_t bytes[FIRC_POLICY_TOMBSTONE_FILE_SIZE];
    size_t len = firc_policy_tombstone_encode(bytes);

    int fd = fs->open(fs->ud, tmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, (mode_t)0600);
    if (fd < 0) {
        why_set(why, why_cap, "temp open failed", errno);
        result = FIRC_POLICY_IO_FAILED;
        goto done;
    }
    size_t off = 0;
    while (off < len) {
        ssize_t w = fs->write(fs->ud, fd, bytes + off, len - off);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            int e = errno;
            (void)fs->close(fs->ud, fd);
            if (fs->unlink(fs->ud, tmp) != 0) {
                why_set(why, why_cap, "temp write failed", e);
                why_append(why, why_cap, "temp unlink failed", errno);
            } else {
                why_set(why, why_cap, "temp write failed", e);
            }
            result = FIRC_POLICY_IO_FAILED;
            goto done;
        }
        if (w == 0) {
            int e = EIO;
            (void)fs->close(fs->ud, fd);
            if (fs->unlink(fs->ud, tmp) != 0) {
                why_set(why, why_cap, "temp write returned 0", e);
                why_append(why, why_cap, "temp unlink failed", errno);
            } else {
                why_set(why, why_cap, "temp write returned 0", e);
            }
            result = FIRC_POLICY_IO_FAILED;
            goto done;
        }
        if ((size_t)w > len - off) {
            int e = EIO;
            (void)fs->close(fs->ud, fd);
            (void)fs->unlink(fs->ud, tmp);
            why_set(why, why_cap, "temp write overreported", e);
            result = FIRC_POLICY_IO_FAILED;
            goto done;
        }
        off += (size_t)w;
    }

    int rc;
    do {
        rc = fs->fsync(fs->ud, fd);
    } while (rc != 0 && errno == EINTR);
    if (rc != 0) {
        int e = errno;
        (void)fs->close(fs->ud, fd);
        if (fs->unlink(fs->ud, tmp) != 0) {
            why_set(why, why_cap, "temp fsync failed", e);
            why_append(why, why_cap, "temp unlink failed", errno);
        } else {
            why_set(why, why_cap, "temp fsync failed", e);
        }
        result = FIRC_POLICY_IO_FAILED;
        goto done;
    }
    if (fs->close(fs->ud, fd) != 0) {
        int e = errno;
        if (fs->unlink(fs->ud, tmp) != 0) {
            why_set(why, why_cap, "temp close failed", e);
            why_append(why, why_cap, "temp unlink failed", errno);
        } else {
            why_set(why, why_cap, "temp close failed", e);
        }
        result = FIRC_POLICY_IO_FAILED;
        goto done;
    }
    if (fs->rename(fs->ud, tmp, path) != 0) {
        int e = errno;
        if (fs->unlink(fs->ud, tmp) != 0) {
            why_set(why, why_cap, "rename failed", e);
            why_append(why, why_cap, "temp unlink failed", errno);
        } else {
            why_set(why, why_cap, "rename failed", e);
        }
        result = FIRC_POLICY_IO_FAILED;
        goto done;
    }
    /* Rename is committed: from here on the new file is visible at path and
     * must never be unlinked or renamed back. */
    char dir[POLICY_PATH_MAX];
    memcpy(dir, path, strlen(path) + 1);
    char *dirp = dirname(dir);
    int dfd = fs->open(fs->ud, dirp, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (dfd < 0) {
        why_set(why, why_cap, "renamed, but dir open failed (durability unknown)", errno);
        result = FIRC_POLICY_IO_DURABILITY_UNKNOWN;
        goto done;
    }
    do {
        rc = fs->fsync(fs->ud, dfd);
    } while (rc != 0 && errno == EINTR);
    int dir_err = rc != 0 ? errno : 0;
    (void)fs->close(fs->ud, dfd);
    if (rc != 0) {
        why_set(why, why_cap, "renamed, but dir fsync failed (durability unknown)", dir_err);
        result = FIRC_POLICY_IO_DURABILITY_UNKNOWN;
        goto done;
    }
    result = FIRC_POLICY_IO_OK;

done:
    if (out != NULL) {
        *out = result;
    }
    return result;
}

firc_policy_io_result_t firc_policy_write_tombstone(const char *path, firc_policy_io_result_t *out,
                                                   char *why, size_t why_cap)
{
    return firc_policy_write_tombstone_ops(path, NULL, out, why, why_cap);
}
