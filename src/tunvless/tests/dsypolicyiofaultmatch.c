#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "unit.h"
#include "../src/desync/dsypolicy_io.h"

/* ---- fake immutable COW snapshot provider (refcounted, cap-accounted) ---- */

struct fsnap {
    uint64_t gen;
    int refs;
    size_t bytes;
    int use_tombstone;
    int encode_fail;
    int encode_no_finish;
    int shrink_limit;
};

struct fprovider {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    struct fsnap *cur;
    size_t live_bytes;
    size_t max_live_bytes;
    size_t cap;
    size_t snap_bytes;
    uint64_t next_gen;
    int acquire_calls, release_calls, encode_calls;
    int block_encode;    /* next encode blocks until released */
    int encode_blocked;
    int fail_acquire_null;
    int reject_publish;
};

static void prov_init(struct fprovider *p, size_t cap, size_t snap_bytes) {
    memset(p, 0, sizeof *p);
    pthread_mutex_init(&p->mu, NULL);
    pthread_cond_init(&p->cv, NULL);
    p->cap = cap;
    p->snap_bytes = snap_bytes;
    p->next_gen = 1;
}

static void prov_destroy(struct fprovider *p) {
    if (p->cur) {
        p->cur->refs = 0;
        free(p->cur);
        p->cur = NULL;
    }
    pthread_cond_destroy(&p->cv);
    pthread_mutex_destroy(&p->mu);
}

/* Publish a new current snapshot.  Returns 1 on success, 0 when the cap would
 * be exceeded (caller must cancel/drop the saver's retained old snapshot). */
static int prov_publish(struct fprovider *p, uint64_t *gen_out) {
    struct fsnap *s = calloc(1, sizeof *s);
    if (!s) return 0;
    pthread_mutex_lock(&p->mu);
    s->gen = p->next_gen;
    s->refs = 1;
    s->bytes = p->snap_bytes;
    size_t after = p->live_bytes;
    struct fsnap *old = p->cur;
    if (old && old->refs == 1) after -= old->bytes;
    if (p->reject_publish || after + s->bytes > p->cap) {
        pthread_mutex_unlock(&p->mu);
        free(s);
        return 0;
    }
    struct fsnap *freed = NULL;
    if (old) {
        if (old->refs == 1) {
            p->live_bytes -= old->bytes;
            old->refs = 0;
            freed = old;
        } else {
            old->refs--;
        }
    }
    p->next_gen++;
    p->cur = s;
    p->live_bytes += s->bytes;
    if (p->live_bytes > p->max_live_bytes) p->max_live_bytes = p->live_bytes;
    if (gen_out) *gen_out = s->gen;
    pthread_cond_broadcast(&p->cv);
    pthread_mutex_unlock(&p->mu);
    free(freed);
    return 1;
}

static struct fsnap *prov_set_flags(struct fprovider *p) {
    pthread_mutex_lock(&p->mu);
    struct fsnap *s = p->cur;
    pthread_mutex_unlock(&p->mu);
    return s;
}

static void prov_wait_refs(struct fprovider *p, int want_refs) {
    pthread_mutex_lock(&p->mu);
    while (p->cur && p->cur->refs != want_refs) {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_nsec += 10000000;
        if (ts.tv_nsec >= 1000000000) {
            ts.tv_sec++;
            ts.tv_nsec -= 1000000000;
        }
        (void)pthread_cond_timedwait(&p->cv, &p->mu, &ts);
    }
    pthread_mutex_unlock(&p->mu);
}

static void prov_block_next(struct fprovider *p) {
    pthread_mutex_lock(&p->mu);
    p->block_encode = 1;
    p->encode_blocked = 0;
    pthread_mutex_unlock(&p->mu);
}

static void prov_block_wait(struct fprovider *p) {
    pthread_mutex_lock(&p->mu);
    while (!p->encode_blocked) {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_nsec += 10000000;
        if (ts.tv_nsec >= 1000000000) {
            ts.tv_sec++;
            ts.tv_nsec -= 1000000000;
        }
        (void)pthread_cond_timedwait(&p->cv, &p->mu, &ts);
    }
    pthread_mutex_unlock(&p->mu);
}

static void prov_block_release(struct fprovider *p) {
    pthread_mutex_lock(&p->mu);
    p->encode_blocked = 0;
    pthread_cond_broadcast(&p->cv);
    pthread_mutex_unlock(&p->mu);
}

static pol_io_snapshot_t *prov_acquire(void *ctx, uint64_t *gen) {
    struct fprovider *p = ctx;
    pthread_mutex_lock(&p->mu);
    p->acquire_calls++;
    if (p->fail_acquire_null || p->cur == NULL) {
        pthread_mutex_unlock(&p->mu);
        return NULL;
    }
    struct fsnap *s = p->cur;
    s->refs++;
    if (gen) *gen = s->gen;
    pthread_mutex_unlock(&p->mu);
    return (pol_io_snapshot_t *)s;
}

static void prov_release(void *ctx, pol_io_snapshot_t *snap) {
    struct fprovider *p = ctx;
    struct fsnap *s = (struct fsnap *)snap;
    pthread_mutex_lock(&p->mu);
    p->release_calls++;
    s->refs--;
    if (s->refs == 0) {
        p->live_bytes -= s->bytes;
        if (p->cur == s) p->cur = NULL;
        pthread_cond_broadcast(&p->cv);
        pthread_mutex_unlock(&p->mu);
        free(s);
        return;
    }
    pthread_cond_broadcast(&p->cv);
    pthread_mutex_unlock(&p->mu);
}

static int prov_encode(void *ctx, pol_io_snapshot_t *snap, pol_io_writer_t *w) {
    struct fprovider *p = ctx;
    struct fsnap *s = (struct fsnap *)snap;
    pthread_mutex_lock(&p->mu);
    p->encode_calls++;
    int block = p->block_encode;
    if (block) {
        p->block_encode = 0;
        p->encode_blocked = 1;
        pthread_cond_broadcast(&p->cv);
    }
    pthread_mutex_unlock(&p->mu);
    if (block) {
        pthread_mutex_lock(&p->mu);
        while (p->encode_blocked) pthread_cond_wait(&p->cv, &p->mu);
        pthread_mutex_unlock(&p->mu);
    }
    if (s->encode_fail) return -1;
    if (s->encode_no_finish) return 0;
    if (s->use_tombstone) return pol_io_writer_encode_tombstone(w);
    if (s->shrink_limit) w->max_size = 16;
    char tok[16];
    snprintf(tok, sizeof tok, "g%llu", (unsigned long long)s->gen);
    pol_io_doc_t doc;
    memset(&doc, 0, sizeof doc);
    doc.version = 1;
    doc.token = tok;
    doc.token_len = (uint8_t)strlen(tok);
    return pol_io_writer_encode_doc(w, &doc);
}

static pol_io_snapshot_ops_t prov_ops(struct fprovider *p) {
    pol_io_snapshot_ops_t o = { .ctx = p, .acquire = prov_acquire, .release = prov_release, .encode = prov_encode };
    return o;
}

/* ---- fake saver filesystem (real syscalls + fault/block injection) ---- */

struct sfs {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    int fail_open, err_open;
    int fail_write, err_write;
    int fail_write_zero;
    int fail_fsync, err_fsync;
    int fail_close, err_close;
    int fail_rename, err_rename;
    int fail_unlink, err_unlink;
    int fail_open_dir, err_open_dir;
    int fail_fsync_dir, err_fsync_dir;
    int fail_close_dir;
    int block_write; /* block every write call until cleared */
    int write_blocked;
    int opens, writes, fsyncs, closes, renames, unlinks, dir_opens, dir_fsyncs, dir_closes;
    int temp_created, temp_unlinked, temp_renamed;
    int open_fds;
    char temp_path[512];
    char dir_path[512];
    int temp_fd, dir_fd;
    int temp_flags, dir_flags;
    mode_t mode_seen;
    const char *target;
    int target_opened;
};

static int sf_open(void *ud, const char *path, int flags, mode_t mode) {
    struct sfs *f = ud;
    if ((flags & O_DIRECTORY) != 0) {
        f->dir_opens++;
        f->dir_flags = flags;
        snprintf(f->dir_path, sizeof f->dir_path, "%s", path);
        if (f->fail_open_dir) {
            errno = f->err_open_dir;
            return -1;
        }
        int fd = open(path, flags, mode);
        if (fd >= 0) {
            f->dir_fd = fd;
            f->open_fds++;
        }
        return fd;
    }
    f->opens++;
    f->temp_flags = flags;
    f->mode_seen = mode;
    snprintf(f->temp_path, sizeof f->temp_path, "%s", path);
    if (f->target && strcmp(path, f->target) == 0) f->target_opened = 1;
    if (f->fail_open) {
        errno = f->err_open;
        return -1;
    }
    int fd = open(path, flags, mode);
    if (fd >= 0) {
        f->temp_fd = fd;
        f->temp_created = 1;
        f->open_fds++;
    }
    return fd;
}

static ssize_t sf_write(void *ud, int fd, const void *buf, size_t n) {
    struct sfs *f = ud;
    pthread_mutex_lock(&f->mu);
    f->writes++;
    if (f->block_write) {
        f->write_blocked = 1;
        pthread_cond_broadcast(&f->cv);
        while (f->block_write) pthread_cond_wait(&f->cv, &f->mu);
    }
    pthread_mutex_unlock(&f->mu);
    if (f->fail_write) {
        errno = f->err_write;
        return -1;
    }
    if (f->fail_write_zero) return 0;
    return write(fd, buf, n);
}

static int sf_fsync(void *ud, int fd) {
    struct sfs *f = ud;
    if (f->dir_fd >= 0 && fd == f->dir_fd) {
        f->dir_fsyncs++;
        if (f->fail_fsync_dir) {
            errno = f->err_fsync_dir;
            return -1;
        }
        return fsync(fd);
    }
    f->fsyncs++;
    if (f->fail_fsync) {
        errno = f->err_fsync;
        return -1;
    }
    return fsync(fd);
}

static int sf_close(void *ud, int fd) {
    struct sfs *f = ud;
    if (f->dir_fd >= 0 && fd == f->dir_fd) {
        f->dir_closes++;
        int rc = close(fd);
        if (rc == 0) f->open_fds--;
        f->dir_fd = -1;
        if (f->fail_close_dir) {
            errno = EIO;
            return -1;
        }
        return rc;
    }
    f->closes++;
    int rc = close(fd);
    if (rc == 0) f->open_fds--;
    if (f->temp_fd >= 0 && fd == f->temp_fd) f->temp_fd = -1;
    if (f->fail_close) {
        errno = f->err_close;
        return -1;
    }
    return rc;
}

static int sf_rename(void *ud, const char *from, const char *to) {
    struct sfs *f = ud;
    f->renames++;
    if (f->fail_rename) {
        errno = f->err_rename;
        return -1;
    }
    int rc = rename(from, to);
    if (rc == 0) {
        f->temp_renamed = 1;
    }
    return rc;
}

static int sf_unlink(void *ud, const char *path) {
    struct sfs *f = ud;
    f->unlinks++;
    if (f->fail_unlink) {
        errno = f->err_unlink;
        return -1;
    }
    if (strcmp(path, f->temp_path) == 0) f->temp_unlinked = 1;
    return unlink(path);
}

static void sfs_init(struct sfs *f, const char *target) {
    memset(f, 0, sizeof *f);
    pthread_mutex_init(&f->mu, NULL);
    pthread_cond_init(&f->cv, NULL);
    f->target = target;
    f->temp_fd = f->dir_fd = -1;
}

static void sfs_destroy(struct sfs *f) {
    pthread_cond_destroy(&f->cv);
    pthread_mutex_destroy(&f->mu);
}

static pol_io_saver_fs_t sfs_ops(struct sfs *f) {
    pol_io_saver_fs_t o = { .ud = f, .open = sf_open, .write = sf_write, .fsync = sf_fsync,
                            .close = sf_close, .rename = sf_rename, .unlink = sf_unlink };
    return o;
}

static void sfs_wait_write_blocked(struct sfs *f) {
    pthread_mutex_lock(&f->mu);
    while (!f->write_blocked) {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_nsec += 10000000;
        if (ts.tv_nsec >= 1000000000) {
            ts.tv_sec++;
            ts.tv_nsec -= 1000000000;
        }
        (void)pthread_cond_timedwait(&f->cv, &f->mu, &ts);
    }
    pthread_mutex_unlock(&f->mu);
}

static void sfs_release_write(struct sfs *f) {
    pthread_mutex_lock(&f->mu);
    f->block_write = 0;
    pthread_cond_broadcast(&f->cv);
    pthread_mutex_unlock(&f->mu);
}

/* ---- helpers ---- */

static char g_dir[80];
static char g_path[256];

static void new_dir(char *dir, size_t dcap, char *path, size_t pcap) {
    char tmpl[] = "/tmp/dsypolicyiofault.XXXXXX";
    char *d = mkdtemp(tmpl);
    if (!d) {
        printf("mkdtemp failed\n");
        exit(1);
    }
    snprintf(dir, dcap, "%s", d);
    snprintf(path, pcap, "%s/p.policy", dir);
}

static void clear_dir(const char *dir) {
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *e;
    char p[PATH_MAX];
    while ((e = readdir(d)) != NULL) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0) continue;
        snprintf(p, sizeof p, "%s/%s", dir, e->d_name);
        unlink(p);
    }
    closedir(d);
    rmdir(dir);
}

static int count_files(const char *dir, int *tmps) {
    DIR *d = opendir(dir);
    if (!d) return -1;
    int n = 0, t = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0) continue;
        n++;
        if (strstr(e->d_name, ".tmp.") != NULL) t++;
    }
    closedir(d);
    if (tmps) *tmps = t;
    return n;
}

static int read_file_small(const char *path, uint8_t *out, size_t cap) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    ssize_t r = read(fd, out, cap);
    close(fd);
    return (int)r;
}

static int decode_token(const char *path, char *out, size_t cap) {
    pol_io_doc_t doc;
    char why[160];
    pol_io_read_result_t r = pol_io_read_file(path, NULL, &doc, why, sizeof why);
    if (r != POL_IO_READ_OK) return 0;
    int ok = 0;
    if ((size_t)doc.token_len + 1 <= cap) {
        memcpy(out, doc.token, doc.token_len);
        out[doc.token_len] = 0;
        ok = 1;
    }
    pol_io_doc_free(&doc);
    return ok;
}

static int file_is_token(const char *path, const char *want) {
    char tok[32];
    if (!decode_token(path, tok, sizeof tok)) return 0;
    return strcmp(tok, want) == 0;
}

static void sleep_ms(int ms) {
    struct timespec ts = { .tv_sec = ms / 1000, .tv_nsec = (long)(ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
}

/* ---- tests ---- */

static void saver_basic_startup_stack_stop(void) {
    new_dir(g_dir, sizeof g_dir, g_path, sizeof g_path);
    struct fprovider p;
    prov_init(&p, POLICY_SNAPSHOT_CAP, 4096);
    uint64_t gen = 0;
    check("publish gen1", 1, prov_publish(&p, &gen) && gen == 1);
    pol_io_saver_config_t cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.path = g_path;
    cfg.snaps = prov_ops(&p);
    cfg.save_interval_ms = 100000;
    char why[160] = { 0 };
    pol_io_saver_t *s = pol_io_saver_create(&cfg, why, sizeof why);
    check("saver create", 1, s != NULL);
    if (!s) {
        clear_dir(g_dir);
        prov_destroy(&p);
        return;
    }
    check("saver snapshot cap", POLICY_SNAPSHOT_CAP, (long)pol_io_saver_snapshot_cap(s));
    check("saver buffer bytes 16KiB", POLICY_IO_BUF, (long)pol_io_saver_buffer_bytes(s));
    check("wait_initial before start INVAL", FIRC_POLICY_IO_INVAL, pol_io_saver_wait_initial(s, NULL));
    check("saver start", 0, pol_io_saver_start(s, why, sizeof why));
    check("saver double start fails", -1, pol_io_saver_start(s, why, sizeof why));
    pol_io_saver_status_t st;
    check("wait_initial OK", FIRC_POLICY_IO_OK, pol_io_saver_wait_initial(s, &st));
    check("initial status OK gen1 durable1", 1, st.result == FIRC_POLICY_IO_OK && st.gen == 1 && st.durable_gen == 1);
    check_str("initial status why empty", "", st.why);
    check("initial file token g1", 1, file_is_token(g_path, "g1"));
    struct stat fst;
    stat(g_path, &fst);
    check("saved file mode 0600", 0600, (int)(fst.st_mode & 0777));
    int tmps = -1;
    check("only target file in dir after initial save", 1, count_files(g_dir, &tmps) == 1 && tmps == 0);
#ifdef __linux__
    size_t stack = pol_io_saver_stack_bytes(s);
    size_t stack_limit = POLICY_SAVER_STACK;
#if defined(_SC_THREAD_STACK_MIN)
    long libc_min = sysconf(_SC_THREAD_STACK_MIN);
    if (libc_min > (long)POLICY_SAVER_STACK_ATTR) {
        stack_limit = (size_t)libc_min + (POLICY_SAVER_STACK - POLICY_SAVER_STACK_ATTR);
    }
#endif
    check("saver thread stack observed within libc bound", 1,
          stack > 0 && stack <= stack_limit);
    if (!(stack > 0 && stack <= stack_limit)) {
        printf("     stack=%zu limit=%zu\n", stack, stack_limit);
    }
#else
    (void)pol_io_saver_stack_bytes(s);
#endif
    pol_io_saver_get_status(s, &st);
    check("get_status after initial", 1, st.result == FIRC_POLICY_IO_OK && st.durable_gen == 1);

    check("publish gen2", 1, prov_publish(&p, &gen) && gen == 2);
    check("stop(final_save=1) OK", FIRC_POLICY_IO_OK, pol_io_saver_stop(s, 1, why, sizeof why));
    check_str("stop why empty", "", why);
    check("final flush saved g2", 1, file_is_token(g_path, "g2"));
    pol_io_saver_get_status(s, &st);
    check("status durable gen2 after final", 1, st.result == FIRC_POLICY_IO_OK && st.durable_gen == 2 && st.gen == 2);
    check("stop idempotent", FIRC_POLICY_IO_OK, pol_io_saver_stop(s, 1, why, sizeof why));
    check("no temp files after stop", 1, count_files(g_dir, &tmps) == 1 && tmps == 0);
    pol_io_saver_destroy(s);

    /* stop without final flush: joins, no final write. */
    struct fprovider p2;
    prov_init(&p2, POLICY_SNAPSHOT_CAP, 4096);
    check("p2 publish gen1", 1, prov_publish(&p2, &gen));
    cfg.snaps = prov_ops(&p2);
    s = pol_io_saver_create(&cfg, why, sizeof why);
    check("saver2 create", 1, s != NULL);
    check("saver2 start", 0, pol_io_saver_start(s, why, sizeof why));
    check("saver2 wait_initial", FIRC_POLICY_IO_OK, pol_io_saver_wait_initial(s, &st));
    check("saver2 stop no final", FIRC_POLICY_IO_OK, pol_io_saver_stop(s, 0, why, sizeof why));
    check("saver2 no temp", 1, count_files(g_dir, &tmps) == 1 && tmps == 0);
    pol_io_saver_destroy(s);
    prov_destroy(&p2);
    prov_destroy(&p);

    /* invalid config / non-started stop */
    pol_io_saver_config_t bad;
    memset(&bad, 0, sizeof bad);
    check("create null path fails", 1, pol_io_saver_create(&bad, why, sizeof why) == NULL && why[0] != 0);
    bad.path = g_path;
    check("create missing callbacks fails", 1, pol_io_saver_create(&bad, why, sizeof why) == NULL);
    bad.snaps = prov_ops(&p); /* p destroyed; only ops pointers not invoked */
    char big[4200];
    memset(big, 'a', sizeof big - 1);
    big[sizeof big - 1] = 0;
    bad.path = big;
    check("create too-long path fails", 1, pol_io_saver_create(&bad, why, sizeof why) == NULL);
    check("stop null saver INVAL", FIRC_POLICY_IO_INVAL, pol_io_saver_stop(NULL, 0, NULL, 0));
    clear_dir(g_dir);
}

static void saver_initial_failure_cases(void) {
    /* encode failure, no-finish, acquire null, oversize limit, temp open failure */
    for (int mode = 0; mode < 5; mode++) {
        new_dir(g_dir, sizeof g_dir, g_path, sizeof g_path);
        const char old[] = "OLD-CONTENT";
        int fd = open(g_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (fd >= 0) {
            ssize_t w = write(fd, old, sizeof old);
            (void)w;
            close(fd);
        }
        struct fprovider p;
        prov_init(&p, POLICY_SNAPSHOT_CAP, 4096);
        uint64_t gen = 0;
        check("fail-case publish", 1, prov_publish(&p, &gen));
        struct fsnap *snap = prov_set_flags(&p);
        if (mode == 0) snap->encode_fail = 1;
        if (mode == 1) snap->encode_no_finish = 1;
        if (mode == 2) p.fail_acquire_null = 1;
        if (mode == 3) snap->shrink_limit = 1;
        struct sfs fs;
        sfs_init(&fs, g_path);
        if (mode == 4) {
            fs.fail_open = 1;
            fs.err_open = EACCES;
        }
        pol_io_saver_config_t cfg;
        memset(&cfg, 0, sizeof cfg);
        cfg.path = g_path;
        cfg.snaps = prov_ops(&p);
        pol_io_saver_fs_t fso = sfs_ops(&fs);
        cfg.fs = &fso;
        cfg.save_interval_ms = 100000;
        char why[160] = { 0 };
        pol_io_saver_t *s = pol_io_saver_create(&cfg, why, sizeof why);
        check("fail-case create", 1, s != NULL);
        if (s) {
            check("fail-case start", 0, pol_io_saver_start(s, why, sizeof why));
            pol_io_saver_status_t st;
            firc_policy_io_result_t r = pol_io_saver_wait_initial(s, &st);
            check("initial failure reports FAILED", FIRC_POLICY_IO_FAILED, r);
            check("initial failure status fields", 1, st.result == FIRC_POLICY_IO_FAILED && st.err_no != 0 && strlen(st.why) > 0);
            check("initial failure leaves old file intact", 1, read_file_small(g_path, (uint8_t[64]){ 0 }, 64) == (int)sizeof old);
            uint8_t buf[64];
            check("old content unchanged", (int)sizeof old, read_file_small(g_path, buf, sizeof buf));
            check_mem("old bytes unchanged", old, buf, sizeof old);
            int tmps = 0;
            check("no temp after failed initial", 1, count_files(g_dir, &tmps) == 1 && tmps == 0);
            check("no fd leak after failed initial", 0, fs.open_fds);
            if (mode == 2 || mode == 4) check("no-temp failure did not create/unlink temp", 1, !fs.temp_created && fs.unlinks == 0 && fs.dir_fsyncs == 0);
            if (mode == 0 || mode == 1 || mode == 3) check("encode/temp failure unlinked temp before rename", 1, fs.unlinks == 1 && fs.renames == 0 && fs.temp_unlinked);
            check("saver never opened target for reading", 0, fs.target_opened);
            check("stop after failed initial", FIRC_POLICY_IO_OK, pol_io_saver_stop(s, 0, why, sizeof why));
            pol_io_saver_destroy(s);
        }
        sfs_destroy(&fs);
        prov_destroy(&p);
        clear_dir(g_dir);
    }
}

static void saver_pre_rename_fault_matrix(void) {
    for (int mode = 0; mode < 10; mode++) {
        new_dir(g_dir, sizeof g_dir, g_path, sizeof g_path);
        struct fprovider p;
        prov_init(&p, POLICY_SNAPSHOT_CAP, 4096);
        uint64_t gen = 0;
        prov_publish(&p, &gen);
        struct sfs fs;
        sfs_init(&fs, g_path);
        pol_io_saver_config_t cfg;
        memset(&cfg, 0, sizeof cfg);
        cfg.path = g_path;
        cfg.snaps = prov_ops(&p);
        pol_io_saver_fs_t fso = sfs_ops(&fs);
        cfg.fs = &fso;
        cfg.save_interval_ms = 100000;
        char why[160] = { 0 };
        pol_io_saver_t *s = pol_io_saver_create(&cfg, why, sizeof why);
        check("matrix create", 1, s != NULL && pol_io_saver_start(s, why, sizeof why) == 0);
        pol_io_saver_status_t st;
        check("matrix initial gen1 OK", FIRC_POLICY_IO_OK, pol_io_saver_wait_initial(s, &st));
        check("matrix gen1 file", 1, file_is_token(g_path, "g1"));
        /* Now inject the fault for gen2. */
        if (mode == 0) { fs.fail_open = 1; fs.err_open = EACCES; }
        if (mode == 1) { fs.fail_open = 1; fs.err_open = EMFILE; }
        if (mode == 2) { fs.fail_open = 1; fs.err_open = ENOSPC; }
        if (mode == 3) { fs.fail_write = 1; fs.err_write = ENOSPC; }
        if (mode == 4) { fs.fail_write = 1; fs.err_write = EIO; }
        if (mode == 5) { fs.fail_write_zero = 1; }
        if (mode == 6) { fs.fail_fsync = 1; fs.err_fsync = EIO; }
        if (mode == 7) { fs.fail_close = 1; fs.err_close = EIO; }
        if (mode == 8) { fs.fail_rename = 1; fs.err_rename = EIO; }
        if (mode == 9) { fs.fail_rename = 1; fs.err_rename = ENOSPC; }
        int renames_before = fs.renames;
        fs.unlinks = 0;
        fs.temp_unlinked = 0;
        fs.temp_renamed = 0;
        prov_publish(&p, &gen);
        check("matrix gen2 published", 2, (long)gen);
        pol_io_saver_request(s, 1);
        firc_policy_io_result_t r = pol_io_saver_wait_gen(s, 2, &st);
        check("pre-rename fault -> FAILED", FIRC_POLICY_IO_FAILED, r);
        check("pre-rename fault status", 1, st.result == FIRC_POLICY_IO_FAILED && st.gen == 2 && st.durable_gen == 1 && strlen(st.why) > 0);
        check("pre-rename fault old file intact (g1)", 1, file_is_token(g_path, "g1"));
        check("pre-rename fault no rename", 0, fs.temp_renamed);
        check("pre-rename fault rename hook calls", renames_before + (mode >= 8 ? 1 : 0), fs.renames);
        if (mode < 3) {
            check("open-fail created no temp/unlink", 1, fs.unlinks == 0);
        } else {
            check("pre-rename fault temp unlinked", 1, fs.unlinks == 1 && fs.temp_unlinked);
        }
        int tmps = -1;
        check("pre-rename fault no temp file", 1, count_files(g_dir, &tmps) == 1 && tmps == 0);
        check("pre-rename fault no fd leak", 0, fs.open_fds);
        check("pre-rename fault never opens target read", 0, fs.target_opened);
        /* Clear faults and retry full cycle; durable_gen advances. */
        fs.fail_open = fs.fail_write = fs.fail_write_zero = fs.fail_fsync = 0;
        fs.fail_close = fs.fail_rename = 0;
        uint64_t seq = pol_io_saver_attempts(s);
        pol_io_saver_request(s, 1);
        r = pol_io_saver_wait_attempt(s, seq + 1, &st);
        check("retry after cleared fault OK", FIRC_POLICY_IO_OK, r);
        check("retry status why empty", 1, st.result == FIRC_POLICY_IO_OK && st.durable_gen == 2 && strcmp(st.why, "") == 0);
        check("retry file g2", 1, file_is_token(g_path, "g2"));
        check("retry no temp", 1, count_files(g_dir, &tmps) == 1 && tmps == 0);
        check("retry no fd leak", 0, fs.open_fds);
        check("matrix stop", FIRC_POLICY_IO_OK, pol_io_saver_stop(s, 0, why, sizeof why));
        pol_io_saver_destroy(s);
        sfs_destroy(&fs);
        prov_destroy(&p);
        clear_dir(g_dir);
    }
}

static void saver_durability_unknown_retry(void) {
    new_dir(g_dir, sizeof g_dir, g_path, sizeof g_path);
    struct fprovider p;
    prov_init(&p, POLICY_SNAPSHOT_CAP, 4096);
    uint64_t gen = 0;
    prov_publish(&p, &gen);
    struct sfs fs;
    sfs_init(&fs, g_path);
    pol_io_saver_config_t cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.path = g_path;
    cfg.snaps = prov_ops(&p);
    pol_io_saver_fs_t fso = sfs_ops(&fs);
    cfg.fs = &fso;
    cfg.save_interval_ms = 100000;
    char why[160] = { 0 };
    pol_io_saver_t *s = pol_io_saver_create(&cfg, why, sizeof why);
    check("dur create/start", 1, s != NULL && pol_io_saver_start(s, why, sizeof why) == 0);
    pol_io_saver_status_t st;
    check("dur initial OK", FIRC_POLICY_IO_OK, pol_io_saver_wait_initial(s, &st));

    /* dir fsync fails after rename: new file visible, durability unknown. */
    fs.fail_fsync_dir = 1;
    fs.err_fsync_dir = EIO;
    fs.unlinks = 0;
    int renames_before = fs.renames;
    prov_publish(&p, &gen);
    pol_io_saver_request(s, 1);
    firc_policy_io_result_t r = pol_io_saver_wait_gen(s, 2, &st);
    check("post-rename dir fsync fail -> DURABILITY_UNKNOWN", FIRC_POLICY_IO_DURABILITY_UNKNOWN, r);
    check("durability unknown status", 1, st.result == FIRC_POLICY_IO_DURABILITY_UNKNOWN && st.gen == 2 &&
                                                st.durable_gen == 1 && st.err_no == EIO);
    check("durability unknown why mentions it", 1, strstr(st.why, "durability unknown") != NULL);
    check("durability unknown new file visible (g2)", 1, file_is_token(g_path, "g2"));
    check("durability unknown renamed exactly once", renames_before + 1, fs.renames);
    check("durability unknown never unlinked/renamed back", 0, fs.unlinks);
    int tmps = -1;
    check("durability unknown no temp", 1, count_files(g_dir, &tmps) == 1 && tmps == 0);
    check("durability unknown no fd leak", 0, fs.open_fds);
    pol_io_saver_get_status(s, &st);
    check("durability unknown saver state published", 1, st.result == FIRC_POLICY_IO_DURABILITY_UNKNOWN &&
                                                               st.durable_gen == 1 && st.why[0] != 0);

    /* Retry repeats full cycle; success clears error and advances durable_gen. */
    fs.fail_fsync_dir = 0;
    uint64_t seq = pol_io_saver_attempts(s);
    pol_io_saver_request(s, 1);
    r = pol_io_saver_wait_attempt(s, seq + 1, &st);
    check("durability retry OK", FIRC_POLICY_IO_OK, r);
    check("durability retry status cleared", 1, st.result == FIRC_POLICY_IO_OK && st.durable_gen == 2 && st.why[0] == 0);
    pol_io_saver_get_status(s, &st);
    check("durability get_status cleared", 1, st.result == FIRC_POLICY_IO_OK && st.why[0] == 0);

    /* dir open failure after rename is also DURABILITY_UNKNOWN. */
    fs.fail_open_dir = 1;
    fs.err_open_dir = EACCES;
    prov_publish(&p, &gen);
    pol_io_saver_request(s, 1);
    r = pol_io_saver_wait_gen(s, 3, &st);
    check("post-rename dir open fail -> DURABILITY_UNKNOWN", FIRC_POLICY_IO_DURABILITY_UNKNOWN, r);
    check("dir open fail new file g3 visible", 1, file_is_token(g_path, "g3"));
    check("dir open fail no unlink", 0, fs.unlinks);
    fs.fail_open_dir = 0;
    seq = pol_io_saver_attempts(s);
    pol_io_saver_request(s, 1);
    r = pol_io_saver_wait_attempt(s, seq + 1, &st);
    check("dir open retry OK", FIRC_POLICY_IO_OK, r);
    check("dir open retry durable gen3", 3, (long)st.durable_gen);

    /* close(dir) failure after successful fsync does not fail durability. */
    fs.fail_close_dir = 1;
    prov_publish(&p, &gen);
    seq = pol_io_saver_attempts(s);
    pol_io_saver_request(s, 1);
    r = pol_io_saver_wait_attempt(s, seq + 1, &st);
    check("dir close failure after fsync still OK", FIRC_POLICY_IO_OK, r);
    fs.fail_close_dir = 0;
    check("dur stop", FIRC_POLICY_IO_OK, pol_io_saver_stop(s, 0, why, sizeof why));
    pol_io_saver_destroy(s);
    sfs_destroy(&fs);
    prov_destroy(&p);
    clear_dir(g_dir);
}

static void saver_coalescing_interval_and_force(void) {
    new_dir(g_dir, sizeof g_dir, g_path, sizeof g_path);
    struct fprovider p;
    prov_init(&p, POLICY_SNAPSHOT_CAP, 4096);
    uint64_t gen = 0;
    prov_publish(&p, &gen);
    pol_io_saver_config_t cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.path = g_path;
    cfg.snaps = prov_ops(&p);
    cfg.save_interval_ms = 120;
    char why[160] = { 0 };
    pol_io_saver_t *s = pol_io_saver_create(&cfg, why, sizeof why);
    check("coal create/start", 1, s != NULL && pol_io_saver_start(s, why, sizeof why) == 0);
    pol_io_saver_status_t st;
    check("coal initial OK", FIRC_POLICY_IO_OK, pol_io_saver_wait_initial(s, &st));
    check("coal one encode after initial", 1, p.encode_calls == 1);

    prov_publish(&p, &gen);
    for (int i = 0; i < 5; i++) pol_io_saver_request(s, 0);
    sleep_ms(15);
    check("non-forced requests do not save immediately", 1, p.encode_calls == 1);
    firc_policy_io_result_t r = pol_io_saver_wait_gen(s, 2, &st);
    check("coalesced save after interval OK", FIRC_POLICY_IO_OK, r);
    check("coalesced requests encoded once", 2, p.encode_calls);
    check("coal file g2", 1, file_is_token(g_path, "g2"));

    prov_publish(&p, &gen);
    for (int i = 0; i < 8; i++) pol_io_saver_request(s, 0);
    r = pol_io_saver_wait_gen(s, 3, &st);
    check("second coalesced save OK", FIRC_POLICY_IO_OK, r);
    check("still one encode per batch", 3, p.encode_calls);

    prov_publish(&p, &gen);
    pol_io_saver_request(s, 1);
    r = pol_io_saver_wait_gen(s, 4, &st);
    check("forced save immediate OK", FIRC_POLICY_IO_OK, r);
    check("forced encode count", 4, p.encode_calls);
    check("coal file g4", 1, file_is_token(g_path, "g4"));
    check("coal stop", FIRC_POLICY_IO_OK, pol_io_saver_stop(s, 0, why, sizeof why));
    pol_io_saver_destroy(s);
    prov_destroy(&p);
    clear_dir(g_dir);
}

static void saver_clear_barrier(void) {
    new_dir(g_dir, sizeof g_dir, g_path, sizeof g_path);
    struct fprovider p;
    prov_init(&p, POLICY_SNAPSHOT_CAP, 4096);
    uint64_t gen = 0;
    prov_publish(&p, &gen);
    struct sfs fs;
    sfs_init(&fs, g_path);
    pol_io_saver_config_t cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.path = g_path;
    cfg.snaps = prov_ops(&p);
    pol_io_saver_fs_t fso = sfs_ops(&fs);
    cfg.fs = &fso;
    cfg.save_interval_ms = 100000;
    char why[160] = { 0 };
    pol_io_saver_t *s = pol_io_saver_create(&cfg, why, sizeof why);
    check("clear create/start", 1, s != NULL && pol_io_saver_start(s, why, sizeof why) == 0);
    pol_io_saver_status_t st;
    check("clear initial OK", FIRC_POLICY_IO_OK, pol_io_saver_wait_initial(s, &st));

    /* Start saving gen2, block it in encode, raise clear barrier to gen3;
     * gen2 must be abandoned before rename and gen3 saved. */
    prov_block_next(&p);
    prov_publish(&p, &gen); /* gen2 */
    pol_io_saver_request(s, 1);
    prov_block_wait(&p);
    prov_publish(&p, &gen); /* gen3 */
    check("published gen3", 3, (long)gen);
    pol_io_saver_clear_barrier(s, 3);
    prov_block_release(&p);
    firc_policy_io_result_t r = pol_io_saver_wait_gen(s, 3, &st);
    check("clear barrier wait gen3 OK", FIRC_POLICY_IO_OK, r);
    check("clear barrier durable gen3", 3, (long)st.durable_gen);
    check("clear barrier final file g3", 1, file_is_token(g_path, "g3"));
    check("stale gen2 never renamed", 2, fs.renames); /* gen1 initial + gen3 */
    check("stale gen2 temp unlinked", 1, fs.unlinks >= 1);
    int tmps = -1;
    check("clear barrier no temp", 1, count_files(g_dir, &tmps) == 1 && tmps == 0);
    check("clear barrier no fd leak", 0, fs.open_fds);

    /* Clear barrier with post-rename dir fsync failure: not durable, retry completes. */
    fs.fail_fsync_dir = 1;
    fs.err_fsync_dir = EIO;
    fs.unlinks = 0;
    prov_publish(&p, &gen); /* gen4 */
    pol_io_saver_clear_barrier(s, 4);
    r = pol_io_saver_wait_gen(s, 4, &st);
    check("clear barrier dir fsync fail -> DURABILITY_UNKNOWN", FIRC_POLICY_IO_DURABILITY_UNKNOWN, r);
    check("clear barrier fail new file g4 visible", 1, file_is_token(g_path, "g4"));
    check("clear barrier fail durable_gen still 3", 3, (long)st.durable_gen);
    check("clear barrier fail no unlink", 0, fs.unlinks);
    fs.fail_fsync_dir = 0;
    pol_io_saver_clear_barrier(s, 4); /* forces retry of current gen4 */
    r = pol_io_saver_wait_gen(s, 4, &st);
    check("clear barrier retry OK", FIRC_POLICY_IO_OK, r);
    check("clear barrier retry durable_gen 4", 4, (long)st.durable_gen);

    /* Clear barrier pre-rename failure: old g4 intact, retry succeeds. */
    fs.fail_write = 1;
    fs.err_write = ENOSPC;
    fs.unlinks = 0;
    prov_publish(&p, &gen); /* gen5 */
    pol_io_saver_clear_barrier(s, 5);
    r = pol_io_saver_wait_gen(s, 5, &st);
    check("clear barrier pre-rename fail -> FAILED", FIRC_POLICY_IO_FAILED, r);
    check("clear barrier pre-rename old file g4 intact", 1, file_is_token(g_path, "g4"));
    check("clear barrier pre-rename temp unlinked", 1, fs.unlinks == 1);
    fs.fail_write = 0;
    pol_io_saver_clear_barrier(s, 5);
    r = pol_io_saver_wait_gen(s, 5, &st);
    check("clear barrier pre-rename retry OK", FIRC_POLICY_IO_OK, r);
    check("clear barrier retry file g5", 1, file_is_token(g_path, "g5"));

    /* Barrier for an already durable generation must not schedule a redundant
     * post-barrier rename that could race with .policy readers. */
    int enc_before = p.encode_calls;
    pol_io_saver_clear_barrier(s, 5);
    r = pol_io_saver_wait_gen(s, 5, &st);
    check("clear barrier already durable OK", FIRC_POLICY_IO_OK, r);
    sleep_ms(20);
    check("clear barrier already durable no extra encode", enc_before, p.encode_calls);

    /* A request already in flight when the barrier is raised satisfies the
     * barrier with exactly one encode (no second post-barrier save). */
    prov_publish(&p, &gen); /* gen6 */
    prov_block_next(&p);
    enc_before = p.encode_calls;
    pol_io_saver_request(s, 1);
    prov_block_wait(&p);
    pol_io_saver_clear_barrier(s, 6);
    prov_block_release(&p);
    r = pol_io_saver_wait_gen(s, 6, &st);
    check("clear barrier in-flight OK", FIRC_POLICY_IO_OK, r);
    check("clear barrier in-flight durable gen6", 6, (long)st.durable_gen);
    sleep_ms(20);
    check("clear barrier in-flight exactly one encode", enc_before + 1, p.encode_calls);
    check("clear barrier in-flight file g6", 1, file_is_token(g_path, "g6"));
    check("clear stop", FIRC_POLICY_IO_OK, pol_io_saver_stop(s, 0, why, sizeof why));
    pol_io_saver_destroy(s);
    sfs_destroy(&fs);
    prov_destroy(&p);
    clear_dir(g_dir);
}

static void saver_cancel_retained_cap(void) {
    new_dir(g_dir, sizeof g_dir, g_path, sizeof g_path);
    const char old[] = "OLD-MARKER";
    int fd = open(g_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd >= 0) {
        ssize_t w = write(fd, old, sizeof old);
        (void)w;
        close(fd);
    }
    struct fprovider p;
    prov_init(&p, POLICY_SNAPSHOT_CAP, 600u * 1024u);
    uint64_t gen = 0;
    prov_publish(&p, &gen); /* gen1: 600K live */
    prov_block_next(&p);
    pol_io_saver_config_t cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.path = g_path;
    cfg.snaps = prov_ops(&p);
    cfg.save_interval_ms = 100000;
    char why[160] = { 0 };
    pol_io_saver_t *s = pol_io_saver_create(&cfg, why, sizeof why);
    check("cap create/start", 1, s != NULL && pol_io_saver_start(s, why, sizeof why) == 0);
    prov_block_wait(&p); /* saver holds gen1 ref, encode blocked */
    check("cap saver holds retained gen1 (2 refs)", 2, (int)p.cur->refs);
    /* Publishing gen2 would need 1.2 MiB > 1 MiB cap while gen1 is retained. */
    uint64_t g2 = 0;
    check("publish gen2 rejected at snapshot cap", 0, prov_publish(&p, &g2));
    check("cap never exceeded", 1, p.live_bytes <= POLICY_SNAPSHOT_CAP && p.max_live_bytes <= POLICY_SNAPSHOT_CAP);
    /* Cap pressure: cancel in-flight save -> temp unlinked, old file intact. */
    pol_io_saver_cancel(s);
    prov_block_release(&p);
    pol_io_saver_status_t st;
    firc_policy_io_result_t r = pol_io_saver_wait_initial(s, &st);
    check("canceled initial save reports FAILED", FIRC_POLICY_IO_FAILED, r);
    check("canceled save old marker intact", (int)sizeof old, read_file_small(g_path, (uint8_t[64]){ 0 }, 64));
    uint8_t buf[64];
    check("canceled marker bytes", (int)sizeof old, read_file_small(g_path, buf, sizeof buf));
    check_mem("canceled old marker unchanged", old, buf, sizeof old);
    int tmps = -1;
    check("canceled save temp removed", 1, count_files(g_dir, &tmps) == 1 && tmps == 0);
    prov_wait_refs(&p, 1); /* saver released gen1 */
    check("retained snapshot released after cancel", 1, p.cur->refs == 1);
    check("publish gen2 now fits cap", 1, prov_publish(&p, &g2) && g2 == 2);
    check("cap still respected", 1, p.live_bytes <= POLICY_SNAPSHOT_CAP && p.max_live_bytes <= POLICY_SNAPSHOT_CAP);
    pol_io_saver_request(s, 1);
    r = pol_io_saver_wait_gen(s, 2, &st);
    check("retry after cap cancel OK", FIRC_POLICY_IO_OK, r);
    check("cap retry saved g2", 1, file_is_token(g_path, "g2"));
    check("cap max live <= POLICY_SNAPSHOT_CAP", 1, p.max_live_bytes <= POLICY_SNAPSHOT_CAP);
    check("cap stop", FIRC_POLICY_IO_OK, pol_io_saver_stop(s, 0, why, sizeof why));
    pol_io_saver_destroy(s);
    prov_destroy(&p);
    clear_dir(g_dir);
}

struct stopper_arg {
    pol_io_saver_t *s;
    int final_save;
    int done;
    firc_policy_io_result_t res;
    char why[160];
    pthread_mutex_t mu;
    pthread_cond_t cv;
};

static void *stopper_thread(void *ud) {
    struct stopper_arg *a = ud;
    char why[160] = { 0 };
    firc_policy_io_result_t r = pol_io_saver_stop(a->s, a->final_save, why, sizeof why);
    pthread_mutex_lock(&a->mu);
    a->res = r;
    snprintf(a->why, sizeof a->why, "%s", why);
    a->done = 1;
    pthread_cond_broadcast(&a->cv);
    pthread_mutex_unlock(&a->mu);
    return NULL;
}

static void saver_nonblocking_and_concurrent_shutdown(void) {
    new_dir(g_dir, sizeof g_dir, g_path, sizeof g_path);
    struct fprovider p;
    prov_init(&p, POLICY_SNAPSHOT_CAP, 4096);
    uint64_t gen = 0;
    prov_publish(&p, &gen);
    struct sfs fs;
    sfs_init(&fs, g_path);
    pol_io_saver_config_t cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.path = g_path;
    cfg.snaps = prov_ops(&p);
    pol_io_saver_fs_t fso = sfs_ops(&fs);
    cfg.fs = &fso;
    cfg.save_interval_ms = 100000;
    char why[160] = { 0 };
    pol_io_saver_t *s = pol_io_saver_create(&cfg, why, sizeof why);
    check("nb create/start", 1, s != NULL && pol_io_saver_start(s, why, sizeof why) == 0);
    pol_io_saver_status_t st;
    check("nb initial OK", FIRC_POLICY_IO_OK, pol_io_saver_wait_initial(s, &st));

    fs.block_write = 1;
    prov_publish(&p, &gen); /* gen2 */
    pol_io_saver_request(s, 1);
    sfs_wait_write_blocked(&fs);
    /* Event loop keeps running: request is O(1) and nonblocking. */
    for (int i = 0; i < 10000; i++) pol_io_saver_request(s, 0);
    check("nonblocking requests returned while saver blocked in write", 1, fs.write_blocked == 1);
    prov_publish(&p, &gen); /* gen3 while gen2 write blocked */
    check("published gen3 during blocked write", 3, (long)gen);

    /* Shutdown from another thread: stop with final flush waits for join, then
     * saves the latest snapshot; unblocking the write lets it complete. */
    struct stopper_arg sa;
    memset(&sa, 0, sizeof sa);
    sa.s = s;
    sa.final_save = 1;
    pthread_mutex_init(&sa.mu, NULL);
    pthread_cond_init(&sa.cv, NULL);
    pthread_t th;
    check("spawn stopper", 0, pthread_create(&th, NULL, stopper_thread, &sa));
    sleep_ms(30);
    pthread_mutex_lock(&sa.mu);
    check("stopper waits while saver blocked", 0, sa.done);
    pthread_mutex_unlock(&sa.mu);
    sfs_release_write(&fs);
    pthread_join(th, NULL);
    check("stop(final) completed after unblock", 1, sa.done && sa.res == FIRC_POLICY_IO_OK);
    check_str("stop(final) why empty", "", sa.why);
    check("final save wrote latest gen3", 1, file_is_token(g_path, "g3"));
    int tmps = -1;
    check("nb no temp after shutdown", 1, count_files(g_dir, &tmps) == 1 && tmps == 0);
    check("nb no fd leak after shutdown", 0, fs.open_fds);
    check("nb saver never opened target", 0, fs.target_opened);
    pol_io_saver_destroy(s);
    pthread_cond_destroy(&sa.cv);
    pthread_mutex_destroy(&sa.mu);

    /* stop(final=0) during a blocked runtime save: lets it finish, no temp leak. */
    struct fprovider p2;
    prov_init(&p2, POLICY_SNAPSHOT_CAP, 4096);
    prov_publish(&p2, &gen);
    struct sfs fs2;
    sfs_init(&fs2, g_path);
    cfg.snaps = prov_ops(&p2);
    pol_io_saver_fs_t fso2 = sfs_ops(&fs2);
    cfg.fs = &fso2;
    s = pol_io_saver_create(&cfg, why, sizeof why);
    check("nb2 create/start", 1, s != NULL && pol_io_saver_start(s, why, sizeof why) == 0);
    check("nb2 initial OK", FIRC_POLICY_IO_OK, pol_io_saver_wait_initial(s, &st));
    fs2.block_write = 1;
    prov_publish(&p2, &gen);
    pol_io_saver_request(s, 1);
    sfs_wait_write_blocked(&fs2);
    memset(&sa, 0, sizeof sa);
    sa.s = s;
    sa.final_save = 0;
    pthread_mutex_init(&sa.mu, NULL);
    pthread_cond_init(&sa.cv, NULL);
    check("spawn stopper2", 0, pthread_create(&th, NULL, stopper_thread, &sa));
    sleep_ms(20);
    sfs_release_write(&fs2);
    pthread_join(th, NULL);
    check("stop(no final) OK after blocked save", 1, sa.done && sa.res == FIRC_POLICY_IO_OK);
    check("nb2 no temp", 1, count_files(g_dir, &tmps) == 1 && tmps == 0);
    check("nb2 no fd leak", 0, fs2.open_fds);
    pol_io_saver_destroy(s);
    pthread_cond_destroy(&sa.cv);
    pthread_mutex_destroy(&sa.mu);
    sfs_destroy(&fs2);
    prov_destroy(&p2);
    sfs_destroy(&fs);
    prov_destroy(&p);
    clear_dir(g_dir);
}

int main(void) {
    saver_basic_startup_stack_stop();
    saver_initial_failure_cases();
    saver_pre_rename_fault_matrix();
    saver_durability_unknown_retry();
    saver_coalescing_interval_and_force();
    saver_clear_barrier();
    saver_cancel_retained_cap();
    saver_nonblocking_and_concurrent_shutdown();
    return unit_done("dsypolicyiofaultmatch");
}
