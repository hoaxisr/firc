#include "dsyblob.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../lib/osrand.h"

const char dsy_alnum[] = "abcdefghijklmnopqrstuvwxyz0123456789";
const char *const dsy_tlds[6] = {"com", "org", "net", "edu", "gov", "biz"};

static size_t rd16(const uint8_t *p) { return ((size_t)p[0] << 8) | p[1]; }

static void wr16(uint8_t *p, size_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static size_t rd24(const uint8_t *p) { return ((size_t)p[0] << 16) | rd16(p + 1); }

static void wr24(uint8_t *p, size_t v) {
    p[0] = (uint8_t)(v >> 16);
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)v;
}

static size_t extensions_at(const uint8_t *b, size_t n) {
    size_t at = 43;
    int client;
    if (n < at + 1) return 0;
    client = b[5] == 1;
    at += 1 + b[at];
    if (n < at + 2) return 0;
    at += 2 + (client ? rd16(b + at) : 0);
    if (n < at + 1) return 0;
    at += 1 + (client ? b[at] : 0);
    return n < at + 2 ? 0 : at;
}

static size_t extension(const uint8_t *b, size_t n, unsigned type, int partial, size_t *len) {
    size_t rec = 5 + rd16(b + 3), at, left;
    if (rec < n) n = rec;
    if (!partial && (n < 9 || 9 + rd24(b + 6) > n)) return 0;
    at = extensions_at(b, n);
    if (!at) return 0;
    left = rd16(b + at);
    at += 2;
    if (n - at < left) {
        if (!partial) return 0;
        left = n - at;
    }
    while (left >= 4) {
        *len = rd16(b + at + 2);
        at += 4;
        left -= 4;
        if (left < *len) return 0;
        if (rd16(b + at - 4) == type) return at;
        at += *len;
        left -= *len;
    }
    return 0;
}

static int client_hello(const uint8_t *b, size_t n) {
    return n >= 11 && b[0] == 0x16 && b[1] == 3 && b[2] <= 3 && b[5] == 1 && b[9] == 3 && b[10] <= 3;
}

void dsy_blob_markers(const uint8_t *b, size_t n, struct dsy_hello *h) {
    size_t ext, len, name;
    memset(h, 0, sizeof *h);
    h->b = b;
    h->n = h->end = n;
    h->extlen = extensions_at(b, n);
    if (n < 11 || b[0] != 0x16 || b[1] != 3 || b[2] > 3 || b[5] < 1 || b[5] > 2 || b[9] != 3 || b[10] > 3) return;
    ext = extension(b, n, 0, 1, &len);
    if (!ext || len < 5 || b[ext + 2]) return;
    name = rd16(b + ext + 3);
    if (!name || rd16(b + ext) < name + 3 || rd16(b + ext) + 2 > len) return;
    h->sniext = ext;
    dsy_hello_host(h, b, NULL, ext + 5, name);
}

static void grow(uint8_t *b, size_t exts, size_t by) {
    wr16(b + 3, rd16(b + 3) + by);
    wr24(b + 6, rd24(b + 6) + by);
    wr16(b + exts, rd16(b + exts) + by);
}

static int random_name(uint8_t *name, size_t n) {
    unsigned char tld;
    if (os_rand_seed(name, (unsigned int)n)) return -1;
    tld = name[n - 1];
    for (size_t i = 0; i < n; i++) name[i] = (uint8_t)dsy_alnum[name[i] % (i ? 36 : 26)];
    if (n >= 7) {
        name[n - 4] = '.';
        memcpy(name + n - 3, dsy_tlds[tld % 6], 3);
    }
    return 0;
}

static int tls_mod(const struct dsy_hello *real, const char *sni, uint8_t mods, uint8_t *b, size_t cap, size_t *n) {
    size_t sni_len = strlen(sni), exts = 0, ext = 0, ext_len = 0, name = 0, name_len = 0, pad = 0, pad_len = 0;
    if (!client_hello(b, *n) || 5 + rd16(b + 3) > *n || 9 + rd24(b + 6) > *n || *n < 44 || *n < 44u + b[43]) return 0;
    if ((sni_len || mods & (DSY_RNDSNI | DSY_PADENCAP)) && !(exts = extensions_at(b, *n))) return 0;
    if (sni_len || mods & DSY_RNDSNI) {
        ext = extension(b, *n, 0, 0, &ext_len);
        if (!ext || ext_len < 5 || b[ext + 2]) return 0;
        name = ext + 5;
        name_len = rd16(b + ext + 3);
        if (rd16(b + ext) < name_len + 3 || rd16(b + ext) > ext_len - 2 || !(sni_len || name_len)) return 0;
    }
    if (mods & DSY_PADENCAP) {
        pad = extension(b, *n, 21, 0, &pad_len);
        if (pad && pad + pad_len != *n) return 0;
    }
    if (*n + (sni_len > name_len ? sni_len - name_len : 0) + (mods & DSY_PADENCAP && !pad ? 4 : 0) > cap) return DSY_BLOB_ROOM;
    if (sni_len) {
        size_t by = sni_len - name_len;
        memmove(b + name + sni_len, b + name + name_len, *n - name - name_len);
        memcpy(b + name, sni, sni_len);
        grow(b, exts, by);
        wr16(b + ext - 2, ext_len + by);
        wr16(b + ext, rd16(b + ext) + by);
        wr16(b + ext + 3, sni_len);
        *n += by;
        name_len = sni_len;
        if (pad > ext) pad += by;
    }
    if (mods & DSY_RNDSNI && random_name(b + name, name_len)) return DSY_BLOB_SYSTEM;
    if (mods & DSY_RND && (os_rand_seed(b + 11, 32) || (b[43] && os_rand_seed(b + 44, b[43])))) return DSY_BLOB_SYSTEM;
    if (real && mods & DSY_DUPSID && client_hello(real->b, real->end) && real->end >= 44u + b[43] && real->b[43] == b[43])
        memcpy(b + 44, real->b + 44, b[43]);
    if (mods & DSY_PADENCAP) {
        if (!pad) {
            memcpy(b + *n, "\0\25\0", 4);
            *n += 4;
            pad = *n;
            grow(b, exts, 4);
        }
        grow(b, exts, real->end);
        wr16(b + pad - 2, rd16(b + pad - 2) + real->end);
    }
    return 0;
}

static struct {
    char *dir;
    int listed, err;
    uint32_t asked;
    size_t n;
    struct {
        char name[DSY_FILE_NAME_MAX + 1];
        int asked, err;
        const char *why;
        uint8_t *b;
        struct dsy_named_blob blob;
    } v[DSY_FILES_MAX];
} files;

_Static_assert(DSY_FILES_MAX <= 32, "a bit for each file");

void dsy_files_from(const char *dir) {
    for (size_t i = 0; i < files.n; i++) free(files.v[i].b);
    free(files.dir);
    memset(&files, 0, sizeof files);
    if (dir && !(files.dir = strdup(dir))) files.err = ENOMEM;
}

int dsy_file_name_ok(const char *name) {
    size_t n = strspn(name, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-");
    return n && n <= DSY_FILE_NAME_MAX && !name[n] && *name != '.' && strncmp(name, "0x", 2) && strcmp(name, "reasm_data");
}

static const struct dsy_named_blob *shipped(const char *name) {
    size_t n = strlen(name);
    if (n > 4 && !strcmp(name + n - 4, ".bin")) n -= 4;
    for (size_t i = 0; i < DSY_BLOBS_N; i++)
        if (!strncmp(dsy_blobs[i].name, name, n) && !dsy_blobs[i].name[n]) return &dsy_blobs[i];
    return NULL;
}

int dsy_file_shipped(const char *name) { return shipped(name) != NULL; }

static void list_files(void) {
    DIR *d = files.dir ? opendir(files.dir) : NULL;
    struct dirent *e;
    files.listed = 1;
    if (files.dir && !d && errno != ENOENT) files.err = errno;
    while (d && (errno = 0, e = readdir(d))) {
        size_t at = files.n;
        if (!dsy_file_name_ok(e->d_name) || dsy_file_shipped(e->d_name)) continue;
        while (at && strcmp(e->d_name, files.v[at - 1].name) < 0) at--;
        if (at == DSY_FILES_MAX) continue;
        if (files.n < DSY_FILES_MAX) files.n++;
        memmove(&files.v[at + 1], &files.v[at], (files.n - 1 - at) * sizeof *files.v);
        memcpy(files.v[at].name, e->d_name, strlen(e->d_name) + 1);
    }
    if (d && errno) files.err = errno;
    if (d) closedir(d);
}

static int read_file(const char *name, uint8_t *b, size_t *n, const char **why) {
    int dir = open(files.dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    int fd = dir < 0 ? -1 : openat(dir, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    int err = fd < 0 ? errno : 0;
    struct stat st;
    ssize_t got = 0;
    *n = 0;
    if (dir >= 0 && (err == ELOOP || err == ENXIO)) {
        err = 0;
        *why = "is not a regular file";
    } else if (fd >= 0 && fstat(fd, &st)) {
        err = errno;
    } else if (fd >= 0 && !S_ISREG(st.st_mode)) {
        *why = "is not a regular file";
    } else if (fd >= 0) {
        while (*n <= DSY_FILE_MAX && (got = read(fd, b + *n, DSY_FILE_MAX + 1 - *n)) > 0) *n += (size_t)got;
        if (got < 0) err = errno;
        else if (!*n) *why = "is empty";
        else if (*n > DSY_FILE_MAX) *why = "is over 8192 bytes";
    }
    if (fd >= 0) close(fd);
    if (dir >= 0) close(dir);
    return err == ENOENT ? 0 : err;
}

static size_t file_at(const char *name) {
    size_t i = 0;
    if (!files.listed) list_files();
    while (i < files.n && strcmp(files.v[i].name, name)) i++;
    return i;
}

static const struct dsy_named_blob *own_file(const char *name) {
    size_t i = file_at(name), n;
    uint8_t *b;
    if (i == files.n) return NULL;
    __atomic_fetch_or(&files.asked, (uint32_t)1 << i, __ATOMIC_RELAXED);
    if (!files.v[i].asked) {
        b = malloc(DSY_FILE_MAX + 1);
        files.v[i].asked = b != NULL;
        files.v[i].err = b ? read_file(name, b, &n, &files.v[i].why) : ENOMEM;
        if (b && n && !files.v[i].err && !files.v[i].why) {
            files.v[i].b = b;
            files.v[i].blob = (struct dsy_named_blob){files.v[i].name, b, n};
        } else free(b);
    }
    return files.v[i].b ? &files.v[i].blob : NULL;
}

size_t dsy_files_list(const char *names[DSY_FILES_MAX], int *err) {
    if (!files.listed) list_files();
    for (size_t i = 0; i < files.n; i++) names[i] = files.v[i].name;
    *err = files.err;
    return files.n;
}

int dsy_files_failed(void) {
    int err = files.err;
    for (size_t i = 0; !err && i < files.n; i++) err = files.v[i].err;
    return err != 0;
}

uint32_t dsy_files_asked(void) {
    return __atomic_exchange_n(&files.asked, 0, __ATOMIC_RELAXED);
}

int dsy_file_error(const char *name, const char **why) {
    size_t i = file_at(name);
    *why = i < files.n ? files.v[i].why : NULL;
    if (i < files.n) return files.v[i].err;
    return dsy_file_name_ok(name) ? files.err : 0;
}

const struct dsy_named_blob *dsy_blob_find(const char *name) {
    const struct dsy_named_blob *b = shipped(name);
    return b ? b : own_file(name);
}

static int hex(int c) { return c <= '9' ? c - '0' : c - 'a' + 10; }

int dsy_blob(const struct dsy_hello *real, const char *blob, const char *sni, uint8_t mods, uint8_t *out, size_t cap,
             size_t *n) {
    if (strcmp(blob, "reasm_data") == 0) {
        if (!real) return DSY_BLOB_SYSTEM;
        if (real->end > cap) return DSY_BLOB_ROOM;
        memcpy(out, real->b, real->end);
        *n = real->end;
    } else if (strncmp(blob, "0x", 2) == 0) {
        *n = strlen(blob) / 2 - 1;
        if (*n > cap) return DSY_BLOB_ROOM;
        for (size_t i = 0; i < *n; i++) out[i] = (uint8_t)(hex(blob[2 + 2 * i]) << 4 | hex(blob[3 + 2 * i]));
    } else {
        const struct dsy_named_blob *b = dsy_blob_find(blob);
        if (!b) return DSY_BLOB_SYSTEM;
        if (b->n > cap) return DSY_BLOB_ROOM;
        memcpy(out, b->b, b->n);
        *n = b->n;
    }
    if (!real) mods &= (uint8_t)~(DSY_DUPSID | DSY_PADENCAP);
    return sni[0] || mods ? tls_mod(real, sni, mods, out, cap, n) : 0;
}
