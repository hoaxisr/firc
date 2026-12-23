#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "dsy-hello.h"
#include "dsyblob.h"
#include "dsydesc.h"
#include "dsyplan.h"
#include "dsyuser.h"

#define FAKE "--lua-desync=fake:blob=own:tcp_md5"

static char dir[] = "/tmp/fuzz_dsyfileXXXXXX", path[sizeof dir + 8];

static void gone(void) {
    unlink(path);
    rmdir(dir);
}

static void put(const uint8_t *data, size_t size) {
    if (!path[0]) {
        if (!mkdtemp(dir)) { abort(); }
        snprintf(path, sizeof path, "%s/own", dir);
        atexit(gone);
    }
    FILE *f = fopen(path, "wb");
    if (!f || fwrite(data, 1, size, f) != size || fclose(f)) { abort(); }
    dsy_files_from(dir);
}

static void blob(const struct dsy_hello *real, size_t size, unsigned mods, const char *sni, size_t cap) {
    uint8_t *out = malloc(cap);
    struct dsy_hello m;
    size_t n = 0;
    if (!out) { return; }
    int rc = dsy_blob(real, "own", sni, (uint8_t)mods, out, cap, &n);
    if (rc ? rc != DSY_BLOB_ROOM || cap == DSY_BLOB_MAX : n > cap || (!mods && !*sni && n != size)) { abort(); }
    if (!rc) {
        dsy_blob_markers(out, n, &m);
        if (m.has_host && (m.host >= m.host_end || m.host_end > n)) { abort(); }
    }
    free(out);
}

static void strategy(const struct dsy_hello *real, const char *text, int must) {
    static struct dsy_plan plan;
    struct dsy_part part[DSY_PARTS_MAX];
    struct dsy_user u;
    if (dsy_user_parse(text, &u)) {
        if (must || !u.why[0]) { abort(); }
        return;
    }
    if (u.ident != dsy_profile_ident(&u.prof)) { abort(); }
    int n = dsy_describe(&u.prof, part, DSY_PARTS_MAX);
    if (n < u.prof.nstages || n > DSY_PARTS_MAX) { abort(); }
    for (int i = 0; i < n; i++) {
        if (!part[i].kind[0] || !memchr(part[i].kind, 0, sizeof part[i].kind)) { abort(); }
        if (!memchr(part[i].arg, 0, sizeof part[i].arg)) { abort(); }
        for (const char *s = part[i].arg; *s; s++) {
            if (*s < 0x21 || *s > 0x7e) { abort(); }
        }
    }
    (void)dsy_plan_build(real, &u.prof, &plan);
}

static const struct {
    const char *text;
    int must;
} texts[] = {
    {FAKE " --lua-desync=multisplit:pos=1", 1},
    {FAKE ":tls_mod=rnd,dupsid,padencap --lua-desync=multisplit:pos=1", 1},
    {FAKE ":tls_mod=rndsni --lua-desync=multisplit:pos=1", 1},
    {FAKE ":tls_mod=sni=a.io --lua-desync=multisplit:pos=1", 1},
    {"--lua-desync=multisplit:blob=own:tcp_md5:pos=1,midsld,sniext,endhost:nodrop "
     "--lua-desync=multisplit:pos=2:seqovl=1:seqovl_pattern=own", 1},
    {"--lua-desync=multisplit:pos=1:seqovl=#own:seqovl_pattern=own", 0},
    {"--lua-init=p=tls_mod(own,'rnd,rndsni,dupsid,padencap') --lua-desync=fake:blob=p:badsum "
     "--lua-desync=fakedsplit:pos=midsld:pattern=own:tcp_md5", 0},
};

#define TEXTS (sizeof texts / sizeof *texts)

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const char *const names[] = {"", "a.io"};
    struct dsy_hello real;
    if (dsy_hello_parse(dsy_hello_rutracker, sizeof dsy_hello_rutracker, &real) != 1) { abort(); }
    put(data, size);
    int fits = size >= 1 && size <= DSY_FILE_MAX;
    const struct dsy_named_blob *b = dsy_blob_find("own");
    if (fits != (b != NULL) || (b && (b->n != size || memcmp(b->b, data, size)))) { abort(); }
    if (!fits) {
        struct dsy_user u;
        if (!dsy_user_parse(FAKE, &u) || strcmp(u.code, "file") || strcmp(u.arg, "own")) { abort(); }
        return 0;
    }
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < size; i++) { h = (h ^ data[i]) * 16777619u; }
    h ^= h >> 16;
    unsigned mods = h & 15;
    blob(&real, size, mods, names[h >> 4 & 1], DSY_BLOB_MAX);
    blob(&real, size, mods, names[h >> 4 & 1], size + mods);
    strategy(&real, texts[(h >> 5) % TEXTS].text, texts[(h >> 5) % TEXTS].must);
    return 0;
}
