#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "dsyuser.h"

static int terminated(const char *s, size_t n) { return memchr(s, 0, n) != NULL; }

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char *text = malloc(size + 1);
    struct dsy_user u;
    char why[160];
    if (!text) { return 0; }
    memcpy(text, data, size);
    text[size] = '\0';
    memset(&u, 0xA5, sizeof u);
    int rc = dsy_user_parse(text, &u);
    free(text);
    if (rc != 0 && rc != -1 && rc != -2) { abort(); }
    if (!terminated(u.note, sizeof u.note) || !terminated(u.why, sizeof u.why)) { abort(); }
    if (!terminated(u.need, sizeof u.need) || (u.need[0] && rc != -1)) { abort(); }
    if (rc < 0 && (!u.why[0] || u.prof.nstages)) { abort(); }
    if (rc == 0) {
        if (u.why[0] || u.prof.nstages < 1 || u.prof.nstages > DSY_STAGES) { abort(); }
        if (u.ident != dsy_profile_ident(&u.prof)) { abort(); }
        if (dsy_profile_sane(&u.prof, why, sizeof why) != 0) { abort(); }
    }
    return 0;
}
