#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../src/desync/dsyuser.h"

int main(void) {
    struct dsy_profile g;
    struct dsy_user u;
    char *line = NULL;
    size_t cap = 0;
    ssize_t len;
    for (int k = 1; k <= DSY_GOLDEN_N; k++)
        if (!dsy_golden(k, &g)) printf("G\t%d\t%016llx\n", k, (unsigned long long)dsy_profile_ident(&g));
    while ((len = getline(&line, &cap, stdin)) > 0) {
        char *tab = strchr(line, '\t');
        int r;
        if (!tab) continue;
        *tab = 0;
        if (line[len - 1] == '\n') line[len - 1] = 0;
        r = dsy_user_parse(tab + 1, &u);
        if (r) printf("S\t%s\tREJECT\t%d\t\t\n", line, r);
        else {
            printf("S\t%s\tOK\t%d\t%016llx\t", line, u.prof.nstages, (unsigned long long)u.ident);
            for (int i = 0; i < DSY_NOTES_MAX && u.notes[i].code; i++)
                printf("%s%s %s", i ? "; " : "", u.notes[i].code, u.notes[i].arg);
            putchar('\n');
        }
    }
    free(line);
    return 0;
}
