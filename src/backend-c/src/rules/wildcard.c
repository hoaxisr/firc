#include "firc/match.h"

#include <stddef.h>

bool firc_wildcard_match(const char *pattern, const char *s)
{
    const char *star = NULL;
    const char *retry = NULL;

    while (*s != '\0') {
        if (*pattern == '*') {
            star = pattern++;
            retry = s;
        } else if (*pattern == '?' || *pattern == *s) {
            pattern++;
            s++;
        } else if (star != NULL) {
            pattern = star + 1;
            s = ++retry;
        } else {
            return false;
        }
    }
    while (*pattern == '*') {
        pattern++;
    }
    return *pattern == '\0';
}
