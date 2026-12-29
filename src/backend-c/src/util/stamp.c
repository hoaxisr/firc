#include "firc/stamp.h"

#include <ctype.h>
#include <stdbool.h>

static bool before_a_unit(const char *s)
{
    static const char *const units[] = {"ms", "milliseconds", "s", "seconds", "byte", "bytes", "out"};
    s += *s == ' ';
    size_t n = 0;
    while (isalpha((unsigned char)s[n])) {
        n++;
    }
    for (size_t i = 0; i < sizeof units / sizeof units[0]; i++) {
        if (strlen(units[i]) == n && memcmp(units[i], s, n) == 0) {
            return true;
        }
    }
    return false;
}

uint64_t firc_stamp_text(uint64_t h, const char *s)
{
    while (*s != '\0') {
        size_t digits = strspn(s, "0123456789");
        size_t n = digits != 0 ? digits : 1;
        if (digits == 0 || !before_a_unit(s + digits)) {
            h = firc_stamp_bytes(h, s, n);
        }
        s += n;
    }
    return firc_stamp_bytes(h, s, 1);
}
