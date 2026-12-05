#include <stdio.h>
#include <string.h>
#include "unit.h"
#include "firc/regdomain.h"

static void want(const char *host, const char *expect) {
    char out[64];
    memset(out, 'x', sizeof out);
    int ok = firc_regdomain(host, out, sizeof out);
    char what[96];
    snprintf(what, sizeof what, "regdomain %s", host);
    check(what, 1, ok);
    if (ok) { check_str(what, expect, out); }
}

static void refuse(const char *host) {
    char out[64];
    char what[96];
    snprintf(what, sizeof what, "regdomain refuses %s", host);
    check(what, 0, firc_regdomain(host, out, sizeof out));
}

int main(void) {
    want("www.youtube.com", "youtube.com");
    want("rutracker.org", "rutracker.org");
    want("a.b.co.uk", "b.co.uk");
    want("x.github.io", "x.github.io");
    want("a.x.github.io", "x.github.io");
    want("www.foo.msk.ru", "foo.msk.ru");
    want("a.b.core.windows.net", "b.core.windows.net");
    want("www.youtube.com.", "youtube.com");
    refuse("localhost");
    refuse("1.2.3.4");
    refuse("co.uk");
    refuse("::1");
    refuse("");
    char small[8];
    check("regdomain cap too small", 0, firc_regdomain("www.youtube.com", small, sizeof small));
    char exact[12];
    check("regdomain cap exact", 1, firc_regdomain("www.youtube.com", exact, sizeof exact));
    check_str("regdomain cap exact value", "youtube.com", exact);
    return unit_done("regdommatch");
}
