#include "firc/hostsval.h"

#include <arpa/inet.h>
#include <string.h>

#include "firc/match.h"

bool firc_hosts_value_parse(const char *text, firc_hosts_value_t *out, const char **why)
{
    const char *ignored = NULL;
    if (why == NULL) { why = &ignored; }
    *why = NULL;
    if (text == NULL || text[0] == '\0') {
        *why = "the answer is empty";
        return false;
    }
    if (strpbrk(text, " \t") != NULL) {
        *why = "an answer holds no spaces";
        return false;
    }
    memset(out, 0, sizeof(*out));
    if (inet_pton(AF_INET, text, out->addr) == 1) {
        out->kind = FIRC_HOSTS_V4;
        return true;
    }
    if (inet_pton(AF_INET6, text, out->addr) == 1) {
        out->kind = FIRC_HOSTS_V6;
        return true;
    }
    if (!firc_rule_name_pattern_is_usable(text, false, why)) { return false; }
    size_t n = strnlen(text, sizeof(out->name) - 1);
    memcpy(out->name, text, n);
    out->name[n] = '\0';
    firc_rule_fold_name(out->name);
    const char *dot = strrchr(out->name, '.');
    const char *last = dot != NULL ? dot + 1 : out->name;
    if (last[0] != '\0' && last[strspn(last, "0123456789")] == '\0') {
        *why = "a name answer cannot end in a number";
        return false;
    }
    out->kind = FIRC_HOSTS_CNAME;
    return true;
}

bool firc_hosts_addr_canon(const char *text, char out[FIRC_HOSTS_ANSWER_CAP], const char **why)
{
    const char *ignored = NULL;
    if (why == NULL) { why = &ignored; }
    firc_hosts_value_t v;
    if (!firc_hosts_value_parse(text, &v, why)) { return false; }
    if (v.kind == FIRC_HOSTS_CNAME) {
        *why = "a list rule's answer is an IPv4 or IPv6 address";
        return false;
    }
    return inet_ntop(v.kind == FIRC_HOSTS_V4 ? AF_INET : AF_INET6, v.addr, out, FIRC_HOSTS_ANSWER_CAP) != NULL;
}
