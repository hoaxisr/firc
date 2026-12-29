#define _GNU_SOURCE /* NOLINT(bugprone-reserved-identifier) */

#include "firc/pages.h"

#include <stdint.h>
#include <stdlib.h>
#include <sys/mman.h>

#if defined(__SANITIZE_ADDRESS__)

void *firc_pages_new(size_t n, size_t size) { return calloc(n, size); }

void firc_pages_free(void *p) { free(p); }

#else

enum { HEAD = 16 };

void *firc_pages_new(size_t n, size_t size)
{
    if (n == 0 || size == 0 || n > (SIZE_MAX - HEAD) / size) { return NULL; }
    size_t len = n * size + HEAD;
    void *at = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (at == MAP_FAILED) { return NULL; }
    *(size_t *)at = len;
    return (unsigned char *)at + HEAD;
}

void firc_pages_free(void *p)
{
    if (p == NULL) { return; }
    void *at = (unsigned char *)p - HEAD;
    (void)munmap(at, *(size_t *)at);
}

#endif
