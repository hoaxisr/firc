#ifndef FIRC_PAGES_H
#define FIRC_PAGES_H

#include <stddef.h>

void *firc_pages_new(size_t n, size_t size);
void firc_pages_free(void *p);

#endif
