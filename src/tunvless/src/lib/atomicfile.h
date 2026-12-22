#ifndef TUNVLESS_ATOMICFILE_H
#define TUNVLESS_ATOMICFILE_H
#include <stddef.h>
#include <stdint.h>

uint32_t atomicfile_crc32(const uint8_t *p, size_t n);
int atomicfile_write(const char *path, const uint8_t *p, size_t n);
int atomicfile_read(const char *path, size_t max, uint8_t **out, size_t *n);

#endif
