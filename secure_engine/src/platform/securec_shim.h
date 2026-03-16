/**
 * @file securec_shim.h
 * @brief Small secure-function shim used by security-sensitive runtime paths.
 */

#ifndef TAGW_SECUREC_SHIM_H
#define TAGW_SECUREC_SHIM_H

#include <stddef.h>

typedef int errno_t;

#define EOK 0

errno_t memcpy_s(void *dest, size_t dest_max, const void *src, size_t count);
errno_t memset_s(void *dest, size_t dest_max, int c, size_t count);
errno_t strcpy_s(char *dest, size_t dest_max, const char *src);
int snprintf_s(char *dest, size_t dest_max, size_t count, const char *format, ...);

#endif /* TAGW_SECUREC_SHIM_H */
