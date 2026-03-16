/**
 * @file securec_shim.c
 * @brief Small secure-function shim used by security-sensitive runtime paths.
 */

#include "securec_shim.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

errno_t memcpy_s(void *dest, size_t dest_max, const void *src, size_t count) {
    if (!dest || !src) return -1;
    if (count > dest_max) return -1;
    if (count == 0) return EOK;
    memcpy(dest, src, count);
    return EOK;
}

errno_t memset_s(void *dest, size_t dest_max, int c, size_t count) {
    volatile unsigned char *ptr = dest;

    if (!dest) return -1;
    if (count > dest_max) return -1;
    while (count-- > 0) {
        *ptr++ = (unsigned char)c;
    }
    return EOK;
}

errno_t strcpy_s(char *dest, size_t dest_max, const char *src) {
    size_t len;

    if (!dest || !src) return -1;
    len = strlen(src);
    if (len + 1 > dest_max) return -1;
    memcpy(dest, src, len + 1);
    return EOK;
}

int snprintf_s(char *dest, size_t dest_max, size_t count, const char *format, ...) {
    int written;
    size_t limit = count;
    va_list args;

    if (!dest || !format || dest_max == 0) return -1;
    if (limit >= dest_max) limit = dest_max - 1;

    va_start(args, format);
    written = vsnprintf(dest, dest_max, format, args);
    va_end(args);
    if (written < 0) return -1;
    if ((size_t)written > limit || (size_t)written >= dest_max) {
        dest[0] = '\0';
        return -1;
    }
    return written;
}
