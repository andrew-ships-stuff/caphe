#include <stdio.h>

void copy(char *dst, const char *src, unsigned long size) {
    snprintf(dst, size, "%s", src);
}