#include <stdio.h>

char *temporary_name(void) {
    return tmpnam(NULL);
}
