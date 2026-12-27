#include <stdio.h>

FILE *temporary_file(void) {
    return tmpfile();
}
