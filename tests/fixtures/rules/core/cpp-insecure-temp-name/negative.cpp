#include <cstdio>

std::FILE *temporary_file() {
    return std::tmpfile();
}
