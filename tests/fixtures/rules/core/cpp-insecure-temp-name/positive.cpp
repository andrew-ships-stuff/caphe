#include <cstdio>

char *temporary_name() {
    return std::tmpnam(nullptr);
}
