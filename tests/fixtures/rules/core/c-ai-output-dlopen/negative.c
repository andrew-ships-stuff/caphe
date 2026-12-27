#include <dlfcn.h>
void run(void) {
    dlopen("./trusted_plugin.so", RTLD_NOW);
}
