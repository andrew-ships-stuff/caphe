#include <dlfcn.h>
void run() {
    dlopen("./trusted_plugin.so", RTLD_NOW);
}
