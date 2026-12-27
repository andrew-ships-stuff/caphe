#include <dlfcn.h>
void run(const char *model_path) {
    dlopen(model_path, RTLD_NOW);
}
