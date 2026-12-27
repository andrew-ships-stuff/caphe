#include <unistd.h>

int main(int argc, char **argv) {
    execlp("ls", (char *)NULL);
    return 0;
}