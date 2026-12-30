#include <string.h>
#include <stdlib.h>

int main(int argc, char **argv) {
    char buf[64];
    if (argc > 1) {
        strcpy(buf, argv[1]);
        system(argv[1]);
    }
    return buf[0];
}
