#include <stdio.h>
#include <string.h>
#include <zlib.h>
int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--version") == 0) { printf("demo 1.0 zlib %s\n", zlibVersion()); return 0; }
    printf("demo-app running\n");
    return 0;
}
