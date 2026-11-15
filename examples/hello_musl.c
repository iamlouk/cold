// A real musl libc hello world, static-PIE, built in an alpine container:
//   docker run --rm --platform linux/arm64 -v "$PWD/examples:/e" alpine:3.20 \
//     sh -c 'apk add gcc musl-dev && gcc -static-pie -O1 -o /e/hello_musl.elf /e/hello_musl.c'
#include <stdio.h>

extern char **environ;

int main(int argc, char **argv) {
    printf("hello from musl printf, argc=%d\n", argc);
    for (int i = 0; i < argc; i++) {
        printf("argv[%d]=%s\n", i, argv[i]);
    }
    for (char **e = environ; *e; e++) {
        printf("env: %s\n", *e);
    }
    return 0;
}
