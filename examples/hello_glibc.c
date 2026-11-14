// A glibc hello world: the real thing, started the way a real glibc binary is
// started. `_start` (glibcstart_aarch64.s) hands control to
// `__libc_start_main`, which runs the initialisers, sets up stdio, and calls
// `main`.
//
// The sysroot has no `Scrt1.o`, so the startup stub is hand-written. Everything
// else is stock: `-pie`, `-lc`, and the real `libc.so.6` plus
// `ld-linux-aarch64.so.1` from the sysroot.
//
//   S=examples/sysroot
//   clang --target=aarch64-linux-gnu -O1 -fuse-ld=lld -pie -nostartfiles \
//         -nodefaultlibs -isystem $S/usr/include \
//         -isystem $S/usr/include/aarch64-linux-gnu \
//         -o hello_glibc hello_glibc.c examples/asm/glibcstart_aarch64.s \
//         -L$S/lib -lc
#include <stdio.h>

int main(int argc, char **argv, char **envp) {
    printf("hello from glibc, argc=%d\n", argc);
    for (int i = 1; i < argc; i++) {
        printf("argv[%d]=%s\n", i, argv[i]);
    }
    return 0;
}
