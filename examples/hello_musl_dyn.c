// A dynamic musl hello world, built by tests/Makefile as a PIE whose
// PT_INTERP is /lib/ld-musl-aarch64.so.1 from the Alpine sysroot:
//   clang --target=aarch64-linux-gnu -fuse-ld=lld -nostdlib -pie \
//     -Wl,--dynamic-linker=/lib/ld-musl-aarch64.so.1 ... -lc -lgcc
// cold maps the interpreter and hands the guest over to it; this program is
// the proof that musl's own ld.so ran and relocated everything.
#include <stdio.h>

int main(int argc, char **argv) {
    printf("hello from dynamic musl, argc=%d\n", argc);
    for (int i = 0; i < argc; i++) {
        printf("argv[%d]=%s\n", i, argv[i]);
    }
    return 0;
}
