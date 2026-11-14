// The middle of the chain: it calls into libbar, so its own DT_NEEDED has to be
// followed before its relocations can be applied.
//
//   clang --target=aarch64-linux-gnu -O1 -fPIC -fuse-ld=lld -shared -nostdlib \
//         -o libfoo.so chainfoo.c -L. -lbar
int bar(void);

int foo(void) {
    return bar() + 22;
}
