// The same library with only the old version, and no default. Linking a binary
// against this and running it against libver.so is the "needed version is
// missing" case: `foo@V1` is hidden, so it answers a reference that names V1
// and nothing else.
//
//   clang --target=aarch64-linux-gnu -O1 -fPIC -fuse-ld=lld -shared -nostdlib \
//         -Wl,--version-script=verold.map -o libverold.so verold.c
int foo_v1(void) {
    return 1;
}

int bar(void) {
    return 7;
}

__asm__(".symver foo_v1,foo@V1");
