// A library that exports one name at two versions. `foo@V1` is the old ABI and
// `foo@@V2` the current one; the `@@` marks V2 as the default, which is what an
// unversioned reference binds to. Both entries live in the same `.dynsym` and
// share the name "foo" — only `DT_VERSYM` tells them apart.
//
//   clang --target=aarch64-linux-gnu -O1 -fPIC -fuse-ld=lld -shared -nostdlib \
//         -Wl,--version-script=verlib.map -o libver.so verlib.c
int foo_v1(void) {
    return 1;
}

int foo_v2(void) {
    return 2;
}

int bar(void) {
    return 7;
}

__asm__(".symver foo_v1,foo@V1");
__asm__(".symver foo_v2,foo@@V2");
