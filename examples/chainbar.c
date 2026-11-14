// The bottom of a three-level dependency chain: the executable needs libfoo,
// libfoo needs libbar, and libbar needs nothing. `load_needed` walks that
// breadth-first, like ld.so, so the order the libraries are loaded in decides
// which one wins a symbol clash.
//
//   clang --target=aarch64-linux-gnu -O1 -fPIC -fuse-ld=lld -shared -nostdlib \
//         -o libbar.so chainbar.c
int bar(void) {
    return 20;
}
