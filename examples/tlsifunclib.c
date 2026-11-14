// A shared library with thread-local storage. A library cannot use the
// local-exec model (its TLS offset is unknown at link time), so it reaches its
// block through an R_AARCH64_TLS_TPREL64 dynamic relocation that the loader
// fills in.
//
//   clang --target=aarch64-linux-gnu -O1 -fPIC -ftls-model=initial-exec \
//         -fuse-ld=lld -shared -nostdlib -o libtlsifunc.so tlsifunclib.c
__thread int shared = 7;

int *getshared(void) {
    return &shared;
}
