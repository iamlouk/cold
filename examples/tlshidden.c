// A shared library whose thread-local variable is hidden, so the linker resolves
// it locally instead of leaving it preemptible. The result is an
// R_AARCH64_TLS_TPREL64 relocation with symbol index 0: the addend is the whole
// offset inside the module's block, and there is no symbol to look up.
//
//   clang --target=aarch64-linux-gnu -O1 -fPIC -ftls-model=initial-exec \
//         -fuse-ld=lld -shared -nostdlib -o libtlshidden.so tlshidden.c
__thread int hidden __attribute__((visibility("hidden"))) = 13;

int gethidden(void) {
    return hidden;
}
