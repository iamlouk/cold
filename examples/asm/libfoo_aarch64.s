// A freestanding shared library: the loader's mini ld.so has to map it, resolve
// `foo` for the main image, and apply the JUMP_SLOT relocation.
//   clang --target=aarch64-linux-gnu -fuse-ld=lld -shared -nostdlib \
//         -o libfoo.so libfoo_aarch64.s
    .globl foo
    .text
foo:
    mov x0, #42
    ret
