// A dynamically linked executable: `bl foo` goes through the PLT, so the loader
// must resolve the symbol from libfoo.so and patch the GOT before running.
//   clang --target=aarch64-linux-gnu -fuse-ld=lld -nostdlib -pie \
//         -o dynmain dynmain_aarch64.s -L. -lfoo
    .globl _start
    .text
_start:
    bl foo
    mov  x8, #94            // SYS_exit_group
    svc #0
