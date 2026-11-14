// A shared library with an initialiser. ld.so runs a dependency's initialisers
// before the executable's, so this 'L' must come before the main image's 'M'.
//   clang --target=aarch64-linux-gnu -fuse-ld=lld -shared -nostdlib \
//         -o libinit.so initlib_aarch64.s
    .section .init_array, "aw"
    .quad libinit

    .text
libinit:
    sub  sp, sp, #16
    mov  w9, #'L'
    strb w9, [sp]
    mov  x0, #1
    mov  x1, sp
    mov  x2, #1
    mov  x8, #64            // SYS_write
    svc  #0
    add  sp, sp, #16
    ret
