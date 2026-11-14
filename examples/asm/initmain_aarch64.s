// The executable half of the initialiser-ordering test: its own initialiser
// writes 'M' and must run after the library's 'L', then `_start` writes 'S'.
//   clang --target=aarch64-linux-gnu -fuse-ld=lld -nostdlib -pie \
//         -o initmain initmain_aarch64.s -L. -linit
    .section .init_array, "aw"
    .quad maininit

    .text
    .globl _start
_start:
    mov  w9, #'S'
    bl   emit
    mov  x8, #94            // SYS_exit_group
    mov  x0, #0
    svc  #0

maininit:
    mov  w9, #'M'
    b    emit

emit:
    sub  sp, sp, #16
    strb w9, [sp]
    mov  x0, #1
    mov  x1, sp
    mov  x2, #1
    mov  x8, #64            // SYS_write
    svc  #0
    add  sp, sp, #16
    ret
