// A guest whose only initialiser is DT_INIT (the single-function form) rather
// than DT_INIT_ARRAY. The loader must call it before `e_entry`: the output is
// "IS", not "SI". lld only emits DT_INIT when a `_init` symbol is defined, which
// is why the section needs the explicit label.
//   clang --target=aarch64-linux-gnu -fuse-ld=lld -nostdlib -pie \
//         -o dtinit dtinit_aarch64.s
    .section .init, "ax"
    .globl _init
_init:
    stp  x29, x30, [sp, #-16]!   // `bl` below clobbers x30, so save it
    mov  w9, #'I'
    bl   emit
    ldp  x29, x30, [sp], #16
    ret

    .text
    .globl _start
_start:
    mov  w9, #'S'
    bl   emit
    mov  x8, #94            // SYS_exit_group
    mov  x0, #0
    svc  #0

// Write the byte in w9 to stdout and return.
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
