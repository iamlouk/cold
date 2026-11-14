// A guest with initialisers: `.init_array` holds two functions that the loader
// must call before `e_entry`, in array order. Each writes one byte, so the
// output order proves the ordering: "AB" from the initialisers, then "S" from
// the entry point.
//   clang --target=aarch64-linux-gnu -fuse-ld=lld -nostdlib -pie \
//         -o init init_aarch64.s
    .section .init_array, "aw"
    .quad init_a
    .quad init_b

    .text
    .globl _start
_start:
    mov  w9, #'S'
    bl   emit
    mov  x8, #94            // SYS_exit_group
    mov  x0, #0
    svc  #0

init_a:
    mov  w9, #'A'
    b    emit

init_b:
    mov  w9, #'B'
    b    emit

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
