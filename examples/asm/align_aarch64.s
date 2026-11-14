// A read-only section aligned to a whole ELF page. The linker sizes each bucket
// by measuring from the bucket's start and then places sections by measuring
// from the bucket's absolute address; those two agree only if the bucket base is
// a multiple of every alignment inside it. When it is not, the section is placed
// past the end of the range sized for it and lands outside the PT_LOAD.
//   clang --target=aarch64-linux-gnu -c align_aarch64.s -o align_aarch64.o
    .globl _start
    .text
_start:
    mov  x0, #1             // stdout
    adrp x1, msg
    add  x1, x1, :lo12:msg
    mov  x2, #3
    mov  x8, #64            // SYS_write
    svc  #0
    mov  x8, #94            // SYS_exit_group
    mov  x0, #0
    svc  #0

    .section .rodata
    .balign 4096
msg:
    .ascii "ok\n"
