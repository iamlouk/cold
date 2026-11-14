// Writes .data and .bss, then exits with their sum, so the test can tell that
// both segments are writable at run time (the loader seals only the R-X one).
//   clang --target=aarch64-linux-gnu -c bss_aarch64.s -o bss_aarch64.o
    .globl _start
    .text
_start:
    adrp x8, dvar
    add  x8, x8, :lo12:dvar
    mov  x9, #5
    str  x9, [x8]           // .data must be writable
    adrp x10, bvar
    add  x10, x10, :lo12:bvar
    mov  x11, #7
    str  x11, [x10]         // .bss must be writable
    ldr  x12, [x8]
    ldr  x13, [x10]
    add  x0, x12, x13
    mov  x8, #94            // SYS_exit_group
    svc #0
    .data
    .align 3
dvar:
    .quad 0
    .bss
    .align 3
bvar:
    .space 4096
