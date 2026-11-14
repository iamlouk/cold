// A Linux process always has a thread pointer, even when no module carries a
// PT_TLS: libc reaches errno through it at a negative offset (musl's
// __errno_location is `TP - 0xa4`). This guest checks that the loader installed
// one, that it is page-aligned (the `adrp` rewrite depends on that), and that
// the errno slot below it is writable.
//   clang --target=aarch64-linux-gnu -c tp_aarch64.s -o tp_aarch64.o
    .globl _start
    .text
_start:
    mrs  x0, tpidr_el0
    cbz  x0, fail_tp
    tst  x0, #0xfff
    b.ne fail_align
    mov  w1, #42
    str  w1, [x0, #-0xa4]
    ldr  w2, [x0, #-0xa4]
    cmp  w2, #42
    b.ne fail_errno
    mov  x0, #0
    b    exit
fail_tp:
    mov  x0, #1
    b    exit
fail_align:
    mov  x0, #2
    b    exit
fail_errno:
    mov  x0, #3
exit:
    mov  x8, #94            // SYS_exit_group
    svc  #0
