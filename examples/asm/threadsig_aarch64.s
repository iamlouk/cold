// A guest that signals another one of its own threads.
//
// `tgkill` with a tid that is not the caller's cannot be delivered locally: the
// caller has no interrupted context for the target. cold hands the signal to the
// host thread instead, whose `guest_signal_handler` builds the frame exactly as
// it does for a signal from outside the process.
//
// The handler records its own `gettid`, and the parent compares that against the
// tid `clone` returned. Without that the test would pass even if the signal were
// delivered to the parent, which is the bug it exists to catch.
//
// The child sets `ready` before it waits, because a signal that arrives while the
// target is still inside `pthread_create` has no guest context to rewrite and is
// parked until that thread's next trap — which a thread spinning in guest code
// never makes. A real guest synchronises the same way.
//
//   clang --target=aarch64-linux-gnu -c threadsig_aarch64.s -o threadsig_aarch64.o
    .globl _start
    .text
_start:
    // rt_sigaction(SIGUSR1, &act, NULL, 8)
    mov  x0, #10            // SIGUSR1
    adrp x1, act
    add  x1, x1, :lo12:act
    mov  x2, #0
    mov  x3, #8
    mov  x8, #134           // SYS_rt_sigaction
    svc  #0

    // A stack for the child.
    mov  x0, #0
    mov  x1, #65536
    mov  x2, #3             // PROT_READ | PROT_WRITE
    mov  x3, #0x22          // MAP_PRIVATE | MAP_ANONYMOUS
    mov  x4, #-1
    mov  x5, #0
    mov  x8, #222           // SYS_mmap
    svc  #0
    add  x1, x0, #65536

    movz x0, #0x0F00
    movk x0, #0x0135, lsl #16
    adrp x2, child_tid
    add  x2, x2, :lo12:child_tid
    mov  x3, x2
    mov  x4, #0
    mov  x8, #220           // SYS_clone
    svc  #0
    cbnz x0, parent

child:
    sub  sp, sp, #16
    str  xzr, [sp]
    adrp x9, ready
    add  x9, x9, :lo12:ready
    mov  w10, #1
    str  w10, [x9]

    // Wait for the handler. Bounded, so a regression reports itself instead of
    // hanging the suite; the bound is longer than the parent's so the parent is
    // the one that gives up.
    adrp x9, seen
    add  x9, x9, :lo12:seen
    movz x11, #0xFFFF
    lsl  x11, x11, #16
1:  ldr  w10, [x9]
    cbnz w10, 2f
    subs x11, x11, #1
    b.ne 1b
2:  mov  x0, #0
    mov  x8, #93            // SYS_exit
    svc  #0

parent:
    // Remember the tid `clone` returned, so the handler's can be compared to it.
    adrp x9, kid
    add  x9, x9, :lo12:kid
    str  w0, [x9]

    // Wait until the child is running guest code, then signal it.
    adrp x9, ready
    add  x9, x9, :lo12:ready
    movz x11, #0x1000
    lsl  x11, x11, #16
3:  ldr  w10, [x9]
    cbnz w10, 4f
    subs x11, x11, #1
    b.ne 3b
4:
    // tgkill(getpid(), child_tid, SIGUSR1)
    mov  x8, #172           // SYS_getpid
    svc  #0
    adrp x9, child_tid
    add  x9, x9, :lo12:child_tid
    ldr  w1, [x9]
    mov  x2, #10            // SIGUSR1
    mov  x8, #131           // SYS_tgkill
    svc  #0

    // Wait for the child to exit, then report what its handler saw.
    adrp x9, child_tid
    add  x9, x9, :lo12:child_tid
    movz x11, #0x1000
    lsl  x11, x11, #16
5:  ldr  w10, [x9]
    cbz  w10, 6f
    subs x11, x11, #1
    b.ne 5b
6:
    adrp x9, seen
    add  x9, x9, :lo12:seen
    ldr  w10, [x9]
    cbz  w10, missed
    adrp x9, handler_tid
    add  x9, x9, :lo12:handler_tid
    ldr  w10, [x9]
    adrp x9, kid
    add  x9, x9, :lo12:kid
    ldr  w11, [x9]
    cmp  w10, w11
    b.ne wrong
    adrp x1, hit_msg
    add  x1, x1, :lo12:hit_msg
    mov  x2, #10
    b    write
wrong:
    adrp x1, wrong_msg
    add  x1, x1, :lo12:wrong_msg
    mov  x2, #13
    b    write
missed:
    adrp x1, miss_msg
    add  x1, x1, :lo12:miss_msg
    mov  x2, #7
write:
    mov  x0, #1
    mov  x8, #64            // SYS_write
    svc  #0
    mov  x0, #0
    mov  x8, #94            // SYS_exit_group
    svc  #0

handler:
    adrp x9, seen
    add  x9, x9, :lo12:seen
    mov  w10, #1
    str  w10, [x9]
    mov  x8, #178           // SYS_gettid
    svc  #0
    adrp x9, handler_tid
    add  x9, x9, :lo12:handler_tid
    str  w0, [x9]
    mov  x8, #139           // SYS_rt_sigreturn
    svc  #0

    .section .rodata
hit_msg:
    .ascii "signalled\n"
wrong_msg:
    .ascii "wrong thread\n"
miss_msg:
    .ascii "missed\n"

    // `struct sigaction`: handler, flags, restorer, then the 128-byte mask.
    .data
    .align 3
act:
    .quad handler
    .zero 144

    .bss
    .align 2
child_tid:
    .word 0
kid:
    .word 0
ready:
    .word 0
seen:
    .word 0
handler_tid:
    .word 0
