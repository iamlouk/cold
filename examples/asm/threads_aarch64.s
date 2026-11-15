// A guest with two threads, written against raw syscalls so it needs no libc
// and therefore no TLS: the loader's thread pointer is still one value for the
// whole process, which is the TLS phase's problem.
//
// It pins the whole `clone` path: the child starts at the instruction after the
// parent's `brk` with x0 == 0, both threads can make syscalls, the child's
// `exit` ends only that thread, `CLONE_PARENT_SETTID` and `CLONE_CHILD_SETTID`
// write two *different* words (so neither can be dropped unnoticed),
// `CLONE_CHILD_CLEARTID` clears the word the parent spins on (which is what
// `pthread_join` waits for), and `gettid` differs between the two.
//
//   clang --target=aarch64-linux-gnu -c threads_aarch64.s -o threads_aarch64.o

    .equ CHILD_STACK_SIZE, 65536
    .equ SPIN_LIMIT, 0x1000 << 16
    // CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND (0x0f00)
    // |CLONE_THREAD|CLONE_SYSVSEM|CLONE_PARENT_SETTID|CLONE_CHILD_CLEARTID
    // (0x0035_0000) |CLONE_CHILD_SETTID (0x0100_0000)
    .equ THREAD_FLAGS, 0x01350f00

    .globl _start
    .text
_start:
    // A stack for the child: mmap CHILD_STACK_SIZE and hand it the top.
    mov  x0, #0
    mov  x1, #CHILD_STACK_SIZE
    mov  x2, #3             // PROT_READ | PROT_WRITE
    mov  x3, #0x22          // MAP_PRIVATE | MAP_ANONYMOUS
    mov  x4, #-1
    mov  x5, #0
    mov  x8, #222           // SYS_mmap
    svc  #0
    tbnz x0, #63, mmap_failed
    add  x1, x0, #CHILD_STACK_SIZE  // the child's sp

    // clone(flags, sp, &parent_tid, &child_tid, 0)
    movz x0, #THREAD_FLAGS & 0xffff
    movk x0, #THREAD_FLAGS >> 16, lsl #16
    adrp x2, parent_tid
    add  x2, x2, :lo12:parent_tid
    adrp x3, child_tid
    add  x3, x3, :lo12:child_tid
    mov  x4, #0
    mov  x8, #220           // SYS_clone
    svc  #0
    cbnz x0, parent         // the parent gets the tid, the child gets 0

child:
    // Touch the stack first: the child's sp has to be inside its own mapping,
    // which is what catches a wrong `sp`.
    sub  sp, sp, #16
    str  xzr, [sp]
    mov  x8, #178           // SYS_gettid
    svc  #0
    adrp x9, child_seen
    add  x9, x9, :lo12:child_seen
    str  w0, [x9]

    mov  x0, #1
    adrp x1, child_msg
    add  x1, x1, :lo12:child_msg
    mov  x2, #6
    mov  x8, #64            // SYS_write
    svc  #0

    // Publish the store above before the tid word is cleared, or the parent can
    // see the clear first and read a stale 0.
    dmb  ish
    // exit, not exit_group: this thread ends and the process must survive.
    mov  x0, #0
    mov  x8, #93            // SYS_exit
    svc  #0

parent:
    // `CLONE_PARENT_SETTID` is written before the child can run, so it is
    // already there. `CLONE_CHILD_SETTID` is the child's own write, to a
    // different word, and must agree.
    adrp x9, parent_tid
    add  x9, x9, :lo12:parent_tid
    ldr  w10, [x9]
    cmp  w10, w0
    b.ne wrong_parent_tid

    // Wait for the child to publish its tid, then for it to clear it — that
    // second wait is what `pthread_join` does. Both bounded, so a regression
    // reports itself instead of hanging the suite.
    adrp x9, child_tid
    add  x9, x9, :lo12:child_tid
    movz x11, #SPIN_LIMIT & 0xffff
    movk x11, #SPIN_LIMIT >> 16, lsl #16
1:  ldr  w10, [x9]
    cbnz w10, 2f
    subs x11, x11, #1
    b.ne 1b
    b    child_never_ran
2:  cmp  w10, w0
    b.ne wrong_child_tid
    movz x11, #SPIN_LIMIT & 0xffff
    movk x11, #SPIN_LIMIT >> 16, lsl #16
3:  ldr  w10, [x9]
    cbz  w10, 4f
    subs x11, x11, #1
    b.ne 3b
    b    stuck
4:
    dmb  ishld

    // The child's `child_seen` store must be visible now that it has exited.
    adrp x9, child_seen
    add  x9, x9, :lo12:child_seen
    ldr  w10, [x9]
    cbz  w10, child_never_ran

    // The two threads must not share a tid.
    mov  x8, #178           // SYS_gettid
    svc  #0
    cmp  w0, w10
    b.eq same_tid

    mov  x0, #1
    adrp x1, main_msg
    add  x1, x1, :lo12:main_msg
    mov  x2, #5
    mov  x8, #64            // SYS_write
    svc  #0
    mov  x0, #0
    mov  x8, #94            // SYS_exit_group
    svc  #0

// One distinct exit code per failure mode, so the test can tell them apart.
mmap_failed:
    mov  x0, #1
    b    fail
wrong_parent_tid:
    mov  x0, #2
    b    fail
wrong_child_tid:
    mov  x0, #3
    b    fail
stuck:
    mov  x0, #4
    b    fail
child_never_ran:
    mov  x0, #5
    b    fail
same_tid:
    mov  x0, #6
fail:
    mov  x8, #94            // SYS_exit_group
    svc  #0

    .section .rodata
child_msg:
    .ascii "child\n"
main_msg:
    .ascii "main\n"

    .bss
    .align 2
parent_tid:
    .word 0
child_tid:
    .word 0
child_seen:
    .word 0
