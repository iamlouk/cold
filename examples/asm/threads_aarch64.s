// A guest with two threads, written against raw syscalls so it needs no libc
// and therefore no TLS: the loader's thread pointer is still one value for the
// whole process, which is the TLS phase's problem.
//
// It pins the whole `clone` path: the child starts at the instruction after the
// parent's `brk` with x0 == 0, both threads can make syscalls, the child's
// `exit` ends only that thread, `CLONE_CHILD_CLEARTID` clears the word the
// parent spins on (which is what `pthread_join` waits for), and `gettid`
// differs between the two.
//
//   clang --target=aarch64-linux-gnu -c threads_aarch64.s -o threads_aarch64.o
    .globl _start
    .text
_start:
    // A stack for the child: mmap 64 KiB and hand it the top.
    mov  x0, #0
    mov  x1, #65536
    mov  x2, #3             // PROT_READ | PROT_WRITE
    mov  x3, #0x22          // MAP_PRIVATE | MAP_ANONYMOUS
    mov  x4, #-1
    mov  x5, #0
    mov  x8, #222           // SYS_mmap
    svc  #0
    add  x1, x0, #65536     // the child's sp

    // clone(flags, sp, &child_tid, &child_tid, 0)
    //
    // CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD|CLONE_SYSVSEM
    // |CLONE_PARENT_SETTID|CLONE_CHILD_SETTID|CLONE_CHILD_CLEARTID
    movz x0, #0x0F00
    movk x0, #0x0135, lsl #16
    adrp x2, child_tid
    add  x2, x2, :lo12:child_tid
    mov  x3, x2
    mov  x4, #0
    mov  x8, #220           // SYS_clone
    svc  #0
    cbnz x0, parent         // the parent gets the tid, the child gets 0

child:
    // Touch the stack first: the child's sp has to be inside its own mapping,
    // which is what catches `clone3`'s base-plus-size arithmetic going wrong.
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

    // exit, not exit_group: this thread ends and the process must survive.
    mov  x0, #0
    mov  x8, #93            // SYS_exit
    svc  #0

parent:
    // Wait until the child clears the word, which is what pthread_join does.
    // Bounded, so a regression reports itself instead of hanging the suite.
    adrp x9, child_tid
    add  x9, x9, :lo12:child_tid
    movz x11, #0x1000
    lsl  x11, x11, #16
1:  ldr  w10, [x9]
    cbz  w10, 2f
    subs x11, x11, #1
    b.ne 1b
    mov  x0, #1
    adrp x1, stuck_msg
    add  x1, x1, :lo12:stuck_msg
    mov  x2, #6
    mov  x8, #64            // SYS_write
    svc  #0
    mov  x0, #1
    mov  x8, #94            // SYS_exit_group
    svc  #0
2:

    // The two threads must not share a tid.
    mov  x8, #178           // SYS_gettid
    svc  #0
    adrp x9, child_seen
    add  x9, x9, :lo12:child_seen
    ldr  w10, [x9]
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

same_tid:
    mov  x0, #1
    adrp x1, same_msg
    add  x1, x1, :lo12:same_msg
    mov  x2, #9
    mov  x8, #64            // SYS_write
    svc  #0
    mov  x0, #1
    mov  x8, #94            // SYS_exit_group
    svc  #0

    .section .rodata
child_msg:
    .ascii "child\n"
main_msg:
    .ascii "main\n"
same_msg:
    .ascii "same tid\n"
stuck_msg:
    .ascii "stuck\n"

    .bss
    .align 2
child_tid:
    .word 0
child_seen:
    .word 0
