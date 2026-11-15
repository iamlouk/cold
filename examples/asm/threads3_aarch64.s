// The same two-thread guest as `threads_aarch64.s`, but created with `clone3`.
//
// glibc prefers `clone3` over `clone` when the kernel has it, so refusing it
// would mean relying on the guest's `ENOSYS` fallback. The difference that
// matters: `clone3` names the *base* of the child's stack and its size, where
// `clone` names the top. The child checks its own `sp` against the mapping
// rather than relying on a fault, because a store just below the mapping may
// well land in something else that is mapped.
//
//   clang --target=aarch64-linux-gnu -c threads3_aarch64.s -o threads3_aarch64.o

    .equ CHILD_STACK_SIZE, 65536
    .equ SPIN_LIMIT, 0x1000 << 16
    // CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND (0x0f00)
    // |CLONE_THREAD|CLONE_SYSVSEM|CLONE_PARENT_SETTID|CLONE_CHILD_CLEARTID
    // (0x0035_0000) |CLONE_CHILD_SETTID (0x0100_0000)
    .equ THREAD_FLAGS, 0x01350f00

    .globl _start
    .text
_start:
    mov  x0, #0
    mov  x1, #CHILD_STACK_SIZE
    mov  x2, #3             // PROT_READ | PROT_WRITE
    mov  x3, #0x22          // MAP_PRIVATE | MAP_ANONYMOUS
    mov  x4, #-1
    mov  x5, #0
    mov  x8, #222           // SYS_mmap
    svc  #0
    tbnz x0, #63, mmap_failed
    adrp x12, stack_base
    add  x12, x12, :lo12:stack_base
    str  x0, [x12]          // the child checks its sp against this

    // struct clone_args, zeroed by .bss except for the fields set here.
    adrp x9, clone_args
    add  x9, x9, :lo12:clone_args
    movz x10, #THREAD_FLAGS & 0xffff
    movk x10, #THREAD_FLAGS >> 16, lsl #16
    str  x10, [x9, #0]      // flags
    adrp x10, child_tid
    add  x10, x10, :lo12:child_tid
    str  x10, [x9, #16]     // child_tid
    adrp x10, parent_tid
    add  x10, x10, :lo12:parent_tid
    str  x10, [x9, #24]     // parent_tid
    str  xzr, [x9, #32]     // exit_signal: 0 means a thread, not a process
    str  x0,  [x9, #40]     // stack: the base, not the top
    mov  x10, #CHILD_STACK_SIZE
    str  x10, [x9, #48]     // stack_size

    mov  x0, x9
    mov  x1, #88            // sizeof(struct clone_args)
    mov  x8, #435           // SYS_clone3
    svc  #0
    cbnz x0, parent

child:
    // `clone3` names the base and the size, so sp must be base + size. Checked
    // rather than assumed: a store just below the mapping would not fault.
    adrp x9, stack_base
    add  x9, x9, :lo12:stack_base
    ldr  x10, [x9]
    sub  x11, sp, x10
    cmp  x11, #CHILD_STACK_SIZE
    b.ne wrong_sp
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

    dmb  ish
    mov  x0, #0
    mov  x8, #93            // SYS_exit
    svc  #0

parent:
    // `CLONE_PARENT_SETTID` is written before the child can run.
    adrp x9, parent_tid
    add  x9, x9, :lo12:parent_tid
    ldr  w10, [x9]
    cmp  w10, w0
    b.ne wrong_parent_tid

    // Wait for the child to publish its tid, then for it to clear it.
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

    // `clone3`'s return value must be the child's own tid, not just nonzero.
    adrp x9, child_seen
    add  x9, x9, :lo12:child_seen
    ldr  w10, [x9]
    cbz  w10, child_never_ran
    cmp  w10, w0
    b.ne tid_mismatch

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
wrong_sp:
    mov  x0, #2
    b    fail
wrong_parent_tid:
    mov  x0, #3
    b    fail
wrong_child_tid:
    mov  x0, #4
    b    fail
stuck:
    mov  x0, #5
    b    fail
child_never_ran:
    mov  x0, #6
    b    fail
tid_mismatch:
    mov  x0, #7
fail:
    mov  x8, #94            // SYS_exit_group
    svc  #0

    .section .rodata
child_msg:
    .ascii "child\n"
main_msg:
    .ascii "main\n"

    .bss
    .align 3
clone_args:
    .zero 88
stack_base:
    .quad 0
    .align 2
parent_tid:
    .word 0
child_tid:
    .word 0
child_seen:
    .word 0
