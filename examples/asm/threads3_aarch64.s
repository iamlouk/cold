// The same two-thread guest as `threads_aarch64.s`, but created with `clone3`.
//
// glibc prefers `clone3` over `clone` when the kernel has it, so refusing it
// would mean relying on the guest's `ENOSYS` fallback. The difference that
// matters: `clone3` names the *base* of the child's stack and its size, where
// `clone` names the top.
//
//   clang --target=aarch64-linux-gnu -c threads3_aarch64.s -o threads3_aarch64.o
    .globl _start
    .text
_start:
    mov  x0, #0
    mov  x1, #65536
    mov  x2, #3             // PROT_READ | PROT_WRITE
    mov  x3, #0x22          // MAP_PRIVATE | MAP_ANONYMOUS
    mov  x4, #-1
    mov  x5, #0
    mov  x8, #222           // SYS_mmap
    svc  #0

    // struct clone_args, zeroed by .bss except for the fields set here.
    adrp x9, clone_args
    add  x9, x9, :lo12:clone_args
    movz x10, #0x0F00
    movk x10, #0x0135, lsl #16
    str  x10, [x9, #0]      // flags
    adrp x10, child_tid
    add  x10, x10, :lo12:child_tid
    str  x10, [x9, #16]     // child_tid
    str  x10, [x9, #24]     // parent_tid
    str  xzr, [x9, #32]     // exit_signal: 0 means a thread, not a process
    str  x0,  [x9, #40]     // stack: the base, not the top
    mov  x10, #65536
    str  x10, [x9, #48]     // stack_size

    mov  x0, x9
    mov  x1, #88            // sizeof(struct clone_args)
    mov  x8, #435           // SYS_clone3
    svc  #0
    cbnz x0, parent

child:
    // Touch the stack first: the child's sp has to be inside its own mapping,
    // which is what catches `clone3`'s base-plus-size arithmetic going wrong.
    sub  sp, sp, #16
    str  xzr, [sp]
    mov  x0, #1
    adrp x1, child_msg
    add  x1, x1, :lo12:child_msg
    mov  x2, #6
    mov  x8, #64            // SYS_write
    svc  #0
    mov  x0, #0
    mov  x8, #93            // SYS_exit
    svc  #0

parent:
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

    mov  x0, #1
    adrp x1, main_msg
    add  x1, x1, :lo12:main_msg
    mov  x2, #5
    mov  x8, #64            // SYS_write
    svc  #0
    mov  x0, #0
    mov  x8, #94            // SYS_exit_group
    svc  #0

    .section .rodata
child_msg:
    .ascii "child\n"
main_msg:
    .ascii "main\n"
stuck_msg:
    .ascii "stuck\n"

    .bss
    .align 3
clone_args:
    .zero 88
child_tid:
    .word 0
