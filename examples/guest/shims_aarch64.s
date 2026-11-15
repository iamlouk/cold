// The two things a freestanding C fixture cannot express, and nothing else.
//
// 1. `_start`. A C function's prologue moves `sp` before the body runs, and the
//    initial `argc`/`argv`/`envp`/`auxv` block lives at the entry `sp`. So the
//    entry point captures it first and hands it to `guest_main` as an argument.
//
// 2. `clone`. The child resumes at the instruction after the `svc` — in the
//    *caller's* frame, but on a different stack. Any local the compiler spilled
//    is then garbage in the child, so a C `clone` wrapper cannot work. This is
//    why glibc's `clone` is assembly too: the child branches to a fresh function
//    with the new stack already installed, and never touches the caller's frame.
//
// Everything else in the fixtures is C.
    .bss
    .align 3
    .globl guest_child_sp
guest_child_sp:
    .quad 0

    .text
    .globl _start
_start:
    mov  x0, sp             // argc, argv, envp, auxv
    bl   guest_main
    mov  x8, #94            // SYS_exit_group
    svc  #0

// i64 clone_thread_tls(void *stack, u32 *parent_tid, u32 *child_tid,
//                      void (*fn)(void *), void *arg, u64 flags, void *tls)
//
// Returns the child's tid in the parent. The child never returns: it calls
// `fn(arg)` on the new stack and then `exit`s.
//
// `tls` is the child's thread pointer, which `CLONE_SETTLS` installs. aarch64's
// `clone` takes it in x3, *before* `child_tid` in x4 — the opposite of x86_64,
// and the one place the two ABIs disagree about this syscall.
    .globl clone_thread_tls
clone_thread_tls:
    b    2f

// i64 clone_thread_flags(...) — the same, with no thread pointer of its own, so
// the child inherits the process's.
    .globl clone_thread_flags
clone_thread_flags:
    mov  x6, #0
2:
    stp  x29, x30, [sp, #-16]!
    mov  x29, sp
    stp  x19, x20, [sp, #-16]!
    stp  x21, x22, [sp, #-16]!
    stp  x23, x24, [sp, #-16]!
    // Callee-saved, so the child inherits them across the `svc`.
    mov  x19, x3            // fn
    mov  x20, x4            // arg
    mov  x21, x1            // parent_tid
    mov  x22, x2            // child_tid
    mov  x23, x6            // tls
    mov  x1, x0             // the child's sp
    mov  x0, x5             // flags
    mov  x2, x21            // parent_tid
    mov  x3, x23            // tls
    mov  x4, x22            // child_tid
    mov  x8, #220           // SYS_clone
    svc  #0
    cbnz x0, 1f

    // The child. `sp` is already the new stack; the pushes above are on the
    // parent's and are deliberately not popped here.
    adrp x9, guest_child_sp
    add  x9, x9, :lo12:guest_child_sp
    mov  x10, sp
    str  x10, [x9]
    mov  x29, #0
    mov  x30, #0
    mov  x0, x20
    blr  x19
    mov  x0, #0
    mov  x8, #93            // SYS_exit, if fn returned
    svc  #0

1:  ldp  x23, x24, [sp], #16
    ldp  x21, x22, [sp], #16
    ldp  x19, x20, [sp], #16
    ldp  x29, x30, [sp], #16
    ret

// i64 clone3_thread_tls(void *stack, u64 size, u32 *parent_tid,
//                       u32 *child_tid, void (*fn)(void *), void *arg,
//                       u64 flags, void *tls)
//
// The same through `clone3`, whose stack argument is a base plus a size and
// whose thread pointer is a *field* rather than a register. That is the whole
// reason this is a separate entry point: a field is easy to leave zeroed, and a
// zeroed one hands the child the process's thread pointer instead of its own.
    .globl clone3_thread_tls
clone3_thread_tls:
    b    2f

// i64 clone3_thread_flags(...) — the same, with no thread pointer of its own.
    .globl clone3_thread_flags
clone3_thread_flags:
    mov  x7, #0
2:
    stp  x29, x30, [sp, #-16]!
    mov  x29, sp
    stp  x19, x20, [sp, #-16]!
    stp  x21, x22, [sp, #-16]!
    sub  sp, sp, #96        // struct clone_args, 88 bytes rounded up
    mov  x19, x4            // fn
    mov  x20, x5            // arg
    mov  x21, x2            // parent_tid
    mov  x22, x3            // child_tid
    stp  x6, xzr, [sp, #0]          // flags, pidfd
    stp  x22, x21, [sp, #16]        // child_tid, parent_tid
    stp  xzr, x0, [sp, #32]         // exit_signal, stack
    stp  x1, x7, [sp, #48]          // stack_size, tls
    stp  xzr, xzr, [sp, #64]        // set_tid, set_tid_size
    str  xzr, [sp, #80]             // cgroup
    mov  x0, sp
    mov  x1, #88
    mov  x8, #435           // SYS_clone3
    svc  #0
    cbnz x0, 1f

    // The child's sp is already `stack + size`; the `sub` above was the parent's.
    adrp x9, guest_child_sp
    add  x9, x9, :lo12:guest_child_sp
    mov  x10, sp
    str  x10, [x9]
    mov  x29, #0
    mov  x30, #0
    mov  x0, x20
    blr  x19
    mov  x0, #0
    mov  x8, #93
    svc  #0

1:  add  sp, sp, #96
    ldp  x21, x22, [sp], #16
    ldp  x19, x20, [sp], #16
    ldp  x29, x30, [sp], #16
    ret
