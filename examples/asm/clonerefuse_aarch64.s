// A guest that asks `clone`/`clone3` for things cold cannot provide, and checks
// that each one is refused with the errno Linux would use.
//
// This is the other half of `threads_aarch64.s`: that one proves a thread works,
// this one proves a *process* does not. Without it, a `clone` that quietly
// created a thread for `CLONE_NEWPID` would look like success.
//
//   clang --target=aarch64-linux-gnu -c clonerefuse_aarch64.s -o clonerefuse_aarch64.o

    .equ CLONE_VM, 0x100
    .equ CLONE_SIGHAND, 0x800
    .equ CLONE_VFORK, 0x4000
    .equ CLONE_THREAD, 0x10000
    .equ CLONE_NEWPID, 0x20000000
    .equ EINVAL, 22
    .equ ENOSYS, 38
    .equ SIGCHLD, 17

    .globl _start
    .text
_start:
    // Each row is (flags, sp, expected errno).
    adrp x20, cases
    add  x20, x20, :lo12:cases
    mov  x21, #5
1:  ldr  x0, [x20, #0]
    ldr  x1, [x20, #8]
    ldr  x2, [x20, #16]
    bl   check_clone
    cbnz x0, clone_failed
    add  x20, x20, #24
    subs x21, x21, #1
    b.ne 1b

    // clone3: a size that does not cover the struct, and one past it.
    adrp x19, clone_args
    add  x19, x19, :lo12:clone_args
    mov  x0, x19
    mov  x1, #0
    mov  x2, #EINVAL
    bl   check_clone3
    cbnz x0, clone3_failed
    mov  x0, x19
    mov  x1, #96
    mov  x2, #EINVAL
    bl   check_clone3
    cbnz x0, clone3_failed

    // A non-zero exit signal means a process, not a thread.
    mov  x10, #SIGCHLD
    str  x10, [x19, #32]
    mov  x0, x19
    mov  x1, #88
    mov  x2, #ENOSYS
    bl   check_clone3
    cbnz x0, clone3_failed

    mov  x0, #1
    adrp x1, ok_msg
    add  x1, x1, :lo12:ok_msg
    mov  x2, #8
    mov  x8, #64            // SYS_write
    svc  #0
    mov  x0, #0
    mov  x8, #94            // SYS_exit_group
    svc  #0

// x0 = flags, x1 = sp, x2 = expected errno. Returns 0 when the call was refused
// with exactly that errno, 1 otherwise.
check_clone:
    stp  x29, x30, [sp, #-16]!
    mov  x8, #220           // SYS_clone
    svc  #0
    neg  x3, x2
    cmp  x0, x3
    cset x0, ne
    ldp  x29, x30, [sp], #16
    ret

// x0 = args, x1 = size, x2 = expected errno.
check_clone3:
    stp  x29, x30, [sp, #-16]!
    mov  x8, #435           // SYS_clone3
    svc  #0
    neg  x3, x2
    cmp  x0, x3
    cset x0, ne
    ldp  x29, x30, [sp], #16
    ret

// One distinct exit code per failure mode, so the test can tell them apart.
clone_failed:
    mov  x0, #1
    b    fail
clone3_failed:
    mov  x0, #2
fail:
    mov  x8, #94            // SYS_exit_group
    svc  #0

    .section .rodata
ok_msg:
    .ascii "refused\n"

    .data
    .align 3
cases:
    // No CLONE_THREAD: a separate process.
    .quad CLONE_VM, 0x1000, ENOSYS
    // No CLONE_VM: a separate address space.
    .quad CLONE_THREAD, 0x1000, ENOSYS
    // CLONE_VFORK suspends the parent until the child execs, and cold has no exec.
    .quad CLONE_VM | CLONE_THREAD | CLONE_SIGHAND | CLONE_VFORK, 0x1000, ENOSYS
    // A namespace is not a thread, and must not be silently ignored.
    .quad CLONE_VM | CLONE_THREAD | CLONE_SIGHAND | CLONE_NEWPID, 0x1000, ENOSYS
    // A thread with no stack of its own would run on the parent's.
    .quad CLONE_VM | CLONE_THREAD | CLONE_SIGHAND, 0, EINVAL

    .bss
    .align 3
clone_args:
    .zero 88
