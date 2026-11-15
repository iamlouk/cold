// A guest that asks for executable memory, which cold refuses.
//
// cold rewrites guest instructions at load time — `svc` -> `brk` and `mrs` ->
// `adrp` — and the `brk` immediate is the only thing that tells a syscall trap
// from a guest's own `brk`. Code that appears after the loader has run would
// escape both rewrites, so `mmap` and `mprotect` answer `EPERM` and print a
// warning instead of half-supporting a JIT.
//
// The last case is the control: a mapping without `PROT_EXEC` still works, so
// the test cannot pass by refusing everything.
//
//   clang --target=aarch64-linux-gnu -c wx_aarch64.s -o wx_aarch64.o

    .equ PROT_READ, 1
    .equ PROT_WRITE, 2
    .equ PROT_EXEC, 4
    .equ MAP_PRIVATE, 0x02
    .equ MAP_ANONYMOUS, 0x20
    .equ EPERM, 1

    .globl _start
    .text
_start:
    // mmap(NULL, 4096, PROT_READ|PROT_WRITE|PROT_EXEC, ...) must be -EPERM.
    mov  x0, #0
    mov  x1, #4096
    mov  x2, #PROT_READ | PROT_WRITE | PROT_EXEC
    mov  x3, #MAP_PRIVATE | MAP_ANONYMOUS
    mov  x4, #-1
    mov  x5, #0
    mov  x8, #222           // SYS_mmap
    svc  #0
    cmn  x0, #EPERM
    b.ne mmap_not_refused

    // A plain RW mapping still works, and is what the next case protects.
    mov  x0, #0
    mov  x1, #4096
    mov  x2, #PROT_READ | PROT_WRITE
    mov  x3, #MAP_PRIVATE | MAP_ANONYMOUS
    mov  x4, #-1
    mov  x5, #0
    mov  x8, #222           // SYS_mmap
    svc  #0
    tbnz x0, #63, rw_mmap_failed
    mov  x19, x0

    // mprotect(that, 4096, PROT_READ|PROT_EXEC) must be -EPERM too.
    mov  x0, x19
    mov  x1, #4096
    mov  x2, #PROT_READ | PROT_EXEC
    mov  x8, #226           // SYS_mprotect
    svc  #0
    cmn  x0, #EPERM
    b.ne mprotect_not_refused

    // And a protection change that does not add PROT_EXEC still succeeds.
    mov  x0, x19
    mov  x1, #4096
    mov  x2, #PROT_READ
    mov  x8, #226           // SYS_mprotect
    svc  #0
    cbnz x0, rw_mprotect_failed

    mov  x0, #1
    adrp x1, ok_msg
    add  x1, x1, :lo12:ok_msg
    mov  x2, #8
    mov  x8, #64            // SYS_write
    svc  #0
    mov  x0, #0
    mov  x8, #94            // SYS_exit_group
    svc  #0

// One distinct exit code per failure mode, so the test can tell them apart.
mmap_not_refused:
    mov  x0, #1
    b    fail
mprotect_not_refused:
    mov  x0, #2
    b    fail
rw_mmap_failed:
    mov  x0, #3
    b    fail
rw_mprotect_failed:
    mov  x0, #4
fail:
    mov  x8, #94            // SYS_exit_group
    svc  #0

    .section .rodata
ok_msg:
    .ascii "refused\n"
