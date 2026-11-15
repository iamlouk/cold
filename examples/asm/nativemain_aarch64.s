// A guest that calls three symbols cold implements itself, and checks that it
// got cold's answer rather than the library's.
//
// `libnative.so` defines `pthread_self`, `getpid` and `gettid` to return
// 0xdead, 0xbeef and 0xcafe. cold's `NATIVE_SYMBOLS` table overrides all three
// at relocation time, so each call must return the real value instead:
//
//   pthread_self()  the thread pointer, which the guest also reads directly
//                   through `mrs tpidr_el0` (rewritten to an `adrp` at load)
//   getpid()        the host pid, which the `getpid` syscall also returns
//   gettid()        the guest tid, which the `gettid` syscall also returns
//
// Every comparison is against the syscall or the register, so a wrong value
// from cold fails just as loudly as the library's.
//
//   clang --target=aarch64-linux-gnu -fuse-ld=lld -nostdlib -pie \
//         -o nativemain nativemain_aarch64.s -L. -lnative

    .globl _start
    .text
_start:
    // pthread_self() must equal the thread pointer.
    bl   pthread_self
    mov  x19, x0
    mrs  x20, tpidr_el0
    cmp  x19, x20
    b.ne bad_pthread_self

    // getpid() must equal the syscall's answer.
    bl   getpid
    mov  x19, x0
    mov  x8, #172           // SYS_getpid
    svc  #0
    cmp  x19, x0
    b.ne bad_getpid

    // gettid() must equal the syscall's answer.
    bl   gettid
    mov  x19, x0
    mov  x8, #178           // SYS_gettid
    svc  #0
    cmp  x19, x0
    b.ne bad_gettid

    mov  x0, #1
    adrp x1, ok_msg
    add  x1, x1, :lo12:ok_msg
    mov  x2, #7
    mov  x8, #64            // SYS_write
    svc  #0
    mov  x0, #0
    mov  x8, #94            // SYS_exit_group
    svc  #0

// One distinct exit code per failure mode, so the test can tell them apart.
bad_pthread_self:
    mov  x0, #1
    b    fail
bad_getpid:
    mov  x0, #2
    b    fail
bad_gettid:
    mov  x0, #3
fail:
    mov  x8, #94            // SYS_exit_group
    svc  #0

    .section .rodata
ok_msg:
    .ascii "native\n"
