// `tgkill`'s tid arithmetic, including the case that used to be broken.
//
// Linux gives the main thread the process id as its tid, so
// `tgkill(getpid(), getpid(), sig)` is the canonical way for a guest to signal
// itself. cold used to number the main thread 1, so that call missed the thread
// map and answered `ESRCH` — a regression this fixture pins.
//
//   clang --target=aarch64-linux-gnu -c tgkill_aarch64.s -o tgkill_aarch64.o

    .equ SIGUSR1, 10
    .equ ESRCH, 3
    .equ EINVAL, 22
    .equ NSIG, 64

    .globl _start
    .text
_start:
    // rt_sigaction(SIGUSR1, &act, NULL, 8)
    mov  x0, #SIGUSR1
    adrp x1, act
    add  x1, x1, :lo12:act
    mov  x2, #0
    mov  x3, #8
    mov  x8, #134           // SYS_rt_sigaction
    svc  #0

    mov  x8, #172           // SYS_getpid
    svc  #0
    mov  x19, x0            // the process id, which is also the main tid

    // 1. tgkill(getpid(), getpid(), SIGUSR1) must reach this thread.
    mov  x0, x19
    mov  x1, x19
    mov  x2, #SIGUSR1
    mov  x8, #131           // SYS_tgkill
    svc  #0
    cbnz x0, self_tgkill_failed
    adrp x9, seen
    add  x9, x9, :lo12:seen
    ldr  w10, [x9]
    cmp  w10, #1
    b.ne self_signal_lost

    // 2. A tid that names no thread is `ESRCH`.
    mov  x0, x19
    mov  x1, #999
    mov  x2, #SIGUSR1
    mov  x8, #131
    svc  #0
    cmn  x0, #ESRCH
    b.ne bad_tid_not_esrch

    // 3. Signal 0 is an existence check, not a delivery.
    mov  x8, #178           // SYS_gettid
    svc  #0
    mov  x20, x0
    mov  x0, x19
    mov  x1, x20
    mov  x2, #0
    mov  x8, #131
    svc  #0
    cbnz x0, sig0_failed

    // 4. A signal number past `NSIG` is `EINVAL`, not a shifted bit.
    mov  x0, x19
    mov  x1, x20
    mov  x2, #NSIG + 1
    mov  x8, #131
    svc  #0
    cmn  x0, #EINVAL
    b.ne bad_sig_not_einval

    // 5. `gettid` and `getpid` agree for the main thread, which is what a guest
    //    uses to tell whether it is the main thread.
    cmp  x20, x19
    b.ne tid_not_pid

    mov  x0, #1
    adrp x1, ok_msg
    add  x1, x1, :lo12:ok_msg
    mov  x2, #4
    mov  x8, #64            // SYS_write
    svc  #0
    cmp  x0, #4
    b.ne write_failed
    mov  x0, #0
    mov  x8, #94            // SYS_exit_group
    svc  #0

// One distinct exit code per failure mode, so the test can tell them apart.
self_tgkill_failed:
    mov  x0, #1
    b    fail
self_signal_lost:
    mov  x0, #2
    b    fail
bad_tid_not_esrch:
    mov  x0, #3
    b    fail
sig0_failed:
    mov  x0, #4
    b    fail
bad_sig_not_einval:
    mov  x0, #5
    b    fail
tid_not_pid:
    mov  x0, #6
    b    fail
write_failed:
    mov  x0, #7
fail:
    mov  x8, #94            // SYS_exit_group
    svc  #0

handler:
    adrp x9, seen
    add  x9, x9, :lo12:seen
    mov  w10, #1
    str  w10, [x9]
    mov  x8, #139           // SYS_rt_sigreturn
    svc  #0

    .section .rodata
ok_msg:
    .ascii "tid\n"

    // `struct sigaction`: handler, flags, restorer, then the 128-byte mask.
    .data
    .align 3
act:
    .quad handler
    .zero 144

    .bss
    .align 2
seen:
    .word 0
