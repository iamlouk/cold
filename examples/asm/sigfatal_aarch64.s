// A guest that dies from a signal it raised itself, with no handler installed.
//
// The exit code is `128 + the *Darwin* signal number`, because cold is a host
// process reporting to a host shell: SIGUSR1 is 10 on Linux and 30 on Darwin, so
// this exits 158, not 138. The test pins that, so the convention cannot drift.
//
// `tgkill` takes a tgid and a tid, and both are the main thread's tid here — the
// process id. Passing `gettid` for the tgid as well would be `tgkill(1, 1, ...)`
// on a real kernel, which is `EINVAL`; cold ignores the tgid, so the fixture has
// to be right on its own.
//   clang --target=aarch64-linux-gnu -c sigfatal_aarch64.s -o sigfatal_aarch64.o
    .globl _start
    .text
_start:
    mov  x8, #172           // SYS_getpid
    svc  #0
    mov  x19, x0            // tgid
    mov  x8, #178           // SYS_gettid
    svc  #0
    mov  x1, x0             // tid
    mov  x0, x19            // tgid
    mov  x2, #10            // SIGUSR1
    mov  x8, #131           // SYS_tgkill
    svc  #0
    mov  x0, #0             // not reached: the signal's default action is to die
    mov  x8, #94            // SYS_exit_group
    svc  #0
