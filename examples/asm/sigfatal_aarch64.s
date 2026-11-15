// A guest that dies from a signal it raised itself, with no handler installed.
//
// The exit code is `128 + the *Darwin* signal number`, because cold is a host
// process reporting to a host shell: SIGUSR1 is 10 on Linux and 30 on Darwin, so
// this exits 158, not 138. The test pins that, so the convention cannot drift.
//
// The tid comes from `gettid`, not `getpid`: `tgkill` addresses a thread, and
// cold numbers guest threads from 1 while `getpid` reports the host's pid.
//   clang --target=aarch64-linux-gnu -c sigfatal_aarch64.s -o sigfatal_aarch64.o
    .globl _start
    .text
_start:
    mov  x8, #178           // SYS_gettid
    svc  #0
    mov  x1, x0             // tid
    mov  x2, #10            // SIGUSR1
    mov  x8, #131           // SYS_tgkill
    svc  #0
    mov  x0, #0             // not reached: the signal's default action is to die
    mov  x8, #94            // SYS_exit_group
    svc  #0
