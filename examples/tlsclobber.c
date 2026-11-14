// A guest that installs its own thread pointer, the way glibc's TLS_INIT_TP
// does, and then reads a thread-local variable.
//
// On macOS the loader cannot leave TPIDR_EL0 alone: the kernel restores its own
// value whenever the thread is rescheduled, so the loader rewrites every
// `mrs xN, tpidr_el0` into `adrp xN, <block page>` and every `msr tpidr_el0, xN`
// into a `nop`. This guest proves both halves: the `msr` must not take effect,
// and the read must still land on the block.
//
// Built at -O0 on purpose. At -O1 the compiler hoists the `mrs` above the `msr`
// (computing the address early is legal, since only the load has to stay put),
// and the guest then never reads the clobbered register.
//
//   clang --target=aarch64-linux-gnu -O0 -ftls-model=local-exec \
//         -fuse-ld=lld -nostdlib -pie -o tlsclobber tlsclobber.c
__thread int tvar = 5;

static long syscall3(long nr, long a0, long a1, long a2) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
    return x0;
}

void _start(void) {
    __asm__ volatile("msr tpidr_el0, xzr" ::: "memory");
    char out[2] = {'0' + tvar, '\n'};
    syscall3(64, 1, (long)out, 2);
    syscall3(94, 0, 0, 0);
}
