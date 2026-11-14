// A guest that reads a thread-local variable only after running long enough to
// be descheduled.
//
// This is the case that motivated rewriting `mrs xN, tpidr_el0`: macOS restores
// its own value into TPIDR_EL0 on every context switch, so a loader that relies
// on the register loses the guest's thread pointer the first time the guest is
// preempted. The spin is deliberately long; if the scheduler happens not to
// preempt, the test still passes, so it can only ever catch the bug.
//
//   clang --target=aarch64-linux-gnu -O1 -ftls-model=local-exec \
//         -fuse-ld=lld -nostdlib -pie -o tlsspin tlsspin.c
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
    volatile unsigned long acc = 0;
    for (unsigned long i = 0; i < 400000000UL; i++) {
        acc += i;
    }
    char out[2] = {'0' + tvar, '\n'};
    syscall3(64, 1, (long)out, 2);
    syscall3(94, 0, 0, 0);
}
