// A guest that reads a thread-local variable only after running long enough to
// be descheduled.
//
// This is the case that motivated rewriting `mrs xN, tpidr_el0`: macOS restores
// its own value into TPIDR_EL0 on every context switch, so a loader that relies
// on the register loses the guest's thread pointer the first time the guest is
// preempted. If the scheduler happens not to preempt, the test still passes, so
// it can only ever catch the bug.
//
// The spin is bounded by the clock rather than by an iteration count: an
// iteration count says nothing about how long it takes, and the number that
// matters is "longer than a scheduling quantum". The clock is read once every
// `CLOCK_STRIDE` iterations — one `clock_gettime` per iteration would turn the
// spin into a syscall loop, and a syscall loop is not what gets preempted.
//
//   clang --target=aarch64-linux-gnu -O1 -ftls-model=local-exec \
//         -fuse-ld=lld -nostdlib -pie -o tlsspin tlsspin.c
__thread int tvar = 5;

#define SYS_WRITE 64
#define SYS_EXIT_GROUP 94
#define SYS_CLOCK_GETTIME 113
#define CLOCK_MONOTONIC 1
// macOS's scheduling quantum is 10 ms, so this is ten chances to be preempted.
#define SPIN_MS 100
#define CLOCK_STRIDE (1UL << 16)

static long syscall3(long nr, long a0, long a1, long a2) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
    return x0;
}

static long now_ms(void) {
    long ts[2];
    syscall3(SYS_CLOCK_GETTIME, CLOCK_MONOTONIC, (long)ts, 0);
    return ts[0] * 1000 + ts[1] / 1000000;
}

void _start(void) {
    volatile unsigned long acc = 0;
    long start = now_ms();
    for (unsigned long i = 0;; i++) {
        acc += i;
        if ((i & (CLOCK_STRIDE - 1)) == 0 && now_ms() - start >= SPIN_MS) {
            break;
        }
    }
    char out[2] = {'0' + tvar, '\n'};
    syscall3(SYS_WRITE, 1, (long)out, 2);
    syscall3(SYS_EXIT_GROUP, 0, 0, 0);
}
