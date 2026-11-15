// Times a cross-image `pthread_self()` against the `mrs tpidr_el0` trap it
// replaces. The first is a tail call into cold's shim, the second a SIGTRAP.
//
//   make -C tests build/nativebench.elf
//   ./target/debug/cold load --arch aarch64 --run -L tests/build \
//       tests/build/nativebench.elf
//
// Not in the lit suite: the numbers are the point, and they are not stable
// enough to assert on.
#include "guest.h"

extern unsigned long pthread_self(void);

static u64 now_ns(void) {
    struct timespec ts;
    sys2(SYS_CLOCK_GETTIME, CLOCK_MONOTONIC, (i64)&ts);
    return (u64)ts.tv_sec * 1000000000ull + (u64)ts.tv_nsec;
}

static int dec(char *p, u64 v) {
    char tmp[24];
    int n = 0;
    do {
        tmp[n++] = (char)('0' + v % 10);
        v /= 10;
    } while (v);
    for (int i = 0; i < n; i++) {
        p[i] = tmp[n - 1 - i];
    }
    return n;
}

static int text(char *p, const char *s) {
    int n = 0;
    while (*s) {
        p[n++] = *s++;
    }
    return n;
}

#define N 200000

int guest_main(u64 *stack) {
    (void)stack;
    volatile u64 sink = 0;

    u64 t0 = now_ns();
    for (int i = 0; i < N; i++) {
        sink += pthread_self();
    }
    u64 t1 = now_ns();
    for (int i = 0; i < N; i++) {
        u64 tp;
        __asm__ volatile("mrs %0, tpidr_el0" : "=r"(tp));
        sink += tp;
    }
    u64 t2 = now_ns();

    char buf[160];
    int n = 0;
    n += dec(buf + n, (t1 - t0) / N);
    n += text(buf + n, " ns/call  pthread_self (trapless)\n");
    n += dec(buf + n, (t2 - t1) / N);
    n += text(buf + n, " ns/call  mrs tpidr_el0 (trap)\n");
    sys3(SYS_WRITE, 1, (i64)buf, n);
    exit_group((int)(sink & 1));
    return 0;
}
