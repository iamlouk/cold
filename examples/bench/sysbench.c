// Per-syscall overhead micro-bench: a fixed number of iterations of each cheap
// syscall, timed with clock_gettime, printed as `BENCH <tag> <name> <ns/op>`.
//
// Freestanding on purpose: a raw `svc #0` always takes the full trap path, so
// the numbers are cold's syscall emulation, not a libc wrapper and not one of
// cold's trapless native symbols. The same binary runs natively on a real
// Linux aarch64 (e.g. inside an arm64 container), which is the reference.
//
//   examples/bench/bench.sh builds and runs this; argv[1] is just a tag.
#include "guest.h"

#define O_RDONLY 0
#define O_WRONLY 1
#define O_NONBLOCK 0x800

#define N 100000
#define WARMUP 2000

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

static void report(const char *tag, const char *name, u64 t0, u64 t1, int iters) {
    char buf[128];
    int n = 0;
    n += text(buf + n, "BENCH ");
    n += text(buf + n, tag);
    n += text(buf + n, " ");
    n += text(buf + n, name);
    n += text(buf + n, " ");
    n += dec(buf + n, (t1 - t0) / (u64)iters);
    n += text(buf + n, "\n");
    sys3(SYS_WRITE, 1, (i64)buf, n);
}

static volatile u64 sink;
static u32 futex_word;

int guest_main(u64 *stack) {
    u64 argc = stack[0];
    char **argv = (char **)&stack[1];
    const char *tag = argc >= 2 ? argv[1] : "?";

    i64 wfd = sys4(SYS_OPENAT, AT_FDCWD, (i64) "/dev/null", O_WRONLY, 0);
    i64 rfd = sys4(SYS_OPENAT, AT_FDCWD, (i64) "/dev/null", O_RDONLY | O_NONBLOCK, 0);
    static char buf[4096];
    for (int i = 0; i < 4096; i++) {
        buf[i] = (char)i;
    }
    struct timespec zero = {0, 0};

    // Loop overhead baseline: no syscall at all.
    {
        u64 t0 = now_ns();
        for (int i = 0; i < N; i++) {
            sink += (u64)i;
        }
        u64 t1 = now_ns();
        report(tag, "spin", t0, t1, N);
    }
    // The trapless-reference point: pthread_self costs ~13 ns, this trap costs ~3200 ns.
    {
        for (int i = 0; i < WARMUP; i++) {
            u64 tp;
            __asm__ volatile("mrs %0, tpidr_el0" : "=r"(tp));
            sink += tp;
        }
        u64 t0 = now_ns();
        for (int i = 0; i < N; i++) {
            u64 tp;
            __asm__ volatile("mrs %0, tpidr_el0" : "=r"(tp));
            sink += tp;
        }
        u64 t1 = now_ns();
        report(tag, "mrs_tpidr", t0, t1, N);
    }
    {
        for (int i = 0; i < WARMUP; i++) {
            sink += (u64)sys0(SYS_GETPID);
        }
        u64 t0 = now_ns();
        for (int i = 0; i < N; i++) {
            sink += (u64)sys0(SYS_GETPID);
        }
        u64 t1 = now_ns();
        report(tag, "getpid", t0, t1, N);
    }
    {
        for (int i = 0; i < WARMUP; i++) {
            sink += (u64)sys0(SYS_GETTID);
        }
        u64 t0 = now_ns();
        for (int i = 0; i < N; i++) {
            sink += (u64)sys0(SYS_GETTID);
        }
        u64 t1 = now_ns();
        report(tag, "gettid", t0, t1, N);
    }
    {
        struct timespec ts;
        for (int i = 0; i < WARMUP; i++) {
            sys2(SYS_CLOCK_GETTIME, CLOCK_MONOTONIC, (i64)&ts);
        }
        u64 t0 = now_ns();
        for (int i = 0; i < N; i++) {
            sys2(SYS_CLOCK_GETTIME, CLOCK_MONOTONIC, (i64)&ts);
        }
        u64 t1 = now_ns();
        report(tag, "clock_gettime", t0, t1, N);
        sink += (u64)ts.tv_nsec;
    }
    {
        for (int i = 0; i < WARMUP; i++) {
            sys3(SYS_WRITE, wfd, (i64)buf, 64);
        }
        u64 t0 = now_ns();
        for (int i = 0; i < N; i++) {
            sink += (u64)sys3(SYS_WRITE, wfd, (i64)buf, 64);
        }
        u64 t1 = now_ns();
        report(tag, "write64_devnull", t0, t1, N);
    }
    {
        for (int i = 0; i < WARMUP; i++) {
            sink += (u64)sys3(SYS_READ, rfd, (i64)buf, 64);
        }
        u64 t0 = now_ns();
        for (int i = 0; i < N; i++) {
            sink += (u64)sys3(SYS_READ, rfd, (i64)buf, 64);
        }
        u64 t1 = now_ns();
        report(tag, "read64_devnull", t0, t1, N);
    }
    {
        for (int i = 0; i < WARMUP; i++) {
            sink += (u64)futex6(&futex_word, FUTEX_WAKE, 1, 0, 0, 0);
        }
        u64 t0 = now_ns();
        for (int i = 0; i < N; i++) {
            sink += (u64)futex6(&futex_word, FUTEX_WAKE, 1, 0, 0, 0);
        }
        u64 t1 = now_ns();
        report(tag, "futex_wake", t0, t1, N);
    }
    {
        for (int i = 0; i < WARMUP; i++) {
            sys2(SYS_NANOSLEEP, (i64)&zero, 0);
        }
        u64 t0 = now_ns();
        for (int i = 0; i < N; i++) {
            sys2(SYS_NANOSLEEP, (i64)&zero, 0);
        }
        u64 t1 = now_ns();
        report(tag, "nanosleep0", t0, t1, N);
    }
    exit_group(0); // the sink is volatile, so the loops cannot be folded away
    return 0;
}
