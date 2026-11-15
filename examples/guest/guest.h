// The freestanding runtime the aarch64 guest fixtures are written against.
//
// The fixtures need raw syscalls and no libc, which used to mean hand-written
// assembly. C does it just as well: a syscall is a register-variable wrapper
// around `svc #0`, and `-nostdlib -ffreestanding` keeps the compiler from
// assuming anything about the environment. The only part that has to stay
// assembly is `_start` (see `entry_aarch64.s`), because a C prologue moves `sp`
// before the initial `argc`/`argv`/`envp`/`auxv` block can be read.
//
// Everything here is `static inline`, so a fixture that uses none of it pays for
// none of it.
#ifndef GUEST_H
#define GUEST_H

typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;
typedef int i32;
typedef unsigned short u16;
typedef unsigned char u8;

#define NULL ((void *)0)

// Linux aarch64 syscall numbers, only the ones the fixtures use.
#define SYS_GETCWD 17
#define SYS_DUP 23
#define SYS_DUP3 24
#define SYS_IOCTL 29
#define SYS_MKNODAT 33
#define SYS_OPENAT 56
#define SYS_CLOSE 57
#define SYS_LSEEK 62
#define SYS_READ 63
#define SYS_WRITE 64
#define SYS_WRITEV 66
#define SYS_READLINKAT 78
#define SYS_NEWFSTATAT 79
#define SYS_FSTAT 80
#define SYS_EXIT 93
#define SYS_EXIT_GROUP 94
#define SYS_SET_TID_ADDRESS 96
#define SYS_FUTEX 98
#define SYS_CLOCK_GETTIME 113
#define SYS_KILL 129
#define SYS_TGKILL 131
#define SYS_SIGALTSTACK 132
#define SYS_RT_SIGACTION 134
#define SYS_RT_SIGPROCMASK 135
#define SYS_RT_SIGRETURN 139
#define SYS_UNAME 160
#define SYS_GETPID 172
#define SYS_GETUID 174
#define SYS_GETEUID 175
#define SYS_GETGID 176
#define SYS_GETEGID 177
#define SYS_GETTID 178
#define SYS_BRK 214
#define SYS_MUNMAP 215
#define SYS_CLONE 220
#define SYS_MMAP 222
#define SYS_MPROTECT 226
#define SYS_CLONE3 435

// `clone` flags. The thread set is the one cold accepts.
#define CLONE_VM 0x00000100
#define CLONE_FS 0x00000200
#define CLONE_FILES 0x00000400
#define CLONE_SIGHAND 0x00000800
#define CLONE_THREAD 0x00010000
#define CLONE_SYSVSEM 0x00040000
#define CLONE_SETTLS 0x00080000
#define CLONE_PARENT_SETTID 0x00100000
#define CLONE_CHILD_CLEARTID 0x00200000
#define CLONE_CHILD_SETTID 0x01000000
// The thread set cold accepts, which is also what glibc asks for: 0x01350f00.
// `CLONE_CHILD_SETTID` is in it, so a fixture that wants to observe only the
// clear-on-exit word has to mask it out.
#define CLONE_THREAD_FLAGS                                                      \
    (CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD |         \
     CLONE_SYSVSEM | CLONE_SETTLS | CLONE_PARENT_SETTID | CLONE_CHILD_SETTID |  \
     CLONE_CHILD_CLEARTID)

// `mmap` / `mprotect`.
#define PROT_NONE 0
#define PROT_READ 1
#define PROT_WRITE 2
#define PROT_EXEC 4
#define MAP_PRIVATE 0x02
#define MAP_ANONYMOUS 0x20
#define MAP_FIXED 0x10

// `futex` ops.
#define FUTEX_WAIT 0
#define FUTEX_WAKE 1
#define FUTEX_REQUEUE 3
#define FUTEX_CMP_REQUEUE 4
#define FUTEX_WAKE_OP 5
#define FUTEX_WAIT_BITSET 9
#define FUTEX_WAKE_BITSET 10
#define FUTEX_PRIVATE_FLAG 128
#define FUTEX_CLOCK_REALTIME 256

// Signals, and the two numbers cold reports differently from Linux.
#define SIGUSR1 10
#define SIGUSR2 12
#define SIGSEGV 11
#define SIG_DFL 0
#define SIG_IGN 1
#define SA_SIGINFO 4
#define SA_RESTORER 0x04000000

// errno values the fixtures assert on.
#define EPERM 1
#define ESRCH 3
#define EINVAL 22
#define ENOSYS 38
#define ENOTTY 25
#define EAGAIN 11
#define ETIMEDOUT 110
#define EBADF 9
#define EFAULT 14
#define EEXIST 17

// The kernel's `struct sigaction`, which is what cold reads and writes. The
// sysroot's `<signal.h>` pulls in `asm/sigcontext.h`, which it does not ship, so
// the layout is declared here instead.
struct kernel_sigaction {
    void (*handler)(int);
    u64 flags;
    void (*restorer)(void);
    u64 mask;
};

// The kernel's `struct clone_args`, in the order `clone3` reads it.
struct clone_args {
    u64 flags;
    u64 pidfd;
    u64 child_tid;
    u64 parent_tid;
    u64 exit_signal;
    u64 stack;
    u64 stack_size;
    u64 tls;
    u64 set_tid;
    u64 set_tid_size;
    u64 cgroup;
};

// One syscall, six arguments. The register variables are what pin the arguments
// to the registers the kernel ABI names; `"+r"` on x0 lets the result come back
// in the same place.
static inline i64 sys6(i64 n, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f) {
    register i64 x8 __asm__("x8") = n;
    register i64 x0 __asm__("x0") = a;
    register i64 x1 __asm__("x1") = b;
    register i64 x2 __asm__("x2") = c;
    register i64 x3 __asm__("x3") = d;
    register i64 x4 __asm__("x4") = e;
    register i64 x5 __asm__("x5") = f;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory");
    return x0;
}

#define sys0(n) sys6((n), 0, 0, 0, 0, 0, 0)
#define sys1(n, a) sys6((n), (i64)(a), 0, 0, 0, 0, 0)
#define sys2(n, a, b) sys6((n), (i64)(a), (i64)(b), 0, 0, 0, 0)
#define sys3(n, a, b, c) sys6((n), (i64)(a), (i64)(b), (i64)(c), 0, 0, 0)
#define sys4(n, a, b, c, d) sys6((n), (i64)(a), (i64)(b), (i64)(c), (i64)(d), 0, 0)
#define sys5(n, a, b, c, d, e)                                                  \
    sys6((n), (i64)(a), (i64)(b), (i64)(c), (i64)(d), (i64)(e), 0)
#define syscall6 sys6

// A syscall's result, as a plain value: negative means `-errno`.
static inline int failed(i64 r) { return r < 0; }
static inline i64 err(i64 r) { return -r; }

static inline i64 write_fd(int fd, const void *buf, u64 len) {
    return sys3(SYS_WRITE, fd, buf, len);
}

// Write a NUL-terminated string to fd 1. Returns the byte count, or the error.
static inline i64 puts_raw(const char *s) {
    u64 n = 0;
    while (s[n] != '\0') {
        n++;
    }
    return write_fd(1, s, n);
}

static inline void exit_group(int code) {
    sys1(SYS_EXIT_GROUP, code);
    for (;;) {
    }
}

// End this thread only. The process keeps running.
static inline void thread_exit(int code) {
    sys1(SYS_EXIT, code);
    for (;;) {
    }
}

// A failure path: print the message and exit with `code`, so a lit test can tell
// which check failed without a second run.
static inline void fail(const char *msg, int code) {
    puts_raw(msg);
    exit_group(code);
}

// Named `sys_*` rather than `getpid`/`gettid` so a fixture can also declare the
// real symbols, which is what the native-symbol test does.
static inline i64 sys_getpid(void) { return sys0(SYS_GETPID); }
static inline i64 sys_gettid(void) { return sys0(SYS_GETTID); }

static inline void *mmap_anon(u64 len) {
    return (void *)sys6(SYS_MMAP, 0, (i64)len, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
}

// Spin until `*word` is nonzero, then until it is zero again — the two-phase
// wait `pthread_join` does on a `CLONE_CHILD_CLEARTID` word. Bounded, so a
// regression reports itself instead of hanging the suite.
#define SPIN_LIMIT (0x1000UL << 16)

// Linux's `CLOCK_MONOTONIC`, which is what `spin_ms` and the absolute futex
// deadlines measure against.
#define CLOCK_MONOTONIC 1

struct timespec {
    i64 tv_sec;
    i64 tv_nsec;
};

// A delay the compiler cannot delete. An empty `for` loop is removed outright at
// -O1, which turns "give the other thread time to fall asleep" into "no delay at
// all" — and a test that meant to prove a wake happened then proves nothing.
static inline void spin_delay(u64 n) {
    static volatile u64 sink;
    for (u64 i = 0; i < n; i++) {
        sink = i;
    }
}

// Spin for a wall-clock duration. `spin_delay` counts iterations, which says
// nothing about how long that takes; a test that needs "longer than the other
// thread's timeout" needs the clock.
static inline void spin_ms(i64 ms) {
    struct timespec start;
    sys2(SYS_CLOCK_GETTIME, CLOCK_MONOTONIC, &start);
    for (;;) {
        struct timespec now;
        sys2(SYS_CLOCK_GETTIME, CLOCK_MONOTONIC, &now);
        i64 elapsed = (now.tv_sec - start.tv_sec) * 1000 +
                      (now.tv_nsec - start.tv_nsec) / 1000000;
        if (elapsed >= ms) {
            return;
        }
    }
}


static inline int wait_nonzero(volatile u32 *word) {
    for (u64 i = 0; i < SPIN_LIMIT; i++) {
        if (*word != 0) {
            return 0;
        }
    }
    return -1;
}

static inline int wait_zero(volatile u32 *word) {
    for (u64 i = 0; i < SPIN_LIMIT; i++) {
        if (*word == 0) {
            return 0;
        }
    }
    return -1;
}

// `clone` and `clone3`. Both are assembly shims (see `shims_aarch64.s`): the
// child resumes in the caller's frame on a *different* stack, so a C wrapper
// would read garbage from any spilled local. The child calls `fn(arg)` on the new
// stack and never returns; the parent gets the tid.
//
// `stack` is the top of the child's stack for `clone`, and the base for `clone3`,
// which takes a size as well. The `_flags` forms take the flag word, which is what
// a fixture that wants to vary it (say, to leave out `CLONE_CHILD_SETTID`) uses.
i64 clone_thread_flags(void *stack, u32 *parent_tid, u32 *child_tid,
                       void (*fn)(void *), void *arg, u64 flags);
// The same, plus the child's thread pointer for `CLONE_SETTLS`. `clone` takes it
// in x3, before `child_tid` in x4 — aarch64's order, not x86_64's.
i64 clone_thread_tls(void *stack, u32 *parent_tid, u32 *child_tid,
                     void (*fn)(void *), void *arg, u64 flags, void *tls);
i64 clone3_thread_flags(void *stack, u64 size, u32 *parent_tid, u32 *child_tid,
                        void (*fn)(void *), void *arg, u64 flags);

#define clone_thread(stack, parent, child, fn, arg)                             \
    clone_thread_flags((stack), (parent), (child), (fn), (arg),                 \
                       CLONE_THREAD_FLAGS)
#define clone3_thread(stack, size, parent, child, fn, arg)                      \
    clone3_thread_flags((stack), (size), (parent), (child), (fn), (arg),        \
                        CLONE_THREAD_FLAGS)

// The `sp` the shim handed the child, captured before `fn` ran. `clone3` names
// the stack as a base plus a size, so a fixture can assert the exact top; a C
// function's own prologue has already moved `sp` by the time it could look.
extern u64 guest_child_sp;

// A relative timeout for the futex calls that would otherwise block forever.
// Every blocking fixture uses one: a broken futex has to fail by name, not hang
// the suite until lit's timeout.
static inline struct timespec futex_deadline(i64 sec) {
    struct timespec ts;
    ts.tv_sec = sec;
    ts.tv_nsec = 0;
    return ts;
}

// The same deadline for `FUTEX_WAIT_BITSET`, which takes an *absolute* time.
// Passing a relative value there is a deadline in 1970, so the wait returns
// ETIMEDOUT immediately and the test proves nothing.
static inline struct timespec futex_deadline_abs(i64 sec) {
    struct timespec ts;
    sys2(SYS_CLOCK_GETTIME, CLOCK_MONOTONIC, &ts);
    ts.tv_sec += sec;
    return ts;
}


static inline i64 futex6(u32 *addr, int op, u32 val, void *timeout, u32 *addr2,
                         u32 val3) {
    return sys6(SYS_FUTEX, (i64)addr, op, val, (i64)timeout, (i64)addr2, val3);
}

static inline i64 futex(u32 *addr, int op, u32 val) {
    return futex6(addr, op, val, 0, 0, 0);
}

static inline i64 futex_wait(u32 *addr, u32 val) {
    return futex(addr, FUTEX_WAIT, val);
}

static inline i64 futex_wake(u32 *addr, u32 n) {
    return futex(addr, FUTEX_WAKE, n);
}

// `FUTEX_WAIT` takes a *relative* timeout; `FUTEX_WAIT_BITSET` takes an absolute
// one. Both are `struct timespec`.
static inline i64 futex_wait_timeout(u32 *addr, u32 val, struct timespec *ts) {
    return futex6(addr, FUTEX_WAIT, val, ts, 0, 0);
}

static inline i64 futex_wait_bitset(u32 *addr, u32 val, struct timespec *ts,
                                    u32 bitset) {
    return futex6(addr, FUTEX_WAIT_BITSET, val, ts, 0, bitset);
}

static inline i64 futex_wake_bitset(u32 *addr, u32 n, u32 bitset) {
    return futex6(addr, FUTEX_WAKE_BITSET, n, 0, 0, bitset);
}

// Wake `addr` until it reports `want` waiters, bounded.
//
// A waiter publishes "I am about to sleep" and then sleeps, so a wake that
// arrives in between finds nothing. Real code re-checks the word and retries;
// so does this, and the bound is what turns a broken wake into a named failure
// instead of a hang.
static inline i64 wake_until(u32 *addr, i64 want) {
    for (int i = 0; i < 100000; i++) {
        i64 n = futex_wake(addr, 1);
        if (n == want) {
            return n;
        }
        spin_delay(1000);
    }
    return -1;
}

// `FUTEX_CMP_REQUEUE` checks `*addr == val3` first, then wakes `n_wake` waiters
// on `addr` and moves `n_move` of the rest to `addr2`.
static inline i64 futex_cmp_requeue(u32 *addr, u32 n_wake, u32 n_move,
                                    u32 *addr2, u32 val3) {
    return futex6(addr, FUTEX_CMP_REQUEUE, n_wake, (void *)(u64)n_move, addr2,
                  val3);
}

static inline i64 tgkill(i64 tgid, i64 tid, int sig) {
    return sys3(SYS_TGKILL, tgid, tid, sig);
}

static inline i64 rt_sigaction(int sig, const struct kernel_sigaction *act,
                               struct kernel_sigaction *old) {
    return sys4(SYS_RT_SIGACTION, sig, act, old, 8);
}

// The entry shim calls this. `stack` is the initial stack pointer: argc, then
// argv, then envp, then the auxv. Fixtures that do not care ignore it.
int guest_main(u64 *stack);

#endif // GUEST_H
