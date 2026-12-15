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
#define SYS_FCNTL 25
#define SYS_IOCTL 29
#define SYS_MKNODAT 33
#define SYS_MKDIRAT 34
#define SYS_UNLINKAT 35
#define SYS_SYMLINKAT 36
#define SYS_LINKAT 37
#define SYS_RENAMEAT 38
#define SYS_STATFS 43
#define SYS_FSTATFS 44
#define SYS_FTRUNCATE 46
#define SYS_FACCESSAT 48
#define SYS_CHDIR 49
#define SYS_FCHDIR 50
#define SYS_FCHMOD 52
#define SYS_FCHMODAT 53
#define SYS_FCHOWNAT 54
#define SYS_FCHOWN 55
#define SYS_OPENAT 56
#define SYS_CLOSE 57
#define SYS_PIPE2 59
#define SYS_LSEEK 62
#define SYS_READ 63
#define SYS_WRITE 64
#define SYS_WRITEV 66
#define SYS_PREAD64 67
#define SYS_PWRITE64 68
#define SYS_PPOLL 73
#define SYS_READLINKAT 78
#define SYS_NEWFSTATAT 79
#define SYS_FSTAT 80
#define SYS_FSYNC 82
#define SYS_FDATASYNC 83
#define SYS_UTIMENSAT 88
#define SYS_EXIT 93
#define SYS_EXIT_GROUP 94
#define SYS_SET_TID_ADDRESS 96
#define SYS_FUTEX 98
#define SYS_SET_ROBUST_LIST 99
#define SYS_GET_ROBUST_LIST 100
#define SYS_NANOSLEEP 101
#define SYS_CLOCK_GETTIME 113
#define SYS_CLOCK_GETRES 114
#define SYS_CLOCK_NANOSLEEP 115
#define SYS_SCHED_GETAFFINITY 123
#define SYS_SCHED_YIELD 124
#define SYS_KILL 129
#define SYS_TGKILL 131
#define SYS_SIGALTSTACK 132
#define SYS_RT_SIGACTION 134
#define SYS_RT_SIGPROCMASK 135
#define SYS_RT_SIGRETURN 139
#define SYS_TIMES 153
#define SYS_GETPGID 155
#define SYS_GETSID 156
#define SYS_SETSID 157
#define SYS_GETGROUPS 158
#define SYS_UNAME 160
#define SYS_GETRUSAGE 165
#define SYS_UMASK 166
#define SYS_PRCTL 167
#define SYS_GETTIMEOFDAY 169
#define SYS_GETPID 172
#define SYS_GETPPID 173
#define SYS_GETUID 174
#define SYS_GETEUID 175
#define SYS_GETGID 176
#define SYS_GETEGID 177
#define SYS_GETTID 178
#define SYS_SYSINFO 179
#define SYS_BRK 214
#define SYS_MUNMAP 215
#define SYS_CLONE 220
#define SYS_EXECVE 221
#define SYS_MMAP 222
#define SYS_MPROTECT 226
#define SYS_WAIT4 260
#define SYS_PRLIMIT64 261
#define SYS_RENAMEAT2 276
#define SYS_GETRANDOM 278
#define SYS_MEMBARRIER 283
#define SYS_STATX 291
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

// `AT_*` flags.
#define AT_FDCWD (-100)
#define AT_SYMLINK_NOFOLLOW 0x100
#define AT_REMOVEDIR 0x200
#define AT_EACCESS 0x200
#define AT_SYMLINK_FOLLOW 0x400
#define AT_NO_AUTOMOUNT 0x800
#define AT_EMPTY_PATH 0x1000

// asm-generic `ioctl` requests (aarch64 and riscv64 share these literals).
#define TCGETS 0x5401
#define TCSETS 0x5402
#define TCGETS2 0x802A

// `st_mode`'s file-type bits, the same values as the kernel's `S_IF*`.
#define S_IFMT 0170000
#define S_IFREG 0100000
#define S_IFLNK 0120000

// `statx`'s `stx_mask` bits.
#define STATX_TYPE 0x1
#define STATX_MODE 0x2
#define STATX_INO 0x100
#define STATX_SIZE 0x200
#define STATX_BLOCKS 0x400
#define STATX_BASIC_STATS 0x7ff
#define STATX_BTIME 0x800

// Linux's `c_cflag`/`c_lflag` bits the termios check reads: the positions
// differ from Darwin's, which is what a pass-through would get wrong.
#define LINUX_CS8 0x30
#define LINUX_ISIG 0x1
#define LINUX_ONLCR 0x4

// `renameat2` flags.
#define RENAME_NOREPLACE 1
#define RENAME_EXCHANGE 2

// `faccessat` mode bits.
#define F_OK 0
#define X_OK 1
#define W_OK 2
#define R_OK 4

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
#define FUTEX_CMP_REQUEUE 4
#define FUTEX_WAKE_OP 5
#define FUTEX_WAIT_BITSET 9
#define FUTEX_WAKE_BITSET 10
// The priority-inheritance ops, which cold runs as their non-PI equivalents.
#define FUTEX_LOCK_PI 6
#define FUTEX_UNLOCK_PI 7
#define FUTEX_TRYLOCK_PI 8
#define FUTEX_WAIT_REQUEUE_PI 11
#define FUTEX_CMP_REQUEUE_PI 12
// Orthogonal flag bits in the op word.
#define FUTEX_PRIVATE_FLAG 128
#define FUTEX_CLOCK_REALTIME 256
// The bitset that matches every waiter, which is what a plain `FUTEX_WAIT`
// implies.
#define FUTEX_BITSET_MATCH_ANY 0xffffffff

// `FUTEX_WAKE_OP`'s `val3`: the op, the comparison, the op's argument and the
// comparison's argument, packed into one word.
#define FUTEX_OP_SET 0
#define FUTEX_OP_ADD 1
#define FUTEX_OP_OR 2
#define FUTEX_OP_ANDN 3
#define FUTEX_OP_XOR 4
#define FUTEX_OP_CMP_EQ 0
#define FUTEX_OP_CMP_NE 1
#define FUTEX_OP_CMP_LT 2
#define FUTEX_OP_CMP_LE 3
#define FUTEX_OP_CMP_GT 4
#define FUTEX_OP_CMP_GE 5
#define FUTEX_OP(op, oparg, cmp, cmparg)                                       \
    ((((op) & 0xf) << 28) | (((cmp) & 0xf) << 24) | (((oparg) & 0xfff) << 12) | \
     ((cmparg) & 0xfff))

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
#define ENOENT 2
#define ENOEXEC 8
#define EACCES 13
#define ESRCH 3
#define EINVAL 22
#define ENOSYS 38
#define ENOTTY 25
#define EAGAIN 11
#define ENOMEM 12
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

// Linux aarch64's `struct stat`, 128 bytes. The whole thing, not just the
// fields a fixture reads: `fstat` writes all of it, and a short struct is a
// buffer overflow that lands on whatever the compiler put next.
struct linux_stat {
    u64 st_dev;
    u64 st_ino;
    u32 st_mode;
    u32 st_nlink;
    u32 st_uid;
    u32 st_gid;
    u64 st_rdev;
    u64 __pad1;
    i64 st_size;
    u32 st_blksize;
    u32 __pad2;
    i64 st_blocks;
    i64 st_atim[2];
    i64 st_mtim[2];
    i64 st_ctim[2];
    u32 __unused4;
    u32 __unused5;
};

// A `statx_timestamp`: `{ i64 tv_sec; u32 tv_nsec; i32 reserved }`, 16 bytes.
struct statx_timestamp {
    i64 tv_sec;
    u32 tv_nsec;
    u32 __reserved;
};

// Linux's `struct statx`, 256 bytes, asm-generic layout.
struct linux_statx {
    u32 stx_mask;
    u32 stx_blksize;
    u64 stx_attributes;
    u32 stx_nlink;
    u32 stx_uid;
    u32 stx_gid;
    u16 stx_mode;
    u16 __spare0;
    u64 stx_ino;
    u64 stx_size;
    u64 stx_blocks;
    u64 stx_attributes_mask;
    struct statx_timestamp stx_atime;
    struct statx_timestamp stx_btime;
    struct statx_timestamp stx_ctime;
    struct statx_timestamp stx_mtime;
    u32 stx_rdev_major;
    u32 stx_rdev_minor;
    u32 stx_dev_major;
    u32 stx_dev_minor;
    u64 __spare2[14];
};

// Linux aarch64's `struct termios` (glibc's NCCS=32 layout), 60 bytes.
struct linux_termios {
    u32 c_iflag;
    u32 c_oflag;
    u32 c_cflag;
    u32 c_lflag;
    u8 c_line;
    u8 c_cc[32];
    u32 c_ispeed;
    u32 c_ospeed;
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

// `fork`, which aarch64 spells `clone(SIGCHLD, 0)`: no `CLONE_VM`, so the child
// gets its own address space. Unlike a thread `clone` the child resumes in the
// *caller's* frame on the caller's stack, which is exactly what `fork` means, so
// a C wrapper is safe here where `clone_thread_tls` has to be assembly.
static inline i64 sys_fork(void) { return sys5(SYS_CLONE, 17, 0, 0, 0, 0); }

// `wait4`. `status` is the raw `wstatus`; `rusage` may be NULL.
static inline i64 sys_wait4(i64 pid, int *status, int options, void *rusage) {
    return sys4(SYS_WAIT4, pid, status, options, rusage);
}

// `wstatus` decoding, which is the same on Linux and Darwin.
#define WIFEXITED(s) (((s) & 0x7f) == 0)
#define WEXITSTATUS(s) (((s) >> 8) & 0xff)

static inline void *mmap_anon(u64 len) {
    return (void *)sys6(SYS_MMAP, 0, (i64)len, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
}

// Linux's `CLOCK_MONOTONIC`, which is what the absolute futex deadlines and
// `spin_until` measure against. The rest are here because the ids are the
// guest's, not the host's: `CLOCK_MONOTONIC` is 1 on Linux and 6 on Darwin, so a
// fixture that checks the translation has to name the Linux numbers.
#define CLOCK_REALTIME 0
#define CLOCK_MONOTONIC 1
#define CLOCK_PROCESS_CPUTIME_ID 2
#define CLOCK_THREAD_CPUTIME_ID 3
#define CLOCK_MONOTONIC_RAW 4
#define CLOCK_REALTIME_COARSE 5
#define CLOCK_MONOTONIC_COARSE 6
#define CLOCK_BOOTTIME 7

struct timespec {
    i64 tv_sec;
    i64 tv_nsec;
};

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
// The same, plus the child's thread pointer, which `clone3` names as a field of
// `struct clone_args` rather than in a register.
i64 clone3_thread_tls(void *stack, u64 size, u32 *parent_tid, u32 *child_tid,
                      void (*fn)(void *), void *arg, u64 flags, void *tls);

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

// The stack every thread fixture gives a child. Far more than any of them uses;
// what matters is that it is mapped and that its top is known.
#define GUEST_STACK_SIZE (64 * 1024)
#define GUEST_STACK_WORDS (GUEST_STACK_SIZE / 8)

// The descriptor `execpipe.c` moves the pipe's write end to before it execs
// `execwriter.c`, which writes there. Not one of the standard three, so the
// exec'd image can only reach it if cold carried the guest's numbering across.
#define EXEC_PIPE_FD 7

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
//
// This only works because `clock_gettime` honours the clock id: a monotonic
// deadline measured against the realtime clock is decades in the future, and the
// wait would never fire. `clocks.c` is the fixture that pins that.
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

static inline i64 futex_wake(u32 *addr, u32 n) {
    return futex6(addr, FUTEX_WAKE, n, 0, 0, 0);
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

// How long any wait in these fixtures is willing to block before it calls the
// wake it is waiting for lost. Every wait here is for a thread that is already
// running, so the honest answer is microseconds; two seconds is a safety net
// that fails by name instead of hanging the suite.
#define WAIT_SECONDS 2

// Sleep for `ms` without spinning.
//
// A `FUTEX_WAIT` on a word nothing ever wakes, with a timeout: the thread is
// asleep for the whole duration instead of burning the core the thread it is
// waiting for needs. `spin_until` is the opposite trade, for the one case where
// the guest has to stay in guest code.
static inline void sleep_ms(i64 ms) {
    static u32 never_woken;
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000;
    futex_wait_timeout(&never_woken, 0, &ts);
}

// Spin in guest code until `*word != 0`, or return -1 after `ms` of wall clock.
//
// A spin rather than a futex wait because the guest must stay in guest code: a
// signal aimed at a thread that is inside a syscall is parked until that
// thread's next trap, so a waiter would never see it. The clock is read once
// every `SPIN_CLOCK_STRIDE` iterations — one `clock_gettime` per iteration
// would turn the spin into a syscall loop, which is the thing this must not be.
#define SPIN_CLOCK_STRIDE (1UL << 16)

static inline int spin_until(volatile u32 *word, i64 ms) {
    struct timespec start;
    sys2(SYS_CLOCK_GETTIME, CLOCK_MONOTONIC, &start);
    for (u64 i = 0;; i++) {
        if (*word != 0) {
            return 0;
        }
        if ((i & (SPIN_CLOCK_STRIDE - 1)) != 0) {
            continue;
        }
        struct timespec now;
        sys2(SYS_CLOCK_GETTIME, CLOCK_MONOTONIC, &now);
        i64 elapsed = (now.tv_sec - start.tv_sec) * 1000 +
                      (now.tv_nsec - start.tv_nsec) / 1000000;
        if (elapsed >= ms) {
            return -1;
        }
    }
}

// Store `v` and wake whoever is asleep on the word.
//
// The barrier is what makes the store visible before the wake: a waiter that
// woke and read a stale value would sleep again and never be woken a second
// time. Every guest-side publisher in these fixtures goes through this, because
// `wait_nonzero` sleeps rather than spinning and a bare store would never wake
// it.
static inline void publish(volatile u32 *word, u32 v) {
    *word = v;
    __asm__ volatile("dmb ish" ::: "memory");
    futex_wake((u32 *)word, 1);
}

// Sleep until `*word` is nonzero, or return -1 if the deadline passes first.
//
// A futex wait, not a spin: `FUTEX_WAIT` re-checks the value under the same lock
// the wake takes, so a wake that lands between the check and the sleep is not
// lost.
//
// A *relative* timeout, not `FUTEX_WAIT_BITSET`'s absolute one. Both work now
// that `clock_gettime` honours the clock id, but a relative timeout is one
// syscall fewer on the path every blocking fixture takes, and the absolute form
// is covered where it matters: `clocks.c` and `futexbitset.c`.
static inline int wait_nonzero(volatile u32 *word) {
    for (;;) {
        u32 seen = *word;
        if (seen != 0) {
            return 0;
        }
        struct timespec ts = futex_deadline(WAIT_SECONDS);
        i64 r = futex_wait_timeout((u32 *)word, seen, &ts);
        if (r == 0 || (failed(r) && err(r) == EAGAIN)) {
            continue;
        }
        return -1;
    }
}

// The same for the clear-on-exit word `CLONE_CHILD_CLEARTID` names, which the
// kernel zeroes and futex-wakes when the thread exits.
static inline int wait_zero(volatile u32 *word) {
    for (;;) {
        u32 seen = *word;
        if (seen == 0) {
            return 0;
        }
        struct timespec ts = futex_deadline(WAIT_SECONDS);
        i64 r = futex_wait_timeout((u32 *)word, seen, &ts);
        if (r == 0 || (failed(r) && err(r) == EAGAIN)) {
            continue;
        }
        return -1;
    }
}

// Retry a futex op until it reports `want` waiters, bounded.
//
// A waiter publishes "I am about to sleep" and then sleeps, so an op that
// arrives in between finds nothing. Real code re-checks the word and retries;
// so does this. The window is the handful of instructions between the waiter's
// publish and its `FUTEX_WAIT`, so the first retry almost always succeeds — and
// the delay between retries is a sleep, not a spin, because the thread being
// waited for needs the core more than this one does.
#define WAKE_RETRIES 100

static inline i64 retry_futex6(u32 *addr, int op, u32 val, void *timeout,
                               u32 *addr2, u32 val3, i64 want) {
    i64 got = 0;
    for (int i = 0; i < WAKE_RETRIES; i++) {
        got = futex6(addr, op, val, timeout, addr2, val3);
        if (got == want) {
            break;
        }
        sleep_ms(1);
    }
    return got;
}

static inline i64 wake_until(u32 *addr, i64 want) {
    return retry_futex6(addr, FUTEX_WAKE, 1, 0, 0, 0, want);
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
