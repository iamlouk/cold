//! What the loader does while the guest runs.
//!
//! `load.rs` gets the guest to its entry point; this module is everything after
//! that. It is split the way Linux splits it: `Process` holds what every thread
//! shares — the `dlopen` state, the guest's file descriptors, its `brk` heap, its
//! signal actions — and `Thread` holds what each thread owns, which is the
//! signal mask, the pending set, the alternate stack and the handler frame.
//!
//! The runtime exists before the guest does. `apply_irelative` calls ifunc
//! resolvers, which are guest code and may syscall, so `runtime` creates an
//! empty one on first use and `Process::start` fills it in.
//!
//! The syscall table is the other half: a Linux syscall arrives from the SIGTRAP
//! handler (native) or the interpreter's `ecall` hook (rv64), and leaves as a
//! Darwin one. A syscall that can block does not perform its host call here: it
//! returns a `BlockingOp` so the caller can drop the runtime lock first.
//!
//! A guest thread is a host thread. `clone` is emulated inside the SIGTRAP
//! handler, but `pthread_create` is not async-signal-safe, so the handler jumps
//! out to `run_guest_body`, which creates the thread in ordinary context and
//! jumps back. `exit` ends one thread and `exit_group` ends the process.
//!
//! This file is the hub: `Process`, `Thread`, the runtime lock, the trap
//! handler, and the numeric constants every other part reads. The rest is split
//! by what owns the state — `syscall` the translation table and the descriptor
//! table, `signal` the handlers and the frame layout, `thread` `clone` and
//! the thread pointer, `dlopen` the `dlfcn` hook, `native` the symbols cold
//! implements itself.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::ffi::c_void;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, TryLockError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::aarch64;
use crate::arch::ArchKind;
use crate::elf::PAGE_SIZE;
use crate::load::{
    apply_ifuncs, build_initial_stack, find_image, find_library, init_functions, leak_str,
    load_needed, patch_and_seal, read_leaked, relocate, EnvSpec, ExecSpec, Image, PendingIfunc,
    Scope, STACK_SIZE,
};
use crate::rtld::{build_link_map, global, linkmap, setup_rtld_global, sym_addr};
use crate::mem::{HostMem, Mem, MAP_ANONYMOUS, PROT_EXEC, PROT_WRITE};
use crate::sys;
use crate::sys::HostThread;

#[cfg(feature = "rv64")]
use simrv64i::cpu::{EcallOutcome, SyscallHandler, CPU};
#[cfg(feature = "rv64")]
use simrv64i::insts::{Error as InterpError, REG_SP, REG_TP};
#[cfg(feature = "rv64")]
use simrv64i::Memory;

// The guest-running half is split by what owns the state, not by size. These
// five reach back through `super::*`, so what they define has to be visible
// here; `pub(crate)` is the widest that needs to be.
mod dlopen;
mod fs;
mod native;

pub use fs::{FsMode, FsRoot};
mod signal;
mod syscall;
mod thread;

pub(crate) use dlopen::*;
pub(crate) use native::*;
pub(crate) use signal::*;
pub(crate) use syscall::*;
pub(crate) use thread::*;

// Linux aarch64 syscall numbers (asm-generic table, shared with riscv64).
pub(crate) const LINUX_SYS_GETCWD: u64 = 17;
pub(crate) const LINUX_SYS_EVENTFD2: u64 = 19;
pub(crate) const LINUX_SYS_EPOLL_CREATE1: u64 = 20;
pub(crate) const LINUX_SYS_EPOLL_CTL: u64 = 21;
pub(crate) const LINUX_SYS_EPOLL_PWAIT: u64 = 22;
pub(crate) const LINUX_SYS_DUP: u64 = 23;
pub(crate) const LINUX_SYS_DUP3: u64 = 24;
pub(crate) const LINUX_SYS_FCNTL: u64 = 25;
pub(crate) const LINUX_SYS_IOCTL: u64 = 29;
pub(crate) const LINUX_SYS_MKNODAT: u64 = 33;
pub(crate) const LINUX_SYS_MKDIRAT: u64 = 34;
pub(crate) const LINUX_SYS_UNLINKAT: u64 = 35;
pub(crate) const LINUX_SYS_SYMLINKAT: u64 = 36;
pub(crate) const LINUX_SYS_LINKAT: u64 = 37;
pub(crate) const LINUX_SYS_RENAMEAT: u64 = 38;
pub(crate) const LINUX_SYS_STATFS: u64 = 43;
pub(crate) const LINUX_SYS_FSTATFS: u64 = 44;
pub(crate) const LINUX_SYS_FTRUNCATE: u64 = 46;
pub(crate) const LINUX_SYS_FACCESSAT: u64 = 48;
pub(crate) const LINUX_SYS_CHDIR: u64 = 49;
pub(crate) const LINUX_SYS_FCHDIR: u64 = 50;
pub(crate) const LINUX_SYS_FCHMOD: u64 = 52;
pub(crate) const LINUX_SYS_FCHMODAT: u64 = 53;
pub(crate) const LINUX_SYS_FCHOWNAT: u64 = 54;
pub(crate) const LINUX_SYS_FCHOWN: u64 = 55;
pub(crate) const LINUX_SYS_OPENAT: u64 = 56;
pub(crate) const LINUX_SYS_CLOSE: u64 = 57;
pub(crate) const LINUX_SYS_PIPE2: u64 = 59;
pub(crate) const LINUX_SYS_GETDENTS64: u64 = 61;
pub(crate) const LINUX_SYS_LSEEK: u64 = 62;
pub(crate) const LINUX_SYS_READ: u64 = 63;
pub(crate) const LINUX_SYS_WRITE: u64 = 64;
pub(crate) const LINUX_SYS_WRITEV: u64 = 66;
pub(crate) const LINUX_SYS_PREAD64: u64 = 67;
pub(crate) const LINUX_SYS_PWRITE64: u64 = 68;
pub(crate) const LINUX_SYS_PPOLL: u64 = 73;
pub(crate) const LINUX_SYS_READLINKAT: u64 = 78;
pub(crate) const LINUX_SYS_NEWFSTATAT: u64 = 79;
pub(crate) const LINUX_SYS_FSTAT: u64 = 80;
pub(crate) const LINUX_SYS_FSYNC: u64 = 82;
pub(crate) const LINUX_SYS_FDATASYNC: u64 = 83;
pub(crate) const LINUX_SYS_UTIMENSAT: u64 = 88;
pub(crate) const LINUX_SYS_EXIT: u64 = 93;
pub(crate) const LINUX_SYS_EXIT_GROUP: u64 = 94;
pub(crate) const LINUX_SYS_SET_TID_ADDRESS: u64 = 96;
pub(crate) const LINUX_SYS_FUTEX: u64 = 98;
pub(crate) const LINUX_SYS_SET_ROBUST_LIST: u64 = 99;
pub(crate) const LINUX_SYS_NANOSLEEP: u64 = 101;
pub(crate) const LINUX_SYS_CLOCK_GETTIME: u64 = 113;
pub(crate) const LINUX_SYS_CLOCK_GETRES: u64 = 114;
pub(crate) const LINUX_SYS_CLOCK_NANOSLEEP: u64 = 115;
pub(crate) const LINUX_SYS_SCHED_GETAFFINITY: u64 = 123;
pub(crate) const LINUX_SYS_SCHED_YIELD: u64 = 124;
pub(crate) const LINUX_SYS_KILL: u64 = 129;
pub(crate) const LINUX_SYS_TGKILL: u64 = 131;
pub(crate) const LINUX_SYS_SIGALTSTACK: u64 = 132;
pub(crate) const LINUX_SYS_RT_SIGACTION: u64 = 134;
pub(crate) const LINUX_SYS_RT_SIGPROCMASK: u64 = 135;
pub(crate) const LINUX_SYS_RT_SIGRETURN: u64 = 139;
pub(crate) const LINUX_SYS_TIMES: u64 = 153;
pub(crate) const LINUX_SYS_SETPGID: u64 = 154;
pub(crate) const LINUX_SYS_GETPGID: u64 = 155;
pub(crate) const LINUX_SYS_GETSID: u64 = 156;
pub(crate) const LINUX_SYS_SETSID: u64 = 157;
pub(crate) const LINUX_SYS_UNAME: u64 = 160;
pub(crate) const LINUX_SYS_GETRUSAGE: u64 = 165;
pub(crate) const LINUX_SYS_UMASK: u64 = 166;
pub(crate) const LINUX_SYS_PRCTL: u64 = 167;
pub(crate) const LINUX_SYS_GETTIMEOFDAY: u64 = 169;
pub(crate) const LINUX_SYS_GETPID: u64 = 172;
pub(crate) const LINUX_SYS_GETPPID: u64 = 173;
pub(crate) const LINUX_SYS_GETUID: u64 = 174;
pub(crate) const LINUX_SYS_GETEUID: u64 = 175;
pub(crate) const LINUX_SYS_GETGID: u64 = 176;
pub(crate) const LINUX_SYS_GETEGID: u64 = 177;
pub(crate) const LINUX_SYS_GETTID: u64 = 178;
pub(crate) const LINUX_SYS_SYSINFO: u64 = 179;
pub(crate) const LINUX_SYS_BRK: u64 = 214;
pub(crate) const LINUX_SYS_MUNMAP: u64 = 215;
pub(crate) const LINUX_SYS_CLONE: u64 = 220;
pub(crate) const LINUX_SYS_EXECVE: u64 = 221;
pub(crate) const LINUX_SYS_MMAP: u64 = 222;
pub(crate) const LINUX_SYS_MPROTECT: u64 = 226;
pub(crate) const LINUX_SYS_MADVISE: u64 = 233;
pub(crate) const LINUX_SYS_WAIT4: u64 = 260;
pub(crate) const LINUX_SYS_EXECVEAT: u64 = 281;

// Linux `wait4` option bits. `WNOHANG` and `WUNTRACED` agree with Darwin's;
// `WCONTINUED` is 8 here and 0x10 there, so the flags are mapped by name.
pub(crate) const LINUX_WNOHANG: i32 = 1;
pub(crate) const LINUX_WUNTRACED: i32 = 2;
pub(crate) const LINUX_WCONTINUED: i32 = 8;
pub(crate) const LINUX_SYS_PRLIMIT64: u64 = 261;
pub(crate) const LINUX_SYS_RENAMEAT2: u64 = 276;
pub(crate) const LINUX_SYS_GETRANDOM: u64 = 278;
pub(crate) const LINUX_SYS_MEMBARRIER: u64 = 283;
/// `rseq`: register a restartable-sequences area. glibc calls it from every new
/// thread and treats a failed registration as fatal rather than falling back, so
/// a loader that does not implement it cannot start a thread at all.
pub(crate) const LINUX_SYS_RSEQ: u64 = 293;
/// `struct rseq`'s size, which is also its required alignment. The kernel
/// refuses any other length, and a guest uses that refusal to tell a real
/// implementation from a stub.
pub(crate) const RSEQ_SIZE: u64 = 32;
/// `RSEQ_FLAG_UNREGISTER`: the only flag Linux defines.
pub(crate) const RSEQ_FLAG_UNREGISTER: u64 = 1;
pub(crate) const LINUX_SYS_CLONE3: u64 = 435;

// Linux `madvise` advice numbers. They agree with Darwin's up to
// `MADV_DONTNEED` and diverge after it (`MADV_FREE` is 8 here, 5 on Darwin), so
// `translate` maps them by name rather than passing them through.
pub(crate) const LINUX_MADV_NORMAL: u64 = 0;
pub(crate) const LINUX_MADV_RANDOM: u64 = 1;
pub(crate) const LINUX_MADV_SEQUENTIAL: u64 = 2;
pub(crate) const LINUX_MADV_WILLNEED: u64 = 3;
pub(crate) const LINUX_MADV_DONTNEED: u64 = 4;
pub(crate) const LINUX_MADV_FREE: u64 = 8;

// Linux errno values. Only the ones cold names are here: `guest_errno` passes
// every other Darwin number through unchanged, because the two systems agree on
// it.
pub(crate) const LINUX_EPERM: u64 = 1;
pub(crate) const LINUX_E2BIG: u64 = 7;
pub(crate) const LINUX_ENOEXEC: u64 = 8;
pub(crate) const LINUX_EACCES: u64 = 13;
pub(crate) const LINUX_ENOTDIR: u64 = 20;
pub(crate) const LINUX_ERANGE: u64 = 34;
pub(crate) const LINUX_ESRCH: u64 = 3;
pub(crate) const LINUX_EBADF: u64 = 9;
pub(crate) const LINUX_EAGAIN: u64 = 11;
pub(crate) const LINUX_ENOMEM: u64 = 12;
pub(crate) const LINUX_EMFILE: u64 = 24;
pub(crate) const LINUX_EFAULT: u64 = 14;
pub(crate) const LINUX_EINVAL: u64 = 22;
pub(crate) const LINUX_ENOTTY: u64 = 25;
pub(crate) const LINUX_ENAMETOOLONG: u64 = 36;
pub(crate) const LINUX_ENOSYS: u64 = 38;
pub(crate) const LINUX_ENOTEMPTY: u64 = 39;
pub(crate) const LINUX_ELOOP: u64 = 40;
pub(crate) const LINUX_EOVERFLOW: u64 = 75;
pub(crate) const LINUX_ESTALE: u64 = 116;
pub(crate) const LINUX_EDQUOT: u64 = 122;
pub(crate) const LINUX_ETIMEDOUT: u64 = 110;
pub(crate) const LINUX_EEXIST: u64 = 17;
pub(crate) const LINUX_EINTR: u64 = 4;

// `futex` operations. The low seven bits are the command; the flags above them
// are orthogonal, which is why `futex_cmd` masks rather than matches.
pub(crate) const FUTEX_WAIT: u32 = 0;
pub(crate) const FUTEX_WAKE: u32 = 1;
pub(crate) const FUTEX_REQUEUE: u32 = 3;
pub(crate) const FUTEX_CMP_REQUEUE: u32 = 4;
pub(crate) const FUTEX_WAKE_OP: u32 = 5;
pub(crate) const FUTEX_WAIT_BITSET: u32 = 9;
pub(crate) const FUTEX_WAKE_BITSET: u32 = 10;
pub(crate) const FUTEX_CMD_MASK: u64 = 0x7f;
pub(crate) const FUTEX_CLOCK_REALTIME: u64 = 256;
/// `FUTEX_WAIT` and `FUTEX_WAKE` are the bitset forms with every bit set.
pub(crate) const FUTEX_BITSET_MATCH_ANY: u32 = 0xffff_ffff;

// The Darwin numbers that differ from the Linux ones above. Everything not
// listed is the same number on both, which is why `guest_errno` can default to
// the identity.
pub(crate) const DARWIN_EAGAIN: i32 = 35;
pub(crate) const DARWIN_ELOOP: i32 = 62;
pub(crate) const DARWIN_ENAMETOOLONG: i32 = 63;
pub(crate) const DARWIN_ENOTEMPTY: i32 = 66;
pub(crate) const DARWIN_EDQUOT: i32 = 69;
pub(crate) const DARWIN_ESTALE: i32 = 70;
pub(crate) const DARWIN_ENOSYS: i32 = 78;
pub(crate) const DARWIN_EOVERFLOW: i32 = 84;

// Linux `O_*` bits. Darwin's are different for every one of them, so
// `host_open_flags` translates by name rather than by value.
pub(crate) const LINUX_O_ACCMODE: u64 = 0o3;
pub(crate) const LINUX_O_WRONLY: u64 = 0o1;
pub(crate) const LINUX_O_RDWR: u64 = 0o2;
pub(crate) const LINUX_O_CREAT: u64 = 0o100;
pub(crate) const LINUX_O_EXCL: u64 = 0o200;
pub(crate) const LINUX_O_TRUNC: u64 = 0o1000;
pub(crate) const LINUX_O_APPEND: u64 = 0o2000;
pub(crate) const LINUX_O_NONBLOCK: u64 = 0o4000;
pub(crate) const LINUX_O_DIRECTORY: u64 = 0o40000;
// aarch64 overrides four of the generic `O_*` values, so these are arm64's and
// not asm-generic's: `O_NOFOLLOW` is 0o100000 here and 0o400000 is
// `O_LARGEFILE`.
pub(crate) const LINUX_O_NOFOLLOW: u64 = 0o100000;
pub(crate) const LINUX_O_CLOEXEC: u64 = 0o2000000;

// Linux `fcntl` commands. Darwin agrees up to `F_SETFL` and diverges from
// `F_GETOWN` on, so every one is translated by name.
pub(crate) const LINUX_F_DUPFD: u64 = 0;
pub(crate) const LINUX_F_GETFD: u64 = 1;
pub(crate) const LINUX_F_SETFD: u64 = 2;
pub(crate) const LINUX_F_GETFL: u64 = 3;
pub(crate) const LINUX_F_SETFL: u64 = 4;
pub(crate) const LINUX_F_SETOWN: u64 = 8;
pub(crate) const LINUX_F_GETOWN: u64 = 9;
pub(crate) const LINUX_F_DUPFD_CLOEXEC: u64 = 1030;

// Linux aarch64 `ioctl` requests. asm-generic spells these as literals rather
// than `_IOC`-encoded values, so every arch that uses asm-generic — aarch64 and
// riscv64 included — has the same numbers. They could not be measured from the
// sysroot: neither one ships `asm-generic/ioctls.h`.
pub(crate) const LINUX_TIOCGWINSZ: u64 = 0x5413;
pub(crate) const LINUX_FIONREAD: u64 = 0x541B;
pub(crate) const LINUX_FIONBIO: u64 = 0x5421;
pub(crate) const LINUX_FIONCLEX: u64 = 0x5450;
pub(crate) const LINUX_FIOCLEX: u64 = 0x5451;

// Linux `AT_*` flags. Darwin's differ for every one cold uses, so they are
// translated by name.
pub(crate) const LINUX_AT_SYMLINK_NOFOLLOW: u64 = 0x100;
pub(crate) const LINUX_AT_REMOVEDIR: u64 = 0x200;
pub(crate) const LINUX_AT_SYMLINK_FOLLOW: u64 = 0x400;

// `renameat2` flags.
pub(crate) const LINUX_RENAME_NOREPLACE: u64 = 1;
pub(crate) const LINUX_RENAME_EXCHANGE: u64 = 2;

/// `utimensat`'s two sentinel `tv_nsec` values.
pub(crate) const LINUX_UTIME_NOW: i64 = 0x3fff_ffff;
pub(crate) const LINUX_UTIME_OMIT: i64 = 0x3fff_fffe;

/// `faccessat`'s mode bits, which are the same numbers on both systems. `F_OK`
/// is zero, so it needs no constant.
pub(crate) const LINUX_R_OK: u64 = 4;
pub(crate) const LINUX_W_OK: u64 = 2;
pub(crate) const LINUX_X_OK: u64 = 1;

/// `clock_nanosleep`'s one flag.
pub(crate) const LINUX_TIMER_ABSTIME: u64 = 1;

/// `getrusage`'s `who` values, which are the same numbers on both systems.
pub(crate) const LINUX_RUSAGE_SELF: u64 = 0;
pub(crate) const LINUX_RUSAGE_CHILDREN: u64 = u64::MAX;
pub(crate) const LINUX_RUSAGE_THREAD: u64 = 1;

/// `prctl` operations cold answers. The rest are `EINVAL`, which is what Linux
/// says for an operation it does not know.
pub(crate) const LINUX_PR_SET_PDEATHSIG: u64 = 1;
pub(crate) const LINUX_PR_GET_PDEATHSIG: u64 = 2;
pub(crate) const LINUX_PR_SET_DUMPABLE: u64 = 4;
pub(crate) const LINUX_PR_GET_DUMPABLE: u64 = 3;
pub(crate) const LINUX_PR_SET_NAME: u64 = 15;
pub(crate) const LINUX_PR_GET_NAME: u64 = 16;
pub(crate) const LINUX_PR_SET_NO_NEW_PRIVS: u64 = 38;
pub(crate) const LINUX_PR_GET_NO_NEW_PRIVS: u64 = 39;
/// `PR_SET_VMA` and its one sub-operation, which glibc's sanitizers use to name
/// a mapping. Nothing to name here.
pub(crate) const LINUX_PR_SET_VMA: u64 = 0x5356_4d41;
pub(crate) const LINUX_PR_SET_VMA_ANON_NAME: u64 = 0;

/// `struct sysinfo` is 112 bytes.
pub(crate) const SYSINFO_SIZE: usize = 112;

/// Linux `struct statfs` is 120 bytes on a 64-bit arch.
pub(crate) const STATFS_SIZE: usize = 120;

/// `struct tms` is four `clock_t`s, 8 bytes each on both systems.
pub(crate) const TMS_SIZE: usize = 32;

/// `struct rusage` is two `timeval`s and fourteen `long`s, 144 bytes, and the
/// field order is the same on both systems.
pub(crate) const RUSAGE_SIZE: usize = 144;

/// `struct pollfd` is `{ int fd; short events; short revents; }` on both
/// systems, and so are the `POLL*` bits.
pub(crate) const POLLFD_SIZE: usize = 8;
/// `POLLNVAL`: the descriptor is not open. The same value on both systems.
pub(crate) const POLLNVAL: i16 = 0x020;

// Linux aarch64 signal numbers cold can deliver. The ones it cannot are
// `SIGTRAP` (its own syscall trap), `SIGSEGV`/`SIGBUS` (its own crash handler),
// and `SIGKILL`/`SIGSTOP`, which no process can catch.
pub(crate) const LINUX_SIGTRAP: u64 = 5;
pub(crate) const LINUX_SIGBUS: u64 = 7;
pub(crate) const LINUX_SIGKILL: u64 = 9;
pub(crate) const LINUX_SIGSEGV: u64 = 11;
pub(crate) const LINUX_SIGSTOP: u64 = 19;
/// `_NSIG`: one past the highest signal number.
pub(crate) const LINUX_NSIG: u64 = 65;

// The `struct sigaction` that `rt_sigaction` takes, which is the *kernel* one,
// not the one glibc's headers declare. 152 bytes: handler, flags, restorer,
// then the 128-byte `sigset_t`. glibc's own `struct sigaction` puts the mask
// second and the flags at 136, and `__libc_sigaction` translates between the
// two before trapping — so a guest that calls `sigaction` never sees this
// layout, and reading the glibc one here silently ignores every `sa_flags` bit.
pub(crate) const SIGACTION_SIZE: usize = 152;
pub(crate) const SIGACTION_HANDLER: u64 = 0;
pub(crate) const SIGACTION_FLAGS: u64 = 8;
pub(crate) const SIGACTION_RESTORER: u64 = 16;
pub(crate) const SIGACTION_MASK: u64 = 24;

/// `stack_t`, measured: 24 bytes, `ss_flags` between the pointer and the size.
pub(crate) const STACK_T_SIZE: usize = 24;
pub(crate) const STACK_T_SP: u64 = 0;
pub(crate) const STACK_T_FLAGS: u64 = 8;
pub(crate) const STACK_T_LEN: u64 = 16;

/// `ss_flags`: the guest's alternate stack is disabled.
pub(crate) const LINUX_SS_DISABLE: u32 = 2;

/// `siginfo_t` is 128 bytes; cold fills the three leading `int`s.
pub(crate) const SIGINFO_SIZE: usize = 128;
/// `si_code` for a signal the process sent itself.
pub(crate) const LINUX_SI_USER: u32 = 0;

// `sa_flags` bits, from the sysroot's `bits/sigaction.h`.
pub(crate) const LINUX_SA_SIGINFO: u64 = 4;
pub(crate) const LINUX_SA_NODEFER: u64 = 0x4000_0000;
pub(crate) const LINUX_SA_RESETHAND: u64 = 0x8000_0000;

// `sigprocmask`'s `how`.
pub(crate) const LINUX_SIG_BLOCK: u64 = 0;
pub(crate) const LINUX_SIG_UNBLOCK: u64 = 1;
pub(crate) const LINUX_SIG_SETMASK: u64 = 2;

// The frame cold builds for a guest handler. Cold builds it and cold reads it
// back, so the layout is cold's own — it is not Linux's `rt_sigframe`, and the
// `ucontext` in it is a zeroed placeholder rather than Linux's.
pub(crate) const SIGFRAME_INFO: u64 = 0;
pub(crate) const SIGFRAME_UCONTEXT: u64 = SIGFRAME_INFO + SIGINFO_SIZE as u64;
pub(crate) const SIGFRAME_REGS: u64 = SIGFRAME_UCONTEXT + SIGINFO_SIZE as u64;
pub(crate) const SIGFRAME_SP: u64 = SIGFRAME_REGS + 31 * 8;
pub(crate) const SIGFRAME_PC: u64 = SIGFRAME_SP + 8;
/// `cpsr`, so the guest's condition flags survive a handler.
pub(crate) const SIGFRAME_PSTATE: u64 = SIGFRAME_PC + 8;
pub(crate) const SIGFRAME_MASK: u64 = SIGFRAME_PSTATE + 8;
pub(crate) const SIGFRAME_SIZE: u64 = SIGFRAME_MASK + 8;
/// The guest's `sp` must be 16-byte aligned at a call, so the frame is too.
pub(crate) const SIGFRAME_ALIGN: u64 = 16;

/// Linux's `AT_FDCWD`. Darwin's is -2, so `host_dirfd` translates it.
pub(crate) const AT_FDCWD: i64 = -100;
/// `AT_EMPTY_PATH`: "the path is empty, stat the descriptor itself".
pub(crate) const LINUX_AT_EMPTY_PATH: u64 = 0x1000;
/// `SEEK_SET`, the same number on both.
pub(crate) const SEEK_SET: i32 = 0;
pub(crate) const SEEK_CUR: i32 = 1;

/// `struct iovec` is `{ void *base; size_t len; }`.
pub(crate) const IOVEC_SIZE: u64 = 16;
/// `struct winsize` is four `unsigned short`s on both systems, so the only
/// thing an `ioctl` has to translate for it is the request number.
pub(crate) const WINSIZE_SIZE: usize = 8;
/// `FIONREAD` and `FIONBIO` take a plain `int`.
pub(crate) const INT_SIZE: usize = 4;
/// A guest cannot make us walk an unbounded iovec array.
pub(crate) const MAX_IOV_COUNT: u64 = 1024;
/// The most entries `execve` will read from an argv or envp array. Linux's own
/// limit is `ARG_MAX` bytes, which this bounds from above.
pub(crate) const MAX_EXEC_ARGS: u64 = 4096;
/// `struct utsname` is six 65-byte fields.
pub(crate) const UTSNAME_FIELD_LEN: usize = 65;
pub(crate) const UTSNAME_FIELDS: usize = 6;

/// Guest heap for `brk()`: one lazily-mapped RW region, bumped on demand.
pub(crate) const GUEST_HEAP_SIZE: usize = 1 << 20;

/// Darwin's `PATH_MAX`. A longer guest path could not be opened anyway, so this
/// is also the point at which `openat` answers `ENAMETOOLONG`.
pub(crate) const GUEST_PATH_MAX: usize = 1024;
/// Room for a guest path plus the `--fs-root` prefix in front of it.
pub(crate) const PATH_BUF: usize = GUEST_PATH_MAX * 2;
/// Linux's default `RLIMIT_NOFILE`. A guest that asks for more descriptors than
/// this gets `EMFILE` rather than an unbounded table.
pub(crate) const MAX_GUEST_FDS: usize = 1024;

pub(crate) const EXIT_UNSUPPORTED_SYSCALL: i32 = 127;
/// The guest executed a `brk` that is not one of our syscall traps.
pub(crate) const EXIT_GUEST_TRAP: i32 = 126;

/// The main thread's tid. Linux gives the main thread the process id, and
/// `Thread::new()` is `const`, so a thread-local stores 0 and
/// [`Thread::tid`] resolves it. `clone` numbers from 2.
pub(crate) const MAIN_TID: u64 = 0;

/// The first tid `clone` hands out. The main thread's tid is the process id, so
/// numbering starts at 2 and [`Process::take_tid`] skips the pid if it ever
/// lands there.
pub(crate) const FIRST_CLONE_TID: u64 = 2;

// `clone` flags. Only the thread case is supported: a `fork` would need a second
// address space, which cold does not have.
pub(crate) const LINUX_CLONE_VM: u64 = 0x100;
pub(crate) const LINUX_CLONE_FS: u64 = 0x200;
pub(crate) const LINUX_CLONE_FILES: u64 = 0x400;
pub(crate) const LINUX_CLONE_SIGHAND: u64 = 0x800;
pub(crate) const LINUX_CLONE_VFORK: u64 = 0x4000;
pub(crate) const LINUX_CLONE_THREAD: u64 = 0x1_0000;
pub(crate) const LINUX_CLONE_SYSVSEM: u64 = 0x4_0000;
pub(crate) const LINUX_CLONE_SETTLS: u64 = 0x8_0000;
pub(crate) const LINUX_CLONE_PARENT_SETTID: u64 = 0x10_0000;
pub(crate) const LINUX_CLONE_CHILD_CLEARTID: u64 = 0x20_0000;
pub(crate) const LINUX_CLONE_CHILD_SETTID: u64 = 0x100_0000;
/// `CLONE_DETACHED` has been a no-op since Linux 2.6.16 — the kernel accepts it
/// and does nothing. musl passes it on every `pthread_create`, so refusing it
/// would make musl report `EAGAIN` for a thread cold could have created.
pub(crate) const LINUX_CLONE_DETACHED: u64 = 0x40_0000;

/// The `clone` flags cold implements. Anything else names a namespace, a
/// process or a tracer, none of which cold can provide, so it is refused rather
/// than silently ignored — a guest asking for `CLONE_NEWPID` must not get a
/// thread and believe it got a pid namespace.
///
/// `CLONE_VFORK` is absent on purpose: it suspends the parent until the child
/// `exec`s, and cold has no `exec`.
pub(crate) const CLONE_SUPPORTED: u64 = LINUX_CLONE_VM
    | LINUX_CLONE_FS
    | LINUX_CLONE_FILES
    | LINUX_CLONE_SIGHAND
    | LINUX_CLONE_THREAD
    | LINUX_CLONE_SYSVSEM
    | LINUX_CLONE_SETTLS
    | LINUX_CLONE_PARENT_SETTID
    | LINUX_CLONE_CHILD_CLEARTID
    | LINUX_CLONE_CHILD_SETTID
    | LINUX_CLONE_DETACHED;

/// `CLONE_VFORK` is absent from [`CLONE_SUPPORTED`] on purpose: it suspends the
/// parent until the child `exec`s, and cold has no `exec`.
const _: () = assert!(CLONE_SUPPORTED & LINUX_CLONE_VFORK == 0);

/// `struct clone_args`: eleven `__aligned_u64` fields, 88 bytes. `clone3` takes
/// a size so the kernel can grow it; cold reads through `stack_size` and refuses
/// a larger struct rather than silently ignoring a field it does not know.
pub(crate) const CLONE_ARGS_SIZE: u64 = 88;
pub(crate) const CLONE_ARGS_FLAGS: u64 = 0;
pub(crate) const CLONE_ARGS_CHILD_TID: u64 = 16;
pub(crate) const CLONE_ARGS_PARENT_TID: u64 = 24;
pub(crate) const CLONE_ARGS_EXIT_SIGNAL: u64 = 32;
pub(crate) const CLONE_ARGS_STACK: u64 = 40;
pub(crate) const CLONE_ARGS_STACK_SIZE: u64 = 48;
/// The child's thread pointer, which `clone3` carries in the struct rather than
/// in a register.
pub(crate) const CLONE_ARGS_TLS: u64 = 56;
/// `CLONE_ARGS_SIZE_VER0`: the smallest `size` the kernel accepts, which covers
/// every field cold reads. A smaller one is `EINVAL` on Linux too.
pub(crate) const CLONE_ARGS_MIN: u64 = 64;

/// Every field cold reads has to sit inside the smallest `size` it accepts, or a
/// guest that passes exactly [`CLONE_ARGS_MIN`] would have cold read past the
/// struct it described.
const _: () = assert!(CLONE_ARGS_TLS + 8 <= CLONE_ARGS_MIN);

/// Set by the loader before running: mirror COLD_DEBUG into a flag the signal
/// handler can read (getenv is not async-signal-safe).
pub(crate) static TRACE_SYSCALLS: AtomicBool = AtomicBool::new(false);

// ---------------------------------------------------------------------------
// The runtime.
// ---------------------------------------------------------------------------

/// One guest file descriptor.
pub(crate) struct HostFd {
    /// The host descriptor the guest's number stands for.
    fd: i32,
    /// Whether closing the guest's copy should close the host's. False for a
    /// descriptor the loader borrowed because `dup` failed: closing it would
    /// take a host descriptor the loader still needs.
    owned: bool,
    /// A directory's listing, read once and handed out a record at a time.
    dir: Option<DirCache>,
}

impl HostFd {
    pub(crate) fn new(fd: i32, owned: bool) -> HostFd {
        HostFd { fd, owned, dir: None }
    }
}

/// A directory listing in Linux `struct linux_dirent64` form, plus how far the
/// guest has read. See [`sys::read_dir`] for why it is a snapshot.
pub(crate) struct DirCache {
    stream: Vec<u8>,
    pos: usize,
}

/// One thread asleep on a futex word.
///
/// The `Mutex`/`Condvar` pair is the host primitive the sleeper actually blocks
/// on, and it is per waiter rather than per word: `FUTEX_WAKE` has to be able to
/// wake exactly one of the threads on a word, and a shared condvar would wake
/// all of them.
///
/// `woken` is the flag `FUTEX_WAKE` sets. It is a `Mutex<bool>` rather than an
/// atomic because the waiter has to check it and then sleep without a gap, which
/// is what the condvar's own lock gives for free.
pub(crate) struct FutexWaiter {
    woken: Mutex<bool>,
    cv: Condvar,
    /// Which `FUTEX_WAIT_BITSET` bitsets this waiter accepts. `FUTEX_WAKE`
    /// matches every bit, so a plain wait is `FUTEX_BITSET_MATCH_ANY`.
    bitset: u32,
}

/// The threads asleep on each futex word, keyed by guest address.
///
/// Guarded by the runtime lock, not a lock of its own. The value check and the
/// enqueue in `FUTEX_WAIT` have to be atomic against `FUTEX_WAKE`, or a wake
/// that lands between them is lost and the waiter sleeps forever; both run under
/// the runtime lock, so that is the lock that makes them atomic. The *sleep*
/// itself is not under it — that is the whole point of [`BlockingOp`].
#[derive(Default)]
pub(crate) struct FutexTable {
    waiters: HashMap<u64, Vec<Arc<FutexWaiter>>>,
}

impl FutexTable {
    /// Put `waiter` to sleep on `addr`. The caller has already checked the word.
    fn enqueue(&mut self, addr: u64, waiter: Arc<FutexWaiter>) {
        self.waiters.entry(addr).or_default().push(waiter);
    }

    /// Wake up to `count` waiters on `addr` whose bitset intersects `bitset`,
    /// and return how many were woken.
    ///
    /// A woken waiter is removed here rather than by the waiter itself: it is
    /// about to be scheduled, and leaving it in the list would let a second
    /// `FUTEX_WAKE` count it twice.
    fn wake(&mut self, addr: u64, count: u32, bitset: u32) -> u32 {
        let Some(list) = self.waiters.get_mut(&addr) else {
            return 0;
        };
        let mut woken = 0;
        let mut i = 0;
        while i < list.len() && woken < count {
            if list[i].bitset & bitset != 0 {
                let waiter = list.remove(i);
                *waiter.woken.lock().unwrap_or_else(|e| e.into_inner()) = true;
                waiter.cv.notify_one();
                woken += 1;
            } else {
                i += 1;
            }
        }
        if list.is_empty() {
            self.waiters.remove(&addr);
        }
        woken
    }

    /// Move up to `count` waiters from `from` to `to`, and return how many moved.
    ///
    /// This is what `pthread_cond_broadcast` uses: the waiters are queued on the
    /// condition variable's own word, and moving them to the mutex's word means
    /// they contend for the mutex instead of all waking to find it taken.
    fn requeue(&mut self, from: u64, to: u64, count: u32) -> u32 {
        let Some(list) = self.waiters.get_mut(&from) else {
            return 0;
        };
        let moved: Vec<Arc<FutexWaiter>> = list.drain(..count.min(list.len() as u32) as usize).collect();
        if list.is_empty() {
            self.waiters.remove(&from);
        }
        let n = moved.len() as u32;
        if n > 0 {
            self.waiters.entry(to).or_default().extend(moved);
        }
        n
    }

    /// Drop a waiter that is leaving `FUTEX_WAIT` on its own — it timed out, or
    /// a signal interrupted it. A waiter `wake` already removed is not here, and
    /// that is not an error.
    fn remove(&mut self, addr: u64, waiter: &Arc<FutexWaiter>) {
        let Some(list) = self.waiters.get_mut(&addr) else {
            return;
        };
        if let Some(i) = list.iter().position(|w| Arc::ptr_eq(w, waiter)) {
            list.remove(i);
        }
        if list.is_empty() {
            self.waiters.remove(&addr);
        }
    }
}

/// The half of the loader's state that every thread shares.
///
/// There is exactly one of these: the one behind [`RUNTIME`]. `Process::new`
/// builds a *value* that `run_guest` moves into it, which is not a second
/// runtime — the loader's state is not known until relocation is done, but the
/// runtime has to exist before the first ifunc resolver runs, so the two cannot
/// be the same moment. [`Process::start`] is that handover.
///
/// `dlopen` extends the image list and builds new symbol scopes after the guest
/// has started, so none of this can stay a local in `load()`. It sits behind a
/// mutex because the trap handler is the only way in: the guest calls a stub,
/// the stub traps, and the handler runs the loader on the guest's behalf.
///
/// The lock is never held while guest code runs (a resolver, an initialiser):
/// that code may itself call `dlopen`, and the handler would deadlock on a lock
/// it already holds.
///
/// What is *not* here is anything Linux keeps per thread — the signal mask, the
/// pending set, the alternate stack, the handler frame, the thread pointer.
/// Those live in [`Thread`], because a guest with two threads has two of each
/// and only one of this. [`Process::tp`] is the exception that proves it: the
/// main thread's pointer, which every thread that did not ask for its own
/// shares.
pub(crate) struct Process {
    images: Vec<Image>,
    /// The global scope: the images the guest started with. `RTLD_LOCAL` means
    /// a `dlopen` never adds to it, so it is built once and never changes.
    global: Scope,
    /// How many images the guest started with; the rest were `dlopen`ed.
    global_len: usize,
    dirs: Vec<PathBuf>,
    root: PathBuf,
    /// The main thread's thread pointer, which is the process's: the base of the
    /// one TLS region `setup_tls_region` built. A `clone` child's is in its own
    /// [`Thread::tp`]; this is what the main thread and every child that did not
    /// ask for `CLONE_SETTLS` read.
    tp: u64,
    /// The initial `sp`, so an initialiser can be called with the same
    /// `(argc, argv, envp)` the entry stub passes.
    stack_top: u64,
    /// `_rtld_global`'s address, or 0 for a guest with no ld.so.
    rtld_global: u64,
    /// The last `dlerror` message, cleared when the guest reads it.
    error: Option<String>,
    /// Where `dlerror` copies that message. One buffer, reused: the guest must
    /// not free it, and a fresh mapping per message would exhaust the mapping
    /// registry.
    error_buf: u64,
    /// The guest's descriptors: the index is the guest's number, the value is
    /// the host descriptor behind it.
    ///
    /// A guest fd is not a host fd. The guest may close 1 and reopen it as a
    /// file, and the loader's own diagnostics must keep working, so the two
    /// number spaces are kept apart. The standard three start as `dup`s of the
    /// host's own, which is what makes `close(1)` in the guest harmless.
    ///
    /// Seeded once, by `Process::seeded`, which is the only constructor the
    /// global ever uses. There is no "seeded yet" flag because there is no
    /// second value to seed: `Process::new` builds an empty table, but `start`
    /// keeps the one the guest already has, so that table is discarded.
    fds: Vec<Option<HostFd>>,
    /// The guest's `brk` region, and how far it has been bumped.
    heap_base: u64,
    heap_brk: u64,
    /// The guest's signal handlers, indexed by Linux signal number. Process-wide
    /// on Linux, so it is process-wide here.
    sigactions: Vec<Option<GuestSigaction>>,
    /// The `rt_sigreturn` restorer stub, allocated on the first `rt_sigaction`.
    /// One stub serves every thread: it is code, not state.
    sig_restorer: u64,
    /// The next guest tid to hand out. The main thread's tid is the process id,
    /// so this starts at 2 and [`Process::take_tid`] skips the pid.
    next_tid: u64,
    /// Live guest threads: guest tid -> host thread.
    ///
    /// The main thread is *not* here — it is [`Process::main_handle`] — because
    /// `join_guest_threads` drains this map and a thread cannot join itself.
    ///
    /// A thread stays here after it has finished, until the main thread joins
    /// it: `pthread_kill` on a terminated but unjoined thread is well defined,
    /// and dropping the entry early would leak the host thread. A thread the
    /// guest joins itself is never joined here, so its entry and its host stack
    /// stay until the main thread exits.
    ///
    /// TODO(threads): join on the guest's `pthread_join`, so a guest that
    /// creates threads in a loop does not grow this map without bound.
    threads: HashMap<u64, HostThread>,
    /// The main thread's host handle, so `tgkill` can address it.
    main_handle: HostThread,
    /// Set by `exit_group`, which ends the process rather than one thread. It is
    /// how `run_guest` knows not to wait for the threads the guest abandoned.
    exit_group: bool,
    /// Set by `exit_group` so every other thread ends at its next trap, which is
    /// what the kernel does. A worker spinning in guest code still runs: cold
    /// cannot interrupt it without a signal.
    exiting: bool,
    /// The stub a new guest thread starts on, allocated on the first `clone`.
    /// One stub serves every thread: the stack pointer and entry pc arrive as
    /// arguments.
    thread_stub: u64,
    /// The page holding cold's own implementations of guest symbols, or 0 when
    /// none was allocated. See [`NATIVE_SYMBOLS`].
    native_base: u64,
    /// The threads asleep on each futex word.
    futex: FutexTable,
    /// Syscalls cold has already warned about, so a hot one does not flood
    /// stderr. See [`Process::warn_once`].
    warned: std::collections::HashSet<u64>,
    /// The guest's `prctl(PR_SET_NAME)` string, 16 bytes NUL-padded. Nothing
    /// reads it but `PR_GET_NAME`: the host thread keeps its own name.
    comm: [u8; 16],
    /// How the guest's paths map onto the host's, and the guest's cwd when they
    /// do not map one to one.
    fs: FsRoot,
    /// How to re-exec cold for a guest `execve`, or `None` when cold was not
    /// told enough about its own invocation to repeat it.
    exec: Option<ExecSpec>,
    /// The descriptor table an exec'd image inherits, as guest fd -> host fd.
    /// `None` for a fresh load, which seeds 0/1/2 from the host's own.
    inherit_fds: Option<Vec<(u64, i32)>>,
}

/// The half of the loader's state that belongs to one thread.
///
/// Linux keeps the signal mask, the pending set, the alternate stack and the
/// handler frame per thread, and `sigactions` per process. This is the per-thread
/// half. There is one of these per host thread, in a thread-local, so a guest
/// thread's `rt_sigprocmask` cannot change another's.
///
/// The thread pointer is here, because it is per thread: every `mrs tpidr_el0`
/// in the guest was rewritten into a trap that answers with this thread's value.
pub(crate) struct Thread {
    /// This thread's guest tid, or [`MAIN_TID`] for the thread that started the
    /// guest. Read it through [`Thread::tid`], which resolves the main thread's.
    tid: u64,
    /// Where to clear this thread's tid when it exits: `set_tid_address`, or
    /// `clone`'s `CLONE_CHILD_CLEARTID`. `pthread_join` waits on this word, so
    /// a thread that never clears it hangs its joiner.
    clear_tid: u64,
    /// The guest's blocked mask, one bit per Linux signal number. Advisory in
    /// the sense that cold's own handlers are never blocked, but a signal the
    /// guest blocked is held in `sig_pending` rather than delivered.
    sig_blocked: u64,
    /// Signals that arrived while blocked, waiting for `rt_sigprocmask`.
    sig_pending: u64,
    /// The guest's alternate stack, if it set one.
    sig_altstack: Option<GuestAltStack>,
    /// The frame a running guest handler will `rt_sigreturn` from, or 0. One at
    /// a time: a signal that arrives inside a handler overwrites it.
    sig_frame: u64,
    /// This thread's thread pointer, or `None` for the main thread, whose
    /// pointer is the process's and lives in [`Process::tp`].
    ///
    /// `None` rather than 0, because 0 is a thread pointer a guest can ask for:
    /// `clone(CLONE_SETTLS, …, tls = 0)` gives its child a pointer of literally
    /// zero on Linux, and a sentinel would hand it the main thread's block
    /// instead.
    tp: Option<u64>,
    /// The register file this thread starts with, or 0 once it has started.
    ///
    /// Linux gives a `clone` child a copy of the parent's registers, and glibc's
    /// `clone` wrapper passes the start routine and its argument in x0/x1 across
    /// the `svc`. The child runs on a fresh host thread, whose registers are the
    /// host's, so the copy is taken at the trap and installed by the entry
    /// stub's own trap. See [`THREAD_REGS`].
    start_regs: u64,
}

impl Thread {
    /// The main thread's state, which is what a thread-local starts as. A thread
    /// `clone` creates overwrites it with its own tid and clear address.
    const fn new() -> Thread {
        Thread {
            tid: MAIN_TID,
            clear_tid: 0,
            sig_blocked: 0,
            sig_pending: 0,
            sig_altstack: None,
            sig_frame: 0,
            tp: None,
            start_regs: 0,
        }
    }

    /// This thread's guest tid. The main thread's is the process id, which a
    /// `const fn` cannot call, so it is stored as [`MAIN_TID`] and resolved
    /// here. Linux guarantees the equality, and guests use it to tell whether
    /// they are the main thread.
    fn tid(&self) -> u64 {
        if self.tid == MAIN_TID {
            sys::pid()
        } else {
            self.tid
        }
    }

    /// Whether this is the thread that started the guest.
    fn is_main(&self) -> bool {
        self.tid == MAIN_TID
    }
}

thread_local! {
    /// The calling thread's half of the runtime state.
    ///
    /// `const` init and no destructor, because this is read from inside a signal
    /// handler: a lazy `thread_local!` initialiser allocates, and a destructor
    /// would register one.
    static THREAD: RefCell<Thread> = const { RefCell::new(Thread::new()) };
}

/// Run `f` with the calling thread's state.
///
/// Panics if the state is already borrowed. Only the outermost trap may use
/// this: a signal handler that interrupts a trap has to use
/// [`try_with_thread`] and park the signal instead.
pub(crate) fn with_thread<R>(f: impl FnOnce(&mut Thread) -> R) -> R {
    try_with_thread(f).expect("thread state borrowed across a trap")
}

/// [`with_thread`], but `None` when the state is already borrowed.
///
/// `try_borrow_mut` rather than `borrow_mut`: a signal handler can interrupt a
/// trap that already holds the borrow, and the caller's answer to that is to
/// park the signal, not to panic inside a signal handler.
pub(crate) fn try_with_thread<R>(f: impl FnOnce(&mut Thread) -> R) -> Option<R> {
    THREAD.with(|t| t.try_borrow_mut().ok().map(|mut t| f(&mut t)))
}

/// The parts of a `dlopen` that run guest code, and so happen after the lock is
/// released.
#[derive(Default)]
pub(crate) struct Pending {
    ifuncs: Vec<PendingIfunc>,
    inits: Vec<u64>,
}

/// What a translated syscall does to the machine.
pub(crate) enum SysResult {
    /// The value the guest sees in a0 (a negative errno on failure).
    Value(u64),
    /// This thread asked to exit. The caller jumps out of its own
    /// `run_guest_body`, so one thread's exit does not take the process down.
    Exit(i32),
    /// `exit_group` from a thread that is not the main one. There is no frame
    /// that leads back to the report, so the process ends here.
    ExitProcess(i32),
    /// `rt_sigreturn`: restore the machine from the frame a handler left. Only
    /// the native engine can, because only it has the interrupted context.
    Sigreturn,
    /// The syscall needs a host call that may block. The caller drops the
    /// runtime lock, performs it, and commits the result.
    Blocking(BlockingOp),
    /// `clone`: a new guest thread. The caller creates it outside the trap
    /// handler, because `pthread_create` is not async-signal-safe.
    Clone(CloneOp),
    /// `fork`/`vfork`: a second process. The caller performs it with no lock
    /// held, so the child inherits an unlocked runtime.
    Fork,
    /// `execve`: re-exec cold with a new image. The caller performs it with no
    /// lock held, because `execv` never returns on success.
    Exec(ExecOp),
}

/// An `execve`, with everything the host call needs copied out of the guest.
///
/// cold re-execs *itself* rather than replacing itself with the guest's image,
/// so the execed process is also running under cold. That means the new image's
/// argv, environment and descriptors all have to travel as command-line
/// arguments to the new cold.
pub(crate) struct ExecOp {
    /// cold's own binary.
    exe: PathBuf,
    /// The new cold's argument vector, `argv[0]` included.
    argv: Vec<String>,
    /// The guest's environment, which becomes the new cold's own — cold's
    /// default is to inherit the host environment, so it arrives unchanged.
    envp: Vec<String>,
}

/// A `clone` that needs a host thread.
///
/// Everything here is copied out of the guest in `translate`, so the thread can
/// be created with no lock held and no guest memory to read.
pub(crate) struct CloneOp {
    /// The child's stack pointer.
    sp: u64,
    /// Where the parent writes the child's tid (`CLONE_PARENT_SETTID`), or 0.
    parent_tid: u64,
    /// Where the child's own tid is written (`CLONE_CHILD_SETTID`), or 0. The
    /// *parent* writes it, before the thread starts, which is what makes it
    /// readable as soon as `clone` returns.
    child_tid: u64,
    /// Where the child clears its tid on exit (`CLONE_CHILD_CLEARTID`), or 0.
    clear_tid: u64,
    /// The signal mask the child inherits, which is the parent's.
    sig_blocked: u64,
    /// The child's thread pointer (`CLONE_SETTLS`), or `None` to inherit the
    /// parent's. `Some(0)` is a real request for a pointer of zero.
    tls: Option<u64>,
}

/// What a new guest thread needs to start, handed to it through
/// `pthread_create`'s argument.
pub(crate) struct ChildStart {
    /// Everything the guest asked for, copied out of the trap.
    op: CloneOp,
    tid: u64,
    /// The shared entry stub, filled in by `create_thread`.
    stub: u64,
    /// The parent's register file, leaked for the child. See [`THREAD_REGS`].
    regs: u64,
}

/// How many `u64`s a thread's starting register file holds: x0..x30, then sp,
/// then pc.
///
/// Linux copies the parent's register file into a `clone` child, so a guest that
/// keeps a value in a register across the `svc` finds it there. glibc's `clone`
/// wrapper does exactly that with x0 (the start routine) and x1 (its argument),
/// which is why this cannot be approximated by zeroing the file.
pub(crate) const THREAD_REGS: usize = 33;
/// Where `sp` and `pc` sit in a [`THREAD_REGS`] block, after x0..x30.
pub(crate) const THREAD_REGS_SP: usize = 31;
pub(crate) const THREAD_REGS_PC: usize = 32;

/// Copy the interrupted thread's register file out of its `ucontext`.
///
/// `sp` and `pc` are passed in rather than read: the child's stack is the one
/// `clone` was given, and its pc is the instruction after the parent's `brk`.
pub(crate) fn snapshot_regs(uc: *mut c_void, sp: u64, pc: u64) -> [u64; THREAD_REGS] {
    let mut regs = [0u64; THREAD_REGS];
    for (i, slot) in regs.iter_mut().enumerate().take(29) {
        *slot = sys::uc_get(uc, sys::UC_X0 + 8 * i);
    }
    regs[29] = sys::uc_get(uc, sys::UC_FP);
    regs[30] = sys::uc_get(uc, sys::UC_LR);
    regs[THREAD_REGS_SP] = sp;
    regs[THREAD_REGS_PC] = pc;
    // What `clone` returns in the child, and what glibc's wrapper branches on.
    regs[0] = 0;
    regs
}

/// Install a new thread's starting register file into its `ucontext`.
///
/// This is the whole reason the entry stub traps instead of branching: restoring
/// 31 registers needs a scratch register to branch through, and every register
/// is one the guest owns. Writing the `ucontext` costs nothing and loses nothing.
pub(crate) fn install_start_regs(thread: &mut Thread, uc: *mut c_void) {
    let block = thread.start_regs;
    if block == 0 {
        return;
    }
    thread.start_regs = 0;
    // SAFETY: `block` is the `[u64; THREAD_REGS]` `clone` leaked for this thread,
    // and this is the only reader — the field is cleared above, so a second trap
    // cannot reach it. Taking the box back frees it.
    let regs = unsafe { Box::from_raw(block as *mut [u64; THREAD_REGS]) };
    for (i, value) in regs.iter().enumerate().take(29) {
        sys::uc_set(uc, sys::UC_X0 + 8 * i, *value);
    }
    sys::uc_set(uc, sys::UC_FP, regs[29]);
    sys::uc_set(uc, sys::UC_LR, regs[30]);
    sys::uc_set(uc, sys::UC_SP, regs[THREAD_REGS_SP]);
    sys::uc_set(uc, sys::UC_PC, regs[THREAD_REGS_PC]);
}

/// A host call a syscall needs, with everything it needs already copied out of
/// the guest.
///
/// `translate` returns one of these instead of performing the call, so the trap
/// handler can drop the runtime lock first. A blocking `read` that held it would
/// stall every other guest thread on its next syscall, and the lock is not
/// reentrant, so the stall is a deadlock.
///
/// Everything here is owned. That is the point: `perform` runs with no lock
/// held, so it cannot borrow the fd table or the mapping registry.
pub(crate) enum BlockingOp {
    /// `read`: the bytes land in a bounce buffer and `commit` copies them back.
    Read { host: i32, buf: u64, len: usize },
    /// `write`: the bytes were copied out of the guest in `translate`.
    Write { host: i32, data: Vec<u8> },
    /// `writev`: one `write` per iovec, in order.
    Writev { host: i32, chunks: Vec<Vec<u8>> },
    /// `openat`: the path was copied out of the guest in `translate`.
    OpenAt {
        dir: i32,
        path: Vec<u8>,
        flags: i32,
        mode: i32,
    },
    /// `close`: the entry was already taken out of the table, so no other thread
    /// can reach the descriptor while the host call is in flight.
    Close { host: i32 },
    /// `tgkill` for another thread. It does not block, but it must not run under
    /// the runtime lock: the target's `guest_signal_handler` needs that lock to
    /// build the frame, so signalling it while holding the lock would only park
    /// the signal until the target's next trap.
    Signal { handle: HostThread, sig: i32 },
    /// `futex`: the waiter is already in the table, so a `FUTEX_WAKE` that lands
    /// between `translate` and here cannot be lost. `timeout` is already a
    /// duration from now, because reading the guest's `timespec` needs `Mem`.
    FutexWait {
        addr: u64,
        waiter: Arc<FutexWaiter>,
        timeout: Option<Duration>,
    },
    /// `pread64`: like `Read`, but the offset is the caller's and the
    /// descriptor's own position is left alone.
    Pread {
        host: i32,
        buf: u64,
        len: usize,
        off: i64,
    },
    /// `pwrite64`: like `Write`, with the same offset rule.
    Pwrite {
        host: i32,
        data: Vec<u8>,
        off: i64,
    },
    /// `fsync`/`fdatasync`: Darwin has no separate data-only flush.
    Fsync { host: i32 },
    Ftruncate { host: i32, len: i64 },
    /// `pipe2`: the flags are applied to both ends once the host pipe exists,
    /// and `buf` is the guest's `int[2]`.
    Pipe2 { buf: u64, flags: i32 },
    /// `nanosleep`: a duration, already resolved from the guest's `timespec`,
    /// and where the remainder goes if a signal interrupts the sleep.
    Sleep { dur: Duration, rem: u64 },
    /// `wait4`: blocks until a child changes state. `status` and `rusage` are
    /// the guest's buffers, either of which may be 0.
    Wait4 {
        pid: i32,
        status: u64,
        options: i32,
        rusage: u64,
    },
    /// `ppoll`: the guest's `pollfd` array was copied out in `translate`, and
    /// `buf` is where the `revents` words go back.
    ///
    /// `guest_fds` and `host_fds` are parallel: the guest's numbers are what goes
    /// back into its array, and the host's are what `poll` is given. A guest
    /// number with no host descriptor behind it is `-1` here, which `poll`
    /// ignores, and `POLLNVAL` in the answer.
    Ppoll {
        buf: u64,
        guest_fds: Vec<i32>,
        host_fds: Vec<sys::DarwinPollFd>,
        timeout_ms: i32,
    },
}

/// What a [`BlockingOp`] produced.
pub(crate) enum Outcome {
    /// The value the guest sees in a0.
    Value(u64),
    /// Bytes to copy back into the guest at `buf`.
    Read { buf: u64, data: Vec<u8> },
    /// A Linux errno.
    Err(u64),
    /// A host descriptor to install in the table.
    Fd(i32),
    /// Two host descriptors for `pipe2`, and the guest's `int[2]` to write them
    /// into.
    Fds { buf: u64, read: i32, write: i32 },
    /// Bytes to copy back into the guest at `buf`, with `value` as the result.
    Copy { buf: u64, data: Vec<u8>, value: u64 },
    /// A `wait4` that finished: the raw `wstatus`, and the child's usage if the
    /// guest asked for it.
    Wait4 {
        status_buf: u64,
        wstatus: i32,
        rusage_buf: u64,
        usage: Option<[i64; 18]>,
        pid: i32,
    },
    /// A `futex` wait that finished. `commit` takes the waiter out of the table
    /// and turns `timed_out` into the guest's return value.
    Futex {
        addr: u64,
        waiter: Arc<FutexWaiter>,
        timed_out: bool,
    },
}

impl BlockingOp {
    /// Do the host call. No lock is held: the caller dropped the runtime guard
    /// before calling this, and the op owns copies of everything it needs.
    fn perform(&self) -> Outcome {
        match self {
            BlockingOp::Read { host, buf, len } => {
                let mut data = vec![0u8; *len];
                match sys::read_fd(*host, &mut data) {
                    Ok(n) => {
                        data.truncate(n);
                        Outcome::Read { buf: *buf, data }
                    }
                    Err(e) => Outcome::Err(guest_errno(e)),
                }
            }
            BlockingOp::Write { host, data } => match sys::write_fd(*host, data) {
                Ok(n) => Outcome::Value(n as u64),
                Err(e) => Outcome::Err(guest_errno(e)),
            },
            BlockingOp::Writev { host, chunks } => {
                let mut total = 0u64;
                for chunk in chunks {
                    match sys::write_fd(*host, chunk) {
                        Ok(n) => total += n as u64,
                        Err(e) => return Outcome::Err(guest_errno(e)),
                    }
                }
                Outcome::Value(total)
            }
            BlockingOp::OpenAt {
                dir,
                path,
                flags,
                mode,
            } => match sys::open_at(*dir, path, *flags, *mode) {
                Ok(host) => Outcome::Fd(host),
                Err(e) => Outcome::Err(guest_errno(e)),
            },
            BlockingOp::Close { host } => match sys::close_fd(*host) {
                Ok(()) => Outcome::Value(0),
                Err(e) => Outcome::Err(guest_errno(e)),
            },
            BlockingOp::Signal { handle, sig } => match sys::signal_host_thread(*handle, *sig) {
                Ok(()) => Outcome::Value(0),
                Err(e) => Outcome::Err(guest_errno(e)),
            },
            BlockingOp::FutexWait {
                addr,
                waiter,
                timeout,
            } => {
                let mut woken = waiter.woken.lock().unwrap_or_else(|e| e.into_inner());
                let timed_out = match timeout {
                    None => {
                        while !*woken {
                            woken = waiter.cv.wait(woken).unwrap_or_else(|e| e.into_inner());
                        }
                        false
                    }
                    Some(d) => {
                        let deadline = Instant::now() + *d;
                        while !*woken {
                            let left = deadline.saturating_duration_since(Instant::now());
                            if left.is_zero() {
                                break;
                            }
                            let (guard, _) = waiter
                                .cv
                                .wait_timeout(woken, left)
                                .unwrap_or_else(|e| e.into_inner());
                            woken = guard;
                        }
                        !*woken
                    }
                };
                Outcome::Futex {
                    addr: *addr,
                    waiter: Arc::clone(waiter),
                    timed_out,
                }
            }
            BlockingOp::Pread {
                host,
                buf,
                len,
                off,
            } => {
                let mut data = vec![0u8; *len];
                match sys::pread_fd(*host, &mut data, *off) {
                    Ok(n) => {
                        data.truncate(n);
                        Outcome::Read { buf: *buf, data }
                    }
                    Err(e) => Outcome::Err(guest_errno(e)),
                }
            }
            BlockingOp::Pwrite { host, data, off } => match sys::pwrite_fd(*host, data, *off) {
                Ok(n) => Outcome::Value(n as u64),
                Err(e) => Outcome::Err(guest_errno(e)),
            },
            BlockingOp::Wait4 {
                pid,
                status,
                options,
                rusage,
            } => {
                let mut wstatus = 0i32;
                let mut usage = [0i64; 18];
                let want_usage = *rusage != 0;
                let usage_arg = if want_usage { Some(&mut usage) } else { None };
                match sys::wait4_host(*pid, &mut wstatus, *options, usage_arg) {
                    Ok(child) => Outcome::Wait4 {
                        status_buf: *status,
                        wstatus,
                        rusage_buf: *rusage,
                        usage: want_usage.then_some(usage),
                        pid: child,
                    },
                    Err(e) => Outcome::Err(guest_errno(e)),
                }
            }
            BlockingOp::Fsync { host } => match sys::fsync_fd(*host) {
                Ok(()) => Outcome::Value(0),
                Err(e) => Outcome::Err(guest_errno(e)),
            },
            BlockingOp::Ftruncate { host, len } => match sys::ftruncate_fd(*host, *len) {
                Ok(()) => Outcome::Value(0),
                Err(e) => Outcome::Err(guest_errno(e)),
            },
            BlockingOp::Pipe2 { buf, flags } => match sys::pipe_pair() {
                Ok((read, write)) => {
                    if let Err(e) = apply_pipe_flags(read, write, *flags) {
                        let _ = sys::close_fd(read);
                        let _ = sys::close_fd(write);
                        return Outcome::Err(guest_errno(e));
                    }
                    Outcome::Fds {
                        buf: *buf,
                        read,
                        write,
                    }
                }
                Err(e) => Outcome::Err(guest_errno(e)),
            },
            BlockingOp::Sleep { dur, rem } => {
                let req = sys::Timespec {
                    tv_sec: dur.as_secs() as i64,
                    tv_nsec: dur.subsec_nanos() as i64,
                };
                match sys::nanosleep_for(&req) {
                    Ok(()) => Outcome::Value(0),
                    Err(e) if *rem != 0 => {
                        let mut out = [0u8; 16];
                        out[..8].copy_from_slice(&e.tv_sec.to_le_bytes());
                        out[8..].copy_from_slice(&e.tv_nsec.to_le_bytes());
                        Outcome::Copy {
                            buf: *rem,
                            data: out.to_vec(),
                            value: errno(LINUX_EINTR),
                        }
                    }
                    Err(_) => Outcome::Err(errno(LINUX_EINTR)),
                }
            }
            BlockingOp::Ppoll {
                buf,
                guest_fds,
                host_fds,
                timeout_ms,
            } => {
                let mut host_fds = host_fds.clone();
                match sys::poll_fds(&mut host_fds, *timeout_ms) {
                    Ok(n) => {
                        let mut data = Vec::with_capacity(host_fds.len() * POLLFD_SIZE);
                        for (guest, host) in guest_fds.iter().zip(&host_fds) {
                            // A descriptor the guest does not have is `POLLNVAL`,
                            // which is what Linux reports and what `poll` cannot
                            // say because it never saw the number.
                            let revents = if host.fd < 0 {
                                POLLNVAL
                            } else {
                                host.revents
                            };
                            data.extend_from_slice(&guest.to_ne_bytes());
                            data.extend_from_slice(&host.events.to_ne_bytes());
                            data.extend_from_slice(&revents.to_ne_bytes());
                        }
                        Outcome::Copy {
                            buf: *buf,
                            data,
                            value: n as u64,
                        }
                    }
                    Err(e) => Outcome::Err(guest_errno(e)),
                }
            }
        }
    }
}

/// Apply `pipe2`'s flags to both ends of a fresh host pipe.
fn apply_pipe_flags(read: i32, write: i32, flags: i32) -> Result<(), i32> {
    for fd in [read, write] {
        if flags & sys::O_CLOEXEC != 0 {
            sys::fcntl_fd(fd, sys::F_SETFD, sys::FD_CLOEXEC)?;
        }
        if flags & sys::O_NONBLOCK != 0 {
            let cur = sys::fcntl_fd(fd, sys::F_GETFL, 0)?;
            sys::fcntl_fd(fd, sys::F_SETFL, cur | sys::O_NONBLOCK)?;
        }
    }
    Ok(())
}

/// Finish a blocking syscall: copy any bytes back into the guest, then take the
/// runtime lock to record what changed.
///
/// The two locks are taken in sequence, never together: `mem` holds the mapping
/// registry, and the runtime lock must not be held while it does. That is the
/// rule `mem.rs` states, and it is why this is a free function rather than a
/// method on the op.
pub(crate) fn commit(out: Outcome, mem: &mut dyn Mem) -> u64 {
    match out {
        Outcome::Read { buf, data } => match mem.bytes_mut(buf, data.len()) {
            Ok(dst) => {
                dst.copy_from_slice(&data);
                data.len() as u64
            }
            // The range was validated in `translate`, so this needs the guest to
            // have unmapped it in between. `EFAULT` is what Linux would say.
            Err(_) => errno(LINUX_EFAULT),
        },
        Outcome::Value(v) => v,
        Outcome::Err(e) => e,
        Outcome::Fd(host) => match runtime().insert_fd(host, true) {
            Some(guest) => guest,
            None => {
                let _ = sys::close_fd(host);
                errno(LINUX_EMFILE)
            }
        },
        Outcome::Fds { buf, read, write } => {
            let mut rt = runtime();
            let Some(r) = rt.insert_fd(read, true) else {
                let _ = sys::close_fd(read);
                let _ = sys::close_fd(write);
                return errno(LINUX_EMFILE);
            };
            let Some(w) = rt.insert_fd(write, true) else {
                rt.remove_fd(r);
                let _ = sys::close_fd(read);
                let _ = sys::close_fd(write);
                return errno(LINUX_EMFILE);
            };
            drop(rt);
            let mut pair = [0u8; 8];
            pair[..4].copy_from_slice(&(r as u32).to_ne_bytes());
            pair[4..].copy_from_slice(&(w as u32).to_ne_bytes());
            match mem.bytes_mut(buf, pair.len()) {
                Ok(dst) => {
                    dst.copy_from_slice(&pair);
                    0
                }
                Err(_) => errno(LINUX_EFAULT),
            }
        }
        Outcome::Wait4 {
            status_buf,
            wstatus,
            rusage_buf,
            usage,
            pid,
        } => {
            if status_buf != 0 && mem.write_u32(status_buf, wstatus as u32).is_err() {
                return errno(LINUX_EFAULT);
            }
            if let Some(mut usage) = usage {
                // `ru_maxrss` is bytes here and KiB on Linux, the same as
                // `getrusage`.
                usage[2] /= 1024;
                let mut out = [0u8; RUSAGE_SIZE];
                for (i, v) in usage.iter().enumerate() {
                    out[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
                }
                if mem.copy_to(rusage_buf, &out).is_err() {
                    return errno(LINUX_EFAULT);
                }
            }
            pid as u64
        }
        Outcome::Copy { buf, data, value } => match mem.bytes_mut(buf, data.len()) {
            Ok(dst) => {
                dst.copy_from_slice(&data);
                value
            }
            Err(_) => errno(LINUX_EFAULT),
        },
        Outcome::Futex {
            addr,
            waiter,
            timed_out,
        } => {
            // A waiter `wake` already took out of the table is not there, and
            // that is the normal case for a woken one.
            runtime().futex.remove(addr, &waiter);
            if timed_out {
                errno(LINUX_ETIMEDOUT)
            } else {
                0
            }
        }
    }
}

/// The loader's state while the guest runs, created empty on first use.
pub(crate) static RUNTIME: OnceLock<Mutex<Process>> = OnceLock::new();

/// The runtime, created empty on first use.
///
/// It has to exist before the guest starts: `apply_irelative` runs ifunc
/// resolvers, which are guest code and may syscall. An empty runtime has no
/// images, so `dlopen` refuses, but its descriptor table and heap work.
///
/// A poisoned lock cannot happen — the loader returns errors rather than
/// panicking — but recovering beats aborting inside a signal handler.
///
/// The guard is not reentrant, and `runtime()` is called from inside the trap
/// handler, so a second call on the same thread hangs the guest with no
/// diagnostic. Bind the result to a `let` before matching on it: a temporary
/// guard in a `match` scrutinee lives until the end of the match, and an arm
/// that calls `fail` would then lock a lock it already holds.
pub(crate) fn runtime() -> RuntimeGuard {
    let guard = RUNTIME
        .get_or_init(|| Mutex::new(Process::seeded()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    LOCK_DEPTH.with(|d| d.set(d.get() + 1));
    RuntimeGuard(guard)
}

thread_local! {
    /// How many runtime guards this thread holds. Zero or one in practice; a
    /// counter rather than a flag because nothing here should be able to make
    /// the two disagree.
    ///
    /// It exists for the crash path. A fault inside cold's own code while the
    /// lock is held `siglongjmp`s out of the frame that owns the guard, so the
    /// guard is never dropped and the lock is never released. The report that
    /// follows would then block on it forever, turning a crash into a hang with
    /// no output at all. `segv_handler` reads this and exits instead.
    ///
    /// `const` init and no destructor: it is read from inside a signal handler,
    /// where a lazy initialiser would allocate.
    static LOCK_DEPTH: Cell<u32> = const { Cell::new(0) };
}

/// True when this thread holds the runtime lock, which means a crash here
/// cannot be reported: the lock is gone with the frame that owned it.
pub(crate) fn lock_held() -> bool {
    LOCK_DEPTH.with(|d| d.get() > 0)
}

/// The runtime lock, with the depth counter above attached to its lifetime.
///
/// A newtype rather than a bare `MutexGuard` so the counter cannot drift: the
/// only way to get one is [`runtime`] or [`try_runtime`], and the only way to
/// lose it is `Drop`. The field is private, so no other module can build one
/// without going through those two.
///
/// It cannot move to another thread, because `MutexGuard` cannot, which is the
/// other half of the same guarantee: a guard is never dropped on a thread that
/// did not increment the counter.
pub(crate) struct RuntimeGuard(MutexGuard<'static, Process>);

impl std::ops::Deref for RuntimeGuard {
    type Target = Process;
    fn deref(&self) -> &Process {
        &self.0
    }
}

impl std::ops::DerefMut for RuntimeGuard {
    fn deref_mut(&mut self) -> &mut Process {
        &mut self.0
    }
}

impl Drop for RuntimeGuard {
    fn drop(&mut self) {
        LOCK_DEPTH.with(|d| {
            debug_assert!(d.get() > 0, "runtime guard dropped without an acquire");
            d.set(d.get() - 1)
        });
    }
}

/// Set the process's thread pointer before any guest code runs.
///
/// The loader calls `__libc_early_init` before `run_guest` builds the runtime,
/// and that function reads TLS. Without this the rewritten `mrs tpidr_el0` trap
/// hands it a NULL pointer and the guest faults at `tp + offset`.
pub(crate) fn set_tp(tp: u64) {
    runtime().tp = tp;
}

/// [`runtime`], but without waiting. `None` means cold is inside a trap.
pub(crate) fn try_runtime() -> Option<RuntimeGuard> {
    let guard = match RUNTIME
        .get_or_init(|| Mutex::new(Process::seeded()))
        .try_lock()
    {
        Ok(guard) => guard,
        Err(TryLockError::Poisoned(e)) => e.into_inner(),
        Err(TryLockError::WouldBlock) => return None,
    };
    LOCK_DEPTH.with(|d| d.set(d.get() + 1));
    Some(RuntimeGuard(guard))
}

thread_local! {
    /// True in a process this one forked. A forked child is a real process: it
    /// exits with the guest's code and prints no loader report, because it did
    /// not load anything.
    static FORKED_CHILD: Cell<bool> = const { Cell::new(false) };

    /// The stub and its two arguments, for `enter_child`.
    ///
    /// HACK: a thread-local because `run_guest_body` takes a plain
    /// `extern "C" fn()`, so there is no argument to pass. Giving it an
    /// `extern "C" fn(*mut c_void)` and an `arg` would remove this.
    static CHILD_ENTRY: Cell<ChildEntry> = const { Cell::new(ChildEntry { stub: 0, regs: 0 }) };
}

/// What `enter_child` needs to start a new guest thread.
#[derive(Clone, Copy)]
pub(crate) struct ChildEntry {
    /// The shared entry stub, which traps so the trap handler can install the
    /// register file.
    stub: u64,
    /// The parent's register file, leaked for this thread.
    regs: u64,
}

// ---------------------------------------------------------------------------
// Getting the guest started.
// ---------------------------------------------------------------------------

/// Build the guest stack, install the entry stub on its own JIT page, publish
/// the runtime `dlopen` needs, and run the guest. Returns the guest's exit code
/// and how many `l_info` slots were filled.
pub(crate) fn run_guest(
    mut rt: Process,
    entry: u64,
    inits: &[u64],
    guest_args: &[String],
    env: &EnvSpec,
    mem: &mut dyn Mem,
) -> Result<(i32, usize), String> {
    let stack_base = mem.alloc(STACK_SIZE)?;
    let stack_top = build_initial_stack(
        stack_base,
        guest_args,
        &env.resolve(),
        rt.images[0].bias + rt.images[0].ehdr.phoff,
        rt.images[0].ehdr.phnum as u64,
        entry,
        mem,
    )?;

    // glibc's startup reads the main image's link map out of ld.so's
    // `_rtld_global`, which only ld.so's own `_dl_start` would have built.
    let rtld = setup_rtld_global(&rt.images, &rt.global, stack_top, mem)?;
    // Every image's map, not just the main one: `dlopen` hands a map back as the
    // handle for a library that is already loaded, and reads a 0 there as "a
    // previous load of this library failed".
    for (img, &map) in rt.images.iter_mut().zip(&rtld.maps) {
        img.map = map;
    }
    rt.rtld_global = rtld.addr;
    rt.stack_top = stack_top;
    // libc's `dlopen` and friends call through `_rtld_global_ro`, which is also
    // `_dl_start`'s to fill in.
    let hook = install_dlfcn_hook(&rt.images, &rt.global, mem)?;

    // The stub gets its own JIT page: XNU allows only one non-contiguous RX
    // seal per JIT mapping, so it cannot share the image mapping.
    let stub_addr = mem.alloc_code(sys::host_page_size())?;
    let stub = aarch64::entry_stub(entry, stack_top, inits);
    if stub.len() > sys::host_page_size() {
        return Err(format!(
            "entry stub is {} bytes, more than one host page ({} initialisers)",
            stub.len(),
            inits.len()
        ));
    }
    mem.copy_to(stub_addr, &stub)?;
    mem.seal_exec(stub_addr, stub.len() as u64)?;

    if sys::debug_enabled() {
        eprintln!(
            "[dbg] bias={:#x} entry={entry:#x} stub={stub_addr:#x} sp={stack_top:#x} tp={:#x} inits={} dlfcn={hook}",
            rt.images[0].bias,
            rt.tp,
            inits.len()
        );
    }
    TRACE_SYSCALLS.store(sys::debug_enabled(), Ordering::Relaxed);
    sys::install_trap_handler(trap_handler)?;
    runtime().start(rt);
    let f: extern "C" fn() = unsafe { std::mem::transmute(stub_addr as usize) };
    let code = sys::run_guest_body(f, sys::JumpTarget::Report)?;
    if FORKED_CHILD.with(|f| f.get()) {
        // A forked child is a real process: exit with the guest's code, and
        // print no report, because it did not load anything.
        sys::exit_now(code);
    }
    clear_tid_on_exit();
    // The main thread is done. If it left through `exit_group` the process is
    // over; otherwise the guest's other threads are still running, and the
    // process lives until the last one exits, which is what Linux does.
    if !runtime().exit_group {
        join_guest_threads();
    }
    Ok((code, rtld.slots))
}

/// A new guest thread's first frame.
///
/// It runs on the host thread `pthread_create` made, so it is ordinary context.
/// Its own `run_guest_body` is what `_exit` jumps back to, which is what keeps
/// one thread's exit from taking the process down — but a *crash* here must not
/// jump, because this frame ends the thread rather than returning to the report.
/// That is what `JumpTarget::Thread` says.
extern "C" fn child_entry(arg: *mut c_void) -> *mut c_void {
    // SAFETY: `create_thread` leaked this box for exactly this thread.
    let start = unsafe { Box::from_raw(arg as *mut ChildStart) };
    THREAD.with(|t| {
        *t.borrow_mut() = Thread {
            tid: start.tid,
            clear_tid: start.op.clear_tid,
            sig_blocked: start.op.sig_blocked,
            tp: start.op.tls,
            start_regs: start.regs,
            ..Thread::new()
        }
    });
    CHILD_ENTRY.with(|c| {
        c.set(ChildEntry {
            stub: start.stub,
            regs: start.regs,
        })
    });
    let code = match sys::run_guest_body(enter_child, sys::JumpTarget::Thread) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: guest thread {}: {e}", start.tid);
            1
        }
    };
    clear_tid_on_exit();
    code as *mut c_void
}

/// The child thread's entry stub, reached through `run_guest_body`'s
/// `extern "C" fn()` parameter.
extern "C" fn enter_child() {
    let entry = CHILD_ENTRY.with(|c| c.get());
    // SAFETY: `Process::thread_stub` sealed this stub executable, and it never
    // returns — it traps, and the trap handler installs the register file and
    // resumes the guest. x0 is the register block; see
    // `aarch64::THREAD_STUB_WORDS`.
    let enter: extern "C" fn(u64) -> ! = unsafe { std::mem::transmute(entry.stub as usize) };
    enter(entry.regs)
}

/// The interpreted guest's syscall handler: the same `translate` table the
/// SIGTRAP handler uses, reached through the interpreter's `ecall` hook instead
/// of a signal.
#[cfg(feature = "rv64")]
pub(crate) struct InterpHost;

#[cfg(feature = "rv64")]
impl SyscallHandler for InterpHost {
    fn ecall(&mut self, nr: u64, args: [u64; 6], mem: &mut Memory) -> EcallOutcome {
        let result = with_thread(|thread| runtime().translate(thread, nr, args, mem));
        match result {
            SysResult::Value(v) => EcallOutcome::Return(v),
            SysResult::Exit(code) | SysResult::ExitProcess(code) => EcallOutcome::Exit(code),
            // The interpreter never installs a host handler, so no frame can be
            // pending and nothing can be delivered. An honest refusal rather
            // than a silent success.
            SysResult::Sigreturn => EcallOutcome::Return(errno(LINUX_ENOSYS)),
            // The interpreter has no signal handler to interrupt it, so the
            // lock is free either way; going through the same two steps keeps
            // one implementation of each syscall.
            SysResult::Blocking(op) => EcallOutcome::Return(commit(op.perform(), mem)),
            // `clone_thread`, `fork_guest` and `exec_op` all refuse on the
            // interpreter, so these are unreachable.
            SysResult::Clone(_) | SysResult::Fork | SysResult::Exec(_) => {
                EcallOutcome::Return(errno(LINUX_ENOSYS))
            }
        }
    }
}

/// Run the guest on the rv64 interpreter instead of the CPU.
///
/// The loader's job is identical — the segments are already in `flat`, the
/// relocations are applied, the stack is built — so all that is left is to set
/// the three registers the ABI defines at `_start` and hand the machine to the
/// interpreter.
///
/// The initialisers are *not* run here, unlike the native path. The rule is
/// about who plays ld.so: a static guest's own libc runs its `DT_INIT_ARRAY`
/// during `__libc_start_main` (musl's `libc_start_init`), so running them again
/// would be a bug; a dynamic guest's initialisers are ld.so's job, which is why
/// the native path runs them.
///
/// TODO(dynamic-rv64): a dynamically linked rv64 guest already loads and
/// relocates (`rv64-dynamic.test`), so this path *is* its ld.so and its
/// initialisers are silently skipped. Running them means handing the
/// interpreter a pc before `e_entry` and a way to return, which is why the
/// report says "not run on the flat path" instead of pretending otherwise.
#[cfg(feature = "rv64")]
pub(crate) fn run_guest_interp(
    mut flat: Memory,
    images: &[Image],
    scope: &Scope,
    entry: u64,
    tp: u64,
    guest_args: &[String],
    env: &EnvSpec,
) -> Result<(i32, usize), String> {
    let main = &images[0];
    let stack_base = Mem::alloc(&mut flat, STACK_SIZE)?;
    let stack_top = build_initial_stack(
        stack_base,
        guest_args,
        &env.resolve(),
        main.bias + main.ehdr.phoff,
        main.ehdr.phnum as u64,
        entry,
        &mut flat,
    )?;
    let rtld = setup_rtld_global(images, scope, stack_top, &mut flat)?;

    let mut cpu = CPU::with_memory(flat);
    cpu.set_pc(entry);
    cpu.set_reg(REG_SP, stack_top);
    cpu.set_reg(REG_TP, tp);
    if sys::debug_enabled() {
        eprintln!(
            "[dbg] interp bias={:#x} entry={entry:#x} sp={stack_top:#x} tp={tp:#x}",
            main.bias
        );
    }
    let mut host = InterpHost;
    let code = match cpu.run(&mut host) {
        Ok(code) => code,
        // The same diagnostic and exit code the SIGTRAP handler produces for a
        // native guest's `brk #0`: a trap is the guest's fault, not the
        // loader's, so it is reported as a guest exit rather than an error.
        Err(InterpError::Trap { pc }) => {
            eprintln!("error: guest trapped at {pc:#x} (ebreak)");
            EXIT_GUEST_TRAP
        }
        // The pc is where the interpreter stopped, which is the only way to
        // find the offending instruction in a guest with no symbols.
        Err(e) => return Err(format!("{e:?} at pc={:#x}", cpu.pc())),
    };
    Ok((code, rtld.slots))
}

// ---------------------------------------------------------------------------
// The trap handler: where a rewritten `svc` and every other `brk` arrive.
// ---------------------------------------------------------------------------

/// SIGTRAP handler: every `svc #0` in the guest was rewritten to
/// `brk #BRK_SYSCALL`, so this is where Linux syscalls get emulated. We read the
/// number from x8 and the args from x0-x5 out of the interrupted context,
/// translate the call, store the result in x0, skip the 4-byte `brk`, and let
/// the guest continue. No register convention is involved, so guest code is free
/// to use x16/x17.
///
/// The trap says what it is: the immediate in the instruction at the trap pc
/// distinguishes our syscall traps from a guest's own `brk` (musl's `a_crash()`
/// is literally `brk #0`), and the loader's own call stubs from both. A crash is
/// reported as a crash rather than misread as a syscall.
///
/// None of the branches is async-signal-safe in the strict sense: the `dlfcn`
/// one allocates, opens files and takes a mutex, and the syscall one allocates
/// the first time the fd table is seeded and whenever the mapping registry
/// grows. That is sound because guest code runs only from the entry stub,
/// `apply_irelative` and `run_pending`, and none of those are inside `malloc` —
/// so the interrupted thread held no host lock and no host allocator state. The
/// guest's `malloc` is the guest's own.
///
/// The exception is a trap that interrupts *this* handler, which is why
/// `try_runtime` and `hold_signal` exist: a nested trap parks its signal instead
/// of taking a lock it would deadlock on.
///
/// It also depends on `TPIDR_EL0` holding the *host's* thread pointer, which is
/// why the entry stub never writes it. Keep the allocation to these places: a
/// `Vec` that grows is fine, a `format!` on the hot path is not.
///
/// The one thing that is *not* safe here is `pthread_create`, which is why
/// `clone` leaves the handler before creating the thread.
/// The instruction word at `pc`, whether it is guest code or cold's own.
///
/// The trampoline's `brk` lives in the host binary, which is not a registered
/// guest mapping, so the guest memory model refuses it.
fn insn_at(pc: u64) -> Option<u32> {
    if HostMem.contains(pc, 4) {
        return HostMem.read_u32(pc).ok();
    }
    // SAFETY: `pc` came out of the kernel's trap frame, so it is a mapped
    // instruction address. The only non-guest case is cold's own trampoline.
    Some(unsafe { std::ptr::read_volatile(pc as *const u32) })
}

pub(crate) extern "C" fn trap_handler(_sig: i32, _info: *mut c_void, uc: *mut c_void) {
    let pc = sys::uc_get(uc, sys::UC_PC);
    let imm = insn_at(pc).and_then(aarch64::brk_imm);
    if imm == Some(aarch64::BRK_RESUME) {
        // The trampoline is done. Put the guest back and let `sigreturn` take it
        // there; a signal that arrived meanwhile is folded in first.
        sys::tramp_resume(uc);
        deliver_pending(uc);
        return;
    }
    if let Some(call) = imm.and_then(DlCall::from_imm) {
        let ret = dispatch(call, &guest_args(uc), &mut HostMem);
        sys::uc_set(uc, sys::UC_X0, ret);
        sys::uc_set(uc, sys::UC_PC, pc + 4);
    } else if let Some(rt) = imm.and_then(tpidr_reg) {
        // A rewritten `mrs x<rt>, tpidr_el0`. The pointer is per-thread, so the
        // instruction cannot carry it; the trap names the destination instead.
        let tp = with_thread(|thread| thread_tp(&runtime(), thread));
        sys::uc_set(uc, sys::UC_X0 + 8 * rt as usize, tp);
        sys::uc_set(uc, sys::UC_PC, pc + 4);
    } else if let Some(rt) = imm.and_then(tpidr_set_reg) {
        // A rewritten `msr tpidr_el0, x<rt>`: the guest is installing its own
        // thread pointer, which a static libc does once per thread. Record it,
        // so the `mrs` trap above hands the same value back.
        let tp = sys::uc_get(uc, sys::UC_X0 + 8 * rt as usize);
        set_thread_tp(tp);
        sys::uc_set(uc, sys::UC_PC, pc + 4);
    } else if imm == Some(aarch64::BRK_THREAD_START) {
        // A new guest thread's first instruction. The register file the parent
        // had at `clone` is installed here, which is what Linux gives a child;
        // the pc comes out of that file, so this does not resume at pc + 4.
        with_thread(|thread| install_start_regs(thread, uc));
    } else if imm != Some(aarch64::BRK_SYSCALL) {
        sys::write_str(2, "error: guest trapped at ");
        sys::write_hex(2, pc);
        match imm {
            Some(imm) => {
                sys::write_str(2, " (brk #");
                sys::write_dec(2, imm as u64);
                sys::write_str(2, ")\n");
            }
            None => sys::write_str(2, " (not a brk)\n"),
        }
        sys::jump_out(EXIT_GUEST_TRAP)
    } else {
        // A syscall. It is translated in ordinary context, on a cold stack, so
        // that `fork`, `pthread_create` and anything else that is not
        // async-signal-safe is legal there. `sigreturn` takes us to the
        // trampoline; the trampoline traps back here when it is done.
        if !sys::tramp_enter(uc, syscall_trampoline as extern "C" fn() -> ! as usize) {
            sys::write_str(2, "error: syscall trampolines nested too deep\n");
            sys::jump_out(EXIT_GUEST_TRAP);
        }
        return;
    }
    // Last, because `deliver` rewrites the context the guest is about to resume
    // from. A signal the guest raised itself, or one that arrived from outside
    // while this trap was being emulated, is waiting here.
    deliver_pending(uc);
}

/// Where a syscall is translated: ordinary context, on a cold stack, reached by
/// `sigreturn` from the trap handler.
///
/// It traps back with `brk #BRK_RESUME` rather than returning, because the frame
/// it was entered from is the kernel's, not a caller's.
extern "C" fn syscall_trampoline() -> ! {
    let saved = sys::tramp_saved();
    let pc = sys::uc_get(saved, sys::UC_PC);
    let nr = sys::uc_get(saved, sys::UC_X8);
    let a = guest_args(saved);
    if TRACE_SYSCALLS.load(Ordering::Relaxed) {
        trace_syscall(pc, nr, &a, sys::uc_get(saved, sys::UC_SP));
    }
    // Bound first, not matched directly: a temporary in a `match` scrutinee
    // lives for the whole match, which would hold the runtime lock across the
    // `Sigreturn` arm's own `runtime()` call.
    let result = with_thread(|thread| runtime().translate(thread, nr, a, &mut HostMem));
    match result {
        SysResult::Value(v) => {
            sys::uc_set(saved, sys::UC_X0, v);
            sys::uc_set(saved, sys::UC_PC, pc + 4);
        }
        SysResult::Exit(code) => sys::jump_out(code),
        // `exit_group` from a worker: no frame here leads back to the report, so
        // the process ends the way the kernel would end it.
        SysResult::ExitProcess(code) => sys::exit_now(code),
        // The restorer stub trapped here. Resume at the restored pc, not after
        // the `brk`, because the pc came out of the frame.
        SysResult::Sigreturn => {
            if !with_thread(|thread| runtime().sigreturn(thread, saved, &mut HostMem)) {
                sys::uc_set(saved, sys::UC_X0, errno(LINUX_ENOSYS));
                sys::uc_set(saved, sys::UC_PC, pc + 4);
            }
        }
        // The guard from `translate` is gone: `result` owns `op`, and `op` owns
        // copies of everything it needs. Nothing is locked here, which is the
        // whole point — a blocking `read` must not hold the runtime lock, or
        // every other thread stalls on its next syscall.
        SysResult::Blocking(op) => {
            let value = commit(op.perform(), &mut HostMem);
            sys::uc_set(saved, sys::UC_X0, value);
            sys::uc_set(saved, sys::UC_PC, pc + 4);
        }
        // `clone` returns twice: the parent resumes after the `brk` with the
        // child's tid, the child starts at the same pc with 0.
        SysResult::Clone(op) => {
            // The child's register file is the parent's, taken here because this
            // is the last point where the parent's context is in hand. Leaked:
            // the child owns it and frees it in `install_start_regs`.
            let regs = Box::into_raw(Box::new(snapshot_regs(saved, op.sp, pc + 4)));
            let start = Box::new(ChildStart {
                tid: runtime().take_tid(),
                op,
                stub: 0,
                regs: regs as u64,
            });
            let value = create_thread(start);
            sys::uc_set(saved, sys::UC_X0, value);
            sys::uc_set(saved, sys::UC_PC, pc + 4);
        }
        // `fork` returns twice: the parent resumes after the `brk` with the
        // child's pid, the child with 0. The lock is not held here, so the child
        // inherits it unlocked.
        SysResult::Fork => {
            let pid = sys::fork_host();
            if pid == 0 {
                // The child's main thread is this one, not the parent's, and it
                // has no joiner waiting on a `clear_child_tid` word.
                let mut rt = runtime();
                rt.main_handle = sys::current_host_thread();
                drop(rt);
                with_thread(|thread| thread.clear_tid = 0);
                FORKED_CHILD.with(|f| f.set(true));
            }
            let value = if pid < 0 {
                guest_errno(sys::last_errno())
            } else {
                pid as u64
            };
            sys::uc_set(saved, sys::UC_X0, value);
            sys::uc_set(saved, sys::UC_PC, pc + 4);
        }
        // `execve` replaces the process image, so it never returns on success.
        // No lock is held here, which is what lets `execv` run at all.
        SysResult::Exec(op) => {
            let err = sys::execv(&op.exe, &op.argv, &op.envp);
            // Only reached on failure.
            sys::uc_set(saved, sys::UC_X0, guest_errno(err));
            sys::uc_set(saved, sys::UC_PC, pc + 4);
        }
    }
    sys::brk_resume()
}

/// The bytes of a sequence of instruction words, little-endian.
pub(crate) fn insn_bytes(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}

/// Emit `code` into a fresh sealed code page and return its address.
///
/// Every stub cold writes is one page of instructions that never changes, so the
/// allocation, the copy and the seal are always the same three steps. XNU allows
/// only one non-contiguous RX seal per JIT mapping, which is why each stub gets
/// its own page rather than sharing the image's.
pub(crate) fn emit_code(mem: &mut dyn Mem, code: &[u8]) -> Result<u64, String> {
    let page = sys::host_page_size();
    if code.len() > page {
        return Err(format!(
            "stub is {} bytes, more than one host page ({page})",
            code.len()
        ));
    }
    let at = mem.alloc_code(page)?;
    mem.copy_to(at, code)?;
    mem.seal_exec(at, code.len() as u64)?;
    Ok(at)
}

impl Process {
    /// A runtime with no guest in it: the state a syscall can reach before
    /// `run_guest` publishes the real one.
    pub(crate) fn empty() -> Process {
        Process {
            images: Vec::new(),
            global: Scope::default(),
            global_len: 0,
            dirs: Vec::new(),
            root: PathBuf::new(),
            tp: 0,
            stack_top: 0,
            rtld_global: 0,
            error: None,
            error_buf: 0,
            fds: Vec::new(),
            heap_base: 0,
            heap_brk: 0,
            sigactions: vec![None; LINUX_NSIG as usize],
            sig_restorer: 0,
            next_tid: FIRST_CLONE_TID,
            threads: HashMap::new(),
            main_handle: sys::current_host_thread(),
            exit_group: false,
            exiting: false,
            thread_stub: 0,
            native_base: 0,
            futex: FutexTable::default(),
            warned: std::collections::HashSet::new(),
            comm: *b"cold\0\0\0\0\0\0\0\0\0\0\0\0",
            fs: FsRoot::new(FsMode::Passthrough, b"/"),
            exec: None,
            inherit_fds: None,
        }
    }

    /// The one runtime the global ever holds: empty, with the guest's standard
    /// descriptors already in place.
    ///
    /// Seeding here rather than on first use is what lets the table have no
    /// "seeded yet" flag. Every `Process` behind `RUNTIME` comes from this
    /// constructor, so the table is always seeded, and `start` keeps it.
    pub(crate) fn seeded() -> Process {
        let mut rt = Process::empty();
        for fd in [0, 1, 2] {
            // A `dup` that fails leaves the guest pointing at the host's own
            // descriptor, unowned: better than a guest with no stdout.
            let entry = match sys::dup_fd(fd) {
                Ok(copy) => HostFd::new(copy, true),
                Err(_) => HostFd::new(fd, false),
            };
            rt.fds.push(Some(entry));
        }
        rt
    }

    /// The descriptor table an exec'd image inherits.
    ///
    /// The host descriptors are already open in this process — `execv` keeps
    /// everything the guest did not mark `O_CLOEXEC` — so this only has to
    /// rebuild the guest's numbering. A descriptor the kernel closed is skipped
    /// rather than mapped to a number that would fail on first use.
    ///
    /// Each one is `dup`ed, for the same reason [`Process::seeded`] dups the
    /// standard three: a guest fd must not be a host fd, or `close(1)` in the
    /// guest would take cold's own stdout with it. The inherited original is
    /// then closed, so the guest's `close` still reaches the last reference —
    /// otherwise a pipe's write end would stay open and the reader would never
    /// see EOF. The standard three are the exception: cold writes its own
    /// diagnostics to them.
    fn fds_from(inherit: &[(u64, i32)]) -> Vec<Option<HostFd>> {
        let mut fds: Vec<Option<HostFd>> = Vec::new();
        for &(guest, host) in inherit {
            let Ok(idx) = usize::try_from(guest) else {
                continue;
            };
            if idx >= MAX_GUEST_FDS || sys::fcntl_fd(host, sys::F_GETFD, 0).is_err() {
                continue;
            }
            let copy = match sys::dup_fd(host) {
                Ok(copy) => copy,
                // No descriptor to spare: point at the inherited one and leave
                // it open, which is better than a guest with no descriptor.
                Err(_) => host,
            };
            if copy != host && !(0..=2).contains(&host) {
                let _ = sys::close_fd(host);
            }
            while fds.len() <= idx {
                fds.push(None);
            }
            fds[idx] = Some(HostFd::new(copy, true));
        }
        fds
    }

    /// The runtime for a guest that is about to start: the images and scope the
    /// loader just built, plus the search path a later `dlopen` needs.
    pub(crate) fn new(
        images: Vec<Image>,
        scope: Scope,
        dirs: Vec<PathBuf>,
        root: PathBuf,
        tp: u64,
        native_base: u64,
        fs: FsRoot,
    ) -> Process {
        Process {
            global_len: images.len(),
            global: scope,
            images,
            dirs,
            root,
            tp,
            native_base,
            fs,
            ..Process::empty()
        }
    }

    /// How the guest's paths map onto the host's.
    pub(crate) fn fs(&self) -> &FsRoot {
        &self.fs
    }

    /// Record how to re-exec cold, for a guest `execve`.
    pub(crate) fn set_exec(&mut self, exec: Option<ExecSpec>) {
        self.exec = exec;
    }

    /// Seed the descriptor table from an exec'd image's, instead of `dup`ing
    /// 0/1/2. A mapping whose host descriptor is gone is skipped: the kernel
    /// closed it during `execv` because the guest asked for `O_CLOEXEC`.
    pub(crate) fn set_inherit_fds(&mut self, fds: Vec<(u64, i32)>) {
        self.inherit_fds = Some(fds);
    }

    /// The guest's `chdir`.
    ///
    /// In passthrough the host's cwd is the guest's, so the host does the work.
    /// When the guest is isolated cold tracks the cwd and leaves the host's
    /// alone: cold's own file access must not move with the guest.
    pub(crate) fn chdir(&mut self, path: &[u8]) -> Result<(), u64> {
        if self.fs.mode() == FsMode::Passthrough {
            return sys::chdir_path(path).map_err(guest_errno);
        }
        // Already resolved, so this only has to check it is a directory.
        let st = sys::fstatat_path(sys::AT_FDCWD, path).map_err(guest_errno)?;
        if st.st_mode & sys::S_IFMT != sys::S_IFDIR {
            return Err(LINUX_ENOTDIR);
        }
        let path = match path.iter().position(|&b| b == 0) {
            Some(n) => &path[..n],
            None => path,
        };
        self.fs.set_cwd(path);
        Ok(())
    }

    /// Take over the state the loader built, keeping what the guest already
    /// has.
    ///
    /// `self` is the runtime the guest has been using — empty, or holding what
    /// an ifunc resolver did before `run_guest` got here. `rt` is the one the
    /// loader just built, and it knows nothing about descriptors or the heap.
    /// Those belong to the guest, so they survive the handover.
    pub(crate) fn start(&mut self, rt: Process) {
        let carried = std::mem::replace(self, rt);
        // The thread pointer has two writers — `set_tp`, which publishes it
        // before the first ifunc resolver runs, and `Process::new`, which the
        // loader calls with the same value — and only one value. If they ever
        // disagreed, guest code that ran before `run_guest` would have read a
        // different thread pointer than the guest does afterwards.
        debug_assert!(
            carried.tp == 0 || carried.tp == self.tp,
            "thread pointer moved across the handover: {:#x} -> {:#x}",
            carried.tp,
            self.tp
        );
        // An exec'd image brings its own table; a fresh load keeps the one the
        // guest already has.
        self.fds = match self.inherit_fds.take() {
            Some(inherit) => Process::fds_from(&inherit),
            None => carried.fds,
        };
        self.heap_base = carried.heap_base;
        self.heap_brk = carried.heap_brk;
        // The previous guest's handlers are still installed on the host while
        // `sigactions` is now empty, so the first one of those signals to arrive
        // would reach `deliver` with no action to run. Put them back, and drop
        // anything parked for the guest that is gone.
        for (sig, action) in carried.sigactions.iter().enumerate() {
            if action.is_some() {
                if let Some(host) = sys::linux_to_darwin_signal(sig as u64) {
                    let _ = sys::reset_signal(host);
                }
            }
        }
        HELD_SIGNALS.with(|h| h.set(0));
    }

    /// Whether the guest runs on the CPU rather than the interpreter. Only the
    /// native engine has an interrupted context to rewrite, so only it can
    /// enter a guest handler.
    pub(crate) fn native(&self) -> bool {
        self.arch() == Some(ArchKind::AArch64)
    }

    /// The guest's arch, which is the main image's. `None` before a guest is
    /// loaded, which is the only state in which there is nothing to `dlopen`
    /// for.
    pub(crate) fn arch(&self) -> Option<ArchKind> {
        ArchKind::from_machine(self.images.first()?.ehdr.machine)
    }

    /// The next guest tid, skipping the process id so the main thread's tid
    /// stays unique.
    ///
    /// Called before the host thread exists, so a failed `pthread_create` burns
    /// a tid. Linux does not reuse tids either.
    pub(crate) fn take_tid(&mut self) -> u64 {
        let tid = self.next_tid;
        self.next_tid += 1;
        if self.next_tid == sys::pid() {
            self.next_tid += 1;
        }
        tid
    }

    /// The stub a new guest thread starts on, allocated on the first `clone`.
    ///
    /// One stub serves every thread: the stack pointer and the entry pc arrive
    /// as arguments, so nothing about it is per-thread.
    pub(crate) fn thread_stub(&mut self) -> Result<u64, String> {
        if self.thread_stub != 0 {
            return Ok(self.thread_stub);
        }
        // `HostMem` rather than the `mem` the loader threads through: this is
        // reached from `create_thread`, which runs in `run_guest_body`'s frame
        // and has no engine parameter. It is unreachable on the interpreter,
        // because `clone_thread` refuses there.
        self.thread_stub = emit_code(&mut HostMem, &insn_bytes(&aarch64::THREAD_STUB_WORDS))?;
        Ok(self.thread_stub)
    }
}

#[cfg(test)]
mod tests;

