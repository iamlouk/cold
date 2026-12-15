//! What the loader does while the guest runs.
//!
//! `Process` holds what every thread shares, `Thread` what each thread owns. The runtime
//! exists before the guest does, because ifunc resolvers are guest code and may syscall.
//! A syscall that can block returns a `BlockingOp` so the caller can drop the lock first.
//!
//! A guest thread is a host thread: `clone` is emulated in the SIGTRAP handler.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::ffi::c_void;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use crate::aarch64;
use crate::arch::ArchKind;
use crate::elf::PAGE_SIZE;
use crate::layer::{FileHandle, LayerStat, SetAttr};
use crate::load::{
    apply_ifuncs, build_initial_stack, find_image, find_library, init_functions, leak_str,
    load_needed, patch_and_seal, read_leaked, relocate, EnvSpec, ExecSpec, Image, PendingIfunc,
    RelocCtx, Scope, STACK_SIZE,
};
use crate::mem::{
    HostMem, Mem, MemAccess, MemMap, MAP_ANONYMOUS, MAP_SHARED, PROT_EXEC, PROT_WRITE,
};
use crate::rtld::{build_link_map, global, linkmap, setup_rtld_global, RtldGlobal};
use crate::sys;
use crate::sys::HostThread;

#[cfg(feature = "rv64")]
use simrv64i::cpu::{EcallOutcome, SyscallHandler, CPU};
#[cfg(feature = "rv64")]
use simrv64i::insts::{
    Error as InterpError, REG_A0, REG_A1, REG_A2, REG_A3, REG_A4, REG_A5, REG_A7, REG_RA, REG_SP,
    REG_TP,
};
#[cfg(feature = "rv64")]
use simrv64i::{Memory, MEMORY_SIZE};

// Split by what owns the state. These reach back through `super::*`.
mod dlopen;
pub(crate) mod engine;
mod fs;
mod native;
mod regs;

pub use fs::{FsMode, FsRoot, FsView};
// Shared with `layer.rs`, which implements the stack over these helpers.
pub(crate) use fs::{canonical, next_component, strip_nul, walk, NAME_MAX, READ_CHUNK};
mod signal;
mod syscall;
mod sysnames;
mod thread;

pub(crate) use dlopen::*;
pub(crate) use engine::*;
pub(crate) use native::*;
pub(crate) use regs::*;
pub(crate) use signal::*;
pub(crate) use syscall::*;
pub(crate) use sysnames::*;
pub(crate) use thread::*;

// Linux aarch64 syscall numbers (asm-generic table, shared with riscv64).
/// `poll`: asm-generic defines no `poll` — nr 7 is `fsetxattr` there, only `ppoll` (73)
/// exists — but cold answers nr 7 as `poll` anyway for x86-numbered userspace; see the
/// `LINUX_SYS_POLL` arm in syscall.rs.
pub(crate) const LINUX_SYS_POLL: u64 = 7;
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
pub(crate) const LINUX_SYS_GET_ROBUST_LIST: u64 = 100;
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
pub(crate) const LINUX_SYS_GETGROUPS: u64 = 158;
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

// Linux `wait4` option bits; `WCONTINUED` differs from Darwin's, so they are mapped by name.
pub(crate) const LINUX_WNOHANG: i32 = 1;
pub(crate) const LINUX_WUNTRACED: i32 = 2;
pub(crate) const LINUX_WCONTINUED: i32 = 8;
pub(crate) const LINUX_SYS_PRLIMIT64: u64 = 261;
pub(crate) const LINUX_SYS_RENAMEAT2: u64 = 276;
pub(crate) const LINUX_SYS_GETRANDOM: u64 = 278;
pub(crate) const LINUX_SYS_MEMBARRIER: u64 = 283;
pub(crate) const LINUX_SYS_STATX: u64 = 291;
/// `rseq`: glibc calls it from every new thread and treats failure as fatal.
pub(crate) const LINUX_SYS_RSEQ: u64 = 293;
/// `struct rseq`'s size, which is also its required alignment.
pub(crate) const RSEQ_SIZE: u64 = 32;
/// `RSEQ_FLAG_UNREGISTER`: the only flag Linux defines.
pub(crate) const RSEQ_FLAG_UNREGISTER: u64 = 1;
/// `struct robust_list_head`'s size, which `set_robust_list` insists on: `list`, `futex_offset`, `list_op_pending`.
pub(crate) const ROBUST_LIST_HEAD_SIZE: u64 = 24;
pub(crate) const LINUX_SYS_CLONE3: u64 = 435;

// Linux `madvise` advice numbers; `MADV_FREE` is 8 here and 5 on Darwin, so they are mapped by name.
pub(crate) const LINUX_MADV_NORMAL: u64 = 0;
pub(crate) const LINUX_MADV_RANDOM: u64 = 1;
pub(crate) const LINUX_MADV_SEQUENTIAL: u64 = 2;
pub(crate) const LINUX_MADV_WILLNEED: u64 = 3;
pub(crate) const LINUX_MADV_DONTNEED: u64 = 4;
pub(crate) const LINUX_MADV_FREE: u64 = 8;

// Linux errno values. Only the ones cold names: `guest_errno` passes the rest through unchanged.
pub(crate) const LINUX_EPERM: u64 = 1;
pub(crate) const LINUX_ENOENT: u64 = 2;
pub(crate) const LINUX_EIO: u64 = 5;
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
pub(crate) const LINUX_EROFS: u64 = 30;
pub(crate) const LINUX_ENAMETOOLONG: u64 = 36;
pub(crate) const LINUX_ENOSYS: u64 = 38;
pub(crate) const LINUX_ENOTEMPTY: u64 = 39;
pub(crate) const LINUX_ELOOP: u64 = 40;
pub(crate) const LINUX_EPROTO: u64 = 71;
pub(crate) const LINUX_EOVERFLOW: u64 = 75;
pub(crate) const LINUX_ESTALE: u64 = 116;
pub(crate) const LINUX_EDQUOT: u64 = 122;
pub(crate) const LINUX_ETIMEDOUT: u64 = 110;
pub(crate) const LINUX_EEXIST: u64 = 17;
pub(crate) const LINUX_EXDEV: u64 = 18;
pub(crate) const LINUX_EISDIR: u64 = 21;
pub(crate) const LINUX_EINTR: u64 = 4;

// `futex` operations. The low seven bits are the command; the flags above are orthogonal.
pub(crate) const FUTEX_WAIT: u32 = 0;
pub(crate) const FUTEX_WAKE: u32 = 1;
pub(crate) const FUTEX_REQUEUE: u32 = 3;
pub(crate) const FUTEX_CMP_REQUEUE: u32 = 4;
pub(crate) const FUTEX_WAKE_OP: u32 = 5;
pub(crate) const FUTEX_WAIT_BITSET: u32 = 9;
pub(crate) const FUTEX_WAKE_BITSET: u32 = 10;
/// The priority-inheritance ops. cold has no kernel-side lock to inherit through, so they run
/// as their non-PI equivalents — see `syscall::Process::futex`.
pub(crate) const FUTEX_LOCK_PI: u32 = 6;
pub(crate) const FUTEX_UNLOCK_PI: u32 = 7;
pub(crate) const FUTEX_TRYLOCK_PI: u32 = 8;
pub(crate) const FUTEX_WAIT_REQUEUE_PI: u32 = 11;
pub(crate) const FUTEX_CMP_REQUEUE_PI: u32 = 12;
pub(crate) const FUTEX_LOCK_PI2: u32 = 13;
pub(crate) const FUTEX_CMD_MASK: u64 = 0x7f;
pub(crate) const FUTEX_CLOCK_REALTIME: u64 = 256;
/// `FUTEX_WAIT` and `FUTEX_WAKE` are the bitset forms with every bit set.
pub(crate) const FUTEX_BITSET_MATCH_ANY: u32 = 0xffff_ffff;

// The Darwin numbers that differ from the Linux ones above; the rest are the same on both.
pub(crate) const DARWIN_EAGAIN: i32 = 35;
pub(crate) const DARWIN_ELOOP: i32 = 62;
pub(crate) const DARWIN_ENAMETOOLONG: i32 = 63;
pub(crate) const DARWIN_ENOTEMPTY: i32 = 66;
pub(crate) const DARWIN_EDQUOT: i32 = 69;
pub(crate) const DARWIN_ESTALE: i32 = 70;
pub(crate) const DARWIN_ENOSYS: i32 = 78;
pub(crate) const DARWIN_EOVERFLOW: i32 = 84;

// Linux `O_*` bits. Darwin's differ for every one, so `host_open_flags` translates by name.
/// `O_RDONLY` is zero, named so a read-only open does not pass a bare 0.
pub(crate) const LINUX_O_RDONLY: u64 = 0;
pub(crate) const LINUX_O_ACCMODE: u64 = 0o3;
pub(crate) const LINUX_O_WRONLY: u64 = 0o1;
pub(crate) const LINUX_O_RDWR: u64 = 0o2;
pub(crate) const LINUX_O_CREAT: u64 = 0o100;
pub(crate) const LINUX_O_EXCL: u64 = 0o200;
pub(crate) const LINUX_O_TRUNC: u64 = 0o1000;
pub(crate) const LINUX_O_APPEND: u64 = 0o2000;
pub(crate) const LINUX_O_NONBLOCK: u64 = 0o4000;
pub(crate) const LINUX_O_DIRECTORY: u64 = 0o40000;
// aarch64 overrides four of the generic `O_*` values: `O_NOFOLLOW` is 0o100000 here, not 0o400000.
pub(crate) const LINUX_O_NOFOLLOW: u64 = 0o100000;
pub(crate) const LINUX_O_CLOEXEC: u64 = 0o2000000;

// Linux `fcntl` commands. Darwin diverges from `F_GETOWN` on, so every one is translated by name.
pub(crate) const LINUX_F_DUPFD: u64 = 0;
pub(crate) const LINUX_F_GETFD: u64 = 1;
pub(crate) const LINUX_F_SETFD: u64 = 2;
pub(crate) const LINUX_F_GETFL: u64 = 3;
pub(crate) const LINUX_F_SETFL: u64 = 4;
pub(crate) const LINUX_F_SETOWN: u64 = 8;
pub(crate) const LINUX_F_GETOWN: u64 = 9;
pub(crate) const LINUX_F_DUPFD_CLOEXEC: u64 = 1030;

// Linux aarch64 `ioctl` requests. asm-generic spells these as literals, so aarch64 and riscv64 share them.
pub(crate) const LINUX_TCGETS: u64 = 0x5401;
/// `_IOR('T', 0x2A, struct termios2)`: direction, the 44-byte size and the 'T' type are all
/// part of the request, not just the number.
pub(crate) const LINUX_TCGETS2: u64 = 0x802C_542A;
pub(crate) const LINUX_TIOCGWINSZ: u64 = 0x5413;
pub(crate) const LINUX_FIONREAD: u64 = 0x541B;
pub(crate) const LINUX_FIONBIO: u64 = 0x5421;
pub(crate) const LINUX_FIONCLEX: u64 = 0x5450;
pub(crate) const LINUX_FIOCLEX: u64 = 0x5451;

// Linux `AT_*` flags. Darwin's differ for every one cold uses, so they are translated by name.
pub(crate) const LINUX_AT_SYMLINK_NOFOLLOW: u64 = 0x100;
pub(crate) const LINUX_AT_REMOVEDIR: u64 = 0x200;
pub(crate) const LINUX_AT_SYMLINK_FOLLOW: u64 = 0x400;
/// Accepted and dropped: macOS has no automounts, so the flag cannot change what the host does.
pub(crate) const LINUX_AT_NO_AUTOMOUNT: u64 = 0x800;

// `renameat2` flags.
pub(crate) const LINUX_RENAME_NOREPLACE: u64 = 1;
pub(crate) const LINUX_RENAME_EXCHANGE: u64 = 2;

/// `utimensat`'s two sentinel `tv_nsec` values.
pub(crate) const LINUX_UTIME_NOW: i64 = 0x3fff_ffff;
pub(crate) const LINUX_UTIME_OMIT: i64 = 0x3fff_fffe;

/// `faccessat`'s mode bits, the same on both systems. `F_OK` is zero, so it needs no constant.
pub(crate) const LINUX_R_OK: u64 = 4;
pub(crate) const LINUX_W_OK: u64 = 2;
pub(crate) const LINUX_X_OK: u64 = 1;

/// `clock_nanosleep`'s one flag.
pub(crate) const LINUX_TIMER_ABSTIME: u64 = 1;

/// `getrusage`'s `who` values, which are the same numbers on both systems.
pub(crate) const LINUX_RUSAGE_SELF: u64 = 0;
pub(crate) const LINUX_RUSAGE_CHILDREN: u64 = u64::MAX;
pub(crate) const LINUX_RUSAGE_THREAD: u64 = 1;

/// `prctl` operations cold answers. The rest are `EINVAL`, as on Linux.
pub(crate) const LINUX_PR_SET_PDEATHSIG: u64 = 1;
pub(crate) const LINUX_PR_GET_PDEATHSIG: u64 = 2;
pub(crate) const LINUX_PR_SET_DUMPABLE: u64 = 4;
pub(crate) const LINUX_PR_GET_DUMPABLE: u64 = 3;
pub(crate) const LINUX_PR_SET_NAME: u64 = 15;
pub(crate) const LINUX_PR_GET_NAME: u64 = 16;
pub(crate) const LINUX_PR_SET_NO_NEW_PRIVS: u64 = 38;
pub(crate) const LINUX_PR_GET_NO_NEW_PRIVS: u64 = 39;
/// `PR_SET_VMA` and its one sub-operation, which glibc's sanitizers use. Nothing to name here.
pub(crate) const LINUX_PR_SET_VMA: u64 = 0x5356_4d41;
pub(crate) const LINUX_PR_SET_VMA_ANON_NAME: u64 = 0;

/// `struct sysinfo` is 112 bytes.
pub(crate) const SYSINFO_SIZE: usize = 112;
/// Field offsets of `struct sysinfo` cold fills: `uptime`, the three `loads`, `totalram`,
/// `procs` (a u16) and `mem_unit` (a u32).
pub(crate) const SYSINFO_UPTIME: usize = 0;
pub(crate) const SYSINFO_LOADS: usize = 8;
pub(crate) const SYSINFO_TOTALRAM: usize = 32;
pub(crate) const SYSINFO_PROCS: usize = 80;
pub(crate) const SYSINFO_MEM_UNIT: usize = 104;

/// Linux `struct statfs` is 120 bytes on a 64-bit arch.
pub(crate) const STATFS_SIZE: usize = 120;

/// `struct tms` is four `clock_t`s, 8 bytes each on both systems.
pub(crate) const TMS_SIZE: usize = 32;

/// `struct rusage` is two `timeval`s and fourteen `long`s, 144 bytes, same order on both.
pub(crate) const RUSAGE_SIZE: usize = 144;
/// `ru_maxrss` is the third field, after the two `timeval`s.
pub(crate) const RUSAGE_MAXRSS: usize = 2;
/// Darwin reports `ru_maxrss` in bytes, Linux in KiB.
pub(crate) const BYTES_PER_KIB: i64 = 1024;

/// Serialize a host `rusage` into the guest's 144-byte `struct rusage`, converting
/// `ru_maxrss` from bytes to KiB. Shared by `getrusage` and `wait4`'s commit.
pub(crate) fn rusage_bytes(mut usage: [i64; 18]) -> [u8; RUSAGE_SIZE] {
    usage[RUSAGE_MAXRSS] /= BYTES_PER_KIB;
    let mut out = [0u8; RUSAGE_SIZE];
    for (i, v) in usage.iter().enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
    }
    out
}

/// `struct pollfd` is `{ int fd; short events; short revents; }` on both systems.
pub(crate) const POLLFD_SIZE: usize = 8;
/// `pollfd`'s `fd` and `events` offsets; `revents` follows at 6.
pub(crate) const POLLFD_FD: usize = 0;
pub(crate) const POLLFD_EVENTS: usize = 4;
/// `POLLNVAL`: the descriptor is not open. The same value on both systems.
pub(crate) const POLLNVAL: i16 = 0x020;
/// `POLLIN`/`POLLOUT`: readable/writable. The same values on both systems, and all a layer
/// fd (a regular file on Linux) can honestly report.
pub(crate) const POLLIN: i16 = 0x001;
pub(crate) const POLLOUT: i16 = 0x004;

// Linux aarch64 signal numbers cold can deliver; the rest are cold's own or uncatchable.
pub(crate) const LINUX_SIGTRAP: u64 = 5;
pub(crate) const LINUX_SIGBUS: u64 = 7;
pub(crate) const LINUX_SIGKILL: u64 = 9;
pub(crate) const LINUX_SIGSEGV: u64 = 11;
pub(crate) const LINUX_SIGSTOP: u64 = 19;
/// `_NSIG`: one past the highest signal number.
pub(crate) const LINUX_NSIG: u64 = 65;

// The *kernel* `struct sigaction` that `rt_sigaction` takes, not glibc's: 152
// bytes, handler/flags/restorer then the 128-byte `sigset_t`. glibc's own puts
// the mask second, so reading that layout here ignores every `sa_flags` bit.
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

/// `ss_flags`: the guest's alternate stack is disabled, or the thread is running on it.
pub(crate) const LINUX_SS_ONSTACK: u32 = 1;
pub(crate) const LINUX_SS_DISABLE: u32 = 2;
/// arm64 Linux's `MINSIGSTKSZ`: a smaller `ss_size` is refused with `ENOMEM`, and a signal
/// whose handler has `SA_ONSTACK` falls back to the normal stack.
pub(crate) const LINUX_MINSIGSTKSZ: u64 = 4096;

/// `siginfo_t` is 128 bytes; cold fills the three leading `int`s.
pub(crate) const SIGINFO_SIZE: usize = 128;
/// `{ int si_signo; int si_errno; int si_code; ... }`: `si_code` is the *third* word, and
/// `si_errno` stays zero.
pub(crate) const SIGINFO_SIGNO: u64 = 0;
pub(crate) const SIGINFO_CODE: u64 = 8;
/// `si_code` for a signal the process sent itself.
pub(crate) const LINUX_SI_USER: u32 = 0;

// `sa_flags` bits, from the sysroot's `bits/sigaction.h`.
pub(crate) const LINUX_SA_SIGINFO: u64 = 4;
pub(crate) const LINUX_SA_ONSTACK: u64 = 0x0800_0000;
pub(crate) const LINUX_SA_NODEFER: u64 = 0x4000_0000;
pub(crate) const LINUX_SA_RESETHAND: u64 = 0x8000_0000;

// `sigprocmask`'s `how`.
pub(crate) const LINUX_SIG_BLOCK: u64 = 0;
pub(crate) const LINUX_SIG_UNBLOCK: u64 = 1;
pub(crate) const LINUX_SIG_SETMASK: u64 = 2;

// The frame cold builds for a guest handler. Cold builds and reads it back, so the layout is cold's own.
pub(crate) const SIGFRAME_INFO: u64 = 0;
pub(crate) const SIGFRAME_UCONTEXT: u64 = SIGFRAME_INFO + SIGINFO_SIZE as u64;
pub(crate) const SIGFRAME_REGS: u64 = SIGFRAME_UCONTEXT + SIGINFO_SIZE as u64;
pub(crate) const SIGFRAME_SP: u64 = SIGFRAME_REGS + 31 * 8;
pub(crate) const SIGFRAME_PC: u64 = SIGFRAME_SP + 8;
/// `cpsr`, so the guest's condition flags survive a handler.
pub(crate) const SIGFRAME_PSTATE: u64 = SIGFRAME_PC + 8;
pub(crate) const SIGFRAME_MASK: u64 = SIGFRAME_PSTATE + 8;
/// The frame of the handler this one interrupted, or 0. A handler can be interrupted by another
/// signal, and each `rt_sigreturn` has to find the frame that was live when its own was built.
pub(crate) const SIGFRAME_PREV: u64 = SIGFRAME_MASK + 8;
pub(crate) const SIGFRAME_SIZE: u64 = SIGFRAME_PREV + 8;
/// The guest's `sp` must be 16-byte aligned at a call, so the frame is too.
pub(crate) const SIGFRAME_ALIGN: u64 = 16;

/// Linux's `AT_FDCWD`. Darwin's is -2, so `host_dirfd` translates it.
pub(crate) const AT_FDCWD: i64 = -100;
/// `AT_EMPTY_PATH`: "the path is empty, stat the descriptor itself".
pub(crate) const LINUX_AT_EMPTY_PATH: u64 = 0x1000;
/// `SEEK_SET`, the same number on both.
pub(crate) const SEEK_SET: i32 = 0;
pub(crate) const SEEK_CUR: i32 = 1;
pub(crate) const SEEK_END: i32 = 2;

/// `struct iovec` is `{ void *base; size_t len; }`.
pub(crate) const IOVEC_SIZE: u64 = 16;
/// `struct winsize` is four `unsigned short`s on both systems; only the request number differs.
pub(crate) const WINSIZE_SIZE: usize = 8;
/// `FIONREAD` and `FIONBIO` take a plain `int`.
pub(crate) const INT_SIZE: usize = 4;
/// A guest cannot make us walk an unbounded iovec array.
pub(crate) const MAX_IOV_COUNT: u64 = 1024;
/// The most entries `execve` reads from an argv or envp array; bounds `ARG_MAX`.
pub(crate) const MAX_EXEC_ARGS: u64 = 4096;
/// `struct utsname` is six 65-byte fields.
pub(crate) const UTSNAME_FIELD_LEN: usize = 65;
pub(crate) const UTSNAME_FIELDS: usize = 6;

/// Guest heap for `brk()`: one lazily-mapped RW region, bumped on demand.
pub(crate) const GUEST_HEAP_SIZE: usize = 1 << 20;

/// Darwin's `PATH_MAX`; a longer guest path is `ENAMETOOLONG`.
pub(crate) const GUEST_PATH_MAX: usize = 1024;
/// Room for a guest path plus the `--fs-root` prefix in front of it.
pub(crate) const PATH_BUF: usize = GUEST_PATH_MAX * 2;
/// Linux's default `RLIMIT_NOFILE`; more descriptors than this is `EMFILE`.
pub(crate) const MAX_GUEST_FDS: usize = 1024;

pub(crate) const EXIT_UNSUPPORTED_SYSCALL: i32 = 127;
/// The guest executed a `brk` that is not one of our syscall traps.
pub(crate) const EXIT_GUEST_TRAP: i32 = 126;

/// The main thread's tid. Linux gives it the process id, but `Thread::new()` is `const`.
pub(crate) const MAIN_TID: u64 = 0;

/// The first tid `clone` hands out; [`Process::take_tid`] skips the pid.
pub(crate) const FIRST_CLONE_TID: u64 = 2;

// `clone` flags. Only the thread case is supported: a `fork` would need a second address space.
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
/// `CLONE_DETACHED` has been a no-op since Linux 2.6.16, but musl passes it on every `pthread_create`.
pub(crate) const LINUX_CLONE_DETACHED: u64 = 0x40_0000;

/// The `clone` flags cold implements. Anything else names a namespace, a process or
/// a tracer, so it is refused. `CLONE_VFORK` is absent on purpose: cold has no `exec`.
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

/// `CLONE_VFORK` is absent from [`CLONE_SUPPORTED`] on purpose.
const _: () = assert!(CLONE_SUPPORTED & LINUX_CLONE_VFORK == 0);

/// `struct clone_args`: eleven `__aligned_u64` fields, 88 bytes.
pub(crate) const CLONE_ARGS_SIZE: u64 = 88;
pub(crate) const CLONE_ARGS_FLAGS: u64 = 0;
pub(crate) const CLONE_ARGS_CHILD_TID: u64 = 16;
pub(crate) const CLONE_ARGS_PARENT_TID: u64 = 24;
pub(crate) const CLONE_ARGS_EXIT_SIGNAL: u64 = 32;
pub(crate) const CLONE_ARGS_STACK: u64 = 40;
pub(crate) const CLONE_ARGS_STACK_SIZE: u64 = 48;
/// The child's thread pointer, which `clone3` carries in the struct.
pub(crate) const CLONE_ARGS_TLS: u64 = 56;
/// `CLONE_ARGS_SIZE_VER0`: the smallest `size` the kernel accepts, covering every field cold reads.
pub(crate) const CLONE_ARGS_MIN: u64 = 64;

/// Every field cold reads has to sit inside [`CLONE_ARGS_MIN`].
const _: () = assert!(CLONE_ARGS_TLS + 8 <= CLONE_ARGS_MIN);

// ---------------------------------------------------------------------------
// The runtime.
// ---------------------------------------------------------------------------

/// An open layer file behind a guest fd: the handle is shared by `dup` (the file offset is
/// part of the open file, so a dup shares it, as on Linux), and behind a `Mutex` because a
/// blocking `read` on it runs with the runtime lock dropped.
pub(crate) type LayerHandle = Arc<Mutex<Box<dyn FileHandle>>>;

/// One guest file descriptor: a host descriptor (the legacy view's only kind) or an open
/// file on a layer stack. `Host` keeps today's exact behavior, so legacy mode is
/// bit-identical; `Layer` exists only in `FsView::Stack` mode.
pub(crate) enum Fd {
    Host(HostFd),
    Layer {
        /// The open handle, shared by `dup` (the file offset is part of the open file, so a
        /// dup shares it, as on Linux). Behind a `Mutex` because a blocking `read` on it runs
        /// with the runtime lock dropped, so the handle cannot stay inside the table's lock.
        handle: LayerHandle,
        /// A directory's listing, read once and handed out a record at a time.
        dir: Option<DirCache>,
        /// The normalized guest path the fd was opened as: `dirfd`-relative resolution,
        /// `fchdir` and the fd-based `fchmod`/`fchown` need it.
        path: Vec<u8>,
        /// The Linux `O_*` bits the descriptor was opened with, updated by `F_SETFL`; what
        /// `F_GETFL` answers.
        flags: u32,
        /// `FD_CLOEXEC`, as `F_GETFD`/`F_SETFD` see it.
        cloexec: bool,
    },
}

impl Fd {
    /// A freshly opened layer fd: the handle boxed behind its mutex, an empty listing
    /// cache, and the fcntl state the open flags imply.
    pub(crate) fn layer(handle: Box<dyn FileHandle>, path: Vec<u8>, flags: u32) -> Fd {
        Fd::Layer {
            handle: Arc::new(Mutex::new(handle)),
            dir: None,
            path,
            flags,
            cloexec: flags & LINUX_O_CLOEXEC as u32 != 0,
        }
    }

    /// A `dup` of this entry, when it is a layer fd: the handle (and so the file offset) is
    /// shared, the listing cache and cloexec are not — as on Linux for a plain `dup`.
    fn dup_layer(&self) -> Option<Fd> {
        match self {
            Fd::Layer {
                handle,
                path,
                flags,
                ..
            } => Some(Fd::Layer {
                handle: Arc::clone(handle),
                dir: None,
                path: path.clone(),
                flags: *flags,
                cloexec: false,
            }),
            _ => None,
        }
    }
}

/// A host descriptor behind a guest number.
pub(crate) struct HostFd {
    /// The host descriptor the guest's number stands for.
    fd: i32,
    /// Whether closing the guest's copy closes the host's. False for a borrowed one.
    owned: bool,
    /// A directory's listing, read once and handed out a record at a time.
    dir: Option<DirCache>,
}

impl HostFd {
    pub(crate) fn new(fd: i32, owned: bool) -> HostFd {
        HostFd {
            fd,
            owned,
            dir: None,
        }
    }
}

/// A directory listing in Linux `struct linux_dirent64` form, plus how far the guest has read.
pub(crate) struct DirCache {
    stream: Vec<u8>,
    pos: usize,
}

/// One thread asleep on a futex word. The `Mutex`/`Condvar` pair is per waiter, not per word,
/// because `FUTEX_WAKE` must wake exactly one thread on a word; `woken` is a `Mutex<bool>` so
/// the check and the sleep have no gap.
pub(crate) struct FutexWaiter {
    woken: Mutex<bool>,
    cv: Condvar,
    /// Which `FUTEX_WAIT_BITSET` bitsets this waiter accepts; a plain wait matches all.
    bitset: u32,
}

/// The threads asleep on each futex word, keyed by guest address. Guarded by the runtime lock:
/// the value check and the enqueue in `FUTEX_WAIT` must be atomic against `FUTEX_WAKE`. The
/// sleep itself is not under it — see [`BlockingOp`].
#[derive(Default)]
pub(crate) struct FutexTable {
    waiters: HashMap<u64, Vec<Arc<FutexWaiter>>>,
}

impl FutexTable {
    /// Put `waiter` to sleep on `addr`. The caller has already checked the word.
    fn enqueue(&mut self, addr: u64, waiter: Arc<FutexWaiter>) {
        self.waiters.entry(addr).or_default().push(waiter);
    }

    /// Wake up to `count` waiters on `addr` whose bitset intersects `bitset`. A woken
    /// waiter is removed here, so a second `FUTEX_WAKE` cannot count it twice.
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

    /// Move up to `count` waiters from `from` to `to`, and return how many moved. This is what
    /// `pthread_cond_broadcast` uses: moving waiters to the mutex's word makes them contend for
    /// it instead of all waking to find it taken.
    fn requeue(&mut self, from: u64, to: u64, count: u32) -> u32 {
        let Some(list) = self.waiters.get_mut(&from) else {
            return 0;
        };
        let moved: Vec<Arc<FutexWaiter>> = list
            .drain(..count.min(list.len() as u32) as usize)
            .collect();
        if list.is_empty() {
            self.waiters.remove(&from);
        }
        let n = moved.len() as u32;
        if n > 0 {
            self.waiters.entry(to).or_default().extend(moved);
        }
        n
    }

    /// Drop a waiter leaving `FUTEX_WAIT` on its own. One `wake` already removed is fine.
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
/// There is exactly one, behind [`RUNTIME`]. `Process::new` builds a value that
/// [`Process::start`] moves into it, because the runtime has to exist before the first ifunc
/// resolver runs. The lock is never held while guest code runs: that code may call `dlopen`.
pub(crate) struct Process {
    images: Vec<Image>,
    /// The global scope: the images the guest started with. `RTLD_LOCAL` means `dlopen` never adds to it.
    global: Scope,
    /// Cached `dlsym` scopes for `dlopen` handles, and `RTLD_NEXT` scopes keyed by the caller's
    /// image index. Cleared by every successful `open`: the image list grows, so the ranges change.
    handle_scopes: HashMap<u64, Scope>,
    next_scopes: HashMap<usize, Scope>,
    /// How many images the guest started with; the rest were `dlopen`ed.
    global_len: usize,
    dirs: Vec<PathBuf>,
    root: PathBuf,
    /// The main thread's thread pointer, which is the process's. A `clone` child's is in its own
    /// [`Thread::tp`].
    tp: u64,
    /// The initial `sp`, so an initialiser sees the same `(argc, argv, envp)` as the entry stub.
    stack_top: u64,
    /// `_rtld_global`'s address, or 0 for a guest with no ld.so.
    rtld_global: u64,
    /// The last `dlerror` message, cleared when the guest reads it.
    error: Option<String>,
    /// Where `dlerror` copies that message. One reused buffer: the guest must not free it.
    error_buf: u64,
    /// The guest's descriptors: the index is the guest's number, the value the entry behind
    /// it. A guest fd is not a host fd: the guest may close 1 and reopen it, and the
    /// loader's own diagnostics must keep working.
    fds: Vec<Option<Fd>>,
    /// The guest's `brk` region, and how far it has been bumped.
    heap_base: u64,
    heap_brk: u64,
    /// The guest's signal handlers, indexed by Linux signal number. Process-wide, as on Linux.
    sigactions: Vec<Option<GuestSigaction>>,
    /// The `rt_sigreturn` restorer stub, allocated on the first `rt_sigaction`. One serves every thread.
    sig_restorer: u64,
    /// The next guest tid to hand out; [`Process::take_tid`] skips the pid.
    next_tid: u64,
    /// Live guest threads: guest tid -> host thread. The main thread is not here — it is
    /// [`Process::main_handle`]. Host threads are detached, so an entry lives exactly as long
    /// as the thread: `reap_thread` removes it when the thread exits, which is what keeps a
    /// loop of `pthread_create`/`pthread_join` from growing this map (and leaking host
    /// threads) until process exit.
    threads: HashMap<u64, HostThread>,
    /// The main thread's host handle, so `tgkill` can address it.
    main_handle: HostThread,
    /// Set by `exit_group`, which ends the process rather than one thread.
    exit_group: bool,
    /// The stub a new guest thread starts on, allocated on the first `clone`. One serves every thread.
    thread_stub: u64,
    /// The page holding cold's own implementations of guest symbols, or 0. See [`NATIVE_SYMBOLS`].
    native_base: u64,
    /// The threads asleep on each futex word.
    futex: FutexTable,
    /// Syscalls cold has already warned about, so a hot one does not flood stderr.
    warned: std::collections::HashSet<u64>,
    /// The guest's `prctl(PR_SET_NAME)` string, 16 bytes NUL-padded. Only `PR_GET_NAME` reads it.
    comm: [u8; 16],
    /// The guest's filesystem view: the legacy mode/root/cwd triple, or a layer stack.
    fs: FsView,
    /// How to re-exec cold for a guest `execve`, or `None` when cold cannot repeat its own invocation.
    exec: Option<ExecSpec>,
    /// The descriptor table an exec'd image inherits, as guest fd -> host fd. `None` for a fresh load.
    inherit_fds: Option<Vec<(u64, i32)>>,
    /// Set in a process this one forked: it loaded nothing, so it prints no report.
    forked: bool,
    /// Set for a musl `PT_INTERP` handoff: the guest's own ld.so runs, so cold skips every
    /// glibc-ld.so emulation step and jumps to the interpreter's entry instead.
    musl: bool,
    /// `AT_BASE`: the interpreter's load address, for the musl handoff.
    at_base: u64,
}

impl Process {
    /// Record a live guest thread's host handle, keyed by its guest tid.
    pub(crate) fn register_thread(&mut self, tid: u64, handle: HostThread) {
        self.threads.insert(tid, handle);
    }

    /// Set the main thread's host handle, so `tgkill` can address it.
    pub(crate) fn set_main_handle(&mut self, handle: HostThread) {
        self.main_handle = handle;
    }

    /// Mark this process as a fork child: it loaded nothing, so it prints no report.
    pub(crate) fn mark_forked(&mut self) {
        self.forked = true;
    }
}

/// The half of the loader's state that belongs to one thread. One per host thread, in a
/// thread-local, so a guest thread's `rt_sigprocmask` cannot change another's. Fields are
/// private to `runtime/` (its submodules can still reach them); other modules go through
/// the accessors.
pub(crate) struct Thread {
    /// This thread's guest tid, or [`MAIN_TID`] for the main thread. Read it through [`Thread::tid`].
    tid: u64,
    /// Where to clear this thread's tid when it exits. `pthread_join` waits on this word.
    clear_tid: u64,
    /// The guest's blocked mask, one bit per Linux signal number. A blocked signal is held in `sig_pending`.
    /// `u128` so Linux's signal 64 (`1 << 64`) has a bit; the guest-facing mask is still 8 bytes.
    sig_blocked: u128,
    /// Signals that arrived while blocked, waiting for `rt_sigprocmask`.
    sig_pending: u128,
    /// The guest's alternate stack, if it set one.
    sig_altstack: Option<GuestAltStack>,
    /// The frame a running guest handler will `rt_sigreturn` from, or 0. Frames chain through
    /// [`SIGFRAME_PREV`], so a handler interrupted by another signal returns to the right one.
    sig_frame: u64,
    /// This thread's thread pointer, or `None` for the main thread, whose pointer lives
    /// in [`Process::tp`]. `None` rather than 0, because `clone(CLONE_SETTLS, …, tls = 0)`
    /// gives a child a pointer of literally zero.
    tp: Option<u64>,
    /// The register file this thread starts with, or 0 once it has started. Linux gives a `clone`
    /// child the parent's registers, and glibc's wrapper passes the start routine and its argument
    /// in x0/x1 across the `svc`.
    start_regs: u64,
    /// This thread's robust-list head, as `set_robust_list` gave it. Recorded so `get_robust_list`
    /// round-trips; never walked at exit. A `clone` child starts with none, as Linux does.
    robust_list: u64,
}

impl Thread {
    /// The main thread's state, which is what a thread-local starts as.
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
            robust_list: 0,
        }
    }

    /// This thread's guest tid. The main thread's is the process id, which a `const fn` cannot call.
    pub(crate) fn tid(&self) -> u64 {
        if self.tid == MAIN_TID {
            sys::pid()
        } else {
            self.tid
        }
    }

    /// Whether this is the thread that started the guest.
    pub(crate) fn is_main(&self) -> bool {
        self.tid == MAIN_TID
    }

    /// This thread's thread pointer, or `None` before the guest set one.
    pub(crate) fn tp(&self) -> Option<u64> {
        self.tp
    }

    /// Record this thread's thread pointer.
    pub(crate) fn set_tp(&mut self, tp: Option<u64>) {
        self.tp = tp;
    }

    /// The word to clear when this thread exits, or 0.
    pub(crate) fn clear_tid(&self) -> u64 {
        self.clear_tid
    }

    /// Set the word to clear when this thread exits (`set_tid_address`).
    pub(crate) fn set_clear_tid(&mut self, addr: u64) {
        self.clear_tid = addr;
    }

    /// This thread's robust-list head, or 0 before `set_robust_list`.
    pub(crate) fn robust_list(&self) -> u64 {
        self.robust_list
    }

    /// Record this thread's robust-list head (`set_robust_list`).
    pub(crate) fn set_robust_list(&mut self, head: u64) {
        self.robust_list = head;
    }

    /// Merge parked host signals into this thread's pending set.
    pub(crate) fn add_pending(&mut self, word: u128) {
        self.sig_pending |= word;
    }

    /// Take the register file a `clone` child starts with, leaving 0.
    pub(crate) fn take_start_regs(&mut self) -> u64 {
        std::mem::take(&mut self.start_regs)
    }

    /// A `clone` child's starting state, handed over through `ChildStart`.
    pub(crate) fn for_child(
        tid: u64,
        clear_tid: u64,
        sig_blocked: u128,
        tp: Option<u64>,
        start_regs: u64,
    ) -> Thread {
        Thread {
            tid,
            clear_tid,
            sig_blocked,
            tp,
            start_regs,
            ..Thread::new()
        }
    }
}

thread_local! {
    /// The calling thread's half of the runtime state. `const` init and no destructor:
    /// this is read from inside a signal handler.
    static THREAD: RefCell<Thread> = const { RefCell::new(Thread::new()) };
}

/// Run `f` with the calling thread's state.
///
/// Panics if the state is already borrowed: a signal handler must use [`try_with_thread`].
pub(crate) fn with_thread<R>(f: impl FnOnce(&mut Thread) -> R) -> R {
    try_with_thread(f).expect("thread state borrowed across a trap")
}

/// [`with_thread`], but `None` when the state is already borrowed. A signal handler can interrupt
/// a trap that holds the borrow, so it parks the signal rather than panicking inside a handler.
pub(crate) fn try_with_thread<R>(f: impl FnOnce(&mut Thread) -> R) -> Option<R> {
    THREAD.with(|t| t.try_borrow_mut().ok().map(|mut t| f(&mut t)))
}

/// The parts of a `dlopen` that run guest code, and so happen after the lock is released.
#[derive(Default)]
pub(crate) struct Pending {
    ifuncs: Vec<PendingIfunc>,
    inits: Vec<u64>,
}

/// What a translated syscall does to the machine.
pub(crate) enum SysResult {
    /// The value the guest sees in a0 (a negative errno on failure).
    Value(u64),
    /// This thread asked to exit. The caller jumps out of its own `run_guest_body`.
    Exit(i32),
    /// `exit_group` from a thread that is not the main one: no frame leads back to the report.
    ExitProcess(i32),
    /// `rt_sigreturn`: restore the machine from the frame a handler left. Only the native engine can.
    Sigreturn,
    /// The syscall needs a host call that may block. The caller drops the runtime lock first.
    Blocking(BlockingOp),
    /// `clone`: a new guest thread, created outside the trap handler because
    /// `pthread_create` is not async-signal-safe.
    Clone(CloneOp),
    /// `fork`/`vfork`: a second process, performed with no lock held.
    Fork,
    /// `execve`: re-exec cold with a new image, with no lock held.
    Exec(ExecOp),
}

/// An `execve`, with everything the host call needs copied out of the guest. For a Linux ELF
/// of the guest's arch, cold re-execs *itself*, so the new argv, environment and descriptors
/// travel as command-line arguments. For a host-native image, `host_image` is set and the
/// process execs it directly, with the descriptors placed at the guest's numbers.
pub(crate) struct ExecOp {
    /// cold's own binary.
    pub(crate) exe: PathBuf,
    /// The new program's argument vector, `argv[0]` included.
    pub(crate) argv: Vec<String>,
    /// The guest's environment, which becomes the new program's own.
    pub(crate) envp: Vec<String>,
    /// Guest=host descriptor pairs, for a host-native exec.
    pub(crate) fds: Vec<(u64, i32)>,
    /// Set when the image is a host-native executable: exec it directly, no cold wrapper.
    pub(crate) host_image: Option<String>,
}

/// A `clone` that needs a host thread. Everything is copied out of the guest in `translate`, so it
/// needs no lock and no guest memory.
pub(crate) struct CloneOp {
    /// The child's stack pointer.
    pub(crate) sp: u64,
    /// Where the parent writes the child's tid (`CLONE_PARENT_SETTID`), or 0.
    pub(crate) parent_tid: u64,
    /// Where the child's own tid is written (`CLONE_CHILD_SETTID`), or 0. The *parent*
    /// writes it, before the thread starts.
    pub(crate) child_tid: u64,
    /// Where the child clears its tid on exit (`CLONE_CHILD_CLEARTID`), or 0.
    pub(crate) clear_tid: u64,
    /// The signal mask the child inherits, which is the parent's.
    pub(crate) sig_blocked: u128,
    /// The child's thread pointer (`CLONE_SETTLS`), or `None` to inherit. `Some(0)` is a real request for zero.
    pub(crate) tls: Option<u64>,
}

/// What a new guest thread needs to start, handed to it through `pthread_create`'s argument.
pub(crate) struct ChildStart {
    /// Everything the guest asked for, copied out of the trap.
    pub(crate) op: CloneOp,
    pub(crate) tid: u64,
    /// The shared entry stub, filled in by `create_thread`.
    pub(crate) stub: u64,
    /// The parent's register file, leaked for the child. See [`THREAD_REGS`].
    pub(crate) regs: u64,
}

/// How many `u64`s a thread's starting register file holds: x0..x30, then sp, then pc. Linux copies
/// the parent's register file into a `clone` child, and glibc's wrapper relies on it for x0 (the
/// start routine) and x1 (its argument).
pub(crate) const THREAD_REGS: usize = 33;
/// Where `sp` and `pc` sit in a [`THREAD_REGS`] block, after x0..x30.
pub(crate) const THREAD_REGS_SP: usize = 31;
pub(crate) const THREAD_REGS_PC: usize = 32;

/// Copy the interrupted thread's register file out of its `ucontext`. `sp` and `pc` are
/// passed in: the child's stack is the one `clone` was given.
pub(crate) fn snapshot_regs(uc: *mut c_void, sp: u64, pc: u64) -> [u64; THREAD_REGS] {
    let mut regs = [0u64; THREAD_REGS];
    regs[..NREGS].copy_from_slice(&UcontextRegs::new(uc).snapshot());
    regs[THREAD_REGS_SP] = sp;
    regs[THREAD_REGS_PC] = pc;
    // What `clone` returns in the child, and what glibc's wrapper branches on.
    regs[0] = 0;
    regs
}

/// Install a new thread's starting register file into its `ucontext`. This is why the entry stub
/// traps instead of branching: restoring 31 registers needs a scratch register, and every register
/// is one the guest owns.
pub(crate) fn install_start_regs(thread: &mut Thread, uc: *mut c_void) {
    let block = thread.take_start_regs();
    if block == 0 {
        return;
    }
    // SAFETY: `block` is the `[u64; THREAD_REGS]` `clone` leaked for this thread, and
    // this is the only reader — the field is cleared above. Taking the box back frees it.
    let regs = unsafe { Box::from_raw(block as *mut [u64; THREAD_REGS]) };
    let mut rf = UcontextRegs::new(uc);
    for (i, value) in regs.iter().enumerate().take(NREGS) {
        rf.set(i, *value);
    }
    rf.set_sp(regs[THREAD_REGS_SP]);
    rf.set_pc(regs[THREAD_REGS_PC]);
}

/// A host call a syscall needs, with everything it needs already copied out of the guest.
/// `translate` returns one of these so the trap handler can drop the runtime lock first: a blocking
/// `read` that held it would stall every other guest thread.
pub(crate) enum BlockingOp {
    /// `read`: the bytes land in a bounce buffer and `commit` copies them back.
    Read {
        host: i32,
        buf: u64,
        len: usize,
    },
    /// `write`: the bytes were copied out of the guest in `translate`.
    Write {
        host: i32,
        data: Vec<u8>,
    },
    /// `writev`: one `write` per iovec, in order.
    Writev {
        host: i32,
        chunks: Vec<Vec<u8>>,
    },
    /// `openat`: the path was copied out of the guest in `translate`.
    OpenAt {
        dir: i32,
        path: Vec<u8>,
        flags: i32,
        mode: i32,
    },
    /// `close`: the entry was already taken out of the table, so no other thread can reach it.
    Close {
        host: i32,
    },
    /// `tgkill` for another thread. It must not run under the runtime lock: the
    /// target's `guest_signal_handler` needs that lock to build the frame.
    Signal {
        handle: HostThread,
        sig: i32,
    },
    /// `futex`: the waiter is already in the table, so a `FUTEX_WAKE` landing in between cannot be lost.
    FutexWait {
        addr: u64,
        waiter: Arc<FutexWaiter>,
        timeout: Option<Duration>,
    },
    /// `pread64`: like `Read`, but the offset is the caller's and the descriptor's position is left alone.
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
    Fsync {
        host: i32,
    },
    Ftruncate {
        host: i32,
        len: i64,
    },
    /// `pipe2`: the flags are applied to both ends once the host pipe exists; `buf` is the guest's `int[2]`.
    Pipe2 {
        buf: u64,
        flags: i32,
    },
    /// `nanosleep`: a duration already resolved from the guest's `timespec`, and where the remainder goes.
    Sleep {
        dur: Duration,
        rem: u64,
    },
    /// `wait4`: blocks until a child changes state. `status` and `rusage` are the guest's buffers,
    /// either may be 0.
    Wait4 {
        pid: i32,
        status: u64,
        options: i32,
        rusage: u64,
    },
    /// `poll`/`ppoll`: the guest's `pollfd` array was copied out in `translate`, and `buf` is
    /// where the `revents` words go back. `guest_fds` and `host_fds` are parallel; a guest number
    /// with no host descriptor is `-1` here, which `poll` ignores, and `POLLNVAL` in the answer.
    /// `layer` marks the entries that are layer fds (9p/proc): they have no host descriptor, so
    /// `perform` answers them as always ready instead of waiting on them.
    Ppoll {
        buf: u64,
        guest_fds: Vec<i32>,
        host_fds: Vec<sys::DarwinPollFd>,
        layer: Vec<bool>,
        timeout_ms: i32,
    },
    /// `getdents64` with no cached listing for `guest`: `fdopendir`/`readdir` do host I/O and
    /// allocate, so the read happens here, off the runtime lock. `buf`/`count` travel along so
    /// `commit` can finish the record packing once the listing is cached.
    ReadDir {
        guest: u64,
        host: i32,
        buf: u64,
        count: u64,
    },
    /// `openat` in `FsView::Stack` mode: the normalized guest path and the Linux `O_*` bits.
    /// The handle allocates, so this leaves the handler like the host `OpenAt` does.
    LayerOpen {
        path: Vec<u8>,
        flags: u32,
        mode: u32,
    },
    /// `getdents64` in Stack mode with no cached listing: the directory's normalized guest path.
    LayerReadDir {
        guest: u64,
        path: Vec<u8>,
        buf: u64,
        count: u64,
    },
    /// A stack mutation. The disk layer's tombstone bookkeeping allocates, so mutations leave
    /// the handler too.
    LayerOp(LayerOp),
    /// `read`/`write`/`writev`/`lseek`/`fstat`/`pread64`/`pwrite64` on a layer fd: the handle
    /// is cloned out of the table so the host call runs with the runtime lock dropped.
    LayerRead {
        handle: LayerHandle,
        buf: u64,
        len: usize,
    },
    LayerWrite {
        handle: LayerHandle,
        data: Vec<u8>,
    },
    LayerWritev {
        handle: LayerHandle,
        chunks: Vec<Vec<u8>>,
    },
    LayerLseek {
        handle: LayerHandle,
        off: i64,
        whence: i32,
    },
    LayerFstat {
        handle: LayerHandle,
        buf: u64,
    },
    LayerPread {
        handle: LayerHandle,
        buf: u64,
        len: usize,
        off: i64,
    },
    LayerPwrite {
        handle: LayerHandle,
        data: Vec<u8>,
        off: i64,
    },
    /// A file-backed `mmap` fill from a layer fd: read the whole range here, off the lock.
    LayerFill {
        handle: LayerHandle,
        base: u64,
        len: usize,
        off: u64,
        prot: u64,
    },
    /// Stack-mode path resolution, done here rather than in `translate`: a layer's walk
    /// (a 9p walk is a network round trip per component) allocates and blocks, so it must
    /// never run in the handler. The resolved paths are staged for the next `translate` pass.
    LayerResolve {
        raws: Vec<ResolveReq>,
    },
    /// `stat` by resolved path in Stack mode, off the handler for the same reason.
    LayerStatPath {
        path: Vec<u8>,
        follow_last: bool,
    },
    /// `readlinkat` by resolved path in Stack mode, off the handler.
    LayerReadlink {
        path: Vec<u8>,
    },
    /// `execve`'s image check/read in Stack mode: resolve happened, now stat, read and
    /// spool to a temp file — all of which allocate.
    LayerExecImage {
        path: Vec<u8>,
    },
}

/// One path a [`BlockingOp::LayerResolve`] resolves: the raw guest path (NUL-terminated),
/// the `dirfd` base (`None` = the tracked cwd), and whether the last component is followed.
pub(crate) struct ResolveReq {
    pub(crate) raw: Vec<u8>,
    pub(crate) base: Option<Vec<u8>>,
    pub(crate) follow_last: bool,
}

/// One mutating operation on the layer stack, performed off the SIGTRAP handler.
pub(crate) enum LayerOp {
    Mkdir {
        path: Vec<u8>,
        mode: u32,
    },
    Unlink {
        path: Vec<u8>,
        dir: bool,
    },
    Rename {
        old: Vec<u8>,
        new: Vec<u8>,
        noreplace: bool,
    },
    Symlink {
        target: Vec<u8>,
        path: Vec<u8>,
    },
    Link {
        old: Vec<u8>,
        new: Vec<u8>,
    },
    SetAttr {
        path: Vec<u8>,
        attr: SetAttr,
    },
    /// `chdir` by resolved path: stat, require a directory, set the tracked cwd.
    Chdir {
        path: Vec<u8>,
    },
    /// `mknodat`: create the node in the stack's first writable layer.
    Mknod {
        path: Vec<u8>,
        mode: u32,
        dev: u64,
    },
    /// `getxattr` on a resolved path: `size` 0 is the size probe, a smaller buffer is ERANGE.
    XattrGet {
        path: Vec<u8>,
        name: Vec<u8>,
        buf: u64,
        size: usize,
    },
    XattrList {
        path: Vec<u8>,
        buf: u64,
        size: usize,
    },
    /// `setxattr`; `options` are Darwin's, translated in `translate`.
    XattrSet {
        path: Vec<u8>,
        name: Vec<u8>,
        value: Vec<u8>,
        options: i32,
    },
    XattrRemove {
        path: Vec<u8>,
        name: Vec<u8>,
    },
}

/// The staged result of one Stack-mode layer call, carried to the next `translate` pass of
/// the same syscall (see `drive`): the layer work ran in `perform`, with no lock held, and
/// this is what `translate` consumes on re-entry. Per-thread, because the runtime lock is
/// dropped between the two passes.
pub(crate) enum LayerStage {
    /// Resolved guest paths (NUL-free), in the order the arm asked for them.
    Paths(Vec<Vec<u8>>),
    /// A `stat` result.
    Stat(LayerStat),
    /// A symlink target.
    Link(Vec<u8>),
    /// `execve`'s spooled image path in Stack mode.
    Image(String),
}

thread_local! {
    /// The pending [`LayerStage`]. `const` init: no lazy allocation on the trap path.
    static LAYER_STAGE: RefCell<Option<LayerStage>> = const { RefCell::new(None) };
}

/// Take the pending [`LayerStage`], leaving none.
pub(crate) fn take_layer_stage() -> Option<LayerStage> {
    LAYER_STAGE.with(|s| s.borrow_mut().take())
}

/// Take the pending stage only when `pred` says it is the one this pass wants; otherwise leave
/// it in place for the next check (a pass that consumed the wrong variant would loop forever).
pub(crate) fn take_layer_stage_if(pred: impl FnOnce(&LayerStage) -> bool) -> Option<LayerStage> {
    LAYER_STAGE.with(|s| {
        let mut b = s.borrow_mut();
        match b.as_ref() {
            Some(st) if pred(st) => b.take(),
            _ => None,
        }
    })
}

/// Put a stage back (a pass that found the wrong one), or clear it with `None`.
pub(crate) fn set_layer_stage(stage: Option<LayerStage>) {
    LAYER_STAGE.with(|s| *s.borrow_mut() = stage);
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
    /// Two host descriptors for `pipe2`, and the guest's `int[2]` to write them into.
    Fds { buf: u64, read: i32, write: i32 },
    /// Bytes to copy back into the guest at `buf`, with `value` as the result.
    Copy { buf: u64, data: Vec<u8>, value: u64 },
    /// A `wait4` that finished: the raw `wstatus`, and the child's usage if asked for.
    Wait4 {
        status_buf: u64,
        wstatus: i32,
        rusage_buf: u64,
        usage: Option<[i64; 18]>,
        pid: i32,
    },
    /// A `futex` wait that finished. `commit` takes the waiter out of the table.
    Futex {
        addr: u64,
        waiter: Arc<FutexWaiter>,
        timed_out: bool,
    },
    /// A `getdents64` listing was read. `commit` caches it for `guest` (unless another thread got
    /// there first) and packs the records into `buf`.
    Dir {
        guest: u64,
        buf: u64,
        count: u64,
        stream: Vec<u8>,
    },
    /// A layer `openat` produced a handle; `path`/`flags` are what the fd was opened as.
    LayerFd {
        handle: Box<dyn FileHandle>,
        path: Vec<u8>,
        flags: u32,
    },
    /// An `fstat` on a layer fd produced its stat; `buf` is the guest's `struct stat` address.
    LayerStat { buf: u64, st: LayerStat },
    /// The bytes a file-backed `mmap` fill read from a layer fd.
    MmapFill {
        base: u64,
        len: usize,
        prot: u64,
        data: Vec<u8>,
    },
    /// Not a guest answer: a staged layer result. `drive` stores it and re-enters `translate`.
    Stage(LayerStage),
}

impl BlockingOp {
    /// Do the host call. No lock is held: the caller dropped the runtime guard first.
    /// `&mut self` because `poll` writes the `revents` into the op's own array in place.
    /// Only the unit tests call this directly; `drive` goes through [`BlockingOp::perform_io`].
    #[cfg(test)]
    fn perform(&mut self) -> Outcome {
        // The bounce path: the caller is not a host-mapped backend.
        self.perform_io(false)
    }

    /// [`BlockingOp::perform`], with `host_mapped` saying whether the guest's memory is the
    /// host's: then `read`/`pread64` target the guest's buffer directly, pinned by
    /// [`HostMem::with_pinned_mut`] so a concurrent `munmap` cannot take the pages mid-call.
    fn perform_io(&mut self, host_mapped: bool) -> Outcome {
        match self {
            BlockingOp::Read { host, buf, len } => {
                if host_mapped {
                    // Zero-copy: the bytes land in the guest's buffer, so the outcome is the
                    // plain value and `commit` has nothing to copy back. The range was
                    // validated in `translate`; a `munmap` in between is EFAULT, as on Linux.
                    return match HostMem.with_pinned_mut(*buf, *len, |dst| sys::read_fd(*host, dst))
                    {
                        Some(Ok(n)) => Outcome::Value(n as u64),
                        Some(Err(e)) => Outcome::Err(guest_errno(e)),
                        None => Outcome::Err(errno(LINUX_EFAULT)),
                    };
                }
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
                        Ok(n) => {
                            total += n as u64;
                            // A short write means the rest of this iovec did not fit; Linux stops
                            // there rather than skipping ahead to the next one.
                            if n < chunk.len() {
                                break;
                            }
                        }
                        // Bytes already written are reported, as Linux does.
                        Err(_) if total > 0 => break,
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
                let deadline = futex_deadline(*timeout);
                while !*woken {
                    woken = match deadline {
                        None => waiter.cv.wait(woken).unwrap_or_else(|e| e.into_inner()),
                        Some(deadline) => {
                            let left = deadline.saturating_duration_since(Instant::now());
                            if left.is_zero() {
                                break;
                            }
                            waiter
                                .cv
                                .wait_timeout(woken, left)
                                .unwrap_or_else(|e| e.into_inner())
                                .0
                        }
                    };
                }
                Outcome::Futex {
                    addr: *addr,
                    waiter: Arc::clone(waiter),
                    timed_out: !*woken,
                }
            }
            BlockingOp::Pread {
                host,
                buf,
                len,
                off,
            } => {
                if host_mapped {
                    return match HostMem
                        .with_pinned_mut(*buf, *len, |dst| sys::pread_fd(*host, dst, *off))
                    {
                        Some(Ok(n)) => Outcome::Value(n as u64),
                        Some(Err(e)) => Outcome::Err(guest_errno(e)),
                        None => Outcome::Err(errno(LINUX_EFAULT)),
                    };
                }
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
                    // Clamped: `as i64` goes negative past `i64::MAX` seconds, which `nanosleep`
                    // rejects, and the guest would see `EINTR` for a request it never made.
                    tv_sec: dur.as_secs().min(i64::MAX as u64) as i64,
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
                            // Owned: the outcome outlives `perform`'s frame into `commit`.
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
                layer,
                timeout_ms,
            } => {
                // A layer fd has no host descriptor to wait on. On Linux a regular file is
                // always ready, so one that asks for events makes the call as a whole ready
                // now, and the host wait must not block.
                let layer_ready = host_fds
                    .iter()
                    .zip(layer.iter())
                    .filter(|(host, &is_layer)| is_layer && host.events & (POLLIN | POLLOUT) != 0)
                    .count();
                let wait_ms = if layer_ready > 0 { 0 } else { *timeout_ms };
                // Polled in place: the op is `&mut` here, so the array is not copied first.
                match sys::poll_fds(host_fds, wait_ms) {
                    Ok(n) => {
                        let mut data = Vec::with_capacity(host_fds.len() * POLLFD_SIZE);
                        for ((guest, host), &is_layer) in
                            guest_fds.iter().zip(host_fds.iter()).zip(layer.iter())
                        {
                            // A descriptor the guest does not have is `POLLNVAL`, which `poll`
                            // cannot say; a layer fd is a regular file, so it reports the
                            // readiness it was asked for.
                            let revents = if is_layer {
                                host.events & (POLLIN | POLLOUT)
                            } else if host.fd < 0 {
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
                            value: (n + layer_ready) as u64,
                        }
                    }
                    Err(e) => Outcome::Err(guest_errno(e)),
                }
            }
            BlockingOp::ReadDir {
                guest,
                host,
                buf,
                count,
            } => match sys::read_dir(*host) {
                Ok(stream) => Outcome::Dir {
                    guest: *guest,
                    buf: *buf,
                    count: *count,
                    stream,
                },
                Err(e) => Outcome::Err(guest_errno(e)),
            },
            // ---- layer-stack ops ----
            // `perform` runs without the runtime lock, so reaching the stack means taking it
            // again. The point of the op is not the lock but the allocation: the disk layer's
            // tombstone bookkeeping and the handle's `Box` must not happen in the SIGTRAP
            // handler. The disk I/O under the lock is what the legacy inline mutations already do.
            BlockingOp::LayerOpen { path, flags, mode } => {
                let rt = runtime();
                let Some(stack) = rt.stack() else {
                    return Outcome::Err(errno(LINUX_EBADF));
                };
                match stack.open(path, *flags, *mode) {
                    Ok(handle) => Outcome::LayerFd {
                        handle,
                        path: path.clone(),
                        flags: *flags,
                    },
                    Err(e) => Outcome::Err(errno(e)),
                }
            }
            BlockingOp::LayerReadDir {
                guest,
                path,
                buf,
                count,
            } => {
                let rt = runtime();
                let Some(stack) = rt.stack() else {
                    return Outcome::Err(errno(LINUX_EBADF));
                };
                match stack.read_dir(path) {
                    Ok(ents) => Outcome::Dir {
                        guest: *guest,
                        buf: *buf,
                        count: *count,
                        stream: dirents_stream(&ents),
                    },
                    Err(e) => Outcome::Err(errno(e)),
                }
            }
            BlockingOp::LayerOp(op) => {
                let mut rt = runtime();
                let Some(stack) = rt.stack_mut() else {
                    return Outcome::Err(errno(LINUX_EBADF));
                };
                let r = match op {
                    LayerOp::Mkdir { path, mode } => stack.mkdir(path, *mode),
                    LayerOp::Unlink { path, dir } => {
                        // Linux answers ENOENT for a path that exists nowhere; the stack's
                        // unlink turns a lower-layer-only hit into a tombstone, so check first.
                        match stack.stat(path, false) {
                            Err(e) => Err(e),
                            Ok(_) => stack.unlink(path, *dir),
                        }
                    }
                    LayerOp::Rename {
                        old,
                        new,
                        noreplace,
                    } => {
                        // `RENAME_NOREPLACE` is a check followed by a plain rename: the window
                        // between them is not atomic, but nothing else in cold is either.
                        if *noreplace && stack.stat(new, false).is_ok() {
                            Err(LINUX_EEXIST)
                        } else {
                            stack.rename(old, new)
                        }
                    }
                    LayerOp::Symlink { target, path } => stack.symlink(target, path),
                    LayerOp::Link { old, new } => stack.link(old, new),
                    LayerOp::SetAttr { path, attr } => stack.set_attr(path, attr),
                    LayerOp::Chdir { path } => match stack.stat(path, true) {
                        Ok(st) if st.mode & sys::S_IFMT as u32 == sys::S_IFDIR as u32 => {
                            stack.set_guest_cwd(path);
                            Ok(())
                        }
                        Ok(_) => Err(LINUX_ENOTDIR),
                        Err(e) => Err(e),
                    },
                    LayerOp::Mknod { path, mode, dev } => stack.mknod(path, *mode, *dev),
                    LayerOp::XattrSet {
                        path,
                        name,
                        value,
                        options,
                    } => {
                        return match stack.setxattr(path, name, value, *options) {
                            Ok(()) => Outcome::Value(0),
                            Err(e) => Outcome::Err(errno(e)),
                        }
                    }
                    LayerOp::XattrRemove { path, name } => {
                        return match stack.removexattr(path, name) {
                            Ok(()) => Outcome::Value(0),
                            Err(e) => Outcome::Err(errno(e)),
                        }
                    }
                    LayerOp::XattrGet {
                        path,
                        name,
                        buf,
                        size,
                    } => {
                        let mut out = vec![0u8; (*size).min(XATTR_SIZE_MAX)];
                        return match stack.getxattr(path, name, &mut out) {
                            // A zero guest size is the probe: return the needed length.
                            Ok(n) if *size == 0 => Outcome::Value(n as u64),
                            Ok(n) if n > *size => Outcome::Err(errno(LINUX_ERANGE)),
                            Ok(n) => Outcome::Copy {
                                buf: *buf,
                                data: out[..n].to_vec(),
                                value: n as u64,
                            },
                            Err(e) => Outcome::Err(errno(e)),
                        };
                    }
                    LayerOp::XattrList { path, buf, size } => {
                        let mut out = vec![0u8; (*size).min(XATTR_SIZE_MAX)];
                        return match stack.listxattr(path, &mut out) {
                            Ok(n) if *size == 0 => Outcome::Value(n as u64),
                            Ok(n) if n > *size => Outcome::Err(errno(LINUX_ERANGE)),
                            Ok(n) => Outcome::Copy {
                                buf: *buf,
                                data: out[..n].to_vec(),
                                value: n as u64,
                            },
                            Err(e) => Outcome::Err(errno(e)),
                        };
                    }
                };
                match r {
                    Ok(()) => Outcome::Value(0),
                    Err(e) => Outcome::Err(errno(e)),
                }
            }
            BlockingOp::LayerResolve { raws } => {
                let rt = runtime();
                let Some(stack) = rt.stack() else {
                    return Outcome::Err(errno(LINUX_EBADF));
                };
                let mut out = Vec::with_capacity(raws.len());
                for req in raws {
                    let mut buf = [0u8; PATH_BUF];
                    match stack.resolve(&req.raw, req.base.as_deref(), req.follow_last, &mut buf) {
                        // `resolve` returns the NUL's index, so `buf[..n]` is NUL-free.
                        Ok(n) => out.push(buf[..n].to_vec()),
                        Err(e) => return Outcome::Err(errno(e)),
                    }
                }
                Outcome::Stage(LayerStage::Paths(out))
            }
            BlockingOp::LayerStatPath { path, follow_last } => {
                let rt = runtime();
                let Some(stack) = rt.stack() else {
                    return Outcome::Err(errno(LINUX_EBADF));
                };
                match stack.stat(path, *follow_last) {
                    Ok(st) => Outcome::Stage(LayerStage::Stat(st)),
                    Err(e) => Outcome::Err(errno(e)),
                }
            }
            BlockingOp::LayerReadlink { path } => {
                let rt = runtime();
                let Some(stack) = rt.stack() else {
                    return Outcome::Err(errno(LINUX_EBADF));
                };
                let mut out = [0u8; GUEST_PATH_MAX];
                match stack.readlink(path, &mut out) {
                    Ok(n) => Outcome::Stage(LayerStage::Link(out[..n].to_vec())),
                    Err(e) => Outcome::Err(errno(e)),
                }
            }
            BlockingOp::LayerExecImage { path } => {
                let rt = runtime();
                let Some(stack) = rt.stack() else {
                    return Outcome::Err(errno(LINUX_EBADF));
                };
                match exec_image_temp(stack, path) {
                    Ok(tmp) => Outcome::Stage(LayerStage::Image(tmp)),
                    Err(e) => Outcome::Err(errno(e)),
                }
            }
            BlockingOp::LayerRead { handle, buf, len } => {
                let mut data = vec![0u8; *len];
                let mut h = handle.lock().unwrap_or_else(|e| e.into_inner());
                match h.read(&mut data) {
                    Ok(n) => {
                        data.truncate(n);
                        Outcome::Read { buf: *buf, data }
                    }
                    Err(e) => Outcome::Err(errno(e)),
                }
            }
            BlockingOp::LayerWrite { handle, data } => {
                let mut h = handle.lock().unwrap_or_else(|e| e.into_inner());
                match h.write(data) {
                    Ok(n) => Outcome::Value(n as u64),
                    Err(e) => Outcome::Err(errno(e)),
                }
            }
            BlockingOp::LayerWritev { handle, chunks } => {
                let mut h = handle.lock().unwrap_or_else(|e| e.into_inner());
                let mut total = 0u64;
                for chunk in chunks {
                    match h.write(chunk) {
                        Ok(n) => {
                            total += n as u64;
                            // A short write means the rest of this iovec did not fit; Linux stops
                            // there rather than skipping ahead to the next one.
                            if n < chunk.len() {
                                break;
                            }
                        }
                        // Bytes already written are reported, as Linux does.
                        Err(_) if total > 0 => break,
                        Err(e) => return Outcome::Err(errno(e)),
                    }
                }
                Outcome::Value(total)
            }
            BlockingOp::LayerLseek {
                handle,
                off,
                whence,
            } => {
                let mut h = handle.lock().unwrap_or_else(|e| e.into_inner());
                match h.lseek(*off, *whence) {
                    Ok(pos) => Outcome::Value(pos),
                    Err(e) => Outcome::Err(errno(e)),
                }
            }
            BlockingOp::LayerFstat { handle, buf } => {
                let h = handle.lock().unwrap_or_else(|e| e.into_inner());
                match h.stat() {
                    Ok(st) => Outcome::LayerStat { buf: *buf, st },
                    Err(e) => Outcome::Err(errno(e)),
                }
            }
            BlockingOp::LayerPread {
                handle,
                buf,
                len,
                off,
            } => {
                let mut h = handle.lock().unwrap_or_else(|e| e.into_inner());
                // `pread64` does not move the descriptor's offset, so save and restore it.
                let saved = h.lseek(0, SEEK_CUR).ok();
                let r = h.lseek(*off, SEEK_SET).and_then(|_| {
                    let mut data = vec![0u8; *len];
                    let n = h.read(&mut data)?;
                    data.truncate(n);
                    Ok(Outcome::Read { buf: *buf, data })
                });
                if let Some(at) = saved {
                    let _ = h.lseek(at as i64, SEEK_SET);
                }
                match r {
                    Ok(out) => out,
                    Err(e) => Outcome::Err(errno(e)),
                }
            }
            BlockingOp::LayerPwrite { handle, data, off } => {
                let mut h = handle.lock().unwrap_or_else(|e| e.into_inner());
                let saved = h.lseek(0, SEEK_CUR).ok();
                let r = h.lseek(*off, SEEK_SET).and_then(|_| h.write(data));
                if let Some(at) = saved {
                    let _ = h.lseek(at as i64, SEEK_SET);
                }
                match r {
                    Ok(n) => Outcome::Value(n as u64),
                    Err(e) => Outcome::Err(errno(e)),
                }
            }
            BlockingOp::LayerFill {
                handle,
                base,
                len,
                off,
                prot,
            } => {
                let mut h = handle.lock().unwrap_or_else(|e| e.into_inner());
                let saved = h.lseek(0, SEEK_CUR).ok();
                let r = h.lseek(*off as i64, SEEK_SET).and_then(|_| {
                    let mut data = Vec::with_capacity(*len);
                    let mut buf = [0u8; READ_CHUNK];
                    while data.len() < *len {
                        let want = (*len - data.len()).min(buf.len());
                        match h.read(&mut buf[..want]) {
                            Ok(0) => break,
                            Ok(n) => data.extend_from_slice(&buf[..n]),
                            Err(e) => return Err(e),
                        }
                    }
                    Ok(data)
                });
                if let Some(at) = saved {
                    let _ = h.lseek(at as i64, SEEK_SET);
                }
                match r {
                    Ok(data) => Outcome::MmapFill {
                        base: *base,
                        len: *len,
                        prot: *prot,
                        data,
                    },
                    Err(e) => Outcome::Err(errno(e)),
                }
            }
        }
    }
}

/// `write`/`pwrite64` on a host fd, answered without copying the guest's buffer out first:
/// the host call reads the guest memory directly, pinned by [`HostMem::with_pinned`] so a
/// concurrent `munmap` cannot take the pages mid-call. Only for host-mapped backends and
/// host fds. `None` when `nr` is neither of these or the fd is not a host fd — a layer fd
/// keeps the bounce path — and the caller falls through to `translate`.
pub(crate) fn zero_copy_write(nr: u64, a: [u64; 6], host_mapped: bool) -> Option<Resume> {
    if !host_mapped || !matches!(nr, LINUX_SYS_WRITE | LINUX_SYS_PWRITE64) {
        return None;
    }
    let (fd, buf, count, off) = (a[0], a[1], a[2], a[3]);
    let host = {
        let mut rt = runtime();
        match rt.fd_entry(fd) {
            // A layer fd has no host descriptor to write to.
            Some(Fd::Layer { .. }) => return None,
            _ => match rt.host_fd(fd) {
                Some(host) => host,
                None => return Some(Resume::Continue(errno(LINUX_EBADF))),
            },
        }
    };
    // The runtime lock is dropped: the host call runs pinned against the mapping registry
    // instead, which is what makes reading guest memory here safe.
    let out = match nr {
        LINUX_SYS_WRITE => HostMem.with_pinned(buf, count as usize, |src| sys::write_fd(host, src)),
        _ => HostMem.with_pinned(buf, count as usize, |src| {
            sys::pwrite_fd(host, src, off as i64)
        }),
    };
    Some(Resume::Continue(match out {
        Some(Ok(n)) => n as u64,
        Some(Err(e)) => guest_errno(e),
        // The range was validated in `translate`; a `munmap` in between is EFAULT.
        None => errno(LINUX_EFAULT),
    }))
}

/// The instant a futex wait sleeps until, or `None` for "until woken". A guest can name a deadline
/// past the end of `Instant`'s range, where `+` would panic; such a deadline is unreachable, so it
/// waits like no timeout at all.
fn futex_deadline(timeout: Option<Duration>) -> Option<Instant> {
    timeout.and_then(|d| Instant::now().checked_add(d))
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

/// Finish a blocking syscall: copy any bytes back into the guest, then take the runtime lock to
/// record what changed. The two locks are taken in sequence, never together: `mem` holds the
/// mapping registry.
pub(crate) fn commit(out: Outcome, mem: &mut dyn Mem) -> u64 {
    match out {
        Outcome::Read { buf, data } => match mem.bytes_mut(buf, data.len()) {
            Ok(dst) => {
                dst.copy_from_slice(&data);
                data.len() as u64
            }
            // The range was validated in `translate`, so this needs the guest to have unmapped it in between.
            Err(_) => errno(LINUX_EFAULT),
        },
        Outcome::Value(v) => v,
        Outcome::Err(e) => e,
        Outcome::Fd(host) => match runtime().insert_fd(Fd::Host(HostFd::new(host, true))) {
            Some(guest) => guest,
            None => {
                let _ = sys::close_fd(host);
                errno(LINUX_EMFILE)
            }
        },
        Outcome::Fds { buf, read, write } => {
            let mut rt = runtime();
            let Some(r) = rt.insert_fd(Fd::Host(HostFd::new(read, true))) else {
                let _ = sys::close_fd(read);
                let _ = sys::close_fd(write);
                return errno(LINUX_EMFILE);
            };
            let Some(w) = rt.insert_fd(Fd::Host(HostFd::new(write, true))) else {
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
            if let Some(usage) = usage {
                let out = rusage_bytes(usage);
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
            // A waiter `wake` already took out is not there, which is the normal case.
            runtime().futex.remove(addr, &waiter);
            if timed_out {
                errno(LINUX_ETIMEDOUT)
            } else {
                0
            }
        }
        Outcome::Dir {
            guest,
            buf,
            count,
            stream,
        } => {
            let mut rt = runtime();
            // Another thread may have filled the cache while this read was in flight; its cursor
            // wins, so a shared descriptor is consumed in order.
            if rt.dir_cache(guest).is_none() {
                rt.set_dir_cache(guest, stream);
            }
            dir_records_out(&mut rt, guest, mem, buf, count)
        }
        Outcome::LayerFd {
            handle,
            path,
            flags,
        } => {
            match runtime().insert_fd(Fd::layer(handle, path, flags)) {
                Some(guest) => guest,
                None => {
                    // Dropping the handle closes the host descriptor behind it.
                    errno(LINUX_EMFILE)
                }
            }
        }
        Outcome::LayerStat { buf, st } => {
            match write_stat(mem, buf, &darwin_stat_from_layer(&st)) {
                SysResult::Value(v) => v,
                _ => errno(LINUX_EFAULT),
            }
        }
        // `drive` intercepts `Stage` and re-enters `translate`, so this never reaches `commit`.
        Outcome::Stage(_) => errno(LINUX_EINVAL),
        Outcome::MmapFill {
            base,
            len,
            prot,
            data,
        } => {
            // A short file leaves the rest of the mapping zeroed, as the kernel does.
            let copy = data.len().min(len);
            let filled = (|| {
                let dst = mem.bytes_mut(base, len).map_err(|_| errno(LINUX_EFAULT))?;
                dst[..copy].copy_from_slice(&data[..copy]);
                mem.protect_guest(base, len, prot)
                    .map_err(|_| errno(LINUX_ENOMEM))
            })();
            match filled {
                Ok(()) => base,
                Err(e) => {
                    let _ = mem.unmap_guest(base, len);
                    e
                }
            }
        }
    }
}

/// The loader's state while the guest runs, created empty on first use.
pub(crate) static RUNTIME: OnceLock<Mutex<Process>> = OnceLock::new();

/// Set by `exit_group`: the whole process is ending, so every other thread dies at its next
/// trap — including a trap answered inline, which is why this is checked in `trap_handler`
/// and not only in `translate`. Process-global rather than a `Process` field so there is one
/// source of truth, readable from the signal handler where the runtime lock cannot be taken.
static EXITING: AtomicBool = AtomicBool::new(false);

pub(crate) fn exiting() -> bool {
    EXITING.load(Ordering::Acquire)
}

pub(crate) fn set_exiting() {
    EXITING.store(true, Ordering::Release);
}

/// The runtime, created empty on first use. It has to exist before the guest starts:
/// `apply_irelative` runs ifunc resolvers, which are guest code and may syscall.
///
/// The guard is not reentrant, so bind the result to a `let` before matching on it: a temporary
/// guard in a `match` scrutinee lives until the end of the match.
pub(crate) fn runtime() -> RuntimeGuard {
    let guard = RUNTIME
        .get_or_init(|| Mutex::new(Process::seeded()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    LOCK_DEPTH.with(|d| d.set(d.get() + 1));
    RuntimeGuard(guard)
}

thread_local! {
    /// How many runtime guards this thread holds. It exists for the crash path: a fault while the
    /// lock is held `siglongjmp`s out of the frame that owns the guard, so the lock is never released
    /// and the report would block on it forever. `segv_handler` reads this and exits.
    ///
    /// `const` init and no destructor: it is read from inside a signal handler.
    static LOCK_DEPTH: Cell<u32> = const { Cell::new(0) };
}

/// True when this thread holds the runtime lock, so a crash here cannot be reported.
pub(crate) fn lock_held() -> bool {
    LOCK_DEPTH.with(|d| d.get() > 0)
}

/// The runtime lock, with the depth counter above attached to its lifetime. A newtype so the counter
/// cannot drift: the only way to get one is [`runtime`], and the only way to lose it is `Drop`.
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

/// Set the process's thread pointer before any guest code runs. The loader calls `__libc_early_init`
/// before `run_guest` builds the runtime, and it reads TLS. The value is mirrored into the main
/// thread's thread-local slot too, so a rewritten `mrs tpidr_el0` trap reads it without taking
/// the runtime lock (see [`current_tp`]).
pub(crate) fn set_tp(tp: u64) {
    runtime().tp = tp;
    with_thread(|thread| thread.set_tp(Some(tp)));
}

/// The calling thread's thread pointer, from the thread-local alone: [`set_tp`] mirrors the
/// process pointer into the main thread's slot and every `clone` child gets its own, so the
/// hot `mrs tpidr_el0` trap never needs the runtime lock. 0 only before the guest starts.
pub(crate) fn current_tp() -> u64 {
    with_thread(|thread| thread.tp().unwrap_or(0))
}

thread_local! {
    /// The stub and its two arguments, for `enter_child`.
    ///
    /// HACK: a thread-local because `run_guest_body` takes a plain `extern "C" fn()`.
    static CHILD_ENTRY: Cell<ChildEntry> = const { Cell::new(ChildEntry { stub: 0, regs: 0 }) };
}

/// What `enter_child` needs to start a new guest thread.
#[derive(Clone, Copy)]
pub(crate) struct ChildEntry {
    /// The shared entry stub, which traps so the trap handler can install the register file.
    stub: u64,
    /// The parent's register file, leaked for this thread.
    regs: u64,
}

// ---------------------------------------------------------------------------
// Getting the guest started.
// ---------------------------------------------------------------------------

/// The prologue both run paths share: the initial stack, `_rtld_global` with every image's
/// link map (the handle `dlopen` returns), and the two pointers the runtime publishes.
/// Returns the stack top and the rtld state (its `slots` is the reported TLS slot count).
fn prepare_guest(
    rt: &mut Process,
    guest_args: &[String],
    env: &EnvSpec,
    mem: &mut dyn Mem,
) -> Result<(u64, RtldGlobal), String> {
    let stack_base = mem.alloc(STACK_SIZE)?;
    // AT_ENTRY is the *executable's* entry, even when cold starts at the interpreter's:
    // musl's `__dls3` jumps to auxv AT_ENTRY when its work is done.
    let (stack_top, auxv) = build_initial_stack(
        stack_base,
        guest_args,
        &env.resolve(),
        rt.images[0].phdr_addr(),
        rt.images[0].ehdr.phnum as u64,
        rt.images[0].entry(),
        rt.at_base,
        mem,
    )?;
    // glibc's startup reads the main image's link map out of ld.so's `_rtld_global`.
    // A musl handoff has no `_rtld_global`: the guest's ld.so builds its own state.
    let rtld = if rt.musl {
        RtldGlobal {
            addr: 0,
            maps: vec![0; rt.images.len()],
            slots: 0,
        }
    } else {
        setup_rtld_global(&rt.images, &rt.global, stack_top, auxv, mem)?
    };
    // Every image's map, not just the main one: `dlopen` hands a map back as the handle,
    // and reads a 0 as "a previous load failed".
    for (img, &map) in rt.images.iter_mut().zip(&rtld.maps) {
        img.map = map;
    }
    rt.rtld_global = rtld.addr;
    rt.stack_top = stack_top;
    Ok((stack_top, rtld))
}

/// Build the guest stack, install the entry stub, publish the runtime `dlopen` needs, and run the guest.
pub(crate) fn run_guest(
    mut rt: Process,
    entry: u64,
    inits: &[u64],
    guest_args: &[String],
    env: &EnvSpec,
    mem: &mut dyn Mem,
) -> Result<(i32, usize), String> {
    let (stack_top, rtld) = prepare_guest(&mut rt, guest_args, env, mem)?;
    // libc's `dlopen` and friends call through `_rtld_global_ro`. A musl guest runs its
    // own ld.so, which answers `dlopen` itself, so the hook must not fire.
    let hook = if rt.musl {
        0
    } else {
        install_dlfcn_hook(&rt.images, &rt.global, mem)?
    };

    // The stub gets its own JIT page: XNU allows only one non-contiguous RX seal per JIT mapping.
    let stub_addr = emit_code(mem, &aarch64::entry_stub(entry, stack_top, inits, None))?;

    if sys::debug_enabled() {
        eprintln!(
            "[dbg] bias={:#x} entry={entry:#x} stub={stub_addr:#x} sp={stack_top:#x} tp={:#x} at_base={:#x} inits={} dlfcn={hook}",
            rt.images[0].bias,
            rt.tp,
            rt.at_base,
            inits.len()
        );
    }
    sys::install_trap_handler(trap_handler)?;
    // Build a real dtv at TP[0] via ld.so's `_dl_allocate_tls`, replacing cold's
    // placeholder `TP[0] = TP`. Needs the slotinfo table from `setup_rtld_global`
    // and the rtld hooks from the loader. Guest code, so the trap handler is live.
    if rt.tp != 0 {
        let _ = crate::rtld::call_dl_allocate_tls(&rt.images, &rt.global, rt.tp);
    }
    runtime().start(rt);
    let f: extern "C" fn() = unsafe { std::mem::transmute(stub_addr as usize) };
    let code = sys::run_guest_body(f, sys::JumpTarget::Report)?;
    if runtime().forked {
        // A forked child loaded nothing, so it prints no report and exits with the guest's code.
        sys::exit_now(code);
    }
    clear_tid_on_exit();
    // The main thread is done. Without `exit_group` the process lives until the last thread exits.
    if !runtime().exit_group {
        wait_guest_threads();
    }
    Ok((code, rtld.slots))
}

/// Run a loaded guest under HVF: like [`run_guest`] minus the trap machinery (the vCPU starts
/// at guest code; `dlfcn` `brk` stubs arrive as EC_BRK_LOWER exits and deferred guest code
/// runs on the vCPU).
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) fn run_guest_hvf(
    mut rt: Process,
    entry: u64,
    inits: &[u64],
    guest_args: &[String],
    env: &EnvSpec,
    mem: &mut crate::hvf::HvfMem,
) -> Result<(i32, usize), String> {
    let (stack_top, rtld) = prepare_guest(&mut rt, guest_args, env, mem)?;
    let tp = rt.tp;
    // libc's `dlopen` and friends call through `_rtld_global_ro`. The hook's stubs are
    // `brk`s, which the vCPU loop dispatches as EC_BRK_LOWER exits; the deferred guest
    // code (resolvers, initialisers) runs on the vCPU before the `brk` resumes. A musl
    // guest's own ld.so answers `dlopen`, so the hook must not fire there either.
    let _hook = if rt.musl {
        0
    } else {
        install_dlfcn_hook(&rt.images, &rt.global, mem)?
    };

    // The stub sets SP, runs the initialisers and branches to the entry, so the vCPU can
    // start at it directly.
    // Under HVF cold cannot call `__libc_early_init` on the host (it is guest
    // code), so the entry stub calls it in the VM instead.
    let early_init = crate::rtld::sym_addr(&rt.images, &rt.global, "__libc_early_init");
    let stub = emit_code(
        mem,
        &aarch64::entry_stub(entry, stack_top, inits, early_init),
    )?;
    let vectors = crate::hvf::install_vector_page(mem)?;
    // Only the vector page is EL1-only at map-build time; each vCPU's SP_EL1 scratch page is
    // marked EL1-only separately (children allocate theirs later, at clone time). HVF faults
    // EL1 accesses from EL0-writable (AP=0b01) pages. Scratch pages are per-vCPU — sharing one
    // would let concurrent exceptions clobber each other's frames.
    let ttbr0 = crate::hvf::install_identity_map(mem, &[vectors.vbar])?;
    let scratch = crate::hvf::alloc_scratch_page(mem)?;
    crate::hvf::mark_page_el1(mem, ttbr0, scratch)?;
    let scratch_top = scratch + mem.page_size();
    let start = crate::hvf::HvfStart {
        entry: stub,
        sp: stack_top,
        tp,
        vbar: vectors.vbar,
        trampoline: vectors.trampoline,
        ttbr0,
    };
    // Publish the guest memory into the process-global VM, then hand the memory itself to
    // the global slot every guest thread's host thread reads it through.
    crate::hvf::vm_create()?;
    mem.publish_all()?;
    *crate::hvf::HVF_MEM
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some(std::mem::take(mem));
    if crate::hvf::HVF_START.set(start).is_err() {
        return Err("HVF_START already set: two HVF runs in one process".into());
    }
    crate::hvf::HVF_ACTIVE.store(true, std::sync::atomic::Ordering::SeqCst);
    runtime().start(rt);
    // Tear the VM down on the error paths too: a `?` below must not leave HVF_ACTIVE set
    // with a dead VM, or a still-running guest thread's next lock_mem() panics.
    let code = (|| -> Result<i32, String> {
        let mut vcpu = crate::hvf::Vcpu::create()?;
        crate::hvf::register_vcpu_pub(vcpu.id());
        let start = crate::hvf::HVF_START.get().expect("just installed");
        crate::hvf::setup_vcpu(&mut vcpu, start, stack_top, tp, stub, scratch_top);
        // Destroy the vCPU even when the run errored: a live vCPU makes `vm_destroy`
        // fail with HV_BUSY below, which would mask the real error.
        let code = crate::hvf::run_vcpu(&mut vcpu, start, scratch_top);
        crate::hvf::unregister_vcpu_pub(vcpu.id());
        vcpu.destroy()?;
        code
    })();
    // Wait for every guest thread's vCPU to be destroyed before the VM: `hv_vm_destroy`
    // fails with HV_BUSY while any vCPU exists, and `exit_group` only flags the others to
    // die at their next trap.
    wait_guest_threads();
    crate::hvf::vm_destroy()?;
    crate::hvf::lock_mem().unpublish();
    crate::hvf::HVF_ACTIVE.store(false, std::sync::atomic::Ordering::SeqCst);
    Ok((code?, rtld.slots))
}

/// A new guest thread's first frame. It runs on the host thread `pthread_create` made, so it is
/// ordinary context. Its own `run_guest_body` is what `_exit` jumps back to, which keeps one
/// thread's exit from taking the process down; a crash here must not jump.
pub(crate) extern "C" fn child_entry(arg: *mut c_void) -> *mut c_void {
    // SAFETY: `create_thread` leaked this box for exactly this thread.
    let start = unsafe { Box::from_raw(arg as *mut ChildStart) };
    THREAD.with(|t| {
        *t.borrow_mut() = Thread::for_child(
            start.tid,
            start.op.clear_tid,
            start.op.sig_blocked,
            start.op.tls,
            start.regs,
        )
    });
    let code = if crate::hvf::active() {
        // The HVF backend: the child runs on its own vCPU in the shared VM, not on a
        // host trap handler.
        match crate::hvf::run_child(start.regs, start.op.tls) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("error: guest thread {}: {e}", start.tid);
                1
            }
        }
    } else {
        CHILD_ENTRY.with(|c| {
            c.set(ChildEntry {
                stub: start.stub,
                regs: start.regs,
            })
        });
        match sys::run_guest_body(enter_child, sys::JumpTarget::Thread) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("error: guest thread {}: {e}", start.tid);
                1
            }
        }
    };
    clear_tid_on_exit();
    reap_thread(start.tid);
    code as *mut c_void
}

/// The child thread's entry stub, reached through `run_guest_body`'s `extern "C" fn()` parameter.
extern "C" fn enter_child() {
    let entry = CHILD_ENTRY.with(|c| c.get());
    // SAFETY: `Process::thread_stub` sealed this stub executable, and it never returns
    // — it traps. x0 is the register block.
    let enter: extern "C" fn(u64) -> ! = unsafe { std::mem::transmute(entry.stub as usize) };
    enter(entry.regs)
}

/// The interpreted guest's syscall handler: the same `translate` table, reached
/// through the interpreter's `ecall` hook.
#[cfg(feature = "rv64")]
pub(crate) struct InterpHost;

#[cfg(feature = "rv64")]
impl SyscallHandler for InterpHost {
    fn ecall(&mut self, nr: u64, args: [u64; 6], mem: &mut Memory) -> EcallOutcome {
        match drive(&mut InterpEngine::new(mem), nr, args) {
            Resume::Continue(v) => EcallOutcome::Return(v),
            // Unreachable: `InterpEngine::sigreturn` always refuses.
            Resume::Resumed => EcallOutcome::Return(0),
            Resume::Exit(code) | Resume::ExitProcess(code) => EcallOutcome::Exit(code),
        }
    }
}

/// One past the end of the interpreter's flat array: an address no mapping can contain,
/// used as the `ra` a loader-called guest function returns to. The call loop stops when pc
/// lands on it, before fetching anything there.
#[cfg(feature = "rv64")]
const INTERP_CALL_SENTINEL: u64 = MEMORY_SIZE as u64;

/// Call one guest function on the interpreter and wait for its `ret`. This is how the loader
/// runs `DT_INIT`/`DT_INIT_ARRAY` before `e_entry`: the register file is directly reachable
/// between `step`s, and a translation block always ends at a branch, so the callee's `ret`
/// lands pc on the sentinel. The loop tests pc before every `step`, so a branch landing
/// exactly on the sentinel is stopped on, never fetched.
#[cfg(feature = "rv64")]
fn call_interp_fn(
    cpu: &mut CPU,
    host: &mut impl SyscallHandler,
    f: u64,
    sp: u64,
    args: [u64; 3],
) -> Result<(), InterpError> {
    cpu.set_pc(f);
    cpu.set_reg(REG_RA, INTERP_CALL_SENTINEL);
    cpu.set_reg(REG_SP, sp);
    cpu.set_reg(REG_A0, args[0]);
    cpu.set_reg(REG_A1, args[1]);
    cpu.set_reg(REG_A2, args[2]);
    while cpu.pc() != INTERP_CALL_SENTINEL {
        cpu.step(host)?;
    }
    Ok(())
}

/// The shared tail of an interpreter run: the outcome becomes the guest's exit code.
#[cfg(feature = "rv64")]
fn interp_code(cpu: &CPU, r: Result<i32, InterpError>) -> Result<i32, String> {
    match r {
        Ok(code) => Ok(code),
        // The same diagnostic and exit code the SIGTRAP handler produces: a trap is the guest's fault.
        Err(InterpError::Trap { pc }) => {
            eprintln!("error: guest trapped at {pc:#x} (ebreak)");
            Ok(EXIT_GUEST_TRAP)
        }
        // The pc is where the interpreter stopped, the only way to find the offending instruction.
        Err(e) => Err(format!("{e:?} at pc={:#x}", cpu.pc())),
    }
}

/// Run the guest on the rv64 interpreter instead of the CPU.
///
/// The loader's initialisers run here before `e_entry`, as the native path's entry stub runs
/// them: a dynamic rv64 guest has a `PT_INTERP`, so this path *is* its ld.so and nothing else
/// would run its `DT_INIT`/`DT_INIT_ARRAY`. For a static guest `inits` is empty — its own libc
/// runs them from `__libc_start_main`, which is the distinction `init_functions` already made.
#[cfg(feature = "rv64")]
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_guest_interp(
    mut flat: Memory,
    images: &[Image],
    scope: &Scope,
    entry: u64,
    inits: &[u64],
    tp: u64,
    guest_args: &[String],
    env: &EnvSpec,
) -> Result<(i32, usize), String> {
    let main = &images[0];
    let stack_base = MemMap::alloc(&mut flat, STACK_SIZE)?;
    let (stack_top, auxv) = build_initial_stack(
        stack_base,
        guest_args,
        &env.resolve(),
        main.phdr_addr(),
        main.ehdr.phnum as u64,
        entry,
        0,
        &mut flat,
    )?;
    let rtld = setup_rtld_global(images, scope, stack_top, auxv, &mut flat)?;

    let mut cpu = CPU::with_memory(flat);
    let mut host = InterpHost;
    // Not a general-purpose register, so not part of `RegFile`. Set before any guest code:
    // an initialiser may reach errno through the thread pointer.
    cpu.set_reg(REG_TP, tp);
    {
        let mut regs = CpuRegs::new(&mut cpu);
        regs.set_sp(stack_top);
    }
    if !inits.is_empty() {
        // argc/argv/envp sit at the bottom of the initial stack; initialisers take them in
        // a0/a1/a2, the same arguments the native entry stub passes in x0/x1/x2.
        let argc = cpu
            .memory
            .read_u64(stack_top)
            .map_err(|e| format!("initial stack: {e:?}"))?;
        let argv = stack_top + 8;
        let envp = argv + (argc + 1) * 8;
        for &init in inits {
            if let Err(e) = call_interp_fn(&mut cpu, &mut host, init, stack_top, [argc, argv, envp])
            {
                return interp_code(&cpu, Err(e)).map(|code| (code, rtld.slots));
            }
        }
    }
    // a0 is `rtld_fini` at entry, and glibc's `_start` hands it straight to
    // `__cxa_atexit`, so it must not be an initialiser's leftover (the native
    // entry stub does `mov x0, 0` here for the same reason).
    cpu.set_reg(REG_A0, 0);
    {
        let mut regs = CpuRegs::new(&mut cpu);
        regs.set_pc(entry);
    }
    if sys::debug_enabled() {
        eprintln!(
            "[dbg] interp bias={:#x} entry={entry:#x} sp={stack_top:#x} tp={tp:#x} inits={}",
            main.bias,
            inits.len()
        );
    }
    let r = cpu.run(&mut host);
    let code = interp_code(&cpu, r)?;
    Ok((code, rtld.slots))
}

// ---------------------------------------------------------------------------
// The trap handler: where a rewritten `svc` and every other `brk` arrive.
// ---------------------------------------------------------------------------

/// The instruction word at `pc`, whether it is guest code or cold's own.
///
/// The trampoline's `brk` lives in the host binary, which is not a guest mapping.
fn insn_at(pc: u64) -> Option<u32> {
    if HostMem.contains(pc, 4) {
        return HostMem.read_u32(pc).ok();
    }
    // SAFETY: `pc` came out of the kernel's trap frame, so it is a mapped instruction address.
    Some(unsafe { std::ptr::read_volatile(pc as *const u32) })
}

/// What a `brk` immediate decodes to. One decoder for both CPU engines — the native
/// SIGTRAP handler and the HVF vCPU loop read the same immediates, so the slicing of
/// the immediate space lives here once. The ranges are disjoint by construction
/// (`the_brk_slices_hold_their_tables` pins it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Trap {
    /// The syscall trampoline's `brk #BRK_RESUME`: resume the saved context.
    Resume,
    /// `brk #(BRK_LOADER + i)`: entry `i` of the `dlfcn` hook.
    Dlfcn(DlCall),
    /// A rewritten `mrs x<rt>, tpidr_el0`.
    TpRead(u32),
    /// A rewritten `msr tpidr_el0, x<rt>`.
    TpWrite(u32),
    /// A new guest thread's first instruction.
    ThreadStart,
    /// A rewritten `svc #0`: a syscall, number in x8.
    Syscall,
    /// The guest's own `brk` (musl's `a_crash()` is literally `brk #0`).
    Guest(u16),
}

/// Decode a `brk` immediate into its [`Trap`].
pub(crate) fn decode_trap(imm: u16) -> Trap {
    if imm == aarch64::BRK_RESUME {
        Trap::Resume
    } else if let Some(call) = DlCall::from_imm(imm) {
        Trap::Dlfcn(call)
    } else if let Some(rt) = tpidr_reg(imm) {
        Trap::TpRead(rt)
    } else if let Some(rt) = tpidr_set_reg(imm) {
        Trap::TpWrite(rt)
    } else if imm == aarch64::BRK_THREAD_START {
        Trap::ThreadStart
    } else if imm == aarch64::BRK_SYSCALL {
        Trap::Syscall
    } else {
        Trap::Guest(imm)
    }
}

/// SIGTRAP handler: every guest `svc #0` was rewritten to `brk #BRK_SYSCALL`, so this is where
/// syscalls are emulated; the immediate distinguishes them from a guest's own `brk`. Not
/// strictly async-signal-safe, which is sound only because guest code runs from the entry
/// stub, `apply_irelative` and `run_pending` — never inside `malloc` — and `clone` leaves
/// the handler first because `pthread_create` is not safe here.
pub(crate) extern "C" fn trap_handler(_sig: i32, _info: *mut c_void, uc: *mut c_void) {
    let pc = sys::uc_get(uc, sys::ucontext::UC_PC);
    let imm = insn_at(pc).and_then(aarch64::brk_imm);
    match imm.map(decode_trap) {
        Some(Trap::Resume) => {
            // The trampoline is done. A signal that arrived meanwhile is folded in first.
            sys::tramp_resume(uc);
        }
        Some(Trap::Dlfcn(call)) => {
            let mut regs = UcontextRegs::new(uc);
            let ret = dispatch(call, &regs.args(), &mut HostMem);
            regs.set_ret(ret);
            regs.set_pc(pc + 4);
        }
        Some(Trap::TpRead(rt)) => {
            // A rewritten `mrs x<rt>, tpidr_el0`. The pointer is per-thread, so the trap names the
            // destination; it comes from the thread-local, not the runtime lock (see `current_tp`).
            let tp = current_tp();
            let mut regs = UcontextRegs::new(uc);
            regs.set(rt as usize, tp);
            regs.set_pc(pc + 4);
        }
        Some(Trap::TpWrite(rt)) => {
            // A rewritten `msr tpidr_el0, x<rt>`: a static libc installs its own thread pointer once per thread.
            let mut regs = UcontextRegs::new(uc);
            let tp = regs.get(rt as usize);
            set_thread_tp(tp);
            regs.set_pc(pc + 4);
        }
        Some(Trap::ThreadStart) => {
            // A new guest thread's first instruction. The pc comes out of the register file,
            // so this does not resume at pc + 4.
            with_thread(|thread| install_start_regs(thread, uc));
        }
        Some(Trap::Syscall) => {
            // A syscall. Pure-`Value` ones are answered inline; the rest are translated in
            // ordinary context, so `fork`/`pthread_create` are legal there. If `exit_group`
            // ran on another thread, this worker dies here even for an inline-answered one.
            if exiting() && try_with_thread(|thread| !thread.is_main()).unwrap_or(false) {
                sys::jump_out(0);
            }
            let mut regs = UcontextRegs::new(uc);
            let nr = regs.nr();
            let a = regs.args();
            if let Some(v) = inline_value_syscall(nr, a) {
                // Only x0 and pc in the kernel's frame change. Not even `--verbose 2` traces
                // here: `trace_syscall` may allocate, and this handler must not.
                regs.set_ret(v);
                regs.set_pc(pc + 4);
            } else {
                if !sys::tramp_enter(uc, syscall_trampoline as extern "C" fn() -> ! as usize) {
                    sys::write_str(2, "error: syscall trampolines nested too deep\n");
                    sys::jump_out(EXIT_GUEST_TRAP);
                }
                return;
            }
        }
        // The guest's own trap: report it as a crash, not as a syscall.
        trap => {
            sys::write_str(2, "error: guest trapped at ");
            sys::write_hex(2, pc);
            match trap {
                Some(Trap::Guest(imm)) => {
                    sys::write_str(2, " (brk #");
                    sys::write_dec(2, imm as u64);
                    sys::write_str(2, ")\n");
                }
                None => sys::write_str(2, " (not a brk)\n"),
                _ => unreachable!("handled above"),
            }
            sys::jump_out(EXIT_GUEST_TRAP)
        }
    }
    // Last, because `deliver` rewrites the context the guest is about to resume from.
    deliver_or_die(uc);
}

/// The syscalls [`trap_handler`] answers inline, without the trampoline round trip (measured:
/// native getpid 3.2 µs through the signal round trip vs ~1.6 µs inline).
///
/// Every entry must stay lock-free, allocation-free, non-blocking, and free of guest-memory
/// writes and observable side effects: only x0 and pc in the trap frame change. Deliberately
/// absent: `clock_gettime`/`gettimeofday` (guest buffer a `munmap` could take), `futex`
/// (needs the runtime lock), `umask`/`brk` (mutate shared state).
fn inline_value_syscall(nr: u64, a: [u64; 6]) -> Option<u64> {
    let v = match nr {
        // The host's identity, which is the guest's: process-wide constants, each a raw
        // async-signal-safe host call.
        LINUX_SYS_GETPID => sys::pid(),
        LINUX_SYS_GETPPID => sys::ppid(),
        LINUX_SYS_GETUID => sys::uid(),
        LINUX_SYS_GETEUID => sys::euid(),
        LINUX_SYS_GETGID => sys::gid(),
        LINUX_SYS_GETEGID => sys::egid(),
        // This thread's tid: a thread-local read (the pid for the main thread). If the
        // thread-local is borrowed — a trap that interrupted runtime code — fall back to
        // the trampoline rather than panic in a handler.
        LINUX_SYS_GETTID => try_with_thread(|thread| thread.tid())?,
        // No group database, so always the empty list, as `translate` answers; the
        // negative-size check is Linux's and touches no memory.
        LINUX_SYS_GETGROUPS => {
            if (a[0] as i64) < 0 {
                return Some(errno(LINUX_EINVAL));
            }
            0
        }
        // Query answer: guest threads are host threads in one address space, so the host's
        // memory model already orders them; 0 is "no command needed".
        LINUX_SYS_MEMBARRIER => 0,
        // A scheduling hint; `sched_yield` is async-signal-safe and touches no guest state.
        LINUX_SYS_SCHED_YIELD => {
            std::thread::yield_now();
            0
        }
        _ => return None,
    };
    Some(v)
}

/// Where a syscall is translated: ordinary context, on a cold stack, reached by `sigreturn`
/// from the trap handler. It traps back with `brk #BRK_RESUME` rather than returning,
/// because the frame it was entered from is the kernel's.
extern "C" fn syscall_trampoline() -> ! {
    let saved = sys::tramp_saved();
    let mut regs = UcontextRegs::new(saved);
    let pc = regs.pc();
    let nr = regs.nr();
    let a = regs.args();
    if sys::verbose() >= 2 {
        trace_syscall(nr, &a);
    }
    match drive(&mut NativeEngine::new(saved), nr, a) {
        Resume::Continue(v) => {
            regs.set_ret(v);
            regs.set_pc(pc + 4);
        }
        // `rt_sigreturn` restored the pc from the frame; resuming after the `brk` would be wrong.
        Resume::Resumed => {}
        Resume::Exit(code) => sys::jump_out(code),
        // `exit_group` from a worker: no frame here leads back to the report.
        Resume::ExitProcess(code) => sys::exit_now(code),
    }
    sys::brk_resume()
}

/// The bytes of a sequence of instruction words, little-endian.
pub(crate) fn insn_bytes(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}

/// Emit `code` into a fresh sealed code page and return its address. XNU allows only one
/// non-contiguous RX seal per JIT mapping, which is why each stub gets its own page rather than
/// sharing the image's.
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
    /// A runtime with no guest in it: the state a syscall can reach before `run_guest` publishes the real one.
    pub(crate) fn empty() -> Process {
        Process {
            images: Vec::new(),
            global: Scope::default(),
            handle_scopes: HashMap::new(),
            next_scopes: HashMap::new(),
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
            thread_stub: 0,
            native_base: 0,
            futex: FutexTable::default(),
            warned: std::collections::HashSet::new(),
            comm: *b"cold\0\0\0\0\0\0\0\0\0\0\0\0",
            fs: FsView::Legacy(FsRoot::new(FsMode::Passthrough, b"/")),
            exec: None,
            inherit_fds: None,
            forked: false,
            musl: false,
            at_base: 0,
        }
    }

    /// Switch this runtime to the musl handoff: the guest's own ld.so (mapped at `at_base`)
    /// runs, so cold skips `_rtld_global`, the dlfcn hook, TLS setup and relocation.
    pub(crate) fn set_musl(&mut self, at_base: u64) {
        self.musl = true;
        self.at_base = at_base;
    }

    /// The one runtime the global ever holds: empty, with the guest's standard descriptors already in
    /// place. Seeding here rather than on first use is what lets the table have no "seeded yet" flag.
    pub(crate) fn seeded() -> Process {
        let mut rt = Process::empty();
        for fd in [0, 1, 2] {
            // A `dup` that fails leaves the guest pointing at the host's own descriptor, unowned.
            let entry = match sys::dup_fd(fd) {
                Ok(copy) => Fd::Host(HostFd::new(copy, true)),
                Err(_) => Fd::Host(HostFd::new(fd, false)),
            };
            rt.fds.push(Some(entry));
        }
        rt
    }

    /// The descriptor table an exec'd image inherits. The host descriptors are already open, so this
    /// only rebuilds the guest's numbering. Each one is `dup`ed, for the same reason
    /// [`Process::seeded`] dups the standard three: a guest fd must not be a host fd. The inherited
    /// original is then closed, so the guest's `close` still reaches the last reference.
    fn fds_from(inherit: &[(u64, i32)]) -> Vec<Option<Fd>> {
        let mut fds: Vec<Option<Fd>> = Vec::new();
        for &(guest, host) in inherit {
            let Ok(idx) = usize::try_from(guest) else {
                continue;
            };
            if idx >= MAX_GUEST_FDS || sys::fcntl_fd(host, sys::F_GETFD, 0).is_err() {
                continue;
            }
            let copy = match sys::dup_fd(host) {
                Ok(copy) => copy,
                // No descriptor to spare: point at the inherited one and leave it open.
                Err(_) => host,
            };
            if copy != host && !(0..=2).contains(&host) {
                let _ = sys::close_fd(host);
            }
            while fds.len() <= idx {
                fds.push(None);
            }
            fds[idx] = Some(Fd::Host(HostFd::new(copy, true)));
        }
        fds
    }

    /// The runtime for a guest about to start: the images and scope the loader just
    /// built, plus the `dlopen` search path.
    pub(crate) fn new(
        images: Vec<Image>,
        scope: Scope,
        dirs: Vec<PathBuf>,
        root: PathBuf,
        tp: u64,
        native_base: u64,
        fs: FsView,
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

    /// The guest's filesystem view.
    pub(crate) fn fs(&self) -> &FsView {
        &self.fs
    }

    /// Record how to re-exec cold, for a guest `execve`.
    pub(crate) fn set_exec(&mut self, exec: Option<ExecSpec>) {
        self.exec = exec;
    }

    /// Seed the descriptor table from an exec'd image's, instead of `dup`ing 0/1/2.
    pub(crate) fn set_inherit_fds(&mut self, fds: Vec<(u64, i32)>) {
        self.inherit_fds = Some(fds);
    }

    /// The guest's `chdir` on the legacy view. In passthrough the host's cwd is the guest's;
    /// when isolated cold tracks the cwd itself and leaves the host's alone. The stack view
    /// is handled in the syscall layer (`Process::stack_chdir`), which has the resolved
    /// guest path.
    pub(crate) fn chdir(&mut self, path: &[u8]) -> Result<(), u64> {
        let FsView::Legacy(fs) = &mut self.fs else {
            return Err(LINUX_ENOSYS);
        };
        if fs.mode() == FsMode::Passthrough {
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
        fs.set_cwd(path);
        Ok(())
    }

    /// Take over the state the loader built, keeping what the guest already has. `self` is the
    /// runtime the guest has been using; `rt` is the one the loader just built, and it knows nothing
    /// about descriptors or the heap.
    pub(crate) fn start(&mut self, rt: Process) {
        let carried = std::mem::replace(self, rt);
        // The thread pointer has two writers, `set_tp` and `Process::new`, and only one value.
        debug_assert!(
            carried.tp == 0 || carried.tp == self.tp,
            "thread pointer moved across the handover: {:#x} -> {:#x}",
            carried.tp,
            self.tp
        );
        // An exec'd image brings its own table; a fresh load keeps the guest's.
        self.fds = match self.inherit_fds.take() {
            Some(inherit) => {
                // The old image's descriptors went with it. `seeded` dup'ed 0/1/2 without
                // `CLOEXEC`, so they survived the exec and would leak one set per `execve`.
                // A layer fd has no host descriptor to close by number: dropping the entry
                // runs the handle's `Drop`, which closes it.
                for entry in carried.fds.iter().flatten() {
                    if let Fd::Host(h) = entry {
                        if h.owned {
                            let _ = sys::close_fd(h.fd);
                        }
                    }
                }
                Process::fds_from(&inherit)
            }
            None => carried.fds,
        };
        self.heap_base = carried.heap_base;
        self.heap_brk = carried.heap_brk;
        // The previous guest's handlers are still installed on the host while `sigactions` is
        // empty, so reset them.
        for (sig, action) in carried.sigactions.iter().enumerate() {
            if action.is_some() {
                if let Some(host) = sys::linux_to_darwin_signal(sig as u64) {
                    let _ = sys::reset_signal(host);
                }
            }
        }
        HELD_SIGNALS.with(|h| h.set(0));
    }

    /// Whether the guest runs on the CPU rather than the interpreter. Only the native
    /// engine can enter a guest handler.
    pub(crate) fn native(&self) -> bool {
        self.arch() == Some(ArchKind::AArch64)
    }

    /// The guest's arch, which is the main image's. `None` before a guest is loaded.
    pub(crate) fn arch(&self) -> Option<ArchKind> {
        ArchKind::from_machine(self.images.first()?.ehdr.machine)
    }

    /// The next guest tid, skipping the process id: the main thread's tid *is* the pid, and
    /// `tgkill` addresses a thread by tid, so a worker with the same number would be unreachable.
    /// Called before the host thread exists, so a failed `pthread_create` burns a tid, as on Linux.
    pub(crate) fn take_tid(&mut self) -> u64 {
        let mut tid = self.next_tid;
        if tid == sys::pid() {
            tid += 1;
        }
        self.next_tid = tid + 1;
        tid
    }

    /// The stub a new guest thread starts on, allocated on the first `clone`. One stub
    /// serves every thread: the stack pointer and the entry pc arrive as arguments.
    pub(crate) fn thread_stub(&mut self) -> Result<u64, String> {
        if self.thread_stub != 0 {
            return Ok(self.thread_stub);
        }
        // `HostMem` rather than the loader's `mem`: this is reached from `create_thread`,
        // which has no engine parameter.
        self.thread_stub = emit_code(&mut HostMem, &insn_bytes(&aarch64::THREAD_STUB_WORDS))?;
        Ok(self.thread_stub)
    }
}

#[cfg(test)]
mod tests;
