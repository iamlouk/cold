//! What the loader does while the guest runs.
//!
//! `load.rs` gets the guest to its entry point; this module is everything after
//! that. It is split the way Linux splits it: [`Process`] holds what every thread
//! shares — the `dlopen` state, the guest's file descriptors, its `brk` heap, its
//! signal actions — and [`Thread`] holds what each thread owns, which is the
//! signal mask, the pending set, the alternate stack and the handler frame.
//!
//! The runtime exists before the guest does. `apply_irelative` calls ifunc
//! resolvers, which are guest code and may syscall, so [`runtime`] creates an
//! empty one on first use and [`Process::start`] fills it in.
//!
//! The syscall table is the other half: a Linux syscall arrives from the SIGTRAP
//! handler (native) or the interpreter's `ecall` hook (rv64), and leaves as a
//! Darwin one. A syscall that can block does not perform its host call here: it
//! returns a [`BlockingOp`] so the caller can drop the runtime lock first.
//!
//! A guest thread is a host thread. `clone` is emulated inside the SIGTRAP
//! handler, but `pthread_create` is not async-signal-safe, so the handler jumps
//! out to `run_guest_body`, which creates the thread in ordinary context and
//! jumps back. `exit` ends one thread and `exit_group` ends the process.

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
    apply_irelative, build_initial_stack, build_link_map, find_image, find_library, init_functions,
    leak_str, linkmap, load_needed, patch_and_seal, read_leaked, relocate, rtld,
    setup_rtld_global, sym_addr, EnvSpec, Image, PendingIfunc, Scope, STACK_SIZE,
};
use crate::mem::{HostMem, Mem, MAP_ANONYMOUS, PROT_EXEC, PROT_WRITE};
use crate::sys;
use crate::sys::HostThread;

#[cfg(feature = "rv64")]
use simrv64i::cpu::{EcallOutcome, SyscallHandler, CPU};
#[cfg(feature = "rv64")]
use simrv64i::insts::{Error as InterpError, REG_SP, REG_TP};
#[cfg(feature = "rv64")]
use simrv64i::Memory;

// Linux aarch64 syscall numbers (asm-generic table, shared with riscv64).
const LINUX_SYS_GETCWD: u64 = 17;
const LINUX_SYS_DUP: u64 = 23;
const LINUX_SYS_DUP3: u64 = 24;
const LINUX_SYS_IOCTL: u64 = 29;
const LINUX_SYS_OPENAT: u64 = 56;
const LINUX_SYS_CLOSE: u64 = 57;
const LINUX_SYS_LSEEK: u64 = 62;
const LINUX_SYS_READ: u64 = 63;
const LINUX_SYS_WRITE: u64 = 64;
const LINUX_SYS_WRITEV: u64 = 66;
const LINUX_SYS_READLINKAT: u64 = 78;
const LINUX_SYS_NEWFSTATAT: u64 = 79;
const LINUX_SYS_FSTAT: u64 = 80;
const LINUX_SYS_EXIT: u64 = 93;
const LINUX_SYS_EXIT_GROUP: u64 = 94;
const LINUX_SYS_SET_TID_ADDRESS: u64 = 96;
const LINUX_SYS_FUTEX: u64 = 98;
const LINUX_SYS_SET_ROBUST_LIST: u64 = 99;
const LINUX_SYS_CLOCK_GETTIME: u64 = 113;
const LINUX_SYS_KILL: u64 = 129;
const LINUX_SYS_TGKILL: u64 = 131;
const LINUX_SYS_SIGALTSTACK: u64 = 132;
const LINUX_SYS_RT_SIGRETURN: u64 = 139;
const LINUX_SYS_RT_SIGACTION: u64 = 134;
const LINUX_SYS_RT_SIGPROCMASK: u64 = 135;
const LINUX_SYS_UNAME: u64 = 160;
const LINUX_SYS_GETPID: u64 = 172;
const LINUX_SYS_GETUID: u64 = 174;
const LINUX_SYS_GETEUID: u64 = 175;
const LINUX_SYS_GETGID: u64 = 176;
const LINUX_SYS_GETEGID: u64 = 177;
const LINUX_SYS_GETTID: u64 = 178;
const LINUX_SYS_BRK: u64 = 214;
const LINUX_SYS_MUNMAP: u64 = 215;
const LINUX_SYS_MADVISE: u64 = 233;
const LINUX_SYS_MMAP: u64 = 222;
const LINUX_SYS_CLONE: u64 = 220;
const LINUX_SYS_MPROTECT: u64 = 226;
const LINUX_SYS_PRLIMIT64: u64 = 261;
const LINUX_SYS_GETRANDOM: u64 = 278;
/// `rseq`: register a restartable-sequences area. glibc calls it from every new
/// thread and treats a failed registration as fatal rather than falling back, so
/// a loader that does not implement it cannot start a thread at all.
const LINUX_SYS_RSEQ: u64 = 293;
const LINUX_SYS_CLONE3: u64 = 435;

// Linux `madvise` advice numbers. They agree with Darwin's up to
// `MADV_DONTNEED` and diverge after it (`MADV_FREE` is 8 here, 5 on Darwin), so
// `translate` maps them by name rather than passing them through.
const LINUX_MADV_NORMAL: u64 = 0;
const LINUX_MADV_RANDOM: u64 = 1;
const LINUX_MADV_SEQUENTIAL: u64 = 2;
const LINUX_MADV_WILLNEED: u64 = 3;
const LINUX_MADV_DONTNEED: u64 = 4;
const LINUX_MADV_FREE: u64 = 8;

// Linux errno values. Only the ones cold names are here: `guest_errno` passes
// every other Darwin number through unchanged, because the two systems agree on
// it.
const LINUX_EPERM: u64 = 1;
const LINUX_ENOENT: u64 = 2;
const LINUX_ESRCH: u64 = 3;
const LINUX_EBADF: u64 = 9;
const LINUX_EAGAIN: u64 = 11;
const LINUX_ENOMEM: u64 = 12;
const LINUX_EMFILE: u64 = 24;
const LINUX_EFAULT: u64 = 14;
const LINUX_EINVAL: u64 = 22;
const LINUX_ENOTTY: u64 = 25;
const LINUX_ENAMETOOLONG: u64 = 36;
const LINUX_ENOSYS: u64 = 38;
const LINUX_ENOTEMPTY: u64 = 39;
const LINUX_ELOOP: u64 = 40;
const LINUX_EOVERFLOW: u64 = 75;
const LINUX_ESTALE: u64 = 116;
const LINUX_EDQUOT: u64 = 122;
const LINUX_ETIMEDOUT: u64 = 110;

// `futex` operations. The low seven bits are the command; the flags above them
// are orthogonal, which is why `futex_cmd` masks rather than matches.
const FUTEX_WAIT: u32 = 0;
const FUTEX_WAKE: u32 = 1;
const FUTEX_REQUEUE: u32 = 3;
const FUTEX_CMP_REQUEUE: u32 = 4;
const FUTEX_WAKE_OP: u32 = 5;
const FUTEX_WAIT_BITSET: u32 = 9;
const FUTEX_WAKE_BITSET: u32 = 10;
const FUTEX_CMD_MASK: u64 = 0x7f;
const FUTEX_CLOCK_REALTIME: u64 = 256;
/// `FUTEX_WAIT` and `FUTEX_WAKE` are the bitset forms with every bit set.
const FUTEX_BITSET_MATCH_ANY: u32 = 0xffff_ffff;

// The Darwin numbers that differ from the Linux ones above. Everything not
// listed is the same number on both, which is why `guest_errno` can default to
// the identity.
const DARWIN_EAGAIN: i32 = 35;
const DARWIN_ELOOP: i32 = 62;
const DARWIN_ENAMETOOLONG: i32 = 63;
const DARWIN_ENOTEMPTY: i32 = 66;
const DARWIN_EDQUOT: i32 = 69;
const DARWIN_ESTALE: i32 = 70;
const DARWIN_ENOSYS: i32 = 78;
const DARWIN_EOVERFLOW: i32 = 84;

// Linux `O_*` bits. Darwin's are different for every one of them, so
// `host_open_flags` translates by name rather than by value.
const LINUX_O_ACCMODE: u64 = 0o3;
const LINUX_O_WRONLY: u64 = 0o1;
const LINUX_O_RDWR: u64 = 0o2;
const LINUX_O_CREAT: u64 = 0o100;
const LINUX_O_EXCL: u64 = 0o200;
const LINUX_O_TRUNC: u64 = 0o1000;
const LINUX_O_APPEND: u64 = 0o2000;
const LINUX_O_NONBLOCK: u64 = 0o4000;
const LINUX_O_DIRECTORY: u64 = 0o40000;
const LINUX_O_CLOEXEC: u64 = 0o2000000;

// Linux aarch64 `ioctl` requests. asm-generic spells these as literals rather
// than `_IOC`-encoded values, so every arch that uses asm-generic — aarch64 and
// riscv64 included — has the same numbers. They could not be measured from the
// sysroot: neither one ships `asm-generic/ioctls.h`.
const LINUX_TIOCGWINSZ: u64 = 0x5413;
const LINUX_FIONREAD: u64 = 0x541B;
const LINUX_FIONBIO: u64 = 0x5421;
const LINUX_FIONCLEX: u64 = 0x5450;
const LINUX_FIOCLEX: u64 = 0x5451;

// Linux aarch64 signal numbers cold can deliver. The ones it cannot are
// `SIGTRAP` (its own syscall trap), `SIGSEGV`/`SIGBUS` (its own crash handler),
// and `SIGKILL`/`SIGSTOP`, which no process can catch.
const LINUX_SIGTRAP: u64 = 5;
const LINUX_SIGBUS: u64 = 7;
const LINUX_SIGKILL: u64 = 9;
const LINUX_SIGSEGV: u64 = 11;
const LINUX_SIGSTOP: u64 = 19;
/// `_NSIG`: one past the highest signal number.
const LINUX_NSIG: u64 = 65;

// The `struct sigaction` that `rt_sigaction` takes, which is the *kernel* one,
// not the one glibc's headers declare. 152 bytes: handler, flags, restorer,
// then the 128-byte `sigset_t`. glibc's own `struct sigaction` puts the mask
// second and the flags at 136, and `__libc_sigaction` translates between the
// two before trapping — so a guest that calls `sigaction` never sees this
// layout, and reading the glibc one here silently ignores every `sa_flags` bit.
const SIGACTION_SIZE: usize = 152;
const SIGACTION_HANDLER: u64 = 0;
const SIGACTION_FLAGS: u64 = 8;
const SIGACTION_RESTORER: u64 = 16;
const SIGACTION_MASK: u64 = 24;

/// `stack_t`, measured: 24 bytes, `ss_flags` between the pointer and the size.
const STACK_T_SIZE: usize = 24;
const STACK_T_SP: u64 = 0;
const STACK_T_FLAGS: u64 = 8;
const STACK_T_LEN: u64 = 16;

/// `ss_flags`: the guest's alternate stack is disabled.
const LINUX_SS_DISABLE: u32 = 2;

/// `siginfo_t` is 128 bytes; cold fills the three leading `int`s.
const SIGINFO_SIZE: usize = 128;
/// `si_code` for a signal the process sent itself.
const LINUX_SI_USER: u32 = 0;

// `sa_flags` bits, from the sysroot's `bits/sigaction.h`.
const LINUX_SA_SIGINFO: u64 = 4;
const LINUX_SA_NODEFER: u64 = 0x4000_0000;
const LINUX_SA_RESETHAND: u64 = 0x8000_0000;

// `sigprocmask`'s `how`.
const LINUX_SIG_BLOCK: u64 = 0;
const LINUX_SIG_UNBLOCK: u64 = 1;
const LINUX_SIG_SETMASK: u64 = 2;

// The frame cold builds for a guest handler. Cold builds it and cold reads it
// back, so the layout is cold's own — it is not Linux's `rt_sigframe`, and the
// `ucontext` in it is a zeroed placeholder rather than Linux's.
const SIGFRAME_INFO: u64 = 0;
const SIGFRAME_UCONTEXT: u64 = SIGFRAME_INFO + SIGINFO_SIZE as u64;
const SIGFRAME_REGS: u64 = SIGFRAME_UCONTEXT + SIGINFO_SIZE as u64;
const SIGFRAME_SP: u64 = SIGFRAME_REGS + 31 * 8;
const SIGFRAME_PC: u64 = SIGFRAME_SP + 8;
/// `cpsr`, so the guest's condition flags survive a handler.
const SIGFRAME_PSTATE: u64 = SIGFRAME_PC + 8;
const SIGFRAME_MASK: u64 = SIGFRAME_PSTATE + 8;
const SIGFRAME_SIZE: u64 = SIGFRAME_MASK + 8;
/// The guest's `sp` must be 16-byte aligned at a call, so the frame is too.
const SIGFRAME_ALIGN: u64 = 16;

/// Linux's `AT_FDCWD`. Darwin's is -2, so `host_dirfd` translates it.
const AT_FDCWD: i64 = -100;
/// `AT_EMPTY_PATH`: "the path is empty, stat the descriptor itself".
const LINUX_AT_EMPTY_PATH: u64 = 0x1000;
/// `SEEK_SET`, the same number on both.
const SEEK_SET: i32 = 0;
const SEEK_CUR: i32 = 1;

/// `struct iovec` is `{ void *base; size_t len; }`.
const IOVEC_SIZE: u64 = 16;
/// `struct winsize` is four `unsigned short`s on both systems, so the only
/// thing an `ioctl` has to translate for it is the request number.
const WINSIZE_SIZE: usize = 8;
/// `FIONREAD` and `FIONBIO` take a plain `int`.
const INT_SIZE: usize = 4;
/// A guest cannot make us walk an unbounded iovec array.
const MAX_IOV_COUNT: u64 = 1024;
/// `struct utsname` is six 65-byte fields.
const UTSNAME_FIELD_LEN: usize = 65;
const UTSNAME_FIELDS: usize = 6;
/// Deterministic "randomness": a guest must not think it got real entropy.
const GETRANDOM_HASH_MUL: u64 = 0x9e37_79b9;
const GETRANDOM_HASH_SHIFT: u32 = 7;

/// Guest heap for `brk()`: one lazily-mapped RW region, bumped on demand.
const GUEST_HEAP_SIZE: usize = 1 << 20;

/// Darwin's `PATH_MAX`. A longer guest path could not be opened anyway, so this
/// is also the point at which `openat` answers `ENAMETOOLONG`.
const GUEST_PATH_MAX: usize = 1024;
/// Linux's default `RLIMIT_NOFILE`. A guest that asks for more descriptors than
/// this gets `EMFILE` rather than an unbounded table.
const MAX_GUEST_FDS: usize = 1024;

const EXIT_UNSUPPORTED_SYSCALL: i32 = 127;
/// The guest executed a `brk` that is not one of our syscall traps.
pub(crate) const EXIT_GUEST_TRAP: i32 = 126;

/// The main thread's tid. Linux gives the main thread the process id, and
/// `Thread::new()` is `const`, so a thread-local stores 0 and
/// [`Thread::tid`] resolves it. `clone` numbers from 2.
const MAIN_TID: u64 = 0;

/// The first tid `clone` hands out. The main thread's tid is the process id, so
/// numbering starts at 2 and [`Process::take_tid`] skips the pid if it ever
/// lands there.
const FIRST_CLONE_TID: u64 = 2;

// `clone` flags. Only the thread case is supported: a `fork` would need a second
// address space, which cold does not have.
const LINUX_CLONE_VM: u64 = 0x100;
const LINUX_CLONE_FS: u64 = 0x200;
const LINUX_CLONE_FILES: u64 = 0x400;
const LINUX_CLONE_SIGHAND: u64 = 0x800;
const LINUX_CLONE_VFORK: u64 = 0x4000;
const LINUX_CLONE_THREAD: u64 = 0x1_0000;
const LINUX_CLONE_SYSVSEM: u64 = 0x4_0000;
const LINUX_CLONE_SETTLS: u64 = 0x8_0000;
const LINUX_CLONE_PARENT_SETTID: u64 = 0x10_0000;
const LINUX_CLONE_CHILD_CLEARTID: u64 = 0x20_0000;
const LINUX_CLONE_CHILD_SETTID: u64 = 0x100_0000;
/// `CLONE_DETACHED` has been a no-op since Linux 2.6.16 — the kernel accepts it
/// and does nothing. musl passes it on every `pthread_create`, so refusing it
/// would make musl report `EAGAIN` for a thread cold could have created.
const LINUX_CLONE_DETACHED: u64 = 0x40_0000;

/// The `clone` flags cold implements. Anything else names a namespace, a
/// process or a tracer, none of which cold can provide, so it is refused rather
/// than silently ignored — a guest asking for `CLONE_NEWPID` must not get a
/// thread and believe it got a pid namespace.
///
/// `CLONE_VFORK` is absent on purpose: it suspends the parent until the child
/// `exec`s, and cold has no `exec`.
const CLONE_SUPPORTED: u64 = LINUX_CLONE_VM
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
const CLONE_ARGS_SIZE: u64 = 88;
const CLONE_ARGS_FLAGS: u64 = 0;
const CLONE_ARGS_CHILD_TID: u64 = 16;
const CLONE_ARGS_PARENT_TID: u64 = 24;
const CLONE_ARGS_EXIT_SIGNAL: u64 = 32;
const CLONE_ARGS_STACK: u64 = 40;
const CLONE_ARGS_STACK_SIZE: u64 = 48;
/// The child's thread pointer, which `clone3` carries in the struct rather than
/// in a register.
const CLONE_ARGS_TLS: u64 = 56;
/// `CLONE_ARGS_SIZE_VER0`: the smallest `size` the kernel accepts, which covers
/// every field cold reads. A smaller one is `EINVAL` on Linux too.
const CLONE_ARGS_MIN: u64 = 64;

/// Every field cold reads has to sit inside the smallest `size` it accepts, or a
/// guest that passes exactly [`CLONE_ARGS_MIN`] would have cold read past the
/// struct it described.
const _: () = assert!(CLONE_ARGS_TLS + 8 <= CLONE_ARGS_MIN);

/// Set by the loader before running: mirror COLD_DEBUG into a flag the signal
/// handler can read (getenv is not async-signal-safe).
static TRACE_SYSCALLS: AtomicBool = AtomicBool::new(false);

// ---------------------------------------------------------------------------
// dlopen: the guest asking for a library after it has started.
// ---------------------------------------------------------------------------

/// `struct dlfcn_hook`: the table libc's `dlopen`/`dlsym`/`dlclose`/`dlerror`
/// call through.
///
/// libc's versions are thin wrappers. Each loads `_rtld_global_ro._dlfcn_hook`
/// and tail-calls one entry of it, and falls back to "dynamic loading not
/// supported" when the field is NULL. ld.so's `_dl_start` fills the field in;
/// cold replaces ld.so's startup, so it fills it in itself.
///
/// The offsets are libc's, read off the code that indexes the table: `dlopen`
/// loads `[hook]`, `dlclose` `[hook+8]`, `dlsym` `[hook+0x10]`, `dlvsym`
/// `[hook+0x18]`, `dlerror` `[hook+0x20]`, `dladdr` `[hook+0x28]`, `dladdr1`
/// `[hook+0x30]`, `dlinfo` `[hook+0x38]`, `dlmopen` `[hook+0x40]`.
mod dlfcn {
    /// `_rtld_global_ro._dlfcn_hook`, glibc 2.36 aarch64. The struct is 0x2a0
    /// bytes and this is one of its last pointers.
    pub const HOOK_IN_RTLD_GLOBAL_RO: u64 = 0x288;
    /// One pointer per entry.
    pub const ENTRIES: usize = 9;
}

/// One entry of `struct dlfcn_hook`, in the order libc indexes it. The stub for
/// entry `i` is `brk #(BRK_LOADER + i)`, so the trap immediate *is* the index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
enum DlCall {
    Open = 0,
    Close,
    Sym,
    VSym,
    Error,
    Addr,
    Addr1,
    Info,
    MOpen,
}

impl DlCall {
    const ALL: [DlCall; dlfcn::ENTRIES] = [
        DlCall::Open,
        DlCall::Close,
        DlCall::Sym,
        DlCall::VSym,
        DlCall::Error,
        DlCall::Addr,
        DlCall::Addr1,
        DlCall::Info,
        DlCall::MOpen,
    ];

    fn imm(self) -> u16 {
        aarch64::BRK_LOADER + self as u16
    }

    fn from_imm(imm: u16) -> Option<DlCall> {
        DlCall::ALL.get(imm.checked_sub(aarch64::BRK_LOADER)? as usize).copied()
    }
}

/// `dlsym`'s two pseudo-handles: the global scope, and everything loaded after
/// the caller.
const RTLD_DEFAULT: u64 = 0;
const RTLD_NEXT: u64 = u64::MAX;
/// `RTLD_GLOBAL` and `RTLD_NOLOAD`, the two mode bits cold refuses.
const RTLD_GLOBAL: i32 = 0x100;
const RTLD_NOLOAD: i32 = 0x4;

/// A guest string is bounded: the guest owns the pointer, so a missing
/// terminator has to be an error rather than a walk off the mapping.
const MAX_GUEST_STRING: u64 = 4096;
/// The one buffer `dlerror` copies into. A capacity choice, not a safety
/// bound: a message longer than this is truncated.
const DLERROR_BUF_LEN: u64 = 4096;

// ---------------------------------------------------------------------------
// The runtime.
// ---------------------------------------------------------------------------

/// One guest file descriptor.
struct HostFd {
    /// The host descriptor the guest's number stands for.
    fd: i32,
    /// Whether closing the guest's copy should close the host's. False for a
    /// descriptor the loader borrowed because `dup` failed: closing it would
    /// take a host descriptor the loader still needs.
    owned: bool,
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
struct FutexTable {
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
fn with_thread<R>(f: impl FnOnce(&mut Thread) -> R) -> R {
    try_with_thread(f).expect("thread state borrowed across a trap")
}

/// [`with_thread`], but `None` when the state is already borrowed.
///
/// `try_borrow_mut` rather than `borrow_mut`: a signal handler can interrupt a
/// trap that already holds the borrow, and the caller's answer to that is to
/// park the signal, not to panic inside a signal handler.
fn try_with_thread<R>(f: impl FnOnce(&mut Thread) -> R) -> Option<R> {
    THREAD.with(|t| t.try_borrow_mut().ok().map(|mut t| f(&mut t)))
}

/// The parts of a `dlopen` that run guest code, and so happen after the lock is
/// released.
#[derive(Default)]
struct Pending {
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
    /// Where the child writes its own tid (`CLONE_CHILD_SETTID`), or 0.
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
struct ChildStart {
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
const THREAD_REGS: usize = 33;
/// Where `sp` and `pc` sit in a [`THREAD_REGS`] block, after x0..x30.
const THREAD_REGS_SP: usize = 31;
const THREAD_REGS_PC: usize = 32;

/// Copy the interrupted thread's register file out of its `ucontext`.
///
/// `sp` and `pc` are passed in rather than read: the child's stack is the one
/// `clone` was given, and its pc is the instruction after the parent's `brk`.
fn snapshot_regs(uc: *mut c_void, sp: u64, pc: u64) -> [u64; THREAD_REGS] {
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
fn install_start_regs(thread: &mut Thread, uc: *mut c_void) {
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
        }
    }
}

/// Finish a blocking syscall: copy any bytes back into the guest, then take the
/// runtime lock to record what changed.
///
/// The two locks are taken in sequence, never together: `mem` holds the mapping
/// registry, and the runtime lock must not be held while it does. That is the
/// rule `mem.rs` states, and it is why this is a free function rather than a
/// method on the op.
fn commit(out: Outcome, mem: &mut dyn Mem) -> u64 {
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

/// A guest's `struct sigaction`, in the fields cold needs.
#[derive(Clone, Copy)]
struct GuestSigaction {
    handler: u64,
    flags: u64,
    restorer: u64,
    /// The first 64 bits of the 128-byte `sigset_t`, which covers every signal
    /// number Linux has.
    mask: u64,
}

/// A guest's `stack_t`. Recorded for `sigaltstack` fidelity; cold does not run
/// the guest's handler on it, because cold's own handlers already own the
/// alternate stack.
#[derive(Clone, Copy)]
struct GuestAltStack {
    sp: u64,
    len: u64,
    flags: u32,
}

/// What an `ioctl` does with its argument, which decides how it crosses `Mem`.
enum IoctlArg {
    /// The request takes no argument.
    None,
    /// The host reads this many bytes from the guest.
    In(usize),
    /// The host writes this many bytes into the guest.
    Out(usize),
}

/// The loader's state while the guest runs, created empty on first use.
static RUNTIME: OnceLock<Mutex<Process>> = OnceLock::new();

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
fn runtime() -> MutexGuard<'static, Process> {
    RUNTIME
        .get_or_init(|| Mutex::new(Process::seeded()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// Set the process's thread pointer before any guest code runs.
///
/// The loader calls `__libc_early_init` before `run_guest` builds the runtime,
/// and that function reads TLS. Without this the rewritten `mrs tpidr_el0` trap
/// hands it a NULL pointer and the guest faults at `tp + offset`.
pub(crate) fn set_tp(tp: u64) {
    runtime().tp = tp;
}

/// Record a thread pointer the guest installed itself, through a rewritten
/// `msr tpidr_el0`.
///
/// It goes in the thread's own slot, not [`Process::tp`]: a static libc installs
/// a pointer per thread, and the main thread's slot is the one `thread_tp` reads
/// first. `Process::tp` stays the loader's record of what it handed the guest.
fn set_thread_tp(tp: u64) {
    with_thread(|thread| thread.tp = Some(tp));
}

thread_local! {
    /// Signals that arrived from outside while cold was in the middle of a trap.
    ///
    /// `guest_signal_handler` cannot wait for the runtime lock: it is held for
    /// the whole of a syscall, including a blocking one, so waiting would
    /// deadlock against the very thread the signal interrupted. It cannot build
    /// a handler frame either, because the interrupted context then describes
    /// cold's own code rather than the guest's. So the signal is parked here,
    /// lock-free, and `deliver_pending` folds it in once the trap has returned.
    ///
    /// Per thread, because a signal is delivered to one thread: parking it in a
    /// process-wide word would hand it to whichever thread next trapped.
    static HELD_SIGNALS: Cell<u64> = const { Cell::new(0) };
}

/// Take everything parked for this thread, leaving it empty.
fn take_held_signals() -> u64 {
    HELD_SIGNALS.with(|h| h.replace(0))
}

/// Park `sig` for this thread until its trap finishes.
fn hold_signal(sig: u64) {
    HELD_SIGNALS.with(|h| h.set(h.get() | (1 << sig)));
}

/// [`runtime`], but without waiting. `None` means cold is inside a trap.
fn try_runtime() -> Option<MutexGuard<'static, Process>> {
    match RUNTIME
        .get_or_init(|| Mutex::new(Process::seeded()))
        .try_lock()
    {
        Ok(guard) => Some(guard),
        Err(TryLockError::Poisoned(e)) => Some(e.into_inner()),
        Err(TryLockError::WouldBlock) => None,
    }
}

thread_local! {
    /// The `clone` that jumped out of the trap handler, waiting for
    /// `pthread_create`. `run_guest_body` takes it and hands the box to the
    /// child, which is why it is a `Box` and not a value.
    static PENDING_CLONE: RefCell<Option<Box<ChildStart>>> = const { RefCell::new(None) };

    /// What `create_thread` produced, for the trap handler to put in x0: the
    /// child's tid, or a negative errno.
    static CLONE_RESULT: Cell<u64> = const { Cell::new(0) };

    /// The stub and its two arguments, for `enter_child`.
    ///
    /// HACK: a thread-local because `run_guest_body` takes a plain
    /// `extern "C" fn()`, so there is no argument to pass. Giving it an
    /// `extern "C" fn(*mut c_void)` and an `arg` would remove this.
    static CHILD_ENTRY: Cell<ChildEntry> = const { Cell::new(ChildEntry { stub: 0, regs: 0 }) };
}

/// What `enter_child` needs to start a new guest thread.
#[derive(Clone, Copy)]
struct ChildEntry {
    /// The shared entry stub, which traps so the trap handler can install the
    /// register file.
    stub: u64,
    /// The parent's register file, leaked for this thread.
    regs: u64,
}

impl Process {
    /// A runtime with no guest in it: the state a syscall can reach before
    /// `run_guest` publishes the real one.
    fn empty() -> Process {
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
        }
    }

    /// The one runtime the global ever holds: empty, with the guest's standard
    /// descriptors already in place.
    ///
    /// Seeding here rather than on first use is what lets the table have no
    /// "seeded yet" flag. Every `Process` behind `RUNTIME` comes from this
    /// constructor, so the table is always seeded, and `start` keeps it.
    fn seeded() -> Process {
        let mut rt = Process::empty();
        for fd in [0, 1, 2] {
            // A `dup` that fails leaves the guest pointing at the host's own
            // descriptor, unowned: better than a guest with no stdout.
            let entry = match sys::dup_fd(fd) {
                Ok(copy) => HostFd { fd: copy, owned: true },
                Err(_) => HostFd { fd, owned: false },
            };
            rt.fds.push(Some(entry));
        }
        rt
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
    ) -> Process {
        Process {
            global_len: images.len(),
            global: scope,
            images,
            dirs,
            root,
            tp,
            native_base,
            ..Process::empty()
        }
    }

    /// Take over the state the loader built, keeping what the guest already
    /// has.
    ///
    /// `self` is the runtime the guest has been using — empty, or holding what
    /// an ifunc resolver did before `run_guest` got here. `rt` is the one the
    /// loader just built, and it knows nothing about descriptors or the heap.
    /// Those belong to the guest, so they survive the handover.
    fn start(&mut self, rt: Process) {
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
        self.fds = carried.fds;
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
    fn native(&self) -> bool {
        self.arch() == Some(ArchKind::AArch64)
    }

    /// The guest's arch, which is the main image's. `None` before a guest is
    /// loaded, which is the only state in which there is nothing to `dlopen`
    /// for.
    fn arch(&self) -> Option<ArchKind> {
        ArchKind::from_machine(self.images.first()?.ehdr.machine)
    }

    /// `dlopen`: load `name` and return its handle plus the guest code still to
    /// run.
    fn open(&mut self, name: &str, mode: i32, mem: &mut dyn Mem) -> Result<(u64, Pending), String> {
        let arch = self.arch().ok_or("dlopen: no guest is running")?;
        // The image keeps its name for the rest of the process, so it has to
        // outlive this call. Leaked for the same reason the file bytes are.
        let name: &'static str = leak_str(name);
        if mode & RTLD_GLOBAL != 0 {
            return Err(format!("dlopen({name}): RTLD_GLOBAL is not supported, only RTLD_LOCAL"));
        }
        if mode & RTLD_NOLOAD != 0 {
            return Err(format!("dlopen({name}): RTLD_NOLOAD is not supported"));
        }
        // Already loaded: `dlopen` is idempotent, and cold never unloads, so
        // there is nothing to do but hand back the same handle.
        if let Some(idx) = find_image(&self.images, name) {
            // A handle of 0 means the image is in the list but was never
            // finished: `run_pending` failed after `load_group` had already
            // linked it in. Reporting success would hand the guest a library
            // whose initialisers never ran.
            if self.images[idx].map == 0 {
                return Err(format!(
                    "dlopen({name}): a previous load of this library failed"
                ));
            }
            return Ok((self.images[idx].map, Pending::default()));
        }
        let path = find_library(&self.dirs, &self.root, name)?;
        let file = read_leaked(&path)?;
        let mark = self.images.len();
        let loaded = self.load_group(name, file, arch, mem);
        if loaded.is_err() {
            // The memory stays mapped — `Mem` has no unmap — but a half-loaded
            // group must not stay in the list, or a later `dlopen` would find
            // images that were never relocated.
            self.images.truncate(mark);
        }
        loaded
    }

    /// The body of `open`, split out so a failure can roll the image list back.
    fn load_group(
        &mut self,
        name: &'static str,
        file: &'static [u8],
        arch: ArchKind,
        mem: &mut dyn Mem,
    ) -> Result<(u64, Pending), String> {
        let start = self.images.len();
        self.images.push(Image::load(name, file, arch, mem)?);
        load_needed(&mut self.images, start..start + 1, &self.dirs, &self.root, arch, mem)?;
        let group = start..self.images.len();
        let a = arch.make();
        // `Image::load` leaves `tls` empty; only `describe_tls` fills it. Without
        // this the refusal below never fires, and a `TPREL64` in the library
        // resolves against a `tp_offset` of 0 — the thread control block.
        for img in &mut self.images[group.clone()] {
            img.describe_tls(&*a)?;
        }
        // A thread-local block would have to be placed relative to a thread
        // pointer that is already fixed, and a library built for the
        // general-dynamic model reaches it through a DTV cold does not build.
        // Refuse rather than place a block the guest cannot reach.
        if self.images[group.clone()].iter().any(|i| i.tls.is_some()) {
            return Err(format!(
                "{name}: thread-local storage in a dlopen'd library is not supported"
            ));
        }
        let scope = self.group_scope(start);
        let mut skipped = Vec::new();
        let (_, ifuncs) = relocate(
            &self.images,
            group.clone(),
            &scope,
            &*a,
            mem,
            self.native_base,
            self.tp,
            &mut skipped,
        )?;
        if !skipped.is_empty() {
            return Err(format!("{name}: unsupported relocation type(s) {skipped:?}"));
        }
        patch_and_seal(&self.images, group.clone(), arch, mem)?;
        let inits = init_functions(&self.images, group, mem)?.run;
        let (map, _) = build_link_map(&self.images[start], mem)?;
        self.images[start].map = map;
        self.link_into_namespace(map, mem)?;
        Ok((map, Pending { ifuncs, inits }))
    }

    /// The scope a `dlopen`ed image is relocated and searched in: its own
    /// dependency closure first, then the images the guest started with.
    ///
    /// `RTLD_LOCAL` is what makes this a *new* scope rather than an addition to
    /// the global one: the library's symbols are visible to itself and its
    /// dependencies, and to nobody else, so no already-resolved binding can
    /// change.
    fn group_scope(&self, start: usize) -> Scope {
        let group = dependency_closure(&self.images, start);
        Scope::build_over(&self.images, group.into_iter().chain(0..self.global_len))
    }

    /// Append `map` to `_dl_ns[0]`'s list, so the namespace describes what is
    /// actually loaded. `_dl_nns` stays 0, so `_dl_fini` still walks nothing.
    fn link_into_namespace(&self, map: u64, mem: &mut dyn Mem) -> Result<(), String> {
        if self.rtld_global == 0 || map == 0 {
            return Ok(());
        }
        let head = mem.read_u64(self.rtld_global + rtld::NS0_LOADED)?;
        if head == 0 {
            return Ok(());
        }
        let mut tail = head;
        loop {
            let next = mem.read_u64(tail + linkmap::L_NEXT)?;
            if next == 0 {
                break;
            }
            tail = next;
        }
        mem.write_u64(tail + linkmap::L_NEXT, map)?;
        mem.write_u64(map + linkmap::L_PREV, tail)?;
        let n = mem.read_u32(self.rtld_global + rtld::NS0_NLOADED)?;
        mem.write_u32(self.rtld_global + rtld::NS0_NLOADED, n + 1)?;
        Ok(())
    }

    /// The address `name` resolves to, as seen through `handle`.
    fn sym(&self, handle: u64, name: &str, caller: u64) -> Result<u64, String> {
        let found = match handle {
            RTLD_DEFAULT => self.global.lookup(&self.images, None, name, None),
            RTLD_NEXT => {
                let from = self.image_containing(caller).ok_or_else(|| {
                    format!("dlsym(RTLD_NEXT, {name}): the caller {caller:#x} is in no image")
                })?;
                // Everything loaded after the caller, in load order.
                let scope = Scope::build_over(&self.images, from + 1..self.images.len());
                scope.lookup(&self.images, None, name, None)
            }
            _ => {
                let idx = self.image_of_handle(handle)?;
                self.group_scope(idx).lookup(&self.images, None, name, None)
            }
        };
        found
            .map(|(owner, si)| self.images[owner].bias + self.images[owner].dynsyms()[si].value)
            .ok_or_else(|| format!("dlsym: symbol '{name}' not found"))
    }

    fn image_of_handle(&self, handle: u64) -> Result<usize, String> {
        self.images
            .iter()
            .position(|i| i.map != 0 && i.map == handle)
            .ok_or_else(|| format!("{handle:#x} is not a handle cold handed out"))
    }

    /// The image whose segments contain `addr`, which is how `RTLD_NEXT` finds
    /// the caller.
    fn image_containing(&self, addr: u64) -> Option<usize> {
        self.images.iter().position(|i| {
            let start = i.bias + i.min_vaddr();
            addr >= start && addr < start + i.span()
        })
    }

    /// `dlclose(handle)`: cold never unloads, so this only checks the handle.
    ///
    /// Unloading means removing symbols other libraries may have bound to, which
    /// is why real ld.so has `NODELETE` and per-object scope lists. cold takes
    /// the `RTLD_NODELETE` answer for every library: the handle stays valid, the
    /// library stays mapped, and the guest sees success.
    fn close(&mut self, handle: u64) -> Result<(), String> {
        if self.images.is_empty() {
            return Err("dlclose: no guest is running".into());
        }
        self.image_of_handle(handle).map(|_| ())
    }

    /// `dlerror()`: the last message, once.
    fn take_error(&mut self, mem: &mut dyn Mem) -> u64 {
        if self.error.is_none() {
            return 0;
        }
        if self.error_buf == 0 {
            match mem.alloc(DLERROR_BUF_LEN as usize) {
                Ok(at) => self.error_buf = at,
                // The message stays for the next call: losing it would leave the
                // guest with a failure and no explanation.
                Err(_) => return 0,
            }
        }
        let Some(msg) = self.error.take() else { return 0 };
        let bytes = &msg.as_bytes()[..msg.len().min(DLERROR_BUF_LEN as usize - 1)];
        if mem.copy_to(self.error_buf, bytes).is_err()
            || mem.write_u8(self.error_buf + bytes.len() as u64, 0).is_err()
        {
            return 0;
        }
        self.error_buf
    }

    /// The host descriptor behind a guest one, or `None` if the guest never
    /// opened it.
    fn host_fd(&mut self, guest: u64) -> Option<i32> {
        let idx = usize::try_from(guest).ok()?;
        self.fds.get(idx)?.as_ref().map(|e| e.fd)
    }

    /// The host directory descriptor behind a guest one. `AT_FDCWD` is -100 on
    /// Linux and -2 on Darwin, so it is the one value that is not a table
    /// lookup.
    fn host_dirfd(&mut self, guest: u64) -> Option<i32> {
        if guest as i64 == AT_FDCWD {
            Some(sys::AT_FDCWD)
        } else {
            self.host_fd(guest)
        }
    }

    /// Put `host` at the lowest free guest number, which is what `dup` does.
    /// `None` when the table is full, which the caller reports as `EMFILE`.
    fn insert_fd(&mut self, host: i32, owned: bool) -> Option<u64> {
        let entry = Some(HostFd { fd: host, owned });
        if let Some(i) = self.fds.iter().position(|s| s.is_none()) {
            self.fds[i] = entry;
            return Some(i as u64);
        }
        if self.fds.len() >= MAX_GUEST_FDS {
            return None;
        }
        self.fds.push(entry);
        Some((self.fds.len() - 1) as u64)
    }

    /// Put `host` at exactly `guest`, closing whatever was there. False when the
    /// number is out of range, which `dup3` reports as `EBADF`.
    fn insert_fd_at(&mut self, guest: u64, host: i32, owned: bool) -> bool {
        let Ok(idx) = usize::try_from(guest) else {
            return false;
        };
        if idx >= MAX_GUEST_FDS {
            return false;
        }
        while self.fds.len() <= idx {
            self.fds.push(None);
        }
        if let Some(old) = self.fds[idx].take() {
            if old.owned {
                let _ = sys::close_fd(old.fd);
            }
        }
        self.fds[idx] = Some(HostFd { fd: host, owned });
        true
    }

    fn remove_fd(&mut self, guest: u64) -> Option<HostFd> {
        let idx = usize::try_from(guest).ok()?;
        self.fds.get_mut(idx)?.take()
    }

    /// Read `len` bytes of `fd` at `off` into `base..base+len`, which is how a
    /// file-backed `mmap` is emulated.
    ///
    /// The file offset is saved and restored: a real `mmap` does not move it,
    /// and a guest that `mmap`s a file between two `read`s must not see its
    /// position jump.
    fn fill_from_file(
        &mut self,
        mem: &mut dyn Mem,
        base: u64,
        len: usize,
        fd: u64,
        off: u64,
    ) -> Result<(), u64> {
        let Some(host) = self.host_fd(fd) else {
            return Err(errno(LINUX_EBADF));
        };
        let saved = sys::lseek_fd(host, 0, SEEK_CUR).ok();
        let result = (|| {
            sys::lseek_fd(host, off as i64, SEEK_SET).map_err(|_| errno(LINUX_EINVAL))?;
            let dst = mem.bytes_mut(base, len).map_err(|_| errno(LINUX_EFAULT))?;
            let mut done = 0;
            while done < len {
                match sys::read_fd(host, &mut dst[done..]) {
                    // A short file leaves the rest of the mapping zeroed, which
                    // is what the kernel does too.
                    Ok(0) => break,
                    Ok(n) => done += n,
                    Err(e) => return Err(guest_errno(e)),
                }
            }
            Ok(())
        })();
        if let Some(at) = saved {
            let _ = sys::lseek_fd(host, at, SEEK_SET);
        }
        result
    }

    /// `ioctl`: forward the requests whose argument means the same thing on
    /// both systems, and refuse the rest.
    ///
    /// The five below are the ones whose argument is a plain `int`, a
    /// `struct winsize` (four `unsigned short`s on both), or nothing at all, so
    /// the request number is the only thing that has to be translated.
    ///
    /// `TCGETS`/`TCSETS` are deliberately not among them. `struct termios` is 60
    /// bytes on Linux and 72 on Darwin, the flag bits disagree (`ONLCR` 0x4 vs
    /// 0x2, `IXON` 0x400 vs 0x200, `CS8` 0x30 vs 0x300), the baud rates are
    /// indices on one side and rates on the other, and `c_cc`'s indices are in a
    /// different order. A half-translated termios is worse than a refusal: a
    /// guest that round-trips it would silently change the terminal. So
    /// `isatty()` reports "not a tty" even on one — a known gap, not an
    /// accident.
    ///
    /// `ENOTTY` is the fallback because that is what Linux returns for a request
    /// the device does not support. It is a real answer, not a placeholder.
    fn ioctl(&mut self, fd: u64, request: u64, arg: u64, mem: &mut dyn Mem) -> SysResult {
        let Some(host) = self.host_fd(fd) else {
            return SysResult::Value(errno(LINUX_EBADF));
        };
        let (host_request, kind) = match request {
            LINUX_TIOCGWINSZ => (sys::TIOCGWINSZ, IoctlArg::Out(WINSIZE_SIZE)),
            LINUX_FIONREAD => (sys::FIONREAD, IoctlArg::Out(INT_SIZE)),
            LINUX_FIONBIO => (sys::FIONBIO, IoctlArg::In(INT_SIZE)),
            LINUX_FIOCLEX => (sys::FIOCLEX, IoctlArg::None),
            LINUX_FIONCLEX => (sys::FIONCLEX, IoctlArg::None),
            _ => return SysResult::Value(errno(LINUX_ENOTTY)),
        };
        // The argument is a guest address, so it cannot be handed to the host
        // as-is: on the interpreter path it is not even in this address space.
        // Copy through a local buffer instead. `WINSIZE_SIZE` is the largest of
        // the three, so one buffer covers all of them.
        let mut buf = [0u8; WINSIZE_SIZE];
        let arg_buf = match kind {
            IoctlArg::None => None,
            IoctlArg::In(n) => {
                let Ok(src) = mem.bytes(arg, n) else {
                    return SysResult::Value(errno(LINUX_EFAULT));
                };
                buf[..n].copy_from_slice(src);
                Some(&mut buf[..n])
            }
            IoctlArg::Out(n) => Some(&mut buf[..n]),
        };
        match sys::ioctl_fd(host, host_request, arg_buf) {
            Ok(_) => {
                if let IoctlArg::Out(n) = kind {
                    if mem.copy_to(arg, &buf[..n]).is_err() {
                        return SysResult::Value(errno(LINUX_EFAULT));
                    }
                }
                SysResult::Value(0)
            }
            Err(e) => SysResult::Value(guest_errno(e)),
        }
    }

    /// `futex`: the guest's half of every blocking primitive it has.
    ///
    /// The shape is Linux's: the word is checked and the waiter enqueued under
    /// the runtime lock, so a `FUTEX_WAKE` cannot slip between the two and be
    /// lost. The sleep itself is a [`BlockingOp`], because holding the runtime
    /// lock across it would stall every other thread's next syscall.
    ///
    /// `FUTEX_PRIVATE_FLAG` is accepted and ignored: cold has one address space,
    /// so a private futex and a shared one are the same word. `FUTEX_CLOCK_REALTIME`
    /// only changes which clock an absolute timeout is measured against.
    fn futex(&mut self, a: [u64; 6], mem: &mut dyn Mem) -> SysResult {
        let (uaddr, op, val, timeout_ptr, uaddr2, val3) = (a[0], a[1], a[2], a[3], a[4], a[5]);
        let cmd = (op & FUTEX_CMD_MASK) as u32;
        let realtime = op & FUTEX_CLOCK_REALTIME != 0;

        // Every op but WAKE and REQUEUE reads the word, and a bad pointer is
        // EFAULT rather than a fault.
        let word = |mem: &mut dyn Mem| -> Result<u32, u64> {
            mem.read_u32(uaddr).map_err(|_| errno(LINUX_EFAULT))
        };

        match cmd {
            FUTEX_WAIT | FUTEX_WAIT_BITSET => {
                let bitset = if cmd == FUTEX_WAIT {
                    FUTEX_BITSET_MATCH_ANY
                } else {
                    // A zero bitset would wait for a wake that can never match.
                    if val3 as u32 == 0 {
                        return SysResult::Value(errno(LINUX_EINVAL));
                    }
                    val3 as u32
                };
                // The check and the enqueue are both under the runtime lock, so
                // a wake that lands after this point finds the waiter.
                match word(mem) {
                    Ok(w) if w as u64 == val => {}
                    Ok(_) => return SysResult::Value(errno(LINUX_EAGAIN)),
                    Err(e) => return SysResult::Value(e),
                }
                let timeout = match self.futex_timeout(cmd, timeout_ptr, realtime, mem) {
                    Ok(t) => t,
                    Err(e) => return SysResult::Value(e),
                };
                let waiter = Arc::new(FutexWaiter {
                    woken: Mutex::new(false),
                    cv: Condvar::new(),
                    bitset,
                });
                self.futex.enqueue(uaddr, Arc::clone(&waiter));
                SysResult::Blocking(BlockingOp::FutexWait {
                    addr: uaddr,
                    waiter,
                    timeout,
                })
            }
            FUTEX_WAKE | FUTEX_WAKE_BITSET => {
                let bitset = if cmd == FUTEX_WAKE {
                    FUTEX_BITSET_MATCH_ANY
                } else {
                    val3 as u32
                };
                SysResult::Value(self.futex.wake(uaddr, val as u32, bitset) as u64)
            }
            FUTEX_REQUEUE | FUTEX_CMP_REQUEUE => {
                // `val` is how many to wake on `uaddr`, `a[3]` how many to move
                // to `uaddr2`. CMP_REQUEUE checks the word first, which is what
                // makes it usable: a broadcast that raced with a signal has to
                // be a no-op, not a requeue of waiters that already left.
                if cmd == FUTEX_CMP_REQUEUE {
                    match word(mem) {
                        Ok(w) if w as u64 == val3 => {}
                        Ok(_) => return SysResult::Value(errno(LINUX_EAGAIN)),
                        Err(e) => return SysResult::Value(e),
                    }
                }
                let woken = self.futex.wake(uaddr, val as u32, FUTEX_BITSET_MATCH_ANY);
                let moved = self.futex.requeue(uaddr, uaddr2, timeout_ptr as u32);
                SysResult::Value((woken + moved) as u64)
            }
            FUTEX_WAKE_OP => {
                // The atomic op on `uaddr2` is what makes this different from a
                // plain wake: it is how glibc's condvar signals "the mutex is
                // free" without a second syscall. `val3` packs the op, the
                // comparison, the op's argument and the comparison's argument.
                let op = ((val3 >> 28) & 0xf) as u32;
                let cmp = ((val3 >> 24) & 0xf) as u32;
                let mut op_arg = ((val3 >> 12) & 0xfff) as u32;
                let cmp_arg = (val3 & 0xfff) as u32;
                if op & FUTEX_OP_OPARG_SHIFT != 0 {
                    op_arg <<= 12;
                }
                let current = match mem.read_u32(uaddr2) {
                    Ok(w) => w,
                    Err(_) => return SysResult::Value(errno(LINUX_EFAULT)),
                };
                // The comparison gates the *write*, not the wake: a waiter is
                // woken either way, which is what makes the op a hint.
                if futex_op_compare(current, cmp, cmp_arg) {
                    let updated = match futex_op_apply(current, op & 7, op_arg) {
                        Some(v) => v,
                        None => return SysResult::Value(errno(LINUX_EINVAL)),
                    };
                    if mem.write_u32(uaddr2, updated).is_err() {
                        return SysResult::Value(errno(LINUX_EFAULT));
                    }
                }
                let woken = self.futex.wake(uaddr, val as u32, FUTEX_BITSET_MATCH_ANY);
                let woken2 = self
                    .futex
                    .wake(uaddr2, (val3 & 0xfff) as u32, FUTEX_BITSET_MATCH_ANY);
                SysResult::Value((woken + woken2) as u64)
            }
            _ => SysResult::Value(errno(LINUX_ENOSYS)),
        }
    }

    /// Turn the guest's `timespec` into a duration from now.
    ///
    /// `FUTEX_WAIT` takes a *relative* timeout; `FUTEX_WAIT_BITSET` takes an
    /// absolute one, measured against `CLOCK_REALTIME` or `CLOCK_MONOTONIC`
    /// depending on `FUTEX_CLOCK_REALTIME`. Getting that backwards turns a
    /// one-second wait into a wait until 1970, which returns immediately.
    fn futex_timeout(
        &self,
        cmd: u32,
        ptr: u64,
        realtime: bool,
        mem: &mut dyn Mem,
    ) -> Result<Option<Duration>, u64> {
        if ptr == 0 {
            return Ok(None);
        }
        let sec = mem.read_u64(ptr).map_err(|_| errno(LINUX_EFAULT))?;
        let nsec = mem.read_u64(ptr + 8).map_err(|_| errno(LINUX_EFAULT))?;
        if nsec >= 1_000_000_000 {
            return Err(errno(LINUX_EINVAL));
        }
        let rel = Duration::new(sec, nsec as u32);
        if cmd == FUTEX_WAIT {
            return Ok(Some(rel));
        }
        // Absolute. `SystemTime` is not async-signal-safe, so the monotonic case
        // goes through the raw clock instead.
        let now = if realtime {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
        } else {
            let mut ts = sys::Timespec { tv_sec: 0, tv_nsec: 0 };
            // SAFETY: `ts` is a live local of the layout `clock_gettime` writes.
            if unsafe { sys::clock_gettime(sys::CLOCK_MONOTONIC, &mut ts) } != 0 {
                return Err(errno(sys::last_errno() as u64));
            }
            Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
        };
        Ok(Some(rel.saturating_sub(now)))
    }

    /// `rt_sigaction`: record the guest's handler and install cold's own for the
    /// same signal, so delivery reaches `guest_signal_handler`.
    ///
    /// `SIGTRAP`, `SIGSEGV` and `SIGBUS` are refused with `EINVAL` rather than
    /// accepted and never delivered. Cold owns all three — the syscall trap and
    /// the crash handler — and a guest that believes it installed a fault
    /// handler and silently never gets one is worse off than one that is told no.
    fn sigaction(
        &mut self,
        sig: u64,
        act: u64,
        oldact: u64,
        setsize: u64,
        mem: &mut dyn Mem,
    ) -> SysResult {
        // Linux requires `_NSIG / 8`, which is 8 here.
        if setsize != 8 || sig == 0 || sig >= LINUX_NSIG {
            return SysResult::Value(errno(LINUX_EINVAL));
        }
        // Refused before `oldact` is written, which is what Linux does: a guest
        // that asks about a signal cold keeps for itself gets `EINVAL` and an
        // untouched buffer, not a success and a stale action.
        if matches!(
            sig,
            LINUX_SIGKILL | LINUX_SIGSTOP | LINUX_SIGTRAP | LINUX_SIGSEGV | LINUX_SIGBUS
        ) {
            return SysResult::Value(errno(LINUX_EINVAL));
        }
        let Some(host) = sys::linux_to_darwin_signal(sig) else {
            return SysResult::Value(errno(LINUX_EINVAL));
        };
        let idx = sig as usize;
        if oldact != 0 {
            let old = self.sigactions[idx].unwrap_or(GuestSigaction {
                handler: 0,
                flags: 0,
                restorer: 0,
                mask: 0,
            });
            let mut bytes = [0u8; SIGACTION_SIZE];
            bytes[SIGACTION_HANDLER as usize..][..8].copy_from_slice(&old.handler.to_le_bytes());
            bytes[SIGACTION_MASK as usize..][..8].copy_from_slice(&old.mask.to_le_bytes());
            bytes[SIGACTION_FLAGS as usize..][..8].copy_from_slice(&old.flags.to_le_bytes());
            bytes[SIGACTION_RESTORER as usize..][..8].copy_from_slice(&old.restorer.to_le_bytes());
            if mem.copy_to(oldact, &bytes).is_err() {
                return SysResult::Value(errno(LINUX_EFAULT));
            }
        }
        if act == 0 {
            return SysResult::Value(0);
        }
        let Ok(bytes) = mem.bytes(act, SIGACTION_SIZE) else {
            return SysResult::Value(errno(LINUX_EFAULT));
        };
        let word = |off: u64| u64::from_le_bytes(bytes[off as usize..][..8].try_into().unwrap());
        let new = GuestSigaction {
            handler: word(SIGACTION_HANDLER),
            mask: word(SIGACTION_MASK),
            flags: word(SIGACTION_FLAGS),
            restorer: word(SIGACTION_RESTORER),
        };
        let installed = match new.handler {
            // `SIG_DFL` and `SIG_IGN` are 0 and 1, not addresses.
            0 => sys::reset_signal(host),
            1 => sys::install_guest_signal(host, ignore_signal),
            // Only the native engine has an interrupted context to rewrite, so
            // only it can enter a handler. The interpreter says so rather than
            // accepting the action and silently never delivering it.
            _ if !self.native() => return SysResult::Value(errno(LINUX_ENOSYS)),
            _ => self
                .ensure_restorer(mem)
                .and_then(|()| sys::install_guest_signal(host, guest_signal_handler)),
        };
        if installed.is_err() {
            return SysResult::Value(errno(LINUX_ENOMEM));
        }
        self.sigactions[idx] = Some(new);
        SysResult::Value(0)
    }

    /// `rt_sigprocmask`: track the guest's mask, and hand back anything that was
    /// waiting on it.
    ///
    /// `SIGTRAP` is never blockable. It is cold's syscall trap, so a guest that
    /// blocked it would stop its own next `brk` from being handled and hang.
    fn sigprocmask(
        &mut self,
        thread: &mut Thread,
        how: u64,
        set: u64,
        oldset: u64,
        setsize: u64,
        mem: &mut dyn Mem,
    ) -> SysResult {
        if setsize != 8 {
            return SysResult::Value(errno(LINUX_EINVAL));
        }
        // Validated before `oldset` is written, as Linux does.
        if !matches!(how, LINUX_SIG_BLOCK | LINUX_SIG_UNBLOCK | LINUX_SIG_SETMASK) {
            return SysResult::Value(errno(LINUX_EINVAL));
        }
        if oldset != 0 && mem.copy_to(oldset, &thread.sig_blocked.to_le_bytes()).is_err() {
            return SysResult::Value(errno(LINUX_EFAULT));
        }
        if set == 0 {
            return SysResult::Value(0);
        }
        let Ok(bytes) = mem.bytes(set, 8) else {
            return SysResult::Value(errno(LINUX_EFAULT));
        };
        let mask = u64::from_le_bytes(bytes.try_into().unwrap());
        thread.sig_blocked = if how == LINUX_SIG_BLOCK {
            thread.sig_blocked | mask
        } else if how == LINUX_SIG_UNBLOCK {
            thread.sig_blocked & !mask
        } else {
            mask
        };
        thread.sig_blocked &= !(1 << LINUX_SIGTRAP);
        // Whatever the new mask unblocked stays pending: the engine delivers it
        // once this trap has finished, which is the same moment Linux would.
        SysResult::Value(0)
    }

    /// `sigaltstack`: record the guest's alternate stack.
    ///
    /// Recorded, not used. Cold's own handlers already own the process's
    /// alternate stack, and a guest handler that ran on it would share 64 KiB
    /// with the SIGTRAP handler that has to run underneath it.
    fn sigaltstack(
        &mut self,
        thread: &mut Thread,
        ss: u64,
        oldss: u64,
        mem: &mut dyn Mem,
    ) -> SysResult {
        if oldss != 0 {
            let cur = thread.sig_altstack.unwrap_or(GuestAltStack {
                sp: 0,
                len: 0,
                flags: LINUX_SS_DISABLE,
            });
            let mut bytes = [0u8; STACK_T_SIZE];
            bytes[STACK_T_SP as usize..][..8].copy_from_slice(&cur.sp.to_le_bytes());
            bytes[STACK_T_FLAGS as usize..][..4].copy_from_slice(&cur.flags.to_le_bytes());
            bytes[STACK_T_LEN as usize..][..8].copy_from_slice(&cur.len.to_le_bytes());
            if mem.copy_to(oldss, &bytes).is_err() {
                return SysResult::Value(errno(LINUX_EFAULT));
            }
        }
        if ss == 0 {
            return SysResult::Value(0);
        }
        let Ok(bytes) = mem.bytes(ss, STACK_T_SIZE) else {
            return SysResult::Value(errno(LINUX_EFAULT));
        };
        let sp = u64::from_le_bytes(bytes[STACK_T_SP as usize..][..8].try_into().unwrap());
        let flags = u32::from_le_bytes(bytes[STACK_T_FLAGS as usize..][..4].try_into().unwrap());
        let len = u64::from_le_bytes(bytes[STACK_T_LEN as usize..][..8].try_into().unwrap());
        thread.sig_altstack = if flags & LINUX_SS_DISABLE != 0 {
            None
        } else {
            Some(GuestAltStack { sp, len, flags })
        };
        SysResult::Value(0)
    }

    /// Allocate the `rt_sigreturn` restorer stub, once.
    ///
    /// A guest handler returns by branching to `lr`, which cold points here:
    /// `movz x8, #139; brk #0x100` is `rt_sigreturn` as a syscall. The stub is
    /// built after loading, so it emits the `brk` directly rather than relying on
    /// `patch_syscalls` having seen it.
    fn ensure_restorer(&mut self, mem: &mut dyn Mem) -> Result<(), String> {
        if self.sig_restorer != 0 {
            return Ok(());
        }
        let words = [
            aarch64::movz_x(8, LINUX_SYS_RT_SIGRETURN as u16),
            aarch64::brk(aarch64::BRK_SYSCALL),
        ];
        self.sig_restorer = emit_code(mem, &insn_bytes(&words))?;
        Ok(())
    }

    /// Whether the guest installed a real handler for `sig`, as opposed to
    /// `SIG_DFL`, `SIG_IGN`, or never asking at all.
    fn handles(&self, sig: u64) -> bool {
        self.sigactions
            .get(sig as usize)
            .copied()
            .flatten()
            .is_some_and(|action| action.handler > 1)
    }

    /// Take the lowest signal that is waiting to be delivered: one the guest
    /// raised itself, one it had blocked and has since unblocked, or one that
    /// arrived from outside while cold was emulating a syscall.
    fn take_pending(&mut self, thread: &mut Thread) -> Option<u64> {
        let ready = thread.sig_pending & !thread.sig_blocked;
        if ready == 0 {
            return None;
        }
        let sig = ready.trailing_zeros() as u64;
        thread.sig_pending &= !(1 << sig);
        Some(sig)
    }

    /// Build the frame a guest handler will run on, and point the interrupted
    /// context at it.
    ///
    /// The handler is not called from here: the context is rewritten so the guest
    /// resumes *at* the handler, which keeps it on the guest's own stack running
    /// as ordinary guest code. That is what makes `rt_sigreturn` a plain syscall
    /// rather than a second signal-handler trick.
    ///
    /// Called from a signal handler, so it allocates nothing itself: every write
    /// is a fixed-size copy into guest memory, and the failure is a `bool`
    /// rather than a message. Its callers do take the runtime lock and the
    /// mapping registry's, which `trap_handler` explains is sound.
    ///
    /// The frame goes just below the *interrupted* sp, which is only safe
    /// because every caller runs on cold's alternate stack: `trap_handler` is
    /// installed with `SA_ONSTACK`, and so is the shim for a guest handler. A
    /// caller running on the guest's own stack would have its live frame
    /// overwritten by the one built here.
    ///
    /// `false` means there is nothing to run, and the caller's only recourse is
    /// to die from the signal.
    fn deliver(
        &mut self,
        thread: &mut Thread,
        sig: u64,
        uc: *mut c_void,
        mem: &mut dyn Mem,
    ) -> bool {
        // Checked here rather than at each caller: a signal the guest blocked is
        // held for `rt_sigprocmask` to hand back, whether it arrived from
        // outside or from the guest's own `tgkill`.
        if thread.sig_blocked & (1 << sig) != 0 {
            thread.sig_pending |= 1 << sig;
            return true;
        }
        let Some(action) = self.sigactions.get(sig as usize).copied().flatten() else {
            return false;
        };
        if action.handler <= 1 {
            return false;
        }
        // Saturating: `sp` is the guest's own register, and a guest that sets it
        // below the frame size must get a failed mapping check, not a panic in a
        // signal handler.
        let sp = sys::uc_get(uc, sys::UC_SP);
        let frame = sp.saturating_sub(SIGFRAME_SIZE) & !(SIGFRAME_ALIGN - 1);
        let mut info = [0u8; SIGINFO_SIZE];
        info[..4].copy_from_slice(&(sig as u32).to_le_bytes());
        info[4..8].copy_from_slice(&LINUX_SI_USER.to_le_bytes());
        let written = mem
            .copy_to(frame + SIGFRAME_INFO, &info)
            // A placeholder, not Linux's `ucontext_t`: cold does not build one,
            // and a handler that dereferences it gets zeroes rather than a fault.
            .and_then(|()| mem.copy_to(frame + SIGFRAME_UCONTEXT, &[0u8; SIGINFO_SIZE]))
            .and_then(|()| {
                for i in 0..31usize {
                    let v = sys::uc_get(uc, sys::UC_X0 + 8 * i);
                    mem.write_u64(frame + SIGFRAME_REGS + i as u64 * 8, v)?;
                }
                Ok(())
            })
            .and_then(|()| mem.write_u64(frame + SIGFRAME_SP, sp))
            .and_then(|()| mem.write_u64(frame + SIGFRAME_PC, sys::uc_get(uc, sys::UC_PC)))
            .and_then(|()| mem.write_u64(frame + SIGFRAME_PSTATE, sys::uc_get(uc, sys::UC_CPSR)))
            .and_then(|()| mem.write_u64(frame + SIGFRAME_MASK, thread.sig_blocked));
        if written.is_err() {
            return false;
        }
        thread.sig_frame = frame;
        sys::uc_set(uc, sys::UC_PC, action.handler);
        sys::uc_set(uc, sys::UC_SP, frame);
        sys::uc_set(uc, sys::UC_X0, sig);
        if action.flags & LINUX_SA_SIGINFO != 0 {
            sys::uc_set(uc, sys::UC_X0 + 8, frame + SIGFRAME_INFO);
            sys::uc_set(uc, sys::UC_X0 + 16, frame + SIGFRAME_UCONTEXT);
        }
        sys::uc_set(uc, sys::UC_LR, self.sig_restorer);
        // Linux blocks the signal for the handler's duration unless SA_NODEFER,
        // and always blocks the action's own mask.
        if action.flags & LINUX_SA_NODEFER == 0 {
            thread.sig_blocked |= 1 << sig;
        }
        thread.sig_blocked |= action.mask;
        thread.sig_blocked &= !(1 << LINUX_SIGTRAP);
        if action.flags & LINUX_SA_RESETHAND != 0 {
            self.sigactions[sig as usize] = None;
            // The host handler has to go with it, or the next one of these
            // reaches `guest_signal_handler` with no action to run. Nothing to
            // do if that fails: the shim then reports it the same way.
            if let Some(host) = sys::linux_to_darwin_signal(sig) {
                let _ = sys::reset_signal(host);
            }
        }
        true
    }

    /// `rt_sigreturn`: put the machine back the way `deliver` found it.
    ///
    /// `false` means the guest executed the restorer stub with no handler
    /// running, which is a guest bug rather than a loader one.
    fn sigreturn(&mut self, thread: &mut Thread, uc: *mut c_void, mem: &mut dyn Mem) -> bool {
        let frame = thread.sig_frame;
        if frame == 0 {
            return false;
        }
        let mut regs = [0u64; 31];
        for (i, slot) in regs.iter_mut().enumerate() {
            let Ok(v) = mem.read_u64(frame + SIGFRAME_REGS + i as u64 * 8) else {
                return false;
            };
            *slot = v;
        }
        let (Ok(sp), Ok(pc), Ok(pstate), Ok(mask)) = (
            mem.read_u64(frame + SIGFRAME_SP),
            mem.read_u64(frame + SIGFRAME_PC),
            mem.read_u64(frame + SIGFRAME_PSTATE),
            mem.read_u64(frame + SIGFRAME_MASK),
        ) else {
            return false;
        };
        for (i, v) in regs.into_iter().enumerate() {
            sys::uc_set(uc, sys::UC_X0 + 8 * i, v);
        }
        sys::uc_set(uc, sys::UC_SP, sp);
        sys::uc_set(uc, sys::UC_PC, pc);
        sys::uc_set(uc, sys::UC_CPSR, pstate);
        thread.sig_blocked = mask;
        thread.sig_frame = 0;
        true
    }

    /// Linux -> Darwin syscall translation, shared by both execution engines:
    /// the SIGTRAP handler calls it for a native guest, the interpreter's
    /// `SyscallHandler` calls it for an interpreted one.
    ///
    /// The native path runs inside a signal handler, so this must stay
    /// async-signal-safe: raw writes and `_exit`, no allocation. `mem` is what
    /// makes that possible — it is the guest's address space, not the host's.
    /// The two places that do allocate are the descriptor table's first use
    /// (three `dup`s) and the mapping registry's `Vec`; both are safe for the
    /// same reason the `dlfcn` path is, which `trap_handler` explains.
    fn translate(
        &mut self,
        thread: &mut Thread,
        nr: u64,
        a: [u64; 6],
        mem: &mut dyn Mem,
    ) -> SysResult {
        // `exit_group` ended the process; every other thread dies at its next
        // trap, which is what the kernel does. A worker spinning in guest code
        // still runs — cold cannot interrupt it without a signal.
        //
        // `Exit`, not `ExitProcess`: this thread ends, the process does not.
        // `ExitProcess` is `_exit`, which would kill the main thread while it is
        // still on its way back from `run_guest_body` to print the report — and
        // the race is easy to lose, because the worker's next trap is usually
        // sooner than the main thread's return. The process ends when the main
        // thread's own `exit_group` gets there.
        if self.exiting && !thread.is_main() {
            return SysResult::Exit(0);
        }
        match nr {
            LINUX_SYS_WRITE => {
                let (fd, buf, count) = (a[0], a[1], a[2]);
                let Some(host) = self.host_fd(fd) else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                // Copied out here, under the lock, so `perform` needs no guest
                // memory: holding the mapping registry across a write to a full
                // pipe would stall every other thread's next trap.
                let data = match mem.bytes(buf, count as usize) {
                    Ok(src) => src.to_vec(),
                    Err(_) => return SysResult::Value(errno(LINUX_EFAULT)),
                };
                SysResult::Blocking(BlockingOp::Write { host, data })
            }
            LINUX_SYS_WRITEV => {
                let (fd, iov, count) = (a[0], a[1], a[2]);
                let Some(host) = self.host_fd(fd) else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                if count > MAX_IOV_COUNT {
                    return SysResult::Value(errno(LINUX_EINVAL));
                }
                // Every iovec is copied out before the first write, so a bad
                // pointer is `EFAULT` with nothing written rather than a partial
                // write followed by an error.
                let mut chunks = Vec::with_capacity(count as usize);
                for i in 0..count {
                    let Ok(base) = mem.read_u64(iov + IOVEC_SIZE * i) else {
                        return SysResult::Value(errno(LINUX_EFAULT));
                    };
                    let Ok(len) = mem.read_u64(iov + IOVEC_SIZE * i + 8) else {
                        return SysResult::Value(errno(LINUX_EFAULT));
                    };
                    let Ok(src) = mem.bytes(base, len as usize) else {
                        return SysResult::Value(errno(LINUX_EFAULT));
                    };
                    chunks.push(src.to_vec());
                }
                SysResult::Blocking(BlockingOp::Writev { host, chunks })
            }
            LINUX_SYS_READ => {
                let (fd, buf, count) = (a[0], a[1], a[2]);
                let Some(host) = self.host_fd(fd) else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                // Validated now, so a bad pointer is `EFAULT` *before* the host
                // call: consuming bytes from the descriptor and then failing to
                // deliver them would lose them.
                if mem.bytes(buf, count as usize).is_err() {
                    return SysResult::Value(errno(LINUX_EFAULT));
                }
                SysResult::Blocking(BlockingOp::Read {
                    host,
                    buf,
                    len: count as usize,
                })
            }
            LINUX_SYS_OPENAT => {
                let (dirfd, path, flags, mode) = (a[0], a[1], a[2], a[3]);
                let Some(host_dir) = self.host_dirfd(dirfd) else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                let mut buf = [0u8; GUEST_PATH_MAX];
                let path = match guest_path(mem, path, &mut buf) {
                    Ok(p) => p.to_vec(),
                    Err(e) => return SysResult::Value(errno(e)),
                };
                SysResult::Blocking(BlockingOp::OpenAt {
                    dir: host_dir,
                    path,
                    flags: host_open_flags(flags),
                    mode: mode as i32,
                })
            }
            LINUX_SYS_CLOSE => {
                let Some(entry) = self.remove_fd(a[0]) else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                // A borrowed descriptor is the host's own: closing it would take
                // the loader's stdout with it.
                if !entry.owned {
                    return SysResult::Value(0);
                }
                // Taken out of the table already, so no other thread can reach
                // the descriptor while the host call is in flight.
                SysResult::Blocking(BlockingOp::Close { host: entry.fd })
            }
            LINUX_SYS_LSEEK => {
                let Some(host) = self.host_fd(a[0]) else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                match sys::lseek_fd(host, a[1] as i64, a[2] as i32) {
                    Ok(off) => SysResult::Value(off as u64),
                    Err(e) => SysResult::Value(guest_errno(e)),
                }
            }
            LINUX_SYS_DUP => {
                let Some(host) = self.host_fd(a[0]) else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                match sys::dup_fd(host) {
                    Ok(copy) => match self.insert_fd(copy, true) {
                        Some(guest) => SysResult::Value(guest),
                        None => {
                            let _ = sys::close_fd(copy);
                            SysResult::Value(errno(LINUX_EMFILE))
                        }
                    },
                    Err(e) => SysResult::Value(guest_errno(e)),
                }
            }
            LINUX_SYS_DUP3 => {
                let (old, new, flags) = (a[0], a[1], a[2]);
                // `dup3` is `dup2` with a flags word, and the only flag is
                // `O_CLOEXEC`. `old == new` is an error, unlike `dup2`.
                if old == new || flags & !LINUX_O_CLOEXEC != 0 {
                    return SysResult::Value(errno(LINUX_EINVAL));
                }
                let Some(host) = self.host_fd(old) else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                let copy = match sys::dup_fd(host) {
                    Ok(c) => c,
                    Err(e) => return SysResult::Value(guest_errno(e)),
                };
                if !self.insert_fd_at(new, copy, true) {
                    let _ = sys::close_fd(copy);
                    return SysResult::Value(errno(LINUX_EBADF));
                }
                SysResult::Value(new)
            }
            LINUX_SYS_FSTAT => {
                let Some(host) = self.host_fd(a[0]) else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                match sys::fstat_fd(host) {
                    Ok(st) => write_stat(mem, a[1], &st),
                    Err(e) => SysResult::Value(guest_errno(e)),
                }
            }
            LINUX_SYS_NEWFSTATAT => {
                let (dirfd, path, buf, flags) = (a[0], a[1], a[2], a[3]);
                let mut pbuf = [0u8; GUEST_PATH_MAX];
                let path = match guest_path(mem, path, &mut pbuf) {
                    Ok(p) => p,
                    Err(e) => return SysResult::Value(errno(e)),
                };
                // An empty path with `AT_EMPTY_PATH` means "the descriptor
                // itself", which is how glibc spells `fstatat(fd, "", ...)`.
                if path.len() == 1 && flags & LINUX_AT_EMPTY_PATH != 0 {
                    let Some(host) = self.host_fd(dirfd) else {
                        return SysResult::Value(errno(LINUX_EBADF));
                    };
                    return match sys::fstat_fd(host) {
                        Ok(st) => write_stat(mem, buf, &st),
                        Err(e) => SysResult::Value(guest_errno(e)),
                    };
                }
                let Some(host_dir) = self.host_dirfd(dirfd) else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                match sys::fstatat_path(host_dir, path) {
                    Ok(st) => write_stat(mem, buf, &st),
                    Err(e) => SysResult::Value(guest_errno(e)),
                }
            }
            // `exit` ends one thread; `exit_group` ends the process. Only the
            // main thread has a frame that leads back to the report, so
            // `exit_group` from a worker has to end the process outright.
            LINUX_SYS_EXIT => SysResult::Exit(a[0] as i32),
            LINUX_SYS_EXIT_GROUP => {
                self.exit_group = true;
                self.exiting = true;
                if thread.is_main() {
                    SysResult::Exit(a[0] as i32)
                } else {
                    SysResult::ExitProcess(a[0] as i32)
                }
            }
            // The word is cleared when this thread exits, which is what
            // `pthread_join` waits on. `clone`'s `CLONE_CHILD_CLEARTID` is the
            // same mechanism, so both write `clear_tid`.
            LINUX_SYS_SET_TID_ADDRESS => {
                thread.clear_tid = a[0];
                SysResult::Value(thread.tid())
            }
            LINUX_SYS_SET_ROBUST_LIST => SysResult::Value(0),
            // Restartable sequences. The kernel's half of this is writing
            // `cpu_id` on every context switch, which cold cannot do, so the
            // area stays as glibc initialised it: `cpu_id` is -1, which is what
            // makes glibc take its non-rseq paths. Accepting the registration is
            // required, not optional — glibc treats a failure here as fatal
            // ("rseq registration failed") rather than falling back.
            LINUX_SYS_RSEQ => SysResult::Value(0),
            LINUX_SYS_GETPID => SysResult::Value(sys::pid()),
            LINUX_SYS_GETUID => SysResult::Value(sys::uid()),
            LINUX_SYS_GETEUID => SysResult::Value(sys::euid()),
            LINUX_SYS_GETGID => SysResult::Value(sys::gid()),
            LINUX_SYS_GETEGID => SysResult::Value(sys::egid()),
            // The guest's own tid. For the main thread that is the host pid,
            // which is what Linux guarantees; `clone` numbers the rest.
            LINUX_SYS_GETTID => SysResult::Value(thread.tid()),
            LINUX_SYS_CLONE => {
                // aarch64's `clone` is `(flags, stack, parent_tidptr, tls,
                // child_tidptr)` — `tls` before `child_tidptr`, the opposite of
                // x86_64. glibc's wrapper is the ground truth: it loads
                // `parent_tid` into x2, `tls` into x3 and `child_tid` into x4,
                // and `create_thread` sets the two tid pointers to the same
                // address, which is what tells the two apart.
                let (flags, stack, parent_tid, tls, child_tid) = (a[0], a[1], a[2], a[3], a[4]);
                self.clone_thread(thread, flags, stack, parent_tid, child_tid, tls)
            }
            LINUX_SYS_CLONE3 => self.clone3_thread(thread, a[0], a[1], mem),
            // brk(): hand out a lazily-allocated heap region and bump it. The
            // bound is measured from the heap base, not from the current break,
            // or repeated calls (which is what malloc does) would walk past the
            // end.
            LINUX_SYS_BRK => {
                let want = a[0];
                if self.heap_base == 0 {
                    let Ok(base) = mem.alloc(GUEST_HEAP_SIZE) else {
                        return SysResult::Value(errno(LINUX_ENOMEM));
                    };
                    self.heap_base = base;
                    self.heap_brk = base;
                    return SysResult::Value(base);
                }
                if want == 0 {
                    return SysResult::Value(self.heap_brk);
                }
                if want >= self.heap_base && want <= self.heap_base + GUEST_HEAP_SIZE as u64 {
                    self.heap_brk = want;
                    SysResult::Value(want)
                } else {
                    SysResult::Value(self.heap_brk)
                }
            }
            LINUX_SYS_MMAP => {
                let (addr, len, prot, flags, fd, off) = (a[0], a[1], a[2], a[3], a[4], a[5]);
                if len == 0 {
                    return SysResult::Value(errno(LINUX_EINVAL));
                }
                if prot & PROT_EXEC != 0 {
                    return SysResult::Value(refuse_exec("mmap"));
                }
                let len = len as usize;
                // A file-backed mapping is mapped anonymous and then filled: a
                // flat address space has no way to map a file, and this keeps
                // one code path for both engines. Filling it means reading into
                // it, so it has to be writable while that happens even when the
                // guest asked for `PROT_READ`; the requested protection is
                // applied afterwards.
                //
                // HACK: `MAP_SHARED` is treated as `MAP_PRIVATE`. The guest
                // reads the file's contents, but a write to the mapping never
                // reaches the file.
                let file_backed = flags & MAP_ANONYMOUS == 0 && fd as i64 >= 0;
                let map_prot = if file_backed { prot | PROT_WRITE } else { prot };
                let base = match mem.map_guest(addr, len, map_prot, flags) {
                    Ok(b) => b,
                    Err(_) => return SysResult::Value(errno(LINUX_ENOMEM)),
                };
                if file_backed {
                    let filled = self.fill_from_file(mem, base, len, fd, off).and_then(|()| {
                        mem.protect_guest(base, len, prot)
                            .map_err(|_| errno(LINUX_ENOMEM))
                    });
                    if let Err(e) = filled {
                        let _ = mem.unmap_guest(base, len);
                        return SysResult::Value(e);
                    }
                }
                SysResult::Value(base)
            }
            LINUX_SYS_MUNMAP => {
                let (addr, len) = (a[0], a[1]);
                if len == 0 || addr % PAGE_SIZE != 0 {
                    return SysResult::Value(errno(LINUX_EINVAL));
                }
                match mem.unmap_guest(addr, len as usize) {
                    Ok(()) => SysResult::Value(0),
                    Err(_) => SysResult::Value(errno(LINUX_EINVAL)),
                }
            }
            // `madvise` is a hint, and the guest's pages *are* the host's, so
            // the honest implementation is to pass it through. Zeroing the range
            // instead would be wrong twice over: `MADV_DONTNEED` is lazy, and a
            // guest range may include a `PROT_NONE` guard page that must not be
            // touched.
            LINUX_SYS_MADVISE => {
                let (addr, len, advice) = (a[0], a[1], a[2]);
                if addr % PAGE_SIZE != 0 {
                    return SysResult::Value(errno(LINUX_EINVAL));
                }
                let host = match advice {
                    LINUX_MADV_NORMAL => sys::MADV_NORMAL,
                    LINUX_MADV_RANDOM => sys::MADV_RANDOM,
                    LINUX_MADV_SEQUENTIAL => sys::MADV_SEQUENTIAL,
                    LINUX_MADV_WILLNEED => sys::MADV_WILLNEED,
                    LINUX_MADV_DONTNEED => sys::MADV_DONTNEED,
                    LINUX_MADV_FREE => sys::MADV_FREE,
                    _ => return SysResult::Value(errno(LINUX_EINVAL)),
                };
                // The one syscall that reaches the host's VM system without
                // going through `Mem`, so it is the one that has to be told what
                // the guest owns: `MADV_FREE` on cold's own heap would let the
                // host reclaim pages the loader is still using. A range the
                // guest never mapped is `ENOMEM` on Linux too.
                if !mem.contains(addr, len) {
                    return SysResult::Value(errno(LINUX_ENOMEM));
                }
                // The host's answer is the guest's: swallowing it would make the
                // advice number untestable. Every errno `madvise` can return
                // (`EINVAL`, `ENOMEM`, `EFAULT`, `EAGAIN`) means the same thing
                // on both systems, and `guest_errno` translates the one that
                // does not share a number.
                match sys::madvise_range(addr, len as usize, host) {
                    Ok(()) => SysResult::Value(0),
                    Err(e) => SysResult::Value(errno(guest_errno(e))),
                }
            }
            LINUX_SYS_MPROTECT => {
                let (addr, len, prot) = (a[0], a[1], a[2]);
                if addr % PAGE_SIZE != 0 {
                    return SysResult::Value(errno(LINUX_EINVAL));
                }
                if prot & PROT_EXEC != 0 {
                    return SysResult::Value(refuse_exec("mprotect"));
                }
                match mem.protect_guest(addr, len as usize, prot) {
                    Ok(()) => SysResult::Value(0),
                    Err(_) => SysResult::Value(errno(LINUX_ENOMEM)),
                }
            }
            LINUX_SYS_FUTEX => self.futex(a, mem),
            LINUX_SYS_RT_SIGACTION => {
                let (sig, act, oldact, setsize) = (a[0], a[1], a[2], a[3]);
                self.sigaction(sig, act, oldact, setsize, mem)
            }
            LINUX_SYS_RT_SIGPROCMASK => {
                let (how, set, oldset, setsize) = (a[0], a[1], a[2], a[3]);
                self.sigprocmask(thread, how, set, oldset, setsize, mem)
            }
            LINUX_SYS_SIGALTSTACK => {
                let (ss, oldss) = (a[0], a[1]);
                self.sigaltstack(thread, ss, oldss, mem)
            }
            // The restorer stub trapped here; the engine restores the machine.
            LINUX_SYS_RT_SIGRETURN => SysResult::Sigreturn,
            LINUX_SYS_KILL | LINUX_SYS_TGKILL => {
                // `kill(pid, sig)` names a process and `tgkill(tgid, tid, sig)`
                // a thread. cold has one process, so `kill` always means this
                // one; `tgkill` with a tid that is not the caller's has to reach
                // that thread.
                let (tid, sig) = if nr == LINUX_SYS_KILL {
                    (0, a[1])
                } else {
                    (a[1], a[2])
                };
                if sig == 0 {
                    // Signal 0 is an existence check, not a delivery.
                    return SysResult::Value(0);
                }
                // Checked before the shift below, which would otherwise panic on
                // 64 and alias 65.. onto a different signal.
                if sig >= LINUX_NSIG {
                    return SysResult::Value(errno(LINUX_EINVAL));
                }
                if tid != 0 && tid != thread.tid() {
                    return self.signal_thread(tid, sig);
                }
                // A signal the guest has no handler for takes its default
                // action, and the host already knows how to perform that:
                // raising it here is what Linux does, and no handler runs, so
                // there is no context to rewrite. `SIG_IGN` is discarded and
                // `SIG_DFL` terminates, stops or is ignored, per signal.
                if !self.handles(sig) {
                    if let Some(host) = sys::linux_to_darwin_signal(sig) {
                        sys::raise_signal(host);
                    }
                    return SysResult::Value(0);
                }
                // Held rather than delivered here: entering a handler means
                // rewriting the interrupted context, and only the engine has it.
                thread.sig_pending |= 1 << sig;
                SysResult::Value(0)
            }
            LINUX_SYS_CLOCK_GETTIME => {
                // Fill a local `timespec` and copy it in: the guest's buffer is
                // not a host address on the interpreter path.
                let mut ts = sys::Timespec { tv_sec: 0, tv_nsec: 0 };
                // Raw clock_gettime: SystemTime::now() is not async-signal-safe.
                if unsafe { sys::clock_gettime(sys::CLOCK_REALTIME, &mut ts) } != 0 {
                    return SysResult::Value(errno(sys::last_errno() as u64));
                }
                let bytes = [ts.tv_sec.to_le_bytes(), ts.tv_nsec.to_le_bytes()].concat();
                if mem.copy_to(a[1], &bytes).is_err() {
                    return SysResult::Value(errno(LINUX_EFAULT));
                }
                SysResult::Value(0)
            }
            LINUX_SYS_GETRANDOM => {
                let (buf, len) = (a[0], a[1]);
                if !mem.contains(buf, len) {
                    return SysResult::Value(errno(LINUX_EFAULT));
                }
                // Deterministic on purpose: a guest must not think it got
                // entropy.
                for i in 0..len {
                    let b = ((i.wrapping_mul(GETRANDOM_HASH_MUL)) >> GETRANDOM_HASH_SHIFT) as u8;
                    if mem.copy_to(buf + i, &[b]).is_err() {
                        return SysResult::Value(errno(LINUX_EFAULT));
                    }
                }
                SysResult::Value(len)
            }
            LINUX_SYS_IOCTL => {
                let (fd, request, arg) = (a[0], a[1], a[2]);
                self.ioctl(fd, request, arg, mem)
            }
            // No filesystem: report "not found" for path lookups.
            LINUX_SYS_READLINKAT => SysResult::Value(errno(LINUX_ENOENT)),
            LINUX_SYS_GETCWD => {
                let (buf, len) = (a[0], a[1]);
                if len < 2 {
                    return SysResult::Value(errno(LINUX_EINVAL));
                }
                if mem.copy_to(buf, b"/\0").is_err() {
                    return SysResult::Value(errno(LINUX_EFAULT));
                }
                SysResult::Value(2) // Linux returns the length including the NUL
            }
            LINUX_SYS_UNAME => {
                let buf = a[0];
                let len = (UTSNAME_FIELDS * UTSNAME_FIELD_LEN) as u64;
                if !mem.contains(buf, len) {
                    return SysResult::Value(errno(LINUX_EFAULT));
                }
                for i in 0..len {
                    if mem.write_u8(buf + i, 0).is_err() {
                        return SysResult::Value(errno(LINUX_EFAULT));
                    }
                }
                let fields = [(0, "Linux"), (UTSNAME_FIELD_LEN as u64, "cold")];
                for (off, s) in fields {
                    if mem.copy_to(buf + off, s.as_bytes()).is_err() {
                        return SysResult::Value(errno(LINUX_EFAULT));
                    }
                }
                SysResult::Value(0)
            }
            // No resource limits here, so report "unlimited" rather than leaving
            // the guest's `struct rlimit` untouched: glibc's `getrlimit` is
            // `prlimit64(0, resource, NULL, rlim)`, and a guest that sizes a
            // buffer from `rlim_cur` would read uninitialised stack.
            LINUX_SYS_PRLIMIT64 => {
                let unlimited = [u64::MAX.to_le_bytes(), u64::MAX.to_le_bytes()].concat();
                if a[3] != 0 && mem.copy_to(a[3], &unlimited).is_err() {
                    return SysResult::Value(errno(LINUX_EFAULT));
                }
                SysResult::Value(0)
            }
            _ => {
                sys::write_str(2, "error: unsupported linux syscall ");
                sys::write_dec(2, nr);
                sys::write_str(2, "\n");
                SysResult::Exit(EXIT_UNSUPPORTED_SYSCALL)
            }
        }
    }

    /// `clone`: a new guest thread.
    ///
    /// Only the thread case is supported. A `fork` would need a second address
    /// space, which cold does not have, so anything without `CLONE_VM` and
    /// `CLONE_THREAD` is refused rather than half-implemented.
    fn clone_thread(
        &self,
        thread: &Thread,
        flags: u64,
        sp: u64,
        parent_tid: u64,
        child_tid: u64,
        tls: u64,
    ) -> SysResult {
        if !clone_flags_ok(flags) {
            return SysResult::Value(errno(LINUX_ENOSYS));
        }
        if sp == 0 {
            // A thread with no stack of its own would run on the parent's.
            return SysResult::Value(errno(LINUX_EINVAL));
        }
        if !self.native() {
            // The interpreter has no signal handler to leave and no way to run
            // two harts, so threads are the native engine's alone for now.
            return SysResult::Value(errno(LINUX_ENOSYS));
        }
        SysResult::Clone(CloneOp {
            sp,
            parent_tid: if flags & LINUX_CLONE_PARENT_SETTID != 0 { parent_tid } else { 0 },
            child_tid: if flags & LINUX_CLONE_CHILD_SETTID != 0 { child_tid } else { 0 },
            clear_tid: if flags & LINUX_CLONE_CHILD_CLEARTID != 0 { child_tid } else { 0 },
            sig_blocked: thread.sig_blocked,
            tls: child_tls(flags, tls),
        })
    }

    /// `clone3`: the same thread, described by a `struct clone_args`.
    ///
    /// glibc prefers this over `clone` when the kernel has it, so refusing it
    /// would mean relying on the guest's `ENOSYS` fallback.
    fn clone3_thread(&self, thread: &Thread, args: u64, size: u64, mem: &mut dyn Mem) -> SysResult {
        // Linux accepts 64..=PAGE_SIZE and returns `E2BIG` above that; cold
        // refuses anything past the struct it knows, because a larger one may
        // carry a field it would silently ignore.
        if !(CLONE_ARGS_MIN..=CLONE_ARGS_SIZE).contains(&size) {
            return SysResult::Value(errno(LINUX_EINVAL));
        }
        // Checked: `args` comes from the guest, and a value near `u64::MAX`
        // would otherwise panic inside the trap handler.
        let field = |off: u64| match args.checked_add(off) {
            Some(at) => mem.read_u64(at),
            None => Err(String::new()),
        };
        let (flags, child_tid, parent_tid, exit_signal, stack, stack_size, tls) = match (
            field(CLONE_ARGS_FLAGS),
            field(CLONE_ARGS_CHILD_TID),
            field(CLONE_ARGS_PARENT_TID),
            field(CLONE_ARGS_EXIT_SIGNAL),
            field(CLONE_ARGS_STACK),
            field(CLONE_ARGS_STACK_SIZE),
            field(CLONE_ARGS_TLS),
        ) {
            (Ok(f), Ok(c), Ok(p), Ok(e), Ok(s), Ok(ss), Ok(t)) => (f, c, p, e, s, ss, t),
            _ => return SysResult::Value(errno(LINUX_EFAULT)),
        };
        if exit_signal != 0 {
            // A non-zero exit signal means a process, not a thread.
            return SysResult::Value(errno(LINUX_ENOSYS));
        }
        // `clone3` names the base of the stack and its size; `clone` names the
        // top, so the child's sp is base + size.
        let sp = match stack.checked_add(stack_size) {
            Some(sp) => sp,
            None => return SysResult::Value(errno(LINUX_EINVAL)),
        };
        self.clone_thread(thread, flags, sp, parent_tid, child_tid, tls)
    }

    /// `tgkill` for a thread that is not the caller: the host delivers the
    /// signal to that thread, whose `guest_signal_handler` builds the frame or
    /// parks it, exactly as it does for one from outside the process.
    ///
    /// Returned as a [`BlockingOp`] rather than performed here, because the
    /// target needs the runtime lock to build the frame and `translate` holds it.
    fn signal_thread(&self, tid: u64, sig: u64) -> SysResult {
        // The main thread is not in `threads` — `join_guest_threads` drains that
        // map and a thread cannot join itself — so its handle is separate.
        let handle = if tid == sys::pid() {
            self.main_handle
        } else {
            let Some(handle) = self.threads.get(&tid).copied() else {
                return SysResult::Value(errno(LINUX_ESRCH));
            };
            handle
        };
        let Some(host) = sys::linux_to_darwin_signal(sig) else {
            return SysResult::Value(errno(LINUX_EINVAL));
        };
        SysResult::Blocking(BlockingOp::Signal { handle, sig: host })
    }

    /// The next guest tid, skipping the process id so the main thread's tid
    /// stays unique.
    ///
    /// Called before the host thread exists, so a failed `pthread_create` burns
    /// a tid. Linux does not reuse tids either.
    fn take_tid(&mut self) -> u64 {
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
    fn thread_stub(&mut self) -> Result<u64, String> {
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

// ---------------------------------------------------------------------------
// Native symbols: guest-callable functions cold implements itself.
// ---------------------------------------------------------------------------

/// A guest-callable function cold implements in Rust.
///
/// The guest reaches it through a two-instruction stub (`brk #BRK_NATIVE + i;
/// ret`), so a call costs one trap — the same as a syscall — but needs no
/// syscall number and no guest-visible ABI beyond "the result is in x0".
type NativeFn = fn(&mut Process, &mut Thread, &mut dyn Mem) -> u64;

/// The symbols cold answers for, in stub order.
///
/// `relocate` prefers these over another image's definition, so a guest that
/// calls `pthread_self` reaches cold's implementation instead of libc's. That is
/// the seam the hot `pthread_*` functions move into once every `mrs` costs a
/// trap; today it is a demonstration plus two syscalls that no longer need a
/// number.
///
/// Only across images: a definition in the referring image is the guest's own
/// and is left alone. glibc's *internal* calls are not reachable this way at
/// all — inside libc, `pthread_self()` compiles to the `THREAD_SELF` macro, a
/// bare `mrs`, with no symbol and no relocation.
pub(crate) const NATIVE_SYMBOLS: &[(&str, NativeFn)] = &[
    ("pthread_self", native_pthread_self),
    ("getpid", native_getpid),
    ("gettid", native_gettid),
];

/// glibc's `RSEQ_SIG` on aarch64, as the `brk` immediate it encodes:
/// `0xd428bc00` is `brk #0x45E0`. A guest's rseq abort handler is that
/// instruction, so it must stay outside every range cold claims — otherwise a
/// sequence abort would be read as a TLS load instead of reported as a trap.
const RSEQ_SIG_BRK_IMM: u16 = 0x45E0;

// The `brk` immediates cold claims have to be disjoint: the trap handler decodes
// one immediate into exactly one meaning, so an overlap would silently turn one
// trap into another. Each range must end below the next one's base.
const _: () = assert!(aarch64::BRK_SYSCALL < aarch64::BRK_LOADER);
const _: () = assert!(dlfcn::ENTRIES <= (aarch64::BRK_NATIVE - aarch64::BRK_LOADER) as usize);
const _: () = assert!(
    NATIVE_SYMBOLS.len() <= (aarch64::BRK_THREAD_START - aarch64::BRK_NATIVE) as usize
);
const _: () = assert!(aarch64::BRK_THREAD_START < aarch64::BRK_TPIDR);
const _: () = assert!(aarch64::BRK_TPIDR < aarch64::BRK_TPIDR_SET);
// `BRK_TPIDR_SET + rt` for `rt` in 0..31, and a `brk` immediate is 16 bits.
const _: () = assert!(aarch64::BRK_TPIDR_SET as u32 + 31 <= u16::MAX as u32);
const _: () = assert!(aarch64::BRK_TPIDR_SET as u32 + 31 < RSEQ_SIG_BRK_IMM as u32);

/// This thread's thread pointer. The main thread stores `None` and means "the
/// process's", because its `Thread` is a `const` thread-local that cannot read
/// the runtime.
///
/// TODO(perf): this takes the runtime lock on every rewritten `mrs tpidr_el0`,
/// which is the hottest trap in the guest — glibc reaches `errno` through it.
/// Seeding the main thread's `Thread::tp` from `set_tp` would make the whole
/// lookup lock-free and leave `Process::tp` as the loader's record only.
fn thread_tp(rt: &Process, thread: &Thread) -> u64 {
    thread.tp.unwrap_or(rt.tp)
}

/// `pthread_self()`: the thread descriptor, which in glibc is the thread
/// pointer. Identical to what libc's own `mrs x0, tpidr_el0` returns once
/// `patch_thread_pointer` has rewritten it, so this is a pure speedup.
fn native_pthread_self(rt: &mut Process, thread: &mut Thread, _mem: &mut dyn Mem) -> u64 {
    thread_tp(rt, thread)
}

fn native_getpid(_rt: &mut Process, _thread: &mut Thread, _mem: &mut dyn Mem) -> u64 {
    sys::pid()
}

fn native_gettid(_rt: &mut Process, thread: &mut Thread, _mem: &mut dyn Mem) -> u64 {
    thread.tid()
}

/// The destination register a `brk #(BRK_TPIDR + rt)` names, if it names one.
/// `rt == 31` is `xzr` and never traps, so it is not a register here.
fn tpidr_reg(imm: u16) -> Option<u32> {
    let rt = imm.checked_sub(aarch64::BRK_TPIDR)? as u32;
    (rt < 31).then_some(rt)
}

/// The source register a `brk #(BRK_TPIDR_SET + rt)` names, if it names one.
/// As [`tpidr_reg`], `rt == 31` is `xzr` and never traps.
fn tpidr_set_reg(imm: u16) -> Option<u32> {
    let rt = imm.checked_sub(aarch64::BRK_TPIDR_SET)? as u32;
    (rt < 31).then_some(rt)
}

/// The index of the native symbol a `brk` immediate names, if it names one.
fn native_call_index(imm: u16) -> Option<usize> {
    let i = imm.checked_sub(aarch64::BRK_NATIVE)? as usize;
    (i < NATIVE_SYMBOLS.len()).then_some(i)
}

/// The address of cold's stub for `name`, or `None` if cold does not implement
/// it. `base` is the stub page, or 0 when none was allocated.
pub(crate) fn native_stub_addr(base: u64, name: &str) -> Option<u64> {
    if base == 0 {
        return None;
    }
    let i = NATIVE_SYMBOLS.iter().position(|(n, _)| *n == name)?;
    Some(base + (i * aarch64::LOADER_STUB_WORDS * aarch64::INSN_SIZE) as u64)
}

/// Allocate the page of native-symbol stubs and return its base.
///
/// One page holds every stub, sealed RX: they are code, and nothing about them
/// changes once the guest starts.
pub(crate) fn install_native_stubs(mem: &mut dyn Mem) -> Result<u64, String> {
    let mut code = Vec::with_capacity(
        NATIVE_SYMBOLS.len() * aarch64::LOADER_STUB_WORDS * aarch64::INSN_SIZE,
    );
    for i in 0..NATIVE_SYMBOLS.len() {
        let imm = aarch64::BRK_NATIVE + i as u16;
        code.extend_from_slice(&insn_bytes(&aarch64::loader_stub(imm)));
    }
    emit_code(mem, &code)
}

// ---------------------------------------------------------------------------
// The `dlfcn` hook: the guest's `dlopen` and friends, and the lock boundary.
// ---------------------------------------------------------------------------

/// Install cold's `struct dlfcn_hook` in ld.so's `_rtld_global_ro`.
///
/// The entries are stubs, not functions: the work a `dlopen` does — finding a
/// file, mapping it, relocating it — is the loader's, not the guest's, so each
/// stub traps back into the loader and the handler does the work. One page holds
/// both the stubs and the table that points at them, sealed RX: the table is a
/// constant once the guest starts.
///
/// Returns how many entries were installed, or 0 for a guest with no ld.so.
fn install_dlfcn_hook(images: &[Image], scope: &Scope, mem: &mut dyn Mem) -> Result<usize, String> {
    let Some(rtld_global_ro) = sym_addr(images, scope, "_rtld_global_ro") else {
        return Ok(0);
    };
    let stub_size = (aarch64::LOADER_STUB_WORDS * 4) as u64;
    let table_at = DlCall::ALL.len() as u64 * stub_size;
    let page = sys::host_page_size() as u64;
    if table_at + DlCall::ALL.len() as u64 * 8 > page {
        return Err(format!("the dlfcn hook does not fit in one host page ({page:#x})"));
    }
    let base = mem.alloc_code(page as usize)?;
    for (i, call) in DlCall::ALL.iter().enumerate() {
        let at = base + i as u64 * stub_size;
        let mut bytes = Vec::with_capacity(stub_size as usize);
        for w in aarch64::loader_stub(call.imm()) {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
        mem.copy_to(at, &bytes)?;
        mem.write_u64(base + table_at + i as u64 * 8, at)?;
    }
    mem.seal_exec(base, page)?;
    mem.write_u64(rtld_global_ro + dlfcn::HOOK_IN_RTLD_GLOBAL_RO, base + table_at)?;
    Ok(DlCall::ALL.len())
}

/// A NUL-terminated string in guest memory.
fn guest_str(mem: &dyn Mem, addr: u64) -> Result<String, String> {
    let mut out = Vec::new();
    for i in 0..MAX_GUEST_STRING {
        let b = mem.bytes(addr + i, 1)?[0];
        if b == 0 {
            return Ok(String::from_utf8_lossy(&out).into_owned());
        }
        out.push(b);
    }
    Err(format!("the string at {addr:#x} is longer than {MAX_GUEST_STRING} bytes"))
}

/// Record a `dlerror` message and return the value the call fails with.
fn fail(msg: String, value: u64) -> u64 {
    runtime().error = Some(msg);
    value
}

/// Run one `dlfcn` hook call and return what the guest sees in x0.
///
/// This is the lock boundary: each arm takes the runtime itself, because
/// `dl_open` has to release it before the new images' initialisers run.
fn dispatch(call: DlCall, args: &[u64; 6], mem: &mut dyn Mem) -> u64 {
    match call {
        DlCall::Open => dl_open(args[0], args[1] as i32, mem),
        DlCall::Sym => dl_sym(args[0], args[1], args[2], mem),
        DlCall::Close => dl_close(args[0]),
        DlCall::Error => dl_error(mem),
        // The rest are honest refusals rather than a NULL hook entry: a NULL
        // entry sends libc down its "dynamic loading not supported" path, which
        // reads ld.so state cold never built.
        DlCall::VSym => fail("dlvsym is not implemented".into(), 0),
        // "No object contains this address" is a real answer, not a failure.
        DlCall::Addr | DlCall::Addr1 => 0,
        DlCall::Info => fail("dlinfo is not implemented".into(), (-1i64) as u64),
        DlCall::MOpen => fail("dlmopen is not implemented".into(), 0),
    }
}

/// `dlopen(file, mode, caller)`: load `file` and return its handle.
fn dl_open(file: u64, mode: i32, mem: &mut dyn Mem) -> u64 {
    // `dlopen(NULL, ...)` names no library: it asks for a handle on everything
    // already loaded, which is the main image's — its scope is the global one.
    if file == 0 {
        let handle = runtime().images.first().map(|i| i.map);
        return match handle {
            Some(handle) => handle,
            None => fail("dlopen: no guest is running".into(), 0),
        };
    }
    let name = match guest_str(mem, file) {
        Ok(n) => n,
        Err(e) => return fail(e, 0),
    };
    // The guard is a temporary, so the lock is released before the guest code
    // below: a resolver or an initialiser may itself call `dlopen`.
    let loaded = runtime().open(&name, mode, mem);
    let (handle, pending) = match loaded {
        Ok(v) => v,
        Err(e) => return fail(e, 0),
    };
    if let Err(e) = run_pending(&pending, mem) {
        return fail(e, 0);
    }
    handle
}

/// `dlsym(handle, name, caller)`: the address of `name` in `handle`'s scope.
fn dl_sym(handle: u64, name: u64, caller: u64, mem: &mut dyn Mem) -> u64 {
    let name = match guest_str(mem, name) {
        Ok(n) => n,
        Err(e) => return fail(e, 0),
    };
    let found = runtime().sym(handle, &name, caller);
    match found {
        Ok(addr) => addr,
        Err(e) => fail(e, 0),
    }
}

/// `dlclose(handle)`: cold never unloads, so this only checks the handle.
fn dl_close(handle: u64) -> u64 {
    let closed = runtime().close(handle);
    match closed {
        Ok(()) => 0,
        Err(e) => fail(e, (-1i64) as u64),
    }
}

/// `dlerror()`: the last message, once.
fn dl_error(mem: &mut dyn Mem) -> u64 {
    runtime().take_error(mem)
}

/// Run the guest code a `dlopen` deferred: ifunc resolvers first (an initialiser
/// may call the resolved function), then the new images' initialisers.
fn run_pending(pending: &Pending, mem: &mut dyn Mem) -> Result<(), String> {
    apply_irelative(&pending.ifuncs, mem)?;
    if pending.inits.is_empty() {
        return Ok(());
    }
    let stack_top = runtime().stack_top;
    let (argc, argv, envp) = initial_stack_args(stack_top, mem)?;
    for f in &pending.inits {
        let init: extern "C" fn(i32, *const *const u8, *const *const u8) =
            unsafe { std::mem::transmute(*f as usize) };
        init(argc, argv, envp);
    }
    Ok(())
}

/// `(argc, argv, envp)` as the initial stack holds them, which is what an
/// initialiser is called with.
fn initial_stack_args(
    stack_top: u64,
    mem: &dyn Mem,
) -> Result<(i32, *const *const u8, *const *const u8), String> {
    let argc = mem.read_u64(stack_top)? as i32;
    let argv = stack_top + 8;
    let envp = argv + 8 * (argc as u64 + 1);
    Ok((argc, argv as *const *const u8, envp as *const *const u8))
}

/// The images `idx` depends on, breadth-first and including itself: the order
/// ld.so searches a `dlopen`ed object's own scope in.
fn dependency_closure(images: &[Image], idx: usize) -> Vec<usize> {
    let mut out = vec![idx];
    let mut i = 0;
    while i < out.len() {
        if let Some(d) = &images[out[i]].dyninfo {
            for name in &d.needed {
                if let Some(dep) = find_image(images, name) {
                    if !out.contains(&dep) {
                        out.push(dep);
                    }
                }
            }
        }
        i += 1;
    }
    out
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
    rt.images[0].map = rtld.main_map;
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
    let code = sys::run_guest_body(f, create_thread)?;
    clear_tid_on_exit();
    // The main thread is done. If it left through `exit_group` the process is
    // over; otherwise the guest's other threads are still running, and the
    // process lives until the last one exits, which is what Linux does.
    if !runtime().exit_group {
        join_guest_threads();
    }
    Ok((code, rtld.slots))
}

/// Create the guest thread a `clone` jumped out of the trap handler for, and
/// record the value the guest should see in x0.
///
/// Runs in `run_guest_body`'s frame, which is ordinary context: that is the
/// whole point, because `pthread_create` is not async-signal-safe.
fn create_thread() {
    let Some(mut start) = PENDING_CLONE.with(|p| p.borrow_mut().take()) else {
        // `run_guest_body` only calls this for `JumpReason::Clone`, which is
        // only set by `jump_out_for_clone`, which always stores the box first.
        // Leaving `CLONE_RESULT` alone would hand the guest a stale tid — or 0,
        // which is what tells it it is the child.
        debug_assert!(false, "clone jumped out without a pending thread");
        CLONE_RESULT.with(|r| r.set(errno(LINUX_EINVAL)));
        return;
    };
    let stub = match runtime().thread_stub() {
        Ok(stub) => stub,
        Err(e) => {
            eprintln!("error: guest thread: {e}");
            drop(unsafe { Box::from_raw(start.regs as *mut [u64; THREAD_REGS]) });
            CLONE_RESULT.with(|r| r.set(errno(LINUX_ENOMEM)));
            return;
        }
    };
    start.stub = stub;
    let (tid, parent_tid, regs) = (start.tid, start.op.parent_tid, start.regs);
    // `CLONE_PARENT_SETTID`: the parent writes the child's tid, and this is the
    // parent's thread. Written *before* the thread starts, or the child can run,
    // exit and clear the word before this write resurrects it.
    if parent_tid != 0 {
        let _ = HostMem.write_u32(parent_tid, tid as u32);
    }
    let arg = Box::into_raw(start);
    // SAFETY: the box is leaked for the child, which takes ownership of it in
    // `child_entry` and drops it there.
    match unsafe { sys::spawn_host_thread(child_entry, arg as *mut c_void) } {
        Ok(handle) => {
            runtime().threads.insert(tid, handle);
            CLONE_RESULT.with(|r| r.set(tid));
        }
        Err(e) => {
            // The box never reached the child, so reclaim it, and undo the tid
            // the parent already saw.
            drop(unsafe { Box::from_raw(arg) });
            drop(unsafe { Box::from_raw(regs as *mut [u64; THREAD_REGS]) });
            if parent_tid != 0 {
                let _ = HostMem.write_u32(parent_tid, 0);
            }
            CLONE_RESULT.with(|r| r.set(guest_errno(e)));
        }
    }
}

/// A new guest thread's first frame.
///
/// It runs on the host thread `pthread_create` made, so it is ordinary context.
/// Its own `run_guest_body` is what `_exit` jumps back to, which is what keeps
/// one thread's exit from taking the process down.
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
    if start.op.child_tid != 0 {
        let _ = HostMem.write_u32(start.op.child_tid, start.tid as u32);
    }
    CHILD_ENTRY.with(|c| {
        c.set(ChildEntry {
            stub: start.stub,
            regs: start.regs,
        })
    });
    let code = match sys::run_guest_body(enter_child, create_thread) {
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

/// Clear this thread's `clear_child_tid` word and wake whoever is waiting on it,
/// which is what `pthread_join` does.
///
/// The write and the wake are one step, not two: a joiner that saw the zero and
/// then slept would never be woken, so the wake has to happen after the store
/// and before anything else can observe it. Both are under the runtime lock,
/// which is the same lock `FUTEX_WAIT` checks the word under.
fn clear_tid_on_exit() {
    let addr = with_thread(|t| t.clear_tid);
    if addr != 0 {
        let _ = HostMem.write_u32(addr, 0);
        runtime().futex.wake(addr, 1, FUTEX_BITSET_MATCH_ANY);
    }
}

/// Wait for every guest thread the main thread left behind.
///
/// A guest whose main thread calls `exit` rather than `exit_group` keeps running
/// until its last thread exits, so the loader cannot print the report yet. A
/// thread blocked in a host call keeps the loader waiting, which is what Linux
/// does too.
fn join_guest_threads() {
    loop {
        let next = {
            let mut rt = runtime();
            let tid = rt.threads.keys().next().copied();
            tid.map(|tid| rt.threads.remove(&tid).expect("tid from the same map"))
        };
        let Some(handle) = next else {
            return;
        };
        sys::join_host_thread(handle);
    }
}

/// The interpreted guest's syscall handler: the same `translate` table the
/// SIGTRAP handler uses, reached through the interpreter's `ecall` hook instead
/// of a signal.
#[cfg(feature = "rv64")]
struct InterpHost;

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
            // `clone_thread` refuses on the interpreter, so this is unreachable.
            SysResult::Clone(_) => EcallOutcome::Return(errno(LINUX_ENOSYS)),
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
// Syscall interception.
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
pub(crate) extern "C" fn trap_handler(_sig: i32, _info: *mut c_void, uc: *mut c_void) {
    let pc = sys::uc_get(uc, sys::UC_PC);
    let imm = HostMem.read_u32(pc).ok().and_then(aarch64::brk_imm);
    if let Some(call) = imm.and_then(DlCall::from_imm) {
        let ret = dispatch(call, &guest_args(uc), &mut HostMem);
        sys::uc_set(uc, sys::UC_X0, ret);
        sys::uc_set(uc, sys::UC_PC, pc + 4);
    } else if let Some(i) = imm.and_then(native_call_index) {
        // A guest called one of cold's own implementations. The stub's `ret`
        // follows the `brk`, so resuming at pc + 4 returns to the caller.
        let ret = with_thread(|thread| {
            let mut rt = runtime();
            (NATIVE_SYMBOLS[i].1)(&mut rt, thread, &mut HostMem)
        });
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
        let nr = sys::uc_get(uc, sys::UC_X8);
        let a = guest_args(uc);
        if TRACE_SYSCALLS.load(Ordering::Relaxed) {
            trace_syscall(pc, nr, &a, sys::uc_get(uc, sys::UC_SP));
        }
        // Bound first, not matched directly: a temporary in a `match` scrutinee
        // lives for the whole match, which would hold the runtime lock across
        // the `Sigreturn` arm's own `runtime()` call.
        let result = with_thread(|thread| runtime().translate(thread, nr, a, &mut HostMem));
        match result {
            SysResult::Value(v) => {
                sys::uc_set(uc, sys::UC_X0, v);
                sys::uc_set(uc, sys::UC_PC, pc + 4);
            }
            SysResult::Exit(code) => sys::jump_out(code),
            // `exit_group` from a worker: no frame here leads back to the
            // report, so the process ends the way the kernel would end it.
            SysResult::ExitProcess(code) => sys::exit_now(code),
            // The restorer stub trapped here. Resume at the restored pc, not
            // after the `brk`, because the pc came out of the frame.
            SysResult::Sigreturn => {
                if !with_thread(|thread| runtime().sigreturn(thread, uc, &mut HostMem)) {
                    sys::uc_set(uc, sys::UC_X0, errno(LINUX_ENOSYS));
                    sys::uc_set(uc, sys::UC_PC, pc + 4);
                }
            }
            // The guard from `translate` is gone: `result` owns `op`, and `op`
            // owns copies of everything it needs. Nothing is locked here, which
            // is the whole point — a blocking `read` must not hold the runtime
            // lock, or every other thread stalls on its next syscall.
            SysResult::Blocking(op) => {
                let value = commit(op.perform(), &mut HostMem);
                sys::uc_set(uc, sys::UC_X0, value);
                sys::uc_set(uc, sys::UC_PC, pc + 4);
            }
            // `clone` returns twice: the parent resumes after the `brk` with the
            // child's tid, the child starts at the same pc with 0.
            //
            // `pthread_create` is not async-signal-safe, so the thread is made
            // outside this handler: `sigsetjmp` here, `siglongjmp` back to
            // `run_guest_body`, which creates it and jumps forward into this
            // frame again. `sigsetjmp` has to run in *this* frame — `siglongjmp`
            // restores the stack pointer it saved — so it cannot be factored
            // into a helper.
            SysResult::Clone(op) => {
                let buf = sys::jump_back_buffer();
                // SAFETY: the buffer is thread-local, so it outlives the jump,
                // and `savemask` is 1 so the mask is restored on the way back.
                if unsafe { sys::sigsetjmp(buf, 1) } == 0 {
                    // The child's register file is the parent's, taken here
                    // because this is the last point where the parent's
                    // `ucontext` is in hand. Leaked: the child owns it and frees
                    // it in `install_start_regs`.
                    let regs = Box::into_raw(Box::new(snapshot_regs(uc, op.sp, pc + 4)));
                    let start = Box::new(ChildStart {
                        tid: runtime().take_tid(),
                        op,
                        stub: 0,
                        regs: regs as u64,
                    });
                    PENDING_CLONE.with(|p| *p.borrow_mut() = Some(start));
                    sys::jump_out_for_clone();
                }
                sys::uc_set(uc, sys::UC_X0, CLONE_RESULT.with(|r| r.get()));
                sys::uc_set(uc, sys::UC_PC, pc + 4);
            }
        }
    }
    // Last, because `deliver` rewrites the context the guest is about to resume
    // from. A signal the guest raised itself, or one that arrived from outside
    // while this trap was being emulated, is waiting here.
    deliver_pending(uc);
}

/// Enter the guest's handler for the first signal that is waiting.
///
/// `deliver` cannot build a handler frame from a context that describes cold's
/// own code: the interrupted sp is then on the alternate stack, not the guest's.
/// So a signal that arrives mid-syscall waits in `sig_pending` until the trap
/// that was running has finished and the guest is about to resume.
fn deliver_pending(uc: *mut c_void) {
    with_thread(|thread| {
        let mut rt = runtime();
        thread.sig_pending |= take_held_signals();
        let Some(sig) = rt.take_pending(thread) else {
            return;
        };
        if !rt.deliver(thread, sig, uc, &mut HostMem) {
            // No handler, so the default action for a signal the guest asked to
            // catch is to die from it. The guard is dropped first, or the jump
            // would leave the lock held.
            drop(rt);
            let darwin = sys::linux_to_darwin_signal(sig).unwrap_or(sig as i32);
            sys::jump_out(sys::SIGNAL_BASE + darwin);
        }
    });
}

/// The host handler for a signal the guest asked to catch.
///
/// It does not call the guest's handler: it rewrites the interrupted context so
/// the guest resumes *at* its handler, then returns. That keeps the handler on
/// the guest's own stack running as ordinary guest code, which is what lets
/// `rt_sigreturn` be a plain syscall instead of a second signal-handler trick.
///
/// Only signals that arrive from outside reach here. A signal the guest sends
/// itself goes through `tgkill`, which `trap_handler` delivers directly — the
/// context it has is the guest's, whereas one delivered here would describe the
/// inside of `raise_signal`.
extern "C" fn guest_signal_handler(sig: i32, _info: *mut c_void, uc: *mut c_void) {
    let Some(linux) = sys::darwin_to_linux_signal(sig) else {
        return;
    };
    // Guest code is in the mapping registry; cold's own text is not. A context
    // that is not the guest's means cold is mid-trap, and then there is no guest
    // stack to build a handler frame on.
    let guest_code = HostMem.read_u32(sys::uc_get(uc, sys::UC_PC)).is_ok();
    if let Some(mut rt) = try_runtime().filter(|_| guest_code) {
        match try_with_thread(|thread| rt.deliver(thread, linux, uc, &mut HostMem)) {
            Some(true) => return,
            Some(false) => {
                // Nothing to run: leave the way a crash does rather than
                // returning into whatever was interrupted. The guard is dropped
                // first, or the jump would leave the lock held.
                drop(rt);
                sys::jump_out(sys::SIGNAL_BASE + sig);
            }
            // The thread state is borrowed, so cold is mid-trap and there is no
            // guest stack to build a frame on. Park it for `deliver_pending`.
            None => {}
        }
    }
    hold_signal(linux);
}

/// The host handler for a guest `SIG_IGN`: the signal is discarded.
extern "C" fn ignore_signal(_sig: i32, _info: *mut c_void, _uc: *mut c_void) {}

/// The guest's x0-x5, which is where both a syscall's arguments and a `dlfcn`
/// hook call's arguments live.
fn guest_args(uc: *mut c_void) -> [u64; 6] {
    let mut a = [0u64; 6];
    for (i, slot) in a.iter_mut().enumerate() {
        *slot = sys::uc_get(uc, sys::UC_X0 + 8 * i);
    }
    a
}

/// `COLD_DEBUG=1` tracing. Async-signal-safe: raw writes, no allocation.
fn trace_syscall(pc: u64, nr: u64, a: &[u64; 6], sp: u64) {
    sys::write_str(2, "[svc] pc=");
    sys::write_dec(2, pc);
    sys::write_str(2, " nr=");
    sys::write_dec(2, nr);
    sys::write_str(2, " sp=");
    sys::write_dec(2, sp);
    for (i, v) in a.iter().enumerate().take(3) {
        sys::write_str(2, " a");
        sys::write_dec(2, i as u64);
        sys::write_str(2, "=");
        sys::write_dec(2, *v);
    }
    sys::write_str(2, "\n");
}

// ---------------------------------------------------------------------------
// Number and layout translation: the parts of a syscall that need no state.
// ---------------------------------------------------------------------------

/// `FUTEX_OP_OPARG_SHIFT`: the op's argument is shifted left by 12 rather than
/// used as-is, so a 12-bit field can express a page-sized value.
const FUTEX_OP_OPARG_SHIFT: u32 = 8;

/// The arithmetic half of `FUTEX_WAKE_OP`: apply `op` to `current` with `arg`.
///
/// The whole point is that the read-modify-write is atomic with the wake.
/// `None` is an op number Linux does not define, which is `EINVAL`.
fn futex_op_apply(current: u32, op: u32, arg: u32) -> Option<u32> {
    Some(match op {
        0 => arg,
        1 => current.wrapping_add(arg),
        2 => current | arg,
        3 => current & !arg,
        4 => current ^ arg,
        _ => return None,
    })
}

/// The comparison half of `FUTEX_WAKE_OP`. An unknown comparison is false, which
/// skips the write and still wakes the waiters.
fn futex_op_compare(current: u32, cmp: u32, arg: u32) -> bool {
    match cmp {
        0 => current == arg,
        1 => current != arg,
        2 => current < arg,
        3 => current <= arg,
        4 => current > arg,
        5 => current >= arg,
        _ => false,
    }
}

/// Negative errno as the u64 the kernel would return in x0.
fn errno(e: u64) -> u64 {
    (-(e as i64)) as u64
}

/// The bytes of a sequence of instruction words, little-endian.
fn insn_bytes(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}

/// Emit `code` into a fresh sealed code page and return its address.
///
/// Every stub cold writes is one page of instructions that never changes, so the
/// allocation, the copy and the seal are always the same three steps. XNU allows
/// only one non-contiguous RX seal per JIT mapping, which is why each stub gets
/// its own page rather than sharing the image's.
fn emit_code(mem: &mut dyn Mem, code: &[u8]) -> Result<u64, String> {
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

/// Refuse a guest request to make memory executable, and say so.
///
/// cold rewrites guest instructions at load time — `svc` -> `brk` and `mrs` ->
/// `adrp` — and the `brk` immediate is the only thing that tells a syscall trap
/// from a guest's own `brk`. Code that appears after the loader has run would
/// escape both rewrites, so a guest that generates code is refused rather than
/// half-supported. `EPERM` is what a kernel returns when a policy forbids the
/// mapping.
///
/// TODO: allowing this needs the instruction patching to be prohibited for the
/// region, which means tracking which pages cold has rewritten.
fn refuse_exec(what: &str) -> u64 {
    sys::write_str(2, "warning: guest ");
    sys::write_str(2, what);
    sys::write_str(
        2,
        " asked for PROT_EXEC; cold refuses to make guest memory executable\n",
    );
    errno(LINUX_EPERM)
}

/// Darwin's `errno` numbers are not Linux's. Only the ones a file or memory
/// syscall can return are translated; the rest are the same number on both, and
/// the default arm says so.
fn guest_errno(host: i32) -> u64 {
    let linux = match host {
        DARWIN_EAGAIN => LINUX_EAGAIN,
        DARWIN_ELOOP => LINUX_ELOOP,
        DARWIN_ENAMETOOLONG => LINUX_ENAMETOOLONG,
        DARWIN_ENOSYS => LINUX_ENOSYS,
        DARWIN_ENOTEMPTY => LINUX_ENOTEMPTY,
        DARWIN_EOVERFLOW => LINUX_EOVERFLOW,
        DARWIN_EDQUOT => LINUX_EDQUOT,
        DARWIN_ESTALE => LINUX_ESTALE,
        other => other as u64,
    };
    errno(linux)
}

/// The child's thread pointer: `CLONE_SETTLS`'s argument, or `None` to inherit
/// the parent's, which is what a bare `clone` means.
///
/// `Some(0)` is a real request for a pointer of zero — Linux honours it, and the
/// child then faults on its first TLS access — so this cannot be a sentinel.
fn child_tls(flags: u64, tls: u64) -> Option<u64> {
    (flags & LINUX_CLONE_SETTLS != 0).then_some(tls)
}

/// Whether `clone`'s flags describe a thread cold can create.
///
/// A thread shares the address space and the signal handlers, so those are
/// required. Everything outside [`CLONE_SUPPORTED`] is refused rather than
/// ignored: a guest asking for a namespace or a tracer must get `ENOSYS`, not a
/// thread that pretends to be one.
fn clone_flags_ok(flags: u64) -> bool {
    let thread = LINUX_CLONE_VM | LINUX_CLONE_THREAD | LINUX_CLONE_SIGHAND;
    flags & thread == thread && flags & !CLONE_SUPPORTED == 0
}

/// Copy a NUL-terminated guest path into `buf`, terminator included, and return
/// the bytes `openat` wants.
///
/// The syscall path must not allocate, so the buffer is the caller's. A path
/// longer than `GUEST_PATH_MAX` is `ENAMETOOLONG` — Darwin's own limit, so a
/// longer one could not be opened anyway.
fn guest_path<'b>(mem: &dyn Mem, addr: u64, buf: &'b mut [u8]) -> Result<&'b [u8], u64> {
    for i in 0..buf.len() {
        let Ok(b) = mem.bytes(addr + i as u64, 1) else {
            return Err(LINUX_EFAULT);
        };
        buf[i] = b[0];
        if b[0] == 0 {
            return Ok(&buf[..=i]);
        }
    }
    Err(LINUX_ENAMETOOLONG)
}

/// Linux `O_*` bits to Darwin's. The two agree on nothing but `O_RDONLY`, so
/// every bit that matters is translated by name.
fn host_open_flags(flags: u64) -> i32 {
    let mut out = match flags & LINUX_O_ACCMODE {
        LINUX_O_WRONLY => sys::O_WRONLY,
        LINUX_O_RDWR => sys::O_RDWR,
        _ => sys::O_RDONLY,
    };
    for (linux, darwin) in [
        (LINUX_O_CREAT, sys::O_CREAT),
        (LINUX_O_EXCL, sys::O_EXCL),
        (LINUX_O_TRUNC, sys::O_TRUNC),
        (LINUX_O_APPEND, sys::O_APPEND),
        (LINUX_O_NONBLOCK, sys::O_NONBLOCK),
        (LINUX_O_DIRECTORY, sys::O_DIRECTORY),
        (LINUX_O_CLOEXEC, sys::O_CLOEXEC),
    ] {
        if flags & linux != 0 {
            out |= darwin;
        }
    }
    out
}

/// Linux aarch64's `struct stat`: 128 bytes, with `st_dev` and `st_ino` first.
const LINUX_STAT_SIZE: usize = 128;

/// Rebuild the guest's `struct stat` from Darwin's. The two disagree on the
/// order of every field and on the width of half of them, so this is a
/// field-by-field copy rather than a `memcpy`.
fn write_stat(mem: &mut dyn Mem, addr: u64, st: &sys::DarwinStat) -> SysResult {
    let mut out = [0u8; LINUX_STAT_SIZE];
    let mut put = |off: usize, bytes: &[u8]| out[off..off + bytes.len()].copy_from_slice(bytes);
    put(0, &(st.st_dev as u64).to_le_bytes());
    put(8, &st.st_ino.to_le_bytes());
    put(16, &(st.st_mode as u32).to_le_bytes());
    put(20, &(st.st_nlink as u32).to_le_bytes());
    put(24, &st.st_uid.to_le_bytes());
    put(28, &st.st_gid.to_le_bytes());
    put(32, &(st.st_rdev as u64).to_le_bytes());
    put(48, &st.st_size.to_le_bytes());
    put(56, &(st.st_blksize as u32).to_le_bytes());
    put(64, &st.st_blocks.to_le_bytes());
    for (off, ts) in [
        (72, &st.st_atimespec),
        (88, &st.st_mtimespec),
        (104, &st.st_ctimespec),
    ] {
        put(off, &ts.tv_sec.to_le_bytes());
        put(off + 8, &ts.tv_nsec.to_le_bytes());
    }
    match mem.copy_to(addr, &out) {
        Ok(()) => SysResult::Value(0),
        Err(_) => SysResult::Value(errno(LINUX_EFAULT)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The trap immediate *is* the `dlfcn` table index, so the enum, `ALL` and
    /// the decoder have to agree. An entry added to the enum but not to `ALL`
    /// would make that hook call unreachable, and the guest would trap into the
    /// "not a brk" path instead.
    #[test]
    fn every_dlcall_round_trips_through_its_trap_immediate() {
        assert_eq!(DlCall::ALL.len(), dlfcn::ENTRIES);
        for (i, call) in DlCall::ALL.iter().enumerate() {
            assert_eq!(call.imm(), aarch64::BRK_LOADER + i as u16);
            assert_eq!(DlCall::from_imm(call.imm()), Some(*call));
        }
        // The two immediates either side of the range are not hook calls.
        assert_eq!(DlCall::from_imm(aarch64::BRK_LOADER - 1), None);
        assert_eq!(
            DlCall::from_imm(aarch64::BRK_LOADER + dlfcn::ENTRIES as u16),
            None
        );
        // And the syscall trap is not one either.
        assert_eq!(DlCall::from_imm(aarch64::BRK_SYSCALL), None);
    }

    /// The global's constructor seeds the standard three, which is what lets the
    /// table have no "seeded yet" flag: every `Process` behind `RUNTIME` comes
    /// from here, so the table is always seeded.
    #[test]
    fn the_runtime_is_seeded_when_it_is_built() {
        let rt = Process::seeded();
        assert_eq!(rt.fds.len(), 3);
        for guest in 0..3 {
            assert!(rt.fds[guest].is_some(), "guest fd {guest} is unset");
        }
    }

    /// The handover from the seeded runtime to the real one keeps what the guest
    /// already had. An ifunc resolver runs before `run_guest` and may have
    /// opened a descriptor or bumped the heap; replacing the runtime wholesale
    /// would hand the guest a number that no longer resolves, and re-seed the
    /// standard three on top of the copies it already made.
    #[test]
    fn starting_the_runtime_keeps_the_state_the_guest_already_had() {
        let mut live = Process::seeded();
        // A descriptor the guest opened, past the standard three.
        live.fds.push(Some(HostFd { fd: 7, owned: false }));
        live.heap_base = 0x1000;
        live.heap_brk = 0x2000;

        let fresh = Process::new(
            Vec::new(),
            Scope::default(),
            Vec::new(),
            PathBuf::new(),
            0x40,
            0,
        );
        live.start(fresh);

        // The standard three and the guest's own descriptor both survive, and
        // nothing was seeded a second time.
        assert_eq!(live.fds.len(), 4);
        assert_eq!(live.host_fd(3), Some(7));
        assert_eq!(live.heap_base, 0x1000);
        assert_eq!(live.heap_brk, 0x2000);
        // And the loader's own state did come from `fresh`.
        assert_eq!(live.tp, 0x40);
    }

    /// A zeroed buffer stands in for the interrupted context: `uc_get` and
    /// `uc_set` are plain pointer arithmetic, so nothing here needs a real
    /// signal to have arrived.
    fn fake_context() -> [u8; sys::UC_CPSR + 8] {
        [0u8; sys::UC_CPSR + 8]
    }

    /// A runtime with a handler installed for `sig`, and a restorer stub.
    fn with_handler(sig: u64, flags: u64) -> Process {
        let mut rt = Process::seeded();
        rt.sig_restorer = 0x1234;
        rt.sigactions[sig as usize] = Some(GuestSigaction {
            handler: 0xbeef_0000,
            flags,
            restorer: 0,
            mask: 0,
        });
        rt
    }

    /// The lowest waiting signal wins, and taking it clears only that bit.
    #[test]
    fn the_lowest_pending_signal_is_the_one_taken() {
        // SIGUSR1 is 10 and SIGUSR2 is 12 on Linux aarch64.
        let mut rt = Process::seeded();
        let mut thread = Thread::new();
        thread.sig_pending = (1 << 10) | (1 << 12);
        assert_eq!(rt.take_pending(&mut thread), Some(10));
        assert_eq!(rt.take_pending(&mut thread), Some(12));
        assert_eq!(rt.take_pending(&mut thread), None);
    }

    /// A blocked signal stays pending rather than being taken or dropped: that
    /// is what makes `rt_sigprocmask` able to hand it back later.
    #[test]
    fn a_blocked_signal_is_held_rather_than_taken() {
        let mut rt = Process::seeded();
        let mut thread = Thread::new();
        thread.sig_pending = (1 << 10) | (1 << 12);
        thread.sig_blocked = 1 << 10;
        assert_eq!(rt.take_pending(&mut thread), Some(12));
        assert_eq!(rt.take_pending(&mut thread), None);
        assert_eq!(thread.sig_pending, 1 << 10);
    }

    /// `SIG_BLOCK` adds, `SIG_UNBLOCK` removes, `SIG_SETMASK` replaces, and
    /// `SIGTRAP` never survives any of them: it is cold's syscall trap, so a
    /// guest that blocked it would hang on its own next `brk`.
    #[test]
    fn sigprocmask_arithmetic_keeps_the_trap_unblockable() {
        let mut rt = Process::seeded();
        let mut thread = Thread::new();
        let mut mem = HostMem;
        let set = mem.alloc(8).unwrap();
        let old = mem.alloc(8).unwrap();

        mem.write_u64(set, 1 << 10).unwrap();
        assert!(matches!(
            rt.sigprocmask(&mut thread, LINUX_SIG_BLOCK, set, old, 8, &mut mem),
            SysResult::Value(0)
        ));
        assert_eq!(thread.sig_blocked, 1 << 10);
        // `oldset` is the mask from before the change.
        assert_eq!(mem.read_u64(old).unwrap(), 0);

        assert!(matches!(
            rt.sigprocmask(&mut thread, LINUX_SIG_UNBLOCK, set, 0, 8, &mut mem),
            SysResult::Value(0)
        ));
        assert_eq!(thread.sig_blocked, 0);

        // `SIG_SETMASK` replaces, and the trap is dropped from what it asked for.
        mem.write_u64(set, (1 << 12) | (1 << LINUX_SIGTRAP)).unwrap();
        assert!(matches!(
            rt.sigprocmask(&mut thread, LINUX_SIG_SETMASK, set, 0, 8, &mut mem),
            SysResult::Value(0)
        ));
        assert_eq!(thread.sig_blocked, 1 << 12);

        // An unknown `how` is `EINVAL` and leaves the mask alone.
        assert!(matches!(
            rt.sigprocmask(&mut thread, 7, set, 0, 8, &mut mem),
            SysResult::Value(v) if v == errno(LINUX_EINVAL)
        ));
        assert_eq!(thread.sig_blocked, 1 << 12);
    }

    /// The frame `deliver` builds is the frame `sigreturn` reads back, so the
    /// two have to agree on every offset. This pins the layout: a field moved
    /// without the other side moving fails here rather than in a guest.
    #[test]
    fn a_handler_frame_round_trips_through_sigreturn() {
        let mut rt = with_handler(10, 0);
        let mut thread = Thread::new();
        let mut mem = HostMem;
        let stack = mem.alloc(4096).unwrap();
        let sp = stack + 4096;
        let mut uc = fake_context();
        let ucp = uc.as_mut_ptr() as *mut c_void;
        for i in 0..31 {
            sys::uc_set(ucp, sys::UC_X0 + 8 * i, 0x1000 + i as u64);
        }
        sys::uc_set(ucp, sys::UC_SP, sp);
        sys::uc_set(ucp, sys::UC_PC, 0xdead_0000);
        sys::uc_set(ucp, sys::UC_CPSR, 0x4000_0000);

        assert!(rt.deliver(&mut thread, 10, ucp, &mut mem));

        // The guest resumes *at* the handler, with the signal in x0 and the
        // restorer in lr, on a frame below the interrupted sp.
        assert_eq!(sys::uc_get(ucp, sys::UC_PC), 0xbeef_0000);
        assert_eq!(sys::uc_get(ucp, sys::UC_X0), 10);
        assert_eq!(sys::uc_get(ucp, sys::UC_LR), 0x1234);
        let frame = sys::uc_get(ucp, sys::UC_SP);
        assert_eq!(frame, (sp - SIGFRAME_SIZE) & !(SIGFRAME_ALIGN - 1));
        // The signal is blocked for the handler's duration.
        assert_eq!(thread.sig_blocked, 1 << 10);

        // `rt_sigreturn` puts every register back, condition flags included.
        assert!(rt.sigreturn(&mut thread, ucp, &mut mem));
        for i in 0..31 {
            assert_eq!(sys::uc_get(ucp, sys::UC_X0 + 8 * i), 0x1000 + i as u64);
        }
        assert_eq!(sys::uc_get(ucp, sys::UC_SP), sp);
        assert_eq!(sys::uc_get(ucp, sys::UC_PC), 0xdead_0000);
        assert_eq!(sys::uc_get(ucp, sys::UC_CPSR), 0x4000_0000);
        assert_eq!(thread.sig_blocked, 0);
        assert_eq!(thread.sig_frame, 0);
    }

    /// `SA_SIGINFO` puts the `siginfo_t` and the `ucontext` in x1 and x2, and
    /// the `siginfo_t` names the signal that arrived.
    #[test]
    fn a_siginfo_handler_gets_the_signal_in_x1() {
        let mut rt = with_handler(12, LINUX_SA_SIGINFO);
        let mut thread = Thread::new();
        let mut mem = HostMem;
        let stack = mem.alloc(4096).unwrap();
        let mut uc = fake_context();
        let ucp = uc.as_mut_ptr() as *mut c_void;
        sys::uc_set(ucp, sys::UC_SP, stack + 4096);

        assert!(rt.deliver(&mut thread, 12, ucp, &mut mem));

        let info = sys::uc_get(ucp, sys::UC_X0 + 8);
        let ucontext = sys::uc_get(ucp, sys::UC_X0 + 16);
        assert_eq!(info, sys::uc_get(ucp, sys::UC_SP) + SIGFRAME_INFO);
        assert_eq!(ucontext, sys::uc_get(ucp, sys::UC_SP) + SIGFRAME_UCONTEXT);
        assert_eq!(mem.read_u32(info).unwrap(), 12);
        assert_eq!(mem.read_u32(info + 4).unwrap(), LINUX_SI_USER);
    }

    /// `SA_NODEFER` leaves the signal unblocked inside its own handler, so a
    /// handler that re-raises itself recurses instead of being held.
    #[test]
    fn sa_nodefer_leaves_the_signal_unblocked_inside_the_handler() {
        let mut rt = with_handler(10, LINUX_SA_NODEFER);
        let mut thread = Thread::new();
        let mut mem = HostMem;
        let stack = mem.alloc(4096).unwrap();
        let mut uc = fake_context();
        let ucp = uc.as_mut_ptr() as *mut c_void;
        sys::uc_set(ucp, sys::UC_SP, stack + 4096);

        assert!(rt.deliver(&mut thread, 10, ucp, &mut mem));
        assert_eq!(thread.sig_blocked, 0);
    }

    /// A guest that sets sp below the frame size gets a failed mapping check,
    /// not a panic on the subtraction: `deliver` runs inside a signal handler.
    #[test]
    fn a_frame_below_a_low_stack_pointer_fails_rather_than_panicking() {
        let mut rt = with_handler(10, 0);
        let mut thread = Thread::new();
        let mut mem = HostMem;
        let mut uc = fake_context();
        let ucp = uc.as_mut_ptr() as *mut c_void;
        sys::uc_set(ucp, sys::UC_SP, 0x100);

        assert!(!rt.deliver(&mut thread, 10, ucp, &mut mem));
    }

    /// `rt_sigaction` takes the *kernel* `struct sigaction` — handler, flags,
    /// restorer, then the mask — not the one glibc's headers declare, which puts
    /// the mask second and the flags at 136. Reading the glibc layout here
    /// silently ignores every `sa_flags` bit, so the offsets are pinned with
    /// literals: a test that used the constants would move with them.
    #[test]
    fn sigaction_reads_the_kernel_layout_and_writes_it_back() {
        // Measured from glibc's own `__libc_sigaction`, which builds this struct
        // on its stack before trapping: handler at 0, flags at 8, restorer at
        // 16, mask at 24.
        const HANDLER: u64 = 0;
        const FLAGS: u64 = 8;
        const RESTORER: u64 = 16;
        const MASK: u64 = 24;

        let mut rt = Process::seeded();
        let mut mem = HostMem;
        let act = mem.alloc(SIGACTION_SIZE).unwrap();
        let oldact = mem.alloc(SIGACTION_SIZE).unwrap();
        let mut bytes = [0u8; SIGACTION_SIZE];
        // `SIG_IGN`, because a real handler needs a native engine to enter it and
        // this runtime has no image.
        bytes[HANDLER as usize..][..8].copy_from_slice(&1u64.to_le_bytes());
        bytes[FLAGS as usize..][..8].copy_from_slice(&LINUX_SA_SIGINFO.to_le_bytes());
        bytes[RESTORER as usize..][..8].copy_from_slice(&0x1234u64.to_le_bytes());
        bytes[MASK as usize..][..8].copy_from_slice(&(1u64 << 10).to_le_bytes());
        mem.copy_to(act, &bytes).unwrap();

        assert!(matches!(
            rt.sigaction(12, act, oldact, 8, &mut mem),
            SysResult::Value(0)
        ));
        let stored = rt.sigactions[12].unwrap();
        assert_eq!(stored.handler, 1);
        assert_eq!(stored.flags, LINUX_SA_SIGINFO);
        assert_eq!(stored.restorer, 0x1234);
        assert_eq!(stored.mask, 1 << 10);

        // `oldact` comes back in the same layout, so a guest can save and
        // restore an action.
        assert_eq!(mem.read_u64(oldact + HANDLER).unwrap(), 0);
        assert_eq!(mem.read_u64(oldact + FLAGS).unwrap(), 0);
        assert!(matches!(
            rt.sigaction(12, 0, oldact, 8, &mut mem),
            SysResult::Value(0)
        ));
        assert_eq!(mem.read_u64(oldact + HANDLER).unwrap(), 1);
        assert_eq!(mem.read_u64(oldact + FLAGS).unwrap(), LINUX_SA_SIGINFO);
        assert_eq!(mem.read_u64(oldact + RESTORER).unwrap(), 0x1234);
        assert_eq!(mem.read_u64(oldact + MASK).unwrap(), 1 << 10);
    }

    /// A blocking syscall hands back a description instead of performing it.
    ///
    /// That is the whole point of `SysResult::Blocking`: the guard from
    /// `runtime()` is a temporary in the caller's statement, so it is gone by
    /// the time the caller has the op. A second guest thread can then make a
    /// syscall while this one is blocked in `read`; before this, it deadlocked
    /// on its first syscall because the lock was held for the read's duration.
    #[test]
    fn a_blocking_syscall_hands_back_an_op_instead_of_performing_it() {
        let mut mem = HostMem;
        let buf = mem.alloc(16).unwrap();
        let op = with_thread(|thread| {
            runtime().translate(thread, LINUX_SYS_READ, [0, buf, 16, 0, 0, 0], &mut mem)
        });
        let SysResult::Blocking(BlockingOp::Read { host, buf: got, len }) = op else {
            panic!("read did not hand back a blocking op");
        };
        assert_eq!(got, buf, "the op names the guest buffer");
        assert_eq!(len, 16);
        assert!(host >= 0, "the op names a host descriptor");
        // Nothing was read, and the lock is free. Both follow from `translate`
        // having returned rather than performed.
        assert!(try_runtime().is_some(), "the runtime lock is still held");
    }

    /// The restorer stub with no handler running is a guest bug, and the caller
    /// is told so rather than restoring from address 0.
    #[test]
    fn sigreturn_without_a_frame_is_refused() {
        let mut rt = Process::seeded();
        let mut thread = Thread::new();
        let mut mem = HostMem;
        let mut uc = fake_context();
        let ucp = uc.as_mut_ptr() as *mut c_void;
        assert!(!rt.sigreturn(&mut thread, ucp, &mut mem));
    }

    /// A thread-local starts as the main thread, because that is the thread that
    /// exists before any `clone`. `set_tid_address` has always reported 1, and
    /// `gettid` now agrees with it.
    #[test]
    fn a_fresh_thread_is_the_main_thread() {
        let thread = Thread::new();
        assert!(thread.is_main());
        assert_eq!(thread.clear_tid, 0);
        // Linux guarantees the main thread's tid *is* the process id, and guests
        // use that equality to tell whether they are the main thread.
        assert_eq!(thread.tid(), sys::pid());
    }

    /// Tids are handed out from 2, so `clone`'s return value, `gettid` and
    /// `tgkill`'s target all name the same thread — and none of them collides
    /// with the main thread's, which is the process id.
    #[test]
    fn guest_tids_start_after_the_main_thread() {
        let mut rt = Process::empty();
        assert_eq!(rt.take_tid(), FIRST_CLONE_TID);
        assert_eq!(rt.take_tid(), FIRST_CLONE_TID + 1);
        assert_ne!(FIRST_CLONE_TID, sys::pid());
    }

    /// `clone` refuses anything that is not a thread. A `fork` would need a
    /// second address space, which cold does not have, so it is `ENOSYS` rather
    /// than a half-implemented process.
    #[test]
    fn clone_refuses_anything_but_a_thread() {
        /// A namespace flag cold does not implement.
        const LINUX_CLONE_NEWPID: u64 = 0x2000_0000;
        let thread_flags = LINUX_CLONE_VM | LINUX_CLONE_THREAD | LINUX_CLONE_SIGHAND;
        assert!(clone_flags_ok(thread_flags));
        // glibc's and musl's real `pthread_create` flags, which must pass.
        assert!(clone_flags_ok(
            thread_flags
                | LINUX_CLONE_PARENT_SETTID
                | LINUX_CLONE_CHILD_SETTID
                | LINUX_CLONE_CHILD_CLEARTID
        ));
        // No `CLONE_VM`: that is `fork`.
        assert!(!clone_flags_ok(LINUX_CLONE_THREAD | LINUX_CLONE_SIGHAND));
        // No `CLONE_THREAD`: a separate process.
        assert!(!clone_flags_ok(LINUX_CLONE_VM | LINUX_CLONE_SIGHAND));
        // `CLONE_VFORK` suspends the parent until the child execs.
        assert!(!clone_flags_ok(thread_flags | LINUX_CLONE_VFORK));
        // A namespace or a tracer is not a thread, and must not be silently
        // ignored: a guest asking for `CLONE_NEWPID` would believe it got one.
        assert!(!clone_flags_ok(thread_flags | LINUX_CLONE_NEWPID));
        // `CLONE_THREAD` without `CLONE_SIGHAND` is not a thread on Linux either.
        assert!(!clone_flags_ok(LINUX_CLONE_VM | LINUX_CLONE_THREAD));

        // A thread with no stack of its own would run on the parent's.
        let rt = Process::empty();
        let thread = Thread::new();
        assert!(matches!(
            rt.clone_thread(&thread, thread_flags, 0, 0, 0, 0),
            SysResult::Value(v) if v == errno(LINUX_EINVAL)
        ));
        // A well-formed thread on a runtime with no guest: the interpreter has
        // no handler to leave, so threads are the native engine's alone.
        assert!(matches!(
            rt.clone_thread(&thread, thread_flags, 0x1000, 0, 0, 0),
            SysResult::Value(v) if v == errno(LINUX_ENOSYS)
        ));
    }

    /// `clone3` takes a size so the kernel can grow `struct clone_args`. A size
    /// that does not cover the fields cold reads, or one larger than the struct
    /// it knows, is `EINVAL` rather than a silent misread.
    #[test]
    fn clone3_refuses_a_size_it_cannot_read() {
        let rt = Process::empty();
        let thread = Thread::new();
        let mut mem = HostMem;
        let args = mem.alloc(CLONE_ARGS_SIZE as usize).unwrap();
        for size in [0, CLONE_ARGS_MIN - 1, CLONE_ARGS_SIZE + 1] {
            assert!(
                matches!(
                    rt.clone3_thread(&thread, args, size, &mut mem),
                    SysResult::Value(v) if v == errno(LINUX_EINVAL)
                ),
                "size {size} was accepted"
            );
        }
        // The boundaries themselves are accepted, and get as far as the engine
        // check — `ENOSYS` on an empty runtime, which is distinguishable from
        // `EINVAL`. Without this, a range that became empty would still pass.
        for size in [CLONE_ARGS_MIN, CLONE_ARGS_SIZE] {
            assert!(
                matches!(
                    rt.clone3_thread(&thread, args, size, &mut mem),
                    SysResult::Value(v) if v == errno(LINUX_ENOSYS)
                ),
                "size {size} was refused"
            );
        }
    }

    /// `stack + stack_size` comes from the guest, so it can wrap. Unchecked it
    /// would panic inside the trap handler.
    #[test]
    fn clone3_refuses_a_stack_that_wraps() {
        let rt = Process::empty();
        let thread = Thread::new();
        let mut mem = HostMem;
        let args = mem.alloc(CLONE_ARGS_SIZE as usize).unwrap();
        mem.write_u64(args + CLONE_ARGS_FLAGS, LINUX_CLONE_VM | LINUX_CLONE_THREAD)
            .unwrap();
        mem.write_u64(args + CLONE_ARGS_STACK, u64::MAX - 8).unwrap();
        mem.write_u64(args + CLONE_ARGS_STACK_SIZE, 0x1000).unwrap();
        assert!(matches!(
            rt.clone3_thread(&thread, args, CLONE_ARGS_SIZE, &mut mem),
            SysResult::Value(v) if v == errno(LINUX_EINVAL)
        ));
    }

    /// The trap immediate names the destination register, so the decoder has to
    /// agree with `patch_thread_pointer` about which immediates exist, and none
    /// of them may collide with another trap's range.
    ///
    /// `rt == 31` is `xzr`, which the patcher turns into a `nop` instead of a
    /// trap — so a guest that executes `brk #(BRK_TPIDR + 31)` itself must be
    /// reported as a guest trap rather than answered with a thread pointer.
    #[test]
    fn every_tpidr_trap_names_a_real_register() {
        for rt in 0..31u16 {
            let imm = aarch64::BRK_TPIDR + rt;
            assert_eq!(tpidr_reg(imm), Some(rt as u32));
            assert_eq!(DlCall::from_imm(imm), None, "brk #{imm} is a dlfcn call");
            assert_eq!(native_call_index(imm), None, "brk #{imm} is a native call");
        }
        for imm in [
            aarch64::BRK_TPIDR - 1,
            aarch64::BRK_TPIDR + 31,
            aarch64::BRK_TPIDR + 32,
            // glibc's `RSEQ_SIG`, which a guest's rseq abort handler contains.
            RSEQ_SIG_BRK_IMM,
        ] {
            assert_eq!(tpidr_reg(imm), None, "brk #{imm} named a register");
        }
    }

    /// The `msr` half of the thread-pointer trap. A static libc installs its own
    /// pointer once per thread, and the trap has to name the source register so
    /// the handler can read it — the same shape as the `mrs` half, one range
    /// further on.
    #[test]
    fn every_tpidr_set_trap_names_a_real_register() {
        for rt in 0..31u16 {
            let imm = aarch64::BRK_TPIDR_SET + rt;
            assert_eq!(tpidr_set_reg(imm), Some(rt as u32));
            assert_eq!(tpidr_reg(imm), None, "brk #{imm} is a read, not a write");
            assert_eq!(DlCall::from_imm(imm), None, "brk #{imm} is a dlfcn call");
            assert_eq!(native_call_index(imm), None, "brk #{imm} is a native call");
        }
        for imm in [
            aarch64::BRK_TPIDR_SET - 1,
            aarch64::BRK_TPIDR_SET + 31,
            aarch64::BRK_TPIDR_SET + 32,
            RSEQ_SIG_BRK_IMM,
        ] {
            assert_eq!(tpidr_set_reg(imm), None, "brk #{imm} named a register");
        }
    }

    /// The main thread's `Thread` cannot hold the process's pointer — it is a
    /// `const` thread-local that cannot read the runtime — so it stores `None`.
    /// A `clone` child that asked for `CLONE_SETTLS` with `tls = 0` stores
    /// `Some(0)`, which is a real pointer of zero on Linux and must not fall
    /// back to the process's block.
    #[test]
    fn a_thread_pointer_of_zero_is_not_the_processs() {
        let mut rt = Process::empty();
        rt.tp = 0x7000;
        assert_eq!(thread_tp(&rt, &Thread::new()), 0x7000);
        let mut child = Thread::new();
        child.tp = Some(0);
        assert_eq!(thread_tp(&rt, &child), 0);
        child.tp = Some(0x9000);
        assert_eq!(thread_tp(&rt, &child), 0x9000);
    }

    /// `CLONE_SETTLS` is the only way a child gets a pointer of its own; without
    /// it the child inherits the parent's. The argument is honoured even when it
    /// is 0, which is the case a sentinel would get wrong.
    #[test]
    fn clone_settls_is_the_only_way_to_get_a_thread_pointer() {
        assert_eq!(child_tls(0, 0x9000), None);
        assert_eq!(child_tls(LINUX_CLONE_SETTLS, 0x9000), Some(0x9000));
        assert_eq!(child_tls(LINUX_CLONE_SETTLS, 0), Some(0));
    }

    /// The native-symbol stubs are `BRK_NATIVE + i`, so the decoder has to stop
    /// at the table's end rather than reading past it.
    #[test]
    fn native_stub_immediates_stop_at_the_table() {
        for i in 0..NATIVE_SYMBOLS.len() {
            assert_eq!(native_call_index(aarch64::BRK_NATIVE + i as u16), Some(i));
        }
        assert_eq!(native_call_index(aarch64::BRK_NATIVE - 1), None);
        assert_eq!(
            native_call_index(aarch64::BRK_NATIVE + NATIVE_SYMBOLS.len() as u16),
            None
        );
    }

    /// `madvise` is the one syscall that reaches the host's VM system without
    /// going through `Mem`, so it is the one that has to be told what the guest
    /// owns. Without the check a guest could `MADV_FREE` cold's own heap and let
    /// the host reclaim pages the loader is still using.
    #[test]
    fn madvise_only_reaches_the_guests_own_mappings() {
        let mut rt = Process::empty();
        let mut thread = Thread::new();
        let mut mem = HostMem;
        let page = mem.alloc(PAGE_SIZE as usize).unwrap();
        let args = |addr: u64, advice: u64| [addr, PAGE_SIZE, advice, 0, 0, 0];

        assert!(matches!(
            rt.translate(
                &mut thread,
                LINUX_SYS_MADVISE,
                args(page, LINUX_MADV_NORMAL),
                &mut mem
            ),
            SysResult::Value(0)
        ));

        // Unmapped again, so the registry no longer covers it: the advice must
        // not reach the host, and Linux answers `ENOMEM` for a range it does not
        // own.
        mem.unmap_guest(page, PAGE_SIZE as usize).unwrap();
        assert!(matches!(
            rt.translate(
                &mut thread,
                LINUX_SYS_MADVISE,
                args(page, LINUX_MADV_FREE),
                &mut mem
            ),
            SysResult::Value(v) if v == errno(LINUX_ENOMEM)
        ));
    }
}
