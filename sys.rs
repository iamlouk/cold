//! Hand-rolled Darwin FFI: memory mapping, W^X, signals, the `sigsetjmp` the guest's exit path
//! jumps through, and the async-signal-safe output helpers. No dependencies.

use std::cell::{Cell, UnsafeCell};
use std::ffi::c_void;
use std::os::unix::ffi::OsStrExt;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

// Darwin VM protection/flags (XNU <sys/mman.h>).
pub const PROT_READ: i32 = 0x1;
pub const PROT_WRITE: i32 = 0x2;
pub const PROT_EXEC: i32 = 0x4;
pub const MAP_PRIVATE: i32 = 0x02;
pub const MAP_SHARED: i32 = 0x01;
pub const MAP_FIXED: i32 = 0x10;
pub const MAP_ANON: i32 = 0x1000;
pub const MAP_NORESERVE: i32 = 0x40;
/// Required on arm64 macOS to obtain executable memory at all.
pub const MAP_JIT: i32 = 0x0800;
pub const MAP_FAILED: *mut c_void = !0usize as *mut c_void;
/// Darwin's `O_*` bits (XNU <sys/fcntl.h>). None matches Linux's, so `runtime.rs` translates by
/// name.
pub const O_RDONLY: i32 = 0x0;
pub const O_WRONLY: i32 = 0x1;
pub const O_RDWR: i32 = 0x2;
pub const O_APPEND: i32 = 0x8;
pub const O_NONBLOCK: i32 = 0x4;
pub const O_NOFOLLOW: i32 = 0x100;
pub const O_CREAT: i32 = 0x200;
pub const O_TRUNC: i32 = 0x400;
pub const O_EXCL: i32 = 0x800;
pub const O_DIRECTORY: i32 = 0x100000;
pub const O_CLOEXEC: i32 = 0x1000000;

// Darwin's `fcntl` commands. They agree with Linux up to `F_SETFL` and diverge from `F_GETOWN` on.
pub const F_DUPFD: i32 = 0;
pub const F_GETFD: i32 = 1;
pub const F_SETFD: i32 = 2;
pub const F_GETFL: i32 = 3;
pub const F_SETFL: i32 = 4;
pub const F_GETOWN: i32 = 5;
pub const F_SETOWN: i32 = 6;
pub const F_DUPFD_CLOEXEC: i32 = 67;
pub const FD_CLOEXEC: i32 = 1;
pub const SEEK_SET: i32 = 0;

/// Darwin's `struct dirent`: `d_name` is a fixed 1024 bytes, so the record is 1048.
#[repr(C)]
pub struct DarwinDirent {
    pub d_ino: u64,
    pub d_seekoff: u64,
    pub d_reclen: u16,
    pub d_namlen: u16,
    pub d_type: u8,
    pub d_name: [u8; 1024],
}

/// Linux `struct linux_dirent64`'s fixed part: `d_ino`, `d_off`, `d_reclen`, `d_type`.
pub const LINUX_DIRENT_HDR: usize = 19;

/// `struct pollfd` and the `POLL*` bits are the same on both systems, so a guest's array passes
/// through.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct DarwinPollFd {
    pub fd: i32,
    pub events: i16,
    pub revents: i16,
}
/// Darwin's `AT_FDCWD` is -2; Linux's is -100. XNU accepts both, but that is an accident.
pub const AT_FDCWD: i32 = -2;
/// Darwin's `AT_*` flags. None of them matches Linux's.
pub const AT_SYMLINK_NOFOLLOW: i32 = 0x0020;
pub const AT_SYMLINK_FOLLOW: i32 = 0x0040;
pub const AT_REMOVEDIR: i32 = 0x0080;
/// Darwin signal numbers we install handlers for.
pub const SIGBUS: i32 = 10;
pub const SIGSEGV: i32 = 11;
/// `brk` traps: the loader's rewritten syscall sites.
pub const SIGTRAP: i32 = 5;
/// `SIG_DFL` is 0 on both systems, so the guest's value passes straight through.
pub const SIG_DFL: usize = 0;
/// Darwin's `SA_ONSTACK`, `SA_SIGINFO` and `SA_NODEFER`. Not Linux's values: XNU reads these.
const SA_ONSTACK: i32 = 0x0001;
const SA_SIGINFO: i32 = 0x0040;
/// Do not block the signal while its own handler runs: the SIGTRAP handler runs guest code that
/// executes `brk` too. The crash handlers must *not* have it.
const SA_NODEFER: i32 = 0x0010;
const ALTSTACK_SIZE: usize = 64 * 1024;
/// The stack one trampoline level gets. Twice the alternate stack's budget: a `dlopen` hook
/// dispatches inline in the handler and runs the new image's initialisers there, so a syscall
/// they make nests a trampoline on top of that handler, and `translate`'s frame (one path buffer
/// per arm, legacy and layer alike) has to fit in this stack, not the alternate one.
const TRAMP_STACK: usize = 128 * 1024;
/// How deep trampolines can nest, so a runaway one reports instead of scribbling over the level
/// below.
const TRAMP_DEPTH: usize = 3;

/// The alternate stack, aligned because aarch64 faults on a misaligned sp and the
/// kernel builds the signal frame at `ss_sp + ss_size`.
#[repr(C, align(16))]
struct AltStack([u8; ALTSTACK_SIZE]);

/// The trampoline stacks, aligned for the same reason.
#[repr(C, align(16))]
struct TrampStacks([u8; TRAMP_STACK * TRAMP_DEPTH]);

/// The saved register files, aligned because `uc_set` writes 64-bit slots into them.
#[repr(C, align(8))]
struct SavedContexts([[u8; SAVED_UC_SIZE]; TRAMP_DEPTH]);

thread_local! {
    /// The alternate stack cold's own handlers run on. Per thread, because `sigaltstack` is a
    /// per-thread setting. `const` init and no destructor: a handler may reach it.
    static ALTSTACK: UnsafeCell<AltStack> = const { UnsafeCell::new(AltStack([0; ALTSTACK_SIZE])) };

    /// True once this thread's alternate stack is installed.
    static ALTSTACK_SET: Cell<bool> = const { Cell::new(false) };

    /// The crash dump's formatting buffer. Per thread, and static so the handler does not allocate.
    static BUF: UnsafeCell<[u8; 512]> = const { UnsafeCell::new([0; 512]) };

    /// The stacks the syscall trampoline runs on, one slot per nesting level. Separate from
    /// [`ALTSTACK`] because a trampoline can be entered from inside a handler.
    static TRAMP_STACKS: UnsafeCell<TrampStacks> =
        const { UnsafeCell::new(TrampStacks([0; TRAMP_STACK * TRAMP_DEPTH])) };

    /// The guest register files saved across the trampoline detour, one per nesting level.
    static TRAMP_SAVED: UnsafeCell<SavedContexts> =
        const { UnsafeCell::new(SavedContexts([[0; SAVED_UC_SIZE]; TRAMP_DEPTH])) };

    /// How many trampolines are live on this thread.
    static TRAMP_LEVEL: Cell<usize> = const { Cell::new(0) };
}

extern "C" {
    fn mmap(addr: *mut c_void, len: usize, prot: i32, flags: i32, fd: i32, off: i64)
        -> *mut c_void;
    fn munmap(addr: *mut c_void, len: usize) -> i32;
    fn mprotect(addr: *mut c_void, len: usize, prot: i32) -> i32;
    fn madvise(addr: *mut c_void, len: usize, advice: i32) -> i32;
    fn pthread_jit_write_protect_np(enabled: i32);
    fn getpagesize() -> i32;
    #[cfg(target_os = "macos")]
    fn sigaction(sig: i32, sa: *const libc_sigaction, old: *mut libc_sigaction) -> i32;
    #[cfg(target_os = "macos")]
    fn sigaltstack(ss: *const stack_t, old: *mut stack_t) -> i32;
    fn raise(sig: i32) -> i32;
    /// Save the calling frame into `env`. **Must be called in the frame that will be returned to**.
    pub fn sigsetjmp(env: *mut c_void, savemask: i32) -> i32;
    fn siglongjmp(env: *mut c_void, val: i32) -> !;
    pub fn _exit(code: i32) -> !;
    // Guest threads are host threads; `pthread_t` is a pointer, so the runtime keeps a
    // `HostThread`.
    fn pthread_create(
        thread: *mut *mut c_void,
        attr: *const c_void,
        start: extern "C" fn(*mut c_void) -> *mut c_void,
        arg: *mut c_void,
    ) -> i32;
    fn pthread_detach(thread: *mut c_void) -> i32;
    fn pthread_kill(thread: *mut c_void, sig: i32) -> i32;
    fn pthread_self() -> *mut c_void;
    // The guest's file descriptors are host descriptors. `openat` rather than `open`: aarch64 Linux
    // has no `open` syscall. Variadic, as Darwin declares it: AAPCS64 passes a variadic argument on
    // the stack, so a fixed-arity `mode` is never read.
    fn openat(dirfd: i32, path: *const u8, flags: i32, ...) -> i32;
    fn read(fd: i32, buf: *mut u8, n: usize) -> isize;
    fn write(fd: i32, buf: *const u8, n: usize) -> isize;
    fn readv(fd: i32, iov: *const DarwinIovec, iovcnt: i32) -> isize;
    fn writev(fd: i32, iov: *const DarwinIovec, iovcnt: i32) -> isize;
    fn close(fd: i32) -> i32;
    fn lseek(fd: i32, off: i64, whence: i32) -> i64;
    fn dup(fd: i32) -> i32;
    fn dup2(oldfd: i32, newfd: i32) -> i32;
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    // Darwin has no `getdents64`, so a directory listing goes through `fdopendir`/`readdir`.
    fn readlinkat(dirfd: i32, path: *const u8, buf: *mut u8, n: usize) -> isize;
    fn getcwd(buf: *mut u8, n: usize) -> *mut u8;
    fn getrlimit(resource: i32, rl: *mut c_void) -> i32;
    fn getentropy(buf: *mut c_void, n: usize) -> i32;
    fn fdopendir(fd: i32) -> *mut c_void;
    fn readdir(dir: *mut c_void) -> *mut DarwinDirent;
    fn closedir(dir: *mut c_void) -> i32;
    fn fstat(fd: i32, buf: *mut c_void) -> i32;
    fn fstatat(dirfd: i32, path: *const u8, buf: *mut c_void, flag: i32) -> i32;
    fn ioctl(fd: i32, request: u64, ...) -> i32;
    fn getpid() -> i32;
    fn getppid() -> i32;
    fn fork() -> i32;
    fn execve(path: *const u8, argv: *const *const u8, envp: *const *const u8) -> i32;
    fn getuid() -> u32;
    fn geteuid() -> u32;
    fn getgid() -> u32;
    fn getegid() -> u32;
    fn getpgrp() -> i32;
    fn getpgid(pid: i32) -> i32;
    fn getsid(pid: i32) -> i32;
    fn setsid() -> i32;
    fn umask(mask: u16) -> u16;
    fn chdir(path: *const u8) -> i32;
    fn fchdir(fd: i32) -> i32;
    fn mkdirat(dirfd: i32, path: *const u8, mode: u16) -> i32;
    // macOS 13+. `dev` is Darwin's 32-bit `dev_t`.
    fn mknodat(dirfd: i32, path: *const u8, mode: u16, dev: i32) -> i32;
    // The xattr family. Darwin adds a `position` (always 0 from Linux) and an
    // `options` word; see the XATTR_* constants.
    fn getxattr(
        path: *const u8,
        name: *const u8,
        value: *mut u8,
        size: usize,
        position: u32,
        options: i32,
    ) -> isize;
    fn fgetxattr(
        fd: i32,
        name: *const u8,
        value: *mut u8,
        size: usize,
        position: u32,
        options: i32,
    ) -> isize;
    fn setxattr(
        path: *const u8,
        name: *const u8,
        value: *const u8,
        size: usize,
        position: u32,
        options: i32,
    ) -> i32;
    fn fsetxattr(
        fd: i32,
        name: *const u8,
        value: *const u8,
        size: usize,
        position: u32,
        options: i32,
    ) -> i32;
    fn removexattr(path: *const u8, name: *const u8, options: i32) -> i32;
    fn fremovexattr(fd: i32, name: *const u8, options: i32) -> i32;
    fn listxattr(path: *const u8, list: *mut u8, size: usize, options: i32) -> isize;
    fn flistxattr(fd: i32, list: *mut u8, size: usize, options: i32) -> isize;
    fn unlinkat(dirfd: i32, path: *const u8, flag: i32) -> i32;
    fn renameat(fromfd: i32, from: *const u8, tofd: i32, to: *const u8) -> i32;
    fn symlinkat(target: *const u8, dirfd: i32, path: *const u8) -> i32;
    fn linkat(fromfd: i32, from: *const u8, tofd: i32, to: *const u8, flag: i32) -> i32;
    fn faccessat(dirfd: i32, path: *const u8, amode: i32, flag: i32) -> i32;
    fn fchmod(fd: i32, mode: u16) -> i32;
    fn fchmodat(dirfd: i32, path: *const u8, mode: u16, flag: i32) -> i32;
    fn fchown(fd: i32, uid: u32, gid: u32) -> i32;
    fn fchownat(dirfd: i32, path: *const u8, uid: u32, gid: u32, flag: i32) -> i32;
    fn utimensat(dirfd: i32, path: *const u8, times: *const Timespec, flag: i32) -> i32;
    fn ftruncate(fd: i32, len: i64) -> i32;
    fn fsync(fd: i32) -> i32;
    fn pread(fd: i32, buf: *mut u8, n: usize, off: i64) -> isize;
    fn pwrite(fd: i32, buf: *const u8, n: usize, off: i64) -> isize;
    fn pipe(fds: *mut i32) -> i32;
    fn poll(fds: *mut DarwinPollFd, n: u32, timeout_ms: i32) -> i32;
    fn nanosleep(req: *const Timespec, rem: *mut Timespec) -> i32;
    fn gettimeofday(tv: *mut c_void, tz: *mut c_void) -> i32;
    fn times(buf: *mut c_void) -> i64;
    fn getrusage(who: i32, usage: *mut c_void) -> i32;
    fn wait4(pid: i32, status: *mut i32, options: i32, usage: *mut c_void) -> i32;
    fn statfs(path: *const u8, buf: *mut c_void) -> i32;
    fn fstatfs(fd: i32, buf: *mut c_void) -> i32;
    fn sysctl(
        name: *mut i32,
        namelen: u32,
        oldp: *mut c_void,
        oldlenp: *mut usize,
        newp: *mut c_void,
        newlen: usize,
    ) -> i32;
    fn sysconf(name: i32) -> i64;
    fn getloadavg(avg: *mut f64, n: i32) -> i32;
}

/// The host's VM page size: 16 KiB on Apple Silicon, not the ELF 4 KiB. `mprotect` *requires* whole
/// host pages starting on one, which is why the linker aligns the RW segment.
pub fn host_page_size() -> usize {
    unsafe { getpagesize() as usize }
}

/// Environment variables that change the loader's own behaviour, not forwarded to the guest.
pub const ENV_DEBUG: &str = "COLD_DEBUG";
/// `COLD_DUMP=1` turns on the crash dump alone, without the `[dbg]` traces. The traces are slow
/// enough to hide a timing-dependent fault, so the two are separate switches.
pub const ENV_DUMP: &str = "COLD_DUMP";

/// `COLD_DEBUG=1` turns on the `[dbg]` traces and the crash dump.
pub fn debug_enabled() -> bool {
    std::env::var_os(ENV_DEBUG).is_some()
}

/// `COLD_DEBUG` or `COLD_DUMP`: whether a crash prints the register dump.
pub fn dump_enabled() -> bool {
    debug_enabled() || std::env::var_os(ENV_DUMP).is_some()
}

/// How much cold says about itself: 0 silent, 1 the load report, 2 a line per syscall.
static VERBOSE: AtomicU8 = AtomicU8::new(0);

pub fn set_verbose(level: u8) {
    VERBOSE.store(level, Ordering::Relaxed);
}

pub fn verbose() -> u8 {
    VERBOSE.load(Ordering::Relaxed)
}

/// arm64 Darwin `ucontext_t` -> `mcontext` offsets, verified against a C harness.
/// ISA- and OS-specific, so they live in their own module rather than with the
/// portable FFI constants above; users reach them as `sys::ucontext::*`.
pub(crate) mod ucontext {
    pub const UC_X0: usize = 0x48;
    /// x8 holds the Linux syscall number.
    pub const UC_X8: usize = UC_X0 + 8 * 8;
    /// x30.
    pub const UC_LR: usize = 0x138;
    pub const UC_SP: usize = 0x140;
    pub const UC_PC: usize = 0x148;
    /// `cpsr` in the low 32 bits, `__pad` in the high; read and written as one word.
    pub const UC_CPSR: usize = 0x150;
    pub const UC_FAR: usize = 0x38;
    /// `__es.__esr` and `__es.__exception`, adjacent 32-bit words written as one 64-bit store.
    pub const UC_ESR: usize = 0x40;
    /// The mcontext is stored inline in the ucontext; the kernel reads it there, so a saved copy
    /// must be written back in place.
    pub const UC_MC: usize = 0x38;
    /// `sizeof(struct __darwin_mcontext64)`, measured.
    pub const MCONTEXT_SIZE: usize = 816;
    /// A saved ucontext: the header plus the mcontext, so every `UC_*` offset applies unchanged.
    pub const SAVED_UC_SIZE: usize = UC_MC + MCONTEXT_SIZE;
}

use ucontext::*;

/// `struct timespec` is the same on both systems, so the guest's buffer is filled in place.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Timespec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

pub const CLOCK_REALTIME: i32 = 0;
/// Darwin's `CLOCK_MONOTONIC`. `futex`'s absolute timeouts are measured against it.
pub const CLOCK_MONOTONIC: i32 = 6;

extern "C" {
    pub fn clock_gettime(clk_id: i32, tp: *mut Timespec) -> i32;
    pub fn clock_getres(clk_id: i32, tp: *mut Timespec) -> i32;
}

/// The calling thread's `errno`.
pub fn last_errno() -> i32 {
    unsafe { *__error() }
}

/// Read one 64-bit slot of the interrupted thread's register context.
pub fn uc_get(uc: *mut c_void, off: usize) -> u64 {
    unsafe { *((uc as *const u8).add(off) as *const u64) }
}

/// Write one 64-bit slot (used to set x0 = syscall result and advance pc).
pub fn uc_set(uc: *mut c_void, off: usize, v: u64) {
    unsafe { *((uc as *mut u8).add(off) as *mut u64) = v };
}

/// Async-signal-safe write of a string to `fd`.
pub fn write_str(fd: i32, s: &str) {
    unsafe { write(fd, s.as_ptr(), s.len()) };
}

/// Async-signal-safe decimal write (no allocation, no formatting machinery).
pub fn write_dec(fd: i32, v: u64) {
    let mut buf = [0u8; 20];
    let mut n = buf.len();
    let mut v = v;
    loop {
        n -= 1;
        buf[n] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    unsafe { write(fd, buf[n..].as_ptr(), buf.len() - n) };
}

/// Async-signal-safe `0x`-prefixed hex write.
pub fn write_hex(fd: i32, v: u64) {
    let mut buf = [0u8; 18];
    let mut n = 0;
    put_hex(&mut buf, &mut n, v);
    unsafe { write(fd, buf.as_ptr(), n) };
}

/// The one `sigaction` call: a handler address and a flag word. `sa_mask` is left empty: cold
/// tracks the guest's mask itself.
fn install_sigaction(sig: i32, handler: usize, flags: i32) -> Result<(), String> {
    unsafe {
        let mut sa: libc_sigaction = std::mem::zeroed();
        sa.sa_sigaction = handler;
        sa.sa_flags = flags;
        if sigaction(sig, &sa, std::ptr::null_mut()) != 0 {
            return Err(format!("sigaction({sig}) failed: errno {}", last_errno()));
        }
    }
    Ok(())
}

/// Install `f` for `sig` on an alternate stack, so a guest with a broken sp still gets its handler
/// run.
fn install_handler(
    sig: i32,
    f: extern "C" fn(i32, *mut c_void, *mut c_void),
    flags: i32,
) -> Result<(), String> {
    install_altstack()?;
    install_sigaction(sig, f as usize, flags)
}

/// Give this thread its alternate stack, once. The stack is per thread, so this has to run on each
/// one, and it must not run twice: `sigaltstack` returns `EPERM` on the stack.
fn install_altstack() -> Result<(), String> {
    if ALTSTACK_SET.with(|s| s.get()) {
        return Ok(());
    }
    unsafe {
        let mut ss: stack_t = std::mem::zeroed();
        ss.ss_sp = ALTSTACK.with(|a| a.get() as *mut c_void);
        ss.ss_size = ALTSTACK_SIZE;
        ss.ss_flags = 0;
        if sigaltstack(&ss, std::ptr::null_mut()) != 0 {
            return Err(format!("sigaltstack failed: errno {}", last_errno()));
        }
    }
    ALTSTACK_SET.with(|s| s.set(true));
    Ok(())
}

/// Hand a trap off to the trampoline at `entry`: save the guest's register file, point the
/// interrupted context at `entry` and its stack. `false` means the nesting limit was hit.
pub fn tramp_enter(uc: *mut c_void, entry: usize) -> bool {
    let level = TRAMP_LEVEL.with(|l| l.get());
    if level >= TRAMP_DEPTH {
        return false;
    }
    TRAMP_LEVEL.with(|l| l.set(level + 1));
    TRAMP_SAVED.with(|s| unsafe {
        let slot = (*s.get()).0[level].as_mut_ptr();
        std::ptr::copy_nonoverlapping(uc as *const u8, slot, SAVED_UC_SIZE);
    });
    let base = TRAMP_STACKS.with(|s| s.get() as usize);
    uc_set(uc, UC_PC, entry as u64);
    uc_set(uc, UC_SP, (base + (level + 1) * TRAMP_STACK) as u64);
    true
}

/// The register file saved for the trampoline running now; valid between [`tramp_enter`] and
/// [`tramp_resume`].
pub fn tramp_saved() -> *mut c_void {
    let level = TRAMP_LEVEL.with(|l| l.get());
    assert!(level > 0, "tramp_saved with no trampoline live");
    TRAMP_SAVED.with(|s| unsafe { (*s.get()).0[level - 1].as_mut_ptr() as *mut c_void })
}

/// Put the guest back: copy the saved register file into the live context, in place, and clear the
/// exception syndrome. In place because the kernel reads the mcontext there.
pub fn tramp_resume(uc: *mut c_void) {
    let level = TRAMP_LEVEL.with(|l| l.get());
    assert!(level > 0, "tramp_resume with no trampoline live");
    TRAMP_LEVEL.with(|l| l.set(level - 1));
    TRAMP_SAVED.with(|s| unsafe {
        let slot = (*s.get()).0[level - 1].as_ptr();
        std::ptr::copy_nonoverlapping(slot.add(UC_MC), (uc as *mut u8).add(UC_MC), MCONTEXT_SIZE);
    });
    uc_set(uc, UC_FAR, 0);
    uc_set(uc, UC_ESR, 0);
}

/// Trap back to the handler so it can restore the guest. Never returns.
pub fn brk_resume() -> ! {
    unsafe {
        core::arch::asm!("brk #{imm}", imm = const crate::aarch64::BRK_RESUME, options(noreturn))
    }
}

/// Install `f` as the SIGTRAP handler (the guest's patched `brk` sites).
pub fn install_trap_handler(f: extern "C" fn(i32, *mut c_void, *mut c_void)) -> Result<(), String> {
    install_handler(SIGTRAP, f, SA_ONSTACK | SA_SIGINFO | SA_NODEFER)
}

/// True when the crash dump should be printed. Cached at install time: `debug_enabled()` is not
/// async-signal-safe.
static DEBUG_DUMP: AtomicBool = AtomicBool::new(false);

/// Install the SIGSEGV/SIGBUS handlers that turn a guest crash into an exit code. Idempotent, and
/// separate from `run_guest_body` so the loader can install it before the guest starts. Installed
/// unconditionally: the dump is the only opt-in part.
///
/// This is also what gives each *new* guest thread its alternate stack — do not drop the call from
/// `run_guest_body`.
pub fn install_crash_handlers() -> Result<(), String> {
    DEBUG_DUMP.store(dump_enabled(), Ordering::Relaxed);
    install_handler(SIGSEGV, segv_handler, SA_ONSTACK | SA_SIGINFO)?;
    install_handler(SIGBUS, segv_handler, SA_ONSTACK | SA_SIGINFO)?;
    Ok(())
}

/// Linux (asm-generic) signal numbers mapped to Darwin's, which disagree for most a guest
/// uses (`SIGUSR1` is 10 on Linux, 30 here). One table serves both directions; the signals
/// cold keeps for itself and `SIGKILL`/`SIGSTOP` are absent, so both lookups refuse them.
const SIGNAL_NUMBERS: [(u64, i32); 24] = [
    (1, 1),   // SIGHUP
    (2, 2),   // SIGINT
    (3, 3),   // SIGQUIT
    (4, 4),   // SIGILL
    (6, 6),   // SIGABRT
    (8, 8),   // SIGFPE
    (10, 30), // SIGUSR1
    (12, 31), // SIGUSR2
    (13, 13), // SIGPIPE
    (14, 14), // SIGALRM
    (15, 15), // SIGTERM
    (17, 20), // SIGCHLD
    (18, 19), // SIGCONT
    (20, 18), // SIGTSTP
    (21, 21), // SIGTTIN
    (22, 22), // SIGTTOU
    (23, 16), // SIGURG
    (24, 24), // SIGXCPU
    (25, 25), // SIGXFSZ
    (26, 26), // SIGVTALRM
    (27, 27), // SIGPROF
    (28, 28), // SIGWINCH
    (29, 23), // SIGIO
    (31, 12), // SIGSYS
];

/// The Darwin number for a Linux signal, or `None` for one cold refuses.
pub fn linux_to_darwin_signal(sig: u64) -> Option<i32> {
    SIGNAL_NUMBERS
        .iter()
        .find(|(linux, _)| *linux == sig)
        .map(|(_, darwin)| *darwin)
}

/// The Linux number for a signal the host delivered.
pub fn darwin_to_linux_signal(sig: i32) -> Option<u64> {
    SIGNAL_NUMBERS
        .iter()
        .find(|(_, darwin)| *darwin == sig)
        .map(|(linux, _)| *linux)
}

/// Install `f` for a signal the *guest* asked to catch. `SA_ONSTACK` so this shim runs on cold's
/// alternate stack, not the guest's, whose handler frame `deliver` builds just below its
/// interrupted sp. `SA_SIGINFO` because that is the only way Darwin passes the `ucontext`.
pub fn install_guest_signal(
    sig: i32,
    f: extern "C" fn(i32, *mut c_void, *mut c_void),
) -> Result<(), String> {
    install_sigaction(sig, f as usize, SA_ONSTACK | SA_SIGINFO)
}

/// Put `sig` back to the host's default action, which is what the guest's `SIG_DFL` means.
pub fn reset_signal(sig: i32) -> Result<(), String> {
    install_sigaction(sig, SIG_DFL, 0)
}

/// Deliver `sig` to this process, which is what the guest's `kill`/`tgkill` do. `raise(3)` rather
/// than `kill(getpid(), ...)`: it targets the calling thread, so delivery is immediate.
pub fn raise_signal(sig: i32) -> i32 {
    unsafe { raise(sig) }
}

/// Append `s` to `buf` at `n` (truncating at the end).
fn put_str(buf: &mut [u8], n: &mut usize, s: &str) {
    for &b in s.as_bytes() {
        if *n < buf.len() {
            buf[*n] = b;
            *n += 1;
        }
    }
}

/// Append `v` as decimal. Only used for register numbers in the crash dump.
fn put_dec(buf: &mut [u8], n: &mut usize, v: u64) {
    let mut tmp = [0u8; 20];
    let mut i = tmp.len();
    let mut v = v;
    loop {
        i -= 1;
        tmp[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    for &b in &tmp[i..] {
        if *n < buf.len() {
            buf[*n] = b;
            *n += 1;
        }
    }
}

/// Append `v` as `0x`-prefixed lowercase hex.
fn put_hex(buf: &mut [u8], n: &mut usize, v: u64) {
    put_str(buf, n, "0x");
    let mut started = false;
    for i in (0..16).rev() {
        let d = ((v >> (i * 4)) & 0xf) as u8;
        started |= d != 0;
        if started || i == 0 {
            let c = if d < 10 { b'0' + d } else { b'a' + d - 10 };
            if *n < buf.len() {
                buf[*n] = c;
                *n += 1;
            }
        }
    }
}

/// What the crash handler does about a fault on this thread. Split out so the lock-held branch can
/// be tested.
#[derive(PartialEq, Eq, Debug)]
pub(crate) enum CrashExit {
    /// Jump back to the frame that called the guest, which prints the report. [`jump_out`] exits
    /// instead if that frame is already gone.
    Report,
    /// Exit outright. A worker has no frame that leads back to the report, and Linux kills the
    /// whole process.
    Worker,
    /// Exit outright. A fault while holding the runtime lock cannot be reported: the guard dies
    /// with the frame.
    LockHeld,
}

/// The crash policy, from the two facts that decide it.
pub(crate) fn crash_exit() -> CrashExit {
    if JUMP_TARGET.with(|t| t.get()) == Some(JumpTarget::Thread) {
        CrashExit::Worker
    } else if crate::runtime::lock_held() {
        CrashExit::LockHeld
    } else {
        CrashExit::Report
    }
}

/// Crash handler: dump the registers under `COLD_DEBUG=1`, then leave the guest the same way its
/// own `_exit` does. Returning would re-execute the faulting instruction, so the handler always
/// leaves through [`crash_exit`]; the jump is safe because `HostMem` validates every guest pointer
/// before dereferencing it. Signal handlers must not allocate, so the dump formats into a static
/// buffer.
#[cfg(target_os = "macos")]
extern "C" fn segv_handler(sig: i32, _info: *mut c_void, uc: *mut c_void) {
    if DEBUG_DUMP.load(Ordering::Relaxed) {
        unsafe {
            let buf = BUF.with(|b| &mut *b.get());
            let mut n = 0usize;
            let rd = |off: usize| *((uc as *const u8).add(off) as *const u64);
            put_str(buf, &mut n, "[sig ");
            put_hex(buf, &mut n, sig as u64);
            put_str(buf, &mut n, "] pc=");
            put_hex(buf, &mut n, rd(UC_PC));
            put_str(buf, &mut n, " far=");
            put_hex(buf, &mut n, rd(UC_FAR));
            put_str(buf, &mut n, " sp=");
            put_hex(buf, &mut n, rd(UC_SP));
            put_str(buf, &mut n, " lr=");
            put_hex(buf, &mut n, rd(UC_LR));
            for i in 0..9 {
                put_str(buf, &mut n, if i == 0 { "\n  x0=" } else { " x" });
                if i > 0 {
                    put_dec(buf, &mut n, i as u64);
                    put_str(buf, &mut n, "=");
                }
                put_hex(buf, &mut n, rd(UC_X0 + 8 * i));
            }
            for i in [16usize, 17, 18, 19, 20, 29] {
                put_str(buf, &mut n, " x");
                put_dec(buf, &mut n, i as u64);
                put_str(buf, &mut n, "=");
                put_hex(buf, &mut n, rd(UC_X0 + 8 * i));
            }
            put_str(buf, &mut n, "\n");
            write(2, buf.as_ptr(), n);
        }
    }
    match crash_exit() {
        CrashExit::Report => jump_out(SIGNAL_BASE + sig),
        CrashExit::Worker => exit_now(SIGNAL_BASE + sig),
        // Say why there is no report: the exit code alone looks like an ordinary crash.
        CrashExit::LockHeld => {
            write_str(
                2,
                "error: fault while holding the runtime lock, so there is no report\n",
            );
            exit_now(SIGNAL_BASE + sig)
        }
    }
}

/// Darwin's `struct sigaction`: 16 bytes, with `sa_flags` at 12. `sigset_t` is one `u32` here, not
/// Linux's 128-byte array — get that wrong and every flag is silently dropped.
#[cfg(target_os = "macos")]
#[repr(C)]
pub struct libc_sigaction {
    pub sa_sigaction: usize,
    pub sa_mask: u32,
    pub sa_flags: i32,
}

/// Darwin's `stack_t`: `ss_size` before `ss_flags`, the opposite of Linux's order.
#[cfg(target_os = "macos")]
#[repr(C)]
pub struct stack_t {
    pub ss_sp: *mut c_void,
    pub ss_size: usize,
    pub ss_flags: i32,
}

/// The guest's exit code when the entry stub returned instead of exiting. A loader bug, so it must
/// not collide with 126 and 127.
const EXIT_GUEST_RETURNED: i32 = 125;

/// What a shell reports for a process killed by a signal, which is what a guest crash becomes.
pub const SIGNAL_BASE: i32 = 128;

/// Darwin's `sigjmp_buf`: 196 bytes, 4-byte aligned — `jmp_buf`'s 192 plus the saved-mask flag.
pub type SigJmpBuf = [u32; 49];

thread_local! {
    /// Where this thread's signal handler goes when the guest is finished: a handler cannot
    /// return to the loader, so it `siglongjmp`s back to `run_guest_body` (sig-variant so the
    /// mask is restored). Per thread: `siglongjmp` across threads is undefined.
    static JUMP: UnsafeCell<SigJmpBuf> = const { UnsafeCell::new([0; 49]) };

    /// The exit status the trap handler left `run_guest_body`'s frame with. One cell, so a stale
    /// flag cannot exist.
    static JUMP_EXIT: Cell<i32> = const { Cell::new(0) };

    /// Where this thread's signal handler goes when the guest is finished, or `None` when there is
    /// nowhere to go: the guest has not started, so the code becomes the process's own exit status.
    /// One cell rather than two flags that can disagree.
    static JUMP_TARGET: Cell<Option<JumpTarget>> = const { Cell::new(None) };
}

/// Where a jump out of a signal handler lands, which decides whether a crash can be reported.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum JumpTarget {
    /// `run_guest`'s frame, which returns to the report.
    Report,
    /// A worker's `child_entry` frame, which ends the thread. Linux kills the whole process.
    Thread,
}

/// Jump back to `run_guest_body` with `code`. Never returns. Async-signal-safe: nothing here
/// allocates.
pub fn jump_out(code: i32) -> ! {
    if JUMP_TARGET.with(|t| t.get()).is_none() {
        // No target: the guest has not started, so the code becomes the process's own exit status.
        exit_now(code)
    }
    JUMP_EXIT.with(|c| c.set(code));
    let buf = JUMP.with(|j| j.get() as *mut c_void);
    unsafe { siglongjmp(buf, 1) }
}

/// End the process without unwinding. A non-main thread has no frame that leads back to the report.
pub fn exit_now(code: i32) -> ! {
    unsafe { _exit(code) }
}

/// Run `f` — the guest's entry stub — and return the code the guest exited with.
///
/// The guest ends by calling `_exit`, which `translate` turns into `SysResult::Exit`; the trap
/// handler cannot return to the loader, so it jumps back here. `target` says what such a jump lands
/// on: `run_guest`'s frame leads to the report, a worker's does not.
pub fn run_guest_body(f: extern "C" fn(), target: JumpTarget) -> Result<i32, String> {
    install_crash_handlers()?;
    // `sigsetjmp` has to be called in *this* frame: `siglongjmp` restores the stack pointer it
    // saved.
    let buf = JUMP.with(|j| j.get() as *mut c_void);
    // SAFETY: the buffer is thread-local, so it outlives the jump.
    if unsafe { sigsetjmp(buf, 1) } == 0 {
        JUMP_TARGET.with(|t| t.set(Some(target)));
        f();
        // The guest returned instead of exiting, which is a loader bug.
        JUMP_TARGET.with(|t| t.set(None));
        Ok(EXIT_GUEST_RETURNED)
    } else {
        let code = JUMP_EXIT.with(|c| c.get());
        JUMP_TARGET.with(|t| t.set(None));
        Ok(code)
    }
}

/// Allocate `len` bytes of writable JIT memory. On arm64 macOS, `MAP_JIT` pages start RW; call
/// `mprotect_exec` after writing to flip them to RX. There is no "map at this address" variant: XNU
/// rejects `MAP_JIT|MAP_FIXED` with `EINVAL`.
pub fn mmap_rw_jit(len: usize) -> Result<usize, String> {
    // Same recipe as any arm64 JIT: clear the thread's write-protect before mapping.
    unsafe { pthread_jit_write_protect_np(0) };
    let p = unsafe {
        mmap(
            std::ptr::null_mut(),
            len,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANON | MAP_JIT,
            -1,
            0,
        )
    };
    if p == MAP_FAILED {
        return Err("mmap(MAP_JIT) failed".into());
    }
    Ok(p as usize)
}

/// Plain anonymous RW mapping (for the guest stack; no JIT needed).
pub fn mmap_rw(len: usize) -> Result<usize, String> {
    let p = unsafe {
        mmap(
            std::ptr::null_mut(),
            len,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANON,
            -1,
            0,
        )
    };
    if p == MAP_FAILED {
        return Err("mmap(RW) failed".into());
    }
    Ok(p as usize)
}

// ---------------------------------------------------------------------------
// The guest's view of the host: memory mappings and file descriptors.
//
// Every one of these returns the host's `errno`; `runtime.rs` turns Darwin's into Linux's.
// ---------------------------------------------------------------------------

/// `mmap` at `addr` (0 for "anywhere") with Darwin `prot`/`flags`.
pub fn mmap_at(addr: u64, len: usize, prot: i32, flags: i32) -> Result<u64, i32> {
    let p = unsafe { mmap(addr as *mut c_void, len, prot, flags, -1, 0) };
    if p == MAP_FAILED {
        return Err(last_errno());
    }
    Ok(p as u64)
}

/// `mmap` of file `fd` at offset `off` — a real file-backed mapping, so `MAP_SHARED` writes reach the file.
pub fn mmap_file_at(
    addr: u64,
    len: usize,
    prot: i32,
    flags: i32,
    fd: i32,
    off: u64,
) -> Result<u64, i32> {
    let p = unsafe { mmap(addr as *mut c_void, len, prot, flags, fd, off as i64) };
    if p == MAP_FAILED {
        return Err(last_errno());
    }
    Ok(p as u64)
}

pub fn munmap_range(addr: u64, len: usize) -> Result<(), i32> {
    if unsafe { munmap(addr as *mut c_void, len) } != 0 {
        return Err(last_errno());
    }
    Ok(())
}

// Darwin's `madvise` advice numbers (XNU <sys/mman.h>). They agree with Linux's through
// `MADV_DONTNEED` and diverge at `MADV_FREE`: 5 here, 8 on Linux, and a different meaning.
pub const MADV_NORMAL: i32 = 0;
pub const MADV_RANDOM: i32 = 1;
pub const MADV_SEQUENTIAL: i32 = 2;
pub const MADV_WILLNEED: i32 = 3;
pub const MADV_DONTNEED: i32 = 4;
pub const MADV_FREE: i32 = 5;

/// The host's `madvise`. The advice is already translated from Linux's numbering.
pub fn madvise_range(addr: u64, len: usize, advice: i32) -> Result<(), i32> {
    // A raw Linux number would be silently wrong: Linux's `MADV_FREE` (8) is Darwin's
    // `MADV_FREE_REUSE`.
    debug_assert!(
        matches!(
            advice,
            MADV_NORMAL | MADV_RANDOM | MADV_SEQUENTIAL | MADV_WILLNEED | MADV_DONTNEED | MADV_FREE
        ),
        "madvise advice {advice} was not translated from Linux's numbering"
    );
    if unsafe { madvise(addr as *mut c_void, len, advice) } != 0 {
        return Err(last_errno());
    }
    Ok(())
}

pub fn mprotect_range(addr: u64, len: usize, prot: i32) -> Result<(), i32> {
    if unsafe { mprotect(addr as *mut c_void, len, prot) } != 0 {
        return Err(last_errno());
    }
    Ok(())
}

/// `openat` with a NUL-terminated `path` (the terminator is the caller's).
pub fn open_at(dirfd: i32, path: &[u8], flags: i32, mode: i32) -> Result<i32, i32> {
    let fd = unsafe { openat(dirfd, path.as_ptr(), flags, mode) };
    if fd < 0 {
        return Err(last_errno());
    }
    Ok(fd)
}

/// The first `buf.len()` bytes of a file, for a magic-number check.
pub fn read_at_path(path: &[u8], buf: &mut [u8]) -> Result<(), i32> {
    let fd = open_at(AT_FDCWD, path, O_RDONLY, 0)?;
    let got = read_fd(fd, buf);
    let _ = close_fd(fd);
    match got {
        Ok(n) if n == buf.len() => Ok(()),
        Ok(_) => Err(22),
        Err(e) => Err(e),
    }
}

/// Darwin's `struct iovec` (`{ void *iov_base; size_t iov_len; }`), for `readv`/`writev`.
#[repr(C)]
struct DarwinIovec {
    base: *mut c_void,
    len: usize,
}

pub fn read_fd(fd: i32, buf: &mut [u8]) -> Result<usize, i32> {
    let n = unsafe { read(fd, buf.as_mut_ptr(), buf.len()) };
    if n < 0 {
        return Err(last_errno());
    }
    Ok(n as usize)
}

pub fn write_fd(fd: i32, buf: &[u8]) -> Result<usize, i32> {
    let n = unsafe { write(fd, buf.as_ptr(), buf.len()) };
    if n < 0 {
        return Err(last_errno());
    }
    Ok(n as usize)
}

/// One vectored host `read`: the bytes land in each buffer in order, as Linux `readv` does.
pub fn readv_fd(fd: i32, bufs: &mut [&mut [u8]]) -> Result<usize, i32> {
    let iov: Vec<DarwinIovec> = bufs
        .iter_mut()
        .map(|b| DarwinIovec {
            base: b.as_mut_ptr() as *mut c_void,
            len: b.len(),
        })
        .collect();
    let n = unsafe { readv(fd, iov.as_ptr(), iov.len() as i32) };
    if n < 0 {
        return Err(last_errno());
    }
    Ok(n as usize)
}

/// One vectored host `write`, as Linux `writev` does.
pub fn writev_fd(fd: i32, bufs: &[&[u8]]) -> Result<usize, i32> {
    let iov: Vec<DarwinIovec> = bufs
        .iter()
        .map(|b| DarwinIovec {
            base: b.as_ptr() as *mut c_void,
            len: b.len(),
        })
        .collect();
    let n = unsafe { writev(fd, iov.as_ptr(), iov.len() as i32) };
    if n < 0 {
        return Err(last_errno());
    }
    Ok(n as usize)
}

pub fn close_fd(fd: i32) -> Result<(), i32> {
    if unsafe { close(fd) } != 0 {
        return Err(last_errno());
    }
    Ok(())
}

pub fn lseek_fd(fd: i32, off: i64, whence: i32) -> Result<i64, i32> {
    let r = unsafe { lseek(fd, off, whence) };
    if r < 0 {
        return Err(last_errno());
    }
    Ok(r)
}

/// Read a whole directory and serialise it as Linux `struct linux_dirent64` records. The whole
/// listing is read at once: `readdir` needs a live `DIR *` per guest descriptor.
pub fn read_dir(fd: i32) -> Result<Vec<u8>, i32> {
    // `fdopendir` takes ownership of its descriptor, so it gets a copy.
    let copy = dup_fd(fd)?;
    let dir = unsafe { fdopendir(copy) };
    if dir.is_null() {
        let e = last_errno();
        let _ = close_fd(copy);
        return Err(e);
    }
    let mut out = Vec::new();
    loop {
        let ent = unsafe { readdir(dir) };
        if ent.is_null() {
            break;
        }
        let ent = unsafe { &*ent };
        let namlen = ent.d_namlen as usize;
        if namlen == 0 || namlen > 255 {
            continue;
        }
        // 19 bytes of header, the name, a NUL, then padding to 8.
        let reclen = (LINUX_DIRENT_HDR + namlen + 1 + 7) & !7;
        let at = out.len();
        out.resize(at + reclen, 0);
        out[at..at + 8].copy_from_slice(&ent.d_ino.to_le_bytes());
        // `d_off` is the offset of the *next* record, as Linux puts there.
        out[at + 8..at + 16].copy_from_slice(&((at + reclen) as i64).to_le_bytes());
        out[at + 16..at + 18].copy_from_slice(&(reclen as u16).to_le_bytes());
        // `d_type`'s values are identical on both systems.
        out[at + 18] = ent.d_type;
        out[at + LINUX_DIRENT_HDR..at + LINUX_DIRENT_HDR + namlen]
            .copy_from_slice(&ent.d_name[..namlen]);
    }
    // `closedir` closes the descriptor `fdopendir` took.
    unsafe { closedir(dir) };
    Ok(out)
}

pub fn readlink_at(dirfd: i32, path: &[u8], buf: &mut [u8]) -> Result<usize, i32> {
    let n = unsafe { readlinkat(dirfd, path.as_ptr(), buf.as_mut_ptr(), buf.len()) };
    if n < 0 {
        return Err(last_errno());
    }
    Ok(n as usize)
}

/// The host's working directory, without the NUL.
pub fn getcwd_host(buf: &mut [u8]) -> Result<usize, i32> {
    if unsafe { getcwd(buf.as_mut_ptr(), buf.len()) }.is_null() {
        return Err(last_errno());
    }
    Ok(buf.iter().position(|&b| b == 0).unwrap_or(buf.len()))
}

/// Darwin's `struct rlimit` is two `rlim_t`s, the same shape as Linux's.
pub fn getrlimit_host(resource: i32) -> Result<(u64, u64), i32> {
    let mut rl = [0u64; 2];
    if unsafe { getrlimit(resource, rl.as_mut_ptr() as *mut c_void) } != 0 {
        return Err(last_errno());
    }
    Ok((rl[0], rl[1]))
}

/// Fill `buf` from the host's entropy source. `getentropy` takes at most 256 bytes per call.
pub fn getentropy_buf(buf: &mut [u8]) -> Result<(), i32> {
    for chunk in buf.chunks_mut(256) {
        if unsafe { getentropy(chunk.as_mut_ptr() as *mut c_void, chunk.len()) } != 0 {
            return Err(last_errno());
        }
    }
    Ok(())
}

pub fn fcntl_fd(fd: i32, cmd: i32, arg: i32) -> Result<i32, i32> {
    let r = unsafe { fcntl(fd, cmd, arg) };
    if r < 0 {
        return Err(last_errno());
    }
    Ok(r)
}

pub fn dup_fd(fd: i32) -> Result<i32, i32> {
    let r = unsafe { dup(fd) };
    if r < 0 {
        return Err(last_errno());
    }
    Ok(r)
}

/// `dup2(old, new)`: place `old` at host descriptor `new`, for a host-native exec.
pub fn dup2_fd(old: i32, new: i32) -> Result<(), i32> {
    if unsafe { dup2(old, new) } < 0 {
        return Err(last_errno());
    }
    Ok(())
}

pub fn fstat_fd(fd: i32) -> Result<DarwinStat, i32> {
    let mut st: DarwinStat = unsafe { std::mem::zeroed() };
    if unsafe { fstat(fd, &mut st as *mut DarwinStat as *mut c_void) } != 0 {
        return Err(last_errno());
    }
    Ok(st)
}

pub fn fstatat_path(dirfd: i32, path: &[u8]) -> Result<DarwinStat, i32> {
    fstatat_path_flags(dirfd, path, 0)
}

/// The same, with Darwin's `AT_*` flags — `AT_SYMLINK_NOFOLLOW` makes it an `lstat`.
pub fn fstatat_path_flags(dirfd: i32, path: &[u8], flags: i32) -> Result<DarwinStat, i32> {
    let mut st: DarwinStat = unsafe { std::mem::zeroed() };
    if unsafe {
        fstatat(
            dirfd,
            path.as_ptr(),
            &mut st as *mut DarwinStat as *mut c_void,
            flags,
        )
    } != 0
    {
        return Err(last_errno());
    }
    Ok(st)
}

/// The path-taking calls that only need a `Result<(), i32>`. Each takes a NUL-terminated `path`.
macro_rules! path_op {
    ($name:ident, $f:ident, ($($arg:ident: $ty:ty),*)) => {
        pub fn $name(dirfd: i32, path: &[u8], $($arg: $ty),*) -> Result<(), i32> {
            if unsafe { $f(dirfd, path.as_ptr(), $($arg),*) } != 0 {
                return Err(last_errno());
            }
            Ok(())
        }
    };
}

path_op!(mkdir_at, mkdirat, (mode: u16));
path_op!(mknod_at, mknodat, (mode: u16, dev: i32));
path_op!(unlink_at, unlinkat, (flag: i32));
path_op!(fchmodat_path, fchmodat, (mode: u16, flag: i32));
path_op!(fchownat_path, fchownat, (uid: u32, gid: u32, flag: i32));
path_op!(faccessat_path, faccessat, (amode: i32, flag: i32));

pub fn rename_at(fromfd: i32, from: &[u8], tofd: i32, to: &[u8]) -> Result<(), i32> {
    if unsafe { renameat(fromfd, from.as_ptr(), tofd, to.as_ptr()) } != 0 {
        return Err(last_errno());
    }
    Ok(())
}

pub fn symlink_at(target: &[u8], dirfd: i32, path: &[u8]) -> Result<(), i32> {
    if unsafe { symlinkat(target.as_ptr(), dirfd, path.as_ptr()) } != 0 {
        return Err(last_errno());
    }
    Ok(())
}

pub fn link_at(fromfd: i32, from: &[u8], tofd: i32, to: &[u8], flag: i32) -> Result<(), i32> {
    if unsafe { linkat(fromfd, from.as_ptr(), tofd, to.as_ptr(), flag) } != 0 {
        return Err(last_errno());
    }
    Ok(())
}

pub fn utimensat_path(
    dirfd: i32,
    path: &[u8],
    times: &[Timespec; 2],
    flag: i32,
) -> Result<(), i32> {
    if unsafe { utimensat(dirfd, path.as_ptr(), times.as_ptr(), flag) } != 0 {
        return Err(last_errno());
    }
    Ok(())
}

/// `utimensat` with a null `times`, which means "both to now".
pub fn utimensat_now(dirfd: i32, path: &[u8], flag: i32) -> Result<(), i32> {
    if unsafe { utimensat(dirfd, path.as_ptr(), std::ptr::null(), flag) } != 0 {
        return Err(last_errno());
    }
    Ok(())
}

pub fn chdir_path(path: &[u8]) -> Result<(), i32> {
    if unsafe { chdir(path.as_ptr()) } != 0 {
        return Err(last_errno());
    }
    Ok(())
}

pub fn fchdir_fd(fd: i32) -> Result<(), i32> {
    if unsafe { fchdir(fd) } != 0 {
        return Err(last_errno());
    }
    Ok(())
}

pub fn fchmod_fd(fd: i32, mode: u16) -> Result<(), i32> {
    if unsafe { fchmod(fd, mode) } != 0 {
        return Err(last_errno());
    }
    Ok(())
}

pub fn fchown_fd(fd: i32, uid: u32, gid: u32) -> Result<(), i32> {
    if unsafe { fchown(fd, uid, gid) } != 0 {
        return Err(last_errno());
    }
    Ok(())
}

pub fn ftruncate_fd(fd: i32, len: i64) -> Result<(), i32> {
    if unsafe { ftruncate(fd, len) } != 0 {
        return Err(last_errno());
    }
    Ok(())
}

pub fn fsync_fd(fd: i32) -> Result<(), i32> {
    if unsafe { fsync(fd) } != 0 {
        return Err(last_errno());
    }
    Ok(())
}

pub fn pread_fd(fd: i32, buf: &mut [u8], off: i64) -> Result<usize, i32> {
    let n = unsafe { pread(fd, buf.as_mut_ptr(), buf.len(), off) };
    if n < 0 {
        return Err(last_errno());
    }
    Ok(n as usize)
}

pub fn pwrite_fd(fd: i32, buf: &[u8], off: i64) -> Result<usize, i32> {
    let n = unsafe { pwrite(fd, buf.as_ptr(), buf.len(), off) };
    if n < 0 {
        return Err(last_errno());
    }
    Ok(n as usize)
}

/// A host pipe. Darwin has no `pipe2`, so the flags are applied afterwards.
pub fn pipe_pair() -> Result<(i32, i32), i32> {
    let mut fds = [0i32; 2];
    if unsafe { pipe(fds.as_mut_ptr()) } != 0 {
        return Err(last_errno());
    }
    Ok((fds[0], fds[1]))
}

pub fn poll_fds(fds: &mut [DarwinPollFd], timeout_ms: i32) -> Result<usize, i32> {
    let n = unsafe { poll(fds.as_mut_ptr(), fds.len() as u32, timeout_ms) };
    if n < 0 {
        return Err(last_errno());
    }
    Ok(n as usize)
}

/// Sleep for `req`. On `EINTR` the error carries the time left, for the guest's `rem`.
pub fn nanosleep_for(req: &Timespec) -> Result<(), Timespec> {
    let mut rem = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if unsafe { nanosleep(req, &mut rem) } != 0 {
        return Err(rem);
    }
    Ok(())
}

/// `struct timeval` is `{ i64 tv_sec; i32 tv_usec; i32 pad; }` on Darwin, `{ i64; i64 }` on Linux:
/// the same 16 bytes.
pub fn gettimeofday_host() -> Result<(i64, i64), i32> {
    let mut tv = [0i64; 2];
    if unsafe { gettimeofday(tv.as_mut_ptr() as *mut c_void, std::ptr::null_mut()) } != 0 {
        return Err(last_errno());
    }
    Ok((tv[0], tv[1] & 0xffff_ffff))
}

/// `times` returns the tick count since boot and fills four 8-byte `clock_t`s.
pub fn times_host() -> Result<(i64, [i64; 4]), i32> {
    let mut tms = [0i64; 4];
    let ticks = unsafe { times(tms.as_mut_ptr() as *mut c_void) };
    if ticks < 0 {
        return Err(last_errno());
    }
    Ok((ticks, tms))
}

// Darwin's `wait4` option bits. `WNOHANG` and `WUNTRACED` agree with Linux's; `WCONTINUED` does
// not.
pub const WNOHANG: i32 = 0x1;
pub const WUNTRACED: i32 = 0x2;
pub const WCONTINUED: i32 = 0x10;

/// `wait4`. `status` is the raw `wstatus`, encoded the same on both systems; `usage` is the guest's
/// 144-byte `struct rusage`.
pub fn wait4_host(
    pid: i32,
    status: &mut i32,
    options: i32,
    usage: Option<&mut [i64; 18]>,
) -> Result<i32, i32> {
    let usage_ptr = match usage {
        Some(ru) => ru.as_mut_ptr() as *mut c_void,
        None => std::ptr::null_mut(),
    };
    let r = unsafe { wait4(pid, status, options, usage_ptr) };
    if r < 0 {
        return Err(last_errno());
    }
    Ok(r)
}

/// `struct rusage` has the same 16 fields in the same order on both systems, except `ru_maxrss`:
/// KiB vs bytes.
pub fn getrusage_host(who: i32) -> Result<[i64; 18], i32> {
    let mut ru = [0i64; 18];
    if unsafe { getrusage(who, ru.as_mut_ptr() as *mut c_void) } != 0 {
        return Err(last_errno());
    }
    Ok(ru)
}

/// Darwin's `struct statfs` is 2168 bytes and Linux's 120, in a different order, so this pulls out
/// the handful the guest's has.
pub fn statfs_path(path: &[u8]) -> Result<DarwinStatFs, i32> {
    let mut raw = [0u8; DARWIN_STATFS_SIZE];
    if unsafe { statfs(path.as_ptr(), raw.as_mut_ptr() as *mut c_void) } != 0 {
        return Err(last_errno());
    }
    Ok(DarwinStatFs::from_raw(&raw))
}

pub fn fstatfs_fd(fd: i32) -> Result<DarwinStatFs, i32> {
    let mut raw = [0u8; DARWIN_STATFS_SIZE];
    if unsafe { fstatfs(fd, raw.as_mut_ptr() as *mut c_void) } != 0 {
        return Err(last_errno());
    }
    Ok(DarwinStatFs::from_raw(&raw))
}

/// Darwin's `struct statfs` is 2168 bytes; only the first 72 are read here.
pub const DARWIN_STATFS_SIZE: usize = 2168;

/// The fields of Darwin's `struct statfs` that Linux's also has.
pub struct DarwinStatFs {
    pub bsize: u64,
    pub blocks: u64,
    pub bfree: u64,
    pub bavail: u64,
    pub files: u64,
    pub ffree: u64,
    pub fsid: [i32; 2],
    pub namelen: u64,
}

impl DarwinStatFs {
    fn from_raw(raw: &[u8; DARWIN_STATFS_SIZE]) -> Self {
        let u32_at = |o: usize| u32::from_ne_bytes(raw[o..o + 4].try_into().unwrap());
        let u64_at = |o: usize| u64::from_ne_bytes(raw[o..o + 8].try_into().unwrap());
        DarwinStatFs {
            bsize: u32_at(0) as u64,
            blocks: u64_at(8),
            bfree: u64_at(16),
            bavail: u64_at(24),
            files: u64_at(32),
            ffree: u64_at(40),
            fsid: [u32_at(48) as i32, u32_at(52) as i32],
            // Darwin has no `f_namelen`; 255 is the longest name its filesystems allow.
            namelen: 255,
        }
    }
}

/// Seconds since boot, from `sysctl KERN_BOOTTIME`.
pub fn uptime_secs() -> Result<u64, i32> {
    let mut name = [1i32, 21]; // CTL_KERN, KERN_BOOTTIME
    let mut tv = [0i64; 2];
    let mut len = std::mem::size_of::<[i64; 2]>();
    if unsafe {
        sysctl(
            name.as_mut_ptr(),
            2,
            tv.as_mut_ptr() as *mut c_void,
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    } != 0
    {
        return Err(last_errno());
    }
    let mut ts = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    unsafe { clock_gettime(CLOCK_REALTIME, &mut ts) };
    Ok((ts.tv_sec - tv[0]).max(0) as u64)
}

/// Total physical memory, from `sysctl HW_MEMSIZE`.
pub fn total_memory() -> Result<u64, i32> {
    let mut name = [6i32, 24]; // CTL_HW, HW_MEMSIZE
    let mut mem: u64 = 0;
    let mut len = std::mem::size_of::<u64>();
    if unsafe {
        sysctl(
            name.as_mut_ptr(),
            2,
            &mut mem as *mut u64 as *mut c_void,
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    } != 0
    {
        return Err(last_errno());
    }
    Ok(mem)
}

/// The 1/5/15-minute load averages.
pub fn load_averages() -> [u64; 3] {
    let mut avg = [0f64; 3];
    let n = unsafe { getloadavg(avg.as_mut_ptr(), 3) };
    let mut out = [0u64; 3];
    for i in 0..(n.max(0) as usize).min(3) {
        out[i] = (avg[i] * 65536.0) as u64;
    }
    out
}

/// The number of online CPUs, which is what `sched_getaffinity` reports.
pub fn online_cpus() -> u64 {
    // `_SC_NPROCESSORS_ONLN` is 58 on Darwin.
    let n = unsafe { sysconf(58) };
    if n < 1 {
        1
    } else {
        n as u64
    }
}

pub fn umask_host(mask: u16) -> u16 {
    unsafe { umask(mask) }
}

pub fn ppid() -> u64 {
    unsafe { getppid() as u64 }
}

pub fn pgrp() -> u64 {
    unsafe { getpgrp() as u64 }
}

pub fn pgid(pid: i32) -> Result<u64, i32> {
    let r = unsafe { getpgid(pid) };
    if r < 0 {
        return Err(last_errno());
    }
    Ok(r as u64)
}

pub fn sid(pid: i32) -> Result<u64, i32> {
    let r = unsafe { getsid(pid) };
    if r < 0 {
        return Err(last_errno());
    }
    Ok(r as u64)
}

pub fn setsid_host() -> Result<u64, i32> {
    let r = unsafe { setsid() };
    if r < 0 {
        return Err(last_errno());
    }
    Ok(r as u64)
}

/// Darwin's request numbers for the `ioctl`s cold forwards. Measured, not guessed: Linux and Darwin
/// share no value here, and neither side `_IOC`-encodes these requests.
pub const TIOCGETA: u64 = 0x40487413;
/// The three `TCSETS` spellings: set now, drain output first, drain and flush input.
pub const TIOCSETA: u64 = 0x80487414;
pub const TIOCSETAW: u64 = 0x80487415;
pub const TIOCSETAF: u64 = 0x80487416;
pub const TIOCGWINSZ: u64 = 0x40087468;
pub const FIONREAD: u64 = 0x4004667f;
pub const FIONBIO: u64 = 0x8004667e;
pub const FIOCLEX: u64 = 0x20006601;
pub const FIONCLEX: u64 = 0x20006602;

/// Darwin arm64's `struct termios`: 72 bytes. `tcflag_t`/`speed_t` are 8-byte here (4-byte on
/// Linux), `NCCS` is 20 (32 there), and there is no `c_line` field.
pub const DARWIN_NCCS: usize = 20;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct DarwinTermios {
    pub c_iflag: u64,
    pub c_oflag: u64,
    pub c_cflag: u64,
    pub c_lflag: u64,
    pub c_cc: [u8; DARWIN_NCCS],
    pub c_ispeed: u64,
    pub c_ospeed: u64,
}

/// `ioctl(fd, TIOCGETA, ...)`: the host's terminal attributes.
pub fn tcgeta_fd(fd: i32) -> Result<DarwinTermios, i32> {
    let mut t: DarwinTermios = unsafe { std::mem::zeroed() };
    if unsafe { ioctl(fd, TIOCGETA, &mut t as *mut DarwinTermios as *mut c_void) } != 0 {
        return Err(last_errno());
    }
    Ok(t)
}

/// `ioctl(fd, TIOCSETA/TIOCSETAW/TIOCSETAF, ...)`: set the host's terminal attributes.
pub fn tcseta_fd(fd: i32, request: u64, t: &DarwinTermios) -> Result<(), i32> {
    if unsafe { ioctl(fd, request, t as *const DarwinTermios as *mut c_void) } != 0 {
        return Err(last_errno());
    }
    Ok(())
}

/// Darwin's xattr `options` bits. Linux's `XATTR_CREATE`/`XATTR_REPLACE` are 1/2; the `l*`
/// syscalls become `XATTR_NOFOLLOW` instead of taking a flag.
pub const XATTR_NOFOLLOW: i32 = 0x1;
pub const XATTR_CREATE: i32 = 0x2;
pub const XATTR_REPLACE: i32 = 0x4;
/// Linux has no `position` argument; Darwin's must be 0.
pub const XATTR_POSITION: u32 = 0;

/// The xattr calls, each with the Linux-side `nofollow` already folded into `options`.
/// `path`/`name` are NUL-terminated; `value`/`list` are raw buffers of `size` bytes. An empty
/// buffer is passed as NULL: Darwin's `getxattr` answers a size query only with a NULL
/// pointer (a non-NULL zero-size buffer is ERANGE there), and `listxattr` returns the needed
/// length for either.
fn xattr_buf(buf: &mut [u8]) -> (*mut u8, usize) {
    if buf.is_empty() {
        (std::ptr::null_mut(), 0)
    } else {
        (buf.as_mut_ptr(), buf.len())
    }
}

pub fn getxattr_path(
    path: &[u8],
    name: &[u8],
    value: &mut [u8],
    options: i32,
) -> Result<usize, i32> {
    let (ptr, len) = xattr_buf(value);
    let r = unsafe {
        getxattr(
            path.as_ptr(),
            name.as_ptr(),
            ptr,
            len,
            XATTR_POSITION,
            options,
        )
    };
    if r < 0 {
        return Err(last_errno());
    }
    Ok(r as usize)
}

pub fn fgetxattr_fd(fd: i32, name: &[u8], value: &mut [u8], options: i32) -> Result<usize, i32> {
    let (ptr, len) = xattr_buf(value);
    let r = unsafe { fgetxattr(fd, name.as_ptr(), ptr, len, XATTR_POSITION, options) };
    if r < 0 {
        return Err(last_errno());
    }
    Ok(r as usize)
}

pub fn setxattr_path(path: &[u8], name: &[u8], value: &[u8], options: i32) -> Result<(), i32> {
    if unsafe {
        setxattr(
            path.as_ptr(),
            name.as_ptr(),
            value.as_ptr(),
            value.len(),
            XATTR_POSITION,
            options,
        )
    } != 0
    {
        return Err(last_errno());
    }
    Ok(())
}

pub fn fsetxattr_fd(fd: i32, name: &[u8], value: &[u8], options: i32) -> Result<(), i32> {
    if unsafe {
        fsetxattr(
            fd,
            name.as_ptr(),
            value.as_ptr(),
            value.len(),
            XATTR_POSITION,
            options,
        )
    } != 0
    {
        return Err(last_errno());
    }
    Ok(())
}

pub fn removexattr_path(path: &[u8], name: &[u8], options: i32) -> Result<(), i32> {
    if unsafe { removexattr(path.as_ptr(), name.as_ptr(), options) } != 0 {
        return Err(last_errno());
    }
    Ok(())
}

pub fn fremovexattr_fd(fd: i32, name: &[u8], options: i32) -> Result<(), i32> {
    if unsafe { fremovexattr(fd, name.as_ptr(), options) } != 0 {
        return Err(last_errno());
    }
    Ok(())
}

pub fn listxattr_path(path: &[u8], list: &mut [u8], options: i32) -> Result<usize, i32> {
    let (ptr, len) = xattr_buf(list);
    let r = unsafe { listxattr(path.as_ptr(), ptr, len, options) };
    if r < 0 {
        return Err(last_errno());
    }
    Ok(r as usize)
}

pub fn flistxattr_fd(fd: i32, list: &mut [u8], options: i32) -> Result<usize, i32> {
    let (ptr, len) = xattr_buf(list);
    let r = unsafe { flistxattr(fd, ptr, len, options) };
    if r < 0 {
        return Err(last_errno());
    }
    Ok(r as usize)
}

/// `ioctl` with an argument buffer, or `None` for a request that takes none. The buffer *is* the
/// argument, not a pointer to it: `FIONBIO` takes an `int`, `TIOCGWINSZ` a `winsize`.
pub fn ioctl_fd(fd: i32, request: u64, arg: Option<&mut [u8]>) -> Result<i32, i32> {
    let ptr = match arg {
        Some(buf) => buf.as_mut_ptr() as *mut c_void,
        None => std::ptr::null_mut(),
    };
    let r = unsafe { ioctl(fd, request, ptr) };
    if r < 0 {
        return Err(last_errno());
    }
    Ok(r)
}

/// The host process's identity, which is what the guest is told it has: a made-up number would make
/// the guest disagree with the filesystem it is reading. All five are async-signal-safe.
pub fn pid() -> u64 {
    unsafe { getpid() as u64 }
}

/// `fork(2)`. The child gets a copy of the whole address space. Called with the runtime lock
/// dropped.
pub fn fork_host() -> i32 {
    unsafe { fork() }
}

/// `execve(2)` with an explicit environment. Returns the errno; on success it does not return at
/// all. A string with an interior NUL cannot be passed to the kernel, and the guest cannot produce
/// one, so a failure here is cold's own bug.
pub fn execv(path: &std::path::Path, argv: &[String], envp: &[String]) -> i32 {
    use std::ffi::CString;
    let c_path = match CString::new(path.as_os_str().as_bytes()) {
        Ok(c) => c,
        // Darwin's EINVAL. Unreachable: a path with an interior NUL is not a path.
        Err(_) => return 22,
    };
    let c_argv: Vec<CString> = argv
        .iter()
        .map(|s| CString::new(s.as_str()).unwrap_or_default())
        .collect();
    let c_envp: Vec<CString> = envp
        .iter()
        .map(|s| CString::new(s.as_str()).unwrap_or_default())
        .collect();
    let mut argv_ptrs: Vec<*const u8> = c_argv.iter().map(|c| c.as_ptr() as *const u8).collect();
    argv_ptrs.push(std::ptr::null());
    let mut envp_ptrs: Vec<*const u8> = c_envp.iter().map(|c| c.as_ptr() as *const u8).collect();
    envp_ptrs.push(std::ptr::null());
    unsafe {
        execve(
            c_path.as_ptr() as *const u8,
            argv_ptrs.as_ptr(),
            envp_ptrs.as_ptr(),
        )
    };
    last_errno()
}

pub fn uid() -> u64 {
    unsafe { getuid() as u64 }
}

pub fn euid() -> u64 {
    unsafe { geteuid() as u64 }
}

pub fn gid() -> u64 {
    unsafe { getgid() as u64 }
}

pub fn egid() -> u64 {
    unsafe { getegid() as u64 }
}

/// A host thread cold created for a guest thread. A newtype rather than a bare `usize`: `pthread_t`
/// is a pointer, and casting an arbitrary integer to one is unsound.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HostThread(usize);

/// Create a host thread and return its handle. Not async-signal-safe, which is why `clone` leaves
/// the trap handler before calling this.
///
/// # Safety
///
/// `arg` is handed to `start` unchanged: it must outlive the thread, and `start` must take
/// ownership of it.
pub unsafe fn spawn_host_thread(
    start: extern "C" fn(*mut c_void) -> *mut c_void,
    arg: *mut c_void,
) -> Result<HostThread, i32> {
    let mut handle: *mut c_void = std::ptr::null_mut();
    let rc = unsafe { pthread_create(&mut handle, std::ptr::null(), start, arg) };
    if rc == 0 {
        let handle = HostThread(handle as usize);
        detach_host_thread(handle);
        Ok(handle)
    } else {
        Err(rc)
    }
}

/// Detach a host thread so the host reclaims it when it exits. Guest threads are joined
/// through the guest's `clear_child_tid` word + futex, and cold reaps its bookkeeping when
/// the thread exits, so no one ever `pthread_join`s the handle.
pub fn detach_host_thread(handle: HostThread) {
    unsafe { pthread_detach(handle.0 as *mut c_void) };
}

/// Send `sig` to a host thread, which is how `tgkill` reaches a guest thread other than the caller.
pub fn signal_host_thread(handle: HostThread, sig: i32) -> Result<(), i32> {
    let rc = unsafe { pthread_kill(handle.0 as *mut c_void, sig) };
    if rc == 0 {
        Ok(())
    } else {
        Err(rc)
    }
}

/// The calling host thread's own handle, so the main guest thread is addressable by `tgkill`.
pub fn current_host_thread() -> HostThread {
    HostThread(unsafe { pthread_self() } as usize)
}

/// Darwin's `struct stat` on arm64: 144 bytes, with `st_birthtimespec` between the change time and
/// the size. The guest's is a different shape (128 bytes), so `runtime.rs` rebuilds it.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DarwinStat {
    pub st_dev: i32,
    pub st_mode: u16,
    pub st_nlink: u16,
    pub st_ino: u64,
    pub st_uid: u32,
    pub st_gid: u32,
    pub st_rdev: i32,
    pub st_atimespec: Timespec,
    pub st_mtimespec: Timespec,
    pub st_ctimespec: Timespec,
    pub st_birthtimespec: Timespec,
    pub st_size: i64,
    pub st_blocks: i64,
    pub st_blksize: i32,
    pub st_flags: u32,
    pub st_gen: u32,
    pub st_lspare: i32,
    pub st_qspare: [i64; 2],
}

/// Darwin's `S_IFMT` and the file types the guest's `st_mode` needs.
pub const S_IFMT: u16 = 0o170000;
pub const S_IFREG: u16 = 0o100000;
pub const S_IFDIR: u16 = 0o040000;
pub const S_IFCHR: u16 = 0o020000;
pub const S_IFBLK: u16 = 0o060000;
pub const S_IFIFO: u16 = 0o010000;
pub const S_IFLNK: u16 = 0o120000;
pub const S_IFSOCK: u16 = 0o140000;

/// Page-align a range to the host page size (16 KiB on Apple Silicon) and flip it to RX.
pub fn mprotect_exec_page(addr: usize, len: u64) -> Result<(), String> {
    let page = host_page_size() as u64;
    // Saturating, not wrapping: `len` can come from a guest, and a range that runs off the end must
    // round to the last page.
    let end = crate::elf::checked_align_up((addr as u64).saturating_add(len), page)
        .unwrap_or(!(page - 1));
    let start = addr as u64 & !(page - 1);
    mprotect_exec(start as usize, (end - start) as usize)
}

extern "C" {
    fn __error() -> *mut i32;
}

/// `mprotect` on JIT memory with any protection. XNU only lets a JIT page gain write or exec
/// while the thread's write-protect is off, and re-arms the write-protect after each flip, so
/// every flip goes through here.
pub fn mprotect_jit(addr: usize, len: usize, prot: i32) -> Result<(), String> {
    unsafe { pthread_jit_write_protect_np(0) };
    if unsafe { mprotect(addr as *mut c_void, len, prot) } != 0 {
        return Err(format!(
            "mprotect({prot:#x}) on JIT memory failed: errno {} addr {addr:#x} len {len:#x}",
            last_errno()
        ));
    }
    Ok(())
}

/// Flip JIT memory from writable to executable (W^X on arm64).
pub fn mprotect_exec(addr: usize, len: usize) -> Result<(), String> {
    mprotect_jit(addr, len, PROT_READ | PROT_EXEC)
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    /// These are XNU's layouts, not Linux's, and both mistakes are silent: a `sa_flags` past the
    /// end drops every flag.
    #[test]
    fn darwin_signal_structs_match_the_platform() {
        assert_eq!(size_of::<libc_sigaction>(), 16);
        assert_eq!(offset_of!(libc_sigaction, sa_mask), 8);
        assert_eq!(offset_of!(libc_sigaction, sa_flags), 12);

        assert_eq!(size_of::<stack_t>(), 24);
        assert_eq!(offset_of!(stack_t, ss_size), 8);
        assert_eq!(offset_of!(stack_t, ss_flags), 16);
    }

    /// The Linux values are 0x0800_0000, 4 and 0x4000_0000, and XNU would ignore all three.
    #[test]
    fn signal_flags_are_darwins() {
        assert_eq!(SA_ONSTACK, 0x1);
        assert_eq!(SA_SIGINFO, 0x40);
        assert_eq!(SA_NODEFER, 0x10);
    }

    /// The two systems disagree on most signal numbers, so the mapping has to round-trip.
    #[test]
    fn the_signal_numbers_round_trip() {
        for linux in 1..65u64 {
            if let Some(host) = linux_to_darwin_signal(linux) {
                assert_eq!(darwin_to_linux_signal(host), Some(linux), "linux {linux}");
            }
        }
        // SIGTRAP is the syscall trap, SIGBUS/SIGSEGV the crash handler, and SIGKILL/SIGSTOP cannot
        // be caught.
        for linux in [5, 7, 9, 11, 19] {
            assert_eq!(linux_to_darwin_signal(linux), None, "linux {linux}");
        }
        // The ones that actually differ, pinned.
        assert_eq!(linux_to_darwin_signal(10), Some(30));
        assert_eq!(linux_to_darwin_signal(12), Some(31));
        assert_eq!(linux_to_darwin_signal(17), Some(20));
    }

    /// aarch64 faults on a misaligned `sp`, and the kernel builds the signal frame at
    /// `ss_sp + ss_size`. A `[u8; N]` thread-local is only byte-aligned, so the wrapper
    /// types are what make this true.
    #[test]
    fn the_handler_stacks_and_saved_contexts_are_aligned() {
        ALTSTACK.with(|a| assert_eq!(a.get() as usize % 16, 0, "the alternate stack"));
        TRAMP_STACKS.with(|s| assert_eq!(s.get() as usize % 16, 0, "the trampoline stacks"));
        TRAMP_SAVED.with(|s| assert_eq!(s.get() as usize % 8, 0, "the saved contexts"));
    }

    /// `sigsetjmp` writes this buffer, so a short one is memory corruption. Darwin's `sigjmp_buf`
    /// is `int[_JBLEN + 1]` with `_JBLEN` 48 on arm64, so 49 words.
    #[test]
    fn sigsetjmp_fits_in_the_buffer() {
        const GUARD_WORDS: usize = 8;
        let words = size_of::<SigJmpBuf>() / size_of::<u32>();
        let mut buf = vec![0u32; words + GUARD_WORDS];
        let r = unsafe { sigsetjmp(buf.as_mut_ptr() as *mut c_void, 1) };
        assert_eq!(r, 0, "sigsetjmp returned twice without a siglongjmp");
        assert!(
            buf[words..].iter().all(|&w| w == 0),
            "sigsetjmp wrote past SigJmpBuf"
        );
    }

    /// Darwin refuses advice on an unmapped range and `madvise_range` has to pass that on.
    #[test]
    fn madvise_on_an_unmapped_range_is_refused() {
        assert!(madvise_range(0x1000, 0x1000, MADV_NORMAL).is_err());
    }

    /// The guest is told the host's identity, so `pid` has to be this process's pid.
    #[test]
    fn the_identity_is_the_hosts() {
        assert_eq!(pid(), std::process::id() as u64);
    }

    /// `fstat` writes into this struct, so a wrong layout is memory corruption. The offsets come
    /// from a C harness; leaving out `st_birthtimespec` puts `st_size` 16 bytes early.
    #[test]
    fn darwin_stat_matches_the_platform() {
        assert_eq!(size_of::<DarwinStat>(), 144);
        assert_eq!(offset_of!(DarwinStat, st_dev), 0);
        assert_eq!(offset_of!(DarwinStat, st_mode), 4);
        assert_eq!(offset_of!(DarwinStat, st_nlink), 6);
        assert_eq!(offset_of!(DarwinStat, st_ino), 8);
        assert_eq!(offset_of!(DarwinStat, st_uid), 16);
        assert_eq!(offset_of!(DarwinStat, st_gid), 20);
        assert_eq!(offset_of!(DarwinStat, st_rdev), 24);
        assert_eq!(offset_of!(DarwinStat, st_atimespec), 32);
        assert_eq!(offset_of!(DarwinStat, st_mtimespec), 48);
        assert_eq!(offset_of!(DarwinStat, st_ctimespec), 64);
        assert_eq!(offset_of!(DarwinStat, st_birthtimespec), 80);
        assert_eq!(offset_of!(DarwinStat, st_size), 96);
        assert_eq!(offset_of!(DarwinStat, st_blocks), 104);
        assert_eq!(offset_of!(DarwinStat, st_blksize), 112);
        assert_eq!(offset_of!(DarwinStat, st_flags), 116);
        assert_eq!(offset_of!(DarwinStat, st_gen), 120);
        assert_eq!(offset_of!(DarwinStat, st_lspare), 124);
        assert_eq!(offset_of!(DarwinStat, st_qspare), 128);
    }

    /// `TIOCGETA` writes into this struct, so a wrong layout is memory corruption. The offsets
    /// come from a C harness; the padding after `c_cc` is what makes it 72 and not 64.
    #[test]
    fn darwin_termios_matches_the_platform() {
        assert_eq!(size_of::<DarwinTermios>(), 72);
        assert_eq!(offset_of!(DarwinTermios, c_iflag), 0);
        assert_eq!(offset_of!(DarwinTermios, c_oflag), 8);
        assert_eq!(offset_of!(DarwinTermios, c_cflag), 16);
        assert_eq!(offset_of!(DarwinTermios, c_lflag), 24);
        assert_eq!(offset_of!(DarwinTermios, c_cc), 32);
        assert_eq!(offset_of!(DarwinTermios, c_ispeed), 56);
        assert_eq!(offset_of!(DarwinTermios, c_ospeed), 64);
    }
}
