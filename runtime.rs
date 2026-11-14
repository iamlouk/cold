//! What the loader does while the guest runs.
//!
//! `load.rs` gets the guest to its entry point; this module is everything after
//! that. Three pieces of state live here, and they are separate statics on
//! purpose:
//!
//! - [`Runtime`], the `dlopen` state: the image list, the global scope, the
//!   search path. It is `None` until the guest is about to start.
//! - [`FDS`], the guest's file descriptors. Always present, because a guest that
//!   runs before `Runtime` is published — an ifunc resolver — can still write to
//!   stdout.
//! - [`HEAP`], the guest's `brk` region, for the same reason.
//!
//! The syscall table at the bottom is the other half: a Linux syscall arrives
//! from the SIGTRAP handler (native) or the interpreter's `ecall` hook (rv64),
//! and leaves as a Darwin one.

use std::ffi::c_void;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::aarch64;
use crate::arch::ArchKind;
use crate::elf::PAGE_SIZE;
use crate::load::{
    apply_irelative, build_initial_stack, build_link_map, find_image, find_library, init_functions,
    leak_str, linkmap, load_needed, patch_and_seal, read_leaked, relocate, rtld,
    setup_rtld_global, sym_addr, EnvSpec, Image, PendingIfunc, Scope, GUEST_UID, STACK_SIZE,
};
use crate::mem::{HostMem, Mem, MAP_ANONYMOUS, PROT_WRITE};
use crate::sys;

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
const LINUX_SYS_SIGALTSTACK: u64 = 132;
const LINUX_SYS_RT_SIGACTION: u64 = 134;
const LINUX_SYS_RT_SIGPROCMASK: u64 = 135;
const LINUX_SYS_UNAME: u64 = 160;
const LINUX_SYS_GETPID: u64 = 172;
const LINUX_SYS_GETUID: u64 = 174;
const LINUX_SYS_GETEUID: u64 = 175;
const LINUX_SYS_GETGID: u64 = 176;
const LINUX_SYS_GETEGID: u64 = 177;
const LINUX_SYS_BRK: u64 = 214;
const LINUX_SYS_MUNMAP: u64 = 215;
const LINUX_SYS_MMAP: u64 = 222;
const LINUX_SYS_MPROTECT: u64 = 226;
const LINUX_SYS_PRLIMIT64: u64 = 261;
const LINUX_SYS_GETRANDOM: u64 = 278;

// Linux errno values. Only the ones cold names are here: `guest_errno` passes
// every other Darwin number through unchanged, because the two systems agree on
// it.
const LINUX_ENOENT: u64 = 2;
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

/// Linux's `AT_FDCWD`. Darwin's is -2, so `host_dirfd` translates it.
const AT_FDCWD: i64 = -100;
/// `AT_EMPTY_PATH`: "the path is empty, stat the descriptor itself".
const LINUX_AT_EMPTY_PATH: u64 = 0x1000;
/// `SEEK_SET`, the same number on both.
const SEEK_SET: i32 = 0;
const SEEK_CUR: i32 = 1;

/// `struct iovec` is `{ void *base; size_t len; }`.
const IOVEC_SIZE: u64 = 16;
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
const EXIT_GUEST_TRAP: i32 = 126;

/// Set by the loader before running: mirror COLD_DEBUG into a flag the signal
/// handler can read (getenv is not async-signal-safe).
static TRACE_SYSCALLS: AtomicBool = AtomicBool::new(false);

// ---------------------------------------------------------------------------
// The guest's file descriptors.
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

/// The guest's descriptor table: the index is the guest's number, the value is
/// the host descriptor behind it.
///
/// A guest fd is not a host fd. The guest may close 1 and reopen it as a file,
/// and the loader's own diagnostics must keep working, so the two number spaces
/// are kept apart. The standard three start as `dup`s of the host's own, which
/// is what makes `close(1)` in the guest harmless.
struct FdTable {
    slots: Vec<Option<HostFd>>,
    /// False until the standard three have been `dup`ed. Seeding is lazy because
    /// the table is a `const` static and `dup` is not.
    seeded: bool,
}

impl FdTable {
    /// Point 0, 1 and 2 at copies of the host's own descriptors.
    fn seed(&mut self) {
        for fd in [0, 1, 2] {
            // A `dup` that fails leaves the guest pointing at the host's own
            // descriptor, unowned: better than a guest with no stdout.
            let entry = match sys::dup_fd(fd) {
                Ok(copy) => HostFd { fd: copy, owned: true },
                Err(_) => HostFd { fd, owned: false },
            };
            self.slots.push(Some(entry));
        }
        self.seeded = true;
    }

    fn get(&self, guest: u64) -> Option<i32> {
        let idx = usize::try_from(guest).ok()?;
        self.slots.get(idx)?.as_ref().map(|e| e.fd)
    }

    /// Put `host` at the lowest free guest number, which is what `dup` does.
    /// `None` when the table is full, which the caller reports as `EMFILE`.
    fn insert(&mut self, host: i32, owned: bool) -> Option<u64> {
        let entry = Some(HostFd { fd: host, owned });
        if let Some(i) = self.slots.iter().position(|s| s.is_none()) {
            self.slots[i] = entry;
            return Some(i as u64);
        }
        if self.slots.len() >= MAX_GUEST_FDS {
            return None;
        }
        self.slots.push(entry);
        Some((self.slots.len() - 1) as u64)
    }

    /// Put `host` at exactly `guest`, closing whatever was there. False when the
    /// number is out of range, which `dup3` reports as `EBADF`.
    fn insert_at(&mut self, guest: u64, host: i32, owned: bool) -> bool {
        let Ok(idx) = usize::try_from(guest) else {
            return false;
        };
        if idx >= MAX_GUEST_FDS {
            return false;
        }
        while self.slots.len() <= idx {
            self.slots.push(None);
        }
        if let Some(old) = self.slots[idx].take() {
            if old.owned {
                let _ = sys::close_fd(old.fd);
            }
        }
        self.slots[idx] = Some(HostFd { fd: host, owned });
        true
    }

    fn remove(&mut self, guest: u64) -> Option<HostFd> {
        let idx = usize::try_from(guest).ok()?;
        self.slots.get_mut(idx)?.take()
    }
}

static FDS: Mutex<FdTable> = Mutex::new(FdTable { slots: Vec::new(), seeded: false });

/// The descriptor table, seeded on first use. A poisoned lock cannot happen —
/// the loader returns errors rather than panicking — but recovering beats
/// aborting inside a signal handler.
fn fds() -> std::sync::MutexGuard<'static, FdTable> {
    let mut guard = FDS.lock().unwrap_or_else(|e| e.into_inner());
    if !guard.seeded {
        guard.seed();
    }
    guard
}

/// The host descriptor behind a guest one, or `None` if the guest never opened
/// it.
///
/// The lock is released before the caller touches guest memory: `Mem` takes its
/// own lock, and std's `Mutex` is not reentrant, so holding this one across a
/// `mem` call would deadlock the moment the two ever met.
fn host_fd(guest: u64) -> Option<i32> {
    fds().get(guest)
}

// ---------------------------------------------------------------------------
// The guest's heap.
// ---------------------------------------------------------------------------

/// The guest's `brk` region: one lazily-mapped RW block, bumped on demand.
///
/// A separate static from `RUNTIME` because `apply_irelative` runs guest code
/// before the runtime exists, and a resolver may call `brk`.
struct GuestHeap {
    base: u64,
    brk: u64,
}

static HEAP: Mutex<GuestHeap> = Mutex::new(GuestHeap { base: 0, brk: 0 });

fn heap() -> std::sync::MutexGuard<'static, GuestHeap> {
    HEAP.lock().unwrap_or_else(|e| e.into_inner())
}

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

/// What the loader needs while the guest runs.
///
/// `dlopen` extends the image list and builds new symbol scopes after the guest
/// has started, so none of this can stay a local in `load()`. It sits behind a
/// mutex because the trap handler is the only way in: the guest calls a stub,
/// the stub traps, and the handler runs the loader on the guest's behalf.
///
/// The lock is never held while guest code runs (a resolver, an initialiser):
/// that code may itself call `dlopen`, and the handler would deadlock on a lock
/// it already holds.
pub(crate) struct Runtime {
    images: Vec<Image>,
    /// The global scope: the images the guest started with. `RTLD_LOCAL` means
    /// a `dlopen` never adds to it, so it is built once and never changes.
    global: Scope,
    /// How many images the guest started with; the rest were `dlopen`ed.
    global_len: usize,
    dirs: Vec<PathBuf>,
    root: PathBuf,
    arch: ArchKind,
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
}

/// The parts of a `dlopen` that run guest code, and so happen after the lock is
/// released.
#[derive(Default)]
struct Pending {
    ifuncs: Vec<PendingIfunc>,
    inits: Vec<u64>,
}

/// The loader's state while the guest runs. `None` before it starts.
static RUNTIME: Mutex<Option<Runtime>> = Mutex::new(None);

/// The runtime, or `None` if no guest is running. A poisoned lock cannot happen
/// — the loader returns errors rather than panicking — but recovering beats
/// aborting inside a signal handler.
fn runtime() -> std::sync::MutexGuard<'static, Option<Runtime>> {
    RUNTIME.lock().unwrap_or_else(|e| e.into_inner())
}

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
    if let Some(rt) = runtime().as_mut() {
        rt.error = Some(msg);
    }
    value
}

/// Run one `dlfcn` hook call and return what the guest sees in x0.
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
        // The guard has to be gone before `fail`, which locks `RUNTIME` again.
        let handle = runtime().as_ref().map(|rt| rt.images[0].map);
        return match handle {
            Some(h) => h,
            None => fail("dlopen: no guest is running".into(), 0),
        };
    }
    let name = match guest_str(mem, file) {
        Ok(n) => n,
        Err(e) => return fail(e, 0),
    };
    let loaded = {
        let mut guard = runtime();
        match guard.as_mut() {
            Some(rt) => rt.open(&name, mode, mem),
            None => Err("dlopen: no guest is running".into()),
        }
    };
    let (handle, pending) = match loaded {
        Ok(v) => v,
        Err(e) => return fail(e, 0),
    };
    // Guest code, with the lock released: a resolver or an initialiser may
    // itself call dlopen.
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
    let found = {
        let guard = runtime();
        match guard.as_ref() {
            Some(rt) => rt.sym(handle, &name, caller),
            None => Err("dlsym: no guest is running".into()),
        }
    };
    match found {
        Ok(addr) => addr,
        Err(e) => fail(e, 0),
    }
}

/// `dlclose(handle)`: cold never unloads, so this only checks the handle.
///
/// Unloading means removing symbols other libraries may have bound to, which is
/// why real ld.so has `NODELETE` and per-object scope lists. cold takes the
/// `RTLD_NODELETE` answer for every library: the handle stays valid, the library
/// stays mapped, and the guest sees success.
fn dl_close(handle: u64) -> u64 {
    let checked = {
        let guard = runtime();
        match guard.as_ref() {
            Some(rt) => rt.image_of_handle(handle).map(|_| ()),
            None => Err("dlclose: no guest is running".into()),
        }
    };
    match checked {
        Ok(()) => 0,
        Err(e) => fail(e, (-1i64) as u64),
    }
}

/// `dlerror()`: the last message, once.
fn dl_error(mem: &mut dyn Mem) -> u64 {
    let mut guard = runtime();
    let Some(rt) = guard.as_mut() else { return 0 };
    if rt.error.is_none() {
        return 0;
    }
    if rt.error_buf == 0 {
        match mem.alloc(DLERROR_BUF_LEN as usize) {
            Ok(at) => rt.error_buf = at,
            // The message stays for the next call: losing it would leave the
            // guest with a failure and no explanation.
            Err(_) => return 0,
        }
    }
    let Some(msg) = rt.error.take() else { return 0 };
    let bytes = &msg.as_bytes()[..msg.len().min(DLERROR_BUF_LEN as usize - 1)];
    if mem.copy_to(rt.error_buf, bytes).is_err()
        || mem.write_u8(rt.error_buf + bytes.len() as u64, 0).is_err()
    {
        return 0;
    }
    rt.error_buf
}

/// Run the guest code a `dlopen` deferred: ifunc resolvers first (an initialiser
/// may call the resolved function), then the new images' initialisers.
fn run_pending(pending: &Pending, mem: &mut dyn Mem) -> Result<(), String> {
    apply_irelative(&pending.ifuncs, mem)?;
    if pending.inits.is_empty() {
        return Ok(());
    }
    let (argc, argv, envp) = {
        let guard = runtime();
        let Some(rt) = guard.as_ref() else { return Ok(()) };
        initial_stack_args(rt.stack_top, mem)?
    };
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

impl Runtime {
    /// The runtime for a guest that is about to start: the images and scope the
    /// loader just built, plus the search path a later `dlopen` needs.
    pub(crate) fn new(
        images: Vec<Image>,
        scope: Scope,
        dirs: Vec<PathBuf>,
        root: PathBuf,
        arch: ArchKind,
        tp: u64,
    ) -> Runtime {
        Runtime {
            global_len: images.len(),
            global: scope,
            images,
            dirs,
            root,
            arch,
            tp,
            stack_top: 0,
            rtld_global: 0,
            error: None,
            error_buf: 0,
        }
    }

    /// `dlopen`: load `name` and return its handle plus the guest code still to
    /// run.
    fn open(&mut self, name: &str, mode: i32, mem: &mut dyn Mem) -> Result<(u64, Pending), String> {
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
        let loaded = self.load_group(name, file, mem);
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
        mem: &mut dyn Mem,
    ) -> Result<(u64, Pending), String> {
        let start = self.images.len();
        self.images.push(Image::load(name, file, self.arch, mem)?);
        load_needed(&mut self.images, start..start + 1, &self.dirs, &self.root, self.arch, mem)?;
        let group = start..self.images.len();
        let a = self.arch.make();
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
        let (_, ifuncs) =
            relocate(&self.images, group.clone(), &scope, &*a, mem, &mut skipped)?;
        if !skipped.is_empty() {
            return Err(format!("{name}: unsupported relocation type(s) {skipped:?}"));
        }
        patch_and_seal(&self.images, group.clone(), self.arch, self.tp, mem)?;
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
}
/// Build the guest stack, install the entry stub on its own JIT page, publish
/// the runtime `dlopen` needs, and run the guest in a forked child. Returns the
/// guest's exit code and how many `l_info` slots were filled.
pub(crate) fn run_guest(
    mut rt: Runtime,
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
    *runtime() = Some(rt);
    let f: extern "C" fn() = unsafe { std::mem::transmute(stub_addr as usize) };
    Ok((sys::run_in_child(f)?, rtld.slots))
}

/// The interpreted guest's syscall handler: the same `translate` table the
/// SIGTRAP handler uses, reached through the interpreter's `ecall` hook instead
/// of a signal.
#[cfg(feature = "rv64")]
struct InterpHost;

#[cfg(feature = "rv64")]
impl SyscallHandler for InterpHost {
    fn ecall(&mut self, nr: u64, args: [u64; 6], mem: &mut Memory) -> EcallOutcome {
        match translate(nr, args, mem) {
            SysResult::Value(v) => EcallOutcome::Return(v),
            SysResult::Exit(code) => EcallOutcome::Exit(code),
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
/// Neither branch is async-signal-safe in the strict sense: the `dlfcn` one
/// allocates, opens files and takes a mutex, and the syscall one allocates the
/// first time the fd table is seeded and whenever the mapping registry grows.
/// That is sound only because the guest is single-threaded and the loader never
/// traps while it holds allocator state — guest code runs only from the entry
/// stub, `apply_irelative` and `run_pending`, and none of those are inside
/// `malloc`. It also depends on `TPIDR_EL0` holding the *host's* thread pointer,
/// which is why the entry stub never writes it. Keep the allocation to those two
/// places: a `Vec` that grows is fine, a `format!` on the hot path is not.
pub(crate) extern "C" fn trap_handler(_sig: i32, _info: *mut c_void, uc: *mut c_void) {
    let pc = sys::uc_get(uc, sys::UC_PC);
    let imm = HostMem.read_u32(pc).ok().and_then(aarch64::brk_imm);
    if let Some(call) = imm.and_then(DlCall::from_imm) {
        let ret = dispatch(call, &guest_args(uc), &mut HostMem);
        sys::uc_set(uc, sys::UC_X0, ret);
        sys::uc_set(uc, sys::UC_PC, pc + 4);
        return;
    }
    if imm != Some(aarch64::BRK_SYSCALL) {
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
        unsafe { sys::_exit(EXIT_GUEST_TRAP) }
    }
    let nr = sys::uc_get(uc, sys::UC_X8);
    let a = guest_args(uc);
    if TRACE_SYSCALLS.load(Ordering::Relaxed) {
        trace_syscall(pc, nr, &a, sys::uc_get(uc, sys::UC_SP));
    }
    match translate(nr, a, &mut HostMem) {
        SysResult::Value(v) => {
            sys::uc_set(uc, sys::UC_X0, v);
            sys::uc_set(uc, sys::UC_PC, pc + 4);
        }
        SysResult::Exit(code) => unsafe { sys::_exit(code) },
    }
}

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

/// What a translated syscall does to the machine.
pub(crate) enum SysResult {
    /// The value the guest sees in a0 (a negative errno on failure).
    Value(u64),
    /// The guest asked to exit.
    Exit(i32),
}

/// Linux -> Darwin syscall translation, shared by both execution engines: the
/// SIGTRAP handler calls it for a native guest, the interpreter's
/// `SyscallHandler` calls it for an interpreted one.
///
/// The native path runs inside a signal handler, so this must stay
/// async-signal-safe: raw writes and `_exit`, no allocation. `mem` is what makes
/// that possible — it is the guest's address space, not the host's. The two
/// places that do allocate are the fd table's first use (three `dup`s) and the
/// mapping registry's `Vec`; both are safe for the same reason the `dlfcn` path
/// is, which `trap_handler` explains.
pub(crate) fn translate(nr: u64, a: [u64; 6], mem: &mut dyn Mem) -> SysResult {
    match nr {
        LINUX_SYS_WRITE => {
            let (fd, buf, count) = (a[0], a[1], a[2]);
            let Some(host) = host_fd(fd) else {
                return SysResult::Value(errno(LINUX_EBADF));
            };
            let Ok(src) = mem.bytes(buf, count as usize) else {
                return SysResult::Value(errno(LINUX_EFAULT));
            };
            match sys::write_fd(host, src) {
                Ok(n) => SysResult::Value(n as u64),
                Err(e) => SysResult::Value(guest_errno(e)),
            }
        }
        LINUX_SYS_WRITEV => {
            let (fd, iov, count) = (a[0], a[1], a[2]);
            let Some(host) = host_fd(fd) else {
                return SysResult::Value(errno(LINUX_EBADF));
            };
            if count > MAX_IOV_COUNT {
                return SysResult::Value(errno(LINUX_EINVAL));
            }
            let mut total = 0u64;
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
                match sys::write_fd(host, src) {
                    Ok(n) => total += n as u64,
                    Err(e) => return SysResult::Value(guest_errno(e)),
                }
            }
            SysResult::Value(total)
        }
        LINUX_SYS_READ => {
            let (fd, buf, count) = (a[0], a[1], a[2]);
            let Some(host) = host_fd(fd) else {
                return SysResult::Value(errno(LINUX_EBADF));
            };
            let Ok(dst) = mem.bytes_mut(buf, count as usize) else {
                return SysResult::Value(errno(LINUX_EFAULT));
            };
            match sys::read_fd(host, dst) {
                Ok(n) => SysResult::Value(n as u64),
                Err(e) => SysResult::Value(guest_errno(e)),
            }
        }
        LINUX_SYS_OPENAT => {
            let (dirfd, path, flags, mode) = (a[0], a[1], a[2], a[3]);
            let Some(host_dir) = host_dirfd(dirfd) else {
                return SysResult::Value(errno(LINUX_EBADF));
            };
            let mut buf = [0u8; GUEST_PATH_MAX];
            let path = match guest_path(mem, path, &mut buf) {
                Ok(p) => p,
                Err(e) => return SysResult::Value(errno(e)),
            };
            match sys::open_at(host_dir, path, host_open_flags(flags), mode as i32) {
                Ok(host) => match fds().insert(host, true) {
                    Some(guest) => SysResult::Value(guest),
                    None => {
                        let _ = sys::close_fd(host);
                        SysResult::Value(errno(LINUX_EMFILE))
                    }
                },
                Err(e) => SysResult::Value(guest_errno(e)),
            }
        }
        LINUX_SYS_CLOSE => {
            let Some(entry) = fds().remove(a[0]) else {
                return SysResult::Value(errno(LINUX_EBADF));
            };
            // A borrowed descriptor is the host's own: closing it would take
            // the loader's stdout with it.
            if !entry.owned {
                return SysResult::Value(0);
            }
            match sys::close_fd(entry.fd) {
                Ok(()) => SysResult::Value(0),
                Err(e) => SysResult::Value(guest_errno(e)),
            }
        }
        LINUX_SYS_LSEEK => {
            let Some(host) = host_fd(a[0]) else {
                return SysResult::Value(errno(LINUX_EBADF));
            };
            match sys::lseek_fd(host, a[1] as i64, a[2] as i32) {
                Ok(off) => SysResult::Value(off as u64),
                Err(e) => SysResult::Value(guest_errno(e)),
            }
        }
        LINUX_SYS_DUP => {
            let Some(host) = host_fd(a[0]) else {
                return SysResult::Value(errno(LINUX_EBADF));
            };
            match sys::dup_fd(host) {
                Ok(copy) => match fds().insert(copy, true) {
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
            let Some(host) = host_fd(old) else {
                return SysResult::Value(errno(LINUX_EBADF));
            };
            let copy = match sys::dup_fd(host) {
                Ok(c) => c,
                Err(e) => return SysResult::Value(guest_errno(e)),
            };
            if !fds().insert_at(new, copy, true) {
                let _ = sys::close_fd(copy);
                return SysResult::Value(errno(LINUX_EBADF));
            }
            SysResult::Value(new)
        }
        LINUX_SYS_FSTAT => {
            let Some(host) = host_fd(a[0]) else {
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
            // An empty path with `AT_EMPTY_PATH` means "the descriptor itself",
            // which is how glibc spells `fstatat(fd, "", ...)`.
            if path.len() == 1 && flags & LINUX_AT_EMPTY_PATH != 0 {
                let Some(host) = host_fd(dirfd) else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                return match sys::fstat_fd(host) {
                    Ok(st) => write_stat(mem, buf, &st),
                    Err(e) => SysResult::Value(guest_errno(e)),
                };
            }
            let Some(host_dir) = host_dirfd(dirfd) else {
                return SysResult::Value(errno(LINUX_EBADF));
            };
            match sys::fstatat_path(host_dir, path) {
                Ok(st) => write_stat(mem, buf, &st),
                Err(e) => SysResult::Value(guest_errno(e)),
            }
        }
        LINUX_SYS_EXIT | LINUX_SYS_EXIT_GROUP => SysResult::Exit(a[0] as i32),
        // Thread bookkeeping: we are single-threaded, so report a fixed tid.
        LINUX_SYS_SET_TID_ADDRESS => SysResult::Value(1),
        LINUX_SYS_SET_ROBUST_LIST => SysResult::Value(0),
        LINUX_SYS_GETPID => SysResult::Value(1),
        LINUX_SYS_GETUID | LINUX_SYS_GETEUID | LINUX_SYS_GETGID | LINUX_SYS_GETEGID => {
            SysResult::Value(GUEST_UID)
        }
        // brk(): hand out a lazily-allocated heap region and bump it. The bound
        // is measured from the heap base, not from the current break, or
        // repeated calls (which is what malloc does) would walk past the end.
        LINUX_SYS_BRK => {
            let want = a[0];
            let base = heap().base;
            if base == 0 {
                let Ok(b) = mem.alloc(GUEST_HEAP_SIZE) else {
                    return SysResult::Value(errno(LINUX_ENOMEM));
                };
                let mut h = heap();
                h.base = b;
                h.brk = b;
                return SysResult::Value(b);
            }
            let mut h = heap();
            if want == 0 {
                return SysResult::Value(h.brk);
            }
            if want >= base && want <= base + GUEST_HEAP_SIZE as u64 {
                h.brk = want;
                SysResult::Value(want)
            } else {
                SysResult::Value(h.brk)
            }
        }
        LINUX_SYS_MMAP => {
            let (addr, len, prot, flags, fd, off) = (a[0], a[1], a[2], a[3], a[4], a[5]);
            if len == 0 {
                return SysResult::Value(errno(LINUX_EINVAL));
            }
            let len = len as usize;
            // A file-backed mapping is mapped anonymous and then filled: a flat
            // address space has no way to map a file, and this keeps one code
            // path for both engines. Filling it means reading into it, so it has
            // to be writable while that happens even when the guest asked for
            // `PROT_READ`; the requested protection is applied afterwards.
            //
            // HACK: `MAP_SHARED` is treated as `MAP_PRIVATE`. The guest reads
            // the file's contents, but a write to the mapping never reaches the
            // file.
            let file_backed = flags & MAP_ANONYMOUS == 0 && fd as i64 >= 0;
            let map_prot = if file_backed { prot | PROT_WRITE } else { prot };
            let base = match mem.map_guest(addr, len, map_prot, flags) {
                Ok(b) => b,
                Err(_) => return SysResult::Value(errno(LINUX_ENOMEM)),
            };
            if file_backed {
                let filled = fill_from_file(mem, base, len, fd, off)
                    .and_then(|()| mem.protect_guest(base, len, prot).map_err(|_| errno(LINUX_ENOMEM)));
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
        LINUX_SYS_MPROTECT => {
            let (addr, len, prot) = (a[0], a[1], a[2]);
            if addr % PAGE_SIZE != 0 {
                return SysResult::Value(errno(LINUX_EINVAL));
            }
            match mem.protect_guest(addr, len as usize, prot) {
                Ok(()) => SysResult::Value(0),
                Err(_) => SysResult::Value(errno(LINUX_ENOMEM)),
            }
        }
        // Single-threaded: no contention, so futex ops succeed immediately.
        LINUX_SYS_FUTEX => SysResult::Value(0),
        // HACK: no-ops. A guest that installs a signal handler gets no handler,
        // so a fault it meant to catch takes the process down instead.
        LINUX_SYS_RT_SIGACTION | LINUX_SYS_RT_SIGPROCMASK | LINUX_SYS_SIGALTSTACK => {
            SysResult::Value(0)
        }
        LINUX_SYS_CLOCK_GETTIME => {
            // Fill a local `timespec` and copy it in: the guest's buffer is not
            // a host address on the interpreter path.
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
            // Deterministic on purpose: a guest must not think it got entropy.
            for i in 0..len {
                let b = ((i.wrapping_mul(GETRANDOM_HASH_MUL)) >> GETRANDOM_HASH_SHIFT) as u8;
                if mem.copy_to(buf + i, &[b]).is_err() {
                    return SysResult::Value(errno(LINUX_EFAULT));
                }
            }
            SysResult::Value(len)
        }
        // printf probes the tty with ioctl(TCGETS); report "not a tty".
        LINUX_SYS_IOCTL => SysResult::Value(errno(LINUX_ENOTTY)),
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
        // `prlimit64(0, resource, NULL, rlim)`, and a guest that sizes a buffer
        // from `rlim_cur` would read uninitialised stack.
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

/// Negative errno as the u64 the kernel would return in x0.
fn errno(e: u64) -> u64 {
    (-(e as i64)) as u64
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

/// The host directory descriptor behind a guest one. `AT_FDCWD` is -100 on
/// Linux and -2 on Darwin, so it is the one value that is not a table lookup.
fn host_dirfd(guest: u64) -> Option<i32> {
    if guest as i64 == AT_FDCWD {
        Some(sys::AT_FDCWD)
    } else {
        host_fd(guest)
    }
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

/// Read `len` bytes of `fd` at `off` into `base..base+len`, which is how a
/// file-backed `mmap` is emulated.
///
/// The file offset is saved and restored: a real `mmap` does not move it, and a
/// guest that `mmap`s a file between two `read`s must not see its position
/// jump.
fn fill_from_file(mem: &mut dyn Mem, base: u64, len: usize, fd: u64, off: u64) -> Result<(), u64> {
    let Some(host) = host_fd(fd) else {
        return Err(errno(LINUX_EBADF));
    };
    let saved = sys::lseek_fd(host, 0, SEEK_CUR).ok();
    let result = (|| {
        sys::lseek_fd(host, off as i64, SEEK_SET).map_err(|_| errno(LINUX_EINVAL))?;
        let dst = mem.bytes_mut(base, len).map_err(|_| errno(LINUX_EFAULT))?;
        let mut done = 0;
        while done < len {
            match sys::read_fd(host, &mut dst[done..]) {
                // A short file leaves the rest of the mapping zeroed, which is
                // what the kernel does too.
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
}
