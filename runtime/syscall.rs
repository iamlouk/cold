//! Syscall interception: the Linux-to-Darwin translation table, the guest's file descriptors,
//! `futex`, and the number/layout translation that needs no state. `translate` is the one big
//! match; what it calls that needs no `Process` is here.

use super::*;
use crate::layer::{DirEnt, LayerStack};

/// Counts temp files handed to a re-exec'd cold for a stack-mode `execve`, so two execs in
/// one process do not collide.
static EXEC_TEMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The execute bits of a mode: an image must be a regular file with at least one.
const EXEC_MODE_MASK: u32 = 0o111;

/// `execve`'s image in Stack mode, done in `BlockingOp::LayerExecImage` (off the handler):
/// there is no host path, so the image is checked, read through the stack and spooled to a
/// temp file (leaked there; the re-exec'd cold reads it at load), whose path is returned.
pub(crate) fn exec_image_temp(stack: &LayerStack, path: &[u8]) -> Result<String, u64> {
    let st = stack.stat(path, true)?;
    if st.mode & sys::S_IFMT as u32 != sys::S_IFREG as u32 || st.mode & EXEC_MODE_MASK == 0 {
        return Err(LINUX_EACCES);
    }
    let mut h = stack.open(path, LINUX_O_RDONLY as u32, 0)?;
    let mut bytes = Vec::new();
    let mut chunk = [0u8; READ_CHUNK];
    loop {
        match h.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => bytes.extend_from_slice(&chunk[..n]),
            Err(e) => return Err(e),
        }
    }
    let tmp = std::env::temp_dir().join(format!(
        "cold-exec-{}-{}",
        sys::pid(),
        EXEC_TEMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::write(&tmp, &bytes).map_err(|_| LINUX_EIO)?;
    Ok(tmp.display().to_string())
}

/// What an `ioctl` does with its argument, which decides how it crosses `Mem`.
pub(crate) enum IoctlArg {
    /// The request takes no argument.
    None,
    /// The host reads this many bytes from the guest.
    In(usize),
    /// The host writes this many bytes into the guest.
    Out(usize),
}

// ---------------------------------------------------------------------------
// Number and layout translation: the parts of a syscall that need no state.
// ---------------------------------------------------------------------------

/// `FUTEX_OP_OPARG_SHIFT`: the op's argument is shifted left by 12, not used as-is.
pub(crate) const FUTEX_OP_OPARG_SHIFT: u32 = 8;

/// `FUTEX_WAKE_OP` packs `val3`: the op in bits 28..31, the comparison in 24..27, `op_arg` in
/// 12..23 and `cmp_arg` in 0..11.
const FUTEX_WAKE_OP_OP_SHIFT: u32 = 28;
const FUTEX_WAKE_OP_CMP_SHIFT: u32 = 24;
const FUTEX_WAKE_OP_ARG_SHIFT: u32 = 12;
const FUTEX_WAKE_OP_ARG_MASK: u64 = 0xfff;

/// A second's worth of nanoseconds: `timespec.tv_nsec` past this is `EINVAL`, not a carry.
const NSEC_PER_SEC: u64 = 1_000_000_000;

/// The arithmetic half of `FUTEX_WAKE_OP`: apply `op` to `current` with `arg`. The
/// read-modify-write is atomic with the wake; `None` is an op Linux does not define.
pub(crate) fn futex_op_apply(current: u32, op: u32, arg: u32) -> Option<u32> {
    Some(match op {
        0 => arg,
        1 => current.wrapping_add(arg),
        2 => current | arg,
        3 => current & !arg,
        4 => current ^ arg,
        _ => return None,
    })
}

/// The comparison half of `FUTEX_WAKE_OP`. An unknown comparison is false.
pub(crate) fn futex_op_compare(current: u32, cmp: u32, arg: u32) -> bool {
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
pub(crate) fn errno(e: u64) -> u64 {
    (-(e as i64)) as u64
}

/// Darwin's clock ids that `sys` does not name: cold only ever reads the two it does.
const DARWIN_CLOCK_MONOTONIC_RAW: i32 = 4;
const DARWIN_CLOCK_PROCESS_CPUTIME_ID: i32 = 12;
const DARWIN_CLOCK_THREAD_CPUTIME_ID: i32 = 16;

/// The host clock behind the guest's `CLOCK_MONOTONIC` and `CLOCK_REALTIME`.
const HOST_MONOTONIC: i32 = sys::CLOCK_MONOTONIC;
const HOST_REALTIME: i32 = sys::CLOCK_REALTIME;

/// Linux's `clockid` numbers are not Darwin's: `CLOCK_MONOTONIC` is 1 on Linux and 6 here. Passing
/// the guest's number through turns a monotonic deadline into a realtime one, so a timed wait never
/// expires.
///
/// The index is the guest's id, in `asm-generic`'s order. Darwin has no coarse clock, so the
/// `_COARSE` entries get the precise clock of the same name, and both `CLOCK_BOOTTIME` and
/// `CLOCK_MONOTONIC` collapse onto Darwin's `CLOCK_MONOTONIC`, which keeps `BOOTTIME >= MONOTONIC`
/// true. `None` means no host equivalent.
const CLOCK_MAP: [Option<i32>; 10] = [
    Some(HOST_REALTIME),                   // CLOCK_REALTIME
    Some(HOST_MONOTONIC),                  // CLOCK_MONOTONIC
    Some(DARWIN_CLOCK_PROCESS_CPUTIME_ID), // CLOCK_PROCESS_CPUTIME_ID
    Some(DARWIN_CLOCK_THREAD_CPUTIME_ID),  // CLOCK_THREAD_CPUTIME_ID
    Some(DARWIN_CLOCK_MONOTONIC_RAW),      // CLOCK_MONOTONIC_RAW
    Some(HOST_REALTIME),                   // CLOCK_REALTIME_COARSE
    Some(HOST_MONOTONIC),                  // CLOCK_MONOTONIC_COARSE
    Some(HOST_MONOTONIC),                  // CLOCK_BOOTTIME
    Some(HOST_REALTIME),                   // CLOCK_REALTIME_ALARM
    Some(HOST_MONOTONIC),                  // CLOCK_BOOTTIME_ALARM
];

/// The host clock for a guest `clockid`, or `None` for one cold cannot answer.
pub(crate) fn darwin_clock(linux: u64) -> Option<i32> {
    CLOCK_MAP
        .get(usize::try_from(linux).ok()?)
        .copied()
        .flatten()
}

/// Read a host clock. Raw `clock_gettime`, not `SystemTime`: this runs inside the SIGTRAP handler,
/// where `SystemTime::now` is not async-signal-safe.
fn host_clock(clock: i32) -> Result<sys::Timespec, u64> {
    let mut ts = sys::Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a live local of the layout `clock_gettime` writes.
    if unsafe { sys::clock_gettime(clock, &mut ts) } != 0 {
        return Err(errno(sys::last_errno() as u64));
    }
    Ok(ts)
}

/// Rewrite the trap instructions in the executable segments of the ELF mapped at `base`
/// (`len` bytes, filled from its file). This is the loader's patch applied to memory the
/// guest's own dynamic linker mapped at runtime; data segments are left alone.
fn patch_mapped_elf(mem: &mut dyn Mem, base: u64, len: usize) -> Result<(), u64> {
    use crate::elf::{parse_ehdr, parse_phdrs, PF_X, PT_LOAD};
    // The header and program headers sit at the start of the mapping for every mapped ELF;
    // a short read leaves a zeroed tail, which simply fails to parse as an ELF.
    let head = mem.bytes(base, len).map_err(|_| errno(LINUX_EFAULT))?;
    let Ok(ehdr) = parse_ehdr(head) else {
        return Ok(());
    };
    let Ok(phdrs) = parse_phdrs(head, ehdr.phoff, ehdr.phnum) else {
        return Ok(());
    };
    for p in phdrs
        .iter()
        .filter(|p| p.p_type == PT_LOAD && p.flags & PF_X != 0)
    {
        let start = base + p.vaddr;
        let seg = mem
            .bytes_mut(start, p.filesz as usize)
            .map_err(|_| errno(LINUX_EFAULT))?;
        crate::aarch64::patch_code(seg);
    }
    Ok(())
}

/// Apply protections to a freshly mapped ELF at `base`: each `PT_LOAD` gets its own header
/// protection (executable ones are sealed, i.e. flipped to RX through the JIT dance), and the
/// rest of the range keeps the requested protection without `PROT_EXEC`. `prot` is the protection
/// the guest's whole-file `mmap` asked for.
fn protect_mapped_elf(mem: &mut dyn Mem, base: u64, len: usize, prot: u64) -> Result<(), u64> {
    use crate::elf::{parse_ehdr, parse_phdrs, PF_X, PT_LOAD};
    let head = mem.bytes(base, len).map_err(|_| errno(LINUX_EFAULT))?;
    let phdrs = match parse_ehdr(head).and_then(|e| parse_phdrs(head, e.phoff, e.phnum)) {
        Ok(p) => p,
        Err(_) => return Ok(()),
    };
    for p in phdrs.iter().filter(|p| p.p_type == PT_LOAD) {
        let start = base + p.vaddr;
        let seg_len = p.memsz as usize;
        // Data segments stay writable: the guest's loader applies relocations right after
        // mapping. A segment that is both writable and executable (an `-N` link) gets R|X:
        // this host accepts `mprotect(RWX)` on JIT memory but does not honour the X bit, so
        // asking for W and X together would leave the segment unexecutable.
        let seg_prot = if p.flags & PF_X != 0 {
            crate::mem::PROT_READ | PROT_EXEC
        } else {
            crate::mem::PROT_READ | PROT_WRITE
        };
        let _ = prot;
        mem.protect_guest(start, seg_len, seg_prot)
            .map_err(|_| errno(LINUX_ENOMEM))?;
    }
    Ok(())
}

/// Refuse a guest request to make memory executable, and say so. cold rewrites guest instructions
/// at load time, and the `brk` immediate is the only thing that tells a syscall trap from a guest's
/// own `brk`, so code that appears after the loader has run would escape both rewrites — which is
/// why only file-backed mappings cold has itself filled and patched may go executable at runtime.
pub(crate) fn refuse_exec(what: &str) -> u64 {
    sys::write_str(2, "warning: guest ");
    sys::write_str(2, what);
    sys::write_str(
        2,
        " asked for PROT_EXEC; cold refuses to make guest memory executable\n",
    );
    errno(LINUX_EPERM)
}

/// `--verbose 2`: one line per syscall. Called from the trampoline, so it may allocate.
pub(crate) fn trace_syscall(nr: u64, a: &[u64; 6]) {
    let name = syscall_name(nr).unwrap_or("?");
    eprintln!(
        "[svc] brk {name}({:#x}, {:#x}, {:#x}, {:#x}, {:#x}, {:#x})",
        a[0], a[1], a[2], a[3], a[4], a[5]
    );
}

/// The same for a symbol cold answers itself, which costs no trap at all.
pub(crate) fn trace_native(name: &str, value: u64) {
    eprintln!("[svc] native {name}() = {value:#x}");
}

/// Darwin's `errno` numbers are not Linux's. Only the ones a file or memory syscall can return are
/// translated; the rest are the same number on both.
pub(crate) fn guest_errno(host: i32) -> u64 {
    errno(linux_errno(host))
}

/// The same mapping, as the positive Linux number rather than the value a0 takes.
pub(crate) fn linux_errno(host: i32) -> u64 {
    match host {
        DARWIN_EAGAIN => LINUX_EAGAIN,
        DARWIN_ELOOP => LINUX_ELOOP,
        DARWIN_ENAMETOOLONG => LINUX_ENAMETOOLONG,
        DARWIN_ENOSYS => LINUX_ENOSYS,
        DARWIN_ENOTEMPTY => LINUX_ENOTEMPTY,
        DARWIN_EOVERFLOW => LINUX_EOVERFLOW,
        DARWIN_EDQUOT => LINUX_EDQUOT,
        DARWIN_ESTALE => LINUX_ESTALE,
        // xattr-specific: Darwin's "attribute not found" is Linux's ENODATA, and both of
        // Darwin's "not supported" spellings are Linux's EOPNOTSUPP/ENOTSUP (95).
        DARWIN_ENOATTR => LINUX_ENODATA,
        DARWIN_ENOTSUP | DARWIN_EOPNOTSUPP => LINUX_ENOTSUP,
        other => other as u64,
    }
}

/// Copy a NUL-terminated guest path into `buf`, terminator included, and return the bytes `openat`
/// wants. The syscall path must not allocate, so the buffer is the caller's; a path longer than
/// `GUEST_PATH_MAX` is `ENAMETOOLONG`.
pub(crate) fn guest_path_raw<'b>(
    mem: &dyn Mem,
    addr: u64,
    buf: &'b mut [u8],
) -> Result<&'b [u8], u64> {
    for i in 0..buf.len() {
        // Checked: `addr` is the guest's, and a path near the top of the space would wrap.
        let at = addr.checked_add(i as u64).ok_or(LINUX_EFAULT)?;
        let Ok(b) = mem.bytes(at, 1) else {
            return Err(LINUX_EFAULT);
        };
        buf[i] = b[0];
        if b[0] == 0 {
            return Ok(&buf[..=i]);
        }
    }
    Err(LINUX_ENAMETOOLONG)
}

/// A NUL-terminated guest string as a `String`. Non-UTF-8 is `ENOEXEC`: cold's own command line is
/// UTF-8, so it cannot carry arbitrary bytes through an `execv`.
pub(crate) fn guest_string(mem: &dyn Mem, addr: u64) -> Result<String, u64> {
    let mut buf = [0u8; GUEST_PATH_MAX];
    let raw = guest_path_raw(mem, addr, &mut buf)?;
    let text = std::str::from_utf8(&raw[..raw.len() - 1]).map_err(|_| LINUX_ENOEXEC)?;
    Ok(text.to_string())
}

/// A NULL-terminated guest array of string pointers, as `execve` takes them.
pub(crate) fn guest_string_array(mem: &dyn Mem, addr: u64) -> Result<Vec<String>, u64> {
    let mut out = Vec::new();
    if addr == 0 {
        return Ok(out);
    }
    for i in 0..MAX_EXEC_ARGS {
        // Checked: `addr` is the guest's, and an array near the top of the space would wrap.
        let at = addr.checked_add(8 * i).ok_or(LINUX_EFAULT)?;
        let p = mem.read_u64(at).map_err(|_| LINUX_EFAULT)?;
        if p == 0 {
            return Ok(out);
        }
        out.push(guest_string(mem, p)?);
    }
    Err(LINUX_E2BIG)
}

/// The same, then rewritten into the path the guest's filesystem view calls for. `buf` has to
/// hold the guest path plus the `--fs-root` prefix, in the legacy view. `follow_last` is whether
/// the syscall follows a symlink in the final component. Legacy view only: every Stack-mode arm
/// resolves through `BlockingOp::LayerResolve` (see [`Process::stack_resolve_pass`]), because a
/// layer walk allocates and must not run in the handler.
pub(crate) fn guest_path<'b>(
    fs: &FsView,
    mem: &dyn Mem,
    addr: u64,
    follow_last: bool,
    buf: &'b mut [u8],
) -> Result<&'b [u8], u64> {
    let mut raw = [0u8; GUEST_PATH_MAX];
    let raw = guest_path_raw(mem, addr, &mut raw)?;
    match fs {
        FsView::Legacy(root) => Ok(root.resolve(raw, follow_last, buf)?.as_bytes()),
        // Unreachable: the Stack arms dispatch to the staged path before calling this.
        FsView::Stack(_) => Err(LINUX_ENOSYS),
    }
}

/// Linux's `wait4` option bits as Darwin's, or `None` for a bit neither defines.
///
/// `WNOHANG` and `WUNTRACED` agree; `WCONTINUED` is 8 on Linux and 0x10 on Darwin.
pub(crate) fn host_wait_options(options: i32) -> Option<i32> {
    let mut host = 0;
    for (linux, darwin) in [
        (LINUX_WNOHANG, sys::WNOHANG),
        (LINUX_WUNTRACED, sys::WUNTRACED),
        (LINUX_WCONTINUED, sys::WCONTINUED),
    ] {
        if options & linux != 0 {
            host |= darwin;
        }
    }
    (options & !(LINUX_WNOHANG | LINUX_WUNTRACED | LINUX_WCONTINUED) == 0).then_some(host)
}

/// Linux `O_*` bits to Darwin's. The two agree on nothing but `O_RDONLY`, so every bit that matters
/// is translated by name.
pub(crate) fn host_open_flags(flags: u64) -> i32 {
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
        (LINUX_O_NOFOLLOW, sys::O_NOFOLLOW),
        (LINUX_O_CLOEXEC, sys::O_CLOEXEC),
    ] {
        if flags & linux != 0 {
            out |= darwin;
        }
    }
    out
}

/// Darwin's `O_ACCMODE`: the two low bits of an `O_*` word, which are the access mode.
const DARWIN_O_ACCMODE: i32 = 0o3;

/// Darwin `O_*` bits back to Linux's, which is what `F_GETFL` answers with.
pub(crate) fn linux_open_flags(flags: i32) -> u64 {
    let mut out = match flags & DARWIN_O_ACCMODE {
        sys::O_WRONLY => LINUX_O_WRONLY,
        sys::O_RDWR => LINUX_O_RDWR,
        _ => 0,
    };
    for (linux, darwin) in [
        (LINUX_O_CREAT, sys::O_CREAT),
        (LINUX_O_EXCL, sys::O_EXCL),
        (LINUX_O_TRUNC, sys::O_TRUNC),
        (LINUX_O_APPEND, sys::O_APPEND),
        (LINUX_O_NONBLOCK, sys::O_NONBLOCK),
        (LINUX_O_DIRECTORY, sys::O_DIRECTORY),
        (LINUX_O_NOFOLLOW, sys::O_NOFOLLOW),
        (LINUX_O_CLOEXEC, sys::O_CLOEXEC),
    ] {
        if flags & darwin != 0 {
            out |= linux;
        }
    }
    out
}

/// Linux `RLIMIT_*` to Darwin's. The two agree up to `RLIMIT_CORE` and then reorder: Linux puts
/// `NPROC` at 6 and `NOFILE` at 7, Darwin the other way round.
fn darwin_rlimit(resource: u64) -> Option<i32> {
    Some(match resource {
        0 => 0, // CPU
        1 => 1, // FSIZE
        2 => 2, // DATA
        3 => 3, // STACK
        4 => 4, // CORE
        5 => 5, // RSS
        6 => 7, // NPROC
        7 => 8, // NOFILE
        8 => 6, // MEMLOCK
        9 => 5, // AS, which Darwin calls RSS
        _ => return None,
    })
}

/// Translate the one Linux `AT_*` flag a syscall takes into Darwin's. One flag, named by the
/// caller, rather than a table keyed on the value: `AT_EACCESS` and `AT_REMOVEDIR` are both `0x200`
/// on Linux. Any other bit is `EINVAL` — except `AT_NO_AUTOMOUNT`, which is accepted and dropped:
/// macOS has no automounts, so the flag cannot change what the host does.
/// Whether a `dirfd` argument is Linux's `AT_FDCWD`. The kernel reads it as a 32-bit int,
/// so a guest may pass -100 zero-extended; compare the low 32 bits, sign-extended.
pub(crate) fn is_at_fdcwd(dirfd: u64) -> bool {
    dirfd as u32 as i32 as i64 == AT_FDCWD
}

/// What a `newfstatat`/`statx` call stats: the descriptor itself, or a path.
pub(crate) enum StatTarget<'b> {
    Fd(i32),
    Path {
        dir: i32,
        path: &'b [u8],
        flags: i32,
    },
}

pub(crate) fn host_at_flag(flags: u64, linux: u64, darwin: i32) -> Result<i32, u64> {
    let flags = flags & !LINUX_AT_NO_AUTOMOUNT;
    if flags & !linux != 0 {
        return Err(LINUX_EINVAL);
    }
    Ok(if flags & linux != 0 { darwin } else { 0 })
}

/// `poll`'s timeout is a plain `int` of milliseconds, not a `timespec` pointer like `ppoll`'s:
/// negative waits forever (`-1` for the host `poll`), zero is a single non-blocking check.
pub(crate) fn poll_timeout_ms(timeout: i32) -> i32 {
    if timeout < 0 {
        -1
    } else {
        timeout
    }
}

/// Read a guest `struct timespec` as a duration from now.
pub(crate) fn guest_duration(mem: &dyn Mem, addr: u64) -> Result<Duration, u64> {
    let Ok(sec) = mem.read_u64(addr) else {
        return Err(LINUX_EFAULT);
    };
    let Ok(nsec) = mem.read_u64(addr + 8) else {
        return Err(LINUX_EFAULT);
    };
    if nsec >= NSEC_PER_SEC {
        return Err(LINUX_EINVAL);
    }
    Ok(Duration::new(sec, nsec as u32))
}

/// Read a guest `struct timespec` as a host one, for `utimensat`.
pub(crate) fn guest_timespec(mem: &dyn Mem, addr: u64) -> Result<sys::Timespec, u64> {
    let Ok(sec) = mem.read_u64(addr) else {
        return Err(LINUX_EFAULT);
    };
    let Ok(nsec) = mem.read_u64(addr + 8) else {
        return Err(LINUX_EFAULT);
    };
    Ok(sys::Timespec {
        tv_sec: sec as i64,
        tv_nsec: nsec as i64,
    })
}

/// The Linux syscalls cold does not implement. Two kinds: the ones Darwin has no equivalent for at
/// all (`epoll`, `eventfd`, sockets, `io_uring`), and the ones whose signature differs enough that
/// translating them is real work (the `xattr` family, `readv`/`preadv`).
///
/// They answer `ENOSYS` with a warning rather than aborting: a guest that probes for one is asking
/// a question. A number that is neither here nor implemented aborts. Numbers only: the name is
/// looked up in the kernel table (`syscall_name`), so the two can never disagree.
pub(crate) const UNSUPPORTED_SYSCALLS: &[u64] = &[
    0,
    1,
    2,
    3,
    4,
    // nr 7 is `fsetxattr` in asm-generic, but cold answers it as `poll` — see LINUX_SYS_POLL.
    18,
    LINUX_SYS_EVENTFD2,
    LINUX_SYS_EPOLL_CREATE1,
    LINUX_SYS_EPOLL_CTL,
    LINUX_SYS_EPOLL_PWAIT,
    26,
    27,
    28,
    30,
    31,
    32,
    39,
    40,
    41,
    42,
    45,
    47,
    51,
    58,
    60,
    65,
    69,
    70,
    71,
    72,
    74,
    75,
    76,
    77,
    81,
    84,
    85,
    86,
    87,
    89,
    90,
    91,
    92,
    95,
    97,
    102,
    103,
    104,
    105,
    106,
    107,
    108,
    109,
    110,
    111,
    112,
    116,
    117,
    118,
    119,
    120,
    121,
    122,
    125,
    126,
    127,
    128,
    130,
    133,
    136,
    137,
    138,
    140,
    141,
    142,
    143,
    144,
    145,
    146,
    147,
    148,
    149,
    150,
    151,
    152,
    159,
    161,
    162,
    163,
    164,
    168,
    170,
    171,
    180,
    181,
    182,
    183,
    184,
    185,
    186,
    187,
    188,
    189,
    190,
    191,
    192,
    193,
    194,
    195,
    196,
    197,
    198,
    199,
    200,
    201,
    202,
    203,
    204,
    205,
    206,
    207,
    208,
    209,
    210,
    211,
    212,
    216,
    217,
    218,
    219,
    221,
    223,
    224,
    225,
    227,
    228,
    229,
    230,
    231,
    232,
    234,
    235,
    236,
    237,
    238,
    239,
    240,
    241,
    242,
    243,
    260,
    262,
    263,
    264,
    265,
    266,
    267,
    268,
    269,
    270,
    271,
    272,
    273,
    274,
    275,
    277,
    279,
    280,
    281,
    282,
    284,
    285,
    286,
    287,
    288,
    289,
    290,
    292,
    294,
    424,
    425,
    426,
    427,
    428,
    429,
    430,
    431,
    432,
    433,
    434,
    436,
    437,
    438,
    439,
    440,
    441,
    442,
    443,
    444,
    445,
    446,
    447,
    448,
    449,
    450,
];

/// Rebuild the guest's `struct statfs` from Darwin's. Linux's is 120 bytes with `f_type` first;
/// Darwin's is 2168 with the block counts in a different order. `f_type` is zero, which is what
/// Linux reports for an unknown filesystem.
pub(crate) fn write_statfs(mem: &mut dyn Mem, addr: u64, st: &sys::DarwinStatFs) -> SysResult {
    let mut out = [0u8; STATFS_SIZE];
    for (off, v) in [
        (8, st.bsize),
        (16, st.blocks),
        (24, st.bfree),
        (32, st.bavail),
        (40, st.files),
        (48, st.ffree),
        (64, st.namelen),
        (72, st.bsize),
    ] {
        out[off..off + 8].copy_from_slice(&(v as i64).to_le_bytes());
    }
    out[56..60].copy_from_slice(&st.fsid[0].to_le_bytes());
    out[60..64].copy_from_slice(&st.fsid[1].to_le_bytes());
    match mem.copy_to(addr, &out) {
        Ok(()) => SysResult::Value(0),
        Err(_) => SysResult::Value(errno(LINUX_EFAULT)),
    }
}

/// Linux aarch64's `struct stat`: 128 bytes, with `st_dev` and `st_ino` first.
pub(crate) const LINUX_STAT_SIZE: usize = 128;

/// `struct timespec`: two 64-bit fields on both systems, so only the values need translating.
pub(crate) const TIMESPEC_SIZE: usize = 16;

/// `struct utsname`: six 65-byte fields.
const UTSNAME_SIZE: usize = UTSNAME_FIELD_LEN * UTSNAME_FIELDS;

/// `sched_getaffinity`'s mask: Linux refuses less than one word (`EINVAL` below 8) and its
/// real cap is `nr_cpu_ids`-based, not a fixed constant. cold caps at 128 bytes = 1024 CPUs
/// (userspace `CPU_SETSIZE`): accepted, because no reachable host has more CPUs than that, so
/// the cap is indistinguishable from Linux's own `min(len, cpumask_bytes)` for any real guest.
const AFFINITY_MIN_LEN: u64 = 8;
const AFFINITY_MAX_LEN: u64 = 128;

/// `struct linux_dirent64`'s `d_reclen`, which is what says where the next record starts.
const DIRENT_RECLEN_OFFSET: usize = 16;

/// A `struct timespec` as the guest's 16 bytes.
fn timespec_bytes(ts: &sys::Timespec) -> [u8; TIMESPEC_SIZE] {
    let mut out = [0u8; TIMESPEC_SIZE];
    let (sec, nsec) = out.split_at_mut(TIMESPEC_SIZE / 2);
    sec.copy_from_slice(&ts.tv_sec.to_le_bytes());
    nsec.copy_from_slice(&ts.tv_nsec.to_le_bytes());
    out
}

/// The first signal number `sig_pending` has no bit for. `u128` holds 1..=127, so Linux's 64 fits.
pub(crate) const PENDING_SIG_MAX: u64 = 128;

/// Rebuild the guest's `struct stat` from Darwin's. The two disagree on the order of every field
/// and on the width of half of them, so this is a field-by-field copy.
pub(crate) fn write_stat(mem: &mut dyn Mem, addr: u64, st: &sys::DarwinStat) -> SysResult {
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

/// Linux aarch64's `struct statx` (asm-generic): 256 bytes, `stx_mask` first and four
/// 16-byte timestamps after `stx_attributes_mask`.
pub(crate) const STATX_SIZE: usize = 256;
pub(crate) const STATX_OFF_MASK: usize = 0;
pub(crate) const STATX_OFF_BLKSIZE: usize = 4;
pub(crate) const STATX_OFF_NLINK: usize = 16;
pub(crate) const STATX_OFF_UID: usize = 20;
pub(crate) const STATX_OFF_GID: usize = 24;
pub(crate) const STATX_OFF_MODE: usize = 28;
pub(crate) const STATX_OFF_INO: usize = 32;
pub(crate) const STATX_OFF_SIZE: usize = 40;
pub(crate) const STATX_OFF_BLOCKS: usize = 48;
pub(crate) const STATX_OFF_ATIME: usize = 64;
pub(crate) const STATX_OFF_BTIME: usize = 80;
pub(crate) const STATX_OFF_CTIME: usize = 96;
pub(crate) const STATX_OFF_MTIME: usize = 112;
pub(crate) const STATX_OFF_RDEV_MAJOR: usize = 128;
pub(crate) const STATX_OFF_RDEV_MINOR: usize = 132;
pub(crate) const STATX_OFF_DEV_MAJOR: usize = 136;
pub(crate) const STATX_OFF_DEV_MINOR: usize = 140;
/// `stx_mask` bits for the fields cold fills: everything in `struct stat` plus the birth time,
/// which Darwin always has.
pub(crate) const STATX_BASIC_STATS: u32 = 0x7ff;
pub(crate) const STATX_BTIME: u32 = 0x800;

/// Linux's `MKDEV` split of a `dev_t`: major in bits 8..20, minor in bits 0..8 and 12..32.
pub(crate) const DEV_MAJOR_SHIFT: u64 = 8;
pub(crate) const DEV_MAJOR_MASK: u64 = 0xfff;
pub(crate) const DEV_MINOR_LOW_MASK: u64 = 0xff;
pub(crate) const DEV_MINOR_HIGH_MASK: u64 = 0xffff_ff00;
pub(crate) const DEV_MINOR_HIGH_SHIFT: u64 = 12;

pub(crate) fn gnu_dev_major(dev: u64) -> u32 {
    ((dev >> DEV_MAJOR_SHIFT) & DEV_MAJOR_MASK) as u32
}

pub(crate) fn gnu_dev_minor(dev: u64) -> u32 {
    ((dev & DEV_MINOR_LOW_MASK) | ((dev >> DEV_MINOR_HIGH_SHIFT) & DEV_MINOR_HIGH_MASK)) as u32
}

/// Rebuild the guest's `struct statx` from Darwin's `struct stat`. The mask argument is ignored:
/// cold fills every basic field, so it reports `STATX_BASIC_STATS | STATX_BTIME` back.
pub(crate) fn write_statx(mem: &mut dyn Mem, addr: u64, st: &sys::DarwinStat) -> SysResult {
    let mut out = [0u8; STATX_SIZE];
    let mut put = |off: usize, bytes: &[u8]| out[off..off + bytes.len()].copy_from_slice(bytes);
    put(
        STATX_OFF_MASK,
        &(STATX_BASIC_STATS | STATX_BTIME).to_le_bytes(),
    );
    put(STATX_OFF_BLKSIZE, &(st.st_blksize as u32).to_le_bytes());
    // `stx_attributes` stays zero: no STATX_ATTR_* bit is derivable from a Darwin `stat`.
    put(STATX_OFF_NLINK, &st.st_nlink.to_le_bytes());
    put(STATX_OFF_UID, &st.st_uid.to_le_bytes());
    put(STATX_OFF_GID, &st.st_gid.to_le_bytes());
    put(STATX_OFF_MODE, &st.st_mode.to_le_bytes());
    put(STATX_OFF_INO, &st.st_ino.to_le_bytes());
    put(STATX_OFF_SIZE, &st.st_size.to_le_bytes());
    put(STATX_OFF_BLOCKS, &st.st_blocks.to_le_bytes());
    for (off, ts) in [
        (STATX_OFF_ATIME, &st.st_atimespec),
        (STATX_OFF_BTIME, &st.st_birthtimespec),
        (STATX_OFF_CTIME, &st.st_ctimespec),
        (STATX_OFF_MTIME, &st.st_mtimespec),
    ] {
        put(off, &ts.tv_sec.to_le_bytes());
        put(off + 8, &(ts.tv_nsec as u32).to_le_bytes());
    }
    put(
        STATX_OFF_RDEV_MAJOR,
        &gnu_dev_major(st.st_rdev as u64).to_le_bytes(),
    );
    put(
        STATX_OFF_RDEV_MINOR,
        &gnu_dev_minor(st.st_rdev as u64).to_le_bytes(),
    );
    put(
        STATX_OFF_DEV_MAJOR,
        &gnu_dev_major(st.st_dev as u64).to_le_bytes(),
    );
    put(
        STATX_OFF_DEV_MINOR,
        &gnu_dev_minor(st.st_dev as u64).to_le_bytes(),
    );
    match mem.copy_to(addr, &out) {
        Ok(()) => SysResult::Value(0),
        Err(_) => SysResult::Value(errno(LINUX_EFAULT)),
    }
}

/// The block size cold reports for layer files: a layer carries no filesystem geometry, so
/// `stat`/`statx` fill a fixed block size and zero block counts.
const LAYER_STAT_BLKSIZE: i32 = 4096;

/// A layer's [`LayerStat`] as the Darwin `struct stat` `write_stat`/`write_statx` already
/// serialize, so the two views produce byte-identical `struct stat` layouts. Fields the layer
/// does not carry (dev, block counts, birth time) are zero.
pub(crate) fn darwin_stat_from_layer(st: &LayerStat) -> sys::DarwinStat {
    let ts = |sec: i64| sys::Timespec {
        tv_sec: sec,
        tv_nsec: 0,
    };
    sys::DarwinStat {
        st_dev: 0,
        st_mode: st.mode as u16,
        st_nlink: st.nlink as u16,
        st_ino: st.ino,
        st_uid: st.uid,
        st_gid: st.gid,
        st_rdev: st.rdev as i32,
        st_atimespec: ts(st.atime),
        st_mtimespec: ts(st.mtime),
        st_ctimespec: ts(st.ctime),
        st_birthtimespec: ts(0),
        st_size: st.size as i64,
        st_blocks: 0,
        st_blksize: LAYER_STAT_BLKSIZE,
        st_flags: 0,
        st_gen: 0,
        st_lspare: 0,
        st_qspare: [0; 2],
    }
}

/// The synthetic `statfs` a layer stack reports: the layers expose no filesystem geometry, so
/// cold answers with a fixed block size and fixed block/file counts rather than reaching
/// through to one layer's host fs. TODO: a per-layer `statfs` once the proc/9p layers land.
const LAYER_STATFS_BSIZE: u64 = 4096;
const LAYER_STATFS_BLOCKS: u64 = 1 << 30;
const LAYER_STATFS_FILES: u64 = 1 << 20;

/// The synthetic `statfs` for `statfs`/`fstatfs` in `FsView::Stack` mode.
pub(crate) fn write_layer_statfs(mem: &mut dyn Mem, addr: u64) -> SysResult {
    let st = sys::DarwinStatFs {
        bsize: LAYER_STATFS_BSIZE,
        blocks: LAYER_STATFS_BLOCKS,
        bfree: LAYER_STATFS_BLOCKS,
        bavail: LAYER_STATFS_BLOCKS,
        files: LAYER_STATFS_FILES,
        ffree: LAYER_STATFS_FILES,
        fsid: [0; 2],
        namelen: NAME_MAX as u64,
    };
    write_statfs(mem, addr, &st)
}

/// Serialize layer directory entries as the Linux `linux_dirent64` stream
/// `dir_records_out` consumes — the same record layout `sys::read_dir` produces for host
/// directories.
pub(crate) fn dirents_stream(ents: &[DirEnt]) -> Vec<u8> {
    let mut out = Vec::new();
    for e in ents {
        let namlen = e.name.len();
        if namlen == 0 || namlen > NAME_MAX {
            continue;
        }
        // 19 bytes of header, the name, a NUL, then padding to 8 — as `sys::read_dir` writes.
        let reclen = (sys::LINUX_DIRENT_HDR + namlen + 1 + 7) & !7;
        let at = out.len();
        out.resize(at + reclen, 0);
        out[at..at + 8].copy_from_slice(&e.ino.to_le_bytes());
        // `d_off` is the offset of the *next* record, as Linux puts there.
        out[at + 8..at + 16].copy_from_slice(&((at + reclen) as i64).to_le_bytes());
        out[at + 16..at + 18].copy_from_slice(&(reclen as u16).to_le_bytes());
        out[at + 18] = e.kind;
        out[at + sys::LINUX_DIRENT_HDR..at + sys::LINUX_DIRENT_HDR + namlen]
            .copy_from_slice(&e.name);
    }
    out
}

/// The kernel's `struct termios` (asm-generic, NCCS=19): 36 bytes, `c_line` at 16, `c_cc` at
/// 17. This is what the `TCGETS` ioctl fills — not glibc's 60-byte userspace struct, which
/// libc translates from this one itself; writing 60 bytes would overrun the caller's buffer.
pub(crate) const LINUX_TERMIOS_SIZE: usize = 36;
pub(crate) const TERMIOS_OFF_IFLAG: usize = 0;
pub(crate) const TERMIOS_OFF_OFLAG: usize = 4;
pub(crate) const TERMIOS_OFF_CFLAG: usize = 8;
pub(crate) const TERMIOS_OFF_LFLAG: usize = 12;
pub(crate) const TERMIOS_OFF_CC: usize = 17;
/// `struct termios2` (`TCGETS2`): the 36-byte termios plus two 4-byte speed fields.
pub(crate) const LINUX_TERMIOS2_SIZE: usize = 44;
pub(crate) const TERMIOS2_OFF_ISPEED: usize = 36;
pub(crate) const TERMIOS2_OFF_OSPEED: usize = 40;

/// One flag bit on each side, as `(linux, darwin)` pairs, from the two systems' `termbits.h`.
/// Bits with no counterpart on the other side are dropped: this is a read-only report, so a
/// dropped bit loses information but cannot change the host's terminal.
pub(crate) const TERMIOS_IFLAG_MAP: &[(u32, u64)] = &[
    (0x1, 0x1),     // IGNBRK
    (0x2, 0x2),     // BRKINT
    (0x4, 0x4),     // IGNPAR
    (0x8, 0x8),     // PARMRK
    (0x10, 0x10),   // INPCK
    (0x20, 0x20),   // ISTRIP
    (0x40, 0x40),   // INLCR
    (0x80, 0x80),   // IGNCR
    (0x100, 0x100), // ICRNL
    // No IUCLC: Darwin's 0x200 is IXON, and Linux's IUCLC has no Darwin bit.
    (0x400, 0x200),   // IXON
    (0x800, 0x800),   // IXANY
    (0x1000, 0x400),  // IXOFF
    (0x2000, 0x2000), // IMAXBEL
    (0x4000, 0x4000), // IUTF8
];
pub(crate) const TERMIOS_OFLAG_MAP: &[(u32, u64)] = &[
    (0x1, 0x1),      // OPOST
    (0x4, 0x2),      // ONLCR
    (0x8, 0x10),     // OCRNL
    (0x10, 0x20),    // ONOCR
    (0x20, 0x40),    // ONLRET
    (0x40, 0x80),    // OFILL
    (0x80, 0x20000), // OFDEL; the NLDLY..FFDLY delay fields only matter for writes
];
pub(crate) const TERMIOS_CFLAG_MAP: &[(u32, u64)] = &[
    (0x40, 0x400),           // CSTOPB
    (0x80, 0x800),           // CREAD
    (0x100, 0x1000),         // PARENB
    (0x200, 0x2000),         // PARODD
    (0x400, 0x4000),         // HUPCL
    (0x800, 0x8000),         // CLOCAL
    (0x8000_0000, 0x3_0000), // CRTSCTS
];
pub(crate) const TERMIOS_LFLAG_MAP: &[(u32, u64)] = &[
    (0x1, 0x80),           // ISIG
    (0x2, 0x100),          // ICANON
    (0x8, 0x8),            // ECHO
    (0x10, 0x2),           // ECHOE
    (0x20, 0x4),           // ECHOK
    (0x40, 0x10),          // ECHONL
    (0x80, 0x8000_0000),   // NOFLSH
    (0x100, 0x40_0000),    // TOSTOP
    (0x200, 0x40),         // ECHOCTL
    (0x400, 0x20),         // ECHOPRT
    (0x800, 0x1),          // ECHOKE
    (0x1000, 0x80_0000),   // FLUSHO
    (0x4000, 0x2000_0000), // PENDIN
    (0x8000, 0x400),       // IEXTEN
    (0x1_0000, 0x800),     // EXTPROC
];
/// `c_cc` index on each side, as `(linux, darwin)` pairs. Linux's `VSWTC` has no Darwin slot.
pub(crate) const TERMIOS_CC_MAP: &[(usize, usize)] = &[
    (0, 8),   // VINTR
    (1, 9),   // VQUIT
    (2, 3),   // VERASE
    (3, 5),   // VKILL
    (4, 0),   // VEOF
    (5, 17),  // VTIME
    (6, 16),  // VMIN
    (8, 12),  // VSTART
    (9, 13),  // VSTOP
    (10, 10), // VSUSP
    (11, 1),  // VEOL
    (12, 6),  // VREPRINT
    (13, 15), // VDISCARD
    (14, 4),  // VWERASE
    (15, 14), // VLNEXT
    (16, 2),  // VEOL2
];
/// `(linux B* constant, rate)`: Darwin's `B*` constants are the rates themselves, Linux's are
/// indices into this table.
pub(crate) const TERMIOS_BAUD_MAP: &[(u32, u32)] = &[
    (0x0, 0), // B0
    (0x1, 50),
    (0x2, 75),
    (0x3, 110),
    (0x4, 134),
    (0x5, 150),
    (0x6, 200),
    (0x7, 300),
    (0x8, 600),
    (0x9, 1200),
    (0xa, 1800),
    (0xb, 2400),
    (0xc, 4800),
    (0xd, 9600),
    (0xe, 19200),
    (0xf, 38400),
    (0x1001, 57600),
    (0x1002, 115200),
    (0x1003, 230400),
    (0x1004, 460800),
    (0x1005, 500000),
    (0x1006, 576000),
    (0x1007, 921600),
    (0x1008, 1000000),
    (0x1009, 1152000),
    (0x100a, 1500000),
    (0x100b, 2000000),
    (0x100c, 2500000),
    (0x100d, 3000000),
    (0x100e, 3500000),
    (0x100f, 4000000),
];
/// `CSIZE` is a two-bit field, not a flag, so it is mapped by value. Darwin's `CS5` is zero like
/// Linux's, so only the other three need names.
pub(crate) const DARWIN_CS_SIZE: u64 = 0x300;
pub(crate) const DARWIN_CS6: u64 = 0x100;
pub(crate) const DARWIN_CS7: u64 = 0x200;
pub(crate) const DARWIN_CS8: u64 = 0x300;
pub(crate) const LINUX_CS6: u32 = 0x10;
pub(crate) const LINUX_CS7: u32 = 0x20;
pub(crate) const LINUX_CS8: u32 = 0x30;
/// `B0`, the index an unknown rate reports as.
pub(crate) const LINUX_B0: u32 = 0;

/// Translate a Darwin `termios` into the kernel's 36-byte Linux one, for read-only `TCGETS`.
/// The kernel layout has no speed fields: the baud is the `CBAUD` index in `c_cflag`.
pub(crate) fn linux_termios_bytes(t: &sys::DarwinTermios) -> [u8; LINUX_TERMIOS_SIZE] {
    fn map_flags(map: &[(u32, u64)], darwin: u64) -> u32 {
        let mut out = 0;
        for (linux, darwin_bit) in map {
            if darwin & darwin_bit != 0 {
                out |= linux;
            }
        }
        out
    }
    let mut out = [0u8; LINUX_TERMIOS_SIZE];
    let mut put = |off: usize, bytes: &[u8]| out[off..off + bytes.len()].copy_from_slice(bytes);
    put(
        TERMIOS_OFF_IFLAG,
        &map_flags(TERMIOS_IFLAG_MAP, t.c_iflag).to_le_bytes(),
    );
    put(
        TERMIOS_OFF_OFLAG,
        &map_flags(TERMIOS_OFLAG_MAP, t.c_oflag).to_le_bytes(),
    );
    let csize = match t.c_cflag & DARWIN_CS_SIZE {
        DARWIN_CS6 => LINUX_CS6,
        DARWIN_CS7 => LINUX_CS7,
        DARWIN_CS8 => LINUX_CS8,
        _ => 0, // CS5 is zero on both
    };
    let rate = t.c_ospeed as u32;
    let baud = TERMIOS_BAUD_MAP
        .iter()
        .find(|(_, r)| *r == rate)
        .map(|(b, _)| *b)
        .unwrap_or(LINUX_B0);
    put(
        TERMIOS_OFF_CFLAG,
        &(csize | map_flags(TERMIOS_CFLAG_MAP, t.c_cflag) | baud).to_le_bytes(),
    );
    put(
        TERMIOS_OFF_LFLAG,
        &map_flags(TERMIOS_LFLAG_MAP, t.c_lflag).to_le_bytes(),
    );
    // Darwin has no `c_line`, so it stays zero.
    for (linux, darwin) in TERMIOS_CC_MAP {
        out[TERMIOS_OFF_CC + linux] = t.c_cc[*darwin];
    }
    out
}

/// The 44-byte `struct termios2` `TCGETS2` fills: the termios above plus the two rates.
pub(crate) fn linux_termios2_bytes(t: &sys::DarwinTermios) -> [u8; LINUX_TERMIOS2_SIZE] {
    let mut out = [0u8; LINUX_TERMIOS2_SIZE];
    out[..LINUX_TERMIOS_SIZE].copy_from_slice(&linux_termios_bytes(t));
    out[TERMIOS2_OFF_ISPEED..TERMIOS2_OFF_ISPEED + 4]
        .copy_from_slice(&(t.c_ispeed as u32).to_le_bytes());
    out[TERMIOS2_OFF_OSPEED..TERMIOS2_OFF_OSPEED + 4]
        .copy_from_slice(&(t.c_ospeed as u32).to_le_bytes());
    out
}

// Linux `TCSETS`/`TCSETSW`/`TCSETSF` (`_IOW('T', 2..=4, struct termios)`) and the `*2`
// spellings, which carry `struct termios2` instead. The direction/size/type bits are part of
// the request, same as `TCGETS2`.
pub(crate) const LINUX_TCSETS: u64 = 0x5402;
pub(crate) const LINUX_TCSETSW: u64 = 0x5403;
pub(crate) const LINUX_TCSETSF: u64 = 0x5404;
pub(crate) const LINUX_TCSETS2: u64 = 0x402C_542B;
pub(crate) const LINUX_TCSETSW2: u64 = 0x402C_542C;
pub(crate) const LINUX_TCSETSF2: u64 = 0x402C_542D;
/// Linux's `CBAUD` field of `c_cflag`: the baud *index* the `B*` constants number.
pub(crate) const LINUX_CBAUD_MASK: u32 = 0x100f;

/// Translate the guest's kernel-layout `struct termios` (what `TCSETS` passes) into Darwin's
/// 72-byte one. The reverse of [`linux_termios_bytes`]: same maps, other direction, and the baud
/// index becomes the rate Darwin stores in `c_ispeed`/`c_ospeed` (Darwin has no `CBAUD`
/// field, so `c_cflag` carries none).
pub(crate) fn darwin_termios_from_linux(raw: &[u8; LINUX_TERMIOS_SIZE]) -> sys::DarwinTermios {
    fn map_flags(map: &[(u32, u64)], linux: u32) -> u64 {
        let mut out = 0;
        for (linux_bit, darwin_bit) in map {
            if linux & linux_bit != 0 {
                out |= darwin_bit;
            }
        }
        out
    }
    let get = |off: usize| u32::from_le_bytes(raw[off..off + 4].try_into().unwrap());
    let iflag = map_flags(TERMIOS_IFLAG_MAP, get(TERMIOS_OFF_IFLAG));
    let oflag = map_flags(TERMIOS_OFLAG_MAP, get(TERMIOS_OFF_OFLAG));
    let lflag = map_flags(TERMIOS_LFLAG_MAP, get(TERMIOS_OFF_LFLAG));
    let linux_cflag = get(TERMIOS_OFF_CFLAG);
    let csize = match linux_cflag & (LINUX_CS6 | LINUX_CS7 | LINUX_CS8) {
        LINUX_CS6 => DARWIN_CS6,
        LINUX_CS7 => DARWIN_CS7,
        LINUX_CS8 => DARWIN_CS8,
        _ => 0,
    };
    let baud = linux_cflag & LINUX_CBAUD_MASK;
    let rate = TERMIOS_BAUD_MAP
        .iter()
        .find(|(b, _)| *b == baud)
        .map(|(_, r)| *r)
        .unwrap_or(0);
    let cflag = csize | map_flags(TERMIOS_CFLAG_MAP, linux_cflag);
    let mut c_cc = [0u8; sys::DARWIN_NCCS];
    for (linux, darwin) in TERMIOS_CC_MAP {
        c_cc[*darwin] = raw[TERMIOS_OFF_CC + linux];
    }
    sys::DarwinTermios {
        c_iflag: iflag,
        c_oflag: oflag,
        c_cflag: cflag,
        c_lflag: lflag,
        c_cc,
        c_ispeed: rate as u64,
        c_ospeed: rate as u64,
    }
}

/// `darwin_termios_from_linux` with the two explicit rates `struct termios2` carries.
pub(crate) fn darwin_termios2_from_linux(raw: &[u8; LINUX_TERMIOS2_SIZE]) -> sys::DarwinTermios {
    let mut t = darwin_termios_from_linux(raw[..LINUX_TERMIOS_SIZE].try_into().unwrap());
    t.c_ispeed = u32::from_le_bytes(
        raw[TERMIOS2_OFF_ISPEED..TERMIOS2_OFF_ISPEED + 4]
            .try_into()
            .unwrap(),
    ) as u64;
    t.c_ospeed = u32::from_le_bytes(
        raw[TERMIOS2_OFF_OSPEED..TERMIOS2_OFF_OSPEED + 4]
            .try_into()
            .unwrap(),
    ) as u64;
    t
}

// Linux asm-generic's xattr syscalls (the `fsetxattr` slot, 7, is `poll` here — see
// `LINUX_SYS_POLL`). `l*` variants add `XATTR_NOFOLLOW`, which Linux spells by name.
pub(crate) const LINUX_SYS_SETXATTR: u64 = 5;
pub(crate) const LINUX_SYS_LSETXATTR: u64 = 6;
pub(crate) const LINUX_SYS_GETXATTR: u64 = 8;
pub(crate) const LINUX_SYS_LGETXATTR: u64 = 9;
pub(crate) const LINUX_SYS_FGETXATTR: u64 = 10;
pub(crate) const LINUX_SYS_LISTXATTR: u64 = 11;
pub(crate) const LINUX_SYS_LLISTXATTR: u64 = 12;
pub(crate) const LINUX_SYS_FLISTXATTR: u64 = 13;
pub(crate) const LINUX_SYS_REMOVEXATTR: u64 = 14;
pub(crate) const LINUX_SYS_LREMOVEXATTR: u64 = 15;
pub(crate) const LINUX_SYS_FREMOVEXATTR: u64 = 16;
/// `setxattr`'s flags: create-only and replace-only.
pub(crate) const LINUX_XATTR_CREATE: u64 = 1;
pub(crate) const LINUX_XATTR_REPLACE: u64 = 2;
/// An xattr name is at most 127 bytes plus the NUL.
pub(crate) const XATTR_NAME_MAX: usize = 128;
/// `XATTR_SIZE_MAX`: the largest value `getxattr` reports.
pub(crate) const XATTR_SIZE_MAX: usize = 65536;

// Darwin errnos the xattr calls can return, which Linux numbers differently.
pub(crate) const DARWIN_ENOATTR: i32 = 93;
pub(crate) const DARWIN_ENOTSUP: i32 = 45;
pub(crate) const DARWIN_EOPNOTSUPP: i32 = 102;
pub(crate) const LINUX_ENODATA: u64 = 61;
/// Linux's `ENOTSUP` is `EOPNOTSUPP`, 95.
pub(crate) const LINUX_ENOTSUP: u64 = 95;

// Darwin's `dev_t` encoding (BSD): major in bits 24..32, minor in bits 0..24.
pub(crate) const DARWIN_DEV_MAJOR_SHIFT: u64 = 24;
pub(crate) const DARWIN_DEV_MAJOR_MASK: u64 = 0xff;
pub(crate) const DARWIN_DEV_MINOR_MASK: u64 = 0xffffff;

/// A Linux `dev_t` re-encoded as Darwin's, from the parts [`gnu_dev_major`]/[`gnu_dev_minor`] extract.
pub(crate) fn darwin_dev(major: u32, minor: u32) -> i32 {
    (((major as u64 & DARWIN_DEV_MAJOR_MASK) << DARWIN_DEV_MAJOR_SHIFT)
        | (minor as u64 & DARWIN_DEV_MINOR_MASK)) as i32
}

/// What an exec target is, from its first bytes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ImageKind {
    /// A Linux ELF for the guest's arch: cold re-execs itself as the wrapper.
    LinuxElf,
    /// A host-native executable (Mach-O): exec it directly on the host.
    HostNative,
    /// Anything else: ENOEXEC, like Linux.
    NotExecutable,
}

/// Classify `path` by its magic bytes. `arch` is the guest's arch; `None` before load.
fn classify_image(path: &str, arch: Option<crate::arch::ArchKind>) -> ImageKind {
    let mut hdr = [0u8; 20];
    // `openat` reads the path to its NUL, and a `&str`'s bytes have none: copy it into a
    // NUL-terminated buffer first. Reading past the end is UB that only *sometimes* fails —
    // it depends on the byte the allocator happens to put after the string.
    let mut nbuf = [0u8; PATH_BUF];
    if path.len() + 1 > nbuf.len() {
        return ImageKind::NotExecutable;
    }
    nbuf[..path.len()].copy_from_slice(path.as_bytes());
    if sys::read_at_path(&nbuf[..path.len() + 1], &mut hdr).is_err() {
        return ImageKind::NotExecutable;
    }
    if &hdr[..4] == b"\x7fELF" {
        let machine = u16::from_le_bytes([hdr[18], hdr[19]]);
        return match arch {
            Some(a) if a.machine() == machine => ImageKind::LinuxElf,
            _ => ImageKind::NotExecutable,
        };
    }
    // Mach-O: 32/64-bit magic, either byte order, plus the fat-binary magic.
    const MACHO: [&[u8]; 4] = [
        &[0xce, 0xfa, 0xed, 0xfe],
        &[0xcf, 0xfa, 0xed, 0xfe],
        &[0xfe, 0xed, 0xfa, 0xce],
        &[0xfe, 0xed, 0xfa, 0xcf],
    ];
    if MACHO.iter().any(|m| hdr[..4] == **m) || hdr[..4] == [0xca, 0xfe, 0xba, 0xbe] {
        return ImageKind::HostNative;
    }
    ImageKind::NotExecutable
}

/// Copy whole `linux_dirent64` records from `guest`'s cached listing into `buf`, advancing the
/// cursor, and return what the guest sees in a0. Shared by `translate`'s getdents64 (cache already
/// present) and `commit` after a `ReadDir` filled it.
pub(crate) fn dir_records_out(
    rt: &mut Process,
    guest: u64,
    mem: &mut dyn Mem,
    buf: u64,
    count: u64,
) -> u64 {
    let Some(dir) = rt.dir_cache(guest) else {
        return errno(LINUX_EBADF);
    };
    // Whole records only: a `d_reclen` straddling the end would be unparseable.
    let mut n = 0usize;
    while dir.pos + n < dir.stream.len() {
        let at = dir.pos + n;
        // `read_dir` writes whole records, so a header always fits.
        debug_assert!(at + sys::LINUX_DIRENT_HDR <= dir.stream.len());
        let reclen = u16::from_le_bytes([
            dir.stream[at + DIRENT_RECLEN_OFFSET],
            dir.stream[at + DIRENT_RECLEN_OFFSET + 1],
        ]) as usize;
        if n + reclen > count as usize {
            break;
        }
        n += reclen;
    }
    if n == 0 {
        // Nothing fits, and the listing is not empty: Linux says the buffer is too
        // small rather than returning 0, which reads as end-of-directory.
        return if dir.pos < dir.stream.len() {
            errno(LINUX_EINVAL)
        } else {
            0
        };
    }
    if mem.copy_to(buf, &dir.stream[dir.pos..dir.pos + n]).is_err() {
        return errno(LINUX_EFAULT);
    }
    dir.pos += n;
    n as u64
}

/// The six raw `mmap` argument registers, grouped so `mmap_exec` stays under the
/// argument-count limit without losing names.
struct MmapArgs {
    addr: u64,
    len: u64,
    prot: u64,
    flags: u64,
    fd: u64,
    off: u64,
}

impl Process {
    /// `newfstatat`/`statx` in Stack mode. `statx` selects the 256-byte layout via `statx`.
    /// Three passes over `drive`: resolve the path, `stat` it, then write the staged stat into
    /// the guest — writing a fixed struct allocates nothing, so only the layer calls leave
    /// the handler. The `AT_EMPTY_PATH` fd case dispatches on the fd variant like `fstat`.
    fn stack_stat(
        &mut self,
        mem: &mut dyn Mem,
        dirfd: u64,
        path: u64,
        flags: u64,
        buf: u64,
        statx: bool,
    ) -> SysResult {
        let mut raw = [0u8; GUEST_PATH_MAX];
        let raw = match guest_path_raw(mem, path, &mut raw) {
            Ok(r) => r,
            Err(e) => return SysResult::Value(errno(e)),
        };
        if raw.len() == 1 && flags & LINUX_AT_EMPTY_PATH != 0 {
            return match self.fd_entry(dirfd) {
                Some(Fd::Layer { handle, .. }) => {
                    let handle = Arc::clone(handle);
                    SysResult::Blocking(BlockingOp::LayerFstat { handle, buf })
                }
                _ => {
                    let Some(host) = self.host_fd(dirfd) else {
                        return SysResult::Value(errno(LINUX_EBADF));
                    };
                    match sys::fstat_fd(host) {
                        Ok(st) => {
                            if statx {
                                write_statx(mem, buf, &st)
                            } else {
                                write_stat(mem, buf, &st)
                            }
                        }
                        Err(e) => SysResult::Value(guest_errno(e)),
                    }
                }
            };
        }
        // `lstat` is `fstatat` with `AT_SYMLINK_NOFOLLOW`; `AT_EMPTY_PATH` only mattered above.
        if host_at_flag(flags & !LINUX_AT_EMPTY_PATH, LINUX_AT_SYMLINK_NOFOLLOW, 0).is_err() {
            return SysResult::Value(errno(LINUX_EINVAL));
        }
        let follow_last = flags & LINUX_AT_SYMLINK_NOFOLLOW == 0;
        if let Some(LayerStage::Stat(st)) =
            take_layer_stage_if(|s| matches!(s, LayerStage::Stat(_)))
        {
            let st = darwin_stat_from_layer(&st);
            return if statx {
                write_statx(mem, buf, &st)
            } else {
                write_stat(mem, buf, &st)
            };
        }
        match self.stack_resolve_pass(mem, dirfd, path, follow_last, 1) {
            Ok(mut ps) => {
                let p = ps.pop().unwrap();
                SysResult::Blocking(BlockingOp::LayerStatPath {
                    path: p,
                    follow_last,
                })
            }
            Err(r) => r,
        }
    }

    /// `execve`: re-exec cold with the guest's new image. Everything the host call needs is copied
    /// out here, under the lock, so `execv` runs with nothing held.
    pub(crate) fn exec_op(
        &mut self,
        mem: &mut dyn Mem,
        path: u64,
        argv: u64,
        envp: u64,
    ) -> SysResult {
        if self.exec.is_none() {
            self.warn_once(
                LINUX_SYS_EXECVE,
                "execve: cold cannot name its own binary, returning ENOSYS",
            );
            return SysResult::Value(errno(LINUX_ENOSYS));
        }
        // Only read from here on, so the spec stays borrowed; `ExecOp` is performed after the
        // lock is released, so the exe path is the one thing copied out of it.
        let spec = self.exec.as_ref().expect("checked above");
        let exe = spec.exe.clone();
        // A real `execve` reports a missing or unexecutable image to the guest, which then carries
        // on — `sh` prints "not found" and keeps going. Cold re-execs itself instead, so without
        // this check the whole process would end with a loader error. The new cold is given the
        // *host* path, which is what `load` reads.
        // In Stack mode the image is read through the stack, which allocates, so the path is
        // resolved and spooled to a temp file in `BlockingOp` passes before the `ExecOp` is
        // built here; the staged temp path arrives as `LayerStage::Image`.
        let image = if self.stack().is_some() {
            match take_layer_stage_if(|s| matches!(s, LayerStage::Image(_))) {
                Some(LayerStage::Image(img)) => img,
                _ => {
                    return match self.stack_resolve_pass(mem, AT_FDCWD as u64, path, true, 1) {
                        Ok(mut ps) => SysResult::Blocking(BlockingOp::LayerExecImage {
                            path: ps.pop().unwrap(),
                        }),
                        Err(r) => r,
                    };
                }
            }
        } else {
            match self.resolve_executable(mem, path) {
                Ok(p) => p,
                Err(e) => return SysResult::Value(errno(e)),
            }
        };
        let guest_argv = match guest_string_array(mem, argv) {
            Ok(v) => v,
            Err(e) => return SysResult::Value(errno(e)),
        };
        let envp = match guest_string_array(mem, envp) {
            Ok(v) => v,
            Err(e) => return SysResult::Value(errno(e)),
        };
        let fds = self.exec_fds();
        // The guest's argv[0] is its own; the image path is only the fallback.
        let argv0 = guest_argv.first().cloned().unwrap_or_else(|| image.clone());
        // What kind of image is this? Only a Linux ELF of the guest's own arch goes through
        // cold's re-exec wrapper; a host-native executable is exec'd directly; anything else
        // is ENOEXEC, like Linux.
        match classify_image(&image, self.arch()) {
            ImageKind::HostNative => {
                // The host program inherits the guest's descriptors at the guest's numbers.
                let mut argv = vec![argv0];
                argv.extend(guest_argv.into_iter().skip(1));
                SysResult::Exec(ExecOp {
                    exe,
                    argv,
                    envp,
                    fds,
                    host_image: Some(image),
                })
            }
            ImageKind::NotExecutable => SysResult::Value(errno(LINUX_ENOEXEC)),
            ImageKind::LinuxElf => {
                let mut cold_argv = vec![exe.display().to_string(), "load".to_string()];
                cold_argv.extend(spec.flags.iter().cloned());
                cold_argv.push("--run".to_string());
                cold_argv.push("--argv0".to_string());
                cold_argv.push(argv0);
                // The descriptor table travels as guest=host pairs. `O_CLOEXEC` needs no bookkeeping: cold
                // already set `FD_CLOEXEC`, so `execv` closes it.
                for (guest, host) in &fds {
                    cold_argv.push("--inherit-fd".to_string());
                    cold_argv.push(format!("{guest}={host}"));
                }
                // Only chroot mode tracks the cwd; the other two follow the host's, which `execv`
                // preserves.
                if self.fs().mode() == FsMode::Chroot {
                    cold_argv.push("--guest-cwd".to_string());
                    cold_argv.push(String::from_utf8_lossy(self.fs().cwd()).into_owned());
                }
                cold_argv.push(image);
                cold_argv.extend(guest_argv.into_iter().skip(1));
                SysResult::Exec(ExecOp {
                    exe,
                    argv: cold_argv,
                    envp,
                    fds,
                    host_image: None,
                })
            }
        }
    }

    /// The host path `path` names, in the legacy view, or the errno Linux would give.
    fn resolve_executable(&self, mem: &dyn Mem, path: u64) -> Result<String, u64> {
        let mut buf = [0u8; PATH_BUF];
        let host = guest_path(self.fs(), mem, path, true, &mut buf)?;
        let st = sys::fstatat_path(sys::AT_FDCWD, host).map_err(linux_errno)?;
        if st.st_mode & sys::S_IFMT != sys::S_IFREG {
            return Err(LINUX_EACCES);
        }
        if st.st_mode as u32 & EXEC_MODE_MASK == 0 {
            return Err(LINUX_EACCES);
        }
        // Drop the terminator: the caller takes a path, not a C string.
        Ok(String::from_utf8_lossy(&host[..host.len() - 1]).into_owned())
    }

    /// The guest's descriptor table as guest=host pairs, for an exec'd image. Only host
    /// descriptors can cross an exec: a layer fd has no host number to hand over.
    fn exec_fds(&self) -> Vec<(u64, i32)> {
        self.fds
            .iter()
            .enumerate()
            .filter_map(|(i, e)| match e.as_ref() {
                Some(Fd::Host(h)) => Some((i as u64, h.fd)),
                _ => None,
            })
            .collect()
    }

    /// The fd-table entry behind a guest number, or `None` if the guest never opened it.
    /// The kernel reads fd arguments as 32-bit ints, so the upper half of the register
    /// is undefined and must be truncated, not compared.
    pub(crate) fn fd_entry(&self, guest: u64) -> Option<&Fd> {
        let idx = usize::try_from(guest as u32).ok()?;
        self.fds.get(idx)?.as_ref()
    }

    /// The fd-table entry behind a guest number, mutably.
    fn fd_entry_mut(&mut self, guest: u64) -> Option<&mut Fd> {
        let idx = usize::try_from(guest as u32).ok()?;
        self.fds.get_mut(idx)?.as_mut()
    }

    /// The host descriptor behind a guest one, or `None` when the entry is a layer fd (which
    /// has no host number) or the guest never opened it.
    pub(crate) fn host_fd(&mut self, guest: u64) -> Option<i32> {
        match self.fd_entry(guest) {
            Some(Fd::Host(h)) => Some(h.fd),
            _ => None,
        }
    }

    /// The shared body of `poll` and `ppoll`: copy the guest's `pollfd` array out under the
    /// lock (so `perform` needs no guest memory), splitting each entry into a host descriptor
    /// to wait on, a layer fd that `perform` answers as ready, or a missing one (`POLLNVAL`).
    fn translate_poll(
        &mut self,
        mem: &dyn Mem,
        nr: u64,
        fds: u64,
        nfds: u64,
        timeout_ms: i32,
    ) -> SysResult {
        if nfds > MAX_IOV_COUNT {
            return SysResult::Value(errno(LINUX_EINVAL));
        }
        let mut guest_fds = Vec::with_capacity(nfds as usize);
        let mut host_fds = Vec::with_capacity(nfds as usize);
        let mut layer = Vec::with_capacity(nfds as usize);
        let mut any_layer = false;
        for i in 0..nfds {
            // Checked: `fds` is the guest's, and an array near the top would wrap.
            let Some(at) = fds.checked_add(i * POLLFD_SIZE as u64) else {
                return SysResult::Value(errno(LINUX_EFAULT));
            };
            let Ok(raw) = mem.bytes(at, POLLFD_SIZE) else {
                return SysResult::Value(errno(LINUX_EFAULT));
            };
            let guest = i32::from_ne_bytes(raw[POLLFD_FD..POLLFD_FD + 4].try_into().unwrap());
            let events =
                i16::from_ne_bytes(raw[POLLFD_EVENTS..POLLFD_EVENTS + 2].try_into().unwrap());
            // A layer fd (9p/proc) has no host number; `perform` answers it as always ready.
            let is_layer = matches!(self.fd_entry(guest as u64), Some(Fd::Layer { .. }));
            any_layer |= is_layer;
            guest_fds.push(guest);
            host_fds.push(sys::DarwinPollFd {
                // A guest number with no host descriptor stays `-1`, which `poll` skips;
                // `perform` turns it into `POLLNVAL`.
                fd: self.host_fd(guest as u64).unwrap_or(-1),
                events,
                revents: 0,
            });
            layer.push(is_layer);
        }
        if any_layer {
            self.warn_once(
                nr,
                "poll: layer (9p/proc) fds have no host descriptor; answered as always ready",
            );
        }
        SysResult::Blocking(BlockingOp::Ppoll {
            buf: fds,
            guest_fds,
            host_fds,
            layer,
            timeout_ms,
        })
    }

    /// The layer stack when the view is `FsView::Stack`; `None` means the legacy arms run.
    pub(crate) fn stack(&self) -> Option<&LayerStack> {
        match &self.fs {
            FsView::Stack(stack) => Some(stack),
            FsView::Legacy(_) => None,
        }
    }

    /// The layer stack, mutably (`chdir` sets the tracked cwd), in `BlockingOp::perform`.
    pub(crate) fn stack_mut(&mut self) -> Option<&mut LayerStack> {
        match &mut self.fs {
            FsView::Stack(stack) => Some(stack),
            FsView::Legacy(_) => None,
        }
    }

    /// One path argument copied out of the guest plus its `dirfd` base, ready for
    /// `BlockingOp::LayerResolve`. Copying out is the sanctioned inline allocation: the resolve
    /// itself runs in `perform`, off the lock.
    fn resolve_req(
        &self,
        mem: &dyn Mem,
        dirfd: u64,
        addr: u64,
        follow_last: bool,
    ) -> Result<ResolveReq, u64> {
        let mut raw = [0u8; GUEST_PATH_MAX];
        let raw = guest_path_raw(mem, addr, &mut raw)?;
        let base = self.stack_dirfd(dirfd)?.map(|b| b.to_vec());
        Ok(ResolveReq {
            raw: raw.to_vec(),
            base,
            follow_last,
        })
    }

    /// One pass of a Stack-mode path syscall: if the previous pass staged resolved paths, hand
    /// them back (`Ok`); otherwise `Err` carries the `LayerResolve` op to return, so the walk
    /// runs in `perform` and never in the handler. `n` is how many paths the arm resolves.
    fn stack_resolve_pass(
        &self,
        mem: &dyn Mem,
        dirfd: u64,
        addr: u64,
        follow_last: bool,
        n: usize,
    ) -> Result<Vec<Vec<u8>>, SysResult> {
        if let Some(LayerStage::Paths(ps)) = take_layer_stage() {
            if ps.len() == n {
                return Ok(ps);
            }
            set_layer_stage(Some(LayerStage::Paths(ps)));
        }
        let req = match self.resolve_req(mem, dirfd, addr, follow_last) {
            Ok(r) => r,
            Err(e) => return Err(SysResult::Value(errno(e))),
        };
        Err(SysResult::Blocking(BlockingOp::LayerResolve {
            raws: vec![req],
        }))
    }

    /// The same, for an arm that resolves two paths (the order matters: `linkat`/`renameat`
    /// resolve old first, then new).
    fn stack_resolve_pass2(
        &self,
        mem: &dyn Mem,
        old: (u64, u64, bool),
        new: (u64, u64, bool),
    ) -> Result<(Vec<u8>, Vec<u8>), SysResult> {
        if let Some(LayerStage::Paths(ps)) = take_layer_stage() {
            if ps.len() == 2 {
                let mut ps = ps;
                let new = ps.pop().unwrap();
                let old = ps.pop().unwrap();
                return Ok((old, new));
            }
            set_layer_stage(Some(LayerStage::Paths(ps)));
        }
        let mut raws = Vec::with_capacity(2);
        for (dirfd, addr, follow_last) in [old, new] {
            match self.resolve_req(mem, dirfd, addr, follow_last) {
                Ok(r) => raws.push(r),
                Err(e) => return Err(SysResult::Value(errno(e))),
            }
        }
        Err(SysResult::Blocking(BlockingOp::LayerResolve { raws }))
    }

    /// The base a `dirfd` argument gives relative paths in Stack mode: `AT_FDCWD` means the
    /// tracked cwd (`None`), a layer fd contributes the guest path it was opened as. A host fd
    /// has no guest path, so it cannot be a dirfd there.
    fn stack_dirfd(&self, dirfd: u64) -> Result<Option<&[u8]>, u64> {
        if is_at_fdcwd(dirfd) {
            return Ok(None);
        }
        match self.fd_entry(dirfd) {
            Some(Fd::Layer { path, .. }) => Ok(Some(path)),
            _ => Err(LINUX_EBADF),
        }
    }

    /// The host directory descriptor behind a guest one. `AT_FDCWD` is -100 on Linux and -2 on
    /// Darwin, so it is not a table lookup.
    pub(crate) fn host_dirfd(&mut self, guest: u64) -> Option<i32> {
        if is_at_fdcwd(guest) {
            Some(sys::AT_FDCWD)
        } else {
            self.host_fd(guest)
        }
    }

    /// The target half of `newfstatat`/`statx`: either the descriptor itself, when the raw
    /// path is empty with `AT_EMPTY_PATH` (checked on the *raw* path, because chroot-mode
    /// resolution rewrites "" to the root), or the host dirfd plus the resolved path in `pbuf`.
    fn stat_target<'b>(
        &mut self,
        mem: &dyn Mem,
        dirfd: u64,
        path: u64,
        flags: u64,
        pbuf: &'b mut [u8],
    ) -> Result<StatTarget<'b>, u64> {
        let mut raw = [0u8; GUEST_PATH_MAX];
        let raw = guest_path_raw(mem, path, &mut raw)?;
        if raw.len() == 1 && flags & LINUX_AT_EMPTY_PATH != 0 {
            let Some(host) = self.host_fd(dirfd) else {
                return Err(LINUX_EBADF);
            };
            return Ok(StatTarget::Fd(host));
        }
        // Legacy view only: the stack arms dispatch before reaching `stat_target`.
        let FsView::Legacy(fs) = self.fs() else {
            return Err(LINUX_ENOSYS);
        };
        let resolved = fs.resolve(raw, flags & LINUX_AT_SYMLINK_NOFOLLOW == 0, pbuf)?;
        let Some(dir) = self.host_dirfd(dirfd) else {
            return Err(LINUX_EBADF);
        };
        // `lstat` is `fstatat` with `AT_SYMLINK_NOFOLLOW`, the only flag here. `AT_EMPTY_PATH`
        // is Linux's and has no host meaning: it only mattered above.
        let host_flags = host_at_flag(
            flags & !LINUX_AT_EMPTY_PATH,
            LINUX_AT_SYMLINK_NOFOLLOW,
            sys::AT_SYMLINK_NOFOLLOW,
        )?;
        Ok(StatTarget::Path {
            dir,
            path: resolved.as_bytes(),
            flags: host_flags,
        })
    }

    /// Put `entry` at the lowest free guest number, which is what `dup` does. `None` when the
    /// table is full, which the caller reports as `EMFILE`.
    pub(crate) fn insert_fd(&mut self, entry: Fd) -> Option<u64> {
        if let Some(i) = self.fds.iter().position(|s| s.is_none()) {
            self.fds[i] = Some(entry);
            return Some(i as u64);
        }
        if self.fds.len() >= MAX_GUEST_FDS {
            return None;
        }
        self.fds.push(Some(entry));
        Some((self.fds.len() - 1) as u64)
    }

    /// Put `entry` at the lowest free guest number at or above `min`, as `F_DUPFD` does.
    pub(crate) fn insert_fd_at_least(&mut self, min: u64, entry: Fd) -> Option<u64> {
        let start = usize::try_from(min).ok()?;
        if start >= MAX_GUEST_FDS {
            return None;
        }
        while self.fds.len() <= start {
            self.fds.push(None);
        }
        let slot = self.fds.iter().skip(start).position(|s| s.is_none());
        let idx = match slot {
            Some(off) => start + off,
            None => {
                if self.fds.len() >= MAX_GUEST_FDS {
                    return None;
                }
                self.fds.push(None);
                self.fds.len() - 1
            }
        };
        self.fds[idx] = Some(entry);
        Some(idx as u64)
    }

    /// Put `entry` at exactly `guest`, closing whatever was there. False when the number is out
    /// of range, which `dup3` reports as `EBADF`.
    pub(crate) fn insert_fd_at(&mut self, guest: u64, entry: Fd) -> bool {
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
            match old {
                Fd::Host(h) if h.owned => {
                    let _ = sys::close_fd(h.fd);
                }
                // A layer fd closes through its handle's `Drop`.
                _ => {}
            }
        }
        self.fds[idx] = Some(entry);
        true
    }

    /// Print `msg` to stderr once per `key`, and never again. A guest can call a partly-implemented
    /// syscall in a loop, so the warning is keyed.
    pub(crate) fn warn_once(&mut self, key: u64, msg: &str) {
        if !self.warned.insert(key) {
            return;
        }
        sys::write_str(2, "warning: ");
        sys::write_str(2, msg);
        sys::write_str(2, "\n");
    }

    /// The directory listing cached for `guest`, if it has one.
    pub(crate) fn dir_cache(&mut self, guest: u64) -> Option<&mut DirCache> {
        let idx = usize::try_from(guest).ok()?;
        match self.fds.get_mut(idx)?.as_mut()? {
            Fd::Host(h) => h.dir.as_mut(),
            Fd::Layer { dir, .. } => dir.as_mut(),
        }
    }

    /// Cache `stream` as `guest`'s directory listing, rewound to the start.
    pub(crate) fn set_dir_cache(&mut self, guest: u64, stream: Vec<u8>) {
        let Ok(idx) = usize::try_from(guest) else {
            return;
        };
        if let Some(entry) = self.fds.get_mut(idx).and_then(|e| e.as_mut()) {
            match entry {
                Fd::Host(h) => h.dir = Some(DirCache { stream, pos: 0 }),
                Fd::Layer { dir, .. } => *dir = Some(DirCache { stream, pos: 0 }),
            }
        }
    }

    pub(crate) fn remove_fd(&mut self, guest: u64) -> Option<Fd> {
        let idx = usize::try_from(guest).ok()?;
        self.fds.get_mut(idx)?.take()
    }

    /// Read `len` bytes of `fd` at `off` into `base..base+len`, which is how a file-backed `mmap`
    /// is emulated. The file offset is saved and restored: a real `mmap` does not move it, and a
    /// guest must not see its position jump.
    pub(crate) fn fill_from_file(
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
                    // A short file leaves the rest of the mapping zeroed, as the kernel does.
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

    /// Is the file behind `fd` at `off` an ELF image? Just the magic and `e_type`: the only
    /// decision this feeds is whether a file-backed mapping gets JIT backing.
    fn peek_is_elf(&mut self, fd: u64, off: u64) -> bool {
        let Some(host) = self.host_fd(fd) else {
            return false;
        };
        let mut head = [0u8; 20];
        match sys::pread_fd(host, &mut head, off as i64) {
            Ok(n) if n == head.len() => {
                head[..4] == [0x7f, b'E', b'L', b'F']
                    && matches!(u16::from_le_bytes([head[16], head[17]]), 2 | 3)
            }
            _ => false,
        }
    }

    /// A guest `mmap` with `PROT_EXEC`. A dynamic loader (musl's ld.so on a handoff, or
    /// `dlopen`) maps shared libraries this way at runtime, after the loader has finished, so
    /// the blanket refusal would make every `DT_NEEDED` library unloadable. Instead cold maps
    /// the file into JIT memory, rewrites the trap instructions in its code segments — the
    /// same patch the loader applies to images — and then seals it executable.
    ///
    /// Two shapes reach here: musl's whole-file first pass (`addr == 0`, no `MAP_FIXED`) and
    /// its per-segment `MAP_FIXED` re-maps over the range the first pass already mapped.
    /// Anonymous executable memory from scratch stays refused: its traps could never be
    /// rewritten, because cold is not told when the guest writes code into it.
    fn mmap_exec(&mut self, mem: &mut dyn Mem, a: MmapArgs) -> SysResult {
        let MmapArgs {
            addr,
            len,
            prot,
            flags,
            fd,
            off,
        } = a;
        let file_backed = flags & MAP_ANONYMOUS == 0 && self.host_fd(fd).is_some();
        if file_backed && flags & crate::mem::MAP_FIXED == 0 {
            let len = len as usize;
            let base = match mem.alloc_code(len) {
                Ok(b) => b,
                Err(_) => return SysResult::Value(errno(LINUX_ENOMEM)),
            };
            let filled = self
                .fill_from_file(mem, base, len, fd, off)
                .and_then(|()| patch_mapped_elf(mem, base, len));
            if let Err(e) = filled {
                let _ = mem.unmap_guest(base, len);
                return SysResult::Value(e);
            }
            // Protect per ELF segment rather than the whole range: code segments are sealed
            // executable, data segments stay writable for the relocations the guest's loader
            // applies right after mapping (its per-segment re-maps adjust from here).
            if let Err(e) = protect_mapped_elf(mem, base, len, prot) {
                let _ = mem.unmap_guest(base, len);
                return SysResult::Value(e);
            }
            return SysResult::Value(base);
        }
        // musl's per-segment pass re-maps with `MAP_FIXED` over the whole-file mapping. The
        // re-map places the segment's file page at its vaddr, so the range is refilled from
        // the file (or zeroed, for an anonymous bss tail), the traps are rewritten, and the
        // requested protection is applied. Only cold-managed code memory may go executable.
        if flags & crate::mem::MAP_FIXED != 0 && mem.is_code(addr, len) {
            if mem
                .protect_guest(addr, len as usize, crate::mem::PROT_READ | PROT_WRITE)
                .is_err()
            {
                return SysResult::Value(errno(LINUX_ENOMEM));
            }
            let contents = if file_backed {
                self.fill_from_file(mem, addr, len as usize, fd, off)
            } else {
                match mem.bytes_mut(addr, len as usize) {
                    Ok(b) => {
                        b.fill(0);
                        Ok(())
                    }
                    Err(_) => Err(errno(LINUX_EFAULT)),
                }
            };
            if let Err(e) = contents {
                return SysResult::Value(e);
            }
            if let Ok(code) = mem.bytes_mut(addr, len as usize) {
                crate::aarch64::patch_code(code);
            }
            return match mem.protect_guest(addr, len as usize, prot) {
                Ok(()) => SysResult::Value(addr),
                Err(_) => SysResult::Value(errno(LINUX_ENOMEM)),
            };
        }
        SysResult::Value(refuse_exec("mmap"))
    }

    /// Make `addr..addr+len` executable: rewrite the trap instructions in the range (it must
    /// be cold-managed code memory, writable again first if it was sealed), then apply `prot`.
    fn patch_exec_range(
        &mut self,
        mem: &mut dyn Mem,
        addr: u64,
        len: u64,
        prot: u64,
    ) -> Result<(), u64> {
        if !mem.is_code(addr, len) {
            return Err(refuse_exec("mprotect"));
        }
        // Sealed JIT pages are not writable at the host level either, so unseal before patching.
        mem.protect_guest(addr, len as usize, crate::mem::PROT_READ | PROT_WRITE)
            .map_err(|_| errno(LINUX_ENOMEM))?;
        let code = mem
            .bytes_mut(addr, len as usize)
            .map_err(|_| errno(LINUX_EFAULT))?;
        crate::aarch64::patch_code(code);
        mem.protect_guest(addr, len as usize, prot)
            .map_err(|_| errno(LINUX_ENOMEM))?;
        Ok(())
    }

    /// `ioctl`: forward the requests whose argument means the same thing on both systems, and
    /// refuse the rest. The five below take a plain `int`, a `struct winsize` (four `unsigned
    /// short`s on both), or nothing at all, so only the request number has to be translated.
    ///
    /// `TCGETS`/`TCGETS2` are forwarded read-only, with the host's `struct termios` translated
    /// into the guest's kernel-layout one (see `linux_termios_bytes`); `TCSETS`/`TCSETSW`/
    /// `TCSETSF` (and the `*2` spellings) are translated back (see `darwin_termios_from_linux`)
    /// and applied with the matching `TIOCSETA*`. On a non-terminal the host itself refuses
    /// with `ENOTTY`, which is passed through. `ENOTTY` is the fallback for the rest, as on
    /// Linux.
    pub(crate) fn ioctl(
        &mut self,
        fd: u64,
        request: u64,
        arg: u64,
        mem: &mut dyn Mem,
    ) -> SysResult {
        // A layer fd is an open file, not a host descriptor; nothing it could ask means
        // anything, so it gets the same ENOTTY fallback as an unsupported request.
        if matches!(self.fd_entry(fd), Some(Fd::Layer { .. })) {
            return SysResult::Value(errno(LINUX_ENOTTY));
        }
        let Some(host) = self.host_fd(fd) else {
            return SysResult::Value(errno(LINUX_EBADF));
        };
        if request == LINUX_TCGETS || request == LINUX_TCGETS2 {
            return self.tcgets(host, request, arg, mem);
        }
        if matches!(
            request,
            LINUX_TCSETS
                | LINUX_TCSETSW
                | LINUX_TCSETSF
                | LINUX_TCSETS2
                | LINUX_TCSETSW2
                | LINUX_TCSETSF2
        ) {
            return self.tcsets(host, request, arg, mem);
        }
        let (host_request, kind) = match request {
            LINUX_TIOCGWINSZ => (sys::TIOCGWINSZ, IoctlArg::Out(WINSIZE_SIZE)),
            LINUX_FIONREAD => (sys::FIONREAD, IoctlArg::Out(INT_SIZE)),
            LINUX_FIONBIO => (sys::FIONBIO, IoctlArg::In(INT_SIZE)),
            LINUX_FIOCLEX => (sys::FIOCLEX, IoctlArg::None),
            LINUX_FIONCLEX => (sys::FIONCLEX, IoctlArg::None),
            _ => return SysResult::Value(errno(LINUX_ENOTTY)),
        };
        // The argument is a guest address, so it cannot be handed to the host as-is: on the
        // interpreter path it is not even in this address space.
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

    /// `TCSETS`/`TCSETSW`/`TCSETSF` (and the `*2` spellings): translate the guest's kernel-layout
    /// termios into Darwin's and apply it with the matching `TIOCSETA*` request. The flag, c_cc
    /// and CSIZE maps are the same tables `TCGETS` uses, in reverse, so a read-write round
    /// trip is pinned by a unit test; the baud index becomes the rate in `c_ospeed`/`c_ispeed`.
    /// On a non-terminal the host refuses with `ENOTTY`, passed through.
    fn tcsets(&mut self, host: i32, request: u64, arg: u64, mem: &mut dyn Mem) -> SysResult {
        let host_request = match request {
            LINUX_TCSETS | LINUX_TCSETS2 => sys::TIOCSETA,
            LINUX_TCSETSW | LINUX_TCSETSW2 => sys::TIOCSETAW,
            _ => sys::TIOCSETAF,
        };
        let darwin =
            if request == LINUX_TCSETS2 || request == LINUX_TCSETSW2 || request == LINUX_TCSETSF2 {
                let mut raw = [0u8; LINUX_TERMIOS2_SIZE];
                let Ok(src) = mem.bytes(arg, LINUX_TERMIOS2_SIZE) else {
                    return SysResult::Value(errno(LINUX_EFAULT));
                };
                raw.copy_from_slice(src);
                darwin_termios2_from_linux(&raw)
            } else {
                let mut raw = [0u8; LINUX_TERMIOS_SIZE];
                let Ok(src) = mem.bytes(arg, LINUX_TERMIOS_SIZE) else {
                    return SysResult::Value(errno(LINUX_EFAULT));
                };
                raw.copy_from_slice(src);
                darwin_termios_from_linux(&raw)
            };
        match sys::tcseta_fd(host, host_request, &darwin) {
            Ok(()) => SysResult::Value(0),
            Err(e) => SysResult::Value(guest_errno(e)),
        }
    }

    /// `TCGETS`/`TCGETS2`: the host's terminal attributes, translated into the guest's
    /// `struct termios`. Read-only, so this is what makes `isatty()` able to return true.
    /// The buffer is the kernel's struct (36 bytes, `TCGETS`) or `struct termios2`
    /// (44 bytes, `TCGETS2`) — not glibc's 60-byte userspace one.
    fn tcgets(&mut self, host: i32, request: u64, arg: u64, mem: &mut dyn Mem) -> SysResult {
        let tio = match sys::tcgeta_fd(host) {
            Ok(t) => t,
            Err(e) => return SysResult::Value(guest_errno(e)),
        };
        let result = if request == LINUX_TCGETS2 {
            mem.copy_to(arg, &linux_termios2_bytes(&tio))
        } else {
            mem.copy_to(arg, &linux_termios_bytes(&tio))
        };
        match result {
            Ok(()) => SysResult::Value(0),
            Err(_) => SysResult::Value(errno(LINUX_EFAULT)),
        }
    }

    /// The xattr family (Linux nrs 5..=16 except 7, which is `poll`). The `l*` variants mean
    /// `XATTR_NOFOLLOW` on Darwin; `setxattr`'s `flags` translate by name. Layer fds and the
    /// layer stack have no xattr support, so they get `ENOTSUP` — the answer Linux gives on a
    /// filesystem without xattrs, not a made-up one. `fsetxattr` (nr 7) is not here: cold
    /// answers 7 as `poll`.
    fn xattr(&mut self, nr: u64, a: [u64; 6], mem: &mut dyn Mem) -> SysResult {
        let nofollow = matches!(
            nr,
            LINUX_SYS_LGETXATTR
                | LINUX_SYS_LSETXATTR
                | LINUX_SYS_LLISTXATTR
                | LINUX_SYS_LREMOVEXATTR
        );
        let mut options = if nofollow { sys::XATTR_NOFOLLOW } else { 0 };
        if nr == LINUX_SYS_SETXATTR || nr == LINUX_SYS_LSETXATTR {
            let flags = a[4];
            if flags & !(LINUX_XATTR_CREATE | LINUX_XATTR_REPLACE) != 0 {
                return SysResult::Value(errno(LINUX_EINVAL));
            }
            if flags & LINUX_XATTR_CREATE != 0 {
                options |= sys::XATTR_CREATE;
            }
            if flags & LINUX_XATTR_REPLACE != 0 {
                options |= sys::XATTR_REPLACE;
            }
        }
        // The `list*` variants take no name; every other one does, at `a[1]`. Copied out of the
        // borrow: the guest buffer cannot outlive this call.
        let named = !matches!(
            nr,
            LINUX_SYS_LISTXATTR | LINUX_SYS_LLISTXATTR | LINUX_SYS_FLISTXATTR
        );
        let mut nbuf = [0u8; XATTR_NAME_MAX];
        let name: &[u8] = if named {
            match guest_path_raw(mem, a[1], &mut nbuf) {
                Ok(n) => n,
                Err(e) => return SysResult::Value(errno(e)),
            }
        } else {
            &[]
        };
        // The fd-based variants: `a[0]` is the descriptor.
        let fd_based = matches!(
            nr,
            LINUX_SYS_FGETXATTR | LINUX_SYS_FLISTXATTR | LINUX_SYS_FREMOVEXATTR
        );
        if fd_based {
            if matches!(self.fd_entry(a[0]), Some(Fd::Layer { .. })) {
                return SysResult::Value(errno(LINUX_ENOTSUP));
            }
            let Some(host) = self.host_fd(a[0]) else {
                return SysResult::Value(errno(LINUX_EBADF));
            };
            return self.xattr_fd(nr, host, name, a, mem);
        }
        if self.stack().is_some() {
            self.warn_once(
                nr,
                "xattr: not supported on a layer stack, returning ENOTSUP",
            );
            return SysResult::Value(errno(LINUX_ENOTSUP));
        }
        let mut pbuf = [0u8; PATH_BUF];
        // `l*` does not follow a symlink in the final component.
        let path = match guest_path(self.fs(), mem, a[0], !nofollow, &mut pbuf) {
            Ok(p) => p,
            Err(e) => return SysResult::Value(errno(e)),
        };
        self.xattr_path(nr, path, name, options, a, mem)
    }

    /// The path-based xattr calls on a resolved host path.
    fn xattr_path(
        &mut self,
        nr: u64,
        path: &[u8],
        name: &[u8],
        options: i32,
        a: [u64; 6],
        mem: &mut dyn Mem,
    ) -> SysResult {
        match nr {
            LINUX_SYS_GETXATTR | LINUX_SYS_LGETXATTR => {
                let (value, size) = (a[2], a[3] as usize);
                let mut buf = vec![0u8; size.min(XATTR_SIZE_MAX)];
                match sys::getxattr_path(path, name, &mut buf, options) {
                    Ok(n) => {
                        if mem.copy_to(value, &buf[..n]).is_err() {
                            return SysResult::Value(errno(LINUX_EFAULT));
                        }
                        SysResult::Value(n as u64)
                    }
                    Err(e) => SysResult::Value(guest_errno(e)),
                }
            }
            LINUX_SYS_SETXATTR | LINUX_SYS_LSETXATTR => {
                let (value, size) = (a[2], a[3] as usize);
                if size > XATTR_SIZE_MAX {
                    return SysResult::Value(errno(LINUX_E2BIG));
                }
                let Ok(src) = mem.bytes(value, size) else {
                    return SysResult::Value(errno(LINUX_EFAULT));
                };
                match sys::setxattr_path(path, name, src, options) {
                    Ok(()) => SysResult::Value(0),
                    Err(e) => SysResult::Value(guest_errno(e)),
                }
            }
            LINUX_SYS_LISTXATTR | LINUX_SYS_LLISTXATTR => {
                let (list, size) = (a[1], a[2] as usize);
                let mut buf = vec![0u8; size.min(XATTR_SIZE_MAX)];
                match sys::listxattr_path(path, &mut buf, options) {
                    Ok(n) => {
                        if mem.copy_to(list, &buf[..n]).is_err() {
                            return SysResult::Value(errno(LINUX_EFAULT));
                        }
                        SysResult::Value(n as u64)
                    }
                    Err(e) => SysResult::Value(guest_errno(e)),
                }
            }
            LINUX_SYS_REMOVEXATTR | LINUX_SYS_LREMOVEXATTR => {
                match sys::removexattr_path(path, name, options) {
                    Ok(()) => SysResult::Value(0),
                    Err(e) => SysResult::Value(guest_errno(e)),
                }
            }
            _ => SysResult::Value(errno(LINUX_ENOSYS)),
        }
    }

    /// The fd-based xattr calls on a host descriptor.
    fn xattr_fd(
        &mut self,
        nr: u64,
        host: i32,
        name: &[u8],
        a: [u64; 6],
        mem: &mut dyn Mem,
    ) -> SysResult {
        match nr {
            LINUX_SYS_FGETXATTR => {
                let (value, size) = (a[2], a[3] as usize);
                let mut buf = vec![0u8; size.min(XATTR_SIZE_MAX)];
                match sys::fgetxattr_fd(host, name, &mut buf, 0) {
                    Ok(n) => {
                        if mem.copy_to(value, &buf[..n]).is_err() {
                            return SysResult::Value(errno(LINUX_EFAULT));
                        }
                        SysResult::Value(n as u64)
                    }
                    Err(e) => SysResult::Value(guest_errno(e)),
                }
            }
            LINUX_SYS_FLISTXATTR => {
                let (list, size) = (a[1], a[2] as usize);
                let mut buf = vec![0u8; size.min(XATTR_SIZE_MAX)];
                match sys::flistxattr_fd(host, &mut buf, 0) {
                    Ok(n) => {
                        if mem.copy_to(list, &buf[..n]).is_err() {
                            return SysResult::Value(errno(LINUX_EFAULT));
                        }
                        SysResult::Value(n as u64)
                    }
                    Err(e) => SysResult::Value(guest_errno(e)),
                }
            }
            LINUX_SYS_FREMOVEXATTR => match sys::fremovexattr_fd(host, name, 0) {
                Ok(()) => SysResult::Value(0),
                Err(e) => SysResult::Value(guest_errno(e)),
            },
            _ => SysResult::Value(errno(LINUX_ENOSYS)),
        }
    }

    /// `fcntl` on a layer fd. There is no host descriptor to forward to, so the commands that
    /// only touch cold's own per-fd state are answered from the entry, and `F_DUPFD*` dup the
    /// handle (a dup shares the open file, as on Linux).
    fn fcntl_layer(&mut self, guest: u64, cmd: u64, arg: u64) -> SysResult {
        match cmd {
            LINUX_F_DUPFD | LINUX_F_DUPFD_CLOEXEC => {
                let Some(mut entry) = self.fd_entry(guest).and_then(|e| e.dup_layer()) else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                if let Fd::Layer { cloexec, .. } = &mut entry {
                    *cloexec = cmd == LINUX_F_DUPFD_CLOEXEC;
                }
                match self.insert_fd_at_least(arg, entry) {
                    Some(n) => SysResult::Value(n),
                    None => SysResult::Value(errno(LINUX_EMFILE)),
                }
            }
            LINUX_F_GETFD => match self.fd_entry(guest) {
                Some(Fd::Layer { cloexec, .. }) => SysResult::Value(*cloexec as u64),
                _ => SysResult::Value(errno(LINUX_EBADF)),
            },
            LINUX_F_SETFD => {
                let Some(Fd::Layer { cloexec, .. }) = self.fd_entry_mut(guest) else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                *cloexec = arg & sys::FD_CLOEXEC as u64 != 0;
                SysResult::Value(0)
            }
            LINUX_F_GETFL => match self.fd_entry(guest) {
                Some(Fd::Layer { flags, .. }) => SysResult::Value(u64::from(*flags)),
                _ => SysResult::Value(errno(LINUX_EBADF)),
            },
            LINUX_F_SETFL => {
                // As on Linux, the access mode cannot be changed by `F_SETFL`.
                let Some(Fd::Layer { flags, .. }) = self.fd_entry_mut(guest) else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                *flags =
                    (*flags & LINUX_O_ACCMODE as u32) | (arg as u32 & !(LINUX_O_ACCMODE as u32));
                SysResult::Value(0)
            }
            // No process to own the descriptor but this one.
            LINUX_F_GETOWN => SysResult::Value(0),
            LINUX_F_SETOWN => SysResult::Value(0),
            // Record locks and the rest: a refusal, not a wrong answer.
            _ => SysResult::Value(errno(LINUX_EINVAL)),
        }
    }

    /// `futex`: the guest's half of every blocking primitive it has.
    ///
    /// The word is checked and the waiter enqueued under the runtime lock, so a `FUTEX_WAKE` cannot
    /// slip between the two and be lost. The sleep itself is a [`BlockingOp`], because holding the
    /// lock across it would stall every thread.
    ///
    /// `FUTEX_PRIVATE_FLAG` is accepted and ignored: cold has one address space.
    ///
    /// The PI ops run as their non-PI equivalents with a `warn_once` per op: cold has no kernel-side
    /// lock, so there is no priority inheritance to do. `LOCK_PI` acquires a free word (glibc's own
    /// fast path CASes before the syscall, so this is the case that matters) and answers ENOSYS on
    /// contention — what a kernel without PI support returns — never a lock the caller does not
    /// hold.
    pub(crate) fn futex(&mut self, thread: &Thread, a: [u64; 6], mem: &mut dyn Mem) -> SysResult {
        let (uaddr, op, val, timeout_ptr, uaddr2, val3) = (a[0], a[1], a[2], a[3], a[4], a[5]);
        let cmd = (op & FUTEX_CMD_MASK) as u32;
        let realtime = op & FUTEX_CLOCK_REALTIME != 0;

        // Every op but WAKE and REQUEUE reads the word, and a bad pointer is EFAULT.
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
                // The check and the enqueue are both under the runtime lock, so a wake finds the
                // waiter.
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
                // `val` is how many to wake on `uaddr`, `a[3]` how many to move to `uaddr2`.
                // CMP_REQUEUE checks the word first: a raced broadcast is a no-op.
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
                // The atomic op on `uaddr2` is what makes this different from a plain wake: it is
                // how glibc's condvar signals "the mutex is free" without a second syscall. `val3`
                // packs the op, the comparison and both arguments.
                let op = ((val3 >> FUTEX_WAKE_OP_OP_SHIFT) & 0xf) as u32;
                let cmp = ((val3 >> FUTEX_WAKE_OP_CMP_SHIFT) & 0xf) as u32;
                let mut op_arg =
                    ((val3 >> FUTEX_WAKE_OP_ARG_SHIFT) & FUTEX_WAKE_OP_ARG_MASK) as u32;
                let cmp_arg = (val3 & FUTEX_WAKE_OP_ARG_MASK) as u32;
                if op & FUTEX_OP_OPARG_SHIFT != 0 {
                    op_arg <<= FUTEX_WAKE_OP_ARG_SHIFT;
                }
                let current = match mem.read_u32(uaddr2) {
                    Ok(w) => w,
                    Err(_) => return SysResult::Value(errno(LINUX_EFAULT)),
                };
                // The store is unconditional and the second wake is not: the comparison decides
                // whether to wake `uaddr2`'s waiters, never whether to store.
                let updated = match futex_op_apply(current, op & !FUTEX_OP_OPARG_SHIFT, op_arg) {
                    Some(v) => v,
                    None => return SysResult::Value(errno(LINUX_EINVAL)),
                };
                if mem.write_u32(uaddr2, updated).is_err() {
                    return SysResult::Value(errno(LINUX_EFAULT));
                }
                let woken = self.futex.wake(uaddr, val as u32, FUTEX_BITSET_MATCH_ANY);
                let woken2 = if futex_op_compare(current, cmp, cmp_arg) {
                    self.futex
                        .wake(uaddr2, timeout_ptr as u32, FUTEX_BITSET_MATCH_ANY)
                } else {
                    0
                };
                SysResult::Value((woken + woken2) as u64)
            }
            FUTEX_LOCK_PI | FUTEX_LOCK_PI2 => {
                let key = (LINUX_SYS_FUTEX << 32) | cmd as u64;
                self.warn_once(
                    key,
                    "futex FUTEX_LOCK_PI: no priority inheritance in-process; a free word is locked, a contended one returns ENOSYS",
                );
                match word(mem) {
                    // Acquired: the word now holds the caller's tid, as the kernel would set it.
                    Ok(0) => match mem.write_u32(uaddr, thread.tid() as u32) {
                        Ok(()) => SysResult::Value(0),
                        Err(_) => SysResult::Value(errno(LINUX_EFAULT)),
                    },
                    // Contended: ENOSYS rather than 0 — claiming the lock without holding it
                    // would corrupt the guest, and ENOSYS is the non-PI kernel's answer.
                    Ok(_) => SysResult::Value(errno(LINUX_ENOSYS)),
                    Err(e) => SysResult::Value(e),
                }
            }
            FUTEX_TRYLOCK_PI => {
                let key = (LINUX_SYS_FUTEX << 32) | cmd as u64;
                self.warn_once(
                    key,
                    "futex FUTEX_TRYLOCK_PI: treated as a non-PI trylock (0 on acquire, EAGAIN when held)",
                );
                match word(mem) {
                    Ok(0) => match mem.write_u32(uaddr, thread.tid() as u32) {
                        Ok(()) => SysResult::Value(0),
                        Err(_) => SysResult::Value(errno(LINUX_EFAULT)),
                    },
                    Ok(_) => SysResult::Value(errno(LINUX_EAGAIN)),
                    Err(e) => SysResult::Value(e),
                }
            }
            FUTEX_UNLOCK_PI => {
                let key = (LINUX_SYS_FUTEX << 32) | cmd as u64;
                self.warn_once(
                    key,
                    "futex FUTEX_UNLOCK_PI: treated as a non-PI unlock (clear the word, wake one)",
                );
                if mem.write_u32(uaddr, 0).is_err() {
                    return SysResult::Value(errno(LINUX_EFAULT));
                }
                // Linux's UNLOCK_PI returns 0, not the wake count.
                self.futex.wake(uaddr, 1, FUTEX_BITSET_MATCH_ANY);
                SysResult::Value(0)
            }
            FUTEX_WAIT_REQUEUE_PI | FUTEX_CMP_REQUEUE_PI => {
                // The non-PI WAIT_REQUEUE is not implemented either; both get ENOSYS.
                let key = (LINUX_SYS_FUTEX << 32) | cmd as u64;
                self.warn_once(
                    key,
                    "futex FUTEX_WAIT_REQUEUE_PI/FUTEX_CMP_REQUEUE_PI: not implemented, returning ENOSYS",
                );
                SysResult::Value(errno(LINUX_ENOSYS))
            }
            _ => SysResult::Value(errno(LINUX_ENOSYS)),
        }
    }

    /// Turn the guest's `timespec` into a duration from now. `FUTEX_WAIT` takes a *relative*
    /// timeout; `FUTEX_WAIT_BITSET` takes an absolute one, measured against `CLOCK_REALTIME` or
    /// `CLOCK_MONOTONIC`. Getting that backwards waits until 1970.
    pub(crate) fn futex_timeout(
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
        if nsec >= NSEC_PER_SEC {
            return Err(errno(LINUX_EINVAL));
        }
        let rel = Duration::new(sec, nsec as u32);
        if cmd == FUTEX_WAIT {
            return Ok(Some(rel));
        }
        // Absolute. Both cases go through `host_clock`, the same host clock `darwin_clock`
        // answers for the guest's `CLOCK_MONOTONIC` and `CLOCK_REALTIME`: the deadline and the
        // reading it is compared against have to come from one clock.
        let clock = if realtime {
            HOST_REALTIME
        } else {
            HOST_MONOTONIC
        };
        let ts = host_clock(clock)?;
        let now = Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32);
        Ok(Some(rel.saturating_sub(now)))
    }

    /// Linux -> Darwin syscall translation, shared by both execution engines: the SIGTRAP handler
    /// calls it for a native guest, the interpreter's `SyscallHandler` for an interpreted one.
    ///
    /// The native path runs inside a signal handler, so this must stay async-signal-safe: raw
    /// writes and `_exit`, no allocation. `mem` is what makes that possible — it is the guest's
    /// address space, not the host's. What still allocates is what a [`BlockingOp`] has to own, the
    /// descriptor table's first use and the mapping registry's `Vec`; all are safe for the reason
    /// `trap_handler` explains.
    pub(crate) fn translate(
        &mut self,
        thread: &mut Thread,
        nr: u64,
        a: [u64; 6],
        mem: &mut dyn Mem,
    ) -> SysResult {
        // `exit_group` ended the process; every other thread dies at its next trap, as the kernel
        // does.
        //
        // `Exit`, not `ExitProcess`: this thread ends, the process does not. `ExitProcess` is
        // `_exit`, which would kill the main thread before it prints the report.
        if self.exiting && !thread.is_main() {
            return SysResult::Exit(0);
        }
        match nr {
            LINUX_SYS_WRITE => {
                let (fd, buf, count) = (a[0], a[1], a[2]);
                if let Some(Fd::Layer { handle, .. }) = self.fd_entry(fd) {
                    let data = match mem.bytes(buf, count as usize) {
                        Ok(src) => src.to_vec(),
                        Err(_) => return SysResult::Value(errno(LINUX_EFAULT)),
                    };
                    let handle = Arc::clone(handle);
                    return SysResult::Blocking(BlockingOp::LayerWrite { handle, data });
                }
                let Some(host) = self.host_fd(fd) else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                // Copied out here, under the lock, so `perform` needs no guest memory: holding the
                // registry across a write to a full pipe would stall others.
                // TODO(perf): on host-mapped backends (HostMem, HVF's identity window) the guest
                // buffer *is* host memory, so the copy could be skipped with pinning against a
                // concurrent munmap — measured 1 MiB write at 17.6 µs/call vs 0.59 µs host
                // (r10 perf report #3).
                let data = match mem.bytes(buf, count as usize) {
                    Ok(src) => src.to_vec(),
                    Err(_) => return SysResult::Value(errno(LINUX_EFAULT)),
                };
                SysResult::Blocking(BlockingOp::Write { host, data })
            }
            LINUX_SYS_WRITEV => {
                let (fd, iov, count) = (a[0], a[1], a[2]);
                if count > MAX_IOV_COUNT {
                    return SysResult::Value(errno(LINUX_EINVAL));
                }
                // Every iovec is copied out before the first write, so a bad pointer is `EFAULT`
                // with nothing written rather than a partial write. Owned like `write`'s: the
                // guard drops before `perform`.
                let mut chunks = Vec::with_capacity(count as usize);
                for i in 0..count {
                    // Checked: `iov` is the guest's, and a vector near the top would wrap.
                    let Some(at) = iov.checked_add(IOVEC_SIZE * i) else {
                        return SysResult::Value(errno(LINUX_EFAULT));
                    };
                    let Ok(base) = mem.read_u64(at) else {
                        return SysResult::Value(errno(LINUX_EFAULT));
                    };
                    let Ok(len) = mem.read_u64(at + 8) else {
                        return SysResult::Value(errno(LINUX_EFAULT));
                    };
                    let Ok(src) = mem.bytes(base, len as usize) else {
                        return SysResult::Value(errno(LINUX_EFAULT));
                    };
                    chunks.push(src.to_vec());
                }
                match self.fd_entry(fd) {
                    Some(Fd::Layer { handle, .. }) => {
                        let handle = Arc::clone(handle);
                        SysResult::Blocking(BlockingOp::LayerWritev { handle, chunks })
                    }
                    _ => {
                        let Some(host) = self.host_fd(fd) else {
                            return SysResult::Value(errno(LINUX_EBADF));
                        };
                        SysResult::Blocking(BlockingOp::Writev { host, chunks })
                    }
                }
            }
            LINUX_SYS_READ => {
                let (fd, buf, count) = (a[0], a[1], a[2]);
                // Validated now, so a bad pointer is `EFAULT` *before* the host call: consuming
                // bytes and then failing to deliver them would lose them.
                // TODO(perf): the read still bounces through a `vec![0; len]` in `perform` +
                // copy-back in `commit`; zero-copy on host-mapped backends would roughly double
                // read throughput (r10 perf report #3: 14.5 vs 29.1 GB/s host).
                if mem.bytes(buf, count as usize).is_err() {
                    return SysResult::Value(errno(LINUX_EFAULT));
                }
                match self.fd_entry(fd) {
                    Some(Fd::Layer { handle, .. }) => {
                        let handle = Arc::clone(handle);
                        SysResult::Blocking(BlockingOp::LayerRead {
                            handle,
                            buf,
                            len: count as usize,
                        })
                    }
                    _ => {
                        let Some(host) = self.host_fd(fd) else {
                            return SysResult::Value(errno(LINUX_EBADF));
                        };
                        SysResult::Blocking(BlockingOp::Read {
                            host,
                            buf,
                            len: count as usize,
                        })
                    }
                }
            }
            LINUX_SYS_OPENAT => {
                let (dirfd, path, flags, mode) = (a[0], a[1], a[2], a[3]);
                if self.stack().is_some() {
                    // Stack mode: normalize against the stack (off the handler, via the
                    // staged resolve), then open through it. The path is owned: the op is
                    // performed after the guard drops.
                    return match self.stack_resolve_pass(
                        mem,
                        dirfd,
                        path,
                        flags & LINUX_O_NOFOLLOW == 0,
                        1,
                    ) {
                        Ok(mut ps) => SysResult::Blocking(BlockingOp::LayerOpen {
                            path: ps.pop().unwrap(),
                            flags: flags as u32,
                            mode: mode as u32,
                        }),
                        Err(r) => r,
                    };
                }
                let Some(host_dir) = self.host_dirfd(dirfd) else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                let mut buf = [0u8; PATH_BUF];
                // Owned: `OpenAt` is performed after the guard drops, so the path cannot
                // borrow this stack buffer.
                let path = match guest_path(
                    self.fs(),
                    mem,
                    path,
                    flags & LINUX_O_NOFOLLOW == 0,
                    &mut buf,
                ) {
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
                match entry {
                    // A layer fd closes through its handle's `Drop`; nothing to call.
                    Fd::Layer { .. } => SysResult::Value(0),
                    Fd::Host(h) => {
                        // A borrowed descriptor is the host's own: closing it takes the loader's stdout.
                        if !h.owned {
                            return SysResult::Value(0);
                        }
                        // Taken out of the table already, so no other thread can reach it mid-call.
                        SysResult::Blocking(BlockingOp::Close { host: h.fd })
                    }
                }
            }
            LINUX_SYS_LSEEK => {
                // A cached listing is served from the stream, so `lseek` moves its cursor the
                // way the kernel moves a directory's: `SEEK_SET` names a `d_off` cookie
                // `read_dir` wrote (the byte offset of a record boundary — what `seekdir`
                // passes back; 0 is `rewinddir`), `SEEK_CUR` is relative to the cursor, and
                // `SEEK_END` to the end of the listing. The result is the new cursor, which
                // is also what a raw `lseek(fd, 0, SEEK_CUR)` — some libcs' `telldir` — reads.
                if let Some(d) = self.dir_cache(a[0]) {
                    let len = d.stream.len() as i64;
                    let new = match a[2] as i32 {
                        SEEK_SET => a[1] as i64,
                        SEEK_CUR => d.pos as i64 + a[1] as i64,
                        SEEK_END => len + a[1] as i64,
                        _ => return SysResult::Value(errno(LINUX_EINVAL)),
                    };
                    // The kernel clamps the result to the directory's size and refuses a
                    // negative position.
                    if new < 0 {
                        return SysResult::Value(errno(LINUX_EINVAL));
                    }
                    d.pos = new.min(len) as usize;
                    return SysResult::Value(d.pos as u64);
                }
                if let Some(Fd::Layer { handle, .. }) = self.fd_entry(a[0]) {
                    let handle = Arc::clone(handle);
                    return SysResult::Blocking(BlockingOp::LayerLseek {
                        handle,
                        off: a[1] as i64,
                        whence: a[2] as i32,
                    });
                }
                let Some(host) = self.host_fd(a[0]) else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                match sys::lseek_fd(host, a[1] as i64, a[2] as i32) {
                    Ok(off) => SysResult::Value(off as u64),
                    Err(e) => SysResult::Value(guest_errno(e)),
                }
            }
            LINUX_SYS_GETDENTS64 => {
                let (guest, buf, count) = (a[0], a[1], a[2]);
                // The listing is read once, on the first call. `fdopendir`/`readdir` do host I/O
                // and allocate, so that read leaves the runtime lock as a `BlockingOp`; `commit`
                // caches the stream, then packs the records like any other call.
                if self.dir_cache(guest).is_none() {
                    match self.fd_entry(guest) {
                        Some(Fd::Layer { path, .. }) => {
                            return SysResult::Blocking(BlockingOp::LayerReadDir {
                                guest,
                                path: path.clone(),
                                buf,
                                count,
                            });
                        }
                        _ => {
                            let Some(host) = self.host_fd(guest) else {
                                return SysResult::Value(errno(LINUX_EBADF));
                            };
                            return SysResult::Blocking(BlockingOp::ReadDir {
                                guest,
                                host,
                                buf,
                                count,
                            });
                        }
                    }
                }
                SysResult::Value(dir_records_out(self, guest, mem, buf, count))
            }
            LINUX_SYS_DUP => {
                match self.fd_entry(a[0]).and_then(|e| e.dup_layer()) {
                    // A dup shares the open file, so it shares the handle (and its offset).
                    Some(entry) => match self.insert_fd(entry) {
                        Some(guest) => SysResult::Value(guest),
                        None => SysResult::Value(errno(LINUX_EMFILE)),
                    },
                    None => {
                        let Some(host) = self.host_fd(a[0]) else {
                            return SysResult::Value(errno(LINUX_EBADF));
                        };
                        match sys::dup_fd(host) {
                            Ok(copy) => match self.insert_fd(Fd::Host(HostFd::new(copy, true))) {
                                Some(guest) => SysResult::Value(guest),
                                None => {
                                    let _ = sys::close_fd(copy);
                                    SysResult::Value(errno(LINUX_EMFILE))
                                }
                            },
                            Err(e) => SysResult::Value(guest_errno(e)),
                        }
                    }
                }
            }
            LINUX_SYS_DUP3 => {
                let (old, new, flags) = (a[0], a[1], a[2]);
                // `dup3` is `dup2` with a flags word, and the only flag is `O_CLOEXEC`.
                if old == new || flags & !LINUX_O_CLOEXEC != 0 {
                    return SysResult::Value(errno(LINUX_EINVAL));
                }
                if let Some(mut entry) = self.fd_entry(old).and_then(|e| e.dup_layer()) {
                    if let Fd::Layer { cloexec, .. } = &mut entry {
                        *cloexec = flags & LINUX_O_CLOEXEC != 0;
                    }
                    if !self.insert_fd_at(new, entry) {
                        return SysResult::Value(errno(LINUX_EBADF));
                    }
                    return SysResult::Value(new);
                }
                let Some(host) = self.host_fd(old) else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                let copy = match sys::dup_fd(host) {
                    Ok(c) => c,
                    Err(e) => return SysResult::Value(guest_errno(e)),
                };
                // `dup` does not carry `FD_CLOEXEC` over, so the flag has to be set on the copy.
                if flags & LINUX_O_CLOEXEC != 0 {
                    let _ = sys::fcntl_fd(copy, sys::F_SETFD, sys::FD_CLOEXEC);
                }
                if !self.insert_fd_at(new, Fd::Host(HostFd::new(copy, true))) {
                    let _ = sys::close_fd(copy);
                    return SysResult::Value(errno(LINUX_EBADF));
                }
                SysResult::Value(new)
            }
            LINUX_SYS_FCNTL => {
                let (guest, cmd, arg) = (a[0], a[1], a[2]);
                // A layer fd has no host descriptor to fcntl; its fcntl-visible state (flags,
                // cloexec) is the entry's, and dup shares the handle.
                if let Some(Fd::Layer { .. }) = self.fd_entry(guest) {
                    return self.fcntl_layer(guest, cmd, arg);
                }
                let Some(host) = self.host_fd(guest) else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                // Every command is translated by name: Darwin's numbering diverges from `F_GETOWN`.
                let call = |cmd: i32, arg: i32| sys::fcntl_fd(host, cmd, arg);
                match cmd {
                    LINUX_F_DUPFD | LINUX_F_DUPFD_CLOEXEC => {
                        let copy = match call(sys::F_DUPFD, arg as i32) {
                            Ok(c) => c,
                            Err(e) => return SysResult::Value(guest_errno(e)),
                        };
                        if cmd == LINUX_F_DUPFD_CLOEXEC {
                            // On the copy, not on `host`: `call` closes over the original.
                            let _ = sys::fcntl_fd(copy, sys::F_SETFD, sys::FD_CLOEXEC);
                        }
                        match self.insert_fd_at_least(arg, Fd::Host(HostFd::new(copy, true))) {
                            Some(n) => SysResult::Value(n),
                            None => {
                                let _ = sys::close_fd(copy);
                                SysResult::Value(errno(LINUX_EMFILE))
                            }
                        }
                    }
                    LINUX_F_GETFD => match call(sys::F_GETFD, 0) {
                        Ok(v) => SysResult::Value(v as u64),
                        Err(e) => SysResult::Value(guest_errno(e)),
                    },
                    LINUX_F_SETFD => match call(sys::F_SETFD, arg as i32) {
                        Ok(_) => SysResult::Value(0),
                        Err(e) => SysResult::Value(guest_errno(e)),
                    },
                    LINUX_F_GETFL => match call(sys::F_GETFL, 0) {
                        Ok(v) => SysResult::Value(linux_open_flags(v)),
                        Err(e) => SysResult::Value(guest_errno(e)),
                    },
                    LINUX_F_SETFL => match call(sys::F_SETFL, host_open_flags(arg)) {
                        Ok(_) => SysResult::Value(0),
                        Err(e) => SysResult::Value(guest_errno(e)),
                    },
                    LINUX_F_GETOWN => match call(sys::F_GETOWN, 0) {
                        Ok(v) => SysResult::Value(v as u64),
                        Err(e) => SysResult::Value(guest_errno(e)),
                    },
                    LINUX_F_SETOWN => match call(sys::F_SETOWN, arg as i32) {
                        Ok(_) => SysResult::Value(0),
                        Err(e) => SysResult::Value(guest_errno(e)),
                    },
                    // Record locks and the rest: a refusal, not a wrong answer.
                    _ => SysResult::Value(errno(LINUX_EINVAL)),
                }
            }
            LINUX_SYS_FSTAT => {
                if let Some(Fd::Layer { handle, .. }) = self.fd_entry(a[0]) {
                    let handle = Arc::clone(handle);
                    return SysResult::Blocking(BlockingOp::LayerFstat { handle, buf: a[1] });
                }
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
                if self.stack().is_some() {
                    return self.stack_stat(mem, dirfd, path, flags, buf, false);
                }
                let mut pbuf = [0u8; PATH_BUF];
                let target = match self.stat_target(mem, dirfd, path, flags, &mut pbuf) {
                    Ok(t) => t,
                    Err(e) => return SysResult::Value(errno(e)),
                };
                match target {
                    StatTarget::Fd(host) => match sys::fstat_fd(host) {
                        Ok(st) => write_stat(mem, buf, &st),
                        Err(e) => SysResult::Value(guest_errno(e)),
                    },
                    StatTarget::Path { dir, path, flags } => {
                        match sys::fstatat_path_flags(dir, path, flags) {
                            Ok(st) => write_stat(mem, buf, &st),
                            Err(e) => SysResult::Value(guest_errno(e)),
                        }
                    }
                }
            }
            // `statx`: the same host `fstatat` as `newfstatat`, into the 256-byte `statx`
            // layout. `AT_NO_AUTOMOUNT` is accepted and dropped by `host_at_flag`.
            LINUX_SYS_STATX => {
                let (dirfd, path, flags, buf) = (a[0], a[1], a[2], a[4]);
                if self.stack().is_some() {
                    return self.stack_stat(mem, dirfd, path, flags, buf, true);
                }
                let mut pbuf = [0u8; PATH_BUF];
                let target = match self.stat_target(mem, dirfd, path, flags, &mut pbuf) {
                    Ok(t) => t,
                    Err(e) => return SysResult::Value(errno(e)),
                };
                match target {
                    StatTarget::Fd(host) => match sys::fstat_fd(host) {
                        Ok(st) => write_statx(mem, buf, &st),
                        Err(e) => SysResult::Value(guest_errno(e)),
                    },
                    StatTarget::Path { dir, path, flags } => {
                        match sys::fstatat_path_flags(dir, path, flags) {
                            Ok(st) => write_statx(mem, buf, &st),
                            Err(e) => SysResult::Value(guest_errno(e)),
                        }
                    }
                }
            }
            // `exit` ends one thread; `exit_group` ends the process. Only the main
            // thread has a frame that leads back to the report, so `exit_group` from a
            // worker ends the process outright.
            // ---- file metadata and mutation ----
            LINUX_SYS_MKDIRAT => {
                let (dirfd, path, mode) = (a[0], a[1], a[2]);
                if self.stack().is_some() {
                    return match self.stack_resolve_pass(mem, dirfd, path, false, 1) {
                        Ok(mut ps) => SysResult::Blocking(BlockingOp::LayerOp(LayerOp::Mkdir {
                            path: ps.pop().unwrap(),
                            mode: mode as u32,
                        })),
                        Err(r) => r,
                    };
                }
                let Some(dir) = self.host_dirfd(dirfd) else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                let mut buf = [0u8; PATH_BUF];
                let path = match guest_path(self.fs(), mem, path, false, &mut buf) {
                    Ok(p) => p,
                    Err(e) => return SysResult::Value(errno(e)),
                };
                match sys::mkdir_at(dir, path, mode as u16) {
                    Ok(()) => SysResult::Value(0),
                    Err(e) => SysResult::Value(guest_errno(e)),
                }
            }
            LINUX_SYS_MKNODAT => {
                let (dirfd, path, mode, dev) = (a[0], a[1], a[2], a[3]);
                if self.stack().is_some() {
                    // The layer stack has no mknod op yet; a clean refusal, not a wrong node.
                    self.warn_once(
                        LINUX_SYS_MKNODAT,
                        "mknodat: not supported on a layer stack, returning ENOSYS",
                    );
                    return SysResult::Value(errno(LINUX_ENOSYS));
                }
                let Some(dir) = self.host_dirfd(dirfd) else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                let mut buf = [0u8; PATH_BUF];
                let path = match guest_path(self.fs(), mem, path, false, &mut buf) {
                    Ok(p) => p,
                    Err(e) => return SysResult::Value(errno(e)),
                };
                // Linux allows `mknod(S_IFREG)` as "create a file"; Darwin's mknod
                // refuses it (EPERM), so that type goes through `openat(O_CREAT|
                // O_EXCL)`, which has the same EEXIST semantics. The other types
                // (FIFO, char/block devices) go to the host's `mknodat`; the `S_IF*`
                // bits and 0o777 agree on both systems, only `dev_t` is re-encoded.
                const LINUX_S_IFMT: u64 = 0xf000;
                const LINUX_S_IFREG: u64 = 0x8000;
                const LINUX_S_IFIFO: u64 = 0x1000;
                const LINUX_S_IFCHR: u64 = 0x2000;
                const LINUX_S_IFBLK: u64 = 0x6000;
                match mode & LINUX_S_IFMT {
                    LINUX_S_IFREG => {
                        let flags = sys::O_WRONLY | sys::O_CREAT | sys::O_EXCL;
                        match sys::open_at(dir, path, flags, (mode & 0o777) as i32) {
                            Ok(host_fd) => {
                                let _ = sys::close_fd(host_fd);
                                SysResult::Value(0)
                            }
                            Err(e) => SysResult::Value(guest_errno(e)),
                        }
                    }
                    LINUX_S_IFIFO | LINUX_S_IFCHR | LINUX_S_IFBLK => {
                        let dev = darwin_dev(gnu_dev_major(dev), gnu_dev_minor(dev));
                        match sys::mknod_at(dir, path, mode as u16, dev) {
                            Ok(()) => SysResult::Value(0),
                            Err(e) => SysResult::Value(guest_errno(e)),
                        }
                    }
                    _ => SysResult::Value(errno(LINUX_EINVAL)),
                }
            }
            LINUX_SYS_SETXATTR
            | LINUX_SYS_LSETXATTR
            | LINUX_SYS_GETXATTR
            | LINUX_SYS_LGETXATTR
            | LINUX_SYS_FGETXATTR
            | LINUX_SYS_LISTXATTR
            | LINUX_SYS_LLISTXATTR
            | LINUX_SYS_FLISTXATTR
            | LINUX_SYS_REMOVEXATTR
            | LINUX_SYS_LREMOVEXATTR
            | LINUX_SYS_FREMOVEXATTR => self.xattr(nr, a, mem),
            LINUX_SYS_UNLINKAT => {
                let (dirfd, path, flags) = (a[0], a[1], a[2]);
                if self.stack().is_some() {
                    if host_at_flag(flags, LINUX_AT_REMOVEDIR, 0).is_err() {
                        return SysResult::Value(errno(LINUX_EINVAL));
                    }
                    // The ENOENT existence probe moved into the op's `perform`, with the
                    // unlink itself: the stack's unlink turns a lower-layer-only hit into a
                    // tombstone, but a path that exists nowhere is ENOENT.
                    return match self.stack_resolve_pass(mem, dirfd, path, false, 1) {
                        Ok(mut ps) => SysResult::Blocking(BlockingOp::LayerOp(LayerOp::Unlink {
                            path: ps.pop().unwrap(),
                            dir: flags & LINUX_AT_REMOVEDIR != 0,
                        })),
                        Err(r) => r,
                    };
                }
                let Some(dir) = self.host_dirfd(dirfd) else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                let mut buf = [0u8; PATH_BUF];
                let path = match guest_path(self.fs(), mem, path, false, &mut buf) {
                    Ok(p) => p,
                    Err(e) => return SysResult::Value(errno(e)),
                };
                let flags = match host_at_flag(flags, LINUX_AT_REMOVEDIR, sys::AT_REMOVEDIR) {
                    Ok(f) => f,
                    Err(e) => return SysResult::Value(errno(e)),
                };
                match sys::unlink_at(dir, path, flags) {
                    Ok(()) => SysResult::Value(0),
                    Err(e) => SysResult::Value(guest_errno(e)),
                }
            }
            LINUX_SYS_SYMLINKAT => {
                let (target, dirfd, path) = (a[0], a[1], a[2]);
                if self.stack().is_some() {
                    // The target is stored verbatim: it is a guest path, resolved when followed.
                    let mut tbuf = [0u8; GUEST_PATH_MAX];
                    let target = match guest_path_raw(mem, target, &mut tbuf) {
                        Ok(p) => p,
                        Err(e) => return SysResult::Value(errno(e)),
                    };
                    return match self.stack_resolve_pass(mem, dirfd, path, false, 1) {
                        Ok(mut ps) => SysResult::Blocking(BlockingOp::LayerOp(LayerOp::Symlink {
                            target: target[..target.len() - 1].to_vec(),
                            path: ps.pop().unwrap(),
                        })),
                        Err(r) => r,
                    };
                }
                let Some(dir) = self.host_dirfd(dirfd) else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                // The target is stored verbatim: it is a guest path, resolved when followed.
                let mut tbuf = [0u8; GUEST_PATH_MAX];
                let target = match guest_path_raw(mem, target, &mut tbuf) {
                    Ok(p) => p,
                    Err(e) => return SysResult::Value(errno(e)),
                };
                let mut pbuf = [0u8; PATH_BUF];
                let path = match guest_path(self.fs(), mem, path, false, &mut pbuf) {
                    Ok(p) => p,
                    Err(e) => return SysResult::Value(errno(e)),
                };
                match sys::symlink_at(target, dir, path) {
                    Ok(()) => SysResult::Value(0),
                    Err(e) => SysResult::Value(guest_errno(e)),
                }
            }
            LINUX_SYS_LINKAT => {
                let (olddirfd, oldpath, newdirfd, newpath, flags) = (a[0], a[1], a[2], a[3], a[4]);
                if self.stack().is_some() {
                    if host_at_flag(flags, LINUX_AT_SYMLINK_FOLLOW, 0).is_err() {
                        return SysResult::Value(errno(LINUX_EINVAL));
                    }
                    let follow = flags & LINUX_AT_SYMLINK_FOLLOW != 0;
                    return match self.stack_resolve_pass2(
                        mem,
                        (olddirfd, oldpath, follow),
                        (newdirfd, newpath, false),
                    ) {
                        Ok((old, new)) => {
                            SysResult::Blocking(BlockingOp::LayerOp(LayerOp::Link { old, new }))
                        }
                        Err(r) => r,
                    };
                }
                let (Some(olddir), Some(newdir)) =
                    (self.host_dirfd(olddirfd), self.host_dirfd(newdirfd))
                else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                let mut obuf = [0u8; PATH_BUF];
                let oldpath = match guest_path(
                    self.fs(),
                    mem,
                    oldpath,
                    flags & LINUX_AT_SYMLINK_FOLLOW != 0,
                    &mut obuf,
                ) {
                    Ok(p) => p,
                    Err(e) => return SysResult::Value(errno(e)),
                };
                let mut nbuf = [0u8; PATH_BUF];
                let newpath = match guest_path(self.fs(), mem, newpath, false, &mut nbuf) {
                    Ok(p) => p,
                    Err(e) => return SysResult::Value(errno(e)),
                };
                let flags =
                    match host_at_flag(flags, LINUX_AT_SYMLINK_FOLLOW, sys::AT_SYMLINK_FOLLOW) {
                        Ok(f) => f,
                        Err(e) => return SysResult::Value(errno(e)),
                    };
                match sys::link_at(olddir, oldpath, newdir, newpath, flags) {
                    Ok(()) => SysResult::Value(0),
                    Err(e) => SysResult::Value(guest_errno(e)),
                }
            }
            LINUX_SYS_RENAMEAT | LINUX_SYS_RENAMEAT2 => {
                let (olddirfd, oldpath, newdirfd, newpath) = (a[0], a[1], a[2], a[3]);
                let flags = if nr == LINUX_SYS_RENAMEAT2 { a[4] } else { 0 };
                if flags & !(LINUX_RENAME_NOREPLACE | LINUX_RENAME_EXCHANGE) != 0 {
                    return SysResult::Value(errno(LINUX_EINVAL));
                }
                if flags & LINUX_RENAME_EXCHANGE != 0 {
                    self.warn_once(nr, "renameat2: RENAME_EXCHANGE is not implemented");
                    return SysResult::Value(errno(LINUX_ENOSYS));
                }
                if self.stack().is_some() {
                    // The `RENAME_NOREPLACE` existence check moved into the op's `perform`,
                    // next to the rename (see `LayerOp::Rename`).
                    return match self.stack_resolve_pass2(
                        mem,
                        (olddirfd, oldpath, false),
                        (newdirfd, newpath, false),
                    ) {
                        Ok((old, new)) => {
                            SysResult::Blocking(BlockingOp::LayerOp(LayerOp::Rename {
                                old,
                                new,
                                noreplace: flags & LINUX_RENAME_NOREPLACE != 0,
                            }))
                        }
                        Err(r) => r,
                    };
                }
                let (Some(olddir), Some(newdir)) =
                    (self.host_dirfd(olddirfd), self.host_dirfd(newdirfd))
                else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                let mut obuf = [0u8; PATH_BUF];
                let oldpath = match guest_path(self.fs(), mem, oldpath, false, &mut obuf) {
                    Ok(p) => p,
                    Err(e) => return SysResult::Value(errno(e)),
                };
                let mut nbuf = [0u8; PATH_BUF];
                let newpath = match guest_path(self.fs(), mem, newpath, false, &mut nbuf) {
                    Ok(p) => p,
                    Err(e) => return SysResult::Value(errno(e)),
                };
                // `RENAME_NOREPLACE` is a check followed by a plain rename: the window between them
                // is not atomic, but nothing else in cold is either.
                if flags & LINUX_RENAME_NOREPLACE != 0 && sys::fstatat_path(newdir, newpath).is_ok()
                {
                    return SysResult::Value(errno(LINUX_EEXIST));
                }
                match sys::rename_at(olddir, oldpath, newdir, newpath) {
                    Ok(()) => SysResult::Value(0),
                    Err(e) => SysResult::Value(guest_errno(e)),
                }
            }
            LINUX_SYS_FACCESSAT => {
                let (dirfd, path, mode) = (a[0], a[1], a[2]);
                if mode & !(LINUX_R_OK | LINUX_W_OK | LINUX_X_OK) != 0 {
                    return SysResult::Value(errno(LINUX_EINVAL));
                }
                if self.stack().is_some() {
                    // The stat goes through the staged passes (a layer stat allocates);
                    // the X_OK check below runs on the staged stat, inline.
                    if let Some(LayerStage::Stat(st)) =
                        take_layer_stage_if(|s| matches!(s, LayerStage::Stat(_)))
                    {
                        // The layers carry the host's ids, and cold reports the host's own
                        // identity, so the owner's permission bits decide; X_OK is the only
                        // mode bit cold checks.
                        return if mode & LINUX_X_OK != 0 && st.mode & EXEC_MODE_MASK == 0 {
                            SysResult::Value(errno(LINUX_EACCES))
                        } else {
                            SysResult::Value(0)
                        };
                    }
                    return match self.stack_resolve_pass(mem, dirfd, path, true, 1) {
                        Ok(mut ps) => SysResult::Blocking(BlockingOp::LayerStatPath {
                            path: ps.pop().unwrap(),
                            follow_last: true,
                        }),
                        Err(r) => r,
                    };
                }
                let Some(dir) = self.host_dirfd(dirfd) else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                let mut buf = [0u8; PATH_BUF];
                let path = match guest_path(self.fs(), mem, path, true, &mut buf) {
                    Ok(p) => p,
                    Err(e) => return SysResult::Value(errno(e)),
                };
                match sys::faccessat_path(dir, path, mode as i32, 0) {
                    Ok(()) => SysResult::Value(0),
                    Err(e) => SysResult::Value(guest_errno(e)),
                }
            }
            LINUX_SYS_CHDIR => {
                if self.stack().is_some() {
                    // `chdir` takes one argument: the path, resolved against the cwd; the
                    // directory check and cwd update happen in the op's `perform`.
                    return match self.stack_resolve_pass(mem, AT_FDCWD as u64, a[0], true, 1) {
                        Ok(mut ps) => SysResult::Blocking(BlockingOp::LayerOp(LayerOp::Chdir {
                            path: ps.pop().unwrap(),
                        })),
                        Err(r) => r,
                    };
                }
                let mut buf = [0u8; PATH_BUF];
                let path = match guest_path(self.fs(), mem, a[0], true, &mut buf) {
                    Ok(p) => p,
                    Err(e) => return SysResult::Value(errno(e)),
                };
                match self.chdir(path) {
                    Ok(()) => SysResult::Value(0),
                    Err(e) => SysResult::Value(errno(e)),
                }
            }
            LINUX_SYS_FCHDIR => {
                if self.stack().is_some() {
                    // A layer fd knows the guest path it was opened as, so fchdir can follow it;
                    // a host fd in a stack view does not, so it is refused as in the other
                    // isolated modes.
                    return match self.fd_entry(a[0]) {
                        // The fd's stored path is already resolved; the directory check and
                        // cwd update happen in the op's `perform`.
                        Some(Fd::Layer { path, .. }) => {
                            SysResult::Blocking(BlockingOp::LayerOp(LayerOp::Chdir {
                                path: path.clone(),
                            }))
                        }
                        _ => SysResult::Value(errno(LINUX_ENOSYS)),
                    };
                }
                let Some(host) = self.host_fd(a[0]) else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                // An isolated guest's cwd is cold's to track, and a descriptor does not say where
                // it points: refuse rather than let the two views drift apart.
                if self.fs().mode() != FsMode::Passthrough {
                    return SysResult::Value(errno(LINUX_ENOSYS));
                }
                match sys::fchdir_fd(host) {
                    Ok(()) => SysResult::Value(0),
                    Err(e) => SysResult::Value(guest_errno(e)),
                }
            }
            LINUX_SYS_FCHMOD => {
                if let Some(Fd::Layer { path, .. }) = self.fd_entry(a[0]) {
                    let path = path.clone();
                    return SysResult::Blocking(BlockingOp::LayerOp(LayerOp::SetAttr {
                        path,
                        attr: SetAttr {
                            mode: Some(a[1] as u32),
                            ..SetAttr::default()
                        },
                    }));
                }
                let Some(host) = self.host_fd(a[0]) else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                match sys::fchmod_fd(host, a[1] as u16) {
                    Ok(()) => SysResult::Value(0),
                    Err(e) => SysResult::Value(guest_errno(e)),
                }
            }
            LINUX_SYS_FCHMODAT => {
                let (dirfd, path, mode) = (a[0], a[1], a[2]);
                if self.stack().is_some() {
                    return match self.stack_resolve_pass(mem, dirfd, path, true, 1) {
                        Ok(mut ps) => SysResult::Blocking(BlockingOp::LayerOp(LayerOp::SetAttr {
                            path: ps.pop().unwrap(),
                            attr: SetAttr {
                                mode: Some(mode as u32),
                                ..SetAttr::default()
                            },
                        })),
                        Err(r) => r,
                    };
                }
                let Some(dir) = self.host_dirfd(dirfd) else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                let mut buf = [0u8; PATH_BUF];
                let path = match guest_path(self.fs(), mem, path, true, &mut buf) {
                    Ok(p) => p,
                    Err(e) => return SysResult::Value(errno(e)),
                };
                match sys::fchmodat_path(dir, path, mode as u16, 0) {
                    Ok(()) => SysResult::Value(0),
                    Err(e) => SysResult::Value(guest_errno(e)),
                }
            }
            LINUX_SYS_FCHOWN => {
                if let Some(Fd::Layer { path, .. }) = self.fd_entry(a[0]) {
                    let path = path.clone();
                    // `-1` means "leave this one alone", which is a `None` in the attr.
                    return SysResult::Blocking(BlockingOp::LayerOp(LayerOp::SetAttr {
                        path,
                        attr: SetAttr {
                            uid: (a[1] as i64 != -1).then_some(a[1] as u32),
                            gid: (a[2] as i64 != -1).then_some(a[2] as u32),
                            ..SetAttr::default()
                        },
                    }));
                }
                let Some(host) = self.host_fd(a[0]) else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                match sys::fchown_fd(host, a[1] as u32, a[2] as u32) {
                    Ok(()) => SysResult::Value(0),
                    Err(e) => SysResult::Value(guest_errno(e)),
                }
            }
            LINUX_SYS_FCHOWNAT => {
                let (dirfd, path, uid, gid, flags) = (a[0], a[1], a[2], a[3], a[4]);
                if self.stack().is_some() {
                    if host_at_flag(flags, LINUX_AT_SYMLINK_NOFOLLOW, 0).is_err() {
                        return SysResult::Value(errno(LINUX_EINVAL));
                    }
                    return match self.stack_resolve_pass(
                        mem,
                        dirfd,
                        path,
                        flags & LINUX_AT_SYMLINK_NOFOLLOW == 0,
                        1,
                    ) {
                        Ok(mut ps) => SysResult::Blocking(BlockingOp::LayerOp(LayerOp::SetAttr {
                            path: ps.pop().unwrap(),
                            attr: SetAttr {
                                uid: (uid as i64 != -1).then_some(uid as u32),
                                gid: (gid as i64 != -1).then_some(gid as u32),
                                ..SetAttr::default()
                            },
                        })),
                        Err(r) => r,
                    };
                }
                let Some(dir) = self.host_dirfd(dirfd) else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                let mut buf = [0u8; PATH_BUF];
                let path = match guest_path(
                    self.fs(),
                    mem,
                    path,
                    flags & LINUX_AT_SYMLINK_NOFOLLOW == 0,
                    &mut buf,
                ) {
                    Ok(p) => p,
                    Err(e) => return SysResult::Value(errno(e)),
                };
                let flags = match host_at_flag(
                    flags,
                    LINUX_AT_SYMLINK_NOFOLLOW,
                    sys::AT_SYMLINK_NOFOLLOW,
                ) {
                    Ok(f) => f,
                    Err(e) => return SysResult::Value(errno(e)),
                };
                match sys::fchownat_path(dir, path, uid as u32, gid as u32, flags) {
                    Ok(()) => SysResult::Value(0),
                    Err(e) => SysResult::Value(guest_errno(e)),
                }
            }
            LINUX_SYS_UTIMENSAT => {
                let (dirfd, path, times, flags) = (a[0], a[1], a[2], a[3]);
                if self.stack().is_some() {
                    if host_at_flag(flags, LINUX_AT_SYMLINK_NOFOLLOW, 0).is_err() {
                        return SysResult::Value(errno(LINUX_EINVAL));
                    }
                    // A null `times` means "both to now"; the sentinels are Linux's
                    // `UTIME_NOW`/`UTIME_OMIT`, and `None` in the attr means "leave unchanged".
                    let now = match host_clock(HOST_REALTIME) {
                        Ok(ts) => ts.tv_sec,
                        Err(e) => return SysResult::Value(e),
                    };
                    let mut attr = SetAttr::default();
                    if times == 0 {
                        attr.atime = Some(now);
                        attr.mtime = Some(now);
                    } else {
                        for (i, slot) in [&mut attr.atime, &mut attr.mtime].into_iter().enumerate()
                        {
                            // Checked: `times` is the guest's, and a pair near the top would wrap.
                            let Some(at) = times.checked_add((i as u64) * TIMESPEC_SIZE as u64)
                            else {
                                return SysResult::Value(errno(LINUX_EFAULT));
                            };
                            let ts = match guest_timespec(mem, at) {
                                Ok(ts) => ts,
                                Err(e) => return SysResult::Value(e),
                            };
                            *slot = match ts.tv_nsec {
                                LINUX_UTIME_NOW => Some(now),
                                LINUX_UTIME_OMIT => None,
                                _ => Some(ts.tv_sec),
                            };
                        }
                    }
                    return match self.stack_resolve_pass(
                        mem,
                        dirfd,
                        path,
                        flags & LINUX_AT_SYMLINK_NOFOLLOW == 0,
                        1,
                    ) {
                        Ok(mut ps) => SysResult::Blocking(BlockingOp::LayerOp(LayerOp::SetAttr {
                            path: ps.pop().unwrap(),
                            attr,
                        })),
                        Err(r) => r,
                    };
                }
                let Some(dir) = self.host_dirfd(dirfd) else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                let mut buf = [0u8; PATH_BUF];
                let path = match guest_path(
                    self.fs(),
                    mem,
                    path,
                    flags & LINUX_AT_SYMLINK_NOFOLLOW == 0,
                    &mut buf,
                ) {
                    Ok(p) => p,
                    Err(e) => return SysResult::Value(errno(e)),
                };
                // A null `times` means "both to now", which Darwin spells the same way. The
                // sentinels differ: Linux 0x3fff_ffff/0x3fff_fffe, Darwin -1/-2.
                let mut pair = [
                    sys::Timespec {
                        tv_sec: 0,
                        tv_nsec: 0,
                    },
                    sys::Timespec {
                        tv_sec: 0,
                        tv_nsec: 0,
                    },
                ];
                if times != 0 {
                    for (i, slot) in pair.iter_mut().enumerate() {
                        // Checked: `times` is the guest's, and a pair near the top would wrap.
                        let Some(at) = times.checked_add((i as u64) * TIMESPEC_SIZE as u64) else {
                            return SysResult::Value(errno(LINUX_EFAULT));
                        };
                        let Ok(ts) = guest_timespec(mem, at) else {
                            return SysResult::Value(errno(LINUX_EFAULT));
                        };
                        *slot = match ts.tv_nsec {
                            LINUX_UTIME_NOW => sys::Timespec {
                                tv_sec: 0,
                                tv_nsec: -1,
                            },
                            LINUX_UTIME_OMIT => sys::Timespec {
                                tv_sec: 0,
                                tv_nsec: -2,
                            },
                            _ => ts,
                        };
                    }
                }
                let flags = match host_at_flag(
                    flags,
                    LINUX_AT_SYMLINK_NOFOLLOW,
                    sys::AT_SYMLINK_NOFOLLOW,
                ) {
                    Ok(f) => f,
                    Err(e) => return SysResult::Value(errno(e)),
                };
                let times = if times == 0 { None } else { Some(&pair) };
                match times {
                    None => match sys::utimensat_now(dir, path, flags) {
                        Ok(()) => SysResult::Value(0),
                        Err(e) => SysResult::Value(guest_errno(e)),
                    },
                    Some(t) => match sys::utimensat_path(dir, path, t, flags) {
                        Ok(()) => SysResult::Value(0),
                        Err(e) => SysResult::Value(guest_errno(e)),
                    },
                }
            }
            LINUX_SYS_STATFS => {
                let (path, buf) = (a[0], a[1]);
                if self.stack().is_some() {
                    // The stack has no host path; the layers expose no fs geometry, so the
                    // answer is the synthetic one (see `write_layer_statfs`) — but the path is
                    // still resolved+stat'd through the staged passes first, so a missing path
                    // is ENOENT rather than a synthetic answer.
                    if take_layer_stage_if(|s| matches!(s, LayerStage::Stat(_))).is_some() {
                        return write_layer_statfs(mem, buf);
                    }
                    return match self.stack_resolve_pass(mem, AT_FDCWD as u64, path, true, 1) {
                        Ok(mut ps) => SysResult::Blocking(BlockingOp::LayerStatPath {
                            path: ps.pop().unwrap(),
                            follow_last: true,
                        }),
                        Err(r) => r,
                    };
                }
                let mut pbuf = [0u8; PATH_BUF];
                let path = match guest_path(self.fs(), mem, path, true, &mut pbuf) {
                    Ok(p) => p,
                    Err(e) => return SysResult::Value(errno(e)),
                };
                match sys::statfs_path(path) {
                    Ok(st) => write_statfs(mem, buf, &st),
                    Err(e) => SysResult::Value(guest_errno(e)),
                }
            }
            LINUX_SYS_FSTATFS => {
                let (fd, buf) = (a[0], a[1]);
                if matches!(self.fd_entry(fd), Some(Fd::Layer { .. })) {
                    return write_layer_statfs(mem, buf);
                }
                let Some(host) = self.host_fd(fd) else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                match sys::fstatfs_fd(host) {
                    Ok(st) => write_statfs(mem, buf, &st),
                    Err(e) => SysResult::Value(guest_errno(e)),
                }
            }
            LINUX_SYS_UMASK => SysResult::Value(sys::umask_host(a[0] as u16) as u64),
            LINUX_SYS_FTRUNCATE => {
                let (fd, len) = (a[0], a[1]);
                if (len as i64) < 0 {
                    return SysResult::Value(errno(LINUX_EINVAL));
                }
                if let Some(Fd::Layer { path, .. }) = self.fd_entry(fd) {
                    let path = path.clone();
                    return SysResult::Blocking(BlockingOp::LayerOp(LayerOp::SetAttr {
                        path,
                        attr: SetAttr {
                            size: Some(len),
                            ..SetAttr::default()
                        },
                    }));
                }
                let Some(host) = self.host_fd(fd) else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                SysResult::Blocking(BlockingOp::Ftruncate {
                    host,
                    len: len as i64,
                })
            }
            LINUX_SYS_FSYNC | LINUX_SYS_FDATASYNC => {
                // The `FileHandle` trait has no flush; a disk-layer handle's data is already
                // in the host's hands, so there is nothing to do.
                if matches!(self.fd_entry(a[0]), Some(Fd::Layer { .. })) {
                    return SysResult::Value(0);
                }
                let Some(host) = self.host_fd(a[0]) else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                SysResult::Blocking(BlockingOp::Fsync { host })
            }
            LINUX_SYS_PREAD64 => {
                let (fd, buf, count, off) = (a[0], a[1], a[2], a[3]);
                if (off as i64) < 0 {
                    return SysResult::Value(errno(LINUX_EINVAL));
                }
                if mem.bytes(buf, count as usize).is_err() {
                    return SysResult::Value(errno(LINUX_EFAULT));
                }
                if let Some(Fd::Layer { handle, .. }) = self.fd_entry(fd) {
                    let handle = Arc::clone(handle);
                    return SysResult::Blocking(BlockingOp::LayerPread {
                        handle,
                        buf,
                        len: count as usize,
                        off: off as i64,
                    });
                }
                let Some(host) = self.host_fd(fd) else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                SysResult::Blocking(BlockingOp::Pread {
                    host,
                    buf,
                    len: count as usize,
                    off: off as i64,
                })
            }
            LINUX_SYS_PWRITE64 => {
                let (fd, buf, count, off) = (a[0], a[1], a[2], a[3]);
                if (off as i64) < 0 {
                    return SysResult::Value(errno(LINUX_EINVAL));
                }
                // Copied out like `write`: `perform` runs after the guard drops, so it needs
                // an owned buffer, not a slice of the guest's.
                let data = match mem.bytes(buf, count as usize) {
                    Ok(src) => src.to_vec(),
                    Err(_) => return SysResult::Value(errno(LINUX_EFAULT)),
                };
                if let Some(Fd::Layer { handle, .. }) = self.fd_entry(fd) {
                    let handle = Arc::clone(handle);
                    return SysResult::Blocking(BlockingOp::LayerPwrite {
                        handle,
                        data,
                        off: off as i64,
                    });
                }
                let Some(host) = self.host_fd(fd) else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                SysResult::Blocking(BlockingOp::Pwrite {
                    host,
                    data,
                    off: off as i64,
                })
            }
            LINUX_SYS_PIPE2 => {
                let (fds, flags) = (a[0], a[1]);
                if flags & !(LINUX_O_CLOEXEC | LINUX_O_NONBLOCK) != 0 {
                    return SysResult::Value(errno(LINUX_EINVAL));
                }
                if mem.bytes(fds, 2 * INT_SIZE).is_err() {
                    return SysResult::Value(errno(LINUX_EFAULT));
                }
                SysResult::Blocking(BlockingOp::Pipe2 {
                    buf: fds,
                    flags: host_open_flags(flags),
                })
            }
            LINUX_SYS_POLL => {
                // asm-generic has no `poll` — nr 7 is `fsetxattr` there, and only `ppoll`
                // exists — but cold answers nr 7 as `poll` anyway: x86-numbered userspace
                // (some libc shims) issues it, and sharing ppoll's machinery makes it free.
                // `sysnames` keeps the kernel-truthful name; this deviation is deliberate.
                let (fds, nfds, timeout) = (a[0], a[1], a[2] as i32);
                self.translate_poll(mem, nr, fds, nfds, poll_timeout_ms(timeout))
            }
            LINUX_SYS_PPOLL => {
                let (fds, nfds, timeout, sigmask) = (a[0], a[1], a[2], a[3]);
                if sigmask != 0 {
                    // Setting the mask atomically with the wait needs a primitive Darwin lacks.
                    self.warn_once(nr, "ppoll: the signal mask argument is ignored");
                }
                // A null timeout pointer means "wait forever"; a zero `timespec` is "check once".
                let timeout_ms = if timeout == 0 {
                    -1
                } else {
                    let d = match guest_duration(mem, timeout) {
                        Ok(d) => d,
                        Err(e) => return SysResult::Value(errno(e)),
                    };
                    // Rounded up: a sub-millisecond timeout must not return immediately.
                    let ms = d.as_millis().max(1);
                    ms.min(i32::MAX as u128) as i32
                };
                self.translate_poll(mem, nr, fds, nfds, timeout_ms)
            }
            // ---- time ----
            LINUX_SYS_WAIT4 => {
                let (pid, status, options, rusage) = (a[0] as i32, a[1], a[2] as i32, a[3]);
                let Some(options) = host_wait_options(options) else {
                    return SysResult::Value(errno(LINUX_EINVAL));
                };
                SysResult::Blocking(BlockingOp::Wait4 {
                    pid,
                    status,
                    options,
                    rusage,
                })
            }
            LINUX_SYS_NANOSLEEP => {
                let (req, rem) = (a[0], a[1]);
                let dur = match guest_duration(mem, req) {
                    Ok(d) => d,
                    Err(e) => return SysResult::Value(errno(e)),
                };
                SysResult::Blocking(BlockingOp::Sleep { dur, rem })
            }
            LINUX_SYS_CLOCK_NANOSLEEP => {
                let (clockid, flags, req) = (a[0], a[1], a[2]);
                let Some(clock) = darwin_clock(clockid) else {
                    // `clock_nanosleep` returns the error number itself, not -1 with `errno`.
                    return SysResult::Value(LINUX_EINVAL);
                };
                let dur = match guest_duration(mem, req) {
                    Ok(d) => d,
                    Err(e) => return SysResult::Value(e),
                };
                let dur = if flags & LINUX_TIMER_ABSTIME != 0 {
                    let Ok(now) = host_clock(clock) else {
                        return SysResult::Value(LINUX_EINVAL);
                    };
                    let now = Duration::new(now.tv_sec as u64, now.tv_nsec as u32);
                    dur.saturating_sub(now)
                } else {
                    dur
                };
                SysResult::Blocking(BlockingOp::Sleep { dur, rem: 0 })
            }
            LINUX_SYS_CLOCK_GETRES => {
                let (clockid, res) = (a[0], a[1]);
                let Some(clock) = darwin_clock(clockid) else {
                    return SysResult::Value(errno(LINUX_EINVAL));
                };
                let mut ts = sys::Timespec {
                    tv_sec: 0,
                    tv_nsec: 0,
                };
                if unsafe { sys::clock_getres(clock, &mut ts) } != 0 {
                    return SysResult::Value(guest_errno(sys::last_errno()));
                }
                match mem.copy_to(res, &timespec_bytes(&ts)) {
                    Ok(()) => SysResult::Value(0),
                    Err(_) => SysResult::Value(errno(LINUX_EFAULT)),
                }
            }
            LINUX_SYS_GETTIMEOFDAY => {
                let (tv, tz) = (a[0], a[1]);
                let (sec, usec) = match sys::gettimeofday_host() {
                    Ok(v) => v,
                    Err(e) => return SysResult::Value(guest_errno(e)),
                };
                if tv != 0 {
                    // `struct timeval` is `struct timespec` with microseconds in the second word.
                    let out = timespec_bytes(&sys::Timespec {
                        tv_sec: sec,
                        tv_nsec: usec,
                    });
                    if mem.copy_to(tv, &out).is_err() {
                        return SysResult::Value(errno(LINUX_EFAULT));
                    }
                }
                // The timezone is obsolete on Linux too, and always reported as zero.
                if tz != 0 && mem.copy_to(tz, &[0u8; 16]).is_err() {
                    return SysResult::Value(errno(LINUX_EFAULT));
                }
                SysResult::Value(0)
            }
            LINUX_SYS_TIMES => {
                let (ticks, tms) = match sys::times_host() {
                    Ok(v) => v,
                    Err(e) => return SysResult::Value(guest_errno(e)),
                };
                if a[0] != 0 {
                    let mut out = [0u8; TMS_SIZE];
                    for (i, v) in tms.iter().enumerate() {
                        out[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
                    }
                    if mem.copy_to(a[0], &out).is_err() {
                        return SysResult::Value(errno(LINUX_EFAULT));
                    }
                }
                SysResult::Value(ticks as u64)
            }
            LINUX_SYS_GETRUSAGE => {
                let (who, usage) = (a[0], a[1]);
                let host_who = match who {
                    LINUX_RUSAGE_SELF => 0,
                    LINUX_RUSAGE_CHILDREN => -1,
                    LINUX_RUSAGE_THREAD => 1,
                    _ => return SysResult::Value(errno(LINUX_EINVAL)),
                };
                let ru = match sys::getrusage_host(host_who) {
                    Ok(v) => v,
                    Err(e) => return SysResult::Value(guest_errno(e)),
                };
                let out = rusage_bytes(ru);
                match mem.copy_to(usage, &out) {
                    Ok(()) => SysResult::Value(0),
                    Err(_) => SysResult::Value(errno(LINUX_EFAULT)),
                }
            }
            LINUX_SYS_SCHED_YIELD => {
                std::thread::yield_now();
                SysResult::Value(0)
            }
            LINUX_SYS_SCHED_GETAFFINITY => {
                let (pid, len, mask) = (a[0], a[1], a[2]);
                if pid != 0 && pid != sys::pid() {
                    return SysResult::Value(errno(LINUX_ESRCH));
                }
                if len < AFFINITY_MIN_LEN {
                    return SysResult::Value(errno(LINUX_EINVAL));
                }
                let len = len.min(AFFINITY_MAX_LEN) as usize;
                let mut out = vec![0u8; len];
                for cpu in 0..sys::online_cpus().min(len as u64 * 8) {
                    out[(cpu / 8) as usize] |= 1 << (cpu % 8);
                }
                match mem.copy_to(mask, &out) {
                    Ok(()) => SysResult::Value(len as u64),
                    Err(_) => SysResult::Value(errno(LINUX_EFAULT)),
                }
            }
            LINUX_SYS_SYSINFO => {
                let uptime = match sys::uptime_secs() {
                    Ok(v) => v,
                    Err(e) => return SysResult::Value(guest_errno(e)),
                };
                let total = match sys::total_memory() {
                    Ok(v) => v,
                    Err(e) => return SysResult::Value(guest_errno(e)),
                };
                // Free memory would need the mach host statistics API, a second FFI surface.
                self.warn_once(
                    nr,
                    "sysinfo: freeram, sharedram, bufferram and swap are reported as zero",
                );
                let mut out = [0u8; SYSINFO_SIZE];
                out[SYSINFO_UPTIME..SYSINFO_UPTIME + 8]
                    .copy_from_slice(&(uptime as i64).to_le_bytes());
                for (i, load) in sys::load_averages().iter().enumerate() {
                    out[SYSINFO_LOADS + i * 8..SYSINFO_LOADS + 8 + i * 8]
                        .copy_from_slice(&load.to_le_bytes());
                }
                out[SYSINFO_TOTALRAM..SYSINFO_TOTALRAM + 8].copy_from_slice(&total.to_le_bytes());
                out[SYSINFO_PROCS..SYSINFO_PROCS + 2].copy_from_slice(&1u16.to_le_bytes());
                out[SYSINFO_MEM_UNIT..SYSINFO_MEM_UNIT + 4].copy_from_slice(&1u32.to_le_bytes());
                match mem.copy_to(a[0], &out) {
                    Ok(()) => SysResult::Value(0),
                    Err(_) => SysResult::Value(errno(LINUX_EFAULT)),
                }
            }
            // ---- process identity and control ----
            LINUX_SYS_GETPPID => SysResult::Value(sys::ppid()),
            LINUX_SYS_GETPGID => match sys::pgid(a[0] as i32) {
                Ok(v) => SysResult::Value(v),
                Err(e) => SysResult::Value(guest_errno(e)),
            },
            LINUX_SYS_GETSID => match sys::sid(a[0] as i32) {
                Ok(v) => SysResult::Value(v),
                Err(e) => SysResult::Value(guest_errno(e)),
            },
            LINUX_SYS_SETSID => match sys::setsid_host() {
                Ok(v) => SysResult::Value(v),
                Err(e) => SysResult::Value(guest_errno(e)),
            },
            LINUX_SYS_SETPGID => {
                // The guest shares the host's process group, so moving it would move cold's.
                self.warn_once(nr, "setpgid: the guest shares the host's process group");
                SysResult::Value(0)
            }
            LINUX_SYS_MEMBARRIER => {
                // Every guest thread is a host thread in one address space, so the host's memory
                // model already provides the ordering. Answering zero to the query says "no command
                // is supported", which stops glibc asking for the rest.
                SysResult::Value(0)
            }
            LINUX_SYS_PRCTL => {
                let (op, a2) = (a[0], a[1]);
                match op {
                    LINUX_PR_SET_NAME => {
                        let Ok(name) = mem.bytes(a2, self.comm.len()) else {
                            return SysResult::Value(errno(LINUX_EFAULT));
                        };
                        self.comm.copy_from_slice(name);
                        SysResult::Value(0)
                    }
                    LINUX_PR_GET_NAME => match mem.copy_to(a2, &self.comm) {
                        Ok(()) => SysResult::Value(0),
                        Err(_) => SysResult::Value(errno(LINUX_EFAULT)),
                    },
                    LINUX_PR_GET_DUMPABLE => SysResult::Value(1),
                    LINUX_PR_GET_NO_NEW_PRIVS => SysResult::Value(0),
                    LINUX_PR_GET_PDEATHSIG => {
                        if a2 != 0 && mem.copy_to(a2, &[0u8; 4]).is_err() {
                            return SysResult::Value(errno(LINUX_EFAULT));
                        }
                        SysResult::Value(0)
                    }
                    // Nothing to set: no privileges to drop, no parent to outlive.
                    LINUX_PR_SET_DUMPABLE | LINUX_PR_SET_NO_NEW_PRIVS | LINUX_PR_SET_PDEATHSIG => {
                        SysResult::Value(0)
                    }
                    LINUX_PR_SET_VMA => {
                        if a2 == LINUX_PR_SET_VMA_ANON_NAME {
                            SysResult::Value(0)
                        } else {
                            SysResult::Value(errno(LINUX_EINVAL))
                        }
                    }
                    _ => {
                        self.warn_once(nr | (op << 32), "prctl: this operation is not implemented");
                        SysResult::Value(errno(LINUX_EINVAL))
                    }
                }
            }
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
            // The word is cleared when this thread exits, which is what `pthread_join` waits on.
            // `clone`'s `CLONE_CHILD_CLEARTID` is the same mechanism.
            LINUX_SYS_SET_TID_ADDRESS => {
                thread.set_clear_tid(a[0]);
                SysResult::Value(thread.tid())
            }
            LINUX_SYS_SET_ROBUST_LIST => {
                // The length check is Linux's: `struct robust_list_head` is the only size it accepts.
                if a[1] != ROBUST_LIST_HEAD_SIZE {
                    return SysResult::Value(errno(LINUX_EINVAL));
                }
                // The head is recorded so `get_robust_list` round-trips, but the list is never
                // walked at thread exit — with PI futexes only approximated, a robust mutex's
                // waiters would not be woken either, so say so once.
                thread.set_robust_list(a[0]);
                self.warn_once(
                    LINUX_SYS_SET_ROBUST_LIST,
                    "set_robust_list: head recorded but never walked at exit; a thread that dies holding a robust mutex will not wake its waiters",
                );
                SysResult::Value(0)
            }
            LINUX_SYS_GET_ROBUST_LIST => {
                let (pid, head_ptr, len_ptr) = (a[0], a[1], a[2]);
                // Linux answers for any thread of the process, but the head is per-thread state
                // here, so only the calling thread's (pid 0 or its own tid) is reachable.
                if pid != 0 && pid != thread.tid() {
                    return SysResult::Value(errno(LINUX_ESRCH));
                }
                if mem.write_u64(head_ptr, thread.robust_list()).is_err()
                    || mem.write_u64(len_ptr, ROBUST_LIST_HEAD_SIZE).is_err()
                {
                    return SysResult::Value(errno(LINUX_EFAULT));
                }
                SysResult::Value(0)
            }
            // Restartable sequences. The kernel's half is writing `cpu_id` on every context switch,
            // which cold cannot do, so the area stays as glibc initialised it: `cpu_id` is -1,
            // which makes glibc take its non-rseq paths. Accepting the registration is required —
            // glibc treats a failure as fatal.
            //
            // The argument checks are Linux's, because a guest uses them to decide whether the
            // kernel really has rseq.
            LINUX_SYS_RSEQ => {
                let (area, len, flags) = (a[0], a[1], a[2]);
                if flags & !RSEQ_FLAG_UNREGISTER != 0 {
                    return SysResult::Value(errno(LINUX_EINVAL));
                }
                if flags & RSEQ_FLAG_UNREGISTER != 0 {
                    // Linux's unregister names the area it registered and its length. cold tracks
                    // neither, so the length is the half of the check it can make.
                    return SysResult::Value(if len == RSEQ_SIZE {
                        0
                    } else {
                        errno(LINUX_EINVAL)
                    });
                }
                // The size and the alignment are both the struct's own: 32 bytes, 32-byte aligned,
                // because `struct rseq` is declared `aligned(32)`.
                if area == 0 || len != RSEQ_SIZE || area % RSEQ_SIZE != 0 {
                    return SysResult::Value(errno(LINUX_EINVAL));
                }
                if !mem.contains(area, RSEQ_SIZE) {
                    return SysResult::Value(errno(LINUX_EFAULT));
                }
                self.warn_once(
                    LINUX_SYS_RSEQ,
                    "rseq: registration accepted but cpu_id is never written; the guest takes its non-rseq paths",
                );
                SysResult::Value(0)
            }
            LINUX_SYS_GETPID => SysResult::Value(sys::pid()),
            LINUX_SYS_GETUID => SysResult::Value(sys::uid()),
            LINUX_SYS_GETEUID => SysResult::Value(sys::euid()),
            LINUX_SYS_GETGID => SysResult::Value(sys::gid()),
            LINUX_SYS_GETEGID => SysResult::Value(sys::egid()),
            // cold has no group database, so the supplementary list is empty — the same answer
            // Linux gives a process with zero supplementary groups. The size-0 form is the
            // count query and just returns 0; with zero groups nothing is ever written, so a
            // bad `grouplist` is not EFAULT (the kernel does not touch it either). `getegid`
            // above still reports the host's; the syscall's list never contains it.
            LINUX_SYS_GETGROUPS => {
                if (a[0] as i64) < 0 {
                    return SysResult::Value(errno(LINUX_EINVAL));
                }
                SysResult::Value(0)
            }
            // The guest's own tid. For the main thread that is the host pid; `clone` numbers the
            // rest.
            LINUX_SYS_GETTID => SysResult::Value(thread.tid()),
            LINUX_SYS_CLONE => {
                // aarch64's `clone` is `(flags, stack, parent_tidptr, tls, child_tidptr)` — `tls`
                // before `child_tidptr`, the opposite of x86_64. glibc's wrapper loads `parent_tid`
                // into x2, `tls` into x3 and `child_tid` into x4.
                let (flags, stack, parent_tid, tls, child_tid) = (a[0], a[1], a[2], a[3], a[4]);
                self.clone_thread(thread, flags, stack, parent_tid, child_tid, tls)
            }
            LINUX_SYS_CLONE3 => self.clone3_thread(thread, a[0], a[1], mem),
            LINUX_SYS_EXECVE => self.exec_op(mem, a[0], a[1], a[2]),
            // `execveat` names the image relative to a directory descriptor. `AT_FDCWD` is the only
            // case cold can express as a plain path.
            LINUX_SYS_EXECVEAT => {
                if !is_at_fdcwd(a[0]) {
                    self.warn_once(
                        LINUX_SYS_EXECVEAT,
                        "execveat: only AT_FDCWD is supported, returning ENOSYS",
                    );
                    return SysResult::Value(errno(LINUX_ENOSYS));
                }
                if a[4] != 0 {
                    self.warn_once(
                        LINUX_SYS_EXECVEAT,
                        "execveat: AT_EMPTY_PATH and AT_SYMLINK_NOFOLLOW are not supported, returning ENOSYS",
                    );
                    return SysResult::Value(errno(LINUX_ENOSYS));
                }
                self.exec_op(mem, a[1], a[2], a[3])
            }
            // brk(): hand out a lazily-allocated heap region and bump it. The bound is measured
            // from the heap base, not the current break, or repeated calls walk.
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
                let len = len as usize;
                let file_backed = flags & MAP_ANONYMOUS == 0 && fd as i64 >= 0;
                if prot & PROT_EXEC != 0 {
                    return self.mmap_exec(
                        mem,
                        MmapArgs {
                            addr,
                            len: len as u64,
                            prot,
                            flags,
                            fd,
                            off,
                        },
                    );
                }
                // A file-backed MAP_SHARED mapping is a real host mmap of the file, so writes
                // reach it. MAP_PRIVATE (and backends without file mmap) use the anonymous
                // copy-in path: map anonymous, read the file in, then set the real protection.
                // Filling means reading into the mapping, so it has to be writable while that
                // happens even when the guest asked for `PROT_READ`.
                if file_backed && flags & MAP_SHARED != 0 {
                    if let Some(host_fd) = self.host_fd(fd) {
                        match mem.map_guest_shared_file(addr, len, prot, flags, host_fd, off) {
                            Ok(base) => return SysResult::Value(base),
                            Err(_) => {
                                // Fall through to the copy-in path.
                            }
                        }
                    }
                }
                let map_prot = if file_backed { prot | PROT_WRITE } else { prot };
                // A file-backed mapping of an ELF shared object gets JIT backing even when the
                // first `mmap` is not executable: a dynamic loader re-maps its code segments
                // `MAP_FIXED` with `PROT_EXEC` afterwards, and only JIT memory can go
                // executable (and be patched) on this host.
                let elf_backed =
                    file_backed && flags & crate::mem::MAP_FIXED == 0 && self.peek_is_elf(fd, off);
                let base = match if elf_backed {
                    mem.alloc_code(len)
                } else {
                    mem.map_guest(addr, len, map_prot, flags)
                } {
                    Ok(b) => b,
                    Err(_) => return SysResult::Value(errno(LINUX_ENOMEM)),
                };
                if file_backed {
                    // A layer fd has no host descriptor to map, so its fill reads through the
                    // handle — off the runtime lock, like the other blocking ops; `commit`
                    // copies the bytes in and sets the real protection.
                    if let Some(Fd::Layer { handle, .. }) = self.fd_entry(fd) {
                        let handle = Arc::clone(handle);
                        return SysResult::Blocking(BlockingOp::LayerFill {
                            handle,
                            base,
                            len,
                            off,
                            prot,
                        });
                    }
                    // A `MAP_FIXED` re-map can leave partially covered host pages sealed
                    // executable, and `read` into one fails with `EFAULT`, so make the whole
                    // range writable before filling it.
                    let filled = mem
                        .protect_guest(base, len, crate::mem::PROT_READ | PROT_WRITE)
                        .map_err(|_| errno(LINUX_ENOMEM))
                        .and_then(|()| self.fill_from_file(mem, base, len, fd, off))
                        .and_then(|()| {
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
                if addr % PAGE_SIZE != 0 {
                    return SysResult::Value(errno(LINUX_EINVAL));
                }
                // Linux's `do_munmap` returns 0 for a zero length rather than refusing it.
                if len == 0 {
                    return SysResult::Value(0);
                }
                // Rounded up to whole guest pages, as Linux does: the host unmaps whole pages
                // either way, and a registry that kept the tail of one would hand out a slice of
                // memory the host has already taken back.
                let len = match len.checked_add(PAGE_SIZE - 1) {
                    Some(l) => l & !(PAGE_SIZE - 1),
                    None => return SysResult::Value(errno(LINUX_ENOMEM)),
                };
                match mem.unmap_guest(addr, len as usize) {
                    Ok(()) => SysResult::Value(0),
                    Err(_) => SysResult::Value(errno(LINUX_EINVAL)),
                }
            }
            // `madvise` is a hint, and the guest's pages *are* the host's, so pass it through.
            // Zeroing the range instead would be wrong twice over: `MADV_DONTNEED` is lazy, and a
            // guest range may include a `PROT_NONE` guard page.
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
                // The one syscall that reaches the host's VM system without going through `Mem`, so
                // it has to be told what the guest owns: `MADV_FREE` on cold's own heap would let
                // the host reclaim pages the loader is still using.
                if !mem.contains(addr, len) {
                    return SysResult::Value(errno(LINUX_ENOMEM));
                }
                // The host's answer is the guest's: swallowing it would make the advice number
                // untestable. Every errno `madvise` returns means the same on both.
                match mem.madvise(addr, len as usize, host) {
                    Ok(()) => SysResult::Value(0),
                    Err(e) => SysResult::Value(guest_errno(e)),
                }
            }
            LINUX_SYS_MPROTECT => {
                let (addr, len, prot) = (a[0], a[1], a[2]);
                if addr % PAGE_SIZE != 0 {
                    return SysResult::Value(errno(LINUX_EINVAL));
                }
                // Linux's own order, from `do_mprotect_pkey`: a zero length is a no-op, then the
                // length is rounded up to whole guest pages, and a range that wraps the address
                // space is `ENOMEM` — not `EINVAL`.
                //
                // The rounding is not cosmetic: it is what the wrap check measures.
                if len == 0 {
                    return SysResult::Value(0);
                }
                let len = match len.checked_add(PAGE_SIZE - 1) {
                    Some(l) => l & !(PAGE_SIZE - 1),
                    None => return SysResult::Value(errno(LINUX_ENOMEM)),
                };
                if addr.checked_add(len).is_none() {
                    return SysResult::Value(errno(LINUX_ENOMEM));
                }
                if prot & PROT_EXEC != 0 {
                    // Only already-patched JIT code memory can be (re-)sealed executable;
                    // anything else stays refused, because its traps were never rewritten.
                    return match self.patch_exec_range(mem, addr, len, prot) {
                        Ok(()) => SysResult::Value(0),
                        Err(e) => SysResult::Value(e),
                    };
                }
                match mem.protect_guest(addr, len as usize, prot) {
                    Ok(()) => SysResult::Value(0),
                    Err(_) => SysResult::Value(errno(LINUX_ENOMEM)),
                }
            }
            LINUX_SYS_FUTEX => self.futex(thread, a, mem),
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
                // `kill(pid, sig)` names a process and `tgkill(tgid, tid, sig)` a thread. cold has
                // one process, so `kill` means this one; `tgkill` reaches that thread.
                let (tid, sig) = if nr == LINUX_SYS_KILL {
                    (0, a[1])
                } else {
                    (a[1], a[2])
                };
                if sig == 0 {
                    // Signal 0 is an existence check, not a delivery.
                    return SysResult::Value(0);
                }
                // Checked before the shift below, which would panic on 64 and alias 65...
                if sig >= LINUX_NSIG {
                    return SysResult::Value(errno(LINUX_EINVAL));
                }
                if tid != 0 && tid != thread.tid() {
                    return self.signal_thread(tid, sig);
                }
                // A signal the guest has no handler for takes its default action, and the host
                // already knows how: raising it here is what Linux does, and no handler runs, so
                // there is no context to rewrite.
                if !self.handles(sig) {
                    if let Some(host) = sys::linux_to_darwin_signal(sig) {
                        sys::raise_signal(host);
                    }
                    return SysResult::Value(0);
                }
                // `sig_pending` is a u128, so Linux's last signal (64) has a bit.
                if sig >= PENDING_SIG_MAX {
                    return SysResult::Value(errno(LINUX_EINVAL));
                }
                // Held rather than delivered here: entering a handler means rewriting the
                // interrupted context, and only the engine has it.
                thread.sig_pending |= 1u128 << sig;
                SysResult::Value(0)
            }
            LINUX_SYS_CLOCK_GETTIME => {
                // The clock id is the guest's, not the host's; see `darwin_clock`. An unknown one
                // is `EINVAL`, which is what Linux answers.
                let Some(clock) = darwin_clock(a[0]) else {
                    return SysResult::Value(errno(LINUX_EINVAL));
                };
                let ts = match host_clock(clock) {
                    Ok(ts) => ts,
                    Err(e) => return SysResult::Value(e),
                };
                // A local buffer, not a `Vec`: the guest's buffer is not a host address on the
                // interpreter path, and this runs in a signal handler.
                if mem.copy_to(a[1], &timespec_bytes(&ts)).is_err() {
                    return SysResult::Value(errno(LINUX_EFAULT));
                }
                SysResult::Value(0)
            }
            LINUX_SYS_GETRANDOM => {
                let (buf, len) = (a[0], a[1]);
                // Filled in place: the guest's buffer is the destination, so there is nothing to
                // copy and nothing to allocate.
                let Ok(dst) = mem.bytes_mut(buf, len as usize) else {
                    return SysResult::Value(errno(LINUX_EFAULT));
                };
                match sys::getentropy_buf(dst) {
                    Ok(()) => SysResult::Value(len),
                    Err(e) => SysResult::Value(guest_errno(e)),
                }
            }
            LINUX_SYS_IOCTL => {
                let (fd, request, arg) = (a[0], a[1], a[2]);
                self.ioctl(fd, request, arg, mem)
            }
            LINUX_SYS_READLINKAT => {
                let (dirfd, path, buf, len) = (a[0], a[1], a[2], a[3]);
                if len == 0 {
                    return SysResult::Value(errno(LINUX_EINVAL));
                }
                if self.stack().is_some() {
                    // Resolve and readlink both leave the handler (a 9p readlink is a round
                    // trip); the staged target is copied into the guest inline, capped at the
                    // guest's length like Linux truncates to `bufsiz`.
                    if let Some(LayerStage::Link(target)) =
                        take_layer_stage_if(|s| matches!(s, LayerStage::Link(_)))
                    {
                        let n = (len as usize).min(target.len());
                        return match mem.copy_to(buf, &target[..n]) {
                            Ok(()) => SysResult::Value(n as u64),
                            Err(_) => SysResult::Value(errno(LINUX_EFAULT)),
                        };
                    }
                    return match self.stack_resolve_pass(mem, dirfd, path, false, 1) {
                        Ok(mut ps) => SysResult::Blocking(BlockingOp::LayerReadlink {
                            path: ps.pop().unwrap(),
                        }),
                        Err(r) => r,
                    };
                }
                let Some(host_dir) = self.host_dirfd(dirfd) else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                let mut pbuf = [0u8; PATH_BUF];
                // Borrowed, not copied out: `readlinkat` runs here under the lock, so the
                // buffer can stay on this stack (unlike a `BlockingOp`'s bounce buffer).
                let path = match guest_path(self.fs(), mem, path, false, &mut pbuf) {
                    Ok(p) => p,
                    Err(e) => return SysResult::Value(errno(e)),
                };
                if len == 0 {
                    return SysResult::Value(errno(LINUX_EINVAL));
                }
                // A symlink target is at most `PATH_MAX`, so the guest's length only ever caps
                // the answer: allocating it would let a guest ask for a terabyte.
                let mut out = [0u8; GUEST_PATH_MAX];
                let cap = (len as usize).min(GUEST_PATH_MAX);
                match sys::readlink_at(host_dir, path, &mut out[..cap]) {
                    Ok(n) => {
                        if mem.copy_to(buf, &out[..n]).is_err() {
                            return SysResult::Value(errno(LINUX_EFAULT));
                        }
                        SysResult::Value(n as u64)
                    }
                    Err(e) => SysResult::Value(guest_errno(e)),
                }
            }
            LINUX_SYS_GETCWD => {
                let (buf, len) = (a[0], a[1]);
                if len == 0 {
                    return SysResult::Value(errno(LINUX_EINVAL));
                }
                // As `readlinkat`: the guest's length caps the answer, it does not size a buffer.
                let mut out = [0u8; PATH_BUF];
                let n = match self.fs().mode() {
                    // The guest's cwd is the host's, so ask the host.
                    FsMode::Passthrough => match sys::getcwd_host(&mut out) {
                        Ok(n) => n,
                        Err(e) => return SysResult::Value(guest_errno(e)),
                    },
                    // An isolated guest's cwd is cold's to track, already as the guest sees it.
                    _ => {
                        let cwd = self.fs().cwd();
                        if cwd.len() + 1 > out.len() {
                            return SysResult::Value(errno(LINUX_ERANGE));
                        }
                        out[..cwd.len()].copy_from_slice(cwd);
                        cwd.len()
                    }
                };
                // Linux returns the length including the NUL.
                let n = n + 1;
                if n > len as usize {
                    return SysResult::Value(errno(LINUX_ERANGE));
                }
                if mem.copy_to(buf, &out[..n]).is_err() {
                    return SysResult::Value(errno(LINUX_EFAULT));
                }
                SysResult::Value(n as u64)
            }
            LINUX_SYS_UNAME => {
                let machine = match self.images.first().map(|i| i.ehdr.machine) {
                    Some(crate::elf::EM_RISCV) => "riscv64",
                    _ => "aarch64",
                };
                let fields = ["Linux", "cold", "6.0.0-cold", "#1 cold", machine, ""];
                // Built here and copied once: the guest's buffer is not a host address on the
                // interpreter path, and every field is NUL-padded to its full width.
                let mut out = [0u8; UTSNAME_SIZE];
                for (i, s) in fields.iter().enumerate() {
                    let off = i * UTSNAME_FIELD_LEN;
                    out[off..off + s.len()].copy_from_slice(s.as_bytes());
                }
                match mem.copy_to(a[0], &out) {
                    Ok(()) => SysResult::Value(0),
                    Err(_) => SysResult::Value(errno(LINUX_EFAULT)),
                }
            }
            LINUX_SYS_PRLIMIT64 => {
                let (pid, resource, new, old) = (a[0], a[1], a[2], a[3]);
                if pid != 0 && pid != sys::pid() {
                    return SysResult::Value(errno(LINUX_ESRCH));
                }
                if new != 0 {
                    // Changing a limit would change the host's, which cold shares with the guest.
                    self.warn_once(
                        LINUX_SYS_PRLIMIT64,
                        "prlimit64: setting a limit is not implemented; the host's limits are unchanged",
                    );
                    return SysResult::Value(errno(LINUX_EPERM));
                }
                let Some(darwin) = darwin_rlimit(resource) else {
                    return SysResult::Value(errno(LINUX_EINVAL));
                };
                match sys::getrlimit_host(darwin) {
                    Ok((cur, max)) => {
                        if old != 0 {
                            let mut out = [0u8; 16];
                            out[..8].copy_from_slice(&cur.to_le_bytes());
                            out[8..].copy_from_slice(&max.to_le_bytes());
                            if mem.copy_to(old, &out).is_err() {
                                return SysResult::Value(errno(LINUX_EFAULT));
                            }
                        }
                        SysResult::Value(0)
                    }
                    Err(e) => SysResult::Value(guest_errno(e)),
                }
            }
            _ => {
                // A syscall Linux has and Darwin does not is a question with a defined answer. A
                // number that is neither is a gap in cold.
                if UNSUPPORTED_SYSCALLS.contains(&nr) {
                    let name = syscall_name(nr).unwrap_or("unknown");
                    self.warn_once(
                        nr,
                        &format!("{name}: no Darwin equivalent, returning ENOSYS"),
                    );
                    return SysResult::Value(errno(LINUX_ENOSYS));
                }
                sys::write_str(2, "error: unsupported linux syscall ");
                sys::write_dec(2, nr);
                sys::write_str(2, "\n");
                SysResult::Exit(EXIT_UNSUPPORTED_SYSCALL)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The TCSETS translation must be the exact inverse of the TCGETS one for every
    /// mapped field: a write that loses a flag bit would silently change the host
    /// terminal, so the round trip is pinned field by field.
    #[test]
    fn termios_linux_darwin_round_trip() {
        let darwin = sys::DarwinTermios {
            c_iflag: 0x500,                     // ICRNL|IXOFF — both mapped
            c_oflag: 0x3,                       // OPOST|ONLCR
            c_cflag: DARWIN_CS8 | 0x800 | 9600, // CS8, CREAD, B9600 as a rate
            c_lflag: 0x8 | 0x100 | 0x2,         // ECHO|ICANON|ECHOE
            c_cc: {
                let mut cc = [0u8; sys::DARWIN_NCCS];
                cc[8] = 3; // VINTR
                cc[0] = 4; // VEOF
                cc[16] = 1; // VMIN
                cc[17] = 5; // VTIME
                cc
            },
            c_ispeed: 9600,
            c_ospeed: 9600,
        };
        let linux = linux_termios_bytes(&darwin);
        let back = darwin_termios_from_linux(&linux);
        assert_eq!(back.c_iflag, darwin.c_iflag & mapped_iflag_mask());
        assert_eq!(back.c_oflag, darwin.c_oflag & mapped_oflag_mask());
        assert_eq!(back.c_lflag, darwin.c_lflag & mapped_lflag_mask());
        assert_eq!(back.c_cflag & DARWIN_CS_SIZE, DARWIN_CS8);
        assert_eq!(back.c_cflag & 0x800, 0x800); // CREAD survives
        assert_eq!(back.c_ospeed, 9600);
        assert_eq!(back.c_ispeed, 9600);
        assert_eq!(back.c_cc[8], 3);
        assert_eq!(back.c_cc[0], 4);
        assert_eq!(back.c_cc[16], 1);
        assert_eq!(back.c_cc[17], 5);
        // And the baud index round-trips through the CBAUD field.
        let linux_cflag = u32::from_le_bytes(
            linux[TERMIOS_OFF_CFLAG..TERMIOS_OFF_CFLAG + 4]
                .try_into()
                .unwrap(),
        );
        assert_eq!(linux_cflag & LINUX_CBAUD_MASK, 0xd); // B9600's index
    }

    fn mapped_iflag_mask() -> u64 {
        TERMIOS_IFLAG_MAP
            .iter()
            .map(|&(_, d)| d)
            .fold(0, |a, b| a | b)
    }
    fn mapped_oflag_mask() -> u64 {
        TERMIOS_OFLAG_MAP
            .iter()
            .map(|&(_, d)| d)
            .fold(0, |a, b| a | b)
    }
    fn mapped_lflag_mask() -> u64 {
        TERMIOS_LFLAG_MAP
            .iter()
            .map(|&(_, d)| d)
            .fold(0, |a, b| a | b)
    }

    /// `dev_t`: the Linux (gnu) and Darwin (BSD) encodings must round-trip through
    /// the named shifts/masks.
    #[test]
    fn dev_t_encodings_round_trip() {
        for (major, minor) in [(1u32, 3u32), (5, 0), (8, 17), (250, 1020)] {
            let linux_dev = (minor as u64 & 0xff)
                | ((major as u64 & 0xfff) << 8)
                | ((minor as u64 & !0xff) << 12)
                | (((major >> 12) as u64) << 32);
            assert_eq!(gnu_dev_major(linux_dev), major);
            assert_eq!(gnu_dev_minor(linux_dev), minor);
            let darwin = darwin_dev(major, minor) as u64;
            assert_eq!(
                (darwin >> DARWIN_DEV_MAJOR_SHIFT) & DARWIN_DEV_MAJOR_MASK,
                major as u64
            );
            assert_eq!(darwin & DARWIN_DEV_MINOR_MASK, minor as u64);
        }
    }
}
