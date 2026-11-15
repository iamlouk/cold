//! Syscall interception: the Linux-to-Darwin translation table, the guest's
//! file descriptors, `futex`, and the number/layout translation that needs no
//! state.
//!
//! `translate` is the one big match. Everything it calls that needs no `Process`
//! lives here too, so the table reads as a table.

use super::*;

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

/// `FUTEX_OP_OPARG_SHIFT`: the op's argument is shifted left by 12 rather than
/// used as-is, so a 12-bit field can express a page-sized value.
pub(crate) const FUTEX_OP_OPARG_SHIFT: u32 = 8;

/// The arithmetic half of `FUTEX_WAKE_OP`: apply `op` to `current` with `arg`.
///
/// The whole point is that the read-modify-write is atomic with the wake.
/// `None` is an op number Linux does not define, which is `EINVAL`.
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

/// The comparison half of `FUTEX_WAKE_OP`. An unknown comparison is false, which
/// skips the write and still wakes the waiters.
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

/// Darwin's clock ids that `sys` does not name, because cold itself only ever
/// reads the two it does. They belong beside `sys::CLOCK_MONOTONIC`.
const DARWIN_CLOCK_MONOTONIC_RAW: i32 = 4;
const DARWIN_CLOCK_PROCESS_CPUTIME_ID: i32 = 12;
const DARWIN_CLOCK_THREAD_CPUTIME_ID: i32 = 16;

/// The host clock behind the guest's `CLOCK_MONOTONIC` and `CLOCK_REALTIME`.
///
/// Named because two places need them and must not disagree: the table below,
/// and `futex_timeout`, which measures an absolute deadline against the same
/// clock the guest read its deadline from.
const HOST_MONOTONIC: i32 = sys::CLOCK_MONOTONIC;
const HOST_REALTIME: i32 = sys::CLOCK_REALTIME;

/// Linux's `clockid` numbers are not Darwin's, and the two disagree for every
/// clock a guest actually asks for: `CLOCK_MONOTONIC` is 1 on Linux and 6 here,
/// `CLOCK_PROCESS_CPUTIME_ID` 2 and 12. Passing the guest's number straight
/// through is not a small error — it turns a monotonic deadline into a realtime
/// one, which is decades away, so a timed wait never expires.
///
/// The index is the guest's id, in `asm-generic`'s order, so the table is the
/// whole mapping. Three of the entries are approximations:
///
/// - Darwin has no coarse clock, so `CLOCK_REALTIME_COARSE` and
///   `CLOCK_MONOTONIC_COARSE` get the precise clock of the same name: the right
///   clock, only more precise than asked for.
/// - Reading an alarm clock is reading the clock it alarms on.
/// - `CLOCK_BOOTTIME` is the one that can be observed as a different answer.
///   Linux's `CLOCK_BOOTTIME` counts time spent asleep and its `CLOCK_MONOTONIC`
///   does not; Darwin's `CLOCK_MONOTONIC` counts it and `CLOCK_UPTIME_RAW` does
///   not. So the two Linux clocks collapse onto Darwin's `CLOCK_MONOTONIC`,
///   which keeps `BOOTTIME >= MONOTONIC` true — the invariant a guest uses to
///   measure how long the machine slept — and makes them differ only across a
///   host sleep, which cold can neither cause nor prevent.
///
/// `None` is a clock cold has no host equivalent for. Linux's `CLOCK_TAI` and
/// `CLOCK_SGI_CYCLE` are past the end of the table, and a guest asking for one
/// gets `EINVAL` rather than a realtime value that is 37 seconds off.
const CLOCK_MAP: [Option<i32>; 10] = [
    Some(HOST_REALTIME),                    // CLOCK_REALTIME
    Some(HOST_MONOTONIC),                   // CLOCK_MONOTONIC
    Some(DARWIN_CLOCK_PROCESS_CPUTIME_ID),  // CLOCK_PROCESS_CPUTIME_ID
    Some(DARWIN_CLOCK_THREAD_CPUTIME_ID),   // CLOCK_THREAD_CPUTIME_ID
    Some(DARWIN_CLOCK_MONOTONIC_RAW),       // CLOCK_MONOTONIC_RAW
    Some(HOST_REALTIME),                    // CLOCK_REALTIME_COARSE
    Some(HOST_MONOTONIC),                   // CLOCK_MONOTONIC_COARSE
    Some(HOST_MONOTONIC),                   // CLOCK_BOOTTIME
    Some(HOST_REALTIME),                    // CLOCK_REALTIME_ALARM
    Some(HOST_MONOTONIC),                   // CLOCK_BOOTTIME_ALARM
];

/// The host clock for a guest `clockid`, or `None` for one cold cannot answer.
pub(crate) fn darwin_clock(linux: u64) -> Option<i32> {
    CLOCK_MAP.get(usize::try_from(linux).ok()?).copied().flatten()
}

/// Read a host clock.
///
/// Raw `clock_gettime`, not `SystemTime`: this runs inside the SIGTRAP handler,
/// where `SystemTime::now` is not async-signal-safe.
fn host_clock(clock: i32) -> Result<sys::Timespec, u64> {
    let mut ts = sys::Timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: `ts` is a live local of the layout `clock_gettime` writes.
    if unsafe { sys::clock_gettime(clock, &mut ts) } != 0 {
        return Err(errno(sys::last_errno() as u64));
    }
    Ok(ts)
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
pub(crate) fn refuse_exec(what: &str) -> u64 {
    sys::write_str(2, "warning: guest ");
    sys::write_str(2, what);
    sys::write_str(
        2,
        " asked for PROT_EXEC; cold refuses to make guest memory executable\n",
    );
    errno(LINUX_EPERM)
}

/// `--verbose 2`: one line per syscall, naming it and saying it was trapped.
///
/// Called from the trampoline, which is ordinary context, so this may allocate.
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

/// Darwin's `errno` numbers are not Linux's. Only the ones a file or memory
/// syscall can return are translated; the rest are the same number on both, and
/// the default arm says so.
pub(crate) fn guest_errno(host: i32) -> u64 {
    errno(linux_errno(host))
}

/// The same mapping, as the positive Linux number rather than the value a0
/// takes. Callers that build their own `SysResult` want this one.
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
        other => other as u64,
    }
}

/// Copy a NUL-terminated guest path into `buf`, terminator included, and return
/// the bytes `openat` wants.
///
/// The syscall path must not allocate, so the buffer is the caller's. A path
/// longer than `GUEST_PATH_MAX` is `ENAMETOOLONG` — Darwin's own limit, so a
/// longer one could not be opened anyway.
pub(crate) fn guest_path_raw<'b>(
    mem: &dyn Mem,
    addr: u64,
    buf: &'b mut [u8],
) -> Result<&'b [u8], u64> {
    for i in 0..buf.len() {
        // Checked: `addr` is the guest's, and a path that starts near the top of
        // the address space would otherwise wrap into a low page — or panic the
        // add in a debug build.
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

/// A NUL-terminated guest string as a `String`.
///
/// Non-UTF-8 is `ENOEXEC`: cold's own command line is UTF-8, so it cannot carry
/// arbitrary bytes through an `execv`.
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
        // Checked: `addr` is the guest's, and an array that starts near the top
        // of the address space would otherwise wrap.
        let at = addr.checked_add(8 * i).ok_or(LINUX_EFAULT)?;
        let p = mem.read_u64(at).map_err(|_| LINUX_EFAULT)?;
        if p == 0 {
            return Ok(out);
        }
        out.push(guest_string(mem, p)?);
    }
    Err(LINUX_E2BIG)
}

/// The same, then rewritten into the host path the guest's filesystem view
/// calls for. `buf` has to hold the guest path plus the `--fs-root` prefix.
///
/// `follow_last` is whether the syscall follows a symlink in the final
/// component. It only matters when the guest is isolated; passthrough hands the
/// path to the host, which applies the syscall's own rule.
pub(crate) fn guest_path<'b>(
    fs: &FsRoot,
    mem: &dyn Mem,
    addr: u64,
    follow_last: bool,
    buf: &'b mut [u8],
) -> Result<&'b [u8], u64> {
    let mut raw = [0u8; GUEST_PATH_MAX];
    let raw = guest_path_raw(mem, addr, &mut raw)?;
    let n = fs.resolve(raw, follow_last, buf)?;
    Ok(&buf[..=n])
}

/// Linux `O_*` bits to Darwin's. The two agree on nothing but `O_RDONLY`, so
/// every bit that matters is translated by name.
/// Linux's `wait4` option bits as Darwin's, or `None` for a bit neither system
/// defines.
///
/// `WNOHANG` and `WUNTRACED` agree; `WCONTINUED` is 8 on Linux and 0x10 on
/// Darwin, which is the one that would silently mean something else.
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

/// Darwin `O_*` bits back to Linux's, which is what `F_GETFL` has to answer
/// with. The access mode is the same three values on both, so only the flags
/// above it need translating.
pub(crate) fn linux_open_flags(flags: i32) -> u64 {
    let mut out = match flags & 0o3 {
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

/// Linux `RLIMIT_*` to Darwin's. The two agree up to `RLIMIT_CORE` and then
/// reorder: Linux puts `NPROC` at 6 and `NOFILE` at 7, Darwin the other way
/// round, and Linux's `AS` is Darwin's `RSS`.
fn darwin_rlimit(resource: u64) -> Option<i32> {
    Some(match resource {
        0 => 0,  // CPU
        1 => 1,  // FSIZE
        2 => 2,  // DATA
        3 => 3,  // STACK
        4 => 4,  // CORE
        5 => 5,  // RSS
        6 => 7,  // NPROC
        7 => 8,  // NOFILE
        8 => 6,  // MEMLOCK
        9 => 5,  // AS, which Darwin calls RSS
        _ => return None,
    })
}

/// Translate the one Linux `AT_*` flag a syscall takes into Darwin's.
///
/// One flag, named by the caller, rather than a table keyed on the value:
/// `AT_EACCESS` and `AT_REMOVEDIR` are both `0x200` on Linux, so a table cannot
/// tell `unlinkat`'s flag from `faccessat`'s. Any other bit is `EINVAL`, which
/// is what Linux says.
pub(crate) fn host_at_flag(flags: u64, linux: u64, darwin: i32) -> Result<i32, u64> {
    if flags & !linux != 0 {
        return Err(LINUX_EINVAL);
    }
    Ok(if flags & linux != 0 { darwin } else { 0 })
}

/// Read a guest `struct timespec` as a duration from now.
pub(crate) fn guest_duration(mem: &dyn Mem, addr: u64) -> Result<Duration, u64> {
    let Ok(sec) = mem.read_u64(addr) else {
        return Err(LINUX_EFAULT);
    };
    let Ok(nsec) = mem.read_u64(addr + 8) else {
        return Err(LINUX_EFAULT);
    };
    if nsec >= 1_000_000_000 {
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

/// The Linux syscalls cold does not implement.
///
/// Two kinds are here: the ones Darwin has no equivalent for at all (`epoll`,
/// `eventfd`, sockets, `inotify`, `io_uring`), and the ones it has an equivalent
/// for but with a different enough signature that translating them is real work
/// (the `xattr` family, `readv`/`preadv`).
///
/// They answer `ENOSYS` with a warning rather than aborting: a guest that probes
/// for one is asking a question, and "not supported" is the answer. A number
/// that is neither here nor implemented is a gap in cold, and aborts.
pub(crate) const UNSUPPORTED_SYSCALLS: &[(u64, &str)] = &[
    (0, "io_setup"),
    (1, "io_destroy"),
    (2, "io_submit"),
    (3, "io_cancel"),
    (4, "io_getevents"),
    (5, "setxattr"),
    (6, "lsetxattr"),
    (7, "fsetxattr"),
    (8, "getxattr"),
    (9, "lgetxattr"),
    (10, "fgetxattr"),
    (11, "listxattr"),
    (12, "llistxattr"),
    (13, "flistxattr"),
    (14, "removexattr"),
    (15, "lremovexattr"),
    (16, "fremovexattr"),
    (18, "lookup_dcookie"),
    (LINUX_SYS_EVENTFD2, "eventfd2"),
    (LINUX_SYS_EPOLL_CREATE1, "epoll_create1"),
    (LINUX_SYS_EPOLL_CTL, "epoll_ctl"),
    (LINUX_SYS_EPOLL_PWAIT, "epoll_pwait"),
    (26, "inotify_init1"),
    (27, "inotify_add_watch"),
    (28, "inotify_rm_watch"),
    (30, "ioprio_set"),
    (31, "ioprio_get"),
    (32, "flock"),
    (LINUX_SYS_MKNODAT, "mknodat"),
    (39, "umount2"),
    (40, "mount"),
    (41, "pivot_root"),
    (42, "nfsservctl"),
    (45, "truncate"),
    (47, "fallocate"),
    (51, "chroot"),
    (58, "vhangup"),
    (60, "quotactl"),
    (65, "readv"),
    (69, "preadv"),
    (70, "pwritev"),
    (71, "sendfile"),
    (72, "pselect6"),
    (74, "signalfd4"),
    (75, "vmsplice"),
    (76, "splice"),
    (77, "tee"),
    (81, "sync"),
    (84, "sync_file_range"),
    (85, "timerfd_create"),
    (86, "timerfd_settime"),
    (87, "timerfd_gettime"),
    (89, "acct"),
    (90, "capget"),
    (91, "capset"),
    (92, "personality"),
    (95, "waitid"),
    (97, "unshare"),
    (100, "get_robust_list"),
    (102, "getitimer"),
    (103, "setitimer"),
    (104, "kexec_load"),
    (105, "init_module"),
    (106, "delete_module"),
    (107, "timer_create"),
    (108, "timer_gettime"),
    (109, "timer_getoverrun"),
    (110, "timer_settime"),
    (111, "timer_delete"),
    (112, "clock_settime"),
    (116, "syslog"),
    (117, "ptrace"),
    (118, "sched_setparam"),
    (119, "sched_setscheduler"),
    (120, "sched_getscheduler"),
    (121, "sched_getparam"),
    (122, "sched_setaffinity"),
    (125, "sched_get_priority_max"),
    (126, "sched_get_priority_min"),
    (127, "sched_rr_get_interval"),
    (128, "restart_syscall"),
    (130, "tkill"),
    (133, "rt_sigsuspend"),
    (136, "rt_sigpending"),
    (137, "rt_sigtimedwait"),
    (138, "rt_sigqueueinfo"),
    (140, "setpriority"),
    (141, "getpriority"),
    (142, "reboot"),
    (143, "setregid"),
    (144, "setgid"),
    (145, "setreuid"),
    (146, "setuid"),
    (147, "setresuid"),
    (148, "getresuid"),
    (149, "setresgid"),
    (150, "getresgid"),
    (151, "setfsuid"),
    (152, "setfsgid"),
    (158, "getgroups"),
    (159, "setgroups"),
    (161, "sethostname"),
    (162, "setdomainname"),
    (163, "getrlimit"),
    (164, "setrlimit"),
    (168, "getcpu"),
    (170, "settimeofday"),
    (171, "adjtimex"),
    (180, "mq_open"),
    (181, "mq_unlink"),
    (182, "mq_timedsend"),
    (183, "mq_timedreceive"),
    (184, "mq_notify"),
    (185, "mq_getsetattr"),
    (186, "msgget"),
    (187, "msgctl"),
    (188, "msgrcv"),
    (189, "msgsnd"),
    (190, "semget"),
    (191, "semctl"),
    (192, "semtimedop"),
    (193, "semop"),
    (194, "shmget"),
    (195, "shmctl"),
    (196, "shmat"),
    (197, "shmdt"),
    (198, "socket"),
    (199, "socketpair"),
    (200, "bind"),
    (201, "listen"),
    (202, "accept"),
    (203, "connect"),
    (204, "getsockname"),
    (205, "getpeername"),
    (206, "sendto"),
    (207, "recvfrom"),
    (208, "setsockopt"),
    (209, "getsockopt"),
    (210, "shutdown"),
    (211, "sendmsg"),
    (212, "recvmsg"),
    (216, "mremap"),
    (217, "add_key"),
    (218, "request_key"),
    (219, "keyctl"),
    (221, "execve"),
    (223, "fadvise64"),
    (224, "swapon"),
    (225, "swapoff"),
    (227, "msync"),
    (228, "mlock"),
    (229, "munlock"),
    (230, "mlockall"),
    (231, "munlockall"),
    (232, "mincore"),
    (234, "remap_file_pages"),
    (235, "mbind"),
    (236, "get_mempolicy"),
    (237, "set_mempolicy"),
    (238, "migrate_pages"),
    (239, "move_pages"),
    (240, "rt_tgsigqueueinfo"),
    (241, "perf_event_open"),
    (242, "accept4"),
    (243, "recvmmsg"),
    (260, "wait4"),
    (262, "fanotify_init"),
    (263, "fanotify_mark"),
    (264, "name_to_handle_at"),
    (265, "open_by_handle_at"),
    (266, "clock_adjtime"),
    (267, "syncfs"),
    (268, "setns"),
    (269, "sendmmsg"),
    (270, "process_vm_readv"),
    (271, "process_vm_writev"),
    (272, "kcmp"),
    (273, "finit_module"),
    (274, "sched_setattr"),
    (275, "sched_getattr"),
    (277, "seccomp"),
    (279, "memfd_create"),
    (280, "bpf"),
    (281, "execveat"),
    (282, "userfaultfd"),
    (284, "mlock2"),
    (285, "copy_file_range"),
    (286, "preadv2"),
    (287, "pwritev2"),
    (288, "pkey_mprotect"),
    (289, "pkey_alloc"),
    (290, "pkey_free"),
    (291, "statx"),
    (292, "io_pgetevents"),
    (294, "kexec_file_load"),
    (424, "pidfd_send_signal"),
    (425, "io_uring_setup"),
    (426, "io_uring_enter"),
    (427, "io_uring_register"),
    (428, "open_tree"),
    (429, "move_mount"),
    (430, "fsopen"),
    (431, "fsconfig"),
    (432, "fsmount"),
    (433, "fspick"),
    (434, "pidfd_open"),
    (436, "close_range"),
    (437, "openat2"),
    (438, "pidfd_getfd"),
    (439, "faccessat2"),
    (440, "process_madvise"),
    (441, "epoll_pwait2"),
    (442, "mount_setattr"),
    (443, "quotactl_fd"),
    (444, "landlock_create_ruleset"),
    (445, "landlock_add_rule"),
    (446, "landlock_restrict_self"),
    (447, "memfd_secret"),
    (448, "process_mrelease"),
    (449, "futex_waitv"),
    (450, "set_mempolicy_home_node"),
];

/// Rebuild the guest's `struct statfs` from Darwin's. Linux's is 120 bytes with
/// `f_type` first; Darwin's is 2168 with the block counts in a different order.
///
/// `f_type` is zero, which is what Linux reports for a filesystem it has no
/// magic number for. `df` prints "UNKNOWN" for the type and the sizes are right.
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

/// `struct timespec`: two 64-bit fields on both systems, so only the values
/// need translating, never the layout.
pub(crate) const TIMESPEC_SIZE: usize = 16;

/// The first signal number `sig_pending` has no bit for: the mask is one bit per
/// number, so it holds 1..=63 and Linux's last signal (64) does not fit.
pub(crate) const PENDING_SIG_MAX: u64 = 64;

/// Rebuild the guest's `struct stat` from Darwin's. The two disagree on the
/// order of every field and on the width of half of them, so this is a
/// field-by-field copy rather than a `memcpy`.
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

impl Process {
    /// `execve`: re-exec cold with the guest's new image.
    ///
    /// Everything the host call needs is copied out here, under the lock, so the
    /// trampoline can run `execv` with nothing held.
    pub(crate) fn exec_op(&mut self, mem: &mut dyn Mem, path: u64, argv: u64, envp: u64) -> SysResult {
        let Some(spec) = self.exec.clone() else {
            self.warn_once(
                LINUX_SYS_EXECVE,
                "execve: cold cannot name its own binary, returning ENOSYS",
            );
            return SysResult::Value(errno(LINUX_ENOSYS));
        };
        // A real `execve` reports a missing or unexecutable image to the guest,
        // which then carries on — `sh` prints "not found" and keeps going. Cold
        // re-execs itself instead, so without this check the whole process would
        // end with a loader error.
        //
        // The new cold is given the *host* path, because that is what `load`
        // reads: it does not resolve its argument through the guest's view, and
        // a guest path like `/bin/ls` would otherwise open the host's own.
        let image = match self.resolve_executable(mem, path) {
            Ok(p) => String::from_utf8_lossy(&p).into_owned(),
            Err(e) => return SysResult::Value(errno(e)),
        };
        let guest_argv = match guest_string_array(mem, argv) {
            Ok(v) => v,
            Err(e) => return SysResult::Value(errno(e)),
        };
        let envp = match guest_string_array(mem, envp) {
            Ok(v) => v,
            Err(e) => return SysResult::Value(errno(e)),
        };
        // The guest's argv[0] is its own; the image path is only the fallback
        // for a guest that passed an empty vector.
        let argv0 = guest_argv.first().cloned().unwrap_or_else(|| image.clone());
        let mut cold_argv = vec![spec.exe.display().to_string(), "load".to_string()];
        cold_argv.extend(spec.flags.iter().cloned());
        cold_argv.push("--run".to_string());
        cold_argv.push("--argv0".to_string());
        cold_argv.push(argv0);
        // The descriptor table travels as guest=host pairs. `O_CLOEXEC` needs no
        // bookkeeping: cold already set `FD_CLOEXEC` on the host descriptor, so
        // the kernel closes it during `execv` and the new cold skips it.
        for (guest, host) in self.exec_fds() {
            cold_argv.push("--inherit-fd".to_string());
            cold_argv.push(format!("{guest}={host}"));
        }
        // Only chroot mode tracks the cwd; the other two follow the host's,
        // which `execv` preserves.
        if self.fs().mode() == FsMode::Chroot {
            cold_argv.push("--guest-cwd".to_string());
            cold_argv.push(String::from_utf8_lossy(self.fs().cwd()).into_owned());
        }
        cold_argv.push(image);
        cold_argv.extend(guest_argv.into_iter().skip(1));
        SysResult::Exec(ExecOp { exe: spec.exe, argv: cold_argv, envp })
    }

    /// The host path `path` names, if `execve` could run it, or the errno Linux
    /// would answer with.
    fn resolve_executable(&self, mem: &dyn Mem, path: u64) -> Result<Vec<u8>, u64> {
        let mut buf = [0u8; PATH_BUF];
        let host = guest_path(self.fs(), mem, path, true, &mut buf)?;
        let st = sys::fstatat_path(sys::AT_FDCWD, host).map_err(linux_errno)?;
        if st.st_mode & sys::S_IFMT != sys::S_IFREG {
            return Err(LINUX_EACCES);
        }
        if st.st_mode & 0o111 == 0 {
            return Err(LINUX_EACCES);
        }
        // The new cold would refuse a non-ELF with a loader error, which is not
        // something the guest can recover from.
        let mut magic = [0u8; 4];
        if sys::read_at_path(host, &mut magic).is_err() || magic != *b"\x7fELF" {
            return Err(LINUX_ENOEXEC);
        }
        // Drop the terminator: the new cold takes a path, not a C string.
        Ok(host[..host.len() - 1].to_vec())
    }

    /// The guest's descriptor table as guest=host pairs, for an exec'd image.
    fn exec_fds(&self) -> Vec<(u64, i32)> {
        self.fds
            .iter()
            .enumerate()
            .filter_map(|(i, e)| e.as_ref().map(|e| (i as u64, e.fd)))
            .collect()
    }

    /// The host descriptor behind a guest one, or `None` if the guest never
    /// opened it.
    pub(crate) fn host_fd(&mut self, guest: u64) -> Option<i32> {
        let idx = usize::try_from(guest).ok()?;
        self.fds.get(idx)?.as_ref().map(|e| e.fd)
    }

    /// The host directory descriptor behind a guest one. `AT_FDCWD` is -100 on
    /// Linux and -2 on Darwin, so it is the one value that is not a table
    /// lookup.
    pub(crate) fn host_dirfd(&mut self, guest: u64) -> Option<i32> {
        if guest as i64 == AT_FDCWD {
            Some(sys::AT_FDCWD)
        } else {
            self.host_fd(guest)
        }
    }

    /// Put `host` at the lowest free guest number, which is what `dup` does.
    /// `None` when the table is full, which the caller reports as `EMFILE`.
    pub(crate) fn insert_fd(&mut self, host: i32, owned: bool) -> Option<u64> {
        let entry = Some(HostFd::new(host, owned));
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

    /// Put `host` at the lowest free guest number at or above `min`, which is
    /// what `F_DUPFD` does. `None` when the table is full.
    pub(crate) fn insert_fd_at_least(&mut self, min: u64, host: i32, owned: bool) -> Option<u64> {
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
        self.fds[idx] = Some(HostFd::new(host, owned));
        Some(idx as u64)
    }

    /// Put `host` at exactly `guest`, closing whatever was there. False when the
    /// number is out of range, which `dup3` reports as `EBADF`.
    pub(crate) fn insert_fd_at(&mut self, guest: u64, host: i32, owned: bool) -> bool {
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
        self.fds[idx] = Some(HostFd::new(host, owned));
        true
    }

    /// Print `msg` to stderr once per `key`, and never again.
    ///
    /// A syscall cold only partly implements has to say so, but a guest can call
    /// one in a loop, so the warning is keyed and deduplicated.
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
        self.fds.get_mut(idx)?.as_mut()?.dir.as_mut()
    }

    /// Cache `stream` as `guest`'s directory listing, rewound to the start.
    pub(crate) fn set_dir_cache(&mut self, guest: u64, stream: Vec<u8>) {
        let Ok(idx) = usize::try_from(guest) else {
            return;
        };
        if let Some(entry) = self.fds.get_mut(idx).and_then(|e| e.as_mut()) {
            entry.dir = Some(DirCache { stream, pos: 0 });
        }
    }

    pub(crate) fn remove_fd(&mut self, guest: u64) -> Option<HostFd> {
        let idx = usize::try_from(guest).ok()?;
        self.fds.get_mut(idx)?.take()
    }

    /// Read `len` bytes of `fd` at `off` into `base..base+len`, which is how a
    /// file-backed `mmap` is emulated.
    ///
    /// The file offset is saved and restored: a real `mmap` does not move it,
    /// and a guest that `mmap`s a file between two `read`s must not see its
    /// position jump.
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
    pub(crate) fn ioctl(&mut self, fd: u64, request: u64, arg: u64, mem: &mut dyn Mem) -> SysResult {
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
    pub(crate) fn futex(&mut self, a: [u64; 6], mem: &mut dyn Mem) -> SysResult {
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
                // comparison, the op's argument and the comparison's argument;
                // `a[3]` — the timeout slot — is how many waiters to wake on
                // `uaddr2`.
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
                // The store is unconditional and the second wake is not: the
                // comparison decides whether to wake `uaddr2`'s waiters, never
                // whether to store. Gating the store instead leaves the word
                // stale, which is the state the woken waiter then reads.
                let updated = match futex_op_apply(current, op & 7, op_arg) {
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
            _ => SysResult::Value(errno(LINUX_ENOSYS)),
        }
    }

    /// Turn the guest's `timespec` into a duration from now.
    ///
    /// `FUTEX_WAIT` takes a *relative* timeout; `FUTEX_WAIT_BITSET` takes an
    /// absolute one, measured against `CLOCK_REALTIME` or `CLOCK_MONOTONIC`
    /// depending on `FUTEX_CLOCK_REALTIME`. Getting that backwards turns a
    /// one-second wait into a wait until 1970, which returns immediately.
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
        if nsec >= 1_000_000_000 {
            return Err(errno(LINUX_EINVAL));
        }
        let rel = Duration::new(sec, nsec as u32);
        if cmd == FUTEX_WAIT {
            return Ok(Some(rel));
        }
        // Absolute. The monotonic case goes through `HOST_MONOTONIC`, the same
        // host clock `darwin_clock` answers for the guest's `CLOCK_MONOTONIC`:
        // the deadline the guest computed and the reading it is compared against
        // have to come from one clock, or a timed wait expires early or never.
        // `SystemTime` is `CLOCK_REALTIME`, so the realtime case needs no
        // mapping — and it is not async-signal-safe, which is why the monotonic
        // case cannot use it.
        let now = if realtime {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
        } else {
            let ts = host_clock(HOST_MONOTONIC)?;
            Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
        };
        Ok(Some(rel.saturating_sub(now)))
    }

    /// Linux -> Darwin syscall translation, shared by both execution engines:
    /// the SIGTRAP handler calls it for a native guest, the interpreter's
    /// `SyscallHandler` calls it for an interpreted one.
    ///
    /// The native path runs inside a signal handler, so this must stay
    /// async-signal-safe: raw writes and `_exit`, no allocation. `mem` is what
    /// makes that possible — it is the guest's address space, not the host's.
    /// What still allocates is what a [`BlockingOp`] has to own (the bytes of a
    /// `write`, a path), the descriptor table's first use (three `dup`s) and the
    /// mapping registry's `Vec`; all are safe for the same reason the `dlfcn`
    /// path is, which `trap_handler` explains.
    pub(crate) fn translate(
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
                    // Checked: `iov` is the guest's, and a vector that starts
                    // near the top of the address space would otherwise wrap.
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
                let mut buf = [0u8; PATH_BUF];
                let path = match guest_path(self.fs(), mem, path, flags & LINUX_O_NOFOLLOW == 0, &mut buf) {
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
                // `rewinddir` is `lseek(fd, 0, SEEK_SET)`, and a cached listing
                // is rewound by moving its cursor rather than the host's.
                if a[2] as i32 == sys::SEEK_SET && a[1] == 0 {
                    if let Some(d) = self.dir_cache(a[0]) {
                        d.pos = 0;
                        return SysResult::Value(0);
                    }
                }
                match sys::lseek_fd(host, a[1] as i64, a[2] as i32) {
                    Ok(off) => SysResult::Value(off as u64),
                    Err(e) => SysResult::Value(guest_errno(e)),
                }
            }
            LINUX_SYS_GETDENTS64 => {
                let (guest, buf, count) = (a[0], a[1], a[2]);
                let Some(host) = self.host_fd(guest) else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                // The listing is read once, on the first call.
                if self.dir_cache(guest).is_none() {
                    match sys::read_dir(host) {
                        Ok(stream) => self.set_dir_cache(guest, stream),
                        Err(e) => return SysResult::Value(guest_errno(e)),
                    }
                }
                let Some(dir) = self.dir_cache(guest) else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                // Whole records only: a `d_reclen` that straddles the end of the
                // buffer would be a record the guest cannot parse.
                let mut n = 0usize;
                while dir.pos + n < dir.stream.len() {
                    let at = dir.pos + n;
                    let reclen =
                        u16::from_le_bytes([dir.stream[at + 16], dir.stream[at + 17]]) as usize;
                    if n + reclen > count as usize {
                        break;
                    }
                    n += reclen;
                }
                if n == 0 {
                    // Nothing fits, and the listing is not empty: Linux says the
                    // buffer is too small rather than returning 0, which would
                    // read as end-of-directory.
                    return SysResult::Value(if dir.pos < dir.stream.len() {
                        errno(LINUX_EINVAL)
                    } else {
                        0
                    });
                }
                let chunk = dir.stream[dir.pos..dir.pos + n].to_vec();
                dir.pos += n;
                if mem.copy_to(buf, &chunk).is_err() {
                    return SysResult::Value(errno(LINUX_EFAULT));
                }
                SysResult::Value(n as u64)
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
            LINUX_SYS_FCNTL => {
                let (guest, cmd, arg) = (a[0], a[1], a[2]);
                let Some(host) = self.host_fd(guest) else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                // Every command is translated by name: Darwin's numbering agrees
                // up to `F_SETFL` and diverges from `F_GETOWN` on.
                let call = |cmd: i32, arg: i32| sys::fcntl_fd(host, cmd, arg);
                match cmd {
                    LINUX_F_DUPFD | LINUX_F_DUPFD_CLOEXEC => {
                        let copy = match call(sys::F_DUPFD, arg as i32) {
                            Ok(c) => c,
                            Err(e) => return SysResult::Value(guest_errno(e)),
                        };
                        if cmd == LINUX_F_DUPFD_CLOEXEC {
                            // On the copy, not on `host`: `call` closes over the
                            // original descriptor.
                            let _ = sys::fcntl_fd(copy, sys::F_SETFD, sys::FD_CLOEXEC);
                        }
                        match self.insert_fd_at_least(arg, copy, true) {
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
                let mut pbuf = [0u8; PATH_BUF];
                let path = match guest_path(self.fs(), mem, path, flags & LINUX_AT_SYMLINK_NOFOLLOW == 0, &mut pbuf) {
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
                // `lstat` is `fstatat` with `AT_SYMLINK_NOFOLLOW`, and it is
                // the only flag this call takes.
                let host_flags =
                    match host_at_flag(flags, LINUX_AT_SYMLINK_NOFOLLOW, sys::AT_SYMLINK_NOFOLLOW) {
                        Ok(f) => f,
                        Err(e) => return SysResult::Value(errno(e)),
                    };
                match sys::fstatat_path_flags(host_dir, path, host_flags) {
                    Ok(st) => write_stat(mem, buf, &st),
                    Err(e) => SysResult::Value(guest_errno(e)),
                }
            }
            // `exit` ends one thread; `exit_group` ends the process. Only the
            // main thread has a frame that leads back to the report, so
            // `exit_group` from a worker has to end the process outright.
            // ---- file metadata and mutation ----
            LINUX_SYS_MKDIRAT => {
                let (dirfd, path, mode) = (a[0], a[1], a[2]);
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
            LINUX_SYS_UNLINKAT => {
                let (dirfd, path, flags) = (a[0], a[1], a[2]);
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
                let Some(dir) = self.host_dirfd(dirfd) else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                // The target is stored verbatim: it is a guest path, and it is
                // resolved when something follows it.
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
                let (olddirfd, oldpath, newdirfd, newpath, flags) =
                    (a[0], a[1], a[2], a[3], a[4]);
                let (Some(olddir), Some(newdir)) =
                    (self.host_dirfd(olddirfd), self.host_dirfd(newdirfd))
                else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                let mut obuf = [0u8; PATH_BUF];
                let oldpath = match guest_path(self.fs(), mem, oldpath, flags & LINUX_AT_SYMLINK_FOLLOW != 0, &mut obuf) {
                    Ok(p) => p,
                    Err(e) => return SysResult::Value(errno(e)),
                };
                let mut nbuf = [0u8; PATH_BUF];
                let newpath = match guest_path(self.fs(), mem, newpath, false, &mut nbuf) {
                    Ok(p) => p,
                    Err(e) => return SysResult::Value(errno(e)),
                };
                let flags = match host_at_flag(flags, LINUX_AT_SYMLINK_FOLLOW, sys::AT_SYMLINK_FOLLOW) {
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
                // `RENAME_NOREPLACE` is a check followed by a plain rename: the
                // window between them is not atomic, but nothing else in cold is
                // either, and the alternative is no support at all.
                if flags & LINUX_RENAME_NOREPLACE != 0
                    && sys::fstatat_path(newdir, newpath).is_ok()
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
                let Some(dir) = self.host_dirfd(dirfd) else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                if mode & !(LINUX_R_OK | LINUX_W_OK | LINUX_X_OK) != 0 {
                    return SysResult::Value(errno(LINUX_EINVAL));
                }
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
                let Some(host) = self.host_fd(a[0]) else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                // An isolated guest's cwd is cold's to track, and a descriptor
                // does not say where it points: refuse rather than let the two
                // views drift apart.
                if self.fs().mode() != FsMode::Passthrough {
                    return SysResult::Value(errno(LINUX_ENOSYS));
                }
                match sys::fchdir_fd(host) {
                    Ok(()) => SysResult::Value(0),
                    Err(e) => SysResult::Value(guest_errno(e)),
                }
            }
            LINUX_SYS_FCHMOD => {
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
                let Some(dir) = self.host_dirfd(dirfd) else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                let mut buf = [0u8; PATH_BUF];
                let path = match guest_path(self.fs(), mem, path, flags & LINUX_AT_SYMLINK_NOFOLLOW == 0, &mut buf) {
                    Ok(p) => p,
                    Err(e) => return SysResult::Value(errno(e)),
                };
                let flags = match host_at_flag(flags, LINUX_AT_SYMLINK_NOFOLLOW, sys::AT_SYMLINK_NOFOLLOW) {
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
                let Some(dir) = self.host_dirfd(dirfd) else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                let mut buf = [0u8; PATH_BUF];
                let path = match guest_path(self.fs(), mem, path, flags & LINUX_AT_SYMLINK_NOFOLLOW == 0, &mut buf) {
                    Ok(p) => p,
                    Err(e) => return SysResult::Value(errno(e)),
                };
                // A null `times` means "both to now", which Darwin spells the
                // same way. The two sentinels do not agree: Linux uses
                // 0x3fff_ffff/0x3fff_fffe, Darwin -1/-2.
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
                        let at = times + (i as u64) * TIMESPEC_SIZE as u64;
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
                let flags = match host_at_flag(flags, LINUX_AT_SYMLINK_NOFOLLOW, sys::AT_SYMLINK_NOFOLLOW) {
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
                let Some(host) = self.host_fd(fd) else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                if (len as i64) < 0 {
                    return SysResult::Value(errno(LINUX_EINVAL));
                }
                SysResult::Blocking(BlockingOp::Ftruncate {
                    host,
                    len: len as i64,
                })
            }
            LINUX_SYS_FSYNC | LINUX_SYS_FDATASYNC => {
                let Some(host) = self.host_fd(a[0]) else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                SysResult::Blocking(BlockingOp::Fsync { host })
            }
            LINUX_SYS_PREAD64 => {
                let (fd, buf, count, off) = (a[0], a[1], a[2], a[3]);
                let Some(host) = self.host_fd(fd) else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                if (off as i64) < 0 {
                    return SysResult::Value(errno(LINUX_EINVAL));
                }
                if mem.bytes(buf, count as usize).is_err() {
                    return SysResult::Value(errno(LINUX_EFAULT));
                }
                SysResult::Blocking(BlockingOp::Pread {
                    host,
                    buf,
                    len: count as usize,
                    off: off as i64,
                })
            }
            LINUX_SYS_PWRITE64 => {
                let (fd, buf, count, off) = (a[0], a[1], a[2], a[3]);
                let Some(host) = self.host_fd(fd) else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                if (off as i64) < 0 {
                    return SysResult::Value(errno(LINUX_EINVAL));
                }
                let data = match mem.bytes(buf, count as usize) {
                    Ok(src) => src.to_vec(),
                    Err(_) => return SysResult::Value(errno(LINUX_EFAULT)),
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
                if mem.bytes(fds, 8).is_err() {
                    return SysResult::Value(errno(LINUX_EFAULT));
                }
                SysResult::Blocking(BlockingOp::Pipe2 {
                    buf: fds,
                    flags: host_open_flags(flags),
                })
            }
            LINUX_SYS_PPOLL => {
                let (fds, nfds, timeout, sigmask) = (a[0], a[1], a[2], a[3]);
                if nfds > MAX_IOV_COUNT {
                    return SysResult::Value(errno(LINUX_EINVAL));
                }
                if sigmask != 0 {
                    // Setting the mask atomically with the wait needs a host
                    // primitive Darwin does not have; the wait itself is right.
                    self.warn_once(nr, "ppoll: the signal mask argument is ignored");
                }
                let mut guest_fds = Vec::with_capacity(nfds as usize);
                let mut host_fds = Vec::with_capacity(nfds as usize);
                for i in 0..nfds {
                    let at = fds + i * POLLFD_SIZE as u64;
                    let Ok(raw) = mem.bytes(at, POLLFD_SIZE) else {
                        return SysResult::Value(errno(LINUX_EFAULT));
                    };
                    let guest = i32::from_ne_bytes([raw[0], raw[1], raw[2], raw[3]]);
                    guest_fds.push(guest);
                    host_fds.push(sys::DarwinPollFd {
                        // A guest number with no host descriptor behind it stays
                        // `-1`, which `poll` skips; `perform` turns it into
                        // `POLLNVAL`.
                        fd: self.host_fd(guest as u64).unwrap_or(-1),
                        events: i16::from_ne_bytes([raw[4], raw[5]]),
                        revents: 0,
                    });
                }
                let timeout_ms = if timeout == 0 {
                    -1
                } else {
                    let Ok(d) = guest_duration(mem, timeout) else {
                        return SysResult::Value(errno(LINUX_EINVAL));
                    };
                    // Rounded up: a sub-millisecond timeout must not become a
                    // poll that returns immediately.
                    let ms = d.as_millis().max(1);
                    ms.min(i32::MAX as u128) as i32
                };
                SysResult::Blocking(BlockingOp::Ppoll {
                    buf: fds,
                    guest_fds,
                    host_fds,
                    timeout_ms,
                })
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
                let Ok(dur) = guest_duration(mem, req) else {
                    return SysResult::Value(errno(LINUX_EINVAL));
                };
                SysResult::Blocking(BlockingOp::Sleep { dur, rem })
            }
            LINUX_SYS_CLOCK_NANOSLEEP => {
                let (clockid, flags, req) = (a[0], a[1], a[2]);
                let Some(clock) = darwin_clock(clockid) else {
                    // `clock_nanosleep` returns the error number itself rather
                    // than -1 with `errno` set.
                    return SysResult::Value(LINUX_EINVAL);
                };
                let Ok(dur) = guest_duration(mem, req) else {
                    return SysResult::Value(LINUX_EFAULT);
                };
                let dur = if flags & LINUX_TIMER_ABSTIME != 0 {
                    let Ok(now) = host_clock(clock) else {
                        return SysResult::Value(LINUX_EINVAL);
                    };
                    let now = Duration::new(now.tv_sec as u64, now.tv_nsec as u32);
                    let want = Duration::new(
                        mem.read_u64(req).unwrap_or(0),
                        mem.read_u64(req + 8).unwrap_or(0) as u32,
                    );
                    want.saturating_sub(now)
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
                let mut out = [0u8; TIMESPEC_SIZE];
                out[..8].copy_from_slice(&ts.tv_sec.to_le_bytes());
                out[8..].copy_from_slice(&ts.tv_nsec.to_le_bytes());
                match mem.copy_to(res, &out) {
                    Ok(()) => SysResult::Value(0),
                    Err(_) => SysResult::Value(errno(LINUX_EFAULT)),
                }
            }
            LINUX_SYS_GETTIMEOFDAY => {
                let (tv, tz) = (a[0], a[1]);
                let Ok((sec, usec)) = sys::gettimeofday_host() else {
                    return SysResult::Value(errno(LINUX_EINVAL));
                };
                if tv != 0 {
                    let mut out = [0u8; 16];
                    out[..8].copy_from_slice(&sec.to_le_bytes());
                    out[8..].copy_from_slice(&usec.to_le_bytes());
                    if mem.copy_to(tv, &out).is_err() {
                        return SysResult::Value(errno(LINUX_EFAULT));
                    }
                }
                // The timezone is obsolete on Linux too, and always reported as
                // zero.
                if tz != 0 && mem.copy_to(tz, &[0u8; 16]).is_err() {
                    return SysResult::Value(errno(LINUX_EFAULT));
                }
                SysResult::Value(0)
            }
            LINUX_SYS_TIMES => {
                let Ok((ticks, tms)) = sys::times_host() else {
                    return SysResult::Value(errno(LINUX_EINVAL));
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
                let Ok(mut ru) = sys::getrusage_host(host_who) else {
                    return SysResult::Value(errno(LINUX_EINVAL));
                };
                // `ru_maxrss` is bytes here and KiB on Linux.
                ru[2] /= 1024;
                let mut out = [0u8; RUSAGE_SIZE];
                for (i, v) in ru.iter().enumerate() {
                    out[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
                }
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
                if len < 8 {
                    return SysResult::Value(errno(LINUX_EINVAL));
                }
                let len = len.min(128) as usize;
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
                let Ok(uptime) = sys::uptime_secs() else {
                    return SysResult::Value(errno(LINUX_EINVAL));
                };
                let Ok(total) = sys::total_memory() else {
                    return SysResult::Value(errno(LINUX_EINVAL));
                };
                // Free memory would need the mach host statistics API, which is
                // a second FFI surface for one field.
                self.warn_once(nr, "sysinfo: freeram, sharedram, bufferram and swap are reported as zero");
                let mut out = [0u8; SYSINFO_SIZE];
                out[..8].copy_from_slice(&(uptime as i64).to_le_bytes());
                for (i, load) in sys::load_averages().iter().enumerate() {
                    out[8 + i * 8..16 + i * 8].copy_from_slice(&load.to_le_bytes());
                }
                out[32..40].copy_from_slice(&total.to_le_bytes());
                out[80..82].copy_from_slice(&1u16.to_le_bytes());
                out[104..108].copy_from_slice(&1u32.to_le_bytes());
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
                // The guest shares the host's process group, so moving it would
                // move cold's own.
                self.warn_once(nr, "setpgid: the guest shares the host's process group");
                SysResult::Value(0)
            }
            LINUX_SYS_MEMBARRIER => {
                // Every guest thread is a host thread in one address space, so
                // the host's own memory model already provides the ordering.
                // Answering zero to the query says "no command is supported",
                // which is a valid answer and stops glibc asking for the rest.
                let _ = a[0];
                SysResult::Value(0)
            }
            LINUX_SYS_PRCTL => {
                let (op, a2, a3, a4, a5) = (a[0], a[1], a[2], a[3], a[4]);
                match op {
                    LINUX_PR_SET_NAME => {
                        let Ok(name) = mem.bytes(a2, 16) else {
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
                    // Nothing to set: the guest has no privileges to drop, no
                    // parent to outlive, and no mapping names to record.
                    LINUX_PR_SET_DUMPABLE
                    | LINUX_PR_SET_NO_NEW_PRIVS
                    | LINUX_PR_SET_PDEATHSIG => SysResult::Value(0),
                    LINUX_PR_SET_VMA => {
                        if a2 == LINUX_PR_SET_VMA_ANON_NAME {
                            SysResult::Value(0)
                        } else {
                            SysResult::Value(errno(LINUX_EINVAL))
                        }
                    }
                    _ => {
                        let _ = (a3, a4, a5);
                        self.warn_once(
                            nr | (op << 32),
                            "prctl: this operation is not implemented",
                        );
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
            // The word is cleared when this thread exits, which is what
            // `pthread_join` waits on. `clone`'s `CLONE_CHILD_CLEARTID` is the
            // same mechanism, so both write `clear_tid`.
            LINUX_SYS_SET_TID_ADDRESS => {
                thread.clear_tid = a[0];
                SysResult::Value(thread.tid())
            }
            LINUX_SYS_SET_ROBUST_LIST => {
                self.warn_once(
                    LINUX_SYS_SET_ROBUST_LIST,
                    "set_robust_list: accepted but not honoured; a thread that dies holding a robust mutex will not wake its waiters",
                );
                SysResult::Value(0)
            }
            // Restartable sequences. The kernel's half of this is writing
            // `cpu_id` on every context switch, which cold cannot do, so the
            // area stays as glibc initialised it: `cpu_id` is -1, which is what
            // makes glibc take its non-rseq paths. Accepting the registration is
            // required, not optional — glibc treats a failure here as fatal
            // ("rseq registration failed") rather than falling back.
            //
            // The argument checks are Linux's, because a guest uses them to
            // decide whether the kernel really has rseq: answering 0 to a
            // malformed call would tell it yes.
            LINUX_SYS_RSEQ => {
                let (area, len, flags) = (a[0], a[1], a[2]);
                if flags & !RSEQ_FLAG_UNREGISTER != 0 {
                    return SysResult::Value(errno(LINUX_EINVAL));
                }
                if flags & RSEQ_FLAG_UNREGISTER != 0 {
                    // Linux's unregister names the area it registered and that
                    // area's length, and refuses anything else. cold tracks
                    // neither, so the length is the half of the check it can
                    // make: the struct's own length is the unregister glibc
                    // would make, and anything else is malformed.
                    return SysResult::Value(if len == RSEQ_SIZE {
                        0
                    } else {
                        errno(LINUX_EINVAL)
                    });
                }
                // The size and the alignment are both the struct's own: 32
                // bytes, 32-byte aligned, because `struct rseq` is declared
                // `aligned(32)`. Linux names them separately (`rseq_size`,
                // `rseq_align`) because a later ABI can grow the length without
                // moving the alignment; one constant is enough while they agree.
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
            LINUX_SYS_EXECVE => self.exec_op(mem, a[0], a[1], a[2]),
            // `execveat` names the image relative to a directory descriptor.
            // `AT_FDCWD` is the only case cold can express as a plain path, and
            // it is the one glibc's `fexecve` uses when it has no descriptor.
            LINUX_SYS_EXECVEAT => {
                if a[0] as i64 != AT_FDCWD {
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
                if addr % PAGE_SIZE != 0 {
                    return SysResult::Value(errno(LINUX_EINVAL));
                }
                // Linux's `do_munmap` returns 0 for a zero length rather than
                // refusing it, and so does this.
                if len == 0 {
                    return SysResult::Value(0);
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
                    Err(e) => SysResult::Value(guest_errno(e)),
                }
            }
            LINUX_SYS_MPROTECT => {
                let (addr, len, prot) = (a[0], a[1], a[2]);
                if addr % PAGE_SIZE != 0 {
                    return SysResult::Value(errno(LINUX_EINVAL));
                }
                // Linux's own order, from `do_mprotect_pkey`: a zero length is a
                // no-op, then the length is rounded up to whole guest pages, and
                // a range that wraps the address space is `ENOMEM` — not
                // `EINVAL`, and not a fault.
                //
                // The rounding is not cosmetic. It is what the wrap check has to
                // measure, and it is the range `protect_guest` compares the
                // host's page-rounded range against when it decides whether to
                // warn: a guest that asks for 16383 bytes at a host-page
                // boundary gets exactly the host page, so there is nothing to
                // warn about.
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
                // TODO: `sig_pending` has one bit per signal number, so Linux's
                // last signal (64) has no bit and cannot be delivered. Refuse it
                // rather than shift by 64, which panics in a debug build and
                // aliases onto signal 0's bit in a release one. Giving the mask
                // a bit for it means renumbering it everywhere.
                if sig >= PENDING_SIG_MAX {
                    return SysResult::Value(errno(LINUX_EINVAL));
                }
                // Held rather than delivered here: entering a handler means
                // rewriting the interrupted context, and only the engine has it.
                thread.sig_pending |= 1 << sig;
                SysResult::Value(0)
            }
            LINUX_SYS_CLOCK_GETTIME => {
                // The clock id is the guest's, not the host's; see
                // `darwin_clock`. An unknown one is `EINVAL`, which is what
                // Linux answers and what a guest probing for a clock expects.
                let Some(clock) = darwin_clock(a[0]) else {
                    return SysResult::Value(errno(LINUX_EINVAL));
                };
                let ts = match host_clock(clock) {
                    Ok(ts) => ts,
                    Err(e) => return SysResult::Value(e),
                };
                // A local buffer, not a `Vec`: the guest's buffer is not a host
                // address on the interpreter path, and this runs in a signal
                // handler.
                let mut bytes = [0u8; TIMESPEC_SIZE];
                bytes[..8].copy_from_slice(&ts.tv_sec.to_le_bytes());
                bytes[8..].copy_from_slice(&ts.tv_nsec.to_le_bytes());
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
                let mut out = vec![0u8; len as usize];
                if let Err(e) = sys::getentropy_buf(&mut out) {
                    return SysResult::Value(guest_errno(e));
                }
                if mem.copy_to(buf, &out).is_err() {
                    return SysResult::Value(errno(LINUX_EFAULT));
                }
                SysResult::Value(len)
            }
            LINUX_SYS_IOCTL => {
                let (fd, request, arg) = (a[0], a[1], a[2]);
                self.ioctl(fd, request, arg, mem)
            }
            LINUX_SYS_READLINKAT => {
                let (dirfd, path, buf, len) = (a[0], a[1], a[2], a[3]);
                let Some(host_dir) = self.host_dirfd(dirfd) else {
                    return SysResult::Value(errno(LINUX_EBADF));
                };
                let mut pbuf = [0u8; PATH_BUF];
                let path = match guest_path(self.fs(), mem, path, false, &mut pbuf) {
                    Ok(p) => p.to_vec(),
                    Err(e) => return SysResult::Value(errno(e)),
                };
                if len == 0 {
                    return SysResult::Value(errno(LINUX_EINVAL));
                }
                let mut out = vec![0u8; len as usize];
                match sys::readlink_at(host_dir, &path, &mut out) {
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
                let mut out = vec![0u8; len as usize];
                let n = match self.fs().mode() {
                    // The guest's cwd is the host's, so ask the host.
                    FsMode::Passthrough => match sys::getcwd_host(&mut out) {
                        Ok(n) => n,
                        Err(e) => return SysResult::Value(guest_errno(e)),
                    },
                    // An isolated guest's cwd is cold's to track, and it is
                    // already the path the guest should see.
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
                if mem.copy_to(buf, &out[..n]).is_err() {
                    return SysResult::Value(errno(LINUX_EFAULT));
                }
                SysResult::Value(n as u64)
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
                let machine = match self.images.first().map(|i| i.ehdr.machine) {
                    Some(crate::elf::EM_RISCV) => "riscv64",
                    _ => "aarch64",
                };
                let fields = [
                    "Linux",
                    "cold",
                    "6.0.0-cold",
                    "#1 cold",
                    machine,
                    "",
                ];
                for (i, s) in fields.iter().enumerate() {
                    let off = i as u64 * UTSNAME_FIELD_LEN as u64;
                    if mem.copy_to(buf + off, s.as_bytes()).is_err() {
                        return SysResult::Value(errno(LINUX_EFAULT));
                    }
                }
                SysResult::Value(0)
            }
            LINUX_SYS_PRLIMIT64 => {
                let (pid, resource, new, old) = (a[0], a[1], a[2], a[3]);
                if pid != 0 && pid != sys::pid() {
                    return SysResult::Value(errno(LINUX_ESRCH));
                }
                if new != 0 {
                    // Changing a limit would change the host's, and cold shares
                    // the host process with the guest.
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
                // A syscall Linux has and Darwin does not is a question with a
                // defined answer. A number that is neither is a gap in cold.
                if let Some((_, name)) = UNSUPPORTED_SYSCALLS.iter().find(|(n, _)| *n == nr) {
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
