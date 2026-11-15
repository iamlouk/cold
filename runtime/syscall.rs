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

/// Darwin's `errno` numbers are not Linux's. Only the ones a file or memory
/// syscall can return are translated; the rest are the same number on both, and
/// the default arm says so.
pub(crate) fn guest_errno(host: i32) -> u64 {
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

/// Copy a NUL-terminated guest path into `buf`, terminator included, and return
/// the bytes `openat` wants.
///
/// The syscall path must not allocate, so the buffer is the caller's. A path
/// longer than `GUEST_PATH_MAX` is `ENAMETOOLONG` — Darwin's own limit, so a
/// longer one could not be opened anyway.
pub(crate) fn guest_path<'b>(mem: &dyn Mem, addr: u64, buf: &'b mut [u8]) -> Result<&'b [u8], u64> {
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

/// Linux `O_*` bits to Darwin's. The two agree on nothing but `O_RDONLY`, so
/// every bit that matters is translated by name.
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
        (LINUX_O_CLOEXEC, sys::O_CLOEXEC),
    ] {
        if flags & linux != 0 {
            out |= darwin;
        }
    }
    out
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
        self.fds[idx] = Some(HostFd { fd: host, owned });
        true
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
}
