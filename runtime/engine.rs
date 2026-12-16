//! The seam between the syscall policy and the engine that runs the guest.
//!
//! `drive` is the point of it: the `match SysResult` policy used to be inline in the SIGTRAP
//! trampoline, with a degenerate copy in the interpreter. It is engine-agnostic, so it lives here
//! and each engine supplies only what it alone can do.

use super::*;

/// What a translated syscall leaves the engine to do.
pub(crate) enum Resume {
    /// Put this in a0 and advance past the trapping instruction.
    Continue(u64),
    /// The register file is already correct; do not advance. `rt_sigreturn` only.
    Resumed,
    /// This thread is done.
    Exit(i32),
    /// The whole process is done.
    ExitProcess(i32),
}

/// The engine-specific half of a syscall.
pub(crate) trait Engine {
    /// Run `f` with the guest's address space. The borrow must not outlive the call:
    /// a blocking syscall must never hold it, or no other guest thread can touch memory.
    fn with_mem<R>(&mut self, f: impl FnOnce(&mut dyn Mem) -> R) -> R;
    /// `rt_sigreturn`. `false` when no handler is running.
    fn sigreturn(&mut self) -> bool;
    /// `clone`: the value for a0.
    fn clone_thread(&mut self, op: CloneOp) -> u64;
    /// `fork`/`vfork`: the value for a0.
    fn fork(&mut self) -> u64;
    /// `execve`: the value for a0, which is only ever an errno.
    fn exec(&mut self, op: ExecOp) -> u64;
}

/// Translate one syscall and do whatever it needs. No lock is held across a blocking host call.
pub(crate) fn drive<E: Engine>(engine: &mut E, nr: u64, a: [u64; 6]) -> Resume {
    // Host-mapped backends skip the bounce buffer for the plain IO syscalls: the host call
    // reads/writes the guest's memory directly, pinned so a concurrent `munmap` cannot take
    // the pages mid-call.
    if let Some(r) = zero_copy_io(engine, nr, a) {
        return r;
    }
    let host_mapped = engine.with_mem(|mem| mem.host_mapped());
    loop {
        // Bound first: a temporary in a `match` scrutinee lives for the whole match, which would hold
        // the lock across the `Sigreturn` arm.
        let result =
            with_thread(|thread| engine.with_mem(|mem| runtime().translate(thread, nr, a, mem)));
        match result {
            SysResult::Value(v) => return Resume::Continue(v),
            // The borrow from `translate` is gone and `perform` runs without it: a blocking
            // op must not hold guest memory, or no other guest thread can make progress.
            SysResult::Blocking(mut op) => {
                // Zero-copy `read`/`pread64` on host-mapped backends: pin the guest buffer
                // under the mem lock, then run the (possibly blocking) host call after the
                // lock is dropped.
                let out = if host_mapped
                    && matches!(&op, BlockingOp::Read { .. } | BlockingOp::Pread { .. })
                {
                    let (host, buf, len, off) = match &op {
                        BlockingOp::Read { host, buf, len, .. } => (*host, *buf, *len, None),
                        BlockingOp::Pread {
                            host,
                            buf,
                            len,
                            off,
                        } => (*host, *buf, *len, Some(*off)),
                        _ => unreachable!("matches! above"),
                    };
                    match engine.with_mem(|mem| mem.pin_mut(buf, len)) {
                        Some(mut p) => {
                            let r = match off {
                                None => sys::read_fd(host, p.as_mut_slice()),
                                Some(off) => sys::pread_fd(host, p.as_mut_slice(), off),
                            };
                            match r {
                                Ok(n) => Outcome::Value(n as u64),
                                Err(e) => Outcome::Err(guest_errno(e)),
                            }
                        }
                        // Validated in `translate`; a `munmap` in between is EFAULT.
                        None => Outcome::Err(errno(LINUX_EFAULT)),
                    }
                } else {
                    op.perform()
                };
                // A Stack-mode layer call (resolve/stat/readlink/exec-image) stages its result
                // instead of answering: re-enter `translate`, which consumes the stage. The
                // layer work itself ran in `perform`, with no lock held.
                if let Outcome::Stage(stage) = out {
                    set_layer_stage(Some(stage));
                    continue;
                }
                return Resume::Continue(engine.with_mem(|mem| commit(out, mem)));
            }
            SysResult::Exec(op) => return Resume::Continue(engine.exec(op)),
            SysResult::Exit(code) => return Resume::Exit(code),
            SysResult::ExitProcess(code) => return Resume::ExitProcess(code),
            SysResult::Sigreturn => {
                return if engine.sigreturn() {
                    Resume::Resumed
                } else {
                    Resume::Continue(errno(LINUX_ENOSYS))
                }
            }
            SysResult::Clone(op) => return Resume::Continue(engine.clone_thread(op)),
            SysResult::Fork => return Resume::Continue(engine.fork()),
        }
    }
}

/// The plain IO syscalls on a host-mapped backend, answered without copying the guest's
/// buffers: `write`/`pwrite64`/`writev`/`readv` read/write the guest memory directly, pinned
/// so a concurrent `munmap` cannot take the pages mid-call. `None` when `nr` is not one of
/// these, the backend is not host-mapped, or the fd is a layer fd — the caller falls through
/// to `translate` (which bounces, or answers `readv` on non-host-mapped backends with
/// `ENOSYS`).
fn zero_copy_io<E: Engine>(engine: &mut E, nr: u64, a: [u64; 6]) -> Option<Resume> {
    if !matches!(
        nr,
        LINUX_SYS_WRITE | LINUX_SYS_PWRITE64 | LINUX_SYS_WRITEV | LINUX_SYS_READV
    ) {
        return None;
    }
    if !engine.with_mem(|mem| mem.host_mapped()) {
        return None;
    }
    match nr {
        LINUX_SYS_WRITE | LINUX_SYS_PWRITE64 => zero_copy_write(engine, nr, a),
        LINUX_SYS_WRITEV => zero_copy_vectored(engine, a, false),
        _ => zero_copy_vectored(engine, a, true),
    }
}

/// The host fd behind a guest fd for a zero-copy call: `Ok` with it, `Err(None)` for a layer
/// fd (fall through to `translate`), `Err(Some)` to answer `EBADF`.
fn host_fd_for_zero_copy(fd: u64) -> Result<i32, Option<Resume>> {
    let mut rt = runtime();
    match rt.fd_entry(fd) {
        // A layer fd has no host descriptor to write to.
        Some(Fd::Layer { .. }) => Err(None),
        _ => match rt.host_fd(fd) {
            Some(host) => Ok(host),
            None => Err(Some(Resume::Continue(errno(LINUX_EBADF)))),
        },
    }
}

/// `write`/`pwrite64` on a host fd, reading the guest's buffer directly. Error order mirrors
/// `translate`: `EBADF` before `EFAULT`.
fn zero_copy_write<E: Engine>(engine: &mut E, nr: u64, a: [u64; 6]) -> Option<Resume> {
    let (fd, buf, count, off) = (a[0], a[1], a[2], a[3]);
    let host = match host_fd_for_zero_copy(fd) {
        Ok(host) => host,
        Err(r) => return r,
    };
    // The pin is resolved under the mem lock; the host call runs after the lock is dropped,
    // because a write to a full pipe may block and must not hold the backend's memory lock.
    let pin = engine.with_mem(|mem| mem.pin(buf, count as usize));
    let out = match pin {
        Some(p) => match nr {
            LINUX_SYS_WRITE => sys::write_fd(host, p.as_slice()),
            _ => sys::pwrite_fd(host, p.as_slice(), off as i64),
        },
        // The range was validated in `translate`'s order; a `munmap` in between is EFAULT.
        None => return Some(Resume::Continue(errno(LINUX_EFAULT))),
    };
    Some(Resume::Continue(match out {
        Ok(n) => n as u64,
        Err(e) => guest_errno(e),
    }))
}

/// `writev`/`readv` on a host fd, one vectored host call over the pinned iovecs. Error order
/// mirrors `translate`: `EINVAL` (iovec count), then `EFAULT` with nothing transferred, then
/// `EBADF`.
fn zero_copy_vectored<E: Engine>(engine: &mut E, a: [u64; 6], read: bool) -> Option<Resume> {
    let (fd, iov, count) = (a[0], a[1], a[2]);
    if count > MAX_IOV_COUNT {
        return Some(Resume::Continue(errno(LINUX_EINVAL)));
    }
    // Validate the iovec array first, so a bad pointer is EFAULT *before* the fd check, as
    // `translate` copying the iovecs out would answer. No pins are held here: the runtime lock
    // below must not be taken while holding a pin (lock order runtime -> mem).
    let iovs = engine.with_mem(|mem| -> Option<Vec<(u64, u64)>> {
        let mut iovs = Vec::with_capacity(count as usize);
        for i in 0..count {
            // Checked: `iov` is the guest's, and a vector near the top would wrap.
            let at = iov.checked_add(IOVEC_SIZE * i)?;
            let base = mem.read_u64(at).ok()?;
            let len = mem.read_u64(at + 8).ok()?;
            if !mem.contains(base, len) {
                return None;
            }
            iovs.push((base, len));
        }
        Some(iovs)
    });
    let Some(iovs) = iovs else {
        return Some(Resume::Continue(errno(LINUX_EFAULT)));
    };
    let host = match host_fd_for_zero_copy(fd) {
        Ok(host) => host,
        Err(r) => return r,
    };
    // Pin every range under the mem lock; the pins are held across the host call, after the
    // lock is dropped. A `munmap` between the validation and here is EFAULT, as on Linux.
    let pins = engine.with_mem(|mem| -> Option<Vec<Pinned>> {
        iovs.iter()
            .map(|&(base, len)| mem.pin(base, len as usize))
            .collect()
    });
    let Some(mut pins) = pins else {
        return Some(Resume::Continue(errno(LINUX_EFAULT)));
    };
    // Mem lock dropped: one vectored host call with the pins held across it.
    let out = if read {
        let mut bufs: Vec<&mut [u8]> = pins.iter_mut().map(|p| p.as_mut_slice()).collect();
        sys::readv_fd(host, &mut bufs)
    } else {
        let bufs: Vec<&[u8]> = pins.iter().map(|p| p.as_slice()).collect();
        sys::writev_fd(host, &bufs)
    };
    Some(Resume::Continue(match out {
        Ok(n) => n as u64,
        Err(e) => guest_errno(e),
    }))
}

/// The in-process aarch64 engine: the guest's registers are the kernel's signal frame.
pub(crate) struct NativeEngine {
    uc: *mut c_void,
    /// The trapping instruction's address, so a `clone` child resumes after it.
    pc: u64,
    /// `HostMem` is stateless, but `with_mem` has to hand out a reference to something.
    mem: HostMem,
}

impl NativeEngine {
    pub(crate) fn new(uc: *mut c_void) -> Self {
        Self {
            uc,
            pc: sys::uc_get(uc, sys::ucontext::UC_PC),
            mem: HostMem,
        }
    }
}

impl Engine for NativeEngine {
    fn with_mem<R>(&mut self, f: impl FnOnce(&mut dyn Mem) -> R) -> R {
        f(&mut self.mem)
    }

    fn sigreturn(&mut self) -> bool {
        with_thread(|thread| {
            runtime().sigreturn(thread, &mut UcontextRegs::new(self.uc), &mut HostMem)
        })
    }

    fn clone_thread(&mut self, op: CloneOp) -> u64 {
        // The child's register file is the parent's, taken here because this is the last point the
        // parent's context is in hand. Leaked: `install_start_regs` frees it.
        let regs = Box::into_raw(Box::new(snapshot_regs(self.uc, op.sp, self.pc + 4)));
        let start = Box::new(ChildStart {
            tid: runtime().take_tid(),
            op,
            stub: 0,
            regs: regs as u64,
        });
        create_thread(start)
    }

    fn fork(&mut self) -> u64 {
        let pid = sys::fork_host();
        if pid == 0 {
            // The child's main thread is this one, and it has no joiner waiting on a
            // `clear_child_tid` word.
            let mut rt = runtime();
            rt.set_main_handle(sys::current_host_thread());
            rt.mark_forked();
            drop(rt);
            with_thread(|thread| thread.set_clear_tid(0));
        }
        if pid < 0 {
            guest_errno(sys::last_errno())
        } else {
            pid as u64
        }
    }

    fn exec(&mut self, op: ExecOp) -> u64 {
        if let Some(host) = &op.host_image {
            return exec_host_image(host, &op);
        }
        // Only reached on failure: `execv` replaces the image on success.
        guest_errno(sys::execv(&op.exe, &op.argv, &op.envp))
    }
}

/// A host-native image: place the guest's descriptors at the guest's numbers, then exec it
/// directly — no cold wrapper, the host program sees the host filesystem. Only reached on
/// failure: `execv` replaces the image on success.
pub(crate) fn exec_host_image(host: &str, op: &ExecOp) -> u64 {
    for &(guest, host_fd) in &op.fds {
        if let Ok(g) = i32::try_from(guest) {
            let _ = sys::dup2_fd(host_fd, g);
        }
    }
    guest_errno(sys::execv(std::path::Path::new(host), &op.argv, &op.envp))
}

/// The rv64 interpreter: no signal frame and no host threads, so the hard arms are refused.
#[cfg(feature = "rv64")]
pub(crate) struct InterpEngine<'a> {
    mem: &'a mut Memory,
}

#[cfg(feature = "rv64")]
impl<'a> InterpEngine<'a> {
    pub(crate) fn new(mem: &'a mut Memory) -> Self {
        Self { mem }
    }
}

#[cfg(feature = "rv64")]
impl Engine for InterpEngine<'_> {
    fn with_mem<R>(&mut self, f: impl FnOnce(&mut dyn Mem) -> R) -> R {
        f(self.mem)
    }

    // The interpreter never installs a host handler, so nothing can be delivered.
    fn sigreturn(&mut self) -> bool {
        false
    }

    fn clone_thread(&mut self, _op: CloneOp) -> u64 {
        errno(LINUX_ENOSYS)
    }

    fn fork(&mut self) -> u64 {
        errno(LINUX_ENOSYS)
    }

    fn exec(&mut self, _op: ExecOp) -> u64 {
        errno(LINUX_ENOSYS)
    }
}
