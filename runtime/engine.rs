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
    fn mem(&mut self) -> &mut dyn Mem;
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
pub(crate) fn drive(engine: &mut dyn Engine, nr: u64, a: [u64; 6]) -> Resume {
    // Bound first: a temporary in a `match` scrutinee lives for the whole match, which would hold
    // the lock across the `Sigreturn` arm.
    let result = with_thread(|thread| runtime().translate(thread, nr, a, engine.mem()));
    match result {
        SysResult::Value(v) => Resume::Continue(v),
        // The guard from `translate` is gone: `op` owns copies of everything it needs.
        SysResult::Blocking(op) => Resume::Continue(commit(op.perform(), engine.mem())),
        SysResult::Exec(op) => Resume::Continue(engine.exec(op)),
        SysResult::Exit(code) => Resume::Exit(code),
        SysResult::ExitProcess(code) => Resume::ExitProcess(code),
        SysResult::Sigreturn => {
            if engine.sigreturn() {
                Resume::Resumed
            } else {
                Resume::Continue(errno(LINUX_ENOSYS))
            }
        }
        SysResult::Clone(op) => Resume::Continue(engine.clone_thread(op)),
        SysResult::Fork => Resume::Continue(engine.fork()),
    }
}

/// The in-process aarch64 engine: the guest's registers are the kernel's signal frame.
pub(crate) struct NativeEngine {
    uc: *mut c_void,
    /// The trapping instruction's address, so a `clone` child resumes after it.
    pc: u64,
    /// `HostMem` is stateless, but `mem()` has to hand out a reference to something.
    mem: HostMem,
}

impl NativeEngine {
    pub(crate) fn new(uc: *mut c_void) -> Self {
        Self {
            uc,
            pc: sys::uc_get(uc, sys::UC_PC),
            mem: HostMem,
        }
    }
}

impl Engine for NativeEngine {
    fn mem(&mut self) -> &mut dyn Mem {
        &mut self.mem
    }

    fn sigreturn(&mut self) -> bool {
        with_thread(|thread| runtime().sigreturn(thread, &mut UcontextRegs::new(self.uc), &mut HostMem))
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
            rt.main_handle = sys::current_host_thread();
            rt.forked = true;
            drop(rt);
            with_thread(|thread| thread.clear_tid = 0);
        }
        if pid < 0 {
            guest_errno(sys::last_errno())
        } else {
            pid as u64
        }
    }

    fn exec(&mut self, op: ExecOp) -> u64 {
        // Only reached on failure: `execv` replaces the image on success.
        guest_errno(sys::execv(&op.exe, &op.argv, &op.envp))
    }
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
    fn mem(&mut self) -> &mut dyn Mem {
        self.mem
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
