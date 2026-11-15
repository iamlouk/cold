//! Guest signals: `rt_sigaction`, `rt_sigprocmask`, `sigaltstack`, and the
//! delivery path that builds a Linux `rt_sigframe` on the guest's stack.
//!
//! Two handlers live here. `guest_signal_handler` is what the host calls when a
//! signal arrives for the guest; it cannot take the runtime lock, so it parks the
//! signal and lets `deliver_pending` fold it in once the trap that was running
//! has finished.

use super::*;

/// A guest's `struct sigaction`, in the fields cold needs.
#[derive(Clone, Copy)]
pub(crate) struct GuestSigaction {
    pub(crate) handler: u64,
    pub(crate) flags: u64,
    pub(crate) restorer: u64,
    /// The first 64 bits of the 128-byte `sigset_t`, which covers every signal
    /// number Linux has.
    pub(crate) mask: u64,
}

/// A guest's `stack_t`. Recorded for `sigaltstack` fidelity; cold does not run
/// the guest's handler on it, because cold's own handlers already own the
/// alternate stack.
#[derive(Clone, Copy)]
pub(crate) struct GuestAltStack {
    sp: u64,
    len: u64,
    flags: u32,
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
    pub(crate) static HELD_SIGNALS: Cell<u64> = const { Cell::new(0) };
}

/// Take everything parked for this thread, leaving it empty.
pub(crate) fn take_held_signals() -> u64 {
    HELD_SIGNALS.with(|h| h.replace(0))
}

/// Park `sig` for this thread until its trap finishes.
pub(crate) fn hold_signal(sig: u64) {
    HELD_SIGNALS.with(|h| h.set(h.get() | (1 << sig)));
}

/// Enter the guest's handler for the first signal that is waiting.
///
/// `deliver` cannot build a handler frame from a context that describes cold's
/// own code: the interrupted sp is then on the alternate stack, not the guest's.
/// So a signal that arrives mid-syscall waits in `sig_pending` until the trap
/// that was running has finished and the guest is about to resume.
pub(crate) fn deliver_pending(uc: *mut c_void) {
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
pub(crate) fn guest_args(uc: *mut c_void) -> [u64; 6] {
    let mut a = [0u64; 6];
    for (i, slot) in a.iter_mut().enumerate() {
        *slot = sys::uc_get(uc, sys::UC_X0 + 8 * i);
    }
    a
}

/// `COLD_DEBUG=1` tracing. Async-signal-safe: raw writes, no allocation.
pub(crate) fn trace_syscall(pc: u64, nr: u64, a: &[u64; 6], sp: u64) {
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

impl Process {
    /// `rt_sigaction`: record the guest's handler and install cold's own for the
    /// same signal, so delivery reaches `guest_signal_handler`.
    ///
    /// `SIGTRAP`, `SIGSEGV` and `SIGBUS` are refused with `EINVAL` rather than
    /// accepted and never delivered. Cold owns all three — the syscall trap and
    /// the crash handler — and a guest that believes it installed a fault
    /// handler and silently never gets one is worse off than one that is told no.
    pub(crate) fn sigaction(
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
    pub(crate) fn sigprocmask(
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
    pub(crate) fn sigaltstack(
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
    pub(crate) fn ensure_restorer(&mut self, mem: &mut dyn Mem) -> Result<(), String> {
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
    pub(crate) fn handles(&self, sig: u64) -> bool {
        self.sigactions
            .get(sig as usize)
            .copied()
            .flatten()
            .is_some_and(|action| action.handler > 1)
    }

    /// Take the lowest signal that is waiting to be delivered: one the guest
    /// raised itself, one it had blocked and has since unblocked, or one that
    /// arrived from outside while cold was emulating a syscall.
    pub(crate) fn take_pending(&mut self, thread: &mut Thread) -> Option<u64> {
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
    pub(crate) fn deliver(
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
    pub(crate) fn sigreturn(&mut self, thread: &mut Thread, uc: *mut c_void, mem: &mut dyn Mem) -> bool {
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

    /// `tgkill` for a thread that is not the caller: the host delivers the
    /// signal to that thread, whose `guest_signal_handler` builds the frame or
    /// parks it, exactly as it does for one from outside the process.
    ///
    /// Returned as a [`BlockingOp`] rather than performed here, because the
    /// target needs the runtime lock to build the frame and `translate` holds it.
    pub(crate) fn signal_thread(&self, tid: u64, sig: u64) -> SysResult {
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
}
