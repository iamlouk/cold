//! Guest signals: `rt_sigaction`, `rt_sigprocmask`, `sigaltstack`, and the delivery path that
//! builds a Linux `rt_sigframe` on the guest's stack. `guest_signal_handler` cannot take the
//! runtime lock, so it parks the signal.

use super::*;

/// A guest's `struct sigaction`, in the fields cold needs.
#[derive(Clone, Copy)]
pub(crate) struct GuestSigaction {
    pub(crate) handler: u64,
    pub(crate) flags: u64,
    pub(crate) restorer: u64,
    /// The first 64 bits of the 128-byte `sigset_t`, which covers every signal number.
    pub(crate) mask: u64,
}

/// A guest's `stack_t`, as registered with `sigaltstack`. Used when a handler installed with
/// `SA_ONSTACK` runs: the frame goes at the top of this region, not below the interrupted sp.
#[derive(Clone, Copy)]
pub(crate) struct GuestAltStack {
    sp: u64,
    len: u64,
    flags: u32,
}

impl GuestAltStack {
    /// Whether `addr` lies in the altstack region.
    fn contains(&self, addr: u64) -> bool {
        addr >= self.sp && addr < self.sp.saturating_add(self.len)
    }
}

thread_local! {
    /// Signals that arrived from outside while cold was in the middle of a trap.
    /// `guest_signal_handler` cannot wait for the runtime lock, and cannot build a frame from a
    /// context that describes cold's own code, so it parks here. Per thread: a process-wide word
    /// would hand it to whichever thread next trapped.
    pub(crate) static HELD_SIGNALS: Cell<u128> = const { Cell::new(0) };
}

/// Take everything parked for this thread, leaving it empty.
pub(crate) fn take_held_signals() -> u128 {
    HELD_SIGNALS.with(|h| h.replace(0))
}

/// Park `sig` for this thread until its trap finishes.
pub(crate) fn hold_signal(sig: u64) {
    HELD_SIGNALS.with(|h| h.set(h.get() | (1u128 << sig)));
}

/// Enter the guest's handler for the first signal that is waiting. A signal that arrives
/// mid-syscall waits in `sig_pending` until the trap has finished.
///
/// `Err(sig)` means the signal has no handler, so the caller's only recourse is to die from it.
/// The jump has to happen out there: `siglongjmp` runs no destructors, so jumping from inside
/// `with_thread` would leave the thread state borrowed for the rest of the process.
pub(crate) fn deliver_pending(uc: *mut c_void) -> Result<(), u64> {
    with_thread(|thread| {
        let mut rt = runtime();
        thread.sig_pending |= take_held_signals();
        let Some(sig) = rt.take_pending(thread) else {
            return Ok(());
        };
        if rt.deliver(thread, sig, &mut UcontextRegs::new(uc), &mut HostMem) {
            Ok(())
        } else {
            Err(sig)
        }
    })
}

/// [`deliver_pending`], taking the default action when there is no handler: die from the signal,
/// which a shell reports as `128 + the Darwin number`.
pub(crate) fn deliver_or_die(uc: *mut c_void) {
    if let Err(sig) = deliver_pending(uc) {
        let darwin = sys::linux_to_darwin_signal(sig).unwrap_or(sig as i32);
        sys::jump_out(sys::SIGNAL_BASE + darwin);
    }
}

/// The host handler for a signal the guest asked to catch. It does not call the guest's handler:
/// it parks the signal, and the next trap folds it in via `deliver_or_die`. Only signals from
/// outside reach here; one the guest sends itself goes through `tgkill`, which `trap_handler`
/// delivers directly.
///
/// Parking is not just an optimization: the handler can interrupt cold while it holds the
/// mapping registry's `RwLock` (mid-`mmap`) or the runtime `Mutex` (mid-trap), and any lock or
/// `HostMem` access from here would recursively take an `os_unfair_lock`, which libplatform
/// punishes with an abort that surfaces as SIGKILL.
extern "C" fn guest_signal_handler(sig: i32, _info: *mut c_void, _uc: *mut c_void) {
    if let Some(linux) = sys::darwin_to_linux_signal(sig) {
        hold_signal(linux);
    }
}

/// The host handler for a guest `SIG_IGN`: the signal is discarded.
extern "C" fn ignore_signal(_sig: i32, _info: *mut c_void, _uc: *mut c_void) {}

impl Process {
    /// `rt_sigaction`: record the guest's handler and install cold's own for the same signal, so
    /// delivery reaches `guest_signal_handler`. `SIGKILL` and `SIGSTOP` are uncatchable, and
    /// `SIGTRAP`/`SIGSEGV`/`SIGBUS` are cold's own, so all five are `EINVAL`.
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
        // Refused before `oldact` is written, as Linux does: a guest that asks about a signal cold
        // keeps for itself gets `EINVAL` and an untouched buffer.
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
            // Only the native engine has an interrupted context to rewrite.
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

    /// `rt_sigprocmask`: track the guest's mask, and hand back anything that was waiting on it.
    /// `SIGTRAP` is never blockable: it is cold's syscall trap, so a guest that blocked it would
    /// hang.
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
        if oldset != 0
            && mem
                .copy_to(oldset, &(thread.sig_blocked as u64).to_le_bytes())
                .is_err()
        {
            return SysResult::Value(errno(LINUX_EFAULT));
        }
        if set == 0 {
            return SysResult::Value(0);
        }
        let Ok(bytes) = mem.bytes(set, 8) else {
            return SysResult::Value(errno(LINUX_EFAULT));
        };
        let mask = u128::from(u64::from_le_bytes(bytes.try_into().unwrap()));
        thread.sig_blocked = if how == LINUX_SIG_BLOCK {
            thread.sig_blocked | mask
        } else if how == LINUX_SIG_UNBLOCK {
            thread.sig_blocked & !mask
        } else {
            mask
        };
        thread.sig_blocked &= !(1u128 << LINUX_SIGTRAP);
        // Whatever the new mask unblocked stays pending: the engine delivers it after this trap.
        SysResult::Value(0)
    }

    /// `sigaltstack`: record the guest's alternate stack. Handlers installed with `SA_ONSTACK`
    /// run on it (see `deliver`); cold's own handlers keep the *process* alternate stack, which
    /// is a different region — the guest's is ordinary guest memory cold switches sp into.
    pub(crate) fn sigaltstack(
        &mut self,
        thread: &mut Thread,
        ss: u64,
        oldss: u64,
        mem: &mut dyn Mem,
    ) -> SysResult {
        if oldss != 0 {
            let mut cur = thread.sig_altstack.unwrap_or(GuestAltStack {
                sp: 0,
                len: 0,
                flags: LINUX_SS_DISABLE,
            });
            // The kernel reports `SS_ONSTACK` while a handler is running on the altstack; cold
            // derives it from the innermost frame's address instead of mutating the record.
            if let Some(ss) = thread.sig_altstack {
                if ss.contains(thread.sig_frame) {
                    cur.flags |= LINUX_SS_ONSTACK;
                }
            }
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
        } else if len < LINUX_MINSIGSTKSZ {
            // The kernel refuses a too-small stack outright.
            return SysResult::Value(errno(LINUX_ENOMEM));
        } else {
            Some(GuestAltStack { sp, len, flags })
        };
        SysResult::Value(0)
    }

    /// Allocate the `rt_sigreturn` restorer stub, once. A guest handler returns by branching to
    /// `lr`, which cold points here: `movz x8, #139; brk #0x100`. Built after loading, so it emits
    /// the `brk` directly.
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

    /// Whether the guest installed a real handler for `sig`, not `SIG_DFL` or `SIG_IGN`.
    pub(crate) fn handles(&self, sig: u64) -> bool {
        self.sigactions
            .get(sig as usize)
            .copied()
            .flatten()
            .is_some_and(|action| action.handler > 1)
    }

    /// Take the lowest signal waiting to be delivered: one the guest raised itself, one it has
    /// since unblocked, or one that arrived from outside.
    pub(crate) fn take_pending(&mut self, thread: &mut Thread) -> Option<u64> {
        let ready = thread.sig_pending & !thread.sig_blocked;
        if ready == 0 {
            return None;
        }
        let sig = ready.trailing_zeros() as u64;
        thread.sig_pending &= !(1u128 << sig);
        Some(sig)
    }

    /// Build the frame a guest handler will run on, and point the interrupted context at it. Called
    /// from a signal handler, so it allocates nothing.
    ///
    /// The frame goes just below the *interrupted* sp — or below the top of the guest's
    /// alternate stack for an `SA_ONSTACK` handler, which is only safe because every caller runs
    /// on cold's own alternate stack, never the guest's.
    ///
    /// `false` means there is nothing to run, and the caller's only recourse is to die.
    pub(crate) fn deliver(
        &mut self,
        thread: &mut Thread,
        sig: u64,
        regs: &mut dyn RegFile,
        mem: &mut dyn Mem,
    ) -> bool {
        // Checked here rather than at each caller: a blocked signal is held for `rt_sigprocmask` to
        // hand back, whether it came from outside or `tgkill`.
        if thread.sig_blocked & (1u128 << sig) != 0 {
            thread.sig_pending |= 1u128 << sig;
            return true;
        }
        let Some(action) = self.sigactions.get(sig as usize).copied().flatten() else {
            return false;
        };
        if action.handler <= 1 {
            return false;
        }
        // Saturating: `sp` is the guest's own register, and a guest that sets it below the frame
        // size must get a failed mapping check, not a panic.
        let sp = regs.sp();
        // `SA_ONSTACK`: the frame goes at the *top* of the guest's alternate stack, like the
        // kernel — but only when one is registered and big enough, and the thread is not already
        // running on it (a nested signal's frame goes below the current sp, which is already the
        // altstack's). The frame is guest memory, so `copy_to` below still validates the range.
        let base = if action.flags & LINUX_SA_ONSTACK != 0 {
            match thread.sig_altstack {
                Some(ss)
                    if ss.len >= LINUX_MINSIGSTKSZ && !ss.contains(sp) =>
                {
                    ss.sp.saturating_add(ss.len)
                }
                _ => sp,
            }
        } else {
            sp
        };
        let frame = base.saturating_sub(SIGFRAME_SIZE) & !(SIGFRAME_ALIGN - 1);
        let mut info = [0u8; SIGINFO_SIZE];
        info[SIGINFO_SIGNO as usize..][..4].copy_from_slice(&(sig as u32).to_le_bytes());
        info[SIGINFO_CODE as usize..][..4].copy_from_slice(&LINUX_SI_USER.to_le_bytes());
        let written = mem
            .copy_to(frame + SIGFRAME_INFO, &info)
            // A placeholder, not Linux's `ucontext_t`: dereferencing it gets zeroes.
            .and_then(|()| mem.copy_to(frame + SIGFRAME_UCONTEXT, &[0u8; SIGINFO_SIZE]))
            .and_then(|()| {
                for i in 0..NREGS {
                    mem.write_u64(frame + SIGFRAME_REGS + i as u64 * 8, regs.get(i))?;
                }
                Ok(())
            })
            .and_then(|()| mem.write_u64(frame + SIGFRAME_SP, sp))
            .and_then(|()| mem.write_u64(frame + SIGFRAME_PC, regs.pc()))
            .and_then(|()| mem.write_u64(frame + SIGFRAME_PSTATE, regs.pstate()))
            .and_then(|()| mem.write_u64(frame + SIGFRAME_MASK, thread.sig_blocked as u64))
            .and_then(|()| mem.write_u64(frame + SIGFRAME_PREV, thread.sig_frame));
        if written.is_err() {
            return false;
        }
        thread.sig_frame = frame;
        regs.set_pc(action.handler);
        regs.set_sp(frame);
        regs.set_ret(sig);
        if action.flags & LINUX_SA_SIGINFO != 0 {
            regs.set(1, frame + SIGFRAME_INFO);
            regs.set(2, frame + SIGFRAME_UCONTEXT);
        }
        // x30: where the handler returns to.
        regs.set(REG_LR, self.sig_restorer);
        // Linux blocks the signal for the handler unless SA_NODEFER, plus the action's mask.
        if action.flags & LINUX_SA_NODEFER == 0 {
            thread.sig_blocked |= 1u128 << sig;
        }
        thread.sig_blocked |= u128::from(action.mask);
        thread.sig_blocked &= !(1u128 << LINUX_SIGTRAP);
        if action.flags & LINUX_SA_RESETHAND != 0 {
            self.sigactions[sig as usize] = None;
            // The host handler has to go with it, or the next one has no action to run.
            if let Some(host) = sys::linux_to_darwin_signal(sig) {
                let _ = sys::reset_signal(host);
            }
        }
        true
    }

    /// `rt_sigreturn`: put the machine back the way `deliver` found it. `false` means the guest
    /// executed the restorer stub with no handler running.
    pub(crate) fn sigreturn(
        &mut self,
        thread: &mut Thread,
        regs: &mut dyn RegFile,
        mem: &mut dyn Mem,
    ) -> bool {
        let frame = thread.sig_frame;
        if frame == 0 {
            return false;
        }
        let mut saved = [0u64; NREGS];
        for (i, slot) in saved.iter_mut().enumerate() {
            let Ok(v) = mem.read_u64(frame + SIGFRAME_REGS + i as u64 * 8) else {
                return false;
            };
            *slot = v;
        }
        let (Ok(sp), Ok(pc), Ok(pstate), Ok(mask), Ok(prev)) = (
            mem.read_u64(frame + SIGFRAME_SP),
            mem.read_u64(frame + SIGFRAME_PC),
            mem.read_u64(frame + SIGFRAME_PSTATE),
            mem.read_u64(frame + SIGFRAME_MASK),
            mem.read_u64(frame + SIGFRAME_PREV),
        ) else {
            return false;
        };
        for (i, v) in saved.into_iter().enumerate() {
            regs.set(i, v);
        }
        regs.set_sp(sp);
        regs.set_pc(pc);
        regs.set_pstate(pstate);
        thread.sig_blocked = u128::from(mask);
        thread.sig_frame = prev;
        true
    }

    /// `tgkill` for a thread that is not the caller: the host delivers the signal to that thread,
    /// whose `guest_signal_handler` builds the frame or parks it. Returned as a [`BlockingOp`]
    /// because the target needs the runtime lock and `translate` holds it.
    pub(crate) fn signal_thread(&self, tid: u64, sig: u64) -> SysResult {
        // The main thread is not in `threads` — `join_guest_threads` drains it.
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
