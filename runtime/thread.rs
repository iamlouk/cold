//! Guest threads: `clone`/`clone3`, the per-thread thread pointer, and the handover that lets
//! `pthread_create` run in ordinary context. Creating a host thread is not async-signal-safe, so
//! the trap handler jumps out and back.

use super::*;

/// Record a thread pointer the guest installed itself, through a rewritten `msr tpidr_el0`. It goes
/// in the thread's own slot, not [`Process::tp`].
pub(crate) fn set_thread_tp(tp: u64) {
    with_thread(|thread| thread.set_tp(Some(tp)));
}

/// Write the child's tid into the two words `clone` names, child first, and undo the ones it
/// managed to write if either fails. The order is the kernel's: a bad child pointer is `EFAULT`
/// with the parent's word untouched. Generic over the memory: the HVF engine's clone path
/// writes guest addresses through the VM's memory, not `HostMem`.
pub(crate) fn write_tid_words(
    child_tid: u64,
    parent_tid: u64,
    tid: u64,
    mem: &mut dyn Mem,
) -> bool {
    let words = [child_tid, parent_tid];
    for (i, addr) in words.iter().enumerate() {
        if *addr != 0 && mem.write_u32(*addr, tid as u32).is_err() {
            clear_tid_words(&words[..i], mem);
            return false;
        }
    }
    true
}

/// Undo [`write_tid_words`]: a failed `clone` must not name a thread that never ran.
pub(crate) fn clear_tid_words(words: &[u64], mem: &mut dyn Mem) {
    for addr in words.iter().filter(|addr| **addr != 0) {
        let _ = mem.write_u32(*addr, 0);
    }
}

/// Create the guest thread a `clone` asked for, and return the value the guest should see in x0.
/// Runs in the syscall trampoline, which is ordinary context: `pthread_create` is not
/// async-signal-safe.
pub(crate) fn create_thread(mut start: Box<ChildStart>) -> u64 {
    let stub = match runtime().thread_stub() {
        Ok(stub) => stub,
        Err(e) => {
            eprintln!("error: guest thread: {e}");
            drop(unsafe { Box::from_raw(start.regs as *mut [u64; THREAD_REGS]) });
            return errno(LINUX_ENOMEM);
        }
    };
    start.stub = stub;
    let (tid, parent_tid, child_tid, regs) = (
        start.tid,
        start.op.parent_tid,
        start.op.child_tid,
        start.regs,
    );
    // Both tid words are written here, in the parent, before the thread exists: Linux writes them
    // before `clone` returns. Linux ignores a failed `put_user` on the parent's word; cold reports
    // `EFAULT` for either.
    if !write_tid_words(child_tid, parent_tid, tid, &mut HostMem) {
        drop(unsafe { Box::from_raw(regs as *mut [u64; THREAD_REGS]) });
        return errno(LINUX_EFAULT);
    }
    let arg = Box::into_raw(start);
    // Counted before the spawn: the child may exit and reap itself before this parent runs
    // again, and the count must never go negative.
    thread_starting();
    // SAFETY: the box is leaked for the child, which takes ownership in `child_entry`.
    match unsafe { sys::spawn_host_thread(child_entry, arg as *mut c_void) } {
        Ok(handle) => {
            runtime().register_thread(tid, handle);
            tid
        }
        Err(e) => {
            // The box never reached the child, so reclaim it, undo the tids, and un-count.
            drop(unsafe { Box::from_raw(arg) });
            drop(unsafe { Box::from_raw(regs as *mut [u64; THREAD_REGS]) });
            clear_tid_words(&[child_tid, parent_tid], &mut HostMem);
            thread_exited();
            guest_errno(e)
        }
    }
}

/// Live guest threads, process-global rather than inside [`Process`] because the main thread
/// waits on it *without* holding the runtime lock — a child's exit takes that lock to reap
/// itself, so waiting under it would deadlock. Host threads are detached, so this count is
/// the only join bookkeeping: `wait_guest_threads` is the process-end "last thread exits" wait.
static LIVE_THREADS: (Mutex<usize>, Condvar) = (Mutex::new(0), Condvar::new());

/// Count a thread being created. Called before the host thread exists, so a child that exits
/// immediately still balances.
pub(crate) fn thread_starting() {
    let (lock, _) = &LIVE_THREADS;
    *lock.lock().unwrap_or_else(|e| e.into_inner()) += 1;
}

/// Count a thread gone: reap its `threads` entry if it was registered, and wake the main
/// thread if this was the last one.
pub(crate) fn thread_exited() {
    let (lock, cv) = &LIVE_THREADS;
    let mut n = lock.lock().unwrap_or_else(|e| e.into_inner());
    *n -= 1;
    if *n == 0 {
        cv.notify_all();
    }
}

/// Wait until every guest thread has exited: the main thread is done, and without
/// `exit_group` the process lives until the last thread exits.
pub(crate) fn wait_guest_threads() {
    let (lock, cv) = &LIVE_THREADS;
    let mut n = lock.lock().unwrap_or_else(|e| e.into_inner());
    while *n != 0 {
        n = cv.wait(n).unwrap_or_else(|e| e.into_inner());
    }
}

/// Clear this thread's `clear_child_tid` word and wake whoever is waiting on it, which is what
/// `pthread_join` does. The write precedes the wake, so a joiner cannot sleep on a zeroed word.
pub(crate) fn clear_tid_on_exit() {
    let addr = with_thread(|t| t.clear_tid());
    if addr != 0 {
        // Under HVF the word is a guest address, so it goes through the guest memory.
        if crate::hvf::active() {
            let _ = crate::hvf::lock_mem().write_u32(addr, 0);
        } else {
            let _ = HostMem.write_u32(addr, 0);
        }
        runtime().futex.wake(addr, 1, FUTEX_BITSET_MATCH_ANY);
    }
}

/// Reap a finished guest thread: its host thread is detached, so the only bookkeeping is the
/// `threads` map entry (which `tgkill` reads) and the live count (which [`wait_guest_threads`]
/// waits on). Called from `child_entry` when the thread exits, and from `create_thread` when
/// the spawn itself failed.
pub(crate) fn reap_thread(tid: u64) {
    runtime().threads.remove(&tid);
    thread_exited();
}

/// The child's thread pointer: `CLONE_SETTLS`'s argument, or `None` to inherit the parent's.
/// `Some(0)` is a real request for zero, so it is not a sentinel.
pub(crate) fn child_tls(flags: u64, tls: u64) -> Option<u64> {
    (flags & LINUX_CLONE_SETTLS != 0).then_some(tls)
}

/// Whether `clone`'s flags describe a thread cold can create. Anything outside [`CLONE_SUPPORTED`]
/// is refused rather than ignored, so a namespace gets `ENOSYS`.
pub(crate) fn clone_flags_ok(flags: u64) -> bool {
    let thread = LINUX_CLONE_VM | LINUX_CLONE_THREAD | LINUX_CLONE_SIGHAND;
    flags & thread == thread && flags & !CLONE_SUPPORTED == 0
}

impl Process {
    /// `fork`/`vfork`: a second process. Refused for a multithreaded guest: the child would inherit
    /// a runtime lock another thread held and deadlock.
    pub(crate) fn fork_guest(&mut self) -> SysResult {
        if !self.native() {
            return SysResult::Value(errno(LINUX_ENOSYS));
        }
        if !self.threads.is_empty() {
            self.warn_once(
                LINUX_SYS_CLONE,
                "fork from a multithreaded guest is refused: the child would inherit a runtime lock another thread held",
            );
            return SysResult::Value(errno(LINUX_ENOSYS));
        }
        SysResult::Fork
    }

    /// `clone`: a new guest thread, or a new process when the flags say so.
    pub(crate) fn clone_thread(
        &mut self,
        thread: &Thread,
        flags: u64,
        sp: u64,
        parent_tid: u64,
        child_tid: u64,
        tls: u64,
    ) -> SysResult {
        // `CLONE_THREAD` and `CLONE_SIGHAND` both imply a shared address space, so either without
        // `CLONE_VM` is a contradiction. Linux answers `EINVAL`.
        if flags & (LINUX_CLONE_THREAD | LINUX_CLONE_SIGHAND) != 0 && flags & LINUX_CLONE_VM == 0 {
            return SysResult::Value(errno(LINUX_EINVAL));
        }
        // aarch64 has no `fork` syscall: glibc's `_Fork` is `clone(SIGCHLD, 0)`, so a `clone`
        // without `CLONE_VM` is a new process. `vfork` is answered as `fork` too: POSIX requires
        // its child to `_exit` or `exec` first.
        if flags & LINUX_CLONE_VM == 0 || flags & LINUX_CLONE_VFORK != 0 {
            return self.fork_guest();
        }
        if !clone_flags_ok(flags) {
            return SysResult::Value(errno(LINUX_ENOSYS));
        }
        if sp == 0 {
            // A thread with no stack of its own would run on the parent's.
            return SysResult::Value(errno(LINUX_EINVAL));
        }
        if !self.native() {
            // The interpreter has no signal handler to leave and no second hart.
            return SysResult::Value(errno(LINUX_ENOSYS));
        }
        SysResult::Clone(CloneOp {
            sp,
            parent_tid: if flags & LINUX_CLONE_PARENT_SETTID != 0 {
                parent_tid
            } else {
                0
            },
            child_tid: if flags & LINUX_CLONE_CHILD_SETTID != 0 {
                child_tid
            } else {
                0
            },
            clear_tid: if flags & LINUX_CLONE_CHILD_CLEARTID != 0 {
                child_tid
            } else {
                0
            },
            sig_blocked: thread.sig_blocked,
            tls: child_tls(flags, tls),
        })
    }

    /// `clone3`: the same thread, described by a `struct clone_args`. glibc prefers it, so refusing
    /// would mean relying on the guest's `ENOSYS` fallback.
    pub(crate) fn clone3_thread(
        &mut self,
        thread: &Thread,
        args: u64,
        size: u64,
        mem: &mut dyn Mem,
    ) -> SysResult {
        // Linux accepts 64..=PAGE_SIZE; cold refuses anything past the struct it knows, because a
        // larger one may carry a field it would silently ignore.
        if !(CLONE_ARGS_MIN..=CLONE_ARGS_SIZE).contains(&size) {
            return SysResult::Value(errno(LINUX_EINVAL));
        }
        // Checked: `args` is the guest's, and a value near `u64::MAX` would panic.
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
            return self.fork_guest();
        }
        // `clone3` names the stack base and size; `clone` names the top, so sp = base + size.
        let sp = match stack.checked_add(stack_size) {
            Some(sp) => sp,
            None => return SysResult::Value(errno(LINUX_EINVAL)),
        };
        self.clone_thread(thread, flags, sp, parent_tid, child_tid, tls)
    }
}
