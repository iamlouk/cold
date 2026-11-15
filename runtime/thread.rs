//! Guest threads: `clone`/`clone3`, the per-thread thread pointer, and the
//! handover that lets `pthread_create` run in ordinary context instead of inside
//! a signal handler.
//!
//! A guest thread is a host thread. `clone` is emulated inside the SIGTRAP
//! handler, but creating a host thread is not async-signal-safe, so the handler
//! jumps out to `run_guest_body`, which creates it and jumps back.

use super::*;

/// Record a thread pointer the guest installed itself, through a rewritten
/// `msr tpidr_el0`.
///
/// It goes in the thread's own slot, not [`Process::tp`]: a static libc installs
/// a pointer per thread, and the main thread's slot is the one `thread_tp` reads
/// first. `Process::tp` stays the loader's record of what it handed the guest.
pub(crate) fn set_thread_tp(tp: u64) {
    with_thread(|thread| thread.tp = Some(tp));
}

/// Write the child's tid into the two words `clone` names, child first, and undo
/// the ones it managed to write if either fails.
///
/// The order is the kernel's: `copy_process` writes `CLONE_CHILD_SETTID` and
/// fails the whole call when it cannot, while `kernel_clone` writes
/// `CLONE_PARENT_SETTID` afterwards. So a bad child pointer is `EFAULT` from
/// `clone` with the parent's word untouched, which is what a guest that checks
/// the return value sees.
fn write_tid_words(child_tid: u64, parent_tid: u64, tid: u64) -> bool {
    let words = [child_tid, parent_tid];
    for (i, addr) in words.iter().enumerate() {
        if *addr != 0 && HostMem.write_u32(*addr, tid as u32).is_err() {
            clear_tid_words(&words[..i]);
            return false;
        }
    }
    true
}

/// Undo [`write_tid_words`]: a `clone` that failed must not leave a word naming
/// a thread that does not exist.
fn clear_tid_words(words: &[u64]) {
    for addr in words.iter().filter(|addr| **addr != 0) {
        let _ = HostMem.write_u32(*addr, 0);
    }
}

/// Create the guest thread a `clone` asked for, and return the value the guest
/// should see in x0.
///
/// Runs in the syscall trampoline, which is ordinary context: that is the whole
/// point, because `pthread_create` is not async-signal-safe.
pub(crate) fn create_thread(start: Box<ChildStart>) -> u64 {
    let mut start = start;
    let stub = match runtime().thread_stub() {
        Ok(stub) => stub,
        Err(e) => {
            eprintln!("error: guest thread: {e}");
            drop(unsafe { Box::from_raw(start.regs as *mut [u64; THREAD_REGS]) });
            return errno(LINUX_ENOMEM);
        }
    };
    start.stub = stub;
    let (tid, parent_tid, child_tid, regs) =
        (start.tid, start.op.parent_tid, start.op.child_tid, start.regs);
    // Both tid words are written here, in the parent, before the thread exists:
    // Linux writes them before `clone` returns, so a guest that reads either one
    // straight after the call sees the tid. A child that wrote its own would
    // race that read, and lose it whenever the parent got there first.
    //
    // Linux ignores a failed `put_user` on the parent's word and returns the tid
    // anyway; cold reports `EFAULT` for either, because a guest that asked for a
    // word to be written and did not get it should be told.
    if !write_tid_words(child_tid, parent_tid, tid) {
        drop(unsafe { Box::from_raw(regs as *mut [u64; THREAD_REGS]) });
        return errno(LINUX_EFAULT);
    }
    let arg = Box::into_raw(start);
    // SAFETY: the box is leaked for the child, which takes ownership of it in
    // `child_entry` and drops it there.
    match unsafe { sys::spawn_host_thread(child_entry, arg as *mut c_void) } {
        Ok(handle) => {
            runtime().threads.insert(tid, handle);
            tid
        }
        Err(e) => {
            // The box never reached the child, so reclaim it, and undo the tids
            // the guest would otherwise read as a thread that never started.
            drop(unsafe { Box::from_raw(arg) });
            drop(unsafe { Box::from_raw(regs as *mut [u64; THREAD_REGS]) });
            clear_tid_words(&[child_tid, parent_tid]);
            guest_errno(e)
        }
    }
}

/// Clear this thread's `clear_child_tid` word and wake whoever is waiting on it,
/// which is what `pthread_join` does.
///
/// The write and the wake are one step, not two: a joiner that saw the zero and
/// then slept would never be woken, so the wake has to happen after the store
/// and before anything else can observe it. Both are under the runtime lock,
/// which is the same lock `FUTEX_WAIT` checks the word under.
pub(crate) fn clear_tid_on_exit() {
    let addr = with_thread(|t| t.clear_tid);
    if addr != 0 {
        let _ = HostMem.write_u32(addr, 0);
        runtime().futex.wake(addr, 1, FUTEX_BITSET_MATCH_ANY);
    }
}

/// Wait for every guest thread the main thread left behind.
///
/// A guest whose main thread calls `exit` rather than `exit_group` keeps running
/// until its last thread exits, so the loader cannot print the report yet. A
/// thread blocked in a host call keeps the loader waiting, which is what Linux
/// does too.
pub(crate) fn join_guest_threads() {
    loop {
        let next = {
            let mut rt = runtime();
            let tid = rt.threads.keys().next().copied();
            tid.map(|tid| rt.threads.remove(&tid).expect("tid from the same map"))
        };
        let Some(handle) = next else {
            return;
        };
        sys::join_host_thread(handle);
    }
}

/// The child's thread pointer: `CLONE_SETTLS`'s argument, or `None` to inherit
/// the parent's, which is what a bare `clone` means.
///
/// `Some(0)` is a real request for a pointer of zero — Linux honours it, and the
/// child then faults on its first TLS access — so this cannot be a sentinel.
pub(crate) fn child_tls(flags: u64, tls: u64) -> Option<u64> {
    (flags & LINUX_CLONE_SETTLS != 0).then_some(tls)
}

/// Whether `clone`'s flags describe a thread cold can create.
///
/// A thread shares the address space and the signal handlers, so those are
/// required. Everything outside [`CLONE_SUPPORTED`] is refused rather than
/// ignored: a guest asking for a namespace or a tracer must get `ENOSYS`, not a
/// thread that pretends to be one.
pub(crate) fn clone_flags_ok(flags: u64) -> bool {
    let thread = LINUX_CLONE_VM | LINUX_CLONE_THREAD | LINUX_CLONE_SIGHAND;
    flags & thread == thread && flags & !CLONE_SUPPORTED == 0
}

impl Process {
    /// `fork`/`vfork`: a second process.
    ///
    /// Refused for a multithreaded guest: `fork` copies only the calling thread,
    /// so the child would inherit a runtime lock another thread held and
    /// deadlock on its first syscall. Linux answers this with `pthread_atfork`.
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
        // `CLONE_THREAD` and `CLONE_SIGHAND` both imply a shared address space,
        // so asking for either without `CLONE_VM` is a contradiction rather than
        // a process. Linux answers `EINVAL`; so does cold.
        if flags & (LINUX_CLONE_THREAD | LINUX_CLONE_SIGHAND) != 0 && flags & LINUX_CLONE_VM == 0 {
            return SysResult::Value(errno(LINUX_EINVAL));
        }
        // aarch64 has no `fork` syscall: glibc's `_Fork` is `clone(SIGCHLD, 0)`,
        // so a `clone` without `CLONE_VM` is a new process. `vfork` sets
        // `CLONE_VM` but also `CLONE_VFORK`, and is answered as `fork` too —
        // POSIX requires its child to `_exit` or `exec` before touching memory,
        // so a private copy is a superset of what it asked for.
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
            // The interpreter has no signal handler to leave and no way to run
            // two harts, so threads are the native engine's alone for now.
            return SysResult::Value(errno(LINUX_ENOSYS));
        }
        SysResult::Clone(CloneOp {
            sp,
            parent_tid: if flags & LINUX_CLONE_PARENT_SETTID != 0 { parent_tid } else { 0 },
            child_tid: if flags & LINUX_CLONE_CHILD_SETTID != 0 { child_tid } else { 0 },
            clear_tid: if flags & LINUX_CLONE_CHILD_CLEARTID != 0 { child_tid } else { 0 },
            sig_blocked: thread.sig_blocked,
            tls: child_tls(flags, tls),
        })
    }

    /// `clone3`: the same thread, described by a `struct clone_args`.
    ///
    /// glibc prefers this over `clone` when the kernel has it, so refusing it
    /// would mean relying on the guest's `ENOSYS` fallback.
    pub(crate) fn clone3_thread(&mut self, thread: &Thread, args: u64, size: u64, mem: &mut dyn Mem) -> SysResult {
        // Linux accepts 64..=PAGE_SIZE and returns `E2BIG` above that; cold
        // refuses anything past the struct it knows, because a larger one may
        // carry a field it would silently ignore.
        if !(CLONE_ARGS_MIN..=CLONE_ARGS_SIZE).contains(&size) {
            return SysResult::Value(errno(LINUX_EINVAL));
        }
        // Checked: `args` comes from the guest, and a value near `u64::MAX`
        // would otherwise panic inside the trap handler.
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
        // `clone3` names the base of the stack and its size; `clone` names the
        // top, so the child's sp is base + size.
        let sp = match stack.checked_add(stack_size) {
            Some(sp) => sp,
            None => return SysResult::Value(errno(LINUX_EINVAL)),
        };
        self.clone_thread(thread, flags, sp, parent_tid, child_tid, tls)
    }
}
