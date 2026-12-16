//! Runtime unit tests; they reach submodules via `super::*`, hence the `pub(crate)` items.

use super::*;
use crate::rtld::dlfcn;

/// The trap immediate *is* the `dlfcn` table index — enum, `ALL` and decoder must agree, else the hook call traps into "not a brk".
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

/// The global's constructor seeds the standard three, which is what lets the
/// table have no "seeded yet" flag: every `Process` behind `RUNTIME` comes
/// from here, so the table is always seeded.
#[test]
fn the_runtime_is_seeded_when_it_is_built() {
    let rt = Process::seeded();
    assert_eq!(rt.fds.len(), 3);
    for guest in 0..3 {
        assert!(rt.fds[guest].is_some(), "guest fd {guest} is unset");
    }
}

/// The runtime handover keeps guest state (a resolver may have opened fds/brk'd before `run_guest`); wholesale replace would re-seed 0/1/2 on top of copies.
#[test]
fn starting_the_runtime_keeps_the_state_the_guest_already_had() {
    let mut live = Process::seeded();
    // A descriptor the guest opened, past the standard three.
    live.fds.push(Some(Fd::Host(HostFd::new(7, false))));
    live.heap_base = 0x1000;
    live.heap_brk = 0x2000;

    let fresh = Process::new(
        Vec::new(),
        Scope::default(),
        Vec::new(),
        PathBuf::new(),
        0x40,
        0,
        FsView::Legacy(FsRoot::new(FsMode::Passthrough, b"/")),
    );
    live.start(fresh);

    // The standard three and the guest's own descriptor both survive, and
    // nothing was seeded a second time.
    assert_eq!(live.fds.len(), 4);
    assert_eq!(live.host_fd(3), Some(7));
    assert_eq!(live.heap_base, 0x1000);
    assert_eq!(live.heap_brk, 0x2000);
    // And the loader's own state did come from `fresh`.
    assert_eq!(live.tp, 0x40);
}

/// A zeroed buffer stands in for the interrupted context: `uc_get` and
/// `uc_set` are plain pointer arithmetic, so nothing here needs a real
/// signal to have arrived.
fn fake_context() -> [u8; sys::ucontext::UC_CPSR + 8] {
    [0u8; sys::ucontext::UC_CPSR + 8]
}

/// A runtime with a handler installed for `sig`, and a restorer stub.
fn with_handler(sig: u64, flags: u64) -> Process {
    let mut rt = Process::seeded();
    rt.sig_restorer = 0x1234;
    rt.sigactions[sig as usize] = Some(GuestSigaction {
        handler: 0xbeef_0000,
        flags,
        restorer: 0,
        mask: 0,
    });
    rt
}

/// The lowest waiting signal wins, and taking it clears only that bit.
#[test]
fn the_lowest_pending_signal_is_the_one_taken() {
    // SIGUSR1 is 10 and SIGUSR2 is 12 on Linux aarch64.
    let mut rt = Process::seeded();
    let mut thread = Thread::new();
    thread.sig_pending = (1 << 10) | (1 << 12);
    assert_eq!(rt.take_pending(&mut thread), Some(10));
    assert_eq!(rt.take_pending(&mut thread), Some(12));
    assert_eq!(rt.take_pending(&mut thread), None);
}

/// A blocked signal stays pending rather than being taken or dropped: that
/// is what makes `rt_sigprocmask` able to hand it back later.
#[test]
fn a_blocked_signal_is_held_rather_than_taken() {
    let mut rt = Process::seeded();
    let mut thread = Thread::new();
    thread.sig_pending = (1 << 10) | (1 << 12);
    thread.sig_blocked = 1 << 10;
    assert_eq!(rt.take_pending(&mut thread), Some(12));
    assert_eq!(rt.take_pending(&mut thread), None);
    assert_eq!(thread.sig_pending, 1 << 10);
}

/// `SIG_BLOCK` adds, `SIG_UNBLOCK` removes, `SIG_SETMASK` replaces, and
/// `SIGTRAP` never survives any of them: it is cold's syscall trap, so a
/// guest that blocked it would hang on its own next `brk`.
#[test]
fn sigprocmask_arithmetic_keeps_the_trap_unblockable() {
    let mut rt = Process::seeded();
    let mut thread = Thread::new();
    let mut mem = HostMem;
    let set = mem.alloc(8).unwrap();
    let old = mem.alloc(8).unwrap();

    mem.write_u64(set, 1 << 10).unwrap();
    assert!(matches!(
        rt.sigprocmask(&mut thread, LINUX_SIG_BLOCK, set, old, 8, &mut mem),
        SysResult::Value(0)
    ));
    assert_eq!(thread.sig_blocked, 1 << 10);
    // `oldset` is the mask from before the change.
    assert_eq!(mem.read_u64(old).unwrap(), 0);

    assert!(matches!(
        rt.sigprocmask(&mut thread, LINUX_SIG_UNBLOCK, set, 0, 8, &mut mem),
        SysResult::Value(0)
    ));
    assert_eq!(thread.sig_blocked, 0);

    // `SIG_SETMASK` replaces, and the trap is dropped from what it asked for.
    mem.write_u64(set, (1 << 12) | (1 << LINUX_SIGTRAP))
        .unwrap();
    assert!(matches!(
        rt.sigprocmask(&mut thread, LINUX_SIG_SETMASK, set, 0, 8, &mut mem),
        SysResult::Value(0)
    ));
    assert_eq!(thread.sig_blocked, 1 << 12);

    // An unknown `how` is `EINVAL` and leaves the mask alone.
    assert!(matches!(
        rt.sigprocmask(&mut thread, 7, set, 0, 8, &mut mem),
        SysResult::Value(v) if v == errno(LINUX_EINVAL)
    ));
    assert_eq!(thread.sig_blocked, 1 << 12);
}

/// The frame `deliver` builds is the frame `sigreturn` reads back, so the
/// two have to agree on every offset. This pins the layout: a field moved
/// without the other side moving fails here rather than in a guest.
#[test]
fn a_handler_frame_round_trips_through_sigreturn() {
    let mut rt = with_handler(10, 0);
    let mut thread = Thread::new();
    let mut mem = HostMem;
    let stack = mem.alloc(4096).unwrap();
    let sp = stack + 4096;
    let mut uc = fake_context();
    let ucp = uc.as_mut_ptr() as *mut c_void;
    for i in 0..31 {
        sys::uc_set(ucp, sys::ucontext::UC_X0 + 8 * i, 0x1000 + i as u64);
    }
    sys::uc_set(ucp, sys::ucontext::UC_SP, sp);
    sys::uc_set(ucp, sys::ucontext::UC_PC, 0xdead_0000);
    sys::uc_set(ucp, sys::ucontext::UC_CPSR, 0x4000_0000);

    assert!(rt.deliver(&mut thread, 10, &mut UcontextRegs::new(ucp), &mut mem));

    // The guest resumes *at* the handler, with the signal in x0 and the
    // restorer in lr, on a frame below the interrupted sp.
    assert_eq!(sys::uc_get(ucp, sys::ucontext::UC_PC), 0xbeef_0000);
    assert_eq!(sys::uc_get(ucp, sys::ucontext::UC_X0), 10);
    assert_eq!(sys::uc_get(ucp, sys::ucontext::UC_LR), 0x1234);
    let frame = sys::uc_get(ucp, sys::ucontext::UC_SP);
    assert_eq!(frame, (sp - SIGFRAME_SIZE) & !(SIGFRAME_ALIGN - 1));
    // The signal is blocked for the handler's duration.
    assert_eq!(thread.sig_blocked, 1 << 10);

    // `rt_sigreturn` puts every register back, condition flags included.
    assert!(rt.sigreturn(&mut thread, &mut UcontextRegs::new(ucp), &mut mem));
    for i in 0..31 {
        assert_eq!(
            sys::uc_get(ucp, sys::ucontext::UC_X0 + 8 * i),
            0x1000 + i as u64
        );
    }
    assert_eq!(sys::uc_get(ucp, sys::ucontext::UC_SP), sp);
    assert_eq!(sys::uc_get(ucp, sys::ucontext::UC_PC), 0xdead_0000);
    assert_eq!(sys::uc_get(ucp, sys::ucontext::UC_CPSR), 0x4000_0000);
    assert_eq!(thread.sig_blocked, 0);
    assert_eq!(thread.sig_frame, 0);
}

/// Nested handler frames must chain: the inner `rt_sigreturn` must leave the outer frame live.
#[test]
fn a_nested_handler_returns_to_the_outer_one() {
    let mut rt = with_handler(10, 0);
    rt.sigactions[12] = Some(GuestSigaction {
        handler: 0xbeef_1000,
        flags: 0,
        restorer: 0,
        mask: 0,
    });
    let mut thread = Thread::new();
    let mut mem = HostMem;
    let stack = mem.alloc(4096).unwrap();
    let mut uc = fake_context();
    let ucp = uc.as_mut_ptr() as *mut c_void;
    sys::uc_set(ucp, sys::ucontext::UC_SP, stack + 4096);
    sys::uc_set(ucp, sys::ucontext::UC_PC, 0xdead_0000);

    assert!(rt.deliver(&mut thread, 10, &mut UcontextRegs::new(ucp), &mut mem));
    let outer = sys::uc_get(ucp, sys::ucontext::UC_SP);
    // The guest is now running the outer handler, on its own frame.
    assert_eq!(sys::uc_get(ucp, sys::ucontext::UC_PC), 0xbeef_0000);

    assert!(rt.deliver(&mut thread, 12, &mut UcontextRegs::new(ucp), &mut mem));
    let inner = sys::uc_get(ucp, sys::ucontext::UC_SP);
    assert!(
        inner < outer,
        "the inner frame must sit below the outer one"
    );
    assert_eq!(sys::uc_get(ucp, sys::ucontext::UC_PC), 0xbeef_1000);

    // The inner handler returns to the outer one, not to the interrupted guest.
    assert!(rt.sigreturn(&mut thread, &mut UcontextRegs::new(ucp), &mut mem));
    assert_eq!(sys::uc_get(ucp, sys::ucontext::UC_PC), 0xbeef_0000);
    assert_eq!(sys::uc_get(ucp, sys::ucontext::UC_SP), outer);
    assert_eq!(thread.sig_frame, outer);

    // And the outer one returns to the guest.
    assert!(rt.sigreturn(&mut thread, &mut UcontextRegs::new(ucp), &mut mem));
    assert_eq!(sys::uc_get(ucp, sys::ucontext::UC_PC), 0xdead_0000);
    assert_eq!(sys::uc_get(ucp, sys::ucontext::UC_SP), stack + 4096);
    assert_eq!(thread.sig_frame, 0);
}

/// `SA_SIGINFO` puts the `siginfo_t` and the `ucontext` in x1 and x2, and
/// the `siginfo_t` names the signal that arrived.
#[test]
fn a_siginfo_handler_gets_the_signal_in_x1() {
    let mut rt = with_handler(12, LINUX_SA_SIGINFO);
    let mut thread = Thread::new();
    let mut mem = HostMem;
    let stack = mem.alloc(4096).unwrap();
    let mut uc = fake_context();
    let ucp = uc.as_mut_ptr() as *mut c_void;
    sys::uc_set(ucp, sys::ucontext::UC_SP, stack + 4096);

    assert!(rt.deliver(&mut thread, 12, &mut UcontextRegs::new(ucp), &mut mem));

    let info = sys::uc_get(ucp, sys::ucontext::UC_X0 + 8);
    let ucontext = sys::uc_get(ucp, sys::ucontext::UC_X0 + 16);
    assert_eq!(info, sys::uc_get(ucp, sys::ucontext::UC_SP) + SIGFRAME_INFO);
    assert_eq!(
        ucontext,
        sys::uc_get(ucp, sys::ucontext::UC_SP) + SIGFRAME_UCONTEXT
    );
    assert_eq!(mem.read_u32(info).unwrap(), 12);
    assert_eq!(mem.read_u32(info + SIGINFO_CODE).unwrap(), LINUX_SI_USER);
}

/// `siginfo_t` is `{ signo, errno, code, ... }` so `si_code` is word 3; pinned with literals (`SI_USER` = 0 would hide a wrong offset).
#[test]
fn the_siginfo_layout_is_the_kernels() {
    assert_eq!(SIGINFO_SIGNO, 0);
    assert_eq!(SIGINFO_CODE, 8);
}

/// `SA_NODEFER` leaves the signal unblocked inside its own handler, so a
/// handler that re-raises itself recurses instead of being held.
#[test]
fn sa_nodefer_leaves_the_signal_unblocked_inside_the_handler() {
    let mut rt = with_handler(10, LINUX_SA_NODEFER);
    let mut thread = Thread::new();
    let mut mem = HostMem;
    let stack = mem.alloc(4096).unwrap();
    let mut uc = fake_context();
    let ucp = uc.as_mut_ptr() as *mut c_void;
    sys::uc_set(ucp, sys::ucontext::UC_SP, stack + 4096);

    assert!(rt.deliver(&mut thread, 10, &mut UcontextRegs::new(ucp), &mut mem));
    assert_eq!(thread.sig_blocked, 0);
}

/// A guest that sets sp below the frame size gets a failed mapping check,
/// not a panic on the subtraction: `deliver` runs inside a signal handler.
#[test]
fn a_frame_below_a_low_stack_pointer_fails_rather_than_panicking() {
    let mut rt = with_handler(10, 0);
    let mut thread = Thread::new();
    let mut mem = HostMem;
    let mut uc = fake_context();
    let ucp = uc.as_mut_ptr() as *mut c_void;
    sys::uc_set(ucp, sys::ucontext::UC_SP, 0x100);

    assert!(!rt.deliver(&mut thread, 10, &mut UcontextRegs::new(ucp), &mut mem));
}

/// `rt_sigaction` uses the *kernel* sigaction, not glibc's (mask second, flags at 136) — reading glibc's layout silently zeroes every `sa_flags` bit; offsets pinned with literals.
#[test]
fn sigaction_reads_the_kernel_layout_and_writes_it_back() {
    // Measured from glibc's own `__libc_sigaction`, which builds this struct
    // on its stack before trapping: handler at 0, flags at 8, restorer at
    // 16, mask at 24.
    const HANDLER: u64 = 0;
    const FLAGS: u64 = 8;
    const RESTORER: u64 = 16;
    const MASK: u64 = 24;

    let mut rt = Process::seeded();
    let mut mem = HostMem;
    let act = mem.alloc(SIGACTION_SIZE).unwrap();
    let oldact = mem.alloc(SIGACTION_SIZE).unwrap();
    let mut bytes = [0u8; SIGACTION_SIZE];
    // `SIG_IGN`, because a real handler needs a native engine to enter it and
    // this runtime has no image.
    bytes[HANDLER as usize..][..8].copy_from_slice(&1u64.to_le_bytes());
    bytes[FLAGS as usize..][..8].copy_from_slice(&LINUX_SA_SIGINFO.to_le_bytes());
    bytes[RESTORER as usize..][..8].copy_from_slice(&0x1234u64.to_le_bytes());
    bytes[MASK as usize..][..8].copy_from_slice(&(1u64 << 10).to_le_bytes());
    mem.copy_to(act, &bytes).unwrap();

    assert!(matches!(
        rt.sigaction(12, act, oldact, 8, &mut mem),
        SysResult::Value(0)
    ));
    let stored = rt.sigactions[12].unwrap();
    assert_eq!(stored.handler, 1);
    assert_eq!(stored.flags, LINUX_SA_SIGINFO);
    assert_eq!(stored.restorer, 0x1234);
    assert_eq!(stored.mask, 1 << 10);

    // `oldact` comes back in the same layout, so a guest can save and
    // restore an action.
    assert_eq!(mem.read_u64(oldact + HANDLER).unwrap(), 0);
    assert_eq!(mem.read_u64(oldact + FLAGS).unwrap(), 0);
    assert!(matches!(
        rt.sigaction(12, 0, oldact, 8, &mut mem),
        SysResult::Value(0)
    ));
    assert_eq!(mem.read_u64(oldact + HANDLER).unwrap(), 1);
    assert_eq!(mem.read_u64(oldact + FLAGS).unwrap(), LINUX_SA_SIGINFO);
    assert_eq!(mem.read_u64(oldact + RESTORER).unwrap(), 0x1234);
    assert_eq!(mem.read_u64(oldact + MASK).unwrap(), 1 << 10);

    // The syscall ABI is the kernel's 32-byte sigaction, not glibc's 152-byte one — writing 152 bytes smashed the caller's frame (a NULL lock word right after `sigaction`). Pin that the bytes past the kernel struct stay untouched.
    mem.copy_to(oldact, &[0xAAu8; SIGACTION_SIZE]).unwrap();
    assert!(matches!(
        rt.sigaction(12, 0, oldact, 8, &mut mem),
        SysResult::Value(0)
    ));
    let tail = mem.bytes(oldact + 32, SIGACTION_SIZE - 32).unwrap();
    assert!(tail.iter().all(|&b| b == 0xAA));
}

/// `SysResult::Blocking` exists because the `runtime()` guard is a statement temporary — a second thread must be able to syscall while this one blocks in `read` (it deadlocked before).
#[test]
fn a_blocking_syscall_hands_back_an_op_instead_of_performing_it() {
    let mut mem = HostMem;
    let buf = mem.alloc(16).unwrap();
    let op = with_thread(|thread| {
        runtime().translate(thread, LINUX_SYS_READ, [0, buf, 16, 0, 0, 0], &mut mem)
    });
    let SysResult::Blocking(BlockingOp::Read {
        host,
        buf: got,
        len,
    }) = op
    else {
        panic!("read did not hand back a blocking op");
    };
    assert_eq!(got, buf, "the op names the guest buffer");
    assert_eq!(len, 16);
    assert!(host >= 0, "the op names a host descriptor");
    // Nothing was read, and the lock is free. Both follow from `translate`
    // having returned rather than performed.
    assert!(!lock_held(), "the runtime lock is still held");
}

/// `mremap` is a pure cold-side move: grow maps a fresh range, copies the old contents,
/// unmaps the old range; shrink stays in place; the malformed calls answer Linux's errnos.
#[test]
fn mremap_moves_shrinks_and_validates_like_linux() {
    let mut mem = HostMem;
    let page = mem.guest_page_size() as usize;
    let old = mem
        .map_guest(
            0,
            2 * page,
            crate::mem::PROT_READ | PROT_WRITE,
            MAP_ANONYMOUS | crate::mem::MAP_PRIVATE,
        )
        .unwrap();
    let pattern: Vec<u8> = (0..2 * page).map(|i| (i % 251) as u8).collect();
    mem.copy_to(old, &pattern).unwrap();
    let mremap = |mem: &mut HostMem, a: [u64; 6]| {
        with_thread(|thread| runtime().translate(thread, LINUX_SYS_MREMAP, a, mem))
    };
    let value = |r: SysResult| match r {
        SysResult::Value(v) => v,
        _ => panic!("mremap did not return a value"),
    };

    // Grow with MREMAP_MAYMOVE: a new range, same contents, the old one gone.
    let new = value(mremap(
        &mut mem,
        [old, 2 * page as u64, 4 * page as u64, MREMAP_MAYMOVE, 0, 0],
    ));
    assert_ne!(new, old, "MAYMOVE picked a fresh range");
    assert!(
        mem.contains(new, 4 * page as u64),
        "the new range is mapped"
    );
    assert!(
        !mem.contains(old, 2 * page as u64),
        "the old range is unmapped"
    );
    assert_eq!(
        mem.bytes(new, 2 * page).unwrap(),
        &pattern[..],
        "the contents moved"
    );
    // The grown tail reads as zeros.
    assert!(mem
        .bytes(new + 2 * page as u64, 2 * page)
        .unwrap()
        .iter()
        .all(|&b| b == 0));

    // Shrink in place: same address, the tail unmapped.
    let shrunk = value(mremap(
        &mut mem,
        [new, 4 * page as u64, page as u64, 0, 0, 0],
    ));
    assert_eq!(shrunk, new);
    assert!(mem.contains(new, page as u64));
    assert!(!mem.contains(new + page as u64, 3 * page as u64));

    // A zero new size is a munmap.
    assert_eq!(
        value(mremap(
            &mut mem,
            [new, page as u64, 0, MREMAP_MAYMOVE, 0, 0]
        )),
        0
    );
    assert!(!mem.contains(new, page as u64));

    // The old range must be mapped and the addresses page-aligned; the flags must be known,
    // and MREMAP_FIXED needs MREMAP_MAYMOVE — `EFAULT`/`EINVAL` as on Linux.
    let unmapped = mem.alloc(page).unwrap();
    mem.unmap_guest(unmapped, page).unwrap();
    assert_eq!(
        value(mremap(
            &mut mem,
            [unmapped, page as u64, page as u64, MREMAP_MAYMOVE, 0, 0]
        )),
        errno(LINUX_EFAULT),
        "an old range that was never mapped faults"
    );
    let base = mem
        .map_guest(
            0,
            2 * page,
            crate::mem::PROT_READ | PROT_WRITE,
            MAP_ANONYMOUS | crate::mem::MAP_PRIVATE,
        )
        .unwrap();
    assert_eq!(
        value(mremap(
            &mut mem,
            [base + 1, page as u64, page as u64, MREMAP_MAYMOVE, 0, 0]
        )),
        errno(LINUX_EINVAL),
        "an unaligned old address is refused"
    );
    assert_eq!(
        value(mremap(
            &mut mem,
            [base, page as u64, 2 * page as u64, 0, 0, 0]
        )),
        errno(LINUX_EINVAL),
        "growing without MAYMOVE into the mapped neighbour refuses"
    );
    assert_eq!(
        value(mremap(
            &mut mem,
            [base, page as u64, 2 * page as u64, MREMAP_FIXED, 0x20000, 0]
        )),
        errno(LINUX_EINVAL),
        "FIXED without MAYMOVE is refused"
    );
    assert_eq!(
        value(mremap(
            &mut mem,
            [base, page as u64, 2 * page as u64, 8, 0, 0]
        )),
        errno(LINUX_EINVAL),
        "unknown flag bits are refused"
    );
}

/// The restorer stub with no handler running is a guest bug, and the caller
/// is told so rather than restoring from address 0.
#[test]
fn sigreturn_without_a_frame_is_refused() {
    let mut rt = Process::seeded();
    let mut thread = Thread::new();
    let mut mem = HostMem;
    let mut uc = fake_context();
    let ucp = uc.as_mut_ptr() as *mut c_void;
    assert!(!rt.sigreturn(&mut thread, &mut UcontextRegs::new(ucp), &mut mem));
}

/// A no-handler signal: `deliver_pending` reports instead of jumping (`siglongjmp` runs no destructors; jumping inside `with_thread` would poison the borrow) — process exits `128 + signal`.
#[test]
fn a_signal_with_no_handler_is_reported_and_leaves_the_thread_state_usable() {
    let mut uc = fake_context();
    let ucp = uc.as_mut_ptr() as *mut c_void;
    with_thread(|thread| thread.sig_pending = 1 << 10);
    assert_eq!(deliver_pending(ucp), Err(10));
    assert!(
        try_with_thread(|_| ()).is_some(),
        "the thread state outlived the delivery"
    );
}

/// A futex deadline past the end of `Instant`'s range is unreachable, so it
/// waits for the wake like no timeout at all. `Instant + Duration` panics on
/// the overflow, and the duration is the guest's.
#[test]
fn a_futex_deadline_past_the_end_of_instants_range_waits_for_the_wake() {
    assert_eq!(futex_deadline(None), None);
    assert_eq!(futex_deadline(Some(Duration::MAX)), None);
    assert!(futex_deadline(Some(Duration::from_secs(1))).is_some());
}

/// A thread-local starts as the main thread, because that is the thread that
/// exists before any `clone`. `set_tid_address` has always reported 1, and
/// `gettid` now agrees with it.
#[test]
fn a_fresh_thread_is_the_main_thread() {
    let thread = Thread::new();
    assert!(thread.is_main());
    assert_eq!(thread.clear_tid, 0);
    // Linux guarantees the main thread's tid *is* the process id, and guests
    // use that equality to tell whether they are the main thread.
    assert_eq!(thread.tid(), sys::pid());
}

/// Tids are handed out from 2, so `clone`'s return value, `gettid` and
/// `tgkill`'s target all name the same thread — and none of them collides
/// with the main thread's, which is the process id.
#[test]
fn guest_tids_start_after_the_main_thread() {
    let mut rt = Process::empty();
    assert_eq!(rt.take_tid(), FIRST_CLONE_TID);
    assert_eq!(rt.take_tid(), FIRST_CLONE_TID + 1);
    assert_ne!(FIRST_CLONE_TID, sys::pid());
}

/// The pid is skipped wherever it falls in the sequence, not just when it is
/// the next number: a worker whose tid *is* the pid would be unreachable,
/// because `tgkill` and `Thread::tid` both read that number as the main thread.
#[test]
fn a_cloned_tid_never_collides_with_the_process_id() {
    let mut rt = Process::empty();
    rt.next_tid = sys::pid();
    assert_eq!(rt.take_tid(), sys::pid() + 1);
    assert_eq!(rt.take_tid(), sys::pid() + 2);
}

/// `clone` refuses anything that is not a thread. A `fork` would need a
/// second address space, which cold does not have, so it is `ENOSYS` rather
/// than a half-implemented process.
#[test]
fn clone_refuses_anything_but_a_thread() {
    /// A namespace flag cold does not implement.
    const LINUX_CLONE_NEWPID: u64 = 0x2000_0000;
    let thread_flags = LINUX_CLONE_VM | LINUX_CLONE_THREAD | LINUX_CLONE_SIGHAND;
    assert!(clone_flags_ok(thread_flags));
    // glibc's and musl's real `pthread_create` flags, which must pass.
    assert!(clone_flags_ok(
        thread_flags
            | LINUX_CLONE_PARENT_SETTID
            | LINUX_CLONE_CHILD_SETTID
            | LINUX_CLONE_CHILD_CLEARTID
    ));
    // No `CLONE_VM`: that is `fork`.
    assert!(!clone_flags_ok(LINUX_CLONE_THREAD | LINUX_CLONE_SIGHAND));
    // No `CLONE_THREAD`: a separate process.
    assert!(!clone_flags_ok(LINUX_CLONE_VM | LINUX_CLONE_SIGHAND));
    // `CLONE_VFORK` suspends the parent until the child execs.
    assert!(!clone_flags_ok(thread_flags | LINUX_CLONE_VFORK));
    // A namespace or a tracer is not a thread, and must not be silently
    // ignored: a guest asking for `CLONE_NEWPID` would believe it got one.
    assert!(!clone_flags_ok(thread_flags | LINUX_CLONE_NEWPID));
    // `CLONE_THREAD` without `CLONE_SIGHAND` is not a thread on Linux either.
    assert!(!clone_flags_ok(LINUX_CLONE_VM | LINUX_CLONE_THREAD));

    // A thread with no stack of its own would run on the parent's.
    let mut rt = Process::empty();
    let thread = Thread::new();
    assert!(matches!(
        rt.clone_thread(&thread, thread_flags, 0, 0, 0, 0),
        SysResult::Value(v) if v == errno(LINUX_EINVAL)
    ));
    // A well-formed thread on a runtime with no guest: the interpreter has
    // no handler to leave, so threads are the native engine's alone.
    assert!(matches!(
        rt.clone_thread(&thread, thread_flags, 0x1000, 0, 0, 0),
        SysResult::Value(v) if v == errno(LINUX_ENOSYS)
    ));
}

/// `clone3` takes a size so the kernel can grow `struct clone_args`. A size
/// that does not cover the fields cold reads, or one larger than the struct
/// it knows, is `EINVAL` rather than a silent misread.
#[test]
fn clone3_refuses_a_size_it_cannot_read() {
    let mut rt = Process::empty();
    let thread = Thread::new();
    let mut mem = HostMem;
    let args = mem.alloc(CLONE_ARGS_SIZE as usize).unwrap();
    for size in [0, CLONE_ARGS_MIN - 1, CLONE_ARGS_SIZE + 1] {
        assert!(
            matches!(
                rt.clone3_thread(&thread, args, size, &mut mem),
                SysResult::Value(v) if v == errno(LINUX_EINVAL)
            ),
            "size {size} was accepted"
        );
    }
    // The boundaries themselves are accepted, and get as far as the engine
    // check — `ENOSYS` on an empty runtime, which is distinguishable from
    // `EINVAL`. Without this, a range that became empty would still pass.
    for size in [CLONE_ARGS_MIN, CLONE_ARGS_SIZE] {
        assert!(
            matches!(
                rt.clone3_thread(&thread, args, size, &mut mem),
                SysResult::Value(v) if v == errno(LINUX_ENOSYS)
            ),
            "size {size} was refused"
        );
    }
}

/// `stack + stack_size` comes from the guest, so it can wrap. Unchecked it
/// would panic inside the trap handler.
#[test]
fn clone3_refuses_a_stack_that_wraps() {
    let mut rt = Process::empty();
    let thread = Thread::new();
    let mut mem = HostMem;
    let args = mem.alloc(CLONE_ARGS_SIZE as usize).unwrap();
    mem.write_u64(args + CLONE_ARGS_FLAGS, LINUX_CLONE_VM | LINUX_CLONE_THREAD)
        .unwrap();
    mem.write_u64(args + CLONE_ARGS_STACK, u64::MAX - 8)
        .unwrap();
    mem.write_u64(args + CLONE_ARGS_STACK_SIZE, 0x1000).unwrap();
    assert!(matches!(
        rt.clone3_thread(&thread, args, CLONE_ARGS_SIZE, &mut mem),
        SysResult::Value(v) if v == errno(LINUX_EINVAL)
    ));
}

/// The trap immediate names the destination register, so the decoder must agree with `patch_code`; `rt == 31` (`xzr`) becomes a `nop`, so a guest-executed `brk #(BRK_TPIDR + 31)` must report as a guest trap, not a TP answer.
#[test]
fn every_tpidr_trap_names_a_real_register() {
    for rt in 0..31u16 {
        let imm = aarch64::BRK_TPIDR + rt;
        assert_eq!(tpidr_reg(imm), Some(rt as u32));
        assert_eq!(DlCall::from_imm(imm), None, "brk #{imm} is a dlfcn call");
    }
    for imm in [
        aarch64::BRK_TPIDR - 1,
        aarch64::BRK_TPIDR + 31,
        aarch64::BRK_TPIDR + 32,
        // glibc's `RSEQ_SIG`, which a guest's rseq abort handler contains.
        RSEQ_SIG_BRK_IMM,
    ] {
        assert_eq!(tpidr_reg(imm), None, "brk #{imm} named a register");
    }
}

/// The `msr` half of the TP trap: the immediate names the source register so the handler can read it.
#[test]
fn every_tpidr_set_trap_names_a_real_register() {
    for rt in 0..31u16 {
        let imm = aarch64::BRK_TPIDR_SET + rt;
        assert_eq!(tpidr_set_reg(imm), Some(rt as u32));
        assert_eq!(tpidr_reg(imm), None, "brk #{imm} is a read, not a write");
        assert_eq!(DlCall::from_imm(imm), None, "brk #{imm} is a dlfcn call");
    }
    for imm in [
        aarch64::BRK_TPIDR_SET - 1,
        aarch64::BRK_TPIDR_SET + 31,
        aarch64::BRK_TPIDR_SET + 32,
        RSEQ_SIG_BRK_IMM,
    ] {
        assert_eq!(tpidr_set_reg(imm), None, "brk #{imm} named a register");
    }
}

/// The main thread's `Thread` is a `const` thread-local and stores `None` for the process pointer; a `CLONE_SETTLS` child with `tls = 0` stores `Some(0)` — a real zero pointer, not the process's block.
#[test]
fn a_thread_pointer_of_zero_is_not_the_processs() {
    let mut rt = Process::empty();
    rt.tp = 0x7000;
    assert_eq!(thread_tp(&rt, &Thread::new()), 0x7000);
    let mut child = Thread::new();
    child.tp = Some(0);
    assert_eq!(thread_tp(&rt, &child), 0);
    child.tp = Some(0x9000);
    assert_eq!(thread_tp(&rt, &child), 0x9000);
}

/// `CLONE_SETTLS` is the only way a child gets a pointer of its own; without
/// it the child inherits the parent's. The argument is honoured even when it
/// is 0, which is the case a sentinel would get wrong.
#[test]
fn clone_settls_is_the_only_way_to_get_a_thread_pointer() {
    assert_eq!(child_tls(0, 0x9000), None);
    assert_eq!(child_tls(LINUX_CLONE_SETTLS, 0x9000), Some(0x9000));
    assert_eq!(child_tls(LINUX_CLONE_SETTLS, 0), Some(0));
}

/// Native stub: literal-pool load + tail call; `br`, not `blr` (blr sets x30, the shim restores it, a following `ret` would jump to itself).
#[test]
fn native_stub_tail_calls_the_shim_from_its_literal_pool() {
    let shim = 0x1234_5678_9abc_def0u64;
    let stub = aarch64::native_stub(shim);
    assert_eq!(stub.len(), aarch64::NATIVE_STUB_WORDS);
    // `ldr x16, [pc, #8]`: the literal is the two words after the branch.
    assert_eq!(stub[0], 0x5800_0050);
    assert_eq!(aarch64::brk_imm(stub[0]), None);
    // `br x16`.
    assert_eq!(stub[1], 0xD61F_0200);
    assert_eq!(stub[2], shim as u32);
    assert_eq!(stub[3], (shim >> 32) as u32);
}

/// `madvise` bypasses `Mem`, so it must be told what the guest owns — else a guest could `MADV_FREE` cold's own heap.
#[test]
fn madvise_only_reaches_the_guests_own_mappings() {
    let mut rt = Process::empty();
    let mut thread = Thread::new();
    let mut mem = HostMem;
    let page = mem.alloc(PAGE_SIZE as usize).unwrap();
    let args = |addr: u64, advice: u64| [addr, PAGE_SIZE, advice, 0, 0, 0];

    assert!(matches!(
        rt.translate(
            &mut thread,
            LINUX_SYS_MADVISE,
            args(page, LINUX_MADV_NORMAL),
            &mut mem
        ),
        SysResult::Value(0)
    ));

    // Unmapped again, so the registry no longer covers it: the advice must
    // not reach the host, and Linux answers `ENOMEM` for a range it does not
    // own.
    mem.unmap_guest(page, PAGE_SIZE as usize).unwrap();
    assert!(matches!(
        rt.translate(
            &mut thread,
            LINUX_SYS_MADVISE,
            args(page, LINUX_MADV_FREE),
            &mut mem
        ),
        SysResult::Value(v) if v == errno(LINUX_ENOMEM)
    ));
}

/// The lock depth follows the guard: a fault while the lock is held `siglongjmp`s past the
/// guard's drop, so the crash path reads the counter to know a report would deadlock.
#[test]
fn the_lock_depth_follows_the_guard() {
    assert!(!lock_held(), "nothing is held before the first guard");
    {
        let rt = runtime();
        assert!(lock_held(), "the guard is held");
        // Deref reaches the process, which is the point of the newtype.
        let _ = rt.exit_group;
    }
    assert!(!lock_held(), "and released with it");
}

/// The crash policy's lock-held branch has no guest that can reach it, so the test checks
/// the decision (the counter) rather than the handler.
#[test]
fn a_fault_while_holding_the_lock_is_not_reportable() {
    assert_eq!(sys::crash_exit(), sys::CrashExit::Report);
    let rt = runtime();
    assert_eq!(sys::crash_exit(), sys::CrashExit::LockHeld);
    drop(rt);
    assert_eq!(sys::crash_exit(), sys::CrashExit::Report);
}

/// `AT_EACCESS` == `AT_REMOVEDIR` == `0x200`, so the flag is per-syscall, not value-keyed (a value-keyed table would hand `unlinkat` `AT_EACCESS` and get `EINVAL`).
#[test]
fn the_at_flag_translation_is_per_syscall() {
    assert_eq!(
        host_at_flag(LINUX_AT_REMOVEDIR, LINUX_AT_REMOVEDIR, sys::AT_REMOVEDIR),
        Ok(sys::AT_REMOVEDIR)
    );
    assert_eq!(
        host_at_flag(
            LINUX_AT_SYMLINK_NOFOLLOW,
            LINUX_AT_SYMLINK_NOFOLLOW,
            sys::AT_SYMLINK_NOFOLLOW
        ),
        Ok(sys::AT_SYMLINK_NOFOLLOW)
    );
    // No flag at all is zero, not an error.
    assert_eq!(
        host_at_flag(0, LINUX_AT_REMOVEDIR, sys::AT_REMOVEDIR),
        Ok(0)
    );
    // A bit the syscall does not take is `EINVAL`.
    assert_eq!(
        host_at_flag(
            LINUX_AT_SYMLINK_NOFOLLOW,
            LINUX_AT_REMOVEDIR,
            sys::AT_REMOVEDIR
        ),
        Err(LINUX_EINVAL)
    );
    // The two Linux constants really do collide, which is why the caller names
    // the one its syscall takes.
    assert_eq!(0x200, LINUX_AT_REMOVEDIR);
}

/// The kernel reads fd/dirfd arguments as 32-bit ints, so a guest may pass
/// `AT_FDCWD` either sign- or zero-extended; both spellings must match.
#[test]
fn at_fdcwd_matches_both_32_bit_spellings() {
    assert!(is_at_fdcwd(-100i64 as u64));
    assert!(is_at_fdcwd(0xffff_ff9c));
    assert!(!is_at_fdcwd(3));
    assert!(!is_at_fdcwd(0));
}

/// `guest_duration` rejects a `tv_nsec` past a second rather than building a
/// `Duration` that silently carries into the seconds field.
#[test]
fn a_nanosecond_field_past_a_second_is_refused() {
    let mut mem = HostMem;
    let page = mem.alloc(16).expect("alloc");
    let mut ts = [0u8; 16];
    ts[8..].copy_from_slice(&1_000_000_000u64.to_le_bytes());
    mem.copy_to(page, &ts).expect("write");
    assert_eq!(guest_duration(&mem, page), Err(LINUX_EINVAL));

    ts[8..].copy_from_slice(&999_999_999u64.to_le_bytes());
    mem.copy_to(page, &ts).expect("write");
    assert_eq!(
        guest_duration(&mem, page),
        Ok(Duration::from_nanos(999_999_999))
    );
}

/// Linux's `struct statfs` is 120 bytes with `f_type` first; Darwin's is 2168
/// with the block counts in a different order. A field written at the wrong
/// offset is a wrong answer, not a crash, so pin the ones that matter.
#[test]
fn the_statfs_layout_is_linuxs() {
    let mut mem = HostMem;
    let page = mem.alloc(STATFS_SIZE).expect("alloc");
    let st = sys::DarwinStatFs {
        bsize: 4096,
        blocks: 100,
        bfree: 40,
        bavail: 30,
        files: 200,
        ffree: 150,
        fsid: [7, 8],
        namelen: 255,
    };
    assert!(matches!(
        write_statfs(&mut mem, page, &st),
        SysResult::Value(0)
    ));
    let out = mem.bytes(page, STATFS_SIZE).expect("read");
    let at = |o: usize| i64::from_le_bytes(out[o..o + 8].try_into().unwrap());
    assert_eq!(at(0), 0, "f_type is unknown");
    assert_eq!(at(8), 4096, "f_bsize");
    assert_eq!(at(16), 100, "f_blocks");
    assert_eq!(at(24), 40, "f_bfree");
    assert_eq!(at(32), 30, "f_bavail");
    assert_eq!(at(40), 200, "f_files");
    assert_eq!(at(48), 150, "f_ffree");
    assert_eq!(at(64), 255, "f_namelen");
    assert_eq!(at(72), 4096, "f_frsize");
    assert_eq!(i32::from_le_bytes(out[56..60].try_into().unwrap()), 7);
    assert_eq!(i32::from_le_bytes(out[60..64].try_into().unwrap()), 8);
}

/// `struct statx` is 256 bytes on asm-generic, and a field at the wrong offset is a wrong
/// answer, not a crash — same reason as the `statfs` test above.
#[test]
fn the_statx_layout_is_linuxs() {
    let mut mem = HostMem;
    let page = mem.alloc(STATX_SIZE).expect("alloc");
    let st = sys::DarwinStat {
        st_dev: 0x1_0203,
        st_mode: sys::S_IFREG | 0o644,
        st_nlink: 2,
        st_ino: 0x1122_3344_5566_7788,
        st_uid: 501,
        st_gid: 20,
        st_rdev: 0x5_0607,
        st_atimespec: sys::Timespec {
            tv_sec: 11,
            tv_nsec: 12,
        },
        st_mtimespec: sys::Timespec {
            tv_sec: 21,
            tv_nsec: 22,
        },
        st_ctimespec: sys::Timespec {
            tv_sec: 31,
            tv_nsec: 32,
        },
        st_birthtimespec: sys::Timespec {
            tv_sec: 41,
            tv_nsec: 42,
        },
        st_size: 4096,
        st_blocks: 8,
        st_blksize: 4096,
        st_flags: 0,
        st_gen: 0,
        st_lspare: 0,
        st_qspare: [0; 2],
    };
    assert!(matches!(
        write_statx(&mut mem, page, &st),
        SysResult::Value(0)
    ));
    let out = mem.bytes(page, STATX_SIZE).expect("read");
    let u32at = |o: usize| u32::from_le_bytes(out[o..o + 4].try_into().unwrap());
    let u64at = |o: usize| u64::from_le_bytes(out[o..o + 8].try_into().unwrap());
    assert_eq!(u32at(STATX_OFF_MASK), STATX_BASIC_STATS | STATX_BTIME);
    assert_eq!(u32at(STATX_OFF_BLKSIZE), 4096);
    assert_eq!(u32at(STATX_OFF_NLINK), 2);
    assert_eq!(u32at(STATX_OFF_UID), 501);
    assert_eq!(u32at(STATX_OFF_GID), 20);
    assert_eq!(
        u32::from(u16::from_le_bytes(
            out[STATX_OFF_MODE..STATX_OFF_MODE + 2].try_into().unwrap()
        )),
        u32::from(sys::S_IFREG | 0o644)
    );
    assert_eq!(u64at(STATX_OFF_INO), 0x1122_3344_5566_7788);
    assert_eq!(u64at(STATX_OFF_SIZE), 4096);
    assert_eq!(u64at(STATX_OFF_BLOCKS), 8);
    assert_eq!(u64at(STATX_OFF_ATIME), 11);
    assert_eq!(u32at(STATX_OFF_ATIME + 8), 12);
    assert_eq!(u64at(STATX_OFF_BTIME), 41);
    assert_eq!(u64at(STATX_OFF_CTIME), 31);
    assert_eq!(u64at(STATX_OFF_MTIME), 21);
    // `MKDEV`: major in bits 8..20, minor in 0..8 and 12..32.
    assert_eq!(u32at(STATX_OFF_DEV_MAJOR), gnu_dev_major(0x1_0203));
    assert_eq!(u32at(STATX_OFF_DEV_MINOR), gnu_dev_minor(0x1_0203));
    assert_eq!(u32at(STATX_OFF_RDEV_MAJOR), gnu_dev_major(0x5_0607));
    assert_eq!(u32at(STATX_OFF_RDEV_MINOR), gnu_dev_minor(0x5_0607));
}

/// `AT_NO_AUTOMOUNT` is accepted and dropped on this host (macOS has no automounts), and any
/// other unknown bit is still `EINVAL`.
#[test]
fn at_no_automount_is_accepted_and_dropped() {
    assert_eq!(
        host_at_flag(LINUX_AT_NO_AUTOMOUNT, LINUX_AT_SYMLINK_NOFOLLOW, 1),
        Ok(0)
    );
    assert_eq!(
        host_at_flag(
            LINUX_AT_NO_AUTOMOUNT | LINUX_AT_SYMLINK_NOFOLLOW,
            LINUX_AT_SYMLINK_NOFOLLOW,
            sys::AT_SYMLINK_NOFOLLOW
        ),
        Ok(sys::AT_SYMLINK_NOFOLLOW)
    );
    assert_eq!(
        host_at_flag(0x10000, LINUX_AT_SYMLINK_NOFOLLOW, 1),
        Err(LINUX_EINVAL)
    );
}

/// The flag bits, the `c_cc` indices and the baud rate all live at different places on the
/// two systems, so a pass-through would report wrong values. Pin the ones a terminal's
/// default settings actually use.
#[test]
fn the_termios_translation_maps_flags_cc_and_baud() {
    let mut t = sys::DarwinTermios {
        c_iflag: 0x100 | 0x200 | 0x4000,  // ICRNL | IXON | IUTF8
        c_oflag: 0x1 | 0x2,               // OPOST | ONLCR
        c_cflag: 0x300 | 0x800 | 0x30000, // CS8 | CREAD | CRTSCTS
        c_lflag: 0x80 | 0x100 | 0x8,      // ISIG | ICANON | ECHO
        c_cc: [0; sys::DARWIN_NCCS],
        c_ispeed: 9600,
        c_ospeed: 9600,
    };
    t.c_cc[8] = 3; // VINTR
    t.c_cc[16] = 1; // VMIN
    let out = linux_termios_bytes(&t);
    let u32at = |o: usize| u32::from_le_bytes(out[o..o + 4].try_into().unwrap());
    assert_eq!(
        u32at(TERMIOS_OFF_IFLAG),
        0x100 | 0x400 | 0x4000,
        "ICRNL IXON IUTF8"
    );
    assert_eq!(u32at(TERMIOS_OFF_OFLAG), 0x1 | 0x4, "OPOST ONLCR");
    assert_eq!(
        u32at(TERMIOS_OFF_CFLAG),
        0x30 | 0x80 | 0x8000_0000 | 0xd,
        "CS8 CREAD CRTSCTS B9600"
    );
    assert_eq!(
        u32at(TERMIOS_OFF_LFLAG),
        0x1 | 0x2 | 0x8,
        "ISIG ICANON ECHO"
    );
    assert_eq!(out[16], 0, "c_line: Darwin has none, so it stays zero");
    assert_eq!(out[TERMIOS_OFF_CC], 3, "VINTR");
    assert_eq!(out[TERMIOS_OFF_CC + 6], 1, "VMIN");
    // A rate neither side names reports as B0 rather than a made-up index.
    t.c_ospeed = 12345;
    let out = linux_termios_bytes(&t);
    let u32at = |o: usize| u32::from_le_bytes(out[o..o + 4].try_into().unwrap());
    assert_eq!(u32at(TERMIOS_OFF_CFLAG) & 0x100f, LINUX_B0);
}

/// `TCGETS` fills the kernel's 36-byte termios (glibc's 60-byte one is its translation); an overrun clobbered the caller's saved registers (the pty SIGSEGV). `TCGETS2`'s termios2 adds the two speed fields.
#[test]
fn the_termios_write_is_exactly_the_kernel_struct() {
    let t = sys::DarwinTermios {
        c_iflag: 0,
        c_oflag: 0,
        c_cflag: 0,
        c_lflag: 0,
        c_cc: [0; sys::DARWIN_NCCS],
        c_ispeed: 9600,
        c_ospeed: 9600,
    };
    assert_eq!(
        LINUX_TERMIOS_SIZE, 36,
        "asm-generic: 4 flags + c_line + NCCS=19"
    );
    let out = linux_termios_bytes(&t);
    assert_eq!(out.len(), LINUX_TERMIOS_SIZE);
    let out2 = linux_termios2_bytes(&t);
    assert_eq!(out2.len(), LINUX_TERMIOS2_SIZE);
    assert_eq!(&out2[..LINUX_TERMIOS_SIZE], &linux_termios_bytes(&t)[..]);
    let u32at = |o: usize| u32::from_le_bytes(out2[o..o + 4].try_into().unwrap());
    assert_eq!(u32at(TERMIOS2_OFF_ISPEED), 9600);
    assert_eq!(u32at(TERMIOS2_OFF_OSPEED), 9600);
}

/// Every number in the unsupported table has to be a real Linux syscall
/// number, and none of them may also be implemented: a duplicate would make the
/// arm unreachable and the table a lie.
#[test]
fn the_unsupported_table_is_disjoint_from_the_implemented_ones() {
    let mut seen = std::collections::HashSet::new();
    let mut names = std::collections::HashSet::new();
    let mut last = None;
    for &nr in UNSUPPORTED_SYSCALLS {
        let name = syscall_name(nr).unwrap_or("<not a kernel syscall>");
        assert!(seen.insert(nr), "{name} ({nr}) is listed twice");
        // A name at two numbers means one of them is wrong, and the numbers
        // stay ascending either way, so this is the only check that sees it.
        assert!(names.insert(name), "{name} is listed at two numbers");
        // Ascending, so a number typed wrong is visible in the diff.
        assert!(last.is_none_or(|l| l < nr), "{name} ({nr}) is out of order");
        last = Some(nr);
    }
    // The ones cold does implement must not be in it.
    for nr in [
        LINUX_SYS_READ,
        LINUX_SYS_WRITE,
        LINUX_SYS_OPENAT,
        LINUX_SYS_POLL,
        LINUX_SYS_PPOLL,
        LINUX_SYS_PIPE2,
        LINUX_SYS_PRCTL,
        LINUX_SYS_STATFS,
        LINUX_SYS_STATX,
        LINUX_SYS_UTIMENSAT,
        LINUX_SYS_FUTEX,
        LINUX_SYS_SET_ROBUST_LIST,
        LINUX_SYS_GET_ROBUST_LIST,
        LINUX_SYS_GETGROUPS,
    ] {
        assert!(
            !seen.contains(&nr),
            "syscall {nr} is implemented and also listed as having no equivalent"
        );
    }
}

/// The PI futex op numbers, the robust-list syscalls and the head size are the
/// kernel's, and a wrong one is silent: the guest's op would land in the futex
/// catch-all or the robust-list length check would reject a real head.
#[test]
fn the_pi_futex_ops_and_the_robust_list_size_are_the_kernels() {
    assert_eq!(FUTEX_LOCK_PI, 6);
    assert_eq!(FUTEX_UNLOCK_PI, 7);
    assert_eq!(FUTEX_TRYLOCK_PI, 8);
    assert_eq!(FUTEX_WAIT_REQUEUE_PI, 11);
    assert_eq!(FUTEX_CMP_REQUEUE_PI, 12);
    assert_eq!(FUTEX_LOCK_PI2, 13);
    assert_eq!(LINUX_SYS_SET_ROBUST_LIST, 99);
    assert_eq!(LINUX_SYS_GET_ROBUST_LIST, 100);
    assert_eq!(LINUX_SYS_GETGROUPS, 158);
    // `struct robust_list_head` is three words: list, futex_offset, list_op_pending.
    assert_eq!(ROBUST_LIST_HEAD_SIZE, 24);
}

/// The name table is what `--verbose 2` prints, and a binary search over an
/// unsorted table silently misses entries.
#[test]
fn the_syscall_name_table_is_sorted_and_complete() {
    for pair in SYSCALL_NAMES.windows(2) {
        assert!(pair[0].0 < pair[1].0, "{} is out of order", pair[1].1);
    }
    // Spot checks against the kernel's own numbers, one per syscall family.
    for (nr, name) in [
        (LINUX_SYS_READ, "read"),
        (LINUX_SYS_WRITE, "write"),
        (LINUX_SYS_OPENAT, "openat"),
        (LINUX_SYS_CLOSE, "close"),
        (LINUX_SYS_MMAP, "mmap"),
        (LINUX_SYS_MPROTECT, "mprotect"),
        (LINUX_SYS_BRK, "brk"),
        (LINUX_SYS_EXIT, "exit"),
        (LINUX_SYS_EXIT_GROUP, "exit_group"),
        (LINUX_SYS_CLONE, "clone"),
        (LINUX_SYS_CLONE3, "clone3"),
        (LINUX_SYS_EXECVE, "execve"),
        (LINUX_SYS_EXECVEAT, "execveat"),
        (LINUX_SYS_FUTEX, "futex"),
        (LINUX_SYS_GETPID, "getpid"),
        (LINUX_SYS_GETTID, "gettid"),
        (LINUX_SYS_RT_SIGRETURN, "rt_sigreturn"),
    ] {
        assert_eq!(syscall_name(nr), Some(name), "syscall {nr}");
    }
    assert_eq!(syscall_name(9999), None);
}

/// `UNSUPPORTED_SYSCALLS` is numbers only — the name comes from the kernel table at the
/// warn site — so the invariant left to pin is that every entry is a real kernel
/// syscall number (a typo there would silently turn into an abort instead of ENOSYS).
#[test]
fn every_unsupported_syscall_is_a_real_kernel_number() {
    for &nr in UNSUPPORTED_SYSCALLS {
        assert!(
            syscall_name(nr).is_some(),
            "syscall {nr} is not in the kernel table"
        );
    }
}

/// aarch64 overrides four generic `O_*` values; a wrong one silently drops the guest's flag — `O_NOFOLLOW` is the one that bites.
#[test]
fn the_open_flags_are_aarch64s_not_asm_generics() {
    assert_eq!(LINUX_O_DIRECTORY, 0o40000);
    assert_eq!(LINUX_O_NOFOLLOW, 0o100000);
    // `O_LARGEFILE` is the value asm-generic gives `O_NOFOLLOW`, and confusing
    // the two is exactly the bug this pins down.
    assert_ne!(LINUX_O_NOFOLLOW, 0o400000);

    let host = host_open_flags(LINUX_O_NOFOLLOW);
    assert_eq!(host & sys::O_NOFOLLOW, sys::O_NOFOLLOW);
    assert_eq!(host & sys::O_DIRECTORY, 0);
    assert_eq!(
        host_open_flags(LINUX_O_DIRECTORY) & sys::O_DIRECTORY,
        sys::O_DIRECTORY
    );
}

/// `writev` stops at the first short write and reports what it wrote; a pipe filled past
/// one iovec makes the first write short and the second fail — the case to stop on.
#[test]
fn a_short_writev_reports_what_it_wrote_and_stops() {
    /// More than `PIPE_BUF`, so a partial write is allowed rather than `EAGAIN`.
    const CHUNK: usize = 2000;
    /// The room the drain leaves, which is less than one chunk.
    const ROOM: usize = 600;

    let (read, write) = sys::pipe_pair().expect("pipe");
    let cur = sys::fcntl_fd(write, sys::F_GETFL, 0).expect("F_GETFL");
    sys::fcntl_fd(write, sys::F_SETFL, cur | sys::O_NONBLOCK).expect("F_SETFL");
    // Fill the pipe, so the only room left is what the drain makes.
    let filler = [b'z'; 4096];
    let mut filled = 0usize;
    while let Ok(n) = sys::write_fd(write, &filler) {
        filled += n;
    }
    let mut drained = [0u8; ROOM];
    assert_eq!(sys::read_fd(read, &mut drained).expect("drain"), ROOM);

    let mut op = BlockingOp::Writev {
        host: write,
        chunks: vec![vec![b'a'; CHUNK], vec![b'b'; CHUNK]],
    };
    let Outcome::Value(written) = op.perform() else {
        panic!("a short writev must report a count, not an error");
    };
    assert_eq!(
        written, ROOM as u64,
        "the count is what actually reached the pipe"
    );

    // The filler is still ahead of it in the pipe; past that, only the first chunk.
    let mut rest = vec![0u8; filled - ROOM];
    assert_eq!(
        sys::read_fd(read, &mut rest).expect("drain the filler"),
        rest.len()
    );
    let mut got = [0u8; ROOM];
    assert_eq!(sys::read_fd(read, &mut got).expect("read back"), ROOM);
    assert!(
        got.iter().all(|&b| b == b'a'),
        "the second iovec was written"
    );

    let _ = sys::close_fd(read);
    let _ = sys::close_fd(write);
}

/// `poll`'s int timeout maps straight to host milliseconds: negative is "forever" (`-1`),
/// zero is a non-blocking check — unlike `ppoll`, whose null timeout *pointer* is "forever".
#[test]
fn poll_timeout_ms_maps_int_milliseconds_exactly() {
    assert_eq!(poll_timeout_ms(-1), -1);
    assert_eq!(poll_timeout_ms(i32::MIN), -1);
    assert_eq!(poll_timeout_ms(0), 0, "zero is a check, not forever");
    assert_eq!(poll_timeout_ms(1), 1);
    assert_eq!(poll_timeout_ms(100), 100);
    assert_eq!(poll_timeout_ms(i32::MAX), i32::MAX);
}

/// `ppoll`'s `perform` writes `revents` in place (why the op is `&mut self`); a guest fd with no host fd answers `POLLNVAL`; layer fds are always-ready and must not block even with an infinite timeout.
#[test]
fn ppoll_perform_fills_revents_and_marks_missing_descriptors() {
    let (read, write) = sys::pipe_pair().expect("pipe");
    sys::write_fd(write, b"x").expect("write a byte");
    let mut mem = HostMem;
    let buf = mem.alloc(3 * POLLFD_SIZE).expect("alloc");
    let mut op = BlockingOp::Ppoll {
        buf,
        guest_fds: vec![3, 4, 5],
        host_fds: vec![
            sys::DarwinPollFd {
                fd: read,
                events: POLLIN,
                revents: 0,
            },
            // A guest number with no host descriptor behind it.
            sys::DarwinPollFd {
                fd: -1,
                events: POLLIN,
                revents: 0,
            },
            // A layer fd: no host number, answered as ready from its requested events.
            sys::DarwinPollFd {
                fd: -1,
                events: POLLIN | POLLOUT,
                revents: 0,
            },
        ],
        layer: vec![false, false, true],
        // Infinite: returns at once only if the layer fd keeps the wait from blocking.
        timeout_ms: -1,
    };
    let Outcome::Copy {
        buf: got_buf,
        data,
        value,
    } = op.perform()
    else {
        panic!("ppoll did not copy the array back");
    };
    assert_eq!(got_buf, buf);
    assert_eq!(value, 2, "the readable pipe and the layer fd are ready");
    assert_eq!(data.len(), 3 * POLLFD_SIZE);
    let revents = |i: usize| i16::from_ne_bytes([data[i + 6], data[i + 7]]);
    assert_eq!(revents(0), POLLIN, "the readable pipe reports POLLIN");
    assert_eq!(
        revents(POLLFD_SIZE),
        POLLNVAL,
        "a missing descriptor reports POLLNVAL"
    );
    assert_eq!(
        revents(2 * POLLFD_SIZE),
        POLLIN | POLLOUT,
        "a layer fd reports the readiness it was asked for"
    );

    let _ = sys::close_fd(read);
    let _ = sys::close_fd(write);
}

/// `set_guest_cwd` joins the guest's path onto the root in `cwd` itself — no copy of the root
/// beyond the prefix — and `..` stops at the root, or every later `resolve` of a relative path
/// would escape the chroot.
#[test]
fn set_guest_cwd_joins_onto_the_root_and_clamps_dotdot() {
    let mut fs = FsRoot::new(FsMode::Chroot, b"/r");
    fs.set_guest_cwd(b"/a/b");
    assert_eq!(fs.cwd(), b"/a/b");
    fs.set_guest_cwd(b"../c");
    assert_eq!(fs.cwd(), b"/c", "`..` stops at the root");
    fs.set_guest_cwd(b"../../..");
    assert_eq!(fs.cwd(), b"/");
    // The host path is what `resolve` walks, so it has to carry the root prefix.
    fs.set_guest_cwd(b"/a");
    let mut out = [0u8; GUEST_PATH_MAX];
    let p = fs.resolve(b"b\0", true, &mut out).expect("resolve");
    assert_eq!(p.as_path(), b"/r/a/b");
}

/// rv64 initialisers: `ra` = sentinel, step until the callee's `ret` lands there; pin that the call runs and returns and an inner trap surfaces as the trap error.
#[cfg(feature = "rv64")]
#[test]
fn interp_call_runs_a_function_until_its_ret() {
    // addi a0, a0, 1 ; ret
    const FN: u64 = simrv64i::MEMORY_BASE;
    const ADD_A0_1: u32 = 0x0015_0513;
    const RET: u32 = 0x0000_8067;
    let mut mem = Memory::with_size(1 << 20);
    mem.write_u32(FN, ADD_A0_1).unwrap();
    mem.write_u32(FN + 4, RET).unwrap();
    let mut cpu = CPU::with_memory(mem);
    let mut host = InterpHost;
    call_interp_fn(&mut cpu, &mut host, FN, 0x8_0000, [41, 0, 0]).unwrap();
    assert_eq!(
        cpu.pc(),
        INTERP_CALL_SENTINEL,
        "the ret landed on the sentinel"
    );
    assert_eq!(
        cpu.reg(REG_A0),
        42,
        "the callee ran with a0 = its first argument"
    );
    assert_eq!(cpu.reg(REG_SP), 0x8_0000, "sp was installed for the call");
}

/// A callee that executes `ebreak` must not be mistaken for a returned call.
#[cfg(feature = "rv64")]
#[test]
fn interp_call_surfaces_a_trap_in_the_callee() {
    const FN: u64 = simrv64i::MEMORY_BASE;
    const EBREAK: u32 = 0x0010_0073;
    let mut mem = Memory::with_size(1 << 20);
    mem.write_u32(FN, EBREAK).unwrap();
    let mut cpu = CPU::with_memory(mem);
    let mut host = InterpHost;
    let err = call_interp_fn(&mut cpu, &mut host, FN, 0x8_0000, [0, 0, 0]).unwrap_err();
    assert!(
        matches!(err, InterpError::Trap { pc } if pc == FN),
        "a trap inside the initialiser is the trap error: {err:?}"
    );
}

/// The stop-at-sentinel contract needs the sentinel unfetchable: the flat array is exactly `MEMORY_SIZE`, so pc one past the end can never be mapped and a fetch there is a `MemoryFault`.
#[cfg(feature = "rv64")]
#[test]
fn interp_call_sentinel_is_unmapped_so_a_fetch_there_faults() {
    let mem = Memory::with_size(MEMORY_SIZE);
    assert!(
        mem.read_u32(INTERP_CALL_SENTINEL - 4).is_ok(),
        "the last word of the flat array is mapped"
    );
    let err = mem
        .read_u32(INTERP_CALL_SENTINEL)
        .expect_err("the sentinel is one past the end of the flat array");
    assert!(
        matches!(err, InterpError::MemoryFault { addr, len } if addr == INTERP_CALL_SENTINEL && len == 4),
        "an instruction fetch at the sentinel faults: {err:?}"
    );

    let mut cpu = CPU::with_memory(Memory::with_size(MEMORY_SIZE));
    cpu.set_pc(INTERP_CALL_SENTINEL);
    let mut host = InterpHost;
    let err = cpu
        .step(&mut host)
        .expect_err("stepping at the sentinel cannot execute anything");
    assert!(
        matches!(err, InterpError::MemoryFault { addr, len } if addr == INTERP_CALL_SENTINEL && len == 4),
        "a step at the sentinel is the fetch fault, not execution: {err:?}"
    );
}
