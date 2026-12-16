//! The HVF backend: the guest runs at EL0 in a cold-managed VM. A guest `svc` traps to EL1,
//! whose vector page cold fills with `hvc #0`, so syscalls arrive as HVC64 exits — no `svc`
//! patching, no SIGTRAP handler, and x18 survives because it is vCPU state. The VM is
//! process-global; each guest thread owns one vCPU, and guest memory lives in [`HVF_MEM`].

mod api;
mod mem;
mod vcpu;

pub use mem::{HvfMem, HvfMemGuard};
pub use vcpu::{
    alloc_scratch_page, enable_mmu, install_identity_map, install_vector_page, mark_page_el1,
    HvfRegs, Vcpu, FRAME_ELR, FRAME_SPSR, PSTATE_EL1H,
};

use api::*;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

use crate::mem::{Mem, MemAccess, MemMap};
use crate::runtime::{
    drive, errno, guest_errno, runtime, with_thread, ChildStart, CloneOp, Engine, ExecOp, RegFile,
    Resume, LINUX_EFAULT, LINUX_ENOMEM, LINUX_SIGSEGV, NREGS, THREAD_REGS, THREAD_REGS_PC,
    THREAD_REGS_SP,
};
use crate::sys;
use std::ffi::c_void;

/// The guest's address space, shared by every guest thread's host thread. Installed by
/// `run_guest_hvf` after the (single-threaded) load.
pub static HVF_MEM: Mutex<Option<HvfMem>> = Mutex::new(None);
/// The vector page, trampoline, scratch stack and page tables: process-global, set once.
pub static HVF_START: OnceLock<HvfStart> = OnceLock::new();
/// Every live vCPU, for the fork rendezvous.
pub static HVF_VCPUS: Mutex<Vec<hv_vcpu_t>> = Mutex::new(Vec::new());
/// Whether the HVF backend is running, so `child_entry` knows which engine a new thread uses.
pub static HVF_ACTIVE: AtomicBool = AtomicBool::new(false);
/// The loader's deferred ifunc resolvers, handed over by `load.rs` for the hvf backend.
/// `run_vcpu` drains this into its pending-step queue before the entry stub, so each
/// resolver runs on the vCPU and its result lands in the GOT slot — a slot left at
/// its link-time lazy-stub value would jump to an unmapped address on the first call.
pub(crate) static PENDING_IFUNCS: Mutex<Vec<crate::load::PendingIfunc>> = Mutex::new(Vec::new());

/// Lock the global guest memory.
pub fn lock_mem() -> HvfMemGuard<'static> {
    HvfMemGuard(HVF_MEM.lock().unwrap_or_else(|e| e.into_inner()))
}

/// [`lock_mem`] as a `&mut dyn Mem`, for call sites that have no engine in hand.
fn lock_mem_dyn<R>(f: impl FnOnce(&mut dyn Mem) -> R) -> R {
    f(&mut lock_mem())
}

/// Whether the HVF backend is running.
pub fn active() -> bool {
    HVF_ACTIVE.load(Ordering::SeqCst)
}

/// The engine half of a syscall under HVF. The vCPU's registers are the guest's register
/// file, so the engine can do what only an engine can: restore a signal frame, clone a
/// thread, fork the VM, exec.
struct HvfEngine<'a> {
    vcpu: &'a mut Vcpu,
    /// The trapping syscall's return pc, so a `clone` child resumes after it.
    pc: u64,
}

/// `COLD_HVF_TRACE=1`: one line per vCPU exit, plus a 2 s watchdog that cancels a spinning
/// vCPU so its state can be read (see the project memory's debugging notes).
fn trace() -> bool {
    static TRACE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *TRACE.get_or_init(|| std::env::var_os("COLD_HVF_TRACE").is_some())
}

/// A full register-file snapshot: x0..x30, sp, pc.
fn snapshot_regs(r: &HvfRegs, sp: u64, pc: u64) -> [u64; THREAD_REGS] {
    let mut saved = [0u64; THREAD_REGS];
    for (i, slot) in saved.iter_mut().enumerate().take(NREGS) {
        *slot = r.get(i);
    }
    saved[THREAD_REGS_SP] = sp;
    saved[THREAD_REGS_PC] = pc;
    saved
}

/// Restore a [`snapshot_regs`] file into `r`.
fn restore_regs(r: &mut HvfRegs, saved: &[u64; THREAD_REGS]) {
    for (i, &v) in saved.iter().enumerate().take(NREGS) {
        r.set(i, v);
    }
    r.set_sp(saved[THREAD_REGS_SP]);
    r.set_pc(saved[THREAD_REGS_PC]);
}

/// The system registers a rebuilt vCPU must get back: a fresh vCPU resets these, and
/// CPACR_EL1's reset (FPEN=0b00) traps every guest SIMD instruction with EC=0x07.
#[derive(Clone, Copy)]
struct SavedSysregs {
    sp_el1: u64,
    elr: u64,
    spsr: u64,
    vbar: u64,
    ttbr0: u64,
    sctlr: u64,
    tpidr: u64,
    mair: u64,
    tcr: u64,
    cpacr: u64,
}

fn snapshot_sysregs(r: &HvfRegs) -> SavedSysregs {
    SavedSysregs {
        sp_el1: r.sp_el1(),
        elr: r.elr(),
        spsr: r.spsr(),
        vbar: r.vbar(),
        ttbr0: r.ttbr0(),
        sctlr: r.sctlr(),
        tpidr: r.tpidr(),
        mair: r.mair(),
        tcr: r.tcr(),
        cpacr: r.cpacr(),
    }
}

fn restore_sysregs(r: &mut HvfRegs, s: &SavedSysregs) {
    r.set_sp_el1(s.sp_el1);
    r.set_elr(s.elr);
    r.set_spsr(s.spsr);
    r.set_vbar(s.vbar);
    r.set_ttbr0(s.ttbr0);
    r.set_sctlr(s.sctlr);
    r.set_tpidr(s.tpidr);
    r.set_mair(s.mair);
    r.set_tcr(s.tcr);
    r.set_cpacr(s.cpacr);
}

impl Engine for HvfEngine<'_> {
    /// Lock the global guest memory per call: the borrow must not outlive it, because a
    /// blocking syscall (futex wait, read) must never hold it across the block.
    fn with_mem<R>(&mut self, f: impl FnOnce(&mut dyn Mem) -> R) -> R {
        lock_mem_dyn(f)
    }

    /// `rt_sigreturn`: restore the vCPU from the frame the handler left, exactly as the
    /// native engine restores its `ucontext` — the frame code is shared over `RegFile`.
    fn sigreturn(&mut self) -> bool {
        let vcpu = &mut *self.vcpu;
        with_thread(|thread| lock_mem_dyn(|mem| runtime().sigreturn(thread, &mut vcpu.regs(), mem)))
    }

    /// `clone`: one vCPU per guest thread. The child runs on a new host thread that
    /// creates its own vCPU in the same VM, exactly as `hv_vcpu_create` requires.
    fn clone_thread(&mut self, op: CloneOp) -> u64 {
        // The child's register file is the parent's: Linux copies it, and glibc's wrapper
        // relies on x0/x1 arriving across the `svc`.
        let mut regs = snapshot_regs(&self.vcpu.regs(), op.sp, self.pc);
        regs[0] = 0; // what `clone` returns in the child
        let regs = Box::into_raw(Box::new(regs)) as u64;
        let tid = runtime().take_tid();
        // Both tid words are written before the thread exists, as Linux does. They are
        // guest addresses, so they go through the guest memory, not HostMem.
        let (child_tid, parent_tid) = (op.child_tid, op.parent_tid);
        if !crate::runtime::write_tid_words(child_tid, parent_tid, tid, &mut lock_mem()) {
            drop(unsafe { Box::from_raw(regs as *mut [u64; THREAD_REGS]) });
            return errno(LINUX_EFAULT);
        }
        let start = Box::new(ChildStart {
            op,
            tid,
            stub: 0,
            regs,
        });
        let arg = Box::into_raw(start);
        // Counted before the spawn: the child may exit and reap itself before this parent
        // runs again, and the count must never go negative.
        crate::runtime::thread_starting();
        // SAFETY: the box is leaked for the child, which takes ownership in `child_entry`.
        match unsafe { sys::spawn_host_thread(crate::runtime::child_entry, arg as *mut c_void) } {
            Ok(handle) => {
                runtime().register_thread(tid, handle);
                tid
            }
            Err(e) => {
                drop(unsafe { Box::from_raw(arg) });
                drop(unsafe { Box::from_raw(regs as *mut [u64; THREAD_REGS]) });
                crate::runtime::clear_tid_words(&[child_tid, parent_tid], &mut lock_mem());
                crate::runtime::thread_exited();
                guest_errno(e)
            }
        }
    }

    /// `fork`: the VM does not survive a live `fork`, so tear it down first, then rebuild
    /// both sides from the inherited COW pages. Only the calling thread's vCPU exists:
    /// `fork_guest` refuses a multithreaded guest.
    fn fork(&mut self) -> u64 {
        // Capture the full vCPU state before the teardown.
        let saved = snapshot_regs(&self.vcpu.regs(), self.vcpu.regs().sp(), self.pc);
        let sysregs = snapshot_sysregs(&self.vcpu.regs());
        // Destroy this thread's vCPU, then the VM: `hv_vm_destroy` is HV_BUSY while any
        // vCPU exists. After this, `fork` works on both sides (measured). A failed destroy
        // leaves the vCPU intact, so the engine keeps a runnable one instead of a dead
        // placeholder.
        let mut old = std::mem::replace(self.vcpu, Vcpu::none());
        let old_id = old.id();
        if let Err(e) = old.destroy() {
            eprintln!("error: hvf fork: vcpu destroy: {e}");
            *self.vcpu = old;
            return errno(LINUX_ENOMEM);
        }
        unregister_vcpu(old_id);
        if let Err(e) = vm_destroy() {
            eprintln!("error: hvf fork: vm destroy: {e}");
            return errno(LINUX_ENOMEM);
        }
        lock_mem().unpublish();
        let pid = sys::fork_host();
        if trace() {
            eprintln!("[hvf] fork_host -> {pid}");
        }
        if pid == 0 {
            // A forked child inherits libsystem_trace's os_log registry with a dangling
            // node (see the post-fork os_log repair note at the bottom of this file).
            cache_os_log_image_base();
            let _ = sys::install_guest_signal(11, os_log_skip_dangling_node);
        }
        // Both sides rebuild their own VM from the inherited COW pages: re-map the
        // existing host pages, do not allocate new ones.
        if trace() {
            eprintln!("[hvf] fork: vm_create pid={pid}");
        }
        if let Err(e) = vm_create() {
            eprintln!("error: hvf fork: vm create: {e}");
            std::process::exit(1);
        }
        if trace() {
            eprintln!("[hvf] fork: publish_all pid={pid}");
        }
        if let Err(e) = lock_mem().publish_all() {
            eprintln!("error: hvf fork: republish: {e}");
            std::process::exit(1);
        }
        if trace() {
            eprintln!("[hvf] fork: vcpu_create pid={pid}");
        }
        let mut vcpu = match Vcpu::create() {
            Ok(v) => v,
            Err(e) => {
                eprintln!("error: hvf fork: vcpu create: {e}");
                std::process::exit(1);
            }
        };
        if trace() {
            eprintln!("[hvf] fork: vcpu created pid={pid}");
        }
        register_vcpu(vcpu.id());
        if trace() {
            eprintln!("[hvf] fork: vcpu registered pid={pid}");
        }
        {
            let mut r = vcpu.regs();
            restore_regs(&mut r, &saved);
            restore_sysregs(&mut r, &sysregs);
        }
        *self.vcpu = vcpu;
        if trace() {
            eprintln!("[hvf] fork rebuilt vcpu, pid={pid}");
        }
        if pid == 0 {
            // The child's main thread is this one, with no joiner on its clear_tid word.
            let mut rt = runtime();
            rt.set_main_handle(sys::current_host_thread());
            rt.mark_forked();
            drop(rt);
            with_thread(|thread| thread.set_clear_tid(0));
            0
        } else if pid < 0 {
            guest_errno(sys::last_errno())
        } else {
            pid as u64
        }
    }

    /// `execve`: the address space is replaced, so the VM dies with it. Tear it down,
    /// then re-exec cold itself with the new image, exactly as the native engine does.
    fn exec(&mut self, op: ExecOp) -> u64 {
        let mut old = std::mem::replace(self.vcpu, Vcpu::none());
        let old_id = old.id();
        let _ = old.destroy();
        unregister_vcpu(old_id);
        let _ = vm_destroy();
        lock_mem().unpublish();
        if let Some(host) = &op.host_image {
            return crate::runtime::engine::exec_host_image(host, &op);
        }
        guest_errno(sys::execv(&op.exe, &op.argv, &op.envp))
    }
}

/// Create the process-global VM.
pub fn vm_create() -> Result<(), String> {
    api::vm_create().map_err(|e| format!("hv_vm_create failed: {e}"))
}

/// Destroy the process-global VM. `HV_BUSY` while any vCPU exists.
pub fn vm_destroy() -> Result<(), String> {
    api::vm_destroy().map_err(|e| format!("hv_vm_destroy failed: {e}"))
}

/// Where the guest starts.
#[derive(Clone)]
pub struct HvfStart {
    pub entry: u64,
    pub sp: u64,
    pub tp: u64,
    pub vbar: u64,
    /// The `eret` the guest is entered and resumed through.
    pub trampoline: u64,
    /// The stage-1 identity map's root.
    pub ttbr0: u64,
}

/// Resume the guest at EL0 after an exception exit. HVF resumes an exception exit at
/// EL1h, so the return goes through the `eret` trampoline: `ELR_EL1`/`SPSR_EL1` carry the
/// guest's pc and pstate (the `hvc` clobbered `ELR_EL1`, so cold restores it from the
/// vector entry's frame), and the trampoline drops to EL0.
fn resume_guest(regs: &mut HvfRegs, trampoline: u64, pc: u64, spsr: u64) {
    regs.set_elr(pc);
    regs.set_spsr(spsr);
    regs.set_pc(trampoline);
    regs.set_pstate(PSTATE_EL1H);
}

pub(crate) fn register_vcpu_pub(id: hv_vcpu_t) {
    register_vcpu(id)
}

fn register_vcpu(id: hv_vcpu_t) {
    HVF_VCPUS.lock().unwrap_or_else(|e| e.into_inner()).push(id);
}

pub(crate) fn unregister_vcpu_pub(id: hv_vcpu_t) {
    unregister_vcpu(id)
}

fn unregister_vcpu(id: hv_vcpu_t) {
    HVF_VCPUS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .retain(|&v| v != id);
}

/// Point a fresh vCPU at the entry stub and arm the MMU/vector state. The first entry
/// starts at EL0t directly: HVF honours `HV_REG_CPSR = 0`. `scratch_top` is this vCPU's
/// own `SP_EL1` stack: the vector entry's frame lives there, so sharing it between vCPUs
/// would corrupt concurrent exceptions.
pub fn setup_vcpu(vcpu: &mut Vcpu, start: &HvfStart, sp: u64, tp: u64, pc: u64, scratch_top: u64) {
    let mut regs = vcpu.regs();
    regs.set_sp(sp);
    regs.set_tpidr(tp);
    if trace() {
        eprintln!("[hvf] setup tpidr set={tp:#x} readback={:#x}", regs.tpidr());
    }
    regs.set_vbar(start.vbar);
    regs.set_sp_el1(scratch_top);
    enable_mmu(&mut regs, start.ttbr0);
    regs.set_pc(pc);
    regs.set_pstate(0);
}

/// Where to resume when deferred guest code has run: the trapping `brk`'s continuation
/// and what the guest sees in x0 (a `Sym` step overwrites `ret` with the resolver's result).
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
struct SavedFrame {
    pc: u64,
    spsr: u64,
    ret: u64,
    /// The link register to restore: running a deferred step sets lr to the done stub.
    lr: u64,
}

/// The `brk` a deferred step's `ret` lands on: one page holding `brk #0; ret`, sealed RX.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn emit_done_stub(mem: &mut dyn Mem) -> Result<u64, String> {
    let page = sys::host_page_size() as u64;
    let at = mem.alloc_code(page as usize)?;
    let mut bytes = Vec::with_capacity(8);
    for w in crate::aarch64::loader_stub(0) {
        bytes.extend_from_slice(&w.to_le_bytes());
    }
    mem.copy_to(at, &bytes)?;
    mem.seal_exec(at, page)?;
    Ok(at)
}

/// Point the vCPU at a deferred step: call it with lr set to the done stub so its `ret`
/// traps back into the loop, then resume at EL0.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn start_pending_step(
    vcpu: &mut Vcpu,
    start: &HvfStart,
    step: crate::runtime::PendingStep,
    done_stub: u64,
    spsr: u64,
) {
    use crate::runtime::PendingStep;
    let (f, a0, a1, a2) = match step {
        PendingStep::Resolve { resolver, .. } | PendingStep::Sym { resolver } => {
            (resolver, 0, 0, 0)
        }
        PendingStep::Init {
            addr,
            argc,
            argv,
            envp,
        } => (addr, argc as u64, argv, envp),
    };
    let mut regs = vcpu.regs();
    regs.set(0, a0);
    regs.set(1, a1);
    regs.set(2, a2);
    regs.set(30, done_stub);
    let sp = regs.sp() & !0xf;
    regs.set_sp(sp);
    resume_guest(&mut regs, start.trampoline, f, spsr);
}

/// The syscall exit: `svc` (EC_SVC64) or the signal restorer's `brk #BRK_SYSCALL` both
/// land here, with the syscall number in x8. Returns `Ok(Some(code))` when the guest
/// exits, `Ok(None)` to run the vCPU again.
fn handle_syscall_exit(vcpu: &mut Vcpu, start: &HvfStart) -> Result<Option<i32>, String> {
    // The vector entry stashed the guest's `ELR_EL1` on the `SP_EL1` frame,
    // because the `hvc` overwrote it with its own return address.
    let (pc, spsr, nr, a) = {
        let regs = vcpu.regs();
        let frame = regs.sp_el1();
        let mem = lock_mem();
        (
            mem.read_u64(frame + FRAME_ELR)?,
            mem.read_u64(frame + FRAME_SPSR)?,
            regs.nr(),
            regs.args(),
        )
    };
    if trace() {
        let r = vcpu.regs();
        let insn = lock_mem().read_u32(pc.wrapping_sub(4)).unwrap_or(0);
        eprintln!(
            "[hvf] hvc pc={pc:#x} insn={insn:#010x} spsr={spsr:#x} nr={nr} \
             elr={:#x} esr={:#x} far={:#x} args={a:?}",
            r.elr(),
            r.esr(),
            r.far()
        );
    } else if crate::sys::verbose() >= 2 {
        let name = crate::runtime::syscall_name(nr).unwrap_or("?");
        eprintln!(
            "[svc] hvf {name}({:#x}, {:#x}, {:#x}, {:#x}, {:#x}, {:#x})",
            a[0], a[1], a[2], a[3], a[4], a[5]
        );
    }
    let resume = {
        let mut engine = HvfEngine {
            vcpu: &mut *vcpu,
            pc,
        };
        drive(&mut engine, nr, a)
    };
    if trace() {
        let desc = match &resume {
            Resume::Continue(v) => format!("continue({v:#x})"),
            Resume::Resumed => "resumed".to_string(),
            Resume::Exit(c) => format!("exit({c})"),
            Resume::ExitProcess(c) => format!("exit_process({c})"),
        };
        eprintln!("[hvf]   -> {desc}");
    }
    match resume {
        // `ELR_EL1` already points past the `svc`, so resuming there is the
        // whole of "advance".
        Resume::Continue(v) => {
            let mut regs = vcpu.regs();
            regs.set_ret(v);
            // At an exception exit PC is the EL1 vector and CPSR is EL1h;
            // the guest's pc/pstate are the frame's ELR/SPSR, and `deliver`
            // saves `pc`/`pstate` into the frame.
            regs.set_pc(pc);
            regs.set_pstate(spsr);
            // A pending signal preempts the return, as the native trap
            // handler delivers before resuming. Fold in anything a host
            // signal parked in HELD_SIGNALS (cross-thread tgkill). The mem
            // lock is taken before the runtime lock, as in `drive` — the
            // opposite order deadlocks against a translating vCPU thread.
            let delivered = with_thread(|thread| {
                let mem = &mut *lock_mem();
                let mut rt = runtime();
                thread.add_pending(crate::runtime::take_held_signals());
                match rt.take_pending(thread) {
                    Some(sig) => rt.deliver(thread, sig, &mut regs, mem),
                    None => false,
                }
            });
            let (rpc, rspsr) = (regs.pc(), regs.pstate());
            if delivered {
                resume_guest(&mut regs, start.trampoline, rpc, rspsr);
            } else {
                resume_guest(&mut regs, start.trampoline, pc, spsr);
            }
        }
        Resume::Resumed => {
            let mut regs = vcpu.regs();
            let (rpc, rspsr) = (regs.pc(), regs.pstate());
            resume_guest(&mut regs, start.trampoline, rpc, rspsr);
        }
        Resume::Exit(code) | Resume::ExitProcess(code) => return Ok(Some(code)),
    }

    Ok(None)
}

/// Run one vCPU's guest until it exits, and return the exit code. `scratch_top` is this
/// vCPU's own `SP_EL1` stack, reset before every run: the vector entry pushes its frame
/// there, so it must never be shared with another vCPU.
pub fn run_vcpu(vcpu: &mut Vcpu, start: &HvfStart, scratch_top: u64) -> Result<i32, String> {
    if trace() {
        let id = vcpu.id();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(2));
            let _ = vcpus_exit(id);
        });
    }
    // Loader-stub state: guest code a `dlopen`/ifunc-`dlsym` deferred, run on this vCPU
    // before the trapping `brk` resumes. `queue` holds steps not yet started, `current`
    // the stack of running steps (a step may itself trap a nested `dlopen`), `frames`
    // what to resume when the queue drains.
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    let (mut queue, mut current, mut frames) = (
        std::collections::VecDeque::<crate::runtime::PendingStep>::new(),
        Vec::<crate::runtime::PendingStep>::new(),
        Vec::<SavedFrame>::new(),
    );
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    let mut done_stub = 0u64;
    // The loader's deferred ifunc resolvers run before the entry stub: each Resolve
    // step calls the resolver on the vCPU and stores its result into the target slot,
    // and the saved frame below resumes at the entry stub once the queue drains. Only
    // the main vCPU sees them — this static is drained by whoever runs first, and no
    // child vCPU can exist before the main one is running the guest.
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        use crate::runtime::PendingStep;
        let steps: Vec<PendingStep> = PENDING_IFUNCS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
            .map(|p| PendingStep::Resolve {
                target: p.target,
                resolver: p.resolver,
                addend: p.addend,
            })
            .collect();
        if !steps.is_empty() {
            if done_stub == 0 {
                done_stub = emit_done_stub(&mut *lock_mem())?;
            }
            frames.push(SavedFrame {
                pc: start.entry,
                spsr: 0,
                ret: 0,
                lr: vcpu.regs().x(30),
            });
            for step in steps.into_iter().rev() {
                queue.push_front(step);
            }
            let step = queue.pop_front().expect("just pushed");
            current.push(step);
            start_pending_step(vcpu, start, step, done_stub, 0);
        }
    }
    loop {
        vcpu.regs().set_sp_el1(scratch_top);
        let (reason, syndrome, fault) = {
            // A host signal (pthread_kill from another guest thread's tgkill) interrupts
            // hv_vcpu_run. The handler parked the signal in HELD_SIGNALS; if any arrived,
            // merge into sig_pending and re-enter the vCPU. Only a signal-free error is fatal.
            let exit = match vcpu.run() {
                Ok(e) => e,
                Err(e) => {
                    let held = crate::runtime::take_held_signals();
                    if held != 0 {
                        with_thread(|thread| {
                            thread.add_pending(held);
                        });
                        continue;
                    }
                    return Err(e);
                }
            };
            (
                exit.reason,
                exit.exception.syndrome,
                exit.exception.virtual_address,
            )
        };
        if trace() {
            let r = vcpu.regs();
            eprintln!(
                "[hvf] exit reason={reason} synd={syndrome:#x} pc={:#x} cpsr={:#x} sp_el1={:#x} \
                 lr={:#x} sp0={:#x} x0={:#x} x1={:#x}",
                r.pc(),
                r.pstate(),
                r.sp_el1(),
                r.x(30),
                r.sp(),
                r.x(0),
                r.x(1)
            );
        }
        match reason {
            HV_EXIT_CANCELED => {
                let r = vcpu.regs();
                return Err(format!(
                    "watchdog: pc={:#x} cpsr={:#x} sp0={:#x} sp1={:#x} lr={:#x} x8={} esr={:#x} far={:#x}",
                    r.pc(), r.pstate(), r.sp(), r.sp_el1(), r.x(30), r.nr(), r.esr(), r.far()
                ));
            }
            HV_EXIT_VTIMER => {
                // No virtual timer is armed, so mask it and carry on rather than spin.
                vcpu_set_vtimer_mask(vcpu.id(), true)
                    .map_err(|e| format!("hv_vcpu_set_vtimer_mask failed: {e}"))?;
            }
            HV_EXIT_EXCEPTION => {
                // The vector entry turns every EL0 exception into an `hvc` exit, so the
                // exit record's syndrome is always EC_HVC64. The real class stays in
                // ESR_EL1: EC_SVC64 is a syscall, EC_BRK_LOWER a loader stub, 0x24/0x25
                // a data abort.
                let esr = vcpu.regs().esr();
                // Vector-mediated exits report EC_HVC64 in the exit record and keep the real
                // class in ESR_EL1; an exception delivered raw (vector did not run) carries
                // its real class in the exit record instead.
                let ec = {
                    let s = exception_class(syndrome);
                    if s == EC_HVC64 {
                        exception_class(esr)
                    } else {
                        s
                    }
                };
                match ec {
                    EC_SVC64 | EC_HVC64 => {
                        if let Some(code) = handle_syscall_exit(vcpu, start)? {
                            return Ok(code);
                        }
                    }
                    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
                    EC_BRK_LOWER => {
                        use crate::runtime::{dispatch_hvf, PendingStep, Trap};
                        // The vector entry stashed the guest's ELR/ESR/SPSR on the SP_EL1 frame.
                        let (pc, spsr, imm) = {
                            let regs = vcpu.regs();
                            let frame = regs.sp_el1();
                            let mem = lock_mem();
                            (
                                mem.read_u64(frame + FRAME_ELR)?,
                                mem.read_u64(frame + FRAME_SPSR)?,
                                (regs.esr() & 0xffff) as u16,
                            )
                        };
                        // The signal restorer invokes `rt_sigreturn` with `brk #BRK_SYSCALL`:
                        // same handling as a syscall, with the number in x8.
                        let kind = crate::runtime::decode_trap(imm);
                        if kind == Trap::Syscall {
                            if let Some(code) = handle_syscall_exit(vcpu, start)? {
                                return Ok(code);
                            }
                            continue;
                        }
                        // ELR semantics differ per exception kind: normalise to the `brk`
                        // instruction's own address, then the resume point is one past it.
                        let brk_pc = match lock_mem().read_u32(pc) {
                            Ok(w) if crate::aarch64::brk_imm(w).is_some() => pc,
                            _ => pc.wrapping_sub(4),
                        };
                        if trace() {
                            eprintln!("[hvf] brk pc={brk_pc:#x} imm={imm:#x} spsr={spsr:#x}");
                        }
                        if done_stub != 0 && brk_pc == done_stub {
                            // A deferred step returned: its `ret` landed on the done stub.
                            let result = vcpu.regs().x(0);
                            match current.pop() {
                                Some(PendingStep::Resolve { target, addend, .. }) => {
                                    lock_mem()
                                        .write_u64(target, result.wrapping_add(addend as u64))?;
                                }
                                // An ifunc `dlsym`: the resolver's result is the call's answer.
                                Some(PendingStep::Sym { .. }) => {
                                    if let Some(f) = frames.last_mut() {
                                        f.ret = result;
                                    }
                                }
                                Some(PendingStep::Init { .. }) | None => {}
                            }
                            if let Some(step) = queue.pop_front() {
                                current.push(step);
                                start_pending_step(vcpu, start, step, done_stub, spsr);
                            } else if let Some(f) = frames.pop() {
                                let mut regs = vcpu.regs();
                                regs.set_ret(f.ret);
                                regs.set(30, f.lr);
                                resume_guest(&mut regs, start.trampoline, f.pc, f.spsr);
                            } else {
                                return Err(
                                    "the dlopen done-stub trapped with nothing pending".into()
                                );
                            }
                            continue;
                        }
                        match kind {
                            // A rewritten `mrs x<rt>, tpidr_el0` / `msr tpidr_el0, x<rt>`.
                            // Under HVF the load-time code runs `tpidr_el0` natively on the
                            // vCPU's own system register, so the patched sites must use that
                            // same register — not the host thread-local the native handler
                            // reads (macOS reserves the host's TPIDR_EL0).
                            Trap::TpRead(rt) => {
                                let tp = vcpu.regs().tpidr();
                                let mut regs = vcpu.regs();
                                regs.set(rt as usize, tp);
                                resume_guest(&mut regs, start.trampoline, brk_pc + 4, spsr);
                                continue;
                            }
                            Trap::TpWrite(rt) => {
                                let tp = vcpu.regs().x(rt as usize);
                                vcpu.regs().set_tpidr(tp);
                                let mut regs = vcpu.regs();
                                resume_guest(&mut regs, start.trampoline, brk_pc + 4, spsr);
                                continue;
                            }
                            _ => {}
                        }
                        let Trap::Dlfcn(call) = kind else {
                            return Err(format!(
                                "guest brk #{imm:#x} at {brk_pc:#x} is not a loader stub"
                            ));
                        };
                        let a = vcpu.regs().args();
                        let (ret, steps) = dispatch_hvf(call, &a, &mut *lock_mem());
                        if trace() {
                            eprintln!(
                                "[hvf]   dlfcn {call:?} -> ret={ret:#x} steps={}",
                                steps.len()
                            );
                        }
                        if steps.is_empty() {
                            let mut regs = vcpu.regs();
                            regs.set_ret(ret);
                            resume_guest(&mut regs, start.trampoline, brk_pc + 4, spsr);
                        } else {
                            if done_stub == 0 {
                                done_stub = emit_done_stub(&mut *lock_mem())?;
                            }
                            let lr = vcpu.regs().x(30);
                            frames.push(SavedFrame {
                                pc: brk_pc + 4,
                                spsr,
                                ret,
                                lr,
                            });
                            for step in steps.into_iter().rev() {
                                queue.push_front(step);
                            }
                            let step = queue.pop_front().expect("just pushed");
                            current.push(step);
                            start_pending_step(vcpu, start, step, done_stub, spsr);
                        }
                    }
                    #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
                    EC_BRK_LOWER => {
                        return Err(format!("guest brk at {fault:#x} (syndrome {syndrome:#x})"));
                    }
                    EC_DATA_ABORT_LOWER | EC_DATA_ABORT_SAME => {
                        // A fault on an address the guest may not touch is SIGSEGV: build the
                        // frame and point the vCPU at the handler, no host signal involved.
                        // Mem lock before the runtime lock, as in `drive` (see above).
                        // At an exception exit the vCPU's pc/pstate are the EL1 vector's,
                        // so seed the registers from the entry frame's stashed guest pc/pstate
                        // first — otherwise a blocked signal (deliver returns true without
                        // touching them) would resume the guest inside the vector page.
                        let (fpc, fspsr) = {
                            let regs = vcpu.regs();
                            let frame = regs.sp_el1();
                            let mem = lock_mem();
                            (
                                mem.read_u64(frame + FRAME_ELR).unwrap_or(0),
                                mem.read_u64(frame + FRAME_SPSR).unwrap_or(0),
                            )
                        };
                        let delivered = with_thread(|thread| {
                            let mem = &mut *lock_mem();
                            let mut rt = runtime();
                            // A synchronous SIGSEGV is force-delivered on Linux even
                            // when blocked, and cold never lets a guest catch it, so
                            // `deliver` returning true here only means "re-pended" —
                            // resuming would re-run the faulting instruction forever.
                            if !rt.handles(LINUX_SIGSEGV) {
                                return false;
                            }
                            let mut regs = vcpu.regs();
                            regs.set_pc(fpc);
                            regs.set_pstate(fspsr);
                            rt.deliver(thread, LINUX_SIGSEGV, &mut regs, mem)
                        });
                        if delivered {
                            let mut regs = vcpu.regs();
                            let (rpc, rspsr) = (regs.pc(), regs.pstate());
                            resume_guest(&mut regs, start.trampoline, rpc, rspsr);
                            continue;
                        }
                        if trace() {
                            let regs = vcpu.regs();
                            let ttbr0 = regs.ttbr0();
                            let mem = lock_mem();
                            let l1 = mem.read_u64(ttbr0).unwrap_or(0) & !0xfff;
                            let l1e = mem.read_u64(l1 + ((fault >> 30) & 0x1ff) * 8).unwrap_or(0);
                            let l2 = l1e & !0xfff;
                            let l2e = mem.read_u64(l2 + ((fault >> 21) & 0x1ff) * 8).unwrap_or(0);
                            let l3 = l2e & !0xfff;
                            let l3e = mem.read_u64(l3 + ((fault >> 12) & 0x1ff) * 8).unwrap_or(0);
                            eprintln!(
                            "[hvf] abort pc={:#x} far={fault:#x} synd={syndrome:#x} ttbr0={ttbr0:#x} l1e={l1e:#x} l2e={l2e:#x} l3e={l3e:#x}",
                            regs.pc()
                        );
                            for (s, e) in mem.guest_maps() {
                                eprintln!("[hvf]   map {s:#x}..{e:#x}");
                            }
                            eprintln!(
                                "[hvf]   pid={} live={} regions={:?}",
                                std::process::id(),
                                mem.is_live(),
                                mem.region_list()
                            );
                        }
                        return Ok(128 + LINUX_SIGSEGV as i32);
                    }
                    EC_INSN_ABORT_LOWER => {
                        // For an instruction abort the exit's virtual address is 0; the
                        // guest pc is ELR_EL1.
                        let elr = vcpu.regs().elr();
                        return Err(format!(
                            "guest instruction abort at pc={elr:#x} (syndrome {syndrome:#x})"
                        ));
                    }
                    EC_WFX => {
                        return Err(
                            "guest executed WFI/WFE: cold delivers no interrupts, so it would hang"
                                .into(),
                        )
                    }
                    ec => {
                        return Err(format!(
                            "unhandled guest exception EC={ec:#x} (syndrome {syndrome:#x})"
                        ))
                    }
                }
            }
            other => return Err(format!("unhandled vCPU exit reason {other}")),
        }
    }
}

/// Set up and run a cloned thread's vCPU from the register block `clone` snapshotted.
/// Called from `runtime::child_entry` on the new host thread, after the thread's state
/// is installed.
pub(crate) fn run_child(start_regs: u64, tls: Option<u64>) -> Result<i32, String> {
    let start = HVF_START
        .get()
        .expect("HVF_START installed by run_guest_hvf");
    let mut vcpu = Vcpu::create()?;
    register_vcpu(vcpu.id());
    // This vCPU's own SP_EL1 scratch: the vector entry pushes its frame there, so it must
    // not be the main vCPU's (or any other's) — concurrent exceptions would clobber it.
    // The page is mapped EL1-only on allocation, like the vector page.
    let scratch_top = {
        let mut mem = lock_mem();
        let page = mem.page_size();
        let scratch = alloc_scratch_page(&mut mem)?;
        mark_page_el1(&mut mem, start.ttbr0, scratch)?;
        scratch + page
    };
    {
        // SAFETY: `clone_thread` leaked this block for exactly this thread.
        let regs = unsafe { Box::from_raw(start_regs as *mut [u64; THREAD_REGS]) };
        let sp = regs[THREAD_REGS_SP];
        let pc = regs[THREAD_REGS_PC];
        let tp = tls.or_else(|| with_thread(|t| t.tp())).unwrap_or(start.tp);
        let mut r = vcpu.regs();
        restore_regs(&mut r, &regs);
        drop(regs);
        setup_vcpu(&mut vcpu, start, sp, tp, pc, scratch_top);
    }
    let code = run_vcpu(&mut vcpu, start, scratch_top);
    unregister_vcpu(vcpu.id());
    let _ = vcpu.destroy();
    code
}

// HACK: post-fork os_log repair. `hv_vcpu_create` calls `os_log_create`; in a forked
// process libsystem_trace's cache can hold a key whose page was unmapped at fork time, so
// the child's first `hv_vcpu_create` faults in `_os_log_find`. The handler skips exactly
// that node — recognized by the faulting instruction being `ldrh w9, [x8, #2]` inside
// libsystem_trace — and simply does not fire if Apple's codegen changes.

/// `ldrh w9, [x8, #2]` — the one instruction that faults on the dangling key.
const LDRH_W9_X8_2: u32 = 0x7940_0509;
/// Anything within this far of libsystem_trace's base counts as "inside it" (the image is
/// small).
const OS_LOG_WINDOW: u64 = 0x40_0000;
/// The registry node's next pointer, at +0x10 in the node (the dangling key is at +0x18).
const NODE_NEXT: u64 = 0x10;
/// `_os_log_find` walk offsets from the faulting pc: loop head back 4, not-found exit
/// forward 0x30 (fault at +0x40, loop at +0x3c, not-found at +0x70 in the disassembly).
const LOOP_HEAD_BACK: u64 = 4;
const MISS_EXIT_FWD: u64 = 0x30;
/// x20 in the saved ucontext (`sys::ucontext::UC_X0` is x0's offset).
const UC_X20: usize = sys::ucontext::UC_X0 + 8 * 20;

/// libsystem_trace's image base in this process, cached when the child handler is
/// installed. 0 = unknown, handler stays out of the way.
static OS_LOG_IMAGE_BASE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Cache libsystem_trace's base via the real `os_log_create` (RTLD_NEXT skips any
/// main-executable symbol of the same name). Ordinary context only.
fn cache_os_log_image_base() {
    use std::sync::atomic::Ordering;
    #[repr(C)]
    struct DlInfo {
        dli_fname: *const i8,
        dli_fbase: *mut std::ffi::c_void,
        dli_sname: *const i8,
        dli_saddr: *mut std::ffi::c_void,
    }
    extern "C" {
        fn dlsym(handle: *mut std::ffi::c_void, symbol: *const i8) -> *mut std::ffi::c_void;
        fn dladdr(addr: *const std::ffi::c_void, info: *mut DlInfo) -> i32;
    }
    let real = unsafe { dlsym(-1isize as *mut std::ffi::c_void, c"os_log_create".as_ptr()) };
    if real.is_null() {
        return;
    }
    let mut di = DlInfo {
        dli_fname: std::ptr::null(),
        dli_fbase: std::ptr::null_mut(),
        dli_sname: std::ptr::null(),
        dli_saddr: std::ptr::null_mut(),
    };
    unsafe { dladdr(real, &mut di) };
    OS_LOG_IMAGE_BASE.store(di.dli_fbase as u64, Ordering::Relaxed);
}

/// Child-side SIGSEGV handler installed right after `fork`: if the fault is the known
/// dangling-key read in `_os_log_find`, skip the node — advance the walk (x20 = [x20 +
/// NODE_NEXT]) and resume at the loop head, or at the not-found exit when the node was the
/// last. The lookup then misses and `os_log_create` inserts a fresh node. Anything else is
/// fatal as usual.
extern "C" fn os_log_skip_dangling_node(
    sig: i32,
    _info: *mut std::ffi::c_void,
    uc: *mut std::ffi::c_void,
) {
    use std::sync::atomic::Ordering;
    let pc = sys::uc_get(uc, sys::ucontext::UC_PC);
    let base = OS_LOG_IMAGE_BASE.load(Ordering::Relaxed);
    let in_trace = base != 0 && pc.wrapping_sub(base) < OS_LOG_WINDOW;
    let insn = unsafe { std::ptr::read_unaligned(pc as *const u32) };
    if in_trace && insn == LDRH_W9_X8_2 {
        let node = sys::uc_get(uc, UC_X20);
        let next = unsafe { std::ptr::read_unaligned((node + NODE_NEXT) as *const u64) };
        sys::uc_set(uc, UC_X20, next);
        let resume = if next == 0 {
            pc + MISS_EXIT_FWD
        } else {
            pc - LOOP_HEAD_BACK
        };
        sys::uc_set(uc, sys::ucontext::UC_PC, resume);
        return;
    }
    sys::exit_now(128 + sig);
}
