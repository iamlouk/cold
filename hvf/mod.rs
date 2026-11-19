//! The HVF backend: the loaded ELF runs at guest EL0 inside a cold-managed VM.
//!
//! There is no Linux kernel and no guest OS. A guest `svc` is taken to EL1, whose vector
//! page cold fills with `hvc #0`, so the syscall reaches cold as an HVC64 exit. That
//! removes the whole in-process trap machinery: no `svc` patching, no `tpidr_el0`
//! patching, no SIGTRAP handler, and x18 survives because it is vCPU state.
//!
//! The VM (`hv_vm_create`) is process-global; every guest thread is one host thread
//! owning one vCPU, so guest memory lives in the global [`HVF_MEM`] behind a mutex and
//! the vector/trampoline/page-table addresses in [`HVF_START`].

mod api;
mod mem;
mod vcpu;

pub use mem::{HvfMem, HvfMemGuard};
pub use vcpu::{
    enable_mmu, install_identity_map, install_vector_page, HvfRegs, Vcpu, PSTATE_EL1H,
};

use api::*;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

use crate::mem::{Mem, MemAccess};
use crate::runtime::{
    drive, errno, guest_errno, runtime, with_thread, ChildStart, CloneOp, Engine, ExecOp,
    RegFile, Resume, NREGS, THREAD_REGS, THREAD_REGS_PC, THREAD_REGS_SP, LINUX_SIGSEGV,
    LINUX_EFAULT, LINUX_ENOMEM,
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
        with_thread(|thread| {
            lock_mem_dyn(|mem| runtime().sigreturn(thread, &mut vcpu.regs(), mem))
        })
    }

    /// `clone`: one vCPU per guest thread. The child runs on a new host thread that
    /// creates its own vCPU in the same VM, exactly as `hv_vcpu_create` requires.
    fn clone_thread(&mut self, op: CloneOp) -> u64 {
        // The child's register file is the parent's: Linux copies it, and glibc's wrapper
        // relies on x0/x1 arriving across the `svc`.
        let mut regs = [0u64; THREAD_REGS];
        {
            let r = self.vcpu.regs();
            for i in 0..NREGS {
                regs[i] = r.get(i);
            }
        }
        regs[THREAD_REGS_SP] = op.sp;
        regs[THREAD_REGS_PC] = self.pc;
        regs[0] = 0; // what `clone` returns in the child
        let regs = Box::into_raw(Box::new(regs)) as u64;
        let tid = runtime().take_tid();
        // Both tid words are written before the thread exists, as Linux does. They are
        // guest addresses, so they go through the guest memory, not HostMem.
        let words = [op.child_tid, op.parent_tid];
        for (i, &addr) in words.iter().enumerate() {
            if addr != 0 && lock_mem().write_u32(addr, tid as u32).is_err() {
                for &a in &words[..i] {
                    if a != 0 {
                        let _ = lock_mem().write_u32(a, 0);
                    }
                }
                drop(unsafe { Box::from_raw(regs as *mut [u64; THREAD_REGS]) });
                return errno(LINUX_EFAULT);
            }
        }
        let start = Box::new(ChildStart { op, tid, stub: 0, regs });
        let arg = Box::into_raw(start);
        // SAFETY: the box is leaked for the child, which takes ownership in `child_entry`.
        match unsafe { sys::spawn_host_thread(crate::runtime::child_entry, arg as *mut c_void) } {
            Ok(handle) => {
                runtime().threads.insert(tid, handle);
                tid
            }
            Err(e) => {
                drop(unsafe { Box::from_raw(arg) });
                drop(unsafe { Box::from_raw(regs as *mut [u64; THREAD_REGS]) });
                for &a in words.iter().filter(|&&a| a != 0) {
                    let _ = lock_mem().write_u32(a, 0);
                }
                guest_errno(e)
            }
        }
    }

    /// `fork`: the VM does not survive a live `fork`, so tear it down first, then rebuild
    /// both sides from the inherited COW pages. Only the calling thread's vCPU exists:
    /// `fork_guest` refuses a multithreaded guest.
    fn fork(&mut self) -> u64 {
        // Capture the full vCPU state before the teardown.
        let mut saved = [0u64; THREAD_REGS];
        let mut sysregs = [0u64; 10];
        {
            let r = self.vcpu.regs();
            for i in 0..NREGS {
                saved[i] = r.get(i);
            }
            saved[THREAD_REGS_SP] = r.sp();
            saved[THREAD_REGS_PC] = self.pc;
            sysregs[0] = r.sp_el1();
            sysregs[1] = r.elr();
            sysregs[2] = r.spsr();
            sysregs[3] = r.vbar();
            sysregs[4] = r.ttbr0();
            sysregs[5] = r.sctlr();
            sysregs[6] = 0; // tpidr_el0 is read below
            sysregs[7] = r.mair();
            sysregs[8] = r.tcr();
            // A fresh vCPU resets CPACR_EL1 (FPEN=0b00), which traps every guest SIMD
            // instruction with EC=0x07 — the fork child spun there after the rebuild.
            sysregs[9] = r.cpacr();
        }
        {
            let r = self.vcpu.regs();
            sysregs[6] = r.tpidr();
        }
        // Destroy this thread's vCPU, then the VM: `hv_vm_destroy` is HV_BUSY while any
        // vCPU exists. After this, `fork` works on both sides (measured).
        let old = std::mem::replace(self.vcpu, Vcpu::none());
        let old_id = old.id();
        if let Err(e) = old.destroy() {
            eprintln!("error: hvf fork: vcpu destroy: {e}");
            return errno(LINUX_ENOMEM);
        }
        unregister_vcpu(old_id);
        if let Err(e) = vm_destroy() {
            eprintln!("error: hvf fork: vm destroy: {e}");
            return errno(LINUX_ENOMEM);
        }
        lock_mem().unpublish();
        let pid = sys::fork_host();
        if std::env::var_os("COLD_HVF_TRACE").is_some() {
            eprintln!("[hvf] fork_host -> {pid}");
        }
        // Both sides rebuild their own VM from the inherited COW pages: re-map the
        // existing host pages, do not allocate new ones.
        let trace = std::env::var_os("COLD_HVF_TRACE").is_some();
        if trace { eprintln!("[hvf] fork: vm_create pid={pid}"); }
        if let Err(e) = vm_create() {
            eprintln!("error: hvf fork: vm create: {e}");
            std::process::exit(1);
        }
        if trace { eprintln!("[hvf] fork: publish_all pid={pid}"); }
        if let Err(e) = lock_mem().publish_all() {
            eprintln!("error: hvf fork: republish: {e}");
            std::process::exit(1);
        }
        if trace { eprintln!("[hvf] fork: vcpu_create pid={pid}"); }
        let mut vcpu = match Vcpu::create() {
            Ok(v) => v,
            Err(e) => {
                eprintln!("error: hvf fork: vcpu create: {e}");
                std::process::exit(1);
            }
        };
        if trace { eprintln!("[hvf] fork: vcpu created pid={pid}"); }
        register_vcpu(vcpu.id());
        if trace { eprintln!("[hvf] fork: vcpu registered pid={pid}"); }
        {
            let mut r = vcpu.regs();
            for (i, &v) in saved.iter().enumerate().take(NREGS) {
                r.set(i, v);
            }
            r.set_sp(saved[THREAD_REGS_SP]);
            r.set_pc(saved[THREAD_REGS_PC]);
            r.set_sp_el1(sysregs[0]);
            r.set_elr(sysregs[1]);
            r.set_spsr(sysregs[2]);
            r.set_vbar(sysregs[3]);
            r.set_ttbr0(sysregs[4]);
            r.set_sctlr(sysregs[5]);
            r.set_tpidr(sysregs[6]);
            r.set_mair(sysregs[7]);
            r.set_tcr(sysregs[8]);
            r.set_cpacr(sysregs[9]);
        }
        *self.vcpu = vcpu;
        if std::env::var_os("COLD_HVF_TRACE").is_some() {
            eprintln!("[hvf] fork rebuilt vcpu, pid={pid}");
        }
        if pid == 0 {
            // The child's main thread is this one, with no joiner on its clear_tid word.
            let mut rt = runtime();
            rt.main_handle = sys::current_host_thread();
            rt.forked = true;
            drop(rt);
            with_thread(|thread| thread.clear_tid = 0);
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
        let old = std::mem::replace(self.vcpu, Vcpu::none());
        let old_id = old.id();
        let _ = old.destroy();
        unregister_vcpu(old_id);
        let _ = vm_destroy();
        lock_mem().unpublish();
        if std::env::var_os("COLD_HVF_TRACE").is_some() {
            eprintln!("[hvf] execv {:?} envp_len={}", op.argv, op.envp.len());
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
    /// The initial `SP_EL1`, reset before every run.
    pub scratch_top: u64,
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

pub(crate) fn register_vcpu_pub(id: hv_vcpu_t) { register_vcpu(id) }

fn register_vcpu(id: hv_vcpu_t) {
    HVF_VCPUS.lock().unwrap_or_else(|e| e.into_inner()).push(id);
}

pub(crate) fn unregister_vcpu_pub(id: hv_vcpu_t) { unregister_vcpu(id) }

fn unregister_vcpu(id: hv_vcpu_t) {
    HVF_VCPUS.lock().unwrap_or_else(|e| e.into_inner()).retain(|&v| v != id);
}

/// Point a fresh vCPU at the entry stub and arm the MMU/vector state. The first entry
/// starts at EL0t directly: HVF honours `HV_REG_CPSR = 0`.
pub fn setup_vcpu(vcpu: &mut Vcpu, start: &HvfStart, sp: u64, tp: u64, pc: u64) {
    let mut regs = vcpu.regs();
    regs.set_sp(sp);
    regs.set_tpidr(tp);
    if std::env::var_os("COLD_HVF_TRACE").is_some() {
        eprintln!("[hvf] setup tpidr set={tp:#x} readback={:#x}", regs.tpidr());
    }
    regs.set_vbar(start.vbar);
    regs.set_sp_el1(start.scratch_top);
    enable_mmu(&mut regs, start.ttbr0);
    regs.set_pc(pc);
    regs.set_pstate(0);
}

/// Run one vCPU's guest until it exits, and return the exit code.
pub fn run_vcpu(vcpu: &mut Vcpu, start: &HvfStart) -> Result<i32, String> {
    if std::env::var_os("COLD_HVF_TRACE").is_some() {
        let id = vcpu.id();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(2));
            let _ = vcpus_exit(id);
        });
    }
    loop {
        vcpu.regs().set_sp_el1(start.scratch_top);
        let (reason, syndrome, fault) = {
            let exit = vcpu.run()?;
            (
                exit.reason,
                exit.exception.syndrome,
                exit.exception.virtual_address,
            )
        };
        if std::env::var_os("COLD_HVF_TRACE").is_some() {
            let r = vcpu.regs();
            eprintln!(
                "[hvf] exit reason={reason} synd={syndrome:#x} pc={:#x} cpsr={:#x} sp_el1={:#x} \
                 lr={:#x} sp0={:#x} x0={:#x} x1={:#x}",
                r.pc(), r.pstate(), r.sp_el1(), r.x(30), r.sp(), r.x(0), r.x(1)
            );
        }
        match reason {
            HV_EXIT_CANCELED => {
                let r = vcpu.regs();
                let ttbr0 = r.ttbr0();
                let tables = if let Ok(mem) = Ok::<_, String>(lock_mem()) {
                    let l2 = mem.read_u64(ttbr0 + 0x1000 + 32).unwrap_or(0) & !0xfff;
                    let l2_0 = mem.read_u64(l2).unwrap_or(0);
                    let l3 = l2_0 & !0xfff;
                    let vidx = (0x10005c200u64 >> 12) & 0x1ff;
                    format!(
                        " l0[0]={:#x} l1[4]={:#x} l2[0]={:#x} l3[{vidx}]={:#x}",
                        mem.read_u64(ttbr0).unwrap_or(0),
                        mem.read_u64(ttbr0 + 0x1000 + 32).unwrap_or(0),
                        l2_0,
                        mem.read_u64(l3 + vidx * 8).unwrap_or(0),
                    )
                } else {
                    String::new()
                };
                return Err(format!(
                    "watchdog: pc={:#x} cpsr={:#x} sp0={:#x} sp1={:#x} lr={:#x} x8={} esr={:#x} far={:#x} elr={:#x} spsr={:#x} ttbr0={ttbr0:#x} sctlr={:#x}{tables}",
                    r.pc(), r.pstate(), r.sp(), r.sp_el1(), r.x(30), r.nr(),
                    r.esr(), r.far(), r.elr(), r.spsr(), r.sctlr()
                ));
            }
            HV_EXIT_VTIMER => {
                // No virtual timer is armed, so mask it and carry on rather than spin.
                vcpu_set_vtimer_mask(vcpu.id(), true)
                    .map_err(|e| format!("hv_vcpu_set_vtimer_mask failed: {e}"))?;
            }
            HV_EXIT_EXCEPTION => match exception_class(syndrome) {
                EC_HVC64 => {
                    // The vector entry stashed the guest's `ELR_EL1` on the `SP_EL1` frame,
                    // because the `hvc` overwrote it with its own return address.
                    let (pc, spsr, nr, a) = {
                        let regs = vcpu.regs();
                        let frame = regs.sp_el1();
                        let mem = lock_mem();
                        (
                            mem.read_u64(frame + 8)?,
                            mem.read_u64(frame + 24)?,
                            regs.nr(),
                            regs.args(),
                        )
                    };
                    if std::env::var_os("COLD_HVF_TRACE").is_some() {
                        let r = vcpu.regs();
                        let insn = lock_mem().read_u32(pc.wrapping_sub(4)).unwrap_or(0);
                        eprintln!(
                            "[hvf] hvc pc={pc:#x} insn={insn:#010x} spsr={spsr:#x} nr={nr} \
                             elr={:#x} esr={:#x} far={:#x} args={a:?}",
                            r.elr(), r.esr(), r.far()
                        );
                    } else if crate::sys::verbose() >= 2 {
                        let name = crate::runtime::syscall_name(nr).unwrap_or("?");
                        eprintln!(
                            "[svc] hvf {name}({:#x}, {:#x}, {:#x}, {:#x}, {:#x}, {:#x})",
                            a[0], a[1], a[2], a[3], a[4], a[5]
                        );
                    }
                    let resume = {
                        let mut engine = HvfEngine { vcpu: &mut *vcpu, pc };
                        drive(&mut engine, nr, a)
                    };
                    if std::env::var_os("COLD_HVF_TRACE").is_some() {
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
                            // handler delivers before resuming.
                            let delivered = with_thread(|thread| {
                                let mut rt = runtime();
                                match rt.take_pending(thread) {
                                    Some(sig) => {
                                        rt.deliver(thread, sig, &mut regs, &mut *lock_mem())
                                    }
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
                        Resume::Exit(code) | Resume::ExitProcess(code) => return Ok(code),
                    }
                }
                EC_DATA_ABORT_LOWER | EC_DATA_ABORT_SAME => {
                    // A fault on an address the guest may not touch is SIGSEGV: build the
                    // frame and point the vCPU at the handler, no host signal involved.
                    let delivered = with_thread(|thread| {
                        let mut rt = runtime();
                        let mut regs = vcpu.regs();
                        rt.deliver(thread, LINUX_SIGSEGV, &mut regs, &mut *lock_mem())
                    });
                    if delivered {
                        let mut regs = vcpu.regs();
                        let (rpc, rspsr) = (regs.pc(), regs.pstate());
                        resume_guest(&mut regs, start.trampoline, rpc, rspsr);
                        continue;
                    }
                    if std::env::var_os("COLD_HVF_TRACE").is_some() {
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
                        eprintln!("[hvf]   pid={} live={} regions={:?}", std::process::id(), mem.is_live(), mem.region_list());
                    }
                    return Ok(128 + LINUX_SIGSEGV as i32);
                }
                EC_INSN_ABORT_LOWER => {
                    return Err(format!(
                        "guest instruction abort at {fault:#x} (syndrome {syndrome:#x})"
                    ))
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
            },
            other => return Err(format!("unhandled vCPU exit reason {other}")),
        }
    }
}

/// Set up and run a cloned thread's vCPU from the register block `clone` snapshotted.
/// Called from `runtime::child_entry` on the new host thread, after the thread's state
/// is installed.
pub(crate) fn run_child(start_regs: u64, tls: Option<u64>) -> Result<i32, String> {
    let start = HVF_START.get().expect("HVF_START installed by run_guest_hvf");
    let mut vcpu = Vcpu::create()?;
    register_vcpu(vcpu.id());
    {
        // SAFETY: `clone_thread` leaked this block for exactly this thread.
        let regs = unsafe { Box::from_raw(start_regs as *mut [u64; THREAD_REGS]) };
        let mut r = vcpu.regs();
        for (i, &v) in regs.iter().enumerate().take(NREGS) {
            r.set(i, v);
        }
        let sp = regs[THREAD_REGS_SP];
        let pc = regs[THREAD_REGS_PC];
        let tp = tls.or_else(|| with_thread(|t| t.tp)).unwrap_or(start.tp);
        drop(regs);
        setup_vcpu(&mut vcpu, start, sp, tp, pc);
    }
    let code = run_vcpu(&mut vcpu, start);
    unregister_vcpu(vcpu.id());
    let _ = vcpu.destroy();
    code
}
