//! The guest's register file, as the syscall ABI and the signal frame see it.
//!
//! Every engine keeps its registers somewhere different — the kernel's signal frame for the
//! in-process aarch64 guest, the interpreter's `CPU`, the vCPU under HVF — so the syscall and
//! signal code goes through this instead of naming one of them.

use std::ffi::c_void;

use super::*;

/// x0..x30: the general-purpose registers a syscall or a signal frame can name.
pub(crate) const NREGS: usize = 31;
/// x30, the link register: where a guest handler returns to, so `deliver` points it at the restorer.
pub(crate) const REG_LR: usize = 30;

/// The guest's register file.
pub(crate) trait RegFile {
    /// x8: the syscall number.
    fn nr(&self) -> u64;
    /// x0..x5: the syscall arguments.
    fn args(&self) -> [u64; 6];
    /// x0: the syscall result.
    fn set_ret(&mut self, v: u64);
    fn pc(&self) -> u64;
    fn set_pc(&mut self, v: u64);
    fn sp(&self) -> u64;
    fn set_sp(&mut self, v: u64);
    /// The guest's processor state word: CPSR on aarch64, meaningless elsewhere.
    fn pstate(&self) -> u64;
    fn set_pstate(&mut self, v: u64);
    /// x0..x30.
    fn get(&self, i: usize) -> u64;
    fn set(&mut self, i: usize, v: u64);
    /// x0..x30, for a `clone` child.
    fn snapshot(&self) -> [u64; NREGS] {
        let mut out = [0u64; NREGS];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = self.get(i);
        }
        out
    }
}

/// The in-process aarch64 guest: its registers are the kernel's signal frame.
///
/// x0..x30 are contiguous in the frame, so `get`/`set` are one offset each.
pub(crate) struct UcontextRegs {
    uc: *mut c_void,
}

impl UcontextRegs {
    pub(crate) fn new(uc: *mut c_void) -> Self {
        Self { uc }
    }
}

impl RegFile for UcontextRegs {
    fn nr(&self) -> u64 {
        sys::uc_get(self.uc, sys::ucontext::UC_X8)
    }

    fn args(&self) -> [u64; 6] {
        let mut a = [0u64; 6];
        for (i, slot) in a.iter_mut().enumerate() {
            *slot = sys::uc_get(self.uc, sys::ucontext::UC_X0 + 8 * i);
        }
        a
    }

    fn set_ret(&mut self, v: u64) {
        sys::uc_set(self.uc, sys::ucontext::UC_X0, v);
    }

    fn pc(&self) -> u64 {
        sys::uc_get(self.uc, sys::ucontext::UC_PC)
    }

    fn set_pc(&mut self, v: u64) {
        sys::uc_set(self.uc, sys::ucontext::UC_PC, v);
    }

    fn sp(&self) -> u64 {
        sys::uc_get(self.uc, sys::ucontext::UC_SP)
    }

    fn set_sp(&mut self, v: u64) {
        sys::uc_set(self.uc, sys::ucontext::UC_SP, v);
    }

    fn pstate(&self) -> u64 {
        sys::uc_get(self.uc, sys::ucontext::UC_CPSR)
    }

    fn set_pstate(&mut self, v: u64) {
        sys::uc_set(self.uc, sys::ucontext::UC_CPSR, v);
    }

    fn get(&self, i: usize) -> u64 {
        assert!(i < NREGS, "x{i} is not a general-purpose register");
        sys::uc_get(self.uc, sys::ucontext::UC_X0 + 8 * i)
    }

    fn set(&mut self, i: usize, v: u64) {
        assert!(i < NREGS, "x{i} is not a general-purpose register");
        sys::uc_set(self.uc, sys::ucontext::UC_X0 + 8 * i, v);
    }
}

/// The rv64 interpreter's registers. It has no PSTATE, and nothing that reads one can reach it.
#[cfg(feature = "rv64")]
pub(crate) struct CpuRegs<'a> {
    cpu: &'a mut CPU,
}

#[cfg(feature = "rv64")]
impl<'a> CpuRegs<'a> {
    pub(crate) fn new(cpu: &'a mut CPU) -> Self {
        Self { cpu }
    }
}

#[cfg(feature = "rv64")]
impl RegFile for CpuRegs<'_> {
    fn nr(&self) -> u64 {
        self.cpu.reg(REG_A7)
    }

    fn args(&self) -> [u64; 6] {
        [REG_A0, REG_A1, REG_A2, REG_A3, REG_A4, REG_A5].map(|r| self.cpu.reg(r))
    }

    fn set_ret(&mut self, v: u64) {
        self.cpu.set_reg(REG_A0, v);
    }

    fn pc(&self) -> u64 {
        self.cpu.pc()
    }

    fn set_pc(&mut self, v: u64) {
        self.cpu.set_pc(v);
    }

    fn sp(&self) -> u64 {
        self.cpu.reg(REG_SP)
    }

    fn set_sp(&mut self, v: u64) {
        self.cpu.set_reg(REG_SP, v);
    }

    fn pstate(&self) -> u64 {
        0
    }

    fn set_pstate(&mut self, _v: u64) {}

    fn get(&self, i: usize) -> u64 {
        assert!(i < NREGS, "x{i} is not a general-purpose register");
        self.cpu.reg(i as u8)
    }

    fn set(&mut self, i: usize, v: u64) {
        assert!(i < NREGS, "x{i} is not a general-purpose register");
        self.cpu.set_reg(i as u8, v);
    }
}
