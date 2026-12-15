//! A thin wrapper over the generated Hypervisor.framework bindings.
//!
//! bindgen emits prefixed names (`hv_reg_t_HV_REG_X18`) and an anonymous enum for the
//! error codes, so this module aliases them to the plain names and turns `hv_return_t`
//! into a `Result`.

#![allow(
    non_camel_case_types,
    non_snake_case,
    non_upper_case_globals,
    dead_code,
    clippy::upper_case_acronyms
)]

use std::fmt;

include!(concat!(env!("OUT_DIR"), "/hvf_bindings.rs"));

/// The framework's error codes, as a Rust error.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HvError(pub hv_return_t);

impl HvError {
    /// The header's name for this code, for a message a human can act on.
    pub fn name(self) -> &'static str {
        match self.0 {
            HV_SUCCESS => "HV_SUCCESS",
            HV_ERROR => "HV_ERROR",
            HV_BUSY => "HV_BUSY",
            HV_BAD_ARGUMENT => "HV_BAD_ARGUMENT",
            HV_NO_RESOURCES => "HV_NO_RESOURCES",
            HV_NO_DEVICE => "HV_NO_DEVICE",
            HV_DENIED => "HV_DENIED",
            HV_UNSUPPORTED => "HV_UNSUPPORTED",
            _ => "HV_?",
        }
    }
}

impl fmt::Debug for HvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({:#x})", self.name(), self.0)
    }
}

impl fmt::Display for HvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({:#x})", self.name(), self.0)
    }
}

pub type HvResult<T = ()> = Result<T, HvError>;

/// Turn a raw `hv_return_t` into a `Result`.
pub fn check(rc: hv_return_t) -> HvResult {
    if rc == HV_SUCCESS {
        Ok(())
    } else {
        Err(HvError(rc))
    }
}

// The plain names the rest of `hvf/` uses.
pub const HV_REG_PC: hv_reg_t = hv_reg_t_HV_REG_PC;
pub const HV_REG_CPSR: hv_reg_t = hv_reg_t_HV_REG_CPSR;
pub const HV_SYS_REG_SP_EL0: hv_sys_reg_t = hv_sys_reg_t_HV_SYS_REG_SP_EL0;
pub const HV_SYS_REG_SP_EL1: hv_sys_reg_t = hv_sys_reg_t_HV_SYS_REG_SP_EL1;
pub const HV_SYS_REG_SCTLR_EL1: hv_sys_reg_t = hv_sys_reg_t_HV_SYS_REG_SCTLR_EL1;
pub const HV_SYS_REG_CPACR_EL1: hv_sys_reg_t = hv_sys_reg_t_HV_SYS_REG_CPACR_EL1;
pub const HV_SYS_REG_MAIR_EL1: hv_sys_reg_t = hv_sys_reg_t_HV_SYS_REG_MAIR_EL1;
pub const HV_SYS_REG_TCR_EL1: hv_sys_reg_t = hv_sys_reg_t_HV_SYS_REG_TCR_EL1;
pub const HV_SYS_REG_TTBR0_EL1: hv_sys_reg_t = hv_sys_reg_t_HV_SYS_REG_TTBR0_EL1;
pub const HV_SYS_REG_TPIDR_EL0: hv_sys_reg_t = hv_sys_reg_t_HV_SYS_REG_TPIDR_EL0;
pub const HV_SYS_REG_ELR_EL1: hv_sys_reg_t = hv_sys_reg_t_HV_SYS_REG_ELR_EL1;
pub const HV_SYS_REG_SPSR_EL1: hv_sys_reg_t = hv_sys_reg_t_HV_SYS_REG_SPSR_EL1;
pub const HV_SYS_REG_VBAR_EL1: hv_sys_reg_t = hv_sys_reg_t_HV_SYS_REG_VBAR_EL1;
pub const HV_SYS_REG_ESR_EL1: hv_sys_reg_t = hv_sys_reg_t_HV_SYS_REG_ESR_EL1;
pub const HV_SYS_REG_FAR_EL1: hv_sys_reg_t = hv_sys_reg_t_HV_SYS_REG_FAR_EL1;
pub const HV_EXIT_EXCEPTION: hv_exit_reason_t = hv_exit_reason_t_HV_EXIT_REASON_EXCEPTION;
pub const HV_EXIT_CANCELED: hv_exit_reason_t = hv_exit_reason_t_HV_EXIT_REASON_CANCELED;
pub const HV_EXIT_VTIMER: hv_exit_reason_t = hv_exit_reason_t_HV_EXIT_REASON_VTIMER_ACTIVATED;

/// x0..x30 are contiguous in `hv_reg_t`, so a register index is its own encoding.
pub fn xreg(i: usize) -> hv_reg_t {
    assert!(i <= 30, "x{i} is not a general-purpose register");
    i as hv_reg_t
}

/// The exception class, from the top six bits of an exception syndrome.
pub fn exception_class(syndrome: u64) -> u64 {
    syndrome >> 26
}

/// `EC` for an `svc` executed at AArch64 from EL0: the guest's syscall. The EL1 vector
/// entry turns every EL0 exception into an `hvc` exit, so the exit record's syndrome is
/// always `EC_HVC64`; the real class stays in `ESR_EL1` and cold reads it from there.
pub const EC_SVC64: u64 = 0x15;
/// `EC` for an `hvc` executed at AArch64: how every guest exception reaches cold.
pub const EC_HVC64: u64 = 0x16;
/// `EC` for a `brk` executed at AArch64 from EL0: the loader's call stubs (`dlfcn` hook,
/// a patched `svc`). The immediate is in the low 16 bits of the syndrome.
pub const EC_BRK_LOWER: u64 = 0x3c;
/// `EC` for a data abort taken from a lower exception level: a guest page fault.
pub const EC_DATA_ABORT_LOWER: u64 = 0x24;
/// `EC` for a data abort from the same exception level.
pub const EC_DATA_ABORT_SAME: u64 = 0x25;
/// `EC` for an instruction abort from a lower exception level.
pub const EC_INSN_ABORT_LOWER: u64 = 0x20;
/// `EC` for a trapped `WFI`/`WFE`.
pub const EC_WFX: u64 = 0x01;

/// The instruction that fills the EL1 vector page: `hvc #0`.
pub const INSN_HVC_0: u32 = 0xD400_0002;
/// `eret`: return to the EL and pc in `SPSR_EL1`/`ELR_EL1`.
pub const INSN_ERET: u32 = 0xD69F_03E0;

// ---------------------------------------------------------------------------
// Safe wrappers.
//
// The framework is process-global and every call is sound as long as the caller passes a
// vCPU or VM it owns and a host pointer it allocated. Wrapping them here keeps the
// `unsafe` in one place instead of at every call site.
// ---------------------------------------------------------------------------

pub fn vm_create() -> HvResult {
    unsafe { check(hv_vm_create(std::ptr::null_mut())) }
}

pub fn vm_destroy() -> HvResult {
    unsafe { check(hv_vm_destroy()) }
}

/// Allocate `len` host pages the framework can map. Freed with [`vm_deallocate`].
pub fn vm_allocate(len: usize) -> HvResult<*mut u8> {
    let mut p: *mut std::ffi::c_void = std::ptr::null_mut();
    unsafe { check(hv_vm_allocate(&mut p, len, 0))? };
    Ok(p as *mut u8)
}

/// Map `len` host pages at `ipa` into the VM.
///
/// # Safety
/// `host` must point to `len` bytes from [`vm_allocate`] (or a page-aligned sub-range of
/// one) that is not already mapped into any VM at `ipa`.
pub unsafe fn vm_map(host: *mut u8, ipa: u64, len: usize, flags: hv_memory_flags_t) -> HvResult {
    unsafe { check(hv_vm_map(host as *mut std::ffi::c_void, ipa, len, flags)) }
}

pub fn vm_unmap(ipa: u64, len: usize) -> HvResult {
    unsafe { check(hv_vm_unmap(ipa, len)) }
}

/// Free pages from [`vm_allocate`]. `addr`/`len` must be host-page-aligned.
pub fn vm_deallocate(host: *mut u8, len: usize) -> HvResult {
    unsafe { check(hv_vm_deallocate(host as *mut std::ffi::c_void, len)) }
}

pub fn vm_protect(ipa: u64, len: usize, flags: hv_memory_flags_t) -> HvResult {
    unsafe { check(hv_vm_protect(ipa, len, flags)) }
}

/// Create a vCPU for the calling thread. The exit record stays valid for the vCPU's life.
pub fn vcpu_create() -> HvResult<(hv_vcpu_t, *mut hv_vcpu_exit_t)> {
    let mut vcpu: hv_vcpu_t = 0;
    let mut exit: *mut hv_vcpu_exit_t = std::ptr::null_mut();
    unsafe {
        check(hv_vcpu_create(
            &mut vcpu,
            &mut exit,
            hv_vcpu_config_create(),
        ))?
    };
    Ok((vcpu, exit))
}

pub fn vcpu_destroy(vcpu: hv_vcpu_t) -> HvResult {
    unsafe { check(hv_vcpu_destroy(vcpu)) }
}

/// Break a running `hv_vcpu_run` on this vCPU. Callable from any thread.
pub fn vcpus_exit(vcpu: hv_vcpu_t) -> HvResult {
    let mut v = vcpu;
    unsafe { check(hv_vcpus_exit(&mut v, 1)) }
}

pub fn vcpu_run(vcpu: hv_vcpu_t) -> HvResult {
    unsafe { check(hv_vcpu_run(vcpu)) }
}

pub fn vcpu_get_reg(vcpu: hv_vcpu_t, reg: hv_reg_t) -> HvResult<u64> {
    let mut v = 0u64;
    unsafe { check(hv_vcpu_get_reg(vcpu, reg, &mut v))? };
    Ok(v)
}

pub fn vcpu_set_reg(vcpu: hv_vcpu_t, reg: hv_reg_t, value: u64) -> HvResult {
    unsafe { check(hv_vcpu_set_reg(vcpu, reg, value)) }
}

pub fn vcpu_get_sys(vcpu: hv_vcpu_t, reg: hv_sys_reg_t) -> HvResult<u64> {
    let mut v = 0u64;
    unsafe { check(hv_vcpu_get_sys_reg(vcpu, reg, &mut v))? };
    Ok(v)
}

pub fn vcpu_set_sys(vcpu: hv_vcpu_t, reg: hv_sys_reg_t, value: u64) -> HvResult {
    unsafe { check(hv_vcpu_set_sys_reg(vcpu, reg, value)) }
}

pub fn vcpu_set_vtimer_mask(vcpu: hv_vcpu_t, masked: bool) -> HvResult {
    unsafe { check(hv_vcpu_set_vtimer_mask(vcpu, masked)) }
}
