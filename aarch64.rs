//! aarch64 (EM_AARCH64) relocation implementation.

use super::arch::{page, read_u32, write_u32, write_u64, Arch, DynKind};
// aarch64 relocation types (ELF for the Arm 64-bit Architecture)
pub const R_AARCH64_ABS64: u32 = 257;
pub const R_AARCH64_ADR_PREL_PG_HI21: u32 = 275;
pub const R_AARCH64_ADD_ABS_LO12_NC: u32 = 277;
pub const R_AARCH64_JUMP26: u32 = 282;
pub const R_AARCH64_CALL26: u32 = 283;
pub const R_AARCH64_RELATIVE: u32 = 1027;
pub const R_AARCH64_COPY: u32 = 1024;
pub const R_AARCH64_GLOB_DAT: u32 = 1025;
pub const R_AARCH64_JUMP_SLOT: u32 = 1026;
pub const R_AARCH64_IRELATIVE: u32 = 1032;

// Instruction encodings the loader patches (see load.rs).
pub const AARCH64_SVC0: u32 = 0xD400_0001; // svc #0
/// `brk #0`: the loader rewrites every `svc #0` to this and emulates the
/// syscall from a SIGTRAP handler. A register-based trampoline (`blr x16`)
/// cannot work: x16/x17 are ordinary scratch registers that real guests
/// (musl's `_start_c`, `__libc_start_main`) use for their own tail calls.
pub const AARCH64_BRK0: u32 = 0xD420_0000;
pub const AARCH64_B: u32 = 0x1400_0000; // b <imm26>

pub(crate) struct AArch64;

impl Arch for AArch64 {
    fn abs64(&self) -> u32 {
        R_AARCH64_ABS64
    }
    fn relative(&self) -> u32 {
        R_AARCH64_RELATIVE
    }
    fn dyn_kind(&self, rtype: u32) -> DynKind {
        match rtype {
            R_AARCH64_RELATIVE => DynKind::Relative,
            R_AARCH64_ABS64 | R_AARCH64_GLOB_DAT | R_AARCH64_JUMP_SLOT => DynKind::Sym,
            R_AARCH64_COPY => DynKind::Copy,
            R_AARCH64_IRELATIVE => DynKind::Irelative,
            _ => DynKind::Skip,
        }
    }
    fn apply(
        &self,
        rtype: u32,
        image: &mut [u8],
        place: u64,
        s: u64,
        a: i64,
        p: u64,
    ) -> Result<(), String> {
        let sa = s.wrapping_add(a as u64);
        match rtype {
            R_AARCH64_ABS64 => write_u64(image, place, sa),
            R_AARCH64_CALL26 | R_AARCH64_JUMP26 => {
                let delta = sa.wrapping_sub(p) as i64;
                if delta % 4 != 0 || delta < -(1 << 27) || delta >= (1 << 27) {
                    return Err(format!("branch out of range: delta {delta:#x}"));
                }
                let old = read_u32(image, place)?;
                let imm26 = ((delta >> 2) as u32) & 0x03ff_ffff;
                write_u32(image, place, (old & 0xfc00_0000) | imm26)
            }
            R_AARCH64_ADR_PREL_PG_HI21 => {
                let delta_pages = (page(sa) as i64 - page(p) as i64) >> 12;
                if delta_pages < -(1 << 20) || delta_pages >= (1 << 20) {
                    return Err(format!("adrp out of range: {delta_pages:#x} pages"));
                }
                let imm21 = delta_pages as u32 & 0x1f_ffff;
                let immlo = (imm21 & 0x3) << 29;
                let immhi = (imm21 >> 2) << 5;
                let old = read_u32(image, place)?;
                write_u32(image, place, (old & 0x9f00_00ff) | immlo | immhi)
            }
            R_AARCH64_ADD_ABS_LO12_NC => {
                let imm12 = ((sa & 0xfff) << 10) as u32;
                let old = read_u32(image, place)?;
                write_u32(image, place, (old & 0xffc0_03ff) | imm12)
            }
            other => Err(format!("aarch64: unsupported relocation type {other}")),
        }
    }
}
