//! aarch64 (EM_AARCH64) relocation implementation, plus the two instruction
//! sequences the loader needs: the `svc` -> `brk` rewrite and the entry stub.

use super::arch::{page, read_u32, write_u32, write_u64, Arch, DynKind, Reloc};

// aarch64 relocation types (ELF for the Arm 64-bit Architecture)
pub const R_AARCH64_ABS64: u32 = 257;
pub const R_AARCH64_ADR_PREL_PG_HI21: u32 = 275;
pub const R_AARCH64_ADD_ABS_LO12_NC: u32 = 277;
pub const R_AARCH64_JUMP26: u32 = 282;
pub const R_AARCH64_CALL26: u32 = 283;
pub const R_AARCH64_COPY: u32 = 1024;
pub const R_AARCH64_GLOB_DAT: u32 = 1025;
pub const R_AARCH64_JUMP_SLOT: u32 = 1026;
pub const R_AARCH64_RELATIVE: u32 = 1027;
pub const R_AARCH64_IRELATIVE: u32 = 1032;

// Instruction encodings the loader patches (see load.rs).
pub const AARCH64_SVC0: u32 = 0xD400_0001; // svc #0
/// `brk #0`: the loader rewrites every `svc #0` to this and emulates the
/// syscall from a SIGTRAP handler. A register-based trampoline (`blr x16`)
/// cannot work: x16/x17 are ordinary scratch registers that real guests
/// (musl's `_start_c`, `__libc_start_main`) use for their own tail calls.
pub const AARCH64_BRK0: u32 = 0xD420_0000;
pub const AARCH64_B: u32 = 0x1400_0000; // b <imm26>
const AARCH64_MOV_SP_X17: u32 = 0x9100_023F; // mov sp, x17
const INSN_SIZE: usize = 4;

/// `ldr x17, [pc, #12]` / `mov sp, x17` / `b entry` / `.quad sp`.
pub const ENTRY_STUB_SIZE: usize = 20;

/// LDR (literal) 64-bit: `ldr x<rt>, <byte_off>` (byte_off must be 4-aligned).
fn ldr_literal(rt: u32, byte_off: u32) -> u32 {
    0x5800_0000 | (((byte_off / 4) & 0x7_ffff) << 5) | rt
}

/// The entry stub: install the guest stack pointer, then branch to `entry`.
/// The loader places it on its own JIT page and seals it RX.
pub fn entry_stub(stub_addr: u64, entry: u64, sp: u64) -> Result<[u8; ENTRY_STUB_SIZE], String> {
    let delta = entry as i64 - (stub_addr + 2 * INSN_SIZE as u64) as i64;
    if delta % INSN_SIZE as i64 != 0 || !(-(1 << 27)..(1 << 27)).contains(&delta) {
        return Err(format!("entry stub branch out of range: {delta:#x}"));
    }
    let mut out = [0u8; ENTRY_STUB_SIZE];
    out[0..4].copy_from_slice(&ldr_literal(17, 12).to_le_bytes());
    out[4..8].copy_from_slice(&AARCH64_MOV_SP_X17.to_le_bytes());
    out[8..12].copy_from_slice(&(AARCH64_B | ((delta >> 2) as u32 & 0x03ff_ffff)).to_le_bytes());
    out[12..20].copy_from_slice(&sp.to_le_bytes());
    Ok(out)
}

/// Rewrite every `svc #0` in `code` to `brk #0`, returning the patched offsets.
pub fn patch_syscalls(code: &mut [u8]) -> Vec<u64> {
    let mut sites = Vec::new();
    let mut off = 0usize;
    while off + INSN_SIZE <= code.len() {
        let word = u32::from_le_bytes(code[off..off + INSN_SIZE].try_into().unwrap());
        if word == AARCH64_SVC0 {
            code[off..off + INSN_SIZE].copy_from_slice(&AARCH64_BRK0.to_le_bytes());
            sites.push(off as u64);
        }
        off += INSN_SIZE;
    }
    sites
}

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
            other => DynKind::Unsupported(other),
        }
    }
    fn apply(&self, r: &Reloc, image: &mut [u8]) -> Result<(), String> {
        let sa = r.s.wrapping_add(r.addend as u64);
        match r.rtype {
            R_AARCH64_ABS64 => write_u64(image, r.p, sa),
            R_AARCH64_CALL26 | R_AARCH64_JUMP26 => {
                let delta = sa.wrapping_sub(r.p) as i64;
                if delta % 4 != 0 || !(-(1 << 27)..(1 << 27)).contains(&delta) {
                    return Err(format!("branch out of range: delta {delta:#x}"));
                }
                let old = read_u32(image, r.p)?;
                let imm26 = ((delta >> 2) as u32) & 0x03ff_ffff;
                write_u32(image, r.p, (old & 0xfc00_0000) | imm26)
            }
            R_AARCH64_ADR_PREL_PG_HI21 => {
                let delta_pages = (page(sa) as i64 - page(r.p) as i64) >> 12;
                if !(-(1 << 20)..(1 << 20)).contains(&delta_pages) {
                    return Err(format!("adrp out of range: {delta_pages:#x} pages"));
                }
                let imm21 = delta_pages as u32 & 0x1f_ffff;
                let immlo = (imm21 & 0x3) << 29;
                let immhi = (imm21 >> 2) << 5;
                let old = read_u32(image, r.p)?;
                write_u32(image, r.p, (old & 0x9f00_00ff) | immlo | immhi)
            }
            R_AARCH64_ADD_ABS_LO12_NC => {
                let imm12 = ((sa & 0xfff) << 10) as u32;
                let old = read_u32(image, r.p)?;
                write_u32(image, r.p, (old & 0xffc0_03ff) | imm12)
            }
            other => Err(format!("aarch64: unsupported relocation type {other}")),
        }
    }
}
