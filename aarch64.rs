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
pub const R_AARCH64_TLS_DTPMOD64: u32 = 1028;
pub const R_AARCH64_TLS_DTPREL64: u32 = 1029;
pub const R_AARCH64_TLS_TPREL64: u32 = 1030;
pub const R_AARCH64_IRELATIVE: u32 = 1032;

// Instruction encodings the loader patches (see load.rs).
pub const AARCH64_SVC0: u32 = 0xD400_0001; // svc #0
/// `brk #0`: the loader rewrites every `svc #0` to this and emulates the
/// syscall from a SIGTRAP handler. A register-based trampoline (`blr x16`)
/// cannot work: x16/x17 are ordinary scratch registers that real guests
/// (musl's `_start_c`, `__libc_start_main`) use for their own tail calls.
pub const AARCH64_BRK0: u32 = 0xD420_0000;
const AARCH64_MOV_SP_X17: u32 = 0x9100_023F; // mov sp, x17
const AARCH64_MSR_TPIDR_EL0_X17: u32 = 0xD51B_D051; // msr tpidr_el0, x17
const AARCH64_BLR_X9: u32 = 0xD63F_0120; // blr x9
const AARCH64_BR_X9: u32 = 0xD61F_0120; // br x9
const INSN_SIZE: usize = 4;

/// LDR (literal) 64-bit: `ldr x<rt>, <byte_off>` (byte_off must be 4-aligned).
fn ldr_literal(rt: u32, byte_off: i64) -> u32 {
    debug_assert!(byte_off % 4 == 0);
    let imm19 = ((byte_off / 4) as u32) & 0x7_ffff;
    0x5800_0000 | (imm19 << 5) | rt
}

/// The entry stub: install the guest stack pointer and thread pointer, run the
/// image's initialisers, then branch to `entry`.
///
/// The initialisers have to run *here* rather than from the loader because they
/// are guest code: they may execute `svc`, so the `svc` -> `brk` rewrite and the
/// SIGTRAP handler must already be in place, and the guest must already have a
/// stack. `blr` clobbers x30, which is fine — `_start` does not expect a return
/// address.
pub fn entry_stub(entry: u64, sp: u64, tp: u64, inits: &[u64]) -> Vec<u8> {
    let code_words = 4 + 2 * inits.len() + 2;
    let lit_base = code_words * INSN_SIZE;
    let mut code = Vec::with_capacity(code_words);
    let mut lits = Vec::with_capacity(inits.len() + 3);
    let ldr = |code: &mut Vec<u32>, rt: u32, lit_index: usize| {
        let word = code.len();
        let off = (lit_base + lit_index * 8) as i64 - (word * INSN_SIZE) as i64;
        code.push(ldr_literal(rt, off));
    };

    ldr(&mut code, 17, 0);
    code.push(AARCH64_MOV_SP_X17);
    ldr(&mut code, 17, 1);
    code.push(AARCH64_MSR_TPIDR_EL0_X17);
    lits.push(sp);
    lits.push(tp);
    for (i, init) in inits.iter().enumerate() {
        ldr(&mut code, 9, 2 + i);
        code.push(AARCH64_BLR_X9);
        lits.push(*init);
    }
    ldr(&mut code, 9, 2 + inits.len());
    code.push(AARCH64_BR_X9);
    lits.push(entry);

    let mut out = Vec::with_capacity(lit_base + lits.len() * 8);
    for w in code {
        out.extend_from_slice(&w.to_le_bytes());
    }
    for v in lits {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out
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
            R_AARCH64_TLS_TPREL64 => DynKind::TlsTprel,
            R_AARCH64_TLS_DTPMOD64 => DynKind::TlsDtpmod,
            R_AARCH64_TLS_DTPREL64 => DynKind::TlsDtprel,
            other => DynKind::Unsupported(other),
        }
    }
    /// Variant 1: TP is followed by a two-pointer gap (the TCB), then padding
    /// that makes `TP + gap` congruent to `p_vaddr` modulo `p_align`, then the
    /// static TLS block. This is the same formula lld uses, so a guest linked
    /// by lld and loaded by cold agrees with one linked and loaded by glibc.
    fn tls_tp_gap(&self, tls_vaddr: u64, tls_align: u64) -> u64 {
        let tcb = 2 * 8;
        tcb + (tls_vaddr.wrapping_sub(tcb) & (tls_align - 1))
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

#[cfg(test)]
mod tests {
    use super::*;

    fn word(stub: &[u8], i: usize) -> u32 {
        u32::from_le_bytes(stub[i * 4..i * 4 + 4].try_into().unwrap())
    }

    fn quad(stub: &[u8], byte_off: usize) -> u64 {
        u64::from_le_bytes(stub[byte_off..byte_off + 8].try_into().unwrap())
    }

    /// Where does `ldr x<rt>, [pc, #imm]` at word `i` actually load from?
    fn ldr_target(stub: &[u8], i: usize) -> usize {
        let w = word(stub, i);
        assert_eq!(w & 0xff00_0000, 0x5800_0000, "word {i} is not an ldr literal");
        let imm19 = ((w >> 5) & 0x7_ffff) as i64;
        let imm19 = (imm19 << 45) >> 45; // sign-extend from bit 18
        (i * 4) as i64 as usize + (imm19 * 4) as usize
    }

    #[test]
    fn entry_stub_installs_sp_tp_and_runs_inits_in_order() {
        let (entry, sp, tp) = (0x1_0000, 0x2_0000, 0x3_0000);
        let inits = [0x4_0000u64, 0x5_0000];
        let stub = entry_stub(entry, sp, tp, &inits);

        // 4 setup words + 2 per init + 2 to branch to the entry, then 3 + n quads.
        assert_eq!(stub.len(), (6 + 2 * inits.len()) * 4 + (3 + inits.len()) * 8);

        assert_eq!(word(&stub, 1), AARCH64_MOV_SP_X17);
        assert_eq!(word(&stub, 3), AARCH64_MSR_TPIDR_EL0_X17);
        assert_eq!(word(&stub, 5), AARCH64_BLR_X9);
        assert_eq!(word(&stub, 7), AARCH64_BLR_X9);
        assert_eq!(word(&stub, 9), AARCH64_BR_X9);

        // Every literal must be reachable from the instruction that reads it.
        assert_eq!(quad(&stub, ldr_target(&stub, 0)), sp);
        assert_eq!(quad(&stub, ldr_target(&stub, 2)), tp);
        assert_eq!(quad(&stub, ldr_target(&stub, 4)), inits[0]);
        assert_eq!(quad(&stub, ldr_target(&stub, 6)), inits[1]);
        assert_eq!(quad(&stub, ldr_target(&stub, 8)), entry);
    }

    #[test]
    fn entry_stub_without_inits_still_branches_to_entry() {
        let stub = entry_stub(0x1_0000, 0x2_0000, 0, &[]);
        assert_eq!(stub.len(), 6 * 4 + 3 * 8);
        assert_eq!(word(&stub, 5), AARCH64_BR_X9);
        assert_eq!(quad(&stub, ldr_target(&stub, 0)), 0x2_0000);
        assert_eq!(quad(&stub, ldr_target(&stub, 2)), 0);
        assert_eq!(quad(&stub, ldr_target(&stub, 4)), 0x1_0000);
    }

    #[test]
    fn patch_syscalls_rewrites_only_svc() {
        let mut code = Vec::new();
        for w in [AARCH64_SVC0, 0xd503_201f, AARCH64_SVC0, 0xd65f_03c0] {
            code.extend_from_slice(&w.to_le_bytes());
        }
        let sites = patch_syscalls(&mut code);
        assert_eq!(sites, vec![0, 8]);
        assert_eq!(word(&code, 0), AARCH64_BRK0);
        assert_eq!(word(&code, 1), 0xd503_201f, "nop must survive");
        assert_eq!(word(&code, 2), AARCH64_BRK0);
        assert_eq!(word(&code, 3), 0xd65f_03c0, "ret must survive");
    }
}
