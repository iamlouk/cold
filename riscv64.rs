//! riscv64 (EM_RISCV) relocation implementation.

use super::arch::{read_u32, write_u32, write_u64, Arch, DynKind, Reloc};

// riscv relocation types (RISC-V ELF psABI)
pub const R_RISCV_64: u32 = 2; // also the static "absolute 64-bit" type
pub const R_RISCV_RELATIVE: u32 = 3;
pub const R_RISCV_COPY: u32 = 4;
pub const R_RISCV_JUMP_SLOT: u32 = 5;
pub const R_RISCV_TLS_DTPMOD64: u32 = 7;
pub const R_RISCV_TLS_DTPREL64: u32 = 9;
pub const R_RISCV_TLS_TPREL64: u32 = 11;
pub const R_RISCV_CALL: u32 = 18; // auipc+jalr pair
pub const R_RISCV_CALL_PLT: u32 = 19; // same encoding; what compilers emit for globals
pub const R_RISCV_PCREL_HI20: u32 = 23;
pub const R_RISCV_PCREL_LO12_I: u32 = 24;
pub const R_RISCV_PCREL_LO12_S: u32 = 25;
pub const R_RISCV_ALIGN: u32 = 43; // padding the linker may delete
pub const R_RISCV_RELAX: u32 = 51; // "this sequence may be shortened"
pub const R_RISCV_IRELATIVE: u32 = 58;

/// `auipc`'s 20-bit page offset: the delta rounded to the nearest page.
const HI20_ROUND: i64 = 0x800;
const PAGE_SHIFT: i64 = 12;
/// Every rv64 instruction is 4 bytes; a call pair is `auipc` at `p`, `jalr` at `p+4`.
const INSN_SIZE: u64 = 4;

/// `None` when the rounding would overflow, which a top-bit-set symbol value can do.
fn hi20(delta: i64) -> Option<i64> {
    delta.checked_add(HI20_ROUND).map(|d| d >> PAGE_SHIFT)
}

pub(crate) struct Riscv64;

impl Riscv64 {
    /// The low 12 bits of a paired PC-relative address, from the pair's `delta`.
    fn low12(&self, r: &Reloc) -> Result<i64, String> {
        let delta = r.paired.ok_or_else(|| {
            format!(
                "rv64: relocation type {} at {:#x} has no paired R_RISCV_PCREL_HI20",
                r.rtype, r.p
            )
        })?;
        let hi = hi20(delta).ok_or_else(|| format!("rv64: pcrel delta {delta:#x} overflows"))?;
        Ok(delta - (hi << 12))
    }
}

impl Arch for Riscv64 {
    fn abs64(&self) -> u32 {
        R_RISCV_64
    }
    fn relative(&self) -> u32 {
        R_RISCV_RELATIVE
    }
    fn dyn_kind(&self, rtype: u32) -> DynKind {
        match rtype {
            R_RISCV_RELATIVE => DynKind::Relative,
            R_RISCV_64 | R_RISCV_JUMP_SLOT => DynKind::Sym,
            R_RISCV_COPY => DynKind::Copy,
            R_RISCV_IRELATIVE => DynKind::Irelative,
            R_RISCV_TLS_TPREL64 => DynKind::TlsTprel,
            R_RISCV_TLS_DTPMOD64 => DynKind::TlsDtpmod,
            R_RISCV_TLS_DTPREL64 => DynKind::TlsDtprel,
            other => DynKind::Unsupported(other),
        }
    }
    /// rv64's ABI puts no control block at TP; the gap is pure padding.
    fn tls_tcb_size(&self) -> u64 {
        0
    }
    fn paired_high(&self, rtype: u32) -> Option<u32> {
        matches!(rtype, R_RISCV_PCREL_LO12_I | R_RISCV_PCREL_LO12_S).then_some(R_RISCV_PCREL_HI20)
    }
    fn apply(&self, r: &Reloc, image: &mut [u8]) -> Result<(), String> {
        let sa = r.s.wrapping_add(r.addend as u64);
        let delta = sa.wrapping_sub(r.p) as i64;
        match r.rtype {
            R_RISCV_64 => write_u64(image, r.p, sa),
            R_RISCV_PCREL_HI20 => {
                let hi =
                    hi20(delta).ok_or_else(|| format!("pcrel_hi20 out of range: {delta:#x}"))?;
                if !(-(1 << 19)..(1 << 19)).contains(&hi) {
                    return Err(format!("pcrel_hi20 out of range: {hi:#x}"));
                }
                let old = read_u32(image, r.p)?;
                write_u32(image, r.p, (old & 0xfff) | (((hi as u32) & 0xf_ffff) << 12))
            }
            // I-type immediate: bits 31:20.
            R_RISCV_PCREL_LO12_I => {
                let lo = self.low12(r)? as u32;
                let old = read_u32(image, r.p)?;
                write_u32(image, r.p, (old & 0x000f_ffff) | ((lo & 0xfff) << 20))
            }
            // S-type immediate: bits 31:25 and 11:7; bits 6:0 are the opcode.
            R_RISCV_PCREL_LO12_S => {
                let lo = self.low12(r)? as u32;
                let old = read_u32(image, r.p)?;
                let imm = (((lo >> 5) & 0x7f) << 25) | ((lo & 0x1f) << 7);
                write_u32(image, r.p, (old & 0x01ff_f07f) | imm)
            }
            R_RISCV_CALL | R_RISCV_CALL_PLT => {
                // auipc at `place`, jalr at place+4.
                let hi = hi20(delta).ok_or_else(|| format!("call out of range: {delta:#x}"))?;
                if !(-(1 << 19)..(1 << 19)).contains(&hi) {
                    return Err(format!("call out of range: {hi:#x}"));
                }
                let lo = delta - (hi << 12);
                if !(-(1 << 11)..(1 << 11)).contains(&lo) {
                    return Err(format!("call lo12 out of range: {lo:#x}"));
                }
                let auipc = read_u32(image, r.p)?;
                write_u32(
                    image,
                    r.p,
                    (auipc & 0xfff) | (((hi as u32) & 0xf_ffff) << 12),
                )?;
                // `r.p + INSN_SIZE` is checked: `p` comes from the file via `r_offset`.
                let jalr_at =
                    r.p.checked_add(INSN_SIZE)
                        .ok_or_else(|| format!("call place {:#x} overflows", r.p))?;
                let jalr = read_u32(image, jalr_at)?;
                write_u32(
                    image,
                    jalr_at,
                    (jalr & 0x000f_ffff) | (((lo as u32) & 0xfff) << 20),
                )
            }
            // Relaxation hints, not relocations: a non-relaxing linker must ignore both.
            R_RISCV_ALIGN | R_RISCV_RELAX => Ok(()),
            other => Err(format!("riscv64: unsupported relocation type {other}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `hi20` rounds up by half a page; a delta near `i64::MAX` must give `None`, not panic.
    #[test]
    fn hi20_refuses_a_delta_that_does_not_fit() {
        assert_eq!(hi20(i64::MAX), None);
        assert_eq!(hi20(0x1000), Some(1));
        assert_eq!(hi20(-0x1000), Some(-1));
    }

    /// The 12-bit I-type immediate, sign-extended.
    fn i_imm(insn: u32) -> i64 {
        (insn as i32 as i64) >> 20
    }

    /// The 12-bit S-type immediate, sign-extended; it is split across bits 31:25 and 11:7.
    fn s_imm(insn: u32) -> i64 {
        let hi = ((insn >> 25) & 0x7f) as i64;
        let lo = ((insn >> 7) & 0x1f) as i64;
        (((hi << 5) | lo) << 52) >> 52
    }

    fn reloc(rtype: u32, s: u64, addend: i64, p: u64, paired: Option<i64>) -> Reloc {
        Reloc {
            rtype,
            s,
            addend,
            p,
            paired,
        }
    }

    /// `sd a0, 0(sp)` and `ld a0, 0(sp)`: same operands, so clobbering the opcode swaps them.
    const SD_A0_0_SP: u32 = 0x00a1_3023;
    const LD_A0_0_SP: u32 = 0x0001_3503;

    /// The low half of a pair is signed: a delta just past a 4 KiB boundary goes negative.
    #[test]
    fn low12_goes_negative_when_the_high_half_rounds_up() {
        let a = Riscv64;
        let lo = |delta| {
            a.low12(&reloc(R_RISCV_PCREL_LO12_I, 0, 0, 0, Some(delta)))
                .unwrap()
        };
        assert_eq!(lo(0x7ff), 0x7ff);
        assert_eq!(lo(0x801), -0x7ff);
        assert_eq!(lo(0x1000), 0);
        assert_eq!(lo(-0x801), 0x7ff);
    }

    /// A low half with no high half is a malformed object, not a zero.
    #[test]
    fn low12_without_a_pair_is_an_error() {
        let e = Riscv64
            .low12(&reloc(R_RISCV_PCREL_LO12_I, 0, 0, 0, None))
            .unwrap_err();
        assert!(e.contains("no paired R_RISCV_PCREL_HI20"), "{e}");
    }

    /// Bits 6:0 are the opcode and bits 14:12 the width, so mask the immediate.
    #[test]
    fn lo12_s_keeps_the_store_opcode() {
        let mut image = SD_A0_0_SP.to_le_bytes();
        let r = reloc(R_RISCV_PCREL_LO12_S, 0, 0, 0, Some(0x801));
        Riscv64.apply(&r, &mut image).unwrap();
        let insn = u32::from_le_bytes(image[..4].try_into().unwrap());
        assert_eq!(insn & 0x7f, 0x23, "opcode must stay a store");
        assert_eq!((insn >> 12) & 0x7, 0x3, "funct3 must stay sd");
        assert_eq!(s_imm(insn), -0x7ff);
    }

    /// The I-type immediate is bits 31:20; opcode, funct3, rs1 and rd live below it.
    #[test]
    fn lo12_i_keeps_the_load_operands() {
        let mut image = LD_A0_0_SP.to_le_bytes();
        let r = reloc(R_RISCV_PCREL_LO12_I, 0, 0, 0, Some(0x801));
        Riscv64.apply(&r, &mut image).unwrap();
        let insn = u32::from_le_bytes(image[..4].try_into().unwrap());
        assert_eq!(insn & 0x000f_ffff, LD_A0_0_SP & 0x000f_ffff);
        assert_eq!(i_imm(insn), -0x7ff);
    }

    /// `auipc` carries a 20-bit signed page offset, so a target over 2 GiB away is out of reach.
    #[test]
    fn pcrel_hi20_out_of_range_is_an_error() {
        let mut image = vec![0u8; 4];
        let e = Riscv64
            .apply(&reloc(R_RISCV_PCREL_HI20, 1 << 32, 0, 0, None), &mut image)
            .unwrap_err();
        assert!(e.contains("pcrel_hi20 out of range"), "{e}");
    }

    /// `R_RISCV_CALL` is an `auipc`/`jalr` pair at `p` and `p+4`; both halves must be written.
    #[test]
    fn call_writes_both_halves_of_the_pair() {
        let mut image = Vec::new();
        image.extend_from_slice(&0x0000_0097u32.to_le_bytes()); // auipc ra, 0
        image.extend_from_slice(&0x0000_80e7u32.to_le_bytes()); // jalr ra, 0(ra)
        let delta = 0x1234i64;
        Riscv64
            .apply(&reloc(R_RISCV_CALL, delta as u64, 0, 0, None), &mut image)
            .unwrap();
        let auipc = u32::from_le_bytes(image[0..4].try_into().unwrap());
        let jalr = u32::from_le_bytes(image[4..8].try_into().unwrap());
        let hi = (auipc as i32) >> 12;
        assert_eq!(hi as i64 * 4096 + i_imm(jalr), delta);
        assert_eq!(auipc & 0xfff, 0x097, "auipc opcode and rd must survive");
        assert_eq!(
            jalr & 0x000f_ffff,
            0x0000_80e7 & 0x000f_ffff,
            "jalr operands must survive"
        );
    }

    /// The absolute 64-bit type is what a pointer in `.data` becomes; the addend is part of it.
    #[test]
    fn abs64_writes_the_whole_pointer_plus_the_addend() {
        let mut image = vec![0u8; 8];
        let r = reloc(R_RISCV_64, 0x1234_5678_9abc_def0, 0x20, 0, None);
        Riscv64.apply(&r, &mut image).unwrap();
        assert_eq!(
            u64::from_le_bytes(image[..8].try_into().unwrap()),
            0x1234_5678_9abc_df10
        );
    }

    /// Every RISC-V assembler emits these, so a non-relaxing linker must ignore them.
    #[test]
    fn relaxation_hints_are_ignored() {
        let mut image = [0u8; 4];
        for rtype in [R_RISCV_ALIGN, R_RISCV_RELAX] {
            Riscv64
                .apply(&reloc(rtype, 0, 0, 0, None), &mut image)
                .unwrap();
        }
        assert_eq!(image, [0u8; 4]);
    }

    #[test]
    fn an_unknown_relocation_type_is_an_error() {
        let e = Riscv64
            .apply(&reloc(999, 0, 0, 0, None), &mut [0u8; 4])
            .unwrap_err();
        assert!(e.contains("unsupported relocation type 999"), "{e}");
    }

    /// A place past the end of the image is a malformed object, not a wild write.
    #[test]
    fn a_place_past_the_image_is_an_error() {
        let e = Riscv64
            .apply(&reloc(R_RISCV_64, 0, 0, 0x100, None), &mut [0u8; 8])
            .unwrap_err();
        assert!(e.contains("out of bounds"), "{e}");
    }

    /// `r_offset` comes from the file: a call pair at the top of the address space
    /// must be an error, not `p + 4` wrapping back to a low offset.
    #[test]
    fn a_call_at_the_top_of_the_address_space_is_an_error() {
        let e = Riscv64
            .apply(
                &reloc(R_RISCV_CALL, 0, 0, u64::MAX - 3, None),
                &mut [0u8; 8],
            )
            .unwrap_err();
        assert!(
            e.contains("out of bounds") || e.contains("overflows"),
            "{e}"
        );
        let e = Riscv64
            .apply(&reloc(R_RISCV_CALL, 0, 0, u64::MAX, None), &mut [0u8; 8])
            .unwrap_err();
        assert!(
            e.contains("out of bounds") || e.contains("overflows"),
            "{e}"
        );
    }

    /// `R_RISCV_CALL_PLT` has the same encoding as `R_RISCV_CALL`.
    #[test]
    fn call_plt_encodes_like_call() {
        let mut a = [0u8; 8];
        let mut b = [0u8; 8];
        a[0..4].copy_from_slice(&0x0000_0097u32.to_le_bytes()); // auipc ra, 0
        a[4..8].copy_from_slice(&0x0000_80e7u32.to_le_bytes()); // jalr ra, 0(ra)
        b.copy_from_slice(&a);
        Riscv64
            .apply(&reloc(R_RISCV_CALL, 0x1234, 0, 0, None), &mut a)
            .unwrap();
        Riscv64
            .apply(&reloc(R_RISCV_CALL_PLT, 0x1234, 0, 0, None), &mut b)
            .unwrap();
        assert_eq!(a, b);
    }
}
