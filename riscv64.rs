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

/// `auipc`'s 20-bit page offset: the delta rounded to the nearest page, because
/// the low half is signed and can reach 2047 bytes either way. Every PC-relative
/// relocation on this arch goes through it, so it is written once.
const HI20_ROUND: i64 = 0x800;
const PAGE_SHIFT: i64 = 12;

/// `None` when the rounding would overflow, which a symbol value with the top
/// bit set can do.
fn hi20(delta: i64) -> Option<i64> {
    delta.checked_add(HI20_ROUND).map(|d| d >> PAGE_SHIFT)
}

pub(crate) struct Riscv64;

impl Riscv64 {
    /// The low 12 bits of a paired PC-relative address. The LO12 relocation's
    /// own symbol names the `auipc` instruction, so the value comes from the
    /// paired HI20: `delta = S_hi + A_hi - P_hi`, then `lo12 = delta - hi20<<12`.
    fn low12(&self, r: &Reloc) -> Result<i64, String> {
        let delta = r.paired.ok_or_else(|| {
            format!(
                "rv64: relocation type {} at {:#x} has no paired R_RISCV_PCREL_HI20",
                r.rtype, r.p
            )
        })?;
        let hi = hi20(delta)
            .ok_or_else(|| format!("rv64: pcrel delta {delta:#x} overflows"))?;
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
    /// rv64's ABI puts no control block at TP; the thread pointer is the start
    /// of the block itself, so the gap is pure padding.
    fn tls_tcb_size(&self) -> u64 {
        0
    }
    fn paired_high(&self, rtype: u32) -> Option<u32> {
        matches!(rtype, R_RISCV_PCREL_LO12_I | R_RISCV_PCREL_LO12_S)
            .then_some(R_RISCV_PCREL_HI20)
    }
    fn apply(&self, r: &Reloc, image: &mut [u8]) -> Result<(), String> {
        let sa = r.s.wrapping_add(r.addend as u64);
        let delta = sa.wrapping_sub(r.p) as i64;
        match r.rtype {
            R_RISCV_64 => write_u64(image, r.p, sa),
            R_RISCV_PCREL_HI20 => {
                let hi = hi20(delta)
                    .ok_or_else(|| format!("pcrel_hi20 out of range: {delta:#x}"))?;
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
            // S-type immediate: bits 31:25 and 11:7. Bits 6:0 are the opcode
            // and must survive, or a store turns into a load.
            R_RISCV_PCREL_LO12_S => {
                let lo = self.low12(r)? as u32;
                let old = read_u32(image, r.p)?;
                let imm = (((lo >> 5) & 0x7f) << 25) | ((lo & 0x1f) << 7);
                write_u32(image, r.p, (old & 0x01ff_f07f) | imm)
            }
            R_RISCV_CALL | R_RISCV_CALL_PLT => {
                // auipc at `place`, jalr at place+4.
                let hi = hi20(delta)
                    .ok_or_else(|| format!("call out of range: {delta:#x}"))?;
                if !(-(1 << 19)..(1 << 19)).contains(&hi) {
                    return Err(format!("call out of range: {hi:#x}"));
                }
                let lo = delta - (hi << 12);
                if !(-(1 << 11)..(1 << 11)).contains(&lo) {
                    return Err(format!("call lo12 out of range: {lo:#x}"));
                }
                let auipc = read_u32(image, r.p)?;
                write_u32(image, r.p, (auipc & 0xfff) | (((hi as u32) & 0xf_ffff) << 12))?;
                let jalr = read_u32(image, r.p + 4)?;
                write_u32(image, r.p + 4, (jalr & 0x000f_ffff) | (((lo as u32) & 0xfff) << 20))
            }
            // Relaxation hints, not relocations. `RELAX` marks a sequence the
            // linker *could* shorten and `ALIGN` asks it to delete the padding
            // before a section; a linker that does not relax must ignore both.
            // Every RISC-V assembler emits them by default, so failing here
            // would reject ordinary toolchain output.
            R_RISCV_ALIGN | R_RISCV_RELAX => Ok(()),
            other => Err(format!("riscv64: unsupported relocation type {other}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `hi20` rounds the delta up by half a page before shifting, and a delta
    /// near `i64::MAX` makes that addition overflow. It has to answer `None`
    /// rather than panic: the delta comes from a symbol value in the file.
    #[test]
    fn hi20_refuses_a_delta_that_does_not_fit() {
        assert_eq!(hi20(i64::MAX), None);
        // The ordinary case still rounds to the nearest page.
        assert_eq!(hi20(0x1000), Some(1));
        assert_eq!(hi20(-0x1000), Some(-1));
    }

    /// The 12-bit I-type immediate, sign-extended.
    fn i_imm(insn: u32) -> i64 {
        (insn as i32 as i64) >> 20
    }

    /// The 12-bit S-type immediate, sign-extended. It is split across bits
    /// 31:25 and 11:7, which is why the packing is worth a round trip.
    fn s_imm(insn: u32) -> i64 {
        let hi = ((insn >> 25) & 0x7f) as i64;
        let lo = ((insn >> 7) & 0x1f) as i64;
        (((hi << 5) | lo) << 52) >> 52
    }

    fn reloc(rtype: u32, s: u64, addend: i64, p: u64, paired: Option<i64>) -> Reloc {
        Reloc { rtype, s, addend, p, paired }
    }

    /// `sd a0, 0(sp)` and `ld a0, 0(sp)`: a store and a load with the same
    /// operands, so a rewrite that clobbers the opcode turns one into the other.
    const SD_A0_0_SP: u32 = 0x00a1_3023;
    const LD_A0_0_SP: u32 = 0x0001_3503;

    /// The low half of a PC-relative pair is signed: a delta just past a 4 KiB
    /// boundary rounds the high half up and the low half goes negative. Masking
    /// instead of subtracting gives 0x801 here and lands 4 KiB off.
    #[test]
    fn low12_goes_negative_when_the_high_half_rounds_up() {
        let a = Riscv64;
        let lo = |delta| a.low12(&reloc(R_RISCV_PCREL_LO12_I, 0, 0, 0, Some(delta))).unwrap();
        assert_eq!(lo(0x7ff), 0x7ff);
        assert_eq!(lo(0x801), -0x7ff);
        assert_eq!(lo(0x1000), 0);
        assert_eq!(lo(-0x801), 0x7ff);
    }

    /// A low half with no high half is a malformed object, not a zero.
    #[test]
    fn low12_without_a_pair_is_an_error() {
        let e = Riscv64.low12(&reloc(R_RISCV_PCREL_LO12_I, 0, 0, 0, None)).unwrap_err();
        assert!(e.contains("no paired R_RISCV_PCREL_HI20"), "{e}");
    }

    /// Bits 6:0 are the opcode and bits 14:12 the width, so writing the
    /// immediate without masking turns a store into a load.
    #[test]
    fn lo12_s_keeps_the_store_opcode() {
        let mut image = SD_A0_0_SP.to_le_bytes().to_vec();
        let r = reloc(R_RISCV_PCREL_LO12_S, 0, 0, 0, Some(0x801));
        Riscv64.apply(&r, &mut image).unwrap();
        let insn = u32::from_le_bytes(image[..4].try_into().unwrap());
        assert_eq!(insn & 0x7f, 0x23, "opcode must stay a store");
        assert_eq!((insn >> 12) & 0x7, 0x3, "funct3 must stay sd");
        assert_eq!(s_imm(insn), -0x7ff);
    }

    /// The I-type immediate is bits 31:20; opcode, funct3, rs1 and rd all live
    /// below it and have to survive.
    #[test]
    fn lo12_i_keeps_the_load_operands() {
        let mut image = LD_A0_0_SP.to_le_bytes().to_vec();
        let r = reloc(R_RISCV_PCREL_LO12_I, 0, 0, 0, Some(0x801));
        Riscv64.apply(&r, &mut image).unwrap();
        let insn = u32::from_le_bytes(image[..4].try_into().unwrap());
        assert_eq!(insn & 0x000f_ffff, LD_A0_0_SP & 0x000f_ffff);
        assert_eq!(i_imm(insn), -0x7ff);
    }

    /// `auipc` carries a 20-bit signed page offset, so a target more than 2 GiB
    /// away cannot be reached. Truncating instead would silently jump elsewhere.
    #[test]
    fn pcrel_hi20_out_of_range_is_an_error() {
        let mut image = vec![0u8; 4];
        let e = Riscv64
            .apply(&reloc(R_RISCV_PCREL_HI20, 1 << 32, 0, 0, None), &mut image)
            .unwrap_err();
        assert!(e.contains("pcrel_hi20 out of range"), "{e}");
    }

    /// `R_RISCV_CALL` is an `auipc`/`jalr` pair at `p` and `p+4`. Both halves
    /// have to be written, and together they have to reconstruct the delta.
    #[test]
    fn call_writes_both_halves_of_the_pair() {
        let mut image = Vec::new();
        image.extend_from_slice(&0x0000_0097u32.to_le_bytes()); // auipc ra, 0
        image.extend_from_slice(&0x0000_80e7u32.to_le_bytes()); // jalr ra, 0(ra)
        let delta = 0x1234i64;
        Riscv64.apply(&reloc(R_RISCV_CALL, delta as u64, 0, 0, None), &mut image).unwrap();
        let auipc = u32::from_le_bytes(image[0..4].try_into().unwrap());
        let jalr = u32::from_le_bytes(image[4..8].try_into().unwrap());
        let hi = (auipc as i32) >> 12;
        assert_eq!(hi as i64 * 4096 + i_imm(jalr), delta);
        assert_eq!(auipc & 0xfff, 0x097, "auipc opcode and rd must survive");
        assert_eq!(jalr & 0x000f_ffff, 0x0000_80e7 & 0x000f_ffff, "jalr operands must survive");
    }

    /// The absolute 64-bit type is what a pointer in `.data` becomes, and the
    /// addend is part of the value rather than a separate adjustment.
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

    /// Every RISC-V assembler emits these by default, so a linker that does not
    /// relax has to ignore them rather than reject ordinary toolchain output.
    #[test]
    fn relaxation_hints_are_ignored() {
        let mut image = vec![0u8; 4];
        for rtype in [R_RISCV_ALIGN, R_RISCV_RELAX] {
            Riscv64.apply(&reloc(rtype, 0, 0, 0, None), &mut image).unwrap();
        }
        assert_eq!(image, vec![0u8; 4]);
    }

    #[test]
    fn an_unknown_relocation_type_is_an_error() {
        let e = Riscv64.apply(&reloc(999, 0, 0, 0, None), &mut [0u8; 4]).unwrap_err();
        assert!(e.contains("unsupported relocation type 999"), "{e}");
    }

    /// A place past the end of the image is a malformed object, not a wild
    /// write into whatever follows.
    #[test]
    fn a_place_past_the_image_is_an_error() {
        let e = Riscv64.apply(&reloc(R_RISCV_64, 0, 0, 0x100, None), &mut [0u8; 8]).unwrap_err();
        assert!(e.contains("out of bounds"), "{e}");
    }
}
