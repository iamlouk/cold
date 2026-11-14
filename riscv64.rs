//! riscv64 (EM_RISCV) relocation implementation.

use super::arch::{read_u32, write_u32, write_u64, Arch, DynKind};

// riscv relocation types
pub const R_RISCV_ABS64: u32 = 2;
pub const R_RISCV_CALL: u32 = 18; // auipc+jalr pair
pub const R_RISCV_PCREL_HI20: u32 = 23;
pub const R_RISCV_PCREL_LO12_S: u32 = 24;
pub const R_RISCV_PCREL_LO12_I: u32 = 25;
pub const R_RISCV_RELATIVE: u32 = 3;
pub const R_RISCV_64: u32 = 2;
pub const R_RISCV_JUMP_SLOT: u32 = 5;
pub const R_RISCV_GLOB_DAT: u32 = 6;
pub const R_RISCV_IRELATIVE: u32 = 58;

pub(crate) struct Riscv64;

impl Arch for Riscv64 {
    fn abs64(&self) -> u32 {
        R_RISCV_ABS64
    }
    fn relative(&self) -> u32 {
        R_RISCV_RELATIVE
    }
    fn dyn_kind(&self, rtype: u32) -> DynKind {
        match rtype {
            R_RISCV_RELATIVE => DynKind::Relative,
            R_RISCV_64 | R_RISCV_GLOB_DAT | R_RISCV_JUMP_SLOT => DynKind::Sym,
            R_RISCV_IRELATIVE => DynKind::Irelative,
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
        let delta = sa.wrapping_sub(p) as i64;
        match rtype {
            R_RISCV_ABS64 => write_u64(image, place, sa),
            R_RISCV_PCREL_HI20 => {
                let hi = (delta + 0x800) >> 12;
                if hi < -(1 << 19) || hi >= (1 << 19) {
                    return Err(format!("pcrel_hi20 out of range: {hi:#x}"));
                }
                let old = read_u32(image, place)?;
                write_u32(image, place, (old & 0xfff) | (((hi as u32) & 0xf_ffff) << 12))
            }
            R_RISCV_PCREL_LO12_I => {
                // Per spec the low 12 bits come from S+A alone; the paired
                // HI20 relocation supplies the upper bits.
                let lo = (sa & 0xfff) as i64;
                let old = read_u32(image, place)?;
                write_u32(image, place, (old & 0x000f_ffff) | (((lo as u32) & 0xfff) << 20))
            }
            R_RISCV_PCREL_LO12_S => {
                let lo = (sa & 0xfff) as u32;
                let old = read_u32(image, place)?;
                let imm = (((lo >> 5) & 0x7f) << 25) | ((lo & 0x1f) << 7);
                write_u32(image, place, (old & 0x01ff_f01f) | imm)
            }
            R_RISCV_CALL => {
                // auipc at `place`, jalr at place+4.
                let hi = (delta + 0x800) >> 12;
                if hi < -(1 << 19) || hi >= (1 << 19) {
                    return Err(format!("call out of range: {hi:#x}"));
                }
                let lo = delta - (hi << 12);
                if lo < -(1 << 11) || lo >= (1 << 11) {
                    return Err(format!("call lo12 out of range: {lo:#x}"));
                }
                let auipc = read_u32(image, place)?;
                write_u32(image, place, (auipc & 0xfff) | (((hi as u32) & 0xf_ffff) << 12))?;
                let jalr = read_u32(image, place + 4)?;
                write_u32(image, place + 4, (jalr & 0x000f_ffff) | (((lo as u32) & 0xfff) << 20))
            }
            other => Err(format!("riscv64: unsupported relocation type {other}")),
        }
    }
}
