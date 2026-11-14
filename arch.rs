//! Per-architecture relocation policies. ELF parameterizes everything arch
//! specific behind e_machine + the relocation type numbers, so the linker and
//! loader stay generic; each arch_*.rs file holds one implementation.

use crate::elf::{EM_AARCH64, EM_RISCV};

pub trait Arch {
    /// Relocation type used for absolute 64-bit pointers.
    fn abs64(&self) -> u32;
    /// Dynamic relocation the loader adds the load bias to (R_*_RELATIVE).
    fn relative(&self) -> u32;
    /// What a dynamic-section relocation type means, arch-independently.
    fn dyn_kind(&self, rtype: u32) -> DynKind;
    /// Patch one relocation into `image` at byte offset `place`.
    /// s = resolved symbol value, a = addend, p = vaddr of the place (base 0 at link time).
    fn apply(
        &self,
        rtype: u32,
        image: &mut [u8],
        place: u64,
        s: u64,
        a: i64,
        p: u64,
    ) -> Result<(), String>;
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DynKind {
    Relative,  // bias + addend
    Sym,       // resolved symbol address (+ addend)
    Copy,      // copy st_size bytes from symbol
    Irelative, // call resolver at bias + addend, store result
    Skip,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, clap::ValueEnum)]
pub enum ArchKind {
    #[value(name = "aarch64")]
    AArch64,
    #[value(name = "riscv64")]
    Riscv64,
}

impl ArchKind {
    pub fn name(&self) -> &'static str {
        match self {
            Self::AArch64 => "aarch64",
            Self::Riscv64 => "riscv64",
        }
    }
    pub fn machine(&self) -> u16 {
        match self {
            Self::AArch64 => EM_AARCH64,
            Self::Riscv64 => EM_RISCV,
        }
    }
    pub fn make(&self) -> Box<dyn Arch> {
        match self {
            Self::AArch64 => Box::new(crate::aarch64::AArch64),
            Self::Riscv64 => Box::new(crate::riscv64::Riscv64),
        }
    }
}

pub(crate) use helpers::{page, read_u32, write_u32, write_u64};

mod helpers {
    pub fn read_u32(image: &[u8], off: u64) -> Result<u32, String> {
        let o = off as usize;
        image
            .get(o..o + 4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
            .ok_or_else(|| format!("relocation place {off:#x} out of bounds"))
    }
    pub fn write_u32(image: &mut [u8], off: u64, v: u32) -> Result<(), String> {
        let o = off as usize;
        let slot = image
            .get_mut(o..o + 4)
            .ok_or_else(|| format!("relocation place {off:#x} out of bounds"))?;
        slot.copy_from_slice(&v.to_le_bytes());
        Ok(())
    }
    pub fn write_u64(image: &mut [u8], off: u64, v: u64) -> Result<(), String> {
        let o = off as usize;
        let slot = image
            .get_mut(o..o + 8)
            .ok_or_else(|| format!("relocation place {off:#x} out of bounds"))?;
        slot.copy_from_slice(&v.to_le_bytes());
        Ok(())
    }
    pub fn page(x: u64) -> u64 {
        x & !(crate::elf::PAGE_SIZE - 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aarch64::R_AARCH64_CALL26;
    use crate::riscv64::R_RISCV_CALL;

    #[test]
    fn aarch64_call26_encoding() {
        let a = crate::aarch64::AArch64;
        let mut img = 0x9400_0000u32.to_le_bytes().to_vec(); // bl <imm26>
        // target 0x100 from place 0 -> delta>>2 = 0x40
        a.apply(R_AARCH64_CALL26, &mut img, 0, 0x100, 0, 0).unwrap();
        assert_eq!(u32::from_le_bytes(img[0..4].try_into().unwrap()), 0x9400_0040);
    }

    #[test]
    fn riscv64_call_pair() {
        let a = crate::riscv64::Riscv64;
        let mut img = vec![0u8; 8];
        // auipc t0,0 = 0x00000297 ; jalr ra,0(t0) = 0x00028067
        img[0..4].copy_from_slice(&0x0000_0297u32.to_le_bytes());
        img[4..8].copy_from_slice(&0x0002_8067u32.to_le_bytes());
        // target 0x1000 from place 0: delta=0x1000, hi=(0x1000+0x800)>>12=1, lo=0
        a.apply(R_RISCV_CALL, &mut img, 0, 0x1000, 0, 0).unwrap();
        assert_eq!(u32::from_le_bytes(img[0..4].try_into().unwrap()), 0x0000_1297);
        assert_eq!(u32::from_le_bytes(img[4..8].try_into().unwrap()), 0x0002_8067);
    }
}
