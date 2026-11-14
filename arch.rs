//! Per-architecture relocation policies. ELF parameterizes everything arch
//! specific behind e_machine + the relocation type numbers, so the linker stays
//! generic; each arch gets its own file (`aarch64.rs`, `riscv64.rs`).
//!
//! The trait covers *link-time* relocation only. The loader's executable path
//! (patching `svc` to `brk`, writing the entry stub) is aarch64-only and lives
//! in `aarch64.rs` + `load.rs`.

use crate::elf::{EM_AARCH64, EM_RISCV};

/// One relocation to apply, with everything the arch needs to encode it.
pub struct Reloc {
    pub rtype: u32,
    /// Resolved symbol value (S).
    pub s: u64,
    pub addend: i64,
    /// Address of the place being relocated (P).
    pub p: u64,
    /// For paired relocations: `S_hi + A_hi - P_hi` of the paired high half.
    /// rv64 splits a PC-relative address across `auipc` + `addi`/`ld`/`sd`, and
    /// the low half's symbol names the `auipc` instruction, not the target.
    pub paired: Option<i64>,
}

pub trait Arch {
    /// Relocation type used for absolute 64-bit pointers.
    fn abs64(&self) -> u32;
    /// Dynamic relocation the loader adds the load bias to (R_*_RELATIVE).
    fn relative(&self) -> u32;
    /// What a dynamic-section relocation type means, arch-independently.
    fn dyn_kind(&self, rtype: u32) -> DynKind;
    /// The "high" half of a paired relocation, if `rtype` is the "low" half.
    fn paired_high(&self, _rtype: u32) -> Option<u32> {
        None
    }
    /// How many bytes the thread control block occupies at `TP` itself. The
    /// first TLS block starts after it, so the placement code has to know.
    fn tls_tcb_size(&self) -> u64 {
        0
    }
    /// Distance from the thread pointer to the first byte of the static TLS
    /// block. ELF has two layouts: variant 1 puts the block *after* TP (with a
    /// gap for the TCB), variant 2 puts it before. The gap also absorbs the
    /// padding that makes `TP + gap` congruent to `p_vaddr` modulo `p_align`,
    /// which is what lets a linker bake a TP-relative offset into an
    /// instruction before the runtime address is known.
    fn tls_tp_gap(&self, _tls_vaddr: u64, _tls_align: u64) -> u64 {
        0
    }
    /// Patch one relocation into `image`.
    fn apply(&self, r: &Reloc, image: &mut [u8]) -> Result<(), String>;
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DynKind {
    /// bias + addend
    Relative,
    /// Resolved symbol address (+ addend). Covers GLOB_DAT/JUMP_SLOT/ABS64.
    Sym,
    /// Copy st_size bytes from the symbol.
    Copy,
    /// Call the resolver at bias + addend, store the result.
    Irelative,
    /// TP-relative offset of a TLS symbol: `st_value + addend + tp_gap`.
    TlsTprel,
    /// Which module owns the TLS block. We have one module, so this is 1.
    TlsDtpmod,
    /// Offset of a TLS symbol inside its module's block: `st_value + addend`.
    TlsDtprel,
    /// A dynamic relocation type this arch does not implement.
    Unsupported(u32),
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
    use crate::riscv64::{
        R_RISCV_CALL, R_RISCV_PCREL_HI20, R_RISCV_PCREL_LO12_I, R_RISCV_PCREL_LO12_S,
    };

    fn reloc(rtype: u32, s: u64, addend: i64, p: u64) -> Reloc {
        Reloc { rtype, s, addend, p, paired: None }
    }

    #[test]
    fn aarch64_call26_encoding() {
        let a = crate::aarch64::AArch64;
        let mut img = 0x9400_0000u32.to_le_bytes().to_vec(); // bl <imm26>
        // target 0x100 from place 0 -> delta>>2 = 0x40
        a.apply(&reloc(R_AARCH64_CALL26, 0x100, 0, 0), &mut img).unwrap();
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
        a.apply(&reloc(R_RISCV_CALL, 0x1000, 0, 0), &mut img).unwrap();
        assert_eq!(u32::from_le_bytes(img[0..4].try_into().unwrap()), 0x0000_1297);
        assert_eq!(u32::from_le_bytes(img[4..8].try_into().unwrap()), 0x0002_8067);
    }

    #[test]
    fn riscv64_pcrel_lo12_i_keeps_rd() {
        let a = crate::riscv64::Riscv64;
        // addi t3, t3, 0 = 0x000e0e13 (rd=t3=28, rs1=t3, imm=0)
        let mut img = 0x000e_0e13u32.to_le_bytes().to_vec();
        // The pair's delta is 0x36, so the low 12 bits are 0x36.
        let mut r = reloc(R_RISCV_PCREL_LO12_I, 0, 0, 0);
        r.paired = Some(0x36);
        a.apply(&r, &mut img).unwrap();
        let got = u32::from_le_bytes(img[0..4].try_into().unwrap());
        assert_eq!(got, 0x036e_0e13, "addi t3, t3, 0x36");
        assert_eq!(got & 0x1f, 0x13, "opcode must survive");
        assert_eq!((got >> 7) & 0x1f, 28, "rd must stay t3");
    }

    #[test]
    fn riscv64_pcrel_lo12_s_keeps_store_opcode() {
        let a = crate::riscv64::Riscv64;
        // sd a0, 0(sp) = 0x00a13023 (opcode 0x23 = store)
        let mut img = 0x00a1_3023u32.to_le_bytes().to_vec();
        let mut r = reloc(R_RISCV_PCREL_LO12_S, 0, 0, 0);
        r.paired = Some(0x36);
        a.apply(&r, &mut img).unwrap();
        let got = u32::from_le_bytes(img[0..4].try_into().unwrap());
        assert_eq!(got & 0x7f, 0x23, "store opcode must survive");
        assert_eq!((got >> 7) & 0x1f, 0x36 & 0x1f, "imm[4:0]");
        assert_eq!((got >> 25) & 0x7f, (0x36 >> 5) & 0x7f, "imm[11:5]");
    }

    /// The aarch64 TP gap must match what lld bakes into a local-exec guest:
    /// `st_value + 16 + ((p_vaddr - 16) & (p_align - 1))`. Verified against a
    /// real lld link of `__thread int x = 5; __thread char buf[64];`, where
    /// lld emitted `add x0, x8, #0x10` for `x` and `#0x14` for `buf`.
    #[test]
    fn aarch64_tls_tp_gap_matches_lld() {
        let a = crate::aarch64::AArch64;
        assert_eq!(a.tls_tp_gap(0x2033c, 4), 0x10);
        // p_align 16 with p_vaddr 0x2033c: (0x2033c - 16) & 15 = 12, so 28.
        assert_eq!(a.tls_tp_gap(0x2033c, 16), 0x1c);
    }

    #[test]
    fn riscv64_pcrel_hi20_rounds_up() {
        let a = crate::riscv64::Riscv64;
        let mut img = 0x0000_0297u32.to_le_bytes().to_vec(); // auipc t0, 0
        // delta 0x800 rounds up to hi20 = 1
        a.apply(&reloc(R_RISCV_PCREL_HI20, 0x800, 0, 0), &mut img).unwrap();
        assert_eq!(u32::from_le_bytes(img[0..4].try_into().unwrap()), 0x0000_1297);
    }
}
