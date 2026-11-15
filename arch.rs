//! The per-architecture seam: relocation encoding and TLS layout. ELF
//! parameterizes both behind `e_machine` and the relocation type numbers, so
//! the linker and the loader stay generic; each arch gets its own file
//! (`aarch64.rs`, `riscv64.rs`).
//!
//! What is deliberately *not* here is how the guest executes. That is not a
//! property of the ISA but of the host: this host is arm64, so an aarch64 guest
//! can run on the CPU and an rv64 guest cannot. The two paths differ in kind —
//! a signal handler over a patched `svc` versus an interpreter calling a Rust
//! function — so behind one trait they would be one impl that is a no-op and
//! one that is the whole engine. They live in `load.rs` (`run_guest` /
//! `run_guest_interp`), and the aarch64-only instruction work they need lives
//! in `aarch64.rs`. The trait below is the part both arches genuinely share.
//!
//! `load.rs` currently spells "runs natively" as `arch == ArchKind::AArch64`.
//! That is only true because this host is arm64; on an rv64 host the same code
//! would run rv64 natively and interpret aarch64. Read those checks as "is this
//! the host's own ISA", not as a fact about the ISA.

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
    ///
    /// `apply` below encodes the *static* relocations a `.o` carries, where the
    /// arch decides the bit layout. A dynamic relocation is different: the
    /// loader has to do the same thing on both arches (add a bias, store a
    /// symbol address, copy bytes), so the arch only classifies it and
    /// `load.rs::relocate` applies it.
    fn dyn_kind(&self, rtype: u32) -> DynKind;
    /// The "high" half of a paired relocation, if `rtype` is the "low" half.
    fn paired_high(&self, _rtype: u32) -> Option<u32> {
        None
    }
    /// How many bytes the thread control block occupies at `TP` itself. The
    /// first TLS block starts after it, so the placement code has to know.
    fn tls_tcb_size(&self) -> u64;
    /// Distance from the thread pointer to the first byte of the static TLS
    /// block. ELF has two layouts: variant 1 puts the block *after* TP (with a
    /// gap for the TCB), variant 2 puts it before. The gap also absorbs the
    /// padding that makes `TP + gap` congruent to `p_vaddr` modulo `p_align`,
    /// which is what lets a linker bake a TP-relative offset into an
    /// instruction before the runtime address is known.
    ///
    /// The formula is the same on both arches — only `tls_tcb_size` differs —
    /// so it is written once here rather than in each backend.
    fn tls_tp_gap(&self, tls_vaddr: u64, tls_align: u64) -> u64 {
        let tcb = self.tls_tcb_size();
        tcb + (tls_vaddr.wrapping_sub(tcb) & (tls_align - 1))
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
    /// Which module owns the TLS block. Only the general-dynamic model reads
    /// this, and cold does not implement `__tls_get_addr`, so every block is
    /// module 1. A guest that asks for a module id it did not get is a gap, not
    /// a wrong answer cold hides.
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
    /// The arch an `e_machine` names, or `None` if cold has no backend for it.
    /// This is what lets a command work on either arch without being told
    /// which: the ELF header already says.
    pub fn from_machine(machine: u16) -> Option<Self> {
        match machine {
            EM_AARCH64 => Some(Self::AArch64),
            EM_RISCV => Some(Self::Riscv64),
            _ => None,
        }
    }
    pub fn make(&self) -> Box<dyn Arch> {
        match self {
            Self::AArch64 => Box::new(crate::aarch64::AArch64),
            Self::Riscv64 => Box::new(crate::riscv64::Riscv64),
        }
    }
}

pub(crate) use helpers::{read_u32, write_u32, write_u64};

mod helpers {
    /// `off..off+len` as a range, or an error. `off` comes from the file, so
    /// `off + len` has to be checked: a hostile `r_offset` near `u64::MAX`
    /// overflows `usize` and panics instead of reporting a bad relocation.
    fn place(off: u64, len: u64) -> Result<std::ops::Range<usize>, String> {
        let bad = || format!("relocation place {off:#x} out of bounds");
        let start = usize::try_from(off).map_err(|_| bad())?;
        let end = usize::try_from(off.checked_add(len).ok_or_else(bad)?).map_err(|_| bad())?;
        Ok(start..end)
    }
    pub fn read_u32(image: &[u8], off: u64) -> Result<u32, String> {
        let b = image.get(place(off, 4)?).ok_or_else(|| {
            format!("relocation place {off:#x} out of bounds")
        })?;
        Ok(u32::from_le_bytes(b.try_into().unwrap()))
    }
    pub fn write_u32(image: &mut [u8], off: u64, v: u32) -> Result<(), String> {
        let slot = image.get_mut(place(off, 4)?).ok_or_else(|| {
            format!("relocation place {off:#x} out of bounds")
        })?;
        slot.copy_from_slice(&v.to_le_bytes());
        Ok(())
    }
    pub fn write_u64(image: &mut [u8], off: u64, v: u64) -> Result<(), String> {
        let slot = image.get_mut(place(off, 8)?).ok_or_else(|| {
            format!("relocation place {off:#x} out of bounds")
        })?;
        slot.copy_from_slice(&v.to_le_bytes());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aarch64::{
        R_AARCH64_ADD_ABS_LO12_NC, R_AARCH64_ADR_PREL_PG_HI21, R_AARCH64_CALL26,
        R_AARCH64_JUMP26, R_AARCH64_LDST32_ABS_LO12_NC, R_AARCH64_LDST64_ABS_LO12_NC,
    };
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

    /// `b` and `bl` share the immediate field and differ only in the opcode, so
    /// the same delta has to land in the same place.
    #[test]
    fn aarch64_jump26_encoding() {
        let a = crate::aarch64::AArch64;
        let mut img = 0x1400_0000u32.to_le_bytes().to_vec(); // b <imm26>
        a.apply(&reloc(R_AARCH64_JUMP26, 0x100, 0, 0), &mut img).unwrap();
        assert_eq!(u32::from_le_bytes(img[0..4].try_into().unwrap()), 0x1400_0040);
    }

    /// `add x8, x8, #imm12` carries the low 12 bits of the symbol in bits 21:10
    /// and nothing else: the opcode, Rn and Rd all have to survive.
    #[test]
    fn aarch64_add_abs_lo12_nc_keeps_the_instruction() {
        let a = crate::aarch64::AArch64;
        // `add x8, x8, #0` is 0x9100_0108; the relocation supplies the 0x234.
        let mut img = 0x9100_0108u32.to_le_bytes().to_vec();
        a.apply(&reloc(R_AARCH64_ADD_ABS_LO12_NC, 0x1234, 0, 0), &mut img)
            .unwrap();
        let got = u32::from_le_bytes(img[0..4].try_into().unwrap());
        assert_eq!(got, 0x9108_d108, "add x8, x8, #0x234");
        assert_eq!(got & 0x1f, 8, "Rd must survive");
        assert_eq!((got >> 5) & 0x1f, 8, "Rn must survive");
    }

    /// `adrp`'s immlo is bits 30:29 and immhi is 23:5, so a mask that keeps
    /// bits 7:5 leaves three bits of the old immediate behind. Assembler output
    /// has immhi == 0, which is why only a folded offset shows it.
    #[test]
    fn aarch64_adrp_clears_the_whole_immediate() {
        let a = crate::aarch64::AArch64;
        // `adrp x0, #0x8000`: immhi = 2, so bits 7:5 of the old word are 010.
        let mut img = 0x9000_0040u32.to_le_bytes().to_vec();
        // Four pages of delta, so the new immhi is 1 and must replace them.
        a.apply(&reloc(R_AARCH64_ADR_PREL_PG_HI21, 0x4000, 0, 0), &mut img)
            .unwrap();
        let got = u32::from_le_bytes(img[0..4].try_into().unwrap());
        assert_eq!(got & 0x1f, 0, "Rd must survive");
        assert_eq!(got & 0x9f00_0000, 0x9000_0000, "op and discriminator");
        assert_eq!((got >> 5) & 0x7_ffff, 1, "immhi");
        assert_eq!((got >> 29) & 0x3, 0, "immlo");
    }

    /// The `ldr`/`str` forms of ADD_ABS_LO12_NC put the low 12 bits of the
    /// symbol in the same bits 21:10, but *scaled* by the access size: the
    /// instruction's immediate is a count of 8-byte words for `ldr x`, so the
    /// address has to be divided by 8 first. Getting the shift wrong is silent
    /// — the load just reads the wrong address.
    #[test]
    fn aarch64_ldst_abs_lo12_nc_scales_by_access_size() {
        let a = crate::aarch64::AArch64;
        // `ldr x9, [x8, #0]` is 0xf9400109; the relocation supplies 0x2d0.
        let mut img = 0xf940_0109u32.to_le_bytes().to_vec();
        a.apply(&reloc(R_AARCH64_LDST64_ABS_LO12_NC, 0x12d0, 0, 0), &mut img)
            .unwrap();
        let got = u32::from_le_bytes(img[0..4].try_into().unwrap());
        assert_eq!(got, 0xf940_0109 | (0x2d0 >> 3) << 10, "ldr x9, [x8, #0x2d0]");
        assert_eq!(got & 0x1f, 9, "Rt must survive");
        assert_eq!((got >> 5) & 0x1f, 8, "Rn must survive");

        // The same address through `ldr w9` is a count of 4-byte words.
        let mut img = 0xb940_0109u32.to_le_bytes().to_vec();
        a.apply(&reloc(R_AARCH64_LDST32_ABS_LO12_NC, 0x12d0, 0, 0), &mut img)
            .unwrap();
        let got = u32::from_le_bytes(img[0..4].try_into().unwrap());
        assert_eq!(got, 0xb940_0109 | (0x2d0 >> 2) << 10, "ldr w9, [x8, #0x2d0]");
    }

    /// A scaled immediate cannot express an unaligned address, so the linker has
    /// to say so rather than round and produce a load from somewhere else.
    #[test]
    fn aarch64_ldst_abs_lo12_nc_rejects_misalignment() {
        let a = crate::aarch64::AArch64;
        let mut img = 0xf940_0109u32.to_le_bytes().to_vec();
        let e = a
            .apply(&reloc(R_AARCH64_LDST64_ABS_LO12_NC, 0x12d4, 0, 0), &mut img)
            .unwrap_err();
        assert!(e.contains("misaligned 8-byte access"), "{e}");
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
