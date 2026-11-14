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
        let hi = (delta + 0x800) >> 12;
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
    /// Variant 1 with no TCB gap: TP is followed directly by the padding that
    /// makes `TP` congruent to `p_vaddr` modulo `p_align`.
    fn tls_tp_gap(&self, tls_vaddr: u64, tls_align: u64) -> u64 {
        tls_vaddr & (tls_align - 1)
    }
    /// rv64's ABI puts no control block at TP; the thread pointer is the start
    /// of the block itself.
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
                let hi = (delta + 0x800) >> 12;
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
                let hi = (delta + 0x800) >> 12;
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
