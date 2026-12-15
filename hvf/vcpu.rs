//! The VM, its vCPU, and the guest register file as HVF sees it.

use super::api::*;
use super::mem::{HvfMem, IDENTITY_WINDOW, IPA_BASE};
use crate::mem::{MemAccess, MemMap, PROT_EXEC, PROT_READ};
use crate::runtime::{RegFile, NREGS};

/// The vector entry. `hvc` overwrites `ELR_EL1` with its own return address, so the guest's
/// `ELR_EL1` has to be stashed first; `x9` is saved and restored around the `mrs` because the
/// guest's `x9` is live across the `svc`. The frame lives on `SP_EL1`, which the guest cannot
/// reach.
const VECTOR_ENTRY: [u32; 12] = [
    0xD100_C3FF, // sub sp, sp, #48
    0xF900_03E9, // str x9, [sp]
    0xD538_4029, // mrs x9, elr_el1
    0xF900_07E9, // str x9, [sp, #FRAME_ELR]
    0xD538_5209, // mrs x9, esr_el1
    0xF900_0BE9, // str x9, [sp, #16]
    0xD538_4009, // mrs x9, spsr_el1
    0xF900_0FE9, // str x9, [sp, #FRAME_SPSR]
    0xD538_6009, // mrs x9, far_el1
    0xF900_13E9, // str x9, [sp, #32]
    0xF940_03E9, // ldr x9, [sp]
    INSN_HVC_0,  // hvc #0
];

/// Offsets in the vector entry's `SP_EL1` frame, as `VECTOR_ENTRY` writes them:
/// x9 at 0, `ELR_EL1` at [`FRAME_ELR`], `ESR_EL1` at 16, `SPSR_EL1` at
/// [`FRAME_SPSR`], `FAR_EL1` at 32. The run loop reads the guest's pc/pstate back
/// from there, because the `hvc` clobbered `ELR_EL1`.
pub const FRAME_ELR: u64 = 8;
pub const FRAME_SPSR: u64 = 24;

/// Where the vector page and its `eret` trampoline live.
pub struct Vectors {
    pub vbar: u64,
    /// A lone `eret`: HVF always starts a vCPU at EL1, so the guest is entered through it.
    pub trampoline: u64,
}

/// Allocate one vCPU's `SP_EL1` scratch page (its base). One page per vCPU, never shared: two
/// vCPUs taking exceptions concurrently would clobber each other's stashed ELR/SPSR on a shared
/// stack, and the host would resume the wrong pc with the wrong registers.
pub fn alloc_scratch_page(mem: &mut HvfMem) -> Result<u64, String> {
    let page = mem.page_size();
    mem.alloc(page as usize)
}

/// Mark one host page EL1-only (`AP=0b00`) in the stage-1 map rooted at `ttbr0`: every 4 KiB
/// granule the host page covers, descending block levels (allocating tables) as needed.
/// The vector page and every vCPU's `SP_EL1` scratch need it — HVF faults EL1 accesses to
/// EL0-writable (`AP=0b01`) pages too, measured. Runs at runtime under the mem lock, because
/// child vCPUs allocate their scratch after the map is built.
pub fn mark_page_el1(mem: &mut HvfMem, ttbr0: u64, addr: u64) -> Result<(), String> {
    let page = mem.page_size();
    let base = addr & !(page - 1);
    for off in (0..page).step_by(4096) {
        mark_4k_el1(mem, ttbr0, base + off)?;
    }
    Ok(())
}

/// Mark a single 4 KiB page EL1-only in the stage-1 map rooted at `ttbr0`.
fn mark_4k_el1(mem: &mut HvfMem, ttbr0: u64, addr: u64) -> Result<(), String> {
    let page = mem.page_size();
    let page_base = addr & !0xfff;
    let mut table = ttbr0;
    let mut shift = 39u64;
    loop {
        let idx = ((addr >> shift) & 0x1ff) as usize;
        let entry_addr = table + idx as u64 * 8;
        let entry = mem.read_u64(entry_addr)?;
        if shift == 12 {
            mem.write_u64(entry_addr, page_base | EL1_PAGE_ATTRS)?;
            return Ok(());
        }
        if entry & 0b11 == 0b11 {
            table = entry & !0xfff;
            shift -= 9;
            continue;
        }
        // A block descriptor: replace it with a fresh table of next-level blocks (or 4 KiB
        // pages at level 3), preserving the block's base.
        let block_base = addr & !((1u64 << shift) - 1);
        let new_table = mem.alloc(page as usize)?;
        for k in 0..512u64 {
            let child_base = block_base + (k << (shift - 9));
            let attrs = if shift - 9 == 12 {
                PAGE_ATTRS
            } else {
                BLOCK_ATTRS
            };
            mem.write_u64(new_table + k * 8, child_base | attrs)?;
        }
        mem.write_u64(entry_addr, new_table | 0b11)?;
        table = new_table;
        shift -= 9;
    }
}

/// Install the EL1 vector page: every slot is `hvc #0`, so any guest exception reaches cold
/// as an `HVC64` exit. `HCR_EL2` is not writable, so routing `svc` straight to EL2 is not an
/// option.
pub fn install_vector_page(mem: &mut HvfMem) -> Result<Vectors, String> {
    let page = mem.page_size();
    let at = mem.alloc_code(page as usize)?;
    let mut insns: Vec<u8> = std::iter::repeat_n(0u32.to_le_bytes(), page as usize / 4)
        .flatten()
        .collect();
    // A guest `svc` from EL0 enters at 0x400 (lower EL, AArch64, synchronous); 0x200 is the
    // same slot for an exception taken while already at EL1, which only the entry itself can
    // cause. Every other slot stays a bare `hvc`.
    let entry: &[u32] = &VECTOR_ENTRY;
    for slot in [0x200, 0x400] {
        for (i, w) in entry.iter().enumerate() {
            insns[slot + i * 4..][..4].copy_from_slice(&w.to_le_bytes());
        }
    }
    // HVF resumes an exception exit at EL1h, so every resume goes through a lone `eret`
    // that drops to the EL0 pc/pstate cold stashed in `ELR_EL1`/`SPSR_EL1`.
    let trampoline = at + 0x800;
    insns[0x800..0x804].copy_from_slice(&INSN_ERET.to_le_bytes());

    mem.copy_to(at, &insns)?;
    mem.protect_guest(at, page as usize, PROT_READ | PROT_EXEC)?;

    Ok(Vectors {
        vbar: at,
        trampoline,
    })
}

/// `MAIR_EL1` attribute 0: Normal, Inner/Outer Write-Back, read/write allocate.
const MAIR_NORMAL_WB: u64 = 0xFF;
/// `TCR_EL1`: 48-bit VA, 4 KiB granule both halves, WB walks, 48-bit PA.
const TCR_EL1_4K: u64 = 0x5_8010_3510;
/// `SCTLR_EL1`: MMU, data cache and instruction cache on, alignment check off.
const SCTLR_ON: u64 = 0x1005;
/// `PSTATE` for EL1h with `DAIF` masked: where the trampoline runs.
pub const PSTATE_EL1H: u64 = 0x3c5;
/// A stage-1 block descriptor: valid, AF, RW at EL0 and EL1, attribute 0.
const BLOCK_ATTRS: u64 = (1 << 10) | (0b01 << 6) | 0b01;
/// 4 KiB page descriptors (bits[1:0]=0b11) at level 3: `AP=0b01` for guest memory, but
/// `AP=0b00` (RW at EL1, no EL0) for the EL1 vector page —
/// Apple HVF faults EL1 instruction fetches from `AP=0b01` (EL0-writable) pages,
/// measured; see the project memory.
const PAGE_ATTRS: u64 = (1 << 10) | (0b01 << 6) | 0b11;
const EL1_PAGE_ATTRS: u64 = (1 << 10) | 0b11;

/// Identity-map the guest's address space at stage 1 and return the `TTBR0_EL1` root.
///
/// With the MMU off every access is Device-nGnRnE, which faults on unaligned loads, and real
/// guests do unaligned loads — so the guest needs a stage-1 map even though stage 2 is where
/// cold enforces the real permissions. Flat 1 GiB `AP=0b01` blocks, except that the 2 MiB
/// regions holding `el1_pages` descend to 4 KiB `AP=0b00` pages: HVF will not fetch EL1 code
/// from an EL0-writable page (measured).
pub fn install_identity_map(mem: &mut HvfMem, el1_pages: &[u64]) -> Result<u64, String> {
    let page = mem.page_size();
    assert!(page >= 4096, "a host page must hold a 4 KiB table");
    let at = mem.alloc(page as usize)?;
    let (l0, l1) = (at, at + 4096);
    // L0[0] -> L1: the guest lives at 0x1_0000_0000, whose bits 47:39 are zero.
    mem.write_u64(l0, l1 | 0b11)?;
    let gibs = IDENTITY_WINDOW >> 30;
    for i in 0..gibs {
        let gib = (IPA_BASE >> 30) + i; // L1 index of IPA_BASE + i GiB
        let gib_base = IPA_BASE + (i << 30);
        let in_gib = |p: u64| (p >> 30) == gib && p >= IPA_BASE;
        if !el1_pages.iter().any(|&p| in_gib(p)) {
            mem.write_u64(l1 + gib * 8, gib_base | BLOCK_ATTRS)?;
            continue;
        }
        // This GiB holds an EL1-only page: descend to 2 MiB blocks.
        let l2 = mem.alloc(page as usize)?;
        mem.write_u64(l1 + gib * 8, l2 | 0b11)?;
        for j in 0..512u64 {
            let mib_base = gib_base + (j << 21);
            let in_mib = |p: u64| (p >> 21) == ((gib_base >> 21) + j) && p >= gib_base;
            if !el1_pages.iter().any(|&p| in_mib(p)) {
                mem.write_u64(l2 + j * 8, mib_base | BLOCK_ATTRS)?;
                continue;
            }
            // This 2 MiB holds an EL1-only page: descend to 4 KiB pages.
            let l3 = mem.alloc(page as usize)?;
            mem.write_u64(l2 + j * 8, l3 | 0b11)?;
            for k in 0..512u64 {
                let page_base = mib_base + (k << 12);
                let el1 = el1_pages
                    .iter()
                    .any(|&p| p <= page_base && page_base < p + page);
                let attrs = if el1 { EL1_PAGE_ATTRS } else { PAGE_ATTRS };
                mem.write_u64(l3 + k * 8, page_base | attrs)?;
            }
        }
    }
    Ok(l0)
}

/// Turn the MMU on with the identity map at `ttbr0`. `CPACR_EL1.FPEN=0b11` lets the
/// guest use SIMD/FP at EL0 — HVF's default traps it (EC=0x07), and musl's memset
/// starts with `dup v0.16b`.
pub fn enable_mmu(regs: &mut HvfRegs, ttbr0: u64) {
    regs.set_cpacr(0b11 << 20);
    regs.set_mair(MAIR_NORMAL_WB);
    regs.set_tcr(TCR_EL1_4K);
    regs.set_ttbr0(ttbr0);
    regs.set_sctlr(SCTLR_ON);
}

/// A vCPU, owned by the host thread that created it: `hv_vcpu_destroy` and `hv_vcpu_run`
/// from any other thread are `HV_BAD_ARGUMENT`. One per guest thread; the VM itself
/// (`hv_vm_create`) is process-global.
pub struct Vcpu {
    vcpu: hv_vcpu_t,
    exit: *mut hv_vcpu_exit_t,
}

impl Vcpu {
    /// Create a vCPU on the calling thread. The VM must already exist.
    pub fn create() -> Result<Self, String> {
        let (vcpu, exit) = vcpu_create().map_err(|e| format!("hv_vcpu_create failed: {e}"))?;
        Ok(Self { vcpu, exit })
    }

    /// A placeholder for `mem::replace` during a fork rebuild.
    pub(crate) fn none() -> Self {
        Self {
            vcpu: 0,
            exit: std::ptr::null_mut(),
        }
    }

    pub fn id(&self) -> hv_vcpu_t {
        self.vcpu
    }

    pub fn regs(&mut self) -> HvfRegs {
        HvfRegs { vcpu: self.vcpu }
    }

    /// Run until the guest exits. The exit record is valid until the next `run`.
    pub fn run(&mut self) -> Result<&hv_vcpu_exit_t, String> {
        vcpu_run(self.vcpu).map_err(|e| format!("hv_vcpu_run failed: {e}"))?;
        // SAFETY: the framework wrote the record during the run above.
        Ok(unsafe { &*self.exit })
    }

    /// Destroy the vCPU. `hv_vm_destroy` stays `HV_BUSY` until every vCPU is gone. On
    /// failure the vCPU is left intact, so a caller can put it back and keep running.
    pub fn destroy(&mut self) -> Result<(), String> {
        vcpu_destroy(self.vcpu).map_err(|e| format!("hv_vcpu_destroy failed: {e}"))?;
        self.vcpu = 0;
        self.exit = std::ptr::null_mut();
        Ok(())
    }
}

/// The guest's register file, read and written through the vCPU.
pub struct HvfRegs {
    vcpu: hv_vcpu_t,
}

impl HvfRegs {
    fn get_reg(&self, reg: hv_reg_t) -> u64 {
        vcpu_get_reg(self.vcpu, reg).expect("hv_vcpu_get_reg")
    }

    fn set_reg(&mut self, reg: hv_reg_t, v: u64) {
        vcpu_set_reg(self.vcpu, reg, v).expect("hv_vcpu_set_reg");
    }

    fn get_sys(&self, reg: hv_sys_reg_t) -> u64 {
        vcpu_get_sys(self.vcpu, reg).expect("hv_vcpu_get_sys_reg")
    }

    fn set_sys(&mut self, reg: hv_sys_reg_t, v: u64) {
        vcpu_set_sys(self.vcpu, reg, v).expect("hv_vcpu_set_sys_reg");
    }

    /// The guest's return pc after an `hvc`: the instruction after the `svc`.
    pub fn elr(&self) -> u64 {
        self.get_sys(HV_SYS_REG_ELR_EL1)
    }

    pub fn set_elr(&mut self, v: u64) {
        self.set_sys(HV_SYS_REG_ELR_EL1, v);
    }

    pub fn spsr(&self) -> u64 {
        self.get_sys(HV_SYS_REG_SPSR_EL1)
    }

    pub fn set_spsr(&mut self, v: u64) {
        self.set_sys(HV_SYS_REG_SPSR_EL1, v);
    }

    /// The `SP_EL1` the vector entry pushed its frame onto.
    pub fn sp_el1(&self) -> u64 {
        self.get_sys(HV_SYS_REG_SP_EL1)
    }

    pub fn set_sp_el1(&mut self, v: u64) {
        self.set_sys(HV_SYS_REG_SP_EL1, v);
    }

    pub fn x(&self, i: usize) -> u64 {
        self.get_reg(xreg(i))
    }

    /// `SCTLR_EL1`. HVF leaves `A` (bit 1) set, which faults every unaligned access; Linux
    /// runs with it clear, and guest code relies on that.
    pub fn sctlr(&self) -> u64 {
        self.get_sys(HV_SYS_REG_SCTLR_EL1)
    }

    pub fn set_mair(&mut self, v: u64) {
        self.set_sys(HV_SYS_REG_MAIR_EL1, v);
    }

    pub fn mair(&self) -> u64 {
        self.get_sys(HV_SYS_REG_MAIR_EL1)
    }

    pub fn set_tcr(&mut self, v: u64) {
        self.set_sys(HV_SYS_REG_TCR_EL1, v);
    }

    pub fn tcr(&self) -> u64 {
        self.get_sys(HV_SYS_REG_TCR_EL1)
    }

    pub fn ttbr0(&self) -> u64 {
        self.get_sys(HV_SYS_REG_TTBR0_EL1)
    }

    pub fn set_ttbr0(&mut self, v: u64) {
        self.set_sys(HV_SYS_REG_TTBR0_EL1, v);
    }

    pub fn set_sctlr(&mut self, v: u64) {
        self.set_sys(HV_SYS_REG_SCTLR_EL1, v);
    }

    pub fn set_cpacr(&mut self, v: u64) {
        self.set_sys(HV_SYS_REG_CPACR_EL1, v);
    }

    pub fn cpacr(&self) -> u64 {
        self.get_sys(HV_SYS_REG_CPACR_EL1)
    }

    pub fn esr(&self) -> u64 {
        self.get_sys(HV_SYS_REG_ESR_EL1)
    }

    pub fn far(&self) -> u64 {
        self.get_sys(HV_SYS_REG_FAR_EL1)
    }

    pub fn vbar(&self) -> u64 {
        self.get_sys(HV_SYS_REG_VBAR_EL1)
    }

    pub fn set_vbar(&mut self, v: u64) {
        self.set_sys(HV_SYS_REG_VBAR_EL1, v);
    }

    pub fn set_tpidr(&mut self, v: u64) {
        self.set_sys(HV_SYS_REG_TPIDR_EL0, v);
    }

    pub fn tpidr(&self) -> u64 {
        self.get_sys(HV_SYS_REG_TPIDR_EL0)
    }
}

impl RegFile for HvfRegs {
    fn nr(&self) -> u64 {
        self.get_reg(xreg(8))
    }

    fn args(&self) -> [u64; 6] {
        let mut a = [0u64; 6];
        for (i, slot) in a.iter_mut().enumerate() {
            *slot = self.get_reg(xreg(i));
        }
        a
    }

    fn set_ret(&mut self, v: u64) {
        self.set_reg(xreg(0), v);
    }

    fn pc(&self) -> u64 {
        self.get_reg(HV_REG_PC)
    }

    fn set_pc(&mut self, v: u64) {
        self.set_reg(HV_REG_PC, v);
    }

    fn sp(&self) -> u64 {
        self.get_sys(HV_SYS_REG_SP_EL0)
    }

    fn set_sp(&mut self, v: u64) {
        self.set_sys(HV_SYS_REG_SP_EL0, v);
    }

    fn set_pstate(&mut self, v: u64) {
        self.set_reg(HV_REG_CPSR, v);
    }

    fn pstate(&self) -> u64 {
        self.get_reg(HV_REG_CPSR)
    }

    fn get(&self, i: usize) -> u64 {
        assert!(i < NREGS, "x{i} is not a general-purpose register");
        self.get_reg(xreg(i))
    }

    fn set(&mut self, i: usize, v: u64) {
        assert!(i < NREGS, "x{i} is not a general-purpose register");
        self.set_reg(xreg(i), v);
    }
}
