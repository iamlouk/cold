//! aarch64 (EM_AARCH64) relocation implementation, plus the instruction
//! sequences the loader needs: the `svc` -> `brk` rewrite, the entry stub, the
//! thread stub and the call stubs.

use super::arch::{read_u32, write_u32, write_u64, Arch, DynKind, Reloc};

// aarch64 relocation types (ELF for the Arm 64-bit Architecture)
pub const R_AARCH64_ABS64: u32 = 257;
pub const R_AARCH64_ADR_PREL_PG_HI21: u32 = 275;
pub const R_AARCH64_ADD_ABS_LO12_NC: u32 = 277;
pub const R_AARCH64_LDST8_ABS_LO12_NC: u32 = 278;
pub const R_AARCH64_JUMP26: u32 = 282;
pub const R_AARCH64_LDST16_ABS_LO12_NC: u32 = 284;
pub const R_AARCH64_LDST32_ABS_LO12_NC: u32 = 285;
pub const R_AARCH64_LDST64_ABS_LO12_NC: u32 = 286;
pub const R_AARCH64_LDST128_ABS_LO12_NC: u32 = 299;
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
/// The `brk` immediate the loader rewrites every `svc #0` into, and emulates
/// the syscall from a SIGTRAP handler. A register-based trampoline (`blr x16`)
/// cannot work: x16/x17 are ordinary scratch registers that real guests
/// (musl's `_start_c`, `__libc_start_main`) use for their own tail calls.
///
/// The immediate is what tells our traps apart from a guest's own `brk #0`
/// (musl's `a_crash()` is literally that): it is part of the instruction the
/// trap pc points at, so no table of patched sites is needed — which matters
/// because `dlopen` patches more code after the guest has started.
pub const BRK_SYSCALL: u16 = 0x100;
/// The `brk` immediate range the loader's own call stubs use: `BRK_LOADER + i`
/// is the `i`-th entry of the `dlfcn` hook table (see `load.rs`). A stub is
/// guest code the loader writes, so it reaches the loader the same way a
/// syscall does — by trapping.
pub const BRK_LOADER: u16 = 0x200;
/// The `brk` immediate a new guest thread's entry stub traps with. A single
/// value rather than a table index: the stub has nothing to encode, because the
/// register file it needs is already in the thread's own state.
pub const BRK_THREAD_START: u16 = 0x400;
/// The `brk` range a rewritten `mrs x<rt>, tpidr_el0` uses: `BRK_TPIDR + rt` is
/// "put the current thread's thread pointer in `x<rt>`". One immediate per
/// register, because the trap has to name the destination.
pub const BRK_TPIDR: u16 = 0x500;
/// The `brk` range a rewritten `msr tpidr_el0, x<rt>` uses: `BRK_TPIDR_SET + rt`
/// is "make the current thread's thread pointer `x<rt>`". Same shape as
/// [`BRK_TPIDR`], and for the same reason — the trap has to name the source.
pub const BRK_TPIDR_SET: u16 = 0x600;
/// The `brk` the syscall trampoline traps with when it is finished, so the
/// handler can put the guest back. Not a guest-visible immediate: only cold's
/// own trampoline executes it.
pub const BRK_RESUME: u16 = 0x700;

/// The width of one trap kind's slice of the `brk` immediate space. A table of
/// up to this many entries fits in its kind's slice, so two kinds cannot share
/// an immediate.
const BRK_SLOT: u16 = 0x100;

const _: () = {
    // One slice per kind, in order, and `BRK_TPIDR`'s holds one immediate per
    // register (0..=30). The tables that index the other slices must stay under
    // `BRK_SLOT` entries, or two kinds would share an immediate.
    assert!(BRK_SYSCALL / BRK_SLOT < BRK_LOADER / BRK_SLOT);
    assert!(BRK_LOADER / BRK_SLOT < BRK_THREAD_START / BRK_SLOT);
    assert!(BRK_THREAD_START / BRK_SLOT < BRK_TPIDR / BRK_SLOT);
    assert!(BRK_TPIDR / BRK_SLOT < BRK_TPIDR_SET / BRK_SLOT);
    assert!(BRK_TPIDR_SET / BRK_SLOT < BRK_RESUME / BRK_SLOT);
    assert!(BRK_TPIDR.is_multiple_of(BRK_SLOT));
    assert!(BRK_TPIDR_SET.is_multiple_of(BRK_SLOT));
    assert!(BRK_RESUME.is_multiple_of(BRK_SLOT));
    assert!(31 <= BRK_SLOT);
};

/// `add sp, x<rn>, #0`, which is how a stub installs a stack pointer.
const fn mov_sp_x(rn: u32) -> u32 {
    0x9100_001F | ((rn & 0x1f) << 5)
}

/// `br x<rn>`.
const fn br_x(rn: u32) -> u32 {
    0xD61F_0000 | ((rn & 0x1f) << 5)
}

const AARCH64_MOV_SP_X17: u32 = mov_sp_x(17);
const AARCH64_MOV_X0_ZERO: u32 = movz_x(0, 0); // movz x0, #0
const AARCH64_BLR_X9: u32 = 0xD63F_0120; // blr x9
const AARCH64_BR_X9: u32 = br_x(9);
pub const INSN_SIZE: usize = 4;
/// A literal-pool entry: `ldr` (literal) loads 64 bits.
const LITERAL_SIZE: usize = 8;

/// LDR (literal) 64-bit: `ldr x<rt>, <byte_off>` (byte_off must be 4-aligned).
fn ldr_literal(rt: u32, byte_off: i64) -> u32 {
    debug_assert!(byte_off % 4 == 0);
    let imm19 = ((byte_off / 4) as u32) & 0x7_ffff;
    0x5800_0000 | (imm19 << 5) | rt
}

/// The stub every new guest thread starts on.
///
/// It traps, and the trap handler installs the register file the parent had at
/// `clone`. That is what Linux gives a child: a *copy* of the parent's
/// registers, with x0 zeroed and sp replaced by the stack the parent asked for.
/// glibc's `clone` wrapper depends on it — it passes the thread's start routine
/// and argument in x0/x1 across the `svc` and reads them back in the child.
///
/// A stub cannot do the copy itself: restoring 31 registers needs a scratch
/// register to branch through, and every register is one the guest owns.
/// Trapping hands the whole file to cold, which writes it into the child's
/// `ucontext` before the guest resumes, so nothing is sacrificed.
///
/// The second `brk` is unreachable. It is there so a stub that somehow returns
/// reports itself as a trap instead of running off the end of the page.
pub const THREAD_STUB_WORDS: [u32; 2] = [brk(BRK_THREAD_START), brk(0)];

/// The entry stub: install the guest stack pointer, run the image's
/// initialisers, then branch to `entry`.
///
/// The initialisers have to run *here* rather than from the loader because they
/// are guest code: they may execute `svc`, so the `svc` -> `brk` rewrite and the
/// SIGTRAP handler must already be in place, and the guest must already have a
/// stack. `blr` clobbers x30, which is fine — `_start` does not expect a return
/// address.
///
/// The stub deliberately leaves `TPIDR_EL0` alone. The guest reads its thread
/// pointer from the `adrp` that `patch_thread_pointer` substituted for `mrs`, so
/// it never needs the register, and writing it would hand the guest's TLS block
/// to any host code that runs while the guest is stopped — the SIGTRAP handler
/// allocates, and the allocator's thread-locals would come from the guest.
pub fn entry_stub(entry: u64, sp: u64, inits: &[u64]) -> Vec<u8> {
    /// `ldr` + `mov` for sp, `ldr` + `blr` per initialiser, then `mov x0, 0`
    /// and `ldr` + `br` for the entry.
    const FIXED_WORDS: usize = 5;
    const WORDS_PER_INIT: usize = 2;
    /// `ldr x0, [sp]`, `add x1, sp, #8`, `add x2, x1, x0, lsl #3`,
    /// `add x2, x2, #8`: the `(argc, argv, envp)` an initialiser takes.
    const ARGV_WORDS: usize = 4;
    let argv_words = if inits.is_empty() { 0 } else { ARGV_WORDS };
    let code_words = FIXED_WORDS + argv_words + WORDS_PER_INIT * inits.len();
    let lit_base = code_words * INSN_SIZE;
    let mut code = Vec::with_capacity(code_words);
    let mut lits = Vec::with_capacity(inits.len() + 2);
    let ldr = |code: &mut Vec<u32>, rt: u32, lit_index: usize| {
        let off = (lit_base + lit_index * LITERAL_SIZE) as i64 - (code.len() * INSN_SIZE) as i64;
        code.push(ldr_literal(rt, off));
    };

    ldr(&mut code, 17, 0);
    code.push(AARCH64_MOV_SP_X17);
    lits.push(sp);
    if !inits.is_empty() {
        // The ABI calls `DT_INIT`/`DT_INIT_ARRAY` functions as
        // `(argc, argv, envp)`, exactly as `_dl_init` does. `envp` sits after
        // `argv`'s NULL terminator: `sp + 8 + 8*(argc+1)`.
        code.push(AARCH64_LDR_X0_SP);
        code.push(AARCH64_ADD_X1_SP_8);
        code.push(AARCH64_ADD_X2_X1_X0_LSL3);
        code.push(AARCH64_ADD_X2_X2_8);
    }
    for (i, init) in inits.iter().enumerate() {
        ldr(&mut code, 9, 1 + i);
        code.push(AARCH64_BLR_X9);
        lits.push(*init);
    }
    // x0 is `rtld_fini` at entry. cold registers no finaliser, and glibc's
    // `_start` hands x0 straight to `__cxa_atexit`, so it must not be garbage.
    // This has to come *after* the initialisers: they are arbitrary guest code
    // and clobber x0 like any other caller-saved register.
    code.push(AARCH64_MOV_X0_ZERO);
    ldr(&mut code, 9, 1 + inits.len());
    code.push(AARCH64_BR_X9);
    lits.push(entry);

    let mut out = Vec::with_capacity(lit_base + lits.len() * LITERAL_SIZE);
    for w in code {
        out.extend_from_slice(&w.to_le_bytes());
    }
    for v in lits {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out
}

/// The thread control block: two pointers, `TP[0]` the dynamic thread vector and
/// `TP[8]` reserved. Variant-1 TLS puts the static block after it, so the gap is
/// this plus the padding that aligns the block.
///
/// `TP[0]` is the DTV, not a self-pointer — that is x86-64's variant-2 layout.
/// glibc's aarch64 `__tls_get_addr` is `mrs x1, tpidr_el0; ldr x1, [x1]`, so a
/// self-pointer there is read as a DTV array.
pub const AARCH64_TCB_SIZE: u64 = 2 * 8;

/// `mrs x<rt>, tpidr_el0` and `msr tpidr_el0, x<rt>`, with the register in the
/// low five bits.
const AARCH64_MRS_TPIDR_EL0: u32 = 0xD53B_D040;
const AARCH64_MSR_TPIDR_EL0: u32 = 0xD51B_D040;
const AARCH64_NOP: u32 = 0xD503_201F;
const AARCH64_RET: u32 = 0xD65F_03C0;
/// `ldr x0, [sp]` — argc.
const AARCH64_LDR_X0_SP: u32 = 0xF940_03E0;
/// `add x1, sp, #8` — argv.
const AARCH64_ADD_X1_SP_8: u32 = 0x9100_23E1;
/// `add x2, x1, x0, lsl #3` — past argv's NULL terminator.
const AARCH64_ADD_X2_X1_X0_LSL3: u32 = 0x8B00_0C22;
/// `add x2, x2, #8` — envp.
const AARCH64_ADD_X2_X2_8: u32 = 0x9100_2042;

/// `adrp`'s page is 4 KiB whatever the ELF page size is: the instruction encodes
/// a page number, and the ISA fixes its granularity.
const ADRP_PAGE: u64 = 0x1000;

fn page(x: u64) -> u64 {
    x & !(ADRP_PAGE - 1)
}

/// `target`'s page minus `pc`'s page, in pages.
///
/// Checked: both come from the file, and a symbol value with the top bit set
/// makes the subtraction overflow `i64`.
fn page_delta(pc: u64, target: u64) -> Option<i64> {
    (page(target) as i64)
        .checked_sub(page(pc) as i64)
        .map(|d| d / ADRP_PAGE as i64)
}

/// Rewrite every `mrs x<rt>, tpidr_el0` in `code` into `brk #(BRK_TPIDR + rt)`,
/// and every `msr tpidr_el0, x<rt>` into `brk #(BRK_TPIDR_SET + rt)`.
///
/// macOS reserves `TPIDR_EL0`. EL0 can write it, but the kernel restores its own
/// value whenever the thread is rescheduled — preemption included, not just
/// blocking syscalls — so a guest that reads it after being descheduled gets a
/// small integer instead of its thread pointer.
///
/// The thread pointer is *per thread*, so it cannot be baked into the
/// instruction the way an `adrp` immediate would be. The trap carries the
/// register in its immediate and the handler moves the pointer between that
/// register and the current thread's state. `rt == 31` is `xzr`, which has no
/// slot to write and no value to read, so both forms become a `nop`.
///
/// The `msr` trap is what makes a static libc work. musl's `__init_tp` builds
/// its `struct pthread` in the image's own `PT_TLS` block and installs it with
/// `msr tpidr_el0`; dropping that write would leave the guest reading cold's
/// block while libc had filled in the image's, and the two would disagree about
/// where `pthread_self()` points. Recording the write keeps them in step, and
/// costs nothing: a libc installs its thread pointer once per thread.
///
/// `tpidrro_el0` is left alone: XNU keeps the CPU number there, and no Linux libc
/// reads it for TLS.
///
/// TODO: every `mrs` is now a signal-handler round trip that takes the runtime
/// lock, and glibc's `pthread_self` is one instruction. Only the main thread's
/// pointer lives in the runtime; a thread-local copy would answer without it.
pub fn patch_thread_pointer(code: &mut [u8]) -> usize {
    let mut patched = 0;
    let mut off = 0usize;
    while off + INSN_SIZE <= code.len() {
        let word = u32::from_le_bytes(code[off..off + INSN_SIZE].try_into().unwrap());
        let rt = word & 0x1f;
        let new = if word & 0xffff_ffe0 == AARCH64_MRS_TPIDR_EL0 {
            if rt == 31 {
                AARCH64_NOP
            } else {
                brk(BRK_TPIDR + rt as u16)
            }
        } else if word & 0xffff_ffe0 == AARCH64_MSR_TPIDR_EL0 {
            if rt == 31 {
                AARCH64_NOP
            } else {
                brk(BRK_TPIDR_SET + rt as u16)
            }
        } else {
            off += INSN_SIZE;
            continue;
        };
        code[off..off + INSN_SIZE].copy_from_slice(&new.to_le_bytes());
        patched += 1;
        off += INSN_SIZE;
    }
    patched
}

/// `brk #<imm16>`.
pub const fn brk(imm: u16) -> u32 {
    0xD420_0000 | ((imm as u32) << 5)
}

/// `movz x<rd>, #<imm16>` — a small constant into a register with no literal
/// pool, which is what a stub needs.
pub const fn movz_x(rd: u32, imm: u16) -> u32 {
    // `rd` is bits 4:0; an unmasked 32 would set bit 5, which is `imm16[0]`.
    debug_assert!(rd < 32, "movz rd is not a register");
    0xD280_0000 | ((imm as u32) << 5) | (rd & 0x1f)
}

/// The immediate of a `brk`, or `None` if `word` is not one.
pub fn brk_imm(word: u32) -> Option<u16> {
    (word & 0xFFE0_001F == 0xD420_0000).then_some(((word >> 5) & 0xffff) as u16)
}

/// A loader-call stub: trap into the loader, then return to the guest with
/// whatever the loader left in x0. Two instructions, because the trap handler
/// resumes at the instruction after the `brk`.
pub const LOADER_STUB_WORDS: usize = 2;

pub fn loader_stub(imm: u16) -> [u32; LOADER_STUB_WORDS] {
    [brk(imm), AARCH64_RET]
}

/// A native-symbol stub: load the host shim's address from the literal pool and
/// tail-call it, so the shim's own `ret` returns straight to the guest.
///
/// `br`, not `blr`: `blr` would set x30 to the instruction after it, and the
/// shim restores x30 on return, so a following `ret` would jump to itself. A
/// tail call leaves x30 holding the guest's return address, which is exactly
/// what a PLT entry does. x16 is IP0, linker scratch, so clobbering it is free.
///
/// The address is a literal rather than `adrp`+`add` because the stub page is a
/// cold `mmap` and the shim lives in cold's own text: nothing puts them within
/// `adrp`'s ±4 GiB.
pub const NATIVE_STUB_WORDS: usize = 4;

pub fn native_stub(shim: u64) -> [u32; NATIVE_STUB_WORDS] {
    [
        ldr_literal(16, 8),
        br_x(16),
        shim as u32,
        (shim >> 32) as u32,
    ]
}

/// Rewrite every `svc #0` in `code` to `brk #BRK_SYSCALL`, returning how many
/// there were.
///
/// TODO: this scans every 4-byte word, so a literal pool or jump table that
/// happens to encode `svc #0` is rewritten too. A real loader knows where the
/// instructions are (it disassembles, or the compiler tells it); cold does not.
/// The same caveat applies to `patch_thread_pointer`.
pub fn patch_syscalls(code: &mut [u8]) -> usize {
    let mut patched = 0;
    let mut off = 0usize;
    while off + INSN_SIZE <= code.len() {
        let word = u32::from_le_bytes(code[off..off + INSN_SIZE].try_into().unwrap());
        if word == AARCH64_SVC0 {
            code[off..off + INSN_SIZE].copy_from_slice(&brk(BRK_SYSCALL).to_le_bytes());
            patched += 1;
        }
        off += INSN_SIZE;
    }
    patched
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
    fn tls_tcb_size(&self) -> u64 {
        AARCH64_TCB_SIZE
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
                let delta_pages = page_delta(r.p, sa)
                    .ok_or_else(|| format!("adrp out of range: {sa:#x} from {:#x}", r.p))?;
                if !(-(1 << 20)..(1 << 20)).contains(&delta_pages) {
                    return Err(format!("adrp out of range: {delta_pages:#x} pages"));
                }
                let imm21 = delta_pages as u32 & 0x1f_ffff;
                let immlo = (imm21 & 0x3) << 29;
                let immhi = (imm21 >> 2) << 5;
                let old = read_u32(image, r.p)?;
                // Keep op, the 10000 discriminator and Rd; immlo is 30:29 and
                // immhi is 23:5, so bits 7:5 are immhi and must be cleared too.
                write_u32(image, r.p, (old & 0x9f00_001f) | immlo | immhi)
            }
            R_AARCH64_ADD_ABS_LO12_NC => {
                let imm12 = ((sa & 0xfff) << 10) as u32;
                let old = read_u32(image, r.p)?;
                write_u32(image, r.p, (old & 0xffc0_03ff) | imm12)
            }
            // The `ldr`/`str` forms of ADD_ABS_LO12_NC: the same low 12 bits, but
            // the instruction's scaled immediate field holds them shifted right
            // by the access size, so the address has to be naturally aligned.
            R_AARCH64_LDST8_ABS_LO12_NC
            | R_AARCH64_LDST16_ABS_LO12_NC
            | R_AARCH64_LDST32_ABS_LO12_NC
            | R_AARCH64_LDST64_ABS_LO12_NC
            | R_AARCH64_LDST128_ABS_LO12_NC => {
                let shift = match r.rtype {
                    R_AARCH64_LDST8_ABS_LO12_NC => 0,
                    R_AARCH64_LDST16_ABS_LO12_NC => 1,
                    R_AARCH64_LDST32_ABS_LO12_NC => 2,
                    R_AARCH64_LDST64_ABS_LO12_NC => 3,
                    _ => 4,
                };
                if sa & ((1 << shift) - 1) != 0 {
                    return Err(format!(
                        "misaligned {}-byte access to {sa:#x}",
                        1u64 << shift
                    ));
                }
                let imm12 = (((sa & 0xfff) >> shift) << 10) as u32;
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
    fn entry_stub_installs_sp_and_runs_inits_in_order() {
        let (entry, sp) = (0x1_0000, 0x2_0000);
        let inits = [0x4_0000u64, 0x5_0000];
        let stub = entry_stub(entry, sp, &inits);

        // 5 setup words + 4 for (argc, argv, envp) + 2 per init, then 2 + n quads.
        assert_eq!(stub.len(), (9 + 2 * inits.len()) * 4 + (2 + inits.len()) * 8);

        assert_eq!(word(&stub, 1), AARCH64_MOV_SP_X17);
        // Initialisers take (argc, argv, envp), read off the guest stack.
        assert_eq!(word(&stub, 2), AARCH64_LDR_X0_SP);
        assert_eq!(word(&stub, 3), AARCH64_ADD_X1_SP_8);
        assert_eq!(word(&stub, 4), AARCH64_ADD_X2_X1_X0_LSL3);
        assert_eq!(word(&stub, 5), AARCH64_ADD_X2_X2_8);
        assert_eq!(word(&stub, 7), AARCH64_BLR_X9);
        assert_eq!(word(&stub, 9), AARCH64_BLR_X9);
        // x0 is zeroed *after* the initialisers, which clobber it.
        assert_eq!(word(&stub, 10), AARCH64_MOV_X0_ZERO);
        assert_eq!(word(&stub, 12), AARCH64_BR_X9);

        // Every literal must be reachable from the instruction that reads it.
        assert_eq!(quad(&stub, ldr_target(&stub, 0)), sp);
        assert_eq!(quad(&stub, ldr_target(&stub, 6)), inits[0]);
        assert_eq!(quad(&stub, ldr_target(&stub, 8)), inits[1]);
        assert_eq!(quad(&stub, ldr_target(&stub, 11)), entry);
    }

    #[test]
    fn entry_stub_without_inits_still_branches_to_entry() {
        let stub = entry_stub(0x1_0000, 0x2_0000, &[]);
        assert_eq!(stub.len(), 5 * 4 + 2 * 8);
        assert_eq!(word(&stub, 2), AARCH64_MOV_X0_ZERO);
        assert_eq!(word(&stub, 4), AARCH64_BR_X9);
        assert_eq!(quad(&stub, ldr_target(&stub, 0)), 0x2_0000);
        assert_eq!(quad(&stub, ldr_target(&stub, 3)), 0x1_0000);
    }

    /// `page_delta` subtracts two page numbers as `i64`, and a symbol value with
    /// the top bit set makes that overflow. It has to answer `None` rather than
    /// panic: the value comes from the file.
    #[test]
    fn page_delta_refuses_a_delta_that_does_not_fit() {
        // A page near the top of the address space is a large negative `i64`,
        // so subtracting a positive page from it underflows.
        assert_eq!(page_delta(0x1000, 0x8000_0000_0000_0000), None);
        // The ordinary case still works, in both directions.
        assert_eq!(page_delta(0x2000, 0x5000), Some(3));
        assert_eq!(page_delta(0x5000, 0x2000), Some(-3));
    }

    /// `movz_x` is how the loader builds every stub it emits, so its encoding is
    /// worth pinning against a hand-assembled word.
    #[test]
    fn movz_x_encodes_the_register_and_the_immediate() {
        // `movz x8, #139`, which is `rt_sigreturn`'s syscall number.
        assert_eq!(movz_x(8, 139), 0xD280_1168);
        assert_eq!(movz_x(0, 0), AARCH64_MOV_X0_ZERO);
        // The immediate starts at bit 5, so the register field has to stay below
        // it: `movz_x(31, 0)` must not touch the immediate.
        assert_eq!(movz_x(31, 0), 0xD280_001F);
    }

    #[test]
    fn patch_syscalls_rewrites_only_svc() {
        let mut code = Vec::new();
        for w in [AARCH64_SVC0, 0xd503_201f, AARCH64_SVC0, 0xd65f_03c0] {
            code.extend_from_slice(&w.to_le_bytes());
        }
        assert_eq!(patch_syscalls(&mut code), 2);
        assert_eq!(word(&code, 0), brk(BRK_SYSCALL));
        assert_eq!(word(&code, 1), 0xd503_201f, "nop must survive");
        assert_eq!(word(&code, 2), brk(BRK_SYSCALL));
        assert_eq!(word(&code, 3), 0xd65f_03c0, "ret must survive");
    }

    /// The trap handler tells our syscall traps apart from a guest's own `brk`
    /// by the immediate alone, so the decoder has to be exact: `brk #0` is
    /// musl's `a_crash()`, and reading it as a syscall would turn a crash into
    /// a nonsense syscall.
    #[test]
    fn brk_imm_decodes_only_brk() {
        assert_eq!(brk_imm(brk(0)), Some(0));
        assert_eq!(brk_imm(brk(BRK_SYSCALL)), Some(BRK_SYSCALL));
        assert_eq!(brk_imm(brk(0xffff)), Some(0xffff));
        assert_eq!(brk_imm(0xd503_201f), None, "nop");
        assert_eq!(brk_imm(AARCH64_SVC0), None, "svc");
        assert_eq!(brk_imm(0xd65f_03c0), None, "ret");
    }

    #[test]
    fn patch_thread_pointer_rewrites_mrs_into_a_trap() {
        let mut code = Vec::new();
        for w in [AARCH64_MRS_TPIDR_EL0 | 8, AARCH64_MSR_TPIDR_EL0 | 9, 0xd65f_03c0] {
            code.extend_from_slice(&w.to_le_bytes());
        }
        assert_eq!(patch_thread_pointer(&mut code), 2);
        // The `mrs x8` became a trap that names x8, so the handler knows which
        // register slot to fill.
        assert_eq!(brk_imm(word(&code, 0)), Some(BRK_TPIDR + 8));
        // The `msr tpidr_el0, x9` became a trap that names x9, so the handler
        // knows which register slot to read the new pointer out of.
        assert_eq!(brk_imm(word(&code, 1)), Some(BRK_TPIDR_SET + 9));
        assert_eq!(word(&code, 2), 0xd65f_03c0, "ret must survive");
    }

    /// `mrs xzr, tpidr_el0` reads the pointer and throws it away. There is no
    /// register slot to write, and `UC_X0 + 8*31` is `sp`, so it must not trap.
    #[test]
    fn patch_thread_pointer_turns_a_read_into_xzr_into_a_nop() {
        let mut code = (AARCH64_MRS_TPIDR_EL0 | 31).to_le_bytes().to_vec();
        assert_eq!(patch_thread_pointer(&mut code), 1);
        assert_eq!(word(&code, 0), AARCH64_NOP);
    }

    /// `msr tpidr_el0, xzr` has no source register to read, and `UC_X0 + 8*31`
    /// is `sp`, so it must not trap either. No libc writes a null thread
    /// pointer, so dropping it costs nothing.
    #[test]
    fn patch_thread_pointer_turns_a_write_of_xzr_into_a_nop() {
        let mut code = (AARCH64_MSR_TPIDR_EL0 | 31).to_le_bytes().to_vec();
        assert_eq!(patch_thread_pointer(&mut code), 1);
        assert_eq!(word(&code, 0), AARCH64_NOP);
    }

    /// The mask has to be exact: `tpidrro_el0` is one bit away from `tpidr_el0`
    /// and holds XNU's CPU number, and rewriting it would hand the guest a
    /// plausible-looking thread pointer that is not one.
    #[test]
    fn patch_thread_pointer_leaves_other_system_registers_alone() {
        const MRS_TPIDRRO_EL0: u32 = 0xD53B_D060;
        const MSR_TPIDRRO_EL0: u32 = 0xD51B_D060;
        const MRS_CNTVCT_EL0: u32 = 0xD53B_E000;
        let mut code = Vec::new();
        for w in [MRS_TPIDRRO_EL0, MSR_TPIDRRO_EL0, MRS_CNTVCT_EL0] {
            code.extend_from_slice(&w.to_le_bytes());
        }
        assert_eq!(patch_thread_pointer(&mut code), 0);
        assert_eq!(word(&code, 0), MRS_TPIDRRO_EL0);
        assert_eq!(word(&code, 1), MSR_TPIDRRO_EL0);
        assert_eq!(word(&code, 2), MRS_CNTVCT_EL0);
    }

    /// The trap immediate is the only thing that says which kind of trap this
    /// is, so the slices have to stay disjoint. `BRK_TPIDR`'s and
    /// `BRK_TPIDR_SET`'s are the widest — one immediate per register — and the
    /// tables that index the others must stay under `BRK_SLOT` entries.
    #[test]
    fn the_brk_slices_hold_their_tables() {
        assert!(crate::rtld::dlfcn::ENTRIES < BRK_SLOT as usize);
        for rt in 0..31u16 {
            assert!(BRK_TPIDR + rt < BRK_TPIDR + BRK_SLOT);
            assert_eq!(brk_imm(brk(BRK_TPIDR + rt)), Some(BRK_TPIDR + rt));
            assert!(BRK_TPIDR_SET + rt < BRK_TPIDR_SET + BRK_SLOT);
            assert_eq!(brk_imm(brk(BRK_TPIDR_SET + rt)), Some(BRK_TPIDR_SET + rt));
        }
        // The two per-register ranges must not overlap, or a `mrs` trap would
        // be read as an `msr` trap and the guest would write its own pointer.
        const { assert!(BRK_TPIDR + 30 < BRK_TPIDR_SET) };
    }

    /// The stub must not write `TPIDR_EL0`: while the guest runs, that register
    /// is the host's, and the SIGTRAP handler allocates. Writing it hands the
    /// guest's TLS block to the allocator.
    #[test]
    fn entry_stub_leaves_the_thread_pointer_alone() {
        let stub = entry_stub(0x1_0000, 0x2_0000, &[0x3_0000]);
        for i in 0..stub.len() / 4 {
            assert_ne!(
                word(&stub, i) & 0xffff_ffe0,
                AARCH64_MSR_TPIDR_EL0,
                "word {i} writes TPIDR_EL0"
            );
        }
    }

    /// The `dlfcn` hook derives its stub stride from `LOADER_STUB_WORDS` and
    /// packs nine stubs plus a table into one page, so the shape matters.
    #[test]
    fn loader_stub_traps_with_its_immediate_then_returns() {
        let stub = loader_stub(BRK_LOADER + 3);
        assert_eq!(stub.len(), LOADER_STUB_WORDS);
        assert_eq!(stub[0], brk(BRK_LOADER + 3));
        assert_eq!(brk_imm(stub[0]), Some(BRK_LOADER + 3));
        assert_eq!(stub[1], AARCH64_RET);
    }

    /// A new guest thread enters through this stub, so the two instructions are
    /// the whole contract: trap, and the trap handler installs the register file
    /// the parent had at `clone`.
    ///
    /// Pinned against hand-assembled words rather than against the constants the
    /// stub is built from: comparing the two would pass for any encoding.
    #[test]
    fn thread_stub_traps_with_the_thread_start_immediate() {
        assert_eq!(
            THREAD_STUB_WORDS,
            [
                0xD420_8000, // brk #0x400
                0xD420_0000, // brk #0
            ]
        );
        assert_eq!(brk_imm(THREAD_STUB_WORDS[0]), Some(BRK_THREAD_START));
    }

    /// `mov_sp_x` and `br_x` are how the stubs name a register, so their
    /// encodings are worth pinning against hand-assembled words.
    #[test]
    fn mov_sp_x_and_br_x_encode_the_register() {
        assert_eq!(mov_sp_x(17), 0x9100_023F); // mov sp, x17
        assert_eq!(mov_sp_x(0), 0x9100_001F); // mov sp, x0
        assert_eq!(br_x(9), 0xD61F_0120); // br x9
        assert_eq!(br_x(1), 0xD61F_0020); // br x1
    }
}
