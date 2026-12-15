//! aarch64 (EM_AARCH64) relocations and the instruction sequences the loader needs.

use super::arch::{read_u32, write_u32, write_u64, Arch, DynKind, Reloc};

// aarch64 relocation types (ELF for the Arm 64-bit Architecture)
pub const R_AARCH64_NONE: u32 = 0;
pub const R_AARCH64_ABS64: u32 = 257;
pub const R_AARCH64_PREL64: u32 = 260;
/// `S + A - P` in 32 bits: what `.eh_frame`'s FDE fields use.
pub const R_AARCH64_PREL32: u32 = 261;
pub const R_AARCH64_ADR_PREL_PG_HI21: u32 = 275;
pub const R_AARCH64_ADD_ABS_LO12_NC: u32 = 277;
pub const R_AARCH64_LDST8_ABS_LO12_NC: u32 = 278;
pub const R_AARCH64_JUMP26: u32 = 282;
pub const R_AARCH64_CALL26: u32 = 283;
pub const R_AARCH64_LDST16_ABS_LO12_NC: u32 = 284;
pub const R_AARCH64_LDST32_ABS_LO12_NC: u32 = 285;
pub const R_AARCH64_LDST64_ABS_LO12_NC: u32 = 286;
pub const R_AARCH64_LDST128_ABS_LO12_NC: u32 = 299;
pub const R_AARCH64_COPY: u32 = 1024;
pub const R_AARCH64_GLOB_DAT: u32 = 1025;
pub const R_AARCH64_JUMP_SLOT: u32 = 1026;
pub const R_AARCH64_RELATIVE: u32 = 1027;
pub const R_AARCH64_TLS_DTPMOD64: u32 = 1028;
pub const R_AARCH64_TLS_DTPREL64: u32 = 1029;
pub const R_AARCH64_TLS_TPREL64: u32 = 1030;
pub const R_AARCH64_TLS_TLSDESC: u32 = 1031;
pub const R_AARCH64_IRELATIVE: u32 = 1032;

// Instruction encodings the loader patches (see load.rs).
pub const AARCH64_SVC0: u32 = 0xD400_0001; // svc #0
/// The `brk` immediate every `svc #0` is rewritten into. The immediate tells our
/// traps apart from a guest's own `brk #0`; a `blr x16` trampoline cannot work
/// because x16/x17 are guest scratch registers.
pub const BRK_SYSCALL: u16 = 0x100;
/// The `brk` range the loader's own call stubs use: `BRK_LOADER + i` is `dlfcn` hook `i`.
pub const BRK_LOADER: u16 = 0x200;
/// The `brk` immediate a new guest thread's entry stub traps with.
pub const BRK_THREAD_START: u16 = 0x400;
/// The `brk` range a rewritten `mrs x<rt>, tpidr_el0` uses: `BRK_TPIDR + rt` reads TP.
pub const BRK_TPIDR: u16 = 0x500;
/// The `brk` range a rewritten `msr tpidr_el0, x<rt>` uses: `BRK_TPIDR_SET + rt` sets TP.
pub const BRK_TPIDR_SET: u16 = 0x600;
/// The `brk` the syscall trampoline traps with when it is finished.
pub const BRK_RESUME: u16 = 0x700;

/// The width of one trap kind's slice of the `brk` immediate space.
const BRK_SLOT: u16 = 0x100;

const _: () = {
    // One slice per kind, in order; `BRK_TPIDR`'s holds one immediate per
    // register (0..=30).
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
const AARCH64_MOV_X0_ONE: u32 = movz_x(0, 1); // movz x0, #1
const AARCH64_BLR_X9: u32 = 0xD63F_0120; // blr x9
const AARCH64_BR_X9: u32 = br_x(9);
pub const INSN_SIZE: usize = 4;
/// A literal-pool entry: `ldr` (literal) loads 64 bits.
const LITERAL_SIZE: usize = 8;

/// LDR (literal) 64-bit: `ldr x<rt>, <byte_off>` (byte_off must be instruction-aligned).
fn ldr_literal(rt: u32, byte_off: i64) -> u32 {
    let insn = INSN_SIZE as i64;
    debug_assert!(byte_off % insn == 0);
    let imm19 = ((byte_off / insn) as u32) & 0x7_ffff;
    0x5800_0000 | (imm19 << 5) | rt
}

/// The stub every new guest thread starts on: trap, and the handler installs the
/// register file the parent had at `clone` (a copy, x0 zeroed, sp replaced) —
/// glibc's `clone` wrapper depends on it. The second `brk` reports a returning stub.
pub const THREAD_STUB_WORDS: [u32; 2] = [brk(BRK_THREAD_START), brk(0)];

/// Install the guest stack pointer, run the image's initialisers, branch to `entry`.
/// Initialisers run here, not in the loader, because they are guest code that may
/// `svc` — the rewrite and SIGTRAP handler must already be in place. `TPIDR_EL0`
/// is left alone: the SIGTRAP handler allocates on it.
pub fn entry_stub(entry: u64, sp: u64, inits: &[u64], early_init: Option<u64>) -> Vec<u8> {
    /// `ldr` + `mov` for sp, `ldr` + `blr` per initialiser, `mov x0, 0` and
    /// `ldr` + `br` for the entry. An `early_init` call adds `mov x0, #1`, `ldr`, `blr`.
    const FIXED_WORDS: usize = 5;
    const WORDS_PER_INIT: usize = 2;
    const EARLY_WORDS: usize = 3;
    /// `ldr x0, [sp]`, `add x1, sp, #8`, `add x2, x1, x0, lsl #3`,
    /// `add x2, x2, #8`: the `(argc, argv, envp)` an initialiser takes.
    const ARGV_WORDS: usize = 4;
    let argv_words = if inits.is_empty() { 0 } else { ARGV_WORDS };
    let early_words = if early_init.is_some() { EARLY_WORDS } else { 0 };
    let code_words = FIXED_WORDS + early_words + argv_words + WORDS_PER_INIT * inits.len();
    let lit_base = code_words * INSN_SIZE;
    let mut code = Vec::with_capacity(code_words);
    let mut lits = Vec::with_capacity(inits.len() + 2 + usize::from(early_init.is_some()));
    let ldr = |code: &mut Vec<u32>, rt: u32, lit_index: usize| {
        let off = (lit_base + lit_index * LITERAL_SIZE) as i64 - (code.len() * INSN_SIZE) as i64;
        code.push(ldr_literal(rt, off));
    };

    ldr(&mut code, 17, 0);
    code.push(AARCH64_MOV_SP_X17);
    lits.push(sp);
    let early_lit = if let Some(f) = early_init {
        // `__libc_early_init(1)`: the native engine calls it on the host, but under
        // HVF cold cannot run guest code there, so the stub calls it in the VM first.
        code.push(AARCH64_MOV_X0_ONE);
        ldr(&mut code, 9, 1);
        code.push(AARCH64_BLR_X9);
        lits.push(f);
        1
    } else {
        0
    };
    if !inits.is_empty() {
        // The ABI calls `DT_INIT`/`DT_INIT_ARRAY` functions as
        // `(argc, argv, envp)`, exactly as `_dl_init` does.
        code.push(AARCH64_LDR_X0_SP);
        code.push(AARCH64_ADD_X1_SP_8);
        code.push(AARCH64_ADD_X2_X1_X0_LSL3);
        code.push(AARCH64_ADD_X2_X2_8);
    }
    for (i, init) in inits.iter().enumerate() {
        ldr(&mut code, 9, 1 + early_lit + i);
        code.push(AARCH64_BLR_X9);
        lits.push(*init);
    }
    // x0 is `rtld_fini` at entry, and glibc's `_start` hands it straight to
    // `__cxa_atexit`, so it must not be garbage. After the initialisers, which
    // clobber x0 like any other caller-saved register.
    code.push(AARCH64_MOV_X0_ZERO);
    ldr(&mut code, 9, 1 + early_lit + inits.len());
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

/// The thread control block: `TP[0]` the DTV, `TP[8]` reserved; variant-1 TLS puts
/// the static block after it. `TP[0]` is the DTV, not a self-pointer (that is x86-64).
pub const AARCH64_TCB_SIZE: u64 = 2 * 8;

/// `mrs x<rt>, tpidr_el0` and `msr tpidr_el0, x<rt>`; the register is the low five bits.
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

/// `adrp`'s page is 4 KiB whatever the ELF page size is: the ISA fixes it.
const ADRP_PAGE: u64 = 0x1000;

fn page(x: u64) -> u64 {
    x & !(ADRP_PAGE - 1)
}

/// `target`'s page minus `pc`'s page, in pages. Checked: both come from the file.
fn page_delta(pc: u64, target: u64) -> Option<i64> {
    (page(target) as i64)
        .checked_sub(page(pc) as i64)
        .map(|d| d / ADRP_PAGE as i64)
}

/// What one instruction word rewrites to: the replacement word, and whether the site
/// was a thread-pointer access. macOS reserves `TPIDR_EL0` (the kernel restores its
/// own value on reschedule), so `mrs`/`msr` on it become `brk`s carrying the register
/// in the immediate — the trap reads the per-thread slot, not the runtime lock.
fn patch_word(word: u32) -> Option<(u32, bool)> {
    if word == AARCH64_SVC0 {
        return Some((brk(BRK_SYSCALL), false));
    }
    let rt = word & 0x1f;
    match word & 0xffff_ffe0 {
        // `rt == 31` is `xzr`: there is no slot to fill, so both become a `nop`.
        AARCH64_MRS_TPIDR_EL0 => Some((
            if rt == 31 {
                AARCH64_NOP
            } else {
                brk(BRK_TPIDR + rt as u16)
            },
            true,
        )),
        AARCH64_MSR_TPIDR_EL0 => Some((
            if rt == 31 {
                AARCH64_NOP
            } else {
                brk(BRK_TPIDR_SET + rt as u16)
            },
            true,
        )),
        _ => None,
    }
}

/// Rewrite every `svc #0` to `brk #BRK_SYSCALL` and every `mrs`/`msr tpidr_el0` in one
/// walk, returning (svc count, thread-pointer count). One pass rather than two scans:
/// the rewrites never match the same word. A trailing partial word is left alone.
///
/// TODO: this scans every 4-byte word, so a literal pool or jump table that happens
/// to encode `svc #0` is rewritten too.
pub fn patch_code(code: &mut [u8]) -> (usize, usize) {
    let mut counts = (0, 0);
    let mut off = 0usize;
    while off + INSN_SIZE <= code.len() {
        let word = u32::from_le_bytes(code[off..off + INSN_SIZE].try_into().unwrap());
        if let Some((new, tp)) = patch_word(word) {
            code[off..off + INSN_SIZE].copy_from_slice(&new.to_le_bytes());
            if tp {
                counts.1 += 1;
            } else {
                counts.0 += 1;
            }
        }
        off += INSN_SIZE;
    }
    counts
}

/// `brk #<imm16>`.
pub const fn brk(imm: u16) -> u32 {
    0xD420_0000 | ((imm as u32) << 5)
}

/// `movz x<rd>, #<imm16>` — a small constant into a register with no literal pool.
pub const fn movz_x(rd: u32, imm: u16) -> u32 {
    // `rd` is bits 4:0; an unmasked 32 would set bit 5, which is `imm16[0]`.
    debug_assert!(rd < 32, "movz rd is not a register");
    0xD280_0000 | ((imm as u32) << 5) | (rd & 0x1f)
}

/// The immediate of a `brk`, or `None` if `word` is not one.
pub fn brk_imm(word: u32) -> Option<u16> {
    (word & 0xFFE0_001F == 0xD420_0000).then_some(((word >> 5) & 0xffff) as u16)
}

/// A loader-call stub: trap into the loader, then return with whatever it left in x0.
pub const LOADER_STUB_WORDS: usize = 2;

pub fn loader_stub(imm: u16) -> [u32; LOADER_STUB_WORDS] {
    [brk(imm), AARCH64_RET]
}

/// A native-symbol stub: load the host shim's address from the literal pool and
/// tail-call it, so the shim's own `ret` returns straight to the guest.
/// `br`, not `blr`: `blr` would set x30 to the instruction after it, and the shim
/// restores x30, so a following `ret` would jump to itself.
pub const NATIVE_STUB_WORDS: usize = 4;

pub fn native_stub(shim: u64) -> [u32; NATIVE_STUB_WORDS] {
    // The literal sits after the two code words.
    [
        ldr_literal(16, 2 * INSN_SIZE as i64),
        br_x(16),
        shim as u32,
        (shim >> 32) as u32,
    ]
}

/// Under HVF cold cannot intercept the `pthread_self` symbol, so glibc's own
/// `mrs x0, tpidr_el0; sub x0, x0, #0x740; ret` — which returns `struct pthread`
/// (TP - 0x740), not TP — gets its `sub` patched to a `nop`, making it return TP
/// like the native interception does. `code` is the function's own bytes.
/// Returns how many sites were patched (0 or 1).
pub fn patch_pthread_self(code: &mut [u8]) -> usize {
    let mut patched = 0;
    let mut off = 0usize;
    while off + 2 * INSN_SIZE <= code.len() {
        let w0 = u32::from_le_bytes(code[off..off + INSN_SIZE].try_into().unwrap());
        let w1 = u32::from_le_bytes(
            code[off + INSN_SIZE..off + 2 * INSN_SIZE]
                .try_into()
                .unwrap(),
        );
        // `mrs x0, tpidr_el0` followed by `sub x0, x0, #imm` (any imm): the sub is
        // the struct-pthread offset and must go.
        if w0 == AARCH64_MRS_TPIDR_EL0 && w1 & 0xFFE0_0000 == 0xD100_0000 {
            code[off + INSN_SIZE..off + 2 * INSN_SIZE].copy_from_slice(&AARCH64_NOP.to_le_bytes());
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
    /// Variant 1: TP is followed by a two-pointer gap (the TCB), then padding that
    /// makes `TP + gap` congruent to `p_vaddr` modulo `p_align`. Same formula as
    /// lld's.
    fn tls_tcb_size(&self) -> u64 {
        AARCH64_TCB_SIZE
    }
    fn apply(&self, r: &Reloc, image: &mut [u8]) -> Result<(), String> {
        let sa = r.s.wrapping_add(r.addend as u64);
        match r.rtype {
            R_AARCH64_NONE => Ok(()),
            R_AARCH64_ABS64 => write_u64(image, r.p, sa),
            R_AARCH64_PREL64 => write_u64(image, r.p, sa.wrapping_sub(r.p)),
            R_AARCH64_PREL32 => {
                let delta = sa.wrapping_sub(r.p) as i64;
                if !(i32::MIN as i64..=i32::MAX as i64).contains(&delta) {
                    return Err(format!("prel32 out of range: delta {delta:#x}"));
                }
                write_u32(image, r.p, delta as u32)
            }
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
                // immhi is 23:5, so bits 7:5 must be cleared too.
                write_u32(image, r.p, (old & 0x9f00_001f) | immlo | immhi)
            }
            R_AARCH64_ADD_ABS_LO12_NC => {
                let imm12 = ((sa & 0xfff) << 10) as u32;
                let old = read_u32(image, r.p)?;
                write_u32(image, r.p, (old & 0xffc0_03ff) | imm12)
            }
            // The `ldr`/`str` forms: the same low 12 bits, scaled by the access
            // size.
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
        assert_eq!(
            w & 0xff00_0000,
            0x5800_0000,
            "word {i} is not an ldr literal"
        );
        let imm19 = ((w >> 5) & 0x7_ffff) as i64;
        let imm19 = (imm19 << 45) >> 45; // sign-extend from bit 18
        ((i * 4) as i64 + imm19 * 4) as usize
    }

    #[test]
    fn entry_stub_installs_sp_and_runs_inits_in_order() {
        let (entry, sp) = (0x1_0000, 0x2_0000);
        let inits = [0x4_0000u64, 0x5_0000];
        let stub = entry_stub(entry, sp, &inits, None);

        // 5 setup words + 4 for (argc, argv, envp) + 2 per init, then 2 + n quads.
        assert_eq!(
            stub.len(),
            (9 + 2 * inits.len()) * 4 + (2 + inits.len()) * 8
        );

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
        let stub = entry_stub(0x1_0000, 0x2_0000, &[], None);
        assert_eq!(stub.len(), 5 * 4 + 2 * 8);
        assert_eq!(word(&stub, 2), AARCH64_MOV_X0_ZERO);
        assert_eq!(word(&stub, 4), AARCH64_BR_X9);
        assert_eq!(quad(&stub, ldr_target(&stub, 0)), 0x2_0000);
        assert_eq!(quad(&stub, ldr_target(&stub, 3)), 0x1_0000);
    }

    /// The HVF path passes `early_init = Some(__libc_early_init)`: the stub must call it
    /// with x0=1 before the initialisers, and every literal (sp, early, inits, entry) must
    /// stay reachable — the `1 + early_lit + i` indexing is exactly what breaks otherwise.
    #[test]
    fn entry_stub_calls_early_init_with_one_before_inits() {
        let (entry, sp, early) = (0x1_0000, 0x2_0000, 0x3_0000);
        let inits = [0x4_0000u64];
        let stub = entry_stub(entry, sp, &inits, Some(early));

        // 5 fixed + 3 early + 4 argv + 2 per init words, then 3 + n quads.
        assert_eq!(
            stub.len(),
            (12 + 2 * inits.len()) * 4 + (3 + inits.len()) * 8
        );

        assert_eq!(word(&stub, 2), AARCH64_MOV_X0_ONE);
        assert_eq!(word(&stub, 4), AARCH64_BLR_X9);
        // The early-init call comes before the (argc, argv, envp) setup and the inits.
        assert_eq!(word(&stub, 5), AARCH64_LDR_X0_SP);
        assert_eq!(word(&stub, 10), AARCH64_BLR_X9);
        assert_eq!(word(&stub, 11), AARCH64_MOV_X0_ZERO);
        assert_eq!(word(&stub, 13), AARCH64_BR_X9);

        assert_eq!(quad(&stub, ldr_target(&stub, 0)), sp);
        assert_eq!(quad(&stub, ldr_target(&stub, 3)), early);
        assert_eq!(quad(&stub, ldr_target(&stub, 9)), inits[0]);
        assert_eq!(quad(&stub, ldr_target(&stub, 12)), entry);
    }

    /// `page_delta` subtracts two page numbers as `i64`; a top-bit-set value must
    /// give `None`, not panic.
    #[test]
    fn page_delta_refuses_a_delta_that_does_not_fit() {
        // A page near the top of the address space is a large negative `i64`.
        assert_eq!(page_delta(0x1000, 0x8000_0000_0000_0000), None);
        assert_eq!(page_delta(0x2000, 0x5000), Some(3));
        assert_eq!(page_delta(0x5000, 0x2000), Some(-3));
    }

    /// `movz_x` is how the loader builds every stub it emits, so pin its encoding.
    #[test]
    fn movz_x_encodes_the_register_and_the_immediate() {
        // `movz x8, #139`, which is `rt_sigreturn`'s syscall number.
        assert_eq!(movz_x(8, 139), 0xD280_1168);
        assert_eq!(movz_x(0, 0), AARCH64_MOV_X0_ZERO);
        // The immediate starts at bit 5, so the register field must stay below it.
        assert_eq!(movz_x(31, 0), 0xD280_001F);
    }

    #[test]
    fn patch_code_rewrites_only_svc() {
        let mut code = Vec::new();
        for w in [AARCH64_SVC0, 0xd503_201f, AARCH64_SVC0, 0xd65f_03c0] {
            code.extend_from_slice(&w.to_le_bytes());
        }
        assert_eq!(patch_code(&mut code), (2, 0));
        assert_eq!(word(&code, 0), brk(BRK_SYSCALL));
        assert_eq!(word(&code, 1), 0xd503_201f, "nop must survive");
        assert_eq!(word(&code, 2), brk(BRK_SYSCALL));
        assert_eq!(word(&code, 3), 0xd65f_03c0, "ret must survive");
    }

    /// Both rewrites apply in the single walk: an `svc` and an `mrs` in one buffer
    /// count once each.
    #[test]
    fn patch_code_rewrites_both_kinds_in_one_pass() {
        let mut code = Vec::new();
        for w in [AARCH64_SVC0, AARCH64_MRS_TPIDR_EL0 | 5] {
            code.extend_from_slice(&w.to_le_bytes());
        }
        assert_eq!(patch_code(&mut code), (1, 1));
        assert_eq!(brk_imm(word(&code, 0)), Some(BRK_SYSCALL));
        assert_eq!(brk_imm(word(&code, 1)), Some(BRK_TPIDR + 5));
    }

    /// The trap handler tells our traps apart from a guest's own `brk` by the
    /// immediate alone, so the decoder has to be exact: `brk #0` is `a_crash()`.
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
    fn patch_code_rewrites_mrs_msr_into_traps() {
        let mut code = Vec::new();
        for w in [
            AARCH64_MRS_TPIDR_EL0 | 8,
            AARCH64_MSR_TPIDR_EL0 | 9,
            0xd65f_03c0,
        ] {
            code.extend_from_slice(&w.to_le_bytes());
        }
        assert_eq!(patch_code(&mut code), (0, 2));
        // The `mrs x8` became a trap naming x8, so the handler knows which slot to
        // fill.
        assert_eq!(brk_imm(word(&code, 0)), Some(BRK_TPIDR + 8));
        // The `msr tpidr_el0, x9` became a trap naming x9, so the handler knows
        // where to read the new pointer.
        assert_eq!(brk_imm(word(&code, 1)), Some(BRK_TPIDR_SET + 9));
        assert_eq!(word(&code, 2), 0xd65f_03c0, "ret must survive");
    }

    /// `mrs xzr, tpidr_el0` has no slot to write, and `UC_X0 + 8*31` is `sp`, so it
    /// must not trap.
    #[test]
    fn patch_thread_pointer_turns_a_read_into_xzr_into_a_nop() {
        let mut code = (AARCH64_MRS_TPIDR_EL0 | 31).to_le_bytes();
        assert_eq!(patch_code(&mut code), (0, 1));
        assert_eq!(word(&code, 0), AARCH64_NOP);
    }

    /// `msr tpidr_el0, xzr` has no source register, and `UC_X0 + 8*31` is `sp`, so
    /// it must not trap either.
    #[test]
    fn patch_thread_pointer_turns_a_write_of_xzr_into_a_nop() {
        let mut code = (AARCH64_MSR_TPIDR_EL0 | 31).to_le_bytes();
        assert_eq!(patch_code(&mut code), (0, 1));
        assert_eq!(word(&code, 0), AARCH64_NOP);
    }

    /// The mask has to be exact: `tpidrro_el0` is one bit away and holds XNU's CPU
    /// number.
    #[test]
    fn patch_thread_pointer_leaves_other_system_registers_alone() {
        const MRS_TPIDRRO_EL0: u32 = 0xD53B_D060;
        const MSR_TPIDRRO_EL0: u32 = 0xD51B_D060;
        const MRS_CNTVCT_EL0: u32 = 0xD53B_E000;
        let mut code = Vec::new();
        for w in [MRS_TPIDRRO_EL0, MSR_TPIDRRO_EL0, MRS_CNTVCT_EL0] {
            code.extend_from_slice(&w.to_le_bytes());
        }
        assert_eq!(patch_code(&mut code), (0, 0));
        assert_eq!(word(&code, 0), MRS_TPIDRRO_EL0);
        assert_eq!(word(&code, 1), MSR_TPIDRRO_EL0);
        assert_eq!(word(&code, 2), MRS_CNTVCT_EL0);
    }

    /// The trap immediate alone says which kind of trap this is, so the slices must
    /// stay disjoint.
    #[test]
    fn the_brk_slices_hold_their_tables() {
        assert!(crate::rtld::dlfcn::ENTRIES < BRK_SLOT as usize);
        for rt in 0..31u16 {
            assert!(BRK_TPIDR + rt < BRK_TPIDR + BRK_SLOT);
            assert_eq!(brk_imm(brk(BRK_TPIDR + rt)), Some(BRK_TPIDR + rt));
            assert!(BRK_TPIDR_SET + rt < BRK_TPIDR_SET + BRK_SLOT);
            assert_eq!(brk_imm(brk(BRK_TPIDR_SET + rt)), Some(BRK_TPIDR_SET + rt));
        }
        // The two per-register ranges must not overlap, or a `mrs` trap reads as an
        // `msr` trap and the guest writes its own pointer.
        const { assert!(BRK_TPIDR + 30 < BRK_TPIDR_SET) };
    }

    /// The stub must not write `TPIDR_EL0`: while the guest runs it is the host's,
    /// and the SIGTRAP handler allocates.
    #[test]
    fn entry_stub_leaves_the_thread_pointer_alone() {
        let stub = entry_stub(0x1_0000, 0x2_0000, &[0x3_0000], None);
        for i in 0..stub.len() / 4 {
            assert_ne!(
                word(&stub, i) & 0xffff_ffe0,
                AARCH64_MSR_TPIDR_EL0,
                "word {i} writes TPIDR_EL0"
            );
        }
    }

    /// The `dlfcn` hook derives its stub stride from `LOADER_STUB_WORDS`.
    #[test]
    fn loader_stub_traps_with_its_immediate_then_returns() {
        let stub = loader_stub(BRK_LOADER + 3);
        assert_eq!(stub.len(), LOADER_STUB_WORDS);
        assert_eq!(stub[0], brk(BRK_LOADER + 3));
        assert_eq!(brk_imm(stub[0]), Some(BRK_LOADER + 3));
        assert_eq!(stub[1], AARCH64_RET);
    }

    /// A new guest thread enters through this stub: trap, and the trap handler
    /// installs the register file the parent had at `clone`. Pinned against
    /// hand-assembled words, since the constants would pass for any encoding.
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

    /// `mov_sp_x` and `br_x` are how the stubs name a register, so pin their
    /// encodings.
    #[test]
    fn mov_sp_x_and_br_x_encode_the_register() {
        assert_eq!(mov_sp_x(17), 0x9100_023F); // mov sp, x17
        assert_eq!(mov_sp_x(0), 0x9100_001F); // mov sp, x0
        assert_eq!(br_x(9), 0xD61F_0120); // br x9
        assert_eq!(br_x(1), 0xD61F_0020); // br x1
    }

    /// glibc's `pthread_self` is `mrs x0, tpidr_el0; sub x0, x0, #imm; ret`: the
    /// `sub` (the struct-pthread offset) must go, the `mrs` and `ret` must stay.
    #[test]
    fn patch_pthread_self_nops_only_the_sub() {
        // mrs x0, tpidr_el0 = 0xD53BD040 ; sub x0, x0, #0x740 = 0xD10E8400 ; ret
        let mut code = Vec::new();
        for w in [AARCH64_MRS_TPIDR_EL0, 0xD10E_8400, AARCH64_RET] {
            code.extend_from_slice(&w.to_le_bytes());
        }
        assert_eq!(patch_pthread_self(&mut code), 1);
        assert_eq!(word(&code, 0), AARCH64_MRS_TPIDR_EL0, "mrs must survive");
        assert_eq!(word(&code, 1), AARCH64_NOP, "the sub must become a nop");
        assert_eq!(word(&code, 2), AARCH64_RET, "ret must survive");

        // A lone `sub` without the `mrs` is not pthread_self.
        let mut code = 0xD10E_8400u32.to_le_bytes();
        assert_eq!(patch_pthread_self(&mut code), 0);
        assert_eq!(word(&code, 0), 0xD10E_8400);
    }

    /// The stub tail-calls the shim address from its literal: word 0 loads x16 from
    /// the literal after the code, word 1 is `br x16` (`blr` would clobber x30).
    #[test]
    fn native_stub_loads_and_tail_calls_the_shim() {
        let shim = 0x1_2345_6789_abcd_u64;
        let stub = native_stub(shim);
        assert_eq!(stub.len(), NATIVE_STUB_WORDS);
        let bytes: Vec<u8> = stub.iter().flat_map(|w| w.to_le_bytes()).collect();
        assert_eq!(
            ldr_target(&bytes, 0),
            2 * INSN_SIZE,
            "the literal is after the code"
        );
        assert_eq!(quad(&bytes, ldr_target(&bytes, 0)), shim);
        assert_eq!(stub[1], 0xD61F_0200, "br x16, not blr (which sets x30)");
    }

    /// A trailing partial word is not an instruction and must be left alone.
    #[test]
    fn patch_code_leaves_a_trailing_partial_word_alone() {
        let mut code = AARCH64_SVC0.to_le_bytes().to_vec();
        code.push(0xAB); // half an instruction
        assert_eq!(patch_code(&mut code), (1, 0));
        assert_eq!(word(&code, 0), brk(BRK_SYSCALL));
        assert_eq!(&code[4..], &[0xAB]);
    }
}
