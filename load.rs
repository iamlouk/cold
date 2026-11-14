//! The loader: the kernel-side half of "how a program starts".
//!
//! 1. Parse the ELF, pick a load bias (static-PIE: link base 0 -> runtime base).
//! 2. mmap one RWX region, copy each PT_LOAD's file bytes to bias + p_vaddr.
//!    (BSS needs no copy: anonymous mmap is already zero.)
//! 3. Walk PT_DYNAMIC, apply R_*_RELATIVE relocations (add the bias).
//! 4. Intercept Linux syscalls: patch every `svc #0` in exec segments to
//!    `blr x16`, then jump to a small stub that loads a host trampoline
//!    address into x16 and branches to e_entry. The trampoline translates
//!    Linux syscall numbers (x8) to Darwin host calls and returns in x0.
//!
//! TODO(dynamic): handle DT_SYMTAB/DT_JMPREL/GOT for shared libraries —
//! that is the ld.so half, deliberately out of scope for now.
//! TODO: fresh stack with argv/envp/auxv instead of the host stack.

use std::io::Write;
use std::path::Path;

use crate::arch::ArchKind;
use crate::aarch64::{AARCH64_B, AARCH64_BLR_X16, AARCH64_SVC0};
use crate::elf::*;

const INSTR_SIZE: u64 = 4;
const STUB_ALIGN: u64 = 16;
use crate::sys;

// Linux aarch64 syscall numbers (asm-generic ABI, shared with riscv64).
const LINUX_SYS_WRITE: u64 = 64;
const LINUX_SYS_EXIT: u64 = 93;
const LINUX_SYS_EXIT_GROUP: u64 = 94;
const LINUX_EBADF: u64 = 9;
const EXIT_UNSUPPORTED_SYSCALL: i32 = 127;

/// aarch64 stub appended after the loaded image (16 bytes):
///   ldr x16, #8   ; x16 = host trampoline address (literal at stub+8)
///   b   entry     ; jump into the guest
///   .quad trampoline
const STUB_SIZE: usize = 32;
const STACK_SIZE: usize = 64 * 1024;
const AARCH64_MOV_SP_X17: u32 = 0x9100_023F; // mov sp, x17

/// LDR (literal) 64-bit: ldr x<rt>, <byte_off> (byte_off must be 4-aligned).
fn ldr_literal(rt: u32, byte_off: u32) -> u32 {
    0x5800_0000 | (((byte_off / 4) & 0x7_ffff) << 5) | rt
}

pub struct LoadReport {
    pub arch: ArchKind,
    pub bias: u64,
    pub entry: u64,
    pub segments: usize,
    pub relocs_applied: usize,
    pub relocs_skipped: Vec<u32>,
    pub svc_patched: usize,
    pub verify: Vec<String>,
}

pub fn load(path: &Path, arch: ArchKind, run: bool, guest_args: &[String]) -> Result<LoadReport, String> {
    let file = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let ehdr = parse_ehdr(&file)?;
    if ehdr.e_type != ET_DYN && ehdr.e_type != ET_EXEC {
        return Err(format!("e_type {}: want ET_DYN (static-PIE) or ET_EXEC", ehdr.e_type));
    }
    if ehdr.machine != arch.machine() {
        return Err(format!(
            "e_machine {:#x} does not match --arch {}",
            ehdr.machine,
            arch.name()
        ));
    }
    let phdrs = parse_phdrs(&file, ehdr.phoff, ehdr.phnum)?;
    let loads: Vec<&Phdr> = phdrs.iter().filter(|p| p.p_type == PT_LOAD).collect();
    if loads.is_empty() {
        return Err("no PT_LOAD segments".into());
    }
    let min_vaddr = loads.iter().map(|p| p.vaddr).min().unwrap();
    let span = loads.iter().map(|p| p.vaddr + p.memsz).max().unwrap() - min_vaddr;

    // 2. Map and copy. The stub needs 16-byte alignment for its literal load.
    let map_len = (span as usize) + STUB_SIZE + 16;
    // The guest gets its own stack (separate RW mapping, like a real kernel):
    // [argc][argv..][NULL][envp..][NULL][auxv..] with strings above, sp 16-aligned.
    let stack_top = if arch == ArchKind::AArch64 {
        let sb = sys::mmap_rw(STACK_SIZE)?;
        let sp = build_initial_stack(sb, guest_args);
        Some(sp)
    } else {
        None
    };
    // ET_DYN: map anywhere, bias = base - min_vaddr. ET_EXEC: map fixed at the
    // link-time address, bias = 0.
    let fixed = if ehdr.e_type == ET_EXEC {
        Some(crate::elf::align_up(min_vaddr, PAGE_SIZE) as usize)
    } else {
        None
    };
    let base = sys::mmap_rw_jit_at(fixed, map_len)?;
    let bias = base as u64 - min_vaddr;
    for p in &loads {
        let src = file
            .get(p.offset as usize..(p.offset + p.filesz) as usize)
            .ok_or("PT_LOAD file range out of bounds")?;
        sys::copy_to((base as u64 + p.vaddr - min_vaddr) as usize, src);
    }

    // 3. Dynamic relocations.
    let mut relocs_applied = 0usize;
    let mut relocs_skipped = Vec::new();
    let arch_impl = arch.make();
    let entry_addr = bias + ehdr.entry - min_vaddr;
    if let Some(d) = phdrs.iter().find(|p| p.p_type == PT_DYNAMIC) {
        let mut r = Reader::at(&file, d.offset as usize);
        let mut rela_off = 0u64;
        let mut rela_sz = 0u64;
        loop {
            let tag = r.i64()?;
            let val = r.u64()?;
            if tag == DT_NULL {
                break;
            }
            if tag == DT_RELA {
                rela_off = val;
            }
            if tag == DT_RELASZ {
                rela_sz = val;
            }
        }
        if rela_off != 0 {
            let mut rr = Reader::at(&file, rela_off as usize);
            while (rr.pos() as u64) < rela_off + rela_sz {
                let offset = rr.u64()?;
                let info = rr.u64()?;
                let addend = rr.i64()?;
                let rtype = (info & 0xffff_ffff) as u32;
                if rtype == arch_impl.relative() {
                    sys::write_u64(
                        (base as u64 + offset - min_vaddr) as usize,
                        bias.wrapping_add(addend as u64),
                    );
                    relocs_applied += 1;
                } else {
                    relocs_skipped.push(rtype);
                }
            }
        }
    }

    // 4. Syscall interception + entry stub (aarch64 only on this host).
    let mut svc_patched = 0usize;
    let stub_addr = crate::elf::align_up(base as u64 + span, STUB_ALIGN);
    if arch == ArchKind::AArch64 {
        for p in loads.iter().filter(|p| p.flags & PF_X != 0) {
            let seg = (base as u64 + p.vaddr - min_vaddr) as usize;
            let mut off = 0u64;
            while off + INSTR_SIZE <= p.filesz {
                if sys::read_u32(seg + off as usize) == AARCH64_SVC0 {
                    sys::copy_to(seg + off as usize, &AARCH64_BLR_X16.to_le_bytes());
                    svc_patched += 1;
                }
                off += INSTR_SIZE;
            }
        }
        let trampoline = linux_syscall_trampoline as extern "C" fn() -> u64;
        let delta = entry_addr as i64 - (stub_addr + 3 * INSTR_SIZE) as i64;
        if delta % INSTR_SIZE as i64 != 0 || delta < -(1 << 27) || delta >= (1 << 27) {
            return Err(format!("entry stub branch out of range: {delta:#x}"));
        }
        let branch = AARCH64_B | ((delta >> 2) as u32 & 0x03ff_ffff);
        let sp = stack_top.expect("aarch64 run builds a stack");
        sys::copy_to(stub_addr as usize, &ldr_literal(16, 16).to_le_bytes()); // ldr x16, trampoline
        sys::copy_to((stub_addr + INSTR_SIZE) as usize, &ldr_literal(17, 20).to_le_bytes()); // ldr x17, sp
        sys::copy_to((stub_addr + 2 * INSTR_SIZE) as usize, &AARCH64_MOV_SP_X17.to_le_bytes());
        sys::copy_to((stub_addr + 3 * INSTR_SIZE) as usize, &branch.to_le_bytes());
        sys::write_u64((stub_addr + 16) as usize, trampoline as u64);
        sys::write_u64((stub_addr + 24) as usize, sp);
        let _ = STUB_LITERAL.set(stub_addr + 16);
        sys::mprotect_exec(base, map_len)?;
        if run {
            // Run the guest in a forked child so its exit_group status is
            // reported, not propagated (mirrors execve + waitpid).
            let stub: extern "C" fn() = unsafe { std::mem::transmute(stub_addr as usize) };
            let code = sys::run_in_child(stub)?;
            return Ok(LoadReport {
                arch,
                bias,
                entry: entry_addr,
                segments: loads.len(),
                relocs_applied,
                relocs_skipped,
                svc_patched,
                verify: vec![format!("guest exit code: {code}")],
            });
        }
    }

    // Verification report (rv64, or load without --run).
    let mut verify = vec![format!("entry instruction: {:#010x}", sys::read_u32(entry_addr as usize))];
    for p in &loads {
        verify.push(format!(
            "PT_LOAD vaddr {:#x} filesz {:#x} memsz {:#x} flags {:#x}",
            p.vaddr, p.filesz, p.memsz, p.flags
        ));
    }
    Ok(LoadReport {
        arch, bias, entry: entry_addr, segments: loads.len(),
        relocs_applied, relocs_skipped, svc_patched,
        verify,
    })
}

impl std::fmt::Display for LoadReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "arch:            {}", self.arch.name())?;
        writeln!(f, "load bias:       {:#x}", self.bias)?;
        writeln!(f, "entry (runtime): {:#x}", self.entry)?;
        writeln!(f, "PT_LOAD count:   {}", self.segments)?;
        writeln!(f, "relocs applied:  {}", self.relocs_applied)?;
        if !self.relocs_skipped.is_empty() {
            writeln!(f, "relocs skipped:  {:?}", self.relocs_skipped)?;
        }
        writeln!(f, "svc patched:     {}", self.svc_patched)?;
        for line in &self.verify {
            writeln!(f, "{line}")?;
        }
        Ok(())
    }
}

/// Host side of the intercepted `svc #0`. Reads the Linux syscall number from
/// x8 and args from x0-x5 (still intact: `blr` only sets x30), performs the
/// call on macOS, returns the result in x0 like the kernel would.
extern "C" fn linux_syscall_trampoline() -> u64 {
    let nr: u64;
    let mut a = [0u64; 6];
    unsafe {
        core::arch::asm!(
            "mov {nr}, x8",
            "mov {a0}, x0", "mov {a1}, x1", "mov {a2}, x2",
            "mov {a3}, x3", "mov {a4}, x4", "mov {a5}, x5",
            nr = out(reg) nr,
            a0 = out(reg) a[0], a1 = out(reg) a[1], a2 = out(reg) a[2],
            a3 = out(reg) a[3], a4 = out(reg) a[4], a5 = out(reg) a[5],
            options(nostack),
        );
    }
    let r = translate(nr, a);
    // x16 is call-clobbered scratch: reload it from the entry stub's literal
    // (stub+8 holds this trampoline's address) so the next patched svc lands here.
    let lit = STUB_LITERAL.get().copied().unwrap_or(0);
    unsafe {
        core::arch::asm!("ldr x16, [{p}]", p = in(reg) lit, options(nostack));
    }
    r
}

static STUB_LITERAL: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

fn translate(nr: u64, a: [u64; 6]) -> u64 {
    match nr {
        LINUX_SYS_WRITE => {
            let [fd, buf, count] = [a[0], a[1], a[2]];
            if fd != 1 && fd != 2 {
                return errno(LINUX_EBADF);
            }
            let bytes = unsafe { std::slice::from_raw_parts(buf as *const u8, count as usize) };
            let out: &mut dyn Write = if fd == 1 {
                &mut std::io::stdout()
            } else {
                &mut std::io::stderr()
            };
            match out.write_all(bytes).and_then(|_| out.flush()) {
                Ok(()) => count,
                Err(_) => errno(LINUX_EBADF),
            }
        }
        LINUX_SYS_EXIT | LINUX_SYS_EXIT_GROUP => std::process::exit(a[0] as i32),
        // TODO(dynamic): brk/mmap/mprotect for a guest allocator; writev; etc.
        _ => {
            eprintln!("error: unsupported linux syscall {nr}");
            std::process::exit(EXIT_UNSUPPORTED_SYSCALL)
        }
    }
}

/// Negative errno as the u64 the kernel would return in x0.
fn errno(e: u64) -> u64 {
    (-(e as i64)) as u64
}

// Linux auxv tags we provide.
const AT_NULL: u64 = 0;
const AT_PHDR: u64 = 3;
const AT_PHENT: u64 = 4;
const AT_PHNUM: u64 = 5;
const AT_PAGESZ: u64 = 6;
const AT_ENTRY: u64 = 9;
const AT_UID: u64 = 11;
const AT_EUID: u64 = 12;
const AT_GID: u64 = 13;
const AT_EGID: u64 = 14;
const AT_SECURE: u64 = 23;
const AT_RANDOM: u64 = 25;

/// Build the initial process stack at the top of `stack_base..+STACK_SIZE`
/// and return the value SP should have at e_entry (16-byte aligned).
fn build_initial_stack(stack_base: usize, guest_args: &[String]) -> u64 {
    let top = stack_base as u64 + STACK_SIZE as u64;
    let env: Vec<(String, String)> = std::env::vars().collect();
    // auxv: fixed tags + AT_RANDOM pointer (16 bytes stored in the stack).
    let mut auxv: Vec<(u64, u64)> = vec![
        (AT_PHDR, 0), (AT_PHENT, crate::elf::PHDR_SIZE as u64), (AT_PHNUM, 0), // patched below
        (AT_PAGESZ, crate::elf::PAGE_SIZE),
        (AT_ENTRY, 0),
        (AT_UID, 1000), (AT_EUID, 1000), (AT_GID, 1000), (AT_EGID, 1000),
        (AT_SECURE, 0),
        (AT_RANDOM, 0), // patched below
        (AT_NULL, 0),
    ];
    // Place strings at the very top, then the pointer/auxv area below.
    let mut str_area = top;
    let place_str = |s: &str, str_area: &mut u64| -> u64 {
        let bytes = s.as_bytes();
        *str_area -= bytes.len() as u64 + 1;
        unsafe {
            sys::copy_to(*str_area as usize, bytes);
            *((*str_area + bytes.len() as u64) as *mut u8) = 0;
        }
        *str_area
    };
    let argv: Vec<u64> = guest_args.iter().map(|a| place_str(a, &mut str_area)).collect();
    let envp: Vec<u64> = env.iter().map(|(k, v)| place_str(&format!("{k}={v}"), &mut str_area)).collect();
    let random_ptr = place_str("\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10", &mut str_area) as u64;
    for e in auxv.iter_mut() {
        if e.0 == AT_RANDOM {
            e.1 = random_ptr;
        }
    }
    // pointer area: argc, argv, NULL, envp, NULL, auxv
    let n = 1 + argv.len() + 1 + envp.len() + 1 + auxv.len() * 2;
    let mut sp = str_area & !0xf; // 16-byte align
    sp -= (n as u64) * 8;
    sp &= !0xf;
    let mut w = sp;
    let put = |v: u64, w: &mut u64| {
        sys::write_u64(*w as usize, v);
        *w += 8;
    };
    put(argv.len() as u64, &mut w);
    for a in &argv {
        put(*a, &mut w);
    }
    put(0, &mut w);
    for e in &envp {
        put(*e, &mut w);
    }
    put(0, &mut w);
    for (k, v) in &auxv {
        put(*k, &mut w);
        put(*v, &mut w);
    }
    sp
}
