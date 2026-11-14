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

use std::ffi::c_void;
use std::path::Path;

use crate::arch::ArchKind;
use crate::aarch64::{AARCH64_B, AARCH64_BRK0, AARCH64_SVC0};
use crate::elf::*;

const INSTR_SIZE: u64 = 4;
use crate::sys;

// Linux aarch64 syscall numbers (asm-generic ABI, shared with riscv64).
// aarch64 Linux syscall numbers (asm-generic table).
const LINUX_SYS_GETCWD: u64 = 17;
const LINUX_SYS_IOCTL: u64 = 29;
const LINUX_SYS_WRITE: u64 = 64;
const LINUX_SYS_WRITEV: u64 = 66;
const LINUX_SYS_READLINKAT: u64 = 78;
const LINUX_SYS_NEWFSTATAT: u64 = 79;
const LINUX_SYS_FSTAT: u64 = 80;
const LINUX_SYS_EXIT: u64 = 93;
const LINUX_SYS_EXIT_GROUP: u64 = 94;
const LINUX_SYS_SET_TID_ADDRESS: u64 = 96;
const LINUX_SYS_FUTEX: u64 = 98;
const LINUX_SYS_SET_ROBUST_LIST: u64 = 99;
const LINUX_SYS_CLOCK_GETTIME: u64 = 113;
const LINUX_SYS_RT_SIGACTION: u64 = 134;
const LINUX_SYS_RT_SIGPROCMASK: u64 = 135;
const LINUX_SYS_SIGALTSTACK: u64 = 132;
const LINUX_SYS_UNAME: u64 = 160;
const LINUX_SYS_GETPID: u64 = 172;
const LINUX_SYS_GETUID: u64 = 174;
const LINUX_SYS_GETEUID: u64 = 175;
const LINUX_SYS_GETGID: u64 = 176;
const LINUX_SYS_GETEGID: u64 = 177;
const LINUX_SYS_BRK: u64 = 214;
const LINUX_SYS_MUNMAP: u64 = 215;
const LINUX_SYS_MMAP: u64 = 222;
const LINUX_SYS_MPROTECT: u64 = 226;
const LINUX_SYS_PRLIMIT64: u64 = 261;
const LINUX_SYS_GETRANDOM: u64 = 278;

const LINUX_EBADF: u64 = 9;
const LINUX_ENOENT: u64 = 2;
const LINUX_ENOTTY: u64 = 25;
const LINUX_ENOSYS: u64 = 38;

/// Guest heap for brk(): one lazily-mapped RW region, bumped on demand.
static GUEST_BRK: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
const GUEST_HEAP_SIZE: usize = 1 << 20;
const EXIT_UNSUPPORTED_SYSCALL: i32 = 127;
/// The guest executed a `brk` that is not one of our patched syscall sites.
const EXIT_GUEST_TRAP: i32 = 126;

/// Runtime addresses of the instructions we rewrote from `svc #0` to `brk #0`,
/// sorted. The SIGTRAP handler uses it to tell our syscall traps apart from a
/// guest's own `brk` — musl's `a_crash()` is literally `brk #0`, so without
/// this check a guest crash would be misread as a syscall.
static SVC_SITES: std::sync::OnceLock<Vec<u64>> = std::sync::OnceLock::new();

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

/// How the guest's environment is built: start from the host environment
/// (default) or from empty (`--clear-env`), then apply KEY=VAL overrides
/// (`--env`, later flags win).
pub struct EnvSpec {
    pub clear: bool,
    pub vars: Vec<(String, String)>,
}

impl EnvSpec {
    pub fn resolve(&self) -> Vec<(String, String)> {
        let mut env: Vec<(String, String)> = if self.clear {
            Vec::new()
        } else {
            std::env::vars().collect()
        };
        for (k, v) in &self.vars {
            match env.iter_mut().find(|(ek, _)| ek == k) {
                Some(e) => e.1 = v.clone(),
                None => env.push((k.clone(), v.clone())),
            }
        }
        env
    }
}

pub fn load(path: &Path, arch: ArchKind, run: bool, guest_args: &[String], sysroot: &Path, env: &EnvSpec) -> Result<LoadReport, String> {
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
    // Dynamic executables (PT_DYNAMIC with DT_NEEDED): act as a mini ld.so —
    // load each NEEDED library from the sysroot, resolve symbols globally,
    // apply dynamic relocations, then run the main entry point ourselves
    // (PT_INTERP/ld.so is skipped: we do its job).
    if let Some(dyninfo) = parse_dynamic(&file, &phdrs)? {
        if !dyninfo.needed.is_empty() {
            return load_dynamic(&file, ehdr, &phdrs, arch, run, guest_args, sysroot, env);
        }
    }
    let min_vaddr = loads.iter().map(|p| p.vaddr).min().unwrap();
    let span = loads.iter().map(|p| p.vaddr + p.memsz).max().unwrap() - min_vaddr;

    // 2. Map and copy. The entry stub gets its own JIT mapping: XNU only
    // allows one non-contiguous RX seal per JIT mapping, so the stub cannot
    // share the image mapping (sealing it there would RX-seal guest data).
    let map_len = crate::elf::align_up(span, PAGE_SIZE) as usize;
    // ET_DYN: map anywhere, bias = base - min_vaddr. ET_EXEC: map fixed at the
    // link-time address, bias = 0.
    let fixed = if ehdr.e_type == ET_EXEC {
        Some(crate::elf::align_up(min_vaddr, PAGE_SIZE) as usize)
    } else {
        None
    };
    let base = sys::mmap_rw_jit_at(fixed, map_len)?;
    let bias = base as u64 - min_vaddr;
    // The guest gets its own stack (separate RW mapping, like a real kernel):
    // [argc][argv..][NULL][envp..][NULL][auxv..] with strings above, sp 16-aligned.
    let stack_top = if arch == ArchKind::AArch64 {
        let sb = sys::mmap_rw(STACK_SIZE)?;
        Some(build_initial_stack(sb, guest_args, &env.resolve(), bias + ehdr.phoff, ehdr.phnum as u64, bias + ehdr.entry))
    } else {
        None
    };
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
    let stub_addr = sys::mmap_rw_jit_at(None, PAGE_SIZE as usize)? as u64;
    if arch == ArchKind::AArch64 {
        let mut svc_sites = Vec::new();
        for p in loads.iter().filter(|p| p.flags & PF_X != 0) {
            let seg = (base as u64 + p.vaddr - min_vaddr) as usize;
            let mut off = 0u64;
            while off + INSTR_SIZE <= p.filesz {
                if sys::read_u32(seg + off as usize) == AARCH64_SVC0 {
                    sys::copy_to(seg + off as usize, &AARCH64_BRK0.to_le_bytes());
                    svc_sites.push((seg + off as usize) as u64);
                    svc_patched += 1;
                }
                off += INSTR_SIZE;
            }
        }
        svc_sites.sort_unstable();
        let _ = SVC_SITES.set(svc_sites);
        let sp = stack_top.expect("aarch64 run builds a stack");
        write_entry_stub(stub_addr, entry_addr, sp)?;
        // Seal W^X per segment (like a real kernel): executable LOADs flip
        // RW->RX (the svc patch above already ran while still writable), the
        // entry stub is sealed too; writable data segments stay RW — guests
        // like static-pie libc write their own RELATIVE relocs at startup.
        for p in &loads {
            if p.flags & PF_X != 0 {
                let seg = base as u64 + p.vaddr - min_vaddr;
                sys::mprotect_exec_page(seg as usize, p.memsz)?;
            }
        }
        sys::mprotect_exec_page(stub_addr as usize, PAGE_SIZE)?;
        if run {
            // Run the guest in a forked child so its exit_group status is
            // reported, not propagated (mirrors execve + waitpid).
            let stub: extern "C" fn() = unsafe { std::mem::transmute(stub_addr as usize) };
            if std::env::var_os("COLD_DEBUG").is_some() {
                eprintln!("[dbg] bias={bias:#x} entry={entry_addr:#x} stub={stub_addr:#x} sp={:#x}", stack_top.unwrap_or(0));
            }
            TRACE_SYSCALLS.store(std::env::var_os("COLD_DEBUG").is_some(), std::sync::atomic::Ordering::Relaxed);
            sys::install_trap_handler(trap_handler);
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

/// Write the entry stub: set sp to the guest stack, then branch to e_entry.
/// Layout: `ldr x17, [pc, #12]` / `mov sp, x17` / `b entry` / `.quad sp`.
fn write_entry_stub(stub_addr: u64, entry_addr: u64, sp: u64) -> Result<(), String> {
    let delta = entry_addr as i64 - (stub_addr + 2 * INSTR_SIZE) as i64;
    if delta % INSTR_SIZE as i64 != 0 || delta < -(1 << 27) || delta >= (1 << 27) {
        return Err(format!("entry stub branch out of range: {delta:#x}"));
    }
    let branch = AARCH64_B | ((delta >> 2) as u32 & 0x03ff_ffff);
    sys::copy_to(stub_addr as usize, &ldr_literal(17, 12).to_le_bytes());
    sys::copy_to((stub_addr + INSTR_SIZE) as usize, &AARCH64_MOV_SP_X17.to_le_bytes());
    sys::copy_to((stub_addr + 2 * INSTR_SIZE) as usize, &branch.to_le_bytes());
    sys::write_u64((stub_addr + 3 * INSTR_SIZE) as usize, sp);
    Ok(())
}

/// Set by the loader before running: mirror COLD_DEBUG into a flag the signal
/// handler can read (getenv is not async-signal-safe).
static TRACE_SYSCALLS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// SIGTRAP handler: every `svc #0` in the guest was rewritten to `brk #0`, so
/// this is where Linux syscalls get emulated. We read the number from x8 and
/// the args from x0-x5 out of the interrupted context, translate the call,
/// store the result in x0, skip the 4-byte `brk`, and let the guest continue.
/// No register convention is involved, so guest code is free to use x16/x17.
extern "C" fn trap_handler(_sig: i32, _info: *mut c_void, uc: *mut c_void) {
    let pc = sys::uc_get(uc, sys::UC_PC);
    let is_syscall_site = SVC_SITES
        .get()
        .is_some_and(|sites| sites.binary_search(&pc).is_ok());
    if !is_syscall_site {
        sys::write_str(2, "error: guest trapped at ");
        sys::write_hex(2, pc);
        sys::write_str(2, " (not a patched syscall site)\n");
        unsafe { sys::_exit(EXIT_GUEST_TRAP) }
    }
    let nr = sys::uc_get(uc, sys::UC_X0 + 8 * 8);
    let mut a = [0u64; 6];
    for (i, slot) in a.iter_mut().enumerate() {
        *slot = sys::uc_get(uc, sys::UC_X0 + 8 * i);
    }
    if TRACE_SYSCALLS.load(std::sync::atomic::Ordering::Relaxed) {
        sys::write_str(2, "[svc] pc=");
        sys::write_dec(2, sys::uc_get(uc, sys::UC_PC));
        sys::write_str(2, " nr=");
        sys::write_dec(2, nr);
        sys::write_str(2, " insn=");
        sys::write_dec(2, sys::read_u32(sys::uc_get(uc, sys::UC_PC) as usize) as u64);
        sys::write_str(2, " sp=");
        sys::write_dec(2, sys::uc_get(uc, sys::UC_SP));
        for (i, v) in a.iter().enumerate().take(3) {
            sys::write_str(2, " a");
            sys::write_dec(2, i as u64);
            sys::write_str(2, "=");
            sys::write_dec(2, *v);
        }
        sys::write_str(2, "\n");
    }
    let r = translate(nr, a);
    sys::uc_set(uc, sys::UC_X0, r);
    sys::uc_set(uc, sys::UC_PC, sys::uc_get(uc, sys::UC_PC) + INSTR_SIZE as u64);
}

/// Linux -> Darwin syscall translation. Runs inside a signal handler, so it
/// must stay async-signal-safe: raw writes and `_exit`, no allocation.
fn translate(nr: u64, a: [u64; 6]) -> u64 {
    match nr {
        LINUX_SYS_WRITE => {
            let [fd, buf, count] = [a[0], a[1], a[2]];
            if fd != 1 && fd != 2 {
                return errno(LINUX_EBADF);
            }
            let n = unsafe { sys::write(fd as i32, buf as *const u8, count as usize) };
            if n < 0 {
                errno(LINUX_EBADF)
            } else {
                n as u64
            }
        }
        // iovec array: { void *base; size_t len; } pairs.
        LINUX_SYS_WRITEV => {
            let [fd, iov, count] = [a[0], a[1], a[2]];
            if fd != 1 && fd != 2 {
                return errno(LINUX_EBADF);
            }
            let mut total = 0u64;
            for i in 0..count {
                let base = sys::read_u64((iov + 16 * i) as usize);
                let len = sys::read_u64((iov + 16 * i + 8) as usize);
                let n = unsafe { sys::write(fd as i32, base as *const u8, len as usize) };
                if n < 0 {
                    return errno(LINUX_EBADF);
                }
                total += n as u64;
            }
            total
        }
        LINUX_SYS_EXIT | LINUX_SYS_EXIT_GROUP => unsafe { sys::_exit(a[0] as i32) },
        // Thread bookkeeping: we are single-threaded, so report a fixed tid.
        LINUX_SYS_SET_TID_ADDRESS => 1,
        LINUX_SYS_SET_ROBUST_LIST => 0,
        LINUX_SYS_GETPID => 1,
        LINUX_SYS_GETUID | LINUX_SYS_GETEUID | LINUX_SYS_GETGID | LINUX_SYS_GETEGID => 1000,
        // brk(): hand out a lazily-mapped heap region and bump it.
        LINUX_SYS_BRK => {
            let cur = GUEST_BRK.load(std::sync::atomic::Ordering::Relaxed);
            if cur == 0 {
                let base = match sys::mmap_rw(GUEST_HEAP_SIZE) {
                    Ok(b) => b as u64,
                    Err(_) => return errno(LINUX_ENOSYS),
                };
                GUEST_BRK.store(base, std::sync::atomic::Ordering::Relaxed);
                return base;
            }
            if a[0] == 0 {
                return cur;
            }
            // Grow-only bump allocator inside the one heap mapping.
            let base = cur;
            let want = a[0];
            if want >= base && want <= base + GUEST_HEAP_SIZE as u64 {
                GUEST_BRK.store(want, std::sync::atomic::Ordering::Relaxed);
                want
            } else {
                cur
            }
        }
        // Anonymous private mappings for the guest allocator (plain RW: guest
        // data never needs to be executable, so no MAP_JIT here).
        LINUX_SYS_MMAP => {
            let len = a[1] as usize;
            if len == 0 {
                return errno(LINUX_ENOSYS);
            }
            match sys::mmap_rw(len) {
                Ok(b) => b as u64,
                Err(_) => errno(LINUX_ENOSYS),
            }
        }
        LINUX_SYS_MUNMAP => 0,
        LINUX_SYS_MPROTECT => 0,
        // Single-threaded: no contention, so futex ops succeed immediately.
        LINUX_SYS_FUTEX => 0,
        LINUX_SYS_RT_SIGACTION | LINUX_SYS_RT_SIGPROCMASK | LINUX_SYS_SIGALTSTACK => 0,
        LINUX_SYS_CLOCK_GETTIME => {
            // CLOCK_REALTIME/MONOTONIC: seconds since the epoch is enough for
            // a guest that only needs a plausible timestamp.
            let ts = a[1] as usize;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default();
            sys::write_u64(ts, now.as_secs());
            sys::write_u64(ts + 8, now.subsec_nanos() as u64);
            0
        }
        LINUX_SYS_GETRANDOM => {
            let (buf, len) = (a[0] as usize, a[1] as usize);
            for i in 0..len {
                sys::copy_to(buf + i, &[((i as u64).wrapping_mul(0x9e37_79b9) >> 7) as u8]);
            }
            len as u64
        }
        // printf probes the tty with ioctl(TCGETS); report "not a tty".
        LINUX_SYS_IOCTL => errno(LINUX_ENOTTY),
        // No filesystem: report "not found" for path lookups.
        LINUX_SYS_READLINKAT => errno(LINUX_ENOENT),
        LINUX_SYS_FSTAT | LINUX_SYS_NEWFSTATAT => errno(LINUX_ENOENT),
        LINUX_SYS_GETCWD => {
            let (buf, len) = (a[0] as usize, a[1] as usize);
            if len < 2 {
                return errno(LINUX_ENOSYS);
            }
            sys::copy_to(buf, b"/\0");
            1
        }
        LINUX_SYS_UNAME => {
            // struct utsname: six 65-byte fields.
            let buf = a[0] as usize;
            for i in 0..6 * 65 {
                sys::copy_to(buf + i, &[0]);
            }
            sys::copy_to(buf, b"Linux\0");
            sys::copy_to(buf + 65, b"cold\0");
            0
        }
        LINUX_SYS_PRLIMIT64 => 0,
        _ => {
            sys::write_str(2, "error: unsupported linux syscall ");
            sys::write_dec(2, nr);
            sys::write_str(2, "\n");
            unsafe { sys::_exit(EXIT_UNSUPPORTED_SYSCALL) }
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
fn build_initial_stack(stack_base: usize, guest_args: &[String], env: &[(String, String)], phdr: u64, phnum: u64, entry: u64) -> u64 {
    let top = stack_base as u64 + STACK_SIZE as u64;
    // auxv: fixed tags + AT_RANDOM pointer (16 bytes stored in the stack).
    let mut auxv: Vec<(u64, u64)> = vec![
        (AT_PHDR, phdr), (AT_PHENT, crate::elf::PHDR_SIZE as u64), (AT_PHNUM, phnum),
        (AT_PAGESZ, crate::elf::PAGE_SIZE),
        (AT_ENTRY, entry),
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

// ---------------------------------------------------------------------------
// Mini ld.so: dynamic executables (PT_DYNAMIC with DT_NEEDED).
// We load the main image plus each NEEDED library from the sysroot, build a
// global symbol scope, apply RELA/JMPREL relocations, then jump to the main
// entry ourselves (PT_INTERP is skipped — this code plays the ld.so role).
// ---------------------------------------------------------------------------

struct DynInfo {
    needed: Vec<String>,
    symtab: u64,
    strtab: u64,
    rela: u64,
    relasz: u64,
    jmprel: u64,
    pltrelsz: u64,
}

fn parse_dynamic(file: &[u8], phdrs: &[Phdr]) -> Result<Option<DynInfo>, String> {
    let d = match phdrs.iter().find(|p| p.p_type == PT_DYNAMIC) {
        Some(d) => d,
        None => return Ok(None),
    };
    let mut info = DynInfo {
        needed: Vec::new(),
        symtab: 0,
        strtab: 0,
        rela: 0,
        relasz: 0,
        jmprel: 0,
        pltrelsz: 0,
    };
    let mut r = Reader::at(file, d.offset as usize);
    loop {
        let tag = r.i64()?;
        let val = r.u64()?;
        match tag {
            DT_NULL => break,
            DT_NEEDED => {
                let name = str_at(
                    file.get(info.strtab as usize..).unwrap_or(&[]),
                    val as u32,
                )
                .unwrap_or_default();
                info.needed.push(name);
            }
            DT_SYMTAB => info.symtab = val,
            DT_STRTAB => info.strtab = val,
            DT_RELA => info.rela = val,
            DT_RELASZ => info.relasz = val,
            DT_JMPREL => info.jmprel = val,
            DT_PLTRELSZ => info.pltrelsz = val,
            _ => {}
        }
    }
    // NEEDED names are read before STRTAB is known in the loop above; re-read now.
    if !info.needed.is_empty() {
        let mut r = Reader::at(file, d.offset as usize);
        info.needed.clear();
        loop {
            let tag = r.i64()?;
            let val = r.u64()?;
            if tag == DT_NULL {
                break;
            }
            if tag == DT_NEEDED {
                let strtab = file
                    .get(info.strtab as usize..)
                    .ok_or("DT_STRTAB out of range")?;
                info.needed.push(str_at(strtab, val as u32)?);
            }
        }
    }
    Ok(Some(info))
}

struct Loaded {
    name: String,
    bias: u64,
    file: Vec<u8>,
    dyninfo: Option<DynInfo>,
}

fn load_image(path: &Path, arch: ArchKind) -> Result<Loaded, String> {
    let file = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let ehdr = parse_ehdr(&file)?;
    if ehdr.machine != arch.machine() {
        return Err(format!("{}: wrong e_machine {:#x}", path.display(), ehdr.machine));
    }
    let phdrs = parse_phdrs(&file, ehdr.phoff, ehdr.phnum)?;
    let loads: Vec<&Phdr> = phdrs.iter().filter(|p| p.p_type == PT_LOAD).collect();
    let min_vaddr = loads.iter().map(|p| p.vaddr).min().unwrap_or(0);
    let span = loads.iter().map(|p| p.vaddr + p.memsz).max().unwrap_or(0) - min_vaddr;
    let base = sys::mmap_rw_jit_at(None, span as usize)?;
    for p in &loads {
        let src = file
            .get(p.offset as usize..(p.offset + p.filesz) as usize)
            .ok_or("PT_LOAD out of bounds")?;
        sys::copy_to((base as u64 + p.vaddr - min_vaddr) as usize, src);
    }
    let dyninfo = parse_dynamic(&file, &phdrs)?;
    Ok(Loaded {
        name: path.display().to_string(),
        bias: base as u64 - min_vaddr,
        file,
        dyninfo,
    })
}

/// (name, runtime addr, size) for each defined dynsym entry.
fn dynsyms(img: &Loaded) -> Result<Vec<(String, u64, u64)>, String> {
    let dyninfo = img.dyninfo.as_ref().ok_or("no dynamic section")?;
    if dyninfo.symtab == 0 || dyninfo.strtab == 0 {
        return Ok(Vec::new());
    }
    let strtab = img
        .file
        .get(dyninfo.strtab as usize..)
        .ok_or("strtab out of range")?;
    let mut out = Vec::new();
    let mut i = 0u64;
    // No DT_HASH parsing: dynsym runs until strtab (usual layout).
    while dyninfo.symtab + (i + 1) * SYM_SIZE as u64 <= dyninfo.strtab {
        let off = (dyninfo.symtab + i * SYM_SIZE as u64) as usize;
        let mut r = Reader::at(&img.file, off);
        let name_off = r.u32()?;
        let _info = r.u8()?;
        let _other = r.u8()?;
        let shndx = r.u16()?;
        let value = r.u64()?;
        let size = r.u64()?;
        if shndx != SHN_UNDEF {
            let name = str_at(strtab, name_off)?;
            out.push((name, img.bias + value, size));
        }
        i += 1;
    }
    Ok(out)
}

fn lookup<'a>(scope: &[&'a Loaded], name: &str) -> Option<(u64, u64)> {
    for img in scope {
        if let Ok(syms) = dynsyms(img) {
            for (n, addr, size) in syms {
                if n == name {
                    return Some((addr, size));
                }
            }
        }
    }
    None
}

fn apply_rela_table(
    img: &Loaded,
    rela_off: u64,
    rela_sz: u64,
    scope: &[&Loaded],
    a: &dyn crate::arch::Arch,
    irelative_out: &mut Vec<(u64, u64, u64)>,
) -> Result<usize, String> {
    let file = &img.file;
    use crate::arch::DynKind;
    let mut n = 0;
    let mut r = Reader::at(file, rela_off as usize);
    while (r.pos() as u64) < rela_off + rela_sz {
        let offset = r.u64()?;
        let info = r.u64()?;
        let addend = r.i64()?;
        let rtype = (info & 0xffff_ffff) as u32;
        let sym_idx = (info >> 32) as u32;
        let target = img.bias + offset;
        if std::env::var("COLD_DEBUG").is_ok() { eprintln!("[reloc] {} type={rtype} off={offset:#x} sym={sym_idx} target={target:#x}", img.name); }
        match a.dyn_kind(rtype) {
            DynKind::Relative => { let v = img.bias.wrapping_add(addend as u64); if std::env::var_os("COLD_DEBUG").is_some() && v == (0x1031f4000u64.wrapping_add(0x43420)) { eprintln!("[rel] MATCH img={} addend={addend:#x}", img.name); } sys::write_u64(target as usize, v); }
            DynKind::Sym => {
                let (name, bind) = sym_name_bind(img, sym_idx)?;
                match lookup(scope, &name) {
                    Some((s, _)) => { let v = s.wrapping_add(addend as u64); if std::env::var_os("COLD_DEBUG").is_some() { eprintln!("[sym] {name} -> {v:#x} (img {} bias {:#x})", img.name, img.bias); } sys::write_u64(target as usize, v); }
                    // Weak undefined symbols resolve to 0 (ELF rule).
                    None if bind == STB_WEAK => sys::write_u64(target as usize, addend as u64),
                    None => return Err(format!("unresolved symbol '{name}'")),
                }
            }
            DynKind::Copy => {
                let (name, bind) = sym_name_bind(img, sym_idx)?;
                let (s, size) = match lookup(scope, &name) {
                    Some(v) => v,
                    None if bind == STB_WEAK => (0, 0),
                    None => return Err(format!("unresolved symbol '{name}'")),
                };
                unsafe {
                    std::ptr::copy_nonoverlapping(s as *const u8, target as *mut u8, size as usize)
                };
            }
            DynKind::Irelative => irelative_out.push((target, addend as u64, img.bias)),
            DynKind::Skip => {}
        }
        n += 1;
    }
    Ok(n)
}

/// (name, bind) of a dynsym entry.
fn sym_name_bind(img: &Loaded, sym_idx: u32) -> Result<(String, u8), String> {
    let file = &img.file;
    if sym_idx == 0 {
        return Ok((String::new(), STB_LOCAL));
    }
    let dyninfo = img.dyninfo.as_ref().ok_or("no dynamic section")?;
    let off = (dyninfo.symtab + sym_idx as u64 * SYM_SIZE as u64) as usize;
    let mut r = Reader::at(file, off);
    let name_off = r.u32()?;
    let info = r.u8()?;
    let strtab = file.get(dyninfo.strtab as usize..).ok_or("strtab out of range")?;
    Ok((str_at(strtab, name_off)?, info >> 4))
}

#[allow(clippy::too_many_arguments)]
fn load_dynamic(
    file: &[u8],
    ehdr: Ehdr,
    phdrs: &[Phdr],
    arch: ArchKind,
    run: bool,
    guest_args: &[String],
    sysroot: &Path,
    env: &EnvSpec,
) -> Result<LoadReport, String> {
    let a = arch.make();
    // Load the main image, then NEEDED libraries breadth-first from sysroot.
    let mut images: Vec<Loaded> = Vec::new();
    {
        let loads: Vec<&Phdr> = phdrs.iter().filter(|p| p.p_type == PT_LOAD).collect();
        let min_vaddr = loads.iter().map(|p| p.vaddr).min().unwrap_or(0);
        let span = loads.iter().map(|p| p.vaddr + p.memsz).max().unwrap_or(0) - min_vaddr;
        let base = sys::mmap_rw_jit_at(None, span as usize + STUB_SIZE + 16)?;
        for p in &loads {
            let src = file
                .get(p.offset as usize..(p.offset + p.filesz) as usize)
                .ok_or("PT_LOAD out of bounds")?;
            sys::copy_to((base as u64 + p.vaddr - min_vaddr) as usize, src);
        }
        images.push(Loaded {
            name: "<main>".into(),
            bias: base as u64 - min_vaddr,
            file: file.to_vec(),
            dyninfo: parse_dynamic(file, phdrs)?,
        });
    }
    let mut queue: Vec<String> = images[0]
        .dyninfo
        .as_ref()
        .map(|d| d.needed.clone())
        .unwrap_or_default();
    while let Some(lib) = queue.pop() {
        let img = load_image(&sysroot.join(&lib), arch)?;
        if let Some(d) = &img.dyninfo {
            for n in &d.needed {
                let seen = images.iter().any(|i| i.name.ends_with(n))
                    || queue.contains(n);
                if !seen {
                    queue.push(n.clone());
                }
            }
        }
        images.push(img);
    }
    // Global symbol scope: main first, then libraries in load order.
    let scope: Vec<&Loaded> = images.iter().collect();
    // Relocate libraries first, then main (both see the full scope).
    // IRELATIVE (ifunc) entries are collected for a second pass, since
    // resolvers may call other functions that must already be relocated.
    let mut irel: Vec<(u64, u64, u64)> = Vec::new(); // (target, resolver vaddr, owner bias)
    let mut applied = 0usize;
    for img in images.iter().rev() {
        let Some(d) = &img.dyninfo else { continue };
        for (off, sz) in [(d.rela, d.relasz), (d.jmprel, d.pltrelsz)] {
            if off != 0 && sz != 0 {
                applied += apply_rela_table(img, off, sz, &scope, &*a, &mut irel)?;
            }
        }
    }
    // Seal executable segments RX (W^X), patch svc -> brk #0 in all images.
    let mut svc_patched = 0usize;
    let mut svc_sites: Vec<u64> = Vec::new();
    for img in &images {
        let phdrs = parse_phdrs(&img.file, parse_ehdr(&img.file)?.phoff, parse_ehdr(&img.file)?.phnum)?;
        for p in phdrs.iter().filter(|p| p.p_type == PT_LOAD) {
            let seg = (img.bias + p.vaddr) as usize;
            if p.flags & PF_X != 0 {
                let mut off = 0u64;
                while off + INSTR_SIZE <= p.filesz {
                    if sys::read_u32(seg + off as usize) == AARCH64_SVC0 {
                        sys::copy_to(seg + off as usize, &AARCH64_BRK0.to_le_bytes());
                        svc_sites.push((seg + off as usize) as u64);
                        svc_patched += 1;
                    }
                    off += INSTR_SIZE;
                }
                sys::mprotect_exec_page(seg, p.filesz)?;
            }
        }
    }
    svc_sites.sort_unstable();
    let _ = SVC_SITES.set(svc_sites);
    for (target, resolver_vaddr, owner_bias) in irel {
        let resolver: extern "C" fn() -> u64 =
            unsafe { std::mem::transmute((owner_bias + resolver_vaddr) as usize) };
        let resolved = resolver();
        sys::write_u64(target as usize, resolved);
        applied += 1;
    }
    let main = &images[0];
    let entry_addr = main.bias + ehdr.entry;
    let mut verify = vec![format!("dynamic: {} image(s), {applied} relocs, {svc_patched} svc patched", images.len())];
    for im in &images { verify.push(format!("image {} bias={:#x}", im.name, im.bias)); }
    verify.push(format!("entry (runtime): {entry_addr:#x}"));
    if run && arch == ArchKind::AArch64 {
        let stack_top = {
            let sb = sys::mmap_rw(STACK_SIZE)?;
            build_initial_stack(sb, guest_args, &env.resolve(), main.bias + parse_ehdr(&main.file)?.phoff, parse_ehdr(&main.file)?.phnum as u64, entry_addr)
        };
        // The stub gets its own JIT page (see the static path for why).
        let stub_addr = sys::mmap_rw_jit_at(None, PAGE_SIZE as usize)? as u64;
        write_entry_stub(stub_addr, entry_addr, stack_top)?;
        sys::mprotect_exec_page(stub_addr as usize, PAGE_SIZE)?;
        if std::env::var_os("COLD_DEBUG").is_some() { eprintln!("[dbg] main bias={:#x} entry={entry_addr:#x} stub={stub_addr:#x}", main.bias); }
        let stub: extern "C" fn() = unsafe { std::mem::transmute(stub_addr as usize) };
        TRACE_SYSCALLS.store(std::env::var_os("COLD_DEBUG").is_some(), std::sync::atomic::Ordering::Relaxed);
        sys::install_trap_handler(trap_handler);
        let code = sys::run_in_child(stub)?;
        verify.push(format!("guest exit code: {code}"));
    }
    Ok(LoadReport {
        arch,
        bias: main.bias,
        entry: entry_addr,
        segments: images.len(),
        relocs_applied: applied,
        relocs_skipped: Vec::new(),
        svc_patched,
        verify,
    })
}
