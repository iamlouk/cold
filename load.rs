//! The loader: the kernel-side half of "how a program starts".
//!
//! 1. Parse the ELF, mmap one RW region (`MAP_JIT`), copy each `PT_LOAD`'s file
//!    bytes to `bias + p_vaddr`. (BSS needs no copy: anonymous mmap is zero.)
//! 2. Walk `PT_DYNAMIC`, apply `R_*_RELATIVE` relocations (add the load bias).
//! 3. Rewrite every `svc #0` to `brk #0` and seal the executable segments RX.
//! 4. Build the guest stack (argc/argv/envp/auxv) and jump to `e_entry` through
//!    a stub that installs `sp`.
//!
//! Syscalls are emulated from a SIGTRAP handler — see `trap_handler`.
//!
//! For dynamic executables (`PT_DYNAMIC` with `DT_NEEDED`) we also play ld.so:
//! load each NEEDED library from `--sysroot`, build a global symbol scope, apply
//! RELA/JMPREL, then jump to the main entry ourselves. `PT_INTERP` is skipped
//! because we do its job.
//!
//! Invariant: `bias = base - min_vaddr`, so the runtime address of link-time
//! vaddr `v` is `bias + v`. Every address computation goes through
//! `Image::addr` / `Image::entry` for that reason.

use std::collections::HashMap;
use std::ffi::c_void;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use crate::aarch64;
use crate::arch::{Arch, ArchKind, DynKind};
use crate::elf::*;
use crate::sys;

// Linux aarch64 syscall numbers (asm-generic table, shared with riscv64).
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
const LINUX_SYS_SIGALTSTACK: u64 = 132;
const LINUX_SYS_RT_SIGACTION: u64 = 134;
const LINUX_SYS_RT_SIGPROCMASK: u64 = 135;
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
const LINUX_EFAULT: u64 = 14;
const LINUX_EINVAL: u64 = 22;
const LINUX_ENOENT: u64 = 2;
const LINUX_ENOTTY: u64 = 25;
const LINUX_ENOSYS: u64 = 38;

/// The identity we report to the guest (we are not really uid 1000).
const GUEST_UID: u64 = 1000;
/// `struct iovec` is `{ void *base; size_t len; }`.
const IOVEC_SIZE: u64 = 16;
/// A guest cannot make us walk an unbounded iovec array.
const MAX_IOV_COUNT: u64 = 1024;
/// `struct utsname` is six 65-byte fields.
const UTSNAME_FIELD_LEN: usize = 65;
const UTSNAME_FIELDS: usize = 6;
/// Deterministic "randomness": a guest must not think it got real entropy.
const GETRANDOM_HASH_MUL: u64 = 0x9e37_79b9;
const GETRANDOM_HASH_SHIFT: u32 = 7;

/// Guest heap for `brk()`: one lazily-mapped RW region, bumped on demand.
const GUEST_HEAP_SIZE: usize = 1 << 20;
static GUEST_HEAP_BASE: AtomicU64 = AtomicU64::new(0);
static GUEST_BRK: AtomicU64 = AtomicU64::new(0);

const STACK_SIZE: usize = 128 * 1024;
const STACK_ALIGN: usize = 16;
const AT_RANDOM_LEN: usize = 16;

const EXIT_UNSUPPORTED_SYSCALL: i32 = 127;
/// The guest executed a `brk` that is not one of our patched syscall sites.
const EXIT_GUEST_TRAP: i32 = 126;

/// Runtime addresses of the instructions we rewrote from `svc #0` to `brk #0`,
/// sorted. The SIGTRAP handler uses it to tell our syscall traps apart from a
/// guest's own `brk` — musl's `a_crash()` is literally `brk #0`, so without
/// this check a guest crash would be misread as a syscall.
static SVC_SITES: std::sync::OnceLock<Vec<u64>> = std::sync::OnceLock::new();

/// Set by the loader before running: mirror COLD_DEBUG into a flag the signal
/// handler can read (getenv is not async-signal-safe).
static TRACE_SYSCALLS: AtomicBool = AtomicBool::new(false);

/// Guest mappings, so syscall emulation can reject a bad pointer with EFAULT
/// instead of faulting inside the signal handler. Append-only and lock-free:
/// it is written from the SIGTRAP handler when the guest calls mmap/brk.
const MAX_MAPPINGS: usize = 64;
static MAPPINGS: [AtomicU64; MAX_MAPPINGS] = [const { AtomicU64::new(0) }; MAX_MAPPINGS];
static MAPPING_SLOTS: AtomicUsize = AtomicUsize::new(0);

fn register_mapping(start: usize, len: usize) {
    let n = MAPPING_SLOTS.load(Ordering::Relaxed);
    if n + 2 > MAX_MAPPINGS {
        return;
    }
    MAPPINGS[n].store(start as u64, Ordering::Relaxed);
    MAPPINGS[n + 1].store(start as u64 + len as u64, Ordering::Relaxed);
    MAPPING_SLOTS.store(n + 2, Ordering::Relaxed);
}

/// Is `addr..addr+len` entirely inside one mapping we handed the guest?
fn guest_range_ok(addr: u64, len: u64) -> bool {
    let Some(end) = addr.checked_add(len) else {
        return false;
    };
    let n = MAPPING_SLOTS.load(Ordering::Relaxed);
    (0..n).step_by(2).any(|i| {
        let start = MAPPINGS[i].load(Ordering::Relaxed);
        let stop = MAPPINGS[i + 1].load(Ordering::Relaxed);
        addr >= start && end <= stop
    })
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

// ---------------------------------------------------------------------------
// One mapped image.
// ---------------------------------------------------------------------------

/// One ELF image mapped into the guest's address space.
struct Image {
    name: String,
    file: Vec<u8>,
    ehdr: Ehdr,
    phdrs: Vec<Phdr>,
    bias: u64,
    dyninfo: Option<DynInfo>,
    tls: Option<TlsSeg>,
}

/// One image's `PT_TLS` segment, before it is placed in the shared TLS region.
///
/// The linker already baked TP-relative offsets into the guest's instructions,
/// so the only freedom left is *where* each block sits. `tp_offset` is that
/// choice: the block starts at `TP + tp_offset`.
struct TlsSeg {
    offset: u64,
    filesz: u64,
    memsz: u64,
    align: u64,
    /// The gap the linker assumed when it computed its TP-relative offsets.
    /// Any placement congruent to this modulo `align` is correct.
    gap: u64,
    tp_offset: u64,
}

impl Image {
    /// Parse, mmap and copy the `PT_LOAD`s. `bias = base - min_vaddr`, so the
    /// runtime address of link-time vaddr `v` is `bias + v`.
    fn load(name: &str, file: Vec<u8>, arch: ArchKind) -> Result<Image, String> {
        let ehdr = parse_ehdr(&file).map_err(|e| format!("{name}: {e}"))?;
        if ehdr.machine != arch.machine() {
            return Err(format!(
                "{name}: e_machine {:#x} does not match --arch {}",
                ehdr.machine,
                arch.name()
            ));
        }
        let phdrs = parse_phdrs(&file, ehdr.phoff, ehdr.phnum).map_err(|e| format!("{name}: {e}"))?;
        let loads: Vec<&Phdr> = phdrs.iter().filter(|p| p.p_type == PT_LOAD).collect();
        if loads.is_empty() {
            return Err(format!("{name}: no PT_LOAD segments"));
        }
        validate_loads(&loads, file.len() as u64).map_err(|e| format!("{name}: {e}"))?;
        let min_vaddr = loads.iter().map(|p| p.vaddr).min().unwrap();
        let span = loads.iter().map(|p| p.vaddr + p.memsz).max().unwrap() - min_vaddr;
        let map_len = align_up(span, sys::host_page_size() as u64) as usize;
        let base = sys::mmap_rw_jit_at(None, map_len)?;
        let bias = base as u64 - min_vaddr;
        for p in &loads {
            let src = &file[p.offset as usize..(p.offset + p.filesz) as usize];
            sys::copy_to((bias + p.vaddr) as usize, src);
        }
        register_mapping(base, map_len);
        let dyninfo = parse_dynamic(&file, &phdrs).map_err(|e| format!("{name}: {e}"))?;
        Ok(Image { name: name.to_string(), file, ehdr, phdrs, bias, dyninfo, tls: None })
    }

    /// Runtime address of a link-time vaddr.
    fn addr(&self, vaddr: u64) -> usize {
        (self.bias + vaddr) as usize
    }

    /// Runtime address of `e_entry`.
    fn entry(&self) -> u64 {
        self.bias + self.ehdr.entry
    }

    fn loads(&self) -> impl Iterator<Item = &Phdr> {
        self.phdrs.iter().filter(|p| p.p_type == PT_LOAD)
    }

    fn exec_loads(&self) -> impl Iterator<Item = &Phdr> {
        self.loads().filter(|p| p.flags & PF_X != 0)
    }

    /// How many entries the dynsym table has.
    ///
    /// The table has no length field of its own, so it comes from a hash table:
    /// `DT_HASH`'s `nchain` directly, or `DT_GNU_HASH` by walking the longest
    /// bucket chain. Guessing "it ends where DT_STRTAB starts" is wrong whenever
    /// something else sits between them — `.gnu.version` does, and reading it as
    /// symbols yields garbage name offsets.
    fn dynsym_count(&self, d: &DynInfo) -> Result<u64, String> {
        if d.hash != 0 {
            // SysV hash: nbucket, nchain, then the tables. nchain is the count.
            let mut r = Reader::at(&self.file, d.hash as usize);
            let _nbucket = r.u32()?;
            return Ok(r.u32()? as u64);
        }
        if d.gnu_hash == 0 {
            return Err(format!(
                "{}: no DT_HASH or DT_GNU_HASH, so the dynsym count is unknown",
                self.name
            ));
        }
        let mut r = Reader::at(&self.file, d.gnu_hash as usize);
        let nbuckets = r.u32()? as u64;
        let symoffset = r.u32()? as u64;
        let bloom_size = r.u32()? as u64;
        let _bloom_shift = r.u32()?;
        // Skip the bloom filter, then read the buckets.
        let buckets_at = d.gnu_hash + 16 + bloom_size * 8;
        let mut max_sym = 0u64;
        for i in 0..nbuckets {
            let mut b = Reader::at(&self.file, (buckets_at + i * 4) as usize);
            max_sym = max_sym.max(b.u32()? as u64);
        }
        if max_sym < symoffset {
            return Ok(symoffset);
        }
        // Walk the chain of the highest bucket until its terminator bit is set.
        let chains_at = buckets_at + nbuckets * 4;
        let mut i = max_sym - symoffset;
        loop {
            let mut c = Reader::at(&self.file, (chains_at + i * 4) as usize);
            if c.u32()? & 1 != 0 {
                return Ok(symoffset + i + 1);
            }
            i += 1;
        }
    }

    /// Every defined dynsym entry.
    fn dynsyms(&self) -> Result<Vec<DynSym>, String> {
        let Some(d) = &self.dyninfo else {
            return Ok(Vec::new());
        };
        if d.symtab == 0 || d.strtab == 0 {
            return Ok(Vec::new());
        }
        let strtab = self
            .file
            .get(d.strtab as usize..)
            .ok_or_else(|| format!("{}: DT_STRTAB out of range", self.name))?;
        let count = self.dynsym_count(d)?;
        let mut out = Vec::new();
        let mut i = 0u64;
        while i < count {
            let mut r = Reader::at(&self.file, (d.symtab + i * SYM_SIZE as u64) as usize);
            let name_off = r.u32()?;
            let info = r.u8()?;
            let _other = r.u8()?;
            let shndx = r.u16()?;
            let value = r.u64()?;
            let size = r.u64()?;
            if shndx != SHN_UNDEF {
                out.push(DynSym {
                    name: str_at(strtab, name_off)?,
                    value,
                    size,
                    stype: info & 0xf,
                });
            }
            i += 1;
        }
        Ok(out)
    }

    /// Record this image's `PT_TLS` segment. Placement happens later, in
    /// `setup_tls_region`, because every module's block has to share one thread
    /// pointer.
    fn describe_tls(&mut self, a: &dyn Arch) -> Result<(), String> {
        let Some(p) = self.phdrs.iter().find(|p| p.p_type == PT_TLS) else {
            return Ok(());
        };
        if p.memsz == 0 {
            return Ok(());
        }
        if p.filesz > p.memsz {
            return Err(format!(
                "{}: PT_TLS filesz {:#x} > memsz {:#x}",
                self.name, p.filesz, p.memsz
            ));
        }
        if !p.align.is_power_of_two() {
            return Err(format!("{}: PT_TLS align {:#x} is not a power of two", self.name, p.align));
        }
        if p.offset.checked_add(p.filesz).is_none_or(|end| end > self.file.len() as u64) {
            return Err(format!("{}: PT_TLS file range out of bounds", self.name));
        }
        self.tls = Some(TlsSeg {
            offset: p.offset,
            filesz: p.filesz,
            memsz: p.memsz,
            align: p.align,
            gap: a.tls_tp_gap(p.vaddr, p.align),
            tp_offset: 0,
        });
        Ok(())
    }

    /// Symbols whose value is a resolver to call, not an address to use.
    fn ifuncs(&self) -> Result<Vec<String>, String> {
        Ok(self
            .dynsyms()?
            .into_iter()
            .filter(|s| s.stype == STT_GNU_IFUNC)
            .map(|s| s.name)
            .collect())
    }
}

/// Every exported ifunc symbol across all images, sorted and deduplicated.
fn ifunc_names(images: &[Image]) -> Result<Vec<String>, String> {
    let mut names = Vec::new();
    for img in images {
        names.extend(img.ifuncs()?);
    }
    names.sort();
    names.dedup();
    Ok(names)
}

/// One defined dynamic symbol. `value` is an offset, not an address: for a TLS
/// symbol it is the offset inside the module's TLS block, which is why the
/// scope has to remember which image defined it.
struct DynSym {
    name: String,
    value: u64,
    size: u64,
    stype: u8,
}

/// A loader must never trust the guest: reject segment metadata that would make
/// us copy past the mapping or read past the file.
fn validate_loads(loads: &[&Phdr], file_len: u64) -> Result<(), String> {
    for p in loads {
        if p.filesz > p.memsz {
            return Err(format!(
                "PT_LOAD vaddr {:#x}: filesz {:#x} > memsz {:#x}",
                p.vaddr, p.filesz, p.memsz
            ));
        }
        let end = p
            .offset
            .checked_add(p.filesz)
            .ok_or_else(|| format!("PT_LOAD vaddr {:#x}: file range overflows", p.vaddr))?;
        if end > file_len {
            return Err(format!(
                "PT_LOAD vaddr {:#x}: file range {:#x}..{:#x} is past the end of the file ({file_len:#x})",
                p.vaddr, p.offset, end
            ));
        }
        p.vaddr
            .checked_add(p.memsz)
            .ok_or_else(|| format!("PT_LOAD vaddr {:#x}: memsz overflows", p.vaddr))?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// The pipeline. Static and dynamic executables take the same path; the only
// difference is how many images end up in the list.
// ---------------------------------------------------------------------------

pub fn load(
    path: &Path,
    arch: ArchKind,
    run: bool,
    guest_args: &[String],
    sysroot: &Path,
    env: &EnvSpec,
) -> Result<LoadReport, String> {
    let file = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let ehdr = parse_ehdr(&file)?;
    if ehdr.e_type != ET_DYN {
        return Err(format!(
            "e_type {}: only ET_DYN (position-independent) guests can run here — \
             XNU rejects MAP_JIT|MAP_FIXED, so the kernel must choose the base address",
            ehdr.e_type
        ));
    }
    if ehdr.machine != arch.machine() {
        return Err(format!(
            "e_machine {:#x} does not match --arch {}",
            ehdr.machine,
            arch.name()
        ));
    }

    let mut images = vec![Image::load("<main>", file, arch)?];
    let needed = images[0].dyninfo.as_ref().map(|d| d.needed.clone()).unwrap_or_default();
    if !needed.is_empty() {
        load_needed(&mut images, sysroot, arch)?;
    }

    // TLS blocks come before relocation: a TP-relative relocation needs to know
    // where each block will sit.
    let a = arch.make();
    for img in &mut images {
        img.describe_tls(&*a)?;
    }
    let tp = setup_tls_region(&mut images)?;

    let scope = Scope::build(&images)?;
    let mut relocs_skipped = Vec::new();
    let (mut relocs_applied, pending_ifunc) = relocate(&images, &scope, &*a, &mut relocs_skipped)?;
    let (svc_patched, tp_patched) = patch_and_seal(&images, arch, tp)?;
    // Only call the resolvers when we are actually going to run: they are guest
    // code, and `cold load` without --run must not execute anything.
    let ifuncs = if run {
        let n = apply_irelative(&pending_ifunc)?;
        relocs_applied += n;
        n
    } else {
        0
    };
    let entry = images[0].entry();
    let inits = init_functions(&images);

    let mut verify = Vec::new();
    if images.len() > 1 {
        verify.push(format!(
            "dynamic: {} image(s), {relocs_applied} relocs, {svc_patched} svc patched",
            images.len()
        ));
        for img in &images {
            verify.push(format!("image {} bias={:#x}", img.name, img.bias));
        }
    }
    verify.push(format!("entry instruction: {:#010x}", sys::read_u32(entry as usize)));
    if tp != 0 {
        let blocks: Vec<String> = images
            .iter()
            .filter_map(|i| i.tls.as_ref().map(|t| format!("{}+{:#x}", i.name, t.tp_offset)))
            .collect();
        verify.push(format!("TLS: tp={tp:#x} blocks {}", blocks.join(" ")));
        verify.push(format!("tp patched: {tp_patched}"));
    }
    if !inits.is_empty() {
        verify.push(format!("initialisers: {}", inits.len()));
    }
    if !pending_ifunc.is_empty() {
        let names = ifunc_names(&images)?;
        verify.push(format!(
            "ifunc: {} resolver(s) {}{}",
            pending_ifunc.len(),
            if ifuncs > 0 { "called" } else { "deferred (no --run)" },
            if names.is_empty() { String::new() } else { format!(" [{}]", names.join(", ")) }
        ));
    }
    for p in images[0].loads() {
        verify.push(format!(
            "PT_LOAD vaddr {:#x} filesz {:#x} memsz {:#x} flags {:#x}",
            p.vaddr, p.filesz, p.memsz, p.flags
        ));
    }

    if run && arch == ArchKind::AArch64 {
        let (code, rtld_slots) = run_guest(&images, &scope, entry, tp, &inits, guest_args, env)?;
        if rtld_slots > 0 {
            verify.push(format!("rtld: {rtld_slots} l_info slot(s) filled"));
        }
        verify.push(format!("guest exit code: {code}"));
    }

    Ok(LoadReport {
        arch,
        bias: images[0].bias,
        entry,
        segments: images[0].loads().count(),
        relocs_applied,
        relocs_skipped,
        svc_patched,
        verify,
    })
}

/// Where ld.so looks for a `DT_NEEDED` name inside a sysroot, in order. A real
/// sysroot is laid out like a Linux filesystem, so the library is usually not at
/// the root.
const SYSROOT_SUBDIRS: [&str; 3] = ["", "lib", "usr/lib"];

fn find_library(sysroot: &Path, name: &str) -> Result<std::path::PathBuf, String> {
    let mut tried = Vec::new();
    for sub in SYSROOT_SUBDIRS {
        let path = sysroot.join(sub).join(name);
        if path.is_file() {
            return Ok(path);
        }
        tried.push(path.display().to_string());
    }
    Err(format!("{name}: not found in sysroot (tried {})", tried.join(", ")))
}

/// Load each `DT_NEEDED` library from the sysroot, depth-first.
fn load_needed(images: &mut Vec<Image>, sysroot: &Path, arch: ArchKind) -> Result<(), String> {
    let mut queue: Vec<String> = images[0].dyninfo.as_ref().unwrap().needed.clone();
    while let Some(lib) = queue.pop() {
        if images.iter().any(|i| i.name.ends_with(&lib)) {
            continue;
        }
        let path = find_library(sysroot, &lib)?;
        let file = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let img = Image::load(&lib, file, arch)?;
        if let Some(d) = &img.dyninfo {
            for n in &d.needed {
                if !images.iter().any(|i| i.name.ends_with(n)) && !queue.contains(n) {
                    queue.push(n.clone());
                }
            }
        }
        images.push(img);
    }
    Ok(())
}

/// The global symbol scope: every defined dynsym across all images, first
/// definition wins (main first, then libraries in load order).
///
/// A symbol is stored with the index of the image that defines it, not with a
/// finished address: a TLS symbol's `st_value` is an offset inside that image's
/// TLS block, so only the owner knows how to turn it into a number.
struct Scope {
    syms: HashMap<String, (usize, DynSym)>,
}

impl Scope {
    fn build(images: &[Image]) -> Result<Scope, String> {
        let mut syms = HashMap::new();
        for (idx, img) in images.iter().enumerate() {
            for sym in img.dynsyms()? {
                // An unnamed symbol is a section symbol (`st_name` 0). It has no
                // name to be looked up by, and inserting it under "" would make
                // it answer for the null symbol index.
                if sym.name.is_empty() {
                    continue;
                }
                syms.entry(sym.name.clone()).or_insert((idx, sym));
            }
        }
        Ok(Scope { syms })
    }
    fn lookup(&self, name: &str) -> Option<&(usize, DynSym)> {
        self.syms.get(name)
    }
}

/// Apply RELA + JMPREL for every image, returning the count and the IRELATIVE
/// (ifunc) relocations that still need a resolver call.
///
/// IRELATIVE cannot be applied here: its addend is a *function to call*, and the
/// call has to wait until every other relocation is done (a resolver may read
/// relocated data) and until the `svc` rewrite is in place (a resolver is guest
/// code and may syscall). `apply_irelative` does it afterwards.
fn relocate(
    images: &[Image],
    scope: &Scope,
    a: &dyn Arch,
    skipped: &mut Vec<u32>,
) -> Result<(usize, Vec<(u64, u64)>), String> {
    let mut irel = Vec::new();
    let mut applied = 0;
    // Libraries first, then main: both see the full scope.
    for (idx, img) in images.iter().enumerate().rev() {
        let Some(d) = &img.dyninfo else { continue };
        for (off, size) in [(d.rela, d.relasz), (d.jmprel, d.pltrelsz)] {
            if off != 0 && size != 0 {
                applied += apply_rela_table(images, idx, off, size, scope, a, &mut irel, skipped)?;
            }
        }
    }
    Ok((applied, irel))
}

/// Resolve the deferred IRELATIVE (ifunc) relocations by calling each resolver
/// and storing what it returns.
///
/// This is the one place the loader runs guest code outside the guest's own
/// entry path, and it is unavoidable: an ifunc's address *is* the return value
/// of a function. ld.so does the same, in the same place — after relocation,
/// before the initialisers, because an initialiser may call the resolved
/// function.
///
/// glibc's resolvers read `_rtld_global_ro.dl_hwcap` out of ld.so's data. That
/// struct is zero here, which means "no optional CPU features", so the resolvers
/// return their generic implementations — correct for a loader that does no
/// feature detection. A resolver that returns 0 is a bug in the guest, and we
/// say so rather than storing a null function pointer.
fn apply_irelative(pending: &[(u64, u64)]) -> Result<usize, String> {
    if pending.is_empty() {
        return Ok(0);
    }
    // A resolver is guest code: it may execute `svc`, so the trap handler has to
    // be live before the first call.
    sys::install_trap_handler(trap_handler);
    for (target, resolver) in pending {
        let f: extern "C" fn() -> u64 = unsafe { std::mem::transmute(*resolver as usize) };
        let addr = f();
        if addr == 0 {
            return Err(format!(
                "ifunc resolver at {resolver:#x} returned 0; the guest's resolver is broken"
            ));
        }
        sys::write_u64(*target as usize, addr);
    }
    Ok(pending.len())
}

#[allow(clippy::too_many_arguments)] // one call site, and every argument is distinct
fn apply_rela_table(
    images: &[Image],
    img_idx: usize,
    rela_off: u64,
    rela_sz: u64,
    scope: &Scope,
    a: &dyn Arch,
    irelative_out: &mut Vec<(u64, u64)>,
    skipped: &mut Vec<u32>,
) -> Result<usize, String> {
    let img = &images[img_idx];
    let mut n = 0;
    let mut r = Reader::at(&img.file, rela_off as usize);
    while (r.pos() as u64) < rela_off + rela_sz {
        let offset = r.u64()?;
        let info = r.u64()?;
        let addend = r.i64()?;
        let rtype = (info & 0xffff_ffff) as u32;
        let sym_idx = (info >> 32) as u32;
        // A relocation target outside the image would be a wild write.
        if offset >= img.span() {
            return Err(format!(
                "{}: relocation target {offset:#x} is outside the image (span {:#x})",
                img.name,
                img.span()
            ));
        }
        let target = img.bias + offset;
        let kind = a.dyn_kind(rtype);
        // Resolve the symbol once; every kind except RELATIVE and IRELATIVE
        // needs it, and the owner decides what its `st_value` means.
        let sym = if matches!(kind, DynKind::Relative | DynKind::Irelative) {
            None
        } else if sym_idx == 0 {
            // Symbol 0 is the null symbol, so there is nothing to look up: the
            // addend alone carries the value. For a TLS relocation that value is
            // an offset inside the relocating image's own block, which is how a
            // shared library refers to its own thread-locals.
            Some((img_idx, 0, 0))
        } else {
            let (name, bind) = sym_name_bind(img, sym_idx)?;
            match scope.lookup(&name) {
                Some((owner, s)) => Some((*owner, s.value, s.size)),
                // Weak undefined symbols resolve to 0 (ELF rule).
                None if bind == STB_WEAK => Some((usize::MAX, 0, 0)),
                None => return Err(format!("{}: unresolved symbol '{name}'", img.name)),
            }
        };
        match kind {
            DynKind::Relative => {
                sys::write_u64(target as usize, img.bias.wrapping_add(addend as u64))
            }
            DynKind::Sym => {
                let (owner, value, _) = sym.unwrap();
                let base = if owner == usize::MAX { 0 } else { images[owner].bias };
                sys::write_u64(target as usize, base.wrapping_add(value).wrapping_add(addend as u64));
            }
            DynKind::Copy => {
                let (owner, value, size) = sym.unwrap();
                if size > img.span() {
                    return Err(format!(
                        "{}: COPY relocation is {size:#x} bytes, larger than the image",
                        img.name
                    ));
                }
                let src = if owner == usize::MAX {
                    0
                } else {
                    (images[owner].bias + value) as usize
                };
                unsafe {
                    std::ptr::copy_nonoverlapping(src as *const u8, target as *mut u8, size as usize)
                };
            }
            // TP-relative: where the owner's block sits, plus the symbol's
            // offset inside it. This is the number the linker would have baked
            // into an instruction had the symbol been local.
            DynKind::TlsTprel => {
                let (owner, value, _) = sym.unwrap();
                let at = images[owner].tls.as_ref().map_or(0, |t| t.tp_offset);
                sys::write_u64(target as usize, at.wrapping_add(value).wrapping_add(addend as u64));
            }
            // Offset inside the module's block, no TP involved.
            DynKind::TlsDtprel => {
                let (_, value, _) = sym.unwrap();
                sys::write_u64(target as usize, value.wrapping_add(addend as u64));
            }
            // One module, so every TLS symbol belongs to module 1.
            DynKind::TlsDtpmod => sys::write_u64(target as usize, 1),
            DynKind::Irelative => irelative_out.push((target, img.bias + addend as u64)),
            DynKind::Unsupported(t) => skipped.push(t),
        }
        n += 1;
    }
    Ok(n)
}

/// (name, bind) of a dynsym entry.
fn sym_name_bind(img: &Image, sym_idx: u32) -> Result<(String, u8), String> {
    let d = img.dyninfo.as_ref().ok_or("no dynamic section")?;
    let mut r = Reader::at(&img.file, (d.symtab + sym_idx as u64 * SYM_SIZE as u64) as usize);
    let name_off = r.u32()?;
    let info = r.u8()?;
    let strtab = img
        .file
        .get(d.strtab as usize..)
        .ok_or("DT_STRTAB out of range")?;
    Ok((str_at(strtab, name_off)?, info >> 4))
}

impl Image {
    fn span(&self) -> u64 {
        let min = self.loads().map(|p| p.vaddr).min().unwrap_or(0);
        self.loads().map(|p| p.vaddr + p.memsz).max().unwrap_or(0) - min
    }
}

/// Lay every module's TLS block out in one region and return the thread pointer.
///
/// There is only one `TPIDR_EL0`, so all modules have to share it, and the two
/// ways a guest reaches its TLS constrain the placement differently:
///
/// - The main executable uses the local-exec model, so the linker baked
///   `st_value + gap` straight into its instructions. Its block must therefore
///   sit at exactly `gap` — no freedom at all.
/// - A shared library cannot use local-exec (its offset is unknown at link
///   time), so it reaches its block through an `R_*_TLS_TPREL64` dynamic
///   relocation that *we* fill in. Any offset congruent to its gap modulo its
///   alignment is correct, so it can be packed after the others.
fn setup_tls_region(images: &mut [Image]) -> Result<u64, String> {
    if images.iter().all(|i| i.tls.is_none()) {
        return Ok(0);
    }
    let mut cursor = 0u64;
    for (idx, img) in images.iter_mut().enumerate() {
        let Some(tls) = &mut img.tls else { continue };
        tls.tp_offset = if idx == 0 {
            tls.gap
        } else {
            cursor + (tls.gap.wrapping_sub(cursor) & (tls.align - 1))
        };
        cursor = tls.tp_offset + tls.memsz;
    }
    let len = align_up(cursor, sys::host_page_size() as u64) as usize;
    let base = sys::mmap_rw(len)?;
    register_mapping(base, len);
    for img in images.iter() {
        let Some(tls) = &img.tls else { continue };
        let src = &img.file[tls.offset as usize..(tls.offset + tls.filesz) as usize];
        sys::copy_to((base as u64 + tls.tp_offset) as usize, src);
    }
    Ok(base as u64)
}

/// The `struct link_map` fields the loader has to fill in.
///
/// glibc's `__libc_start_main` reaches the main image through
/// `_rtld_global._dl_ns[0]._ns_loaded`, a `struct link_map` that ld.so's own
/// `_dl_start` builds. cold never runs `_dl_start`, so it builds one itself.
/// Only the fields glibc's startup path touches are filled in; everything else
/// stays zero, which reads as "no such entry" for the `l_info` slots and
/// "nothing loaded" for the lists.
///
/// The offsets are glibc 2.36 aarch64, confirmed against the code that reads
/// them rather than guessed: `__libc_start_main` loads `l_info[DT_INIT]` from
/// `+0xa0`, and `DT_INIT` is 12, so `l_info` starts at `0x40`.
mod linkmap {
    pub const L_ADDR: u64 = 0x00;
    pub const L_NAME: u64 = 0x08;
    pub const L_LD: u64 = 0x10;
    pub const L_REAL: u64 = 0x28;
    pub const L_NS: u64 = 0x30;
    /// `l_info[]`: one `ElfW(Dyn) *` per `DT_*` tag, indexed by tag. The count is
    /// `DT_NUM + DT_THISPROCNUM + DT_VERSIONTAGNUM + DT_EXTRANUM + DT_VALNUM +
    /// DT_ADDRNUM` = 35 + 0 + 16 + 3 + 12 + 11.
    pub const L_INFO: u64 = 0x40;
    pub const L_INFO_COUNT: i64 = 77;
    pub const L_PHDR: u64 = 0x2a8;
    pub const L_ENTRY: u64 = 0x2b0;
    pub const L_PHNUM: u64 = 0x2b8;
    /// The name string, placed after the map in the same page.
    pub const NAME: u64 = 0x300;
    pub const SIZE: usize = 0x400;
}

/// A symbol's runtime address, if the scope defines it.
fn sym_addr(images: &[Image], scope: &Scope, name: &str) -> Option<u64> {
    scope
        .lookup(name)
        .map(|(owner, s)| images[*owner].bias + s.value)
}

/// Build the main image's `struct link_map` and install it in ld.so's
/// `_rtld_global`, so glibc's `__libc_start_main` can find the image.
///
/// Returns the number of `l_info` slots filled, or 0 when the guest has no
/// ld.so (a static binary has no `_rtld_global` to fill in).
///
/// `stack_top` is the initial `sp`: glibc reads it back through
/// `__libc_stack_end`, and derives `_dl_argv` from it.
fn setup_rtld_global(images: &[Image], scope: &Scope, stack_top: u64) -> Result<usize, String> {
    let Some(rtld_global) = sym_addr(images, scope, "_rtld_global") else {
        return Ok(0);
    };
    let main = &images[0];
    let Some(dynamic) = main.phdrs.iter().find(|p| p.p_type == PT_DYNAMIC) else {
        return Ok(0);
    };

    let page = sys::mmap_rw(linkmap::SIZE)?;
    register_mapping(page, linkmap::SIZE);
    let map = page as u64;
    let w = |off: u64, v: u64| sys::write_u64((map + off) as usize, v);

    w(linkmap::L_ADDR, main.bias);
    w(linkmap::L_LD, main.bias + dynamic.vaddr);
    w(linkmap::L_REAL, map);
    w(linkmap::L_NS, 0);
    w(linkmap::L_ENTRY, main.entry());
    if let Some(phdr) = main.phdrs.iter().find(|p| p.p_type == PT_PHDR) {
        w(linkmap::L_PHDR, main.bias + phdr.vaddr);
    }
    sys::write_u16((map + linkmap::L_PHNUM) as usize, main.phdrs.len() as u16);

    let name_at = (map + linkmap::NAME) as usize;
    sys::copy_to(name_at, main.name.as_bytes());
    sys::write_u8(name_at + main.name.len(), 0);
    w(linkmap::L_NAME, map + linkmap::NAME);

    // `l_info[tag]` points at the `Elf64_Dyn` entry carrying that tag, which is
    // how glibc reaches DT_INIT / DT_INIT_ARRAY without re-reading the file.
    let dyn_at = (main.bias + dynamic.vaddr) as usize;
    let mut slots = 0;
    for i in 0..(dynamic.filesz / 16) {
        let entry = dyn_at + (i * 16) as usize;
        let tag = sys::read_u64(entry) as i64;
        if tag == DT_NULL {
            break;
        }
        if (0..linkmap::L_INFO_COUNT).contains(&tag) {
            w(linkmap::L_INFO + tag as u64 * 8, entry as u64);
            slots += 1;
        }
    }

    // `_dl_ns[0]`: the base namespace, holding just the main image. `_dl_nns`
    // stays zero, so `_dl_fini` walks nothing — cold runs the initialisers
    // itself and registers no finaliser.
    sys::write_u64(rtld_global as usize, map);
    sys::write_u32((rtld_global + 8) as usize, 1);

    // The rest of what libc imports from ld.so. `__libc_enable_secure` is 0
    // because nothing here is setuid; the two guards stay 0, which is a valid
    // (if uninteresting) canary.
    if let Some(p) = sym_addr(images, scope, "__libc_stack_end") {
        sys::write_u64(p as usize, stack_top);
    }
    if let Some(p) = sym_addr(images, scope, "_dl_argv") {
        sys::write_u64(p as usize, stack_top + 8);
    }
    if let Some(p) = sym_addr(images, scope, "__libc_enable_secure") {
        sys::write_u32(p as usize, 0);
    }
    Ok(slots)
}

/// The initialisers to run before `e_entry`, in the order ld.so would run them:
/// dependencies first (so `images` is walked in reverse), and within one image
/// `DT_INIT` before `DT_INIT_ARRAY` in ascending order.
///
/// An array entry of 0 or -1 means "skip" — glibc uses those to let a
/// preloaded object disable an initialiser.
fn init_functions(images: &[Image]) -> Vec<u64> {
    let mut out = Vec::new();
    for img in images.iter().rev() {
        let Some(d) = &img.dyninfo else { continue };
        if d.init != 0 {
            out.push(img.bias + d.init);
        }
        if d.init_array == 0 || d.init_arraysz == 0 {
            continue;
        }
        let count = d.init_arraysz / 8;
        for i in 0..count {
            let slot = img.addr(d.init_array + i * 8);
            let f = sys::read_u64(slot);
            if f != 0 && f != u64::MAX {
                out.push(f);
            }
        }
    }
    out
}

/// Rewrite every `svc #0` to `brk #0` in the executable segments, then seal
/// those segments RX. Returns the number of patched sites.
fn patch_and_seal(images: &[Image], arch: ArchKind, tp: u64) -> Result<(usize, usize), String> {
    if arch != ArchKind::AArch64 {
        return Ok((0, 0));
    }
    check_seal_ranges(images)?;
    let mut sites = Vec::new();
    let mut tp_patched = 0;
    for img in images {
        for p in img.exec_loads() {
            let seg = img.addr(p.vaddr);
            // Still writable here: the seal below happens after the patch.
            let code = unsafe { std::slice::from_raw_parts_mut(seg as *mut u8, p.filesz as usize) };
            for off in aarch64::patch_syscalls(code) {
                sites.push(seg as u64 + off);
            }
            if tp != 0 {
                tp_patched += aarch64::patch_thread_pointer(code, seg as u64, tp)?;
            }
        }
    }
    sites.sort_unstable();
    let patched = sites.len();
    let _ = SVC_SITES.set(sites);
    for img in images {
        for p in img.exec_loads() {
            sys::mprotect_exec_page(img.addr(p.vaddr), p.memsz)?;
        }
    }
    Ok((patched, tp_patched))
}

/// `mprotect` rounds up to the host page size (16 KiB on Apple Silicon), so an
/// executable segment's seal can reach into the next segment. If a writable
/// segment starts inside that rounding, the guest's first store would fault —
/// reject the image up front instead of failing mysteriously later.
fn check_seal_ranges(images: &[Image]) -> Result<(), String> {
    let page = sys::host_page_size() as u64;
    for img in images {
        for x in img.exec_loads() {
            let seal_start = align_up(img.addr(x.vaddr) as u64, page);
            let seal_end = align_up(img.addr(x.vaddr) as u64 + x.memsz, page);
            for p in img.loads().filter(|p| p.flags & PF_X == 0) {
                let start = img.addr(p.vaddr) as u64;
                let end = start + p.memsz;
                if start < seal_end && end > seal_start {
                    return Err(format!(
                        "{}: writable segment at {:#x}..{:#x} overlaps the RX seal of the \
                         executable segment at {:#x}..{:#x} (host page size is {page:#x}); \
                         the linker must leave a full host page between them",
                        img.name, start, end, seal_start, seal_end
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Build the guest stack, install the entry stub on its own JIT page, and run
/// the guest in a forked child. Returns the guest's exit code.
fn run_guest(
    images: &[Image],
    scope: &Scope,
    entry: u64,
    tp: u64,
    inits: &[u64],
    guest_args: &[String],
    env: &EnvSpec,
) -> Result<(i32, usize), String> {
    let main = &images[0];
    let stack_base = sys::mmap_rw(STACK_SIZE)?;
    register_mapping(stack_base, STACK_SIZE);
    let stack_top = build_initial_stack(
        stack_base,
        guest_args,
        &env.resolve(),
        main.bias + main.ehdr.phoff,
        main.ehdr.phnum as u64,
        entry,
    )?;

    // glibc's startup reads the main image's link map out of ld.so's
    // `_rtld_global`, which only ld.so's own `_dl_start` would have built.
    let rtld_slots = setup_rtld_global(images, scope, stack_top)?;

    // The stub gets its own JIT page: XNU allows only one non-contiguous RX
    // seal per JIT mapping, so it cannot share the image mapping.
    let stub_addr = sys::mmap_rw_jit_at(None, sys::host_page_size())? as u64;
    let stub = aarch64::entry_stub(entry, stack_top, tp, inits);
    sys::copy_to(stub_addr as usize, &stub);
    sys::mprotect_exec_page(stub_addr as usize, stub.len() as u64)?;

    if sys::debug_enabled() {
        eprintln!(
            "[dbg] bias={:#x} entry={entry:#x} stub={stub_addr:#x} sp={stack_top:#x} tp={tp:#x} inits={}",
            main.bias,
            inits.len()
        );
    }
    TRACE_SYSCALLS.store(sys::debug_enabled(), Ordering::Relaxed);
    sys::install_trap_handler(trap_handler);
    let f: extern "C" fn() = unsafe { std::mem::transmute(stub_addr as usize) };
    Ok((sys::run_in_child(f)?, rtld_slots))
}

// ---------------------------------------------------------------------------
// Syscall interception.
// ---------------------------------------------------------------------------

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
    let nr = sys::uc_get(uc, sys::UC_X8);
    let mut a = [0u64; 6];
    for (i, slot) in a.iter_mut().enumerate() {
        *slot = sys::uc_get(uc, sys::UC_X0 + 8 * i);
    }
    if TRACE_SYSCALLS.load(Ordering::Relaxed) {
        sys::write_str(2, "[svc] pc=");
        sys::write_dec(2, pc);
        sys::write_str(2, " nr=");
        sys::write_dec(2, nr);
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
    sys::uc_set(uc, sys::UC_PC, pc + 4);
}

/// Linux -> Darwin syscall translation. Runs inside a signal handler, so it
/// must stay async-signal-safe: raw writes and `_exit`, no allocation.
fn translate(nr: u64, a: [u64; 6]) -> u64 {
    match nr {
        LINUX_SYS_WRITE => {
            let (fd, buf, count) = (a[0], a[1], a[2]);
            if fd != 1 && fd != 2 {
                return errno(LINUX_EBADF);
            }
            if !guest_range_ok(buf, count) {
                return errno(LINUX_EFAULT);
            }
            let n = unsafe { sys::write(fd as i32, buf as *const u8, count as usize) };
            if n < 0 {
                errno(sys::last_errno() as u64)
            } else {
                n as u64
            }
        }
        LINUX_SYS_WRITEV => {
            let (fd, iov, count) = (a[0], a[1], a[2]);
            if fd != 1 && fd != 2 {
                return errno(LINUX_EBADF);
            }
            if count > MAX_IOV_COUNT {
                return errno(LINUX_EINVAL);
            }
            let mut total = 0u64;
            for i in 0..count {
                let base = sys::read_u64((iov + IOVEC_SIZE * i) as usize);
                let len = sys::read_u64((iov + IOVEC_SIZE * i + 8) as usize);
                if !guest_range_ok(base, len) {
                    return errno(LINUX_EFAULT);
                }
                let n = unsafe { sys::write(fd as i32, base as *const u8, len as usize) };
                if n < 0 {
                    return errno(sys::last_errno() as u64);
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
        LINUX_SYS_GETUID | LINUX_SYS_GETEUID | LINUX_SYS_GETGID | LINUX_SYS_GETEGID => GUEST_UID,
        // brk(): hand out a lazily-mapped heap region and bump it. The bound is
        // measured from the heap base, not from the current break, or repeated
        // calls (which is what malloc does) would walk past the mapping.
        LINUX_SYS_BRK => {
            let base = GUEST_HEAP_BASE.load(Ordering::Relaxed);
            if base == 0 {
                let Ok(b) = sys::mmap_rw(GUEST_HEAP_SIZE) else {
                    return errno(LINUX_ENOSYS);
                };
                register_mapping(b, GUEST_HEAP_SIZE);
                GUEST_HEAP_BASE.store(b as u64, Ordering::Relaxed);
                GUEST_BRK.store(b as u64, Ordering::Relaxed);
                return b as u64;
            }
            let cur = GUEST_BRK.load(Ordering::Relaxed);
            let want = a[0];
            if want == 0 {
                return cur;
            }
            if want >= base && want <= base + GUEST_HEAP_SIZE as u64 {
                GUEST_BRK.store(want, Ordering::Relaxed);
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
                return errno(LINUX_EINVAL);
            }
            match sys::mmap_rw(len) {
                Ok(b) => {
                    register_mapping(b, len);
                    b as u64
                }
                Err(_) => errno(LINUX_ENOSYS),
            }
        }
        // HACK: no-ops. The guest's mappings are never unmapped or re-protected;
        // a guest that relies on either would be surprised.
        LINUX_SYS_MUNMAP | LINUX_SYS_MPROTECT => 0,
        // Single-threaded: no contention, so futex ops succeed immediately.
        LINUX_SYS_FUTEX => 0,
        LINUX_SYS_RT_SIGACTION | LINUX_SYS_RT_SIGPROCMASK | LINUX_SYS_SIGALTSTACK => 0,
        LINUX_SYS_CLOCK_GETTIME => {
            let ts = a[1] as usize;
            if !guest_range_ok(ts as u64, 16) {
                return errno(LINUX_EFAULT);
            }
            // Raw clock_gettime: SystemTime::now() is not async-signal-safe.
            if unsafe { sys::clock_gettime(sys::CLOCK_REALTIME, ts as *mut sys::Timespec) } != 0 {
                return errno(sys::last_errno() as u64);
            }
            0
        }
        LINUX_SYS_GETRANDOM => {
            let (buf, len) = (a[0], a[1]);
            if !guest_range_ok(buf, len) {
                return errno(LINUX_EFAULT);
            }
            // Deterministic on purpose: a guest must not think it got entropy.
            for i in 0..len {
                let b = ((i.wrapping_mul(GETRANDOM_HASH_MUL)) >> GETRANDOM_HASH_SHIFT) as u8;
                sys::copy_to(buf as usize + i as usize, &[b]);
            }
            len
        }
        // printf probes the tty with ioctl(TCGETS); report "not a tty".
        LINUX_SYS_IOCTL => errno(LINUX_ENOTTY),
        // No filesystem: report "not found" for path lookups.
        LINUX_SYS_READLINKAT => errno(LINUX_ENOENT),
        LINUX_SYS_FSTAT | LINUX_SYS_NEWFSTATAT => errno(LINUX_ENOENT),
        LINUX_SYS_GETCWD => {
            let (buf, len) = (a[0], a[1]);
            if len < 2 {
                return errno(LINUX_EINVAL);
            }
            if !guest_range_ok(buf, 2) {
                return errno(LINUX_EFAULT);
            }
            sys::copy_to(buf as usize, b"/\0");
            2 // Linux returns the length including the NUL
        }
        LINUX_SYS_UNAME => {
            let buf = a[0];
            let len = (UTSNAME_FIELDS * UTSNAME_FIELD_LEN) as u64;
            if !guest_range_ok(buf, len) {
                return errno(LINUX_EFAULT);
            }
            for i in 0..len as usize {
                sys::copy_to(buf as usize + i, &[0]);
            }
            sys::copy_to(buf as usize, b"Linux\0");
            sys::copy_to(buf as usize + UTSNAME_FIELD_LEN, b"cold\0");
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

// ---------------------------------------------------------------------------
// The initial process stack.
// ---------------------------------------------------------------------------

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
const AT_EXECFN: u64 = 31;

/// Build the initial process stack at the top of `stack_base..+STACK_SIZE` and
/// return the value SP should have at `e_entry` (16-byte aligned).
///
/// From the top down: the argv/envp/AT_RANDOM strings, then the pointer area
/// `[argc][argv..][NULL][envp..][NULL][auxv..][AT_NULL]`.
fn build_initial_stack(
    stack_base: usize,
    guest_args: &[String],
    env: &[(String, String)],
    phdr: u64,
    phnum: u64,
    entry: u64,
) -> Result<u64, String> {
    let env_strs: Vec<String> = env.iter().map(|(k, v)| format!("{k}={v}")).collect();
    let auxv_len = 12; // the tags below, plus AT_NULL
    let strings_len = guest_args.iter().map(|s| s.len() + 1).sum::<usize>()
        + env_strs.iter().map(|s| s.len() + 1).sum::<usize>()
        + AT_RANDOM_LEN;
    let ptrs_len = (1 + guest_args.len() + 1 + env_strs.len() + 1 + auxv_len * 2) * 8;
    let need = strings_len + ptrs_len + STACK_ALIGN;
    if need > STACK_SIZE {
        return Err(format!(
            "initial stack needs {need} bytes (argv + envp + auxv), STACK_SIZE is {STACK_SIZE}"
        ));
    }

    let top = stack_base as u64 + STACK_SIZE as u64;
    let mut str_area = top;
    let place_str = |s: &str, str_area: &mut u64| -> u64 {
        let bytes = s.as_bytes();
        *str_area -= bytes.len() as u64 + 1;
        sys::copy_to(*str_area as usize, bytes);
        sys::copy_to(*str_area as usize + bytes.len(), &[0]);
        *str_area
    };
    let argv: Vec<u64> = guest_args.iter().map(|a| place_str(a, &mut str_area)).collect();
    let envp: Vec<u64> = env_strs.iter().map(|e| place_str(e, &mut str_area)).collect();
    let random_ptr = place_str("\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10", &mut str_area);

    let auxv: [(u64, u64); 12] = [
        (AT_PHDR, phdr),
        (AT_PHENT, PHDR_SIZE as u64),
        (AT_PHNUM, phnum),
        (AT_PAGESZ, PAGE_SIZE),
        (AT_ENTRY, entry),
        (AT_UID, GUEST_UID),
        (AT_EUID, GUEST_UID),
        (AT_GID, GUEST_UID),
        (AT_EGID, GUEST_UID),
        (AT_SECURE, 0),
        (AT_RANDOM, random_ptr),
        (AT_EXECFN, argv[0]),
    ];

    let mut sp = str_area & !(STACK_ALIGN as u64 - 1);
    sp -= (1 + argv.len() + 1 + envp.len() + 1 + auxv.len() * 2 + 1) as u64 * 8;
    sp &= !(STACK_ALIGN as u64 - 1);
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
    put(AT_NULL, &mut w);
    put(0, &mut w);
    Ok(sp)
}

// ---------------------------------------------------------------------------
// PT_DYNAMIC.
// ---------------------------------------------------------------------------

struct DynInfo {
    needed: Vec<String>,
    symtab: u64,
    strtab: u64,
    rela: u64,
    relasz: u64,
    jmprel: u64,
    pltrelsz: u64,
    /// `DT_INIT`: a single initialiser function.
    init: u64,
    /// `DT_INIT_ARRAY` / `DT_INIT_ARRAYSZ`: an array of them.
    init_array: u64,
    init_arraysz: u64,
    /// `DT_HASH` (SysV) and `DT_GNU_HASH`, either of which gives the real
    /// dynsym count.
    hash: u64,
    gnu_hash: u64,
}

fn parse_dynamic(file: &[u8], phdrs: &[Phdr]) -> Result<Option<DynInfo>, String> {
    let Some(d) = phdrs.iter().find(|p| p.p_type == PT_DYNAMIC) else {
        return Ok(None);
    };
    let mut info = DynInfo {
        needed: Vec::new(),
        symtab: 0,
        strtab: 0,
        rela: 0,
        relasz: 0,
        jmprel: 0,
        pltrelsz: 0,
        init: 0,
        init_array: 0,
        init_arraysz: 0,
        hash: 0,
        gnu_hash: 0,
    };
    // DT_NEEDED holds a strtab offset, and DT_STRTAB may come later in the
    // table, so collect the offsets and resolve the names afterwards.
    let mut needed_offs = Vec::new();
    let mut r = Reader::at(file, d.offset as usize);
    loop {
        let tag = r.i64()?;
        let val = r.u64()?;
        match tag {
            DT_NULL => break,
            DT_NEEDED => needed_offs.push(val as u32),
            DT_SYMTAB => info.symtab = val,
            DT_STRTAB => info.strtab = val,
            DT_RELA => info.rela = val,
            DT_RELASZ => info.relasz = val,
            DT_JMPREL => info.jmprel = val,
            DT_PLTRELSZ => info.pltrelsz = val,
            DT_INIT => info.init = val,
            DT_INIT_ARRAY => info.init_array = val,
            DT_INIT_ARRAYSZ => info.init_arraysz = val,
            DT_HASH => info.hash = val,
            DT_GNU_HASH => info.gnu_hash = val,
            _ => {}
        }
    }
    if !needed_offs.is_empty() {
        let strtab = file
            .get(info.strtab as usize..)
            .ok_or("DT_STRTAB out of range")?;
        for off in needed_offs {
            info.needed.push(str_at(strtab, off)?);
        }
    }
    Ok(Some(info))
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
