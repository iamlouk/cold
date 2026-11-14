//! The loader: the kernel-side half of "how a program starts".
//!
//! Everything here writes through [`Mem`], which is the only thing that differs
//! between running a guest on the CPU and interpreting it: `HostMem` is the
//! process's own address space, `impl Mem for Memory` is the rv64 interpreter's
//! flat array. The pipeline is shared.
//!
//! 1. Parse the ELF and place the image: `alloc_code` for a PIE, `reserve` for
//!    an `ET_EXEC` (only the flat address space can honour a fixed address).
//!    Copy each `PT_LOAD`'s file bytes to `bias + p_vaddr`; BSS needs no copy
//!    because anonymous memory is already zero.
//! 2. Play ld.so for dynamic executables: load each `DT_NEEDED` from
//!    `--sysroot`, build the global symbol scope, apply RELA/JMPREL, then call
//!    the deferred `R_*_IRELATIVE` resolvers. `PT_INTERP` is skipped because we
//!    do its job.
//! 3. Lay every module's `PT_TLS` block out in one region and pick the thread
//!    pointer. A region is allocated even with no `PT_TLS`: libc reaches `errno`
//!    through the thread pointer at a negative offset.
//! 4. Build the guest stack (argc/argv/envp/auxv) and, on the native path,
//!    rewrite every `svc #0` to `brk #BRK_SYSCALL` and every `mrs tpidr_el0` to
//!    an `adrp` before sealing the executable segments RX.
//! 5. Jump to `e_entry` through a stub that installs `sp` and runs the
//!    initialisers, or hand the interpreter a pc and a stack pointer.
//!
//! Syscalls are emulated from a SIGTRAP handler on the native path and from the
//! interpreter's `ecall` hook on the flat one; both land in `translate`.
//!
//! Invariant: `bias = base - min_vaddr`, so the runtime address of link-time
//! vaddr `v` is `bias + v`. Every address computation goes through
//! `Image::addr` / `Image::entry` for that reason.

use std::collections::HashMap;
use std::ffi::c_void;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::aarch64;
use crate::arch::{Arch, ArchKind, DynKind};
use crate::elf::*;
use crate::mem::{HostMem, Mem};
use crate::sys;

#[cfg(feature = "rv64")]
use simrv64i::cpu::{EcallOutcome, SyscallHandler, CPU};
#[cfg(feature = "rv64")]
use simrv64i::insts::{Error as InterpError, REG_SP, REG_TP};
#[cfg(feature = "rv64")]
use simrv64i::{Memory, MEMORY_SIZE};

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
const LINUX_ENOMEM: u64 = 12;
const LINUX_EFAULT: u64 = 14;
const LINUX_EINVAL: u64 = 22;
const LINUX_ENOENT: u64 = 2;
const LINUX_ENOTTY: u64 = 25;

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
/// Room below the thread pointer for the parts of the TCB that live at negative
/// offsets. glibc's `__libc_init_first` reads `struct pthread` at `TP - 0x648`,
/// so a TP at the very base of its mapping faults — nondeterministically, since
/// it depends on what `mmap` put below. A whole ELF page, because `adrp`
/// reproduces the thread pointer at 4 KiB granularity.
const TCB_HEADROOM: u64 = PAGE_SIZE;
const STACK_ALIGN: usize = 16;
const AT_RANDOM_LEN: usize = 16;

const EXIT_UNSUPPORTED_SYSCALL: i32 = 127;
/// The guest executed a `brk` that is not one of our syscall traps.
const EXIT_GUEST_TRAP: i32 = 126;

/// The symbol a libc defines to run its own initialisers. musl and glibc both
/// call `.init_array` from here, so a guest that defines it does not need the
/// loader to do it — and would run them twice if the loader did.
const LIBC_START_MAIN: &str = "__libc_start_main";

/// Set by the loader before running: mirror COLD_DEBUG into a flag the signal
/// handler can read (getenv is not async-signal-safe).
static TRACE_SYSCALLS: AtomicBool = AtomicBool::new(false);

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
            // `vars()` panics on a non-UTF-8 entry, and the host environment is
            // not ours to validate; a lossy copy is better than a panic.
            std::env::vars_os()
                .map(|(k, v)| {
                    (
                        k.to_string_lossy().into_owned(),
                        v.to_string_lossy().into_owned(),
                    )
                })
                .collect()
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
    /// The name to report this image by, and the file it was parsed from.
    ///
    /// Both are `'static` because the loader's state lives in a `static` and
    /// every name and section body below is borrowed from them. See
    /// [`read_leaked`] for why that is a leak rather than a lifetime.
    name: &'static str,
    file: &'static [u8],
    ehdr: Ehdr,
    phdrs: Vec<Phdr>,
    bias: u64,
    dyninfo: Option<DynInfo>,
    /// The whole `.dynsym` table, parsed once. Relocation looks symbols up by
    /// index, so the table has to keep its original order and its undefined
    /// entries.
    dynsyms: Vec<DynSym>,
    /// `DT_VERSYM`/`DT_VERNEED`/`DT_VERDEF`. Empty for an image that has none,
    /// which is every static binary and most hand-built libraries.
    versions: Versions,
    tls: Option<TlsSeg>,
    /// The `struct link_map` cold built for this image, or 0. `dlopen` returns
    /// it as the handle and `dlsym`/`dlclose` take it back. It lives here
    /// rather than in a parallel `Vec` because `load_needed` appends images
    /// without appending handles, and two lists indexed by one index drift.
    map: u64,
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
    /// Parse, map and copy the `PT_LOAD`s. `bias = base - min_vaddr`, so the
    /// runtime address of link-time vaddr `v` is `bias + v`.
    fn load(
        name: &'static str,
        file: &'static [u8],
        arch: ArchKind,
        mem: &mut dyn Mem,
    ) -> Result<Image, String> {
        let ehdr = parse_ehdr(file).map_err(|e| format!("{name}: {e}"))?;
        if ehdr.machine != arch.machine() {
            return Err(format!(
                "{name}: e_machine {:#x} does not match --arch {}",
                ehdr.machine,
                arch.name()
            ));
        }
        let phdrs = parse_phdrs(file, ehdr.phoff, ehdr.phnum).map_err(|e| format!("{name}: {e}"))?;
        let loads: Vec<&Phdr> = phdrs.iter().filter(|p| p.p_type == PT_LOAD).collect();
        if loads.is_empty() {
            return Err(format!("{name}: no PT_LOAD segments"));
        }
        validate_loads(&loads, file.len() as u64).map_err(|e| format!("{name}: {e}"))?;
        let min_vaddr = loads.iter().map(|p| p.vaddr).min().unwrap();
        let span = loads.iter().map(|p| p.vaddr + p.memsz).max().unwrap() - min_vaddr;
        // The guest's page size, not the host's: on the interpreter path there
        // are no host pages at all, and the layout must not depend on them.
        let map_len = align_up(span, PAGE_SIZE) as usize;
        // A kernel maps an ET_EXEC at its link-time addresses and a PIE
        // wherever it likes. Only the flat address space can do the former.
        let base = if ehdr.e_type == ET_EXEC {
            mem.reserve(min_vaddr, map_len)?
        } else {
            mem.alloc_code(map_len)?
        };
        // On the host path `base` is a high mmap address, so this cannot
        // underflow; on the flat path it starts at MEMORY_BASE, so an image
        // linked above that would wrap.
        let bias = base.checked_sub(min_vaddr).ok_or_else(|| {
            format!("{name}: first PT_LOAD at {min_vaddr:#x} is above the base {base:#x}")
        })?;
        for p in &loads {
            let src = &file[p.offset as usize..(p.offset + p.filesz) as usize];
            mem.copy_to(bias + p.vaddr, src)?;
        }
        let dyninfo = parse_dynamic(file, &phdrs).map_err(|e| format!("{name}: {e}"))?;
        let mut img = Image {
            name,
            file,
            ehdr,
            phdrs,
            bias,
            dyninfo,
            dynsyms: Vec::new(),
            versions: Versions::default(),
            tls: None,
            map: 0,
        };
        img.dynsyms = img.parse_dynsyms()?;
        img.versions = img.parse_versions()?;
        Ok(img)
    }

    /// Runtime address of a link-time vaddr.
    fn addr(&self, vaddr: u64) -> u64 {
        self.bias + vaddr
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

    /// The lowest link-time vaddr any `PT_LOAD` covers.
    fn min_vaddr(&self) -> u64 {
        self.loads().map(|p| p.vaddr).min().unwrap_or(0)
    }

    /// How much address space the image spans, from `min_vaddr` to the end of
    /// the last segment.
    fn span(&self) -> u64 {
        self.loads().map(|p| p.vaddr + p.memsz).max().unwrap_or(0) - self.min_vaddr()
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
            let mut r = Reader::at(self.file, d.hash as usize);
            let _nbucket = r.u32()?;
            return Ok(r.u32()? as u64);
        }
        if d.gnu_hash == 0 {
            return Err(format!(
                "{}: no DT_HASH or DT_GNU_HASH, so the dynsym count is unknown",
                self.name
            ));
        }
        let mut r = Reader::at(self.file, d.gnu_hash as usize);
        let nbuckets = r.u32()? as u64;
        let symoffset = r.u32()? as u64;
        let bloom_size = r.u32()? as u64;
        let _bloom_shift = r.u32()?;
        // Skip the bloom filter, then read the buckets.
        let buckets_at = d.gnu_hash + 16 + bloom_size * 8;
        let mut max_sym = 0u64;
        for i in 0..nbuckets {
            let mut b = Reader::at(self.file, (buckets_at + i * 4) as usize);
            max_sym = max_sym.max(b.u32()? as u64);
        }
        if max_sym < symoffset {
            return Ok(symoffset);
        }
        // Walk the chain of the highest bucket until its terminator bit is set.
        let chains_at = buckets_at + nbuckets * 4;
        let mut i = max_sym - symoffset;
        loop {
            let mut c = Reader::at(self.file, (chains_at + i * 4) as usize);
            if c.u32()? & 1 != 0 {
                return Ok(symoffset + i + 1);
            }
            i += 1;
        }
    }

    /// The `.dynsym` table, in file order.
    fn dynsyms(&self) -> &[DynSym] {
        &self.dynsyms
    }

    /// Whether this image carries a libc that runs its own initialisers.
    ///
    /// `.dynsym` first, because a static-PIE keeps its symbols there; then
    /// `.symtab`, which is the only table a plain static executable has. This
    /// is the one place the loader reads `.symtab` — it needs no other symbol
    /// information, since relocation goes through `.dynsym`.
    fn defines_libc_start_main(&self) -> Result<bool, String> {
        if self.dynsyms.iter().any(|s| s.defined && s.name == LIBC_START_MAIN) {
            return Ok(true);
        }
        let shdrs = parse_shdrs(self.file, self.ehdr.shoff, self.ehdr.shnum)?;
        let syms = parse_symtab(self.file, &shdrs)?;
        Ok(syms.iter().any(|s| s.shndx != SHN_UNDEF && s.name == LIBC_START_MAIN))
    }

    /// Parse `.dynsym` once, at load time.
    fn parse_dynsyms(&self) -> Result<Vec<DynSym>, String> {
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
            let mut r = Reader::at(self.file, (d.symtab + i * SYM_SIZE as u64) as usize);
            let name_off = r.u32()?;
            let info = r.u8()?;
            let _other = r.u8()?;
            let shndx = r.u16()?;
            let value = r.u64()?;
            let size = r.u64()?;
            out.push(DynSym {
                name: str_at(strtab, name_off)?,
                value,
                size,
                stype: info & 0xf,
                bind: info >> 4,
                defined: shndx != SHN_UNDEF,
            });
            i += 1;
        }
        Ok(out)
    }

    /// Parse `DT_VERSYM`, `DT_VERNEED` and `DT_VERDEF`.
    ///
    /// All three are chains of variable-length records linked by byte offsets
    /// relative to the start of the chain, not to the start of the file, so each
    /// step has to carry the running offset forward.
    fn parse_versions(&self) -> Result<Versions, String> {
        let mut v = Versions::default();
        let Some(d) = &self.dyninfo else {
            return Ok(v);
        };
        if d.versym == 0 {
            return Ok(v);
        }
        let strtab = self
            .file
            .get(d.strtab as usize..)
            .ok_or_else(|| format!("{}: DT_STRTAB out of range", self.name))?;
        for i in 0..self.dynsyms.len() {
            v.sym.push(Reader::at(self.file, d.versym as usize + i * 2).u16()?);
        }
        // Elf64_Verneed names one library and carries a chain of Elf64_Vernaux,
        // one per version wanted from it.
        let mut off = d.verneed;
        for _ in 0..d.verneednum {
            let mut r = Reader::at(self.file, off as usize);
            let _version = r.u16()?;
            let cnt = r.u16()?;
            let file_off = r.u32()?;
            let aux = r.u32()?;
            let next = r.u32()?;
            let file = str_at(strtab, file_off)?;
            let mut aoff = off + aux as u64;
            for _ in 0..cnt {
                let mut a = Reader::at(self.file, aoff as usize);
                let _hash = a.u32()?;
                let _flags = a.u16()?;
                let other = a.u16()?;
                let name_off = a.u32()?;
                let anext = a.u32()?;
                v.need.insert(other, (file, str_at(strtab, name_off)?));
                if anext == 0 {
                    break;
                }
                aoff += anext as u64;
            }
            if next == 0 {
                break;
            }
            off += next as u64;
        }
        // Elf64_Verdef. The first Elf64_Verdaux in each is the version's own
        // name; any further ones are its parents, which cold does not need — a
        // reference names one version, not a lineage.
        let mut off = d.verdef;
        for _ in 0..d.verdefnum {
            let mut r = Reader::at(self.file, off as usize);
            let _version = r.u16()?;
            let _flags = r.u16()?;
            let ndx = r.u16()?;
            let _cnt = r.u16()?;
            let _hash = r.u32()?;
            let aux = r.u32()?;
            let next = r.u32()?;
            let name_off = Reader::at(self.file, (off + aux as u64) as usize).u32()?;
            v.def.insert(ndx, str_at(strtab, name_off)?);
            if next == 0 {
                break;
            }
            off += next as u64;
        }
        Ok(v)
    }

    /// The name of the ifunc whose resolver sits at `value`, if any.
    ///
    /// An `R_*_IRELATIVE` relocation carries no symbol index — the addend *is*
    /// the resolver's address — so the only way to name it is to find the
    /// `STT_GNU_IFUNC` symbol that points at the same place.
    fn ifunc_at(&self, value: u64) -> Option<&'static str> {
        self.dynsyms()
            .iter()
            .find(|s| s.stype == STT_GNU_IFUNC && s.value == value)
            .map(|s| s.name)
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

}

/// One defined dynamic symbol. `value` is an offset, not an address: for a TLS
/// symbol it is the offset inside the module's TLS block, which is why the
/// scope has to remember which image defined it.
struct DynSym {
    name: &'static str,
    value: u64,
    size: u64,
    stype: u8,
    bind: u8,
    /// `false` for `SHN_UNDEF`: the symbol is imported, not defined here.
    defined: bool,
}

/// One image's symbol version tables.
///
/// Versioning lets a library change a symbol's ABI without breaking binaries
/// linked against the old one: `memcpy@GLIBC_2.2.5` and `memcpy@@GLIBC_2.14` are
/// two entries in the same `.dynsym`, told apart only by the index in
/// `DT_VERSYM`. A loader that matches on name alone picks whichever entry comes
/// first in the table, which is right only by accident.
///
/// The index space is shared between the two tables: 0 is local, 1 is the base
/// version, and everything from 2 up is either a definition (`DT_VERDEF`, what
/// this image provides) or a need (`DT_VERNEED`, what it wants from another
/// image). libc.so.6 uses 1..11 for its own definitions and 12..13 for what it
/// needs from ld.so — the ranges do not overlap, but they share the counter.
#[derive(Default)]
struct Versions {
    /// `DT_VERSYM`: one `u16` per `.dynsym` entry.
    sym: Vec<u16>,
    /// `DT_VERNEED`: index -> (the image it is wanted from, the version name).
    need: HashMap<u16, (&'static str, &'static str)>,
    /// `DT_VERDEF`: index -> the version name this image provides.
    def: HashMap<u16, &'static str>,
}

/// A `DT_VERSYM` entry is 15 bits of index plus a hidden flag.
const VERSYM_INDEX_MASK: u16 = 0x7fff;
/// Set on a definition that is not the default version — `foo@V1` rather than
/// `foo@@V2`. It answers only a reference that names it.
const VERSYM_HIDDEN: u16 = 0x8000;

impl Versions {
    /// The version index of `.dynsym` entry `si`. An image with no `DT_VERSYM`
    /// reads as index 0, "local", which is what an unversioned symbol is.
    fn index(&self, si: usize) -> u16 {
        self.sym.get(si).copied().unwrap_or(0) & VERSYM_INDEX_MASK
    }

    fn hidden(&self, si: usize) -> bool {
        self.sym.get(si).is_some_and(|v| v & VERSYM_HIDDEN != 0)
    }

    /// The version name a defined symbol carries, if any.
    fn defined_as(&self, si: usize) -> Option<&'static str> {
        self.def.get(&self.index(si)).copied()
    }

    /// The version an undefined symbol needs: the image it comes from and the
    /// version name.
    fn wanted(&self, si: usize) -> Option<(&'static str, &'static str)> {
        self.need.get(&self.index(si)).copied()
    }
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

/// Where `DT_NEEDED` libraries are looked up when the caller names no sysroot.
///
/// This is a *fixture* path, not a system one: cold has no `ld.so.cache`, so
/// the default points at the sysroots committed under `examples/`. It is
/// absolute, resolved at build time against the repo root, so that `cold run`
/// works from any directory — a relative default would silently fail to find
/// libc anywhere but the repo root.
///
/// The two arches have separate trees because a sysroot is a set of *Linux*
/// libraries: an aarch64 libc cannot satisfy an rv64 guest.
pub fn default_sysroot(arch: ArchKind) -> PathBuf {
    let tree = match arch {
        ArchKind::AArch64 => "sysroot",
        ArchKind::Riscv64 => "sysroot-riscv64",
    };
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("examples")
        .join(tree)
        .join("lib")
}

/// Where libraries are looked for.
///
/// ld.so has the same two concepts: `LD_LIBRARY_PATH` entries are searched as
/// given, while a sysroot is a prefix the standard subdirectories hang off.
/// cold has no `ld.so.cache`, so these are the only two sources, and the
/// explicit directories win — the caller named them for this run.
#[derive(Default)]
pub struct SearchPath {
    /// Searched as given, in order, before the root.
    pub dirs: Vec<PathBuf>,
    /// The sysroot prefix. `None` means the fixture default for whichever arch
    /// the guest turns out to be, which is only known after the header is read.
    pub root: Option<PathBuf>,
}

impl SearchPath {
    pub fn new(root: Option<PathBuf>, dirs: Vec<PathBuf>) -> SearchPath {
        SearchPath { dirs, root }
    }
}

/// Load `path`, and with `run` execute it.
///
/// `arch` may be `None`, in which case the ELF header decides — that is what
/// lets `cold run` work on either arch without being told which. A `Some` that
/// disagrees with `e_machine` is an error rather than a silent override: the
/// caller asked for something the file is not.
pub fn load(
    path: &Path,
    arch: Option<ArchKind>,
    run: bool,
    guest_args: &[String],
    search: &SearchPath,
    env: &EnvSpec,
) -> Result<LoadReport, String> {
    let file = read_leaked(path)?;
    let ehdr = parse_ehdr(file)?;
    let arch = match arch {
        Some(a) if a.machine() != ehdr.machine => {
            return Err(format!(
                "e_machine {:#x} does not match --arch {}",
                ehdr.machine,
                a.name()
            ))
        }
        Some(a) => a,
        None => ArchKind::from_machine(ehdr.machine).ok_or_else(|| {
            format!(
                "e_machine {:#x}: cold has no backend for it (aarch64 is {EM_AARCH64:#x}, \
                 riscv64 is {EM_RISCV:#x})",
                ehdr.machine
            )
        })?,
    };
    let root = search.root.clone().unwrap_or_else(|| default_sysroot(arch));
    // A natively executed guest must be position-independent: XNU rejects
    // MAP_JIT|MAP_FIXED, so the kernel has to choose the base address. The
    // interpreter has no such constraint — it places the image itself.
    if ehdr.e_type != ET_DYN && arch == ArchKind::AArch64 {
        return Err(format!(
            "e_type {}: only ET_DYN (position-independent) guests can run natively — \
             XNU rejects MAP_JIT|MAP_FIXED, so the kernel must choose the base address",
            ehdr.e_type
        ));
    }

    // The guest's address space. aarch64 runs natively, so the guest's memory
    // is the process's; rv64 has no execution engine on this host, so the
    // guest's memory is the interpreter's flat array.
    let mut host = HostMem;
    #[cfg(feature = "rv64")]
    let mut flat = (arch == ArchKind::Riscv64).then(|| Memory::with_size(MEMORY_SIZE));
    let mem: &mut dyn Mem = match arch {
        ArchKind::AArch64 => &mut host,
        #[cfg(feature = "rv64")]
        ArchKind::Riscv64 => flat.as_mut().expect("flat memory for rv64"),
        #[cfg(not(feature = "rv64"))]
        ArchKind::Riscv64 => {
            return Err("built without the rv64 feature: cannot run an rv64 guest".into())
        }
    };

    let mut images = vec![Image::load("<main>", file, arch, mem)?];
    load_needed(&mut images, 0..1, &search.dirs, &root, arch, mem)?;

    // TLS blocks come before relocation: a TP-relative relocation needs to know
    // where each block will sit.
    let a = arch.make();
    for img in &mut images {
        img.describe_tls(&*a)?;
    }
    let tp = setup_tls_region(&mut images, &*a, mem)?;

    let scope = Scope::build(&images);
    let mut relocs_skipped = Vec::new();
    let all = 0..images.len();
    let (mut relocs_applied, pending_ifunc) =
        relocate(&images, all.clone(), &scope, &*a, mem, &mut relocs_skipped)?;
    let (svc_patched, tp_patched) = patch_and_seal(&images, all.clone(), arch, tp, mem)?;
    // Only call the resolvers when we are actually going to run: they are guest
    // code, and `cold load` without --run must not execute anything.
    // An ifunc resolver is guest code, so only the native engine can call it.
    // It runs here rather than in the child because the child is forked later,
    // so under COLD_DEBUG=1 the crash dump is installed first: a faulting
    // resolver is then reported instead of taking the loader down silently.
    let ifuncs = if !run {
        0
    } else if arch == ArchKind::AArch64 {
        sys::install_crash_handlers()?;
        let n = apply_irelative(&pending_ifunc, mem)?;
        relocs_applied += n;
        n
    } else if pending_ifunc.is_empty() {
        0
    } else {
        // Dropping these silently would leave the resolver's own address in the
        // GOT slot, so the guest would call the resolver as if it were the
        // implementation. The flat path cannot call guest code from the loader.
        return Err(format!(
            "{}: {} ifunc relocation(s), but only the native engine can call a resolver",
            images[0].name,
            pending_ifunc.len()
        ));
    };
    let entry = images[0].entry();
    let inits = init_functions(&images, all, mem)?;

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
    verify.push(format!("entry instruction: {:#010x}", mem.read_u32(entry)?));
    let blocks: Vec<String> = images
        .iter()
        .filter_map(|i| i.tls.as_ref().map(|t| format!("{}+{:#x}", i.name, t.tp_offset)))
        .collect();
    verify.push(format!("TLS: tp={tp:#x} blocks {}", blocks.join(" ")));
    verify.push(format!("tp patched: {tp_patched}"));
    if !inits.run.is_empty() {
        // The flat path never runs them: a static guest's own libc runs its
        // DT_INIT_ARRAY, and a dynamic one would need the loader to play ld.so,
        // which cannot call guest code there. Say which, rather than reporting
        // initialisers that were not called.
        verify.push(match arch {
            ArchKind::AArch64 => format!("initialisers: {}", inits.run.len()),
            ArchKind::Riscv64 => {
                format!("initialisers: {} (not run on the flat path)", inits.run.len())
            }
        });
    }
    if inits.deferred > 0 {
        // Not a gap: the guest's own libc runs these from `__libc_start_main`,
        // and running them here as well would run them twice.
        verify.push(format!(
            "initialisers: {} left to the guest's libc",
            inits.deferred
        ));
    }
    if !pending_ifunc.is_empty() {
        // The names come from the IRELATIVE relocations, not from every
        // STT_GNU_IFUNC symbol: those are different sets, and only the former
        // are resolvers cold actually calls.
        let names: Vec<&str> = pending_ifunc
            .iter()
            .map(|(_, _, n)| *n)
            .filter(|n| !n.is_empty())
            .collect();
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

    // The report is built from the images, and running the guest hands them to
    // the runtime `dlopen` extends, so take what is needed first.
    let bias = images[0].bias;
    let segments = images[0].loads().count();

    if run {
        let (code, rtld_slots) = match arch {
            ArchKind::AArch64 => {
                let rt = Runtime {
                    global_len: images.len(),
                    global: scope,
                    images,
                    dirs: search.dirs.clone(),
                    root,
                    arch,
                    tp,
                    stack_top: 0,
                    rtld_global: 0,
                    error: None,
                    error_buf: 0,
                };
                run_guest(rt, entry, &inits.run, guest_args, env, mem)?
            }
            #[cfg(feature = "rv64")]
            ArchKind::Riscv64 => run_guest_interp(
                flat.take().expect("flat memory for rv64"),
                &images,
                &scope,
                entry,
                tp,
                guest_args,
                env,
            )?,
            #[cfg(not(feature = "rv64"))]
            ArchKind::Riscv64 => unreachable!("rejected above"),
        };
        if rtld_slots > 0 {
            verify.push(format!("rtld: {rtld_slots} l_info slot(s) filled"));
        }
        verify.push(format!("guest exit code: {code}"));
    }

    Ok(LoadReport {
        arch,
        bias,
        entry,
        segments,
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

/// Read `path` and hand the bytes to the loader for the rest of the process.
///
/// An `Image` borrows its names and section bodies from the file it was parsed
/// out of, and the loader's state lives in a `static Mutex<Option<Runtime>>`, so
/// that borrow has to be `'static`. Leaking is the honest answer rather than a
/// workaround: the loader never unmaps anything either, so a library's file
/// bytes are already resident for the process's lifetime, and a `dlopen`ed
/// library's are too.
fn read_leaked(path: &Path) -> Result<&'static [u8], String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(Box::leak(bytes.into_boxed_slice()))
}

/// The same for a name that came from the guest, which is a `String` built out
/// of guest memory and so has no lifetime the loader could borrow.
fn leak_str(s: &str) -> &'static str {
    Box::leak(s.to_string().into_boxed_str())
}

fn find_library(dirs: &[PathBuf], root: &Path, name: &str) -> Result<PathBuf, String> {
    let mut tried = Vec::new();
    for dir in dirs {
        let path = dir.join(name);
        if path.is_file() {
            return Ok(path);
        }
        tried.push(path.display().to_string());
    }
    for sub in SYSROOT_SUBDIRS {
        let path = root.join(sub).join(name);
        if path.is_file() {
            return Ok(path);
        }
        tried.push(path.display().to_string());
    }
    Err(format!("{name}: not found (tried {})", tried.join(", ")))
}

/// Load each `DT_NEEDED` library of the images in `group` from the sysroot,
/// breadth-first, appending to `images`.
fn load_needed(
    images: &mut Vec<Image>,
    group: Range<usize>,
    dirs: &[PathBuf],
    root: &Path,
    arch: ArchKind,
    mem: &mut dyn Mem,
) -> Result<(), String> {
    // Breadth-first, like ld.so: `Scope::build` keeps the first definition, so
    // the order libraries are loaded in decides which one wins a clash.
    let mut queue: std::collections::VecDeque<&'static str> = images[group]
        .iter()
        .filter_map(|i| i.dyninfo.as_ref())
        .flat_map(|d| d.needed.iter().copied())
        .collect();
    while let Some(lib) = queue.pop_front() {
        if find_image(images, lib).is_some() {
            continue;
        }
        let path = find_library(dirs, root, lib)?;
        let img = Image::load(lib, read_leaked(&path)?, arch, mem)?;
        if let Some(d) = &img.dyninfo {
            for n in &d.needed {
                if find_image(images, n).is_none() && !queue.contains(n) {
                    queue.push_back(n);
                }
            }
        }
        images.push(img);
    }
    Ok(())
}

/// The global symbol scope: every defined dynsym across all images.
///
/// A symbol is stored as the index of the image that defines it plus its index
/// in that image's `.dynsym`, not as a finished address: a TLS symbol's
/// `st_value` is an offset inside that image's TLS block, so only the owner
/// knows how to turn it into a number.
///
/// A name can have several definitions — that is the whole point of symbol
/// versioning — so each name keeps every candidate in precedence order and
/// [`Scope::lookup`] picks between them by version.
///
/// Precedence is ld.so's: a strong definition beats a weak one, and between two
/// definitions of the same strength the first image wins (main, then libraries
/// in load order).
struct Scope {
    syms: HashMap<&'static str, Vec<(usize, usize)>>,
}

impl Scope {
    fn build(images: &[Image]) -> Scope {
        Scope::build_over(images, 0..images.len())
    }

    /// A scope over a subset of the images, in the order given.
    ///
    /// `dlopen` needs this: a library opened with `RTLD_LOCAL` is searched
    /// before the global scope but never added to it, so its relocation scope is
    /// its own dependency closure followed by the images the guest started with.
    /// Precedence is the order of `order`, so the caller decides which
    /// definition wins.
    fn build_over(images: &[Image], order: impl Iterator<Item = usize>) -> Scope {
        let mut syms: HashMap<&'static str, Vec<(usize, usize)>> = HashMap::new();
        for idx in order {
            let img = &images[idx];
            for (si, sym) in img.dynsyms().iter().enumerate() {
                // An unnamed symbol is a section symbol (`st_name` 0). It has no
                // name to be looked up by, and inserting it under "" would make
                // it answer for the null symbol index. A local symbol is not in
                // the global scope at all.
                if !sym.defined || sym.bind == STB_LOCAL || sym.name.is_empty() {
                    continue;
                }
                let cands = syms.entry(sym.name).or_default();
                if sym.bind == STB_WEAK {
                    cands.push((idx, si));
                } else {
                    // Ahead of the first weak definition, so strong ones keep
                    // their relative order among themselves.
                    let at = cands
                        .iter()
                        .position(|&(oi, osi)| images[oi].dynsyms()[osi].bind == STB_WEAK)
                        .unwrap_or(cands.len());
                    cands.insert(at, (idx, si));
                }
            }
        }
        Scope { syms }
    }

    /// Resolve `name` as seen from image `from`, which wants `version` if any.
    ///
    /// `from` is `None` when the reference is cold's own — the handful of
    /// well-known symbols it looks up to build `_rtld_global` — and no image is
    /// then entitled to the same-image exemption below.
    ///
    /// The rules are ld.so's, and the asymmetry between them is the point:
    ///
    /// - A versioned reference takes the definition that names that version, or
    ///   else an unversioned one. That fallback is what lets a binary linked
    ///   against a versioned library still run against an older unversioned one.
    /// - An unversioned reference takes the first definition that is not
    ///   hidden. The default version (`foo@@V2`) is not hidden, so it answers;
    ///   a non-default one (`foo@V1`) is, so it does not.
    /// - Hidden means "not offered to *other* images", not "invisible". libc
    ///   exports `_res` only as the hidden `_res@GLIBC_2.17`, and still
    ///   relocates against it from inside itself.
    ///
    /// A versioned definition is never a fallback for a versioned reference: it
    /// means the library changed the ABI, and answering with it would be the
    /// silent wrong answer versioning exists to prevent.
    fn lookup(
        &self,
        images: &[Image],
        from: Option<usize>,
        name: &str,
        version: Option<&str>,
    ) -> Option<(usize, usize)> {
        let cands = self.syms.get(name)?;
        let offered = |&(oi, osi): &(usize, usize)| {
            Some(oi) == from || !images[oi].versions.hidden(osi)
        };
        match version {
            Some(want) => cands
                .iter()
                .copied()
                .find(|&(oi, osi)| images[oi].versions.defined_as(osi) == Some(want))
                .or_else(|| {
                    cands
                        .iter()
                        .copied()
                        .find(|&(oi, osi)| images[oi].versions.defined_as(osi).is_none())
                }),
            None => cands.iter().copied().find(offered),
        }
    }
}

/// A deferred IRELATIVE relocation: where the result goes, the resolver to call,
/// and the symbol name (only for the trace output).
type PendingIfunc = (u64, u64, &'static str);

/// Apply RELA + JMPREL for the images in `group`, returning the count and the
/// IRELATIVE (ifunc) relocations that still need a resolver call.
///
/// IRELATIVE cannot be applied here: its addend is a *function to call*, and the
/// call has to wait until every other relocation is done (a resolver may read
/// relocated data) and until the `svc` rewrite is in place (a resolver is guest
/// code and may syscall). `apply_irelative` does it afterwards.
///
/// `group` is a range because `dlopen` relocates only what it just loaded, and
/// the images it loads are appended to the end of the list.
fn relocate(
    images: &[Image],
    group: Range<usize>,
    scope: &Scope,
    a: &dyn Arch,
    mem: &mut dyn Mem,
    skipped: &mut Vec<u32>,
) -> Result<(usize, Vec<PendingIfunc>), String> {
    let mut irel = Vec::new();
    let mut applied = 0;
    // Libraries first, then main: both see the full scope.
    for idx in group.rev() {
        let img = &images[idx];
        let Some(d) = &img.dyninfo else { continue };
        for (off, size) in [(d.rela, d.relasz), (d.jmprel, d.pltrelsz)] {
            if off != 0 && size != 0 {
                applied +=
                    apply_rela_table(images, idx, off, size, scope, a, mem, &mut irel, skipped)?;
            }
        }
        if d.relr != 0 && d.relrsz != 0 {
            applied += apply_relr_table(images, idx, d.relr, d.relrsz, mem)?;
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
fn apply_irelative(pending: &[PendingIfunc], mem: &mut dyn Mem) -> Result<usize, String> {
    if pending.is_empty() {
        return Ok(0);
    }
    // A resolver is guest code: it may execute `svc`, so the trap handler has to
    // be live before the first call.
    sys::install_trap_handler(trap_handler)?;
    for (target, resolver, _) in pending {
        let f: extern "C" fn() -> u64 = unsafe { std::mem::transmute(*resolver as usize) };
        let addr = f();
        if addr == 0 {
            return Err(format!(
                "ifunc resolver at {resolver:#x} returned 0; the guest's resolver is broken"
            ));
        }
        mem.write_u64(*target, addr)?;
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
    mem: &mut dyn Mem,
    irelative_out: &mut Vec<PendingIfunc>,
    skipped: &mut Vec<u32>,
) -> Result<usize, String> {
    let img = &images[img_idx];
    let mut n = 0;
    let mut r = Reader::at(img.file, rela_off as usize);
    while (r.pos() as u64) < rela_off + rela_sz {
        let offset = r.u64()?;
        let info = r.u64()?;
        let addend = r.i64()?;
        let rtype = (info & 0xffff_ffff) as u32;
        let sym_idx = (info >> 32) as u32;
        // A relocation target outside the image would be a wild write. The
        // offset is a link-time vaddr, so it is bounded by the image's vaddr
        // range, not by its span.
        if offset < img.min_vaddr() || offset >= img.min_vaddr() + img.span() {
            return Err(format!(
                "{}: relocation target {offset:#x} is outside the image ({:#x}..{:#x})",
                img.name,
                img.min_vaddr(),
                img.min_vaddr() + img.span()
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
            // The version this image asked for, if it asked for one. A
            // reference to a versioned library names it in DT_VERNEED; a
            // reference to an unversioned one has no entry and gets None.
            let want = img.versions.wanted(sym_idx as usize).map(|(_, v)| v);
            match scope.lookup(images, Some(img_idx), name, want) {
                Some((owner, si)) => {
                    let s = &images[owner].dynsyms()[si];
                    Some((owner, s.value, s.size))
                }
                // Weak undefined symbols resolve to 0 (ELF rule).
                None if bind == STB_WEAK => Some((usize::MAX, 0, 0)),
                // Name the version when there was one: "unresolved symbol
                // 'foo'" is misleading when `foo` exists but not at the
                // version this image was linked against.
                None => {
                    let what = match want {
                        Some(v) => format!("{name}@{v}"),
                        None => name.to_string(),
                    };
                    return Err(format!("{}: unresolved symbol '{what}'", img.name));
                }
            }
        };
        match kind {
            DynKind::Relative => mem.write_u64(target, img.bias.wrapping_add(addend as u64))?,
            DynKind::Sym => {
                let (owner, value, _) = sym.unwrap();
                let base = if owner == usize::MAX { 0 } else { images[owner].bias };
                mem.write_u64(target, base.wrapping_add(value).wrapping_add(addend as u64))?;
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
                    images[owner].bias + value
                };
                let bytes = mem.bytes_mut(src, size as usize)?.to_vec();
                mem.copy_to(target, &bytes)?;
            }
            // TP-relative: where the owner's block sits, plus the symbol's
            // offset inside it. This is the number the linker would have baked
            // into an instruction had the symbol been local.
            DynKind::TlsTprel => {
                let (owner, value, _) = sym.unwrap();
                let at = if owner == usize::MAX {
                    0
                } else {
                    images[owner].tls.as_ref().map_or(0, |t| t.tp_offset)
                };
                mem.write_u64(target, at.wrapping_add(value).wrapping_add(addend as u64))?;
            }
            // Offset inside the module's block, no TP involved.
            DynKind::TlsDtprel => {
                let (_, value, _) = sym.unwrap();
                mem.write_u64(target, value.wrapping_add(addend as u64))?;
            }
            // One module, so every TLS symbol belongs to module 1.
            DynKind::TlsDtpmod => mem.write_u64(target, 1)?,
            DynKind::Irelative => {
                let name = img.ifunc_at(addend as u64).unwrap_or_default();
                irelative_out.push((target, img.bias + addend as u64, name));
            }
            // Not applied, so not counted: the report is the teaching output,
            // and a guest with an unimplemented relocation type must not look
            // fully relocated.
            DynKind::Unsupported(t) => {
                skipped.push(t);
                continue;
            }
        }
        n += 1;
    }
    Ok(n)
}

/// (name, bind) of a dynsym entry.
fn sym_name_bind(img: &Image, sym_idx: u32) -> Result<(&str, u8), String> {
    let sym = img
        .dynsyms()
        .get(sym_idx as usize)
        .ok_or_else(|| format!("{}: dynsym index {sym_idx} is out of range", img.name))?;
    Ok((sym.name, sym.bind))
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
///
/// A region is allocated even when no module has a `PT_TLS`. A Linux process
/// always has a thread pointer, and libc reaches `errno` through it at a
/// *negative* offset (`__errno_location` is `TP - 0xa4` in musl): with `TP = 0`
/// a guest that never touches TLS still faults on its first failed syscall.
fn setup_tls_region(images: &mut [Image], a: &dyn Arch, mem: &mut dyn Mem) -> Result<u64, String> {
    // The TCB lives at TP itself, so the first block that is packed (rather
    // than placed at its own gap) starts after it.
    let mut cursor = a.tls_tcb_size();
    for (idx, img) in images.iter_mut().enumerate() {
        let Some(tls) = &mut img.tls else { continue };
        tls.tp_offset = if idx == 0 {
            tls.gap
        } else {
            cursor + (tls.gap.wrapping_sub(cursor) & (tls.align - 1))
        };
        cursor = tls.tp_offset + tls.memsz;
    }
    // `TCB_HEADROOM` is the space below TP that `errno` and the pthread struct
    // live in; the page above TP is always mapped so that a guest with no
    // `PT_TLS` still has somewhere to put its thread pointer.
    let len = (TCB_HEADROOM + align_up(cursor, PAGE_SIZE).max(PAGE_SIZE)) as usize;
    let base = mem.alloc(len)? + TCB_HEADROOM;
    for img in images.iter() {
        let Some(tls) = &img.tls else { continue };
        let src = &img.file[tls.offset as usize..(tls.offset + tls.filesz) as usize];
        mem.copy_to(base + tls.tp_offset, src)?;
    }
    // `TP[0]` points back at TP and `TP[8]` is the dynamic thread vector. A
    // local-exec guest never reads them, but `__tls_get_addr` does, and a NULL
    // DTV there is a fault rather than a wrong answer.
    if a.tls_tcb_size() > 0 {
        mem.write_u64(base, base)?;
        mem.write_u64(base + 8, 0)?;
    }
    Ok(base)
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
    /// `l_next` / `l_prev`: the namespace's doubly-linked list of maps. `dlopen`
    /// appends to it, so `_dl_ns[0]` describes what is actually loaded.
    pub const L_NEXT: u64 = 0x18;
    pub const L_PREV: u64 = 0x20;
    pub const L_REAL: u64 = 0x28;
    pub const L_NS: u64 = 0x30;
    /// `l_info[]`: one `ElfW(Dyn) *` per `DT_*` tag, indexed by tag. The count is
    /// `DT_NUM + DT_THISPROCNUM + DT_VERSIONTAGNUM + DT_EXTRANUM + DT_VALNUM +
    /// DT_ADDRNUM` = 35 + 0 + 16 + 3 + 12 + 11.
    ///
    /// TODO: glibc does not index the high tags by their raw value — it remaps
    /// them through `DT_VERSIONTAGIDX`/`DT_EXTRATAGIDX`/`DT_VALTAGIDX`/
    /// `DT_ADDRTAGIDX`, so `DT_VERSYM` (0x6ffffff0) lands at index 77-16, not at
    /// 1879048176. cold only fills the low tags, which is enough for
    /// `__libc_start_main`; the remapped ones are read by
    /// `_dl_check_map_versions`, which cold never reaches. Filling them needs
    /// the remap, and a consumer — cold reads the version tables itself (see
    /// [`Versions`]), so the only thing left that would want them is glibc's own
    /// version check, which is exactly the code cold replaces.
    pub const L_INFO: u64 = 0x40;
    pub const L_INFO_COUNT: i64 = 77;
    pub const L_PHDR: u64 = 0x2a8;
    pub const L_ENTRY: u64 = 0x2b0;
    pub const L_PHNUM: u64 = 0x2b8;
    /// The name string, placed after the map in the same page.
    pub const NAME: u64 = 0x300;
    pub const SIZE: usize = 0x400;
}

/// `_rtld_global`'s first namespace, `_dl_ns[0]` — the only one cold fills in.
/// Same provenance as [`linkmap`]: glibc 2.36 aarch64, read off the code that
/// dereferences it.
mod rtld {
    /// `_dl_ns[0]._ns_loaded`: the main image's `struct link_map`.
    pub const NS0_LOADED: u64 = 0x00;
    /// `_dl_ns[0]._ns_nloaded`: how many objects that namespace holds.
    pub const NS0_NLOADED: u64 = 0x08;
}

/// A symbol's runtime address, if the scope defines it.
fn sym_addr(images: &[Image], scope: &Scope, name: &str) -> Option<u64> {
    scope
        .lookup(images, None, name, None)
        .map(|(owner, si)| images[owner].bias + images[owner].dynsyms()[si].value)
}

/// Build one image's `struct link_map` and return its address, plus how many
/// `l_info` slots were filled.
///
/// glibc reaches an image's dynamic section through its map: `l_info[tag]`
/// points at the `Elf64_Dyn` entry carrying that tag, which is how
/// `__libc_start_main` finds `DT_INIT` without re-reading the file. Only the
/// fields glibc's startup path and `dlopen` touch are filled in; everything else
/// stays zero, which reads as "no such entry" for the `l_info` slots and
/// "nothing loaded" for the lists.
fn build_link_map(img: &Image, mem: &mut dyn Mem) -> Result<(u64, usize), String> {
    let Some(dynamic) = img.phdrs.iter().find(|p| p.p_type == PT_DYNAMIC) else {
        return Ok((0, 0));
    };
    let map = mem.alloc(linkmap::SIZE)?;

    mem.write_u64(map + linkmap::L_ADDR, img.bias)?;
    mem.write_u64(map + linkmap::L_LD, img.bias + dynamic.vaddr)?;
    mem.write_u64(map + linkmap::L_REAL, map)?;
    mem.write_u64(map + linkmap::L_NS, 0)?;
    mem.write_u64(map + linkmap::L_ENTRY, img.entry())?;
    if let Some(phdr) = img.phdrs.iter().find(|p| p.p_type == PT_PHDR) {
        mem.write_u64(map + linkmap::L_PHDR, img.bias + phdr.vaddr)?;
    }
    mem.write_u16(map + linkmap::L_PHNUM, img.phdrs.len() as u16)?;

    let name_at = map + linkmap::NAME;
    mem.copy_to(name_at, img.name.as_bytes())?;
    mem.write_u8(name_at + img.name.len() as u64, 0)?;
    mem.write_u64(map + linkmap::L_NAME, name_at)?;

    let dyn_at = img.bias + dynamic.vaddr;
    let mut slots = 0;
    for i in 0..(dynamic.filesz / 16) {
        let entry = dyn_at + i * 16;
        let tag = mem.read_u64(entry)? as i64;
        if tag == DT_NULL {
            break;
        }
        if (0..linkmap::L_INFO_COUNT).contains(&tag) {
            mem.write_u64(map + linkmap::L_INFO + tag as u64 * 8, entry)?;
            slots += 1;
        }
    }
    Ok((map, slots))
}

/// What `setup_rtld_global` built, so `dlopen` can extend it later.
struct RtldGlobal {
    /// `_rtld_global`'s address, or 0 for a guest with no ld.so.
    addr: u64,
    /// The main image's `struct link_map`, or 0.
    main_map: u64,
    /// How many `l_info` slots were filled.
    slots: usize,
}

/// Build the main image's `struct link_map` and install it in ld.so's
/// `_rtld_global`, so glibc's `__libc_start_main` can find the image.
///
/// `stack_top` is the initial `sp`: glibc reads it back through
/// `__libc_stack_end`, and derives `_dl_argv` from it.
fn setup_rtld_global(
    images: &[Image],
    scope: &Scope,
    stack_top: u64,
    mem: &mut dyn Mem,
) -> Result<RtldGlobal, String> {
    let none = RtldGlobal { addr: 0, main_map: 0, slots: 0 };
    let Some(rtld_global) = sym_addr(images, scope, "_rtld_global") else {
        return Ok(none);
    };
    let (map, slots) = build_link_map(&images[0], mem)?;
    if map == 0 {
        return Ok(none);
    }

    // `_dl_ns[0]`: the base namespace, holding just the main image. `_dl_nns`
    // stays zero, so `_dl_fini` walks nothing — cold runs the initialisers
    // itself and registers no finaliser.
    mem.write_u64(rtld_global + rtld::NS0_LOADED, map)?;
    mem.write_u32(rtld_global + rtld::NS0_NLOADED, 1)?;

    // The rest of what libc imports from ld.so. `__libc_enable_secure` is 0
    // because nothing here is setuid; the two guards stay 0, which is a valid
    // (if uninteresting) canary.
    if let Some(p) = sym_addr(images, scope, "__libc_stack_end") {
        mem.write_u64(p, stack_top)?;
    }
    if let Some(p) = sym_addr(images, scope, "_dl_argv") {
        mem.write_u64(p, stack_top + 8)?;
    }
    if let Some(p) = sym_addr(images, scope, "__libc_enable_secure") {
        mem.write_u32(p, 0)?;
    }
    Ok(RtldGlobal { addr: rtld_global, main_map: map, slots })
}

// ---------------------------------------------------------------------------
// dlopen: the guest asking for a library after it has started.
// ---------------------------------------------------------------------------

/// `struct dlfcn_hook`: the table libc's `dlopen`/`dlsym`/`dlclose`/`dlerror`
/// call through.
///
/// libc's versions are thin wrappers. Each loads `_rtld_global_ro._dlfcn_hook`
/// and tail-calls one entry of it, and falls back to "dynamic loading not
/// supported" when the field is NULL. ld.so's `_dl_start` fills the field in;
/// cold replaces ld.so's startup, so it fills it in itself.
///
/// The offsets are libc's, read off the code that indexes the table: `dlopen`
/// loads `[hook]`, `dlclose` `[hook+8]`, `dlsym` `[hook+0x10]`, `dlvsym`
/// `[hook+0x18]`, `dlerror` `[hook+0x20]`, `dladdr` `[hook+0x28]`, `dladdr1`
/// `[hook+0x30]`, `dlinfo` `[hook+0x38]`, `dlmopen` `[hook+0x40]`.
mod dlfcn {
    /// `_rtld_global_ro._dlfcn_hook`, glibc 2.36 aarch64. The struct is 0x2a0
    /// bytes and this is one of its last pointers.
    pub const HOOK_IN_RTLD_GLOBAL_RO: u64 = 0x288;
    /// One pointer per entry.
    pub const ENTRIES: usize = 9;
}

/// One entry of `struct dlfcn_hook`, in the order libc indexes it. The stub for
/// entry `i` is `brk #(BRK_LOADER + i)`, so the trap immediate *is* the index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
enum DlCall {
    Open = 0,
    Close,
    Sym,
    VSym,
    Error,
    Addr,
    Addr1,
    Info,
    MOpen,
}

impl DlCall {
    const ALL: [DlCall; dlfcn::ENTRIES] = [
        DlCall::Open,
        DlCall::Close,
        DlCall::Sym,
        DlCall::VSym,
        DlCall::Error,
        DlCall::Addr,
        DlCall::Addr1,
        DlCall::Info,
        DlCall::MOpen,
    ];

    fn imm(self) -> u16 {
        aarch64::BRK_LOADER + self as u16
    }

    fn from_imm(imm: u16) -> Option<DlCall> {
        DlCall::ALL.get(imm.checked_sub(aarch64::BRK_LOADER)? as usize).copied()
    }
}

/// `dlsym`'s two pseudo-handles: the global scope, and everything loaded after
/// the caller.
const RTLD_DEFAULT: u64 = 0;
const RTLD_NEXT: u64 = u64::MAX;
/// `RTLD_GLOBAL` and `RTLD_NOLOAD`, the two mode bits cold refuses.
const RTLD_GLOBAL: i32 = 0x100;
const RTLD_NOLOAD: i32 = 0x4;

/// A guest string is bounded: the guest owns the pointer, so a missing
/// terminator has to be an error rather than a walk off the mapping.
const MAX_GUEST_STRING: u64 = 4096;
/// The one buffer `dlerror` copies into. A capacity choice, not a safety
/// bound: a message longer than this is truncated.
const DLERROR_BUF_LEN: u64 = 4096;

/// What the loader needs while the guest runs.
///
/// `dlopen` extends the image list and builds new symbol scopes after the guest
/// has started, so none of this can stay a local in `load()`. It sits behind a
/// mutex because the trap handler is the only way in: the guest calls a stub,
/// the stub traps, and the handler runs the loader on the guest's behalf.
///
/// The lock is never held while guest code runs (a resolver, an initialiser):
/// that code may itself call `dlopen`, and the handler would deadlock on a lock
/// it already holds.
struct Runtime {
    images: Vec<Image>,
    /// The global scope: the images the guest started with. `RTLD_LOCAL` means
    /// a `dlopen` never adds to it, so it is built once and never changes.
    global: Scope,
    /// How many images the guest started with; the rest were `dlopen`ed.
    global_len: usize,
    dirs: Vec<PathBuf>,
    root: PathBuf,
    arch: ArchKind,
    tp: u64,
    /// The initial `sp`, so an initialiser can be called with the same
    /// `(argc, argv, envp)` the entry stub passes.
    stack_top: u64,
    /// `_rtld_global`'s address, or 0 for a guest with no ld.so.
    rtld_global: u64,
    /// The last `dlerror` message, cleared when the guest reads it.
    error: Option<String>,
    /// Where `dlerror` copies that message. One buffer, reused: the guest must
    /// not free it, and a fresh mapping per message would exhaust the mapping
    /// registry.
    error_buf: u64,
}

/// The parts of a `dlopen` that run guest code, and so happen after the lock is
/// released.
#[derive(Default)]
struct Pending {
    ifuncs: Vec<PendingIfunc>,
    inits: Vec<u64>,
}

/// The loader's state while the guest runs. `None` before it starts.
static RUNTIME: Mutex<Option<Runtime>> = Mutex::new(None);

/// The runtime, or `None` if no guest is running. A poisoned lock cannot happen
/// — the loader returns errors rather than panicking — but recovering beats
/// aborting inside a signal handler.
fn runtime() -> std::sync::MutexGuard<'static, Option<Runtime>> {
    RUNTIME.lock().unwrap_or_else(|e| e.into_inner())
}

/// Install cold's `struct dlfcn_hook` in ld.so's `_rtld_global_ro`.
///
/// The entries are stubs, not functions: the work a `dlopen` does — finding a
/// file, mapping it, relocating it — is the loader's, not the guest's, so each
/// stub traps back into the loader and the handler does the work. One page holds
/// both the stubs and the table that points at them, sealed RX: the table is a
/// constant once the guest starts.
///
/// Returns how many entries were installed, or 0 for a guest with no ld.so.
fn install_dlfcn_hook(images: &[Image], scope: &Scope, mem: &mut dyn Mem) -> Result<usize, String> {
    let Some(rtld_global_ro) = sym_addr(images, scope, "_rtld_global_ro") else {
        return Ok(0);
    };
    let stub_size = (aarch64::LOADER_STUB_WORDS * 4) as u64;
    let table_at = DlCall::ALL.len() as u64 * stub_size;
    let page = sys::host_page_size() as u64;
    if table_at + DlCall::ALL.len() as u64 * 8 > page {
        return Err(format!("the dlfcn hook does not fit in one host page ({page:#x})"));
    }
    let base = mem.alloc_code(page as usize)?;
    for (i, call) in DlCall::ALL.iter().enumerate() {
        let at = base + i as u64 * stub_size;
        let mut bytes = Vec::with_capacity(stub_size as usize);
        for w in aarch64::loader_stub(call.imm()) {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
        mem.copy_to(at, &bytes)?;
        mem.write_u64(base + table_at + i as u64 * 8, at)?;
    }
    mem.seal_exec(base, page)?;
    mem.write_u64(rtld_global_ro + dlfcn::HOOK_IN_RTLD_GLOBAL_RO, base + table_at)?;
    Ok(DlCall::ALL.len())
}

/// A NUL-terminated string in guest memory.
fn guest_str(mem: &dyn Mem, addr: u64) -> Result<String, String> {
    let mut out = Vec::new();
    for i in 0..MAX_GUEST_STRING {
        let b = mem.bytes(addr + i, 1)?[0];
        if b == 0 {
            return Ok(String::from_utf8_lossy(&out).into_owned());
        }
        out.push(b);
    }
    Err(format!("the string at {addr:#x} is longer than {MAX_GUEST_STRING} bytes"))
}

/// Record a `dlerror` message and return the value the call fails with.
fn fail(msg: String, value: u64) -> u64 {
    if let Some(rt) = runtime().as_mut() {
        rt.error = Some(msg);
    }
    value
}

/// Run one `dlfcn` hook call and return what the guest sees in x0.
fn dispatch(call: DlCall, args: &[u64; 6], mem: &mut dyn Mem) -> u64 {
    match call {
        DlCall::Open => dl_open(args[0], args[1] as i32, mem),
        DlCall::Sym => dl_sym(args[0], args[1], args[2], mem),
        DlCall::Close => dl_close(args[0]),
        DlCall::Error => dl_error(mem),
        // The rest are honest refusals rather than a NULL hook entry: a NULL
        // entry sends libc down its "dynamic loading not supported" path, which
        // reads ld.so state cold never built.
        DlCall::VSym => fail("dlvsym is not implemented".into(), 0),
        // "No object contains this address" is a real answer, not a failure.
        DlCall::Addr | DlCall::Addr1 => 0,
        DlCall::Info => fail("dlinfo is not implemented".into(), (-1i64) as u64),
        DlCall::MOpen => fail("dlmopen is not implemented".into(), 0),
    }
}

/// `dlopen(file, mode, caller)`: load `file` and return its handle.
fn dl_open(file: u64, mode: i32, mem: &mut dyn Mem) -> u64 {
    // `dlopen(NULL, ...)` names no library: it asks for a handle on everything
    // already loaded, which is the main image's — its scope is the global one.
    if file == 0 {
        // The guard has to be gone before `fail`, which locks `RUNTIME` again.
        let handle = runtime().as_ref().map(|rt| rt.images[0].map);
        return match handle {
            Some(h) => h,
            None => fail("dlopen: no guest is running".into(), 0),
        };
    }
    let name = match guest_str(mem, file) {
        Ok(n) => n,
        Err(e) => return fail(e, 0),
    };
    let loaded = {
        let mut guard = runtime();
        match guard.as_mut() {
            Some(rt) => rt.open(&name, mode, mem),
            None => Err("dlopen: no guest is running".into()),
        }
    };
    let (handle, pending) = match loaded {
        Ok(v) => v,
        Err(e) => return fail(e, 0),
    };
    // Guest code, with the lock released: a resolver or an initialiser may
    // itself call dlopen.
    if let Err(e) = run_pending(&pending, mem) {
        return fail(e, 0);
    }
    handle
}

/// `dlsym(handle, name, caller)`: the address of `name` in `handle`'s scope.
fn dl_sym(handle: u64, name: u64, caller: u64, mem: &mut dyn Mem) -> u64 {
    let name = match guest_str(mem, name) {
        Ok(n) => n,
        Err(e) => return fail(e, 0),
    };
    let found = {
        let guard = runtime();
        match guard.as_ref() {
            Some(rt) => rt.sym(handle, &name, caller),
            None => Err("dlsym: no guest is running".into()),
        }
    };
    match found {
        Ok(addr) => addr,
        Err(e) => fail(e, 0),
    }
}

/// `dlclose(handle)`: cold never unloads, so this only checks the handle.
///
/// Unloading means removing symbols other libraries may have bound to, which is
/// why real ld.so has `NODELETE` and per-object scope lists. cold takes the
/// `RTLD_NODELETE` answer for every library: the handle stays valid, the library
/// stays mapped, and the guest sees success.
fn dl_close(handle: u64) -> u64 {
    let checked = {
        let guard = runtime();
        match guard.as_ref() {
            Some(rt) => rt.image_of_handle(handle).map(|_| ()),
            None => Err("dlclose: no guest is running".into()),
        }
    };
    match checked {
        Ok(()) => 0,
        Err(e) => fail(e, (-1i64) as u64),
    }
}

/// `dlerror()`: the last message, once.
fn dl_error(mem: &mut dyn Mem) -> u64 {
    let mut guard = runtime();
    let Some(rt) = guard.as_mut() else { return 0 };
    if rt.error.is_none() {
        return 0;
    }
    if rt.error_buf == 0 {
        match mem.alloc(DLERROR_BUF_LEN as usize) {
            Ok(at) => rt.error_buf = at,
            // The message stays for the next call: losing it would leave the
            // guest with a failure and no explanation.
            Err(_) => return 0,
        }
    }
    let Some(msg) = rt.error.take() else { return 0 };
    let bytes = &msg.as_bytes()[..msg.len().min(DLERROR_BUF_LEN as usize - 1)];
    if mem.copy_to(rt.error_buf, bytes).is_err()
        || mem.write_u8(rt.error_buf + bytes.len() as u64, 0).is_err()
    {
        return 0;
    }
    rt.error_buf
}

/// Run the guest code a `dlopen` deferred: ifunc resolvers first (an initialiser
/// may call the resolved function), then the new images' initialisers.
fn run_pending(pending: &Pending, mem: &mut dyn Mem) -> Result<(), String> {
    apply_irelative(&pending.ifuncs, mem)?;
    if pending.inits.is_empty() {
        return Ok(());
    }
    let (argc, argv, envp) = {
        let guard = runtime();
        let Some(rt) = guard.as_ref() else { return Ok(()) };
        initial_stack_args(rt.stack_top, mem)?
    };
    for f in &pending.inits {
        let init: extern "C" fn(i32, *const *const u8, *const *const u8) =
            unsafe { std::mem::transmute(*f as usize) };
        init(argc, argv, envp);
    }
    Ok(())
}

/// `(argc, argv, envp)` as the initial stack holds them, which is what an
/// initialiser is called with.
fn initial_stack_args(
    stack_top: u64,
    mem: &dyn Mem,
) -> Result<(i32, *const *const u8, *const *const u8), String> {
    let argc = mem.read_u64(stack_top)? as i32;
    let argv = stack_top + 8;
    let envp = argv + 8 * (argc as u64 + 1);
    Ok((argc, argv as *const *const u8, envp as *const *const u8))
}

/// The image whose *basename* is `name`'s, which is how a `DT_NEEDED` string
/// names a library cold loaded from a path.
///
/// Basename, not suffix: `ends_with` would make `dlopen("plug.so")` match
/// `libdlopenplug.so`, and would load a second copy of a library that is
/// already there under a different spelling of its path.
fn find_image(images: &[Image], name: &str) -> Option<usize> {
    let want = Path::new(name).file_name()?;
    images
        .iter()
        .position(|i| Path::new(&i.name).file_name() == Some(want))
}

/// The images `idx` depends on, breadth-first and including itself: the order
/// ld.so searches a `dlopen`ed object's own scope in.
fn dependency_closure(images: &[Image], idx: usize) -> Vec<usize> {
    let mut out = vec![idx];
    let mut i = 0;
    while i < out.len() {
        if let Some(d) = &images[out[i]].dyninfo {
            for name in &d.needed {
                if let Some(dep) = find_image(images, name) {
                    if !out.contains(&dep) {
                        out.push(dep);
                    }
                }
            }
        }
        i += 1;
    }
    out
}

impl Runtime {
    /// `dlopen`: load `name` and return its handle plus the guest code still to
    /// run.
    fn open(&mut self, name: &str, mode: i32, mem: &mut dyn Mem) -> Result<(u64, Pending), String> {
        // The image keeps its name for the rest of the process, so it has to
        // outlive this call. Leaked for the same reason the file bytes are.
        let name: &'static str = leak_str(name);
        if mode & RTLD_GLOBAL != 0 {
            return Err(format!("dlopen({name}): RTLD_GLOBAL is not supported, only RTLD_LOCAL"));
        }
        if mode & RTLD_NOLOAD != 0 {
            return Err(format!("dlopen({name}): RTLD_NOLOAD is not supported"));
        }
        // Already loaded: `dlopen` is idempotent, and cold never unloads, so
        // there is nothing to do but hand back the same handle.
        if let Some(idx) = find_image(&self.images, name) {
            // A handle of 0 means the image is in the list but was never
            // finished: `run_pending` failed after `load_group` had already
            // linked it in. Reporting success would hand the guest a library
            // whose initialisers never ran.
            if self.images[idx].map == 0 {
                return Err(format!(
                    "dlopen({name}): a previous load of this library failed"
                ));
            }
            return Ok((self.images[idx].map, Pending::default()));
        }
        let path = find_library(&self.dirs, &self.root, name)?;
        let file = read_leaked(&path)?;
        let mark = self.images.len();
        let loaded = self.load_group(name, file, mem);
        if loaded.is_err() {
            // The memory stays mapped — `Mem` has no unmap — but a half-loaded
            // group must not stay in the list, or a later `dlopen` would find
            // images that were never relocated.
            self.images.truncate(mark);
        }
        loaded
    }

    /// The body of `open`, split out so a failure can roll the image list back.
    fn load_group(
        &mut self,
        name: &'static str,
        file: &'static [u8],
        mem: &mut dyn Mem,
    ) -> Result<(u64, Pending), String> {
        let start = self.images.len();
        self.images.push(Image::load(name, file, self.arch, mem)?);
        load_needed(&mut self.images, start..start + 1, &self.dirs, &self.root, self.arch, mem)?;
        let group = start..self.images.len();
        let a = self.arch.make();
        // `Image::load` leaves `tls` empty; only `describe_tls` fills it. Without
        // this the refusal below never fires, and a `TPREL64` in the library
        // resolves against a `tp_offset` of 0 — the thread control block.
        for img in &mut self.images[group.clone()] {
            img.describe_tls(&*a)?;
        }
        // A thread-local block would have to be placed relative to a thread
        // pointer that is already fixed, and a library built for the
        // general-dynamic model reaches it through a DTV cold does not build.
        // Refuse rather than place a block the guest cannot reach.
        if self.images[group.clone()].iter().any(|i| i.tls.is_some()) {
            return Err(format!(
                "{name}: thread-local storage in a dlopen'd library is not supported"
            ));
        }
        let scope = self.group_scope(start);
        let mut skipped = Vec::new();
        let (_, ifuncs) =
            relocate(&self.images, group.clone(), &scope, &*a, mem, &mut skipped)?;
        if !skipped.is_empty() {
            return Err(format!("{name}: unsupported relocation type(s) {skipped:?}"));
        }
        patch_and_seal(&self.images, group.clone(), self.arch, self.tp, mem)?;
        let inits = init_functions(&self.images, group, mem)?.run;
        let (map, _) = build_link_map(&self.images[start], mem)?;
        self.images[start].map = map;
        self.link_into_namespace(map, mem)?;
        Ok((map, Pending { ifuncs, inits }))
    }

    /// The scope a `dlopen`ed image is relocated and searched in: its own
    /// dependency closure first, then the images the guest started with.
    ///
    /// `RTLD_LOCAL` is what makes this a *new* scope rather than an addition to
    /// the global one: the library's symbols are visible to itself and its
    /// dependencies, and to nobody else, so no already-resolved binding can
    /// change.
    fn group_scope(&self, start: usize) -> Scope {
        let group = dependency_closure(&self.images, start);
        Scope::build_over(&self.images, group.into_iter().chain(0..self.global_len))
    }

    /// The address `name` resolves to, as seen through `handle`.
    fn sym(&self, handle: u64, name: &str, caller: u64) -> Result<u64, String> {
        let found = match handle {
            RTLD_DEFAULT => self.global.lookup(&self.images, None, name, None),
            RTLD_NEXT => {
                let from = self.image_containing(caller).ok_or_else(|| {
                    format!("dlsym(RTLD_NEXT, {name}): the caller {caller:#x} is in no image")
                })?;
                // Everything loaded after the caller, in load order.
                let scope = Scope::build_over(&self.images, from + 1..self.images.len());
                scope.lookup(&self.images, None, name, None)
            }
            _ => {
                let idx = self.image_of_handle(handle)?;
                self.group_scope(idx).lookup(&self.images, None, name, None)
            }
        };
        found
            .map(|(owner, si)| self.images[owner].bias + self.images[owner].dynsyms()[si].value)
            .ok_or_else(|| format!("dlsym: symbol '{name}' not found"))
    }

    fn image_of_handle(&self, handle: u64) -> Result<usize, String> {
        self.images
            .iter()
            .position(|i| i.map != 0 && i.map == handle)
            .ok_or_else(|| format!("{handle:#x} is not a handle cold handed out"))
    }

    /// The image whose segments contain `addr`, which is how `RTLD_NEXT` finds
    /// the caller.
    fn image_containing(&self, addr: u64) -> Option<usize> {
        self.images.iter().position(|i| {
            let start = i.bias + i.min_vaddr();
            addr >= start && addr < start + i.span()
        })
    }

    /// Append `map` to `_dl_ns[0]`'s list, so the namespace describes what is
    /// actually loaded. `_dl_nns` stays 0, so `_dl_fini` still walks nothing.
    fn link_into_namespace(&self, map: u64, mem: &mut dyn Mem) -> Result<(), String> {
        if self.rtld_global == 0 || map == 0 {
            return Ok(());
        }
        let head = mem.read_u64(self.rtld_global + rtld::NS0_LOADED)?;
        if head == 0 {
            return Ok(());
        }
        let mut tail = head;
        loop {
            let next = mem.read_u64(tail + linkmap::L_NEXT)?;
            if next == 0 {
                break;
            }
            tail = next;
        }
        mem.write_u64(tail + linkmap::L_NEXT, map)?;
        mem.write_u64(map + linkmap::L_PREV, tail)?;
        let n = mem.read_u32(self.rtld_global + rtld::NS0_NLOADED)?;
        mem.write_u32(self.rtld_global + rtld::NS0_NLOADED, n + 1)?;
        Ok(())
    }
}

/// How many 8-byte words one `DT_RELR` bitmap entry covers. The bitmap is the
/// entry's upper 63 bits, one per word.
const RELR_BITMAP_WORDS: u64 = 63;
/// `DT_RELR`: `R_*_RELATIVE` relocations in a bitmap form.
///
/// A PIE with many relative relocations would otherwise spend 24 bytes each on
/// `Elf64_Rela` entries that all say the same thing. RELR packs them: an even
/// word is an address to relocate, and an odd word is a bitmap of the 63 words
/// that follow the previous address, so a run of adjacent pointers costs one
/// word plus one bit each. Every entry means `*place += bias`, which is why the
/// table needs no symbol and no type.
fn apply_relr_table(
    images: &[Image],
    img_idx: usize,
    off: u64,
    size: u64,
    mem: &mut dyn Mem,
) -> Result<usize, String> {
    let img = &images[img_idx];
    let mut n = 0;
    let mut next = 0u64;
    let mut r = Reader::at(img.file, off as usize);
    while (r.pos() as u64) < off + size {
        let entry = r.u64()?;
        if entry & 1 == 0 {
            n += apply_relr_one(img, entry, mem)?;
            next = entry.wrapping_add(8);
            continue;
        }
        let mut bitmap = entry >> 1;
        let mut bit = 0;
        while bitmap != 0 {
            if bitmap & 1 != 0 {
                n += apply_relr_one(img, next + bit * 8, mem)?;
            }
            bitmap >>= 1;
            bit += 1;
        }
        next = next.wrapping_add(RELR_BITMAP_WORDS * 8);
    }
    Ok(n)
}

/// One `DT_RELR` target: `*place += bias`. The stored value is the link-time
/// address, so it is the addend.
fn apply_relr_one(img: &Image, offset: u64, mem: &mut dyn Mem) -> Result<usize, String> {
    if offset < img.min_vaddr() || offset >= img.min_vaddr() + img.span() {
        return Err(format!(
            "{}: DT_RELR target {offset:#x} is outside the image ({:#x}..{:#x})",
            img.name,
            img.min_vaddr(),
            img.min_vaddr() + img.span()
        ));
    }
    let target = img.bias + offset;
    let addend = mem.read_u64(target)?;
    mem.write_u64(target, img.bias.wrapping_add(addend))?;
    Ok(1)
}

/// The initialisers cold will run, and how many it found but left alone.
///
/// The split is the whole point: a guest whose own libc runs `.init_array` must
/// not have it run twice, and saying so in the report is more useful than
/// silently reporting zero.
struct Initialisers {
    run: Vec<u64>,
    deferred: usize,
}

/// The initialisers to run before `e_entry`, in the order ld.so would run them:
/// dependencies first (so the group is walked in reverse), and within one image
/// `DT_INIT` before `DT_INIT_ARRAY` in ascending order.
///
/// An array entry of 0 or -1 means "skip" — glibc uses those to let a
/// preloaded object disable an initialiser.
fn init_functions(images: &[Image], group: Range<usize>, mem: &dyn Mem) -> Result<Initialisers, String> {
    let mut out = Initialisers { run: Vec::new(), deferred: 0 };
    for img in images[group].iter().rev() {
        let Some(d) = &img.dyninfo else { continue };
        let mut found = Vec::new();
        if d.init != 0 {
            found.push(img.bias + d.init);
        }
        if d.init_array != 0 && d.init_arraysz != 0 {
            if d.init_array + d.init_arraysz > img.min_vaddr() + img.span() {
                return Err(format!(
                    "{}: DT_INIT_ARRAY {:#x}+{:#x} is outside the image",
                    img.name, d.init_array, d.init_arraysz
                ));
            }
            let count = d.init_arraysz / 8;
            for i in 0..count {
                let f = mem.read_u64(img.addr(d.init_array + i * 8))?;
                if f != 0 && f != u64::MAX {
                    found.push(f);
                }
            }
        }
        if loader_runs_initialisers(img)? {
            out.run.extend(found);
        } else {
            out.deferred += found.len();
        }
    }
    Ok(out)
}

/// Whether cold is the only thing that can run this image's initialisers.
///
/// ld.so runs them for a dynamic guest, and cold plays ld.so whenever there is
/// a `PT_INTERP` to stand in for. A static guest's own libc runs them from
/// `__libc_start_main`. Only a guest with neither — a freestanding image, like
/// the ones cold's own linker produces — depends on the loader, and running
/// them for anyone else means running them twice.
fn loader_runs_initialisers(img: &Image) -> Result<bool, String> {
    if img.phdrs.iter().any(|p| p.p_type == PT_INTERP) {
        return Ok(true);
    }
    Ok(!img.defines_libc_start_main()?)
}

/// Rewrite every `svc #0` to `brk #BRK_SYSCALL` in the executable segments of
/// the images in `group`, then seal those segments RX. Returns the number of
/// patched sites.
fn patch_and_seal(
    images: &[Image],
    group: Range<usize>,
    arch: ArchKind,
    tp: u64,
    mem: &mut dyn Mem,
) -> Result<(usize, usize), String> {
    if arch != ArchKind::AArch64 {
        return Ok((0, 0));
    }
    check_seal_ranges(&images[group.clone()])?;
    let mut patched = 0;
    let mut tp_patched = 0;
    for img in &images[group.clone()] {
        for p in img.exec_loads() {
            let seg = img.addr(p.vaddr);
            // Still writable here: the seal below happens after the patch.
            let code = mem.bytes_mut(seg, p.filesz as usize)?;
            patched += aarch64::patch_syscalls(code);
            tp_patched += aarch64::patch_thread_pointer(code, seg, tp)?;
        }
    }
    for img in &images[group] {
        for p in img.exec_loads() {
            mem.seal_exec(img.addr(p.vaddr), p.memsz)?;
        }
    }
    Ok((patched, tp_patched))
}

/// `mprotect` rounds the range *out* to whole host pages (16 KiB on Apple
/// Silicon), so an executable segment's seal can reach into the next segment.
/// If a *writable* segment starts inside that rounding, the guest's first store
/// would fault — reject the image up front instead of failing mysteriously
/// later. A read-only segment inside the seal is harmless (it is already
/// readable), so only `PF_W` counts. The rounding here must match
/// `sys::mprotect_exec_page` exactly, or the guard checks a smaller range than
/// the seal actually covers.
fn check_seal_ranges(images: &[Image]) -> Result<(), String> {
    let page = sys::host_page_size() as u64;
    for img in images {
        for x in img.exec_loads() {
            let (seal_start, seal_end) = sys::seal_range(img.addr(x.vaddr), x.memsz);
            for p in img.loads().filter(|p| p.flags & PF_W != 0) {
                let start = img.addr(p.vaddr);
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

/// Build the guest stack, install the entry stub on its own JIT page, publish
/// the runtime `dlopen` needs, and run the guest in a forked child. Returns the
/// guest's exit code and how many `l_info` slots were filled.
fn run_guest(
    mut rt: Runtime,
    entry: u64,
    inits: &[u64],
    guest_args: &[String],
    env: &EnvSpec,
    mem: &mut dyn Mem,
) -> Result<(i32, usize), String> {
    let stack_base = mem.alloc(STACK_SIZE)?;
    let stack_top = build_initial_stack(
        stack_base,
        guest_args,
        &env.resolve(),
        rt.images[0].bias + rt.images[0].ehdr.phoff,
        rt.images[0].ehdr.phnum as u64,
        entry,
        mem,
    )?;

    // glibc's startup reads the main image's link map out of ld.so's
    // `_rtld_global`, which only ld.so's own `_dl_start` would have built.
    let rtld = setup_rtld_global(&rt.images, &rt.global, stack_top, mem)?;
    rt.images[0].map = rtld.main_map;
    rt.rtld_global = rtld.addr;
    rt.stack_top = stack_top;
    // libc's `dlopen` and friends call through `_rtld_global_ro`, which is also
    // `_dl_start`'s to fill in.
    let hook = install_dlfcn_hook(&rt.images, &rt.global, mem)?;

    // The stub gets its own JIT page: XNU allows only one non-contiguous RX
    // seal per JIT mapping, so it cannot share the image mapping.
    let stub_addr = mem.alloc_code(sys::host_page_size())?;
    let stub = aarch64::entry_stub(entry, stack_top, inits);
    if stub.len() > sys::host_page_size() {
        return Err(format!(
            "entry stub is {} bytes, more than one host page ({} initialisers)",
            stub.len(),
            inits.len()
        ));
    }
    mem.copy_to(stub_addr, &stub)?;
    mem.seal_exec(stub_addr, stub.len() as u64)?;

    if sys::debug_enabled() {
        eprintln!(
            "[dbg] bias={:#x} entry={entry:#x} stub={stub_addr:#x} sp={stack_top:#x} tp={:#x} inits={} dlfcn={hook}",
            rt.images[0].bias,
            rt.tp,
            inits.len()
        );
    }
    TRACE_SYSCALLS.store(sys::debug_enabled(), Ordering::Relaxed);
    sys::install_trap_handler(trap_handler)?;
    *runtime() = Some(rt);
    let f: extern "C" fn() = unsafe { std::mem::transmute(stub_addr as usize) };
    Ok((sys::run_in_child(f)?, rtld.slots))
}

/// The interpreted guest's syscall handler: the same `translate` table the
/// SIGTRAP handler uses, reached through the interpreter's `ecall` hook instead
/// of a signal.
#[cfg(feature = "rv64")]
struct InterpHost;

#[cfg(feature = "rv64")]
impl SyscallHandler for InterpHost {
    fn ecall(&mut self, nr: u64, args: [u64; 6], mem: &mut Memory) -> EcallOutcome {
        match translate(nr, args, mem) {
            SysResult::Value(v) => EcallOutcome::Return(v),
            SysResult::Exit(code) => EcallOutcome::Exit(code),
        }
    }
}

/// Run the guest on the rv64 interpreter instead of the CPU.
///
/// The loader's job is identical — the segments are already in `flat`, the
/// relocations are applied, the stack is built — so all that is left is to set
/// the three registers the ABI defines at `_start` and hand the machine to the
/// interpreter.
///
/// The initialisers are *not* run here, unlike the native path. The rule is
/// about who plays ld.so: a static guest's own libc runs its `DT_INIT_ARRAY`
/// during `__libc_start_main` (musl's `libc_start_init`), so running them again
/// would be a bug; a dynamic guest's initialisers are ld.so's job, which is why
/// the native path runs them.
///
/// TODO(dynamic-rv64): a dynamically linked rv64 guest already loads and
/// relocates (`rv64-dynamic.test`), so this path *is* its ld.so and its
/// initialisers are silently skipped. Running them means handing the
/// interpreter a pc before `e_entry` and a way to return, which is why the
/// report says "not run on the flat path" instead of pretending otherwise.
#[cfg(feature = "rv64")]
fn run_guest_interp(
    mut flat: Memory,
    images: &[Image],
    scope: &Scope,
    entry: u64,
    tp: u64,
    guest_args: &[String],
    env: &EnvSpec,
) -> Result<(i32, usize), String> {
    let main = &images[0];
    let stack_base = Mem::alloc(&mut flat, STACK_SIZE)?;
    let stack_top = build_initial_stack(
        stack_base,
        guest_args,
        &env.resolve(),
        main.bias + main.ehdr.phoff,
        main.ehdr.phnum as u64,
        entry,
        &mut flat,
    )?;
    let rtld = setup_rtld_global(images, scope, stack_top, &mut flat)?;

    let mut cpu = CPU::with_memory(flat);
    cpu.set_pc(entry);
    cpu.set_reg(REG_SP, stack_top);
    cpu.set_reg(REG_TP, tp);
    if sys::debug_enabled() {
        eprintln!(
            "[dbg] interp bias={:#x} entry={entry:#x} sp={stack_top:#x} tp={tp:#x}",
            main.bias
        );
    }
    let mut host = InterpHost;
    let code = match cpu.run(&mut host) {
        Ok(code) => code,
        // The same diagnostic and exit code the SIGTRAP handler produces for a
        // native guest's `brk #0`: a trap is the guest's fault, not the
        // loader's, so it is reported as a guest exit rather than an error.
        Err(InterpError::Trap { pc }) => {
            eprintln!("error: guest trapped at {pc:#x} (ebreak)");
            EXIT_GUEST_TRAP
        }
        // The pc is where the interpreter stopped, which is the only way to
        // find the offending instruction in a guest with no symbols.
        Err(e) => return Err(format!("{e:?} at pc={:#x}", cpu.pc())),
    };
    Ok((code, rtld.slots))
}

// ---------------------------------------------------------------------------
// Syscall interception.
// ---------------------------------------------------------------------------

/// SIGTRAP handler: every `svc #0` in the guest was rewritten to
/// `brk #BRK_SYSCALL`, so this is where Linux syscalls get emulated. We read the
/// number from x8 and the args from x0-x5 out of the interrupted context,
/// translate the call, store the result in x0, skip the 4-byte `brk`, and let
/// the guest continue. No register convention is involved, so guest code is free
/// to use x16/x17.
///
/// The trap says what it is: the immediate in the instruction at the trap pc
/// distinguishes our syscall traps from a guest's own `brk` (musl's `a_crash()`
/// is literally `brk #0`), and the loader's own call stubs from both. A crash is
/// reported as a crash rather than misread as a syscall.
///
/// The `dlfcn` branch is the one part of this handler that is *not*
/// async-signal-safe: it allocates, opens files and takes a mutex. That is sound
/// only because the guest is single-threaded and the loader never traps while it
/// holds allocator state — guest code runs only from the entry stub,
/// `apply_irelative` and `run_pending`, and none of those are inside `malloc`.
/// It also depends on `TPIDR_EL0` holding the *host's* thread pointer, which is
/// why the entry stub never writes it. Do not add allocation to the syscall path
/// below.
extern "C" fn trap_handler(_sig: i32, _info: *mut c_void, uc: *mut c_void) {
    let pc = sys::uc_get(uc, sys::UC_PC);
    let imm = HostMem.read_u32(pc).ok().and_then(aarch64::brk_imm);
    if let Some(call) = imm.and_then(DlCall::from_imm) {
        let ret = dispatch(call, &guest_args(uc), &mut HostMem);
        sys::uc_set(uc, sys::UC_X0, ret);
        sys::uc_set(uc, sys::UC_PC, pc + 4);
        return;
    }
    if imm != Some(aarch64::BRK_SYSCALL) {
        sys::write_str(2, "error: guest trapped at ");
        sys::write_hex(2, pc);
        match imm {
            Some(imm) => {
                sys::write_str(2, " (brk #");
                sys::write_dec(2, imm as u64);
                sys::write_str(2, ")\n");
            }
            None => sys::write_str(2, " (not a brk)\n"),
        }
        unsafe { sys::_exit(EXIT_GUEST_TRAP) }
    }
    let nr = sys::uc_get(uc, sys::UC_X8);
    let a = guest_args(uc);
    if TRACE_SYSCALLS.load(Ordering::Relaxed) {
        trace_syscall(pc, nr, &a, sys::uc_get(uc, sys::UC_SP));
    }
    match translate(nr, a, &mut HostMem) {
        SysResult::Value(v) => {
            sys::uc_set(uc, sys::UC_X0, v);
            sys::uc_set(uc, sys::UC_PC, pc + 4);
        }
        SysResult::Exit(code) => unsafe { sys::_exit(code) },
    }
}

/// The guest's x0-x5, which is where both a syscall's arguments and a `dlfcn`
/// hook call's arguments live.
fn guest_args(uc: *mut c_void) -> [u64; 6] {
    let mut a = [0u64; 6];
    for (i, slot) in a.iter_mut().enumerate() {
        *slot = sys::uc_get(uc, sys::UC_X0 + 8 * i);
    }
    a
}

/// `COLD_DEBUG=1` tracing. Async-signal-safe: raw writes, no allocation.
fn trace_syscall(pc: u64, nr: u64, a: &[u64; 6], sp: u64) {
    sys::write_str(2, "[svc] pc=");
    sys::write_dec(2, pc);
    sys::write_str(2, " nr=");
    sys::write_dec(2, nr);
    sys::write_str(2, " sp=");
    sys::write_dec(2, sp);
    for (i, v) in a.iter().enumerate().take(3) {
        sys::write_str(2, " a");
        sys::write_dec(2, i as u64);
        sys::write_str(2, "=");
        sys::write_dec(2, *v);
    }
    sys::write_str(2, "\n");
}

/// What a translated syscall does to the machine.
enum SysResult {
    /// The value the guest sees in a0 (a negative errno on failure).
    Value(u64),
    /// The guest asked to exit.
    Exit(i32),
}

/// Linux -> Darwin syscall translation, shared by both execution engines: the
/// SIGTRAP handler calls it for a native guest, the interpreter's
/// `SyscallHandler` calls it for an interpreted one.
///
/// The native path runs inside a signal handler, so this must stay
/// async-signal-safe: raw writes and `_exit`, no allocation. `mem` is what makes
/// that possible — it is the guest's address space, not the host's.
fn translate(nr: u64, a: [u64; 6], mem: &mut dyn Mem) -> SysResult {
    match nr {
        LINUX_SYS_WRITE => {
            let (fd, buf, count) = (a[0], a[1], a[2]);
            if fd != 1 && fd != 2 {
                return SysResult::Value(errno(LINUX_EBADF));
            }
            let Ok(src) = mem.bytes(buf, count as usize) else {
                return SysResult::Value(errno(LINUX_EFAULT));
            };
            let n = unsafe { sys::write(fd as i32, src.as_ptr(), src.len()) };
            if n < 0 {
                SysResult::Value(errno(sys::last_errno() as u64))
            } else {
                SysResult::Value(n as u64)
            }
        }
        LINUX_SYS_WRITEV => {
            let (fd, iov, count) = (a[0], a[1], a[2]);
            if fd != 1 && fd != 2 {
                return SysResult::Value(errno(LINUX_EBADF));
            }
            if count > MAX_IOV_COUNT {
                return SysResult::Value(errno(LINUX_EINVAL));
            }
            let mut total = 0u64;
            for i in 0..count {
                let Ok(base) = mem.read_u64(iov + IOVEC_SIZE * i) else {
                    return SysResult::Value(errno(LINUX_EFAULT));
                };
                let Ok(len) = mem.read_u64(iov + IOVEC_SIZE * i + 8) else {
                    return SysResult::Value(errno(LINUX_EFAULT));
                };
                let Ok(src) = mem.bytes(base, len as usize) else {
                    return SysResult::Value(errno(LINUX_EFAULT));
                };
                let n = unsafe { sys::write(fd as i32, src.as_ptr(), src.len()) };
                if n < 0 {
                    return SysResult::Value(errno(sys::last_errno() as u64));
                }
                total += n as u64;
            }
            SysResult::Value(total)
        }
        LINUX_SYS_EXIT | LINUX_SYS_EXIT_GROUP => SysResult::Exit(a[0] as i32),
        // Thread bookkeeping: we are single-threaded, so report a fixed tid.
        LINUX_SYS_SET_TID_ADDRESS => SysResult::Value(1),
        LINUX_SYS_SET_ROBUST_LIST => SysResult::Value(0),
        LINUX_SYS_GETPID => SysResult::Value(1),
        LINUX_SYS_GETUID | LINUX_SYS_GETEUID | LINUX_SYS_GETGID | LINUX_SYS_GETEGID => {
            SysResult::Value(GUEST_UID)
        }
        // brk(): hand out a lazily-allocated heap region and bump it. The bound
        // is measured from the heap base, not from the current break, or
        // repeated calls (which is what malloc does) would walk past the end.
        LINUX_SYS_BRK => {
            let base = GUEST_HEAP_BASE.load(Ordering::Relaxed);
            if base == 0 {
                let Ok(b) = mem.alloc(GUEST_HEAP_SIZE) else {
                    return SysResult::Value(errno(LINUX_ENOMEM));
                };
                GUEST_HEAP_BASE.store(b, Ordering::Relaxed);
                GUEST_BRK.store(b, Ordering::Relaxed);
                return SysResult::Value(b);
            }
            let cur = GUEST_BRK.load(Ordering::Relaxed);
            let want = a[0];
            if want == 0 {
                return SysResult::Value(cur);
            }
            if want >= base && want <= base + GUEST_HEAP_SIZE as u64 {
                GUEST_BRK.store(want, Ordering::Relaxed);
                SysResult::Value(want)
            } else {
                SysResult::Value(cur)
            }
        }
        // Anonymous private mappings for the guest allocator (plain RW: guest
        // data never needs to be executable, so no MAP_JIT here).
        //
        // HACK: `prot` and `flags` are ignored. Every mapping is anonymous RW
        // and MAP_FIXED is not honoured, so a guest that asks for PROT_NONE or
        // a specific address gets neither.
        LINUX_SYS_MMAP => {
            let len = a[1] as usize;
            if len == 0 {
                return SysResult::Value(errno(LINUX_EINVAL));
            }
            match mem.alloc(len) {
                Ok(b) => SysResult::Value(b),
                Err(_) => SysResult::Value(errno(LINUX_ENOMEM)),
            }
        }
        // HACK: no-ops. The guest's mappings are never unmapped or re-protected;
        // a guest that relies on either would be surprised.
        LINUX_SYS_MUNMAP | LINUX_SYS_MPROTECT => SysResult::Value(0),
        // Single-threaded: no contention, so futex ops succeed immediately.
        LINUX_SYS_FUTEX => SysResult::Value(0),
        // HACK: no-ops. A guest that installs a signal handler gets no handler,
        // so a fault it meant to catch takes the process down instead.
        LINUX_SYS_RT_SIGACTION | LINUX_SYS_RT_SIGPROCMASK | LINUX_SYS_SIGALTSTACK => {
            SysResult::Value(0)
        }
        LINUX_SYS_CLOCK_GETTIME => {
            // Fill a local `timespec` and copy it in: the guest's buffer is not
            // a host address on the interpreter path.
            let mut ts = sys::Timespec { tv_sec: 0, tv_nsec: 0 };
            // Raw clock_gettime: SystemTime::now() is not async-signal-safe.
            if unsafe { sys::clock_gettime(sys::CLOCK_REALTIME, &mut ts) } != 0 {
                return SysResult::Value(errno(sys::last_errno() as u64));
            }
            let bytes = [ts.tv_sec.to_le_bytes(), ts.tv_nsec.to_le_bytes()].concat();
            if mem.copy_to(a[1], &bytes).is_err() {
                return SysResult::Value(errno(LINUX_EFAULT));
            }
            SysResult::Value(0)
        }
        LINUX_SYS_GETRANDOM => {
            let (buf, len) = (a[0], a[1]);
            if !mem.contains(buf, len) {
                return SysResult::Value(errno(LINUX_EFAULT));
            }
            // Deterministic on purpose: a guest must not think it got entropy.
            for i in 0..len {
                let b = ((i.wrapping_mul(GETRANDOM_HASH_MUL)) >> GETRANDOM_HASH_SHIFT) as u8;
                if mem.copy_to(buf + i, &[b]).is_err() {
                    return SysResult::Value(errno(LINUX_EFAULT));
                }
            }
            SysResult::Value(len)
        }
        // printf probes the tty with ioctl(TCGETS); report "not a tty".
        LINUX_SYS_IOCTL => SysResult::Value(errno(LINUX_ENOTTY)),
        // No filesystem: report "not found" for path lookups.
        LINUX_SYS_READLINKAT => SysResult::Value(errno(LINUX_ENOENT)),
        LINUX_SYS_FSTAT | LINUX_SYS_NEWFSTATAT => SysResult::Value(errno(LINUX_ENOENT)),
        LINUX_SYS_GETCWD => {
            let (buf, len) = (a[0], a[1]);
            if len < 2 {
                return SysResult::Value(errno(LINUX_EINVAL));
            }
            if mem.copy_to(buf, b"/\0").is_err() {
                return SysResult::Value(errno(LINUX_EFAULT));
            }
            SysResult::Value(2) // Linux returns the length including the NUL
        }
        LINUX_SYS_UNAME => {
            let buf = a[0];
            let len = (UTSNAME_FIELDS * UTSNAME_FIELD_LEN) as u64;
            if !mem.contains(buf, len) {
                return SysResult::Value(errno(LINUX_EFAULT));
            }
            for i in 0..len {
                if mem.write_u8(buf + i, 0).is_err() {
                    return SysResult::Value(errno(LINUX_EFAULT));
                }
            }
            let fields = [(0, "Linux"), (UTSNAME_FIELD_LEN as u64, "cold")];
            for (off, s) in fields {
                if mem.copy_to(buf + off, s.as_bytes()).is_err() {
                    return SysResult::Value(errno(LINUX_EFAULT));
                }
            }
            SysResult::Value(0)
        }
        // No resource limits here, so report "unlimited" rather than leaving
        // the guest's `struct rlimit` untouched: glibc's `getrlimit` is
        // `prlimit64(0, resource, NULL, rlim)`, and a guest that sizes a buffer
        // from `rlim_cur` would read uninitialised stack.
        LINUX_SYS_PRLIMIT64 => {
            let unlimited = [u64::MAX.to_le_bytes(), u64::MAX.to_le_bytes()].concat();
            if a[3] != 0 && mem.copy_to(a[3], &unlimited).is_err() {
                return SysResult::Value(errno(LINUX_EFAULT));
            }
            SysResult::Value(0)
        }
        _ => {
            sys::write_str(2, "error: unsupported linux syscall ");
            sys::write_dec(2, nr);
            sys::write_str(2, "\n");
            SysResult::Exit(EXIT_UNSUPPORTED_SYSCALL)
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
/// How many `(tag, value)` pairs the auxv carries, not counting `AT_NULL`.
const AUXV_LEN: usize = 12;

/// Build the initial process stack at the top of `stack_base..+STACK_SIZE` and
/// return the value SP should have at `e_entry` (16-byte aligned).
///
/// From the top down: the argv/envp/AT_RANDOM strings, then the pointer area
/// `[argc][argv..][NULL][envp..][NULL][auxv..][AT_NULL]`.
fn build_initial_stack(
    stack_base: u64,
    guest_args: &[String],
    env: &[(String, String)],
    phdr: u64,
    phnum: u64,
    entry: u64,
    mem: &mut dyn Mem,
) -> Result<u64, String> {
    let env_strs: Vec<String> = env.iter().map(|(k, v)| format!("{k}={v}")).collect();
    let strings_len = guest_args.iter().map(|s| s.len() + 1).sum::<usize>()
        + env_strs.iter().map(|s| s.len() + 1).sum::<usize>()
        + AT_RANDOM_LEN;
    // argc, argv, NULL, envp, NULL, auxv pairs, AT_NULL, and one spare word.
    let ptrs_len = (1 + guest_args.len() + 1 + env_strs.len() + 1 + AUXV_LEN * 2 + 2) * 8;
    let need = strings_len + ptrs_len + STACK_ALIGN;
    if need > STACK_SIZE {
        return Err(format!(
            "initial stack needs {need} bytes (argv + envp + auxv), STACK_SIZE is {STACK_SIZE}"
        ));
    }

    let mut str_area = stack_base + STACK_SIZE as u64;
    let mut place_str = |s: &str, mem: &mut dyn Mem| -> Result<u64, String> {
        let bytes = s.as_bytes();
        str_area -= bytes.len() as u64 + 1;
        mem.copy_to(str_area, bytes)?;
        mem.write_u8(str_area + bytes.len() as u64, 0)?;
        Ok(str_area)
    };
    let mut argv = Vec::with_capacity(guest_args.len());
    for a in guest_args {
        argv.push(place_str(a, mem)?);
    }
    let mut envp = Vec::with_capacity(env_strs.len());
    for e in &env_strs {
        envp.push(place_str(e, mem)?);
    }
    let random_ptr = place_str("\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10", mem)?;

    let auxv: [(u64, u64); AUXV_LEN] = [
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
        (AT_EXECFN, argv.first().copied().unwrap_or(0)),
    ];

    let mut sp = str_area & !(STACK_ALIGN as u64 - 1);
    // argc, argv, NULL, envp, NULL, the auxv pairs, then the AT_NULL pair.
    sp -= (1 + argv.len() + 1 + envp.len() + 1 + auxv.len() * 2 + 2) as u64 * 8;
    sp &= !(STACK_ALIGN as u64 - 1);
    let mut w = sp;
    let mut put = |v: u64, mem: &mut dyn Mem| -> Result<(), String> {
        mem.write_u64(w, v)?;
        w += 8;
        Ok(())
    };
    put(argv.len() as u64, mem)?;
    for a in &argv {
        put(*a, mem)?;
    }
    put(0, mem)?;
    for e in &envp {
        put(*e, mem)?;
    }
    put(0, mem)?;
    for (k, v) in &auxv {
        put(*k, mem)?;
        put(*v, mem)?;
    }
    put(AT_NULL, mem)?;
    put(0, mem)?;
    Ok(sp)
}

// ---------------------------------------------------------------------------
// PT_DYNAMIC.
// ---------------------------------------------------------------------------

struct DynInfo {
    needed: Vec<&'static str>,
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
    /// `DT_RELR` / `DT_RELRSZ`: `R_*_RELATIVE` relocations in a bitmap form.
    relr: u64,
    relrsz: u64,
    /// `DT_VERSYM` / `DT_VERNEED` / `DT_VERDEF` and their counts.
    versym: u64,
    verneed: u64,
    verneednum: u64,
    verdef: u64,
    verdefnum: u64,
}

/// `file` is `'static` because `DynInfo` keeps the `DT_NEEDED` names, and those
/// are borrowed from it. Every caller passes a buffer from [`read_leaked`].
fn parse_dynamic(file: &'static [u8], phdrs: &[Phdr]) -> Result<Option<DynInfo>, String> {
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
        relr: 0,
        relrsz: 0,
        versym: 0,
        verneed: 0,
        verneednum: 0,
        verdef: 0,
        verdefnum: 0,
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
            DT_RELR => info.relr = val,
            DT_RELRSZ => info.relrsz = val,
            DT_VERSYM => info.versym = val,
            DT_VERNEED => info.verneed = val,
            DT_VERNEEDNUM => info.verneednum = val,
            DT_VERDEF => info.verdef = val,
            DT_VERDEFNUM => info.verdefnum = val,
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

#[cfg(test)]
mod tests {
    use super::*;

    /// The trap immediate *is* the `dlfcn` table index, so the enum, `ALL` and
    /// the decoder have to agree. An entry added to the enum but not to `ALL`
    /// would make that hook call unreachable, and the guest would trap into the
    /// "not a brk" path instead.
    #[test]
    fn every_dlcall_round_trips_through_its_trap_immediate() {
        assert_eq!(DlCall::ALL.len(), dlfcn::ENTRIES);
        for (i, call) in DlCall::ALL.iter().enumerate() {
            assert_eq!(call.imm(), aarch64::BRK_LOADER + i as u16);
            assert_eq!(DlCall::from_imm(call.imm()), Some(*call));
        }
        // The two immediates either side of the range are not hook calls.
        assert_eq!(DlCall::from_imm(aarch64::BRK_LOADER - 1), None);
        assert_eq!(
            DlCall::from_imm(aarch64::BRK_LOADER + dlfcn::ENTRIES as u16),
            None
        );
        // And the syscall trap is not one either.
        assert_eq!(DlCall::from_imm(aarch64::BRK_SYSCALL), None);
    }

    /// The offsets in `linkmap` are glibc 2.36 aarch64, read off the code that
    /// dereferences them. This pins the one fact the whole `_rtld_global` build
    /// rests on: `__libc_start_main` loads `l_info[DT_INIT]` from `+0xa0`.
    #[test]
    fn l_info_dt_init_lands_where_glibc_reads_it() {
        assert_eq!(linkmap::L_INFO + DT_INIT as u64 * 8, 0xa0);
    }

    /// Every tag cold actually fills has to be inside the array, and the array
    /// has to end before the next field. A tag at or past `L_INFO_COUNT` is
    /// silently dropped by the fill loop, so this is the boundary that matters.
    #[test]
    fn l_info_covers_every_tag_cold_fills() {
        let filled = [
            DT_NEEDED, DT_PLTRELSZ, DT_PLTGOT, DT_HASH, DT_STRTAB, DT_SYMTAB, DT_RELA,
            DT_RELASZ, DT_RELAENT, DT_STRSZ, DT_SYMENT, DT_INIT, DT_FINI, DT_SONAME,
            DT_RPATH, DT_REL, DT_RELSZ, DT_RELENT, DT_PLTREL, DT_TEXTREL, DT_JMPREL,
            DT_BIND_NOW, DT_INIT_ARRAY, DT_FINI_ARRAY, DT_INIT_ARRAYSZ, DT_FINI_ARRAYSZ,
            DT_RUNPATH, DT_FLAGS, DT_PREINIT_ARRAY, DT_PREINIT_ARRAYSZ,
        ];
        for tag in filled {
            assert!(
                (0..linkmap::L_INFO_COUNT).contains(&tag),
                "DT tag {tag} is outside l_info[{0}]",
                linkmap::L_INFO_COUNT
            );
        }
        assert!(
            linkmap::L_INFO + linkmap::L_INFO_COUNT as u64 * 8 <= linkmap::L_PHDR,
            "l_info runs into l_phdr"
        );
    }

    /// The fields are written by offset, so an overlap is a silent corruption of
    /// whichever one is written second.
    #[test]
    fn link_map_fields_do_not_overlap() {
        let fields = [
            ("l_addr", linkmap::L_ADDR, 8),
            ("l_name", linkmap::L_NAME, 8),
            ("l_ld", linkmap::L_LD, 8),
            ("l_real", linkmap::L_REAL, 8),
            ("l_ns", linkmap::L_NS, 8),
            ("l_info", linkmap::L_INFO, linkmap::L_INFO_COUNT as u64 * 8),
            ("l_phdr", linkmap::L_PHDR, 8),
            ("l_entry", linkmap::L_ENTRY, 8),
            ("l_phnum", linkmap::L_PHNUM, 2),
            ("name", linkmap::NAME, 1),
        ];
        for (i, (an, ao, al)) in fields.iter().enumerate() {
            assert!(ao + al <= linkmap::SIZE as u64, "{an} runs past the map");
            for (bn, bo, _) in &fields[i + 1..] {
                assert!(ao + al <= *bo || *bo < *ao, "{an} overlaps {bn}");
            }
        }
    }

    /// `_dl_ns[0]` is two fields at the base of `_rtld_global`; the second must
    /// not sit on top of the first.
    #[test]
    fn rtld_namespace_fields_are_distinct() {
        assert_ne!(rtld::NS0_LOADED, rtld::NS0_NLOADED);
        assert_eq!(rtld::NS0_NLOADED - rtld::NS0_LOADED, 8);
    }

    /// A `DT_VERSYM` entry is 15 bits of index with the hidden flag on top, so
    /// reading the index without masking turns `foo@V1` into version 32770 and
    /// every lookup misses.
    #[test]
    fn versym_index_masks_the_hidden_bit() {
        let v = Versions { sym: vec![0, 1, 2, VERSYM_HIDDEN | 2], ..Default::default() };
        assert_eq!(v.index(2), 2);
        assert_eq!(v.index(3), 2);
        assert!(!v.hidden(2));
        assert!(v.hidden(3));
    }

    /// An image with no `DT_VERSYM` at all — every static binary — has to read
    /// as unversioned rather than panic on a short table.
    #[test]
    fn a_missing_versym_table_reads_as_unversioned() {
        let v = Versions::default();
        assert_eq!(v.index(0), 0);
        assert!(!v.hidden(0));
        assert_eq!(v.defined_as(0), None);
        assert_eq!(v.wanted(0), None);
    }

    /// `DT_VERDEF` and `DT_VERNEED` share one index space, so the same index
    /// means "what I provide" or "what I want" depending on which table it is
    /// looked up in. libc.so.6 uses 1..11 for its own definitions and 12..13 for
    /// what it needs from ld.so.
    #[test]
    fn definitions_and_needs_share_the_index_space() {
        let mut v = Versions { sym: vec![0, 2, 3], ..Default::default() };
        v.def.insert(2, "V1");
        v.need.insert(3, ("libver.so", "V2"));
        assert_eq!(v.defined_as(1), Some("V1"));
        assert_eq!(v.wanted(1), None);
        assert_eq!(v.defined_as(2), None);
        assert_eq!(v.wanted(2), Some(("libver.so", "V2")));
    }
}
