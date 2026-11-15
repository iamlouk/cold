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
//!
//! Then [`runtime`] takes over: it jumps to `e_entry` through a stub that
//! installs `sp` and runs the initialisers (or hands the interpreter a pc and a
//! stack pointer), and it owns everything the guest does afterwards — the
//! `dlopen` state, the file descriptors, the heap, and the syscall table.
//!
//! Invariant: `bias = base - min_vaddr`, so the runtime address of link-time
//! vaddr `v` is `bias + v`. Every address computation goes through
//! `Image::addr` / `Image::entry` for that reason.

use std::collections::HashMap;
use std::ops::Range;
use std::path::{Path, PathBuf};

use crate::aarch64;
use crate::arch::{Arch, ArchKind, DynKind};
use crate::elf::*;
use crate::mem::{HostMem, Mem};
use crate::runtime::{self, Process};
use crate::sys;

#[cfg(feature = "rv64")]
use simrv64i::{Memory, MEMORY_SIZE};

/// The guest's initial stack, which `runtime.rs` also builds for the
/// interpreter.
pub(crate) const STACK_SIZE: usize = 128 * 1024;
/// Room below the thread pointer for the parts of the TCB that live at negative
/// offsets. glibc's `__libc_init_first` reads `struct pthread` at `TP - 0x648`,
/// so a TP at the very base of its mapping faults — nondeterministically, since
/// it depends on what `mmap` put below. A whole ELF page, because `adrp`
/// reproduces the thread pointer at 4 KiB granularity.
const TCB_HEADROOM: u64 = PAGE_SIZE;
const STACK_ALIGN: usize = 16;
const AT_RANDOM_LEN: usize = 16;

/// The symbol a libc defines to run its own initialisers. musl and glibc both
/// call `.init_array` from here, so a guest that defines it does not need the
/// loader to do it — and would run them twice if the loader did.
const LIBC_START_MAIN: &str = "__libc_start_main";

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
pub(crate) struct Image {
    /// The name to report this image by, and the file it was parsed from.
    ///
    /// Both are `'static` because the loader's state lives in a `static` and
    /// every name and section body below is borrowed from them. See
    /// [`read_leaked`] for why that is a leak rather than a lifetime.
    pub(crate) name: &'static str,
    pub(crate) file: &'static [u8],
    pub(crate) ehdr: Ehdr,
    pub(crate) phdrs: Vec<Phdr>,
    pub(crate) bias: u64,
    pub(crate) dyninfo: Option<DynInfo>,
    /// The whole `.dynsym` table, parsed once. Relocation looks symbols up by
    /// index, so the table has to keep its original order and its undefined
    /// entries.
    pub(crate) dynsyms: Vec<DynSym>,
    /// `DT_VERSYM`/`DT_VERNEED`/`DT_VERDEF`. Empty for an image that has none,
    /// which is every static binary and most hand-built libraries.
    pub(crate) versions: Versions,
    pub(crate) tls: Option<TlsSeg>,
    /// The `struct link_map` cold built for this image, or 0. `dlopen` returns
    /// it as the handle and `dlsym`/`dlclose` take it back. It lives here
    /// rather than in a parallel `Vec` because `load_needed` appends images
    /// without appending handles, and two lists indexed by one index drift.
    pub(crate) map: u64,
}

/// One image's `PT_TLS` segment, before it is placed in the shared TLS region.
///
/// The linker already baked TP-relative offsets into the guest's instructions,
/// so the only freedom left is *where* each block sits. `tp_offset` is that
/// choice: the block starts at `TP + tp_offset`.
pub(crate) struct TlsSeg {
    offset: u64,
    /// The segment's link-time address. A relocation names its target by vaddr,
    /// so this is what decides whether a relocation lands in the block.
    vaddr: u64,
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
    pub(crate) fn load(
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

    /// Is `addr..addr+len` inside one of this image's `PT_LOAD`s?
    fn covers(&self, addr: u64, len: u64) -> bool {
        self.loads().any(|p| {
            let start = self.addr(p.vaddr);
            addr >= start && addr.checked_add(len).is_some_and(|end| end <= start + p.memsz)
        })
    }

    /// The lowest link-time vaddr any `PT_LOAD` covers.
    pub(crate) fn min_vaddr(&self) -> u64 {
        self.loads().map(|p| p.vaddr).min().unwrap_or(0)
    }

    /// How much address space the image spans, from `min_vaddr` to the end of
    /// the last segment.
    pub(crate) fn span(&self) -> u64 {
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
    pub(crate) fn dynsyms(&self) -> &[DynSym] {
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
    pub(crate) fn describe_tls(&mut self, a: &dyn Arch) -> Result<(), String> {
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
        // `relocate` writes the block back into the image at `bias + vaddr`, and
        // `l_tls_initimage` points there, so the segment has to be inside a
        // *writable* `PT_LOAD`: in a read-only one the write faults, and outside
        // every `PT_LOAD` it is not mapped at all.
        let end = p
            .vaddr
            .checked_add(p.filesz)
            .ok_or_else(|| format!("{}: PT_TLS vaddr {:#x} overflows", self.name, p.vaddr))?;
        let writable = self
            .loads()
            .any(|l| l.flags & PF_W != 0 && l.vaddr <= p.vaddr && end <= l.vaddr + l.memsz);
        if p.filesz > 0 && !writable {
            return Err(format!(
                "{}: PT_TLS {:#x}..{end:#x} is not inside a writable PT_LOAD",
                self.name, p.vaddr
            ));
        }
        self.tls = Some(TlsSeg {
            offset: p.offset,
            vaddr: p.vaddr,
            filesz: p.filesz,
            memsz: p.memsz,
            align: p.align,
            gap: a.tls_tp_gap(p.vaddr, p.align),
            tp_offset: 0,
        });
        Ok(())
    }

}

/// Where a relocation whose link-time target is `offset` must be written.
///
/// A `PT_TLS` segment is loaded twice: once as part of its `PT_LOAD`, and once as
/// the module's block in the shared TLS region. A relocation that targets
/// `.tdata` has to land in the *block*, because that is the copy the guest reads
/// through its thread pointer — the `PT_LOAD` copy is dead. A `.tdata` holding a
/// pointer (glibc's `_nl_current_default_domain` is one) is otherwise left
/// unrelocated, and the guest dereferences a link-time address.
///
/// A target past `filesz` is `.tbss`, and there the plain bias is the right
/// answer: the block zeroes that part, and ld.so writes those relocations to the
/// `PT_LOAD` copy too. libc.so.6 has sixteen of them.
///
/// `tp` is the region's base, or 0 when there is no region at all.
fn reloc_target(tls: Option<&TlsSeg>, bias: u64, offset: u64, tp: u64) -> u64 {
    match tls {
        Some(t) if tp != 0 && offset >= t.vaddr && offset < t.vaddr + t.filesz => {
            tp + t.tp_offset + (offset - t.vaddr)
        }
        _ => bias + offset,
    }
}

/// One defined dynamic symbol. `value` is an offset, not an address: for a TLS
/// symbol it is the offset inside the module's TLS block, which is why the
/// scope has to remember which image defined it.
pub(crate) struct DynSym {
    name: &'static str,
    pub(crate) value: u64,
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
pub(crate) struct Versions {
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
    // Every `mrs tpidr_el0` in the guest is a trap that reads the runtime's
    // thread pointer, and the loader runs guest code before `run_guest` builds
    // the rest of the runtime: ifunc resolvers, `__libc_early_init`. Publish the
    // pointer as soon as the block exists, or the first of those reads TLS at
    // address 0.
    runtime::set_tp(tp);

    let scope = Scope::build(&images);
    let mut relocs_skipped = Vec::new();
    let all = 0..images.len();
    // cold's own implementations of guest symbols. Only the native engine can
    // call them, so the interpreter gets no stubs and resolves everything the
    // ordinary way.
    let native_base = if run && arch == ArchKind::AArch64 {
        runtime::install_native_stubs(mem)?
    } else {
        0
    };
    let (mut relocs_applied, pending_ifunc) = relocate(
        &images,
        all.clone(),
        &scope,
        &*a,
        mem,
        native_base,
        tp,
        &mut relocs_skipped,
    )?;
    let (svc_patched, tp_patched) = patch_and_seal(&images, all.clone(), arch, mem)?;
    // ld.so's own data, filled in after relocation so a RELATIVE relocation
    // cannot overwrite it, and before any guest code: an ifunc resolver or
    // `__libc_early_init` may allocate or lock, and these pointers are NULL
    // until they are written.
    install_tls_geometry(&images, &scope, &*a, mem)?;
    let rtld_hooks = install_rtld_hooks(&images, &scope, mem)?;
    // Only call the resolvers when we are actually going to run: they are guest
    // code, and `cold load` without --run must not execute anything.
    // An ifunc resolver is guest code, so only the native engine can call it.
    // It runs here, before `run_guest`, so under COLD_DEBUG=1 the crash dump is
    // installed first: a faulting resolver is then reported instead of taking
    // the loader down silently.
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
    // ld.so calls this from `_dl_start`, before any initialiser. It is guest
    // code, so only the native engine can run it.
    let early_init = if run && arch == ArchKind::AArch64 {
        call_libc_early_init(&images, &scope)?
    } else {
        false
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
    if early_init {
        verify.push("libc early init: called".to_string());
    }
    if rtld_hooks != 0 {
        verify.push(format!("rtld hooks: {rtld_hooks} pointer(s)"));
    }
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
                let rt = Process::new(images, scope, search.dirs.clone(), root, tp, native_base);
                runtime::run_guest(rt, entry, &inits.run, guest_args, env, mem)?
            }
            #[cfg(feature = "rv64")]
            ArchKind::Riscv64 => runtime::run_guest_interp(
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
/// out of, and the loader's state lives in a `static Mutex<Process>`, so that
/// borrow has to be `'static`. Leaking is the honest answer rather than a
/// workaround: the loader never unmaps anything either, so a library's file
/// bytes are already resident for the process's lifetime, and a `dlopen`ed
/// library's are too.
pub(crate) fn read_leaked(path: &Path) -> Result<&'static [u8], String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(Box::leak(bytes.into_boxed_slice()))
}

/// The same for a name that came from the guest, which is a `String` built out
/// of guest memory and so has no lifetime the loader could borrow.
pub(crate) fn leak_str(s: &str) -> &'static str {
    Box::leak(s.to_string().into_boxed_str())
}

pub(crate) fn find_library(dirs: &[PathBuf], root: &Path, name: &str) -> Result<PathBuf, String> {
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

/// The image whose *basename* is `name`'s, which is how a `DT_NEEDED` string
/// names a library cold loaded from a path.
///
/// Basename, not suffix: `ends_with` would make `dlopen("plug.so")` match
/// `libdlopenplug.so`, and would load a second copy of a library that is
/// already there under a different spelling of its path.
pub(crate) fn find_image(images: &[Image], name: &str) -> Option<usize> {
    let want = Path::new(name).file_name()?;
    images
        .iter()
        .position(|i| Path::new(&i.name).file_name() == Some(want))
}

/// Load each `DT_NEEDED` library of the images in `group` from the sysroot,
/// breadth-first, appending to `images`.
pub(crate) fn load_needed(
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
#[derive(Default)]
pub(crate) struct Scope {
    syms: HashMap<&'static str, Vec<(usize, usize)>>,
}

impl Scope {
    pub(crate) fn build(images: &[Image]) -> Scope {
        Scope::build_over(images, 0..images.len())
    }

    /// A scope over a subset of the images, in the order given.
    ///
    /// `dlopen` needs this: a library opened with `RTLD_LOCAL` is searched
    /// before the global scope but never added to it, so its relocation scope is
    /// its own dependency closure followed by the images the guest started with.
    /// Precedence is the order of `order`, so the caller decides which
    /// definition wins.
    pub(crate) fn build_over(images: &[Image], order: impl Iterator<Item = usize>) -> Scope {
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
    pub(crate) fn lookup(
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

/// The owner index for a value that belongs to no image, so the value is an
/// absolute address rather than an offset into an image: a weak undefined symbol
/// (value 0) or one of cold's own stubs.
const NO_IMAGE: usize = usize::MAX;

/// A deferred IRELATIVE relocation: where the result goes, the resolver to call,
/// and the symbol name (only for the trace output).
pub(crate) type PendingIfunc = (u64, u64, &'static str);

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
///
/// `tp` is the shared TLS region's base, so a relocation that targets a
/// `PT_TLS` segment lands in the module's block rather than in the dead
/// `PT_LOAD` copy. See [`reloc_target`].
#[allow(clippy::too_many_arguments)] // one call site per engine, and every argument is distinct
pub(crate) fn relocate(
    images: &[Image],
    group: Range<usize>,
    scope: &Scope,
    a: &dyn Arch,
    mem: &mut dyn Mem,
    native_base: u64,
    tp: u64,
    skipped: &mut Vec<u32>,
) -> Result<(usize, Vec<PendingIfunc>), String> {
    let mut irel = Vec::new();
    let mut applied = 0;
    // Libraries first, then main: both see the full scope.
    for idx in group.clone().rev() {
        let img = &images[idx];
        let Some(d) = &img.dyninfo else { continue };
        for (off, size) in [(d.rela, d.relasz), (d.jmprel, d.pltrelsz)] {
            if off != 0 && size != 0 {
                applied += apply_rela_table(
                    images, idx, off, size, scope, a, mem, native_base, tp, &mut irel, skipped,
                )?;
            }
        }
        if d.relr != 0 && d.relrsz != 0 {
            applied += apply_relr_table(images, idx, d.relr, d.relrsz, tp, mem)?;
        }
    }
    // A relocation whose target is in `PT_TLS` was applied to the live TLS
    // block, not to the image's own `.tdata` — see [`reloc_target`]. That copy
    // is the one the main thread reads, but `l_tls_initimage` points at the
    // image, and `_dl_allocate_tls_init` copies *that* into every new thread's
    // block. Left alone it holds the link-time values, so a second thread sees
    // an unrelocated pointer and faults on it. ld.so relocates `.tdata` in
    // place and has no second copy; cold refreshes the image from the block,
    // which is the same bytes.
    for idx in group {
        let img = &images[idx];
        let Some(t) = img.tls.as_ref() else { continue };
        if t.filesz == 0 {
            continue;
        }
        let bytes = mem.bytes(tp + t.tp_offset, t.filesz as usize)?.to_vec();
        mem.copy_to(img.bias + t.vaddr, &bytes)?;
    }
    Ok((applied, irel))
}

/// Resolve the deferred IRELATIVE (ifunc) relocations by calling each resolver
/// and storing what it returns.
///
/// This is the first of the three places the loader runs guest code outside the
/// guest's own entry path — the other two are the initialisers and a signal
/// handler — and it is unavoidable: an ifunc's address *is* the return value of
/// a function. ld.so does the same, in the same place — after relocation, before
/// the initialisers, because an initialiser may call the resolved function.
///
/// glibc's resolvers read `_rtld_global_ro.dl_hwcap` out of ld.so's data. That
/// struct is zero here, which means "no optional CPU features", so the resolvers
/// return their generic implementations — correct for a loader that does no
/// feature detection. A resolver that returns 0 is a bug in the guest, and we
/// say so rather than storing a null function pointer.
pub(crate) fn apply_irelative(pending: &[PendingIfunc], mem: &mut dyn Mem) -> Result<usize, String> {
    if pending.is_empty() {
        return Ok(0);
    }
    // A resolver is guest code: it may execute `svc`, so the trap handler has to
    // be live before the first call.
    sys::install_trap_handler(runtime::trap_handler)?;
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
    native_base: u64,
    tp: u64,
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
        let target = reloc_target(img.tls.as_ref(), img.bias, offset, tp);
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
                    // cold's own implementation wins over another image's, so a
                    // guest that calls `pthread_self` reaches cold's stub
                    // instead of libc's `mrs`. Only across images: a definition
                    // in the referring image is the guest's own.
                    match (owner != img_idx)
                        .then(|| runtime::native_stub_addr(native_base, name))
                        .flatten()
                    {
                        Some(at) => Some((NO_IMAGE, at, 0)),
                        None => {
                            let s = &images[owner].dynsyms()[si];
                            Some((owner, s.value, s.size))
                        }
                    }
                }
                // Weak undefined symbols resolve to 0 (ELF rule).
                None if bind == STB_WEAK => Some((NO_IMAGE, 0, 0)),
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
                let base = if owner == NO_IMAGE { 0 } else { images[owner].bias };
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
                let src = if owner == NO_IMAGE {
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
                let at = if owner == NO_IMAGE {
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
            pack_tls_offset(cursor, tls.gap, tls.align)
        };
        cursor = tls.tp_offset + tls.memsz;
    }
    // `TCB_HEADROOM` is the space below TP that `errno` and the pthread struct
    // live in; the page above TP is always mapped so that a guest with no
    // `PT_TLS` still has somewhere to put its thread pointer.
    let above = align_up(tls_region_end(images, a), PAGE_SIZE).max(PAGE_SIZE);
    let base = mem.alloc((TCB_HEADROOM + above) as usize)? + TCB_HEADROOM;
    for img in images.iter() {
        let Some(tls) = &img.tls else { continue };
        let src = &img.file[tls.offset as usize..(tls.offset + tls.filesz) as usize];
        mem.copy_to(base + tls.tp_offset, src)?;
    }
    // The TCB. aarch64 glibc uses `TLS_DTV_AT_TP`, so `tcbhead_t` is
    // `{ dtv, private }`: `TP[0]` is the dynamic thread vector and `TP[8]` is
    // `private` — not the self-pointer the name suggests. A local-exec guest
    // reads neither, but `__tls_get_addr` and `_dl_allocate_tls_init` do.
    //
    // TODO: `TP[0] = TP` is not a dtv. `_dl_allocate_tls_init` (ld.so+0xfcd0)
    // reads the vector's length word from `TP[-16]`, which is in the zeroed
    // headroom, sees 0, and allocates a real one over the top — which is why a
    // second thread works. Nothing does that for the main thread, so a
    // general-dynamic access from it would index this bogus vector. Building a
    // real dtv here is the fix; no guest has needed one yet.
    if a.tls_tcb_size() > 0 {
        mem.write_u64(base, base)?;
        mem.write_u64(base + 8, 0)?;
    }
    Ok(base)
}

/// The first offset at or after `cursor` that is congruent to `gap` modulo
/// `align`.
///
/// That congruence is the whole freedom a shared library's block has: its
/// TP-relative offsets were computed against `gap`, so any placement that keeps
/// the same residue modulo the alignment is correct.
fn pack_tls_offset(cursor: u64, gap: u64, align: u64) -> u64 {
    debug_assert!(align.is_power_of_two(), "PT_TLS align is checked in describe_tls");
    cursor + (gap.wrapping_sub(cursor) & (align - 1))
}

/// How much static TLS the region holds above `TP`: the end of the last module's
/// block. `setup_tls_region` packs the blocks and `install_tls_geometry` reports
/// the total to ld.so, so the two have to agree.
fn tls_region_end(images: &[Image], a: &dyn Arch) -> u64 {
    images
        .iter()
        .filter_map(|i| i.tls.as_ref())
        .map(|t| t.tp_offset + t.memsz)
        .fold(a.tls_tcb_size(), u64::max)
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
pub(crate) mod linkmap {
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
    /// `l_tls_initimage` .. `l_tls_modid`: what `_dl_allocate_tls_init` copies
    /// from, and where it copies to. `l_tls_offset` is TP-relative, which is the
    /// same number cold calls `tp_offset`, so the two layouts agree by
    /// construction — but glibc reads 0 there as `NO_TLS_OFFSET`, "not
    /// allocated", so a block at `TP + 0` would be skipped. Only rv64, which has
    /// no TCB, can place one there.
    pub const L_TLS_INITIMAGE: u64 = 0x478;
    pub const L_TLS_INITIMAGE_SIZE: u64 = 0x480;
    pub const L_TLS_BLOCKSIZE: u64 = 0x488;
    pub const L_TLS_ALIGN: u64 = 0x490;
    pub const L_TLS_FIRSTBYTE_OFFSET: u64 = 0x498;
    pub const L_TLS_OFFSET: u64 = 0x4a0;
    pub const L_TLS_MODID: u64 = 0x4a8;
    /// The name string, placed after the struct so it cannot collide with a
    /// field cold does not fill. The real `struct link_map` ends at 0x4b0.
    pub const NAME: u64 = 0x500;
    pub const SIZE: usize = 0x600;
}

/// `struct dtv_slotinfo_list` / `struct dtv_slotinfo`: the modid table
/// `_dl_allocate_tls_init` walks to find each module's TLS block.
///
/// `slotinfo[0]` is modid 0, which no module owns, and must stay NULL. cold
/// assigns modids 1, 2, ... in load order, so the table is one node with no
/// successor and `slotinfo[modid]` names the module that owns that modid.
pub(crate) mod dtv_slotinfo {
    pub const LEN: u64 = 0x00;
    pub const NEXT: u64 = 0x08;
    pub const SLOTINFO: u64 = 0x10;
    pub const ENTRY_SIZE: u64 = 0x10;
    pub const GEN: u64 = 0x00;
    pub const MAP: u64 = 0x08;
}

/// `_rtld_global`'s first namespace, `_dl_ns[0]` — the only one cold fills in.
/// Same provenance as [`linkmap`]: glibc 2.36 aarch64, read off the code that
/// dereferences it.
pub(crate) mod rtld {
    /// `_dl_ns[0]._ns_loaded`: the main image's `struct link_map`.
    pub const NS0_LOADED: u64 = 0x00;
    /// `_dl_ns[0]._ns_nloaded`: how many objects that namespace holds.
    pub const NS0_NLOADED: u64 = 0x08;
    /// `_dl_stack_used`, `_dl_stack_user`, `_dl_stack_cache`: the three
    /// `list_t`s `pthread_create` walks to find a reusable stack. Each is
    /// circular and empty when it points at itself, which is what
    /// `INIT_LIST_HEAD` does — and what `__pthread_initialize_minimal_internal`
    /// would have done had cold run it. Left zeroed, `pthread_create` follows a
    /// NULL `next` and faults.
    pub const STACK_LISTS: [u64; 3] = [0x1160, 0x1170, 0x1180];
    /// `GL(dl_tls_max_dtv_idx)`: the highest modid in use. `allocate_dtv` sizes
    /// the dtv from it, and `_dl_allocate_tls_init` grows the dtv when the
    /// thread's copy is shorter.
    pub const TLS_MAX_DTV_IDX: u64 = 0x1120;
    /// `GL(dl_tls_dtv_slotinfo_list)`: the head of the modid table. Left NULL,
    /// `_dl_allocate_tls_init` dereferences it and faults at address 0.
    pub const TLS_DTV_SLOTINFO_LIST: u64 = 0x1128;
    /// `GL(dl_tls_generation)`: bumped whenever a module with TLS is added.
    /// `_dl_allocate_tls_init` refuses a slotinfo entry newer than this.
    pub const TLS_GENERATION: u64 = 0x1150;
}

/// The two `_rtld_global_ro` fields that describe the static TLS block.
///
/// `_dl_determine_tlsoffset` fills them in while relocating, and `allocate_stack`
/// reads them to size a new thread's stack. cold relocates itself, so they stay
/// zero — and `allocate_stack` then computes `ALIGN_UP(size, 0)`, which is 0, and
/// trips its own `assert (size != 0)`.
///
/// Offsets are glibc 2.36 aarch64, read off `_dl_get_tls_static_info`, which is
/// nothing but `*sizep = GLRO(dl_tls_static_size); *alignp = GLRO(dl_tls_static_align)`.
pub(crate) mod tls_glibc {
    /// `GLRO(dl_pagesize)`. `getpagesize` reads it and falls back to a syscall
    /// when it is zero, but `__libc_early_init` reads it directly.
    pub const RTLD_GLOBAL_RO_PAGESIZE: u64 = 0x18;
    pub const RTLD_GLOBAL_RO_TLS_STATIC_SIZE: u64 = 0x1d0;
    pub const RTLD_GLOBAL_RO_TLS_STATIC_ALIGN: u64 = 0x1d8;
    /// A floor for the block's alignment. glibc's own is `TLS_TCB_ALIGN`
    /// (`__alignof__ (struct pthread)`); over-aligning wastes a few bytes,
    /// under-aligning breaks every TP-relative offset, so this is generous.
    pub const MIN_ALIGN: u64 = 32;
}

/// Tell ld.so how big the static TLS block is and how it is aligned.
///
/// cold owns the layout — `setup_tls_region` places every module's block — so
/// this is the loader reporting its own decision, not a value it has to guess.
/// `tp_offset` is already the number glibc calls `l_tls_offset`, and it starts at
/// the 16-byte `tcbhead_t` for the same reason glibc's does.
pub(crate) fn install_tls_geometry(
    images: &[Image],
    scope: &Scope,
    a: &dyn Arch,
    mem: &mut dyn Mem,
) -> Result<(), String> {
    let Some(ro) = rtld_global_ro(images, scope)? else {
        // No ld.so: a static guest's own libc sets up its TLS.
        return Ok(());
    };
    let align = images
        .iter()
        .filter_map(|i| i.tls.as_ref())
        .map(|t| t.align)
        .fold(tls_glibc::MIN_ALIGN, u64::max);
    let end = tls_region_end(images, a);
    mem.write_u64(ro + tls_glibc::RTLD_GLOBAL_RO_PAGESIZE, PAGE_SIZE)?;
    mem.write_u64(ro + tls_glibc::RTLD_GLOBAL_RO_TLS_STATIC_SIZE, align_up(end, align))?;
    mem.write_u64(ro + tls_glibc::RTLD_GLOBAL_RO_TLS_STATIC_ALIGN, align)?;
    Ok(())
}

/// The two tables of function pointers ld.so fills in at startup, and that cold
/// has to fill in instead because it plays ld.so and never runs `_dl_start`.
///
/// Both live in `.data.rel.ro` just before `_rtld_global_ro`, which is the only
/// anchor available: ld.so is stripped. Offsets are glibc 2.36 aarch64.
pub(crate) mod rtld_hooks {
    /// `struct rtld_malloc`. ld.so cannot call libc's `malloc` before libc is
    /// relocated, so it starts on `__minimal_malloc` and
    /// `__rtld_malloc_init_real` swaps in the real ones once the main map is
    /// ready. Nothing performs the swap under cold, and `allocate_dtv` then
    /// calls a NULL `calloc`.
    pub const MALLOC_FROM_RTLD_GLOBAL_RO: u64 = 0x68;
    pub const CALLOC: u64 = 0x00;
    pub const FREE: u64 = 0x08;
    pub const MALLOC: u64 = 0x10;
    pub const REALLOC: u64 = 0x18;

    /// `__rtld_lock_lock_recursive` / `__rtld_lock_unlock_recursive`. ld.so
    /// starts them on a no-op stub and `__rtld_mutex_init` swaps in libc's
    /// `pthread_mutex_lock`/`unlock`. `_dl_allocate_tls_init` takes
    /// `dl_load_lock` through them, so a NULL here is a jump to address 0.
    pub const MUTEX_FROM_RTLD_GLOBAL_RO: u64 = 0x48;
    pub const LOCK: u64 = 0x00;
    pub const UNLOCK: u64 = 0x08;
}

/// Fill in ld.so's function-pointer tables from libc, which is what
/// `__rtld_malloc_init_real` and `__rtld_mutex_init` do.
///
/// ld.so exports none of these names, so the scope lookup finds libc's. A name
/// that is missing is an error rather than a skip: the slot would stay NULL and
/// the guest would jump to address 0 later, far from the cause.
pub(crate) fn install_rtld_hooks(
    images: &[Image],
    scope: &Scope,
    mem: &mut dyn Mem,
) -> Result<usize, String> {
    let Some(ro) = rtld_global_ro(images, scope)? else {
        // No ld.so: a static guest's own libc sets up its own TLS and locks.
        return Ok(0);
    };
    let mut n = 0;
    for (from_ro, off, name) in [
        (rtld_hooks::MALLOC_FROM_RTLD_GLOBAL_RO, rtld_hooks::CALLOC, "calloc"),
        (rtld_hooks::MALLOC_FROM_RTLD_GLOBAL_RO, rtld_hooks::FREE, "free"),
        (rtld_hooks::MALLOC_FROM_RTLD_GLOBAL_RO, rtld_hooks::MALLOC, "malloc"),
        (rtld_hooks::MALLOC_FROM_RTLD_GLOBAL_RO, rtld_hooks::REALLOC, "realloc"),
        (rtld_hooks::MUTEX_FROM_RTLD_GLOBAL_RO, rtld_hooks::LOCK, "pthread_mutex_lock"),
        (rtld_hooks::MUTEX_FROM_RTLD_GLOBAL_RO, rtld_hooks::UNLOCK, "pthread_mutex_unlock"),
    ] {
        let f = sym_addr(images, scope, name).ok_or_else(|| {
            format!("{name}: no image defines it, so ld.so's hook table would stay NULL")
        })?;
        mem.write_u64(ro - from_ro + off, f)?;
        n += 1;
    }
    Ok(n)
}

/// `_rtld_global_ro`, or `None` for a guest with no ld.so.
///
/// The fields cold fills sit at fixed offsets from it, and two of the tables are
/// *before* it in `.data.rel.ro`. Those offsets are read off glibc 2.36 aarch64,
/// so a wrong one would write into whatever it landed on: check the whole span
/// against the image that holds it.
fn rtld_global_ro(images: &[Image], scope: &Scope) -> Result<Option<u64>, String> {
    let Some(ro) = sym_addr(images, scope, "_rtld_global_ro") else {
        return Ok(None);
    };
    let start = ro - rtld_hooks::MALLOC_FROM_RTLD_GLOBAL_RO;
    let end = ro + tls_glibc::RTLD_GLOBAL_RO_TLS_STATIC_ALIGN + 8;
    if !images.iter().any(|i| i.covers(start, end - start)) {
        return Err(format!(
            "_rtld_global_ro at {ro:#x}: the fields cold fills ({start:#x}..{end:#x}) are not \
             inside any image, so these offsets do not match this ld.so"
        ));
    }
    Ok(Some(ro))
}

/// Call libc's `__libc_early_init`, which ld.so calls from `_dl_start`.
///
/// It is the only thing that fills in `__default_pthread_attr` — the default
/// stack size and guard size `pthread_create` reads. A shared libc has no
/// `__pthread_initialize_minimal` at all, so nothing else does it, and
/// `allocate_stack` then computes a zero-sized stack and trips its own
/// `assert (size != 0)`.
///
/// It reads `GLRO(dl_pagesize)` and the two TLS fields, so it has to run after
/// [`install_tls_geometry`]. It is guest code, so the trap handler has to be
/// live: it calls `getrlimit64`. The crash handlers go in too, so that under
/// `COLD_DEBUG=1` a fault here is reported instead of taking the loader down
/// silently — the same reason `apply_irelative` installs them.
pub(crate) fn call_libc_early_init(images: &[Image], scope: &Scope) -> Result<bool, String> {
    let Some(f) = sym_addr(images, scope, "__libc_early_init") else {
        return Ok(false);
    };
    sys::install_trap_handler(runtime::trap_handler)?;
    sys::install_crash_handlers()?;
    // `bool initial`: ld.so passes true, and so does cold — this is the first
    // and only call.
    let init: extern "C" fn(i32) = unsafe { std::mem::transmute(f as usize) };
    init(1);
    Ok(true)
}

/// A symbol's runtime address, if the scope defines it.
pub(crate) fn sym_addr(images: &[Image], scope: &Scope, name: &str) -> Option<u64> {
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
pub(crate) fn build_link_map(img: &Image, mem: &mut dyn Mem) -> Result<(u64, usize), String> {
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
pub(crate) struct RtldGlobal {
    /// `_rtld_global`'s address, or 0 for a guest with no ld.so.
    pub(crate) addr: u64,
    /// The main image's `struct link_map`, or 0.
    pub(crate) main_map: u64,
    /// The largest `l_info` fill across the images — a diagnostic, not a total.
    pub(crate) slots: usize,
}

/// Build every image's `struct link_map` and install the namespace in ld.so's
/// `_rtld_global`, so glibc's `__libc_start_main` can find the main image and
/// `_dl_allocate_tls_init` can find every module's TLS block.
///
/// `stack_top` is the initial `sp`: glibc reads it back through
/// `__libc_stack_end`, and derives `_dl_argv` from it.
pub(crate) fn setup_rtld_global(
    images: &[Image],
    scope: &Scope,
    stack_top: u64,
    mem: &mut dyn Mem,
) -> Result<RtldGlobal, String> {
    let none = RtldGlobal { addr: 0, main_map: 0, slots: 0 };
    let Some(rtld_global) = sym_addr(images, scope, "_rtld_global") else {
        return Ok(none);
    };
    // One map per image, chained the way `_dl_map_object` would chain them: the
    // namespace's list is what `dlsym(RTLD_DEFAULT)` and `_dl_fini` walk, and
    // `dlopen` appends to it.
    let mut maps = Vec::with_capacity(images.len());
    let mut slots = 0;
    for img in images {
        let (map, n) = build_link_map(img, mem)?;
        slots = slots.max(n);
        maps.push(map);
    }
    let live: Vec<u64> = maps.iter().copied().filter(|&m| m != 0).collect();
    // `_ns_loaded` is the *main* image's map, not the first one that happens to
    // exist: the namespace's list starts there.
    let Some(main_map) = maps.first().copied().filter(|&m| m != 0) else {
        return Ok(none);
    };
    for (i, &map) in live.iter().enumerate() {
        mem.write_u64(map + linkmap::L_NEXT, live.get(i + 1).copied().unwrap_or(0))?;
        mem.write_u64(map + linkmap::L_PREV, if i == 0 { 0 } else { live[i - 1] })?;
    }

    // `_dl_ns[0]`: the base namespace. `_dl_nns` stays zero, so `_dl_fini` walks
    // nothing — cold runs the initialisers itself and registers no finaliser.
    mem.write_u64(rtld_global + rtld::NS0_LOADED, main_map)?;
    mem.write_u32(rtld_global + rtld::NS0_NLOADED, live.len() as u32)?;

    // The modid table. `_dl_allocate_tls_init` walks it to find each module's
    // block, so a module with a `PT_TLS` and no entry here gets a zeroed block
    // instead of its `.tdata` — which is what a `__thread` variable reads.
    let mut tls_maps = Vec::new();
    for (i, img) in images.iter().enumerate() {
        let (Some(tls), map) = (&img.tls, maps[i]) else {
            continue;
        };
        if map == 0 {
            continue;
        }
        let modid = tls_maps.len() as u64 + 1;
        mem.write_u64(map + linkmap::L_TLS_INITIMAGE, img.bias + tls.vaddr)?;
        mem.write_u64(map + linkmap::L_TLS_INITIMAGE_SIZE, tls.filesz)?;
        mem.write_u64(map + linkmap::L_TLS_BLOCKSIZE, tls.memsz)?;
        mem.write_u64(map + linkmap::L_TLS_ALIGN, tls.align)?;
        mem.write_u64(map + linkmap::L_TLS_FIRSTBYTE_OFFSET, tls.gap)?;
        mem.write_u64(map + linkmap::L_TLS_OFFSET, tls.tp_offset)?;
        mem.write_u64(map + linkmap::L_TLS_MODID, modid)?;
        tls_maps.push((modid, map));
    }
    // The table exists even when no module has a `PT_TLS`: `_dl_allocate_tls_init`
    // dereferences the head unconditionally, so a NULL there is a fault at
    // address 0 rather than "no TLS".
    let max_modid = tls_maps.last().map_or(0, |&(m, _)| m);
    let len = max_modid + 1;
    let size = (dtv_slotinfo::SLOTINFO + len * dtv_slotinfo::ENTRY_SIZE) as usize;
    let node = mem.alloc(size)?;
    mem.write_u64(node + dtv_slotinfo::LEN, len)?;
    mem.write_u64(node + dtv_slotinfo::NEXT, 0)?;
    for (modid, map) in tls_maps {
        let at = node + dtv_slotinfo::SLOTINFO + modid * dtv_slotinfo::ENTRY_SIZE;
        mem.write_u64(at + dtv_slotinfo::GEN, 1)?;
        mem.write_u64(at + dtv_slotinfo::MAP, map)?;
    }
    mem.write_u64(rtld_global + rtld::TLS_MAX_DTV_IDX, max_modid)?;
    mem.write_u64(rtld_global + rtld::TLS_DTV_SLOTINFO_LIST, node)?;
    mem.write_u64(rtld_global + rtld::TLS_GENERATION, 1)?;

    // The thread-stack lists, empty. `pthread_create` scans `_dl_stack_cache`
    // for a stack it can reuse and links the new thread into `_dl_stack_used`;
    // a zeroed head is a NULL `next`, not an empty list.
    for at in rtld::STACK_LISTS {
        mem.write_u64(rtld_global + at, rtld_global + at)?;
        mem.write_u64(rtld_global + at + 8, rtld_global + at)?;
    }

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
    Ok(RtldGlobal { addr: rtld_global, main_map, slots })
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
    tp: u64,
    mem: &mut dyn Mem,
) -> Result<usize, String> {
    let img = &images[img_idx];
    let mut n = 0;
    let mut next = 0u64;
    let mut r = Reader::at(img.file, off as usize);
    while (r.pos() as u64) < off + size {
        let entry = r.u64()?;
        if entry & 1 == 0 {
            n += apply_relr_one(img, entry, tp, mem)?;
            next = entry.wrapping_add(8);
            continue;
        }
        let mut bitmap = entry >> 1;
        let mut bit = 0;
        while bitmap != 0 {
            if bitmap & 1 != 0 {
                n += apply_relr_one(img, next + bit * 8, tp, mem)?;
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
fn apply_relr_one(img: &Image, offset: u64, tp: u64, mem: &mut dyn Mem) -> Result<usize, String> {
    if offset < img.min_vaddr() || offset >= img.min_vaddr() + img.span() {
        return Err(format!(
            "{}: DT_RELR target {offset:#x} is outside the image ({:#x}..{:#x})",
            img.name,
            img.min_vaddr(),
            img.min_vaddr() + img.span()
        ));
    }
    let target = reloc_target(img.tls.as_ref(), img.bias, offset, tp);
    let addend = mem.read_u64(target)?;
    mem.write_u64(target, img.bias.wrapping_add(addend))?;
    Ok(1)
}

/// The initialisers cold will run, and how many it found but left alone.
///
/// The split is the whole point: a guest whose own libc runs `.init_array` must
/// not have it run twice, and saying so in the report is more useful than
/// silently reporting zero.
pub(crate) struct Initialisers {
    pub(crate) run: Vec<u64>,
    pub(crate) deferred: usize,
}

/// The initialisers to run before `e_entry`, in the order ld.so would run them:
/// dependencies first (so the group is walked in reverse), and within one image
/// `DT_INIT` before `DT_INIT_ARRAY` in ascending order.
///
/// An array entry of 0 or -1 means "skip" — glibc uses those to let a
/// preloaded object disable an initialiser.
pub(crate) fn init_functions(images: &[Image], group: Range<usize>, mem: &dyn Mem) -> Result<Initialisers, String> {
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
pub(crate) fn patch_and_seal(
    images: &[Image],
    group: Range<usize>,
    arch: ArchKind,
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
            tp_patched += aarch64::patch_thread_pointer(code);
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
pub(crate) fn build_initial_stack(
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
        (AT_UID, sys::uid()),
        (AT_EUID, sys::euid()),
        (AT_GID, sys::gid()),
        (AT_EGID, sys::egid()),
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

pub(crate) struct DynInfo {
    pub(crate) needed: Vec<&'static str>,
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

    /// A `PT_TLS` segment is mapped twice, and only the copy inside the TLS
    /// region is live. A relocation that targets `.tdata` therefore has to be
    /// written at `tp + tp_offset + (offset - vaddr)`, not at `bias + offset`.
    /// glibc's `.tdata` holds `_nl_current_default_domain`, so getting this
    /// wrong leaves a link-time address in a pointer the guest dereferences.
    #[test]
    fn a_tdata_relocation_lands_in_the_tls_block() {
        let tls = TlsSeg {
            offset: 0x7e0,
            vaddr: 0x107e0,
            filesz: 0x10,
            memsz: 0x18,
            align: 8,
            gap: 0x10,
            tp_offset: 0x20,
        };
        let tp = 0x1000_0000;
        let bias = 0x2000_0000;
        // Inside `.tdata`: the block, at the same distance from `tp` the linker
        // assumed.
        assert_eq!(
            reloc_target(Some(&tls), bias, 0x107e8, tp),
            tp + 0x28,
            "a .tdata relocation must land in the TLS block"
        );
        // Past `filesz` is `.tbss`, which the block zeroes; the `PT_LOAD` copy
        // is the only thing there, so the plain bias applies.
        assert_eq!(reloc_target(Some(&tls), bias, 0x107f0, tp), bias + 0x107f0);
        // Outside the segment entirely.
        assert_eq!(reloc_target(Some(&tls), bias, 0x1000, tp), bias + 0x1000);
        // No block (the image has no `PT_TLS`, or the region was not built).
        assert_eq!(reloc_target(None, bias, 0x107e8, tp), bias + 0x107e8);
        assert_eq!(reloc_target(Some(&tls), bias, 0x107e8, 0), bias + 0x107e8);
    }

    /// A `PT_TLS` with no `.tdata` at all — libc.so.6's is 16 bytes of `.tbss` —
    /// has no byte a relocation can land in, so every target takes the bias.
    #[test]
    fn a_tbss_only_segment_never_redirects_a_relocation() {
        let tls = TlsSeg {
            offset: 0x18cdc0,
            vaddr: 0x19cdc0,
            filesz: 0,
            memsz: 0x90,
            align: 16,
            gap: 0x10,
            tp_offset: 0x20,
        };
        let tp = 0x1000_0000;
        let bias = 0x2000_0000;
        for offset in [0x19cdc0, 0x19cdd0, 0x19ce48] {
            assert_eq!(reloc_target(Some(&tls), bias, offset, tp), bias + offset);
        }
    }

    /// The placement a packed block gets has to keep the residue the linker
    /// assumed, or every TP-relative offset in the library is wrong by the
    /// difference. It also has to stay at or after the cursor, or two blocks
    /// overlap.
    #[test]
    fn a_packed_block_keeps_its_gap_residue() {
        for align in [1u64, 2, 4, 8, 16, 32, 64] {
            for gap in [0u64, 0x10, 0x1c, 0x40, 0x1234] {
                for cursor in [0u64, 0x10, 0x18, 0x100, 0x1234, 0x1_0000] {
                    let at = pack_tls_offset(cursor, gap, align);
                    assert!(at >= cursor, "block at {at:#x} overlaps the cursor {cursor:#x}");
                    assert_eq!(
                        at.wrapping_sub(gap) & (align - 1),
                        0,
                        "gap {gap:#x} align {align:#x} cursor {cursor:#x} -> {at:#x}"
                    );
                    assert!(at - cursor < align, "placement {at:#x} is not the first fit");
                }
            }
        }
    }

    /// `_dl_allocate_tls_init` walks the modid table by these offsets: `len` at
    /// 0, `next` at 8, `slotinfo` at 0x10, and each entry is `{gen, map}`. A
    /// wrong one reads a map pointer out of a generation counter.
    #[test]
    fn the_slotinfo_table_matches_what_glibc_walks() {
        assert_eq!(dtv_slotinfo::LEN, 0x00);
        assert_eq!(dtv_slotinfo::NEXT, 0x08);
        assert_eq!(dtv_slotinfo::SLOTINFO, 0x10);
        assert_eq!(dtv_slotinfo::ENTRY_SIZE, 0x10);
        assert_eq!(dtv_slotinfo::GEN, 0x00);
        assert_eq!(dtv_slotinfo::MAP, 0x08);
        const { assert!(dtv_slotinfo::MAP + 8 <= dtv_slotinfo::ENTRY_SIZE, "an entry overruns the next") };
    }

    /// The two hook tables are written by offset from `_rtld_global_ro`, and both
    /// sit *before* it. They must not overlap each other or the struct, or
    /// filling one clobbers the other.
    #[test]
    fn the_rtld_hook_tables_do_not_overlap() {
        let malloc = rtld_hooks::MALLOC_FROM_RTLD_GLOBAL_RO;
        let mutex = rtld_hooks::MUTEX_FROM_RTLD_GLOBAL_RO;
        assert!(malloc > mutex, "the malloc table is further from _rtld_global_ro");
        assert!(
            mutex >= rtld_hooks::UNLOCK + 8,
            "the mutex table runs into the malloc table"
        );
        assert!(
            malloc >= rtld_hooks::REALLOC + 8,
            "the malloc table runs into _rtld_global_ro"
        );
        // `_rtld_global_ro` is 0x2a0 bytes in this glibc, and the last field cold
        // writes is `dl_tls_static_align` at 0x1d8.
        const { assert!(tls_glibc::RTLD_GLOBAL_RO_TLS_STATIC_ALIGN + 8 <= 0x2a0) };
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
            ("l_tls_initimage", linkmap::L_TLS_INITIMAGE, 8),
            ("l_tls_initimage_size", linkmap::L_TLS_INITIMAGE_SIZE, 8),
            ("l_tls_blocksize", linkmap::L_TLS_BLOCKSIZE, 8),
            ("l_tls_align", linkmap::L_TLS_ALIGN, 8),
            ("l_tls_firstbyte_offset", linkmap::L_TLS_FIRSTBYTE_OFFSET, 8),
            ("l_tls_offset", linkmap::L_TLS_OFFSET, 8),
            ("l_tls_modid", linkmap::L_TLS_MODID, 8),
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

    /// The auxv tells the guest who it is, and the answer has to be the host
    /// process's. A made-up number makes the guest disagree with the filesystem
    /// it is reading: `ls -l` prints the file's real owner, so a guest that
    /// compares it against its own `getuid` sees a mismatch that is not there.
    #[cfg(feature = "rv64")]
    #[test]
    fn the_auxv_reports_the_hosts_identity() {
        let mut mem = simrv64i::Memory::with_size(1 << 18);
        let base = Mem::alloc(&mut mem, STACK_SIZE).unwrap();
        let args = ["cold".to_string()];
        let sp = build_initial_stack(base, &args, &[], 0, 0, 0, &mut mem).unwrap();
        // argc, argv[0], the argv NULL, the envp NULL, then the auxv pairs.
        let mut at = sp + 8 * 4;
        let mut seen = Vec::new();
        loop {
            let tag = mem.read_u64(at).unwrap();
            let value = mem.read_u64(at + 8).unwrap();
            if tag == AT_NULL {
                break;
            }
            seen.push((tag, value));
            at += 16;
        }
        let get = |tag: u64| seen.iter().find(|(t, _)| *t == tag).map(|(_, v)| *v);
        assert_eq!(get(AT_UID), Some(sys::uid()));
        assert_eq!(get(AT_EUID), Some(sys::euid()));
        assert_eq!(get(AT_GID), Some(sys::gid()));
        assert_eq!(get(AT_EGID), Some(sys::egid()));
    }
}
