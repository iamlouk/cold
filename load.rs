//! The loader: the kernel-side half of "how a program starts".
//!
//! Everything here writes through [`Mem`], the only thing that differs between
//! running a guest natively and interpreting it, so the pipeline is shared.
//!
//! 1. Parse the ELF and place the image: `alloc_code` for a PIE, `reserve` for
//!    an `ET_EXEC` (only the flat address space can honour a fixed address).
//! 2. Play ld.so: load each `DT_NEEDED`, build the symbol scope, apply
//!    RELA/JMPREL, then call the deferred `R_*_IRELATIVE` resolvers.
//! 3. Lay every module's `PT_TLS` block out in one region and pick the TP.
//! 4. Build the guest stack and, on the native path, rewrite every `svc #0` and
//!    `mrs tpidr_el0` before sealing the executable segments RX.
//!
//! Then [`runtime`] takes over. Invariant: `bias = base - min_vaddr`, so the
//! runtime address of link-time vaddr `v` is `bias + v`; every address
//! computation goes through `Image::addr` / `Image::entry`.

use std::collections::HashMap;
use std::ops::Range;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use crate::aarch64;
use crate::arch::{Arch, ArchKind, DynKind};
use crate::elf::*;
use crate::layer::{parse_layer_spec, LayerSpec, LayerStack};
use crate::mem::{HostMem, Mem};
use crate::rtld::{call_libc_early_init, install_rtld_hooks, install_tls_geometry};
use crate::runtime::{self, FsMode, FsRoot, FsView, Process, GUEST_PATH_MAX};
use crate::sys;

#[cfg(feature = "rv64")]
use simrv64i::{Memory, MEMORY_SIZE};

/// The guest's initial stack; `runtime.rs` builds one for the interpreter too.
pub(crate) const STACK_SIZE: usize = 128 * 1024;
/// Room below the thread pointer for the TCB parts at negative offsets: glibc
/// reads `struct pthread` at `TP - 0x648`. A page, since `adrp` works at 4 KiB.
const TCB_HEADROOM: u64 = PAGE_SIZE;
/// Static TLS surplus above the last initial module's block, reserved for `dlopen`ed
/// libraries: their blocks must sit at `TP + offset` like the initial ones (cold
/// resolves `TPREL64` itself), so the space has to exist before the first `dlopen`.
/// glibc reserves a similar surplus for the same reason.
pub(crate) const TLS_SURPLUS: u64 = 1 << 20;
const STACK_ALIGN: usize = 16;
const AT_RANDOM_LEN: usize = 16;

/// The symbol a libc defines to run its own initialisers; a guest that defines
/// it would run `.init_array` twice if the loader did too.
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
    /// The guest's exit status, or `None` when it was not run.
    pub guest_exit: Option<i32>,
}

/// How the environment is built: host or empty (`--clear-env`), then `--env`.
pub struct EnvSpec {
    pub clear: bool,
    pub vars: Vec<(String, String)>,
}

impl EnvSpec {
    pub fn resolve(&self) -> Vec<(String, String)> {
        let mut env: Vec<(String, String)> = if self.clear {
            Vec::new()
        } else {
            // `vars()` panics on non-UTF-8; a lossy copy is better than a panic.
            std::env::vars_os()
                .map(|(k, v)| {
                    (
                        k.to_string_lossy().into_owned(),
                        v.to_string_lossy().into_owned(),
                    )
                })
                .collect()
        };
        // The result is owned while the spec is borrowed, so each --env var is copied in.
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
    /// The name to report this image by, and the file it was parsed from. Both are
    /// `'static` because loader state lives in a `static`; see [`read_leaked`].
    pub(crate) name: &'static str,
    pub(crate) file: &'static [u8],
    pub(crate) ehdr: Ehdr,
    pub(crate) phdrs: Vec<Phdr>,
    pub(crate) bias: u64,
    pub(crate) dyninfo: Option<DynInfo>,
    /// The whole `.dynsym` table, parsed once and kept in file order: relocation
    /// looks symbols up by index.
    pub(crate) dynsyms: Vec<DynSym>,
    /// `DT_VERSYM`/`DT_VERNEED`/`DT_VERDEF`; empty for every static binary.
    pub(crate) versions: Versions,
    pub(crate) tls: Option<TlsSeg>,
    /// The `struct link_map` cold built for this image, or 0: `dlopen` returns it
    /// as the handle. It lives here because `load_needed` appends images without
    /// appending handles, and two lists indexed by one index drift.
    pub(crate) map: u64,
}

/// One image's `PT_TLS` segment, before it is placed in the shared TLS region.
/// The block starts at `TP + tp_offset`.
pub(crate) struct TlsSeg {
    pub(crate) offset: u64,
    /// The segment's link-time address, which is how a relocation names it.
    pub(crate) vaddr: u64,
    pub(crate) filesz: u64,
    pub(crate) memsz: u64,
    pub(crate) align: u64,
    /// The gap the linker assumed; any placement congruent to it mod `align`.
    pub(crate) gap: u64,
    pub(crate) tp_offset: u64,
}

impl Image {
    /// Parse, map and copy the `PT_LOAD`s.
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
        let phdrs =
            parse_phdrs(file, ehdr.phoff, ehdr.phnum).map_err(|e| format!("{name}: {e}"))?;
        let loads: Vec<&Phdr> = phdrs.iter().filter(|p| p.p_type == PT_LOAD).collect();
        if loads.is_empty() {
            return Err(format!("{name}: no PT_LOAD segments"));
        }
        validate_loads(&loads, file.len() as u64).map_err(|e| format!("{name}: {e}"))?;
        let min_vaddr = loads.iter().map(|p| p.vaddr).min().unwrap();
        let span = loads.iter().map(|p| p.vaddr + p.memsz).max().unwrap() - min_vaddr;
        // The guest's page size, not the host's: the layout must not depend on it.
        let map_len = align_up(span, PAGE_SIZE) as usize;
        // A kernel maps an ET_EXEC at its link-time addresses; only flat space can.
        let base = if ehdr.e_type == ET_EXEC {
            mem.reserve(min_vaddr, map_len)?
        } else {
            mem.alloc_code(map_len)?
        };
        // On the host path `base` is a high mmap address, so this cannot
        // underflow; on the flat path an image linked above MEMORY_BASE would wrap.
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
    pub(crate) fn entry(&self) -> u64 {
        self.bias + self.ehdr.entry
    }

    /// Runtime address of the program header table, what the auxv's `AT_PHDR` reports.
    /// A `PT_PHDR` segment names it directly; without one the table sits at `e_phoff`
    /// inside the first `PT_LOAD`, which is where every linker puts it.
    pub(crate) fn phdr_addr(&self) -> u64 {
        self.phdrs
            .iter()
            .find(|p| p.p_type == PT_PHDR)
            .map(|p| self.addr(p.vaddr))
            .unwrap_or_else(|| self.bias + self.ehdr.phoff)
    }

    fn loads(&self) -> impl Iterator<Item = &Phdr> {
        self.phdrs.iter().filter(|p| p.p_type == PT_LOAD)
    }

    fn exec_loads(&self) -> impl Iterator<Item = &Phdr> {
        self.loads().filter(|p| p.flags & PF_X != 0)
    }

    /// Is `addr..addr+len` inside one of this image's `PT_LOAD`s?
    pub(crate) fn covers(&self, addr: u64, len: u64) -> bool {
        self.loads().any(|p| {
            let start = self.addr(p.vaddr);
            addr >= start
                && addr
                    .checked_add(len)
                    .is_some_and(|end| end <= start + p.memsz)
        })
    }

    /// The lowest link-time vaddr any `PT_LOAD` covers.
    pub(crate) fn min_vaddr(&self) -> u64 {
        self.loads().map(|p| p.vaddr).min().unwrap_or(0)
    }

    /// How much address space the image spans.
    pub(crate) fn span(&self) -> u64 {
        self.loads().map(|p| p.vaddr + p.memsz).max().unwrap_or(0) - self.min_vaddr()
    }

    /// How many entries the dynsym table has. `DT_HASH`'s `nchain` is exact, but
    /// `DT_GNU_HASH` only indexes *defined* symbols, so its bucket walk undershoots
    /// when the last entries are undefined imports — which every PIE has. The table
    /// itself is bounded by the next dynamic table after it: linkers place `.dynstr`
    /// (GNU ld) or `.gnu.version` (lld) immediately after `.dynsym`, so the smallest
    /// `(DT_* - DT_SYMTAB) / SYM_SIZE` over the address-valued dynamic entries is a
    /// tight upper bound (the strtab-adjacency technique). Assumes the usual layout:
    /// the DT_* values are file offsets (vaddr == offset in the first `PT_LOAD`) and
    /// no dynamic table overlaps `.dynsym`.
    fn dynsym_count(&self, d: &DynInfo) -> Result<u64, String> {
        let hash_count = if d.hash != 0 {
            // SysV hash: nbucket, nchain, then the tables. nchain is the count.
            let mut r = Reader::at(self.file, d.hash as usize);
            let _nbucket = r.u32()?;
            r.u32()? as u64
        } else if d.gnu_hash != 0 {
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
                symoffset
            } else {
                // Walk the chain of the highest bucket until its terminator bit is set.
                let chains_at = buckets_at + nbuckets * 4;
                let mut i = max_sym - symoffset;
                loop {
                    let mut c = Reader::at(self.file, (chains_at + i * 4) as usize);
                    if c.u32()? & 1 != 0 {
                        break symoffset + i + 1;
                    }
                    i += 1;
                }
            }
        } else {
            return Err(format!(
                "{}: no DT_HASH or DT_GNU_HASH, so the dynsym count is unknown",
                self.name
            ));
        };
        // Tightest bound from the dynamic tables that follow the symtab. Tables never
        // overlap `.dynsym`, so each gap is at least the real count; the nearest one
        // is exact when it sits right after the table (the usual layout).
        let mut bound = u64::MAX;
        for a in [
            d.strtab,
            d.rela,
            d.jmprel,
            d.relr,
            d.init,
            d.init_array,
            d.hash,
            d.gnu_hash,
            d.versym,
            d.verneed,
            d.verdef,
        ] {
            if a > d.symtab {
                bound = bound.min((a - d.symtab) / SYM_SIZE as u64);
            }
        }
        let bound = if bound == u64::MAX { 0 } else { bound };
        Ok(hash_count.max(bound))
    }

    /// The `.dynsym` table, in file order.
    pub(crate) fn dynsyms(&self) -> &[DynSym] {
        &self.dynsyms
    }

    /// Whether this image carries a libc that runs its own initialisers.
    /// `.dynsym` first, then `.symtab`, the only table a plain static binary has.
    fn defines_libc_start_main(&self) -> Result<bool, String> {
        if self
            .dynsyms
            .iter()
            .any(|s| s.defined && s.name == LIBC_START_MAIN)
        {
            return Ok(true);
        }
        let shdrs = parse_shdrs(self.file, self.ehdr.shoff, self.ehdr.shnum)?;
        let syms = parse_symtab(self.file, &shdrs)?;
        Ok(syms
            .iter()
            .any(|s| s.shndx != SHN_UNDEF && s.name == LIBC_START_MAIN))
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

    /// Parse `DT_VERSYM`, `DT_VERNEED` and `DT_VERDEF`. The latter two are chains
    /// of variable-length records linked by offsets relative to the chain start.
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
            v.sym
                .push(Reader::at(self.file, d.versym as usize + i * 2).u16()?);
        }
        // Elf64_Verneed names one library and chains one Elf64_Vernaux per version.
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
        // Elf64_Verdef: the first Elf64_Verdaux is the version's own name; the rest
        // are parents, which cold does not need.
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

    /// The name of the ifunc whose resolver sits at `value`, if any. An
    /// `R_*_IRELATIVE` carries no symbol index — the addend *is* the resolver's
    /// address — so the name comes from the `STT_GNU_IFUNC` symbol there.
    fn ifunc_at(&self, value: u64) -> Option<&'static str> {
        self.dynsyms()
            .iter()
            .find(|s| s.stype == STT_GNU_IFUNC && s.value == value)
            .map(|s| s.name)
    }

    /// Record this image's `PT_TLS` segment; `setup_tls_region` places it later.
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
            return Err(format!(
                "{}: PT_TLS align {:#x} is not a power of two",
                self.name, p.align
            ));
        }
        if p.offset
            .checked_add(p.filesz)
            .is_none_or(|end| end > self.file.len() as u64)
        {
            return Err(format!("{}: PT_TLS file range out of bounds", self.name));
        }
        // `relocate` writes the block back at `bias + vaddr` and `l_tls_initimage`
        // points there, so it must be inside a *writable* `PT_LOAD`.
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
/// A `PT_TLS` segment is loaded twice: in its `PT_LOAD`, and as the module's
/// block in the shared TLS region. A `.tdata` relocation has to land in the
/// *block*, because that is the copy the guest reads through its thread pointer;
/// the `PT_LOAD` copy is dead. A target past `filesz` is `.tbss`, where the plain
/// bias is right. `tp` is the region's base, or 0 when there is none.
fn reloc_target(tls: Option<&TlsSeg>, bias: u64, offset: u64, tp: u64) -> u64 {
    match tls {
        Some(t) if tp != 0 && offset >= t.vaddr && offset < t.vaddr + t.filesz => {
            tp + t.tp_offset + (offset - t.vaddr)
        }
        _ => bias + offset,
    }
}

/// One defined dynamic symbol. `value` is an offset, not an address — for a TLS
/// symbol, the offset inside the module's block — so the scope keeps the owner.
pub(crate) struct DynSym {
    name: &'static str,
    pub(crate) value: u64,
    size: u64,
    pub(crate) stype: u8,
    bind: u8,
    /// `false` for `SHN_UNDEF`: the symbol is imported, not defined here.
    defined: bool,
}

/// One image's symbol version tables.
///
/// Versioning lets a library change a symbol's ABI without breaking binaries
/// linked against the old one: `memcpy@GLIBC_2.2.5` and `memcpy@@GLIBC_2.14` are
/// two `.dynsym` entries told apart only by the index in `DT_VERSYM`. The index
/// space is shared: 0 is local, 1 is the base version, and 2 up is either a
/// definition (`DT_VERDEF`) or a need (`DT_VERNEED`).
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
/// Set on a non-default version (`foo@V1`, not `foo@@V2`); only a naming reference.
const VERSYM_HIDDEN: u16 = 0x8000;

impl Versions {
    /// The version index of `.dynsym` entry `si`; no `DT_VERSYM` reads as 0, local.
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

    /// The version an undefined symbol needs: the image and the version name.
    fn wanted(&self, si: usize) -> Option<(&'static str, &'static str)> {
        self.need.get(&self.index(si)).copied()
    }
}

/// A loader must never trust the guest: reject metadata that reads past the file.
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
// The pipeline. Static and dynamic executables take the same path.
// ---------------------------------------------------------------------------

/// Where `DT_NEEDED` libraries are looked up when the caller names no sysroot.
///
/// A *fixture* path, not a system one: cold has no `ld.so.cache`, so the default
/// points at the sysroots committed under `examples/`, resolved at build time so
/// `cold run` works from any directory. The arches have separate trees.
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

/// Where libraries are looked for: `LD_LIBRARY_PATH`-style directories, searched
/// as given, then a sysroot prefix. cold has no `ld.so.cache`, so these are the
/// only two sources, and the explicit directories win.
#[derive(Default)]
pub struct SearchPath {
    /// Searched as given, in order, before the root.
    pub dirs: Vec<PathBuf>,
    /// The sysroot prefix. `None` means the fixture default for the guest's arch.
    pub root: Option<PathBuf>,
}

impl SearchPath {
    pub fn new(root: Option<PathBuf>, dirs: Vec<PathBuf>) -> SearchPath {
        SearchPath { dirs, root }
    }
}

/// What the guest sees of the filesystem: the legacy `--fs-mode`/`--fs-root` pair, or a stack
/// of `--layer` specs. The two are mutually exclusive (clap rejects the combination).
#[derive(Clone, Debug, Default)]
pub struct FsSpec {
    pub mode: FsMode,
    /// The directory the guest is confined to. `None` means the sysroot.
    pub root: Option<PathBuf>,
    /// The guest's working directory as the guest sees it; only chroot needs it.
    pub guest_cwd: Option<PathBuf>,
    /// `--layer` specs, in stack order (first = topmost). Empty means the legacy view.
    pub layers: Vec<String>,
}

impl FsSpec {
    /// The view to hand the runtime, once the sysroot is known. No `--layer` gives the
    /// legacy view, built exactly as before; `--layer` specs build a `FsView::Stack`, and when
    /// none of them is a `dir:`/`overlay:` base the sysroot is pushed at the bottom as a
    /// read-only `dir:` layer.
    fn resolve(&self, sysroot: &Path) -> Result<FsView, String> {
        if !self.layers.is_empty() {
            let mut specs = Vec::with_capacity(self.layers.len() + 1);
            for s in &self.layers {
                specs.push(parse_layer_spec(s).map_err(|e| format!("--layer {s:?}: {e}"))?);
            }
            let has_base = specs
                .iter()
                .any(|s| matches!(s, LayerSpec::Dir { .. } | LayerSpec::Overlay { .. }));
            if !has_base {
                specs.push(LayerSpec::Dir {
                    path: sysroot.as_os_str().as_bytes().to_vec(),
                    writable: false,
                });
            }
            let mut stack = LayerStack::from_specs(&specs)?;
            if let Some(cwd) = &self.guest_cwd {
                // Normalize through the stack itself, so the tracked cwd is absolute and
                // symlink-resolved like any other guest path.
                let mut buf = [0u8; GUEST_PATH_MAX];
                let n = stack
                    .resolve(cwd.as_os_str().as_bytes(), None, true, &mut buf)
                    .map_err(|e| format!("--guest-cwd {}: errno {e}", cwd.display()))?;
                stack.set_guest_cwd(&buf[..n]);
            }
            return Ok(FsView::Stack(stack));
        }
        let root = self.root.as_deref().unwrap_or(sysroot);
        let mut fs = FsRoot::new(self.mode, root.as_os_str().as_bytes());
        if self.mode == FsMode::Chroot {
            if let Some(cwd) = &self.guest_cwd {
                fs.set_guest_cwd(cwd.as_os_str().as_bytes());
            }
        }
        Ok(FsView::Legacy(fs))
    }
}

/// How cold was invoked, so a guest's `execve` can re-exec cold itself with the
/// new image. `flags` is the loader's own command line, already in CLI form, so
/// the new cold parses it exactly as this one did.
#[derive(Clone, Debug)]
pub struct ExecSpec {
    /// cold's own binary.
    pub exe: PathBuf,
    /// The loader flags to repeat, without the subcommand or the image.
    pub flags: Vec<String>,
}

/// Which engine runs the guest. `Native` is the in-process SIGTRAP path; `Hvf` runs the
/// guest at EL0 inside a cold-managed VM, which needs no `svc` patching and no x18 workaround.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Backend {
    #[default]
    Native,
    Hvf,
}

/// Everything about a load that is not the image or the guest's command line.
#[derive(Clone, Copy)]
pub struct LoadConfig<'a> {
    /// `None` lets the ELF header decide. A `Some` that disagrees with `e_machine`
    /// is an error rather than a silent override.
    pub arch: Option<ArchKind>,
    pub run: bool,
    pub search: &'a SearchPath,
    pub env: &'a EnvSpec,
    pub fs: &'a FsSpec,
    /// How to re-exec cold, for a guest `execve`.
    pub exec: Option<&'a ExecSpec>,
    /// The descriptor table an exec'd image inherits, as guest fd -> host fd.
    pub inherit_fds: &'a [(u64, i32)],
    /// How much cold says about itself; see [`sys::verbose`].
    pub verbose: u8,
    /// Which engine runs the guest.
    pub backend: Backend,
}

/// Load `path`, and with `run` execute it.
pub fn load(path: &Path, guest_args: &[String], cfg: &LoadConfig) -> Result<LoadReport, String> {
    let LoadConfig {
        arch,
        run,
        search,
        env,
        fs,
        exec,
        inherit_fds,
        verbose,
        backend,
    } = *cfg;
    sys::set_verbose(verbose);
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
    // Owned because Process::new takes it into the 'static runtime.
    let root = search.root.clone().unwrap_or_else(|| default_sysroot(arch));
    let fs = fs.resolve(&root)?;
    // Whether the guest runs in this process (the SIGTRAP engine), as opposed to the
    // HVF VM or the rv64 interpreter: only an aarch64 guest with the native backend does.
    let in_process = arch == ArchKind::AArch64 && backend == Backend::Native;
    // A natively executed guest must be position-independent: XNU rejects
    // MAP_JIT|MAP_FIXED, so the kernel has to choose the base address.
    if ehdr.e_type != ET_DYN && in_process {
        return Err(format!(
            "e_type {}: only ET_DYN (position-independent) guests can run natively — \
             XNU rejects MAP_JIT|MAP_FIXED, so the kernel must choose the base address",
            ehdr.e_type
        ));
    }

    // aarch64 runs natively, so the guest's memory is the process's; rv64 has no
    // execution engine here, so it is the interpreter's flat array.
    if backend == Backend::Hvf && arch != ArchKind::AArch64 {
        return Err("the hvf backend runs aarch64 guests only".into());
    }
    // From here on `backend == Backend::Hvf` implies aarch64.
    let mut host = HostMem;
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    let mut hvf_mem = (backend == Backend::Hvf).then(crate::hvf::HvfMem::new);
    #[cfg(feature = "rv64")]
    let mut flat = (arch == ArchKind::Riscv64).then(|| Memory::with_size(MEMORY_SIZE));
    let mem: &mut dyn Mem = match arch {
        ArchKind::AArch64 => match backend {
            Backend::Native => &mut host,
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            Backend::Hvf => hvf_mem.as_mut().expect("hvf memory for the hvf backend"),
            #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
            Backend::Hvf => return Err("the hvf backend needs macOS on aarch64".into()),
        },
        #[cfg(feature = "rv64")]
        ArchKind::Riscv64 => flat.as_mut().expect("flat memory for rv64"),
        #[cfg(not(feature = "rv64"))]
        ArchKind::Riscv64 => {
            return Err("built without the rv64 feature: cannot run an rv64 guest".into())
        }
    };

    let mut images = vec![Image::load("<main>", file, arch, mem)?];
    // A `PT_INTERP` naming musl's dynamic linker is handed off to the guest's own ld.so:
    // cold maps the executable and the interpreter but relocates neither, because musl's
    // `__dls2` self-relocates and loads `DT_NEEDED` itself through the guest's fs view.
    // glibc keeps the cold-as-ld.so path.
    let musl_handoff = arch == ArchKind::AArch64
        && interp_path(file, &images[0]).is_some_and(|p| {
            p.split(|&b| b == b'/')
                .next_back()
                .unwrap_or(p)
                .starts_with(b"ld-musl-")
        });
    let interp_idx = if musl_handoff {
        let p = interp_path(file, &images[0]).expect("checked above");
        // Read through the view: a host path in the legacy view, the stack in Stack mode.
        let bytes = fs
            .read_file(p)
            .map_err(|e| format!("PT_INTERP {}: errno {e}", String::from_utf8_lossy(p)))?;
        images.push(Image::load("<interp>", leak_bytes(bytes), arch, mem)?);
        Some(images.len() - 1)
    } else {
        None
    };
    if !musl_handoff {
        load_needed(&mut images, 0..1, &search.dirs, &root, arch, mem)?;
    }

    // TLS blocks come before relocation: a TP-relative reloc needs the placement. A musl
    // handoff skips this: the guest's ld.so allocates the TLS block and installs the TP.
    let a = arch.make();
    for img in &mut images {
        img.describe_tls(&*a)?;
    }
    let tp = if musl_handoff {
        0
    } else {
        setup_tls_region(&mut images, &*a, mem)?
    };
    // The loader runs guest code (ifunc resolvers, `__libc_early_init`) before
    // `run_guest` builds the runtime, so publish the TP as soon as the block exists.
    if !musl_handoff {
        runtime::set_tp(tp);
    }

    let scope = Scope::build(&images);
    let mut relocs_skipped = Vec::new();
    let all = 0..images.len();
    // cold's own implementations of guest symbols. Only the native engine can call
    // them (the stubs are host code), so the interpreter and the HVF backend get none:
    // under HVF the guest's own libc answers those symbols via real syscalls.
    let native_base = if run && in_process && !musl_handoff {
        runtime::install_native_stubs(mem)?
    } else {
        0
    };
    // Whoever runs the initialisers also relocates: a static PIE's own `__dls2`
    // applies its `DT_RELR`/`DT_RELA`, so doing it here too adds the bias twice.
    // A musl handoff relocates nothing either: the guest's ld.so does it all.
    let ctx = RelocCtx {
        images: &images,
        scope: &scope,
        a: &*a,
        native_base,
        tp,
    };
    let (mut relocs_applied, mut pending_ifunc) =
        if !musl_handoff && loader_runs_initialisers(&images[0])? {
            relocate(&ctx, all.start..all.end, mem, &mut relocs_skipped)?
        } else {
            (0, Vec::new())
        };
    // `svc`/`tpidr_el0` patching still applies to a handoff (the guest's syscalls and TLS
    // access must reach cold), but the images are not relocated: musl's `__dls2` does that.
    let (svc_patched, tp_patched) =
        patch_and_seal(&images, all.start..all.end, arch, mem, in_process)?.unwrap_or_default();
    // Under HVF cold cannot intercept `pthread_self`, and glibc's returns
    // `TP - 0x740` (struct pthread), not TP. Patch the `sub` to `nop` so it
    // returns TP, matching `mrs tpidr_el0`. glibc-only: musl's `pthread_self` is the raw read.
    let self_patched = if backend == Backend::Hvf && !musl_handoff {
        match crate::rtld::sym_addr(&images, &scope, "pthread_self") {
            Some(addr) => mem
                .bytes_mut(addr, 16)
                .map(aarch64::patch_pthread_self)
                .unwrap_or(0),
            None => 0,
        }
    } else {
        0
    };
    // ld.so's own data: filled in after relocation so a RELATIVE relocation cannot
    // overwrite it, and before any guest code, which may allocate or lock. glibc-only:
    // a musl handoff has no `_rtld_global` to fill.
    let rtld_hooks = if musl_handoff {
        0
    } else {
        install_tls_geometry(&images, &scope, &*a, mem)?;
        install_rtld_hooks(&images, &scope, mem)?
    };
    // A resolver is guest code, so only the native engine can call it, and only
    // when we are going to run. The crash dump is installed first so a faulting
    // resolver is reported rather than taking the loader down silently.
    let ifuncs = if !run || musl_handoff {
        // A musl handoff resolves ifuncs itself while applying its own relocations.
        0
    } else if in_process {
        sys::install_crash_handlers()?;
        let n = apply_ifuncs(&pending_ifunc, mem)?;
        relocs_applied += n;
        n
    } else if backend == Backend::Hvf {
        // cold cannot run guest code on the host, so the VM runs the resolvers on
        // the vCPU before the entry stub; run_vcpu seeds its pending queue from the
        // list handed over here, and each result is stored into its GOT slot.
        hand_pending_ifuncs_to_hvf(&mut pending_ifunc);
        0
    } else if pending_ifunc.is_empty() {
        0
    } else {
        // Dropping these would leave the resolver's own address in the GOT slot, so
        // the guest would call the resolver as if it were the implementation.
        return Err(format!(
            "{}: {} ifunc relocation(s), but only the native engine can call a resolver",
            images[0].name,
            pending_ifunc.len()
        ));
    };
    // ld.so calls this from `_dl_start`, before any initialiser; it is guest code.
    let early_init = if run && in_process && !musl_handoff {
        call_libc_early_init(&images, &scope)?
    } else {
        false
    };
    // A musl handoff starts at the interpreter's entry, not the executable's; musl's
    // ld.so then relocates the executable, loads its `DT_NEEDED` and runs the initialisers.
    let entry = match interp_idx {
        Some(i) => images[i].entry(),
        None => images[0].entry(),
    };
    let inits = if musl_handoff {
        Initialisers {
            run: Vec::new(),
            deferred: 0,
        }
    } else {
        init_functions(&images, all, mem)?
    };

    let mut verify = Vec::new();
    if images.len() > 1 {
        verify.push(format!(
            "dynamic: {} image(s), {relocs_applied} relocs, {svc_patched} svc patched, {self_patched} pthread_self patched",
            images.len()
        ));
        for img in &images {
            verify.push(format!("image {} bias={:#x}", img.name, img.bias));
        }
    }
    verify.push(format!("entry instruction: {:#010x}", mem.read_u32(entry)?));
    let blocks: Vec<String> = images
        .iter()
        .filter_map(|i| {
            i.tls
                .as_ref()
                .map(|t| format!("{}+{:#x}", i.name, t.tp_offset))
        })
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
        // Both engines run them before `e_entry`: the native entry stub calls them, and the
        // interpreter's register file lets the loader call each one directly.
        verify.push(format!("initialisers: {}", inits.run.len()));
    }
    if inits.deferred > 0 {
        // Not a gap: the guest's own libc runs these from `__libc_start_main`.
        verify.push(format!(
            "initialisers: {} left to the guest's libc",
            inits.deferred
        ));
    }
    if !pending_ifunc.is_empty() {
        // The names come from the IRELATIVE relocations, not from every
        // STT_GNU_IFUNC symbol: only the former are resolvers cold calls.
        let names: Vec<&str> = pending_ifunc
            .iter()
            .map(|p| p.name)
            .filter(|n| !n.is_empty())
            .collect();
        verify.push(format!(
            "ifunc: {} resolver(s) {}{}",
            pending_ifunc.len(),
            if ifuncs > 0 {
                "called"
            } else {
                "deferred (no --run)"
            },
            if names.is_empty() {
                String::new()
            } else {
                format!(" [{}]", names.join(", "))
            }
        ));
    }
    for p in images[0].loads() {
        verify.push(format!(
            "PT_LOAD vaddr {:#x} filesz {:#x} memsz {:#x} flags {:#x}",
            p.vaddr, p.filesz, p.memsz, p.flags
        ));
    }

    // Running the guest hands the images to the runtime, so take what is needed now.
    let bias = images[0].bias;
    let segments = images[0].loads().count();

    let mut guest_exit = None;
    if run {
        let (code, rtld_slots) = match arch {
            ArchKind::AArch64 => {
                let musl_at_base = interp_idx.map(|i| images[i].bias);
                // Cloned into the 'static Process (as is `exec` next); the borrowed config keeps its own.
                let mut rt = Process::new(
                    images,
                    scope,
                    search.dirs.clone(),
                    root,
                    tp,
                    native_base,
                    fs,
                );
                if let Some(at_base) = musl_at_base {
                    rt.set_musl(at_base);
                }
                rt.set_exec(exec.cloned());
                if !inherit_fds.is_empty() {
                    // Owned for the same reason: the table lives in the 'static Process.
                    rt.set_inherit_fds(inherit_fds.to_vec());
                }
                match backend {
                    Backend::Native => {
                        runtime::run_guest(rt, entry, &inits.run, guest_args, env, mem)?
                    }
                    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
                    Backend::Hvf => runtime::run_guest_hvf(
                        rt,
                        entry,
                        &inits.run,
                        guest_args,
                        env,
                        hvf_mem.as_mut().expect("hvf memory for the hvf backend"),
                    )?,
                    #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
                    Backend::Hvf => unreachable!("rejected above"),
                }
            }
            #[cfg(feature = "rv64")]
            ArchKind::Riscv64 => runtime::run_guest_interp(
                flat.take().expect("flat memory for rv64"),
                &images,
                &scope,
                entry,
                &inits.run,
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
        guest_exit = Some(code);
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
        guest_exit,
    })
}

/// Where ld.so looks for a `DT_NEEDED` name inside a sysroot, in order.
const SYSROOT_SUBDIRS: [&str; 3] = ["", "lib", "usr/lib"];

/// Read `path` and hand the bytes to the loader for the rest of the process.
///
/// An `Image` borrows its names and section bodies from the file and the loader's
/// state lives in a `static Mutex<Process>`, so the borrow has to be `'static`.
/// Leaking is honest: the loader never unmaps anything either.
pub(crate) fn read_leaked(path: &Path) -> Result<&'static [u8], String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(leak_bytes(bytes))
}

/// The same for bytes already in memory (a `PT_INTERP` read through the fs view).
pub(crate) fn leak_bytes(bytes: Vec<u8>) -> &'static [u8] {
    Box::leak(bytes.into_boxed_slice())
}

/// The same for a name that came from guest memory, which has no lifetime to borrow. The
/// leak is load-bearing: the loader never unmaps anything, so the bytes stay resident anyway.
pub(crate) fn leak_str(s: &str) -> &'static str {
    Box::leak(Box::from(s))
}

pub(crate) fn find_library(dirs: &[PathBuf], root: &Path, name: &str) -> Result<PathBuf, String> {
    // Paths are moved, not rendered, so a miss costs no allocation; the message is
    // built only when every candidate has failed.
    let mut tried = Vec::new();
    for dir in dirs {
        let path = dir.join(name);
        if path.is_file() {
            return Ok(path);
        }
        tried.push(path);
    }
    for sub in SYSROOT_SUBDIRS {
        let path = root.join(sub).join(name);
        if path.is_file() {
            return Ok(path);
        }
        tried.push(path);
    }
    let tried: Vec<String> = tried.iter().map(|p| p.display().to_string()).collect();
    Err(format!("{name}: not found (tried {})", tried.join(", ")))
}

/// The image whose *basename* is `name`'s, which is how a `DT_NEEDED` string
/// names a library cold loaded from a path. Basename, not suffix: `ends_with`
/// would make `dlopen("plug.so")` match `libdlopenplug.so`.
pub(crate) fn find_image(images: &[Image], name: &str) -> Option<usize> {
    let want = Path::new(name).file_name()?;
    images
        .iter()
        .position(|i| Path::new(&i.name).file_name() == Some(want))
}

/// Load each `DT_NEEDED` library of the images in `group`, appending to `images`.
pub(crate) fn load_needed(
    images: &mut Vec<Image>,
    group: Range<usize>,
    dirs: &[PathBuf],
    root: &Path,
    arch: ArchKind,
    mem: &mut dyn Mem,
) -> Result<(), String> {
    // Breadth-first: `Scope::build` keeps the first definition, so load order wins.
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
/// A symbol is stored as the index of the image that defines it plus its index in
/// that image's `.dynsym`, not as a finished address: a TLS symbol's `st_value`
/// is an offset inside that image's block, so only the owner can resolve it.
///
/// A name can have several definitions, so each keeps every candidate in
/// precedence order and [`Scope::lookup`] picks between them by version.
/// Precedence is ld.so's: strong beats weak, then the first image wins.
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
    /// `dlopen` needs this: a `RTLD_LOCAL` library is searched before the global
    /// scope but never added to it, so its scope is its own dependency closure
    /// plus the images the guest started with.
    pub(crate) fn build_over(images: &[Image], order: impl Iterator<Item = usize>) -> Scope {
        let mut syms: HashMap<&'static str, Vec<(usize, usize)>> = HashMap::new();
        for idx in order {
            let img = &images[idx];
            for (si, sym) in img.dynsyms().iter().enumerate() {
                // An unnamed symbol is a section symbol (`st_name` 0), and inserting
                // it under "" would make it answer for the null symbol index.
                if !sym.defined || sym.bind == STB_LOCAL || sym.name.is_empty() {
                    continue;
                }
                let cands = syms.entry(sym.name).or_default();
                if sym.bind == STB_WEAK {
                    cands.push((idx, si));
                } else {
                    // Before the first weak definition, so strong ones keep order.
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
    /// `from` is `None` when the reference is cold's own, and no image is then
    /// entitled to the same-image exemption below.
    ///
    /// The rules are ld.so's, and the asymmetry between them is the point:
    ///
    /// - A versioned reference takes the definition that names that version, or
    ///   else an unversioned one — which is what lets a binary linked against a
    ///   versioned library still run against an older unversioned one.
    /// - An unversioned reference takes the first definition that is not hidden:
    ///   the default version (`foo@@V2`) answers, a non-default (`foo@V1`) does not.
    /// - Hidden means "not offered to *other* images", not "invisible": libc
    ///   exports `_res` only as the hidden `_res@GLIBC_2.17` and still relocates
    ///   against it from inside itself.
    ///
    /// A versioned definition is never a fallback for a versioned reference.
    pub(crate) fn lookup(
        &self,
        images: &[Image],
        from: Option<usize>,
        name: &str,
        version: Option<&str>,
    ) -> Option<(usize, usize)> {
        let cands = self.syms.get(name)?;
        let offered =
            |&(oi, osi): &(usize, usize)| Some(oi) == from || !images[oi].versions.hidden(osi);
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

/// The owner index for a value in no image: a weak undefined symbol (0) or a stub.
const NO_IMAGE: usize = usize::MAX;

/// A symbol a relocation resolved to.
struct Resolved {
    owner: usize,
    value: u64,
    size: u64,
    stype: u8,
    name: &'static str,
}

/// A deferred ifunc: where the result goes, the resolver to call, and what to add.
pub(crate) struct PendingIfunc {
    pub(crate) target: u64,
    pub(crate) resolver: u64,
    pub(crate) addend: i64,
    pub(crate) name: &'static str,
}

/// What every relocation in one pass shares: the images, the scope they resolve in,
/// the arch's classification, and the two addresses a symbol's value is relative to.
pub(crate) struct RelocCtx<'a> {
    pub(crate) images: &'a [Image],
    pub(crate) scope: &'a Scope,
    pub(crate) a: &'a dyn Arch,
    /// cold's own stub page, or 0. See [`runtime::native_stub_addr`].
    pub(crate) native_base: u64,
    /// The shared TLS region's base, or 0. See [`reloc_target`].
    pub(crate) tp: u64,
}

/// Apply RELA + JMPREL for the images in `group`, returning the count and the
/// IRELATIVE (ifunc) relocations that still need a resolver call.
///
/// IRELATIVE cannot be applied here: its addend is a *function to call*, and the
/// call has to wait until every other relocation is done (a resolver may read
/// relocated data) and until the `svc` rewrite is in place (a resolver may
/// syscall). `apply_ifuncs` does it afterwards.
///
/// `group` is a range because `dlopen` relocates only what it just loaded.
pub(crate) fn relocate(
    ctx: &RelocCtx,
    group: Range<usize>,
    mem: &mut dyn Mem,
    skipped: &mut Vec<u32>,
) -> Result<(usize, Vec<PendingIfunc>), String> {
    let images = ctx.images;
    let mut ifuncs = Vec::new();
    let mut applied = 0;
    // Libraries first, then main: both see the full scope.
    for idx in (group.start..group.end).rev() {
        let img = &images[idx];
        let Some(d) = &img.dyninfo else { continue };
        for (off, size) in [(d.rela, d.relasz), (d.jmprel, d.pltrelsz)] {
            if off != 0 && size != 0 {
                applied += apply_rela_table(ctx, idx, off, size, mem, &mut ifuncs, skipped)?;
            }
        }
        if d.relr != 0 && d.relrsz != 0 {
            applied += apply_relr_table(images, idx, d.relr, d.relrsz, ctx.tp, mem)?;
        }
    }
    // A `PT_TLS` relocation was applied to the live TLS block, not to the image's
    // own `.tdata` — see [`reloc_target`]. But `l_tls_initimage` points at the
    // image and `_dl_allocate_tls_init` copies *that* into every new thread's
    // block, so refresh the image from the block, which is the same bytes.
    for idx in group {
        let img = &images[idx];
        let Some(t) = img.tls.as_ref() else { continue };
        if t.filesz == 0 {
            continue;
        }
        mem.copy_within(ctx.tp + t.tp_offset, img.bias + t.vaddr, t.filesz as usize)?;
    }
    Ok((applied, ifuncs))
}

/// Whether `img` has a general-dynamic TLS relocation (`DTPMOD64`/`DTPREL64`), which feeds
/// `__tls_get_addr` and so needs a DTV cold does not build. Used to refuse such libraries
/// at `dlopen` time rather than resolving them against a DTV that does not exist.
pub(crate) fn image_has_general_dynamic_tls(img: &Image, a: &dyn Arch) -> Result<bool, String> {
    let Some(d) = &img.dyninfo else {
        return Ok(false);
    };
    for (off, size) in [(d.rela, d.relasz), (d.jmprel, d.pltrelsz)] {
        if off == 0 || size == 0 {
            continue;
        }
        let mut r = Reader::at(img.file, off as usize);
        while (r.pos() as u64) < off + size {
            let _offset = r.u64()?;
            let info = r.u64()?;
            let _addend = r.i64()?;
            let rtype = (info & 0xffff_ffff) as u32;
            let kind = a.dyn_kind(rtype);
            // `TLSDESC` is the general-dynamic spelling of the same thing.
            if matches!(kind, DynKind::TlsDtpmod | DynKind::TlsDtprel)
                || rtype == crate::aarch64::R_AARCH64_TLS_TLSDESC
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Call one ifunc resolver and return the address it picked.
///
/// A resolver is guest code, so the trap handler has to be live first. glibc's
/// resolvers read `dl_hwcap`, which is zero here, so they return the generic ones.
pub(crate) fn call_ifunc_resolver(resolver: u64) -> Result<u64, String> {
    sys::install_trap_handler(runtime::trap_handler)?;
    let f: extern "C" fn() -> u64 = unsafe { std::mem::transmute(resolver as usize) };
    let addr = f();
    if addr == 0 {
        return Err(format!(
            "ifunc resolver at {resolver:#x} returned 0; the guest's resolver is broken"
        ));
    }
    Ok(addr)
}

/// Call each deferred resolver and store what it returns. Runs after relocation.
pub(crate) fn apply_ifuncs(pending: &[PendingIfunc], mem: &mut dyn Mem) -> Result<usize, String> {
    for p in pending {
        let addr = call_ifunc_resolver(p.resolver)?;
        mem.write_u64(p.target, addr.wrapping_add(p.addend as u64))?;
    }
    Ok(pending.len())
}

/// Hand the deferred ifuncs to the hvf backend, which runs the resolvers on the vCPU
/// before the entry stub (see [`crate::hvf::PENDING_IFUNCS`]). Only reachable on
/// macOS/aarch64 — elsewhere the hvf backend is rejected before relocation.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn hand_pending_ifuncs_to_hvf(pending: &mut Vec<PendingIfunc>) {
    *crate::hvf::PENDING_IFUNCS
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = std::mem::take(pending);
}

#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
fn hand_pending_ifuncs_to_hvf(_pending: &mut Vec<PendingIfunc>) {}

fn apply_rela_table(
    ctx: &RelocCtx,
    img_idx: usize,
    rela_off: u64,
    rela_sz: u64,
    mem: &mut dyn Mem,
    ifunc_out: &mut Vec<PendingIfunc>,
    skipped: &mut Vec<u32>,
) -> Result<usize, String> {
    let RelocCtx {
        images,
        scope,
        a,
        native_base,
        tp,
    } = *ctx;
    let img = &images[img_idx];
    let mut n = 0;
    let mut r = Reader::at(img.file, rela_off as usize);
    while (r.pos() as u64) < rela_off + rela_sz {
        let offset = r.u64()?;
        let info = r.u64()?;
        let addend = r.i64()?;
        let rtype = (info & 0xffff_ffff) as u32;
        let sym_idx = (info >> 32) as u32;
        // A target outside the image would be a wild write. The offset is a
        // link-time vaddr, so it is bounded by the vaddr range, not by the span.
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
        // Every kind but RELATIVE/IRELATIVE needs the symbol; the owner reads it.
        let sym = if matches!(kind, DynKind::Relative | DynKind::Irelative) {
            None
        } else if sym_idx == 0 {
            // Symbol 0 is the null symbol: the addend alone carries the value.
            Some(Resolved {
                owner: img_idx,
                value: 0,
                size: 0,
                stype: 0,
                name: "",
            })
        } else {
            let s = dynsym(img, sym_idx)?;
            let (name, bind) = (s.name, s.bind);
            let want = img.versions.wanted(sym_idx as usize).map(|(_, v)| v);
            match scope.lookup(images, Some(img_idx), name, want) {
                Some((owner, si)) => {
                    // cold's own stub wins across images, so `pthread_self` hits it.
                    match (owner != img_idx)
                        .then(|| runtime::native_stub_addr(native_base, name))
                        .flatten()
                    {
                        Some(at) => Some(Resolved {
                            owner: NO_IMAGE,
                            value: at,
                            size: 0,
                            stype: 0,
                            name,
                        }),
                        None => {
                            let s = &images[owner].dynsyms()[si];
                            Some(Resolved {
                                owner,
                                value: s.value,
                                size: s.size,
                                stype: s.stype,
                                name: s.name,
                            })
                        }
                    }
                }
                // Weak undefined symbols resolve to 0 (ELF rule).
                None if bind == STB_WEAK => Some(Resolved {
                    owner: NO_IMAGE,
                    value: 0,
                    size: 0,
                    stype: 0,
                    name,
                }),
                None => {
                    return Err(match want {
                        Some(v) => format!("{}: unresolved symbol '{name}@{v}'", img.name),
                        None => format!("{}: unresolved symbol '{name}'", img.name),
                    });
                }
            }
        };
        match kind {
            DynKind::Relative => mem.write_u64(target, img.bias.wrapping_add(addend as u64))?,
            DynKind::Sym => {
                let r = sym.unwrap();
                let base = if r.owner == NO_IMAGE {
                    0
                } else {
                    images[r.owner].bias
                };
                let addr = base.wrapping_add(r.value);
                if r.stype == STT_GNU_IFUNC {
                    // The value is a resolver, not the function; calling it waits.
                    ifunc_out.push(PendingIfunc {
                        target,
                        resolver: addr,
                        addend,
                        name: r.name,
                    });
                } else {
                    mem.write_u64(target, addr.wrapping_add(addend as u64))?;
                }
            }
            DynKind::Copy => {
                let r = sym.unwrap();
                if r.size > img.span() {
                    return Err(format!(
                        "{}: COPY relocation is {:#x} bytes, larger than the image",
                        img.name, r.size
                    ));
                }
                let src = if r.owner == NO_IMAGE {
                    0
                } else {
                    images[r.owner].bias + r.value
                };
                mem.copy_within(src, target, r.size as usize)?;
            }
            // TP-relative: where the owner's block sits, plus the symbol's offset.
            DynKind::TlsTprel => {
                let r = sym.unwrap();
                let at = if r.owner == NO_IMAGE {
                    0
                } else {
                    images[r.owner].tls.as_ref().map_or(0, |t| t.tp_offset)
                };
                mem.write_u64(target, at.wrapping_add(r.value).wrapping_add(addend as u64))?;
            }
            // Offset inside the module's block, no TP involved.
            DynKind::TlsDtprel => {
                let r = sym.unwrap();
                mem.write_u64(target, r.value.wrapping_add(addend as u64))?;
            }
            // One module, so every TLS symbol belongs to module 1.
            DynKind::TlsDtpmod => mem.write_u64(target, 1)?,
            DynKind::Irelative => ifunc_out.push(PendingIfunc {
                target,
                resolver: img.bias.wrapping_add(addend as u64),
                addend: 0,
                name: img.ifunc_at(addend as u64).unwrap_or_default(),
            }),
            // Not applied, so not counted: a guest with an unimplemented
            // relocation type must not look fully relocated.
            DynKind::Unsupported(t) => {
                skipped.push(t);
                continue;
            }
        }
        n += 1;
    }
    Ok(n)
}

/// The dynsym entry `sym_idx` names.
fn dynsym(img: &Image, sym_idx: u32) -> Result<&DynSym, String> {
    img.dynsyms()
        .get(sym_idx as usize)
        .ok_or_else(|| format!("{}: dynsym index {sym_idx} is out of range", img.name))
}

/// Lay every module's TLS block out in one region and return the thread pointer.
///
/// There is only one `TPIDR_EL0`, so all modules share it. The main executable
/// uses local-exec, so the linker baked `st_value + gap` into its instructions
/// and its block must sit at exactly `gap`. A shared library reaches its block
/// through an `R_*_TLS_TPREL64` relocation that *we* fill in, so any offset
/// congruent to its gap modulo its alignment is correct and it packs after.
///
/// A region is allocated even when no module has a `PT_TLS`: libc reaches `errno`
/// at a *negative* offset (`TP - 0xa4` in musl), so `TP = 0` faults on the first
/// failed syscall.
fn setup_tls_region(images: &mut [Image], a: &dyn Arch, mem: &mut dyn Mem) -> Result<u64, String> {
    // The TCB lives at TP itself, so a packed block starts after it.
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
    // `TCB_HEADROOM` is the space below TP for `errno` and the pthread struct; the
    // page above TP is always mapped so a guest with no `PT_TLS` still has a TP.
    // `TLS_SURPLUS` rides on top for `dlopen`ed modules' blocks.
    let above = align_up(tls_region_end(images, a), PAGE_SIZE).max(PAGE_SIZE) + TLS_SURPLUS;
    let base = mem.alloc((TCB_HEADROOM + above) as usize)? + TCB_HEADROOM;
    for img in images.iter() {
        let Some(tls) = &img.tls else { continue };
        let src = &img.file[tls.offset as usize..(tls.offset + tls.filesz) as usize];
        mem.copy_to(base + tls.tp_offset, src)?;
    }
    // The TCB. aarch64 glibc uses `TLS_DTV_AT_TP`, so `tcbhead_t` is
    // `{ dtv, private }`: `TP[0]` is the dynamic thread vector and `TP[8]` is
    // `private`, not the self-pointer the name suggests.
    //
    // `TP[0] = TP` is a placeholder, not a real dtv. `run_guest` calls ld.so's
    // `_dl_allocate_tls(tp)` after `setup_rtld_global`, which overwrites `TP[0]`
    // with a real dtv — this write only covers the window before that call, where
    // nothing reads `TP[0]` as a dtv (all TLS access is local-exec, rewritten to traps).
    if a.tls_tcb_size() > 0 {
        mem.write_u64(base, base)?;
        mem.write_u64(base + 8, 0)?;
    }
    Ok(base)
}

/// The first offset at or after `cursor` that is congruent to `gap` modulo
/// `align`: the whole freedom a shared library's block has.
pub(crate) fn pack_tls_offset(cursor: u64, gap: u64, align: u64) -> u64 {
    debug_assert!(
        align.is_power_of_two(),
        "PT_TLS align is checked in describe_tls"
    );
    cursor + (gap.wrapping_sub(cursor) & (align - 1))
}

/// How much static TLS the region holds above `TP`: the last module's block end.
pub(crate) fn tls_region_end(images: &[Image], a: &dyn Arch) -> u64 {
    images
        .iter()
        .filter_map(|i| i.tls.as_ref())
        .map(|t| t.tp_offset + t.memsz)
        .fold(a.tls_tcb_size(), u64::max)
}

/// How many 8-byte words one `DT_RELR` bitmap entry covers: its upper 63 bits.
const RELR_BITMAP_WORDS: u64 = 63;
/// `DT_RELR`: `R_*_RELATIVE` relocations in a bitmap form.
///
/// An even word is an address to relocate; an odd word is a bitmap of the 63
/// words that follow the previous address. Every entry means `*place += bias`,
/// which is why the table needs no symbol and no type.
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

/// One `DT_RELR` target: `*place += bias`, where the stored value is the addend.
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

/// The initialisers cold will run, and how many it left to the guest's libc.
pub(crate) struct Initialisers {
    pub(crate) run: Vec<u64>,
    pub(crate) deferred: usize,
}

/// The initialisers to run before `e_entry`, in ld.so's order: dependencies first
/// (the group is walked in reverse), and within one image `DT_INIT` before
/// `DT_INIT_ARRAY`. An array entry of 0 or -1 means "skip".
pub(crate) fn init_functions(
    images: &[Image],
    group: Range<usize>,
    mem: &dyn Mem,
) -> Result<Initialisers, String> {
    let mut out = Initialisers {
        run: Vec::new(),
        deferred: 0,
    };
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

/// Whether cold plays ld.so for this image, and so relocates it and runs its
/// initialisers.
///
/// The `PT_INTERP` path of an image, without its NUL terminator, or `None` for a static image.
fn interp_path<'a>(file: &'a [u8], img: &Image) -> Option<&'a [u8]> {
    let p = img.phdrs.iter().find(|p| p.p_type == PT_INTERP)?;
    let start = p.offset as usize;
    let end = file[start..].iter().position(|&b| b == 0)? + start;
    Some(&file[start..end])
}

/// A `PT_INTERP` means cold stands in for ld.so; a static PIE carries its own
/// `__dls2`/`__dls3` and does both itself. ELF has no flag for "I bring a dynamic
/// linker", so cold reads it off the shape: `DF_1_PIE`, no interpreter, no
/// dependencies, and initialisers to run. A freestanding PIE has none of those.
fn loader_runs_initialisers(img: &Image) -> Result<bool, String> {
    if img.phdrs.iter().any(|p| p.p_type == PT_INTERP) {
        return Ok(true);
    }
    if let Some(d) = &img.dyninfo {
        let static_pie = d.flags_1 & DF_1_PIE != 0
            && d.needed.is_empty()
            && (d.init != 0 || d.init_arraysz != 0);
        if static_pie {
            return Ok(false);
        }
    }
    Ok(!img.defines_libc_start_main()?)
}

/// Rewrite every `svc #0` to `brk #BRK_SYSCALL` in exec segments, then seal them RX.
/// Returns `None` for an arch with no CPU engine: the interpreter's flat memory is
/// never executed, so it has no trap sites and nothing to seal.
///
/// The patching is the in-process engine's trap mechanism; the HVF backend gets its
/// syscalls from the EL1 vector instead and runs `tpidr_el0` natively, so for it only
/// the seal runs.
pub(crate) fn patch_and_seal(
    images: &[Image],
    group: Range<usize>,
    arch: ArchKind,
    mem: &mut dyn Mem,
    patch: bool,
) -> Result<Option<(usize, usize)>, String> {
    if arch != ArchKind::AArch64 {
        return Ok(None);
    }
    // One slice borrow for both passes over the group.
    let imgs = &images[group];
    check_seal_ranges(imgs, mem)?;
    let mut patched = 0;
    let mut tp_patched = 0;
    if patch {
        for img in imgs {
            for p in img.exec_loads() {
                let seg = img.addr(p.vaddr);
                // Still writable here: the seal below happens after the patch.
                let code = mem.bytes_mut(seg, p.filesz as usize)?;
                let (s, t) = aarch64::patch_code(code);
                patched += s;
                tp_patched += t;
            }
        }
    }
    for img in imgs {
        for p in img.exec_loads() {
            mem.seal_exec(img.addr(p.vaddr), p.memsz)?;
        }
    }
    Ok(Some((patched, tp_patched)))
}

/// `mprotect` rounds the range *out* to whole pages of the address space's own
/// granularity (16 KiB on Apple Silicon), so an executable segment's seal can reach
/// into the next segment. A *writable* segment inside that rounding would fault on
/// the guest's first store, so reject the image up front. The rounding must match
/// `Mem::page_range`.
fn check_seal_ranges(images: &[Image], mem: &dyn Mem) -> Result<(), String> {
    let page = mem.page_size();
    for img in images {
        for x in img.exec_loads() {
            let (seal_start, seal_end) = mem.page_range(img.addr(x.vaddr), x.memsz);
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
const AT_BASE: u64 = 7;
const AT_ENTRY: u64 = 9;
const AT_UID: u64 = 11;
const AT_EUID: u64 = 12;
const AT_GID: u64 = 13;
const AT_EGID: u64 = 14;
const AT_SECURE: u64 = 23;
const AT_RANDOM: u64 = 25;
const AT_EXECFN: u64 = 31;
const AT_MINSIGSTKSZ: u64 = 51;
/// What the arm64 kernel reports in `AT_MINSIGSTKSZ` at minimum: `MINSIGSTKSZ` from
/// `arch/arm64/include/uapi/asm/signal.h` (it adds SVE context on top at runtime; cold's
/// own signal frame is smaller than the kernel's, so the base is a safe value).
pub(crate) const ARM64_MINSIGSTKSZ: u64 = 5120;
/// How many `(tag, value)` pairs the auxv carries, not counting `AT_NULL`.
const AUXV_LEN: usize = 14;

/// Build the initial process stack at the top of `stack_base..+STACK_SIZE` and
/// return the value SP should have at `e_entry` (16-byte aligned) and the address
/// of the auxv array. From the top down: the argv/envp/AT_RANDOM strings, then
/// `[argc][argv..][NULL][envp..][auxv..][AT_NULL]`.
/// `at_base` is `AT_BASE`, the interpreter's load address (0 when there is none).
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_initial_stack<S: AsRef<str>>(
    stack_base: u64,
    guest_args: &[S],
    env: &[(String, String)],
    phdr: u64,
    phnum: u64,
    entry: u64,
    at_base: u64,
    mem: &mut dyn Mem,
) -> Result<(u64, u64), String> {
    let env_strs: Vec<String> = env.iter().map(|(k, v)| format!("{k}={v}")).collect();
    // argc, argv, NULL, envp, NULL, the auxv pairs, AT_NULL, and one spare word.
    let ptrs_len = (1 + guest_args.len() + 1 + env_strs.len() + 1 + AUXV_LEN * 2 + 2) * 8;
    let strings_len = guest_args
        .iter()
        .map(|s| s.as_ref().len() + 1)
        .sum::<usize>()
        + env_strs.iter().map(|s| s.len() + 1).sum::<usize>()
        + AT_RANDOM_LEN
        + 1;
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
        argv.push(place_str(a.as_ref(), mem)?);
    }
    let mut envp = Vec::with_capacity(env_strs.len());
    for e in &env_strs {
        envp.push(place_str(e, mem)?);
    }
    let random_ptr = place_str(
        "\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10",
        mem,
    )?;

    let auxv: [(u64, u64); AUXV_LEN] = [
        (AT_PHDR, phdr),
        (AT_PHENT, PHDR_SIZE as u64),
        (AT_PHNUM, phnum),
        (AT_PAGESZ, PAGE_SIZE),
        (AT_BASE, at_base),
        (AT_ENTRY, entry),
        (AT_UID, sys::uid()),
        (AT_EUID, sys::euid()),
        (AT_GID, sys::gid()),
        (AT_EGID, sys::egid()),
        (AT_SECURE, 0),
        (AT_RANDOM, random_ptr),
        (AT_EXECFN, argv.first().copied().unwrap_or(0)),
        // glibc's sysconf_sigstksz asserts this is non-zero.
        (AT_MINSIGSTKSZ, ARM64_MINSIGSTKSZ),
    ];

    let mut sp = str_area & !(STACK_ALIGN as u64 - 1);
    sp -= ptrs_len as u64;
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
    // argc, argv + NULL, envp + NULL, then the auxv pairs.
    let auxv_ptr = sp + 8 * (1 + argv.len() + 1 + envp.len() + 1) as u64;
    for (k, v) in &auxv {
        put(*k, mem)?;
        put(*v, mem)?;
    }
    put(AT_NULL, mem)?;
    put(0, mem)?;
    Ok((sp, auxv_ptr))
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
    /// `DT_HASH` (SysV) and `DT_GNU_HASH`, either of which gives the dynsym count.
    hash: u64,
    gnu_hash: u64,
    /// `DT_RELR` / `DT_RELRSZ`: `R_*_RELATIVE` relocations in a bitmap form.
    relr: u64,
    relrsz: u64,
    /// `DT_FLAGS_1`: `DF_1_PIE` marks a position-independent executable.
    flags_1: u64,
    /// `DT_VERSYM` / `DT_VERNEED` / `DT_VERDEF` and their counts.
    versym: u64,
    verneed: u64,
    verneednum: u64,
    verdef: u64,
    verdefnum: u64,
}

/// `file` is `'static` because `DynInfo` keeps the `DT_NEEDED` names from it.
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
        flags_1: 0,
        relrsz: 0,
        versym: 0,
        verneed: 0,
        verneednum: 0,
        verdef: 0,
        verdefnum: 0,
    };
    // DT_STRTAB may come after DT_NEEDED, so collect the offsets and resolve later.
    let mut needed_offs = Vec::new();
    let mut r = Reader::at(file, d.offset as usize);
    loop {
        let tag = r.i64()?;
        let val = r.u64()?;
        match tag {
            DT_NULL => break,
            DT_NEEDED => needed_offs.push(val),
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
            DT_FLAGS_1 => info.flags_1 = val,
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
            // The offset is a u64 in the file; truncating it could name a different string.
            let off = u32::try_from(off).map_err(|_| "DT_NEEDED offset too large".to_string())?;
            info.needed.push(str_at(strtab, off)?);
        }
    }
    // The relocation loops compare a cursor against `off + size`, so a table that runs
    // past the file has to be refused here rather than wrap there.
    for (off, size) in [
        (info.rela, info.relasz),
        (info.jmprel, info.pltrelsz),
        (info.relr, info.relrsz),
    ] {
        if off != 0
            && size != 0
            && off
                .checked_add(size)
                .is_none_or(|end| end > file.len() as u64)
        {
            return Err(format!(
                "DT table {off:#x}+{size:#x} is past the end of the file ({:#x})",
                file.len()
            ));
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
    use crate::mem::MemMap;
    #[cfg(feature = "rv64")]
    use crate::rtld::build_link_map;
    use crate::rtld::{dtv_slotinfo, global, linkmap, rtld_hooks};

    /// A synthetic image: one `PT_LOAD` over `file` and no dynamic section. Enough for
    /// the relocation and scope code, which reads only `file`, `bias` and the phdrs.
    fn image(name: &'static str, file: Vec<u8>, bias: u64, vaddr: u64, memsz: u64) -> Image {
        Image {
            name,
            file: Box::leak(file.into_boxed_slice()),
            ehdr: Ehdr {
                e_type: ET_DYN,
                machine: EM_AARCH64,
                entry: 0,
                phoff: 0,
                shoff: 0,
                phnum: 1,
                shnum: 0,
                shstrndx: 0,
            },
            phdrs: vec![Phdr {
                p_type: PT_LOAD,
                flags: PF_R | PF_W,
                offset: 0,
                vaddr,
                filesz: memsz,
                memsz,
                align: PAGE_SIZE,
            }],
            bias,
            dyninfo: None,
            dynsyms: Vec::new(),
            versions: Versions::default(),
            tls: None,
            map: 0,
        }
    }

    /// One defined global symbol, for the scope tests.
    fn global_sym(name: &'static str, value: u64) -> DynSym {
        DynSym {
            name,
            value,
            size: 0,
            stype: 0,
            bind: STB_GLOBAL,
            defined: true,
        }
    }

    /// A `DynInfo` with only the fields `dynsym_count` reads.
    fn dyninfo(symtab: u64, strtab: u64, hash: u64, gnu_hash: u64) -> DynInfo {
        DynInfo {
            needed: Vec::new(),
            symtab,
            strtab,
            rela: 0,
            relasz: 0,
            jmprel: 0,
            pltrelsz: 0,
            init: 0,
            init_array: 0,
            init_arraysz: 0,
            hash,
            gnu_hash,
            relr: 0,
            relrsz: 0,
            flags_1: 0,
            versym: 0,
            verneed: 0,
            verneednum: 0,
            verdef: 0,
            verdefnum: 0,
        }
    }

    fn put_u32(file: &mut [u8], at: usize, v: u32) {
        file[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }

    /// A PIE's last `.dynsym` entries are undefined imports, which `.gnu.hash` never
    /// indexes, so the bucket walk stops at symoffset; the strtab-adjacency bound must
    /// win. Layout: gnu.hash at 0x40 whose single bucket names sym 1 with a terminated
    /// chain (walk derives 2), then 5 syms at 0x100 — two defined, three imports —
    /// with the strtab immediately after them.
    #[test]
    fn dynsym_count_covers_undefined_imports_beyond_the_gnu_hash_walk() {
        const GNU_HASH: usize = 0x40;
        const SYMTAB: usize = 0x100;
        const TOTAL: u64 = 5;
        let strtab = (SYMTAB + TOTAL as usize * SYM_SIZE) as u64;
        let names = b"\0foo\0bar\0imp1\0imp2\0imp3\0";
        let mut file = vec![0u8; strtab as usize + names.len()];
        put_u32(&mut file, GNU_HASH, 1); // nbuckets
        put_u32(&mut file, GNU_HASH + 4, 1); // symoffset
        put_u32(&mut file, GNU_HASH + 8, 1); // bloom_size
        put_u32(&mut file, GNU_HASH + 12, 0); // bloom_shift
        put_u32(&mut file, GNU_HASH + 24, 1); // bucket[0] = sym 1 (bloom occupies +16..+24)
        put_u32(&mut file, GNU_HASH + 28, 1); // chain[0] terminated -> the walk yields 2
        for i in 0..TOTAL as usize {
            let at = SYMTAB + i * SYM_SIZE;
            let (name, shndx) = match i {
                0 => (1, 1),          // "foo", defined
                1 => (5, 1),          // "bar", defined
                2 => (9, SHN_UNDEF),  // "imp1"
                3 => (14, SHN_UNDEF), // "imp2"
                _ => (19, SHN_UNDEF), // "imp3"
            };
            file[at..at + 4].copy_from_slice(&(name as u32).to_le_bytes());
            file[at + 6..at + 8].copy_from_slice(&shndx.to_le_bytes());
        }
        file[strtab as usize..].copy_from_slice(names);
        let d = dyninfo(SYMTAB as u64, strtab, 0, GNU_HASH as u64);
        let mut img = image("t", file, 0, 0, strtab + names.len() as u64);
        assert_eq!(img.dynsym_count(&d).unwrap(), TOTAL);
        img.dyninfo = Some(d);
        let syms = img.parse_dynsyms().unwrap();
        assert_eq!(syms.len() as u64, TOTAL, "the imports must parse too");
        assert!(syms[..2].iter().all(|s| s.defined));
        assert!(syms[2..].iter().all(|s| !s.defined));
        assert_eq!(syms[4].name, "imp3");
    }

    /// `DT_HASH`'s nchain and the strtab bound are maxed, and a strtab that does not
    /// follow the symtab contributes nothing rather than underflowing.
    #[test]
    fn dynsym_count_takes_the_max_of_nchain_and_the_strtab_bound() {
        const SYMTAB: u64 = 0x100;
        const HASH: usize = 0x40;
        const TOTAL: u64 = 5;
        let strtab = SYMTAB + TOTAL * SYM_SIZE as u64;
        let mk = |nchain: u32| {
            let mut file = vec![0u8; strtab as usize + 8];
            put_u32(&mut file, HASH, 7); // nbucket
            put_u32(&mut file, HASH + 4, nchain);
            image("t", file, 0, 0, strtab + 8)
        };
        // nchain 3 < strtab bound 5: the bound wins.
        let img = mk(3);
        assert_eq!(
            img.dynsym_count(&dyninfo(SYMTAB, strtab, HASH as u64, 0))
                .unwrap(),
            TOTAL
        );
        // nchain 7 > strtab bound 5: nchain is exact, the bound must not shrink it.
        let img = mk(7);
        assert_eq!(
            img.dynsym_count(&dyninfo(SYMTAB, strtab, HASH as u64, 0))
                .unwrap(),
            7
        );
        // strtab before symtab: no bound, nchain stands alone.
        let img = mk(3);
        assert_eq!(
            img.dynsym_count(&dyninfo(SYMTAB, 0x80, HASH as u64, 0))
                .unwrap(),
            3
        );
    }

    /// lld's layout puts `.gnu.version` between `.dynsym` and `.dynstr`, so the strtab
    /// gap alone would overcount and parse garbage; the nearest following dynamic
    /// table bounds the symtab instead.
    #[test]
    fn dynsym_count_uses_the_nearest_following_table_not_just_strtab() {
        const GNU_HASH: usize = 0x40;
        const SYMTAB: usize = 0x100;
        const TOTAL: u64 = 5;
        let versym = (SYMTAB + TOTAL as usize * SYM_SIZE) as u64; // right after the symtab
        let strtab = versym + 0x40; // .gnu.hash and friends in between
        let mut file = vec![0u8; strtab as usize + 8];
        put_u32(&mut file, GNU_HASH, 1); // nbuckets
        put_u32(&mut file, GNU_HASH + 4, 1); // symoffset
        put_u32(&mut file, GNU_HASH + 8, 1); // bloom_size
        put_u32(&mut file, GNU_HASH + 24, 1); // bucket[0] = sym 1
        put_u32(&mut file, GNU_HASH + 28, 1); // chain[0] terminated -> the walk yields 2
        let img = image("t", file, 0, 0, strtab + 8);
        let mut d = dyninfo(SYMTAB as u64, strtab, 0, GNU_HASH as u64);
        d.versym = versym;
        // The strtab gap alone would give (0x140)/24 = 8; the versym bound gives 5.
        assert_eq!(img.dynsym_count(&d).unwrap(), TOTAL);
    }

    /// `DT_RELR` packs `R_*_RELATIVE` into a bitmap: an even word is an address, an odd
    /// one names the 63 words after the previous address. Getting the bit-to-word
    /// mapping or the 63-word stride wrong relocates the wrong words, silently.
    #[cfg(feature = "rv64")]
    #[test]
    fn a_relr_bitmap_relocates_exactly_the_words_it_names() {
        const VADDR: u64 = 0x1000;
        const MEMSZ: u64 = 0x1000;
        // The table sits past the image's own bytes; only the targets are bounded.
        const TABLE: u64 = 0x2000;
        let entries: [u64; 4] = [
            VADDR,            // plain: relocate 0x1000, next = 0x1008
            VADDR + 8,        // plain: relocate 0x1008, next = 0x1010
            (0b101 << 1) | 1, // bits 0 and 2: 0x1010 and 0x1020
            (0b1 << 1) | 1,   // bit 0 of the next run: 0x1010 + 63*8 = 0x1208
        ];
        let mut file = vec![0u8; TABLE as usize + entries.len() * 8];
        for (i, e) in entries.iter().enumerate() {
            let at = TABLE as usize + i * 8;
            file[at..at + 8].copy_from_slice(&e.to_le_bytes());
        }
        let mut mem = simrv64i::Memory::with_size(1 << 18);
        let base = MemMap::alloc(&mut mem, MEMSZ as usize).unwrap();
        let bias = base - VADDR;
        // Every word holds its own offset as the addend, so a misplaced write shows up.
        let named = [0u64, 8, 0x10, 0x20, 0x208];
        for off in named.iter().chain(&[0x18]) {
            mem.write_u64(base + off, 0x100 + off).unwrap();
        }
        let img = image("<relr>", file, bias, VADDR, MEMSZ);
        let n = apply_relr_table(&[img], 0, TABLE, entries.len() as u64 * 8, 0, &mut mem).unwrap();
        assert_eq!(n, 5, "two plain entries and three bitmap bits");
        for off in named {
            assert_eq!(
                mem.read_u64(base + off).unwrap(),
                bias + 0x100 + off,
                "the word at {off:#x} was not relocated"
            );
        }
        // 0x18 sits between two named words, so the bitmap must not have reached it.
        assert_eq!(
            mem.read_u64(base + 0x18).unwrap(),
            0x118,
            "an unnamed word was relocated"
        );
    }

    /// The four rules `Scope::lookup` documents, which are ld.so's: a versioned
    /// reference takes the definition naming that version or an unversioned one, an
    /// unversioned reference skips a non-default version, and an image may always
    /// reach its own hidden definition.
    #[test]
    fn a_versioned_reference_picks_the_definition_that_names_it() {
        let mut old = image("libold.so", Vec::new(), 0x1000, 0x1000, 0x100);
        old.dynsyms = vec![global_sym("foo", 0x10)];
        // `foo@V1`, a non-default version: reachable by name, not by a plain reference.
        old.versions = Versions {
            sym: vec![2 | VERSYM_HIDDEN],
            ..Default::default()
        };
        old.versions.def.insert(2, "V1");
        let mut new = image("libnew.so", Vec::new(), 0x2000, 0x1000, 0x100);
        new.dynsyms = vec![global_sym("foo", 0x20)];

        let images = vec![old, new];
        let scope = Scope::build(&images);
        assert_eq!(scope.lookup(&images, None, "foo", Some("V1")), Some((0, 0)));
        // A version nothing defines falls back to the unversioned definition.
        assert_eq!(scope.lookup(&images, None, "foo", Some("V2")), Some((1, 0)));
        // An unversioned reference skips the non-default version.
        assert_eq!(scope.lookup(&images, None, "foo", None), Some((1, 0)));
        // Except from inside the image that defines it.
        assert_eq!(scope.lookup(&images, Some(0), "foo", None), Some((0, 0)));
    }

    /// `find_image` matches a basename, not a suffix: `dlopen("plug.so")` must not
    /// find `libdlopenplug.so`, or the guest gets a handle to the wrong library.
    #[test]
    fn find_image_matches_a_basename_not_a_suffix() {
        let images = vec![
            image("<main>", Vec::new(), 0, 0x1000, 0x100),
            image("/lib/libdlopenplug.so", Vec::new(), 0, 0x1000, 0x100),
        ];
        assert_eq!(find_image(&images, "libdlopenplug.so"), Some(1));
        assert_eq!(find_image(&images, "/other/dir/libdlopenplug.so"), Some(1));
        assert_eq!(find_image(&images, "plug.so"), None);
        assert_eq!(find_image(&images, "dlopenplug.so"), None);
        assert_eq!(find_image(&images, "<main>"), Some(0));
    }

    /// The name field is `linkmap::NAME_MAX` bytes and a `dlopen` name is a guest
    /// string, so one that does not fit has to be refused rather than written past
    /// the map.
    #[cfg(feature = "rv64")]
    #[test]
    fn a_link_map_name_that_does_not_fit_is_refused() {
        let mut mem = simrv64i::Memory::with_size(1 << 18);
        let mut img = image("<long>", vec![0u8; 0x100], 0, 0x1000, 0x100);
        img.phdrs.push(Phdr {
            p_type: PT_DYNAMIC,
            flags: PF_R,
            offset: 0,
            vaddr: 0x1000,
            filesz: 0,
            memsz: 0,
            align: 8,
        });
        img.name = Box::leak("x".repeat(linkmap::NAME_MAX).into_boxed_str());
        assert!(
            build_link_map(&img, &mut mem).is_err(),
            "a name of NAME_MAX bytes does not fit"
        );
        // One byte shorter leaves room for the NUL.
        img.name = Box::leak("x".repeat(linkmap::NAME_MAX - 1).into_boxed_str());
        assert!(build_link_map(&img, &mut mem).is_ok());
    }

    /// `_rtld_global_ro`'s offsets are glibc 2.36's, so an image with room for the hook
    /// tables before it and the TLS fields inside it but *not* for `_dlfcn_hook` after
    /// it has to be refused: writing the hook would land past the image.
    #[test]
    fn an_rtld_global_ro_without_room_for_the_dlfcn_hook_is_refused() {
        // `_rtld_global_ro` at 0x1068 in an image ending at 0x1268: the TLS fields at
        // +0x1d8 fit, the `dlfcn` hook at +0x288 does not.
        let mut img = image("ld.so", Vec::new(), 0x1000, 0, 0x268);
        img.dynsyms = vec![global_sym("_rtld_global_ro", 0x68)];
        let images = vec![img];
        let scope = Scope::build(&images);
        assert!(crate::rtld::rtld_global_ro(&images, &scope).is_err());
        // A page more and every field cold writes is inside the image.
        let mut img = image("ld.so", Vec::new(), 0x1000, 0, 0x300);
        img.dynsyms = vec![global_sym("_rtld_global_ro", 0x68)];
        let images = vec![img];
        let scope = Scope::build(&images);
        assert_eq!(
            crate::rtld::rtld_global_ro(&images, &scope),
            Ok(Some(0x1068))
        );
    }

    /// Every table offset in `PT_DYNAMIC` is a file offset, and the relocation loops
    /// compare a cursor against `off + size`: a size that overflows has to be refused at
    /// parse time, not panic in the loop.
    #[test]
    fn a_dynamic_table_that_runs_past_the_file_is_refused() {
        const DYN_AT: usize = 0x40;
        let mut file = vec![0u8; 0x100];
        let entries: [(i64, u64); 3] = [(DT_RELA, 0x80), (DT_RELASZ, u64::MAX), (DT_NULL, 0)];
        for (i, (tag, val)) in entries.iter().enumerate() {
            let at = DYN_AT + i * DYN_SIZE;
            file[at..at + 8].copy_from_slice(&tag.to_le_bytes());
            file[at + 8..at + 16].copy_from_slice(&val.to_le_bytes());
        }
        let phdrs = [Phdr {
            p_type: PT_DYNAMIC,
            flags: PF_R,
            offset: DYN_AT as u64,
            vaddr: 0,
            filesz: (entries.len() * DYN_SIZE) as u64,
            memsz: (entries.len() * DYN_SIZE) as u64,
            align: 8,
        }];
        let file: &'static [u8] = Box::leak(file.into_boxed_slice());
        assert!(
            parse_dynamic(file, &phdrs).is_err(),
            "a DT_RELASZ of u64::MAX wraps"
        );
    }

    /// A `PT_TLS` segment is mapped twice and only the copy in the TLS region is
    /// live, so a `.tdata` relocation goes at `tp + tp_offset + (offset - vaddr)`,
    /// not at `bias + offset`.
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
        // Inside `.tdata`: the block, at the distance from `tp` the linker assumed.
        assert_eq!(
            reloc_target(Some(&tls), bias, 0x107e8, tp),
            tp + 0x28,
            "a .tdata relocation must land in the TLS block"
        );
        // Past `filesz` is `.tbss`, which the block zeroes, so plain bias applies.
        assert_eq!(reloc_target(Some(&tls), bias, 0x107f0, tp), bias + 0x107f0);
        // Outside the segment entirely.
        assert_eq!(reloc_target(Some(&tls), bias, 0x1000, tp), bias + 0x1000);
        // No block (the image has no `PT_TLS`, or the region was not built).
        assert_eq!(reloc_target(None, bias, 0x107e8, tp), bias + 0x107e8);
        assert_eq!(reloc_target(Some(&tls), bias, 0x107e8, 0), bias + 0x107e8);
    }

    /// A `PT_TLS` with no `.tdata` (libc.so.6's is all `.tbss`), so all take bias.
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

    /// A packed block has to keep the residue the linker assumed, or every
    /// TP-relative offset in the library is wrong, and stay at or after the cursor.
    #[test]
    fn a_packed_block_keeps_its_gap_residue() {
        for align in [1u64, 2, 4, 8, 16, 32, 64] {
            for gap in [0u64, 0x10, 0x1c, 0x40, 0x1234] {
                for cursor in [0u64, 0x10, 0x18, 0x100, 0x1234, 0x1_0000] {
                    let at = pack_tls_offset(cursor, gap, align);
                    assert!(
                        at >= cursor,
                        "block at {at:#x} overlaps the cursor {cursor:#x}"
                    );
                    assert_eq!(
                        at.wrapping_sub(gap) & (align - 1),
                        0,
                        "gap {gap:#x} align {align:#x} cursor {cursor:#x} -> {at:#x}"
                    );
                    assert!(
                        at - cursor < align,
                        "placement {at:#x} is not the first fit"
                    );
                }
            }
        }
    }

    /// `_dl_allocate_tls_init` walks the modid table by these offsets: `len` at 0,
    /// `next` at 8, `slotinfo` at 0x10, each entry `{gen, map}`.
    #[test]
    fn the_slotinfo_table_matches_what_glibc_walks() {
        assert_eq!(dtv_slotinfo::LEN, 0x00);
        assert_eq!(dtv_slotinfo::NEXT, 0x08);
        assert_eq!(dtv_slotinfo::SLOTINFO, 0x10);
        assert_eq!(dtv_slotinfo::ENTRY_SIZE, 0x10);
        assert_eq!(dtv_slotinfo::GEN, 0x00);
        assert_eq!(dtv_slotinfo::MAP, 0x08);
        const {
            assert!(
                dtv_slotinfo::MAP + 8 <= dtv_slotinfo::ENTRY_SIZE,
                "an entry overruns the next"
            )
        };
    }

    /// The two hook tables are written by offset from `_rtld_global_ro` and both
    /// sit *before* it, so they must not overlap each other or the struct.
    #[test]
    fn the_rtld_hook_tables_do_not_overlap() {
        let malloc = rtld_hooks::MALLOC_FROM_RTLD_GLOBAL_RO;
        let mutex = rtld_hooks::MUTEX_FROM_RTLD_GLOBAL_RO;
        assert!(
            malloc > mutex,
            "the malloc table is further from _rtld_global_ro"
        );
        assert!(
            mutex >= rtld_hooks::UNLOCK + 8,
            "the mutex table runs into the malloc table"
        );
        assert!(
            malloc >= rtld_hooks::REALLOC + 8,
            "the malloc table runs into _rtld_global_ro"
        );
    }

    /// The offsets in `linkmap` are glibc 2.36 aarch64. This pins the fact the
    /// whole `_rtld_global` build rests on: `l_info[DT_INIT]` is at `+0xa0`.
    #[test]
    fn l_info_dt_init_lands_where_glibc_reads_it() {
        assert_eq!(linkmap::L_INFO + DT_INIT as u64 * 8, 0xa0);
    }

    /// Every tag cold fills has to be inside the array, which has to end before
    /// the next field: a tag at or past `L_INFO_COUNT` is silently dropped.
    #[test]
    fn l_info_covers_every_tag_cold_fills() {
        let filled = [
            DT_NEEDED,
            DT_PLTRELSZ,
            DT_PLTGOT,
            DT_HASH,
            DT_STRTAB,
            DT_SYMTAB,
            DT_RELA,
            DT_RELASZ,
            DT_RELAENT,
            DT_STRSZ,
            DT_SYMENT,
            DT_INIT,
            DT_FINI,
            DT_SONAME,
            DT_RPATH,
            DT_REL,
            DT_RELSZ,
            DT_RELENT,
            DT_PLTREL,
            DT_TEXTREL,
            DT_JMPREL,
            DT_BIND_NOW,
            DT_INIT_ARRAY,
            DT_FINI_ARRAY,
            DT_INIT_ARRAYSZ,
            DT_FINI_ARRAYSZ,
            DT_RUNPATH,
            DT_FLAGS,
            DT_PREINIT_ARRAY,
            DT_PREINIT_ARRAYSZ,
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

    /// The fields are written by offset, so an overlap silently corrupts one.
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

    /// `_dl_ns[0]` is two fields in `_rtld_global`; they must not overlap.
    #[test]
    fn rtld_namespace_fields_are_distinct() {
        assert_ne!(global::NS0_LOADED, global::NS0_NLOADED);
        assert_eq!(global::NS0_NLOADED - global::NS0_LOADED, 8);
    }

    /// A `DT_VERSYM` entry is 15 bits of index plus a hidden flag, so mask it.
    #[test]
    fn versym_index_masks_the_hidden_bit() {
        let v = Versions {
            sym: vec![0, 1, 2, VERSYM_HIDDEN | 2],
            ..Default::default()
        };
        assert_eq!(v.index(2), 2);
        assert_eq!(v.index(3), 2);
        assert!(!v.hidden(2));
        assert!(v.hidden(3));
    }

    /// An image with no `DT_VERSYM` (every static binary) reads as unversioned.
    #[test]
    fn a_missing_versym_table_reads_as_unversioned() {
        let v = Versions::default();
        assert_eq!(v.index(0), 0);
        assert!(!v.hidden(0));
        assert_eq!(v.defined_as(0), None);
        assert_eq!(v.wanted(0), None);
    }

    /// `DT_VERDEF` and `DT_VERNEED` share one index space, so the same index means
    /// "what I provide" or "what I want" depending on the table.
    #[test]
    fn definitions_and_needs_share_the_index_space() {
        let mut v = Versions {
            sym: vec![0, 2, 3],
            ..Default::default()
        };
        v.def.insert(2, "V1");
        v.need.insert(3, ("libver.so", "V2"));
        assert_eq!(v.defined_as(1), Some("V1"));
        assert_eq!(v.wanted(1), None);
        assert_eq!(v.defined_as(2), None);
        assert_eq!(v.wanted(2), Some(("libver.so", "V2")));
    }

    /// `AT_PHDR` is the runtime address of the phdr table: `PT_PHDR`'s vaddr when the
    /// image has one (which is where the kernel reports it), `e_phoff` otherwise.
    #[test]
    fn phdr_addr_prefers_pt_phdr_and_falls_back_to_e_phoff() {
        let img = |phdrs: Vec<Phdr>, phoff: u64| Image {
            name: "<t>",
            file: &[],
            ehdr: Ehdr {
                e_type: ET_DYN,
                machine: EM_AARCH64,
                entry: 0,
                phoff,
                shoff: 0,
                phnum: phdrs.len() as u16,
                shnum: 0,
                shstrndx: 0,
            },
            phdrs,
            bias: 0x1_0000,
            dyninfo: None,
            dynsyms: Vec::new(),
            versions: Versions::default(),
            tls: None,
            map: 0,
        };
        let phdr = |p_type: u32, vaddr: u64| Phdr {
            p_type,
            flags: 0,
            offset: 0,
            vaddr,
            filesz: 0,
            memsz: 0,
            align: 0,
        };
        // The usual layout: PT_PHDR's vaddr *is* e_phoff, so both formulas agree.
        let with = img(vec![phdr(PT_PHDR, 0x40), phdr(PT_LOAD, 0)], 0x40);
        assert_eq!(with.phdr_addr(), 0x1_0040);
        // No PT_PHDR: the table is at e_phoff in the first PT_LOAD.
        let without = img(vec![phdr(PT_LOAD, 0)], 0x40);
        assert_eq!(without.phdr_addr(), 0x1_0040);
        // A PT_PHDR elsewhere wins: that is the address the table is mapped at.
        let moved = img(vec![phdr(PT_PHDR, 0x200), phdr(PT_LOAD, 0)], 0x40);
        assert_eq!(moved.phdr_addr(), 0x1_0200);
    }

    /// The auxv tells the guest who it is, and the answer has to be the host
    /// process's: `ls -l` prints the file's real owner, so a made-up number makes
    /// the guest see a mismatch that is not there.
    #[cfg(feature = "rv64")]
    #[test]
    fn the_auxv_reports_the_hosts_identity() {
        let mut mem = simrv64i::Memory::with_size(1 << 18);
        let base = MemMap::alloc(&mut mem, STACK_SIZE).unwrap();
        let args = ["cold"];
        let (sp, auxv) = build_initial_stack(base, &args, &[], 0, 0, 0, 0, &mut mem).unwrap();
        // argc, argv[0], the argv NULL, the envp NULL, then the auxv pairs.
        let mut at = sp + 8 * 4;
        assert_eq!(at, auxv);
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
        // glibc's sysconf_sigstksz asserts this one is present and non-zero.
        assert_eq!(get(AT_MINSIGSTKSZ), Some(ARM64_MINSIGSTKSZ));
    }

    /// The root is canonicalised but the guest's cwd is not, so the join has to happen after
    /// canonicalisation: joining onto the given root leaves a prefix `cwd` cannot strip.
    #[test]
    fn the_guest_cwd_is_joined_onto_the_canonical_root() {
        let dir = std::env::temp_dir().join(format!("cold-guest-cwd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("realdir")).unwrap();
        std::os::unix::fs::symlink(dir.join("realdir"), dir.join("l")).unwrap();
        let spec = |cwd: &str| FsSpec {
            mode: FsMode::Chroot,
            root: Some(dir.join("l")),
            guest_cwd: Some(PathBuf::from(cwd)),
            ..FsSpec::default()
        };
        assert_eq!(spec("/etc").resolve(&dir).unwrap().cwd(), b"/etc");
        assert_eq!(spec("/a/../b").resolve(&dir).unwrap().cwd(), b"/b");
        assert_eq!(spec("/../..").resolve(&dir).unwrap().cwd(), b"/");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// `--layer` specs build a `FsView::Stack` (first spec = topmost layer); no `--layer`
    /// keeps the legacy view. A `dir:`/`overlay:` spec counts as a base, so the sysroot is
    /// not pushed under it.
    #[test]
    fn fs_spec_resolves_to_legacy_or_a_layer_stack() {
        let dir = std::env::temp_dir().join(format!("cold-fsspec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let base = dir.join("base");
        let rw = dir.join("rw");
        std::fs::create_dir_all(&base).unwrap();
        std::fs::create_dir_all(&rw).unwrap();

        // No --layer: the legacy view, exactly as before.
        let legacy = FsSpec {
            mode: FsMode::Chroot,
            root: Some(base.clone()),
            ..FsSpec::default()
        };
        match legacy.resolve(&dir).unwrap() {
            FsView::Legacy(fs) => assert_eq!(fs.mode(), FsMode::Chroot),
            FsView::Stack(_) => panic!("no --layer must give the legacy view"),
        }

        // A dir: base is in the stack, so the sysroot is not appended: one layer only.
        let spec = FsSpec {
            layers: vec![format!("dir:{}:rw", rw.display())],
            ..FsSpec::default()
        };
        match spec.resolve(&dir).unwrap() {
            FsView::Stack(stack) => {
                assert_eq!(stack.layers().len(), 1);
                assert!(stack.layers()[0].writable());
                assert_eq!(stack.guest_cwd(), b"/");
            }
            FsView::Legacy(_) => panic!("--layer must give a stack"),
        }

        // overlay: expands to the RW upper on top of the RO base, and --guest-cwd is
        // normalized through the stack.
        let spec = FsSpec {
            layers: vec![format!("overlay:{}:{}", base.display(), rw.display())],
            guest_cwd: Some(PathBuf::from("/etc/../usr")),
            ..FsSpec::default()
        };
        match spec.resolve(&dir).unwrap() {
            FsView::Stack(stack) => {
                assert_eq!(stack.layers().len(), 2);
                assert!(stack.layers()[0].writable());
                assert!(!stack.layers()[1].writable());
                assert_eq!(stack.guest_cwd(), b"/usr");
            }
            FsView::Legacy(_) => panic!("--layer must give a stack"),
        }

        // A bad spec is a clean error naming the flag.
        let spec = FsSpec {
            layers: vec!["bogus".to_string()],
            ..FsSpec::default()
        };
        let e = spec.resolve(&dir).err().expect("a bad spec must fail");
        assert!(
            e.contains("--layer") && e.contains("unknown layer spec"),
            "{e}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
