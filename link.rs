//! The linker: relocatable objects (ET_REL) in, one static-PIE executable
//! (ET_DYN, linked at base 0) out.
//!
//! Image layout, in file order (`vaddr == file offset` throughout):
//!
//! ```text
//!   0x0000  ehdr + 3 phdrs, .text, .rodata, .rela.dyn, .dynamic   PT_LOAD #1 R-X
//!   page    .data, .bss                                           PT_LOAD #2 RW-
//!           .symtab, .strtab, .shstrtab, shdrs                    not loaded
//! ```
//!
//! Two segments rather than one RWX segment because the loader seals every
//! `PF_X` segment to RX, which would make the guest's own `.data` read-only.

use std::collections::HashMap;

use crate::arch::{Arch, ArchKind, Reloc};
use crate::elf::*;

/// PT_LOAD (R-X), PT_LOAD (RW-), PT_DYNAMIC.
const PHDR_COUNT: usize = 3;
const SECTION_ALIGN: u64 = 16;
/// Elf64_Rela/Dyn/Sym/Shdr entries all require 8-byte alignment (each holds a u64).
const TABLE_ALIGN: u64 = 8;
const DYN_COUNT: usize = 4; // DT_RELA, DT_RELASZ, DT_RELAENT, DT_NULL
pub const ENTRY_DEFAULT: &str = "_start";

/// Output section names, in the order their headers are emitted.
const OUT_NAMES: [&str; 9] = [
    ".text",
    ".rodata",
    ".data",
    ".bss",
    ".rela.dyn",
    ".dynamic",
    ".symtab",
    ".strtab",
    ".shstrtab",
];
// Header indices (what `sh_link` wants); `shnames` has no null entry.
const SH_RELA_DYN: usize = 5;
const SH_DYNAMIC: usize = 6;
const SH_SYMTAB: usize = 7;
const SH_STRTAB: usize = 8;

/// The four output buckets every allocatable input section is sorted into.
const BUCKET_TEXT: usize = 0;
const BUCKET_RODATA: usize = 1;
const BUCKET_DATA: usize = 2;
const BUCKET_BSS: usize = 3;
const BUCKET_COUNT: usize = 4;

/// The section header a bucket becomes: the buckets are emitted in order, right
/// after the null header.
const fn bucket_shndx(bucket: usize) -> u16 {
    (bucket + 1) as u16
}

/// One contiguous range of the output image.
#[derive(Clone, Copy)]
struct Region {
    offset: u64,
    size: u64,
}

/// Sizes and offsets come out of the input files, so every step of the layout is
/// checked: `SHT_NOBITS` has no file bytes to bound it.
const LAYOUT_OVERFLOW: &str = "image layout overflows 64 bits";

impl Region {
    /// Reserve `size` bytes at `cursor`, aligned up to `align`.
    fn at(cursor: &mut u64, size: u64, align: u64) -> Result<Region, String> {
        let offset = checked_align_up(*cursor, align).ok_or(LAYOUT_OVERFLOW)?;
        *cursor = offset.checked_add(size).ok_or(LAYOUT_OVERFLOW)?;
        Ok(Region { offset, size })
    }
    fn end(&self) -> u64 {
        self.offset + self.size
    }
}

/// Where every region ended up. `vaddr == file offset` throughout.
struct Layout {
    text: Region,
    rodata: Region,
    data: Region,
    bss: Region,
    rela: Region,
    dynamic: Region,
}

impl Layout {
    /// End of the read-only/executable part: everything up to here is PT_LOAD #1.
    fn rx_end(&self) -> u64 {
        self.dynamic.end()
    }
    /// Bytes backed by the file (`.bss` occupies no file space).
    fn filesz(&self) -> u64 {
        self.bss.offset
    }
    /// Bytes occupied in memory.
    fn memsz(&self) -> u64 {
        self.bss.end()
    }
}

/// The output symbol table, locals first: `sh_info` is the first non-local index.
struct Symtab {
    /// (name offset, bind, shndx, value) per entry; index 0 is the null symbol.
    entries: Vec<(u32, u8, u16, u64)>,
    strtab: Vec<u8>,
    first_global: u32,
}

/// What `link` produced: the image, and the runtime address of its entry symbol.
pub struct Linked {
    pub image: Vec<u8>,
    pub entry: u64,
}

/// One input object: the name to report it by, and its bytes. The linker does no
/// I/O, so every name and section body is borrowed from the caller's buffer.
pub struct Input<'a> {
    pub name: &'a str,
    pub data: &'a [u8],
}

pub fn link(arch: ArchKind, inputs: &[Input<'_>], entry: &str) -> Result<Linked, String> {
    if inputs.is_empty() {
        return Err("no input objects".into());
    }
    let a = arch.make();
    let objects = parse_objects(arch, inputs)?;
    reject_tls(&objects)?;
    // An upper bound, not the exact count: `apply_relocations` skips the absolute ones.
    let nrel = objects
        .iter()
        .flat_map(|o| o.relas.iter())
        .flat_map(|(_, relas)| relas.iter())
        .filter(|r| r.rtype == a.abs64())
        .count();
    let (layout, placed) = layout(&objects, nrel)?;
    let globals = resolve_globals(&objects, &placed)?;
    let mut image = vec![0u8; layout.filesz() as usize];
    copy_sections(&objects, &placed, &mut image)?;
    let relative = apply_relocations(&*a, &objects, &placed, &globals, &mut image)?;
    debug_assert!(
        relative.len() <= nrel,
        "more RELATIVE entries than the layout reserved"
    );
    let entry_addr = globals
        .get(entry)
        .map(|(v, _)| *v)
        .ok_or_else(|| format!("entry symbol '{entry}' not found"))?;
    let symtab = build_symtab(&objects, &placed, &globals)?;
    let image = emit(arch, &*a, image, &layout, &relative, entry_addr, &symtab)?;
    Ok(Linked {
        image,
        entry: entry_addr,
    })
}

fn parse_objects<'a>(arch: ArchKind, inputs: &[Input<'a>]) -> Result<Vec<Object<'a>>, String> {
    let mut objects = Vec::with_capacity(inputs.len());
    for input in inputs {
        let obj = parse_object(input.data).map_err(|e| format!("{}: {e}", input.name))?;
        if obj.machine != arch.machine() {
            return Err(format!(
                "{}: e_machine {:#x} does not match --arch {}",
                input.name,
                obj.machine,
                arch.name()
            ));
        }
        objects.push(obj);
    }
    Ok(objects)
}

/// Three passes: size each bucket, give each bucket one contiguous range, then place
/// sections inside it. Grouping by bucket keeps the emitted section headers contiguous.
fn layout(objects: &[Object<'_>], nrel: usize) -> Result<(Layout, Vec<Vec<u64>>), String> {
    let alloc = || {
        objects
            .iter()
            .flat_map(|o| o.sections.iter())
            .filter(|s| s.flags & SHF_ALLOC != 0)
    };
    // A bucket's base must be a multiple of every alignment inside it, or a section
    // lands past the end of the range sized for it.
    let mut base_align = [SECTION_ALIGN; BUCKET_COUNT];
    for sec in alloc() {
        let bi = bucket_of(sec);
        base_align[bi] = base_align[bi].max(sec.addralign.max(1));
    }
    // .data starts on a fresh segment boundary so PT_LOAD #2 can be mapped RW- alone.
    base_align[BUCKET_DATA] = base_align[BUCKET_DATA].max(SEGMENT_ALIGN);

    let mut sizes = [0u64; BUCKET_COUNT];
    for sec in alloc() {
        let bi = bucket_of(sec);
        sizes[bi] = checked_align_up(sizes[bi], sec.addralign.max(1))
            .and_then(|v| v.checked_add(sec.image_len()))
            .ok_or_else(|| format!("section '{}' is too large to place", sec.name))?;
    }

    let mut cursor = align_up((EHDR_SIZE + PHDR_SIZE * PHDR_COUNT) as u64, SECTION_ALIGN);
    let text = Region::at(&mut cursor, sizes[BUCKET_TEXT], base_align[BUCKET_TEXT])?;
    let rodata = Region::at(&mut cursor, sizes[BUCKET_RODATA], base_align[BUCKET_RODATA])?;
    let rela = Region::at(&mut cursor, (nrel * RELA_SIZE) as u64, TABLE_ALIGN)?;
    let dynamic = Region::at(&mut cursor, (DYN_COUNT * DYN_SIZE) as u64, TABLE_ALIGN)?;
    let data = Region::at(&mut cursor, sizes[BUCKET_DATA], base_align[BUCKET_DATA])?;
    let bss = Region::at(&mut cursor, sizes[BUCKET_BSS], base_align[BUCKET_BSS])?;
    let layout = Layout {
        text,
        rodata,
        data,
        bss,
        rela,
        dynamic,
    };

    let mut fill = [text.offset, rodata.offset, data.offset, bss.offset];
    let mut placed: Vec<Vec<u64>> = objects
        .iter()
        .map(|o| vec![u64::MAX; o.sections.len()])
        .collect();
    for (oi, obj) in objects.iter().enumerate() {
        for (si, sec) in obj.sections.iter().enumerate() {
            if sec.flags & SHF_ALLOC == 0 {
                continue;
            }
            let bi = bucket_of(sec);
            let at = checked_align_up(fill[bi], sec.addralign.max(1))
                .ok_or_else(|| format!("section '{}' does not fit its bucket", sec.name))?;
            fill[bi] = at
                .checked_add(sec.image_len())
                .ok_or_else(|| format!("section '{}' does not fit its bucket", sec.name))?;
            placed[oi][si] = at;
        }
    }
    for (bi, region) in [text, rodata, data, bss].iter().enumerate() {
        debug_assert!(fill[bi] <= region.end(), "bucket {bi} overran its region");
    }
    Ok((layout, placed))
}

/// `cold link` has no TLS model: it would need a `PT_TLS` segment and rewritten offsets.
fn reject_tls(objects: &[Object<'_>]) -> Result<(), String> {
    for obj in objects {
        for sec in &obj.sections {
            if sec.flags & SHF_TLS != 0 {
                return Err(format!(
                    "section '{}' is thread-local; cold link does not implement TLS, \
                     link TLS guests with lld",
                    sec.name
                ));
            }
        }
    }
    Ok(())
}

fn bucket_of(sec: &Section<'_>) -> usize {
    if sec.sh_type == SHT_NOBITS {
        BUCKET_BSS
    } else if sec.flags & SHF_EXECINSTR != 0 {
        BUCKET_TEXT
    } else if sec.flags & SHF_WRITE != 0 {
        BUCKET_DATA
    } else {
        BUCKET_RODATA
    }
}

/// Whether a relocation against this symbol denotes an absolute number rather than
/// an image address: an undefined weak symbol is 0, and a mapping symbol names a
/// section rather than a target.
fn is_absolute(sym: &Symbol<'_>) -> bool {
    sym.shndx == SHN_UNDEF || is_mapping_symbol(sym)
}

/// `$d`/`$x` mapping symbols from the assembler carry no link meaning.
fn is_mapping_symbol(sym: &Symbol<'_>) -> bool {
    sym.name.starts_with('$')
}

/// A symbol's `(st_shndx, st_value)` in the output image, or `None` when its section
/// is not in the image at all (`.comment`, `.debug_info`).
///
/// `st_shndx` indexes the *output* section table, so an input object's index has to
/// be translated: every allocatable section lands in one of the four buckets.
fn sym_place(
    obj: &Object<'_>,
    placed: &[u64],
    globals: &HashMap<&str, (u64, bool)>,
    sym: &Symbol<'_>,
) -> Result<Option<(u16, u64)>, String> {
    if sym.shndx == SHN_UNDEF {
        // `st_value` is 0 for an undefined symbol; a weak one stays visible as UND,
        // which is how a guest sees "not provided".
        return Ok(Some((SHN_UNDEF, 0)));
    }
    if sym.shndx == SHN_ABS {
        return Ok(Some((SHN_ABS, sym.value)));
    }
    let sec = obj
        .sections
        .get(sym.shndx as usize)
        .ok_or_else(|| bad_shndx(sym))?;
    if placed[sym.shndx as usize] == u64::MAX {
        return Ok(None);
    }
    // A global resolves through the table, so a weak definition that lost still
    // reports the winner's address.
    let value = if sym.bind == STB_LOCAL {
        local_sym_value(placed, sym)?
    } else {
        globals.get(sym.name).map_or(0, |(v, _)| *v)
    };
    Ok(Some((bucket_shndx(bucket_of(sec)), value)))
}

/// Both `sym_place` and `local_sym_value` need this: `st_shndx` comes from the file.
fn bad_shndx(sym: &Symbol<'_>) -> String {
    format!(
        "symbol '{}': section index {} is out of range",
        sym.name, sym.shndx
    )
}

fn local_sym_value(placed: &[u64], sym: &Symbol<'_>) -> Result<u64, String> {
    if sym.shndx == SHN_ABS {
        return Ok(sym.value);
    }
    let base = placed
        .get(sym.shndx as usize)
        .copied()
        .ok_or_else(|| bad_shndx(sym))?;
    if base == u64::MAX {
        return Err(format!("symbol '{}' in non-allocatable section", sym.name));
    }
    base.checked_add(sym.value).ok_or_else(|| {
        format!(
            "symbol '{}': value {:#x} overflows its section base {base:#x}",
            sym.name, sym.value
        )
    })
}

/// Globals across all objects: strong beats weak, two strong definitions are an error.
fn resolve_globals<'a>(
    objects: &[Object<'a>],
    placed: &[Vec<u64>],
) -> Result<HashMap<&'a str, (u64, bool)>, String> {
    let mut globals: HashMap<&'a str, (u64, bool)> = HashMap::new();
    for (oi, obj) in objects.iter().enumerate() {
        for sym in &obj.symbols {
            if sym.bind == STB_LOCAL || sym.shndx == SHN_UNDEF || is_mapping_symbol(sym) {
                continue;
            }
            let value = local_sym_value(&placed[oi], sym)?;
            let weak = sym.bind == STB_WEAK;
            match globals.get(sym.name) {
                Some((_, true)) if !weak => {
                    globals.insert(sym.name, (value, weak));
                }
                Some(_) if weak => {}
                Some(_) => return Err(format!("duplicate symbol '{}'", sym.name)),
                None => {
                    globals.insert(sym.name, (value, weak));
                }
            }
        }
    }
    Ok(globals)
}

fn copy_sections(
    objects: &[Object<'_>],
    placed: &[Vec<u64>],
    image: &mut [u8],
) -> Result<(), String> {
    for (oi, obj) in objects.iter().enumerate() {
        for (si, sec) in obj.sections.iter().enumerate() {
            let off = placed[oi][si];
            if off == u64::MAX || sec.data.is_empty() {
                continue;
            }
            let start = off as usize;
            let end = start
                .checked_add(sec.data.len())
                .ok_or_else(|| format!("section '{}' offset overflows", sec.name))?;
            let dst = image
                .get_mut(start..end)
                .ok_or_else(|| format!("section '{}' does not fit the image", sec.name))?;
            dst.copy_from_slice(sec.data);
        }
    }
    Ok(())
}

fn resolve(
    obj: &Object<'_>,
    placed: &[u64],
    globals: &HashMap<&str, (u64, bool)>,
    sym_idx: u32,
) -> Result<u64, String> {
    if sym_idx == 0 {
        return Ok(0);
    }
    let sym = obj
        .symbols
        .get(sym_idx as usize)
        .ok_or_else(|| format!("symbol index {sym_idx} out of range"))?;
    if is_mapping_symbol(sym) {
        return Ok(0);
    }
    // A global or weak symbol resolves through the global table even when defined here.
    if sym.bind != STB_LOCAL {
        if let Some((v, _)) = globals.get(&sym.name) {
            return Ok(*v);
        }
        if sym.shndx == SHN_UNDEF {
            return if sym.bind == STB_WEAK {
                Ok(0)
            } else {
                Err(format!("undefined symbol '{}'", sym.name))
            };
        }
    }
    local_sym_value(placed, sym)
}

/// Apply every relocation, returning the `R_*_RELATIVE` entries the loader re-applies.
fn apply_relocations(
    a: &dyn Arch,
    objects: &[Object<'_>],
    placed: &[Vec<u64>],
    globals: &HashMap<&str, (u64, bool)>,
    image: &mut [u8],
) -> Result<Vec<(u64, i64)>, String> {
    let mut relative = Vec::new();
    for (oi, obj) in objects.iter().enumerate() {
        for (target_si, relas) in &obj.relas {
            let base = placed[oi][*target_si];
            if base == u64::MAX {
                // A non-allocatable section (`.debug_info`, `.comment`) is not in
                // the image, so its relocations have nowhere to land.
                continue;
            }
            // Resolve the whole section first: rv64's low half needs the high half's delta.
            let mut resolved = Vec::with_capacity(relas.len());
            for r in relas {
                let place = base
                    .checked_add(r.offset)
                    .ok_or_else(|| format!("relocation offset {:#x} overflows", r.offset))?;
                let s = resolve(obj, &placed[oi], globals, r.sym)?;
                let absolute = obj
                    .symbols
                    .get(r.sym as usize)
                    .is_none_or(|sym| is_absolute(sym));
                resolved.push((place, r.rtype, s, r.addend, absolute));
            }
            // Index by (place, rtype) once: scanning `resolved` per low half made a
            // section with many pairs quadratic. First entry wins, as the scan did.
            let mut by_place: HashMap<(u64, u32), usize> = HashMap::new();
            for (i, r) in resolved.iter().enumerate() {
                by_place.entry((r.0, r.1)).or_insert(i);
            }
            for &(place, rtype, s, addend, absolute) in &resolved {
                let paired = match a.paired_high(rtype) {
                    Some(high) => {
                        // The low half's symbol value is the address of the high half's
                        // instruction, not of the target.
                        let hi = by_place
                            .get(&(s, high))
                            .ok_or_else(|| {
                                format!(
                                    "no {high} relocation at {s:#x} to pair with the low half at {place:#x}"
                                )
                            })?;
                        let hi = &resolved[*hi];
                        Some(hi.2.wrapping_add(hi.3 as u64) as i64 - hi.0 as i64)
                    }
                    None => None,
                };
                let reloc = Reloc {
                    rtype,
                    s,
                    addend,
                    p: place,
                    paired,
                };
                // Name the site: the arch only knows the encoding, so a range error is
                // otherwise unfindable.
                a.apply(&reloc, image).map_err(|e| {
                    format!(
                        "section '{}' +{:#x} (type {rtype}): {e}",
                        obj.sections[*target_si].name,
                        place - base
                    )
                })?;
                // Only a real address gets a RELATIVE entry: an absolute value would come
                // back as `bias + 0`, not the NULL the ABI promises.
                if rtype == a.abs64() && !absolute {
                    relative.push((place, s.wrapping_add(addend as u64) as i64));
                }
            }
        }
    }
    Ok(relative)
}

fn intern<'a>(strtab: &mut Writer, name_off: &mut HashMap<&'a str, u32>, name: &'a str) -> u32 {
    if let Some(&o) = name_off.get(name) {
        return o;
    }
    let o = strtab.len() as u32;
    strtab.bytes(name.as_bytes());
    strtab.u8(0);
    name_off.insert(name, o);
    o
}

fn build_symtab(
    objects: &[Object<'_>],
    placed: &[Vec<u64>],
    globals: &HashMap<&str, (u64, bool)>,
) -> Result<Symtab, String> {
    let mut strtab = Writer::new();
    strtab.u8(0);
    let mut name_off: HashMap<&str, u32> = HashMap::new();
    let mut entries = vec![(0u32, STB_LOCAL, SHN_UNDEF, 0u64)];
    let mut first_global = 1u32;
    for want_local in [true, false] {
        // Dedupe within each bind class (a local and a global may share a name): same-named
        // locals from different objects are distinct symbols, but one entry is enough — the
        // first wins, as in lld. Unnamed symbols are never deduped.
        let mut seen: HashMap<&str, usize> = HashMap::new();
        for (oi, obj) in objects.iter().enumerate() {
            for sym in &obj.symbols {
                if (sym.bind == STB_LOCAL) != want_local {
                    continue;
                }
                let Some((shndx, value)) = sym_place(obj, &placed[oi], globals, sym)? else {
                    continue;
                };
                let off = intern(&mut strtab, &mut name_off, sym.name);
                if !sym.name.is_empty() {
                    match seen.get(sym.name) {
                        Some(_) if want_local => continue,
                        // A definition replaces an earlier UND reference or a weak one that
                        // lost the resolution, so the output names the real address.
                        Some(&i)
                            if sym.bind == STB_GLOBAL
                                && shndx != SHN_UNDEF
                                && (entries[i].2 == SHN_UNDEF || entries[i].1 == STB_WEAK) =>
                        {
                            entries[i] = (off, sym.bind, shndx, value);
                            continue;
                        }
                        Some(_) => continue,
                        None => {
                            seen.insert(sym.name, entries.len());
                        }
                    }
                }
                entries.push((off, sym.bind, shndx, value));
                if want_local {
                    first_global += 1;
                }
            }
        }
    }
    Ok(Symtab {
        entries,
        strtab: strtab.buf,
        first_global,
    })
}

fn null_shdr() -> Shdr {
    Shdr {
        name_off: 0,
        sh_type: SHT_NULL,
        flags: 0,
        addr: 0,
        offset: 0,
        size: 0,
        link: 0,
        info: 0,
        addralign: 0,
        entsize: 0,
    }
}

/// Assemble the final file: ehdr, phdrs, image, .rela.dyn, .dynamic, .symtab, .strtab,
/// .shstrtab, shdr table.
fn emit(
    arch: ArchKind,
    a: &dyn Arch,
    image: Vec<u8>,
    layout: &Layout,
    relative: &[(u64, i64)],
    entry: u64,
    symtab: &Symtab,
) -> Result<Vec<u8>, String> {
    // Non-allocatable tail: .symtab, .strtab, .shstrtab, then the shdr table.
    let mut cursor = layout.filesz();
    let symtab_off = cursor;
    cursor += (symtab.entries.len() * SYM_SIZE) as u64;
    let strtab_off = cursor;
    cursor += symtab.strtab.len() as u64;
    let shstrtab_off = cursor;
    let mut shstrtab = Writer::new();
    shstrtab.u8(0);
    let mut shnames = Vec::with_capacity(OUT_NAMES.len());
    for n in OUT_NAMES {
        shnames.push(shstrtab.len() as u32);
        shstrtab.bytes(n.as_bytes());
        shstrtab.u8(0);
    }
    // Section header index to name offset; they differ by the null header.
    let name_of = |sh: usize| shnames[sh - 1];
    cursor += shstrtab.len() as u64;
    let shoff = align_up(cursor, TABLE_ALIGN);
    let shnum = 1 + OUT_NAMES.len();

    let mut w = Writer::with_capacity(shoff as usize + shnum * SHDR_SIZE);
    w.bytes(&image);
    w.buf.resize(shoff as usize + shnum * SHDR_SIZE, 0);

    let mut hdr = Writer::new();
    serialize_ehdr(
        &mut hdr,
        &Ehdr {
            e_type: ET_DYN,
            machine: arch.machine(),
            entry,
            phoff: EHDR_SIZE as u64,
            shoff,
            phnum: PHDR_COUNT as u16,
            shnum: shnum as u16,
            shstrndx: (shnum - 1) as u16,
        },
    );
    let phdr = |p_type: u32, flags: u32, offset: u64, filesz: u64, memsz: u64, align: u64| Phdr {
        p_type,
        flags,
        offset,
        vaddr: offset,
        filesz,
        memsz,
        align,
    };
    // PT_LOAD #1: everything read-only or executable, sealed RX by the loader.
    serialize_phdr(
        &mut hdr,
        &phdr(
            PT_LOAD,
            PF_R | PF_X,
            0,
            layout.rx_end(),
            layout.rx_end(),
            SEGMENT_ALIGN,
        ),
    );
    // PT_LOAD #2: .data + .bss, stays writable.
    serialize_phdr(
        &mut hdr,
        &phdr(
            PT_LOAD,
            PF_R | PF_W,
            layout.data.offset,
            layout.filesz() - layout.data.offset,
            layout.memsz() - layout.data.offset,
            SEGMENT_ALIGN,
        ),
    );
    serialize_phdr(
        &mut hdr,
        &phdr(
            PT_DYNAMIC,
            PF_R,
            layout.dynamic.offset,
            layout.dynamic.size,
            layout.dynamic.size,
            TABLE_ALIGN,
        ),
    );
    w.write_at(0, &hdr.buf);

    let mut rela = Writer::new();
    for (off, addend) in relative {
        serialize_rela(&mut rela, *off, 0, a.relative(), *addend);
    }
    w.write_at(layout.rela.offset as usize, &rela.buf);

    // The real table size, not the region's: some absolute-pointer relocations are skipped.
    let relasz = (relative.len() * RELA_SIZE) as u64;
    let mut dynamic = Writer::new();
    serialize_dyn(&mut dynamic, DT_RELA, layout.rela.offset);
    serialize_dyn(&mut dynamic, DT_RELASZ, relasz);
    serialize_dyn(&mut dynamic, DT_RELAENT, RELA_SIZE as u64);
    serialize_dyn(&mut dynamic, DT_NULL, 0);
    w.write_at(layout.dynamic.offset as usize, &dynamic.buf);

    let mut syms = Writer::new();
    for (name_off, bind, shndx, value) in &symtab.entries {
        serialize_sym(&mut syms, *name_off, *bind, *shndx, *value);
    }
    w.write_at(symtab_off as usize, &syms.buf);
    w.write_at(strtab_off as usize, &symtab.strtab);
    w.write_at(shstrtab_off as usize, &shstrtab.buf);

    let alloc_shdr = |name: u32, sh_type: u32, flags: u64, r: Region| Shdr {
        name_off: name,
        sh_type,
        flags,
        addr: r.offset,
        offset: r.offset,
        size: r.size,
        link: 0,
        info: 0,
        addralign: SECTION_ALIGN,
        entsize: 0,
    };
    let mut shdrs = Writer::new();
    serialize_shdr(&mut shdrs, &null_shdr());
    serialize_shdr(
        &mut shdrs,
        &alloc_shdr(
            shnames[0],
            SHT_PROGBITS,
            SHF_ALLOC | SHF_EXECINSTR,
            layout.text,
        ),
    );
    serialize_shdr(
        &mut shdrs,
        &alloc_shdr(shnames[1], SHT_PROGBITS, SHF_ALLOC, layout.rodata),
    );
    serialize_shdr(
        &mut shdrs,
        &alloc_shdr(shnames[2], SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, layout.data),
    );
    serialize_shdr(
        &mut shdrs,
        &alloc_shdr(shnames[3], SHT_NOBITS, SHF_ALLOC | SHF_WRITE, layout.bss),
    );
    serialize_shdr(
        &mut shdrs,
        &Shdr {
            name_off: name_of(SH_RELA_DYN),
            sh_type: SHT_RELA,
            flags: SHF_ALLOC,
            addr: layout.rela.offset,
            offset: layout.rela.offset,
            size: relasz,
            link: SH_SYMTAB as u32,
            info: 0,
            addralign: TABLE_ALIGN,
            entsize: RELA_SIZE as u64,
        },
    );
    serialize_shdr(
        &mut shdrs,
        &Shdr {
            name_off: name_of(SH_DYNAMIC),
            sh_type: SHT_DYNAMIC,
            flags: SHF_ALLOC,
            addr: layout.dynamic.offset,
            offset: layout.dynamic.offset,
            size: layout.dynamic.size,
            link: SH_STRTAB as u32,
            info: 0,
            addralign: TABLE_ALIGN,
            entsize: DYN_SIZE as u64,
        },
    );
    serialize_shdr(
        &mut shdrs,
        &Shdr {
            name_off: name_of(SH_SYMTAB),
            sh_type: SHT_SYMTAB,
            flags: 0,
            addr: 0,
            offset: symtab_off,
            size: (symtab.entries.len() * SYM_SIZE) as u64,
            link: SH_STRTAB as u32,
            info: symtab.first_global,
            addralign: TABLE_ALIGN,
            entsize: SYM_SIZE as u64,
        },
    );
    serialize_shdr(
        &mut shdrs,
        &Shdr {
            name_off: name_of(SH_STRTAB),
            sh_type: SHT_STRTAB,
            flags: 0,
            addr: 0,
            offset: strtab_off,
            size: symtab.strtab.len() as u64,
            link: 0,
            info: 0,
            addralign: 1,
            entsize: 0,
        },
    );
    serialize_shdr(
        &mut shdrs,
        &Shdr {
            name_off: name_of(OUT_NAMES.len()),
            sh_type: SHT_STRTAB,
            flags: 0,
            addr: 0,
            offset: shstrtab_off,
            size: shstrtab.len() as u64,
            link: 0,
            info: 0,
            addralign: 1,
            entsize: 0,
        },
    );
    w.write_at(shoff as usize, &shdrs.buf);
    Ok(w.buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn section<'a>(
        name: &'a str,
        sh_type: u32,
        flags: u64,
        addralign: u64,
        size: u64,
    ) -> Section<'a> {
        // Leaked on purpose: the bytes must outlive the `Section` that borrows them.
        let data: &'static [u8] = if sh_type == SHT_NOBITS {
            &[]
        } else {
            Box::leak(vec![0u8; size as usize].into_boxed_slice())
        };
        Section {
            name,
            sh_type,
            flags,
            addralign,
            size,
            data,
        }
    }

    fn object<'a>(sections: Vec<Section<'a>>, symbols: Vec<Symbol<'a>>) -> Object<'a> {
        Object {
            machine: EM_AARCH64,
            sections,
            symbols,
            relas: Vec::new(),
        }
    }

    fn sym<'a>(name: &'a str, bind: u8, shndx: u16, value: u64) -> Symbol<'a> {
        Symbol {
            name,
            bind,
            shndx,
            value,
        }
    }

    /// `.bss` is NOBITS *and* writable, so the NOBITS test has to come first.
    #[test]
    fn bucket_of_prefers_nobits_over_write() {
        let bss = section(".bss", SHT_NOBITS, SHF_ALLOC | SHF_WRITE, 8, 16);
        assert_eq!(bucket_of(&bss), BUCKET_BSS);
        let text = section(".text", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, 4, 16);
        assert_eq!(bucket_of(&text), BUCKET_TEXT);
        let data = section(".data", SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, 8, 16);
        assert_eq!(bucket_of(&data), BUCKET_DATA);
        let rodata = section(".rodata", SHT_PROGBITS, SHF_ALLOC, 8, 16);
        assert_eq!(bucket_of(&rodata), BUCKET_RODATA);
    }

    #[test]
    fn mapping_symbols_are_the_dollar_names() {
        assert!(is_mapping_symbol(&sym("$x", STB_LOCAL, 1, 0)));
        assert!(is_mapping_symbol(&sym("$d", STB_LOCAL, 1, 0)));
        assert!(!is_mapping_symbol(&sym("main", STB_GLOBAL, 1, 0)));
    }

    #[test]
    fn local_sym_value_adds_the_section_base() {
        let placed = [0x1000, u64::MAX];
        assert_eq!(
            local_sym_value(&placed, &sym("f", STB_LOCAL, 0, 0x20)).unwrap(),
            0x1020
        );
        // SHN_ABS is the value itself, not an offset into anything.
        assert_eq!(
            local_sym_value(&placed, &sym("k", STB_LOCAL, SHN_ABS, 0x99)).unwrap(),
            0x99
        );
    }

    /// A symbol in a section that was not placed has no address; 0 would point at the
    /// ELF header.
    #[test]
    fn local_sym_value_rejects_unplaced_and_out_of_range() {
        let placed = [0x1000, u64::MAX];
        let err = local_sym_value(&placed, &sym("s", STB_LOCAL, 1, 0)).unwrap_err();
        assert!(err.contains("non-allocatable"), "{err}");
        let err = local_sym_value(&placed, &sym("s", STB_LOCAL, 9, 0)).unwrap_err();
        assert!(err.contains("out of range"), "{err}");
    }

    #[test]
    fn strong_beats_weak_and_two_strong_is_an_error() {
        let objs = vec![
            object(vec![], vec![sym("f", STB_WEAK, SHN_ABS, 1)]),
            object(vec![], vec![sym("f", STB_GLOBAL, SHN_ABS, 2)]),
        ];
        let placed = vec![Vec::new(), Vec::new()];
        let g = resolve_globals(&objs, &placed).unwrap();
        assert_eq!(g["f"], (2, false), "the strong definition wins");

        let objs = vec![
            object(vec![], vec![sym("f", STB_GLOBAL, SHN_ABS, 1)]),
            object(vec![], vec![sym("f", STB_GLOBAL, SHN_ABS, 2)]),
        ];
        let err = resolve_globals(&objs, &placed).unwrap_err();
        assert!(err.contains("duplicate symbol 'f'"), "{err}");
    }

    /// An undefined weak symbol is 0, not an error: that is the ELF rule.
    #[test]
    fn undefined_weak_is_skipped_not_an_error() {
        let objs = vec![object(vec![], vec![sym("maybe", STB_WEAK, SHN_UNDEF, 0)])];
        let placed = vec![Vec::new()];
        assert!(resolve_globals(&objs, &placed).unwrap().is_empty());
    }

    /// The output symtab keeps one entry per name within a bind class: two same-named locals
    /// collapse to the first, and a strong global replaces the weak one that lost — so the
    /// output can be fed back as a link input without a duplicate-symbol error.
    #[test]
    fn symtab_is_deduped_by_name_within_a_bind_class() {
        let objs = vec![
            object(
                vec![],
                vec![
                    sym("helper", STB_LOCAL, SHN_ABS, 0x10),
                    sym("f", STB_WEAK, SHN_ABS, 1),
                    sym("g", STB_GLOBAL, SHN_UNDEF, 0),
                ],
            ),
            object(
                vec![],
                vec![
                    sym("helper", STB_LOCAL, SHN_ABS, 0x20),
                    sym("f", STB_GLOBAL, SHN_ABS, 2),
                    sym("g", STB_GLOBAL, SHN_ABS, 7),
                ],
            ),
        ];
        let placed = vec![Vec::new(), Vec::new()];
        let g = resolve_globals(&objs, &placed).unwrap();
        let tab = build_symtab(&objs, &placed, &g).unwrap();
        let name = |off: u32| -> &str {
            let bytes = &tab.strtab[off as usize..];
            let end = bytes.iter().position(|&b| b == 0).unwrap();
            std::str::from_utf8(&bytes[..end]).unwrap()
        };
        let locals: Vec<&str> = tab.entries[1..tab.first_global as usize]
            .iter()
            .map(|e| name(e.0))
            .collect();
        let globals: Vec<(&str, u8, u16, u64)> = tab.entries[tab.first_global as usize..]
            .iter()
            .map(|e| (name(e.0), e.1, e.2, e.3))
            .collect();
        assert_eq!(
            locals,
            ["helper"],
            "same-named locals collapse to the first"
        );
        assert_eq!(
            globals,
            [("f", STB_GLOBAL, SHN_ABS, 2), ("g", STB_GLOBAL, SHN_ABS, 7)],
            "a definition replaces the weak/UND entry that came first"
        );
    }

    /// A real object's section 0 is the null header, so a symbol's index is never 0.
    fn null_section() -> Section<'static> {
        section("", SHT_NULL, 0, 0, 0)
    }

    /// `st_shndx` indexes the *output* table, so an input object's index would name
    /// the wrong section: a `.text` symbol would read as `.rodata`.
    #[test]
    fn sym_place_translates_the_section_index() {
        let objs = vec![object(
            vec![
                null_section(),
                section(".text", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, 4, 0x10),
                section(".data", SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, 8, 0x10),
                section(".comment", SHT_PROGBITS, 0, 1, 0x10),
            ],
            vec![],
        )];
        let (_, placed) = layout(&objs, 0).unwrap();
        let globals = HashMap::new();
        let place = |s: &Symbol<'_>| sym_place(&objs[0], &placed[0], &globals, s).unwrap();

        // Input section 1 is `.text`, which becomes output section 1.
        assert_eq!(
            place(&sym("f", STB_LOCAL, 1, 4)),
            Some((bucket_shndx(BUCKET_TEXT), placed[0][1] + 4))
        );
        // Input section 2 is `.data`, which becomes output section 3.
        assert_eq!(
            place(&sym("g", STB_LOCAL, 2, 0)),
            Some((bucket_shndx(BUCKET_DATA), placed[0][2]))
        );
        // A section that is not in the image has no address, so the symbol is dropped.
        assert_eq!(place(&sym("c", STB_LOCAL, 3, 0)), None);
        // An undefined symbol is UND with value 0, whatever the table says.
        assert_eq!(
            place(&sym("u", STB_GLOBAL, SHN_UNDEF, 0)),
            Some((SHN_UNDEF, 0))
        );
        // SHN_ABS is the value itself.
        assert_eq!(
            place(&sym("k", STB_LOCAL, SHN_ABS, 0x99)),
            Some((SHN_ABS, 0x99))
        );
    }

    /// A weak definition that lost must not report its own address: the symbol table
    /// has to agree with what the relocations resolved to.
    #[test]
    fn a_losing_weak_definition_reports_the_winner() {
        let text = || section(".text", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, 4, 0x10);
        let objs = vec![
            object(vec![null_section(), text()], vec![sym("f", STB_WEAK, 1, 0)]),
            object(
                vec![null_section(), text()],
                vec![sym("f", STB_GLOBAL, 1, 0)],
            ),
        ];
        let (_, placed) = layout(&objs, 0).unwrap();
        let globals = resolve_globals(&objs, &placed).unwrap();
        let value = |oi: usize| {
            sym_place(&objs[oi], &placed[oi], &globals, &objs[oi].symbols[0])
                .unwrap()
                .unwrap()
                .1
        };
        assert_eq!(value(0), value(1), "both entries must name the winner");
        assert_eq!(value(1), globals["f"].0);
    }

    #[test]
    fn tls_sections_are_refused_by_name() {
        let objs = vec![object(
            vec![section(
                ".tdata",
                SHT_PROGBITS,
                SHF_ALLOC | SHF_WRITE | SHF_TLS,
                8,
                8,
            )],
            vec![],
        )];
        let err = reject_tls(&objs).unwrap_err();
        assert!(err.contains(".tdata"), "{err}");
        assert!(err.contains("link TLS guests with lld"), "{err}");
    }

    /// `Region::at` is documented as checked: a cursor near the top of the address
    /// space must be an error, not `align_up` wrapping the offset back to 0.
    #[test]
    fn region_at_refuses_a_cursor_that_would_wrap() {
        let mut cursor = u64::MAX;
        assert!(Region::at(&mut cursor, 0, 16).is_err());
        // `x + align - 1` overflows from `u64::MAX - 14` up: old `align_up` wrapped to 0.
        let mut cursor = u64::MAX - 14;
        assert!(
            Region::at(&mut cursor, 0, 16).is_err(),
            "align_up would wrap to 0"
        );
        // The last cursor whose alignment still fits is accepted, pinned at the boundary.
        let mut cursor = u64::MAX - 15;
        assert_eq!(
            Region::at(&mut cursor, 0, 16).unwrap().offset,
            u64::MAX - 15
        );
        // A size that does not fit after a valid offset is an error too.
        let mut cursor = 0x1000;
        assert!(Region::at(&mut cursor, u64::MAX, 16).is_err());
    }

    /// A `.bss` whose size would overflow the layout is a clean error, not a
    /// wrapped image.
    #[test]
    fn layout_refuses_a_bss_that_overflows_64_bits() {
        let objs = vec![object(
            vec![section(
                ".bss",
                SHT_NOBITS,
                SHF_ALLOC | SHF_WRITE,
                8,
                u64::MAX,
            )],
            vec![],
        )];
        let err = layout(&objs, 0).err().unwrap();
        assert!(err.contains("overflows 64 bits"), "{err}");
    }

    /// A bucket's base must be a multiple of every alignment inside it.
    #[test]
    fn layout_places_every_section_inside_its_bucket() {
        let objs = vec![object(
            vec![
                section(".text", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, 64, 0x40),
                section(".rodata", SHT_PROGBITS, SHF_ALLOC, 4096, 0x10),
                section(".data", SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, 32, 0x20),
                section(".bss", SHT_NOBITS, SHF_ALLOC | SHF_WRITE, 16, 0x30),
            ],
            vec![],
        )];
        let (layout, placed) = layout(&objs, 0).unwrap();
        let buckets = [
            (BUCKET_TEXT, layout.text),
            (BUCKET_RODATA, layout.rodata),
            (BUCKET_DATA, layout.data),
            (BUCKET_BSS, layout.bss),
        ];
        for (si, sec) in objs[0].sections.iter().enumerate() {
            let at = placed[0][si];
            let (_, region) = buckets[bucket_of(sec)];
            assert_eq!(at % sec.addralign.max(1), 0, "{} is misaligned", sec.name);
            assert!(
                at + sec.image_len() <= region.end(),
                "{} at {at:#x} runs past its bucket end {:#x}",
                sec.name,
                region.end()
            );
        }
    }
}
