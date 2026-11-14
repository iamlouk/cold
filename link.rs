//! The linker: relocatable objects (ET_REL) in, one static-PIE executable
//! (ET_DYN, linked at base 0) out.
//!
//! Pipeline: parse objects -> lay out allocatable sections into a single
//! image (vaddr == file offset, base 0) -> resolve symbols -> apply
//! relocations -> emit ELF header, program headers, dynamic table, sections.

use std::collections::HashMap;
use std::path::Path;

use crate::arch::{Arch, ArchKind};
use crate::elf::*;

/// Single RWX segment covering the whole file. HACK: real linkers split
/// R-X / R-- / RW- (W^X); splitting here is a TODO.
const SEGMENT_FLAGS: u32 = PF_R | PF_W | PF_X;
const SEGMENT_ALIGN: u64 = 0x1000;
const PHDR_COUNT: usize = 2; // PT_LOAD + PT_DYNAMIC
const SECTION_ALIGN: u64 = 16;
// Section header indices used in sh_link, derived from OUT_NAMES order.
const SH_SYMTAB: usize = 7;
const SH_STRTAB: usize = 8;
const DYN_COUNT: usize = 4; // DT_RELA, DT_RELASZ, DT_RELAENT, DT_NULL
pub const ENTRY_DEFAULT: &str = "_start";

const OUT_NAMES: [&str; 9] = [
    ".text", ".rodata", ".data", ".bss", ".rela.dyn", ".dynamic", ".symtab", ".strtab", ".shstrtab",
];

/// Output bucket: .text / .rodata / .data / .bss.
struct Bucket {
    sh_type: u32,
    flags: u64,
    offset: u64,
    end: u64,
}

impl Bucket {
    fn new(sh_type: u32, flags: u64) -> Self {
        Self { sh_type, flags, offset: 0, end: 0 }
    }
    fn size(&self) -> u64 {
        self.end - self.offset
    }
}

pub fn link(arch: ArchKind, inputs: &[&Path], entry: &str) -> Result<Vec<u8>, String> {
    if inputs.is_empty() {
        return Err("no input objects".into());
    }
    let a = arch.make();
    let objects: Vec<Object> = inputs
        .iter()
        .map(|p| {
            let buf = std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?;
            parse_object(&buf).map_err(|e| format!("{}: {e}", p.display()))
        })
        .collect::<Result<_, _>>()?;
    for o in &objects {
        if o.machine != arch.machine() {
            return Err(format!(
                "object e_machine {:#x} does not match --arch {}",
                o.machine,
                arch.name()
            ));
        }
    }

    // --- Layout: every allocatable input section gets an image offset.
    // vaddr == file offset because the single PT_LOAD starts at 0/0.
    let mut buckets = [
        Bucket::new(SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR), // .text
        Bucket::new(SHT_PROGBITS, SHF_ALLOC),                 // .rodata
        Bucket::new(SHT_PROGBITS, SHF_ALLOC | SHF_WRITE),     // .data
        Bucket::new(SHT_NOBITS, SHF_ALLOC | SHF_WRITE),       // .bss
    ];
    let mut placed: Vec<Vec<u64>> = objects
        .iter()
        .map(|o| vec![u64::MAX; o.sections.len()])
        .collect();
    let mut cursor = align_up((EHDR_SIZE + PHDR_SIZE * PHDR_COUNT) as u64, SECTION_ALIGN);
    for (oi, obj) in objects.iter().enumerate() {
        for (si, sec) in obj.sections.iter().enumerate() {
            if sec.flags & SHF_ALLOC == 0 {
                continue;
            }
            let bi = bucket_of(sec);
            cursor = align_up(cursor, sec.addralign.max(1));
            placed[oi][si] = cursor;
            if buckets[bi].end == 0 {
                buckets[bi].offset = cursor;
            }
            cursor += sec.data.len() as u64;
            buckets[bi].end = cursor;
        }
    }
    let filesz = cursor; // .bss takes no file space
    let memsz = buckets[3].end.max(filesz);

    // --- Symbol resolution: locals per object, globals across objects.
    let mut globals: HashMap<String, (u64, bool)> = HashMap::new(); // name -> (value, weak)
    for (oi, obj) in objects.iter().enumerate() {
        for sym in &obj.symbols {
            if sym.bind == STB_LOCAL || sym.shndx == SHN_UNDEF || is_mapping_symbol(sym) {
                continue; // $d/$x mapping symbols carry no link meaning
            }
            let value = local_sym_value(&placed[oi], sym)?;
            let weak = sym.bind == STB_WEAK;
            match globals.get(&sym.name) {
                Some((_, true)) if !weak => {
                    globals.insert(sym.name.clone(), (value, weak));
                }
                Some(_) if weak => {}
                Some(_) => return Err(format!("duplicate symbol '{}'", sym.name)),
                None => {
                    globals.insert(sym.name.clone(), (value, weak));
                }
            }
        }
    }
    let resolve = |obj: &Object, placed: &[u64], sym_idx: u32| -> Result<u64, String> {
        if sym_idx == 0 {
            return Ok(0);
        }
        let sym = obj
            .symbols
            .get(sym_idx as usize)
            .ok_or_else(|| format!("symbol index {sym_idx} out of range"))?;
        if is_mapping_symbol(sym) {
            return Ok(0); // mapping symbol
        }
        if sym.shndx == SHN_UNDEF {
            match globals.get(&sym.name) {
                Some((v, _)) => Ok(*v),
                None if sym.bind == STB_WEAK => Ok(0),
                None => Err(format!("undefined symbol '{}'", sym.name)),
            }
        } else {
            local_sym_value(placed, sym)
        }
    };

    // --- Image + relocations.
    let mut image = vec![0u8; filesz as usize];
    for (oi, obj) in objects.iter().enumerate() {
        for (si, sec) in obj.sections.iter().enumerate() {
            let off = placed[oi][si];
            if off != u64::MAX && !sec.data.is_empty() {
                let o = off as usize;
                image[o..o + sec.data.len()].copy_from_slice(&sec.data);
            }
        }
    }
    let mut relative: Vec<(u64, i64)> = Vec::new(); // (offset, addend) -> R_*_RELATIVE
    for (oi, obj) in objects.iter().enumerate() {
        for (target_si, relas) in &obj.relas {
            let base = placed[oi][*target_si];
            if base == u64::MAX {
                return Err(format!(
                    "relocations into non-allocatable section '{}'",
                    obj.sections[*target_si].name
                ));
            }
            for r in relas {
                let place = base + r.offset;
                let s = resolve(obj, &placed[oi], r.sym)?;
                a.apply(r.rtype, &mut image, place, s, r.addend, place)?;
                if r.rtype == a.abs64() {
                    relative.push((place, s.wrapping_add(r.addend as u64) as i64));
                }
            }
        }
    }
    let entry_addr = globals
        .get(entry)
        .map(|(v, _)| *v)
        .ok_or_else(|| format!("entry symbol '{entry}' not found"))?;

    emit(arch, &*a, image, filesz, memsz, &buckets, &relative, entry_addr, &objects, &placed, &globals)
}

fn is_mapping_symbol(sym: &Symbol) -> bool {
    // $d/$x mapping symbols from the assembler carry no link meaning.
    sym.name.starts_with('$')
}

fn bucket_of(sec: &Section) -> usize {
    if sec.sh_type == SHT_NOBITS {
        3
    } else if sec.flags & SHF_EXECINSTR != 0 {
        0
    } else if sec.flags & SHF_WRITE != 0 {
        2
    } else {
        1
    }
}

fn local_sym_value(placed: &[u64], sym: &Symbol) -> Result<u64, String> {
    if sym.shndx == SHN_ABS {
        return Ok(sym.value);
    }
    let base = placed
        .get(sym.shndx as usize)
        .copied()
        .ok_or("symbol section index out of range")?;
    if base == u64::MAX {
        return Err(format!("symbol '{}' in non-allocatable section", sym.name));
    }
    Ok(base + sym.value)
}

/// Assemble the final file: ehdr, phdrs, image, .rela.dyn, .dynamic,
/// .symtab, .strtab, .shstrtab, shdr table.
#[allow(clippy::too_many_arguments)]
fn emit(
    arch: ArchKind,
    a: &dyn Arch,
    mut image: Vec<u8>,
    filesz: u64,
    memsz: u64,
    buckets: &[Bucket; 4],
    relative: &[(u64, i64)],
    entry: u64,
    objects: &[Object],
    placed: &[Vec<u64>],
    globals: &HashMap<String, (u64, bool)>,
) -> Result<Vec<u8>, String> {
    let mut cursor = align_up(filesz, 8);
    let rela_off = cursor;
    cursor += (relative.len() * RELA_SIZE) as u64;
    let dyn_off = cursor;
    cursor += (DYN_COUNT * DYN_SIZE) as u64;
    cursor = align_up(cursor, 8);
    let symtab_off = cursor;
    let symtab_count = 1 + objects.iter().map(|o| o.symbols.len()).sum::<usize>();
    cursor += (symtab_count * SYM_SIZE) as u64;
    let strtab_off = cursor;

    let mut strtab = Writer::new();
    strtab.u8(0);
    let mut name_off: HashMap<String, u32> = HashMap::new();
    let intern = |name: &str, strtab: &mut Writer, name_off: &mut HashMap<String, u32>| -> u32 {
        if let Some(&o) = name_off.get(name) {
            return o;
        }
        let o = strtab.len() as u32;
        strtab.bytes(name.as_bytes());
        strtab.u8(0);
        name_off.insert(name.to_string(), o);
        o
    };
    for obj in objects {
        for sym in &obj.symbols {
            intern(&sym.name, &mut strtab, &mut name_off);
        }
    }
    for name in globals.keys() {
        intern(name, &mut strtab, &mut name_off);
    }
    cursor += strtab.len() as u64;
    let shstrtab_off = cursor;
    let mut shstrtab = Writer::new();
    shstrtab.u8(0);
    let mut shnames = Vec::new();
    for n in OUT_NAMES {
        let o = shstrtab.len() as u32;
        shstrtab.bytes(n.as_bytes());
        shstrtab.u8(0);
        shnames.push(o);
    }
    cursor += shstrtab.len() as u64;
    let shoff = align_up(cursor, 8);
    let shnum = 1 + shnames.len();

    image.resize(filesz as usize, 0);
    let mut w = Writer::with_capacity(shoff as usize + shnum * SHDR_SIZE);
    w.bytes(&image);
    debug_assert_eq!(w.len() as u64, filesz);
    // Stamp ehdr + phdrs into the image's header area (PT_LOAD maps offset 0).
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
    serialize_phdr(&mut hdr, PT_LOAD, SEGMENT_FLAGS, 0, 0, filesz, memsz, SEGMENT_ALIGN);
    serialize_phdr(
        &mut hdr,
        PT_DYNAMIC,
        PF_R | PF_W,
        dyn_off,
        dyn_off,
        (DYN_COUNT * DYN_SIZE) as u64,
        (DYN_COUNT * DYN_SIZE) as u64,
        8,
    );
    w.write_at(0, &hdr.buf);
    pad_to(&mut w, rela_off);
    for (off, addend) in relative {
        serialize_rela(&mut w, *off, 0, a.relative(), *addend);
    }
    serialize_dyn(&mut w, DT_RELA, rela_off);
    serialize_dyn(&mut w, DT_RELASZ, (relative.len() * RELA_SIZE) as u64);
    serialize_dyn(&mut w, DT_RELAENT, RELA_SIZE as u64);
    serialize_dyn(&mut w, DT_NULL, 0);
    pad_to(&mut w, symtab_off);
    serialize_sym(&mut w, 0, STB_LOCAL, SHN_UNDEF, 0);
    for (oi, obj) in objects.iter().enumerate() {
        for sym in &obj.symbols {
            let value = if sym.shndx == SHN_UNDEF || is_mapping_symbol(sym) {
                globals.get(&sym.name).map(|(v, _)| *v).unwrap_or(0)
            } else {
                local_sym_value(&placed[oi], sym)?
            };
            serialize_sym(&mut w, name_off[&sym.name], sym.bind, sym.shndx, value);
        }
    }
    w.bytes(&strtab.buf);
    w.bytes(&shstrtab.buf);
    pad_to(&mut w, shoff);

    serialize_shdr(&mut w, &Shdr { name_off: 0, sh_type: SHT_NULL, flags: 0, addr: 0, offset: 0, size: 0, link: 0, info: 0, addralign: 0, entsize: 0 });
    let bucket_shdr = |b: &Bucket, name: u32| Shdr {
        name_off: name,
        sh_type: b.sh_type,
        flags: b.flags,
        addr: b.offset,
        offset: b.offset,
        size: b.size(),
        link: 0,
        info: 0,
        addralign: SECTION_ALIGN,
        entsize: 0,
    };
    serialize_shdr(&mut w, &bucket_shdr(&buckets[0], shnames[0]));
    serialize_shdr(&mut w, &bucket_shdr(&buckets[1], shnames[1]));
    serialize_shdr(&mut w, &bucket_shdr(&buckets[2], shnames[2]));
    serialize_shdr(&mut w, &bucket_shdr(&buckets[3], shnames[3]));
    serialize_shdr(&mut w, &Shdr {
        name_off: shnames[4], sh_type: SHT_RELA, flags: SHF_ALLOC, addr: rela_off,
        offset: rela_off, size: (relative.len() * RELA_SIZE) as u64, link: SH_SYMTAB as u32, info: 0,
        addralign: 8, entsize: RELA_SIZE as u64,
    });
    serialize_shdr(&mut w, &Shdr {
        name_off: shnames[5], sh_type: SHT_DYNAMIC, flags: SHF_ALLOC | SHF_WRITE, addr: dyn_off,
        offset: dyn_off, size: (DYN_COUNT * DYN_SIZE) as u64, link: SH_STRTAB as u32, info: 0,
        addralign: 8, entsize: DYN_SIZE as u64,
    });
    serialize_shdr(&mut w, &Shdr {
        name_off: shnames[6], sh_type: SHT_SYMTAB, flags: 0, addr: 0,
        offset: symtab_off, size: (symtab_count * SYM_SIZE) as u64, link: SH_STRTAB as u32, info: 1,
        addralign: 8, entsize: SYM_SIZE as u64,
    });
    serialize_shdr(&mut w, &Shdr {
        name_off: shnames[7], sh_type: SHT_STRTAB, flags: 0, addr: 0,
        offset: strtab_off, size: strtab.len() as u64, link: 0, info: 0, addralign: 1, entsize: 0,
    });
    serialize_shdr(&mut w, &Shdr {
        name_off: shnames[8], sh_type: SHT_STRTAB, flags: 0, addr: 0,
        offset: shstrtab_off, size: shstrtab.len() as u64, link: 0, info: 0, addralign: 1, entsize: 0,
    });
    Ok(w.buf)
}

fn pad_to(w: &mut Writer, off: u64) {
    while (w.len() as u64) < off {
        w.u8(0);
    }
}
